// scan_core.js (差分スキャンのキャッシュ形式と結果の組み立て) に対するユニットテスト。
// 中心は「キャッシュから復元した結果で組み立てても、全件を読み直した場合と同じ結果になる」こと。
// node --test で実行。
"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const ArParser = require("../parser/ar_parser.js");
const ScanCore = require("../parser/scan_core.js");

const DAY = 86400000;
const NOW = Date.UTC(2026, 11, 20);

// --- ArParser.parse() の戻り値と同じ形のレポートを組み立てる ---
const rec = (o) => ({
  sourceIp: o.ip, count: o.count,
  headerFrom: o.hf || "example.com", envelopeFrom: o.ef || "", envelopeTo: "",
  disposition: o.disp || "none",
  dkimPolicyResult: o.dkim || "fail", spfPolicyResult: o.spf || "fail",
  reasons: o.reasons || [], dkimResults: o.dkimResults || [],
  spfResults: o.spfResults || [{ domain: "unrelated.example", scope: "mfrom", result: "fail" }]
});
const PASS = { dkim: "pass", spf: "pass", dkimResults: [{ domain: "example.com", selector: "s1", result: "pass", humanResult: "" }], spfResults: [{ domain: "example.com", scope: "mfrom", result: "pass" }] };

const makeReport = (id, records, o = {}) => {
  const domain = o.domain || "example.com";
  const org = o.org || "Org";
  const begin = o.begin || 1700000000, end = begin + 86399;
  const report = {
    reportKey: `${org}!${domain}!${begin}!${end}!${id}`, reportId: id,
    reporter: { orgName: org, email: o.email === undefined ? "a@b.c" : o.email, extraContactInfo: "" },
    dateRange: { begin, end }, metadataErrors: [],
    policy: { domain, adkim: "r", aspf: "r", p: o.p || "none", sp: o.sp || o.p || "none", pct: o.pct === undefined ? null : o.pct, fo: "0", np: "", testing: o.testing || "", discoveryMethod: "" },
    records,
    summary: ArParser.computeSummary(records, domain),
    warnings: []
  };
  report.warnings = ArParser.validateReport(report);
  return report;
};

const msg = (id, daysAgo, o = {}) => ({ id, date: o.noDate ? null : NOW - daysAgo * DAY, subject: `Report ${id}` });
const ok = (...reports) => ({ noAttachment: false, issues: [], reports });
// キャッシュを経由した outcome (保存時に構造化複製されるので JSON 往復で代用する)
const viaCache = (outcome) => ScanCore.unpackAr(JSON.parse(JSON.stringify(ScanCore.packAr(outcome))));

const scenario = () => {
  const r1 = makeReport("r1", [rec({ ip: "192.0.2.1", count: 10, ...PASS }), rec({ ip: "198.51.100.7", count: 3 })], { begin: 1765000000 });
  const r2 = makeReport("r2", [rec({ ip: "192.0.2.9", count: 4, ...PASS }), rec({ ip: "203.0.113.5", count: 2, disp: "reject" })], { begin: 1764000000, org: "Other" });
  const r3 = makeReport("r3", [rec({ ip: "192.0.2.1", count: 7, ...PASS })], { begin: 1762000000 });           // 前期
  const r4 = makeReport("r4", [rec({ ip: "10.1.2.3", count: 5, hf: "mail.other.example", dkim: "pass" })], { domain: "other.example", p: "quarantine", begin: 1765100000 });
  const r5 = makeReport("r5", [], { begin: 1765200000, email: "" });                                            // 警告つき (レコードなし・email なし)
  return [
    { msg: msg(101, 2), outcome: ok(r1) },
    { msg: msg(102, 5), outcome: ok(r2, r4) },
    { msg: msg(103, 40), outcome: ok(r3) },
    { msg: msg(104, 3), outcome: ok(r1) },                                                                      // 同じレポートの再送
    { msg: msg(105, 1), outcome: ok(r5) },
    { msg: msg(106, 1), outcome: { noAttachment: true, issues: [], reports: [] } },
    { msg: msg(107, 1), outcome: { noAttachment: false, issues: [{ cat: "parseFailed", attachment: "x.xml", error: "boom" }], reports: [] } },
    { msg: msg(108, 1), outcome: { error: "Error: offline" } }
  ];
};
const frItems = () => [
  { msg: msg(201, 2), outcome: { headers: { from: ["reporter@isp.example"], "reported-domain": ["example.com"], "source-ip": ["198.51.100.7"], "auth-failure": ["dkim"] } } },
  { msg: msg(202, 2), outcome: { error: "Error: gone" } }
];
const opts = (extra = {}) => ({ sinceMs: NOW - 30 * DAY, sinceDays: 30, history: new Map(), now: NOW, ...extra });

test("messageKey: Message-ID と日時で決まり、セッション限りの message.id やフォルダに依存しない", () => {
  const a = ScanCore.messageKey("ar", { id: 1, headerMessageId: "abc@x", date: new Date(1700000000000) });
  const b = ScanCore.messageKey("ar", { id: 999, headerMessageId: "abc@x", date: 1700000000000 });
  assert.equal(a, b);
  assert.notEqual(a, ScanCore.messageKey("fr", { headerMessageId: "abc@x", date: 1700000000000 }));
  assert.notEqual(a, ScanCore.messageKey("ar", { headerMessageId: "abc@x", date: 1700000001000 }));
  assert.equal(ScanCore.messageKey("ar", { id: 1, headerMessageId: "", date: new Date() }), null);
});

test("inPeriod: 期間より古いメッセージだけを除外し、日時不明は含める", () => {
  assert.equal(ScanCore.inPeriod({ date: new Date(1000) }, 2000), false);
  assert.equal(ScanCore.inPeriod({ date: new Date(2000) }, 2000), true);
  assert.equal(ScanCore.inPeriod({ date: null }, 2000), true);
  assert.equal(ScanCore.inPeriod({ date: new Date(1000) }, 0), true);
});

test("packReport / unpackReport: summary と warnings を捨てても完全に復元できる", () => {
  const r = makeReport("r", [rec({ ip: "192.0.2.1", count: 10, ...PASS }), rec({ ip: "2001:db8::1", count: 1, reasons: [{ type: "forwarded", comment: "" }] })], { pct: 50, testing: "y" });
  const packed = ScanCore.packReport(r);
  assert.equal(packed.summary, undefined);
  assert.equal(packed.warnings, undefined);
  assert.deepEqual(ScanCore.unpackReport(JSON.parse(JSON.stringify(packed))), r);
  // 警告つきのレポートも同じ警告に戻る
  const w = makeReport("w", [], { email: "" });
  assert.ok(w.warnings.length >= 2);
  assert.deepEqual(ScanCore.unpackReport(JSON.parse(JSON.stringify(ScanCore.packReport(w)))), w);
});

test("packAr: 問題なく読めたメッセージだけをキャッシュする", () => {
  const r = makeReport("r", [rec({ ip: "192.0.2.1", count: 1 })]);
  assert.ok(ScanCore.packAr(ok(r)));
  assert.equal(ScanCore.packAr({ error: "x" }), null);
  assert.equal(ScanCore.packAr({ noAttachment: true, issues: [], reports: [] }), null);
  assert.equal(ScanCore.packAr({ noAttachment: false, issues: [{ cat: "parseFailed", attachment: "a", error: "e" }], reports: [r] }), null);
  assert.equal(ScanCore.packAr(ok()), null);
});

test("assemble: キャッシュ経由の結果は全件読み直しと完全に一致する (重複排除・期間分離・前期比較を含む)", () => {
  const full = ScanCore.assemble({ arItems: scenario(), frItems: frItems(), ...opts() });
  // 差分スキャン: キャッシュできるメッセージは保存形式を経由し、残りは読み直す
  const incremental = scenario().map(it => ScanCore.packAr(it.outcome) ? { msg: it.msg, outcome: viaCache(it.outcome) } : it);
  const frIncremental = frItems().map(it => ScanCore.packFr(it.outcome) ? { msg: it.msg, outcome: ScanCore.unpackFr(JSON.parse(JSON.stringify(ScanCore.packFr(it.outcome)))) } : it);
  assert.equal(scenario().filter(it => ScanCore.packAr(it.outcome)).length, 5, "5 通がキャッシュ経由になる");
  const inc = ScanCore.assemble({ arItems: incremental, frItems: frIncremental, ...opts() });
  assert.deepEqual(inc.results, full.results);
  assert.deepEqual(inc.senderUpdates, full.senderUpdates);

  // 中身の確認: r1 の再送は 1 回だけ数え、r3 は前期、r4 は別ドメイン
  const r = full.results;
  assert.deepEqual(r.ar.map(x => x.reportId), ["r1", "r2", "r4", "r5"]);
  assert.equal(r.aggregate.totalCount, 13 + 6 + 5);
  assert.equal(r.previousAggregate.totalCount, 7);
  assert.equal(r.scanPeriodDays, 30);
  assert.deepEqual(r.domainDetails.map(d => d.domain), ["example.com", "other.example"]);
  assert.equal(r.domainDetails[0].previousAggregate.totalCount, 7);
  assert.equal(r.domainDetails[1].previousAggregate, undefined);
  assert.equal(r.fr.length, 1);
  assert.equal(r.domainDetails[0].forensicReports.length, 1);
});

test("assemble: 読めなかったメッセージの記録は従来の形式のまま", () => {
  const { results } = ScanCore.assemble({ arItems: scenario(), frItems: frItems(), arFolderError: null, frFolderError: "Error: folder", ...opts() });
  assert.deepEqual(results.issues.noAttachment, [{ messageId: 106, date: new Date(NOW - DAY).toISOString(), subject: "Report 106", folder: "aggregate" }]);
  assert.deepEqual(results.issues.parseFailed, [{ messageId: 107, date: new Date(NOW - DAY).toISOString(), subject: "Report 107", attachment: "x.xml", error: "boom" }]);
  assert.equal(results.issues.incompleteReport.length, 2); // r5 (集約) + フォレンジック
  assert.equal(results.issues.incompleteReport[0].reportKey, results.ar[3].reportKey);
  assert.equal(results.issues.incompleteReport[1].reporter, "(forensic)");
  assert.deepEqual(results.errors, [
    { messageId: 108, subject: "Report 108", error: "Error: offline" },
    { messageId: 202, subject: "Report 202", error: "Error: gone" },
    { folder: "forensic", error: "Error: folder" }
  ]);
  assert.equal(results.issuesSummary.totalIssues, 4);
  assert.equal(results.issuesSummary.fatalErrors, 3);
});

test("assemble: 全期間 (sinceMs = 0) では前期に分けない", () => {
  const { results } = ScanCore.assemble({ arItems: scenario(), frItems: [], ...opts({ sinceMs: 0, sinceDays: 0 }) });
  assert.equal(results.ar.length, 5);
  assert.equal(results.previousAggregate, undefined);
});

test("assemble: レポートが無ければ集計を作らない (従来どおり)", () => {
  const { results, senderUpdates } = ScanCore.assemble({ arItems: [], frItems: [], ...opts() });
  assert.deepEqual(results.ar, []);
  assert.equal(results.aggregate, undefined);
  assert.equal(results.domainDetails, undefined);
  assert.deepEqual(senderUpdates, []);
});

test("assemble: 新規送信元は「期間より前に見たことがない範囲」。前期のレポートが基準になる", () => {
  const { results } = ScanCore.assemble({ arItems: scenario(), frItems: [], ...opts() });
  const ex = results.domainDetails.find(d => d.domain === "example.com");
  // 192.0.2.xxx は前期 (r3) にも居るので新規ではない
  assert.equal(ex.newSenders.baseline, true);
  assert.deepEqual(ex.newSenders.ranges.map(x => [x.key, x.tag]), [["198.51.100.xxx", "threat"], ["203.0.113.xxx", "blocked"]]);
  assert.deepEqual(ex.newSenders.counts, { threat: 1, misconfigured: 0, blocked: 1, legitimate: 0 });
  assert.equal(ex.newSenders.ranges[0].firstSeen, NOW - 2 * DAY);
  // other.example は期間より前のデータが無いので、基準なし = 何も新規扱いしない
  const other = results.domainDetails.find(d => d.domain === "other.example");
  assert.equal(other.newSenders.baseline, false);
  assert.deepEqual(other.newSenders.ranges, []);
  assert.deepEqual(results.newSenders, { since: NOW - 30 * DAY, windowDays: 30, hasBaseline: true });
});

test("assemble: 履歴に残っている範囲は、今回のスキャン範囲に無くても新規扱いしない", () => {
  const history = new Map([
    ["d|example.com", { f: NOW - 200 * DAY, l: NOW - 100 * DAY, p: 0 }],
    ["r|example.com|198.51.100.xxx", { f: NOW - 200 * DAY, l: NOW - 100 * DAY, p: 0 }]
  ]);
  const { results, senderUpdates } = ScanCore.assemble({ arItems: scenario(), frItems: [], ...opts({ history }) });
  const ex = results.domainDetails.find(d => d.domain === "example.com");
  assert.deepEqual(ex.newSenders.ranges.map(x => x.key), ["203.0.113.xxx"]);
  // 履歴の更新: 初出は古い方を保ち、最終確認だけ進む
  const u = senderUpdates.find(x => x.k === "r|example.com|198.51.100.xxx");
  assert.deepEqual(u, { k: "r|example.com|198.51.100.xxx", f: NOW - 200 * DAY, l: NOW - 2 * DAY, p: 0 });
});

test("assemble: 履歴を取り込んだ後の再スキャンは同じ結果になり、履歴の更新も発生しない", () => {
  const first = ScanCore.assemble({ arItems: scenario(), frItems: [], ...opts() });
  const history = new Map(first.senderUpdates.map(u => [u.k, { f: u.f, l: u.l, p: u.p }]));
  const second = ScanCore.assemble({ arItems: scenario(), frItems: [], ...opts({ history }) });
  assert.deepEqual(second.results, first.results);
  assert.deepEqual(second.senderUpdates, []);
});

test("assemble: 期間が長くても新規扱いは直近 30 日まで", () => {
  const { results } = ScanCore.assemble({ arItems: scenario(), frItems: [], ...opts({ sinceMs: NOW - 365 * DAY, sinceDays: 365 }) });
  assert.equal(results.newSenders.windowDays, 30);
  const ex = results.domainDetails.find(d => d.domain === "example.com");
  // r3 (40 日前) が基準になり、192.0.2.xxx は既知
  assert.deepEqual(ex.newSenders.ranges.map(x => x.key), ["198.51.100.xxx", "203.0.113.xxx"]);
  assert.equal(ScanCore.newSinceFor(0, NOW), NOW - 30 * DAY);
  assert.equal(ScanCore.newSinceFor(NOW - 7 * DAY, NOW), NOW - 7 * DAY);
});
