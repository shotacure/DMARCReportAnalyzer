// analysis.js の純粋ロジックに対するユニットテスト (DOM 不要)
// node --test で実行。
"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const Analysis = require("../parser/analysis.js");

// IP 範囲分類のヘルパー: 必要フィールドのみ与える
const ent = (o) => ({
  count: o.count || 0,
  dmarcPass: o.dmarcPass || 0,
  deliveredPass: o.deliveredPass || 0,
  deliveredFail: o.deliveredFail || 0,
  reject: o.reject || 0,
  quarantine: o.quarantine || 0
});

test("classifyIpRangeTag: 全認証成功・全配送 → legitimate", () => {
  assert.equal(Analysis.classifyIpRangeTag(ent({ count: 10, dmarcPass: 10, deliveredPass: 10 })), "legitimate");
});

test("classifyIpRangeTag: 認証成功実績ありだが未認証配送も混在 → misconfigured", () => {
  // 過去に pass しつつ、未認証のまま配送されたメールがある
  assert.equal(Analysis.classifyIpRangeTag(ent({ count: 10, dmarcPass: 6, deliveredPass: 6, deliveredFail: 4 })), "misconfigured");
});

test("classifyIpRangeTag: 認証成功実績ゼロで未認証配送 → threat", () => {
  assert.equal(Analysis.classifyIpRangeTag(ent({ count: 5, dmarcPass: 0, deliveredFail: 5 })), "threat");
});

test("classifyIpRangeTag: 認証成功実績ゼロで全ブロック → blocked", () => {
  assert.equal(Analysis.classifyIpRangeTag(ent({ count: 5, dmarcPass: 0, reject: 5 })), "blocked");
  assert.equal(Analysis.classifyIpRangeTag(ent({ count: 5, dmarcPass: 0, quarantine: 5 })), "blocked");
});

test("classifyIpRangeTag: 件数ゼロ → unknown", () => {
  assert.equal(Analysis.classifyIpRangeTag(ent({ count: 0 })), "unknown");
});

test("classifyIpRangeTag: 認証成功 + 残りはブロック (未認証配送なし) → legitimate", () => {
  assert.equal(Analysis.classifyIpRangeTag(ent({ count: 10, dmarcPass: 6, deliveredPass: 6, reject: 4 })), "legitimate");
});

// --- ポリシー助言 ---
const keysOf = (advices) => advices.map(a => a.key);
const find = (advices, key) => advices.find(a => a.key === key);

test("computePolicyAdvice: p=none は danger の advicePNone を含む", () => {
  const a = Analysis.computePolicyAdvice({}, { p: "none", sp: "none", adkim: "s", aspf: "s", pct: 100, fo: "1", np: "reject" });
  const adv = find(a, "advicePNone");
  assert.ok(adv && adv.level === "danger");
});

test("computePolicyAdvice: sp が p より弱いと adviceSpWeak (sp=none は danger)", () => {
  const a = Analysis.computePolicyAdvice({ deliveredFailCount: 0, rejectCount: 0 },
    { p: "reject", sp: "none", adkim: "s", aspf: "s", pct: 100, fo: "1", np: "reject" });
  const adv = find(a, "adviceSpWeak");
  assert.ok(adv, "adviceSpWeak が含まれる");
  assert.equal(adv.level, "danger");
  assert.deepEqual(adv.args, ["none", "reject"]);
});

test("computePolicyAdvice: sp が p と同等なら adviceSpWeak は出ない", () => {
  const a = Analysis.computePolicyAdvice({ deliveredFailCount: 0, rejectCount: 0 },
    { p: "reject", sp: "reject", adkim: "s", aspf: "s", pct: 100, fo: "1", np: "reject" });
  assert.equal(find(a, "adviceSpWeak"), undefined);
});

test("computePolicyAdvice: adkim=r と aspf=r の両方を助言", () => {
  const a = Analysis.computePolicyAdvice({ deliveredFailCount: 0, rejectCount: 0 },
    { p: "reject", sp: "reject", adkim: "r", aspf: "r", pct: 100, fo: "1", np: "reject" });
  assert.ok(keysOf(a).includes("adviceAdkimRelaxed"));
  assert.ok(keysOf(a).includes("adviceAspfRelaxed"));
});

test("computePolicyAdvice: p=reject・sp が弱い・np 未設定で adviceNpMissing", () => {
  for (const sp of ["none", "quarantine"]) {
    const a = Analysis.computePolicyAdvice({ deliveredFailCount: 0, rejectCount: 0 },
      { p: "reject", sp, adkim: "s", aspf: "s", pct: 100, fo: "1", np: "" });
    assert.ok(keysOf(a).includes("adviceNpMissing"), `sp=${sp}`);
  }
});

test("computePolicyAdvice: sp=reject なら np 未設定でも adviceNpMissing は出ない (np は sp にフォールバック, #3)", () => {
  const a = Analysis.computePolicyAdvice({ deliveredFailCount: 0, rejectCount: 0 },
    { p: "reject", sp: "reject", adkim: "s", aspf: "s", pct: 100, fo: "1", np: "" });
  assert.equal(keysOf(a).includes("adviceNpMissing"), false);
});

test("computePolicyAdvice: sp 未指定 (p にフォールバック) でも adviceNpMissing は出ない", () => {
  const a = Analysis.computePolicyAdvice({ deliveredFailCount: 0, rejectCount: 0 },
    { p: "reject", sp: "", adkim: "s", aspf: "s", pct: 100, fo: "1", np: "" });
  assert.equal(keysOf(a).includes("adviceNpMissing"), false);
});

test("computePolicyAdvice: np が明示されていれば sp が弱くても adviceNpMissing は出ない", () => {
  const a = Analysis.computePolicyAdvice({ deliveredFailCount: 0, rejectCount: 0 },
    { p: "reject", sp: "none", adkim: "s", aspf: "s", pct: 100, fo: "1", np: "reject" });
  assert.equal(keysOf(a).includes("adviceNpMissing"), false);
});

test("computePolicyAdvice: p が reject でなければ adviceNpMissing は出ない", () => {
  const a = Analysis.computePolicyAdvice({ deliveredFailCount: 0, rejectCount: 0 },
    { p: "quarantine", sp: "none", adkim: "s", aspf: "s", pct: 100, fo: "1", np: "" });
  assert.equal(keysOf(a).includes("adviceNpMissing"), false);
});

// --- pct (RFC 9989 で廃止) ---
const cleanAgg = { deliveredFailCount: 0, rejectCount: 0 };
const strictReject = (extra) => ({ p: "reject", sp: "reject", adkim: "s", aspf: "s", fo: "1", np: "reject", ...extra });

test("computePolicyAdvice: pct<100 は廃止の助言 advicePctObsolete (args に pct)", () => {
  const a = Analysis.computePolicyAdvice(cleanAgg, strictReject({ pct: 50 }));
  const adv = find(a, "advicePctObsolete");
  assert.ok(adv && adv.level === "warn");
  assert.deepEqual(adv.args, [50]);
  // 旧仕様の受信側は一部にしか適用しないため「完全に保護」とは言わない
  assert.equal(find(a, "advicePRejectClean"), undefined);
});

test("computePolicyAdvice: pct=0 も廃止の助言を出す (0 を未記載と混同しない)", () => {
  const a = Analysis.computePolicyAdvice(cleanAgg, strictReject({ pct: 0 }));
  assert.deepEqual(find(a, "advicePctObsolete").args, [0]);
});

test("computePolicyAdvice: pct=100 と pct 未記載 (null / undefined) では pct の助言を出さない", () => {
  for (const pct of [100, null, undefined]) {
    const a = Analysis.computePolicyAdvice(cleanAgg, strictReject({ pct }));
    assert.equal(find(a, "advicePctObsolete"), undefined, `pct=${pct}`);
    assert.ok(find(a, "advicePRejectClean"), `pct=${pct}`);
  }
});

// --- テストモード t=y (RFC 9989) ---
test("appliedPolicy: t=y は 1 段階弱く、p=none と t=n / 不明には影響しない", () => {
  assert.equal(Analysis.appliedPolicy("reject", "y"), "quarantine");
  assert.equal(Analysis.appliedPolicy("quarantine", "y"), "none");
  assert.equal(Analysis.appliedPolicy("none", "y"), "none");
  assert.equal(Analysis.appliedPolicy("reject", "n"), "reject");
  assert.equal(Analysis.appliedPolicy("reject", ""), "reject");
  assert.equal(Analysis.appliedPolicy("reject", undefined), "reject");
  assert.equal(Analysis.appliedPolicy("", "y"), "none");
});

test("computePolicyAdvice: p=reject + t=y は warn の adviceTestingMode、advicePRejectClean は出さない", () => {
  const a = Analysis.computePolicyAdvice(cleanAgg, strictReject({ testing: "y" }));
  const adv = find(a, "adviceTestingMode");
  assert.ok(adv && adv.level === "warn");
  assert.deepEqual(adv.args, ["reject", "quarantine"]);
  assert.equal(find(a, "advicePRejectClean"), undefined);
});

test("computePolicyAdvice: p=quarantine + t=y は実質 none なので danger、quarantine の助言は出さない", () => {
  const a = Analysis.computePolicyAdvice(cleanAgg,
    { p: "quarantine", sp: "quarantine", adkim: "s", aspf: "s", fo: "1", np: "", testing: "y" });
  const adv = find(a, "adviceTestingMode");
  assert.ok(adv && adv.level === "danger");
  assert.deepEqual(adv.args, ["quarantine", "none"]);
  assert.equal(find(a, "advicePQuarantine"), undefined);
  assert.equal(find(a, "advicePQuarantineWithFail"), undefined);
});

test("computePolicyAdvice: p=none + t=y は t が無効なので advicePNone のみ", () => {
  const a = Analysis.computePolicyAdvice({}, { p: "none", sp: "none", adkim: "s", aspf: "s", fo: "1", np: "reject", testing: "y" });
  assert.ok(find(a, "advicePNone"));
  assert.equal(find(a, "adviceTestingMode"), undefined);
});

test("computePolicyAdvice: t=n / 不明ではテストモードの助言を出さない", () => {
  for (const testing of ["n", "", undefined]) {
    const a = Analysis.computePolicyAdvice(cleanAgg, strictReject({ testing }));
    assert.equal(find(a, "adviceTestingMode"), undefined, `testing=${testing}`);
    assert.ok(find(a, "advicePRejectClean"), `testing=${testing}`);
  }
});

test("computePolicyAdvice: t=y と pct<100 が両方あれば両方の助言を出す (テストモードが先)", () => {
  const a = Analysis.computePolicyAdvice(cleanAgg, strictReject({ testing: "y", pct: 25 }));
  const keys = keysOf(a);
  assert.ok(keys.includes("adviceTestingMode") && keys.includes("advicePctObsolete"));
  assert.ok(keys.indexOf("adviceTestingMode") < keys.indexOf("advicePctObsolete"));
  assert.equal(find(a, "advicePRejectClean"), undefined);
});

// --- ポリシー表示文字列 ---
test("formatPolicyLine: pct は記載があるときだけ、t は t=y のときだけ表示", () => {
  const base = { p: "reject", sp: "reject", adkim: "s", aspf: "r", fo: "0", np: "" };
  assert.equal(Analysis.formatPolicyLine({ ...base, pct: null, testing: "" }), "p=reject sp=reject adkim=s aspf=r");
  assert.equal(Analysis.formatPolicyLine({ ...base, pct: 100, testing: "n" }), "p=reject sp=reject adkim=s aspf=r pct=100");
  assert.equal(Analysis.formatPolicyLine({ ...base, pct: 0, testing: "" }), "p=reject sp=reject adkim=s aspf=r pct=0");
  assert.equal(Analysis.formatPolicyLine({ ...base, pct: null, testing: "y", np: "reject", fo: "1" }),
    "p=reject sp=reject adkim=s aspf=r t=y np=reject fo=1");
});

// --- ドメインの代表ポリシー (レポーター混在時の補完) ---
const polReport = (end, policy) => ({
  dateRange: { begin: end - 86400, end },
  policy: { domain: "example.com", p: "reject", sp: "reject", adkim: "s", aspf: "s", fo: "0", np: "", pct: null, testing: "", ...policy }
});

test("resolveDomainPolicy: 最新が旧形式でも、新形式レポートの testing を引き継ぐ", () => {
  const pol = Analysis.resolveDomainPolicy([
    polReport(1000, { testing: "y", np: "reject" }),   // 新形式 (古い)
    polReport(3000, { pct: 100 })                      // 旧形式 (最新)
  ]);
  assert.equal(pol.testing, "y");
  assert.equal(pol.np, "reject");
  assert.equal(pol.pct, 100);
});

test("resolveDomainPolicy: 最新が新形式でも、旧形式レポートの pct を引き継ぐ", () => {
  const pol = Analysis.resolveDomainPolicy([
    polReport(1000, { pct: 50 }),
    polReport(3000, { testing: "n" })
  ]);
  assert.equal(pol.pct, 50);
  assert.equal(pol.testing, "n");
});

test("resolveDomainPolicy: 値を持つレポートのうち最も新しいものが優先され、古い t=y が残らない", () => {
  const pol = Analysis.resolveDomainPolicy([
    polReport(1000, { testing: "y" }),
    polReport(2000, { testing: "n" }),   // t=y を外した後の新形式レポート
    polReport(3000, { pct: 100 })        // 最新は旧形式 (testing 不明)
  ]);
  assert.equal(pol.testing, "n");
});

test("resolveDomainPolicy: どのレポートにも無い項目は未記載のまま、入力は変更しない", () => {
  const reports = [polReport(1000, {}), polReport(2000, {})];
  const pol = Analysis.resolveDomainPolicy(reports);
  assert.equal(pol.pct, null);
  assert.equal(pol.testing, "");
  assert.equal(pol.np, "");
  pol.np = "reject";
  assert.equal(reports[1].policy.np, "");
  assert.equal(Analysis.resolveDomainPolicy([]), null);
});

test("computePolicyAdvice: fo=0 では助言しない (レポーターの <fo> 省略と区別できないため)", () => {
  const a = Analysis.computePolicyAdvice({ deliveredFailCount: 0, rejectCount: 0 },
    { p: "reject", sp: "reject", adkim: "s", aspf: "s", pct: 100, fo: "0", np: "reject" });
  assert.equal(keysOf(a).includes("adviceFo"), false);
});

test("computePolicyAdvice: 完全クリーンな p=reject は advicePRejectClean (alignParts 付き)", () => {
  const a = Analysis.computePolicyAdvice(
    { deliveredFailCount: 0, rejectCount: 0, dkimPassCount: 100, spfPassCount: 80, passCount: 80 },
    { p: "reject", sp: "reject", adkim: "s", aspf: "s", pct: 100, fo: "1", np: "reject" });
  const adv = find(a, "advicePRejectClean");
  assert.ok(adv && adv.level === "ok");
  // dkimPass(100) > full(80) → SPF 非整合が 20 件 → alignParts に "SPF"
  assert.deepEqual(adv.alignParts, ["SPF"]);
});

// =========================================================
// ポリシー強化の影響予測
// =========================================================
const { toIpRange } = require("../parser/ar_parser.js");

const irec = (o) => ({
  sourceIp: o.ip, count: o.count, headerFrom: o.hf || "example.com",
  disposition: o.disp || "none",
  dkimPolicyResult: o.dkim || "fail", spfPolicyResult: o.spf || "fail",
  reasons: o.reasons || [], dkimResults: o.dkimResults || [], spfResults: o.spfResults || []
});
const ireport = (records, o = {}) => ({
  dateRange: { begin: o.begin || 1700000000, end: o.end || 1700000000 + 10 * 86400 },
  policy: { domain: "example.com" }, records
});
const ipol = (o) => ({ domain: "example.com", p: "none", sp: o.p || "none", adkim: "r", aspf: "r", pct: null, fo: "0", np: "", testing: "", ...o });
const impact = (records, pol, n = 3) => Analysis.computeEnforcementImpact(Array.from({ length: n }, (_, i) => ireport(i === 0 ? records : [])), ipol(pol), toIpRange);

test("computeEnforcementImpact: 既に完全適用 (p=reject, t なし) なら null", () => {
  assert.equal(impact([irec({ ip: "192.0.2.1", count: 5 })], { p: "reject" }), null);
  assert.equal(Analysis.computeEnforcementImpact([], ipol({ p: "none" }), toIpRange), null);
});

test("computeEnforcementImpact: p=none → quarantine。配送された認証失敗メールを送信元の性質で 3 分類する", () => {
  const im = impact([
    irec({ ip: "192.0.2.1", count: 100, dkim: "pass", spf: "pass" }),                                                        // 正常
    irec({ ip: "192.0.2.2", count: 7, dkimResults: [{ domain: "example.com", selector: "old", result: "fail" }] }),           // 同じ範囲に成功実績 → known
    irec({ ip: "198.51.100.5", count: 4, spfResults: [{ domain: "bounce.vendor.example", scope: "mfrom", result: "pass" }] }), // 別ドメインで pass → unaligned
    irec({ ip: "203.0.113.9", count: 9, spfResults: [{ domain: "example.com", scope: "mfrom", result: "fail" }] }),           // 認証なし → unauth
    irec({ ip: "203.0.113.200", count: 2 }),
    irec({ ip: "203.0.113.10", count: 3, disp: "quarantine" }),                                                              // 既に隔離 → 変化なし
    irec({ ip: "198.51.100.77", count: 6, reasons: [{ type: "forwarded", comment: "" }] }),                                  // 受信側が上書き → exempt
    irec({ ip: "198.51.100.78", count: 1, reasons: [{ type: "local_policy", comment: "arc=pass" }] })
  ], { p: "none" });
  assert.equal(im.scopes.length, 1);
  const s = im.scopes[0];
  assert.deepEqual([s.scope, s.via, s.declared, s.from, s.to], ["all", "p", "none", "none", "quarantine"]);
  assert.equal(s.count, 132);
  assert.equal(s.failCount, 32);
  assert.deepEqual(s.known, { count: 7, delivered: 7, quarantined: 0, sourceCount: 1,
    sources: [{ range: "192.0.2.xxx", count: 7, dkim: [{ domain: "example.com", result: "fail" }], spf: [] }] });
  assert.equal(s.unaligned.count, 4);
  assert.deepEqual(s.unaligned.sources[0].spf, [{ domain: "bounce.vendor.example", result: "pass" }]);
  assert.equal(s.unauth.count, 11);
  assert.equal(s.unauth.sourceCount, 1); // 203.0.113.9 と .200 は同じ /24
  assert.deepEqual(s.exempt, { count: 7, reasons: [{ type: "forwarded", count: 6 }, { type: "local_policy", count: 1 }] });
  assert.equal(s.verdict, "fix");
  assert.equal(im.totalCount, 132);
  assert.equal(im.lowData, false);
});

test("computeEnforcementImpact: verdict — 既知送信元の失敗が無ければ review、未整合も無ければ ready", () => {
  const review = impact([
    irec({ ip: "192.0.2.1", count: 100, dkim: "pass" }),
    irec({ ip: "198.51.100.5", count: 4, dkimResults: [{ domain: "vendor.example", selector: "s", result: "pass" }] })
  ], { p: "none" });
  assert.equal(review.scopes[0].verdict, "review");
  const ready = impact([
    irec({ ip: "192.0.2.1", count: 100, dkim: "pass" }),
    irec({ ip: "203.0.113.9", count: 9 }),
    irec({ ip: "198.51.100.77", count: 6, reasons: [{ type: "mailing_list", comment: "" }] })
  ], { p: "none" });
  assert.equal(ready.scopes[0].verdict, "ready");
  assert.equal(ready.scopes[0].unauth.count, 9);
});

test("computeEnforcementImpact: quarantine → reject では隔離中のメールも対象 (拒否に変わる)", () => {
  const im = impact([
    irec({ ip: "192.0.2.1", count: 50, spf: "pass" }),
    irec({ ip: "203.0.113.9", count: 8, disp: "quarantine" }),
    irec({ ip: "203.0.113.9", count: 2, disp: "none" }),
    irec({ ip: "203.0.113.9", count: 5, disp: "reject" })
  ], { p: "quarantine" });
  const s = im.scopes[0];
  assert.deepEqual([s.via, s.from, s.to], ["p", "quarantine", "reject"]);
  assert.deepEqual([s.unauth.count, s.unauth.delivered, s.unauth.quarantined], [10, 2, 8]);
});

test("computeEnforcementImpact: テストモード (t=y) は t=n にする 1 段階として扱う", () => {
  const rej = impact([irec({ ip: "203.0.113.9", count: 8, disp: "quarantine" })], { p: "reject", testing: "y" });
  assert.deepEqual([rej.scopes[0].via, rej.scopes[0].declared, rej.scopes[0].from, rej.scopes[0].to], ["t", "reject", "quarantine", "reject"]);
  assert.equal(rej.scopes[0].unauth.quarantined, 8);
  const q = impact([irec({ ip: "203.0.113.9", count: 8 })], { p: "quarantine", testing: "y" });
  assert.deepEqual([q.scopes[0].via, q.scopes[0].from, q.scopes[0].to], ["t", "none", "quarantine"]);
  // p=none の t=y は影響しない
  assert.equal(impact([irec({ ip: "203.0.113.9", count: 8 })], { p: "none", testing: "y" }).scopes[0].via, "p");
});

test("computeEnforcementImpact: sp が p と異なればサブドメインを別スコープにする", () => {
  const records = [
    irec({ ip: "192.0.2.1", count: 50, dkim: "pass" }),
    irec({ ip: "203.0.113.9", count: 3, hf: "news.example.com" }),
    irec({ ip: "192.0.2.7", count: 2, hf: "NEWS.example.com" }),
    irec({ ip: "203.0.113.10", count: 4, hf: "notexample.com" })
  ];
  // p=reject, sp=none: 主ドメインは強化済みなのでサブドメインだけ
  const subOnly = impact(records, { p: "reject", sp: "none" });
  assert.deepEqual(subOnly.scopes.map(s => [s.scope, s.via, s.from, s.to]), [["subdomain", "sp", "none", "quarantine"]]);
  assert.equal(subOnly.scopes[0].count, 5);
  assert.equal(subOnly.scopes[0].unauth.count, 3);
  assert.equal(subOnly.scopes[0].known.count, 2);
  // p=none, sp=quarantine: 両方に余地がある
  const both = impact(records, { p: "none", sp: "quarantine" });
  assert.deepEqual(both.scopes.map(s => [s.scope, s.via, s.to]), [["domain", "p", "quarantine"], ["subdomain", "sp", "reject"]]);
  assert.equal(both.scopes[0].count, 54);
  // サブドメインのメールが無い場合は nodata
  const none = impact([irec({ ip: "192.0.2.1", count: 50, dkim: "pass" })], { p: "reject", sp: "quarantine" });
  assert.equal(none.scopes[0].verdict, "nodata");
});

test("computeEnforcementImpact: データが少ないと lowData、np が sp と違えば npDiffers", () => {
  assert.equal(impact([irec({ ip: "192.0.2.1", count: 5 })], { p: "none" }, 2).lowData, true);
  const short = Analysis.computeEnforcementImpact(
    [1, 2, 3].map(() => ireport([irec({ ip: "192.0.2.1", count: 5 })], { begin: 1700000000, end: 1700000000 + 2 * 86400 })), ipol({ p: "none" }), toIpRange);
  assert.equal(short.lowData, true);
  assert.equal(short.spanDays, 2);
  assert.equal(impact([irec({ ip: "192.0.2.1", count: 5 })], { p: "none", np: "reject" }).npDiffers, true);
  assert.equal(impact([irec({ ip: "192.0.2.1", count: 5 })], { p: "none" }).npDiffers, false);
});

test("computeEnforcementImpact: 送信元の一覧は件数順の上位 5 件、総数は sourceCount", () => {
  const records = [];
  for (let i = 1; i <= 8; i++) records.push(irec({ ip: `203.0.${i}.1`, count: i }));
  const s = impact(records, { p: "none" }).scopes[0];
  assert.equal(s.unauth.sourceCount, 8);
  assert.deepEqual(s.unauth.sources.map(x => x.count), [8, 7, 6, 5, 4]);
});

// =========================================================
// 送信元の履歴・新着レポートの要注意判定
// =========================================================
const T0 = Date.UTC(2026, 11, 1);
const DAY_MS = 86400000;
const sitem = (records, daysAfter = 0, domain = "example.com") => ({ time: T0 + daysAfter * DAY_MS, report: { dateRange: { begin: 0, end: 0 }, policy: { domain }, records } });

test("collectSenders / mergeSenderHistory: 初出は最小、最終確認は最大、成功実績は一度でもあれば 1", () => {
  const { seen } = Analysis.collectSenders([
    sitem([irec({ ip: "192.0.2.1", count: 1 })], 5),
    sitem([irec({ ip: "192.0.2.9", count: 1, dkim: "pass", dkimResults: [{ domain: "Example.com", selector: "s1", result: "pass" }, { domain: "bad.example", selector: "x", result: "fail" }] })], 2)
  ], toIpRange);
  assert.deepEqual(seen.get("r|example.com|192.0.2.xxx"), { f: T0 + 2 * DAY_MS, l: T0 + 5 * DAY_MS, p: 1 });
  assert.deepEqual(seen.get("d|example.com"), { f: T0 + 2 * DAY_MS, l: T0 + 5 * DAY_MS, p: 0 });
  // DKIM 署名は検証に成功したものだけ
  assert.ok(seen.has("s|example.com|example.com/s1"));
  assert.ok(![...seen.keys()].some(k => k.includes("bad.example")));

  const history = new Map([["r|example.com|192.0.2.xxx", { f: T0, l: T0 + 3 * DAY_MS, p: 0 }], ["d|example.com", { f: T0 + 2 * DAY_MS, l: T0 + 5 * DAY_MS, p: 0 }]]);
  const updates = Analysis.mergeSenderHistory(history, seen);
  assert.deepEqual(updates.find(u => u.k === "r|example.com|192.0.2.xxx"), { k: "r|example.com|192.0.2.xxx", f: T0, l: T0 + 5 * DAY_MS, p: 1 });
  assert.equal(updates.find(u => u.k === "d|example.com"), undefined, "変化のないエントリは書き戻さない");
});

test("collectSenders: メール日時が不明ならレポートの集計期間の終端を使う", () => {
  const { seen } = Analysis.collectSenders([{ time: 0, report: { dateRange: { begin: 1700000000, end: 1700086400 }, policy: { domain: "example.com" }, records: [] } }], toIpRange);
  assert.equal(seen.get("d|example.com").f, 1700086400000);
});

test("computeNewSenders: 新しい DKIM 署名 (検証成功) も検出する", () => {
  const sig = (sel) => [{ domain: "example.com", selector: sel, result: "pass" }];
  const byDomain = Analysis.computeNewSenders({
    current: [sitem([irec({ ip: "192.0.2.1", count: 5, dkim: "pass", dkimResults: sig("s1") }), irec({ ip: "192.0.2.2", count: 5, dkim: "pass", dkimResults: sig("s2") })], 20)],
    previous: [sitem([irec({ ip: "192.0.2.1", count: 5, dkim: "pass", dkimResults: sig("s1") })], 0)],
    history: new Map(), newSince: T0 + 10 * DAY_MS, toIpRange
  });
  const d = byDomain.get("example.com");
  assert.deepEqual(d.dkim, [{ key: "example.com/s2", firstSeen: T0 + 20 * DAY_MS }]);
  assert.deepEqual(d.ranges, []);
});

test("rangeRowCovers: マージ後の行 (/16, IPv6 /32) が配下の範囲を含む", () => {
  assert.ok(Analysis.rangeRowCovers("192.0.2.xxx", "192.0.2.xxx"));
  assert.ok(!Analysis.rangeRowCovers("192.0.2.xxx", "192.0.3.xxx"));
  assert.ok(Analysis.rangeRowCovers("192.0.xxx.xxx", "192.0.3.xxx"));
  assert.ok(!Analysis.rangeRowCovers("192.0.xxx.xxx", "192.1.3.xxx"));
  assert.ok(!Analysis.rangeRowCovers("19.0.xxx.xxx", "192.0.3.xxx"));
  assert.ok(Analysis.rangeRowCovers("2001:db8:xxxx:...", "2001:db8:85a3:xxxx:..."));
  assert.ok(!Analysis.rangeRowCovers("2001:db8:xxxx:...", "2001:db9:85a3:xxxx:..."));
  assert.ok(Analysis.rangeRowCovers("2001:db8:85a3:xxxx:...", "2001:db8:85a3:xxxx:..."));
});

test("evaluateAttention: 認証成功実績のない送信元から配送された認証失敗メールだけを数える", () => {
  const history = new Map([
    ["d|example.com", { f: T0 - 30 * DAY_MS, l: T0, p: 0 }],
    ["r|example.com|192.0.2.xxx", { f: T0 - 30 * DAY_MS, l: T0, p: 1 }],      // 既知の正規送信元
    ["r|example.com|203.0.113.xxx", { f: T0 - 30 * DAY_MS, l: T0, p: 0 }]     // 既知の未認証送信元
  ]);
  const a = Analysis.evaluateAttention([sitem([
    irec({ ip: "192.0.2.5", count: 4 }),                      // 正規送信元の失敗 → 対象外
    irec({ ip: "203.0.113.7", count: 3 }),                    // 既知の脅威
    irec({ ip: "198.51.100.1", count: 2 }),                   // 新規の脅威
    irec({ ip: "198.51.101.1", count: 9, disp: "reject" }),   // ブロック済み → 対象外
    irec({ ip: "198.51.102.1", count: 1 }),
    irec({ ip: "198.51.102.2", count: 6, spf: "pass" })       // 同じレポート内で成功実績 → 対象外
  ], 1)], history, toIpRange);
  assert.deepEqual(a, [{ domain: "example.com", messages: 5, sources: ["203.0.113.xxx", "198.51.100.xxx"], newSources: ["198.51.100.xxx"] }]);
});

test("evaluateAttention: 基準データが 7 日分に満たないドメインでは「新規」と言わない。問題が無ければ空", () => {
  const young = new Map([["d|example.com", { f: T0 - 2 * DAY_MS, l: T0, p: 0 }]]);
  const a = Analysis.evaluateAttention([sitem([irec({ ip: "198.51.100.1", count: 2 })], 1)], young, toIpRange);
  assert.deepEqual(a, [{ domain: "example.com", messages: 2, sources: ["198.51.100.xxx"], newSources: [] }]);
  assert.deepEqual(Analysis.evaluateAttention([sitem([irec({ ip: "198.51.100.1", count: 2 })], 1)], new Map(), toIpRange)[0].newSources, []);
  assert.deepEqual(Analysis.evaluateAttention([sitem([irec({ ip: "192.0.2.1", count: 2, dkim: "pass" }), irec({ ip: "203.0.113.1", count: 2, disp: "quarantine" })], 1)], new Map(), toIpRange), []);
});
