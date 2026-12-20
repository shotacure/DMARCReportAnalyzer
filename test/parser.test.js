// ar_parser.js に対するユニットテスト。
// 集計ロジックは DOM 不要。parse() は末尾の簡易 DOMParser (テスト専用) で検証する。
// node --test で実行。
"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const ArParser = require("../parser/ar_parser.js");

// --- テスト用のレコード/レポート生成ヘルパー ---
const rec = (o) => ({
  sourceIp: o.ip,
  count: o.count,
  headerFrom: o.hf || "example.com",
  envelopeFrom: o.ef || "",
  envelopeTo: "",
  disposition: o.disp || "none",
  dkimPolicyResult: o.dkim || "fail",
  spfPolicyResult: o.spf || "fail",
  reasons: o.reasons || [],
  dkimResults: o.dkimResults || [],
  spfResults: o.spfResults || []
});

const makeReport = (org, domain, records, opts = {}) => ({
  reportKey: `${org}!${domain}!${opts.id || "r"}`,
  reportId: opts.id || "r",
  reporter: { orgName: org, email: "a@b.c", extraContactInfo: "" },
  dateRange: { begin: opts.begin || 1700000000, end: opts.end || 1700086400 },
  metadataErrors: [],
  policy: { domain, adkim: "r", aspf: "r", p: "none", sp: "none", pct: 100, fo: "0", np: "", testing: "", discoveryMethod: "" },
  records,
  summary: ArParser.computeSummary(records, domain),
  warnings: []
});

test("computeSummary: DMARC pass は DKIM か SPF の OR、配送成否を正しく分離", () => {
  const records = [
    rec({ ip: "1.1.1.1", count: 10, dkim: "pass", spf: "pass", disp: "none" }), // full pass, delivered
    rec({ ip: "2.2.2.2", count: 5, dkim: "fail", spf: "pass", disp: "none" }),  // spf only, delivered
    rec({ ip: "3.3.3.3", count: 3, dkim: "fail", spf: "fail", disp: "none" }),  // delivered fail
    rec({ ip: "4.4.4.4", count: 2, dkim: "fail", spf: "fail", disp: "reject" }) // blocked
  ];
  const s = ArParser.computeSummary(records, "example.com");
  assert.equal(s.totalCount, 20);
  assert.equal(s.passCount, 10);            // DKIM+SPF 両方
  assert.equal(s.dkimPassCount, 10);
  assert.equal(s.spfPassCount, 15);
  assert.equal(s.deliveredPassCount, 15);   // 配送 & DMARC pass
  assert.equal(s.deliveredFailCount, 3);    // 配送 & DMARC fail
  assert.equal(s.rejectCount, 2);
  assert.equal(s.quarantineCount, 0);
  assert.equal(s.noneCount, 18);
  assert.equal(s.uniqueSourceIps, 4);
});

test("aggregateSummaries: 生レコードから再集計し、上位N件の二重トランケーションで欠落しない", () => {
  // 40 個の異なる /16 送信元 (各 count=1)。
  // 1 レポートあたり topSourceIps は 20 件、topIpRanges は 30 件に切り詰められるが、
  // 集約の uniqueSourceIps / uniqueIpRanges は完全な 40 でなければならない。
  const records = [];
  for (let i = 0; i < 40; i++) {
    records.push(rec({ ip: `10.${i}.0.1`, count: 1, dkim: "pass", spf: "pass", disp: "none" }));
  }
  const report = makeReport("Org", "example.com", records);

  // 前提: per-report の表示用リストは切り詰められている
  assert.equal(report.summary.topSourceIps.length, 20);
  assert.ok(report.summary.topIpRanges.length <= 30);

  const agg = ArParser.aggregateSummaries([report]);
  assert.equal(agg.totalCount, 40);
  assert.equal(agg.uniqueSourceIps, 40, "全送信元 IP が正確に数えられる");
  assert.equal(agg.uniqueIpRanges, 40, "全 IP 範囲が正確に数えられる");
});

test("aggregateSummaries: 複数レポートにまたがる低ボリューム送信元を取りこぼさない", () => {
  // 各レポートで高ボリュームのフィラーに埋もれる稀少 IP "9.9.9.9" を 2 レポートに 1 件ずつ配置。
  const build = (id, fillerBase) => {
    const records = [rec({ ip: "9.9.9.9", count: 1, dkim: "fail", spf: "fail", disp: "none" })];
    for (let i = 0; i < 35; i++) records.push(rec({ ip: `${fillerBase}.${i}.0.5`, count: 50, dkim: "pass", spf: "pass", disp: "none" }));
    return makeReport("Org", "example.com", records, { id });
  };
  const agg = ArParser.aggregateSummaries([build("a", "11"), build("b", "12")]);
  // 稀少 IP も含め全ユニーク送信元が数えられる (9.9.9.9 + 70 フィラー = 71)
  assert.equal(agg.uniqueSourceIps, 71);
});

test("sanitizeXml: BOM 除去・diskim 修正・裸の & エスケープ・制御文字除去", () => {
  const dirty = "﻿<feedback><x>a & b</x><diskim>d</diskim>\x07</feedback>";
  const clean = ArParser.sanitizeXml(dirty);
  assert.ok(!clean.startsWith("﻿"), "BOM が除去される");
  assert.ok(clean.includes("a &amp; b"), "裸の & が &amp; になる");
  assert.ok(clean.includes("<dkim>d</dkim>"), "diskim タグが dkim に修正される");
  assert.ok(!clean.includes("\x07"), "制御文字が除去される");
  // 既存の正しいエンティティは二重エスケープしない
  assert.equal(ArParser.sanitizeXml("<x>a &amp; b &#10; &#x41;</x>"), "<x>a &amp; b &#10; &#x41;</x>");
});

// =========================================================
// parse(): policy_published の pct / testing / discovery_method
// Node には DOMParser が無いため、parse() が使う範囲だけを実装した簡易版を差し込む。
//   - 要素型セレクタ ("a" / "a > b") は Gecko と同じく名前空間に関係なくローカル名で一致
//   - namespaceURI は xmlns / xmlns:prefix から解決
// 実ブラウザでの挙動そのものは Thunderbird 上で確認する (ここでは parse() の分岐を検証)。
// =========================================================
class MiniElement {
  constructor(name, attrs, parent) {
    this.nodeName = name;
    this.attrs = attrs;
    this.parent = parent;
    this.children = [];
    this.text = "";
    const i = name.indexOf(":");
    this.prefix = i < 0 ? "" : name.slice(0, i);
    this.localName = i < 0 ? name : name.slice(i + 1);
  }
  get namespaceURI() {
    const attr = this.prefix ? `xmlns:${this.prefix}` : "xmlns";
    for (let el = this; el; el = el.parent) {
      if (el.attrs && attr in el.attrs) return el.attrs[attr] || null;
    }
    return null;
  }
  get textContent() { return this.text + this.children.map(c => c.textContent).join(""); }
  querySelectorAll(selector) {
    const chain = selector.split(">").map(s => s.trim());
    const last = chain[chain.length - 1];
    const out = [];
    const walk = (el) => {
      for (const c of el.children) {
        if (c.localName === last) {
          // 子結合子: 祖先方向に順にたどって一致を確認
          let ok = true, cur = c;
          for (let i = chain.length - 2; i >= 0 && ok; i--) {
            cur = cur.parent;
            ok = !!cur && cur.localName === chain[i];
          }
          if (ok) out.push(c);
        }
        walk(c);
      }
    };
    walk(this);
    return out;
  }
  querySelector(selector) { return this.querySelectorAll(selector)[0] || null; }
}

class MiniDOMParser {
  parseFromString(xml) {
    const doc = new MiniElement("#document", {}, null);
    let cur = doc;
    const re = /<\?[\s\S]*?\?>|<!--[\s\S]*?-->|<\/([^\s>]+)\s*>|<([^\s>\/]+)((?:\s+[^\s=>\/]+\s*=\s*(?:"[^"]*"|'[^']*'))*)\s*(\/?)>|([^<]+)/g;
    const decode = (t) => t.replace(/&lt;/g, "<").replace(/&gt;/g, ">").replace(/&quot;/g, '"').replace(/&amp;/g, "&");
    let m;
    while ((m = re.exec(xml))) {
      if (m[1]) { cur = cur.parent; }
      else if (m[2]) {
        const attrs = {};
        for (const a of m[3].matchAll(/([^\s=]+)\s*=\s*(?:"([^"]*)"|'([^']*)')/g)) attrs[a[1]] = decode(a[2] ?? a[3]);
        const el = new MiniElement(m[2], attrs, cur);
        cur.children.push(el);
        if (!m[4]) cur = el;
      } else if (m[5]) { cur.text += decode(m[5]); }
    }
    return doc;
  }
}
global.DOMParser = MiniDOMParser;

// RFC 7489 形式 (名前空間なし)。policyXml に policy_published の中身を渡す
const legacyXml = (policyXml) => `<?xml version="1.0" encoding="UTF-8"?>
<feedback>
  <report_metadata>
    <org_name>Legacy Reporter</org_name><email>r@example.net</email><report_id>legacy-1</report_id>
    <date_range><begin>1700000000</begin><end>1700086400</end></date_range>
  </report_metadata>
  <policy_published><domain>example.com</domain><adkim>s</adkim><aspf>s</aspf><p>reject</p><sp>reject</sp>${policyXml}</policy_published>
  <record>
    <row><source_ip>192.0.2.1</source_ip><count>3</count>
      <policy_evaluated><disposition>none</disposition><dkim>pass</dkim><spf>pass</spf></policy_evaluated></row>
    <identifiers><header_from>example.com</header_from></identifiers>
    <auth_results><dkim><domain>example.com</domain><selector>s1</selector><result>pass</result></dkim>
      <spf><domain>example.com</domain><result>pass</result></spf></auth_results>
  </record>
</feedback>`;

// RFC 9990 形式 (Appendix B のサンプルに準拠)。open は <feedback> の開始タグ、pfx は要素の接頭辞
const rfc9990Xml = (policyXml, open = '<feedback xmlns="urn:ietf:params:xml:ns:dmarc-2.0">', pfx = "") => {
  const body = `
  <version>1.0</version>
  <report_metadata>
    <org_name>Sample Reporter</org_name><email>report_sender@example-reporter.com</email>
    <report_id>3v98abbp8ya9n3va8yr8oa3ya</report_id>
    <date_range><begin>302832000</begin><end>302918399</end></date_range>
    <generator>Example DMARC Aggregate Reporter v1.2</generator>
  </report_metadata>
  <policy_published><domain>example.com</domain><p>quarantine</p><sp>none</sp><np>none</np>${policyXml}</policy_published>
  <record>
    <row><source_ip>192.0.2.123</source_ip><count>123</count>
      <policy_evaluated><disposition>pass</disposition><dkim>pass</dkim><spf>fail</spf></policy_evaluated></row>
    <identifiers><envelope_from>example.com</envelope_from><header_from>example.com</header_from></identifiers>
    <auth_results><dkim><domain>example.com</domain><result>pass</result><selector>abc123</selector></dkim>
      <spf><domain>example.com</domain><result>fail</result></spf></auth_results>
  </record>
`;
  // 接頭辞付きの場合は全要素に接頭辞を付ける
  const prefixed = pfx ? body.replace(/<(\/?)([a-z_]+)>/g, `<$1${pfx}:$2>`) : body;
  return `<?xml version="1.0" encoding="UTF-8"?>\n${open}${prefixed}</${pfx ? pfx + ":" : ""}feedback>`;
};

test("parse (RFC 7489 形式): pct は記載値をそのまま持ち、未記載は null (100 で埋めない)", () => {
  assert.equal(ArParser.parse(legacyXml("<pct>100</pct>")).policy.pct, 100);
  assert.equal(ArParser.parse(legacyXml("<pct>50</pct>")).policy.pct, 50);
  assert.equal(ArParser.parse(legacyXml("<pct>0</pct>")).policy.pct, 0);
  assert.equal(ArParser.parse(legacyXml("")).policy.pct, null);
  assert.equal(ArParser.parse(legacyXml("<pct></pct>")).policy.pct, null);
});

test("parse (RFC 7489 形式): testing は不明 (\"\")、従来の項目はそのまま読める", () => {
  const r = ArParser.parse(legacyXml("<pct>100</pct><fo>1</fo>"));
  assert.equal(r.policy.testing, "");
  assert.equal(r.policy.discoveryMethod, "");
  assert.deepEqual(
    { domain: r.policy.domain, p: r.policy.p, sp: r.policy.sp, adkim: r.policy.adkim, aspf: r.policy.aspf, fo: r.policy.fo, np: r.policy.np },
    { domain: "example.com", p: "reject", sp: "reject", adkim: "s", aspf: "s", fo: "1", np: "" });
  assert.equal(r.summary.totalCount, 3);
  assert.equal(r.warnings.length, 0);
});

test("parse (RFC 7489 形式): 旧形式でも <testing> があれば読む", () => {
  assert.equal(ArParser.parse(legacyXml("<testing>y</testing>")).policy.testing, "y");
});

test("parse (RFC 9990 形式): 名前空間付きレポートを読める (testing / discovery_method / np、pct は null)", () => {
  const r = ArParser.parse(rfc9990Xml("<testing>y</testing><discovery_method>treewalk</discovery_method>"));
  assert.equal(r.reporter.orgName, "Sample Reporter");
  assert.equal(r.reportId, "3v98abbp8ya9n3va8yr8oa3ya");
  assert.deepEqual(r.dateRange, { begin: 302832000, end: 302918399 });
  assert.deepEqual(r.policy, {
    domain: "example.com", adkim: "r", aspf: "r", p: "quarantine", sp: "none",
    pct: null, fo: "0", np: "none", testing: "y", discoveryMethod: "treewalk"
  });
  assert.equal(r.records.length, 1);
  assert.equal(r.records[0].headerFrom, "example.com");
  assert.equal(r.records[0].dkimResults[0].selector, "abc123");
  // RFC 9990 の disposition "pass" は配送扱い
  assert.equal(r.summary.totalCount, 123);
  assert.equal(r.summary.deliveredPassCount, 123);
  assert.equal(r.warnings.length, 0);
});

test("parse (RFC 9990 形式): testing は n を読み、省略時も既定値 n になる", () => {
  assert.equal(ArParser.parse(rfc9990Xml("<testing>n</testing>")).policy.testing, "n");
  assert.equal(ArParser.parse(rfc9990Xml("")).policy.testing, "n");
  assert.equal(ArParser.parse(rfc9990Xml("<testing>maybe</testing>")).policy.testing, "n");
});

test("parse (RFC 9990 形式): 接頭辞付きの名前空間宣言でも読める", () => {
  const r = ArParser.parse(rfc9990Xml("", '<d:feedback xmlns:d="urn:ietf:params:xml:ns:dmarc-2.0">', "d"));
  assert.equal(r.policy.domain, "example.com");
  assert.equal(r.policy.p, "quarantine");
  assert.equal(r.policy.testing, "n");
  assert.equal(r.summary.totalCount, 123);
});
