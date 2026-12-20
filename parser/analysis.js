// DMARCReportAnalyzer - parser/analysis.js
// 純粋な分析ロジック (送信元分類・ポリシー助言・ドメイン別ポリシーの決定と表示文字列・
// ポリシー強化の影響予測・新規送信元の検出・新着レポートの要注意判定)。
// 表示やローカライズには依存せず、tag 文字列やメッセージキーのみを返す。
// ブラウザ (dashboard) と Node (テスト) の両方から読み込める。

const Analysis = (() => {
  "use strict";

  // =========================================================
  // IP 範囲の自動分類タグを算出 (ローカライズ前の tag 文字列を返す)
  //   legitimate    … DMARC 認証成功実績あり、未認証配送なし
  //   misconfigured … 認証成功実績はあるが未認証配送も混在 (設定不備)
  //   blocked       … 認証成功実績ゼロ、すべて reject/quarantine
  //   threat        … 認証成功実績ゼロなのに一部が配送された (最も危険)
  //   unknown       … 判定不能 (件数ゼロ)
  // =========================================================
  const classifyIpRangeTag = (e) => {
    const dp = e.dmarcPass || 0;          // DMARC pass (DKIM か SPF) の実績
    const count = e.count || 0;
    const deliveredFail = e.deliveredFail || 0;

    // 認証に一度も成功していない送信元
    if (dp === 0) {
      if (count === 0) return "unknown";
      if (deliveredFail > 0) return "threat";  // 未認証なのに素通り
      return "blocked";                        // すべてブロック済み
    }

    // dp > 0: 過去に DMARC 認証成功の実績がある (DKIM 秘密鍵がなければ pass 不可)
    if (dp === count && deliveredFail === 0) return "legitimate"; // 全て正常配送
    // 認証成功実績がありながら未認証のまま配送されたメールも存在する
    // → 正規鍵を持つ送信元の設定不備、または過去の設定ミスの履歴
    if (deliveredFail > 0) return "misconfigured";
    // 認証成功 + 残りはブロック済み (未認証配送なし) → 正規送信元
    return "legitimate";
  };

  // =========================================================
  // 公開ポリシーの強度ランク (none < quarantine < reject)
  // =========================================================
  const policyRank = (d) => d === "reject" ? 3 : d === "quarantine" ? 2 : 1;

  // =========================================================
  // テストモード (RFC 9989 の t=y) を加味した「実際に求められる扱い」を返す。
  // t=y のとき、受信側は宣言されたポリシーより 1 段階弱い扱いを求められる
  // (reject → quarantine, quarantine → none)。p=none には影響しない。
  // =========================================================
  const appliedPolicy = (p, testing) => {
    const declared = p || "none";
    if (testing !== "y") return declared;
    if (declared === "reject") return "quarantine";
    if (declared === "quarantine") return "none";
    return declared;
  };

  // pct が報告されていて 100 未満か (RFC 7489 の部分適用。pct 未記載は false)
  const hasPartialPct = (policy) =>
    policy.pct !== null && policy.pct !== undefined && policy.pct !== "" && Number(policy.pct) < 100;

  // =========================================================
  // ドメインの代表ポリシーを決定する。
  // 基本は最新レポートの policy_published。ただしレポーターによって報告する項目が異なる:
  //   np      … 省略するレポーターが多い
  //   testing … RFC 9990 形式のレポートにしか無い (旧形式は "" = 不明)
  //   pct     … RFC 7489 形式のレポートにしか無い (新形式は null = 未記載)
  // 最新レポートに値が無い項目は、その項目を報告している中で最も新しいレポートの値で補う。
  // =========================================================
  const resolveDomainPolicy = (reports) => {
    if (!reports || reports.length === 0) return null;
    const newer = (a, b) => a.dateRange.end > b.dateRange.end ? a : b;
    const latestWith = (has) => {
      const hit = reports.filter(r => has(r.policy));
      return hit.length ? hit.reduce(newer).policy : null;
    };
    const hasNp = (pol) => !!pol.np;
    const hasTesting = (pol) => pol.testing === "y" || pol.testing === "n";
    const hasPct = (pol) => pol.pct !== null && pol.pct !== undefined;

    const policy = { ...reports.reduce(newer).policy };
    if (!hasNp(policy)) { const src = latestWith(hasNp); if (src) policy.np = src.np; }
    if (!hasTesting(policy)) { const src = latestWith(hasTesting); if (src) policy.testing = src.testing; }
    if (!hasPct(policy)) { const src = latestWith(hasPct); if (src) policy.pct = src.pct; }
    return policy;
  };

  // =========================================================
  // ドメイン見出しに出すポリシー文字列 (DNS レコード風)。
  // pct はレポートに記載があったときだけ、t は t=y のときだけ表示する。
  // =========================================================
  const formatPolicyLine = (pol) => {
    const parts = [`p=${pol.p}`, `sp=${pol.sp}`, `adkim=${pol.adkim}`, `aspf=${pol.aspf}`];
    if (pol.pct !== null && pol.pct !== undefined && pol.pct !== "") parts.push(`pct=${pol.pct}`);
    if (pol.testing === "y") parts.push("t=y");
    if (pol.np) parts.push(`np=${pol.np}`);
    if (pol.fo && pol.fo !== "0") parts.push(`fo=${pol.fo}`);
    return parts.join(" ");
  };

  // =========================================================
  // ポリシー推奨アドバイスを算出
  // 返り値: [{ level, key, args?, alignParts? }]
  //   level     … "danger" | "warn" | "ok" (表示色)
  //   key       … i18n メッセージキー
  //   args      … "#1","#2"… を順に置換する値の配列 (任意)
  //   alignParts… advicePRejectClean に付与するアライメント注記 (任意)
  // =========================================================
  const computePolicyAdvice = (agg, policy) => {
    const advices = [];
    const p = policy.p || "none";
    const deliveredFail = Number(agg.deliveredFailCount) || 0;
    const rejectCount = Number(agg.rejectCount) || 0;

    // テストモード (t=y): 宣言より 1 段階弱い扱いになる。p=none には影響しない。
    const applied = appliedPolicy(p, policy.testing);
    const testing = applied !== p;
    // pct < 100 (旧仕様の部分適用)
    const partialPct = hasPartialPct(policy);

    // --- 主ポリシー p= ---
    if (p === "none") {
      advices.push({ level: "danger", key: "advicePNone" });
    } else if (testing) {
      // t=y の間は「reject へ移行可能」「完全に保護されている」とは言えないため、
      // p=quarantine / p=reject の通常の助言の代わりにテストモードの助言を出す。
      // 実質 none になる場合 (p=quarantine) は p=none と同じ danger 扱い。
      advices.push({ level: applied === "none" ? "danger" : "warn", key: "adviceTestingMode", args: [p, applied] });
    } else if (p === "quarantine") {
      advices.push({ level: "warn", key: deliveredFail === 0 ? "advicePQuarantine" : "advicePQuarantineWithFail" });
    } else if (p === "reject" && deliveredFail === 0 && rejectCount === 0 && !partialPct) {
      // pct < 100 の間は旧仕様の受信側が一部にしか適用しないため「完全に保護」とは言わない
      const dkimOnly = (Number(agg.dkimPassCount) || 0) - (Number(agg.passCount) || 0);
      const spfOnly = (Number(agg.spfPassCount) || 0) - (Number(agg.passCount) || 0);
      const alignParts = [];
      if (dkimOnly > 0) alignParts.push("SPF");
      if (spfOnly > 0) alignParts.push("DKIM");
      advices.push({ level: "ok", key: "advicePRejectClean", alignParts });
    }

    // --- サブドメインポリシー sp=: 主ポリシーより弱いとサブドメインが手薄 ---
    const sp = policy.sp || p;
    if (p !== "none" && policyRank(sp) < policyRank(p)) {
      advices.push({ level: sp === "none" ? "danger" : "warn", key: "adviceSpWeak", args: [sp, p] });
    }

    // --- アライメント adkim / aspf=relaxed ---
    if (policy.adkim === "r") advices.push({ level: "warn", key: "adviceAdkimRelaxed" });
    if (policy.aspf === "r") advices.push({ level: "warn", key: "adviceAspfRelaxed" });

    // --- 存在しないサブドメインのポリシー np= (RFC 9091 / RFC 9989) ---
    // np 未指定時、存在しないサブドメインには sp が (sp も無ければ p が) 適用される。
    // そのため実効ポリシー (np → sp → p) が既に reject なら np=reject は冗長で、
    // 助言するのは sp が reject より弱く np も無い場合のみ。
    if (p === "reject" && !policy.np && sp !== "reject") {
      advices.push({ level: "warn", key: "adviceNpMissing" });
    }

    // --- pct < 100: RFC 9989 で廃止されたタグが残っている ---
    // 新仕様の受信側は pct を無視して全メールに適用し、旧仕様の受信側は一部にしか
    // 適用しないため、挙動が受信側ごとに割れる。pct の削除 (試験運用なら t=y) を勧める。
    // pct 未記載 (RFC 9990 形式のレポート) や pct=100 では助言しない。
    if (partialPct) advices.push({ level: "warn", key: "advicePctObsolete", args: [Number(policy.pct)] });

    // 失敗レポート fo= は助言しない。policy_published の <fo> は省略するレポーターが
    // 多く、省略と fo=0 を区別できないため誤検知になる。加えて ruf= 自体が
    // 送られてくること自体が稀で、fo=1 を勧める実益がほとんどない。

    return advices;
  };

  // =========================================================
  // ポリシー強化の影響予測 (「1 段階強くしたら何が止まるか」)
  //
  // 対象: 実際に求められる扱い (appliedPolicy) がまだ reject に達していないドメイン。
  //   p=none → quarantine / quarantine → reject / t=y → t=n の 1 段階を想定し、
  //   「DMARC 認証に失敗していて、現在の処分が強化後の処分より弱いメール」を数える。
  //
  // そのメールを送信元の性質で 3 つに分ける (上から順に判定):
  //   known     … 同じ IP 範囲から DMARC 認証に成功した実績がある
  //                = 正規送信元の設定不備。巻き添えになるので最初に直すべきもの
  //   unaligned … 範囲としては成功実績が無いが、別ドメインとしては DKIM か SPF が pass
  //                = DKIM 未設定の外部サービスや転送の可能性。要確認
  //   unauth    … 有効な認証がひとつも無い = なりすましの可能性が高い。止まるのが利益
  // 受信側が forwarded / mailing_list / local_policy 等の理由で既にポリシーを
  // 上書きしているメール (exempt) は、強化後も配送され続ける見込みとして別に数える。
  //
  // sp が p と異なる場合はサブドメイン (header_from がポリシードメインの配下) を
  // 別スコープとして扱う。np (存在しないサブドメイン) はレポートから実在/非実在を
  // 区別できないため、分離せず注記フラグ (npDiffers) だけ返す。
  //
  // 返り値: null (強化の余地なし) または
  //   { totalCount, reportCount, spanDays, lowData, npDiffers, scopes: [scope…] }
  //   scope = { scope: "all"|"domain"|"subdomain", via: "p"|"sp"|"t", declared, from, to,
  //             count, failCount, known, unaligned, unauth, exempt, verdict }
  //   known/unaligned/unauth = { count, delivered, quarantined, sourceCount, sources: [上位 5 件] }
  //   verdict = "ready" | "review" | "fix" | "nodata"
  // =========================================================
  const EXEMPT_REASONS = ["forwarded", "trusted_forwarder", "mailing_list", "local_policy"];
  const IMPACT_SOURCE_LIMIT = 5;
  const IMPACT_AUTH_LIMIT = 3;

  // 現在の公開ポリシーから次の 1 段階を決める (強化の余地が無ければ null)
  const nextEnforcementStep = (declared, testing, tag) => {
    const d = declared || "none";
    const applied = appliedPolicy(d, testing);
    if (applied === "reject") return null;
    // テストモード中は t=n にするだけで宣言どおりの扱いになる
    if (applied !== d) return { via: "t", declared: d, from: applied, to: d };
    return { via: tag, declared: d, from: applied, to: applied === "none" ? "quarantine" : "reject" };
  };

  const newImpactBucket = () => ({ count: 0, delivered: 0, quarantined: 0, sources: new Map() });

  const addAuthResults = (map, results) => {
    for (const r of (results || [])) {
      if (!r.domain) continue;
      const domain = r.domain.toLowerCase();
      const result = r.result || "none";
      const key = `${domain}\n${result}`;
      const e = map.get(key);
      if (e) e.count += 1; else map.set(key, { domain, result, count: 1 });
    }
  };

  const finishImpactBucket = (b) => {
    const topAuth = (map) => [...map.values()].sort((x, y) => y.count - x.count).slice(0, IMPACT_AUTH_LIMIT)
      .map(({ domain, result }) => ({ domain, result }));
    const all = [...b.sources.values()].sort((x, y) => y.count - x.count);
    return {
      count: b.count, delivered: b.delivered, quarantined: b.quarantined,
      sourceCount: all.length,
      sources: all.slice(0, IMPACT_SOURCE_LIMIT).map(s => ({ range: s.range, count: s.count, dkim: topAuth(s.dkim), spf: topAuth(s.spf) }))
    };
  };

  const computeEnforcementImpact = (reports, policy, toIpRange) => {
    if (!reports || reports.length === 0 || !policy) return null;
    const p = policy.p || "none";
    const sp = policy.sp || p;
    const domain = (policy.domain || "").toLowerCase();
    const split = sp !== p;

    const steps = [];
    const main = nextEnforcementStep(p, policy.testing, "p");
    if (main) steps.push({ scope: split ? "domain" : "all", ...main });
    const sub = split ? nextEnforcementStep(sp, policy.testing, "sp") : null;
    if (sub) steps.push({ scope: "subdomain", ...sub });
    if (steps.length === 0) return null;

    const isSubdomain = (headerFrom) => {
      const hf = (headerFrom || "").toLowerCase();
      return !!domain && hf !== domain && hf.endsWith("." + domain);
    };
    const isPass = (rec) => rec.dkimPolicyResult === "pass" || rec.spfPolicyResult === "pass";

    // IP 範囲ごとの DMARC 認証成功実績 (期間内・スコープ問わず)
    const rangePass = new Set();
    let totalCount = 0, begin = Infinity, end = 0;
    for (const report of reports) {
      if (report.dateRange.begin > 0 && report.dateRange.begin < begin) begin = report.dateRange.begin;
      if (report.dateRange.end > end) end = report.dateRange.end;
      for (const rec of report.records) {
        totalCount += rec.count;
        if (isPass(rec)) rangePass.add(toIpRange(rec.sourceIp));
      }
    }

    const scopes = steps.map(step => ({
      ...step, count: 0, failCount: 0,
      known: newImpactBucket(), unaligned: newImpactBucket(), unauth: newImpactBucket(),
      exempt: { count: 0, reasons: new Map() }
    }));
    const scopeFor = (rec) => {
      if (!split) return scopes[0];
      const want = isSubdomain(rec.headerFrom) ? "subdomain" : "domain";
      return scopes.find(s => s.scope === want) || null;
    };

    for (const report of reports) {
      for (const rec of report.records) {
        const s = scopeFor(rec);
        if (!s) continue;
        s.count += rec.count;
        if (isPass(rec)) continue;
        s.failCount += rec.count;
        // 既に強化後と同等以上の処分を受けているメールは変化しない
        if (policyRank(rec.disposition) >= policyRank(s.to)) continue;

        const exemptReason = (rec.reasons || []).find(r => EXEMPT_REASONS.includes(r.type));
        if (exemptReason) {
          s.exempt.count += rec.count;
          s.exempt.reasons.set(exemptReason.type, (s.exempt.reasons.get(exemptReason.type) || 0) + rec.count);
          continue;
        }

        const range = toIpRange(rec.sourceIp);
        const otherAuthPass = (rec.dkimResults || []).some(d => d.result === "pass") ||
                              (rec.spfResults || []).some(d => d.result === "pass");
        const bucket = rangePass.has(range) ? s.known : otherAuthPass ? s.unaligned : s.unauth;
        bucket.count += rec.count;
        if (rec.disposition === "quarantine") bucket.quarantined += rec.count; else bucket.delivered += rec.count;
        let src = bucket.sources.get(range);
        if (!src) { src = { range, count: 0, dkim: new Map(), spf: new Map() }; bucket.sources.set(range, src); }
        src.count += rec.count;
        addAuthResults(src.dkim, rec.dkimResults);
        addAuthResults(src.spf, rec.spfResults);
      }
    }

    const spanDays = (begin !== Infinity && end > begin) ? Math.max(1, Math.round((end - begin) / 86400)) : 0;
    return {
      totalCount, reportCount: reports.length, spanDays,
      // 1 週間未満または 3 レポート未満では、たまにしか送らない送信元を見落としやすい
      lowData: spanDays < 7 || reports.length < 3,
      npDiffers: !!policy.np && policy.np !== sp,
      scopes: scopes.map(s => {
        const known = finishImpactBucket(s.known), unaligned = finishImpactBucket(s.unaligned), unauth = finishImpactBucket(s.unauth);
        const verdict = s.count === 0 ? "nodata" : known.count > 0 ? "fix" : unaligned.count > 0 ? "review" : "ready";
        return {
          scope: s.scope, via: s.via, declared: s.declared, from: s.from, to: s.to,
          count: s.count, failCount: s.failCount, known, unaligned, unauth,
          exempt: { count: s.exempt.count, reasons: [...s.exempt.reasons.entries()].sort((a, b) => b[1] - a[1]).map(([type, count]) => ({ type, count })) },
          verdict
        };
      })
    };
  };

  // =========================================================
  // 送信元の履歴 (初出日時) と新規送信元の検出
  //
  // 履歴は key → { f: 初出 (ms), l: 最終確認 (ms), p: DMARC 認証成功実績 (0/1) } の Map。
  //   d|<domain>                     … ドメインそのもの (基準データの有無の判定用)
  //   r|<domain>|<IP 範囲>           … 送信元 IP 範囲 (/24, IPv6 は /48)
  //   s|<domain>|<署名ドメイン>/<セレクタ> … 検証に成功した DKIM 署名
  // 日時はレポートメールの受信日時 (期間フィルタと同じ時計)。不明なら集計期間の終端。
  // =========================================================
  const senderTime = (item) => item.time || (item.report.dateRange.end || 0) * 1000;

  // items: [{ report, time }] → { history 形式の Map, ドメイン別の範囲統計 }
  const collectSenders = (items, toIpRange) => {
    const seen = new Map();
    const stats = new Map(); // 生のドメイン名 → Map(範囲 → 統計)
    const touch = (key, t, pass) => {
      const e = seen.get(key);
      if (!e) { seen.set(key, { f: t, l: t, p: pass ? 1 : 0 }); return; }
      if (t < e.f) e.f = t;
      if (t > e.l) e.l = t;
      if (pass) e.p = 1;
    };
    for (const item of items) {
      const report = item.report;
      const rawDomain = report.policy.domain || "";
      const domain = rawDomain.toLowerCase();
      const t = senderTime(item);
      touch(`d|${domain}`, t, false);
      if (!stats.has(rawDomain)) stats.set(rawDomain, new Map());
      const ranges = stats.get(rawDomain);
      for (const rec of report.records) {
        const range = toIpRange(rec.sourceIp);
        const pass = rec.dkimPolicyResult === "pass" || rec.spfPolicyResult === "pass";
        const delivered = rec.disposition !== "quarantine" && rec.disposition !== "reject";
        touch(`r|${domain}|${range}`, t, pass);
        let st = ranges.get(range);
        if (!st) { st = { key: range, count: 0, dmarcPass: 0, deliveredPass: 0, deliveredFail: 0, quarantine: 0, reject: 0 }; ranges.set(range, st); }
        st.count += rec.count;
        if (pass) st.dmarcPass += rec.count;
        if (delivered && pass) st.deliveredPass += rec.count;
        if (delivered && !pass) st.deliveredFail += rec.count;
        if (rec.disposition === "quarantine") st.quarantine += rec.count;
        if (rec.disposition === "reject") st.reject += rec.count;
        for (const dk of (rec.dkimResults || [])) {
          if (!dk.domain || dk.result !== "pass") continue;
          touch(`s|${domain}|${dk.domain.toLowerCase()}/${dk.selector || "(none)"}`, t, true);
        }
      }
    }
    return { seen, stats };
  };

  // 履歴に観測結果を取り込み、変更があったエントリだけを返す ([{ k, f, l, p }])
  const mergeSenderHistory = (history, seen) => {
    const updates = [];
    for (const [k, o] of seen) {
      const h = history.get(k);
      if (!h) { updates.push({ k, f: o.f, l: o.l, p: o.p }); continue; }
      const f = Math.min(h.f, o.f), l = Math.max(h.l, o.l), p = (h.p || o.p) ? 1 : 0;
      if (f !== h.f || l !== h.l || p !== (h.p ? 1 : 0)) updates.push({ k, f, l, p });
    }
    return updates;
  };

  // 新規送信元: 今期のレポートに現れ、初出が newSince 以降のもの。
  // 初出 = min(履歴, 今回スキャンした全レポート (前期を含む))。
  // ドメイン自体の初出が newSince より前でなければ「以前」と比べようがないため、
  // そのドメインは baseline: false として何も新規扱いしない (初回スキャンで全件が NEW になるのを防ぐ)。
  const NEW_SENDER_LIST_LIMIT = 200;
  const TAG_SEVERITY = { threat: 0, misconfigured: 1, blocked: 2, legitimate: 3, unknown: 4 };
  const computeNewSenders = ({ current, previous, history, newSince, toIpRange }) => {
    const cur = collectSenders(current, toIpRange);
    const all = collectSenders([...current, ...(previous || [])], toIpRange);
    const firstSeen = (key) => {
      const h = history ? history.get(key) : null;
      const o = all.seen.get(key);
      return Math.min(h ? h.f : Infinity, o ? o.f : Infinity);
    };
    const byDomain = new Map();
    for (const [rawDomain, ranges] of cur.stats) {
      const domain = rawDomain.toLowerCase();
      const baseline = firstSeen(`d|${domain}`) < newSince;
      const out = { baseline, ranges: [], counts: { threat: 0, misconfigured: 0, blocked: 0, legitimate: 0 }, dkim: [] };
      byDomain.set(rawDomain, out);
      if (!baseline) continue;
      for (const st of ranges.values()) {
        const f = firstSeen(`r|${domain}|${st.key}`);
        if (f < newSince) continue;
        const tag = classifyIpRangeTag(st);
        if (tag in out.counts) out.counts[tag]++;
        out.ranges.push({ ...st, tag, firstSeen: f });
      }
      out.ranges.sort((a, b) => (TAG_SEVERITY[a.tag] - TAG_SEVERITY[b.tag]) || (b.deliveredFail - a.deliveredFail) || (b.count - a.count));
      out.ranges = out.ranges.slice(0, NEW_SENDER_LIST_LIMIT);
      const prefix = `s|${domain}|`;
      for (const key of cur.seen.keys()) {
        if (!key.startsWith(prefix)) continue;
        const f = firstSeen(key);
        if (f >= newSince) out.dkim.push({ key: key.slice(prefix.length), firstSeen: f });
      }
      out.dkim.sort((a, b) => a.key < b.key ? -1 : a.key > b.key ? 1 : 0);
    }
    return byDomain;
  };

  // 表の行キー (適応的マージ後の "a.b.xxx.xxx" を含む) が /24 範囲を含むか
  const rangeRowCovers = (rowKey, range) => {
    if (rowKey === range) return true;
    if (rowKey.endsWith(".xxx.xxx")) return range.startsWith(rowKey.slice(0, -"xxx.xxx".length));
    // IPv6: マージ後は "p1:p2:xxxx:..."、マージ前は "p1:p2:p3:xxxx:..."
    if (rowKey.endsWith(":xxxx:...") && rowKey.split(":").length === 4) return range.startsWith(rowKey.slice(0, -"xxxx:...".length));
    return false;
  };

  // =========================================================
  // 新着レポートの要注意判定 (通知用)
  // 「DMARC 認証に一度も成功したことのない送信元から、認証失敗のまま配送されたメール」
  // をドメイン別に数える。成功実績は履歴 (p) と今回のレポートの両方で見る。
  // 新規送信元 = 履歴に無い範囲。ただしドメインの初出が 7 日以上前の場合のみ数える。
  // 返り値: [{ domain, messages, sources: [範囲…], newSources: [範囲…] }] (該当ドメインのみ)
  // =========================================================
  const ATTENTION_BASELINE_MS = 7 * 86400000;
  const evaluateAttention = (items, history, toIpRange) => {
    const out = [];
    const { seen, stats } = collectSenders(items, toIpRange);
    for (const [rawDomain, ranges] of stats) {
      const domain = rawDomain.toLowerCase();
      const dHist = history.get(`d|${domain}`);
      const dSeen = seen.get(`d|${domain}`);
      const baseline = !!dHist && !!dSeen && (dSeen.l - dHist.f) >= ATTENTION_BASELINE_MS;
      const entry = { domain: rawDomain, messages: 0, sources: [], newSources: [] };
      for (const st of ranges.values()) {
        if (st.deliveredFail === 0 || st.dmarcPass > 0) continue;
        const h = history.get(`r|${domain}|${st.key}`);
        if (h && h.p) continue;
        entry.messages += st.deliveredFail;
        entry.sources.push(st.key);
        if (baseline && !h) entry.newSources.push(st.key);
      }
      if (entry.messages > 0) out.push(entry);
    }
    return out;
  };

  return {
    classifyIpRangeTag, computePolicyAdvice, policyRank, appliedPolicy, resolveDomainPolicy, formatPolicyLine,
    computeEnforcementImpact, collectSenders, mergeSenderHistory, computeNewSenders, rangeRowCovers, evaluateAttention
  };
})();

// Node (テスト) 用エクスポート。ブラウザでは module が未定義のため無視される。
if (typeof module !== "undefined" && module.exports) module.exports = Analysis;
