// DMARCReportAnalyzer - parser/scan_core.js
// スキャンの純粋ロジック: メッセージ単位の解析結果キャッシュの形式と、
// メッセージ単位の結果からスキャン結果全体を組み立てる処理 (重複排除・今期/前期の分離・
// ドメイン別集計・影響予測・新規送信元)。
// Thunderbird の API にも保存先にも依存しないため、background と Node (テスト) の両方から読み込める。
// キャッシュから復元した結果と新規に解析した結果は、同じ assemble() を通るので必ず同じ結果になる。

const ScanCore = (() => {
  "use strict";

  const Ar = typeof ArParser !== "undefined" ? ArParser : require("./ar_parser.js");
  const Fr = typeof FrParser !== "undefined" ? FrParser : require("./fr_parser.js");
  const An = typeof Analysis !== "undefined" ? Analysis : require("./analysis.js");

  // キャッシュ形式の版。パーサーの出力や下記の pack 形式を変えたら必ず上げる。
  // 実際の無効化キーはこれに拡張機能のバージョンを加えたもの (background 側)。
  // リリースごとに 1 回フルスキャンになる代わりに、パーサー修正が古いキャッシュで隠れない。
  const CACHE_SCHEMA = 1;

  // 新規送信元とみなす期間の上限 (日)。選択期間がこれより長くても直近この日数だけを見る。
  const NEW_WINDOW_DAYS = 30;
  const DAY_MS = 24 * 60 * 60 * 1000;

  const timeOf = (date) => !date ? 0 : (typeof date === "number" ? date : date.getTime());

  // =========================================================
  // キャッシュキー: 種別 + Message-ID + Date
  // MailExtension の message.id はセッション限りの連番で、再起動やフォルダ修復で変わるため
  // 使えない。フォルダも含めない (別フォルダへ移動・改名してもキャッシュが生きる)。
  // Message-ID が無いメッセージは null を返し、キャッシュしない。
  // =========================================================
  const messageKey = (kind, msg) => {
    const mid = msg && msg.headerMessageId;
    if (!mid) return null;
    return `${kind}|${mid}|${timeOf(msg.date)}`;
  };

  // スキャン対象期間に入るか (日時不明のメッセージは対象に含める)
  const inPeriod = (msg, sinceMs) => !(sinceMs > 0 && msg.date && timeOf(msg.date) < sinceMs);

  // 新規送信元の判定に使う起点: 選択期間の開始。ただし NEW_WINDOW_DAYS より前には遡らない。
  const newSinceFor = (sinceMs, now) => Math.max(sinceMs || 0, now - NEW_WINDOW_DAYS * DAY_MS);

  // =========================================================
  // 集約レポートの pack / unpack
  // summary と warnings は records から再計算できるので保存しない (容量の大半を占める)。
  // unpack は parse() と同じ関数で再計算するため、parse() の戻り値と完全に一致する。
  // =========================================================
  const packReport = (r) => ({
    reportKey: r.reportKey, reportId: r.reportId, reporter: r.reporter, dateRange: r.dateRange,
    metadataErrors: r.metadataErrors, policy: r.policy, records: r.records
  });

  const unpackReport = (c) => {
    const report = {
      reportKey: c.reportKey, reportId: c.reportId, reporter: c.reporter, dateRange: c.dateRange,
      metadataErrors: c.metadataErrors, policy: c.policy, records: c.records,
      summary: Ar.computeSummary(c.records, c.policy.domain),
      warnings: []
    };
    report.warnings = Ar.validateReport(report);
    return report;
  };

  // =========================================================
  // メッセージ 1 通の処理結果 (outcome) ⇔ キャッシュ値
  //   集約:        { noAttachment, issues: [{ cat, … }], reports: [report…] } または { error }
  //   フォレンジック: { headers } または { error }
  // キャッシュするのは「問題なく読めた」メッセージだけ。添付なし・解凍失敗・解析失敗・
  // 例外は一時的な原因 (未ダウンロード等) の可能性があるので、毎回読み直す。
  // =========================================================
  const packAr = (outcome) => {
    if (!outcome || outcome.error || outcome.noAttachment) return null;
    if (outcome.issues.length > 0 || outcome.reports.length === 0) return null;
    return { reports: outcome.reports.map(packReport) };
  };
  const unpackAr = (value) => ({ noAttachment: false, issues: [], reports: value.reports.map(unpackReport) });

  // フォレンジックは入力 (ヘッダ) を保存し、毎回 FrParser.parse を通す (軽い純粋関数)
  const packFr = (outcome) => (!outcome || outcome.error || !outcome.headers) ? null : { headers: outcome.headers };
  const unpackFr = (value) => ({ headers: value.headers });

  // =========================================================
  // スキャン結果の組み立て
  // input:
  //   arItems / frItems … [{ msg: { id, date (ms|null), subject }, outcome }] フォルダ内の順
  //   arFolderError / frFolderError … フォルダ単位の失敗 (文字列) があれば
  //   sinceMs, sinceDays … 選択期間 (0 = 全期間)
  //   history … 送信元履歴 Map (Analysis.collectSenders と同じ形式)
  //   now … 現在時刻 (ms)
  // 返り値: { results, senderUpdates }
  // =========================================================
  const assemble = ({ arItems, frItems, arFolderError, frFolderError, sinceMs = 0, sinceDays = 0, history, now }) => {
    const results = { ar: [], fr: [], errors: [] };
    const arPrevious = []; // 前期の集約レポート
    const currentItems = [], previousItems = []; // [{ report, time }] 新規送信元の判定用
    const seenKeys = new Set();
    results.scanPeriodDays = sinceDays;
    results.issues = { noAttachment: [], decompressFailed: [], parseFailed: [], incompleteReport: [], unknownFormat: [] };

    const iso = (msg) => msg.date ? new Date(msg.date).toISOString() : undefined;
    const base = (msg) => ({ messageId: msg.id, date: iso(msg), subject: msg.subject });

    // 集約レポート
    for (const { msg, outcome } of (arItems || [])) {
      if (outcome.error) { results.errors.push({ messageId: msg.id, subject: msg.subject, error: outcome.error }); continue; }
      if (outcome.noAttachment) { results.issues.noAttachment.push({ ...base(msg), folder: "aggregate" }); continue; }
      for (const { cat, ...detail } of outcome.issues) results.issues[cat].push({ ...base(msg), ...detail });
      for (const report of outcome.reports) {
        if (seenKeys.has(report.reportKey)) continue;
        seenKeys.add(report.reportKey);
        // メッセージ日時で今期/前期に分類
        const msgTime = msg.date || 0;
        const isCurrent = sinceMs === 0 || msgTime >= sinceMs;
        if (isCurrent) { results.ar.push(report); currentItems.push({ report, time: msgTime }); }
        else { arPrevious.push(report); previousItems.push({ report, time: msgTime }); }
        if (report.warnings.length > 0) results.issues.incompleteReport.push({ ...base(msg), reportKey: report.reportKey, reporter: report.reporter.orgName, domain: report.policy.domain, warningCount: report.warnings.length, warnings: report.warnings });
      }
    }
    if (arFolderError) results.errors.push({ folder: "aggregate", error: arFolderError });

    // フォレンジックレポート (今期のみ)
    for (const { msg, outcome } of (frItems || [])) {
      if (outcome.error) { results.errors.push({ messageId: msg.id, subject: msg.subject, error: outcome.error }); continue; }
      try {
        const report = Fr.parse(msg.id, iso(msg), msg.subject, outcome.headers || {});
        if (!seenKeys.has(report.reportKey)) {
          seenKeys.add(report.reportKey);
          results.fr.push(report);
          if (report.warnings.length > 0) results.issues.incompleteReport.push({ ...base(msg), reportKey: report.reportKey, reporter: "(forensic)", domain: report.reportedDomain, warningCount: report.warnings.length, warnings: report.warnings });
        }
      } catch (e) { results.errors.push({ messageId: msg.id, subject: msg.subject, error: e.toString() }); }
    }
    if (frFolderError) results.errors.push({ folder: "forensic", error: frFolderError });

    results.issuesSummary = {
      noAttachment: results.issues.noAttachment.length, decompressFailed: results.issues.decompressFailed.length,
      parseFailed: results.issues.parseFailed.length, incompleteReport: results.issues.incompleteReport.length,
      unknownFormat: results.issues.unknownFormat.length,
      totalIssues: results.issues.noAttachment.length + results.issues.decompressFailed.length + results.issues.parseFailed.length + results.issues.incompleteReport.length + results.issues.unknownFormat.length,
      fatalErrors: results.errors.length
    };

    // 送信元履歴: 今回読んだ全レポート (前期を含む) を取り込む
    const hist = history || new Map();
    const allItems = [...currentItems, ...previousItems];
    const senderUpdates = An.mergeSenderHistory(hist, An.collectSenders(allItems, Ar.toIpRange).seen);

    if (results.ar.length > 0) {
      results.aggregate = Ar.aggregateSummaries(results.ar);

      // 前期の集約サマリー (比較用)
      if (arPrevious.length > 0) results.previousAggregate = Ar.aggregateSummaries(arPrevious);

      // 新規送信元 (ドメイン別)
      const newSince = newSinceFor(sinceMs, now);
      const newByDomain = An.computeNewSenders({ current: currentItems, previous: previousItems, history: hist, newSince, toIpRange: Ar.toIpRange });
      results.newSenders = {
        since: newSince,
        windowDays: Math.max(1, Math.round((now - newSince) / DAY_MS)),
        hasBaseline: [...newByDomain.values()].some(n => n.baseline)
      };

      // フォレンジックレポートをドメイン別にグループ化
      const frByDomain = new Map();
      for (const fr of results.fr) {
        const d = (fr.reportedDomain || "").toLowerCase();
        if (!frByDomain.has(d)) frByDomain.set(d, []);
        frByDomain.get(d).push(fr);
      }

      const byDomain = new Map();
      for (const r of results.ar) { const d = r.policy.domain; if (!byDomain.has(d)) byDomain.set(d, []); byDomain.get(d).push(r); }

      // 前期レポートもドメイン別にグループ化
      const prevByDomain = new Map();
      for (const r of arPrevious) { const d = r.policy.domain; if (!prevByDomain.has(d)) prevByDomain.set(d, []); prevByDomain.get(d).push(r); }

      results.domainDetails = [];
      for (const [domain, domainReports] of byDomain) {
        // 最新レポートのポリシーを基本とし、レポーターによって報告されない項目
        // (np / testing / pct) は、それを報告している最も新しいレポートの値で補う。
        const policy = An.resolveDomainPolicy(domainReports);
        const dd = {
          domain, reportCount: domainReports.length, policy,
          aggregate: Ar.aggregateSummaries(domainReports),
          timeSeries: domainReports.map(r => ({ begin: r.dateRange.begin, delivered: r.summary.noneCount, deliveredFail: r.summary.deliveredFailCount, quarantine: r.summary.quarantineCount, reject: r.summary.rejectCount })),
          // ドメインに紐づくフォレンジックレポート
          forensicReports: frByDomain.get(domain.toLowerCase()) || [],
          // ポリシーを 1 段階強化した場合の影響予測 (強化の余地が無ければ null)
          impact: An.computeEnforcementImpact(domainReports, policy, Ar.toIpRange),
          newSenders: newByDomain.get(domain) || { baseline: false, ranges: [], counts: { threat: 0, misconfigured: 0, blocked: 0, legitimate: 0 }, dkim: [] }
        };
        // ドメイン別の前期サマリー
        const prevReports = prevByDomain.get(domain);
        if (prevReports && prevReports.length > 0) dd.previousAggregate = Ar.aggregateSummaries(prevReports);
        results.domainDetails.push(dd);
      }
      results.domainDetails.sort((a, b) => b.aggregate.totalCount - a.aggregate.totalCount);
    }

    return { results, senderUpdates };
  };

  return {
    CACHE_SCHEMA, NEW_WINDOW_DAYS, messageKey, inPeriod, newSinceFor,
    packReport, unpackReport, packAr, unpackAr, packFr, unpackFr, assemble
  };
})();

// Node (テスト) 用エクスポート。ブラウザでは module が未定義のため無視される。
if (typeof module !== "undefined" && module.exports) module.exports = ScanCore;
