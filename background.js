// DMARCReportAnalyzer - background.js
// バックグラウンドスクリプト: フォルダ内メッセージのスキャン (差分スキャン)、添付ファイル抽出、
// レポート解析パイプラインの管理、新着レポートの通知 (任意) を担当する。
// 外部通信は一切行わない。すべての処理はローカルで完結する。

// =========================================================
// 定数
// =========================================================
const STORAGE_KEY_SETTINGS = "dmarcraSettings";
const DASHBOARD_PATH = "dashboard/dashboard.html";
const DEFAULT_SETTINGS = {
  arFolderId: null,
  frFolderId: null,
  lastScanTime: 0,
  // 新着レポートの通知 (既定は無効。設定画面で有効にしたときだけ notifications 権限を要求する)
  notifyNewReports: false
};
// 解析結果キャッシュの版。パーサーの出力形式 (CACHE_SCHEMA) か拡張機能のバージョンが
// 変わるとキャッシュを捨てて読み直す。
const CACHE_VERSION = `${ScanCore.CACHE_SCHEMA}/${browser.runtime.getManifest().version}`;

// =========================================================
// スキャン結果のメモリキャッシュ
// Thunderbird の background script は拡張が無効化されるまで永続する。
// =========================================================
let cachedResults = null;

// =========================================================
// ツールバーボタンのクリックでダッシュボードをタブで開く
// 既に開いているタブがあればそちらにフォーカスする
// autoScan: 開いた直後にスキャンを始める (通知のクリックから開く場合)
// =========================================================
const openDashboard = async (autoScan = false) => {
  const dashboardUrl = browser.runtime.getURL(DASHBOARD_PATH);
  const tabs = await browser.tabs.query({});
  const existingTab = tabs.find(t => (t.url || "").split("#")[0] === dashboardUrl);
  if (existingTab) {
    await browser.tabs.update(existingTab.id, { active: true });
    await browser.windows.update(existingTab.windowId, { focused: true });
    if (autoScan) browser.runtime.sendMessage({ type: "requestScan" }).catch(() => {});
  } else {
    await browser.tabs.create({ url: dashboardUrl + (autoScan ? "#scan" : "") });
  }
};
browser.browserAction.onClicked.addListener(() => openDashboard());

// =========================================================
// 設定の読み書き
// =========================================================
const getSettings = async () => {
  const data = await browser.storage.local.get(STORAGE_KEY_SETTINGS);
  return { ...DEFAULT_SETTINGS, ...(data[STORAGE_KEY_SETTINGS] || {}) };
};

const saveSettings = async (settings) => {
  await browser.storage.local.set({ [STORAGE_KEY_SETTINGS]: settings });
};

// =========================================================
// アカウント直下のフォルダ一覧を取得
// MailAccount.folders は新しい Thunderbird で非推奨 (MV3 では削除) のため、
// 空なら rootFolder.subFolders → folders.getSubFolders の順にフォールバックする。
// =========================================================
const getTopFolders = async (account) => {
  if (account.folders?.length) return account.folders;
  const root = account.rootFolder;
  if (!root) return [];
  if (root.subFolders?.length) return root.subFolders;
  if (root.id && browser.folders?.getSubFolders) {
    try { return (await browser.folders.getSubFolders(root.id, true)) || []; } catch (e) { return []; }
  }
  return [];
};

const isDmarcPath = (path) => path.toLowerCase().includes("dmarc");

// =========================================================
// フォルダ一覧の取得: 全フォルダを返す
// パスに "dmarc" を含むものは isDmarc: true (設定画面で先頭にまとめる)。
// 自動検出は autoDetectFolders 側で引き続き "dmarc" 配下のみを対象にする。
// =========================================================
const getAllFolders = async () => {
  const accounts = await browser.accounts.list();
  const folders = [];
  const walk = (folderList, accountName) => {
    for (const folder of folderList) {
      folders.push({
        accountId: folder.accountId, path: folder.path,
        name: folder.name, accountName,
        label: `${accountName} - ${folder.path}`,
        isDmarc: isDmarcPath(folder.path)
      });
      if (folder.subFolders?.length) walk(folder.subFolders, accountName);
    }
  };
  for (const account of accounts) walk(await getTopFolders(account), account.name);
  return folders;
};

// =========================================================
// フォルダ自動検出
// =========================================================
const autoDetectFolders = async () => {
  const accounts = await browser.accounts.list();
  let detectedAr = null, detectedFr = null;
  const walk = (folderList, accountName, parentIsDmarc) => {
    for (const folder of folderList) {
      const lowerName = folder.name.toLowerCase();
      const isDmarcFolder = isDmarcPath(folder.path);
      if (parentIsDmarc) {
        if (!detectedAr && (lowerName.includes("aggregate") || lowerName.includes("ar")))
          detectedAr = { accountId: folder.accountId, path: folder.path };
        if (!detectedFr && (lowerName.includes("forensic") || lowerName.includes("fr")))
          detectedFr = { accountId: folder.accountId, path: folder.path };
      }
      if (folder.subFolders?.length) walk(folder.subFolders, accountName, isDmarcFolder);
    }
  };
  for (const account of accounts) {
    walk(await getTopFolders(account), account.name, false);
    if (detectedAr && detectedFr) break;
  }
  return { arFolderId: detectedAr, frFolderId: detectedFr };
};

// =========================================================
// フォルダ解決: 保存済み設定を検証し、なければ自動検出にフォールバック
// =========================================================
const resolveFolders = async (settings) => {
  let needsSave = false;
  const allFolders = await getAllFolders();
  const folderExists = (folderId) => {
    if (!folderId) return false;
    return allFolders.some(f => f.accountId === folderId.accountId && f.path === folderId.path);
  };
  const arValid = folderExists(settings.arFolderId);
  const frValid = folderExists(settings.frFolderId);
  if (!arValid || !frValid) {
    const detected = await autoDetectFolders();
    if (!arValid && detected.arFolderId) { settings.arFolderId = detected.arFolderId; needsSave = true; }
    if (!frValid && detected.frFolderId) { settings.frFolderId = detected.frFolderId; needsSave = true; }
    if (needsSave) await saveSettings(settings);
  }
  return settings;
};

// =========================================================
// メッセージスキャン: 指定フォルダ内のメッセージを取得
// sinceMs を渡すと、対応バージョン (TB121+) ではサーバ/DB 側で日付を
// 絞り込み、フォルダ全件の列挙を避けて高速化する。
// 古いバージョン (folder.id を持たない) や query 非対応時は全件取得に
// フォールバックする (date は呼び出し側で再フィルタされるため安全)。
// =========================================================
const listMessagesInFolder = async (accountId, path, sinceMs = 0) => {
  const accounts = await browser.accounts.list();
  const account = accounts.find(a => a.id === accountId);
  if (!account) return [];
  const findFolder = (folders, targetPath) => {
    for (const f of folders) {
      if (f.path === targetPath) return f;
      if (f.subFolders?.length) { const found = findFolder(f.subFolders, targetPath); if (found) return found; }
    }
    return null;
  };
  const folder = findFolder(await getTopFolders(account), path);
  if (!folder) return [];

  let page = null;
  // folder.id は TB121+ で付与され、同バージョンで query({folderId,...}) が使える。
  // id が無いバージョンに folderId を渡すと全フォルダ検索になり得るため必ず存在チェック。
  if (sinceMs > 0 && folder.id && browser.messages.query) {
    try {
      page = await browser.messages.query({ folderId: folder.id, fromDate: new Date(sinceMs) });
    } catch (e) { page = null; }
  }
  if (!page) page = await browser.messages.list(folder);

  const messages = [];
  messages.push(...page.messages);
  while (page.id) { page = await browser.messages.continueList(page.id); messages.push(...page.messages); }
  return messages;
};

// =========================================================
// スキャン進捗を dashboard へ通知 (受信側がいなくてもエラーにしない)
// =========================================================
// cached / parsed: キャッシュから復元した件数 / 新たに読み取った件数
const notifyProgress = (phase, done, total, cached, parsed) => {
  browser.runtime.sendMessage({ type: "scanProgress", phase, done, total, cached, parsed }).catch(() => {});
};

// =========================================================
// 添付ファイル抽出
// =========================================================
const ATTACHMENT_MIME_TYPES = [
  "application/zip", "application/x-zip-compressed",
  "application/gzip", "application/x-gzip",
  "application/xml", "text/xml"
];

const extractReportAttachments = async (messageId) => {
  const attachments = await browser.messages.listAttachments(messageId);
  const reportFiles = [];
  for (const att of attachments) {
    const isReportType = ATTACHMENT_MIME_TYPES.includes(att.contentType?.toLowerCase());
    const name = (att.name || "").toLowerCase();
    const isReportExt = name.endsWith(".zip") || name.endsWith(".gz") || name.endsWith(".xml") || name.endsWith(".gzip");
    if (isReportType || isReportExt) {
      const file = await browser.messages.getAttachmentFile(messageId, att.partName);
      reportFiles.push({ name: att.name, contentType: att.contentType, data: await file.arrayBuffer() });
    }
  }
  return reportFiles;
};

// =========================================================
// 解凍パイプライン (gzip を zip より先に判定)
// =========================================================
const decompressAttachment = async (attachment) => {
  const { name, data } = attachment;
  const lowerName = (name || "").toLowerCase();
  const contentType = (attachment.contentType || "").toLowerCase();
  const xmlTexts = [];

  if (lowerName.endsWith(".gz") || lowerName.endsWith(".gzip") || contentType.includes("gzip")) {
    const xml = decompressGzip(data);
    if (xml) xmlTexts.push(xml);
  } else if (lowerName.endsWith(".zip") || contentType === "application/zip" || contentType === "application/x-zip-compressed") {
    if (typeof JSZip === "undefined") return xmlTexts;
    const zip = await JSZip.loadAsync(data);
    for (const [filename, zipEntry] of Object.entries(zip.files)) {
      if (zipEntry.dir) continue;
      const entryName = filename.toLowerCase();
      if (entryName.endsWith(".xml")) xmlTexts.push(await zipEntry.async("string"));
      else if (entryName.endsWith(".gz") || entryName.endsWith(".gzip")) {
        const xml = decompressGzip(await zipEntry.async("arraybuffer"));
        if (xml) xmlTexts.push(xml);
      }
    }
  } else if (lowerName.endsWith(".xml") || contentType.includes("xml")) {
    xmlTexts.push(new TextDecoder("utf-8").decode(data));
  }
  return xmlTexts;
};

const decompressGzip = (arrayBuffer) => {
  if (typeof pako === "undefined") return null;
  try { return new TextDecoder("utf-8").decode(pako.inflate(new Uint8Array(arrayBuffer))); }
  catch (e) { console.error("DMARCReportAnalyzer: gzip decompression failed:", e); return null; }
};

// =========================================================
// スキャンと新着処理の直列化
// どちらも同じキャッシュと送信元履歴を読み書きするので、同時には走らせない。
// =========================================================
let exclusiveQueue = Promise.resolve();
const runExclusive = (fn) => {
  const p = exclusiveQueue.then(fn, fn);
  exclusiveQueue = p.catch(() => {});
  return p;
};

// =========================================================
// メッセージ 1 通の読み取り (添付の取得 → 解凍 → 解析)
// 結果 (outcome) の形式は ScanCore を参照。例外は { error } にして返す。
// =========================================================
const readArMessage = async (msg) => {
  try {
    const attachments = await extractReportAttachments(msg.id);
    if (attachments.length === 0) return { noAttachment: true, issues: [], reports: [] };
    const outcome = { noAttachment: false, issues: [], reports: [] };
    for (const att of attachments) {
      let xmlTexts;
      try { xmlTexts = await decompressAttachment(att); }
      catch (decompErr) { outcome.issues.push({ cat: "decompressFailed", attachment: att.name, error: decompErr.message || decompErr.toString() }); continue; }
      if (xmlTexts.length === 0) { outcome.issues.push({ cat: "unknownFormat", attachment: att.name, contentType: att.contentType }); continue; }
      for (const xml of xmlTexts) {
        try { outcome.reports.push(ArParser.parse(xml)); }
        catch (parseErr) { outcome.issues.push({ cat: "parseFailed", attachment: att.name, error: parseErr.message }); }
      }
    }
    return outcome;
  } catch (e) { return { error: e.toString() }; }
};

const readFrMessage = async (msg) => {
  try {
    const full = await browser.messages.getFull(msg.id);
    return { headers: full.headers || {} };
  } catch (e) { return { error: e.toString() }; }
};

const msgTime = (msg) => msg.date ? msg.date.getTime() : null;

// =========================================================
// フォルダ 1 つのスキャン (差分スキャン)
// キャッシュにあるメッセージは保存済みの結果を復元し、無いものだけ読み取って保存する。
// items にはフォルダ内の順で { msg, outcome } を積む (途中で失敗しても積んだ分は残る)。
// =========================================================
const CACHE_WRITE_BATCH = 50;
const scanFolder = async ({ kind, phase, folderId, sinceMs, useCache, read, pack, unpack, items, stats }) => {
  const listed = await listMessagesInFolder(folderId.accountId, folderId.path, sinceMs);
  const messages = listed.filter(m => ScanCore.inPeriod(m, sinceMs));
  const keys = messages.map(m => ScanCore.messageKey(kind, m));
  const cached = useCache ? await Store.getMessages(keys) : new Map();
  const fresh = [];
  stats.total = messages.length;
  for (let i = 0; i < messages.length; i++) {
    const msg = messages[i], key = keys[i];
    let outcome = null;
    if (key && cached.has(key)) {
      // 壊れたエントリは読み直しにフォールバック
      try { outcome = unpack(cached.get(key)); stats.cached++; } catch (e) { outcome = null; }
    }
    if (!outcome) {
      outcome = await read(msg);
      stats.parsed++;
      const value = key ? pack(outcome) : null;
      if (value) fresh.push({ k: key, d: msgTime(msg) || 0, v: value });
      if (fresh.length >= CACHE_WRITE_BATCH) await Store.putMessages(fresh.splice(0));
    }
    items.push({ msg: { id: msg.id, date: msgTime(msg), subject: msg.subject }, outcome });
    const doneCount = i + 1;
    if (doneCount % 25 === 0 || doneCount === messages.length) notifyProgress(phase, doneCount, messages.length, stats.cached, stats.parsed);
  }
  await Store.putMessages(fresh);
};

// =========================================================
// スキャン本体
// =========================================================
const scanReports = async (request) => {
  let settings = await getSettings();
  settings = await resolveFolders(settings);
  const sinceMs = request.since || 0;
  const sinceDays = request.sinceDay || 0;
  // 前期比較用: 今期と同じ幅の前期も一緒にスキャン
  // 例: 1か月選択 → 2か月前までスキャンして今期/前期に分離
  const periodMs = sinceDays > 0 ? sinceDays * 24 * 60 * 60 * 1000 : 0;
  const previousSinceMs = (sinceMs > 0 && periodMs > 0) ? sinceMs - periodMs : 0;
  const scanSinceMs = previousSinceMs > 0 ? previousSinceMs : sinceMs;
  // noCache: キャッシュを読まずに全メッセージを読み直す (結果は上書き保存する)
  const useCache = !request.noCache;
  const now = Date.now();

  await Store.ensureVersion(CACHE_VERSION);

  const arItems = [], frItems = [];
  const scanStats = { ar: { total: 0, cached: 0, parsed: 0 }, fr: { total: 0, cached: 0, parsed: 0 } };
  let arFolderError = null, frFolderError = null;

  // 集約レポートフォルダのスキャン (今期 + 前期)
  if (settings.arFolderId) {
    try {
      await scanFolder({
        kind: "ar", phase: "aggregate", folderId: settings.arFolderId, sinceMs: scanSinceMs, useCache,
        read: readArMessage, pack: ScanCore.packAr, unpack: ScanCore.unpackAr, items: arItems, stats: scanStats.ar
      });
    } catch (e) { arFolderError = e.toString(); }
  }

  // フォレンジックレポートフォルダのスキャン (今期のみ)
  if (settings.frFolderId) {
    try {
      await scanFolder({
        kind: "fr", phase: "forensic", folderId: settings.frFolderId, sinceMs, useCache,
        read: readFrMessage, pack: ScanCore.packFr, unpack: ScanCore.unpackFr, items: frItems, stats: scanStats.fr
      });
    } catch (e) { frFolderError = e.toString(); }
  }

  const history = await Store.getSenders(now);
  const { results, senderUpdates } = ScanCore.assemble({ arItems, frItems, arFolderError, frFolderError, sinceMs, sinceDays, history, now });
  await Store.putSenders(senderUpdates);
  await Store.prune();

  // キャッシュから復元した件数 / 新たに読み取った件数 (表示用。分析結果には影響しない)
  results.scanStats = scanStats;

  // getSettings し直す: スキャン中に設定画面で変更された値を上書きしない
  await saveSettings({ ...(await getSettings()), arFolderId: settings.arFolderId, frFolderId: settings.frFolderId, lastScanTime: now });
  cachedResults = results;
  return results;
};

// =========================================================
// 新着レポートの通知 (任意機能。設定画面で有効にした場合のみ動く)
//
// 集約レポートフォルダに届いたメールをその場で解析し (結果はキャッシュに入るので
// 次回のスキャンが速くなる)、「DMARC 認証に成功したことのない送信元から、
// 認証失敗のまま配送されたメール」があれば Thunderbird の通知を出す。
// 通知の乱発を防ぐため:
//   - 同じ通知 ID を使い回す (溜まらず、常に最新の 1 件に置き換わる)
//   - 届いた直後は NOTIFY_BATCH_MS 待って、同時に届いた複数のレポートを 1 件にまとめる
//   - 新規送信元を含む場合でも NOTIFY_COOLDOWN_MS に 1 回まで
//   - 既知の送信元だけの場合 (p=none で慢性的に届く状態など) は NOTIFY_CHRONIC_MS に 1 回まで
// 抑制中に溜まった分は次の通知に合算する。
// =========================================================
const NOTIFY_STATE_KEY = "dmarcraNotifyState";
const NOTIFICATION_ID = "dmarcra-attention";
const NOTIFY_BATCH_MS = 30 * 1000;
const NOTIFY_COOLDOWN_MS = 6 * 60 * 60 * 1000;
const NOTIFY_CHRONIC_MS = 24 * 60 * 60 * 1000;
const NOTIFY_MAX_DOMAINS = 3;
const NOTIFY_SOURCE_CAP = 500;

let notifyTimer = null;
let notifyClickRegistered = false;
// このセッションで新着処理済みのレポート (同じレポートが複数のメールで届いても二重に数えない)
const arrivedReportKeys = new Set();

const getNotifyState = async () => {
  const data = await browser.storage.local.get(NOTIFY_STATE_KEY);
  return { lastNotifiedAt: 0, pending: {}, ...(data[NOTIFY_STATE_KEY] || {}) };
};
const saveNotifyState = (state) => browser.storage.local.set({ [NOTIFY_STATE_KEY]: state });

// notifications は任意権限。許可されるまで browser.notifications は存在しない。
const ensureNotificationClickHandler = () => {
  if (notifyClickRegistered || !browser.notifications) return;
  browser.notifications.onClicked.addListener((id) => {
    if (id !== NOTIFICATION_ID) return;
    browser.notifications.clear(id);
    openDashboard(true).catch(() => {});
  });
  notifyClickRegistered = true;
};

const scheduleNotifyFlush = (delayMs) => {
  if (notifyTimer) clearTimeout(notifyTimer);
  notifyTimer = setTimeout(() => { notifyTimer = null; flushNotification().catch(e => console.error("DMARCReportAnalyzer: notification failed:", e)); }, delayMs);
};

const fill = (key, ...args) => {
  let text = browser.i18n.getMessage(key) || key;
  args.forEach((v, i) => { text = text.replaceAll(`#${i + 1}`, String(v)); });
  return text;
};

const flushNotification = async () => {
  const state = await getNotifyState();
  const domains = Object.entries(state.pending);
  if (domains.length === 0) return;
  const settings = await getSettings();
  // 無効化された / 権限が取り消された場合は溜めた分を捨てる
  if (!settings.notifyNewReports || !browser.notifications) { await saveNotifyState({ ...state, pending: {} }); return; }

  const now = Date.now();
  const hasNew = domains.some(([, p]) => p.newSources.length > 0);
  const wait = state.lastNotifiedAt + (hasNew ? NOTIFY_COOLDOWN_MS : NOTIFY_CHRONIC_MS) - now;
  if (wait > 0) { scheduleNotifyFlush(wait); return; }

  domains.sort((a, b) => (b[1].newSources.length - a[1].newSources.length) || (b[1].messages - a[1].messages));
  const lines = domains.slice(0, NOTIFY_MAX_DOMAINS).map(([domain, p]) => p.newSources.length > 0
    ? fill("notifyDomainLineNew", domain, p.messages.toLocaleString(), p.sources.length.toLocaleString(), p.newSources.length.toLocaleString())
    : fill("notifyDomainLine", domain, p.messages.toLocaleString(), p.sources.length.toLocaleString()));
  if (domains.length > NOTIFY_MAX_DOMAINS) lines.push(fill("notifyMoreDomains", domains.length - NOTIFY_MAX_DOMAINS));
  lines.push(fill("notifyHint"));

  ensureNotificationClickHandler();
  await browser.notifications.create(NOTIFICATION_ID, {
    type: "basic",
    iconUrl: browser.runtime.getURL("images/icon.svg"),
    title: fill("notifyTitle"),
    message: lines.join("\n")
  });
  await saveNotifyState({ lastNotifiedAt: now, pending: {} });
};

const queueNotification = async (attention) => {
  const state = await getNotifyState();
  const addUnique = (list, values) => { for (const v of values) if (list.length < NOTIFY_SOURCE_CAP && !list.includes(v)) list.push(v); };
  for (const a of attention) {
    const p = state.pending[a.domain] || (state.pending[a.domain] = { messages: 0, sources: [], newSources: [] });
    p.messages += a.messages;
    addUnique(p.sources, a.sources);
    addUnique(p.newSources, a.newSources);
  }
  await saveNotifyState(state);
  scheduleNotifyFlush(NOTIFY_BATCH_MS);
};

// 新着メッセージを解析してキャッシュと送信元履歴に取り込み、要注意なら通知を予約する
const processNewReports = async (messages) => {
  await Store.ensureVersion(CACHE_VERSION);
  const keys = messages.map(m => ScanCore.messageKey("ar", m));
  const cached = await Store.getMessages(keys);
  const items = [], fresh = [];
  for (let i = 0; i < messages.length; i++) {
    const msg = messages[i], key = keys[i];
    if (key && cached.has(key)) continue; // 既にスキャン済み
    const outcome = await readArMessage(msg);
    const value = key ? ScanCore.packAr(outcome) : null;
    if (value) fresh.push({ k: key, d: msgTime(msg) || 0, v: value });
    for (const report of (outcome.reports || [])) {
      if (arrivedReportKeys.has(report.reportKey)) continue;
      arrivedReportKeys.add(report.reportKey);
      items.push({ report, time: msgTime(msg) || 0 });
    }
  }
  await Store.putMessages(fresh);
  if (items.length === 0) return;

  // 判定は「このレポートを取り込む前」の履歴で行い、その後で履歴を更新する
  const history = await Store.getSenders(Date.now());
  const attention = Analysis.evaluateAttention(items, history, ArParser.toIpRange);
  await Store.putSenders(Analysis.mergeSenderHistory(history, Analysis.collectSenders(items, ArParser.toIpRange).seen));
  if (attention.length > 0) await queueNotification(attention);
};

const onNewMail = async (folder, messageList) => {
  try {
    const settings = await getSettings();
    const ar = settings.arFolderId;
    if (!settings.notifyNewReports || !ar) return;
    if (folder.accountId !== ar.accountId || folder.path !== ar.path) return;
    const messages = [...messageList.messages];
    let page = messageList;
    while (page.id) { page = await browser.messages.continueList(page.id); messages.push(...page.messages); }
    if (messages.length === 0) return;
    await runExclusive(() => processNewReports(messages));
  } catch (e) { console.error("DMARCReportAnalyzer: new-report check failed:", e); }
};

// TB 121+ は第 2 引数 true で特殊フォルダ (アーカイブ等) も監視できる。
// 対応していないバージョンでは引数エラーになるので、通常フォルダのみの監視にフォールバックする。
try { browser.messages.onNewMailReceived.addListener(onNewMail, true); }
catch (e) { browser.messages.onNewMailReceived.addListener(onNewMail); }

ensureNotificationClickHandler();
if (browser.permissions?.onAdded) browser.permissions.onAdded.addListener(() => ensureNotificationClickHandler());
// 前回のセッションで通知しきれなかった分があれば引き継ぐ
getNotifyState().then(state => { if (Object.keys(state.pending).length > 0) scheduleNotifyFlush(NOTIFY_BATCH_MS); }).catch(() => {});

// =========================================================
// メッセージハンドラ
// =========================================================
browser.runtime.onMessage.addListener((request, sender, sendResponse) => {
  // background 自身が送る進捗通知などは対象外
  if (!request || !request.command) return false;
  const handle = async () => {
    switch (request.command) {
      case "getSettings": return await getSettings();
      // 渡された項目だけを更新する (設定画面はフォルダだけを送ってくる)
      case "saveSettings": await saveSettings({ ...(await getSettings()), ...request.settings }); return { success: true };
      case "getFolders": return await getAllFolders();
      case "autoDetectFolders": return await autoDetectFolders();
      case "resolveSettings": {
        let settings = await getSettings();
        return await resolveFolders(settings);
      }
      case "getLastResults": return cachedResults;
      case "scanReports": return await runExclusive(() => scanReports(request));

      // キャッシュの状況 (設定画面の表示用)
      case "getCacheStats":
        await Store.ensureVersion(CACHE_VERSION);
        return await Store.stats();
      // 解析結果キャッシュを消去する。送信元の履歴 (初出日時) は残す。
      case "clearCache":
        await runExclusive(() => Store.clearMessages());
        return await Store.stats();

      // 新着レポート通知の有効/無効。権限の要求は設定画面側 (ユーザー操作の中) で行う。
      case "setNotifications": {
        const enabled = !!request.enabled;
        await saveSettings({ ...(await getSettings()), notifyNewReports: enabled });
        if (enabled) ensureNotificationClickHandler();
        else await saveNotifyState({ ...(await getNotifyState()), pending: {} });
        return { success: true };
      }

      default: return { error: `Unknown command: ${request.command}` };
    }
  };
  handle().then(sendResponse).catch(e => sendResponse({ error: e.toString() }));
  return true;
});
