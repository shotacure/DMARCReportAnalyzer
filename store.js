// DMARCReportAnalyzer - store.js
// ローカル保存 (IndexedDB): メッセージ単位の解析結果キャッシュと、送信元の履歴 (初出日時)。
// background ページ専用。拡張機能自身のオリジンの IndexedDB にだけ書き込み、外部通信は行わない。
// 追加の権限は不要 (unlimitedStorage も使わない)。キャッシュは件数と概算サイズの上限で刈り込む。
// IndexedDB が使えない環境では全メソッドが「キャッシュなし」として振る舞い、スキャンは従来どおり動く。

const Store = (() => {
  "use strict";

  const DB_NAME = "dmarcra";
  const DB_VERSION = 1;
  const MESSAGES = "messages"; // { k, d: メッセージ日時 (ms), z: 概算サイズ, v: 値 }
  const SENDERS = "senders";   // { k, f: 初出, l: 最終確認, p: 認証成功実績 }
  const META = "meta";         // { k, value }

  // キャッシュの上限。集約レポート 1 通は数 KB なので、通常は件数上限に先に達する。
  const MAX_ENTRIES = 20000;
  const MAX_BYTES = 48 * 1024 * 1024;
  // 1 通でこれを超える結果はキャッシュしない (巨大レポートで上限を食い潰さない)
  const MAX_ENTRY_BYTES = 2 * 1024 * 1024;
  // 送信元履歴: 最終確認からこの日数を過ぎたものは忘れる (久しぶりに現れたら再び新規扱い)
  const SENDER_TTL_MS = 400 * 24 * 60 * 60 * 1000;

  const LIMITS = Object.freeze({ maxEntries: MAX_ENTRIES, maxBytes: MAX_BYTES, maxEntryBytes: MAX_ENTRY_BYTES, target: 0.9 });

  // =========================================================
  // 純粋関数 (IndexedDB に触れない。Node のテストから直接呼べる)
  // =========================================================
  // 保存する行を作る。サイズは JSON 文字列長で概算し、上限を超えるものは null (キャッシュしない)。
  const toRow = (e, limits = LIMITS) => {
    const z = JSON.stringify(e.v).length;
    if (z > limits.maxEntryBytes) return null;
    return { k: e.k, d: e.d || 0, z, v: e.v };
  };

  // 刈り込みで消すキーを選ぶ。rows は [k, z] の配列で、古い順 (dz インデックスの順 =
  // 日時 → サイズ → キーの昇順) に並んでいること。
  // 件数・概算サイズのどちらも上限以内なら何も消さない。どちらかを超えていたら、
  // 両方が上限の target (9 割) 以下になるまで先頭 (古い方) から消す。
  const planEviction = (rows, limits = LIMITS) => {
    let count = rows.length, bytes = 0;
    for (const [, z] of rows) bytes += z;
    const evict = [];
    if (count <= limits.maxEntries && bytes <= limits.maxBytes) return evict;
    for (const [k, z] of rows) {
      if (count <= limits.maxEntries * limits.target && bytes <= limits.maxBytes * limits.target) break;
      evict.push(k);
      count--; bytes -= z;
    }
    return evict;
  };

  let dbPromise = null;

  const req = (request) => new Promise((resolve, reject) => {
    request.onsuccess = () => resolve(request.result);
    request.onerror = () => reject(request.error);
  });
  const done = (tx) => new Promise((resolve, reject) => {
    tx.oncomplete = () => resolve();
    tx.onerror = () => reject(tx.error);
    tx.onabort = () => reject(tx.error || new Error("transaction aborted"));
  });

  const open = () => {
    if (!dbPromise) {
      dbPromise = new Promise((resolve, reject) => {
        const request = indexedDB.open(DB_NAME, DB_VERSION);
        request.onupgradeneeded = () => {
          const db = request.result;
          if (!db.objectStoreNames.contains(MESSAGES)) {
            // [d, z] の複合インデックス: 値を読まずに古い順とサイズを走査できる
            db.createObjectStore(MESSAGES, { keyPath: "k" }).createIndex("dz", ["d", "z"]);
          }
          if (!db.objectStoreNames.contains(SENDERS)) db.createObjectStore(SENDERS, { keyPath: "k" });
          if (!db.objectStoreNames.contains(META)) db.createObjectStore(META, { keyPath: "k" });
        };
        request.onsuccess = () => resolve(request.result);
        request.onerror = () => reject(request.error);
        request.onblocked = () => reject(new Error("IndexedDB blocked"));
      }).catch((e) => {
        console.warn("DMARCReportAnalyzer: cache unavailable, scanning without it:", e);
        dbPromise = null;
        return null;
      });
    }
    return dbPromise;
  };

  // =========================================================
  // キャッシュの版を確認し、違っていれば解析結果キャッシュを全て捨てる。
  // 送信元履歴はパーサーの版に依存しない (日時だけ) ので残す。
  // =========================================================
  const ensureVersion = async (version) => {
    const db = await open();
    if (!db) return;
    try {
      const tx = db.transaction([META, MESSAGES], "readwrite");
      const meta = tx.objectStore(META);
      const cur = await req(meta.get("cacheVersion"));
      if (!cur || cur.value !== version) {
        tx.objectStore(MESSAGES).clear();
        meta.put({ k: "cacheVersion", value: version });
      }
      await done(tx);
    } catch (e) { console.warn("DMARCReportAnalyzer: cache version check failed:", e); }
  };

  // keys (null を含んでよい) → Map(key → 値)
  const getMessages = async (keys) => {
    const out = new Map();
    const db = await open();
    if (!db) return out;
    try {
      const tx = db.transaction(MESSAGES, "readonly");
      const store = tx.objectStore(MESSAGES);
      await Promise.all(keys.filter(k => k && !out.has(k)).map(async (k) => {
        const row = await req(store.get(k));
        if (row) out.set(k, row.v);
      }));
    } catch (e) { console.warn("DMARCReportAnalyzer: cache read failed:", e); }
    return out;
  };

  // entries: [{ k, d, v }]。サイズは JSON 文字列長で概算する。
  const putMessages = async (entries) => {
    const db = await open();
    if (!db || entries.length === 0) return;
    try {
      const tx = db.transaction(MESSAGES, "readwrite");
      const store = tx.objectStore(MESSAGES);
      for (const e of entries) {
        const row = toRow(e);
        if (row) store.put(row);
      }
      await done(tx);
    } catch (e) { console.warn("DMARCReportAnalyzer: cache write failed:", e); }
  };

  // 件数と概算サイズ (インデックスのキーだけを走査し、値は読まない)
  const scanIndex = async (db, visit) => {
    const tx = db.transaction(MESSAGES, "readonly");
    const cursorReq = tx.objectStore(MESSAGES).index("dz").openKeyCursor();
    await new Promise((resolve, reject) => {
      cursorReq.onsuccess = () => {
        const c = cursorReq.result;
        if (!c) { resolve(); return; }
        visit(c.primaryKey, c.key[0], c.key[1]);
        c.continue();
      };
      cursorReq.onerror = () => reject(cursorReq.error);
    });
  };

  const stats = async () => {
    const db = await open();
    if (!db) return { available: false, count: 0, bytes: 0 };
    try {
      let count = 0, bytes = 0;
      await scanIndex(db, (k, d, z) => { count++; bytes += z; });
      return { available: true, count, bytes };
    } catch (e) { return { available: false, count: 0, bytes: 0 }; }
  };

  // 上限を超えていたら、メッセージ日時の古い順に 9 割まで削る
  const prune = async () => {
    const db = await open();
    if (!db) return;
    try {
      const rows = []; // 古い順
      await scanIndex(db, (k, d, z) => { rows.push([k, z]); });
      const evict = planEviction(rows);
      if (evict.length === 0) return;
      const tx = db.transaction(MESSAGES, "readwrite");
      const store = tx.objectStore(MESSAGES);
      for (const k of evict) store.delete(k);
      await done(tx);
    } catch (e) { console.warn("DMARCReportAnalyzer: cache prune failed:", e); }
  };

  const clearMessages = async () => {
    const db = await open();
    if (!db) return;
    const tx = db.transaction(MESSAGES, "readwrite");
    tx.objectStore(MESSAGES).clear();
    await done(tx);
  };

  // 送信元履歴を Map で返す。期限切れのエントリはその場で除外する。
  const getSenders = async (now) => {
    const out = new Map();
    const db = await open();
    if (!db) return out;
    try {
      const rows = await req(db.transaction(SENDERS, "readonly").objectStore(SENDERS).getAll());
      const expired = [];
      for (const r of rows) {
        if (now - r.l > SENDER_TTL_MS) expired.push(r.k);
        else out.set(r.k, { f: r.f, l: r.l, p: r.p });
      }
      if (expired.length > 0) {
        const tx = db.transaction(SENDERS, "readwrite");
        for (const k of expired) tx.objectStore(SENDERS).delete(k);
        await done(tx);
      }
    } catch (e) { console.warn("DMARCReportAnalyzer: sender history read failed:", e); }
    return out;
  };

  const putSenders = async (updates) => {
    const db = await open();
    if (!db || updates.length === 0) return;
    try {
      const tx = db.transaction(SENDERS, "readwrite");
      for (const u of updates) tx.objectStore(SENDERS).put(u);
      await done(tx);
    } catch (e) { console.warn("DMARCReportAnalyzer: sender history write failed:", e); }
  };

  return { LIMITS, toRow, planEviction, ensureVersion, getMessages, putMessages, stats, prune, clearMessages, getSenders, putSenders };
})();

// Node (テスト) 用エクスポート。ブラウザでは module が未定義のため無視される。
if (typeof module !== "undefined" && module.exports) module.exports = Store;
