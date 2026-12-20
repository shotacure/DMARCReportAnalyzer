// DMARCReportAnalyzer - options/options.js
// 設定画面のロジック: フォルダ一覧取得、選択保存、復元、新着通知の有効化、キャッシュの消去
// パスに "dmarc" を含むフォルダのみ選択肢に表示する

(() => {
  "use strict";

  const msg = (key) => browser.i18n.getMessage(key) || key;

  const applyI18n = () => {
    document.querySelectorAll("[data-i18n]").forEach(el => {
      const key = el.getAttribute("data-i18n");
      const text = msg(key);
      if (text && text !== key) el.textContent = text;
    });
  };

  const arSelect = document.getElementById("ar-folder");
  const frSelect = document.getElementById("fr-folder");
  const btnSave = document.getElementById("btn-save");
  const savedMsg = document.getElementById("saved-msg");
  const notifyCheck = document.getElementById("notify-enabled");
  const notifyError = document.getElementById("notify-error");
  const cacheStats = document.getElementById("cache-stats");
  const btnClearCache = document.getElementById("btn-clear-cache");
  const cacheClearedMsg = document.getElementById("cache-cleared-msg");
  const NOTIFY_PERMISSION = { permissions: ["notifications"] };

  const flash = (el) => {
    el.classList.add("show");
    setTimeout(() => el.classList.remove("show"), 2000);
  };

  // =========================================================
  // フォルダ一覧をドロップダウンに追加
  // パスに "dmarc" を含むフォルダを先頭グループに、それ以外を後続グループにまとめる
  // =========================================================
  const buildGroup = (label, folders) => {
    const group = document.createElement("optgroup");
    group.label = label;
    for (const folder of folders) {
      const opt = document.createElement("option");
      opt.value = JSON.stringify({ accountId: folder.accountId, path: folder.path });
      opt.textContent = folder.label;
      group.appendChild(opt);
    }
    return group;
  };

  const populateFolders = async () => {
    const folders = await browser.runtime.sendMessage({ command: "getFolders" }) || [];
    const groups = [
      [msg("folderGroupDmarc"), folders.filter(f => f.isDmarc)],
      [msg("folderGroupOther"), folders.filter(f => !f.isDmarc)]
    ].filter(([, list]) => list.length);

    for (const select of [arSelect, frSelect]) {
      for (const [label, list] of groups) select.appendChild(buildGroup(label, list));
    }
  };

  // =========================================================
  // 現在の設定を復元
  // =========================================================
  const restoreSettings = async () => {
    const settings = await browser.runtime.sendMessage({ command: "getSettings" });

    if (settings.arFolderId) {
      arSelect.value = JSON.stringify(settings.arFolderId);
    }
    if (settings.frFolderId) {
      frSelect.value = JSON.stringify(settings.frFolderId);
    }
    // 権限が後から取り消されていたら、チェックも外れた状態で見せる
    notifyCheck.checked = !!settings.notifyNewReports && await browser.permissions.contains(NOTIFY_PERMISSION);
  };

  // =========================================================
  // 新着レポートの通知: 切り替えた時点で保存する。
  // notifications は任意権限なので、有効にするときだけここ (ユーザー操作の中) で要求する。
  // =========================================================
  notifyCheck.addEventListener("change", async () => {
    notifyError.hidden = true;
    let enabled = notifyCheck.checked;
    if (enabled) {
      // permissions.request はユーザー操作のハンドラ内で、他の await より先に呼ぶ必要がある
      let granted = false;
      try { granted = await browser.permissions.request(NOTIFY_PERMISSION); } catch (e) { granted = false; }
      if (!granted) { enabled = false; notifyCheck.checked = false; notifyError.hidden = false; }
    } else {
      try { await browser.permissions.remove(NOTIFY_PERMISSION); } catch (e) { /* 既に無い場合は無視 */ }
    }
    await browser.runtime.sendMessage({ command: "setNotifications", enabled });
    if (enabled === notifyCheck.checked && notifyError.hidden) flash(savedMsg);
  });

  // =========================================================
  // スキャンキャッシュの状況表示と消去
  // =========================================================
  const showCacheStats = (stats) => {
    if (!stats || !stats.available) { cacheStats.textContent = msg("cacheUnavailable"); btnClearCache.disabled = true; return; }
    const mb = stats.bytes / (1024 * 1024);
    cacheStats.textContent = msg("cacheStats")
      .replaceAll("#1", stats.count.toLocaleString())
      .replaceAll("#2", mb < 0.1 && stats.bytes > 0 ? "0.1" : mb.toFixed(1));
    btnClearCache.disabled = stats.count === 0;
  };
  const loadCacheStats = async () => {
    try { showCacheStats(await browser.runtime.sendMessage({ command: "getCacheStats" })); }
    catch (e) { showCacheStats(null); }
  };
  btnClearCache.addEventListener("click", async () => {
    btnClearCache.disabled = true;
    showCacheStats(await browser.runtime.sendMessage({ command: "clearCache" }));
    flash(cacheClearedMsg);
  });

  // =========================================================
  // 保存
  // =========================================================
  btnSave.addEventListener("click", async () => {
    const settings = {
      arFolderId: arSelect.value ? JSON.parse(arSelect.value) : null,
      frFolderId: frSelect.value ? JSON.parse(frSelect.value) : null
    };

    // フォルダだけを送る (background 側で他の設定とマージされる)
    await browser.runtime.sendMessage({ command: "saveSettings", settings });

    flash(savedMsg);
  });

  // =========================================================
  // 初期化
  // =========================================================
  const init = async () => {
    applyI18n();
    await populateFolders();
    await restoreSettings();
    await loadCacheStats();
  };

  init();
})();
