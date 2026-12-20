// store.js (解析結果キャッシュ) の刈り込みロジックに対するユニットテスト。
// IndexedDB に触れない純粋関数 (Store.planEviction / Store.toRow) だけを対象にする。
// 実際の IndexedDB 上の並び ([d, z] インデックス) は indexOrder() で模している。
// node --test で実行。
"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const Store = require("../store.js");

const MB = 1024 * 1024;

// dz インデックスのキーカーソルと同じ並び: 日時 → サイズ → 主キー の昇順。[k, z] の配列を返す。
const indexOrder = (entries) => entries.slice()
  .sort((a, b) => a.d - b.d || a.z - b.z || (a.k < b.k ? -1 : a.k > b.k ? 1 : 0))
  .map(e => [e.k, e.z]);

// n 件のエントリ。日時は i の昇順 (k0 が最古)
const series = (n, z = 100) => Array.from({ length: n }, (_, i) => ({ k: `k${i}`, d: 1000 + i, z }));

const small = { maxEntries: 10, maxBytes: 1000, maxEntryBytes: 300, target: 0.9 };

test("出荷時の上限: 20,000 件 / 48 MB / 1 件 2 MB / 9 割まで削る", () => {
  assert.deepEqual({ ...Store.LIMITS }, { maxEntries: 20000, maxBytes: 48 * MB, maxEntryBytes: 2 * MB, target: 0.9 });
  assert.ok(Object.isFrozen(Store.LIMITS));
});

test("上限以内なら何も消さない (ちょうど上限も含む)", () => {
  assert.deepEqual(Store.planEviction([], small), []);
  assert.deepEqual(Store.planEviction(indexOrder(series(10, 100)), small), []); // 10 件・1000 バイト = どちらもちょうど上限
  assert.deepEqual(Store.planEviction(indexOrder(series(9, 10)), small), []);
});

test("件数上限: 1 件でも超えたら古い順に 9 割 (9 件) まで削る", () => {
  const evict = Store.planEviction(indexOrder(series(11, 10)), small);
  assert.deepEqual(evict, ["k0", "k1"]); // 11 → 9 件
  const evict2 = Store.planEviction(indexOrder(series(25, 10)), small);
  assert.deepEqual(evict2, Array.from({ length: 16 }, (_, i) => `k${i}`)); // 25 → 9 件
});

test("件数上限: 9 割が整数にならないときは、それ以下になるまで削る", () => {
  // 上限 15 件 → 目標 13.5 件 → 13 件まで削る
  const evict = Store.planEviction(indexOrder(series(16, 1)), { ...small, maxEntries: 15 });
  assert.equal(16 - evict.length, 13);
});

test("サイズ上限: 件数が少なくても合計サイズが超えたら 9 割 (900 バイト) 以下まで削る", () => {
  // 6 件 × 200 = 1200 > 1000。2 件消すと 800 (1 件では 1000 でまだ 900 超)
  const evict = Store.planEviction(indexOrder(series(6, 200)), small);
  assert.deepEqual(evict, ["k0", "k1"]);
  // ちょうど 900 で止まる: 11 → 900 バイトになる 9 件 (件数も 9 件)
  assert.deepEqual(Store.planEviction(indexOrder(series(11, 100)), small), ["k0", "k1"]);
});

test("サイズ上限: 古い側に大きいエントリがあれば少ない件数で済む", () => {
  const entries = [{ k: "big-old", d: 1, z: 300 }, ...series(8, 100)]; // 1100 バイト・9 件
  assert.deepEqual(Store.planEviction(indexOrder(entries), small), ["big-old"]); // 800 バイトに
});

test("件数とサイズの両方が 9 割以下になるまで削る", () => {
  // 12 件: 古い 10 件は 10 バイト、新しい 2 件は 480 バイト → 合計 1060。
  // 件数だけなら 3 件消せば 9 件だが、サイズは 1030 のまま。新しい大物 1 件に届くまで削る。
  const entries = [...series(10, 10), { k: "n1", d: 5000, z: 480 }, { k: "n2", d: 5001, z: 480 }];
  const evict = Store.planEviction(indexOrder(entries), { ...small, maxEntryBytes: 500 });
  assert.deepEqual(evict, [...Array.from({ length: 10 }, (_, i) => `k${i}`), "n1"]);
});

test("古い順: メッセージ日時の古いものから消し、新しいものを残す (挿入順には依らない)", () => {
  const entries = [
    { k: "newest", d: 9000, z: 10 }, { k: "oldest", d: 100, z: 10 }, { k: "mid", d: 5000, z: 10 },
    { k: "nodate", d: 0, z: 10 }, // 日時の無いメッセージは d=0 で保存され、最初に消える
    ...series(8, 10).map(e => ({ ...e, d: 6000 + e.d }))
  ]; // 12 件 → 9 件
  assert.deepEqual(Store.planEviction(indexOrder(entries), small), ["nodate", "oldest", "mid"]);
});

test("古い順: 日時が同じならサイズの小さい順、それも同じならキーの順 (インデックスの並び)", () => {
  const entries = [
    { k: "b", d: 100, z: 20 }, { k: "a", d: 100, z: 20 }, { k: "c", d: 100, z: 5 },
    ...series(9, 10).map(e => ({ ...e, d: 200 }))
  ]; // 12 件 → 9 件。日時 100 の 3 件が c (小) → a → b の順で消える
  assert.deepEqual(Store.planEviction(indexOrder(entries), small), ["c", "a", "b"]);
  // 全件が同じ日時でも、決まった順に必要な数だけ消える
  const same = Array.from({ length: 12 }, (_, i) => ({ k: `s${String(i).padStart(2, "0")}`, d: 100, z: 10 }));
  assert.deepEqual(Store.planEviction(indexOrder(same), small), ["s00", "s01", "s02"]);
});

test("刈り込み後は上限以内に収まり、もう一度かけても何も消えない", () => {
  const rows = indexOrder(Array.from({ length: 40 }, (_, i) => ({ k: `k${i}`, d: (i * 7) % 13, z: 20 + (i * 37) % 90 })));
  const evict = new Set(Store.planEviction(rows, small));
  const rest = rows.filter(([k]) => !evict.has(k));
  assert.ok(rest.length <= small.maxEntries * small.target);
  assert.ok(rest.reduce((a, [, z]) => a + z, 0) <= small.maxBytes * small.target);
  // 消したのは先頭 (古い側) の連続した範囲だけ
  assert.deepEqual(rows.slice(0, evict.size).map(([k]) => k), [...evict]);
  assert.deepEqual(Store.planEviction(rest, small), []);
});

test("出荷時の上限での刈り込み: 20,000 件を超えたら、件数・サイズとも 9 割以下まで", () => {
  const rows = indexOrder(series(20001, 3000)); // 約 60 MB。件数 9 割 (18,000 件 = 54 MB) ではサイズが残る
  const evict = Store.planEviction(rows);
  const rest = rows.length - evict.length;
  assert.equal(rest, Math.floor(48 * MB * 0.9 / 3000)); // サイズ側の 9 割 (43.2 MB) で決まる
  assert.equal(evict[0], "k0");

  const light = indexOrder(series(20001, 500)); // 約 10 MB: 件数だけで決まる
  assert.equal(Store.planEviction(light).length, 2001);
  assert.deepEqual(Store.planEviction(indexOrder(series(20000, 500))), []);
});

test("出荷時の上限での刈り込み: サイズ 48 MB 超 → 43.2 MB 以下", () => {
  const rows = indexOrder(series(49, MB)); // 49 MB・49 件
  const evict = Store.planEviction(rows);
  assert.equal(evict.length, 6); // 43 MB (43.2 MB 以下) まで
  assert.deepEqual(Store.planEviction(indexOrder(series(48, MB))), []); // ちょうど 48 MB は消さない
});

test("toRow: サイズは JSON 文字列長で概算し、日時が無ければ 0 にする", () => {
  const v = { a: "xyz", n: [1, 2, 3] };
  assert.deepEqual(Store.toRow({ k: "k", d: 123, v }), { k: "k", d: 123, z: JSON.stringify(v).length, v });
  assert.equal(Store.toRow({ k: "k", v }).d, 0);
  assert.equal(Store.toRow({ k: "k", d: null, v }).d, 0);
});

test("toRow: 1 件の上限を超える結果はキャッシュしない (ちょうど上限は保存する)", () => {
  const sized = (n) => "x".repeat(n - 2); // JSON 文字列長がちょうど n になる文字列
  assert.equal(Store.toRow({ k: "k", d: 1, v: sized(300) }, small).z, 300);
  assert.equal(Store.toRow({ k: "k", d: 1, v: sized(301) }, small), null);
  // 出荷時の上限 (2 MB)
  assert.equal(Store.toRow({ k: "k", d: 1, v: sized(2 * MB) }).z, 2 * MB);
  assert.equal(Store.toRow({ k: "k", d: 1, v: sized(2 * MB + 1) }), null);
});

test("上限を超えるエントリを除いた残りだけが刈り込みの対象になる", () => {
  const entries = [
    { k: "huge", d: 1, v: "x".repeat(400) }, // 保存されない
    ...Array.from({ length: 11 }, (_, i) => ({ k: `k${i}`, d: 10 + i, v: "x".repeat(8) }))
  ];
  const stored = entries.map(e => Store.toRow(e, small)).filter(Boolean);
  assert.equal(stored.length, 11);
  assert.ok(!stored.some(r => r.k === "huge"));
  assert.deepEqual(Store.planEviction(indexOrder(stored), small), ["k0", "k1"]);
});
