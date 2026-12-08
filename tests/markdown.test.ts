import assert from "node:assert/strict";
import { test } from "node:test";

import { applyAppend, applyHeaderUpdate, formatEntry, parseFile, renderFile, type Entry } from "../src/core/index.js";

const e = (n: number): Entry => ({
  at: `2026-12-07T09:0${n}:00Z`,
  via: "claude-code",
  body: `エントリ${n}`,
});

test("format/parse round trip preserves header and entries", () => {
  const content = renderFile("# shared\n\n固定メモ", [e(1), e(2)]);
  const parsed = parseFile(content);
  assert.equal(parsed.header, "# shared\n\n固定メモ");
  assert.equal(parsed.entries.length, 2);
  assert.equal(parsed.entries[0]?.via, "claude-code");
  assert.equal(parsed.entries[1]?.body, "エントリ2");
});

test("entry-only file parses with empty header", () => {
  const parsed = parseFile(formatEntry(e(3)));
  assert.equal(parsed.header, "");
  assert.equal(parsed.entries.length, 1);
  assert.equal(parsed.entries[0]?.body, "エントリ3");
});

test("a horizontal rule that is not an entry is kept as content", () => {
  const parsed = parseFile("# title\n\n---\n\nただの区切り線の下の本文");
  assert.equal(parsed.entries.length, 0);
  assert.ok(parsed.header.includes("ただの区切り線の下の本文"));
});

test("applyAppend appends without rotation under thresholds", () => {
  const res = applyAppend(null, "shared", e(1), { thresholdBytes: 32768, maxEntries: 100, keepEntries: 20 });
  assert.equal(res.rotated, false);
  assert.equal(res.archiveChunk, null);
  assert.ok(res.nextCurrent.includes("# shared"));
  assert.ok(res.nextCurrent.includes("エントリ1"));
});

test("applyAppend rotates: keeps header + newest entries, moves the rest verbatim", () => {
  const opts = { thresholdBytes: 10, maxEntries: 100, keepEntries: 2 };
  let content: string | null = null;
  let last = applyAppend(content, "shared", e(1), opts);
  content = last.nextCurrent;
  last = applyAppend(content, "shared", e(2), opts);
  content = last.nextCurrent;
  const res = applyAppend(content, "shared", e(3), opts);
  assert.equal(res.rotated, true);
  const current = parseFile(res.nextCurrent);
  assert.equal(current.header.includes("# shared"), true);
  assert.deepEqual(current.entries.map((x) => x.body), ["エントリ2", "エントリ3"]);
  assert.ok(res.archiveChunk);
  const archived = parseFile(res.archiveChunk as string);
  assert.deepEqual(archived.entries.map((x) => x.body), ["エントリ1"]);
  // provenance survives rotation untouched
  assert.equal(archived.entries[0]?.via, "claude-code");
});

test("applyAppend also rotates on entry-count threshold", () => {
  const opts = { thresholdBytes: 1_000_000, maxEntries: 3, keepEntries: 2 };
  let content: string | null = null;
  for (let n = 1; n <= 3; n++) {
    content = applyAppend(content, "shared", e(n), opts).nextCurrent;
  }
  const res = applyAppend(content, "shared", e(4), opts);
  assert.equal(res.rotated, true);
  assert.deepEqual(parseFile(res.nextCurrent).entries.map((x) => x.body), ["エントリ3", "エントリ4"]);
});

test("applyHeaderUpdate replaces header and extracts all existing entries verbatim", () => {
  const initial = renderFile("# shared\n\n旧ヘッダー", [e(1), e(2)]);
  const res = applyHeaderUpdate(initial, "# shared\n\n新しい正本ヘッダー");
  const next = parseFile(res.nextCurrent);
  assert.equal(next.header, "# shared\n\n新しい正本ヘッダー");
  assert.equal(next.entries.length, 0);
  assert.deepEqual(res.archivedEntries, [e(1), e(2)]);

  const fresh = applyHeaderUpdate(null, "# brand-new");
  assert.equal(parseFile(fresh.nextCurrent).header, "# brand-new");
  assert.equal(fresh.archivedEntries.length, 0);
});
