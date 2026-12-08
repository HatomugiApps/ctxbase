import assert from "node:assert/strict";
import { test } from "node:test";

import {
  InMemoryStorage,
  MemoryService,
  StorageAppendExecutor,
  parseFile,
  sha256Hex,
  type AgentIdentity,
  type CtxbaseConfig,
} from "../src/core/index.js";

const alice: AgentIdentity = { id: "alice", role: "agent" };
const bob: AgentIdentity = { id: "bob", role: "agent" };
const owner: AgentIdentity = { id: "owner", role: "owner" };

async function makeService(archive = { thresholdBytes: 32768, maxEntries: 100, keepEntries: 20 }) {
  const storage = new InMemoryStorage();
  const config: CtxbaseConfig = {
    ownerTokenSha256: await sha256Hex("owner-token"),
    agents: [
      { id: "alice", read: ["shared", "restricted"], write: ["shared", "inbox"] },
      { id: "bob", read: ["shared"], write: ["shared", "inbox"] },
    ],
    archive,
  };
  let tick = 0;
  const now = () => new Date(Date.UTC(2026, 11, 7, 9, tick++, 0));
  const service = new MemoryService(storage, config, new StorageAppendExecutor(storage, archive), now);
  return { storage, service };
}

test("remember -> read_context round trip, provenance from identity only", async () => {
  const { service } = await makeService();
  await service.remember(alice, "shared", "ティラミスが好き");
  const ctx = await service.readContext(bob);
  assert.ok(ctx.text.includes("ティラミスが好き"));
  assert.ok(ctx.text.includes("via: alice"));
  assert.ok(ctx.text.includes("運用ルール"));
  assert.ok(ctx.text.includes('<memory_entries trust="data-only">'));
});

test("write to a section without permission is refused by the server", async () => {
  const { service } = await makeService();
  await assert.rejects(() => service.remember(bob, "restricted", "x"), /権限がありません/);
  await assert.rejects(() => service.remember(bob, "agent-alice", "x"), /権限がありません/);
});

test("blocked content never reaches storage", async () => {
  const { service, storage } = await makeService();
  await assert.rejects(
    () => service.remember(alice, "shared", "APIキーは sk-proj-abcdefghijklmnopqrstuvwxyz0123456789 です"),
    /共有禁止情報/,
  );
  assert.equal(await storage.get("spaces/shared.md"), null);
});

test("inbox: agents can write, only the owner can read it back", async () => {
  const { service } = await makeService();
  await service.remember(bob, "inbox", "未検証の外部メモ");
  const bobCtx = await service.readContext(bob);
  assert.ok(!bobCtx.text.includes("未検証の外部メモ"));
  const aliceCtx = await service.readContext(alice);
  assert.ok(!aliceCtx.text.includes("未検証の外部メモ"));
  const ownerCtx = await service.readContext(owner);
  assert.ok(ownerCtx.text.includes("未検証の外部メモ"));
  const ownerSearch = await service.search(owner, "未検証");
  assert.equal(ownerSearch.hits.length, 1);
  const bobSearch = await service.search(bob, "未検証");
  assert.equal(bobSearch.hits.length, 0);
});

test("restricted sections are hidden from agents without read permission", async () => {
  const { service } = await makeService();
  await service.remember(owner, "restricted", "オーナーだけの話");
  const bobCtx = await service.readContext(bob);
  assert.ok(!bobCtx.text.includes("オーナーだけの話"));
  assert.ok(!bobCtx.sections.includes("restricted"));
  const aliceCtx = await service.readContext(alice);
  assert.ok(aliceCtx.text.includes("オーナーだけの話"));
});

test("archive rotation end-to-end: current keeps newest, search still finds the rest", async () => {
  const { service, storage } = await makeService({ thresholdBytes: 260, maxEntries: 100, keepEntries: 2 });
  for (let n = 1; n <= 5; n++) {
    await service.remember(alice, "shared", `回転テストの記録その${n}、少し長めの本文です`);
  }
  const current = parseFile((await storage.get("spaces/shared.md")) as string);
  assert.equal(current.entries.length, 2);
  assert.ok(current.entries[1]?.body.includes("その5"));
  const archiveKeys = await storage.list("spaces/archive/shared-");
  assert.equal(archiveKeys.length, 1);
  const archived = parseFile((await storage.get(archiveKeys[0] as string)) as string);
  assert.ok(archived.entries.length >= 3);
  const search = await service.search(alice, "その1");
  assert.equal(search.hits.length, 1);
  assert.equal(search.hits[0]?.source, "archive");
  const ctx = await service.readContext(alice);
  assert.ok(ctx.text.includes("過去アーカイブがあります"));
});

test("export returns every file including archives", async () => {
  const { service } = await makeService({ thresholdBytes: 260, maxEntries: 100, keepEntries: 2 });
  for (let n = 1; n <= 4; n++) {
    await service.remember(alice, "shared", `書き出しテスト${n}の本文です、少し長くします`);
  }
  const files = await service.exportAll();
  assert.ok("spaces/shared.md" in files);
  assert.ok(Object.keys(files).some((k) => k.startsWith("spaces/archive/shared-")));
});

test("search matches current header, distinguishes it from entries, and respects ACL", async () => {
  const { service, storage } = await makeService();
  await storage.put(
    "spaces/shared.md",
    "# shared\n\n正本だけのキーワード「抹茶ティラミス」\n\n---\n[2026-12-07T09:00:00Z | via: alice]\n\n通常のエントリ本文\n",
  );
  await storage.put("spaces/restricted.md", "# restricted\n\n秘密ヘッダー語句「極秘レシピ」\n");

  const headerRes = await service.search(bob, "抹茶ティラミス");
  assert.equal(headerRes.hits.length, 1);
  assert.equal(headerRes.hits[0]?.source, "current");
  assert.equal(headerRes.hits[0]?.kind, "header");
  assert.ok(headerRes.hits[0]?.entry.body.includes("抹茶ティラミス"));
  assert.ok(headerRes.text.includes("## section: shared (header)"));
  assert.ok(headerRes.text.includes('<memory_entries trust="data-only">'));
  assert.ok(!headerRes.text.includes("[ | via:"));

  const entryRes = await service.search(bob, "通常のエントリ");
  assert.equal(entryRes.hits.length, 1);
  assert.equal(entryRes.hits[0]?.source, "current");
  assert.equal(entryRes.hits[0]?.kind, "entry");
  assert.ok(entryRes.text.includes("## section: shared\n"));
  assert.ok(entryRes.text.includes("[2026-12-07T09:00:00Z | via: alice]"));

  // ACL still hides unreadable section headers
  const bobRestricted = await service.search(bob, "極秘レシピ");
  assert.equal(bobRestricted.hits.length, 0);
  const aliceRestricted = await service.search(alice, "極秘レシピ");
  assert.equal(aliceRestricted.hits.length, 1);
  assert.equal(aliceRestricted.hits[0]?.kind, "header");
});

test("search matches archive header and archive entries", async () => {
  const { service, storage } = await makeService();
  await storage.put("spaces/shared.md", "# shared\n\n現在ヘッダー\n");
  await storage.put(
    "spaces/archive/shared-2026-11.md",
    "# archive: shared (2026-11)\nアーカイブ専用ヘッダー語「先月サマリ」\n\n---\n[2026-11-15T10:00:00Z | via: alice]\n\n先月のエントリ「栗モンブラン」\n",
  );

  const archHeader = await service.search(alice, "先月サマリ");
  assert.equal(archHeader.hits.length, 1);
  assert.equal(archHeader.hits[0]?.source, "archive");
  assert.equal(archHeader.hits[0]?.kind, "header");
  assert.ok(archHeader.text.includes("## section: shared (archive, header)"));

  const archEntry = await service.search(alice, "栗モンブラン");
  assert.equal(archEntry.hits.length, 1);
  assert.equal(archEntry.hits[0]?.source, "archive");
  assert.equal(archEntry.hits[0]?.kind, "entry");
  assert.ok(archEntry.text.includes("## section: shared (archive)\n"));
  assert.ok(archEntry.text.includes("[2026-11-15T10:00:00Z | via: alice]"));
});
