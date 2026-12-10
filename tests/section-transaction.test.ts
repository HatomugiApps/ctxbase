import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { promisify } from "node:util";

import {
  InMemoryStorage,
  MemoryService,
  StorageAppendExecutor,
  byteLength,
  createSectionTransactionJournal,
  executeSectionTransaction,
  headerHistoryPrefix,
  inspectPendingTransactions,
  parseFile,
  prepareAppendTransaction,
  recoverSectionTransaction,
  renderFile,
  sha256Hex,
  transactionKey,
  type AgentIdentity,
  type CtxbaseConfig,
  type Entry,
  type StoragePort,
} from "../src/core/index.js";
import { SectionAppender } from "../src/worker/append-do.js";
import { createWorker } from "../src/worker/index.js";
import { R2Storage } from "../src/worker/r2-storage.js";

const execFileAsync = promisify(execFile);
const ORIGIN = "https://ctxbase.example.test";
const OAUTH_SECRET = "test-oauth-secret";

function ownerHeaders(token = "owner-token"): Record<string, string> {
  return { authorization: `Bearer ${token}`, "content-type": "application/json" };
}

async function baseConfig(archive = { thresholdBytes: 32768, maxEntries: 100, keepEntries: 20 }): Promise<CtxbaseConfig> {
  return {
    ownerTokenSha256: await sha256Hex("owner-token"),
    knownSections: ["shared", "work", "secret", "inbox"],
    agents: [
      { id: "alice", tokenSha256: await sha256Hex("alice-token"), read: ["shared", "work"], write: ["shared", "work", "inbox"] },
      { id: "bob", tokenSha256: await sha256Hex("bob-token"), read: ["shared"], write: ["shared", "inbox"] },
    ],
    archive,
  };
}

async function rpc(
  worker: ReturnType<typeof createWorker>,
  method: string,
  params: unknown,
  token = "alice-token",
) {
  const res = await worker.fetch(
    new Request(`${ORIGIN}/mcp`, {
      method: "POST",
      headers: { authorization: `Bearer ${token}`, "content-type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
    }),
  );
  return { status: res.status, json: (await res.json()) as any };
}

test("single-object append (no rotation) creates no journal and writes with etag CAS", async () => {
  const inner = new InMemoryStorage();
  const ops: string[] = [];
  const storage: StoragePort = {
    get: (k) => inner.get(k),
    put: async (k, v) => { ops.push(`PUT ${k}`); return inner.put(k, v); },
    delete: async (k) => { ops.push(`DEL ${k}`); return inner.delete(k); },
    list: (p) => inner.list(p),
    listDetailed: (p) => inner.listDetailed(p),
    getVersioned: async (k) => { ops.push(`GET_V ${k}`); return inner.getVersioned(k); },
    putVersioned: async (k, v, ver) => { ops.push(`PUT_V ${k}@${ver}`); return inner.putVersioned(k, v, ver); },
  };
  const executor = new StorageAppendExecutor(storage, {
    thresholdBytes: 32768,
    maxEntries: 10,
    keepEntries: 2,
  });

  const r1 = await executor.append("shared", {
    id: "ent_single_1",
    at: "2026-12-01T01:00:00.000Z",
    via: "alice",
    body: "最初の単一オブジェクト追記",
  });
  assert.equal(r1.rotated, false);
  assert.ok(r1.operationId.length > 0);
  assert.ok(!ops.some((o) => o.includes("_system/transactions/") && o.startsWith("PUT")));
  assert.ok(ops.includes("PUT_V spaces/shared.md@null"));

  ops.length = 0;
  const r2 = await executor.append("shared", {
    id: "ent_single_2",
    at: "2026-12-01T02:00:00.000Z",
    via: "bob",
    body: "2件目の単一オブジェクト追記",
  });
  assert.equal(r2.rotated, false);
  assert.ok(!ops.some((o) => o.includes("_system/transactions/") && o.startsWith("PUT")));
  assert.ok(ops.some((o) => o.startsWith("PUT_V spaces/shared.md@")));
  assert.equal(await inner.get(transactionKey("shared")), null);
});

test("diff journal stays small (O(diff)) even when appending 1 entry into a large archive", async () => {
  const storage = new InMemoryStorage();
  // Create a large existing archive (> 250 KiB)
  const bigEntries: Entry[] = [];
  for (let i = 0; i < 60; i++) {
    bigEntries.push({
      id: `ent_big_${String(i).padStart(3, "0")}`,
      at: `2026-10-${String((i % 28) + 1).padStart(2, "0")}T00:00:${String(i).padStart(2, "0")}.000Z`,
      via: "alice",
      body: `既存の大容量アーカイブ本文 #${i} ` + "あ".repeat(1500),
    });
  }
  const bigArchiveContent = renderFile("# archive: shared (2026-10)", bigEntries);
  const bigArchiveBytes = byteLength(bigArchiveContent);
  assert.ok(bigArchiveBytes > 250_000, `expected >250KB archive, got ${bigArchiveBytes}`);
  await storage.put("spaces/archive/shared-2026-10.md", bigArchiveContent);

  // Current file has 2 entries; adding 1 more with maxEntries=2, keepEntries=2 moves 1 entry to 2026-10 archive
  await storage.put(
    "spaces/shared.md",
    renderFile("# shared", [
      { id: "ent_move_oct", at: "2026-10-31T23:59:00.000Z", via: "alice", body: "1件だけ移動する記録" },
      { id: "ent_keep_dec", at: "2026-12-05T10:00:00.000Z", via: "bob", body: "手元に残る記録" },
    ]),
  );

  const curV = await storage.getVersioned("spaces/shared.md");
  const prepared = await prepareAppendTransaction({
    storage,
    section: "shared",
    entry: { id: "ent_new_dec", at: "2026-12-10T10:00:00.000Z", via: "alice", body: "新着の記録" },
    archive: { thresholdBytes: 1024 * 1024, maxEntries: 2, keepEntries: 2 },
    currentVersioned: curV,
  });

  assert.equal(prepared.needsJournal, true);
  assert.ok(prepared.transaction !== null);
  const journalJson = JSON.stringify(prepared.transaction);
  const journalBytes = byteLength(journalJson);
  assert.ok(
    journalBytes < 4096,
    `diff journal must remain O(diff) (<4KB), got ${journalBytes} bytes vs archive ${bigArchiveBytes} bytes`,
  );
  assert.ok(!journalJson.includes("既存の大容量アーカイブ本文"), "journal must never embed existing archive body");

  // Execute and verify the large archive now has 61 entries with no corruption
  await createSectionTransactionJournal(storage, prepared.transaction!);
  await executeSectionTransaction(storage, prepared.transaction!);
  assert.equal(await storage.get(transactionKey("shared")), null);

  const afterArchive = parseFile((await storage.get("spaces/archive/shared-2026-10.md")) as string);
  assert.equal(afterArchive.entries.length, 61);
  assert.ok(afterArchive.entries.some((e) => e.id === "ent_move_oct"));
});

test("archive month is determined by each moved entry's own UTC year-month, never the newest entry's month", async () => {
  const storage = new InMemoryStorage();
  await storage.put(
    "spaces/shared.md",
    renderFile("# shared", [
      { id: "ent_m_oct", at: "2026-10-15T12:00:00.000Z", via: "alice", body: "10月の記憶" },
      { id: "ent_m_nov", at: "2026-11-20T18:30:00.000Z", via: "bob", body: "11月の記憶" },
    ]),
  );

  const executor = new StorageAppendExecutor(storage, {
    thresholdBytes: 1024 * 1024,
    maxEntries: 2,
    keepEntries: 1,
  });
  // Appending a 2026-12 entry rotates both 2026-10 and 2026-11 entries out
  const res = await executor.append("shared", {
    id: "ent_m_dec",
    at: "2026-12-10T01:00:00.000Z",
    via: "alice",
    body: "12月の記憶",
  });
  assert.equal(res.rotated, true);

  const oct = parseFile((await storage.get("spaces/archive/shared-2026-10.md")) as string);
  const nov = parseFile((await storage.get("spaces/archive/shared-2026-11.md")) as string);
  const decArchive = await storage.get("spaces/archive/shared-2026-12.md");
  const cur = parseFile((await storage.get("spaces/shared.md")) as string);

  assert.deepEqual(oct.entries.map((e) => e.id), ["ent_m_oct"]);
  assert.deepEqual(nov.entries.map((e) => e.id), ["ent_m_nov"]);
  assert.equal(decArchive, null, "newest entry's month must not be used for older entries");
  assert.deepEqual(cur.entries.map((e) => e.id), ["ent_m_dec"]);
});

test("header updates always write history, prune to last 5 generations, and require expectedHeaderSha256 (400/409)", async () => {
  const storage = new InMemoryStorage();
  const worker = createWorker({ storage, config: await baseConfig(), oauthSecret: OAUTH_SECRET });

  // Missing expectedHeaderSha256 -> 400
  const missingSha = await worker.fetch(
    new Request(`${ORIGIN}/setup/header`, {
      method: "POST",
      headers: ownerHeaders(),
      body: JSON.stringify({ section: "shared", header: "# shared v1" }),
    }),
  );
  assert.equal(missingSha.status, 400);
  assert.equal(((await missingSha.json()) as any).error, "invalid_argument");

  // Wrong expectedHeaderSha256 -> 409 without overwriting
  const wrongSha = await worker.fetch(
    new Request(`${ORIGIN}/setup/header`, {
      method: "POST",
      headers: ownerHeaders(),
      body: JSON.stringify({
        section: "shared",
        header: "# shared v1",
        expectedHeaderSha256: "f".repeat(64),
      }),
    }),
  );
  assert.equal(wrongSha.status, 409);
  assert.equal(((await wrongSha.json()) as any).error, "conflict");
  assert.equal(await storage.get("spaces/shared.md"), null);

  // Perform 7 sequential header updates; verify 5 generations remain and metadata is intact
  let expectedSha = await sha256Hex("");
  for (let i = 1; i <= 7; i++) {
    const nextHeader = `# shared\n\n世代 ${i}`;
    const res = await worker.fetch(
      new Request(`${ORIGIN}/setup/header`, {
        method: "POST",
        headers: ownerHeaders(),
        body: JSON.stringify({
          section: "shared",
          header: nextHeader,
          expectedHeaderSha256: expectedSha,
        }),
      }),
    );
    assert.equal(res.status, 200);
    const json = (await res.json()) as any;
    assert.ok(typeof json.operationId === "string" && json.operationId.length > 0);
    const sec = json.sections.find((s: any) => s.name === "shared");
    assert.equal(sec.header, nextHeader);
    expectedSha = sec.headerSha256;
  }

  // Re-using an old expectedHeaderSha256 fails with 409 and never clobbers generation 7
  const stale = await worker.fetch(
    new Request(`${ORIGIN}/setup/header`, {
      method: "POST",
      headers: ownerHeaders(),
      body: JSON.stringify({
        section: "shared",
        header: "# shared\n\n古い上書き",
        expectedHeaderSha256: await sha256Hex("# shared\n\n世代 5"),
      }),
    }),
  );
  assert.equal(stale.status, 409);
  assert.equal(parseFile((await storage.get("spaces/shared.md")) as string).header, "# shared\n\n世代 7");

  const histKeys = await storage.list(headerHistoryPrefix("shared"));
  assert.equal(histKeys.length, 5, `header history must be pruned to 5 generations, got ${histKeys.length}`);
  const newestHist = (await storage.get(histKeys[histKeys.length - 1]!)) as string;
  assert.ok(newestHist.includes("<!-- operationType: direct_header -->"));
  assert.ok(newestHist.includes("世代 6"), "latest history snapshot must hold previous header (generation 6)");
});

test("replaying the same journal multiple times is idempotent (no duplicate entries, no header rollback)", async () => {
  const storage = new InMemoryStorage();
  await storage.put(
    "spaces/shared.md",
    renderFile("# shared\n\n旧まとめ", [
      { id: "ent_r1", at: "2026-11-10T01:00:00.000Z", via: "alice", body: "エントリ1" },
      { id: "ent_r2", at: "2026-12-01T01:00:00.000Z", via: "bob", body: "エントリ2" },
    ]),
  );

  const curV = await storage.getVersioned("spaces/shared.md");
  const prepared = await prepareAppendTransaction({
    storage,
    section: "shared",
    entry: { id: "ent_r3", at: "2026-12-10T01:00:00.000Z", via: "alice", body: "エントリ3" },
    archive: { thresholdBytes: 1024 * 1024, maxEntries: 2, keepEntries: 1 },
    currentVersioned: curV,
  });
  const tx = prepared.transaction!;

  await createSectionTransactionJournal(storage, tx);
  await executeSectionTransaction(storage, tx);

  // Re-execute the same transaction object 3 times (simulating duplicate retries / redelivery)
  await executeSectionTransaction(storage, tx);
  await executeSectionTransaction(storage, tx);
  await storage.put(transactionKey("shared"), JSON.stringify(tx));
  const rec = await recoverSectionTransaction(storage, "shared");
  assert.equal(rec.status, "recovered");
  assert.equal(await storage.get(transactionKey("shared")), null);

  const nov = parseFile((await storage.get("spaces/archive/shared-2026-11.md")) as string);
  const dec = parseFile((await storage.get("spaces/archive/shared-2026-12.md")) as string);
  const cur = parseFile((await storage.get("spaces/shared.md")) as string);
  assert.deepEqual(nov.entries.map((e) => e.id), ["ent_r1"]);
  assert.deepEqual(dec.entries.map((e) => e.id), ["ent_r2"]);
  assert.deepEqual(cur.entries.map((e) => e.id), ["ent_r3"]);
  assert.equal(cur.header, "# shared\n\n旧まとめ");
});

test("concurrent operations: same-section appends with rotation, append+header, and parallel independent sections", async () => {
  const inner = new InMemoryStorage();
  const delay = () => new Promise((r) => setTimeout(r, 3));
  const slowStorage: StoragePort = {
    async get(k) { await delay(); return inner.get(k); },
    async put(k, v) { await delay(); return inner.put(k, v); },
    async delete(k) { await delay(); return inner.delete(k); },
    list: (p) => inner.list(p),
    listDetailed: (p) => inner.listDetailed(p),
    async getVersioned(k) { await delay(); return inner.getVersioned(k); },
    async putVersioned(k, v, ver) { await delay(); return inner.putVersioned(k, v, ver); },
  };
  const executor = new StorageAppendExecutor(slowStorage, {
    thresholdBytes: 1024 * 1024,
    maxEntries: 3,
    keepEntries: 2,
  });

  // Fire 8 concurrent appends on `shared` (forcing multiple archive rotations) AND 4 concurrent appends on `work`
  const sharedIds: string[] = [];
  const workIds: string[] = [];
  const tasks: Promise<unknown>[] = [];
  for (let i = 0; i < 8; i++) {
    const id = `ent_conc_s_${i}`;
    sharedIds.push(id);
    tasks.push(
      executor.append("shared", {
        id,
        at: `2026-12-${String(i + 1).padStart(2, "0")}T00:00:00.000Z`,
        via: i % 2 === 0 ? "alice" : "bob",
        body: `同時追記 shared #${i}`,
      }),
    );
  }
  for (let i = 0; i < 4; i++) {
    const id = `ent_conc_w_${i}`;
    workIds.push(id);
    tasks.push(
      executor.append("work", {
        id,
        at: `2026-12-${String(i + 1).padStart(2, "0")}T00:00:00.000Z`,
        via: "alice",
        body: `並行追記 work #${i}`,
      }),
    );
  }
  await Promise.all(tasks);

  const collectIds = async (section: string) => {
    const ids: string[] = [];
    const cur = await inner.get(`spaces/${section}.md`);
    if (cur) ids.push(...parseFile(cur).entries.map((e) => e.id!));
    for (const k of await inner.list(`spaces/archive/${section}-`)) {
      ids.push(...parseFile((await inner.get(k)) as string).entries.map((e) => e.id!));
    }
    return ids;
  };

  const gotShared = await collectIds("shared");
  const gotWork = await collectIds("work");
  assert.equal(gotShared.length, new Set(gotShared).size, "no duplicate IDs in shared");
  assert.deepEqual([...gotShared].sort(), [...sharedIds].sort(), "no lost entries in shared");
  assert.equal(gotWork.length, new Set(gotWork).size, "no duplicate IDs in work");
  assert.deepEqual([...gotWork].sort(), [...workIds].sort(), "no lost entries in work");
  assert.deepEqual(await inner.list("_system/transactions/"), [], "all journals cleaned up");
});

test("read recovery & ACL isolation: readable pending journal recovers or stops with 503; unreadable journal never leaks or blocks other agents", async () => {
  const inner = new InMemoryStorage();
  const gets: string[] = [];
  const storage: StoragePort = {
    async get(k) { gets.push(k); return inner.get(k); },
    put: (k, v) => inner.put(k, v),
    delete: (k) => inner.delete(k),
    list: (p) => inner.list(p),
    listDetailed: (p) => inner.listDetailed(p),
    async getVersioned(k) { gets.push(k); return inner.getVersioned(k); },
    putVersioned: (k, v, ver) => inner.putVersioned(k, v, ver),
  };
  const cfg = await baseConfig();
  const worker = createWorker({ storage, config: cfg, oauthSecret: OAUTH_SECRET });

  // Seed `shared` (readable by bob) and `secret` (unreadable by bob)
  await inner.put(
    "spaces/shared.md",
    renderFile("# shared", [
      { id: "ent_s_ok", at: "2026-12-01T00:00:00.000Z", via: "bob", body: "ボブの正常データ" },
    ]),
  );
  // Put a corrupt journal on `secret` (unreadable by bob)
  await inner.put("_system/transactions/secret.json", "{corrupt-json-secret");

  // Bob's read_context and search must succeed (200), never read secret's journal, never leak "secret" or 503
  gets.length = 0;
  const bobCtx = await rpc(worker, "tools/call", { name: "read_context", arguments: {} }, "bob-token");
  assert.equal(bobCtx.status, 200);
  assert.equal(bobCtx.json.result.isError, false);
  assert.ok(bobCtx.json.result.content[0].text.includes("ボブの正常データ"));
  assert.ok(!bobCtx.json.result.content[0].text.includes("secret"));
  assert.ok(!gets.includes("_system/transactions/secret.json"));

  gets.length = 0;
  const bobSearch = await rpc(worker, "tools/call", { name: "search", arguments: { query: "正常データ" } }, "bob-token");
  assert.equal(bobSearch.status, 200);
  assert.equal(bobSearch.json.result.isError, false);
  assert.ok(!gets.includes("_system/transactions/secret.json"));

  // Now put a VALID pending journal on `shared` (representing crash before writing archive/current)
  const curV = await inner.getVersioned("spaces/shared.md");
  const prepared = await prepareAppendTransaction({
    storage: inner,
    section: "shared",
    entry: { id: "ent_s_pend", at: "2026-12-05T00:00:00.000Z", via: "bob", body: "復旧されるべき追記" },
    archive: { thresholdBytes: 1024 * 1024, maxEntries: 1, keepEntries: 1 },
    currentVersioned: curV,
  });
  await createSectionTransactionJournal(inner, prepared.transaction!);

  // Bob's read_context triggers automatic roll-forward recovery and sees the consistent post-tx state!
  const recoveredCtx = await rpc(worker, "tools/call", { name: "read_context", arguments: {} }, "bob-token");
  assert.equal(recoveredCtx.status, 200);
  assert.ok(recoveredCtx.json.result.content[0].text.includes("復旧されるべき追記"));
  assert.equal(await inner.get("_system/transactions/shared.json"), null);

  // Now corrupt `shared`'s journal -> Bob's read_context and search MUST stop with HTTP 503 and sanitized message (no key/opId)
  await inner.put("_system/transactions/shared.json", "{broken-shared-journal");
  const failedRead = await rpc(worker, "tools/call", { name: "read_context", arguments: {} }, "bob-token");
  assert.equal(failedRead.status, 503);
  assert.equal(failedRead.json.error.data.error, "transaction_invalid");
  assert.ok(failedRead.json.error.message.includes("shared"));
  assert.ok(!failedRead.json.error.message.includes("_system/transactions/"));

  const failedSearch = await rpc(worker, "tools/call", { name: "search", arguments: { query: "追記" } }, "bob-token");
  assert.equal(failedSearch.status, 503);
  assert.equal(failedSearch.json.error.data.error, "transaction_invalid");

  // Broken journal must NOT be auto-deleted
  assert.equal(await inner.get("_system/transactions/shared.json"), "{broken-shared-journal");
});

test("diagnostics & POST /setup/recovery/transactions expose metadata without plaintext and only roll-forward", async () => {
  const storage = new InMemoryStorage();
  const worker = createWorker({ storage, config: await baseConfig(), oauthSecret: OAUTH_SECRET });

  await storage.put(
    "spaces/shared.md",
    renderFile("# shared", [
      { id: "ent_d1", at: "2026-11-01T00:00:00.000Z", via: "alice", body: "極秘メモリ本文トークンXYZ" },
    ]),
  );
  const curV = await storage.getVersioned("spaces/shared.md");
  const prepared = await prepareAppendTransaction({
    storage,
    section: "shared",
    entry: { id: "ent_d2", at: "2026-12-01T00:00:00.000Z", via: "alice", body: "未完了追記の極秘本文ABC" },
    archive: { thresholdBytes: 1024 * 1024, maxEntries: 1, keepEntries: 1 },
    currentVersioned: curV,
  });
  await createSectionTransactionJournal(storage, prepared.transaction!);

  // Diagnostics exposes pending transaction metadata without leaking memory plaintext
  const diagRes = await worker.fetch(
    new Request(`${ORIGIN}/setup/diagnostics`, { headers: ownerHeaders() }),
  );
  assert.equal(diagRes.status, 200);
  const diagText = await diagRes.text();
  assert.ok(!diagText.includes("極秘メモリ本文トークンXYZ"));
  assert.ok(!diagText.includes("未完了追記の極秘本文ABC"));
  const diag = JSON.parse(diagText) as any;
  assert.equal(diag.pendingTransactionCount, 1);
  assert.equal(diag.pendingTransactions[0].section, "shared");
  assert.equal(diag.pendingTransactions[0].valid, true);
  assert.equal(diag.pendingTransactions[0].operationId, prepared.operationId);

  // Unknown fields (e.g., manual delete action) are rejected with 400
  const badRec = await worker.fetch(
    new Request(`${ORIGIN}/setup/recovery/transactions`, {
      method: "POST",
      headers: ownerHeaders(),
      body: JSON.stringify({ action: "delete", section: "shared" }),
    }),
  );
  assert.equal(badRec.status, 400);

  // Valid roll-forward recovery completes the pending transaction
  const recRes = await worker.fetch(
    new Request(`${ORIGIN}/setup/recovery/transactions`, {
      method: "POST",
      headers: ownerHeaders(),
      body: JSON.stringify({}),
    }),
  );
  assert.equal(recRes.status, 200);
  const recJson = (await recRes.json()) as any;
  assert.equal(recJson.ok, true);
  assert.equal(recJson.remainingCount, 0);
  assert.equal(recJson.results[0].status, "recovered");
  assert.equal(recJson.results[0].operationId, prepared.operationId);

  // Re-running recovery on clean state is a safe noop
  const rec2 = await worker.fetch(
    new Request(`${ORIGIN}/setup/recovery/transactions`, {
      method: "POST",
      headers: ownerHeaders(),
      body: JSON.stringify({ section: "shared" }),
    }),
  );
  assert.equal(rec2.status, 200);
  assert.equal(((await rec2.json()) as any).results[0].status, "noop");
});

test("proposal save inside DO re-checks header hash when header changed during external LLM generation", async () => {
  const storage = new InMemoryStorage();
  await storage.put(
    "spaces/shared.md",
    renderFile("# shared\n\n元のまとめ", [
      { id: "ent_p1", at: "2026-12-01T00:00:00.000Z", via: "alice", body: "整理対象1" },
    ]),
  );

  let racedDuringGenerate = false;
  const raceFp = await sha256Hex(JSON.stringify(["gemini", "race-mock-v1", "https://race-mock.example.test"]));
  const worker = createWorker({
    storage,
    config: await baseConfig(),
    oauthSecret: OAUTH_SECRET,
    proposalGenerator: {
      provider: "gemini",
      model: "race-mock-v1",
      baseUrl: "https://race-mock.example.test",
      destinationFingerprint: raceFp,
      async generateFromPrompt({ section }) {
        // Simulate another owner tab updating the header while the external LLM is running!
        const curSha = await sha256Hex("# shared\n\n元のまとめ");
        const r = await worker.fetch(
          new Request(`${ORIGIN}/setup/header`, {
            method: "POST",
            headers: ownerHeaders(),
            body: JSON.stringify({
              section,
              header: "# shared\n\n生成中に別タブが更新したまとめ",
              expectedHeaderSha256: curSha,
            }),
          }),
        );
        assert.equal(r.status, 200);
        racedDuringGenerate = true;
        return {
          model: "gemini:race-mock-v1",
          summary: "競合するまとめ案",
          proposedHeader: "# shared\n\n古いベースからの提案",
          promoted: [],
          merged: [],
          dropped: [],
        };
      },
    },
  });

  const pvRes = await worker.fetch(
    new Request(`${ORIGIN}/setup/proposals/preview`, {
      method: "POST",
      headers: ownerHeaders(),
      body: JSON.stringify({ section: "shared" }),
    }),
  );
  assert.equal(pvRes.status, 200);
  const pv = (await pvRes.json()) as { snapshotId: string; destinationFingerprint: string };

  const genRes = await worker.fetch(
    new Request(`${ORIGIN}/setup/proposals/generate`, {
      method: "POST",
      headers: ownerHeaders(),
      body: JSON.stringify({
        section: "shared",
        snapshotId: pv.snapshotId,
        destinationFingerprint: pv.destinationFingerprint,
      }),
    }),
  );
  assert.equal(racedDuringGenerate, true);
  assert.equal(genRes.status, 409, "DO saveProposal must reject stale header hash after external LLM call");
  assert.equal(await storage.get("_system/proposals/shared.json"), null);
});

test("R2Storage.putVersioned sets contentType by key extension (.json vs .md) and listDetailed returns metadata", async () => {
  const stored = new Map<string, { value: string; contentType: string; etag: string }>();
  let seq = 0;
  const fakeBucket = {
    async get(key: string) {
      const hit = stored.get(key);
      if (!hit) return null;
      return { text: async () => hit.value, etag: hit.etag };
    },
    async put(key: string, value: string, opts?: { httpMetadata?: { contentType?: string }; onlyIf?: any }) {
      const cur = stored.get(key) ?? null;
      if (opts?.onlyIf?.etagDoesNotMatch === "*" && cur !== null) return null;
      if (opts?.onlyIf?.etagMatches !== undefined && cur?.etag !== opts.onlyIf.etagMatches) return null;
      const etag = `e${++seq}`;
      stored.set(key, { value, contentType: opts?.httpMetadata?.contentType ?? "", etag });
      return { etag };
    },
    async delete(key: string) {
      stored.delete(key);
    },
    async list(opts: { prefix?: string }) {
      const prefix = opts.prefix ?? "";
      return {
        objects: [...stored.entries()]
          .filter(([k]) => k.startsWith(prefix))
          .map(([key, v]) => ({ key, size: byteLength(v.value), etag: v.etag, uploaded: new Date("2026-12-10T00:00:00.000Z") })),
        truncated: false,
      };
    },
  } as unknown as R2Bucket;

  const r2 = new R2Storage(fakeBucket);
  const vMd = await r2.putVersioned("spaces/shared.md", "<!-- ctxbase:format=2 -->\n# shared\n", null);
  const vJson = await r2.putVersioned("_system/transactions/shared.json", '{"schemaVersion":1}', null);
  assert.ok(vMd !== null && vJson !== null);
  assert.equal(stored.get("spaces/shared.md")?.contentType, "text/markdown; charset=utf-8");
  assert.equal(stored.get("_system/transactions/shared.json")?.contentType, "application/json; charset=utf-8");

  const detailed = await r2.listDetailed("_system/transactions/");
  assert.equal(detailed.length, 1);
  assert.equal(detailed[0]?.key, "_system/transactions/shared.json");
  assert.equal(detailed[0]?.etag, vJson);
  assert.equal(detailed[0]?.uploaded, "2026-12-10T00:00:00.000Z");

  // Ping operation on SectionAppender DO
  const appender = new SectionAppender({} as DurableObjectState, { CTXBASE_R2: fakeBucket });
  const pingRes = await appender.fetch(
    new Request("https://append.internal/", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ op: "ping", section: "shared" }),
    }),
  );
  assert.equal(pingRes.status, 200);
  assert.deepEqual(await pingRes.json(), { ok: true, section: "shared" });
});

test("admin CLI supports diagnostics, recovery transactions, and header set with expectedHeaderSha256", async () => {
  const storage = new InMemoryStorage();
  const worker = createWorker({ storage, config: await baseConfig(), oauthSecret: OAUTH_SECRET });
  await storage.put(
    "spaces/shared.md",
    renderFile("# shared\n\nCLI前のまとめ", [
      { id: "ent_cli_1", at: "2026-11-05T00:00:00.000Z", via: "alice", body: "CLIテスト記録" },
    ]),
  );

  // Leave one pending transaction to exercise CLI diagnostics + recovery transactions
  const curV = await storage.getVersioned("spaces/shared.md");
  const prepared = await prepareAppendTransaction({
    storage,
    section: "shared",
    entry: { id: "ent_cli_2", at: "2026-12-05T00:00:00.000Z", via: "bob", body: "CLI復旧対象記録" },
    archive: { thresholdBytes: 1024 * 1024, maxEntries: 1, keepEntries: 1 },
    currentVersioned: curV,
  });
  await createSectionTransactionJournal(storage, prepared.transaction!);

  const server = createServer(async (req, res) => {
    const chunks: Buffer[] = [];
    for await (const c of req) chunks.push(c as Buffer);
    const body = Buffer.concat(chunks);
    const request = new Request(`http://127.0.0.1${req.url}`, {
      method: req.method,
      headers: req.headers as Record<string, string>,
      body: body.length ? body : undefined,
    });
    const response = await worker.fetch(request);
    res.writeHead(response.status, Object.fromEntries(response.headers));
    res.end(Buffer.from(await response.arrayBuffer()));
  });
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
  const port = (server.address() as AddressInfo).port;
  const baseUrl = `http://127.0.0.1:${port}`;
  const tmpDir = mkdtempSync(join(tmpdir(), "ctxbase-cli-c-"));
  const hdrFile = join(tmpDir, "header.md");
  writeFileSync(hdrFile, "# shared\n\nCLI経由の新しいまとめ", "utf8");

  const runAdmin = (cmdArgs: string[]) =>
    execFileAsync(process.execPath, ["scripts/admin.mjs", "--url", baseUrl, "--token", "owner-token", ...cmdArgs], {
      cwd: process.cwd(),
      env: { ...process.env, CTXBASE_URL: "", CTXBASE_OWNER_TOKEN: "" },
    });

  try {
    const diagOut = await runAdmin(["diagnostics"]);
    assert.ok(diagOut.stdout.includes("[未完了のトランザクション] 1 件"));
    assert.ok(diagOut.stdout.includes("shared"));
    assert.ok(!diagOut.stdout.includes("CLI復旧対象記録"));

    const recOut = await runAdmin(["recovery", "transactions"]);
    assert.ok(recOut.stdout.includes("shared: recovered"));
    assert.ok(recOut.stdout.includes("残存トランザクション: 0 件"));

    const hdrOut = await runAdmin(["header", "set", "shared", hdrFile]);
    assert.ok(hdrOut.stdout.includes("shared のまとめを更新しました"));
    assert.equal(parseFile((await storage.get("spaces/shared.md")) as string).header, "# shared\n\nCLI経由の新しいまとめ");
  } finally {
    server.close();
    rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("inspectPendingTransactions summarizes valid and invalid journals without returning body text", async () => {
  const storage = new InMemoryStorage();
  await storage.put("_system/transactions/broken.json", "{not-json");
  await storage.put("_system/transactions/BAD_KEY.json", "{}");
  const list = await inspectPendingTransactions(storage);
  assert.equal(list.length, 2);
  assert.equal(list.every((i) => i.valid === false), true);
  assert.equal(await storage.get("_system/transactions/broken.json"), "{not-json");
});
