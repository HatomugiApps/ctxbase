import assert from "node:assert/strict";
import { test } from "node:test";

import {
  FORMAT_V2_MARKER,
  InMemoryStorage,
  MAX_SECTION_NAME_LENGTH,
  MemoryService,
  StorageAppendExecutor,
  classifyArchiveKeys,
  isArchiveKeyForSection,
  listArchiveKeys,
  listInvalidArchiveKeys,
  parseArchiveKey,
  parseCurrentSectionKey,
  renderFile,
  scanArchiveKeys,
  sha256Hex,
  type AgentIdentity,
  type CtxbaseConfig,
  type StoragePort,
} from "../src/core/index.js";
import { createWorker } from "../src/worker/index.js";

class TrackingStorage implements StoragePort {
  readonly gets: string[] = [];
  readonly lists: string[] = [];
  readonly deletes: string[] = [];

  constructor(private readonly inner: InMemoryStorage = new InMemoryStorage()) {}

  async get(key: string): Promise<string | null> {
    this.gets.push(key);
    return this.inner.get(key);
  }

  async put(key: string, value: string): Promise<void> {
    return this.inner.put(key, value);
  }

  async delete(key: string): Promise<void> {
    this.deletes.push(key);
    return this.inner.delete(key);
  }

  async list(prefix: string): Promise<string[]> {
    this.lists.push(prefix);
    return this.inner.list(prefix);
  }

  async listDetailed(prefix: string) {
    this.lists.push(prefix);
    return this.inner.listDetailed(prefix);
  }

  async getVersioned(key: string) {
    return this.inner.getVersioned(key);
  }

  async putVersioned(key: string, value: string, version: string | null) {
    return this.inner.putVersioned(key, value, version);
  }

  resetTracking(): void {
    this.gets.length = 0;
    this.lists.length = 0;
    this.deletes.length = 0;
  }
}

test("parseArchiveKey and isArchiveKeyForSection handle sibling names, year-like sections, and invalid formats strictly", () => {
  // Valid sibling pairs
  assert.deepEqual(parseArchiveKey("spaces/archive/work-2026-12.md"), {
    section: "work",
    yearMonth: "2026-12",
    key: "spaces/archive/work-2026-12.md",
  });
  assert.deepEqual(parseArchiveKey("spaces/archive/work-x-2026-12.md"), {
    section: "work-x",
    yearMonth: "2026-12",
    key: "spaces/archive/work-x-2026-12.md",
  });
  assert.deepEqual(parseArchiveKey("spaces/archive/agent-a-2026-12.md"), {
    section: "agent-a",
    yearMonth: "2026-12",
    key: "spaces/archive/agent-a-2026-12.md",
  });
  assert.deepEqual(parseArchiveKey("spaces/archive/agent-a-x-2026-12.md"), {
    section: "agent-a-x",
    yearMonth: "2026-12",
    key: "spaces/archive/agent-a-x-2026-12.md",
  });
  assert.deepEqual(parseArchiveKey("spaces/archive/inbox-2026-12.md"), {
    section: "inbox",
    yearMonth: "2026-12",
    key: "spaces/archive/inbox-2026-12.md",
  });
  assert.deepEqual(parseArchiveKey("spaces/archive/inbox-x-2026-12.md"), {
    section: "inbox-x",
    yearMonth: "2026-12",
    key: "spaces/archive/inbox-x-2026-12.md",
  });
  assert.deepEqual(parseArchiveKey("spaces/archive/work-2026-2026-12.md"), {
    section: "work-2026",
    yearMonth: "2026-12",
    key: "spaces/archive/work-2026-2026-12.md",
  });

  // Boundary section length: 64 valid, 65 invalid
  const sec64 = "a".repeat(MAX_SECTION_NAME_LENGTH);
  const sec65 = "a".repeat(MAX_SECTION_NAME_LENGTH + 1);
  assert.deepEqual(parseArchiveKey(`spaces/archive/${sec64}-2026-01.md`), {
    section: sec64,
    yearMonth: "2026-01",
    key: `spaces/archive/${sec64}-2026-01.md`,
  });
  assert.equal(parseArchiveKey(`spaces/archive/${sec65}-2026-01.md`), null);
  assert.equal(parseCurrentSectionKey(`spaces/${sec64}.md`), sec64);
  assert.equal(parseCurrentSectionKey(`spaces/${sec65}.md`), null);

  // Strict section ownership checks
  assert.equal(isArchiveKeyForSection("spaces/archive/work-2026-12.md", "work"), true);
  assert.equal(isArchiveKeyForSection("spaces/archive/work-x-2026-12.md", "work"), false);
  assert.equal(isArchiveKeyForSection("spaces/archive/work-x-2026-12.md", "work-x"), true);
  assert.equal(isArchiveKeyForSection("spaces/archive/work-2026-2026-12.md", "work"), false);
  assert.equal(isArchiveKeyForSection("spaces/archive/work-2026-2026-12.md", "work-2026"), true);
  assert.equal(isArchiveKeyForSection("spaces/archive/agent-a-x-2026-12.md", "agent-a"), false);
  assert.equal(isArchiveKeyForSection("spaces/archive/agent-a-x-2026-12.md", "agent-a-x"), true);
  assert.equal(isArchiveKeyForSection("spaces/archive/inbox-x-2026-12.md", "inbox"), false);
  assert.equal(isArchiveKeyForSection("spaces/archive/inbox-x-2026-12.md", "inbox-x"), true);
  assert.equal(isArchiveKeyForSection("spaces/archive/work-2026-12.md", sec65), false);

  // Invalid months, years, extensions, casing, slashes, empty section name
  const invalidKeys = [
    "spaces/archive/work-2026-00.md",
    "spaces/archive/work-2026-13.md",
    "spaces/archive/work-0000-01.md",
    "spaces/archive/work-202-12.md",
    "spaces/archive/work-20260-12.md",
    "spaces/archive/work-2026-1.md",
    "spaces/archive/work-2026-12.md.bak",
    "spaces/archive/work-2026-12.txt",
    "spaces/archive/work-2026-12.MD",
    "spaces/archive/Work-2026-12.md",
    "spaces/archive/WORK-2026-12.md",
    "spaces/archive/work/sub-2026-12.md",
    "spaces/archive/sub/work-2026-12.md",
    "spaces/archive/-2026-12.md",
    "spaces/archive/2026-12.md",
    "spaces/archive/-work-2026-12.md",
    "spaces/archive/work_1-2026-12.md",
    `spaces/archive/${sec65}-2026-12.md`,
    "spaces/work-2026-12.md",
    "_system/config.json",
  ];
  for (const k of invalidKeys) {
    assert.equal(parseArchiveKey(k), null, `expected null for ${k}`);
  }

  // All months 01..12 are valid
  for (let m = 1; m <= 12; m++) {
    const mm = String(m).padStart(2, "0");
    assert.ok(parseArchiveKey(`spaces/archive/work-2026-${mm}.md`), `month ${mm} should be valid`);
  }
});

test("listArchiveKeys and diagnostic scan never get or auto-delete invalid keys", async () => {
  const storage = new TrackingStorage();
  await storage.put("spaces/archive/work-2026-11.md", renderFile("# archive", []));
  await storage.put("spaces/archive/work-2026-12.md", renderFile("# archive", []));
  await storage.put("spaces/archive/work-x-2026-12.md", renderFile("# archive", []));
  await storage.put("spaces/archive/work-2026-2026-12.md", renderFile("# archive", []));
  await storage.put("spaces/archive/work-2026-00.md", "# bad month 00");
  await storage.put("spaces/archive/work-2026-13.md", "# bad month 13");
  await storage.put("spaces/archive/work-2026-12.md.bak", "# extra ext");
  await storage.put("spaces/archive/Work-2026-12.md", "# uppercase");
  await storage.put("spaces/archive/work/nested-2026-12.md", "# slash");
  await storage.put("spaces/archive/-2026-12.md", "# empty section");

  storage.resetTracking();

  const workArchives = await listArchiveKeys(storage, "work");
  assert.deepEqual(
    workArchives.map((a) => a.key),
    ["spaces/archive/work-2026-11.md", "spaces/archive/work-2026-12.md"],
  );
  assert.deepEqual(storage.gets, [], "listArchiveKeys must never call storage.get");
  assert.deepEqual(storage.deletes, [], "listArchiveKeys must never delete invalid keys");

  const scan = await scanArchiveKeys(storage);
  assert.deepEqual(
    scan.valid.map((a) => `${a.section}@${a.yearMonth}`),
    ["work@2026-11", "work@2026-12", "work-2026@2026-12", "work-x@2026-12"],
  );
  assert.equal(scan.invalid.length, 6);
  const byKey = new Map(scan.invalid.map((i) => [i.key, i]));
  assert.equal(byKey.get("spaces/archive/work-2026-00.md")?.reason, "invalid_year_month");
  assert.equal(byKey.get("spaces/archive/work-2026-13.md")?.reason, "invalid_year_month");
  assert.equal(byKey.get("spaces/archive/work-2026-12.md.bak")?.reason, "invalid_extension");
  assert.equal(byKey.get("spaces/archive/Work-2026-12.md")?.reason, "invalid_section_name");
  assert.equal(byKey.get("spaces/archive/work/nested-2026-12.md")?.reason, "nested_path");
  assert.equal(byKey.get("spaces/archive/-2026-12.md")?.reason, "empty_section");
  for (const item of scan.invalid) {
    assert.equal(item.autoDeleted, false);
    assert.ok(item.message.includes("自動削除していません"));
  }
  assert.deepEqual(storage.gets, [], "scanArchiveKeys must never call storage.get");
  assert.deepEqual(storage.deletes, [], "scanArchiveKeys must never auto-delete invalid keys");

  const invalidOnly = await listInvalidArchiveKeys(storage);
  assert.deepEqual(invalidOnly, scan.invalid);

  // Confirm all invalid objects still exist verbatim in storage
  assert.equal(await storage.get("spaces/archive/work-2026-13.md"), "# bad month 13");
  assert.equal(await storage.get("spaces/archive/work-2026-12.md.bak"), "# extra ext");

  // Pure helper matches storage scan
  const pure = classifyArchiveKeys([
    "spaces/work.md",
    "spaces/archive/work-2026-12.md",
    "spaces/archive/work-2026-13.md",
  ]);
  assert.equal(pure.valid.length, 1);
  assert.equal(pure.invalid.length, 1);
});

test("regression: prefix-colliding sibling archives are NEVER fetched via storage.get on read_context or search", async () => {
  const storage = new TrackingStorage();
  const archive = { thresholdBytes: 32768, maxEntries: 100, keepEntries: 20 };
  const config: CtxbaseConfig = {
    ownerTokenSha256: await sha256Hex("owner-token"),
    knownSections: ["shared", "work", "work-x", "work-2026", "inbox", "inbox-x"],
    agents: [
      { id: "a", read: ["work", "inbox-x"], write: ["work", "inbox"] },
      { id: "a-x", read: ["work-x"], write: ["work-x"] },
    ],
    archive,
  };
  const service = new MemoryService(storage, config, new StorageAppendExecutor(storage, archive));

  const agentA: AgentIdentity = { id: "a", role: "agent" };
  const agentAX: AgentIdentity = { id: "a-x", role: "agent" };
  const owner: AgentIdentity = { id: "owner", role: "owner" };

  // `work` has current only (NO archive). `work-x`, `work-2026`, `agent-a-x`, `inbox`, invalid `work-2026-13` DO have archives.
  await storage.put(
    "spaces/work.md",
    renderFile("# work", [{ id: "ent_w1", at: "2026-12-10T01:00:00.000Z", via: "a", body: "共通語句 work本体" }]),
  );
  await storage.put(
    "spaces/archive/work-x-2026-12.md",
    renderFile("# archive: work-x", [
      { id: "ent_wx1", at: "2026-12-10T02:00:00.000Z", via: "a-x", body: "共通語句 極秘work-xアーカイブ" },
    ]),
  );
  await storage.put(
    "spaces/archive/work-2026-2026-12.md",
    renderFile("# archive: work-2026", [
      { id: "ent_w2026", at: "2026-12-10T03:00:00.000Z", via: "owner", body: "共通語句 極秘work-2026アーカイブ" },
    ]),
  );
  await storage.put("spaces/archive/work-2026-13.md", "<!-- ctxbase:format=999 -->\n共通語句 壊れた無効月アーカイブ\n");
  await storage.put(
    "spaces/agent-a.md",
    renderFile("# agent-a", [{ id: "ent_aa1", at: "2026-12-10T04:00:00.000Z", via: "a", body: "共通語句 agent-a本体" }]),
  );
  await storage.put(
    "spaces/archive/agent-a-x-2026-12.md",
    renderFile("# archive: agent-a-x", [
      { id: "ent_aax1", at: "2026-12-10T05:00:00.000Z", via: "a-x", body: "共通語句 極秘agent-a-xアーカイブ" },
    ]),
  );
  await storage.put(
    "spaces/archive/inbox-2026-12.md",
    renderFile("# archive: inbox", [
      { id: "ent_inb1", at: "2026-12-10T06:00:00.000Z", via: "a", body: "共通語句 極秘inboxアーカイブ" },
    ]),
  );
  await storage.put(
    "spaces/archive/inbox-x-2026-12.md",
    renderFile("# archive: inbox-x", [
      { id: "ent_inbx1", at: "2026-12-10T07:00:00.000Z", via: "owner", body: "共通語句 inbox-xアーカイブ" },
    ]),
  );

  storage.resetTracking();
  const ctxA = await service.readContext(agentA);
  assert.ok(!ctxA.text.includes("section: work には過去アーカイブがあります"), "work must not report sibling archive");
  assert.ok(!ctxA.text.includes("section: agent-a には過去アーカイブがあります"), "agent-a must not report agent-a-x archive");
  assert.ok(ctxA.text.includes("section: inbox-x には過去アーカイブがあります"), "inbox-x archive-only readable section must show notice");
  assert.ok(!ctxA.text.includes("work-x"));
  assert.ok(!ctxA.text.includes("work-2026"));
  assert.ok(!ctxA.text.includes("agent-a-x"));
  assert.ok(!ctxA.text.includes("極秘"));

  // Storage fake assertion: sibling archive keys were NEVER passed to storage.get()
  const forbiddenKeys = [
    "spaces/archive/work-x-2026-12.md",
    "spaces/archive/work-2026-2026-12.md",
    "spaces/archive/work-2026-13.md",
    "spaces/archive/agent-a-x-2026-12.md",
    "spaces/archive/inbox-2026-12.md",
  ];
  for (const fk of forbiddenKeys) {
    assert.ok(!storage.gets.includes(fk), `readContext must never get forbidden key: ${fk}`);
  }

  storage.resetTracking();
  const searchA = await service.search(agentA, "共通語句");
  assert.deepEqual(
    searchA.hits.map((h) => `${h.section}:${h.source}`),
    ["inbox-x:archive", "agent-a:current", "work:current"],
  );
  assert.ok(!searchA.text.includes("極秘"));
  assert.ok(!searchA.text.includes("work-x"));
  assert.ok(!searchA.text.includes("agent-a-x"));
  for (const fk of forbiddenKeys) {
    assert.ok(!storage.gets.includes(fk), `search must never get forbidden key: ${fk}`);
  }

  // agent-a-x CAN read its own private archive (agent-a-x) and work-x, but NOT agent-a or work
  storage.resetTracking();
  const searchAX = await service.search(agentAX, "共通語句");
  assert.deepEqual(
    searchAX.hits.map((h) => `${h.section}:${h.source}`),
    ["agent-a-x:archive", "work-x:archive"],
  );
  assert.ok(!storage.gets.includes("spaces/work.md"));
  assert.ok(!storage.gets.includes("spaces/agent-a.md"));
  assert.ok(!storage.gets.includes("spaces/archive/inbox-2026-12.md"));

  // Owner sees every valid section and archive, still never reads invalid key work-2026-13.md
  storage.resetTracking();
  const searchOwner = await service.search(owner, "共通語句");
  assert.equal(searchOwner.totalHits, 7);
  assert.ok(!storage.gets.includes("spaces/archive/work-2026-13.md"), "invalid archive key must never be fetched even by owner");
});

test("archive-only section: missing spaces/work.md with only work-x archive does not mix into work; readable archive-only section is searchable", async () => {
  const storage = new TrackingStorage();
  const archive = { thresholdBytes: 32768, maxEntries: 100, keepEntries: 20 };
  const config: CtxbaseConfig = {
    ownerTokenSha256: await sha256Hex("owner-token"),
    knownSections: ["work"],
    agents: [
      { id: "work-reader", read: ["work"], write: [] },
      { id: "work-x-reader", read: ["work-x"], write: [] },
      { id: "unrelated", read: ["shared"], write: [] },
    ],
    archive,
  };
  const service = new MemoryService(storage, config, new StorageAppendExecutor(storage, archive));

  // spaces/work.md does NOT exist; only spaces/archive/work-x-2026-12.md exists!
  await storage.put(
    "spaces/archive/work-x-2026-12.md",
    renderFile("# archive: work-x (2026-12)", [
      { id: "ent_only_wx", at: "2026-12-01T10:00:00.000Z", via: "owner", body: "アーカイブ単独レコード" },
    ]),
  );

  // work-reader must NOT get work-x archive and must NOT see archive notice
  storage.resetTracking();
  const workCtx = await service.readContext({ id: "work-reader", role: "agent" });
  assert.deepEqual(workCtx.sections, []);
  assert.ok(workCtx.text.includes("読み取り可能な欄はまだありません"));
  assert.ok(!workCtx.text.includes("過去アーカイブ"));
  assert.ok(!workCtx.text.includes("work-x"));
  assert.ok(!storage.gets.includes("spaces/archive/work-x-2026-12.md"));

  storage.resetTracking();
  const workSearch = await service.search({ id: "work-reader", role: "agent" }, "アーカイブ単独レコード");
  assert.equal(workSearch.totalHits, 0);
  assert.ok(!storage.gets.includes("spaces/archive/work-x-2026-12.md"));

  // work-x-reader CAN see archive notice in read_context and CAN search the archive-only section
  const wxCtx = await service.readContext({ id: "work-x-reader", role: "agent" });
  assert.deepEqual(wxCtx.sections, ["work-x"]);
  assert.ok(wxCtx.text.includes("section: work-x には過去アーカイブがあります"));

  const wxSearch = await service.search({ id: "work-x-reader", role: "agent" }, "アーカイブ単独レコード");
  assert.equal(wxSearch.totalHits, 1);
  assert.equal(wxSearch.hits[0]?.section, "work-x");
  assert.equal(wxSearch.hits[0]?.source, "archive");

  // unrelated agent sees neither existence nor content
  storage.resetTracking();
  const unrelCtx = await service.readContext({ id: "unrelated", role: "agent" });
  assert.deepEqual(unrelCtx.sections, []);
  assert.ok(!unrelCtx.text.includes("work-x"));
  assert.ok(!storage.gets.includes("spaces/archive/work-x-2026-12.md"));
});

test("fault isolation & indistinguishability: corrupt unreadable current/archive never leaks errors or alters responses vs nonexistent sections", async () => {
  const archive = { thresholdBytes: 32768, maxEntries: 100, keepEntries: 20 };
  const baseConfig: CtxbaseConfig = {
    ownerTokenSha256: await sha256Hex("owner-token"),
    knownSections: ["shared"],
    agents: [{ id: "bob", read: ["shared"], write: ["shared"] }],
    archive,
  };
  const bob: AgentIdentity = { id: "bob", role: "agent" };
  const sharedDoc = renderFile("# shared", [
    { id: "ent_s1", at: "2026-12-10T00:00:00.000Z", via: "bob", body: "ボブの通常メモ" },
  ]);

  // Environment 1: unreadable sections do NOT exist at all
  const storageEmpty = new InMemoryStorage();
  await storageEmpty.put("spaces/shared.md", sharedDoc);
  const svcEmpty = new MemoryService(storageEmpty, baseConfig, new StorageAppendExecutor(storageEmpty, archive));

  // Environment 2: unreadable sections exist with corrupt current, corrupt archive, and sibling-prefix corrupt archive
  const storageCorrupt = new InMemoryStorage();
  await storageCorrupt.put("spaces/shared.md", sharedDoc);
  await storageCorrupt.put("spaces/secret.md", "<!-- ctxbase:format=999 -->\n# broken\nボブの通常メモ");
  await storageCorrupt.put(
    "spaces/archive/shared-secret-2026-12.md",
    [
      FORMAT_V2_MARKER,
      "# broken dup",
      "---",
      "[2026-12-10T01:00:00Z | via: owner]",
      "<!-- ctxbase:entry=ent_dup -->",
      "",
      "秘密キーワード",
      "---",
      "[2026-12-10T02:00:00Z | via: owner]",
      "<!-- ctxbase:entry=ent_dup -->",
      "",
      "ボブの通常メモ",
    ].join("\n"),
  );
  await storageCorrupt.put("spaces/archive/inbox-2026-12.md", "<!-- ctxbase:format=bad -->\n秘密キーワード");
  const svcCorrupt = new MemoryService(storageCorrupt, baseConfig, new StorageAppendExecutor(storageCorrupt, archive));

  // read_context must be byte-for-byte identical
  const ctx1 = await svcEmpty.readContext(bob);
  const ctx2 = await svcCorrupt.readContext(bob);
  assert.equal(ctx2.text, ctx1.text);
  assert.deepEqual(ctx2.sections, ctx1.sections);

  // search with matches must be byte-for-byte identical
  const hit1 = await svcEmpty.search(bob, "通常メモ");
  const hit2 = await svcCorrupt.search(bob, "通常メモ");
  assert.equal(hit2.text, hit1.text);
  assert.equal(hit2.totalHits, hit1.totalHits);

  // search with 0 readable hits (even when unreadable sections contain the query!) must be byte-for-byte identical
  const miss1 = await svcEmpty.search(bob, "秘密キーワード");
  const miss2 = await svcCorrupt.search(bob, "秘密キーワード");
  assert.equal(miss2.text, miss1.text);
  assert.equal(miss2.totalHits, 0);

  // remember to nonexistent vs existing unreadable section must produce identical permission_denied error shape
  let errNonexistent: unknown;
  let errExisting: unknown;
  try {
    await svcEmpty.remember(bob, "secret", "test");
  } catch (e) {
    errNonexistent = e;
  }
  try {
    await svcCorrupt.remember(bob, "secret", "test");
  } catch (e) {
    errExisting = e;
  }
  assert.equal((errNonexistent as Error).message, (errExisting as Error).message);
});

test("/setup/status and /setup/diagnostics count archives strictly and report invalid keys without deleting them", async () => {
  const storage = new InMemoryStorage();
  const ownerHash = await sha256Hex("owner-token");
  const worker = createWorker({
    storage,
    config: {
      ownerTokenSha256: ownerHash,
      knownSections: ["shared", "work", "work-x", "inbox"],
      agents: [{ id: "alice", tokenSha256: await sha256Hex("alice-token"), read: ["shared", "work"], write: ["shared"] }],
      archive: { thresholdBytes: 32768, maxEntries: 100, keepEntries: 20 },
    },
    oauthSecret: "test-oauth-secret",
  });

  await storage.put("spaces/work.md", renderFile("# work", []));
  await storage.put("spaces/archive/work-2026-11.md", renderFile("# archive: work (2026-11)", []));
  await storage.put("spaces/archive/work-x-2026-11.md", renderFile("# archive: work-x (2026-11)", []));
  await storage.put("spaces/archive/work-x-2026-12.md", renderFile("# archive: work-x (2026-12)", []));
  await storage.put("spaces/archive/work-2026-13.md", "# invalid month");
  await storage.put("spaces/archive/bad.txt", "# invalid ext");

  const statusRes = await worker.fetch(
    new Request("https://ctxbase.example.test/setup/status", {
      headers: { authorization: "Bearer owner-token" },
    }),
  );
  assert.equal(statusRes.status, 200);
  const statusJson = (await statusRes.json()) as any;
  const workSec = statusJson.sections.find((s: any) => s.name === "work");
  const workXSec = statusJson.sections.find((s: any) => s.name === "work-x");
  const sharedSec = statusJson.sections.find((s: any) => s.name === "shared");

  assert.equal(workSec.exists, true);
  assert.equal(workSec.archiveCount, 1, "work must count only work-YYYY-MM.md, not work-x or work-2026-13");
  assert.equal(workXSec.exists, true, "archive-only section work-x must be marked exists: true");
  assert.equal(workXSec.archiveCount, 2);
  assert.equal(sharedSec.exists, false, "known-only section without current or archive must be exists: false");
  assert.equal(sharedSec.archiveCount, 0);

  const diagRes = await worker.fetch(
    new Request("https://ctxbase.example.test/setup/diagnostics", {
      headers: { authorization: "Bearer owner-token" },
    }),
  );
  assert.equal(diagRes.status, 200);
  const diagJson = (await diagRes.json()) as any;
  assert.equal(diagJson.storageSummary.archiveFileCount, 3, "only 3 strictly valid archive files");
  assert.equal(diagJson.storageSummary.invalidArchiveKeyCount, 2);
  assert.deepEqual(
    diagJson.storageSummary.invalidArchiveKeys.map((i: any) => i.key),
    ["spaces/archive/bad.txt", "spaces/archive/work-2026-13.md"],
  );

  // Invalid keys remain untouched in storage
  assert.equal(await storage.get("spaces/archive/work-2026-13.md"), "# invalid month");
  assert.equal(await storage.get("spaces/archive/bad.txt"), "# invalid ext");
});
