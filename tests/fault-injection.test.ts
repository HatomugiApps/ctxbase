import assert from "node:assert/strict";
import { test } from "node:test";

import {
  InMemoryStorage,
  StorageAppendExecutor,
  StorageUnavailableError,
  TransactionConflictError,
  TransactionInvalidError,
  createSectionTransactionJournal,
  headerHistoryPrefix,
  parseFile,
  prepareAppendTransaction,
  prepareHeaderTransaction,
  proposalKey,
  recoverSectionTransaction,
  renderFile,
  sha256Hex,
  transactionKey,
  type Entry,
  type PromotionProposal,
  type StoragePort,
} from "../src/core/index.js";
import { SectionAppender } from "../src/worker/append-do.js";

type FaultRule = {
  op: "get" | "getVersioned" | "put" | "putVersioned" | "delete" | "list" | "listDetailed";
  keyMatch: string | RegExp;
  /** Fail on the N-th matching call (1-based). Default: 1. */
  atCall?: number;
  /** "before": throw before delegating; "after": delegate first then throw (simulating timeout after commit). */
  timing?: "before" | "after";
  message?: string;
};

class FaultInjectingStorage implements StoragePort {
  private rules: Array<FaultRule & { seen: number }> = [];

  constructor(readonly inner: InMemoryStorage = new InMemoryStorage()) {}

  inject(rule: FaultRule): void {
    this.rules.push({ ...rule, seen: 0 });
  }

  clearFaults(): void {
    this.rules = [];
  }

  private matchRule(op: FaultRule["op"], key: string, timing: "before" | "after"): FaultRule | null {
    for (const r of this.rules) {
      if (r.op !== op) continue;
      if ((r.timing ?? "before") !== timing) continue;
      const hit = typeof r.keyMatch === "string" ? key === r.keyMatch : r.keyMatch.test(key);
      if (!hit) continue;
      r.seen++;
      if (r.seen === (r.atCall ?? 1)) return r;
    }
    return null;
  }

  private maybeThrow(op: FaultRule["op"], key: string, timing: "before" | "after"): void {
    const r = this.matchRule(op, key, timing);
    if (r) {
      throw new Error(r.message ?? `Injected ${timing} fault on ${op}(${key})`);
    }
  }

  async get(key: string): Promise<string | null> {
    this.maybeThrow("get", key, "before");
    const res = await this.inner.get(key);
    this.maybeThrow("get", key, "after");
    return res;
  }

  async put(key: string, value: string): Promise<void> {
    this.maybeThrow("put", key, "before");
    await this.inner.put(key, value);
    this.maybeThrow("put", key, "after");
  }

  async delete(key: string): Promise<void> {
    this.maybeThrow("delete", key, "before");
    await this.inner.delete(key);
    this.maybeThrow("delete", key, "after");
  }

  async list(prefix: string): Promise<string[]> {
    this.maybeThrow("list", prefix, "before");
    const res = await this.inner.list(prefix);
    this.maybeThrow("list", prefix, "after");
    return res;
  }

  async listDetailed(prefix: string) {
    this.maybeThrow("listDetailed", prefix, "before");
    const res = await this.inner.listDetailed(prefix);
    this.maybeThrow("listDetailed", prefix, "after");
    return res;
  }

  async getVersioned(key: string) {
    this.maybeThrow("getVersioned", key, "before");
    const res = await this.inner.getVersioned(key);
    this.maybeThrow("getVersioned", key, "after");
    return res;
  }

  async putVersioned(key: string, value: string, version: string | null) {
    this.maybeThrow("putVersioned", key, "before");
    const res = await this.inner.putVersioned(key, value, version);
    this.maybeThrow("putVersioned", key, "after");
    return res;
  }
}

async function collectAllEntries(storage: InMemoryStorage, section: string): Promise<Entry[]> {
  const out: Entry[] = [];
  const cur = await storage.get(`spaces/${section}.md`);
  if (cur) out.push(...parseFile(cur).entries);
  for (const k of await storage.list(`spaces/archive/${section}-`)) {
    out.push(...parseFile((await storage.get(k)) as string).entries);
  }
  return out;
}

test("fault injection across every write boundary during multi-month append rotation (2026-10 + 2026-11)", async () => {
  const boundaries: Array<{ name: string; rule: FaultRule; expectPendingJournal: boolean }> = [
    {
      name: "before journal creation (reading archive)",
      rule: { op: "getVersioned", keyMatch: "spaces/archive/shared-2026-10.md", timing: "before" },
      expectPendingJournal: false,
    },
    {
      name: "during journal creation (putVersioned journal fails before commit)",
      rule: { op: "putVersioned", keyMatch: "_system/transactions/shared.json", timing: "before" },
      expectPendingJournal: false,
    },
    {
      name: "right after journal creation (before any archive write)",
      rule: { op: "putVersioned", keyMatch: "_system/transactions/shared.json", timing: "after" },
      expectPendingJournal: true,
    },
    {
      name: "1st month (2026-10) archive succeeds, 2nd month (2026-11) archive fails before write",
      rule: { op: "putVersioned", keyMatch: "spaces/archive/shared-2026-11.md", timing: "before" },
      expectPendingJournal: true,
    },
    {
      name: "after 2nd month (2026-11) archive write, before current write",
      rule: { op: "putVersioned", keyMatch: "spaces/archive/shared-2026-11.md", timing: "after" },
      expectPendingJournal: true,
    },
    {
      name: "before current write",
      rule: { op: "putVersioned", keyMatch: "spaces/shared.md", timing: "before" },
      expectPendingJournal: true,
    },
    {
      name: "after current write, before journal delete",
      rule: { op: "putVersioned", keyMatch: "spaces/shared.md", timing: "after" },
      expectPendingJournal: true,
    },
    {
      name: "before journal delete",
      rule: { op: "delete", keyMatch: "_system/transactions/shared.json", timing: "before" },
      expectPendingJournal: true,
    },
  ];

  for (const b of boundaries) {
    const inner = new InMemoryStorage();
    const faulty = new FaultInjectingStorage(inner);
    await inner.put(
      "spaces/shared.md",
      renderFile("# shared", [
        { id: "ent_oct_1", at: "2026-10-12T00:00:00.000Z", via: "alice", body: "10月の記憶" },
        { id: "ent_nov_1", at: "2026-11-22T00:00:00.000Z", via: "bob", body: "11月の記憶" },
      ]),
    );

    const executor = new StorageAppendExecutor(faulty, {
      thresholdBytes: 1024 * 1024,
      maxEntries: 2,
      keepEntries: 1,
    });
    faulty.inject(b.rule);

    const decEntry: Entry = {
      id: "ent_dec_1",
      at: "2026-12-10T05:00:00.000Z",
      via: "alice",
      body: "12月の記憶",
    };

    let caught: unknown;
    try {
      await executor.append("shared", decEntry);
    } catch (err) {
      caught = err;
    }
    assert.ok(
      caught instanceof StorageUnavailableError,
      `[${b.name}] expected StorageUnavailableError, got ${String(caught)}`,
    );

    const hasJournal = (await inner.get(transactionKey("shared"))) !== null;
    assert.equal(hasJournal, b.expectPendingJournal, `[${b.name}] journal presence mismatch`);

    // Clear faults and recover (or retry when journal was not yet created)
    faulty.clearFaults();
    if (hasJournal) {
      const rec = await executor.recover("shared");
      assert.equal(rec.status, "recovered", `[${b.name}] expected recovered`);
    } else {
      const retry = await executor.append("shared", decEntry);
      assert.equal(retry.rotated, true, `[${b.name}] retry should rotate cleanly`);
    }

    assert.equal(await inner.get(transactionKey("shared")), null, `[${b.name}] journal must be deleted`);
    const oct = parseFile((await inner.get("spaces/archive/shared-2026-10.md")) as string);
    const nov = parseFile((await inner.get("spaces/archive/shared-2026-11.md")) as string);
    const cur = parseFile((await inner.get("spaces/shared.md")) as string);
    assert.deepEqual(oct.entries.map((e) => e.id), ["ent_oct_1"], `[${b.name}] 2026-10 archive`);
    assert.deepEqual(nov.entries.map((e) => e.id), ["ent_nov_1"], `[${b.name}] 2026-11 archive`);
    assert.deepEqual(cur.entries.map((e) => e.id), ["ent_dec_1"], `[${b.name}] current`);

    const all = await collectAllEntries(inner, "shared");
    assert.equal(all.length, 3, `[${b.name}] total entries must be 3 with no loss or duplication`);
    assert.equal(new Set(all.map((e) => e.id)).size, 3, `[${b.name}] IDs must be unique`);
  }
});

test("fault injection across every write boundary of proposal approval (journal -> headerHistory -> archive -> current -> proposalDelete -> journalDelete)", async () => {
  const boundaries: Array<{ name: string; rule: FaultRule; expectPendingJournal: boolean }> = [
    {
      name: "before journal creation",
      rule: { op: "putVersioned", keyMatch: "_system/transactions/shared.json", timing: "before" },
      expectPendingJournal: false,
    },
    {
      name: "after journal creation, before headerHistory",
      rule: { op: "putVersioned", keyMatch: /^_system\/header-history\/shared\//, timing: "before" },
      expectPendingJournal: true,
    },
    {
      name: "after headerHistory, before archive",
      rule: { op: "putVersioned", keyMatch: /^_system\/header-history\/shared\//, timing: "after" },
      expectPendingJournal: true,
    },
    {
      name: "after archive, before current",
      rule: { op: "putVersioned", keyMatch: "spaces/archive/shared-2026-11.md", timing: "after" },
      expectPendingJournal: true,
    },
    {
      name: "after current, before proposalDelete",
      rule: { op: "putVersioned", keyMatch: "spaces/shared.md", timing: "after" },
      expectPendingJournal: true,
    },
    {
      name: "before proposalDelete",
      rule: { op: "delete", keyMatch: "_system/proposals/shared.json", timing: "before" },
      expectPendingJournal: true,
    },
    {
      name: "after proposalDelete, before journalDelete",
      rule: { op: "delete", keyMatch: "_system/proposals/shared.json", timing: "after" },
      expectPendingJournal: true,
    },
    {
      name: "before journalDelete",
      rule: { op: "delete", keyMatch: "_system/transactions/shared.json", timing: "before" },
      expectPendingJournal: true,
    },
  ];

  for (const b of boundaries) {
    const inner = new InMemoryStorage();
    const faulty = new FaultInjectingStorage(inner);
    const oldHeader = "# shared\n\n旧まとめ";
    await inner.put(
      "spaces/shared.md",
      renderFile(oldHeader, [
        { id: "ent_cov_1", at: "2026-11-15T00:00:00.000Z", via: "alice", body: "まとめ対象の記録" },
        { id: "ent_new_2", at: "2026-12-09T00:00:00.000Z", via: "bob", body: "レビュー中に届いた新着記録" },
      ]),
    );
    const proposal: PromotionProposal = {
      schemaVersion: 2,
      status: "pending",
      id: "prop-fi-1",
      section: "shared",
      createdAt: "2026-12-08T00:00:00.000Z",
      model: "manual",
      summary: "テスト整理案",
      proposedHeader: "# shared\n\n承認後の新しいまとめ",
      promoted: [{ text: "まとめ対象の記録" }],
      merged: [],
      dropped: [],
      baseHeader: oldHeader,
      baseHeaderSha256: await sha256Hex(oldHeader),
      sourceEntryCount: 1,
      sourceEntryIds: ["ent_cov_1"],
    };
    const executor = new StorageAppendExecutor(faulty, {
      thresholdBytes: 32768,
      maxEntries: 100,
      keepEntries: 20,
    });
    await executor.saveProposal("shared", proposal);

    faulty.inject(b.rule);
    let caught: unknown;
    try {
      await executor.approveProposal("shared", "prop-fi-1");
    } catch (err) {
      caught = err;
    }
    assert.ok(
      caught instanceof StorageUnavailableError,
      `[${b.name}] expected StorageUnavailableError, got ${String(caught)}`,
    );

    const hasJournal = (await inner.get(transactionKey("shared"))) !== null;
    assert.equal(hasJournal, b.expectPendingJournal, `[${b.name}] journal presence`);

    faulty.clearFaults();
    if (hasJournal) {
      const rec = await executor.recover("shared");
      assert.equal(rec.status, "recovered", `[${b.name}] recovery failed`);
    } else {
      const retry = await executor.approveProposal("shared", "prop-fi-1");
      assert.equal(retry.archivedCount, 1);
      assert.equal(retry.keptCount, 1);
    }

    assert.equal(await inner.get(transactionKey("shared")), null, `[${b.name}] journal cleaned`);
    assert.equal(await inner.get(proposalKey("shared")), null, `[${b.name}] proposal deleted`);
    const cur = parseFile((await inner.get("spaces/shared.md")) as string);
    assert.equal(cur.header, "# shared\n\n承認後の新しいまとめ", `[${b.name}] new header`);
    assert.deepEqual(cur.entries.map((e) => e.id), ["ent_new_2"], `[${b.name}] newer entry preserved`);
    const arch = parseFile((await inner.get("spaces/archive/shared-2026-11.md")) as string);
    assert.deepEqual(arch.entries.map((e) => e.id), ["ent_cov_1"], `[${b.name}] covered entry archived`);
    const histKeys = await inner.list(headerHistoryPrefix("shared"));
    assert.equal(histKeys.length, 1, `[${b.name}] header history written`);
    assert.ok(((await inner.get(histKeys[0]!)) as string).includes("<!-- operationType: proposal_approve -->"));
  }
});

test("Durable Object forced re-instantiation (in-memory KeyedMutex lost) rolls forward residual journal cleanly", async () => {
  const objects = new Map<string, string>();
  const etags = new Map<string, string>();
  let seq = 0;
  let failOnCurrentPut = true;

  const fakeR2 = {
    async get(key: string) {
      if (!objects.has(key)) return null;
      return { text: async () => objects.get(key) as string, etag: etags.get(key) ?? "v0" };
    },
    async put(key: string, value: string, opts?: { onlyIf?: { etagMatches?: string; etagDoesNotMatch?: string } }) {
      if (failOnCurrentPut && key === "spaces/shared.md") {
        throw new Error("Simulated DO crash / R2 outage before current write");
      }
      const cur = etags.get(key) ?? null;
      if (opts?.onlyIf?.etagDoesNotMatch === "*" && cur !== null) return null;
      if (opts?.onlyIf?.etagMatches !== undefined && cur !== opts.onlyIf.etagMatches) return null;
      const next = `v${++seq}`;
      objects.set(key, value);
      etags.set(key, next);
      return { etag: next };
    },
    async delete(key: string) {
      objects.delete(key);
      etags.delete(key);
    },
    async list(opts: { prefix?: string }) {
      const prefix = opts.prefix ?? "";
      return {
        objects: [...objects.keys()]
          .filter((k) => k.startsWith(prefix))
          .map((key) => ({ key, size: (objects.get(key) ?? "").length, etag: etags.get(key) ?? "v0" })),
        truncated: false,
      };
    },
  } as unknown as R2Bucket;

  // Seed initial file in R2
  objects.set(
    "spaces/shared.md",
    renderFile("# shared", [
      { id: "ent_do_a", at: "2026-10-01T00:00:00.000Z", via: "alice", body: "DO前の記録A" },
    ]),
  );
  etags.set("spaces/shared.md", "v0");

  // Instance #1 crashes after creating journal and writing 2026-10 archive, before writing current
  const doInstance1 = new SectionAppender({} as DurableObjectState, { CTXBASE_R2: fakeR2 });
  const crashRes = await doInstance1.fetch(
    new Request("https://append.internal/", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        op: "append",
        section: "shared",
        entry: { id: "ent_do_b", at: "2026-12-01T00:00:00.000Z", via: "bob", body: "DOクラッシュ時の記録B" },
        archive: { thresholdBytes: 1024 * 1024, maxEntries: 1, keepEntries: 1 },
      }),
    }),
  );
  assert.equal(crashRes.status, 503);
  const crashJson = (await crashRes.json()) as any;
  assert.equal(crashJson.error, "storage_unavailable");
  assert.equal(crashJson.hasPendingJournal, true);
  assert.ok(objects.has("_system/transactions/shared.json"), "journal must persist across DO crash");
  assert.ok(objects.has("spaces/archive/shared-2026-10.md"), "archive was already written before crash");

  // Discard instance #1 completely and create a brand-new SectionAppender instance #2 (fresh KeyedMutex)
  failOnCurrentPut = false;
  const doInstance2 = new SectionAppender({} as DurableObjectState, { CTXBASE_R2: fakeR2 });

  // A new append on instance #2 MUST first roll-forward the pending journal, then apply the new entry!
  const nextRes = await doInstance2.fetch(
    new Request("https://append.internal/", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        op: "append",
        section: "shared",
        entry: { id: "ent_do_c", at: "2026-12-02T00:00:00.000Z", via: "alice", body: "再起動後の記録C" },
        archive: { thresholdBytes: 1024 * 1024, maxEntries: 10, keepEntries: 2 },
      }),
    }),
  );
  assert.equal(nextRes.status, 200);
  assert.ok(!objects.has("_system/transactions/shared.json"), "journal cleaned up after recovery");

  const oct = parseFile(objects.get("spaces/archive/shared-2026-10.md") as string);
  const cur = parseFile(objects.get("spaces/shared.md") as string);
  assert.deepEqual(oct.entries.map((e) => e.id), ["ent_do_a"]);
  assert.deepEqual(cur.entries.map((e) => e.id), ["ent_do_b", "ent_do_c"]);
});

test("external edit conflict on current, archive, and proposal stops with transaction_conflict without overwriting; manual archive addition preserving all moved entries succeeds", async () => {
  // 1. External edit to current file after journal creation -> transaction_conflict, never overwrites
  {
    const storage = new InMemoryStorage();
    await storage.put(
      "spaces/shared.md",
      renderFile("# shared", [
        { id: "ent_c1", at: "2026-11-01T00:00:00.000Z", via: "alice", body: "元記録1" },
      ]),
    );
    const prepared = await prepareAppendTransaction({
      storage,
      section: "shared",
      entry: { id: "ent_c2", at: "2026-12-01T00:00:00.000Z", via: "bob", body: "新記録2" },
      archive: { thresholdBytes: 1024 * 1024, maxEntries: 1, keepEntries: 1 },
      currentVersioned: await storage.getVersioned("spaces/shared.md"),
    });
    await createSectionTransactionJournal(storage, prepared.transaction!);

    // Manual edit to spaces/shared.md directly in R2
    const manualCurrent = renderFile("# shared\n\nR2手作業編集", [
      { id: "ent_c1", at: "2026-11-01T00:00:00.000Z", via: "alice", body: "元記録1" },
    ]);
    await storage.put("spaces/shared.md", manualCurrent);

    await assert.rejects(
      () => recoverSectionTransaction(storage, "shared"),
      (err: unknown) =>
        err instanceof TransactionConflictError &&
        err.conflictKey === "spaces/shared.md" &&
        err.operationId === prepared.operationId,
    );
    // Manual edit is NOT overwritten, and journal remains for diagnostics
    assert.equal(await storage.get("spaces/shared.md"), manualCurrent);
    assert.ok((await storage.get(transactionKey("shared"))) !== null);
  }

  // 2. External edit to archive with partial/modified moved entries -> transaction_conflict
  {
    const storage = new InMemoryStorage();
    await storage.put(
      "spaces/shared.md",
      renderFile("# shared", [
        { id: "ent_a1", at: "2026-11-01T00:00:00.000Z", via: "alice", body: "移動A1" },
        { id: "ent_a2", at: "2026-11-02T00:00:00.000Z", via: "bob", body: "移動A2" },
      ]),
    );
    const prepared = await prepareAppendTransaction({
      storage,
      section: "shared",
      entry: { id: "ent_a3", at: "2026-12-01T00:00:00.000Z", via: "alice", body: "残るA3" },
      archive: { thresholdBytes: 1024 * 1024, maxEntries: 2, keepEntries: 1 },
      currentVersioned: await storage.getVersioned("spaces/shared.md"),
    });
    await createSectionTransactionJournal(storage, prepared.transaction!);

    // Case 2a: archive has ONLY ent_a1 (missing ent_a2) -> MUST conflict
    const partialArchive = renderFile("# archive: shared (2026-11)", [
      { id: "ent_a1", at: "2026-11-01T00:00:00.000Z", via: "alice", body: "移動A1" },
    ]);
    await storage.put("spaces/archive/shared-2026-11.md", partialArchive);
    await assert.rejects(
      () => recoverSectionTransaction(storage, "shared"),
      (err: unknown) => err instanceof TransactionConflictError && err.conflictKey === "spaces/archive/shared-2026-11.md",
    );
    assert.equal(await storage.get("spaces/archive/shared-2026-11.md"), partialArchive);

    // Case 2b: archive has both IDs, but ent_a2 body was tampered -> MUST conflict
    const tamperedArchive = renderFile("# archive: shared (2026-11)", [
      { id: "ent_a1", at: "2026-11-01T00:00:00.000Z", via: "alice", body: "移動A1" },
      { id: "ent_a2", at: "2026-11-02T00:00:00.000Z", via: "bob", body: "改ざんされたA2" },
    ]);
    await storage.put("spaces/archive/shared-2026-11.md", tamperedArchive);
    await assert.rejects(
      () => recoverSectionTransaction(storage, "shared"),
      (err: unknown) => err instanceof TransactionConflictError && err.conflictKey === "spaces/archive/shared-2026-11.md",
    );
    assert.equal(await storage.get("spaces/archive/shared-2026-11.md"), tamperedArchive);

    // Case 2c (ARCHIVE EXCEPTION): archive is valid v2 containing ALL moved entries verbatim PLUS a manually added entry
    const manualPlusAll = renderFile("# archive: shared (2026-11)", [
      { id: "ent_manual_extra", at: "2026-11-01T12:00:00.000Z", via: "owner", body: "手作業で足された別エントリ" },
      { id: "ent_a1", at: "2026-11-01T00:00:00.000Z", via: "alice", body: "移動A1" },
      { id: "ent_a2", at: "2026-11-02T00:00:00.000Z", via: "bob", body: "移動A2" },
    ]);
    await storage.put("spaces/archive/shared-2026-11.md", manualPlusAll);
    const rec = await recoverSectionTransaction(storage, "shared");
    assert.equal(rec.status, "recovered");
    assert.equal(await storage.get(transactionKey("shared")), null);

    // Manual entry MUST still exist verbatim in the archive!
    const archAfter = parseFile((await storage.get("spaces/archive/shared-2026-11.md")) as string);
    assert.ok(
      archAfter.entries.some((e) => e.id === "ent_manual_extra" && e.body === "手作業で足された別エントリ"),
      "manual sibling entry in archive must never be overwritten or deleted",
    );
    assert.deepEqual(parseFile((await storage.get("spaces/shared.md")) as string).entries.map((e) => e.id), ["ent_a3"]);
  }

  // 3. External edit to proposal after journal creation -> transaction_conflict (does not delete edited proposal);
  //    already-deleted proposal -> treated as completed!
  {
    const storage = new InMemoryStorage();
    const oldHeader = "# shared\n\n元ヘッダー";
    await storage.put("spaces/shared.md", renderFile(oldHeader, []));
    const propJson = JSON.stringify({
      schemaVersion: 2,
      status: "pending",
      id: "prop-conflict-1",
      section: "shared",
      createdAt: "2026-12-01T00:00:00.000Z",
      model: "manual",
      summary: "元のまとめ案",
      proposedHeader: "# shared\n\n新ヘッダー",
      promoted: [],
      merged: [],
      dropped: [],
      baseHeader: oldHeader,
      baseHeaderSha256: await sha256Hex(oldHeader),
      sourceEntryCount: 0,
      sourceEntryIds: [],
    });
    await storage.put(proposalKey("shared"), propJson);
    const prepared = await prepareHeaderTransaction({
      storage,
      section: "shared",
      newHeader: "# shared\n\n新ヘッダー",
      currentVersioned: await storage.getVersioned("spaces/shared.md"),
      operationType: "proposal_approve",
      proposalDelete: { key: proposalKey("shared"), beforeSha256: await sha256Hex(propJson) },
    });
    await createSectionTransactionJournal(storage, prepared.transaction);

    // Manually edit the proposal in R2 before step 5 runs
    const editedProp = propJson.replace("元のまとめ案", "手作業編集されたまとめ案");
    await storage.put(proposalKey("shared"), editedProp);

    await assert.rejects(
      () => recoverSectionTransaction(storage, "shared"),
      (err: unknown) => err instanceof TransactionConflictError && err.conflictKey === proposalKey("shared"),
    );
    assert.equal(await storage.get(proposalKey("shared")), editedProp, "edited proposal must not be deleted");
    assert.ok((await storage.get(transactionKey("shared"))) !== null, "journal must remain on conflict");

    // If the proposal was already deleted, recovery completes cleanly
    await storage.delete(proposalKey("shared"));
    const rec = await recoverSectionTransaction(storage, "shared");
    assert.equal(rec.status, "recovered");
    assert.equal(await storage.get(transactionKey("shared")), null);
  }
});

test("corrupt transaction journal throws transaction_invalid and is never auto-deleted", async () => {
  const storage = new InMemoryStorage();
  const cases = [
    "{broken-json",
    JSON.stringify({ schemaVersion: 99, section: "shared" }),
    JSON.stringify({ schemaVersion: 1, operationId: "op1", type: "append", section: "other", createdAt: "2026-12-10T00:00:00Z" }),
  ];
  for (const raw of cases) {
    await storage.put(transactionKey("shared"), raw);
    await assert.rejects(
      () => recoverSectionTransaction(storage, "shared"),
      (err: unknown) => err instanceof TransactionInvalidError && err.key === transactionKey("shared"),
    );
    assert.equal(await storage.get(transactionKey("shared")), raw, "corrupt journal must not be auto-deleted");
  }
});
