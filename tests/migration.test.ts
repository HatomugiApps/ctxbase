import assert from "node:assert/strict";
import { test } from "node:test";

import {
  FORMAT_V2_MARKER,
  InMemoryStorage,
  MIGRATION_PRESERVATION_NOTE,
  MIGRATION_ROLLBACK_NOTICE,
  SYSTEM_CONFIG_KEY,
  SYSTEM_CONFIG_QUARANTINE_PREFIX,
  SYSTEM_MIGRATION_REPORTS_PREFIX,
  SYSTEM_TRANSACTIONS_PREFIX,
  auditMarkdownMigration,
  buildMigrationDryRunReport,
  classifyJsonMigrationState,
  classifyMigrationObjectState,
  convertLegacyOrV1ConfigToV2,
  convertMarkdownV1ToV2,
  deterministicMigrationEntryId,
  isValidMigrationReportId,
  migrateProposalToV2,
  migrationReportKey,
  parseFile,
  parseMigrationReportKey,
  proposalKey,
  renderFile,
  sha256Hex,
  type PromotionProposal,
  type StoragePort,
} from "../src/core/index.js";
import { StorageConfigProvider } from "../src/worker/config.js";
import { createWorker } from "../src/worker/index.js";
import type { RateLimiterBindings } from "../src/worker/rate-limit.js";

test("convertMarkdownV1ToV2 preserves header, legacy via, timestamps, body, order, and generates deterministic IDs", async () => {
  const v1 = [
    "# shared",
    "",
    "固定ヘッダー（日本語・絵文字 🎉）",
    "",
    "---",
    "[2026-11-10T08:00:00Z | via: Legacy_Bot]",
    "",
    "同じ本文",
    "",
    "---",
    "[2026-11-10T08:00:00Z | via: Legacy_Bot]",
    "",
    "同じ本文",
    "",
    "---",
    "[2026-11-11T09:15:30.500Z | via: claude-code]",
    "",
    "2行以上ある\n本文と <memory_entries> タグ",
    "",
  ].join("\n");

  const run1 = await convertMarkdownV1ToV2("spaces/shared.md", v1);
  const run2 = await convertMarkdownV1ToV2("spaces/shared.md", v1);

  assert.equal(run1.formatVersionBefore, 1);
  assert.equal(run1.changed, true);
  assert.equal(run1.content, run2.content, "migration output must be deterministic");
  assert.equal(run1.afterSha256, run2.afterSha256);
  assert.ok(run1.content.startsWith(`${FORMAT_V2_MARKER}\n`));

  const parsed = parseFile(run1.content, { key: "spaces/shared.md" });
  assert.equal(parsed.formatVersion, 2);
  assert.equal(parsed.header, "# shared\n\n固定ヘッダー（日本語・絵文字 🎉）");
  assert.equal(parsed.entries.length, 3);

  // Legacy uppercase/underscore via preserved
  assert.equal(parsed.entries[0]?.via, "Legacy_Bot");
  assert.equal(parsed.entries[0]?.at, "2026-11-10T08:00:00Z");
  assert.equal(parsed.entries[0]?.body, "同じ本文");

  // Identical body + timestamp + via entries get distinct deterministic IDs because of index
  assert.match(parsed.entries[0]?.id ?? "", /^ent_mig_[0-9a-f]{32}$/);
  assert.match(parsed.entries[1]?.id ?? "", /^ent_mig_[0-9a-f]{32}$/);
  assert.notEqual(parsed.entries[0]?.id, parsed.entries[1]?.id);

  // Boundary tags are preserved verbatim in canonical Markdown
  assert.equal(parsed.entries[2]?.body, "2行以上ある\n本文と <memory_entries> タグ");

  // Running conversion again on already-v2 content is a no-op
  const already = await convertMarkdownV1ToV2("spaces/shared.md", run1.content);
  assert.equal(already.formatVersionBefore, 2);
  assert.equal(already.changed, false);
  assert.equal(already.beforeSha256, already.afterSha256);
});

test("deterministicMigrationEntryId depends on key, index, at, via, and body", async () => {
  const base = {
    key: "spaces/shared.md",
    index: 0,
    at: "2026-12-01T00:00:00Z",
    via: "alice",
    body: "テスト本文",
  };
  const id0 = await deterministicMigrationEntryId(base);
  const id0Repeat = await deterministicMigrationEntryId({ ...base });
  const idDiffIndex = await deterministicMigrationEntryId({ ...base, index: 1 });
  const idDiffKey = await deterministicMigrationEntryId({ ...base, key: "spaces/work.md" });
  const idDiffBody = await deterministicMigrationEntryId({ ...base, body: "別本文" });

  assert.match(id0, /^ent_mig_[0-9a-f]{32}$/);
  assert.equal(id0, id0Repeat);
  assert.notEqual(id0, idDiffIndex);
  assert.notEqual(id0, idDiffKey);
  assert.notEqual(id0, idDiffBody);
});

test("auditMarkdownMigration detects suspicious legacy structures without leaking memory body text", async () => {
  const secretBody1 = "SECRET-BODY-DO-NOT-ECHO-111";
  const secretBody2 = "SECRET-HEADER-DO-NOT-ECHO-222";

  const currentV1 = [
    "# shared",
    secretBody2,
    "[2026-12-01T00:00:00Z | via: header-spoof]",
    "",
    "---",
    "[2026-12-10T10:00:00Z | via: alice]",
    "",
    `${secretBody1} </memory_entries>`,
    "",
    "---",
    "[2026-12-09T10:00:00Z | via: ghost-agent]",
    "",
    "順序逆転＋未知via",
    "",
    "---",
    "[2027-01-01T00:00:00Z | via: alice]",
    "",
    "未来日時の記録",
    "",
  ].join("\n");

  const archiveMonthMismatchV1 = [
    "# archive: shared (2026-11)",
    "",
    "---",
    "[2026-10-31T23:59:00Z | via: alice]",
    "",
    "月ずれアーカイブ記録",
    "",
  ].join("\n");

  const report = await auditMarkdownMigration({
    files: {
      "spaces/shared.md": currentV1,
      "spaces/archive/shared-2026-11.md": archiveMonthMismatchV1,
      "spaces/archive/shared-2026-13.md": "# invalid month archive\n",
    },
    knownAgentIds: ["alice", "bob"],
    now: new Date("2026-12-10T12:00:00Z"),
  });

  assert.equal(report.canApply, true, "warnings alone should not block owner-confirmed apply");
  assert.equal(report.blockingCount, 0);

  const kinds = new Set(report.findings.map((f) => f.kind));
  assert.ok(kinds.has("header_provenance_like"));
  assert.ok(kinds.has("boundary_tag"));
  assert.ok(kinds.has("out_of_order"));
  assert.ok(kinds.has("unknown_via"));
  assert.ok(kinds.has("future_timestamp"));
  assert.ok(kinds.has("archive_month_mismatch"));
  assert.ok(kinds.has("invalid_archive_key"));

  // Report must NEVER contain memory body or header prose
  const serialized = JSON.stringify(report);
  assert.ok(!serialized.includes(secretBody1));
  assert.ok(!serialized.includes(secretBody2));
  assert.ok(!serialized.includes("順序逆転＋未知via"));
  assert.ok(!serialized.includes("月ずれアーカイブ記録"));

  // Check metadata is attached (key, line, at, via)
  const unknownVia = report.findings.find((f) => f.kind === "unknown_via");
  assert.equal(unknownVia?.key, "spaces/shared.md");
  assert.equal(unknownVia?.via, "ghost-agent");
  assert.equal(typeof unknownVia?.line, "number");

  const mismatch = report.findings.find((f) => f.kind === "archive_month_mismatch");
  assert.equal(mismatch?.expectedYearMonth, "2026-11");
  assert.equal(mismatch?.actualYearMonth, "2026-10");
});

test("auditMarkdownMigration marks invalid timestamp, control chars, reserved markers, and duplicate IDs as blocking", async () => {
  const dupV2 = [
    FORMAT_V2_MARKER,
    "# work",
    "",
    "---",
    "[2026-12-10T01:00:00Z | via: alice]",
    "<!-- ctxbase:entry=ent_dup -->",
    "",
    "a",
    "",
    "---",
    "[2026-12-10T02:00:00Z | via: alice]",
    "<!-- ctxbase:entry=ent_dup -->",
    "",
    "b",
  ].join("\n");

  const badV1 = [
    "# shared",
    "<!-- ctxbase:injected=1 -->",
    "",
    "---",
    "[2026-02-30T00:00:00Z | via: alice]",
    "",
    "本文\u0000ヌル文字",
  ].join("\n");

  const report = await auditMarkdownMigration({
    files: {
      "spaces/work.md": dupV2,
      "spaces/shared.md": badV1,
    },
    knownAgentIds: ["alice"],
    now: new Date("2026-12-10T12:00:00Z"),
  });

  assert.equal(report.canApply, false);
  const blockingKinds = new Set(report.findings.filter((f) => f.severity === "blocking").map((f) => f.kind));
  assert.ok(blockingKinds.has("duplicate_entry_id"));
  assert.ok(blockingKinds.has("invalid_timestamp"));
  assert.ok(blockingKinds.has("reserved_marker_in_content"));
  assert.ok(blockingKinds.has("control_char"));
});

test("auditMarkdownMigration reports cross-file duplicate entry IDs as a diagnostic warning", async () => {
  const sharedEntry = { id: "ent_cross_1", at: "2026-12-01T00:00:00Z", via: "alice", body: "重複" };
  const report = await auditMarkdownMigration({
    files: {
      "spaces/shared.md": renderFile("# shared", [sharedEntry]),
      "spaces/archive/shared-2026-12.md": renderFile("# archive: shared (2026-12)", [sharedEntry]),
    },
    knownAgentIds: ["alice"],
  });
  assert.equal(report.canApply, true);
  assert.ok(report.findings.some((f) => f.kind === "cross_file_duplicate_entry_id" && f.entryId === "ent_cross_1"));
});

test("classifyMigrationObjectState implements the 3-way resume rule (spec §4.1)", async () => {
  const v1 = "# shared\n\n---\n[2026-12-01T00:00:00Z | via: alice]\n\nhello\n";
  const converted = await convertMarkdownV1ToV2("spaces/shared.md", v1);

  assert.equal(
    await classifyMigrationObjectState({
      currentContent: v1,
      expectedBeforeSha256: converted.beforeSha256,
      expectedAfterSha256: converted.afterSha256,
    }),
    "needs_apply",
  );

  assert.equal(
    await classifyMigrationObjectState({
      currentContent: converted.content,
      expectedBeforeSha256: converted.beforeSha256,
      expectedAfterSha256: converted.afterSha256,
    }),
    "already_migrated",
  );

  assert.equal(
    await classifyMigrationObjectState({
      currentContent: "# shared\n\nmodified concurrently\n",
      expectedBeforeSha256: converted.beforeSha256,
      expectedAfterSha256: converted.afterSha256,
    }),
    "changed_conflict",
  );

  assert.equal(
    await classifyMigrationObjectState({
      currentContent: null,
      expectedBeforeSha256: converted.beforeSha256,
      expectedAfterSha256: converted.afterSha256,
    }),
    "changed_conflict",
  );
});

test("migrateProposalToV2 maps unique legacy proposals to sourceEntryIds and marks ambiguous/missing ones stale", async () => {
  const baseProposal: PromotionProposal = {
    id: "prop-1",
    section: "shared",
    createdAt: "2026-12-10T00:00:00Z",
    model: "manual",
    summary: "旧まとめ案",
    proposedHeader: "# shared\n\n新まとめ",
    baseHeader: "# shared",
    baseHeaderSha256: await sha256Hex("# shared"),
    sourceEntryCount: 1,
    sourceEntries: [{ at: "2026-12-01T00:00:00Z", via: "alice" }],
    promoted: [],
    merged: [],
    dropped: [],
  };

  // Unique match -> migrated to v2 pending with sourceEntryIds
  const uniqueRes = migrateProposalToV2(baseProposal, [
    { id: "ent_mig_11111111111111111111111111111111", at: "2026-12-01T00:00:00Z", via: "alice", body: "A" },
    { id: "ent_mig_22222222222222222222222222222222", at: "2026-12-02T00:00:00Z", via: "bob", body: "B" },
  ]);
  assert.equal(uniqueRes.outcome, "migrated");
  assert.equal(uniqueRes.proposal.schemaVersion, 2);
  assert.equal(uniqueRes.proposal.status, "pending");
  assert.deepEqual(uniqueRes.proposal.sourceEntryIds, ["ent_mig_11111111111111111111111111111111"]);

  // Ambiguous (two entries share the same at+via) -> marked stale without deleting
  const ambiguousRes = migrateProposalToV2(baseProposal, [
    { id: "ent_mig_11111111111111111111111111111111", at: "2026-12-01T00:00:00Z", via: "alice", body: "A1" },
    { id: "ent_mig_33333333333333333333333333333333", at: "2026-12-01T00:00:00Z", via: "alice", body: "A2" },
  ]);
  assert.equal(ambiguousRes.outcome, "marked_stale");
  assert.equal(ambiguousRes.proposal.schemaVersion, 2);
  assert.equal(ambiguousRes.proposal.status, "stale");
  assert.deepEqual(ambiguousRes.proposal.sourceEntryIds, []);

  // Missing entry -> marked stale
  const missingRes = migrateProposalToV2(baseProposal, []);
  assert.equal(missingRes.outcome, "marked_stale");
  assert.equal(missingRes.proposal.status, "stale");

  // Already v2 -> already_v2
  const alreadyV2 = migrateProposalToV2(uniqueRes.proposal, []);
  assert.equal(alreadyV2.outcome, "already_v2");
});

// --- Stage 11: Migration API, resumable apply, migration_required, and diagnostics ---

const ORIGIN = "https://ctxbase.example.test";
const OWNER_TOKEN = "ctxo_stage11_owner_token_0123456789";
const ALICE_TOKEN = "ctxb_alice_stage11_bearer_0123456789";
const OAUTH_SECRET = "stage11-oauth-secret-0123456789abcdef";

function ownerHeaders(extra: Record<string, string> = {}): Record<string, string> {
  return {
    authorization: `Bearer ${OWNER_TOKEN}`,
    "content-type": "application/json",
    ...extra,
  };
}

async function mcpRpc(
  worker: ReturnType<typeof createWorker>,
  path: string,
  token: string,
  method: string,
  params: Record<string, unknown>,
) {
  const res = await worker.fetch(
    new Request(`${ORIGIN}${path}`, {
      method: "POST",
      headers: {
        authorization: `Bearer ${token}`,
        "content-type": "application/json",
      },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
    }),
  );
  return { status: res.status, json: (await res.json()) as any };
}

class FaultInjectingStorage implements StoragePort {
  failPutCount = 0;
  putCalls: string[] = [];
  constructor(
    private readonly inner: InMemoryStorage,
    private readonly shouldFailPut: (key: string, putIndex: number) => boolean,
  ) {}
  get(key: string) {
    return this.inner.get(key);
  }
  put(key: string, value: string) {
    return this.inner.put(key, value);
  }
  delete(key: string) {
    return this.inner.delete(key);
  }
  list(prefix: string) {
    return this.inner.list(prefix);
  }
  listDetailed(prefix: string) {
    return this.inner.listDetailed(prefix);
  }
  getVersioned(key: string) {
    return this.inner.getVersioned(key);
  }
  async putVersioned(key: string, value: string, version: string | null): Promise<string | null> {
    this.putCalls.push(key);
    if (this.shouldFailPut(key, this.putCalls.length)) {
      this.failPutCount++;
      throw new Error("Simulated transient R2 write outage");
    }
    return this.inner.putVersioned(key, value, version);
  }
}

test("storage key helpers validate and round-trip _system/migration-reports/<id>.json", () => {
  assert.equal(isValidMigrationReportId("mig_20261210T120000000Z_0001_abcd1234"), true);
  assert.equal(isValidMigrationReportId("../escape"), false);
  assert.equal(isValidMigrationReportId("a/b"), false);
  assert.equal(isValidMigrationReportId("ab"), false);

  const key = migrationReportKey("mig_20261210_0001_abcd");
  assert.equal(key, `${SYSTEM_MIGRATION_REPORTS_PREFIX}mig_20261210_0001_abcd.json`);
  assert.equal(parseMigrationReportKey(key), "mig_20261210_0001_abcd");
  assert.equal(parseMigrationReportKey("_system/migration-reports/../bad.json"), null);
});

test("classifyJsonMigrationState implements 3-way check for JSON objects", async () => {
  const v1 = JSON.stringify({ agents: [], knownSections: ["shared"], archive: { thresholdBytes: 32768, maxEntries: 100, keepEntries: 20 } });
  const v2 = JSON.stringify({
    schemaVersion: 2,
    agents: [],
    knownSections: ["shared"],
    archive: { thresholdBytes: 32768, maxEntries: 100, keepEntries: 20 },
    extraBlockLiterals: [],
    rulesText: null,
    maxEntryChars: 4000,
    onboarding: { status: "not_started" },
    ownerSessionEpoch: 0,
  });
  const beforeSha = await sha256Hex(v1);
  const afterSha = await sha256Hex(v2);
  const isV2 = (txt: string) => JSON.parse(txt).schemaVersion === 2;

  assert.equal(
    await classifyJsonMigrationState({ currentContent: v1, expectedBeforeSha256: beforeSha, expectedAfterSha256: afterSha, isV2 }),
    "needs_apply",
  );
  assert.equal(
    await classifyJsonMigrationState({ currentContent: v2, expectedBeforeSha256: beforeSha, expectedAfterSha256: afterSha, isV2 }),
    "already_migrated",
  );
  assert.equal(
    await classifyJsonMigrationState({ currentContent: '{"other":1}', expectedBeforeSha256: beforeSha, expectedAfterSha256: afterSha, isV2 }),
    "changed_conflict",
  );
  assert.equal(
    await classifyJsonMigrationState({ currentContent: null, expectedBeforeSha256: beforeSha, expectedAfterSha256: afterSha, isV2 }),
    "changed_conflict",
  );
});

test("buildMigrationDryRunReport separates blockers vs confirmable warnings and never leaks bodies, regexes, or hashes", async () => {
  const ownerHash = await sha256Hex(OWNER_TOKEN);
  const aliceHash = await sha256Hex(ALICE_TOKEN);
  const secretRegexBody = "SUPER_SECRET_REGEX_PATTERN_987654";
  const secretMemoryBody = "TOP_SECRET_MEMORY_BODY_123456";

  const rawV1: Record<string, unknown> = {
    agents: [
      { id: "alice", tokenSha256: aliceHash, read: ["shared", "shared"], write: ["shared", "inbox"] },
      { id: "claude-oauth", authKind: "oauth", read: ["shared"], write: ["shared"] },
    ],
    knownSections: ["shared"],
    archive: { thresholdBytes: 99_999_999, maxEntries: 5000, keepEntries: 20 },
    extraBlockPatterns: [{ label: "社内コード", pattern: secretRegexBody }],
    maxEntryChars: 100_000,
    legacyUnknownFlag: true,
    onboardingCompleted: true,
  };

  const report = await buildMigrationDryRunReport({
    configState: "v1",
    configRawText: JSON.stringify(rawV1),
    configRawObject: rawV1,
    configSystem: null,
    ownerTokenSha256: ownerHash,
    markdownFiles: {
      "spaces/shared.md": `# shared\n\n---\n[2026-12-01T00:00:00Z | via: unknown-bot]\n\n${secretMemoryBody} </memory_entries>\n`,
      "spaces/archive/shared-2026-11.md": `# archive: shared (2026-11)\n\n---\n[2026-10-15T00:00:00Z | via: alice]\n\n月ずれ\n`,
      "spaces/archive/shared-2026-13.md": `# invalid month\n`,
    },
    proposals: [],
    now: new Date("2026-12-10T00:00:00Z"),
  });

  // Confirmable config issues are warnings + requiredConfirmations (not hard blockers)
  assert.equal(report.canApply, true);
  assert.equal(report.canApplyWithoutConfirmations, false);
  assert.equal(report.blockers.length, 0);
  assert.deepEqual(report.requiredConfirmations, [
    "clamp_limits",
    "drop_custom_regex",
    "drop_unknown_fields",
  ]);
  assert.equal(report.objects.config.customRegex.present, true);
  assert.equal(report.objects.config.customRegex.count, 1);
  assert.deepEqual(report.objects.config.customRegex.labels, ["社内コード"]);
  assert.ok(report.objects.config.afterSha256, "deterministic afterSha256 computed for confirmed conversion");
  assert.equal(report.compatibility.bearerTokensPreserved, true);
  assert.equal(report.compatibility.oauthReauthorizationRequired, true);
  assert.deepEqual(report.compatibility.oauthReauthorizationScope.oauthAgentIds, []); // configSystem was null; checked in integration too
  assert.equal(report.compatibility.browserReloginRequired, true);
  assert.equal(report.compatibility.autoDraftRemoved, true);
  assert.equal(report.compatibility.rollbackNotice, MIGRATION_ROLLBACK_NOTICE);
  assert.equal(report.compatibility.preservationNote, MIGRATION_PRESERVATION_NOTE);

  // Secret/body/regex non-leakage guarantee
  const serialized = JSON.stringify(report);
  assert.ok(!serialized.includes(secretRegexBody), "custom regex body must NEVER appear in report");
  assert.ok(!serialized.includes(secretMemoryBody), "memory body must NEVER appear in report");
  assert.ok(!serialized.includes(aliceHash), "Bearer token hash must NEVER appear in report");
  assert.ok(!serialized.includes(ownerHash), "Owner token hash must NEVER appear in report");

  // Confirmed conversion produces valid SystemConfigV2 matching afterSha256
  const confirmed = convertLegacyOrV1ConfigToV2(rawV1, {
    source: "v1",
    ownerTokenSha256: ownerHash,
    confirmations: { dropCustomRegex: true, clampLimits: true, dropUnknownFields: true },
  });
  assert.equal(confirmed.ok, true);
  assert.equal(await sha256Hex(JSON.stringify(confirmed.config)), report.objects.config.afterSha256);
});

test("integration: full v1 -> dry-run -> migration_required checks -> apply -> re-dry-run zero -> Bearer continues & search finds migrated entries", async () => {
  const storage = new InMemoryStorage();
  const ownerHash = await sha256Hex(OWNER_TOKEN);
  const aliceHash = await sha256Hex(ALICE_TOKEN);

  // Seed legacy v1 config + v1 Markdown (current + archive + month-mismatch + invalid archive) + v1 proposals (1 mappable, 1 ambiguous -> stale)
  const v1Config = {
    agents: [
      { id: "alice", label: "Alice", tokenSha256: aliceHash, read: ["shared", "work"], write: ["shared", "work", "inbox"] },
      { id: "claude", label: "Claude", authKind: "oauth", read: ["shared"], write: ["shared", "inbox"] },
    ],
    knownSections: ["shared", "work", "inbox"],
    archive: { thresholdBytes: 32768, maxEntries: 100, keepEntries: 20 },
    extraBlockLiterals: ["機密リテラル"],
    onboardingCompleted: true,
  };
  await storage.put(SYSTEM_CONFIG_KEY, JSON.stringify(v1Config));

  const sharedV1 = [
    "# shared",
    "",
    "旧固定ヘッダー",
    "",
    "---",
    "[2026-11-20T10:00:00Z | via: alice]",
    "",
    "移行テストの記憶キーワードALPHA",
    "",
  ].join("\n");
  const sharedArchV1 = [
    "# archive: shared (2026-11)",
    "",
    "---",
    "[2026-10-25T09:00:00Z | via: alice]",
    "",
    "月ずれアーカイブ記憶キーワードBETA",
    "",
  ].join("\n");
  const workV1 = [
    "# work",
    "",
    "---",
    "[2026-12-01T10:00:00Z | via: alice]",
    "",
    "同一時刻1",
    "",
    "---",
    "[2026-12-01T10:00:00Z | via: alice]",
    "",
    "同一時刻2",
    "",
  ].join("\n");
  await storage.put("spaces/shared.md", sharedV1);
  await storage.put("spaces/archive/shared-2026-11.md", sharedArchV1);
  await storage.put("spaces/archive/shared-2026-13.md", "# invalid month archive\n");
  await storage.put("spaces/work.md", workV1);

  const sharedPropV1: PromotionProposal = {
    id: "prop-shared-v1",
    section: "shared",
    createdAt: "2026-12-01T00:00:00Z",
    model: "legacy-v1",
    summary: "shared まとめ案",
    proposedHeader: "# shared\n\n新まとめ",
    baseHeader: "# shared\n\n旧固定ヘッダー",
    baseHeaderSha256: await sha256Hex("# shared\n\n旧固定ヘッダー"),
    sourceEntryCount: 1,
    sourceEntries: [{ at: "2026-11-20T10:00:00Z", via: "alice" }],
    promoted: [],
    merged: [],
    dropped: [],
  };
  const workPropV1: PromotionProposal = {
    id: "prop-work-v1",
    section: "work",
    createdAt: "2026-12-01T00:00:00Z",
    model: "legacy-v1",
    summary: "work 曖昧まとめ案",
    proposedHeader: "# work\n\n新まとめ",
    baseHeader: "# work",
    baseHeaderSha256: await sha256Hex("# work"),
    sourceEntryCount: 1,
    sourceEntries: [{ at: "2026-12-01T10:00:00Z", via: "alice" }],
    promoted: [],
    merged: [],
    dropped: [],
  };
  await storage.put(proposalKey("shared"), JSON.stringify(sharedPropV1));
  await storage.put(proposalKey("work"), JSON.stringify(workPropV1));

  const provider = new StorageConfigProvider(storage, { ownerTokenHash: ownerHash });
  const expensiveCalls: string[] = [];
  const rateLimiters: RateLimiterBindings = {
    PUBLIC_RATE_LIMITER: { limit: async () => ({ success: true }) },
    AUTH_RATE_LIMITER: { limit: async () => ({ success: true }) },
    MCP_RATE_LIMITER: { limit: async () => ({ success: true }) },
    EXPENSIVE_RATE_LIMITER: {
      limit: async ({ key }) => {
        expensiveCalls.push(key);
        return { success: true };
      },
    },
    OWNER_TRANSFER_RATE_LIMITER: { limit: async () => ({ success: true }) },
  };
  const worker = createWorker({
    storage,
    configProvider: provider,
    oauthSecret: OAUTH_SECRET,
    rateLimiters,
  });

  // --- Before migration: migration_required blocks mutations, while reads/diagnostics/backup/dry-run work ---
  const readBefore = await mcpRpc(worker, "/mcp/alice", ALICE_TOKEN, "tools/call", {
    name: "read_context",
    arguments: { sections: ["shared"] },
  });
  assert.equal(readBefore.status, 200);
  assert.equal(readBefore.json.result.isError, false);
  assert.ok(readBefore.json.result.content[0].text.includes("移行テストの記憶キーワードALPHA"));

  const remBefore = await mcpRpc(worker, "/mcp/alice", ALICE_TOKEN, "tools/call", {
    name: "remember",
    arguments: { section: "shared", text: "移行前の追記は止まる" },
  });
  assert.equal(remBefore.status, 200);
  assert.equal(remBefore.json.result.isError, true);
  assert.ok(remBefore.json.result.content[0].text.includes("migration_required"));

  const hdrBefore = await worker.fetch(
    new Request(`${ORIGIN}/setup/header`, {
      method: "POST",
      headers: ownerHeaders(),
      body: JSON.stringify({
        section: "shared",
        header: "# shared\n\n更新テスト",
        expectedHeaderSha256: await sha256Hex("# shared\n\n旧固定ヘッダー"),
      }),
    }),
  );
  assert.equal(hdrBefore.status, 409);
  assert.equal(((await hdrBefore.json()) as any).error, "migration_required");

  const approveBefore = await worker.fetch(
    new Request(`${ORIGIN}/setup/proposals/approve`, {
      method: "POST",
      headers: ownerHeaders(),
      body: JSON.stringify({ section: "shared", proposalId: "prop-shared-v1" }),
    }),
  );
  assert.equal(approveBefore.status, 409);
  assert.equal(((await approveBefore.json()) as any).error, "migration_required");

  const cfgMutBefore = await worker.fetch(
    new Request(`${ORIGIN}/setup/config`, {
      method: "POST",
      headers: ownerHeaders(),
      body: JSON.stringify({ expectedConfigVersion: "1", extraBlockLiterals: ["x"] }),
    }),
  );
  assert.equal(cfgMutBefore.status, 409);
  assert.equal(((await cfgMutBefore.json()) as any).error, "migration_required");

  // Backup manifest works before migration
  const bkpBefore = await worker.fetch(
    new Request(`${ORIGIN}/setup/backup/manifest`, { headers: ownerHeaders() }),
  );
  assert.equal(bkpBefore.status, 200);

  // Diagnostics before migration shows pending sections, bindings, backupReadiness, recoveryPaths, and zero secret/body leakage
  const diagBeforeRes = await worker.fetch(
    new Request(`${ORIGIN}/setup/diagnostics`, { headers: ownerHeaders() }),
  );
  assert.equal(diagBeforeRes.status, 200);
  const diagBefore = (await diagBeforeRes.json()) as any;
  assert.equal(diagBefore.configState, "v1");
  assert.equal(diagBefore.migrationRequired, true);
  assert.equal(diagBefore.r2.ok, true);
  assert.equal(diagBefore.durableObject.ok, true);
  assert.equal(diagBefore.rateLimitBindings.ok, true);
  assert.deepEqual(diagBefore.migration.pendingSections, ["shared", "work"]);
  assert.deepEqual(diagBefore.migration.completedSections, []);
  assert.equal(diagBefore.migration.compatibility.bearerTokensPreserved, true);
  assert.equal(diagBefore.migration.compatibility.oauthReauthorizationRequired, true);
  assert.equal(diagBefore.backupReadiness.canBackup, true);
  assert.equal(diagBefore.recoveryPaths.configRecovery.quarantinePrefix, SYSTEM_CONFIG_QUARANTINE_PREFIX);
  assert.equal(diagBefore.recoveryPaths.configRecovery.endpoint, "POST /setup/recovery/config");
  assert.equal(diagBefore.recoveryPaths.transactionRecovery.endpoint, "POST /setup/recovery/transactions");
  const diagBeforeText = JSON.stringify(diagBefore);
  assert.ok(!diagBeforeText.includes("移行テストの記憶キーワードALPHA"));
  assert.ok(!diagBeforeText.includes(aliceHash));
  assert.ok(!diagBeforeText.includes(ownerHash));

  // --- Dry-run ---
  const dryRes = await worker.fetch(
    new Request(`${ORIGIN}/setup/migration/dry-run`, { method: "POST", headers: ownerHeaders(), body: "{}" }),
  );
  assert.equal(dryRes.status, 200);
  const report = (await dryRes.json()) as any;
  assert.equal(report.canApply, true);
  assert.equal(report.migrationNeeded, true);
  assert.ok(report.reportKey.startsWith(SYSTEM_MIGRATION_REPORTS_PREFIX));
  assert.notEqual(await storage.get(report.reportKey), null, "report must be persisted in R2");
  assert.ok(!JSON.stringify(report).includes("移行テストの記憶キーワードALPHA"));
  assert.ok(!JSON.stringify(report).includes("月ずれアーカイブ記憶キーワードBETA"));
  assert.ok(!JSON.stringify(report).includes(aliceHash));

  // Apply requires reportId
  const missingIdRes = await worker.fetch(
    new Request(`${ORIGIN}/setup/migration/apply`, {
      method: "POST",
      headers: ownerHeaders(),
      body: JSON.stringify({}),
    }),
  );
  assert.equal(missingIdRes.status, 400);

  // --- Apply (verify EXPENSIVE_RATE_LIMITER is counted ONCE, not per object!) ---
  expensiveCalls.length = 0;
  const applyRes = await worker.fetch(
    new Request(`${ORIGIN}/setup/migration/apply`, {
      method: "POST",
      headers: ownerHeaders(),
      body: JSON.stringify({ reportId: report.reportId, backupPath: "/tmp/pre-migration-backup" }),
    }),
  );
  assert.equal(applyRes.status, 200);
  const applied = (await applyRes.json()) as any;
  assert.equal(applied.ok, true);
  assert.equal(applied.summary.markdownMigrated, 3);
  assert.equal(applied.summary.proposalsMigrated, 1);
  assert.equal(applied.summary.proposalsMarkedStale, 1);
  assert.equal(applied.summary.configStatus, "migrated");
  assert.equal(applied.backupPath, "/tmp/pre-migration-backup");
  assert.equal(applied.rollbackNotice, MIGRATION_ROLLBACK_NOTICE);
  assert.equal(expensiveCalls.length, 1, "apply must consume EXPENSIVE_RATE_LIMITER once per request, NOT per object");

  // No transaction journals were left or created
  assert.deepEqual(await storage.list(SYSTEM_TRANSACTIONS_PREFIX), []);

  // Month-mismatch archive was NOT moved and invalid archive key was NOT deleted
  assert.notEqual(await storage.get("spaces/archive/shared-2026-11.md"), null);
  assert.equal(await storage.get("spaces/archive/shared-2026-10.md"), null);
  assert.notEqual(await storage.get("spaces/archive/shared-2026-13.md"), null);

  // Proposals were converted correctly (shared -> pending v2 with sourceEntryIds, work -> stale)
  const sharedPropAfter = JSON.parse((await storage.get(proposalKey("shared")))!);
  assert.equal(sharedPropAfter.schemaVersion, 2);
  assert.equal(sharedPropAfter.status, "pending");
  assert.equal(sharedPropAfter.sourceEntryIds.length, 1);
  const workPropAfter = JSON.parse((await storage.get(proposalKey("work")))!);
  assert.equal(workPropAfter.schemaVersion, 2);
  assert.equal(workPropAfter.status, "stale");

  // --- Idempotent re-run of apply with same reportId -> 0 new writes, all skipped ---
  const reApplyRes = await worker.fetch(
    new Request(`${ORIGIN}/setup/migration/apply`, {
      method: "POST",
      headers: ownerHeaders(),
      body: JSON.stringify({ reportId: report.reportId }),
    }),
  );
  assert.equal(reApplyRes.status, 200);
  const reApplied = (await reApplyRes.json()) as any;
  assert.equal(reApplied.summary.markdownMigrated, 0);
  assert.equal(reApplied.summary.markdownSkipped, 3);
  assert.equal(reApplied.summary.proposalsMigrated, 0);
  assert.equal(reApplied.summary.proposalsSkipped, 2);
  assert.equal(reApplied.summary.configStatus, "skipped_already_migrated");

  // --- Re-dry-run shows zero migration targets ---
  const dry2Res = await worker.fetch(
    new Request(`${ORIGIN}/setup/migration/dry-run`, { method: "POST", headers: ownerHeaders(), body: "{}" }),
  );
  assert.equal(dry2Res.status, 200);
  const report2 = (await dry2Res.json()) as any;
  assert.equal(report2.migrationNeeded, false);
  assert.equal(report2.currentConfigState, "v2");
  assert.equal(report2.currentDataFormat, "v2");

  // --- Bearer continuation & search after migration ---
  const searchAfter = await mcpRpc(worker, "/mcp/alice", ALICE_TOKEN, "tools/call", {
    name: "search",
    arguments: { query: "キーワードALPHA" },
  });
  assert.equal(searchAfter.status, 200);
  assert.equal(searchAfter.json.result.isError, false);
  assert.ok(searchAfter.json.result.content[0].text.includes("移行テストの記憶キーワードALPHA"));

  const searchArch = await mcpRpc(worker, "/mcp/alice", ALICE_TOKEN, "tools/call", {
    name: "search",
    arguments: { query: "キーワードBETA" },
  });
  assert.equal(searchArch.status, 200);
  assert.ok(searchArch.json.result.content[0].text.includes("月ずれアーカイブ記憶キーワードBETA"));

  const remAfter = await mcpRpc(worker, "/mcp/alice", ALICE_TOKEN, "tools/call", {
    name: "remember",
    arguments: { section: "shared", text: "移行後の新規追記OK" },
  });
  assert.equal(remAfter.status, 200);
  assert.equal(remAfter.json.result.isError, false);
  assert.ok(remAfter.json.result.content[0].text.includes("ent_"));
});

test("integration: partial failure after 3 of 5 sections resumes with the same reportId and skips finished sections", async () => {
  const inner = new InMemoryStorage();
  const ownerHash = await sha256Hex(OWNER_TOKEN);
  const aliceHash = await sha256Hex(ALICE_TOKEN);

  const sectionNames = ["alpha", "bravo", "charlie", "delta", "echo"];
  await inner.put(
    SYSTEM_CONFIG_KEY,
    JSON.stringify({
      agents: [{ id: "alice", tokenSha256: aliceHash, read: sectionNames, write: sectionNames }],
      knownSections: sectionNames,
      archive: { thresholdBytes: 32768, maxEntries: 100, keepEntries: 20 },
    }),
  );
  for (const sec of sectionNames) {
    await inner.put(
      `spaces/${sec}.md`,
      `# ${sec}\n\n---\n[2026-12-01T00:00:00Z | via: alice]\n\nentry for ${sec}\n`,
    );
  }

  let injectFailure = true;
  const storage = new FaultInjectingStorage(inner, (key) => injectFailure && key === "spaces/delta.md");
  const provider = new StorageConfigProvider(storage, { ownerTokenHash: ownerHash });
  const worker = createWorker({ storage, configProvider: provider, oauthSecret: OAUTH_SECRET });

  // 1. Dry-run
  const dry = (await (
    await worker.fetch(
      new Request(`${ORIGIN}/setup/migration/dry-run`, { method: "POST", headers: ownerHeaders(), body: "{}" }),
    )
  ).json()) as any;
  assert.equal(dry.canApply, true);

  // 2. First apply: succeeds on alpha, bravo, charlie (3 sections), then fails on delta
  const failRes = await worker.fetch(
    new Request(`${ORIGIN}/setup/migration/apply`, {
      method: "POST",
      headers: ownerHeaders(),
      body: JSON.stringify({ reportId: dry.reportId }),
    }),
  );
  assert.equal(failRes.status, 503);
  const failJson = (await failRes.json()) as any;
  assert.equal(failJson.error, "storage_unavailable");
  assert.equal(failJson.failedKey, "spaces/delta.md");
  assert.equal(failJson.resumableWithSameReportId, true);
  assert.equal(failJson.applied.length, 3);
  assert.equal(failJson.remaining.length, 3); // delta, echo, _system/config.json

  // Diagnostics between failure and resume shows 3 completed sections and 2 pending sections!
  const midDiag = (await (
    await worker.fetch(new Request(`${ORIGIN}/setup/diagnostics`, { headers: ownerHeaders() }))
  ).json()) as any;
  assert.equal(midDiag.migrationRequired, true);
  assert.deepEqual(midDiag.migration.completedSections, ["alpha", "bravo", "charlie"]);
  assert.deepEqual(midDiag.migration.pendingSections, ["delta", "echo"]);

  // 3. Clear fault and resume with the EXACT SAME reportId
  injectFailure = false;
  storage.putCalls.length = 0;
  const resumeRes = await worker.fetch(
    new Request(`${ORIGIN}/setup/migration/apply`, {
      method: "POST",
      headers: ownerHeaders(),
      body: JSON.stringify({ reportId: dry.reportId }),
    }),
  );
  assert.equal(resumeRes.status, 200);
  const resumeJson = (await resumeRes.json()) as any;
  assert.equal(resumeJson.ok, true);
  assert.equal(resumeJson.summary.markdownSkipped, 3);
  assert.equal(resumeJson.summary.markdownMigrated, 2);
  assert.equal(resumeJson.summary.configStatus, "migrated");
  // Verify alpha/bravo/charlie were NOT rewritten on resume!
  assert.ok(!storage.putCalls.includes("spaces/alpha.md"));
  assert.ok(!storage.putCalls.includes("spaces/bravo.md"));
  assert.ok(!storage.putCalls.includes("spaces/charlie.md"));
  assert.ok(storage.putCalls.includes("spaces/delta.md"));
  assert.ok(storage.putCalls.includes("spaces/echo.md"));

  // Post-resume diagnostics: all 5 sections completed, 0 pending
  const finalDiag = (await (
    await worker.fetch(new Request(`${ORIGIN}/setup/diagnostics`, { headers: ownerHeaders() }))
  ).json()) as any;
  assert.equal(finalDiag.migrationRequired, false);
  assert.deepEqual(finalDiag.migration.completedSections, sectionNames);
  assert.deepEqual(finalDiag.migration.pendingSections, []);
});

test("integration: external modification after dry-run stops apply with 409 migration_conflict", async () => {
  const storage = new InMemoryStorage();
  const ownerHash = await sha256Hex(OWNER_TOKEN);
  await storage.put(
    SYSTEM_CONFIG_KEY,
    JSON.stringify({
      agents: [],
      knownSections: ["shared"],
      archive: { thresholdBytes: 32768, maxEntries: 100, keepEntries: 20 },
    }),
  );
  await storage.put(
    "spaces/shared.md",
    "# shared\n\n---\n[2026-12-01T00:00:00Z | via: owner]\n\noriginal\n",
  );
  const provider = new StorageConfigProvider(storage, { ownerTokenHash: ownerHash });
  const worker = createWorker({ storage, configProvider: provider, oauthSecret: OAUTH_SECRET });

  const dry = (await (
    await worker.fetch(
      new Request(`${ORIGIN}/setup/migration/dry-run`, { method: "POST", headers: ownerHeaders(), body: "{}" }),
    )
  ).json()) as any;

  // Simulate external out-of-band edit to spaces/shared.md after dry-run
  await storage.put(
    "spaces/shared.md",
    "# shared\n\n---\n[2026-12-01T00:00:00Z | via: owner]\n\ntampered externally\n",
  );

  const applyRes = await worker.fetch(
    new Request(`${ORIGIN}/setup/migration/apply`, {
      method: "POST",
      headers: ownerHeaders(),
      body: JSON.stringify({ reportId: dry.reportId }),
    }),
  );
  assert.equal(applyRes.status, 409);
  const applyJson = (await applyRes.json()) as any;
  assert.equal(applyJson.error, "migration_conflict");
  assert.equal(applyJson.conflictKey, "spaces/shared.md");
  assert.equal(applyJson.resumableWithSameReportId, false);
});

test("integration: legacy CTXBASE_CONFIG only environment creates _system/config.json v2 without deleting secret", async () => {
  const storage = new InMemoryStorage();
  const ownerHash = await sha256Hex(OWNER_TOKEN);
  const aliceHash = await sha256Hex(ALICE_TOKEN);
  const legacyJson = JSON.stringify({
    ownerTokenSha256: ownerHash,
    agents: [{ id: "alice", tokenSha256: aliceHash, read: ["shared"], write: ["shared"] }],
    knownSections: ["shared"],
    archive: { thresholdBytes: 32768, maxEntries: 100, keepEntries: 20 },
  });
  await storage.put(
    "spaces/shared.md",
    "# shared\n\n---\n[2026-12-01T00:00:00Z | via: alice]\n\nlegacy secret entry\n",
  );

  const provider = new StorageConfigProvider(storage, {
    legacyConfigJson: legacyJson,
    ownerTokenHash: ownerHash,
  });
  const worker = createWorker({ storage, configProvider: provider, oauthSecret: OAUTH_SECRET });

  // Dry-run sees legacy state and produces legacySecretNotice
  const dry = (await (
    await worker.fetch(
      new Request(`${ORIGIN}/setup/migration/dry-run`, { method: "POST", headers: ownerHeaders(), body: "{}" }),
    )
  ).json()) as any;
  assert.equal(dry.currentConfigState, "legacy");
  assert.equal(dry.canApply, true);
  assert.ok(dry.objects.config.legacySecretNotice.includes("CTXBASE_CONFIG"));
  assert.equal(await storage.get(SYSTEM_CONFIG_KEY), null);

  // Apply creates `_system/config.json` (schema v2)
  const applyRes = await worker.fetch(
    new Request(`${ORIGIN}/setup/migration/apply`, {
      method: "POST",
      headers: ownerHeaders(),
      body: JSON.stringify({ reportId: dry.reportId }),
    }),
  );
  assert.equal(applyRes.status, 200);
  const applyJson = (await applyRes.json()) as any;
  assert.equal(applyJson.summary.configStatus, "migrated");
  assert.ok(applyJson.legacySecretNotice.includes("CTXBASE_CONFIG"));

  const createdConfig = JSON.parse((await storage.get(SYSTEM_CONFIG_KEY))!);
  assert.equal(createdConfig.schemaVersion, 2);
  assert.equal(createdConfig.agents[0].id, "alice");

  // Re-running apply with same reportId recognizes created v2 config as already_migrated
  const reApply = (await (
    await worker.fetch(
      new Request(`${ORIGIN}/setup/migration/apply`, {
        method: "POST",
        headers: ownerHeaders(),
        body: JSON.stringify({ reportId: dry.reportId }),
      }),
    )
  ).json()) as any;
  assert.equal(reApply.ok, true);
  assert.equal(reApply.summary.configStatus, "skipped_already_migrated");

  // Bearer token continues working seamlessly
  const rem = await mcpRpc(worker, "/mcp/alice", ALICE_TOKEN, "tools/call", {
    name: "remember",
    arguments: { section: "shared", text: "after legacy migration" },
  });
  assert.equal(rem.status, 200);
  assert.equal(rem.json.result.isError, false);
});

test("integration: invalid config allows ONLY diagnostics and migration dry-run (owner token), refuses apply and Cookie auth", async () => {
  const storage = new InMemoryStorage();
  const ownerHash = await sha256Hex(OWNER_TOKEN);
  await storage.put(SYSTEM_CONFIG_KEY, "{broken json");
  await storage.put("spaces/shared.md", "# shared\n\n---\n[2026-12-01T00:00:00Z | via: alice]\n\nsecret body\n");

  const provider = new StorageConfigProvider(storage, { ownerTokenHash: ownerHash });
  const worker = createWorker({ storage, configProvider: provider, oauthSecret: OAUTH_SECRET });

  // Diagnostics succeeds with owner token
  const diagRes = await worker.fetch(
    new Request(`${ORIGIN}/setup/diagnostics`, { headers: ownerHeaders() }),
  );
  assert.equal(diagRes.status, 200);
  const diag = (await diagRes.json()) as any;
  assert.equal(diag.configState, "invalid");
  assert.ok(!JSON.stringify(diag).includes("secret body"));

  // Dry-run succeeds with owner token and reports blocker (canApply: false)
  const dryRes = await worker.fetch(
    new Request(`${ORIGIN}/setup/migration/dry-run`, { method: "POST", headers: ownerHeaders(), body: "{}" }),
  );
  assert.equal(dryRes.status, 200);
  const report = (await dryRes.json()) as any;
  assert.equal(report.currentConfigState, "invalid");
  assert.equal(report.canApply, false);
  assert.ok(report.blockers.some((b: any) => b.category === "config"));

  // Apply fails closed with 503 config_invalid
  const applyRes = await worker.fetch(
    new Request(`${ORIGIN}/setup/migration/apply`, {
      method: "POST",
      headers: ownerHeaders(),
      body: JSON.stringify({ reportId: report.reportId }),
    }),
  );
  assert.equal(applyRes.status, 503);
  assert.equal(((await applyRes.json()) as any).error, "config_invalid");

  // Cookie session is refused on dry-run under invalid config
  const cookieDry = await worker.fetch(
    new Request(`${ORIGIN}/setup/migration/dry-run`, {
      method: "POST",
      headers: { cookie: "ctxbase_owner_session=fake", "content-type": "application/json" },
      body: "{}",
    }),
  );
  assert.equal(cookieDry.status, 401);
});

test("integration: Cookie path enforces Origin and CSRF on migration dry-run/apply, while owner Bearer bypasses CSRF", async () => {
  const storage = new InMemoryStorage();
  const ownerHash = await sha256Hex(OWNER_TOKEN);
  await storage.put(
    SYSTEM_CONFIG_KEY,
    JSON.stringify({
      agents: [],
      knownSections: ["shared"],
      archive: { thresholdBytes: 32768, maxEntries: 100, keepEntries: 20 },
    }),
  );
  await storage.put("spaces/shared.md", "# shared\n\n---\n[2026-12-01T00:00:00Z | via: owner]\n\ncookie test\n");
  const provider = new StorageConfigProvider(storage, { ownerTokenHash: ownerHash });
  const worker = createWorker({ storage, configProvider: provider, oauthSecret: OAUTH_SECRET });

  // Login via browser flow to obtain session cookie + CSRF token
  const setupPage = await worker.fetch(new Request(`${ORIGIN}/setup`));
  const html = await setupPage.text();
  const csrfMatch = /name="csrf_token" id="login-csrf" value="([^"]+)"/.exec(html);
  assert.ok(csrfMatch?.[1], "GET /setup must embed login csrf_token");
  const formCsrfCookie = (setupPage.headers.get("set-cookie") ?? "").split(";")[0] as string;
  assert.ok(formCsrfCookie.startsWith("ctxbase_login_csrf="));

  const loginRes = await worker.fetch(
    new Request(`${ORIGIN}/setup/login`, {
      method: "POST",
      headers: {
        origin: ORIGIN,
        "sec-fetch-site": "same-origin",
        cookie: formCsrfCookie,
        "x-ctxbase-csrf": csrfMatch[1],
        "content-type": "application/json",
      },
      body: JSON.stringify({ token: OWNER_TOKEN }),
    }),
  );
  assert.equal(loginRes.status, 200);
  const loginJson = (await loginRes.json()) as { csrfToken: string };
  const sessionCookie = (loginRes.headers.get("set-cookie") ?? "").split(";")[0] as string;
  assert.ok(sessionCookie.startsWith("ctxbase_owner_session="));

  // Cross-origin Cookie dry-run -> 403 origin_mismatch
  const badOrigin = await worker.fetch(
    new Request(`${ORIGIN}/setup/migration/dry-run`, {
      method: "POST",
      headers: {
        origin: "https://evil.example.test",
        cookie: sessionCookie,
        "x-ctxbase-csrf": loginJson.csrfToken,
        "content-type": "application/json",
      },
      body: "{}",
    }),
  );
  assert.equal(badOrigin.status, 403);
  assert.equal(((await badOrigin.json()) as any).error, "origin_mismatch");

  // Missing CSRF header -> 403 csrf_failed
  const badCsrf = await worker.fetch(
    new Request(`${ORIGIN}/setup/migration/dry-run`, {
      method: "POST",
      headers: {
        origin: ORIGIN,
        "sec-fetch-site": "same-origin",
        cookie: sessionCookie,
        "content-type": "application/json",
      },
      body: "{}",
    }),
  );
  assert.equal(badCsrf.status, 403);
  assert.equal(((await badCsrf.json()) as any).error, "csrf_failed");

  // Valid same-origin + CSRF Cookie dry-run -> 200
  const okDry = await worker.fetch(
    new Request(`${ORIGIN}/setup/migration/dry-run`, {
      method: "POST",
      headers: {
        origin: ORIGIN,
        "sec-fetch-site": "same-origin",
        cookie: sessionCookie,
        "x-ctxbase-csrf": loginJson.csrfToken,
        "content-type": "application/json",
      },
      body: "{}",
    }),
  );
  assert.equal(okDry.status, 200);
  const report = (await okDry.json()) as any;

  // Missing CSRF on apply -> 403 csrf_failed
  const badApplyCsrf = await worker.fetch(
    new Request(`${ORIGIN}/setup/migration/apply`, {
      method: "POST",
      headers: {
        origin: ORIGIN,
        "sec-fetch-site": "same-origin",
        cookie: sessionCookie,
        "content-type": "application/json",
      },
      body: JSON.stringify({ reportId: report.reportId }),
    }),
  );
  assert.equal(badApplyCsrf.status, 403);

  // Valid same-origin + CSRF Cookie apply -> 200
  const okApply = await worker.fetch(
    new Request(`${ORIGIN}/setup/migration/apply`, {
      method: "POST",
      headers: {
        origin: ORIGIN,
        "sec-fetch-site": "same-origin",
        cookie: sessionCookie,
        "x-ctxbase-csrf": loginJson.csrfToken,
        "content-type": "application/json",
      },
      body: JSON.stringify({ reportId: report.reportId }),
    }),
  );
  assert.equal(okApply.status, 200);
});

test("integration: hard config blockers (duplicate hash / reserved agent) stop apply, and method/body/auth limits are enforced", async () => {
  const storage = new InMemoryStorage();
  const ownerHash = await sha256Hex(OWNER_TOKEN);
  const dupHash = await sha256Hex(ALICE_TOKEN);

  await storage.put(
    SYSTEM_CONFIG_KEY,
    JSON.stringify({
      agents: [
        { id: "owner", tokenSha256: dupHash, read: ["shared"], write: ["shared"] },
        { id: "alice", tokenSha256: dupHash, read: ["shared"], write: ["shared"] },
        { id: "bob", tokenSha256: dupHash, read: ["shared"], write: ["shared"] },
      ],
      knownSections: ["shared"],
      archive: { thresholdBytes: 32768, maxEntries: 100, keepEntries: 20 },
    }),
  );
  const provider = new StorageConfigProvider(storage, { ownerTokenHash: ownerHash });
  const worker = createWorker({ storage, configProvider: provider, oauthSecret: OAUTH_SECRET });

  // Unauthenticated & agent token rejected (401), wrong method rejected (405), oversized body rejected (413)
  const unauthDry = await worker.fetch(new Request(`${ORIGIN}/setup/migration/dry-run`, { method: "POST", body: "{}" }));
  assert.equal(unauthDry.status, 401);

  const wrongMethod = await worker.fetch(new Request(`${ORIGIN}/setup/migration/dry-run`, { method: "GET", headers: ownerHeaders() }));
  assert.equal(wrongMethod.status, 405);

  const tooBig = await worker.fetch(
    new Request(`${ORIGIN}/setup/migration/apply`, {
      method: "POST",
      headers: ownerHeaders({ "content-length": String(300 * 1024) }),
      body: "x".repeat(300 * 1024),
    }),
  );
  assert.equal(tooBig.status, 413);

  // Dry-run surfaces reserved_agent_id and duplicate_token_hash as hard blockers
  const dryRes = await worker.fetch(
    new Request(`${ORIGIN}/setup/migration/dry-run`, { method: "POST", headers: ownerHeaders(), body: "{}" }),
  );
  assert.equal(dryRes.status, 200);
  const report = (await dryRes.json()) as any;
  assert.equal(report.canApply, false);
  assert.equal(report.compatibility.bearerTokensPreserved, false);
  const blockerCodes = new Set(report.blockers.map((b: any) => b.code));
  assert.ok(blockerCodes.has("reserved_agent_id"));
  assert.ok(blockerCodes.has("duplicate_token_hash"));
  assert.ok(!JSON.stringify(report).includes(dupHash), "duplicate Bearer hash must NEVER leak into report");

  // Apply refuses with 409 migration_blocked
  const applyBlocked = await worker.fetch(
    new Request(`${ORIGIN}/setup/migration/apply`, {
      method: "POST",
      headers: ownerHeaders(),
      body: JSON.stringify({ reportId: report.reportId }),
    }),
  );
  assert.equal(applyBlocked.status, 409);
  assert.equal(((await applyBlocked.json()) as any).error, "migration_blocked");
});

test("integration: modifying _system/config.json after dry-run stops apply with 409 migration_conflict", async () => {
  const storage = new InMemoryStorage();
  const ownerHash = await sha256Hex(OWNER_TOKEN);
  await storage.put(
    SYSTEM_CONFIG_KEY,
    JSON.stringify({
      agents: [],
      knownSections: ["shared"],
      archive: { thresholdBytes: 32768, maxEntries: 100, keepEntries: 20 },
    }),
  );
  const provider = new StorageConfigProvider(storage, { ownerTokenHash: ownerHash });
  const worker = createWorker({ storage, configProvider: provider, oauthSecret: OAUTH_SECRET });

  const dry = (await (
    await worker.fetch(
      new Request(`${ORIGIN}/setup/migration/dry-run`, { method: "POST", headers: ownerHeaders(), body: "{}" }),
    )
  ).json()) as any;
  assert.equal(dry.canApply, true);

  // Tamper with v1 config after dry-run
  await storage.put(
    SYSTEM_CONFIG_KEY,
    JSON.stringify({
      agents: [],
      knownSections: ["shared", "work"],
      archive: { thresholdBytes: 32768, maxEntries: 100, keepEntries: 20 },
    }),
  );

  const applyRes = await worker.fetch(
    new Request(`${ORIGIN}/setup/migration/apply`, {
      method: "POST",
      headers: ownerHeaders(),
      body: JSON.stringify({ reportId: dry.reportId }),
    }),
  );
  assert.equal(applyRes.status, 409);
  const applyJson = (await applyRes.json()) as any;
  assert.equal(applyJson.error, "migration_conflict");
  assert.equal(applyJson.phase, "config");
});
