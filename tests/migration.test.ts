import assert from "node:assert/strict";
import { test } from "node:test";

import {
  FORMAT_V2_MARKER,
  auditMarkdownMigration,
  classifyMigrationObjectState,
  convertMarkdownV1ToV2,
  deterministicMigrationEntryId,
  migrateProposalToV2,
  parseFile,
  renderFile,
  sha256Hex,
  type PromotionProposal,
} from "../src/core/index.js";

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
