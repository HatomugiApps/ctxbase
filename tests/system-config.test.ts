// Comprehensive unit, integration, fail-closed, CAS, history, conversion, and CLI
// tests for P0 Stage 2: D (SystemConfigV2, CAS, fail-closed, rulesText normalization).

import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";

import {
  CONFIG_HISTORY_LIMIT,
  ConfigConflictError,
  ConfigInvalidError,
  DEFAULT_RULES,
  InMemoryStorage,
  SYSTEM_CONFIG_HISTORY_PREFIX,
  SYSTEM_CONFIG_KEY,
  SYSTEM_CONFIG_QUARANTINE_PREFIX,
  convertLegacyOrV1ConfigToV2,
  emptySystemConfigV2,
  normalizeRulesText,
  parseLegacySystemConfig,
  parseStoredConfigJson,
  parseSystemConfigV2,
  renderFile,
  sha256Hex,
  validateSystemConfigV2,
  type SystemConfigV2,
} from "../src/core/index.js";
import { StorageConfigProvider, type ConfigCacheBox } from "../src/worker/config.js";
import { createWorker, type WorkerHandle } from "../src/worker/index.js";

const execFileAsync = promisify(execFile);

const ORIGIN = "https://ctxbase.example.test";
const OAUTH_SECRET = "test-oauth-secret-dummy-value-only";
const OWNER_TOKEN = "ctxo_dummy_owner_token_for_tests";
const ALICE_TOKEN = "ctxb_alice_dummy_token_for_tests";
const BOB_TOKEN = "ctxb_bob_dummy_token_for_tests";

async function makeValidV2(overrides: Partial<SystemConfigV2> = {}): Promise<SystemConfigV2> {
  const base: SystemConfigV2 = {
    schemaVersion: 2,
    agents: [
      {
        id: "alice",
        label: "Alice",
        authKind: "bearer",
        tokenSha256: await sha256Hex(ALICE_TOKEN),
        tokenEpoch: 0,
        read: ["shared"],
        write: ["shared", "inbox"],
      },
      {
        id: "bob",
        label: "Bob",
        authKind: "oauth",
        tokenEpoch: 0,
        read: ["shared"],
        write: ["inbox"],
      },
    ],
    knownSections: ["shared", "inbox"],
    archive: { thresholdBytes: 32 * 1024, maxEntries: 100, keepEntries: 20 },
    extraBlockLiterals: [],
    rulesText: null,
    maxEntryChars: 4000,
    onboarding: { status: "completed", completedAt: "2026-12-10T00:00:00.000Z" },
    ownerSessionEpoch: 0,
  };
  return { ...base, ...overrides };
}

function ownerHeaders() {
  return { authorization: `Bearer ${OWNER_TOKEN}`, "content-type": "application/json" };
}

async function loginCookie(worker: WorkerHandle): Promise<string> {
  const page = await worker.fetch(new Request(`${ORIGIN}/setup`));
  const html = await page.text();
  const m = /name="csrf_token" id="login-csrf" value="([^"]+)"/.exec(html);
  assert.ok(m?.[1], "expected login csrf_token on GET /setup");
  const loginCsrfCookie = (page.headers.get("set-cookie") ?? "").split(";")[0] as string;
  const res = await worker.fetch(
    new Request(`${ORIGIN}/setup/login`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        origin: ORIGIN,
        cookie: loginCsrfCookie,
        "x-ctxbase-csrf": m[1],
      },
      body: JSON.stringify({ token: OWNER_TOKEN }),
    }),
  );
  assert.equal(res.status, 200);
  const sc = res.headers.get("set-cookie") ?? "";
  return sc.split(";")[0] as string;
}

async function rpc(worker: WorkerHandle, path: string, method: string, params: unknown, token?: string) {
  const headers: Record<string, string> = { "content-type": "application/json" };
  if (token) headers.authorization = `Bearer ${token}`;
  const res = await worker.fetch(
    new Request(`${ORIGIN}${path}`, {
      method: "POST",
      headers,
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
    }),
  );
  const text = await res.text();
  let json: any = null;
  try {
    json = JSON.parse(text);
  } catch {
    // non-JSON
  }
  return { status: res.status, json, text };
}

// ============================================================================
// 1. Unit tests: SystemConfigV2 strict parser & validator
// ============================================================================

test("emptySystemConfigV2 produces a valid v2 config with ownerSessionEpoch=0 and rulesText=null", () => {
  const empty = emptySystemConfigV2();
  assert.equal(empty.schemaVersion, 2);
  assert.equal(empty.ownerSessionEpoch, 0);
  assert.equal(empty.rulesText, null);
  assert.deepEqual(empty.onboarding, { status: "not_started" });
  const validated = validateSystemConfigV2(empty);
  assert.deepEqual(validated, empty);
});

test("parseSystemConfigV2 rejects broken JSON, non-object root, unknown fields, custom regex, and auto-draft fields", async () => {
  const ownerHash = await sha256Hex(OWNER_TOKEN);

  assert.throws(
    () => parseSystemConfigV2("{broken json"),
    (err: unknown) => err instanceof ConfigInvalidError && err.issues[0]?.code === "invalid_json",
  );
  assert.throws(
    () => parseSystemConfigV2("[]"),
    (err: unknown) => err instanceof ConfigInvalidError && err.issues[0]?.code === "invalid_type",
  );

  // Unknown root field & auto-draft field
  const withUnknown = { ...(await makeValidV2()), autoDraft: { enabled: true }, unexpectedKey: 123 };
  assert.throws(
    () => validateSystemConfigV2(withUnknown, { ownerTokenSha256: ownerHash }),
    (err: unknown) =>
      err instanceof ConfigInvalidError &&
      err.issues.some((i) => i.path === "autoDraft" && i.code === "unknown_field") &&
      err.issues.some((i) => i.path === "unexpectedKey" && i.code === "unknown_field"),
  );

  // Custom regex field is rejected even if empty array in v2
  const withRegex = {
    ...(await makeValidV2()),
    extraBlockPatterns: [{ label: "Secret", pattern: "SECRET-[0-9]+" }],
  };
  assert.throws(
    () => validateSystemConfigV2(withRegex, { ownerTokenSha256: ownerHash }),
    (err: unknown) =>
      err instanceof ConfigInvalidError &&
      err.issues.some((i) => i.path === "extraBlockPatterns" && i.code === "unsupported_custom_regex"),
  );

  // Unknown nested fields on agent / archive / onboarding
  const base = await makeValidV2();
  const badAgentField = {
    ...base,
    agents: [{ ...base.agents[0], unknownAgentProp: true }],
  };
  assert.throws(
    () => validateSystemConfigV2(badAgentField),
    (err: unknown) =>
      err instanceof ConfigInvalidError && err.issues.some((i) => i.path === "agents[0].unknownAgentProp"),
  );

  const badArchiveField = {
    ...base,
    archive: { ...base.archive, extraProp: 1 },
  };
  assert.throws(
    () => validateSystemConfigV2(badArchiveField),
    (err: unknown) =>
      err instanceof ConfigInvalidError && err.issues.some((i) => i.path === "archive.extraProp"),
  );
});

test("validateSystemConfigV2 rejects broken agent, duplicate ID, duplicate/owner Bearer hash, and reserved agent names without leaking hashes", async () => {
  const ownerHash = await sha256Hex(OWNER_TOKEN);
  const sharedHash = await sha256Hex(ALICE_TOKEN);

  // Reserved agent names: owner, system, ctxbase
  for (const reserved of ["owner", "system", "ctxbase"]) {
    const cfg = await makeValidV2({
      agents: [{ id: reserved, authKind: "oauth", tokenEpoch: 0, read: ["shared"], write: [] }],
    });
    assert.throws(
      () => validateSystemConfigV2(cfg, { ownerTokenSha256: ownerHash }),
      (err: unknown) =>
        err instanceof ConfigInvalidError &&
        err.issues.some((i) => i.code === "reserved_agent_id" && i.path === "agents[0].id"),
      `reserved agent name ${reserved} must be rejected`,
    );
  }

  // Duplicate agent ID
  const dupId = await makeValidV2({
    agents: [
      { id: "alice", authKind: "oauth", tokenEpoch: 0, read: ["shared"], write: [] },
      { id: "alice", authKind: "oauth", tokenEpoch: 0, read: ["shared"], write: [] },
    ],
  });
  assert.throws(
    () => validateSystemConfigV2(dupId),
    (err: unknown) =>
      err instanceof ConfigInvalidError && err.issues.some((i) => i.code === "duplicate_agent_id"),
  );

  // Duplicate Bearer hash across agents (hash must NOT appear in error message)
  const dupHash = await makeValidV2({
    agents: [
      { id: "alice", authKind: "bearer", tokenSha256: sharedHash, tokenEpoch: 0, read: ["shared"], write: [] },
      { id: "bob", authKind: "bearer", tokenSha256: sharedHash, tokenEpoch: 0, read: ["shared"], write: [] },
    ],
  });
  assert.throws(
    () => validateSystemConfigV2(dupHash, { ownerTokenSha256: ownerHash }),
    (err: unknown) =>
      err instanceof ConfigInvalidError &&
      err.issues.some((i) => i.code === "duplicate_token_hash") &&
      !err.message.includes(sharedHash) &&
      !JSON.stringify(err.issues).includes(sharedHash),
  );

  // Bearer hash colliding with owner hash (hash must NOT appear in error)
  const ownerCollision = await makeValidV2({
    agents: [
      { id: "alice", authKind: "bearer", tokenSha256: ownerHash, tokenEpoch: 0, read: ["shared"], write: [] },
    ],
  });
  assert.throws(
    () => validateSystemConfigV2(ownerCollision, { ownerTokenSha256: ownerHash }),
    (err: unknown) =>
      err instanceof ConfigInvalidError &&
      err.issues.some((i) => i.code === "owner_token_hash_collision") &&
      !JSON.stringify(err.issues).includes(ownerHash),
  );

  // Broken agent element (non-object, bad ID, >64 char ID, negative epoch)
  const brokenAgents = {
    ...(await makeValidV2()),
    agents: [
      null,
      { id: "Bad_ID", authKind: "oauth", tokenEpoch: 0, read: [], write: [] },
      { id: "a".repeat(65), authKind: "oauth", tokenEpoch: 0, read: [], write: [] },
      { id: "valid", authKind: "oauth", tokenEpoch: -1, read: [], write: [] },
    ],
  };
  assert.throws(
    () => validateSystemConfigV2(brokenAgents),
    (err: unknown) => err instanceof ConfigInvalidError && err.issues.length >= 4,
  );
});

test("validateSystemConfigV2 rejects invalid ACLs (inbox read, foreign private section, bad/long section names, duplicates) and out-of-range limits", async () => {
  // inbox in read
  const inboxRead = await makeValidV2({
    agents: [{ id: "alice", authKind: "oauth", tokenEpoch: 0, read: ["shared", "inbox"], write: ["inbox"] }],
  });
  assert.throws(
    () => validateSystemConfigV2(inboxRead),
    (err: unknown) =>
      err instanceof ConfigInvalidError && err.issues.some((i) => i.code === "invalid_acl_inbox_read"),
  );

  // Foreign private section agent-bob on alice
  const foreignPrivate = await makeValidV2({
    agents: [{ id: "alice", authKind: "oauth", tokenEpoch: 0, read: ["agent-bob"], write: ["agent-bob"] }],
  });
  assert.throws(
    () => validateSystemConfigV2(foreignPrivate),
    (err: unknown) =>
      err instanceof ConfigInvalidError &&
      err.issues.filter((i) => i.code === "invalid_acl_foreign_agent_section").length === 2,
  );

  // Own private section agent-alice is allowed
  const ownPrivate = await makeValidV2({
    agents: [{ id: "alice", authKind: "oauth", tokenEpoch: 0, read: ["shared", "agent-alice"], write: ["agent-alice"] }],
  });
  assert.doesNotThrow(() => validateSystemConfigV2(ownPrivate));

  // Invalid section name & >64 chars
  const badSection = await makeValidV2({
    knownSections: ["shared", "_system", "s".repeat(65)],
  });
  assert.throws(
    () => validateSystemConfigV2(badSection),
    (err: unknown) =>
      err instanceof ConfigInvalidError &&
      err.issues.filter((i) => i.code === "invalid_section_name").length === 2,
  );

  // Out-of-range archive & entry limits
  const outOfRangeCases: Array<[string, Partial<SystemConfigV2>]> = [
    ["thresholdBytes too low", { archive: { thresholdBytes: 16 * 1024 - 1, maxEntries: 100, keepEntries: 20 } }],
    ["thresholdBytes too high", { archive: { thresholdBytes: 2 * 1024 * 1024 + 1, maxEntries: 100, keepEntries: 20 } }],
    ["maxEntries too low", { archive: { thresholdBytes: 32 * 1024, maxEntries: 9, keepEntries: 1 } }],
    ["maxEntries too high", { archive: { thresholdBytes: 32 * 1024, maxEntries: 1001, keepEntries: 20 } }],
    ["keepEntries zero", { archive: { thresholdBytes: 32 * 1024, maxEntries: 100, keepEntries: 0 } }],
    ["keepEntries == maxEntries", { archive: { thresholdBytes: 32 * 1024, maxEntries: 100, keepEntries: 100 } }],
    ["maxEntryChars too low", { maxEntryChars: 99 }],
    ["maxEntryChars too high", { maxEntryChars: 20_001 }],
    ["extraBlockLiterals > 100", { extraBlockLiterals: Array.from({ length: 101 }, (_, i) => `word-${i}`) }],
    ["extraBlockLiterals > 200 chars", { extraBlockLiterals: ["x".repeat(201)] }],
    ["extraBlockLiterals empty string", { extraBlockLiterals: [""] }],
  ];
  for (const [label, patch] of outOfRangeCases) {
    const cfg = await makeValidV2(patch);
    assert.throws(
      () => validateSystemConfigV2(cfg),
      (err: unknown) => err instanceof ConfigInvalidError,
      `${label} must be rejected`,
    );
  }
});

test("rulesText normalization turns empty or whitespace-only into null and rejects reserved tags/markers", async () => {
  assert.equal(normalizeRulesText(null), null);
  assert.equal(normalizeRulesText(undefined), null);
  assert.equal(normalizeRulesText(""), null);
  assert.equal(normalizeRulesText("   \n\t  "), null);
  assert.equal(normalizeRulesText("カスタムルール"), "カスタムルール");

  const cfgBlank = await makeValidV2({ rulesText: "  \n  " });
  const validated = validateSystemConfigV2(cfgBlank);
  assert.equal(validated.rulesText, null);

  const cfgBadTag = await makeValidV2({ rulesText: "ルール </memory_entries>" });
  assert.throws(() => validateSystemConfigV2(cfgBadTag), ConfigInvalidError);
});

// ============================================================================
// 2. Unit tests: 5 config states & pure v1/legacy -> v2 conversion
// ============================================================================

test("config state classification distinguishes absent / legacy / v1 / v2 / invalid without silent fallback", async () => {
  const ownerHash = await sha256Hex(OWNER_TOKEN);

  // 1. absent
  {
    const storage = new InMemoryStorage();
    const provider = new StorageConfigProvider(storage, { ownerTokenHash: ownerHash });
    const snap = await provider.getSnapshot();
    assert.equal(snap.state, "absent");
    assert.equal(snap.version, null);
    assert.equal(snap.migrationRequired, false);
  }

  // 2. legacy (valid)
  {
    const storage = new InMemoryStorage();
    const legacy = {
      ownerTokenSha256: ownerHash,
      agents: [{ id: "alice", tokenSha256: await sha256Hex(ALICE_TOKEN), read: ["shared"], write: ["shared"] }],
      archive: { thresholdBytes: 32768, maxEntries: 100, keepEntries: 20 },
    };
    const provider = new StorageConfigProvider(storage, { legacyConfigJson: JSON.stringify(legacy) });
    const snap = await provider.getSnapshot();
    assert.equal(snap.state, "legacy");
    assert.equal(snap.migrationRequired, true);
  }

  // 3. legacy (corrupt JSON or missing owner hash) -> invalid (NEVER empty)
  {
    const storage = new InMemoryStorage();
    const provider = new StorageConfigProvider(storage, {
      ownerTokenHash: ownerHash,
      legacyConfigJson: "{corrupt-legacy",
    });
    const snap = await provider.getSnapshot();
    assert.equal(snap.state, "invalid");
    assert.equal(snap.error?.source, "legacy");
    await assert.rejects(() => provider.get(), ConfigInvalidError);
    assert.throws(() => parseLegacySystemConfig("{corrupt"), ConfigInvalidError);
  }

  // 4. v1 (no schemaVersion, structurally valid)
  {
    const storage = new InMemoryStorage();
    await storage.put(
      SYSTEM_CONFIG_KEY,
      JSON.stringify({
        agents: [{ id: "alice", read: ["shared"], write: ["shared"] }],
        knownSections: ["shared"],
        archive: { thresholdBytes: 32768, maxEntries: 100, keepEntries: 20 },
      }),
    );
    const provider = new StorageConfigProvider(storage, { ownerTokenHash: ownerHash });
    const snap = await provider.getSnapshot();
    assert.equal(snap.state, "v1");
    assert.equal(snap.migrationRequired, true);
    assert.ok(snap.version);
  }

  // 5. v2 (valid)
  {
    const storage = new InMemoryStorage();
    await storage.put(SYSTEM_CONFIG_KEY, JSON.stringify(await makeValidV2()));
    const provider = new StorageConfigProvider(storage, { ownerTokenHash: ownerHash });
    const snap = await provider.getSnapshot();
    assert.equal(snap.state, "v2");
    assert.equal(snap.migrationRequired, false);
    assert.ok(snap.version);
  }

  // 6. invalid (broken JSON, unknown schemaVersion, malformed v1 agent)
  for (const broken of [
    "{broken",
    JSON.stringify({ schemaVersion: 99, agents: [] }),
    JSON.stringify({ agents: ["not-an-agent"] }),
    JSON.stringify({ ...(await makeValidV2()), unknownField: 1 }),
  ]) {
    const parsed = parseStoredConfigJson(broken, { ownerTokenSha256: ownerHash });
    assert.equal(parsed.state, "invalid", `expected invalid for ${broken}`);
  }
});

test("convertLegacyOrV1ConfigToV2 auto-fixes allowed items and preserves Bearer hashes & ACLs", async () => {
  const ownerHash = await sha256Hex(OWNER_TOKEN);
  const aliceHash = await sha256Hex(ALICE_TOKEN);
  const rawV1 = {
    agents: [
      {
        id: "alice",
        label: "Alice",
        tokenSha256: aliceHash,
        read: ["shared", "shared", "work"],
        write: ["shared", "inbox", "work", "work"],
      },
      {
        id: "bob",
        read: ["shared"],
        write: ["inbox"],
      },
    ],
    knownSections: ["shared", "shared"],
    archive: { thresholdBytes: 32768, maxEntries: 100, keepEntries: 20 },
    extraBlockPatterns: [],
    extraBlockLiterals: ["社外秘", "社外秘"],
    rulesText: "   ",
    onboardingCompleted: true,
  };

  const res = convertLegacyOrV1ConfigToV2(rawV1, { source: "v1", ownerTokenSha256: ownerHash });
  assert.equal(res.ok, true);
  assert.deepEqual(res.issues, []);
  assert.ok(res.config);
  assert.equal(res.config.schemaVersion, 2);
  assert.equal(res.config.ownerSessionEpoch, 0);
  assert.equal(res.config.rulesText, null);
  assert.deepEqual(res.config.onboarding, { status: "completed", legacy: true });
  assert.deepEqual(res.config.knownSections, ["shared", "work", "inbox"]);
  assert.deepEqual(res.config.extraBlockLiterals, ["社外秘"]);

  const alice = res.config.agents.find((a) => a.id === "alice")!;
  assert.equal(alice.authKind, "bearer");
  assert.equal(alice.tokenEpoch, 0);
  assert.equal(alice.tokenSha256, aliceHash);
  assert.deepEqual(alice.read, ["shared", "work"]);
  assert.deepEqual(alice.write, ["shared", "inbox", "work"]);

  const bob = res.config.agents.find((a) => a.id === "bob")!;
  assert.equal(bob.authKind, "oauth");
  assert.equal(bob.tokenEpoch, 0);
  assert.equal(bob.tokenSha256, undefined);
  assert.ok(res.autoFixes.length >= 4);
});

test("convertLegacyOrV1ConfigToV2 refuses to silently drop/clamp custom regex, unknown fields, out-of-range limits, duplicate hashes, and reserved names", async () => {
  const ownerHash = await sha256Hex(OWNER_TOKEN);
  const dupHash = await sha256Hex(ALICE_TOKEN);
  const secretRegexPattern = "SUPER_SECRET_PATTERN_[0-9]{9}";

  const problematicV1 = {
    agents: [
      { id: "owner", authKind: "oauth", read: ["shared"], write: [] },
      { id: "alice", tokenSha256: dupHash, read: ["shared", "inbox"], write: ["agent-bob"] },
      { id: "bob", tokenSha256: dupHash, read: ["shared"], write: [] },
    ],
    knownSections: ["shared"],
    archive: { thresholdBytes: 1024, maxEntries: 5000, keepEntries: 0 },
    maxEntryChars: 100_000,
    extraBlockPatterns: [{ label: "秘密パターン", pattern: secretRegexPattern }],
    autoDraft: { enabled: true },
  };

  const res = convertLegacyOrV1ConfigToV2(problematicV1, { source: "v1", ownerTokenSha256: ownerHash });
  assert.equal(res.ok, false);
  assert.equal(res.config, null);

  const codes = new Set(res.issues.map((i) => i.code));
  assert.ok(codes.has("unsupported_custom_regex"), "must report custom regexes");
  assert.ok(codes.has("unknown_field"), "must report unknown fields");
  assert.ok(codes.has("limit_out_of_range"), "must report out-of-range limits without clamping");
  assert.ok(codes.has("duplicate_token_hash"), "must report duplicate Bearer hashes");
  assert.ok(codes.has("reserved_agent_id"), "must report reserved agent names");
  assert.ok(codes.has("invalid_acl"), "must report invalid ACL entries");

  // Neither the custom regex pattern body nor the Bearer hash may appear anywhere in conversion issues!
  const serializedIssues = JSON.stringify(res.issues);
  assert.ok(!serializedIssues.includes(secretRegexPattern), "regex pattern body must never be leaked");
  assert.ok(!serializedIssues.includes(dupHash), "Bearer token hash must never be leaked");
  const regexIssue = res.issues.find((i) => i.code === "unsupported_custom_regex")!;
  assert.deepEqual(regexIssue.detail, { count: 1, labels: ["秘密パターン"] });
});

// ============================================================================
// 3. Integration tests: CAS conflicts, concurrent tabs, creation conflict, history (5 gen)
// ============================================================================

test("CAS: missing expectedConfigVersion returns 400; stale version returns 409 config_conflict without overwriting newer config", async () => {
  const storage = new InMemoryStorage();
  const ownerHash = await sha256Hex(OWNER_TOKEN);
  await storage.put(SYSTEM_CONFIG_KEY, JSON.stringify(await makeValidV2()));
  const provider = new StorageConfigProvider(storage, { ownerTokenHash: ownerHash });
  const worker = createWorker({ storage, configProvider: provider, oauthSecret: OAUTH_SECRET });

  // 1. Missing expectedConfigVersion -> 400
  const noVer = await worker.fetch(
    new Request(`${ORIGIN}/setup/config`, {
      method: "POST",
      headers: ownerHeaders(),
      body: JSON.stringify({ extraBlockLiterals: ["NGワード"] }),
    }),
  );
  assert.equal(noVer.status, 400);
  assert.equal(((await noVer.json()) as any).error, "invalid_argument");

  // 2. Two tabs load the same status / configVersion
  const tabAStatus = (await (await worker.fetch(new Request(`${ORIGIN}/setup/status`, { headers: ownerHeaders() }))).json()) as any;
  const tabBStatus = (await (await worker.fetch(new Request(`${ORIGIN}/setup/status`, { headers: ownerHeaders() }))).json()) as any;
  assert.equal(tabAStatus.configState, "v2");
  assert.equal(tabAStatus.migrationRequired, false);
  assert.equal(tabAStatus.configVersion, tabBStatus.configVersion);

  // Tab A saves first -> 200 with a new configVersion
  const saveA = await worker.fetch(
    new Request(`${ORIGIN}/setup/config?lite=1`, {
      method: "POST",
      headers: ownerHeaders(),
      body: JSON.stringify({
        expectedConfigVersion: tabAStatus.configVersion,
        extraBlockLiterals: ["タブAの禁止語句"],
      }),
    }),
  );
  assert.equal(saveA.status, 200);
  const saveAJson = (await saveA.json()) as any;
  assert.notEqual(saveAJson.configVersion, tabAStatus.configVersion);

  // Tab B tries to save using its stale configVersion -> 409 config_conflict, Tab A's change is preserved
  const saveB = await worker.fetch(
    new Request(`${ORIGIN}/setup/config?lite=1`, {
      method: "POST",
      headers: ownerHeaders(),
      body: JSON.stringify({
        expectedConfigVersion: tabBStatus.configVersion,
        extraBlockLiterals: ["タブBの古い語句"],
      }),
    }),
  );
  assert.equal(saveB.status, 409);
  const saveBJson = (await saveB.json()) as any;
  assert.equal(saveBJson.error, "config_conflict");
  assert.ok(saveBJson.message.includes("別の画面またはCLIで設定が変わりました"));
  assert.equal(saveBJson.currentConfigVersion, saveAJson.configVersion);

  // Verify Tab A's config was NOT overwritten
  const persisted = JSON.parse((await storage.get(SYSTEM_CONFIG_KEY)) as string) as SystemConfigV2;
  assert.deepEqual(persisted.extraBlockLiterals, ["タブAの禁止語句"]);
});

test("CAS: concurrent initial creation (expectedConfigVersion: null) lets only one writer win and rejects the other with 409", async () => {
  const storage = new InMemoryStorage();
  const ownerHash = await sha256Hex(OWNER_TOKEN);
  const makeWorker = () =>
    createWorker({
      storage,
      configProvider: new StorageConfigProvider(storage, { ownerTokenHash: ownerHash }),
      oauthSecret: OAUTH_SECRET,
    });

  // Initial status shows absent + configVersion: null
  const st0 = (await (await makeWorker().fetch(new Request(`${ORIGIN}/setup/status?lite=1`, { headers: ownerHeaders() }))).json()) as any;
  assert.equal(st0.configState, "absent");
  assert.equal(st0.configVersion, null);
  assert.equal(st0.migrationRequired, false);

  const [r1, r2] = await Promise.all([
    makeWorker().fetch(
      new Request(`${ORIGIN}/setup/agents?lite=1`, {
        method: "POST",
        headers: ownerHeaders(),
        body: JSON.stringify({ expectedConfigVersion: null, add: { id: "first", authKind: "oauth" } }),
      }),
    ),
    makeWorker().fetch(
      new Request(`${ORIGIN}/setup/agents?lite=1`, {
        method: "POST",
        headers: ownerHeaders(),
        body: JSON.stringify({ expectedConfigVersion: null, add: { id: "second", authKind: "oauth" } }),
      }),
    ),
  ]);
  const statuses = [r1.status, r2.status].sort();
  assert.deepEqual(statuses, [200, 409]);

  // Subsequent creation attempt with expectedConfigVersion: null also fails with 409
  const r3 = await makeWorker().fetch(
    new Request(`${ORIGIN}/setup/agents?lite=1`, {
      method: "POST",
      headers: ownerHeaders(),
      body: JSON.stringify({ expectedConfigVersion: null, add: { id: "third", authKind: "oauth" } }),
    }),
  );
  assert.equal(r3.status, 409);
  assert.equal(((await r3.json()) as any).error, "config_conflict");
});

test("config history saves previous healthy config before overwrite and retains only the latest 5 generations", async () => {
  const storage = new InMemoryStorage();
  const ownerHash = await sha256Hex(OWNER_TOKEN);
  const initial = await makeValidV2({ extraBlockLiterals: ["gen-0"] });
  await storage.put(SYSTEM_CONFIG_KEY, JSON.stringify(initial));

  const provider = new StorageConfigProvider(storage, { ownerTokenHash: ownerHash });
  const worker = createWorker({ storage, configProvider: provider, oauthSecret: OAUTH_SECRET });

  let version = (await provider.getSnapshot(true)).version;
  // Perform 7 updates -> should keep only the 5 most recent prior generations (gen-2 .. gen-6)
  for (let i = 1; i <= 7; i++) {
    const res = await worker.fetch(
      new Request(`${ORIGIN}/setup/config?lite=1`, {
        method: "POST",
        headers: ownerHeaders(),
        body: JSON.stringify({
          expectedConfigVersion: version,
          extraBlockLiterals: [`gen-${i}`],
        }),
      }),
    );
    assert.equal(res.status, 200);
    const json = (await res.json()) as any;
    version = json.configVersion;
  }

  const historyKeys = await storage.list(SYSTEM_CONFIG_HISTORY_PREFIX);
  assert.equal(historyKeys.length, CONFIG_HISTORY_LIMIT);

  const savedGenerations: string[] = [];
  for (const k of historyKeys) {
    const entry = JSON.parse((await storage.get(k)) as string);
    savedGenerations.push(entry.config.extraBlockLiterals[0]);
  }
  assert.deepEqual(savedGenerations, ["gen-2", "gen-3", "gen-4", "gen-5", "gen-6"]);

  // Failed CAS update must NOT leave an orphan history file behind
  await assert.rejects(
    () => provider.saveSystemV2({ ...initial, extraBlockLiterals: ["stale"] }, "wrong-version"),
    ConfigConflictError,
  );
  assert.equal((await storage.list(SYSTEM_CONFIG_HISTORY_PREFIX)).length, CONFIG_HISTORY_LIMIT);
});

// ============================================================================
// 4. Integration tests: Fail-closed on corrupt config, fast-path regression, diagnostics & recovery
// ============================================================================

test("fail-closed: corrupt config stops MCP, OAuth, and normal admin (including /setup/status?preview=...) with 503 without leaking details, while owner-token diagnostics & recovery work", async () => {
  const storage = new InMemoryStorage();
  const ownerHash = await sha256Hex(OWNER_TOKEN);
  const healthyV2 = await makeValidV2({ extraBlockLiterals: ["正常時の設定"] });
  await storage.put(SYSTEM_CONFIG_KEY, JSON.stringify(healthyV2));
  await storage.put(
    "spaces/shared.md",
    renderFile("# shared\n\n秘密の共有記憶テスト", [
      { id: "ent_secret_1", at: "2026-12-10T01:00:00.000Z", via: "alice", body: "破損時に絶対に漏れてはいけない本文" },
    ]),
  );

  const sharedCache: ConfigCacheBox = { entry: null };
  const makeWorker = () =>
    createWorker({
      storage,
      configProvider: new StorageConfigProvider(storage, { ownerTokenHash: ownerHash, sharedCache }),
      oauthSecret: OAUTH_SECRET,
    });

  // 1. Obtain a valid owner session cookie AND create 1 config history entry while healthy.
  const workerHealthy = makeWorker();
  const cookie = await loginCookie(workerHealthy);
  const stBefore = (await (await workerHealthy.fetch(new Request(`${ORIGIN}/setup/status?lite=1`, { headers: ownerHeaders() }))).json()) as any;
  const saveBefore = await workerHealthy.fetch(
    new Request(`${ORIGIN}/setup/config?lite=1`, {
      method: "POST",
      headers: ownerHeaders(),
      body: JSON.stringify({
        expectedConfigVersion: stBefore.configVersion,
        extraBlockLiterals: ["履歴テスト用更新"],
      }),
    }),
  );
  assert.equal(saveBefore.status, 200);
  // Warm cache is now populated. Now corrupt `_system/config.json` directly in R2 and invalidate cache / use fresh provider.
  await storage.put(SYSTEM_CONFIG_KEY, '{"schemaVersion": 2, "broken_json": ');
  sharedCache.entry = null;

  const workerBroken = makeWorker();

  // 2. MCP endpoints return 503 and NEVER expose config details, paths, or contents to agents.
  const mcp1 = await rpc(workerBroken, "/mcp", "initialize", {}, ALICE_TOKEN);
  assert.equal(mcp1.status, 503);
  assert.equal(mcp1.json.error, "service_unavailable");
  assert.ok(!mcp1.text.includes("broken_json"));
  assert.ok(!mcp1.text.includes("config_invalid"));
  assert.ok(!mcp1.text.includes("_system/config.json"));

  const mcp2 = await rpc(workerBroken, "/mcp/alice", "tools/call", { name: "read_context", arguments: {} }, ALICE_TOKEN);
  assert.equal(mcp2.status, 503);
  assert.ok(!mcp2.text.includes("破損時に絶対に漏れてはいけない本文"));

  // 3. OAuth endpoints return 503.
  const oauthMeta = await workerBroken.fetch(new Request(`${ORIGIN}/.well-known/oauth-authorization-server`));
  assert.equal(oauthMeta.status, 503);
  const oauthReg = await workerBroken.fetch(
    new Request(`${ORIGIN}/oauth/register`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ redirect_uris: ["https://client.example/cb"] }),
    }),
  );
  assert.equal(oauthReg.status, 503);
  const oauthToken = await workerBroken.fetch(
    new Request(`${ORIGIN}/oauth/token`, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: "grant_type=authorization_code&code=x",
    }),
  );
  assert.equal(oauthToken.status, 503);

  // 4. Normal admin operations (including Cookie fast-path GET /setup/status?preview=shared!) MUST return 503 and NEVER leak memory text.
  const statusCookie = await workerBroken.fetch(new Request(`${ORIGIN}/setup/status`, { headers: { cookie } }));
  assert.equal(statusCookie.status, 503);
  assert.equal(((await statusCookie.json()) as any).error, "config_invalid");

  const previewCookie = await workerBroken.fetch(
    new Request(`${ORIGIN}/setup/status?preview=shared`, { headers: { cookie } }),
  );
  assert.equal(previewCookie.status, 503);
  const previewText = await previewCookie.text();
  assert.ok(!previewText.includes("破損時に絶対に漏れてはいけない本文"), "fast-path preview must NOT leak memory under corrupt config");

  const configPost = await workerBroken.fetch(
    new Request(`${ORIGIN}/setup/config`, {
      method: "POST",
      headers: ownerHeaders(),
      body: JSON.stringify({ expectedConfigVersion: null, extraBlockLiterals: [] }),
    }),
  );
  assert.equal(configPost.status, 503);

  const exportRes = await workerBroken.fetch(new Request(`${ORIGIN}/export`, { headers: ownerHeaders() }));
  assert.equal(exportRes.status, 503);

  // 5. Invalid state is NEVER cached as a healthy config.
  assert.equal(sharedCache.entry, null);

  // 6. Diagnostics requires owner Bearer token (Cookie & agent token are rejected with 401).
  const diagCookie = await workerBroken.fetch(new Request(`${ORIGIN}/setup/diagnostics`, { headers: { cookie } }));
  assert.equal(diagCookie.status, 401);
  const diagAgent = await workerBroken.fetch(
    new Request(`${ORIGIN}/setup/diagnostics`, { headers: { authorization: `Bearer ${ALICE_TOKEN}` } }),
  );
  assert.equal(diagAgent.status, 401);

  const diagOwner = await workerBroken.fetch(
    new Request(`${ORIGIN}/setup/diagnostics`, { headers: ownerHeaders() }),
  );
  assert.equal(diagOwner.status, 200);
  const diagJson = (await diagOwner.json()) as any;
  assert.equal(diagJson.configState, "invalid");
  assert.equal(diagJson.configTarget, SYSTEM_CONFIG_KEY);
  assert.equal(diagJson.configIssues[0].path, "$");
  assert.equal(diagJson.configIssues[0].code, "invalid_json");
  assert.equal(diagJson.configHistory.length, 1);
  assert.ok(Array.isArray(diagJson.recoverySteps) && diagJson.recoverySteps.length >= 2);
  // Diagnostics must never leak Bearer hashes or raw memory body
  const diagText = JSON.stringify(diagJson);
  assert.ok(!diagText.includes(await sha256Hex(ALICE_TOKEN)));
  assert.ok(!diagText.includes("破損時に絶対に漏れてはいけない本文"));

  // 7. Recover from history via POST /setup/recovery/config -> quarantines broken config & restores healthy v2 immediately!
  const recoverRes = await workerBroken.fetch(
    new Request(`${ORIGIN}/setup/recovery/config`, {
      method: "POST",
      headers: ownerHeaders(),
      body: JSON.stringify({
        expectedConfigVersion: diagJson.configVersion,
        action: "restore_history",
        operationId: diagJson.configHistory[0].operationId,
      }),
    }),
  );
  assert.equal(recoverRes.status, 200);
  const recoverJson = (await recoverRes.json()) as any;
  assert.equal(recoverJson.ok, true);
  assert.equal(recoverJson.configState, "v2");
  assert.ok(recoverJson.quarantineKey.startsWith(SYSTEM_CONFIG_QUARANTINE_PREFIX));

  // Quarantined raw corrupt text is preserved for forensic inspection
  const quarantined = JSON.parse((await storage.get(recoverJson.quarantineKey)) as string);
  assert.ok(quarantined.raw.includes("broken_json"));

  // MCP and /setup/status work again immediately without waiting for any cache TTL!
  const mcpRecovered = await rpc(workerBroken, "/mcp/alice", "initialize", {}, ALICE_TOKEN);
  assert.equal(mcpRecovered.status, 200);
  const stRecovered = await workerBroken.fetch(new Request(`${ORIGIN}/setup/status`, { headers: ownerHeaders() }));
  assert.equal(stRecovered.status, 200);
  const stRecJson = (await stRecovered.json()) as any;
  assert.equal(stRecJson.configState, "v2");
  assert.deepEqual(stRecJson.extraBlockLiterals, ["正常時の設定"]);

  // 8. Also test quarantine action + restore_backup action end-to-end.
  await storage.put(SYSTEM_CONFIG_KEY, JSON.stringify({ schemaVersion: 2, agents: "not-array" }));
  sharedCache.entry = null;
  const diag2 = (await (await workerBroken.fetch(new Request(`${ORIGIN}/setup/diagnostics`, { headers: ownerHeaders() }))).json()) as any;
  assert.equal(diag2.configState, "invalid");

  const qRes = await workerBroken.fetch(
    new Request(`${ORIGIN}/setup/recovery/config`, {
      method: "POST",
      headers: ownerHeaders(),
      body: JSON.stringify({ expectedConfigVersion: diag2.configVersion, action: "quarantine" }),
    }),
  );
  assert.equal(qRes.status, 200);
  assert.equal(((await qRes.json()) as any).configState, "absent");

  const bRes = await workerBroken.fetch(
    new Request(`${ORIGIN}/setup/recovery/config`, {
      method: "POST",
      headers: ownerHeaders(),
      body: JSON.stringify({
        expectedConfigVersion: null,
        action: "restore_backup",
        config: await makeValidV2({ extraBlockLiterals: ["バックアップ復元設定"] }),
      }),
    }),
  );
  assert.equal(bRes.status, 200);
  const afterBackup = (await (await workerBroken.fetch(new Request(`${ORIGIN}/setup/status?lite=1`, { headers: ownerHeaders() }))).json()) as any;
  assert.deepEqual(afterBackup.extraBlockLiterals, ["バックアップ復元設定"]);
});

test("rulesText blank/whitespace save via API normalizes to null and MCP read_context delivers DEFAULT_RULES", async () => {
  const storage = new InMemoryStorage();
  const ownerHash = await sha256Hex(OWNER_TOKEN);
  await storage.put(SYSTEM_CONFIG_KEY, JSON.stringify(await makeValidV2({ rulesText: "カスタム一時ルール" })));
  const provider = new StorageConfigProvider(storage, { ownerTokenHash: ownerHash });
  const worker = createWorker({ storage, configProvider: provider, oauthSecret: OAUTH_SECRET });

  const st1 = (await (await worker.fetch(new Request(`${ORIGIN}/setup/status?lite=1`, { headers: ownerHeaders() }))).json()) as any;
  assert.equal(st1.rulesText, "カスタム一時ルール");

  // Save empty string -> normalized to null
  const saveEmpty = await worker.fetch(
    new Request(`${ORIGIN}/setup/config?lite=1`, {
      method: "POST",
      headers: ownerHeaders(),
      body: JSON.stringify({ expectedConfigVersion: st1.configVersion, rulesText: "" }),
    }),
  );
  assert.equal(saveEmpty.status, 200);
  const saveEmptyJson = (await saveEmpty.json()) as any;
  assert.equal(saveEmptyJson.rulesText, null);

  // Save whitespace-only string -> normalized to null
  const saveSpaces = await worker.fetch(
    new Request(`${ORIGIN}/setup/config?lite=1`, {
      method: "POST",
      headers: ownerHeaders(),
      body: JSON.stringify({ expectedConfigVersion: saveEmptyJson.configVersion, rulesText: "   \r\n\t  " }),
    }),
  );
  assert.equal(saveSpaces.status, 200);
  const saveSpacesJson = (await saveSpaces.json()) as any;
  assert.equal(saveSpacesJson.rulesText, null);

  const rawStored = JSON.parse((await storage.get(SYSTEM_CONFIG_KEY)) as string);
  assert.equal(rawStored.rulesText, null);

  const ctxRes = await rpc(worker, "/mcp/alice", "tools/call", { name: "read_context", arguments: {} }, ALICE_TOKEN);
  assert.equal(ctxRes.status, 200);
  const ctxText = ctxRes.json.result.content[0].text as string;
  assert.ok(ctxText.includes(DEFAULT_RULES), "read_context must deliver DEFAULT_RULES when rulesText was saved blank");
});

// ============================================================================
// 5. CLI integration test: scripts/admin.mjs sends configVersion and stops on 409
// ============================================================================

test("scripts/admin.mjs uses status configVersion, stops on 409 prompting status check, refuses --regex, and supports diagnostics", async () => {
  const storage = new InMemoryStorage();
  const ownerHash = await sha256Hex(OWNER_TOKEN);
  await storage.put(SYSTEM_CONFIG_KEY, JSON.stringify(await makeValidV2()));
  const provider = new StorageConfigProvider(storage, { ownerTokenHash: ownerHash });
  const worker = createWorker({ storage, configProvider: provider, oauthSecret: OAUTH_SECRET });

  // Inject a concurrent server-side config bump right after GET /setup/status?lite=1 when `injectConflict` is enabled.
  let injectConflict = false;
  let configPostCount = 0;

  const server = createServer(async (req, res) => {
    const chunks: Buffer[] = [];
    for await (const c of req) chunks.push(c as Buffer);
    const body = Buffer.concat(chunks);
    const urlPath = req.url ?? "/";
    if (req.method === "POST" && urlPath.startsWith("/setup/config")) {
      configPostCount++;
    }
    const request = new Request(`http://127.0.0.1${urlPath}`, {
      method: req.method,
      headers: req.headers as Record<string, string>,
      body: body.length ? body : undefined,
    });
    const response = await worker.fetch(request);
    res.writeHead(response.status, Object.fromEntries(response.headers));
    res.end(Buffer.from(await response.arrayBuffer()));

    if (injectConflict && req.method === "GET" && urlPath.startsWith("/setup/status")) {
      injectConflict = false;
      const snap = await provider.getSnapshot(true);
      const next = structuredClone(snap.systemV2!);
      next.extraBlockLiterals = ["並行更新された語句"];
      await provider.saveSystemV2(next, snap.version);
    }
  });
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
  const { port } = server.address() as AddressInfo;
  const baseUrl = `http://127.0.0.1:${port}`;
  const root = fileURLToPath(new URL("../../", import.meta.url));
  const runCli = (...cliArgs: string[]) =>
    execFileAsync("node", ["scripts/admin.mjs", ...cliArgs], {
      cwd: root,
      encoding: "utf8",
      env: { ...process.env, CTXBASE_URL: baseUrl, CTXBASE_OWNER_TOKEN: OWNER_TOKEN },
    });

  try {
    // 1. Normal CLI status prints configState and configVersion
    const stOut = (await runCli("status")).stdout;
    assert.ok(stOut.includes("設定状態: v2"));
    assert.ok(stOut.includes("configVersion="));

    // 2. Concurrent change between CLI's status read and POST causes 409 -> CLI exits non-zero, does NOT retry, and prompts status check.
    injectConflict = true;
    configPostCount = 0;
    let conflictErr: { code?: number; stderr?: string } | null = null;
    try {
      await runCli("block", "add", "CLIの古い語句");
    } catch (err) {
      conflictErr = err as { code?: number; stderr?: string };
    }
    assert.ok(conflictErr, "CLI must exit with error on 409 config_conflict");
    assert.equal(conflictErr.code, 1);
    assert.equal(configPostCount, 1, "CLI must not auto-retry on 409");
    assert.ok((conflictErr.stderr ?? "").includes("別の画面またはCLIで設定が変わりました"));
    assert.ok((conflictErr.stderr ?? "").includes("npm run admin -- status"));

    // Verify concurrent server update was preserved
    const storedAfterConflict = JSON.parse((await storage.get(SYSTEM_CONFIG_KEY)) as string) as SystemConfigV2;
    assert.deepEqual(storedAfterConflict.extraBlockLiterals, ["並行更新された語句"]);

    // 3. block add --regex is rejected in v2
    let regexErr: { code?: number; stderr?: string } | null = null;
    try {
      await runCli("block", "add", "PRJ-[0-9]+", "--regex");
    } catch (err) {
      regexErr = err as { code?: number; stderr?: string };
    }
    assert.ok(regexErr && regexErr.code === 1);
    assert.ok((regexErr.stderr ?? "").includes("カスタム正規表現"));

    // 4. diagnostics works even when config is corrupt
    await storage.put(SYSTEM_CONFIG_KEY, "{broken");
    provider.invalidateCache();
    const diagOut = (await runCli("diagnostics")).stdout;
    assert.ok(diagOut.includes("設定状態: invalid"));
    assert.ok(diagOut.includes("invalid_json"));
  } finally {
    server.closeAllConnections?.();
    server.close();
  }
});
