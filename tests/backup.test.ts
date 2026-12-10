import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";

import {
  BACKUP_EXCLUDED_ITEMS,
  BACKUP_FORMAT_VERSION,
  BackupError,
  InMemoryStorage,
  SYSTEM_AGENT_STATUS_PREFIX,
  SYSTEM_AUDIT_KEY,
  SYSTEM_CONFIG_HISTORY_PREFIX,
  SYSTEM_CONFIG_KEY,
  SYSTEM_HEADER_HISTORY_PREFIX,
  SYSTEM_OAUTH_CLIENTS_PREFIX,
  SYSTEM_OAUTH_CODES_PREFIX,
  SYSTEM_ONBOARDING_KEY,
  SYSTEM_PROPOSALS_PREFIX,
  SYSTEM_PROPOSAL_SNAPSHOTS_PREFIX,
  SYSTEM_TRANSACTIONS_PREFIX,
  VERSION,
  assertAllowedBackupKey,
  buildBackupManifest,
  classifyBackupKey,
  createBackupOperationId,
  filterBackupCandidateSummaries,
  isAllowedRecordKey,
  renderFile,
  sha256Hex,
  validateBackupManifest,
  validateBackupObjectContent,
  validateSafeStorageKey,
  verifyBackupObjectChecksum,
  type StoragePort,
  type SystemConfigV2,
} from "../src/core/index.js";
import { StorageConfigProvider } from "../src/worker/config.js";
import type { StructuredLogEntry } from "../src/worker/http.js";
import { createWorker } from "../src/worker/index.js";
import type { RateLimiterBinding, RateLimiterBindings } from "../src/worker/rate-limit.js";

const execFileAsync = promisify(execFile);
const ROOT = (() => {
  const fromDist = fileURLToPath(new URL("../../", import.meta.url));
  if (existsSync(join(fromDist, "package.json"))) return fromDist;
  return fileURLToPath(new URL("../", import.meta.url));
})();

const ORIGIN = "https://backup-test.example.test";
const OWNER_TOKEN = "ctxo_backup_test_owner_secret";
const ALICE_TOKEN = "ctxb_alice_backup_secret";
const OAUTH_SECRET = "backup-test-oauth-secret-0123456789";

class FakeRateLimiter implements RateLimiterBinding {
  readonly counts = new Map<string, number>();
  total = 0;

  constructor(private readonly maxPerKey: number) {}

  async limit({ key }: { key: string }): Promise<{ success: boolean }> {
    this.total++;
    const next = (this.counts.get(key) ?? 0) + 1;
    this.counts.set(key, next);
    return { success: next <= this.maxPerKey };
  }
}

function makeFakeBindings(limits?: Partial<Record<keyof RateLimiterBindings, number>>) {
  const fakes = {
    PUBLIC_RATE_LIMITER: new FakeRateLimiter(limits?.PUBLIC_RATE_LIMITER ?? 60),
    AUTH_RATE_LIMITER: new FakeRateLimiter(limits?.AUTH_RATE_LIMITER ?? 20),
    MCP_RATE_LIMITER: new FakeRateLimiter(limits?.MCP_RATE_LIMITER ?? 180),
    EXPENSIVE_RATE_LIMITER: new FakeRateLimiter(limits?.EXPENSIVE_RATE_LIMITER ?? 30),
    OWNER_TRANSFER_RATE_LIMITER: new FakeRateLimiter(limits?.OWNER_TRANSFER_RATE_LIMITER ?? 600),
  };
  return { bindings: fakes as RateLimiterBindings, fakes };
}

async function runScript(
  script: string,
  args: string[],
  env: Record<string, string | undefined>,
  cwd = ROOT,
): Promise<
  { ok: true; stdout: string; stderr: string } | { ok: false; stdout: string; stderr: string; code: number | null }
> {
  try {
    const { stdout, stderr } = await execFileAsync(process.execPath, [join(ROOT, script), ...args], {
      cwd,
      encoding: "utf8",
      env: { ...process.env, ...env },
    });
    return { ok: true, stdout, stderr };
  } catch (err: any) {
    return {
      ok: false,
      stdout: String(err?.stdout ?? ""),
      stderr: String(err?.stderr ?? ""),
      code: typeof err?.code === "number" ? err.code : 1,
    };
  }
}

async function startWorkerServer(handler: (request: Request) => Promise<Response>) {
  const server = createServer(async (req, res) => {
    const chunks: Buffer[] = [];
    for await (const c of req) chunks.push(c as Buffer);
    const body = Buffer.concat(chunks);
    const request = new Request(`http://${req.headers.host || "127.0.0.1"}${req.url}`, {
      method: req.method,
      headers: req.headers as Record<string, string>,
      body: body.length ? body : undefined,
    });
    const response = await handler(request);
    res.writeHead(response.status, Object.fromEntries(response.headers));
    res.end(Buffer.from(await response.arrayBuffer()));
  });
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
  const { port } = server.address() as AddressInfo;
  return {
    baseUrl: `http://127.0.0.1:${port}`,
    close: () => {
      server.closeAllConnections?.();
      server.close();
    },
  };
}

async function sampleConfigV2(): Promise<SystemConfigV2> {
  return {
    schemaVersion: 2,
    agents: [
      {
        id: "alice",
        label: "Alice",
        authKind: "bearer",
        tokenSha256: await sha256Hex(ALICE_TOKEN),
        tokenEpoch: 0,
        read: ["shared", "work"],
        write: ["shared", "work", "inbox"],
      },
    ],
    knownSections: ["shared", "work", "inbox"],
    archive: { thresholdBytes: 32768, maxEntries: 100, keepEntries: 20 },
    extraBlockLiterals: ["secret-phrase"],
    rulesText: null,
    maxEntryChars: 4000,
    onboarding: { status: "completed", completedAt: "2026-12-10T00:00:00.000Z" },
    ownerSessionEpoch: 1,
  };
}

// --- Unit tests ------------------------------------------------------------

test("unit: path safety & allowlist reject traversal, Windows backslashes, absolute paths, and excluded/unknown keys", () => {
  const unsafeKeys = [
    "",
    "../secret.txt",
    "spaces/../_system/config.json",
    "..\\_system\\config.json",
    "C:\\temp\\x",
    "D:/temp/x",
    "spaces\\shared.md",
    "/etc/passwd",
    "spaces/shared.md/",
    "spaces//shared.md",
    "spaces/./shared.md",
    "spaces/shared.md\0",
    " spaces/shared.md",
  ];
  for (const k of unsafeKeys) {
    assert.equal(validateSafeStorageKey(k).ok, false, `must reject unsafe key: ${JSON.stringify(k)}`);
    assert.equal(classifyBackupKey(k), null, `classifyBackupKey must reject: ${JSON.stringify(k)}`);
    assert.equal(isAllowedRecordKey(k), false, `isAllowedRecordKey must reject: ${JSON.stringify(k)}`);
    assert.throws(
      () => assertAllowedBackupKey(k),
      (err: unknown) => err instanceof BackupError && err.code === "unsafe_path",
      `assertAllowedBackupKey must throw unsafe_path for ${JSON.stringify(k)}`,
    );
  }

  const disallowedKeys = [
    `${SYSTEM_OAUTH_CODES_PREFIX}${"a".repeat(64)}.json`,
    `${SYSTEM_TRANSACTIONS_PREFIX}shared.json`,
    `${SYSTEM_PROPOSAL_SNAPSHOTS_PREFIX}shared.json`,
    "_system/config-quarantine/op1.json",
    "_system/proposal-quarantine/shared-op1.json",
    "_system/unknown.json",
    "spaces/archive/shared-2026-13.md",
    "spaces/archive/nested/shared-2026-12.md",
    "random/file.txt",
  ];
  for (const k of disallowedKeys) {
    assert.equal(classifyBackupKey(k), null, `must reject disallowed key: ${k}`);
    assert.throws(
      () => assertAllowedBackupKey(k),
      (err: unknown) => err instanceof BackupError && err.code === "disallowed_key",
      `assertAllowedBackupKey must throw disallowed_key for ${k}`,
    );
  }

  // Allowed keys classify accurately
  assert.equal(classifyBackupKey("spaces/shared.md")?.kind, "section");
  assert.equal(classifyBackupKey("spaces/archive/shared-2026-12.md")?.kind, "archive");
  assert.equal(classifyBackupKey(SYSTEM_CONFIG_KEY)?.kind, "config");
  assert.equal(classifyBackupKey(`${SYSTEM_PROPOSALS_PREFIX}shared.json`)?.kind, "proposal");
  assert.equal(classifyBackupKey(`${SYSTEM_HEADER_HISTORY_PREFIX}shared/20261210_0001_abcd.md`)?.kind, "header_history");
  assert.equal(classifyBackupKey(`${SYSTEM_CONFIG_HISTORY_PREFIX}20261210_0001_abcd.json`)?.kind, "config_history");
  assert.equal(classifyBackupKey(`${SYSTEM_OAUTH_CLIENTS_PREFIX}ctxbase_client_123456.json`)?.kind, "oauth_client");
  assert.equal(classifyBackupKey(SYSTEM_ONBOARDING_KEY)?.kind, "onboarding");
  assert.equal(classifyBackupKey(`${SYSTEM_AGENT_STATUS_PREFIX}alice.json`)?.kind, "agent_status");
  assert.equal(classifyBackupKey(SYSTEM_AUDIT_KEY)?.kind, "audit");

  // Record-only keys allow spaces/ current & archive only (never _system/)
  assert.equal(isAllowedRecordKey("spaces/shared.md"), true);
  assert.equal(isAllowedRecordKey("spaces/archive/shared-2026-12.md"), true);
  assert.equal(isAllowedRecordKey(SYSTEM_CONFIG_KEY), false);
});

test("unit: manifest validation detects version mismatch, legacy export JSON, tampered paths, unknown keys, and checksum mismatches", async () => {
  const md = renderFile("# shared\n\n固定まとめ", [
    { id: "ent_bkp_1", at: "2026-12-10T01:00:00.000Z", via: "alice", body: "機密本文テキストXYZ" },
  ]);
  const mdSha = await sha256Hex(md);
  const mdBytes = Buffer.byteLength(md, "utf8");

  const validManifest = buildBackupManifest({
    createdAt: "2026-12-10T02:00:00.000Z",
    appVersion: VERSION,
    dataFormat: 2,
    configSchema: 2,
    operationId: createBackupOperationId("bkp"),
    objects: [
      {
        key: "spaces/shared.md",
        path: "objects/spaces/shared.md",
        bytes: mdBytes,
        sha256: mdSha,
        contentType: "text/markdown; charset=utf-8",
        kind: "section",
      },
    ],
  });
  assert.equal(validManifest.backupFormatVersion, BACKUP_FORMAT_VERSION);
  assert.deepEqual(validManifest.excluded, [...BACKUP_EXCLUDED_ITEMS]);
  assert.ok(validManifest.postRestoreActions.some((a) => a.code === "oauth_reauthorize"));
  assert.ok(validManifest.postRestoreActions.some((a) => a.code === "llm_api_key_reregister"));

  // Legacy export JSON rejected explicitly
  assert.throws(
    () => validateBackupManifest({ exportedAt: "2026-12-10T00:00:00.000Z", files: { "spaces/shared.md": md } }),
    (err: unknown) => err instanceof BackupError && err.code === "unsupported_format_version",
  );

  // Unknown backupFormatVersion / dataFormat / configSchema rejected
  assert.throws(
    () => validateBackupManifest({ ...validManifest, backupFormatVersion: 99 }),
    (err: unknown) => err instanceof BackupError && err.code === "unsupported_format_version",
  );
  assert.throws(
    () => validateBackupManifest({ ...validManifest, dataFormat: 3 }),
    (err: unknown) => err instanceof BackupError && err.code === "unsupported_data_format",
  );
  assert.throws(
    () => validateBackupManifest({ ...validManifest, configSchema: 9 }),
    (err: unknown) => err instanceof BackupError && err.code === "unsupported_config_schema",
  );

  // Tampered path (traversal or mismatch) rejected
  assert.throws(
    () =>
      validateBackupManifest({
        ...validManifest,
        objects: [{ ...validManifest.objects[0]!, path: "objects/..\\_system\\config.json" }],
      }),
    (err: unknown) => err instanceof BackupError && err.code === "unsafe_path",
  );

  // Unknown key rejected
  const emptyObjSha = await sha256Hex("{}");
  assert.throws(
    () =>
      validateBackupManifest({
        ...validManifest,
        objects: [
          {
            key: "_system/oauth/codes/" + "a".repeat(64) + ".json",
            path: "objects/_system/oauth/codes/" + "a".repeat(64) + ".json",
            bytes: 2,
            sha256: emptyObjSha,
            contentType: "application/json; charset=utf-8",
            kind: "config",
          },
        ],
      }),
    (err: unknown) => err instanceof BackupError && err.code === "disallowed_key",
  );

  // Checksum mismatch never leaks memory body
  await assert.rejects(
    () => verifyBackupObjectChecksum("spaces/shared.md", `${md}\ntampered`, mdSha, mdBytes),
    (err: unknown) => {
      assert.ok(err instanceof BackupError);
      assert.equal(err.code, "checksum_mismatch");
      assert.ok(!err.message.includes("機密本文テキストXYZ"), "checksum error must never leak memory body");
      return true;
    },
  );
});

test("unit: validateBackupObjectContent rejects broken config, broken Markdown, unapproved OAuth client without leaking secrets; accepts v1 compatibility", async () => {
  const bearerHash = await sha256Hex(ALICE_TOKEN);

  // Broken config JSON
  assert.throws(
    () => validateBackupObjectContent(SYSTEM_CONFIG_KEY, "{broken"),
    (err: unknown) => err instanceof BackupError && err.code === "invalid_config",
  );

  // Invalid v2 config (unknown field) — error must never echo Bearer hash
  const badConfig = JSON.stringify({
    ...(await sampleConfigV2()),
    autoDraft: true,
  });
  assert.throws(
    () => validateBackupObjectContent(SYSTEM_CONFIG_KEY, badConfig),
    (err: unknown) => {
      assert.ok(err instanceof BackupError);
      assert.equal(err.code, "invalid_config");
      assert.ok(!err.message.includes(bearerHash), "config error must never leak Bearer hash");
      assert.ok(!JSON.stringify(err.details ?? {}).includes(bearerHash));
      return true;
    },
  );

  // Config containing ownerTokenSha256 (v1 legacy leak) is rejected
  const leakyV1 = JSON.stringify({
    ownerTokenSha256: await sha256Hex(OWNER_TOKEN),
    agents: [],
    knownSections: ["shared"],
    archive: { thresholdBytes: 32768, maxEntries: 100, keepEntries: 20 },
  });
  assert.throws(
    () => validateBackupObjectContent(SYSTEM_CONFIG_KEY, leakyV1),
    (err: unknown) => err instanceof BackupError && err.code === "invalid_config",
  );

  // Valid v1 config and v1 Markdown are accepted with migrationRequired: true
  const validV1Config = JSON.stringify({
    agents: [{ id: "alice", read: ["shared"], write: ["shared"] }],
    knownSections: ["shared"],
    archive: { thresholdBytes: 32768, maxEntries: 100, keepEntries: 20 },
  });
  const v1CfgInfo = validateBackupObjectContent(SYSTEM_CONFIG_KEY, validV1Config);
  assert.equal(v1CfgInfo.configSchema, 1);
  assert.equal(v1CfgInfo.migrationRequired, true);

  const v1Md = "# shared\n\n---\n[2026-12-10T01:00:00.000Z | via: alice]\n\n旧形式エントリ\n";
  const v1MdInfo = validateBackupObjectContent("spaces/shared.md", v1Md);
  assert.equal(v1MdInfo.dataFormat, 1);
  assert.equal(v1MdInfo.migrationRequired, true);

  // Broken Markdown (unknown format version / missing entry id) — never leaks memory body
  assert.throws(
    () => validateBackupObjectContent("spaces/shared.md", "<!-- ctxbase:format=99 -->\n秘密本文SECRET99"),
    (err: unknown) => {
      assert.ok(err instanceof BackupError);
      assert.equal(err.code, "invalid_markdown");
      assert.ok(!err.message.includes("秘密本文SECRET99"), "markdown error must never leak body");
      return true;
    },
  );
  assert.throws(
    () =>
      validateBackupObjectContent(
        "spaces/shared.md",
        "<!-- ctxbase:format=2 -->\n# shared\n\n---\n[2026-12-10T01:00:00.000Z | via: alice]\n\nID欠落の秘密本文ABC\n",
      ),
    (err: unknown) => {
      assert.ok(err instanceof BackupError);
      assert.equal(err.code, "invalid_markdown");
      assert.ok(!err.message.includes("ID欠落の秘密本文ABC"));
      return true;
    },
  );

  // Unapproved OAuth client rejected
  const unapprovedClient = JSON.stringify({
    schemaVersion: 1,
    clientId: "ctxbase_unapproved_123456",
    redirectUris: ["https://client.example/cb"],
    grantTypes: ["authorization_code", "refresh_token"],
    responseTypes: ["code"],
    tokenEndpointAuthMethod: "none",
    approved: false,
    createdAt: "2026-12-10T00:00:00.000Z",
    expiresAt: "2026-12-10T00:30:00.000Z",
    lastUsedAt: null,
  });
  assert.throws(
    () => validateBackupObjectContent(`${SYSTEM_OAUTH_CLIENTS_PREFIX}ctxbase_unapproved_123456.json`, unapprovedClient),
    (err: unknown) => err instanceof BackupError && err.code === "disallowed_oauth_client",
  );
});

test("unit: filterBackupCandidateSummaries caps header-history (5/section) and config-history (5 total)", () => {
  const summaries = [];
  for (let i = 1; i <= 7; i++) {
    summaries.push({
      key: `${SYSTEM_CONFIG_HISTORY_PREFIX}20261210T00000${i}Z_000${i}_aaaa.json`,
      size: 100,
      etag: `c${i}`,
    });
    summaries.push({
      key: `${SYSTEM_HEADER_HISTORY_PREFIX}shared/20261210T00000${i}Z_000${i}_aaaa.md`,
      size: 50,
      etag: `h${i}`,
    });
    summaries.push({
      key: `${SYSTEM_HEADER_HISTORY_PREFIX}work/20261210T00000${i}Z_000${i}_bbbb.md`,
      size: 50,
      etag: `w${i}`,
    });
  }
  const filtered = filterBackupCandidateSummaries(summaries);
  const cfgHist = filtered.filter((x) => x.classification.kind === "config_history").map((x) => x.summary.key);
  const sharedHist = filtered
    .filter((x) => x.classification.kind === "header_history" && x.classification.section === "shared")
    .map((x) => x.summary.key);
  const workHist = filtered
    .filter((x) => x.classification.kind === "header_history" && x.classification.section === "work")
    .map((x) => x.summary.key);

  assert.equal(cfgHist.length, 5);
  assert.ok(!cfgHist.some((k) => k.includes("000001") || k.includes("000002")), "oldest config history must be excluded");
  assert.equal(sharedHist.length, 5);
  assert.equal(workHist.length, 5);
  assert.ok(!sharedHist.some((k) => k.includes("000001") || k.includes("000002")));
});

// --- Integration tests -----------------------------------------------------

test("integration: backup API excludes OAuth auth codes, unapproved clients, proposal snapshots, and secrets; refuses pending journal", async () => {
  const storage = new InMemoryStorage();
  const cfg = await sampleConfigV2();
  await storage.put(SYSTEM_CONFIG_KEY, JSON.stringify(cfg));
  await storage.put(
    "spaces/shared.md",
    renderFile("# shared\n\n固定ヘッダ", [
      { id: "ent_int_1", at: "2026-12-10T01:00:00.000Z", via: "alice", body: "統合テスト記録本文" },
    ]),
  );
  await storage.put(
    "spaces/archive/shared-2026-11.md",
    renderFile("# archive: shared (2026-11)", [
      { id: "ent_int_arc_1", at: "2026-11-15T01:00:00.000Z", via: "alice", body: "過去アーカイブ記録" },
    ]),
  );
  // Approved OAuth client (MUST be included)
  const approvedClientId = "ctxbase_approved_client_01";
  await storage.put(
    `${SYSTEM_OAUTH_CLIENTS_PREFIX}${approvedClientId}.json`,
    JSON.stringify({
      schemaVersion: 1,
      clientId: approvedClientId,
      redirectUris: ["https://claude.ai/api/mcp/auth_callback"],
      clientName: "Claude",
      grantTypes: ["authorization_code", "refresh_token"],
      responseTypes: ["code"],
      tokenEndpointAuthMethod: "none",
      approved: true,
      createdAt: "2026-12-10T00:00:00.000Z",
      expiresAt: null,
      lastUsedAt: "2026-12-10T01:00:00.000Z",
    }),
  );
  // Unapproved OAuth client (MUST be excluded)
  const unapprovedClientId = "ctxbase_unapproved_client_02";
  await storage.put(
    `${SYSTEM_OAUTH_CLIENTS_PREFIX}${unapprovedClientId}.json`,
    JSON.stringify({
      schemaVersion: 1,
      clientId: unapprovedClientId,
      redirectUris: ["https://unapproved.example/cb"],
      grantTypes: ["authorization_code", "refresh_token"],
      responseTypes: ["code"],
      tokenEndpointAuthMethod: "none",
      approved: false,
      createdAt: "2026-12-10T00:00:00.000Z",
      expiresAt: "2026-12-10T00:30:00.000Z",
      lastUsedAt: null,
    }),
  );
  // OAuth auth code (MUST be excluded)
  const codeHash = "b".repeat(64);
  await storage.put(
    `${SYSTEM_OAUTH_CODES_PREFIX}${codeHash}.json`,
    JSON.stringify({ schemaVersion: 1, clientId: approvedClientId, usedAt: null }),
  );
  // Proposal snapshot (MUST be excluded)
  await storage.put(
    `${SYSTEM_PROPOSAL_SNAPSHOTS_PREFIX}shared.json`,
    JSON.stringify({ schemaVersion: 1, id: "snap_12345678", section: "shared" }),
  );
  // Audit ring buffer (MUST be included)
  await storage.put(SYSTEM_AUDIT_KEY, JSON.stringify({ schemaVersion: 1, events: [] }));

  const logs: StructuredLogEntry[] = [];
  const provider = new StorageConfigProvider(storage, { ownerTokenHash: await sha256Hex(OWNER_TOKEN) });
  const worker = createWorker({
    storage,
    configProvider: provider,
    oauthSecret: OAUTH_SECRET,
    logger: (e) => logs.push(e),
  });

  // 1. Normal manifest excludes unapproved client, OAuth code, proposal snapshot
  const mRes = await worker.fetch(
    new Request(`${ORIGIN}/setup/backup/manifest`, {
      headers: { authorization: `Bearer ${OWNER_TOKEN}` },
    }),
  );
  assert.equal(mRes.status, 200);
  const manifest = (await mRes.json()) as any;
  assert.equal(manifest.hasPendingJournal, false);
  const keys = (manifest.objects as Array<{ key: string }>).map((o) => o.key);
  assert.ok(keys.includes("spaces/shared.md"));
  assert.ok(keys.includes("spaces/archive/shared-2026-11.md"));
  assert.ok(keys.includes(SYSTEM_CONFIG_KEY));
  assert.ok(keys.includes(`${SYSTEM_OAUTH_CLIENTS_PREFIX}${approvedClientId}.json`));
  assert.ok(keys.includes(SYSTEM_AUDIT_KEY));
  assert.ok(!keys.includes(`${SYSTEM_OAUTH_CLIENTS_PREFIX}${unapprovedClientId}.json`), "unapproved client must be excluded");
  assert.ok(!keys.some((k) => k.startsWith(SYSTEM_OAUTH_CODES_PREFIX)), "OAuth codes must be excluded");
  assert.ok(!keys.some((k) => k.startsWith(SYSTEM_PROPOSAL_SNAPSHOTS_PREFIX)), "proposal snapshots must be excluded");

  // 2. Direct object fetch of unapproved client, OAuth code, or traversal key is refused
  const directUnapproved = await worker.fetch(
    new Request(
      `${ORIGIN}/setup/backup/object?key=${encodeURIComponent(`${SYSTEM_OAUTH_CLIENTS_PREFIX}${unapprovedClientId}.json`)}&etag=1`,
      { headers: { authorization: `Bearer ${OWNER_TOKEN}` } },
    ),
  );
  assert.equal(directUnapproved.status, 404);

  const directCode = await worker.fetch(
    new Request(
      `${ORIGIN}/setup/backup/object?key=${encodeURIComponent(`${SYSTEM_OAUTH_CODES_PREFIX}${codeHash}.json`)}&etag=1`,
      { headers: { authorization: `Bearer ${OWNER_TOKEN}` } },
    ),
  );
  assert.equal(directCode.status, 400);
  assert.equal(((await directCode.json()) as any).error, "disallowed_key");

  const directTraversal = await worker.fetch(
    new Request(
      `${ORIGIN}/setup/backup/object?key=${encodeURIComponent("..\\_system\\config.json")}&etag=1`,
      { headers: { authorization: `Bearer ${OWNER_TOKEN}` } },
    ),
  );
  assert.equal(directTraversal.status, 400);
  assert.equal(((await directTraversal.json()) as any).error, "unsafe_path");

  // 3. Etag mismatch returns 409 etag_mismatch
  const sharedObj = (manifest.objects as Array<{ key: string; etag: string }>).find((o) => o.key === "spaces/shared.md")!;
  await storage.put(
    "spaces/shared.md",
    renderFile("# shared\n\n更新後ヘッダ", [
      { id: "ent_int_1", at: "2026-12-10T01:00:00.000Z", via: "alice", body: "統合テスト記録本文" },
    ]),
  );
  const staleRes = await worker.fetch(
    new Request(
      `${ORIGIN}/setup/backup/object?key=${encodeURIComponent(sharedObj.key)}&etag=${encodeURIComponent(sharedObj.etag)}`,
      { headers: { authorization: `Bearer ${OWNER_TOKEN}` } },
    ),
  );
  assert.equal(staleRes.status, 409);
  assert.equal(((await staleRes.json()) as any).error, "etag_mismatch");

  // 4. Pending transaction journal blocks backup manifest with 409 pending_journal
  await storage.put(
    `${SYSTEM_TRANSACTIONS_PREFIX}shared.json`,
    JSON.stringify({ schemaVersion: 1, operationId: "op_pending_1", type: "append", section: "shared" }),
  );
  const pendingRes = await worker.fetch(
    new Request(`${ORIGIN}/setup/backup/manifest`, {
      headers: { authorization: `Bearer ${OWNER_TOKEN}` },
    }),
  );
  assert.equal(pendingRes.status, 409);
  const pendingJson = (await pendingRes.json()) as any;
  assert.equal(pendingJson.error, "pending_journal");
  assert.equal(pendingJson.hasPendingJournal, true);

  // 5. Structured logs contain operationId & counts but NEVER memory body, Bearer hash, or owner token
  const serializedLogs = JSON.stringify(logs);
  assert.ok(logs.some((l) => l.event === "backup_manifest_completed" && typeof l.operationId === "string"));
  assert.ok(!serializedLogs.includes("統合テスト記録本文"), "logs must never contain memory body");
  assert.ok(!serializedLogs.includes(OWNER_TOKEN), "logs must never contain owner token");
  assert.ok(!serializedLogs.includes(cfg.agents[0]!.tokenSha256!), "logs must never contain Bearer hash");
});

test("integration: 55+ objects complete full CLI backup under OWNER_TRANSFER_RATE_LIMITER without hitting EXPENSIVE_RATE_LIMITER (30)", async () => {
  const storage = new InMemoryStorage();
  await storage.put(SYSTEM_CONFIG_KEY, JSON.stringify(await sampleConfigV2()));
  for (let i = 1; i <= 55; i++) {
    const sec = `sec-${String(i).padStart(2, "0")}`;
    await storage.put(
      `spaces/${sec}.md`,
      renderFile(`# ${sec}`, [
        { id: `ent_bulk_${i}`, at: "2026-12-10T01:00:00.000Z", via: "alice", body: `バルク記憶 ${i}` },
      ]),
    );
  }
  const { bindings, fakes } = makeFakeBindings({
    EXPENSIVE_RATE_LIMITER: 30,
    OWNER_TRANSFER_RATE_LIMITER: 600,
  });
  const provider = new StorageConfigProvider(storage, { ownerTokenHash: await sha256Hex(OWNER_TOKEN) });
  const worker = createWorker({
    storage,
    configProvider: provider,
    oauthSecret: OAUTH_SECRET,
    rateLimiters: bindings,
  });
  const srv = await startWorkerServer((req) => worker.fetch(req));
  const tmp = mkdtempSync(join(tmpdir(), "ctxbase-bkp-55-"));
  const outDir = join(tmp, "out-55");

  try {
    const res = await runScript("scripts/backup.mjs", [outDir], {
      CTXBASE_URL: srv.baseUrl,
      CTXBASE_OWNER_TOKEN: OWNER_TOKEN,
    });
    assert.equal(res.ok, true, `backup CLI failed: ${res.stderr}`);
    assert.equal(fakes.EXPENSIVE_RATE_LIMITER.total, 0, "backup must NEVER touch EXPENSIVE_RATE_LIMITER");
    assert.equal(fakes.OWNER_TRANSFER_RATE_LIMITER.total, 57, "1 manifest + 56 objects = 57 transfer calls");

    const manifest = JSON.parse(readFileSync(join(outDir, "manifest.json"), "utf8"));
    assert.equal(manifest.backupFormatVersion, 1);
    assert.equal(manifest.objects.length, 56);
    assert.equal(manifest.dataFormat, 2);
    assert.equal(manifest.configSchema, 2);

    // Output directory duplication must NOT overwrite
    const dupRes = await runScript("scripts/backup.mjs", [outDir], {
      CTXBASE_URL: srv.baseUrl,
      CTXBASE_OWNER_TOKEN: OWNER_TOKEN,
    });
    assert.equal(dupRes.ok, false, "backup must refuse existing output directory");
    assert.ok(dupRes.stderr.includes("既に存在"), dupRes.stderr);
  } finally {
    srv.close();
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("integration: CLI backup retries on etag change and stops after 3 consecutive modifications advising to pause AI writes", async () => {
  const storage = new InMemoryStorage();
  await storage.put(SYSTEM_CONFIG_KEY, JSON.stringify(await sampleConfigV2()));
  await storage.put(
    "spaces/shared.md",
    renderFile("# shared", [
      { id: "ent_retry_1", at: "2026-12-10T01:00:00.000Z", via: "alice", body: "初期" },
    ]),
  );

  // Case A: Mutates once mid-backup -> 2nd attempt succeeds
  let objectCalls = 0;
  const provider = new StorageConfigProvider(storage, { ownerTokenHash: await sha256Hex(OWNER_TOKEN) });
  const worker = createWorker({ storage, configProvider: provider, oauthSecret: OAUTH_SECRET });
  let mutateBudget = 1;
  const srv = await startWorkerServer(async (req) => {
    const url = new URL(req.url);
    if (url.pathname === "/setup/backup/object" && url.searchParams.get("key") === "spaces/shared.md") {
      objectCalls++;
      if (mutateBudget > 0) {
        mutateBudget--;
        await storage.put(
          "spaces/shared.md",
          renderFile("# shared", [
            { id: "ent_retry_1", at: "2026-12-10T01:00:00.000Z", via: "alice", body: `変更後 ${objectCalls}` },
          ]),
        );
      }
    }
    return worker.fetch(req);
  });

  const tmp = mkdtempSync(join(tmpdir(), "ctxbase-bkp-retry-"));
  try {
    const okOut = join(tmp, "ok-after-retry");
    const okRes = await runScript("scripts/backup.mjs", [okOut], {
      CTXBASE_URL: srv.baseUrl,
      CTXBASE_OWNER_TOKEN: OWNER_TOKEN,
    });
    assert.equal(okRes.ok, true, `backup should succeed on 2nd attempt: ${okRes.stderr}`);
    assert.ok(existsSync(join(okOut, "manifest.json")));

    // Case B: Mutates 3 times consecutively -> aborts with guidance to pause AI writes
    mutateBudget = 10;
    const failOut = join(tmp, "fail-after-3");
    const failRes = await runScript("scripts/backup.mjs", [failOut], {
      CTXBASE_URL: srv.baseUrl,
      CTXBASE_OWNER_TOKEN: OWNER_TOKEN,
    });
    assert.equal(failRes.ok, false, "backup must fail after 3 consecutive etag changes");
    assert.ok(failRes.stderr.includes("3 回"), failRes.stderr);
    assert.ok(failRes.stderr.includes("AI"), failRes.stderr);
    assert.equal(existsSync(failOut), false, "failed backup must not leave partial output dir");
  } finally {
    srv.close();
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("CLI: pull.mjs rejects Windows backslash/traversal/non-record keys without touching existing output and updates atomically on success", async () => {
  const tmp = mkdtempSync(join(tmpdir(), "ctxbase-pull-safe-"));
  const outDir = join(tmp, "pulled");
  mkdirSync(join(outDir, "spaces"), { recursive: true });
  writeFileSync(join(outDir, "spaces", "existing.md"), "既存ファイル内容", "utf8");

  let mockExportFiles: Record<string, string> = {};
  const srv = await startWorkerServer(async (req) => {
    const url = new URL(req.url);
    if (url.pathname === "/export") {
      return Response.json({ exportedAt: "2026-12-10T03:00:00.000Z", files: mockExportFiles });
    }
    return Response.json({ proposals: [] });
  });

  try {
    const dangerousSets: Array<[string, Record<string, string>]> = [
      ["Windows backslash traversal", { "..\\_system\\config.json": "{}" }],
      ["Windows drive path", { "C:\\temp\\x": "evil" }],
      ["POSIX traversal", { "../escape.md": "evil" }],
      ["disallowed system key", { "_system/config.json": "{}" }],
    ];

    for (const [label, files] of dangerousSets) {
      mockExportFiles = files;
      const r = await runScript("scripts/pull.mjs", ["--out", outDir], {
        CTXBASE_URL: srv.baseUrl,
        CTXBASE_OWNER_TOKEN: OWNER_TOKEN,
      });
      assert.equal(r.ok, false, `pull.mjs must reject ${label}`);
      // Existing directory must remain completely intact!
      assert.equal(
        readFileSync(join(outDir, "spaces", "existing.md"), "utf8"),
        "既存ファイル内容",
        `existing output must be untouched after ${label}`,
      );
    }

    // Valid record-only export swaps atomically (removing stale existing.md and placing new files)
    mockExportFiles = {
      "spaces/shared.md": "# shared\n",
      "spaces/archive/shared-2026-12.md": "# archive\n",
    };
    const okPull = await runScript("scripts/pull.mjs", ["--out", outDir], {
      CTXBASE_URL: srv.baseUrl,
      CTXBASE_OWNER_TOKEN: OWNER_TOKEN,
    });
    assert.equal(okPull.ok, true, `valid pull failed: ${okPull.stderr}`);
    assert.equal(readFileSync(join(outDir, "spaces", "shared.md"), "utf8"), "# shared\n");
    assert.equal(readFileSync(join(outDir, "spaces", "archive", "shared-2026-12.md"), "utf8"), "# archive\n");
    assert.equal(existsSync(join(outDir, "spaces", "existing.md")), false, "atomic swap replaces old directory cleanly");
  } finally {
    srv.close();
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("CLI security: backup.mjs and restore.mjs reject --token arguments and non-localhost HTTP URLs", async () => {
  for (const script of ["scripts/backup.mjs", "scripts/restore.mjs"]) {
    const r1 = await runScript(script, ["--token", "secret"], {
      CTXBASE_URL: "https://ctxbase.example.test",
      CTXBASE_OWNER_TOKEN: OWNER_TOKEN,
    });
    assert.equal(r1.ok, false);
    assert.ok(r1.stderr.includes("--token"));

    const r2 = await runScript(script, [], {
      CTXBASE_URL: "http://remote.example.com",
      CTXBASE_OWNER_TOKEN: OWNER_TOKEN,
    });
    assert.equal(r2.ok, false);
  }
});
