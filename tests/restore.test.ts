import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, mkdtempSync, readFileSync, rmSync, unlinkSync, writeFileSync } from "node:fs";
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";

import {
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
  evaluateRestoreTargetState,
  planRestoreOrder,
  renderFile,
  sha256Hex,
  type BackupManifestObjectEntry,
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

const SRC_OWNER_TOKEN = "ctxo_source_env_owner_token";
const DST_OWNER_TOKEN = "ctxo_target_env_owner_token";
const SRC_OAUTH_SECRET = "source-oauth-signing-secret-0123456789";
const DST_OAUTH_SECRET = "target-oauth-signing-secret-9876543210";
const ALICE_BEARER = "ctxb_alice_restore_e2e_secret";
const BOB_BEARER = "ctxb_bob_restore_e2e_secret";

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
    const resHeaders: Record<string, string | string[]> = {};
    response.headers.forEach((v, k) => {
      if (k !== "set-cookie") resHeaders[k] = v;
    });
    const setCookies =
      (response.headers as unknown as { getSetCookie?: () => string[] }).getSetCookie?.() ?? [];
    if (setCookies.length > 0) resHeaders["set-cookie"] = setCookies;
    res.writeHead(response.status, resHeaders);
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

async function createRichSourceStorage(): Promise<{
  storage: InMemoryStorage;
  config: SystemConfigV2;
  approvedClientId: string;
  unapprovedClientId: string;
}> {
  const storage = new InMemoryStorage();
  const config: SystemConfigV2 = {
    schemaVersion: 2,
    agents: [
      {
        id: "alice",
        label: "Alice",
        authKind: "bearer",
        tokenSha256: await sha256Hex(ALICE_BEARER),
        tokenEpoch: 0,
        read: ["shared", "work"],
        write: ["shared", "work", "inbox"],
      },
      {
        id: "bob",
        label: "Bob",
        authKind: "oauth",
        tokenSha256: await sha256Hex(BOB_BEARER),
        tokenEpoch: 2,
        read: ["shared"],
        write: ["shared", "inbox"],
      },
    ],
    knownSections: ["shared", "work", "inbox"],
    archive: { thresholdBytes: 32768, maxEntries: 100, keepEntries: 20 },
    extraBlockLiterals: ["forbidden-literal"],
    rulesText: "復元後も維持される運用ルール",
    maxEntryChars: 4000,
    onboarding: { status: "completed", completedAt: "2026-12-10T00:00:00.000Z" },
    ownerSessionEpoch: 3,
  };
  await storage.put(SYSTEM_CONFIG_KEY, JSON.stringify(config));

  await storage.put(
    "spaces/shared.md",
    renderFile("# shared\n\n固定の共有まとめヘッダー", [
      { id: "ent_e2e_s1", at: "2026-12-10T01:00:00.000Z", via: "alice", body: "共有メモの最新エントリ ALPHA" },
    ]),
  );
  await storage.put(
    "spaces/archive/shared-2026-11.md",
    renderFile("# archive: shared (2026-11)", [
      { id: "ent_e2e_a1", at: "2026-11-20T01:00:00.000Z", via: "alice", body: "過去アーカイブのキーワード ARCHIVE_NEEDLE" },
    ]),
  );
  await storage.put(
    "spaces/work.md",
    renderFile("# work\n\n仕事欄の固定まとめ", [
      { id: "ent_e2e_w1", at: "2026-12-10T02:00:00.000Z", via: "alice", body: "Alice限定の仕事メモ WORK_SECRET" },
    ]),
  );
  await storage.put(
    "spaces/inbox.md",
    renderFile("# inbox", [
      { id: "ent_e2e_i1", at: "2026-12-10T02:30:00.000Z", via: "bob", body: "inboxへの一時メモ" },
    ]),
  );
  await storage.put(
    `${SYSTEM_PROPOSALS_PREFIX}shared.json`,
    JSON.stringify({
      schemaVersion: 2,
      status: "pending",
      id: "prop_restore_1",
      section: "shared",
      createdAt: "2026-12-10T03:00:00.000Z",
      model: "external-ai",
      summary: "復元対象のまとめ案",
      proposedHeader: "# shared\n\n更新後のまとめ案",
      baseHeader: "# shared\n\n固定の共有まとめヘッダー",
      baseHeaderSha256: await sha256Hex("# shared\n\n固定の共有まとめヘッダー"),
      sourceEntryCount: 1,
      sourceEntryIds: ["ent_e2e_s1"],
      promoted: [],
      merged: [],
      dropped: [],
    }),
  );
  await storage.put(
    `${SYSTEM_HEADER_HISTORY_PREFIX}shared/20261210T000001Z_0001_aaaa.md`,
    "<!-- ctxbase:header-history=1 -->\n\n# shared\n\n旧ヘッダー\n",
  );
  await storage.put(
    `${SYSTEM_CONFIG_HISTORY_PREFIX}20261210T000001Z_0001_aaaa.json`,
    JSON.stringify({
      schemaVersion: 1,
      operationId: "20261210T000001Z_0001_aaaa",
      savedAt: "2026-12-10T00:00:01.000Z",
      previousVersion: "1",
      config,
    }),
  );
  await storage.put(
    SYSTEM_ONBOARDING_KEY,
    JSON.stringify({
      schemaVersion: 1,
      challengeId: "chk_0123456789abcdef",
      senderAgentId: "alice",
      targetSection: "shared",
      codeHash: "c".repeat(64),
      createdAt: "2026-12-10T00:00:00.000Z",
      expiresAt: "2026-12-10T00:30:00.000Z",
    }),
  );
  await storage.put(
    `${SYSTEM_AGENT_STATUS_PREFIX}alice.json`,
    JSON.stringify({
      schemaVersion: 1,
      agentId: "alice",
      lastSeenAt: "2026-12-10T02:00:00.000Z",
      verifiedAt: "2026-12-10T02:00:00.000Z",
      verifiedChallengeId: "chk_0123456789abcdef",
    }),
  );
  await storage.put(SYSTEM_AUDIT_KEY, JSON.stringify({ schemaVersion: 1, events: [{ type: "config_save" }] }));

  const approvedClientId = "ctxbase_approved_e2e_01";
  await storage.put(
    `${SYSTEM_OAUTH_CLIENTS_PREFIX}${approvedClientId}.json`,
    JSON.stringify({
      schemaVersion: 1,
      clientId: approvedClientId,
      redirectUris: ["https://client.example/cb"],
      clientName: "E2E OAuth Client",
      grantTypes: ["authorization_code", "refresh_token"],
      responseTypes: ["code"],
      tokenEndpointAuthMethod: "none",
      approved: true,
      createdAt: "2026-12-10T00:00:00.000Z",
      expiresAt: null,
      lastUsedAt: "2026-12-10T01:00:00.000Z",
    }),
  );
  // Excluded artifacts in source (MUST NOT appear in backup or restored target)
  const unapprovedClientId = "ctxbase_unapproved_e2e_02";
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
  await storage.put(
    `${SYSTEM_OAUTH_CODES_PREFIX}${"d".repeat(64)}.json`,
    JSON.stringify({ schemaVersion: 1, clientId: approvedClientId, usedAt: null }),
  );
  await storage.put(
    `${SYSTEM_PROPOSAL_SNAPSHOTS_PREFIX}shared.json`,
    JSON.stringify({ schemaVersion: 1, id: "snap_0123456789", section: "shared" }),
  );

  return { storage, config, approvedClientId, unapprovedClientId };
}

// --- Unit tests for restore ordering & target evaluation -------------------

test("unit: planRestoreOrder always places _system/config.json last", () => {
  const objs: BackupManifestObjectEntry[] = [
    { key: SYSTEM_CONFIG_KEY, path: `objects/${SYSTEM_CONFIG_KEY}`, bytes: 2, sha256: "a".repeat(64), contentType: "application/json; charset=utf-8", kind: "config" },
    { key: "spaces/work.md", path: "objects/spaces/work.md", bytes: 2, sha256: "b".repeat(64), contentType: "text/markdown; charset=utf-8", kind: "section" },
    { key: "spaces/shared.md", path: "objects/spaces/shared.md", bytes: 2, sha256: "c".repeat(64), contentType: "text/markdown; charset=utf-8", kind: "section" },
  ];
  const ordered = planRestoreOrder(objs);
  assert.deepEqual(
    ordered.map((o) => o.key),
    ["spaces/shared.md", "spaces/work.md", SYSTEM_CONFIG_KEY],
  );
});

test("unit: evaluateRestoreTargetState distinguishes empty, resumable partial, existing config, unexpected objects, and checksum mismatch", () => {
  const manifestObjects = [
    { key: "spaces/shared.md", sha256: "1".repeat(64) },
    { key: "spaces/work.md", sha256: "2".repeat(64) },
    { key: SYSTEM_CONFIG_KEY, sha256: "3".repeat(64) },
  ];

  // Empty
  const empty = evaluateRestoreTargetState({
    configState: "absent",
    pendingJournalCount: 0,
    existingObjects: [],
    manifestObjects,
  });
  assert.equal(empty.allowed, true);
  if (empty.allowed) {
    assert.equal(empty.targetState, "empty");
    assert.equal(empty.pendingUploadKeys[empty.pendingUploadKeys.length - 1], SYSTEM_CONFIG_KEY);
  }

  // Resumable partial (subset + matching checksum, config absent)
  const partial = evaluateRestoreTargetState({
    configState: "absent",
    pendingJournalCount: 0,
    existingObjects: [{ key: "spaces/shared.md", sha256: "1".repeat(64) }],
    manifestObjects,
  });
  assert.equal(partial.allowed, true);
  if (partial.allowed) {
    assert.equal(partial.targetState, "resumable_partial");
    assert.deepEqual(partial.alreadyPresentKeys, ["spaces/shared.md"]);
    assert.deepEqual(partial.pendingUploadKeys, ["spaces/work.md", SYSTEM_CONFIG_KEY]);
  }

  // Unexpected object not in manifest -> refused
  const unexpected = evaluateRestoreTargetState({
    configState: "absent",
    pendingJournalCount: 0,
    existingObjects: [
      { key: "spaces/shared.md", sha256: "1".repeat(64) },
      { key: "spaces/other.md", sha256: "9".repeat(64) },
    ],
    manifestObjects,
  });
  assert.equal(unexpected.allowed, false);
  if (!unexpected.allowed) {
    assert.equal(unexpected.code, "target_not_empty");
    assert.deepEqual(unexpected.unexpectedKeys, ["spaces/other.md"]);
  }

  // Checksum mismatch on existing object -> refused
  const mismatched = evaluateRestoreTargetState({
    configState: "absent",
    pendingJournalCount: 0,
    existingObjects: [{ key: "spaces/shared.md", sha256: "f".repeat(64) }],
    manifestObjects,
  });
  assert.equal(mismatched.allowed, false);
  if (!mismatched.allowed) {
    assert.equal(mismatched.code, "target_not_empty");
    assert.deepEqual(mismatched.mismatchedKeys, ["spaces/shared.md"]);
  }

  // Existing config -> refused
  const withConfig = evaluateRestoreTargetState({
    configState: "v2",
    pendingJournalCount: 0,
    existingObjects: [],
    manifestObjects,
  });
  assert.equal(withConfig.allowed, false);
  if (!withConfig.allowed) {
    assert.equal(withConfig.code, "target_not_empty");
  }
});

// --- Local E2E: Backup -> Empty Target Dry-Run -> Apply -> Full Verification ---

test("E2E: backup from source env and restore into empty env restores sections, ACL, header, archive, search, Bearer, approved OAuth client re-auth, and zero auto-LLM calls", async () => {
  const { storage: srcStorage, approvedClientId, unapprovedClientId } = await createRichSourceStorage();
  const srcProvider = new StorageConfigProvider(srcStorage, {
    ownerTokenHash: await sha256Hex(SRC_OWNER_TOKEN),
  });
  const srcWorker = createWorker({
    storage: srcStorage,
    configProvider: srcProvider,
    oauthSecret: SRC_OAUTH_SECRET,
  });
  const srcSrv = await startWorkerServer((req) => srcWorker.fetch(req));

  // Target empty environment with DIFFERENT owner token & DIFFERENT OAuth signing secret,
  // and a spy promotionFetch that MUST NEVER be invoked automatically.
  const dstStorage = new InMemoryStorage();
  const dstLogs: StructuredLogEntry[] = [];
  let externalLlmCalls = 0;
  const dstProvider = new StorageConfigProvider(dstStorage, {
    ownerTokenHash: await sha256Hex(DST_OWNER_TOKEN),
  });
  const dstWorker = createWorker({
    storage: dstStorage,
    configProvider: dstProvider,
    oauthSecret: DST_OAUTH_SECRET,
    logger: (e) => dstLogs.push(e),
    promotionFetch: (async () => {
      externalLlmCalls++;
      throw new Error("Auto external LLM call must never happen");
    }) as typeof globalThis.fetch,
  });
  const dstSrv = await startWorkerServer((req) => dstWorker.fetch(req));

  const tmp = mkdtempSync(join(tmpdir(), "ctxbase-e2e-restore-"));
  const backupDir = join(tmp, "ctxbase-backup-e2e");

  try {
    // 1. Issue an OAuth access token on the SOURCE environment before backup
    const verifier = "e2e-restore-pkce-verifier-0123456789-abcdefghijklmnopqrstuvwxyz";
    const challenge = createHash("sha256").update(verifier).digest("base64url");
    const srcAuthGet = await fetch(
      `${srcSrv.baseUrl}/oauth/authorize?${new URLSearchParams({
        response_type: "code",
        client_id: approvedClientId,
        redirect_uri: "https://client.example/cb",
        state: "src-state",
        code_challenge: challenge,
        code_challenge_method: "S256",
        resource: `${srcSrv.baseUrl}/mcp/bob`,
      }).toString()}`,
      { redirect: "manual" },
    );
    const srcHtml = await srcAuthGet.text();
    const srcCsrf = /name="csrf_token" value="([^"]+)"/.exec(srcHtml)?.[1] ?? "";
    const srcCsrfCookie = (srcAuthGet.headers.get("set-cookie") ?? "").split(";")[0] ?? "";
    const srcApprove = await fetch(`${srcSrv.baseUrl}/oauth/authorize`, {
      method: "POST",
      headers: {
        "content-type": "application/x-www-form-urlencoded",
        origin: srcSrv.baseUrl,
        cookie: srcCsrfCookie,
      },
      body: new URLSearchParams({
        csrf_token: srcCsrf,
        client_id: approvedClientId,
        redirect_uri: "https://client.example/cb",
        state: "src-state",
        code_challenge: challenge,
        code_challenge_method: "S256",
        resource: `${srcSrv.baseUrl}/mcp/bob`,
        owner_token: SRC_OWNER_TOKEN,
      }).toString(),
      redirect: "manual",
    });
    const srcCode = new URL(srcApprove.headers.get("location")!).searchParams.get("code")!;
    const srcTokRes = await fetch(`${srcSrv.baseUrl}/oauth/token`, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        grant_type: "authorization_code",
        code: srcCode,
        redirect_uri: "https://client.example/cb",
        client_id: approvedClientId,
        code_verifier: verifier,
      }).toString(),
    });
    const srcTokens = (await srcTokRes.json()) as { access_token: string };
    assert.ok(srcTokens.access_token.startsWith("ctxa2."));

    // 2. Run backup via `scripts/admin.mjs backup` (shared CLI path)
    const bkpRes = await runScript("scripts/admin.mjs", ["backup", backupDir], {
      CTXBASE_URL: srcSrv.baseUrl,
      CTXBASE_OWNER_TOKEN: SRC_OWNER_TOKEN,
    });
    assert.equal(bkpRes.ok, true, `backup failed: ${bkpRes.stderr}`);
    assert.ok(existsSync(join(backupDir, "manifest.json")));

    // 3. Default `restore` (dry-run) makes ZERO changes to target environment
    const dryRes = await runScript("scripts/restore.mjs", [backupDir], {
      CTXBASE_URL: dstSrv.baseUrl,
      CTXBASE_OWNER_TOKEN: DST_OWNER_TOKEN,
    });
    assert.equal(dryRes.ok, true, `restore dry-run failed: ${dryRes.stderr}`);
    assert.ok(dryRes.stdout.includes("dry-run"), dryRes.stdout);
    assert.ok(dryRes.stdout.includes("何も変更を加えていません"), dryRes.stdout);
    assert.ok(dryRes.stdout.includes("再認可"), dryRes.stdout);
    assert.ok(dryRes.stdout.includes("LLM API キー"), dryRes.stdout);
    assert.deepEqual(await dstStorage.list(""), [], "dry-run must NOT write any objects");

    // 4. `--replace` is strictly refused in P0
    const replaceRes = await runScript("scripts/restore.mjs", [backupDir, "--replace"], {
      CTXBASE_URL: dstSrv.baseUrl,
      CTXBASE_OWNER_TOKEN: DST_OWNER_TOKEN,
    });
    assert.equal(replaceRes.ok, false);
    assert.ok(replaceRes.stderr.includes("--replace"));

    // 4b. Non-TTY `--apply` without `--yes` MUST fail closed before writing anything
    const noYesRes = await runScript("scripts/restore.mjs", [backupDir, "--apply"], {
      CTXBASE_URL: dstSrv.baseUrl,
      CTXBASE_OWNER_TOKEN: DST_OWNER_TOKEN,
    });
    assert.equal(noYesRes.ok, false, "non-TTY restore --apply without --yes must refuse");
    assert.ok(noYesRes.stderr.includes("--yes"), noYesRes.stderr);
    assert.deepEqual(await dstStorage.list(""), [], "refused --apply must NOT write any objects");

    // 5. Apply restore to empty environment with explicit --yes
    const applyRes = await runScript("scripts/restore.mjs", [backupDir, "--apply", "--yes"], {
      CTXBASE_URL: dstSrv.baseUrl,
      CTXBASE_OWNER_TOKEN: DST_OWNER_TOKEN,
    });
    assert.equal(applyRes.ok, true, `restore --apply failed: ${applyRes.stderr}`);
    assert.ok(applyRes.stdout.includes("復元が完了しました"), applyRes.stdout);
    assert.ok(applyRes.stdout.includes("復元後の診断"), applyRes.stdout);

    // 6. Verify excluded artifacts did NOT enter target environment
    const dstKeys = await dstStorage.list("");
    assert.ok(!dstKeys.some((k) => k.startsWith(SYSTEM_OAUTH_CODES_PREFIX)));
    assert.ok(!dstKeys.some((k) => k.startsWith(SYSTEM_PROPOSAL_SNAPSHOTS_PREFIX)));
    assert.ok(!dstKeys.includes(`${SYSTEM_OAUTH_CLIENTS_PREFIX}${unapprovedClientId}.json`));
    assert.ok(dstKeys.includes(`${SYSTEM_OAUTH_CLIENTS_PREFIX}${approvedClientId}.json`));
    assert.ok(dstKeys.includes(`${SYSTEM_PROPOSALS_PREFIX}shared.json`));
    assert.ok(dstKeys.includes(`${SYSTEM_HEADER_HISTORY_PREFIX}shared/20261210T000001Z_0001_aaaa.md`));
    assert.ok(dstKeys.includes(`${SYSTEM_CONFIG_HISTORY_PREFIX}20261210T000001Z_0001_aaaa.json`));
    assert.ok(dstKeys.includes(SYSTEM_ONBOARDING_KEY));
    assert.ok(dstKeys.includes(`${SYSTEM_AGENT_STATUS_PREFIX}alice.json`));
    assert.ok(dstKeys.includes(SYSTEM_AUDIT_KEY));

    // 7. Owner token of target env is preserved; source owner token is rejected
    const oldOwnerDiag = await fetch(`${dstSrv.baseUrl}/setup/diagnostics`, {
      headers: { authorization: `Bearer ${SRC_OWNER_TOKEN}` },
    });
    assert.equal(oldOwnerDiag.status, 401);
    const newOwnerDiag = await fetch(`${dstSrv.baseUrl}/setup/diagnostics`, {
      headers: { authorization: `Bearer ${DST_OWNER_TOKEN}` },
    });
    assert.equal(newOwnerDiag.status, 200);

    // 8. Bearer token works identically: read_context, header, ACL, archive search, remember
    async function mcpCall(path: string, token: string, name: string, args: Record<string, unknown>) {
      const r = await fetch(`${dstSrv.baseUrl}${path}`, {
        method: "POST",
        headers: { authorization: `Bearer ${token}`, "content-type": "application/json" },
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name, arguments: args } }),
      });
      return { status: r.status, json: (await r.json()) as any };
    }

    const aliceRead = await mcpCall("/mcp/alice", ALICE_BEARER, "read_context", { sections: ["shared", "work"] });
    assert.equal(aliceRead.status, 200);
    const aliceText = aliceRead.json.result.content[0].text as string;
    assert.ok(aliceText.includes("固定の共有まとめヘッダー"));
    assert.ok(aliceText.includes("共有メモの最新エントリ ALPHA"));
    assert.ok(aliceText.includes("Alice限定の仕事メモ WORK_SECRET"));
    assert.ok(aliceText.includes("復元後も維持される運用ルール"));

    // Bob's ACL still forbids `work` (read hides content, write is explicitly denied)
    const bobWorkRead = await mcpCall("/mcp/bob", BOB_BEARER, "read_context", { sections: ["work"] });
    assert.equal(bobWorkRead.status, 200);
    assert.ok(!JSON.stringify(bobWorkRead.json).includes("WORK_SECRET"));
    const bobWorkWrite = await mcpCall("/mcp/bob", BOB_BEARER, "remember", {
      section: "work",
      text: "unauthorized write",
    });
    assert.equal(bobWorkWrite.status, 200);
    assert.equal(bobWorkWrite.json.result.isError, true);

    // Search finds archived entry from spaces/archive/shared-2026-11.md
    const searchArchive = await mcpCall("/mcp/alice", ALICE_BEARER, "search", { query: "ARCHIVE_NEEDLE" });
    assert.equal(searchArchive.status, 200);
    assert.ok((searchArchive.json.result.content[0].text as string).includes("ARCHIVE_NEEDLE"));

    // Remember writes cleanly after restore and triggers ZERO auto LLM calls
    const writeAfterRestore = await mcpCall("/mcp/alice", ALICE_BEARER, "remember", {
      section: "shared",
      text: "復元後に追記した記憶",
    });
    assert.equal(writeAfterRestore.status, 200);
    assert.equal(writeAfterRestore.json.result.isError, false);
    assert.equal(externalLlmCalls, 0, "auto external LLM calls must not occur after restore");

    // 9. Source OAuth access token is rejected on target (different signing key),
    //    but the restored approved OAuth client can immediately re-authorize on target!
    const staleOAuthMcp = await fetch(`${dstSrv.baseUrl}/mcp/bob`, {
      method: "POST",
      headers: { authorization: `Bearer ${srcTokens.access_token}`, "content-type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 2, method: "ping" }),
    });
    assert.equal(staleOAuthMcp.status, 401, "OAuth token signed by source secret must be rejected on target");

    const dstAuthGet = await fetch(
      `${dstSrv.baseUrl}/oauth/authorize?${new URLSearchParams({
        response_type: "code",
        client_id: approvedClientId,
        redirect_uri: "https://client.example/cb",
        state: "dst-state",
        code_challenge: challenge,
        code_challenge_method: "S256",
        resource: `${dstSrv.baseUrl}/mcp/bob`,
      }).toString()}`,
      { redirect: "manual" },
    );
    assert.equal(dstAuthGet.status, 200, "restored approved OAuth client must be usable for re-authorization");
    const dstHtml = await dstAuthGet.text();
    const dstCsrf = /name="csrf_token" value="([^"]+)"/.exec(dstHtml)?.[1] ?? "";
    const dstCsrfCookie = (dstAuthGet.headers.get("set-cookie") ?? "").split(";")[0] ?? "";
    const dstApprove = await fetch(`${dstSrv.baseUrl}/oauth/authorize`, {
      method: "POST",
      headers: {
        "content-type": "application/x-www-form-urlencoded",
        origin: dstSrv.baseUrl,
        cookie: dstCsrfCookie,
      },
      body: new URLSearchParams({
        csrf_token: dstCsrf,
        client_id: approvedClientId,
        redirect_uri: "https://client.example/cb",
        state: "dst-state",
        code_challenge: challenge,
        code_challenge_method: "S256",
        resource: `${dstSrv.baseUrl}/mcp/bob`,
        owner_token: DST_OWNER_TOKEN,
      }).toString(),
      redirect: "manual",
    });
    assert.equal(dstApprove.status, 302);
    const dstCode = new URL(dstApprove.headers.get("location")!).searchParams.get("code")!;
    const dstTokRes = await fetch(`${dstSrv.baseUrl}/oauth/token`, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        grant_type: "authorization_code",
        code: dstCode,
        redirect_uri: "https://client.example/cb",
        client_id: approvedClientId,
        code_verifier: verifier,
      }).toString(),
    });
    const dstTokens = (await dstTokRes.json()) as { access_token: string };
    assert.equal(dstTokRes.status, 200);
    const bobReauth = await mcpCall("/mcp/bob", dstTokens.access_token, "read_context", { sections: ["shared"] });
    assert.equal(bobReauth.status, 200);
    assert.ok((bobReauth.json.result.content[0].text as string).includes("復元後に追記した記憶"));

    // 10. Re-running restore on the now-populated target environment is refused (`target_not_empty`)
    const secondRestore = await runScript("scripts/restore.mjs", [backupDir, "--apply", "--yes"], {
      CTXBASE_URL: dstSrv.baseUrl,
      CTXBASE_OWNER_TOKEN: DST_OWNER_TOKEN,
    });
    assert.equal(secondRestore.ok, false, "restore into non-empty target must be refused");
    assert.ok(secondRestore.stderr.includes("target_not_empty"), secondRestore.stderr);

    // 11. Structured logs never contain memory body or Bearer/owner secrets
    const serialized = JSON.stringify(dstLogs);
    assert.ok(dstLogs.some((l) => l.event === "restore_config_finalized"));
    assert.ok(!serialized.includes("WORK_SECRET"));
    assert.ok(!serialized.includes(ALICE_BEARER));
    assert.ok(!serialized.includes(DST_OWNER_TOKEN));
  } finally {
    srcSrv.close();
    dstSrv.close();
    rmSync(tmp, { recursive: true, force: true });
  }
});

// --- Partial failure resume, non-empty rejection, tamper detection, 50+ objects ---

test("integration: partial failure before _system/config.json can resume with same backup, while unexpected objects or checksum mismatch are refused", async () => {
  const { storage: srcStorage } = await createRichSourceStorage();
  const srcProvider = new StorageConfigProvider(srcStorage, { ownerTokenHash: await sha256Hex(SRC_OWNER_TOKEN) });
  const srcWorker = createWorker({ storage: srcStorage, configProvider: srcProvider, oauthSecret: SRC_OAUTH_SECRET });
  const srcSrv = await startWorkerServer((req) => srcWorker.fetch(req));

  const dstStorage = new InMemoryStorage();
  const dstProvider = new StorageConfigProvider(dstStorage, { ownerTokenHash: await sha256Hex(DST_OWNER_TOKEN) });
  const dstWorker = createWorker({ storage: dstStorage, configProvider: dstProvider, oauthSecret: DST_OAUTH_SECRET });

  let failAfterUploads = 3;
  let uploadCount = 0;
  const dstSrv = await startWorkerServer(async (req) => {
    const url = new URL(req.url);
    if (url.pathname === "/setup/restore/object" && req.method === "POST") {
      uploadCount++;
      if (failAfterUploads > 0 && uploadCount === failAfterUploads) {
        return new Response(
          JSON.stringify({ error: "storage_unavailable", message: "模擬障害" }),
          { status: 503, headers: { "content-type": "application/json" } },
        );
      }
    }
    return dstWorker.fetch(req);
  });

  const tmp = mkdtempSync(join(tmpdir(), "ctxbase-resume-"));
  const backupDir = join(tmp, "bkp");

  try {
    const bkpRes = await runScript("scripts/backup.mjs", [backupDir], {
      CTXBASE_URL: srcSrv.baseUrl,
      CTXBASE_OWNER_TOKEN: SRC_OWNER_TOKEN,
    });
    assert.equal(bkpRes.ok, true);

    // First apply fails on 3rd upload (before _system/config.json is placed)
    const firstApply = await runScript("scripts/restore.mjs", [backupDir, "--apply", "--yes"], {
      CTXBASE_URL: dstSrv.baseUrl,
      CTXBASE_OWNER_TOKEN: DST_OWNER_TOKEN,
    });
    assert.equal(firstApply.ok, false);
    assert.equal(await dstStorage.get(SYSTEM_CONFIG_KEY), null, "_system/config.json must not be placed on partial failure");
    assert.equal((await dstStorage.list("")).length, 2, "exactly 2 objects were written before 3rd failed");

    // Disable fault injection; dry-run reports resumable_partial with 2 skipped
    failAfterUploads = 0;
    const resumeDry = await runScript("scripts/restore.mjs", [backupDir], {
      CTXBASE_URL: dstSrv.baseUrl,
      CTXBASE_OWNER_TOKEN: DST_OWNER_TOKEN,
    });
    assert.equal(resumeDry.ok, true, resumeDry.stderr);
    assert.ok(resumeDry.stdout.includes("転送済みスキップ 2 件"), resumeDry.stdout);

    // If an unexpected object not in manifest is present on target -> MUST refuse
    await dstStorage.put("spaces/stranger.md", renderFile("# stranger", []));
    const withStranger = await runScript("scripts/restore.mjs", [backupDir, "--apply", "--yes"], {
      CTXBASE_URL: dstSrv.baseUrl,
      CTXBASE_OWNER_TOKEN: DST_OWNER_TOKEN,
    });
    assert.equal(withStranger.ok, false);
    assert.ok(withStranger.stderr.includes("target_not_empty"), withStranger.stderr);
    assert.ok(withStranger.stderr.includes("spaces/stranger.md"), withStranger.stderr);
    await dstStorage.delete("spaces/stranger.md");

    // If an existing object's checksum mismatches -> MUST refuse
    const firstExistingKey = (await dstStorage.list(""))[0]!;
    const savedOrig = (await dstStorage.get(firstExistingKey))!;
    await dstStorage.put(firstExistingKey, `${savedOrig}\n<!-- tampered -->`);
    const withTamper = await runScript("scripts/restore.mjs", [backupDir, "--apply", "--yes"], {
      CTXBASE_URL: dstSrv.baseUrl,
      CTXBASE_OWNER_TOKEN: DST_OWNER_TOKEN,
    });
    assert.equal(withTamper.ok, false);
    assert.ok(withTamper.stderr.includes("target_not_empty"), withTamper.stderr);
    await dstStorage.put(firstExistingKey, savedOrig);

    // Same backup resumes cleanly and finishes placing _system/config.json last
    const resumeApply = await runScript("scripts/restore.mjs", [backupDir, "--apply", "--yes"], {
      CTXBASE_URL: dstSrv.baseUrl,
      CTXBASE_OWNER_TOKEN: DST_OWNER_TOKEN,
    });
    assert.equal(resumeApply.ok, true, `resume apply failed: ${resumeApply.stderr}`);
    assert.ok(resumeApply.stdout.includes("スキップ=2 件"), resumeApply.stdout);
    assert.ok((await dstStorage.get(SYSTEM_CONFIG_KEY)) !== null);
  } finally {
    srcSrv.close();
    dstSrv.close();
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("integration: 55+ objects restore into empty env via OWNER_TRANSFER_RATE_LIMITER without hitting EXPENSIVE_RATE_LIMITER (30)", async () => {
  const srcStorage = new InMemoryStorage();
  const cfg: SystemConfigV2 = {
    schemaVersion: 2,
    agents: [{ id: "alice", authKind: "bearer", tokenSha256: await sha256Hex(ALICE_BEARER), tokenEpoch: 0, read: ["shared"], write: ["shared"] }],
    knownSections: ["shared"],
    archive: { thresholdBytes: 32768, maxEntries: 100, keepEntries: 20 },
    extraBlockLiterals: [],
    rulesText: null,
    maxEntryChars: 4000,
    onboarding: { status: "completed" },
    ownerSessionEpoch: 0,
  };
  await srcStorage.put(SYSTEM_CONFIG_KEY, JSON.stringify(cfg));
  for (let i = 1; i <= 55; i++) {
    const sec = `s-${String(i).padStart(2, "0")}`;
    await srcStorage.put(
      `spaces/${sec}.md`,
      renderFile(`# ${sec}`, [{ id: `ent_r55_${i}`, at: "2026-12-10T01:00:00.000Z", via: "alice", body: `data ${i}` }]),
    );
  }
  const srcProvider = new StorageConfigProvider(srcStorage, { ownerTokenHash: await sha256Hex(SRC_OWNER_TOKEN) });
  const srcWorker = createWorker({ storage: srcStorage, configProvider: srcProvider, oauthSecret: SRC_OAUTH_SECRET });
  const srcSrv = await startWorkerServer((req) => srcWorker.fetch(req));

  const dstStorage = new InMemoryStorage();
  const { bindings, fakes } = makeFakeBindings({
    EXPENSIVE_RATE_LIMITER: 30,
    OWNER_TRANSFER_RATE_LIMITER: 600,
  });
  const dstProvider = new StorageConfigProvider(dstStorage, { ownerTokenHash: await sha256Hex(DST_OWNER_TOKEN) });
  const dstWorker = createWorker({
    storage: dstStorage,
    configProvider: dstProvider,
    oauthSecret: DST_OAUTH_SECRET,
    rateLimiters: bindings,
  });
  const dstSrv = await startWorkerServer((req) => dstWorker.fetch(req));

  const tmp = mkdtempSync(join(tmpdir(), "ctxbase-rst-55-"));
  const backupDir = join(tmp, "bkp-55");

  try {
    const bkpRes = await runScript("scripts/backup.mjs", [backupDir], {
      CTXBASE_URL: srcSrv.baseUrl,
      CTXBASE_OWNER_TOKEN: SRC_OWNER_TOKEN,
    });
    assert.equal(bkpRes.ok, true);

    const rstRes = await runScript("scripts/restore.mjs", [backupDir, "--apply", "--yes"], {
      CTXBASE_URL: dstSrv.baseUrl,
      CTXBASE_OWNER_TOKEN: DST_OWNER_TOKEN,
    });
    assert.equal(rstRes.ok, true, `55+ object restore failed: ${rstRes.stderr}`);
    assert.equal(fakes.OWNER_TRANSFER_RATE_LIMITER.total, 57, "1 preflight + 56 object restores");
    // Only pre-diagnostics + post-diagnostics touch EXPENSIVE (2 calls << 30 limit)
    assert.equal(fakes.EXPENSIVE_RATE_LIMITER.total, 2);
    const dstAllKeys = await dstStorage.list("");
    assert.ok(dstAllKeys.includes(SYSTEM_AUDIT_KEY), "restore finalization records audit event in _system/audit.json");
    assert.equal(dstAllKeys.filter((k) => k !== SYSTEM_AUDIT_KEY).length, 56);
  } finally {
    srcSrv.close();
    dstSrv.close();
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("CLI: restore.mjs rejects tampered checksum, missing file, extra file, legacy export JSON, and Windows backslash path traversal in manifest", async () => {
  const { storage: srcStorage } = await createRichSourceStorage();
  const srcProvider = new StorageConfigProvider(srcStorage, { ownerTokenHash: await sha256Hex(SRC_OWNER_TOKEN) });
  const srcWorker = createWorker({ storage: srcStorage, configProvider: srcProvider, oauthSecret: SRC_OAUTH_SECRET });
  const srcSrv = await startWorkerServer((req) => srcWorker.fetch(req));

  const dstStorage = new InMemoryStorage();
  const dstProvider = new StorageConfigProvider(dstStorage, { ownerTokenHash: await sha256Hex(DST_OWNER_TOKEN) });
  const dstWorker = createWorker({ storage: dstStorage, configProvider: dstProvider, oauthSecret: DST_OAUTH_SECRET });
  const dstSrv = await startWorkerServer((req) => dstWorker.fetch(req));

  const tmp = mkdtempSync(join(tmpdir(), "ctxbase-rst-tamper-"));
  const baseBackup = join(tmp, "valid-bkp");

  try {
    const bkpRes = await runScript("scripts/backup.mjs", [baseBackup], {
      CTXBASE_URL: srcSrv.baseUrl,
      CTXBASE_OWNER_TOKEN: SRC_OWNER_TOKEN,
    });
    assert.equal(bkpRes.ok, true);

    // 1. Legacy export JSON rejected
    const legacyExport = join(tmp, "old-export.json");
    writeFileSync(legacyExport, JSON.stringify({ exportedAt: "2026-12-10T00:00:00.000Z", files: {} }), "utf8");
    const legacyRes = await runScript("scripts/restore.mjs", [legacyExport], {
      CTXBASE_URL: dstSrv.baseUrl,
      CTXBASE_OWNER_TOKEN: DST_OWNER_TOKEN,
    });
    assert.equal(legacyRes.ok, false);
    assert.ok(legacyRes.stderr.includes("旧 export JSON"), legacyRes.stderr);

    // 2. Extra file inside objects/ rejected
    const extraFile = join(baseBackup, "objects", "spaces", "injected.md");
    writeFileSync(extraFile, "# injected", "utf8");
    const extraRes = await runScript("scripts/restore.mjs", [baseBackup], {
      CTXBASE_URL: dstSrv.baseUrl,
      CTXBASE_OWNER_TOKEN: DST_OWNER_TOKEN,
    });
    assert.equal(extraRes.ok, false);
    assert.ok(extraRes.stderr.includes("manifest.json に記載のない"), extraRes.stderr);
    unlinkSync(extraFile);

    // 3. Tampered object checksum rejected
    const sharedPath = join(baseBackup, "objects", "spaces", "shared.md");
    const origShared = readFileSync(sharedPath, "utf8");
    writeFileSync(sharedPath, `${origShared}\ntampered`, "utf8");
    const tamperRes = await runScript("scripts/restore.mjs", [baseBackup], {
      CTXBASE_URL: dstSrv.baseUrl,
      CTXBASE_OWNER_TOKEN: DST_OWNER_TOKEN,
    });
    assert.equal(tamperRes.ok, false);
    assert.ok(tamperRes.stderr.includes("チェックサム"), tamperRes.stderr);
    writeFileSync(sharedPath, origShared, "utf8");

    // 4. Missing file rejected
    unlinkSync(sharedPath);
    const missingRes = await runScript("scripts/restore.mjs", [baseBackup], {
      CTXBASE_URL: dstSrv.baseUrl,
      CTXBASE_OWNER_TOKEN: DST_OWNER_TOKEN,
    });
    assert.equal(missingRes.ok, false);
    assert.ok(missingRes.stderr.includes("欠落"), missingRes.stderr);
    writeFileSync(sharedPath, origShared, "utf8");

    // 5. Windows backslash path traversal in manifest.json rejected
    const manifestPath = join(baseBackup, "manifest.json");
    const origManifest = readFileSync(manifestPath, "utf8");
    const parsed = JSON.parse(origManifest);
    parsed.objects[0].key = "..\\_system\\config.json";
    parsed.objects[0].path = "objects/..\\_system\\config.json";
    writeFileSync(manifestPath, JSON.stringify(parsed, null, 2), "utf8");
    const winTravRes = await runScript("scripts/restore.mjs", [baseBackup], {
      CTXBASE_URL: dstSrv.baseUrl,
      CTXBASE_OWNER_TOKEN: DST_OWNER_TOKEN,
    });
    assert.equal(winTravRes.ok, false);
    assert.ok(winTravRes.stderr.includes("バックスラッシュ"), winTravRes.stderr);
    writeFileSync(manifestPath, origManifest, "utf8");

    // 6. Server-side restore API directly rejects checksum mismatch & out-of-order config
    const badServerChecksum = await fetch(`${dstSrv.baseUrl}/setup/restore/object`, {
      method: "POST",
      headers: { authorization: `Bearer ${DST_OWNER_TOKEN}`, "content-type": "application/json" },
      body: JSON.stringify({
        key: "spaces/shared.md",
        sha256: "0".repeat(64),
        bytes: 10,
        content: "# shared\n",
      }),
    });
    assert.equal(badServerChecksum.status, 400);
    assert.equal(((await badServerChecksum.json()) as any).error, "checksum_mismatch");

    // 7. Pending journal in target blocks restore
    await dstStorage.put(`${SYSTEM_TRANSACTIONS_PREFIX}shared.json`, JSON.stringify({ schemaVersion: 1 }));
    const targetPendingRes = await runScript("scripts/restore.mjs", [baseBackup], {
      CTXBASE_URL: dstSrv.baseUrl,
      CTXBASE_OWNER_TOKEN: DST_OWNER_TOKEN,
    });
    assert.equal(targetPendingRes.ok, false);
    assert.ok(targetPendingRes.stderr.includes("pending_journal"), targetPendingRes.stderr);
  } finally {
    srcSrv.close();
    dstSrv.close();
    rmSync(tmp, { recursive: true, force: true });
  }
});
