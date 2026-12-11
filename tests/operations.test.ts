import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { PassThrough } from "node:stream";
import test from "node:test";
import { pathToFileURL } from "node:url";

import {
  InMemoryStorage,
  SYSTEM_CONFIG_KEY,
  issueAccessToken,
  renderFile,
  sha256Hex,
  transactionKey,
  type StoragePort,
  type SystemConfigV2,
} from "../src/core/index.js";
import { StorageConfigProvider } from "../src/worker/config.js";
import { createWorker, type WorkerHandle } from "../src/worker/index.js";

const REPO_ROOT = resolve(process.cwd());
const SAMPLE_WRANGLER_TOML = readFileSync(join(REPO_ROOT, "wrangler.toml"), "utf8");
const SAMPLE_PACKAGE_JSON = readFileSync(join(REPO_ROOT, "package.json"), "utf8");

async function loadScriptModule(relPath: string): Promise<any> {
  return import(pathToFileURL(join(REPO_ROOT, relPath)).href);
}

function createTempProjectDir(toml = SAMPLE_WRANGLER_TOML): string {
  const dir = mkdtempSync(join(tmpdir(), "ctxbase-ops-"));
  writeFileSync(join(dir, "wrangler.toml"), toml, "utf8");
  writeFileSync(join(dir, "package.json"), SAMPLE_PACKAGE_JSON, "utf8");
  return dir;
}

function runNodeScript(
  relPath: string,
  args: string[],
  opts: { cwd?: string; env?: Record<string, string | undefined> } = {},
): Promise<{ ok: boolean; code: number; stdout: string; stderr: string }> {
  return new Promise((resolvePromise) => {
    const child = spawn(process.execPath, [join(REPO_ROOT, relPath), ...args], {
      cwd: opts.cwd ?? REPO_ROOT,
      env: { ...process.env, ...(opts.env ?? {}) },
      stdio: ["ignore", "pipe", "pipe"],
    });
    let stdout = "";
    let stderr = "";
    child.stdout.on("data", (d) => {
      stdout += String(d);
    });
    child.stderr.on("data", (d) => {
      stderr += String(d);
    });
    child.on("close", (code) => {
      resolvePromise({ ok: code === 0, code: code ?? 1, stdout, stderr });
    });
  });
}

async function seedConfigV2(storage: StoragePort, extraAgents: SystemConfigV2["agents"] = []): Promise<string> {
  const cfg: SystemConfigV2 = {
    schemaVersion: 2,
    ownerSessionEpoch: 0,
    agents: [
      {
        id: "claude-web",
        label: "Claude",
        authKind: "oauth",
        tokenEpoch: 0,
        read: ["shared"],
        write: ["shared", "inbox"],
      },
      {
        id: "claude-code",
        label: "Claude Code",
        authKind: "bearer",
        tokenEpoch: 0,
        tokenSha256: await sha256Hex("ctxb_claude-code_initial_token_123456"),
        read: ["shared"],
        write: ["shared", "inbox"],
      },
      ...extraAgents,
    ],
    knownSections: ["shared", "inbox"],
    onboarding: { status: "completed", completedAt: "2026-12-01T00:00:00.000Z" },
    archive: { thresholdBytes: 32768, maxEntries: 100, keepEntries: 20 },
    maxEntryChars: 4000,
    rulesText: null,
    extraBlockLiterals: [],
  };
  const ver = await storage.putVersioned(SYSTEM_CONFIG_KEY, JSON.stringify(cfg), null);
  assert.ok(ver);
  return ver;
}

async function loginBrowserSession(
  worker: WorkerHandle,
  origin: string,
  ownerToken: string,
): Promise<{ cookie: string; csrfToken: string }> {
  const page = await worker.fetch(new Request(`${origin}/setup`));
  const html = await page.text();
  const m = /name="csrf_token" id="login-csrf" value="([^"]+)"/.exec(html);
  assert.ok(m?.[1]);
  const loginCookie = (page.headers.get("set-cookie") ?? "").split(";")[0] as string;
  const res = await worker.fetch(
    new Request(`${origin}/setup/login`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        origin,
        cookie: loginCookie,
        "x-ctxbase-csrf": m[1],
      },
      body: JSON.stringify({ token: ownerToken }),
    }),
  );
  assert.equal(res.status, 200);
  const setCookie = res.headers.get("set-cookie") ?? "";
  const cookie = setCookie.split(";")[0] as string;
  const json = (await res.json()) as any;
  return { cookie, csrfToken: json.csrfToken };
}

test("operations: reset-owner-token rotates hash, stops old token & browser sessions, records audit, and verifies via diagnostics", async () => {
  const rot = await loadScriptModule("scripts/reset-owner-token.mjs");
  const dir = createTempProjectDir();
  const storage = new InMemoryStorage();
  await seedConfigV2(storage);

  const origin = "https://ctxbase.example.test";
  const oldOwnerToken = "ctxo_old_owner_token_abcdef123456";
  let currentOwnerHash = await sha256Hex(oldOwnerToken);
  const oauthSecret = "initial-oauth-secret-for-reset-test";

  const makeLiveWorker = () =>
    createWorker({
      storage,
      configProvider: new StorageConfigProvider(storage, { ownerTokenHash: currentOwnerHash }),
      oauthSecret,
    });

  // Establish an active browser session before reset.
  const preSession = await loginBrowserSession(makeLiveWorker(), origin, oldOwnerToken);
  const preCheck = await makeLiveWorker().fetch(
    new Request(`${origin}/setup/status?lite=1`, { headers: { cookie: preSession.cookie } }),
  );
  assert.equal(preCheck.status, 200);

  const fakeExec = (args: string[], opts: any) => {
    if (args[0] === "whoami") {
      return { status: 0, stdout: JSON.stringify({ loggedIn: true, accounts: [{ id: "acc_1", name: "Main" }] }), stderr: "" };
    }
    if (args[0] === "secret" && args[1] === "put" && args[2] === "CTXBASE_OWNER_TOKEN_HASH") {
      currentOwnerHash = String(opts.input ?? "").trim();
      return { status: 0, stdout: "ok", stderr: "" };
    }
    return { status: 1, stdout: "", stderr: `unexpected ${args.join(" ")}` };
  };

  try {
    const logs: string[] = [];
    const res = await rot.runResetOwnerTokenCli(["--yes", "--url", origin], {
      cwd: dir,
      env: { CTXBASE_OWNER_TOKEN: oldOwnerToken },
      execWrangler: fakeExec,
      fetchImpl: (input: RequestInfo | URL, init?: RequestInit) =>
        makeLiveWorker().fetch(new Request(input, init)),
      log: (l: string) => logs.push(l),
      verifyRetryDelayMs: 0,
    });

    assert.equal(res.ok, true);
    assert.equal(res.changed, true);
    assert.equal(res.verified, true);
    assert.equal(res.oldTokenRejected, true);
    assert.equal(res.sessionsRevokedEpoch, 1);

    // Pre-reset browser session is now rejected (401).
    const postSessionCheck = await makeLiveWorker().fetch(
      new Request(`${origin}/setup/status?lite=1`, { headers: { cookie: preSession.cookie } }),
    );
    assert.equal(postSessionCheck.status, 401);

    // Old owner token is never printed to logs.
    assert.ok(!logs.join("\n").includes(oldOwnerToken));
    assert.ok(logs.join("\n").includes("旧オーナートークン失効確認: OK"));
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("operations: rotate-oauth-secret verifies old browser session & OAuth token stop with 401 before completion and never prints secret", async () => {
  const rotOAuth = await loadScriptModule("scripts/rotate-oauth-secret.mjs");
  const dir = createTempProjectDir();
  const storage = new InMemoryStorage();
  await seedConfigV2(storage);

  const origin = "https://ctxbase.example.test";
  const ownerToken = "ctxo_owner_oauth_rotate_test_123456";
  const ownerHash = await sha256Hex(ownerToken);
  let currentOAuthSecret = "old-oauth-signing-secret-0000000000";

  const makeLiveWorker = () =>
    createWorker({
      storage,
      configProvider: new StorageConfigProvider(storage, { ownerTokenHash: ownerHash }),
      oauthSecret: currentOAuthSecret,
    });

  // Issue a valid OAuth access token signed with the old key.
  const oldOAuthToken = await issueAccessToken({
    agentId: "claude-web",
    tokenEpoch: 0,
    clientId: "client_test_12345678",
    resource: `${origin}/mcp/claude-web`,
    scope: "mcp",
    secret: currentOAuthSecret,
    nowSeconds: Math.floor(Date.now() / 1000),
  });
  const preOAuthRes = await makeLiveWorker().fetch(
    new Request(`${origin}/mcp/claude-web`, {
      method: "POST",
      headers: { authorization: `Bearer ${oldOAuthToken}`, "content-type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list", params: {} }),
    }),
  );
  assert.equal(preOAuthRes.status, 200);

  let storedNewSecret = "";
  const fakeExec = (args: string[], opts: any) => {
    if (args[0] === "whoami") {
      return { status: 0, stdout: JSON.stringify({ loggedIn: true, accounts: [{ id: "acc_1", name: "Main" }] }), stderr: "" };
    }
    if (args[0] === "secret" && args[1] === "put" && args[2] === "CTXBASE_OAUTH_SECRET") {
      storedNewSecret = String(opts.input ?? "").trim();
      currentOAuthSecret = storedNewSecret;
      return { status: 0, stdout: "ok", stderr: "" };
    }
    return { status: 1, stdout: "", stderr: `unexpected ${args.join(" ")}` };
  };

  try {
    // 1. --dry-run changes nothing
    const dryLogs: string[] = [];
    const dryRes = await rotOAuth.runRotateOAuthSecretCli(["--dry-run"], {
      cwd: dir,
      env: {},
      execWrangler: fakeExec,
      log: (l: string) => dryLogs.push(l),
    });
    assert.equal(dryRes.ok, true);
    assert.equal(dryRes.dryRun, true);
    assert.equal(storedNewSecret, "");

    // 2. Non-TTY without --yes refuses safely
    const nonTty = new PassThrough() as PassThrough & { isTTY?: boolean };
    nonTty.isTTY = false;
    await assert.rejects(
      () =>
        rotOAuth.runRotateOAuthSecretCli(["--url", origin], {
          cwd: dir,
          env: { CTXBASE_OWNER_TOKEN: ownerToken },
          execWrangler: fakeExec,
          stdin: nonTty,
          stdout: new PassThrough(),
          log: () => {},
        }),
      (err: any) => err.code === "confirmation_required",
    );
    assert.equal(storedNewSecret, "");

    // 3. Full rotation with verification proves both old session and old OAuth token stop with 401
    const logs: string[] = [];
    const res = await rotOAuth.runRotateOAuthSecretCli(["--yes", "--url", origin], {
      cwd: dir,
      env: { CTXBASE_OWNER_TOKEN: ownerToken },
      execWrangler: fakeExec,
      fetchImpl: (input: RequestInfo | URL, init?: RequestInit) =>
        makeLiveWorker().fetch(new Request(input, init)),
      probeOAuthToken: oldOAuthToken,
      log: (l: string) => logs.push(l),
      verifyRetryDelayMs: 0,
    });
    assert.equal(res.ok, true);
    assert.equal(res.changed, true);
    assert.equal(res.verified, true);
    assert.equal(res.verifiedSessionStopped, true);
    assert.equal(res.verifiedOAuthStopped, true);
    assert.ok(storedNewSecret.length >= 32);
    assert.notEqual(storedNewSecret, "old-oauth-signing-secret-0000000000");

    // Generated secret MUST NEVER appear in output logs.
    const joined = logs.join("\n");
    assert.ok(!joined.includes(storedNewSecret));
    assert.ok(!joined.includes(ownerToken));
    assert.ok(joined.includes("切替前ブラウザセッション失効確認: OK"));
    assert.ok(joined.includes("全 OAuth トークン失効確認: OK"));

    // Verify old OAuth token is indeed 401 now.
    const postOAuthRes = await makeLiveWorker().fetch(
      new Request(`${origin}/mcp/claude-web`, {
        method: "POST",
        headers: { authorization: `Bearer ${oldOAuthToken}`, "content-type": "application/json" },
        body: JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/list", params: {} }),
      }),
    );
    assert.equal(postOAuthRes.status, 401);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("operations: agent revoke invalidates both Bearer & OAuth immediately, and broken config + pending journal recovery flows work end-to-end", async () => {
  const storage = new InMemoryStorage();
  const origin = "https://ctxbase.example.test";
  const ownerToken = "ctxo_ops_recovery_owner_token_123456";
  const ownerHash = await sha256Hex(ownerToken);
  const oauthSecret = "ops-recovery-oauth-secret-1234567890";
  let ver = await seedConfigV2(storage);

  const worker = createWorker({
    storage,
    configProvider: new StorageConfigProvider(storage, { ownerTokenHash: ownerHash }),
    oauthSecret,
  });

  // 1. Agent revoke stops OAuth immediately via tokenEpoch bump and Bearer via hash removal.
  const oauthTok = await issueAccessToken({
    agentId: "claude-web",
    tokenEpoch: 0,
    clientId: "client_ops_12345678",
    resource: `${origin}/mcp/claude-web`,
    scope: "mcp",
    secret: oauthSecret,
    nowSeconds: Math.floor(Date.now() / 1000),
  });
  const revokeRes = await worker.fetch(
    new Request(`${ORIGIN_URL(origin)}/setup/revoke`, {
      method: "POST",
      headers: { authorization: `Bearer ${ownerToken}`, "content-type": "application/json" },
      body: JSON.stringify({ expectedConfigVersion: ver, agentId: "claude-web" }),
    }),
  );
  assert.equal(revokeRes.status, 200);
  ver = ((await revokeRes.json()) as any).configVersion;

  const afterRevokeOAuth = await worker.fetch(
    new Request(`${origin}/mcp/claude-web`, {
      method: "POST",
      headers: { authorization: `Bearer ${oauthTok}`, "content-type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list", params: {} }),
    }),
  );
  assert.equal(afterRevokeOAuth.status, 401);

  // 2. Trigger one more config save so `_system/config-history/` has a healthy snapshot, then corrupt `_system/config.json`.
  const saveOk = await worker.fetch(
    new Request(`${origin}/setup/config`, {
      method: "POST",
      headers: { authorization: `Bearer ${ownerToken}`, "content-type": "application/json" },
      body: JSON.stringify({ expectedConfigVersion: ver, knownSections: ["shared", "inbox", "work"] }),
    }),
  );
  assert.equal(saveOk.status, 200);

  await storage.put(SYSTEM_CONFIG_KEY, "{broken_json_for_recovery_test");
  const brokenDiagRes = await worker.fetch(
    new Request(`${origin}/setup/diagnostics`, {
      headers: { authorization: `Bearer ${ownerToken}` },
    }),
  );
  assert.equal(brokenDiagRes.status, 200);
  const brokenDiag = (await brokenDiagRes.json()) as any;
  assert.equal(brokenDiag.configState, "invalid");
  assert.equal(brokenDiag.operationalState.reads.status, "unavailable");
  assert.equal(brokenDiag.operationalState.writes.status, "stopped");
  assert.equal(brokenDiag.operationalState.externalSend.status, "manual_only_not_configured");
  assert.ok(brokenDiag.incidentPaths.oauthSecretRotate.cli.includes("rotate-oauth-secret"));
  assert.ok(brokenDiag.configHistory.length >= 1);

  // Recover config from history (quarantines broken config first).
  const historyOpId = brokenDiag.configHistory[0].operationId;
  const recCfgRes = await worker.fetch(
    new Request(`${origin}/setup/recovery/config`, {
      method: "POST",
      headers: { authorization: `Bearer ${ownerToken}`, "content-type": "application/json" },
      body: JSON.stringify({
        expectedConfigVersion: brokenDiag.configVersion,
        action: "restore_history",
        operationId: historyOpId,
      }),
    }),
  );
  assert.equal(recCfgRes.status, 200);
  const recCfgJson = (await recCfgRes.json()) as any;
  assert.equal(recCfgJson.configState, "v2");
  assert.ok(recCfgJson.quarantineKey);

  // 3. Pending transaction journal: diagnostics reports writes degraded, recovery rolls forward cleanly.
  const nextSharedContent = renderFile("# shared\n\n復旧後ヘッダー", []);
  const txContent = JSON.stringify({
    schemaVersion: 1,
    operationId: "op_test_pending_0001",
    section: "shared",
    type: "header",
    createdAt: "2026-12-10T00:00:00.000Z",
    current: {
      key: "spaces/shared.md",
      beforeSha256: null,
      afterSha256: await sha256Hex(nextSharedContent),
    },
    newHeader: "# shared\n\n復旧後ヘッダー",
    previousHeader: "",
    archiveMoves: [],
    result: { archivedCount: 0, operationId: "op_test_pending_0001" },
  });
  await storage.put(transactionKey("shared"), txContent);

  const txDiag = (await (
    await worker.fetch(
      new Request(`${origin}/setup/diagnostics`, { headers: { authorization: `Bearer ${ownerToken}` } }),
    )
  ).json()) as any;
  assert.equal(txDiag.pendingTransactionCount, 1);
  assert.equal(txDiag.operationalState.writes.status, "degraded");

  const txRecRes = await worker.fetch(
    new Request(`${origin}/setup/recovery/transactions`, {
      method: "POST",
      headers: { authorization: `Bearer ${ownerToken}`, "content-type": "application/json" },
      body: JSON.stringify({ section: "shared" }),
    }),
  );
  assert.equal(txRecRes.status, 200);
  const txRecJson = (await txRecRes.json()) as any;
  assert.equal(txRecJson.remainingCount, 0);

  // Verify audit recorded config_recover and transaction_recover.
  const auditRes = (await (
    await worker.fetch(
      new Request(`${origin}/setup/audit?limit=50`, { headers: { authorization: `Bearer ${ownerToken}` } }),
    )
  ).json()) as any;
  const types = auditRes.audit.recentEvents.map((e: any) => `${e.type}:${e.outcome}`);
  assert.ok(types.includes("agent_revoke:success"));
  assert.ok(types.includes("config_recover:success"));
  assert.ok(types.includes("transaction_recover:success"));
});

function ORIGIN_URL(o: string): string {
  return o;
}

test("removal-plan: defaults to dry-run showing account, worker, bucket, DO steps, never deletes, and refuses destructive execution flags", async () => {
  const rem = await loadScriptModule("scripts/removal-plan.mjs");
  const dir = createTempProjectDir();

  const calledCommands: string[] = [];
  const fakeExec = (args: string[]) => {
    calledCommands.push(args.join(" "));
    if (args[0] === "whoami") {
      return { status: 0, stdout: JSON.stringify({ loggedIn: true, accounts: [{ id: "acc_rem_1", name: "Personal" }] }), stderr: "" };
    }
    if (args[0] === "deployments" && args[1] === "list") {
      return { status: 0, stdout: JSON.stringify([{ id: "dep_1", created_on: "2026-12-01T00:00:00Z" }]), stderr: "" };
    }
    if (args[0] === "r2" && args[1] === "bucket" && args[2] === "info") {
      return { status: 0, stdout: JSON.stringify({ name: "ctxbase", object_count: 42 }), stderr: "" };
    }
    if (args[0] === "secret" && args[1] === "list") {
      return { status: 0, stdout: JSON.stringify([{ name: "CTXBASE_OWNER_TOKEN_HASH" }, { name: "CTXBASE_OAUTH_SECRET" }]), stderr: "" };
    }
    return { status: 1, stdout: "", stderr: `unexpected command: ${args.join(" ")}` };
  };

  try {
    const logs: string[] = [];
    const res = await rem.runRemovalPlanCli([], {
      cwd: dir,
      env: {},
      execWrangler: fakeExec,
      log: (l: string) => logs.push(l),
    });

    assert.equal(res.ok, true);
    assert.equal(res.dryRun, true);
    assert.equal(res.executedDeletion, false);
    assert.equal(res.target.accountId, "acc_rem_1");
    assert.equal(res.target.workerName, "ctxbase");
    assert.equal(res.target.bucketName, "ctxbase");
    assert.deepEqual(res.target.durableObjectClasses, ["SectionAppender"]);

    // MUST NEVER invoke delete or deploy commands.
    for (const cmd of calledCommands) {
      assert.ok(!cmd.includes("delete"), `removal-plan must never call delete: ${cmd}`);
      assert.ok(!cmd.includes("deploy "), `removal-plan must never call deploy: ${cmd}`);
    }

    const out = logs.join("\n");
    assert.ok(out.includes("dry-run"));
    assert.ok(out.includes("acc_rem_1"));
    assert.ok(out.includes("deleted_classes"));
    assert.ok(out.includes("SectionAppender"));
    assert.ok(out.includes("Error 10064"));
    assert.ok(out.includes("Empty Bucket"));
    assert.ok(out.includes("wrangler delete --name ctxbase"));
    assert.ok(out.includes("wrangler r2 bucket delete ctxbase"));
    assert.ok(out.includes("実環境での確認が必要"));
    assert.ok(out.includes("bucket info 集計値 42 件（遅延あり・目安）"));
    assert.ok(out.includes("遅延があり、実件数と異なる場合があります"));
    assert.equal(out.includes("・オブジェクト 42 件"), false);

    // Destructive execution flags MUST be refused cleanly.
    for (const flag of ["--delete", "--execute", "--apply", "--force", "--yes"]) {
      await assert.rejects(
        () =>
          rem.runRemovalPlanCli([flag], {
            cwd: dir,
            env: {},
            execWrangler: fakeExec,
            log: () => {},
          }),
        (err: any) => err.code === "destructive_execution_forbidden",
      );
    }

    // --local-only (and --offline alias) work without invoking Wrangler at all.
    const offlineLogs: string[] = [];
    const offlineRes = await rem.runRemovalPlanCli(["--local-only"], {
      cwd: dir,
      env: {},
      execWrangler: () => {
        throw new Error("Wrangler must not be called in --local-only mode");
      },
      log: (l: string) => offlineLogs.push(l),
    });
    assert.equal(offlineRes.ok, true);
    assert.equal(offlineRes.dryRun, true);
    assert.ok(offlineLogs.join("\n").includes("ctxbase"));

    // Wrangler 4.172.1 `Worker "<name>" not found.` on secret list is treated as absent (no warning skip).
    const absentLogs: string[] = [];
    const absentExec = (args: string[]) => {
      if (args[0] === "whoami") {
        return { status: 0, stdout: JSON.stringify({ loggedIn: true, accounts: [{ id: "acc_rem_1", name: "Personal" }] }), stderr: "" };
      }
      if (args[0] === "deployments" && args[1] === "list") {
        return { status: 1, stdout: "", stderr: '✘ [ERROR] Worker "ctxbase" not found.\n' };
      }
      if (args[0] === "r2" && args[1] === "bucket" && args[2] === "info") {
        return { status: 1, stdout: "", stderr: "The specified bucket does not exist. [code: 10006]" };
      }
      if (args[0] === "secret" && args[1] === "list") {
        return {
          status: 1,
          stdout: "",
          stderr: '✘ [ERROR] Worker "ctxbase" not found.\n\n  If this is a new Worker, run `wrangler deploy` first to create it.\n',
        };
      }
      return { status: 1, stdout: "", stderr: `unexpected command: ${args.join(" ")}` };
    };
    const absentRes = await rem.runRemovalPlanCli([], {
      cwd: dir,
      env: {},
      execWrangler: absentExec,
      log: (l: string) => absentLogs.push(l),
    });
    assert.equal(absentRes.ok, true);
    assert.deepEqual(absentRes.target.secretNames, []);
    const absentOut = absentLogs.join("\n");
    assert.ok(absentOut.includes("リモート未存在"));
    assert.ok(absentOut.includes("確認できた Secret 名: なし"));
    assert.ok(!absentOut.includes("Secret 一覧確認をスキップしました"));
    assert.ok(!absentOut.includes("bucket info 集計値"));

    // R2 bucket info reporting object_count: 0 must still carry the lag/estimate caveat.
    const zeroCountLogs: string[] = [];
    const zeroCountExec = (args: string[]) => {
      if (args[0] === "whoami") {
        return { status: 0, stdout: JSON.stringify({ loggedIn: true, accounts: [{ id: "acc_rem_1", name: "Personal" }] }), stderr: "" };
      }
      if (args[0] === "deployments" && args[1] === "list") {
        return { status: 0, stdout: JSON.stringify([{ id: "dep_1", created_on: "2026-12-01T00:00:00Z" }]), stderr: "" };
      }
      if (args[0] === "r2" && args[1] === "bucket" && args[2] === "info") {
        return { status: 0, stdout: JSON.stringify({ name: "ctxbase", object_count: 0 }), stderr: "" };
      }
      if (args[0] === "secret" && args[1] === "list") {
        return { status: 0, stdout: JSON.stringify([]), stderr: "" };
      }
      return { status: 1, stdout: "", stderr: `unexpected command: ${args.join(" ")}` };
    };
    const zeroRes = await rem.runRemovalPlanCli([], {
      cwd: dir,
      env: {},
      execWrangler: zeroCountExec,
      log: (l: string) => zeroCountLogs.push(l),
    });
    assert.equal(zeroRes.ok, true);
    const zeroOut = zeroCountLogs.join("\n");
    assert.ok(zeroOut.includes("bucket info 集計値 0 件（遅延あり・目安）"));
    assert.ok(zeroOut.includes("0 件でも空の証明にはなりません"));
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("operations CLI: admin diagnostics, admin audit, admin recovery config, and new scripts --help work over HTTP", async () => {
  const storage = new InMemoryStorage();
  const ownerToken = "ctxo_cli_ops_http_owner_token_123456";
  const ownerHash = await sha256Hex(ownerToken);
  const ver = await seedConfigV2(storage);

  const worker = createWorker({
    storage,
    configProvider: new StorageConfigProvider(storage, { ownerTokenHash: ownerHash }),
    oauthSecret: "cli-ops-http-oauth-secret-123456",
  });

  // Trigger a config update so both history and audit have entries.
  const upd = await worker.fetch(
    new Request("http://127.0.0.1/setup/config", {
      method: "POST",
      headers: { authorization: `Bearer ${ownerToken}`, "content-type": "application/json" },
      body: JSON.stringify({ expectedConfigVersion: ver, knownSections: ["shared", "inbox", "work"] }),
    }),
  );
  assert.equal(upd.status, 200);

  const server = createServer(async (req, res) => {
    const chunks: Buffer[] = [];
    for await (const c of req) chunks.push(c as Buffer);
    const body = Buffer.concat(chunks);
    const request = new Request(`http://${req.headers.host || "127.0.0.1"}${req.url}`, {
      method: req.method,
      headers: req.headers as Record<string, string>,
      body: body.length ? body : undefined,
    });
    const response = await worker.fetch(request);
    res.writeHead(response.status, Object.fromEntries(response.headers.entries()));
    res.end(Buffer.from(await response.arrayBuffer()));
  });

  await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
  const addr = server.address();
  const baseUrl = `http://127.0.0.1:${typeof addr === "object" && addr ? addr.port : 0}`;

  try {
    const cliEnv = {
      CTXBASE_URL: baseUrl,
      CTXBASE_OWNER_TOKEN: ownerToken,
    };

    const diagCli = await runNodeScript("scripts/admin.mjs", ["diagnostics"], { env: cliEnv });
    assert.equal(diagCli.ok, true, diagCli.stderr);
    assert.ok(diagCli.stdout.includes("[現在の動作状態（確認できた事実のみ）]"));
    assert.ok(diagCli.stdout.includes("[監査リングバッファ要約]"));
    assert.ok(diagCli.stdout.includes("[漏えい・緊急時の対処導線]"));

    const auditCli = await runNodeScript("scripts/admin.mjs", ["audit", "--limit", "10"], { env: cliEnv });
    assert.equal(auditCli.ok, true, auditCli.stderr);
    assert.ok(auditCli.stdout.includes("config_update"));
    assert.ok(auditCli.stdout.includes("記録がない"));

    const histCli = await runNodeScript("scripts/admin.mjs", ["recovery", "config", "history"], { env: cliEnv });
    assert.equal(histCli.ok, true, histCli.stderr);
    assert.ok(histCli.stdout.includes("[設定履歴]"));

    // New CLIs support --help cleanly without network or mutations.
    for (const script of ["scripts/rotate-oauth-secret.mjs", "scripts/removal-plan.mjs"]) {
      const h = await runNodeScript(script, ["--help"]);
      assert.equal(h.ok, true, `${script} --help failed: ${h.stderr}`);
      assert.ok(h.stdout.trim().length > 20);
    }
  } finally {
    await new Promise<void>((r) => server.close(() => r()));
  }
});
