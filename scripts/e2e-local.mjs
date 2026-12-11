#!/usr/bin/env node
// Local empty-environment E2E harness for ctxbase (Stage 14 / M).
//
// Runs the full empty-environment lifecycle locally against real `wrangler dev --local`
// instances (real workerd + local R2 + local SectionAppender DO + local Rate Limiters)
// without ever reading existing user config or contacting Cloudflare / production URLs.
//
// Usage:
//   npm run e2e:local
//   node scripts/e2e-local.mjs [--help]
//
// Safety invariants:
// - NEVER reads production URLs or credentials from environment variables or `~/.config/ctxbase/`.
// - Guards against any non-localhost URL or non-temporary persistence path before starting.
// - Prints PASS/FAIL per step (1..10), halts immediately on first failure, and ALWAYS cleans up
//   child processes and temporary directories even on failure.

import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import { createHash, randomBytes } from "node:crypto";
import { copyFileSync, existsSync, mkdirSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, isAbsolute, join, relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";

import { runBootstrapCli } from "./bootstrap.mjs";
import { runBackupCli, runRestoreCli } from "./lib/backup-cli.mjs";
import {
  assertNoTokenArg,
  createOwnerClient,
  formatDiagnosticsLines,
  takeOption,
} from "./lib/owner-client.mjs";
import { loadExpectedAppVersion } from "./lib/project-config.mjs";
import { createWranglerClient, defaultExecWrangler, stripAnsi } from "./lib/wrangler.mjs";
import { runRemovalPlanCli } from "./removal-plan.mjs";

const __dirname = dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = resolve(__dirname, "..");
const WRANGLER_BIN = join(REPO_ROOT, "node_modules", "wrangler", "bin", "wrangler.js");

const E2E_HELP = `ctxbase 空環境E2Eハーネス（ローカル／モック専用）

役割:
  段階15の実 Cloudflare 環境 E2E へ進む前に、同じ 10 段階の手順をローカルの空環境
  （wrangler dev --local）で一通り通し、手順や CLI・API の抜けを検証します。
  本番 URL・本番資格情報・既存環境の状態は一切読み込みません。

使い方:
  npm run e2e:local
  node scripts/e2e-local.mjs [--help]

安全ガード:
  - 環境変数の CTXBASE_URL / CTXBASE_OWNER_TOKEN / CLOUDFLARE_* / LLM API キーは遮断します。
  - 対象 URL が http://localhost または http://127.0.0.1 以外、あるいは永続化先が一時領域外の
    場合は開始前に停止します。
`;

const STRIPPED_ENV_KEYS = [
  "CTXBASE_URL",
  "CTXBASE_OWNER_TOKEN",
  "CTXBASE_OWNER_TOKEN_HASH",
  "CTXBASE_OAUTH_SECRET",
  "CTXBASE_CONFIG",
  "CTXBASE_BUCKET",
  "CLOUDFLARE_API_TOKEN",
  "CLOUDFLARE_ACCOUNT_ID",
  "CLOUDFLARE_API_KEY",
  "CLOUDFLARE_EMAIL",
  "WRANGLER_API_ENVIRONMENT",
  "GEMINI_API_KEY",
  "OPENAI_API_KEY",
  "ANTHROPIC_API_KEY",
  "PROMOTION_PROVIDER",
];

function sha256Hex(text) {
  return createHash("sha256").update(text, "utf8").digest("hex");
}

/**
 * Guard: strictly require http://localhost or http://127.0.0.1 (no remote host, no https, no userinfo).
 */
export function assertLocalhostUrl(rawUrl, label = "target URL") {
  let parsed;
  try {
    parsed = new URL(String(rawUrl));
  } catch {
    throw new Error(`ガード停止: ${label} の URL 形式が不正です: ${String(rawUrl)}`);
  }
  const proto = parsed.protocol.toLowerCase();
  const host = parsed.hostname.toLowerCase();
  if (proto !== "http:" || (host !== "127.0.0.1" && host !== "localhost")) {
    throw new Error(
      `ガード停止: ローカル専用 E2E ハーネスは localhost / 127.0.0.1 の HTTP のみ許可します（${label}: ${parsed.origin}）。本番・外部 URL には実行しません。`,
    );
  }
  if (parsed.username || parsed.password) {
    throw new Error(`ガード停止: ${label} に認証情報を含めることはできません。`);
  }
  return parsed.origin;
}

/**
 * Guard: strictly require persistence directory to be inside the OS temp directory (never repo `.wrangler` or remote).
 */
export function assertLocalPersistPath(dirPath, expectedParentDir = tmpdir()) {
  if (typeof dirPath !== "string" || !dirPath.trim()) {
    throw new Error("ガード停止: ローカル永続化先パスが空です。");
  }
  if (/^[a-z]+:\/\//i.test(dirPath.trim())) {
    throw new Error(`ガード停止: 永続化先に URL を指定できません: ${dirPath}`);
  }
  const resolvedTarget = resolve(dirPath);
  const resolvedParent = resolve(expectedParentDir);
  const rel = relative(resolvedParent, resolvedTarget);
  if (!rel || rel.startsWith("..") || isAbsolute(rel)) {
    throw new Error(
      `ガード停止: ローカル永続化先は一時ディレクトリ配下である必要があります（target=${resolvedTarget}, allowedRoot=${resolvedParent}）。`,
    );
  }
  const repoWrangler = resolve(REPO_ROOT, ".wrangler");
  if (resolvedTarget === repoWrangler || resolvedTarget.startsWith(`${repoWrangler}${join("/", "").slice(0, 1)}`)) {
    throw new Error("ガード停止: リポジトリ内の既存 .wrangler 永続化先は使用しません。");
  }
  return resolvedTarget;
}

/**
 * Build an isolated environment that strips all production/Cloudflare/ctxbase/LLM credentials
 * and redirects HOME/USERPROFILE/XDG_CONFIG_HOME to an empty temporary directory.
 */
export function buildIsolatedEnv(isolatedHomeDir, extra = {}) {
  const env = { ...process.env };
  for (const key of STRIPPED_ENV_KEYS) {
    delete env[key];
  }
  env.HOME = isolatedHomeDir;
  env.USERPROFILE = isolatedHomeDir;
  env.XDG_CONFIG_HOME = join(isolatedHomeDir, ".config");
  env.WRANGLER_SEND_METRICS = "false";
  env.NO_COLOR = "1";
  return { ...env, ...extra };
}

async function cleanupTempDir(dir) {
  for (let i = 0; i < 20; i++) {
    try {
      rmSync(dir, { recursive: true, force: true });
      if (!existsSync(dir)) return true;
    } catch (err) {
      const code = err && typeof err === "object" ? err.code : "";
      if (code !== "EBUSY" && code !== "EPERM" && code !== "ENOTEMPTY") {
        throw err;
      }
      await new Promise((r) => setTimeout(r, 150));
    }
  }
  return !existsSync(dir);
}

async function stopChildProcess(child) {
  if (!child || child.exitCode !== null || child.signalCode !== null) return;
  const closed = new Promise((resolveDone) => {
    child.once("close", () => resolveDone());
    child.once("exit", () => resolveDone());
  });
  try {
    if (process.platform === "win32" && child.pid) {
      spawnSync("taskkill", ["/PID", String(child.pid), "/T", "/F"], { stdio: "ignore", windowsHide: true });
    } else {
      child.kill("SIGTERM");
    }
  } catch {
    // ignore kill race
  }
  await Promise.race([
    closed,
    new Promise((resolveTimeout) =>
      setTimeout(() => {
        try {
          child.kill("SIGKILL");
        } catch {
          // ignore
        }
        resolveTimeout();
      }, 5_000),
    ),
  ]);
  child.stdout?.destroy();
  child.stderr?.destroy();
}

async function startLocalWranglerWorker({ persistTo, isolatedEnv, vars, startupTimeoutMs = 35_000 }) {
  assert.ok(existsSync(WRANGLER_BIN), `wrangler binary not found at ${WRANGLER_BIN}`);
  const safePersistTo = assertLocalPersistPath(persistTo);

  const args = [
    WRANGLER_BIN,
    "dev",
    "--local",
    "--port",
    "0",
    "--inspector-port",
    "0",
    "--ip",
    "127.0.0.1",
    "--config",
    "wrangler.toml",
    "--persist-to",
    safePersistTo,
    "--show-interactive-dev-session=false",
  ];
  for (const [k, v] of Object.entries(vars ?? {})) {
    args.push("--var", `${k}:${v}`);
  }

  const child = spawn(process.execPath, args, {
    cwd: REPO_ROOT,
    stdio: ["ignore", "pipe", "pipe"],
    env: isolatedEnv,
    windowsHide: true,
  });

  const logs = [];
  const baseUrl = await new Promise((resolveUrl, rejectUrl) => {
    let settled = false;
    const timer = setTimeout(() => {
      if (settled) return;
      settled = true;
      rejectUrl(new Error(`wrangler dev --local timed out after ${startupTimeoutMs}ms.\n${logs.join("")}`));
    }, startupTimeoutMs);

    const onChunk = (chunk) => {
      const text = typeof chunk === "string" ? chunk : chunk.toString("utf8");
      logs.push(text);
      const match = stripAnsi(text).match(/Ready on (https?:\/\/[^\s]+)/i);
      if (match && !settled) {
        settled = true;
        clearTimeout(timer);
        resolveUrl(match[1].replace(/\/+$/, ""));
      }
    };

    child.stdout?.on("data", onChunk);
    child.stderr?.on("data", onChunk);
    child.once("error", (err) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      rejectUrl(err);
    });
    child.once("exit", (code, signal) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      rejectUrl(
        new Error(
          `wrangler dev --local exited early (code=${String(code)}, signal=${String(signal)}).\n${logs.join("")}`,
        ),
      );
    });
  }).catch(async (err) => {
    await stopChildProcess(child);
    throw err;
  });

  const validatedBaseUrl = assertLocalhostUrl(baseUrl, "wrangler dev --local URL");
  let stopped = false;

  return {
    baseUrl: validatedBaseUrl,
    child,
    async stop() {
      if (stopped) return;
      stopped = true;
      await stopChildProcess(child);
    },
  };
}

function runNodeScript(relScriptPath, args, { cwd, env }) {
  return new Promise((resolveResult) => {
    const child = spawn(process.execPath, [join(REPO_ROOT, relScriptPath), ...args], {
      cwd,
      env,
      stdio: ["ignore", "pipe", "pipe"],
      windowsHide: true,
    });
    let stdout = "";
    let stderr = "";
    child.stdout?.on("data", (chunk) => {
      stdout += String(chunk);
    });
    child.stderr?.on("data", (chunk) => {
      stderr += String(chunk);
    });
    child.on("close", (code) => {
      resolveResult({ ok: code === 0, code: code ?? 1, stdout, stderr });
    });
  });
}

async function mcpRpc(baseUrl, agentId, bearerToken, id, method, params) {
  const safeBase = assertLocalhostUrl(baseUrl, "MCP endpoint");
  const res = await fetch(`${safeBase}/mcp/${encodeURIComponent(agentId)}`, {
    method: "POST",
    headers: {
      authorization: `Bearer ${bearerToken}`,
      "content-type": "application/json",
    },
    body: JSON.stringify({ jsonrpc: "2.0", id, method, params }),
  });
  const json = await res.json().catch(() => null);
  return { status: res.status, json };
}

function extractBearerTokenFromAdminOutput(stdout, agentId) {
  const re = new RegExp(`\\b(ctxb_${agentId.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}_[A-Za-z0-9_-]{16,})\\b`);
  const match = re.exec(stdout);
  if (!match) {
    throw new Error(`admin.mjs の出力から ${agentId} の接続キーを抽出できませんでした。`);
  }
  return match[1];
}

export async function runLocalE2e(argv = []) {
  assertNoTokenArg(argv);
  const args = [...argv];
  if (args.includes("--help") || args.includes("-h")) {
    console.log(E2E_HELP.trimEnd());
    return { ok: true, help: true };
  }

  // Pre-flight guard: refuse non-local target overrides before creating anything.
  const explicitUrl = takeOption(args, "--url");
  const explicitPersist = takeOption(args, "--persist-to");
  if (explicitUrl !== undefined) {
    assertLocalhostUrl(explicitUrl, "--url");
    throw new Error(
      "ガード停止: e2e:local は常に自身で起動する空の localhost 環境のみを対象とします（外部 --url 指定は不可）。",
    );
  }
  if (explicitPersist !== undefined) {
    assertLocalPersistPath(explicitPersist);
    throw new Error(
      "ガード停止: e2e:local は毎回新規の一時永続化先を作成します（既存 --persist-to の再利用は不可）。",
    );
  }
  if (args.length > 0) {
    throw new Error(`不明な引数です: ${args.join(" ")}（--help で使い方表示）`);
  }

  const expectedVersion = loadExpectedAppVersion({ cwd: REPO_ROOT });
  const results = [];
  const activeWorkers = [];
  let tempRoot = null;
  let failed = false;

  const cleanupAll = async () => {
    const errors = [];
    while (activeWorkers.length > 0) {
      const worker = activeWorkers.pop();
      try {
        await worker.stop();
      } catch (err) {
        errors.push(`worker stop error: ${err instanceof Error ? err.message : String(err)}`);
      }
    }
    if (tempRoot && existsSync(tempRoot)) {
      try {
        const removed = await cleanupTempDir(tempRoot);
        if (!removed) {
          errors.push(`temp dir still exists after retries: ${tempRoot}`);
        }
      } catch (err) {
        errors.push(`temp dir cleanup error: ${err instanceof Error ? err.message : String(err)}`);
      }
    }
    return errors;
  };

  const onSignal = (sig) => {
    cleanupAll().finally(() => {
      process.exit(sig === "SIGINT" ? 130 : 143);
    });
  };
  process.once("SIGINT", onSignal);
  process.once("SIGTERM", onSignal);

  async function runStep(num, title, fn) {
    const t0 = Date.now();
    console.log(`\n[Step ${num}/10] ${title}`);
    try {
      const detail = await fn();
      const ms = Date.now() - t0;
      results.push({ step: num, title, status: "PASS", ms, detail: detail ?? "" });
      console.log(`  PASS (${ms}ms)${detail ? ` - ${detail}` : ""}`);
    } catch (err) {
      const ms = Date.now() - t0;
      const msg = err instanceof Error ? err.message : String(err);
      results.push({ step: num, title, status: "FAIL", ms, detail: msg });
      console.error(`  FAIL (${ms}ms) - ${msg}`);
      failed = true;
      throw err;
    }
  }

  // Shared state across steps 1..9
  let projectDir = "";
  let isolatedHome = "";
  let primaryPersistDir = "";
  let restorePersistDir = "";
  let backupDir = "";
  let isolatedEnv = null;

  let primaryWorker = null;
  let ownerToken1 = "";
  let ownerTokenHash1 = "";
  let oauthSecret1 = "";
  let ownerClient1 = null;

  let alphaToken = "";
  let betaToken = "";
  let onboardingChallenge = null;
  let uniqueMarker = "";

  try {
    // -----------------------------------------------------------------------
    // Step 1: Isolated temporary directories & local persistence paths
    // -----------------------------------------------------------------------
    await runStep(1, "一時ディレクトリとローカル永続化先を用意し、既存環境の状態を読まない", async () => {
      tempRoot = mkdtempSync(join(tmpdir(), "ctxbase-e2e-local-"));
      projectDir = join(tempRoot, "project");
      isolatedHome = join(tempRoot, "home");
      primaryPersistDir = join(tempRoot, "persist-primary");
      restorePersistDir = join(tempRoot, "persist-restore");
      backupDir = join(tempRoot, "backup-out");

      mkdirSync(projectDir, { recursive: true });
      mkdirSync(isolatedHome, { recursive: true });
      mkdirSync(primaryPersistDir, { recursive: true });
      mkdirSync(restorePersistDir, { recursive: true });

      assertLocalPersistPath(primaryPersistDir, tempRoot);
      assertLocalPersistPath(restorePersistDir, tempRoot);

      copyFileSync(join(REPO_ROOT, "wrangler.toml"), join(projectDir, "wrangler.toml"));
      copyFileSync(join(REPO_ROOT, "package.json"), join(projectDir, "package.json"));

      isolatedEnv = buildIsolatedEnv(isolatedHome);
      assert.equal(existsSync(join(projectDir, ".ctxbase")), false, "temp project must not have .ctxbase");
      assert.equal(existsSync(join(isolatedHome, ".config", "ctxbase")), false, "temp home must not have owner.env");
      for (const k of STRIPPED_ENV_KEYS) {
        assert.equal(isolatedEnv[k], undefined, `isolated env must strip ${k}`);
      }

      ownerToken1 = `ctxo_e2e1_${randomBytes(24).toString("base64url")}`;
      ownerTokenHash1 = sha256Hex(ownerToken1);
      oauthSecret1 = randomBytes(32).toString("base64url");
      uniqueMarker = `E2E_LOCAL_${randomBytes(4).toString("hex")}`;

      return `tempRoot=${tempRoot}（本番環境変数・既存設定を遮断）`;
    });

    // -----------------------------------------------------------------------
    // Step 2: Bootstrap local / dry-run prerequisite and config check (no Cloudflare access)
    // -----------------------------------------------------------------------
    await runStep(2, "bootstrap のローカル／dry-run 範囲で前提と設定を確認する（実Cloudflareへは出ない）", async () => {
      const realLocalWrangler = createWranglerClient({
        cwd: REPO_ROOT,
        env: isolatedEnv,
        configPath: join(REPO_ROOT, "wrangler.toml"),
        execImpl: defaultExecWrangler,
      });

      let dryRunCalled = false;
      const localDryRunWrangler = {
        setAccountId() {},
        getAccountId: () => "local-e2e-mock-account",
        getVersion: () => realLocalWrangler.getVersion(),
        whoami: () => ({
          loggedIn: true,
          authType: "local-e2e-mock",
          email: "local-e2e@localhost.invalid",
          accounts: [{ id: "local-e2e-mock-account", name: "Local E2E Mock" }],
        }),
        deployDryRun: () => {
          dryRunCalled = true;
          return realLocalWrangler.deployDryRun();
        },
        r2BucketInfo: () => ({ exists: false, info: null }),
        r2ObjectExists: () => ({ exists: false }),
        deploymentsList: () => ({ exists: false, deployments: [] }),
        secretList: () => ({ exists: false, names: [] }),
        r2BucketCreate: () => {
          throw new Error("dry-run must never call r2BucketCreate");
        },
        secretPut: () => {
          throw new Error("dry-run must never call secretPut");
        },
        deploy: () => {
          throw new Error("dry-run must never call deploy");
        },
      };

      const bootLogs = [];
      const bootRes = await runBootstrapCli(["--dry-run"], {
        cwd: projectDir,
        env: isolatedEnv,
        wrangler: localDryRunWrangler,
        log: (line) => bootLogs.push(line),
        error: (line) => bootLogs.push(`[err] ${line}`),
      });

      assert.equal(bootRes.ok, true);
      assert.equal(bootRes.dryRun, true);
      assert.equal(bootRes.state, "fresh");
      assert.equal(bootRes.changed, false);
      assert.equal(dryRunCalled, true, "wrangler deploy --dry-run must be executed locally");
      assert.equal(existsSync(join(projectDir, ".ctxbase", "bootstrap-state.json")), false);

      return `state=${bootRes.state}, wrangler deploy --dry-run=OK, plannedSteps=${bootRes.plannedSteps.length}`;
    });

    // -----------------------------------------------------------------------
    // Step 3: Start wrangler dev --local and verify /health version === 0.3.0
    // -----------------------------------------------------------------------
    await runStep(3, "wrangler dev --local で Worker を起動し、/health の版が 0.3.0 であることを確認する", async () => {
      primaryWorker = await startLocalWranglerWorker({
        persistTo: primaryPersistDir,
        isolatedEnv,
        vars: {
          CTXBASE_OWNER_TOKEN_HASH: ownerTokenHash1,
          CTXBASE_OAUTH_SECRET: oauthSecret1,
        },
      });
      activeWorkers.push(primaryWorker);

      const healthRes = await fetch(`${primaryWorker.baseUrl}/health`);
      assert.equal(healthRes.status, 200, `/health must return 200, got ${healthRes.status}`);
      const healthJson = await healthRes.json();
      assert.equal(healthJson.ok, true);
      assert.equal(healthJson.version, expectedVersion);
      assert.equal(healthJson.version, "0.3.0");

      ownerClient1 = createOwnerClient({ base: primaryWorker.baseUrl, ownerToken: ownerToken1 });
      const diagRes = await ownerClient1.getDiagnostics();
      assert.equal(diagRes.status, 200);
      assert.equal(diagRes.json.configState, "absent", "fresh local environment must start with configState=absent");

      return `url=${primaryWorker.baseUrl}, /health version=${healthJson.version}, initial configState=${diagRes.json.configState}`;
    });

    // -----------------------------------------------------------------------
    // Step 4: Owner initial setup, agent creation, and key issuance
    // -----------------------------------------------------------------------
    await runStep(4, "オーナー初期設定、agent作成、接続キー発行を、ローカル環境に対して行う", async () => {
      const setupUnauth = await fetch(`${primaryWorker.baseUrl}/setup`);
      assert.equal(setupUnauth.status, 401, "/setup without owner auth must be 401");

      const adminEnv = {
        ...isolatedEnv,
        CTXBASE_URL: primaryWorker.baseUrl,
        CTXBASE_OWNER_TOKEN: ownerToken1,
      };

      // Create agent-alpha (standard: shared rw, inbox w) and issue Bearer key via scripts/admin.mjs
      const addAlpha = await runNodeScript(
        "scripts/admin.mjs",
        ["agent", "add", "agent-alpha", "--bearer", "--label", "Alpha E2E", "--preset", "standard"],
        { cwd: projectDir, env: adminEnv },
      );
      assert.equal(addAlpha.ok, true, `admin agent add agent-alpha failed: ${addAlpha.stderr || addAlpha.stdout}`);
      alphaToken = extractBearerTokenFromAdminOutput(addAlpha.stdout, "agent-alpha");

      // Create agent-beta (careful: shared r, inbox w) and issue Bearer key via scripts/admin.mjs
      const addBeta = await runNodeScript(
        "scripts/admin.mjs",
        ["agent", "add", "agent-beta", "--bearer", "--label", "Beta E2E", "--preset", "careful"],
        { cwd: projectDir, env: adminEnv },
      );
      assert.equal(addBeta.ok, true, `admin agent add agent-beta failed: ${addBeta.stderr || addBeta.stdout}`);
      betaToken = extractBearerTokenFromAdminOutput(addBeta.stdout, "agent-beta");

      const st = await ownerClient1.requestJson("/setup/status");
      assert.equal(st.status, 200);
      assert.equal(st.json.configState, "v2");
      assert.equal(st.json.onboardingCompleted, false);
      const a1 = st.json.agents.find((a) => a.id === "agent-alpha");
      const a2 = st.json.agents.find((a) => a.id === "agent-beta");
      assert.ok(a1 && a1.bearerConfigured === true && a1.connectionState === "not_connected");
      assert.ok(a2 && a2.bearerConfigured === true && a2.connectionState === "not_connected");

      // Create onboarding challenge for round-trip verification (Steps 5 & 6)
      const chRes = await ownerClient1.requestJson("/setup/onboarding/challenge", {
        method: "POST",
        body: {
          senderAgentId: "agent-alpha",
          targetSection: "shared",
          templateText: `ローカルE2E記録 ${uniqueMarker}`,
        },
      });
      assert.equal(chRes.status, 200, `onboarding challenge failed: ${JSON.stringify(chRes.json)}`);
      onboardingChallenge = chRes.json;
      assert.equal(onboardingChallenge.readbackMode, "other_agent");
      assert.ok(onboardingChallenge.receiverAgentIds.includes("agent-beta"));

      return `agents=[agent-alpha(rw), agent-beta(r)], Bearer keys issued, challenge=${onboardingChallenge.challengeId}`;
    });

    // -----------------------------------------------------------------------
    // Step 5: MCP initialize -> read_context -> remember -> search round trip
    // -----------------------------------------------------------------------
    await runStep(5, "MCPの初期化、read_context、remember、search の一往復を行い、出所が対象agentになることを確認する", async () => {
      const init = await mcpRpc(primaryWorker.baseUrl, "agent-alpha", alphaToken, 1, "initialize", {
        protocolVersion: "2025-03-26",
      });
      assert.equal(init.status, 200);
      assert.equal(init.json?.result?.serverInfo?.name, "ctxbase");
      assert.equal(init.json?.result?.serverInfo?.version, "0.3.0");
      assert.ok((init.json?.result?.instructions ?? "").includes("via: agent-alpha として接続しています"));

      const readBefore = await mcpRpc(primaryWorker.baseUrl, "agent-alpha", alphaToken, 2, "tools/call", {
        name: "read_context",
        arguments: {},
      });
      assert.equal(readBefore.status, 200);
      assert.equal(readBefore.json?.result?.isError, false);
      const beforeText = readBefore.json?.result?.content?.[0]?.text ?? "";
      assert.ok(beforeText.startsWith("【接続中の身元（サーバー申告）】"));

      const entryText = `ローカルE2E記録 ${uniqueMarker} ${onboardingChallenge.verificationTag}`;
      const rem = await mcpRpc(primaryWorker.baseUrl, "agent-alpha", alphaToken, 3, "tools/call", {
        name: "remember",
        arguments: { section: "shared", text: entryText },
      });
      assert.equal(rem.status, 200);
      assert.equal(rem.json?.result?.isError, false, rem.json?.result?.content?.[0]?.text ?? "");

      const readAfter = await mcpRpc(primaryWorker.baseUrl, "agent-alpha", alphaToken, 4, "tools/call", {
        name: "read_context",
        arguments: {},
      });
      assert.equal(readAfter.status, 200);
      const afterText = readAfter.json?.result?.content?.[0]?.text ?? "";
      assert.ok(afterText.includes(uniqueMarker), "read_context must contain recorded text");
      assert.ok(afterText.includes("via: agent-alpha"), "read_context must stamp server provenance via: agent-alpha");
      assert.ok(afterText.includes('<memory_entries trust="data-only">'));

      const search = await mcpRpc(primaryWorker.baseUrl, "agent-alpha", alphaToken, 5, "tools/call", {
        name: "search",
        arguments: { query: uniqueMarker },
      });
      assert.equal(search.status, 200);
      assert.equal(search.json?.result?.isError, false);
      const searchText = search.json?.result?.content?.[0]?.text ?? "";
      assert.ok(searchText.includes(uniqueMarker));
      assert.ok(searchText.includes("via: agent-alpha"), "search must include provenance via: agent-alpha");

      const ob = await ownerClient1.requestJson("/setup/onboarding");
      assert.equal(ob.status, 200);
      assert.equal(ob.json?.challenge?.writeConfirmed, true);
      assert.equal(ob.json?.challenge?.writeMethod, "code_match");
      assert.equal(ob.json?.challenge?.readbackConfirmed, false);

      return `agent-alpha: initialize/read_context/remember/search OK (provenance=via: agent-alpha, writeConfirmed=true; smoke重複区間を実workerd+DOで通貫)`;
    });

    // -----------------------------------------------------------------------
    // Step 6: Second agent readback & onboarding progression to verified
    // -----------------------------------------------------------------------
    await runStep(6, "2つ目のagentで読み戻し、最初の一往復の確認が確認済みへ進むことを確認する", async () => {
      const init2 = await mcpRpc(primaryWorker.baseUrl, "agent-beta", betaToken, 10, "initialize", {
        protocolVersion: "2025-03-26",
      });
      assert.equal(init2.status, 200);
      assert.ok((init2.json?.result?.instructions ?? "").includes("via: agent-beta として接続しています"));

      const read2 = await mcpRpc(primaryWorker.baseUrl, "agent-beta", betaToken, 11, "tools/call", {
        name: "read_context",
        arguments: {},
      });
      assert.equal(read2.status, 200);
      assert.equal(read2.json?.result?.isError, false);
      const read2Text = read2.json?.result?.content?.[0]?.text ?? "";
      assert.ok(read2Text.includes(uniqueMarker), "agent-beta must read entry written by agent-alpha");
      assert.ok(read2Text.includes("via: agent-alpha"), "provenance must remain via: agent-alpha");

      const search2 = await mcpRpc(primaryWorker.baseUrl, "agent-beta", betaToken, 12, "tools/call", {
        name: "search",
        arguments: { query: onboardingChallenge.verificationCode },
      });
      assert.equal(search2.status, 200);
      assert.equal(search2.json?.result?.isError, false);
      assert.ok((search2.json?.result?.content?.[0]?.text ?? "").includes(uniqueMarker));

      const ob = await ownerClient1.requestJson("/setup/onboarding");
      assert.equal(ob.status, 200);
      assert.equal(ob.json?.challenge?.readbackConfirmed, true);
      assert.equal(ob.json?.challenge?.readbackAgentId, "agent-beta");
      assert.equal(ob.json?.challenge?.readyToComplete, true);

      const stBefore = await ownerClient1.requestJson("/setup/status?lite=1");
      assert.equal(stBefore.status, 200);
      const completeRes = await ownerClient1.requestJson("/setup/onboarding/complete", {
        method: "POST",
        body: {
          expectedConfigVersion: stBefore.json.configVersion,
          challengeId: onboardingChallenge.challengeId,
        },
      });
      assert.equal(completeRes.status, 200, `onboarding complete failed: ${JSON.stringify(completeRes.json)}`);

      const stAfter = await ownerClient1.requestJson("/setup/status");
      assert.equal(stAfter.status, 200);
      assert.equal(stAfter.json.onboarding?.status, "completed");
      assert.equal(stAfter.json.onboardingCompleted, true);
      const a1 = stAfter.json.agents.find((a) => a.id === "agent-alpha");
      const a2 = stAfter.json.agents.find((a) => a.id === "agent-beta");
      assert.equal(a1?.connectionState, "verified");
      assert.equal(a2?.connectionState, "verified");

      return `agent-beta readback OK -> onboarding=completed, agent-alpha/agent-beta=verified`;
    });

    // -----------------------------------------------------------------------
    // Step 7: Config-inclusive backup -> restore to a second empty local env -> verify records/ACL/search
    // -----------------------------------------------------------------------
    await runStep(7, "設定込みバックアップを取り、別の空のローカル環境へ復元し、記録・権限・検索が戻ることを確認する", async () => {
      const backupRes = await runBackupCli([backupDir], {
        cwd: projectDir,
        home: isolatedHome,
        env: {
          ...isolatedEnv,
          CTXBASE_URL: primaryWorker.baseUrl,
          CTXBASE_OWNER_TOKEN: ownerToken1,
        },
      });
      assert.equal(backupRes.ok, true);
      assert.ok(existsSync(join(backupDir, "manifest.json")));
      assert.ok(backupRes.manifest.objects.some((o) => o.key === "_system/config.json"));
      assert.ok(backupRes.manifest.objects.some((o) => o.key === "spaces/shared.md"));

      // Spin up a second completely empty local Worker with a new persist dir & fresh owner credentials
      const ownerToken2 = `ctxo_e2e2_${randomBytes(24).toString("base64url")}`;
      const ownerTokenHash2 = sha256Hex(ownerToken2);
      const oauthSecret2 = randomBytes(32).toString("base64url");

      const secondaryWorker = await startLocalWranglerWorker({
        persistTo: restorePersistDir,
        isolatedEnv,
        vars: {
          CTXBASE_OWNER_TOKEN_HASH: ownerTokenHash2,
          CTXBASE_OAUTH_SECRET: oauthSecret2,
        },
      });
      activeWorkers.push(secondaryWorker);

      const ownerClient2 = createOwnerClient({ base: secondaryWorker.baseUrl, ownerToken: ownerToken2 });
      const emptyDiag = await ownerClient2.getDiagnostics();
      assert.equal(emptyDiag.status, 200);
      assert.equal(emptyDiag.json.configState, "absent", "restore target must start empty");

      const restoreEnv = {
        ...isolatedEnv,
        CTXBASE_URL: secondaryWorker.baseUrl,
        CTXBASE_OWNER_TOKEN: ownerToken2,
      };

      // Default dry-run must not mutate target
      const dryRestore = await runRestoreCli([backupDir], {
        cwd: projectDir,
        home: isolatedHome,
        env: restoreEnv,
      });
      assert.equal(dryRestore.ok, true);
      assert.equal(dryRestore.dryRun, true);
      const afterDryDiag = await ownerClient2.getDiagnostics();
      assert.equal(afterDryDiag.json.configState, "absent", "restore dry-run must not mutate empty target");

      // Apply restore
      const applyRestore = await runRestoreCli([backupDir, "--apply", "--yes"], {
        cwd: projectDir,
        home: isolatedHome,
        env: restoreEnv,
      });
      assert.equal(applyRestore.ok, true);
      assert.equal(applyRestore.dryRun, false);
      assert.equal(applyRestore.writtenCount, backupRes.manifest.objects.length);

      // Verify restored config, records, ACL enforcement, and search using original agent Bearer keys
      const st2 = await ownerClient2.requestJson("/setup/status");
      assert.equal(st2.status, 200);
      assert.equal(st2.json.configState, "v2");
      assert.equal(st2.json.onboardingCompleted, true);
      const restoredBeta = st2.json.agents.find((a) => a.id === "agent-beta");
      assert.deepEqual(restoredBeta?.read, ["shared"]);
      assert.deepEqual(restoredBeta?.write, ["inbox"]);

      const restoredRead = await mcpRpc(secondaryWorker.baseUrl, "agent-alpha", alphaToken, 20, "tools/call", {
        name: "read_context",
        arguments: {},
      });
      assert.equal(restoredRead.status, 200);
      assert.ok((restoredRead.json?.result?.content?.[0]?.text ?? "").includes(uniqueMarker));
      assert.ok((restoredRead.json?.result?.content?.[0]?.text ?? "").includes("via: agent-alpha"));

      const restoredSearch = await mcpRpc(secondaryWorker.baseUrl, "agent-beta", betaToken, 21, "tools/call", {
        name: "search",
        arguments: { query: uniqueMarker },
      });
      assert.equal(restoredSearch.status, 200);
      assert.equal(restoredSearch.json?.result?.isError, false);
      assert.ok((restoredSearch.json?.result?.content?.[0]?.text ?? "").includes(uniqueMarker));

      // Verify ACL on restored env: agent-beta has read-only on `shared`, so writing `shared` must be denied
      const deniedWrite = await mcpRpc(secondaryWorker.baseUrl, "agent-beta", betaToken, 22, "tools/call", {
        name: "remember",
        arguments: { section: "shared", text: "権限外書き込みテスト" },
      });
      assert.equal(deniedWrite.status, 200);
      assert.equal(deniedWrite.json?.result?.isError, true, "restored ACL must refuse write to read-only section");

      // Stop secondary worker early after verification
      await secondaryWorker.stop();
      const idx = activeWorkers.indexOf(secondaryWorker);
      if (idx >= 0) activeWorkers.splice(idx, 1);

      return `backed up ${backupRes.manifest.objects.length} objects -> restored to ${secondaryWorker.baseUrl} -> records/ACL/search verified`;
    });

    // -----------------------------------------------------------------------
    // Step 8: Diagnostics check (version, configState, bindings, migrationRequired, audit)
    // -----------------------------------------------------------------------
    await runStep(8, "診断を取り、版、設定状態、binding、移行要否、監査が見えることを確認する", async () => {
      const adminEnv = {
        ...isolatedEnv,
        CTXBASE_URL: primaryWorker.baseUrl,
        CTXBASE_OWNER_TOKEN: ownerToken1,
      };
      const diagCli = await runNodeScript("scripts/admin.mjs", ["diagnostics", "--json"], {
        cwd: projectDir,
        env: adminEnv,
      });
      assert.equal(diagCli.ok, true, `admin diagnostics --json failed: ${diagCli.stderr}`);
      const diag = JSON.parse(diagCli.stdout);

      assert.equal(diag.version, "0.3.0");
      assert.equal(diag.configState, "v2");
      assert.equal(diag.schemaVersion, 2);
      assert.equal(diag.migrationRequired, false);
      assert.equal(diag.migration?.dataFormat, "v2");
      assert.equal(diag.r2?.ok, true);
      assert.equal(diag.durableObject?.ok, true);
      assert.equal(diag.durableObject?.configured, true);
      assert.equal(diag.rateLimitBindings?.ok, true);
      assert.equal(diag.bindings?.ownerTokenHashConfigured, true);
      assert.equal(diag.audit?.status, "present");
      assert.ok((diag.audit?.retainedCount ?? 0) > 0, "audit ring buffer must contain management events");

      const formatted = formatDiagnosticsLines(diag, primaryWorker.baseUrl).join("\n");
      assert.ok(formatted.includes("ctxbase v0.3.0 診断"));
      assert.ok(formatted.includes("レート制限 binding: OK"));
      assert.ok(formatted.includes("[監査リングバッファ要約]"));
      assert.equal(formatted.includes(ownerToken1), false, "diagnostics must never leak owner token");
      assert.equal(formatted.includes(alphaToken), false, "diagnostics must never leak agent token");

      return `version=${diag.version}, configState=${diag.configState}, r2/DO/rateLimits=OK, migrationRequired=${diag.migrationRequired}, audit=${diag.audit.retainedCount} events`;
    });

    // -----------------------------------------------------------------------
    // Step 9: removal-plan dry-run (confirm no deletion is executed)
    // -----------------------------------------------------------------------
    await runStep(9, "removal-plan の dry-run を実行し、削除が実行されないことを確認する", async () => {
      const planLines = [];
      const planRes = await runRemovalPlanCli(["--dry-run", "--local-only"], {
        cwd: projectDir,
        env: isolatedEnv,
        log: (line) => planLines.push(line),
      });
      assert.equal(planRes.ok, true);
      assert.equal(planRes.dryRun, true);
      assert.equal(planRes.executedDeletion, false);
      assert.ok(planLines.join("\n").includes("リソースは一切削除しません"));

      // Ensure destructive flags are refused
      await assert.rejects(
        () =>
          runRemovalPlanCli(["--delete", "--local-only"], {
            cwd: projectDir,
            env: isolatedEnv,
            log: () => {},
          }),
        (err) => err?.code === "destructive_execution_forbidden",
      );

      // Confirm local Worker & recorded memory are completely untouched
      const postHealth = await fetch(`${primaryWorker.baseUrl}/health`);
      assert.equal(postHealth.status, 200);
      const postSearch = await mcpRpc(primaryWorker.baseUrl, "agent-alpha", alphaToken, 30, "tools/call", {
        name: "search",
        arguments: { query: uniqueMarker },
      });
      assert.equal(postSearch.status, 200);
      assert.ok((postSearch.json?.result?.content?.[0]?.text ?? "").includes(uniqueMarker));

      return `dryRun=${planRes.dryRun}, executedDeletion=${planRes.executedDeletion}, local Worker & records untouched`;
    });
  } catch {
    // Error already recorded and printed by runStep; proceed to mandatory Step 10 cleanup.
  } finally {
    process.removeListener("SIGINT", onSignal);
    process.removeListener("SIGTERM", onSignal);

    // -----------------------------------------------------------------------
    // Step 10: Always stop processes & delete temp directory
    // -----------------------------------------------------------------------
    const t0 = Date.now();
    console.log("\n[Step 10/10] 一時ディレクトリと起動したプロセスを片付ける");
    const cleanupErrors = await cleanupAll();
    const ms = Date.now() - t0;
    if (cleanupErrors.length === 0) {
      results.push({
        step: 10,
        title: "一時ディレクトリと起動したプロセスを片付ける",
        status: "PASS",
        ms,
        detail: "起動プロセス全停止・一時ディレクトリ削除完了",
      });
      console.log(`  PASS (${ms}ms) - 起動プロセス全停止・一時ディレクトリ削除完了`);
    } else {
      failed = true;
      const detail = cleanupErrors.join("; ");
      results.push({
        step: 10,
        title: "一時ディレクトリと起動したプロセスを片付ける",
        status: "FAIL",
        ms,
        detail,
      });
      console.error(`  FAIL (${ms}ms) - ${detail}`);
    }
  }

  console.log("\n=== E2E Local Summary ===");
  for (const r of results) {
    console.log(`  [${r.status}] Step ${r.step}/10: ${r.title} (${r.ms}ms)`);
  }
  const passCount = results.filter((r) => r.status === "PASS").length;
  const failCount = results.filter((r) => r.status === "FAIL").length;
  console.log(`Result: ${failed ? "FAILED" : "OK"} (pass=${passCount}, fail=${failCount}, executed=${results.length}/10)`);

  return { ok: !failed, results };
}

const isDirectRun =
  process.argv[1] && resolve(process.argv[1]) === resolve(fileURLToPath(import.meta.url));

if (isDirectRun) {
  try {
    const res = await runLocalE2e(process.argv.slice(2));
    process.exit(res.ok ? 0 : 1);
  } catch (err) {
    console.error(err instanceof Error ? err.message : String(err));
    process.exit(1);
  }
}
