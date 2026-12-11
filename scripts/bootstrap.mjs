#!/usr/bin/env node
// ctxbase bootstrap: fresh-environment setup with strict existing-resource protection (spec §3.F, §2.1-10, §2.5).
//
// Usage:
//   npm run bootstrap -- [--dry-run] [--yes] [--url <URL>] [--account-id <ID>] [--config <path>]
//
// Invariants:
// - Fresh setup only (NEVER replaces or overwrites an existing environment; updates use
//   single-purpose commands: backup, deploy, migrate, restore, reset-owner-token, admin).
// - `wrangler.toml` is the single source of truth (no `CTXBASE_BUCKET` override; never mutates
//   Git-tracked files).
// - Never regenerates existing Secrets silently.
// - When generating a new owner token, displays it ONCE and requires save confirmation BEFORE
//   registering any Secret (so a later deploy failure can never lose the token).
// - `--dry-run` neither generates nor displays any token/secret and mutates nothing.
// - Local resume state `.ctxbase/bootstrap-state.json` stores ONLY non-sensitive metadata
//   (accountId, workerName, bucketName, completedSteps, url) — NEVER tokens, secrets, or hashes.
// - Only reports completion after bounded-retry verification of `GET /health` (`{ ok: true, version }`)
//   and authenticated `GET /setup/diagnostics`.

import { createHash, randomBytes } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

import {
  OwnerCliError,
  assertNoTokenArg,
  confirmDestructive,
  loadOwnerEnvFiles,
  takeBool,
  takeOption,
  validateOwnerUrl,
} from "./lib/owner-client.mjs";
import {
  ProjectConfigError,
  loadExpectedAppVersion,
  loadProjectConfig,
} from "./lib/project-config.mjs";
import {
  CLOUDFLARE_R2_DASHBOARD_URL,
  MIN_NODE_VERSION,
  MIN_WRANGLER_VERSION,
  WranglerError,
  compareSemver,
  createWranglerClient,
  parseSemver,
  sanitizeSensitiveText,
} from "./lib/wrangler.mjs";

export const BOOTSTRAP_STATE_REL_PATH = join(".ctxbase", "bootstrap-state.json");
export const OWNER_TOKEN_HASH_SECRET = "CTXBASE_OWNER_TOKEN_HASH";
export const OAUTH_SECRET_NAME = "CTXBASE_OAUTH_SECRET";
export const LEGACY_CONFIG_SECRET = "CTXBASE_CONFIG";
export const SYSTEM_CONFIG_KEY = "_system/config.json";

const FORBIDDEN_STATE_KEY_RE = /(token|secret|hash|password|apikey|api_key|credential)/i;

export const BOOTSTRAP_HELP = `ctxbase bootstrap（新規構築専用・既存保護・途中再開対応）

役割:
  wrangler.toml を正本として、新しい Cloudflare 環境に R2 バケット・必須 Secret・Worker を
  安全な順序で構築し、デプロイ後の /health と /setup/diagnostics まで確認します。
  既存環境の上書きや更新には使いません（更新は backup / deploy / migrate / diagnostics を使用）。

前提:
  - Node.js 22.12.0 以上（22 LTS）
  - Wrangler 4.36.0 以上（npm install 済み）
  - Cloudflare ログイン済み（npx wrangler login）
  - 複数アカウントの場合は環境変数 CLOUDFLARE_ACCOUNT_ID または --account-id で対象を固定

使い方:
  npm run bootstrap -- [オプション]

オプション:
  --dry-run             事前確認・状態判定・実行計画の表示のみ（トークン生成なし・変更なし）
  --yes, -y             対話確認を省略して実行する（非対話環境では --yes 必須）
  --url <URL>           Worker の公開 URL（deploy 出力から特定できない場合やカスタムドメイン時に指定）
  --account-id <ID>     対象の Cloudflare アカウント ID（環境変数 CLOUDFLARE_ACCOUNT_ID より優先）
  --config <path>       読み取る wrangler.toml のパス（既定: wrangler.toml。変更はしません）
  -h, --help            このヘルプを表示

単機能コマンドとの使い分け:
  新規構築:              npm run bootstrap
  設定込みバックアップ:  npm run backup -- [<出力先ディレクトリ>]
  Worker 更新デプロイ:   npm run deploy
  形式移行（確認/適用）: npm run migrate -- dry-run | apply --report <report-id>
  空環境への復元:        npm run restore -- <バックアップディレクトリ> [--apply]
  オーナートークン再発行: npm run reset-owner-token
  稼働診断:              npm run admin -- diagnostics
`;

export class BootstrapError extends Error {
  constructor(message, category = "bootstrap_error", details = {}) {
    super(message);
    this.name = "BootstrapError";
    this.category = category;
    this.details = details;
  }
}

const sha256Hex = (s) => createHash("sha256").update(s).digest("hex");
const b64url = (buf) =>
  Buffer.from(buf).toString("base64").replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");

function generateOwnerToken() {
  return `ctxo_${b64url(randomBytes(32))}`;
}

function generateOAuthSecret() {
  return b64url(randomBytes(32));
}

export function bootstrapStatePath(cwd) {
  return join(cwd, BOOTSTRAP_STATE_REL_PATH);
}

/**
 * Load `.ctxbase/bootstrap-state.json` if present. Fails closed on corrupted JSON or missing required fields.
 */
export function loadBootstrapState(cwd) {
  const filePath = bootstrapStatePath(cwd);
  if (!existsSync(filePath)) return null;
  let raw;
  try {
    raw = JSON.parse(readFileSync(filePath, "utf8"));
  } catch {
    throw new BootstrapError(
      `ローカル状態ファイル（${BOOTSTRAP_STATE_REL_PATH}）の JSON 構文が壊れています。中身を確認し、問題なければ削除または修正してから再実行してください。`,
      "conflict",
      { statePath: filePath },
    );
  }
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
    throw new BootstrapError(
      `ローカル状態ファイル（${BOOTSTRAP_STATE_REL_PATH}）の形式が不正です。`,
      "conflict",
      { statePath: filePath },
    );
  }
  const accountId = typeof raw.accountId === "string" ? raw.accountId.trim() : "";
  const workerName = typeof raw.workerName === "string" ? raw.workerName.trim() : "";
  const bucketName = typeof raw.bucketName === "string" ? raw.bucketName.trim() : "";
  if (!accountId || !workerName || !bucketName) {
    throw new BootstrapError(
      `ローカル状態ファイル（${BOOTSTRAP_STATE_REL_PATH}）に必須項目（accountId / workerName / bucketName）が欠けています。`,
      "conflict",
      { statePath: filePath },
    );
  }
  const completedSteps = Array.isArray(raw.completedSteps)
    ? raw.completedSteps.filter((s) => typeof s === "string")
    : [];
  const url = typeof raw.url === "string" && raw.url.trim() ? raw.url.trim() : null;
  return {
    schemaVersion: 1,
    accountId,
    workerName,
    bucketName,
    completedSteps,
    url,
    updatedAt: typeof raw.updatedAt === "string" ? raw.updatedAt : null,
  };
}

/**
 * Persist non-sensitive bootstrap progress to `.ctxbase/bootstrap-state.json`.
 * Guards against accidentally storing any token, secret, or hash.
 */
export function saveBootstrapState(cwd, state) {
  const payload = {
    schemaVersion: 1,
    accountId: state.accountId,
    workerName: state.workerName,
    bucketName: state.bucketName,
    completedSteps: [...new Set(state.completedSteps ?? [])],
    url: state.url ?? null,
    updatedAt: new Date().toISOString(),
  };
  for (const key of Object.keys(payload)) {
    if (FORBIDDEN_STATE_KEY_RE.test(key)) {
      throw new BootstrapError(`状態ファイルに機密キー（${key}）は保存できません。`, "internal_error");
    }
  }
  const serialized = `${JSON.stringify(payload, null, 2)}\n`;
  if (/\bctx[ob]_/.test(serialized)) {
    throw new BootstrapError("状態ファイルにトークンらしき値が含まれたため保存を中止しました。", "internal_error");
  }
  const filePath = bootstrapStatePath(cwd);
  mkdirSync(dirname(filePath), { recursive: true });
  writeFileSync(filePath, serialized, { encoding: "utf8", mode: 0o600 });
  return payload;
}

/**
 * Pure state classification into `fresh` | `resumable` | `already_built` | `conflict` (spec §3.F).
 */
export function classifyBootstrapState({ target, remote, localState }) {
  const secretSet = new Set(remote.secretNames ?? []);
  const hasOwnerHash = secretSet.has(OWNER_TOKEN_HASH_SECRET);
  const hasOAuthSecret = secretSet.has(OAUTH_SECRET_NAME);
  const hasLegacyConfig = secretSet.has(LEGACY_CONFIG_SECRET);
  const bucketExists = Boolean(remote.bucketExists);
  const bucketHasConfig = Boolean(remote.bucketHasConfig);
  const workerExists = Boolean(remote.workerExists);

  const localStateMatches = Boolean(
    localState &&
      localState.accountId === target.accountId &&
      localState.workerName === target.workerName &&
      localState.bucketName === target.bucketName,
  );
  const deployCompletedInState = Boolean(
    localStateMatches &&
      Array.isArray(localState.completedSteps) &&
      localState.completedSteps.includes("deploy"),
  );

  const summary = {
    bucketExists,
    bucketHasConfig,
    workerExists,
    hasOwnerHash,
    hasOAuthSecret,
    hasLegacyConfig,
    localStatePresent: Boolean(localState),
    localStateMatches,
    deployCompletedInState,
  };

  // 1. Local state file points to a different account / worker / bucket -> conflict.
  if (localState && !localStateMatches) {
    const diffs = [];
    if (localState.accountId !== target.accountId) {
      diffs.push(`アカウントID（状態ファイル: ${localState.accountId} / 現在: ${target.accountId}）`);
    }
    if (localState.workerName !== target.workerName) {
      diffs.push(`Worker名（状態ファイル: ${localState.workerName} / 現在: ${target.workerName}）`);
    }
    if (localState.bucketName !== target.bucketName) {
      diffs.push(`R2バケット名（状態ファイル: ${localState.bucketName} / 現在: ${target.bucketName}）`);
    }
    return {
      state: "conflict",
      reason: "state_file_mismatch",
      message: `ローカル状態ファイル（${BOOTSTRAP_STATE_REL_PATH}）の対象と現在の対象が食い違っています: ${diffs.join("、")}`,
      inspectTargets: [BOOTSTRAP_STATE_REL_PATH, "wrangler.toml", "CLOUDFLARE_ACCOUNT_ID"],
      missing: null,
      summary,
    };
  }

  // 2. Bucket has existing `_system/config.json` without a Worker -> conflict (never adopt silently).
  if (bucketExists && bucketHasConfig && !workerExists) {
    return {
      state: "conflict",
      reason: "bucket_with_config_without_worker",
      message: `既存の R2 バケット "${target.bucketName}" に設定ファイル（${SYSTEM_CONFIG_KEY}）が存在しますが、Worker "${target.workerName}" のデプロイが見つかりません。既存環境を誤って上書きしないため停止します。`,
      inspectTargets: [
        `R2 バケット: ${target.bucketName} (${SYSTEM_CONFIG_KEY})`,
        `Worker: ${target.workerName}`,
      ],
      missing: null,
      summary,
    };
  }

  // 3. Worker exists without its R2 bucket -> conflict.
  if (workerExists && !bucketExists) {
    return {
      state: "conflict",
      reason: "worker_without_bucket",
      message: `Worker "${target.workerName}" は既に存在しますが、wrangler.toml の R2 バケット "${target.bucketName}" が見つかりません。アカウントやバケット名の取り違えを防ぐため停止します。`,
      inspectTargets: [`Worker: ${target.workerName}`, `R2 バケット: ${target.bucketName}`, "wrangler.toml"],
      missing: null,
      summary,
    };
  }

  // 4. All required resources exist (Worker + R2 bucket + both required Secrets).
  if (workerExists && bucketExists && hasOwnerHash && hasOAuthSecret) {
    const verifiedInState = Boolean(localStateMatches && localState.completedSteps.includes("verified"));
    if (localStateMatches && !verifiedInState) {
      if (!deployCompletedInState && !bucketHasConfig) {
        return {
          state: "resumable",
          reason: "deploy_pending",
          message:
            "R2 バケットと必須 Secret は作成済みですが、Worker の本デプロイ完了が記録されていません（Secret 登録時に空の仮 Worker が作成された可能性があります）。既存 Secret は作り直さず本デプロイと検証を実行します。",
          inspectTargets: [],
          missing: {
            bucket: false,
            ownerTokenHash: false,
            oauthSecret: false,
            deploy: true,
            verify: true,
          },
          summary,
        };
      }
      if (!deployCompletedInState && bucketHasConfig) {
        return {
          state: "already_built",
          reason: "all_resources_present",
          message: `Worker "${target.workerName}"・R2 バケット "${target.bucketName}"（設定ファイルあり）・必須 Secret がすべて揃っているため構築済みと判断しました（何も変更しません）。`,
          inspectTargets: [],
          missing: {
            bucket: false,
            ownerTokenHash: false,
            oauthSecret: false,
            deploy: false,
            verify: false,
          },
          summary,
        };
      }
      return {
        state: "resumable",
        reason: "verification_pending",
        message: "リソース作成とデプロイは完了していますが、デプロイ後のヘルス・診断確認が未完了です。既存 Secret は作り直さず検証を再開します。",
        inspectTargets: [],
        missing: {
          bucket: false,
          ownerTokenHash: false,
          oauthSecret: false,
          deploy: false,
          verify: true,
        },
        summary,
      };
    }
    return {
      state: "already_built",
      reason: "all_resources_present",
      message: `Worker "${target.workerName}"・R2 バケット "${target.bucketName}"・必須 Secret がすべて揃っているため構築済みと判断しました（何も変更しません）。`,
      inspectTargets: [],
      missing: {
        bucket: false,
        ownerTokenHash: false,
        oauthSecret: false,
        deploy: false,
        verify: false,
      },
      summary,
    };
  }

  // 5. Legacy v0.1.x CTXBASE_CONFIG Secret exists without full v0.2 setup -> conflict (protect existing deployment).
  if (hasLegacyConfig) {
    return {
      state: "conflict",
      reason: "legacy_config_secret_present",
      message: `旧バージョン由来の Secret（${LEGACY_CONFIG_SECRET}）が Worker "${target.workerName}" に存在します。既存環境のため bootstrap は実行せず、バックアップと更新手順を使用してください。`,
      inspectTargets: [`Worker: ${target.workerName}`, `Secret: ${LEGACY_CONFIG_SECRET}`],
      missing: null,
      summary,
    };
  }

  // 6. Fresh: nothing exists remotely yet.
  if (!bucketExists && !workerExists && !hasOwnerHash && !hasOAuthSecret) {
    return {
      state: "fresh",
      reason: "no_existing_resources",
      message: "対象アカウントに既存の Worker・R2 バケット・必須 Secret がないため、新規構築を実行します。",
      inspectTargets: [],
      missing: {
        bucket: true,
        ownerTokenHash: true,
        oauthSecret: true,
        deploy: true,
        verify: true,
      },
      summary,
    };
  }

  // 7. Partial remote resources exist: resumable ONLY when matching local state file exists and no existing config in R2.
  if (localStateMatches && !bucketHasConfig) {
    const deployNeeded = !workerExists || !deployCompletedInState;
    const missing = {
      bucket: !bucketExists,
      ownerTokenHash: !hasOwnerHash,
      oauthSecret: !hasOAuthSecret,
      deploy: deployNeeded,
      verify: true,
    };
    const parts = [];
    if (bucketExists) parts.push(`R2バケット(${target.bucketName})`);
    if (hasOwnerHash) parts.push(OWNER_TOKEN_HASH_SECRET);
    if (hasOAuthSecret) parts.push(OAUTH_SECRET_NAME);
    if (workerExists && deployCompletedInState) parts.push(`Worker(${target.workerName})`);
    return {
      state: "resumable",
      reason: "partial_with_matching_state",
      message: `前回途中の状態ファイルと実環境が一致しました（作成済み: ${parts.length > 0 ? parts.join("、") : "なし"}）。不足分のみ続行し、既存 Secret は作り直しません。`,
      inspectTargets: [],
      missing,
      summary,
    };
  }

  // 8. Partial remote resources exist WITHOUT a matching local state file -> conflict (never adopt silently).
  const found = [];
  if (bucketExists) found.push(`R2 バケット: ${target.bucketName}`);
  if (workerExists) found.push(`Worker: ${target.workerName}`);
  if (hasOwnerHash) found.push(`Secret: ${OWNER_TOKEN_HASH_SECRET}`);
  if (hasOAuthSecret) found.push(`Secret: ${OAUTH_SECRET_NAME}`);
  return {
    state: "conflict",
    reason: "partial_without_state_file",
    message: `ローカル状態ファイル（${BOOTSTRAP_STATE_REL_PATH}）が存在しない状態で、一部のリソースが既に存在します（${found.join("、")}）。別環境や既存リソースを誤って採用しないため停止します。`,
    inspectTargets: [...found, "wrangler.toml", BOOTSTRAP_STATE_REL_PATH],
    missing: null,
    summary,
  };
}

/**
 * Format what has been created vs not created yet for clear recovery guidance.
 */
function formatResourceStatusLines(target, status) {
  return [
    `  - R2 バケット (${target.bucketName}): ${status.bucketExists ? "作成済み" : "未作成"}`,
    `  - Secret ${OWNER_TOKEN_HASH_SECRET}: ${status.hasOwnerHash ? "登録済み" : "未登録"}`,
    `  - Secret ${OAUTH_SECRET_NAME}: ${status.hasOAuthSecret ? "登録済み" : "未登録"}`,
    `  - Worker デプロイ (${target.workerName}): ${status.workerExists ? "デプロイ済み" : "未デプロイ"}`,
  ];
}

/**
 * Verify `GET /health` (`{ ok: true, version }`) and authenticated `GET /setup/diagnostics`
 * with bounded retries. Fails loudly if any check does not pass.
 */
export async function verifyDeployment({
  url,
  expectedVersion,
  ownerToken,
  fetchImpl = fetch,
  maxAttempts = 5,
  retryDelayMs = 1500,
  sleepImpl = (ms) => new Promise((r) => setTimeout(r, ms)),
}) {
  let lastFailures = [];
  let lastDiagnostics = null;

  for (let attempt = 1; attempt <= maxAttempts; attempt++) {
    const failures = [];
    let authRejected = false;

    // 1. Public health check: MUST return HTTP 200 JSON `{ ok: true, version }` matching expectedVersion.
    try {
      const hRes = await fetchImpl(`${url}/health`, { method: "GET" });
      if (hRes.status !== 200) {
        failures.push(`GET /health が HTTP ${hRes.status} を返しました（期待: 200）。`);
      } else {
        const hJson = await hRes.json().catch(() => null);
        if (!hJson || typeof hJson !== "object" || hJson.ok !== true || hJson.version !== expectedVersion) {
          failures.push(
            `GET /health の応答が不正です（期待: { ok: true, version: "${expectedVersion}" } / 実測: ${JSON.stringify(hJson)}）。`,
          );
        }
      }
    } catch {
      failures.push(`GET /health への接続に失敗しました（${url}/health）。`);
    }

    // 2. Owner-authenticated diagnostics check: version, R2, configState, DO, bindings, dataFormat, schemaVersion.
    if (failures.length === 0) {
      try {
        const dRes = await fetchImpl(`${url}/setup/diagnostics`, {
          method: "GET",
          headers: { authorization: `Bearer ${ownerToken}` },
        });
        if (dRes.status === 401 || dRes.status === 403) {
          authRejected = true;
          failures.push(
            `GET /setup/diagnostics のオーナートークン認証に失敗しました（HTTP ${dRes.status}）。保存済みトークンを確認するか、忘れた場合は \`npm run reset-owner-token\` を明示実行してください。`,
          );
        } else if (dRes.status !== 200) {
          failures.push(`GET /setup/diagnostics が HTTP ${dRes.status} を返しました（期待: 200）。`);
        } else {
          const diag = await dRes.json().catch(() => null);
          lastDiagnostics = diag;
          if (!diag || typeof diag !== "object") {
            failures.push("GET /setup/diagnostics の JSON 応答を解析できませんでした。");
          } else {
            if (diag.version !== expectedVersion) {
              failures.push(
                `診断のアプリ版が一致しません（期待: ${expectedVersion} / 実測: ${String(diag.version)}）。`,
              );
            }
            if (!diag.r2?.ok) {
              failures.push(`R2 診断が異常です（error=${String(diag.r2?.error ?? "unknown")}）。`);
            }
            if (typeof diag.configState !== "string" || diag.configState === "invalid") {
              failures.push(`設定状態が異常です（configState=${String(diag.configState)}）。`);
            }
            if (!diag.durableObject?.ok || !diag.durableObject?.configured) {
              failures.push(
                `Durable Object 診断が異常です（ok=${String(diag.durableObject?.ok)}, configured=${String(diag.durableObject?.configured)}）。`,
              );
            }
            if (!diag.rateLimitBindings?.ok) {
              const missing = Array.isArray(diag.rateLimitBindings?.missing)
                ? diag.rateLimitBindings.missing.join(", ")
                : "不明";
              failures.push(`Rate Limiting binding が不足しています（未設定: ${missing}）。`);
            }
            if (!diag.bindings?.ownerTokenHashConfigured) {
              failures.push("オーナートークンハッシュ binding が未設定と報告されました。");
            }
            if (!diag.migration || !Object.prototype.hasOwnProperty.call(diag.migration, "dataFormat")) {
              failures.push("データ形式（migration.dataFormat）の診断情報が取得できませんでした。");
            }
            if (!Object.prototype.hasOwnProperty.call(diag, "schemaVersion")) {
              failures.push("設定 schema（schemaVersion）の診断情報が取得できませんでした。");
            }
          }
        }
      } catch {
        failures.push(`GET /setup/diagnostics への接続に失敗しました（${url}/setup/diagnostics）。`);
      }
    }

    if (failures.length === 0) {
      return { ok: true, attempts: attempt, diagnostics: lastDiagnostics };
    }

    lastFailures = failures;
    if (authRejected || attempt >= maxAttempts) {
      return { ok: false, attempts: attempt, authRejected, failures: lastFailures, diagnostics: lastDiagnostics };
    }
    if (retryDelayMs > 0) {
      await sleepImpl(retryDelayMs);
    }
  }

  return { ok: false, attempts: maxAttempts, authRejected: false, failures: lastFailures, diagnostics: lastDiagnostics };
}

/**
 * Main testable bootstrap CLI entrypoint.
 */
export async function runBootstrapCli(argv, opts = {}) {
  assertNoTokenArg(argv);
  const log = opts.log ?? ((line) => console.log(line));
  const errLog = opts.error ?? ((line) => console.error(line));
  const cwd = opts.cwd ?? process.cwd();
  const env = opts.env ?? process.env;
  const nodeVersion = opts.nodeVersion ?? process.versions.node;

  const args = [...argv];
  if (args.includes("--help") || args.includes("-h") || args[0] === "help") {
    log(BOOTSTRAP_HELP.trimEnd());
    return { ok: true, help: true };
  }

  const dryRun = takeBool(args, "--dry-run");
  const yes = takeBool(args, "--yes") || takeBool(args, "-y");
  const explicitUrlRaw = takeOption(args, "--url");
  const explicitAccountId = takeOption(args, "--account-id");
  const configOpt = takeOption(args, "--config");

  for (const a of args) {
    throw new BootstrapError(`不明な引数です: ${a}（--help で使い方表示）`, "prerequisite_error");
  }

  // Reject legacy CTXBASE_BUCKET env override (spec §3.F: wrangler.toml is the single source of truth).
  if (env.CTXBASE_BUCKET && String(env.CTXBASE_BUCKET).trim() !== "") {
    throw new BootstrapError(
      "環境変数 CTXBASE_BUCKET によるバケット名の上書きは廃止されました。wrangler.toml の [[r2_buckets]] を正本として設定し、CTXBASE_BUCKET を解除して再実行してください。",
      "prerequisite_error",
    );
  }

  let explicitUrl = null;
  if (explicitUrlRaw !== undefined) {
    explicitUrl = validateOwnerUrl(explicitUrlRaw);
  }

  // Step 1a: Node.js >=22.12.0 (22 LTS) check.
  const parsedNode = parseSemver(nodeVersion);
  if (!parsedNode || compareSemver(parsedNode, MIN_NODE_VERSION) < 0) {
    throw new BootstrapError(
      `前提不足: Node.js ${MIN_NODE_VERSION} 以上が必要です（現在: ${nodeVersion}）。Node.js ${MIN_NODE_VERSION} 以上（22 LTS）へ更新してから再実行してください。`,
      "prerequisite_error",
    );
  }

  // Step 1b: Read wrangler.toml & package.json (read-only; NEVER mutates Git-tracked files).
  let projectConfig;
  let expectedVersion;
  try {
    projectConfig = loadProjectConfig({ cwd, configPath: configOpt });
    expectedVersion = loadExpectedAppVersion({ cwd });
  } catch (err) {
    if (err instanceof ProjectConfigError) {
      throw new BootstrapError(`前提不足: ${err.message}`, "prerequisite_error", { code: err.code });
    }
    throw err;
  }

  const wrangler =
    opts.wrangler ??
    createWranglerClient({
      cwd,
      env,
      configPath: configOpt,
      accountId: explicitAccountId ?? env.CLOUDFLARE_ACCOUNT_ID ?? "",
      execImpl: opts.execWrangler,
    });

  // Step 1c: Wrangler version check (>= 4.36.0).
  let wranglerVersion;
  try {
    wranglerVersion = wrangler.getVersion();
  } catch (err) {
    throw new BootstrapError(
      `前提不足: ${err instanceof Error ? err.message : String(err)}`,
      "prerequisite_error",
    );
  }
  if (compareSemver(wranglerVersion, MIN_WRANGLER_VERSION) < 0) {
    throw new BootstrapError(
      `前提不足: Wrangler ${MIN_WRANGLER_VERSION} 以上が必要です（現在: ${wranglerVersion.raw}）。\`npm install\` を実行してください。`,
      "prerequisite_error",
    );
  }

  // Step 1d: Verify Cloudflare login & pin accountId.
  let who;
  try {
    who = wrangler.whoami();
  } catch (err) {
    const code = err instanceof WranglerError ? err.code : "unknown";
    const category =
      code === "not_logged_in"
        ? "not_logged_in"
        : code === "permission_denied"
          ? "permission_denied"
          : "prerequisite_error";
    throw new BootstrapError(err instanceof Error ? err.message : String(err), category, { code });
  }

  const requestedAccountId = (explicitAccountId ?? env.CLOUDFLARE_ACCOUNT_ID ?? "").trim();
  let targetAccount = null;

  if (who.accounts.length === 0) {
    throw new BootstrapError(
      "ログイン先エラー: 利用可能な Cloudflare アカウントが見つかりません。`npx wrangler login` で正しいアカウントにログインしてください。",
      "not_logged_in",
    );
  }

  if (requestedAccountId) {
    targetAccount = who.accounts.find((a) => a.id === requestedAccountId) ?? null;
    if (!targetAccount) {
      const list = who.accounts.map((a) => `  - ${a.name || "(無名)"} (${a.id})`).join("\n");
      throw new BootstrapError(
        `ログイン先違い: 指定されたアカウント ID（${requestedAccountId}）は現在のログイン先に含まれていません。\n利用可能なアカウント:\n${list}\n正しい CLOUDFLARE_ACCOUNT_ID を指定するか、\`npx wrangler login\` でログイン先を切り替えてください。`,
        "account_mismatch",
      );
    }
  } else if (who.accounts.length > 1) {
    const list = who.accounts.map((a) => `  - ${a.name || "(無名)"} (${a.id})`).join("\n");
    throw new BootstrapError(
      `複数の Cloudflare アカウントが見つかりました。誤ったアカウントへの構築を防ぐため、対象アカウントを固定して再実行してください:\n${list}\n\n実行例:\n  CLOUDFLARE_ACCOUNT_ID=<アカウントID> npm run bootstrap`,
      "multiple_accounts",
    );
  } else {
    targetAccount = who.accounts[0];
  }

  wrangler.setAccountId(targetAccount.id);

  // Step 2: Validate config and bindings via `wrangler deploy --dry-run`.
  try {
    wrangler.deployDryRun();
  } catch (err) {
    throw new BootstrapError(
      `設定・binding の事前検証（wrangler deploy --dry-run）に失敗しました:\n${err instanceof Error ? err.message : String(err)}`,
      "prerequisite_error",
    );
  }

  const target = {
    accountId: targetAccount.id,
    accountName: targetAccount.name,
    workerName: projectConfig.workerName,
    bucketName: projectConfig.bucketName,
  };

  // Step 3: Inspect remote R2 bucket (exact name), existing config object, deployments, and secrets.
  let bucketInfo;
  try {
    bucketInfo = wrangler.r2BucketInfo(target.bucketName);
  } catch (err) {
    if (err instanceof WranglerError && err.code === "r2_not_enabled") {
      throw new BootstrapError(
        `R2 が未有効化です: このアカウント（${target.accountName || target.accountId}）で Cloudflare R2 を有効化してから再実行してください。\n有効化ページ: ${CLOUDFLARE_R2_DASHBOARD_URL}\n次のコマンド: CLOUDFLARE_ACCOUNT_ID=${target.accountId} npm run bootstrap`,
        "r2_not_enabled",
        { dashboardUrl: CLOUDFLARE_R2_DASHBOARD_URL },
      );
    }
    const code = err instanceof WranglerError ? err.code : "unknown";
    throw new BootstrapError(
      `R2 バケット "${target.bucketName}" の確認に失敗しました: ${err instanceof Error ? err.message : String(err)}`,
      code === "permission_denied" ? "permission_denied" : "inspect_failed",
      { code },
    );
  }

  let bucketHasConfig = false;
  if (bucketInfo.exists) {
    try {
      const cfgProbe = wrangler.r2ObjectExists(target.bucketName, SYSTEM_CONFIG_KEY);
      bucketHasConfig = cfgProbe.exists;
    } catch (err) {
      const code = err instanceof WranglerError ? err.code : "unknown";
      throw new BootstrapError(
        `R2 バケット "${target.bucketName}" 内の既存設定（${SYSTEM_CONFIG_KEY}）の確認に失敗しました: ${err instanceof Error ? err.message : String(err)}`,
        code === "permission_denied" ? "permission_denied" : "inspect_failed",
        { code },
      );
    }
  }

  let deployments;
  try {
    deployments = wrangler.deploymentsList(target.workerName);
  } catch (err) {
    const code = err instanceof WranglerError ? err.code : "unknown";
    throw new BootstrapError(
      `Worker "${target.workerName}" のデプロイ履歴確認に失敗しました: ${err instanceof Error ? err.message : String(err)}`,
      code === "permission_denied" ? "permission_denied" : "inspect_failed",
      { code },
    );
  }

  let secrets;
  try {
    secrets = wrangler.secretList(target.workerName);
  } catch (err) {
    const code = err instanceof WranglerError ? err.code : "unknown";
    throw new BootstrapError(
      `Worker "${target.workerName}" の Secret 一覧確認に失敗しました: ${err instanceof Error ? err.message : String(err)}`,
      code === "permission_denied" ? "permission_denied" : "inspect_failed",
      { code },
    );
  }

  const localState = loadBootstrapState(cwd);

  // Step 4: Classify environment state into fresh / resumable / already_built / conflict.
  const classification = classifyBootstrapState({
    target,
    remote: {
      bucketExists: bucketInfo.exists,
      bucketHasConfig,
      bucketObjectCount: bucketInfo.info?.objectCount ?? null,
      workerExists: deployments.exists,
      secretNames: secrets.names,
    },
    localState,
  });

  log(`ctxbase bootstrap${dryRun ? " (dry-run: 変更・トークン生成なし)" : ""}`);
  log(`  アカウント: ${target.accountName ? `${target.accountName} (${target.accountId})` : target.accountId}`);
  log(`  Worker名:   ${target.workerName}（正本: wrangler.toml）`);
  log(`  R2バケット: ${target.bucketName}（binding: ${projectConfig.r2Binding}）`);
  log(`  期待アプリ版: v${expectedVersion} / Wrangler v${wranglerVersion.raw}`);
  log(`  判定状態:   ${classification.state}`);
  log(`  詳細:       ${classification.message}`);

  if (classification.state === "conflict") {
    const targetsText = classification.inspectTargets.map((t) => `  - ${t}`).join("\n");
    const statusText = formatResourceStatusLines(target, classification.summary).join("\n");
    throw new BootstrapError(
      `既存リソースまたは状態ファイルの競合を検知したため停止しました（何も変更していません）。\n理由: ${classification.message}\n現在の検出状況:\n${statusText}\n確認すべき対象:\n${targetsText}\n次の手順: 上記を確認してください。既存環境の更新には \`npm run backup\` → \`npm run deploy\` → \`npm run admin -- diagnostics\` を使用してください。`,
      "conflict",
      { classification },
    );
  }

  if (classification.state === "already_built") {
    const knownUrl = explicitUrl ?? localState?.url ?? "https://<あなたの Worker の URL>";
    log("");
    log("この環境は既に構築済みです。既存 Secret やバケットには一切変更を加えていません。");
    log(`  管理画面 URL: ${knownUrl.replace(/\/+$/, "")}/setup`);
    log("");
    log("既存環境の更新・管理には単機能コマンドを使用してください:");
    log("  1. 設定込みバックアップ:  npm run backup -- <出力先ディレクトリ>");
    log("  2. Worker 更新デプロイ:   npm run deploy");
    log("  3. 移行確認（必要時）:    npm run migrate -- dry-run");
    log("  4. 稼働診断:              npm run admin -- diagnostics");
    return {
      ok: true,
      dryRun,
      state: "already_built",
      changed: false,
      url: knownUrl,
      classification,
    };
  }

  // fresh or resumable
  const missing = classification.missing;
  const plannedSteps = [];
  if (missing.bucket) plannedSteps.push(`R2 バケット "${target.bucketName}" を新規作成`);
  if (missing.ownerTokenHash) {
    plannedSteps.push(`オーナートークンを新規生成（Secret 登録前に一度だけ表示・保存確認後に ${OWNER_TOKEN_HASH_SECRET} を登録）`);
  } else {
    plannedSteps.push(`${OWNER_TOKEN_HASH_SECRET} は登録済みのため維持（作り直しません）`);
  }
  if (missing.oauthSecret) {
    plannedSteps.push(`OAuth 署名鍵を生成して ${OAUTH_SECRET_NAME} を登録`);
  } else {
    plannedSteps.push(`${OAUTH_SECRET_NAME} は登録済みのため維持（作り直しません）`);
  }
  if (missing.deploy) {
    plannedSteps.push(`Worker "${target.workerName}" をデプロイ`);
  } else {
    plannedSteps.push(`Worker "${target.workerName}" はデプロイ済みのため再デプロイを省略`);
  }
  plannedSteps.push("デプロイ後に GET /health と GET /setup/diagnostics を検証");

  log("\n[実行計画]");
  for (const step of plannedSteps) {
    log(`  - ${step}`);
  }

  if (dryRun) {
    log("\ndry-run のため、トークン生成・Secret 登録・リソース作成・デプロイは一切行っていません。");
    return {
      ok: true,
      dryRun: true,
      state: classification.state,
      changed: false,
      plannedSteps,
      classification,
    };
  }

  // If CTXBASE_OWNER_TOKEN_HASH already exists on resume, we MUST NOT regenerate it;
  // verify we have the existing owner token for post-deploy diagnostics or direct to reset-owner-token.
  let ownerTokenForDiagnostics = "";
  if (!missing.ownerTokenHash) {
    const fileEnv = loadOwnerEnvFiles({ cwd, home: opts.home });
    ownerTokenForDiagnostics = (env.CTXBASE_OWNER_TOKEN ?? fileEnv.CTXBASE_OWNER_TOKEN ?? "").trim();
    if (!ownerTokenForDiagnostics) {
      const statusText = formatResourceStatusLines(target, classification.summary).join("\n");
      throw new BootstrapError(
        `既存の ${OWNER_TOKEN_HASH_SECRET} が既に登録されているため、bootstrap では作り直しません。\n現在の状態:\n${statusText}\n保存済みのオーナートークンをお持ちの場合は、環境変数に設定して再開してください:\n  CTXBASE_OWNER_TOKEN=<保存済みオーナートークン> CLOUDFLARE_ACCOUNT_ID=${target.accountId} npm run bootstrap\nオーナートークンが分からない場合は、明示的に再発行してください:\n  npm run reset-owner-token`,
        "owner_token_required_for_resume",
        { classification },
      );
    }
  }

  // Confirm destructive / real provisioning before mutating anything.
  const confirmed = await confirmDestructive({
    prompt: `Cloudflare アカウント（${target.accountId}）に Worker "${target.workerName}" / R2 バケット "${target.bucketName}" を${classification.state === "fresh" ? "新規構築" : "再開構築"}しますか？`,
    yes,
    stdin: opts.stdin,
    stdout: opts.stdout,
    log,
  });
  if (!confirmed) {
    return { ok: false, cancelled: true, state: classification.state };
  }

  // Track mutable live progress so any failure reports exact created vs pending state.
  // Never treat a dummy Worker implicitly created by `wrangler secret put` as deployed.
  const liveStatus = {
    bucketExists: classification.summary.bucketExists,
    hasOwnerHash: classification.summary.hasOwnerHash,
    hasOAuthSecret: classification.summary.hasOAuthSecret,
    workerExists: !missing.deploy && classification.summary.workerExists,
  };
  const completedSteps = new Set(localState?.completedSteps ?? []);
  if (liveStatus.bucketExists) completedSteps.add("bucket");
  if (liveStatus.hasOwnerHash && liveStatus.hasOAuthSecret) completedSteps.add("secrets");
  if (liveStatus.workerExists) completedSteps.add("deploy");
  let resolvedUrl = explicitUrl ?? localState?.url ?? null;

  const persistProgress = () =>
    saveBootstrapState(cwd, {
      accountId: target.accountId,
      workerName: target.workerName,
      bucketName: target.bucketName,
      completedSteps: [...completedSteps],
      url: resolvedUrl,
    });

  // Record state file right before creating resources so any mid-way failure is cleanly resumable.
  persistProgress();

  // Step 5a: Create R2 bucket if missing.
  if (missing.bucket) {
    try {
      wrangler.r2BucketCreate(target.bucketName);
    } catch (err) {
      const code = err instanceof WranglerError ? err.code : "unknown";
      const category =
        code === "r2_not_enabled"
          ? "r2_not_enabled"
          : code === "permission_denied"
            ? "permission_denied"
            : "bucket_create_failed";
      const statusText = formatResourceStatusLines(target, liveStatus).join("\n");
      throw new BootstrapError(
        `R2 バケット "${target.bucketName}" の作成に失敗しました: ${err instanceof Error ? err.message : String(err)}\n現在の状態:\n${statusText}\n次のコマンド: 原因を解消後、同じコマンドで再開できます（CLOUDFLARE_ACCOUNT_ID=${target.accountId} npm run bootstrap）。`,
        category,
        { code },
      );
    }
    liveStatus.bucketExists = true;
    completedSteps.add("bucket");
    persistProgress();
    log(`R2 バケット "${target.bucketName}" を作成しました。`);
  }

  // Step 5b: Generate & display new owner token BEFORE registering any Secret, and confirm save.
  let newlyGeneratedOwnerToken = null;
  if (missing.ownerTokenHash) {
    newlyGeneratedOwnerToken = generateOwnerToken();
    ownerTokenForDiagnostics = newlyGeneratedOwnerToken;

    log("");
    log("=== 新しいオーナートークン（Secret 登録前の1回限り表示） ===");
    log(`  オーナートークン: ${newlyGeneratedOwnerToken}`);
    log("このトークンはサーバー側に平文保存されず、二度と再表示できません。");
    log("Secret 登録に進む前に、今すぐパスワード管理ツール等へ保存してください。");
    log("");

    const saved = await confirmDestructive({
      prompt: "上記のオーナートークンを安全な場所へ保存しましたか？（保存確認後に Secret を登録します）",
      yes,
      stdin: opts.stdin,
      stdout: opts.stdout,
      log,
      cancelMessage: "保存が確認できなかったため、Secret を登録せずに中止しました。",
    });
    if (!saved) {
      return { ok: false, cancelled: true, state: classification.state, secretRegistered: false };
    }

    const ownerTokenHash = sha256Hex(newlyGeneratedOwnerToken);
    try {
      wrangler.secretPut(OWNER_TOKEN_HASH_SECRET, ownerTokenHash, target.workerName);
    } catch (err) {
      const statusText = formatResourceStatusLines(target, liveStatus).join("\n");
      throw new BootstrapError(
        `${OWNER_TOKEN_HASH_SECRET} の登録に失敗しました: ${sanitizeSensitiveText(err instanceof Error ? err.message : String(err), [newlyGeneratedOwnerToken, ownerTokenHash])}\n現在の状態:\n${statusText}\n次のコマンド: 原因を解消後、同じコマンドで再開できます（CLOUDFLARE_ACCOUNT_ID=${target.accountId} npm run bootstrap）。`,
        err instanceof WranglerError && err.code === "permission_denied" ? "permission_denied" : "secret_put_failed",
      );
    }
    liveStatus.hasOwnerHash = true;
    persistProgress();
    log(`Secret ${OWNER_TOKEN_HASH_SECRET} を登録しました（ハッシュのみ送信）。`);
  }

  // Step 5c: Register CTXBASE_OAUTH_SECRET if missing.
  if (missing.oauthSecret) {
    const oauthSecret = generateOAuthSecret();
    try {
      wrangler.secretPut(OAUTH_SECRET_NAME, oauthSecret, target.workerName);
    } catch (err) {
      const statusText = formatResourceStatusLines(target, liveStatus).join("\n");
      const resumeHint = newlyGeneratedOwnerToken
        ? `先ほど保存したオーナートークンを CTXBASE_OWNER_TOKEN に設定して再開してください:\n  CTXBASE_OWNER_TOKEN=<保存済みオーナートークン> CLOUDFLARE_ACCOUNT_ID=${target.accountId} npm run bootstrap`
        : `同じコマンドで再開できます（CLOUDFLARE_ACCOUNT_ID=${target.accountId} npm run bootstrap）。`;
      throw new BootstrapError(
        `${OAUTH_SECRET_NAME} の登録に失敗しました: ${sanitizeSensitiveText(err instanceof Error ? err.message : String(err), [oauthSecret])}\n現在の状態:\n${statusText}\n次のコマンド:\n  ${resumeHint}`,
        err instanceof WranglerError && err.code === "permission_denied" ? "permission_denied" : "secret_put_failed",
      );
    }
    liveStatus.hasOAuthSecret = true;
    completedSteps.add("secrets");
    persistProgress();
    log(`Secret ${OAUTH_SECRET_NAME} を登録しました。`);
  } else {
    completedSteps.add("secrets");
    persistProgress();
  }

  // Step 6: Deploy Worker if missing.
  if (missing.deploy) {
    let deployRes;
    try {
      deployRes = wrangler.deploy();
    } catch (err) {
      const statusText = formatResourceStatusLines(target, liveStatus).join("\n");
      throw new BootstrapError(
        `Worker "${target.workerName}" のデプロイに失敗しました: ${sanitizeSensitiveText(err instanceof Error ? err.message : String(err), [ownerTokenForDiagnostics])}\n現在の状態:\n${statusText}\n保存済みのオーナートークンと作成済みリソースは保持されています（既存 Secret は再実行時に作り直されません）。\n次のコマンド:\n  CTXBASE_OWNER_TOKEN=<保存済みオーナートークン> CLOUDFLARE_ACCOUNT_ID=${target.accountId} npm run bootstrap`,
        "deploy_failed",
      );
    }
    liveStatus.workerExists = true;
    completedSteps.add("deploy");
    if (!resolvedUrl && deployRes.url) {
      resolvedUrl = validateOwnerUrl(deployRes.url);
    }
    persistProgress();
  }

  // Require an unambiguous URL before running verification / reporting completion.
  if (!resolvedUrl) {
    const statusText = formatResourceStatusLines(target, liveStatus).join("\n");
    throw new BootstrapError(
      `デプロイ出力から Worker の公開 URL を特定できませんでした（完了とはみなしていません）。\n現在の状態:\n${statusText}\n次のコマンド: 公開 URL を --url で明示して再実行してください:\n  CTXBASE_OWNER_TOKEN=<保存済みオーナートークン> CLOUDFLARE_ACCOUNT_ID=${target.accountId} npm run bootstrap -- --url https://<あなたの Worker の URL>`,
      "url_required",
    );
  }

  // Step 7: Post-deploy verification (/health + /setup/diagnostics) with bounded retries.
  const verify = await verifyDeployment({
    url: resolvedUrl,
    expectedVersion,
    ownerToken: ownerTokenForDiagnostics,
    fetchImpl: opts.fetchImpl,
    maxAttempts: opts.verifyMaxAttempts ?? 5,
    retryDelayMs: opts.verifyRetryDelayMs ?? 1500,
    sleepImpl: opts.sleepImpl,
  });

  if (!verify.ok) {
    const statusText = formatResourceStatusLines(target, liveStatus).join("\n");
    const reasonLines = verify.failures.map((f) => `  - ${f}`).join("\n");
    const nextCmd = verify.authRejected
      ? `オーナートークンが一致しません。正しいトークンを指定するか \`npm run reset-owner-token\` を実行してください。`
      : `  CTXBASE_OWNER_TOKEN=<保存済みオーナートークン> CLOUDFLARE_ACCOUNT_ID=${target.accountId} npm run bootstrap -- --url ${resolvedUrl}`;
    throw new BootstrapError(
      `デプロイ後のヘルス・診断確認に失敗しました（試行 ${verify.attempts} 回。構築完了とは表示しません）。\n検出した問題:\n${reasonLines}\n現在の状態:\n${statusText}\n次の手順:\n${nextCmd}`,
      "verification_failed",
      { verify },
    );
  }

  completedSteps.add("verified");
  persistProgress();

  // Step 8: Minimal completion output — /setup URL and next action only.
  const setupUrl = `${resolvedUrl.replace(/\/+$/, "")}/setup`;
  log("");
  log("新規構築と稼働診断が完了しました。");
  log(`  セットアップ URL: ${setupUrl}`);
  log("次の操作: ブラウザで上記 URL を開き、保存したオーナートークンでログインして初期設定を行ってください。");

  return {
    ok: true,
    dryRun: false,
    state: classification.state,
    changed: true,
    url: resolvedUrl,
    setupUrl,
    generatedNewOwnerToken: Boolean(newlyGeneratedOwnerToken),
    verify,
  };
}

const isDirectRun =
  process.argv[1] && resolve(process.argv[1]) === resolve(fileURLToPath(import.meta.url));

if (isDirectRun) {
  try {
    await runBootstrapCli(process.argv.slice(2));
  } catch (err) {
    if (err instanceof OwnerCliError || err instanceof BootstrapError) {
      console.error(err.message);
      process.exit(1);
    }
    console.error(sanitizeSensitiveText(err instanceof Error ? err.message : String(err)));
    process.exit(1);
  }
}
