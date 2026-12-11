// Safe Wrangler CLI wrapper for ctxbase single-purpose scripts (spec §3.F, §2.1-10).
//
// Invariants:
// - Hardcodes exact Wrangler 4 flags:
//     * `whoami --json`
//     * `deploy --dry-run`
//     * `r2 bucket info <name> --json` (NEVER `r2 bucket list` substring matching)
//     * `r2 object get <bucket>/<key> --remote --pipe` (presence check only; body never returned/logged)
//     * `deployments list --json`
//     * `secret list --format json` (NOT `--json`)
//     * `secret put <name>` (stdin only; secret values never logged or exposed in errors)
// - Distinguishes `not_found` from auth/permission/R2-not-enabled/unknown errors using
//   structured error codes in addition to text; unknown errors ALWAYS fail closed.
// - Sanitizes tokens, hashes, and Cloudflare API tokens out of all surfaced diagnostics.

import { spawnSync } from "node:child_process";
import { existsSync } from "node:fs";
import { join, resolve } from "node:path";

export const MIN_NODE_VERSION = "22.12.0";
export const MIN_WRANGLER_VERSION = "4.36.0";
export const CLOUDFLARE_R2_DASHBOARD_URL = "https://dash.cloudflare.com/?to=/:account/r2/overview";

export class WranglerError extends Error {
  constructor(message, code = "wrangler_error", details = {}) {
    super(message);
    this.name = "WranglerError";
    this.code = code;
    this.details = details;
  }
}

// Strip ANSI escape sequences (OSC, CSI, and 2-byte ESC codes) so pattern matching and parsing
// are unaffected when Wrangler emits colored output despite NO_COLOR=1 (e.g. under WSL).
const ANSI_ESCAPE_RE =
  /\u001b\][^\u0007\u001b]*(?:\u0007|\u001b\\)|\u001b\[[0-9:;<=>?]*[ -/]*[@-~]|\u001b[@-Z\\-_]/g;

/**
 * Remove ANSI escape sequences (CSI, OSC, and 2-byte ESC sequences) from CLI output.
 */
export function stripAnsi(text) {
  if (typeof text !== "string" || !text) return "";
  return text.replace(ANSI_ESCAPE_RE, "");
}

export function parseSemver(raw) {
  if (typeof raw !== "string") return null;
  const m = stripAnsi(raw).trim().match(/(\d+)\.(\d+)\.(\d+)/);
  if (!m) return null;
  return {
    major: Number(m[1]),
    minor: Number(m[2]),
    patch: Number(m[3]),
    raw: `${m[1]}.${m[2]}.${m[3]}`,
  };
}

export function compareSemver(a, b) {
  const pa = typeof a === "string" ? parseSemver(a) : a;
  const pb = typeof b === "string" ? parseSemver(b) : b;
  if (!pa || !pb) return null;
  if (pa.major !== pb.major) return pa.major - pb.major;
  if (pa.minor !== pb.minor) return pa.minor - pb.minor;
  return pa.patch - pb.patch;
}

/**
 * Redact tokens, secrets, 64-char hex hashes, and Cloudflare API tokens before printing/logging.
 */
export function sanitizeSensitiveText(text, extraSecrets = []) {
  if (typeof text !== "string" || !text) return "";
  let out = stripAnsi(text);
  for (const s of extraSecrets) {
    if (typeof s === "string" && s.length >= 6) {
      out = out.split(s).join("[REDACTED]");
    }
  }
  out = out.replace(/\bctx[ob]_[A-Za-z0-9_-]{8,}\b/g, "[REDACTED_TOKEN]");
  out = out.replace(/\bctx[ar]2\.[A-Za-z0-9._-]{8,}\b/g, "[REDACTED_TOKEN]");
  out = out.replace(/(Authorization\s*:\s*Bearer\s+)[^\s"']+/gi, "$1[REDACTED]");
  out = out.replace(/(CLOUDFLARE_API_TOKEN\s*=\s*)[^\s"']+/gi, "$1[REDACTED]");
  out = out.replace(/(CTXBASE_(?:OWNER_TOKEN|OAUTH_SECRET|OWNER_TOKEN_HASH|CONFIG)\s*=\s*)[^\s"']+/gi, "$1[REDACTED]");
  return out;
}

/**
 * Parse JSON returned by Wrangler CLI commands.
 * Fails closed (`WranglerError` with code `invalid_json`) when JSON cannot be parsed cleanly.
 */
export function parseWranglerJson(stdout, commandLabel = "wrangler") {
  const trimmed = stripAnsi(String(stdout ?? "")).trim();
  if (!trimmed) {
    throw new WranglerError(
      `${commandLabel} の JSON 出力が空でした。Wrangler の状態を確認してください。`,
      "invalid_json",
    );
  }
  try {
    return JSON.parse(trimmed);
  } catch {
    // Some Wrangler commands emit banner lines or warnings before/after the JSON payload.
    // Try extracting the outermost JSON object or array safely; fail closed if ambiguous/invalid.
    const candidates = [];
    const firstObj = trimmed.indexOf("{");
    const lastObj = trimmed.lastIndexOf("}");
    if (firstObj >= 0 && lastObj > firstObj) {
      candidates.push({ start: firstObj, text: trimmed.slice(firstObj, lastObj + 1) });
    }
    const firstArr = trimmed.indexOf("[");
    const lastArr = trimmed.lastIndexOf("]");
    if (firstArr >= 0 && lastArr > firstArr) {
      candidates.push({ start: firstArr, text: trimmed.slice(firstArr, lastArr + 1) });
    }
    candidates.sort((a, b) => a.start - b.start);
    for (const c of candidates) {
      try {
        return JSON.parse(c.text);
      } catch {
        // try next candidate
      }
    }
    throw new WranglerError(
      `${commandLabel} の出力を JSON として解釈できませんでした（想定外の出力形式のため安全のため停止します）。`,
      "invalid_json",
    );
  }
}

/**
 * Extract Cloudflare API error codes from JSON or `[code: 10006]` style messages.
 */
export function extractCloudflareErrorCodes(text) {
  const codes = new Set();
  if (typeof text !== "string" || !text) return codes;
  const clean = stripAnsi(text);

  // Structured JSON error payloads (single JSON or JSON embedded in output).
  const jsonBlocks = clean.match(/\{[\s\S]*?\}/g) ?? [];
  for (const block of jsonBlocks) {
    try {
      const obj = JSON.parse(block);
      if (typeof obj?.code === "number" && Number.isInteger(obj.code)) {
        codes.add(obj.code);
      }
      if (Array.isArray(obj?.errors)) {
        for (const e of obj.errors) {
          if (typeof e?.code === "number" && Number.isInteger(e.code)) {
            codes.add(e.code);
          }
        }
      }
    } catch {
      // ignore non-JSON braces
    }
  }

  for (const m of clean.matchAll(/\[code:\s*(\d+)\]/gi)) {
    codes.add(Number(m[1]));
  }
  for (const m of clean.matchAll(/"code"\s*:\s*(\d+)/g)) {
    codes.add(Number(m[1]));
  }
  return codes;
}

function isWorkerNotFoundFailure(combined, codes) {
  return (
    codes.has(10007) ||
    codes.has(10090) ||
    combined.includes("workers.api.error.script_not_found") ||
    combined.includes("workers.api.error.service_not_found") ||
    combined.includes("script not found") ||
    combined.includes("could not find a worker") ||
    combined.includes("worker does not exist") ||
    combined.includes("no deployments found") ||
    /\bworker\s+["'][^"']+["'](?:\s+\(env:\s*[^)]+\))?\s+(?:was\s+)?not found\b/.test(combined)
  );
}

/**
 * Classify a non-zero Wrangler invocation strictly.
 * Only unambiguously recognized resource-missing cases return `not_found`.
 * Unknown errors ALWAYS return `unknown` (fail-closed).
 */
export function classifyWranglerFailure(result, context) {
  const cleanStdout = stripAnsi(String(result?.stdout ?? ""));
  const cleanStderr = stripAnsi(String(result?.stderr ?? ""));
  const combinedRaw = `${cleanStdout}\n${cleanStderr}`;
  const combined = combinedRaw.toLowerCase();
  const codes = extractCloudflareErrorCodes(combinedRaw);

  // 1. R2 not enabled on the Cloudflare account (Cloudflare code 10042 or dashboard prompt).
  if (
    codes.has(10042) ||
    combined.includes("please enable r2 through the cloudflare dashboard") ||
    combined.includes("r2 is not enabled") ||
    combined.includes("enable r2")
  ) {
    return {
      kind: "r2_not_enabled",
      codes: [...codes],
      message: `この Cloudflare アカウントで R2 が有効化されていません。Cloudflare ダッシュボード（${CLOUDFLARE_R2_DASHBOARD_URL}）で R2 を有効化してから再実行してください。`,
    };
  }

  // 2. Authentication / not logged in (Wrangler 4 `whoami --json` prints `{"loggedIn":false}` with exit 1).
  let loggedInFalse = false;
  try {
    const parsedOut = JSON.parse(cleanStdout.trim());
    if (parsedOut && typeof parsedOut === "object" && parsedOut.loggedIn === false) {
      loggedInFalse = true;
    }
  } catch {
    // ignore non-JSON stdout
  }
  if (
    loggedInFalse ||
    combined.includes('"loggedin":false') ||
    combined.includes('"loggedin": false') ||
    combined.includes("not logged in") ||
    combined.includes("not authenticated") ||
    combined.includes("you are not logged in") ||
    combined.includes("please run `wrangler login`") ||
    combined.includes("unable to authenticate request") ||
    combined.includes("invalid access token")
  ) {
    return {
      kind: "not_logged_in",
      codes: [...codes],
      message: "Cloudflare にログインしていないか、認証トークンが無効です。`npx wrangler login` を実行してください。",
    };
  }

  // 3. Permission / authorization errors (fail-closed; NEVER treat as not_found).
  if (
    codes.has(10000) ||
    codes.has(9109) ||
    codes.has(10014) ||
    codes.has(10023) ||
    combined.includes("authentication error") ||
    combined.includes("unauthorized") ||
    combined.includes("forbidden") ||
    combined.includes("permission") ||
    combined.includes("insufficient") ||
    combined.includes("does not have access")
  ) {
    return {
      kind: "permission_denied",
      codes: [...codes],
      message: "Cloudflare アカウントまたは API トークンの権限が不足しています。対象アカウントと権限（Workers・R2）を確認してください。",
    };
  }

  // 4. Multiple accounts without CLOUDFLARE_ACCOUNT_ID.
  if (
    combined.includes("more than one account available") ||
    combined.includes("multiple accounts") ||
    combined.includes("cloudflare_account_id")
  ) {
    return {
      kind: "multiple_accounts",
      codes: [...codes],
      message: "複数の Cloudflare アカウントがあります。環境変数 CLOUDFLARE_ACCOUNT_ID（または --account-id）で対象アカウントを固定してください。",
    };
  }

  // 5. Resource not found — strictly scoped by command context.
  if (context === "r2_bucket_info") {
    if (
      codes.has(10006) ||
      combined.includes("specified bucket does not exist") ||
      combined.includes("bucket does not exist") ||
      combined.includes("bucket not found") ||
      combined.includes("no such bucket")
    ) {
      return { kind: "not_found", codes: [...codes], message: "R2 バケットは存在しません。" };
    }
  } else if (context === "r2_object_get") {
    if (
      codes.has(10007) ||
      combined.includes("nosuchkey") ||
      combined.includes("specified key does not exist") ||
      combined.includes("object does not exist") ||
      combined.includes("key does not exist") ||
      combined.includes("object not found") ||
      combined.includes("the specified key was not found") ||
      combined.includes("was not found in bucket")
    ) {
      return { kind: "not_found", codes: [...codes], message: "R2 オブジェクトは存在しません。" };
    }
  } else if (context === "deployments_list" || context === "secret_list") {
    if (isWorkerNotFoundFailure(combined, codes)) {
      return { kind: "not_found", codes: [...codes], message: "対象 Worker はまだデプロイされていません。" };
    }
  }

  // 6. Resource already exists (e.g. r2 bucket create race).
  if (codes.has(10004) || combined.includes("already exists")) {
    return {
      kind: "already_exists",
      codes: [...codes],
      message: "対象リソースは既に存在します。",
    };
  }

  // 7. Unknown error -> fail closed.
  return {
    kind: "unknown",
    codes: [...codes],
    message: `Wrangler コマンドが想定外のエラーで失敗しました（exit=${String(result.status)}）。安全のため未存在とはみなさず停止します。`,
  };
}

/**
 * Extract the deployed Worker HTTPS URL from `wrangler deploy` output.
 * Returns null if ambiguous or not found (caller must require `--url` instead of guessing).
 */
export function extractDeployUrl(output) {
  if (typeof output !== "string" || !output) return null;
  const clean = stripAnsi(output);
  const matches = [...clean.matchAll(/https:\/\/[a-z0-9][a-z0-9.-]*\.[a-z]{2,}(?::\d+)?/gi)].map((m) =>
    m[0].replace(/\/+$/, ""),
  );
  const filtered = [];
  for (const url of matches) {
    let parsed;
    try {
      parsed = new URL(url);
    } catch {
      continue;
    }
    const host = parsed.hostname.toLowerCase();
    // Ignore Cloudflare documentation / telemetry / dashboard links that Wrangler may print.
    if (
      host === "developers.cloudflare.com" ||
      host === "dash.cloudflare.com" ||
      host === "github.com" ||
      host === "cloudflare.com" ||
      host === "www.cloudflare.com" ||
      host === "workers.cloudflare.com" ||
      host === "community.cloudflare.com"
    ) {
      continue;
    }
    if (!filtered.includes(url)) filtered.push(url);
  }
  const workersDev = filtered.filter((u) => /\.workers\.dev$/i.test(new URL(u).hostname));
  if (workersDev.length === 1) return workersDev[0];
  if (filtered.length === 1) return filtered[0];
  return null;
}

/**
 * Resolve the local Wrangler CLI entrypoint (`node_modules/wrangler/bin/wrangler.js` or
 * `CTXBASE_WRANGLER_BIN` override for fake-Wrangler tests).
 */
export function resolveWranglerInvocation(opts = {}) {
  const cwd = opts.cwd ?? process.cwd();
  const env = opts.env ?? process.env;
  if (env.CTXBASE_WRANGLER_BIN) {
    return { command: process.execPath, prefixArgs: [resolve(cwd, env.CTXBASE_WRANGLER_BIN)] };
  }
  const localBin = join(cwd, "node_modules", "wrangler", "bin", "wrangler.js");
  if (existsSync(localBin)) {
    return { command: process.execPath, prefixArgs: [localBin] };
  }
  const npxCmd = process.platform === "win32" ? "npx.cmd" : "npx";
  return { command: npxCmd, prefixArgs: ["wrangler"] };
}

/**
 * Default synchronous process runner for Wrangler CLI.
 */
export function defaultExecWrangler(args, opts = {}) {
  const cwd = opts.cwd ?? process.cwd();
  const env = { ...(opts.env ?? process.env) };
  if (opts.accountId) {
    env.CLOUDFLARE_ACCOUNT_ID = opts.accountId;
  }
  env.WRANGLER_SEND_METRICS = "false";
  env.NO_COLOR = "1";

  const { command, prefixArgs } = resolveWranglerInvocation({ cwd, env });
  const res = spawnSync(command, [...prefixArgs, ...args], {
    cwd,
    env,
    input: opts.input,
    encoding: "utf8",
    stdio: ["pipe", "pipe", "pipe"],
  });
  if (res.error) {
    return {
      status: 1,
      stdout: "",
      stderr: res.error.message,
      spawnError: res.error,
    };
  }
  return {
    status: typeof res.status === "number" ? res.status : 1,
    stdout: res.stdout ?? "",
    stderr: res.stderr ?? "",
  };
}

/**
 * Create a high-level Wrangler client with fixed Wrangler 4 flags and fail-closed error handling.
 */
export function createWranglerClient(opts = {}) {
  const cwd = opts.cwd ?? process.cwd();
  const baseEnv = opts.env ?? process.env;
  const configPath = opts.configPath;
  const execImpl = opts.execImpl ?? defaultExecWrangler;
  let accountId = opts.accountId ?? baseEnv.CLOUDFLARE_ACCOUNT_ID ?? "";

  function setAccountId(nextId) {
    accountId = nextId ?? "";
  }

  function runRaw(args, extraOpts = {}) {
    const secretsToMask = [];
    if (baseEnv.CLOUDFLARE_API_TOKEN) secretsToMask.push(baseEnv.CLOUDFLARE_API_TOKEN);
    if (extraOpts.input) secretsToMask.push(extraOpts.input);

    const res = execImpl(args, {
      cwd,
      env: baseEnv,
      accountId: extraOpts.accountId ?? (accountId || undefined),
      input: extraOpts.input,
    });
    return {
      ...res,
      sanitizedStdout: sanitizeSensitiveText(res.stdout ?? "", secretsToMask),
      sanitizedStderr: sanitizeSensitiveText(res.stderr ?? "", secretsToMask),
    };
  }

  function configArgs() {
    return configPath ? ["--config", configPath] : [];
  }

  function getVersion() {
    const res = runRaw(["--version"]);
    if (res.status !== 0) {
      throw new WranglerError(
        `Wrangler のバージョン確認に失敗しました。npm install を実行して Wrangler ${MIN_WRANGLER_VERSION} 以上を導入してください。`,
        "wrangler_unavailable",
        { stderr: res.sanitizedStderr },
      );
    }
    const parsed = parseSemver(`${res.stdout}\n${res.stderr}`);
    if (!parsed) {
      throw new WranglerError(
        `Wrangler のバージョン文字列を解釈できませんでした: ${res.sanitizedStdout.trim()}`,
        "wrangler_version_unknown",
      );
    }
    return parsed;
  }

  function whoami() {
    const res = runRaw(["whoami", "--json"]);
    if (res.status !== 0) {
      const classified = classifyWranglerFailure(res, "whoami");
      throw new WranglerError(classified.message, classified.kind, {
        codes: classified.codes,
        stderr: res.sanitizedStderr,
      });
    }
    const data = parseWranglerJson(res.stdout, "wrangler whoami --json");
    if (!data || typeof data !== "object" || data.loggedIn === false) {
      throw new WranglerError(
        "Cloudflare にログインしていません。`npx wrangler login` を実行してからやり直してください。",
        "not_logged_in",
      );
    }
    const accounts = Array.isArray(data.accounts)
      ? data.accounts
          .filter((a) => a && typeof a.id === "string" && a.id.trim())
          .map((a) => ({
            id: a.id.trim(),
            name: typeof a.name === "string" ? a.name.trim() : "",
          }))
      : [];
    return {
      loggedIn: true,
      authType: typeof data.authType === "string" ? data.authType : "",
      email: typeof data.email === "string" ? data.email : "",
      accounts,
    };
  }

  function deployDryRun() {
    const res = runRaw(["deploy", "--dry-run", ...configArgs()]);
    if (res.status !== 0) {
      const classified = classifyWranglerFailure(res, "deploy");
      throw new WranglerError(
        `wrangler deploy --dry-run に失敗しました: ${classified.kind === "unknown" ? res.sanitizedStderr.trim() || classified.message : classified.message}`,
        classified.kind === "unknown" ? "dry_run_failed" : classified.kind,
        { codes: classified.codes, stderr: res.sanitizedStderr, stdout: res.sanitizedStdout },
      );
    }
    return { ok: true, output: `${res.sanitizedStdout}\n${res.sanitizedStderr}`.trim() };
  }

  function r2BucketInfo(bucketName) {
    const res = runRaw(["r2", "bucket", "info", bucketName, "--json"]);
    if (res.status !== 0) {
      const classified = classifyWranglerFailure(res, "r2_bucket_info");
      if (classified.kind === "not_found") {
        return { exists: false, info: null };
      }
      throw new WranglerError(classified.message, classified.kind, {
        bucketName,
        codes: classified.codes,
        stderr: res.sanitizedStderr,
      });
    }
    const info = parseWranglerJson(res.stdout, `wrangler r2 bucket info ${bucketName} --json`);
    const returnedName = typeof info?.name === "string" ? info.name.trim() : "";
    if (returnedName && returnedName !== bucketName) {
      throw new WranglerError(
        `R2 バケット名の照合に失敗しました（期待: ${bucketName} / 応答: ${returnedName}）。`,
        "bucket_name_mismatch",
      );
    }
    const objectCountRaw = info?.object_count ?? info?.objectCount ?? info?.objects;
    const objectCount =
      typeof objectCountRaw === "number" && Number.isFinite(objectCountRaw)
        ? objectCountRaw
        : typeof objectCountRaw === "string" && /^\d+$/.test(objectCountRaw)
          ? Number(objectCountRaw)
          : null;
    return {
      exists: true,
      info: {
        name: returnedName || bucketName,
        objectCount,
        location: typeof info?.location === "string" ? info.location : null,
      },
    };
  }

  function r2BucketCreate(bucketName) {
    const res = runRaw(["r2", "bucket", "create", bucketName]);
    if (res.status !== 0) {
      const classified = classifyWranglerFailure(res, "r2_bucket_create");
      throw new WranglerError(classified.message, classified.kind, {
        bucketName,
        codes: classified.codes,
        stderr: res.sanitizedStderr,
      });
    }
    return { created: true, bucketName };
  }

  /**
   * Check whether a specific object key (e.g. `_system/config.json`) exists in the remote R2 bucket.
   * NEVER returns or logs the object's contents.
   */
  function r2ObjectExists(bucketName, key) {
    const res = runRaw(["r2", "object", "get", `${bucketName}/${key}`, "--remote", "--pipe"]);
    if (res.status !== 0) {
      const classified = classifyWranglerFailure(res, "r2_object_get");
      if (classified.kind === "not_found") {
        return { exists: false };
      }
      throw new WranglerError(classified.message, classified.kind, {
        bucketName,
        key,
        codes: classified.codes,
        stderr: res.sanitizedStderr,
      });
    }
    return { exists: true };
  }

  function deploymentsList(workerName) {
    const args = ["deployments", "list", "--json", ...configArgs()];
    if (workerName) args.push("--name", workerName);
    const res = runRaw(args);
    if (res.status !== 0) {
      const classified = classifyWranglerFailure(res, "deployments_list");
      if (classified.kind === "not_found") {
        return { exists: false, deployments: [] };
      }
      throw new WranglerError(classified.message, classified.kind, {
        workerName,
        codes: classified.codes,
        stderr: res.sanitizedStderr,
      });
    }
    const parsed = parseWranglerJson(res.stdout, "wrangler deployments list --json");
    const list = Array.isArray(parsed)
      ? parsed
      : Array.isArray(parsed?.deployments)
        ? parsed.deployments
        : null;
    if (!list) {
      throw new WranglerError(
        "wrangler deployments list --json の応答形式が想定外でした。",
        "invalid_json",
      );
    }
    return {
      exists: list.length > 0,
      deployments: list.map((d) => ({
        id: typeof d?.id === "string" ? d.id : "",
        createdOn: typeof d?.created_on === "string" ? d.created_on : "",
      })),
    };
  }

  function secretList(workerName) {
    // IMPORTANT: Wrangler uses `--format json` (NOT `--json`) for `secret list`.
    const args = ["secret", "list", "--format", "json", ...configArgs()];
    if (workerName) args.push("--name", workerName);
    const res = runRaw(args);
    if (res.status !== 0) {
      const classified = classifyWranglerFailure(res, "secret_list");
      if (classified.kind === "not_found") {
        return { exists: false, names: [] };
      }
      throw new WranglerError(classified.message, classified.kind, {
        workerName,
        codes: classified.codes,
        stderr: res.sanitizedStderr,
      });
    }
    const parsed = parseWranglerJson(res.stdout, "wrangler secret list --format json");
    if (!Array.isArray(parsed)) {
      throw new WranglerError(
        "wrangler secret list --format json の応答が配列ではありません。",
        "invalid_json",
      );
    }
    const names = [];
    for (const item of parsed) {
      if (typeof item === "string" && item.trim()) names.push(item.trim());
      else if (item && typeof item.name === "string" && item.name.trim()) names.push(item.name.trim());
    }
    return { exists: true, names };
  }

  function secretPut(secretName, secretValue, workerName) {
    const args = ["secret", "put", secretName, ...configArgs()];
    if (workerName) args.push("--name", workerName);
    const res = runRaw(args, { input: secretValue });
    if (res.status !== 0) {
      const classified = classifyWranglerFailure(res, "secret_put");
      throw new WranglerError(
        `Secret "${secretName}" の登録に失敗しました: ${classified.message}`,
        classified.kind === "unknown" ? "secret_put_failed" : classified.kind,
        { secretName, codes: classified.codes, stderr: res.sanitizedStderr },
      );
    }
    return { ok: true, secretName };
  }

  function deploy() {
    const res = runRaw(["deploy", ...configArgs()]);
    if (res.status !== 0) {
      const classified = classifyWranglerFailure(res, "deploy");
      throw new WranglerError(
        `Worker のデプロイに失敗しました: ${classified.kind === "unknown" ? res.sanitizedStderr.trim() || classified.message : classified.message}`,
        classified.kind === "unknown" ? "deploy_failed" : classified.kind,
        { codes: classified.codes, stderr: res.sanitizedStderr, stdout: res.sanitizedStdout },
      );
    }
    const combined = `${res.sanitizedStdout}\n${res.sanitizedStderr}`;
    const url = extractDeployUrl(combined);
    return { ok: true, url, output: combined };
  }

  return {
    setAccountId,
    getAccountId: () => accountId,
    getVersion,
    whoami,
    deployDryRun,
    r2BucketInfo,
    r2BucketCreate,
    r2ObjectExists,
    deploymentsList,
    secretList,
    secretPut,
    deploy,
  };
}
