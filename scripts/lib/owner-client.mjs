// Shared owner CLI client library (spec §3.G / §3.F):
// - Rejects `--token` CLI arguments (owner tokens must come only from env vars or owner env files).
// - Enforces HTTPS URLs, allowing HTTP only for `localhost` and `127.0.0.1`.
// - Provides interactive confirmation / `--yes` gating for destructive operations.
// - Formats owner API errors consistently without ever echoing secrets.

import { existsSync, readFileSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";
import { createInterface } from "node:readline/promises";

export class OwnerCliError extends Error {
  constructor(message, code = "cli_error") {
    super(message);
    this.code = code;
  }
}

/**
 * Refuse any `--token` / `--token=...` CLI argument so owner tokens are never
 * passed via process argv (which leaks into shell history and process listings).
 */
export function assertNoTokenArg(argv) {
  for (const arg of argv) {
    if (arg === "--token" || arg.startsWith("--token=")) {
      throw new OwnerCliError(
        "エラー: --token オプションはセキュリティ上の理由で廃止されました。オーナートークンは環境変数 CTXBASE_OWNER_TOKEN または所有者用設定ファイル（~/.config/ctxbase/owner.env や ./.env）に設定してください。",
        "token_arg_forbidden",
      );
    }
  }
}

/**
 * Validate the ctxbase base URL:
 * - Only `https:` is allowed, except `http:` strictly for `localhost` or `127.0.0.1`.
 * - Rejects embedded userinfo, query strings, fragments, and non-HTTP(S) schemes.
 */
export function validateOwnerUrl(rawUrl) {
  if (typeof rawUrl !== "string" || !rawUrl.trim()) {
    throw new OwnerCliError(
      "エラー: CTXBASE_URL を指定してください（https://... または開発用の http://localhost / http://127.0.0.1）。",
      "missing_url",
    );
  }
  let parsed;
  try {
    parsed = new URL(rawUrl.trim());
  } catch {
    throw new OwnerCliError(`エラー: URL の形式が不正です: ${rawUrl}`, "invalid_url");
  }
  if (parsed.username || parsed.password) {
    throw new OwnerCliError("エラー: URL に認証情報（user:pass@）を含めることはできません。", "invalid_url");
  }
  if (parsed.search || parsed.hash) {
    throw new OwnerCliError("エラー: ベースURLにクエリ文字列やフラグメントを含めることはできません。", "invalid_url");
  }
  const proto = parsed.protocol.toLowerCase();
  const host = parsed.hostname.toLowerCase();
  if (proto === "https:") {
    return rawUrl.trim().replace(/\/+$/, "");
  }
  if (proto === "http:") {
    if (host === "localhost" || host === "127.0.0.1") {
      return rawUrl.trim().replace(/\/+$/, "");
    }
    throw new OwnerCliError(
      "エラー: HTTP URL は localhost と 127.0.0.1 のみ許可されています。外部サーバーには https:// を指定してください。",
      "insecure_http_url",
    );
  }
  throw new OwnerCliError(
    `エラー: 未対応の URL スキームです（${proto}）。https:// を指定してください。`,
    "invalid_url_scheme",
  );
}

/**
 * Load owner configuration from local `.env` / `.ctxbase/owner.env` and
 * `~/.config/ctxbase/owner.env`. Process environment variables always take precedence.
 */
export function loadOwnerEnvFiles(opts = {}) {
  const cwd = opts.cwd ?? process.cwd();
  const home = opts.home ?? homedir();
  const out = {};
  const candidates = [
    join(cwd, ".env"),
    join(cwd, ".ctxbase", "owner.env"),
    join(home, ".config", "ctxbase", "env"),
    join(home, ".config", "ctxbase", "owner.env"),
  ];
  for (const file of candidates) {
    if (!existsSync(file)) continue;
    try {
      const lines = readFileSync(file, "utf8").split(/\r?\n/);
      for (const raw of lines) {
        const line = raw.trim();
        if (!line || line.startsWith("#")) continue;
        const eq = line.indexOf("=");
        if (eq <= 0) continue;
        const key = line.slice(0, eq).trim();
        let val = line.slice(eq + 1).trim();
        if ((val.startsWith('"') && val.endsWith('"')) || (val.startsWith("'") && val.endsWith("'"))) {
          val = val.slice(1, -1);
        }
        if (val) out[key] = val;
      }
    } catch {
      // ignore unreadable env file
    }
  }
  return out;
}

export function takeOption(args, flag) {
  const idx = args.indexOf(flag);
  if (idx < 0) return undefined;
  const val = args[idx + 1];
  args.splice(idx, 2);
  return val;
}

export function takeBool(args, flag) {
  const idx = args.indexOf(flag);
  if (idx < 0) return false;
  args.splice(idx, 1);
  return true;
}

/**
 * Resolve validated base URL and owner token from argv (`--url` only), env vars,
 * and owner env files. Always rejects `--token` in argv.
 */
export function resolveOwnerConfig(argv, opts = {}) {
  assertNoTokenArg(argv);
  const args = [...argv];
  const env = opts.env ?? process.env;
  const fileEnv = loadOwnerEnvFiles({ cwd: opts.cwd, home: opts.home });
  const baseRaw = takeOption(args, "--url") ?? env.CTXBASE_URL ?? fileEnv.CTXBASE_URL ?? "";
  const ownerToken = env.CTXBASE_OWNER_TOKEN ?? fileEnv.CTXBASE_OWNER_TOKEN ?? "";

  if (!baseRaw || !ownerToken) {
    throw new OwnerCliError(
      "エラー: CTXBASE_URL と CTXBASE_OWNER_TOKEN を環境変数または ~/.config/ctxbase/owner.env に設定してください（--help で使い方表示）。",
      "missing_credentials",
    );
  }
  const base = validateOwnerUrl(baseRaw);
  return { base, ownerToken, args };
}

/**
 * Gate destructive CLI operations behind interactive confirmation or `--yes`.
 * In non-TTY contexts without `--yes`, always refuses with an actionable error.
 */
export async function confirmDestructive(opts) {
  const {
    prompt,
    yes = false,
    stdin = process.stdin,
    stdout = process.stdout,
    cancelMessage = "中止しました（変更は行っていません）。",
  } = opts;
  if (yes) return true;
  if (!stdin.isTTY) {
    throw new OwnerCliError(
      "確認なしではこの操作を実行しません。対話端末で確認するか --yes を指定してください。",
      "confirmation_required",
    );
  }
  const rl = createInterface({ input: stdin, output: stdout });
  let answer = "";
  try {
    answer = (await rl.question(`${prompt} [y/N]: `)).trim().toLowerCase();
  } finally {
    rl.close();
  }
  if (answer !== "y" && answer !== "yes") {
    console.log(cancelMessage);
    return false;
  }
  return true;
}

export function createOwnerClient({ base, ownerToken, fetchImpl = fetch }) {
  async function callSetup(path, method = "GET", body = undefined) {
    const headers = { authorization: `Bearer ${ownerToken}` };
    if (body !== undefined) headers["content-type"] = "application/json";
    let res;
    try {
      res = await fetchImpl(`${base}${path}`, {
        method,
        headers,
        body: body !== undefined ? JSON.stringify(body) : undefined,
      });
    } catch {
      console.error(`失敗 (${path}): サーバーへ接続できませんでした（${base}）。URL と通信状況を確認してください。`);
      process.exit(1);
    }
    const json = await res.json().catch(() => null);
    if (!res.ok) {
      const reqId = (json && json.requestId) || res.headers.get("x-request-id") || "";
      const msg = (json && (json.message || json.error)) || `HTTP ${res.status}`;
      const sentNote =
        json && typeof json.sent === "boolean"
          ? json.sent
            ? " [外部AIへ送信後に失敗・自動再試行なし]"
            : " [外部AIへ送信していません]"
          : "";
      console.error(`失敗 (${path}, HTTP ${res.status}${reqId ? `, requestId=${reqId}` : ""})${sentNote}: ${msg}`);
      if (res.status === 409 && json?.error === "config_conflict") {
        console.error("再実行する前に `npm run admin -- status` で最新の設定を確認してください。");
      } else if (res.status === 409 && json?.error === "token_already_exists") {
        console.error("既存の接続キーを上書きする場合は `npm run admin -- agent issue-token <id> --yes` を実行してください。");
      } else if (res.status === 503 && json?.error === "config_invalid") {
        console.error("`npm run admin -- diagnostics` で壊れた設定の詳細と復旧手順を確認してください。");
      } else if (res.status === 400 && json?.error === "blocked_content" && json?.canOverride) {
        console.error(`一致した禁止パターン: ${json.label ?? "不明"}`);
        console.error("秘密情報ではなく誤検知であることを確認した場合は、--allow-blocked-override を付けて再実行してください。");
      } else if (res.status === 429) {
        const retryAfter = res.headers.get("retry-after") || "60";
        console.error(`レート制限に達しました。${retryAfter} 秒ほど待ってから再実行してください。`);
      }
      process.exit(1);
    }
    return json;
  }

  return { base, callSetup };
}
