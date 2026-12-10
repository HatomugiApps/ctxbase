#!/usr/bin/env node
// Single-purpose CLI: re-issue ONLY the owner token, without touching memory or configuration (spec §3.F).
//
// Usage:
//   npm run reset-owner-token -- [--dry-run] [--yes] [--account-id <ID>] [--config <path>]
//
// Invariants:
// - Destructive (immediately invalidates the previous owner token and all browser sessions),
//   so interactive confirmation or `--yes` is mandatory; refuses to run in non-TTY without `--yes`.
// - `--dry-run` neither generates nor prints any token and modifies nothing.
// - Displays the newly generated owner token ONCE and confirms it is saved BEFORE calling
//   `wrangler secret put CTXBASE_OWNER_TOKEN_HASH` (so no failure can lose the token).
// - Memory files (`spaces/*.md`) and runtime configuration (`_system/config.json`) are never modified.

import { createHash, randomBytes } from "node:crypto";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";

import {
  OwnerCliError,
  assertNoTokenArg,
  confirmDestructive,
  takeBool,
  takeOption,
} from "./lib/owner-client.mjs";
import { ProjectConfigError, loadProjectConfig } from "./lib/project-config.mjs";
import {
  WranglerError,
  createWranglerClient,
  sanitizeSensitiveText,
} from "./lib/wrangler.mjs";

export const RESET_OWNER_TOKEN_HELP = `ctxbase reset-owner-token（オーナートークン再発行専用 CLI）

役割:
  記憶（spaces/*.md）と設定（_system/config.json）には一切触れず、
  オーナートークンのハッシュ（Secret: CTXBASE_OWNER_TOKEN_HASH）だけを再発行します。
  実行すると以前のオーナートークンとサインイン済みブラウザセッションはすべて無効になります。

使い方:
  npm run reset-owner-token -- [オプション]

オプション:
  --dry-run             対象 Worker とアカウントの確認・実行計画の表示のみ（トークン生成なし・変更なし）
  --yes, -y             対話確認を省略して実行する（非対話環境では --yes 必須）
  --account-id <ID>     対象の Cloudflare アカウント ID（環境変数 CLOUDFLARE_ACCOUNT_ID より優先）
  --config <path>       読み取る wrangler.toml のパス（既定: wrangler.toml。変更はしません）
  -h, --help            このヘルプを表示
`;

const sha256Hex = (s) => createHash("sha256").update(s).digest("hex");
const b64url = (buf) =>
  Buffer.from(buf).toString("base64").replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");

export async function runResetOwnerTokenCli(argv, opts = {}) {
  assertNoTokenArg(argv);
  const log = opts.log ?? ((line) => console.log(line));
  const cwd = opts.cwd ?? process.cwd();
  const env = opts.env ?? process.env;

  const args = [...argv];
  if (args.includes("--help") || args.includes("-h") || args[0] === "help") {
    log(RESET_OWNER_TOKEN_HELP.trimEnd());
    return { ok: true, help: true };
  }

  const dryRun = takeBool(args, "--dry-run");
  const yes = takeBool(args, "--yes") || takeBool(args, "-y");
  const explicitAccountId = takeOption(args, "--account-id");
  const configOpt = takeOption(args, "--config");

  for (const a of args) {
    throw new OwnerCliError(`不明な引数です: ${a}（--help で使い方表示）`, "invalid_argument");
  }

  let projectConfig;
  try {
    projectConfig = loadProjectConfig({ cwd, configPath: configOpt });
  } catch (err) {
    if (err instanceof ProjectConfigError) {
      throw new OwnerCliError(err.message, err.code);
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

  let who;
  try {
    who = wrangler.whoami();
  } catch (err) {
    throw new OwnerCliError(
      err instanceof Error ? err.message : String(err),
      err instanceof WranglerError ? err.code : "wrangler_error",
    );
  }

  const requestedAccountId = (explicitAccountId ?? env.CLOUDFLARE_ACCOUNT_ID ?? "").trim();
  let targetAccount = null;
  if (who.accounts.length === 0) {
    throw new OwnerCliError(
      "利用可能な Cloudflare アカウントが見つかりません。`npx wrangler login` を実行してください。",
      "not_logged_in",
    );
  }
  if (requestedAccountId) {
    targetAccount = who.accounts.find((a) => a.id === requestedAccountId) ?? null;
    if (!targetAccount) {
      throw new OwnerCliError(
        `指定されたアカウント ID（${requestedAccountId}）がログイン先に見つかりません。CLOUDFLARE_ACCOUNT_ID を確認してください。`,
        "account_mismatch",
      );
    }
  } else if (who.accounts.length > 1) {
    const list = who.accounts.map((a) => `  - ${a.name || "(無名)"} (${a.id})`).join("\n");
    throw new OwnerCliError(
      `複数の Cloudflare アカウントがあります。CLOUDFLARE_ACCOUNT_ID または --account-id で対象を固定してください:\n${list}`,
      "multiple_accounts",
    );
  } else {
    targetAccount = who.accounts[0];
  }
  wrangler.setAccountId(targetAccount.id);

  log(`ctxbase reset-owner-token${dryRun ? " (dry-run: 変更・トークン生成なし)" : ""}`);
  log(`  アカウント: ${targetAccount.name ? `${targetAccount.name} (${targetAccount.id})` : targetAccount.id}`);
  log(`  Worker名:   ${projectConfig.workerName}（正本: wrangler.toml）`);
  log("  変更対象:   Secret CTXBASE_OWNER_TOKEN_HASH のみ（記憶・設定は変更しません）");

  if (dryRun) {
    log("  実行時の影響: 以前のオーナートークンと全ブラウザセッション（/setup・OAuth承認画面）が無効になります。");
    log("  反映確認（実行後）: CTXBASE_OWNER_TOKEN=<新しいオーナートークン> npm run admin -- diagnostics");
    log("\ndry-run のため、新しいオーナートークンは生成も登録もしていません。");
    return { ok: true, dryRun: true, changed: false };
  }

  const confirmed = await confirmDestructive({
    prompt: `Worker "${projectConfig.workerName}" のオーナートークンを再発行しますか？以前のトークンと全ブラウザセッションは即座に無効になります。`,
    yes,
    stdin: opts.stdin,
    stdout: opts.stdout,
    log,
  });
  if (!confirmed) {
    return { ok: false, cancelled: true, changed: false };
  }

  // Generate and show the new token ONCE BEFORE registering the Secret.
  const ownerToken = `ctxo_${b64url(randomBytes(32))}`;
  const ownerTokenHash = sha256Hex(ownerToken);

  log("");
  log("=== 新しいオーナートークン（Secret 登録前の1回限り表示） ===");
  log(`  オーナートークン: ${ownerToken} （パスワード管理ツールに保存してください）`);
  log("サーバー側には SHA-256 ハッシュのみが登録され、平文の再表示はできません。");
  log("");

  const saved = await confirmDestructive({
    prompt: "新しいオーナートークンを安全な場所へ保存しましたか？（保存確認後に Secret を更新します）",
    yes,
    stdin: opts.stdin,
    stdout: opts.stdout,
    log,
    cancelMessage: "保存が確認できなかったため、Secret を更新せずに中止しました。",
  });
  if (!saved) {
    return { ok: false, cancelled: true, changed: false };
  }

  try {
    wrangler.secretPut("CTXBASE_OWNER_TOKEN_HASH", ownerTokenHash, projectConfig.workerName);
  } catch (err) {
    throw new OwnerCliError(
      sanitizeSensitiveText(err instanceof Error ? err.message : String(err), [ownerToken, ownerTokenHash]),
      err instanceof WranglerError ? err.code : "secret_put_failed",
    );
  }

  log("");
  log("新しいオーナートークンを発行しました。以前のオーナートークンは使えなくなります。");
  log("サインイン済みの全ブラウザセッション（/setup・OAuth承認画面）も自動で無効になり、再ログインが必要です。");
  log("記憶と設定は一切変更していません。");
  log("");
  log("反映確認（診断）:");
  log("  CTXBASE_OWNER_TOKEN=<新しいオーナートークン> npm run admin -- diagnostics");
  return { ok: true, dryRun: false, changed: true };
}

const isDirectRun =
  process.argv[1] && resolve(process.argv[1]) === resolve(fileURLToPath(import.meta.url));

if (isDirectRun) {
  try {
    await runResetOwnerTokenCli(process.argv.slice(2));
  } catch (err) {
    console.error(sanitizeSensitiveText(err instanceof Error ? err.message : String(err)));
    process.exit(1);
  }
}
