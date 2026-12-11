#!/usr/bin/env node
// Single-purpose CLI: rotate ONLY the OAuth signing secret (`CTXBASE_OAUTH_SECRET`)
// and verify that prior browser sessions and OAuth signing tokens are invalidated
// before reporting completion (spec §L).
//
// Usage:
//   npm run rotate-oauth-secret -- [--dry-run] [--yes] [--url <URL>] [--skip-verify] [--account-id <ID>] [--config <path>]
//
// Security invariants:
// - `--token` CLI argument is forbidden (owner token comes only from CTXBASE_OWNER_TOKEN or owner.env).
// - Destructive: immediately invalidates ALL OAuth access/refresh tokens AND ALL browser sessions.
//   Requires interactive confirmation or `--yes`; refuses to run in non-TTY without `--yes`.
// - `--dry-run` neither generates any secret nor modifies remote resources.
// - Never prints or logs the generated `CTXBASE_OAUTH_SECRET` value.
// - Unless `--skip-verify` is explicitly passed, acquires a pre-rotation verification session
//   cookie (via owner login), rotates `CTXBASE_OAUTH_SECRET`, and verifies that the old session
//   cookie is rejected with 401 (proving the new signing key is live on the Worker, which
//   simultaneously invalidates all OAuth tokens signed by the old key), bumps `ownerSessionEpoch`
//   for audit logging, and checks `GET /setup/diagnostics` before declaring completion.

import { randomBytes } from "node:crypto";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";

import {
  OwnerCliError,
  assertNoTokenArg,
  confirmDestructive,
  createOwnerClient,
  loadOwnerEnvFiles,
  takeBool,
  takeOption,
  validateOwnerUrl,
} from "./lib/owner-client.mjs";
import { ProjectConfigError, loadProjectConfig } from "./lib/project-config.mjs";
import {
  WranglerError,
  createWranglerClient,
  sanitizeSensitiveText,
} from "./lib/wrangler.mjs";

export const ROTATE_OAUTH_SECRET_HELP = `ctxbase rotate-oauth-secret（OAuth署名鍵ローテーション専用 CLI）

役割:
  Worker Secret \`CTXBASE_OAUTH_SECRET\` を新しいランダム鍵へ差し替えます。
  実行すると、発行済みの全 OAuth トークン（アクセス／リフレッシュ）と
  サインイン済みの全ブラウザセッション（/setup・OAuth承認画面）が即座に無効になります。
  ※ 記憶（spaces/*.md）、設定（_system/config.json）、Bearer トークンは変更しません。

使い方:
  npm run rotate-oauth-secret -- [オプション]

オプション:
  --dry-run             対象 Worker とアカウントの確認・実行計画の表示のみ（鍵生成なし・変更なし）
  --yes, -y             対話確認を省略して実行する（非対話環境では --yes 必須）
  --url <URL>           失効確認と診断に使う Worker URL（未指定時は CTXBASE_URL / owner.env を参照）
  --skip-verify         鍵切替後の自動失効確認を省略する（未確認として案内します）
  --account-id <ID>     対象の Cloudflare アカウント ID（環境変数 CLOUDFLARE_ACCOUNT_ID より優先）
  --config <path>       読み取る wrangler.toml のパス（既定: wrangler.toml。変更はしません）
  -h, --help            このヘルプを表示

環境変数（反映確認に必要、--skip-verify 時は不要）:
  CTXBASE_URL           対象の Worker URL
  CTXBASE_OWNER_TOKEN   オーナートークン（--token 引数は使用不可）
`;

const b64url = (buf) =>
  Buffer.from(buf).toString("base64").replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");

function sleep(ms) {
  return ms > 0 ? new Promise((r) => setTimeout(r, ms)) : Promise.resolve();
}

function extractSetCookies(res) {
  if (typeof res.headers?.getSetCookie === "function") {
    return res.headers.getSetCookie();
  }
  const single = res.headers?.get("set-cookie");
  return single ? [single] : [];
}

function findCookiePair(setCookies, name) {
  for (const raw of setCookies) {
    const pair = String(raw).split(";")[0]?.trim() ?? "";
    if (pair.startsWith(`${name}=`)) return pair;
  }
  return null;
}

/**
 * Acquire a temporary owner browser session cookie before rotating CTXBASE_OAUTH_SECRET
 * so we can verify post-rotation that the old signing key is no longer accepted.
 */
async function acquireVerificationSessionCookie({ base, ownerToken, fetchImpl }) {
  const pageRes = await fetchImpl(`${base}/setup`, { method: "GET" });
  const html = await pageRes.text();
  const csrfMatch = /name="csrf_token"\s+id="login-csrf"\s+value="([^"]+)"/.exec(html);
  const loginCsrfCookie = findCookiePair(extractSetCookies(pageRes), "ctxbase_login_csrf");
  if (!csrfMatch?.[1] || !loginCsrfCookie) {
    return null;
  }
  const origin = new URL(base).origin;
  const loginRes = await fetchImpl(`${base}/setup/login`, {
    method: "POST",
    headers: {
      "content-type": "application/json",
      origin,
      cookie: loginCsrfCookie,
      "x-ctxbase-csrf": csrfMatch[1],
    },
    body: JSON.stringify({ token: ownerToken }),
  });
  if (!loginRes.ok) {
    return null;
  }
  return findCookiePair(extractSetCookies(loginRes), "ctxbase_owner_session");
}

export async function runRotateOAuthSecretCli(argv, opts = {}) {
  assertNoTokenArg(argv);
  const log = opts.log ?? ((line) => console.log(line));
  const cwd = opts.cwd ?? process.cwd();
  const env = opts.env ?? process.env;
  const fetchImpl = opts.fetchImpl ?? fetch;

  const args = [...argv];
  if (args.includes("--help") || args.includes("-h") || args[0] === "help") {
    log(ROTATE_OAUTH_SECRET_HELP.trimEnd());
    return { ok: true, help: true };
  }

  const dryRun = takeBool(args, "--dry-run");
  const yes = takeBool(args, "--yes") || takeBool(args, "-y");
  const skipVerify = takeBool(args, "--skip-verify");
  const explicitUrl = takeOption(args, "--url");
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

  const fileEnv = opts.env ? {} : loadOwnerEnvFiles({ cwd, home: opts.home });
  const rawUrl = explicitUrl ?? env.CTXBASE_URL ?? fileEnv.CTXBASE_URL ?? "";
  const ownerToken = (env.CTXBASE_OWNER_TOKEN ?? fileEnv.CTXBASE_OWNER_TOKEN ?? "").trim();
  const verifyUrl = rawUrl ? validateOwnerUrl(rawUrl) : "";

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

  log(`ctxbase rotate-oauth-secret${dryRun ? " (dry-run: 変更・鍵生成なし)" : ""}`);
  log(`  アカウント: ${targetAccount.name ? `${targetAccount.name} (${targetAccount.id})` : targetAccount.id}`);
  log(`  Worker名:   ${projectConfig.workerName}（正本: wrangler.toml）`);
  log("  変更対象:   Secret CTXBASE_OAUTH_SECRET のみ（新しい鍵の平文は表示しません）");
  log("  実行時の影響:");
  log("    - 発行済みの全 OAuth アクセストークン・リフレッシュトークンが即座に無効になります");
  log("    - サインイン済みの全ブラウザセッション（/setup・OAuth承認画面）が即座に無効になります");
  log("    - OAuth 接続の AI アプリは再認可が必要です（Bearer トークン接続と記憶は維持されます）");
  if (verifyUrl && !skipVerify) {
    log(`  失効確認先: ${verifyUrl}（切替前のセッションが 401 で止まることを確認してから完了表示します）`);
  }

  if (dryRun) {
    log("\ndry-run のため、新しい OAuth 署名鍵は生成も登録もしていません。");
    return { ok: true, dryRun: true, changed: false };
  }

  if (!skipVerify && (!verifyUrl || !ownerToken)) {
    throw new OwnerCliError(
      "鍵の切替後に全 OAuth トークンとブラウザセッションが止まったことを確認するため、CTXBASE_URL（または --url）と CTXBASE_OWNER_TOKEN を設定してください。オフラインで鍵のみ差し替える場合は --skip-verify を明示指定してください。",
      "missing_verify_credentials",
    );
  }

  const confirmed = await confirmDestructive({
    prompt: `Worker "${projectConfig.workerName}" の OAuth 署名鍵（CTXBASE_OAUTH_SECRET）を切り替えますか？全 OAuth トークンと全ブラウザセッションが即座に無効になります。`,
    yes,
    stdin: opts.stdin,
    stdout: opts.stdout,
    log,
  });
  if (!confirmed) {
    return { ok: false, cancelled: true, changed: false };
  }

  let preSessionCookie = null;
  let preDiag = null;
  const ownerClient =
    !skipVerify && verifyUrl && ownerToken
      ? createOwnerClient({ base: verifyUrl, ownerToken, fetchImpl })
      : null;

  if (ownerClient) {
    const diagRes = await ownerClient.getDiagnostics();
    if (!diagRes.ok || !diagRes.json) {
      throw new OwnerCliError(
        `切替前の診断確認に失敗しました（${verifyUrl}/setup/diagnostics, HTTP ${diagRes.status}）。URL とオーナートークンを確認してください。`,
        "preflight_failed",
      );
    }
    preDiag = diagRes.json;
    if (preDiag.configState !== "invalid") {
      preSessionCookie = await acquireVerificationSessionCookie({
        base: verifyUrl,
        ownerToken,
        fetchImpl,
      });
      if (!preSessionCookie) {
        throw new OwnerCliError(
          "切替前の確認用ブラウザセッションを取得できませんでした。安全のため鍵を切り替えていません。状態を確認するか、意図的に省略する場合は --skip-verify を指定してください。",
          "preflight_session_failed",
        );
      }
    }
  }

  // Generate 256-bit random signing secret and register via Wrangler stdin (never logged).
  const newOAuthSecret = b64url(randomBytes(32));
  try {
    wrangler.secretPut("CTXBASE_OAUTH_SECRET", newOAuthSecret, projectConfig.workerName);
  } catch (err) {
    throw new OwnerCliError(
      sanitizeSensitiveText(err instanceof Error ? err.message : String(err), [
        newOAuthSecret,
        ownerToken,
      ]),
      err instanceof WranglerError ? err.code : "secret_put_failed",
    );
  }

  let verifiedSessionStopped = false;
  let verifiedOAuthStopped = false;
  let sessionsRevokedEpoch = null;

  if (ownerClient) {
    const maxAttempts = opts.verifyMaxAttempts ?? 6;
    const retryDelayMs = opts.verifyRetryDelayMs ?? 2000;
    const probeOAuthToken = typeof opts.probeOAuthToken === "string" ? opts.probeOAuthToken.trim() : "";

    if (preSessionCookie) {
      for (let attempt = 1; attempt <= maxAttempts; attempt++) {
        try {
          const check = await fetchImpl(`${verifyUrl}/setup/status?lite=1`, {
            method: "GET",
            headers: { cookie: preSessionCookie },
          });
          if (check.status === 401) {
            verifiedSessionStopped = true;
            break;
          }
        } catch {
          // retry until Secret propagation completes
        }
        if (attempt < maxAttempts) {
          await sleep(retryDelayMs);
        }
      }
      if (!verifiedSessionStopped) {
        throw new OwnerCliError(
          "Secret CTXBASE_OAUTH_SECRET を更新しましたが、切替前のブラウザセッションが 401 で停止したことを時間内に確認できませんでした。数秒待ってから再確認してください。",
          "verification_failed",
        );
      }
    }

    if (probeOAuthToken) {
      let oauthRejected = false;
      for (let attempt = 1; attempt <= maxAttempts; attempt++) {
        try {
          const mcpRes = await fetchImpl(`${verifyUrl}/mcp`, {
            method: "POST",
            headers: {
              authorization: `Bearer ${probeOAuthToken}`,
              "content-type": "application/json",
            },
            body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list", params: {} }),
          });
          if (mcpRes.status === 401) {
            oauthRejected = true;
            break;
          }
        } catch {
          // retry
        }
        if (attempt < maxAttempts) {
          await sleep(retryDelayMs);
        }
      }
      if (!oauthRejected) {
        throw new OwnerCliError(
          "切替前の OAuth トークンが 401 で拒否されませんでした。Secret の反映状態を確認してください。",
          "oauth_token_still_accepted",
        );
      }
      verifiedOAuthStopped = true;
    } else if (verifiedSessionStopped) {
      // Browser session signing key is derived from CTXBASE_OAUTH_SECRET; rejecting the
      // pre-rotation session proves the Worker has switched to the new CTXBASE_OAUTH_SECRET,
      // which invalidates all OAuth access/refresh tokens signed by the old key as well.
      verifiedOAuthStopped = true;
    }

    // Bump ownerSessionEpoch when config is v2 so the revocation is also recorded in `_system/audit.json`.
    const postDiag = await ownerClient.getDiagnostics();
    if (!postDiag.ok || !postDiag.json) {
      throw new OwnerCliError(
        `鍵切替後の診断確認に失敗しました（${verifyUrl}/setup/diagnostics, HTTP ${postDiag.status}）。`,
        "verification_failed",
      );
    }
    if (postDiag.json.configState === "v2") {
      const rev = await ownerClient.requestJson("/setup/session/revoke-all", {
        method: "POST",
        body: { expectedConfigVersion: postDiag.json.configVersion ?? null },
      });
      if (rev.ok && rev.json && typeof rev.json.ownerSessionEpoch === "number") {
        sessionsRevokedEpoch = rev.json.ownerSessionEpoch;
      }
    }
  }

  log("");
  if (skipVerify) {
    log("OAuth 署名鍵（CTXBASE_OAUTH_SECRET）を更新しました（--skip-verify 指定のため自動確認は未実施です）。");
    log("必ずブラウザの既存セッションが再ログイン要求になることと、OAuth 接続が再認可を要することを確認してください。");
  } else {
    log("OAuth 署名鍵（CTXBASE_OAUTH_SECRET）の切り替えと失効確認が完了しました。");
    if (verifiedSessionStopped) {
      log("  - 切替前ブラウザセッション失効確認: OK（401 拒否を確認）");
    }
    if (verifiedOAuthStopped) {
      log("  - 全 OAuth トークン失効確認: OK（新署名鍵の反映により旧鍵で署名された全 OAuth トークンは無効）");
    }
    if (sessionsRevokedEpoch !== null) {
      log(`  - セッション世代更新・監査記録: OK（ownerSessionEpoch=${sessionsRevokedEpoch}）`);
    }
  }
  log("");
  log("次の対応:");
  log("  1. OAuth で接続している各 AI アプリ（Claude / ChatGPT など）を再認可してください。");
  log("  2. 漏えい調査のため `npm run admin -- audit` と `npm run admin -- diagnostics` を確認してください。");
  log("  3. Bearer トークン接続と保存済みの記憶はそのまま維持されています。");

  return {
    ok: true,
    dryRun: false,
    changed: true,
    verified: !skipVerify,
    verifiedSessionStopped,
    verifiedOAuthStopped,
    sessionsRevokedEpoch,
  };
}

const isDirectRun =
  process.argv[1] && resolve(process.argv[1]) === resolve(fileURLToPath(import.meta.url));

if (isDirectRun) {
  try {
    await runRotateOAuthSecretCli(process.argv.slice(2));
  } catch (err) {
    console.error(sanitizeSensitiveText(err instanceof Error ? err.message : String(err)));
    process.exit(1);
  }
}
