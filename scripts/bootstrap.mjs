#!/usr/bin/env node
// ctxbase bootstrap: one-command initial setup for a fresh self-host.
//
//   npm run bootstrap            # real run (uses wrangler)
//   npm run bootstrap -- --dry-run   # print the plan only, touch nothing
//
// What it does (docs/self-host.md):
//   1. ensure the R2 bucket exists (create only if missing)
//   2. generate the owner token (ctxo_…) and the OAuth signing secret
//   3. register secrets: CTXBASE_OWNER_TOKEN_HASH (SHA-256 of the owner
//      token — the plaintext is never stored server-side) and
//      CTXBASE_OAUTH_SECRET
//   4. deploy the Worker
//   5. print the setup URL and the owner token exactly once
//
// Runtime configuration (agents, ACLs, …) is NOT written here: it lives in
// R2 `_system/config.json` and is managed from the /setup GUI afterwards.
import { spawnSync } from "node:child_process";
import { createHash, randomBytes } from "node:crypto";

const DRY_RUN = process.argv.includes("--dry-run");
const BUCKET = process.env.CTXBASE_BUCKET ?? "ctxbase";
const NPX = process.platform === "win32" ? "npx.cmd" : "npx";
const NPM = process.platform === "win32" ? "npm.cmd" : "npm";

const sha256 = (s) => createHash("sha256").update(s).digest("hex");
const b64url = (buf) =>
  Buffer.from(buf).toString("base64").replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");

const ownerToken = `ctxo_${b64url(randomBytes(32))}`;
const oauthSecret = b64url(randomBytes(32));
const ownerTokenHash = sha256(ownerToken);

function run(cmd, args, { input, capture } = {}) {
  console.log(`$ ${cmd} ${args.join(" ")}`);
  if (DRY_RUN) return { status: 0, stdout: "" };
  const res = spawnSync(cmd, args, {
    input,
    encoding: "utf8",
    stdio: capture ? ["pipe", "pipe", "inherit"] : ["pipe", "inherit", "inherit"],
  });
  if (res.error) throw res.error;
  if (res.status !== 0) {
    throw new Error(`command failed (${res.status}): ${cmd} ${args.join(" ")}`);
  }
  return res;
}

console.log("ctxbase bootstrap" + (DRY_RUN ? " (dry-run: 何も実行しません)" : ""));

// 1. R2 bucket
const list = run(NPX, ["wrangler", "r2", "bucket", "list"], { capture: true });
if (DRY_RUN || !(list.stdout ?? "").includes(BUCKET)) {
  run(NPX, ["wrangler", "r2", "bucket", "create", BUCKET]);
} else {
  console.log(`R2 バケット "${BUCKET}" は既にあります。作成をスキップします。`);
}

// 2+3. Secrets (owner token is registered as its SHA-256 hash only)
run(NPX, ["wrangler", "secret", "put", "CTXBASE_OWNER_TOKEN_HASH"], { input: ownerTokenHash });
run(NPX, ["wrangler", "secret", "put", "CTXBASE_OAUTH_SECRET"], { input: oauthSecret });

// 4. Deploy
const deploy = run(NPM, ["run", "deploy"], { capture: true });
const urlMatch = (deploy.stdout ?? "").match(/https:\/\/[a-z0-9.-]+\.workers\.dev/i);
const setupUrl = urlMatch ? `${urlMatch[0]}/setup` : "https://<あなたの Worker の URL>/setup";

// 5. One-time display
console.log("");
console.log("デプロイが完了しました。ブラウザでセットアップ画面を開いてください。");
console.log(`  URL: ${setupUrl}`);
console.log(`  オーナートークン: ${ownerToken} （パスワード管理ツールに保存してください）`);
console.log("オーナートークンはこの画面に一度だけ表示されます。サーバー側にはハッシュしか保存されません。");
if (DRY_RUN) {
  console.log("(dry-run のため、上記のトークンは実際には登録されていません)");
}
