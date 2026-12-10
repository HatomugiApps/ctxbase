#!/usr/bin/env node
// Re-issue ONLY the owner token, without touching memory or configuration.
//
//   npm run reset-owner-token              # real run (uses wrangler)
//   npm run reset-owner-token -- --dry-run # print the plan only
//
// How it works: the new token's SHA-256 hash is registered as the
// CTXBASE_OWNER_TOKEN_HASH secret. That secret takes precedence over the
// owner hash inside a legacy CTXBASE_CONFIG, so this also works on
// deployments that started on v0.1.x. Memory files (spaces/*.md) and the
// runtime configuration (_system/config.json) are never modified.
import { spawnSync } from "node:child_process";
import { createHash, randomBytes } from "node:crypto";

const DRY_RUN = process.argv.includes("--dry-run");
const NPX = process.platform === "win32" ? "npx.cmd" : "npx";

const sha256 = (s) => createHash("sha256").update(s).digest("hex");
const b64url = (buf) =>
  Buffer.from(buf).toString("base64").replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");

const ownerToken = `ctxo_${b64url(randomBytes(32))}`;
const ownerTokenHash = sha256(ownerToken);

console.log("ctxbase reset-owner-token" + (DRY_RUN ? " (dry-run: 何も実行しません)" : ""));
console.log(`$ ${NPX} wrangler secret put CTXBASE_OWNER_TOKEN_HASH`);
if (!DRY_RUN) {
  const res = spawnSync(NPX, ["wrangler", "secret", "put", "CTXBASE_OWNER_TOKEN_HASH"], {
    input: ownerTokenHash,
    encoding: "utf8",
    stdio: ["pipe", "inherit", "inherit"],
  });
  if (res.error) throw res.error;
  if (res.status !== 0) throw new Error(`command failed (${res.status})`);
}
console.log("");
console.log("新しいオーナートークンを発行しました。以前のオーナートークンは使えなくなります。");
console.log("サインイン済みの全ブラウザセッション（/setup・OAuth承認画面）も自動で無効になり、再ログインが必要です。");
console.log(`  オーナートークン: ${ownerToken} （パスワード管理ツールに保存してください）`);
console.log("記憶と設定は一切変更していません。");
console.log("");
console.log("反映確認（診断）:");
console.log("  CTXBASE_OWNER_TOKEN=<新しいオーナートークン> npm run admin -- diagnostics");
if (DRY_RUN) {
  console.log("(dry-run のため、上記のトークンは実際には登録されていません)");
}
