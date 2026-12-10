// Owner pull (record-only export): download Markdown record files (spaces/ current + archives)
// from GET /export, strictly validate every key against path traversal and allowlist rules,
// write into a staging directory, and swap atomically into ./backup/ (or --out <dir>).
//
// For config-inclusive backups (settings, proposals, history, approved OAuth clients,
// manifest, SHA-256 checksums), use `npm run backup` instead.
//
//   CTXBASE_URL=https://your-worker.example.workers.dev \
//   CTXBASE_OWNER_TOKEN=... \
//   npm run pull
//
// Also reads ~/.config/ctxbase/owner.env (or ./.env) when env vars are unset.
// `--token` CLI args and non-localhost HTTP URLs are refused (spec §3.G, §3.K).
import { randomBytes } from "node:crypto";
import { existsSync } from "node:fs";
import { mkdir, rename, rm, writeFile } from "node:fs/promises";
import { dirname, join, resolve } from "node:path";

import { assertSafeRecordKey, resolveSafePathUnder } from "./lib/backup-cli.mjs";
import { resolveOwnerConfig, takeOption } from "./lib/owner-client.mjs";

const PULL_HELP = `ctxbase 記録だけの軽量取得 CLI（GET /export から spaces/*.md のみ保存）

役割:
  R2 上の記録 Markdown（spaces/*.md・spaces/archive/*.md）だけを安全な一時ディレクトリ経由で
  手元へ保存します。設定・まとめ案・履歴・承認済み OAuth client を含むバックアップには
  \`npm run backup\` を使用してください。

使い方:
  CTXBASE_URL=https://your-worker.example.workers.dev \\
  CTXBASE_OWNER_TOKEN=ctxo_... \\
  npm run pull -- [--out <出力先ディレクトリ>] [--url <URL>]

オプション:
  --out <dir>   保存先ディレクトリ（既定: ./backup）
  --url <URL>   対象サーバーURL（環境変数 CTXBASE_URL より優先。HTTP は localhost / 127.0.0.1 のみ）
  -h, --help    このヘルプを表示
`;

const rawArgv = process.argv.slice(2);
if (rawArgv.includes("--help") || rawArgv.includes("-h") || rawArgv[0] === "help") {
  console.log(PULL_HELP.trimEnd());
  process.exit(0);
}

let config;
try {
  config = resolveOwnerConfig(rawArgv);
} catch (err) {
  console.error(err instanceof Error ? err.message : String(err));
  process.exit(1);
}
const { base, ownerToken, args } = config;
const outOpt = takeOption(args, "--out");
const outDir = resolve(process.cwd(), outOpt ?? "backup");
const authHeaders = { authorization: `Bearer ${ownerToken}` };

const res = await fetch(`${base}/export`, { headers: authHeaders });
if (!res.ok) {
  console.error(`export failed: ${res.status}`);
  process.exit(1);
}
const payload = await res.json();
const exportedAt = payload?.exportedAt ?? "";
const files = payload?.files;
if (typeof files !== "object" || files === null || Array.isArray(files)) {
  console.error("エラー: /export の応答形式が不正です（files オブジェクトがありません）。");
  process.exit(1);
}

const entries = Object.entries(files);
try {
  for (const [key, content] of entries) {
    assertSafeRecordKey(key);
    if (typeof content !== "string") {
      throw new Error(`エラー: ファイル内容が文字列ではありません: ${key}`);
    }
  }
} catch (err) {
  console.error(err instanceof Error ? err.message : String(err));
  process.exit(1);
}

const parentDir = dirname(outDir);
await mkdir(parentDir, { recursive: true });
const token = `${process.pid}-${Date.now()}-${randomBytes(4).toString("hex")}`;
const tmpDir = join(parentDir, `.ctxbase-pull-tmp-${token}`);
const prevDir = join(parentDir, `.ctxbase-pull-prev-${token}`);
await mkdir(tmpDir, { recursive: true });

let movedOld = false;
try {
  for (const [key, content] of entries) {
    const dest = resolveSafePathUnder(tmpDir, key);
    await mkdir(dirname(dest), { recursive: true });
    await writeFile(dest, content, "utf8");
  }
  if (existsSync(outDir)) {
    await rename(outDir, prevDir);
    movedOld = true;
  }
  await rename(tmpDir, outDir);
  if (movedOld) {
    await rm(prevDir, { recursive: true, force: true }).catch(() => {});
  }
} catch (err) {
  if (movedOld && !existsSync(outDir) && existsSync(prevDir)) {
    await rename(prevDir, outDir).catch(() => {});
  }
  await rm(tmpDir, { recursive: true, force: true }).catch(() => {});
  console.error(`エラー: 出力先の更新に失敗しました（既存ディレクトリは保持しています）: ${err instanceof Error ? err.message : String(err)}`);
  process.exit(1);
}

console.log(`記録だけの export（pull）が完了しました: exportedAt=${exportedAt} files=${entries.length} -> ${outDir}`);
console.log("※ 設定・まとめ案・履歴を含むバックアップは `npm run backup` を使用してください。");

// Best-effort passive digest: surface pending consolidation proposals or inbox
// items so the owner notices them without ever opening /setup.
const inboxRaw = files["spaces/inbox.md"] ?? "";
const inboxCount = (inboxRaw.match(/^---\r?\n\[[^\]]+\s\|\svia:\s[^\]]+\]/gm) ?? []).length;
if (inboxCount > 0) {
  console.log(`notice: 一時預かり（inbox）に ${inboxCount} 件のメモがあります（npm run admin -- inbox）`);
}
try {
  const stRes = await fetch(`${base}/setup/status`, { headers: authHeaders });
  if (stRes.ok) {
    const st = await stRes.json();
    const pending = Array.isArray(st?.proposals) ? st.proposals.length : 0;
    if (pending > 0) {
      console.log(`notice: 確認待ちのまとめ案が ${pending} 件あります（npm run admin -- proposal list）`);
    }
  }
} catch {
  // best-effort notice only
}
