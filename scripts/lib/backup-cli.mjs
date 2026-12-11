// Shared CLI engine for config-inclusive backup (`npm run backup`),
// empty-environment restore (`npm run restore`), and safe record-only pull
// (`npm run pull`) — spec §3.K, §4.2, §4.4.
//
// Security invariants:
// - Rejects `--token` CLI args and non-localhost HTTP URLs via owner-client.mjs.
// - Strictly rejects unsafe keys (`../`, leading `/`, Windows backslashes like
//   `..\_system\config.json` or `C:\temp\x`, drive letters, colons, control chars)
//   and any key outside the explicit allowlist.
// - Never overwrites an existing backup output directory.
// - Restore defaults to dry-run and NEVER provides `--replace`.
// - Never prints memory bodies, Bearer hashes, owner tokens, or secrets.

import { createHash, randomBytes } from "node:crypto";
import { existsSync } from "node:fs";
import { lstat, mkdir, readdir, readFile, rename, rm, stat, writeFile } from "node:fs/promises";
import { dirname, join, resolve, sep } from "node:path";

import { OwnerCliError, confirmDestructive, resolveOwnerConfig, takeBool } from "./owner-client.mjs";

const UNSAFE_KEY_CONTROL_RE = /[\u0000-\u001F\u007F]/;
const WINDOWS_DRIVE_PREFIX_RE = /^[A-Za-z]:/;
const SECTION_NAME_RE = /^[a-z0-9][a-z0-9-]{0,63}$/;
const ARCHIVE_STEM_RE = /^([a-z0-9][a-z0-9-]{0,63})-(\d{4})-(0[1-9]|1[0-2])$/;
const OPERATION_ID_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/;
const OAUTH_CLIENT_ID_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{7,127}$/;
const SHA256_HEX_RE = /^[0-9a-f]{64}$/;
const FORMAT_V2_MARKER = "<!-- ctxbase:format=2 -->";
const FORMAT_MARKER_RE = /^<!-- ctxbase:format=(.+) -->$/;
const MAX_BACKUP_ATTEMPTS = 3;

let cachedCoreModule = undefined;

async function loadCoreBackupModule() {
  if (cachedCoreModule !== undefined) return cachedCoreModule;
  try {
    cachedCoreModule = await import("../../dist/src/core/index.js");
  } catch {
    cachedCoreModule = null;
  }
  return cachedCoreModule;
}

export function sha256HexUtf8(text) {
  return createHash("sha256").update(text, "utf8").digest("hex");
}

export function utf8ByteLength(text) {
  return Buffer.byteLength(text, "utf8");
}

/**
 * Validate that a storage key / relative path cannot traverse directories on
 * POSIX or Windows (rejects `../`, leading `/`, Windows backslashes, drive
 * letters, colons, control chars, empty segments, `.` and `..`).
 */
export function validateSafeStorageKeyLocal(key) {
  if (typeof key !== "string" || key.length === 0) {
    return { ok: false, reason: "empty_or_invalid_type", message: "キーが空または文字列ではありません。" };
  }
  if (key.length > 512) {
    return { ok: false, reason: "too_long", message: "キーが長すぎます（上限 512 文字）。" };
  }
  if (UNSAFE_KEY_CONTROL_RE.test(key)) {
    return { ok: false, reason: "control_char", message: "キーに制御文字または NUL 文字は含められません。" };
  }
  if (key !== key.trim()) {
    return { ok: false, reason: "whitespace_edge", message: "キーの先頭または末尾に空白は含められません。" };
  }
  if (key.includes("\\")) {
    return {
      ok: false,
      reason: "backslash",
      message: "キーにバックスラッシュ（\\）を含めることはできません（危険なパスとして拒否しました）。",
    };
  }
  if (key.startsWith("/") || key.endsWith("/")) {
    return { ok: false, reason: "absolute_path", message: "絶対パスまたは末尾スラッシュを含むキーは許可されていません。" };
  }
  if (WINDOWS_DRIVE_PREFIX_RE.test(key) || key.includes(":")) {
    return { ok: false, reason: "windows_drive_or_colon", message: "ドライブ文字やコロン（:）を含むキーは許可されていません。" };
  }
  const segments = key.split("/");
  for (const seg of segments) {
    if (seg.length === 0) {
      return { ok: false, reason: "empty_segment", message: "空のパスセグメント（//）は許可されていません。" };
    }
    if (seg === "." || seg === "..") {
      return { ok: false, reason: "dot_segment", message: "相対パス参照（. や ..）を含むキーは許可されていません。" };
    }
  }
  return { ok: true };
}

/** Classify a key strictly for record-only pull (`spaces/<section>.md` or `spaces/archive/<section>-<YYYY-MM>.md`). */
export function isAllowedRecordKeyLocal(key) {
  if (!validateSafeStorageKeyLocal(key).ok) return false;
  if (key.startsWith("spaces/archive/") && key.endsWith(".md")) {
    const stem = key.slice("spaces/archive/".length, -".md".length);
    if (stem.includes("/")) return false;
    const m = ARCHIVE_STEM_RE.exec(stem);
    if (!m) return false;
    const year = Number(m[2]);
    return SECTION_NAME_RE.test(m[1]) && year >= 1 && year <= 9999;
  }
  if (key.startsWith("spaces/") && key.endsWith(".md")) {
    const sec = key.slice("spaces/".length, -".md".length);
    return !sec.includes("/") && SECTION_NAME_RE.test(sec);
  }
  return false;
}

/** Fallback classifier when `dist/` is not built. Mirrors `src/core/storage.ts`. */
export function classifyBackupKeyLocal(key) {
  if (!validateSafeStorageKeyLocal(key).ok) return null;
  if (key.startsWith("spaces/archive/") && key.endsWith(".md")) {
    const stem = key.slice("spaces/archive/".length, -".md".length);
    const m = !stem.includes("/") ? ARCHIVE_STEM_RE.exec(stem) : null;
    if (m && SECTION_NAME_RE.test(m[1]) && Number(m[2]) >= 1) {
      return { kind: "archive", key, contentType: "text/markdown; charset=utf-8", section: m[1] };
    }
    return null;
  }
  if (key.startsWith("spaces/") && key.endsWith(".md")) {
    const sec = key.slice("spaces/".length, -".md".length);
    if (!sec.includes("/") && SECTION_NAME_RE.test(sec)) {
      return { kind: "section", key, contentType: "text/markdown; charset=utf-8", section: sec };
    }
    return null;
  }
  if (key === "_system/config.json") {
    return { kind: "config", key, contentType: "application/json; charset=utf-8" };
  }
  if (key.startsWith("_system/proposals/") && key.endsWith(".json")) {
    const sec = key.slice("_system/proposals/".length, -".json".length);
    if (!sec.includes("/") && SECTION_NAME_RE.test(sec)) {
      return { kind: "proposal", key, contentType: "application/json; charset=utf-8", section: sec };
    }
    return null;
  }
  if (key.startsWith("_system/header-history/") && key.endsWith(".md")) {
    const rest = key.slice("_system/header-history/".length, -".md".length);
    const slash = rest.indexOf("/");
    if (slash > 0) {
      const sec = rest.slice(0, slash);
      const opId = rest.slice(slash + 1);
      if (!opId.includes("/") && !opId.includes("..") && SECTION_NAME_RE.test(sec) && OPERATION_ID_RE.test(opId)) {
        return { kind: "header_history", key, contentType: "text/markdown; charset=utf-8", section: sec, operationId: opId };
      }
    }
    return null;
  }
  if (key.startsWith("_system/config-history/") && key.endsWith(".json")) {
    const opId = key.slice("_system/config-history/".length, -".json".length);
    if (!opId.includes("/") && !opId.includes("..") && OPERATION_ID_RE.test(opId)) {
      return { kind: "config_history", key, contentType: "application/json; charset=utf-8", operationId: opId };
    }
    return null;
  }
  if (key.startsWith("_system/oauth/clients/") && key.endsWith(".json")) {
    const clientId = key.slice("_system/oauth/clients/".length, -".json".length);
    if (!clientId.includes("/") && !clientId.includes("..") && OAUTH_CLIENT_ID_RE.test(clientId)) {
      return { kind: "oauth_client", key, contentType: "application/json; charset=utf-8", clientId };
    }
    return null;
  }
  if (key === "_system/onboarding.json") {
    return { kind: "onboarding", key, contentType: "application/json; charset=utf-8" };
  }
  if (key.startsWith("_system/agent-status/") && key.endsWith(".json")) {
    const agentId = key.slice("_system/agent-status/".length, -".json".length);
    if (!agentId.includes("/") && SECTION_NAME_RE.test(agentId)) {
      return { kind: "agent_status", key, contentType: "application/json; charset=utf-8", agentId };
    }
    return null;
  }
  if (key === "_system/audit.json") {
    return { kind: "audit", key, contentType: "application/json; charset=utf-8" };
  }
  return null;
}

/**
 * Safely resolve a validated forward-slash relative path strictly underneath `baseDir`.
 * Refuses path traversal, backslashes, drive letters, and any path escaping `baseDir`.
 */
export function resolveSafePathUnder(baseDir, relPath) {
  const safe = validateSafeStorageKeyLocal(relPath);
  if (!safe.ok) {
    throw new OwnerCliError(`危険なパスを拒否しました（${safe.reason}）: ${safe.message}`, "unsafe_path");
  }
  const baseResolved = resolve(baseDir);
  const full = resolve(baseResolved, ...relPath.split("/"));
  const prefix = baseResolved.endsWith(sep) ? baseResolved : `${baseResolved}${sep}`;
  if (!full.startsWith(prefix)) {
    throw new OwnerCliError("出力先ディレクトリの外を指すパスを拒否しました。", "unsafe_path");
  }
  return full;
}

/**
 * Assert that a key from `/export` is strictly safe and allowed for record-only pull.
 */
export function assertSafeRecordKey(key) {
  const safe = validateSafeStorageKeyLocal(key);
  if (!safe.ok) {
    throw new OwnerCliError(`危険なパスを拒否しました（${safe.reason}）: ${safe.message}`, "unsafe_path");
  }
  if (!isAllowedRecordKeyLocal(key)) {
    throw new OwnerCliError(
      `記録だけの pull で許可されていないキーを拒否しました: ${key}（spaces/<欄名>.md または spaces/archive/<欄名>-<YYYY-MM>.md のみ許可）`,
      "disallowed_key",
    );
  }
}

function formatBackupTimestamp(now = new Date()) {
  return now
    .toISOString()
    .replace(/[-:]/g, "")
    .replace(/\.\d{3}Z$/, "Z");
}

function makeTempSiblingDir(targetDir, prefix) {
  const parent = dirname(resolve(targetDir));
  const rand = randomBytes(4).toString("hex");
  return join(parent, `.${prefix}-${process.pid}-${Date.now()}-${rand}`);
}

function detectMarkdownFormatVersion(content) {
  const firstLine = content.replace(/\r\n/g, "\n").replace(/\r/g, "\n").split("\n")[0] ?? "";
  if (firstLine === FORMAT_V2_MARKER) return 2;
  if (FORMAT_MARKER_RE.test(firstLine.trim())) {
    throw new OwnerCliError(`未対応のデータ形式マーカーを検出しました: ${firstLine.trim()}`, "unsupported_data_format");
  }
  return 1;
}

function determineDataFormatLocal(formats) {
  let hasV1 = false;
  let hasV2 = false;
  for (const f of formats) {
    if (f === 1) hasV1 = true;
    else if (f === 2) hasV2 = true;
  }
  if (hasV1 && hasV2) return "mixed";
  if (hasV2) return 2;
  if (hasV1) return 1;
  return null;
}

function formatApiError(path, status, json, reqId) {
  const code = json?.error || `http_${status}`;
  const msg = json?.message || `HTTP ${status}`;
  return `失敗 (${path}, HTTP ${status}, error=${code}${reqId ? `, requestId=${reqId}` : ""}): ${msg}`;
}

async function fetchJsonOrError(base, ownerToken, path, opts = {}) {
  const method = opts.method ?? "GET";
  const headers = { authorization: `Bearer ${ownerToken}` };
  if (opts.body !== undefined) headers["content-type"] = "application/json";
  let res;
  try {
    res = await fetch(`${base}${path}`, {
      method,
      headers,
      body: opts.body !== undefined ? JSON.stringify(opts.body) : undefined,
    });
  } catch {
    throw new OwnerCliError(
      `サーバーへ接続できませんでした（${base}${path}）。URL と通信状況を確認してください。`,
      "network_error",
    );
  }
  const reqId = res.headers.get("x-request-id") || "";
  const json = await res.json().catch(() => null);
  return { ok: res.ok, status: res.status, reqId, json, headers: res.headers };
}

function countByKind(objects) {
  const counts = {};
  for (const obj of objects) {
    const k = obj.kind || "unknown";
    counts[k] = (counts[k] ?? 0) + 1;
  }
  return counts;
}

const KIND_LABELS = {
  section: "メモ欄（現行）",
  archive: "過去ログ（archive）",
  config: "設定（_system/config.json）",
  proposal: "まとめ案",
  header_history: "冒頭まとめ履歴",
  config_history: "設定履歴",
  oauth_client: "承認済み OAuth client",
  onboarding: "初期設定状態",
  agent_status: "AI別接続状態",
  audit: "監査リングバッファ",
};

function printKindSummary(objects, indent = "  ") {
  const counts = countByKind(objects);
  for (const [kind, count] of Object.entries(counts)) {
    const label = KIND_LABELS[kind] ?? kind;
    console.log(`${indent}- ${label}: ${count} 件`);
  }
}

async function collectFilesUnderObjects(objectsDir) {
  const out = [];
  async function walk(dir, relPrefix) {
    const entries = await readdir(dir);
    for (const name of entries) {
      const full = join(dir, name);
      const st = await lstat(full);
      if (st.isSymbolicLink()) {
        throw new OwnerCliError(
          `シンボリックリンクはセキュリティ上の理由で許可されていません: objects/${relPrefix}${name}`,
          "unsafe_path",
        );
      }
      if (st.isDirectory()) {
        await walk(full, `${relPrefix}${name}/`);
      } else if (st.isFile()) {
        out.push(`${relPrefix}${name}`);
      } else {
        throw new OwnerCliError(`通常ファイルではない項目を検出しました: objects/${relPrefix}${name}`, "invalid_manifest");
      }
    }
  }
  await walk(objectsDir, "");
  return out.sort();
}

function validateManifestFallback(raw) {
  if (typeof raw !== "object" || raw === null || Array.isArray(raw)) {
    throw new OwnerCliError("manifest.json のルートは JSON オブジェクトである必要があります。", "invalid_manifest");
  }
  if (raw.backupFormatVersion === undefined && typeof raw.exportedAt === "string" && typeof raw.files === "object") {
    throw new OwnerCliError(
      "指定されたファイルは記録だけの旧 export JSON であり、設定込みバックアップ（manifest.json）ではありません。",
      "unsupported_format_version",
    );
  }
  if (raw.backupFormatVersion !== 1) {
    throw new OwnerCliError(
      `未対応のバックアップ形式バージョンです（backupFormatVersion=${String(raw.backupFormatVersion)}）。`,
      "unsupported_format_version",
    );
  }
  if (raw.dataFormat !== 1 && raw.dataFormat !== 2 && raw.dataFormat !== "mixed" && raw.dataFormat !== null) {
    throw new OwnerCliError(`未対応のデータ形式バージョンです（dataFormat=${String(raw.dataFormat)}）。`, "unsupported_data_format");
  }
  if (raw.configSchema !== 1 && raw.configSchema !== 2 && raw.configSchema !== null) {
    throw new OwnerCliError(`未対応の設定スキーマバージョンです（configSchema=${String(raw.configSchema)}）。`, "unsupported_config_schema");
  }
  if (!Array.isArray(raw.objects)) {
    throw new OwnerCliError("manifest.json の objects は配列である必要があります。", "invalid_manifest");
  }
  const seen = new Set();
  const objects = [];
  for (let i = 0; i < raw.objects.length; i++) {
    const item = raw.objects[i];
    if (typeof item !== "object" || item === null || Array.isArray(item)) {
      throw new OwnerCliError(`manifest.json の objects[${i}] が不正です。`, "invalid_manifest");
    }
    const safeKey = validateSafeStorageKeyLocal(item.key);
    if (!safeKey.ok) {
      throw new OwnerCliError(`危険なパスを拒否しました: ${safeKey.message}`, "unsafe_path");
    }
    const cls = classifyBackupKeyLocal(item.key);
    if (!cls) {
      throw new OwnerCliError(`許可されていないキーです: ${item.key}`, "disallowed_key");
    }
    if (seen.has(cls.key)) {
      throw new OwnerCliError(`manifest.json に重複したキーがあります: ${cls.key}`, "invalid_manifest");
    }
    seen.add(cls.key);
    const expectedPath = `objects/${cls.key}`;
    if (item.path !== expectedPath) {
      throw new OwnerCliError(`manifest.json の相対パスが不正です（期待: ${expectedPath}）。`, "unsafe_path");
    }
    if (typeof item.bytes !== "number" || !Number.isSafeInteger(item.bytes) || item.bytes < 0) {
      throw new OwnerCliError(`manifest.json の bytes が不正です: ${cls.key}`, "invalid_manifest");
    }
    if (typeof item.sha256 !== "string" || !SHA256_HEX_RE.test(item.sha256)) {
      throw new OwnerCliError(`manifest.json の sha256 が不正です: ${cls.key}`, "invalid_manifest");
    }
    objects.push({
      key: cls.key,
      path: expectedPath,
      bytes: item.bytes,
      sha256: item.sha256,
      contentType: cls.contentType,
      kind: cls.kind,
    });
  }
  return { ...raw, objects };
}

function planRestoreOrderFallback(objects) {
  const nonConfig = [];
  let configObj = null;
  for (const o of objects) {
    if (o.key === "_system/config.json") configObj = o;
    else nonConfig.push(o);
  }
  nonConfig.sort((a, b) => (a.key < b.key ? -1 : a.key > b.key ? 1 : 0));
  return configObj ? [...nonConfig, configObj] : nonConfig;
}

export const BACKUP_HELP = `ctxbase 設定込みバックアップ CLI（記録・設定・まとめ案・履歴・承認済みOAuth client を取得）

使い方:
  CTXBASE_URL=https://your-worker.example.workers.dev \\
  CTXBASE_OWNER_TOKEN=ctxo_... \\
  npm run backup -- [<出力先ディレクトリ>]

オプション:
  --url <URL>   対象サーバーURL（環境変数 CTXBASE_URL より優先。HTTP は localhost / 127.0.0.1 のみ）
  -h, --help    このヘルプを表示

注意:
  - 出力先を省略すると ./ctxbase-backup-<日時> を新しく作成します。
  - 既存ディレクトリの上書きは行いません。
  - _system/config.json に Bearer トークンハッシュが含まれるため、出力先全体は機密として保管してください。
  - Worker Secret、オーナートークンハッシュ、OAuth 署名鍵、LLM API キー、OAuth 認可コード、
    未承認 OAuth client、pending journal、proposal snapshot は含めません。
  - 記録だけの取得は \`npm run pull\` または \`npm run admin -- export\` を使用してください。
`;

export const RESTORE_HELP = `ctxbase 空環境復元 CLI（既定は dry-run、--apply で空環境へ復元）

使い方:
  CTXBASE_URL=https://new-empty-worker.example.workers.dev \\
  CTXBASE_OWNER_TOKEN=ctxo_... \\
  npm run restore -- <バックアップディレクトリ> [--apply [--yes]]

オプション:
  --dry-run     検証と復元計画の表示のみ（既定・何も変更しません）
  --apply       空環境へ実際にオブジェクトを1件ずつ復元します（_system/config.json は最後に配置。対話確認または --yes 必須）
  --yes, -y     --apply 時の対話確認を省略する（非対話環境では --yes 必須）
  --url <URL>   対象サーバーURL（環境変数 CTXBASE_URL より優先。HTTP は localhost / 127.0.0.1 のみ）
  -h, --help    このヘルプを表示

制約（P0）:
  - 空の環境への新規復元のみ対応しています（--replace による既存環境への上書き復元はありません）。
  - 既存の設定やバックアップ外のオブジェクトがある環境は安全のため拒否します。
  - _system/config.json が未配置のまま途中失敗した場合のみ、同じバックアップの再実行で済んだ分を飛ばして続行できます。
`;

/**
 * Run config-inclusive backup CLI.
 * Throws `OwnerCliError` on validation/network/API errors (caller prints and exits 1).
 */
export async function runBackupCli(argv, opts = {}) {
  if (argv.includes("--help") || argv.includes("-h")) {
    console.log(BACKUP_HELP.trimEnd());
    return { ok: true, help: true };
  }

  const resolved = resolveOwnerConfig(argv, opts);
  const { base, ownerToken, args } = resolved;

  for (const a of args) {
    if (a.startsWith("-")) {
      throw new OwnerCliError(`不明なオプションです: ${a}（--help で使い方表示）`, "invalid_argument");
    }
  }
  if (args.length > 1) {
    throw new OwnerCliError("出力先ディレクトリは 1 つだけ指定してください（--help で使い方表示）。", "invalid_argument");
  }

  const defaultDirName = `ctxbase-backup-${formatBackupTimestamp()}`;
  const outDir = resolve(opts.cwd ?? process.cwd(), args[0] ?? defaultDirName);

  if (existsSync(outDir)) {
    throw new OwnerCliError(
      `出力先が既に存在するため上書きを中止しました: ${outDir}（新しい出力先を指定してください）`,
      "output_exists",
    );
  }

  const core = await loadCoreBackupModule();
  let lastModifiedKeys = [];

  for (let attempt = 1; attempt <= MAX_BACKUP_ATTEMPTS; attempt++) {
    const manifestRes = await fetchJsonOrError(base, ownerToken, "/setup/backup/manifest");
    if (!manifestRes.ok) {
      const code = manifestRes.json?.error;
      if (manifestRes.status === 409 && code === "pending_journal") {
        const pending = Array.isArray(manifestRes.json?.pendingJournals)
          ? manifestRes.json.pendingJournals
          : [];
        const sections = pending.map((p) => p.section || p.key).filter(Boolean).join(", ");
        throw new OwnerCliError(
          `未完了のトランザクションジャーナル（${pending.length} 件${sections ? `: ${sections}` : ""}）があるためバックアップを中止しました。\n` +
            "先に `npm run admin -- recovery transactions`（または POST /setup/recovery/transactions）で復旧してから再実行してください。",
          "pending_journal",
        );
      }
      if (manifestRes.status === 503 && code === "config_invalid") {
        throw new OwnerCliError(
          `${formatApiError("/setup/backup/manifest", manifestRes.status, manifestRes.json, manifestRes.reqId)}\n` +
            "先に `npm run admin -- diagnostics` で設定の破損状況を確認し、退避または復旧してから再実行してください。",
          "config_invalid",
        );
      }
      throw new OwnerCliError(
        formatApiError("/setup/backup/manifest", manifestRes.status, manifestRes.json, manifestRes.reqId),
        code || "backup_failed",
      );
    }

    const remote = manifestRes.json;
    const operationId = remote?.operationId || `bkp_${formatBackupTimestamp()}`;
    const remoteObjects = Array.isArray(remote?.objects) ? remote.objects : [];

    // Client-side strict validation of every key returned by server before touching disk.
    for (const item of remoteObjects) {
      const key = item?.key;
      if (core?.assertAllowedBackupKey) {
        try {
          core.assertAllowedBackupKey(key);
        } catch (err) {
          throw new OwnerCliError(err instanceof Error ? err.message : String(err), err?.code || "disallowed_key");
        }
      } else {
        const safe = validateSafeStorageKeyLocal(key);
        if (!safe.ok) throw new OwnerCliError(safe.message, "unsafe_path");
        if (!classifyBackupKeyLocal(key)) throw new OwnerCliError(`許可されていないキーです: ${key}`, "disallowed_key");
      }
    }

    await mkdir(dirname(outDir), { recursive: true });
    const tmpDir = makeTempSiblingDir(outDir, "ctxbase-backup-tmp");
    const tmpObjectsDir = join(tmpDir, "objects");
    await mkdir(tmpObjectsDir, { recursive: true, mode: 0o700 });

    let etagChanged = false;
    const manifestEntries = [];
    const observedDataFormats = new Set();
    let totalBytes = 0;

    try {
      for (const item of remoteObjects) {
        const q = new URLSearchParams({ key: item.key, etag: String(item.etag ?? "") });
        let objRes;
        try {
          objRes = await fetch(`${base}/setup/backup/object?${q.toString()}`, {
            headers: { authorization: `Bearer ${ownerToken}` },
          });
        } catch {
          throw new OwnerCliError(
            `オブジェクト取得中にサーバー接続が切断されました（key=${item.key}）。`,
            "network_error",
          );
        }

        if (objRes.status === 409 || objRes.status === 404) {
          const errJson = await objRes.json().catch(() => null);
          if (objRes.status === 404 || errJson?.error === "etag_mismatch") {
            etagChanged = true;
            lastModifiedKeys.push(item.key);
            break;
          }
        }
        if (!objRes.ok) {
          const errJson = await objRes.json().catch(() => null);
          const reqId = objRes.headers.get("x-request-id") || "";
          throw new OwnerCliError(
            formatApiError(`/setup/backup/object?key=${item.key}`, objRes.status, errJson, reqId),
            errJson?.error || "backup_object_failed",
          );
        }

        const content = await objRes.text();
        const actualBytes = utf8ByteLength(content);
        const actualSha256 = sha256HexUtf8(content);
        const serverSha = objRes.headers.get("x-ctxbase-sha256");

        if (serverSha && serverSha !== actualSha256) {
          throw new OwnerCliError(
            `受信データ（${item.key}）の SHA-256 チェックサムがサーバー応答ヘッダと一致しません。`,
            "checksum_mismatch",
          );
        }
        if (typeof item.size === "number" && actualBytes !== item.size) {
          throw new OwnerCliError(
            `受信データ（${item.key}）のバイト数が manifest 候補と一致しません（期待 ${item.size} B / 実測 ${actualBytes} B）。`,
            "checksum_mismatch",
          );
        }

        if (item.kind === "section" || item.kind === "archive") {
          observedDataFormats.add(detectMarkdownFormatVersion(content));
        }

        const destPath = resolveSafePathUnder(tmpObjectsDir, item.key);
        await mkdir(dirname(destPath), { recursive: true, mode: 0o700 });
        await writeFile(destPath, content, { encoding: "utf8", mode: 0o600 });

        totalBytes += actualBytes;
        manifestEntries.push({
          key: item.key,
          path: `objects/${item.key}`,
          bytes: actualBytes,
          sha256: actualSha256,
          contentType: item.contentType,
          kind: item.kind,
        });
      }

      if (etagChanged) {
        await rm(tmpDir, { recursive: true, force: true });
        if (attempt < MAX_BACKUP_ATTEMPTS) {
          console.error(
            `[backup] 取得中に更新を検知しました（試行 ${attempt}/${MAX_BACKUP_ATTEMPTS}）。manifest からやり直します...`,
          );
          continue;
        }
        throw new OwnerCliError(
          `バックアップ中にデータの更新（etag 変化）が ${MAX_BACKUP_ATTEMPTS} 回続けて発生したため中止しました。` +
            "接続中の AI からの書き込みや他の管理操作を一時停止してから、もう一度 `npm run backup` を実行してください。",
          "backup_source_modified",
        );
      }

      const dataFormat = core?.determineBackupDataFormat
        ? core.determineBackupDataFormat(observedDataFormats)
        : determineDataFormatLocal(observedDataFormats);
      const configSchema =
        remote?.configSchema === 1 || remote?.configSchema === 2 ? remote.configSchema : null;

      const manifest = core?.buildBackupManifest
        ? core.buildBackupManifest({
            createdAt: new Date().toISOString(),
            appVersion: remote?.appVersion || "0.3.0",
            dataFormat,
            configSchema,
            operationId,
            objects: manifestEntries,
          })
        : {
            backupFormatVersion: 1,
            createdAt: new Date().toISOString(),
            appVersion: remote?.appVersion || "0.3.0",
            dataFormat,
            configSchema,
            operationId,
            containsSensitiveConfig: true,
            objects: manifestEntries,
            excluded: remote?.excluded ?? [],
            postRestoreActions: remote?.postRestoreActions ?? [],
          };

      await writeFile(join(tmpDir, "manifest.json"), `${JSON.stringify(manifest, null, 2)}\n`, {
        encoding: "utf8",
        mode: 0o600,
      });

      if (existsSync(outDir)) {
        throw new OwnerCliError(
          `出力先が既に存在するため上書きを中止しました: ${outDir}`,
          "output_exists",
        );
      }
      await rename(tmpDir, outDir);

      console.log(`設定込みバックアップが完了しました（operationId=${operationId}）`);
      console.log(`保存先: ${outDir}`);
      console.log(
        `対象: ${manifest.objects.length} オブジェクト / ${totalBytes} バイト（dataFormat=${String(manifest.dataFormat)}, configSchema=${String(manifest.configSchema)}）`,
      );
      if (manifest.objects.length > 0) {
        printKindSummary(manifest.objects);
      }
      console.log(`含めていないもの: ${(manifest.excluded || []).join(", ")}`);
      console.log(
        "重要: このバックアップには Bearer ハッシュを含む設定（_system/config.json）が含まれるため、機密情報として安全に保管してください。",
      );
      return { ok: true, outDir, operationId, manifest };
    } catch (err) {
      await rm(tmpDir, { recursive: true, force: true }).catch(() => {});
      throw err;
    }
  }

  throw new OwnerCliError(
    `バックアップ中にデータの更新が ${MAX_BACKUP_ATTEMPTS} 回続けて発生しました。AI からの書き込みを一時停止してから再実行してください。`,
    "backup_source_modified",
  );
}

/**
 * Run empty-environment restore CLI (dry-run by default; `--apply` executes).
 * Strictly refuses `--replace` and non-empty target environments.
 */
export async function runRestoreCli(argv, opts = {}) {
  if (argv.includes("--help") || argv.includes("-h")) {
    console.log(RESTORE_HELP.trimEnd());
    return { ok: true, help: true };
  }

  if (argv.includes("--replace") || argv.some((a) => a.startsWith("--replace="))) {
    throw new OwnerCliError(
      "エラー: --replace による既存環境への上書き復元は P0 では提供していません。空の新しい環境へ復元して切り替えてください。",
      "replace_not_supported",
    );
  }

  const resolved = resolveOwnerConfig(argv, opts);
  const { base, ownerToken, args } = resolved;

  const apply = takeBool(args, "--apply");
  const yes = takeBool(args, "--yes") || takeBool(args, "-y");
  takeBool(args, "--dry-run");

  for (const a of args) {
    if (a.startsWith("-")) {
      throw new OwnerCliError(`不明なオプションです: ${a}（--help で使い方表示）`, "invalid_argument");
    }
  }
  const targetArg = args.shift();
  if (!targetArg || args.length > 0) {
    throw new OwnerCliError(
      "使い方: npm run restore -- <バックアップディレクトリ> [--apply]",
      "invalid_argument",
    );
  }

  const backupDir = resolve(opts.cwd ?? process.cwd(), targetArg);
  if (!existsSync(backupDir)) {
    throw new OwnerCliError(`指定されたバックアップが見つかりません: ${backupDir}`, "not_found");
  }

  const backupStat = await stat(backupDir);
  if (!backupStat.isDirectory()) {
    // Distinguish legacy export JSON passed directly to restore.
    let parsedFile = null;
    try {
      parsedFile = JSON.parse(await readFile(backupDir, "utf8"));
    } catch {
      parsedFile = null;
    }
    if (parsedFile && typeof parsedFile === "object" && typeof parsedFile.exportedAt === "string" && typeof parsedFile.files === "object") {
      throw new OwnerCliError(
        "指定されたファイルは記録だけの旧 export JSON であり、設定込みバックアップではありません。ディレクトリ形式のバックアップ（manifest.json + objects/）を指定してください。",
        "unsupported_format_version",
      );
    }
    throw new OwnerCliError(
      `設定込みバックアップのディレクトリ（manifest.json と objects/ を含む）を指定してください: ${backupDir}`,
      "invalid_manifest",
    );
  }

  const manifestPath = join(backupDir, "manifest.json");
  const objectsDir = join(backupDir, "objects");
  if (!existsSync(manifestPath)) {
    throw new OwnerCliError(`manifest.json が見つかりません: ${manifestPath}`, "invalid_manifest");
  }
  if (!existsSync(objectsDir) || !(await stat(objectsDir)).isDirectory()) {
    throw new OwnerCliError(`objects/ ディレクトリが見つかりません: ${objectsDir}`, "invalid_manifest");
  }

  let parsedManifestRaw;
  try {
    parsedManifestRaw = JSON.parse(await readFile(manifestPath, "utf8"));
  } catch {
    throw new OwnerCliError("manifest.json の JSON 構文が壊れています。", "invalid_manifest");
  }

  const core = await loadCoreBackupModule();
  let manifest;
  try {
    manifest = core?.validateBackupManifest
      ? core.validateBackupManifest(parsedManifestRaw)
      : validateManifestFallback(parsedManifestRaw);
  } catch (err) {
    throw new OwnerCliError(err instanceof Error ? err.message : String(err), err?.code || "invalid_manifest");
  }

  // Step 1: Verify every file in objects/ matches manifest (no missing, no extra, checksum & content valid).
  const diskKeys = await collectFilesUnderObjects(objectsDir);
  const manifestKeySet = new Set(manifest.objects.map((o) => o.key));
  const extraDiskKeys = diskKeys.filter((k) => !manifestKeySet.has(k));
  if (extraDiskKeys.length > 0) {
    throw new OwnerCliError(
      `objects/ 配下に manifest.json に記載のないファイルが ${extraDiskKeys.length} 件あります（先頭: ${extraDiskKeys[0]}）。改ざんまたは不整合の可能性があるため中止しました。`,
      "unexpected_backup_file",
    );
  }

  const objectContents = new Map();
  let hasV1Content = manifest.dataFormat === 1 || manifest.dataFormat === "mixed" || manifest.configSchema === 1;

  for (const entry of manifest.objects) {
    const filePath = resolveSafePathUnder(backupDir, entry.path);
    if (!existsSync(filePath)) {
      throw new OwnerCliError(
        `manifest.json に記載されたファイルが欠落しています: ${entry.path}`,
        "missing_backup_file",
      );
    }
    const content = await readFile(filePath, "utf8");
    const actualBytes = utf8ByteLength(content);
    const actualSha256 = sha256HexUtf8(content);
    if (actualBytes !== entry.bytes || actualSha256 !== entry.sha256) {
      throw new OwnerCliError(
        `ファイル（${entry.key}）のチェックサムまたはサイズが manifest.json と一致しません（改ざんまたは破損の可能性があります）。`,
        "checksum_mismatch",
      );
    }
    if (core?.validateBackupObjectContent) {
      try {
        const info = core.validateBackupObjectContent(entry.key, content);
        if (info.migrationRequired) hasV1Content = true;
      } catch (err) {
        throw new OwnerCliError(
          err instanceof Error ? err.message : String(err),
          err?.code || "invalid_object_content",
        );
      }
    } else if (entry.kind === "section" || entry.kind === "archive") {
      if (detectMarkdownFormatVersion(content) === 1) hasV1Content = true;
    } else if (entry.contentType.startsWith("application/json")) {
      try {
        JSON.parse(content);
      } catch {
        throw new OwnerCliError(`JSON 構文が壊れています: ${entry.key}`, "invalid_object_content");
      }
    }
    objectContents.set(entry.key, content);
  }

  const orderedObjects = core?.planRestoreOrder
    ? core.planRestoreOrder(manifest.objects)
    : planRestoreOrderFallback(manifest.objects);
  const restoreOperationId = core?.createBackupOperationId
    ? core.createBackupOperationId("rst")
    : `rst_${formatBackupTimestamp()}_${randomBytes(3).toString("hex")}`;

  // Step 2: Confirm target environment is empty (or resumable same-backup partial without config) via diagnostics + preflight.
  const preDiag = await fetchJsonOrError(base, ownerToken, "/setup/diagnostics");
  if (!preDiag.ok) {
    throw new OwnerCliError(
      formatApiError("/setup/diagnostics", preDiag.status, preDiag.json, preDiag.reqId),
      preDiag.json?.error || "diagnostics_failed",
    );
  }

  const preflightRes = await fetchJsonOrError(base, ownerToken, "/setup/restore/preflight", {
    method: "POST",
    body: {
      operationId: restoreOperationId,
      objects: manifest.objects.map((o) => ({ key: o.key, sha256: o.sha256, bytes: o.bytes })),
    },
  });
  if (!preflightRes.ok) {
    const code = preflightRes.json?.error || "preflight_failed";
    const lines = [formatApiError("/setup/restore/preflight", preflightRes.status, preflightRes.json, preflightRes.reqId)];
    if (Array.isArray(preflightRes.json?.unexpectedKeys) && preflightRes.json.unexpectedKeys.length > 0) {
      lines.push(`バックアップ外の既存キー: ${preflightRes.json.unexpectedKeys.slice(0, 10).join(", ")}`);
    }
    if (Array.isArray(preflightRes.json?.mismatchedKeys) && preflightRes.json.mismatchedKeys.length > 0) {
      lines.push(`チェックサム不一致の既存キー: ${preflightRes.json.mismatchedKeys.slice(0, 10).join(", ")}`);
    }
    if (code === "target_not_empty") {
      lines.push("既存データがある環境への上書き復元は行いません。新しい空の環境を用意してください。");
    }
    throw new OwnerCliError(lines.join("\n"), code);
  }

  const preflight = preflightRes.json;
  const alreadyPresentSet = new Set(Array.isArray(preflight.alreadyPresentKeys) ? preflight.alreadyPresentKeys : []);
  const pendingToUpload = orderedObjects.filter((o) => !alreadyPresentSet.has(o.key));

  // Step 3: Dry-run output (default).
  const modeLabel = apply ? "適用モード（--apply）" : "dry-run（既定・変更なし）";
  console.log(`=== ctxbase 空環境復元 [${modeLabel}] ===`);
  console.log(`復元先: ${base}`);
  console.log(`バックアップ元: ${backupDir}（backupOp=${manifest.operationId}, restoreOp=${restoreOperationId}）`);
  console.log(
    `バックアップ形式: v${manifest.backupFormatVersion} / dataFormat=${String(manifest.dataFormat)} / configSchema=${String(manifest.configSchema)}`,
  );
  console.log(
    `対象環境の状態: ${preflight.targetState === "resumable_partial" ? "設定未配置の途中再開（済んだ分をスキップ）" : "空環境"}`,
  );
  console.log(
    `復元対象: 全 ${orderedObjects.length} 件（新規追加 ${pendingToUpload.length} 件 / 転送済みスキップ ${alreadyPresentSet.size} 件）`,
  );
  if (pendingToUpload.length > 0) {
    printKindSummary(pendingToUpload);
    const lastKey = pendingToUpload[pendingToUpload.length - 1]?.key;
    if (lastKey === "_system/config.json") {
      console.log("  ※ _system/config.json は他の全オブジェクト配置後の最後に書き込みます。");
    }
  }
  console.log("\n[復元後の資格情報と必要な操作]");
  console.log("  - Bearer トークン: 同じトークンで引き続き利用できます。");
  console.log("  - OAuth 接続: 承認済み OAuth client は復元されますが、署名鍵が異なるため AI アプリ側で再認可が必要です。");
  console.log("  - オーナートークン: 復元先環境のものをそのまま維持します。");
  console.log("  - LLM API キー: バックアップに含まれないため、まとめ案の手動生成を使う場合は再登録が必要です（自動送信は存在しません）。");
  if (hasV1Content) {
    console.log("  - 旧形式データ/設定: 復元後に移行 dry-run を実行して v2 へ移行してください。");
  }

  if (!apply) {
    console.log("\ndry-run のため対象環境には何も変更を加えていません。");
    console.log("実際に空環境へ復元するには `--apply` を付けて再実行してください（非対話環境では `--apply --yes`）。");
    return {
      ok: true,
      dryRun: true,
      operationId: restoreOperationId,
      targetState: preflight.targetState,
      addCount: pendingToUpload.length,
      skipCount: alreadyPresentSet.size,
    };
  }

  const confirmed = await confirmDestructive({
    prompt: `${base} へ ${pendingToUpload.length} 件のオブジェクトを復元しますか？`,
    yes,
    stdin: opts.stdin,
    stdout: opts.stdout,
  });
  if (!confirmed) {
    return {
      ok: false,
      cancelled: true,
      dryRun: false,
      operationId: restoreOperationId,
      writtenCount: 0,
      skippedCount: alreadyPresentSet.size,
    };
  }

  // Step 4: Apply objects 1-by-1 with server-side checksum & content re-verification (`_system/config.json` last).
  const manifestChecksums = Object.fromEntries(manifest.objects.map((o) => [o.key, o.sha256]));
  let writtenCount = 0;
  let skippedCount = alreadyPresentSet.size;
  let configPlaced = false;

  for (const entry of pendingToUpload) {
    const content = objectContents.get(entry.key);
    const putRes = await fetchJsonOrError(base, ownerToken, "/setup/restore/object", {
      method: "POST",
      body: {
        operationId: restoreOperationId,
        key: entry.key,
        sha256: entry.sha256,
        bytes: entry.bytes,
        content,
        manifestChecksums,
      },
    });
    if (!putRes.ok) {
      const msgLines = [
        formatApiError("/setup/restore/object", putRes.status, putRes.json, putRes.reqId),
        `失敗したキー: ${entry.key}（ここまでの書き込み完了: ${writtenCount} 件、スキップ: ${skippedCount} 件）`,
      ];
      if (!configPlaced) {
        msgLines.push(
          "_system/config.json はまだ配置されていません。原因を解消したあと、同じバックアップで `npm run restore -- <バックアップ> --apply` を再実行すれば済んだ分を飛ばして続行できます。",
        );
      }
      throw new OwnerCliError(msgLines.join("\n"), putRes.json?.error || "restore_object_failed");
    }
    if (putRes.json?.status === "skipped_existing") {
      skippedCount++;
    } else {
      writtenCount++;
    }
    if (entry.key === "_system/config.json") {
      configPlaced = true;
    }
  }

  // Step 5: Post-restore diagnostics verification.
  const postDiag = await fetchJsonOrError(base, ownerToken, "/setup/diagnostics");
  console.log(
    `\n復元が完了しました（operationId=${restoreOperationId}, 書き込み=${writtenCount} 件, スキップ=${skippedCount} 件）。`,
  );
  if (postDiag.ok && postDiag.json) {
    const d = postDiag.json;
    console.log("\n[復元後の診断]");
    console.log(
      `  アプリ版: v${d.version} / 設定状態: ${d.configState} (schema=${String(d.schemaVersion)}) / 移行要否: ${d.migrationRequired ? "必要" : "不要"}`,
    );
    if (d.storageSummary) {
      console.log(
        `  記録: 現行 ${d.storageSummary.currentSectionCount} 欄 / archive ${d.storageSummary.archiveFileCount} ファイル / header履歴 ${d.storageSummary.headerHistoryCount} 件`,
      );
    }
    if (d.oauth) {
      console.log(
        `  OAuth client: 承認済み ${d.oauth.approvedClientCount} 件（署名鍵が異なるため接続中 AI は再認可が必要）`,
      );
    }
    if (d.promotionLlm) {
      console.log(
        `  外部 LLM API キー: ${d.promotionLlm.hasApiKey ? "対象環境に設定済み" : "未登録（手動生成を使う場合は再登録が必要・自動送信なし）"}`,
      );
    }
    if (d.migrationRequired) {
      console.log("  次の手順: 復元データに旧形式（v1）が含まれるため、移行 dry-run を実行してください。");
    }
  } else {
    console.error(
      `注意: 復元後の診断取得に失敗しました（${formatApiError("/setup/diagnostics", postDiag.status, postDiag.json, postDiag.reqId)}）。`,
    );
  }

  return {
    ok: true,
    dryRun: false,
    operationId: restoreOperationId,
    writtenCount,
    skippedCount,
    diagnostics: postDiag.ok ? postDiag.json : null,
  };
}
