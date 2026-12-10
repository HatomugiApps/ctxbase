// Backup & empty-environment restore core: manifest schema, allowlist filtering,
// checksum & content validation, restore ordering, and target-state evaluation
// (spec §3.K, §4.2, §4.4).
//
// Platform-independent (no Workers APIs, no filesystem APIs).
// Security invariants:
// - Never include memory bodies, Bearer token hashes, owner token hashes,
//   OAuth secrets, or API keys in errors or plan summaries.
// - Reject path traversal (including Windows backslashes), unknown keys,
//   excluded system keys (OAuth codes, pending journals, proposal snapshots),
//   unapproved OAuth clients, version mismatches, corrupt configs, and corrupt Markdown.
// - Never support `--replace` or overwriting existing environments in P0.

import { sha256Hex } from "./auth.js";
import {
  DataFormatError,
  assertNoReservedMemoryStructure,
  byteLength,
  hasDisallowedControlChars,
  isValidIsoUtcTimestamp,
  parseFile,
} from "./markdown.js";
import { isValidChallengeState } from "./onboarding.js";
import { isValidStoredProposal } from "./promotion.js";
import {
  SYSTEM_CONFIG_KEY,
  SYSTEM_OAUTH_CODES_PREFIX,
  SYSTEM_PROPOSAL_SNAPSHOTS_PREFIX,
  SYSTEM_TRANSACTIONS_PREFIX,
  classifyBackupKey,
  isValidOAuthClientId,
  validateSafeStorageKey,
  type BackupKeyClassification,
  type BackupObjectKind,
  type StorageObjectSummary,
} from "./storage.js";
import { parseStoredConfigJson } from "./system-config.js";
import {
  CONFIG_HISTORY_LIMIT,
  CtxbaseError,
  HEADER_HISTORY_LIMIT,
  MAX_HEADER_BYTES,
  ReservedStructureError,
  VERSION,
  type ConfigState,
} from "./types.js";

export const BACKUP_FORMAT_VERSION = 1 as const;
export const BACKUP_OBJECTS_DIR = "objects";

export type BackupDataFormat = 1 | 2 | "mixed" | null;
export type BackupConfigSchema = 1 | 2 | null;

export const BACKUP_EXCLUDED_ITEMS = [
  "worker_secrets",
  "owner_token_hash",
  "oauth_signing_secret",
  "llm_api_keys",
  "oauth_authorization_codes",
  "unapproved_oauth_clients",
  "pending_transaction_journals",
  "proposal_snapshots",
] as const;

export interface PostRestoreAction {
  code: string;
  required: boolean;
  summary: string;
}

export const BACKUP_POST_RESTORE_ACTIONS: readonly PostRestoreAction[] = [
  {
    code: "oauth_reauthorize",
    required: true,
    summary:
      "OAuth 接続の AI アプリは、復元先環境の OAuth 署名鍵に合わせて再認可が必要です（承認済み OAuth client 定義は復元されます）。",
  },
  {
    code: "llm_api_key_reregister",
    required: false,
    summary:
      "まとめ案の手動生成（外部 LLM）を使う場合は、復元先環境へ LLM API キーを再登録してください（自動送信は復元後も存在しません）。",
  },
];

export type BackupErrorCode =
  | "unsafe_path"
  | "disallowed_key"
  | "disallowed_oauth_client"
  | "checksum_mismatch"
  | "unsupported_format_version"
  | "unsupported_data_format"
  | "unsupported_config_schema"
  | "invalid_manifest"
  | "missing_backup_file"
  | "unexpected_backup_file"
  | "invalid_markdown"
  | "invalid_config"
  | "invalid_object_content"
  | "pending_journal"
  | "target_not_empty";

export class BackupError extends CtxbaseError {
  readonly key?: string;
  readonly details?: Record<string, unknown>;

  constructor(
    code: BackupErrorCode,
    message: string,
    opts?: { key?: string; details?: Record<string, unknown> },
  ) {
    super(code, message);
    this.name = "BackupError";
    this.key = opts?.key;
    this.details = opts?.details;
  }
}

export interface BackupManifestObjectEntry {
  key: string;
  path: string;
  bytes: number;
  sha256: string;
  contentType: string;
  kind: BackupObjectKind;
}

export interface BackupManifestV1 {
  backupFormatVersion: 1;
  createdAt: string;
  appVersion: string;
  dataFormat: BackupDataFormat;
  configSchema: BackupConfigSchema;
  operationId: string;
  containsSensitiveConfig: true;
  objects: BackupManifestObjectEntry[];
  excluded: string[];
  postRestoreActions: PostRestoreAction[];
}

export interface ValidatedBackupObjectInfo {
  classification: BackupKeyClassification;
  dataFormat?: 1 | 2;
  configSchema?: 1 | 2;
  migrationRequired: boolean;
}

const SHA256_HEX_RE = /^[0-9a-f]{64}$/;
const OPERATION_ID_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/;
const ALLOWED_OAUTH_GRANT_TYPES = new Set<string>(["authorization_code", "refresh_token"]);
const CONTROL_CHAR_RE = /[\u0000-\u001F\u007F]/;

let backupOpSeq = 0;

export function createBackupOperationId(prefix: "bkp" | "rst", now: Date = new Date()): string {
  const ts = now.toISOString().replace(/[-:.]/g, "");
  const seq = String(++backupOpSeq % 10_000).padStart(4, "0");
  const bytes = new Uint8Array(4);
  crypto.getRandomValues(bytes);
  let hex = "";
  for (const b of bytes) hex += b.toString(16).padStart(2, "0");
  return `${prefix}_${ts}_${seq}_${hex}`;
}

export function expectedBackupObjectPath(key: string): string {
  return `${BACKUP_OBJECTS_DIR}/${key}`;
}

/**
 * Validate a key against both path traversal rules and the backup allowlist,
 * throwing a distinct `BackupError` (`unsafe_path` vs `disallowed_key`).
 */
export function assertAllowedBackupKey(key: unknown): BackupKeyClassification {
  const safe = validateSafeStorageKey(key);
  if (!safe.ok) {
    throw new BackupError("unsafe_path", safe.message ?? "危険なパス形式のため拒否しました。", {
      details: { reason: safe.reason },
    });
  }
  const keyStr = key as string;
  const cls = classifyBackupKey(keyStr);
  if (cls !== null) return cls;

  if (keyStr.startsWith(SYSTEM_OAUTH_CODES_PREFIX)) {
    throw new BackupError(
      "disallowed_key",
      "OAuth 認可コード（_system/oauth/codes/）はバックアップ・復元対象に含められません。",
      { key: keyStr, details: { category: "oauth_code" } },
    );
  }
  if (keyStr.startsWith(SYSTEM_TRANSACTIONS_PREFIX)) {
    throw new BackupError(
      "disallowed_key",
      "トランザクションジャーナル（_system/transactions/）はバックアップ・復元対象に含められません。",
      { key: keyStr, details: { category: "transaction_journal" } },
    );
  }
  if (keyStr.startsWith(SYSTEM_PROPOSAL_SNAPSHOTS_PREFIX)) {
    throw new BackupError(
      "disallowed_key",
      "まとめ案スナップショット（_system/proposal-snapshots/）はバックアップ・復元対象に含められません。",
      { key: keyStr, details: { category: "proposal_snapshot" } },
    );
  }
  throw new BackupError(
    "disallowed_key",
    `バックアップ・復元で許可されていないキーです: ${keyStr}`,
    { key: keyStr, details: { category: "unknown_key" } },
  );
}

/**
 * Filter detailed storage summaries down to allowlisted backup candidates and
 * enforce the 5-generation retention cap on `header-history` (per section)
 * and `config-history` (global). OAuth client approval is checked separately
 * after reading each client record.
 */
export function filterBackupCandidateSummaries(
  summaries: readonly StorageObjectSummary[],
): Array<{ summary: StorageObjectSummary; classification: BackupKeyClassification }> {
  const sorted = [...summaries].sort((a, b) => (a.key < b.key ? -1 : a.key > b.key ? 1 : 0));
  const others: Array<{ summary: StorageObjectSummary; classification: BackupKeyClassification }> = [];
  const configHistory: Array<{ summary: StorageObjectSummary; classification: BackupKeyClassification }> = [];
  const headerHistoryBySection = new Map<
    string,
    Array<{ summary: StorageObjectSummary; classification: BackupKeyClassification }>
  >();

  for (const summary of sorted) {
    const classification = classifyBackupKey(summary.key);
    if (!classification) continue;
    if (classification.kind === "config_history") {
      configHistory.push({ summary, classification });
    } else if (classification.kind === "header_history" && classification.section) {
      const list = headerHistoryBySection.get(classification.section);
      if (list) list.push({ summary, classification });
      else headerHistoryBySection.set(classification.section, [{ summary, classification }]);
    } else {
      others.push({ summary, classification });
    }
  }

  const keptConfigHistory =
    configHistory.length > CONFIG_HISTORY_LIMIT
      ? configHistory.slice(configHistory.length - CONFIG_HISTORY_LIMIT)
      : configHistory;

  const keptHeaderHistory: Array<{ summary: StorageObjectSummary; classification: BackupKeyClassification }> = [];
  for (const list of headerHistoryBySection.values()) {
    const kept = list.length > HEADER_HISTORY_LIMIT ? list.slice(list.length - HEADER_HISTORY_LIMIT) : list;
    keptHeaderHistory.push(...kept);
  }

  return [...others, ...keptConfigHistory, ...keptHeaderHistory].sort((a, b) =>
    a.summary.key < b.summary.key ? -1 : a.summary.key > b.summary.key ? 1 : 0,
  );
}

function isPlainObject(v: unknown): v is Record<string, unknown> {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

function isValidOAuthRedirectUri(uri: unknown): boolean {
  if (typeof uri !== "string" || uri.length === 0 || uri.length > 2048) return false;
  if (uri !== uri.trim() || CONTROL_CHAR_RE.test(uri) || /\s/.test(uri)) return false;
  if (uri.includes("#") || !uri.includes("://")) return false;
  let parsed: URL;
  try {
    parsed = new URL(uri);
  } catch {
    return false;
  }
  if (parsed.hash !== "" || parsed.username !== "" || parsed.password !== "" || !parsed.hostname) {
    return false;
  }
  if (parsed.protocol === "https:") return true;
  if (parsed.protocol === "http:" && (parsed.hostname === "localhost" || parsed.hostname === "127.0.0.1")) {
    return true;
  }
  return false;
}

/**
 * Validate an OAuth client record JSON for backup/restore eligibility.
 * Only schema-valid records with `approved: true` and `expiresAt: null` are
 * eligible for backup and restore (unapproved clients are strictly excluded).
 */
export function inspectOAuthClientJson(
  raw: string,
  expectedClientId: string,
): { ok: true; approved: boolean } | { ok: false; reason: string } {
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    return { ok: false, reason: "invalid_json" };
  }
  if (!isPlainObject(parsed)) return { ok: false, reason: "not_object" };
  if (parsed.schemaVersion !== 1) return { ok: false, reason: "unsupported_schema_version" };
  if (
    typeof parsed.clientId !== "string" ||
    !isValidOAuthClientId(parsed.clientId) ||
    parsed.clientId !== expectedClientId
  ) {
    return { ok: false, reason: "client_id_mismatch" };
  }
  if (!Array.isArray(parsed.redirectUris) || parsed.redirectUris.length < 1 || parsed.redirectUris.length > 10) {
    return { ok: false, reason: "invalid_redirect_uris" };
  }
  for (const u of parsed.redirectUris) {
    if (!isValidOAuthRedirectUri(u)) return { ok: false, reason: "invalid_redirect_uri" };
  }
  if (parsed.clientName !== undefined) {
    if (
      typeof parsed.clientName !== "string" ||
      parsed.clientName.length === 0 ||
      parsed.clientName.length > 100 ||
      CONTROL_CHAR_RE.test(parsed.clientName)
    ) {
      return { ok: false, reason: "invalid_client_name" };
    }
  }
  if (
    !Array.isArray(parsed.grantTypes) ||
    parsed.grantTypes.length === 0 ||
    !parsed.grantTypes.every((g) => typeof g === "string" && ALLOWED_OAUTH_GRANT_TYPES.has(g))
  ) {
    return { ok: false, reason: "invalid_grant_types" };
  }
  if (
    !Array.isArray(parsed.responseTypes) ||
    parsed.responseTypes.length === 0 ||
    !parsed.responseTypes.every((r) => r === "code")
  ) {
    return { ok: false, reason: "invalid_response_types" };
  }
  if (parsed.tokenEndpointAuthMethod !== "none") return { ok: false, reason: "invalid_auth_method" };
  if (typeof parsed.approved !== "boolean") return { ok: false, reason: "invalid_approved" };
  if (typeof parsed.createdAt !== "string" || !Number.isFinite(Date.parse(parsed.createdAt))) {
    return { ok: false, reason: "invalid_created_at" };
  }
  if (parsed.approved) {
    if (parsed.expiresAt !== null) return { ok: false, reason: "approved_client_has_expiry" };
  } else {
    if (typeof parsed.expiresAt !== "string" || !Number.isFinite(Date.parse(parsed.expiresAt))) {
      return { ok: false, reason: "invalid_expires_at" };
    }
  }
  if (parsed.lastUsedAt !== null && (typeof parsed.lastUsedAt !== "string" || !Number.isFinite(Date.parse(parsed.lastUsedAt)))) {
    return { ok: false, reason: "invalid_last_used_at" };
  }
  return { ok: true, approved: parsed.approved };
}

/**
 * Strictly validate an object's content according to its allowlisted key kind.
 * Throws `BackupError` with secret-free messages (never echoes memory body or
 * Bearer hashes).
 */
export function validateBackupObjectContent(
  key: string,
  content: string,
  opts: { ownerTokenSha256?: string | null } = {},
): ValidatedBackupObjectInfo {
  const cls = assertAllowedBackupKey(key);
  if (typeof content !== "string") {
    throw new BackupError("invalid_object_content", `オブジェクトの内容が文字列ではありません: ${key}`, { key });
  }

  switch (cls.kind) {
    case "section":
    case "archive": {
      if (hasDisallowedControlChars(content)) {
        throw new BackupError(
          "invalid_markdown",
          `Markdown ファイル（${key}）に許可されない制御文字または NUL 文字が含まれています。`,
          { key, details: { reason: "control_char" } },
        );
      }
      try {
        const parsed = parseFile(content, { key, section: cls.section });
        if (parsed.formatVersion === 2) {
          // A canonical v2 file must not contain unframed provenance separators or stray reserved markers.
          assertNoReservedMemoryStructure(parsed.header, "冒頭のまとめ");
          for (const entry of parsed.entries) {
            assertNoReservedMemoryStructure(entry.body, "エントリ本文");
          }
        }
        return {
          classification: cls,
          dataFormat: parsed.formatVersion,
          migrationRequired: parsed.formatVersion === 1,
        };
      } catch (err) {
        if (err instanceof DataFormatError) {
          throw new BackupError(
            "invalid_markdown",
            `Markdown ファイル（${key}）の形式が壊れています${err.line ? `（${err.line}行目）` : ""}: ${err.message}`,
            {
              key,
              details: {
                reason: err.reason ?? "data_format_invalid",
                ...(err.line !== undefined ? { line: err.line } : {}),
              },
            },
          );
        }
        if (err instanceof ReservedStructureError) {
          throw new BackupError(
            "invalid_markdown",
            `Markdown ファイル（${key}）に不正な予約構造またはエントリ ID 欠落が検出されました（${err.reason}）。`,
            {
              key,
              details: { reason: err.reason },
            },
          );
        }
        throw new BackupError("invalid_markdown", `Markdown ファイル（${key}）の解析に失敗しました。`, { key });
      }
    }

    case "config": {
      const parsed = parseStoredConfigJson(content, { ownerTokenSha256: opts.ownerTokenSha256 });
      if (parsed.state === "invalid") {
        const issues = parsed.error.issues.map((i) => ({
          path: i.path,
          code: i.code,
          message: i.message,
        }));
        throw new BackupError(
          "invalid_config",
          `設定ファイル（${SYSTEM_CONFIG_KEY}）が不正です: ${parsed.error.message}`,
          { key, details: { issues } },
        );
      }
      if (parsed.state === "v1") {
        if (Object.prototype.hasOwnProperty.call(parsed.raw, "ownerTokenSha256")) {
          throw new BackupError(
            "invalid_config",
            `設定ファイル（${SYSTEM_CONFIG_KEY}）にオーナートークンハッシュが含まれているため復元できません。`,
            { key, details: { reason: "owner_token_hash_forbidden" } },
          );
        }
        return {
          classification: cls,
          configSchema: 1,
          migrationRequired: true,
        };
      }
      return {
        classification: cls,
        configSchema: 2,
        migrationRequired: false,
      };
    }

    case "proposal": {
      let parsed: unknown;
      try {
        parsed = JSON.parse(content);
      } catch {
        throw new BackupError("invalid_object_content", `まとめ案ファイル（${key}）の JSON 構文が壊れています。`, {
          key,
          details: { reason: "invalid_json" },
        });
      }
      if (!isValidStoredProposal(parsed) || parsed.section !== cls.section) {
        throw new BackupError("invalid_object_content", `まとめ案ファイル（${key}）の形式が不正です。`, {
          key,
          details: { reason: "invalid_proposal_schema" },
        });
      }
      return {
        classification: cls,
        migrationRequired: parsed.schemaVersion !== 2,
      };
    }

    case "header_history": {
      if (hasDisallowedControlChars(content)) {
        throw new BackupError(
          "invalid_object_content",
          `header 履歴ファイル（${key}）に許可されない制御文字が含まれています。`,
          { key, details: { reason: "control_char" } },
        );
      }
      if (byteLength(content) > MAX_HEADER_BYTES + 8192) {
        throw new BackupError(
          "invalid_object_content",
          `header 履歴ファイル（${key}）のサイズが上限を超えています。`,
          { key, details: { reason: "too_large" } },
        );
      }
      return { classification: cls, migrationRequired: false };
    }

    case "config_history": {
      let parsed: unknown;
      try {
        parsed = JSON.parse(content);
      } catch {
        throw new BackupError("invalid_object_content", `設定履歴ファイル（${key}）の JSON 構文が壊れています。`, {
          key,
          details: { reason: "invalid_json" },
        });
      }
      if (
        !isPlainObject(parsed) ||
        parsed.schemaVersion !== 1 ||
        typeof parsed.operationId !== "string" ||
        !OPERATION_ID_RE.test(parsed.operationId) ||
        !isPlainObject(parsed.config)
      ) {
        throw new BackupError("invalid_object_content", `設定履歴ファイル（${key}）の形式が不正です。`, {
          key,
          details: { reason: "invalid_config_history_schema" },
        });
      }
      if (Object.prototype.hasOwnProperty.call(parsed.config, "ownerTokenSha256")) {
        throw new BackupError(
          "invalid_object_content",
          `設定履歴ファイル（${key}）にオーナートークンハッシュが含まれているため復元できません。`,
          { key, details: { reason: "owner_token_hash_forbidden" } },
        );
      }
      return { classification: cls, migrationRequired: false };
    }

    case "oauth_client": {
      const check = inspectOAuthClientJson(content, cls.clientId as string);
      if (!check.ok) {
        throw new BackupError(
          "invalid_object_content",
          `OAuth client ファイル（${key}）の形式が不正です（${check.reason}）。`,
          { key, details: { reason: check.reason } },
        );
      }
      if (!check.approved) {
        throw new BackupError(
          "disallowed_oauth_client",
          `未承認の OAuth client（${key}）はバックアップ・復元対象に含められません。`,
          { key, details: { reason: "unapproved_oauth_client" } },
        );
      }
      return { classification: cls, migrationRequired: false };
    }

    case "onboarding": {
      let parsed: unknown;
      try {
        parsed = JSON.parse(content);
      } catch {
        throw new BackupError("invalid_object_content", `初期設定状態ファイル（${key}）の JSON 構文が壊れています。`, {
          key,
          details: { reason: "invalid_json" },
        });
      }
      if (!isValidChallengeState(parsed)) {
        throw new BackupError("invalid_object_content", `初期設定状態ファイル（${key}）の形式が不正です。`, {
          key,
          details: { reason: "invalid_onboarding_schema" },
        });
      }
      return { classification: cls, migrationRequired: false };
    }

    case "agent_status": {
      let parsed: unknown;
      try {
        parsed = JSON.parse(content);
      } catch {
        throw new BackupError("invalid_object_content", `接続状態ファイル（${key}）の JSON 構文が壊れています。`, {
          key,
          details: { reason: "invalid_json" },
        });
      }
      if (!isPlainObject(parsed) || parsed.schemaVersion !== 1 || parsed.agentId !== cls.agentId) {
        throw new BackupError("invalid_object_content", `接続状態ファイル（${key}）の形式が不正です。`, {
          key,
          details: { reason: "invalid_agent_status_schema" },
        });
      }
      return { classification: cls, migrationRequired: false };
    }

    case "audit": {
      if (hasDisallowedControlChars(content)) {
        throw new BackupError(
          "invalid_object_content",
          `監査リングバッファ（${key}）に許可されない制御文字が含まれています。`,
          { key, details: { reason: "control_char" } },
        );
      }
      let parsed: unknown;
      try {
        parsed = JSON.parse(content);
      } catch {
        throw new BackupError("invalid_object_content", `監査リングバッファ（${key}）の JSON 構文が壊れています。`, {
          key,
          details: { reason: "invalid_json" },
        });
      }
      if (typeof parsed !== "object" || parsed === null) {
        throw new BackupError("invalid_object_content", `監査リングバッファ（${key}）の形式が不正です。`, {
          key,
          details: { reason: "invalid_audit_schema" },
        });
      }
      return { classification: cls, migrationRequired: false };
    }
  }
}

export async function verifyBackupObjectChecksum(
  key: string,
  content: string,
  expectedSha256: string,
  expectedBytes: number,
): Promise<{ actualSha256: string; actualBytes: number }> {
  if (!SHA256_HEX_RE.test(expectedSha256)) {
    throw new BackupError("checksum_mismatch", `期待される SHA-256 の形式が不正です: ${key}`, { key });
  }
  if (!Number.isSafeInteger(expectedBytes) || expectedBytes < 0) {
    throw new BackupError("checksum_mismatch", `期待されるバイト数が不正です: ${key}`, { key });
  }
  const actualBytes = byteLength(content);
  const actualSha256 = await sha256Hex(content);
  if (actualBytes !== expectedBytes || actualSha256 !== expectedSha256) {
    throw new BackupError(
      "checksum_mismatch",
      `オブジェクト（${key}）のチェックサムまたはサイズが一致しません（改ざんまたは破損の可能性があります）。`,
      {
        key,
        details: {
          expectedBytes,
          actualBytes,
          expectedSha256,
          actualSha256,
        },
      },
    );
  }
  return { actualSha256, actualBytes };
}

export function determineBackupDataFormat(formats: Iterable<1 | 2>): BackupDataFormat {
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

export function buildBackupManifest(params: {
  createdAt?: string;
  appVersion?: string;
  dataFormat: BackupDataFormat;
  configSchema: BackupConfigSchema;
  operationId: string;
  objects: readonly BackupManifestObjectEntry[];
}): BackupManifestV1 {
  const sortedObjects = [...params.objects].sort((a, b) => (a.key < b.key ? -1 : a.key > b.key ? 1 : 0));
  const manifest: BackupManifestV1 = {
    backupFormatVersion: BACKUP_FORMAT_VERSION,
    createdAt: params.createdAt ?? new Date().toISOString(),
    appVersion: params.appVersion ?? VERSION,
    dataFormat: params.dataFormat,
    configSchema: params.configSchema,
    operationId: params.operationId,
    containsSensitiveConfig: true,
    objects: sortedObjects,
    excluded: [...BACKUP_EXCLUDED_ITEMS],
    postRestoreActions: BACKUP_POST_RESTORE_ACTIONS.map((a) => ({ ...a })),
  };
  return validateBackupManifest(manifest);
}

/**
 * Strictly validate a parsed manifest JSON object.
 * Detects legacy export JSON, unknown backupFormatVersion, unknown dataFormat,
 * unknown configSchema, unsafe paths, disallowed keys, duplicate keys, and
 * mismatched relative object paths.
 */
export function validateBackupManifest(raw: unknown): BackupManifestV1 {
  if (!isPlainObject(raw)) {
    throw new BackupError("invalid_manifest", "manifest.json のルートは JSON オブジェクトである必要があります。");
  }

  // Distinguish legacy record-only export JSON (`{ exportedAt, files }`) explicitly.
  if (
    raw.backupFormatVersion === undefined &&
    typeof raw.exportedAt === "string" &&
    isPlainObject(raw.files)
  ) {
    throw new BackupError(
      "unsupported_format_version",
      "指定されたファイルは記録だけの旧 export JSON であり、設定込みバックアップ（manifest.json）ではありません。",
      { details: { detected: "legacy_export_json" } },
    );
  }

  if (raw.backupFormatVersion !== BACKUP_FORMAT_VERSION) {
    throw new BackupError(
      "unsupported_format_version",
      `未対応のバックアップ形式バージョンです（backupFormatVersion=${String(raw.backupFormatVersion)}、対応版: ${BACKUP_FORMAT_VERSION}）。`,
      { details: { backupFormatVersion: raw.backupFormatVersion } },
    );
  }

  if (typeof raw.createdAt !== "string" || !isValidIsoUtcTimestamp(raw.createdAt)) {
    throw new BackupError("invalid_manifest", "manifest.json の createdAt が有効な ISO 8601 UTC 日時ではありません。");
  }
  if (typeof raw.appVersion !== "string" || raw.appVersion.trim().length === 0 || raw.appVersion.length > 64) {
    throw new BackupError("invalid_manifest", "manifest.json の appVersion が不正です。");
  }
  if (
    raw.dataFormat !== 1 &&
    raw.dataFormat !== 2 &&
    raw.dataFormat !== "mixed" &&
    raw.dataFormat !== null
  ) {
    throw new BackupError(
      "unsupported_data_format",
      `未対応のデータ形式バージョンです（dataFormat=${String(raw.dataFormat)}）。`,
      { details: { dataFormat: raw.dataFormat } },
    );
  }
  if (raw.configSchema !== 1 && raw.configSchema !== 2 && raw.configSchema !== null) {
    throw new BackupError(
      "unsupported_config_schema",
      `未対応の設定スキーマバージョンです（configSchema=${String(raw.configSchema)}）。`,
      { details: { configSchema: raw.configSchema } },
    );
  }
  if (typeof raw.operationId !== "string" || !OPERATION_ID_RE.test(raw.operationId)) {
    throw new BackupError("invalid_manifest", "manifest.json の operationId が不正です。");
  }
  if (!Array.isArray(raw.objects)) {
    throw new BackupError("invalid_manifest", "manifest.json の objects は配列である必要があります。");
  }
  if (!Array.isArray(raw.excluded) || !raw.excluded.every((x) => typeof x === "string" && x.length > 0)) {
    throw new BackupError("invalid_manifest", "manifest.json の excluded（除外項目の明示）が不正です。");
  }
  if (
    !Array.isArray(raw.postRestoreActions) ||
    !raw.postRestoreActions.every(
      (a) =>
        isPlainObject(a) &&
        typeof a.code === "string" &&
        a.code.length > 0 &&
        typeof a.required === "boolean" &&
        typeof a.summary === "string" &&
        a.summary.length > 0,
    )
  ) {
    throw new BackupError("invalid_manifest", "manifest.json の postRestoreActions が不正です。");
  }

  const objects: BackupManifestObjectEntry[] = [];
  const seenKeys = new Set<string>();
  const seenPaths = new Set<string>();

  for (let i = 0; i < raw.objects.length; i++) {
    const item = raw.objects[i];
    if (!isPlainObject(item)) {
      throw new BackupError("invalid_manifest", `manifest.json の objects[${i}] はオブジェクトである必要があります。`);
    }
    const cls = assertAllowedBackupKey(item.key);
    if (seenKeys.has(cls.key)) {
      throw new BackupError("invalid_manifest", `manifest.json に重複したキーが含まれています: ${cls.key}`, {
        key: cls.key,
      });
    }
    seenKeys.add(cls.key);

    const expectedPath = expectedBackupObjectPath(cls.key);
    const pathSafe = validateSafeStorageKey(item.path);
    if (!pathSafe.ok) {
      throw new BackupError(
        "unsafe_path",
        `manifest.json の相対パス（objects[${i}].path）が危険な形式のため拒否しました: ${pathSafe.message ?? ""}`,
        { key: cls.key, details: { reason: pathSafe.reason } },
      );
    }
    if (item.path !== expectedPath) {
      throw new BackupError(
        "unsafe_path",
        `manifest.json の相対パス（objects[${i}].path）がキーと一致しません（期待: ${expectedPath}）。`,
        { key: cls.key },
      );
    }
    if (seenPaths.has(expectedPath)) {
      throw new BackupError("invalid_manifest", `manifest.json に重複したパスが含まれています: ${expectedPath}`, {
        key: cls.key,
      });
    }
    seenPaths.add(expectedPath);

    if (typeof item.bytes !== "number" || !Number.isSafeInteger(item.bytes) || item.bytes < 0) {
      throw new BackupError("invalid_manifest", `manifest.json の bytes が不正です: ${cls.key}`, { key: cls.key });
    }
    if (typeof item.sha256 !== "string" || !SHA256_HEX_RE.test(item.sha256)) {
      throw new BackupError("invalid_manifest", `manifest.json の sha256 が不正です: ${cls.key}`, { key: cls.key });
    }
    if (item.contentType !== cls.contentType) {
      throw new BackupError(
        "invalid_manifest",
        `manifest.json の contentType が不正です（${cls.key}）。`,
        { key: cls.key },
      );
    }
    if (item.kind !== undefined && item.kind !== cls.kind) {
      throw new BackupError("invalid_manifest", `manifest.json の kind がキー種別と一致しません: ${cls.key}`, {
        key: cls.key,
      });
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

  return {
    backupFormatVersion: BACKUP_FORMAT_VERSION,
    createdAt: raw.createdAt,
    appVersion: raw.appVersion,
    dataFormat: raw.dataFormat,
    configSchema: raw.configSchema,
    operationId: raw.operationId,
    containsSensitiveConfig: true,
    objects,
    excluded: [...raw.excluded],
    postRestoreActions: (raw.postRestoreActions as PostRestoreAction[]).map((a) => ({
      code: a.code,
      required: a.required,
      summary: a.summary,
    })),
  };
}

/**
 * Deterministic restore upload order: all data and auxiliary `_system/` objects
 * first (sorted by key), with `_system/config.json` ALWAYS placed last so a
 * partial failure never leaves a half-restored environment active as canonical.
 */
export function planRestoreOrder(
  objects: readonly BackupManifestObjectEntry[],
): BackupManifestObjectEntry[] {
  const nonConfig: BackupManifestObjectEntry[] = [];
  let configEntry: BackupManifestObjectEntry | null = null;
  for (const obj of objects) {
    if (obj.key === SYSTEM_CONFIG_KEY) {
      configEntry = obj;
    } else {
      nonConfig.push(obj);
    }
  }
  nonConfig.sort((a, b) => (a.key < b.key ? -1 : a.key > b.key ? 1 : 0));
  return configEntry ? [...nonConfig, configEntry] : nonConfig;
}

export interface ExistingObjectChecksum {
  key: string;
  sha256: string;
}

export type RestoreTargetEvaluation =
  | {
      allowed: true;
      targetState: "empty" | "resumable_partial";
      alreadyPresentKeys: string[];
      pendingUploadKeys: string[];
    }
  | {
      allowed: false;
      code: "pending_journal" | "target_not_empty";
      message: string;
      reason:
        | "pending_journal"
        | "existing_config"
        | "unexpected_objects"
        | "checksum_mismatch";
      unexpectedKeys: string[];
      mismatchedKeys: string[];
    };

/**
 * Evaluate whether a target environment can accept a restore from `manifest`
 * without keeping any server-side restore session or staging state (spec §3.K):
 * - Pending journals -> refuse (`pending_journal`).
 * - Any existing config (`v2`, `v1`, `legacy`, `invalid`) -> refuse (`target_not_empty`).
 * - 0 existing objects -> `empty` (upload all).
 * - >= 1 existing objects -> allow resume ONLY if every existing object is in
 *   `manifest.objects` (never `_system/config.json`) AND matches its expected SHA-256.
 *   Otherwise refuse (`target_not_empty`).
 */
export function evaluateRestoreTargetState(params: {
  configState: ConfigState;
  pendingJournalCount: number;
  existingObjects: readonly ExistingObjectChecksum[];
  manifestObjects: readonly { key: string; sha256: string }[];
}): RestoreTargetEvaluation {
  if (params.pendingJournalCount > 0) {
    return {
      allowed: false,
      code: "pending_journal",
      reason: "pending_journal",
      message:
        "復元先の環境に未完了のトランザクションジャーナルが存在するため復元できません。空の環境を用意してください。",
      unexpectedKeys: [],
      mismatchedKeys: [],
    };
  }

  if (params.configState !== "absent") {
    return {
      allowed: false,
      code: "target_not_empty",
      reason: "existing_config",
      message:
        "復元先の環境には既存の設定が存在するため復元を拒否しました（P0 では空の環境への新規復元のみ対応しています）。",
      unexpectedKeys: [],
      mismatchedKeys: [],
    };
  }

  const manifestMap = new Map<string, string>();
  for (const obj of params.manifestObjects) {
    manifestMap.set(obj.key, obj.sha256);
  }

  if (params.existingObjects.length === 0) {
    const orderedKeys = orderKeysConfigLast(params.manifestObjects.map((o) => o.key));
    return {
      allowed: true,
      targetState: "empty",
      alreadyPresentKeys: [],
      pendingUploadKeys: orderedKeys,
    };
  }

  const unexpectedKeys: string[] = [];
  const mismatchedKeys: string[] = [];
  const alreadyPresentSet = new Set<string>();

  for (const existing of params.existingObjects) {
    if (existing.key === SYSTEM_CONFIG_KEY) {
      return {
        allowed: false,
        code: "target_not_empty",
        reason: "existing_config",
        message:
          "復元先の環境には既に _system/config.json が存在するため復元を拒否しました（空の環境への新規復元のみ対応しています）。",
        unexpectedKeys: [SYSTEM_CONFIG_KEY],
        mismatchedKeys: [],
      };
    }
    const expectedSha = manifestMap.get(existing.key);
    if (expectedSha === undefined) {
      unexpectedKeys.push(existing.key);
    } else if (existing.sha256 !== expectedSha) {
      mismatchedKeys.push(existing.key);
    } else {
      alreadyPresentSet.add(existing.key);
    }
  }

  if (unexpectedKeys.length > 0 || mismatchedKeys.length > 0) {
    unexpectedKeys.sort();
    mismatchedKeys.sort();
    const parts: string[] = [];
    if (unexpectedKeys.length > 0) {
      parts.push(`バックアップに含まれない既存オブジェクトが ${unexpectedKeys.length} 件あります`);
    }
    if (mismatchedKeys.length > 0) {
      parts.push(`内容（チェックサム）が異なる既存オブジェクトが ${mismatchedKeys.length} 件あります`);
    }
    return {
      allowed: false,
      code: "target_not_empty",
      reason: unexpectedKeys.length > 0 ? "unexpected_objects" : "checksum_mismatch",
      message: `復元先の環境が空ではないため復元を拒否しました（${parts.join("、")}）。空の環境を用意してください。`,
      unexpectedKeys,
      mismatchedKeys,
    };
  }

  const orderedKeys = orderKeysConfigLast(params.manifestObjects.map((o) => o.key));
  const alreadyPresentKeys = [...alreadyPresentSet].sort();
  const pendingUploadKeys = orderedKeys.filter((k) => !alreadyPresentSet.has(k));

  return {
    allowed: true,
    targetState: "resumable_partial",
    alreadyPresentKeys,
    pendingUploadKeys,
  };
}

function orderKeysConfigLast(keys: readonly string[]): string[] {
  const nonConfig: string[] = [];
  let hasConfig = false;
  for (const k of keys) {
    if (k === SYSTEM_CONFIG_KEY) hasConfig = true;
    else nonConfig.push(k);
  }
  nonConfig.sort();
  return hasConfig ? [...nonConfig, SYSTEM_CONFIG_KEY] : nonConfig;
}
