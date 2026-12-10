// Storage port: the only persistence interface the core depends on.
// Keys are object paths such as "spaces/shared.md" and "spaces/archive/shared-2026-12.md".

import { MAX_SECTION_NAME_LENGTH, isValidSectionName, validateSectionName } from "./acl.js";
import { ValidationError } from "./types.js";

export { MAX_SECTION_NAME_LENGTH };

export interface StorageObjectSummary {
  key: string;
  size: number;
  etag: string;
  uploaded?: string;
}

export interface StoragePort {
  get(key: string): Promise<string | null>;
  put(key: string, value: string): Promise<void>;
  /** Remove an object if present. */
  delete(key: string): Promise<void>;
  /** Return all keys starting with prefix, sorted. */
  list(prefix: string): Promise<string[]>;
  /** Return object summaries for all keys starting with prefix, sorted by key. */
  listDetailed(prefix: string): Promise<StorageObjectSummary[]>;
  /** Optimistic-concurrency read: value plus an opaque version tag (R2 etag). */
  getVersioned(key: string): Promise<{ value: string; version: string } | null>;
  /**
   * Write only if the current version equals `version` (null = the key must
   * not exist yet). Returns the new version tag, or null on conflict.
   */
  putVersioned(key: string, value: string, version: string | null): Promise<string | null>;
}

/**
 * Operator state lives under `_system/`, outside `spaces/`. Section names
 * match ^[a-z0-9][a-z0-9-]*$ (no `_`, no `/`), and every key the MCP tools
 * can build goes through sectionKey/archiveKey — so these objects are
 * structurally unreachable from any connected AI.
 */
export const SYSTEM_CONFIG_KEY = "_system/config.json";
export const SYSTEM_CONFIG_HISTORY_PREFIX = "_system/config-history/";
export const SYSTEM_CONFIG_QUARANTINE_PREFIX = "_system/config-quarantine/";
/** Legacy single-file status key (read-only migration fallback; never written in P0). */
export const SYSTEM_STATUS_KEY = "_system/status.json";
export const SYSTEM_AGENT_STATUS_PREFIX = "_system/agent-status/";
export const SYSTEM_ONBOARDING_KEY = "_system/onboarding.json";
export const SYSTEM_PROPOSALS_PREFIX = "_system/proposals/";
export const SYSTEM_PROPOSAL_SNAPSHOTS_PREFIX = "_system/proposal-snapshots/";
export const SYSTEM_PROPOSAL_QUARANTINE_PREFIX = "_system/proposal-quarantine/";
export const SYSTEM_TRANSACTIONS_PREFIX = "_system/transactions/";
export const SYSTEM_HEADER_HISTORY_PREFIX = "_system/header-history/";
export const SYSTEM_OAUTH_CLIENTS_PREFIX = "_system/oauth/clients/";
export const SYSTEM_OAUTH_CODES_PREFIX = "_system/oauth/codes/";
export const SYSTEM_MIGRATION_REPORTS_PREFIX = "_system/migration-reports/";
export const SYSTEM_AUDIT_KEY = "_system/audit.json";

const OPERATION_ID_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/;
const MIGRATION_REPORT_ID_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{3,127}$/;
const OAUTH_CLIENT_ID_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{7,127}$/;
const SHA256_HEX_RE = /^[0-9a-f]{64}$/;

export function configHistoryKey(operationId: string): string {
  if (!OPERATION_ID_RE.test(operationId) || operationId.includes("..")) {
    throw new Error(`Invalid config history operationId: ${operationId}`);
  }
  return `${SYSTEM_CONFIG_HISTORY_PREFIX}${operationId}.json`;
}

export function parseConfigHistoryKey(key: string): string | null {
  if (!key.startsWith(SYSTEM_CONFIG_HISTORY_PREFIX) || !key.endsWith(".json")) return null;
  const opId = key.slice(SYSTEM_CONFIG_HISTORY_PREFIX.length, -".json".length);
  if (opId.includes("/") || opId.includes("..") || !OPERATION_ID_RE.test(opId)) return null;
  return opId;
}

export function configQuarantineKey(operationId: string): string {
  if (!OPERATION_ID_RE.test(operationId) || operationId.includes("..")) {
    throw new Error(`Invalid config quarantine operationId: ${operationId}`);
  }
  return `${SYSTEM_CONFIG_QUARANTINE_PREFIX}${operationId}.json`;
}

export function proposalKey(section: string): string {
  validateSectionName(section);
  return `${SYSTEM_PROPOSALS_PREFIX}${section}.json`;
}

export function parseProposalKey(key: string): string | null {
  if (!key.startsWith(SYSTEM_PROPOSALS_PREFIX) || !key.endsWith(".json")) return null;
  const section = key.slice(SYSTEM_PROPOSALS_PREFIX.length, -".json".length);
  if (section.includes("/") || !isValidSectionName(section)) return null;
  return section;
}

export function proposalSnapshotKey(section: string): string {
  validateSectionName(section);
  return `${SYSTEM_PROPOSAL_SNAPSHOTS_PREFIX}${section}.json`;
}

export function parseProposalSnapshotKey(key: string): string | null {
  if (!key.startsWith(SYSTEM_PROPOSAL_SNAPSHOTS_PREFIX) || !key.endsWith(".json")) return null;
  const section = key.slice(SYSTEM_PROPOSAL_SNAPSHOTS_PREFIX.length, -".json".length);
  if (section.includes("/") || !isValidSectionName(section)) return null;
  return section;
}

export function proposalQuarantineKey(section: string, operationId: string): string {
  validateSectionName(section);
  if (!OPERATION_ID_RE.test(operationId) || operationId.includes("..")) {
    throw new ValidationError(`まとめ案退避の operationId が不正です: ${operationId}`);
  }
  return `${SYSTEM_PROPOSAL_QUARANTINE_PREFIX}${section}-${operationId}.json`;
}

export function transactionKey(section: string): string {
  validateSectionName(section);
  return `${SYSTEM_TRANSACTIONS_PREFIX}${section}.json`;
}

export function parseTransactionKey(key: string): string | null {
  if (!key.startsWith(SYSTEM_TRANSACTIONS_PREFIX) || !key.endsWith(".json")) return null;
  const section = key.slice(SYSTEM_TRANSACTIONS_PREFIX.length, -".json".length);
  if (section.includes("/") || !isValidSectionName(section)) return null;
  return section;
}

export function headerHistoryPrefix(section: string): string {
  validateSectionName(section);
  return `${SYSTEM_HEADER_HISTORY_PREFIX}${section}/`;
}

export function headerHistoryKey(section: string, operationId: string): string {
  validateSectionName(section);
  if (!OPERATION_ID_RE.test(operationId) || operationId.includes("..")) {
    throw new ValidationError(`header 履歴の operationId が不正です: ${operationId}`);
  }
  return `${SYSTEM_HEADER_HISTORY_PREFIX}${section}/${operationId}.md`;
}

export function parseHeaderHistoryKey(key: string): { section: string; operationId: string } | null {
  if (!key.startsWith(SYSTEM_HEADER_HISTORY_PREFIX) || !key.endsWith(".md")) return null;
  const rest = key.slice(SYSTEM_HEADER_HISTORY_PREFIX.length, -".md".length);
  const slash = rest.indexOf("/");
  if (slash <= 0) return null;
  const section = rest.slice(0, slash);
  const operationId = rest.slice(slash + 1);
  if (operationId.includes("/") || !isValidSectionName(section)) return null;
  if (!OPERATION_ID_RE.test(operationId) || operationId.includes("..")) return null;
  return { section, operationId };
}

export function isValidOAuthClientId(clientId: string): boolean {
  return (
    typeof clientId === "string" &&
    OAUTH_CLIENT_ID_RE.test(clientId) &&
    !clientId.includes("..") &&
    !clientId.includes("/")
  );
}

export function oauthClientKey(clientId: string): string {
  if (!isValidOAuthClientId(clientId)) {
    throw new ValidationError("OAuth client_id の形式が不正です。");
  }
  return `${SYSTEM_OAUTH_CLIENTS_PREFIX}${clientId}.json`;
}

export function parseOAuthClientKey(key: string): string | null {
  if (!key.startsWith(SYSTEM_OAUTH_CLIENTS_PREFIX) || !key.endsWith(".json")) return null;
  const clientId = key.slice(SYSTEM_OAUTH_CLIENTS_PREFIX.length, -".json".length);
  if (!isValidOAuthClientId(clientId)) return null;
  return clientId;
}

export function oauthCodeKey(codeSha256Hex: string): string {
  if (typeof codeSha256Hex !== "string" || !SHA256_HEX_RE.test(codeSha256Hex)) {
    throw new ValidationError("OAuth 認可コードハッシュの形式が不正です。");
  }
  return `${SYSTEM_OAUTH_CODES_PREFIX}${codeSha256Hex}.json`;
}

export function parseOAuthCodeKey(key: string): string | null {
  if (!key.startsWith(SYSTEM_OAUTH_CODES_PREFIX) || !key.endsWith(".json")) return null;
  const hash = key.slice(SYSTEM_OAUTH_CODES_PREFIX.length, -".json".length);
  if (!SHA256_HEX_RE.test(hash)) return null;
  return hash;
}

export function agentStatusKey(agentId: string): string {
  validateSectionName(agentId);
  return `${SYSTEM_AGENT_STATUS_PREFIX}${agentId}.json`;
}

export function parseAgentStatusKey(key: string): string | null {
  if (!key.startsWith(SYSTEM_AGENT_STATUS_PREFIX) || !key.endsWith(".json")) return null;
  const agentId = key.slice(SYSTEM_AGENT_STATUS_PREFIX.length, -".json".length);
  if (agentId.includes("/") || !isValidSectionName(agentId)) return null;
  return agentId;
}

let migrationReportSeq = 0;

export function isValidMigrationReportId(reportId: unknown): reportId is string {
  return (
    typeof reportId === "string" &&
    MIGRATION_REPORT_ID_RE.test(reportId) &&
    !reportId.includes("..") &&
    !reportId.includes("/")
  );
}

export function createMigrationReportId(now: Date = new Date()): string {
  const ts = now.toISOString().replace(/[-:.]/g, "");
  const seq = String(++migrationReportSeq % 10_000).padStart(4, "0");
  const bytes = new Uint8Array(4);
  crypto.getRandomValues(bytes);
  let hex = "";
  for (const b of bytes) hex += b.toString(16).padStart(2, "0");
  return `mig_${ts}_${seq}_${hex}`;
}

export function migrationReportKey(reportId: string): string {
  if (!isValidMigrationReportId(reportId)) {
    throw new ValidationError("移行レポート ID の形式が不正です。");
  }
  return `${SYSTEM_MIGRATION_REPORTS_PREFIX}${reportId}.json`;
}

export function parseMigrationReportKey(key: string): string | null {
  if (!key.startsWith(SYSTEM_MIGRATION_REPORTS_PREFIX) || !key.endsWith(".json")) return null;
  const reportId = key.slice(SYSTEM_MIGRATION_REPORTS_PREFIX.length, -".json".length);
  if (!isValidMigrationReportId(reportId)) return null;
  return reportId;
}

/** In-memory implementation for tests and local development. */
export class InMemoryStorage implements StoragePort {
  private readonly map = new Map<string, string>();
  private readonly versions = new Map<string, number>();
  private readonly uploadedAt = new Map<string, string>();
  private readonly encoder = new TextEncoder();

  async get(key: string): Promise<string | null> {
    return this.map.has(key) ? (this.map.get(key) as string) : null;
  }

  async put(key: string, value: string): Promise<void> {
    this.map.set(key, value);
    this.versions.set(key, (this.versions.get(key) ?? 0) + 1);
    this.uploadedAt.set(key, new Date().toISOString());
  }

  async delete(key: string): Promise<void> {
    this.map.delete(key);
    this.versions.delete(key);
    this.uploadedAt.delete(key);
  }

  async list(prefix: string): Promise<string[]> {
    return [...this.map.keys()].filter((k) => k.startsWith(prefix)).sort();
  }

  async listDetailed(prefix: string): Promise<StorageObjectSummary[]> {
    const keys = await this.list(prefix);
    return keys.map((key) => ({
      key,
      size: this.encoder.encode(this.map.get(key) as string).length,
      etag: String(this.versions.get(key) ?? 1),
      uploaded: this.uploadedAt.get(key),
    }));
  }

  async getVersioned(key: string): Promise<{ value: string; version: string } | null> {
    if (!this.map.has(key)) return null;
    return { value: this.map.get(key) as string, version: String(this.versions.get(key) ?? 1) };
  }

  async putVersioned(key: string, value: string, version: string | null): Promise<string | null> {
    const current = this.map.has(key) ? String(this.versions.get(key) ?? 1) : null;
    if (current !== version) return null;
    await this.put(key, value);
    return String(this.versions.get(key));
  }
}

export const SPACES_PREFIX = "spaces/";
export const SPACES_ARCHIVE_PREFIX = "spaces/archive/";

const YEAR_MONTH_RE = /^(\d{4})-(0[1-9]|1[0-2])$/;
const ARCHIVE_SUFFIX_RE = /-(\d{4})-(\d{2})$/;

export interface ArchiveKeyParts {
  section: string;
  yearMonth: string;
  key: string;
}

export type InvalidArchiveKeyReason =
  | "nested_path"
  | "invalid_extension"
  | "empty_section"
  | "section_too_long"
  | "invalid_section_name"
  | "invalid_year_month"
  | "invalid_format";

export interface InvalidArchiveKey {
  key: string;
  reason: InvalidArchiveKeyReason;
  message: string;
  autoDeleted: false;
}

export interface ArchiveKeysScan {
  valid: ArchiveKeyParts[];
  invalid: InvalidArchiveKey[];
}

export function isValidYearMonth(yearMonth: string): boolean {
  const m = YEAR_MONTH_RE.exec(yearMonth);
  if (!m) return false;
  const year = Number(m[1]);
  return Number.isInteger(year) && year >= 1 && year <= 9999;
}

export function sectionKey(section: string): string {
  validateSectionName(section);
  return `${SPACES_PREFIX}${section}.md`;
}

export function archiveKey(section: string, yearMonth: string): string {
  validateSectionName(section);
  if (!isValidYearMonth(yearMonth)) {
    throw new ValidationError(`アーカイブの年月形式が不正です: "${yearMonth}"（YYYY-MM、月は 01〜12）`);
  }
  return `${SPACES_ARCHIVE_PREFIX}${section}-${yearMonth}.md`;
}

export function archivePrefix(section: string): string {
  validateSectionName(section);
  return `${SPACES_ARCHIVE_PREFIX}${section}-`;
}

/**
 * Strictly parse a current section file key (`spaces/<section>.md`).
 * Returns the validated section name (<= 64 chars) or null.
 */
export function parseCurrentSectionKey(key: string): string | null {
  if (!key.startsWith(SPACES_PREFIX) || !key.endsWith(".md")) return null;
  const section = key.slice(SPACES_PREFIX.length, -".md".length);
  if (section.includes("/") || !isValidSectionName(section)) return null;
  return section;
}

/**
 * Strictly parse an archive object key (`spaces/archive/<section>-<YYYY-MM>.md`).
 * - `<section>` must match the canonical section grammar and be at most 64 chars.
 * - `<YYYY-MM>` must be a valid 4-digit year (0001..9999) and month 01..12.
 * - `work-x-2026-12.md` -> section `work-x`; `work-2026-2026-12.md` -> section `work-2026`.
 */
export function parseArchiveKey(key: string): ArchiveKeyParts | null {
  if (!key.startsWith(SPACES_ARCHIVE_PREFIX) || !key.endsWith(".md")) return null;
  const stem = key.slice(SPACES_ARCHIVE_PREFIX.length, -".md".length);
  if (stem.includes("/")) return null;
  const m = ARCHIVE_SUFFIX_RE.exec(stem);
  if (!m) return null;
  const section = stem.slice(0, m.index);
  const yearMonth = `${m[1]}-${m[2]}`;
  if (!isValidSectionName(section)) return null;
  if (!isValidYearMonth(yearMonth)) return null;
  return { section, yearMonth, key };
}

/**
 * True iff `key` strictly parses as an archive belonging to `section`
 * (never matches sibling prefixes like `work-x` for `work`).
 */
export function isArchiveKeyForSection(key: string, section: string): boolean {
  if (!isValidSectionName(section)) return false;
  const parsed = parseArchiveKey(key);
  return parsed !== null && parsed.section === section;
}

/**
 * List archive keys strictly belonging to `section`.
 * Uses prefix listing for efficiency, then filters every key through
 * `parseArchiveKey` before returning. Never calls `storage.get` and never
 * deletes invalid keys.
 */
export async function listArchiveKeys(storage: StoragePort, section: string): Promise<ArchiveKeyParts[]> {
  validateSectionName(section);
  const keys = await storage.list(archivePrefix(section));
  const out: ArchiveKeyParts[] = [];
  for (const key of keys) {
    const parsed = parseArchiveKey(key);
    if (parsed !== null && parsed.section === section) {
      out.push(parsed);
    }
  }
  return out.sort((a, b) => (a.key < b.key ? -1 : a.key > b.key ? 1 : 0));
}

/**
 * Explain why a key under `spaces/archive/` failed strict archive key parsing.
 * Diagnostic/migration helper only — never mutates or deletes objects.
 */
export function diagnoseInvalidArchiveKey(key: string): InvalidArchiveKey {
  if (!key.startsWith(SPACES_ARCHIVE_PREFIX)) {
    return {
      key,
      reason: "invalid_format",
      message: "spaces/archive/ 配下の厳密なアーカイブ形式に一致しません（自動削除していません）。",
      autoDeleted: false,
    };
  }
  const rest = key.slice(SPACES_ARCHIVE_PREFIX.length);
  if (rest.includes("/")) {
    return {
      key,
      reason: "nested_path",
      message: "アーカイブキーに余分なスラッシュ（階層）が含まれています（自動削除していません）。",
      autoDeleted: false,
    };
  }
  if (!rest.endsWith(".md")) {
    return {
      key,
      reason: "invalid_extension",
      message: "アーカイブキーの拡張子が .md ではありません（自動削除していません）。",
      autoDeleted: false,
    };
  }
  const stem = rest.slice(0, -".md".length);
  const m = ARCHIVE_SUFFIX_RE.exec(stem);
  if (!m) {
    return {
      key,
      reason: "invalid_format",
      message: "アーカイブキー末尾の -YYYY-MM.md 形式に一致しません（自動削除していません）。",
      autoDeleted: false,
    };
  }
  const section = stem.slice(0, m.index);
  const yearMonth = `${m[1]}-${m[2]}`;
  if (section.length === 0) {
    return {
      key,
      reason: "empty_section",
      message: "アーカイブキーの欄名が空です（自動削除していません）。",
      autoDeleted: false,
    };
  }
  if (section.length > MAX_SECTION_NAME_LENGTH) {
    return {
      key,
      reason: "section_too_long",
      message: `アーカイブキーの欄名が上限（${MAX_SECTION_NAME_LENGTH}文字）を超えています（自動削除していません）。`,
      autoDeleted: false,
    };
  }
  if (!isValidSectionName(section)) {
    return {
      key,
      reason: "invalid_section_name",
      message: "アーカイブキーの欄名が欄名文法（英小文字・数字・ハイフン）に一致しません（自動削除していません）。",
      autoDeleted: false,
    };
  }
  if (!isValidYearMonth(yearMonth)) {
    return {
      key,
      reason: "invalid_year_month",
      message: `アーカイブキーの年月（${yearMonth}）が実在する YYYY-MM（月 01〜12）ではありません（自動削除していません）。`,
      autoDeleted: false,
    };
  }
  return {
    key,
    reason: "invalid_format",
    message: "厳密なアーカイブ形式（spaces/archive/<欄名>-<YYYY-MM>.md）に一致しません（自動削除していません）。",
    autoDeleted: false,
  };
}

/**
 * Pure classification of `spaces/archive/*` keys into strictly valid archive
 * parts and out-of-spec keys for diagnostics and migration reports.
 * Never deletes or modifies storage.
 */
export function classifyArchiveKeys(keys: readonly string[]): ArchiveKeysScan {
  const valid: ArchiveKeyParts[] = [];
  const invalid: InvalidArchiveKey[] = [];
  const sorted = [...keys].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
  for (const key of sorted) {
    if (!key.startsWith(SPACES_ARCHIVE_PREFIX)) continue;
    const parsed = parseArchiveKey(key);
    if (parsed !== null) valid.push(parsed);
    else invalid.push(diagnoseInvalidArchiveKey(key));
  }
  return { valid, invalid };
}

/**
 * Scan `spaces/archive/` in storage for diagnostics and migration reporting.
 * Never calls `storage.get` and never deletes invalid keys.
 */
export async function scanArchiveKeys(storage: StoragePort): Promise<ArchiveKeysScan> {
  const keys = await storage.list(SPACES_ARCHIVE_PREFIX);
  return classifyArchiveKeys(keys);
}

/**
 * List out-of-spec keys under `spaces/archive/` for diagnostics/migration reports.
 * Invalid keys are never deleted automatically.
 */
export async function listInvalidArchiveKeys(storage: StoragePort): Promise<InvalidArchiveKey[]> {
  const scan = await scanArchiveKeys(storage);
  return scan.invalid;
}

// --- Path safety and strict allowlist for pull / backup / restore (spec §3.K) ---

const UNSAFE_KEY_CONTROL_RE = /[\u0000-\u001F\u007F]/;
const WINDOWS_DRIVE_PREFIX_RE = /^[A-Za-z]:/;

export type UnsafePathReason =
  | "empty_or_invalid_type"
  | "too_long"
  | "control_char"
  | "whitespace_edge"
  | "backslash"
  | "absolute_path"
  | "windows_drive_or_colon"
  | "empty_segment"
  | "dot_segment";

export interface SafeKeyValidationResult {
  ok: boolean;
  reason?: UnsafePathReason;
  message?: string;
}

/**
 * Strictly verify that a storage key / relative path cannot traverse directories
 * on POSIX or Windows (rejects `../`, leading `/`, Windows backslashes like
 * `..\_system\config.json` or `C:\temp\x`, drive prefixes, colons, NUL/control chars,
 * and empty or dot segments).
 */
export function validateSafeStorageKey(key: unknown): SafeKeyValidationResult {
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
    return {
      ok: false,
      reason: "absolute_path",
      message: "絶対パスまたは末尾スラッシュを含むキーは許可されていません。",
    };
  }
  if (WINDOWS_DRIVE_PREFIX_RE.test(key) || key.includes(":")) {
    return {
      ok: false,
      reason: "windows_drive_or_colon",
      message: "ドライブ文字やコロン（:）を含むキーは許可されていません。",
    };
  }
  const segments = key.split("/");
  for (const seg of segments) {
    if (seg.length === 0) {
      return { ok: false, reason: "empty_segment", message: "空のパスセグメント（//）は許可されていません。" };
    }
    if (seg === "." || seg === "..") {
      return {
        ok: false,
        reason: "dot_segment",
        message: "相対パス参照（. や ..）を含むキーは許可されていません。",
      };
    }
  }
  return { ok: true };
}

export type BackupObjectKind =
  | "section"
  | "archive"
  | "config"
  | "proposal"
  | "header_history"
  | "config_history"
  | "oauth_client"
  | "onboarding"
  | "agent_status"
  | "audit";

export interface BackupKeyClassification {
  kind: BackupObjectKind;
  key: string;
  contentType: "text/markdown; charset=utf-8" | "application/json; charset=utf-8";
  section?: string;
  yearMonth?: string;
  operationId?: string;
  clientId?: string;
  agentId?: string;
}

/**
 * Strictly classify a storage key against the backup/restore allowlist (spec §3.K).
 * Returns null for unsafe paths, excluded prefixes (OAuth codes, transaction journals,
 * proposal snapshots, quarantine objects), and any unknown keys.
 */
export function classifyBackupKey(key: string): BackupKeyClassification | null {
  if (!validateSafeStorageKey(key).ok) return null;

  const currentSection = parseCurrentSectionKey(key);
  if (currentSection !== null) {
    return {
      kind: "section",
      key,
      contentType: "text/markdown; charset=utf-8",
      section: currentSection,
    };
  }

  const archive = parseArchiveKey(key);
  if (archive !== null) {
    return {
      kind: "archive",
      key,
      contentType: "text/markdown; charset=utf-8",
      section: archive.section,
      yearMonth: archive.yearMonth,
    };
  }

  if (key === SYSTEM_CONFIG_KEY) {
    return {
      kind: "config",
      key,
      contentType: "application/json; charset=utf-8",
    };
  }

  const proposalSection = parseProposalKey(key);
  if (proposalSection !== null) {
    return {
      kind: "proposal",
      key,
      contentType: "application/json; charset=utf-8",
      section: proposalSection,
    };
  }

  const headerHist = parseHeaderHistoryKey(key);
  if (headerHist !== null) {
    return {
      kind: "header_history",
      key,
      contentType: "text/markdown; charset=utf-8",
      section: headerHist.section,
      operationId: headerHist.operationId,
    };
  }

  const configHistOp = parseConfigHistoryKey(key);
  if (configHistOp !== null) {
    return {
      kind: "config_history",
      key,
      contentType: "application/json; charset=utf-8",
      operationId: configHistOp,
    };
  }

  const oauthClientId = parseOAuthClientKey(key);
  if (oauthClientId !== null) {
    return {
      kind: "oauth_client",
      key,
      contentType: "application/json; charset=utf-8",
      clientId: oauthClientId,
    };
  }

  if (key === SYSTEM_ONBOARDING_KEY) {
    return {
      kind: "onboarding",
      key,
      contentType: "application/json; charset=utf-8",
    };
  }

  const agentId = parseAgentStatusKey(key);
  if (agentId !== null) {
    return {
      kind: "agent_status",
      key,
      contentType: "application/json; charset=utf-8",
      agentId,
    };
  }

  if (key === SYSTEM_AUDIT_KEY) {
    return {
      kind: "audit",
      key,
      contentType: "application/json; charset=utf-8",
    };
  }

  return null;
}

export function isAllowedBackupKey(key: string): boolean {
  return classifyBackupKey(key) !== null;
}

/** True iff `key` is a strictly allowed record-only export/pull key (`spaces/` current or archive). */
export function isAllowedRecordKey(key: string): boolean {
  const cls = classifyBackupKey(key);
  return cls !== null && (cls.kind === "section" || cls.kind === "archive");
}
