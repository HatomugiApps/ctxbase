// ctxbase core: shared types and errors. Platform-independent (no Workers APIs).

/** Implementation version, surfaced in MCP serverInfo and the root banner. */
export const VERSION = "0.2.0";

/** Identity of a connected AI agent, always fixed by the server from credentials. */
export interface AgentIdentity {
  id: string;
  role: "agent" | "owner";
}

/** Per-agent ACL entry from configuration. Section names are exact matches;
 *  `inbox` and `agent-<id>` sections have additional structural rules (see acl.ts). */
export interface AgentConfig {
  id: string;
  /** Human-facing label shown in the setup GUI (defaults to the id). */
  label?: string;
  /** Which connection flow the setup GUI presents for this agent. A hint for
   *  the UI only — authentication itself accepts either credential kind. */
  authKind?: "oauth" | "bearer";
  /** SHA-256 hex of the agent's individual Bearer token. Plaintext tokens are never stored. */
  tokenSha256?: string;
  /** OAuth revocation counter (v0.2). Access/refresh tokens carry the epoch
   *  they were issued under; bumping it invalidates every OAuth token for
   *  this agent at once. Bearer tokens are unaffected (revoke = replace or
   *  remove the hash). */
  tokenEpoch?: number;
  read: string[];
  write: string[];
}

export interface BlockPattern {
  label: string;
  pattern: string;
  flags?: string;
}

export interface ArchiveOptions {
  /** Rotate when the current file exceeds this many bytes (UTF-8). */
  thresholdBytes: number;
  /** Rotate when the current file exceeds this many entries. */
  maxEntries: number;
  /** Entries kept in the current file after rotation. */
  keepEntries: number;
}

export interface CtxbaseConfig {
  /** SHA-256 hex of the owner (admin) token. The owner token is used for /export
   *  and may also act on MCP as the pseudo-agent "owner". */
  ownerTokenSha256: string;
  agents: AgentConfig[];
  /** Configured section names (included when discovering sections alongside current and archive files). */
  knownSections?: string[];
  archive: ArchiveOptions;
  /** Additional block patterns merged over the built-in generic list (2-layer design). */
  extraBlockPatterns?: BlockPattern[];
  /** Literal phrases (v0.2, added from the setup GUI) that are blocked when a
   *  write contains them verbatim. Converted to escaped regexes at check time. */
  extraBlockLiterals?: string[];
  /** Override for the operating rules bundled into read_context responses. */
  rulesText?: string;
  /** Max characters accepted in one remember call. */
  maxEntryChars?: number;
  /** Monotonic counter incremented on revoke-all to invalidate all owner browser sessions. */
  ownerSessionEpoch?: number;
}

export type ConfigState = "absent" | "legacy" | "v1" | "v2" | "invalid";

export type OnboardingStatus = "not_started" | "in_progress" | "completed" | "skipped";

export type AgentConnectionState = "not_connected" | "connected_unverified" | "verified";

export interface AgentStatusRecord {
  schemaVersion: 1;
  agentId: string;
  lastSeenAt?: string;
  lastInitializeAt?: string;
  lastReadAt?: string;
  lastWriteAt?: string;
  verifiedAt?: string;
  verifiedChallengeId?: string;
}

export interface OnboardingConfigV2 {
  status: OnboardingStatus;
  completedAt?: string;
  legacy?: boolean;
}

/** Strict agent entry in SystemConfigV2 (schemaVersion: 2). */
export interface AgentConfigV2 {
  id: string;
  label?: string;
  authKind: "oauth" | "bearer";
  tokenSha256?: string;
  tokenEpoch: number;
  read: string[];
  write: string[];
}

/**
 * Runtime operator configuration (schemaVersion: 2), stored at `_system/config.json`.
 * Custom regex patterns (`extraBlockPatterns`) and auto-draft settings are intentionally
 * absent in v2 (spec §3.D, §3.E, §3.J, §6.1).
 */
export interface SystemConfigV2 {
  schemaVersion: 2;
  agents: AgentConfigV2[];
  knownSections: string[];
  archive: ArchiveOptions;
  extraBlockLiterals: string[];
  rulesText: string | null;
  maxEntryChars: number;
  onboarding: OnboardingConfigV2;
  ownerSessionEpoch: number;
}

/**
 * Legacy (v1) runtime configuration stored at `_system/config.json` without `schemaVersion`.
 * Kept readable for migration dry-run/apply and read-only compatibility; mutations are refused
 * with `migration_required`.
 */
export interface SystemConfig {
  agents: AgentConfig[];
  /** Sections known to the setup GUI, including ones with no file yet. */
  knownSections: string[];
  archive: ArchiveOptions;
  extraBlockPatterns?: BlockPattern[];
  extraBlockLiterals?: string[];
  /** Custom operating rules (the mandatory server notice is always added
   *  on top of this; see rules.ts MANDATORY_RULES). Null/absent = standard. */
  rulesText?: string;
  maxEntryChars?: number;
  /** Set once the owner has finished (or dismissed) the setup wizard. */
  onboardingCompleted?: boolean;
}

export const DEFAULT_ARCHIVE: ArchiveOptions = {
  thresholdBytes: 32 * 1024,
  maxEntries: 100,
  keepEntries: 20,
};

// Shared configuration & input limits (spec §3.D & §3.J).
export const MAX_AGENTS = 50;
export const MAX_SECTIONS = 100;
export const MAX_ID_LENGTH = 64;
export const MAX_AGENT_LABEL_LENGTH = 60;
export const RESERVED_AGENT_IDS = ["owner", "system", "ctxbase"] as const;
export const MIN_ENTRY_CHARS = 100;
export const MAX_ENTRY_CHARS = 20_000;
export const DEFAULT_MAX_ENTRY_CHARS = 4000;
export const MIN_ARCHIVE_THRESHOLD_BYTES = 16 * 1024;
export const MAX_ARCHIVE_THRESHOLD_BYTES = 2 * 1024 * 1024;
export const MIN_ARCHIVE_MAX_ENTRIES = 10;
export const MAX_ARCHIVE_MAX_ENTRIES = 1_000;
export const MIN_ARCHIVE_KEEP_ENTRIES = 1;
export const MAX_BLOCK_LITERALS = 100;
export const MIN_BLOCK_LITERAL_CHARS = 1;
export const MAX_BLOCK_LITERAL_CHARS = 200;
export const CONFIG_HISTORY_LIMIT = 5;
export const HEADER_HISTORY_LIMIT = 5;
export const MAX_HEADER_BYTES = 512 * 1024;
export const MAX_SEARCH_QUERY_CHARS = 200;
export const MAX_SEARCH_HITS = 50;
export const MAX_SEARCH_RESPONSE_BYTES = 128 * 1024;
export const MAX_SEARCH_FETCH_CONCURRENCY = 8;
export const MAX_SEARCH_SINGLE_HIT_BODY_BYTES = 8 * 1024;
export const MAX_PROPOSAL_INPUT_BYTES = 128 * 1024;
export const MAX_PROPOSAL_RESPONSE_BYTES = 1024 * 1024;
export const PROPOSAL_LLM_TIMEOUT_MS = 30_000;
export const PROPOSAL_SNAPSHOT_TTL_MS = 24 * 60 * 60 * 1000;
export const ONBOARDING_CHALLENGE_TTL_MS = 30 * 60 * 1000;

export class CtxbaseError extends Error {
  readonly code: string;
  constructor(code: string, message: string) {
    super(message);
    this.code = code;
  }
}

export class PermissionError extends CtxbaseError {
  constructor(message: string) {
    super("permission_denied", message);
  }
}

export class BlockedError extends CtxbaseError {
  /** Label of the block pattern that matched (the matched text itself is never echoed). */
  readonly label: string;
  constructor(label: string) {
    super("blocked_content", `共有禁止情報のパターン（${label}）に一致したため、書き込みを拒否しました。`);
    this.label = label;
  }
}

export class ValidationError extends CtxbaseError {
  constructor(message: string) {
    super("invalid_argument", message);
  }
}

export class ConflictError extends CtxbaseError {
  constructor(message: string) {
    super("conflict", message);
  }
}

export class NotFoundError extends CtxbaseError {
  constructor(message: string) {
    super("not_found", message);
  }
}

export class ProposalStaleError extends CtxbaseError {
  constructor(message?: string) {
    super(
      "proposal_stale",
      message ?? "このまとめ案は対象エントリを特定できないため承認できません。破棄して作り直してください。",
    );
  }
}

export type ProposalSnapshotErrorCode = "snapshot_expired" | "snapshot_mismatch";

export class ProposalSnapshotError extends CtxbaseError {
  readonly snapshotCode: ProposalSnapshotErrorCode;
  constructor(code: ProposalSnapshotErrorCode, message?: string) {
    super(
      code,
      message ??
        (code === "snapshot_expired"
          ? "まとめ案の対象スナップショットの有効期限（24時間）が切れています。再度プレビューを実行して新しいスナップショットを作成してください。"
          : "指定されたスナップショットIDが現在の対象と一致しません。最新のプレビューを実行し直してください。"),
    );
    this.snapshotCode = code;
  }
}

export interface StorageUnavailableErrorDetails {
  hasPendingJournal?: boolean;
  section?: string;
  operationId?: string;
}

export class StorageUnavailableError extends CtxbaseError {
  readonly hasPendingJournal: boolean;
  readonly section?: string;
  readonly operationId?: string;

  constructor(message?: string, details?: StorageUnavailableErrorDetails) {
    const hasPending = Boolean(details?.hasPendingJournal);
    const defaultMsg = hasPending
      ? "一時的なストレージ障害が発生しました。未完了のトランザクションが記録されているため、再実行で復旧できます。"
      : "一時的なストレージ障害が発生しました。時間をおいて再実行してください。";
    super("storage_unavailable", message ?? defaultMsg);
    this.hasPendingJournal = hasPending;
    this.section = details?.section;
    this.operationId = details?.operationId;
  }
}

export interface TransactionConflictErrorDetails {
  section: string;
  operationId: string;
  conflictKey: string;
  reason?: string;
}

export class TransactionConflictError extends CtxbaseError {
  readonly section: string;
  readonly operationId: string;
  readonly conflictKey: string;
  readonly reason?: string;

  constructor(details: TransactionConflictErrorDetails, message?: string) {
    super(
      "transaction_conflict",
      message ??
        `欄「${details.section}」のトランザクション（operationId: ${details.operationId}）で対象キー「${details.conflictKey}」が変更前・変更後のどちらのハッシュとも一致しないため停止しました。自動上書きは行っていません。`,
    );
    this.section = details.section;
    this.operationId = details.operationId;
    this.conflictKey = details.conflictKey;
    this.reason = details.reason;
  }
}

export interface TransactionInvalidErrorDetails {
  section: string;
  key: string;
  reason?: string;
}

export class TransactionInvalidError extends CtxbaseError {
  readonly section: string;
  readonly key: string;
  readonly reason?: string;

  constructor(details: TransactionInvalidErrorDetails, message?: string) {
    super(
      "transaction_invalid",
      message ??
        `欄「${details.section}」のトランザクションジャーナル（${details.key}）が破損しています。自動削除は行っていません。バックアップを取得した上で手作業で確認してください。`,
    );
    this.section = details.section;
    this.key = details.key;
    this.reason = details.reason;
  }
}

export type ReservedStructureReason = "reserved_marker" | "fake_provenance" | "reserved_tag";

export class ReservedStructureError extends CtxbaseError {
  readonly reason: ReservedStructureReason;
  constructor(reason: ReservedStructureReason, message: string) {
    super("reserved_memory_structure", message);
    this.reason = reason;
  }
}

export class MigrationRequiredError extends CtxbaseError {
  readonly section?: string;
  readonly key?: string;
  constructor(section?: string, key?: string, message?: string) {
    const target = section ? `欄「${section}」` : "対象データ";
    super(
      "migration_required",
      message ??
        `${target}は旧データ形式（v1）のため変更できません。読み取りは引き続き可能ですが、変更するにはデータ移行を完了してください。`,
    );
    this.section = section;
    this.key = key;
  }
}

export interface ConfigIssue {
  path: string;
  code: string;
  message: string;
}

export type ConfigErrorSource = "r2" | "legacy" | "input";

export class ConfigInvalidError extends CtxbaseError {
  readonly issues: ConfigIssue[];
  readonly source: ConfigErrorSource;
  constructor(
    issues: ConfigIssue[],
    source: ConfigErrorSource = "r2",
    message?: string,
  ) {
    const summary =
      message ??
      (issues.length > 0
        ? `設定に問題があります（${issues[0]!.path}: ${issues[0]!.message}${issues.length > 1 ? ` ほか ${issues.length - 1} 件` : ""}）。`
        : "設定に問題があります。");
    super("config_invalid", summary);
    this.issues = issues;
    this.source = source;
  }
}

export class ConfigConflictError extends CtxbaseError {
  readonly expectedVersion: string | null;
  readonly currentVersion: string | null;
  constructor(expectedVersion: string | null, currentVersion: string | null, message?: string) {
    super(
      "config_conflict",
      message ??
        "別の画面またはCLIで設定が変わりました。古い内容は保存していません。最新の状態を読み直してからもう一度お試しください。",
    );
    this.expectedVersion = expectedVersion;
    this.currentVersion = currentVersion;
  }
}
