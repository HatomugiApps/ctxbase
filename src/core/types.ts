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
}

/**
 * Runtime (operator-editable) configuration, stored at `_system/config.json`
 * in the same bucket as the memory files (v0.2). The key lives outside
 * `spaces/`, and section names can never contain `_` or `/`, so no connected
 * AI can reach this object through the MCP tools — structurally, not by ACL.
 * The owner credential is NOT part of this object: the owner token hash and
 * the OAuth signing secret stay in Worker secrets, so rewriting this file
 * can never grant owner rights.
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

export const DEFAULT_MAX_ENTRY_CHARS = 4000;
export const MAX_HEADER_BYTES = 512 * 1024;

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
