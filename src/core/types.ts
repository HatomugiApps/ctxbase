// ctxbase core: shared types and errors. Platform-independent (no Workers APIs).

/** Implementation version, surfaced in MCP serverInfo and the root banner. */
export const VERSION = "0.1.1";

/** Identity of a connected AI agent, always fixed by the server from credentials. */
export interface AgentIdentity {
  id: string;
  role: "agent" | "owner";
}

/** Per-agent ACL entry from configuration. Section names are exact matches;
 *  `inbox` and `agent-<id>` sections have additional structural rules (see acl.ts). */
export interface AgentConfig {
  id: string;
  /** SHA-256 hex of the agent's individual Bearer token. Plaintext tokens are never stored. */
  tokenSha256?: string;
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
  /** Override for the operating rules bundled into read_context responses. */
  rulesText?: string;
  /** Max characters accepted in one remember call. */
  maxEntryChars?: number;
}

export const DEFAULT_ARCHIVE: ArchiveOptions = {
  thresholdBytes: 32 * 1024,
  maxEntries: 100,
  keepEntries: 20,
};

export const DEFAULT_MAX_ENTRY_CHARS = 4000;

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
