// Worker-side wiring: fail-closed configuration loading, CAS persistence,
// and credential resolution (spec §3.D).
//
// Invariants:
// - Config load states are explicitly distinguished:
//   absent | legacy | v1 | v2 | invalid.
// - Corrupt R2 JSON, invalid v2 schemas, or broken legacy CTXBASE_CONFIG
//   NEVER fall back to an empty config or legacy defaults.
// - Invalid config states are NEVER cached as healthy configurations.
// - Mutations require an explicit `expectedVersion` (CAS) and never retry
//   with a freshly read etag.
// - Legacy / v1 configs remain readable, but mutations are blocked with
//   `migration_required`.

import {
  ConfigConflictError,
  ConfigInvalidError,
  DEFAULT_ARCHIVE,
  DEFAULT_MAX_ENTRY_CHARS,
  MigrationRequiredError,
  combineConfig,
  constantTimeEqual,
  emptySystemConfigV2,
  isAccessToken,
  isValidSha256Hex,
  normalizeRulesText,
  parseLegacySystemConfig,
  readAccessTokenPayload,
  sha256Hex,
  tokenEpochOf,
  validateSystemConfigV2,
  type AgentIdentity,
  type ConfigState,
  type CtxbaseConfig,
  type ParsedLegacyConfig,
  type StoragePort,
  type SystemConfig,
  type SystemConfigV2,
} from "../core/index.js";
import { SystemStore, type SaveConfigResult } from "./system-store.js";

export interface WorkerDeps {
  config: CtxbaseConfig;
  oauthSecret: string;
  /** Best-effort heartbeat for GUI connection detection (token issuance). */
  recordSeen?: (agentId: string) => Promise<void>;
  /** Optional background runner (e.g. Cloudflare waitUntil) for best-effort tasks. */
  scheduleBackground?: (task: Promise<unknown>) => void;
}

export interface ConfigSnapshot {
  state: ConfigState;
  version: string | null;
  ownerTokenSha256: string;
  systemV2: SystemConfigV2 | null;
  system: SystemConfig | SystemConfigV2 | null;
  combined: CtxbaseConfig | null;
  rawV1: Record<string, unknown> | null;
  error: ConfigInvalidError | null;
  migrationRequired: boolean;
}

export function parseConfig(json: string): CtxbaseConfig {
  const parsed = parseLegacySystemConfig(json);
  return combineConfig(parsed.ownerTokenSha256, parsed.system);
}

export interface ConfigProvider {
  /** Full config state snapshot (`absent` | `legacy` | `v1` | `v2` | `invalid`). */
  getSnapshot(force?: boolean): Promise<ConfigSnapshot>;
  /** The combined config view handlers consume. Throws ConfigInvalidError on `invalid`. */
  get(force?: boolean): Promise<CtxbaseConfig>;
  /** The runtime SystemConfig (v2 or read-only v1/legacy). Throws ConfigInvalidError on `invalid`. */
  getSystem(force?: boolean): Promise<SystemConfig | SystemConfigV2>;
  /** Persist a validated SystemConfigV2 using strict CAS on `expectedVersion`. */
  saveSystemV2(
    system: SystemConfigV2,
    expectedVersion: string | null,
    preloadedSnapshot?: ConfigSnapshot,
  ): Promise<SaveConfigResult>;
  /** Owner token hash from secrets (available even when R2 config is `invalid`, for diagnostics). */
  ownerTokenSha256(): string;
  /** Raw legacy `CTXBASE_CONFIG` JSON secret if configured (for migration dry-run/apply hashing). */
  legacyConfigRaw?(): string | null;
  /** Drop any isolate-level cache entry (e.g. after recovery/quarantine). */
  invalidateCache(): void;
  /** Underlying config/history/status store. */
  readonly store: SystemStore;
  /** Heartbeat store used for lastSeenAt connection detection. */
  readonly status: SystemStore;
}

function buildStaticV2FromCombined(config: CtxbaseConfig): SystemConfigV2 {
  const knownSections = new Set<string>(["shared", "inbox"]);
  const agents = config.agents.map((a) => {
    for (const s of [...a.read, ...a.write]) {
      if (!s.startsWith("agent-")) knownSections.add(s);
    }
    return {
      id: a.id,
      ...(a.label ? { label: a.label } : {}),
      authKind: a.authKind ?? (a.tokenSha256 ? ("bearer" as const) : ("oauth" as const)),
      ...(a.tokenSha256 ? { tokenSha256: a.tokenSha256 } : {}),
      tokenEpoch: a.tokenEpoch ?? 0,
      read: [...new Set(a.read)],
      write: [...new Set(a.write)],
    };
  });
  const candidate: SystemConfigV2 = {
    schemaVersion: 2,
    agents,
    knownSections: [...knownSections],
    archive: config.archive ? { ...config.archive } : { ...DEFAULT_ARCHIVE },
    extraBlockLiterals: config.extraBlockLiterals ? [...new Set(config.extraBlockLiterals)] : [],
    rulesText: normalizeRulesText(config.rulesText),
    maxEntryChars: config.maxEntryChars ?? DEFAULT_MAX_ENTRY_CHARS,
    onboarding: { status: "not_started" },
    ownerSessionEpoch: 0,
  };
  return validateSystemConfigV2(candidate, {
    ownerTokenSha256: config.ownerTokenSha256,
    source: "input",
  });
}

/** Fixed-config provider for tests and embedded use. Enforces v2 validation and CAS version checks. */
export class StaticConfigProvider implements ConfigProvider {
  private system: SystemConfigV2;
  private combined: CtxbaseConfig;
  private readonly ownerHash: string;
  private versionSeq = 1;
  private version = "static-1";
  readonly store: SystemStore;
  readonly status: SystemStore;

  constructor(config: CtxbaseConfig, storage?: StoragePort) {
    this.ownerHash = config.ownerTokenSha256;
    this.system = buildStaticV2FromCombined(config);
    this.combined = combineConfig(this.ownerHash, this.system);
    this.store = new SystemStore(
      storage ?? {
        get: async () => null,
        put: async () => {},
        delete: async () => {},
        list: async () => [],
        listDetailed: async () => [],
        getVersioned: async () => null,
        putVersioned: async () => null,
      },
    );
    this.status = this.store;
  }

  ownerTokenSha256(): string {
    return this.ownerHash;
  }

  invalidateCache(): void {
    // no-op for in-memory static provider
  }

  async getSnapshot(): Promise<ConfigSnapshot> {
    return {
      state: "v2",
      version: this.version,
      ownerTokenSha256: this.ownerHash,
      systemV2: this.system,
      system: this.system,
      combined: this.combined,
      rawV1: null,
      error: null,
      migrationRequired: false,
    };
  }

  async get(): Promise<CtxbaseConfig> {
    return this.combined;
  }

  async getSystem(): Promise<SystemConfigV2> {
    return this.system;
  }

  async saveSystemV2(system: SystemConfigV2, expectedVersion: string | null): Promise<SaveConfigResult> {
    if (expectedVersion !== this.version) {
      throw new ConfigConflictError(expectedVersion, this.version);
    }
    const validated = validateSystemConfigV2(system, {
      ownerTokenSha256: this.ownerHash,
      source: "input",
    });
    this.system = validated;
    this.combined = combineConfig(this.ownerHash, validated);
    this.version = `static-${++this.versionSeq}`;
    return { version: this.version, operationId: `static_${this.versionSeq}`, historyKey: null };
  }
}

const CACHE_TTL_MS = 3000;

export interface ConfigCacheEntry {
  at: number;
  ownerHash: string;
  snapshot: ConfigSnapshot;
}

export interface ConfigCacheBox {
  entry: ConfigCacheEntry | null;
}

/** R2-backed provider with strict fail-closed loading, CAS writes, and a 3s healthy-only cache. */
export class StorageConfigProvider implements ConfigProvider {
  private readonly cacheBox: ConfigCacheBox;
  private legacyState:
    | { kind: "none" }
    | { kind: "ok"; parsed: ParsedLegacyConfig }
    | { kind: "invalid"; error: ConfigInvalidError }
    | null = null;
  readonly store: SystemStore;
  readonly status: SystemStore;

  constructor(
    storage: StoragePort,
    private readonly opts: {
      legacyConfigJson?: string | null;
      ownerTokenHash?: string | null;
      sharedCache?: ConfigCacheBox;
    } = {},
  ) {
    this.store = new SystemStore(storage);
    this.status = this.store;
    this.cacheBox = opts.sharedCache ?? { entry: null };
  }

  private resolveLegacy() {
    if (this.legacyState !== null) return this.legacyState;
    if (!this.opts.legacyConfigJson) {
      this.legacyState = { kind: "none" };
      return this.legacyState;
    }
    try {
      const parsed = parseLegacySystemConfig(this.opts.legacyConfigJson);
      this.legacyState = { kind: "ok", parsed };
    } catch (err) {
      this.legacyState = {
        kind: "invalid",
        error:
          err instanceof ConfigInvalidError
            ? err
            : new ConfigInvalidError(
                [{ path: "$", code: "invalid_legacy_config", message: "CTXBASE_CONFIG が壊れています。" }],
                "legacy",
              ),
      };
    }
    return this.legacyState;
  }

  ownerTokenSha256(): string {
    if (this.opts.ownerTokenHash && isValidSha256Hex(this.opts.ownerTokenHash)) {
      return this.opts.ownerTokenHash;
    }
    const leg = this.resolveLegacy();
    if (leg.kind === "ok") return leg.parsed.ownerTokenSha256;
    return "";
  }

  legacyConfigRaw(): string | null {
    return this.opts.legacyConfigJson ?? null;
  }

  invalidateCache(): void {
    this.cacheBox.entry = null;
  }

  private async loadSnapshot(): Promise<ConfigSnapshot> {
    const ownerHash = this.ownerTokenSha256();
    const stored = await this.store.loadSystemConfig({ ownerTokenSha256: ownerHash });

    if (stored.state === "invalid") {
      return {
        state: "invalid",
        version: stored.version,
        ownerTokenSha256: ownerHash,
        systemV2: null,
        system: null,
        combined: null,
        rawV1: null,
        error: stored.error,
        migrationRequired: false,
      };
    }

    if (stored.state === "v2" && stored.configV2) {
      return {
        state: "v2",
        version: stored.version,
        ownerTokenSha256: ownerHash,
        systemV2: stored.configV2,
        system: stored.configV2,
        combined: combineConfig(ownerHash, stored.configV2),
        rawV1: null,
        error: null,
        migrationRequired: false,
      };
    }

    if (stored.state === "v1" && stored.configV1) {
      return {
        state: "v1",
        version: stored.version,
        ownerTokenSha256: ownerHash,
        systemV2: null,
        system: stored.configV1,
        combined: combineConfig(ownerHash, stored.configV1),
        rawV1: stored.rawV1,
        error: null,
        migrationRequired: true,
      };
    }

    // `_system/config.json` is absent: inspect legacy secret strictly.
    const leg = this.resolveLegacy();
    if (leg.kind === "invalid") {
      return {
        state: "invalid",
        version: null,
        ownerTokenSha256: ownerHash,
        systemV2: null,
        system: null,
        combined: null,
        rawV1: null,
        error: leg.error,
        migrationRequired: false,
      };
    }
    if (leg.kind === "ok") {
      const effectiveOwner = ownerHash || leg.parsed.ownerTokenSha256;
      return {
        state: "legacy",
        version: null,
        ownerTokenSha256: effectiveOwner,
        systemV2: null,
        system: leg.parsed.system,
        combined: combineConfig(effectiveOwner, leg.parsed.system),
        rawV1: leg.parsed.raw,
        error: null,
        migrationRequired: true,
      };
    }

    const emptyV2 = emptySystemConfigV2();
    return {
      state: "absent",
      version: null,
      ownerTokenSha256: ownerHash,
      systemV2: emptyV2,
      system: emptyV2,
      combined: combineConfig(ownerHash, emptyV2),
      rawV1: null,
      error: null,
      migrationRequired: false,
    };
  }

  async getSnapshot(force = false): Promise<ConfigSnapshot> {
    const expectedOwner = this.ownerTokenSha256();
    const cached = this.cacheBox.entry;
    if (
      !force &&
      cached &&
      cached.snapshot.state !== "invalid" &&
      cached.ownerHash === expectedOwner &&
      Date.now() - cached.at < CACHE_TTL_MS
    ) {
      return cached.snapshot;
    }
    const snapshot = await this.loadSnapshot();
    // Never cache invalid states as healthy configurations (spec §3.D).
    if (snapshot.state === "invalid") {
      this.cacheBox.entry = null;
    } else {
      this.cacheBox.entry = { ownerHash: expectedOwner, snapshot, at: Date.now() };
    }
    return snapshot;
  }

  async get(force = false): Promise<CtxbaseConfig> {
    const snap = await this.getSnapshot(force);
    if (snap.state === "invalid" || !snap.combined) {
      throw snap.error ?? new ConfigInvalidError([{ path: "$", code: "config_invalid", message: "設定が破損しています。" }], "r2");
    }
    return snap.combined;
  }

  async getSystem(force = false): Promise<SystemConfig | SystemConfigV2> {
    const snap = await this.getSnapshot(force);
    if (snap.state === "invalid" || !snap.system) {
      throw snap.error ?? new ConfigInvalidError([{ path: "$", code: "config_invalid", message: "設定が破損しています。" }], "r2");
    }
    return snap.system;
  }

  async saveSystemV2(
    system: SystemConfigV2,
    expectedVersion: string | null,
    preloadedSnapshot?: ConfigSnapshot,
  ): Promise<SaveConfigResult> {
    const ownerHash = this.ownerTokenSha256();
    let preloadedCurrent:
      | {
          state: "absent" | "v1" | "v2" | "invalid";
          configV2: SystemConfigV2 | null;
          configV1: SystemConfig | null;
          rawV1: Record<string, unknown> | null;
          rawText: string | null;
          version: string | null;
          error: ConfigInvalidError | null;
        }
      | undefined;

    if (preloadedSnapshot) {
      if (preloadedSnapshot.state === "invalid") {
        this.cacheBox.entry = null;
        throw (
          preloadedSnapshot.error ??
          new ConfigInvalidError([{ path: "$", code: "config_invalid", message: "設定が破損しています。" }], "r2")
        );
      }
      if (preloadedSnapshot.state === "v1") {
        throw new MigrationRequiredError(
          undefined,
          "_system/config.json",
          "旧形式の設定（v1）は移行が完了するまで変更できません。読み取りは引き続き可能です。",
        );
      }
      if (preloadedSnapshot.state === "legacy") {
        throw new MigrationRequiredError(
          undefined,
          "CTXBASE_CONFIG",
          "旧形式の設定（legacy CTXBASE_CONFIG）は移行が完了するまで変更できません。読み取りは引き続き可能です。",
        );
      }
      if (preloadedSnapshot.version !== expectedVersion) {
        this.cacheBox.entry = null;
        throw new ConfigConflictError(expectedVersion, preloadedSnapshot.version);
      }
      if (preloadedSnapshot.state === "v2" && preloadedSnapshot.systemV2) {
        preloadedCurrent = {
          state: "v2",
          configV2: preloadedSnapshot.systemV2,
          configV1: null,
          rawV1: null,
          rawText: null,
          version: preloadedSnapshot.version,
          error: null,
        };
      }
    } else {
      const loaded = await this.store.loadSystemConfig({ ownerTokenSha256: ownerHash });
      if (loaded.state === "invalid") {
        this.cacheBox.entry = null;
        throw (
          loaded.error ??
          new ConfigInvalidError([{ path: "$", code: "config_invalid", message: "設定が破損しています。" }], "r2")
        );
      }
      if (loaded.state === "v1") {
        throw new MigrationRequiredError(
          undefined,
          "_system/config.json",
          "旧形式の設定（v1）は移行が完了するまで変更できません。読み取りは引き続き可能です。",
        );
      }
      if (loaded.state === "absent") {
        const leg = this.resolveLegacy();
        if (leg.kind === "invalid") {
          this.cacheBox.entry = null;
          throw leg.error;
        }
        if (leg.kind === "ok") {
          throw new MigrationRequiredError(
            undefined,
            "CTXBASE_CONFIG",
            "旧形式の設定（legacy CTXBASE_CONFIG）は移行が完了するまで変更できません。読み取りは引き続き可能です。",
          );
        }
        if (expectedVersion !== null) {
          throw new ConfigConflictError(expectedVersion, null);
        }
      } else if (loaded.version !== expectedVersion) {
        this.cacheBox.entry = null;
        throw new ConfigConflictError(expectedVersion, loaded.version);
      }
      preloadedCurrent = loaded;
    }

    const validated = validateSystemConfigV2(system, {
      ownerTokenSha256: ownerHash,
      source: "input",
    });
    let saved: SaveConfigResult;
    try {
      saved = await this.store.saveSystemConfigV2(validated, expectedVersion, {
        ownerTokenSha256: ownerHash,
        preloadedCurrent,
      });
    } catch (err) {
      if (err instanceof ConfigConflictError) {
        this.cacheBox.entry = null;
      }
      throw err;
    }

    const nextSnapshot: ConfigSnapshot = {
      state: "v2",
      version: saved.version,
      ownerTokenSha256: ownerHash,
      systemV2: validated,
      system: validated,
      combined: combineConfig(ownerHash, validated),
      rawV1: null,
      error: null,
      migrationRequired: false,
    };
    this.cacheBox.entry = { ownerHash, snapshot: nextSnapshot, at: Date.now() };
    return saved;
  }
}

export interface ResolveIdentityOptions {
  /** Expected per-agent resource URL (`<origin>/mcp/<agent-id>`), or null on bare `/mcp`. */
  expectedResource?: string | null;
  /** Current server origin (for verifying OAuth resource origin binding). */
  origin?: string;
  /** Bound agent ID from `/mcp/<agent-id>`, or null on bare `/mcp`. */
  boundAgent?: string | null;
}

/**
 * Resolve the caller identity from the Authorization header (spec §3.H, §3.J).
 * - OAuth access tokens (`ctxa2.*`) are accepted ONLY on per-agent URLs (`/mcp/<agent-id>`)
 *   when the signed `resource`, `scope`, `tokenEpoch`, and `sub` match. Bare `/mcp` refuses
 *   all OAuth tokens (Bearer compatibility only). Legacy `ctxa1.*` tokens are always rejected.
 * - Owner and agent Bearer tokens are resolved by constant-time SHA-256 hash comparison
 *   across all entries (duplicate hashes fail closed).
 */
export async function resolveIdentity(
  request: Request,
  deps: WorkerDeps,
  nowSeconds: number,
  opts: ResolveIdentityOptions = {},
): Promise<AgentIdentity | null> {
  const header = request.headers.get("authorization") ?? "";
  const m = /^Bearer\s+(.+)$/i.exec(header.trim());
  if (!m) return null;
  const token = (m[1] as string).trim();

  if (isAccessToken(token)) {
    // Bare `/mcp` is Bearer-compatibility only; reject all OAuth access tokens.
    if (!opts.expectedResource || !opts.boundAgent) {
      return null;
    }
    const payload = await readAccessTokenPayload(token, deps.oauthSecret, nowSeconds);
    if (!payload) return null;
    if (payload.scope !== "mcp") return null;
    const agent = deps.config.agents.find((a) => a.id === payload.sub);
    if (!agent) return null;
    if (tokenEpochOf(payload) !== (agent.tokenEpoch ?? 0)) return null;
    if (payload.resource === opts.expectedResource && payload.sub === opts.boundAgent) {
      return { id: agent.id, role: "agent" };
    }
    // Same-origin token issued for a different agent on this server -> return its identity
    // so `mcpRoute` emits a clear 401 `agent_mismatch` without ever accepting cross-origin
    // or malformed resources.
    if (opts.origin && payload.sub !== opts.boundAgent && payload.resource === `${opts.origin}/mcp/${payload.sub}`) {
      return { id: agent.id, role: "agent" };
    }
    return null;
  }

  const hash = await sha256Hex(token);
  // Evaluate owner and ALL agents without early return so duplicate Bearer
  // hashes (agent-agent or agent-owner collisions in legacy/v1 configs) fail
  // closed instead of silently authenticating as the first matching entry (spec §3.J).
  let matchedIdentity: AgentIdentity | null = null;
  let matchCount = 0;
  if (deps.config.ownerTokenSha256 && constantTimeEqual(hash, deps.config.ownerTokenSha256)) {
    matchedIdentity = { id: "owner", role: "owner" };
    matchCount++;
  }
  for (const agent of deps.config.agents) {
    if (agent.tokenSha256 && constantTimeEqual(hash, agent.tokenSha256)) {
      matchedIdentity = { id: agent.id, role: "agent" };
      matchCount++;
    }
  }
  if (matchCount !== 1) return null;
  return matchedIdentity;
}

/** True only for the owner token itself (OAuth/agent tokens are not accepted). */
export async function isOwnerTokenHash(request: Request, ownerTokenSha256: string): Promise<boolean> {
  if (!ownerTokenSha256) return false;
  const header = request.headers.get("authorization") ?? "";
  const m = /^Bearer\s+(.+)$/i.exec(header.trim());
  if (!m) return false;
  const token = (m[1] as string).trim();
  if (isAccessToken(token)) return false;
  const hash = await sha256Hex(token);
  return constantTimeEqual(hash, ownerTokenSha256);
}

/** True only for the owner token itself (OAuth/agent tokens are not accepted). */
export async function isOwnerToken(request: Request, deps: WorkerDeps): Promise<boolean> {
  return isOwnerTokenHash(request, deps.config.ownerTokenSha256);
}
