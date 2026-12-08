// Worker-side wiring: configuration loading and credential resolution.
//
// v0.2 split: the trust roots stay in Worker secrets — the owner token hash
// (CTXBASE_OWNER_TOKEN_HASH, falling back to the legacy CTXBASE_CONFIG
// secret's ownerTokenSha256) and CTXBASE_OAUTH_SECRET. Everything else
// (agents, ACLs, block patterns, rules) is a SystemConfig stored at
// `_system/config.json`, resolved through a ConfigProvider:
//
// - StorageConfigProvider (production): R2 config first, legacy
//   CTXBASE_CONFIG as the migration fallback, short-lived cache with a
//   forced reload whenever an authentication decision would otherwise fail
//   (so a token issued seconds ago in the GUI can never 401 because of a
//   stale isolate cache).
// - StaticConfigProvider (tests / embedding): a fixed combined config.
//
// Tokens are stored only as SHA-256 hashes. Identity is fixed here, from
// credentials — never from request bodies or tool arguments.

import {
  combineConfig,
  constantTimeEqual,
  emptySystemConfig,
  isAccessToken,
  normalizeSystemConfig,
  readAccessTokenPayload,
  sha256Hex,
  systemFromLegacy,
  tokenEpochOf,
  type AgentIdentity,
  type CtxbaseConfig,
  type StoragePort,
  type SystemConfig,
} from "../core/index.js";
import { SystemStore } from "./system-store.js";

export interface WorkerDeps {
  config: CtxbaseConfig;
  oauthSecret: string;
  /** Best-effort heartbeat for GUI connection detection (token issuance). */
  recordSeen?: (agentId: string) => Promise<void>;
}

export function parseConfig(json: string): CtxbaseConfig {
  const parsed = JSON.parse(json) as CtxbaseConfig;
  if (!parsed.ownerTokenSha256 || !Array.isArray(parsed.agents)) {
    throw new Error("CTXBASE_CONFIG is missing ownerTokenSha256 or agents");
  }
  return parsed;
}

export interface ConfigProvider {
  /** The combined config view handlers consume. `force` bypasses the cache. */
  get(force?: boolean): Promise<CtxbaseConfig>;
  /** The runtime SystemConfig (GUI edits apply on top of this). */
  getSystem(force?: boolean): Promise<SystemConfig>;
  /** Persist a new SystemConfig (takes effect without a redeploy). */
  saveSystem(system: SystemConfig): Promise<void>;
  /** Heartbeat store used for lastSeenAt connection detection. */
  readonly status: SystemStore;
}

/** Fixed-config provider: tests and embedded use. GUI saves are kept in
 *  memory so the full owner flow can be exercised without R2. */
export class StaticConfigProvider implements ConfigProvider {
  private system: SystemConfig;
  private combined: CtxbaseConfig;
  readonly status: SystemStore;

  constructor(config: CtxbaseConfig, storage?: StoragePort) {
    this.system = systemFromLegacy(config);
    this.combined = combineConfig(config.ownerTokenSha256, this.system);
    this.status = new SystemStore(storage ?? { get: async () => null, put: async () => {}, list: async () => [] });
  }

  async get(): Promise<CtxbaseConfig> {
    return this.combined;
  }

  async getSystem(): Promise<SystemConfig> {
    return this.system;
  }

  async saveSystem(system: SystemConfig): Promise<void> {
    this.system = normalizeSystemConfig(system);
    this.combined = combineConfig(this.combined.ownerTokenSha256, this.system);
  }
}

const CACHE_TTL_MS = 3000;

export interface ConfigCacheEntry {
  at: number;
  ownerHash: string;
  system: SystemConfig;
  combined: CtxbaseConfig;
  version: string | null | undefined;
}

export interface ConfigCacheBox {
  entry: ConfigCacheEntry | null;
}

/** R2-backed provider with legacy-secret fallback and a short-lived cache. */
export class StorageConfigProvider implements ConfigProvider {
  private readonly cacheBox: ConfigCacheBox;
  private legacyParsed: CtxbaseConfig | null | undefined = undefined;
  readonly status: SystemStore;
  private readonly store: SystemStore;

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

  private legacy(): CtxbaseConfig | null {
    if (this.legacyParsed === undefined) {
      this.legacyParsed = null;
      if (this.opts.legacyConfigJson) {
        try {
          this.legacyParsed = parseConfig(this.opts.legacyConfigJson);
        } catch {
          this.legacyParsed = null;
        }
      }
    }
    return this.legacyParsed;
  }

  private ownerHash(): string {
    if (this.opts.ownerTokenHash) return this.opts.ownerTokenHash;
    return this.legacy()?.ownerTokenSha256 ?? "";
  }

  private async load(): Promise<{
    system: SystemConfig;
    combined: CtxbaseConfig;
    version: string | null;
  }> {
    const stored = await this.store.loadSystemConfig();
    let system: SystemConfig;
    let version: string | null = null;
    if (stored) {
      system = stored.config;
      version = stored.version;
    } else {
      const legacy = this.legacy();
      system = legacy ? systemFromLegacy(legacy) : emptySystemConfig();
    }
    return { system, combined: combineConfig(this.ownerHash(), system), version };
  }

  async get(force = false): Promise<CtxbaseConfig> {
    const expectedOwner = this.ownerHash();
    const cached = this.cacheBox.entry;
    if (
      !force &&
      cached &&
      cached.ownerHash === expectedOwner &&
      Date.now() - cached.at < CACHE_TTL_MS
    ) {
      return cached.combined;
    }
    const loaded = await this.load();
    this.cacheBox.entry = { ...loaded, ownerHash: expectedOwner, at: Date.now() };
    return loaded.combined;
  }

  async getSystem(force = false): Promise<SystemConfig> {
    await this.get(force);
    return (this.cacheBox.entry as ConfigCacheEntry).system;
  }

  async saveSystem(system: SystemConfig): Promise<void> {
    const normalized = normalizeSystemConfig(system);
    const expectedOwner = this.ownerHash();
    const cached = this.cacheBox.entry;
    const knownVersion = cached && cached.ownerHash === expectedOwner ? cached.version : undefined;
    const saved = await this.store.saveSystemConfig(normalized, knownVersion);
    if (!saved.ok) throw new Error("設定の保存が競合しました。もう一度お試しください。");
    this.cacheBox.entry = {
      ownerHash: expectedOwner,
      system: normalized,
      combined: combineConfig(expectedOwner, normalized),
      version: saved.version,
      at: Date.now(),
    };
  }
}

/**
 * Resolve the caller identity from the Authorization header.
 * Accepts, in order: OAuth access token (ctxa1.…), owner token, agent Bearer token.
 * Returns null when nothing matches. OAuth tokens must carry the agent's
 * current tokenEpoch — a GUI revocation (epoch bump) kills them at once.
 */
export async function resolveIdentity(
  request: Request,
  deps: WorkerDeps,
  nowSeconds: number,
): Promise<AgentIdentity | null> {
  const header = request.headers.get("authorization") ?? "";
  const m = /^Bearer\s+(.+)$/i.exec(header.trim());
  if (!m) return null;
  const token = (m[1] as string).trim();

  if (isAccessToken(token)) {
    const payload = await readAccessTokenPayload(token, deps.oauthSecret, nowSeconds);
    if (!payload) return null;
    const agent = deps.config.agents.find((a) => a.id === payload.sub);
    if (!agent) return null;
    if (tokenEpochOf(payload) !== (agent.tokenEpoch ?? 0)) return null;
    return { id: agent.id, role: "agent" };
  }

  const hash = await sha256Hex(token);
  if (deps.config.ownerTokenSha256 && constantTimeEqual(hash, deps.config.ownerTokenSha256)) {
    return { id: "owner", role: "owner" };
  }
  for (const agent of deps.config.agents) {
    if (agent.tokenSha256 && constantTimeEqual(hash, agent.tokenSha256)) {
      return { id: agent.id, role: "agent" };
    }
  }
  return null;
}

/** True only for the owner token itself (OAuth/agent tokens are not accepted). */
export async function isOwnerToken(request: Request, deps: WorkerDeps): Promise<boolean> {
  const header = request.headers.get("authorization") ?? "";
  const m = /^Bearer\s+(.+)$/i.exec(header.trim());
  if (!m) return false;
  const token = (m[1] as string).trim();
  if (isAccessToken(token)) return false;
  if (!deps.config.ownerTokenSha256) return false;
  const hash = await sha256Hex(token);
  return constantTimeEqual(hash, deps.config.ownerTokenSha256);
}
