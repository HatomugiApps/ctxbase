// Operator state in R2: `_system/config.json` (strict schema v2 with CAS and
// 5-generation history), `_system/config-history/<operation-id>.json`,
// `_system/config-quarantine/<operation-id>.json`, and `_system/status.json`.
//
// Invariants (spec §3.D):
// - Never coerce broken JSON, invalid v2 schemas, out-of-range limits, or
//   malformed v1 configs into null or an empty config.
// - Never retry a failed CAS write with a freshly fetched etag (which would
//   silently overwrite another tab/CLI's changes).
// - Save the previous healthy config into `_system/config-history/<op>.json`
//   before mutating `_system/config.json`, keeping the latest 5 generations
//   (best-effort cleanup after a successful save).
// - Never log config contents or Bearer token hashes.

import {
  CONFIG_HISTORY_LIMIT,
  ConfigConflictError,
  ConfigInvalidError,
  SYSTEM_CONFIG_HISTORY_PREFIX,
  SYSTEM_CONFIG_KEY,
  SYSTEM_STATUS_KEY,
  ValidationError,
  configHistoryKey,
  configQuarantineKey,
  parseStoredConfigJson,
  validateSystemConfigV2,
  type StoragePort,
  type SystemConfig,
  type SystemConfigV2,
} from "../core/index.js";

export interface SystemStatus {
  agents: Record<string, { lastSeenAt?: string }>;
}

export interface LoadedStoredConfig {
  state: "absent" | "v1" | "v2" | "invalid";
  configV2: SystemConfigV2 | null;
  configV1: SystemConfig | null;
  rawV1: Record<string, unknown> | null;
  rawText: string | null;
  version: string | null;
  error: ConfigInvalidError | null;
}

export interface ConfigHistoryEntry {
  schemaVersion: 1;
  operationId: string;
  savedAt: string;
  previousVersion: string | null;
  config: SystemConfigV2 | Record<string, unknown>;
}

export interface ConfigHistorySummary {
  operationId: string;
  key: string;
  savedAt: string | null;
  previousVersion: string | null;
  corrupt?: boolean;
}

export interface SaveConfigResult {
  version: string | null;
  operationId: string;
  historyKey: string | null;
}

let operationSeq = 0;

export function createConfigOperationId(now: Date = new Date()): string {
  const ts = now.toISOString().replace(/[-:.]/g, "");
  const seq = String(++operationSeq % 10_000).padStart(4, "0");
  const bytes = new Uint8Array(4);
  crypto.getRandomValues(bytes);
  let hex = "";
  for (const b of bytes) hex += b.toString(16).padStart(2, "0");
  return `${ts}_${seq}_${hex}`;
}

export class SystemStore {
  constructor(private readonly storage: StoragePort) {}

  async loadSystemConfig(opts: { ownerTokenSha256?: string | null } = {}): Promise<LoadedStoredConfig> {
    let rawText: string | null = null;
    let version: string | null = null;
    if (this.storage.getVersioned) {
      const v = await this.storage.getVersioned(SYSTEM_CONFIG_KEY);
      if (!v) {
        return {
          state: "absent",
          configV2: null,
          configV1: null,
          rawV1: null,
          rawText: null,
          version: null,
          error: null,
        };
      }
      rawText = v.value;
      version = v.version;
    } else {
      rawText = await this.storage.get(SYSTEM_CONFIG_KEY);
      if (rawText === null) {
        return {
          state: "absent",
          configV2: null,
          configV1: null,
          rawV1: null,
          rawText: null,
          version: null,
          error: null,
        };
      }
    }

    const parsed = parseStoredConfigJson(rawText, { ownerTokenSha256: opts.ownerTokenSha256 });
    if (parsed.state === "v2") {
      return {
        state: "v2",
        configV2: parsed.config,
        configV1: null,
        rawV1: null,
        rawText,
        version,
        error: null,
      };
    }
    if (parsed.state === "v1") {
      return {
        state: "v1",
        configV2: null,
        configV1: parsed.config,
        rawV1: parsed.raw,
        rawText,
        version,
        error: null,
      };
    }
    return {
      state: "invalid",
      configV2: null,
      configV1: null,
      rawV1: null,
      rawText,
      version,
      error: parsed.error,
    };
  }

  /**
   * Save a validated SystemConfigV2 with strict compare-and-swap on
   * `expectedVersion` (null = create only when absent; string = must match
   * current version). Never retries on conflict.
   *
   * Before overwriting an existing healthy config, persists a snapshot into
   * `_system/config-history/<operation-id>.json`, then best-effort trims old
   * history entries down to CONFIG_HISTORY_LIMIT (5) after a successful write.
   */
  async saveSystemConfigV2(
    config: SystemConfigV2,
    expectedVersion: string | null,
    opts: {
      ownerTokenSha256?: string | null;
      now?: Date;
      preloadedCurrent?: LoadedStoredConfig;
      allowOverwriteLegacy?: boolean;
    } = {},
  ): Promise<SaveConfigResult> {
    const validated = validateSystemConfigV2(config, {
      ownerTokenSha256: opts.ownerTokenSha256,
      source: "input",
    });
    const now = opts.now ?? new Date();
    const operationId = createConfigOperationId(now);
    const value = JSON.stringify(validated);

    let historyKey: string | null = null;
    if (expectedVersion !== null) {
      const current = opts.preloadedCurrent ?? (await this.loadSystemConfig({ ownerTokenSha256: opts.ownerTokenSha256 }));
      if (current.state === "invalid") {
        throw current.error ?? new ConfigInvalidError([{ path: "$", code: "config_invalid", message: "設定が破損しています。" }], "r2");
      }
      if (current.state === "absent" || current.version !== expectedVersion) {
        throw new ConfigConflictError(expectedVersion, current.version);
      }
      const prevConfig = current.state === "v2" ? current.configV2 : current.rawV1;
      if (prevConfig) {
        historyKey = configHistoryKey(operationId);
        const entry: ConfigHistoryEntry = {
          schemaVersion: 1,
          operationId,
          savedAt: now.toISOString(),
          previousVersion: current.version,
          config: prevConfig,
        };
        await this.storage.put(historyKey, JSON.stringify(entry));
      }
    }

    let nextVersion: string | null = null;
    if (this.storage.putVersioned) {
      nextVersion = await this.storage.putVersioned(SYSTEM_CONFIG_KEY, value, expectedVersion);
      if (nextVersion === null) {
        if (historyKey && this.storage.delete) {
          try {
            await this.storage.delete(historyKey);
          } catch {
            // best effort cleanup of unused history entry on CAS conflict
          }
        }
        const latest = await this.loadSystemConfig({ ownerTokenSha256: opts.ownerTokenSha256 });
        throw new ConfigConflictError(expectedVersion, latest.version);
      }
    } else {
      await this.storage.put(SYSTEM_CONFIG_KEY, value);
    }

    if (historyKey) {
      await this.pruneConfigHistoryBestEffort();
    }

    return { version: nextVersion, operationId, historyKey };
  }

  private async pruneConfigHistoryBestEffort(): Promise<void> {
    if (!this.storage.delete) return;
    try {
      const keys = await this.storage.list(SYSTEM_CONFIG_HISTORY_PREFIX);
      if (keys.length <= CONFIG_HISTORY_LIMIT) return;
      const toDelete = keys.slice(0, keys.length - CONFIG_HISTORY_LIMIT);
      for (const key of toDelete) {
        try {
          await this.storage.delete(key);
        } catch {
          // best effort
        }
      }
    } catch {
      // best effort
    }
  }

  /**
   * List available config history metadata (newest first).
   * Never returns config contents or Bearer token hashes.
   */
  async listConfigHistory(): Promise<ConfigHistorySummary[]> {
    const keys = await this.storage.list(SYSTEM_CONFIG_HISTORY_PREFIX);
    const out: ConfigHistorySummary[] = [];
    for (const key of [...keys].reverse()) {
      const opId = key.slice(SYSTEM_CONFIG_HISTORY_PREFIX.length).replace(/\.json$/, "");
      const raw = await this.storage.get(key);
      if (raw === null) continue;
      try {
        const parsed = JSON.parse(raw) as Partial<ConfigHistoryEntry>;
        out.push({
          operationId: typeof parsed.operationId === "string" ? parsed.operationId : opId,
          key,
          savedAt: typeof parsed.savedAt === "string" ? parsed.savedAt : null,
          previousVersion: typeof parsed.previousVersion === "string" ? parsed.previousVersion : null,
        });
      } catch {
        out.push({
          operationId: opId,
          key,
          savedAt: null,
          previousVersion: null,
          corrupt: true,
        });
      }
    }
    return out;
  }

  /**
   * Move a corrupt `_system/config.json` into `_system/config-quarantine/<op>.json`
   * and remove the broken live object so the owner can restore or reconfigure cleanly.
   */
  async quarantineInvalidConfig(
    expectedVersion: string | null,
    opts: { ownerTokenSha256?: string | null; now?: Date } = {},
  ): Promise<{ quarantineKey: string; operationId: string }> {
    const current = await this.loadSystemConfig({ ownerTokenSha256: opts.ownerTokenSha256 });
    if (current.state !== "invalid") {
      throw new ValidationError("現在の設定は破損状態ではないため退避できません。");
    }
    if (current.version !== expectedVersion) {
      throw new ConfigConflictError(expectedVersion, current.version);
    }
    if (!this.storage.delete) {
      throw new Error("Storage adapter does not support delete for config quarantine.");
    }
    const now = opts.now ?? new Date();
    const operationId = createConfigOperationId(now);
    const qKey = configQuarantineKey(operationId);
    await this.storage.put(
      qKey,
      JSON.stringify({
        schemaVersion: 1,
        operationId,
        quarantinedAt: now.toISOString(),
        previousVersion: current.version,
        raw: current.rawText,
      }),
    );
    await this.storage.delete(SYSTEM_CONFIG_KEY);
    return { quarantineKey: qKey, operationId };
  }

  /**
   * Restore a validated SystemConfigV2 from either `_system/config-history/<id>.json`
   * or a backup config object. If the live config is currently `invalid`, it is
   * quarantined first so the broken contents are never lost.
   */
  async restoreConfigFromHistory(
    operationIdOrKey: string,
    expectedVersion: string | null,
    opts: { ownerTokenSha256?: string | null; now?: Date } = {},
  ): Promise<{
    config: SystemConfigV2;
    version: string | null;
    quarantineKey: string | null;
    operationId: string;
  }> {
    let key: string;
    if (operationIdOrKey.startsWith(SYSTEM_CONFIG_HISTORY_PREFIX) && operationIdOrKey.endsWith(".json")) {
      const opId = operationIdOrKey.slice(SYSTEM_CONFIG_HISTORY_PREFIX.length, -".json".length);
      key = configHistoryKey(opId);
    } else {
      key = configHistoryKey(operationIdOrKey);
    }
    const raw = await this.storage.get(key);
    if (raw === null) {
      throw new ValidationError(`指定された設定履歴（${operationIdOrKey}）が見つかりません。`);
    }
    let parsed: unknown;
    try {
      parsed = JSON.parse(raw);
    } catch {
      throw new ConfigInvalidError(
        [{ path: "$", code: "invalid_json", message: "設定履歴ファイルの JSON 構文が壊れています。" }],
        "input",
      );
    }
    const candidate =
      typeof parsed === "object" &&
      parsed !== null &&
      "config" in parsed &&
      typeof (parsed as { config?: unknown }).config === "object"
        ? (parsed as { config: unknown }).config
        : parsed;

    return this.restoreConfigFromBackup(candidate, expectedVersion, opts);
  }

  async restoreConfigFromBackup(
    rawConfig: unknown,
    expectedVersion: string | null,
    opts: { ownerTokenSha256?: string | null; now?: Date } = {},
  ): Promise<{
    config: SystemConfigV2;
    version: string | null;
    quarantineKey: string | null;
    operationId: string;
  }> {
    const validated = validateSystemConfigV2(rawConfig, {
      ownerTokenSha256: opts.ownerTokenSha256,
      source: "input",
    });
    const current = await this.loadSystemConfig({ ownerTokenSha256: opts.ownerTokenSha256 });
    if (current.version !== expectedVersion) {
      throw new ConfigConflictError(expectedVersion, current.version);
    }
    const now = opts.now ?? new Date();
    const operationId = createConfigOperationId(now);
    let quarantineKey: string | null = null;
    let historyKey: string | null = null;

    if (current.state === "invalid") {
      quarantineKey = configQuarantineKey(operationId);
      await this.storage.put(
        quarantineKey,
        JSON.stringify({
          schemaVersion: 1,
          operationId,
          quarantinedAt: now.toISOString(),
          previousVersion: current.version,
          raw: current.rawText,
        }),
      );
    } else if (current.state === "v2" || current.state === "v1") {
      historyKey = configHistoryKey(operationId);
      await this.storage.put(
        historyKey,
        JSON.stringify({
          schemaVersion: 1,
          operationId,
          savedAt: now.toISOString(),
          previousVersion: current.version,
          config: current.state === "v2" ? current.configV2 : current.rawV1,
        }),
      );
    }

    const serialized = JSON.stringify(validated);
    let nextVersion: string | null = null;
    if (this.storage.putVersioned) {
      nextVersion = await this.storage.putVersioned(SYSTEM_CONFIG_KEY, serialized, expectedVersion);
      if (nextVersion === null) {
        if (historyKey && this.storage.delete) {
          try {
            await this.storage.delete(historyKey);
          } catch {
            // best effort
          }
        }
        const latest = await this.loadSystemConfig({ ownerTokenSha256: opts.ownerTokenSha256 });
        throw new ConfigConflictError(expectedVersion, latest.version);
      }
    } else {
      await this.storage.put(SYSTEM_CONFIG_KEY, serialized);
    }

    if (historyKey) {
      await this.pruneConfigHistoryBestEffort();
    }

    return { config: validated, version: nextVersion, quarantineKey, operationId };
  }

  async loadStatus(): Promise<SystemStatus> {
    const raw = await this.storage.get(SYSTEM_STATUS_KEY);
    if (raw === null) return { agents: {} };
    try {
      const parsed = JSON.parse(raw) as SystemStatus;
      if (typeof parsed !== "object" || parsed === null || typeof parsed.agents !== "object" || parsed.agents === null) {
        return { agents: {} };
      }
      return parsed;
    } catch {
      return { agents: {} };
    }
  }

  /**
   * Record a successful MCP contact for connection detection in the GUI.
   * Throttled: at most one status write per agent per minute, so steady
   * traffic costs ~zero extra R2 writes. Never throws — losing a heartbeat
   * must not fail the request that triggered it.
   */
  async recordSeen(agentId: string, now: Date = new Date()): Promise<void> {
    try {
      const status = await this.loadStatus();
      const prev = status.agents[agentId]?.lastSeenAt;
      if (prev && now.getTime() - Date.parse(prev) < 60_000) return;
      status.agents[agentId] = { lastSeenAt: now.toISOString() };
      await this.storage.put(SYSTEM_STATUS_KEY, JSON.stringify(status));
    } catch {
      // best effort only
    }
  }
}
