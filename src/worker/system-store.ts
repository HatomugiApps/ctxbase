// Operator state in R2: `_system/config.json` (runtime configuration) and
// `_system/status.json` (per-agent lastSeenAt for connection detection).
//
// Both keys live outside `spaces/`; section names cannot contain `_` or `/`,
// so no MCP tool can ever address them. Writes to config use optimistic
// concurrency (etag) when the storage supports it, so two browser tabs in
// the setup GUI cannot silently overwrite each other.

import {
  SYSTEM_CONFIG_KEY,
  SYSTEM_STATUS_KEY,
  normalizeSystemConfig,
  type StoragePort,
  type SystemConfig,
} from "../core/index.js";

export interface SystemStatus {
  agents: Record<string, { lastSeenAt?: string }>;
}

export class SystemStore {
  constructor(private readonly storage: StoragePort) {}

  async loadSystemConfig(): Promise<{ config: SystemConfig; version: string | null } | null> {
    if (this.storage.getVersioned) {
      const v = await this.storage.getVersioned(SYSTEM_CONFIG_KEY);
      if (!v) return null;
      try {
        return { config: normalizeSystemConfig(JSON.parse(v.value)), version: v.version };
      } catch {
        return null;
      }
    }
    const raw = await this.storage.get(SYSTEM_CONFIG_KEY);
    if (raw === null) return null;
    try {
      return { config: normalizeSystemConfig(JSON.parse(raw)), version: null };
    } catch {
      return null;
    }
  }

  /** Save with a compare-and-swap on `knownVersion` when supplied (saving one
   *  R2 read on the common get->mutate->save path), or on the version read just
   *  before. Retries once on conflict; returns false if the write kept losing. */
  async saveSystemConfig(
    config: SystemConfig,
    knownVersion?: string | null,
  ): Promise<{ ok: boolean; version: string | null }> {
    const value = JSON.stringify(config);
    if (this.storage.putVersioned) {
      for (let attempt = 0; attempt < 2; attempt++) {
        const expectedVersion =
          attempt === 0 && knownVersion !== undefined
            ? knownVersion
            : (await this.loadSystemConfig())?.version ?? null;
        const next = await this.storage.putVersioned(SYSTEM_CONFIG_KEY, value, expectedVersion);
        if (next !== null) return { ok: true, version: next };
      }
      return { ok: false, version: null };
    }
    await this.storage.put(SYSTEM_CONFIG_KEY, value);
    return { ok: true, version: null };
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
