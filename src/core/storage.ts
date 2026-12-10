// Storage port: the only persistence interface the core depends on.
// Keys are object paths such as "spaces/shared.md" and "spaces/archive/shared-2026-12.md".

import { validateSectionName } from "./acl.js";

export interface StoragePort {
  get(key: string): Promise<string | null>;
  put(key: string, value: string): Promise<void>;
  /** Remove an object if present (optional for minimal adapters). */
  delete?(key: string): Promise<void>;
  /** Return all keys starting with prefix, sorted. */
  list(prefix: string): Promise<string[]>;
  /** Optimistic-concurrency read: value plus an opaque version tag. */
  getVersioned?(key: string): Promise<{ value: string; version: string } | null>;
  /**
   * Write only if the current version equals `version` (null = the key must
   * not exist yet). Returns the new version tag, or null on conflict.
   */
  putVersioned?(key: string, value: string, version: string | null): Promise<string | null>;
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
export const SYSTEM_STATUS_KEY = "_system/status.json";
export const SYSTEM_PROPOSALS_PREFIX = "_system/proposals/";

const OPERATION_ID_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/;

export function configHistoryKey(operationId: string): string {
  if (!OPERATION_ID_RE.test(operationId) || operationId.includes("..")) {
    throw new Error(`Invalid config history operationId: ${operationId}`);
  }
  return `${SYSTEM_CONFIG_HISTORY_PREFIX}${operationId}.json`;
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

/** In-memory implementation for tests and local development. */
export class InMemoryStorage implements StoragePort {
  private readonly map = new Map<string, string>();
  private readonly versions = new Map<string, number>();

  async get(key: string): Promise<string | null> {
    return this.map.has(key) ? (this.map.get(key) as string) : null;
  }

  async put(key: string, value: string): Promise<void> {
    this.map.set(key, value);
    this.versions.set(key, (this.versions.get(key) ?? 0) + 1);
  }

  async delete(key: string): Promise<void> {
    this.map.delete(key);
    this.versions.delete(key);
  }

  async list(prefix: string): Promise<string[]> {
    return [...this.map.keys()].filter((k) => k.startsWith(prefix)).sort();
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

export function sectionKey(section: string): string {
  return `spaces/${section}.md`;
}

export function archiveKey(section: string, yearMonth: string): string {
  return `spaces/archive/${section}-${yearMonth}.md`;
}

export function archivePrefix(section: string): string {
  return `spaces/archive/${section}-`;
}
