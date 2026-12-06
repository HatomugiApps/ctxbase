// Storage port: the only persistence interface the core depends on.
// Keys are object paths such as "spaces/shared.md" and "spaces/archive/shared-2026-12.md".

export interface StoragePort {
  get(key: string): Promise<string | null>;
  put(key: string, value: string): Promise<void>;
  /** Return all keys starting with prefix, sorted. */
  list(prefix: string): Promise<string[]>;
}

/** In-memory implementation for tests and local development. */
export class InMemoryStorage implements StoragePort {
  private readonly map = new Map<string, string>();

  async get(key: string): Promise<string | null> {
    return this.map.has(key) ? (this.map.get(key) as string) : null;
  }

  async put(key: string, value: string): Promise<void> {
    this.map.set(key, value);
  }

  async list(prefix: string): Promise<string[]> {
    return [...this.map.keys()].filter((k) => k.startsWith(prefix)).sort();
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
