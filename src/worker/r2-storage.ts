// R2-backed StoragePort implementation.

import type { StorageObjectSummary, StoragePort } from "../core/index.js";

function contentTypeForKey(key: string): string {
  return key.endsWith(".json")
    ? "application/json; charset=utf-8"
    : "text/markdown; charset=utf-8";
}

export class R2Storage implements StoragePort {
  constructor(private readonly bucket: R2Bucket) {}

  async get(key: string): Promise<string | null> {
    const obj = await this.bucket.get(key);
    return obj ? await obj.text() : null;
  }

  async put(key: string, value: string): Promise<void> {
    await this.bucket.put(key, value, {
      httpMetadata: {
        contentType: contentTypeForKey(key),
      },
    });
  }

  async delete(key: string): Promise<void> {
    await this.bucket.delete(key);
  }

  async list(prefix: string): Promise<string[]> {
    const keys: string[] = [];
    let cursor: string | undefined = undefined;
    for (;;) {
      const page: R2Objects = await this.bucket.list({ prefix, cursor });
      for (const obj of page.objects) keys.push(obj.key);
      if (!page.truncated) break;
      cursor = page.cursor;
    }
    return keys.sort();
  }

  async listDetailed(prefix: string): Promise<StorageObjectSummary[]> {
    const items: StorageObjectSummary[] = [];
    let cursor: string | undefined = undefined;
    for (;;) {
      const page: R2Objects = await this.bucket.list({ prefix, cursor });
      for (const obj of page.objects) {
        items.push({
          key: obj.key,
          size: obj.size,
          etag: obj.etag,
          uploaded: obj.uploaded ? obj.uploaded.toISOString() : undefined,
        });
      }
      if (!page.truncated) break;
      cursor = page.cursor;
    }
    return items.sort((a, b) => (a.key < b.key ? -1 : a.key > b.key ? 1 : 0));
  }

  async getVersioned(key: string): Promise<{ value: string; version: string } | null> {
    const obj = await this.bucket.get(key);
    if (!obj) return null;
    return { value: await obj.text(), version: obj.etag };
  }

  async putVersioned(key: string, value: string, version: string | null): Promise<string | null> {
    const onlyIf: R2Conditional =
      version === null ? { etagDoesNotMatch: "*" } : { etagMatches: version };
    const obj = await this.bucket.put(key, value, {
      onlyIf,
      httpMetadata: { contentType: contentTypeForKey(key) },
    });
    return obj ? obj.etag : null;
  }
}
