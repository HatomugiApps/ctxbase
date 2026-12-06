// R2-backed StoragePort implementation.

import type { StoragePort } from "../core/index.js";

export class R2Storage implements StoragePort {
  constructor(private readonly bucket: R2Bucket) {}

  async get(key: string): Promise<string | null> {
    const obj = await this.bucket.get(key);
    return obj ? await obj.text() : null;
  }

  async put(key: string, value: string): Promise<void> {
    await this.bucket.put(key, value, {
      httpMetadata: { contentType: "text/markdown; charset=utf-8" },
    });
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
}
