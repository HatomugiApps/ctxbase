// Durable Object that serializes appends per section.
//
// The spec requires append atomicity ("同時 remember で追記が消失しない").
// A Durable Object is single-threaded per object id, so routing every append
// for a section through the DO named after that section serializes the
// read-modify-write cycle across all Worker isolates. The mutation itself
// uses the same core logic (StorageAppendExecutor) as the in-process path,
// so policy behavior cannot diverge between paths.

import {
  DEFAULT_ARCHIVE,
  StorageAppendExecutor,
  type CtxbaseConfig,
  type Entry,
} from "../core/index.js";
import { R2Storage } from "./r2-storage.js";

export interface AppendDoEnv {
  CTXBASE_R2: R2Bucket;
  /** Legacy fallback for archive settings, used only when an append job
   *  does not carry its own (v0.2 workers always send them). */
  CTXBASE_CONFIG?: string;
}

export class SectionAppender {
  private readonly storage: R2Storage;
  private readonly fallbackArchive: typeof DEFAULT_ARCHIVE;

  constructor(_state: DurableObjectState, env: AppendDoEnv) {
    let archive = DEFAULT_ARCHIVE;
    try {
      if (env.CTXBASE_CONFIG) {
        const config = JSON.parse(env.CTXBASE_CONFIG) as CtxbaseConfig;
        if (config.archive) archive = config.archive;
      }
    } catch {
      // fall back to defaults; the main worker validates config separately
    }
    this.storage = new R2Storage(env.CTXBASE_R2);
    this.fallbackArchive = archive;
  }

  async fetch(request: Request): Promise<Response> {
    if (request.method !== "POST") {
      return new Response("method not allowed", { status: 405 });
    }
    const job = (await request.json()) as {
      section: string;
      entry: Entry;
      archive?: typeof DEFAULT_ARCHIVE;
    };
    // Archive settings are operator-editable at runtime (v0.2); the calling
    // worker sends its current values with every job so this DO never acts
    // on a stale copy captured at construction time.
    const executor = new StorageAppendExecutor(this.storage, job.archive ?? this.fallbackArchive);
    const result = await executor.append(job.section, job.entry);
    return Response.json(result);
  }
}
