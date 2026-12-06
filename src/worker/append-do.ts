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
  CTXBASE_CONFIG: string;
}

export class SectionAppender {
  private readonly executor: StorageAppendExecutor;

  constructor(_state: DurableObjectState, env: AppendDoEnv) {
    let archive = DEFAULT_ARCHIVE;
    try {
      const config = JSON.parse(env.CTXBASE_CONFIG) as CtxbaseConfig;
      if (config.archive) archive = config.archive;
    } catch {
      // fall back to defaults; the main worker validates config separately
    }
    this.executor = new StorageAppendExecutor(new R2Storage(env.CTXBASE_R2), archive);
  }

  async fetch(request: Request): Promise<Response> {
    if (request.method !== "POST") {
      return new Response("method not allowed", { status: 405 });
    }
    const job = (await request.json()) as { section: string; entry: Entry };
    const result = await this.executor.append(job.section, job.entry);
    return Response.json(result);
  }
}
