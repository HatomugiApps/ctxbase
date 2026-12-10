// Durable Object that serializes all section mutations per section.
//
// The spec requires per-section serialization across Worker isolates for
// appends, owner header updates, proposal save/approve/reject, and transaction
// journal recovery (spec §3.C). Even though a Durable Object is single-threaded,
// requests can interleave while awaiting non-storage I/O (R2), so the in-memory
// KeyedMutex is preserved on every operation.
//
// Migration (v1 -> v2) intentionally does NOT use this DO's transaction journal;
// migration uses single-file putVersioned (CAS) directly (spec §4.1).

import {
  ConflictError,
  DEFAULT_ARCHIVE,
  DataFormatError,
  KeyedMutex,
  MigrationRequiredError,
  NotFoundError,
  ProposalSnapshotError,
  ProposalStaleError,
  ReservedStructureError,
  StorageAppendExecutor,
  StorageUnavailableError,
  TransactionConflictError,
  TransactionInvalidError,
  ValidationError,
  type CtxbaseConfig,
  type Entry,
  type PromotionProposal,
  type ProposalRecoveryAction,
} from "../core/index.js";
import { R2Storage } from "./r2-storage.js";

export interface AppendDoEnv {
  CTXBASE_R2: R2Bucket;
  /** Legacy fallback for archive settings, used only when an append job
   *  does not carry its own (v0.2 workers always send them). */
  CTXBASE_CONFIG?: string;
}

type AppendDoJob =
  | {
      op?: "append";
      section: string;
      entry: Entry;
      archive?: typeof DEFAULT_ARCHIVE;
    }
  | {
      op: "updateHeader";
      section: string;
      header: string;
      expectedHeaderSha256?: string;
      coveredEntryIds?: string[];
    }
  | {
      op: "saveProposal";
      section: string;
      proposal: PromotionProposal;
      expectedHeaderSha256?: string;
      expectedSnapshotId?: string;
      nowMs?: number;
    }
  | {
      op: "approveProposal";
      section: string;
      proposalId: string;
      header?: string;
    }
  | {
      op: "rejectProposal";
      section: string;
      proposalId?: string;
    }
  | {
      op: "recoverProposal";
      section: string;
      action: ProposalRecoveryAction;
    }
  | {
      op: "recover";
      section: string;
    }
  | {
      op: "ping";
      section?: string;
    };

function mapDoError(err: unknown): Response | null {
  if (err instanceof NotFoundError) {
    return Response.json({ error: "not_found", message: err.message }, { status: 404 });
  }
  if (err instanceof ProposalSnapshotError) {
    return Response.json({ error: err.code, message: err.message }, { status: 409 });
  }
  if (err instanceof ProposalStaleError) {
    return Response.json({ error: "proposal_stale", message: err.message }, { status: 409 });
  }
  if (err instanceof ConflictError) {
    return Response.json({ error: "conflict", message: err.message }, { status: 409 });
  }
  if (err instanceof MigrationRequiredError) {
    return Response.json(
      { error: "migration_required", message: err.message, section: err.section, key: err.key },
      { status: 409 },
    );
  }
  if (err instanceof ReservedStructureError) {
    return Response.json(
      { error: "reserved_memory_structure", reason: err.reason, message: err.message },
      { status: 400 },
    );
  }
  if (err instanceof ValidationError) {
    return Response.json({ error: "invalid_argument", message: err.message }, { status: 400 });
  }
  if (err instanceof DataFormatError) {
    return Response.json(
      {
        error: "data_format_invalid",
        message: err.message,
        key: err.key,
        section: err.section,
        line: err.line,
        reason: err.reason,
        repairHint: err.repairHint,
      },
      { status: 422 },
    );
  }
  if (err instanceof TransactionConflictError) {
    return Response.json(
      {
        error: "transaction_conflict",
        message: err.message,
        section: err.section,
        operationId: err.operationId,
        conflictKey: err.conflictKey,
        reason: err.reason,
      },
      { status: 409 },
    );
  }
  if (err instanceof TransactionInvalidError) {
    return Response.json(
      {
        error: "transaction_invalid",
        message: err.message,
        section: err.section,
        key: err.key,
        reason: err.reason,
      },
      { status: 503 },
    );
  }
  if (err instanceof StorageUnavailableError) {
    return Response.json(
      {
        error: "storage_unavailable",
        message: err.message,
        hasPendingJournal: err.hasPendingJournal,
        section: err.section,
        operationId: err.operationId,
      },
      { status: 503 },
    );
  }
  return null;
}

export class SectionAppender {
  private readonly storage: R2Storage;
  private readonly fallbackArchive: typeof DEFAULT_ARCHIVE;
  /** Shared across concurrent fetch() calls within this DO instance so R2
   *  read-modify-write cycles (append, header update, proposal lifecycle,
   *  and journal recovery) never interleave. */
  private readonly mutex = new KeyedMutex();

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
    const job = (await request.json()) as AppendDoJob;
    try {
      if (job.op === "ping") {
        if (job.section) {
          const executor = new StorageAppendExecutor(this.storage, this.fallbackArchive, this.mutex);
          return Response.json(await executor.ping(job.section));
        }
        return Response.json({ ok: true });
      }
      if (job.op === "recover") {
        const executor = new StorageAppendExecutor(this.storage, this.fallbackArchive, this.mutex);
        return Response.json(await executor.recover(job.section));
      }
      if (job.op === "updateHeader") {
        const executor = new StorageAppendExecutor(this.storage, this.fallbackArchive, this.mutex);
        const result = await executor.updateHeader(job.section, job.header, {
          expectedHeaderSha256: job.expectedHeaderSha256,
          coveredEntryIds: job.coveredEntryIds,
        });
        return Response.json(result);
      }
      if (job.op === "saveProposal") {
        const executor = new StorageAppendExecutor(this.storage, this.fallbackArchive, this.mutex);
        const saved = await executor.saveProposal(job.section, job.proposal, {
          expectedHeaderSha256: job.expectedHeaderSha256,
          expectedSnapshotId: job.expectedSnapshotId,
          nowMs: job.nowMs,
        });
        return Response.json(saved);
      }
      if (job.op === "approveProposal") {
        const executor = new StorageAppendExecutor(this.storage, this.fallbackArchive, this.mutex);
        const result = await executor.approveProposal(job.section, job.proposalId, job.header);
        return Response.json(result);
      }
      if (job.op === "rejectProposal") {
        const executor = new StorageAppendExecutor(this.storage, this.fallbackArchive, this.mutex);
        const result = await executor.rejectProposal(job.section, job.proposalId);
        return Response.json(result);
      }
      if (job.op === "recoverProposal") {
        const executor = new StorageAppendExecutor(this.storage, this.fallbackArchive, this.mutex);
        const result = await executor.recoverProposal(job.section, job.action);
        return Response.json(result);
      }
      // Default op: "append". Archive settings are operator-editable at runtime,
      // so the calling worker sends its current values with every job.
      const executor = new StorageAppendExecutor(
        this.storage,
        job.archive ?? this.fallbackArchive,
        this.mutex,
      );
      const result = await executor.append(job.section, job.entry);
      return Response.json(result);
    } catch (err) {
      const mapped = mapDoError(err);
      if (mapped) return mapped;
      throw err;
    }
  }
}
