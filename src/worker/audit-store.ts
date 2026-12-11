// Worker-side adapter for the `_system/audit.json` single ring buffer (spec §L).
//
// Invariants:
// - Updates `_system/audit.json` with CAS (`getVersioned` + `putVersioned`) and
//   short bounded retries (default 5).
// - NEVER fails or rolls back the triggering management operation if audit
//   persistence fails (CAS exhaustion, transient storage error, or corrupt buffer).
// - Always emits a secret-free structured Worker log entry in parallel.
// - Never overwrites or auto-deletes a corrupt `_system/audit.json`.

import {
  AUDIT_DIAGNOSTICS_SUMMARY_LIMIT,
  AUDIT_RING_BUFFER_LIMIT,
  SYSTEM_AUDIT_KEY,
  appendAuditEvent,
  buildAuditEvent,
  parseAuditRingBuffer,
  summarizeAuditRingBuffer,
  type AuditEvent,
  type AuditEventInput,
  type AuditSummary,
  type StoragePort,
} from "../core/index.js";
import { emitLog, type StructuredLogger } from "./http.js";

export interface AuditRecordResult {
  ok: boolean;
  event: AuditEvent;
  reason?: "cas_exhausted" | "corrupt_buffer" | "storage_error";
}

export class AuditStore {
  private readonly now: () => number;
  private readonly maxRetries: number;
  private readonly logger?: StructuredLogger;

  constructor(
    private readonly storage: StoragePort,
    opts: {
      now?: () => number;
      maxRetries?: number;
      logger?: StructuredLogger;
    } = {},
  ) {
    this.now = opts.now ?? (() => Date.now());
    this.maxRetries = Math.max(1, opts.maxRetries ?? 5);
    this.logger = opts.logger;
  }

  /**
   * Append a management audit event to `_system/audit.json` (200-item ring buffer)
   * using short CAS retries, and emit a matching structured Worker log.
   * Never throws and never rolls back the caller's operation.
   */
  async record(input: AuditEventInput): Promise<AuditRecordResult> {
    const event = buildAuditEvent(input, { now: () => new Date(this.now()) });

    emitLog(this.logger, {
      level: event.outcome === "failure" ? "warn" : "info",
      event: "audit_event",
      requestId: event.requestId ?? "",
      actor: event.actor,
      auditType: event.type,
      auditOutcome: event.outcome,
      ...(event.targetAgentId ? { targetAgentId: event.targetAgentId } : {}),
      ...(event.section ? { section: event.section } : {}),
      ...(event.operationId ? { operationId: event.operationId } : {}),
      ...(event.reportId ? { reportId: event.reportId } : {}),
      ...(event.action ? { action: event.action } : {}),
      ...(event.provider ? { provider: event.provider } : {}),
      ...(event.model ? { model: event.model } : {}),
      ...(event.keyKind ? { keyKind: event.keyKind } : {}),
      ...(event.count !== undefined ? { count: event.count } : {}),
      ...(event.errorCode ? { errorCode: event.errorCode } : {}),
    });

    try {
      for (let attempt = 0; attempt < this.maxRetries; attempt++) {
        const versioned = await this.storage.getVersioned(SYSTEM_AUDIT_KEY);
        const parsed = parseAuditRingBuffer(versioned?.value ?? null);
        if (parsed.status === "corrupt") {
          emitLog(this.logger, {
            level: "warn",
            event: "audit_write_skipped_corrupt",
            requestId: event.requestId ?? "",
            actor: event.actor,
            auditType: event.type,
            errorCode: "audit_corrupt",
          });
          return { ok: false, event, reason: "corrupt_buffer" };
        }
        const nextBuffer = appendAuditEvent(parsed.buffer, event, AUDIT_RING_BUFFER_LIMIT);
        const written = await this.storage.putVersioned(
          SYSTEM_AUDIT_KEY,
          JSON.stringify(nextBuffer),
          versioned?.version ?? null,
        );
        if (written !== null) {
          return { ok: true, event };
        }
      }
      emitLog(this.logger, {
        level: "warn",
        event: "audit_write_cas_exhausted",
        requestId: event.requestId ?? "",
        actor: event.actor,
        auditType: event.type,
        errorCode: "audit_cas_exhausted",
      });
      return { ok: false, event, reason: "cas_exhausted" };
    } catch {
      emitLog(this.logger, {
        level: "warn",
        event: "audit_write_failed",
        requestId: event.requestId ?? "",
        actor: event.actor,
        auditType: event.type,
        errorCode: "audit_storage_error",
      });
      return { ok: false, event, reason: "storage_error" };
    }
  }

  /**
   * Read the ring buffer and return a secret-free summary for diagnostics,
   * CLI `admin audit`, or the `/setup` summary card. Never throws.
   */
  async readSummary(opts: { limit?: number } = {}): Promise<AuditSummary> {
    const limit = opts.limit ?? AUDIT_DIAGNOSTICS_SUMMARY_LIMIT;
    try {
      const raw = await this.storage.get(SYSTEM_AUDIT_KEY);
      const parsed = parseAuditRingBuffer(raw);
      return summarizeAuditRingBuffer(parsed, { limit });
    } catch {
      return {
        status: "corrupt",
        storageKey: "_system/audit.json",
        maxEvents: AUDIT_RING_BUFFER_LIMIT,
        retainedCount: 0,
        totalRecorded: 0,
        droppedCount: 0,
        truncated: false,
        oldestEventAt: null,
        latestEventAt: null,
        recentEvents: [],
        coverageNote:
          "監査リングバッファ（_system/audit.json）の読み取りに失敗しました。ストレージ状態と Worker の構造化ログを確認してください。",
        error: "storage_unavailable",
      };
    }
  }
}
