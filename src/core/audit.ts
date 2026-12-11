// Secret-free management audit ring buffer (spec §L).
//
// Design invariants:
// - Single R2 object `_system/audit.json` holding at most 200 recent management
//   events (no per-day or per-event R2 files; long-term retention is out of scope for P0).
// - Strictly allowlisted metadata fields only. Memory bodies, headers, rules,
//   blocklist phrases, owner/agent/OAuth tokens, SHA-256 hashes, Worker Secrets,
//   LLM API keys, and raw upstream API errors MUST NEVER be stored.
// - Never confuses "no record in the ring buffer" with "nothing happened":
//   events older than 200 entries are dropped from the head, and legacy
//   environments have unrecorded periods before `_system/audit.json` existed.

import { isValidSectionName } from "./acl.js";
import { hasDisallowedControlChars } from "./markdown.js";
import { isValidAgentId } from "./system-config.js";

export const AUDIT_SCHEMA_VERSION = 1 as const;
export const AUDIT_RING_BUFFER_LIMIT = 200;
export const AUDIT_DIAGNOSTICS_SUMMARY_LIMIT = 20;
export const AUDIT_UI_SUMMARY_LIMIT = 10;

export const AUDIT_EVENT_TYPES = [
  "config_update",
  "agent_add",
  "agent_remove",
  "agent_revoke",
  "agent_token_issue",
  "header_update",
  "proposal_generate",
  "proposal_save",
  "proposal_approve",
  "proposal_reject",
  "proposal_recover",
  "migration_apply",
  "config_recover",
  "transaction_recover",
  "restore",
  "session_revoke_all",
] as const;

export type AuditEventType = (typeof AUDIT_EVENT_TYPES)[number];
export type AuditOutcome = "success" | "failure";
export type AuditActor = "owner" | "system";
export type AuditAuthMethod = "bearer" | "cookie";

const AUDIT_EVENT_TYPE_SET = new Set<string>(AUDIT_EVENT_TYPES);

export interface AuditEvent {
  id: string;
  at: string;
  type: AuditEventType;
  outcome: AuditOutcome;
  actor: AuditActor;
  authMethod?: AuditAuthMethod;
  requestId?: string;
  targetAgentId?: string;
  section?: string;
  operationId?: string;
  reportId?: string;
  proposalId?: string;
  action?: string;
  provider?: string;
  model?: string;
  keyKind?: string;
  count?: number;
  errorCode?: string;
}

export interface AuditEventInput {
  id?: string;
  at?: string | Date;
  type: AuditEventType;
  outcome: AuditOutcome;
  actor?: AuditActor;
  authMethod?: AuditAuthMethod;
  requestId?: string;
  targetAgentId?: string;
  section?: string;
  operationId?: string;
  reportId?: string;
  proposalId?: string;
  action?: string;
  provider?: string;
  model?: string;
  keyKind?: string;
  count?: number;
  errorCode?: string;
}

export interface AuditRingBuffer {
  schemaVersion: typeof AUDIT_SCHEMA_VERSION;
  maxEvents: number;
  totalRecorded: number;
  droppedCount: number;
  updatedAt: string | null;
  events: AuditEvent[];
}

export type ParsedAuditRingBuffer =
  | { status: "absent"; buffer: AuditRingBuffer }
  | { status: "present"; buffer: AuditRingBuffer }
  | { status: "corrupt"; error: string };

export interface AuditSummary {
  status: "present" | "absent" | "corrupt";
  storageKey: "_system/audit.json";
  maxEvents: number;
  retainedCount: number;
  totalRecorded: number;
  droppedCount: number;
  truncated: boolean;
  oldestEventAt: string | null;
  latestEventAt: string | null;
  recentEvents: AuditEvent[];
  coverageNote: string;
  error?: string;
}

const SAFE_ID_RE = /^[A-Za-z0-9._:-]{1,128}$/;
const SAFE_CODE_RE = /^[a-z0-9][a-z0-9_.-]{0,63}$/;
const SAFE_SHORT_TOKEN_RE = /^[A-Za-z0-9][A-Za-z0-9._:/-]{0,63}$/;
const SHA256_HEX_RE = /\b[0-9a-f]{64}\b/i;
const SENSITIVE_VALUE_RE =
  /(?:ctx[ob]_[A-Za-z0-9_-]{6,}|ctx[ars]2\.[A-Za-z0-9._-]{6,}|(?:^|[^A-Za-z0-9])sk-[A-Za-z0-9_-]{8,}|AIza[0-9A-Za-z_-]{10,}|Bearer\s+\S+|gh[pousr]_[A-Za-z0-9]{10,}|xox[baprs]-[A-Za-z0-9-]{8,}|eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,})/i;

export function containsSensitiveAuditPattern(value: string): boolean {
  if (!value) return false;
  if (hasDisallowedControlChars(value)) return true;
  if (SENSITIVE_VALUE_RE.test(value)) return true;
  if (SHA256_HEX_RE.test(value)) return true;
  return false;
}

function sanitizeIdentifier(value: unknown, maxLen = 128): string | undefined {
  if (typeof value !== "string") return undefined;
  const trimmed = value.trim();
  if (!trimmed || trimmed.length > maxLen) return undefined;
  if (!SAFE_ID_RE.test(trimmed)) return undefined;
  if (containsSensitiveAuditPattern(trimmed)) return undefined;
  return trimmed;
}

function sanitizeCode(value: unknown): string | undefined {
  if (typeof value !== "string") return undefined;
  const trimmed = value.trim().toLowerCase();
  if (!trimmed || !SAFE_CODE_RE.test(trimmed)) return undefined;
  if (containsSensitiveAuditPattern(trimmed)) return undefined;
  return trimmed;
}

function sanitizeShortMeta(value: unknown): string | undefined {
  if (typeof value !== "string") return undefined;
  const trimmed = value.trim();
  if (!trimmed || !SAFE_SHORT_TOKEN_RE.test(trimmed)) return undefined;
  if (containsSensitiveAuditPattern(trimmed)) return undefined;
  return trimmed;
}

function sanitizeIsoTimestamp(value: string | Date | undefined, fallbackNow: () => Date): string {
  if (value instanceof Date) {
    return Number.isFinite(value.getTime()) ? value.toISOString() : fallbackNow().toISOString();
  }
  if (typeof value === "string" && value.trim()) {
    const ms = Date.parse(value.trim());
    if (Number.isFinite(ms)) return new Date(ms).toISOString();
  }
  return fallbackNow().toISOString();
}

export function emptyAuditRingBuffer(maxEvents = AUDIT_RING_BUFFER_LIMIT): AuditRingBuffer {
  return {
    schemaVersion: AUDIT_SCHEMA_VERSION,
    maxEvents,
    totalRecorded: 0,
    droppedCount: 0,
    updatedAt: null,
    events: [],
  };
}

/**
 * Construct a strictly sanitized AuditEvent containing ONLY allowlisted,
 * secret-free metadata. Unknown fields, memory text, secrets, tokens, hashes,
 * and raw error strings are stripped or dropped.
 */
export function buildAuditEvent(
  input: AuditEventInput,
  opts: { now?: () => Date; idFactory?: () => string } = {},
): AuditEvent {
  const nowFn = opts.now ?? (() => new Date());
  const idFactory = opts.idFactory ?? (() => crypto.randomUUID());
  const id = sanitizeIdentifier(input.id, 128) ?? idFactory();
  const at = sanitizeIsoTimestamp(input.at, nowFn);
  const type: AuditEventType = AUDIT_EVENT_TYPE_SET.has(input.type) ? input.type : "config_update";
  const outcome: AuditOutcome = input.outcome === "failure" ? "failure" : "success";
  const actor: AuditActor = input.actor === "system" ? "system" : "owner";

  const event: AuditEvent = { id, at, type, outcome, actor };

  if (input.authMethod === "bearer" || input.authMethod === "cookie") {
    event.authMethod = input.authMethod;
  }
  const requestId = sanitizeIdentifier(input.requestId, 128);
  if (requestId) event.requestId = requestId;

  if (typeof input.targetAgentId === "string" && isValidAgentId(input.targetAgentId)) {
    event.targetAgentId = input.targetAgentId;
  }
  if (typeof input.section === "string" && isValidSectionName(input.section)) {
    event.section = input.section;
  }

  const operationId = sanitizeIdentifier(input.operationId, 128);
  if (operationId) event.operationId = operationId;

  const reportId = sanitizeIdentifier(input.reportId, 128);
  if (reportId) event.reportId = reportId;

  const proposalId = sanitizeIdentifier(input.proposalId, 128);
  if (proposalId) event.proposalId = proposalId;

  const action = sanitizeCode(input.action);
  if (action) event.action = action;

  const provider = sanitizeShortMeta(input.provider);
  if (provider) event.provider = provider;

  const model = sanitizeShortMeta(input.model);
  if (model) event.model = model;

  const keyKind = sanitizeCode(input.keyKind);
  if (keyKind) event.keyKind = keyKind;

  if (typeof input.count === "number" && Number.isSafeInteger(input.count) && input.count >= 0) {
    event.count = input.count;
  }

  if (outcome === "failure") {
    const errorCode = sanitizeCode(input.errorCode) ?? "operation_failed";
    event.errorCode = errorCode;
  }

  return event;
}

function normalizeStoredAuditEvent(raw: unknown): AuditEvent | null {
  if (typeof raw !== "object" || raw === null || Array.isArray(raw)) return null;
  const rec = raw as Record<string, unknown>;
  const rawType = typeof rec.type === "string" ? rec.type : "";
  // Accept legacy placeholder test records (e.g. `config_save`) gracefully by mapping to config_update.
  const mappedType: AuditEventType | null = AUDIT_EVENT_TYPE_SET.has(rawType)
    ? (rawType as AuditEventType)
    : rawType === "config_save"
      ? "config_update"
      : null;
  if (!mappedType) return null;

  const outcome: AuditOutcome = rec.outcome === "failure" ? "failure" : "success";
  const actor: AuditActor = rec.actor === "system" ? "system" : "owner";
  const at =
    typeof rec.at === "string" && Number.isFinite(Date.parse(rec.at))
      ? new Date(Date.parse(rec.at)).toISOString()
      : "1970-01-01T00:00:00.000Z";
  const id = sanitizeIdentifier(rec.id, 128) ?? `legacy_${at}`;

  return buildAuditEvent(
    {
      id,
      at,
      type: mappedType,
      outcome,
      actor,
      authMethod: rec.authMethod === "bearer" || rec.authMethod === "cookie" ? rec.authMethod : undefined,
      requestId: typeof rec.requestId === "string" ? rec.requestId : undefined,
      targetAgentId: typeof rec.targetAgentId === "string" ? rec.targetAgentId : undefined,
      section: typeof rec.section === "string" ? rec.section : undefined,
      operationId: typeof rec.operationId === "string" ? rec.operationId : undefined,
      reportId: typeof rec.reportId === "string" ? rec.reportId : undefined,
      proposalId: typeof rec.proposalId === "string" ? rec.proposalId : undefined,
      action: typeof rec.action === "string" ? rec.action : undefined,
      provider: typeof rec.provider === "string" ? rec.provider : undefined,
      model: typeof rec.model === "string" ? rec.model : undefined,
      keyKind: typeof rec.keyKind === "string" ? rec.keyKind : undefined,
      count: typeof rec.count === "number" ? rec.count : undefined,
      errorCode: typeof rec.errorCode === "string" ? rec.errorCode : undefined,
    },
    { now: () => new Date(at), idFactory: () => id },
  );
}

/**
 * Parse `_system/audit.json` safely without throwing.
 * Corrupt JSON, control characters, or invalid root structure return `status: "corrupt"`.
 */
export function parseAuditRingBuffer(raw: string | null): ParsedAuditRingBuffer {
  if (raw === null) {
    return { status: "absent", buffer: emptyAuditRingBuffer() };
  }
  if (hasDisallowedControlChars(raw)) {
    return { status: "corrupt", error: "監査リングバッファに許可されない制御文字が含まれています。" };
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    return { status: "corrupt", error: "監査リングバッファ（_system/audit.json）の JSON 構文が壊れています。" };
  }
  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
    return { status: "corrupt", error: "監査リングバッファ（_system/audit.json）の形式が不正です。" };
  }
  const obj = parsed as Record<string, unknown>;
  if (obj.schemaVersion !== AUDIT_SCHEMA_VERSION || !Array.isArray(obj.events)) {
    return { status: "corrupt", error: "監査リングバッファ（_system/audit.json）のスキーマが不正です。" };
  }

  const maxEvents =
    typeof obj.maxEvents === "number" &&
    Number.isSafeInteger(obj.maxEvents) &&
    obj.maxEvents > 0 &&
    obj.maxEvents <= AUDIT_RING_BUFFER_LIMIT
      ? obj.maxEvents
      : AUDIT_RING_BUFFER_LIMIT;

  const events: AuditEvent[] = [];
  for (const item of obj.events) {
    const normalized = normalizeStoredAuditEvent(item);
    if (normalized) events.push(normalized);
  }
  const overflow = Math.max(0, events.length - maxEvents);
  const trimmed = overflow > 0 ? events.slice(overflow) : events;

  const droppedCount =
    typeof obj.droppedCount === "number" && Number.isSafeInteger(obj.droppedCount) && obj.droppedCount >= 0
      ? obj.droppedCount + overflow
      : overflow;
  const totalRecorded =
    typeof obj.totalRecorded === "number" &&
    Number.isSafeInteger(obj.totalRecorded) &&
    obj.totalRecorded >= trimmed.length + droppedCount
      ? obj.totalRecorded
      : trimmed.length + droppedCount;
  const updatedAt =
    typeof obj.updatedAt === "string" && Number.isFinite(Date.parse(obj.updatedAt))
      ? new Date(Date.parse(obj.updatedAt)).toISOString()
      : trimmed.length > 0
        ? trimmed[trimmed.length - 1]!.at
        : null;

  return {
    status: "present",
    buffer: {
      schemaVersion: AUDIT_SCHEMA_VERSION,
      maxEvents,
      totalRecorded,
      droppedCount,
      updatedAt,
      events: trimmed,
    },
  };
}

/**
 * Append a sanitized event to the ring buffer, dropping the oldest events once
 * the count exceeds `maxEvents` (default 200).
 */
export function appendAuditEvent(
  current: AuditRingBuffer,
  event: AuditEvent,
  maxEvents = AUDIT_RING_BUFFER_LIMIT,
): AuditRingBuffer {
  const cap = Math.max(1, Math.min(maxEvents, AUDIT_RING_BUFFER_LIMIT));
  const combined = [...current.events, event];
  const overflow = Math.max(0, combined.length - cap);
  const kept = overflow > 0 ? combined.slice(overflow) : combined;
  return {
    schemaVersion: AUDIT_SCHEMA_VERSION,
    maxEvents: cap,
    totalRecorded: current.totalRecorded + 1,
    droppedCount: current.droppedCount + overflow,
    updatedAt: event.at,
    events: kept,
  };
}

/**
 * Produce a secret-free summary for diagnostics, CLI `admin audit`, and `/setup`.
 * Explicitly distinguishes "absent / legacy unrecorded period" and "truncated > 200"
 * from "nothing happened".
 */
export function summarizeAuditRingBuffer(
  parsed: ParsedAuditRingBuffer,
  opts: { limit?: number } = {},
): AuditSummary {
  const limit = Math.max(
    1,
    Math.min(opts.limit ?? AUDIT_DIAGNOSTICS_SUMMARY_LIMIT, AUDIT_RING_BUFFER_LIMIT),
  );

  if (parsed.status === "corrupt") {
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
        "監査リングバッファ（_system/audit.json）が破損しているため読み取れません。自動削除は行っていません。バックアップを取得し、Worker の構造化ログとあわせて確認してください。",
      error: parsed.error,
    };
  }

  if (parsed.status === "absent") {
    return {
      status: "absent",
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
        "監査リングバッファ（_system/audit.json）はまだありません。旧環境からの移行直後や未記録期間では「記録がない」ことは「何も起きていない」ことを意味しません（保持上限: 直近200件）。",
    };
  }

  const buf = parsed.buffer;
  const recentEvents = buf.events.slice(-limit).reverse();
  const oldestEventAt = buf.events.length > 0 ? buf.events[0]!.at : null;
  const latestEventAt = buf.events.length > 0 ? buf.events[buf.events.length - 1]!.at : null;
  const truncated = buf.droppedCount > 0;

  const coverageNote = truncated
    ? `直近 ${buf.maxEvents} 件のみ保持しています（${buf.droppedCount} 件は古い順に押し出済み）。200件より前や旧環境の未記録期間は残らないため、「記録がない」ことは「何も起きていない」ことを意味しません。`
    : `直近 ${buf.maxEvents} 件の単一リングバッファに保持しています（現在 ${buf.events.length} 件）。200件より前や旧環境の未記録期間は残らないため、「記録がない」ことは「何も起きていない」ことを意味しません。`;

  return {
    status: "present",
    storageKey: "_system/audit.json",
    maxEvents: buf.maxEvents,
    retainedCount: buf.events.length,
    totalRecorded: buf.totalRecorded,
    droppedCount: buf.droppedCount,
    truncated,
    oldestEventAt,
    latestEventAt,
    recentEvents,
    coverageNote,
  };
}
