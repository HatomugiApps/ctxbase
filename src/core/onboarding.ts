// Onboarding challenge state, verification code matching, fallback validation,
// readback confirmation rules, and connection state derivation (spec §3.G).
//
// Platform-independent (no Workers APIs). Stored at `_system/onboarding.json`.

import { canRead, isInbox, validateSectionName } from "./acl.js";
import { constantTimeEqual, sha256Hex } from "./auth.js";
import { isValidEntryId, isValidIsoUtcTimestamp, type Entry } from "./markdown.js";
import { SYSTEM_ONBOARDING_KEY, type StoragePort } from "./storage.js";
import { isValidAgentId } from "./system-config.js";
import {
  CtxbaseError,
  ONBOARDING_CHALLENGE_TTL_MS,
  ValidationError,
  type AgentConfig,
  type AgentConfigV2,
  type AgentConnectionState,
  type AgentStatusRecord,
} from "./types.js";

export type OnboardingWriteMethod = "code_match" | "visual_fallback";

export type OnboardingReadbackMethod =
  | "other_agent_read_context"
  | "other_agent_search"
  | "single_agent_manual_confirm"
  | "not_required_inbox";

export type OnboardingReadbackMode =
  | "not_required_inbox"
  | "other_agent"
  | "single_agent_manual";

export interface OnboardingChallengeState {
  schemaVersion: 1;
  challengeId: string;
  senderAgentId: string;
  targetSection: string;
  /** SHA-256 hex of normalized `ctxbase-check:<CODE>`. Plaintext code is never stored. */
  codeHash: string;
  createdAt: string;
  expiresAt: string;
  writeConfirmedAt?: string;
  writeEntryId?: string;
  writeMethod?: OnboardingWriteMethod;
  readbackConfirmedAt?: string;
  readbackAgentId?: string;
  readbackMethod?: OnboardingReadbackMethod;
}

export interface OnboardingFallbackCandidate {
  id: string;
  at: string;
  via: string;
  body: string;
  excerpt: string;
}

export class OnboardingError extends CtxbaseError {
  readonly httpStatus: number;
  constructor(code: string, message: string, httpStatus = 409) {
    super(code, message);
    this.httpStatus = httpStatus;
  }
}

const CODE_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
const CODE_LENGTH = 8;
const CODE_TAG_EXTRACT_RE = /\[?ctxbase-check:([A-Za-z0-9]{4,32})\]?/gi;
const RAW_CODE_RE = /^[A-Za-z0-9]{6,32}$/;
const SHA256_HEX_RE = /^[0-9a-f]{64}$/;
const CHALLENGE_ID_RE = /^chk_[A-Za-z0-9_-]{8,64}$/;

/**
 * Derive the 3-way connection state for an agent (spec §3.G):
 * - `verified`: this onboarding round-trip (or inbox write / visual fallback) succeeded
 * - `connected_unverified`: any authenticated contact exists, but not verified
 * - `not_connected`: no authenticated contact recorded
 *
 * `lastSeenAt` alone or historical entries NEVER promote an agent to `verified`.
 */
export function deriveConnectionState(
  status: Partial<AgentStatusRecord> | null | undefined,
): AgentConnectionState {
  if (!status) return "not_connected";
  if (typeof status.verifiedAt === "string" && status.verifiedAt.length > 0) {
    return "verified";
  }
  if (
    (typeof status.lastSeenAt === "string" && status.lastSeenAt.length > 0) ||
    (typeof status.lastInitializeAt === "string" && status.lastInitializeAt.length > 0) ||
    (typeof status.lastReadAt === "string" && status.lastReadAt.length > 0) ||
    (typeof status.lastWriteAt === "string" && status.lastWriteAt.length > 0)
  ) {
    return "connected_unverified";
  }
  return "not_connected";
}

export function generateOnboardingCode(): string {
  const bytes = new Uint8Array(CODE_LENGTH);
  crypto.getRandomValues(bytes);
  let out = "";
  for (let i = 0; i < CODE_LENGTH; i++) {
    out += CODE_ALPHABET[bytes[i]! % CODE_ALPHABET.length];
  }
  return out;
}

export function createChallengeId(): string {
  const bytes = new Uint8Array(12);
  crypto.getRandomValues(bytes);
  let hex = "";
  for (const b of bytes) hex += b.toString(16).padStart(2, "0");
  return `chk_${hex}`;
}

export function formatVerificationTag(code: string): string {
  return `[ctxbase-check:${code.trim().toUpperCase()}]`;
}

export async function hashVerificationCode(code: string): Promise<string> {
  const normalized = code.trim().toUpperCase().replace(/^\[?CTXBASE-CHECK:/i, "").replace(/\]$/, "");
  return sha256Hex(`ctxbase-check:${normalized}`);
}

/** Extract all `ctxbase-check:<TOKEN>` codes from arbitrary text. */
export function extractVerificationCodes(text: string): string[] {
  const out: string[] = [];
  const seen = new Set<string>();
  CODE_TAG_EXTRACT_RE.lastIndex = 0;
  let m: RegExpExecArray | null;
  while ((m = CODE_TAG_EXTRACT_RE.exec(text)) !== null) {
    const code = (m[1] ?? "").toUpperCase();
    if (code && !seen.has(code)) {
      seen.add(code);
      out.push(code);
    }
  }
  return out;
}

/**
 * True iff `text` contains a verification code whose SHA-256 matches `codeHash`.
 * When `allowBareCode` is true (used for MCP `search` queries), also accepts a
 * trimmed bare code token without the `ctxbase-check:` prefix.
 */
export async function textMatchesChallengeCode(
  text: string,
  codeHash: string,
  opts: { allowBareCode?: boolean } = {},
): Promise<boolean> {
  if (!text || !SHA256_HEX_RE.test(codeHash)) return false;
  const extracted = extractVerificationCodes(text);
  for (const code of extracted) {
    const h = await hashVerificationCode(code);
    if (constantTimeEqual(h, codeHash)) return true;
  }
  if (opts.allowBareCode) {
    const trimmed = text.trim();
    if (RAW_CODE_RE.test(trimmed)) {
      const h = await hashVerificationCode(trimmed);
      if (constantTimeEqual(h, codeHash)) return true;
    }
  }
  return false;
}

export function buildOnboardingPrompt(opts: {
  targetSection: string;
  verificationTag: string;
  templateText?: string;
}): string {
  const sectionLabel =
    opts.targetSection === "shared"
      ? "共有メモ（section: shared）"
      : opts.targetSection === "inbox"
        ? "一時預かり（section: inbox）"
        : `メモ欄「${opts.targetSection}」（section: ${opts.targetSection}）`;
  const body = (opts.templateText ?? "").trim();
  const baseInstruction = `確認コード ${opts.verificationTag} を省略せずそのまま remember に含めてください。`;
  if (body.length > 0) {
    return `ctxbase の ${sectionLabel} に次を覚えておいてください。\n${baseInstruction}\n\n${body}\n${opts.verificationTag}`;
  }
  return `ctxbase の ${sectionLabel} に接続確認の記録を1件残してください。\n${baseInstruction}\n\n接続確認メモ ${opts.verificationTag}`;
}

export async function createOnboardingChallenge(opts: {
  senderAgentId: string;
  targetSection: string;
  templateText?: string;
  now?: Date;
  ttlMs?: number;
}): Promise<{
  state: OnboardingChallengeState;
  verificationCode: string;
  verificationTag: string;
  promptText: string;
}> {
  if (!isValidAgentId(opts.senderAgentId)) {
    throw new ValidationError("送信元のAI識別名が不正です。");
  }
  validateSectionName(opts.targetSection);
  const now = opts.now ?? new Date();
  const ttlMs = opts.ttlMs ?? ONBOARDING_CHALLENGE_TTL_MS;
  const verificationCode = generateOnboardingCode();
  const verificationTag = formatVerificationTag(verificationCode);
  const codeHash = await hashVerificationCode(verificationCode);
  const state: OnboardingChallengeState = {
    schemaVersion: 1,
    challengeId: createChallengeId(),
    senderAgentId: opts.senderAgentId,
    targetSection: opts.targetSection,
    codeHash,
    createdAt: now.toISOString(),
    expiresAt: new Date(now.getTime() + ttlMs).toISOString(),
  };
  const promptText = buildOnboardingPrompt({
    targetSection: opts.targetSection,
    verificationTag,
    templateText: opts.templateText,
  });
  return { state, verificationCode, verificationTag, promptText };
}

export function isChallengeExpired(
  challenge: OnboardingChallengeState,
  nowMs: number = Date.now(),
): boolean {
  const exp = Date.parse(challenge.expiresAt);
  if (!Number.isFinite(exp)) return true;
  return nowMs > exp;
}

export function isValidChallengeState(v: unknown): v is OnboardingChallengeState {
  if (typeof v !== "object" || v === null || Array.isArray(v)) return false;
  const o = v as Record<string, unknown>;
  if (o.schemaVersion !== 1) return false;
  if (typeof o.challengeId !== "string" || !CHALLENGE_ID_RE.test(o.challengeId)) return false;
  if (!isValidAgentId(o.senderAgentId)) return false;
  if (typeof o.targetSection !== "string") return false;
  try {
    validateSectionName(o.targetSection);
  } catch {
    return false;
  }
  if (typeof o.codeHash !== "string" || !SHA256_HEX_RE.test(o.codeHash)) return false;
  if (typeof o.createdAt !== "string" || !isValidIsoUtcTimestamp(o.createdAt)) return false;
  if (typeof o.expiresAt !== "string" || !isValidIsoUtcTimestamp(o.expiresAt)) return false;
  if (o.writeConfirmedAt !== undefined && (typeof o.writeConfirmedAt !== "string" || !isValidIsoUtcTimestamp(o.writeConfirmedAt))) {
    return false;
  }
  if (o.writeEntryId !== undefined && (typeof o.writeEntryId !== "string" || !isValidEntryId(o.writeEntryId))) {
    return false;
  }
  if (o.writeMethod !== undefined && o.writeMethod !== "code_match" && o.writeMethod !== "visual_fallback") {
    return false;
  }
  if (o.readbackConfirmedAt !== undefined && (typeof o.readbackConfirmedAt !== "string" || !isValidIsoUtcTimestamp(o.readbackConfirmedAt))) {
    return false;
  }
  if (o.readbackAgentId !== undefined && !isValidAgentId(o.readbackAgentId)) return false;
  if (
    o.readbackMethod !== undefined &&
    o.readbackMethod !== "other_agent_read_context" &&
    o.readbackMethod !== "other_agent_search" &&
    o.readbackMethod !== "single_agent_manual_confirm" &&
    o.readbackMethod !== "not_required_inbox"
  ) {
    return false;
  }
  return true;
}

export function resolveReadbackMode(opts: {
  targetSection: string;
  senderAgentId: string;
  agents: ReadonlyArray<AgentConfig | AgentConfigV2>;
}): { mode: OnboardingReadbackMode; receiverAgentIds: string[] } {
  if (isInbox(opts.targetSection)) {
    return { mode: "not_required_inbox", receiverAgentIds: [] };
  }
  const receiverAgentIds = opts.agents
    .filter(
      (a) =>
        a.id !== opts.senderAgentId &&
        canRead({ id: a.id, role: "agent" }, a, opts.targetSection),
    )
    .map((a) => a.id);
  if (receiverAgentIds.length > 0) {
    return { mode: "other_agent", receiverAgentIds };
  }
  return { mode: "single_agent_manual", receiverAgentIds: [] };
}

/**
 * Evaluate entries in `challenge.targetSection` against the active challenge:
 * - Only entries created at/after `challenge.createdAt` (and before/at `expiresAt`
 *   if checking live or within the challenge window) with `entry.via === challenge.senderAgentId`
 *   and a valid v2 entry ID qualify.
 * - Entries containing the matching verification code produce `matchedEntry`.
 * - Entries without the code (e.g. when the AI omitted the tag) are returned as
 *   `fallbackCandidates` (newest first) for explicit 1-click visual confirmation.
 * - Older entries or entries from other agents are strictly excluded from both.
 */
export async function evaluateWriteCandidateEntries(opts: {
  challenge: OnboardingChallengeState;
  entries: readonly Entry[];
  nowMs?: number;
}): Promise<{
  matchedEntry: Entry | null;
  fallbackCandidates: OnboardingFallbackCandidate[];
}> {
  const createdMs = Date.parse(opts.challenge.createdAt);
  const expiresMs = Date.parse(opts.challenge.expiresAt);
  let matchedEntry: Entry | null = null;
  const fallbackCandidates: OnboardingFallbackCandidate[] = [];

  for (const entry of opts.entries) {
    if (!isValidEntryId(entry.id)) continue;
    if (entry.via !== opts.challenge.senderAgentId) continue;
    const entryMs = Date.parse(entry.at);
    if (!Number.isFinite(entryMs) || entryMs < createdMs) continue;
    if (Number.isFinite(expiresMs) && entryMs > expiresMs) continue;

    if (await textMatchesChallengeCode(entry.body, opts.challenge.codeHash)) {
      matchedEntry = entry;
    } else {
      fallbackCandidates.push({
        id: entry.id,
        at: entry.at,
        via: entry.via,
        body: entry.body.slice(0, 500),
        excerpt: entry.body.slice(0, 120),
      });
    }
  }

  fallbackCandidates.reverse();
  return { matchedEntry, fallbackCandidates: fallbackCandidates.slice(0, 5) };
}

/**
 * Strictly validate an entry chosen for 1-click visual fallback confirmation.
 * Refuses expired challenges, nonexistent entries, old entries before challenge
 * start, and entries authored by any agent other than `challenge.senderAgentId`.
 */
export function validateFallbackEntry(opts: {
  challenge: OnboardingChallengeState;
  entries: readonly Entry[];
  entryId: string;
  nowMs?: number;
}): Entry {
  const nowMs = opts.nowMs ?? Date.now();
  if (isChallengeExpired(opts.challenge, nowMs)) {
    throw new OnboardingError(
      "challenge_expired",
      "この確認文の有効期限が切れています。新しい確認文を作り直してからもう一度お試しください。",
      409,
    );
  }
  if (!isValidEntryId(opts.entryId)) {
    throw new ValidationError("確定対象の記録IDが不正です。");
  }
  const target = opts.entries.find((e) => e.id === opts.entryId);
  if (!target) {
    throw new OnboardingError(
      "onboarding_entry_not_found",
      "指定された記録が対象欄に見つかりません。最新の状態を読み直してください。",
      404,
    );
  }
  if (target.via !== opts.challenge.senderAgentId) {
    throw new OnboardingError(
      "onboarding_sender_mismatch",
      `この記録の出所（${target.via}）は確認対象のAI（${opts.challenge.senderAgentId}）と異なるため確定できません。`,
      400,
    );
  }
  const createdMs = Date.parse(opts.challenge.createdAt);
  const entryMs = Date.parse(target.at);
  if (!Number.isFinite(entryMs) || entryMs < createdMs) {
    throw new OnboardingError(
      "onboarding_entry_too_old",
      "確認を開始する前の古い記録では確定できません。今回の確認文で新しく届いた記録を選んでください。",
      400,
    );
  }
  return target;
}

export function canConfirmReadbackByReadContext(opts: {
  challenge: OnboardingChallengeState;
  readerAgentId: string;
  sectionsRead: readonly string[];
  nowMs?: number;
}): boolean {
  const nowMs = opts.nowMs ?? Date.now();
  if (isInbox(opts.challenge.targetSection)) return false;
  if (!opts.challenge.writeConfirmedAt) return false;
  if (opts.challenge.readbackConfirmedAt) return false;
  if (opts.readerAgentId === opts.challenge.senderAgentId) return false;
  if (isChallengeExpired(opts.challenge, nowMs)) return false;
  return opts.sectionsRead.includes(opts.challenge.targetSection);
}

export async function canConfirmReadbackBySearch(opts: {
  challenge: OnboardingChallengeState;
  readerAgentId: string;
  query: string;
  hitSections: readonly string[];
  hitEntryIds: readonly string[];
  nowMs?: number;
}): Promise<boolean> {
  const nowMs = opts.nowMs ?? Date.now();
  if (isInbox(opts.challenge.targetSection)) return false;
  if (!opts.challenge.writeConfirmedAt) return false;
  if (opts.challenge.readbackConfirmedAt) return false;
  if (opts.readerAgentId === opts.challenge.senderAgentId) return false;
  if (isChallengeExpired(opts.challenge, nowMs)) return false;

  const hitsTarget =
    opts.hitSections.includes(opts.challenge.targetSection) ||
    (opts.challenge.writeEntryId !== undefined &&
      opts.hitEntryIds.includes(opts.challenge.writeEntryId));
  if (!hitsTarget) return false;

  return textMatchesChallengeCode(opts.query, opts.challenge.codeHash, { allowBareCode: true });
}

export class OnboardingStore {
  constructor(private readonly storage: StoragePort) {}

  async load(): Promise<OnboardingChallengeState | null> {
    const raw = await this.storage.get(SYSTEM_ONBOARDING_KEY);
    if (raw === null) return null;
    try {
      const parsed: unknown = JSON.parse(raw);
      return isValidChallengeState(parsed) ? parsed : null;
    } catch {
      return null;
    }
  }

  async save(state: OnboardingChallengeState): Promise<void> {
    if (!isValidChallengeState(state)) {
      throw new ValidationError("オンボーディング確認状態の形式が不正です。");
    }
    await this.storage.put(SYSTEM_ONBOARDING_KEY, JSON.stringify(state));
  }

  /**
   * Optimistic CAS update of `_system/onboarding.json` with short retries so
   * concurrent MCP write/readback events never overwrite each other.
   */
  async update(
    mutator: (current: OnboardingChallengeState | null) => OnboardingChallengeState | null | Promise<OnboardingChallengeState | null>,
    maxRetries = 4,
  ): Promise<OnboardingChallengeState | null> {
    for (let attempt = 0; attempt < maxRetries; attempt++) {
      const versioned = await this.storage.getVersioned(SYSTEM_ONBOARDING_KEY);
      let current: OnboardingChallengeState | null = null;
      if (versioned !== null) {
        try {
          const parsed: unknown = JSON.parse(versioned.value);
          if (isValidChallengeState(parsed)) current = parsed;
        } catch {
          current = null;
        }
      }
      const next = await mutator(current);
      if (next === null) return current;
      if (current && JSON.stringify(next) === JSON.stringify(current)) {
        return current;
      }
      const written = await this.storage.putVersioned(
        SYSTEM_ONBOARDING_KEY,
        JSON.stringify(next),
        versioned?.version ?? null,
      );
      if (written !== null) return next;
    }
    return this.load();
  }
}
