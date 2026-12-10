// MemoryService: the three MCP operations (read_context / remember / search)
// plus the owner export, implemented purely against StoragePort.

import { assertWritable, isValidSectionName, readableSections, validateSectionName } from "./acl.js";
import { sha256Hex } from "./auth.js";
import { Blocklist } from "./blocklist.js";
import {
  DataFormatError,
  byteLength,
  createEntryId,
  escapeReservedTagsForModel,
  formatEntryForDisplay,
  isValidEntryId,
  normalizeTextInput,
  parseFile,
  validateEntryBody,
  validateHeaderText,
  type Entry,
  type FormatVersion,
} from "./markdown.js";
import {
  computeEntriesSha256,
  isValidProposalSnapshot,
  isValidStoredProposal,
  isV2Proposal,
  validateProposedHeader,
  type PromotionProposal,
} from "./promotion.js";
import { DEFAULT_RULES, MANDATORY_RULES, MEMORY_CLOSE_TAG, MEMORY_OPEN_TAG, identityDeclaration } from "./rules.js";
import {
  createSectionTransactionJournal,
  executeSectionTransaction,
  prepareAppendTransaction,
  prepareHeaderTransaction,
  recoverSectionTransaction,
  type RecoverTransactionResult,
} from "./section-transaction.js";
import {
  SPACES_PREFIX,
  SYSTEM_TRANSACTIONS_PREFIX,
  listArchiveKeys,
  parseArchiveKey,
  parseCurrentSectionKey,
  parseTransactionKey,
  proposalKey,
  proposalQuarantineKey,
  proposalSnapshotKey,
  scanArchiveKeys,
  sectionKey,
  transactionKey,
  type ArchiveKeysScan,
  type StoragePort,
} from "./storage.js";
import { KeyedMutex } from "./mutex.js";
import {
  ConflictError,
  CtxbaseError,
  DEFAULT_MAX_ENTRY_CHARS,
  MAX_SEARCH_FETCH_CONCURRENCY,
  MAX_SEARCH_HITS,
  MAX_SEARCH_QUERY_CHARS,
  MAX_SEARCH_RESPONSE_BYTES,
  MAX_SEARCH_SINGLE_HIT_BODY_BYTES,
  MigrationRequiredError,
  NotFoundError,
  ProposalSnapshotError,
  ProposalStaleError,
  StorageUnavailableError,
  TransactionConflictError,
  TransactionInvalidError,
  ValidationError,
  type AgentConfig,
  type AgentIdentity,
  type ArchiveOptions,
  type CtxbaseConfig,
} from "./types.js";

export interface AppendResultSummary {
  rotated: boolean;
  operationId: string;
}

export interface HeaderUpdateOptions {
  /** If set, reject with ConflictError when the current header's SHA-256 differs. */
  expectedHeaderSha256?: string;
  /** If set, archive only matching entry IDs and preserve newer entries in the current file. */
  coveredEntryIds?: string[];
  /** Owner-only per-request override after reviewing a matched blocklist label (spec §3.J). */
  allowBlockedOverride?: boolean;
}

export interface HeaderUpdateSummary {
  archivedCount: number;
  keptCount: number;
  operationId: string;
  historyKey: string;
}

export interface ProposalSaveOptions {
  /** Verify current section header SHA-256 matches before saving (e.g. after external LLM generation). */
  expectedHeaderSha256?: string;
  /** Verify the section's current proposal snapshot still matches this snapshot ID and has not expired. */
  expectedSnapshotId?: string;
  /** Clock override (epoch ms) for deterministic snapshot expiry checks. */
  nowMs?: number;
}

export interface ProposalApproveResult extends HeaderUpdateSummary {
  proposalId: string;
}

export interface ProposalRejectResult {
  rejected: boolean;
  proposalId: string;
}

export type ProposalRecoveryAction = "quarantine" | "delete";

export interface ProposalRecoverResult {
  action: ProposalRecoveryAction;
  section: string;
  quarantineKey?: string;
  operationId?: string;
}

/** Performs all storage mutations for a section (append, header update,
 *  proposal lifecycle, and transaction recovery). Implementations must
 *  serialize mutations per section (SectionAppender DO in Workers, KeyedMutex
 *  in-process). */
export interface AppendExecutor {
  append(section: string, entry: Entry): Promise<AppendResultSummary>;
  updateHeader(section: string, header: string, opts?: HeaderUpdateOptions): Promise<HeaderUpdateSummary>;
  saveProposal(
    section: string,
    proposal: PromotionProposal,
    opts?: ProposalSaveOptions,
  ): Promise<PromotionProposal>;
  approveProposal(section: string, proposalId: string, finalHeader?: string): Promise<ProposalApproveResult>;
  rejectProposal(section: string, proposalId?: string): Promise<ProposalRejectResult>;
  recoverProposal(section: string, action: ProposalRecoveryAction): Promise<ProposalRecoverResult>;
  recover(section: string): Promise<RecoverTransactionResult>;
  ping?(section: string): Promise<{ ok: true; section: string }>;
}

async function storageCall<T>(
  fn: () => Promise<T>,
  ctx: { hasPendingJournal: boolean; section?: string; operationId?: string },
): Promise<T> {
  try {
    return await fn();
  } catch (err) {
    if (err instanceof CtxbaseError) throw err;
    throw new StorageUnavailableError(undefined, ctx);
  }
}

/** Default executor: StoragePort + in-process keyed mutex + diff transaction journal. */
export class StorageAppendExecutor implements AppendExecutor {
  constructor(
    private readonly storage: StoragePort,
    /** Fixed options, or a getter resolved per append (v0.2: archive settings
     *  are GUI-editable at runtime, so a long-lived executor must not capture
     *  a stale copy). */
    private readonly archive: ArchiveOptions | (() => ArchiveOptions | Promise<ArchiveOptions>),
    private readonly mutex: KeyedMutex = new KeyedMutex(),
  ) {}

  async recover(section: string): Promise<RecoverTransactionResult> {
    validateSectionName(section);
    return this.mutex.runExclusive(section, () => recoverSectionTransaction(this.storage, section));
  }

  async ping(section: string): Promise<{ ok: true; section: string }> {
    validateSectionName(section);
    return { ok: true, section };
  }

  async append(section: string, entry: Entry): Promise<AppendResultSummary> {
    validateSectionName(section);
    const archive = typeof this.archive === "function" ? await this.archive() : this.archive;
    return this.mutex.runExclusive(section, async () => {
      // Step 1: roll-forward any pending journal for this section first.
      await recoverSectionTransaction(this.storage, section);

      const key = sectionKey(section);
      const maxSingleObjectAttempts = 2;
      for (let attempt = 0; attempt < maxSingleObjectAttempts; attempt++) {
        const currentVersioned = await storageCall(() => this.storage.getVersioned(key), {
          hasPendingJournal: false,
          section,
        });
        const prepared = await prepareAppendTransaction({
          storage: this.storage,
          section,
          entry,
          archive,
          currentVersioned,
        });

        if (!prepared.needsJournal) {
          // Single-object append with no archive rotation: no journal, conditional put by R2 etag.
          const written = await storageCall(
            () => this.storage.putVersioned(key, prepared.nextCurrent, currentVersioned?.version ?? null),
            { hasPendingJournal: false, section, operationId: prepared.operationId },
          );
          if (written !== null) {
            return { rotated: false, operationId: prepared.operationId };
          }
          // Rare external concurrent write on current: re-read and retry once, then fail cleanly.
          continue;
        }

        // Multi-object append (archive rotation): persist diff journal and roll-forward.
        await createSectionTransactionJournal(this.storage, prepared.transaction!);
        await executeSectionTransaction(this.storage, prepared.transaction!);
        return { rotated: true, operationId: prepared.operationId };
      }

      throw new StorageUnavailableError(
        `欄「${section}」の書き込みが外部の同時変更と競合しました。時間をおいて再実行してください。`,
        { hasPendingJournal: false, section },
      );
    });
  }

  async updateHeader(
    section: string,
    header: string,
    opts?: HeaderUpdateOptions,
  ): Promise<HeaderUpdateSummary> {
    validateSectionName(section);
    return this.mutex.runExclusive(section, async () => {
      // Step 1: roll-forward any pending journal for this section first.
      await recoverSectionTransaction(this.storage, section);

      const normalizedHeader = validateHeaderText(header, { allowEmpty: true, fieldLabel: "冒頭のまとめ" });
      const key = sectionKey(section);
      const currentVersioned = await storageCall(() => this.storage.getVersioned(key), {
        hasPendingJournal: false,
        section,
      });
      let currentHeaderText = "";
      if (currentVersioned !== null) {
        const parsed = parseFile(currentVersioned.value, { key, section });
        if (parsed.formatVersion !== 2) {
          throw new MigrationRequiredError(section, key);
        }
        currentHeaderText = parsed.header;
      }
      if (opts?.expectedHeaderSha256 !== undefined) {
        const currentHash = await sha256Hex(currentHeaderText);
        if (currentHash !== opts.expectedHeaderSha256) {
          throw new ConflictError(
            "読み込み後に冒頭のまとめが更新されています。最新の状態を読み直してからもう一度お試しください。",
          );
        }
      }

      // Header updates always use a diff journal so header history is written atomically with current/archives.
      const prepared = await prepareHeaderTransaction({
        storage: this.storage,
        section,
        newHeader: normalizedHeader,
        currentVersioned,
        coveredEntryIds: opts?.coveredEntryIds,
        operationType: "direct_header",
      });
      await createSectionTransactionJournal(this.storage, prepared.transaction);
      await executeSectionTransaction(this.storage, prepared.transaction);
      return {
        archivedCount: prepared.archivedCount,
        keptCount: prepared.keptCount,
        operationId: prepared.operationId,
        historyKey: prepared.historyKey,
      };
    });
  }

  async saveProposal(
    section: string,
    proposal: PromotionProposal,
    opts?: ProposalSaveOptions,
  ): Promise<PromotionProposal> {
    validateSectionName(section);
    if (proposal.section !== section) {
      throw new ValidationError("まとめ案の欄名が対象欄と一致しません。");
    }
    const normalizedHeader = validateProposedHeader(proposal.proposedHeader);
    const sourceEntryIds = proposal.sourceEntryIds;
    if (
      proposal.schemaVersion !== 2 ||
      !Array.isArray(sourceEntryIds) ||
      !sourceEntryIds.every((id) => isValidEntryId(id))
    ) {
      throw new ValidationError("まとめ案は schemaVersion: 2 と有効な sourceEntryIds を指定してください。");
    }

    return this.mutex.runExclusive(section, async () => {
      // Ensure any pending section transaction finishes before validating snapshot/header.
      await recoverSectionTransaction(this.storage, section);

      let snapshotEntriesSha: string | null = null;
      if (opts?.expectedSnapshotId !== undefined) {
        const sKey = proposalSnapshotKey(section);
        const snapRaw = await storageCall(() => this.storage.get(sKey), {
          hasPendingJournal: false,
          section,
        });
        let snapParsed: unknown = null;
        if (snapRaw !== null) {
          try {
            snapParsed = JSON.parse(snapRaw) as unknown;
          } catch {
            snapParsed = null;
          }
        }
        if (
          !isValidProposalSnapshot(snapParsed) ||
          snapParsed.section !== section ||
          snapParsed.id !== opts.expectedSnapshotId
        ) {
          throw new ProposalSnapshotError("snapshot_mismatch");
        }
        const nowMs = opts.nowMs ?? Date.now();
        if (nowMs >= Date.parse(snapParsed.expiresAt)) {
          throw new ProposalSnapshotError("snapshot_expired");
        }
        if (snapParsed.baseHeaderSha256 !== proposal.baseHeaderSha256) {
          throw new ConflictError(
            "スナップショットのベースヘッダーとまとめ案が一致しません。最新の状態で作り直してください。",
          );
        }
        if (
          snapParsed.sourceEntryIds.length !== sourceEntryIds.length ||
          snapParsed.sourceEntryIds.some((id, idx) => id !== sourceEntryIds[idx])
        ) {
          throw new ConflictError(
            "スナップショットの対象エントリとまとめ案が一致しません。最新の状態で作り直してください。",
          );
        }
        snapshotEntriesSha = snapParsed.entriesSha256;
      }

      const pKey = proposalKey(section);
      const curKey = sectionKey(section);
      const currentVersioned = await storageCall(() => this.storage.getVersioned(curKey), {
        hasPendingJournal: false,
        section,
      });
      if (currentVersioned === null) {
        throw new ConflictError("対象のメモ欄が存在しないか更新されています。最新の状態で作り直してください。");
      }
      const parsed = parseFile(currentVersioned.value, { key: curKey, section });
      if (parsed.formatVersion !== 2) {
        throw new MigrationRequiredError(section, curKey);
      }

      const expectedSha = opts?.expectedHeaderSha256 ?? proposal.baseHeaderSha256;
      const actualHeaderSha = await sha256Hex(parsed.header);
      if (actualHeaderSha !== expectedSha) {
        throw new ConflictError(
          "まとめ案の生成中に冒頭のまとめが更新されました。最新の状態で作り直してください。",
        );
      }

      const byId = new Map<string, Entry>();
      for (const e of parsed.entries) {
        if (isValidEntryId(e.id)) byId.set(e.id, e);
      }
      const selectedEntries: Entry[] = [];
      for (const id of sourceEntryIds) {
        const found = byId.get(id);
        if (!found) {
          throw new ConflictError(
            "まとめ案の対象エントリが既に移動または変更されています。最新の状態で作り直してください。",
          );
        }
        selectedEntries.push(found);
      }
      if (snapshotEntriesSha !== null) {
        const actualEntriesSha = await computeEntriesSha256(selectedEntries);
        if (actualEntriesSha !== snapshotEntriesSha) {
          throw new ConflictError(
            "まとめ案の対象エントリ内容が変更されています。最新の状態で作り直してください。",
          );
        }
      }

      const toStore: PromotionProposal = {
        ...proposal,
        schemaVersion: 2,
        status: proposal.status ?? "pending",
        proposedHeader: normalizedHeader,
      };
      await storageCall(() => this.storage.put(pKey, JSON.stringify(toStore)), {
        hasPendingJournal: false,
        section,
      });
      return toStore;
    });
  }

  async approveProposal(
    section: string,
    proposalId: string,
    finalHeader?: string,
  ): Promise<ProposalApproveResult> {
    validateSectionName(section);
    const trimmedId = typeof proposalId === "string" ? proposalId.trim() : "";
    if (!trimmedId) {
      throw new ValidationError("proposalId を指定してください。");
    }

    return this.mutex.runExclusive(section, async () => {
      // Step 1: roll-forward any pending journal for this section first.
      await recoverSectionTransaction(this.storage, section);

      const pKey = proposalKey(section);
      const proposalVersioned = await storageCall(() => this.storage.getVersioned(pKey), {
        hasPendingJournal: false,
        section,
      });
      if (proposalVersioned === null) {
        throw new NotFoundError("確認待ちのまとめ案が見つかりません。");
      }
      let parsedProposal: unknown;
      try {
        parsedProposal = JSON.parse(proposalVersioned.value);
      } catch {
        throw new DataFormatError(`まとめ案ファイル（${pKey}）の JSON が破損しています。`, {
          key: pKey,
          section,
          reason: "invalid_proposal_json",
        });
      }
      if (!isValidStoredProposal(parsedProposal)) {
        throw new DataFormatError(`まとめ案ファイル（${pKey}）の形式が不正です。`, {
          key: pKey,
          section,
          reason: "invalid_proposal_schema",
        });
      }
      const proposal = parsedProposal;
      if (proposal.id !== trimmedId) {
        throw new ConflictError("まとめ案が更新されています。画面を更新して最新の案を確認してください。");
      }
      if (proposal.status === "stale") {
        throw new ProposalStaleError();
      }
      if (!isV2Proposal(proposal)) {
        throw new MigrationRequiredError(
          section,
          pKey,
          "旧形式のまとめ案はデータ移行が完了するまで承認できません。",
        );
      }

      const validatedHeader = validateProposedHeader(
        finalHeader !== undefined ? finalHeader : proposal.proposedHeader,
      );
      const proposalBeforeSha = await sha256Hex(proposalVersioned.value);

      const curKey = sectionKey(section);
      const currentVersioned = await storageCall(() => this.storage.getVersioned(curKey), {
        hasPendingJournal: false,
        section,
      });
      let currentHeaderText = "";
      if (currentVersioned !== null) {
        const parsedCurrent = parseFile(currentVersioned.value, { key: curKey, section });
        if (parsedCurrent.formatVersion !== 2) {
          throw new MigrationRequiredError(section, curKey);
        }
        currentHeaderText = parsedCurrent.header;
      }
      const actualHeaderSha = await sha256Hex(currentHeaderText);
      if (actualHeaderSha !== proposal.baseHeaderSha256) {
        throw new ConflictError(
          "下書き作成後に冒頭のまとめが更新されています。最新の状態で作り直してください。",
        );
      }

      const prepared = await prepareHeaderTransaction({
        storage: this.storage,
        section,
        newHeader: validatedHeader,
        currentVersioned,
        coveredEntryIds: proposal.sourceEntryIds,
        operationType: "proposal_approve",
        proposalDelete: {
          key: pKey,
          beforeSha256: proposalBeforeSha,
        },
      });
      await createSectionTransactionJournal(this.storage, prepared.transaction);
      await executeSectionTransaction(this.storage, prepared.transaction);

      return {
        archivedCount: prepared.archivedCount,
        keptCount: prepared.keptCount,
        operationId: prepared.operationId,
        historyKey: prepared.historyKey,
        proposalId: proposal.id,
      };
    });
  }

  async rejectProposal(section: string, proposalId?: string): Promise<ProposalRejectResult> {
    validateSectionName(section);
    return this.mutex.runExclusive(section, async () => {
      await recoverSectionTransaction(this.storage, section);

      const pKey = proposalKey(section);
      const raw = await storageCall(() => this.storage.get(pKey), {
        hasPendingJournal: false,
        section,
      });
      if (raw === null) {
        throw new NotFoundError("破棄するまとめ案が見つかりません。");
      }
      let proposal: PromotionProposal | null = null;
      try {
        const parsed = JSON.parse(raw) as unknown;
        if (isValidStoredProposal(parsed)) proposal = parsed;
      } catch {
        proposal = null;
      }
      if (!proposal) {
        throw new NotFoundError("破棄するまとめ案が見つかりません。");
      }
      if (typeof proposalId === "string" && proposalId.trim() && proposal.id !== proposalId.trim()) {
        throw new ConflictError("まとめ案が更新されています。画面を更新して最新の案を確認してください。");
      }
      await storageCall(() => this.storage.delete(pKey), {
        hasPendingJournal: false,
        section,
      });
      return { rejected: true, proposalId: proposal.id };
    });
  }

  async recoverProposal(
    section: string,
    action: ProposalRecoveryAction,
  ): Promise<ProposalRecoverResult> {
    validateSectionName(section);
    if (action !== "quarantine" && action !== "delete") {
      throw new ValidationError('action は "quarantine" または "delete" を指定してください。');
    }
    return this.mutex.runExclusive(section, async () => {
      await recoverSectionTransaction(this.storage, section);

      const pKey = proposalKey(section);
      const raw = await storageCall(() => this.storage.get(pKey), {
        hasPendingJournal: false,
        section,
      });
      if (raw === null) {
        throw new NotFoundError(`欄「${section}」のまとめ案ファイルが見つかりません。`);
      }

      if (action === "quarantine") {
        const operationId = crypto.randomUUID();
        const qKey = proposalQuarantineKey(section, operationId);
        await storageCall(() => this.storage.put(qKey, raw), {
          hasPendingJournal: false,
          section,
          operationId,
        });
        await storageCall(() => this.storage.delete(pKey), {
          hasPendingJournal: false,
          section,
          operationId,
        });
        return { action: "quarantine", section, quarantineKey: qKey, operationId };
      }

      await storageCall(() => this.storage.delete(pKey), {
        hasPendingJournal: false,
        section,
      });
      return { action: "delete", section };
    });
  }
}

export interface ReadContextResult {
  text: string;
  sections: string[];
}

export interface SearchHit {
  section: string;
  source: "current" | "archive";
  /** "header" when the match came from the section's fixed header; "entry" for normal entries. */
  kind?: "entry" | "header";
  entry: Entry;
  /** True when the rendered body was excerpted around the match to fit size limits. */
  excerpted?: boolean;
}

export interface SearchResult {
  text: string;
  hits: SearchHit[];
  /** Total matched items within the caller's readable scope before truncation. */
  totalHits: number;
  /** Number of items included in `text` and `hits`. */
  shownHits: number;
  /** True when results were truncated by the 50-hit or 128 KiB limit. */
  truncated: boolean;
  /** True when results were truncated by the 50-hit limit. */
  truncatedByCount: boolean;
  /** True when results were truncated by the 128 KiB rendered byte limit. */
  truncatedByBytes: boolean;
}

const EXCERPT_PREFIX = "（前略）……";
const EXCERPT_SUFFIX = "……（後略）";

function compareCodeUnits(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

function compareTimestampsDesc(a: string, b: string): number {
  const ta = Date.parse(a);
  const tb = Date.parse(b);
  const aValid = !Number.isNaN(ta);
  const bValid = !Number.isNaN(tb);
  if (aValid && bValid) {
    if (ta !== tb) return tb - ta;
    return 0;
  }
  if (aValid !== bValid) return aValid ? -1 : 1;
  return compareCodeUnits(b, a);
}

/** Run an async mapper with at most `limit` operations in flight simultaneously. */
async function mapWithConcurrency<T, R>(
  items: readonly T[],
  limit: number,
  fn: (item: T, index: number) => Promise<R>,
): Promise<R[]> {
  if (items.length === 0) return [];
  const concurrency = Math.max(1, Math.min(limit, items.length));
  const results = new Array<R>(items.length);
  let nextIndex = 0;
  const worker = async () => {
    while (true) {
      const idx = nextIndex++;
      if (idx >= items.length) return;
      results[idx] = await fn(items[idx] as T, idx);
    }
  };
  await Promise.all(Array.from({ length: concurrency }, () => worker()));
  return results;
}

function isLowSurrogate(code: number): boolean {
  return code >= 0xdc00 && code <= 0xdfff;
}

function isHighSurrogate(code: number): boolean {
  return code >= 0xd800 && code <= 0xdbff;
}

function adjustStartNotMidSurrogate(text: string, idx: number): number {
  if (idx > 0 && idx < text.length && isLowSurrogate(text.charCodeAt(idx)) && isHighSurrogate(text.charCodeAt(idx - 1))) {
    return idx - 1;
  }
  return idx;
}

function adjustEndNotMidSurrogate(text: string, idx: number): number {
  if (idx > 0 && idx < text.length && isLowSurrogate(text.charCodeAt(idx)) && isHighSurrogate(text.charCodeAt(idx - 1))) {
    return idx + 1;
  }
  return idx;
}

function findMatchRange(raw: string, needleLower: string): { start: number; end: number } {
  const lower = raw.toLowerCase();
  const idx = lower.indexOf(needleLower);
  if (idx === -1) return { start: 0, end: 0 };
  if (lower.length === raw.length) {
    return { start: idx, end: Math.min(raw.length, idx + needleLower.length) };
  }
  // Rare Unicode case where lowercasing shifts UTF-16 length: map conservatively within bounds.
  const start = Math.min(raw.length, Math.max(0, idx));
  const end = Math.min(raw.length, start + needleLower.length);
  return { start, end };
}

function buildExcerptCandidate(
  raw: string,
  matchStart: number,
  matchEnd: number,
  winChars: number,
): string {
  if (winChars >= raw.length) {
    return escapeReservedTagsForModel(raw);
  }
  const matchLen = Math.max(0, matchEnd - matchStart);
  let start: number;
  let end: number;
  if (matchLen >= winChars) {
    start = matchStart;
    end = Math.min(raw.length, matchStart + winChars);
  } else {
    const context = winChars - matchLen;
    const before = Math.floor(context / 2);
    const after = context - before;
    start = Math.max(0, matchStart - before);
    end = Math.min(raw.length, matchEnd + after);
    const actual = end - start;
    if (actual < winChars) {
      const deficit = winChars - actual;
      if (start === 0) {
        end = Math.min(raw.length, end + deficit);
      } else if (end === raw.length) {
        start = Math.max(0, start - deficit);
      }
    }
  }
  start = adjustStartNotMidSurrogate(raw, start);
  end = adjustEndNotMidSurrogate(raw, end);
  if (end < start) end = start;
  const prefix = start > 0 ? EXCERPT_PREFIX : "";
  const suffix = end < raw.length ? EXCERPT_SUFFIX : "";
  return `${prefix}${escapeReservedTagsForModel(raw.slice(start, end))}${suffix}`;
}

/**
 * Escape boundary tags for model output, and if the rendered text exceeds
 * `maxBytes` (UTF-8), excerpt around the first match of `needleLower` with
 * explicit omission markers (`（前略）……` / `……（後略）`).
 * Always guarantees `byteLength(result.text) <= maxBytes` when `maxBytes > 0`.
 */
function renderSafeBodyWithExcerpt(
  raw: string,
  needleLower: string,
  maxBytes: number,
): { text: string; excerpted: boolean } {
  const escapedFull = escapeReservedTagsForModel(raw);
  if (byteLength(escapedFull) <= maxBytes) {
    return { text: escapedFull, excerpted: false };
  }
  const { start: matchStart, end: matchEnd } = findMatchRange(raw, needleLower);
  let lo = 0;
  let hi = raw.length;
  let best = "";
  while (lo <= hi) {
    const mid = Math.floor((lo + hi) / 2);
    const candidate = buildExcerptCandidate(raw, matchStart, matchEnd, mid);
    if (byteLength(candidate) <= maxBytes) {
      best = candidate;
      lo = mid + 1;
    } else {
      hi = mid - 1;
    }
  }
  if (best === "" && maxBytes > 0) {
    const fallback = `${EXCERPT_PREFIX}${EXCERPT_SUFFIX}`;
    best = byteLength(fallback) <= maxBytes ? fallback : "";
  }
  return { text: best, excerpted: true };
}

function formatSearchSummary(totalCount: number, shownCount: number, truncatedByBytes: boolean): string {
  if (shownCount < totalCount) {
    if (truncatedByBytes) {
      return `読める範囲で${totalCount}件中${shownCount}件を表示しています（応答サイズ上限128KiBのため打ち切り）。残りは表示していません。`;
    }
    return `読める範囲で${totalCount}件中${shownCount}件を表示しています。残りは表示していません。`;
  }
  return `読める範囲で${totalCount}件中${shownCount}件を表示しています。`;
}

function renderSearchHitBlock(
  hit: SearchHit,
  needleLower: string,
  maxBodyBytes: number,
): { block: string; excerpted: boolean } {
  const label =
    hit.source === "archive"
      ? hit.kind === "header"
        ? " (archive, header)"
        : " (archive)"
      : hit.kind === "header"
        ? " (header)"
        : "";
  const heading = `## section: ${hit.section}${label}\n${MEMORY_OPEN_TAG}\n`;
  const closing = `\n${MEMORY_CLOSE_TAG}`;
  if (hit.kind === "header") {
    const safe = renderSafeBodyWithExcerpt(hit.entry.body, needleLower, Math.max(0, maxBodyBytes));
    return {
      block: `${heading}${safe.text}${closing}`,
      excerpted: safe.excerpted,
    };
  }
  const entryMeta = isValidEntryId(hit.entry.id)
    ? `---\n[${hit.entry.at} | via: ${hit.entry.via}]\n<!-- ctxbase:entry=${hit.entry.id} -->\n\n`
    : `---\n[${hit.entry.at} | via: ${hit.entry.via}]\n\n`;
  const normalizedBody = formatEntryForDisplay(hit.entry).slice(entryMeta.length).trimEnd();
  const safe = renderSafeBodyWithExcerpt(normalizedBody, needleLower, Math.max(0, maxBodyBytes));
  return {
    block: `${heading}${entryMeta}${safe.text}${closing}`,
    excerpted: safe.excerpted,
  };
}

/**
 * Sanitize a DataFormatError before surfacing it to a connected AI agent:
 * expose only the readable section name and that owner confirmation is needed,
 * never raw storage keys, line numbers, or file contents.
 */
function agentSafeDataFormatError(section: string): DataFormatError {
  return new DataFormatError(
    `欄「${section}」のデータ形式に問題があるため読み取れません。オーナーに確認を依頼してください。`,
    { section },
  );
}

/**
 * Sanitize transaction errors before surfacing them to a connected AI agent:
 * expose only the readable/writable section name and that owner confirmation
 * is required — never storage keys, operation IDs, or conflict details.
 */
function sanitizeAgentTransactionError(err: unknown, section: string, agent: AgentIdentity): never {
  if (agent.role !== "owner") {
    if (err instanceof TransactionConflictError) {
      throw new TransactionConflictError(
        { section, operationId: "", conflictKey: "" },
        `欄「${section}」の更新状態に競合があるため処理できません。オーナーに確認を依頼してください。`,
      );
    }
    if (err instanceof TransactionInvalidError) {
      throw new TransactionInvalidError(
        { section, key: "" },
        `欄「${section}」の未完了トランザクションに問題があるため処理できません。オーナーに確認を依頼してください。`,
      );
    }
    if (err instanceof StorageUnavailableError) {
      throw new StorageUnavailableError(
        err.hasPendingJournal
          ? `欄「${section}」で一時的なストレージ障害が発生しました。再実行で復旧できます。`
          : `欄「${section}」で一時的なストレージ障害が発生しました。時間をおいて再実行してください。`,
        { hasPendingJournal: err.hasPendingJournal, section },
      );
    }
  }
  throw err;
}

export class MemoryService {
  private readonly blocklist: Blocklist;
  private readonly rulesText: string;
  private readonly maxEntryChars: number;

  constructor(
    private readonly storage: StoragePort,
    private readonly config: CtxbaseConfig,
    private readonly appends: AppendExecutor,
    private readonly now: () => Date = () => new Date(),
  ) {
    // Only built-in patterns + literal phrases are active. Legacy v1
    // `extraBlockPatterns` regexes are intentionally NOT executed (spec §3.J, §6.1).
    this.blocklist = new Blocklist(config.extraBlockLiterals ?? []);
    this.rulesText =
      typeof config.rulesText === "string" && config.rulesText.trim().length > 0
        ? config.rulesText
        : DEFAULT_RULES;
    this.maxEntryChars = config.maxEntryChars ?? DEFAULT_MAX_ENTRY_CHARS;
  }

  /** Check text against the effective blocklist (built-in + literal phrases only). */
  checkBlocklist(text: string): string | null {
    return this.blocklist.check(text);
  }

  /** Throw BlockedError if text matches any active blocklist rule. */
  assertCleanText(text: string): void {
    this.blocklist.assertClean(text);
  }

  agentConfig(agentId: string): AgentConfig | null {
    return this.config.agents.find((a) => a.id === agentId) ?? null;
  }

  async listSpaceKeys(): Promise<string[]> {
    return this.storage.list(SPACES_PREFIX);
  }

  /**
   * Diagnostic/migration scan of `spaces/archive/*`: separates strictly valid
   * archive keys from invalid ones without ever reading or deleting objects.
   */
  async archiveKeyDiagnostics(): Promise<ArchiveKeysScan> {
    return scanArchiveKeys(this.storage);
  }

  /**
   * Discover all candidate sections from configured `knownSections`, existing
   * current files (`spaces/<section>.md`), and strictly valid archive keys
   * (`spaces/archive/<section>-<YYYY-MM>.md`). Callers must always filter the
   * result through ACL (`readableSections`) before exposing anything to agents.
   */
  async existingSections(): Promise<string[]> {
    const keys = await this.storage.list(SPACES_PREFIX);
    const names = new Set<string>();
    for (const s of this.config.knownSections ?? []) {
      if (isValidSectionName(s)) names.add(s);
    }
    for (const k of keys) {
      const current = parseCurrentSectionKey(k);
      if (current !== null) {
        names.add(current);
        continue;
      }
      const archive = parseArchiveKey(k);
      if (archive !== null) {
        names.add(archive.section);
      }
    }
    return [...names].sort(compareCodeUnits);
  }

  async readContext(agent: AgentIdentity): Promise<ReadContextResult> {
    const config = this.agentConfig(agent.id);
    const [existing, txKeys] = await Promise.all([
      this.existingSections(),
      this.storage.list(SYSTEM_TRANSACTIONS_PREFIX).catch((err) => {
        if (err instanceof CtxbaseError) throw err;
        throw new StorageUnavailableError(undefined, { hasPendingJournal: false });
      }),
    ]);
    // Include pending-journal sections in candidate discovery ONLY through ACL;
    // unreadable sections remain strictly invisible and untouched.
    const candidates = new Set(existing);
    const pendingSet = new Set<string>();
    for (const k of txKeys) {
      const sec = parseTransactionKey(k);
      if (sec !== null) {
        candidates.add(sec);
        pendingSet.add(sec);
      }
    }
    // Only readable sections are ever fetched; unreadable sections with corrupt
    // Markdown, pending journals, duplicate IDs, or archive-only files are never
    // touched and never leaked.
    const readable = readableSections(agent, config, [...candidates].sort(compareCodeUnits));
    for (const section of readable) {
      if (!pendingSet.has(section)) continue;
      try {
        await this.appends.recover(section);
      } catch (err) {
        sanitizeAgentTransactionError(err, section, agent);
      }
    }
    const parts: string[] = [identityDeclaration(agent.id), MANDATORY_RULES, this.rulesText];
    const shownSections: string[] = [];
    for (const section of readable) {
      const key = sectionKey(section);
      const content = await this.storage.get(key);
      // Strict archive key check: sibling prefixes (e.g. work-x for work) and
      // invalid archive keys are filtered out before any existence notice or get.
      const archives = await listArchiveKeys(this.storage, section);
      if (content === null && archives.length === 0) continue;
      if (content !== null) {
        try {
          parseFile(content, { key, section });
        } catch (err) {
          if (err instanceof DataFormatError) {
            throw agent.role === "owner" ? err : agentSafeDataFormatError(section);
          }
          throw err;
        }
        const safeContent = escapeReservedTagsForModel(content.trimEnd());
        parts.push(`## section: ${section}\n${MEMORY_OPEN_TAG}\n${safeContent}\n${MEMORY_CLOSE_TAG}`);
      }
      if (archives.length > 0) {
        parts.push(`（section: ${section} には過去アーカイブがあります。必要なときは search で参照できます）`);
      }
      shownSections.push(section);
    }
    if (shownSections.length === 0) {
      parts.push("（読み取り可能な欄はまだありません）");
    }
    return { text: parts.join("\n\n"), sections: shownSections };
  }

  async remember(
    agent: AgentIdentity,
    section: string,
    text: string,
  ): Promise<{ section: string; at: string; id: string; rotated: boolean; operationId: string }> {
    validateSectionName(section);
    const body = validateEntryBody(text ?? "", this.maxEntryChars);
    const config = this.agentConfig(agent.id);
    assertWritable(agent, config, section);
    // The blocklist check runs on the server for every write, without exception.
    this.blocklist.assertClean(body);
    // Provenance and entry ID are assigned here by the server only.
    // Any "via"/author/id fields in client input are never consulted.
    const id = createEntryId();
    const entry: Entry = { id, at: this.now().toISOString(), via: agent.id, body };
    try {
      const { rotated, operationId } = await this.appends.append(section, entry);
      return { section, at: entry.at, id, rotated, operationId };
    } catch (err) {
      if (err instanceof DataFormatError && agent.role !== "owner") {
        throw agentSafeDataFormatError(section);
      }
      if (
        err instanceof TransactionConflictError ||
        err instanceof TransactionInvalidError ||
        err instanceof StorageUnavailableError
      ) {
        sanitizeAgentTransactionError(err, section, agent);
      }
      throw err;
    }
  }

  async search(agent: AgentIdentity, query: string): Promise<SearchResult> {
    const q = normalizeTextInput(query ?? "", "query").trim();
    if (q.length === 0) throw new ValidationError("query が空です。");
    if (q.length > MAX_SEARCH_QUERY_CHARS) {
      throw new ValidationError(
        `query が長すぎます（前後の空白を除いて最大 ${MAX_SEARCH_QUERY_CHARS} 文字）。`,
      );
    }
    const config = this.agentConfig(agent.id);
    const [existing, txKeys] = await Promise.all([
      this.existingSections(),
      this.storage.list(SYSTEM_TRANSACTIONS_PREFIX).catch((err) => {
        if (err instanceof CtxbaseError) throw err;
        throw new StorageUnavailableError(undefined, { hasPendingJournal: false });
      }),
    ]);
    const candidateSections = new Set(existing);
    const pendingSet = new Set<string>();
    for (const k of txKeys) {
      const sec = parseTransactionKey(k);
      if (sec !== null) {
        candidateSections.add(sec);
        pendingSet.add(sec);
      }
    }
    // Only readable sections are scanned; unreadable sections and sibling
    // archive prefixes are never fetched and never reflected in counts or errors.
    const readable = readableSections(agent, config, [...candidateSections].sort(compareCodeUnits));
    for (const section of readable) {
      if (!pendingSet.has(section)) continue;
      try {
        await this.appends.recover(section);
      } catch (err) {
        sanitizeAgentTransactionError(err, section, agent);
      }
    }

    const archiveLists = await mapWithConcurrency(
      readable,
      MAX_SEARCH_FETCH_CONCURRENCY,
      (section) => listArchiveKeys(this.storage, section),
    );

    interface SearchTarget {
      section: string;
      source: "current" | "archive";
      key: string;
      yearMonth: string | null;
    }
    const targets: SearchTarget[] = [];
    for (let i = 0; i < readable.length; i++) {
      const section = readable[i] as string;
      targets.push({ section, source: "current", key: sectionKey(section), yearMonth: null });
      for (const arch of archiveLists[i] ?? []) {
        targets.push({ section, source: "archive", key: arch.key, yearMonth: arch.yearMonth });
      }
    }

    const fetched = await mapWithConcurrency(
      targets,
      MAX_SEARCH_FETCH_CONCURRENCY,
      async (target) => ({ target, content: await this.storage.get(target.key) }),
    );

    const needle = q.toLowerCase();
    const headerHits: Array<{ hit: SearchHit; yearMonth: string | null }> = [];
    const entryHitsById = new Map<string, SearchHit>();
    const entryHitsWithoutId: SearchHit[] = [];

    for (const { target, content } of fetched) {
      if (content === null) continue;
      let parsed;
      try {
        parsed = parseFile(content, { key: target.key, section: target.section });
      } catch (err) {
        if (err instanceof DataFormatError) {
          throw agent.role === "owner" ? err : agentSafeDataFormatError(target.section);
        }
        throw err;
      }
      if (parsed.header && parsed.header.toLowerCase().includes(needle)) {
        headerHits.push({
          hit: {
            section: target.section,
            source: target.source,
            kind: "header",
            entry: { at: "", via: "header", body: parsed.header },
          },
          yearMonth: target.yearMonth,
        });
      }
      for (const entry of parsed.entries) {
        if (!entry.body.toLowerCase().includes(needle) && !entry.via.toLowerCase().includes(needle)) {
          continue;
        }
        const hit: SearchHit = {
          section: target.section,
          source: target.source,
          kind: "entry",
          entry,
        };
        if (entry.id) {
          const prev = entryHitsById.get(entry.id);
          // Deduplicate by entry ID; always prefer current over archive.
          if (!prev || (prev.source === "archive" && hit.source === "current")) {
            entryHitsById.set(entry.id, hit);
          }
        } else {
          entryHitsWithoutId.push(hit);
        }
      }
    }

    headerHits.sort((a, b) => {
      const sec = compareCodeUnits(a.hit.section, b.hit.section);
      if (sec !== 0) return sec;
      if (a.hit.source !== b.hit.source) return a.hit.source === "current" ? -1 : 1;
      return compareCodeUnits(b.yearMonth ?? "", a.yearMonth ?? "");
    });

    const entryHits: SearchHit[] = [...entryHitsById.values(), ...entryHitsWithoutId];
    entryHits.sort((a, b) => {
      const ts = compareTimestampsDesc(a.entry.at, b.entry.at);
      if (ts !== 0) return ts;
      const sec = compareCodeUnits(a.section, b.section);
      if (sec !== 0) return sec;
      const idCmp = compareCodeUnits(a.entry.id ?? "", b.entry.id ?? "");
      if (idCmp !== 0) return idCmp;
      if (a.source !== b.source) return a.source === "current" ? -1 : 1;
      const viaCmp = compareCodeUnits(a.entry.via, b.entry.via);
      if (viaCmp !== 0) return viaCmp;
      return compareCodeUnits(a.entry.body, b.entry.body);
    });

    const allHits: SearchHit[] = [...headerHits.map((h) => h.hit), ...entryHits];
    const totalHits = allHits.length;

    if (totalHits === 0) {
      // Zero-hit message is intentionally invariant regardless of unreadable sections.
      return {
        text: `「${q}」に一致する記憶はありませんでした。`,
        hits: [],
        totalHits: 0,
        shownHits: 0,
        truncated: false,
        truncatedByCount: false,
        truncatedByBytes: false,
      };
    }

    const candidates = allHits.slice(0, MAX_SEARCH_HITS);
    const renderedBlocks: string[] = [];
    const shownHits: SearchHit[] = [];
    let bodyJoinBytes = 0;
    let truncatedByBytes = false;

    for (let i = 0; i < candidates.length; i++) {
      const candidate = candidates[i] as SearchHit;
      let rendered = renderSearchHitBlock(candidate, needle, MAX_SEARCH_SINGLE_HIT_BODY_BYTES);
      const blockBytes = byteLength(rendered.block);
      const nextCount = renderedBlocks.length + 1;
      const moreCandidatesRemain = nextCount < candidates.length;
      // Reserve space for the worst-case summary header if we have to stop right after this item.
      const summaryHeaderBytes = byteLength(
        formatSearchSummary(totalHits, nextCount, moreCandidatesRemain),
      );
      const separatorBytes = renderedBlocks.length > 0 ? 2 : 0; // "\n\n"
      const projectedTotalBytes = summaryHeaderBytes + 2 + bodyJoinBytes + separatorBytes + blockBytes;

      if (projectedTotalBytes <= MAX_SEARCH_RESPONSE_BYTES) {
        renderedBlocks.push(rendered.block);
        shownHits.push(rendered.excerpted ? { ...candidate, excerpted: true } : candidate);
        bodyJoinBytes += separatorBytes + blockBytes;
        continue;
      }

      if (renderedBlocks.length === 0) {
        // First hit alone exceeded the full response budget (e.g. extreme escaping overhead);
        // re-render tightly within the remaining byte budget so at least 1 hit is shown.
        const maxSummaryBytes = byteLength(formatSearchSummary(totalHits, 1, totalHits > 1));
        const overheadSample = renderSearchHitBlock(
          { ...candidate, entry: { ...candidate.entry, body: "" } },
          needle,
          0,
        ).block;
        const tightBudget = Math.max(
          0,
          MAX_SEARCH_RESPONSE_BYTES - maxSummaryBytes - 2 - byteLength(overheadSample),
        );
        rendered = renderSearchHitBlock(candidate, needle, tightBudget);
        renderedBlocks.push(rendered.block);
        shownHits.push({ ...candidate, excerpted: true });
        bodyJoinBytes = byteLength(rendered.block);
        if (candidates.length > 1) truncatedByBytes = true;
        break;
      }

      truncatedByBytes = true;
      break;
    }

    const truncatedByCount = totalHits > MAX_SEARCH_HITS && !truncatedByBytes;
    const truncated = shownHits.length < totalHits;
    const summary = formatSearchSummary(totalHits, shownHits.length, truncatedByBytes);
    const text = [summary, ...renderedBlocks].join("\n\n");

    return {
      text,
      hits: shownHits,
      totalHits,
      shownHits: shownHits.length,
      truncated,
      truncatedByCount,
      truncatedByBytes,
    };
  }

  /**
   * Parsed format version, header, and entries of a section's current file.
   * Recovers any pending transaction journal for `section` before reading so
   * callers never observe a half-applied state.
   * Used by the owner-only /setup endpoints; performs no ACL check itself, so
   * callers must authenticate the owner before calling.
   */
  async sectionFile(
    section: string,
    opts?: { skipPendingCheck?: boolean },
  ): Promise<{ formatVersion: FormatVersion; header: string; entries: Entry[] }> {
    validateSectionName(section);
    if (!opts?.skipPendingCheck) {
      const pendingRaw = await this.storage.get(transactionKey(section));
      if (pendingRaw !== null) {
        await this.appends.recover(section);
      }
    }
    const key = sectionKey(section);
    const content = await this.storage.get(key);
    if (content === null) return { formatVersion: 2, header: "", entries: [] };
    return parseFile(content, { key, section });
  }

  /**
   * Owner-only header update: serialized through the section's AppendExecutor
   * (SectionAppender DO in Workers) so concurrent remembers cannot be lost,
   * and pre-existing entries are moved to archive verbatim. Performs no ACL
   * check itself; callers must authenticate the owner first and never expose
   * this through MCP tools.
   */
  async updateSectionHeader(
    section: string,
    header: string,
    opts?: HeaderUpdateOptions,
  ): Promise<HeaderUpdateSummary> {
    validateSectionName(section);
    const normalizedHeader = validateHeaderText(header, { allowEmpty: true, fieldLabel: "冒頭のまとめ" });
    if (opts?.allowBlockedOverride !== true) {
      this.blocklist.assertClean(normalizedHeader);
    }
    if (opts?.coveredEntryIds && !opts.coveredEntryIds.every((id) => isValidEntryId(id))) {
      throw new ValidationError("coveredEntryIds に不正な entry ID が含まれています。");
    }
    return this.appends.updateHeader(section, normalizedHeader, opts);
  }

  /**
   * All entries of a section's current file, oldest first. Used by the
   * owner-only /setup endpoints; performs no ACL check itself, so callers
   * must authenticate the owner before calling.
   */
  async sectionEntries(section: string): Promise<Entry[]> {
    return (await this.sectionFile(section)).entries;
  }

  /**
   * Newest `limit` entries of a section's current file, oldest first.
   * Used by the owner-only /setup status endpoint; performs no ACL check
   * itself, so callers must authenticate the owner before calling.
   */
  async recentEntries(section: string, limit = 20): Promise<Entry[]> {
    return (await this.sectionEntries(section)).slice(-limit);
  }

  /** Owner-only full export: recovers any pending journals first, then exports every stored file under `spaces/`, raw. */
  async exportAll(): Promise<Record<string, string>> {
    const txKeys = await this.storage.list(SYSTEM_TRANSACTIONS_PREFIX);
    for (const k of txKeys) {
      const sec = parseTransactionKey(k);
      if (sec !== null) {
        await this.appends.recover(sec);
      }
    }
    const keys = await this.storage.list("spaces/");
    const entries = await Promise.all(
      keys.map(async (k) => [k, await this.storage.get(k)] as const),
    );
    const out: Record<string, string> = {};
    for (const [k, v] of entries) {
      if (v !== null) out[k] = v;
    }
    return out;
  }
}
