// Diff-based per-section transaction journal for multi-object R2 mutations
// (spec §3.C).
//
// Design invariants:
// - At most one journal per section at `_system/transactions/<section>.json`.
// - The journal stores ONLY diffs (moved entries with IDs, appended entry or
//   new/previous header, and before/after SHA-256 hashes), NEVER full post-write
//   bodies of current or archive files — keeping journal size O(diff) even when
//   appending 1 entry to a multi-megabyte archive.
// - R2 `delete()` has no `onlyIf`, and R2 `put` `onlyIf: { etagMatches }` takes
//   R2's opaque etag (not SHA-256). Therefore journals do NOT store `beforeEtag`;
//   every replay step reads the target via `getVersioned`, verifies SHA-256
//   against before/after, deterministically reconstructs the target content,
//   verifies its hash matches `afterSha256`, and writes with `putVersioned` using
//   the freshly read version (etag).
// - Execution order: headerHistory -> archiveMoves (ascending month) -> current
//   -> proposalDelete -> journal delete -> best-effort header history pruning.
// - On conflict (`transaction_conflict`) or corrupt journal (`transaction_invalid`),
//   the journal is left intact for owner diagnostics and never silently overwritten
//   or auto-deleted.

import { validateSectionName } from "./acl.js";
import { sha256Hex } from "./auth.js";
import {
  DataFormatError,
  PROVENANCE_RE,
  applyAppend,
  applyHeaderUpdate,
  byteLength,
  defaultHeader,
  isValidEntryId,
  isValidIsoUtcTimestamp,
  normalizeNewlines,
  parseFile,
  renderFile,
  validateHeaderText,
  type Entry,
} from "./markdown.js";
import {
  SYSTEM_TRANSACTIONS_PREFIX,
  archiveKey,
  headerHistoryKey,
  headerHistoryPrefix,
  isArchiveKeyForSection,
  parseArchiveKey,
  parseTransactionKey,
  proposalKey,
  sectionKey,
  transactionKey,
  type StoragePort,
} from "./storage.js";
import {
  CtxbaseError,
  HEADER_HISTORY_LIMIT,
  MigrationRequiredError,
  StorageUnavailableError,
  TransactionConflictError,
  TransactionInvalidError,
  type ArchiveOptions,
} from "./types.js";

const SHA256_HEX_RE = /^[0-9a-f]{64}$/;
const OPERATION_ID_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/;

export interface SectionTransactionTargetHash {
  key: string;
  beforeSha256: string | null;
  afterSha256: string;
}

export interface SectionTransactionArchiveMove {
  key: string;
  beforeSha256: string | null;
  afterSha256: string;
  /** Only the entries moved into this archive (never the full archive body). */
  entries: Entry[];
}

export interface SectionTransactionHeaderHistory {
  key: string;
  afterSha256: string;
  content: string;
}

export interface SectionTransactionProposalDelete {
  key: string;
  beforeSha256: string;
}

export interface SectionTransaction {
  schemaVersion: 1;
  operationId: string;
  type: "append" | "header";
  section: string;
  createdAt: string;
  current: SectionTransactionTargetHash;
  appendedEntry?: Entry;
  newHeader?: string;
  previousHeader?: string;
  archiveMoves: SectionTransactionArchiveMove[];
  headerHistory?: SectionTransactionHeaderHistory;
  proposalDelete?: SectionTransactionProposalDelete;
  result: Record<string, unknown>;
}

export interface PendingTransactionSummary {
  key: string;
  section: string | null;
  valid: boolean;
  operationId: string | null;
  type: "append" | "header" | null;
  createdAt: string | null;
  archiveMoveCount: number;
  hasHeaderHistory: boolean;
  hasProposalDelete: boolean;
  sizeBytes: number;
  error?: string;
}

export interface RecoverTransactionResult {
  section: string;
  status: "noop" | "recovered";
  operationId?: string;
  type?: "append" | "header";
  result?: Record<string, unknown>;
}

export type HeaderHistoryOperationType = "direct_header" | "proposal_approve";

let opSeq = 0;

/**
 * Generate a lexicographically sortable, unique operation ID suitable for both
 * journals and `_system/header-history/<section>/<operation-id>.md`.
 */
export function createSectionOperationId(now: Date = new Date()): string {
  const ts = now.toISOString().replace(/[-:.]/g, "");
  const seq = String(++opSeq % 10_000).padStart(4, "0");
  const bytes = new Uint8Array(4);
  crypto.getRandomValues(bytes);
  let hex = "";
  for (const b of bytes) hex += b.toString(16).padStart(2, "0");
  return `${ts}_${seq}_${hex}`;
}

export function formatHeaderHistory(params: {
  operationId: string;
  section: string;
  updatedAt: string;
  operationType: HeaderHistoryOperationType;
  previousHeader: string;
}): string {
  const meta = [
    "<!-- ctxbase:header-history=1 -->",
    `<!-- operationId: ${params.operationId} -->`,
    `<!-- section: ${params.section} -->`,
    `<!-- updatedAt: ${params.updatedAt} -->`,
    `<!-- operationType: ${params.operationType} -->`,
  ].join("\n");
  const prev = normalizeNewlines(params.previousHeader).trimEnd();
  return prev.length > 0 ? `${meta}\n\n${prev}\n` : `${meta}\n`;
}

function compareCodeUnits(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

function compareEntriesForArchive(a: Entry, b: Entry): number {
  const ta = Date.parse(a.at);
  const tb = Date.parse(b.at);
  if (!Number.isNaN(ta) && !Number.isNaN(tb) && ta !== tb) {
    return ta - tb;
  }
  const atCmp = compareCodeUnits(a.at, b.at);
  if (atCmp !== 0) return atCmp;
  return compareCodeUnits(a.id ?? "", b.id ?? "");
}

function entriesContentEqual(a: Entry, b: Entry): boolean {
  return (
    a.id === b.id &&
    a.at === b.at &&
    a.via === b.via &&
    normalizeNewlines(a.body).trim() === normalizeNewlines(b.body).trim()
  );
}

/**
 * Group entries by each entry's own UTC year-month (`YYYY-MM`), sorted ascending.
 * Never uses the newest entry's month for older entries.
 */
export function groupEntriesByUtcMonth(entries: readonly Entry[]): Array<[string, Entry[]]> {
  const byMonth = new Map<string, Entry[]>();
  for (const e of entries) {
    if (!isValidIsoUtcTimestamp(e.at)) {
      throw new DataFormatError(`アーカイブ対象の entry 日時が不正です: ${e.at}`, {
        reason: "invalid_timestamp",
      });
    }
    const ym = e.at.slice(0, 7);
    const list = byMonth.get(ym);
    if (list) list.push(e);
    else byMonth.set(ym, [e]);
  }
  return [...byMonth.entries()].sort((a, b) => compareCodeUnits(a[0], b[0]));
}

/**
 * Deterministically reconstruct an archive file by idempotently merging
 * `movedEntries` (keyed by entry ID) into `beforeContent` and sorting by
 * `(at, id)` ascending.
 */
export function reconstructArchiveContent(
  key: string,
  section: string,
  beforeContent: string | null,
  movedEntries: readonly Entry[],
  opts?: { conflictOperationId?: string },
): string {
  const parsedKey = parseArchiveKey(key);
  if (!parsedKey || parsedKey.section !== section) {
    throw new DataFormatError(`不正なアーカイブキーです: ${key}`, {
      key,
      section,
      reason: "invalid_archive_key",
    });
  }
  let header: string;
  let existingEntries: Entry[];
  if (beforeContent === null) {
    header = `# archive: ${section} (${parsedKey.yearMonth})`;
    existingEntries = [];
  } else {
    const parsed = parseFile(beforeContent, { key, section });
    if (parsed.formatVersion !== 2) {
      throw new MigrationRequiredError(section, key);
    }
    header = parsed.header;
    existingEntries = parsed.entries;
  }

  const byId = new Map<string, Entry>();
  for (const e of existingEntries) {
    if (!isValidEntryId(e.id)) {
      throw new DataFormatError(`archive（${key}）に ID のない entry が含まれています。`, {
        key,
        section,
        reason: "invalid_entry_id",
      });
    }
    byId.set(e.id, {
      id: e.id,
      at: e.at,
      via: e.via,
      body: normalizeNewlines(e.body).trim(),
    });
  }
  for (const e of movedEntries) {
    if (!isValidEntryId(e.id)) {
      throw new DataFormatError(`移動対象 entry に有効な ID がありません。`, {
        key,
        section,
        reason: "invalid_entry_id",
      });
    }
    const normalized: Entry = {
      id: e.id,
      at: e.at,
      via: e.via,
      body: normalizeNewlines(e.body).trim(),
    };
    const prev = byId.get(e.id);
    if (prev) {
      if (!entriesContentEqual(prev, normalized)) {
        if (opts?.conflictOperationId) {
          throw new TransactionConflictError(
            {
              section,
              operationId: opts.conflictOperationId,
              conflictKey: key,
              reason: "archive_entry_id_mismatch",
            },
            `欄「${section}」のトランザクション（operationId: ${opts.conflictOperationId}）でアーカイブ「${key}」に同じ ID（${e.id}）で内容が異なるエントリが存在するため停止しました。自動上書きは行っていません。`,
          );
        }
        throw new DataFormatError(`archive（${key}）に同じ entry ID（${e.id}）で異なる内容が存在します。`, {
          key,
          section,
          reason: "duplicate_entry_id",
        });
      }
      // Same ID and identical content: idempotent merge
      continue;
    }
    byId.set(e.id, normalized);
  }

  const merged = [...byId.values()].sort(compareEntriesForArchive);
  return renderFile(header, merged);
}

/**
 * Archive conflict exception (spec §3.C step 4):
 * If an archive's hash matches neither beforeSha256 nor afterSha256 (e.g. the
 * owner manually appended another entry to the archive), treat the move as
 * already completed ONLY when the archive parses cleanly as valid v2 Markdown
 * and contains EVERY moved entry with matching ID, timestamp, via, and body.
 * Partial inclusion or modified content returns false (-> transaction_conflict).
 */
export function archiveAlreadyContainsAllEntries(
  key: string,
  section: string,
  content: string,
  movedEntries: readonly Entry[],
): boolean {
  if (movedEntries.length === 0) return true;
  let parsed;
  try {
    parsed = parseFile(content, { key, section });
  } catch {
    return false;
  }
  if (parsed.formatVersion !== 2) return false;
  const byId = new Map<string, Entry>();
  for (const e of parsed.entries) {
    if (isValidEntryId(e.id)) byId.set(e.id, e);
  }
  for (const expected of movedEntries) {
    if (!isValidEntryId(expected.id)) return false;
    const found = byId.get(expected.id);
    if (!found || !entriesContentEqual(found, expected)) {
      return false;
    }
  }
  return true;
}

/**
 * Deterministically reconstruct `spaces/<section>.md` from `beforeContent` and
 * the journal diff: remove moved entry IDs, then either append `appendedEntry`
 * or replace the fixed header with `newHeader`.
 */
export function reconstructCurrentContent(
  tx: SectionTransaction,
  beforeContent: string | null,
): string {
  const movedIds = new Set<string>();
  for (const move of tx.archiveMoves) {
    for (const e of move.entries) {
      if (e.id) movedIds.add(e.id);
    }
  }

  if (tx.type === "append") {
    if (!tx.appendedEntry || !isValidEntryId(tx.appendedEntry.id)) {
      throw new TransactionInvalidError({
        section: tx.section,
        key: transactionKey(tx.section),
        reason: "missing_appended_entry",
      });
    }
    const parsed =
      beforeContent !== null
        ? parseFile(beforeContent, { key: tx.current.key, section: tx.section })
        : { formatVersion: 2 as const, header: defaultHeader(tx.section), entries: [] as Entry[] };
    if (parsed.formatVersion !== 2) {
      throw new MigrationRequiredError(tx.section, tx.current.key);
    }
    const appended: Entry = {
      id: tx.appendedEntry.id,
      at: tx.appendedEntry.at,
      via: tx.appendedEntry.via,
      body: normalizeNewlines(tx.appendedEntry.body).trim(),
    };
    const all = [...parsed.entries, appended];
    const kept = all.filter((e) => !e.id || !movedIds.has(e.id));
    return renderFile(parsed.header, kept);
  }

  // tx.type === "header"
  if (typeof tx.newHeader !== "string") {
    throw new TransactionInvalidError({
      section: tx.section,
      key: transactionKey(tx.section),
      reason: "missing_new_header",
    });
  }
  const parsed =
    beforeContent !== null
      ? parseFile(beforeContent, { key: tx.current.key, section: tx.section })
      : { formatVersion: 2 as const, header: "", entries: [] as Entry[] };
  if (parsed.formatVersion !== 2) {
    throw new MigrationRequiredError(tx.section, tx.current.key);
  }
  const kept = parsed.entries.filter((e) => !e.id || !movedIds.has(e.id));
  return renderFile(tx.newHeader, kept);
}

function isSha256Hex(v: unknown): v is string {
  return typeof v === "string" && SHA256_HEX_RE.test(v);
}

function isNullableSha256Hex(v: unknown): v is string | null {
  return v === null || isSha256Hex(v);
}

function isValidTransactionEntry(raw: unknown): raw is Entry {
  if (typeof raw !== "object" || raw === null || Array.isArray(raw)) return false;
  const e = raw as Record<string, unknown>;
  if (!isValidEntryId(e.id)) return false;
  if (typeof e.at !== "string" || !isValidIsoUtcTimestamp(e.at)) return false;
  if (typeof e.via !== "string" || !PROVENANCE_RE.test(`[${e.at} | via: ${e.via}]`)) return false;
  if (typeof e.body !== "string") return false;
  return true;
}

/**
 * Strictly parse and validate a persisted transaction journal JSON string.
 * Throws `TransactionInvalidError` on any JSON syntax error or schema mismatch.
 * Never deletes or mutates storage.
 */
export function parseSectionTransaction(
  raw: string,
  expectedSection: string,
  key = transactionKey(expectedSection),
): SectionTransaction {
  validateSectionName(expectedSection);
  const invalid = (reason: string, detail?: string): never => {
    throw new TransactionInvalidError(
      { section: expectedSection, key, reason },
      detail
        ? `欄「${expectedSection}」のトランザクションジャーナル（${key}）が破損しています（${detail}）。自動削除は行っていません。バックアップを取得した上で手作業で確認してください。`
        : undefined,
    );
  };

  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    return invalid("invalid_json", "JSON構文エラー");
  }
  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
    return invalid("not_object", "JSONオブジェクトではありません");
  }
  const obj = parsed as Record<string, unknown>;
  if (obj.schemaVersion !== 1) {
    return invalid("unsupported_schema_version", `schemaVersion=${String(obj.schemaVersion)}`);
  }
  if (typeof obj.operationId !== "string" || !OPERATION_ID_RE.test(obj.operationId) || obj.operationId.includes("..")) {
    return invalid("invalid_operation_id", "operationId が不正です");
  }
  if (obj.type !== "append" && obj.type !== "header") {
    return invalid("invalid_type", "type が不正です");
  }
  if (obj.section !== expectedSection) {
    return invalid("section_mismatch", "欄名がキーと一致しません");
  }
  if (typeof obj.createdAt !== "string" || !isValidIsoUtcTimestamp(obj.createdAt)) {
    return invalid("invalid_created_at", "createdAt が不正です");
  }

  if (typeof obj.current !== "object" || obj.current === null || Array.isArray(obj.current)) {
    return invalid("invalid_current", "current が不正です");
  }
  const cur = obj.current as Record<string, unknown>;
  if (
    cur.key !== sectionKey(expectedSection) ||
    !isNullableSha256Hex(cur.beforeSha256) ||
    !isSha256Hex(cur.afterSha256)
  ) {
    return invalid("invalid_current", "current のキーまたはハッシュが不正です");
  }

  if (obj.type === "append") {
    if (!isValidTransactionEntry(obj.appendedEntry)) {
      return invalid("invalid_appended_entry", "appendedEntry が不正です");
    }
  } else {
    if (typeof obj.newHeader !== "string" || typeof obj.previousHeader !== "string") {
      return invalid("invalid_header_fields", "newHeader または previousHeader が不正です");
    }
  }

  if (!Array.isArray(obj.archiveMoves)) {
    return invalid("invalid_archive_moves", "archiveMoves が配列ではありません");
  }
  const seenArchiveKeys = new Set<string>();
  const archiveMoves: SectionTransactionArchiveMove[] = [];
  for (const rawMove of obj.archiveMoves) {
    if (typeof rawMove !== "object" || rawMove === null || Array.isArray(rawMove)) {
      return invalid("invalid_archive_move", "archiveMoves の要素が不正です");
    }
    const m = rawMove as Record<string, unknown>;
    if (
      typeof m.key !== "string" ||
      !isArchiveKeyForSection(m.key, expectedSection) ||
      seenArchiveKeys.has(m.key) ||
      !isNullableSha256Hex(m.beforeSha256) ||
      !isSha256Hex(m.afterSha256) ||
      !Array.isArray(m.entries) ||
      m.entries.length === 0 ||
      !m.entries.every(isValidTransactionEntry)
    ) {
      return invalid("invalid_archive_move", "archiveMoves のキー・ハッシュ・エントリが不正です");
    }
    seenArchiveKeys.add(m.key);
    archiveMoves.push({
      key: m.key,
      beforeSha256: m.beforeSha256,
      afterSha256: m.afterSha256,
      entries: m.entries,
    });
  }

  let headerHistory: SectionTransactionHeaderHistory | undefined;
  if (obj.headerHistory !== undefined) {
    if (typeof obj.headerHistory !== "object" || obj.headerHistory === null || Array.isArray(obj.headerHistory)) {
      return invalid("invalid_header_history", "headerHistory が不正です");
    }
    const hh = obj.headerHistory as Record<string, unknown>;
    const hhPrefix = headerHistoryPrefix(expectedSection);
    if (
      typeof hh.key !== "string" ||
      !hh.key.startsWith(hhPrefix) ||
      !hh.key.endsWith(".md") ||
      hh.key.slice(hhPrefix.length).includes("/") ||
      hh.key.includes("..") ||
      !isSha256Hex(hh.afterSha256) ||
      typeof hh.content !== "string"
    ) {
      return invalid("invalid_header_history", "headerHistory のキーまたはハッシュが不正です");
    }
    headerHistory = {
      key: hh.key,
      afterSha256: hh.afterSha256,
      content: hh.content,
    };
  }

  let proposalDelete: SectionTransactionProposalDelete | undefined;
  if (obj.proposalDelete !== undefined) {
    if (typeof obj.proposalDelete !== "object" || obj.proposalDelete === null || Array.isArray(obj.proposalDelete)) {
      return invalid("invalid_proposal_delete", "proposalDelete が不正です");
    }
    const pd = obj.proposalDelete as Record<string, unknown>;
    if (pd.key !== proposalKey(expectedSection) || !isSha256Hex(pd.beforeSha256)) {
      return invalid("invalid_proposal_delete", "proposalDelete のキーまたはハッシュが不正です");
    }
    proposalDelete = {
      key: pd.key,
      beforeSha256: pd.beforeSha256,
    };
  }

  if (typeof obj.result !== "object" || obj.result === null || Array.isArray(obj.result)) {
    return invalid("invalid_result", "result が不正です");
  }

  return {
    schemaVersion: 1,
    operationId: obj.operationId,
    type: obj.type,
    section: expectedSection,
    createdAt: obj.createdAt,
    current: {
      key: cur.key,
      beforeSha256: cur.beforeSha256,
      afterSha256: cur.afterSha256,
    },
    ...(obj.type === "append" ? { appendedEntry: obj.appendedEntry as Entry } : {}),
    ...(obj.type === "header"
      ? { newHeader: obj.newHeader as string, previousHeader: obj.previousHeader as string }
      : {}),
    archiveMoves,
    ...(headerHistory ? { headerHistory } : {}),
    ...(proposalDelete ? { proposalDelete } : {}),
    result: obj.result as Record<string, unknown>,
  };
}

async function runStorageOp<T>(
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

export async function prepareAppendTransaction(params: {
  storage: StoragePort;
  section: string;
  entry: Entry;
  archive: ArchiveOptions;
  currentVersioned: { value: string; version: string } | null;
  now?: Date;
}): Promise<{
  needsJournal: boolean;
  operationId: string;
  nextCurrent: string;
  rotated: boolean;
  transaction: SectionTransaction | null;
}> {
  const { storage, section, entry, archive, currentVersioned } = params;
  validateSectionName(section);
  const now = params.now ?? new Date();
  const operationId = createSectionOperationId(now);
  const currentContent = currentVersioned?.value ?? null;
  const res = applyAppend(currentContent, section, entry, archive);

  if (res.movedEntries.length === 0) {
    return {
      needsJournal: false,
      operationId,
      nextCurrent: res.nextCurrent,
      rotated: false,
      transaction: null,
    };
  }

  const curKey = sectionKey(section);
  const currentBeforeSha = currentContent !== null ? await sha256Hex(currentContent) : null;
  const grouped = groupEntriesByUtcMonth(res.movedEntries);
  const archiveMoves: SectionTransactionArchiveMove[] = [];

  for (const [ym, movedEntries] of grouped) {
    const aKey = archiveKey(section, ym);
    const existing = await runStorageOp(() => storage.getVersioned(aKey), {
      hasPendingJournal: false,
      section,
      operationId,
    });
    const beforeContent = existing?.value ?? null;
    const beforeSha256 = beforeContent !== null ? await sha256Hex(beforeContent) : null;
    const afterContent = reconstructArchiveContent(aKey, section, beforeContent, movedEntries);
    const afterSha256 = await sha256Hex(afterContent);
    archiveMoves.push({
      key: aKey,
      beforeSha256,
      afterSha256,
      entries: movedEntries.map((e) => ({
        id: e.id,
        at: e.at,
        via: e.via,
        body: normalizeNewlines(e.body).trim(),
      })),
    });
  }

  const currentAfterSha = await sha256Hex(res.nextCurrent);
  const tx: SectionTransaction = {
    schemaVersion: 1,
    operationId,
    type: "append",
    section,
    createdAt: now.toISOString(),
    current: {
      key: curKey,
      beforeSha256: currentBeforeSha,
      afterSha256: currentAfterSha,
    },
    appendedEntry: {
      id: entry.id,
      at: entry.at,
      via: entry.via,
      body: normalizeNewlines(entry.body).trim(),
    },
    archiveMoves,
    result: {
      rotated: true,
      operationId,
      entryId: entry.id,
    },
  };

  // Sanity check determinism before writing any journal.
  const reconstructedCurrent = reconstructCurrentContent(tx, currentContent);
  if ((await sha256Hex(reconstructedCurrent)) !== currentAfterSha) {
    throw new DataFormatError("現行ファイルの決定的再構成ハッシュが一致しません。", {
      key: curKey,
      section,
      reason: "reconstruct_mismatch",
    });
  }

  return {
    needsJournal: true,
    operationId,
    nextCurrent: res.nextCurrent,
    rotated: true,
    transaction: tx,
  };
}

export async function prepareHeaderTransaction(params: {
  storage: StoragePort;
  section: string;
  newHeader: string;
  currentVersioned: { value: string; version: string } | null;
  coveredEntryIds?: string[];
  operationType: HeaderHistoryOperationType;
  proposalDelete?: SectionTransactionProposalDelete;
  now?: Date;
}): Promise<{
  operationId: string;
  archivedCount: number;
  keptCount: number;
  historyKey: string;
  transaction: SectionTransaction;
}> {
  const { storage, section, newHeader, currentVersioned, coveredEntryIds, operationType, proposalDelete } = params;
  validateSectionName(section);
  const normalizedHeader = validateHeaderText(newHeader, { allowEmpty: true, fieldLabel: "冒頭のまとめ" });
  const now = params.now ?? new Date();
  const operationId = createSectionOperationId(now);
  const currentContent = currentVersioned?.value ?? null;
  const curKey = sectionKey(section);

  const res = applyHeaderUpdate(currentContent, normalizedHeader, {
    coveredEntryIds,
    section,
  });

  const currentBeforeSha = currentContent !== null ? await sha256Hex(currentContent) : null;
  const grouped = groupEntriesByUtcMonth(res.movedEntries);
  const archiveMoves: SectionTransactionArchiveMove[] = [];

  for (const [ym, movedEntries] of grouped) {
    const aKey = archiveKey(section, ym);
    const existing = await runStorageOp(() => storage.getVersioned(aKey), {
      hasPendingJournal: false,
      section,
      operationId,
    });
    const beforeContent = existing?.value ?? null;
    const beforeSha256 = beforeContent !== null ? await sha256Hex(beforeContent) : null;
    const afterContent = reconstructArchiveContent(aKey, section, beforeContent, movedEntries);
    const afterSha256 = await sha256Hex(afterContent);
    archiveMoves.push({
      key: aKey,
      beforeSha256,
      afterSha256,
      entries: movedEntries.map((e) => ({
        id: e.id,
        at: e.at,
        via: e.via,
        body: normalizeNewlines(e.body).trim(),
      })),
    });
  }

  const historyKey = headerHistoryKey(section, operationId);
  const historyContent = formatHeaderHistory({
    operationId,
    section,
    updatedAt: now.toISOString(),
    operationType,
    previousHeader: res.previousHeader,
  });
  const historyAfterSha = await sha256Hex(historyContent);
  const currentAfterSha = await sha256Hex(res.nextCurrent);

  const tx: SectionTransaction = {
    schemaVersion: 1,
    operationId,
    type: "header",
    section,
    createdAt: now.toISOString(),
    current: {
      key: curKey,
      beforeSha256: currentBeforeSha,
      afterSha256: currentAfterSha,
    },
    newHeader: normalizedHeader,
    previousHeader: res.previousHeader,
    archiveMoves,
    headerHistory: {
      key: historyKey,
      afterSha256: historyAfterSha,
      content: historyContent,
    },
    ...(proposalDelete ? { proposalDelete } : {}),
    result: {
      archivedCount: res.movedEntries.length,
      keptCount: res.keptEntries.length,
      operationId,
      historyKey,
    },
  };

  const reconstructedCurrent = reconstructCurrentContent(tx, currentContent);
  if ((await sha256Hex(reconstructedCurrent)) !== currentAfterSha) {
    throw new DataFormatError("header 更新後の現行ファイル再構成ハッシュが一致しません。", {
      key: curKey,
      section,
      reason: "reconstruct_mismatch",
    });
  }

  return {
    operationId,
    archivedCount: res.movedEntries.length,
    keptCount: res.keptEntries.length,
    historyKey,
    transaction: tx,
  };
}

/**
 * Create `_system/transactions/<section>.json` strictly only when it does not exist.
 */
export async function createSectionTransactionJournal(
  storage: StoragePort,
  tx: SectionTransaction,
): Promise<void> {
  const jKey = transactionKey(tx.section);
  const created = await runStorageOp(() => storage.putVersioned(jKey, JSON.stringify(tx), null), {
    hasPendingJournal: false,
    section: tx.section,
    operationId: tx.operationId,
  });
  if (created === null) {
    throw new TransactionConflictError(
      {
        section: tx.section,
        operationId: tx.operationId,
        conflictKey: jKey,
        reason: "journal_already_exists",
      },
      `欄「${tx.section}」には既に未完了のトランザクションジャーナル（${jKey}）が存在するため、新しい操作（operationId: ${tx.operationId}）を開始できません。`,
    );
  }
}

export async function pruneHeaderHistoryBestEffort(
  storage: StoragePort,
  section: string,
  limit = HEADER_HISTORY_LIMIT,
): Promise<void> {
  try {
    const keys = await storage.list(headerHistoryPrefix(section));
    if (keys.length <= limit) return;
    const toDelete = keys.slice(0, keys.length - limit);
    for (const k of toDelete) {
      try {
        await storage.delete(k);
      } catch {
        // best effort
      }
    }
  } catch {
    // best effort
  }
}

/**
 * Roll-forward a persisted SectionTransaction journal (spec §3.C steps 4-6):
 *   1. headerHistory (if present)
 *   2. archiveMoves (in order)
 *   3. current (`spaces/<section>.md`)
 *   4. proposalDelete (if present)
 *   5. delete journal (`_system/transactions/<section>.json`)
 *   6. best-effort prune headerHistory to last 5 generations
 *
 * Fully idempotent: re-running after a crash at any boundary converges to the
 * exact intended state without duplicating entries or clobbering manual edits.
 */
export async function executeSectionTransaction(
  storage: StoragePort,
  tx: SectionTransaction,
): Promise<void> {
  const errCtx = {
    hasPendingJournal: true,
    section: tx.section,
    operationId: tx.operationId,
  };

  // Step 4a: headerHistory
  if (tx.headerHistory) {
    const hh = tx.headerHistory;
    const existing = await runStorageOp(() => storage.getVersioned(hh.key), errCtx);
    if (existing !== null) {
      const existingSha = await sha256Hex(existing.value);
      if (existingSha !== hh.afterSha256) {
        throw new TransactionConflictError({
          section: tx.section,
          operationId: tx.operationId,
          conflictKey: hh.key,
          reason: "header_history_hash_mismatch",
        });
      }
    } else {
      const written = await runStorageOp(() => storage.putVersioned(hh.key, hh.content, null), errCtx);
      if (written === null) {
        const reRead = await runStorageOp(() => storage.getVersioned(hh.key), errCtx);
        if (!reRead || (await sha256Hex(reRead.value)) !== hh.afterSha256) {
          throw new TransactionConflictError({
            section: tx.section,
            operationId: tx.operationId,
            conflictKey: hh.key,
            reason: "header_history_put_conflict",
          });
        }
      }
    }
  }

  // Step 4b: archiveMoves
  for (const move of tx.archiveMoves) {
    const current = await runStorageOp(() => storage.getVersioned(move.key), errCtx);
    const currentSha = current !== null ? await sha256Hex(current.value) : null;
    if (currentSha === move.afterSha256) {
      continue;
    }
    if (currentSha === move.beforeSha256) {
      const reconstructed = reconstructArchiveContent(
        move.key,
        tx.section,
        current?.value ?? null,
        move.entries,
        { conflictOperationId: tx.operationId },
      );
      const reconstructedSha = await sha256Hex(reconstructed);
      if (reconstructedSha !== move.afterSha256) {
        throw new TransactionConflictError(
          {
            section: tx.section,
            operationId: tx.operationId,
            conflictKey: move.key,
            reason: "archive_reconstruct_hash_mismatch",
          },
          `欄「${tx.section}」のトランザクション（operationId: ${tx.operationId}）でアーカイブ「${move.key}」の再構成ハッシュが期待値と一致しないため停止しました。自動上書きは行っていません。`,
        );
      }
      const written = await runStorageOp(
        () => storage.putVersioned(move.key, reconstructed, current?.version ?? null),
        errCtx,
      );
      if (written === null) {
        const reRead = await runStorageOp(() => storage.getVersioned(move.key), errCtx);
        const reReadSha = reRead !== null ? await sha256Hex(reRead.value) : null;
        if (
          reReadSha === move.afterSha256 ||
          (reRead !== null && archiveAlreadyContainsAllEntries(move.key, tx.section, reRead.value, move.entries))
        ) {
          continue;
        }
        throw new TransactionConflictError({
          section: tx.section,
          operationId: tx.operationId,
          conflictKey: move.key,
          reason: "archive_etag_conflict",
        });
      }
      continue;
    }

    // Neither beforeSha256 nor afterSha256: archive-only exception when valid v2
    // already includes ALL moved entries with exact ID and content (preserving
    // any manually added sibling entries).
    if (
      current !== null &&
      archiveAlreadyContainsAllEntries(move.key, tx.section, current.value, move.entries)
    ) {
      continue;
    }

    throw new TransactionConflictError({
      section: tx.section,
      operationId: tx.operationId,
      conflictKey: move.key,
      reason: "archive_hash_mismatch",
    });
  }

  // Step 4c: current section file
  {
    const curTarget = tx.current;
    const current = await runStorageOp(() => storage.getVersioned(curTarget.key), errCtx);
    const currentSha = current !== null ? await sha256Hex(current.value) : null;
    if (currentSha !== curTarget.afterSha256) {
      if (currentSha !== curTarget.beforeSha256) {
        throw new TransactionConflictError({
          section: tx.section,
          operationId: tx.operationId,
          conflictKey: curTarget.key,
          reason: "current_hash_mismatch",
        });
      }
      const reconstructed = reconstructCurrentContent(tx, current?.value ?? null);
      const reconstructedSha = await sha256Hex(reconstructed);
      if (reconstructedSha !== curTarget.afterSha256) {
        throw new TransactionConflictError(
          {
            section: tx.section,
            operationId: tx.operationId,
            conflictKey: curTarget.key,
            reason: "current_reconstruct_hash_mismatch",
          },
          `欄「${tx.section}」のトランザクション（operationId: ${tx.operationId}）で現行ファイル「${curTarget.key}」の再構成ハッシュが期待値と一致しないため停止しました。自動上書きは行っていません。`,
        );
      }
      const written = await runStorageOp(
        () => storage.putVersioned(curTarget.key, reconstructed, current?.version ?? null),
        errCtx,
      );
      if (written === null) {
        const reRead = await runStorageOp(() => storage.getVersioned(curTarget.key), errCtx);
        const reReadSha = reRead !== null ? await sha256Hex(reRead.value) : null;
        if (reReadSha !== curTarget.afterSha256) {
          throw new TransactionConflictError({
            section: tx.section,
            operationId: tx.operationId,
            conflictKey: curTarget.key,
            reason: "current_etag_conflict",
          });
        }
      }
    }
  }

  // Step 5: proposalDelete (serialized within the same section DO)
  if (tx.proposalDelete) {
    const pd = tx.proposalDelete;
    const current = await runStorageOp(() => storage.getVersioned(pd.key), errCtx);
    if (current !== null) {
      const currentSha = await sha256Hex(current.value);
      if (currentSha !== pd.beforeSha256) {
        throw new TransactionConflictError(
          {
            section: tx.section,
            operationId: tx.operationId,
            conflictKey: pd.key,
            reason: "proposal_hash_mismatch",
          },
          `欄「${tx.section}」のトランザクション（operationId: ${tx.operationId}）でまとめ案「${pd.key}」が承認開始時の内容と異なるため削除を停止しました。自動上書きは行っていません。`,
        );
      }
      await runStorageOp(() => storage.delete(pd.key), errCtx);
    }
  }

  // Step 6: delete journal
  const jKey = transactionKey(tx.section);
  await runStorageOp(() => storage.delete(jKey), errCtx);

  // Best-effort cleanup of old header history generations beyond limit (5)
  if (tx.headerHistory) {
    await pruneHeaderHistoryBestEffort(storage, tx.section, HEADER_HISTORY_LIMIT);
  }
}

/**
 * Check if `_system/transactions/<section>.json` exists; if so, validate and
 * roll-forward to completion. Caller MUST hold the section mutex / DO lock.
 */
export async function recoverSectionTransaction(
  storage: StoragePort,
  section: string,
): Promise<RecoverTransactionResult> {
  validateSectionName(section);
  const jKey = transactionKey(section);
  const raw = await runStorageOp(() => storage.get(jKey), {
    hasPendingJournal: false,
    section,
  });
  if (raw === null) {
    return { section, status: "noop" };
  }
  const tx = parseSectionTransaction(raw, section, jKey);
  await executeSectionTransaction(storage, tx);
  return {
    section,
    status: "recovered",
    operationId: tx.operationId,
    type: tx.type,
    result: tx.result,
  };
}

/**
 * Inspect all pending transaction journals under `_system/transactions/` for
 * owner diagnostics. Never returns memory body text, headers, or credentials.
 */
export async function inspectPendingTransactions(
  storage: StoragePort,
): Promise<PendingTransactionSummary[]> {
  const summaries = await storage.listDetailed(SYSTEM_TRANSACTIONS_PREFIX);
  const out: PendingTransactionSummary[] = [];
  for (const item of summaries) {
    const section = parseTransactionKey(item.key);
    const raw = await storage.get(item.key);
    if (raw === null) continue;
    const sizeBytes = byteLength(raw);
    if (section === null) {
      out.push({
        key: item.key,
        section: null,
        valid: false,
        operationId: null,
        type: null,
        createdAt: null,
        archiveMoveCount: 0,
        hasHeaderHistory: false,
        hasProposalDelete: false,
        sizeBytes,
        error: "欄名形式が不正なトランザクションキーです（自動削除していません）。",
      });
      continue;
    }
    try {
      const tx = parseSectionTransaction(raw, section, item.key);
      out.push({
        key: item.key,
        section: tx.section,
        valid: true,
        operationId: tx.operationId,
        type: tx.type,
        createdAt: tx.createdAt,
        archiveMoveCount: tx.archiveMoves.length,
        hasHeaderHistory: Boolean(tx.headerHistory),
        hasProposalDelete: Boolean(tx.proposalDelete),
        sizeBytes,
      });
    } catch (err) {
      out.push({
        key: item.key,
        section,
        valid: false,
        operationId: null,
        type: null,
        createdAt: null,
        archiveMoveCount: 0,
        hasHeaderHistory: false,
        hasProposalDelete: false,
        sizeBytes,
        error: err instanceof Error ? err.message : "トランザクションジャーナルの解析に失敗しました。",
      });
    }
  }
  return out;
}
