// Pure v1 -> v2 Markdown audit & conversion logic (no storage I/O).
//
// Design contract (spec §3.B & §4.1):
// - Preserves legacy entry timestamp (`at`), provenance (`via`, including legacy
//   uppercase / underscore ids), body, and ordering verbatim.
// - Assigns deterministic migration IDs `ent_mig_<32hex>` derived from
//   (key, index, at, via, body), so identical body entries remain distinct and
//   re-running migration is idempotent.
// - Never includes raw memory body text in audit findings or reports.
// - Does not automatically move archive entries whose month differs from the
//   archive filename; reports `archive_month_mismatch` for owner visibility.
// - Does not delete invalid archive keys; reports `invalid_archive_key`.

import { sha256Hex } from "./auth.js";
import {
  DataFormatError,
  ENTRY_ID_RE,
  FORMAT_V2_MARKER,
  PROVENANCE_RE,
  RESERVED_MARKER_PREFIX,
  containsReservedBoundaryTag,
  hasDisallowedControlChars,
  isValidIsoUtcTimestamp,
  normalizeNewlines,
  parseFile,
  renderFile,
  type Entry,
  type EntryFingerprint,
  type FormatVersion,
} from "./markdown.js";
import {
  isValidStoredProposal,
  isV2Proposal,
  type PromotionProposal,
  type ProposalLoadError,
} from "./promotion.js";
import type { PendingTransactionSummary } from "./section-transaction.js";
import {
  SPACES_ARCHIVE_PREFIX,
  SYSTEM_CONFIG_KEY,
  SYSTEM_MIGRATION_REPORTS_PREFIX,
  SYSTEM_PROPOSALS_PREFIX,
  classifyArchiveKeys,
  createMigrationReportId,
  isValidMigrationReportId,
  migrationReportKey,
  parseArchiveKey,
  parseCurrentSectionKey,
  parseMigrationReportKey,
  parseProposalKey,
  proposalKey,
  sectionKey,
  type InvalidArchiveKey,
  type StoragePort,
} from "./storage.js";
import {
  convertLegacyOrV1ConfigToV2,
  parseStoredConfigJson,
  type ConfigConversionIssue,
  type ConfigMigrationConfirmationKind,
  type ConfigMigrationConfirmations,
} from "./system-config.js";
import {
  VERSION,
  type ConfigIssue,
  type ConfigState,
  type SystemConfig,
  type SystemConfigV2,
} from "./types.js";

const HEADER_PROVENANCE_LIKE_RE = /\[\d{4}-\d{2}-\d{2}T[^\]\n]*\|\s*via:/i;

export type MigrationFileKind = "current" | "archive" | "invalid_archive" | "other";

export interface ParsedMigrationKey {
  key: string;
  kind: MigrationFileKind;
  section: string | null;
  yearMonth: string | null;
}

export function parseMigrationFileKey(key: string): ParsedMigrationKey {
  const cur = parseCurrentSectionKey(key);
  if (cur !== null) {
    return { key, kind: "current", section: cur, yearMonth: null };
  }
  const arch = parseArchiveKey(key);
  if (arch !== null) {
    return {
      key,
      kind: "archive",
      section: arch.section,
      yearMonth: arch.yearMonth,
    };
  }
  if (key.startsWith(SPACES_ARCHIVE_PREFIX)) {
    return { key, kind: "invalid_archive", section: null, yearMonth: null };
  }
  return { key, kind: "other", section: null, yearMonth: null };
}

/**
 * Compute a deterministic v2 migration entry ID (`ent_mig_<32hex>`) from the
 * original object key, 0-based order index, timestamp, provenance, and body.
 */
export async function deterministicMigrationEntryId(params: {
  key: string;
  index: number;
  at: string;
  via: string;
  body: string;
}): Promise<string> {
  const payload = JSON.stringify([
    "ctxbase-mig-v2",
    params.key,
    params.index,
    params.at,
    params.via,
    normalizeNewlines(params.body).trim(),
  ]);
  const digest = await sha256Hex(payload);
  return `ent_mig_${digest.slice(0, 32)}`;
}

export interface ConvertedMarkdownFile {
  key: string;
  formatVersionBefore: FormatVersion;
  content: string;
  entries: Entry[];
  beforeSha256: string;
  afterSha256: string;
  changed: boolean;
}

/**
 * Pure v1 -> v2 conversion for a single Markdown file.
 * Already-v2 files are validated and returned unchanged (`changed: false`).
 * Legacy v1 files keep header, timestamps, `via`, body, and order intact,
 * adding only the v2 header marker and deterministic entry IDs.
 */
export async function convertMarkdownV1ToV2(
  key: string,
  content: string,
): Promise<ConvertedMarkdownFile> {
  const beforeSha256 = await sha256Hex(content);
  const parsedKey = parseMigrationFileKey(key);
  const parsed = parseFile(content, { key, section: parsedKey.section ?? undefined });
  if (parsed.formatVersion === 2) {
    return {
      key,
      formatVersionBefore: 2,
      content,
      entries: parsed.entries,
      beforeSha256,
      afterSha256: beforeSha256,
      changed: false,
    };
  }

  const migratedEntries: Entry[] = [];
  for (let i = 0; i < parsed.entries.length; i++) {
    const e = parsed.entries[i] as Entry;
    if (!isValidIsoUtcTimestamp(e.at)) {
      throw new DataFormatError(`移行対象ファイルに不正な日時が含まれています（index=${i}）。`, {
        key,
        section: parsedKey.section ?? undefined,
        reason: "invalid_timestamp",
      });
    }
    const id = await deterministicMigrationEntryId({
      key,
      index: i,
      at: e.at,
      via: e.via,
      body: e.body,
    });
    migratedEntries.push({
      id,
      at: e.at,
      via: e.via,
      body: normalizeNewlines(e.body).trim(),
    });
  }

  const v2Content = renderFile(parsed.header, migratedEntries);
  // Verify round-trip integrity immediately on the generated v2 document.
  const reparsed = parseFile(v2Content, { key, section: parsedKey.section ?? undefined });
  if (reparsed.entries.length !== migratedEntries.length) {
    throw new DataFormatError("v2 変換後のエントリ件数が変換前と一致しません。", {
      key,
      section: parsedKey.section ?? undefined,
      reason: "conversion_mismatch",
    });
  }
  const afterSha256 = await sha256Hex(v2Content);
  return {
    key,
    formatVersionBefore: 1,
    content: v2Content,
    entries: reparsed.entries,
    beforeSha256,
    afterSha256,
    changed: v2Content !== content,
  };
}

export type MigrationFindingSeverity = "blocking" | "warning";

export type MigrationFindingKind =
  | "unknown_via"
  | "future_timestamp"
  | "out_of_order"
  | "boundary_tag"
  | "header_provenance_like"
  | "archive_month_mismatch"
  | "invalid_archive_key"
  | "cross_file_duplicate_entry_id"
  | "invalid_timestamp"
  | "duplicate_entry_id"
  | "reserved_marker_in_content"
  | "control_char"
  | "invalid_format";

/**
 * Finding surfaced in dry-run migration reports. By design this structure
 * NEVER contains memory body text, header text, or credentials.
 */
export interface MigrationFinding {
  severity: MigrationFindingSeverity;
  kind: MigrationFindingKind;
  key: string;
  section: string | null;
  line?: number;
  at?: string;
  via?: string;
  entryId?: string;
  expectedYearMonth?: string;
  actualYearMonth?: string;
  message: string;
}

export interface MigrationFileAudit {
  key: string;
  kind: MigrationFileKind;
  section: string | null;
  yearMonth: string | null;
  formatVersion: FormatVersion | "invalid";
  entryCount: number;
  beforeSha256: string;
  afterSha256: string | null;
  needsMigration: boolean;
  findings: MigrationFinding[];
}

interface EntryLineInfo {
  index: number;
  line: number;
  id?: string;
  at: string;
  via: string;
  bodyStartLine: number;
  bodyLines: string[];
}

function scanEntryLines(content: string, formatVersion: FormatVersion): {
  headerLines: { line: number; text: string }[];
  entries: EntryLineInfo[];
} {
  const lines = normalizeNewlines(content).split("\n");
  const startIdx = formatVersion === 2 ? 1 : 0;
  let headerEnd = lines.length;
  const entries: EntryLineInfo[] = [];
  let current: EntryLineInfo | null = null;

  for (let i = startIdx; i < lines.length; i++) {
    const line = lines[i] as string;
    const next = i + 1 < lines.length ? (lines[i + 1] as string) : "";
    const afterNext = i + 2 < lines.length ? (lines[i + 2] as string) : "";
    const isBoundary =
      formatVersion === 2
        ? line === "---" && PROVENANCE_RE.test(next) && ENTRY_ID_RE.test(afterNext)
        : line === "---" && PROVENANCE_RE.test(next);

    if (isBoundary) {
      if (headerEnd === lines.length && entries.length === 0 && !current) {
        headerEnd = i;
      }
      if (current) entries.push(current);
      const provMatch = PROVENANCE_RE.exec(next) as RegExpExecArray;
      const idMatch = formatVersion === 2 ? ENTRY_ID_RE.exec(afterNext) : null;
      const consumed = formatVersion === 2 ? 2 : 1;
      const provLineNum = i + 2;
      i += consumed;
      if (i + 1 < lines.length && lines[i + 1] === "") i++;
      current = {
        index: entries.length,
        line: provLineNum,
        id: idMatch ? (idMatch[1] as string) : undefined,
        at: provMatch[1] as string,
        via: provMatch[2] as string,
        bodyStartLine: i + 2,
        bodyLines: [],
      };
      continue;
    }
    if (current) current.bodyLines.push(line);
  }
  if (current) entries.push(current);

  const headerLines: { line: number; text: string }[] = [];
  for (let i = startIdx; i < headerEnd; i++) {
    headerLines.push({ line: i + 1, text: lines[i] as string });
  }
  return { headerLines, entries };
}

export async function auditMarkdownFile(params: {
  key: string;
  content: string;
  knownAgentIds?: Iterable<string>;
  now?: Date;
}): Promise<MigrationFileAudit> {
  const { key, content } = params;
  const parsedKey = parseMigrationFileKey(key);
  const beforeSha256 = await sha256Hex(content);
  const findings: MigrationFinding[] = [];
  const nowMs = (params.now ?? new Date()).getTime();
  const knownAgents = params.knownAgentIds ? new Set([...params.knownAgentIds, "owner"]) : null;

  if (parsedKey.kind === "invalid_archive") {
    findings.push({
      severity: "warning",
      kind: "invalid_archive_key",
      key,
      section: null,
      message: "厳密なアーカイブ形式（spaces/archive/<欄名>-<YYYY-MM>.md）に一致しないキーです（自動削除しません）。",
    });
  }

  const normalized = normalizeNewlines(content);
  const allLines = normalized.split("\n");
  for (let i = 0; i < allLines.length; i++) {
    if (hasDisallowedControlChars(allLines[i] as string)) {
      findings.push({
        severity: "blocking",
        kind: "control_char",
        key,
        section: parsedKey.section,
        line: i + 1,
        message: "タブ・改行以外の制御文字または NUL 文字が含まれています。",
      });
    }
  }

  let parsed;
  try {
    parsed = parseFile(content, { key, section: parsedKey.section ?? undefined });
  } catch (err) {
    if (err instanceof DataFormatError) {
      findings.push({
        severity: "blocking",
        kind:
          err.reason === "duplicate_entry_id"
            ? "duplicate_entry_id"
            : err.reason === "invalid_timestamp"
              ? "invalid_timestamp"
              : "invalid_format",
        key,
        section: parsedKey.section,
        line: err.line,
        message: err.repairHint ? `${err.message} ${err.repairHint}` : err.message,
      });
      return {
        key,
        kind: parsedKey.kind,
        section: parsedKey.section,
        yearMonth: parsedKey.yearMonth,
        formatVersion: "invalid",
        entryCount: 0,
        beforeSha256,
        afterSha256: null,
        needsMigration: false,
        findings,
      };
    }
    throw err;
  }

  const scanned = scanEntryLines(content, parsed.formatVersion);

  // Header checks: provenance-like lines, boundary tags, and unexpected reserved markers.
  for (const hl of scanned.headerLines) {
    if (hl.text.trim().startsWith(RESERVED_MARKER_PREFIX)) {
      findings.push({
        severity: "blocking",
        kind: "reserved_marker_in_content",
        key,
        section: parsedKey.section,
        line: hl.line,
        message: "ヘッダー内に予約マーカー行（<!-- ctxbase:...）が含まれています。",
      });
    }
    if (HEADER_PROVENANCE_LIKE_RE.test(hl.text)) {
      findings.push({
        severity: "warning",
        kind: "header_provenance_like",
        key,
        section: parsedKey.section,
        line: hl.line,
        message: "ヘッダー内に出所行に似た記述が含まれています。",
      });
    }
    if (containsReservedBoundaryTag(hl.text)) {
      findings.push({
        severity: "warning",
        kind: "boundary_tag",
        key,
        section: parsedKey.section,
        line: hl.line,
        message: "ヘッダー内に記憶境界タグが含まれています（AI 応答時に自動で無害化されます）。",
      });
    }
  }

  let prevMs: number | null = null;
  for (const entry of scanned.entries) {
    const validTs = isValidIsoUtcTimestamp(entry.at);
    if (!validTs) {
      findings.push({
        severity: "blocking",
        kind: "invalid_timestamp",
        key,
        section: parsedKey.section,
        line: entry.line,
        at: entry.at,
        via: entry.via,
        entryId: entry.id,
        message: "実在しない日時が記録されています。",
      });
    } else {
      const tsMs = Date.parse(entry.at);
      if (tsMs > nowMs) {
        findings.push({
          severity: "warning",
          kind: "future_timestamp",
          key,
          section: parsedKey.section,
          line: entry.line,
          at: entry.at,
          via: entry.via,
          entryId: entry.id,
          message: "現在時刻より未来の日時が記録されています。",
        });
      }
      if (prevMs !== null && tsMs < prevMs) {
        findings.push({
          severity: "warning",
          kind: "out_of_order",
          key,
          section: parsedKey.section,
          line: entry.line,
          at: entry.at,
          via: entry.via,
          entryId: entry.id,
          message: "直前のエントリより古い日時が並んでいます（順序の逆転）。",
        });
      }
      prevMs = tsMs;

      if (parsedKey.kind === "archive" && parsedKey.yearMonth) {
        const actualYm = entry.at.slice(0, 7);
        if (actualYm !== parsedKey.yearMonth) {
          findings.push({
            severity: "warning",
            kind: "archive_month_mismatch",
            key,
            section: parsedKey.section,
            line: entry.line,
            at: entry.at,
            via: entry.via,
            entryId: entry.id,
            expectedYearMonth: parsedKey.yearMonth,
            actualYearMonth: actualYm,
            message: `アーカイブの年月（${parsedKey.yearMonth}）とエントリの年月（${actualYm}）が異なります（自動移動は行いません）。`,
          });
        }
      }
    }

    if (knownAgents && !knownAgents.has(entry.via)) {
      findings.push({
        severity: "warning",
        kind: "unknown_via",
        key,
        section: parsedKey.section,
        line: entry.line,
        at: entry.at,
        via: entry.via,
        entryId: entry.id,
        message: `設定に存在しない出所（via: ${entry.via}）の記録です。`,
      });
    }

    for (let bi = 0; bi < entry.bodyLines.length; bi++) {
      const bl = entry.bodyLines[bi] as string;
      const lineNum = entry.bodyStartLine + bi;
      if (bl.trim().startsWith(RESERVED_MARKER_PREFIX)) {
        findings.push({
          severity: "blocking",
          kind: "reserved_marker_in_content",
          key,
          section: parsedKey.section,
          line: lineNum,
          at: entry.at,
          via: entry.via,
          entryId: entry.id,
          message: "本文内に予約マーカー行（<!-- ctxbase:...）が含まれています。",
        });
      }
      if (containsReservedBoundaryTag(bl)) {
        findings.push({
          severity: "warning",
          kind: "boundary_tag",
          key,
          section: parsedKey.section,
          line: lineNum,
          at: entry.at,
          via: entry.via,
          entryId: entry.id,
          message: "本文内に記憶境界タグが含まれています（AI 応答時に自動で無害化されます）。",
        });
      }
    }
  }

  const hasBlocking = findings.some((f) => f.severity === "blocking");
  let afterSha256: string | null = null;
  let needsMigration = parsed.formatVersion === 1 && parsedKey.kind !== "invalid_archive" && parsedKey.kind !== "other";

  if (!hasBlocking) {
    if (parsed.formatVersion === 2) {
      afterSha256 = beforeSha256;
      needsMigration = false;
    } else if (needsMigration) {
      const converted = await convertMarkdownV1ToV2(key, content);
      afterSha256 = converted.afterSha256;
    }
  }

  return {
    key,
    kind: parsedKey.kind,
    section: parsedKey.section,
    yearMonth: parsedKey.yearMonth,
    formatVersion: parsed.formatVersion,
    entryCount: parsed.entries.length,
    beforeSha256,
    afterSha256,
    needsMigration,
    findings,
  };
}

export type ProposalMigrationOutcome = "already_v2" | "migrated" | "marked_stale";

export interface MigratedProposalResult {
  proposal: PromotionProposal;
  outcome: ProposalMigrationOutcome;
  reason?: string;
}

/**
 * Migrate a stored proposal to schemaVersion 2 (`sourceEntryIds`).
 * Only migrates when legacy `(at, via)` fingerprints map uniquely to current
 * v2 entries; otherwise marks `status: "stale"` without deleting the draft.
 */
export function migrateProposalToV2(
  proposal: PromotionProposal,
  currentV2Entries: Entry[],
): MigratedProposalResult {
  if (isV2Proposal(proposal)) {
    return {
      proposal: { ...proposal, status: proposal.status ?? "pending" },
      outcome: "already_v2",
    };
  }
  const legacyFingerprints: EntryFingerprint[] = Array.isArray(proposal.sourceEntries)
    ? proposal.sourceEntries
    : [];

  const requiredCounts = new Map<string, number>();
  for (const fp of legacyFingerprints) {
    const k = `${fp.at}|${fp.via}`;
    requiredCounts.set(k, (requiredCounts.get(k) ?? 0) + 1);
  }
  const availableByKey = new Map<string, string[]>();
  for (const e of currentV2Entries) {
    if (!e.id) continue;
    const k = `${e.at}|${e.via}`;
    const list = availableByKey.get(k);
    if (list) list.push(e.id);
    else availableByKey.set(k, [e.id]);
  }

  const matchedIds: string[] = [];
  let unique = legacyFingerprints.length > 0;
  let staleReason = "対象エントリを ID へ一意に対応づけられませんでした。";

  for (const [k, needed] of requiredCounts) {
    const candidates = availableByKey.get(k) ?? [];
    if (candidates.length !== needed) {
      unique = false;
      staleReason =
        candidates.length < needed
          ? "まとめ案の対象エントリの一部が現行ファイルに存在しないため、stale として移行します。"
          : "同一日時・同一出所のエントリが複数あり一意に対応づけられないため、stale として移行します。";
      break;
    }
    matchedIds.push(...candidates);
  }

  const { sourceEntries: _dropLegacy, ...rest } = proposal;
  if (!unique) {
    return {
      proposal: {
        ...rest,
        schemaVersion: 2,
        status: "stale",
        sourceEntryIds: [],
      },
      outcome: "marked_stale",
      reason: staleReason,
    };
  }

  return {
    proposal: {
      ...rest,
      schemaVersion: 2,
      status: "pending",
      sourceEntryIds: matchedIds,
    },
    outcome: "migrated",
  };
}

export interface ProposalMigrationSummary {
  section: string;
  proposalId: string;
  outcome: ProposalMigrationOutcome;
  sourceEntryCount: number;
  reason?: string;
}

export interface MarkdownMigrationAuditReport {
  files: MigrationFileAudit[];
  findings: MigrationFinding[];
  proposals: ProposalMigrationSummary[];
  blockingCount: number;
  warningCount: number;
  canApply: boolean;
}

/**
 * Audit all Markdown files (and optionally proposals) in a bucket for a
 * dry-run migration report. Never includes memory body text or secrets.
 */
export async function auditMarkdownMigration(params: {
  files: Record<string, string>;
  knownAgentIds?: Iterable<string>;
  proposals?: PromotionProposal[];
  now?: Date;
}): Promise<MarkdownMigrationAuditReport> {
  const keys = Object.keys(params.files).sort();
  const fileAudits: MigrationFileAudit[] = [];
  const allFindings: MigrationFinding[] = [];
  const globalEntryIds = new Map<string, { key: string; section: string | null }>();
  const convertedCurrentEntriesBySection = new Map<string, Entry[]>();

  for (const key of keys) {
    const content = params.files[key] as string;
    const audit = await auditMarkdownFile({
      key,
      content,
      knownAgentIds: params.knownAgentIds,
      now: params.now,
    });
    fileAudits.push(audit);
    allFindings.push(...audit.findings);

    if (audit.formatVersion !== "invalid" && audit.kind !== "invalid_archive" && audit.kind !== "other") {
      const hasBlocking = audit.findings.some((f) => f.severity === "blocking");
      if (!hasBlocking) {
        const converted = await convertMarkdownV1ToV2(key, content);
        if (audit.kind === "current" && audit.section) {
          convertedCurrentEntriesBySection.set(audit.section, converted.entries);
        }
        for (const e of converted.entries) {
          if (!e.id) continue;
          const prev = globalEntryIds.get(e.id);
          if (prev && prev.key !== key) {
            const f: MigrationFinding = {
              severity: "warning",
              kind: "cross_file_duplicate_entry_id",
              key,
              section: audit.section,
              at: e.at,
              via: e.via,
              entryId: e.id,
              message: `entry ID（${e.id}）が別ファイル（${prev.key}）と重複しています（検索時は 1 件として扱われます）。`,
            };
            audit.findings.push(f);
            allFindings.push(f);
          } else {
            globalEntryIds.set(e.id, { key, section: audit.section });
          }
        }
      }
    }
  }

  const proposalSummaries: ProposalMigrationSummary[] = [];
  for (const prop of params.proposals ?? []) {
    const entries = convertedCurrentEntriesBySection.get(prop.section) ?? [];
    const res = migrateProposalToV2(prop, entries);
    proposalSummaries.push({
      section: prop.section,
      proposalId: prop.id,
      outcome: res.outcome,
      sourceEntryCount: prop.sourceEntryCount,
      ...(res.reason ? { reason: res.reason } : {}),
    });
  }

  const blockingCount = allFindings.filter((f) => f.severity === "blocking").length;
  const warningCount = allFindings.filter((f) => f.severity === "warning").length;

  return {
    files: fileAudits,
    findings: allFindings,
    proposals: proposalSummaries,
    blockingCount,
    warningCount,
    canApply: blockingCount === 0,
  };
}

export type MigrationObjectResumeState = "needs_apply" | "already_migrated" | "changed_conflict";

/**
 * Three-way resume check specified in spec §4.1 for re-running `migrate apply`
 * with the same dry-run report ID after a partial failure:
 *   1. Current hash === expectedBeforeSha256 -> "needs_apply"
 *   2. Current content is v2 AND current hash === expectedAfterSha256 -> "already_migrated"
 *   3. Anything else (missing, modified concurrently, etc.) -> "changed_conflict"
 */
export async function classifyMigrationObjectState(params: {
  currentContent: string | null;
  expectedBeforeSha256: string;
  expectedAfterSha256: string;
}): Promise<MigrationObjectResumeState> {
  if (params.currentContent === null) return "changed_conflict";
  const currentSha = await sha256Hex(params.currentContent);
  if (currentSha === params.expectedBeforeSha256) return "needs_apply";
  const firstLine = normalizeNewlines(params.currentContent).split("\n")[0] ?? "";
  if (firstLine === FORMAT_V2_MARKER && currentSha === params.expectedAfterSha256) {
    return "already_migrated";
  }
  return "changed_conflict";
}

/**
 * Three-way resume check for JSON objects (proposals & `_system/config.json`)
 * following spec §4.1:
 *   1. Current hash === expectedBeforeSha256 -> "needs_apply"
 *   2. Current JSON satisfies `isV2` AND current hash === expectedAfterSha256 -> "already_migrated"
 *   3. Anything else -> "changed_conflict"
 */
export async function classifyJsonMigrationState(params: {
  currentContent: string | null;
  expectedBeforeSha256: string;
  expectedAfterSha256: string;
  isV2: (content: string) => boolean;
}): Promise<MigrationObjectResumeState> {
  if (params.currentContent === null) return "changed_conflict";
  const currentSha = await sha256Hex(params.currentContent);
  if (currentSha === params.expectedBeforeSha256) return "needs_apply";
  if (currentSha === params.expectedAfterSha256 && params.isV2(params.currentContent)) {
    return "already_migrated";
  }
  return "changed_conflict";
}

// --- Full dry-run report, diagnostics inspection, and resumable apply (spec §4.1) ---

export const MIGRATION_ROLLBACK_NOTICE =
  "移行後は旧バージョンへロールバックできません。移行前バックアップのパスを確認してください。";

export const MIGRATION_PRESERVATION_NOTE =
  "原本の保全は、移行前バックアップ（npm run backup）と本レポート内の旧オブジェクトハッシュ（SHA-256）による同定で行います。";

export const MIGRATION_AUTO_DRAFT_NOTE =
  "自動下書き機能は廃止され、まとめ案はオーナーによる手動生成と外部AI用依頼文コピーのみになります。APIキーが設定されていても自動送信は行われません。";

export const MIGRATION_LEGACY_SECRET_NOTICE =
  "旧 Secret（CTXBASE_CONFIG）は読み取り専用として扱い、移行で _system/config.json（schema v2）を作成します。CTXBASE_CONFIG は自動削除しないため、移行確認後にオーナー判断で整理してください。";

export type MigrationDataFormatSummary = "v1" | "v2" | "mixed" | "empty" | "invalid";
export type MigrationSectionFormatSummary = "v1" | "v2" | "mixed" | "invalid";

export interface MigrationReportIssue {
  severity: "blocker" | "warning";
  category: "markdown" | "config" | "proposal" | "transaction";
  code: string;
  key?: string;
  section?: string | null;
  path?: string;
  line?: number;
  at?: string;
  via?: string;
  confirmationKind?: ConfigMigrationConfirmationKind;
  detail?: Record<string, unknown>;
  message: string;
}

export interface MigrationFileSummary {
  key: string;
  kind: "current" | "archive";
  section: string;
  yearMonth: string | null;
  formatVersion: FormatVersion | "invalid";
  entryCount: number;
  beforeSha256: string;
  afterSha256: string | null;
  needsMigration: boolean;
  findingCount: number;
}

export interface MigrationSectionSummary {
  section: string;
  format: MigrationSectionFormatSummary;
  needsMigration: boolean;
  migrated: boolean;
  current: MigrationFileSummary | null;
  archives: MigrationFileSummary[];
  totalEntryCount: number;
  archiveCount: number;
  findingCount: number;
}

export interface MigrationMarkdownTarget {
  section: string;
  key: string;
  kind: "current" | "archive";
  formatVersion: FormatVersion | "invalid";
  entryCount: number;
  beforeSha256: string;
  afterSha256: string | null;
  needsMigration: boolean;
}

export interface MigrationProposalTarget {
  section: string;
  key: string;
  proposalId: string | null;
  outcome: ProposalMigrationOutcome | "corrupt";
  sourceEntryCount: number;
  beforeSha256: string;
  afterSha256: string | null;
  needsMigration: boolean;
  reason?: string;
}

export interface MigrationConfigIssueSummary {
  severity: "blocker" | "warning";
  path: string;
  code: string;
  message: string;
  confirmationKind?: ConfigMigrationConfirmationKind;
  detail?: Record<string, unknown>;
}

export interface MigrationConfigPlan {
  state: ConfigState;
  schemaVersion: 1 | 2 | null;
  key: "_system/config.json" | "CTXBASE_CONFIG" | null;
  needsMigration: boolean;
  beforeSha256: string | null;
  afterSha256: string | null;
  autoFixes: string[];
  customRegex: {
    present: boolean;
    count: number;
    labels: string[];
  };
  issues: MigrationConfigIssueSummary[];
  legacySecretNotice: string | null;
}

export interface MigrationCompatibilitySummary {
  bearerTokensPreserved: boolean;
  bearerNote: string;
  oauthReauthorizationRequired: boolean;
  oauthReauthorizationScope: {
    required: boolean;
    oauthAgentIds: string[];
    note: string;
  };
  browserReloginRequired: boolean;
  browserReloginNote: string;
  autoDraftRemoved: true;
  autoDraftNote: string;
  rollbackProhibited: true;
  rollbackNotice: string;
  preservationNote: string;
}

export interface MigrationSuspiciousSummary {
  totalCount: number;
  byKind: Record<string, number>;
  items: MigrationFinding[];
}

/**
 * Persisted dry-run migration report (`_system/migration-reports/<report-id>.json`).
 * Security invariant (spec §4.1): NEVER contains memory body text, header text,
 * Bearer tokens/hashes, Secrets, API keys, or custom regex pattern bodies.
 */
export interface MigrationDryRunReport {
  schemaVersion: 1;
  reportId: string;
  reportKey: string;
  createdAt: string;
  appVersion: string;
  currentDataFormat: MigrationDataFormatSummary;
  currentConfigState: ConfigState;
  currentConfigSchema: 1 | 2 | null;
  targetDataFormat: 2;
  targetConfigSchema: 2;
  migrationNeeded: boolean;
  canApply: boolean;
  canApplyWithoutConfirmations: boolean;
  requiredConfirmations: ConfigMigrationConfirmationKind[];
  blockers: MigrationReportIssue[];
  warnings: MigrationReportIssue[];
  suspiciousSummary: MigrationSuspiciousSummary;
  sections: MigrationSectionSummary[];
  invalidArchiveKeys: InvalidArchiveKey[];
  objects: {
    markdown: MigrationMarkdownTarget[];
    proposals: MigrationProposalTarget[];
    config: MigrationConfigPlan;
  };
  compatibility: MigrationCompatibilitySummary;
  pendingJournals: PendingTransactionSummary[];
}

export interface StoredMigrationProposalInput {
  key: string;
  section: string | null;
  rawText: string;
  proposal: PromotionProposal | null;
  error?: ProposalLoadError;
}

function summarizeSectionFormat(files: readonly MigrationFileSummary[]): MigrationSectionFormatSummary {
  if (files.some((f) => f.formatVersion === "invalid")) return "invalid";
  const hasV1 = files.some((f) => f.formatVersion === 1);
  const hasV2 = files.some((f) => f.formatVersion === 2);
  if (hasV1 && hasV2) return "mixed";
  if (hasV1) return "v1";
  return "v2";
}

function summarizeOverallDataFormat(
  files: readonly MigrationFileSummary[],
): MigrationDataFormatSummary {
  if (files.length === 0) return "empty";
  if (files.some((f) => f.formatVersion === "invalid")) return "invalid";
  const hasV1 = files.some((f) => f.formatVersion === 1);
  const hasV2 = files.some((f) => f.formatVersion === 2);
  if (hasV1 && hasV2) return "mixed";
  if (hasV1) return "v1";
  return "v2";
}

function toSafeConfigIssueDetail(issue: ConfigConversionIssue): Record<string, unknown> | undefined {
  if (!issue.detail) return undefined;
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(issue.detail)) {
    if (k === "pattern" || k === "tokenSha256" || k === "secret") continue;
    out[k] = v;
  }
  return Object.keys(out).length > 0 ? out : undefined;
}

/**
 * Pure builder for the full §4.1 dry-run migration report.
 * Never embeds memory bodies, headers, tokens, Bearer hashes, Secrets,
 * API keys, or custom regex pattern bodies.
 */
export async function buildMigrationDryRunReport(params: {
  reportId?: string;
  now?: Date;
  configState: ConfigState;
  configRawText: string | null;
  configRawObject: Record<string, unknown> | null;
  configSystem: SystemConfig | SystemConfigV2 | null;
  configInvalidIssues?: ConfigIssue[];
  configInvalidSource?: "r2" | "legacy" | "input" | null;
  ownerTokenSha256?: string | null;
  markdownFiles: Record<string, string>;
  proposals: StoredMigrationProposalInput[];
  pendingJournals?: PendingTransactionSummary[];
}): Promise<MigrationDryRunReport> {
  const now = params.now ?? new Date();
  const reportId = params.reportId ?? createMigrationReportId(now);
  const reportKey = migrationReportKey(reportId);
  const createdAt = now.toISOString();

  const knownAgentIds = new Set<string>();
  const oauthAgentIds: string[] = [];
  if (params.configSystem) {
    for (const a of params.configSystem.agents) {
      knownAgentIds.add(a.id);
      const kind = a.authKind ?? (a.tokenSha256 ? "bearer" : "oauth");
      if (kind === "oauth") oauthAgentIds.push(a.id);
    }
  } else if (params.configRawObject && Array.isArray(params.configRawObject.agents)) {
    for (const item of params.configRawObject.agents) {
      if (typeof item === "object" && item !== null && typeof (item as { id?: unknown }).id === "string") {
        knownAgentIds.add((item as { id: string }).id);
      }
    }
  }
  oauthAgentIds.sort();

  const blockers: MigrationReportIssue[] = [];
  const warnings: MigrationReportIssue[] = [];
  const requiredConfirmationSet = new Set<ConfigMigrationConfirmationKind>();

  // 1. Pending transaction journals block apply (recover first).
  const pendingJournals = params.pendingJournals ?? [];
  for (const tx of pendingJournals) {
    blockers.push({
      severity: "blocker",
      category: "transaction",
      code: tx.valid ? "pending_journal" : "transaction_invalid",
      key: tx.key,
      section: tx.section,
      message: tx.valid
        ? `欄「${tx.section ?? tx.key}」に未完了のトランザクションジャーナルがあるため移行を適用できません。先に POST /setup/recovery/transactions で復旧してください。`
        : `破損したトランザクションジャーナル（${tx.key}）があるため移行を適用できません。バックアップを取得して確認してください。`,
    });
  }

  // 2. Audit Markdown files (current + archive + invalid archive keys).
  const mdAudit = await auditMarkdownMigration({
    files: params.markdownFiles,
    knownAgentIds: knownAgentIds.size > 0 ? knownAgentIds : undefined,
    now,
  });

  const archiveKeysScan = classifyArchiveKeys(Object.keys(params.markdownFiles));
  const invalidArchiveKeys = archiveKeysScan.invalid;

  const sectionBuckets = new Map<
    string,
    { current: MigrationFileSummary | null; archives: MigrationFileSummary[]; findingCount: number }
  >();
  const allValidFiles: MigrationFileSummary[] = [];

  for (const fa of mdAudit.files) {
    if ((fa.kind === "current" || fa.kind === "archive") && fa.section) {
      const summary: MigrationFileSummary = {
        key: fa.key,
        kind: fa.kind,
        section: fa.section,
        yearMonth: fa.yearMonth,
        formatVersion: fa.formatVersion,
        entryCount: fa.entryCount,
        beforeSha256: fa.beforeSha256,
        afterSha256: fa.afterSha256,
        needsMigration: fa.needsMigration,
        findingCount: fa.findings.length,
      };
      allValidFiles.push(summary);
      let bucket = sectionBuckets.get(fa.section);
      if (!bucket) {
        bucket = { current: null, archives: [], findingCount: 0 };
        sectionBuckets.set(fa.section, bucket);
      }
      if (fa.kind === "current") {
        bucket.current = summary;
      } else {
        bucket.archives.push(summary);
      }
      bucket.findingCount += fa.findings.length;
    }
  }

  // Group Markdown targets strictly section by section (current + archives per section).
  const sections: MigrationSectionSummary[] = [];
  const markdownTargets: MigrationMarkdownTarget[] = [];
  for (const section of [...sectionBuckets.keys()].sort()) {
    const bucket = sectionBuckets.get(section)!;
    bucket.archives.sort((a, b) => (a.key < b.key ? -1 : a.key > b.key ? 1 : 0));
    const secFiles: MigrationFileSummary[] = [];
    if (bucket.current) secFiles.push(bucket.current);
    secFiles.push(...bucket.archives);
    const format = summarizeSectionFormat(secFiles);
    const needsMigration = secFiles.some((f) => f.needsMigration);
    const totalEntryCount = secFiles.reduce((acc, f) => acc + f.entryCount, 0);
    sections.push({
      section,
      format,
      needsMigration,
      migrated: !needsMigration && format === "v2",
      current: bucket.current,
      archives: bucket.archives,
      totalEntryCount,
      archiveCount: bucket.archives.length,
      findingCount: bucket.findingCount,
    });
    for (const f of secFiles) {
      markdownTargets.push({
        section: f.section,
        key: f.key,
        kind: f.kind,
        formatVersion: f.formatVersion,
        entryCount: f.entryCount,
        beforeSha256: f.beforeSha256,
        afterSha256: f.afterSha256,
        needsMigration: f.needsMigration,
      });
    }
  }

  // Map Markdown findings into blockers vs warnings + suspicious summary.
  const suspiciousByKind: Record<string, number> = {};
  for (const f of mdAudit.findings) {
    suspiciousByKind[f.kind] = (suspiciousByKind[f.kind] ?? 0) + 1;
    const issue: MigrationReportIssue = {
      severity: f.severity === "blocking" ? "blocker" : "warning",
      category: "markdown",
      code: f.kind,
      key: f.key,
      section: f.section,
      ...(f.line !== undefined ? { line: f.line } : {}),
      ...(f.at !== undefined ? { at: f.at } : {}),
      ...(f.via !== undefined ? { via: f.via } : {}),
      ...(f.expectedYearMonth || f.actualYearMonth
        ? {
            detail: {
              ...(f.expectedYearMonth ? { expectedYearMonth: f.expectedYearMonth } : {}),
              ...(f.actualYearMonth ? { actualYearMonth: f.actualYearMonth } : {}),
            },
          }
        : {}),
      message: f.message,
    };
    if (issue.severity === "blocker") blockers.push(issue);
    else warnings.push(issue);
  }

  // 3. Audit proposals against converted v2 entries of each section.
  const convertedCurrentEntriesBySection = new Map<string, Entry[]>();
  for (const fa of mdAudit.files) {
    if (
      fa.kind === "current" &&
      fa.section &&
      fa.formatVersion !== "invalid" &&
      !fa.findings.some((f) => f.severity === "blocking")
    ) {
      const content = params.markdownFiles[fa.key];
      if (content !== undefined) {
        const converted = await convertMarkdownV1ToV2(fa.key, content);
        convertedCurrentEntriesBySection.set(fa.section, converted.entries);
      }
    }
  }

  const proposalTargets: MigrationProposalTarget[] = [];
  const sortedProposals = [...params.proposals].sort((a, b) => (a.key < b.key ? -1 : a.key > b.key ? 1 : 0));
  for (const pInput of sortedProposals) {
    const beforeSha256 = await sha256Hex(pInput.rawText);
    if (!pInput.proposal || pInput.error) {
      const msg = pInput.error?.message ?? `まとめ案（${pInput.key}）の形式が破損しているため自動移行できません。`;
      proposalTargets.push({
        section: pInput.section ?? "",
        key: pInput.key,
        proposalId: null,
        outcome: "corrupt",
        sourceEntryCount: 0,
        beforeSha256,
        afterSha256: null,
        needsMigration: false,
        reason: msg,
      });
      warnings.push({
        severity: "warning",
        category: "proposal",
        code: pInput.error?.code ?? "invalid_proposal_schema",
        key: pInput.key,
        section: pInput.section,
        message: `${msg}（自動削除しません。POST /setup/proposals/recover で退避または削除してください）`,
      });
      continue;
    }

    const entries = convertedCurrentEntriesBySection.get(pInput.proposal.section) ?? [];
    const res = migrateProposalToV2(pInput.proposal, entries);
    const needsMigration = res.outcome !== "already_v2";
    const afterSha256 = needsMigration ? await sha256Hex(JSON.stringify(res.proposal)) : beforeSha256;
    proposalTargets.push({
      section: pInput.proposal.section,
      key: pInput.key,
      proposalId: pInput.proposal.id,
      outcome: res.outcome,
      sourceEntryCount: pInput.proposal.sourceEntryCount,
      beforeSha256,
      afterSha256,
      needsMigration,
      ...(res.reason ? { reason: res.reason } : {}),
    });
    if (res.outcome === "marked_stale") {
      warnings.push({
        severity: "warning",
        category: "proposal",
        code: "proposal_marked_stale",
        key: pInput.key,
        section: pInput.proposal.section,
        message: res.reason ?? "まとめ案の対象エントリを ID へ一意に対応づけられないため stale として移行します（自動削除しません）。",
      });
    }
  }

  // 4. Audit config (absent / legacy / v1 / v2 / invalid).
  let configPlan: MigrationConfigPlan;
  let hasBearerBlocker = false;
  if (params.configState === "invalid") {
    const invIssues: MigrationConfigIssueSummary[] = (params.configInvalidIssues ?? []).map((i) => ({
      severity: "blocker",
      path: i.path,
      code: i.code,
      message: i.message,
    }));
    if (invIssues.length === 0) {
      invIssues.push({
        severity: "blocker",
        path: "$",
        code: "config_invalid",
        message: "設定が破損しているため移行できません。",
      });
    }
    const key = params.configInvalidSource === "legacy" ? "CTXBASE_CONFIG" : SYSTEM_CONFIG_KEY;
    for (const ci of invIssues) {
      blockers.push({
        severity: "blocker",
        category: "config",
        code: ci.code,
        key,
        path: ci.path,
        message: ci.message,
      });
    }
    hasBearerBlocker = true;
    configPlan = {
      state: "invalid",
      schemaVersion: null,
      key,
      needsMigration: false,
      beforeSha256: params.configRawText !== null ? await sha256Hex(params.configRawText) : null,
      afterSha256: null,
      autoFixes: [],
      customRegex: { present: false, count: 0, labels: [] },
      issues: invIssues,
      legacySecretNotice: null,
    };
  } else if (params.configState === "v2") {
    const sha = params.configRawText !== null ? await sha256Hex(params.configRawText) : null;
    configPlan = {
      state: "v2",
      schemaVersion: 2,
      key: SYSTEM_CONFIG_KEY,
      needsMigration: false,
      beforeSha256: sha,
      afterSha256: sha,
      autoFixes: [],
      customRegex: { present: false, count: 0, labels: [] },
      issues: [],
      legacySecretNotice: null,
    };
  } else if (params.configState === "absent") {
    configPlan = {
      state: "absent",
      schemaVersion: null,
      key: null,
      needsMigration: false,
      beforeSha256: null,
      afterSha256: null,
      autoFixes: [],
      customRegex: { present: false, count: 0, labels: [] },
      issues: [],
      legacySecretNotice: null,
    };
  } else {
    // v1 or legacy
    const source: "v1" | "legacy" = params.configState === "legacy" ? "legacy" : "v1";
    const key: "_system/config.json" | "CTXBASE_CONFIG" =
      source === "legacy" ? "CTXBASE_CONFIG" : SYSTEM_CONFIG_KEY;
    const rawObj = params.configRawObject ?? {};
    const beforeSha256 = params.configRawText !== null ? await sha256Hex(params.configRawText) : null;

    // First pass: strict check with NO confirmations to surface every confirmable & blocking issue.
    const strictConv = convertLegacyOrV1ConfigToV2(rawObj, {
      source,
      ownerTokenSha256: params.ownerTokenSha256,
    });

    const configIssues: MigrationConfigIssueSummary[] = [];
    for (const issue of strictConv.issues) {
      const safeDetail = toSafeConfigIssueDetail(issue);
      if (
        issue.code === "duplicate_token_hash" ||
        issue.code === "owner_token_hash_collision" ||
        issue.code === "reserved_agent_id"
      ) {
        hasBearerBlocker = true;
      }
      if (issue.confirmationKind) {
        requiredConfirmationSet.add(issue.confirmationKind);
        const item: MigrationConfigIssueSummary = {
          severity: "warning",
          path: issue.path,
          code: issue.code,
          message: issue.message,
          confirmationKind: issue.confirmationKind,
          ...(safeDetail ? { detail: safeDetail } : {}),
        };
        configIssues.push(item);
        warnings.push({
          severity: "warning",
          category: "config",
          code: issue.code,
          key,
          path: issue.path,
          confirmationKind: issue.confirmationKind,
          ...(safeDetail ? { detail: safeDetail } : {}),
          message: issue.message,
        });
      } else {
        const item: MigrationConfigIssueSummary = {
          severity: "blocker",
          path: issue.path,
          code: issue.code,
          message: issue.message,
          ...(safeDetail ? { detail: safeDetail } : {}),
        };
        configIssues.push(item);
        blockers.push({
          severity: "blocker",
          category: "config",
          code: issue.code,
          key,
          path: issue.path,
          ...(safeDetail ? { detail: safeDetail } : {}),
          message: issue.message,
        });
      }
    }

    // Second pass: if no hard blockers in config, compute the deterministic target v2 hash
    // assuming the owner confirms all requiredConfirmations on apply.
    const hasHardConfigBlocker = configIssues.some((ci) => ci.severity === "blocker");
    let afterSha256: string | null = null;
    let effectiveAutoFixes = strictConv.autoFixes;
    if (!hasHardConfigBlocker) {
      const confirmedConv =
        requiredConfirmationSet.size > 0
          ? convertLegacyOrV1ConfigToV2(rawObj, {
              source,
              ownerTokenSha256: params.ownerTokenSha256,
              confirmations: {
                dropCustomRegex: requiredConfirmationSet.has("drop_custom_regex"),
                clampLimits: requiredConfirmationSet.has("clamp_limits"),
                dropUnknownFields: requiredConfirmationSet.has("drop_unknown_fields"),
              },
            })
          : strictConv;
      if (confirmedConv.ok && confirmedConv.config) {
        afterSha256 = await sha256Hex(JSON.stringify(confirmedConv.config));
        effectiveAutoFixes = confirmedConv.autoFixes;
      } else {
        for (const residual of confirmedConv.issues) {
          configIssues.push({
            severity: "blocker",
            path: residual.path,
            code: residual.code,
            message: residual.message,
          });
          blockers.push({
            severity: "blocker",
            category: "config",
            code: residual.code,
            key,
            path: residual.path,
            message: residual.message,
          });
        }
      }
    }

    configPlan = {
      state: source,
      schemaVersion: source === "v1" ? 1 : null,
      key,
      needsMigration: true,
      beforeSha256,
      afterSha256,
      autoFixes: effectiveAutoFixes,
      customRegex: strictConv.customRegex,
      issues: configIssues,
      legacySecretNotice: source === "legacy" ? MIGRATION_LEGACY_SECRET_NOTICE : null,
    };
  }

  const currentDataFormat = summarizeOverallDataFormat(allValidFiles);
  const currentConfigSchema: 1 | 2 | null =
    params.configState === "v2" ? 2 : params.configState === "v1" ? 1 : null;
  const migrationNeeded =
    markdownTargets.some((m) => m.needsMigration) ||
    proposalTargets.some((p) => p.needsMigration) ||
    configPlan.needsMigration;
  const requiredConfirmations = [...requiredConfirmationSet].sort();
  const canApply = blockers.length === 0;
  const canApplyWithoutConfirmations = canApply && requiredConfirmations.length === 0;

  const isLegacyOrV1Upgrade = params.configState === "v1" || params.configState === "legacy";
  const bearerTokensPreserved = !hasBearerBlocker;
  const oauthReauthRequired = isLegacyOrV1Upgrade || migrationNeeded;
  const browserReloginRequired = isLegacyOrV1Upgrade;

  return {
    schemaVersion: 1,
    reportId,
    reportKey,
    createdAt,
    appVersion: VERSION,
    currentDataFormat,
    currentConfigState: params.configState,
    currentConfigSchema,
    targetDataFormat: 2,
    targetConfigSchema: 2,
    migrationNeeded,
    canApply,
    canApplyWithoutConfirmations,
    requiredConfirmations,
    blockers,
    warnings,
    suspiciousSummary: {
      totalCount: mdAudit.findings.length,
      byKind: suspiciousByKind,
      items: mdAudit.findings,
    },
    sections,
    invalidArchiveKeys,
    objects: {
      markdown: markdownTargets,
      proposals: proposalTargets,
      config: configPlan,
    },
    compatibility: {
      bearerTokensPreserved,
      bearerNote: bearerTokensPreserved
        ? "既存の Bearer トークンは移行後もそのまま維持されます（再発行不要）。"
        : "重複ハッシュ・予約名・破損設定の問題を解消するまで Bearer 接続の移行を確定できません。",
      oauthReauthorizationRequired: oauthReauthRequired,
      oauthReauthorizationScope: {
        required: oauthReauthRequired,
        oauthAgentIds,
        note: oauthReauthRequired
          ? "OAuth 接続（client / 認可コードの R2 永続化・resource 束縛移行）は移行後に一回だけ再認可が必要です。"
          : "すでに v2 形式のため移行による追加の OAuth 再認可は不要です。",
      },
      browserReloginRequired,
      browserReloginNote: browserReloginRequired
        ? "オーナーのブラウザセッションは署名鍵導出と epoch 導入により移行後一回だけ再ログインが必要です。"
        : "すでに v2 設定のため移行による追加の再ログインは不要です。",
      autoDraftRemoved: true,
      autoDraftNote: MIGRATION_AUTO_DRAFT_NOTE,
      rollbackProhibited: true,
      rollbackNotice: MIGRATION_ROLLBACK_NOTICE,
      preservationNote: MIGRATION_PRESERVATION_NOTE,
    },
    pendingJournals,
  };
}

const SHA256_HEX_RE = /^[0-9a-f]{64}$/;
const CONFIRMATION_KINDS = new Set<string>(["drop_custom_regex", "clamp_limits", "drop_unknown_fields"]);

/** Validate a stored dry-run report loaded from `_system/migration-reports/<id>.json`. */
export function isValidMigrationDryRunReport(raw: unknown): raw is MigrationDryRunReport {
  if (typeof raw !== "object" || raw === null || Array.isArray(raw)) return false;
  const r = raw as Record<string, unknown>;
  if (r.schemaVersion !== 1) return false;
  if (!isValidMigrationReportId(r.reportId)) return false;
  if (typeof r.reportKey !== "string" || r.reportKey !== migrationReportKey(r.reportId)) return false;
  if (typeof r.createdAt !== "string" || !isValidIsoUtcTimestamp(r.createdAt)) return false;
  if (typeof r.canApply !== "boolean" || typeof r.migrationNeeded !== "boolean") return false;
  if (!Array.isArray(r.blockers) || !Array.isArray(r.warnings)) return false;
  if (
    !Array.isArray(r.requiredConfirmations) ||
    !r.requiredConfirmations.every((c) => typeof c === "string" && CONFIRMATION_KINDS.has(c))
  ) {
    return false;
  }
  if (typeof r.objects !== "object" || r.objects === null || Array.isArray(r.objects)) return false;
  const objs = r.objects as Record<string, unknown>;
  if (!Array.isArray(objs.markdown) || !Array.isArray(objs.proposals)) return false;
  for (const m of objs.markdown) {
    if (typeof m !== "object" || m === null) return false;
    const rec = m as Record<string, unknown>;
    if (
      typeof rec.key !== "string" ||
      typeof rec.section !== "string" ||
      typeof rec.needsMigration !== "boolean" ||
      typeof rec.beforeSha256 !== "string" ||
      !SHA256_HEX_RE.test(rec.beforeSha256)
    ) {
      return false;
    }
    if (rec.afterSha256 !== null && (typeof rec.afterSha256 !== "string" || !SHA256_HEX_RE.test(rec.afterSha256))) {
      return false;
    }
    if (r.canApply && rec.needsMigration && rec.afterSha256 === null) {
      return false;
    }
  }
  for (const p of objs.proposals) {
    if (typeof p !== "object" || p === null) return false;
    const rec = p as Record<string, unknown>;
    if (
      typeof rec.key !== "string" ||
      typeof rec.section !== "string" ||
      typeof rec.needsMigration !== "boolean" ||
      typeof rec.beforeSha256 !== "string" ||
      !SHA256_HEX_RE.test(rec.beforeSha256)
    ) {
      return false;
    }
    if (rec.afterSha256 !== null && (typeof rec.afterSha256 !== "string" || !SHA256_HEX_RE.test(rec.afterSha256))) {
      return false;
    }
    if (r.canApply && rec.needsMigration && rec.afterSha256 === null) {
      return false;
    }
  }
  if (typeof objs.config !== "object" || objs.config === null || Array.isArray(objs.config)) return false;
  const cfg = objs.config as Record<string, unknown>;
  if (typeof cfg.needsMigration !== "boolean") return false;
  if (cfg.beforeSha256 !== null && (typeof cfg.beforeSha256 !== "string" || !SHA256_HEX_RE.test(cfg.beforeSha256))) {
    return false;
  }
  if (cfg.afterSha256 !== null && (typeof cfg.afterSha256 !== "string" || !SHA256_HEX_RE.test(cfg.afterSha256))) {
    return false;
  }
  if (r.canApply && cfg.needsMigration) {
    if (cfg.beforeSha256 === null || cfg.afterSha256 === null) return false;
  }
  return true;
}

// --- Resumable apply engine (spec §4.1, single-file CAS, no transaction journal) ---

export interface MigrationApplyItemResult {
  phase: "markdown" | "proposal" | "config";
  key: string;
  section?: string;
  status: "migrated" | "marked_stale" | "skipped_already_migrated";
  afterSha256: string;
}

export type MigrationApplyOutcome =
  | {
      ok: true;
      reportId: string;
      applied: MigrationApplyItemResult[];
      skipped: MigrationApplyItemResult[];
      sectionsCompleted: string[];
      summary: {
        markdownMigrated: number;
        markdownSkipped: number;
        proposalsMigrated: number;
        proposalsMarkedStale: number;
        proposalsSkipped: number;
        configStatus: "migrated" | "skipped_already_migrated" | "not_needed";
      };
      legacySecretNotice: string | null;
    }
  | {
      ok: false;
      error: "migration_conflict" | "storage_unavailable";
      httpStatus: 409 | 503;
      reportId: string;
      phase: "markdown" | "proposal" | "config";
      conflictKey?: string;
      failedKey?: string;
      section?: string;
      message: string;
      applied: MigrationApplyItemResult[];
      skipped: MigrationApplyItemResult[];
      remaining: Array<{ phase: "markdown" | "proposal" | "config"; key: string; section?: string }>;
      resumableWithSameReportId: boolean;
    };

export async function executeMigrationApply(params: {
  report: MigrationDryRunReport;
  storage: StoragePort;
  ownerTokenSha256?: string | null;
  confirmations?: ConfigMigrationConfirmations;
  readLegacyConfigRaw?: () => string | null;
  saveConfigV2: (config: SystemConfigV2, expectedVersion: string | null) => Promise<{ version: string | null }>;
  onConfigSaved?: () => void;
}): Promise<MigrationApplyOutcome> {
  const { report, storage } = params;
  const applied: MigrationApplyItemResult[] = [];
  const skipped: MigrationApplyItemResult[] = [];

  const mdPending = report.objects.markdown.filter((m) => m.needsMigration);
  const propPending = report.objects.proposals.filter((p) => p.needsMigration);
  const configPending = report.objects.config.needsMigration;

  const buildRemaining = (
    mdStartIdx: number,
    propStartIdx: number,
    includeConfig: boolean,
  ): Array<{ phase: "markdown" | "proposal" | "config"; key: string; section?: string }> => {
    const out: Array<{ phase: "markdown" | "proposal" | "config"; key: string; section?: string }> = [];
    for (let i = mdStartIdx; i < mdPending.length; i++) {
      const m = mdPending[i]!;
      out.push({ phase: "markdown", key: m.key, section: m.section });
    }
    for (let i = propStartIdx; i < propPending.length; i++) {
      const p = propPending[i]!;
      out.push({ phase: "proposal", key: p.key, section: p.section });
    }
    if (includeConfig && configPending) {
      out.push({ phase: "config", key: SYSTEM_CONFIG_KEY });
    }
    return out;
  };

  // Phase 1: Markdown files (ordered section by section: current + archives).
  // Uses single-file `putVersioned` (CAS) directly, NEVER transaction journals (spec §4.1).
  for (let i = 0; i < mdPending.length; i++) {
    const item = mdPending[i]!;
    const expectedAfter = item.afterSha256 as string;
    let live: { value: string; version: string } | null;
    try {
      live = await storage.getVersioned(item.key);
    } catch {
      return {
        ok: false,
        error: "storage_unavailable",
        httpStatus: 503,
        reportId: report.reportId,
        phase: "markdown",
        failedKey: item.key,
        section: item.section,
        message: `ストレージ読み取りエラーのため ${item.key} で移行を中断しました。同じ reportId（${report.reportId}）で再実行すると完了済みオブジェクトをスキップして残りだけを完了できます。`,
        applied,
        skipped,
        remaining: buildRemaining(i, 0, true),
        resumableWithSameReportId: true,
      };
    }

    const state = await classifyMigrationObjectState({
      currentContent: live?.value ?? null,
      expectedBeforeSha256: item.beforeSha256,
      expectedAfterSha256: expectedAfter,
    });

    if (state === "already_migrated") {
      skipped.push({
        phase: "markdown",
        key: item.key,
        section: item.section,
        status: "skipped_already_migrated",
        afterSha256: expectedAfter,
      });
      continue;
    }

    if (state === "changed_conflict" || live === null) {
      return {
        ok: false,
        error: "migration_conflict",
        httpStatus: 409,
        reportId: report.reportId,
        phase: "markdown",
        conflictKey: item.key,
        section: item.section,
        message: `対象ファイル（${item.key}）が dry-run 時から変更されているため移行を停止しました。新しく移行 dry-run を実行し直してください。`,
        applied,
        skipped,
        remaining: buildRemaining(i, 0, true),
        resumableWithSameReportId: false,
      };
    }

    const converted = await convertMarkdownV1ToV2(item.key, live.value);
    if (converted.afterSha256 !== expectedAfter) {
      return {
        ok: false,
        error: "migration_conflict",
        httpStatus: 409,
        reportId: report.reportId,
        phase: "markdown",
        conflictKey: item.key,
        section: item.section,
        message: `対象ファイル（${item.key}）の変換後ハッシュが dry-run レポートの期待値と一致しないため移行を停止しました。新しく移行 dry-run を実行し直してください。`,
        applied,
        skipped,
        remaining: buildRemaining(i, 0, true),
        resumableWithSameReportId: false,
      };
    }

    let written: string | null;
    try {
      written = await storage.putVersioned(item.key, converted.content, live.version);
    } catch {
      return {
        ok: false,
        error: "storage_unavailable",
        httpStatus: 503,
        reportId: report.reportId,
        phase: "markdown",
        failedKey: item.key,
        section: item.section,
        message: `ストレージ書き込みエラーのため ${item.key} で移行を中断しました。同じ reportId（${report.reportId}）で再実行すると完了済みオブジェクトをスキップして残りだけを完了できます。`,
        applied,
        skipped,
        remaining: buildRemaining(i, 0, true),
        resumableWithSameReportId: true,
      };
    }

    if (written === null) {
      // CAS mismatch: check whether another identical apply completed it cleanly.
      try {
        const raced = await storage.get(item.key);
        const racedState = await classifyMigrationObjectState({
          currentContent: raced,
          expectedBeforeSha256: item.beforeSha256,
          expectedAfterSha256: expectedAfter,
        });
        if (racedState === "already_migrated") {
          skipped.push({
            phase: "markdown",
            key: item.key,
            section: item.section,
            status: "skipped_already_migrated",
            afterSha256: expectedAfter,
          });
          continue;
        }
      } catch {
        // fall through to conflict
      }
      return {
        ok: false,
        error: "migration_conflict",
        httpStatus: 409,
        reportId: report.reportId,
        phase: "markdown",
        conflictKey: item.key,
        section: item.section,
        message: `対象ファイル（${item.key}）の書き込み中に外部変更と競合したため移行を停止しました。新しく移行 dry-run を実行し直してください。`,
        applied,
        skipped,
        remaining: buildRemaining(i, 0, true),
        resumableWithSameReportId: false,
      };
    }

    applied.push({
      phase: "markdown",
      key: item.key,
      section: item.section,
      status: "migrated",
      afterSha256: expectedAfter,
    });
  }

  // Phase 2: Proposals (after Markdown files so v2 entry IDs exist).
  for (let i = 0; i < propPending.length; i++) {
    const item = propPending[i]!;
    const expectedAfter = item.afterSha256 as string;
    let live: { value: string; version: string } | null;
    try {
      live = await storage.getVersioned(item.key);
    } catch {
      return {
        ok: false,
        error: "storage_unavailable",
        httpStatus: 503,
        reportId: report.reportId,
        phase: "proposal",
        failedKey: item.key,
        section: item.section,
        message: `ストレージ読み取りエラーのため ${item.key} で移行を中断しました。同じ reportId（${report.reportId}）で再実行すると残りだけを完了できます。`,
        applied,
        skipped,
        remaining: buildRemaining(mdPending.length, i, true),
        resumableWithSameReportId: true,
      };
    }

    const state = await classifyJsonMigrationState({
      currentContent: live?.value ?? null,
      expectedBeforeSha256: item.beforeSha256,
      expectedAfterSha256: expectedAfter,
      isV2: (txt) => {
        try {
          const parsed = JSON.parse(txt);
          return isValidStoredProposal(parsed) && isV2Proposal(parsed);
        } catch {
          return false;
        }
      },
    });

    if (state === "already_migrated") {
      skipped.push({
        phase: "proposal",
        key: item.key,
        section: item.section,
        status: "skipped_already_migrated",
        afterSha256: expectedAfter,
      });
      continue;
    }

    if (state === "changed_conflict" || live === null) {
      return {
        ok: false,
        error: "migration_conflict",
        httpStatus: 409,
        reportId: report.reportId,
        phase: "proposal",
        conflictKey: item.key,
        section: item.section,
        message: `まとめ案（${item.key}）が dry-run 時から変更されているため移行を停止しました。新しく移行 dry-run を実行し直してください。`,
        applied,
        skipped,
        remaining: buildRemaining(mdPending.length, i, true),
        resumableWithSameReportId: false,
      };
    }

    let parsedProposal: PromotionProposal;
    try {
      const rawObj = JSON.parse(live.value);
      if (!isValidStoredProposal(rawObj)) {
        throw new Error("invalid proposal");
      }
      parsedProposal = rawObj;
    } catch {
      return {
        ok: false,
        error: "migration_conflict",
        httpStatus: 409,
        reportId: report.reportId,
        phase: "proposal",
        conflictKey: item.key,
        section: item.section,
        message: `まとめ案（${item.key}）の形式が想定と異なるため移行を停止しました。新しく移行 dry-run を実行し直してください。`,
        applied,
        skipped,
        remaining: buildRemaining(mdPending.length, i, true),
        resumableWithSameReportId: false,
      };
    }

    let v2Entries: Entry[] = [];
    try {
      const curKey = sectionKey(item.section);
      const curRaw = await storage.get(curKey);
      if (curRaw !== null) {
        const parsedCur = parseFile(curRaw, { key: curKey, section: item.section });
        v2Entries = parsedCur.entries;
      }
    } catch {
      return {
        ok: false,
        error: "storage_unavailable",
        httpStatus: 503,
        reportId: report.reportId,
        phase: "proposal",
        failedKey: item.key,
        section: item.section,
        message: `対象欄の読み取りエラーのため ${item.key} で移行を中断しました。同じ reportId（${report.reportId}）で再実行できます。`,
        applied,
        skipped,
        remaining: buildRemaining(mdPending.length, i, true),
        resumableWithSameReportId: true,
      };
    }

    const migrated = migrateProposalToV2(parsedProposal, v2Entries);
    const serialized = JSON.stringify(migrated.proposal);
    const actualAfter = await sha256Hex(serialized);
    if (actualAfter !== expectedAfter) {
      return {
        ok: false,
        error: "migration_conflict",
        httpStatus: 409,
        reportId: report.reportId,
        phase: "proposal",
        conflictKey: item.key,
        section: item.section,
        message: `まとめ案（${item.key}）の変換後ハッシュが dry-run レポートの期待値と一致しないため移行を停止しました。新しく移行 dry-run を実行し直してください。`,
        applied,
        skipped,
        remaining: buildRemaining(mdPending.length, i, true),
        resumableWithSameReportId: false,
      };
    }

    let written: string | null;
    try {
      written = await storage.putVersioned(item.key, serialized, live.version);
    } catch {
      return {
        ok: false,
        error: "storage_unavailable",
        httpStatus: 503,
        reportId: report.reportId,
        phase: "proposal",
        failedKey: item.key,
        section: item.section,
        message: `ストレージ書き込みエラーのため ${item.key} で移行を中断しました。同じ reportId（${report.reportId}）で再実行できます。`,
        applied,
        skipped,
        remaining: buildRemaining(mdPending.length, i, true),
        resumableWithSameReportId: true,
      };
    }

    if (written === null) {
      return {
        ok: false,
        error: "migration_conflict",
        httpStatus: 409,
        reportId: report.reportId,
        phase: "proposal",
        conflictKey: item.key,
        section: item.section,
        message: `まとめ案（${item.key}）の書き込み中に外部変更と競合したため移行を停止しました。新しく移行 dry-run を実行し直してください。`,
        applied,
        skipped,
        remaining: buildRemaining(mdPending.length, i, true),
        resumableWithSameReportId: false,
      };
    }

    applied.push({
      phase: "proposal",
      key: item.key,
      section: item.section,
      status: migrated.outcome === "marked_stale" ? "marked_stale" : "migrated",
      afterSha256: expectedAfter,
    });
  }

  // Phase 3: Configuration (`_system/config.json` v2) last.
  let configStatus: "migrated" | "skipped_already_migrated" | "not_needed" = "not_needed";
  if (configPending) {
    const cfgPlan = report.objects.config;
    const expectedBefore = cfgPlan.beforeSha256 as string;
    const expectedAfter = cfgPlan.afterSha256 as string;
    const source: "v1" | "legacy" = cfgPlan.state === "legacy" ? "legacy" : "v1";

    let liveConfig: { value: string; version: string } | null;
    try {
      liveConfig = await storage.getVersioned(SYSTEM_CONFIG_KEY);
    } catch {
      return {
        ok: false,
        error: "storage_unavailable",
        httpStatus: 503,
        reportId: report.reportId,
        phase: "config",
        failedKey: SYSTEM_CONFIG_KEY,
        message: `設定の読み取りエラーのため ${SYSTEM_CONFIG_KEY} で移行を中断しました。同じ reportId（${report.reportId}）で再実行できます。`,
        applied,
        skipped,
        remaining: buildRemaining(mdPending.length, propPending.length, true),
        resumableWithSameReportId: true,
      };
    }

    const isV2ConfigText = (txt: string) =>
      parseStoredConfigJson(txt, { ownerTokenSha256: params.ownerTokenSha256 }).state === "v2";

    let cfgState: MigrationObjectResumeState;
    let rawSourceText: string | null = null;
    let expectedWriteVersion: string | null = null;

    if (source === "v1") {
      cfgState = await classifyJsonMigrationState({
        currentContent: liveConfig?.value ?? null,
        expectedBeforeSha256: expectedBefore,
        expectedAfterSha256: expectedAfter,
        isV2: isV2ConfigText,
      });
      rawSourceText = liveConfig?.value ?? null;
      expectedWriteVersion = liveConfig?.version ?? null;
    } else {
      // Legacy `CTXBASE_CONFIG`: `_system/config.json` was absent at dry-run.
      if (liveConfig !== null) {
        const liveSha = await sha256Hex(liveConfig.value);
        cfgState =
          liveSha === expectedAfter && isV2ConfigText(liveConfig.value)
            ? "already_migrated"
            : "changed_conflict";
      } else {
        const legacyRaw = params.readLegacyConfigRaw ? params.readLegacyConfigRaw() : null;
        if (legacyRaw !== null && (await sha256Hex(legacyRaw)) === expectedBefore) {
          cfgState = "needs_apply";
          rawSourceText = legacyRaw;
          expectedWriteVersion = null;
        } else {
          cfgState = "changed_conflict";
        }
      }
    }

    if (cfgState === "already_migrated") {
      configStatus = "skipped_already_migrated";
      skipped.push({
        phase: "config",
        key: SYSTEM_CONFIG_KEY,
        status: "skipped_already_migrated",
        afterSha256: expectedAfter,
      });
    } else if (cfgState === "changed_conflict" || rawSourceText === null) {
      return {
        ok: false,
        error: "migration_conflict",
        httpStatus: 409,
        reportId: report.reportId,
        phase: "config",
        conflictKey: source === "legacy" ? "CTXBASE_CONFIG" : SYSTEM_CONFIG_KEY,
        message: "設定が dry-run 時から変更されているため移行を停止しました。新しく移行 dry-run を実行し直してください。",
        applied,
        skipped,
        remaining: buildRemaining(mdPending.length, propPending.length, true),
        resumableWithSameReportId: false,
      };
    } else {
      let rawParsed: Record<string, unknown>;
      try {
        const p = JSON.parse(rawSourceText);
        if (typeof p !== "object" || p === null || Array.isArray(p)) throw new Error("not object");
        rawParsed = p as Record<string, unknown>;
      } catch {
        return {
          ok: false,
          error: "migration_conflict",
          httpStatus: 409,
          reportId: report.reportId,
          phase: "config",
          conflictKey: SYSTEM_CONFIG_KEY,
          message: "設定の JSON 解析に失敗したため移行を停止しました。新しく移行 dry-run を実行し直してください。",
          applied,
          skipped,
          remaining: buildRemaining(mdPending.length, propPending.length, true),
          resumableWithSameReportId: false,
        };
      }

      const converted = convertLegacyOrV1ConfigToV2(rawParsed, {
        source,
        ownerTokenSha256: params.ownerTokenSha256,
        confirmations: params.confirmations,
      });
      if (!converted.ok || !converted.config) {
        return {
          ok: false,
          error: "migration_conflict",
          httpStatus: 409,
          reportId: report.reportId,
          phase: "config",
          conflictKey: SYSTEM_CONFIG_KEY,
          message: "設定の v2 変換に失敗したため移行を停止しました。新しく移行 dry-run を実行し直してください。",
          applied,
          skipped,
          remaining: buildRemaining(mdPending.length, propPending.length, true),
          resumableWithSameReportId: false,
        };
      }

      const actualAfter = await sha256Hex(JSON.stringify(converted.config));
      if (actualAfter !== expectedAfter) {
        return {
          ok: false,
          error: "migration_conflict",
          httpStatus: 409,
          reportId: report.reportId,
          phase: "config",
          conflictKey: SYSTEM_CONFIG_KEY,
          message: "設定の変換後ハッシュが dry-run レポートの期待値と一致しないため移行を停止しました。新しく移行 dry-run を実行し直してください。",
          applied,
          skipped,
          remaining: buildRemaining(mdPending.length, propPending.length, true),
          resumableWithSameReportId: false,
        };
      }

      try {
        await params.saveConfigV2(converted.config, expectedWriteVersion);
        if (params.onConfigSaved) params.onConfigSaved();
      } catch (err) {
        const errCode = (err as { code?: string } | null)?.code;
        if (errCode === "config_conflict") {
          return {
            ok: false,
            error: "migration_conflict",
            httpStatus: 409,
            reportId: report.reportId,
            phase: "config",
            conflictKey: SYSTEM_CONFIG_KEY,
            message: "設定の保存中に外部変更と競合したため移行を停止しました。新しく移行 dry-run を実行し直してください。",
            applied,
            skipped,
            remaining: buildRemaining(mdPending.length, propPending.length, true),
            resumableWithSameReportId: false,
          };
        }
        return {
          ok: false,
          error: "storage_unavailable",
          httpStatus: 503,
          reportId: report.reportId,
          phase: "config",
          failedKey: SYSTEM_CONFIG_KEY,
          message: `設定の保存中にストレージエラーが発生しました。同じ reportId（${report.reportId}）で再実行すると残りだけを完了できます。`,
          applied,
          skipped,
          remaining: buildRemaining(mdPending.length, propPending.length, true),
          resumableWithSameReportId: true,
        };
      }

      configStatus = "migrated";
      applied.push({
        phase: "config",
        key: SYSTEM_CONFIG_KEY,
        status: "migrated",
        afterSha256: expectedAfter,
      });
    }
  }

  const sectionsCompletedSet = new Set<string>();
  for (const s of report.sections) {
    if (s.format !== "invalid") sectionsCompletedSet.add(s.section);
  }
  const markdownMigrated = applied.filter((x) => x.phase === "markdown").length;
  const markdownSkipped = skipped.filter((x) => x.phase === "markdown").length;
  const proposalsMigrated = applied.filter((x) => x.phase === "proposal" && x.status === "migrated").length;
  const proposalsMarkedStale = applied.filter((x) => x.phase === "proposal" && x.status === "marked_stale").length;
  const proposalsSkipped = skipped.filter((x) => x.phase === "proposal").length;

  return {
    ok: true,
    reportId: report.reportId,
    applied,
    skipped,
    sectionsCompleted: [...sectionsCompletedSet].sort(),
    summary: {
      markdownMigrated,
      markdownSkipped,
      proposalsMigrated,
      proposalsMarkedStale,
      proposalsSkipped,
      configStatus,
    },
    legacySecretNotice: report.objects.config.legacySecretNotice,
  };
}

// --- Diagnostics migration progress inspection (no report write, no body text) ---

export interface DiagnosticsMigrationSectionProgress {
  section: string;
  format: MigrationSectionFormatSummary;
  migrated: boolean;
  needsMigration: boolean;
  currentFormat: FormatVersion | "invalid" | null;
  archiveV1Count: number;
  archiveV2Count: number;
  archiveInvalidCount: number;
  totalFiles: number;
  migratedFiles: number;
  pendingFiles: number;
}

export interface DiagnosticsMigrationReportMeta {
  reportId: string;
  key: string;
  createdAt: string | null;
  canApply: boolean | null;
  migrationNeeded: boolean | null;
  corrupt?: boolean;
}

export interface DiagnosticsMigrationProgress {
  required: boolean;
  dataFormat: MigrationDataFormatSummary;
  configState: ConfigState;
  configNeedsMigration: boolean;
  completedSections: string[];
  pendingSections: string[];
  invalidSections: string[];
  sections: DiagnosticsMigrationSectionProgress[];
  objects: {
    totalCount: number;
    migratedCount: number;
    pendingCount: number;
    invalidCount: number;
    pendingKeys: string[];
    invalidKeys: string[];
  };
  proposals: {
    totalCount: number;
    v2Count: number;
    v1Count: number;
    staleCount: number;
    errorCount: number;
    pendingKeys: string[];
  };
  latestReports: DiagnosticsMigrationReportMeta[];
  compatibility: {
    bearerTokensPreserved: boolean;
    bearerNote: string;
    oauthReauthorizationRequired: boolean;
    oauthReauthorizationNote: string;
    browserReloginRequired: boolean;
    autoDraftRemoved: true;
  };
}

async function mapWithConcurrency<T, R>(
  items: readonly T[],
  concurrency: number,
  fn: (item: T) => Promise<R>,
): Promise<R[]> {
  const out: R[] = new Array(items.length);
  for (let i = 0; i < items.length; i += concurrency) {
    const slice = items.slice(i, i + concurrency);
    const chunk = await Promise.all(slice.map(fn));
    for (let j = 0; j < chunk.length; j++) {
      out[i + j] = chunk[j] as R;
    }
  }
  return out;
}

/**
 * Inspect live storage to report section-level and object-level migration progress
 * for `GET /setup/diagnostics` (spec §3.F & §4.1). Never returns memory bodies or secrets.
 */
export async function inspectMigrationProgress(params: {
  storage: StoragePort;
  spaceKeys: readonly string[];
  configState: ConfigState;
  configRawObject: Record<string, unknown> | null;
  ownerTokenSha256?: string | null;
  proposals: readonly PromotionProposal[];
  proposalErrors: readonly ProposalLoadError[];
  maxReports?: number;
}): Promise<DiagnosticsMigrationProgress> {
  const { storage } = params;
  const maxReports = params.maxReports ?? 10;

  const targetMdKeys: Array<{ key: string; kind: "current" | "archive"; section: string }> = [];
  for (const key of params.spaceKeys) {
    const cur = parseCurrentSectionKey(key);
    if (cur !== null) {
      targetMdKeys.push({ key, kind: "current", section: cur });
      continue;
    }
    const arch = parseArchiveKey(key);
    if (arch !== null) {
      targetMdKeys.push({ key, kind: "archive", section: arch.section });
    }
  }
  targetMdKeys.sort((a, b) => (a.key < b.key ? -1 : a.key > b.key ? 1 : 0));

  const inspectedFiles = await mapWithConcurrency(targetMdKeys, 8, async (item) => {
    const raw = await storage.get(item.key);
    if (raw === null) return null;
    try {
      const parsed = parseFile(raw, { key: item.key, section: item.section });
      return { ...item, formatVersion: parsed.formatVersion as FormatVersion | "invalid" };
    } catch {
      return { ...item, formatVersion: "invalid" as const };
    }
  });

  const sectionMap = new Map<
    string,
    {
      currentFormat: FormatVersion | "invalid" | null;
      archiveV1Count: number;
      archiveV2Count: number;
      archiveInvalidCount: number;
      totalFiles: number;
      migratedFiles: number;
      pendingFiles: number;
    }
  >();

  let mdV1Count = 0;
  let mdV2Count = 0;
  let mdInvalidCount = 0;
  const pendingKeys: string[] = [];
  const invalidKeys: string[] = [];

  for (const item of inspectedFiles) {
    if (!item) continue;
    let bucket = sectionMap.get(item.section);
    if (!bucket) {
      bucket = {
        currentFormat: null,
        archiveV1Count: 0,
        archiveV2Count: 0,
        archiveInvalidCount: 0,
        totalFiles: 0,
        migratedFiles: 0,
        pendingFiles: 0,
      };
      sectionMap.set(item.section, bucket);
    }
    bucket.totalFiles++;
    if (item.kind === "current") {
      bucket.currentFormat = item.formatVersion;
    } else if (item.formatVersion === 1) {
      bucket.archiveV1Count++;
    } else if (item.formatVersion === 2) {
      bucket.archiveV2Count++;
    } else {
      bucket.archiveInvalidCount++;
    }

    if (item.formatVersion === 2) {
      mdV2Count++;
      bucket.migratedFiles++;
    } else if (item.formatVersion === 1) {
      mdV1Count++;
      bucket.pendingFiles++;
      pendingKeys.push(item.key);
    } else {
      mdInvalidCount++;
      invalidKeys.push(item.key);
    }
  }

  const sections: DiagnosticsMigrationSectionProgress[] = [];
  const completedSections: string[] = [];
  const pendingSections: string[] = [];
  const invalidSections: string[] = [];

  for (const section of [...sectionMap.keys()].sort()) {
    const b = sectionMap.get(section)!;
    const hasInvalid = b.currentFormat === "invalid" || b.archiveInvalidCount > 0;
    const hasV1 = b.currentFormat === 1 || b.archiveV1Count > 0;
    const hasV2 = b.currentFormat === 2 || b.archiveV2Count > 0;
    const format: MigrationSectionFormatSummary = hasInvalid
      ? "invalid"
      : hasV1 && hasV2
        ? "mixed"
        : hasV1
          ? "v1"
          : "v2";
    const needsMigration = b.pendingFiles > 0;
    const migrated = !hasInvalid && !needsMigration && b.totalFiles > 0;
    if (hasInvalid) invalidSections.push(section);
    else if (needsMigration) pendingSections.push(section);
    else if (migrated) completedSections.push(section);

    sections.push({
      section,
      format,
      migrated,
      needsMigration,
      currentFormat: b.currentFormat,
      archiveV1Count: b.archiveV1Count,
      archiveV2Count: b.archiveV2Count,
      archiveInvalidCount: b.archiveInvalidCount,
      totalFiles: b.totalFiles,
      migratedFiles: b.migratedFiles,
      pendingFiles: b.pendingFiles,
    });
  }

  // Proposals status
  let propV2Count = 0;
  let propV1Count = 0;
  let propStaleCount = 0;
  const proposalPendingKeys: string[] = [];
  for (const p of params.proposals) {
    if (isV2Proposal(p)) {
      propV2Count++;
      if (p.status === "stale") propStaleCount++;
    } else {
      propV1Count++;
      const k = proposalKey(p.section);
      proposalPendingKeys.push(k);
      pendingKeys.push(k);
    }
  }
  for (const pe of params.proposalErrors) {
    invalidKeys.push(pe.key);
  }

  // Config status
  const configNeedsMigration = params.configState === "v1" || params.configState === "legacy";
  if (configNeedsMigration) {
    pendingKeys.push(params.configState === "legacy" ? "CTXBASE_CONFIG" : SYSTEM_CONFIG_KEY);
  } else if (params.configState === "invalid") {
    invalidKeys.push(SYSTEM_CONFIG_KEY);
  }

  const totalCount =
    mdV1Count +
    mdV2Count +
    mdInvalidCount +
    params.proposals.length +
    params.proposalErrors.length +
    (params.configState === "absent" ? 0 : 1);
  const migratedCount =
    mdV2Count + propV2Count + (params.configState === "v2" ? 1 : 0);
  const pendingCount = mdV1Count + propV1Count + (configNeedsMigration ? 1 : 0);
  const invalidCount =
    mdInvalidCount + params.proposalErrors.length + (params.configState === "invalid" ? 1 : 0);

  const dataFormat: MigrationDataFormatSummary =
    mdV1Count + mdV2Count + mdInvalidCount === 0
      ? "empty"
      : mdInvalidCount > 0
        ? "invalid"
        : mdV1Count > 0 && mdV2Count > 0
          ? "mixed"
          : mdV1Count > 0
            ? "v1"
            : "v2";

  // Check Bearer compatibility (false only if config invalid or has duplicate/owner hash collision or reserved agent)
  let bearerTokensPreserved = params.configState !== "invalid";
  if (configNeedsMigration && params.configRawObject) {
    const conv = convertLegacyOrV1ConfigToV2(params.configRawObject, {
      source: params.configState === "legacy" ? "legacy" : "v1",
      ownerTokenSha256: params.ownerTokenSha256,
    });
    if (
      conv.issues.some(
        (i) =>
          i.code === "duplicate_token_hash" ||
          i.code === "owner_token_hash_collision" ||
          i.code === "reserved_agent_id",
      )
    ) {
      bearerTokensPreserved = false;
    }
  }

  // Recent migration reports metadata
  const reportKeys = await storage.list(SYSTEM_MIGRATION_REPORTS_PREFIX);
  const recentKeys = [...reportKeys].reverse().slice(0, maxReports);
  const latestReports = await mapWithConcurrency(recentKeys, 8, async (key): Promise<DiagnosticsMigrationReportMeta> => {
    const idFromKey = parseMigrationReportKey(key) ?? key.slice(SYSTEM_MIGRATION_REPORTS_PREFIX.length).replace(/\.json$/, "");
    const raw = await storage.get(key);
    if (raw === null) {
      return { reportId: idFromKey, key, createdAt: null, canApply: null, migrationNeeded: null, corrupt: true };
    }
    try {
      const parsed = JSON.parse(raw) as Partial<MigrationDryRunReport>;
      return {
        reportId: typeof parsed.reportId === "string" ? parsed.reportId : idFromKey,
        key,
        createdAt: typeof parsed.createdAt === "string" ? parsed.createdAt : null,
        canApply: typeof parsed.canApply === "boolean" ? parsed.canApply : null,
        migrationNeeded: typeof parsed.migrationNeeded === "boolean" ? parsed.migrationNeeded : null,
      };
    } catch {
      return { reportId: idFromKey, key, createdAt: null, canApply: null, migrationNeeded: null, corrupt: true };
    }
  });

  const required = pendingCount > 0;
  const oauthReauthorizationRequired = required || configNeedsMigration;
  const browserReloginRequired = configNeedsMigration;

  return {
    required,
    dataFormat,
    configState: params.configState,
    configNeedsMigration,
    completedSections,
    pendingSections,
    invalidSections,
    sections,
    objects: {
      totalCount,
      migratedCount,
      pendingCount,
      invalidCount,
      pendingKeys: pendingKeys.sort(),
      invalidKeys: invalidKeys.sort(),
    },
    proposals: {
      totalCount: params.proposals.length,
      v2Count: propV2Count,
      v1Count: propV1Count,
      staleCount: propStaleCount,
      errorCount: params.proposalErrors.length,
      pendingKeys: proposalPendingKeys.sort(),
    },
    latestReports,
    compatibility: {
      bearerTokensPreserved,
      bearerNote: bearerTokensPreserved
        ? "既存 Bearer トークンは移行後も継続利用できます。"
        : "設定に破損・重複ハッシュ・予約名があるため修正が必要です。",
      oauthReauthorizationRequired,
      oauthReauthorizationNote: oauthReauthorizationRequired
        ? "OAuth クライアントは移行後に一回だけ再認可が必要です。"
        : "移行に伴う OAuth 再認可は完了済みまたは不要です。",
      browserReloginRequired,
      autoDraftRemoved: true,
    },
  };
}

/**
 * Helper to load all proposal raw texts and parsed statuses for migration dry-run.
 */
export async function loadRawProposalsForMigration(
  storage: StoragePort,
): Promise<StoredMigrationProposalInput[]> {
  const keys = await storage.list(SYSTEM_PROPOSALS_PREFIX);
  const loaded = await mapWithConcurrency(keys, 8, async (key): Promise<StoredMigrationProposalInput | null> => {
    const rawText = await storage.get(key);
    if (rawText === null) return null;
    const section = parseProposalKey(key);
    if (section === null) {
      return {
        key,
        section: null,
        rawText,
        proposal: null,
        error: {
          section: null,
          key,
          code: "invalid_proposal_key",
          message: `まとめ案のキー形式が不正です: ${key}`,
        },
      };
    }
    let parsed: unknown;
    try {
      parsed = JSON.parse(rawText);
    } catch {
      return {
        key,
        section,
        rawText,
        proposal: null,
        error: {
          section,
          key,
          code: "invalid_proposal_json",
          message: `まとめ案（${key}）の JSON 構文が壊れています。`,
        },
      };
    }
    if (!isValidStoredProposal(parsed) || parsed.section !== section) {
      return {
        key,
        section,
        rawText,
        proposal: null,
        error: {
          section,
          key,
          code: "invalid_proposal_schema",
          message: `まとめ案（${key}）の構造が不正です。`,
        },
      };
    }
    return {
      key,
      section,
      rawText,
      proposal: parsed,
    };
  });
  return loaded.filter((x): x is StoredMigrationProposalInput => x !== null);
}
