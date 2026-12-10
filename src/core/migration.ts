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
import { isV2Proposal, type PromotionProposal } from "./promotion.js";

const CURRENT_KEY_RE = /^spaces\/([a-z0-9][a-z0-9-]{0,63})\.md$/;
const STRICT_ARCHIVE_KEY_RE = /^spaces\/archive\/([a-z0-9][a-z0-9-]{0,63})-(\d{4})-(0[1-9]|1[0-2])\.md$/;
const HEADER_PROVENANCE_LIKE_RE = /\[\d{4}-\d{2}-\d{2}T[^\]\n]*\|\s*via:/i;

export type MigrationFileKind = "current" | "archive" | "invalid_archive" | "other";

export interface ParsedMigrationKey {
  key: string;
  kind: MigrationFileKind;
  section: string | null;
  yearMonth: string | null;
}

export function parseMigrationFileKey(key: string): ParsedMigrationKey {
  const cur = CURRENT_KEY_RE.exec(key);
  if (cur) {
    return { key, kind: "current", section: cur[1] as string, yearMonth: null };
  }
  const arch = STRICT_ARCHIVE_KEY_RE.exec(key);
  if (arch) {
    return {
      key,
      kind: "archive",
      section: arch[1] as string,
      yearMonth: `${arch[2]}-${arch[3]}`,
    };
  }
  if (key.startsWith("spaces/archive/")) {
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
