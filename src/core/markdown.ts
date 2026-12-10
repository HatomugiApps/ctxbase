// Markdown canonical format v2 for section files (with read-only v1 compatibility).
//
// A v2 section file is:
//   <!-- ctxbase:format=2 -->
//   <header>            -- human-managed fixed part (title, notes). Preserved across rotation.
//
//   ---
//   [2026-12-10T07:36:00.000Z | via: claude-code]
//   <!-- ctxbase:entry=ent_... -->
//
//   <entry body>
//
// Entries are append-only. Headings inside a file are NOT access-control
// boundaries; the file (section) is the only boundary (see acl.ts).

import {
  CtxbaseError,
  DEFAULT_MAX_ENTRY_CHARS,
  MAX_HEADER_BYTES,
  MigrationRequiredError,
  ReservedStructureError,
  ValidationError,
  type ArchiveOptions,
} from "./types.js";

export type FormatVersion = 1 | 2;

export const FORMAT_V2_MARKER = "<!-- ctxbase:format=2 -->";
export const RESERVED_MARKER_PREFIX = "<!-- ctxbase:";

/**
 * Strict provenance line pattern shared across parser and reservation guard.
 * Preserves legacy uppercase/underscore `via` values during v1 reading/migration.
 */
export const PROVENANCE_RE =
  /^\[(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{3})?Z) \| via: ([A-Za-z0-9][A-Za-z0-9_-]*)\]$/;

const PROVENANCE_VIA_RE = /^[A-Za-z0-9][A-Za-z0-9_-]*$/;
const ISO_UTC_PARTS_RE = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.(\d{3}))?Z$/;
const FORMAT_MARKER_RE = /^<!-- ctxbase:format=(.+) -->$/;
export const ENTRY_ID_RE = /^<!-- ctxbase:entry=(ent_[A-Za-z0-9][A-Za-z0-9_-]{0,127}) -->$/;
const VALID_ENTRY_ID_RE = /^ent_[A-Za-z0-9][A-Za-z0-9_-]{0,127}$/;

/** Control characters other than horizontal tab (\t) and line feed (\n). */
const DISALLOWED_CONTROL_CHAR_RE = /[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]/;

/**
 * Memory boundary tags wrapped around untrusted memory content in model prompts
 * and MCP responses. Stored verbatim in canonical Markdown; escaped on output
 * right before returning to any AI/LLM via `escapeReservedTagsForModel`.
 */
const RESERVED_BOUNDARY_TAG_RE =
  /<(\s*\/?\s*(?:memory_entries|current_header|section_entries)(?=[\s/>]|$))/gi;

export interface Entry {
  /** Server-assigned unique ID (`ent_<uuid>` or `ent_mig_<32hex>`). Undefined only for legacy v1 entries. */
  id?: string;
  /** ISO 8601 UTC timestamp assigned by the server. */
  at: string;
  /** Agent id assigned by the server from credentials (never from client input). */
  via: string;
  body: string;
}

export interface ParsedFile {
  formatVersion: FormatVersion;
  /** Everything before the first entry (may be empty). */
  header: string;
  entries: Entry[];
}

export interface DataFormatErrorDetails {
  key?: string;
  section?: string;
  line?: number;
  reason?: string;
  repairHint?: string;
}

export class DataFormatError extends CtxbaseError {
  readonly key?: string;
  readonly section?: string;
  readonly line?: number;
  readonly reason?: string;
  readonly repairHint?: string;

  constructor(message: string, details?: DataFormatErrorDetails) {
    super("data_format_invalid", message);
    this.key = details?.key;
    this.section = details?.section;
    this.line = details?.line;
    this.reason = details?.reason;
    this.repairHint = details?.repairHint;
  }
}

export interface ParseFileOptions {
  key?: string;
  section?: string;
}

export function normalizeNewlines(text: string): string {
  return text.replace(/\r\n/g, "\n").replace(/\r/g, "\n");
}

export function hasDisallowedControlChars(text: string): boolean {
  return DISALLOWED_CONTROL_CHAR_RE.test(text);
}

/**
 * Normalize CRLF/CR to LF and reject NUL and control characters other than
 * tab and newline. Never echoes the input text in errors.
 */
export function normalizeTextInput(text: string, fieldLabel = "入力"): string {
  if (typeof text !== "string") {
    throw new ValidationError(`${fieldLabel}は文字列で指定してください。`);
  }
  const normalized = normalizeNewlines(text);
  if (hasDisallowedControlChars(normalized)) {
    throw new ValidationError(`${fieldLabel}にタブ・改行以外の制御文字または NUL 文字は含められません。`);
  }
  return normalized;
}

export function isValidIsoUtcTimestamp(iso: string): boolean {
  const m = ISO_UTC_PARTS_RE.exec(iso);
  if (!m) return false;
  const year = Number(m[1]);
  const month = Number(m[2]);
  const day = Number(m[3]);
  const hour = Number(m[4]);
  const minute = Number(m[5]);
  const second = Number(m[6]);
  const ms = m[7] ? Number(m[7]) : 0;
  if (month < 1 || month > 12 || day < 1 || day > 31) return false;
  if (hour > 23 || minute > 59 || second > 59) return false;
  const d = new Date(Date.UTC(year, month - 1, day, hour, minute, second, ms));
  return (
    d.getUTCFullYear() === year &&
    d.getUTCMonth() === month - 1 &&
    d.getUTCDate() === day &&
    d.getUTCHours() === hour &&
    d.getUTCMinutes() === minute &&
    d.getUTCSeconds() === second &&
    d.getUTCMilliseconds() === ms
  );
}

export function isValidEntryId(id: unknown): id is string {
  return typeof id === "string" && VALID_ENTRY_ID_RE.test(id);
}

export function createEntryId(): string {
  return `ent_${crypto.randomUUID()}`;
}

/**
 * Reject strictly the two reserved structures that break or spoof v2 entry framing:
 *   1. A line whose trimmed start begins with `<!-- ctxbase:` (even inside code blocks).
 *   2. `---` immediately followed by a strict `PROVENANCE_RE` line.
 *
 * Ordinary horizontal rules, non-matching `via:` prose, code-block Markdown examples,
 * and memory boundary tags (`<memory_entries>` etc.) are deliberately allowed here.
 */
export function assertNoReservedMemoryStructure(normalizedText: string, fieldLabel = "本文"): void {
  const lines = normalizedText.split("\n");
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i] as string;
    if (line.trim().startsWith(RESERVED_MARKER_PREFIX)) {
      throw new ReservedStructureError(
        "reserved_marker",
        `${fieldLabel}に予約マーカー行（<!-- ctxbase:...）を含めることはできません。`,
      );
    }
    if (line === "---" && i + 1 < lines.length && PROVENANCE_RE.test(lines[i + 1] as string)) {
      throw new ReservedStructureError(
        "fake_provenance",
        `${fieldLabel}にエントリ区切り形式（--- の直後に [ISO日時 | via: ...]）を含めることはできません。`,
      );
    }
  }
}

/**
 * Escape memory boundary tags (`<memory_entries>`, `<current_header>`,
 * `<section_entries>`, and their closing tags, case-insensitively) right before
 * returning content to any connected AI or LLM prompt. Canonical stored Markdown
 * is never mutated.
 */
export function escapeReservedTagsForModel(text: string): string {
  return text.replace(RESERVED_BOUNDARY_TAG_RE, "&lt;$1");
}

export function containsReservedBoundaryTag(text: string): boolean {
  RESERVED_BOUNDARY_TAG_RE.lastIndex = 0;
  return RESERVED_BOUNDARY_TAG_RE.test(text);
}

export function validateEntryBody(text: string, maxChars = DEFAULT_MAX_ENTRY_CHARS): string {
  const normalized = normalizeTextInput(text ?? "", "本文");
  const body = normalized.trim();
  if (!body) {
    throw new ValidationError("text が空です。");
  }
  if (body.length > maxChars) {
    throw new ValidationError(`text が長すぎます（上限 ${maxChars} 文字）。`);
  }
  assertNoReservedMemoryStructure(body, "本文");
  return body;
}

export interface ValidateHeaderOptions {
  allowEmpty?: boolean;
  maxBytes?: number;
  fieldLabel?: string;
}

export function validateHeaderText(header: string, opts?: ValidateHeaderOptions): string {
  const fieldLabel = opts?.fieldLabel ?? "冒頭のまとめ";
  const allowEmpty = opts?.allowEmpty ?? true;
  const maxBytes = opts?.maxBytes ?? MAX_HEADER_BYTES;
  const normalized = normalizeTextInput(header, fieldLabel);
  if (!allowEmpty && normalized.trim().length === 0) {
    throw new ValidationError(`${fieldLabel}が空です。`);
  }
  if (byteLength(normalized) > maxBytes) {
    throw new ValidationError(`${fieldLabel}が長すぎます（上限 ${maxBytes} バイト）。`);
  }
  assertNoReservedMemoryStructure(normalized, fieldLabel);
  return normalized.trimEnd();
}

export function formatEntry(entry: Entry): string {
  if (!isValidEntryId(entry.id)) {
    throw new DataFormatError("entry ID が未設定または不正です。", { reason: "invalid_entry_id" });
  }
  if (!isValidIsoUtcTimestamp(entry.at)) {
    throw new DataFormatError(`entry の日時形式が不正です: ${entry.at}`, { reason: "invalid_timestamp" });
  }
  if (!PROVENANCE_VIA_RE.test(entry.via)) {
    throw new DataFormatError(`entry の出所（via）形式が不正です: ${entry.via}`, { reason: "invalid_via" });
  }
  const body = normalizeNewlines(entry.body).trim();
  return `---\n[${entry.at} | via: ${entry.via}]\n<!-- ctxbase:entry=${entry.id} -->\n\n${body}\n`;
}

/**
 * Render an entry for read/search/prompt presentation, tolerating legacy v1 entries
 * that do not yet have an `id`.
 */
export function formatEntryForDisplay(entry: Entry): string {
  if (isValidEntryId(entry.id)) {
    return `---\n[${entry.at} | via: ${entry.via}]\n<!-- ctxbase:entry=${entry.id} -->\n\n${normalizeNewlines(entry.body).trim()}\n`;
  }
  return `---\n[${entry.at} | via: ${entry.via}]\n\n${normalizeNewlines(entry.body).trim()}\n`;
}

export function parseFile(content: string, opts?: ParseFileOptions): ParsedFile {
  const normalized = normalizeNewlines(content);
  const lines = normalized.split("\n");
  const firstLine = lines[0] ?? "";

  if (firstLine === FORMAT_V2_MARKER) {
    return parseV2Lines(lines, opts);
  }
  const fmtMatch = FORMAT_MARKER_RE.exec(firstLine.trim());
  if (fmtMatch) {
    throw new DataFormatError(`未対応または不正なデータ形式マーカーです（1行目）。`, {
      key: opts?.key,
      section: opts?.section,
      line: 1,
      reason: "unsupported_format_version",
      repairHint: `1行目は「${FORMAT_V2_MARKER}」と完全一致させてください。`,
    });
  }
  return parseV1Lines(normalized, lines);
}

function parseV2Lines(lines: string[], opts?: ParseFileOptions): ParsedFile {
  const entries: Entry[] = [];
  const seenIds = new Map<string, number>();
  let headerEnd = lines.length;
  let current: { id: string; at: string; via: string; bodyLines: string[] } | null = null;

  const flush = () => {
    if (current) {
      entries.push({
        id: current.id,
        at: current.at,
        via: current.via,
        body: current.bodyLines.join("\n").trim(),
      });
      current = null;
    }
  };

  for (let i = 1; i < lines.length; i++) {
    const line = lines[i] as string;
    const next = i + 1 < lines.length ? (lines[i + 1] as string) : "";
    const afterNext = i + 2 < lines.length ? (lines[i + 2] as string) : "";
    if (line === "---" && PROVENANCE_RE.test(next) && ENTRY_ID_RE.test(afterNext)) {
      const provMatch = PROVENANCE_RE.exec(next) as RegExpExecArray;
      const idMatch = ENTRY_ID_RE.exec(afterNext) as RegExpExecArray;
      const at = provMatch[1] as string;
      const via = provMatch[2] as string;
      const id = idMatch[1] as string;

      if (!isValidIsoUtcTimestamp(at)) {
        throw new DataFormatError(`不正な日時が含まれています（${i + 2}行目）。`, {
          key: opts?.key,
          section: opts?.section,
          line: i + 2,
          reason: "invalid_timestamp",
          repairHint: "該当行の UTC 日時（YYYY-MM-DDTHH:MM:SSZ）を実在する日時へ修正してください。",
        });
      }
      const prevLine = seenIds.get(id);
      if (prevLine !== undefined) {
        throw new DataFormatError(
          `同じファイル内で entry ID（${id}）が重複しています（${prevLine}行目と${i + 3}行目）。`,
          {
            key: opts?.key,
            section: opts?.section,
            line: i + 3,
            reason: "duplicate_entry_id",
            repairHint:
              "重複した複製エントリを削除するか、複製側の「<!-- ctxbase:entry=... -->」行を削除して通常本文に戻してください。",
          },
        );
      }
      seenIds.set(id, i + 3);

      if (headerEnd === lines.length && entries.length === 0 && !current) {
        headerEnd = i;
      }
      flush();
      current = { id, at, via, bodyLines: [] };
      i += 2; // consume provenance line and entry ID line
      if (i + 1 < lines.length && lines[i + 1] === "") i++;
      continue;
    }
    if (current) current.bodyLines.push(line);
  }
  flush();

  const rawHeader = lines.slice(1, headerEnd).join("\n");
  const header = rawHeader.replace(/^\n+/, "").replace(/\s+$/, "");
  return { formatVersion: 2, header, entries };
}

function parseV1Lines(normalized: string, lines: string[]): ParsedFile {
  const entries: Entry[] = [];
  let headerEnd = lines.length;
  let current: { at: string; via: string; bodyLines: string[] } | null = null;

  const flush = () => {
    if (current) {
      entries.push({
        at: current.at,
        via: current.via,
        body: current.bodyLines.join("\n").trim(),
      });
      current = null;
    }
  };

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i] as string;
    const next = i + 1 < lines.length ? (lines[i + 1] as string) : "";
    if (line === "---" && PROVENANCE_RE.test(next)) {
      if (headerEnd === lines.length && entries.length === 0 && !current) {
        headerEnd = i;
      }
      flush();
      const m = PROVENANCE_RE.exec(next) as RegExpExecArray;
      current = { at: m[1] as string, via: m[2] as string, bodyLines: [] };
      i++; // consume provenance line
      if (i + 1 < lines.length && lines[i + 1] === "") i++;
      continue;
    }
    if (current) current.bodyLines.push(line);
  }
  flush();

  const header =
    entries.length === 0 && !normalized.includes("---\n[")
      ? normalized
      : lines.slice(0, headerEnd).join("\n");
  return { formatVersion: 1, header: header.replace(/\s+$/, ""), entries };
}

export function renderFile(header: string, entries: Entry[]): string {
  const h = normalizeNewlines(header).trim();
  const formattedEntries = entries.map((e) => formatEntry(e).replace(/\n$/, ""));
  if (h && formattedEntries.length > 0) {
    return `${FORMAT_V2_MARKER}\n${h}\n\n${formattedEntries.join("\n\n")}\n`;
  }
  if (h) {
    return `${FORMAT_V2_MARKER}\n${h}\n`;
  }
  if (formattedEntries.length > 0) {
    return `${FORMAT_V2_MARKER}\n\n${formattedEntries.join("\n\n")}\n`;
  }
  return `${FORMAT_V2_MARKER}\n`;
}

export function defaultHeader(section: string): string {
  return `# ${section}\n\n<!-- この欄の固定セクション（人間が管理）。エントリはこの下にサーバーが追記します。 -->`;
}

export function byteLength(text: string): number {
  return new TextEncoder().encode(text).length;
}

export interface AppendResult {
  nextCurrent: string;
  /** Fixed header text of the section (default header when creating a new file). */
  header: string;
  /** v2 Markdown chunk of moved entries, or null when no rotation happened. */
  archiveChunk: string | null;
  /** Entries moved out of the current file to archive, oldest first. */
  movedEntries: Entry[];
  /** Entries kept in the current file, oldest first. */
  keptEntries: Entry[];
  rotated: boolean;
}

/**
 * Pure computation shared by every append path (in-memory executor and the
 * Durable Object adapter): append one formatted v2 entry, and when the file
 * exceeds the archive thresholds, move all but the newest `keepEntries`
 * entries into an archive chunk. Refuses to mutate legacy v1 files until migrated.
 */
export function applyAppend(
  currentContent: string | null,
  section: string,
  entry: Entry,
  opts: ArchiveOptions,
): AppendResult {
  if (!isValidEntryId(entry.id)) {
    throw new DataFormatError("追記する entry に有効な ID が設定されていません。", {
      section,
      reason: "invalid_entry_id",
    });
  }
  const parsed: ParsedFile = currentContent
    ? parseFile(currentContent, { section, key: `spaces/${section}.md` })
    : { formatVersion: 2, header: defaultHeader(section), entries: [] };
  if (parsed.formatVersion !== 2) {
    throw new MigrationRequiredError(section, `spaces/${section}.md`);
  }
  if (parsed.entries.some((e) => e.id === entry.id)) {
    throw new DataFormatError(`追記する entry ID（${entry.id}）が既に存在します。`, {
      section,
      key: `spaces/${section}.md`,
      reason: "duplicate_entry_id",
    });
  }
  const entries = [...parsed.entries, entry];
  let content = renderFile(parsed.header, entries);

  const overBytes = byteLength(content) > opts.thresholdBytes;
  const overCount = entries.length > opts.maxEntries;
  if (!overBytes && !overCount) {
    return {
      nextCurrent: content,
      header: parsed.header,
      archiveChunk: null,
      movedEntries: [],
      keptEntries: entries,
      rotated: false,
    };
  }
  if (entries.length <= opts.keepEntries) {
    return {
      nextCurrent: content,
      header: parsed.header,
      archiveChunk: null,
      movedEntries: [],
      keptEntries: entries,
      rotated: false,
    };
  }
  const moved = entries.slice(0, entries.length - opts.keepEntries);
  const kept = entries.slice(entries.length - opts.keepEntries);
  content = renderFile(parsed.header, kept);
  const archiveChunk = renderFile("", moved);
  return {
    nextCurrent: content,
    header: parsed.header,
    archiveChunk,
    movedEntries: moved,
    keptEntries: kept,
    rotated: true,
  };
}

export interface EntryFingerprint {
  at: string;
  via: string;
}

export interface HeaderUpdateResult {
  nextCurrent: string;
  /** Fixed header text before this update (empty string when the file did not exist). */
  previousHeader: string;
  /** Entries moved out of the current file to archive, oldest first. */
  movedEntries: Entry[];
  /** Entries moved out of the current file to archive (alias of movedEntries). */
  archivedEntries: Entry[];
  /** Newer entries preserved in the current file (empty unless coveredEntryIds was specified). */
  keptEntries: Entry[];
}

export interface ApplyHeaderUpdateOptions {
  /** Exact entry IDs covered by a v2 proposal snapshot. */
  coveredEntryIds?: string[];
  section?: string;
}

/**
 * Pure computation for an owner header update: replaces the fixed header
 * of a section and extracts covered entries so the caller can archive
 * them verbatim without losing any provenance, ID, or body.
 * Refuses to mutate legacy v1 files until migrated.
 */
export function applyHeaderUpdate(
  currentContent: string | null,
  newHeader: string,
  opts?: ApplyHeaderUpdateOptions,
): HeaderUpdateResult {
  const normalizedHeader = validateHeaderText(newHeader, { allowEmpty: true });
  const parsed: ParsedFile = currentContent
    ? parseFile(currentContent, {
        section: opts?.section,
        key: opts?.section ? `spaces/${opts.section}.md` : undefined,
      })
    : { formatVersion: 2, header: "", entries: [] };
  if (parsed.formatVersion !== 2) {
    throw new MigrationRequiredError(
      opts?.section,
      opts?.section ? `spaces/${opts.section}.md` : undefined,
    );
  }
  if (!opts?.coveredEntryIds) {
    return {
      nextCurrent: renderFile(normalizedHeader, []),
      previousHeader: parsed.header,
      movedEntries: parsed.entries,
      archivedEntries: parsed.entries,
      keptEntries: [],
    };
  }
  const coveredSet = new Set(opts.coveredEntryIds);
  const archivedEntries: Entry[] = [];
  const keptEntries: Entry[] = [];
  for (const e of parsed.entries) {
    if (e.id && coveredSet.has(e.id)) {
      archivedEntries.push(e);
    } else {
      keptEntries.push(e);
    }
  }
  return {
    nextCurrent: renderFile(normalizedHeader, keptEntries),
    previousHeader: parsed.header,
    movedEntries: archivedEntries,
    archivedEntries,
    keptEntries,
  };
}
