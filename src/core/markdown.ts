// Markdown canonical format for section files.
//
// A section file is:
//   <header>            -- human-managed fixed part (title, notes). Preserved across rotation.
//   ---
//   [2026-12-07T09:15:00Z | via: claude-code]
//                        -- provenance line, always assigned by the server
//   <entry body>
//
// Entries are append-only. Headings inside a file are NOT access-control
// boundaries; the file (section) is the only boundary (see acl.ts).

import type { ArchiveOptions } from "./types.js";

export interface Entry {
  /** ISO 8601 UTC timestamp assigned by the server. */
  at: string;
  /** Agent id assigned by the server from credentials (never from client input). */
  via: string;
  body: string;
}

export interface ParsedFile {
  /** Everything before the first entry (may be empty). */
  header: string;
  entries: Entry[];
}

const PROVENANCE_RE = /^\[(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{3})?Z) \| via: ([A-Za-z0-9][A-Za-z0-9_-]*)\]$/;

export function formatEntry(entry: Entry): string {
  return `---\n[${entry.at} | via: ${entry.via}]\n\n${entry.body.trim()}\n`;
}

export function parseFile(content: string): ParsedFile {
  const lines = content.split("\n");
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
      // skip a single blank line after the provenance line
      if (i + 1 < lines.length && lines[i + 1] === "") i++;
      continue;
    }
    if (current) current.bodyLines.push(line);
  }
  flush();

  const header = entries.length === 0 && !content.includes("---\n[")
    ? content
    : lines.slice(0, headerEnd).join("\n");
  return { header: header.replace(/\s+$/, ""), entries };
}

export function renderFile(header: string, entries: Entry[]): string {
  const parts: string[] = [];
  const h = header.trim();
  if (h) parts.push(h);
  for (const e of entries) parts.push(formatEntry(e).replace(/\n$/, ""));
  return parts.join("\n\n") + "\n";
}

export function defaultHeader(section: string): string {
  return `# ${section}\n\n<!-- この欄の固定セクション（人間が管理）。エントリはこの下にサーバーが追記します。 -->`;
}

export function byteLength(text: string): number {
  return new TextEncoder().encode(text).length;
}

export interface AppendResult {
  nextCurrent: string;
  /** Chunk to append to the archive file, or null when no rotation happened. */
  archiveChunk: string | null;
  rotated: boolean;
}

/**
 * Pure computation shared by every append path (in-memory executor and the
 * Durable Object adapter): append one formatted entry, and when the file
 * exceeds the archive thresholds, move all but the newest `keepEntries`
 * entries into an archive chunk. Nothing is deleted or summarized; moved
 * entries keep their original text and provenance.
 */
export function applyAppend(
  currentContent: string | null,
  section: string,
  entry: Entry,
  opts: ArchiveOptions,
): AppendResult {
  const parsed = currentContent
    ? parseFile(currentContent)
    : { header: defaultHeader(section), entries: [] as Entry[] };
  const entries = [...parsed.entries, entry];
  let content = renderFile(parsed.header, entries);

  const overBytes = byteLength(content) > opts.thresholdBytes;
  const overCount = entries.length > opts.maxEntries;
  if (!overBytes && !overCount) {
    return { nextCurrent: content, archiveChunk: null, rotated: false };
  }
  if (entries.length <= opts.keepEntries) {
    // A single oversized entry (or a tiny keep window): nothing safe to move.
    return { nextCurrent: content, archiveChunk: null, rotated: false };
  }
  const moved = entries.slice(0, entries.length - opts.keepEntries);
  const kept = entries.slice(entries.length - opts.keepEntries);
  content = renderFile(parsed.header, kept);
  const archiveChunk = moved.map((e) => formatEntry(e)).join("\n");
  return { nextCurrent: content, archiveChunk, rotated: true };
}

export interface EntryFingerprint {
  at: string;
  via: string;
}

export interface HeaderUpdateResult {
  nextCurrent: string;
  /** Entries moved out of the current file to archive, oldest first. */
  archivedEntries: Entry[];
  /** Newer entries preserved in the current file (empty unless coveredEntries was specified). */
  keptEntries: Entry[];
}

/**
 * Pure computation for an owner header update: replaces the fixed header
 * of a section and extracts covered entries so the caller can archive
 * them verbatim without losing any provenance or body.
 *
 * When `coveredEntries` is omitted (manual /setup/header), all existing
 * entries are archived. When `coveredEntries` is provided (proposal approval),
 * only entries present in the proposal snapshot are archived, and any newer
 * entries appended while the proposal was under review stay in the current file.
 */
export function applyHeaderUpdate(
  currentContent: string | null,
  newHeader: string,
  opts?: { coveredEntries?: EntryFingerprint[] },
): HeaderUpdateResult {
  const parsed = currentContent ? parseFile(currentContent) : { header: "", entries: [] as Entry[] };
  if (!opts?.coveredEntries) {
    return {
      nextCurrent: renderFile(newHeader, []),
      archivedEntries: parsed.entries,
      keptEntries: [],
    };
  }
  const budget = new Map<string, number>();
  for (const fp of opts.coveredEntries) {
    const k = `${fp.at}|${fp.via}`;
    budget.set(k, (budget.get(k) ?? 0) + 1);
  }
  const archivedEntries: Entry[] = [];
  const keptEntries: Entry[] = [];
  for (const e of parsed.entries) {
    const k = `${e.at}|${e.via}`;
    const remaining = budget.get(k) ?? 0;
    if (remaining > 0) {
      budget.set(k, remaining - 1);
      archivedEntries.push(e);
    } else {
      keptEntries.push(e);
    }
  }
  return {
    nextCurrent: renderFile(newHeader, keptEntries),
    archivedEntries,
    keptEntries,
  };
}
