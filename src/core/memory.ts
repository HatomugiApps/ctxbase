// MemoryService: the three MCP operations (read_context / remember / search)
// plus the owner export, implemented purely against StoragePort.

import { assertWritable, isValidSectionName, readableSections, validateSectionName } from "./acl.js";
import { sha256Hex } from "./auth.js";
import { Blocklist, literalPattern } from "./blocklist.js";
import {
  DataFormatError,
  applyAppend,
  applyHeaderUpdate,
  byteLength,
  createEntryId,
  escapeReservedTagsForModel,
  formatEntryForDisplay,
  isValidEntryId,
  normalizeTextInput,
  parseFile,
  renderFile,
  validateEntryBody,
  validateHeaderText,
  type Entry,
  type FormatVersion,
} from "./markdown.js";
import { DEFAULT_RULES, MANDATORY_RULES, MEMORY_CLOSE_TAG, MEMORY_OPEN_TAG, identityDeclaration } from "./rules.js";
import {
  SPACES_PREFIX,
  archiveKey,
  listArchiveKeys,
  parseArchiveKey,
  parseCurrentSectionKey,
  scanArchiveKeys,
  sectionKey,
  type ArchiveKeysScan,
  type StoragePort,
} from "./storage.js";
import { KeyedMutex } from "./mutex.js";
import {
  ConflictError,
  DEFAULT_MAX_ENTRY_CHARS,
  MAX_SEARCH_FETCH_CONCURRENCY,
  MAX_SEARCH_HITS,
  MAX_SEARCH_QUERY_CHARS,
  MAX_SEARCH_RESPONSE_BYTES,
  MAX_SEARCH_SINGLE_HIT_BODY_BYTES,
  MigrationRequiredError,
  ValidationError,
  type AgentConfig,
  type AgentIdentity,
  type ArchiveOptions,
  type CtxbaseConfig,
} from "./types.js";

export interface HeaderUpdateOptions {
  /** If set, reject with ConflictError when the current header's SHA-256 differs. */
  expectedHeaderSha256?: string;
  /** If set, archive only matching entry IDs and preserve newer entries in the current file. */
  coveredEntryIds?: string[];
}

export interface HeaderUpdateSummary {
  archivedCount: number;
  keptCount: number;
}

/** Performs the storage mutation of one append or owner header update,
 *  including archive rotation. Implementations must serialize mutations per
 *  section (atomicity requirement). */
export interface AppendExecutor {
  append(section: string, entry: Entry): Promise<{ rotated: boolean }>;
  updateHeader(section: string, header: string, opts?: HeaderUpdateOptions): Promise<HeaderUpdateSummary>;
}

function groupEntriesByMonth(entries: Entry[]): Map<string, Entry[]> {
  const byMonth = new Map<string, Entry[]>();
  for (const e of entries) {
    const ym = e.at.slice(0, 7);
    const list = byMonth.get(ym);
    if (list) list.push(e);
    else byMonth.set(ym, [e]);
  }
  return byMonth;
}

async function prepareArchiveWrites(
  storage: StoragePort,
  section: string,
  movedEntries: Entry[],
): Promise<Array<{ key: string; content: string }>> {
  if (movedEntries.length === 0) return [];
  const byMonth = groupEntriesByMonth(movedEntries);
  const writes: Array<{ key: string; content: string }> = [];
  for (const [ym, entries] of byMonth) {
    const akey = archiveKey(section, ym);
    const existing = await storage.get(akey);
    if (existing === null) {
      writes.push({
        key: akey,
        content: renderFile(`# archive: ${section} (${ym})`, entries),
      });
      continue;
    }
    const parsed = parseFile(existing, { key: akey, section });
    if (parsed.formatVersion !== 2) {
      throw new MigrationRequiredError(section, akey);
    }
    const existingIds = new Set(parsed.entries.map((e) => e.id).filter((id): id is string => Boolean(id)));
    for (const e of entries) {
      if (e.id && existingIds.has(e.id)) {
        throw new DataFormatError(`archive（${akey}）に同じ entry ID（${e.id}）が既に存在します。`, {
          key: akey,
          section,
          reason: "duplicate_entry_id",
        });
      }
    }
    writes.push({
      key: akey,
      content: renderFile(parsed.header, [...parsed.entries, ...entries]),
    });
  }
  return writes;
}

/** Default executor: StoragePort + in-process keyed mutex + shared pure logic. */
export class StorageAppendExecutor implements AppendExecutor {
  constructor(
    private readonly storage: StoragePort,
    /** Fixed options, or a getter resolved per append (v0.2: archive settings
     *  are GUI-editable at runtime, so a long-lived executor must not capture
     *  a stale copy). */
    private readonly archive: ArchiveOptions | (() => ArchiveOptions | Promise<ArchiveOptions>),
    private readonly mutex: KeyedMutex = new KeyedMutex(),
  ) {}

  async append(section: string, entry: Entry): Promise<{ rotated: boolean }> {
    const archive = typeof this.archive === "function" ? await this.archive() : this.archive;
    return this.mutex.runExclusive(section, async () => {
      const key = sectionKey(section);
      const current = await this.storage.get(key);
      const res = applyAppend(current, section, entry, archive);
      // Validate and prepare target archive files BEFORE mutating current so a
      // legacy v1 archive never causes partial writes.
      const archiveWrites = await prepareArchiveWrites(this.storage, section, res.movedEntries);
      await this.storage.put(key, res.nextCurrent);
      for (const w of archiveWrites) {
        await this.storage.put(w.key, w.content);
      }
      return { rotated: res.rotated };
    });
  }

  async updateHeader(
    section: string,
    header: string,
    opts?: HeaderUpdateOptions,
  ): Promise<HeaderUpdateSummary> {
    return this.mutex.runExclusive(section, async () => {
      const normalizedHeader = validateHeaderText(header, { allowEmpty: true, fieldLabel: "冒頭のまとめ" });
      const key = sectionKey(section);
      const current = await this.storage.get(key);
      if (current !== null) {
        const parsed = parseFile(current, { key, section });
        if (parsed.formatVersion !== 2) {
          throw new MigrationRequiredError(section, key);
        }
        if (opts?.expectedHeaderSha256) {
          const currentHash = await sha256Hex(parsed.header);
          if (currentHash !== opts.expectedHeaderSha256) {
            throw new ConflictError(
              "下書き作成後に冒頭のまとめが更新されています。最新の状態で作り直してください。",
            );
          }
        }
      } else if (opts?.expectedHeaderSha256) {
        const currentHash = await sha256Hex("");
        if (currentHash !== opts.expectedHeaderSha256) {
          throw new ConflictError(
            "下書き作成後に冒頭のまとめが更新されています。最新の状態で作り直してください。",
          );
        }
      }
      const res = applyHeaderUpdate(current, normalizedHeader, {
        coveredEntryIds: opts?.coveredEntryIds,
        section,
      });
      const archiveWrites = await prepareArchiveWrites(this.storage, section, res.archivedEntries);
      for (const w of archiveWrites) {
        await this.storage.put(w.key, w.content);
      }
      await this.storage.put(key, res.nextCurrent);
      return { archivedCount: res.archivedEntries.length, keptCount: res.keptEntries.length };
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
    this.blocklist = new Blocklist([
      ...(config.extraBlockPatterns ?? []),
      ...(config.extraBlockLiterals ?? []).filter((s) => s.length > 0).map(literalPattern),
    ]);
    this.rulesText =
      typeof config.rulesText === "string" && config.rulesText.trim().length > 0
        ? config.rulesText
        : DEFAULT_RULES;
    this.maxEntryChars = config.maxEntryChars ?? DEFAULT_MAX_ENTRY_CHARS;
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
    const existing = await this.existingSections();
    // Only readable sections are ever fetched; unreadable sections with corrupt
    // Markdown, duplicate IDs, or archive-only files are never touched and never leaked.
    const readable = readableSections(agent, config, existing);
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
  ): Promise<{ section: string; at: string; id: string; rotated: boolean }> {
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
      const { rotated } = await this.appends.append(section, entry);
      return { section, at: entry.at, id, rotated };
    } catch (err) {
      if (err instanceof DataFormatError && agent.role !== "owner") {
        throw agentSafeDataFormatError(section);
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
    const existing = await this.existingSections();
    // Only readable sections are scanned; unreadable sections and sibling
    // archive prefixes are never fetched and never reflected in counts or errors.
    const readable = readableSections(agent, config, existing);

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
   * Used by the owner-only /setup endpoints; performs no ACL check itself, so
   * callers must authenticate the owner before calling.
   */
  async sectionFile(section: string): Promise<{ formatVersion: FormatVersion; header: string; entries: Entry[] }> {
    validateSectionName(section);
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

  /** Owner-only full export: every stored file (current + archives), raw. */
  async exportAll(): Promise<Record<string, string>> {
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
