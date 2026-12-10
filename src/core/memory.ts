// MemoryService: the three MCP operations (read_context / remember / search)
// plus the owner export, implemented purely against StoragePort.

import { assertWritable, readableSections, validateSectionName } from "./acl.js";
import { sha256Hex } from "./auth.js";
import { Blocklist, literalPattern } from "./blocklist.js";
import {
  DataFormatError,
  applyAppend,
  applyHeaderUpdate,
  createEntryId,
  escapeReservedTagsForModel,
  formatEntryForDisplay,
  isValidEntryId,
  parseFile,
  renderFile,
  validateEntryBody,
  validateHeaderText,
  type Entry,
  type FormatVersion,
} from "./markdown.js";
import { DEFAULT_RULES, MANDATORY_RULES, MEMORY_CLOSE_TAG, MEMORY_OPEN_TAG, identityDeclaration } from "./rules.js";
import { archiveKey, archivePrefix, sectionKey, type StoragePort } from "./storage.js";
import { KeyedMutex } from "./mutex.js";
import {
  ConflictError,
  DEFAULT_MAX_ENTRY_CHARS,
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

  async existingSections(): Promise<string[]> {
    const keys = await this.storage.list("spaces/");
    const names: string[] = [];
    for (const k of keys) {
      const m = /^spaces\/([a-z0-9][a-z0-9-]*)\.md$/.exec(k);
      if (m) names.push(m[1] as string);
    }
    return names.sort();
  }

  async readContext(agent: AgentIdentity): Promise<ReadContextResult> {
    const config = this.agentConfig(agent.id);
    const existing = await this.existingSections();
    // Only readable sections are ever fetched; unreadable sections with corrupt
    // Markdown or duplicate IDs are never touched and never leaked.
    const readable = readableSections(agent, config, existing);
    const parts: string[] = [identityDeclaration(agent.id), MANDATORY_RULES, this.rulesText];
    for (const section of readable) {
      const key = sectionKey(section);
      const content = await this.storage.get(key);
      if (content === null) continue;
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
      const archives = await this.storage.list(archivePrefix(section));
      if (archives.length > 0) {
        parts.push(`（section: ${section} には過去アーカイブがあります。必要なときは search で参照できます）`);
      }
    }
    if (readable.length === 0) {
      parts.push("（読み取り可能な欄はまだありません）");
    }
    return { text: parts.join("\n\n"), sections: readable };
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

  async search(agent: AgentIdentity, query: string): Promise<{ text: string; hits: SearchHit[] }> {
    const q = (query ?? "").trim();
    if (!q) throw new ValidationError("query が空です。");
    const config = this.agentConfig(agent.id);
    const existing = await this.existingSections();
    // Only readable sections are scanned; unreadable sections are never fetched.
    const readable = readableSections(agent, config, existing);
    const needle = q.toLowerCase();
    const hits: SearchHit[] = [];
    const seenEntryIds = new Set<string>();
    const match = (section: string, source: "current" | "archive", key: string, content: string) => {
      let parsed;
      try {
        parsed = parseFile(content, { key, section });
      } catch (err) {
        if (err instanceof DataFormatError) {
          throw agent.role === "owner" ? err : agentSafeDataFormatError(section);
        }
        throw err;
      }
      if (parsed.header && parsed.header.toLowerCase().includes(needle)) {
        hits.push({
          section,
          source,
          kind: "header",
          entry: { at: "", via: "header", body: parsed.header },
        });
      }
      for (const entry of parsed.entries) {
        if (entry.id && seenEntryIds.has(entry.id)) continue;
        if (entry.body.toLowerCase().includes(needle) || entry.via.toLowerCase().includes(needle)) {
          if (entry.id) seenEntryIds.add(entry.id);
          hits.push({ section, source, kind: "entry", entry });
        }
      }
    };
    for (const section of readable) {
      const ckey = sectionKey(section);
      const current = await this.storage.get(ckey);
      if (current) match(section, "current", ckey, current);
      for (const akey of await this.storage.list(archivePrefix(section))) {
        const archived = await this.storage.get(akey);
        if (archived) match(section, "archive", akey, archived);
      }
    }
    const capped = hits.slice(0, 50);
    if (capped.length === 0) {
      return { text: `「${q}」に一致する記憶はありませんでした。`, hits: [] };
    }
    const rendered = capped
      .map((h) => {
        const label =
          h.source === "archive"
            ? h.kind === "header"
              ? " (archive, header)"
              : " (archive)"
            : h.kind === "header"
              ? " (header)"
              : "";
        const rawBody = h.kind === "header" ? h.entry.body : formatEntryForDisplay(h.entry).trimEnd();
        const safeBody = escapeReservedTagsForModel(rawBody);
        return `## section: ${h.section}${label}\n${MEMORY_OPEN_TAG}\n${safeBody}\n${MEMORY_CLOSE_TAG}`;
      })
      .join("\n\n");
    return { text: rendered, hits: capped };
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
