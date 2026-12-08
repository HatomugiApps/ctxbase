// MemoryService: the three MCP operations (read_context / remember / search)
// plus the owner export, implemented purely against StoragePort.

import { assertWritable, canRead, readableSections, validateSectionName } from "./acl.js";
import { sha256Hex } from "./auth.js";
import { Blocklist, literalPattern } from "./blocklist.js";
import {
  applyAppend,
  applyHeaderUpdate,
  formatEntry,
  parseFile,
  type Entry,
  type EntryFingerprint,
} from "./markdown.js";
import { DEFAULT_RULES, MANDATORY_RULES, MEMORY_CLOSE_TAG, MEMORY_OPEN_TAG, identityDeclaration } from "./rules.js";
import { archiveKey, archivePrefix, sectionKey, type StoragePort } from "./storage.js";
import { KeyedMutex } from "./mutex.js";
import {
  ConflictError,
  DEFAULT_MAX_ENTRY_CHARS,
  ValidationError,
  type AgentConfig,
  type AgentIdentity,
  type ArchiveOptions,
  type CtxbaseConfig,
} from "./types.js";

export interface HeaderUpdateOptions {
  /** If set, reject with ConflictError when the current header's SHA-256 differs. */
  expectedHeaderSha256?: string;
  /** If set, archive only matching entries and preserve newer entries in the current file. */
  coveredEntries?: EntryFingerprint[];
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
      await this.storage.put(key, res.nextCurrent);
      if (res.archiveChunk) {
        const ym = entry.at.slice(0, 7);
        const akey = archiveKey(section, ym);
        const existing = await this.storage.get(akey);
        const chunk = existing
          ? existing.replace(/\s*$/, "\n\n") + res.archiveChunk
          : `# archive: ${section} (${ym})\n\n${res.archiveChunk}`;
        await this.storage.put(akey, chunk);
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
      const key = sectionKey(section);
      const current = await this.storage.get(key);
      if (opts?.expectedHeaderSha256) {
        const parsed = current ? parseFile(current) : { header: "", entries: [] as Entry[] };
        const currentHash = await sha256Hex(parsed.header);
        if (currentHash !== opts.expectedHeaderSha256) {
          throw new ConflictError(
            "下書き作成後に冒頭のまとめが更新されています。最新の状態で作り直してください。",
          );
        }
      }
      const res = applyHeaderUpdate(current, header, { coveredEntries: opts?.coveredEntries });
      if (res.archivedEntries.length > 0) {
        const byMonth = new Map<string, Entry[]>();
        for (const e of res.archivedEntries) {
          const ym = e.at.slice(0, 7);
          const list = byMonth.get(ym);
          if (list) list.push(e);
          else byMonth.set(ym, [e]);
        }
        for (const [ym, entries] of byMonth) {
          const akey = archiveKey(section, ym);
          const existing = await this.storage.get(akey);
          const archiveChunk = entries.map((e) => formatEntry(e)).join("\n");
          const chunk = existing
            ? existing.replace(/\s*$/, "\n\n") + archiveChunk
            : `# archive: ${section} (${ym})\n\n${archiveChunk}`;
          await this.storage.put(akey, chunk);
        }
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
    this.rulesText = config.rulesText ?? DEFAULT_RULES;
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
    const readable = readableSections(agent, config, existing);
    // The identity declaration always comes first: the caller should know
    // under which provenance its writes will be stamped before anything else.
    // The server-fixed mandatory notice follows; it is not part of the
    // editable rules text and cannot be configured away.
    const parts: string[] = [identityDeclaration(agent.id), MANDATORY_RULES, this.rulesText];
    for (const section of readable) {
      const content = await this.storage.get(sectionKey(section));
      if (content === null) continue;
      parts.push(`## section: ${section}\n${MEMORY_OPEN_TAG}\n${content.trimEnd()}\n${MEMORY_CLOSE_TAG}`);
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
  ): Promise<{ section: string; at: string; rotated: boolean }> {
    validateSectionName(section);
    const body = (text ?? "").trim();
    if (!body) throw new ValidationError("text が空です。");
    if (body.length > this.maxEntryChars) {
      throw new ValidationError(`text が長すぎます（上限 ${this.maxEntryChars} 文字）。`);
    }
    const config = this.agentConfig(agent.id);
    assertWritable(agent, config, section);
    // The blocklist check runs on the server for every write, without exception.
    this.blocklist.assertClean(body);
    // Provenance is assigned here, from the authenticated identity only.
    // Any "via"/author fields in client input are never consulted.
    const entry: Entry = { at: this.now().toISOString(), via: agent.id, body };
    const { rotated } = await this.appends.append(section, entry);
    return { section, at: entry.at, rotated };
  }

  async search(agent: AgentIdentity, query: string): Promise<{ text: string; hits: SearchHit[] }> {
    const q = (query ?? "").trim();
    if (!q) throw new ValidationError("query が空です。");
    const config = this.agentConfig(agent.id);
    const existing = await this.existingSections();
    const readable = readableSections(agent, config, existing);
    const needle = q.toLowerCase();
    const hits: SearchHit[] = [];
    const match = (section: string, source: "current" | "archive", content: string) => {
      const parsed = parseFile(content);
      if (parsed.header && parsed.header.toLowerCase().includes(needle)) {
        hits.push({
          section,
          source,
          kind: "header",
          entry: { at: "", via: "header", body: parsed.header },
        });
      }
      for (const entry of parsed.entries) {
        if (entry.body.toLowerCase().includes(needle) || entry.via.toLowerCase().includes(needle)) {
          hits.push({ section, source, kind: "entry", entry });
        }
      }
    };
    for (const section of readable) {
      const current = await this.storage.get(sectionKey(section));
      if (current) match(section, "current", current);
      for (const akey of await this.storage.list(archivePrefix(section))) {
        const archived = await this.storage.get(akey);
        if (archived) match(section, "archive", archived);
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
        const body = h.kind === "header" ? h.entry.body : formatEntry(h.entry).trimEnd();
        return `## section: ${h.section}${label}\n${MEMORY_OPEN_TAG}\n${body}\n${MEMORY_CLOSE_TAG}`;
      })
      .join("\n\n");
    return { text: rendered, hits: capped };
  }

  /**
   * Parsed header and entries of a section's current file. Used by the
   * owner-only /setup endpoints; performs no ACL check itself, so callers
   * must authenticate the owner before calling.
   */
  async sectionFile(section: string): Promise<{ header: string; entries: Entry[] }> {
    validateSectionName(section);
    const content = await this.storage.get(sectionKey(section));
    if (content === null) return { header: "", entries: [] };
    return parseFile(content);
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
    return this.appends.updateHeader(section, header, opts);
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
