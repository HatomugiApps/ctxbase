// MemoryService: the three MCP operations (read_context / remember / search)
// plus the owner export, implemented purely against StoragePort.

import { assertWritable, canRead, readableSections, validateSectionName } from "./acl.js";
import { Blocklist, literalPattern } from "./blocklist.js";
import { applyAppend, formatEntry, parseFile, type Entry } from "./markdown.js";
import { DEFAULT_RULES, MANDATORY_RULES, MEMORY_CLOSE_TAG, MEMORY_OPEN_TAG, identityDeclaration } from "./rules.js";
import { archiveKey, archivePrefix, sectionKey, type StoragePort } from "./storage.js";
import { KeyedMutex } from "./mutex.js";
import {
  DEFAULT_MAX_ENTRY_CHARS,
  ValidationError,
  type AgentConfig,
  type AgentIdentity,
  type ArchiveOptions,
  type CtxbaseConfig,
} from "./types.js";

/** Performs the storage mutation of one append, including archive rotation.
 *  Implementations must serialize appends per section (atomicity requirement). */
export interface AppendExecutor {
  append(section: string, entry: Entry): Promise<{ rotated: boolean }>;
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
}

export interface ReadContextResult {
  text: string;
  sections: string[];
}

export interface SearchHit {
  section: string;
  source: "current" | "archive";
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
      for (const entry of parseFile(content).entries) {
        if (entry.body.toLowerCase().includes(needle) || entry.via.toLowerCase().includes(needle)) {
          hits.push({ section, source, entry });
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
      .map(
        (h) =>
          `## section: ${h.section}${h.source === "archive" ? " (archive)" : ""}\n${MEMORY_OPEN_TAG}\n${formatEntry(h.entry).trimEnd()}\n${MEMORY_CLOSE_TAG}`,
      )
      .join("\n\n");
    return { text: rendered, hits: capped };
  }

  /**
   * All entries of a section's current file, oldest first. Used by the
   * owner-only /setup endpoints; performs no ACL check itself, so callers
   * must authenticate the owner before calling.
   */
  async sectionEntries(section: string): Promise<Entry[]> {
    validateSectionName(section);
    const content = await this.storage.get(sectionKey(section));
    if (content === null) return [];
    return parseFile(content).entries;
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
    const out: Record<string, string> = {};
    for (const k of keys) {
      const v = await this.storage.get(k);
      if (v !== null) out[k] = v;
    }
    return out;
  }
}
