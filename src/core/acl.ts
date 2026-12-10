// Section-level ACL. The file (section) is the ONLY access-control boundary.
//
// Structural rules (enforced here, not by configuration, so they cannot be
// widened by a config mistake):
// - "inbox" is one-way: agents may write (if listed), but only the owner can
//   ever read it back. It never appears in other agents' read_context/search.
// - "agent-<id>" sections belong to exactly one agent: only that agent (and
//   the owner) can read or write them, regardless of ACL lists.
// - The owner can read and write every section.

import type { AgentConfig, AgentIdentity } from "./types.js";
import { MAX_ID_LENGTH, PermissionError, ValidationError } from "./types.js";

const SECTION_NAME_RE = /^[a-z0-9][a-z0-9-]*$/;

export const MAX_SECTION_NAME_LENGTH = MAX_ID_LENGTH;

export function isValidSectionName(section: string): boolean {
  return (
    typeof section === "string" &&
    section.length >= 1 &&
    section.length <= MAX_SECTION_NAME_LENGTH &&
    SECTION_NAME_RE.test(section)
  );
}

export function validateSectionName(section: string): void {
  if (!isValidSectionName(section)) {
    throw new ValidationError(
      `欄名が不正です: "${section}"（英小文字・数字・ハイフンのみ、先頭は英小文字または数字、最大${MAX_SECTION_NAME_LENGTH}文字）`,
    );
  }
}

export function isInbox(section: string): boolean {
  return section === "inbox";
}

export function agentSectionOwner(section: string): string | null {
  return section.startsWith("agent-") ? section.slice("agent-".length) : null;
}

export function canRead(agent: AgentIdentity, config: AgentConfig | null, section: string): boolean {
  if (!isValidSectionName(section)) return false;
  if (agent.role === "owner") return true;
  if (isInbox(section)) return false;
  const owner = agentSectionOwner(section);
  if (owner !== null) return owner === agent.id;
  return config ? config.read.includes(section) : false;
}

export function canWrite(agent: AgentIdentity, config: AgentConfig | null, section: string): boolean {
  if (!isValidSectionName(section)) return false;
  if (agent.role === "owner") return true;
  const owner = agentSectionOwner(section);
  if (owner !== null) return owner === agent.id;
  return config ? config.write.includes(section) : false;
}

export function assertWritable(agent: AgentIdentity, config: AgentConfig | null, section: string): void {
  validateSectionName(section);
  if (!canWrite(agent, config, section)) {
    throw new PermissionError(`欄 "${section}" への書き込み権限がありません。`);
  }
}

/** Sections an agent may read, out of the sections that exist. Deduplicated and sorted. */
export function readableSections(
  agent: AgentIdentity,
  config: AgentConfig | null,
  existing: readonly string[],
): string[] {
  const unique = new Set<string>();
  for (const s of existing) {
    if (canRead(agent, config, s)) unique.add(s);
  }
  return [...unique].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
}
