// SystemConfig helpers: normalization, derivation from a legacy combined
// CtxbaseConfig (v0.1.x CTXBASE_CONFIG secret), and recombination.
//
// The split (v0.2): Worker secrets hold only the trust roots (owner token
// hash + OAuth signing secret). Everything an operator edits day to day —
// agents, ACLs, block patterns, rules — lives in SystemConfig, stored at
// `_system/config.json` and editable from the owner GUI without redeploys.

import {
  DEFAULT_ARCHIVE,
  type AgentConfig,
  type CtxbaseConfig,
  type SystemConfig,
} from "./types.js";

export const AGENT_ID_RE = /^[a-z0-9][a-z0-9-]*$/;

export function isValidAgentId(id: unknown): id is string {
  return typeof id === "string" && AGENT_ID_RE.test(id);
}

function stringList(v: unknown): string[] {
  if (!Array.isArray(v)) return [];
  return v.filter((x): x is string => typeof x === "string");
}

function normalizeAgent(raw: unknown): AgentConfig | null {
  if (typeof raw !== "object" || raw === null) return null;
  const a = raw as Record<string, unknown>;
  if (!isValidAgentId(a.id)) return null;
  const agent: AgentConfig = {
    id: a.id,
    read: stringList(a.read),
    write: stringList(a.write),
  };
  if (typeof a.label === "string" && a.label) agent.label = a.label;
  if (a.authKind === "oauth" || a.authKind === "bearer") agent.authKind = a.authKind;
  if (typeof a.tokenSha256 === "string" && /^[0-9a-f]{64}$/.test(a.tokenSha256)) {
    agent.tokenSha256 = a.tokenSha256;
  }
  if (typeof a.tokenEpoch === "number" && Number.isFinite(a.tokenEpoch) && a.tokenEpoch >= 0) {
    agent.tokenEpoch = Math.floor(a.tokenEpoch);
  }
  return agent;
}

/** Fill defaults and drop malformed entries. Never throws on shape errors —
 *  a config the GUI cannot read would lock the owner out of the GUI itself. */
export function normalizeSystemConfig(raw: unknown): SystemConfig {
  const r = (typeof raw === "object" && raw !== null ? raw : {}) as Record<string, unknown>;
  const agents: AgentConfig[] = [];
  if (Array.isArray(r.agents)) {
    for (const item of r.agents) {
      const a = normalizeAgent(item);
      if (a && !agents.some((x) => x.id === a.id)) agents.push(a);
    }
  }
  const archiveRaw = (typeof r.archive === "object" && r.archive !== null ? r.archive : {}) as Record<string, unknown>;
  const archive = {
    thresholdBytes:
      typeof archiveRaw.thresholdBytes === "number" && archiveRaw.thresholdBytes > 0
        ? Math.floor(archiveRaw.thresholdBytes)
        : DEFAULT_ARCHIVE.thresholdBytes,
    maxEntries:
      typeof archiveRaw.maxEntries === "number" && archiveRaw.maxEntries > 0
        ? Math.floor(archiveRaw.maxEntries)
        : DEFAULT_ARCHIVE.maxEntries,
    keepEntries:
      typeof archiveRaw.keepEntries === "number" && archiveRaw.keepEntries >= 0
        ? Math.floor(archiveRaw.keepEntries)
        : DEFAULT_ARCHIVE.keepEntries,
  };
  const config: SystemConfig = {
    agents,
    knownSections: stringList(r.knownSections),
    archive,
  };
  if (Array.isArray(r.extraBlockPatterns)) {
    config.extraBlockPatterns = r.extraBlockPatterns.filter(
      (p): p is { label: string; pattern: string; flags?: string } =>
        typeof p === "object" &&
        p !== null &&
        typeof (p as { label?: unknown }).label === "string" &&
        typeof (p as { pattern?: unknown }).pattern === "string",
    );
  }
  if (Array.isArray(r.extraBlockLiterals)) config.extraBlockLiterals = stringList(r.extraBlockLiterals);
  if (typeof r.rulesText === "string") config.rulesText = r.rulesText;
  if (typeof r.maxEntryChars === "number" && r.maxEntryChars > 0) {
    config.maxEntryChars = Math.floor(r.maxEntryChars);
  }
  if (typeof r.onboardingCompleted === "boolean") config.onboardingCompleted = r.onboardingCompleted;
  return config;
}

export function emptySystemConfig(): SystemConfig {
  return { agents: [], knownSections: [], archive: { ...DEFAULT_ARCHIVE } };
}

/** Derive the runtime SystemConfig from a legacy combined config (the
 *  v0.1.x CTXBASE_CONFIG secret). Used as the fallback until the owner saves
 *  settings from the GUI for the first time, which writes _system/config.json. */
export function systemFromLegacy(legacy: CtxbaseConfig): SystemConfig {
  const system: SystemConfig = {
    agents: legacy.agents.map((a) => ({
      ...a,
      authKind: a.authKind ?? (a.tokenSha256 ? "bearer" : "oauth"),
    })),
    knownSections: [],
    archive: legacy.archive ?? { ...DEFAULT_ARCHIVE },
  };
  if (legacy.extraBlockPatterns) system.extraBlockPatterns = legacy.extraBlockPatterns;
  if (legacy.extraBlockLiterals) system.extraBlockLiterals = legacy.extraBlockLiterals;
  if (legacy.rulesText !== undefined) system.rulesText = legacy.rulesText;
  if (legacy.maxEntryChars !== undefined) system.maxEntryChars = legacy.maxEntryChars;
  return system;
}

/** Recombine the secret-side owner hash with the runtime SystemConfig into
 *  the combined view the request handlers have always consumed. */
export function combineConfig(ownerTokenSha256: string, system: SystemConfig): CtxbaseConfig {
  const combined: CtxbaseConfig = {
    ownerTokenSha256,
    agents: system.agents,
    archive: system.archive,
  };
  if (system.extraBlockPatterns) combined.extraBlockPatterns = system.extraBlockPatterns;
  if (system.extraBlockLiterals) combined.extraBlockLiterals = system.extraBlockLiterals;
  if (system.rulesText !== undefined) combined.rulesText = system.rulesText;
  if (system.maxEntryChars !== undefined) combined.maxEntryChars = system.maxEntryChars;
  return combined;
}
