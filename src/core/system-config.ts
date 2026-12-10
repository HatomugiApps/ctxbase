// Strict SystemConfigV2 parsing/validation, legacy/v1 parsing, and pure
// v1/legacy -> v2 conversion (spec §3.D, §3.J, §4.1, §6.1).
//
// Invariants:
// - Never silently drop malformed fields, malformed agents, out-of-range limits,
//   duplicate token hashes, reserved agent names, or custom regexes.
// - Never echo Bearer token hashes or custom regex pattern bodies into errors
//   or diagnostic issues.
// - Empty or whitespace-only `rulesText` normalizes to `null` (standard rules).

import { agentSectionOwner, isInbox, validateSectionName } from "./acl.js";
import { constantTimeEqual } from "./auth.js";
import { hasDisallowedControlChars, isValidIsoUtcTimestamp } from "./markdown.js";
import { MAX_RULES_CHARS, validateRulesText } from "./rules.js";
import {
  ConfigInvalidError,
  DEFAULT_ARCHIVE,
  DEFAULT_MAX_ENTRY_CHARS,
  MAX_AGENTS,
  MAX_AGENT_LABEL_LENGTH,
  MAX_ARCHIVE_MAX_ENTRIES,
  MAX_ARCHIVE_THRESHOLD_BYTES,
  MAX_BLOCK_LITERALS,
  MAX_BLOCK_LITERAL_CHARS,
  MAX_ENTRY_CHARS,
  MAX_ID_LENGTH,
  MAX_SECTIONS,
  MIN_ARCHIVE_KEEP_ENTRIES,
  MIN_ARCHIVE_MAX_ENTRIES,
  MIN_ARCHIVE_THRESHOLD_BYTES,
  MIN_BLOCK_LITERAL_CHARS,
  MIN_ENTRY_CHARS,
  RESERVED_AGENT_IDS,
  ReservedStructureError,
  ValidationError,
  type AgentConfig,
  type AgentConfigV2,
  type ArchiveOptions,
  type BlockPattern,
  type ConfigErrorSource,
  type ConfigIssue,
  type CtxbaseConfig,
  type OnboardingConfigV2,
  type OnboardingStatus,
  type SystemConfig,
  type SystemConfigV2,
} from "./types.js";

export const AGENT_ID_RE = /^[a-z0-9][a-z0-9-]*$/;
const SHA256_HEX_RE = /^[0-9a-f]{64}$/;

const RESERVED_AGENT_ID_SET = new Set<string>(RESERVED_AGENT_IDS);
const ONBOARDING_STATUS_SET = new Set<string>(["not_started", "in_progress", "completed", "skipped"]);

const V2_ROOT_KEYS = new Set<string>([
  "schemaVersion",
  "agents",
  "knownSections",
  "archive",
  "extraBlockLiterals",
  "rulesText",
  "maxEntryChars",
  "onboarding",
  "ownerSessionEpoch",
]);

const V2_AGENT_KEYS = new Set<string>([
  "id",
  "label",
  "authKind",
  "tokenSha256",
  "tokenEpoch",
  "read",
  "write",
]);

const V2_ARCHIVE_KEYS = new Set<string>(["thresholdBytes", "maxEntries", "keepEntries"]);
const V2_ONBOARDING_KEYS = new Set<string>(["status", "completedAt", "legacy"]);

const V1_KNOWN_ROOT_KEYS = new Set<string>([
  "agents",
  "knownSections",
  "archive",
  "extraBlockPatterns",
  "extraBlockLiterals",
  "rulesText",
  "maxEntryChars",
  "onboardingCompleted",
]);

const LEGACY_KNOWN_ROOT_KEYS = new Set<string>([
  ...V1_KNOWN_ROOT_KEYS,
  "ownerTokenSha256",
]);

function isPlainObject(v: unknown): v is Record<string, unknown> {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

export function isValidAgentId(id: unknown): id is string {
  return typeof id === "string" && id.length <= MAX_ID_LENGTH && AGENT_ID_RE.test(id);
}

export function isReservedAgentId(id: string): boolean {
  return RESERVED_AGENT_ID_SET.has(id);
}

export function isValidSha256Hex(v: unknown): v is string {
  return typeof v === "string" && SHA256_HEX_RE.test(v);
}

/**
 * Normalize operating rules text.
 * Empty string or whitespace-only text becomes `null` (use standard rules),
 * never stored as an empty custom rule.
 */
export function normalizeRulesText(raw: string | null | undefined): string | null {
  if (raw === null || raw === undefined) return null;
  if (raw.trim().length === 0) return null;
  return validateRulesText(raw, MAX_RULES_CHARS);
}

export function emptySystemConfigV2(): SystemConfigV2 {
  return {
    schemaVersion: 2,
    agents: [],
    knownSections: [],
    archive: { ...DEFAULT_ARCHIVE },
    extraBlockLiterals: [],
    rulesText: null,
    maxEntryChars: DEFAULT_MAX_ENTRY_CHARS,
    onboarding: { status: "not_started" },
    ownerSessionEpoch: 0,
  };
}

/**
 * True only when onboarding was actually completed (a verified round-trip, or a
 * legacy v1 `onboardingCompleted: true` migration). A skipped wizard is NOT
 * reported as completed (spec §3.G).
 */
export function isOnboardingCompleted(system: SystemConfigV2 | SystemConfig): boolean {
  if ("schemaVersion" in system && system.schemaVersion === 2) {
    return system.onboarding.status === "completed";
  }
  return Boolean((system as SystemConfig).onboardingCompleted);
}

/**
 * True when the owner has either completed or explicitly skipped/exited the
 * first-run wizard, so `/setup` opens directly on the admin console instead of
 * forcing the wizard again (while still displaying an unverified notice if skipped).
 */
export function isOnboardingDismissed(system: SystemConfigV2 | SystemConfig): boolean {
  if ("schemaVersion" in system && system.schemaVersion === 2) {
    return system.onboarding.status === "completed" || system.onboarding.status === "skipped";
  }
  return Boolean((system as SystemConfig).onboardingCompleted);
}

export interface ValidateConfigV2Options {
  ownerTokenSha256?: string | null;
  source?: ConfigErrorSource;
}

/**
 * Strictly validate an arbitrary object as SystemConfigV2.
 * Rejects unknown fields, custom regexes, auto-draft settings, duplicate agents,
 * duplicate/owner-colliding Bearer hashes, reserved agent names, invalid section
 * names/ACLs, and out-of-range limits. Never silently drops invalid elements.
 */
export function validateSystemConfigV2(
  input: unknown,
  opts: ValidateConfigV2Options = {},
): SystemConfigV2 {
  const source = opts.source ?? "input";
  const ownerHash = opts.ownerTokenSha256 && isValidSha256Hex(opts.ownerTokenSha256)
    ? opts.ownerTokenSha256
    : null;
  const issues: ConfigIssue[] = [];

  if (!isPlainObject(input)) {
    throw new ConfigInvalidError(
      [{ path: "$", code: "invalid_type", message: "設定のルートはJSONオブジェクトである必要があります。" }],
      source,
    );
  }

  for (const key of Object.keys(input)) {
    if (!V2_ROOT_KEYS.has(key)) {
      if (key === "extraBlockPatterns") {
        issues.push({
          path: "extraBlockPatterns",
          code: "unsupported_custom_regex",
          message: "カスタム正規表現（extraBlockPatterns）は設定schema v2では使用できません。リテラル語句（extraBlockLiterals）のみ利用できます。",
        });
      } else {
        issues.push({
          path: key,
          code: "unknown_field",
          message: `未知のフィールド "${key}" は設定schema v2では許可されていません。`,
        });
      }
    }
  }

  if (input.schemaVersion !== 2) {
    issues.push({
      path: "schemaVersion",
      code: "invalid_schema_version",
      message: "schemaVersion は 2 である必要があります。",
    });
  }

  // --- agents ---
  const agents: AgentConfigV2[] = [];
  const seenAgentIds = new Set<string>();
  const seenTokenHashes = new Map<string, string>();
  const allReferencedSections = new Set<string>();

  if (!Array.isArray(input.agents)) {
    issues.push({
      path: "agents",
      code: "invalid_type",
      message: "agents は配列である必要があります。",
    });
  } else {
    if (input.agents.length > MAX_AGENTS) {
      issues.push({
        path: "agents",
        code: "limit_out_of_range",
        message: `agents は最大 ${MAX_AGENTS} 件までです（現在 ${input.agents.length} 件）。`,
      });
    }
    for (let i = 0; i < input.agents.length; i++) {
      const item = input.agents[i];
      const basePath = `agents[${i}]`;
      if (!isPlainObject(item)) {
        issues.push({
          path: basePath,
          code: "invalid_type",
          message: "agent 定義はオブジェクトである必要があります。",
        });
        continue;
      }
      for (const k of Object.keys(item)) {
        if (!V2_AGENT_KEYS.has(k)) {
          issues.push({
            path: `${basePath}.${k}`,
            code: "unknown_field",
            message: `未知の agent フィールド "${k}" は許可されていません。`,
          });
        }
      }

      let validId: string | null = null;
      if (!isValidAgentId(item.id)) {
        issues.push({
          path: `${basePath}.id`,
          code: "invalid_agent_id",
          message: `agent ID が不正です（英小文字・数字・ハイフンのみ、先頭は英小文字または数字、最大${MAX_ID_LENGTH}文字）。`,
        });
      } else if (isReservedAgentId(item.id)) {
        issues.push({
          path: `${basePath}.id`,
          code: "reserved_agent_id",
          message: `予約された agent ID "${item.id}" は使用できません。`,
        });
      } else if (seenAgentIds.has(item.id)) {
        issues.push({
          path: `${basePath}.id`,
          code: "duplicate_agent_id",
          message: `agent ID "${item.id}" が重複しています。`,
        });
      } else {
        seenAgentIds.add(item.id);
        validId = item.id;
      }

      let label: string | undefined;
      if (item.label !== undefined) {
        if (
          typeof item.label !== "string" ||
          item.label.trim().length === 0 ||
          item.label.length > MAX_AGENT_LABEL_LENGTH ||
          hasDisallowedControlChars(item.label)
        ) {
          issues.push({
            path: `${basePath}.label`,
            code: "invalid_field",
            message: `表示名は 1〜${MAX_AGENT_LABEL_LENGTH} 文字の制御文字を含まない文字列である必要があります。`,
          });
        } else {
          label = item.label;
        }
      }

      let authKind: "oauth" | "bearer" = "oauth";
      if (item.authKind !== "oauth" && item.authKind !== "bearer") {
        issues.push({
          path: `${basePath}.authKind`,
          code: "invalid_field",
          message: 'authKind は "oauth" または "bearer" である必要があります。',
        });
      } else {
        authKind = item.authKind;
      }

      let tokenSha256: string | undefined;
      if (item.tokenSha256 !== undefined) {
        if (!isValidSha256Hex(item.tokenSha256)) {
          issues.push({
            path: `${basePath}.tokenSha256`,
            code: "invalid_token_hash",
            message: "tokenSha256 は小文字16進数64文字（SHA-256）である必要があります。",
          });
        } else {
          if (ownerHash && constantTimeEqual(item.tokenSha256, ownerHash)) {
            issues.push({
              path: `${basePath}.tokenSha256`,
              code: "owner_token_hash_collision",
              message: "オーナートークンと同じハッシュは agent に設定できません。",
            });
          } else if (seenTokenHashes.has(item.tokenSha256)) {
            issues.push({
              path: `${basePath}.tokenSha256`,
              code: "duplicate_token_hash",
              message: `他の agent（${seenTokenHashes.get(item.tokenSha256)}）と Bearer トークンハッシュが重複しています。`,
            });
          } else {
            seenTokenHashes.set(item.tokenSha256, validId ?? basePath);
            tokenSha256 = item.tokenSha256;
          }
        }
      }

      let tokenEpoch = 0;
      if (typeof item.tokenEpoch !== "number" || !Number.isSafeInteger(item.tokenEpoch) || item.tokenEpoch < 0) {
        issues.push({
          path: `${basePath}.tokenEpoch`,
          code: "invalid_field",
          message: "tokenEpoch は 0 以上の整数である必要があります。",
        });
      } else {
        tokenEpoch = item.tokenEpoch;
      }

      const read = validateAgentSectionList(item.read, `${basePath}.read`, validId, "read", issues);
      const write = validateAgentSectionList(item.write, `${basePath}.write`, validId, "write", issues);
      for (const s of [...read, ...write]) {
        if (agentSectionOwner(s) === null) allReferencedSections.add(s);
      }

      if (validId !== null) {
        const built: AgentConfigV2 = {
          id: validId,
          ...(label !== undefined ? { label } : {}),
          authKind,
          ...(tokenSha256 !== undefined ? { tokenSha256 } : {}),
          tokenEpoch,
          read,
          write,
        };
        agents.push(built);
      }
    }
  }

  // --- knownSections ---
  const knownSections: string[] = [];
  if (!Array.isArray(input.knownSections)) {
    issues.push({
      path: "knownSections",
      code: "invalid_type",
      message: "knownSections は配列である必要があります。",
    });
  } else {
    const seenKnown = new Set<string>();
    if (input.knownSections.length > MAX_SECTIONS) {
      issues.push({
        path: "knownSections",
        code: "limit_out_of_range",
        message: `knownSections は最大 ${MAX_SECTIONS} 件までです。`,
      });
    }
    for (let i = 0; i < input.knownSections.length; i++) {
      const s = input.knownSections[i];
      if (typeof s !== "string") {
        issues.push({
          path: `knownSections[${i}]`,
          code: "invalid_section_name",
          message: "欄名は文字列である必要があります。",
        });
        continue;
      }
      try {
        validateSectionName(s);
      } catch {
        issues.push({
          path: `knownSections[${i}]`,
          code: "invalid_section_name",
          message: `欄名 "${s}" が不正です。`,
        });
        continue;
      }
      if (seenKnown.has(s)) {
        issues.push({
          path: `knownSections[${i}]`,
          code: "duplicate_section",
          message: `knownSections に欄名 "${s}" が重複しています。`,
        });
        continue;
      }
      seenKnown.add(s);
      knownSections.push(s);
      if (agentSectionOwner(s) === null) allReferencedSections.add(s);
    }
  }
  if (allReferencedSections.size > MAX_SECTIONS) {
    issues.push({
      path: "knownSections",
      code: "limit_out_of_range",
      message: `参照されている欄の総数が上限（${MAX_SECTIONS} 件）を超えています。`,
    });
  }

  // --- archive ---
  let archive: ArchiveOptions = { ...DEFAULT_ARCHIVE };
  if (!isPlainObject(input.archive)) {
    issues.push({
      path: "archive",
      code: "invalid_type",
      message: "archive はオブジェクトである必要があります。",
    });
  } else {
    for (const k of Object.keys(input.archive)) {
      if (!V2_ARCHIVE_KEYS.has(k)) {
        issues.push({
          path: `archive.${k}`,
          code: "unknown_field",
          message: `未知の archive フィールド "${k}" は許可されていません。`,
        });
      }
    }
    const th = input.archive.thresholdBytes;
    const mx = input.archive.maxEntries;
    const kp = input.archive.keepEntries;
    let validTh = false;
    let validMx = false;
    let validKp = false;
    if (
      typeof th !== "number" ||
      !Number.isSafeInteger(th) ||
      th < MIN_ARCHIVE_THRESHOLD_BYTES ||
      th > MAX_ARCHIVE_THRESHOLD_BYTES
    ) {
      issues.push({
        path: "archive.thresholdBytes",
        code: "limit_out_of_range",
        message: `archive.thresholdBytes は ${MIN_ARCHIVE_THRESHOLD_BYTES}〜${MAX_ARCHIVE_THRESHOLD_BYTES} の整数である必要があります。`,
      });
    } else {
      validTh = true;
    }
    if (
      typeof mx !== "number" ||
      !Number.isSafeInteger(mx) ||
      mx < MIN_ARCHIVE_MAX_ENTRIES ||
      mx > MAX_ARCHIVE_MAX_ENTRIES
    ) {
      issues.push({
        path: "archive.maxEntries",
        code: "limit_out_of_range",
        message: `archive.maxEntries は ${MIN_ARCHIVE_MAX_ENTRIES}〜${MAX_ARCHIVE_MAX_ENTRIES} の整数である必要があります。`,
      });
    } else {
      validMx = true;
    }
    const maxAllowedKeep = validMx ? (mx as number) - 1 : MAX_ARCHIVE_MAX_ENTRIES - 1;
    if (
      typeof kp !== "number" ||
      !Number.isSafeInteger(kp) ||
      kp < MIN_ARCHIVE_KEEP_ENTRIES ||
      kp > maxAllowedKeep
    ) {
      issues.push({
        path: "archive.keepEntries",
        code: "limit_out_of_range",
        message: `archive.keepEntries は ${MIN_ARCHIVE_KEEP_ENTRIES} 以上かつ maxEntries 未満の整数である必要があります。`,
      });
    } else {
      validKp = true;
    }
    if (validTh && validMx && validKp) {
      archive = {
        thresholdBytes: th as number,
        maxEntries: mx as number,
        keepEntries: kp as number,
      };
    }
  }

  // --- extraBlockLiterals ---
  const extraBlockLiterals: string[] = [];
  if (!Array.isArray(input.extraBlockLiterals)) {
    issues.push({
      path: "extraBlockLiterals",
      code: "invalid_type",
      message: "extraBlockLiterals は配列である必要があります。",
    });
  } else {
    if (input.extraBlockLiterals.length > MAX_BLOCK_LITERALS) {
      issues.push({
        path: "extraBlockLiterals",
        code: "limit_out_of_range",
        message: `extraBlockLiterals は最大 ${MAX_BLOCK_LITERALS} 件までです。`,
      });
    }
    const seenLit = new Set<string>();
    for (let i = 0; i < input.extraBlockLiterals.length; i++) {
      const lit = input.extraBlockLiterals[i];
      if (
        typeof lit !== "string" ||
        lit.length < MIN_BLOCK_LITERAL_CHARS ||
        lit.length > MAX_BLOCK_LITERAL_CHARS ||
        hasDisallowedControlChars(lit)
      ) {
        issues.push({
          path: `extraBlockLiterals[${i}]`,
          code: "invalid_field",
          message: `禁止語句は ${MIN_BLOCK_LITERAL_CHARS}〜${MAX_BLOCK_LITERAL_CHARS} 文字の文字列である必要があります。`,
        });
        continue;
      }
      if (seenLit.has(lit)) {
        issues.push({
          path: `extraBlockLiterals[${i}]`,
          code: "duplicate_block_literal",
          message: "extraBlockLiterals に重複する語句があります。",
        });
        continue;
      }
      seenLit.add(lit);
      extraBlockLiterals.push(lit);
    }
  }

  // --- rulesText ---
  let rulesText: string | null = null;
  if (input.rulesText === null) {
    rulesText = null;
  } else if (typeof input.rulesText === "string") {
    try {
      rulesText = normalizeRulesText(input.rulesText);
    } catch (err) {
      if (err instanceof ReservedStructureError || err instanceof ValidationError) {
        issues.push({
          path: "rulesText",
          code: err.code,
          message: err.message,
        });
      } else {
        throw err;
      }
    }
  } else {
    issues.push({
      path: "rulesText",
      code: "invalid_type",
      message: "rulesText は文字列または null である必要があります。",
    });
  }

  // --- maxEntryChars ---
  let maxEntryChars = DEFAULT_MAX_ENTRY_CHARS;
  if (
    typeof input.maxEntryChars !== "number" ||
    !Number.isSafeInteger(input.maxEntryChars) ||
    input.maxEntryChars < MIN_ENTRY_CHARS ||
    input.maxEntryChars > MAX_ENTRY_CHARS
  ) {
    issues.push({
      path: "maxEntryChars",
      code: "limit_out_of_range",
      message: `maxEntryChars は ${MIN_ENTRY_CHARS}〜${MAX_ENTRY_CHARS} の整数である必要があります。`,
    });
  } else {
    maxEntryChars = input.maxEntryChars;
  }

  // --- onboarding ---
  let onboarding: OnboardingConfigV2 = { status: "not_started" };
  if (!isPlainObject(input.onboarding)) {
    issues.push({
      path: "onboarding",
      code: "invalid_type",
      message: "onboarding はオブジェクトである必要があります。",
    });
  } else {
    for (const k of Object.keys(input.onboarding)) {
      if (!V2_ONBOARDING_KEYS.has(k)) {
        issues.push({
          path: `onboarding.${k}`,
          code: "unknown_field",
          message: `未知の onboarding フィールド "${k}" は許可されていません。`,
        });
      }
    }
    if (typeof input.onboarding.status !== "string" || !ONBOARDING_STATUS_SET.has(input.onboarding.status)) {
      issues.push({
        path: "onboarding.status",
        code: "invalid_field",
        message: 'onboarding.status は "not_started" | "in_progress" | "completed" | "skipped" である必要があります。',
      });
    } else {
      const nextOnboarding: OnboardingConfigV2 = {
        status: input.onboarding.status as OnboardingStatus,
      };
      if (input.onboarding.completedAt !== undefined) {
        if (
          typeof input.onboarding.completedAt !== "string" ||
          !isValidIsoUtcTimestamp(input.onboarding.completedAt)
        ) {
          issues.push({
            path: "onboarding.completedAt",
            code: "invalid_field",
            message: "onboarding.completedAt は ISO 8601 UTC 日時文字列である必要があります。",
          });
        } else {
          nextOnboarding.completedAt = input.onboarding.completedAt;
        }
      }
      if (input.onboarding.legacy !== undefined) {
        if (typeof input.onboarding.legacy !== "boolean") {
          issues.push({
            path: "onboarding.legacy",
            code: "invalid_field",
            message: "onboarding.legacy は真偽値である必要があります。",
          });
        } else {
          nextOnboarding.legacy = input.onboarding.legacy;
        }
      }
      onboarding = nextOnboarding;
    }
  }

  // --- ownerSessionEpoch ---
  let ownerSessionEpoch = 0;
  if (
    typeof input.ownerSessionEpoch !== "number" ||
    !Number.isSafeInteger(input.ownerSessionEpoch) ||
    input.ownerSessionEpoch < 0
  ) {
    issues.push({
      path: "ownerSessionEpoch",
      code: "invalid_field",
      message: "ownerSessionEpoch は 0 以上の整数である必要があります。",
    });
  } else {
    ownerSessionEpoch = input.ownerSessionEpoch;
  }

  if (issues.length > 0) {
    throw new ConfigInvalidError(issues, source);
  }

  return {
    schemaVersion: 2,
    agents,
    knownSections,
    archive,
    extraBlockLiterals,
    rulesText,
    maxEntryChars,
    onboarding,
    ownerSessionEpoch,
  };
}

function validateAgentSectionList(
  value: unknown,
  path: string,
  agentId: string | null,
  mode: "read" | "write",
  issues: ConfigIssue[],
): string[] {
  if (!Array.isArray(value)) {
    issues.push({
      path,
      code: "invalid_type",
      message: `${mode} は欄名の配列である必要があります。`,
    });
    return [];
  }
  if (value.length > MAX_SECTIONS) {
    issues.push({
      path,
      code: "limit_out_of_range",
      message: `${mode} の欄数が上限（${MAX_SECTIONS} 件）を超えています。`,
    });
  }
  const out: string[] = [];
  const seen = new Set<string>();
  for (let i = 0; i < value.length; i++) {
    const s = value[i];
    if (typeof s !== "string") {
      issues.push({
        path: `${path}[${i}]`,
        code: "invalid_section_name",
        message: "欄名は文字列である必要があります。",
      });
      continue;
    }
    try {
      validateSectionName(s);
    } catch {
      issues.push({
        path: `${path}[${i}]`,
        code: "invalid_section_name",
        message: `欄名 "${s}" が不正です。`,
      });
      continue;
    }
    if (mode === "read" && isInbox(s)) {
      issues.push({
        path: `${path}[${i}]`,
        code: "invalid_acl_inbox_read",
        message: 'inbox は読み取り権限に設定できません。',
      });
      continue;
    }
    const sectionOwner = agentSectionOwner(s);
    if (sectionOwner !== null && agentId !== null && sectionOwner !== agentId) {
      issues.push({
        path: `${path}[${i}]`,
        code: "invalid_acl_foreign_agent_section",
        message: `他人の専用欄 "${s}" は agent "${agentId}" に設定できません。`,
      });
      continue;
    }
    if (seen.has(s)) {
      issues.push({
        path: `${path}[${i}]`,
        code: "duplicate_section",
        message: `${mode} に欄名 "${s}" が重複しています。`,
      });
      continue;
    }
    seen.add(s);
    out.push(s);
  }
  return out;
}

/** Parse and strictly validate a v2 config JSON string. */
export function parseSystemConfigV2(
  rawJson: string,
  opts: ValidateConfigV2Options = {},
): SystemConfigV2 {
  const source = opts.source ?? "r2";
  let parsed: unknown;
  try {
    parsed = JSON.parse(rawJson);
  } catch {
    throw new ConfigInvalidError(
      [{ path: "$", code: "invalid_json", message: "設定ファイルの JSON 構文が壊れています。" }],
      source,
    );
  }
  return validateSystemConfigV2(parsed, { ...opts, source });
}

// --- Legacy (CTXBASE_CONFIG) and v1 (_system/config.json without schemaVersion) ---

function parseV1OrLegacyCommon(
  parsed: Record<string, unknown>,
  source: ConfigErrorSource,
): SystemConfig {
  const issues: ConfigIssue[] = [];

  const agents: AgentConfig[] = [];
  const seenAgentIds = new Set<string>();
  if (!Array.isArray(parsed.agents)) {
    issues.push({
      path: "agents",
      code: "invalid_type",
      message: "agents は配列である必要があります。",
    });
  } else {
    for (let i = 0; i < parsed.agents.length; i++) {
      const item = parsed.agents[i];
      const basePath = `agents[${i}]`;
      if (!isPlainObject(item)) {
        issues.push({
          path: basePath,
          code: "invalid_type",
          message: "agent 定義はオブジェクトである必要があります。",
        });
        continue;
      }
      if (!isValidAgentId(item.id)) {
        issues.push({
          path: `${basePath}.id`,
          code: "invalid_agent_id",
          message: "agent ID が不正です。",
        });
        continue;
      }
      if (seenAgentIds.has(item.id)) {
        issues.push({
          path: `${basePath}.id`,
          code: "duplicate_agent_id",
          message: `agent ID "${item.id}" が重複しています。`,
        });
        continue;
      }
      seenAgentIds.add(item.id);
      if (!Array.isArray(item.read) || !item.read.every((x) => typeof x === "string")) {
        issues.push({
          path: `${basePath}.read`,
          code: "invalid_type",
          message: "read は文字列の配列である必要があります。",
        });
        continue;
      }
      if (!Array.isArray(item.write) || !item.write.every((x) => typeof x === "string")) {
        issues.push({
          path: `${basePath}.write`,
          code: "invalid_type",
          message: "write は文字列の配列である必要があります。",
        });
        continue;
      }
      const agent: AgentConfig = {
        id: item.id,
        read: item.read as string[],
        write: item.write as string[],
      };
      if (item.label !== undefined) {
        if (typeof item.label !== "string") {
          issues.push({ path: `${basePath}.label`, code: "invalid_type", message: "label は文字列である必要があります。" });
        } else if (item.label) {
          agent.label = item.label;
        }
      }
      if (item.authKind !== undefined) {
        if (item.authKind !== "oauth" && item.authKind !== "bearer") {
          issues.push({
            path: `${basePath}.authKind`,
            code: "invalid_field",
            message: 'authKind は "oauth" または "bearer" である必要があります。',
          });
        } else {
          agent.authKind = item.authKind;
        }
      }
      if (item.tokenSha256 !== undefined) {
        if (!isValidSha256Hex(item.tokenSha256)) {
          issues.push({
            path: `${basePath}.tokenSha256`,
            code: "invalid_token_hash",
            message: "tokenSha256 の形式が不正です。",
          });
        } else {
          agent.tokenSha256 = item.tokenSha256;
        }
      }
      if (item.tokenEpoch !== undefined) {
        if (typeof item.tokenEpoch !== "number" || !Number.isSafeInteger(item.tokenEpoch) || item.tokenEpoch < 0) {
          issues.push({
            path: `${basePath}.tokenEpoch`,
            code: "invalid_field",
            message: "tokenEpoch は 0 以上の整数である必要があります。",
          });
        } else {
          agent.tokenEpoch = item.tokenEpoch;
        }
      }
      agents.push(agent);
    }
  }

  let knownSections: string[] = [];
  if (parsed.knownSections !== undefined) {
    if (!Array.isArray(parsed.knownSections) || !parsed.knownSections.every((x) => typeof x === "string")) {
      issues.push({
        path: "knownSections",
        code: "invalid_type",
        message: "knownSections は文字列の配列である必要があります。",
      });
    } else {
      knownSections = parsed.knownSections as string[];
    }
  }

  let archive: ArchiveOptions = { ...DEFAULT_ARCHIVE };
  if (parsed.archive !== undefined) {
    if (!isPlainObject(parsed.archive)) {
      issues.push({
        path: "archive",
        code: "invalid_type",
        message: "archive はオブジェクトである必要があります。",
      });
    } else {
      const th = parsed.archive.thresholdBytes;
      const mx = parsed.archive.maxEntries;
      const kp = parsed.archive.keepEntries;
      if (typeof th !== "number" || !Number.isFinite(th) || th <= 0) {
        issues.push({ path: "archive.thresholdBytes", code: "invalid_field", message: "thresholdBytes は正の数値である必要があります。" });
      }
      if (typeof mx !== "number" || !Number.isFinite(mx) || mx <= 0) {
        issues.push({ path: "archive.maxEntries", code: "invalid_field", message: "maxEntries は正の数値である必要があります。" });
      }
      if (typeof kp !== "number" || !Number.isFinite(kp) || kp < 0) {
        issues.push({ path: "archive.keepEntries", code: "invalid_field", message: "keepEntries は 0 以上の数値である必要があります。" });
      }
      if (
        typeof th === "number" &&
        Number.isFinite(th) &&
        th > 0 &&
        typeof mx === "number" &&
        Number.isFinite(mx) &&
        mx > 0 &&
        typeof kp === "number" &&
        Number.isFinite(kp) &&
        kp >= 0
      ) {
        archive = {
          thresholdBytes: Math.floor(th),
          maxEntries: Math.floor(mx),
          keepEntries: Math.floor(kp),
        };
      }
    }
  }

  let extraBlockPatterns: BlockPattern[] | undefined;
  if (parsed.extraBlockPatterns !== undefined) {
    if (!Array.isArray(parsed.extraBlockPatterns)) {
      issues.push({
        path: "extraBlockPatterns",
        code: "invalid_type",
        message: "extraBlockPatterns は配列である必要があります。",
      });
    } else {
      const patterns: BlockPattern[] = [];
      for (let i = 0; i < parsed.extraBlockPatterns.length; i++) {
        const p = parsed.extraBlockPatterns[i];
        if (
          !isPlainObject(p) ||
          typeof p.label !== "string" ||
          typeof p.pattern !== "string" ||
          (p.flags !== undefined && typeof p.flags !== "string")
        ) {
          issues.push({
            path: `extraBlockPatterns[${i}]`,
            code: "invalid_field",
            message: "禁止パターンの形式が不正です。",
          });
          continue;
        }
        try {
          new RegExp(p.pattern, p.flags as string | undefined);
        } catch {
          issues.push({
            path: `extraBlockPatterns[${i}]`,
            code: "invalid_regex",
            message: "禁止パターンの正規表現構文が不正です。",
          });
          continue;
        }
        patterns.push(
          p.flags !== undefined
            ? { label: p.label, pattern: p.pattern, flags: p.flags as string }
            : { label: p.label, pattern: p.pattern },
        );
      }
      extraBlockPatterns = patterns;
    }
  }

  let extraBlockLiterals: string[] | undefined;
  if (parsed.extraBlockLiterals !== undefined) {
    if (!Array.isArray(parsed.extraBlockLiterals) || !parsed.extraBlockLiterals.every((x) => typeof x === "string")) {
      issues.push({
        path: "extraBlockLiterals",
        code: "invalid_type",
        message: "extraBlockLiterals は文字列の配列である必要があります。",
      });
    } else {
      extraBlockLiterals = parsed.extraBlockLiterals as string[];
    }
  }

  let rulesText: string | undefined;
  if (parsed.rulesText !== undefined && parsed.rulesText !== null) {
    if (typeof parsed.rulesText !== "string") {
      issues.push({
        path: "rulesText",
        code: "invalid_type",
        message: "rulesText は文字列または null である必要があります。",
      });
    } else if (parsed.rulesText.trim().length > 0) {
      rulesText = parsed.rulesText;
    }
  }

  let maxEntryChars: number | undefined;
  if (parsed.maxEntryChars !== undefined) {
    if (typeof parsed.maxEntryChars !== "number" || !Number.isFinite(parsed.maxEntryChars) || parsed.maxEntryChars <= 0) {
      issues.push({
        path: "maxEntryChars",
        code: "invalid_field",
        message: "maxEntryChars は正の数値である必要があります。",
      });
    } else {
      maxEntryChars = Math.floor(parsed.maxEntryChars);
    }
  }

  let onboardingCompleted: boolean | undefined;
  if (parsed.onboardingCompleted !== undefined) {
    if (typeof parsed.onboardingCompleted !== "boolean") {
      issues.push({
        path: "onboardingCompleted",
        code: "invalid_type",
        message: "onboardingCompleted は真偽値である必要があります。",
      });
    } else {
      onboardingCompleted = parsed.onboardingCompleted;
    }
  }

  if (issues.length > 0) {
    throw new ConfigInvalidError(issues, source);
  }

  const out: SystemConfig = {
    agents,
    knownSections,
    archive,
  };
  if (extraBlockPatterns !== undefined) out.extraBlockPatterns = extraBlockPatterns;
  if (extraBlockLiterals !== undefined) out.extraBlockLiterals = extraBlockLiterals;
  if (rulesText !== undefined) out.rulesText = rulesText;
  if (maxEntryChars !== undefined) out.maxEntryChars = maxEntryChars;
  if (onboardingCompleted !== undefined) out.onboardingCompleted = onboardingCompleted;
  return out;
}

export interface ParsedLegacyConfig {
  ownerTokenSha256: string;
  system: SystemConfig;
  raw: Record<string, unknown>;
}

/**
 * Strictly parse a legacy `CTXBASE_CONFIG` secret JSON.
 * Broken JSON or malformed structural fields throw ConfigInvalidError (never
 * silently converted to null or an empty config).
 */
export function parseLegacySystemConfig(rawJson: string): ParsedLegacyConfig {
  let parsed: unknown;
  try {
    parsed = JSON.parse(rawJson);
  } catch {
    throw new ConfigInvalidError(
      [{ path: "$", code: "invalid_json", message: "CTXBASE_CONFIG の JSON 構文が壊れています。" }],
      "legacy",
    );
  }
  if (!isPlainObject(parsed)) {
    throw new ConfigInvalidError(
      [{ path: "$", code: "invalid_type", message: "CTXBASE_CONFIG のルートはJSONオブジェクトである必要があります。" }],
      "legacy",
    );
  }
  if (!isValidSha256Hex(parsed.ownerTokenSha256)) {
    throw new ConfigInvalidError(
      [{ path: "ownerTokenSha256", code: "invalid_token_hash", message: "CTXBASE_CONFIG の ownerTokenSha256 が不正です。" }],
      "legacy",
    );
  }
  const system = parseV1OrLegacyCommon(parsed, "legacy");
  return {
    ownerTokenSha256: parsed.ownerTokenSha256,
    system,
    raw: parsed,
  };
}

export type StoredConfigParseResult =
  | { state: "v2"; config: SystemConfigV2 }
  | { state: "v1"; config: SystemConfig; raw: Record<string, unknown> }
  | { state: "invalid"; error: ConfigInvalidError };

/**
 * Parse raw JSON loaded from `_system/config.json` into `v2` | `v1` | `invalid`.
 * Never silently falls back to an empty config or legacy config.
 */
export function parseStoredConfigJson(
  rawJson: string,
  opts: { ownerTokenSha256?: string | null } = {},
): StoredConfigParseResult {
  let parsed: unknown;
  try {
    parsed = JSON.parse(rawJson);
  } catch {
    return {
      state: "invalid",
      error: new ConfigInvalidError(
        [{ path: "$", code: "invalid_json", message: "_system/config.json の JSON 構文が壊れています。" }],
        "r2",
      ),
    };
  }
  if (!isPlainObject(parsed)) {
    return {
      state: "invalid",
      error: new ConfigInvalidError(
        [{ path: "$", code: "invalid_type", message: "_system/config.json のルートはJSONオブジェクトである必要があります。" }],
        "r2",
      ),
    };
  }
  if (parsed.schemaVersion === 2) {
    try {
      const config = validateSystemConfigV2(parsed, { ownerTokenSha256: opts.ownerTokenSha256, source: "r2" });
      return { state: "v2", config };
    } catch (err) {
      if (err instanceof ConfigInvalidError) return { state: "invalid", error: err };
      throw err;
    }
  }
  if (parsed.schemaVersion === undefined) {
    try {
      const config = parseV1OrLegacyCommon(parsed, "r2");
      return { state: "v1", config, raw: parsed };
    } catch (err) {
      if (err instanceof ConfigInvalidError) return { state: "invalid", error: err };
      throw err;
    }
  }
  return {
    state: "invalid",
    error: new ConfigInvalidError(
      [
        {
          path: "schemaVersion",
          code: "unsupported_schema_version",
          message: `未対応の schemaVersion です: ${String(parsed.schemaVersion)}`,
        },
      ],
      "r2",
    ),
  };
}

// --- Pure v1 / legacy -> v2 conversion (spec §3.D & §4.1) ---

export type ConfigConversionIssueCode =
  | "unsupported_custom_regex"
  | "unknown_field"
  | "limit_out_of_range"
  | "duplicate_token_hash"
  | "owner_token_hash_collision"
  | "reserved_agent_id"
  | "invalid_acl"
  | "invalid_field";

export type ConfigMigrationConfirmationKind =
  | "drop_custom_regex"
  | "clamp_limits"
  | "drop_unknown_fields";

export interface ConfigMigrationConfirmations {
  dropCustomRegex?: boolean;
  clampLimits?: boolean;
  dropUnknownFields?: boolean;
}

export interface ConfigConversionIssue {
  path: string;
  code: ConfigConversionIssueCode;
  message: string;
  /** Set when this issue can be resolved via explicit owner confirmation on migration apply. */
  confirmationKind?: ConfigMigrationConfirmationKind;
  /** Safe metadata (e.g., regex count/labels or recommended limit). Never contains regex pattern bodies or token hashes. */
  detail?: Record<string, unknown>;
}

export interface ConfigConversionResult {
  ok: boolean;
  config: SystemConfigV2 | null;
  issues: ConfigConversionIssue[];
  autoFixes: string[];
  /** Custom regex summary (never contains pattern bodies). */
  customRegex: {
    present: boolean;
    count: number;
    labels: string[];
  };
}

export interface ConvertConfigOptions {
  source?: "v1" | "legacy";
  ownerTokenSha256?: string | null;
  /**
   * Explicit owner confirmations for dropping deprecated custom regexes,
   * clamping out-of-range numeric limits to v2 bounds, or dropping unknown fields.
   * Defaults to all false (never silently drops or clamps).
   */
  confirmations?: ConfigMigrationConfirmations;
}

function clampInteger(value: unknown, min: number, max: number, fallback: number): number {
  if (typeof value !== "number" || !Number.isFinite(value)) return fallback;
  const intVal = Math.floor(value);
  if (intVal < min) return min;
  if (intVal > max) return max;
  return intVal;
}

/**
 * Pure conversion from a v1 or legacy config object into SystemConfigV2.
 *
 * Allowed automatic normalizations (recorded in `autoFixes`):
 * - Deduplicating repeated section names in `read`, `write`, `knownSections`
 * - Adding referenced ordinary sections into `knownSections`
 * - Filling missing `authKind` (bearer if tokenSha256 exists, else oauth) and `tokenEpoch` (0)
 * - Converting `onboardingCompleted: true` to `{ status: "completed", legacy: true }`
 * - Normalizing empty/whitespace `rulesText` to `null`
 * - Dropping an empty `extraBlockPatterns: []` array
 *
 * Never silently dropped or clamped (reported as conversion errors in `issues`):
 * - Non-empty custom regexes (`extraBlockPatterns`)
 * - Unknown fields (root, agent, archive)
 * - Out-of-range limits (`archive.*`, `maxEntryChars`, counts)
 * - Duplicate Bearer hashes or owner-hash collisions
 * - Reserved agent names (`owner`, `system`, `ctxbase`)
 * - Invalid ACL entries (`inbox` read, foreign `agent-*`, invalid section names)
 */
export function convertLegacyOrV1ConfigToV2(
  raw: Record<string, unknown>,
  opts: ConvertConfigOptions = {},
): ConfigConversionResult {
  const source = opts.source ?? "v1";
  const allowedRoot = source === "legacy" ? LEGACY_KNOWN_ROOT_KEYS : V1_KNOWN_ROOT_KEYS;
  const ownerHash =
    opts.ownerTokenSha256 && isValidSha256Hex(opts.ownerTokenSha256)
      ? opts.ownerTokenSha256
      : source === "legacy" && isValidSha256Hex(raw.ownerTokenSha256)
        ? raw.ownerTokenSha256
        : null;

  const issues: ConfigConversionIssue[] = [];
  const autoFixes: string[] = [];
  const confirmations = opts.confirmations ?? {};
  const customRegex = { present: false, count: 0, labels: [] as string[] };

  if (!isPlainObject(raw)) {
    return {
      ok: false,
      config: null,
      issues: [{ path: "$", code: "invalid_field", message: "設定のルートはJSONオブジェクトである必要があります。" }],
      autoFixes,
      customRegex,
    };
  }

  for (const key of Object.keys(raw)) {
    if (!allowedRoot.has(key)) {
      if (confirmations.dropUnknownFields) {
        autoFixes.push(`オーナー確認により未知のフィールド "${key}" を除外しました。`);
      } else {
        issues.push({
          path: key,
          code: "unknown_field",
          confirmationKind: "drop_unknown_fields",
          message: `未知のフィールド "${key}" が含まれています。オーナーの確認なしに破棄できません。`,
        });
      }
    }
  }

  // Custom regex check: never drop non-empty patterns silently, never log pattern bodies.
  if (raw.extraBlockPatterns !== undefined) {
    if (!Array.isArray(raw.extraBlockPatterns)) {
      issues.push({
        path: "extraBlockPatterns",
        code: "invalid_field",
        message: "extraBlockPatterns は配列である必要があります。",
      });
    } else if (raw.extraBlockPatterns.length > 0) {
      const labels = raw.extraBlockPatterns.map((p, idx) =>
        isPlainObject(p) && typeof p.label === "string" && p.label.trim()
          ? p.label.trim()
          : `#${idx + 1}`,
      );
      customRegex.present = true;
      customRegex.count = raw.extraBlockPatterns.length;
      customRegex.labels = labels;
      if (confirmations.dropCustomRegex) {
        autoFixes.push(
          `オーナー確認によりカスタム正規表現 ${raw.extraBlockPatterns.length} 件（ラベル: ${labels.join(", ")}）を無効化しました。`,
        );
      } else {
        issues.push({
          path: "extraBlockPatterns",
          code: "unsupported_custom_regex",
          confirmationKind: "drop_custom_regex",
          message: `カスタム正規表現が ${raw.extraBlockPatterns.length} 件設定されています。v2 では廃止されたため、オーナーが無効化を確認するまで移行できません。`,
          detail: { count: raw.extraBlockPatterns.length, labels },
        });
      }
    } else {
      autoFixes.push("空の extraBlockPatterns 配列を除去しました。");
    }
  }

  // Agents
  const agents: AgentConfigV2[] = [];
  const seenAgentIds = new Set<string>();
  const seenTokenHashes = new Map<string, string>();
  const referencedOrdinarySections: string[] = [];

  if (!Array.isArray(raw.agents)) {
    issues.push({ path: "agents", code: "invalid_field", message: "agents は配列である必要があります。" });
  } else {
    if (raw.agents.length > MAX_AGENTS) {
      issues.push({
        path: "agents",
        code: "limit_out_of_range",
        message: `agents が上限（${MAX_AGENTS} 件）を超えています（現在 ${raw.agents.length} 件）。`,
      });
    }
    for (let i = 0; i < raw.agents.length; i++) {
      const item = raw.agents[i];
      const basePath = `agents[${i}]`;
      if (!isPlainObject(item)) {
        issues.push({ path: basePath, code: "invalid_field", message: "agent 定義はオブジェクトである必要があります。" });
        continue;
      }
      for (const k of Object.keys(item)) {
        if (!V2_AGENT_KEYS.has(k)) {
          if (confirmations.dropUnknownFields) {
            autoFixes.push(`オーナー確認により未知の agent フィールド "${basePath}.${k}" を除外しました。`);
          } else {
            issues.push({
              path: `${basePath}.${k}`,
              code: "unknown_field",
              confirmationKind: "drop_unknown_fields",
              message: `未知の agent フィールド "${k}" が含まれています。オーナーの確認なしに破棄できません。`,
            });
          }
        }
      }

      if (!isValidAgentId(item.id)) {
        issues.push({ path: `${basePath}.id`, code: "invalid_field", message: "agent ID が不正です。" });
        continue;
      }
      if (isReservedAgentId(item.id)) {
        issues.push({
          path: `${basePath}.id`,
          code: "reserved_agent_id",
          message: `予約された agent ID "${item.id}" は v2 では使用できません。`,
        });
        continue;
      }
      if (seenAgentIds.has(item.id)) {
        issues.push({
          path: `${basePath}.id`,
          code: "invalid_field",
          message: `agent ID "${item.id}" が重複しています。`,
        });
        continue;
      }
      seenAgentIds.add(item.id);
      const id = item.id;

      let label: string | undefined;
      if (item.label !== undefined && item.label !== "") {
        if (
          typeof item.label !== "string" ||
          item.label.trim().length === 0 ||
          item.label.length > MAX_AGENT_LABEL_LENGTH ||
          hasDisallowedControlChars(item.label)
        ) {
          issues.push({
            path: `${basePath}.label`,
            code: "invalid_field",
            message: `表示名は 1〜${MAX_AGENT_LABEL_LENGTH} 文字である必要があります。`,
          });
        } else {
          label = item.label;
        }
      }

      let tokenSha256: string | undefined;
      if (item.tokenSha256 !== undefined) {
        if (!isValidSha256Hex(item.tokenSha256)) {
          issues.push({
            path: `${basePath}.tokenSha256`,
            code: "invalid_field",
            message: "tokenSha256 の形式が不正です。",
          });
        } else if (ownerHash && constantTimeEqual(item.tokenSha256, ownerHash)) {
          issues.push({
            path: `${basePath}.tokenSha256`,
            code: "owner_token_hash_collision",
            message: `agent "${id}" の Bearer ハッシュがオーナートークンハッシュと重複しています。`,
          });
        } else if (seenTokenHashes.has(item.tokenSha256)) {
          issues.push({
            path: `${basePath}.tokenSha256`,
            code: "duplicate_token_hash",
            message: `agent "${id}" と "${seenTokenHashes.get(item.tokenSha256)}" の Bearer ハッシュが重複しています。`,
          });
        } else {
          seenTokenHashes.set(item.tokenSha256, id);
          tokenSha256 = item.tokenSha256;
        }
      }

      let authKind: "oauth" | "bearer";
      if (item.authKind === undefined) {
        authKind = tokenSha256 ? "bearer" : "oauth";
        autoFixes.push(`agent "${id}" の authKind を "${authKind}" で補完しました。`);
      } else if (item.authKind === "oauth" || item.authKind === "bearer") {
        authKind = item.authKind;
      } else {
        issues.push({
          path: `${basePath}.authKind`,
          code: "invalid_field",
          message: 'authKind は "oauth" または "bearer" である必要があります。',
        });
        authKind = "oauth";
      }

      let tokenEpoch: number;
      if (item.tokenEpoch === undefined) {
        tokenEpoch = 0;
        autoFixes.push(`agent "${id}" の tokenEpoch を 0 で補完しました。`);
      } else if (typeof item.tokenEpoch === "number" && Number.isSafeInteger(item.tokenEpoch) && item.tokenEpoch >= 0) {
        tokenEpoch = item.tokenEpoch;
      } else {
        issues.push({
          path: `${basePath}.tokenEpoch`,
          code: "invalid_field",
          message: "tokenEpoch は 0 以上の整数である必要があります。",
        });
        tokenEpoch = 0;
      }

      const read = convertAgentSectionList(item.read, `${basePath}.read`, id, "read", issues, autoFixes);
      const write = convertAgentSectionList(item.write, `${basePath}.write`, id, "write", issues, autoFixes);
      for (const s of [...read, ...write]) {
        if (agentSectionOwner(s) === null && !referencedOrdinarySections.includes(s)) {
          referencedOrdinarySections.push(s);
        }
      }

      agents.push({
        id,
        ...(label !== undefined ? { label } : {}),
        authKind,
        ...(tokenSha256 !== undefined ? { tokenSha256 } : {}),
        tokenEpoch,
        read,
        write,
      });
    }
  }

  // knownSections: deduplicate and add referenced ordinary sections automatically
  const knownSections: string[] = [];
  if (raw.knownSections !== undefined) {
    if (!Array.isArray(raw.knownSections)) {
      issues.push({ path: "knownSections", code: "invalid_field", message: "knownSections は配列である必要があります。" });
    } else {
      let deduped = false;
      for (let i = 0; i < raw.knownSections.length; i++) {
        const s = raw.knownSections[i];
        if (typeof s !== "string") {
          issues.push({ path: `knownSections[${i}]`, code: "invalid_acl", message: "欄名は文字列である必要があります。" });
          continue;
        }
        try {
          validateSectionName(s);
        } catch {
          issues.push({ path: `knownSections[${i}]`, code: "invalid_acl", message: `欄名 "${s}" が不正です。` });
          continue;
        }
        if (knownSections.includes(s)) {
          deduped = true;
        } else {
          knownSections.push(s);
        }
      }
      if (deduped) autoFixes.push("knownSections の重複欄名を整理しました。");
    }
  }
  const addedKnown: string[] = [];
  for (const s of referencedOrdinarySections) {
    if (!knownSections.includes(s)) {
      knownSections.push(s);
      addedKnown.push(s);
    }
  }
  if (addedKnown.length > 0) {
    autoFixes.push(`参照されている欄（${addedKnown.join(", ")}）を knownSections へ追加しました。`);
  }
  if (knownSections.length > MAX_SECTIONS) {
    issues.push({
      path: "knownSections",
      code: "limit_out_of_range",
      message: `knownSections が上限（${MAX_SECTIONS} 件）を超えています（現在 ${knownSections.length} 件）。`,
    });
  }

  // archive: never silently clamp out-of-range values unless explicitly confirmed by owner
  let archive: ArchiveOptions = { ...DEFAULT_ARCHIVE };
  if (raw.archive !== undefined) {
    if (!isPlainObject(raw.archive)) {
      issues.push({ path: "archive", code: "invalid_field", message: "archive はオブジェクトである必要があります。" });
    } else {
      for (const k of Object.keys(raw.archive)) {
        if (!V2_ARCHIVE_KEYS.has(k)) {
          if (confirmations.dropUnknownFields) {
            autoFixes.push(`オーナー確認により未知の archive フィールド "archive.${k}" を除外しました。`);
          } else {
            issues.push({
              path: `archive.${k}`,
              code: "unknown_field",
              confirmationKind: "drop_unknown_fields",
              message: `未知の archive フィールド "${k}" が含まれています。`,
            });
          }
        }
      }
      const th = raw.archive.thresholdBytes;
      const mx = raw.archive.maxEntries;
      const kp = raw.archive.keepEntries;

      let nextTh = DEFAULT_ARCHIVE.thresholdBytes;
      const thValid =
        typeof th === "number" &&
        Number.isSafeInteger(th) &&
        th >= MIN_ARCHIVE_THRESHOLD_BYTES &&
        th <= MAX_ARCHIVE_THRESHOLD_BYTES;
      if (thValid) {
        nextTh = th;
      } else if (typeof th === "number" && Number.isFinite(th)) {
        const recommended = clampInteger(th, MIN_ARCHIVE_THRESHOLD_BYTES, MAX_ARCHIVE_THRESHOLD_BYTES, DEFAULT_ARCHIVE.thresholdBytes);
        if (confirmations.clampLimits) {
          nextTh = recommended;
          autoFixes.push(`オーナー確認により archive.thresholdBytes を ${th} から ${recommended} へ変更しました。`);
        } else {
          issues.push({
            path: "archive.thresholdBytes",
            code: "limit_out_of_range",
            confirmationKind: "clamp_limits",
            message: `archive.thresholdBytes は ${MIN_ARCHIVE_THRESHOLD_BYTES}〜${MAX_ARCHIVE_THRESHOLD_BYTES} の範囲である必要があります（現在 ${String(th)}、推奨 ${recommended}）。`,
            detail: { current: th, min: MIN_ARCHIVE_THRESHOLD_BYTES, max: MAX_ARCHIVE_THRESHOLD_BYTES, recommended },
          });
        }
      } else {
        issues.push({
          path: "archive.thresholdBytes",
          code: "limit_out_of_range",
          message: `archive.thresholdBytes は ${MIN_ARCHIVE_THRESHOLD_BYTES}〜${MAX_ARCHIVE_THRESHOLD_BYTES} の範囲である必要があります（現在 ${String(th)}）。`,
        });
      }

      let nextMx = DEFAULT_ARCHIVE.maxEntries;
      const mxValid =
        typeof mx === "number" &&
        Number.isSafeInteger(mx) &&
        mx >= MIN_ARCHIVE_MAX_ENTRIES &&
        mx <= MAX_ARCHIVE_MAX_ENTRIES;
      if (mxValid) {
        nextMx = mx;
      } else if (typeof mx === "number" && Number.isFinite(mx)) {
        const recommended = clampInteger(mx, MIN_ARCHIVE_MAX_ENTRIES, MAX_ARCHIVE_MAX_ENTRIES, DEFAULT_ARCHIVE.maxEntries);
        if (confirmations.clampLimits) {
          nextMx = recommended;
          autoFixes.push(`オーナー確認により archive.maxEntries を ${mx} から ${recommended} へ変更しました。`);
        } else {
          issues.push({
            path: "archive.maxEntries",
            code: "limit_out_of_range",
            confirmationKind: "clamp_limits",
            message: `archive.maxEntries は ${MIN_ARCHIVE_MAX_ENTRIES}〜${MAX_ARCHIVE_MAX_ENTRIES} の範囲である必要があります（現在 ${String(mx)}、推奨 ${recommended}）。`,
            detail: { current: mx, min: MIN_ARCHIVE_MAX_ENTRIES, max: MAX_ARCHIVE_MAX_ENTRIES, recommended },
          });
        }
      } else {
        issues.push({
          path: "archive.maxEntries",
          code: "limit_out_of_range",
          message: `archive.maxEntries は ${MIN_ARCHIVE_MAX_ENTRIES}〜${MAX_ARCHIVE_MAX_ENTRIES} の範囲である必要があります（現在 ${String(mx)}）。`,
        });
      }

      const maxKp = Math.max(MIN_ARCHIVE_KEEP_ENTRIES, nextMx - 1);
      let nextKp = Math.min(DEFAULT_ARCHIVE.keepEntries, maxKp);
      const kpValid =
        typeof kp === "number" &&
        Number.isSafeInteger(kp) &&
        kp >= MIN_ARCHIVE_KEEP_ENTRIES &&
        kp <= maxKp;
      if (kpValid) {
        nextKp = kp;
      } else if (typeof kp === "number" && Number.isFinite(kp)) {
        const recommended = clampInteger(kp, MIN_ARCHIVE_KEEP_ENTRIES, maxKp, Math.min(DEFAULT_ARCHIVE.keepEntries, maxKp));
        if (confirmations.clampLimits) {
          nextKp = recommended;
          autoFixes.push(`オーナー確認により archive.keepEntries を ${kp} から ${recommended} へ変更しました。`);
        } else {
          issues.push({
            path: "archive.keepEntries",
            code: "limit_out_of_range",
            confirmationKind: "clamp_limits",
            message: `archive.keepEntries は ${MIN_ARCHIVE_KEEP_ENTRIES} 以上かつ maxEntries 未満である必要があります（現在 ${String(kp)}、推奨 ${recommended}）。`,
            detail: { current: kp, min: MIN_ARCHIVE_KEEP_ENTRIES, max: maxKp, recommended },
          });
        }
      } else {
        issues.push({
          path: "archive.keepEntries",
          code: "limit_out_of_range",
          message: `archive.keepEntries は ${MIN_ARCHIVE_KEEP_ENTRIES} 以上かつ maxEntries 未満である必要があります（現在 ${String(kp)}）。`,
        });
      }

      archive = { thresholdBytes: nextTh, maxEntries: nextMx, keepEntries: nextKp };
    }
  } else {
    autoFixes.push("archive 設定を既定値で補完しました。");
  }

  // extraBlockLiterals
  const extraBlockLiterals: string[] = [];
  if (raw.extraBlockLiterals !== undefined) {
    if (!Array.isArray(raw.extraBlockLiterals)) {
      issues.push({ path: "extraBlockLiterals", code: "invalid_field", message: "extraBlockLiterals は配列である必要があります。" });
    } else {
      let dedupedLit = false;
      for (let i = 0; i < raw.extraBlockLiterals.length; i++) {
        const s = raw.extraBlockLiterals[i];
        if (
          typeof s !== "string" ||
          s.length < MIN_BLOCK_LITERAL_CHARS ||
          s.length > MAX_BLOCK_LITERAL_CHARS ||
          hasDisallowedControlChars(s)
        ) {
          issues.push({
            path: `extraBlockLiterals[${i}]`,
            code: "limit_out_of_range",
            message: `禁止語句は ${MIN_BLOCK_LITERAL_CHARS}〜${MAX_BLOCK_LITERAL_CHARS} 文字である必要があります。`,
          });
          continue;
        }
        if (extraBlockLiterals.includes(s)) dedupedLit = true;
        else extraBlockLiterals.push(s);
      }
      if (dedupedLit) autoFixes.push("extraBlockLiterals の重複語句を整理しました。");
      if (extraBlockLiterals.length > MAX_BLOCK_LITERALS) {
        issues.push({
          path: "extraBlockLiterals",
          code: "limit_out_of_range",
          message: `extraBlockLiterals が上限（${MAX_BLOCK_LITERALS} 件）を超えています。`,
        });
      }
    }
  }

  // rulesText
  let rulesText: string | null = null;
  if (raw.rulesText !== undefined && raw.rulesText !== null) {
    if (typeof raw.rulesText !== "string") {
      issues.push({ path: "rulesText", code: "invalid_field", message: "rulesText は文字列または null である必要があります。" });
    } else if (raw.rulesText.trim().length === 0) {
      rulesText = null;
      autoFixes.push("空の rulesText を null（標準ルール）へ正規化しました。");
    } else {
      try {
        rulesText = validateRulesText(raw.rulesText, MAX_RULES_CHARS);
      } catch (err) {
        issues.push({
          path: "rulesText",
          code: "invalid_field",
          message: err instanceof Error ? err.message : "rulesText が不正です。",
        });
      }
    }
  }

  // maxEntryChars
  let maxEntryChars = DEFAULT_MAX_ENTRY_CHARS;
  if (raw.maxEntryChars === undefined) {
    autoFixes.push(`maxEntryChars を既定値（${DEFAULT_MAX_ENTRY_CHARS}）で補完しました。`);
  } else if (
    typeof raw.maxEntryChars === "number" &&
    Number.isSafeInteger(raw.maxEntryChars) &&
    raw.maxEntryChars >= MIN_ENTRY_CHARS &&
    raw.maxEntryChars <= MAX_ENTRY_CHARS
  ) {
    maxEntryChars = raw.maxEntryChars;
  } else if (typeof raw.maxEntryChars === "number" && Number.isFinite(raw.maxEntryChars)) {
    const recommended = clampInteger(raw.maxEntryChars, MIN_ENTRY_CHARS, MAX_ENTRY_CHARS, DEFAULT_MAX_ENTRY_CHARS);
    if (confirmations.clampLimits) {
      maxEntryChars = recommended;
      autoFixes.push(`オーナー確認により maxEntryChars を ${raw.maxEntryChars} から ${recommended} へ変更しました。`);
    } else {
      issues.push({
        path: "maxEntryChars",
        code: "limit_out_of_range",
        confirmationKind: "clamp_limits",
        message: `maxEntryChars は ${MIN_ENTRY_CHARS}〜${MAX_ENTRY_CHARS} の範囲である必要があります（現在 ${String(raw.maxEntryChars)}、推奨 ${recommended}）。`,
        detail: { current: raw.maxEntryChars, min: MIN_ENTRY_CHARS, max: MAX_ENTRY_CHARS, recommended },
      });
    }
  } else {
    issues.push({
      path: "maxEntryChars",
      code: "limit_out_of_range",
      message: `maxEntryChars は ${MIN_ENTRY_CHARS}〜${MAX_ENTRY_CHARS} の範囲である必要があります（現在 ${String(raw.maxEntryChars)}）。`,
    });
  }

  // onboarding
  const onboarding: OnboardingConfigV2 =
    raw.onboardingCompleted === true
      ? { status: "completed", legacy: true }
      : { status: "not_started" };

  if (issues.length > 0) {
    return { ok: false, config: null, issues, autoFixes, customRegex };
  }

  const candidate: SystemConfigV2 = {
    schemaVersion: 2,
    agents,
    knownSections,
    archive,
    extraBlockLiterals,
    rulesText,
    maxEntryChars,
    onboarding,
    ownerSessionEpoch: 0,
  };

  try {
    const validated = validateSystemConfigV2(candidate, { ownerTokenSha256: ownerHash, source: "input" });
    return { ok: true, config: validated, issues: [], autoFixes, customRegex };
  } catch (err) {
    if (err instanceof ConfigInvalidError) {
      return {
        ok: false,
        config: null,
        issues: err.issues.map((i) => ({
          path: i.path,
          code: "invalid_field" as const,
          message: i.message,
        })),
        autoFixes,
        customRegex,
      };
    }
    throw err;
  }
}

function convertAgentSectionList(
  value: unknown,
  path: string,
  agentId: string,
  mode: "read" | "write",
  issues: ConfigConversionIssue[],
  autoFixes: string[],
): string[] {
  if (!Array.isArray(value)) {
    issues.push({ path, code: "invalid_acl", message: `${mode} は配列である必要があります。` });
    return [];
  }
  const out: string[] = [];
  let deduped = false;
  for (let i = 0; i < value.length; i++) {
    const s = value[i];
    if (typeof s !== "string") {
      issues.push({ path: `${path}[${i}]`, code: "invalid_acl", message: "欄名は文字列である必要があります。" });
      continue;
    }
    try {
      validateSectionName(s);
    } catch {
      issues.push({ path: `${path}[${i}]`, code: "invalid_acl", message: `欄名 "${s}" が不正です。` });
      continue;
    }
    if (mode === "read" && isInbox(s)) {
      issues.push({ path: `${path}[${i}]`, code: "invalid_acl", message: 'inbox は読み取り権限に設定できません。' });
      continue;
    }
    const owner = agentSectionOwner(s);
    if (owner !== null && owner !== agentId) {
      issues.push({
        path: `${path}[${i}]`,
        code: "invalid_acl",
        message: `他人の専用欄 "${s}" は agent "${agentId}" に設定できません。`,
      });
      continue;
    }
    if (out.includes(s)) deduped = true;
    else out.push(s);
  }
  if (deduped) {
    autoFixes.push(`agent "${agentId}" の ${mode} に含まれていた重複欄名を整理しました。`);
  }
  return out;
}

/** Recombine the secret-side owner hash with a v2 or legacy/v1 SystemConfig into
 *  the combined view request handlers consume. */
export function combineConfig(
  ownerTokenSha256: string,
  system: SystemConfigV2 | SystemConfig,
): CtxbaseConfig {
  const combined: CtxbaseConfig = {
    ownerTokenSha256,
    agents: system.agents,
    knownSections: [...system.knownSections],
    archive: system.archive,
  };
  if ("extraBlockPatterns" in system && system.extraBlockPatterns && system.extraBlockPatterns.length > 0) {
    combined.extraBlockPatterns = system.extraBlockPatterns;
  }
  if (system.extraBlockLiterals && system.extraBlockLiterals.length > 0) {
    combined.extraBlockLiterals = system.extraBlockLiterals;
  }
  if (typeof system.rulesText === "string" && system.rulesText.trim().length > 0) {
    combined.rulesText = system.rulesText;
  }
  if (system.maxEntryChars !== undefined) {
    combined.maxEntryChars = system.maxEntryChars;
  }
  combined.ownerSessionEpoch = "ownerSessionEpoch" in system ? system.ownerSessionEpoch : 0;
  return combined;
}
