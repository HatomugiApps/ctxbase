// Write-time blocklist. Every remember call passes through this check on the
// server, without exception. Two layers:
//   1. built-in generic patterns (below) — credential formats and personal
//      identifiers that are never specific to one user.
//   2. per-deployment extra patterns from configuration (personal names,
//      client names, ...), kept in a separate config file, never in this repo.
//
// Regex blocking is NOT complete: paraphrases and context-dependent secrets
// pass through. The README states this limit explicitly.

import type { BlockPattern } from "./types.js";
import { BlockedError } from "./types.js";

export const DEFAULT_BLOCK_PATTERNS: BlockPattern[] = [
  { label: "秘密鍵ヘッダ", pattern: "-----BEGIN (?:RSA |EC |OPENSSH |PGP )?PRIVATE KEY-----" },
  { label: "OpenAI形式APIキー", pattern: "\\bsk-(?:proj-)?[A-Za-z0-9_\\-]{20,}\\b" },
  { label: "AWSアクセスキー", pattern: "\\b(?:AKIA|ASIA)[A-Z0-9]{16}\\b" },
  { label: "GitHubトークン", pattern: "\\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}\\b|\\bgithub_pat_[A-Za-z0-9_]{20,}\\b" },
  { label: "Slackトークン", pattern: "\\bxox[baprs]-[A-Za-z0-9\\-]{10,}\\b" },
  { label: "Google APIキー", pattern: "\\bAIza[A-Za-z0-9_\\-]{35}\\b" },
  { label: "JWT", pattern: "\\beyJ[A-Za-z0-9_\\-]{10,}\\.[A-Za-z0-9_\\-]{10,}\\.[A-Za-z0-9_\\-]{10,}\\b" },
  { label: "クレジットカード番号", pattern: "\\b(?:\\d[ -]?){13,19}\\b" },
  { label: "日本の電話番号", pattern: "\\b0\\d{1,4}-\\d{1,4}-\\d{4}\\b|\\b0[789]0\\d{8}\\b" },
  { label: "マイナンバー形式", pattern: "\\b\\d{4}\\s?\\d{4}\\s?\\d{4}\\b" },
];

/** Escape a literal phrase into a BlockPattern (v0.2). GUI-added phrases are
 *  literals by default so operators never need regex knowledge; the phrase
 *  is blocked when a write contains it verbatim. */
export function literalPattern(text: string): BlockPattern {
  return {
    label: "カスタム禁止ワード",
    pattern: text.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"),
  };
}

export class Blocklist {
  private readonly patterns: { label: string; re: RegExp }[];

  constructor(extra: BlockPattern[] = []) {
    this.patterns = [...DEFAULT_BLOCK_PATTERNS, ...extra].map((p) => ({
      label: p.label,
      re: new RegExp(p.pattern, p.flags ?? ""),
    }));
  }

  /** Returns the label of the first matching pattern, or null. */
  check(text: string): string | null {
    for (const p of this.patterns) {
      if (p.re.test(text)) return p.label;
    }
    return null;
  }

  assertClean(text: string): void {
    const label = this.check(text);
    if (label !== null) throw new BlockedError(label);
  }
}
