// Write-time blocklist (spec §3.J, §6.1).
//
// Two layers:
//   1. Built-in fixed patterns — credential formats, Japanese phone numbers,
//      Luhn-verified payment card numbers, and check-digit-verified My Number
//      format. All built-in matchers are linear-time safe against long digit
//      and symbol inputs.
//   2. Per-deployment literal phrases (`extraBlockLiterals`), matched verbatim
//      with substring checks (never compiled as user-supplied RegExp).
//
// Custom regex patterns (`extraBlockPatterns`) from legacy v1 configs are
// intentionally NOT executed as RegExp here (spec §3.J, §6.1).
//
// Blocklist detection is a mitigation, not a guarantee: paraphrases and
// context-dependent secrets can pass through.

import type { BlockPattern } from "./types.js";
import { BlockedError } from "./types.js";

/** Built-in pattern metadata (labels surfaced in /setup and CLI). */
export const DEFAULT_BLOCK_PATTERNS: BlockPattern[] = [
  { label: "秘密鍵ヘッダ", pattern: "-----BEGIN (?:RSA |EC |OPENSSH |PGP )?PRIVATE KEY-----" },
  { label: "OpenAI形式APIキー", pattern: "\\bsk-(?:proj-)?[A-Za-z0-9_\\-]{20,}\\b" },
  { label: "AWSアクセスキー", pattern: "\\b(?:AKIA|ASIA)[A-Z0-9]{16}\\b" },
  { label: "GitHubトークン", pattern: "\\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}\\b|\\bgithub_pat_[A-Za-z0-9_]{20,}\\b" },
  { label: "Slackトークン", pattern: "\\bxox[baprs]-[A-Za-z0-9\\-]{10,}\\b" },
  { label: "Google APIキー", pattern: "\\bAIza[A-Za-z0-9_\\-]{35}\\b" },
  { label: "JWT", pattern: "\\beyJ[A-Za-z0-9_\\-]{10,}\\.[A-Za-z0-9_\\-]{10,}\\.[A-Za-z0-9_\\-]{10,}\\b" },
  { label: "クレジットカード番号", pattern: "(Luhn検証付き13〜19桁カード番号)" },
  { label: "日本の電話番号", pattern: "(?<!\\d)0\\d{1,4}-\\d{1,4}-\\d{4}(?!\\d)|(?<!\\d)0[789]0\\d{8}(?!\\d)" },
  { label: "マイナンバー形式", pattern: "(チェックディジット検証付き12桁個人番号)" },
];

const BUILTIN_REGEX_RULES: ReadonlyArray<{ label: string; re: RegExp }> = [
  { label: "秘密鍵ヘッダ", re: /-----BEGIN (?:RSA |EC |OPENSSH |PGP )?PRIVATE KEY-----/ },
  { label: "OpenAI形式APIキー", re: /\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}\b/ },
  { label: "AWSアクセスキー", re: /\b(?:AKIA|ASIA)[A-Z0-9]{16}\b/ },
  { label: "GitHubトークン", re: /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}\b|\bgithub_pat_[A-Za-z0-9_]{20,}\b/ },
  { label: "Slackトークン", re: /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/ },
  { label: "Google APIキー", re: /\bAIza[A-Za-z0-9_-]{35}\b/ },
  { label: "JWT", re: /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/ },
  { label: "日本の電話番号", re: /(?<!\d)0\d{1,4}-\d{1,4}-\d{4}(?!\d)|(?<!\d)0[789]0\d{8}(?!\d)/ },
];

/** Standard Luhn checksum validation for digit-only strings. */
export function luhnCheck(digits: string): boolean {
  if (!/^\d+$/.test(digits)) return false;
  let sum = 0;
  let doubleNext = false;
  for (let i = digits.length - 1; i >= 0; i--) {
    let d = digits.charCodeAt(i) - 48;
    if (doubleNext) {
      d *= 2;
      if (d > 9) d -= 9;
    }
    sum += d;
    doubleNext = !doubleNext;
  }
  return sum % 10 === 0;
}

function isAllSameDigit(digits: string): boolean {
  if (digits.length === 0) return true;
  const first = digits.charCodeAt(0);
  for (let i = 1; i < digits.length; i++) {
    if (digits.charCodeAt(i) !== first) return false;
  }
  return true;
}

/**
 * Payment card IIN/BIN prefix + length + Luhn check.
 * Excludes Unix millisecond timestamps (16../17../18../19../20..),
 * ISBN-13 (978../979..), all-same-digit placeholders, and non-Luhn numbers.
 */
export function isLikelyPaymentCard(digits: string): boolean {
  if (digits.length < 13 || digits.length > 19 || !/^\d+$/.test(digits)) return false;
  if (isAllSameDigit(digits)) return false;
  const len = digits.length;
  const matchesIin =
    // Visa (13, 16, 19)
    (digits.startsWith("4") && (len === 13 || len === 16 || len === 19)) ||
    // Mastercard 51-55 or 2221-2720 (16)
    (len === 16 && /^(?:5[1-5]|222[1-9]|22[3-9]\d|2[3-6]\d{2}|27[01]\d|2720)/.test(digits)) ||
    // American Express 34 / 37 (15)
    (len === 15 && /^3[47]/.test(digits)) ||
    // JCB 3528-3589 (16-19)
    (len >= 16 && len <= 19 && /^35(?:2[89]|[3-8]\d)/.test(digits)) ||
    // Diners Club 300-305, 36, 38-39 (14-19)
    (len >= 14 && len <= 19 && /^3(?:0[0-5]|[689])/.test(digits)) ||
    // Discover 6011, 644-649, 65 (16-19)
    (len >= 16 && len <= 19 && /^6(?:011|4[4-9]|5)/.test(digits)) ||
    // UnionPay 62 (16-19)
    (len >= 16 && len <= 19 && digits.startsWith("62")) ||
    // Maestro 50, 56-69 (13-19)
    (len >= 13 && len <= 19 && /^(?:50|5[6-9]|6\d)/.test(digits));

  if (!matchesIin) return false;
  return luhnCheck(digits);
}

/**
 * Official Japanese Individual Number (My Number) 12-digit check-digit check
 * (番号法施行規則). Excludes all-same-digit placeholders and ordinary 12-digit
 * IDs whose 12th digit does not match the statutory check digit.
 */
export function verifyMyNumberCheckDigit(digits: string): boolean {
  if (!/^\d{12}$/.test(digits)) return false;
  if (isAllSameDigit(digits)) return false;
  let sum = 0;
  for (let n = 1; n <= 11; n++) {
    const p = digits.charCodeAt(11 - n) - 48;
    const q = n <= 6 ? n + 1 : n - 5;
    sum += p * q;
  }
  const rem = sum % 11;
  const expected = rem <= 1 ? 0 : 11 - rem;
  return expected === digits.charCodeAt(11) - 48;
}

// Linear-time O(n) candidate extractors (zero nested quantifiers).
const CARD_HYPHEN_OR_PLAIN_RE = /(?<![0-9])[0-9]+(?:-[0-9]+)*(?![0-9])/g;
const CARD_SPACE_RE = /(?<![0-9-])[0-9]+(?: [0-9]+)*(?![0-9-])/g;
const MY_NUMBER_CANDIDATE_RE = /(?<![0-9-])[0-9]{4}(?: [0-9]{4}){2}(?![0-9-])|(?<![0-9])[0-9]{12}(?![0-9])/g;

function containsPaymentCard(text: string): boolean {
  CARD_HYPHEN_OR_PLAIN_RE.lastIndex = 0;
  let m: RegExpExecArray | null;
  while ((m = CARD_HYPHEN_OR_PLAIN_RE.exec(text)) !== null) {
    const digits = m[0].replace(/-/g, "");
    if (digits.length >= 13 && digits.length <= 19 && isLikelyPaymentCard(digits)) {
      return true;
    }
  }
  CARD_SPACE_RE.lastIndex = 0;
  while ((m = CARD_SPACE_RE.exec(text)) !== null) {
    if (!m[0].includes(" ")) continue; // plain runs already checked above
    const digits = m[0].replace(/ /g, "");
    if (digits.length >= 13 && digits.length <= 19 && isLikelyPaymentCard(digits)) {
      return true;
    }
  }
  return false;
}

function containsMyNumber(text: string): boolean {
  MY_NUMBER_CANDIDATE_RE.lastIndex = 0;
  let m: RegExpExecArray | null;
  while ((m = MY_NUMBER_CANDIDATE_RE.exec(text)) !== null) {
    const digits = m[0].replace(/ /g, "");
    if (verifyMyNumberCheckDigit(digits)) {
      return true;
    }
  }
  return false;
}

/**
 * Helper retained for compatibility: wraps a literal phrase as a BlockPattern metadata object.
 * Note: Blocklist matches literal phrases via verbatim substring checks, not user RegExp.
 */
export function literalPattern(text: string): BlockPattern {
  return {
    label: "カスタム禁止ワード",
    pattern: text.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"),
  };
}

export class Blocklist {
  private readonly literals: readonly string[];

  /**
   * Construct a Blocklist with built-in patterns plus literal phrases only.
   * User-supplied RegExp patterns are never compiled or executed (spec §3.J, §6.1).
   */
  constructor(extraLiterals: readonly string[] = []) {
    this.literals = extraLiterals.filter((s) => typeof s === "string" && s.length > 0);
  }

  /** Returns the label of the first matching built-in rule or literal phrase, or null. */
  check(text: string): string | null {
    for (const rule of BUILTIN_REGEX_RULES) {
      if (rule.re.test(text)) return rule.label;
    }
    if (containsPaymentCard(text)) {
      return "クレジットカード番号";
    }
    if (containsMyNumber(text)) {
      return "マイナンバー形式";
    }
    for (const lit of this.literals) {
      if (text.includes(lit)) return "カスタム禁止ワード";
    }
    return null;
  }

  assertClean(text: string): void {
    const label = this.check(text);
    if (label !== null) throw new BlockedError(label);
  }
}
