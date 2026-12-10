// Read-only wrangler.toml & package.json project config reader (spec §3.F, §2.5).
//
// Invariants:
// - NEVER writes to or mutates Git-tracked files (`wrangler.toml`, `package.json`).
// - Treats `wrangler.toml` as the single source of truth for Worker name, R2 bucket name,
//   Durable Object binding, and Rate Limiting bindings (no `CTXBASE_BUCKET` override).
// - Fails closed with actionable diagnostics when required fields or bindings are missing.

import { existsSync, readFileSync } from "node:fs";
import { resolve } from "node:path";

export const EXPECTED_R2_BINDING = "CTXBASE_R2";
export const EXPECTED_DO_BINDING = "SECTION_APPENDER";
export const EXPECTED_DO_CLASS = "SectionAppender";

export const EXPECTED_RATE_LIMIT_BINDINGS = Object.freeze([
  Object.freeze({ name: "PUBLIC_RATE_LIMITER", namespaceId: "1001" }),
  Object.freeze({ name: "AUTH_RATE_LIMITER", namespaceId: "1002" }),
  Object.freeze({ name: "MCP_RATE_LIMITER", namespaceId: "1003" }),
  Object.freeze({ name: "EXPENSIVE_RATE_LIMITER", namespaceId: "1004" }),
  Object.freeze({ name: "OWNER_TRANSFER_RATE_LIMITER", namespaceId: "1005" }),
]);

export class ProjectConfigError extends Error {
  constructor(message, code = "invalid_project_config", issues = []) {
    super(message);
    this.name = "ProjectConfigError";
    this.code = code;
    this.issues = issues;
  }
}

/**
 * Strip `# ...` comments outside quoted strings on a single TOML line.
 */
function stripTomlComment(line) {
  let inDouble = false;
  let inSingle = false;
  let escaped = false;
  for (let i = 0; i < line.length; i++) {
    const ch = line[i];
    if (inDouble) {
      if (escaped) {
        escaped = false;
      } else if (ch === "\\") {
        escaped = true;
      } else if (ch === '"') {
        inDouble = false;
      }
      continue;
    }
    if (inSingle) {
      if (ch === "'") inSingle = false;
      continue;
    }
    if (ch === '"') {
      inDouble = true;
    } else if (ch === "'") {
      inSingle = true;
    } else if (ch === "#") {
      return line.slice(0, i);
    }
  }
  return line;
}

/**
 * Split a comma-separated list respecting quotes, brackets `[...]`, and braces `{...}`.
 */
function splitTopLevelCommas(text) {
  const parts = [];
  let current = "";
  let inDouble = false;
  let inSingle = false;
  let escaped = false;
  let bracketDepth = 0;
  let braceDepth = 0;

  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (inDouble) {
      current += ch;
      if (escaped) escaped = false;
      else if (ch === "\\") escaped = true;
      else if (ch === '"') inDouble = false;
      continue;
    }
    if (inSingle) {
      current += ch;
      if (ch === "'") inSingle = false;
      continue;
    }
    if (ch === '"') {
      inDouble = true;
      current += ch;
    } else if (ch === "'") {
      inSingle = true;
      current += ch;
    } else if (ch === "[") {
      bracketDepth++;
      current += ch;
    } else if (ch === "]") {
      bracketDepth--;
      current += ch;
    } else if (ch === "{") {
      braceDepth++;
      current += ch;
    } else if (ch === "}") {
      braceDepth--;
      current += ch;
    } else if (ch === "," && bracketDepth === 0 && braceDepth === 0) {
      if (current.trim()) parts.push(current.trim());
      current = "";
    } else {
      current += ch;
    }
  }
  if (current.trim()) parts.push(current.trim());
  return parts;
}

function parseTomlValue(raw) {
  const v = raw.trim();
  if (!v) return undefined;

  if (v.startsWith('"') && v.endsWith('"') && v.length >= 2) {
    try {
      return JSON.parse(v);
    } catch {
      return v.slice(1, -1);
    }
  }
  if (v.startsWith("'") && v.endsWith("'") && v.length >= 2) {
    return v.slice(1, -1);
  }
  if (v === "true") return true;
  if (v === "false") return false;
  if (/^[+-]?\d+$/.test(v)) return Number(v);
  if (/^[+-]?\d+\.\d+$/.test(v)) return Number(v);

  if (v.startsWith("[") && v.endsWith("]")) {
    const inner = v.slice(1, -1).trim();
    if (!inner) return [];
    return splitTopLevelCommas(inner).map((item) => parseTomlValue(item));
  }

  if (v.startsWith("{") && v.endsWith("}")) {
    const inner = v.slice(1, -1).trim();
    const obj = {};
    if (!inner) return obj;
    for (const pair of splitTopLevelCommas(inner)) {
      const eq = pair.indexOf("=");
      if (eq <= 0) continue;
      const key = pair.slice(0, eq).trim().replace(/^["']|["']$/g, "");
      const val = parseTomlValue(pair.slice(eq + 1));
      obj[key] = val;
    }
    return obj;
  }

  return v;
}

/**
 * Minimal, dependency-free TOML parser supporting the subset used by wrangler.toml
 * (top-level keys, `[table]`, `[[array_of_tables]]`, inline tables `{...}`, arrays `[...]`,
 * multi-line arrays, strings, numbers, booleans, and `#` comments).
 */
export function parseWranglerToml(source) {
  if (typeof source !== "string") {
    throw new ProjectConfigError("wrangler.toml の内容が文字列ではありません。", "invalid_toml");
  }

  const root = {};
  let currentTarget = root;

  const rawLines = source.replace(/\r\n/g, "\n").split("\n");
  let pendingKey = null;
  let pendingValue = "";
  let pendingBracketDepth = 0;
  let pendingBraceDepth = 0;

  const countDelims = (text) => {
    let inDouble = false;
    let inSingle = false;
    let escaped = false;
    let b = 0;
    let c = 0;
    for (let i = 0; i < text.length; i++) {
      const ch = text[i];
      if (inDouble) {
        if (escaped) escaped = false;
        else if (ch === "\\") escaped = true;
        else if (ch === '"') inDouble = false;
        continue;
      }
      if (inSingle) {
        if (ch === "'") inSingle = false;
        continue;
      }
      if (ch === '"') inDouble = true;
      else if (ch === "'") inSingle = true;
      else if (ch === "[") b++;
      else if (ch === "]") b--;
      else if (ch === "{") c++;
      else if (ch === "}") c--;
    }
    return { b, c };
  };

  const assignKey = (target, key, val) => {
    const parts = key.split(".").map((p) => p.trim().replace(/^["']|["']$/g, ""));
    let obj = target;
    for (let i = 0; i < parts.length - 1; i++) {
      const seg = parts[i];
      if (!obj[seg] || typeof obj[seg] !== "object" || Array.isArray(obj[seg])) {
        obj[seg] = {};
      }
      obj = obj[seg];
    }
    obj[parts[parts.length - 1]] = val;
  };

  for (const rawLine of rawLines) {
    const cleaned = stripTomlComment(rawLine).trim();
    if (!cleaned) continue;

    if (pendingKey !== null) {
      pendingValue += " " + cleaned;
      const d = countDelims(cleaned);
      pendingBracketDepth += d.b;
      pendingBraceDepth += d.c;
      if (pendingBracketDepth <= 0 && pendingBraceDepth <= 0) {
        assignKey(currentTarget, pendingKey, parseTomlValue(pendingValue));
        pendingKey = null;
        pendingValue = "";
        pendingBracketDepth = 0;
        pendingBraceDepth = 0;
      }
      continue;
    }

    if (cleaned.startsWith("[[") && cleaned.endsWith("]]")) {
      const path = cleaned
        .slice(2, -2)
        .trim()
        .split(".")
        .map((p) => p.trim().replace(/^["']|["']$/g, ""));
      let obj = root;
      for (let i = 0; i < path.length - 1; i++) {
        const seg = path[i];
        if (!obj[seg]) obj[seg] = {};
        obj = Array.isArray(obj[seg]) ? obj[seg][obj[seg].length - 1] : obj[seg];
      }
      const leaf = path[path.length - 1];
      if (!Array.isArray(obj[leaf])) obj[leaf] = [];
      const next = {};
      obj[leaf].push(next);
      currentTarget = next;
      continue;
    }

    if (cleaned.startsWith("[") && cleaned.endsWith("]")) {
      const path = cleaned
        .slice(1, -1)
        .trim()
        .split(".")
        .map((p) => p.trim().replace(/^["']|["']$/g, ""));
      let obj = root;
      for (const seg of path) {
        if (!obj[seg] || typeof obj[seg] !== "object") obj[seg] = {};
        obj = Array.isArray(obj[seg]) ? obj[seg][obj[seg].length - 1] : obj[seg];
      }
      currentTarget = obj;
      continue;
    }

    const eq = cleaned.indexOf("=");
    if (eq <= 0) continue;
    const key = cleaned.slice(0, eq).trim();
    const rhs = cleaned.slice(eq + 1).trim();
    const d = countDelims(rhs);
    if (d.b > 0 || d.c > 0) {
      pendingKey = key;
      pendingValue = rhs;
      pendingBracketDepth = d.b;
      pendingBraceDepth = d.c;
    } else {
      assignKey(currentTarget, key, parseTomlValue(rhs));
    }
  }

  return root;
}

/**
 * Extract structured ctxbase project configuration from parsed wrangler.toml.
 */
export function extractProjectConfig(parsed, configPath = "wrangler.toml") {
  const workerName = typeof parsed.name === "string" ? parsed.name.trim() : "";
  const main = typeof parsed.main === "string" ? parsed.main.trim() : "";
  const compatibilityDate =
    typeof parsed.compatibility_date === "string" ? parsed.compatibility_date.trim() : "";

  const r2Buckets = Array.isArray(parsed.r2_buckets)
    ? parsed.r2_buckets.map((b) => ({
        binding: typeof b?.binding === "string" ? b.binding.trim() : "",
        bucketName: typeof b?.bucket_name === "string" ? b.bucket_name.trim() : "",
      }))
    : [];

  const primaryR2 = r2Buckets.find((b) => b.binding === EXPECTED_R2_BINDING) ?? null;

  const doBindingsRaw = Array.isArray(parsed.durable_objects?.bindings)
    ? parsed.durable_objects.bindings
    : [];
  const durableObjects = doBindingsRaw.map((b) => ({
    name: typeof b?.name === "string" ? b.name.trim() : "",
    className: typeof b?.class_name === "string" ? b.class_name.trim() : "",
  }));

  const migrations = Array.isArray(parsed.migrations) ? parsed.migrations : [];

  const rateLimits = Array.isArray(parsed.ratelimits)
    ? parsed.ratelimits.map((r) => ({
        name: typeof r?.name === "string" ? r.name.trim() : "",
        namespaceId:
          typeof r?.namespace_id === "string"
            ? r.namespace_id.trim()
            : typeof r?.namespace_id === "number"
              ? String(r.namespace_id)
              : "",
        limit: typeof r?.simple?.limit === "number" ? r.simple.limit : null,
        period: typeof r?.simple?.period === "number" ? r.simple.period : null,
      }))
    : [];

  return {
    configPath,
    workerName,
    main,
    compatibilityDate,
    r2Binding: primaryR2?.binding ?? "",
    bucketName: primaryR2?.bucketName ?? "",
    r2Buckets,
    durableObjects,
    migrations,
    rateLimits,
  };
}

/**
 * Validate that all required ctxbase bindings and fixed Rate Limiting namespace_ids
 * are present in wrangler.toml.
 */
export function validateProjectConfig(config) {
  const issues = [];
  if (!config.workerName) {
    issues.push("wrangler.toml に Worker 名（name）が設定されていません。");
  }
  if (!config.main) {
    issues.push("wrangler.toml にエントリポイント（main）が設定されていません。");
  }
  if (!config.compatibilityDate || !/^\d{4}-\d{2}-\d{2}$/.test(config.compatibilityDate)) {
    issues.push("wrangler.toml に有効な compatibility_date（YYYY-MM-DD）が設定されていません。");
  }
  if (!config.bucketName) {
    issues.push(
      `wrangler.toml の [[r2_buckets]] に binding = "${EXPECTED_R2_BINDING}" の bucket_name が設定されていません。`,
    );
  }
  const hasDo = config.durableObjects.some(
    (d) => d.name === EXPECTED_DO_BINDING && d.className === EXPECTED_DO_CLASS,
  );
  if (!hasDo) {
    issues.push(
      `wrangler.toml の [durable_objects] に ${EXPECTED_DO_BINDING} (${EXPECTED_DO_CLASS}) が設定されていません。`,
    );
  }

  for (const expected of EXPECTED_RATE_LIMIT_BINDINGS) {
    const found = config.rateLimits.find((r) => r.name === expected.name);
    if (!found) {
      issues.push(
        `wrangler.toml の [[ratelimits]] に ${expected.name}（固定 namespace_id = "${expected.namespaceId}"）がありません。`,
      );
      continue;
    }
    if (found.namespaceId !== expected.namespaceId) {
      issues.push(
        `wrangler.toml の ${expected.name} の namespace_id が固定値 "${expected.namespaceId}" ではありません（現在: "${found.namespaceId}"）。`,
      );
    }
    if (!Number.isInteger(found.limit) || found.limit <= 0 || !Number.isInteger(found.period) || found.period <= 0) {
      issues.push(`wrangler.toml の ${expected.name} に有効な simple = { limit, period } がありません。`);
    }
  }

  return { ok: issues.length === 0, issues };
}

/**
 * Load and validate wrangler.toml from disk without ever modifying it.
 */
export function loadProjectConfig(opts = {}) {
  const cwd = opts.cwd ?? process.cwd();
  const configPath = resolve(cwd, opts.configPath ?? "wrangler.toml");
  if (!existsSync(configPath)) {
    throw new ProjectConfigError(
      `wrangler.toml が見つかりません: ${configPath}（リポジトリ直下で実行するか --config で指定してください）`,
      "missing_wrangler_toml",
    );
  }
  const raw = readFileSync(configPath, "utf8");
  const parsed = parseWranglerToml(raw);
  const config = extractProjectConfig(parsed, configPath);
  const validation = validateProjectConfig(config);
  if (!validation.ok) {
    throw new ProjectConfigError(
      `wrangler.toml の必須設定が不足または不正です:\n${validation.issues.map((i) => `  - ${i}`).join("\n")}`,
      "invalid_wrangler_toml",
      validation.issues,
    );
  }
  return config;
}

/**
 * Read the expected application version from package.json (read-only).
 */
export function loadExpectedAppVersion(opts = {}) {
  const cwd = opts.cwd ?? process.cwd();
  const pkgPath = resolve(cwd, "package.json");
  if (!existsSync(pkgPath)) {
    throw new ProjectConfigError(`package.json が見つかりません: ${pkgPath}`, "missing_package_json");
  }
  let parsed;
  try {
    parsed = JSON.parse(readFileSync(pkgPath, "utf8"));
  } catch {
    throw new ProjectConfigError(`package.json の JSON 構文が壊れています: ${pkgPath}`, "invalid_package_json");
  }
  if (typeof parsed?.version !== "string" || !parsed.version.trim()) {
    throw new ProjectConfigError("package.json に version が設定されていません。", "invalid_package_json");
  }
  return parsed.version.trim();
}
