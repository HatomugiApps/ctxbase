// Cloudflare Workers Rate Limiting binding abstraction & key builder (spec §3.J, §2.5).
//
// Invariants:
// - Workers Rate Limiting bindings are approximate per-PoP limits (period: 60s).
// - Keys combine host + route kind + actor (authenticated agent/owner, or unauthenticated
//   CF-Connecting-IP / "unknown").
// - CF-Connecting-IP is used ONLY for unauthenticated rate-limit keys, NEVER for auth/authz,
//   and is NEVER persisted to logs or audit storage.
// - Missing bindings are never silently treated as healthy: they emit a structured warning
//   log and fail `inspectRateLimitBindings()` for owner diagnostics (Stage 11 / F).

import { emitLog, type StructuredLogger } from "./http.js";

export interface RateLimiterBinding {
  limit(options: { key: string }): Promise<{ success: boolean }>;
}

export interface RateLimiterBindings {
  PUBLIC_RATE_LIMITER?: RateLimiterBinding;
  AUTH_RATE_LIMITER?: RateLimiterBinding;
  MCP_RATE_LIMITER?: RateLimiterBinding;
  EXPENSIVE_RATE_LIMITER?: RateLimiterBinding;
  OWNER_TRANSFER_RATE_LIMITER?: RateLimiterBinding;
}

export type RateLimitBucket = "public" | "auth" | "mcp" | "expensive" | "owner_transfer";

export type RateLimiterBindingName = keyof RateLimiterBindings;

export const RATE_LIMIT_PERIOD_SECONDS = 60;

export interface RateLimitBucketSpec {
  bucket: RateLimitBucket;
  bindingName: RateLimiterBindingName;
  namespaceId: string;
  limit: number;
  periodSeconds: number;
}

/** Canonical 5 rate limit bindings matching `wrangler.toml` (spec §3.J). */
export const RATE_LIMIT_SPECS: Record<RateLimitBucket, RateLimitBucketSpec> = {
  public: {
    bucket: "public",
    bindingName: "PUBLIC_RATE_LIMITER",
    namespaceId: "1001",
    limit: 60,
    periodSeconds: RATE_LIMIT_PERIOD_SECONDS,
  },
  auth: {
    bucket: "auth",
    bindingName: "AUTH_RATE_LIMITER",
    namespaceId: "1002",
    limit: 20,
    periodSeconds: RATE_LIMIT_PERIOD_SECONDS,
  },
  mcp: {
    bucket: "mcp",
    bindingName: "MCP_RATE_LIMITER",
    namespaceId: "1003",
    limit: 180,
    periodSeconds: RATE_LIMIT_PERIOD_SECONDS,
  },
  expensive: {
    bucket: "expensive",
    bindingName: "EXPENSIVE_RATE_LIMITER",
    namespaceId: "1004",
    limit: 30,
    periodSeconds: RATE_LIMIT_PERIOD_SECONDS,
  },
  owner_transfer: {
    bucket: "owner_transfer",
    bindingName: "OWNER_TRANSFER_RATE_LIMITER",
    namespaceId: "1005",
    limit: 600,
    periodSeconds: RATE_LIMIT_PERIOD_SECONDS,
  },
};

export const ALL_RATE_LIMIT_BINDING_NAMES: readonly RateLimiterBindingName[] = [
  "PUBLIC_RATE_LIMITER",
  "AUTH_RATE_LIMITER",
  "MCP_RATE_LIMITER",
  "EXPENSIVE_RATE_LIMITER",
  "OWNER_TRANSFER_RATE_LIMITER",
];

/** Backup/restore transfer paths reserved for `OWNER_TRANSFER_RATE_LIMITER` (Stage 10 K). */
const OWNER_TRANSFER_PATHS = new Set<string>([
  "/setup/backup/manifest",
  "/setup/backup/object",
  "/setup/restore/preflight",
  "/setup/restore/object",
]);

export function isOwnerTransferPath(pathname: string): boolean {
  return OWNER_TRANSFER_PATHS.has(pathname);
}

/**
 * Extract client key for unauthenticated rate-limit buckets only.
 * NEVER use this value for authentication, authorization, or persistent logs.
 */
export function extractUnauthClientKey(request: Request): string {
  const cfIp = request.headers.get("cf-connecting-ip")?.trim();
  if (!cfIp) return "unknown";
  // Keep key bounded and single-line safe.
  const sanitized = cfIp.replace(/[\r\n\s]/g, "").slice(0, 64);
  return sanitized.length > 0 ? sanitized : "unknown";
}

/** Build a scoped rate-limit key combining host, route kind, and actor. */
export function buildRateLimitKey(opts: {
  host: string;
  routeKind: string;
  actor: string;
}): string {
  const host = opts.host.trim().toLowerCase() || "unknown-host";
  const routeKind = opts.routeKind.trim().toLowerCase() || "unknown-route";
  const actor = opts.actor.trim() || "unknown";
  return `${host}:${routeKind}:${actor}`;
}

export interface RateLimitCheckResult {
  allowed: boolean;
  bucket: RateLimitBucket;
  bindingName: RateLimiterBindingName;
  retryAfterSeconds: number;
  missingBinding: boolean;
}

export interface RateLimitBindingsDiagnostics {
  ok: boolean;
  approximate: true;
  periodSeconds: number;
  configured: RateLimiterBindingName[];
  missing: RateLimiterBindingName[];
  bindings: Array<{
    bucket: RateLimitBucket;
    bindingName: RateLimiterBindingName;
    namespaceId: string;
    limit: number;
    periodSeconds: number;
    configured: boolean;
  }>;
}

/** Inspect whether all 5 required Rate Limiting bindings are present (used by `/setup/diagnostics`). */
export function inspectRateLimitBindings(
  bindings?: RateLimiterBindings,
): RateLimitBindingsDiagnostics {
  const configured: RateLimiterBindingName[] = [];
  const missing: RateLimiterBindingName[] = [];
  const details: RateLimitBindingsDiagnostics["bindings"] = [];

  for (const spec of Object.values(RATE_LIMIT_SPECS)) {
    const present = Boolean(
      bindings &&
        bindings[spec.bindingName] &&
        typeof bindings[spec.bindingName]?.limit === "function",
    );
    if (present) configured.push(spec.bindingName);
    else missing.push(spec.bindingName);
    details.push({
      bucket: spec.bucket,
      bindingName: spec.bindingName,
      namespaceId: spec.namespaceId,
      limit: spec.limit,
      periodSeconds: spec.periodSeconds,
      configured: present,
    });
  }

  return {
    ok: missing.length === 0,
    approximate: true,
    periodSeconds: RATE_LIMIT_PERIOD_SECONDS,
    configured,
    missing,
    bindings: details,
  };
}

export async function checkRateLimit(opts: {
  bindings?: RateLimiterBindings;
  bucket: RateLimitBucket;
  host: string;
  routeKind: string;
  actor: string;
  requestId: string;
  method?: string;
  logger?: StructuredLogger;
}): Promise<RateLimitCheckResult> {
  const spec = RATE_LIMIT_SPECS[opts.bucket];
  const limiter = opts.bindings?.[spec.bindingName];
  if (!limiter || typeof limiter.limit !== "function") {
    // Never silently treat missing binding as healthy: record a structured warning.
    emitLog(opts.logger, {
      level: "warn",
      event: "rate_limit_binding_missing",
      requestId: opts.requestId,
      routeKind: opts.routeKind,
      method: opts.method,
      bucket: opts.bucket,
      bindingName: spec.bindingName,
      missingBinding: true,
    });
    return {
      allowed: true,
      bucket: opts.bucket,
      bindingName: spec.bindingName,
      retryAfterSeconds: spec.periodSeconds,
      missingBinding: true,
    };
  }

  const key = buildRateLimitKey({
    host: opts.host,
    routeKind: opts.routeKind,
    actor: opts.actor,
  });
  const outcome = await limiter.limit({ key });
  if (!outcome.success) {
    emitLog(opts.logger, {
      level: "warn",
      event: "rate_limited",
      requestId: opts.requestId,
      routeKind: opts.routeKind,
      method: opts.method,
      status: 429,
      errorCode: "rate_limited",
      bucket: opts.bucket,
      bindingName: spec.bindingName,
    });
  }
  return {
    allowed: outcome.success,
    bucket: opts.bucket,
    bindingName: spec.bindingName,
    retryAfterSeconds: spec.periodSeconds,
    missingBinding: false,
  };
}
