// Shared HTTP security middleware & helpers (spec §3.I):
// - Same-Origin & Fetch Metadata (`Origin` exact match + `Sec-Fetch-Site: same-origin`)
// - Session-bound CSRF header (`X-Ctxbase-CSRF`) & double-submit form CSRF checks
// - Strict CSP builders for `/setup` and OAuth consent screens
// - Cache-Control policy (`no-store` everywhere except OAuth metadata `public, max-age=300`)
// - Universal security headers (`X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`,
//   `X-Content-Type-Options: nosniff`, `Strict-Transport-Security` on HTTPS, zero CORS)
//
// Invariant: Every worker response — including all 4xx/5xx errors — passes through
// `applySecurityHeaders()` so no response ever omits headers or leaks cacheable secrets.

import {
  verifySessionCsrfToken,
  type OwnerSessionPayload,
} from "../core/index.js";

export const CSRF_HEADER_NAME = "x-ctxbase-csrf";

export const DEFAULT_NON_HTML_CSP = "default-src 'none'; frame-ancestors 'none'";

export const OAUTH_METADATA_CACHE_CONTROL = "public, max-age=300";

const OAUTH_METADATA_PATHS = new Set<string>([
  "/.well-known/oauth-authorization-server",
  "/.well-known/oauth-protected-resource",
]);
const OAUTH_METADATA_AGENT_PATH_RE = /^\/\.well-known\/oauth-protected-resource\/mcp\/[a-z0-9][a-z0-9-]*$/;

export interface OriginVerificationResult {
  ok: boolean;
  reason?: "missing_origin" | "origin_mismatch" | "cross_site_fetch";
}

export interface VerifySameOriginOptions {
  /**
   * Under `Referrer-Policy: no-referrer`, browsers send `Origin: null` on native
   * HTML `<form method="POST">` navigations even for same-origin submissions,
   * while still attaching the browser-enforced `Sec-Fetch-Site: same-origin` header.
   * Enable ONLY on native form POST handlers that also verify double-submit CSRF.
   */
  allowNullOriginWhenSameOriginFetchSite?: boolean;
}

/**
 * Verify that a state-changing browser request comes from the exact same origin.
 * - `Origin` header MUST be present and match `new URL(request.url).origin` verbatim
 *   (or `Origin: null` ONLY when `allowNullOriginWhenSameOriginFetchSite` is set AND
 *   `Sec-Fetch-Site` is literally `same-origin`).
 * - If `Sec-Fetch-Site` is present, ONLY `same-origin` is allowed.
 */
export function verifySameOrigin(
  request: Request,
  opts: VerifySameOriginOptions = {},
): OriginVerificationResult {
  const expectedOrigin = new URL(request.url).origin;
  const origin = request.headers.get("origin");
  if (!origin) {
    return { ok: false, reason: "missing_origin" };
  }
  const secFetchSite = request.headers.get("sec-fetch-site");
  const normalizedSfs = secFetchSite !== null ? secFetchSite.trim().toLowerCase() : null;
  if (normalizedSfs !== null && normalizedSfs !== "same-origin") {
    return { ok: false, reason: "cross_site_fetch" };
  }
  if (origin === expectedOrigin) {
    return { ok: true };
  }
  if (
    opts.allowNullOriginWhenSameOriginFetchSite &&
    origin === "null" &&
    normalizedSfs === "same-origin"
  ) {
    return { ok: true };
  }
  return { ok: false, reason: "origin_mismatch" };
}

/** Verify the `X-Ctxbase-CSRF` header against the authenticated owner session's jti and epoch. */
export async function verifySessionCsrfHeader(
  request: Request,
  opts: {
    oauthSecret: string;
    ownerTokenSha256: string;
    session: OwnerSessionPayload;
  },
): Promise<boolean> {
  const token = request.headers.get(CSRF_HEADER_NAME)?.trim() ?? "";
  if (!token) return false;
  return verifySessionCsrfToken(token, {
    oauthSecret: opts.oauthSecret,
    ownerTokenSha256: opts.ownerTokenSha256,
    jti: opts.session.jti,
    ownerSessionEpoch: opts.session.ownerSessionEpoch,
  });
}

/** Strict nonce-bound CSP for `/setup` (preserves strict v0.2 policy). */
export function buildSetupCsp(nonce: string): string {
  return [
    "default-src 'none'",
    `script-src 'nonce-${nonce}'`,
    "style-src 'unsafe-inline'",
    "connect-src 'self'",
    "base-uri 'none'",
    "form-action 'self'",
    "frame-ancestors 'none'",
  ].join("; ");
}

/**
 * Strict CSP for OAuth browser screens (spec §3.I):
 * - `default-src 'none'`
 * - inline styles only (`style-src 'unsafe-inline'`)
 * - `form-action` allows ONLY `'self'` and the validated `redirect_uri` origin
 *   (so Chromium/Safari allow the post-approval 302 redirect while blocking arbitrary targets)
 * - `frame-ancestors 'none'`
 */
export function buildOAuthCsp(currentOrigin: string, validatedRedirectUri?: string | null): string {
  let formAction = "'self'";
  if (validatedRedirectUri) {
    try {
      const u = new URL(validatedRedirectUri);
      const isAllowedScheme =
        u.protocol === "https:" ||
        (u.protocol === "http:" && (u.hostname === "localhost" || u.hostname === "127.0.0.1"));
      if (isAllowedScheme && u.origin && u.origin !== "null" && !/[\s;,'"]/.test(u.origin)) {
        if (u.origin !== currentOrigin) {
          formAction = `'self' ${u.origin}`;
        }
      }
    } catch {
      // keep 'self' only
    }
  }
  return [
    "default-src 'none'",
    "style-src 'unsafe-inline'",
    "base-uri 'none'",
    `form-action ${formAction}`,
    "frame-ancestors 'none'",
  ].join("; ");
}

export function isOAuthMetadataPath(pathname: string): boolean {
  return OAUTH_METADATA_PATHS.has(pathname) || OAUTH_METADATA_AGENT_PATH_RE.test(pathname);
}

/**
 * Determine `Cache-Control` for a response:
 * - Only 2xx responses on OAuth discovery metadata endpoints may be publicly cached (max 300s).
 * - Everything else (including `/setup`, OAuth endpoints, admin API, export, backup,
 *   diagnostics, MCP, and ALL error responses) MUST be `no-store`.
 */
export function cacheControlForRoute(pathname: string, status: number): string {
  if (status >= 200 && status < 300 && isOAuthMetadataPath(pathname)) {
    return OAUTH_METADATA_CACHE_CONTROL;
  }
  return "no-store";
}

/**
 * Apply universal security headers, cache policy, HSTS (on HTTPS), no-CORS invariant,
 * and `X-Request-Id` to any worker response (including all errors).
 */
export function applySecurityHeaders(
  response: Response,
  opts: {
    url: URL;
    requestId?: string;
    defaultCsp?: string;
  },
): Response {
  const headers = new Headers(response.headers);

  // Strip any accidental CORS headers (P0 does not support cross-origin browser calls).
  headers.delete("access-control-allow-origin");
  headers.delete("access-control-allow-credentials");
  headers.delete("access-control-allow-methods");
  headers.delete("access-control-allow-headers");
  headers.delete("access-control-expose-headers");
  headers.delete("access-control-max-age");

  // Universal defensive headers
  headers.set("x-frame-options", "DENY");
  headers.set("referrer-policy", "no-referrer");
  headers.set("x-content-type-options", "nosniff");

  // Preserve route-specific CSP (e.g. /setup nonce CSP, OAuth form-action CSP);
  // attach strict default CSP if none was set.
  if (!headers.has("content-security-policy")) {
    headers.set("content-security-policy", opts.defaultCsp ?? DEFAULT_NON_HTML_CSP);
  }

  // Cache policy
  headers.set("cache-control", cacheControlForRoute(opts.url.pathname, response.status));

  // HSTS on HTTPS only
  if (opts.url.protocol === "https:") {
    headers.set("strict-transport-security", "max-age=31536000");
  }

  if (opts.requestId && headers.get("x-request-id") !== opts.requestId) {
    headers.set("x-request-id", opts.requestId);
  }

  return new Response(response.body, {
    status: response.status,
    statusText: response.statusText,
    headers,
  });
}
