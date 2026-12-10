// Owner browser session (spec §3.I): a signed cookie ("ctxs2.<payload>.<sig>")
// bound to:
//   - a purpose-separated signing key derived from (oauthSecret, ownerTokenSha256)
//   - config v2 `ownerSessionEpoch` (bumped by POST /setup/session/revoke-all)
//   - unique `jti`, `iat`, and 30-day `exp`
//
// Scope discipline: the session authenticates only the owner-gated browser
// surfaces (/setup and the OAuth consent screen). /export, diagnostics/recovery,
// and all MCP endpoints refuse session cookies.

import {
  FORM_CSRF_TTL_SECONDS,
  OWNER_SESSION_TTL_SECONDS,
  constantTimeEqual,
  deriveSessionCsrfToken,
  issueFormCsrfToken,
  issueOwnerSession,
  verifyFormCsrfToken,
  verifyOwnerSession,
  type FormCsrfScope,
  type OwnerSessionPayload,
} from "../core/index.js";
import type { WorkerDeps } from "./config.js";

export const OWNER_COOKIE_NAME = "ctxbase_owner_session";
export const LOGIN_CSRF_COOKIE_NAME = "ctxbase_login_csrf";
export const OAUTH_CSRF_COOKIE_NAME = "ctxbase_oauth_csrf";

export type OwnerSessionRequestResult =
  | { ok: true; payload: OwnerSessionPayload }
  | {
      ok: false;
      reason: "missing" | "invalid" | "expired" | "epoch_mismatch";
      payload?: OwnerSessionPayload;
    };

export function readCookie(request: Request, name: string): string | null {
  const header = request.headers.get("cookie");
  if (!header) return null;
  for (const part of header.split(";")) {
    const eq = part.indexOf("=");
    if (eq < 0) continue;
    if (part.slice(0, eq).trim() === name) return part.slice(eq + 1).trim();
  }
  return null;
}

export function hasOwnerSessionCookie(request: Request): boolean {
  const val = readCookie(request, OWNER_COOKIE_NAME);
  return val !== null && val.length > 0;
}

export async function verifyOwnerSessionRequest(
  request: Request,
  opts: {
    oauthSecret: string;
    ownerTokenSha256: string;
    expectedEpoch: number;
    nowSeconds?: number;
  },
): Promise<OwnerSessionRequestResult> {
  const value = readCookie(request, OWNER_COOKIE_NAME);
  if (!value) return { ok: false, reason: "missing" };
  return verifyOwnerSession(value, {
    oauthSecret: opts.oauthSecret,
    ownerTokenSha256: opts.ownerTokenSha256,
    expectedEpoch: opts.expectedEpoch,
    nowSeconds: opts.nowSeconds ?? Math.floor(Date.now() / 1000),
  });
}

export async function hasOwnerSession(
  request: Request,
  deps: WorkerDeps,
  nowSeconds?: number,
): Promise<boolean> {
  const res = await verifyOwnerSessionRequest(request, {
    oauthSecret: deps.oauthSecret,
    ownerTokenSha256: deps.config.ownerTokenSha256,
    expectedEpoch: deps.config.ownerSessionEpoch ?? 0,
    nowSeconds,
  });
  return res.ok;
}

export async function issueOwnerSessionCookie(opts: {
  oauthSecret: string;
  ownerTokenSha256: string;
  ownerSessionEpoch: number;
  nowSeconds?: number;
  ttlSeconds?: number;
}): Promise<{
  setCookie: string;
  payload: OwnerSessionPayload;
  csrfToken: string;
}> {
  const nowSeconds = opts.nowSeconds ?? Math.floor(Date.now() / 1000);
  const ttlSeconds = opts.ttlSeconds ?? OWNER_SESSION_TTL_SECONDS;
  const { token, payload } = await issueOwnerSession({
    oauthSecret: opts.oauthSecret,
    ownerTokenSha256: opts.ownerTokenSha256,
    ownerSessionEpoch: opts.ownerSessionEpoch,
    nowSeconds,
    ttlSeconds,
  });
  const csrfToken = await deriveSessionCsrfToken({
    oauthSecret: opts.oauthSecret,
    ownerTokenSha256: opts.ownerTokenSha256,
    jti: payload.jti,
    ownerSessionEpoch: payload.ownerSessionEpoch,
  });
  const setCookie =
    `${OWNER_COOKIE_NAME}=${token}; Path=/; HttpOnly; Secure; SameSite=Lax; ` +
    `Max-Age=${ttlSeconds}`;
  return { setCookie, payload, csrfToken };
}

export function ownerSessionClearCookie(): string {
  return `${OWNER_COOKIE_NAME}=; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=0`;
}

function formCsrfCookieMeta(scope: FormCsrfScope): { name: string; path: string } {
  if (scope === "login") {
    return { name: LOGIN_CSRF_COOKIE_NAME, path: "/setup/login" };
  }
  return { name: OAUTH_CSRF_COOKIE_NAME, path: "/oauth/authorize" };
}

export async function issueFormCsrfCookie(opts: {
  oauthSecret: string;
  ownerTokenSha256: string;
  scope: FormCsrfScope;
  nowSeconds?: number;
  ttlSeconds?: number;
}): Promise<{ token: string; setCookie: string }> {
  const nowSeconds = opts.nowSeconds ?? Math.floor(Date.now() / 1000);
  const ttlSeconds = opts.ttlSeconds ?? FORM_CSRF_TTL_SECONDS;
  const token = await issueFormCsrfToken({
    oauthSecret: opts.oauthSecret,
    ownerTokenSha256: opts.ownerTokenSha256,
    scope: opts.scope,
    nowSeconds,
    ttlSeconds,
  });
  const { name, path } = formCsrfCookieMeta(opts.scope);
  const setCookie = `${name}=${token}; Path=${path}; HttpOnly; Secure; SameSite=Lax; Max-Age=${ttlSeconds}`;
  return { token, setCookie };
}

export async function verifyFormCsrfDoubleSubmit(
  request: Request,
  opts: {
    submittedToken: string | null | undefined;
    oauthSecret: string;
    ownerTokenSha256: string;
    scope: FormCsrfScope;
    nowSeconds?: number;
  },
): Promise<boolean> {
  const submitted = (opts.submittedToken ?? "").trim();
  if (!submitted) return false;
  const { name } = formCsrfCookieMeta(opts.scope);
  const cookieToken = readCookie(request, name);
  if (!cookieToken) return false;
  if (!constantTimeEqual(cookieToken, submitted)) return false;
  return verifyFormCsrfToken(submitted, {
    oauthSecret: opts.oauthSecret,
    ownerTokenSha256: opts.ownerTokenSha256,
    scope: opts.scope,
    nowSeconds: opts.nowSeconds ?? Math.floor(Date.now() / 1000),
  });
}
