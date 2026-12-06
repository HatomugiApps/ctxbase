// Owner browser session (v0.2): a signed cookie that proves this browser
// once presented the owner token, so the token is typed once per browser
// instead of at every approval. The cookie value is an HMAC-signed blob
// (core/auth.ts, prefix "ctxs1"); it is HttpOnly and carries no data.
//
// Scope discipline: the session authenticates only the owner-gated browser
// surfaces (/setup and the OAuth consent screen). /export continues to
// require the owner token itself, and no MCP path accepts the cookie.

import { OWNER_SESSION_TTL_SECONDS, issueOwnerSession, readOwnerSession } from "../core/index.js";

export const OWNER_COOKIE_NAME = "ctxbase_owner_session";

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

export async function hasOwnerSession(request: Request, oauthSecret: string): Promise<boolean> {
  const value = readCookie(request, OWNER_COOKIE_NAME);
  if (!value) return false;
  return readOwnerSession(value, oauthSecret, Math.floor(Date.now() / 1000));
}

export async function ownerSessionSetCookie(oauthSecret: string): Promise<string> {
  const value = await issueOwnerSession(oauthSecret, Math.floor(Date.now() / 1000));
  return (
    `${OWNER_COOKIE_NAME}=${value}; Path=/; HttpOnly; Secure; SameSite=Lax; ` +
    `Max-Age=${OWNER_SESSION_TTL_SECONDS}`
  );
}

export function ownerSessionClearCookie(): string {
  return `${OWNER_COOKIE_NAME}=; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=0`;
}
