// Credential helpers: SHA-256 token hashing, constant-time comparison, and
// stateless HMAC-signed OAuth codes / access tokens.
//
// Design notes (v0.1):
// - Agent Bearer tokens are stored only as SHA-256 hashes in configuration.
// - OAuth authorization codes and access tokens are signed blobs
//   ("ctxc1.<payload>.<sig>" / "ctxa1.<payload>.<sig>"), so the server keeps
//   no session state. Codes live 5 minutes, access tokens 1 hour.
// - PKCE (S256) is required for the authorization-code exchange.

function getCrypto(): Crypto {
  // WebCrypto is a global in both Cloudflare Workers and modern Node.
  return crypto;
}

export async function sha256Hex(text: string): Promise<string> {
  const digest = await getCrypto().subtle.digest("SHA-256", new TextEncoder().encode(text));
  return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

export function constantTimeEqual(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

function b64urlEncode(bytes: Uint8Array): string {
  let s = "";
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function b64urlDecode(text: string): Uint8Array {
  const b64 = text.replace(/-/g, "+").replace(/_/g, "/");
  const bin = atob(b64);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  return bytes;
}

async function hmac(secret: string, data: string): Promise<string> {
  const key = await getCrypto().subtle.importKey(
    "raw",
    new TextEncoder().encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const sig = await getCrypto().subtle.sign("HMAC", key, new TextEncoder().encode(data));
  return b64urlEncode(new Uint8Array(sig));
}

export interface SignedPayload {
  /** agent id the token acts as */
  sub: string;
  /** expiry, unix seconds */
  exp: number;
  [key: string]: unknown;
}

async function signBlob(prefix: string, payload: SignedPayload, secret: string): Promise<string> {
  const body = b64urlEncode(new TextEncoder().encode(JSON.stringify(payload)));
  const sig = await hmac(secret, `${prefix}.${body}`);
  return `${prefix}.${body}.${sig}`;
}

async function verifyBlob(
  prefix: string,
  blob: string,
  secret: string,
  nowSeconds: number,
): Promise<SignedPayload | null> {
  const parts = blob.split(".");
  if (parts.length !== 3 || parts[0] !== prefix) return null;
  const expected = await hmac(secret, `${parts[0]}.${parts[1]}`);
  if (!constantTimeEqual(expected, parts[2] as string)) return null;
  try {
    const payload = JSON.parse(new TextDecoder().decode(b64urlDecode(parts[1] as string))) as SignedPayload;
    if (typeof payload.sub !== "string" || typeof payload.exp !== "number") return null;
    if (payload.exp < nowSeconds) return null;
    return payload;
  } catch {
    return null;
  }
}

export interface AuthCodePayload extends SignedPayload {
  clientId: string;
  redirectUri: string;
  codeChallenge: string;
}

export async function issueAuthCode(payload: AuthCodePayload, secret: string): Promise<string> {
  return signBlob("ctxc1", payload, secret);
}

export async function readAuthCode(code: string, secret: string, nowSeconds: number): Promise<AuthCodePayload | null> {
  const p = await verifyBlob("ctxc1", code, secret, nowSeconds);
  if (!p) return null;
  if (typeof p.clientId !== "string" || typeof p.redirectUri !== "string" || typeof p.codeChallenge !== "string") {
    return null;
  }
  return p as AuthCodePayload;
}

export async function issueAccessToken(
  agentId: string,
  secret: string,
  nowSeconds: number,
  ttlSeconds = 3600,
  epoch?: number,
): Promise<string> {
  const payload: SignedPayload = { sub: agentId, exp: nowSeconds + ttlSeconds, scope: "mcp" };
  if (epoch !== undefined) payload.epoch = epoch;
  return signBlob("ctxa1", payload, secret);
}

export async function readAccessToken(token: string, secret: string, nowSeconds: number): Promise<string | null> {
  const p = await verifyBlob("ctxa1", token, secret, nowSeconds);
  return p ? p.sub : null;
}

/** Full access-token payload (v0.2), including the issuance epoch used for
 *  GUI-driven revocation. Tokens issued before v0.2 carry no epoch (= 0). */
export async function readAccessTokenPayload(
  token: string,
  secret: string,
  nowSeconds: number,
): Promise<SignedPayload | null> {
  return verifyBlob("ctxa1", token, secret, nowSeconds);
}

export function tokenEpochOf(payload: SignedPayload): number {
  return typeof payload.epoch === "number" && Number.isFinite(payload.epoch) ? Math.floor(payload.epoch) : 0;
}

export function isAccessToken(token: string): boolean {
  return token.startsWith("ctxa1.");
}

// --- Refresh tokens (v0.2) -------------------------------------------------
// Signed like access tokens ("ctxr1.…") but long-lived (30 days) and bound
// to the agent's tokenEpoch at issuance. Exchanging one rotates it: the
// token endpoint issues a fresh access token AND a fresh refresh token.
// Revocation is structural: bumping the agent's tokenEpoch in configuration
// makes every outstanding refresh (and access) token for that agent stale.

export const REFRESH_TOKEN_TTL_SECONDS = 30 * 24 * 3600;

export async function issueRefreshToken(
  agentId: string,
  secret: string,
  nowSeconds: number,
  epoch: number,
  ttlSeconds = REFRESH_TOKEN_TTL_SECONDS,
): Promise<string> {
  return signBlob("ctxr1", { sub: agentId, exp: nowSeconds + ttlSeconds, epoch, scope: "refresh" }, secret);
}

export async function readRefreshToken(
  token: string,
  secret: string,
  nowSeconds: number,
): Promise<{ agentId: string; epoch: number } | null> {
  const p = await verifyBlob("ctxr1", token, secret, nowSeconds);
  if (!p) return null;
  return { agentId: p.sub, epoch: tokenEpochOf(p) };
}

export function isRefreshToken(token: string): boolean {
  return token.startsWith("ctxr1.");
}

// --- Owner browser session (v0.2) ------------------------------------------
// A signed cookie value ("ctxs1.…") proving the browser once presented the
// owner token. It carries no authority beyond owner-gated browser pages
// (/setup, the OAuth consent screen); /export still requires the token
// itself. Signed with the OAuth secret, so it cannot be forged offline.

export const OWNER_SESSION_TTL_SECONDS = 30 * 24 * 3600;

export async function issueOwnerSession(
  secret: string,
  nowSeconds: number,
  ttlSeconds = OWNER_SESSION_TTL_SECONDS,
): Promise<string> {
  return signBlob("ctxs1", { sub: "owner", exp: nowSeconds + ttlSeconds, scope: "owner-session" }, secret);
}

export async function readOwnerSession(token: string, secret: string, nowSeconds: number): Promise<boolean> {
  const p = await verifyBlob("ctxs1", token, secret, nowSeconds);
  return p !== null && p.sub === "owner";
}

/** PKCE S256: base64url(sha256(verifier)) === challenge */
export async function verifyPkce(verifier: string, challenge: string): Promise<boolean> {
  const digest = await getCrypto().subtle.digest("SHA-256", new TextEncoder().encode(verifier));
  return constantTimeEqual(b64urlEncode(new Uint8Array(digest)), challenge);
}

export function randomToken(bytes = 32): string {
  const buf = new Uint8Array(bytes);
  getCrypto().getRandomValues(buf);
  return b64urlEncode(buf);
}
