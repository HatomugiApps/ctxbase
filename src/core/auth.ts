// Credential helpers: SHA-256 token hashing, constant-time comparison,
// purpose-separated HMAC-signed OAuth v2 access/refresh tokens, owner
// sessions, CSRF tokens, opaque random code/client generators, and PKCE S256.
//
// Design notes (P0 / spec §3.H, §3.I):
// - Agent Bearer tokens are stored only as SHA-256 hashes in configuration.
// - OAuth authorization codes are >=32-byte opaque random tokens stored in R2
//   keyed by SHA-256 hash and consumed once via CAS (see worker/oauth-store.ts).
// - OAuth access tokens ("ctxa2.<payload>.<sig>", 1 hour) and refresh tokens
//   ("ctxr2.<payload>.<sig>", 30 days) are HMAC-signed with purpose-separated
//   keys and bind agent (`sub`), `clientId`, `resource`, `scope`, `tokenEpoch`,
//   `jti`, `iat`, and `exp`. Legacy v0.2 "ctxa1.*" / "ctxr1.*" tokens are
//   rejected automatically (one-time re-authorization required).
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

// --- OAuth v2 opaque generators & signed tokens (spec §3.H) ----------------

export const ACCESS_TOKEN_TTL_SECONDS = 3600;
export const REFRESH_TOKEN_TTL_SECONDS = 30 * 24 * 3600;
export const AUTH_CODE_TTL_SECONDS = 5 * 60;

const PKCE_CHALLENGE_RE = /^[A-Za-z0-9_-]{43}$/;
const PKCE_VERIFIER_RE = /^[A-Za-z0-9._~-]{43,128}$/;

/** Server-generated client_id with >=128 bits of entropy (144 bits = 18 bytes). */
export function generateOAuthClientId(): string {
  return `ctxbase_${randomToken(18)}`;
}

/** Opaque authorization code with >=32 bytes of entropy (256 bits). */
export function generateOAuthAuthCode(): string {
  return randomToken(32);
}

export interface BoundTokenPayload extends SignedPayload {
  sub: string;
  clientId: string;
  resource: string;
  scope: string;
  tokenEpoch: number;
  jti: string;
  iat: number;
  exp: number;
}

export type AccessTokenPayload = BoundTokenPayload;
export type RefreshTokenPayload = BoundTokenPayload;

function validateBoundTokenInput(opts: {
  agentId: string;
  clientId: string;
  resource: string;
  scope: string;
  tokenEpoch: number;
  secret: string;
}): void {
  if (!opts.secret) throw new Error("secret is required");
  if (!opts.agentId) throw new Error("agentId is required");
  if (!opts.clientId) throw new Error("clientId is required");
  if (!opts.resource) throw new Error("resource is required");
  if (!opts.scope) throw new Error("scope is required");
  if (!Number.isSafeInteger(opts.tokenEpoch) || opts.tokenEpoch < 0) {
    throw new Error("tokenEpoch must be a non-negative safe integer");
  }
}

function parseBoundTokenPayload(p: SignedPayload | null): BoundTokenPayload | null {
  if (!p) return null;
  if (
    typeof p.sub !== "string" ||
    p.sub.length === 0 ||
    typeof p.clientId !== "string" ||
    p.clientId.length === 0 ||
    typeof p.resource !== "string" ||
    p.resource.length === 0 ||
    typeof p.scope !== "string" ||
    p.scope.length === 0 ||
    typeof p.tokenEpoch !== "number" ||
    !Number.isSafeInteger(p.tokenEpoch) ||
    p.tokenEpoch < 0 ||
    typeof p.jti !== "string" ||
    p.jti.length < 16 ||
    p.jti.length > 128 ||
    typeof p.iat !== "number" ||
    !Number.isFinite(p.iat) ||
    typeof p.exp !== "number" ||
    !Number.isFinite(p.exp) ||
    p.exp < p.iat
  ) {
    return null;
  }
  return p as BoundTokenPayload;
}

export async function issueAccessToken(opts: {
  agentId: string;
  clientId: string;
  resource: string;
  scope: string;
  tokenEpoch: number;
  secret: string;
  nowSeconds: number;
  ttlSeconds?: number;
  jti?: string;
}): Promise<string> {
  validateBoundTokenInput(opts);
  const ttl = opts.ttlSeconds ?? ACCESS_TOKEN_TTL_SECONDS;
  const payload: AccessTokenPayload = {
    sub: opts.agentId,
    clientId: opts.clientId,
    resource: opts.resource,
    scope: opts.scope,
    tokenEpoch: opts.tokenEpoch,
    jti: opts.jti ?? randomToken(18),
    iat: opts.nowSeconds,
    exp: opts.nowSeconds + ttl,
  };
  const key = await derivePurposeKey(opts.secret, "oauth-access");
  return signBlob("ctxa2", payload, key);
}

/** Verify a v2 bound OAuth access token (`ctxa2.*`). Legacy `ctxa1.*` tokens are rejected. */
export async function readAccessTokenPayload(
  token: string,
  secret: string,
  nowSeconds: number,
): Promise<AccessTokenPayload | null> {
  if (!token || !secret || !token.startsWith("ctxa2.")) return null;
  const key = await derivePurposeKey(secret, "oauth-access");
  const p = await verifyBlob("ctxa2", token, key, nowSeconds);
  return parseBoundTokenPayload(p);
}

export function tokenEpochOf(payload: SignedPayload): number {
  if (typeof payload.tokenEpoch === "number" && Number.isFinite(payload.tokenEpoch)) {
    return Math.floor(payload.tokenEpoch);
  }
  return typeof payload.epoch === "number" && Number.isFinite(payload.epoch) ? Math.floor(payload.epoch) : 0;
}

/** True for any ctxbase OAuth access token prefix (current `ctxa2.` or legacy `ctxa1.`). */
export function isAccessToken(token: string): boolean {
  return token.startsWith("ctxa2.") || token.startsWith("ctxa1.");
}

export async function issueRefreshToken(opts: {
  agentId: string;
  clientId: string;
  resource: string;
  scope: string;
  tokenEpoch: number;
  secret: string;
  nowSeconds: number;
  ttlSeconds?: number;
  jti?: string;
}): Promise<string> {
  validateBoundTokenInput(opts);
  const ttl = opts.ttlSeconds ?? REFRESH_TOKEN_TTL_SECONDS;
  const payload: RefreshTokenPayload = {
    sub: opts.agentId,
    clientId: opts.clientId,
    resource: opts.resource,
    scope: opts.scope,
    tokenEpoch: opts.tokenEpoch,
    jti: opts.jti ?? randomToken(18),
    iat: opts.nowSeconds,
    exp: opts.nowSeconds + ttl,
  };
  const key = await derivePurposeKey(opts.secret, "oauth-refresh");
  return signBlob("ctxr2", payload, key);
}

/** Verify a v2 bound OAuth refresh token (`ctxr2.*`). Legacy `ctxr1.*` tokens are rejected. */
export async function readRefreshTokenPayload(
  token: string,
  secret: string,
  nowSeconds: number,
): Promise<RefreshTokenPayload | null> {
  if (!token || !secret || !token.startsWith("ctxr2.")) return null;
  const key = await derivePurposeKey(secret, "oauth-refresh");
  const p = await verifyBlob("ctxr2", token, key, nowSeconds);
  return parseBoundTokenPayload(p);
}

/** True for any ctxbase OAuth refresh token prefix (current `ctxr2.` or legacy `ctxr1.`). */
export function isRefreshToken(token: string): boolean {
  return token.startsWith("ctxr2.") || token.startsWith("ctxr1.");
}

// --- Purpose-separated key derivation (spec §3.I) --------------------------
// Signing keys for owner sessions, session-bound CSRF tokens, and short-lived
// form CSRF tokens are derived from `oauthSecret` + purpose label + context
// (ownerTokenSha256). Rotating the owner token changes ownerTokenSha256 and
// immediately invalidates all previously signed browser sessions and CSRF tokens.

export async function derivePurposeKey(
  secret: string,
  purpose: string,
  context = "",
): Promise<string> {
  return hmac(secret, `ctxbase:kdf:v1:${purpose}:${context}`);
}

// --- Owner browser session (v2 / spec §3.I) --------------------------------
// A signed cookie value ("ctxs2.<payload>.<sig>") bound to:
//   - derived signing key from (oauthSecret, "owner-session", ownerTokenSha256)
//   - config v2 `ownerSessionEpoch` (bumped by POST /setup/session/revoke-all)
//   - unique `jti`, `iat`, and `exp` (30 days)
// Legacy "ctxs1.*" cookies are rejected automatically.

export const OWNER_SESSION_TTL_SECONDS = 30 * 24 * 3600;
export const FORM_CSRF_TTL_SECONDS = 15 * 60;

export interface OwnerSessionPayload extends SignedPayload {
  sub: "owner";
  scope: "owner-session";
  jti: string;
  iat: number;
  exp: number;
  ownerSessionEpoch: number;
}

export type OwnerSessionVerifyResult =
  | { ok: true; payload: OwnerSessionPayload }
  | { ok: false; reason: "invalid" | "expired" | "epoch_mismatch"; payload?: OwnerSessionPayload };

export async function issueOwnerSession(opts: {
  oauthSecret: string;
  ownerTokenSha256: string;
  ownerSessionEpoch: number;
  nowSeconds: number;
  ttlSeconds?: number;
  jti?: string;
}): Promise<{ token: string; payload: OwnerSessionPayload }> {
  if (!opts.oauthSecret) throw new Error("oauthSecret is required");
  if (!opts.ownerTokenSha256) throw new Error("ownerTokenSha256 is required");
  if (!Number.isSafeInteger(opts.ownerSessionEpoch) || opts.ownerSessionEpoch < 0) {
    throw new Error("ownerSessionEpoch must be a non-negative safe integer");
  }
  const ttl = opts.ttlSeconds ?? OWNER_SESSION_TTL_SECONDS;
  const payload: OwnerSessionPayload = {
    sub: "owner",
    scope: "owner-session",
    jti: opts.jti ?? randomToken(18),
    iat: opts.nowSeconds,
    exp: opts.nowSeconds + ttl,
    ownerSessionEpoch: opts.ownerSessionEpoch,
  };
  const key = await derivePurposeKey(opts.oauthSecret, "owner-session", opts.ownerTokenSha256);
  const token = await signBlob("ctxs2", payload, key);
  return { token, payload };
}

export async function verifyOwnerSession(
  token: string,
  opts: {
    oauthSecret: string;
    ownerTokenSha256: string;
    expectedEpoch: number;
    nowSeconds: number;
  },
): Promise<OwnerSessionVerifyResult> {
  if (!token || !opts.oauthSecret || !opts.ownerTokenSha256) {
    return { ok: false, reason: "invalid" };
  }
  const parts = token.split(".");
  if (parts.length !== 3 || parts[0] !== "ctxs2") {
    return { ok: false, reason: "invalid" };
  }
  const key = await derivePurposeKey(opts.oauthSecret, "owner-session", opts.ownerTokenSha256);
  const expectedSig = await hmac(key, `${parts[0]}.${parts[1]}`);
  if (!constantTimeEqual(expectedSig, parts[2] as string)) {
    return { ok: false, reason: "invalid" };
  }
  let raw: unknown;
  try {
    raw = JSON.parse(new TextDecoder().decode(b64urlDecode(parts[1] as string)));
  } catch {
    return { ok: false, reason: "invalid" };
  }
  if (typeof raw !== "object" || raw === null || Array.isArray(raw)) {
    return { ok: false, reason: "invalid" };
  }
  const p = raw as Partial<OwnerSessionPayload>;
  if (
    p.sub !== "owner" ||
    p.scope !== "owner-session" ||
    typeof p.jti !== "string" ||
    p.jti.length < 16 ||
    p.jti.length > 128 ||
    typeof p.iat !== "number" ||
    !Number.isFinite(p.iat) ||
    typeof p.exp !== "number" ||
    !Number.isFinite(p.exp) ||
    p.exp < p.iat ||
    typeof p.ownerSessionEpoch !== "number" ||
    !Number.isSafeInteger(p.ownerSessionEpoch) ||
    p.ownerSessionEpoch < 0
  ) {
    return { ok: false, reason: "invalid" };
  }
  const payload = p as OwnerSessionPayload;
  if (payload.exp < opts.nowSeconds) {
    return { ok: false, reason: "expired" };
  }
  if (payload.ownerSessionEpoch !== opts.expectedEpoch) {
    return { ok: false, reason: "epoch_mismatch", payload };
  }
  return { ok: true, payload };
}

// --- Session-bound CSRF token (spec §3.I) ----------------------------------
// Bound to the session's jti, ownerSessionEpoch, ownerTokenSha256, and
// oauthSecret via a purpose-separated key ("owner-csrf").

export async function deriveSessionCsrfToken(opts: {
  oauthSecret: string;
  ownerTokenSha256: string;
  jti: string;
  ownerSessionEpoch: number;
}): Promise<string> {
  if (!opts.oauthSecret || !opts.ownerTokenSha256 || !opts.jti) {
    throw new Error("oauthSecret, ownerTokenSha256, and jti are required");
  }
  const key = await derivePurposeKey(opts.oauthSecret, "owner-csrf", opts.ownerTokenSha256);
  const tag = await hmac(key, `v1:${opts.jti}:${opts.ownerSessionEpoch}`);
  return `ctxcf1.${tag}`;
}

export async function verifySessionCsrfToken(
  token: string,
  opts: {
    oauthSecret: string;
    ownerTokenSha256: string;
    jti: string;
    ownerSessionEpoch: number;
  },
): Promise<boolean> {
  if (!token || !token.startsWith("ctxcf1.") || !opts.oauthSecret || !opts.ownerTokenSha256 || !opts.jti) {
    return false;
  }
  const expected = await deriveSessionCsrfToken(opts);
  return constantTimeEqual(token, expected);
}

// --- Short-lived double-submit form CSRF tokens (login & OAuth consent) ----

export type FormCsrfScope = "login" | "oauth-authorize";

export async function issueFormCsrfToken(opts: {
  oauthSecret: string;
  ownerTokenSha256: string;
  scope: FormCsrfScope;
  nowSeconds: number;
  ttlSeconds?: number;
}): Promise<string> {
  if (!opts.oauthSecret) throw new Error("oauthSecret is required");
  const ttl = opts.ttlSeconds ?? FORM_CSRF_TTL_SECONDS;
  const key = await derivePurposeKey(opts.oauthSecret, `form-csrf:${opts.scope}`, opts.ownerTokenSha256);
  return signBlob(
    "ctxff1",
    {
      sub: "csrf",
      scope: opts.scope,
      nonce: randomToken(16),
      iat: opts.nowSeconds,
      exp: opts.nowSeconds + ttl,
    },
    key,
  );
}

export async function verifyFormCsrfToken(
  token: string,
  opts: {
    oauthSecret: string;
    ownerTokenSha256: string;
    scope: FormCsrfScope;
    nowSeconds: number;
  },
): Promise<boolean> {
  if (!token || !opts.oauthSecret) return false;
  const key = await derivePurposeKey(opts.oauthSecret, `form-csrf:${opts.scope}`, opts.ownerTokenSha256);
  const p = await verifyBlob("ctxff1", token, key, opts.nowSeconds);
  if (!p) return false;
  return (
    p.sub === "csrf" &&
    p.scope === opts.scope &&
    typeof p.nonce === "string" &&
    p.nonce.length >= 16 &&
    typeof p.iat === "number" &&
    Number.isFinite(p.iat) &&
    p.exp >= p.iat
  );
}

export function isValidPkceChallenge(challenge: string): boolean {
  return typeof challenge === "string" && PKCE_CHALLENGE_RE.test(challenge);
}

export function isValidPkceVerifier(verifier: string): boolean {
  return typeof verifier === "string" && PKCE_VERIFIER_RE.test(verifier);
}

/** PKCE S256: base64url(sha256(verifier)) === challenge */
export async function verifyPkce(verifier: string, challenge: string): Promise<boolean> {
  if (!isValidPkceVerifier(verifier) || !isValidPkceChallenge(challenge)) {
    return false;
  }
  const digest = await getCrypto().subtle.digest("SHA-256", new TextEncoder().encode(verifier));
  return constantTimeEqual(b64urlEncode(new Uint8Array(digest)), challenge);
}

export function randomToken(bytes = 32): string {
  const buf = new Uint8Array(bytes);
  getCrypto().getRandomValues(buf);
  return b64urlEncode(buf);
}
