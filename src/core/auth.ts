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
