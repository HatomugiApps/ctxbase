// R2-backed OAuth 2.1 client registration and one-time authorization code store (spec §3.H).
//
// Invariants:
// - OAuth clients live at `_system/oauth/clients/<client-id>.json` (schemaVersion: 1).
// - Newly registered clients start with `approved: false` and a 30-minute TTL.
//   Once the owner completes authorization, the client transitions to `approved: true`
//   with `expiresAt: null`.
// - Limits: max 50 active unapproved clients, max 100 approved clients.
//   When unapproved registrations hit 50, expired unapproved clients are purged first
//   and then the oldest unapproved clients are evicted. Approved clients are NEVER
//   evicted by unauthenticated dynamic registrations.
// - Authorization codes are >=32-byte opaque random tokens stored ONLY by SHA-256 hash
//   at `_system/oauth/codes/<sha256>.json` (schemaVersion: 1, 5-minute TTL).
// - Code exchange transitions `usedAt: null -> ISO timestamp` via R2 CAS (`putVersioned`).
//   Concurrent exchanges, reuse, or expiry fail closed as `invalid_grant`, and a consumed
//   code is never restored even if downstream token issuance fails.
// - Expired codes (>10 minutes past expiry) are periodically swept up to 100 keys per run.

import {
  AUTH_CODE_TTL_SECONDS,
  SYSTEM_OAUTH_CLIENTS_PREFIX,
  SYSTEM_OAUTH_CODES_PREFIX,
  generateOAuthAuthCode,
  generateOAuthClientId,
  hasDisallowedControlChars,
  isValidOAuthClientId,
  oauthClientKey,
  oauthCodeKey,
  parseOAuthClientKey,
  parseOAuthCodeKey,
  sha256Hex,
  verifyPkce,
  type StoragePort,
} from "../core/index.js";

export const OAUTH_CLIENT_UNAPPROVED_TTL_SECONDS = 30 * 60;
export const OAUTH_MAX_UNAPPROVED_CLIENTS = 50;
export const OAUTH_MAX_APPROVED_CLIENTS = 100;
export const OAUTH_MAX_REDIRECT_URIS = 10;
export const OAUTH_MAX_REDIRECT_URI_LENGTH = 2048;
export const OAUTH_MAX_CLIENT_NAME_LENGTH = 100;
export const OAUTH_AUTH_CODE_CLEANUP_GRACE_SECONDS = 10 * 60;
export const OAUTH_AUTH_CODE_CLEANUP_MAX_DELETE = 100;
export const OAUTH_CODE_CLEANUP_INTERVAL_MS = 5 * 60 * 1000;
export const OAUTH_MAX_STATE_LENGTH = 512;

export type OAuthGrantType = "authorization_code" | "refresh_token";
export type OAuthResponseType = "code";

export interface OAuthClientRecord {
  schemaVersion: 1;
  clientId: string;
  redirectUris: string[];
  clientName?: string;
  grantTypes: OAuthGrantType[];
  responseTypes: OAuthResponseType[];
  tokenEndpointAuthMethod: "none";
  approved: boolean;
  createdAt: string;
  expiresAt: string | null;
  lastUsedAt: string | null;
}

export interface OAuthAuthCodeRecord {
  schemaVersion: 1;
  clientId: string;
  redirectUri: string;
  agentId: string;
  resource: string;
  codeChallenge: string;
  codeChallengeMethod: "S256";
  scope: string;
  createdAt: string;
  expiresAt: string;
  usedAt: string | null;
}

export interface ValidatedClientRegistration {
  redirectUris: string[];
  clientName?: string;
  grantTypes: OAuthGrantType[];
  responseTypes: OAuthResponseType[];
  tokenEndpointAuthMethod: "none";
}

export interface OAuthDiagnosticsSummary {
  approvedClientCount: number;
  unapprovedClientCount: number;
  expiredUnapprovedClientCount: number;
  invalidClientCount: number;
  codeCount: number;
  limits: {
    maxApprovedClients: number;
    maxUnapprovedClients: number;
  };
}

const ALLOWED_GRANT_TYPES = new Set<string>(["authorization_code", "refresh_token"]);
const ALLOWED_SCOPES = new Set<string>(["mcp"]);
const STATE_VSCHAR_RE = /^[\x20-\x7E]{1,512}$/;
const RESOURCE_AGENT_PATH_RE = /^\/mcp\/([a-z0-9][a-z0-9-]*)$/;
const CONTROL_CHAR_RE = /[\u0000-\u001F\u007F]/;

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function isIsoDateString(value: unknown): value is string {
  return typeof value === "string" && value.length > 0 && Number.isFinite(Date.parse(value));
}

function authorityContainsAt(uri: string): boolean {
  const schemeEnd = uri.indexOf("://");
  if (schemeEnd < 0) return false;
  const afterScheme = uri.slice(schemeEnd + 3);
  const pathStart = afterScheme.search(/[/?#]/);
  const authority = pathStart >= 0 ? afterScheme.slice(0, pathStart) : afterScheme;
  return authority.includes("@");
}

/**
 * Validate a redirect URI against spec §3.H:
 * - Absolute URL only (reject relative URLs, whitespace, control characters)
 * - HTTPS, OR HTTP on `localhost` / `127.0.0.1` only
 * - Reject fragments (`#...` including trailing `#`)
 * - Reject userinfo (`user:pass@...`, `@...`)
 */
export function validateRedirectUri(
  uri: unknown,
): { ok: true; uri: string } | { ok: false; reason: string; message: string } {
  if (typeof uri !== "string" || uri.length === 0) {
    return { ok: false, reason: "empty", message: "redirect_uri が空です。" };
  }
  if (uri.length > OAUTH_MAX_REDIRECT_URI_LENGTH) {
    return {
      ok: false,
      reason: "too_long",
      message: `redirect_uri は ${OAUTH_MAX_REDIRECT_URI_LENGTH} 文字以内にしてください。`,
    };
  }
  if (uri !== uri.trim() || CONTROL_CHAR_RE.test(uri) || /\s/.test(uri)) {
    return {
      ok: false,
      reason: "invalid_chars",
      message: "redirect_uri に空白や制御文字は含められません。",
    };
  }
  if (uri.includes("#")) {
    return {
      ok: false,
      reason: "fragment",
      message: "redirect_uri にフラグメント（#）は指定できません。",
    };
  }
  if (!uri.includes("://")) {
    return {
      ok: false,
      reason: "relative_or_scheme",
      message: "redirect_uri は絶対 URL で指定してください。",
    };
  }
  if (authorityContainsAt(uri)) {
    return {
      ok: false,
      reason: "userinfo",
      message: "redirect_uri に認証情報（userinfo）は含められません。",
    };
  }
  let parsed: URL;
  try {
    parsed = new URL(uri);
  } catch {
    return {
      ok: false,
      reason: "malformed",
      message: "redirect_uri の URL 形式が不正です。",
    };
  }
  if (parsed.hash !== "") {
    return {
      ok: false,
      reason: "fragment",
      message: "redirect_uri にフラグメント（#）は指定できません。",
    };
  }
  if (parsed.username !== "" || parsed.password !== "") {
    return {
      ok: false,
      reason: "userinfo",
      message: "redirect_uri に認証情報（userinfo）は含められません。",
    };
  }
  if (!parsed.hostname) {
    return {
      ok: false,
      reason: "missing_host",
      message: "redirect_uri にホスト名が含まれていません。",
    };
  }
  if (parsed.protocol === "https:") {
    return { ok: true, uri };
  }
  if (parsed.protocol === "http:" && (parsed.hostname === "localhost" || parsed.hostname === "127.0.0.1")) {
    return { ok: true, uri };
  }
  return {
    ok: false,
    reason: "disallowed_scheme_or_host",
    message: "redirect_uri は HTTPS、または localhost / 127.0.0.1 の HTTP のみ許可されます。",
  };
}

/** Validate RFC 7591 dynamic client registration request payload (spec §3.H). */
export function validateClientRegistration(
  body: Record<string, unknown>,
):
  | { ok: true; input: ValidatedClientRegistration }
  | { ok: false; error: "invalid_redirect_uri" | "invalid_client_metadata"; description: string } {
  if (!Array.isArray(body.redirect_uris)) {
    return {
      ok: false,
      error: "invalid_redirect_uri",
      description: "redirect_uris は 1〜10 件の URL 配列で指定してください。",
    };
  }
  if (body.redirect_uris.length < 1 || body.redirect_uris.length > OAUTH_MAX_REDIRECT_URIS) {
    return {
      ok: false,
      error: "invalid_redirect_uri",
      description: `redirect_uris は 1〜${OAUTH_MAX_REDIRECT_URIS} 件で指定してください。`,
    };
  }
  const redirectUris: string[] = [];
  const seenUris = new Set<string>();
  for (const raw of body.redirect_uris) {
    const res = validateRedirectUri(raw);
    if (!res.ok) {
      return { ok: false, error: "invalid_redirect_uri", description: res.message };
    }
    if (!seenUris.has(res.uri)) {
      seenUris.add(res.uri);
      redirectUris.push(res.uri);
    }
  }

  let grantTypes: OAuthGrantType[] = ["authorization_code", "refresh_token"];
  if (body.grant_types !== undefined) {
    if (!Array.isArray(body.grant_types) || body.grant_types.length === 0) {
      return {
        ok: false,
        error: "invalid_client_metadata",
        description: "grant_types は authorization_code / refresh_token のみ指定できます。",
      };
    }
    const parsedGrants: OAuthGrantType[] = [];
    for (const g of body.grant_types) {
      if (typeof g !== "string" || !ALLOWED_GRANT_TYPES.has(g)) {
        return {
          ok: false,
          error: "invalid_client_metadata",
          description: "grant_types は authorization_code と refresh_token のみ許可されます。",
        };
      }
      if (!parsedGrants.includes(g as OAuthGrantType)) {
        parsedGrants.push(g as OAuthGrantType);
      }
    }
    if (!parsedGrants.includes("authorization_code")) {
      return {
        ok: false,
        error: "invalid_client_metadata",
        description: "grant_types には authorization_code を含めてください。",
      };
    }
    grantTypes = parsedGrants;
  }

  let responseTypes: OAuthResponseType[] = ["code"];
  if (body.response_types !== undefined) {
    if (!Array.isArray(body.response_types) || body.response_types.length === 0) {
      return {
        ok: false,
        error: "invalid_client_metadata",
        description: "response_types は code のみ許可されます。",
      };
    }
    for (const r of body.response_types) {
      if (r !== "code") {
        return {
          ok: false,
          error: "invalid_client_metadata",
          description: "response_types は code のみ許可されます。",
        };
      }
    }
    responseTypes = ["code"];
  }

  if (body.token_endpoint_auth_method !== undefined && body.token_endpoint_auth_method !== "none") {
    return {
      ok: false,
      error: "invalid_client_metadata",
      description: "token_endpoint_auth_method は none のみ許可されます。",
    };
  }

  if (body.scope !== undefined) {
    if (typeof body.scope !== "string") {
      return {
        ok: false,
        error: "invalid_client_metadata",
        description: "scope は文字列で指定してください。",
      };
    }
    const scopeCheck = validateOAuthScope(body.scope);
    if (!scopeCheck.ok) {
      return {
        ok: false,
        error: "invalid_client_metadata",
        description: scopeCheck.description,
      };
    }
  }

  let clientName: string | undefined;
  if (body.client_name !== undefined && body.client_name !== null) {
    if (typeof body.client_name !== "string") {
      return {
        ok: false,
        error: "invalid_client_metadata",
        description: "client_name は文字列で指定してください。",
      };
    }
    if (CONTROL_CHAR_RE.test(body.client_name) || hasDisallowedControlChars(body.client_name)) {
      return {
        ok: false,
        error: "invalid_client_metadata",
        description: "client_name に制御文字は含められません。",
      };
    }
    const trimmed = body.client_name.trim();
    if (trimmed.length > OAUTH_MAX_CLIENT_NAME_LENGTH) {
      return {
        ok: false,
        error: "invalid_client_metadata",
        description: `client_name は ${OAUTH_MAX_CLIENT_NAME_LENGTH} 文字以内にしてください。`,
      };
    }
    if (trimmed.length > 0) {
      clientName = trimmed;
    }
  }

  return {
    ok: true,
    input: {
      redirectUris,
      ...(clientName !== undefined ? { clientName } : {}),
      grantTypes,
      responseTypes,
      tokenEndpointAuthMethod: "none",
    },
  };
}

/** Validate OAuth `scope` parameter: omitted/empty defaults to `"mcp"`, otherwise only `"mcp"` is permitted. */
export function validateOAuthScope(
  scope: string | null,
): { ok: true; scope: string } | { ok: false; description: string } {
  if (scope === null || scope === "") {
    return { ok: true, scope: "mcp" };
  }
  if (CONTROL_CHAR_RE.test(scope)) {
    return { ok: false, description: "scope の形式が不正です。" };
  }
  const tokens = scope.trim().split(/\s+/).filter(Boolean);
  if (tokens.length === 0) {
    return { ok: true, scope: "mcp" };
  }
  for (const tok of tokens) {
    if (!ALLOWED_SCOPES.has(tok)) {
      return { ok: false, description: "許可されていない scope です。mcp のみ指定できます。" };
    }
  }
  return { ok: true, scope: "mcp" };
}

/** Validate OAuth `state` parameter: required, 1..512 printable ASCII (`VSCHAR`). */
export function validateOAuthState(
  state: string | null,
): { ok: true; state: string } | { ok: false; description: string } {
  if (typeof state !== "string" || state.length === 0) {
    return { ok: false, description: "state パラメータは必須です。" };
  }
  if (state.length > OAUTH_MAX_STATE_LENGTH || !STATE_VSCHAR_RE.test(state)) {
    return { ok: false, description: "state パラメータの形式が不正です。" };
  }
  return { ok: true, state };
}

/**
 * Strictly validate RFC 8707 `resource` parameter (spec §3.H):
 * - Must match `<currentOrigin>/mcp/<agent-id>` verbatim (no trailing slash, query, fragment, userinfo).
 * - Bare `/mcp`, different origin, unknown agent, and explicit `agent` fallback are all rejected.
 * - Error descriptions deliberately avoid disclosing whether a specific agent ID exists.
 */
export function validateOAuthResource(
  resource: string | null,
  currentOrigin: string,
  knownAgentIds: readonly string[],
):
  | { ok: true; agentId: string; resource: string }
  | {
      ok: false;
      reason: "missing" | "bare_mcp" | "invalid_origin" | "invalid_format" | "unknown_agent";
      description: string;
    } {
  if (typeof resource !== "string" || resource.length === 0) {
    return {
      ok: false,
      reason: "missing",
      description: "resource パラメータが必要です。専用接続 URL（/mcp/<agent-id>）を指定してください。",
    };
  }
  if (resource.includes("?") || resource.includes("#") || CONTROL_CHAR_RE.test(resource) || authorityContainsAt(resource)) {
    return {
      ok: false,
      reason: "invalid_format",
      description: "resource パラメータの形式が不正です。",
    };
  }
  let parsed: URL;
  try {
    parsed = new URL(resource);
  } catch {
    return {
      ok: false,
      reason: "invalid_format",
      description: "resource パラメータの URL 形式が不正です。",
    };
  }
  if (parsed.origin !== currentOrigin) {
    return {
      ok: false,
      reason: "invalid_origin",
      description: "resource のオリジンがこのサーバーと一致しません。",
    };
  }
  if (parsed.pathname === "/mcp" || parsed.pathname === "/mcp/") {
    return {
      ok: false,
      reason: "bare_mcp",
      description: "OAuth 接続では /mcp ではなく専用接続 URL（/mcp/<agent-id>）を指定してください。",
    };
  }
  const m = RESOURCE_AGENT_PATH_RE.exec(parsed.pathname);
  if (!m) {
    return {
      ok: false,
      reason: "invalid_format",
      description: "resource は専用接続 URL（/mcp/<agent-id>）と完全一致する必要があります。",
    };
  }
  const agentId = m[1] as string;
  const canonical = `${currentOrigin}/mcp/${agentId}`;
  if (resource !== canonical) {
    return {
      ok: false,
      reason: "invalid_format",
      description: "resource は専用接続 URL（/mcp/<agent-id>）と完全一致する必要があります。",
    };
  }
  if (!knownAgentIds.includes(agentId)) {
    return {
      ok: false,
      reason: "unknown_agent",
      description: "指定された接続先リソースは利用できません。",
    };
  }
  return { ok: true, agentId, resource: canonical };
}

export function parseOAuthClientRecord(raw: string, expectedClientId?: string): OAuthClientRecord | null {
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    return null;
  }
  if (!isRecord(parsed)) return null;
  if (parsed.schemaVersion !== 1) return null;
  if (typeof parsed.clientId !== "string" || !isValidOAuthClientId(parsed.clientId)) return null;
  if (expectedClientId !== undefined && parsed.clientId !== expectedClientId) return null;
  if (
    !Array.isArray(parsed.redirectUris) ||
    parsed.redirectUris.length < 1 ||
    parsed.redirectUris.length > OAUTH_MAX_REDIRECT_URIS
  ) {
    return null;
  }
  for (const u of parsed.redirectUris) {
    if (!validateRedirectUri(u).ok) return null;
  }
  if (parsed.clientName !== undefined) {
    if (
      typeof parsed.clientName !== "string" ||
      parsed.clientName.length === 0 ||
      parsed.clientName.length > OAUTH_MAX_CLIENT_NAME_LENGTH ||
      CONTROL_CHAR_RE.test(parsed.clientName)
    ) {
      return null;
    }
  }
  if (
    !Array.isArray(parsed.grantTypes) ||
    parsed.grantTypes.length === 0 ||
    !parsed.grantTypes.every((g) => typeof g === "string" && ALLOWED_GRANT_TYPES.has(g))
  ) {
    return null;
  }
  if (
    !Array.isArray(parsed.responseTypes) ||
    parsed.responseTypes.length === 0 ||
    !parsed.responseTypes.every((r) => r === "code")
  ) {
    return null;
  }
  if (parsed.tokenEndpointAuthMethod !== "none") return null;
  if (typeof parsed.approved !== "boolean") return null;
  if (!isIsoDateString(parsed.createdAt)) return null;
  if (parsed.approved) {
    if (parsed.expiresAt !== null) return null;
  } else {
    if (!isIsoDateString(parsed.expiresAt)) return null;
  }
  if (parsed.lastUsedAt !== null && !isIsoDateString(parsed.lastUsedAt)) return null;

  return {
    schemaVersion: 1,
    clientId: parsed.clientId,
    redirectUris: parsed.redirectUris as string[],
    ...(parsed.clientName !== undefined ? { clientName: parsed.clientName } : {}),
    grantTypes: parsed.grantTypes as OAuthGrantType[],
    responseTypes: parsed.responseTypes as OAuthResponseType[],
    tokenEndpointAuthMethod: "none",
    approved: parsed.approved,
    createdAt: parsed.createdAt,
    expiresAt: parsed.expiresAt,
    lastUsedAt: parsed.lastUsedAt,
  };
}

export function parseOAuthAuthCodeRecord(raw: string): OAuthAuthCodeRecord | null {
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    return null;
  }
  if (!isRecord(parsed)) return null;
  if (parsed.schemaVersion !== 1) return null;
  if (typeof parsed.clientId !== "string" || !isValidOAuthClientId(parsed.clientId)) return null;
  if (typeof parsed.redirectUri !== "string" || !validateRedirectUri(parsed.redirectUri).ok) return null;
  if (typeof parsed.agentId !== "string" || parsed.agentId.length === 0) return null;
  if (typeof parsed.resource !== "string" || parsed.resource.length === 0) return null;
  if (typeof parsed.codeChallenge !== "string" || parsed.codeChallenge.length === 0) return null;
  if (parsed.codeChallengeMethod !== "S256") return null;
  if (typeof parsed.scope !== "string" || parsed.scope.length === 0) return null;
  if (!isIsoDateString(parsed.createdAt)) return null;
  if (!isIsoDateString(parsed.expiresAt)) return null;
  if (parsed.usedAt !== null && !isIsoDateString(parsed.usedAt)) return null;

  return {
    schemaVersion: 1,
    clientId: parsed.clientId,
    redirectUri: parsed.redirectUri,
    agentId: parsed.agentId,
    resource: parsed.resource,
    codeChallenge: parsed.codeChallenge,
    codeChallengeMethod: "S256",
    scope: parsed.scope,
    createdAt: parsed.createdAt,
    expiresAt: parsed.expiresAt,
    usedAt: parsed.usedAt,
  };
}

function isUnapprovedExpired(record: OAuthClientRecord, nowMs: number): boolean {
  if (record.approved) return false;
  if (!record.expiresAt) return true;
  return nowMs > Date.parse(record.expiresAt);
}

async function mapChunked<T, R>(
  items: readonly T[],
  concurrency: number,
  fn: (item: T) => Promise<R>,
): Promise<R[]> {
  const results: R[] = new Array(items.length);
  for (let i = 0; i < items.length; i += concurrency) {
    const slice = items.slice(i, i + concurrency);
    const chunk = await Promise.all(slice.map(fn));
    for (let j = 0; j < chunk.length; j++) {
      results[i + j] = chunk[j] as R;
    }
  }
  return results;
}

export interface OAuthStoreOptions {
  now?: () => number;
  maxUnapprovedClients?: number;
  maxApprovedClients?: number;
  unapprovedTtlSeconds?: number;
  codeTtlSeconds?: number;
  codeCleanupGraceSeconds?: number;
  codeCleanupMaxDelete?: number;
  codeCleanupIntervalMs?: number;
}

export class OAuthStore {
  private readonly nowFn: () => number;
  readonly maxUnapprovedClients: number;
  readonly maxApprovedClients: number;
  readonly unapprovedTtlSeconds: number;
  readonly codeTtlSeconds: number;
  readonly codeCleanupGraceSeconds: number;
  readonly codeCleanupMaxDelete: number;
  readonly codeCleanupIntervalMs: number;
  private lastCleanupAtMs = 0;

  constructor(
    private readonly storage: StoragePort,
    opts: OAuthStoreOptions = {},
  ) {
    this.nowFn = opts.now ?? (() => Date.now());
    this.maxUnapprovedClients = opts.maxUnapprovedClients ?? OAUTH_MAX_UNAPPROVED_CLIENTS;
    this.maxApprovedClients = opts.maxApprovedClients ?? OAUTH_MAX_APPROVED_CLIENTS;
    this.unapprovedTtlSeconds = opts.unapprovedTtlSeconds ?? OAUTH_CLIENT_UNAPPROVED_TTL_SECONDS;
    this.codeTtlSeconds = opts.codeTtlSeconds ?? AUTH_CODE_TTL_SECONDS;
    this.codeCleanupGraceSeconds = opts.codeCleanupGraceSeconds ?? OAUTH_AUTH_CODE_CLEANUP_GRACE_SECONDS;
    this.codeCleanupMaxDelete = opts.codeCleanupMaxDelete ?? OAUTH_AUTH_CODE_CLEANUP_MAX_DELETE;
    this.codeCleanupIntervalMs = opts.codeCleanupIntervalMs ?? OAUTH_CODE_CLEANUP_INTERVAL_MS;
  }

  nowMs(): number {
    return this.nowFn();
  }

  private async loadAllClients(nowMs: number): Promise<{
    approved: Array<{ key: string; record: OAuthClientRecord }>;
    unapprovedActive: Array<{ key: string; record: OAuthClientRecord }>;
    unapprovedExpired: Array<{ key: string; record: OAuthClientRecord }>;
    invalidKeys: string[];
  }> {
    const keys = await this.storage.list(SYSTEM_OAUTH_CLIENTS_PREFIX);
    const loaded = await mapChunked(keys, 16, async (key) => {
      const clientId = parseOAuthClientKey(key);
      if (!clientId) return { key, record: null as OAuthClientRecord | null };
      const raw = await this.storage.get(key);
      if (raw === null) return { key, record: null as OAuthClientRecord | null, missing: true };
      return { key, record: parseOAuthClientRecord(raw, clientId) };
    });

    const approved: Array<{ key: string; record: OAuthClientRecord }> = [];
    const unapprovedActive: Array<{ key: string; record: OAuthClientRecord }> = [];
    const unapprovedExpired: Array<{ key: string; record: OAuthClientRecord }> = [];
    const invalidKeys: string[] = [];

    for (const item of loaded) {
      if ("missing" in item && item.missing) continue;
      if (!item.record) {
        invalidKeys.push(item.key);
        continue;
      }
      if (item.record.approved) {
        approved.push({ key: item.key, record: item.record });
      } else if (isUnapprovedExpired(item.record, nowMs)) {
        unapprovedExpired.push({ key: item.key, record: item.record });
      } else {
        unapprovedActive.push({ key: item.key, record: item.record });
      }
    }

    return { approved, unapprovedActive, unapprovedExpired, invalidKeys };
  }

  /**
   * Register a new OAuth client (`approved: false`, 30-minute TTL).
   * Purges expired unapproved clients and evicts oldest unapproved clients
   * when the unapproved cap (50) is reached. Approved clients are NEVER evicted.
   */
  async registerClient(input: ValidatedClientRegistration, nowMs = this.nowFn()): Promise<OAuthClientRecord> {
    // Fast path: if total keys under `_system/oauth/clients/` is strictly below
    // maxUnapprovedClients, eviction cannot be required (saves R2 reads in normal use).
    const existingKeys = await this.storage.list(SYSTEM_OAUTH_CLIENTS_PREFIX);
    if (existingKeys.length >= this.maxUnapprovedClients) {
      const { unapprovedActive, unapprovedExpired } = await this.loadAllClients(nowMs);
      const keysToDelete: string[] = unapprovedExpired.map((item) => item.key);

      if (unapprovedActive.length >= this.maxUnapprovedClients) {
        const sortedOldestFirst = [...unapprovedActive].sort((a, b) => {
          const ta = Date.parse(a.record.createdAt);
          const tb = Date.parse(b.record.createdAt);
          if (ta !== tb) return ta - tb;
          return a.record.clientId < b.record.clientId ? -1 : a.record.clientId > b.record.clientId ? 1 : 0;
        });
        const evictCount = unapprovedActive.length - this.maxUnapprovedClients + 1;
        for (let i = 0; i < evictCount; i++) {
          const victim = sortedOldestFirst[i];
          if (victim) keysToDelete.push(victim.key);
        }
      }

      if (keysToDelete.length > 0) {
        await mapChunked(keysToDelete, 16, (key) => this.storage.delete(key));
      }
    }

    const createdAt = new Date(nowMs).toISOString();
    const expiresAt = new Date(nowMs + this.unapprovedTtlSeconds * 1000).toISOString();

    for (let attempt = 0; attempt < 3; attempt++) {
      const clientId = generateOAuthClientId();
      const record: OAuthClientRecord = {
        schemaVersion: 1,
        clientId,
        redirectUris: [...input.redirectUris],
        ...(input.clientName !== undefined ? { clientName: input.clientName } : {}),
        grantTypes: [...input.grantTypes],
        responseTypes: [...input.responseTypes],
        tokenEndpointAuthMethod: "none",
        approved: false,
        createdAt,
        expiresAt,
        lastUsedAt: null,
      };
      const saved = await this.storage.putVersioned(oauthClientKey(clientId), JSON.stringify(record), null);
      if (saved !== null) {
        return record;
      }
    }
    throw new Error("Failed to allocate unique OAuth client_id");
  }

  /** Fetch an active (non-expired, schema-valid) client record, or null. */
  async getActiveClient(clientId: string, nowMs = this.nowFn()): Promise<OAuthClientRecord | null> {
    if (!isValidOAuthClientId(clientId)) return null;
    const raw = await this.storage.get(oauthClientKey(clientId));
    if (raw === null) return null;
    const record = parseOAuthClientRecord(raw, clientId);
    if (!record) return null;
    if (isUnapprovedExpired(record, nowMs)) return null;
    return record;
  }

  /**
   * Mark a client `approved: true` when the owner completes authorization.
   * Enforces the approved client cap (100) only for transitions from `false -> true`.
   */
  async approveClient(
    clientId: string,
    nowMs = this.nowFn(),
  ): Promise<
    | { ok: true; client: OAuthClientRecord }
    | { ok: false; reason: "not_found" | "expired" | "approved_limit_reached" | "conflict" }
  > {
    if (!isValidOAuthClientId(clientId)) {
      return { ok: false, reason: "not_found" };
    }
    const key = oauthClientKey(clientId);
    const nowIso = new Date(nowMs).toISOString();

    for (let attempt = 0; attempt < 2; attempt++) {
      const versioned = await this.storage.getVersioned(key);
      if (!versioned) {
        return { ok: false, reason: "not_found" };
      }
      const record = parseOAuthClientRecord(versioned.value, clientId);
      if (!record) {
        return { ok: false, reason: "not_found" };
      }
      if (!record.approved && isUnapprovedExpired(record, nowMs)) {
        return { ok: false, reason: "expired" };
      }
      if (!record.approved) {
        const { approved } = await this.loadAllClients(nowMs);
        const alreadyCounted = approved.some((item) => item.record.clientId === clientId);
        if (!alreadyCounted && approved.length >= this.maxApprovedClients) {
          return { ok: false, reason: "approved_limit_reached" };
        }
      }
      const updated: OAuthClientRecord = {
        ...record,
        approved: true,
        expiresAt: null,
        lastUsedAt: nowIso,
      };
      const put = await this.storage.putVersioned(key, JSON.stringify(updated), versioned.version);
      if (put !== null) {
        return { ok: true, client: updated };
      }
    }
    return { ok: false, reason: "conflict" };
  }

  /** Best-effort update of `lastUsedAt` on token issuance/refresh. */
  async touchClientLastUsed(clientId: string, nowMs = this.nowFn()): Promise<void> {
    if (!isValidOAuthClientId(clientId)) return;
    const key = oauthClientKey(clientId);
    const versioned = await this.storage.getVersioned(key);
    if (!versioned) return;
    const record = parseOAuthClientRecord(versioned.value, clientId);
    if (!record || !record.approved) return;
    const updated: OAuthClientRecord = {
      ...record,
      lastUsedAt: new Date(nowMs).toISOString(),
    };
    await this.storage.putVersioned(key, JSON.stringify(updated), versioned.version);
  }

  /** Create a >=32-byte opaque one-time authorization code stored by SHA-256 hash in R2. */
  async createAuthCode(
    opts: {
      clientId: string;
      redirectUri: string;
      agentId: string;
      resource: string;
      codeChallenge: string;
      scope: string;
    },
    nowMs = this.nowFn(),
  ): Promise<{ code: string; record: OAuthAuthCodeRecord }> {
    const createdAt = new Date(nowMs).toISOString();
    const expiresAt = new Date(nowMs + this.codeTtlSeconds * 1000).toISOString();

    for (let attempt = 0; attempt < 3; attempt++) {
      const code = generateOAuthAuthCode();
      const key = oauthCodeKey(await sha256Hex(code));
      const record: OAuthAuthCodeRecord = {
        schemaVersion: 1,
        clientId: opts.clientId,
        redirectUri: opts.redirectUri,
        agentId: opts.agentId,
        resource: opts.resource,
        codeChallenge: opts.codeChallenge,
        codeChallengeMethod: "S256",
        scope: opts.scope,
        createdAt,
        expiresAt,
        usedAt: null,
      };
      const saved = await this.storage.putVersioned(key, JSON.stringify(record), null);
      if (saved !== null) {
        return { code, record };
      }
    }
    throw new Error("Failed to allocate unique OAuth authorization code");
  }

  /**
   * Atomically consume a one-time authorization code via CAS (`usedAt: null -> nowIso`).
   * Concurrent exchanges, replay, expiry, binding mismatch, and PKCE failure all fail closed.
   */
  async consumeAuthCode(
    opts: {
      code: string;
      clientId: string;
      redirectUri: string;
      codeVerifier: string;
      resource?: string | null;
    },
    nowMs = this.nowFn(),
  ): Promise<
    | { ok: true; record: OAuthAuthCodeRecord }
    | {
        ok: false;
        reason:
          | "invalid_code"
          | "expired"
          | "already_used"
          | "binding_mismatch"
          | "pkce_failed"
          | "cas_conflict";
      }
  > {
    if (!opts.code || opts.code.length < 32 || opts.code.length > 512) {
      return { ok: false, reason: "invalid_code" };
    }
    const key = oauthCodeKey(await sha256Hex(opts.code));
    const versioned = await this.storage.getVersioned(key);
    if (!versioned) {
      return { ok: false, reason: "invalid_code" };
    }
    const record = parseOAuthAuthCodeRecord(versioned.value);
    if (!record) {
      return { ok: false, reason: "invalid_code" };
    }
    if (record.usedAt !== null) {
      return { ok: false, reason: "already_used" };
    }
    if (nowMs > Date.parse(record.expiresAt)) {
      return { ok: false, reason: "expired" };
    }
    if (record.clientId !== opts.clientId || record.redirectUri !== opts.redirectUri) {
      return { ok: false, reason: "binding_mismatch" };
    }
    if (opts.resource !== undefined && opts.resource !== null && opts.resource !== record.resource) {
      return { ok: false, reason: "binding_mismatch" };
    }
    const pkceOk = await verifyPkce(opts.codeVerifier, record.codeChallenge);
    if (!pkceOk) {
      return { ok: false, reason: "pkce_failed" };
    }

    const consumed: OAuthAuthCodeRecord = {
      ...record,
      usedAt: new Date(nowMs).toISOString(),
    };
    const nextVersion = await this.storage.putVersioned(key, JSON.stringify(consumed), versioned.version);
    if (nextVersion === null) {
      return { ok: false, reason: "cas_conflict" };
    }
    return { ok: true, record: consumed };
  }

  /**
   * Sweep expired authorization codes whose expiry passed at least `graceSeconds` ago
   * (default 10 minutes), deleting at most `maxDeletes` keys (default 100) per call.
   * Never deletes corrupt/unrecognized objects.
   */
  async cleanupExpiredAuthCodes(opts?: {
    nowMs?: number;
    maxDeletes?: number;
    graceSeconds?: number;
  }): Promise<{ scanned: number; deleted: number }> {
    const nowMs = opts?.nowMs ?? this.nowFn();
    const maxDeletes = opts?.maxDeletes ?? this.codeCleanupMaxDelete;
    const graceMs = (opts?.graceSeconds ?? this.codeCleanupGraceSeconds) * 1000;

    const keys = await this.storage.list(SYSTEM_OAUTH_CODES_PREFIX);
    let scanned = 0;
    let deleted = 0;

    for (const key of keys) {
      if (deleted >= maxDeletes) break;
      if (!parseOAuthCodeKey(key)) continue;
      scanned++;
      const raw = await this.storage.get(key);
      if (raw === null) continue;
      const record = parseOAuthAuthCodeRecord(raw);
      if (!record) continue;
      if (Date.parse(record.expiresAt) + graceMs <= nowMs) {
        await this.storage.delete(key);
        deleted++;
      }
    }
    this.lastCleanupAtMs = nowMs;
    return { scanned, deleted };
  }

  /** Periodically trigger expired auth-code cleanup during authorize/token requests. */
  async maybeCleanupExpiredAuthCodes(
    nowMs = this.nowFn(),
    scheduleBackground?: (task: Promise<unknown>) => void,
  ): Promise<void> {
    if (this.lastCleanupAtMs > 0 && nowMs - this.lastCleanupAtMs < this.codeCleanupIntervalMs) {
      return;
    }
    this.lastCleanupAtMs = nowMs;
    const task = this.cleanupExpiredAuthCodes({ nowMs }).catch(() => {
      // Best-effort sweep; never break OAuth flow on transient cleanup errors.
    });
    if (scheduleBackground) {
      scheduleBackground(task);
    } else {
      await task;
    }
  }

  /** Summarize OAuth client/code counts for owner diagnostics (spec §3.H). */
  async inspectDiagnostics(nowMs = this.nowFn()): Promise<OAuthDiagnosticsSummary> {
    const [{ approved, unapprovedActive, unapprovedExpired, invalidKeys }, codeKeys] = await Promise.all([
      this.loadAllClients(nowMs),
      this.storage.list(SYSTEM_OAUTH_CODES_PREFIX),
    ]);
    return {
      approvedClientCount: approved.length,
      unapprovedClientCount: unapprovedActive.length,
      expiredUnapprovedClientCount: unapprovedExpired.length,
      invalidClientCount: invalidKeys.length,
      codeCount: codeKeys.length,
      limits: {
        maxApprovedClients: this.maxApprovedClients,
        maxUnapprovedClients: this.maxUnapprovedClients,
      },
    };
  }
}
