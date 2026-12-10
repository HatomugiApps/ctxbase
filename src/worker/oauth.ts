// OAuth 2.1 authorization-server endpoints (spec §3.H, §3.I, §3.J).
//
// Flow:
// 1. Dynamic client registration (`POST /oauth/register`): persists client in R2
//    with `approved: false` and 30-minute TTL (50 unapproved / 100 approved caps;
//    unapproved cap evicts oldest unapproved clients, never approved ones).
// 2. Authorization (`GET` / `POST /oauth/authorize`): strictly validates registered
//    client, exact registered `redirect_uri`, RFC 8707 `resource` matching
//    `<origin>/mcp/<agent-id>` for a known agent (explicit `agent` fallback removed),
//    PKCE S256, `scope`, and `state`. Invalid client/redirect_uri returns 400
//    without redirecting; post-validation errors redirect to the registered
//    `redirect_uri` with `error` and `state`. Owner consent screen is DADS-compliant,
//    separates unverified `client_name` from verified server info, never reveals
//    permitted section names, and enforces Origin + double-submit CSRF + strict CSP.
// 3. Token exchange (`POST /oauth/token`): consumes >=32-byte opaque authorization
//    code exactly once via R2 CAS (`_system/oauth/codes/<sha256>.json`), then issues
//    signed v2 access (1h) + refresh (30d) tokens bound to agent, client, resource,
//    scope, tokenEpoch, and jti. Refresh validates optional `client_id`/`resource`
//    strictly when present and inherits signed values when omitted.

import {
  ACCESS_TOKEN_TTL_SECONDS,
  REFRESH_TOKEN_TTL_SECONDS,
  constantTimeEqual,
  isValidPkceChallenge,
  issueAccessToken,
  issueRefreshToken,
  readRefreshTokenPayload,
  sha256Hex,
} from "../core/index.js";
import type { WorkerDeps } from "./config.js";
import {
  BODY_LIMITS,
  HttpRequestError,
  httpRequestErrorResponse,
  oauthError,
  readLimitedFormUrlEncoded,
  readLimitedJsonObject,
} from "./http.js";
import { buildOAuthCsp, verifySameOrigin } from "./http-security.js";
import {
  type OAuthClientRecord,
  type OAuthStore,
  validateClientRegistration,
  validateOAuthResource,
  validateOAuthScope,
  validateOAuthState,
  validateRedirectUri,
} from "./oauth-store.js";
import {
  issueFormCsrfCookie,
  issueOwnerSessionCookie,
  ownerSessionClearCookie,
  verifyFormCsrfDoubleSubmit,
  verifyOwnerSessionRequest,
} from "./session.js";

/** Guidance shown when an OAuth client arrives without an agent binding. */
export const UNBOUND_OAUTH_MESSAGE =
  "OAuth での接続には、アプリ専用の接続 URL（/mcp/<agent-id>）が必要です。" +
  "オーナーの /setup 画面で接続したい AI の専用 URL をコピーし、アプリ側のコネクタ URL に設定してから接続し直してください。";

function esc(s: string): string {
  return s
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

// --- Shared page shell for the browser-facing OAuth screens ---------------
//
// Digital Agency Design System (DADS) conventions: light neutral surface,
// >=3:1 component borders, DADS black+yellow focus ring, >=44px interactive
// targets, concentric border radii (16px / 12px / 8px), body text >=16px,
// inline CSS only (strict CSP: default-src 'none'; style-src 'unsafe-inline').

const PAGE_CSS = `
:root {
  --blue: #0017c1; --blue-dark: #00118f; --blue-active: #000060; --blue-pale: #e8f1fe;
  --ink: #333333; --gray: #666666; --border: #949494; --border-in: #666666;
  --divider: #cccccc; --bg: #f2f2f2; --card: #ffffff;
  --warn-border: #b7791f; --warn-bg: #fffaf0;
  --error: #ec0000; --error-bg: #fdecec; --error-text: #a40000;
  --focus: #ffd43d;
}
* { box-sizing: border-box; }
body {
  margin: 0; min-height: 100vh; min-height: 100svh;
  display: grid; place-items: center; padding: 20px 16px;
  background: var(--bg); color: var(--ink);
  font-family: "Noto Sans JP", "Hiragino Kaku Gothic ProN", system-ui, -apple-system, sans-serif;
  font-size: 16px; line-height: 1.7;
}
.card {
  width: 100%; max-width: 34rem; background: var(--card);
  border: 1px solid var(--border); border-radius: 16px;
  padding: 24px;
}
.brand { font-size: 16px; font-weight: 700; letter-spacing: .02em; color: var(--ink); }
h1 { font-size: 24px; line-height: 1.45; margin: 8px 0 16px; }
code {
  font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  font-size: 14px; background: var(--bg); border: 1px solid var(--divider);
  border-radius: 6px; padding: 1px 6px; overflow-wrap: anywhere;
}
.summary {
  border: 1px solid var(--border); border-radius: 12px;
  padding: 14px 16px; margin: 0 0 12px; background: #fafafa;
}
.unverified {
  border: 1px solid var(--warn-border); border-radius: 12px;
  padding: 14px 16px; margin: 0 0 16px; background: var(--warn-bg);
}
dl { margin: 0; display: grid; gap: 10px; }
.row { display: grid; grid-template-columns: 9.5rem 1fr; gap: 12px; align-items: baseline; }
dt { font-size: 14px; font-weight: 700; color: var(--gray); }
dd { margin: 0; font-size: 16px; overflow-wrap: anywhere; }
.unverified dt { color: var(--ink); }
.notice {
  background: var(--blue-pale); border: 1px solid var(--blue);
  border-radius: 12px; padding: 14px 16px; margin: 0;
}
.notice p { margin: 6px 0; }
.notice p:first-child { margin-top: 0; }
.notice p:last-child { margin-bottom: 0; }
form { display: grid; gap: 16px; }
.field { display: grid; gap: 6px; }
.field-label { font-size: 16px; font-weight: 700; }
input[type="password"] {
  width: 100%; min-height: 44px; font: inherit; color: var(--ink);
  background: #ffffff; border: 1px solid var(--border-in); border-radius: 8px;
  padding: 9px 12px;
}
input[type="password"]:hover { border-color: #000000; }
input[type="password"]:focus-visible, button:focus-visible {
  outline: 4px solid #000000; outline-offset: 2px; box-shadow: 0 0 0 2px var(--focus);
}
.actions { display: grid; gap: 10px; }
button {
  font: inherit; font-weight: 700; color: #ffffff; background: var(--blue);
  border: 1px solid var(--blue); border-radius: 8px; padding: 10px 20px;
  min-height: 44px; cursor: pointer; width: 100%;
}
button:hover { background: var(--blue-dark); border-color: var(--blue-dark); }
button:active { background: var(--blue-active); border-color: var(--blue-active); }
button.secondary {
  color: var(--blue); background: #ffffff; border: 1px solid var(--blue);
}
button.secondary:hover { background: var(--blue-pale); border-color: var(--blue-dark); color: var(--blue-dark); }
button.secondary:active { background: #d6e4fd; }
.alert {
  background: var(--error-bg); border: 1px solid var(--error);
  color: var(--error-text); border-radius: 12px; padding: 14px 16px;
  overflow-wrap: anywhere;
}
@media (max-width: 480px) {
  .card { padding: 20px 16px; }
  .row { grid-template-columns: 1fr; gap: 2px; }
}
`;

function pageHtml(title: string, body: string): string {
  return `<!doctype html>
<html lang="ja"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${esc(title)}</title><style>${PAGE_CSS}</style></head>
<body>
<main class="card">
${body}
</main>
</body></html>`;
}

/** Error screen in the DADS card style with strict OAuth CSP (never redirects). */
function errorResponse(
  status: number,
  message: string,
  opts: {
    currentOrigin?: string;
    errorCode?: string;
    clearSessionCookie?: boolean;
  } = {},
): Response {
  const errAttr = opts.errorCode ? ` data-error="${esc(opts.errorCode)}"` : "";
  const body = `  <div class="brand">ctxbase</div>
  <h1>接続を承認できませんでした</h1>
  <div class="alert" role="alert"${errAttr}>${esc(message)}</div>`;
  const headers = new Headers({
    "content-type": "text/html; charset=utf-8",
    "content-security-policy": buildOAuthCsp(opts.currentOrigin ?? "", null),
  });
  if (opts.clearSessionCookie) {
    headers.append("set-cookie", ownerSessionClearCookie());
  }
  return new Response(pageHtml("ctxbase — エラー", body), { status, headers });
}

/** Post-validation OAuth authorization error redirected to the verified `redirect_uri`. */
function redirectOAuthError(
  redirectUri: string,
  error: string,
  description: string,
  state: string | null,
  currentOrigin: string,
): Response {
  const target = new URL(redirectUri);
  target.searchParams.set("error", error);
  target.searchParams.set("error_description", description);
  if (state !== null && validateOAuthState(state).ok) {
    target.searchParams.set("state", state);
  }
  const headers = new Headers({
    location: target.toString(),
    "content-security-policy": buildOAuthCsp(currentOrigin, redirectUri),
  });
  return new Response(null, { status: 302, headers });
}

export function authorizationServerMetadata(origin: string): Record<string, unknown> {
  return {
    issuer: origin,
    authorization_endpoint: `${origin}/oauth/authorize`,
    token_endpoint: `${origin}/oauth/token`,
    registration_endpoint: `${origin}/oauth/register`,
    response_types_supported: ["code"],
    grant_types_supported: ["authorization_code", "refresh_token"],
    code_challenge_methods_supported: ["S256"],
    scopes_supported: ["mcp"],
    token_endpoint_auth_methods_supported: ["none"],
  };
}

export function protectedResourceMetadata(origin: string, agentId?: string): Record<string, unknown> {
  return {
    resource: agentId ? `${origin}/mcp/${agentId}` : `${origin}/mcp`,
    authorization_servers: [origin],
    scopes_supported: ["mcp"],
    bearer_methods_supported: ["header"],
  };
}

export async function handleRegister(
  request: Request,
  oauthStore: OAuthStore,
  requestId = "",
): Promise<Response> {
  let body: Record<string, unknown>;
  try {
    body = await readLimitedJsonObject(request, BODY_LIMITS.oauth);
  } catch (err) {
    if (err instanceof HttpRequestError) {
      return httpRequestErrorResponse(err, requestId, "oauth");
    }
    throw err;
  }
  const validated = validateClientRegistration(body);
  if (!validated.ok) {
    return oauthError(400, validated.error, validated.description, requestId);
  }
  const client = await oauthStore.registerClient(validated.input);
  return Response.json(
    {
      client_id: client.clientId,
      client_id_issued_at: Math.floor(Date.parse(client.createdAt) / 1000),
      redirect_uris: client.redirectUris,
      ...(client.clientName !== undefined ? { client_name: client.clientName } : {}),
      grant_types: client.grantTypes,
      response_types: client.responseTypes,
      token_endpoint_auth_method: client.tokenEndpointAuthMethod,
    },
    { status: 201 },
  );
}

interface ValidatedAuthorizeRequest {
  client: OAuthClientRecord;
  redirectUri: string;
  state: string;
  codeChallenge: string;
  scope: string;
  agentId: string;
  resource: string;
}

/**
 * Two-phase OAuth authorize validation (spec §3.H):
 * - Phase 1 (client_id + exact registered redirect_uri): failure returns 400 HTML
 *   WITHOUT redirecting to an untrusted URL.
 * - Phase 2 (response_type, state, PKCE S256, scope, resource): failure redirects
 *   to the verified `redirect_uri` with `error`, `error_description`, and `state`.
 * - Explicit `agent` fallback is completely removed; only `resource` binds the agent.
 */
async function validateAuthorizeRequest(
  get: (name: string) => string | null,
  currentOrigin: string,
  deps: WorkerDeps,
  oauthStore: OAuthStore,
  opts: { requireResponseType?: boolean } = {},
): Promise<{ ok: true; req: ValidatedAuthorizeRequest } | { ok: false; response: Response }> {
  const clientId = get("client_id") ?? "";
  const redirectUri = get("redirect_uri") ?? "";

  // Phase 1: Client and redirect_uri MUST be verified before any redirect is permitted.
  const client = await oauthStore.getActiveClient(clientId);
  if (!client) {
    return {
      ok: false,
      response: errorResponse(
        400,
        "クライアント登録が見つからないか、有効期限が切れています。/setup で確認した専用接続 URL を使い、アプリ側から接続をやり直してください。",
        { currentOrigin, errorCode: "invalid_client" },
      ),
    };
  }
  if (!validateRedirectUri(redirectUri).ok || !client.redirectUris.includes(redirectUri)) {
    return {
      ok: false,
      response: errorResponse(
        400,
        "戻り先 URL（redirect_uri）が登録内容と一致しないため接続できません。",
        { currentOrigin, errorCode: "invalid_redirect_uri" },
      ),
    };
  }

  // Phase 2: Client and redirect_uri are verified — subsequent errors redirect with error + state.
  const rawState = get("state");
  const stateCheck = validateOAuthState(rawState);
  const safeStateForError = stateCheck.ok ? stateCheck.state : null;

  const responseType = get("response_type");
  if ((opts.requireResponseType ?? true) && responseType !== "code") {
    return {
      ok: false,
      response: redirectOAuthError(
        redirectUri,
        "unsupported_response_type",
        "response_type は code のみ対応しています。",
        safeStateForError,
        currentOrigin,
      ),
    };
  }

  if (!stateCheck.ok) {
    return {
      ok: false,
      response: redirectOAuthError(
        redirectUri,
        "invalid_request",
        stateCheck.description,
        null,
        currentOrigin,
      ),
    };
  }

  const codeChallenge = get("code_challenge") ?? "";
  const codeChallengeMethod = get("code_challenge_method") ?? "";
  if (codeChallengeMethod !== "S256" || !isValidPkceChallenge(codeChallenge)) {
    return {
      ok: false,
      response: redirectOAuthError(
        redirectUri,
        "invalid_request",
        "PKCE（S256）の code_challenge が正しくありません。",
        stateCheck.state,
        currentOrigin,
      ),
    };
  }

  const scopeCheck = validateOAuthScope(get("scope"));
  if (!scopeCheck.ok) {
    return {
      ok: false,
      response: redirectOAuthError(
        redirectUri,
        "invalid_scope",
        scopeCheck.description,
        stateCheck.state,
        currentOrigin,
      ),
    };
  }

  // Strictly validate RFC 8707 `resource` (`<origin>/mcp/<agent-id>`).
  // Explicit `agent` parameter is NOT accepted as a fallback (spec §3.H).
  const knownAgentIds = deps.config.agents.map((a) => a.id);
  const resourceCheck = validateOAuthResource(get("resource"), currentOrigin, knownAgentIds);
  if (!resourceCheck.ok) {
    return {
      ok: false,
      response: redirectOAuthError(
        redirectUri,
        "invalid_target",
        resourceCheck.description,
        stateCheck.state,
        currentOrigin,
      ),
    };
  }

  return {
    ok: true,
    req: {
      client,
      redirectUri,
      state: stateCheck.state,
      codeChallenge,
      scope: scopeCheck.scope,
      agentId: resourceCheck.agentId,
      resource: resourceCheck.resource,
    },
  };
}

export async function handleAuthorizeGet(
  request: Request,
  deps: WorkerDeps,
  oauthStore: OAuthStore,
): Promise<Response> {
  const url = new URL(request.url);
  const nowMs = oauthStore.nowMs();
  const nowSeconds = Math.floor(nowMs / 1000);
  await oauthStore.maybeCleanupExpiredAuthCodes(nowMs, deps.scheduleBackground);

  const p = url.searchParams;
  const validated = await validateAuthorizeRequest((k) => p.get(k), url.origin, deps, oauthStore, {
    requireResponseType: true,
  });
  if (!validated.ok) return validated.response;
  const { client, redirectUri, state, codeChallenge, scope, agentId, resource } = validated.req;

  const oauthCsrf = await issueFormCsrfCookie({
    oauthSecret: deps.oauthSecret,
    ownerTokenSha256: deps.config.ownerTokenSha256,
    scope: "oauth-authorize",
    nowSeconds,
  });

  const hidden = `
    <input type="hidden" name="csrf_token" value="${esc(oauthCsrf.token)}">
    <input type="hidden" name="response_type" value="code">
    <input type="hidden" name="client_id" value="${esc(client.clientId)}">
    <input type="hidden" name="redirect_uri" value="${esc(redirectUri)}">
    <input type="hidden" name="state" value="${esc(state)}">
    <input type="hidden" name="code_challenge" value="${esc(codeChallenge)}">
    <input type="hidden" name="code_challenge_method" value="S256">
    <input type="hidden" name="scope" value="${esc(scope)}">
    <input type="hidden" name="resource" value="${esc(resource)}">`;

  const sessionRes = await verifyOwnerSessionRequest(request, {
    oauthSecret: deps.oauthSecret,
    ownerTokenSha256: deps.config.ownerTokenSha256,
    expectedEpoch: deps.config.ownerSessionEpoch ?? 0,
    nowSeconds,
  });
  const sessionAuthed = sessionRes.ok;
  const staleSessionCookie = !sessionRes.ok && sessionRes.reason !== "missing";

  const identityBlock = `    <div class="notice">
      <p><strong>この接続は <code>${esc(agentId)}</code> として記録されます。</strong></p>
      <p>${sessionAuthed ? "このブラウザはオーナーとしてサインイン済みです。" : "承認するにはオーナートークンを入力してください。"}</p>
    </div>`;

  // Verified server-known details vs unverified self-declared client_name are
  // structurally separated by layout. Permitted section names are NEVER shown here.
  const declaredName = client.clientName ? esc(client.clientName) : "未指定";
  const body = `  <div class="brand">ctxbase</div>
  <h1>接続の承認</h1>
  <section class="summary" aria-label="検証済みの接続情報">
    <dl>
      <div class="row"><dt>名乗る AI</dt><dd><code>${esc(agentId)}</code></dd></div>
      <div class="row"><dt>許可する操作</dt><dd>共有記憶の読み取り・追記・検索（<code>${esc(scope)}</code>）</dd></div>
      <div class="row"><dt>クライアント ID</dt><dd><code>${esc(client.clientId)}</code></dd></div>
      <div class="row"><dt>戻り先</dt><dd><code>${esc(redirectUri)}</code></dd></div>
    </dl>
  </section>
  <section class="unverified" aria-label="未検証のクライアント申告">
    <dl>
      <div class="row"><dt>クライアント名（未検証の申告）</dt><dd>${declaredName}</dd></div>
    </dl>
  </section>
  <form method="post" action="/oauth/authorize">${hidden}
${identityBlock}
${sessionAuthed
    ? `    <input type="hidden" name="owner_session" value="1">`
    : `    <label class="field"><span class="field-label">オーナートークン</span>
      <input type="password" name="owner_token" autocomplete="current-password" required></label>`}
    <div class="actions">
      <button type="submit" name="decision" value="approve">承認する</button>
      <button type="submit" class="secondary" name="decision" value="deny" formnovalidate>拒否する</button>
    </div>
  </form>`;

  const headers = new Headers({
    "content-type": "text/html; charset=utf-8",
    "content-security-policy": buildOAuthCsp(url.origin, redirectUri),
  });
  headers.append("set-cookie", oauthCsrf.setCookie);
  if (staleSessionCookie) {
    headers.append("set-cookie", ownerSessionClearCookie());
  }
  return new Response(pageHtml("ctxbase — 接続の承認", body), { headers });
}

export async function handleAuthorizePost(
  request: Request,
  deps: WorkerDeps,
  oauthStore: OAuthStore,
  requestId = "",
): Promise<Response> {
  const origin = new URL(request.url).origin;
  const nowMs = oauthStore.nowMs();
  const nowSeconds = Math.floor(nowMs / 1000);

  const originCheck = verifySameOrigin(request, {
    allowNullOriginWhenSameOriginFetchSite: true,
  });
  if (!originCheck.ok) {
    return errorResponse(403, "送信元のオリジンが一致しないため処理を拒否しました。", {
      currentOrigin: origin,
      errorCode: "origin_mismatch",
    });
  }

  let form: URLSearchParams;
  try {
    form = await readLimitedFormUrlEncoded(request, BODY_LIMITS.oauth);
  } catch (err) {
    if (err instanceof HttpRequestError) {
      return httpRequestErrorResponse(err, requestId, "oauth");
    }
    throw err;
  }

  const csrfOk = await verifyFormCsrfDoubleSubmit(request, {
    submittedToken: form.get("csrf_token"),
    oauthSecret: deps.oauthSecret,
    ownerTokenSha256: deps.config.ownerTokenSha256,
    scope: "oauth-authorize",
    nowSeconds,
  });
  if (!csrfOk) {
    return errorResponse(
      403,
      "CSRF トークンの検証に失敗しました。ページを再読み込みしてからもう一度お試しください。",
      { currentOrigin: origin, errorCode: "csrf_failed" },
    );
  }

  const validated = await validateAuthorizeRequest(
    (k) => {
      if (k === "response_type" && !form.has("response_type")) return "code";
      if (k === "code_challenge_method" && !form.has("code_challenge_method")) return "S256";
      return form.get(k);
    },
    origin,
    deps,
    oauthStore,
    { requireResponseType: true },
  );
  if (!validated.ok) return validated.response;
  const { client, redirectUri, state, codeChallenge, scope, agentId, resource } = validated.req;

  if (form.get("decision") === "deny") {
    return redirectOAuthError(redirectUri, "access_denied", "オーナーが接続を拒否しました。", state, origin);
  }

  // Owner authentication: valid non-revoked session cookie OR owner token.
  // Explicit consent submit is always required.
  const ownerToken = form.get("owner_token") ?? "";
  let viaSession = false;
  if ((form.get("owner_session") ?? "") === "1") {
    const sess = await verifyOwnerSessionRequest(request, {
      oauthSecret: deps.oauthSecret,
      ownerTokenSha256: deps.config.ownerTokenSha256,
      expectedEpoch: deps.config.ownerSessionEpoch ?? 0,
      nowSeconds,
    });
    if (sess.ok) {
      viaSession = true;
    } else if (!ownerToken) {
      return errorResponse(
        401,
        "セッションの有効期限が切れたか、無効化されています。ページを再読み込みし、オーナートークンで承認し直してください。",
        {
          currentOrigin: origin,
          errorCode: "session_expired",
          clearSessionCookie: sess.reason !== "missing",
        },
      );
    }
  }

  let viaToken = false;
  if (!viaSession) {
    const hash = await sha256Hex(ownerToken);
    viaToken = constantTimeEqual(hash, deps.config.ownerTokenSha256);
    if (!viaToken) {
      return errorResponse(403, "オーナートークンが一致しません。内容を確認してもう一度お試しください。", {
        currentOrigin: origin,
        errorCode: "unauthorized",
      });
    }
  }

  // Promote client to approved: true once owner authorization succeeds.
  const approved = await oauthStore.approveClient(client.clientId, nowMs);
  if (!approved.ok) {
    if (approved.reason === "approved_limit_reached") {
      return errorResponse(
        409,
        `承認済みクライアント数が上限（${oauthStore.maxApprovedClients}件）に達しているため、新しいクライアントを承認できません。`,
        { currentOrigin: origin, errorCode: "client_limit_reached" },
      );
    }
    if (approved.reason === "not_found" || approved.reason === "expired") {
      return errorResponse(
        400,
        "クライアント登録の有効期限が切れています。アプリ側から接続をやり直してください。",
        { currentOrigin: origin, errorCode: "invalid_client" },
      );
    }
    return errorResponse(
      409,
      "クライアント承認の保存が競合しました。ページを再読み込みしてもう一度お試しください。",
      { currentOrigin: origin, errorCode: "temporarily_unavailable" },
    );
  }

  const { code } = await oauthStore.createAuthCode(
    {
      clientId: client.clientId,
      redirectUri,
      agentId,
      resource,
      codeChallenge,
      scope,
    },
    nowMs,
  );
  await oauthStore.maybeCleanupExpiredAuthCodes(nowMs, deps.scheduleBackground);

  const target = new URL(redirectUri);
  target.searchParams.set("code", code);
  target.searchParams.set("state", state);
  const headers = new Headers({
    location: target.toString(),
    "content-security-policy": buildOAuthCsp(origin, redirectUri),
  });
  if (viaToken) {
    const issued = await issueOwnerSessionCookie({
      oauthSecret: deps.oauthSecret,
      ownerTokenSha256: deps.config.ownerTokenSha256,
      ownerSessionEpoch: deps.config.ownerSessionEpoch ?? 0,
      nowSeconds,
    });
    headers.append("set-cookie", issued.setCookie);
  }
  return new Response(null, { status: 302, headers });
}

async function issueBoundTokenPair(
  deps: WorkerDeps,
  oauthStore: OAuthStore,
  opts: {
    agentId: string;
    clientId: string;
    resource: string;
    scope: string;
    tokenEpoch: number;
    nowMs: number;
    nowSeconds: number;
  },
): Promise<Response> {
  const accessToken = await issueAccessToken({
    agentId: opts.agentId,
    clientId: opts.clientId,
    resource: opts.resource,
    scope: opts.scope,
    tokenEpoch: opts.tokenEpoch,
    secret: deps.oauthSecret,
    nowSeconds: opts.nowSeconds,
    ttlSeconds: ACCESS_TOKEN_TTL_SECONDS,
  });
  const refreshToken = await issueRefreshToken({
    agentId: opts.agentId,
    clientId: opts.clientId,
    resource: opts.resource,
    scope: opts.scope,
    tokenEpoch: opts.tokenEpoch,
    secret: deps.oauthSecret,
    nowSeconds: opts.nowSeconds,
    ttlSeconds: REFRESH_TOKEN_TTL_SECONDS,
  });

  try {
    await oauthStore.touchClientLastUsed(opts.clientId, opts.nowMs);
  } catch {
    // best-effort timestamp update
  }
  if (deps.recordSeen) {
    try {
      await deps.recordSeen(opts.agentId);
    } catch {
      // heartbeat only; never fail a token issuance over it
    }
  }

  return Response.json({
    access_token: accessToken,
    token_type: "Bearer",
    expires_in: ACCESS_TOKEN_TTL_SECONDS,
    refresh_token: refreshToken,
    refresh_expires_in: REFRESH_TOKEN_TTL_SECONDS,
    scope: opts.scope,
  });
}

export async function handleToken(
  request: Request,
  deps: WorkerDeps,
  oauthStore: OAuthStore,
  requestId = "",
): Promise<Response> {
  const origin = new URL(request.url).origin;
  let form: URLSearchParams;
  try {
    form = await readLimitedFormUrlEncoded(request, BODY_LIMITS.oauth);
  } catch (err) {
    if (err instanceof HttpRequestError) {
      return httpRequestErrorResponse(err, requestId, "oauth");
    }
    throw err;
  }

  const grantType = form.get("grant_type") ?? "";
  const nowMs = oauthStore.nowMs();
  const nowSeconds = Math.floor(nowMs / 1000);
  await oauthStore.maybeCleanupExpiredAuthCodes(nowMs, deps.scheduleBackground);

  if (grantType === "refresh_token") {
    const presented = form.get("refresh_token") ?? "";
    if (!presented) {
      return oauthError(400, "invalid_request", "refresh_token が指定されていません。", requestId);
    }
    const payload = await readRefreshTokenPayload(presented, deps.oauthSecret, nowSeconds);
    if (!payload) {
      return oauthError(400, "invalid_grant", "リフレッシュトークンが無効または期限切れです。", requestId);
    }

    // Optional parameters on refresh: verify strictly when supplied, inherit signed
    // values from the refresh token when omitted (spec §3.H client compatibility).
    if (form.has("client_id")) {
      const requestedClientId = form.get("client_id") ?? "";
      if (requestedClientId !== payload.clientId) {
        return oauthError(400, "invalid_grant", "client_id がトークンの束縛と一致しません。", requestId);
      }
    }
    if (form.has("resource")) {
      const requestedResource = form.get("resource") ?? "";
      if (requestedResource !== payload.resource) {
        return oauthError(400, "invalid_target", "resource がトークンの束縛と一致しません。", requestId);
      }
    }
    if (form.has("scope") && (form.get("scope") ?? "") !== "") {
      const scopeCheck = validateOAuthScope(form.get("scope"));
      if (!scopeCheck.ok || scopeCheck.scope !== payload.scope) {
        return oauthError(400, "invalid_scope", "許可されていない scope です。", requestId);
      }
    }

    const expectedResource = `${origin}/mcp/${payload.sub}`;
    if (payload.resource !== expectedResource) {
      return oauthError(400, "invalid_grant", "リフレッシュトークンが無効または期限切れです。", requestId);
    }

    const client = await oauthStore.getActiveClient(payload.clientId, nowMs);
    if (!client || !client.approved) {
      return oauthError(400, "invalid_grant", "リフレッシュトークンが無効または期限切れです。", requestId);
    }

    const agent = deps.config.agents.find((a) => a.id === payload.sub);
    if (!agent || payload.tokenEpoch !== (agent.tokenEpoch ?? 0)) {
      return oauthError(400, "invalid_grant", "リフレッシュトークンは失効しています。", requestId);
    }

    return issueBoundTokenPair(deps, oauthStore, {
      agentId: agent.id,
      clientId: payload.clientId,
      resource: payload.resource,
      scope: payload.scope,
      tokenEpoch: agent.tokenEpoch ?? 0,
      nowMs,
      nowSeconds,
    });
  }

  if (grantType !== "authorization_code") {
    return oauthError(400, "unsupported_grant_type", "未対応の grant_type です。", requestId);
  }

  const code = form.get("code") ?? "";
  const redirectUri = form.get("redirect_uri") ?? "";
  const clientId = form.get("client_id") ?? "";
  const verifier = form.get("code_verifier") ?? "";
  if (!code || !redirectUri || !clientId || !verifier) {
    return oauthError(400, "invalid_request", "必須パラメータが不足しています。", requestId);
  }

  const client = await oauthStore.getActiveClient(clientId, nowMs);
  if (!client || !client.approved || !client.redirectUris.includes(redirectUri)) {
    return oauthError(400, "invalid_grant", "認可コードが無効または期限切れです。", requestId);
  }

  const consumed = await oauthStore.consumeAuthCode(
    {
      code,
      clientId,
      redirectUri,
      codeVerifier: verifier,
      resource: form.has("resource") ? form.get("resource") : undefined,
    },
    nowMs,
  );
  if (!consumed.ok) {
    return oauthError(400, "invalid_grant", "認可コードが無効または期限切れです。", requestId);
  }

  // Code is now permanently consumed; never un-consume it even if token issuance fails below.
  const record = consumed.record;
  const agent = deps.config.agents.find((a) => a.id === record.agentId);
  if (!agent || record.resource !== `${origin}/mcp/${agent.id}`) {
    return oauthError(400, "invalid_grant", "認可コードが無効または期限切れです。", requestId);
  }

  return issueBoundTokenPair(deps, oauthStore, {
    agentId: agent.id,
    clientId: record.clientId,
    resource: record.resource,
    scope: record.scope,
    tokenEpoch: agent.tokenEpoch ?? 0,
    nowMs,
    nowSeconds,
  });
}
