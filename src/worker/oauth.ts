// OAuth 2.1 authorization-server endpoints (stateless design).
//
// Flow: dynamic client registration -> /oauth/authorize (owner approves by
// entering the owner token; the agent is fixed by the per-agent connection
// URL) -> /oauth/token (authorization code + PKCE S256) -> signed access
// token + signed refresh token.
//
// Codes and tokens are HMAC-signed blobs (see core/auth.ts); the server
// stores nothing. Limitations of this design are documented in docs/spec.md:
// registrations are not persisted.
//
// v0.1.1: when the client connected through a per-agent endpoint
// (/mcp/<agent-id>), the authorization request's `resource` parameter binds
// the issued token to that agent — the approval screen shows the identity
// as fixed instead of offering a choice (see resolveBoundAgent).
//
// v0.2: unbound authorization (plain /mcp) is refused outright — the OAuth
// path exists only through per-agent URLs, so there is no screen on which a
// human can pick the wrong agent. Access tokens (1h) now come with signed
// refresh tokens (30 days) bound to the agent's tokenEpoch; bumping the
// epoch in the owner GUI revokes both at once.

import {
  REFRESH_TOKEN_TTL_SECONDS,
  constantTimeEqual,
  issueAccessToken,
  issueAuthCode,
  issueRefreshToken,
  randomToken,
  readAuthCode,
  readRefreshToken,
  sha256Hex,
  verifyPkce,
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
  --error: #ec0000; --error-bg: #fdecec; --error-text: #a40000;
  --ok: #197a4b; --ok-bg: #e6f4ec; --focus: #ffd43d;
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
  padding: 14px 16px; margin: 0 0 16px; background: #fafafa;
}
.summary dl { margin: 0; display: grid; gap: 10px; }
.summary .row { display: grid; grid-template-columns: 8.5rem 1fr; gap: 12px; align-items: baseline; }
.summary dt { font-size: 14px; font-weight: 700; color: var(--gray); }
.summary dd { margin: 0; font-size: 16px; overflow-wrap: anywhere; }
.notice {
  background: var(--blue-pale); border: 1px solid var(--blue);
  border-radius: 12px; padding: 14px 16px; margin: 0 0 16px;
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
button {
  font: inherit; font-weight: 700; color: #ffffff; background: var(--blue);
  border: 1px solid var(--blue); border-radius: 8px; padding: 10px 20px;
  min-height: 44px; cursor: pointer; width: 100%;
}
button:hover { background: var(--blue-dark); border-color: var(--blue-dark); }
button:active { background: var(--blue-active); border-color: var(--blue-active); }
.alert {
  background: var(--error-bg); border: 1px solid var(--error);
  color: var(--error-text); border-radius: 12px; padding: 14px 16px;
  overflow-wrap: anywhere;
}
@media (max-width: 480px) {
  .card { padding: 20px 16px; }
  .summary .row { grid-template-columns: 1fr; gap: 2px; }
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

/** Error screen in the DADS card style with strict OAuth CSP. */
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

function validRedirectUri(uri: string): boolean {
  try {
    const u = new URL(uri);
    return u.protocol === "https:" || (u.protocol === "http:" && (u.hostname === "localhost" || u.hostname === "127.0.0.1"));
  } catch {
    return false;
  }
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

const AGENT_PATH_RE = /^\/mcp\/([a-z0-9][a-z0-9-]*)$/;

/**
 * Resolve the agent an authorization request is bound to (v0.1.1).
 *
 * A client that connected through a per-agent endpoint (/mcp/<agent-id>)
 * names that endpoint in the RFC 8707 `resource` parameter; the binding is
 * then structural — the approval screen cannot re-pick a different agent.
 * An explicit `agent` parameter is accepted as a fallback. When both are
 * present they must agree, and a resource that names an unknown agent on
 * this server is rejected: ambiguous or wrong bindings fail loudly instead
 * of silently defaulting to some agent.
 */
export function resolveBoundAgent(
  get: (name: string) => string | null,
  origin: string,
  deps: WorkerDeps,
): { agent: string | null; error?: string } {
  const known = (id: string) => deps.config.agents.some((a) => a.id === id);
  let bound: string | null = null;

  const resource = get("resource");
  if (resource) {
    try {
      const u = new URL(resource);
      const m = AGENT_PATH_RE.exec(u.pathname);
      if (u.origin === origin && m) {
        const id = m[1] as string;
        if (!known(id)) {
          return { agent: null, error: `resource が指す agent "${id}" は登録されていません。` };
        }
        bound = id;
      }
    } catch {
      // A malformed resource parameter carries no binding; ignore it.
    }
  }

  const explicit = get("agent");
  if (explicit) {
    if (!known(explicit)) {
      return { agent: null, error: `agent "${explicit}" は登録されていません。` };
    }
    if (bound && bound !== explicit) {
      return { agent: null, error: "resource と agent が指す AI が食い違っています。" };
    }
    bound = explicit;
  }

  return { agent: bound };
}

export async function handleRegister(request: Request, requestId = ""): Promise<Response> {
  let body: Record<string, unknown>;
  try {
    body = await readLimitedJsonObject(request, BODY_LIMITS.oauth);
  } catch (err) {
    if (err instanceof HttpRequestError) {
      return httpRequestErrorResponse(err, requestId, "oauth");
    }
    throw err;
  }
  if (
    body.redirect_uris !== undefined &&
    (!Array.isArray(body.redirect_uris) || !body.redirect_uris.every((u) => typeof u === "string"))
  ) {
    return oauthError(400, "invalid_request", "redirect_uris は文字列の配列で指定してください。", requestId);
  }
  const redirectUris = Array.isArray(body.redirect_uris) ? (body.redirect_uris as string[]) : [];
  return Response.json(
    {
      client_id: `ctxbase-${randomToken(12)}`,
      client_id_issued_at: Math.floor(Date.now() / 1000),
      redirect_uris: redirectUris,
      grant_types: ["authorization_code", "refresh_token"],
      response_types: ["code"],
      token_endpoint_auth_method: "none",
    },
    { status: 201 },
  );
}

export async function handleAuthorizeGet(request: Request, deps: WorkerDeps): Promise<Response> {
  const url = new URL(request.url);
  const p = url.searchParams;
  const clientId = p.get("client_id") ?? "";
  const redirectUri = p.get("redirect_uri") ?? "";
  const state = p.get("state") ?? "";
  const challenge = p.get("code_challenge") ?? "";
  const method = p.get("code_challenge_method") ?? "";
  if (p.get("response_type") !== "code" || !clientId || !validRedirectUri(redirectUri) || !challenge || method !== "S256") {
    return errorResponse(400, "認可リクエストの内容が正しくありません。", {
      currentOrigin: url.origin,
      errorCode: "invalid_request",
    });
  }
  const binding = resolveBoundAgent((k) => p.get(k), url.origin, deps);
  if (binding.error) {
    return errorResponse(400, binding.error, {
      currentOrigin: url.origin,
      errorCode: "invalid_request",
    });
  }
  if (!binding.agent) {
    // v0.2: OAuth requires the per-agent URL. There is deliberately no
    // screen on which a human chooses which agent a client acts as — that
    // choice is where the v0.1 provenance mix-up happened.
    return errorResponse(400, UNBOUND_OAUTH_MESSAGE, {
      currentOrigin: url.origin,
      errorCode: "invalid_request",
    });
  }
  const oauthCsrf = await issueFormCsrfCookie({
    oauthSecret: deps.oauthSecret,
    ownerTokenSha256: deps.config.ownerTokenSha256,
    scope: "oauth-authorize",
  });
  const hidden = `
  <input type="hidden" name="csrf_token" value="${esc(oauthCsrf.token)}">
  <input type="hidden" name="client_id" value="${esc(clientId)}">
  <input type="hidden" name="redirect_uri" value="${esc(redirectUri)}">
  <input type="hidden" name="state" value="${esc(state)}">
  <input type="hidden" name="code_challenge" value="${esc(challenge)}">
  <input type="hidden" name="resource" value="${esc(p.get("resource") ?? "")}">
  <input type="hidden" name="agent" value="${esc(p.get("agent") ?? "")}">`;
  // Bound by the connection URL: the agent is fixed here and shown, not chosen.
  // Owner authentication: a browser that holds a valid, non-revoked owner session
  // skips the token field, while the explicit consent click is NEVER skipped.
  const sessionRes = await verifyOwnerSessionRequest(request, {
    oauthSecret: deps.oauthSecret,
    ownerTokenSha256: deps.config.ownerTokenSha256,
    expectedEpoch: deps.config.ownerSessionEpoch ?? 0,
  });
  const sessionAuthed = sessionRes.ok;
  const staleSessionCookie = !sessionRes.ok && sessionRes.reason !== "missing";
  const identityBlock = `<div class="notice">
<p><strong>この接続は <code>${esc(binding.agent)}</code> として記録されます。</strong></p>
<p>${sessionAuthed ? "このブラウザはオーナーとしてサインイン済みです。" : "承認するにはオーナートークンを入力してください。"}</p>
</div>`;
  const body = `  <div class="brand">ctxbase</div>
  <h1>接続の承認</h1>
  <section class="summary" aria-label="承認の内容">
    <dl>
      <div class="row"><dt>クライアント</dt><dd><code>${esc(clientId)}</code></dd></div>
      <div class="row"><dt>名乗る AI</dt><dd><code>${esc(binding.agent)}</code></dd></div>
      <div class="row"><dt>許可する操作</dt><dd>共有記憶の読み取り・追記・検索</dd></div>
      <div class="row"><dt>戻り先</dt><dd><code>${esc(redirectUri)}</code></dd></div>
    </dl>
  </section>
  <form method="post" action="/oauth/authorize">${hidden}
${identityBlock}
${sessionAuthed
    ? `    <input type="hidden" name="owner_session" value="1">`
    : `    <label class="field"><span class="field-label">オーナートークン</span>
      <input type="password" name="owner_token" autocomplete="current-password" required></label>`}
    <button type="submit">承認する</button>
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
  requestId = "",
): Promise<Response> {
  const origin = new URL(request.url).origin;
  const originCheck = verifySameOrigin(request);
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
  });
  if (!csrfOk) {
    return errorResponse(
      403,
      "CSRF トークンの検証に失敗しました。ページを再読み込みしてからもう一度お試しください。",
      { currentOrigin: origin, errorCode: "csrf_failed" },
    );
  }
  const clientId = form.get("client_id") ?? "";
  const redirectUri = form.get("redirect_uri") ?? "";
  const state = form.get("state") ?? "";
  const challenge = form.get("code_challenge") ?? "";
  const ownerToken = form.get("owner_token") ?? "";
  if (!validRedirectUri(redirectUri)) {
    return errorResponse(400, "戻り先 URL（redirect_uri）が正しくありません。", {
      currentOrigin: origin,
      errorCode: "invalid_request",
    });
  }
  // Owner authentication: a valid, non-revoked session cookie or the owner token itself.
  // The explicit consent submit is always required.
  let viaSession = false;
  if ((form.get("owner_session") ?? "") === "1") {
    const sess = await verifyOwnerSessionRequest(request, {
      oauthSecret: deps.oauthSecret,
      ownerTokenSha256: deps.config.ownerTokenSha256,
      expectedEpoch: deps.config.ownerSessionEpoch ?? 0,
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
  // Re-derive the binding from the carried resource/agent fields. When the
  // request is bound, any agent_id in the form is ignored — the URL decided.
  const binding = resolveBoundAgent(
    (k) => form.get(k),
    origin,
    deps,
  );
  if (binding.error) {
    return errorResponse(400, binding.error, {
      currentOrigin: origin,
      errorCode: "invalid_request",
    });
  }
  if (!binding.agent) {
    return errorResponse(400, UNBOUND_OAUTH_MESSAGE, {
      currentOrigin: origin,
      errorCode: "invalid_request",
    });
  }
  const agentId = binding.agent;
  const now = Math.floor(Date.now() / 1000);
  const code = await issueAuthCode(
    { sub: agentId, exp: now + 300, clientId, redirectUri, codeChallenge: challenge },
    deps.oauthSecret,
  );
  const target = new URL(redirectUri);
  target.searchParams.set("code", code);
  if (state) target.searchParams.set("state", state);
  const headers = new Headers({
    location: target.toString(),
    "content-security-policy": buildOAuthCsp(origin, redirectUri),
  });
  if (viaToken) {
    // Typing the token once signs this browser in (same v2 epoch-bound session as /setup),
    // so later approvals from this browser need only the consent click.
    const issued = await issueOwnerSessionCookie({
      oauthSecret: deps.oauthSecret,
      ownerTokenSha256: deps.config.ownerTokenSha256,
      ownerSessionEpoch: deps.config.ownerSessionEpoch ?? 0,
      nowSeconds: now,
    });
    headers.append("set-cookie", issued.setCookie);
  }
  return new Response(null, { status: 302, headers });
}

async function issueTokenPair(
  deps: WorkerDeps,
  agentId: string,
  now: number,
  requestId = "",
): Promise<Response> {
  const agent = deps.config.agents.find((a) => a.id === agentId);
  if (!agent) return oauthError(400, "invalid_grant", "対象のエージェントが見つかりません。", requestId);
  const epoch = agent.tokenEpoch ?? 0;
  const accessToken = await issueAccessToken(agentId, deps.oauthSecret, now, 3600, epoch);
  const refreshToken = await issueRefreshToken(agentId, deps.oauthSecret, now, epoch);
  if (deps.recordSeen) {
    try {
      await deps.recordSeen(agentId);
    } catch {
      // heartbeat only; never fail a token issuance over it
    }
  }
  return Response.json({
    access_token: accessToken,
    token_type: "Bearer",
    expires_in: 3600,
    refresh_token: refreshToken,
    refresh_expires_in: REFRESH_TOKEN_TTL_SECONDS,
    scope: "mcp",
  });
}

export async function handleToken(
  request: Request,
  deps: WorkerDeps,
  requestId = "",
): Promise<Response> {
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
  const now = Math.floor(Date.now() / 1000);

  if (grantType === "refresh_token") {
    const presented = form.get("refresh_token") ?? "";
    const parsed = await readRefreshToken(presented, deps.oauthSecret, now);
    if (!parsed) return oauthError(400, "invalid_grant", "リフレッシュトークンが無効または期限切れです。", requestId);
    const agent = deps.config.agents.find((a) => a.id === parsed.agentId);
    if (!agent) return oauthError(400, "invalid_grant", "対象のエージェントが見つかりません。", requestId);
    // Revocation check: a tokenEpoch bump in the GUI kills every refresh
    // token issued under the older epoch, immediately and structurally.
    if (parsed.epoch !== (agent.tokenEpoch ?? 0)) {
      return oauthError(400, "invalid_grant", "リフレッシュトークンは失効しています。", requestId);
    }
    return issueTokenPair(deps, parsed.agentId, now, requestId);
  }

  if (grantType !== "authorization_code") {
    return oauthError(400, "unsupported_grant_type", "未対応の grant_type です。", requestId);
  }
  const code = form.get("code") ?? "";
  const redirectUri = form.get("redirect_uri") ?? "";
  const clientId = form.get("client_id") ?? "";
  const verifier = form.get("code_verifier") ?? "";
  const payload = await readAuthCode(code, deps.oauthSecret, now);
  if (!payload) return oauthError(400, "invalid_grant", "認可コードが無効または期限切れです。", requestId);
  if (payload.redirectUri !== redirectUri || payload.clientId !== clientId) {
    return oauthError(400, "invalid_grant", "認可コードの client_id または redirect_uri が一致しません。", requestId);
  }
  if (!(await verifyPkce(verifier, payload.codeChallenge))) {
    return oauthError(400, "invalid_grant", "PKCE の検証に失敗しました。", requestId);
  }
  return issueTokenPair(deps, payload.sub, now, requestId);
}
