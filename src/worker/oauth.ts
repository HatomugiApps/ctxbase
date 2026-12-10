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
import { hasOwnerSession, ownerSessionSetCookie } from "./session.js";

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
// The consent screen and the error screens share one self-contained page:
// inline CSS only, no external fonts/images/scripts, so the Worker can
// return it standalone. The layout is a centered card; colors follow
// prefers-color-scheme. Presentation only — form fields and the approval
// flow are unchanged.

const PAGE_CSS = `
:root {
  color-scheme: light dark;
  --bg: #f3f4f6; --card: #ffffff; --text: #171a1f; --muted: #5c6672;
  --border: #d8dde4; --accent: #2456d6; --accent-hover: #1c46b4;
  --ring: rgba(36, 86, 214, .28); --code-bg: #eef1f5; --field-bg: #ffffff;
  --notice-bg: #edf3fe; --notice-border: #c3d5f8;
  --error-bg: #fdeeee; --error-border: #efc0c0; --error-text: #8f1d1d;
  --shadow: 0 12px 32px rgba(16, 24, 40, .10), 0 2px 6px rgba(16, 24, 40, .06);
}
@media (prefers-color-scheme: dark) {
  :root {
    --bg: #0f1114; --card: #1a1d22; --text: #e9ebee; --muted: #9aa4b0;
    --border: #343b45; --accent: #4f83f8; --accent-hover: #6b97f9;
    --ring: rgba(79, 131, 248, .35); --code-bg: #272c34; --field-bg: #12151a;
    --notice-bg: #182a47; --notice-border: #2c4a7c;
    --error-bg: #3a1e1e; --error-border: #714040; --error-text: #f2b8b8;
    --shadow: 0 12px 32px rgba(0, 0, 0, .5);
  }
}
* { box-sizing: border-box; }
body {
  margin: 0; min-height: 100vh; min-height: 100svh;
  display: grid; place-items: center; padding: 1.25rem;
  background: var(--bg); color: var(--text);
  font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto,
    "Helvetica Neue", Arial, "Hiragino Kaku Gothic ProN", "Hiragino Sans",
    "Noto Sans JP", Meiryo, sans-serif;
  line-height: 1.65; -webkit-font-smoothing: antialiased;
}
.card {
  width: 100%; max-width: 30rem; background: var(--card);
  border: 1px solid var(--border); border-radius: 16px;
  box-shadow: var(--shadow); padding: 2rem 1.75rem;
}
.brand { font-size: .8rem; font-weight: 700; letter-spacing: .14em; text-transform: uppercase; color: var(--muted); }
h1 { font-size: 1.35rem; line-height: 1.4; margin: .35rem 0 .5rem; }
.lead { margin: 0 0 1.25rem; color: var(--muted); font-size: .95rem; }
code {
  font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  font-size: .88em; background: var(--code-bg); border-radius: 5px;
  padding: .08em .35em; overflow-wrap: anywhere;
}
.summary { border: 1px solid var(--border); border-radius: 12px; padding: 1rem 1.1rem; margin: 0 0 1.25rem; }
.summary h2 { font-size: .8rem; font-weight: 700; letter-spacing: .06em; color: var(--muted); margin: 0 0 .6rem; }
.summary dl { margin: 0; display: grid; gap: .55rem; }
.summary .row { display: grid; grid-template-columns: 7.5rem 1fr; gap: .75rem; align-items: baseline; }
.summary dt { font-size: .85rem; color: var(--muted); }
.summary dd { margin: 0; font-size: .95rem; overflow-wrap: anywhere; }
.notice { background: var(--notice-bg); border: 1px solid var(--notice-border); border-radius: 12px; padding: .9rem 1.1rem; font-size: .95rem; }
.notice p { margin: .4rem 0; }
.notice p:first-child { margin-top: 0; }
.notice p:last-child { margin-bottom: 0; }
form { display: grid; gap: 1rem; }
.intro { margin: 0; font-size: .95rem; }
.field { display: grid; gap: .35rem; }
.field-label { font-size: .9rem; font-weight: 600; }
input[type="password"], select {
  width: 100%; font: inherit; color: var(--text); background: var(--field-bg);
  border: 1px solid var(--border); border-radius: 10px; padding: .65rem .8rem;
}
input[type="password"]:focus, select:focus {
  outline: none; border-color: var(--accent); box-shadow: 0 0 0 3px var(--ring);
}
button {
  font: inherit; font-weight: 700; color: #fff; background: var(--accent);
  border: 1px solid transparent; border-radius: 10px; padding: .75rem 1rem;
  cursor: pointer; width: 100%;
}
button:hover { background: var(--accent-hover); }
button:focus-visible { outline: none; box-shadow: 0 0 0 3px var(--ring); }
.alert {
  background: var(--error-bg); border: 1px solid var(--error-border);
  color: var(--error-text); border-radius: 12px; padding: .9rem 1.1rem;
  font-size: .95rem; overflow-wrap: anywhere;
}
.footnote { margin: 1rem 0 0; font-size: .85rem; color: var(--muted); }
@media (max-width: 480px) {
  .card { padding: 1.5rem 1.15rem; }
  .summary .row { grid-template-columns: 1fr; gap: .1rem; }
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

/** Error screen in the same card style; status and message text are unchanged. */
function errorResponse(status: number, message: string): Response {
  const body = `  <div class="brand">ctxbase</div>
  <h1>エラーが発生しました</h1>
  <div class="alert" role="alert">${esc(message)}</div>
  <p class="footnote">内容を確認して、もう一度お試しください。</p>`;
  return new Response(pageHtml("ctxbase — エラー", body), {
    status,
    headers: { "content-type": "text/html; charset=utf-8" },
  });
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
    return errorResponse(400, "invalid authorization request");
  }
  const binding = resolveBoundAgent((k) => p.get(k), url.origin, deps);
  if (binding.error) {
    return errorResponse(400, `invalid authorization request: ${binding.error}`);
  }
  if (!binding.agent) {
    // v0.2: OAuth requires the per-agent URL. There is deliberately no
    // screen on which a human chooses which agent a client acts as — that
    // choice is where the v0.1 provenance mix-up happened.
    return errorResponse(400, UNBOUND_OAUTH_MESSAGE);
  }
  const hidden = `
  <input type="hidden" name="client_id" value="${esc(clientId)}">
  <input type="hidden" name="redirect_uri" value="${esc(redirectUri)}">
  <input type="hidden" name="state" value="${esc(state)}">
  <input type="hidden" name="code_challenge" value="${esc(challenge)}">
  <input type="hidden" name="resource" value="${esc(p.get("resource") ?? "")}">
  <input type="hidden" name="agent" value="${esc(p.get("agent") ?? "")}">`;
  // Bound by the connection URL: the agent is fixed here and shown, not chosen.
  // Owner authentication: a browser that already holds the owner session
  // (from /setup or a previous approval) skips the token field entirely —
  // the consent click remains, the typing does not.
  const sessionAuthed = await hasOwnerSession(request, deps.oauthSecret);
  const identityBlock = `<div class="notice">
<p><strong>この接続は <code>${esc(binding.agent)}</code> として記録されます。</strong></p>
<p>名乗りは接続 URL（<code>/mcp/${esc(binding.agent)}</code>）から決まります。この画面では変更できません。別の AI として接続したい場合は、その AI 用の URL から接続し直してください。</p>
<p>承認はオーナーのみが行えます。${sessionAuthed ? "このブラウザはオーナーとしてサインイン済みです。" : "オーナートークンを入力してください。"}</p>
</div>`;
  const summaryAgent = `<code>${esc(binding.agent)}</code>（接続 URL で固定）`;
  const body = `  <div class="brand">ctxbase</div>
  <h1>ctxbase への接続を承認</h1>
  <p class="lead">クライアント <code>${esc(clientId)}</code> が共有記憶に接続しようとしています。</p>
  <section class="summary" aria-label="承認の内容">
    <h2>承認の内容</h2>
    <dl>
      <div class="row"><dt>クライアント</dt><dd><code>${esc(clientId)}</code></dd></div>
      <div class="row"><dt>名乗る AI</dt><dd>${summaryAgent}</dd></div>
      <div class="row"><dt>許可する操作</dt><dd>共有記憶の読み取り・追記・検索</dd></div>
      <div class="row"><dt>承認後の戻り先</dt><dd><code>${esc(redirectUri)}</code></dd></div>
    </dl>
  </section>
  <form method="post" action="/oauth/authorize">${hidden}
${identityBlock}
${sessionAuthed
    ? `    <input type="hidden" name="owner_session" value="1">`
    : `    <label class="field"><span class="field-label">オーナートークン</span>
      <input type="password" name="owner_token" autocomplete="current-password"></label>`}
    <button type="submit">承認する</button>
  </form>
  <p class="footnote">承認すると、このクライアントは上記の AI として共有記憶を読み書きできるようになります。</p>`;
  return new Response(pageHtml("ctxbase — 接続の承認", body), {
    headers: { "content-type": "text/html; charset=utf-8" },
  });
}

export async function handleAuthorizePost(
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
  const clientId = form.get("client_id") ?? "";
  const redirectUri = form.get("redirect_uri") ?? "";
  const state = form.get("state") ?? "";
  const challenge = form.get("code_challenge") ?? "";
  const ownerToken = form.get("owner_token") ?? "";
  if (!validRedirectUri(redirectUri)) return errorResponse(400, "invalid redirect_uri");
  // Owner authentication: the session cookie (this browser typed the token
  // once before) or the token itself. The consent click is always required.
  const viaSession =
    (form.get("owner_session") ?? "") === "1" &&
    (await hasOwnerSession(request, deps.oauthSecret));
  let viaToken = false;
  if (!viaSession) {
    const hash = await sha256Hex(ownerToken);
    viaToken = constantTimeEqual(hash, deps.config.ownerTokenSha256);
    if (!viaToken) {
      return errorResponse(403, "owner authentication failed");
    }
  }
  // Re-derive the binding from the carried resource/agent fields. When the
  // request is bound, any agent_id in the form is ignored — the URL decided.
  const origin = new URL(request.url).origin;
  const binding = resolveBoundAgent(
    (k) => form.get(k),
    origin,
    deps,
  );
  if (binding.error) return errorResponse(400, binding.error);
  if (!binding.agent) return errorResponse(400, UNBOUND_OAUTH_MESSAGE);
  const agentId = binding.agent;
  const now = Math.floor(Date.now() / 1000);
  const code = await issueAuthCode(
    { sub: agentId, exp: now + 300, clientId, redirectUri, codeChallenge: challenge },
    deps.oauthSecret,
  );
  const target = new URL(redirectUri);
  target.searchParams.set("code", code);
  if (state) target.searchParams.set("state", state);
  const headers = new Headers({ location: target.toString() });
  if (viaToken) {
    // Typing the token once signs this browser in (same session as /setup),
    // so later approvals from this browser need only the consent click.
    headers.append("set-cookie", await ownerSessionSetCookie(deps.oauthSecret));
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
