// OAuth 2.1 authorization-server endpoints (v0.1, stateless design).
//
// Flow: dynamic client registration -> /oauth/authorize (owner approves by
// entering the owner token and choosing which agent the client acts as) ->
// /oauth/token (authorization code + PKCE S256) -> signed access token.
//
// Codes and tokens are HMAC-signed blobs (see core/auth.ts); the server
// stores nothing. Limitations of this design are documented in docs/spec.md:
// registrations are not persisted, and there are no refresh tokens.
//
// v0.1.1: when the client connected through a per-agent endpoint
// (/mcp/<agent-id>), the authorization request's `resource` parameter binds
// the issued token to that agent — the approval screen shows the identity
// as fixed instead of offering a choice (see resolveBoundAgent).

import {
  constantTimeEqual,
  issueAccessToken,
  issueAuthCode,
  randomToken,
  readAuthCode,
  sha256Hex,
  verifyPkce,
} from "../core/index.js";
import type { WorkerDeps } from "./config.js";

function esc(s: string): string {
  return s
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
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
    grant_types_supported: ["authorization_code"],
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

export async function handleRegister(request: Request): Promise<Response> {
  let body: Record<string, unknown> = {};
  try {
    body = (await request.json()) as Record<string, unknown>;
  } catch {
    return Response.json({ error: "invalid_request" }, { status: 400 });
  }
  const redirectUris = Array.isArray(body.redirect_uris) ? (body.redirect_uris as string[]) : [];
  return Response.json(
    {
      client_id: `ctxbase-${randomToken(12)}`,
      client_id_issued_at: Math.floor(Date.now() / 1000),
      redirect_uris: redirectUris,
      grant_types: ["authorization_code"],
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
    return new Response("invalid authorization request", { status: 400 });
  }
  const binding = resolveBoundAgent((k) => p.get(k), url.origin, deps);
  if (binding.error) {
    return new Response(`invalid authorization request: ${binding.error}`, { status: 400 });
  }
  const hidden = `
  <input type="hidden" name="client_id" value="${esc(clientId)}">
  <input type="hidden" name="redirect_uri" value="${esc(redirectUri)}">
  <input type="hidden" name="state" value="${esc(state)}">
  <input type="hidden" name="code_challenge" value="${esc(challenge)}">
  <input type="hidden" name="resource" value="${esc(p.get("resource") ?? "")}">
  <input type="hidden" name="agent" value="${esc(p.get("agent") ?? "")}">`;
  let identityBlock: string;
  if (binding.agent) {
    // Bound by the connection URL: the agent is fixed here and shown, not chosen.
    identityBlock = `
<p><strong>この接続は <code>${esc(binding.agent)}</code> として記録されます。</strong></p>
<p>名乗りは接続 URL（<code>/mcp/${esc(binding.agent)}</code>）から決まります。この画面では変更できません。別の AI として接続したい場合は、その AI 用の URL から接続し直してください。</p>
<p>承認はオーナーのみが行えます。オーナートークンを入力してください。</p>`;
  } else {
    // Unbound (plain /mcp): the owner picks the agent, but nothing is
    // preselected — submitting without an explicit choice is rejected.
    const options = deps.config.agents
      .map((a) => `<option value="${esc(a.id)}">${esc(a.id)}</option>`)
      .join("");
    identityBlock = `
<p>承認はオーナーのみが行えます。オーナートークンを入力し、このクライアントに名乗らせる AI を選んでください。</p>
  <label>AI: <select name="agent_id" required><option value="" disabled selected>選択してください</option>${options}</select></label><br>`;
  }
  const html = `<!doctype html>
<html lang="ja"><head><meta charset="utf-8"><title>ctxbase — 接続の承認</title></head>
<body>
<h1>ctxbase への接続を承認</h1>
<p>クライアント <code>${esc(clientId)}</code> が共有記憶に接続しようとしています。</p>
<form method="post" action="/oauth/authorize">${hidden}
${identityBlock}
  <label>オーナートークン: <input type="password" name="owner_token" autocomplete="off"></label><br>
  <button type="submit">承認する</button>
</form>
</body></html>`;
  return new Response(html, { headers: { "content-type": "text/html; charset=utf-8" } });
}

export async function handleAuthorizePost(request: Request, deps: WorkerDeps): Promise<Response> {
  const form = await request.formData();
  const clientId = String(form.get("client_id") ?? "");
  const redirectUri = String(form.get("redirect_uri") ?? "");
  const state = String(form.get("state") ?? "");
  const challenge = String(form.get("code_challenge") ?? "");
  const ownerToken = String(form.get("owner_token") ?? "");
  if (!validRedirectUri(redirectUri)) return new Response("invalid redirect_uri", { status: 400 });
  const hash = await sha256Hex(ownerToken);
  if (!constantTimeEqual(hash, deps.config.ownerTokenSha256)) {
    return new Response("owner authentication failed", { status: 403 });
  }
  // Re-derive the binding from the carried resource/agent fields. When the
  // request is bound, any agent_id in the form is ignored — the URL decided.
  const origin = new URL(request.url).origin;
  const binding = resolveBoundAgent(
    (k) => {
      const v = form.get(k);
      return v === null ? null : String(v);
    },
    origin,
    deps,
  );
  if (binding.error) return new Response(binding.error, { status: 400 });
  let agentId: string;
  if (binding.agent) {
    agentId = binding.agent;
  } else {
    agentId = String(form.get("agent_id") ?? "");
    if (!agentId) {
      return new Response(
        "agent が選択されていません。承認画面で、このクライアントに名乗らせる AI を選んでください。",
        { status: 400 },
      );
    }
    if (!deps.config.agents.some((a) => a.id === agentId)) {
      return new Response("unknown agent", { status: 400 });
    }
  }
  const now = Math.floor(Date.now() / 1000);
  const code = await issueAuthCode(
    { sub: agentId, exp: now + 300, clientId, redirectUri, codeChallenge: challenge },
    deps.oauthSecret,
  );
  const target = new URL(redirectUri);
  target.searchParams.set("code", code);
  if (state) target.searchParams.set("state", state);
  return Response.redirect(target.toString(), 302);
}

export async function handleToken(request: Request, deps: WorkerDeps): Promise<Response> {
  const form = await request.formData();
  if (String(form.get("grant_type") ?? "") !== "authorization_code") {
    return Response.json({ error: "unsupported_grant_type" }, { status: 400 });
  }
  const code = String(form.get("code") ?? "");
  const redirectUri = String(form.get("redirect_uri") ?? "");
  const clientId = String(form.get("client_id") ?? "");
  const verifier = String(form.get("code_verifier") ?? "");
  const now = Math.floor(Date.now() / 1000);
  const payload = await readAuthCode(code, deps.oauthSecret, now);
  if (!payload) return Response.json({ error: "invalid_grant" }, { status: 400 });
  if (payload.redirectUri !== redirectUri || payload.clientId !== clientId) {
    return Response.json({ error: "invalid_grant" }, { status: 400 });
  }
  if (!(await verifyPkce(verifier, payload.codeChallenge))) {
    return Response.json({ error: "invalid_grant" }, { status: 400 });
  }
  const accessToken = await issueAccessToken(payload.sub, deps.oauthSecret, now);
  return Response.json({
    access_token: accessToken,
    token_type: "Bearer",
    expires_in: 3600,
    scope: "mcp",
  });
}
