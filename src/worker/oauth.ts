// OAuth 2.1 authorization-server endpoints (v0.1, stateless design).
//
// Flow: dynamic client registration -> /oauth/authorize (owner approves by
// entering the owner token and choosing which agent the client acts as) ->
// /oauth/token (authorization code + PKCE S256) -> signed access token.
//
// Codes and tokens are HMAC-signed blobs (see core/auth.ts); the server
// stores nothing. Limitations of this v0.1 design are documented in
// docs/spec.md: registrations are not persisted, there are no refresh
// tokens, and the consent screen is a minimal owner-approval form.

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

export function protectedResourceMetadata(origin: string): Record<string, unknown> {
  return {
    resource: `${origin}/mcp`,
    authorization_servers: [origin],
    scopes_supported: ["mcp"],
    bearer_methods_supported: ["header"],
  };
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
  const options = deps.config.agents
    .map((a) => `<option value="${esc(a.id)}">${esc(a.id)}</option>`)
    .join("");
  const html = `<!doctype html>
<html lang="ja"><head><meta charset="utf-8"><title>ctxbase — 接続の承認</title></head>
<body>
<h1>ctxbase への接続を承認</h1>
<p>クライアント <code>${esc(clientId)}</code> が、選んだ AI として共有記憶に接続しようとしています。</p>
<p>承認はオーナーのみが行えます。オーナートークンを入力し、このクライアントに名乗らせる AI を選んでください。</p>
<form method="post" action="/oauth/authorize">
  <input type="hidden" name="client_id" value="${esc(clientId)}">
  <input type="hidden" name="redirect_uri" value="${esc(redirectUri)}">
  <input type="hidden" name="state" value="${esc(state)}">
  <input type="hidden" name="code_challenge" value="${esc(challenge)}">
  <label>AI: <select name="agent_id">${options}</select></label><br>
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
  const agentId = String(form.get("agent_id") ?? "");
  const ownerToken = String(form.get("owner_token") ?? "");
  if (!validRedirectUri(redirectUri)) return new Response("invalid redirect_uri", { status: 400 });
  const hash = await sha256Hex(ownerToken);
  if (!constantTimeEqual(hash, deps.config.ownerTokenSha256)) {
    return new Response("owner authentication failed", { status: 403 });
  }
  if (!deps.config.agents.some((a) => a.id === agentId)) {
    return new Response("unknown agent", { status: 400 });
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
