import assert from "node:assert/strict";
import { test } from "node:test";

import { InMemoryStorage, sha256Hex } from "../src/core/index.js";
import { createWorker, type WorkerHandle } from "../src/worker/index.js";

const ORIGIN = "https://ctxbase.example.test";
const OAUTH_SECRET = "test-oauth-secret";

async function makeWorker(): Promise<WorkerHandle> {
  const config = {
    ownerTokenSha256: await sha256Hex("owner-token"),
    agents: [
      { id: "alice", tokenSha256: await sha256Hex("alice-token"), read: ["shared"], write: ["shared", "inbox"] },
      { id: "bob", tokenSha256: await sha256Hex("bob-token"), read: ["shared"], write: ["shared", "inbox"] },
    ],
    archive: { thresholdBytes: 32768, maxEntries: 100, keepEntries: 20 },
  };
  return createWorker({ storage: new InMemoryStorage(), config, oauthSecret: OAUTH_SECRET });
}

function mcpRequest(body: unknown, token?: string): Request {
  const headers: Record<string, string> = { "content-type": "application/json" };
  if (token) headers.authorization = `Bearer ${token}`;
  return new Request(`${ORIGIN}/mcp`, { method: "POST", headers, body: JSON.stringify(body) });
}

async function rpc(worker: WorkerHandle, id: number, method: string, params: unknown, token = "alice-token") {
  const res = await worker.fetch(mcpRequest({ jsonrpc: "2.0", id, method, params }, token));
  return { status: res.status, json: (await res.json()) as any };
}

test("unauthenticated MCP access is 401 with discovery header", async () => {
  const worker = await makeWorker();
  const res = await worker.fetch(mcpRequest({ jsonrpc: "2.0", id: 1, method: "initialize", params: {} }));
  assert.equal(res.status, 401);
  assert.ok((res.headers.get("www-authenticate") ?? "").includes("oauth-protected-resource"));
});

test("initialize and tools/list expose exactly the three tools", async () => {
  const worker = await makeWorker();
  const init = await rpc(worker, 1, "initialize", { protocolVersion: "2025-03-26" });
  assert.equal(init.json.result.serverInfo.name, "ctxbase");
  const list = await rpc(worker, 2, "tools/list", {});
  assert.deepEqual(list.json.result.tools.map((t: any) => t.name), ["read_context", "remember", "search"]);
});

test("remember -> read_context round trip over MCP; spoofed author fields are ignored", async () => {
  const worker = await makeWorker();
  const rem = await rpc(worker, 1, "tools/call", {
    name: "remember",
    arguments: { section: "shared", text: "MCP経由の記憶", via: "bob", author: "bob" },
  });
  assert.equal(rem.json.result.isError, false);
  const ctx = await rpc(worker, 2, "tools/call", { name: "read_context", arguments: {} }, "bob-token");
  const text = ctx.json.result.content[0].text as string;
  assert.ok(text.includes("MCP経由の記憶"));
  // The entry itself is stamped with alice's provenance (entry lines use the
  // "[... | via: <id>]" format). Note the response also carries bob's own
  // identity declaration ("via: bob として接続しています", v0.1.1 feature C),
  // so the spoofing check is scoped to entry provenance lines.
  assert.ok(text.includes("| via: alice]"));
  assert.ok(!text.includes("| via: bob]"));
});

test("permission and blocklist errors come back as tool errors", async () => {
  const worker = await makeWorker();
  const denied = await rpc(worker, 1, "tools/call", {
    name: "remember",
    arguments: { section: "restricted", text: "x" },
  });
  assert.equal(denied.json.result.isError, true);
  const blocked = await rpc(worker, 2, "tools/call", {
    name: "remember",
    arguments: { section: "shared", text: "key: sk-proj-abcdefghijklmnopqrstuvwxyz0123456789" },
  });
  assert.equal(blocked.json.result.isError, true);
  assert.ok((blocked.json.result.content[0].text as string).includes("共有禁止情報"));
});

test("/export is owner-token only", async () => {
  const worker = await makeWorker();
  await rpc(worker, 1, "tools/call", { name: "remember", arguments: { section: "shared", text: "書き出し対象" } });
  const asAgent = await worker.fetch(
    new Request(`${ORIGIN}/export`, { headers: { authorization: "Bearer alice-token" } }),
  );
  assert.equal(asAgent.status, 403);
  const asOwner = await worker.fetch(
    new Request(`${ORIGIN}/export`, { headers: { authorization: "Bearer owner-token" } }),
  );
  assert.equal(asOwner.status, 200);
  const json = (await asOwner.json()) as any;
  assert.ok("spaces/shared.md" in json.files);
});

test("discovery metadata endpoints respond", async () => {
  const worker = await makeWorker();
  const asRes = await worker.fetch(new Request(`${ORIGIN}/.well-known/oauth-authorization-server`));
  assert.equal(asRes.status, 200);
  const asJson = (await asRes.json()) as any;
  assert.equal(asJson.token_endpoint, `${ORIGIN}/oauth/token`);
  const prRes = await worker.fetch(new Request(`${ORIGIN}/.well-known/oauth-protected-resource`));
  assert.equal(prRes.status, 200);
});

async function pkceChallenge(verifier: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier));
  let s = "";
  for (const b of new Uint8Array(digest)) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

test("OAuth flow: register -> owner-approved authorize -> token (PKCE) -> MCP call", async () => {
  const worker = await makeWorker();
  const reg = await worker.fetch(
    new Request(`${ORIGIN}/oauth/register`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ redirect_uris: ["https://client.example/callback"], client_name: "test" }),
    }),
  );
  assert.equal(reg.status, 201);
  const { client_id } = (await reg.json()) as any;

  const verifier = "smoke-verifier-0123456789-abcdefghijklmnopqrstuvwxyz";
  const challenge = await pkceChallenge(verifier);
  const authUrl = new URL(`${ORIGIN}/oauth/authorize`);
  authUrl.searchParams.set("response_type", "code");
  authUrl.searchParams.set("client_id", client_id);
  authUrl.searchParams.set("redirect_uri", "https://client.example/callback");
  authUrl.searchParams.set("state", "st1");
  authUrl.searchParams.set("code_challenge", challenge);
  authUrl.searchParams.set("code_challenge_method", "S256");
  // v0.2: OAuth is only available through the per-agent URL (resource binding).
  authUrl.searchParams.set("resource", `${ORIGIN}/mcp/bob`);
  const form = await worker.fetch(new Request(authUrl));
  assert.equal(form.status, 200);
  const formHtml = await form.text();
  assert.ok(formHtml.includes("bob"));
  const csrfMatch = /name="csrf_token" value="([^"]+)"/.exec(formHtml);
  assert.ok(csrfMatch?.[1]);
  const oauthCsrfCookie = (form.headers.get("set-cookie") ?? "").split(";")[0] as string;

  const approveBody = new URLSearchParams({
    csrf_token: csrfMatch[1],
    client_id,
    redirect_uri: "https://client.example/callback",
    state: "st1",
    code_challenge: challenge,
    resource: `${ORIGIN}/mcp/bob`,
    owner_token: "owner-token",
  });
  const approve = await worker.fetch(
    new Request(`${ORIGIN}/oauth/authorize`, {
      method: "POST",
      headers: {
        "content-type": "application/x-www-form-urlencoded",
        origin: ORIGIN,
        cookie: oauthCsrfCookie,
      },
      body: approveBody.toString(),
      redirect: "manual",
    }),
  );
  assert.equal(approve.status, 302);
  const location = new URL(approve.headers.get("location") as string);
  const code = location.searchParams.get("code") as string;
  assert.ok(code.length >= 43 && !code.includes("."));

  const tokenRes = await worker.fetch(
    new Request(`${ORIGIN}/oauth/token`, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        grant_type: "authorization_code",
        code,
        redirect_uri: "https://client.example/callback",
        client_id,
        code_verifier: verifier,
      }).toString(),
    }),
  );
  assert.equal(tokenRes.status, 200);
  const { access_token } = (await tokenRes.json()) as any;
  assert.ok(access_token.startsWith("ctxa2."));

  // Bare /mcp refuses OAuth access tokens (Bearer compatibility only); per-agent /mcp/bob accepts it
  const bareRes = await rpc(worker, 0, "initialize", {}, access_token);
  assert.equal(bareRes.status, 401);

  const remRes = await worker.fetch(
    new Request(`${ORIGIN}/mcp/bob`, {
      method: "POST",
      headers: { "content-type": "application/json", authorization: `Bearer ${access_token}` },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 1,
        method: "tools/call",
        params: { name: "remember", arguments: { section: "shared", text: "OAuth経由の記憶" } },
      }),
    }),
  );
  assert.equal(remRes.status, 200);
  const rem = (await remRes.json()) as any;
  assert.equal(rem.result.isError, false);
  const ctx = await rpc(worker, 2, "tools/call", { name: "read_context", arguments: {} }, "alice-token");
  assert.ok((ctx.json.result.content[0].text as string).includes("via: bob"));

  // Code replay (even with wrong verifier) is rejected as invalid_grant
  const bad = await worker.fetch(
    new Request(`${ORIGIN}/oauth/token`, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        grant_type: "authorization_code",
        code,
        redirect_uri: "https://client.example/callback",
        client_id,
        code_verifier: "wrong-verifier",
      }).toString(),
    }),
  );
  assert.equal(bad.status, 400);
});
