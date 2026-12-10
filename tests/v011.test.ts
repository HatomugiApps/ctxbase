import assert from "node:assert/strict";
import { test} from "node:test";

import { InMemoryStorage, sha256Hex} from "../src/core/index.js";
import { createWorker, type WorkerHandle} from "../src/worker/index.js";

const ORIGIN = "https://ctxbase.example.test";
const OAUTH_SECRET = "test-oauth-secret";

async function makeWorker(): Promise<WorkerHandle> {
const config = {
ownerTokenSha256: await sha256Hex("owner-token"),
agents: [
{ id: "alice", tokenSha256: await sha256Hex("alice-token"), read: ["shared"], write: ["shared", "inbox"]},
{ id: "bob", tokenSha256: await sha256Hex("bob-token"), read: ["shared"], write: ["shared", "inbox"]},
],
archive: { thresholdBytes: 32768, maxEntries: 100, keepEntries: 20},
};
return createWorker({ storage: new InMemoryStorage(), config, oauthSecret: OAUTH_SECRET});
}

function mcpRequest(path: string, body: unknown, token?: string): Request {
const headers: Record<string, string> = { "content-type": "application/json"};
if (token) headers.authorization = `Bearer ${token}`;
return new Request(`${ORIGIN}${path}`, { method: "POST", headers, body: JSON.stringify(body)});
}

async function rpcAt(
worker: WorkerHandle,
path: string,
id: number,
method: string,
params: unknown,
token?: string,
) {
const res = await worker.fetch(mcpRequest(path, { jsonrpc: "2.0", id, method, params}, token));
const text = await res.text();
let json: any = null;
try {
json = JSON.parse(text);
} catch {
/* non-JSON body */
}
return { status: res.status, json, text, headers: res.headers};
}

// ---------- A. per-agent URLs ----------

test("per-agent URL: matching bearer token works", async () => {
const worker = await makeWorker();
const init = await rpcAt(worker, "/mcp/alice", 1, "initialize", { protocolVersion: "2025-03-26"}, "alice-token");
assert.equal(init.status, 200);
assert.equal(init.json.result.serverInfo.version, "0.2.0");
const rem = await rpcAt(
worker,
"/mcp/alice",
2,
"tools/call",
{ name: "remember", arguments: { section: "shared", text: "パス束縛の記憶"}},
"alice-token",
);
assert.equal(rem.json.result.isError, false);
});

test("per-agent URL: another agent's token is a loud 401 agent_mismatch", async () => {
const worker = await makeWorker();
const res = await rpcAt(worker, "/mcp/alice", 1, "initialize", {}, "bob-token");
assert.equal(res.status, 401);
assert.equal(res.json.error, "agent_mismatch");
assert.ok(res.json.message.includes('"alice"'));
assert.ok(res.json.message.includes('"bob"'));
});

test("per-agent URL: the owner token is also a mismatch (identity must be exact)", async () => {
const worker = await makeWorker();
const res = await rpcAt(worker, "/mcp/alice", 1, "initialize", {}, "owner-token");
assert.equal(res.status, 401);
assert.equal(res.json.error, "agent_mismatch");
});

test("per-agent URL: unknown agent id is 404, with or without credentials", async () => {
const worker = await makeWorker();
const withToken = await rpcAt(worker, "/mcp/carol", 1, "initialize", {}, "alice-token");
assert.equal(withToken.status, 404);
const noToken = await rpcAt(worker, "/mcp/carol", 1, "initialize", {});
assert.equal(noToken.status, 404);
});

test("per-agent URL: unauthenticated 401 points discovery at the per-agent resource metadata", async () => {
const worker = await makeWorker();
const res = await rpcAt(worker, "/mcp/alice", 1, "initialize", {});
assert.equal(res.status, 401);
assert.ok(
(res.headers.get("www-authenticate")?? "").includes(
"/.well-known/oauth-protected-resource/mcp/alice",
),
);
const meta = await worker.fetch(new Request(`${ORIGIN}/.well-known/oauth-protected-resource/mcp/alice`));
assert.equal(meta.status, 200);
assert.equal(((await meta.json()) as any).resource, `${ORIGIN}/mcp/alice`);
const meta404 = await worker.fetch(new Request(`${ORIGIN}/.well-known/oauth-protected-resource/mcp/carol`));
assert.equal(meta404.status, 404);
});

// ---------- A. OAuth binding ----------

async function pkceChallenge(verifier: string): Promise<string> {
const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier));
let s = "";
for (const b of new Uint8Array(digest)) s += String.fromCharCode(b);
return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

async function registerClient(worker: WorkerHandle, redirectUri = "https://client.example/callback"): Promise<string> {
const reg = await worker.fetch(
new Request(`${ORIGIN}/oauth/register`, {
method: "POST",
headers: { "content-type": "application/json"},
body: JSON.stringify({ redirect_uris: [redirectUri], client_name: "v011-test-client"}),
}),
);
assert.equal(reg.status, 201);
return ((await reg.json()) as { client_id: string }).client_id;
}

function authorizeUrl(clientId: string, extra: Record<string, string>): URL {
const u = new URL(`${ORIGIN}/oauth/authorize`);
u.searchParams.set("response_type", "code");
u.searchParams.set("client_id", clientId);
u.searchParams.set("redirect_uri", "https://client.example/callback");
u.searchParams.set("state", "st");
for (const [k, v] of Object.entries(extra)) u.searchParams.set(k, v);
return u;
}

async function exchangeCode(worker: WorkerHandle, clientId: string, code: string, verifier: string): Promise<string> {
const res = await worker.fetch(
new Request(`${ORIGIN}/oauth/token`, {
method: "POST",
headers: { "content-type": "application/x-www-form-urlencoded"},
body: new URLSearchParams({
grant_type: "authorization_code",
code,
redirect_uri: "https://client.example/callback",
client_id: clientId,
code_verifier: verifier,
}).toString(),
}),
);
assert.equal(res.status, 200);
return ((await res.json()) as any).access_token as string;
}

async function fetchOAuthCsrf(worker: WorkerHandle, clientId: string, challenge: string): Promise<{ token: string; cookie: string }> {
const formRes = await worker.fetch(
new Request(
authorizeUrl(clientId, {
code_challenge: challenge,
code_challenge_method: "S256",
resource: `${ORIGIN}/mcp/bob`,
}),
),
);
assert.equal(formRes.status, 200);
const html = await formRes.text();
const m = /name="csrf_token" value="([^"]+)"/.exec(html);
assert.ok(m?.[1], "expected csrf_token in OAuth form");
const cookie = (formRes.headers.get("set-cookie") ?? "").split(";")[0] as string;
return { token: m[1], cookie };
}

async function approve(worker: WorkerHandle, clientId: string, fields: Record<string, string>): Promise<string> {
const csrf = await fetchOAuthCsrf(worker, clientId, fields.code_challenge ?? "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM");
const res = await worker.fetch(
new Request(`${ORIGIN}/oauth/authorize`, {
method: "POST",
headers: {
"content-type": "application/x-www-form-urlencoded",
origin: ORIGIN,
cookie: csrf.cookie,
},
body: new URLSearchParams({ csrf_token: csrf.token, client_id: clientId, ...fields }).toString(),
redirect: "manual",
}),
);
assert.equal(res.status, 302);
const code = new URL(res.headers.get("location") as string).searchParams.get("code") as string;
assert.ok(code.length >= 43 && !code.includes("."));
return code;
}

test("OAuth bound by resource: approval screen fixes the agent (no select), token acts as that agent on /mcp/bob", async () => {
const worker = await makeWorker();
const clientId = await registerClient(worker);
const verifier = "bound-verifier-0123456789-abcdefghijklmnopqrstuvwxyz";
const challenge = await pkceChallenge(verifier);
const url = authorizeUrl(clientId, {
code_challenge: challenge,
code_challenge_method: "S256",
resource: `${ORIGIN}/mcp/bob`,
});
const form = await worker.fetch(new Request(url));
assert.equal(form.status, 200);
const html = await form.text();
assert.ok(html.includes("この接続は"));
assert.ok(html.includes("bob"));
assert.ok(html.includes("として記録されます"));
assert.ok(!html.includes("<select"));

// No agent_id in the POST: the binding alone decides the identity.
const code = await approve(worker, clientId, {
redirect_uri: "https://client.example/callback",
state: "st",
code_challenge: challenge,
resource: `${ORIGIN}/mcp/bob`,
owner_token: "owner-token",
});
const accessToken = await exchangeCode(worker, clientId, code, verifier);
// Bare /mcp refuses OAuth tokens; per-agent /mcp/bob accepts it
const bare = await rpcAt(worker, "/mcp", 0, "initialize", {}, accessToken);
assert.equal(bare.status, 401);
const rem = await rpcAt(
worker,
"/mcp/bob",
1,
"tools/call",
{ name: "remember", arguments: { section: "shared", text: "束縛フロー経由の記憶"}},
accessToken,
);
assert.equal(rem.json.result.isError, false);
const ctx = await rpcAt(worker, "/mcp", 2, "tools/call", { name: "read_context", arguments: {}}, "alice-token");
assert.ok((ctx.json.result.content[0].text as string).includes("| via: bob]"));
});

test("OAuth bound by resource: a conflicting agent_id in the form is ignored", async () => {
const worker = await makeWorker();
const clientId = await registerClient(worker);
const verifier = "conflict-verifier-0123456789-abcdefghijklmnopqrstuv";
const challenge = await pkceChallenge(verifier);
const code = await approve(worker, clientId, {
redirect_uri: "https://client.example/callback",
state: "st",
code_challenge: challenge,
resource: `${ORIGIN}/mcp/bob`,
agent_id: "alice", // tampered / stale form field: must not win over the URL binding
owner_token: "owner-token",
});
const accessToken = await exchangeCode(worker, clientId, code, verifier);
const rem = await rpcAt(
worker,
"/mcp/bob",
1,
"tools/call",
{ name: "remember", arguments: { section: "shared", text: "競合フィールドの記憶"}},
accessToken,
);
assert.equal(rem.json.result.isError, false);
const ctx = await rpcAt(worker, "/mcp", 2, "tools/call", { name: "read_context", arguments: {}}, "alice-token");
const text = ctx.json.result.content[0].text as string;
assert.ok(text.includes("競合フィールドの記憶"));
assert.ok(text.includes("| via: bob]"));
});

test("OAuth bound flow: the issued access token is refused on another agent's URL", async () => {
const worker = await makeWorker();
const clientId = await registerClient(worker);
const verifier = "pathed-verifier-0123456789-abcdefghijklmnopqrstu";
const challenge = await pkceChallenge(verifier);
const code = await approve(worker, clientId, {
redirect_uri: "https://client.example/callback",
state: "st",
code_challenge: challenge,
resource: `${ORIGIN}/mcp/bob`,
owner_token: "owner-token",
});
const accessToken = await exchangeCode(worker, clientId, code, verifier);
const wrong = await rpcAt(worker, "/mcp/alice", 1, "initialize", {}, accessToken);
assert.equal(wrong.status, 401);
assert.equal(wrong.json.error, "agent_mismatch");
const right = await rpcAt(worker, "/mcp/bob", 1, "initialize", {}, accessToken);
assert.equal(right.status, 200);
});

test("OAuth unbound: authorize without resource is rejected via error redirect for registered client (and 400 for unregistered)", async () => {
const worker = await makeWorker();
const verifier = "unbound-verifier-0123456789-abcdefghijklmnopqrstuvwxyz";
const challenge = await pkceChallenge(verifier);
// Unregistered client -> 400 without redirect
const unreg = await worker.fetch(new Request(authorizeUrl("unregistered-client", { code_challenge: challenge, code_challenge_method: "S256"})));
assert.equal(unreg.status, 400);
assert.equal(unreg.headers.get("location"), null);

// Registered client without resource (even with explicit agent=alice) -> 302 error=invalid_target + state
const clientId = await registerClient(worker);
const url = authorizeUrl(clientId, { code_challenge: challenge, code_challenge_method: "S256", agent: "alice"});
const form = await worker.fetch(new Request(url));
assert.equal(form.status, 302);
const loc = new URL(form.headers.get("location") as string);
assert.equal(loc.searchParams.get("error"), "invalid_target");
assert.equal(loc.searchParams.get("state"), "st");

const csrf = await fetchOAuthCsrf(worker, clientId, challenge);
const res = await worker.fetch(
new Request(`${ORIGIN}/oauth/authorize`, {
method: "POST",
headers: {
"content-type": "application/x-www-form-urlencoded",
origin: ORIGIN,
cookie: csrf.cookie,
},
body: new URLSearchParams({
csrf_token: csrf.token,
client_id: clientId,
redirect_uri: "https://client.example/callback",
state: "st",
code_challenge: challenge,
agent_id: "alice",
owner_token: "owner-token",
}).toString(),
redirect: "manual",
}),
);
assert.equal(res.status, 302);
const postLoc = new URL(res.headers.get("location") as string);
assert.equal(postLoc.searchParams.get("error"), "invalid_target");
assert.equal(postLoc.searchParams.get("state"), "st");
});

test("OAuth authorize: resource naming an unknown agent is rejected with invalid_target without leaking existence", async () => {
const worker = await makeWorker();
const clientId = await registerClient(worker);
const challenge = await pkceChallenge("some-verifier-0123456789-abcdefghijklmnop");
const url = authorizeUrl(clientId, {
code_challenge: challenge,
code_challenge_method: "S256",
resource: `${ORIGIN}/mcp/carol`,
});
const form = await worker.fetch(new Request(url));
assert.equal(form.status, 302);
const loc = new URL(form.headers.get("location") as string);
assert.equal(loc.searchParams.get("error"), "invalid_target");
assert.equal(loc.searchParams.get("state"), "st");
assert.ok(!(loc.searchParams.get("error_description") ?? "").includes("carol"));
});

// ---------- C. identity declaration ----------

test("identity declaration: initialize instructions state the caller's own via", async () => {
const worker = await makeWorker();
const asAlice = await rpcAt(worker, "/mcp", 1, "initialize", { protocolVersion: "2025-03-26"}, "alice-token");
assert.ok((asAlice.json.result.instructions as string).includes("via: alice として接続しています"));
const asBob = await rpcAt(worker, "/mcp", 1, "initialize", { protocolVersion: "2025-03-26"}, "bob-token");
const bobInstructions = asBob.json.result.instructions as string;
assert.ok(bobInstructions.includes("via: bob として接続しています"));
assert.ok(!bobInstructions.includes("via: alice として接続しています"));
});

test("identity declaration: read_context opens with the caller's declaration, before the rules", async () => {
const worker = await makeWorker();
const ctx = await rpcAt(worker, "/mcp", 1, "tools/call", { name: "read_context", arguments: {}}, "bob-token");
const text = ctx.json.result.content[0].text as string;
assert.ok(text.startsWith(""));
assert.ok(text.includes("via: bob として接続しています"));
assert.ok(text.indexOf("接続中の身元") < text.indexOf("運用ルール"));
});

// ---------- /setup ----------

test("/setup: 401 without the owner token (unlock screen as body), 200 with it", async () => {
const worker = await makeWorker();
const noToken = await worker.fetch(new Request(`${ORIGIN}/setup`));
assert.equal(noToken.status, 401);
const lockedHtml = await noToken.text();
assert.ok(lockedHtml.includes("ctxbase セットアップ"));
assert.ok(lockedHtml.includes("オーナートークン"));
const agentToken = await worker.fetch(
new Request(`${ORIGIN}/setup`, { headers: { authorization: "Bearer alice-token"}}),
);
assert.equal(agentToken.status, 401);
const owner = await worker.fetch(
new Request(`${ORIGIN}/setup`, { headers: { authorization: "Bearer owner-token"}}),
);
assert.equal(owner.status, 200);
assert.ok((await owner.text()).includes("/setup/status"));
});

test("/setup/status: owner-only JSON with per-agent connection state", async () => {
const worker = await makeWorker();
const noToken = await worker.fetch(new Request(`${ORIGIN}/setup/status`));
assert.equal(noToken.status, 401);
const agentToken = await worker.fetch(
new Request(`${ORIGIN}/setup/status`, { headers: { authorization: "Bearer alice-token"}}),
);
assert.equal(agentToken.status, 401);

await rpcAt(
worker,
"/mcp",
1,
"tools/call",
{ name: "remember", arguments: { section: "shared", text: "状態確認用の記憶です"}},
"alice-token",
);
const res = await worker.fetch(
new Request(`${ORIGIN}/setup/status`, { headers: { authorization: "Bearer owner-token"}}),
);
assert.equal(res.status, 200);
const json = (await res.json()) as any;
assert.equal(json.version, "0.2.0");
const alice = json.agents.find((a: any) => a.id === "alice");
const bob = json.agents.find((a: any) => a.id === "bob");
assert.equal(alice.sharedRecorded, true);
assert.ok(typeof alice.sharedLastAt === "string");
assert.equal(alice.bearerConfigured, true);
assert.equal(bob.sharedRecorded, false);
assert.equal(bob.sharedLastAt, null);
assert.equal(json.recentShared.length, 1);
assert.equal(json.recentShared[0].via, "alice");
assert.ok(json.recentShared[0].excerpt.includes("状態確認用の記憶です"));
});
