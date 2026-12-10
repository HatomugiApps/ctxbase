import assert from "node:assert/strict";
import { test } from "node:test";

import {
  ACCESS_TOKEN_TTL_SECONDS,
  InMemoryStorage,
  REFRESH_TOKEN_TTL_SECONDS,
  SYSTEM_OAUTH_CLIENTS_PREFIX,
  SYSTEM_OAUTH_CODES_PREFIX,
  issueAccessToken,
  oauthClientKey,
  oauthCodeKey,
  readAccessTokenPayload,
  readRefreshTokenPayload,
  sha256Hex,
  type CtxbaseConfig,
  type SystemConfigV2,
} from "../src/core/index.js";
import { StaticConfigProvider } from "../src/worker/config.js";
import { createWorker, type WorkerHandle } from "../src/worker/index.js";
import {
  OAUTH_MAX_APPROVED_CLIENTS,
  OAUTH_MAX_UNAPPROVED_CLIENTS,
  OAuthStore,
  validateClientRegistration,
  validateOAuthResource,
  validateOAuthScope,
  validateOAuthState,
  validateRedirectUri,
} from "../src/worker/oauth-store.js";

const ORIGIN = "https://ctxbase.example.test";
const OTHER_ORIGIN = "https://other.example.test";
const OAUTH_SECRET = "oauth-h-test-secret-0123456789abcdef";
const OWNER_TOKEN = "owner-oauth-token";

async function pkceChallenge(verifier: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier));
  let s = "";
  for (const b of new Uint8Array(digest)) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

async function baseConfig(): Promise<CtxbaseConfig> {
  return {
    ownerTokenSha256: await sha256Hex(OWNER_TOKEN),
    agents: [
      {
        id: "alice",
        tokenSha256: await sha256Hex("alice-bearer-token"),
        read: ["shared", "secret-alice"],
        write: ["shared", "inbox"],
      },
      {
        id: "bob",
        read: ["shared", "secret-bob"],
        write: ["shared", "inbox"],
      },
    ],
    archive: { thresholdBytes: 32768, maxEntries: 100, keepEntries: 20 },
  };
}

async function registerClient(
  worker: WorkerHandle,
  payload: Record<string, unknown> = {
    redirect_uris: ["https://client.example/callback"],
    client_name: "My Test App",
  },
  origin = ORIGIN,
) {
  const res = await worker.fetch(
    new Request(`${origin}/oauth/register`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(payload),
    }),
  );
  return { status: res.status, json: (await res.json()) as Record<string, any> };
}

async function authorizeAndApprove(
  worker: WorkerHandle,
  opts: {
    clientId: string;
    redirectUri: string;
    agentId: string;
    verifier: string;
    state?: string;
    scope?: string;
    origin?: string;
    decision?: "approve" | "deny";
  },
) {
  const origin = opts.origin ?? ORIGIN;
  const challenge = await pkceChallenge(opts.verifier);
  const state = opts.state ?? "st-12345";
  const params = new URLSearchParams({
    response_type: "code",
    client_id: opts.clientId,
    redirect_uri: opts.redirectUri,
    state,
    code_challenge: challenge,
    code_challenge_method: "S256",
    resource: `${origin}/mcp/${opts.agentId}`,
  });
  if (opts.scope !== undefined) params.set("scope", opts.scope);

  const getRes = await worker.fetch(new Request(`${origin}/oauth/authorize?${params.toString()}`));
  assert.equal(getRes.status, 200);
  const html = await getRes.text();
  const csrfToken = /name="csrf_token" value="([^"]+)"/.exec(html)?.[1] as string;
  assert.ok(csrfToken, "consent screen must include csrf_token");
  const csrfCookie = (getRes.headers.get("set-cookie") ?? "").split(";")[0] as string;

  const form = new URLSearchParams({
    csrf_token: csrfToken,
    response_type: "code",
    client_id: opts.clientId,
    redirect_uri: opts.redirectUri,
    state,
    code_challenge: challenge,
    code_challenge_method: "S256",
    scope: opts.scope ?? "mcp",
    resource: `${origin}/mcp/${opts.agentId}`,
    owner_token: OWNER_TOKEN,
    decision: opts.decision ?? "approve",
  });
  const postRes = await worker.fetch(
    new Request(`${origin}/oauth/authorize`, {
      method: "POST",
      headers: {
        "content-type": "application/x-www-form-urlencoded",
        origin,
        cookie: csrfCookie,
      },
      body: form.toString(),
      redirect: "manual",
    }),
  );
  return { getHtml: html, postRes, challenge };
}

async function exchangeToken(worker: WorkerHandle, fields: Record<string, string>, origin = ORIGIN) {
  const res = await worker.fetch(
    new Request(`${origin}/oauth/token`, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams(fields).toString(),
    }),
  );
  return { status: res.status, json: (await res.json()) as Record<string, any> };
}

// ============================================================================
// 1. Unit tests: redirect_uri, registration metadata, resource, scope, state
// ============================================================================

test("unit: validateRedirectUri enforces HTTPS or localhost/127.0.0.1 HTTP and rejects fragment, userinfo, relative URLs", () => {
  // Valid
  for (const okUri of [
    "https://client.example/callback",
    "https://client.example:8443/oauth/cb?existing=1",
    "http://localhost/cb",
    "http://localhost:3000/callback",
    "http://127.0.0.1/cb",
    "http://127.0.0.1:49152/oauth/callback",
  ]) {
    assert.equal(validateRedirectUri(okUri).ok, true, `expected valid: ${okUri}`);
  }

  // Rejected
  for (const badUri of [
    "",
    "/callback",
    "callback",
    "//client.example/callback",
    "http://client.example/callback",
    "http://0.0.0.0:3000/callback",
    "http://localhost.evil.example/callback",
    "https://client.example/callback#frag",
    "https://client.example/callback#",
    "https://user:pass@client.example/callback",
    "https://user@client.example/callback",
    "https://@client.example/callback",
    "myapp://callback",
    "javascript:alert(1)",
    "data:text/html,hi",
    " https://client.example/callback",
    "https://client.example/callback\n",
  ]) {
    assert.equal(validateRedirectUri(badUri).ok, false, `expected invalid: ${badUri}`);
  }
});

test("unit: validateClientRegistration enforces redirect count (1..10), grant_types, response_types, auth_method, client_name", () => {
  // Minimal valid registration
  const min = validateClientRegistration({ redirect_uris: ["https://client.example/cb"] });
  assert.equal(min.ok, true);

  // 10 redirect URIs allowed, 0 or 11 rejected
  const ten = validateClientRegistration({
    redirect_uris: Array.from({ length: 10 }, (_, i) => `https://client.example/cb/${i}`),
  });
  assert.equal(ten.ok, true);
  assert.equal(validateClientRegistration({ redirect_uris: [] }).ok, false);
  assert.equal(
    validateClientRegistration({
      redirect_uris: Array.from({ length: 11 }, (_, i) => `https://client.example/cb/${i}`),
    }).ok,
    false,
  );

  // grant_types
  assert.equal(
    validateClientRegistration({
      redirect_uris: ["https://client.example/cb"],
      grant_types: ["authorization_code"],
    }).ok,
    true,
  );
  assert.equal(
    validateClientRegistration({
      redirect_uris: ["https://client.example/cb"],
      grant_types: ["client_credentials"],
    }).ok,
    false,
  );
  assert.equal(
    validateClientRegistration({
      redirect_uris: ["https://client.example/cb"],
      grant_types: ["refresh_token"],
    }).ok,
    false,
  );

  // response_types
  assert.equal(
    validateClientRegistration({
      redirect_uris: ["https://client.example/cb"],
      response_types: ["token"],
    }).ok,
    false,
  );

  // token_endpoint_auth_method
  assert.equal(
    validateClientRegistration({
      redirect_uris: ["https://client.example/cb"],
      token_endpoint_auth_method: "client_secret_basic",
    }).ok,
    false,
  );

  // client_name: optional, <= 100 chars, no control chars
  const max100 = validateClientRegistration({
    redirect_uris: ["https://client.example/cb"],
    client_name: "a".repeat(100),
  });
  assert.equal(max100.ok, true);
  const over100 = validateClientRegistration({
    redirect_uris: ["https://client.example/cb"],
    client_name: "a".repeat(101),
  });
  assert.equal(over100.ok, false);
  const ctrlName = validateClientRegistration({
    redirect_uris: ["https://client.example/cb"],
    client_name: "bad\nname",
  });
  assert.equal(ctrlName.ok, false);
});

test("unit: validateOAuthResource, validateOAuthScope, and validateOAuthState enforce exact rules", () => {
  const known = ["alice", "bob"];
  const ok = validateOAuthResource(`${ORIGIN}/mcp/bob`, ORIGIN, known);
  assert.equal(ok.ok, true);
  if (ok.ok) {
    assert.equal(ok.agentId, "bob");
    assert.equal(ok.resource, `${ORIGIN}/mcp/bob`);
  }

  for (const bad of [
    null,
    "",
    `${ORIGIN}/mcp`,
    `${ORIGIN}/mcp/`,
    `${ORIGIN}/mcp/bob/`,
    `${ORIGIN}/mcp/bob?x=1`,
    `${ORIGIN}/mcp/bob#frag`,
    `${OTHER_ORIGIN}/mcp/bob`,
    `${ORIGIN}/mcp/unknown`,
    `https://user@ctxbase.example.test/mcp/bob`,
  ]) {
    assert.equal(validateOAuthResource(bad, ORIGIN, known).ok, false, `expected invalid resource: ${String(bad)}`);
  }

  // Scope
  assert.deepEqual(validateOAuthScope(null), { ok: true, scope: "mcp" });
  assert.deepEqual(validateOAuthScope(""), { ok: true, scope: "mcp" });
  assert.deepEqual(validateOAuthScope("mcp"), { ok: true, scope: "mcp" });
  assert.equal(validateOAuthScope("admin").ok, false);
  assert.equal(validateOAuthScope("mcp admin").ok, false);

  // State
  assert.equal(validateOAuthState("abc-123_XYZ").ok, true);
  assert.equal(validateOAuthState(null).ok, false);
  assert.equal(validateOAuthState("").ok, false);
  assert.equal(validateOAuthState("a".repeat(513)).ok, false);
  assert.equal(validateOAuthState("bad\nstate").ok, false);
});

// ============================================================================
// 2. Client persistence, unapproved 30m TTL, caps & 200+ DCR eviction resilience
// ============================================================================

test("unauthenticated flood of 220 dynamic registrations evicts only oldest unapproved clients, preserves approved clients, allows owner connection, and shows counts in diagnostics", async () => {
  let nowMs = Date.parse("2026-12-10T00:00:00.000Z");
  const storage = new InMemoryStorage();
  const oauthStore = new OAuthStore(storage, { now: () => nowMs });
  const worker = createWorker({
    storage,
    config: await baseConfig(),
    oauthSecret: OAUTH_SECRET,
    oauthStore,
    now: () => nowMs,
  });

  // 1. Register and approve 5 legitimate clients first
  const approvedIds: string[] = [];
  for (let i = 0; i < 5; i++) {
    nowMs += 1000;
    const reg = await registerClient(worker, {
      redirect_uris: [`https://approved-${i}.example/cb`],
      client_name: `Approved App ${i}`,
    });
    assert.equal(reg.status, 201);
    const clientId = reg.json.client_id as string;
    const { postRes } = await authorizeAndApprove(worker, {
      clientId,
      redirectUri: `https://approved-${i}.example/cb`,
      agentId: "bob",
      verifier: `approved-verifier-${i}-0123456789-abcdefghijklmnopqrstuvwxyz`,
    });
    assert.equal(postRes.status, 302);
    approvedIds.push(clientId);
  }

  // 2. Flood with 220 unauthenticated registrations (simulating unauth DCR abuse)
  const floodedIds: string[] = [];
  for (let i = 0; i < 220; i++) {
    nowMs += 100; // monotonically increasing timestamps
    const reg = await registerClient(worker, {
      redirect_uris: [`https://flood-${i}.example/cb`],
      client_name: `Flood ${i}`,
    });
    assert.equal(reg.status, 201);
    floodedIds.push(reg.json.client_id as string);
  }

  // Active unapproved clients capped at 50; oldest flooded ones evicted; newest 50 remain
  const diagRes = await worker.fetch(
    new Request(`${ORIGIN}/setup/diagnostics`, {
      headers: { authorization: `Bearer ${OWNER_TOKEN}` },
    }),
  );
  assert.equal(diagRes.status, 200);
  const diag = (await diagRes.json()) as {
    oauth: {
      approvedClientCount: number;
      unapprovedClientCount: number;
      limits: { maxApprovedClients: number; maxUnapprovedClients: number };
    };
  };
  assert.equal(diag.oauth.approvedClientCount, 5);
  assert.equal(diag.oauth.unapprovedClientCount, OAUTH_MAX_UNAPPROVED_CLIENTS);
  assert.equal(diag.oauth.limits.maxApprovedClients, OAUTH_MAX_APPROVED_CLIENTS);
  assert.equal(diag.oauth.limits.maxUnapprovedClients, OAUTH_MAX_UNAPPROVED_CLIENTS);

  // Oldest flooded client was evicted, newest flooded client is still active
  assert.equal(await oauthStore.getActiveClient(floodedIds[0]!), null);
  assert.ok(await oauthStore.getActiveClient(floodedIds[floodedIds.length - 1]!));

  // ALL 5 approved clients survived untouched
  for (const id of approvedIds) {
    const rec = await oauthStore.getActiveClient(id);
    assert.ok(rec && rec.approved === true, `approved client ${id} must never be evicted`);
  }

  // 3. Owner can STILL connect a brand-new client immediately after the flood!
  nowMs += 1000;
  const freshReg = await registerClient(worker, {
    redirect_uris: ["https://owner-new-app.example/cb"],
    client_name: "Owner New App",
  });
  assert.equal(freshReg.status, 201);
  const freshVerifier = "owner-new-verifier-0123456789-abcdefghijklmnopqrstuvwxyz";
  const { postRes: freshApprove } = await authorizeAndApprove(worker, {
    clientId: freshReg.json.client_id,
    redirectUri: "https://owner-new-app.example/cb",
    agentId: "bob",
    verifier: freshVerifier,
  });
  assert.equal(freshApprove.status, 302);
  const freshCode = new URL(freshApprove.headers.get("location")!).searchParams.get("code")!;
  const freshTok = await exchangeToken(worker, {
    grant_type: "authorization_code",
    code: freshCode,
    redirect_uri: "https://owner-new-app.example/cb",
    client_id: freshReg.json.client_id,
    code_verifier: freshVerifier,
  });
  assert.equal(freshTok.status, 200);
  assert.ok(String(freshTok.json.access_token).startsWith("ctxa2."));
});

test("unapproved client expires after 30 minutes TTL; approved client cap (100) blocks #101 while allowing re-auth of existing approved client", async () => {
  let nowMs = Date.parse("2026-12-10T01:00:00.000Z");
  const storage = new InMemoryStorage();
  const oauthStore = new OAuthStore(storage, { now: () => nowMs });
  const worker = createWorker({
    storage,
    config: await baseConfig(),
    oauthSecret: OAUTH_SECRET,
    oauthStore,
    now: () => nowMs,
  });

  // Unapproved client expires after 30m + 1s
  const reg = await registerClient(worker);
  assert.equal(reg.status, 201);
  const tempClientId = reg.json.client_id as string;
  assert.ok(await oauthStore.getActiveClient(tempClientId, nowMs + 30 * 60 * 1000));
  assert.equal(await oauthStore.getActiveClient(tempClientId, nowMs + 30 * 60 * 1000 + 1000), null);

  nowMs += 30 * 60 * 1000 + 1000;
  const expiredAuth = await worker.fetch(
    new Request(
      `${ORIGIN}/oauth/authorize?${new URLSearchParams({
        response_type: "code",
        client_id: tempClientId,
        redirect_uri: "https://client.example/callback",
        state: "s1",
        code_challenge: await pkceChallenge("exp-verifier-0123456789-abcdefghijklmnopqrstuvwxyz"),
        code_challenge_method: "S256",
        resource: `${ORIGIN}/mcp/bob`,
      }).toString()}`,
    ),
  );
  assert.equal(expiredAuth.status, 400);
  assert.equal(expiredAuth.headers.get("location"), null);

  // Seed 100 approved clients directly to test the approved cap cleanly
  const existingApprovedId = "ctxbase_approved_client_000";
  for (let i = 0; i < OAUTH_MAX_APPROVED_CLIENTS; i++) {
    const cid = `ctxbase_approved_client_${String(i).padStart(3, "0")}`;
    await storage.put(
      oauthClientKey(cid),
      JSON.stringify({
        schemaVersion: 1,
        clientId: cid,
        redirectUris: ["https://client.example/callback"],
        grantTypes: ["authorization_code", "refresh_token"],
        responseTypes: ["code"],
        tokenEndpointAuthMethod: "none",
        approved: true,
        createdAt: new Date(nowMs).toISOString(),
        expiresAt: null,
        lastUsedAt: null,
      }),
    );
  }

  // Approving client #101 is blocked with 409 client_limit_reached
  const reg101 = await registerClient(worker);
  assert.equal(reg101.status, 201);
  const { postRes: res101 } = await authorizeAndApprove(worker, {
    clientId: reg101.json.client_id,
    redirectUri: "https://client.example/callback",
    agentId: "bob",
    verifier: "cap101-verifier-0123456789-abcdefghijklmnopqrstuvwxyz",
  });
  assert.equal(res101.status, 409);
  assert.ok((await res101.text()).includes('data-error="client_limit_reached"'));

  // Re-authorizing an already-approved client STILL succeeds at 100/100!
  const { postRes: reauthRes } = await authorizeAndApprove(worker, {
    clientId: existingApprovedId,
    redirectUri: "https://client.example/callback",
    agentId: "bob",
    verifier: "reauth-verifier-0123456789-abcdefghijklmnopqrstuvwxyz",
  });
  assert.equal(reauthRes.status, 302);
});

// ============================================================================
// 3. Authorize validation: exact redirect_uri, no redirect on invalid client/redirect,
//    post-validation error redirects, no explicit agent fallback, consent UI
// ============================================================================

test("authorize rejects unregistered client or mismatched redirect_uri (trailing slash, query, fragment, port) with 400 and NO redirect", async () => {
  const storage = new InMemoryStorage();
  const worker = createWorker({ storage, config: await baseConfig(), oauthSecret: OAUTH_SECRET });
  const reg = await registerClient(worker, {
    redirect_uris: ["https://client.example/callback", "http://127.0.0.1:8080/cb"],
    client_name: "Exact Match App",
  });
  const clientId = reg.json.client_id as string;
  const challenge = await pkceChallenge("exact-uri-verifier-0123456789-abcdefghijklmnopqrstuvwxyz");

  const mismatchedUris = [
    "https://client.example/callback/", // trailing slash
    "https://client.example/callback?extra=1", // extra query
    "https://client.example/callback#frag", // fragment
    "https://client.example:8443/callback", // different port (HTTPS)
    "http://127.0.0.1:8081/cb", // different port (loopback)
    "https://user:pass@client.example/callback", // userinfo
    "https://evil.example/callback", // different host
  ];

  for (const badRedirect of mismatchedUris) {
    const res = await worker.fetch(
      new Request(
        `${ORIGIN}/oauth/authorize?${new URLSearchParams({
          response_type: "code",
          client_id: clientId,
          redirect_uri: badRedirect,
          state: "st-x",
          code_challenge: challenge,
          code_challenge_method: "S256",
          resource: `${ORIGIN}/mcp/bob`,
        }).toString()}`,
      ),
    );
    assert.equal(res.status, 400, `mismatched redirect_uri must be 400: ${badRedirect}`);
    assert.equal(res.headers.get("location"), null, `must NEVER redirect for mismatched redirect_uri: ${badRedirect}`);
  }
});

test("authorize redirects with RFC error + state after client/redirect_uri verified; explicit agent fallback is removed; consent hides permitted sections", async () => {
  const storage = new InMemoryStorage();
  const worker = createWorker({ storage, config: await baseConfig(), oauthSecret: OAUTH_SECRET });
  const reg = await registerClient(worker, {
    redirect_uris: ["https://client.example/callback"],
    client_name: "Self Declared Name",
  });
  const clientId = reg.json.client_id as string;
  const verifier = "validate-verifier-0123456789-abcdefghijklmnopqrstuvwxyz";
  const challenge = await pkceChallenge(verifier);

  const authGet = async (overrides: Record<string, string | null>) => {
    const base: Record<string, string | null> = {
      response_type: "code",
      client_id: clientId,
      redirect_uri: "https://client.example/callback",
      state: "st-keep",
      code_challenge: challenge,
      code_challenge_method: "S256",
      scope: "mcp",
      resource: `${ORIGIN}/mcp/bob`,
      ...overrides,
    };
    const qs = new URLSearchParams();
    for (const [k, v] of Object.entries(base)) {
      if (v !== null) qs.set(k, v);
    }
    return worker.fetch(new Request(`${ORIGIN}/oauth/authorize?${qs.toString()}`));
  };

  // Explicit `agent=bob` without `resource` is rejected (fallback removed!)
  const explicitOnly = await authGet({ resource: null, agent: "bob" });
  assert.equal(explicitOnly.status, 302);
  const explicitLoc = new URL(explicitOnly.headers.get("location")!);
  assert.equal(explicitLoc.searchParams.get("error"), "invalid_target");
  assert.equal(explicitLoc.searchParams.get("state"), "st-keep");

  // Bare /mcp resource rejected
  const bareRes = await authGet({ resource: `${ORIGIN}/mcp` });
  assert.equal(bareRes.status, 302);
  assert.equal(new URL(bareRes.headers.get("location")!).searchParams.get("error"), "invalid_target");

  // Different origin resource rejected
  const otherOriginRes = await authGet({ resource: `${OTHER_ORIGIN}/mcp/bob` });
  assert.equal(otherOriginRes.status, 302);
  assert.equal(new URL(otherOriginRes.headers.get("location")!).searchParams.get("error"), "invalid_target");

  // Invalid scope -> invalid_scope + state
  const badScope = await authGet({ scope: "admin" });
  assert.equal(badScope.status, 302);
  const badScopeLoc = new URL(badScope.headers.get("location")!);
  assert.equal(badScopeLoc.searchParams.get("error"), "invalid_scope");
  assert.equal(badScopeLoc.searchParams.get("state"), "st-keep");

  // Invalid PKCE method (`plain`) -> invalid_request + state
  const badPkce = await authGet({ code_challenge_method: "plain" });
  assert.equal(badPkce.status, 302);
  assert.equal(new URL(badPkce.headers.get("location")!).searchParams.get("error"), "invalid_request");

  // Missing state -> invalid_request (without state)
  const noState = await authGet({ state: null });
  assert.equal(noState.status, 302);
  const noStateLoc = new URL(noState.headers.get("location")!);
  assert.equal(noStateLoc.searchParams.get("error"), "invalid_request");
  assert.equal(noStateLoc.searchParams.get("state"), null);

  // Consent screen separates unverified client_name and NEVER exposes permitted section names (`secret-bob`)
  const { getHtml, postRes: denyRes } = await authorizeAndApprove(worker, {
    clientId,
    redirectUri: "https://client.example/callback",
    agentId: "bob",
    verifier,
    state: "st-deny",
    decision: "deny",
  });
  assert.ok(getHtml.includes("未検証の申告"));
  assert.ok(getHtml.includes("Self Declared Name"));
  assert.ok(!getHtml.includes("secret-bob"), "permitted section names must not appear on consent screen");
  assert.equal(denyRes.status, 302);
  const denyLoc = new URL(denyRes.headers.get("location")!);
  assert.equal(denyLoc.searchParams.get("error"), "access_denied");
  assert.equal(denyLoc.searchParams.get("state"), "st-deny");
});

// ============================================================================
// 4. One-time code CAS, parallel exchange race, post-consumption failure, cleanup
// ============================================================================

test("authorization code is stored by SHA-256 hash, single-use, and parallel exchanges yield strictly 1x 200 and Nx invalid_grant", async () => {
  const storage = new InMemoryStorage();
  const worker = createWorker({ storage, config: await baseConfig(), oauthSecret: OAUTH_SECRET });

  const reg = await registerClient(worker);
  const clientId = reg.json.client_id as string;
  const verifier = "parallel-cas-verifier-0123456789-abcdefghijklmnopqrstuvwxyz";
  const { postRes } = await authorizeAndApprove(worker, {
    clientId,
    redirectUri: "https://client.example/callback",
    agentId: "bob",
    verifier,
  });
  assert.equal(postRes.status, 302);
  const code = new URL(postRes.headers.get("location")!).searchParams.get("code")!;

  // Verify storage key is SHA-256 hash under _system/oauth/codes/ and raw code is NOT stored
  const expectedKey = oauthCodeKey(await sha256Hex(code));
  const codeKeys = await storage.list(SYSTEM_OAUTH_CODES_PREFIX);
  assert.deepEqual(codeKeys, [expectedKey]);
  const storedRaw = (await storage.get(expectedKey))!;
  assert.ok(!storedRaw.includes(code), "plaintext code must never be stored in R2");

  // Fire 5 parallel token exchanges with the exact same code!
  const results = await Promise.all(
    Array.from({ length: 5 }, () =>
      exchangeToken(worker, {
        grant_type: "authorization_code",
        code,
        redirect_uri: "https://client.example/callback",
        client_id: clientId,
        code_verifier: verifier,
      }),
    ),
  );
  const successes = results.filter((r) => r.status === 200);
  const failures = results.filter((r) => r.status === 400);
  assert.equal(successes.length, 1, `expected exactly 1 success in parallel CAS race, got ${successes.length}`);
  assert.equal(failures.length, 4, `expected 4 invalid_grant failures, got ${failures.length}`);
  for (const fail of failures) {
    assert.equal(fail.json.error, "invalid_grant");
  }

  // Subsequent replay is also rejected
  const replay = await exchangeToken(worker, {
    grant_type: "authorization_code",
    code,
    redirect_uri: "https://client.example/callback",
    client_id: clientId,
    code_verifier: verifier,
  });
  assert.equal(replay.status, 400);
  assert.equal(replay.json.error, "invalid_grant");
});

test("code consumed when downstream token issuance fails is NEVER restored; expired codes (>10m past 5m expiry) are swept up to 100 per pass", async () => {
  let nowMs = Date.parse("2026-12-10T02:00:00.000Z");
  const storage = new InMemoryStorage();
  const provider = new StaticConfigProvider(await baseConfig(), storage);
  const oauthStore = new OAuthStore(storage, {
    now: () => nowMs,
    codeCleanupIntervalMs: 0,
  });
  const worker = createWorker({
    storage,
    configProvider: provider,
    oauthSecret: OAUTH_SECRET,
    oauthStore,
    now: () => nowMs,
  });

  // 1. Issue a valid code for bob, then remove bob before exchange -> token issuance fails, code stays consumed!
  const reg = await registerClient(worker);
  const clientId = reg.json.client_id as string;
  const verifier = "consume-fail-verifier-0123456789-abcdefghijklmnopqrstuvwxyz";
  const { postRes } = await authorizeAndApprove(worker, {
    clientId,
    redirectUri: "https://client.example/callback",
    agentId: "bob",
    verifier,
  });
  const code = new URL(postRes.headers.get("location")!).searchParams.get("code")!;

  const snap0 = await provider.getSnapshot();
  const sysWithoutBob = structuredClone(snap0.systemV2 as SystemConfigV2);
  const removedBob = sysWithoutBob.agents.find((a) => a.id === "bob")!;
  sysWithoutBob.agents = sysWithoutBob.agents.filter((a) => a.id !== "bob");
  await provider.saveSystemV2(sysWithoutBob, snap0.version);

  const failedExchange = await exchangeToken(worker, {
    grant_type: "authorization_code",
    code,
    redirect_uri: "https://client.example/callback",
    client_id: clientId,
    code_verifier: verifier,
  });
  assert.equal(failedExchange.status, 400);
  assert.equal(failedExchange.json.error, "invalid_grant");

  // Re-add bob -> the previously consumed code must NOT come back to life
  const snap1 = await provider.getSnapshot();
  const sysWithBob = structuredClone(snap1.systemV2 as SystemConfigV2);
  sysWithBob.agents.push(removedBob);
  await provider.saveSystemV2(sysWithBob, snap1.version);

  const retryExchange = await exchangeToken(worker, {
    grant_type: "authorization_code",
    code,
    redirect_uri: "https://client.example/callback",
    client_id: clientId,
    code_verifier: verifier,
  });
  assert.equal(retryExchange.status, 400);
  assert.equal(retryExchange.json.error, "invalid_grant");

  // 2. Auth code 5-minute expiry
  const { postRes: expApprove } = await authorizeAndApprove(worker, {
    clientId,
    redirectUri: "https://client.example/callback",
    agentId: "bob",
    verifier,
  });
  const expCode = new URL(expApprove.headers.get("location")!).searchParams.get("code")!;
  nowMs += 5 * 60 * 1000 + 1000;
  const expiredExchange = await exchangeToken(worker, {
    grant_type: "authorization_code",
    code: expCode,
    redirect_uri: "https://client.example/callback",
    client_id: clientId,
    code_verifier: verifier,
  });
  assert.equal(expiredExchange.status, 400);
  assert.equal(expiredExchange.json.error, "invalid_grant");

  // 3. Expired auth code cleanup: seed 115 codes expired >10m ago + 2 within 10m grace + 1 active
  const baseKeys = await storage.list(SYSTEM_OAUTH_CODES_PREFIX);
  for (const k of baseKeys) await storage.delete(k);

  const oldExpiredAt = new Date(nowMs - 15 * 60 * 1000).toISOString();
  const recentExpiredAt = new Date(nowMs - 5 * 60 * 1000).toISOString();
  const futureExpiresAt = new Date(nowMs + 4 * 60 * 1000).toISOString();
  const makeCodeJson = (expiresAt: string) =>
    JSON.stringify({
      schemaVersion: 1,
      clientId,
      redirectUri: "https://client.example/callback",
      agentId: "bob",
      resource: `${ORIGIN}/mcp/bob`,
      codeChallenge: "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
      codeChallengeMethod: "S256",
      scope: "mcp",
      createdAt: new Date(nowMs - 20 * 60 * 1000).toISOString(),
      expiresAt,
      usedAt: null,
    });

  for (let i = 0; i < 115; i++) {
    await storage.put(oauthCodeKey(await sha256Hex(`old-code-${i}`)), makeCodeJson(oldExpiredAt));
  }
  const graceKey1 = oauthCodeKey(await sha256Hex("grace-code-1"));
  const graceKey2 = oauthCodeKey(await sha256Hex("grace-code-2"));
  const activeKey = oauthCodeKey(await sha256Hex("active-code-1"));
  await storage.put(graceKey1, makeCodeJson(recentExpiredAt));
  await storage.put(graceKey2, makeCodeJson(recentExpiredAt));
  await storage.put(activeKey, makeCodeJson(futureExpiresAt));

  // Pass 1 via /oauth/token sweeps at most 100 expired codes
  await exchangeToken(worker, { grant_type: "refresh_token", refresh_token: "invalid" });
  const afterPass1 = await storage.list(SYSTEM_OAUTH_CODES_PREFIX);
  assert.equal(afterPass1.length, 118 - 100, `expected 18 remaining after first 100-cap sweep, got ${afterPass1.length}`);
  assert.ok(afterPass1.includes(graceKey1));
  assert.ok(afterPass1.includes(graceKey2));
  assert.ok(afterPass1.includes(activeKey));

  // Pass 2 cleans remaining 15 expired codes, leaving only the 2 grace + 1 active
  await exchangeToken(worker, { grant_type: "refresh_token", refresh_token: "invalid" });
  const afterPass2 = await storage.list(SYSTEM_OAUTH_CODES_PREFIX);
  assert.deepEqual(afterPass2, [graceKey1, graceKey2, activeKey].sort());
});

// ============================================================================
// 5. Cross-binding misuse & refresh compatibility (client_id / resource)
// ============================================================================

test("integration: cross-client, cross-redirect, cross-agent, cross-resource misuse rejected; refresh supports omitted client_id/resource and rejects mismatches", async () => {
  let nowMs = Date.parse("2026-12-10T03:00:00.000Z");
  const storage = new InMemoryStorage();
  const provider = new StaticConfigProvider(await baseConfig(), storage);
  const oauthStore = new OAuthStore(storage, { now: () => nowMs });
  const worker = createWorker({
    storage,
    configProvider: provider,
    oauthSecret: OAUTH_SECRET,
    oauthStore,
    now: () => nowMs,
  });

  // Register client A (with 2 redirect URIs) and client B
  const regA = await registerClient(worker, {
    redirect_uris: ["https://app-a.example/cb1", "https://app-a.example/cb2"],
    client_name: "App A",
  });
  const regB = await registerClient(worker, {
    redirect_uris: ["https://app-b.example/cb"],
    client_name: "App B",
  });
  const clientA = regA.json.client_id as string;
  const clientB = regB.json.client_id as string;

  // Authorize client A for bob at cb1
  const verifierA = "client-a-verifier-0123456789-abcdefghijklmnopqrstuvwxyz";
  const { postRes: approveA } = await authorizeAndApprove(worker, {
    clientId: clientA,
    redirectUri: "https://app-a.example/cb1",
    agentId: "bob",
    verifier: verifierA,
  });
  assert.equal(approveA.status, 302);
  const codeA = new URL(approveA.headers.get("location")!).searchParams.get("code")!;

  // Also approve client B so it's an approved client trying to steal client A's code
  const { postRes: approveB } = await authorizeAndApprove(worker, {
    clientId: clientB,
    redirectUri: "https://app-b.example/cb",
    agentId: "alice",
    verifier: "client-b-verifier-0123456789-abcdefghijklmnopqrstuvwxyz",
  });
  assert.equal(approveB.status, 302);

  // 1. Client B cannot exchange Client A's code
  const stealClient = await exchangeToken(worker, {
    grant_type: "authorization_code",
    code: codeA,
    redirect_uri: "https://app-b.example/cb",
    client_id: clientB,
    code_verifier: verifierA,
  });
  assert.equal(stealClient.status, 400);
  assert.equal(stealClient.json.error, "invalid_grant");

  // 2. Client A cannot exchange codeA using its second registered redirect URI (cb2)
  const wrongRedirect = await exchangeToken(worker, {
    grant_type: "authorization_code",
    code: codeA,
    redirect_uri: "https://app-a.example/cb2",
    client_id: clientA,
    code_verifier: verifierA,
  });
  assert.equal(wrongRedirect.status, 400);
  assert.equal(wrongRedirect.json.error, "invalid_grant");

  // 3. Client A cannot exchange codeA with a mismatched resource parameter
  const wrongResourceExchange = await exchangeToken(worker, {
    grant_type: "authorization_code",
    code: codeA,
    redirect_uri: "https://app-a.example/cb1",
    client_id: clientA,
    code_verifier: verifierA,
    resource: `${ORIGIN}/mcp/alice`,
  });
  assert.equal(wrongResourceExchange.status, 400);
  assert.equal(wrongResourceExchange.json.error, "invalid_grant");

  // 4. Legitimate exchange succeeds
  const tokA = await exchangeToken(worker, {
    grant_type: "authorization_code",
    code: codeA,
    redirect_uri: "https://app-a.example/cb1",
    client_id: clientA,
    code_verifier: verifierA,
  });
  assert.equal(tokA.status, 200);
  const accessA = tokA.json.access_token as string;
  const refreshA = tokA.json.refresh_token as string;
  assert.equal(tokA.json.expires_in, ACCESS_TOKEN_TTL_SECONDS);
  assert.equal(tokA.json.refresh_expires_in, REFRESH_TOKEN_TTL_SECONDS);

  const accessPayload = await readAccessTokenPayload(accessA, OAUTH_SECRET, Math.floor(nowMs / 1000));
  assert.ok(accessPayload);
  assert.equal(accessPayload.sub, "bob");
  assert.equal(accessPayload.clientId, clientA);
  assert.equal(accessPayload.resource, `${ORIGIN}/mcp/bob`);
  assert.equal(accessPayload.scope, "mcp");
  assert.equal(accessPayload.tokenEpoch, 0);

  // 5. Access token rejected on bare /mcp, /mcp/alice, and other origin /mcp/bob; accepted on /mcp/bob
  const mcpCall = async (url: string, token: string) =>
    worker.fetch(
      new Request(url, {
        method: "POST",
        headers: { authorization: `Bearer ${token}`, "content-type": "application/json" },
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize", params: {} }),
      }),
    );

  assert.equal((await mcpCall(`${ORIGIN}/mcp`, accessA)).status, 401);
  assert.equal((await mcpCall(`${ORIGIN}/mcp/alice`, accessA)).status, 401);
  assert.equal((await mcpCall(`${OTHER_ORIGIN}/mcp/bob`, accessA)).status, 401);
  assert.equal((await mcpCall(`${ORIGIN}/mcp/bob`, accessA)).status, 200);

  // Bearer token STILL works on bare /mcp (Bearer compatibility preserved)
  assert.equal((await mcpCall(`${ORIGIN}/mcp`, "alice-bearer-token")).status, 200);

  // Forged token with mismatched resource origin is rejected on /mcp/bob
  const otherOriginToken = await issueAccessToken({
    agentId: "bob",
    clientId: clientA,
    resource: `${OTHER_ORIGIN}/mcp/bob`,
    scope: "mcp",
    tokenEpoch: 0,
    secret: OAUTH_SECRET,
    nowSeconds: Math.floor(nowMs / 1000),
  });
  assert.equal((await mcpCall(`${ORIGIN}/mcp/bob`, otherOriginToken)).status, 401);

  // 6. Refresh binding tests:
  // 6a. Omitted client_id and resource -> 200 and preserves signed clientId + resource
  const refOmitBoth = await exchangeToken(worker, {
    grant_type: "refresh_token",
    refresh_token: refreshA,
  });
  assert.equal(refOmitBoth.status, 200);
  const rotatedPayload = await readRefreshTokenPayload(
    refOmitBoth.json.refresh_token,
    OAUTH_SECRET,
    Math.floor(nowMs / 1000),
  );
  assert.ok(rotatedPayload);
  assert.equal(rotatedPayload.clientId, clientA);
  assert.equal(rotatedPayload.resource, `${ORIGIN}/mcp/bob`);

  // 6b. Matching client_id and resource -> 200
  const refMatchBoth = await exchangeToken(worker, {
    grant_type: "refresh_token",
    refresh_token: refOmitBoth.json.refresh_token,
    client_id: clientA,
    resource: `${ORIGIN}/mcp/bob`,
  });
  assert.equal(refMatchBoth.status, 200);

  // 6c. Mismatched client_id -> 400 invalid_grant
  const refWrongClient = await exchangeToken(worker, {
    grant_type: "refresh_token",
    refresh_token: refMatchBoth.json.refresh_token,
    client_id: clientB,
  });
  assert.equal(refWrongClient.status, 400);
  assert.equal(refWrongClient.json.error, "invalid_grant");

  // 6d. Mismatched resource -> 400 invalid_target
  const refWrongResource = await exchangeToken(worker, {
    grant_type: "refresh_token",
    refresh_token: refMatchBoth.json.refresh_token,
    resource: `${ORIGIN}/mcp/alice`,
  });
  assert.equal(refWrongResource.status, 400);
  assert.equal(refWrongResource.json.error, "invalid_target");

  // 6e. Mismatched scope -> 400 invalid_scope
  const refWrongScope = await exchangeToken(worker, {
    grant_type: "refresh_token",
    refresh_token: refMatchBoth.json.refresh_token,
    scope: "admin",
  });
  assert.equal(refWrongScope.status, 400);
  assert.equal(refWrongScope.json.error, "invalid_scope");

  // 6f. Access token expires after 1 hour; refresh still works until 30 days
  nowMs += (ACCESS_TOKEN_TTL_SECONDS + 10) * 1000;
  assert.equal((await mcpCall(`${ORIGIN}/mcp/bob`, refMatchBoth.json.access_token)).status, 401);
  const refAfter1h = await exchangeToken(worker, {
    grant_type: "refresh_token",
    refresh_token: refMatchBoth.json.refresh_token,
  });
  assert.equal(refAfter1h.status, 200);
  assert.equal((await mcpCall(`${ORIGIN}/mcp/bob`, refAfter1h.json.access_token)).status, 200);

  // 6g. Missing client in R2 rejects refresh even if token is valid
  await storage.delete(oauthClientKey(clientA));
  const refDeletedClient = await exchangeToken(worker, {
    grant_type: "refresh_token",
    refresh_token: refAfter1h.json.refresh_token,
  });
  assert.equal(refDeletedClient.status, 400);
  assert.equal(refDeletedClient.json.error, "invalid_grant");

  // Verify no stray client keys outside _system/oauth/clients/
  const remainingClientKeys = await storage.list(SYSTEM_OAUTH_CLIENTS_PREFIX);
  assert.deepEqual(remainingClientKeys, [oauthClientKey(clientB)]);
});
