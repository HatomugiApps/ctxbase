import assert from "node:assert/strict";
import { execFile, execFileSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";

import {
  InMemoryStorage,
  OWNER_SESSION_TTL_SECONDS,
  SYSTEM_CONFIG_KEY,
  derivePurposeKey,
  deriveSessionCsrfToken,
  issueFormCsrfToken,
  issueOwnerSession,
  renderFile,
  sha256Hex,
  verifyFormCsrfToken,
  verifyOwnerSession,
  verifySessionCsrfToken,
  type CtxbaseConfig,
  type StoragePort,
  type SystemConfigV2,
} from "../src/core/index.js";
import { StorageConfigProvider, type ConfigCacheBox } from "../src/worker/config.js";
import { createWorker, type WorkerHandle } from "../src/worker/index.js";

const execFileAsync = promisify(execFile);

const ORIGIN = "https://ctxbase.example.test";
const OAUTH_SECRET = "session-test-oauth-secret-0123456789";
const OWNER_TOKEN = "owner-secret-token-v1";
const OWNER_TOKEN_V2 = "owner-secret-token-v2";
const ALICE_TOKEN = "alice-agent-token";

async function seedConfigV2(storage: InMemoryStorage, ownerEpoch = 0): Promise<SystemConfigV2> {
  const cfg: SystemConfigV2 = {
    schemaVersion: 2,
    agents: [
      {
        id: "alice",
        label: "Alice",
        authKind: "bearer",
        tokenSha256: await sha256Hex(ALICE_TOKEN),
        tokenEpoch: 0,
        read: ["shared"],
        write: ["shared", "inbox"],
      },
      {
        id: "bob",
        label: "Bob",
        authKind: "oauth",
        tokenEpoch: 0,
        read: ["shared"],
        write: ["shared", "inbox"],
      },
    ],
    knownSections: ["shared", "inbox"],
    archive: { thresholdBytes: 32768, maxEntries: 100, keepEntries: 20 },
    extraBlockLiterals: [],
    rulesText: null,
    maxEntryChars: 4000,
    onboarding: { status: "completed", completedAt: "2026-12-10T00:00:00.000Z" },
    ownerSessionEpoch: ownerEpoch,
  };
  await storage.put(SYSTEM_CONFIG_KEY, JSON.stringify(cfg));
  return cfg;
}

async function fetchLoginCsrf(worker: WorkerHandle): Promise<{ token: string; cookie: string }> {
  const page = await worker.fetch(new Request(`${ORIGIN}/setup`));
  const html = await page.text();
  const m = /name="csrf_token" id="login-csrf" value="([^"]+)"/.exec(html);
  assert.ok(m?.[1], "GET /setup must embed login csrf_token");
  const cookie = (page.headers.get("set-cookie") ?? "").split(";")[0] as string;
  assert.ok(cookie.startsWith("ctxbase_login_csrf="));
  return { token: m[1], cookie };
}

async function loginViaBrowser(
  worker: WorkerHandle,
  token = OWNER_TOKEN,
): Promise<{ cookie: string; rawSetCookie: string; csrfToken: string }> {
  const loginCsrf = await fetchLoginCsrf(worker);
  const res = await worker.fetch(
    new Request(`${ORIGIN}/setup/login`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        origin: ORIGIN,
        cookie: loginCsrf.cookie,
        "x-ctxbase-csrf": loginCsrf.token,
      },
      body: JSON.stringify({ token }),
    }),
  );
  assert.equal(res.status, 200);
  const rawSetCookie = res.headers.get("set-cookie") ?? "";
  const json = (await res.json()) as { ok: boolean; csrfToken: string };
  assert.equal(json.ok, true);
  assert.ok(typeof json.csrfToken === "string" && json.csrfToken.startsWith("ctxcf1."));
  return {
    cookie: rawSetCookie.split(";")[0] as string,
    rawSetCookie,
    csrfToken: json.csrfToken,
  };
}

async function pkceChallenge(verifier: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier));
  let s = "";
  for (const b of new Uint8Array(digest)) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

// ============================================================================
// 1. Unit tests: key derivation, owner session binding, CSRF binding
// ============================================================================

test("unit: derivePurposeKey separates keys across purposes and owner token hashes", async () => {
  const h1 = await sha256Hex(OWNER_TOKEN);
  const h2 = await sha256Hex(OWNER_TOKEN_V2);
  const kSession1 = await derivePurposeKey(OAUTH_SECRET, "owner-session", h1);
  const kCsrf1 = await derivePurposeKey(OAUTH_SECRET, "owner-csrf", h1);
  const kFormLogin1 = await derivePurposeKey(OAUTH_SECRET, "form-csrf:login", h1);
  const kFormOAuth1 = await derivePurposeKey(OAUTH_SECRET, "form-csrf:oauth-authorize", h1);
  const kSession2 = await derivePurposeKey(OAUTH_SECRET, "owner-session", h2);

  const unique = new Set([kSession1, kCsrf1, kFormLogin1, kFormOAuth1, kSession2]);
  assert.equal(unique.size, 5, "all derived keys must be distinct");
});

test("unit: owner session binds to ownerTokenSha256, ownerSessionEpoch, expiry, and signature", async () => {
  const ownerHash1 = await sha256Hex(OWNER_TOKEN);
  const ownerHash2 = await sha256Hex(OWNER_TOKEN_V2);
  const now = 1_800_000_000;

  const { token, payload } = await issueOwnerSession({
    oauthSecret: OAUTH_SECRET,
    ownerTokenSha256: ownerHash1,
    ownerSessionEpoch: 3,
    nowSeconds: now,
  });

  assert.ok(token.startsWith("ctxs2."));
  assert.equal(payload.sub, "owner");
  assert.equal(payload.scope, "owner-session");
  assert.equal(payload.ownerSessionEpoch, 3);
  assert.equal(payload.iat, now);
  assert.equal(payload.exp, now + OWNER_SESSION_TTL_SECONDS);
  assert.ok(payload.jti.length >= 16);

  // Valid verification
  const ok = await verifyOwnerSession(token, {
    oauthSecret: OAUTH_SECRET,
    ownerTokenSha256: ownerHash1,
    expectedEpoch: 3,
    nowSeconds: now + 100,
  });
  assert.equal(ok.ok, true);
  if (ok.ok) assert.equal(ok.payload.jti, payload.jti);

  // Owner token hash change -> invalid
  const wrongOwner = await verifyOwnerSession(token, {
    oauthSecret: OAUTH_SECRET,
    ownerTokenSha256: ownerHash2,
    expectedEpoch: 3,
    nowSeconds: now + 100,
  });
  assert.equal(wrongOwner.ok, false);
  if (!wrongOwner.ok) assert.equal(wrongOwner.reason, "invalid");

  // OAuth secret change -> invalid
  const wrongSecret = await verifyOwnerSession(token, {
    oauthSecret: "different-secret",
    ownerTokenSha256: ownerHash1,
    expectedEpoch: 3,
    nowSeconds: now + 100,
  });
  assert.equal(wrongSecret.ok, false);
  if (!wrongSecret.ok) assert.equal(wrongSecret.reason, "invalid");

  // Epoch change (revoked) -> epoch_mismatch
  const revoked = await verifyOwnerSession(token, {
    oauthSecret: OAUTH_SECRET,
    ownerTokenSha256: ownerHash1,
    expectedEpoch: 4,
    nowSeconds: now + 100,
  });
  assert.equal(revoked.ok, false);
  if (!revoked.ok) assert.equal(revoked.reason, "epoch_mismatch");

  // Expiry -> expired
  const expired = await verifyOwnerSession(token, {
    oauthSecret: OAUTH_SECRET,
    ownerTokenSha256: ownerHash1,
    expectedEpoch: 3,
    nowSeconds: now + OWNER_SESSION_TTL_SECONDS + 1,
  });
  assert.equal(expired.ok, false);
  if (!expired.ok) assert.equal(expired.reason, "expired");

  // Signature tampered -> invalid
  const lastChar = token.slice(-1) === "a" ? "b" : "a";
  const sigTampered = token.slice(0, -1) + lastChar;
  const tamperedRes = await verifyOwnerSession(sigTampered, {
    oauthSecret: OAUTH_SECRET,
    ownerTokenSha256: ownerHash1,
    expectedEpoch: 3,
    nowSeconds: now + 100,
  });
  assert.equal(tamperedRes.ok, false);
  if (!tamperedRes.ok) assert.equal(tamperedRes.reason, "invalid");

  // Payload tampered -> invalid
  const parts = token.split(".");
  const fakePayload = Buffer.from(
    JSON.stringify({ ...payload, ownerSessionEpoch: 99 }),
  ).toString("base64url");
  const payloadTampered = `${parts[0]}.${fakePayload}.${parts[2]}`;
  const payloadTamperedRes = await verifyOwnerSession(payloadTampered, {
    oauthSecret: OAUTH_SECRET,
    ownerTokenSha256: ownerHash1,
    expectedEpoch: 99,
    nowSeconds: now + 100,
  });
  assert.equal(payloadTamperedRes.ok, false);
  if (!payloadTamperedRes.ok) assert.equal(payloadTamperedRes.reason, "invalid");

  // Legacy ctxs1 cookie -> invalid
  const legacy = `ctxs1.${parts[1]}.${parts[2]}`;
  const legacyRes = await verifyOwnerSession(legacy, {
    oauthSecret: OAUTH_SECRET,
    ownerTokenSha256: ownerHash1,
    expectedEpoch: 3,
    nowSeconds: now + 100,
  });
  assert.equal(legacyRes.ok, false);
});

test("unit: session-bound CSRF token is bound to jti, ownerSessionEpoch, ownerTokenSha256, and oauthSecret", async () => {
  const ownerHash1 = await sha256Hex(OWNER_TOKEN);
  const ownerHash2 = await sha256Hex(OWNER_TOKEN_V2);

  const csrf = await deriveSessionCsrfToken({
    oauthSecret: OAUTH_SECRET,
    ownerTokenSha256: ownerHash1,
    jti: "jti-session-alpha-0123456789",
    ownerSessionEpoch: 2,
  });
  assert.ok(csrf.startsWith("ctxcf1."));

  // Exact match succeeds
  assert.equal(
    await verifySessionCsrfToken(csrf, {
      oauthSecret: OAUTH_SECRET,
      ownerTokenSha256: ownerHash1,
      jti: "jti-session-alpha-0123456789",
      ownerSessionEpoch: 2,
    }),
    true,
  );

  // Different jti fails
  assert.equal(
    await verifySessionCsrfToken(csrf, {
      oauthSecret: OAUTH_SECRET,
      ownerTokenSha256: ownerHash1,
      jti: "jti-session-beta-9876543210",
      ownerSessionEpoch: 2,
    }),
    false,
  );

  // Different epoch fails
  assert.equal(
    await verifySessionCsrfToken(csrf, {
      oauthSecret: OAUTH_SECRET,
      ownerTokenSha256: ownerHash1,
      jti: "jti-session-alpha-0123456789",
      ownerSessionEpoch: 3,
    }),
    false,
  );

  // Different ownerTokenSha256 fails
  assert.equal(
    await verifySessionCsrfToken(csrf, {
      oauthSecret: OAUTH_SECRET,
      ownerTokenSha256: ownerHash2,
      jti: "jti-session-alpha-0123456789",
      ownerSessionEpoch: 2,
    }),
    false,
  );

  // Different oauthSecret fails
  assert.equal(
    await verifySessionCsrfToken(csrf, {
      oauthSecret: "other-secret",
      ownerTokenSha256: ownerHash1,
      jti: "jti-session-alpha-0123456789",
      ownerSessionEpoch: 2,
    }),
    false,
  );
});

test("unit: form double-submit CSRF tokens enforce scope, expiry, and owner hash", async () => {
  const ownerHash1 = await sha256Hex(OWNER_TOKEN);
  const ownerHash2 = await sha256Hex(OWNER_TOKEN_V2);
  const now = 1_800_000_000;

  const loginTok = await issueFormCsrfToken({
    oauthSecret: OAUTH_SECRET,
    ownerTokenSha256: ownerHash1,
    scope: "login",
    nowSeconds: now,
    ttlSeconds: 300,
  });

  assert.equal(
    await verifyFormCsrfToken(loginTok, {
      oauthSecret: OAUTH_SECRET,
      ownerTokenSha256: ownerHash1,
      scope: "login",
      nowSeconds: now + 100,
    }),
    true,
  );
  // Wrong scope
  assert.equal(
    await verifyFormCsrfToken(loginTok, {
      oauthSecret: OAUTH_SECRET,
      ownerTokenSha256: ownerHash1,
      scope: "oauth-authorize",
      nowSeconds: now + 100,
    }),
    false,
  );
  // Expired
  assert.equal(
    await verifyFormCsrfToken(loginTok, {
      oauthSecret: OAUTH_SECRET,
      ownerTokenSha256: ownerHash1,
      scope: "login",
      nowSeconds: now + 301,
    }),
    false,
  );
  // Owner hash rotated
  assert.equal(
    await verifyFormCsrfToken(loginTok, {
      oauthSecret: OAUTH_SECRET,
      ownerTokenSha256: ownerHash2,
      scope: "login",
      nowSeconds: now + 100,
    }),
    false,
  );
});

// ============================================================================
// 2. Integration: cookie attributes, scope restriction, revoke-all, token rotation
// ============================================================================

test("integration: session cookie has HttpOnly, Secure, SameSite=Lax, Path=/, 30d; refused on /mcp and /export", async () => {
  const storage = new InMemoryStorage();
  await seedConfigV2(storage);
  await storage.put("spaces/shared.md", renderFile("# shared\n\n秘密の共有メモ", []));
  const provider = new StorageConfigProvider(storage, {
    ownerTokenHash: await sha256Hex(OWNER_TOKEN),
  });
  const worker = createWorker({ storage, configProvider: provider, oauthSecret: OAUTH_SECRET });

  const { cookie, rawSetCookie } = await loginViaBrowser(worker);
  assert.ok(rawSetCookie.includes("ctxbase_owner_session=ctxs2."));
  assert.ok(rawSetCookie.includes("HttpOnly"));
  assert.ok(rawSetCookie.includes("Secure"));
  assert.ok(rawSetCookie.includes("SameSite=Lax"));
  assert.ok(rawSetCookie.includes("Path=/"));
  assert.ok(rawSetCookie.includes(`Max-Age=${OWNER_SESSION_TTL_SECONDS}`));

  // MCP refuses Cookie
  const mcpCookie = await worker.fetch(
    new Request(`${ORIGIN}/mcp`, {
      method: "POST",
      headers: { cookie, "content-type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize", params: {} }),
    }),
  );
  assert.equal(mcpCookie.status, 401);

  const mcpAgentCookie = await worker.fetch(
    new Request(`${ORIGIN}/mcp/alice`, {
      method: "POST",
      headers: { cookie, "content-type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 2, method: "initialize", params: {} }),
    }),
  );
  assert.equal(mcpAgentCookie.status, 401);

  // /export refuses Cookie (requires owner Bearer token)
  const expCookie = await worker.fetch(new Request(`${ORIGIN}/export`, { headers: { cookie } }));
  assert.equal(expCookie.status, 403);
  assert.ok(!(await expCookie.text()).includes("秘密の共有メモ"));
});

test("integration: POST /setup/session/revoke-all invalidates current and other browser sessions immediately", async () => {
  const storage = new InMemoryStorage();
  await seedConfigV2(storage, 0);
  await storage.put("spaces/shared.md", renderFile("# shared\n\n失効後読めない本文", []));
  const sharedCache: ConfigCacheBox = { entry: null };
  const ownerHash = await sha256Hex(OWNER_TOKEN);
  const provider = new StorageConfigProvider(storage, { ownerTokenHash: ownerHash, sharedCache });
  const worker = createWorker({ storage, configProvider: provider, oauthSecret: OAUTH_SECRET });

  // Two distinct browser sessions (different jtis)
  const browserA = await loginViaBrowser(worker);
  const browserB = await loginViaBrowser(worker);
  assert.notEqual(browserA.cookie, browserB.cookie);
  assert.notEqual(browserA.csrfToken, browserB.csrfToken);

  const stBefore = (await (
    await worker.fetch(new Request(`${ORIGIN}/setup/status?lite=1`, { headers: { cookie: browserA.cookie } }))
  ).json()) as { ownerSessionEpoch: number; configVersion: string };
  assert.equal(stBefore.ownerSessionEpoch, 0);

  // Browser A triggers revoke-all
  const revokeRes = await worker.fetch(
    new Request(`${ORIGIN}/setup/session/revoke-all`, {
      method: "POST",
      headers: {
        cookie: browserA.cookie,
        origin: ORIGIN,
        "x-ctxbase-csrf": browserA.csrfToken,
        "content-type": "application/json",
      },
      body: JSON.stringify({ expectedConfigVersion: stBefore.configVersion }),
    }),
  );
  assert.equal(revokeRes.status, 200);
  const revokeJson = (await revokeRes.json()) as {
    ok: boolean;
    ownerSessionEpoch: number;
    loginCsrfToken: string;
  };
  assert.equal(revokeJson.ok, true);
  assert.equal(revokeJson.ownerSessionEpoch, 1);
  assert.ok(typeof revokeJson.loginCsrfToken === "string" && revokeJson.loginCsrfToken.length > 0);
  assert.ok((revokeRes.headers.get("set-cookie") ?? "").includes("Max-Age=0"));

  // Both browserA and browserB are IMMEDIATELY rejected with 401 session_expired
  for (const [label, sess] of [
    ["browserA", browserA],
    ["browserB", browserB],
  ] as const) {
    const stAfter = await worker.fetch(
      new Request(`${ORIGIN}/setup/status`, { headers: { cookie: sess.cookie } }),
    );
    assert.equal(stAfter.status, 401, `${label}: /setup/status must be 401`);
    const stAfterText = await stAfter.text();
    const stAfterJson = JSON.parse(stAfterText) as { error: string };
    assert.equal(stAfterJson.error, "session_expired");
    assert.ok(!stAfterText.includes(sess.cookie), "error must never leak cookie value");
    assert.ok(!stAfterText.includes("失効後読めない本文"));

    // Fast-path regression: /setup/status?preview=shared must ALSO reject with 401 session_expired
    const previewAfter = await worker.fetch(
      new Request(`${ORIGIN}/setup/status?preview=shared`, { headers: { cookie: sess.cookie } }),
    );
    assert.equal(previewAfter.status, 401, `${label}: ?preview=shared must be 401`);
    const previewText = await previewAfter.text();
    assert.equal((JSON.parse(previewText) as { error: string }).error, "session_expired");
    assert.ok(!previewText.includes("失効後読めない本文"));

    // GET /setup returns 401 unlock screen
    const pageAfter = await worker.fetch(new Request(`${ORIGIN}/setup`, { headers: { cookie: sess.cookie } }));
    assert.equal(pageAfter.status, 401, `${label}: GET /setup must return 401`);
    assert.ok((await pageAfter.text()).includes("var INITIAL_AUTHED = false;"));
  }

  // Fresh login under epoch 1 works cleanly
  const browserC = await loginViaBrowser(worker);
  const stC = await worker.fetch(
    new Request(`${ORIGIN}/setup/status?lite=1`, { headers: { cookie: browserC.cookie } }),
  );
  assert.equal(stC.status, 200);
  assert.equal(((await stC.json()) as { ownerSessionEpoch: number }).ownerSessionEpoch, 1);
});

test("integration: owner token rotation invalidates old Cookie across ALL admin endpoints and OAuth authorize", async () => {
  const storage = new InMemoryStorage();
  await seedConfigV2(storage, 0);
  await storage.put("spaces/shared.md", renderFile("# shared\n\n回転後非公開テキスト", []));

  const workerBefore = createWorker({
    storage,
    configProvider: new StorageConfigProvider(storage, {
      ownerTokenHash: await sha256Hex(OWNER_TOKEN),
    }),
    oauthSecret: OAUTH_SECRET,
  });

  // Sign in under the old owner token
  const oldSession = await loginViaBrowser(workerBefore, OWNER_TOKEN);
  const st0 = (await (
    await workerBefore.fetch(new Request(`${ORIGIN}/setup/status`, { headers: { cookie: oldSession.cookie } }))
  ).json()) as { configVersion: string; sections: Array<{ name: string; headerSha256: string }> };
  const sharedSha = st0.sections.find((s) => s.name === "shared")!.headerSha256;

  // Rotate CTXBASE_OWNER_TOKEN_HASH (simulates `npm run reset-owner-token`)
  const workerAfter = createWorker({
    storage,
    configProvider: new StorageConfigProvider(storage, {
      ownerTokenHash: await sha256Hex(OWNER_TOKEN_V2),
    }),
    oauthSecret: OAUTH_SECRET,
  });

  const cookieHeaders = {
    cookie: oldSession.cookie,
    origin: ORIGIN,
    "x-ctxbase-csrf": oldSession.csrfToken,
    "content-type": "application/json",
  };

  // 1. All GET admin endpoints reject old Cookie
  const getEndpoints = [
    "/setup",
    "/setup/status",
    "/setup/status?lite=1",
    "/setup/status?boot=1",
    "/setup/status?preview=shared",
    "/setup/export",
  ];
  for (const path of getEndpoints) {
    const res = await workerAfter.fetch(
      new Request(`${ORIGIN}${path}`, { headers: { cookie: oldSession.cookie } }),
    );
    assert.equal(res.status, 401, `GET ${path} must reject old Cookie with 401`);
    const body = await res.text();
    assert.ok(!body.includes("回転後非公開テキスト"), `GET ${path} must not leak memory`);
    assert.ok(!body.includes(oldSession.cookie), `GET ${path} must not echo cookie`);
    if (path !== "/setup") {
      assert.equal((JSON.parse(body) as { error: string }).error, "session_expired", `GET ${path} error code`);
    }
  }

  // 2. All POST admin endpoints reject old Cookie with 401 session_expired
  const postCases: Array<[string, Record<string, unknown>]> = [
    ["/setup/agents", { expectedConfigVersion: st0.configVersion, add: { id: "newai", authKind: "bearer" } }],
    ["/setup/token-hash", { expectedConfigVersion: st0.configVersion, agentId: "alice", tokenSha256: "a".repeat(64) }],
    ["/setup/config", { expectedConfigVersion: st0.configVersion, extraBlockLiterals: ["x"] }],
    ["/setup/revoke", { expectedConfigVersion: st0.configVersion, agentId: "alice" }],
    ["/setup/blocktest", { text: "hello" }],
    ["/setup/header", { section: "shared", header: "# x", expectedHeaderSha256: sharedSha }],
    ["/setup/proposals", { section: "shared", snapshotId: "snap_0123456789", summary: "s", proposedHeader: "# s", promoted: [], merged: [], dropped: [] }],
    ["/setup/proposals/preview", { section: "shared" }],
    ["/setup/proposals/prompt", { section: "shared", snapshotId: "snap_0123456789" }],
    ["/setup/proposals/generate", { section: "shared", snapshotId: "snap_0123456789", destinationFingerprint: "a".repeat(64) }],
    ["/setup/proposals/approve", { section: "shared", proposalId: "p1" }],
    ["/setup/proposals/reject", { section: "shared", proposalId: "p1" }],
    ["/setup/proposals/recover", { section: "shared", action: "quarantine" }],
    ["/setup/session/revoke-all", { expectedConfigVersion: st0.configVersion }],
    ["/setup/logout", {}],
  ];
  for (const [path, payload] of postCases) {
    const res = await workerAfter.fetch(
      new Request(`${ORIGIN}${path}`, {
        method: "POST",
        headers: cookieHeaders,
        body: JSON.stringify(payload),
      }),
    );
    assert.equal(res.status, 401, `POST ${path} must reject old Cookie with 401`);
    const json = (await res.json()) as { error: string };
    assert.equal(json.error, "session_expired", `POST ${path} must return session_expired`);
  }

  // 3. OAuth authorize GET does NOT treat old Cookie as signed in, and POST rejects owner_session=1
  const regRes = await workerAfter.fetch(
    new Request(`${ORIGIN}/oauth/register`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ redirect_uris: ["https://client.example/cb"], client_name: "SessionTest" }),
    }),
  );
  assert.equal(regRes.status, 201);
  const regClientId = ((await regRes.json()) as { client_id: string }).client_id;

  const challenge = await pkceChallenge("rotation-verifier-0123456789-abcdefghijklmnopqrstuvwxyz");
  const authUrl = `${ORIGIN}/oauth/authorize?${new URLSearchParams({
    response_type: "code",
    client_id: regClientId,
    redirect_uri: "https://client.example/cb",
    state: "s1",
    code_challenge: challenge,
    code_challenge_method: "S256",
    resource: `${ORIGIN}/mcp/bob`,
  }).toString()}`;

  const oauthGet = await workerAfter.fetch(new Request(authUrl, { headers: { cookie: oldSession.cookie } }));
  assert.equal(oauthGet.status, 200);
  const oauthGetHtml = await oauthGet.text();
  assert.ok(oauthGetHtml.includes('name="owner_token"'), "OAuth GET must require owner_token after rotation");
  assert.ok(!oauthGetHtml.includes("サインイン済み"), "OAuth GET must not show signed-in for rotated Cookie");

  const oauthCsrf = /name="csrf_token" value="([^"]+)"/.exec(oauthGetHtml)?.[1] as string;
  const oauthSetCookies =
    (oauthGet.headers as Headers & { getSetCookie?: () => string[] }).getSetCookie?.() ??
    [oauthGet.headers.get("set-cookie") ?? ""];
  const oauthCsrfCookie = oauthSetCookies
    .find((c) => c.startsWith("ctxbase_oauth_csrf="))!
    .split(";")[0] as string;

  const oauthPost = await workerAfter.fetch(
    new Request(`${ORIGIN}/oauth/authorize`, {
      method: "POST",
      headers: {
        "content-type": "application/x-www-form-urlencoded",
        origin: ORIGIN,
        cookie: `${oldSession.cookie}; ${oauthCsrfCookie}`,
      },
      body: new URLSearchParams({
        csrf_token: oauthCsrf,
        client_id: regClientId,
        redirect_uri: "https://client.example/cb",
        state: "s1",
        code_challenge: challenge,
        resource: `${ORIGIN}/mcp/bob`,
        owner_session: "1",
      }).toString(),
      redirect: "manual",
    }),
  );
  assert.equal(oauthPost.status, 401, "OAuth POST with old Cookie must be rejected with 401");
  const oauthPostHtml = await oauthPost.text();
  assert.ok(oauthPostHtml.includes('data-error="session_expired"'));
});

test("regression: zero-R2 fast path eliminated — revoked Cookie and corrupt config NEVER read spaces/shared.md on ?preview=shared", async () => {
  const inner = new InMemoryStorage();
  await seedConfigV2(inner, 0);
  await inner.put(
    "spaces/shared.md",
    renderFile("# shared\n\n絶対に漏らしてはいけない記憶本文", [
      { id: "ent_sec_1", at: "2026-12-10T00:00:00.000Z", via: "alice", body: "機密追記1" },
    ]),
  );

  const r2Gets: string[] = [];
  const spyStorage: StoragePort = {
    async get(k) {
      r2Gets.push(k);
      return inner.get(k);
    },
    async put(k, v) {
      return inner.put(k, v);
    },
    async delete(k) {
      return inner.delete(k);
    },
    async list(p) {
      return inner.list(p);
    },
    async listDetailed(p) {
      return inner.listDetailed(p);
    },
    async getVersioned(k) {
      r2Gets.push(k);
      return inner.getVersioned(k);
    },
    async putVersioned(k, v, e) {
      return inner.putVersioned(k, v, e);
    },
  };

  const ownerHash = await sha256Hex(OWNER_TOKEN);
  const makeWorker = () =>
    createWorker({
      storage: spyStorage,
      configProvider: new StorageConfigProvider(spyStorage, { ownerTokenHash: ownerHash }),
      oauthSecret: OAUTH_SECRET,
    });

  // Obtain valid session at epoch 0
  const sess = await loginViaBrowser(makeWorker());

  // Case 1: Revoke all sessions -> GET /setup/status?preview=shared MUST NOT touch spaces/shared.md
  const rev = await makeWorker().fetch(
    new Request(`${ORIGIN}/setup/session/revoke-all`, {
      method: "POST",
      headers: { authorization: `Bearer ${OWNER_TOKEN}`, "content-type": "application/json" },
      body: JSON.stringify({}),
    }),
  );
  assert.equal(rev.status, 200);

  r2Gets.splice(0);
  const prevRevoked = await makeWorker().fetch(
    new Request(`${ORIGIN}/setup/status?preview=shared`, { headers: { cookie: sess.cookie } }),
  );
  assert.equal(prevRevoked.status, 401);
  assert.equal(((await prevRevoked.json()) as { error: string }).error, "session_expired");
  assert.ok(!r2Gets.includes("spaces/shared.md"), `spaces/shared.md must not be read on revoked cookie: ${r2Gets.join(", ")}`);

  // Case 2: Corrupt _system/config.json -> Cookie refused everywhere, NEVER reads spaces/shared.md; Bearer diagnostics still works
  await inner.put(SYSTEM_CONFIG_KEY, "{not valid json");
  r2Gets.splice(0);
  const prevBroken = await makeWorker().fetch(
    new Request(`${ORIGIN}/setup/status?preview=shared`, { headers: { cookie: sess.cookie } }),
  );
  assert.equal(prevBroken.status, 503);
  assert.equal(((await prevBroken.json()) as { error: string }).error, "config_invalid");
  assert.ok(!r2Gets.includes("spaces/shared.md"), "spaces/shared.md must not be read when config is invalid");

  // GET /setup with Cookie on broken config also fails closed (503) instead of serving authed shell
  const pageBroken = await makeWorker().fetch(
    new Request(`${ORIGIN}/setup`, { headers: { cookie: sess.cookie } }),
  );
  assert.equal(pageBroken.status, 503);

  // Diagnostics & recovery with Owner Bearer token STILL succeed!
  const diag = await makeWorker().fetch(
    new Request(`${ORIGIN}/setup/diagnostics`, { headers: { authorization: `Bearer ${OWNER_TOKEN}` } }),
  );
  assert.equal(diag.status, 200);
  assert.equal(((await diag.json()) as { configState: string }).configState, "invalid");
});

test("integration: CLI `npm run admin -- session revoke-all` and `reset-owner-token --dry-run`", async () => {
  const storage = new InMemoryStorage();
  await seedConfigV2(storage, 0);
  const ownerHash = await sha256Hex(OWNER_TOKEN);
  const provider = new StorageConfigProvider(storage, { ownerTokenHash: ownerHash });
  const worker = createWorker({ storage, configProvider: provider, oauthSecret: OAUTH_SECRET });

  // Obtain browser session
  const browserSess = await loginViaBrowser(worker);

  const server = createServer(async (req, res) => {
    const chunks: Buffer[] = [];
    for await (const c of req) chunks.push(c as Buffer);
    const body = Buffer.concat(chunks);
    const request = new Request(`http://${req.headers.host || "127.0.0.1"}${req.url}`, {
      method: req.method,
      headers: req.headers as Record<string, string>,
      body: body.length ? body : undefined,
    });
    const response = await worker.fetch(request);
    const resHeaders: Record<string, string | string[]> = {};
    response.headers.forEach((v, k) => {
      if (k !== "set-cookie") resHeaders[k] = v;
    });
    const setCookies = (response.headers as Headers & { getSetCookie?: () => string[] }).getSetCookie?.() ?? [];
    if (setCookies.length > 0) resHeaders["set-cookie"] = setCookies;
    res.writeHead(response.status, resHeaders);
    res.end(Buffer.from(await response.arrayBuffer()));
  });
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
  const { port } = server.address() as AddressInfo;
  const baseUrl = `http://127.0.0.1:${port}`;
  const root = fileURLToPath(new URL("../../", import.meta.url));

  try {
    const { stdout } = await execFileAsync("node", ["scripts/admin.mjs", "session", "revoke-all", "--yes"], {
      cwd: root,
      encoding: "utf8",
      env: { ...process.env, CTXBASE_URL: baseUrl, CTXBASE_OWNER_TOKEN: OWNER_TOKEN },
    });
    assert.ok(stdout.includes("ownerSessionEpoch=1"), `unexpected CLI output: ${stdout}`);

    // Browser session is now invalidated
    const afterRes = await worker.fetch(
      new Request(`${ORIGIN}/setup/status`, { headers: { cookie: browserSess.cookie } }),
    );
    assert.equal(afterRes.status, 401);
    assert.equal(((await afterRes.json()) as { error: string }).error, "session_expired");

    // reset-owner-token --dry-run mentions session invalidation and diagnostics (without generating tokens)
    const fakeWranglerDir = mkdtempSync(join(tmpdir(), "ctxbase-session-fw-"));
    const fakeWranglerPath = join(fakeWranglerDir, "fake-wrangler.mjs");
    writeFileSync(
      fakeWranglerPath,
      `const args = process.argv.slice(2);
if (args[0] === "whoami") { console.log(JSON.stringify({ loggedIn: true, accounts: [{ id: "acc_test", name: "Test" }] })); process.exit(0); }
process.exit(1);
`,
      "utf8",
    );
    try {
      const resetOut = execFileSync("node", ["scripts/reset-owner-token.mjs", "--dry-run"], {
        cwd: root,
        encoding: "utf8",
        env: { ...process.env, CTXBASE_WRANGLER_BIN: fakeWranglerPath },
      });
      assert.ok(resetOut.includes("全ブラウザセッション"));
      assert.ok(resetOut.includes("npm run admin -- diagnostics"));
      assert.ok(!resetOut.includes("ctxo_"), "dry-run must not generate or display a token");
    } finally {
      rmSync(fakeWranglerDir, { recursive: true, force: true });
    }
  } finally {
    server.closeAllConnections?.();
    server.close();
  }
});

test("integration: multi-isolate cache reload accepts freshly bumped epoch while rejecting old epoch", async () => {
  const storage = new InMemoryStorage();
  await seedConfigV2(storage, 0);
  const ownerHash = await sha256Hex(OWNER_TOKEN);

  const cacheIsolateA: ConfigCacheBox = { entry: null };
  const cacheIsolateB: ConfigCacheBox = { entry: null };

  const workerA = createWorker({
    storage,
    configProvider: new StorageConfigProvider(storage, { ownerTokenHash: ownerHash, sharedCache: cacheIsolateA }),
    oauthSecret: OAUTH_SECRET,
  });
  const workerB = createWorker({
    storage,
    configProvider: new StorageConfigProvider(storage, { ownerTokenHash: ownerHash, sharedCache: cacheIsolateB }),
    oauthSecret: OAUTH_SECRET,
  });

  // Warm isolate B's 3s cache at epoch 0
  const oldSess = await loginViaBrowser(workerB);
  const warmB = await workerB.fetch(
    new Request(`${ORIGIN}/setup/status?lite=1`, { headers: { cookie: oldSess.cookie } }),
  );
  assert.equal(warmB.status, 200);

  // Isolate A bumps epoch to 1 and signs in with a brand-new epoch-1 cookie
  const revA = await workerA.fetch(
    new Request(`${ORIGIN}/setup/session/revoke-all`, {
      method: "POST",
      headers: { authorization: `Bearer ${OWNER_TOKEN}`, "content-type": "application/json" },
      body: JSON.stringify({}),
    }),
  );
  assert.equal(revA.status, 200);
  const newSess = await loginViaBrowser(workerA);

  // Isolate B receives the new epoch-1 cookie while its cache still has epoch 0 -> forces 1 reload -> 200!
  const newOnB = await workerB.fetch(
    new Request(`${ORIGIN}/setup/status?lite=1`, { headers: { cookie: newSess.cookie } }),
  );
  assert.equal(newOnB.status, 200);
  assert.equal(((await newOnB.json()) as { ownerSessionEpoch: number }).ownerSessionEpoch, 1);

  // Now isolate B's cache is at epoch 1 -> old epoch-0 cookie is immediately rejected!
  const oldOnB = await workerB.fetch(
    new Request(`${ORIGIN}/setup/status?lite=1`, { headers: { cookie: oldSess.cookie } }),
  );
  assert.equal(oldOnB.status, 401);
  assert.equal(((await oldOnB.json()) as { error: string }).error, "session_expired");
});
