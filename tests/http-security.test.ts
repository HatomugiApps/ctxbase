import assert from "node:assert/strict";
import { test } from "node:test";

import {
  InMemoryStorage,
  renderFile,
  sha256Hex,
  type CtxbaseConfig,
  type StoragePort,
} from "../src/core/index.js";
import {
  applySecurityHeaders,
  buildOAuthCsp,
  buildSetupCsp,
  cacheControlForRoute,
  verifySameOrigin,
} from "../src/worker/http-security.js";
import { createWorker, type WorkerHandle } from "../src/worker/index.js";
import type { RateLimiterBinding, RateLimiterBindings } from "../src/worker/rate-limit.js";

const ORIGIN = "https://ctxbase.example.test";
const HTTP_ORIGIN = "http://127.0.0.1:8787";
const OAUTH_SECRET = "http-security-test-secret-0123456789";
const OWNER_TOKEN = "owner-sec-token";
const ALICE_TOKEN = "alice-sec-token";

async function baseConfig(): Promise<CtxbaseConfig> {
  return {
    ownerTokenSha256: await sha256Hex(OWNER_TOKEN),
    agents: [
      {
        id: "alice",
        tokenSha256: await sha256Hex(ALICE_TOKEN),
        read: ["shared"],
        write: ["shared", "inbox"],
      },
      {
        id: "bob",
        read: ["shared"],
        write: ["shared", "inbox"],
      },
    ],
    archive: { thresholdBytes: 32768, maxEntries: 100, keepEntries: 20 },
  };
}

class CountingLimiter implements RateLimiterBinding {
  private count = 0;
  constructor(private readonly max: number) {}
  async limit(): Promise<{ success: boolean }> {
    this.count++;
    return { success: this.count <= this.max };
  }
}

async function fetchLoginCsrf(
  worker: WorkerHandle,
  base = ORIGIN,
): Promise<{ token: string; cookie: string }> {
  const page = await worker.fetch(new Request(`${base}/setup`));
  const html = await page.text();
  const m = /name="csrf_token" id="login-csrf" value="([^"]+)"/.exec(html);
  assert.ok(m?.[1]);
  const cookie = (page.headers.get("set-cookie") ?? "").split(";")[0] as string;
  return { token: m[1], cookie };
}

async function loginSession(
  worker: WorkerHandle,
  base = ORIGIN,
): Promise<{ cookie: string; csrfToken: string }> {
  const lc = await fetchLoginCsrf(worker, base);
  const res = await worker.fetch(
    new Request(`${base}/setup/login`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        origin: base,
        cookie: lc.cookie,
        "x-ctxbase-csrf": lc.token,
      },
      body: JSON.stringify({ token: OWNER_TOKEN }),
    }),
  );
  assert.equal(res.status, 200);
  const json = (await res.json()) as { csrfToken: string };
  return {
    cookie: (res.headers.get("set-cookie") ?? "").split(";")[0] as string,
    csrfToken: json.csrfToken,
  };
}

function assertBaseSecurityHeaders(res: Response, opts: { isHttps?: boolean; expectNoStore?: boolean } = {}) {
  const isHttps = opts.isHttps ?? true;
  const expectNoStore = opts.expectNoStore ?? true;

  assert.equal(res.headers.get("x-frame-options"), "DENY", "X-Frame-Options must be DENY");
  assert.equal(res.headers.get("referrer-policy"), "no-referrer", "Referrer-Policy must be no-referrer");
  assert.equal(res.headers.get("x-content-type-options"), "nosniff", "X-Content-Type-Options must be nosniff");
  assert.ok(
    (res.headers.get("content-security-policy") ?? "").includes("frame-ancestors 'none'"),
    `CSP must include frame-ancestors 'none', got: ${res.headers.get("content-security-policy")}`,
  );
  assert.ok(res.headers.get("x-request-id"), "every response must carry X-Request-Id");

  if (expectNoStore) {
    assert.equal(res.headers.get("cache-control"), "no-store", "sensitive/error response must be no-store");
  }
  if (isHttps) {
    assert.equal(res.headers.get("strict-transport-security"), "max-age=31536000");
  } else {
    assert.equal(res.headers.get("strict-transport-security"), null);
  }

  // Zero CORS headers
  assert.equal(res.headers.get("access-control-allow-origin"), null);
  assert.equal(res.headers.get("access-control-allow-credentials"), null);
  assert.equal(res.headers.get("access-control-allow-methods"), null);
  assert.equal(res.headers.get("access-control-allow-headers"), null);
}

// ============================================================================
// 1. Unit tests: Origin / Fetch Metadata, CSP builders, Cache-Control, Headers
// ============================================================================

test("unit: verifySameOrigin enforces exact Origin match and Sec-Fetch-Site: same-origin", () => {
  // Exact match without Sec-Fetch-Site
  assert.equal(
    verifySameOrigin(
      new Request(`${ORIGIN}/setup/config`, { method: "POST", headers: { origin: ORIGIN } }),
    ).ok,
    true,
  );
  // Exact match with Sec-Fetch-Site: same-origin
  assert.equal(
    verifySameOrigin(
      new Request(`${ORIGIN}/setup/config`, {
        method: "POST",
        headers: { origin: ORIGIN, "sec-fetch-site": "same-origin" },
      }),
    ).ok,
    true,
  );
  // Missing Origin -> rejected
  assert.equal(
    verifySameOrigin(new Request(`${ORIGIN}/setup/config`, { method: "POST" })).ok,
    false,
  );
  // Different origin / port / scheme / null -> rejected
  for (const badOrigin of [
    "https://evil.example",
    "http://ctxbase.example.test",
    "https://ctxbase.example.test:8443",
    "https://ctxbase.example.test.evil.com",
    "null",
  ]) {
    assert.equal(
      verifySameOrigin(
        new Request(`${ORIGIN}/setup/config`, { method: "POST", headers: { origin: badOrigin } }),
      ).ok,
      false,
      `Origin ${badOrigin} must be rejected`,
    );
  }
  // Sec-Fetch-Site other than same-origin -> rejected even when Origin matches
  for (const badSfs of ["cross-site", "same-site", "none", ""]) {
    assert.equal(
      verifySameOrigin(
        new Request(`${ORIGIN}/setup/config`, {
          method: "POST",
          headers: { origin: ORIGIN, "sec-fetch-site": badSfs },
        }),
      ).ok,
      false,
      `Sec-Fetch-Site ${badSfs} must be rejected`,
    );
  }
  // Native HTML <form method="POST"> under Referrer-Policy: no-referrer sends Origin: null + Sec-Fetch-Site: same-origin:
  // rejected by default, accepted ONLY when allowNullOriginWhenSameOriginFetchSite is opted in AND Sec-Fetch-Site === same-origin.
  const nullSameOriginReq = new Request(`${ORIGIN}/oauth/authorize`, {
    method: "POST",
    headers: { origin: "null", "sec-fetch-site": "same-origin" },
  });
  assert.equal(verifySameOrigin(nullSameOriginReq).ok, false);
  assert.equal(verifySameOrigin(nullSameOriginReq, { allowNullOriginWhenSameOriginFetchSite: true }).ok, true);
  // Origin: null without Sec-Fetch-Site: same-origin MUST stay rejected even with the opt-in
  for (const badSfs of [null, "cross-site", "same-site", "none"]) {
    const hdrs: Record<string, string> = { origin: "null" };
    if (badSfs !== null) hdrs["sec-fetch-site"] = badSfs;
    assert.equal(
      verifySameOrigin(new Request(`${ORIGIN}/oauth/authorize`, { method: "POST", headers: hdrs }), {
        allowNullOriginWhenSameOriginFetchSite: true,
      }).ok,
      false,
      `Origin: null with Sec-Fetch-Site=${String(badSfs)} must be rejected`,
    );
  }
});

test("unit: buildSetupCsp and buildOAuthCsp enforce strict directives and redirect origin allowlist", () => {
  const setupCsp = buildSetupCsp("nonce123");
  assert.ok(setupCsp.includes("default-src 'none'"));
  assert.ok(setupCsp.includes("script-src 'nonce-nonce123'"));
  assert.ok(setupCsp.includes("form-action 'self'"));
  assert.ok(setupCsp.includes("frame-ancestors 'none'"));

  const oauthCsp = buildOAuthCsp(ORIGIN, "https://client.example/callback?x=1");
  assert.ok(oauthCsp.includes("default-src 'none'"));
  assert.ok(oauthCsp.includes("style-src 'unsafe-inline'"));
  assert.ok(!oauthCsp.includes("script-src"));
  assert.ok(oauthCsp.includes("form-action 'self' https://client.example"));
  assert.ok(oauthCsp.includes("frame-ancestors 'none'"));

  // Disallowed scheme (http non-localhost / javascript:) never enters form-action
  const badRedirectCsp = buildOAuthCsp(ORIGIN, "http://evil.example/cb");
  assert.ok(badRedirectCsp.includes("form-action 'self';"));
  assert.ok(!badRedirectCsp.includes("evil.example"));

  const jsRedirectCsp = buildOAuthCsp(ORIGIN, "javascript:alert(1)");
  assert.ok(jsRedirectCsp.includes("form-action 'self';"));
});

test("unit: cacheControlForRoute allows public max-age=300 ONLY for 2xx OAuth metadata", () => {
  assert.equal(cacheControlForRoute("/.well-known/oauth-authorization-server", 200), "public, max-age=300");
  assert.equal(cacheControlForRoute("/.well-known/oauth-protected-resource", 200), "public, max-age=300");
  assert.equal(cacheControlForRoute("/.well-known/oauth-protected-resource/mcp/alice", 200), "public, max-age=300");
  // Error on metadata must still be no-store!
  assert.equal(cacheControlForRoute("/.well-known/oauth-protected-resource/mcp/unknown", 404), "no-store");
  assert.equal(cacheControlForRoute("/.well-known/oauth-authorization-server", 429), "no-store");
  assert.equal(cacheControlForRoute("/.well-known/oauth-authorization-server", 500), "no-store");
  // All sensitive/management/OAuth endpoints are no-store
  for (const p of ["/setup", "/setup/status", "/setup/export", "/export", "/setup/diagnostics", "/oauth/authorize", "/oauth/token", "/mcp"]) {
    assert.equal(cacheControlForRoute(p, 200), "no-store", `${p} must be no-store`);
  }
});

test("unit: applySecurityHeaders strips CORS headers and sets HSTS only on HTTPS", () => {
  const raw = new Response("ok", {
    status: 200,
    headers: { "access-control-allow-origin": "*" },
  });
  const httpsRes = applySecurityHeaders(raw, { url: new URL(`${ORIGIN}/health`), requestId: "req-1" });
  assertBaseSecurityHeaders(httpsRes, { isHttps: true });

  const httpRes = applySecurityHeaders(new Response("ok", { status: 200 }), {
    url: new URL(`${HTTP_ORIGIN}/health`),
    requestId: "req-2",
  });
  assertBaseSecurityHeaders(httpRes, { isHttps: false });
});

// ============================================================================
// 2. Integration: Cookie CSRF/Origin, logout protection, Bearer vs Cookie
// ============================================================================

test("integration: Cookie mutations and POST /setup/logout enforce Origin, Sec-Fetch-Site, and session-bound CSRF", async () => {
  const worker = createWorker({
    storage: new InMemoryStorage(),
    config: await baseConfig(),
    oauthSecret: OAUTH_SECRET,
  });

  const sessA = await loginSession(worker);
  const sessB = await loginSession(worker);
  const st = (await (
    await worker.fetch(new Request(`${ORIGIN}/setup/status?lite=1`, { headers: { cookie: sessA.cookie } }))
  ).json()) as { configVersion: string; csrfToken: string };
  assert.equal(st.csrfToken, sessA.csrfToken, "/setup/status must return session-bound csrfToken");

  // 1. Cross-Origin POST /setup/config -> 403 origin_mismatch
  const crossOriginCfg = await worker.fetch(
    new Request(`${ORIGIN}/setup/config`, {
      method: "POST",
      headers: {
        cookie: sessA.cookie,
        origin: "https://evil.example",
        "x-ctxbase-csrf": sessA.csrfToken,
        "content-type": "application/json",
      },
      body: JSON.stringify({ expectedConfigVersion: st.configVersion, extraBlockLiterals: ["bad"] }),
    }),
  );
  assert.equal(crossOriginCfg.status, 403);
  assert.equal(((await crossOriginCfg.json()) as { error: string }).error, "origin_mismatch");
  assertBaseSecurityHeaders(crossOriginCfg);

  // 2. Missing Origin -> 403 origin_mismatch
  const missingOriginCfg = await worker.fetch(
    new Request(`${ORIGIN}/setup/config`, {
      method: "POST",
      headers: {
        cookie: sessA.cookie,
        "x-ctxbase-csrf": sessA.csrfToken,
        "content-type": "application/json",
      },
      body: JSON.stringify({ expectedConfigVersion: st.configVersion, extraBlockLiterals: ["bad"] }),
    }),
  );
  assert.equal(missingOriginCfg.status, 403);
  assert.equal(((await missingOriginCfg.json()) as { error: string }).error, "origin_mismatch");

  // 3. Sec-Fetch-Site: cross-site -> 403 origin_mismatch
  const crossSiteCfg = await worker.fetch(
    new Request(`${ORIGIN}/setup/config`, {
      method: "POST",
      headers: {
        cookie: sessA.cookie,
        origin: ORIGIN,
        "sec-fetch-site": "cross-site",
        "x-ctxbase-csrf": sessA.csrfToken,
        "content-type": "application/json",
      },
      body: JSON.stringify({ expectedConfigVersion: st.configVersion, extraBlockLiterals: ["bad"] }),
    }),
  );
  assert.equal(crossSiteCfg.status, 403);
  assert.equal(((await crossSiteCfg.json()) as { error: string }).error, "origin_mismatch");

  // 4. Missing X-Ctxbase-CSRF -> 403 csrf_failed (with reload guidance)
  const missingCsrf = await worker.fetch(
    new Request(`${ORIGIN}/setup/config`, {
      method: "POST",
      headers: {
        cookie: sessA.cookie,
        origin: ORIGIN,
        "sec-fetch-site": "same-origin",
        "content-type": "application/json",
      },
      body: JSON.stringify({ expectedConfigVersion: st.configVersion, extraBlockLiterals: ["bad"] }),
    }),
  );
  assert.equal(missingCsrf.status, 403);
  const missingCsrfJson = (await missingCsrf.json()) as { error: string; message: string };
  assert.equal(missingCsrfJson.error, "csrf_failed");
  assert.ok(missingCsrfJson.message.includes("再読み込み"));
  assertBaseSecurityHeaders(missingCsrf);

  // 5. CSRF token from another session (sessB) with sessA's Cookie -> 403 csrf_failed
  const otherSessionCsrf = await worker.fetch(
    new Request(`${ORIGIN}/setup/config`, {
      method: "POST",
      headers: {
        cookie: sessA.cookie,
        origin: ORIGIN,
        "x-ctxbase-csrf": sessB.csrfToken,
        "content-type": "application/json",
      },
      body: JSON.stringify({ expectedConfigVersion: st.configVersion, extraBlockLiterals: ["bad"] }),
    }),
  );
  assert.equal(otherSessionCsrf.status, 403);
  assert.equal(((await otherSessionCsrf.json()) as { error: string }).error, "csrf_failed");

  // 6. Valid Origin + Sec-Fetch-Site: same-origin + matching CSRF -> 200
  const okCfg = await worker.fetch(
    new Request(`${ORIGIN}/setup/config?lite=1`, {
      method: "POST",
      headers: {
        cookie: sessA.cookie,
        origin: ORIGIN,
        "sec-fetch-site": "same-origin",
        "x-ctxbase-csrf": sessA.csrfToken,
        "content-type": "application/json",
      },
      body: JSON.stringify({ expectedConfigVersion: st.configVersion, extraBlockLiterals: ["ok-word"] }),
    }),
  );
  assert.equal(okCfg.status, 200);
  assertBaseSecurityHeaders(okCfg);

  // 7. POST /setup/logout rejects cross-Origin and missing CSRF (does NOT clear cookie)
  const logoutCrossOrigin = await worker.fetch(
    new Request(`${ORIGIN}/setup/logout`, {
      method: "POST",
      headers: {
        cookie: sessA.cookie,
        origin: "https://evil.example",
        "x-ctxbase-csrf": sessA.csrfToken,
      },
    }),
  );
  assert.equal(logoutCrossOrigin.status, 403);
  assert.equal(((await logoutCrossOrigin.json()) as { error: string }).error, "origin_mismatch");
  assert.equal(logoutCrossOrigin.headers.get("set-cookie"), null);

  const logoutNoCsrf = await worker.fetch(
    new Request(`${ORIGIN}/setup/logout`, {
      method: "POST",
      headers: { cookie: sessA.cookie, origin: ORIGIN },
    }),
  );
  assert.equal(logoutNoCsrf.status, 403);
  assert.equal(((await logoutNoCsrf.json()) as { error: string }).error, "csrf_failed");
  assert.equal(logoutNoCsrf.headers.get("set-cookie"), null);

  // Valid logout succeeds and clears cookie
  const logoutOk = await worker.fetch(
    new Request(`${ORIGIN}/setup/logout`, {
      method: "POST",
      headers: { cookie: sessA.cookie, origin: ORIGIN, "x-ctxbase-csrf": sessA.csrfToken },
    }),
  );
  assert.equal(logoutOk.status, 200);
  assert.ok((logoutOk.headers.get("set-cookie") ?? "").includes("Max-Age=0"));
});

test("integration: Bearer CLI is CSRF-exempt; Cookie + valid Bearer = CLI, Cookie + invalid Bearer still enforces Origin/CSRF", async () => {
  const worker = createWorker({
    storage: new InMemoryStorage(),
    config: await baseConfig(),
    oauthSecret: OAUTH_SECRET,
  });

  const sess = await loginSession(worker);

  // 1. Bearer-only CLI without Origin or CSRF -> 200
  const cliOnly = await worker.fetch(
    new Request(`${ORIGIN}/setup/blocktest`, {
      method: "POST",
      headers: { authorization: `Bearer ${OWNER_TOKEN}`, "content-type": "application/json" },
      body: JSON.stringify({ text: "hello" }),
    }),
  );
  assert.equal(cliOnly.status, 200);

  // 2. Cookie + valid Owner Bearer without Origin or CSRF -> treated as CLI -> 200
  const cookieAndValidBearer = await worker.fetch(
    new Request(`${ORIGIN}/setup/blocktest`, {
      method: "POST",
      headers: {
        authorization: `Bearer ${OWNER_TOKEN}`,
        cookie: sess.cookie,
        "content-type": "application/json",
      },
      body: JSON.stringify({ text: "hello" }),
    }),
  );
  assert.equal(cookieAndValidBearer.status, 200);

  // 3. Cookie + INVALID Bearer without Origin -> NOT CLI, rejected with 403 origin_mismatch
  const cookieAndInvalidBearerNoOrigin = await worker.fetch(
    new Request(`${ORIGIN}/setup/blocktest`, {
      method: "POST",
      headers: {
        authorization: "Bearer bogus-token",
        cookie: sess.cookie,
        "content-type": "application/json",
      },
      body: JSON.stringify({ text: "hello" }),
    }),
  );
  assert.equal(cookieAndInvalidBearerNoOrigin.status, 403);
  assert.equal(((await cookieAndInvalidBearerNoOrigin.json()) as { error: string }).error, "origin_mismatch");

  // 4. Cookie + agent Bearer + same Origin without CSRF -> NOT CLI, rejected with 403 csrf_failed
  const cookieAndAgentBearerNoCsrf = await worker.fetch(
    new Request(`${ORIGIN}/setup/blocktest`, {
      method: "POST",
      headers: {
        authorization: `Bearer ${ALICE_TOKEN}`,
        cookie: sess.cookie,
        origin: ORIGIN,
        "content-type": "application/json",
      },
      body: JSON.stringify({ text: "hello" }),
    }),
  );
  assert.equal(cookieAndAgentBearerNoCsrf.status, 403);
  assert.equal(((await cookieAndAgentBearerNoCsrf.json()) as { error: string }).error, "csrf_failed");
});

test("integration: login and OAuth authorize enforce Origin, double-submit CSRF, CSP, and explicit OAuth consent", async () => {
  const worker = createWorker({
    storage: new InMemoryStorage(),
    config: await baseConfig(),
    oauthSecret: OAUTH_SECRET,
  });

  // --- Login ---
  const loginCsrf = await fetchLoginCsrf(worker);
  // Cross-origin login rejected
  const loginBadOrigin = await worker.fetch(
    new Request(`${ORIGIN}/setup/login`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        origin: "https://evil.example",
        cookie: loginCsrf.cookie,
        "x-ctxbase-csrf": loginCsrf.token,
      },
      body: JSON.stringify({ token: OWNER_TOKEN }),
    }),
  );
  assert.equal(loginBadOrigin.status, 403);
  assert.equal(((await loginBadOrigin.json()) as { error: string }).error, "origin_mismatch");

  // Missing double-submit CSRF rejected
  const loginNoCsrf = await worker.fetch(
    new Request(`${ORIGIN}/setup/login`, {
      method: "POST",
      headers: { "content-type": "application/json", origin: ORIGIN },
      body: JSON.stringify({ token: OWNER_TOKEN }),
    }),
  );
  assert.equal(loginNoCsrf.status, 403);
  assert.equal(((await loginNoCsrf.json()) as { error: string }).error, "csrf_failed");

  // --- OAuth authorize ---
  const regRes = await worker.fetch(
    new Request(`${ORIGIN}/oauth/register`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ redirect_uris: ["https://client.example/callback"], client_name: "SecTest" }),
    }),
  );
  assert.equal(regRes.status, 201);
  const oauthClientId = ((await regRes.json()) as { client_id: string }).client_id;

  const authUrl = `${ORIGIN}/oauth/authorize?${new URLSearchParams({
    response_type: "code",
    client_id: oauthClientId,
    redirect_uri: "https://client.example/callback",
    state: "st1",
    code_challenge: "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
    code_challenge_method: "S256",
    resource: `${ORIGIN}/mcp/bob`,
  }).toString()}`;

  // Even when signed in, GET /oauth/authorize NEVER auto-approves (returns 200 consent page)
  const sess = await loginSession(worker);
  const oauthGet = await worker.fetch(new Request(authUrl, { headers: { cookie: sess.cookie } }));
  assert.equal(oauthGet.status, 200);
  assertBaseSecurityHeaders(oauthGet);
  const oauthCsp = oauthGet.headers.get("content-security-policy") ?? "";
  assert.ok(oauthCsp.includes("default-src 'none'"));
  assert.ok(oauthCsp.includes("style-src 'unsafe-inline'"));
  assert.ok(oauthCsp.includes("form-action 'self' https://client.example"));
  assert.ok(oauthCsp.includes("frame-ancestors 'none'"));
  const oauthHtml = await oauthGet.text();
  assert.ok(oauthHtml.includes('type="submit"'));
  assert.ok(oauthHtml.includes("--blue: #0017c1"), "OAuth screen should use DADS tokens");

  // Cross-origin POST /oauth/authorize rejected (403 origin_mismatch)
  const oauthCsrf = /name="csrf_token" value="([^"]+)"/.exec(oauthHtml)?.[1] as string;
  const oauthCsrfCookie = (oauthGet.headers.get("set-cookie") ?? "").split(";")[0] as string;

  const oauthCrossOrigin = await worker.fetch(
    new Request(`${ORIGIN}/oauth/authorize`, {
      method: "POST",
      headers: {
        "content-type": "application/x-www-form-urlencoded",
        origin: "https://evil.example",
        cookie: `${sess.cookie}; ${oauthCsrfCookie}`,
      },
      body: new URLSearchParams({
        csrf_token: oauthCsrf,
        client_id: oauthClientId,
        redirect_uri: "https://client.example/callback",
        state: "st1",
        code_challenge: "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
        resource: `${ORIGIN}/mcp/bob`,
        owner_session: "1",
      }).toString(),
      redirect: "manual",
    }),
  );
  assert.equal(oauthCrossOrigin.status, 403);
  assertBaseSecurityHeaders(oauthCrossOrigin);
  assert.ok((await oauthCrossOrigin.text()).includes('data-error="origin_mismatch"'));

  // Using login CSRF token on OAuth endpoint is rejected (scope binding)
  const oauthWrongScopeCsrf = await worker.fetch(
    new Request(`${ORIGIN}/oauth/authorize`, {
      method: "POST",
      headers: {
        "content-type": "application/x-www-form-urlencoded",
        origin: ORIGIN,
        cookie: `${sess.cookie}; ctxbase_oauth_csrf=${loginCsrf.token}`,
      },
      body: new URLSearchParams({
        csrf_token: loginCsrf.token,
        client_id: oauthClientId,
        redirect_uri: "https://client.example/callback",
        state: "st1",
        code_challenge: "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
        resource: `${ORIGIN}/mcp/bob`,
        owner_session: "1",
      }).toString(),
      redirect: "manual",
    }),
  );
  assert.equal(oauthWrongScopeCsrf.status, 403);
  assert.ok((await oauthWrongScopeCsrf.text()).includes('data-error="csrf_failed"'));
});

test("integration: OPTIONS returns 405 with zero CORS headers, OAuth metadata is cacheable (300s), sensitive routes are no-store", async () => {
  const worker = createWorker({
    storage: new InMemoryStorage(),
    config: await baseConfig(),
    oauthSecret: OAUTH_SECRET,
  });

  // OPTIONS is 405 everywhere (known and unknown routes) with no CORS headers
  for (const path of [
    "/mcp",
    "/mcp/alice",
    "/setup",
    "/setup/config",
    "/oauth/authorize",
    "/oauth/token",
    "/.well-known/oauth-authorization-server",
    "/nonexistent-cors-probe",
  ]) {
    const res = await worker.fetch(
      new Request(`${ORIGIN}${path}`, {
        method: "OPTIONS",
        headers: {
          origin: "https://evil.example",
          "access-control-request-method": "POST",
        },
      }),
    );
    assert.equal(res.status, 405, `OPTIONS ${path} must be 405`);
    assertBaseSecurityHeaders(res);
  }

  // OAuth discovery metadata allows max-age=300 public caching on 200
  for (const metaPath of [
    "/.well-known/oauth-authorization-server",
    "/.well-known/oauth-protected-resource",
    "/.well-known/oauth-protected-resource/mcp/alice",
  ]) {
    const res = await worker.fetch(new Request(`${ORIGIN}${metaPath}`));
    assert.equal(res.status, 200);
    assertBaseSecurityHeaders(res, { expectNoStore: false });
    assert.equal(res.headers.get("cache-control"), "public, max-age=300");
  }

  // Sensitive routes are always no-store
  const ownerAuth = { authorization: `Bearer ${OWNER_TOKEN}` };
  for (const [path, headers] of [
    ["/setup", ownerAuth],
    ["/setup/status", ownerAuth],
    ["/setup/export", ownerAuth],
    ["/export", ownerAuth],
    ["/setup/diagnostics", ownerAuth],
  ] as const) {
    const res = await worker.fetch(new Request(`${ORIGIN}${path}`, { headers }));
    assert.equal(res.status, 200, `GET ${path} should be 200`);
    assertBaseSecurityHeaders(res, { expectNoStore: true });
  }
});

test("integration: ALL error responses (400, 401, 403, 404, 429, 500) carry security headers, Cache-Control: no-store, and X-Request-Id", async () => {
  const inner = new InMemoryStorage();
  await inner.put("spaces/shared.md", renderFile("# shared", []));
  let failStorage = false;
  const throwingStorage: StoragePort = {
    async get(k) {
      if (failStorage) throw new Error("INTERNAL_SECRET_DB_STACK_TRACE");
      return inner.get(k);
    },
    async put(k, v) {
      return inner.put(k, v);
    },
    async delete(k) {
      return inner.delete(k);
    },
    async list(p) {
      if (failStorage) throw new Error("INTERNAL_SECRET_DB_STACK_TRACE");
      return inner.list(p);
    },
    async listDetailed(p) {
      return inner.listDetailed(p);
    },
    async getVersioned(k) {
      return inner.getVersioned(k);
    },
    async putVersioned(k, v, e) {
      return inner.putVersioned(k, v, e);
    },
  };

  const rateLimiters: RateLimiterBindings = {
    PUBLIC_RATE_LIMITER: new CountingLimiter(10),
    AUTH_RATE_LIMITER: new CountingLimiter(1),
    MCP_RATE_LIMITER: new CountingLimiter(10),
    EXPENSIVE_RATE_LIMITER: new CountingLimiter(10),
    OWNER_TRANSFER_RATE_LIMITER: new CountingLimiter(10),
  };

  const worker = createWorker({
    storage: throwingStorage,
    config: await baseConfig(),
    oauthSecret: OAUTH_SECRET,
    rateLimiters,
    logger: () => {},
  });

  // 400 Bad Request
  const r400 = await worker.fetch(
    new Request(`${ORIGIN}/setup/blocktest`, {
      method: "POST",
      headers: { authorization: `Bearer ${OWNER_TOKEN}`, "content-type": "application/json" },
      body: JSON.stringify({ text: 123 }),
    }),
  );
  assert.equal(r400.status, 400);
  assertBaseSecurityHeaders(r400);

  // 401 Unauthorized
  const r401 = await worker.fetch(new Request(`${ORIGIN}/setup/status`));
  assert.equal(r401.status, 401);
  assertBaseSecurityHeaders(r401);

  // 403 Forbidden (Origin mismatch on login)
  const r403 = await worker.fetch(
    new Request(`${ORIGIN}/setup/login`, {
      method: "POST",
      headers: { "content-type": "application/json", origin: "https://evil.example" },
      body: JSON.stringify({ token: OWNER_TOKEN }),
    }),
  );
  assert.equal(r403.status, 403);
  assertBaseSecurityHeaders(r403);

  // 404 Not Found (both unknown route and unknown OAuth metadata agent)
  const r404a = await worker.fetch(new Request(`${ORIGIN}/does-not-exist`));
  assert.equal(r404a.status, 404);
  assertBaseSecurityHeaders(r404a);

  const r404b = await worker.fetch(
    new Request(`${ORIGIN}/.well-known/oauth-protected-resource/mcp/no-such-agent`),
  );
  assert.equal(r404b.status, 404);
  assertBaseSecurityHeaders(r404b);

  // 429 Too Many Requests (2nd call to AUTH_RATE_LIMITER with limit=1)
  const r429 = await worker.fetch(
    new Request(`${ORIGIN}/setup/login`, {
      method: "POST",
      headers: { "content-type": "application/json", origin: ORIGIN },
      body: JSON.stringify({ token: "wrong" }),
    }),
  );
  assert.equal(r429.status, 429);
  assert.equal(r429.headers.get("retry-after"), "60");
  assertBaseSecurityHeaders(r429);

  // 500 Internal Server Error (forced unexpected exception; must NOT echo internal details!)
  failStorage = true;
  const r500 = await worker.fetch(
    new Request(`${ORIGIN}/setup/status`, {
      headers: { authorization: `Bearer ${OWNER_TOKEN}` },
    }),
  );
  assert.equal(r500.status, 500);
  assertBaseSecurityHeaders(r500);
  const r500Text = await r500.text();
  assert.ok(!r500Text.includes("INTERNAL_SECRET_DB_STACK_TRACE"));
  assert.equal((JSON.parse(r500Text) as { error: string }).error, "internal_error");
});
