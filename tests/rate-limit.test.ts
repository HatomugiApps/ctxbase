import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";

import { InMemoryStorage, renderFile, sha256Hex, type CtxbaseConfig } from "../src/core/index.js";
import type { StructuredLogEntry } from "../src/worker/http.js";
import { createWorker } from "../src/worker/index.js";
import {
  ALL_RATE_LIMIT_BINDING_NAMES,
  RATE_LIMIT_SPECS,
  inspectRateLimitBindings,
  type RateLimiterBinding,
  type RateLimiterBindings,
} from "../src/worker/rate-limit.js";

const ORIGIN = "https://ctxbase.example.test";
const OAUTH_SECRET = "test-oauth-secret";

class FakeRateLimiter implements RateLimiterBinding {
  readonly counts = new Map<string, number>();
  readonly keys: string[] = [];

  constructor(private readonly maxPerKey: number) {}

  async limit({ key }: { key: string }): Promise<{ success: boolean }> {
    this.keys.push(key);
    const next = (this.counts.get(key) ?? 0) + 1;
    this.counts.set(key, next);
    return { success: next <= this.maxPerKey };
  }

  totalCalls(): number {
    return this.keys.length;
  }
}

function makeFakeBindings(limits?: Partial<Record<keyof RateLimiterBindings, number>>): {
  bindings: RateLimiterBindings;
  fakes: Record<keyof RateLimiterBindings, FakeRateLimiter>;
} {
  const fakes: Record<keyof RateLimiterBindings, FakeRateLimiter> = {
    PUBLIC_RATE_LIMITER: new FakeRateLimiter(limits?.PUBLIC_RATE_LIMITER ?? 60),
    AUTH_RATE_LIMITER: new FakeRateLimiter(limits?.AUTH_RATE_LIMITER ?? 20),
    MCP_RATE_LIMITER: new FakeRateLimiter(limits?.MCP_RATE_LIMITER ?? 180),
    EXPENSIVE_RATE_LIMITER: new FakeRateLimiter(limits?.EXPENSIVE_RATE_LIMITER ?? 30),
    OWNER_TRANSFER_RATE_LIMITER: new FakeRateLimiter(limits?.OWNER_TRANSFER_RATE_LIMITER ?? 600),
  };
  return { bindings: fakes, fakes };
}

async function baseConfig(): Promise<CtxbaseConfig> {
  return {
    ownerTokenSha256: await sha256Hex("owner-token"),
    agents: [
      {
        id: "alice",
        tokenSha256: await sha256Hex("alice-token"),
        read: ["shared"],
        write: ["shared", "inbox"],
      },
      {
        id: "bob",
        tokenSha256: await sha256Hex("bob-token"),
        read: ["shared"],
        write: ["shared", "inbox"],
      },
    ],
    archive: { thresholdBytes: 32768, maxEntries: 100, keepEntries: 20 },
  };
}

test("wrangler.toml declares all 5 fixed Rate Limiting bindings (namespace_id 1001-1005, period 60)", () => {
  const toml = readFileSync("wrangler.toml", "utf8");
  for (const spec of Object.values(RATE_LIMIT_SPECS)) {
    assert.ok(toml.includes(`name = "${spec.bindingName}"`), `missing ${spec.bindingName} in wrangler.toml`);
    assert.ok(toml.includes(`namespace_id = "${spec.namespaceId}"`), `missing namespace_id ${spec.namespaceId}`);
    assert.ok(
      toml.includes(`simple = { limit = ${spec.limit}, period = ${spec.periodSeconds} }`),
      `missing limit/period for ${spec.bindingName}`,
    );
  }
});

test("rate limits enforce 429 + Retry-After: 60 on login, OAuth, admin API, export, and MCP search", async () => {
  const storage = new InMemoryStorage();
  await storage.put("spaces/shared.md", renderFile("# shared", []));
  const { bindings, fakes } = makeFakeBindings({
    PUBLIC_RATE_LIMITER: 3,
    AUTH_RATE_LIMITER: 2,
    MCP_RATE_LIMITER: 4,
    EXPENSIVE_RATE_LIMITER: 2,
    OWNER_TRANSFER_RATE_LIMITER: 600,
  });
  const worker = createWorker({
    storage,
    config: await baseConfig(),
    oauthSecret: OAUTH_SECRET,
    rateLimiters: bindings,
  });

  // 1. Login -> AUTH_RATE_LIMITER (limit 2)
  const loginPage = await worker.fetch(
    new Request(`${ORIGIN}/setup`, { headers: { "cf-connecting-ip": "198.51.100.1" } }),
  );
  const loginHtml = await loginPage.text();
  const loginCsrfMatch = /name="csrf_token" id="login-csrf" value="([^"]+)"/.exec(loginHtml);
  assert.ok(loginCsrfMatch?.[1]);
  const loginCsrfCookie = (loginPage.headers.get("set-cookie") ?? "").split(";")[0] as string;
  for (let i = 0; i < 2; i++) {
    const r = await worker.fetch(
      new Request(`${ORIGIN}/setup/login`, {
        method: "POST",
        headers: {
          "content-type": "application/json",
          origin: ORIGIN,
          cookie: loginCsrfCookie,
          "x-ctxbase-csrf": loginCsrfMatch[1],
          "cf-connecting-ip": "198.51.100.1",
        },
        body: JSON.stringify({ token: "wrong" }),
      }),
    );
    assert.equal(r.status, 401);
  }
  const login429 = await worker.fetch(
    new Request(`${ORIGIN}/setup/login`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        origin: ORIGIN,
        cookie: loginCsrfCookie,
        "x-ctxbase-csrf": loginCsrfMatch[1],
        "cf-connecting-ip": "198.51.100.1",
      },
      body: JSON.stringify({ token: "wrong" }),
    }),
  );
  assert.equal(login429.status, 429);
  assert.equal(login429.headers.get("retry-after"), "60");
  assert.ok(login429.headers.get("x-request-id"));
  assert.equal(((await login429.json()) as any).error, "rate_limited");

  // 2. OAuth register -> AUTH_RATE_LIMITER (OAuth JSON format)
  for (let i = 0; i < 2; i++) {
    const r = await worker.fetch(
      new Request(`${ORIGIN}/oauth/register`, {
        method: "POST",
        headers: { "content-type": "application/json", "cf-connecting-ip": "198.51.100.2" },
        body: JSON.stringify({ redirect_uris: ["https://client.example/cb"] }),
      }),
    );
    assert.equal(r.status, 201);
  }
  const oauth429 = await worker.fetch(
    new Request(`${ORIGIN}/oauth/register`, {
      method: "POST",
      headers: { "content-type": "application/json", "cf-connecting-ip": "198.51.100.2" },
      body: JSON.stringify({ redirect_uris: ["https://client.example/cb"] }),
    }),
  );
  assert.equal(oauth429.status, 429);
  assert.equal(oauth429.headers.get("retry-after"), "60");
  const oauth429Json = (await oauth429.json()) as any;
  assert.equal(oauth429Json.error, "temporarily_unavailable");
  assert.ok(typeof oauth429Json.error_description === "string");

  // 3. Admin API -> MCP_RATE_LIMITER (admin:owner key, limit 4)
  for (let i = 0; i < 4; i++) {
    const r = await worker.fetch(
      new Request(`${ORIGIN}/setup/status?lite=1`, {
        headers: { authorization: "Bearer owner-token" },
      }),
    );
    assert.equal(r.status, 200);
  }
  const admin429 = await worker.fetch(
    new Request(`${ORIGIN}/setup/status?lite=1`, {
      headers: { authorization: "Bearer owner-token" },
    }),
  );
  assert.equal(admin429.status, 429);
  assert.equal(admin429.headers.get("retry-after"), "60");

  // 4. Export -> EXPENSIVE_RATE_LIMITER (limit 2)
  for (let i = 0; i < 2; i++) {
    const r = await worker.fetch(
      new Request(`${ORIGIN}/export`, {
        headers: { authorization: "Bearer owner-token" },
      }),
    );
    assert.equal(r.status, 200);
  }
  const export429 = await worker.fetch(
    new Request(`${ORIGIN}/export`, {
      headers: { authorization: "Bearer owner-token" },
    }),
  );
  assert.equal(export429.status, 429);
  assert.equal(export429.headers.get("retry-after"), "60");

  // 5. MCP search -> MCP_RATE_LIMITER + EXPENSIVE_RATE_LIMITER (limit 2 for alice search)
  for (let i = 0; i < 2; i++) {
    const r = await worker.fetch(
      new Request(`${ORIGIN}/mcp/alice`, {
        method: "POST",
        headers: { authorization: "Bearer alice-token", "content-type": "application/json" },
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: i + 1,
          method: "tools/call",
          params: { name: "search", arguments: { query: "test" } },
        }),
      }),
    );
    assert.equal(r.status, 200);
  }
  const search429 = await worker.fetch(
    new Request(`${ORIGIN}/mcp/alice`, {
      method: "POST",
      headers: { authorization: "Bearer alice-token", "content-type": "application/json" },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 3,
        method: "tools/call",
        params: { name: "search", arguments: { query: "test" } },
      }),
    }),
  );
  assert.equal(search429.status, 429);
  assert.equal(search429.headers.get("retry-after"), "60");
  assert.ok(fakes.EXPENSIVE_RATE_LIMITER.keys.some((k) => k.includes(":mcp_search:alice")));
});

test("MCP rate-limit order: authenticated MCP is NEVER capped by PUBLIC_RATE_LIMITER; auth failures count against AUTH_RATE_LIMITER", async () => {
  const storage = new InMemoryStorage();
  const { bindings, fakes } = makeFakeBindings({
    PUBLIC_RATE_LIMITER: 3,
    AUTH_RATE_LIMITER: 2,
    MCP_RATE_LIMITER: 10,
  });
  const worker = createWorker({
    storage,
    config: await baseConfig(),
    oauthSecret: OAUTH_SECRET,
    rateLimiters: bindings,
  });
  const sharedIp = "198.51.100.99";

  // Exhaust PUBLIC_RATE_LIMITER via unauthenticated /mcp calls from sharedIp
  for (let i = 0; i < 3; i++) {
    const r = await worker.fetch(
      new Request(`${ORIGIN}/mcp`, {
        method: "POST",
        headers: { "content-type": "application/json", "cf-connecting-ip": sharedIp },
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "ping" }),
      }),
    );
    assert.equal(r.status, 401);
  }
  const unauth429 = await worker.fetch(
    new Request(`${ORIGIN}/mcp`, {
      method: "POST",
      headers: { "content-type": "application/json", "cf-connecting-ip": sharedIp },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "ping" }),
    }),
  );
  assert.equal(unauth429.status, 429);
  assert.equal(fakes.AUTH_RATE_LIMITER.totalCalls(), 0, "unauthenticated MCP must not consume AUTH_RATE_LIMITER");

  // Authenticated MCP from the EXACT SAME IP MUST still succeed up to MCP_RATE_LIMITER (10)
  const publicCallsBefore = fakes.PUBLIC_RATE_LIMITER.totalCalls();
  for (let i = 0; i < 10; i++) {
    const r = await worker.fetch(
      new Request(`${ORIGIN}/mcp/alice`, {
        method: "POST",
        headers: {
          authorization: "Bearer alice-token",
          "content-type": "application/json",
          "cf-connecting-ip": sharedIp,
        },
        body: JSON.stringify({ jsonrpc: "2.0", id: i + 1, method: "ping" }),
      }),
    );
    assert.equal(r.status, 200, `authenticated MCP call #${i + 1} must not be blocked by PUBLIC limit`);
  }
  assert.equal(
    fakes.PUBLIC_RATE_LIMITER.totalCalls(),
    publicCallsBefore,
    "authenticated MCP must NEVER invoke PUBLIC_RATE_LIMITER",
  );
  assert.equal(fakes.AUTH_RATE_LIMITER.totalCalls(), 0, "successful MCP auth must NEVER invoke AUTH_RATE_LIMITER");

  // 11th call hits MCP_RATE_LIMITER -> 429
  const mcp429 = await worker.fetch(
    new Request(`${ORIGIN}/mcp/alice`, {
      method: "POST",
      headers: {
        authorization: "Bearer alice-token",
        "content-type": "application/json",
        "cf-connecting-ip": sharedIp,
      },
      body: JSON.stringify({ jsonrpc: "2.0", id: 11, method: "ping" }),
    }),
  );
  assert.equal(mcp429.status, 429);

  // Invalid Bearer token counts ONLY against AUTH_RATE_LIMITER (not PUBLIC, not MCP)
  for (let i = 0; i < 2; i++) {
    const r = await worker.fetch(
      new Request(`${ORIGIN}/mcp/alice`, {
        method: "POST",
        headers: {
          authorization: "Bearer wrong-token",
          "content-type": "application/json",
          "cf-connecting-ip": sharedIp,
        },
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "ping" }),
      }),
    );
    assert.equal(r.status, 401);
  }
  const authFail429 = await worker.fetch(
    new Request(`${ORIGIN}/mcp/alice`, {
      method: "POST",
      headers: {
        authorization: "Bearer wrong-token",
        "content-type": "application/json",
        "cf-connecting-ip": sharedIp,
      },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "ping" }),
    }),
  );
  assert.equal(authFail429.status, 429);
  assert.equal(fakes.PUBLIC_RATE_LIMITER.totalCalls(), publicCallsBefore);
});

test("backup/restore transfer routes use OWNER_TRANSFER_RATE_LIMITER (600) rather than EXPENSIVE_RATE_LIMITER (30) so 50+ objects complete without 429", async () => {
  const storage = new InMemoryStorage();
  const { bindings, fakes } = makeFakeBindings({
    EXPENSIVE_RATE_LIMITER: 30,
    OWNER_TRANSFER_RATE_LIMITER: 65,
  });
  const worker = createWorker({
    storage,
    config: await baseConfig(),
    oauthSecret: OAUTH_SECRET,
    rateLimiters: bindings,
    transferHandler: async (_req, ctx) => Response.json({ ok: true, path: ctx.pathname }),
  });

  // 1 manifest + 55 backup object gets + 9 restore object posts = 65 requests (all > EXPENSIVE limit 30!)
  const manifest = await worker.fetch(
    new Request(`${ORIGIN}/setup/backup/manifest`, {
      method: "GET",
      headers: { authorization: "Bearer owner-token" },
    }),
  );
  assert.equal(manifest.status, 200);

  for (let i = 0; i < 55; i++) {
    const obj = await worker.fetch(
      new Request(`${ORIGIN}/setup/backup/object?key=spaces/sec-${i}.md`, {
        method: "GET",
        headers: { authorization: "Bearer owner-token" },
      }),
    );
    assert.equal(obj.status, 200, `backup object #${i + 1} must succeed under OWNER_TRANSFER`);
  }

  for (let i = 0; i < 9; i++) {
    const restore = await worker.fetch(
      new Request(`${ORIGIN}/setup/restore/object`, {
        method: "POST",
        headers: { authorization: "Bearer owner-token", "content-type": "application/json" },
        body: JSON.stringify({ key: `spaces/sec-${i}.md`, content: "ok" }),
      }),
    );
    assert.equal(restore.status, 200, `restore object #${i + 1} must succeed under OWNER_TRANSFER`);
  }

  assert.equal(fakes.EXPENSIVE_RATE_LIMITER.totalCalls(), 0, "transfer routes must NEVER consume EXPENSIVE_RATE_LIMITER");
  assert.equal(fakes.PUBLIC_RATE_LIMITER.totalCalls(), 0, "authenticated owner transfer must NEVER consume PUBLIC_RATE_LIMITER");
  assert.equal(fakes.OWNER_TRANSFER_RATE_LIMITER.totalCalls(), 65);

  // 66th request hits OWNER_TRANSFER_RATE_LIMITER -> 429
  const over = await worker.fetch(
    new Request(`${ORIGIN}/setup/backup/object?key=spaces/sec-66.md`, {
      method: "GET",
      headers: { authorization: "Bearer owner-token" },
    }),
  );
  assert.equal(over.status, 429);
  assert.equal(over.headers.get("retry-after"), "60");
});

test("CF-Connecting-IP never grants auth, keys separate hosts, and missing bindings log warnings + fail diagnostics", async () => {
  const storage = new InMemoryStorage();
  const logs: StructuredLogEntry[] = [];

  // Worker with NO rateLimiters configured
  const workerNoBindings = createWorker({
    storage,
    config: await baseConfig(),
    oauthSecret: OAUTH_SECRET,
    logger: (e) => logs.push(e),
  });

  // Spoofing CF-Connecting-IP (even 127.0.0.1) never bypasses auth
  const spoofed = await workerNoBindings.fetch(
    new Request(`${ORIGIN}/setup/status`, {
      headers: { "cf-connecting-ip": "127.0.0.1" },
    }),
  );
  assert.equal(spoofed.status, 401);

  // Missing binding emits structured warning log (never silently healthy, never logs client IP)
  assert.ok(
    logs.some((l) => l.event === "rate_limit_binding_missing" && l.bindingName === "PUBLIC_RATE_LIMITER"),
    "missing binding must emit structured warning log",
  );
  assert.ok(!JSON.stringify(logs).includes("127.0.0.1"), "client IP must never be logged");

  // Diagnostics reports rateLimitBindings.ok === false when bindings are missing
  const diagMissing = await workerNoBindings.fetch(
    new Request(`${ORIGIN}/setup/diagnostics`, {
      headers: { authorization: "Bearer owner-token" },
    }),
  );
  assert.equal(diagMissing.status, 200);
  const diagMissingJson = (await diagMissing.json()) as any;
  assert.equal(diagMissingJson.rateLimitBindings.ok, false);
  assert.deepEqual(diagMissingJson.rateLimitBindings.missing, [...ALL_RATE_LIMIT_BINDING_NAMES]);
  assert.ok(
    diagMissingJson.recoverySteps.some((s: string) => s.includes("Rate Limiting binding")),
    "diagnostics must include recovery step when bindings are missing",
  );

  // Worker WITH all 5 bindings reports rateLimitBindings.ok === true and separates keys by host
  const { bindings, fakes } = makeFakeBindings();
  assert.equal(inspectRateLimitBindings(bindings).ok, true);
  const workerWithBindings = createWorker({
    storage,
    config: await baseConfig(),
    oauthSecret: OAUTH_SECRET,
    rateLimiters: bindings,
  });

  const diagOk = await workerWithBindings.fetch(
    new Request(`${ORIGIN}/setup/diagnostics`, {
      headers: { authorization: "Bearer owner-token" },
    }),
  );
  assert.equal(diagOk.status, 200);
  assert.equal(((await diagOk.json()) as any).rateLimitBindings.ok, true);

  // Host isolation in keys (same namespace_id shared across deployments on one Cloudflare account)
  await workerWithBindings.fetch(new Request("https://site-a.example.test/health", { headers: { "cf-connecting-ip": "203.0.113.5" } }));
  await workerWithBindings.fetch(new Request("https://site-b.example.test/health", { headers: { "cf-connecting-ip": "203.0.113.5" } }));
  assert.equal(fakes.PUBLIC_RATE_LIMITER.counts.size, 2);
  assert.ok(fakes.PUBLIC_RATE_LIMITER.keys.some((k) => k.startsWith("site-a.example.test:")));
  assert.ok(fakes.PUBLIC_RATE_LIMITER.keys.some((k) => k.startsWith("site-b.example.test:")));
});
