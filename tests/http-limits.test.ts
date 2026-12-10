import assert from "node:assert/strict";
import { test } from "node:test";

import {
  InMemoryStorage,
  MAX_AGENTS,
  MAX_AGENT_LABEL_LENGTH,
  MAX_ARCHIVE_MAX_ENTRIES,
  MAX_ARCHIVE_THRESHOLD_BYTES,
  MAX_BLOCK_LITERALS,
  MAX_BLOCK_LITERAL_CHARS,
  MAX_ENTRY_CHARS,
  MAX_HEADER_BYTES,
  MAX_ID_LENGTH,
  MAX_SEARCH_QUERY_CHARS,
  MAX_SECTIONS,
  MIN_ARCHIVE_THRESHOLD_BYTES,
  MIN_ENTRY_CHARS,
  RESERVED_AGENT_IDS,
  renderFile,
  sha256Hex,
  type CtxbaseConfig,
  type StoragePort,
} from "../src/core/index.js";
import { StorageConfigProvider } from "../src/worker/config.js";
import {
  BODY_LIMITS,
  HttpRequestError,
  readLimitedBytes,
  type StructuredLogEntry,
} from "../src/worker/http.js";
import { createWorker } from "../src/worker/index.js";
import {
  LATEST_MCP_PROTOCOL_VERSION,
  SUPPORTED_MCP_PROTOCOL_VERSIONS,
  negotiateProtocolVersion,
} from "../src/worker/mcp.js";

const ORIGIN = "https://ctxbase.example.test";
const OAUTH_SECRET = "test-oauth-secret";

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

function ownerHeaders() {
  return { authorization: "Bearer owner-token", "content-type": "application/json" };
}

function aliceHeaders() {
  return { authorization: "Bearer alice-token", "content-type": "application/json" };
}

function chunkedRequest(url: string, headers: Record<string, string>, chunkSizes: number[], fillByte = 0x61): {
  request: Request;
  chunksRead: () => number;
} {
  let produced = 0;
  const stream = new ReadableStream<Uint8Array>({
    pull(controller) {
      if (produced >= chunkSizes.length) {
        controller.close();
        return;
      }
      const size = chunkSizes[produced++]!;
      const buf = new Uint8Array(size);
      buf.fill(fillByte);
      controller.enqueue(buf);
    },
  });
  const init: RequestInit & { duplex: "half" } = {
    method: "POST",
    headers,
    body: stream,
    duplex: "half",
  };
  return {
    request: new Request(url, init),
    chunksRead: () => produced,
  };
}

test("streaming body reader aborts chunked payloads without Content-Length as soon as limit is exceeded (413)", async () => {
  // Exact boundary succeeds
  const exactReq = new Request(`${ORIGIN}/test`, {
    method: "POST",
    body: "a".repeat(128),
  });
  const exactBytes = await readLimitedBytes(exactReq, 128);
  assert.equal(exactBytes.byteLength, 128);

  // Limit + 1 via chunked stream without Content-Length aborts early without consuming all chunks
  const { request: streamReq, chunksRead } = chunkedRequest(
    `${ORIGIN}/test`,
    { "content-type": "application/json" },
    Array.from({ length: 100 }, () => 4096), // 400 KiB total
  );
  assert.equal(streamReq.headers.get("content-length"), null);
  await assert.rejects(
    () => readLimitedBytes(streamReq, 8192),
    (err: unknown) => err instanceof HttpRequestError && err.status === 413 && err.code === "payload_too_large",
  );
  assert.ok(chunksRead() < 10, `stream must stop early after exceeding limit, read ${chunksRead()} chunks`);

  // Restore object constant (16 MiB) is defined and usable
  assert.equal(BODY_LIMITS.restoreObject, 16 * 1024 * 1024);
});

test("per-route body limits enforce exact boundaries and return 413 without echoing body (including chunked streams)", async () => {
  const storage = new InMemoryStorage();
  await storage.put("spaces/shared.md", renderFile("# shared", []));
  const worker = createWorker({ storage, config: await baseConfig(), oauthSecret: OAUTH_SECRET });
  const sentinel = "SECRET_BODY_MARKER_DO_NOT_ECHO";

  // 1. Login: 8 KiB
  const loginPage = await worker.fetch(new Request(`${ORIGIN}/setup`));
  const loginPageHtml = await loginPage.text();
  const loginCsrfMatch = /name="csrf_token" id="login-csrf" value="([^"]+)"/.exec(loginPageHtml);
  assert.ok(loginCsrfMatch?.[1]);
  const loginCsrfCookie = (loginPage.headers.get("set-cookie") ?? "").split(";")[0] as string;
  const loginHeaders = {
    "content-type": "application/json",
    origin: ORIGIN,
    cookie: loginCsrfCookie,
    "x-ctxbase-csrf": loginCsrfMatch[1],
  };

  const loginExactPad = BODY_LIMITS.login - Buffer.byteLength(`{"token":""}`, "utf8");
  const loginOk = await worker.fetch(
    new Request(`${ORIGIN}/setup/login`, {
      method: "POST",
      headers: loginHeaders,
      body: `{"token":"${"x".repeat(loginExactPad)}"}`,
    }),
  );
  assert.equal(loginOk.status, 401); // within 8 KiB -> reaches auth check

  const loginOver = await worker.fetch(
    new Request(`${ORIGIN}/setup/login`, {
      method: "POST",
      headers: loginHeaders,
      body: `{"token":"${sentinel}${"x".repeat(BODY_LIMITS.login)}"}`,
    }),
  );
  assert.equal(loginOver.status, 413);
  const loginOverText = await loginOver.text();
  assert.ok(!loginOverText.includes(sentinel), "413 must never echo request body");
  assert.ok(loginOver.headers.get("x-request-id"));

  // Chunked stream without Content-Length on /setup/login -> 413
  const { request: loginChunked, chunksRead: loginChunks } = chunkedRequest(
    `${ORIGIN}/setup/login`,
    loginHeaders,
    Array.from({ length: 50 }, () => 1024),
  );
  const loginChunkedRes = await worker.fetch(loginChunked);
  assert.equal(loginChunkedRes.status, 413);
  assert.ok(loginChunks() < 20, `login chunked stream should abort early, got ${loginChunks()}`);

  // 2. OAuth register / authorize / token: 32 KiB
  const oauthOverBody = JSON.stringify({ redirect_uris: ["https://client.example/cb"], pad: sentinel + "a".repeat(BODY_LIMITS.oauth) });
  const regOver = await worker.fetch(
    new Request(`${ORIGIN}/oauth/register`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: oauthOverBody,
    }),
  );
  assert.equal(regOver.status, 413);
  const regOverText = await regOver.text();
  assert.ok(!regOverText.includes(sentinel));
  const regOverJson = JSON.parse(regOverText) as any;
  assert.equal(regOverJson.error, "invalid_request");
  assert.ok(typeof regOverJson.error_description === "string");

  const tokOver = await worker.fetch(
    new Request(`${ORIGIN}/oauth/token`, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: `grant_type=authorization_code&code=${sentinel}${"a".repeat(BODY_LIMITS.oauth)}`,
    }),
  );
  assert.equal(tokOver.status, 413);
  assert.ok(!(await tokOver.text()).includes(sentinel));

  // 3. Blocktest: 64 KiB
  const btExactPad = BODY_LIMITS.blocktest - Buffer.byteLength(`{"text":""}`, "utf8");
  const btOk = await worker.fetch(
    new Request(`${ORIGIN}/setup/blocktest`, {
      method: "POST",
      headers: ownerHeaders(),
      body: `{"text":"${"a".repeat(btExactPad)}"}`,
    }),
  );
  assert.equal(btOk.status, 200);

  const btOver = await worker.fetch(
    new Request(`${ORIGIN}/setup/blocktest`, {
      method: "POST",
      headers: ownerHeaders(),
      body: `{"text":"${sentinel}${"a".repeat(BODY_LIMITS.blocktest)}"}`,
    }),
  );
  assert.equal(btOver.status, 413);
  assert.ok(!(await btOver.text()).includes(sentinel));

  // 4. MCP: 256 KiB (both upfront Content-Length and chunked stream without Content-Length)
  const { request: mcpChunked, chunksRead: mcpChunks } = chunkedRequest(
    `${ORIGIN}/mcp/alice`,
    aliceHeaders(),
    Array.from({ length: 128 }, () => 8192), // 1 MiB total
  );
  const mcpChunkedRes = await worker.fetch(mcpChunked);
  assert.equal(mcpChunkedRes.status, 413);
  assert.ok(mcpChunks() < 45, `MCP chunked stream must abort near 256KiB, got ${mcpChunks()} chunks`);

  // 5. Config / admin: 256 KiB
  const cfgOver = await worker.fetch(
    new Request(`${ORIGIN}/setup/config`, {
      method: "POST",
      headers: ownerHeaders(),
      body: JSON.stringify({ expectedConfigVersion: "static-1", rulesText: sentinel + "a".repeat(BODY_LIMITS.configAdmin) }),
    }),
  );
  assert.equal(cfgOver.status, 413);
  assert.ok(!(await cfgOver.text()).includes(sentinel));

  // 6. Header / proposal: 1 MiB
  const hdrOver = await worker.fetch(
    new Request(`${ORIGIN}/setup/header`, {
      method: "POST",
      headers: ownerHeaders(),
      body: JSON.stringify({
        section: "shared",
        expectedHeaderSha256: await sha256Hex(""),
        header: sentinel + "a".repeat(BODY_LIMITS.headerProposal),
      }),
    }),
  );
  assert.equal(hdrOver.status, 413);
  assert.ok(!(await hdrOver.text()).includes(sentinel));
});

test("Content-Type enforcement, malformed JSON, type mismatches, and unknown fields are strictly rejected", async () => {
  const storage = new InMemoryStorage();
  const worker = createWorker({ storage, config: await baseConfig(), oauthSecret: OAUTH_SECRET });
  const st0 = (await (await worker.fetch(new Request(`${ORIGIN}/setup/status?lite=1`, { headers: ownerHeaders() }))).json()) as any;

  // Wrong Content-Type -> 415
  const wrongCtSetup = await worker.fetch(
    new Request(`${ORIGIN}/setup/blocktest`, {
      method: "POST",
      headers: { authorization: "Bearer owner-token", "content-type": "text/plain" },
      body: JSON.stringify({ text: "hello" }),
    }),
  );
  assert.equal(wrongCtSetup.status, 415);

  const wrongCtMcp = await worker.fetch(
    new Request(`${ORIGIN}/mcp/alice`, {
      method: "POST",
      headers: { authorization: "Bearer alice-token", "content-type": "text/plain" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "ping" }),
    }),
  );
  assert.equal(wrongCtMcp.status, 415);

  const wrongCtOAuth = await worker.fetch(
    new Request(`${ORIGIN}/oauth/token`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ grant_type: "authorization_code" }),
    }),
  );
  assert.equal(wrongCtOAuth.status, 415);
  assert.equal(((await wrongCtOAuth.json()) as any).error, "invalid_request");

  // Malformed JSON -> 400 (admin) / JSON-RPC -32700 (MCP)
  const badJsonAdmin = await worker.fetch(
    new Request(`${ORIGIN}/setup/config`, {
      method: "POST",
      headers: ownerHeaders(),
      body: "{not-json",
    }),
  );
  assert.equal(badJsonAdmin.status, 400);
  const badJsonAdminObj = (await badJsonAdmin.json()) as any;
  assert.equal(badJsonAdminObj.error, "invalid_json");
  assert.ok(typeof badJsonAdminObj.requestId === "string");

  const badJsonMcp = await worker.fetch(
    new Request(`${ORIGIN}/mcp/alice`, {
      method: "POST",
      headers: aliceHeaders(),
      body: "{not-json",
    }),
  );
  assert.equal(badJsonMcp.status, 200);
  assert.equal(((await badJsonMcp.json()) as any).error.code, -32700);

  // Type mismatches in /setup/config (no silent string/boolean coercion)
  const stringMaxChars = await worker.fetch(
    new Request(`${ORIGIN}/setup/config`, {
      method: "POST",
      headers: ownerHeaders(),
      body: JSON.stringify({ expectedConfigVersion: st0.configVersion, maxEntryChars: "4000" }),
    }),
  );
  assert.equal(stringMaxChars.status, 400);

  const stringArchive = await worker.fetch(
    new Request(`${ORIGIN}/setup/config`, {
      method: "POST",
      headers: ownerHeaders(),
      body: JSON.stringify({
        expectedConfigVersion: st0.configVersion,
        archive: { thresholdBytes: "32768", maxEntries: 100, keepEntries: 20 },
      }),
    }),
  );
  assert.equal(stringArchive.status, 400);

  // Unknown fields on /setup/blocktest, /setup/header, /setup/login
  const unknownBt = await worker.fetch(
    new Request(`${ORIGIN}/setup/blocktest`, {
      method: "POST",
      headers: ownerHeaders(),
      body: JSON.stringify({ text: "ok", extra: 1 }),
    }),
  );
  assert.equal(unknownBt.status, 400);
  assert.equal(((await unknownBt.json()) as any).error, "unknown_field");

  const unknownLogin = await worker.fetch(
    new Request(`${ORIGIN}/setup/login`, {
      method: "POST",
      headers: { "content-type": "application/json", origin: ORIGIN },
      body: JSON.stringify({ token: "owner-token", extra: true }),
    }),
  );
  assert.equal(unknownLogin.status, 400);
  assert.equal(((await unknownLogin.json()) as any).error, "unknown_field");

  // Type mismatches in MCP tools/call
  const mcpNumSection = await worker.fetch(
    new Request(`${ORIGIN}/mcp/alice`, {
      method: "POST",
      headers: aliceHeaders(),
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 2,
        method: "tools/call",
        params: { name: "remember", arguments: { section: 123, text: "hi" } },
      }),
    }),
  );
  const mcpNumSectionJson = (await mcpNumSection.json()) as any;
  assert.equal(mcpNumSectionJson.result.isError, true);
  assert.ok(mcpNumSectionJson.result.content[0].text.includes("[invalid_argument]"));

  const mcpNumQuery = await worker.fetch(
    new Request(`${ORIGIN}/mcp/alice`, {
      method: "POST",
      headers: aliceHeaders(),
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 3,
        method: "tools/call",
        params: { name: "search", arguments: { query: 999 } },
      }),
    }),
  );
  const mcpNumQueryJson = (await mcpNumQuery.json()) as any;
  assert.equal(mcpNumQueryJson.result.isError, true);
  assert.ok(mcpNumQueryJson.result.content[0].text.includes("[invalid_argument]"));

  // MCP params type mismatch -> JSON-RPC -32602
  const mcpBadParams = await worker.fetch(
    new Request(`${ORIGIN}/mcp/alice`, {
      method: "POST",
      headers: aliceHeaders(),
      body: JSON.stringify({ jsonrpc: "2.0", id: 4, method: "tools/call", params: ["not-an-object"] }),
    }),
  );
  assert.equal(((await mcpBadParams.json()) as any).error.code, -32602);
});

test("reserved agent names, duplicate Bearer hashes (write + legacy auth fail-closed), and config limit bounds", async () => {
  const storage = new InMemoryStorage();
  const worker = createWorker({ storage, config: await baseConfig(), oauthSecret: OAUTH_SECRET });
  const st0 = (await (await worker.fetch(new Request(`${ORIGIN}/setup/status?lite=1`, { headers: ownerHeaders() }))).json()) as any;

  // Reserved agent names: owner / system / ctxbase
  for (const reserved of RESERVED_AGENT_IDS) {
    const res = await worker.fetch(
      new Request(`${ORIGIN}/setup/agents`, {
        method: "POST",
        headers: ownerHeaders(),
        body: JSON.stringify({ expectedConfigVersion: st0.configVersion, add: { id: reserved } }),
      }),
    );
    assert.equal(res.status, 400);
    assert.equal(((await res.json()) as any).error, "reserved_agent_id");
  }

  // Overlong agent ID (> 64) and label (> 60) rejected
  const longId = await worker.fetch(
    new Request(`${ORIGIN}/setup/agents`, {
      method: "POST",
      headers: ownerHeaders(),
      body: JSON.stringify({ expectedConfigVersion: st0.configVersion, add: { id: "a".repeat(MAX_ID_LENGTH + 1) } }),
    }),
  );
  assert.equal(longId.status, 400);

  const longLabel = await worker.fetch(
    new Request(`${ORIGIN}/setup/agents`, {
      method: "POST",
      headers: ownerHeaders(),
      body: JSON.stringify({
        expectedConfigVersion: st0.configVersion,
        add: { id: "carol", label: "あ".repeat(MAX_AGENT_LABEL_LENGTH + 1) },
      }),
    }),
  );
  assert.equal(longLabel.status, 400);

  // Duplicate Bearer hash across agents -> rejected
  const dupAgentHash = await worker.fetch(
    new Request(`${ORIGIN}/setup/token-hash`, {
      method: "POST",
      headers: ownerHeaders(),
      body: JSON.stringify({
        expectedConfigVersion: st0.configVersion,
        agentId: "bob",
        tokenSha256: await sha256Hex("alice-token"),
        replaceExisting: true,
      }),
    }),
  );
  assert.equal(dupAgentHash.status, 400);
  const dupAgentJson = (await dupAgentHash.json()) as any;
  assert.equal(dupAgentJson.error, "config_invalid");

  // Agent Bearer hash colliding with owner token hash -> rejected
  const ownerCollision = await worker.fetch(
    new Request(`${ORIGIN}/setup/token-hash`, {
      method: "POST",
      headers: ownerHeaders(),
      body: JSON.stringify({
        expectedConfigVersion: st0.configVersion,
        agentId: "bob",
        tokenSha256: await sha256Hex("owner-token"),
        replaceExisting: true,
      }),
    }),
  );
  assert.equal(ownerCollision.status, 400);

  // Out-of-range limits rejected
  const badLimits: Record<string, unknown>[] = [
    { maxEntryChars: MIN_ENTRY_CHARS - 1 },
    { maxEntryChars: MAX_ENTRY_CHARS + 1 },
    { archive: { thresholdBytes: MIN_ARCHIVE_THRESHOLD_BYTES - 1, maxEntries: 100, keepEntries: 20 } },
    { archive: { thresholdBytes: MAX_ARCHIVE_THRESHOLD_BYTES + 1, maxEntries: 100, keepEntries: 20 } },
    { archive: { thresholdBytes: 32768, maxEntries: 9, keepEntries: 1 } },
    { archive: { thresholdBytes: 32768, maxEntries: MAX_ARCHIVE_MAX_ENTRIES + 1, keepEntries: 20 } },
    { archive: { thresholdBytes: 32768, maxEntries: 100, keepEntries: 0 } },
    { archive: { thresholdBytes: 32768, maxEntries: 100, keepEntries: 100 } },
    { extraBlockLiterals: Array.from({ length: MAX_BLOCK_LITERALS + 1 }, (_, i) => `word-${i}`) },
    { extraBlockLiterals: ["x".repeat(MAX_BLOCK_LITERAL_CHARS + 1)] },
    { extraBlockLiterals: [""] },
    { knownSections: Array.from({ length: MAX_SECTIONS + 1 }, (_, i) => `sec-${i}`) },
  ];
  for (const patch of badLimits) {
    const r = await worker.fetch(
      new Request(`${ORIGIN}/setup/config`, {
        method: "POST",
        headers: ownerHeaders(),
        body: JSON.stringify({ expectedConfigVersion: st0.configVersion, ...patch }),
      }),
    );
    assert.equal(r.status, 400, `expected 400 for ${JSON.stringify(patch).slice(0, 80)}`);
  }

  // Max agents (50) boundary
  const tooManyAgents = await worker.fetch(
    new Request(`${ORIGIN}/setup/agents`, {
      method: "POST",
      headers: ownerHeaders(),
      body: JSON.stringify({
        expectedConfigVersion: st0.configVersion,
        add: Array.from({ length: MAX_AGENTS }, (_, i) => ({ id: `bot-${i}` })),
      }),
    }),
  );
  assert.equal(tooManyAgents.status, 400);

  // Verify shared constants match §3.J exactly
  assert.equal(MAX_HEADER_BYTES, 512 * 1024);
  assert.equal(MAX_SEARCH_QUERY_CHARS, 200);

  // Legacy/v1 config with duplicate Bearer hashes MUST fail closed at auth time (not pick first match)
  const legacyStorage = new InMemoryStorage();
  const sharedTokenHash = await sha256Hex("dup-shared-token");
  const ownerHash = await sha256Hex("owner-token");
  await legacyStorage.put(
    "_system/config.json",
    JSON.stringify({
      agents: [
        { id: "alice", tokenSha256: sharedTokenHash, read: ["shared"], write: ["shared"] },
        { id: "bob", tokenSha256: sharedTokenHash, read: ["shared"], write: ["shared"] },
        { id: "eve", tokenSha256: ownerHash, read: ["shared"], write: ["shared"] },
      ],
      knownSections: ["shared"],
      archive: { thresholdBytes: 32768, maxEntries: 100, keepEntries: 20 },
    }),
  );
  const legacyWorker = createWorker({
    storage: legacyStorage,
    configProvider: new StorageConfigProvider(legacyStorage, { ownerTokenHash: ownerHash }),
    oauthSecret: OAUTH_SECRET,
  });

  // Agent-agent duplicate fails closed (401)
  const dupAuth = await legacyWorker.fetch(
    new Request(`${ORIGIN}/mcp`, {
      method: "POST",
      headers: { authorization: "Bearer dup-shared-token", "content-type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "ping" }),
    }),
  );
  assert.equal(dupAuth.status, 401);

  // Agent-owner collision also fails closed on MCP (401)
  const ownerAgentCollision = await legacyWorker.fetch(
    new Request(`${ORIGIN}/mcp`, {
      method: "POST",
      headers: { authorization: "Bearer owner-token", "content-type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "ping" }),
    }),
  );
  assert.equal(ownerAgentCollision.status, 401);
});

test("X-Request-Id on all responses, 404 vs 405 with Allow, /health safety, and 500 internal_error never leaks secrets or exception messages", async () => {
  const logs: StructuredLogEntry[] = [];
  const throwingStorage: StoragePort = {
    async get() {
      throw new Error("INTERNAL_DB_PASSWORD_LEAK_XYZ");
    },
    async put() {
      throw new Error("INTERNAL_DB_PASSWORD_LEAK_XYZ");
    },
    async delete() {
      throw new Error("INTERNAL_DB_PASSWORD_LEAK_XYZ");
    },
    async list() {
      throw new Error("INTERNAL_DB_PASSWORD_LEAK_XYZ");
    },
    async listDetailed() {
      throw new Error("INTERNAL_DB_PASSWORD_LEAK_XYZ");
    },
    async getVersioned() {
      throw new Error("INTERNAL_DB_PASSWORD_LEAK_XYZ");
    },
    async putVersioned() {
      throw new Error("INTERNAL_DB_PASSWORD_LEAK_XYZ");
    },
  };

  const worker = createWorker({
    storage: throwingStorage,
    config: await baseConfig(),
    oauthSecret: OAUTH_SECRET,
    logger: (e) => logs.push(e),
  });

  // /health returns 200 JSON { ok: true, version } without touching failing storage, and carries X-Request-Id
  const health = await worker.fetch(new Request(`${ORIGIN}/health`));
  assert.equal(health.status, 200);
  assert.ok((health.headers.get("content-type") ?? "").includes("application/json"));
  const healthBody = (await health.json()) as Record<string, unknown>;
  assert.deepEqual(healthBody, { ok: true, version: "0.2.0" });
  assert.ok(health.headers.get("x-request-id"));

  // Method mismatch on known routes -> 405 with Allow header + X-Request-Id
  const healthPost = await worker.fetch(new Request(`${ORIGIN}/health`, { method: "POST" }));
  assert.equal(healthPost.status, 405);
  assert.equal(healthPost.headers.get("allow"), "GET");
  assert.ok(healthPost.headers.get("x-request-id"));

  const mcpGet = await worker.fetch(new Request(`${ORIGIN}/mcp`, { method: "GET" }));
  assert.equal(mcpGet.status, 405);
  assert.equal(mcpGet.headers.get("allow"), "POST");
  assert.ok(mcpGet.headers.get("x-request-id"));

  const loginGet = await worker.fetch(new Request(`${ORIGIN}/setup/login`, { method: "GET" }));
  assert.equal(loginGet.status, 405);
  assert.equal(loginGet.headers.get("allow"), "POST");

  const oauthTokenGet = await worker.fetch(new Request(`${ORIGIN}/oauth/token`, { method: "GET" }));
  assert.equal(oauthTokenGet.status, 405);
  assert.equal(oauthTokenGet.headers.get("allow"), "POST");
  assert.equal(((await oauthTokenGet.json()) as any).error, "invalid_request");

  // Unknown route -> 404 with X-Request-Id
  const unknown = await worker.fetch(new Request(`${ORIGIN}/does-not-exist`));
  assert.equal(unknown.status, 404);
  assert.ok(unknown.headers.get("x-request-id"));
  const unknownJson = (await unknown.json()) as any;
  assert.equal(unknownJson.error, "not_found");
  assert.equal(unknownJson.requestId, unknown.headers.get("x-request-id"));

  // 500 internal_error MUST NOT leak exception message, stack, or secrets
  const errRes = await worker.fetch(
    new Request(`${ORIGIN}/export`, {
      method: "GET",
      headers: {
        authorization: "Bearer owner-token",
        "cf-connecting-ip": "203.0.113.77",
      },
    }),
  );
  assert.equal(errRes.status, 500);
  const reqId = errRes.headers.get("x-request-id");
  assert.ok(typeof reqId === "string" && reqId.length > 0);
  const errText = await errRes.text();
  assert.ok(!errText.includes("INTERNAL_DB_PASSWORD_LEAK_XYZ"), "500 must never leak exception message");
  assert.ok(!errText.includes("Error:"), "500 must never leak stack trace");
  assert.ok(!errText.includes("owner-token"), "500 must never leak credentials");
  const errJson = JSON.parse(errText) as any;
  assert.equal(errJson.error, "internal_error");
  assert.equal(errJson.requestId, reqId);

  // Structured logs must also never contain the leaked exception message, token, or IP
  const allLogText = JSON.stringify(logs);
  assert.ok(logs.some((l) => l.event === "internal_error" && l.requestId === reqId));
  assert.ok(!allLogText.includes("INTERNAL_DB_PASSWORD_LEAK_XYZ"));
  assert.ok(!allLogText.includes("owner-token"));
  assert.ok(!allLogText.includes("203.0.113.77"));
});

test("MCP initialize negotiates protocolVersion: returns supported version or latest supported version for unknown future versions", async () => {
  assert.equal(negotiateProtocolVersion("2024-11-05"), "2024-11-05");
  assert.equal(negotiateProtocolVersion("2025-03-26"), "2025-03-26");
  assert.equal(negotiateProtocolVersion("2025-06-18"), "2025-06-18");
  assert.equal(negotiateProtocolVersion("2099-12-31"), LATEST_MCP_PROTOCOL_VERSION);
  assert.equal(negotiateProtocolVersion(undefined), LATEST_MCP_PROTOCOL_VERSION);
  assert.equal(negotiateProtocolVersion(12345), LATEST_MCP_PROTOCOL_VERSION);

  const worker = createWorker({ storage: new InMemoryStorage(), config: await baseConfig(), oauthSecret: OAUTH_SECRET });

  // Supported version is echoed
  for (const ver of SUPPORTED_MCP_PROTOCOL_VERSIONS) {
    const res = await worker.fetch(
      new Request(`${ORIGIN}/mcp/alice`, {
        method: "POST",
        headers: aliceHeaders(),
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize", params: { protocolVersion: ver } }),
      }),
    );
    assert.equal(res.status, 200);
    const json = (await res.json()) as any;
    assert.equal(json.result.protocolVersion, ver);
  }

  // Unknown future version -> NOT an error, returns LATEST_MCP_PROTOCOL_VERSION, never echoes requested value
  const futureRes = await worker.fetch(
    new Request(`${ORIGIN}/mcp/alice`, {
      method: "POST",
      headers: aliceHeaders(),
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 2,
        method: "initialize",
        params: { protocolVersion: "2099-01-01" },
      }),
    }),
  );
  assert.equal(futureRes.status, 200);
  const futureJson = (await futureRes.json()) as any;
  assert.equal(futureJson.error, undefined);
  assert.equal(futureJson.result.protocolVersion, LATEST_MCP_PROTOCOL_VERSION);
  assert.notEqual(futureJson.result.protocolVersion, "2099-01-01");
});
