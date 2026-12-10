import assert from "node:assert/strict";
import { test } from "node:test";

import {
  InMemoryStorage,
  MAX_PROPOSAL_INPUT_BYTES,
  MAX_PROPOSAL_RESPONSE_BYTES,
  renderFile,
  sha256Hex,
  type CtxbaseConfig,
} from "../src/core/index.js";
import type { StructuredLogEntry } from "../src/worker/http.js";
import { createWorker } from "../src/worker/index.js";
import {
  DEFAULT_ANTHROPIC_BASE_URL,
  DEFAULT_ANTHROPIC_MODEL,
  DEFAULT_GEMINI_BASE_URL,
  DEFAULT_GEMINI_MODEL,
  DEFAULT_OPENAI_BASE_URL,
  DEFAULT_OPENAI_MODEL,
  PromotionLlmError,
  resolveManualProposalClient,
  resolvePromotionDestination,
  validatePromotionBaseUrl,
  type PromotionLlmEnv,
} from "../src/worker/promotion-llm.js";

const ORIGIN = "https://ctxbase.example.test";
const OAUTH_SECRET = "test-oauth-secret";

function ownerHeaders(): Record<string, string> {
  return { authorization: "Bearer owner-token", "content-type": "application/json" };
}

async function baseConfig(): Promise<CtxbaseConfig> {
  return {
    ownerTokenSha256: await sha256Hex("owner-token"),
    agents: [
      { id: "alice", tokenSha256: await sha256Hex("alice-token"), read: ["shared"], write: ["shared", "inbox"] },
    ],
    archive: { thresholdBytes: 32768, maxEntries: 100, keepEntries: 20 },
  };
}

const SAMPLE_DRAFT_JSON = JSON.stringify({
  summary: "整理の要約テスト",
  proposedHeader: "# shared\n\n- 確定した方針A",
  promoted: [{ text: "確定した方針A", reason: "via: alice" }],
  merged: [],
  dropped: [],
});

// ---------- Base URL strict HTTPS validation ----------

test("validatePromotionBaseUrl allows only clean HTTPS URLs and rejects HTTP, userinfo, query, and fragment", () => {
  const valid = validatePromotionBaseUrl("https://api.openai.com/v1/");
  assert.equal(valid.ok, true);
  if (valid.ok) assert.equal(valid.baseUrl, "https://api.openai.com/v1");

  const rejected = [
    "",
    "http://api.openai.com/v1",
    "http://localhost:8787/v1",
    "http://127.0.0.1:8080/v1beta",
    "https://user:pass@api.openai.com/v1",
    "https://user@api.openai.com/v1",
    "https://api.openai.com/v1?key=secret",
    "https://api.openai.com/v1?",
    "https://api.openai.com/v1#section",
    "https://api.openai.com/v1#",
    "ftp://api.openai.com/v1",
    "not-a-url",
  ];
  for (const raw of rejected) {
    const res = validatePromotionBaseUrl(raw);
    assert.equal(res.ok, false, `expected base URL to be rejected: ${raw}`);
  }
});

// ---------- Destination resolution & ambiguous_provider ----------

test("resolvePromotionDestination resolves single provider, refuses ambiguous multiple keys, and validates provider/model/baseUrl", async () => {
  const empty = await resolvePromotionDestination({});
  assert.equal(empty.status, "unconfigured");
  assert.deepEqual(empty.configuredProviders, []);

  // Single key resolves cleanly with single fixed default model and HTTPS base URL
  const onlyGemini = await resolvePromotionDestination({ GEMINI_API_KEY: "g-key" });
  assert.equal(onlyGemini.status, "ready");
  if (onlyGemini.status === "ready") {
    assert.equal(onlyGemini.provider, "gemini");
    assert.equal(onlyGemini.model, DEFAULT_GEMINI_MODEL);
    assert.equal(onlyGemini.baseUrl, DEFAULT_GEMINI_BASE_URL);
    assert.match(onlyGemini.fingerprint, /^[0-9a-f]{64}$/);
  }

  const onlyOpenAi = await resolvePromotionDestination({ OPENAI_API_KEY: "o-key" });
  assert.equal(onlyOpenAi.status, "ready");
  if (onlyOpenAi.status === "ready") {
    assert.equal(onlyOpenAi.provider, "openai");
    assert.equal(onlyOpenAi.model, DEFAULT_OPENAI_MODEL);
    assert.equal(onlyOpenAi.baseUrl, DEFAULT_OPENAI_BASE_URL);
  }

  const onlyAnthropic = await resolvePromotionDestination({ ANTHROPIC_API_KEY: "a-key" });
  assert.equal(onlyAnthropic.status, "ready");
  if (onlyAnthropic.status === "ready") {
    assert.equal(onlyAnthropic.provider, "anthropic");
    assert.equal(onlyAnthropic.model, DEFAULT_ANTHROPIC_MODEL);
    assert.equal(onlyAnthropic.baseUrl, DEFAULT_ANTHROPIC_BASE_URL);
  }

  // Multiple API keys WITHOUT PROMOTION_PROVIDER -> ambiguous_provider (never picks by priority!)
  const ambig = await resolvePromotionDestination({ GEMINI_API_KEY: "g-key", OPENAI_API_KEY: "o-key" });
  assert.equal(ambig.status, "ambiguous_provider");
  assert.deepEqual(ambig.configuredProviders, ["gemini", "openai"]);

  // Explicit PROMOTION_PROVIDER resolves ambiguity
  const explicit = await resolvePromotionDestination({
    PROMOTION_PROVIDER: "openai",
    GEMINI_API_KEY: "g-key",
    OPENAI_API_KEY: "o-key",
  });
  assert.equal(explicit.status, "ready");
  if (explicit.status === "ready") assert.equal(explicit.provider, "openai");

  // Unknown PROMOTION_PROVIDER -> invalid_provider
  const badProv = await resolvePromotionDestination({ PROMOTION_PROVIDER: "unknown", OPENAI_API_KEY: "o-key" });
  assert.equal(badProv.status, "invalid_config");
  if (badProv.status === "invalid_config") assert.equal(badProv.code, "invalid_provider");

  // Non-HTTPS base URL -> invalid_base_url
  const badUrl = await resolvePromotionDestination({
    OPENAI_API_KEY: "o-key",
    OPENAI_BASE_URL: "http://127.0.0.1:8080/v1",
  });
  assert.equal(badUrl.status, "invalid_config");
  if (badUrl.status === "invalid_config") assert.equal(badUrl.code, "invalid_base_url");
});

// ---------- Provider adapters (Gemini / OpenAI / Anthropic) + no model fallback + strict `this` binding ----------

test("ManualPromotionLlmClient supports Gemini/OpenAI/Anthropic, never falls back on Gemini 404/429, and guards fetch `this` binding", async () => {
  function makeStrictFetch(payload: unknown): typeof fetch {
    return (async function strictFetch(this: unknown) {
      if (this !== undefined && this !== globalThis) {
        throw new TypeError("Illegal invocation: function called with incorrect `this` reference.");
      }
      return Response.json(payload);
    }) as typeof fetch;
  }

  // Gemini single model success
  const gRes = await resolveManualProposalClient(
    { GEMINI_API_KEY: "g-key" },
    { fetchImpl: makeStrictFetch({ candidates: [{ content: { parts: [{ text: SAMPLE_DRAFT_JSON }] } }] }) },
  );
  assert.ok(gRes.client);
  const gDraft = await gRes.client.generateFromPrompt({ section: "shared", prompt: "hello", snapshotId: "snap_12345678" });
  assert.equal(gDraft.model, `gemini:${DEFAULT_GEMINI_MODEL}`);

  // OpenAI single model success
  const oRes = await resolveManualProposalClient(
    { OPENAI_API_KEY: "o-key" },
    { fetchImpl: makeStrictFetch({ choices: [{ message: { content: SAMPLE_DRAFT_JSON } }] }) },
  );
  assert.ok(oRes.client);
  const oDraft = await oRes.client.generateFromPrompt({ section: "shared", prompt: "hello", snapshotId: "snap_12345678" });
  assert.equal(oDraft.model, `openai:${DEFAULT_OPENAI_MODEL}`);

  // Anthropic single model success
  const aRes = await resolveManualProposalClient(
    { ANTHROPIC_API_KEY: "a-key" },
    { fetchImpl: makeStrictFetch({ content: [{ type: "text", text: SAMPLE_DRAFT_JSON }] }) },
  );
  assert.ok(aRes.client);
  const aDraft = await aRes.client.generateFromPrompt({ section: "shared", prompt: "hello", snapshotId: "snap_12345678" });
  assert.equal(aDraft.model, `anthropic:${DEFAULT_ANTHROPIC_MODEL}`);

  // Gemini MUST NOT fall back to another model on 404 or 429 (exactly 1 fetch call!)
  let gemini404Calls = 0;
  const g404 = await resolveManualProposalClient(
    { GEMINI_API_KEY: "g-secret-key-999", GEMINI_MODEL: "custom-model-only" },
    {
      fetchImpl: (async () => {
        gemini404Calls++;
        return new Response("UPSTREAM_SECRET_RAW_ERROR_404", { status: 404 });
      }) as typeof fetch,
    },
  );
  assert.ok(g404.client);
  await assert.rejects(
    () => g404.client!.generateFromPrompt({ section: "shared", prompt: "hello", snapshotId: "snap_12345678" }),
    (err: unknown) => {
      assert.ok(err instanceof PromotionLlmError);
      assert.equal(err.code, "provider_http_4xx");
      assert.equal(err.sent, true);
      assert.ok(!err.message.includes("UPSTREAM_SECRET_RAW_ERROR_404"));
      assert.ok(!err.message.includes("g-secret-key-999"));
      return true;
    },
  );
  assert.equal(gemini404Calls, 1, "Gemini must never fall back to another model");
});

// ---------- Failure modes: timeout, 429, 500, corrupt JSON, >1MiB response, >128KiB input, destination_changed, no auto-retry ----------

test("LLM fake failure matrix: timeout, 429, 500, corrupt JSON, >1MiB response (header & stream), >128KiB input, destination_changed, zero retries, zero secret leaks", async () => {
  const storage = new InMemoryStorage();
  await storage.put(
    "spaces/shared.md",
    renderFile("# shared\n\n元のまとめ", [
      { id: "ent_llm_1", at: "2026-12-10T01:00:00.000Z", via: "alice", body: "極秘プロンプト本文_SECRET_PROMPT_XYZ" },
    ]),
  );

  // Helper to spin up a worker with mutable env + fake fetch
  async function runScenario(opts: {
    env: PromotionLlmEnv;
    fakeFetch: typeof fetch;
    timeoutMs?: number;
    maxInputBytes?: number;
    maxResponseBytes?: number;
    beforeGenerate?: () => void;
    sectionOverride?: string;
    extraEntryBody?: string;
  }) {
    const localStorage = new InMemoryStorage();
    const entries = [
      { id: "ent_llm_1", at: "2026-12-10T01:00:00.000Z", via: "alice", body: opts.extraEntryBody ?? "極秘プロンプト本文_SECRET_PROMPT_XYZ" },
    ];
    await localStorage.put("spaces/shared.md", renderFile("# shared\n\n元のまとめ", entries));
    const logs: StructuredLogEntry[] = [];
    const worker = createWorker({
      storage: localStorage,
      config: await baseConfig(),
      oauthSecret: OAUTH_SECRET,
      promotionEnv: opts.env,
      promotionFetch: opts.fakeFetch,
      promotionTimeoutMs: opts.timeoutMs,
      promotionMaxInputBytes: opts.maxInputBytes,
      promotionMaxResponseBytes: opts.maxResponseBytes,
      logger: (e) => logs.push(e),
    });

    const pvRes = await worker.fetch(
      new Request(`${ORIGIN}/setup/proposals/preview`, {
        method: "POST",
        headers: ownerHeaders(),
        body: JSON.stringify({ section: "shared" }),
      }),
    );
    assert.equal(pvRes.status, 200);
    const pv = (await pvRes.json()) as any;
    if (opts.beforeGenerate) opts.beforeGenerate();

    const genRes = await worker.fetch(
      new Request(`${ORIGIN}/setup/proposals/generate`, {
        method: "POST",
        headers: ownerHeaders(),
        body: JSON.stringify({
          section: opts.sectionOverride ?? "shared",
          snapshotId: pv.snapshotId,
          destinationFingerprint: pv.destinationFingerprint ?? "a".repeat(64),
        }),
      }),
    );
    const rawText = await genRes.text();
    return { status: genRes.status, rawText, json: JSON.parse(rawText) as any, logs, pv, localStorage };
  }

  // 1. Timeout via AbortController (1 call only, no retry, sent: true)
  let timeoutCalls = 0;
  const timeoutRes = await runScenario({
    env: { GEMINI_API_KEY: "secret-api-key-timeout" },
    timeoutMs: 40,
    fakeFetch: ((_url: unknown, init?: RequestInit) => {
      timeoutCalls++;
      return new Promise<Response>((_resolve, reject) => {
        init?.signal?.addEventListener("abort", () => {
          const e = new Error("aborted");
          e.name = "AbortError";
          reject(e);
        });
      });
    }) as typeof fetch,
  });
  assert.equal(timeoutRes.status, 504);
  assert.equal(timeoutRes.json.error, "timeout");
  assert.equal(timeoutRes.json.sent, true);
  assert.equal(timeoutCalls, 1, "timeout must not trigger auto-retry");
  assert.ok(!timeoutRes.rawText.includes("secret-api-key-timeout"));
  assert.ok(!timeoutRes.rawText.includes("SECRET_PROMPT_XYZ"));

  // 2. HTTP 429 (1 call only, no retry, no fallback, raw upstream error hidden)
  let calls429 = 0;
  const res429 = await runScenario({
    env: { GEMINI_API_KEY: "secret-api-key-429" },
    fakeFetch: (async () => {
      calls429++;
      return new Response("RAW_429_UPSTREAM_BODY_DO_NOT_LEAK", { status: 429 });
    }) as typeof fetch,
  });
  assert.equal(res429.status, 502);
  assert.equal(res429.json.error, "provider_http_429");
  assert.equal(res429.json.sent, true);
  assert.equal(calls429, 1);
  assert.ok(!res429.rawText.includes("RAW_429_UPSTREAM_BODY_DO_NOT_LEAK"));
  assert.ok(!res429.rawText.includes("secret-api-key-429"));
  assert.ok(!JSON.stringify(res429.logs).includes("RAW_429_UPSTREAM_BODY_DO_NOT_LEAK"));
  assert.ok(!JSON.stringify(res429.logs).includes("SECRET_PROMPT_XYZ"));

  // 3. HTTP 500 (1 call only, no retry, raw upstream error hidden)
  let calls500 = 0;
  const res500 = await runScenario({
    env: { OPENAI_API_KEY: "secret-api-key-500" },
    fakeFetch: (async () => {
      calls500++;
      return new Response("RAW_500_STACK_TRACE_LEAK", { status: 500 });
    }) as typeof fetch,
  });
  assert.equal(res500.status, 502);
  assert.equal(res500.json.error, "provider_http_5xx");
  assert.equal(res500.json.sent, true);
  assert.equal(calls500, 1);
  assert.ok(!res500.rawText.includes("RAW_500_STACK_TRACE_LEAK"));
  assert.ok(!res500.rawText.includes("secret-api-key-500"));

  // 4. Corrupt JSON response -> invalid_response (1 call only, sent: true)
  let callsCorrupt = 0;
  const resCorrupt = await runScenario({
    env: { ANTHROPIC_API_KEY: "secret-api-key-corrupt" },
    fakeFetch: (async () => {
      callsCorrupt++;
      return new Response("{broken-upstream-json-RAW_SECRET", {
        status: 200,
        headers: { "content-type": "application/json" },
      });
    }) as typeof fetch,
  });
  assert.equal(resCorrupt.status, 502);
  assert.equal(resCorrupt.json.error, "invalid_response");
  assert.equal(resCorrupt.json.sent, true);
  assert.equal(callsCorrupt, 1);
  assert.ok(!resCorrupt.rawText.includes("broken-upstream-json-RAW_SECRET"));

  // 5a. >1MiB response via Content-Length -> response_too_large
  let callsBigHeader = 0;
  const resBigHeader = await runScenario({
    env: { OPENAI_API_KEY: "secret-api-key-big" },
    fakeFetch: (async () => {
      callsBigHeader++;
      return new Response("x", {
        status: 200,
        headers: {
          "content-type": "application/json",
          "content-length": String(MAX_PROPOSAL_RESPONSE_BYTES + 1),
        },
      });
    }) as typeof fetch,
  });
  assert.equal(resBigHeader.status, 502);
  assert.equal(resBigHeader.json.error, "response_too_large");
  assert.equal(resBigHeader.json.sent, true);
  assert.equal(callsBigHeader, 1);

  // 5b. >1MiB response via chunked stream (no Content-Length) -> cancelled mid-stream with response_too_large
  let streamCancelled = false;
  let callsBigStream = 0;
  const resBigStream = await runScenario({
    env: { OPENAI_API_KEY: "secret-api-key-stream" },
    fakeFetch: (async () => {
      callsBigStream++;
      const chunk = new Uint8Array(256 * 1024).fill(65); // 256 KiB per chunk
      let sentChunks = 0;
      const stream = new ReadableStream<Uint8Array>({
        pull(controller) {
          if (sentChunks >= 6) {
            controller.close();
            return;
          }
          sentChunks++;
          controller.enqueue(chunk);
        },
        cancel() {
          streamCancelled = true;
        },
      });
      return new Response(stream, { status: 200, headers: { "content-type": "application/json" } });
    }) as typeof fetch,
  });
  assert.equal(resBigStream.status, 502);
  assert.equal(resBigStream.json.error, "response_too_large");
  assert.equal(resBigStream.json.sent, true);
  assert.equal(callsBigStream, 1);
  assert.equal(streamCancelled, true, "oversized chunked stream must be cancelled at 1MiB ceiling");

  // 6. Input > 128 KiB -> stopped BEFORE sending (input_too_large, sent: false, fetch calls === 0)
  let callsOversizeInput = 0;
  const resOversizeInput = await runScenario({
    env: { GEMINI_API_KEY: "secret-api-key-oversize" },
    extraEntryBody: "あ".repeat(Math.ceil(MAX_PROPOSAL_INPUT_BYTES / 3) + 100),
    fakeFetch: (async () => {
      callsOversizeInput++;
      return Response.json({});
    }) as typeof fetch,
  });
  assert.equal(resOversizeInput.pv.inputTooLarge, true);
  assert.equal(resOversizeInput.status, 400);
  assert.equal(resOversizeInput.json.error, "input_too_large");
  assert.equal(resOversizeInput.json.sent, false);
  assert.equal(callsOversizeInput, 0, "input > 128KiB must NEVER call external fetch");
  assert.ok(resOversizeInput.json.message.includes("依頼文コピー"));

  // 7. Destination changed between preview and generate -> 409 destination_changed, sent: false, fetch calls === 0
  let callsDestChanged = 0;
  const mutableEnv: PromotionLlmEnv = {
    OPENAI_API_KEY: "secret-api-key-dest",
    OPENAI_MODEL: "gpt-4.1-mini",
  };
  const resDestChanged = await runScenario({
    env: mutableEnv,
    beforeGenerate: () => {
      mutableEnv.OPENAI_MODEL = "gpt-4.1-other";
    },
    fakeFetch: (async () => {
      callsDestChanged++;
      return Response.json({});
    }) as typeof fetch,
  });
  assert.equal(resDestChanged.status, 409);
  assert.equal(resDestChanged.json.error, "destination_changed");
  assert.equal(resDestChanged.json.sent, false);
  assert.equal(callsDestChanged, 0, "destination_changed must NEVER call external fetch");

  // 8. Multiple API keys without PROMOTION_PROVIDER -> 409 ambiguous_provider, sent: false, fetch calls === 0
  let callsAmbig = 0;
  const resAmbig = await runScenario({
    env: { GEMINI_API_KEY: "g-key", ANTHROPIC_API_KEY: "a-key" },
    fakeFetch: (async () => {
      callsAmbig++;
      return Response.json({});
    }) as typeof fetch,
  });
  assert.equal(resAmbig.pv.destination.status, "ambiguous_provider");
  assert.equal(resAmbig.status, 409);
  assert.equal(resAmbig.json.error, "ambiguous_provider");
  assert.equal(resAmbig.json.sent, false);
  assert.equal(callsAmbig, 0);

  // 9. Memory canonical storage untouched across all LLM failures
  const storedAfterFail = await res500.localStorage.get("spaces/shared.md");
  assert.ok(storedAfterFail?.includes("元のまとめ"));
  assert.equal(await res500.localStorage.get("_system/proposals/shared.json"), null);
});
