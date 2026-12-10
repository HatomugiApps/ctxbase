import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { createServer, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { unstable_dev } from "wrangler";

import { sha256Hex } from "../src/core/index.js";

const OWNER_TOKEN = "runtime-owner-token";
const ALICE_TOKEN = "runtime-alice-token";
const OAUTH_SECRET = "runtime-oauth-secret";

interface MockLlmServer {
  baseUrl: string;
  requests: { path: string; method: string; headers: Record<string, string | string[] | undefined> }[];
  close(): Promise<void>;
}

async function startMockLlmServer(): Promise<MockLlmServer> {
  const requests: MockLlmServer["requests"] = [];
  const draftJson = JSON.stringify({
    summary: "workerd 実ランタイムでの整理案テスト",
    proposedHeader: "# shared\n\n## 整理済みの前提\n- 好み: エスプレッソ（workerd 検証済み）",
    promoted: [{ text: "好み: エスプレッソ", reason: "via: alice" }],
    merged: [],
    dropped: [{ text: "接続テストログ", reason: "一時ログのためアーカイブ送り" }],
  });

  const server: Server = createServer((req, res) => {
    const path = req.url ?? "/";
    requests.push({ path, method: req.method ?? "GET", headers: req.headers });
    req.resume();
    req.on("end", () => {
      // Gemini: simulate 404 on first default model to also exercise fallback + body cancel in workerd.
      if (path.includes("gemini-3.8-flash:generateContent")) {
        res.writeHead(404, { "content-type": "application/json" });
        res.end(JSON.stringify({ error: { code: 404, message: "model not found" } }));
        return;
      }
      if (path.includes(":generateContent")) {
        res.writeHead(200, { "content-type": "application/json" });
        res.end(
          JSON.stringify({
            candidates: [{ content: { parts: [{ text: draftJson }] } }],
          }),
        );
        return;
      }
      // OpenAI
      if (path.endsWith("/chat/completions")) {
        res.writeHead(200, { "content-type": "application/json" });
        res.end(
          JSON.stringify({
            choices: [{ message: { content: draftJson } }],
          }),
        );
        return;
      }
      // Anthropic
      if (path.endsWith("/messages")) {
        res.writeHead(200, { "content-type": "application/json" });
        res.end(
          JSON.stringify({
            content: [{ type: "text", text: draftJson }],
          }),
        );
        return;
      }
      res.writeHead(404, { "content-type": "text/plain" });
      res.end("not found");
    });
  });

  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const { port } = server.address() as AddressInfo;
  return {
    baseUrl: `http://127.0.0.1:${port}`,
    requests,
    close: () => new Promise<void>((resolve, reject) => server.close((err) => (err ? reject(err) : resolve()))),
  };
}

async function seedAgentAndEntry(
  worker: Awaited<ReturnType<typeof unstable_dev>>,
  ownerHeaders: Record<string, string>,
): Promise<void> {
  const stRes = await worker.fetch("/setup/status?lite=1", { headers: ownerHeaders });
  assert.equal(stRes.status, 200);
  const stJson = (await stRes.json()) as { configVersion: string | null };

  const addRes = await worker.fetch("/setup/agents", {
    method: "POST",
    headers: ownerHeaders,
    body: JSON.stringify({
      expectedConfigVersion: stJson.configVersion,
      add: { id: "alice", label: "Alice" },
    }),
  });
  assert.equal(addRes.status, 200);
  const addJson = (await addRes.json()) as { configVersion: string | null };

  const hashRes = await worker.fetch("/setup/token-hash", {
    method: "POST",
    headers: ownerHeaders,
    body: JSON.stringify({
      expectedConfigVersion: addJson.configVersion,
      agentId: "alice",
      tokenSha256: await sha256Hex(ALICE_TOKEN),
    }),
  });
  assert.equal(hashRes.status, 200);
  const hashJson = (await hashRes.json()) as { configVersion: string | null };

  // Server adds agents with no permissions by default (spec §3.G); grant shared/inbox explicitly.
  const aclRes = await worker.fetch("/setup/config", {
    method: "POST",
    headers: ownerHeaders,
    body: JSON.stringify({
      expectedConfigVersion: hashJson.configVersion,
      knownSections: ["shared", "inbox"],
      agents: [{ id: "alice", read: ["shared"], write: ["shared", "inbox"] }],
    }),
  });
  assert.equal(aclRes.status, 200);

  const remRes = await worker.fetch("/mcp/alice", {
    method: "POST",
    headers: { authorization: `Bearer ${ALICE_TOKEN}`, "content-type": "application/json" },
    body: JSON.stringify({
      jsonrpc: "2.0",
      id: 1,
      method: "tools/call",
      params: { name: "remember", arguments: { section: "shared", text: "好みはエスプレッソです" } },
    }),
  });
  assert.equal(remRes.status, 200);
  const remJson = (await remRes.json()) as { result?: { isError?: boolean } };
  assert.equal(remJson.result?.isError, false);
}

test(
  "real workerd runtime: HTTPS-only base URL enforcement, snapshot-bound preview/prompt/paste/approve over R2 & DO, and MCP archive search",
  { timeout: 60_000 },
  async () => {
    const mock = await startMockLlmServer();
    const stateDir = mkdtempSync(join(tmpdir(), "ctxbase-workerd-"));
    const ownerHeaders = {
      authorization: `Bearer ${OWNER_TOKEN}`,
      "content-type": "application/json",
    };
    const worker = await unstable_dev("src/worker/index.ts", {
      config: "wrangler.toml",
      experimental: { disableExperimentalWarning: true },
      logLevel: "error",
      persistTo: stateDir,
      vars: {
        CTXBASE_OWNER_TOKEN_HASH: await sha256Hex(OWNER_TOKEN),
        CTXBASE_OAUTH_SECRET: OAUTH_SECRET,
        GEMINI_API_KEY: "test-gemini-key",
        // Non-HTTPS base URL must be rejected cleanly before sending (spec §3.E).
        GEMINI_BASE_URL: `${mock.baseUrl}/v1beta`,
      },
    });
    try {
      const health = await worker.fetch("/health");
      assert.equal(health.status, 200);
      assert.equal(await health.text(), "ok");

      const statusRes = await worker.fetch("/setup/status", { headers: ownerHeaders });
      assert.equal(statusRes.status, 200);
      const statusJson = (await statusRes.json()) as {
        promotionLlm?: { configured?: boolean; hasApiKey?: boolean; canResolveDestination?: boolean; status?: string; error?: string };
      };
      assert.equal(statusJson.promotionLlm?.configured, false);
      assert.equal(statusJson.promotionLlm?.hasApiKey, true);
      assert.equal(statusJson.promotionLlm?.canResolveDestination, false);
      assert.equal(statusJson.promotionLlm?.status, "invalid_config");
      assert.equal(statusJson.promotionLlm?.error, "invalid_base_url");

      await seedAgentAndEntry(worker, ownerHeaders);
      // No automatic LLM calls ever fired on remember.
      assert.equal(mock.requests.length, 0);

      // Unauthenticated and agent tokens must still be refused in workerd
      const unauthGen = await worker.fetch("/setup/proposals/generate", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ section: "shared" }),
      });
      assert.equal(unauthGen.status, 401);

      // Preview succeeds (creating snapshot) and surfaces invalid_base_url without sending
      const pvRes = await worker.fetch("/setup/proposals/preview", {
        method: "POST",
        headers: ownerHeaders,
        body: JSON.stringify({ section: "shared" }),
      });
      assert.equal(pvRes.status, 200);
      const pvBody = (await pvRes.json()) as {
        snapshotId: string;
        entryCount: number;
        externalAiSent: boolean;
        destination: { status: string; error?: string };
      };
      assert.ok(pvBody.snapshotId.startsWith("snap_"));
      assert.equal(pvBody.entryCount, 1);
      assert.equal(pvBody.externalAiSent, false);
      assert.equal(pvBody.destination.status, "invalid_config");
      assert.equal(pvBody.destination.error, "invalid_base_url");

      // Manual generate with non-HTTPS base URL fails with 400 invalid_base_url & sent: false (0 upstream requests)
      const genRes = await worker.fetch("/setup/proposals/generate", {
        method: "POST",
        headers: ownerHeaders,
        body: JSON.stringify({
          section: "shared",
          snapshotId: pvBody.snapshotId,
          destinationFingerprint: "a".repeat(64),
        }),
      });
      assert.equal(genRes.status, 400);
      const genErr = (await genRes.json()) as { error?: string; sent?: boolean };
      assert.equal(genErr.error, "invalid_base_url");
      assert.equal(genErr.sent, false);
      assert.equal(mock.requests.length, 0);

      // External AI prompt copy + paste save using the snapshot ID
      const promptRes = await worker.fetch("/setup/proposals/prompt", {
        method: "POST",
        headers: ownerHeaders,
        body: JSON.stringify({ section: "shared", snapshotId: pvBody.snapshotId }),
      });
      assert.equal(promptRes.status, 200);
      const promptJson = (await promptRes.json()) as { prompt: string; snapshotId: string };
      assert.equal(promptJson.snapshotId, pvBody.snapshotId);
      assert.ok(promptJson.prompt.includes(pvBody.snapshotId));

      const saveRes = await worker.fetch("/setup/proposals", {
        method: "POST",
        headers: ownerHeaders,
        body: JSON.stringify({
          section: "shared",
          snapshotId: pvBody.snapshotId,
          rawJson: JSON.stringify({
            summary: "workerd 実ランタイムでの整理案テスト",
            proposedHeader: "# shared\n\n## 整理済みの前提\n- 好み: エスプレッソ（workerd 検証済み）",
            promoted: [{ text: "好み: エスプレッソ", reason: "via: alice" }],
            merged: [],
            dropped: [],
          }),
        }),
      });
      const saveBody = (await saveRes.json()) as {
        proposal?: { id: string; snapshotId: string; generationMethod: string };
        proposals?: unknown[];
        sections?: { name: string; header: string; entryCount: number }[];
      };
      assert.equal(saveRes.status, 200, `unexpected paste save failure: ${JSON.stringify(saveBody)}`);
      assert.equal(saveBody.proposal?.snapshotId, pvBody.snapshotId);
      assert.equal(saveBody.proposal?.generationMethod, "paste");
      assert.equal(saveBody.proposals?.length, 1);
      // Safety valve: section header and entry remain untouched until approval
      const sharedBeforeApprove = saveBody.sections?.find((s) => s.name === "shared");
      assert.equal(sharedBeforeApprove?.entryCount, 1);
      assert.ok(!(sharedBeforeApprove?.header ?? "").includes("workerd 検証済み"));

      // Approve proposal -> SectionAppender DO updates header & archives entry in R2
      const appRes = await worker.fetch("/setup/proposals/approve", {
        method: "POST",
        headers: ownerHeaders,
        body: JSON.stringify({ section: "shared", proposalId: saveBody.proposal?.id }),
      });
      assert.equal(appRes.status, 200);
      const appJson = (await appRes.json()) as {
        archivedCount: number;
        keptCount: number;
        proposals: unknown[];
        sections: { name: string; header: string; entryCount: number; archiveCount?: number }[];
      };
      assert.equal(appJson.archivedCount, 1);
      assert.equal(appJson.keptCount, 0);
      assert.equal(appJson.proposals.length, 0);
      const sharedAfter = appJson.sections.find((s) => s.name === "shared");
      assert.equal(sharedAfter?.entryCount, 0);
      assert.equal(sharedAfter?.archiveCount, 1);
      assert.ok((sharedAfter?.header ?? "").includes("workerd 検証済み"));

      // Real workerd MCP read_context + search over R2 archive (Stage 3 A+D verification)
      const mcpHeaders = { authorization: `Bearer ${ALICE_TOKEN}`, "content-type": "application/json" };
      const ctxRes = await worker.fetch("/mcp/alice", {
        method: "POST",
        headers: mcpHeaders,
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: 2,
          method: "tools/call",
          params: { name: "read_context", arguments: {} },
        }),
      });
      assert.equal(ctxRes.status, 200);
      const ctxJson = (await ctxRes.json()) as { result?: { isError?: boolean; content?: { text: string }[] } };
      assert.equal(ctxJson.result?.isError, false);
      assert.ok((ctxJson.result?.content?.[0]?.text ?? "").includes("section: shared には過去アーカイブがあります"));

      const searchRes = await worker.fetch("/mcp/alice", {
        method: "POST",
        headers: mcpHeaders,
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: 3,
          method: "tools/call",
          params: { name: "search", arguments: { query: "エスプレッソ" } },
        }),
      });
      assert.equal(searchRes.status, 200);
      const searchJson = (await searchRes.json()) as { result?: { isError?: boolean; content?: { text: string }[] } };
      assert.equal(searchJson.result?.isError, false);
      const searchText = searchJson.result?.content?.[0]?.text ?? "";
      assert.ok(searchText.startsWith("読める範囲で2件中2件を表示しています。\n\n"));
      assert.ok(searchText.indexOf("## section: shared (header)") < searchText.indexOf("## section: shared (archive)"));

      const tooLongRes = await worker.fetch("/mcp/alice", {
        method: "POST",
        headers: mcpHeaders,
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: 4,
          method: "tools/call",
          params: { name: "search", arguments: { query: "x".repeat(201) } },
        }),
      });
      assert.equal(tooLongRes.status, 200);
      const tooLongJson = (await tooLongRes.json()) as { result?: { isError?: boolean; content?: { text: string }[] } };
      assert.equal(tooLongJson.result?.isError, true);
      assert.ok((tooLongJson.result?.content?.[0]?.text ?? "").includes("[invalid_argument]"));
    } finally {
      await worker.stop();
      await mock.close();
      rmSync(stateDir, { recursive: true, force: true });
    }
  },
);

test(
  "real workerd runtime: multiple LLM API keys without PROMOTION_PROVIDER report ambiguous_provider and refuse generate",
  { timeout: 60_000 },
  async () => {
    const ownerHeaders = {
      authorization: `Bearer ${OWNER_TOKEN}`,
      "content-type": "application/json",
    };
    const stateDir = mkdtempSync(join(tmpdir(), "ctxbase-workerd-ambig-"));
    const worker = await unstable_dev("src/worker/index.ts", {
      config: "wrangler.toml",
      experimental: { disableExperimentalWarning: true },
      logLevel: "error",
      persistTo: stateDir,
      vars: {
        CTXBASE_OWNER_TOKEN_HASH: await sha256Hex(OWNER_TOKEN),
        CTXBASE_OAUTH_SECRET: OAUTH_SECRET,
        GEMINI_API_KEY: "test-gemini-key",
        OPENAI_API_KEY: "test-openai-key",
      },
    });
    try {
      await seedAgentAndEntry(worker, ownerHeaders);
      const diagRes = await worker.fetch("/setup/diagnostics", { headers: ownerHeaders });
      assert.equal(diagRes.status, 200);
      const diagJson = (await diagRes.json()) as {
        promotionLlm?: { hasApiKey: boolean; canResolveDestination: boolean; status: string; error?: string };
      };
      assert.equal(diagJson.promotionLlm?.hasApiKey, true);
      assert.equal(diagJson.promotionLlm?.canResolveDestination, false);
      assert.equal(diagJson.promotionLlm?.status, "ambiguous_provider");
      assert.equal(diagJson.promotionLlm?.error, "ambiguous_provider");

      const pvRes = await worker.fetch("/setup/proposals/preview", {
        method: "POST",
        headers: ownerHeaders,
        body: JSON.stringify({ section: "shared" }),
      });
      assert.equal(pvRes.status, 200);
      const pvJson = (await pvRes.json()) as { snapshotId: string; destination: { status: string } };
      assert.equal(pvJson.destination.status, "ambiguous_provider");

      const genRes = await worker.fetch("/setup/proposals/generate", {
        method: "POST",
        headers: ownerHeaders,
        body: JSON.stringify({
          section: "shared",
          snapshotId: pvJson.snapshotId,
          destinationFingerprint: "b".repeat(64),
        }),
      });
      assert.equal(genRes.status, 409);
      const genJson = (await genRes.json()) as { error?: string; sent?: boolean };
      assert.equal(genJson.error, "ambiguous_provider");
      assert.equal(genJson.sent, false);
    } finally {
      await worker.stop();
      rmSync(stateDir, { recursive: true, force: true });
    }
  },
);

test(
  "real workerd runtime: SectionAppender DO serializes concurrent remembers with rotation, enforces expectedHeaderSha256, records header history, and exposes transaction diagnostics/recovery",
  { timeout: 60_000 },
  async () => {
    const stateDir = mkdtempSync(join(tmpdir(), "ctxbase-workerd-tx-"));
    const ownerHeaders = {
      authorization: `Bearer ${OWNER_TOKEN}`,
      "content-type": "application/json",
    };
    const mcpHeaders = {
      authorization: `Bearer ${ALICE_TOKEN}`,
      "content-type": "application/json",
    };
    const worker = await unstable_dev("src/worker/index.ts", {
      config: "wrangler.toml",
      experimental: { disableExperimentalWarning: true },
      logLevel: "error",
      persistTo: stateDir,
      vars: {
        CTXBASE_OWNER_TOKEN_HASH: await sha256Hex(OWNER_TOKEN),
        CTXBASE_OAUTH_SECRET: OAUTH_SECRET,
      },
    });
    try {
      await seedAgentAndEntry(worker, ownerHeaders);

      // Lower archive threshold (maxEntries: 10, keepEntries: 3) via /setup/config so 12 remembers force rotation in real DO + R2
      const stRes = await worker.fetch("/setup/status?lite=1", { headers: ownerHeaders });
      const stJson = (await stRes.json()) as { configVersion: string | null };
      const cfgRes = await worker.fetch("/setup/config?lite=1", {
        method: "POST",
        headers: ownerHeaders,
        body: JSON.stringify({
          expectedConfigVersion: stJson.configVersion,
          archive: { thresholdBytes: 16 * 1024, maxEntries: 10, keepEntries: 3 },
        }),
      });
      assert.equal(cfgRes.status, 200);

      // Fire 12 concurrent remembers to the same section through real SectionAppender DO
      const rememberResults = await Promise.all(
        Array.from({ length: 12 }, (_, i) =>
          worker
            .fetch("/mcp/alice", {
              method: "POST",
              headers: mcpHeaders,
              body: JSON.stringify({
                jsonrpc: "2.0",
                id: 100 + i,
                method: "tools/call",
                params: {
                  name: "remember",
                  arguments: { section: "shared", text: `workerd同時追記マーカー_${String(i).padStart(2, "0")}` },
                },
              }),
            })
            .then((r) => r.json() as Promise<{ result?: { isError?: boolean; content?: { text: string }[] } }>),
        ),
      );
      for (const r of rememberResults) {
        assert.equal(r.result?.isError, false);
        assert.ok((r.result?.content?.[0]?.text ?? "").includes("op: "), "remember must include operationId");
      }

      // Search must find all 12 concurrent entries (current + archive) with zero loss and zero duplication
      const searchRes = await worker.fetch("/mcp/alice", {
        method: "POST",
        headers: mcpHeaders,
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: 200,
          method: "tools/call",
          params: { name: "search", arguments: { query: "workerd同時追記マーカー_" } },
        }),
      });
      assert.equal(searchRes.status, 200);
      const searchJson = (await searchRes.json()) as { result?: { isError?: boolean; content?: { text: string }[] } };
      const searchText = searchJson.result?.content?.[0]?.text ?? "";
      assert.ok(searchText.startsWith("読める範囲で12件中12件を表示しています。"), searchText);

      // Direct header update without expectedHeaderSha256 -> 400; with wrong hash -> 409; with current hash -> 200
      const noHash = await worker.fetch("/setup/header", {
        method: "POST",
        headers: ownerHeaders,
        body: JSON.stringify({ section: "shared", header: "# shared\n\nハッシュ無し" }),
      });
      assert.equal(noHash.status, 400);

      const badHash = await worker.fetch("/setup/header", {
        method: "POST",
        headers: ownerHeaders,
        body: JSON.stringify({
          section: "shared",
          header: "# shared\n\n古いハッシュ",
          expectedHeaderSha256: "0".repeat(64),
        }),
      });
      assert.equal(badHash.status, 409);

      const fullStatus = (await (await worker.fetch("/setup/status", { headers: ownerHeaders })).json()) as {
        sections: Array<{ name: string; headerSha256: string }>;
      };
      const sharedSha = fullStatus.sections.find((s) => s.name === "shared")?.headerSha256;
      assert.ok(typeof sharedSha === "string" && sharedSha.length === 64);

      const okHeader = await worker.fetch("/setup/header", {
        method: "POST",
        headers: ownerHeaders,
        body: JSON.stringify({
          section: "shared",
          header: "# shared\n\nworkerd検証済みヘッダー",
          expectedHeaderSha256: sharedSha,
        }),
      });
      assert.equal(okHeader.status, 200);
      const okHeaderJson = (await okHeader.json()) as { operationId?: string };
      assert.ok(typeof okHeaderJson.operationId === "string" && okHeaderJson.operationId.length > 0);

      // Diagnostics shows 0 pending journals, >=1 header history entry, and rateLimitBindings status
      const diagRes = await worker.fetch("/setup/diagnostics", { headers: ownerHeaders });
      assert.equal(diagRes.status, 200);
      assert.ok(diagRes.headers.get("x-request-id"), "real workerd response must carry X-Request-Id");
      const diagJson = (await diagRes.json()) as {
        pendingTransactionCount: number;
        storageSummary: { headerHistoryCount: number };
        rateLimitBindings: { ok: boolean; missing: string[] };
      };
      assert.equal(diagJson.pendingTransactionCount, 0);
      assert.ok(diagJson.storageSummary.headerHistoryCount >= 1);
      // Wrangler 3.x ignores [[ratelimits]] top-level syntax (requires Wrangler 4.36.0+ in Stage 12/F),
      // so diagnostics must surface missing bindings rather than silently reporting ok.
      assert.equal(diagJson.rateLimitBindings.ok, false);
      assert.equal(diagJson.rateLimitBindings.missing.length, 5);

      // Stage 5 J in real workerd: 405 method mismatch, 413 payload_too_large, and MCP future protocolVersion negotiation
      const method405 = await worker.fetch("/mcp/alice", { method: "GET" });
      assert.equal(method405.status, 405);
      assert.equal(method405.headers.get("allow"), "POST");
      assert.ok(method405.headers.get("x-request-id"));

      const overLimit = await worker.fetch("/mcp/alice", {
        method: "POST",
        headers: mcpHeaders,
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: 900,
          method: "tools/call",
          params: { name: "remember", arguments: { section: "shared", text: "a".repeat(300 * 1024) } },
        }),
      });
      assert.equal(overLimit.status, 413);
      assert.ok(overLimit.headers.get("x-request-id"));

      const futureProto = await worker.fetch("/mcp/alice", {
        method: "POST",
        headers: mcpHeaders,
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: 901,
          method: "initialize",
          params: { protocolVersion: "2099-01-01" },
        }),
      });
      assert.equal(futureProto.status, 200);
      const futureProtoJson = (await futureProto.json()) as { result?: { protocolVersion?: string } };
      assert.equal(futureProtoJson.result?.protocolVersion, "2025-06-18");

      // Stage 6 I in real workerd: security headers, Cache-Control policy, OPTIONS 405 (no CORS), and session revoke-all
      const optRes = await worker.fetch("/mcp/alice", { method: "OPTIONS" });
      assert.equal(optRes.status, 405);
      assert.equal(optRes.headers.get("access-control-allow-origin"), null);
      assert.equal(optRes.headers.get("x-frame-options"), "DENY");
      assert.equal(optRes.headers.get("referrer-policy"), "no-referrer");
      assert.equal(optRes.headers.get("x-content-type-options"), "nosniff");
      assert.equal(optRes.headers.get("cache-control"), "no-store");

      const metaRes = await worker.fetch("/.well-known/oauth-authorization-server");
      assert.equal(metaRes.status, 200);
      assert.equal(metaRes.headers.get("cache-control"), "public, max-age=300");

      const revAllRes = await worker.fetch("/setup/session/revoke-all", {
        method: "POST",
        headers: ownerHeaders,
        body: JSON.stringify({}),
      });
      assert.equal(revAllRes.status, 200);
      assert.equal(revAllRes.headers.get("cache-control"), "no-store");
      const revAllJson = (await revAllRes.json()) as { ok: boolean; ownerSessionEpoch: number };
      assert.equal(revAllJson.ok, true);
      assert.equal(revAllJson.ownerSessionEpoch, 1);

      // Recovery transactions endpoint works cleanly via real DO
      const recRes = await worker.fetch("/setup/recovery/transactions", {
        method: "POST",
        headers: ownerHeaders,
        body: JSON.stringify({ section: "shared" }),
      });
      assert.equal(recRes.status, 200);
      const recJson = (await recRes.json()) as { ok: boolean; results: Array<{ status: string }> };
      assert.equal(recJson.ok, true);
      assert.equal(recJson.results[0]?.status, "noop");
    } finally {
      await worker.stop();
      rmSync(stateDir, { recursive: true, force: true });
    }
  },
);
