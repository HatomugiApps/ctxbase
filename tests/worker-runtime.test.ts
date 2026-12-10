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
  "real workerd runtime: default Gemini promotion generate -> approve succeeds over R2, DO, and native fetch",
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
        promotionLlm?: { configured?: boolean; provider?: string | null };
      };
      assert.deepEqual(statusJson.promotionLlm, { configured: true, provider: "gemini" });

      await seedAgentAndEntry(worker, ownerHeaders);

      // Unauthenticated and agent tokens must still be refused in workerd
      const unauthGen = await worker.fetch("/setup/proposals/generate", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ section: "shared" }),
      });
      assert.equal(unauthGen.status, 401);

      // Generate proposal via real Worker entrypoint + real workerd globalThis.fetch
      const genRes = await worker.fetch("/setup/proposals/generate", {
        method: "POST",
        headers: ownerHeaders,
        body: JSON.stringify({ section: "shared" }),
      });
      const genBody = (await genRes.json()) as {
        error?: string;
        proposal?: { id: string; model: string; summary: string; proposedHeader: string };
        proposals?: unknown[];
        sections?: { name: string; header: string; entryCount: number }[];
      };
      assert.equal(genRes.status, 200, `unexpected generate failure: ${JSON.stringify(genBody)}`);
      assert.equal(genBody.proposal?.model, "gemini:gemini-3.5-flash-lite");
      assert.equal(genBody.proposals?.length, 1);
      // Safety valve: section header and entry remain untouched until approval
      const sharedBeforeApprove = genBody.sections?.find((s) => s.name === "shared");
      assert.equal(sharedBeforeApprove?.entryCount, 1);
      assert.ok(!(sharedBeforeApprove?.header ?? "").includes("workerd 検証済み"));
      // Verify Gemini API received x-goog-api-key and performed 404 -> 200 fallback
      assert.equal(mock.requests.length, 2);
      assert.equal(mock.requests[0]?.headers["x-goog-api-key"], "test-gemini-key");

      // Approve proposal -> SectionAppender DO updates header & archives entry in R2
      const appRes = await worker.fetch("/setup/proposals/approve", {
        method: "POST",
        headers: ownerHeaders,
        body: JSON.stringify({ section: "shared", proposalId: genBody.proposal?.id }),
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
  "real workerd runtime: OpenAI and Anthropic promotion generate succeed over native fetch",
  { timeout: 60_000 },
  async () => {
    const mock = await startMockLlmServer();
    const ownerHeaders = {
      authorization: `Bearer ${OWNER_TOKEN}`,
      "content-type": "application/json",
    };
    const cases: {
      provider: string;
      vars: Record<string, string>;
      expectedModelPrefix: string;
    }[] = [
      {
        provider: "openai",
        vars: {
          PROMOTION_PROVIDER: "openai",
          OPENAI_API_KEY: "test-openai-key",
          OPENAI_BASE_URL: `${mock.baseUrl}/v1`,
        },
        expectedModelPrefix: "openai:",
      },
      {
        provider: "anthropic",
        vars: {
          PROMOTION_PROVIDER: "anthropic",
          ANTHROPIC_API_KEY: "test-anthropic-key",
          ANTHROPIC_BASE_URL: `${mock.baseUrl}/v1`,
        },
        expectedModelPrefix: "anthropic:",
      },
    ];
    try {
      for (const c of cases) {
        const stateDir = mkdtempSync(join(tmpdir(), "ctxbase-workerd-"));
        const worker = await unstable_dev("src/worker/index.ts", {
          config: "wrangler.toml",
          experimental: { disableExperimentalWarning: true },
          logLevel: "error",
          persistTo: stateDir,
          vars: {
            CTXBASE_OWNER_TOKEN_HASH: await sha256Hex(OWNER_TOKEN),
            CTXBASE_OAUTH_SECRET: OAUTH_SECRET,
            ...c.vars,
          },
        });
        try {
          await seedAgentAndEntry(worker, ownerHeaders);
          const genRes = await worker.fetch("/setup/proposals/generate", {
            method: "POST",
            headers: ownerHeaders,
            body: JSON.stringify({ section: "shared" }),
          });
          const genBody = (await genRes.json()) as {
            error?: string;
            proposal?: { model: string };
          };
          assert.equal(genRes.status, 200, `${c.provider} generate failed: ${JSON.stringify(genBody)}`);
          assert.ok(
            genBody.proposal?.model.startsWith(c.expectedModelPrefix),
            `expected ${c.expectedModelPrefix}*, got ${genBody.proposal?.model}`,
          );
        } finally {
          await worker.stop();
          rmSync(stateDir, { recursive: true, force: true });
        }
      }
    } finally {
      await mock.close();
    }
  },
);
