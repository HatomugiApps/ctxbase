import assert from "node:assert/strict";
import { spawn, spawnSync, type ChildProcess } from "node:child_process";
import { existsSync, mkdtempSync, rmSync } from "node:fs";
import { createServer, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

import { VERSION, sha256Hex } from "../src/core/index.js";

const ROOT = (() => {
  const fromDist = fileURLToPath(new URL("../../", import.meta.url));
  if (existsSync(join(fromDist, "package.json"))) return fromDist;
  return fileURLToPath(new URL("../", import.meta.url));
})();

const WRANGLER_BIN = join(ROOT, "node_modules", "wrangler", "bin", "wrangler.js");

interface DevWorkerHandle {
  baseUrl: string;
  fetch(path: string, init?: RequestInit): Promise<Response>;
  stop(): Promise<void>;
}

async function cleanupTempDir(dir: string): Promise<void> {
  for (let i = 0; i < 15; i++) {
    try {
      rmSync(dir, { recursive: true, force: true });
      return;
    } catch (err: any) {
      if (err?.code !== "EBUSY" && err?.code !== "EPERM" && err?.code !== "ENOTEMPTY") {
        return;
      }
      await new Promise((r) => setTimeout(r, 100));
    }
  }
}

async function stopChildProcess(child: ChildProcess): Promise<void> {
  if (child.exitCode !== null || child.signalCode !== null) return;
  const closed = new Promise<void>((resolve) => {
    child.once("close", () => resolve());
    child.once("exit", () => resolve());
  });
  try {
    if (process.platform === "win32" && child.pid) {
      spawnSync("taskkill", ["/PID", String(child.pid), "/T", "/F"], { stdio: "ignore" });
    } else {
      child.kill("SIGTERM");
    }
  } catch {
    // ignore kill race
  }
  await Promise.race([
    closed,
    new Promise<void>((resolve) =>
      setTimeout(() => {
        try {
          child.kill("SIGKILL");
        } catch {
          // ignore
        }
        resolve();
      }, 5_000),
    ),
  ]);
  child.stdout?.destroy();
  child.stderr?.destroy();
}

async function startWranglerDev(opts: {
  persistTo: string;
  vars?: Record<string, string>;
  config?: string;
  startupTimeoutMs?: number;
}): Promise<DevWorkerHandle> {
  assert.ok(existsSync(WRANGLER_BIN), `wrangler binary not found at ${WRANGLER_BIN}`);
  const args = [
    WRANGLER_BIN,
    "dev",
    "--local",
    "--port",
    "0",
    "--inspector-port",
    "0",
    "--ip",
    "127.0.0.1",
    "--config",
    opts.config ?? "wrangler.toml",
    "--persist-to",
    opts.persistTo,
    "--show-interactive-dev-session=false",
  ];
  for (const [k, v] of Object.entries(opts.vars ?? {})) {
    args.push("--var", `${k}:${v}`);
  }

  const child = spawn(process.execPath, args, {
    cwd: ROOT,
    stdio: ["ignore", "pipe", "pipe"],
    env: {
      ...process.env,
      WRANGLER_SEND_METRICS: "false",
      NO_COLOR: "1",
    },
  });

  const logs: string[] = [];
  const startupTimeoutMs = opts.startupTimeoutMs ?? 30_000;

  const baseUrl = await new Promise<string>((resolve, reject) => {
    let settled = false;
    const timer = setTimeout(() => {
      if (settled) return;
      settled = true;
      reject(new Error(`wrangler dev timed out after ${startupTimeoutMs}ms.\nLogs:\n${logs.join("")}`));
    }, startupTimeoutMs);

    const onChunk = (chunk: Buffer | string) => {
      const text = typeof chunk === "string" ? chunk : chunk.toString("utf8");
      logs.push(text);
      const match = text.match(/Ready on (https?:\/\/[^\s]+)/i);
      if (match && !settled) {
        settled = true;
        clearTimeout(timer);
        resolve(match[1]!.replace(/\/+$/, ""));
      }
    };

    child.stdout?.on("data", onChunk);
    child.stderr?.on("data", onChunk);
    child.once("error", (err) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      reject(err);
    });
    child.once("exit", (code, signal) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      reject(
        new Error(
          `wrangler dev exited before becoming ready (code=${String(code)}, signal=${String(signal)}).\nLogs:\n${logs.join("")}`,
        ),
      );
    });
  }).catch(async (err) => {
    await stopChildProcess(child);
    throw err;
  });

  return {
    baseUrl,
    fetch(path: string, init?: RequestInit) {
      const url = path.startsWith("http://") || path.startsWith("https://") ? path : `${baseUrl}${path}`;
      return globalThis.fetch(url, init);
    },
    stop: () => stopChildProcess(child),
  };
}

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
  worker: DevWorkerHandle,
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
    let worker: DevWorkerHandle | null = null;
    try {
      worker = await startWranglerDev({
        persistTo: stateDir,
        vars: {
          CTXBASE_OWNER_TOKEN_HASH: await sha256Hex(OWNER_TOKEN),
          CTXBASE_OAUTH_SECRET: OAUTH_SECRET,
          GEMINI_API_KEY: "test-gemini-key",
          // Non-HTTPS base URL must be rejected cleanly before sending (spec §3.E).
          GEMINI_BASE_URL: `${mock.baseUrl}/v1beta`,
        },
      });
      const health = await worker.fetch("/health");
      assert.equal(health.status, 200);
      assert.ok((health.headers.get("content-type") ?? "").includes("application/json"));
      assert.deepEqual(await health.json(), { ok: true, version: VERSION });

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
      if (worker) await worker.stop();
      await mock.close();
      await cleanupTempDir(stateDir);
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
    const worker = await startWranglerDev({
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
      await cleanupTempDir(stateDir);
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
    const worker = await startWranglerDev({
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
      // Wrangler 4.x loads [[ratelimits]] top-level bindings in local workerd,
      // so diagnostics must report rateLimitBindings.ok === true with zero missing bindings.
      assert.equal(diagJson.rateLimitBindings.ok, true);
      assert.deepEqual(diagJson.rateLimitBindings.missing, []);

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
      await cleanupTempDir(stateDir);
    }
  },
);

test(
  "real workerd runtime (Wrangler 4): [[ratelimits]] bindings enforce counts, return 429, isolate PUBLIC vs MCP and AUTH vs MCP buckets, and report ok in diagnostics",
  { timeout: 60_000 },
  async () => {
    const stateDir = mkdtempSync(join(tmpdir(), "ctxbase-workerd-rl-"));
    const ownerHeaders = {
      authorization: `Bearer ${OWNER_TOKEN}`,
      "content-type": "application/json",
    };
    const mcpHeaders = {
      authorization: `Bearer ${ALICE_TOKEN}`,
      "content-type": "application/json",
    };
    const worker = await startWranglerDev({
      persistTo: stateDir,
      vars: {
        CTXBASE_OWNER_TOKEN_HASH: await sha256Hex(OWNER_TOKEN),
        CTXBASE_OAUTH_SECRET: OAUTH_SECRET,
      },
    });
    try {
      await seedAgentAndEntry(worker, ownerHeaders);

      // 1. Diagnostics confirms all 5 [[ratelimits]] bindings are wired in local Wrangler 4 runtime
      const diagRes = await worker.fetch("/setup/diagnostics", { headers: ownerHeaders });
      assert.equal(diagRes.status, 200);
      const diagJson = (await diagRes.json()) as {
        version: string;
        r2: { ok: boolean };
        durableObject: { ok: boolean; configured: boolean; mode: string };
        rateLimitBindings: { ok: boolean; missing: string[] };
      };
      assert.equal(diagJson.version, VERSION);
      assert.equal(diagJson.r2.ok, true);
      assert.equal(diagJson.durableObject.ok, true);
      assert.equal(diagJson.durableObject.configured, true);
      assert.equal(diagJson.durableObject.mode, "durable_object");
      assert.equal(diagJson.rateLimitBindings.ok, true);
      assert.deepEqual(diagJson.rateLimitBindings.missing, []);

      // 2. PUBLIC_RATE_LIMITER (limit=60/60s): 60 requests succeed, 61st returns 429 with Retry-After
      const pubHeaders = { "cf-connecting-ip": "203.0.113.10" };
      for (let i = 0; i < 60; i++) {
        const res = await worker.fetch("/health", { headers: pubHeaders });
        assert.equal(res.status, 200, `expected 200 on PUBLIC request #${i + 1}, got ${res.status}`);
      }
      const pubLimited = await worker.fetch("/health", { headers: pubHeaders });
      assert.equal(pubLimited.status, 429, "61st PUBLIC request must be rate-limited with 429");
      assert.ok(pubLimited.headers.get("retry-after"), "429 response must include Retry-After");
      assert.ok(pubLimited.headers.get("x-request-id"), "429 response must include X-Request-Id");
      const pubLimitedJson = (await pubLimited.json()) as { error?: string };
      assert.equal(pubLimitedJson.error, "rate_limited");

      // 3. Bucket isolation (PUBLIC exhausted -> authenticated MCP still succeeds in MCP_RATE_LIMITER)
      const mcpAfterPub = await worker.fetch("/mcp/alice", {
        method: "POST",
        headers: { ...mcpHeaders, "cf-connecting-ip": "203.0.113.10" },
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: 501,
          method: "initialize",
          params: { protocolVersion: "2025-06-18" },
        }),
      });
      assert.equal(
        mcpAfterPub.status,
        200,
        "authenticated MCP call must not be blocked when PUBLIC_RATE_LIMITER is exhausted",
      );

      // 4. AUTH_RATE_LIMITER (limit=20/60s): 20 failed auth attempts return 401, 21st returns 429;
      //    authenticated MCP bucket remains unaffected for valid credentials.
      const badHeaders = {
        authorization: "Bearer wrong-token-value",
        "content-type": "application/json",
        "cf-connecting-ip": "203.0.113.11",
      };
      for (let i = 0; i < 20; i++) {
        const res = await worker.fetch("/mcp/alice", {
          method: "POST",
          headers: badHeaders,
          body: JSON.stringify({ jsonrpc: "2.0", id: 600 + i, method: "initialize", params: {} }),
        });
        assert.equal(res.status, 401, `expected 401 on AUTH fail #${i + 1}, got ${res.status}`);
      }
      const authLimited = await worker.fetch("/mcp/alice", {
        method: "POST",
        headers: badHeaders,
        body: JSON.stringify({ jsonrpc: "2.0", id: 699, method: "initialize", params: {} }),
      });
      assert.equal(authLimited.status, 429, "21st failed auth attempt must hit AUTH_RATE_LIMITER (429)");
      assert.ok(authLimited.headers.get("retry-after"));

      const mcpAfterAuth = await worker.fetch("/mcp/alice", {
        method: "POST",
        headers: { ...mcpHeaders, "cf-connecting-ip": "203.0.113.11" },
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: 700,
          method: "initialize",
          params: { protocolVersion: "2025-06-18" },
        }),
      });
      assert.equal(
        mcpAfterAuth.status,
        200,
        "valid authenticated MCP call must still succeed when AUTH_RATE_LIMITER is exhausted",
      );
    } finally {
      await worker.stop();
      await cleanupTempDir(stateDir);
    }
  },
);

async function waitForRateLimitWindowHeadroom(minRemainingMs = 20_000): Promise<void> {
  const remaining = 60_000 - (Date.now() % 60_000);
  if (remaining < minRemainingMs) {
    await new Promise((r) => setTimeout(r, remaining + 250));
  }
}

async function runConcurrentBatch<T>(
  count: number,
  concurrency: number,
  fn: (index: number) => Promise<T>,
): Promise<T[]> {
  const results = new Array<T>(count);
  let next = 0;
  async function runner(): Promise<void> {
    while (true) {
      const idx = next++;
      if (idx >= count) return;
      results[idx] = await fn(idx);
    }
  }
  await Promise.all(Array.from({ length: Math.min(concurrency, count) }, () => runner()));
  return results;
}

test(
  "real workerd runtime (Wrangler 4): remaining [[ratelimits]] thresholds enforce MCP (180), OWNER_TRANSFER (600), and EXPENSIVE-only (30) without cross-bucket consumption",
  { timeout: 60_000 },
  async () => {
    const stateDir = mkdtempSync(join(tmpdir(), "ctxbase-workerd-rl-rest-"));
    const ownerHeaders = {
      authorization: `Bearer ${OWNER_TOKEN}`,
      "content-type": "application/json",
    };
    const mcpHeaders = {
      authorization: `Bearer ${ALICE_TOKEN}`,
      "content-type": "application/json",
    };
    const worker = await startWranglerDev({
      persistTo: stateDir,
      vars: {
        CTXBASE_OWNER_TOKEN_HASH: await sha256Hex(OWNER_TOKEN),
        CTXBASE_OAUTH_SECRET: OAUTH_SECRET,
      },
    });
    try {
      // Seed alice via owner setup routes without sending any MCP call as alice,
      // so alice starts with 0 requests in MCP_RATE_LIMITER.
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

      // Miniflare local Rate Limiter aligns 60s buckets to wall-clock minutes; ensure ample headroom.
      await waitForRateLimitWindowHeadroom(20_000);
      const epochStart = Math.floor(Date.now() / 60_000);

      // 1. MCP_RATE_LIMITER (limit=180/60s): 180 authenticated MCP ping calls succeed, 181st returns 429.
      const mcpStatuses = await runConcurrentBatch(180, 12, async (i) => {
        const res = await worker.fetch("/mcp/alice", {
          method: "POST",
          headers: mcpHeaders,
          body: JSON.stringify({ jsonrpc: "2.0", id: i + 1, method: "ping" }),
        });
        const body = (await res.json()) as { result?: Record<string, unknown> };
        assert.deepEqual(body.result, {}, `expected empty ping result on MCP #${i + 1}`);
        return res.status;
      });
      assert.ok(
        mcpStatuses.every((s) => s === 200),
        `expected 180x200 on MCP_RATE_LIMITER, got non-200s: ${mcpStatuses.filter((s) => s !== 200).join(",")}`,
      );
      const mcp181 = await worker.fetch("/mcp/alice", {
        method: "POST",
        headers: mcpHeaders,
        body: JSON.stringify({ jsonrpc: "2.0", id: 181, method: "ping" }),
      });
      assert.equal(mcp181.status, 429, "181st authenticated MCP request must return 429");
      assert.ok(mcp181.headers.get("retry-after"), "MCP 429 must include Retry-After");
      assert.ok(mcp181.headers.get("x-request-id"), "MCP 429 must include X-Request-Id");
      const mcp181Json = (await mcp181.json()) as { error?: string };
      assert.equal(mcp181Json.error, "rate_limited");

      // 2. OWNER_TRANSFER_RATE_LIMITER (limit=600/60s): 1 manifest + 599 object reads = 600 succeed, 601st returns 429.
      const manifestRes = await worker.fetch("/setup/backup/manifest", { headers: ownerHeaders });
      assert.equal(manifestRes.status, 200, "1st OWNER_TRANSFER request (manifest) must return 200");
      const manifestJson = (await manifestRes.json()) as {
        objects: Array<{ key: string; etag: string }>;
      };
      const cfgObj = manifestJson.objects.find((o) => o.key === "_system/config.json");
      assert.ok(cfgObj, "manifest must include _system/config.json");

      const transferObjectPath =
        `/setup/backup/object?key=${encodeURIComponent(cfgObj.key)}&etag=${encodeURIComponent(cfgObj.etag)}`;
      const transferStatuses = await runConcurrentBatch(599, 16, async () => {
        const res = await worker.fetch(transferObjectPath, { headers: ownerHeaders });
        await res.text();
        return res.status;
      });
      assert.ok(
        transferStatuses.every((s) => s === 200),
        `expected 599x200 on OWNER_TRANSFER object reads, got non-200s: ${transferStatuses.filter((s) => s !== 200).slice(0, 10).join(",")}`,
      );
      const transfer601 = await worker.fetch(transferObjectPath, { headers: ownerHeaders });
      assert.equal(transfer601.status, 429, "601st OWNER_TRANSFER request must return 429");
      assert.ok(transfer601.headers.get("retry-after"), "OWNER_TRANSFER 429 must include Retry-After");
      assert.ok(transfer601.headers.get("x-request-id"), "OWNER_TRANSFER 429 must include X-Request-Id");
      const transfer601Json = (await transfer601.json()) as { error?: string };
      assert.equal(transfer601Json.error, "rate_limited");

      // 3. EXPENSIVE_RATE_LIMITER (limit=30/60s) via pure EXPENSIVE-only route GET /export:
      //    Running on the same worker & same owner within the same 60s window proves BOTH:
      //    (a) 600 OWNER_TRANSFER requests consumed 0 quota from EXPENSIVE_RATE_LIMITER, and
      //    (b) EXPENSIVE_RATE_LIMITER allows exactly 30 requests and rejects the 31st with 429.
      const expensiveStatuses = await runConcurrentBatch(30, 8, async () => {
        const res = await worker.fetch("/export", { headers: ownerHeaders });
        await res.text();
        return res.status;
      });
      assert.ok(
        expensiveStatuses.every((s) => s === 200),
        `expected 30x200 on EXPENSIVE_RATE_LIMITER (GET /export), got non-200s: ${expensiveStatuses.filter((s) => s !== 200).join(",")}`,
      );
      const expensive31 = await worker.fetch("/export", { headers: ownerHeaders });
      assert.equal(expensive31.status, 429, "31st EXPENSIVE request must return 429");
      assert.ok(expensive31.headers.get("retry-after"), "EXPENSIVE 429 must include Retry-After");
      assert.ok(expensive31.headers.get("x-request-id"), "EXPENSIVE 429 must include X-Request-Id");
      const expensive31Json = (await expensive31.json()) as { error?: string };
      assert.equal(expensive31Json.error, "rate_limited");

      // Sanity check that the whole measurement completed within the same 60s wall-clock window
      assert.equal(
        Math.floor(Date.now() / 60_000),
        epochStart,
        "measurement crossed a 60s wall-clock window boundary unexpectedly",
      );

      // Owner MCP admin route remains unaffected after both OWNER_TRANSFER and EXPENSIVE are exhausted
      const ownerStatusAfter = await worker.fetch("/setup/status?lite=1", { headers: ownerHeaders });
      assert.equal(
        ownerStatusAfter.status,
        200,
        "owner MCP admin route must remain unaffected when OWNER_TRANSFER and EXPENSIVE buckets are exhausted",
      );
    } finally {
      await worker.stop();
      await cleanupTempDir(stateDir);
    }
  },
);
