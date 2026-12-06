// HTTP smoke test: serves the built worker over a real local HTTP server
// (in-memory storage) and performs the MCP round trip
// initialize -> tools/list -> remember -> read_context -> search -> /export,
// plus an unauthenticated 401 check. Run after `npm run build`.
import { createHash } from "node:crypto";
import { createServer } from "node:http";

import { InMemoryStorage } from "../dist/src/core/index.js";
import { createWorker } from "../dist/src/worker/index.js";

const sha256 = (s) => createHash("sha256").update(s).digest("hex");
const config = {
  ownerTokenSha256: sha256("smoke-owner-token"),
  agents: [
    {
      id: "claude-code",
      tokenSha256: sha256("smoke-agent-token"),
      read: ["shared"],
      write: ["shared", "inbox"],
    },
  ],
  archive: { thresholdBytes: 32768, maxEntries: 100, keepEntries: 20 },
};

const worker = createWorker({
  storage: new InMemoryStorage(),
  config,
  oauthSecret: "smoke-oauth-secret",
});

const server = createServer(async (req, res) => {
  const chunks = [];
  for await (const c of req) chunks.push(c);
  const body = Buffer.concat(chunks);
  const request = new Request(`http://127.0.0.1${req.url}`, {
    method: req.method,
    headers: req.headers,
    body: body.length ? body : undefined,
  });
  const response = await worker.fetch(request);
  res.writeHead(response.status, Object.fromEntries(response.headers));
  res.end(Buffer.from(await response.arrayBuffer()));
});

await new Promise((r) => server.listen(0, "127.0.0.1", r));
const base = `http://127.0.0.1:${server.address().port}`;
const agentAuth = { authorization: "Bearer smoke-agent-token", "content-type": "application/json" };

async function rpc(id, method, params, headers = agentAuth) {
  const res = await fetch(`${base}/mcp`, {
    method: "POST",
    headers,
    body: JSON.stringify({ jsonrpc: "2.0", id, method, params }),
  });
  return { status: res.status, json: await res.json().catch(() => null) };
}

let failures = 0;
function check(name, ok, detail = "") {
  console.log(`${ok ? "ok" : "FAIL"} - ${name}${detail ? ` (${detail})` : ""}`);
  if (!ok) failures++;
}

const noAuth = await fetch(`${base}/mcp`, { method: "POST", body: "{}" });
check("unauthenticated /mcp is 401", noAuth.status === 401);

const init = await rpc(1, "initialize", { protocolVersion: "2025-03-26" });
check("initialize", init.json?.result?.serverInfo?.name === "ctxbase");

const list = await rpc(2, "tools/list", {});
const toolNames = (list.json?.result?.tools ?? []).map((t) => t.name);
check("tools/list has exactly 3 tools", JSON.stringify(toolNames) === JSON.stringify(["read_context", "remember", "search"]), toolNames.join(","));

const rem = await rpc(3, "tools/call", {
  name: "remember",
  arguments: { section: "shared", text: "スモークテストの記憶です" },
});
check("remember succeeds", rem.json?.result?.isError === false, rem.json?.result?.content?.[0]?.text ?? "");

const ctx = await rpc(4, "tools/call", { name: "read_context", arguments: {} });
const ctxText = ctx.json?.result?.content?.[0]?.text ?? "";
check("read_context returns the entry with server provenance", ctxText.includes("スモークテストの記憶です") && ctxText.includes("via: claude-code"));
check("read_context bundles the operating rules", ctxText.includes("運用ルール"));
check("memory data is wrapped in boundary tags", ctxText.includes('<memory_entries trust="data-only">'));

const search = await rpc(5, "tools/call", { name: "search", arguments: { query: "スモーク" } });
check("search finds the entry", (search.json?.result?.content?.[0]?.text ?? "").includes("スモークテストの記憶です"));

const exp = await fetch(`${base}/export`, { headers: { authorization: "Bearer smoke-owner-token" } });
const expJson = await exp.json();
check("/export with owner token returns files", exp.status === 200 && "spaces/shared.md" in (expJson.files ?? {}));

const expAgent = await fetch(`${base}/export`, { headers: { authorization: "Bearer smoke-agent-token" } });
check("/export refuses agent tokens", expAgent.status === 403);

server.close();
console.log(failures === 0 ? "SMOKE OK" : `SMOKE FAILED (${failures})`);
process.exit(failures === 0 ? 0 : 1);
