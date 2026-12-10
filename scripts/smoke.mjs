// HTTP smoke test: serves the built worker over a real local HTTP server
// (in-memory storage) and performs the MCP round trip
// initialize -> tools/list -> remember -> read_context -> search -> /export,
// plus an unauthenticated 401 check. Run after `npm run build`.
import { createHash } from "node:crypto";
import { createServer } from "node:http";
import vm from "node:vm";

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
  proposalGenerator: {
    provider: "smoke-mock",
    async generate({ section, entries }) {
      return {
        model: "smoke-mock:v1",
        summary: `${section} の ${entries.length} 件を整理`,
        proposedHeader: `# ${section}\n\n- 昇格済み: スモークテストの記憶`,
        promoted: [{ text: "スモークテストの記憶", reason: "via: claude-code" }],
        merged: [],
        dropped: [],
      };
    },
  },
});

const server = createServer(async (req, res) => {
  const chunks = [];
  for await (const c of req) chunks.push(c);
  const body = Buffer.concat(chunks);
  const request = new Request(`http://${req.headers.host || "127.0.0.1"}${req.url}`, {
    method: req.method,
    headers: req.headers,
    body: body.length ? body : undefined,
  });
  const response = await worker.fetch(request);
  const resHeaders = {};
  response.headers.forEach((v, k) => {
    if (k !== "set-cookie") resHeaders[k] = v;
  });
  const setCookies = response.headers.getSetCookie?.() ?? [];
  if (setCookies.length > 0) resHeaders["set-cookie"] = setCookies;
  res.writeHead(response.status, resHeaders);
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
check("server version is 0.2.0", init.json?.result?.serverInfo?.version === "0.2.0", init.json?.result?.serverInfo?.version ?? "");
check(
  "initialize instructions declare the caller's identity (feature C)",
  (init.json?.result?.instructions ?? "").includes("via: claude-code として接続しています"),
);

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
check("read_context opens with the identity declaration (feature C)", ctxText.startsWith("【接続中の身元（サーバー申告）】"));
check("read_context bundles the operating rules", ctxText.includes("運用ルール"));
check("memory data is wrapped in boundary tags", ctxText.includes('<memory_entries trust="data-only">'));

const search = await rpc(5, "tools/call", { name: "search", arguments: { query: "スモーク" } });
check("search finds the entry", (search.json?.result?.content?.[0]?.text ?? "").includes("スモークテストの記憶です"));

const exp = await fetch(`${base}/export`, { headers: { authorization: "Bearer smoke-owner-token" } });
const expJson = await exp.json();
check("/export with owner token returns files", exp.status === 200 && "spaces/shared.md" in (expJson.files ?? {}));

const expAgent = await fetch(`${base}/export`, { headers: { authorization: "Bearer smoke-agent-token" } });
check("/export refuses agent tokens", expAgent.status === 403);

// v0.1.1: per-agent URL (feature A) and the setup screen.
const pathed = await fetch(`${base}/mcp/claude-code`, {
  method: "POST",
  headers: agentAuth,
  body: JSON.stringify({ jsonrpc: "2.0", id: 9, method: "initialize", params: {} }),
});
check("per-agent URL accepts the matching token", pathed.status === 200);

const unknownAgent = await fetch(`${base}/mcp/no-such-agent`, {
  method: "POST",
  headers: agentAuth,
  body: JSON.stringify({ jsonrpc: "2.0", id: 10, method: "initialize", params: {} }),
});
check("per-agent URL with unknown agent is 404", unknownAgent.status === 404);

const setupLocked = await fetch(`${base}/setup`);
check("/setup without owner token is 401", setupLocked.status === 401);
const setupLockedHtml = await setupLocked.text();
const setupScripts = [...setupLockedHtml.matchAll(/<script\b[^>]*>([\s\S]*?)<\/script>/gi)].map((m) => m[1] ?? "");
let setupScriptParseErr = "";
if (setupScripts.length === 0) {
  setupScriptParseErr = "no inline <script> found";
} else {
  for (let i = 0; i < setupScripts.length; i++) {
    try {
      new vm.Script(setupScripts[i], { filename: `/setup#inline-script-${i}.js` });
    } catch (err) {
      setupScriptParseErr = err instanceof Error ? err.message : String(err);
      break;
    }
  }
}
check("/setup inline script passes JS syntax check", setupScriptParseErr === "", setupScriptParseErr);

const setupStatus = await fetch(`${base}/setup/status`, {
  headers: { authorization: "Bearer smoke-owner-token" },
});
const setupJson = await setupStatus.json().catch(() => null);
check(
  "/setup/status with owner token reports agent state",
  setupStatus.status === 200 &&
    Array.isArray(setupJson?.agents) &&
    setupJson.agents.some((a) => a.id === "claude-code" && a.sharedRecorded === true),
);

// v0.2: OAuth through the bare /mcp endpoint is refused with guidance.
const unbound = await fetch(
  `${base}/oauth/authorize?response_type=code&client_id=c1&redirect_uri=${encodeURIComponent(
    "https://client.example/callback",
  )}&code_challenge=abc&code_challenge_method=S256`,
);
const unboundText = await unbound.text();
check(
  "OAuth authorize without a per-agent URL is refused with guidance",
  unbound.status === 400 && unboundText.includes("/setup"),
  String(unbound.status),
);

// v0.2: connection detection is by MCP traffic (lastSeenAt), not test writes.
check(
  "/setup/status marks the agent connected via lastSeenAt",
  setupJson.agents.some((a) => a.id === "claude-code" && a.connected === true && typeof a.lastSeenAt === "string"),
);

// stage 4: promotion proposal generate -> reject (no change) -> generate -> approve (header updated + archived)
const ownerPost = { authorization: "Bearer smoke-owner-token", "content-type": "application/json" };
const propUnauth = await fetch(`${base}/setup/proposals/generate`, {
  method: "POST",
  headers: agentAuth,
  body: JSON.stringify({ section: "shared" }),
});
check("proposal generate refuses agent token (401)", propUnauth.status === 401);

const gen1 = await fetch(`${base}/setup/proposals/generate`, {
  method: "POST",
  headers: ownerPost,
  body: JSON.stringify({ section: "shared" }),
});
const gen1Json = await gen1.json();
check("proposal generate creates draft without mutating header", gen1.status === 200 && gen1Json.proposals?.length === 1);

const rej = await fetch(`${base}/setup/proposals/reject`, {
  method: "POST",
  headers: ownerPost,
  body: JSON.stringify({ section: "shared", proposalId: gen1Json.proposal.id }),
});
const rejJson = await rej.json();
check(
  "proposal reject discards draft and leaves entry intact",
  rej.status === 200 &&
    rejJson.proposals?.length === 0 &&
    rejJson.sections?.find((s) => s.name === "shared")?.entryCount === 1,
);

const gen2 = await fetch(`${base}/setup/proposals/generate`, {
  method: "POST",
  headers: ownerPost,
  body: JSON.stringify({ section: "shared" }),
});
const gen2Json = await gen2.json();
const app = await fetch(`${base}/setup/proposals/approve`, {
  method: "POST",
  headers: ownerPost,
  body: JSON.stringify({ section: "shared", proposalId: gen2Json.proposal.id }),
});
const appJson = await app.json();
check(
  "proposal approve updates header and archives entries",
  app.status === 200 &&
    appJson.archivedCount === 1 &&
    appJson.proposals?.length === 0 &&
    appJson.sections?.find((s) => s.name === "shared")?.entryCount === 0 &&
    (appJson.sections?.find((s) => s.name === "shared")?.header ?? "").includes("昇格済み: スモークテストの記憶"),
);

server.close();
console.log(failures === 0 ? "SMOKE OK" : `SMOKE FAILED (${failures})`);
process.exit(failures === 0 ? 0 : 1);
