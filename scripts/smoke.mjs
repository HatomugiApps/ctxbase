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
    provider: "gemini",
    model: "smoke-mock-v1",
    baseUrl: "https://smoke-mock.example.test/v1beta",
    destinationFingerprint: sha256(JSON.stringify(["gemini", "smoke-mock-v1", "https://smoke-mock.example.test/v1beta"])),
    async generateFromPrompt({ section }) {
      return {
        model: "gemini:smoke-mock-v1",
        summary: `${section} の記憶を整理`,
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
check("server version is 0.3.0", init.json?.result?.serverInfo?.version === "0.3.0", init.json?.result?.serverInfo?.version ?? "");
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

// P0 (H): OAuth full HTTP round trip (register -> authorize -> exchange -> /mcp/<agent> -> refresh -> code replay rejected).
const unbound = await fetch(
  `${base}/oauth/authorize?response_type=code&client_id=c1&redirect_uri=${encodeURIComponent(
    "https://client.example/callback",
  )}&code_challenge=abc&code_challenge_method=S256`,
  { redirect: "manual" },
);
const unboundText = await unbound.text();
check(
  "OAuth authorize with unregistered client is refused with 400 (no redirect)",
  unbound.status === 400 && unbound.headers.get("location") === null && unboundText.includes("/setup"),
  String(unbound.status),
);

const oauthReg = await fetch(`${base}/oauth/register`, {
  method: "POST",
  headers: { "content-type": "application/json" },
  body: JSON.stringify({
    redirect_uris: ["https://client.example/callback"],
    client_name: "smoke-oauth-client",
  }),
});
const oauthRegJson = await oauthReg.json();
check("OAuth register returns 201 + server client_id", oauthReg.status === 201 && typeof oauthRegJson.client_id === "string");

const smokeVerifier = "smoke-oauth-verifier-0123456789-abcdefghijklmnopqrstuvwxyz";
const smokeChallenge = createHash("sha256").update(smokeVerifier).digest("base64url");
const oauthFormRes = await fetch(
  `${base}/oauth/authorize?${new URLSearchParams({
    response_type: "code",
    client_id: oauthRegJson.client_id,
    redirect_uri: "https://client.example/callback",
    state: "smoke-state",
    code_challenge: smokeChallenge,
    code_challenge_method: "S256",
    resource: `${base}/mcp/claude-code`,
  }).toString()}`,
  { redirect: "manual" },
);
const oauthFormHtml = await oauthFormRes.text();
const oauthCsrfToken = /name="csrf_token" value="([^"]+)"/.exec(oauthFormHtml)?.[1] ?? "";
const oauthCsrfCookie = (oauthFormRes.headers.get("set-cookie") ?? "").split(";")[0];
check("OAuth authorize GET returns 200 consent screen with CSRF", oauthFormRes.status === 200 && Boolean(oauthCsrfToken));

const oauthApprove = await fetch(`${base}/oauth/authorize`, {
  method: "POST",
  headers: {
    "content-type": "application/x-www-form-urlencoded",
    origin: base,
    cookie: oauthCsrfCookie,
  },
  body: new URLSearchParams({
    csrf_token: oauthCsrfToken,
    client_id: oauthRegJson.client_id,
    redirect_uri: "https://client.example/callback",
    state: "smoke-state",
    code_challenge: smokeChallenge,
    code_challenge_method: "S256",
    resource: `${base}/mcp/claude-code`,
    owner_token: "smoke-owner-token",
  }).toString(),
  redirect: "manual",
});
const oauthLoc = oauthApprove.headers.get("location") ? new URL(oauthApprove.headers.get("location")) : null;
const oauthCode = oauthLoc?.searchParams.get("code") ?? "";
check("OAuth authorize POST issues 302 with opaque code", oauthApprove.status === 302 && oauthCode.length >= 43 && !oauthCode.includes("."));

const oauthTokenRes = await fetch(`${base}/oauth/token`, {
  method: "POST",
  headers: { "content-type": "application/x-www-form-urlencoded" },
  body: new URLSearchParams({
    grant_type: "authorization_code",
    code: oauthCode,
    redirect_uri: "https://client.example/callback",
    client_id: oauthRegJson.client_id,
    code_verifier: smokeVerifier,
  }).toString(),
});
const oauthTokenJson = await oauthTokenRes.json();
check("OAuth token exchange returns v2 access + refresh tokens", oauthTokenRes.status === 200 && String(oauthTokenJson.access_token).startsWith("ctxa2.") && String(oauthTokenJson.refresh_token).startsWith("ctxr2."));

const oauthCodeReplay = await fetch(`${base}/oauth/token`, {
  method: "POST",
  headers: { "content-type": "application/x-www-form-urlencoded" },
  body: new URLSearchParams({
    grant_type: "authorization_code",
    code: oauthCode,
    redirect_uri: "https://client.example/callback",
    client_id: oauthRegJson.client_id,
    code_verifier: smokeVerifier,
  }).toString(),
});
const oauthReplayJson = await oauthCodeReplay.json();
check("OAuth code replay is rejected with invalid_grant", oauthCodeReplay.status === 400 && oauthReplayJson.error === "invalid_grant");

const oauthBareMcp = await fetch(`${base}/mcp`, {
  method: "POST",
  headers: { authorization: `Bearer ${oauthTokenJson.access_token}`, "content-type": "application/json" },
  body: JSON.stringify({ jsonrpc: "2.0", id: 20, method: "initialize", params: {} }),
});
check("Bare /mcp rejects OAuth access tokens (401)", oauthBareMcp.status === 401);

const oauthAgentMcp = await fetch(`${base}/mcp/claude-code`, {
  method: "POST",
  headers: { authorization: `Bearer ${oauthTokenJson.access_token}`, "content-type": "application/json" },
  body: JSON.stringify({ jsonrpc: "2.0", id: 21, method: "initialize", params: {} }),
});
check("Per-agent /mcp/<agent> accepts bound OAuth access token (200)", oauthAgentMcp.status === 200);

const oauthRefresh = await fetch(`${base}/oauth/token`, {
  method: "POST",
  headers: { "content-type": "application/x-www-form-urlencoded" },
  body: new URLSearchParams({
    grant_type: "refresh_token",
    refresh_token: oauthTokenJson.refresh_token,
  }).toString(),
});
const oauthRefreshJson = await oauthRefresh.json();
check("OAuth refresh rotates token pair when client_id/resource omitted", oauthRefresh.status === 200 && String(oauthRefreshJson.access_token).startsWith("ctxa2.") && String(oauthRefreshJson.refresh_token).startsWith("ctxr2."));

// v0.2: connection detection is by MCP traffic (lastSeenAt), not test writes.
check(
  "/setup/status marks the agent connected via lastSeenAt",
  setupJson.agents.some((a) => a.id === "claude-code" && a.connected === true && typeof a.lastSeenAt === "string"),
);

// stage 8 (E): promotion proposal preview -> generate -> reject (no change) -> preview -> generate -> approve
const ownerPost = { authorization: "Bearer smoke-owner-token", "content-type": "application/json" };
const propUnauth = await fetch(`${base}/setup/proposals/generate`, {
  method: "POST",
  headers: agentAuth,
  body: JSON.stringify({ section: "shared" }),
});
check("proposal generate refuses agent token (401)", propUnauth.status === 401);

const pv1 = await fetch(`${base}/setup/proposals/preview`, {
  method: "POST",
  headers: ownerPost,
  body: JSON.stringify({ section: "shared" }),
});
const pv1Json = await pv1.json();
check(
  "proposal preview returns snapshotId, destinationFingerprint, and externalAiSent=false",
  pv1.status === 200 &&
    typeof pv1Json.snapshotId === "string" &&
    typeof pv1Json.destinationFingerprint === "string" &&
    pv1Json.externalAiSent === false,
);

const gen1 = await fetch(`${base}/setup/proposals/generate`, {
  method: "POST",
  headers: ownerPost,
  body: JSON.stringify({
    section: "shared",
    snapshotId: pv1Json.snapshotId,
    destinationFingerprint: pv1Json.destinationFingerprint,
  }),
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

const pv2 = await fetch(`${base}/setup/proposals/preview`, {
  method: "POST",
  headers: ownerPost,
  body: JSON.stringify({ section: "shared" }),
});
const pv2Json = await pv2.json();
const gen2 = await fetch(`${base}/setup/proposals/generate`, {
  method: "POST",
  headers: ownerPost,
  body: JSON.stringify({
    section: "shared",
    snapshotId: pv2Json.snapshotId,
    destinationFingerprint: pv2Json.destinationFingerprint,
  }),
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
