// ctxbase worker entrypoint: routing, auth, and adapter wiring.
//
// Routes:
//   POST /mcp                                  MCP endpoint (agent Bearer or OAuth access token)
//   POST /mcp/<agent-id>                       per-agent MCP endpoint: the URL fixes the caller's
//                                              provenance; mismatched credentials are a loud 401
//   GET  /export                               owner-only full export (owner token only)
//   GET  /setup , GET /setup/status            owner-only setup screen (v0.1.1)
//   GET  /.well-known/oauth-authorization-server
//   GET  /.well-known/oauth-protected-resource[/mcp/<agent-id>]
//   POST /oauth/register | GET,POST /oauth/authorize | POST /oauth/token
//   GET  / , GET /health

import {
  MemoryService,
  StorageAppendExecutor,
  VERSION,
  type AppendExecutor,
  type Entry,
  type StoragePort,
} from "../core/index.js";
import { SectionAppender } from "./append-do.js";
import { isOwnerToken, parseConfig, resolveIdentity, type WorkerDeps } from "./config.js";
import { handleMcp } from "./mcp.js";
import {
  authorizationServerMetadata,
  handleAuthorizeGet,
  handleAuthorizePost,
  handleRegister,
  handleToken,
  protectedResourceMetadata,
} from "./oauth.js";
import { handleSetupPage, handleSetupStatus } from "./setup.js";
import { R2Storage } from "./r2-storage.js";

const MCP_AGENT_PATH_RE = /^\/mcp\/([a-z0-9][a-z0-9-]*)$/;
const RESOURCE_AGENT_PATH_RE = /^\/\.well-known\/oauth-protected-resource\/mcp\/([a-z0-9][a-z0-9-]*)$/;

export { SectionAppender };

export interface Env {
  CTXBASE_R2: R2Bucket;
  /** JSON string of CtxbaseConfig (store as a secret). */
  CTXBASE_CONFIG: string;
  /** HMAC secret for OAuth codes/tokens (store as a secret). */
  CTXBASE_OAUTH_SECRET: string;
  /** Optional Durable Object namespace for per-section append serialization. */
  SECTION_APPENDER?: DurableObjectNamespace;
}

/** Routes appends through the per-section Durable Object (see append-do.ts). */
class DoAppendExecutor implements AppendExecutor {
  constructor(private readonly ns: DurableObjectNamespace) {}

  async append(section: string, entry: Entry): Promise<{ rotated: boolean }> {
    const stub = this.ns.get(this.ns.idFromName(section));
    const res = await stub.fetch("https://append.internal/", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ section, entry }),
    });
    if (!res.ok) throw new Error(`append DO failed: ${res.status}`);
    return (await res.json()) as { rotated: boolean };
  }
}

export interface WorkerHandle {
  fetch(request: Request): Promise<Response>;
}

export function createWorker(deps: {
  storage: StoragePort;
  config: WorkerDeps["config"];
  oauthSecret: string;
  appends?: AppendExecutor;
}): WorkerHandle {
  const workerDeps: WorkerDeps = { config: deps.config, oauthSecret: deps.oauthSecret };
  const appends = deps.appends ?? new StorageAppendExecutor(deps.storage, deps.config.archive);
  const service = new MemoryService(deps.storage, deps.config, appends);

  /**
   * Shared MCP route handler. When `boundAgent` is set (per-agent URL), the
   * authenticated identity must be exactly that agent: anything else —
   * another agent's token, an OAuth token issued for a different agent, even
   * the owner token — is a 401 with an explicit mismatch message, never a
   * silent fallback to the credential's own identity.
   */
  async function mcpRoute(request: Request, origin: string, boundAgent: string | null): Promise<Response> {
    const nowSeconds = Math.floor(Date.now() / 1000);
    const identity = await resolveIdentity(request, workerDeps, nowSeconds);
    const metadataPath = boundAgent
      ? `/.well-known/oauth-protected-resource/mcp/${boundAgent}`
      : "/.well-known/oauth-protected-resource";
    const authenticate = `Bearer resource_metadata="${origin}${metadataPath}"`;
    if (!identity) {
      return new Response(JSON.stringify({ error: "unauthorized" }), {
        status: 401,
        headers: { "content-type": "application/json", "www-authenticate": authenticate },
      });
    }
    if (boundAgent && identity.id !== boundAgent) {
      return new Response(
        JSON.stringify({
          error: "agent_mismatch",
          message:
            `この URL（/mcp/${boundAgent}）は agent "${boundAgent}" 専用です。` +
            `提示された資格情報の名乗りは "${identity.id}" でした。` +
            "URL とトークンの組み合わせを確認してください。",
        }),
        {
          status: 401,
          headers: { "content-type": "application/json", "www-authenticate": authenticate },
        },
      );
    }
    return await handleMcp(request, service, identity);
  }

  async function fetch(request: Request): Promise<Response> {
    const url = new URL(request.url);
    const origin = url.origin;
    try {
      const mcpAgent = MCP_AGENT_PATH_RE.exec(url.pathname);
      if (mcpAgent) {
        const agentId = mcpAgent[1] as string;
        if (!workerDeps.config.agents.some((a) => a.id === agentId)) {
          return new Response("not found", { status: 404 });
        }
        return await mcpRoute(request, origin, agentId);
      }
      const resourceAgent = RESOURCE_AGENT_PATH_RE.exec(url.pathname);
      if (resourceAgent) {
        const agentId = resourceAgent[1] as string;
        if (!workerDeps.config.agents.some((a) => a.id === agentId)) {
          return new Response("not found", { status: 404 });
        }
        return Response.json(protectedResourceMetadata(origin, agentId));
      }
      if (url.pathname === "/setup") {
        if (request.method !== "GET") return new Response("not found", { status: 404 });
        return await handleSetupPage(request, workerDeps);
      }
      if (url.pathname === "/setup/status") {
        if (request.method !== "GET") return new Response("not found", { status: 404 });
        return await handleSetupStatus(request, workerDeps, service);
      }
      switch (url.pathname) {
        case "/":
          return new Response(
            `ctxbase (AI共有記憶パッケージ) v${VERSION}\nMCP endpoint: /mcp（agent 専用: /mcp/<agent-id>）\nOwner export: /export\nSetup: /setup\n`,
            { headers: { "content-type": "text/plain; charset=utf-8" } },
          );
        case "/health":
          return new Response("ok");
        case "/.well-known/oauth-authorization-server":
          return Response.json(authorizationServerMetadata(origin));
        case "/.well-known/oauth-protected-resource":
          return Response.json(protectedResourceMetadata(origin));
        case "/oauth/register":
          if (request.method !== "POST") break;
          return await handleRegister(request);
        case "/oauth/authorize":
          if (request.method === "GET") return await handleAuthorizeGet(request, workerDeps);
          if (request.method === "POST") return await handleAuthorizePost(request, workerDeps);
          break;
        case "/oauth/token":
          if (request.method !== "POST") break;
          return await handleToken(request, workerDeps);
        case "/mcp":
          return await mcpRoute(request, origin, null);
        case "/export": {
          if (request.method !== "GET") break;
          // Owner token only: OAuth access tokens and agent tokens are refused,
          // so /export can never become an ACL bypass for connected AIs.
          if (!(await isOwnerToken(request, workerDeps))) {
            return new Response("forbidden", { status: 403 });
          }
          const files = await service.exportAll();
          return Response.json({ exportedAt: new Date().toISOString(), files });
        }
      }
      return new Response("not found", { status: 404 });
    } catch (err) {
      return Response.json(
        { error: "internal_error", message: err instanceof Error ? err.message : String(err) },
        { status: 500 },
      );
    }
  }

  return { fetch };
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const config = parseConfig(env.CTXBASE_CONFIG);
    const storage = new R2Storage(env.CTXBASE_R2);
    const appends = env.SECTION_APPENDER
      ? new DoAppendExecutor(env.SECTION_APPENDER)
      : new StorageAppendExecutor(storage, config.archive);
    const worker = createWorker({
      storage,
      config,
      oauthSecret: env.CTXBASE_OAUTH_SECRET,
      appends,
    });
    return worker.fetch(request);
  },
};
