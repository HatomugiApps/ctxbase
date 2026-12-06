// Worker-side wiring: configuration loading and credential resolution.
//
// Configuration arrives as a JSON string in the CTXBASE_CONFIG secret
// (see presets/config.example.json). Tokens are stored only as SHA-256
// hashes. Identity is fixed here, from credentials — never from request
// bodies or tool arguments.

import {
  constantTimeEqual,
  isAccessToken,
  readAccessToken,
  sha256Hex,
  type AgentIdentity,
  type CtxbaseConfig,
} from "../core/index.js";

export interface WorkerDeps {
  config: CtxbaseConfig;
  oauthSecret: string;
}

export function parseConfig(json: string): CtxbaseConfig {
  const parsed = JSON.parse(json) as CtxbaseConfig;
  if (!parsed.ownerTokenSha256 || !Array.isArray(parsed.agents)) {
    throw new Error("CTXBASE_CONFIG is missing ownerTokenSha256 or agents");
  }
  return parsed;
}

/**
 * Resolve the caller identity from the Authorization header.
 * Accepts, in order: OAuth access token (ctxa1.…), owner token, agent Bearer token.
 * Returns null when nothing matches.
 */
export async function resolveIdentity(
  request: Request,
  deps: WorkerDeps,
  nowSeconds: number,
): Promise<AgentIdentity | null> {
  const header = request.headers.get("authorization") ?? "";
  const m = /^Bearer\s+(.+)$/i.exec(header.trim());
  if (!m) return null;
  const token = (m[1] as string).trim();

  if (isAccessToken(token)) {
    const agentId = await readAccessToken(token, deps.oauthSecret, nowSeconds);
    if (!agentId) return null;
    if (!deps.config.agents.some((a) => a.id === agentId)) return null;
    return { id: agentId, role: "agent" };
  }

  const hash = await sha256Hex(token);
  if (constantTimeEqual(hash, deps.config.ownerTokenSha256)) {
    return { id: "owner", role: "owner" };
  }
  for (const agent of deps.config.agents) {
    if (agent.tokenSha256 && constantTimeEqual(hash, agent.tokenSha256)) {
      return { id: agent.id, role: "agent" };
    }
  }
  return null;
}

/** True only for the owner token itself (OAuth/agent tokens are not accepted). */
export async function isOwnerToken(request: Request, deps: WorkerDeps): Promise<boolean> {
  const header = request.headers.get("authorization") ?? "";
  const m = /^Bearer\s+(.+)$/i.exec(header.trim());
  if (!m) return false;
  const token = (m[1] as string).trim();
  if (isAccessToken(token)) return false;
  const hash = await sha256Hex(token);
  return constantTimeEqual(hash, deps.config.ownerTokenSha256);
}
