// Owner-only setup & administration endpoints.
//
// GET  /setup           single self-contained page (wizard + admin GUI)
// GET  /setup/status    state JSON the page renders from
// POST /setup/login     owner token -> signed session cookie
// POST /setup/logout    clear the session cookie
// POST /setup/agents    add / remove an agent (standard permissions on add)
// POST /setup/token-hash  register a browser-generated Bearer token hash
// POST /setup/config    save sharing settings (ACL matrix, sections, archive,
//                       rules, block patterns, onboarding flag)
// POST /setup/revoke    revoke an agent's credentials (OAuth epoch bump and
//                       Bearer hash removal in one action)
// POST /setup/blocktest test a text against the effective blocklist
// GET  /setup/export    full export (same payload as /export, cookie-friendly)
//
// Authentication: the owner token (Authorization header) or the signed
// owner session cookie. Agent credentials are never accepted here.
//
// Token secrecy: the server stores only SHA-256 hashes of Bearer tokens, so
// no endpoint can return a plaintext token. New Bearer tokens are generated
// in the owner's browser; only their hash ever reaches the server, and the
// page shows the plaintext exactly once, inside the finished snippet.

import {
  Blocklist,
  DEFAULT_BLOCK_PATTERNS,
  DEFAULT_RULES,
  MANDATORY_RULES,
  VERSION,
  isValidAgentId,
  literalPattern,
  normalizeSystemConfig,
  validateSectionName,
  type MemoryService,
  type SystemConfig,
} from "../core/index.js";
import { isOwnerToken, type ConfigProvider, type WorkerDeps } from "./config.js";
import {
  hasOwnerSession,
  ownerSessionClearCookie,
  ownerSessionSetCookie,
} from "./session.js";
import { setupPageHtml } from "./setup-page.js";

export interface SetupContext {
  deps: WorkerDeps;
  provider: ConfigProvider;
  service: MemoryService;
}

/** Owner gate for every /setup* route: token header or session cookie. */
export async function isOwnerRequest(request: Request, deps: WorkerDeps): Promise<boolean> {
  if (await isOwnerToken(request, deps)) return true;
  return hasOwnerSession(request, deps.oauthSecret);
}

function unauthorized(): Response {
  return Response.json({ error: "unauthorized" }, { status: 401 });
}

async function readJsonBody(request: Request): Promise<Record<string, unknown> | null> {
  try {
    const parsed = (await request.json()) as unknown;
    if (typeof parsed !== "object" || parsed === null) return null;
    return parsed as Record<string, unknown>;
  } catch {
    return null;
  }
}

// --- Status ---------------------------------------------------------------

const BODY_PREVIEW_CHARS = 500;

export async function buildStatus(ctx: SetupContext): Promise<Record<string, unknown>> {
  const system = await ctx.provider.getSystem();
  const status = await ctx.provider.status.loadStatus();
  const existing = await ctx.service.existingSections();

  const sectionNames = new Set<string>(["shared", "inbox", ...system.knownSections, ...existing]);
  for (const a of system.agents) sectionNames.add(`agent-${a.id}`);

  const sections = [];
  for (const name of [...sectionNames].sort()) {
    const entries = existing.includes(name) ? await ctx.service.sectionEntries(name) : [];
    const kind = name === "inbox" ? "inbox" : name.startsWith("agent-") ? "agent" : "normal";
    sections.push({
      name,
      kind,
      ownerAgent: kind === "agent" ? name.slice("agent-".length) : null,
      exists: existing.includes(name),
      entryCount: entries.length,
      recent: entries
        .slice(-10)
        .reverse()
        .map((e) => ({ at: e.at, via: e.via, body: e.body.slice(0, BODY_PREVIEW_CHARS) })),
    });
  }

  const sharedEntries = existing.includes("shared") ? await ctx.service.sectionEntries("shared") : [];
  const agents = system.agents.map((a) => {
    const mine = sharedEntries.filter((e) => e.via === a.id);
    const last = mine[mine.length - 1];
    const lastSeenAt = status.agents[a.id]?.lastSeenAt ?? null;
    return {
      id: a.id,
      label: a.label ?? a.id,
      authKind: a.authKind ?? (a.tokenSha256 ? "bearer" : "oauth"),
      bearerConfigured: Boolean(a.tokenSha256),
      tokenEpoch: a.tokenEpoch ?? 0,
      read: a.read,
      write: a.write,
      lastSeenAt,
      connected: lastSeenAt !== null,
      sharedRecorded: mine.length > 0,
      sharedLastAt: last ? last.at : null,
    };
  });

  const recentShared = [...sharedEntries]
    .reverse()
    .slice(0, 10)
    .map((e) => ({ at: e.at, via: e.via, excerpt: e.body.slice(0, 80) }));

  return {
    version: VERSION,
    onboardingCompleted: system.onboardingCompleted ?? false,
    agents,
    sections,
    knownSections: system.knownSections,
    recentShared,
    archive: system.archive,
    maxEntryChars: ctx.deps.config.maxEntryChars ?? 4000,
    rulesText: system.rulesText ?? null,
    defaultRules: DEFAULT_RULES,
    mandatoryRules: MANDATORY_RULES,
    extraBlockPatterns: system.extraBlockPatterns ?? [],
    extraBlockLiterals: system.extraBlockLiterals ?? [],
    builtinBlockLabels: DEFAULT_BLOCK_PATTERNS.map((p) => p.label),
  };
}

export async function handleSetupStatus(request: Request, ctx: SetupContext): Promise<Response> {
  if (!(await isOwnerRequest(request, ctx.deps))) return unauthorized();
  return Response.json(await buildStatus(ctx));
}

// --- Session ---------------------------------------------------------------

export async function handleSetupLogin(request: Request, ctx: SetupContext): Promise<Response> {
  const contentType = request.headers.get("content-type") ?? "";
  let ownerToken = "";
  let isForm = false;
  if (contentType.includes("application/json")) {
    const body = await readJsonBody(request);
    ownerToken =
      typeof body?.token === "string"
        ? body.token
        : typeof body?.owner_token === "string"
          ? body.owner_token
          : "";
  } else {
    isForm = true;
    const form = await request.formData();
    ownerToken = String(form.get("token") ?? form.get("password") ?? form.get("owner_token") ?? "");
  }
  const probe = new Request(request.url, {
    headers: { authorization: `Bearer ${ownerToken}` },
  });
  if (!(await isOwnerToken(probe, ctx.deps))) {
    if (isForm) return new Response(null, { status: 302, headers: { location: "/setup?login=failed" } });
    return unauthorized();
  }
  const cookie = await ownerSessionSetCookie(ctx.deps.oauthSecret);
  if (isForm) {
    return new Response(null, {
      status: 302,
      headers: { location: "/setup", "set-cookie": cookie },
    });
  }
  return Response.json({ ok: true }, { headers: { "set-cookie": cookie } });
}

export async function handleSetupLogout(request: Request, ctx: SetupContext): Promise<Response> {
  void request;
  void ctx;
  return Response.json(
    { ok: true },
    { headers: { "set-cookie": ownerSessionClearCookie() } },
  );
}

// --- Mutations (each returns the fresh status JSON) ------------------------

async function mutate(
  request: Request,
  ctx: SetupContext,
  fn: (system: SystemConfig) => string | null,
): Promise<Response> {
  if (!(await isOwnerRequest(request, ctx.deps))) return unauthorized();
  const system = structuredClone(await ctx.provider.getSystem());
  const error = fn(system);
  if (error) return Response.json({ error }, { status: 400 });
  await ctx.provider.saveSystem(normalizeSystemConfig(system));
  return Response.json(await buildStatus(ctx));
}

export async function handleSetupAgents(request: Request, ctx: SetupContext): Promise<Response> {
  const body = await readJsonBody(request);
  if (!body) return Response.json({ error: "invalid body" }, { status: 400 });
  return mutate(request, ctx, (system) => {
    if (typeof body.remove === "string") {
      const before = system.agents.length;
      system.agents = system.agents.filter((a) => a.id !== body.remove);
      if (system.agents.length === before) return `agent "${body.remove}" は登録されていません。`;
      return null;
    }
    const add = (typeof body.add === "object" && body.add !== null ? body.add : {}) as Record<string, unknown>;
    if (!isValidAgentId(add.id)) {
      return "agent の ID が不正です（英小文字・数字・ハイフンのみ、先頭は英小文字または数字）。";
    }
    const id = add.id as string;
    if (system.agents.some((a) => a.id === id)) return null; // idempotent re-add
    const authKind = add.authKind === "oauth" ? "oauth" : "bearer";
    system.agents.push({
      id,
      ...(typeof add.label === "string" && add.label ? { label: add.label.slice(0, 60) } : {}),
      authKind,
      tokenEpoch: 0,
      read: ["shared"],
      write: ["shared", "inbox"],
    });
    for (const s of ["shared", "inbox"]) {
      if (!system.knownSections.includes(s)) system.knownSections.push(s);
    }
    return null;
  });
}

export async function handleSetupTokenHash(request: Request, ctx: SetupContext): Promise<Response> {
  const body = await readJsonBody(request);
  if (!body) return Response.json({ error: "invalid body" }, { status: 400 });
  return mutate(request, ctx, (system) => {
    const agent = system.agents.find((a) => a.id === body.agentId);
    if (!agent) return `agent "${String(body.agentId)}" は登録されていません。`;
    if (typeof body.tokenSha256 !== "string" || !/^[0-9a-f]{64}$/.test(body.tokenSha256)) {
      return "tokenSha256 が不正です（SHA-256 の16進数64文字）。";
    }
    agent.tokenSha256 = body.tokenSha256;
    return null;
  });
}

export async function handleSetupRevoke(request: Request, ctx: SetupContext): Promise<Response> {
  const body = await readJsonBody(request);
  if (!body) return Response.json({ error: "invalid body" }, { status: 400 });
  return mutate(request, ctx, (system) => {
    const agent = system.agents.find((a) => a.id === body.agentId);
    if (!agent) return `agent "${String(body.agentId)}" は登録されていません。`;
    // One action revokes both credential kinds: OAuth tokens die by epoch,
    // the Bearer credential dies by removing its hash.
    agent.tokenEpoch = (agent.tokenEpoch ?? 0) + 1;
    delete agent.tokenSha256;
    return null;
  });
}

function validSectionList(v: unknown): string[] | null {
  if (!Array.isArray(v)) return null;
  const out: string[] = [];
  for (const s of v) {
    if (typeof s !== "string") return null;
    try {
      validateSectionName(s);
    } catch {
      return null;
    }
    if (!out.includes(s)) out.push(s);
  }
  return out;
}

export async function handleSetupConfig(request: Request, ctx: SetupContext): Promise<Response> {
  const body = await readJsonBody(request);
  if (!body) return Response.json({ error: "invalid body" }, { status: 400 });
  return mutate(request, ctx, (system) => {
    if (Array.isArray(body.agents)) {
      for (const patchRaw of body.agents) {
        const patch = patchRaw as { id?: unknown; read?: unknown; write?: unknown };
        const agent = system.agents.find((a) => a.id === patch.id);
        if (!agent) return `agent "${String(patch.id)}" は登録されていません。`;
        const read = validSectionList(patch.read);
        const write = validSectionList(patch.write);
        if (read === null || write === null) return "欄名が不正です（英小文字・数字・ハイフンのみ）。";
        // Structural rules are normalized here too, so the stored config
        // never claims a permission the ACL would silently ignore:
        // inbox is never readable by agents, and agent-<id> sections belong
        // to exactly that agent.
        agent.read = read.filter((s) => s !== "inbox" && (!s.startsWith("agent-") || s === `agent-${agent.id}`));
        agent.write = write.filter((s) => !s.startsWith("agent-") || s === `agent-${agent.id}`);
      }
    }
    if (body.knownSections !== undefined) {
      const sections = validSectionList(body.knownSections);
      if (sections === null) return "欄名が不正です（英小文字・数字・ハイフンのみ）。";
      system.knownSections = sections;
    }
    if (typeof body.onboardingCompleted === "boolean") {
      system.onboardingCompleted = body.onboardingCompleted;
    }
    if (typeof body.archive === "object" && body.archive !== null) {
      const a = body.archive as Record<string, unknown>;
      const thresholdBytes = Number(a.thresholdBytes);
      const maxEntries = Number(a.maxEntries);
      const keepEntries = Number(a.keepEntries);
      if (!Number.isInteger(thresholdBytes) || thresholdBytes < 1024 || thresholdBytes > 10_000_000) {
        return "archive.thresholdBytes は 1024〜10000000 の整数にしてください。";
      }
      if (!Number.isInteger(maxEntries) || maxEntries < 10 || maxEntries > 10_000) {
        return "archive.maxEntries は 10〜10000 の整数にしてください。";
      }
      if (!Number.isInteger(keepEntries) || keepEntries < 0 || keepEntries > maxEntries) {
        return "archive.keepEntries は 0〜maxEntries の整数にしてください。";
      }
      system.archive = { thresholdBytes, maxEntries, keepEntries };
    }
    if (body.maxEntryChars !== undefined) {
      const n = Number(body.maxEntryChars);
      if (!Number.isInteger(n) || n < 100 || n > 100_000) {
        return "maxEntryChars は 100〜100000 の整数にしてください。";
      }
      system.maxEntryChars = n;
    }
    if (body.rulesText === null) {
      delete system.rulesText;
    } else if (typeof body.rulesText === "string") {
      if (body.rulesText.length > 20_000) return "rulesText が長すぎます（上限 20000 文字）。";
      system.rulesText = body.rulesText;
    }
    if (Array.isArray(body.extraBlockPatterns)) {
      const patterns: { label: string; pattern: string }[] = [];
      for (const p of body.extraBlockPatterns as { label?: unknown; pattern?: unknown }[]) {
        if (typeof p?.label !== "string" || typeof p?.pattern !== "string") {
          return "禁止パターンの形式が不正です。";
        }
        if (p.label.length > 100 || p.pattern.length > 1000) return "禁止パターンが長すぎます。";
        try {
          new RegExp(p.pattern);
        } catch {
          return `正規表現が不正です: ${p.pattern}`;
        }
        patterns.push({ label: p.label, pattern: p.pattern });
      }
      system.extraBlockPatterns = patterns;
    }
    if (Array.isArray(body.extraBlockLiterals)) {
      const literals: string[] = [];
      for (const s of body.extraBlockLiterals) {
        if (typeof s !== "string" || s.length === 0 || s.length > 200) {
          return "禁止ワードは1〜200文字の文字列にしてください。";
        }
        literals.push(s);
      }
      if (literals.length > 100) return "禁止ワードは最大100件です。";
      system.extraBlockLiterals = literals;
    }
    return null;
  });
}

export async function handleSetupBlocktest(request: Request, ctx: SetupContext): Promise<Response> {
  if (!(await isOwnerRequest(request, ctx.deps))) return unauthorized();
  const body = await readJsonBody(request);
  if (!body || typeof body.text !== "string") {
    return Response.json({ error: "invalid body" }, { status: 400 });
  }
  const blocklist = new Blocklist([
    ...(ctx.deps.config.extraBlockPatterns ?? []),
    ...(ctx.deps.config.extraBlockLiterals ?? []).filter((s) => s.length > 0).map(literalPattern),
  ]);
  return Response.json({ matched: blocklist.check(body.text) });
}

export async function handleSetupExport(request: Request, ctx: SetupContext): Promise<Response> {
  if (!(await isOwnerRequest(request, ctx.deps))) return unauthorized();
  const files = await ctx.service.exportAll();
  return Response.json(
    { exportedAt: new Date().toISOString(), files },
    { headers: { "content-disposition": 'attachment; filename="ctxbase-export.json"' } },
  );
}
// --- Page ---

/**
 * The page shell carries no data (everything sensitive comes from
 * /setup/status), but the route still answers 401 without owner
 * authentication: the 401 body is the unlock screen itself, which browsers
 * render as-is (no WWW-Authenticate header is sent, so no basic-auth
 * prompt appears). Owner authentication = owner token or session cookie.
 *
 * The page renders everything with textContent and loads no external
 * assets; the single inline script is bound by a per-request nonce under
 * a strict CSP.
 */
export async function handleSetupPage(request: Request, ctx: SetupContext): Promise<Response> {
  const authed = await isOwnerRequest(request, ctx.deps);
  const nonceBytes = new Uint8Array(16);
  crypto.getRandomValues(nonceBytes);
  let nonce = "";
  for (const b of nonceBytes) nonce += String.fromCharCode(b);
  nonce = btoa(nonce).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  const csp = [
    "default-src 'none'",
    `script-src 'nonce-${nonce}'`,
    "style-src 'unsafe-inline'",
    "connect-src 'self'",
    "base-uri 'none'",
    "form-action 'self'",
    "frame-ancestors 'none'",
  ].join("; ");
  return new Response(setupPageHtml(nonce), {
    status: authed ? 200 : 401,
    headers: { "content-type": "text/html; charset=utf-8", "content-security-policy": csp },
  });
}
