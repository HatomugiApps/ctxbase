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
// POST /setup/header    owner-only header update + archive old entries (via DO)
// POST /setup/proposals/prompt    owner-only prompt preview for external AI drafting
// POST /setup/proposals/generate  owner-only AI draft generation (never mutates header)
// POST /setup/proposals           owner-only save draft from external AI / manual input
// POST /setup/proposals/approve   owner-only approve draft -> DO header update + archive
// POST /setup/proposals/reject    owner-only discard draft (never mutates header)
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
  ConflictError,
  DEFAULT_BLOCK_PATTERNS,
  DEFAULT_RULES,
  DataFormatError,
  MANDATORY_RULES,
  MAX_HEADER_BYTES,
  MigrationRequiredError,
  ProposalStore,
  ReservedStructureError,
  VERSION,
  ValidationError,
  buildPromotionPrompt,
  isV2Proposal,
  isValidAgentId,
  isValidEntryId,
  literalPattern,
  normalizeSystemConfig,
  parseFile,
  parseProposalOutput,
  sectionKey,
  sha256Hex,
  validateHeaderText,
  validateProposedHeader,
  validateProposalDraftObject,
  validateRulesText,
  validateSectionName,
  type Entry,
  type FormatVersion,
  type MemoryService,
  type PromotionProposal,
  type StoragePort,
  type SystemConfig,
} from "../core/index.js";
import { isOwnerToken, type ConfigProvider, type WorkerDeps } from "./config.js";
import type { ProposalGenerator } from "./promotion-llm.js";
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
  proposals: ProposalStore;
  proposalGenerator?: ProposalGenerator | null;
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

export function buildAgentsSummary(
  system: SystemConfig,
  status: { agents: Record<string, { lastSeenAt?: string }> },
  sharedEntries?: { at: string; via: string; body: string }[],
) {
  return system.agents.map((a) => {
    const mine = sharedEntries ? sharedEntries.filter((e) => e.via === a.id) : [];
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
      ...(sharedEntries
        ? {
            sharedRecorded: mine.length > 0,
            sharedLastAt: last ? last.at : null,
          }
        : {}),
    };
  });
}

export async function buildLiteStatus(
  ctx: SetupContext,
  preloadedSystem?: SystemConfig,
  preloadedStatus?: { agents: Record<string, { lastSeenAt?: string }> },
): Promise<Record<string, unknown>> {
  const [system, status] = await Promise.all([
    preloadedSystem ? Promise.resolve(preloadedSystem) : ctx.provider.getSystem(),
    preloadedStatus ? Promise.resolve(preloadedStatus) : ctx.provider.status.loadStatus(),
  ]);
  return {
    lite: true,
    version: VERSION,
    onboardingCompleted: system.onboardingCompleted ?? false,
    agents: buildAgentsSummary(system, status),
    knownSections: system.knownSections,
    promotionLlm: {
      configured: Boolean(ctx.proposalGenerator),
      provider: ctx.proposalGenerator?.provider ?? null,
    },
    archive: system.archive,
    maxEntryChars: system.maxEntryChars ?? ctx.deps.config.maxEntryChars ?? 4000,
    rulesText: system.rulesText ?? null,
    defaultRules: DEFAULT_RULES,
    mandatoryRules: MANDATORY_RULES,
    extraBlockPatterns: system.extraBlockPatterns ?? [],
    extraBlockLiterals: system.extraBlockLiterals ?? [],
    builtinBlockLabels: DEFAULT_BLOCK_PATTERNS.map((p) => p.label),
  };
}

function formatErrorPayload(err: DataFormatError) {
  return {
    code: err.code,
    key: err.key ?? null,
    line: err.line ?? null,
    reason: err.reason ?? null,
    message: err.message,
    repairHint: err.repairHint ?? null,
  };
}

function mapSetupError(err: unknown): Response | null {
  if (err instanceof ReservedStructureError) {
    return Response.json(
      { error: err.code, reason: err.reason, message: err.message },
      { status: 400 },
    );
  }
  if (err instanceof ValidationError) {
    return Response.json({ error: err.code, message: err.message }, { status: 400 });
  }
  if (err instanceof MigrationRequiredError) {
    return Response.json(
      { error: err.code, message: err.message, section: err.section ?? null, key: err.key ?? null },
      { status: 409 },
    );
  }
  if (err instanceof ConflictError) {
    return Response.json({ error: err.code, message: err.message }, { status: 409 });
  }
  if (err instanceof DataFormatError) {
    return Response.json(
      { error: err.code, ...formatErrorPayload(err) },
      { status: 422 },
    );
  }
  return null;
}

export async function buildStatus(
  ctx: SetupContext,
  preloadedSystem?: SystemConfig,
  preloadedStatus?: { agents: Record<string, { lastSeenAt?: string }> },
  preloadedExisting?: string[],
  preloadedProposals?: PromotionProposal[],
): Promise<Record<string, unknown>> {
  const [system, status, existing, proposals] = await Promise.all([
    preloadedSystem ? Promise.resolve(preloadedSystem) : ctx.provider.getSystem(),
    preloadedStatus ? Promise.resolve(preloadedStatus) : ctx.provider.status.loadStatus(),
    preloadedExisting ? Promise.resolve(preloadedExisting) : ctx.service.existingSections(),
    preloadedProposals ? Promise.resolve(preloadedProposals) : ctx.proposals.list(),
  ]);

  const existingSet = new Set(existing);
  const fileEntries = await Promise.all(
    existing.map(async (name) => {
      try {
        const parsed = await ctx.service.sectionFile(name);
        return [name, { ...parsed, formatError: null as ReturnType<typeof formatErrorPayload> | null }] as const;
      } catch (err) {
        if (err instanceof DataFormatError) {
          return [
            name,
            {
              formatVersion: 2 as FormatVersion,
              header: "",
              entries: [] as Entry[],
              formatError: formatErrorPayload(err),
            },
          ] as const;
        }
        throw err;
      }
    }),
  );
  const fileByName = new Map(fileEntries);

  const sectionNames = new Set<string>(["shared", "inbox", ...system.knownSections, ...existing]);
  for (const a of system.agents) sectionNames.add(`agent-${a.id}`);

  const sections = [];
  for (const name of [...sectionNames].sort()) {
    const file = fileByName.get(name) ?? {
      formatVersion: 2 as FormatVersion,
      header: "",
      entries: [] as Entry[],
      formatError: null,
    };
    const { header, entries, formatVersion, formatError } = file;
    const kind = name === "inbox" ? "inbox" : name.startsWith("agent-") ? "agent" : "normal";
    sections.push({
      name,
      kind,
      ownerAgent: kind === "agent" ? name.slice("agent-".length) : null,
      exists: existingSet.has(name),
      formatVersion: existingSet.has(name) ? formatVersion : 2,
      ...(formatError ? { formatError } : {}),
      header,
      entryCount: entries.length,
      recent: entries
        .slice(-10)
        .reverse()
        .map((e) => ({
          ...(e.id ? { id: e.id } : {}),
          at: e.at,
          via: e.via,
          body: e.body.slice(0, BODY_PREVIEW_CHARS),
        })),
    });
  }

  const sharedEntries = fileByName.get("shared")?.entries ?? [];
  const agents = buildAgentsSummary(system, status, sharedEntries);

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
    proposals,
    promotionLlm: {
      configured: Boolean(ctx.proposalGenerator),
      provider: ctx.proposalGenerator?.provider ?? null,
    },
    archive: system.archive,
    maxEntryChars: system.maxEntryChars ?? ctx.deps.config.maxEntryChars ?? 4000,
    rulesText: system.rulesText ?? null,
    defaultRules: DEFAULT_RULES,
    mandatoryRules: MANDATORY_RULES,
    extraBlockPatterns: system.extraBlockPatterns ?? [],
    extraBlockLiterals: system.extraBlockLiterals ?? [],
    builtinBlockLabels: DEFAULT_BLOCK_PATTERNS.map((p) => p.label),
  };
}

export async function buildPreviewResponse(storage: StoragePort, preview: string): Promise<Response> {
  try {
    validateSectionName(preview);
  } catch {
    return Response.json({ error: "メモ欄の名前が不正です。" }, { status: 400 });
  }
  const key = sectionKey(preview);
  const raw = await storage.get(key);
  let header = "";
  let entries: Entry[] = [];
  if (raw !== null) {
    try {
      const parsed = parseFile(raw, { key, section: preview });
      header = parsed.header;
      entries = parsed.entries;
    } catch (err) {
      const mapped = mapSetupError(err);
      if (mapped) return mapped;
      throw err;
    }
  }
  const kind = preview === "inbox" ? "inbox" : preview.startsWith("agent-") ? "agent" : "normal";
  return Response.json({
    preview: {
      name: preview,
      kind,
      ownerAgent: kind === "agent" ? preview.slice("agent-".length) : null,
      exists: raw !== null,
      header,
      entryCount: entries.length,
      recent: entries
        .slice(-10)
        .reverse()
        .map((e) => ({
          ...(e.id ? { id: e.id } : {}),
          at: e.at,
          via: e.via,
          body: e.body.slice(0, BODY_PREVIEW_CHARS),
        })),
    },
  });
}

export async function handleSetupStatus(
  request: Request,
  ctx: SetupContext,
  preloadedStatus?: { agents: Record<string, { lastSeenAt?: string }> },
): Promise<Response> {
  if (!(await isOwnerRequest(request, ctx.deps))) return unauthorized();
  const params = new URL(request.url).searchParams;
  const preview = params.get("preview");
  if (preview) {
    let header: string;
    let entries: Entry[];
    try {
      const parsed = await ctx.service.sectionFile(preview);
      header = parsed.header;
      entries = parsed.entries;
    } catch (err) {
      if (err instanceof DataFormatError) {
        return mapSetupError(err) as Response;
      }
      return Response.json({ error: "メモ欄の名前が不正です。" }, { status: 400 });
    }
    const kind = preview === "inbox" ? "inbox" : preview.startsWith("agent-") ? "agent" : "normal";
    return Response.json({
      preview: {
        name: preview,
        kind,
        ownerAgent: kind === "agent" ? preview.slice("agent-".length) : null,
        exists: header.length > 0 || entries.length > 0,
        header,
        entryCount: entries.length,
        recent: entries
          .slice(-10)
          .reverse()
          .map((e) => ({
            ...(e.id ? { id: e.id } : {}),
            at: e.at,
            via: e.via,
            body: e.body.slice(0, BODY_PREVIEW_CHARS),
          })),
      },
    });
  }
  if (params.get("lite") === "1") {
    return Response.json(await buildLiteStatus(ctx, undefined, preloadedStatus));
  }
  if (params.get("boot") === "1") {
    const [system, status] = await Promise.all([
      ctx.provider.getSystem(),
      preloadedStatus ? Promise.resolve(preloadedStatus) : ctx.provider.status.loadStatus(),
    ]);
    if (!system.onboardingCompleted) {
      return Response.json(await buildLiteStatus(ctx, system, status));
    }
    return Response.json(await buildStatus(ctx, system, status));
  }
  return Response.json(await buildStatus(ctx, undefined, preloadedStatus));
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
  if (new URL(request.url).searchParams.get("boot") === "1") {
    const [system, status] = await Promise.all([
      ctx.provider.getSystem(),
      ctx.provider.status.loadStatus(),
    ]);
    const payload = !system.onboardingCompleted
      ? await buildLiteStatus(ctx, system, status)
      : await buildStatus(ctx, system, status);
    return Response.json({ ok: true, status: payload }, { headers: { "set-cookie": cookie } });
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

type MutateError = string | { code: string; message: string; reason?: string };

async function mutate(
  request: Request,
  ctx: SetupContext,
  fn: (system: SystemConfig) => MutateError | null,
): Promise<Response> {
  if (!(await isOwnerRequest(request, ctx.deps))) return unauthorized();
  const system = structuredClone(await ctx.provider.getSystem());
  const error = fn(system);
  if (error) {
    if (typeof error === "string") return Response.json({ error }, { status: 400 });
    return Response.json(
      { error: error.code, message: error.message, ...(error.reason ? { reason: error.reason } : {}) },
      { status: 400 },
    );
  }
  const normalized = normalizeSystemConfig(system);
  const lite = new URL(request.url).searchParams.get("lite") === "1";
  if (lite) {
    const [, status] = await Promise.all([
      ctx.provider.saveSystem(normalized),
      ctx.provider.status.loadStatus(),
    ]);
    return Response.json(await buildLiteStatus(ctx, normalized, status));
  }
  await ctx.provider.saveSystem(normalized);
  return Response.json(await buildStatus(ctx, normalized));
}

function addOneAgent(system: SystemConfig, raw: unknown): string | null {
  const add = (typeof raw === "object" && raw !== null ? raw : {}) as Record<string, unknown>;
  if (!isValidAgentId(add.id)) {
    return "識別名は英小文字・数字・ハイフンで入力してください（先頭は英小文字または数字）。";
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
}

export async function handleSetupAgents(request: Request, ctx: SetupContext): Promise<Response> {
  const body = await readJsonBody(request);
  if (!body) return Response.json({ error: "invalid body" }, { status: 400 });
  return mutate(request, ctx, (system) => {
    if (typeof body.remove === "string") {
      const before = system.agents.length;
      system.agents = system.agents.filter((a) => a.id !== body.remove);
      if (system.agents.length === before) return `指定されたAI（${body.remove}）は登録されていません。`;
      if (body.add === undefined) return null;
    } else if (Array.isArray(body.remove)) {
      const removeSet = new Set(body.remove.filter((x): x is string => typeof x === "string"));
      system.agents = system.agents.filter((a) => !removeSet.has(a.id));
      if (body.add === undefined) return null;
    }
    if (Array.isArray(body.add)) {
      for (const item of body.add) {
        const err = addOneAgent(system, item);
        if (err) return err;
      }
      return null;
    }
    return addOneAgent(system, body.add);
  });
}

export async function handleSetupTokenHash(request: Request, ctx: SetupContext): Promise<Response> {
  const body = await readJsonBody(request);
  if (!body) return Response.json({ error: "invalid body" }, { status: 400 });
  return mutate(request, ctx, (system) => {
    const agent = system.agents.find((a) => a.id === body.agentId);
    if (!agent) return `指定されたAI（${String(body.agentId)}）は登録されていません。`;
    if (typeof body.tokenSha256 !== "string" || !/^[0-9a-f]{64}$/.test(body.tokenSha256)) {
      return "接続キーのハッシュ形式が不正です（SHA-256 の16進数64文字）。";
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
    if (!agent) return `指定されたAI（${String(body.agentId)}）は登録されていません。`;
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
        if (!agent) return `指定されたAI（${String(patch.id)}）は登録されていません。`;
        const read = validSectionList(patch.read);
        const write = validSectionList(patch.write);
        if (read === null || write === null) return "メモ欄の名前は英小文字・数字・ハイフンで入力してください。";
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
      if (sections === null) return "メモ欄の名前は英小文字・数字・ハイフンで入力してください。";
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
        return "サイズ上限は 1024〜10000000 の整数で入力してください。";
      }
      if (!Number.isInteger(maxEntries) || maxEntries < 10 || maxEntries > 10_000) {
        return "件数上限は 10〜10000 の整数で入力してください。";
      }
      if (!Number.isInteger(keepEntries) || keepEntries < 0 || keepEntries > maxEntries) {
        return "手元に残す件数は 0〜件数上限の整数で入力してください。";
      }
      system.archive = { thresholdBytes, maxEntries, keepEntries };
    }
    if (body.maxEntryChars !== undefined) {
      const n = Number(body.maxEntryChars);
      if (!Number.isInteger(n) || n < 100 || n > 100_000) {
        return "1回の最大文字数は 100〜100000 の整数で入力してください。";
      }
      system.maxEntryChars = n;
    }
    if (body.rulesText === null) {
      delete system.rulesText;
    } else if (typeof body.rulesText === "string") {
      try {
        system.rulesText = validateRulesText(body.rulesText);
      } catch (err) {
        if (err instanceof ReservedStructureError) {
          return { code: err.code, reason: err.reason, message: err.message };
        }
        if (err instanceof ValidationError) {
          return { code: err.code, message: err.message };
        }
        throw err;
      }
    }
    if (Array.isArray(body.extraBlockPatterns)) {
      const patterns: { label: string; pattern: string; flags?: string }[] = [];
      for (const p of body.extraBlockPatterns as { label?: unknown; pattern?: unknown; flags?: unknown }[]) {
        if (
          typeof p?.label !== "string" ||
          typeof p?.pattern !== "string" ||
          (p.flags !== undefined && typeof p.flags !== "string")
        ) {
          return "禁止パターンの形式が不正です。";
        }
        if (p.label.trim().length === 0 || p.pattern.length === 0) {
          return "禁止パターンのラベルと正規表現を入力してください。";
        }
        if (p.label.length > 100 || p.pattern.length > 1000) return "禁止パターンが長すぎます。";
        try {
          new RegExp(p.pattern, p.flags);
        } catch {
          return `正規表現が不正です: ${p.pattern}`;
        }
        patterns.push(
          p.flags !== undefined
            ? { label: p.label, pattern: p.pattern, flags: p.flags }
            : { label: p.label, pattern: p.pattern },
        );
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

export async function handleSetupHeader(request: Request, ctx: SetupContext): Promise<Response> {
  if (!(await isOwnerRequest(request, ctx.deps))) return unauthorized();
  const body = await readJsonBody(request);
  if (!body || typeof body.section !== "string" || typeof body.header !== "string") {
    return Response.json({ error: "invalid_argument", message: "section と header（文字列）を指定してください。" }, { status: 400 });
  }
  try {
    validateSectionName(body.section);
  } catch {
    return Response.json(
      { error: "invalid_argument", message: "メモ欄の名前は英小文字・数字・ハイフンで入力してください。" },
      { status: 400 },
    );
  }
  let normalizedHeader: string;
  try {
    normalizedHeader = validateHeaderText(body.header, {
      allowEmpty: true,
      maxBytes: MAX_HEADER_BYTES,
      fieldLabel: "冒頭のまとめ",
    });
  } catch (err) {
    const mapped = mapSetupError(err);
    if (mapped) return mapped;
    throw err;
  }
  let archivedCount: number;
  try {
    const res = await ctx.service.updateSectionHeader(body.section, normalizedHeader);
    archivedCount = res.archivedCount;
  } catch (err) {
    const mapped = mapSetupError(err);
    if (mapped) return mapped;
    throw err;
  }
  const status = await buildStatus(ctx);
  return Response.json({ ...status, updatedSection: body.section, archivedCount });
}

// --- Promotion proposals (stage 4: AI draft -> owner approve/reject) -------

function parseSectionField(body: Record<string, unknown> | null): string | Response {
  if (!body || typeof body.section !== "string") {
    return Response.json({ error: "section（文字列）を指定してください。" }, { status: 400 });
  }
  try {
    validateSectionName(body.section);
  } catch {
    return Response.json({ error: "メモ欄の名前は英小文字・数字・ハイフンで入力してください。" }, { status: 400 });
  }
  return body.section;
}

export async function handleSetupProposalPrompt(
  request: Request,
  ctx: SetupContext,
): Promise<Response> {
  if (!(await isOwnerRequest(request, ctx.deps))) return unauthorized();
  const section = parseSectionField(await readJsonBody(request));
  if (section instanceof Response) return section;
  let header: string;
  let entries: Entry[];
  try {
    const file = await ctx.service.sectionFile(section);
    header = file.header;
    entries = file.entries;
  } catch (err) {
    const mapped = mapSetupError(err);
    if (mapped) return mapped;
    throw err;
  }
  if (entries.length === 0) {
    return Response.json({ error: "このメモ欄にはまだ追記された記録がありません。" }, { status: 400 });
  }
  return Response.json({
    section,
    entryCount: entries.length,
    prompt: buildPromotionPrompt(section, header, entries),
  });
}

export async function handleSetupProposalGenerate(
  request: Request,
  ctx: SetupContext,
): Promise<Response> {
  if (!(await isOwnerRequest(request, ctx.deps))) return unauthorized();
  const section = parseSectionField(await readJsonBody(request));
  if (section instanceof Response) return section;
  if (!ctx.proposalGenerator) {
    return Response.json(
      {
        error:
          "サーバーにAPIキーが未設定です。Worker の Secret に GEMINI_API_KEY / ANTHROPIC_API_KEY / OPENAI_API_KEY を設定するか、依頼文をコピーして手元のAIで作成してください。",
      },
      { status: 503 },
    );
  }
  let formatVersion: FormatVersion;
  let header: string;
  let entries: Entry[];
  try {
    const file = await ctx.service.sectionFile(section);
    formatVersion = file.formatVersion;
    header = file.header;
    entries = file.entries;
  } catch (err) {
    const mapped = mapSetupError(err);
    if (mapped) return mapped;
    throw err;
  }
  if (formatVersion !== 2) {
    return mapSetupError(new MigrationRequiredError(section, sectionKey(section))) as Response;
  }
  if (entries.length === 0) {
    return Response.json({ error: "このメモ欄にはまだ追記された記録がありません。" }, { status: 400 });
  }
  const sourceEntryIds = entries.map((e) => e.id).filter((id): id is string => isValidEntryId(id));
  if (sourceEntryIds.length !== entries.length) {
    return mapSetupError(new MigrationRequiredError(section, sectionKey(section))) as Response;
  }
  let draft;
  try {
    draft = await ctx.proposalGenerator.generate({ section, header, entries });
    draft = { ...draft, proposedHeader: validateProposedHeader(draft.proposedHeader) };
  } catch (err) {
    return Response.json(
      { error: `まとめ案の作成に失敗しました: ${err instanceof Error ? err.message : String(err)}` },
      { status: 502 },
    );
  }
  const proposal: PromotionProposal = {
    schemaVersion: 2,
    status: "pending",
    id: crypto.randomUUID(),
    section,
    createdAt: new Date().toISOString(),
    ...draft,
    baseHeader: header,
    baseHeaderSha256: await sha256Hex(header),
    sourceEntryCount: entries.length,
    sourceEntryIds,
  };
  await ctx.proposals.save(proposal);
  const status = await buildStatus(ctx);
  return Response.json({ ...status, proposal });
}

export async function handleSetupProposalSave(
  request: Request,
  ctx: SetupContext,
): Promise<Response> {
  if (!(await isOwnerRequest(request, ctx.deps))) return unauthorized();
  const body = await readJsonBody(request);
  const section = parseSectionField(body);
  if (section instanceof Response) return section;
  let formatVersion: FormatVersion;
  let header: string;
  let entries: Entry[];
  try {
    const file = await ctx.service.sectionFile(section);
    formatVersion = file.formatVersion;
    header = file.header;
    entries = file.entries;
  } catch (err) {
    const mapped = mapSetupError(err);
    if (mapped) return mapped;
    throw err;
  }
  if (formatVersion !== 2) {
    return mapSetupError(new MigrationRequiredError(section, sectionKey(section))) as Response;
  }
  if (entries.length === 0) {
    return Response.json({ error: "このメモ欄にはまだ追記された記録がありません。" }, { status: 400 });
  }
  const sourceEntryIds = entries.map((e) => e.id).filter((id): id is string => isValidEntryId(id));
  if (sourceEntryIds.length !== entries.length) {
    return mapSetupError(new MigrationRequiredError(section, sectionKey(section))) as Response;
  }
  const model =
    typeof body?.model === "string" && body.model.trim()
      ? body.model.trim()
      : typeof body?.rawJson === "string"
        ? "external-ai"
        : "manual";
  let draft;
  try {
    draft =
      typeof body?.rawJson === "string"
        ? parseProposalOutput(body.rawJson, model)
        : validateProposalDraftObject(body ?? {}, model);
  } catch (err) {
    const mapped = mapSetupError(err);
    if (mapped) return mapped;
    return Response.json({ error: "invalid_argument", message: "まとめ案の形式が不正です。" }, { status: 400 });
  }
  const proposal: PromotionProposal = {
    schemaVersion: 2,
    status: "pending",
    id: crypto.randomUUID(),
    section,
    createdAt: new Date().toISOString(),
    ...draft,
    baseHeader: header,
    baseHeaderSha256: await sha256Hex(header),
    sourceEntryCount: entries.length,
    sourceEntryIds,
  };
  await ctx.proposals.save(proposal);
  const status = await buildStatus(ctx);
  return Response.json({ ...status, proposal });
}

export async function handleSetupProposalApprove(
  request: Request,
  ctx: SetupContext,
): Promise<Response> {
  if (!(await isOwnerRequest(request, ctx.deps))) return unauthorized();
  const body = await readJsonBody(request);
  const section = parseSectionField(body);
  if (section instanceof Response) return section;
  const proposalId = typeof body?.proposalId === "string" ? body.proposalId.trim() : "";
  if (!proposalId) {
    return Response.json({ error: "invalid_argument", message: "proposalId を指定してください。" }, { status: 400 });
  }
  const proposal = await ctx.proposals.get(section);
  if (!proposal) {
    return Response.json({ error: "not_found", message: "確認待ちのまとめ案が見つかりません。" }, { status: 404 });
  }
  if (proposal.id !== proposalId) {
    return Response.json(
      { error: "conflict", message: "まとめ案が更新されています。画面を更新して最新の案を確認してください。" },
      { status: 409 },
    );
  }
  if (proposal.status === "stale") {
    return Response.json(
      {
        error: "proposal_stale",
        message: "このまとめ案は対象エントリを特定できないため承認できません。破棄して作り直してください。",
      },
      { status: 409 },
    );
  }
  if (!isV2Proposal(proposal)) {
    return mapSetupError(
      new MigrationRequiredError(
        section,
        undefined,
        "旧形式のまとめ案はデータ移行が完了するまで承認できません。",
      ),
    ) as Response;
  }
  const finalHeaderRaw = typeof body?.header === "string" ? body.header : proposal.proposedHeader;
  let finalHeader: string;
  try {
    finalHeader = validateProposedHeader(finalHeaderRaw);
  } catch (err) {
    const mapped = mapSetupError(err);
    if (mapped) return mapped;
    return Response.json({ error: "invalid_argument", message: "header が不正です。" }, { status: 400 });
  }
  let archivedCount: number;
  let keptCount: number;
  try {
    const res = await ctx.service.updateSectionHeader(section, finalHeader, {
      expectedHeaderSha256: proposal.baseHeaderSha256,
      coveredEntryIds: proposal.sourceEntryIds,
    });
    archivedCount = res.archivedCount;
    keptCount = res.keptCount;
  } catch (err) {
    const mapped = mapSetupError(err);
    if (mapped) return mapped;
    throw err;
  }
  await ctx.proposals.delete(section);
  const status = await buildStatus(ctx);
  return Response.json({
    ...status,
    approvedSection: section,
    proposalId: proposal.id,
    archivedCount,
    keptCount,
  });
}

export async function handleSetupProposalReject(
  request: Request,
  ctx: SetupContext,
): Promise<Response> {
  if (!(await isOwnerRequest(request, ctx.deps))) return unauthorized();
  const body = await readJsonBody(request);
  const section = parseSectionField(body);
  if (section instanceof Response) return section;
  const proposal = await ctx.proposals.get(section);
  if (!proposal) {
    return Response.json({ error: "破棄するまとめ案が見つかりません。" }, { status: 404 });
  }
  if (typeof body?.proposalId === "string" && body.proposalId.trim() && proposal.id !== body.proposalId.trim()) {
    return Response.json(
      { error: "まとめ案が更新されています。画面を更新して最新の案を確認してください。" },
      { status: 409 },
    );
  }
  await ctx.proposals.delete(section);
  const status = await buildStatus(ctx);
  return Response.json({ ...status, rejectedSection: section, proposalId: proposal.id });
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
export function renderSetupPageResponse(authed: boolean): Response {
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
  return new Response(setupPageHtml(nonce, authed), {
    status: authed ? 200 : 401,
    headers: { "content-type": "text/html; charset=utf-8", "content-security-policy": csp },
  });
}

export async function handleSetupPage(request: Request, ctx: SetupContext): Promise<Response> {
  const authed = await isOwnerRequest(request, ctx.deps);
  return renderSetupPageResponse(authed);
}
