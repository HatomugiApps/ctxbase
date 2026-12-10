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
  ConfigConflictError,
  ConfigInvalidError,
  ConflictError,
  DEFAULT_BLOCK_PATTERNS,
  DEFAULT_MAX_ENTRY_CHARS,
  DEFAULT_RULES,
  DataFormatError,
  MANDATORY_RULES,
  MAX_ARCHIVE_MAX_ENTRIES,
  MAX_ARCHIVE_THRESHOLD_BYTES,
  MAX_BLOCK_LITERALS,
  MAX_BLOCK_LITERAL_CHARS,
  MAX_ENTRY_CHARS,
  MAX_HEADER_BYTES,
  MIN_ARCHIVE_KEEP_ENTRIES,
  MIN_ARCHIVE_MAX_ENTRIES,
  MIN_ARCHIVE_THRESHOLD_BYTES,
  MIN_BLOCK_LITERAL_CHARS,
  MIN_ENTRY_CHARS,
  MigrationRequiredError,
  NotFoundError,
  ProposalStaleError,
  ProposalStore,
  ReservedStructureError,
  SYSTEM_CONFIG_KEY,
  SYSTEM_HEADER_HISTORY_PREFIX,
  SYSTEM_TRANSACTIONS_PREFIX,
  StorageUnavailableError,
  TransactionConflictError,
  TransactionInvalidError,
  VERSION,
  ValidationError,
  agentSectionOwner,
  buildPromotionPrompt,
  classifyArchiveKeys,
  emptySystemConfigV2,
  inspectPendingTransactions,
  isInbox,
  isOnboardingCompleted,
  isReservedAgentId,
  isValidAgentId,
  isValidEntryId,
  literalPattern,
  normalizeRulesText,
  parseCurrentSectionKey,
  parseFile,
  parseProposalOutput,
  parseTransactionKey,
  sectionKey,
  sha256Hex,
  transactionKey,
  validateHeaderText,
  validateProposedHeader,
  validateProposalDraftObject,
  validateSectionName,
  validateSystemConfigV2,
  type AppendExecutor,
  type Entry,
  type FormatVersion,
  type MemoryService,
  type OnboardingConfigV2,
  type PromotionProposal,
  type StoragePort,
  type SystemConfig,
  type SystemConfigV2,
} from "../core/index.js";
import {
  isOwnerToken,
  isOwnerTokenHash,
  type ConfigProvider,
  type ConfigSnapshot,
  type WorkerDeps,
} from "./config.js";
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
  snapshot: ConfigSnapshot;
  service: MemoryService;
  appends: AppendExecutor;
  storage: StoragePort;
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
  system: SystemConfig | SystemConfigV2,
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

function normalizedStatusRules(system: SystemConfig | SystemConfigV2): string | null {
  return typeof system.rulesText === "string" && system.rulesText.trim().length > 0
    ? system.rulesText
    : null;
}

function statusOnboarding(system: SystemConfig | SystemConfigV2): OnboardingConfigV2 {
  if ("schemaVersion" in system && system.schemaVersion === 2) {
    return system.onboarding;
  }
  return { status: (system as SystemConfig).onboardingCompleted ? "completed" : "not_started" };
}

function statusConfigMeta(snapshot: ConfigSnapshot) {
  return {
    configVersion: snapshot.version,
    configState: snapshot.state,
    schemaVersion: snapshot.state === "v2" ? 2 : snapshot.state === "v1" ? 1 : null,
    migrationRequired: snapshot.migrationRequired,
  };
}

export async function buildLiteStatus(
  ctx: SetupContext,
  preloadedSystem?: SystemConfig | SystemConfigV2,
  preloadedStatus?: { agents: Record<string, { lastSeenAt?: string }> },
  overrideSnapshot?: ConfigSnapshot,
): Promise<Record<string, unknown>> {
  const snap = overrideSnapshot ?? ctx.snapshot;
  const [system, status] = await Promise.all([
    preloadedSystem ? Promise.resolve(preloadedSystem) : ctx.provider.getSystem(),
    preloadedStatus ? Promise.resolve(preloadedStatus) : ctx.provider.status.loadStatus(),
  ]);
  const isV1OrLegacy = snap.state === "v1" || snap.state === "legacy";
  return {
    lite: true,
    version: VERSION,
    ...statusConfigMeta(snap),
    onboarding: statusOnboarding(system),
    onboardingCompleted: isOnboardingCompleted(system),
    ownerSessionEpoch: "ownerSessionEpoch" in system ? system.ownerSessionEpoch : 0,
    agents: buildAgentsSummary(system, status),
    knownSections: system.knownSections,
    promotionLlm: {
      configured: Boolean(ctx.proposalGenerator),
      provider: ctx.proposalGenerator?.provider ?? null,
    },
    archive: system.archive,
    maxEntryChars: system.maxEntryChars ?? ctx.deps.config.maxEntryChars ?? DEFAULT_MAX_ENTRY_CHARS,
    rulesText: normalizedStatusRules(system),
    defaultRules: DEFAULT_RULES,
    mandatoryRules: MANDATORY_RULES,
    ...(isV1OrLegacy && "extraBlockPatterns" in system
      ? { extraBlockPatterns: system.extraBlockPatterns ?? [] }
      : {}),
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
  if (err instanceof NotFoundError) {
    return Response.json({ error: err.code, message: err.message }, { status: 404 });
  }
  if (err instanceof ProposalStaleError) {
    return Response.json({ error: err.code, message: err.message }, { status: 409 });
  }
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
  if (err instanceof ConfigConflictError) {
    return Response.json(
      {
        error: err.code,
        message: err.message,
        currentConfigVersion: err.currentVersion,
      },
      { status: 409 },
    );
  }
  if (err instanceof ConfigInvalidError) {
    return Response.json(
      {
        error: err.code,
        message: err.message,
        issues: err.issues,
      },
      { status: err.source === "input" ? 400 : 503 },
    );
  }
  if (err instanceof TransactionConflictError) {
    return Response.json(
      {
        error: err.code,
        message: err.message,
        section: err.section,
        operationId: err.operationId,
        conflictKey: err.conflictKey,
        reason: err.reason ?? null,
      },
      { status: 409 },
    );
  }
  if (err instanceof TransactionInvalidError) {
    return Response.json(
      {
        error: err.code,
        message: err.message,
        section: err.section,
        key: err.key,
        reason: err.reason ?? null,
      },
      { status: 503 },
    );
  }
  if (err instanceof StorageUnavailableError) {
    return Response.json(
      {
        error: err.code,
        message: err.message,
        hasPendingJournal: err.hasPendingJournal,
        section: err.section ?? null,
        operationId: err.operationId ?? null,
      },
      { status: 503 },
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

function transactionErrorPayload(
  err: TransactionConflictError | TransactionInvalidError | StorageUnavailableError,
) {
  if (err instanceof TransactionConflictError) {
    return {
      code: err.code,
      operationId: err.operationId,
      conflictKey: err.conflictKey,
      reason: err.reason ?? null,
      message: err.message,
    };
  }
  if (err instanceof TransactionInvalidError) {
    return {
      code: err.code,
      key: err.key,
      reason: err.reason ?? null,
      message: err.message,
    };
  }
  return {
    code: err.code,
    hasPendingJournal: err.hasPendingJournal,
    operationId: err.operationId ?? null,
    message: err.message,
  };
}

export async function buildStatus(
  ctx: SetupContext,
  preloadedSystem?: SystemConfig | SystemConfigV2,
  preloadedStatus?: { agents: Record<string, { lastSeenAt?: string }> },
  preloadedSpaceKeys?: string[],
  preloadedProposals?: PromotionProposal[],
  overrideSnapshot?: ConfigSnapshot,
): Promise<Record<string, unknown>> {
  const snap = overrideSnapshot ?? ctx.snapshot;
  const [system, status, spaceKeys, proposals, txKeys] = await Promise.all([
    preloadedSystem ? Promise.resolve(preloadedSystem) : ctx.provider.getSystem(),
    preloadedStatus ? Promise.resolve(preloadedStatus) : ctx.provider.status.loadStatus(),
    preloadedSpaceKeys ? Promise.resolve(preloadedSpaceKeys) : ctx.service.listSpaceKeys(),
    preloadedProposals ? Promise.resolve(preloadedProposals) : ctx.proposals.list(),
    ctx.storage.list(SYSTEM_TRANSACTIONS_PREFIX),
  ]);

  const pendingSections = new Set<string>();
  for (const k of txKeys) {
    const sec = parseTransactionKey(k);
    if (sec !== null) pendingSections.add(sec);
  }

  const currentSections: string[] = [];
  for (const k of spaceKeys) {
    const sec = parseCurrentSectionKey(k);
    if (sec !== null) currentSections.push(sec);
  }
  currentSections.sort();
  const currentSet = new Set(currentSections);

  const archiveScan = classifyArchiveKeys(spaceKeys);
  const archiveCountBySection = new Map<string, number>();
  for (const arch of archiveScan.valid) {
    archiveCountBySection.set(arch.section, (archiveCountBySection.get(arch.section) ?? 0) + 1);
  }

  const sectionsToRead = new Set<string>([...currentSections, ...pendingSections]);
  const fileEntries = await Promise.all(
    [...sectionsToRead].sort().map(async (name) => {
      try {
        const parsed = await ctx.service.sectionFile(name, {
          skipPendingCheck: !pendingSections.has(name),
        });
        return [
          name,
          {
            ...parsed,
            formatError: null as ReturnType<typeof formatErrorPayload> | null,
            transactionError: null as ReturnType<typeof transactionErrorPayload> | null,
          },
        ] as const;
      } catch (err) {
        if (err instanceof DataFormatError) {
          return [
            name,
            {
              formatVersion: 2 as FormatVersion,
              header: "",
              entries: [] as Entry[],
              formatError: formatErrorPayload(err),
              transactionError: null as ReturnType<typeof transactionErrorPayload> | null,
            },
          ] as const;
        }
        if (
          err instanceof TransactionConflictError ||
          err instanceof TransactionInvalidError ||
          err instanceof StorageUnavailableError
        ) {
          return [
            name,
            {
              formatVersion: 2 as FormatVersion,
              header: "",
              entries: [] as Entry[],
              formatError: null as ReturnType<typeof formatErrorPayload> | null,
              transactionError: transactionErrorPayload(err),
            },
          ] as const;
        }
        throw err;
      }
    }),
  );
  const fileByName = new Map(fileEntries);

  const sectionNames = new Set<string>([
    "shared",
    "inbox",
    ...system.knownSections,
    ...currentSections,
    ...archiveCountBySection.keys(),
    ...pendingSections,
  ]);
  for (const a of system.agents) sectionNames.add(`agent-${a.id}`);

  const emptyHeaderSha = await sha256Hex("");
  const sections = [];
  for (const name of [...sectionNames].sort()) {
    const file = fileByName.get(name) ?? {
      formatVersion: 2 as FormatVersion,
      header: "",
      entries: [] as Entry[],
      formatError: null,
      transactionError: null,
    };
    const { header, entries, formatVersion, formatError, transactionError } = file;
    const headerSha256 = header.length === 0 ? emptyHeaderSha : await sha256Hex(header);
    const kind = name === "inbox" ? "inbox" : name.startsWith("agent-") ? "agent" : "normal";
    const archiveCount = archiveCountBySection.get(name) ?? 0;
    const hasCurrent = currentSet.has(name) || (pendingSections.has(name) && !transactionError && (header.length > 0 || entries.length > 0));
    sections.push({
      name,
      kind,
      ownerAgent: kind === "agent" ? name.slice("agent-".length) : null,
      exists: hasCurrent || archiveCount > 0,
      formatVersion: hasCurrent ? formatVersion : 2,
      ...(formatError ? { formatError } : {}),
      ...(transactionError ? { transactionError } : {}),
      header,
      headerSha256,
      entryCount: entries.length,
      archiveCount,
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

  const isV1OrLegacy = snap.state === "v1" || snap.state === "legacy";
  return {
    version: VERSION,
    ...statusConfigMeta(snap),
    onboarding: statusOnboarding(system),
    onboardingCompleted: isOnboardingCompleted(system),
    ownerSessionEpoch: "ownerSessionEpoch" in system ? system.ownerSessionEpoch : 0,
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
    maxEntryChars: system.maxEntryChars ?? ctx.deps.config.maxEntryChars ?? DEFAULT_MAX_ENTRY_CHARS,
    rulesText: normalizedStatusRules(system),
    defaultRules: DEFAULT_RULES,
    mandatoryRules: MANDATORY_RULES,
    ...(isV1OrLegacy && "extraBlockPatterns" in system
      ? { extraBlockPatterns: system.extraBlockPatterns ?? [] }
      : {}),
    extraBlockLiterals: system.extraBlockLiterals ?? [],
    builtinBlockLabels: DEFAULT_BLOCK_PATTERNS.map((p) => p.label),
  };
}

export async function buildPreviewResponse(
  storage: StoragePort,
  preview: string,
  appends?: AppendExecutor,
): Promise<Response> {
  try {
    validateSectionName(preview);
  } catch {
    return Response.json({ error: "メモ欄の名前が不正です。" }, { status: 400 });
  }
  if (appends) {
    const pendingRaw = await storage.get(transactionKey(preview));
    if (pendingRaw !== null) {
      try {
        await appends.recover(preview);
      } catch (err) {
        if (
          err instanceof TransactionConflictError ||
          err instanceof TransactionInvalidError ||
          err instanceof StorageUnavailableError
        ) {
          return Response.json(
            {
              error: err.code,
              message: err.message,
              ...(err instanceof TransactionConflictError
                ? { section: err.section, operationId: err.operationId, conflictKey: err.conflictKey }
                : {}),
              ...(err instanceof TransactionInvalidError ? { section: err.section, key: err.key } : {}),
              ...(err instanceof StorageUnavailableError ? { hasPendingJournal: err.hasPendingJournal } : {}),
            },
            { status: 503 },
          );
        }
        throw err;
      }
    }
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
  const headerSha256 = await sha256Hex(header);
  const kind = preview === "inbox" ? "inbox" : preview.startsWith("agent-") ? "agent" : "normal";
  return Response.json({
    preview: {
      name: preview,
      kind,
      ownerAgent: kind === "agent" ? preview.slice("agent-".length) : null,
      exists: raw !== null,
      header,
      headerSha256,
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
      if (
        err instanceof TransactionConflictError ||
        err instanceof TransactionInvalidError ||
        err instanceof StorageUnavailableError
      ) {
        return Response.json(
          {
            error: err.code,
            message: err.message,
            ...(err instanceof TransactionConflictError
              ? { section: err.section, operationId: err.operationId, conflictKey: err.conflictKey }
              : {}),
            ...(err instanceof TransactionInvalidError ? { section: err.section, key: err.key } : {}),
            ...(err instanceof StorageUnavailableError ? { hasPendingJournal: err.hasPendingJournal } : {}),
          },
          { status: 503 },
        );
      }
      if (err instanceof DataFormatError) {
        return mapSetupError(err) as Response;
      }
      return Response.json({ error: "メモ欄の名前が不正です。" }, { status: 400 });
    }
    const headerSha256 = await sha256Hex(header);
    const kind = preview === "inbox" ? "inbox" : preview.startsWith("agent-") ? "agent" : "normal";
    return Response.json({
      preview: {
        name: preview,
        kind,
        ownerAgent: kind === "agent" ? preview.slice("agent-".length) : null,
        exists: header.length > 0 || entries.length > 0,
        header,
        headerSha256,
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
    if (!isOnboardingCompleted(system)) {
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
    const payload = !isOnboardingCompleted(system)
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

// --- Mutations (each requires expectedConfigVersion and returns fresh status JSON) ---

type MutateError = string | { code: string; message: string; reason?: string; status?: number };

const CONFIG_MUTATION_ALLOWED_KEYS = new Set([
  "expectedConfigVersion",
  "agents",
  "knownSections",
  "onboardingCompleted",
  "onboarding",
  "archive",
  "maxEntryChars",
  "rulesText",
  "extraBlockLiterals",
]);

const AGENTS_MUTATION_ALLOWED_KEYS = new Set(["expectedConfigVersion", "add", "remove"]);
const TOKEN_HASH_ALLOWED_KEYS = new Set(["expectedConfigVersion", "agentId", "tokenSha256"]);
const REVOKE_ALLOWED_KEYS = new Set(["expectedConfigVersion", "agentId"]);

function extractExpectedConfigVersion(
  body: Record<string, unknown>,
): { ok: true; value: string | null } | { ok: false; response: Response } {
  if (!("expectedConfigVersion" in body) || body.expectedConfigVersion === undefined) {
    return {
      ok: false,
      response: Response.json(
        {
          error: "invalid_argument",
          message:
            "expectedConfigVersion を指定してください（新規作成時は null、既存設定は status の configVersion）。",
        },
        { status: 400 },
      ),
    };
  }
  const v = body.expectedConfigVersion;
  if (v !== null && (typeof v !== "string" || v.length === 0)) {
    return {
      ok: false,
      response: Response.json(
        {
          error: "invalid_argument",
          message: "expectedConfigVersion は非空文字列または null である必要があります。",
        },
        { status: 400 },
      ),
    };
  }
  return { ok: true, value: v };
}

function rejectUnknownBodyKeys(body: Record<string, unknown>, allowed: Set<string>): Response | null {
  for (const key of Object.keys(body)) {
    if (!allowed.has(key)) {
      if (key === "extraBlockPatterns") {
        return Response.json(
          {
            error: "unsupported_custom_regex",
            message:
              "カスタム正規表現（extraBlockPatterns）は設定schema v2では利用できません。リテラル語句（extraBlockLiterals）のみ設定できます。",
          },
          { status: 400 },
        );
      }
      return Response.json(
        {
          error: "unknown_field",
          message: `未知のフィールド "${key}" は設定変更で許可されていません。`,
        },
        { status: 400 },
      );
    }
  }
  return null;
}

async function mutate(
  request: Request,
  ctx: SetupContext,
  body: Record<string, unknown>,
  fn: (system: SystemConfigV2) => MutateError | null,
): Promise<Response> {
  if (!(await isOwnerRequest(request, ctx.deps))) return unauthorized();
  const verCheck = extractExpectedConfigVersion(body);
  if (!verCheck.ok) return verCheck.response;
  const expectedVersion = verCheck.value;

  const snap = ctx.snapshot;
  if (snap.state === "invalid") {
    return Response.json(
      {
        error: "config_invalid",
        message: "設定に問題があるため変更できません。オーナートークンで診断を確認してください。",
      },
      { status: 503 },
    );
  }
  if (snap.state === "v1" || snap.state === "legacy") {
    return Response.json(
      {
        error: "migration_required",
        message:
          "旧形式の設定（v1 / legacy）は移行が完了するまで変更できません。読み取りは引き続き可能です。",
      },
      { status: 409 },
    );
  }
  if (snap.version !== expectedVersion) {
    return Response.json(
      {
        error: "config_conflict",
        message:
          "別の画面またはCLIで設定が変わりました。古い内容は保存していません。最新の状態を読み直してからもう一度お試しください。",
        currentConfigVersion: snap.version,
      },
      { status: 409 },
    );
  }

  const system = structuredClone(snap.systemV2 ?? emptySystemConfigV2());
  const error = fn(system);
  if (error) {
    if (typeof error === "string") {
      return Response.json({ error: "invalid_argument", message: error }, { status: 400 });
    }
    return Response.json(
      { error: error.code, message: error.message, ...(error.reason ? { reason: error.reason } : {}) },
      { status: error.status ?? 400 },
    );
  }

  let validated: SystemConfigV2;
  try {
    validated = validateSystemConfigV2(system, {
      ownerTokenSha256: snap.ownerTokenSha256,
      source: "input",
    });
  } catch (err) {
    const mapped = mapSetupError(err);
    if (mapped) return mapped;
    throw err;
  }

  const lite = new URL(request.url).searchParams.get("lite") === "1";
  try {
    if (lite) {
      const [saved, status] = await Promise.all([
        ctx.provider.saveSystemV2(validated, expectedVersion, snap),
        ctx.provider.status.loadStatus(),
      ]);
      const nextSnap: ConfigSnapshot = {
        ...snap,
        state: "v2",
        version: saved.version,
        systemV2: validated,
        system: validated,
        migrationRequired: false,
      };
      return Response.json(await buildLiteStatus(ctx, validated, status, nextSnap));
    }
    const saved = await ctx.provider.saveSystemV2(validated, expectedVersion, snap);
    const nextSnap: ConfigSnapshot = {
      ...snap,
      state: "v2",
      version: saved.version,
      systemV2: validated,
      system: validated,
      migrationRequired: false,
    };
    return Response.json(await buildStatus(ctx, validated, undefined, undefined, undefined, nextSnap));
  } catch (err) {
    const mapped = mapSetupError(err);
    if (mapped) return mapped;
    throw err;
  }
}

const ADD_AGENT_ALLOWED_KEYS = new Set(["id", "label", "authKind"]);

function addOneAgent(system: SystemConfigV2, raw: unknown): MutateError | null {
  if (typeof raw !== "object" || raw === null || Array.isArray(raw)) {
    return "追加するAIの情報が不正です。";
  }
  const add = raw as Record<string, unknown>;
  for (const k of Object.keys(add)) {
    if (!ADD_AGENT_ALLOWED_KEYS.has(k)) {
      return { code: "unknown_field", message: `未知の agent フィールド "${k}" は許可されていません。` };
    }
  }
  if (!isValidAgentId(add.id)) {
    return "識別名は英小文字・数字・ハイフンで入力してください（先頭は英小文字または数字、最大64文字）。";
  }
  const id = add.id;
  if (isReservedAgentId(id)) {
    return {
      code: "reserved_agent_id",
      message: `予約された識別名（${id}）はAIのIDとして使えません。`,
    };
  }
  if (system.agents.some((a) => a.id === id)) return null; // idempotent re-add
  if (add.authKind !== undefined && add.authKind !== "oauth" && add.authKind !== "bearer") {
    return 'authKind は "oauth" または "bearer" を指定してください。';
  }
  const authKind = add.authKind === "oauth" ? "oauth" : "bearer";
  const label =
    typeof add.label === "string" && add.label.trim().length > 0 ? add.label.trim() : undefined;
  system.agents.push({
    id,
    ...(label !== undefined ? { label } : {}),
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
  if (!(await isOwnerRequest(request, ctx.deps))) return unauthorized();
  const body = await readJsonBody(request);
  if (!body) return Response.json({ error: "invalid_argument", message: "JSON本文が不正です。" }, { status: 400 });
  const unknown = rejectUnknownBodyKeys(body, AGENTS_MUTATION_ALLOWED_KEYS);
  if (unknown) return unknown;
  return mutate(request, ctx, body, (system) => {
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
  if (!(await isOwnerRequest(request, ctx.deps))) return unauthorized();
  const body = await readJsonBody(request);
  if (!body) return Response.json({ error: "invalid_argument", message: "JSON本文が不正です。" }, { status: 400 });
  const unknown = rejectUnknownBodyKeys(body, TOKEN_HASH_ALLOWED_KEYS);
  if (unknown) return unknown;
  return mutate(request, ctx, body, (system) => {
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
  if (!(await isOwnerRequest(request, ctx.deps))) return unauthorized();
  const body = await readJsonBody(request);
  if (!body) return Response.json({ error: "invalid_argument", message: "JSON本文が不正です。" }, { status: 400 });
  const unknown = rejectUnknownBodyKeys(body, REVOKE_ALLOWED_KEYS);
  if (unknown) return unknown;
  return mutate(request, ctx, body, (system) => {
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
  if (!(await isOwnerRequest(request, ctx.deps))) return unauthorized();
  const body = await readJsonBody(request);
  if (!body) return Response.json({ error: "invalid_argument", message: "JSON本文が不正です。" }, { status: 400 });
  const unknown = rejectUnknownBodyKeys(body, CONFIG_MUTATION_ALLOWED_KEYS);
  if (unknown) return unknown;

  return mutate(request, ctx, body, (system) => {
    if (body.agents !== undefined) {
      if (!Array.isArray(body.agents)) return "agents は配列で指定してください。";
      for (const patchRaw of body.agents) {
        if (typeof patchRaw !== "object" || patchRaw === null || Array.isArray(patchRaw)) {
          return "agents の要素が不正です。";
        }
        const patch = patchRaw as Record<string, unknown>;
        for (const k of Object.keys(patch)) {
          if (k !== "id" && k !== "read" && k !== "write") {
            return { code: "unknown_field", message: `未知の agent 権限フィールド "${k}" は許可されていません。` };
          }
        }
        const agent = system.agents.find((a) => a.id === patch.id);
        if (!agent) return `指定されたAI（${String(patch.id)}）は登録されていません。`;
        const read = validSectionList(patch.read);
        const write = validSectionList(patch.write);
        if (read === null || write === null) {
          return "メモ欄の名前は英小文字・数字・ハイフン（最大64文字）で入力してください。";
        }
        // Strict ACL validation (spec §3.D): never silently drop invalid inbox reads or foreign private sections.
        for (const s of read) {
          if (isInbox(s)) {
            return { code: "invalid_acl", message: "inbox に読み取り権限は設定できません。" };
          }
          const owner = agentSectionOwner(s);
          if (owner !== null && owner !== agent.id) {
            return { code: "invalid_acl", message: `他人の専用欄（${s}）を ${agent.id} の読み取り権限に設定できません。` };
          }
        }
        for (const s of write) {
          const owner = agentSectionOwner(s);
          if (owner !== null && owner !== agent.id) {
            return { code: "invalid_acl", message: `他人の専用欄（${s}）を ${agent.id} の書き込み権限に設定できません。` };
          }
        }
        agent.read = read;
        agent.write = write;
      }
    }
    if (body.knownSections !== undefined) {
      const sections = validSectionList(body.knownSections);
      if (sections === null) {
        return "メモ欄の名前は英小文字・数字・ハイフン（最大64文字）で入力してください。";
      }
      system.knownSections = sections;
    }
    if (body.onboarding !== undefined) {
      if (typeof body.onboarding !== "object" || body.onboarding === null || Array.isArray(body.onboarding)) {
        return "onboarding はオブジェクトで指定してください。";
      }
      system.onboarding = body.onboarding as OnboardingConfigV2;
    } else if (typeof body.onboardingCompleted === "boolean") {
      system.onboarding = body.onboardingCompleted
        ? { status: "completed", completedAt: new Date().toISOString() }
        : { status: "in_progress" };
    }
    if (body.archive !== undefined) {
      if (typeof body.archive !== "object" || body.archive === null || Array.isArray(body.archive)) {
        return "archive はオブジェクトで指定してください。";
      }
      const a = body.archive as Record<string, unknown>;
      for (const k of Object.keys(a)) {
        if (k !== "thresholdBytes" && k !== "maxEntries" && k !== "keepEntries") {
          return { code: "unknown_field", message: `未知の archive フィールド "${k}" は許可されていません。` };
        }
      }
      const thresholdBytes = Number(a.thresholdBytes);
      const maxEntries = Number(a.maxEntries);
      const keepEntries = Number(a.keepEntries);
      if (
        !Number.isInteger(thresholdBytes) ||
        thresholdBytes < MIN_ARCHIVE_THRESHOLD_BYTES ||
        thresholdBytes > MAX_ARCHIVE_THRESHOLD_BYTES
      ) {
        return `サイズ上限は ${MIN_ARCHIVE_THRESHOLD_BYTES}〜${MAX_ARCHIVE_THRESHOLD_BYTES} の整数で入力してください。`;
      }
      if (
        !Number.isInteger(maxEntries) ||
        maxEntries < MIN_ARCHIVE_MAX_ENTRIES ||
        maxEntries > MAX_ARCHIVE_MAX_ENTRIES
      ) {
        return `件数上限は ${MIN_ARCHIVE_MAX_ENTRIES}〜${MAX_ARCHIVE_MAX_ENTRIES} の整数で入力してください。`;
      }
      if (
        !Number.isInteger(keepEntries) ||
        keepEntries < MIN_ARCHIVE_KEEP_ENTRIES ||
        keepEntries >= maxEntries
      ) {
        return `手元に残す件数は ${MIN_ARCHIVE_KEEP_ENTRIES} 以上かつ件数上限未満の整数で入力してください。`;
      }
      system.archive = { thresholdBytes, maxEntries, keepEntries };
    }
    if (body.maxEntryChars !== undefined) {
      const n = Number(body.maxEntryChars);
      if (!Number.isInteger(n) || n < MIN_ENTRY_CHARS || n > MAX_ENTRY_CHARS) {
        return `1回の最大文字数は ${MIN_ENTRY_CHARS}〜${MAX_ENTRY_CHARS} の整数で入力してください。`;
      }
      system.maxEntryChars = n;
    }
    if (body.rulesText === null) {
      system.rulesText = null;
    } else if (typeof body.rulesText === "string") {
      try {
        // Empty or whitespace-only rulesText normalizes to null (standard rules).
        system.rulesText = normalizeRulesText(body.rulesText);
      } catch (err) {
        if (err instanceof ReservedStructureError) {
          return { code: err.code, reason: err.reason, message: err.message };
        }
        if (err instanceof ValidationError) {
          return { code: err.code, message: err.message };
        }
        throw err;
      }
    } else if (body.rulesText !== undefined) {
      return "rulesText は文字列または null で指定してください。";
    }
    if (body.extraBlockLiterals !== undefined) {
      if (!Array.isArray(body.extraBlockLiterals)) {
        return "extraBlockLiterals は配列で指定してください。";
      }
      const literals: string[] = [];
      for (const s of body.extraBlockLiterals) {
        if (
          typeof s !== "string" ||
          s.length < MIN_BLOCK_LITERAL_CHARS ||
          s.length > MAX_BLOCK_LITERAL_CHARS
        ) {
          return `禁止ワードは${MIN_BLOCK_LITERAL_CHARS}〜${MAX_BLOCK_LITERAL_CHARS}文字の文字列にしてください。`;
        }
        if (!literals.includes(s)) literals.push(s);
      }
      if (literals.length > MAX_BLOCK_LITERALS) {
        return `禁止ワードは最大${MAX_BLOCK_LITERALS}件です。`;
      }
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

const HEADER_SHA256_RE = /^[0-9a-f]{64}$/;

export async function handleSetupHeader(request: Request, ctx: SetupContext): Promise<Response> {
  if (!(await isOwnerRequest(request, ctx.deps))) return unauthorized();
  const body = await readJsonBody(request);
  if (!body || typeof body.section !== "string" || typeof body.header !== "string") {
    return Response.json({ error: "invalid_argument", message: "section と header（文字列）を指定してください。" }, { status: 400 });
  }
  if (typeof body.expectedHeaderSha256 !== "string" || !HEADER_SHA256_RE.test(body.expectedHeaderSha256)) {
    return Response.json(
      {
        error: "invalid_argument",
        message:
          "expectedHeaderSha256（現在の冒頭のまとめの SHA-256 16進数64文字）を指定してください。",
      },
      { status: 400 },
    );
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
  let operationId: string;
  try {
    const res = await ctx.service.updateSectionHeader(body.section, normalizedHeader, {
      expectedHeaderSha256: body.expectedHeaderSha256,
    });
    archivedCount = res.archivedCount;
    operationId = res.operationId;
  } catch (err) {
    const mapped = mapSetupError(err);
    if (mapped) return mapped;
    throw err;
  }
  const status = await buildStatus(ctx);
  return Response.json({ ...status, updatedSection: body.section, archivedCount, operationId });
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
  let savedProposal: PromotionProposal;
  try {
    // External LLM call ran outside the DO; final persistence runs inside the section DO
    // so header hash and covered entries are re-verified and serialized with approvals/rejects.
    savedProposal = await ctx.appends.saveProposal(section, proposal, {
      expectedHeaderSha256: proposal.baseHeaderSha256,
    });
  } catch (err) {
    const mapped = mapSetupError(err);
    if (mapped) return mapped;
    throw err;
  }
  const status = await buildStatus(ctx);
  return Response.json({ ...status, proposal: savedProposal });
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
  let savedProposal: PromotionProposal;
  try {
    savedProposal = await ctx.appends.saveProposal(section, proposal, {
      expectedHeaderSha256: proposal.baseHeaderSha256,
    });
  } catch (err) {
    const mapped = mapSetupError(err);
    if (mapped) return mapped;
    throw err;
  }
  const status = await buildStatus(ctx);
  return Response.json({ ...status, proposal: savedProposal });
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
  const finalHeaderOpt = typeof body?.header === "string" ? body.header : undefined;
  let validatedHeaderOpt: string | undefined;
  if (finalHeaderOpt !== undefined) {
    try {
      validatedHeaderOpt = validateProposedHeader(finalHeaderOpt);
    } catch (err) {
      const mapped = mapSetupError(err);
      if (mapped) return mapped;
      return Response.json({ error: "invalid_argument", message: "header が不正です。" }, { status: 400 });
    }
  }
  let res;
  try {
    res = await ctx.appends.approveProposal(section, proposalId, validatedHeaderOpt);
  } catch (err) {
    const mapped = mapSetupError(err);
    if (mapped) return mapped;
    throw err;
  }
  const status = await buildStatus(ctx);
  return Response.json({
    ...status,
    approvedSection: section,
    proposalId: res.proposalId,
    archivedCount: res.archivedCount,
    keptCount: res.keptCount,
    operationId: res.operationId,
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
  const proposalId =
    typeof body?.proposalId === "string" && body.proposalId.trim() ? body.proposalId.trim() : undefined;
  let res;
  try {
    res = await ctx.appends.rejectProposal(section, proposalId);
  } catch (err) {
    const mapped = mapSetupError(err);
    if (mapped) return mapped;
    throw err;
  }
  const status = await buildStatus(ctx);
  return Response.json({ ...status, rejectedSection: section, proposalId: res.proposalId });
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

// --- Owner-token-only diagnostics & config recovery (works even when config is invalid) ---

export async function handleSetupDiagnostics(
  request: Request,
  provider: ConfigProvider,
  storage: StoragePort,
  proposalGenerator?: ProposalGenerator | null,
): Promise<Response> {
  const ownerHash = provider.ownerTokenSha256();
  if (!ownerHash) {
    return Response.json(
      {
        error: "config_invalid",
        message: "オーナートークンハッシュを解決できないため診断できません。CTXBASE_OWNER_TOKEN_HASH を確認してください。",
      },
      { status: 503 },
    );
  }
  if (!(await isOwnerTokenHash(request, ownerHash))) {
    return unauthorized();
  }

  const [snapshot, configHistory, spaceKeys, pendingTransactions, headerHistoryKeys] = await Promise.all([
    provider.getSnapshot(true),
    provider.store.listConfigHistory(),
    storage.list("spaces/"),
    inspectPendingTransactions(storage),
    storage.list(SYSTEM_HEADER_HISTORY_PREFIX),
  ]);

  const currentSections: string[] = [];
  for (const k of spaceKeys) {
    const sec = parseCurrentSectionKey(k);
    if (sec !== null) currentSections.push(sec);
  }
  const archiveScan = classifyArchiveKeys(spaceKeys);
  const archiveFileCount = archiveScan.valid.length;

  const configTarget =
    snapshot.state === "invalid"
      ? snapshot.error?.source === "legacy"
        ? "CTXBASE_CONFIG"
        : SYSTEM_CONFIG_KEY
      : snapshot.state === "legacy"
        ? "CTXBASE_CONFIG"
        : SYSTEM_CONFIG_KEY;

  const recoverySteps: string[] = [];
  if (snapshot.state === "invalid") {
    if (snapshot.error?.source === "legacy") {
      recoverySteps.push(
        "Secret CTXBASE_CONFIG の JSON 構文または構造が壊れています。正しい CTXBASE_OWNER_TOKEN_HASH を設定した上で、バックアップまたは履歴から _system/config.json（v2）を復元してください。",
      );
    } else {
      if (configHistory.length > 0) {
        recoverySteps.push(
          `直前の正常な設定履歴が ${configHistory.length} 件あります。POST /setup/recovery/config に action: "restore_history" と operationId（最新: ${configHistory[0]!.operationId}）、expectedConfigVersion を指定して復元できます。`,
        );
      }
      recoverySteps.push(
        '壊れた _system/config.json を退避するには、POST /setup/recovery/config に action: "quarantine" と expectedConfigVersion を指定してください（元の内容は _system/config-quarantine/ に保存されます）。',
      );
      recoverySteps.push(
        '設定込みバックアップから戻すには、POST /setup/recovery/config に action: "restore_backup" と config（v2 JSON）、expectedConfigVersion を指定してください。',
      );
    }
  } else if (snapshot.migrationRequired) {
    recoverySteps.push(
      "設定は旧形式（v1 / legacy）のため読み取り専用です。設定込みバックアップを取得し、移行 dry-run で確認してから v2 へ移行してください。",
    );
  }

  const validPending = pendingTransactions.filter((t) => t.valid);
  const invalidPending = pendingTransactions.filter((t) => !t.valid);
  if (validPending.length > 0) {
    recoverySteps.push(
      `未完了のトランザクションジャーナルが ${validPending.length} 件あります（対象欄: ${validPending.map((t) => t.section).join(", ")}）。POST /setup/recovery/transactions（または npm run admin -- recovery transactions）で roll-forward 復旧を実行してください。`,
    );
  }
  for (const inv of invalidPending) {
    recoverySteps.push(
      `破損したトランザクションジャーナル（${inv.key}）があります。自動削除は行っていません。バックアップを取得した上で手作業で確認してください。`,
    );
  }

  return Response.json({
    version: VERSION,
    configState: snapshot.state,
    configVersion: snapshot.version,
    schemaVersion: snapshot.state === "v2" ? 2 : snapshot.state === "v1" ? 1 : null,
    migrationRequired: snapshot.migrationRequired,
    configTarget,
    configIssues: snapshot.error?.issues ?? [],
    configHistory,
    pendingTransactionCount: pendingTransactions.length,
    pendingTransactions,
    storageSummary: {
      currentSectionCount: currentSections.length,
      currentSections: currentSections.sort(),
      archiveFileCount,
      invalidArchiveKeyCount: archiveScan.invalid.length,
      invalidArchiveKeys: archiveScan.invalid,
      headerHistoryCount: headerHistoryKeys.length,
    },
    promotionLlm: {
      configured: Boolean(proposalGenerator),
      provider: proposalGenerator?.provider ?? null,
    },
    recoverySteps,
  });
}

export async function handleSetupRecoveryTransactions(
  request: Request,
  provider: ConfigProvider,
  storage: StoragePort,
  appends: AppendExecutor,
): Promise<Response> {
  const ownerHash = provider.ownerTokenSha256();
  if (!ownerHash) {
    return Response.json(
      { error: "config_invalid", message: "オーナートークンハッシュを解決できません。" },
      { status: 503 },
    );
  }
  if (!(await isOwnerTokenHash(request, ownerHash))) {
    return unauthorized();
  }

  const rawText = await request.text();
  let targetSection: string | null = null;
  if (rawText.trim().length > 0) {
    let body: unknown;
    try {
      body = JSON.parse(rawText);
    } catch {
      return Response.json({ error: "invalid_argument", message: "JSON本文が不正です。" }, { status: 400 });
    }
    if (typeof body !== "object" || body === null || Array.isArray(body)) {
      return Response.json({ error: "invalid_argument", message: "JSONオブジェクトを指定してください。" }, { status: 400 });
    }
    const obj = body as Record<string, unknown>;
    for (const k of Object.keys(obj)) {
      if (k !== "section") {
        return Response.json(
          {
            error: "unknown_field",
            message: `未知のフィールド "${k}" は許可されていません（journal のロールフォワードのみ実行できます）。`,
          },
          { status: 400 },
        );
      }
    }
    if (obj.section !== undefined) {
      if (typeof obj.section !== "string") {
        return Response.json({ error: "invalid_argument", message: "section は文字列で指定してください。" }, { status: 400 });
      }
      try {
        validateSectionName(obj.section);
      } catch {
        return Response.json(
          { error: "invalid_argument", message: "メモ欄の名前が不正です。" },
          { status: 400 },
        );
      }
      targetSection = obj.section;
    }
  }

  interface TransactionRecoveryItem {
    section: string | null;
    key: string;
    status: "recovered" | "noop" | "conflict" | "invalid" | "unavailable";
    operationId?: string;
    type?: "append" | "header";
    conflictKey?: string;
    error?: string;
    message?: string;
  }

  const targets: Array<{ section: string | null; key: string }> = [];
  if (targetSection !== null) {
    targets.push({ section: targetSection, key: transactionKey(targetSection) });
  } else {
    const keys = await storage.list(SYSTEM_TRANSACTIONS_PREFIX);
    for (const key of keys) {
      targets.push({ section: parseTransactionKey(key), key });
    }
  }

  const results: TransactionRecoveryItem[] = [];
  for (const t of targets) {
    if (t.section === null) {
      results.push({
        section: null,
        key: t.key,
        status: "invalid",
        error: "transaction_invalid",
        message: "欄名形式が不正なトランザクションキーです。自動削除は行っていません。バックアップを取得した上で手作業で確認してください。",
      });
      continue;
    }
    try {
      const r = await appends.recover(t.section);
      results.push({
        section: r.section,
        key: t.key,
        status: r.status,
        ...(r.operationId ? { operationId: r.operationId } : {}),
        ...(r.type ? { type: r.type } : {}),
      });
    } catch (err) {
      if (err instanceof TransactionConflictError) {
        results.push({
          section: t.section,
          key: t.key,
          status: "conflict",
          operationId: err.operationId,
          conflictKey: err.conflictKey,
          error: err.code,
          message: err.message,
        });
      } else if (err instanceof TransactionInvalidError) {
        results.push({
          section: t.section,
          key: t.key,
          status: "invalid",
          error: err.code,
          message: err.message,
        });
      } else if (err instanceof StorageUnavailableError) {
        results.push({
          section: t.section,
          key: t.key,
          status: "unavailable",
          ...(err.operationId ? { operationId: err.operationId } : {}),
          error: err.code,
          message: err.message,
        });
      } else {
        results.push({
          section: t.section,
          key: t.key,
          status: "unavailable",
          error: "storage_unavailable",
          message: err instanceof Error ? err.message : String(err),
        });
      }
    }
  }

  const remaining = await storage.list(SYSTEM_TRANSACTIONS_PREFIX);
  const hasInvalid = results.some((r) => r.status === "invalid");
  const hasUnavailable = results.some((r) => r.status === "unavailable");
  const hasConflict = results.some((r) => r.status === "conflict");
  if (!hasInvalid && !hasUnavailable && !hasConflict) {
    return Response.json({
      ok: true,
      results,
      remainingCount: remaining.length,
    });
  }
  const error = hasInvalid
    ? "transaction_invalid"
    : hasUnavailable
      ? "storage_unavailable"
      : "transaction_conflict";
  const status = hasInvalid || hasUnavailable ? 503 : 409;
  return Response.json(
    {
      ok: false,
      error,
      results,
      remainingCount: remaining.length,
    },
    { status },
  );
}

export async function handleSetupConfigHistory(
  request: Request,
  provider: ConfigProvider,
): Promise<Response> {
  const ownerHash = provider.ownerTokenSha256();
  if (!ownerHash) {
    return Response.json(
      { error: "config_invalid", message: "オーナートークンハッシュを解決できません。" },
      { status: 503 },
    );
  }
  if (!(await isOwnerTokenHash(request, ownerHash))) {
    return unauthorized();
  }
  const configHistory = await provider.store.listConfigHistory();
  return Response.json({ configHistory });
}

export async function handleSetupRecoveryConfig(
  request: Request,
  provider: ConfigProvider,
): Promise<Response> {
  const ownerHash = provider.ownerTokenSha256();
  if (!ownerHash) {
    return Response.json(
      { error: "config_invalid", message: "オーナートークンハッシュを解決できません。" },
      { status: 503 },
    );
  }
  if (!(await isOwnerTokenHash(request, ownerHash))) {
    return unauthorized();
  }
  const body = await readJsonBody(request);
  if (!body) {
    return Response.json({ error: "invalid_argument", message: "JSON本文が不正です。" }, { status: 400 });
  }
  const verCheck = extractExpectedConfigVersion(body);
  if (!verCheck.ok) return verCheck.response;
  const expectedVersion = verCheck.value;
  const action = body.action;

  try {
    if (action === "quarantine") {
      const res = await provider.store.quarantineInvalidConfig(expectedVersion, {
        ownerTokenSha256: ownerHash,
      });
      provider.invalidateCache();
      const nextSnap = await provider.getSnapshot(true);
      return Response.json({
        ok: true,
        action: "quarantine",
        quarantineKey: res.quarantineKey,
        operationId: res.operationId,
        configState: nextSnap.state,
        configVersion: nextSnap.version,
      });
    }
    if (action === "restore_history") {
      const target =
        typeof body.operationId === "string" && body.operationId.length > 0
          ? body.operationId
          : typeof body.historyKey === "string" && body.historyKey.length > 0
            ? body.historyKey
            : "";
      if (!target) {
        return Response.json(
          { error: "invalid_argument", message: "復元する履歴の operationId または historyKey を指定してください。" },
          { status: 400 },
        );
      }
      const res = await provider.store.restoreConfigFromHistory(target, expectedVersion, {
        ownerTokenSha256: ownerHash,
      });
      provider.invalidateCache();
      return Response.json({
        ok: true,
        action: "restore_history",
        operationId: res.operationId,
        quarantineKey: res.quarantineKey,
        configState: "v2",
        configVersion: res.version,
      });
    }
    if (action === "restore_backup") {
      if (typeof body.config !== "object" || body.config === null || Array.isArray(body.config)) {
        return Response.json(
          { error: "invalid_argument", message: "復元する config（v2 JSONオブジェクト）を指定してください。" },
          { status: 400 },
        );
      }
      const res = await provider.store.restoreConfigFromBackup(body.config, expectedVersion, {
        ownerTokenSha256: ownerHash,
      });
      provider.invalidateCache();
      return Response.json({
        ok: true,
        action: "restore_backup",
        operationId: res.operationId,
        quarantineKey: res.quarantineKey,
        configState: "v2",
        configVersion: res.version,
      });
    }
    return Response.json(
      { error: "invalid_argument", message: 'action は "quarantine" | "restore_history" | "restore_backup" を指定してください。' },
      { status: 400 },
    );
  } catch (err) {
    const mapped = mapSetupError(err);
    if (mapped) return mapped;
    throw err;
  }
}

export async function handleSetupPage(request: Request, ctx: SetupContext): Promise<Response> {
  const authed = await isOwnerRequest(request, ctx.deps);
  return renderSetupPageResponse(authed);
}
