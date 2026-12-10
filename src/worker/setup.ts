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
// POST /setup/proposals/preview   owner-only snapshot + destination preview (never sends to external LLM)
// POST /setup/proposals/prompt    owner-only prompt text bound to a snapshot ID (never sends to external LLM)
// POST /setup/proposals/generate  owner-only manual LLM draft generation bound to snapshot ID + destination fingerprint
// POST /setup/proposals           owner-only save draft from external AI / manual paste bound to snapshot ID
// POST /setup/proposals/approve   owner-only approve draft -> DO header update + archive
// POST /setup/proposals/reject    owner-only discard draft (never mutates header)
// POST /setup/proposals/recover   owner-only quarantine or delete a corrupted draft (DO-serialized)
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
  BACKUP_FORMAT_VERSION,
  BlockedError,
  Blocklist,
  ConfigConflictError,
  ConfigInvalidError,
  ConflictError,
  DEFAULT_BLOCK_PATTERNS,
  DEFAULT_MAX_ENTRY_CHARS,
  DEFAULT_RULES,
  DataFormatError,
  MANDATORY_RULES,
  MAX_AGENT_LABEL_LENGTH,
  MAX_ARCHIVE_MAX_ENTRIES,
  MAX_ARCHIVE_THRESHOLD_BYTES,
  MAX_BLOCK_LITERALS,
  MAX_BLOCK_LITERAL_CHARS,
  MAX_ENTRY_CHARS,
  MAX_HEADER_BYTES,
  MAX_PROPOSAL_INPUT_BYTES,
  MIGRATION_PRESERVATION_NOTE,
  MIGRATION_ROLLBACK_NOTICE,
  MIN_ARCHIVE_KEEP_ENTRIES,
  MIN_ARCHIVE_MAX_ENTRIES,
  MIN_ARCHIVE_THRESHOLD_BYTES,
  MIN_BLOCK_LITERAL_CHARS,
  MIN_ENTRY_CHARS,
  MigrationRequiredError,
  NotFoundError,
  OnboardingError,
  OnboardingStore,
  ProposalSnapshotError,
  ProposalSnapshotStore,
  ProposalStaleError,
  ProposalStore,
  ReservedStructureError,
  SYSTEM_CONFIG_KEY,
  SYSTEM_CONFIG_QUARANTINE_PREFIX,
  SYSTEM_HEADER_HISTORY_PREFIX,
  SYSTEM_PROPOSAL_QUARANTINE_PREFIX,
  SYSTEM_TRANSACTIONS_PREFIX,
  StorageUnavailableError,
  TransactionConflictError,
  TransactionInvalidError,
  VERSION,
  ValidationError,
  agentSectionOwner,
  buildMigrationDryRunReport,
  buildPromotionPrompt,
  byteLength,
  canRead,
  canWrite,
  classifyArchiveKeys,
  createOnboardingChallenge,
  createProposalSnapshot,
  deriveConnectionState,
  deriveSessionCsrfToken,
  emptySystemConfigV2,
  evaluateWriteCandidateEntries,
  executeMigrationApply,
  filterBackupCandidateSummaries,
  hasDisallowedControlChars,
  inspectMigrationProgress,
  inspectOAuthClientJson,
  inspectPendingTransactions,
  isChallengeExpired,
  isInbox,
  isOnboardingCompleted,
  isOnboardingDismissed,
  isReservedAgentId,
  isValidAgentId,
  isValidEntryId,
  isValidMigrationDryRunReport,
  isValidMigrationReportId,
  isValidSnapshotId,
  loadRawProposalsForMigration,
  migrationReportKey,
  normalizeRulesText,
  parseCurrentSectionKey,
  parseFile,
  parseProposalOutput,
  parseTransactionKey,
  resolveReadbackMode,
  resolveSnapshotEntries,
  sectionKey,
  sha256Hex,
  transactionKey,
  validateFallbackEntry,
  validateHeaderText,
  validateProposedHeader,
  validateProposalDraftObject,
  validateSectionName,
  validateSystemConfigV2,
  type AgentStatusRecord,
  type AppendExecutor,
  type ConfigMigrationConfirmationKind,
  type Entry,
  type FormatVersion,
  type MemoryService,
  type OnboardingChallengeState,
  type OnboardingConfigV2,
  type OnboardingFallbackCandidate,
  type OwnerSessionPayload,
  type PromotionProposal,
  type ProposalLoadError,
  type ProposalRecoveryAction,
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
import {
  BODY_LIMITS,
  HttpRequestError,
  apiError,
  emitLog,
  httpRequestErrorResponse,
  parseMediaType,
  readLimitedFormUrlEncoded,
  readLimitedJsonObject,
  type StructuredLogger,
} from "./http.js";
import {
  CSRF_HEADER_NAME,
  buildSetupCsp,
  verifySameOrigin,
  verifySessionCsrfHeader,
} from "./http-security.js";
import {
  PromotionLlmError,
  destinationResolutionToError,
  type ManualProposalGenerator,
  type PromotionDestinationResolution,
} from "./promotion-llm.js";
import { inspectRateLimitBindings, type RateLimiterBindings } from "./rate-limit.js";
import { OAuthStore } from "./oauth-store.js";
import {
  issueFormCsrfCookie,
  issueOwnerSessionCookie,
  ownerSessionClearCookie,
  verifyFormCsrfDoubleSubmit,
  verifyOwnerSessionRequest,
} from "./session.js";
import { setupPageHtml } from "./setup-page.js";

export type OwnerAuthResult =
  | { kind: "bearer" }
  | { kind: "cookie"; session: OwnerSessionPayload; csrfToken: string }
  | { kind: "expired"; newerEpoch: boolean }
  | { kind: "unauthenticated" };

export interface PromotionLlmBinding {
  resolution: PromotionDestinationResolution;
  client: ManualProposalGenerator | null;
}

export interface SetupContext {
  deps: WorkerDeps;
  provider: ConfigProvider;
  snapshot: ConfigSnapshot;
  service: MemoryService;
  appends: AppendExecutor;
  storage: StoragePort;
  proposals: ProposalStore;
  snapshots: ProposalSnapshotStore;
  onboarding: OnboardingStore;
  resolvePromotionLlm: () => Promise<PromotionLlmBinding>;
  requestId?: string;
  auth?: OwnerAuthResult;
  now?: () => number;
  logger?: StructuredLogger;
}

/**
 * Resolve owner authentication for `/setup*` routes (spec §3.I):
 * - Valid owner Bearer token ALWAYS wins (CLI mode, CSRF-exempt), even if a Cookie is also present.
 * - Invalid/agent Bearer token NEVER grants CLI exemption: fall through to Cookie evaluation.
 * - Cookie session is verified against derived key (oauthSecret + ownerTokenSha256) and ownerSessionEpoch.
 */
export async function authenticateOwner(request: Request, deps: WorkerDeps): Promise<OwnerAuthResult> {
  if (await isOwnerToken(request, deps)) {
    return { kind: "bearer" };
  }
  const expectedEpoch = deps.config.ownerSessionEpoch ?? 0;
  const sessionRes = await verifyOwnerSessionRequest(request, {
    oauthSecret: deps.oauthSecret,
    ownerTokenSha256: deps.config.ownerTokenSha256,
    expectedEpoch,
  });
  if (sessionRes.ok) {
    const csrfToken = await deriveSessionCsrfToken({
      oauthSecret: deps.oauthSecret,
      ownerTokenSha256: deps.config.ownerTokenSha256,
      jti: sessionRes.payload.jti,
      ownerSessionEpoch: sessionRes.payload.ownerSessionEpoch,
    });
    return { kind: "cookie", session: sessionRes.payload, csrfToken };
  }
  if (sessionRes.reason === "missing") {
    return { kind: "unauthenticated" };
  }
  const newerEpoch =
    sessionRes.reason === "epoch_mismatch" &&
    sessionRes.payload !== undefined &&
    sessionRes.payload.ownerSessionEpoch > expectedEpoch;
  return { kind: "expired", newerEpoch };
}

/** Owner gate for every /setup* route: token header or valid session cookie. */
export async function isOwnerRequest(request: Request, deps: WorkerDeps): Promise<boolean> {
  const auth = await authenticateOwner(request, deps);
  return auth.kind === "bearer" || auth.kind === "cookie";
}

function reqIdOf(ctx?: { requestId?: string }): string {
  return ctx?.requestId ?? "";
}

function unauthorized(requestId = ""): Response {
  return apiError(401, "unauthorized", "オーナー認証が必要です。", requestId);
}

export function sessionExpiredResponse(
  requestId = "",
  loginCsrf?: { token: string; setCookie: string },
): Response {
  const res = apiError(
    401,
    "session_expired",
    "セッションの有効期限が切れたか、無効化されています。もう一度オーナートークンで開いてください。",
    requestId,
    loginCsrf ? { loginCsrfToken: loginCsrf.token } : undefined,
  );
  const headers = new Headers(res.headers);
  headers.append("set-cookie", ownerSessionClearCookie());
  if (loginCsrf) {
    headers.append("set-cookie", loginCsrf.setCookie);
  }
  return new Response(res.body, { status: res.status, statusText: res.statusText, headers });
}

export function originMismatchResponse(requestId = ""): Response {
  return apiError(
    403,
    "origin_mismatch",
    "送信元のオリジンが一致しないため処理を拒否しました。",
    requestId,
  );
}

export function csrfFailedResponse(requestId = ""): Response {
  return apiError(
    403,
    "csrf_failed",
    "CSRF トークンの検証に失敗しました。ページを再読み込みしてからもう一度お試しください。",
    requestId,
  );
}

export async function enforceCookieCsrf(
  request: Request,
  auth: OwnerAuthResult,
  deps: WorkerDeps,
  requestId = "",
): Promise<Response | null> {
  if (auth.kind === "bearer") return null;
  if (auth.kind !== "cookie") return unauthorized(requestId);
  const originCheck = verifySameOrigin(request);
  if (!originCheck.ok) {
    return originMismatchResponse(requestId);
  }
  const csrfOk = await verifySessionCsrfHeader(request, {
    oauthSecret: deps.oauthSecret,
    ownerTokenSha256: deps.config.ownerTokenSha256,
    session: auth.session,
  });
  if (!csrfOk) {
    return csrfFailedResponse(requestId);
  }
  return null;
}

async function resolveOwnerForHandler(
  request: Request,
  ctx: SetupContext,
  opts: { requireCsrf?: boolean } = {},
): Promise<{ ok: true; auth: Extract<OwnerAuthResult, { kind: "bearer" | "cookie" }> } | { ok: false; response: Response }> {
  const requestId = reqIdOf(ctx);
  const auth = ctx.auth ?? (await authenticateOwner(request, ctx.deps));
  if (auth.kind === "unauthenticated") {
    return { ok: false, response: unauthorized(requestId) };
  }
  if (auth.kind === "expired") {
    const loginCsrf = await issueFormCsrfCookie({
      oauthSecret: ctx.deps.oauthSecret,
      ownerTokenSha256: ctx.deps.config.ownerTokenSha256,
      scope: "login",
    });
    return { ok: false, response: sessionExpiredResponse(requestId, loginCsrf) };
  }
  if (opts.requireCsrf && auth.kind === "cookie") {
    const csrfErr = await enforceCookieCsrf(request, auth, ctx.deps, requestId);
    if (csrfErr) return { ok: false, response: csrfErr };
  }
  return { ok: true, auth };
}

function attachCsrf<T extends Record<string, unknown>>(
  payload: T,
  auth: Extract<OwnerAuthResult, { kind: "bearer" | "cookie" }>,
): T {
  if (auth.kind === "cookie") {
    return { ...payload, csrfToken: auth.csrfToken };
  }
  return payload;
}

async function readSetupJsonBody(
  request: Request,
  maxBytes: number,
  requestId: string,
  opts: { allowEmpty?: boolean } = {},
): Promise<{ ok: true; body: Record<string, unknown> } | { ok: false; response: Response }> {
  try {
    const body = await readLimitedJsonObject(request, maxBytes, opts);
    return { ok: true, body };
  } catch (err) {
    if (err instanceof HttpRequestError) {
      return { ok: false, response: httpRequestErrorResponse(err, requestId, "admin") };
    }
    throw err;
  }
}

// --- Status ---------------------------------------------------------------

const BODY_PREVIEW_CHARS = 500;

export function buildAgentsSummary(
  system: SystemConfig | SystemConfigV2,
  status: { agents: Record<string, Partial<AgentStatusRecord>> },
  sharedEntries?: { at: string; via: string; body: string }[],
) {
  return system.agents.map((a) => {
    const mine = sharedEntries ? sharedEntries.filter((e) => e.via === a.id) : [];
    const last = mine[mine.length - 1];
    const rec = status.agents[a.id];
    const lastSeenAt = rec?.lastSeenAt ?? null;
    const lastInitializeAt = rec?.lastInitializeAt ?? null;
    const lastReadAt = rec?.lastReadAt ?? null;
    const lastWriteAt = rec?.lastWriteAt ?? null;
    const verifiedAt = rec?.verifiedAt ?? null;
    const connectionState = deriveConnectionState(rec);
    return {
      id: a.id,
      label: a.label ?? a.id,
      authKind: a.authKind ?? (a.tokenSha256 ? "bearer" : "oauth"),
      bearerConfigured: Boolean(a.tokenSha256),
      tokenEpoch: a.tokenEpoch ?? 0,
      read: a.read,
      write: a.write,
      connectionState,
      lastSeenAt,
      lastInitializeAt,
      lastReadAt,
      lastWriteAt,
      verifiedAt,
      connected: connectionState !== "not_connected",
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
  return (system as SystemConfig).onboardingCompleted
    ? { status: "completed", legacy: true }
    : { status: "not_started" };
}

function statusConfigMeta(snapshot: ConfigSnapshot) {
  return {
    configVersion: snapshot.version,
    configState: snapshot.state,
    schemaVersion: snapshot.state === "v2" ? 2 : snapshot.state === "v1" ? 1 : null,
    migrationRequired: snapshot.migrationRequired,
  };
}

function buildPromotionLlmStatus(resolution: PromotionDestinationResolution): Record<string, unknown> {
  const hasApiKey = resolution.configuredProviders.length > 0;
  if (resolution.status === "ready") {
    return {
      configured: true,
      hasApiKey: true,
      canResolveDestination: true,
      status: "ready",
      provider: resolution.provider,
      model: resolution.model,
      baseUrl: resolution.baseUrl,
      destinationFingerprint: resolution.fingerprint,
    };
  }
  if (resolution.status === "ambiguous_provider") {
    return {
      configured: false,
      hasApiKey,
      canResolveDestination: false,
      status: "ambiguous_provider",
      provider: null,
      model: null,
      baseUrl: null,
      destinationFingerprint: null,
      configuredProviders: resolution.configuredProviders,
      error: "ambiguous_provider",
      message: resolution.message,
    };
  }
  if (resolution.status === "invalid_config") {
    return {
      configured: false,
      hasApiKey,
      canResolveDestination: false,
      status: "invalid_config",
      provider: null,
      model: null,
      baseUrl: null,
      destinationFingerprint: null,
      error: resolution.code,
      message: resolution.message,
    };
  }
  return {
    configured: false,
    hasApiKey,
    canResolveDestination: false,
    status: "unconfigured",
    provider: null,
    model: null,
    baseUrl: null,
    destinationFingerprint: null,
  };
}

export async function buildLiteStatus(
  ctx: SetupContext,
  preloadedSystem?: SystemConfig | SystemConfigV2,
  preloadedStatus?: { agents: Record<string, Partial<AgentStatusRecord>> },
  overrideSnapshot?: ConfigSnapshot,
): Promise<Record<string, unknown>> {
  const snap = overrideSnapshot ?? ctx.snapshot;
  const [system, status, llmBinding] = await Promise.all([
    preloadedSystem ? Promise.resolve(preloadedSystem) : ctx.provider.getSystem(),
    preloadedStatus ? Promise.resolve(preloadedStatus) : ctx.provider.status.loadStatus(),
    ctx.resolvePromotionLlm(),
  ]);
  const isV1OrLegacy = snap.state === "v1" || snap.state === "legacy";
  return {
    lite: true,
    version: VERSION,
    ...statusConfigMeta(snap),
    onboarding: statusOnboarding(system),
    onboardingCompleted: isOnboardingCompleted(system),
    onboardingDismissed: isOnboardingDismissed(system),
    ownerSessionEpoch: "ownerSessionEpoch" in system ? system.ownerSessionEpoch : 0,
    agents: buildAgentsSummary(system, status),
    knownSections: system.knownSections,
    promotionLlm: buildPromotionLlmStatus(llmBinding.resolution),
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

function mapSetupError(
  err: unknown,
  requestId = "",
  opts: { allowBlockedOverrideHint?: boolean; sent?: boolean } = {},
): Response | null {
  const sentExtra = opts.sent !== undefined ? { sent: opts.sent } : {};
  if (err instanceof OnboardingError) {
    return apiError(err.httpStatus, err.code, err.message, requestId, sentExtra);
  }
  if (err instanceof PromotionLlmError) {
    return apiError(err.httpStatus, err.code, err.message, requestId, { sent: err.sent });
  }
  if (err instanceof ProposalSnapshotError) {
    return apiError(409, err.code, err.message, requestId, sentExtra);
  }
  if (err instanceof BlockedError) {
    const msg = opts.allowBlockedOverrideHint
      ? `共有禁止情報のパターン（${err.label}）に一致したため、保存を止めました。内容を確認し、誤検知であれば明示的に再確認（allowBlockedOverride: true）して保存してください。`
      : err.message;
    return apiError(400, err.code, msg, requestId, {
      label: err.label,
      ...(opts.allowBlockedOverrideHint ? { canOverride: true } : {}),
      ...sentExtra,
    });
  }
  if (err instanceof NotFoundError) {
    return apiError(404, err.code, err.message, requestId, sentExtra);
  }
  if (err instanceof ProposalStaleError) {
    return apiError(409, err.code, err.message, requestId, sentExtra);
  }
  if (err instanceof ReservedStructureError) {
    return apiError(400, err.code, err.message, requestId, { reason: err.reason, ...sentExtra });
  }
  if (err instanceof ValidationError) {
    return apiError(400, err.code, err.message, requestId, sentExtra);
  }
  if (err instanceof MigrationRequiredError) {
    return apiError(409, err.code, err.message, requestId, {
      section: err.section ?? null,
      key: err.key ?? null,
      ...sentExtra,
    });
  }
  if (err instanceof ConfigConflictError) {
    return apiError(409, err.code, err.message, requestId, {
      currentConfigVersion: err.currentVersion,
      ...sentExtra,
    });
  }
  if (err instanceof ConfigInvalidError) {
    return apiError(err.source === "input" ? 400 : 503, err.code, err.message, requestId, {
      issues: err.issues,
      ...sentExtra,
    });
  }
  if (err instanceof TransactionConflictError) {
    return apiError(409, err.code, err.message, requestId, {
      section: err.section,
      operationId: err.operationId,
      conflictKey: err.conflictKey,
      reason: err.reason ?? null,
      ...sentExtra,
    });
  }
  if (err instanceof TransactionInvalidError) {
    return apiError(503, err.code, err.message, requestId, {
      section: err.section,
      key: err.key,
      reason: err.reason ?? null,
      ...sentExtra,
    });
  }
  if (err instanceof StorageUnavailableError) {
    return apiError(503, err.code, err.message, requestId, {
      hasPendingJournal: err.hasPendingJournal,
      section: err.section ?? null,
      operationId: err.operationId ?? null,
      ...sentExtra,
    });
  }
  if (err instanceof ConflictError) {
    return apiError(409, err.code, err.message, requestId, sentExtra);
  }
  if (err instanceof DataFormatError) {
    return apiError(422, err.code, err.message, requestId, { ...formatErrorPayload(err), ...sentExtra });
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
  preloadedStatus?: { agents: Record<string, Partial<AgentStatusRecord>> },
  preloadedSpaceKeys?: string[],
  preloadedProposals?: { proposals: PromotionProposal[]; errors: ProposalLoadError[] },
  overrideSnapshot?: ConfigSnapshot,
): Promise<Record<string, unknown>> {
  const snap = overrideSnapshot ?? ctx.snapshot;
  const [system, status, spaceKeys, proposalScan, txKeys, llmBinding] = await Promise.all([
    preloadedSystem ? Promise.resolve(preloadedSystem) : ctx.provider.getSystem(),
    preloadedStatus ? Promise.resolve(preloadedStatus) : ctx.provider.status.loadStatus(),
    preloadedSpaceKeys ? Promise.resolve(preloadedSpaceKeys) : ctx.service.listSpaceKeys(),
    preloadedProposals ? Promise.resolve(preloadedProposals) : ctx.proposals.listWithErrors(),
    ctx.storage.list(SYSTEM_TRANSACTIONS_PREFIX),
    ctx.resolvePromotionLlm(),
  ]);
  const proposals = proposalScan.proposals;
  const proposalErrors = proposalScan.errors;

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
    onboardingDismissed: isOnboardingDismissed(system),
    ownerSessionEpoch: "ownerSessionEpoch" in system ? system.ownerSessionEpoch : 0,
    agents,
    sections,
    knownSections: system.knownSections,
    recentShared,
    proposals,
    proposalErrors,
    promotionLlm: buildPromotionLlmStatus(llmBinding.resolution),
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
  requestId = "",
): Promise<Response> {
  try {
    validateSectionName(preview);
  } catch {
    return apiError(400, "invalid_argument", "メモ欄の名前が不正です。", requestId);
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
          return apiError(503, err.code, err.message, requestId, {
            ...(err instanceof TransactionConflictError
              ? { section: err.section, operationId: err.operationId, conflictKey: err.conflictKey }
              : {}),
            ...(err instanceof TransactionInvalidError ? { section: err.section, key: err.key } : {}),
            ...(err instanceof StorageUnavailableError ? { hasPendingJournal: err.hasPendingJournal } : {}),
          });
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
      const mapped = mapSetupError(err, requestId);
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
  preloadedStatus?: { agents: Record<string, Partial<AgentStatusRecord>> },
): Promise<Response> {
  const requestId = reqIdOf(ctx);
  const gate = await resolveOwnerForHandler(request, ctx);
  if (!gate.ok) return gate.response;
  const auth = gate.auth;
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
        return apiError(503, err.code, err.message, requestId, {
          ...(err instanceof TransactionConflictError
            ? { section: err.section, operationId: err.operationId, conflictKey: err.conflictKey }
            : {}),
          ...(err instanceof TransactionInvalidError ? { section: err.section, key: err.key } : {}),
          ...(err instanceof StorageUnavailableError ? { hasPendingJournal: err.hasPendingJournal } : {}),
        });
      }
      if (err instanceof DataFormatError) {
        return mapSetupError(err, requestId) as Response;
      }
      return apiError(400, "invalid_argument", "メモ欄の名前が不正です。", requestId);
    }
    const headerSha256 = await sha256Hex(header);
    const kind = preview === "inbox" ? "inbox" : preview.startsWith("agent-") ? "agent" : "normal";
    return Response.json(
      attachCsrf(
        {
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
        },
        auth,
      ),
    );
  }
  if (params.get("lite") === "1") {
    return Response.json(attachCsrf(await buildLiteStatus(ctx, undefined, preloadedStatus), auth));
  }
  if (params.get("boot") === "1") {
    const [system, status] = await Promise.all([
      ctx.provider.getSystem(),
      preloadedStatus ? Promise.resolve(preloadedStatus) : ctx.provider.status.loadStatus(),
    ]);
    if (!isOnboardingDismissed(system)) {
      return Response.json(attachCsrf(await buildLiteStatus(ctx, system, status), auth));
    }
    return Response.json(attachCsrf(await buildStatus(ctx, system, status), auth));
  }
  return Response.json(attachCsrf(await buildStatus(ctx, undefined, preloadedStatus), auth));
}

// --- Session ---------------------------------------------------------------

const LOGIN_JSON_ALLOWED_KEYS = new Set(["token", "owner_token"]);
const REVOKE_ALL_SESSIONS_ALLOWED_KEYS = new Set(["expectedConfigVersion"]);

export async function handleSetupLogin(request: Request, ctx: SetupContext): Promise<Response> {
  const requestId = reqIdOf(ctx);
  const originCheck = verifySameOrigin(request);
  if (!originCheck.ok) {
    return originMismatchResponse(requestId);
  }
  const mediaType = parseMediaType(request.headers.get("content-type"));
  let ownerToken = "";
  let submittedCsrf = "";
  let isForm = false;
  if (mediaType === "application/json") {
    const read = await readSetupJsonBody(request, BODY_LIMITS.login, requestId);
    if (!read.ok) return read.response;
    const unknown = rejectUnknownBodyKeys(read.body, LOGIN_JSON_ALLOWED_KEYS, requestId);
    if (unknown) return unknown;
    const rawTok = read.body.token !== undefined ? read.body.token : read.body.owner_token;
    if (rawTok !== undefined && typeof rawTok !== "string") {
      return apiError(400, "invalid_argument", "token は文字列で指定してください。", requestId);
    }
    ownerToken = typeof rawTok === "string" ? rawTok : "";
    submittedCsrf = request.headers.get(CSRF_HEADER_NAME) ?? "";
  } else if (mediaType === "application/x-www-form-urlencoded") {
    isForm = true;
    let form: URLSearchParams;
    try {
      form = await readLimitedFormUrlEncoded(request, BODY_LIMITS.login);
    } catch (err) {
      if (err instanceof HttpRequestError) {
        return httpRequestErrorResponse(err, requestId, "admin");
      }
      throw err;
    }
    ownerToken = form.get("token") ?? form.get("password") ?? form.get("owner_token") ?? "";
    submittedCsrf = form.get("csrf_token") ?? request.headers.get(CSRF_HEADER_NAME) ?? "";
  } else {
    return apiError(
      415,
      "unsupported_media_type",
      "Content-Type は application/json または application/x-www-form-urlencoded を指定してください。",
      requestId,
    );
  }
  const csrfOk = await verifyFormCsrfDoubleSubmit(request, {
    submittedToken: submittedCsrf,
    oauthSecret: ctx.deps.oauthSecret,
    ownerTokenSha256: ctx.deps.config.ownerTokenSha256,
    scope: "login",
  });
  if (!csrfOk) {
    return csrfFailedResponse(requestId);
  }
  const probe = new Request(request.url, {
    headers: { authorization: `Bearer ${ownerToken}` },
  });
  if (!(await isOwnerToken(probe, ctx.deps))) {
    if (isForm) return new Response(null, { status: 302, headers: { location: "/setup?login=failed" } });
    return unauthorized(requestId);
  }
  const issued = await issueOwnerSessionCookie({
    oauthSecret: ctx.deps.oauthSecret,
    ownerTokenSha256: ctx.deps.config.ownerTokenSha256,
    ownerSessionEpoch: ctx.deps.config.ownerSessionEpoch ?? 0,
  });
  if (isForm) {
    return new Response(null, {
      status: 302,
      headers: { location: "/setup", "set-cookie": issued.setCookie },
    });
  }
  if (new URL(request.url).searchParams.get("boot") === "1") {
    const [system, status] = await Promise.all([
      ctx.provider.getSystem(),
      ctx.provider.status.loadStatus(),
    ]);
    const payload = !isOnboardingDismissed(system)
      ? await buildLiteStatus(ctx, system, status)
      : await buildStatus(ctx, system, status);
    return Response.json(
      { ok: true, csrfToken: issued.csrfToken, status: { ...payload, csrfToken: issued.csrfToken } },
      { headers: { "set-cookie": issued.setCookie } },
    );
  }
  return Response.json(
    { ok: true, csrfToken: issued.csrfToken },
    { headers: { "set-cookie": issued.setCookie } },
  );
}

export async function handleSetupLogout(request: Request, ctx: SetupContext): Promise<Response> {
  const gate = await resolveOwnerForHandler(request, ctx, { requireCsrf: true });
  if (!gate.ok) return gate.response;
  const loginCsrf = await issueFormCsrfCookie({
    oauthSecret: ctx.deps.oauthSecret,
    ownerTokenSha256: ctx.deps.config.ownerTokenSha256,
    scope: "login",
  });
  const headers = new Headers({ "content-type": "application/json; charset=utf-8" });
  headers.append("set-cookie", ownerSessionClearCookie());
  headers.append("set-cookie", loginCsrf.setCookie);
  return new Response(JSON.stringify({ ok: true, loginCsrfToken: loginCsrf.token }), {
    status: 200,
    headers,
  });
}

export async function handleSetupSessionRevokeAll(
  request: Request,
  ctx: SetupContext,
): Promise<Response> {
  const requestId = reqIdOf(ctx);
  const gate = await resolveOwnerForHandler(request, ctx, { requireCsrf: true });
  if (!gate.ok) return gate.response;

  const read = await readSetupJsonBody(request, BODY_LIMITS.configAdmin, requestId, { allowEmpty: true });
  if (!read.ok) return read.response;
  const body = read.body;
  const unknown = rejectUnknownBodyKeys(body, REVOKE_ALL_SESSIONS_ALLOWED_KEYS, requestId);
  if (unknown) return unknown;

  const snap = ctx.snapshot;
  if (snap.state === "invalid") {
    return apiError(
      503,
      "config_invalid",
      "設定に問題があるため変更できません。オーナートークンで診断を確認してください。",
      requestId,
    );
  }
  if (snap.state === "v1" || snap.state === "legacy") {
    return apiError(
      409,
      "migration_required",
      "旧形式の設定（v1 / legacy）は移行が完了するまで変更できません。読み取りは引き続き可能です。",
      requestId,
    );
  }

  let expectedVersion: string | null = snap.version;
  if ("expectedConfigVersion" in body && body.expectedConfigVersion !== undefined) {
    const verCheck = extractExpectedConfigVersion(body, requestId);
    if (!verCheck.ok) return verCheck.response;
    expectedVersion = verCheck.value;
    if (snap.version !== expectedVersion) {
      return apiError(
        409,
        "config_conflict",
        "別の画面またはCLIで設定が変わりました。古い内容は保存していません。最新の状態を読み直してからもう一度お試しください。",
        requestId,
        { currentConfigVersion: snap.version },
      );
    }
  }

  const system = structuredClone(snap.systemV2 ?? emptySystemConfigV2());
  system.ownerSessionEpoch = system.ownerSessionEpoch + 1;

  let validated: SystemConfigV2;
  try {
    validated = validateSystemConfigV2(system, {
      ownerTokenSha256: snap.ownerTokenSha256,
      source: "input",
    });
  } catch (err) {
    const mapped = mapSetupError(err, requestId);
    if (mapped) return mapped;
    throw err;
  }

  try {
    const saved = await ctx.provider.saveSystemV2(validated, expectedVersion, snap);
    const loginCsrf = await issueFormCsrfCookie({
      oauthSecret: ctx.deps.oauthSecret,
      ownerTokenSha256: ctx.deps.config.ownerTokenSha256,
      scope: "login",
    });
    const headers = new Headers({ "content-type": "application/json; charset=utf-8" });
    headers.append("set-cookie", ownerSessionClearCookie());
    headers.append("set-cookie", loginCsrf.setCookie);
    return new Response(
      JSON.stringify({
        ok: true,
        ownerSessionEpoch: validated.ownerSessionEpoch,
        configVersion: saved.version,
        loginCsrfToken: loginCsrf.token,
      }),
      { status: 200, headers },
    );
  } catch (err) {
    const mapped = mapSetupError(err, requestId);
    if (mapped) return mapped;
    throw err;
  }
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
const TOKEN_HASH_ALLOWED_KEYS = new Set(["expectedConfigVersion", "agentId", "tokenSha256", "replaceExisting"]);
const REVOKE_ALLOWED_KEYS = new Set(["expectedConfigVersion", "agentId"]);
const ONBOARDING_CHALLENGE_ALLOWED_KEYS = new Set(["senderAgentId", "targetSection", "templateText"]);
const ONBOARDING_CONFIRM_WRITE_ALLOWED_KEYS = new Set(["challengeId", "entryId"]);
const ONBOARDING_SKIP_ALLOWED_KEYS = new Set(["expectedConfigVersion", "reason"]);
const ONBOARDING_COMPLETE_ALLOWED_KEYS = new Set([
  "expectedConfigVersion",
  "challengeId",
  "confirmWriteEntryId",
  "confirmSingleAgentReadback",
]);

const BLOCKTEST_ALLOWED_KEYS = new Set(["text"]);
const HEADER_ALLOWED_KEYS = new Set(["section", "header", "expectedHeaderSha256", "allowBlockedOverride"]);
const PROPOSAL_PREVIEW_ALLOWED_KEYS = new Set(["section"]);
const PROPOSAL_PROMPT_ALLOWED_KEYS = new Set(["section", "snapshotId"]);
const PROPOSAL_GENERATE_ALLOWED_KEYS = new Set(["section", "snapshotId", "destinationFingerprint"]);
const PROPOSAL_SAVE_ALLOWED_KEYS = new Set([
  "section",
  "snapshotId",
  "rawJson",
  "model",
  "summary",
  "proposedHeader",
  "promoted",
  "merged",
  "dropped",
]);
const PROPOSAL_APPROVE_ALLOWED_KEYS = new Set(["section", "proposalId", "header", "allowBlockedOverride"]);
const PROPOSAL_REJECT_ALLOWED_KEYS = new Set(["section", "proposalId"]);
const PROPOSAL_RECOVER_ALLOWED_KEYS = new Set(["section", "action"]);
const RECOVERY_CONFIG_ALLOWED_KEYS = new Set([
  "expectedConfigVersion",
  "action",
  "operationId",
  "historyKey",
  "config",
]);

function extractExpectedConfigVersion(
  body: Record<string, unknown>,
  requestId = "",
): { ok: true; value: string | null } | { ok: false; response: Response } {
  if (!("expectedConfigVersion" in body) || body.expectedConfigVersion === undefined) {
    return {
      ok: false,
      response: apiError(
        400,
        "invalid_argument",
        "expectedConfigVersion を指定してください（新規作成時は null、既存設定は status の configVersion）。",
        requestId,
      ),
    };
  }
  const v = body.expectedConfigVersion;
  if (v !== null && (typeof v !== "string" || v.length === 0)) {
    return {
      ok: false,
      response: apiError(
        400,
        "invalid_argument",
        "expectedConfigVersion は非空文字列または null である必要があります。",
        requestId,
      ),
    };
  }
  return { ok: true, value: v };
}

function rejectUnknownBodyKeys(
  body: Record<string, unknown>,
  allowed: Set<string>,
  requestId = "",
): Response | null {
  for (const key of Object.keys(body)) {
    if (!allowed.has(key)) {
      if (key === "extraBlockPatterns") {
        return apiError(
          400,
          "unsupported_custom_regex",
          "カスタム正規表現（extraBlockPatterns）は設定schema v2では利用できません。リテラル語句（extraBlockLiterals）のみ設定できます。",
          requestId,
        );
      }
      return apiError(
        400,
        "unknown_field",
        `未知のフィールド "${key}" はこの操作では許可されていません。`,
        requestId,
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
  const requestId = reqIdOf(ctx);
  const gate = await resolveOwnerForHandler(request, ctx, { requireCsrf: true });
  if (!gate.ok) return gate.response;
  const auth = gate.auth;
  const verCheck = extractExpectedConfigVersion(body, requestId);
  if (!verCheck.ok) return verCheck.response;
  const expectedVersion = verCheck.value;

  const snap = ctx.snapshot;
  if (snap.state === "invalid") {
    return apiError(
      503,
      "config_invalid",
      "設定に問題があるため変更できません。オーナートークンで診断を確認してください。",
      requestId,
    );
  }
  if (snap.state === "v1" || snap.state === "legacy") {
    return apiError(
      409,
      "migration_required",
      "旧形式の設定（v1 / legacy）は移行が完了するまで変更できません。読み取りは引き続き可能です。",
      requestId,
    );
  }
  if (snap.version !== expectedVersion) {
    return apiError(
      409,
      "config_conflict",
      "別の画面またはCLIで設定が変わりました。古い内容は保存していません。最新の状態を読み直してからもう一度お試しください。",
      requestId,
      { currentConfigVersion: snap.version },
    );
  }

  const system = structuredClone(snap.systemV2 ?? emptySystemConfigV2());
  const error = fn(system);
  if (error) {
    if (typeof error === "string") {
      return apiError(400, "invalid_argument", error, requestId);
    }
    return apiError(
      error.status ?? 400,
      error.code,
      error.message,
      requestId,
      error.reason ? { reason: error.reason } : undefined,
    );
  }

  let validated: SystemConfigV2;
  try {
    validated = validateSystemConfigV2(system, {
      ownerTokenSha256: snap.ownerTokenSha256,
      source: "input",
    });
  } catch (err) {
    const mapped = mapSetupError(err, requestId);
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
      return Response.json(attachCsrf(await buildLiteStatus(ctx, validated, status, nextSnap), auth));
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
    return Response.json(attachCsrf(await buildStatus(ctx, validated, undefined, undefined, undefined, nextSnap), auth));
  } catch (err) {
    const mapped = mapSetupError(err, requestId);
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
  let label: string | undefined;
  if (add.label !== undefined) {
    if (typeof add.label !== "string") {
      return `表示名は 1〜${MAX_AGENT_LABEL_LENGTH} 文字の文字列で指定してください。`;
    }
    const trimmed = add.label.trim();
    if (trimmed.length === 0 || trimmed.length > MAX_AGENT_LABEL_LENGTH || hasDisallowedControlChars(trimmed)) {
      return `表示名は 1〜${MAX_AGENT_LABEL_LENGTH} 文字の制御文字を含まない文字列で指定してください。`;
    }
    label = trimmed;
  }
  system.agents.push({
    id,
    ...(label !== undefined ? { label } : {}),
    authKind,
    tokenEpoch: 0,
    read: [],
    write: [],
  });
  return null;
}

export async function handleSetupAgents(request: Request, ctx: SetupContext): Promise<Response> {
  const requestId = reqIdOf(ctx);
  const gate = await resolveOwnerForHandler(request, ctx, { requireCsrf: true });
  if (!gate.ok) return gate.response;
  const read = await readSetupJsonBody(request, BODY_LIMITS.configAdmin, requestId);
  if (!read.ok) return read.response;
  const body = read.body;
  const unknown = rejectUnknownBodyKeys(body, AGENTS_MUTATION_ALLOWED_KEYS, requestId);
  if (unknown) return unknown;
  return mutate(request, ctx, body, (system) => {
    if (body.remove !== undefined) {
      if (typeof body.remove === "string") {
        const before = system.agents.length;
        system.agents = system.agents.filter((a) => a.id !== body.remove);
        if (system.agents.length === before) return `指定されたAI（${body.remove}）は登録されていません。`;
        if (body.add === undefined) return null;
      } else if (Array.isArray(body.remove) && body.remove.every((x) => typeof x === "string")) {
        const removeSet = new Set(body.remove as string[]);
        system.agents = system.agents.filter((a) => !removeSet.has(a.id));
        if (body.add === undefined) return null;
      } else {
        return "remove は文字列または文字列の配列で指定してください。";
      }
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
  const requestId = reqIdOf(ctx);
  const gate = await resolveOwnerForHandler(request, ctx, { requireCsrf: true });
  if (!gate.ok) return gate.response;
  const read = await readSetupJsonBody(request, BODY_LIMITS.configAdmin, requestId);
  if (!read.ok) return read.response;
  const body = read.body;
  const unknown = rejectUnknownBodyKeys(body, TOKEN_HASH_ALLOWED_KEYS, requestId);
  if (unknown) return unknown;
  return mutate(request, ctx, body, (system) => {
    if (typeof body.agentId !== "string") {
      return "agentId は文字列で指定してください。";
    }
    if (body.replaceExisting !== undefined && typeof body.replaceExisting !== "boolean") {
      return "replaceExisting は真偽値で指定してください。";
    }
    const agent = system.agents.find((a) => a.id === body.agentId);
    if (!agent) return `指定されたAI（${body.agentId}）は登録されていません。`;
    if (typeof body.tokenSha256 !== "string" || !/^[0-9a-f]{64}$/.test(body.tokenSha256)) {
      return "接続キーのハッシュ形式が不正です（SHA-256 の16進数64文字）。";
    }
    if (agent.tokenSha256 && body.replaceExisting !== true) {
      return {
        code: "token_already_exists",
        status: 409,
        message:
          `指定されたAI（${body.agentId}）にはすでに接続キーが登録されています。再発行すると既存の接続が停止します。上書きを確認したうえで replaceExisting: true を指定してください。`,
      };
    }
    agent.tokenSha256 = body.tokenSha256;
    return null;
  });
}

export async function handleSetupRevoke(request: Request, ctx: SetupContext): Promise<Response> {
  const requestId = reqIdOf(ctx);
  const gate = await resolveOwnerForHandler(request, ctx, { requireCsrf: true });
  if (!gate.ok) return gate.response;
  const read = await readSetupJsonBody(request, BODY_LIMITS.configAdmin, requestId);
  if (!read.ok) return read.response;
  const body = read.body;
  const unknown = rejectUnknownBodyKeys(body, REVOKE_ALLOWED_KEYS, requestId);
  if (unknown) return unknown;
  return mutate(request, ctx, body, (system) => {
    if (typeof body.agentId !== "string") {
      return "agentId は文字列で指定してください。";
    }
    const agent = system.agents.find((a) => a.id === body.agentId);
    if (!agent) return `指定されたAI（${body.agentId}）は登録されていません。`;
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
  const requestId = reqIdOf(ctx);
  const gate = await resolveOwnerForHandler(request, ctx, { requireCsrf: true });
  if (!gate.ok) return gate.response;
  const read = await readSetupJsonBody(request, BODY_LIMITS.configAdmin, requestId);
  if (!read.ok) return read.response;
  const body = read.body;
  const unknown = rejectUnknownBodyKeys(body, CONFIG_MUTATION_ALLOWED_KEYS, requestId);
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
        if (typeof patch.id !== "string") {
          return "agents[].id は文字列で指定してください。";
        }
        const agent = system.agents.find((a) => a.id === patch.id);
        if (!agent) return `指定されたAI（${patch.id}）は登録されていません。`;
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
      const nextStatus = (body.onboarding as Record<string, unknown>).status;
      if (nextStatus === "completed" || nextStatus === "skipped") {
        return {
          code: "use_onboarding_api",
          message:
            "セットアップの完了またはスキップは専用エンドポイント（POST /setup/onboarding/complete または POST /setup/onboarding/skip）を使用してください。",
        };
      }
      system.onboarding = body.onboarding as OnboardingConfigV2;
    } else if (body.onboardingCompleted !== undefined) {
      if (typeof body.onboardingCompleted !== "boolean") {
        return "onboardingCompleted は真偽値で指定してください。";
      }
      if (body.onboardingCompleted === true) {
        return {
          code: "use_onboarding_api",
          message:
            "セットアップの完了は確認フロー（POST /setup/onboarding/complete）またはスキップ（POST /setup/onboarding/skip）から実行してください。",
        };
      }
      system.onboarding = { status: "in_progress" };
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
      const thresholdBytes = a.thresholdBytes;
      const maxEntries = a.maxEntries;
      const keepEntries = a.keepEntries;
      if (
        typeof thresholdBytes !== "number" ||
        !Number.isSafeInteger(thresholdBytes) ||
        thresholdBytes < MIN_ARCHIVE_THRESHOLD_BYTES ||
        thresholdBytes > MAX_ARCHIVE_THRESHOLD_BYTES
      ) {
        return `サイズ上限は ${MIN_ARCHIVE_THRESHOLD_BYTES}〜${MAX_ARCHIVE_THRESHOLD_BYTES} の整数で入力してください。`;
      }
      if (
        typeof maxEntries !== "number" ||
        !Number.isSafeInteger(maxEntries) ||
        maxEntries < MIN_ARCHIVE_MAX_ENTRIES ||
        maxEntries > MAX_ARCHIVE_MAX_ENTRIES
      ) {
        return `件数上限は ${MIN_ARCHIVE_MAX_ENTRIES}〜${MAX_ARCHIVE_MAX_ENTRIES} の整数で入力してください。`;
      }
      if (
        typeof keepEntries !== "number" ||
        !Number.isSafeInteger(keepEntries) ||
        keepEntries < MIN_ARCHIVE_KEEP_ENTRIES ||
        keepEntries >= maxEntries
      ) {
        return `手元に残す件数は ${MIN_ARCHIVE_KEEP_ENTRIES} 以上かつ件数上限未満の整数で入力してください。`;
      }
      system.archive = { thresholdBytes, maxEntries, keepEntries };
    }
    if (body.maxEntryChars !== undefined) {
      const n = body.maxEntryChars;
      if (typeof n !== "number" || !Number.isSafeInteger(n) || n < MIN_ENTRY_CHARS || n > MAX_ENTRY_CHARS) {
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
          s.length > MAX_BLOCK_LITERAL_CHARS ||
          hasDisallowedControlChars(s)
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
  const requestId = reqIdOf(ctx);
  const gate = await resolveOwnerForHandler(request, ctx, { requireCsrf: true });
  if (!gate.ok) return gate.response;
  const read = await readSetupJsonBody(request, BODY_LIMITS.blocktest, requestId);
  if (!read.ok) return read.response;
  const body = read.body;
  const unknown = rejectUnknownBodyKeys(body, BLOCKTEST_ALLOWED_KEYS, requestId);
  if (unknown) return unknown;
  if (typeof body.text !== "string") {
    return apiError(400, "invalid_argument", "text（文字列）を指定してください。", requestId);
  }
  // Built-in patterns + literal phrases only. Legacy custom regexes are NOT executed (spec §3.J).
  const blocklist = new Blocklist(ctx.deps.config.extraBlockLiterals ?? []);
  return Response.json({ matched: blocklist.check(body.text) });
}

const HEADER_SHA256_RE = /^[0-9a-f]{64}$/;

export async function handleSetupHeader(request: Request, ctx: SetupContext): Promise<Response> {
  const requestId = reqIdOf(ctx);
  const gate = await resolveOwnerForHandler(request, ctx, { requireCsrf: true });
  if (!gate.ok) return gate.response;
  const read = await readSetupJsonBody(request, BODY_LIMITS.headerProposal, requestId);
  if (!read.ok) return read.response;
  const body = read.body;
  const unknown = rejectUnknownBodyKeys(body, HEADER_ALLOWED_KEYS, requestId);
  if (unknown) return unknown;
  if (typeof body.section !== "string" || typeof body.header !== "string") {
    return apiError(400, "invalid_argument", "section と header（文字列）を指定してください。", requestId);
  }
  if (body.allowBlockedOverride !== undefined && typeof body.allowBlockedOverride !== "boolean") {
    return apiError(400, "invalid_argument", "allowBlockedOverride は真偽値で指定してください。", requestId);
  }
  if (typeof body.expectedHeaderSha256 !== "string" || !HEADER_SHA256_RE.test(body.expectedHeaderSha256)) {
    return apiError(
      400,
      "invalid_argument",
      "expectedHeaderSha256（現在の冒頭のまとめの SHA-256 16進数64文字）を指定してください。",
      requestId,
    );
  }
  try {
    validateSectionName(body.section);
  } catch {
    return apiError(
      400,
      "invalid_argument",
      "メモ欄の名前は英小文字・数字・ハイフンで入力してください。",
      requestId,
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
    const mapped = mapSetupError(err, requestId);
    if (mapped) return mapped;
    throw err;
  }
  let archivedCount: number;
  let operationId: string;
  try {
    const res = await ctx.service.updateSectionHeader(body.section, normalizedHeader, {
      expectedHeaderSha256: body.expectedHeaderSha256,
      allowBlockedOverride: body.allowBlockedOverride === true,
    });
    archivedCount = res.archivedCount;
    operationId = res.operationId;
  } catch (err) {
    const mapped = mapSetupError(err, requestId, { allowBlockedOverrideHint: true });
    if (mapped) return mapped;
    throw err;
  }
  const status = await buildStatus(ctx);
  return Response.json({ ...status, updatedSection: body.section, archivedCount, operationId });
}

// --- Promotion proposals (Stage 8 / E: snapshot-bound manual generate & external AI copy/paste) ---

function parseSectionField(
  body: Record<string, unknown> | null,
  requestId = "",
  opts: { sent?: boolean } = {},
): string | Response {
  const extra = opts.sent !== undefined ? { sent: opts.sent } : undefined;
  if (!body || typeof body.section !== "string") {
    return apiError(400, "invalid_argument", "section（文字列）を指定してください。", requestId, extra);
  }
  try {
    validateSectionName(body.section);
  } catch {
    return apiError(
      400,
      "invalid_argument",
      "メモ欄の名前は英小文字・数字・ハイフンで入力してください。",
      requestId,
      extra,
    );
  }
  return body.section;
}

function rejectIneligibleProposalSection(
  section: string,
  requestId: string,
  opts: { sent?: boolean } = {},
): Response | null {
  if (isInbox(section)) {
    return apiError(
      400,
      "section_not_eligible",
      "一時預かり（inbox）は AI へ配布する固定ヘッダーを持たないため、まとめ案の生成対象外です。",
      requestId,
      opts.sent !== undefined ? { sent: opts.sent } : undefined,
    );
  }
  return null;
}

function parseRequiredSnapshotId(
  body: Record<string, unknown>,
  requestId: string,
  opts: { sent?: boolean } = {},
): string | Response {
  const extra = opts.sent !== undefined ? { sent: opts.sent } : undefined;
  if (typeof body.snapshotId !== "string" || !isValidSnapshotId(body.snapshotId)) {
    return apiError(
      400,
      "invalid_argument",
      "有効な snapshotId を指定してください（先にプレビューを実行して対象を固定してください）。",
      requestId,
      extra,
    );
  }
  return body.snapshotId;
}

function classifySectionScope(
  system: SystemConfig | SystemConfigV2,
  section: string,
): {
  sectionKind: "normal" | "agent" | "inbox";
  sectionScope: "shared" | "restricted" | "agent" | "inbox";
  readableAgents: string[];
} {
  if (isInbox(section)) {
    return { sectionKind: "inbox", sectionScope: "inbox", readableAgents: [] };
  }
  const ownerAgent = agentSectionOwner(section);
  const readableAgents = system.agents
    .filter((a) => canRead({ id: a.id, role: "agent" }, a, section))
    .map((a) => a.id);
  if (ownerAgent !== null) {
    return { sectionKind: "agent", sectionScope: "agent", readableAgents };
  }
  const allAgentsCanRead =
    system.agents.length > 0 && readableAgents.length === system.agents.length;
  return {
    sectionKind: "normal",
    sectionScope: allAgentsCanRead ? "shared" : "restricted",
    readableAgents,
  };
}

export async function handleSetupProposalPreview(
  request: Request,
  ctx: SetupContext,
): Promise<Response> {
  const requestId = reqIdOf(ctx);
  const gate = await resolveOwnerForHandler(request, ctx, { requireCsrf: true });
  if (!gate.ok) return gate.response;
  const read = await readSetupJsonBody(request, BODY_LIMITS.configAdmin, requestId);
  if (!read.ok) return read.response;
  const unknown = rejectUnknownBodyKeys(read.body, PROPOSAL_PREVIEW_ALLOWED_KEYS, requestId);
  if (unknown) return unknown;
  const section = parseSectionField(read.body, requestId);
  if (section instanceof Response) return section;
  const ineligible = rejectIneligibleProposalSection(section, requestId);
  if (ineligible) return ineligible;

  let formatVersion: FormatVersion;
  let header: string;
  let entries: Entry[];
  try {
    const file = await ctx.service.sectionFile(section);
    formatVersion = file.formatVersion;
    header = file.header;
    entries = file.entries;
  } catch (err) {
    const mapped = mapSetupError(err, requestId);
    if (mapped) return mapped;
    throw err;
  }
  if (formatVersion !== 2) {
    return mapSetupError(new MigrationRequiredError(section, sectionKey(section)), requestId) as Response;
  }
  if (entries.length === 0) {
    return apiError(400, "invalid_argument", "このメモ欄にはまだ追記された記録がありません。", requestId);
  }
  if (!entries.every((e) => isValidEntryId(e.id))) {
    return mapSetupError(new MigrationRequiredError(section, sectionKey(section)), requestId) as Response;
  }

  const nowMs = ctx.now ? ctx.now() : Date.now();
  const [snapshot, system, llmBinding] = await Promise.all([
    createProposalSnapshot({ section, header, entries, now: new Date(nowMs) }),
    ctx.provider.getSystem(),
    ctx.resolvePromotionLlm(),
  ]);
  await ctx.snapshots.save(snapshot);

  const prompt = buildPromotionPrompt(section, snapshot.baseHeader, entries, {
    snapshotId: snapshot.id,
  });
  const promptBytes = byteLength(prompt);
  const inputTooLarge = promptBytes > MAX_PROPOSAL_INPUT_BYTES;
  const scopeInfo = classifySectionScope(system, section);
  const res = llmBinding.resolution;
  const destination =
    res.status === "ready"
      ? {
          status: "ready" as const,
          provider: res.provider,
          model: res.model,
          baseUrl: res.baseUrl,
          fingerprint: res.fingerprint,
        }
      : res.status === "ambiguous_provider"
        ? {
            status: "ambiguous_provider" as const,
            configuredProviders: res.configuredProviders,
            error: "ambiguous_provider" as const,
            message: res.message,
          }
        : res.status === "invalid_config"
          ? {
              status: "invalid_config" as const,
              error: res.code,
              message: res.message,
            }
          : {
              status: "unconfigured" as const,
            };

  return Response.json({
    section,
    ...scopeInfo,
    snapshotId: snapshot.id,
    createdAt: snapshot.createdAt,
    expiresAt: snapshot.expiresAt,
    headerBytes: snapshot.headerBytes,
    entryCount: snapshot.entryCount,
    entriesBytes: snapshot.entriesBytes,
    promptBytes,
    maxInputBytes: MAX_PROPOSAL_INPUT_BYTES,
    inputTooLarge,
    isPlaintext: true,
    usesApiKey: res.status === "ready",
    externalAiSent: false,
    destination,
    provider: res.status === "ready" ? res.provider : null,
    model: res.status === "ready" ? res.model : null,
    baseUrl: res.status === "ready" ? res.baseUrl : null,
    destinationFingerprint: res.status === "ready" ? res.fingerprint : null,
  });
}

export async function handleSetupProposalPrompt(
  request: Request,
  ctx: SetupContext,
): Promise<Response> {
  const requestId = reqIdOf(ctx);
  const gate = await resolveOwnerForHandler(request, ctx, { requireCsrf: true });
  if (!gate.ok) return gate.response;
  const read = await readSetupJsonBody(request, BODY_LIMITS.configAdmin, requestId);
  if (!read.ok) return read.response;
  const unknown = rejectUnknownBodyKeys(read.body, PROPOSAL_PROMPT_ALLOWED_KEYS, requestId);
  if (unknown) return unknown;
  const section = parseSectionField(read.body, requestId);
  if (section instanceof Response) return section;
  const ineligible = rejectIneligibleProposalSection(section, requestId);
  if (ineligible) return ineligible;
  const snapshotId = parseRequiredSnapshotId(read.body, requestId);
  if (snapshotId instanceof Response) return snapshotId;

  const snapshot = await ctx.snapshots.get(section);
  if (!snapshot || snapshot.id !== snapshotId) {
    return mapSetupError(new ProposalSnapshotError("snapshot_mismatch"), requestId) as Response;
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
    const mapped = mapSetupError(err, requestId);
    if (mapped) return mapped;
    throw err;
  }
  if (formatVersion !== 2) {
    return mapSetupError(new MigrationRequiredError(section, sectionKey(section)), requestId) as Response;
  }

  let snapshotEntries: Entry[];
  try {
    snapshotEntries = await resolveSnapshotEntries({
      snapshot,
      currentHeader: header,
      currentEntries: entries,
      nowMs: ctx.now ? ctx.now() : Date.now(),
    });
  } catch (err) {
    const mapped = mapSetupError(err, requestId);
    if (mapped) return mapped;
    throw err;
  }

  return Response.json({
    section,
    snapshotId: snapshot.id,
    expiresAt: snapshot.expiresAt,
    entryCount: snapshot.entryCount,
    headerBytes: snapshot.headerBytes,
    entriesBytes: snapshot.entriesBytes,
    isPlaintext: true,
    prompt: buildPromotionPrompt(section, snapshot.baseHeader, snapshotEntries, {
      snapshotId: snapshot.id,
    }),
  });
}

export async function handleSetupProposalGenerate(
  request: Request,
  ctx: SetupContext,
): Promise<Response> {
  const requestId = reqIdOf(ctx);
  const startedAt = Date.now();
  const gate = await resolveOwnerForHandler(request, ctx, { requireCsrf: true });
  if (!gate.ok) return gate.response;
  const read = await readSetupJsonBody(request, BODY_LIMITS.configAdmin, requestId);
  if (!read.ok) return read.response;
  const unknown = rejectUnknownBodyKeys(read.body, PROPOSAL_GENERATE_ALLOWED_KEYS, requestId);
  if (unknown) return unknown;
  const section = parseSectionField(read.body, requestId, { sent: false });
  if (section instanceof Response) return section;
  const ineligible = rejectIneligibleProposalSection(section, requestId, { sent: false });
  if (ineligible) return ineligible;
  const snapshotId = parseRequiredSnapshotId(read.body, requestId, { sent: false });
  if (snapshotId instanceof Response) return snapshotId;
  const requestedFingerprint =
    typeof read.body.destinationFingerprint === "string" ? read.body.destinationFingerprint.trim() : "";
  if (!/^[0-9a-f]{64}$/.test(requestedFingerprint)) {
    return apiError(
      400,
      "invalid_argument",
      "destinationFingerprint（プレビューで確認した送信先フィンガープリント）を指定してください。",
      requestId,
      { sent: false },
    );
  }

  // Always resolve destination fresh on every generate call (spec §3.E).
  const llmBinding = await ctx.resolvePromotionLlm();
  if (llmBinding.resolution.status !== "ready" || !llmBinding.client) {
    const err = destinationResolutionToError(
      llmBinding.resolution as Exclude<PromotionDestinationResolution, { status: "ready" }>,
    );
    return mapSetupError(err, requestId) as Response;
  }
  const dest = llmBinding.resolution;
  if (dest.fingerprint !== requestedFingerprint) {
    return mapSetupError(
      new PromotionLlmError(
        "destination_changed",
        409,
        false,
        "プレビュー後に送信先設定（provider / model / base URL）が変更されたため送信を中止しました。再度プレビューで確認してから実行してください。",
      ),
      requestId,
    ) as Response;
  }

  const snapshot = await ctx.snapshots.get(section);
  if (!snapshot || snapshot.id !== snapshotId) {
    return mapSetupError(new ProposalSnapshotError("snapshot_mismatch"), requestId, {
      sent: false,
    }) as Response;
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
    const mapped = mapSetupError(err, requestId, { sent: false });
    if (mapped) return mapped;
    throw err;
  }
  if (formatVersion !== 2) {
    return mapSetupError(new MigrationRequiredError(section, sectionKey(section)), requestId, {
      sent: false,
    }) as Response;
  }

  const nowMs = ctx.now ? ctx.now() : Date.now();
  let snapshotEntries: Entry[];
  try {
    snapshotEntries = await resolveSnapshotEntries({
      snapshot,
      currentHeader: header,
      currentEntries: entries,
      nowMs,
    });
  } catch (err) {
    const mapped = mapSetupError(err, requestId, { sent: false });
    if (mapped) return mapped;
    throw err;
  }

  const prompt = buildPromotionPrompt(section, snapshot.baseHeader, snapshotEntries, {
    snapshotId: snapshot.id,
  });
  const inputBytes = byteLength(prompt);
  if (inputBytes > MAX_PROPOSAL_INPUT_BYTES) {
    return mapSetupError(
      new PromotionLlmError(
        "input_too_large",
        400,
        false,
        "送信対象のサイズが上限（128KiB）を超えているため外部AIへ送信しませんでした。対象を絞るか、外部AI用依頼文コピーをご利用ください。",
      ),
      requestId,
    ) as Response;
  }

  let draft;
  try {
    draft = await llmBinding.client.generateFromPrompt({
      section,
      prompt,
      snapshotId: snapshot.id,
    });
    draft = { ...draft, proposedHeader: validateProposedHeader(draft.proposedHeader) };
  } catch (err) {
    const llmErr =
      err instanceof PromotionLlmError
        ? err
        : new PromotionLlmError(
            "invalid_response",
            502,
            true,
            "外部AIが返したまとめ案の内容が不正です。自動再試行は行っていません。",
          );
    emitLog(ctx.logger, {
      level: "warn",
      event: "proposal_generate_failed",
      requestId,
      routeKind: "setup_proposal_generate",
      method: request.method,
      status: llmErr.httpStatus,
      errorCode: llmErr.code,
      durationMs: Date.now() - startedAt,
      actor: "owner",
      section,
      provider: dest.provider,
      model: dest.model,
      inputBytes,
      sent: llmErr.sent,
    });
    return mapSetupError(llmErr, requestId) as Response;
  }

  const blockedLabel = ctx.service.checkBlocklist(draft.proposedHeader);
  if (blockedLabel !== null) {
    return mapSetupError(new BlockedError(blockedLabel), requestId, { sent: true }) as Response;
  }

  const proposal: PromotionProposal = {
    schemaVersion: 2,
    status: "pending",
    id: crypto.randomUUID(),
    section,
    snapshotId: snapshot.id,
    generationMethod: "manual_generate",
    destination: {
      provider: dest.provider,
      model: dest.model,
      baseUrl: dest.baseUrl,
    },
    createdAt: new Date(ctx.now ? ctx.now() : Date.now()).toISOString(),
    ...draft,
    baseHeader: snapshot.baseHeader,
    baseHeaderSha256: snapshot.baseHeaderSha256,
    sourceEntryCount: snapshot.entryCount,
    sourceEntryIds: [...snapshot.sourceEntryIds],
  };

  let savedProposal: PromotionProposal;
  try {
    // External LLM call ran outside the DO; final persistence runs inside the section DO
    // so snapshot ID, header hash, and covered entries are re-verified and serialized with approvals/rejects.
    savedProposal = await ctx.appends.saveProposal(section, proposal, {
      expectedHeaderSha256: snapshot.baseHeaderSha256,
      expectedSnapshotId: snapshot.id,
      nowMs: ctx.now ? ctx.now() : Date.now(),
    });
  } catch (err) {
    const mapped = mapSetupError(err, requestId, { sent: true });
    if (mapped) return mapped;
    throw err;
  }

  emitLog(ctx.logger, {
    level: "info",
    event: "proposal_generate_succeeded",
    requestId,
    routeKind: "setup_proposal_generate",
    method: request.method,
    status: 200,
    durationMs: Date.now() - startedAt,
    actor: "owner",
    section,
    provider: dest.provider,
    model: dest.model,
    inputBytes,
    sent: true,
  });

  const status = await buildStatus(ctx);
  return Response.json({ ...status, proposal: savedProposal });
}

export async function handleSetupProposalSave(
  request: Request,
  ctx: SetupContext,
): Promise<Response> {
  const requestId = reqIdOf(ctx);
  const gate = await resolveOwnerForHandler(request, ctx, { requireCsrf: true });
  if (!gate.ok) return gate.response;
  const read = await readSetupJsonBody(request, BODY_LIMITS.headerProposal, requestId);
  if (!read.ok) return read.response;
  const body = read.body;
  const unknown = rejectUnknownBodyKeys(body, PROPOSAL_SAVE_ALLOWED_KEYS, requestId);
  if (unknown) return unknown;
  const section = parseSectionField(body, requestId);
  if (section instanceof Response) return section;
  const ineligible = rejectIneligibleProposalSection(section, requestId);
  if (ineligible) return ineligible;
  const snapshotId = parseRequiredSnapshotId(body, requestId);
  if (snapshotId instanceof Response) return snapshotId;

  const snapshot = await ctx.snapshots.get(section);
  if (!snapshot || snapshot.id !== snapshotId) {
    return mapSetupError(new ProposalSnapshotError("snapshot_mismatch"), requestId) as Response;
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
    const mapped = mapSetupError(err, requestId);
    if (mapped) return mapped;
    throw err;
  }
  if (formatVersion !== 2) {
    return mapSetupError(new MigrationRequiredError(section, sectionKey(section)), requestId) as Response;
  }

  const nowMs = ctx.now ? ctx.now() : Date.now();
  try {
    await resolveSnapshotEntries({
      snapshot,
      currentHeader: header,
      currentEntries: entries,
      nowMs,
    });
  } catch (err) {
    const mapped = mapSetupError(err, requestId);
    if (mapped) return mapped;
    throw err;
  }

  if (body.model !== undefined && typeof body.model !== "string") {
    return apiError(400, "invalid_argument", "model は文字列で指定してください。", requestId);
  }
  if (body.rawJson !== undefined && typeof body.rawJson !== "string") {
    return apiError(400, "invalid_argument", "rawJson は文字列で指定してください。", requestId);
  }
  const model =
    typeof body.model === "string" && body.model.trim()
      ? body.model.trim()
      : typeof body.rawJson === "string"
        ? "external-ai"
        : "manual";
  let draft;
  try {
    draft =
      typeof body.rawJson === "string"
        ? parseProposalOutput(body.rawJson, model)
        : validateProposalDraftObject(body, model);
  } catch (err) {
    const mapped = mapSetupError(err, requestId);
    if (mapped) return mapped;
    return apiError(400, "invalid_argument", "まとめ案の形式が不正です。", requestId);
  }
  const blockedLabel = ctx.service.checkBlocklist(draft.proposedHeader);
  if (blockedLabel !== null) {
    return mapSetupError(new BlockedError(blockedLabel), requestId) as Response;
  }
  const proposal: PromotionProposal = {
    schemaVersion: 2,
    status: "pending",
    id: crypto.randomUUID(),
    section,
    snapshotId: snapshot.id,
    generationMethod: "paste",
    createdAt: new Date(nowMs).toISOString(),
    ...draft,
    baseHeader: snapshot.baseHeader,
    baseHeaderSha256: snapshot.baseHeaderSha256,
    sourceEntryCount: snapshot.entryCount,
    sourceEntryIds: [...snapshot.sourceEntryIds],
  };
  let savedProposal: PromotionProposal;
  try {
    savedProposal = await ctx.appends.saveProposal(section, proposal, {
      expectedHeaderSha256: snapshot.baseHeaderSha256,
      expectedSnapshotId: snapshot.id,
      nowMs,
    });
  } catch (err) {
    const mapped = mapSetupError(err, requestId);
    if (mapped) return mapped;
    throw err;
  }
  const status = await buildStatus(ctx);
  return Response.json({ ...status, proposal: savedProposal });
}

export async function handleSetupProposalRecover(
  request: Request,
  ctx: SetupContext,
): Promise<Response> {
  const requestId = reqIdOf(ctx);
  const gate = await resolveOwnerForHandler(request, ctx, { requireCsrf: true });
  if (!gate.ok) return gate.response;
  const read = await readSetupJsonBody(request, BODY_LIMITS.configAdmin, requestId);
  if (!read.ok) return read.response;
  const body = read.body;
  const unknown = rejectUnknownBodyKeys(body, PROPOSAL_RECOVER_ALLOWED_KEYS, requestId);
  if (unknown) return unknown;
  const section = parseSectionField(body, requestId);
  if (section instanceof Response) return section;
  if (body.action !== "quarantine" && body.action !== "delete") {
    return apiError(
      400,
      "invalid_argument",
      'action は "quarantine"（退避）または "delete"（削除）を指定してください。',
      requestId,
    );
  }
  let res;
  try {
    res = await ctx.appends.recoverProposal(section, body.action as ProposalRecoveryAction);
  } catch (err) {
    const mapped = mapSetupError(err, requestId);
    if (mapped) return mapped;
    throw err;
  }
  const status = await buildStatus(ctx);
  return Response.json({
    ...status,
    recoveredSection: section,
    action: res.action,
    ...(res.quarantineKey ? { quarantineKey: res.quarantineKey } : {}),
    ...(res.operationId ? { operationId: res.operationId } : {}),
  });
}

export async function handleSetupProposalApprove(
  request: Request,
  ctx: SetupContext,
): Promise<Response> {
  const requestId = reqIdOf(ctx);
  const gate = await resolveOwnerForHandler(request, ctx, { requireCsrf: true });
  if (!gate.ok) return gate.response;
  const read = await readSetupJsonBody(request, BODY_LIMITS.headerProposal, requestId);
  if (!read.ok) return read.response;
  const body = read.body;
  const unknown = rejectUnknownBodyKeys(body, PROPOSAL_APPROVE_ALLOWED_KEYS, requestId);
  if (unknown) return unknown;
  const section = parseSectionField(body, requestId);
  if (section instanceof Response) return section;
  if (body.allowBlockedOverride !== undefined && typeof body.allowBlockedOverride !== "boolean") {
    return apiError(400, "invalid_argument", "allowBlockedOverride は真偽値で指定してください。", requestId);
  }
  if (body.header !== undefined && typeof body.header !== "string") {
    return apiError(400, "invalid_argument", "header は文字列で指定してください。", requestId);
  }
  const proposalId = typeof body.proposalId === "string" ? body.proposalId.trim() : "";
  if (!proposalId) {
    return apiError(400, "invalid_argument", "proposalId を指定してください。", requestId);
  }
  const finalHeaderOpt = typeof body.header === "string" ? body.header : undefined;
  let validatedHeaderOpt: string | undefined;
  if (finalHeaderOpt !== undefined) {
    try {
      validatedHeaderOpt = validateProposedHeader(finalHeaderOpt);
    } catch (err) {
      const mapped = mapSetupError(err, requestId);
      if (mapped) return mapped;
      return apiError(400, "invalid_argument", "header が不正です。", requestId);
    }
  }

  // Blocklist check on the header being approved (edited header or stored proposal header).
  // Owner can explicitly override per request with `allowBlockedOverride: true` after reviewing
  // the matched label (spec §3.J, §6.1).
  if (body.allowBlockedOverride !== true) {
    let headerToCheck = validatedHeaderOpt;
    if (headerToCheck === undefined) {
      const existingProposal = await ctx.proposals.get(section);
      if (existingProposal && existingProposal.id === proposalId) {
        headerToCheck = existingProposal.proposedHeader;
      }
    }
    if (headerToCheck !== undefined) {
      const matched = ctx.service.checkBlocklist(headerToCheck);
      if (matched !== null) {
        return mapSetupError(new BlockedError(matched), requestId, {
          allowBlockedOverrideHint: true,
        }) as Response;
      }
    }
  }

  let res;
  try {
    res = await ctx.appends.approveProposal(section, proposalId, validatedHeaderOpt);
  } catch (err) {
    const mapped = mapSetupError(err, requestId);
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
  const requestId = reqIdOf(ctx);
  const gate = await resolveOwnerForHandler(request, ctx, { requireCsrf: true });
  if (!gate.ok) return gate.response;
  const read = await readSetupJsonBody(request, BODY_LIMITS.configAdmin, requestId);
  if (!read.ok) return read.response;
  const body = read.body;
  const unknown = rejectUnknownBodyKeys(body, PROPOSAL_REJECT_ALLOWED_KEYS, requestId);
  if (unknown) return unknown;
  const section = parseSectionField(body, requestId);
  if (section instanceof Response) return section;
  if (body.proposalId !== undefined && typeof body.proposalId !== "string") {
    return apiError(400, "invalid_argument", "proposalId は文字列で指定してください。", requestId);
  }
  const proposalId =
    typeof body.proposalId === "string" && body.proposalId.trim() ? body.proposalId.trim() : undefined;
  let res;
  try {
    res = await ctx.appends.rejectProposal(section, proposalId);
  } catch (err) {
    const mapped = mapSetupError(err, requestId);
    if (mapped) return mapped;
    throw err;
  }
  const status = await buildStatus(ctx);
  return Response.json({ ...status, rejectedSection: section, proposalId: res.proposalId });
}

export async function handleSetupExport(request: Request, ctx: SetupContext): Promise<Response> {
  const gate = await resolveOwnerForHandler(request, ctx);
  if (!gate.ok) return gate.response;
  const files = await ctx.service.exportAll();
  return Response.json(
    { exportedAt: new Date().toISOString(), files },
    { headers: { "content-disposition": 'attachment; filename="ctxbase-export.json"' } },
  );
}

// --- Onboarding round-trip verification (spec §3.G) -------------------------

async function buildOnboardingStatePayload(
  ctx: SetupContext,
  overrideSystem?: SystemConfig | SystemConfigV2,
): Promise<Record<string, unknown>> {
  const nowMs = ctx.now ? ctx.now() : Date.now();
  const nowDate = new Date(nowMs);
  const nowIso = nowDate.toISOString();

  const [system, status, loadedChallenge] = await Promise.all([
    overrideSystem ? Promise.resolve(overrideSystem) : ctx.provider.getSystem(),
    ctx.provider.status.loadStatus(),
    ctx.onboarding.load(),
  ]);

  let challenge: OnboardingChallengeState | null = loadedChallenge;
  let fallbackCandidates: OnboardingFallbackCandidate[] = [];
  let writeEntry: { id: string; at: string; via: string; body: string } | null = null;
  let sectionFormatError: string | null = null;

  if (challenge) {
    let entries: Entry[] = [];
    try {
      const file = await ctx.service.sectionFile(challenge.targetSection);
      entries = file.entries;
    } catch (err) {
      if (err instanceof DataFormatError) {
        sectionFormatError = err.message;
      }
    }

    const expiredNow = isChallengeExpired(challenge, nowMs);
    if (!challenge.writeConfirmedAt && !expiredNow && entries.length > 0) {
      const evaluated = await evaluateWriteCandidateEntries({ challenge, entries, nowMs });
      if (evaluated.matchedEntry && evaluated.matchedEntry.id) {
        const matched = evaluated.matchedEntry;
        const inboxTarget = isInbox(challenge.targetSection);
        const updated = await ctx.onboarding.update((cur) => {
          if (!cur || cur.challengeId !== challenge!.challengeId) return null;
          if (cur.writeConfirmedAt) return cur;
          return {
            ...cur,
            writeConfirmedAt: nowIso,
            writeEntryId: matched.id,
            writeMethod: "code_match",
            ...(inboxTarget
              ? {
                  readbackConfirmedAt: nowIso,
                  readbackMethod: "not_required_inbox",
                }
              : {}),
          };
        });
        if (updated) challenge = updated;
        if (inboxTarget) {
          await ctx.provider.status.markAgentVerified(challenge.senderAgentId, challenge.challengeId, nowDate);
        }
      } else {
        fallbackCandidates = evaluated.fallbackCandidates;
      }
    }

    if (challenge.writeEntryId) {
      const found = entries.find((e) => e.id === challenge!.writeEntryId);
      if (found && found.id) {
        writeEntry = {
          id: found.id,
          at: found.at,
          via: found.via,
          body: found.body.slice(0, BODY_PREVIEW_CHARS),
        };
      }
    }
  }

  const latestStatus = await ctx.provider.status.loadStatus();
  const agents = buildAgentsSummary(system, latestStatus);
  const allAgentsUnconnected =
    agents.length === 0 || agents.every((a) => a.connectionState === "not_connected");

  if (!challenge) {
    return {
      onboarding: statusOnboarding(system),
      onboardingCompleted: isOnboardingCompleted(system),
      onboardingDismissed: isOnboardingDismissed(system),
      allAgentsUnconnected,
      challenge: null,
      agents,
    };
  }

  const readbackInfo = resolveReadbackMode({
    targetSection: challenge.targetSection,
    senderAgentId: challenge.senderAgentId,
    agents: system.agents,
  });

  const writeConfirmed = Boolean(challenge.writeConfirmedAt);
  const readbackConfirmed =
    readbackInfo.mode === "not_required_inbox"
      ? writeConfirmed
      : Boolean(challenge.readbackConfirmedAt);
  const fullyVerifiedByServer =
    writeConfirmed && (readbackInfo.mode === "not_required_inbox" || readbackConfirmed);
  const expired = isChallengeExpired(challenge, nowMs) && !fullyVerifiedByServer;
  const awaitingSingleAgentManualConfirm =
    writeConfirmed && !readbackConfirmed && readbackInfo.mode === "single_agent_manual" && !expired;
  const readyToComplete = fullyVerifiedByServer;

  return {
    onboarding: statusOnboarding(system),
    onboardingCompleted: isOnboardingCompleted(system),
    onboardingDismissed: isOnboardingDismissed(system),
    allAgentsUnconnected,
    agents,
    challenge: {
      challengeId: challenge.challengeId,
      senderAgentId: challenge.senderAgentId,
      targetSection: challenge.targetSection,
      createdAt: challenge.createdAt,
      expiresAt: challenge.expiresAt,
      expired,
      writeConfirmed,
      writeConfirmedAt: challenge.writeConfirmedAt ?? null,
      writeEntryId: challenge.writeEntryId ?? null,
      writeMethod: challenge.writeMethod ?? null,
      writeEntry,
      fallbackCandidates: writeConfirmed || expired ? [] : fallbackCandidates,
      readbackMode: readbackInfo.mode,
      receiverAgentIds: readbackInfo.receiverAgentIds,
      readbackConfirmed,
      readbackConfirmedAt: challenge.readbackConfirmedAt ?? (readbackInfo.mode === "not_required_inbox" && writeConfirmed ? challenge.writeConfirmedAt ?? null : null),
      readbackAgentId: challenge.readbackAgentId ?? null,
      readbackMethod:
        challenge.readbackMethod ??
        (readbackInfo.mode === "not_required_inbox" && writeConfirmed ? "not_required_inbox" : null),
      awaitingSingleAgentManualConfirm,
      readyToComplete,
      ...(sectionFormatError ? { sectionFormatError } : {}),
    },
  };
}

export async function handleSetupOnboardingGet(
  request: Request,
  ctx: SetupContext,
): Promise<Response> {
  const gate = await resolveOwnerForHandler(request, ctx);
  if (!gate.ok) return gate.response;
  const payload = await buildOnboardingStatePayload(ctx);
  return Response.json(attachCsrf(payload, gate.auth));
}

export async function handleSetupOnboardingChallenge(
  request: Request,
  ctx: SetupContext,
): Promise<Response> {
  const requestId = reqIdOf(ctx);
  const gate = await resolveOwnerForHandler(request, ctx, { requireCsrf: true });
  if (!gate.ok) return gate.response;
  const read = await readSetupJsonBody(request, BODY_LIMITS.configAdmin, requestId);
  if (!read.ok) return read.response;
  const body = read.body;
  const unknown = rejectUnknownBodyKeys(body, ONBOARDING_CHALLENGE_ALLOWED_KEYS, requestId);
  if (unknown) return unknown;

  if (typeof body.senderAgentId !== "string" || !isValidAgentId(body.senderAgentId)) {
    return apiError(400, "invalid_argument", "送信元のAI（senderAgentId）を選択してください。", requestId);
  }
  if (typeof body.targetSection !== "string") {
    return apiError(400, "invalid_argument", "書き込み先のメモ欄（targetSection）を指定してください。", requestId);
  }
  try {
    validateSectionName(body.targetSection);
  } catch {
    return apiError(400, "invalid_argument", "メモ欄の名前が不正です。", requestId);
  }
  if (body.templateText !== undefined && typeof body.templateText !== "string") {
    return apiError(400, "invalid_argument", "templateText は文字列で指定してください。", requestId);
  }
  if (typeof body.templateText === "string" && body.templateText.length > 2000) {
    return apiError(400, "invalid_argument", "確認文の本文は2000文字以内で指定してください。", requestId);
  }

  const system = await ctx.provider.getSystem();
  const sender = system.agents.find((a) => a.id === body.senderAgentId);
  if (!sender) {
    return apiError(404, "not_found", `指定されたAI（${body.senderAgentId}）は登録されていません。`, requestId);
  }
  if (!canWrite({ id: sender.id, role: "agent" }, sender, body.targetSection)) {
    return apiError(
      403,
      "permission_denied",
      `${sender.label ?? sender.id} には対象欄への書き込み権限がありません。共有の範囲を見直してください。`,
      requestId,
    );
  }

  const nowMs = ctx.now ? ctx.now() : Date.now();
  const created = await createOnboardingChallenge({
    senderAgentId: sender.id,
    targetSection: body.targetSection,
    templateText: typeof body.templateText === "string" ? body.templateText : undefined,
    now: new Date(nowMs),
  });
  await ctx.onboarding.save(created.state);

  const readbackInfo = resolveReadbackMode({
    targetSection: created.state.targetSection,
    senderAgentId: created.state.senderAgentId,
    agents: system.agents,
  });

  return Response.json(
    attachCsrf(
      {
        challengeId: created.state.challengeId,
        senderAgentId: created.state.senderAgentId,
        targetSection: created.state.targetSection,
        verificationCode: created.verificationCode,
        verificationTag: created.verificationTag,
        promptText: created.promptText,
        createdAt: created.state.createdAt,
        expiresAt: created.state.expiresAt,
        readbackMode: readbackInfo.mode,
        receiverAgentIds: readbackInfo.receiverAgentIds,
      },
      gate.auth,
    ),
  );
}

export async function handleSetupOnboardingConfirmWrite(
  request: Request,
  ctx: SetupContext,
): Promise<Response> {
  const requestId = reqIdOf(ctx);
  const gate = await resolveOwnerForHandler(request, ctx, { requireCsrf: true });
  if (!gate.ok) return gate.response;
  const read = await readSetupJsonBody(request, BODY_LIMITS.configAdmin, requestId);
  if (!read.ok) return read.response;
  const body = read.body;
  const unknown = rejectUnknownBodyKeys(body, ONBOARDING_CONFIRM_WRITE_ALLOWED_KEYS, requestId);
  if (unknown) return unknown;

  if (typeof body.challengeId !== "string" || !body.challengeId) {
    return apiError(400, "invalid_argument", "challengeId を指定してください。", requestId);
  }
  if (typeof body.entryId !== "string" || !isValidEntryId(body.entryId)) {
    return apiError(400, "invalid_argument", "確定する記録の entryId を指定してください。", requestId);
  }

  const current = await ctx.onboarding.load();
  if (!current || current.challengeId !== body.challengeId) {
    return apiError(
      409,
      "challenge_mismatch",
      "対象の確認セッションが見つからないか、新しい確認文に置き換わっています。",
      requestId,
    );
  }

  let entries: Entry[];
  try {
    const file = await ctx.service.sectionFile(current.targetSection);
    entries = file.entries;
  } catch (err) {
    const mapped = mapSetupError(err, requestId);
    if (mapped) return mapped;
    throw err;
  }

  const nowMs = ctx.now ? ctx.now() : Date.now();
  const nowDate = new Date(nowMs);
  const nowIso = nowDate.toISOString();
  let matchedEntry: Entry;
  try {
    matchedEntry = validateFallbackEntry({
      challenge: current,
      entries,
      entryId: body.entryId,
      nowMs,
    });
  } catch (err) {
    const mapped = mapSetupError(err, requestId);
    if (mapped) return mapped;
    throw err;
  }

  const inboxTarget = isInbox(current.targetSection);
  await ctx.onboarding.update((cur) => {
    if (!cur || cur.challengeId !== current.challengeId) return null;
    return {
      ...cur,
      writeConfirmedAt: cur.writeConfirmedAt ?? nowIso,
      writeEntryId: matchedEntry.id,
      writeMethod: cur.writeMethod ?? "visual_fallback",
      ...(inboxTarget
        ? {
            readbackConfirmedAt: cur.readbackConfirmedAt ?? nowIso,
            readbackMethod: "not_required_inbox",
          }
        : {}),
    };
  });

  if (inboxTarget) {
    await ctx.provider.status.markAgentVerified(current.senderAgentId, current.challengeId, nowDate);
  }

  const payload = await buildOnboardingStatePayload(ctx);
  return Response.json(attachCsrf(payload, gate.auth));
}

export async function handleSetupOnboardingSkip(
  request: Request,
  ctx: SetupContext,
): Promise<Response> {
  const requestId = reqIdOf(ctx);
  const gate = await resolveOwnerForHandler(request, ctx, { requireCsrf: true });
  if (!gate.ok) return gate.response;
  const read = await readSetupJsonBody(request, BODY_LIMITS.configAdmin, requestId);
  if (!read.ok) return read.response;
  const body = read.body;
  const unknown = rejectUnknownBodyKeys(body, ONBOARDING_SKIP_ALLOWED_KEYS, requestId);
  if (unknown) return unknown;

  if (
    body.reason !== undefined &&
    body.reason !== "skipped" &&
    body.reason !== "unconnected_exit"
  ) {
    return apiError(400, "invalid_argument", 'reason は "skipped" または "unconnected_exit" を指定してください。', requestId);
  }

  const nowIso = new Date(ctx.now ? ctx.now() : Date.now()).toISOString();
  return mutate(request, ctx, body, (system) => {
    system.onboarding = {
      status: "skipped",
      completedAt: nowIso,
    };
    return null;
  });
}

export async function handleSetupOnboardingComplete(
  request: Request,
  ctx: SetupContext,
): Promise<Response> {
  const requestId = reqIdOf(ctx);
  const gate = await resolveOwnerForHandler(request, ctx, { requireCsrf: true });
  if (!gate.ok) return gate.response;
  const read = await readSetupJsonBody(request, BODY_LIMITS.configAdmin, requestId);
  if (!read.ok) return read.response;
  const body = read.body;
  const unknown = rejectUnknownBodyKeys(body, ONBOARDING_COMPLETE_ALLOWED_KEYS, requestId);
  if (unknown) return unknown;

  if (body.challengeId !== undefined && typeof body.challengeId !== "string") {
    return apiError(400, "invalid_argument", "challengeId は文字列で指定してください。", requestId);
  }
  if (body.confirmWriteEntryId !== undefined && (typeof body.confirmWriteEntryId !== "string" || !isValidEntryId(body.confirmWriteEntryId))) {
    return apiError(400, "invalid_argument", "confirmWriteEntryId の形式が不正です。", requestId);
  }
  if (body.confirmSingleAgentReadback !== undefined && typeof body.confirmSingleAgentReadback !== "boolean") {
    return apiError(400, "invalid_argument", "confirmSingleAgentReadback は真偽値で指定してください。", requestId);
  }

  // Validate config CAS preconditions early before mutating onboarding/agent verification state.
  const verCheck = extractExpectedConfigVersion(body, requestId);
  if (!verCheck.ok) return verCheck.response;
  const snap = ctx.snapshot;
  if (snap.state === "invalid") {
    return apiError(503, "config_invalid", "設定に問題があるため変更できません。", requestId);
  }
  if (snap.state === "v1" || snap.state === "legacy") {
    return apiError(409, "migration_required", "旧形式の設定は移行が完了するまで変更できません。", requestId);
  }
  if (snap.version !== verCheck.value) {
    return apiError(
      409,
      "config_conflict",
      "別の画面またはCLIで設定が変わりました。古い内容は保存していません。最新の状態を読み直してからもう一度お試しください。",
      requestId,
      { currentConfigVersion: snap.version },
    );
  }

  let challenge = await ctx.onboarding.load();
  if (!challenge) {
    return apiError(
      409,
      "onboarding_no_challenge",
      "確認文がまだ作られていません。確認文を作成して書き込みと読み戻しを確かめるか、スキップしてください。",
      requestId,
    );
  }
  if (body.challengeId && challenge.challengeId !== body.challengeId) {
    return apiError(
      409,
      "challenge_mismatch",
      "確認セッションが最新ではありません。画面を更新してからもう一度お試しください。",
      requestId,
    );
  }

  const nowMs = ctx.now ? ctx.now() : Date.now();
  const nowDate = new Date(nowMs);
  const nowIso = nowDate.toISOString();
  const system = snap.systemV2 ?? emptySystemConfigV2();

  // Re-evaluate section entries if write is not yet confirmed.
  if (!challenge.writeConfirmedAt) {
    let entries: Entry[];
    try {
      const file = await ctx.service.sectionFile(challenge.targetSection);
      entries = file.entries;
    } catch (err) {
      const mapped = mapSetupError(err, requestId);
      if (mapped) return mapped;
      throw err;
    }

    if (typeof body.confirmWriteEntryId === "string") {
      try {
        const matched = validateFallbackEntry({
          challenge,
          entries,
          entryId: body.confirmWriteEntryId,
          nowMs,
        });
        const updated = await ctx.onboarding.update((cur) => {
          if (!cur || cur.challengeId !== challenge!.challengeId) return null;
          return {
            ...cur,
            writeConfirmedAt: cur.writeConfirmedAt ?? nowIso,
            writeEntryId: matched.id,
            writeMethod: cur.writeMethod ?? "visual_fallback",
          };
        });
        if (updated) challenge = updated;
      } catch (err) {
        const mapped = mapSetupError(err, requestId);
        if (mapped) return mapped;
        throw err;
      }
    } else {
      if (isChallengeExpired(challenge, nowMs)) {
        return apiError(
          409,
          "challenge_expired",
          "この確認文の有効期限が切れています。新しい確認文を作り直してください。",
          requestId,
        );
      }
      const evaluated = await evaluateWriteCandidateEntries({ challenge, entries, nowMs });
      if (evaluated.matchedEntry && evaluated.matchedEntry.id) {
        const matched = evaluated.matchedEntry;
        const updated = await ctx.onboarding.update((cur) => {
          if (!cur || cur.challengeId !== challenge!.challengeId) return null;
          return {
            ...cur,
            writeConfirmedAt: cur.writeConfirmedAt ?? nowIso,
            writeEntryId: matched.id,
            writeMethod: cur.writeMethod ?? "code_match",
          };
        });
        if (updated) challenge = updated;
      }
    }
  }

  if (!challenge.writeConfirmedAt) {
    return apiError(
      409,
      "onboarding_write_unconfirmed",
      "今回の確認文による書き込みがまだ確認できていません。AIから確認文を送るか、届いた記録を目視確定してください。",
      requestId,
    );
  }

  const readbackInfo = resolveReadbackMode({
    targetSection: challenge.targetSection,
    senderAgentId: challenge.senderAgentId,
    agents: system.agents,
  });

  if (readbackInfo.mode === "not_required_inbox") {
    if (!challenge.readbackConfirmedAt) {
      const updated = await ctx.onboarding.update((cur) => {
        if (!cur || cur.challengeId !== challenge!.challengeId) return null;
        return {
          ...cur,
          readbackConfirmedAt: cur.readbackConfirmedAt ?? nowIso,
          readbackMethod: "not_required_inbox",
        };
      });
      if (updated) challenge = updated;
    }
  } else if (readbackInfo.mode === "other_agent") {
    if (!challenge.readbackConfirmedAt) {
      if (isChallengeExpired(challenge, nowMs)) {
        return apiError(
          409,
          "challenge_expired",
          "別AIでの読み戻し確認が完了する前に有効期限が切れました。新しい確認文を作り直してください。",
          requestId,
        );
      }
      return apiError(
        409,
        "onboarding_readback_unconfirmed",
        "別のAIからの読み戻し（read_context または確認コードでの search）がまだ確認できていません。",
        requestId,
      );
    }
  } else {
    // single_agent_manual: require explicit user confirmation of reading back in a new conversation
    if (!challenge.readbackConfirmedAt) {
      if (body.confirmSingleAgentReadback !== true) {
        return apiError(
          409,
          "onboarding_readback_unconfirmed",
          "AIが1つだけのため、新しい会話で読み戻したことを確認してチェックを入れてから完了してください。",
          requestId,
        );
      }
      if (isChallengeExpired(challenge, nowMs)) {
        return apiError(
          409,
          "challenge_expired",
          "この確認文の有効期限が切れています。新しい確認文を作り直してください。",
          requestId,
        );
      }
      const updated = await ctx.onboarding.update((cur) => {
        if (!cur || cur.challengeId !== challenge!.challengeId) return null;
        return {
          ...cur,
          readbackConfirmedAt: cur.readbackConfirmedAt ?? nowIso,
          readbackMethod: "single_agent_manual_confirm",
        };
      });
      if (updated) challenge = updated;
    }
  }

  // Promote participating agent(s) to verified.
  await ctx.provider.status.markAgentVerified(challenge.senderAgentId, challenge.challengeId, nowDate);
  if (challenge.readbackAgentId && challenge.readbackAgentId !== challenge.senderAgentId) {
    await ctx.provider.status.markAgentVerified(challenge.readbackAgentId, challenge.challengeId, nowDate);
  }

  return mutate(request, ctx, body, (nextSystem) => {
    nextSystem.onboarding = {
      status: "completed",
      completedAt: nowIso,
    };
    return null;
  });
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
export function renderSetupPageResponse(opts: {
  authed: boolean;
  csrfToken?: string | null;
  loginCsrfToken?: string;
  loginCsrfSetCookie?: string;
  clearSessionCookie?: boolean;
}): Response {
  const nonceBytes = new Uint8Array(16);
  crypto.getRandomValues(nonceBytes);
  let nonce = "";
  for (const b of nonceBytes) nonce += String.fromCharCode(b);
  nonce = btoa(nonce).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  const headers = new Headers({
    "content-type": "text/html; charset=utf-8",
    "content-security-policy": buildSetupCsp(nonce),
  });
  if (opts.clearSessionCookie) {
    headers.append("set-cookie", ownerSessionClearCookie());
  }
  if (opts.loginCsrfSetCookie) {
    headers.append("set-cookie", opts.loginCsrfSetCookie);
  }
  return new Response(
    setupPageHtml(nonce, opts.authed, opts.csrfToken ?? null, opts.loginCsrfToken ?? ""),
    { status: opts.authed ? 200 : 401, headers },
  );
}

// --- Owner-token-only diagnostics, migration APIs & config recovery ---

const MIGRATION_DRY_RUN_ALLOWED_KEYS = new Set<string>([]);
const MIGRATION_APPLY_ALLOWED_KEYS = new Set<string>([
  "reportId",
  "confirmations",
  "backupPath",
  "confirmNoRollback",
]);
const ALLOWED_MIGRATION_CONFIRMATIONS = new Set<ConfigMigrationConfirmationKind>([
  "drop_custom_regex",
  "clamp_limits",
  "drop_unknown_fields",
]);

async function mapChunkedSetup<T, R>(
  items: readonly T[],
  concurrency: number,
  fn: (item: T) => Promise<R>,
): Promise<R[]> {
  const results: R[] = new Array(items.length);
  for (let i = 0; i < items.length; i += concurrency) {
    const slice = items.slice(i, i + concurrency);
    const chunk = await Promise.all(slice.map(fn));
    for (let j = 0; j < chunk.length; j++) {
      results[i + j] = chunk[j] as R;
    }
  }
  return results;
}

async function loadMarkdownFilesForMigration(storage: StoragePort): Promise<Record<string, string>> {
  const keys = await storage.list("spaces/");
  const entries = await mapChunkedSetup(keys, 8, async (key) => {
    const content = await storage.get(key);
    return content !== null ? ([key, content] as const) : null;
  });
  const files: Record<string, string> = {};
  for (const item of entries) {
    if (item) files[item[0]] = item[1];
  }
  return files;
}

export interface SetupMigrationHandlerOptions {
  provider: ConfigProvider;
  storage: StoragePort;
  requestId?: string;
  now?: () => number;
  logger?: StructuredLogger;
  /** True when route layer already verified owner authentication (Bearer or Cookie+CSRF). */
  ownerVerified?: boolean;
}

/**
 * POST /setup/migration/dry-run (spec §4.1)
 * Runs a full read-only migration audit, persists the secret-free report to
 * `_system/migration-reports/<report-id>.json`, and returns the report + report ID.
 * Available via owner token even when `_system/config.json` is `invalid` (spec §3.D).
 */
export async function handleSetupMigrationDryRun(
  request: Request,
  opts: SetupMigrationHandlerOptions,
): Promise<Response> {
  const requestId = opts.requestId ?? "";
  const ownerHash = opts.provider.ownerTokenSha256();
  if (!opts.ownerVerified) {
    if (!ownerHash) {
      return apiError(
        503,
        "config_invalid",
        "オーナートークンハッシュを解決できないため移行 dry-run を実行できません。",
        requestId,
      );
    }
    if (!(await isOwnerTokenHash(request, ownerHash))) {
      return unauthorized(requestId);
    }
  }

  const read = await readSetupJsonBody(request, BODY_LIMITS.configAdmin, requestId, { allowEmpty: true });
  if (!read.ok) return read.response;
  const unknown = rejectUnknownBodyKeys(read.body, MIGRATION_DRY_RUN_ALLOWED_KEYS, requestId);
  if (unknown) return unknown;

  const nowDate = new Date(opts.now ? opts.now() : Date.now());
  const [snapshot, pendingJournals, markdownFiles, proposals] = await Promise.all([
    opts.provider.getSnapshot(true),
    inspectPendingTransactions(opts.storage),
    loadMarkdownFilesForMigration(opts.storage),
    loadRawProposalsForMigration(opts.storage),
  ]);

  let configRawText: string | null = null;
  if (snapshot.state === "legacy" || (snapshot.state === "invalid" && snapshot.error?.source === "legacy")) {
    configRawText = opts.provider.legacyConfigRaw ? opts.provider.legacyConfigRaw() : null;
  } else if (snapshot.state !== "absent") {
    configRawText = await opts.storage.get(SYSTEM_CONFIG_KEY);
  }

  const report = await buildMigrationDryRunReport({
    now: nowDate,
    configState: snapshot.state,
    configRawText,
    configRawObject: snapshot.rawV1,
    configSystem: snapshot.system,
    configInvalidIssues: snapshot.error?.issues,
    configInvalidSource: snapshot.error?.source ?? null,
    ownerTokenSha256: ownerHash,
    markdownFiles,
    proposals,
    pendingJournals,
  });

  await opts.storage.put(report.reportKey, JSON.stringify(report));

  emitLog(opts.logger, {
    level: "info",
    event: "migration_dry_run_completed",
    requestId,
    routeKind: "setup_migration_dry_run",
    method: "POST",
    status: 200,
    actor: "owner",
    reportId: report.reportId,
    objectCount:
      report.objects.markdown.filter((m) => m.needsMigration).length +
      report.objects.proposals.filter((p) => p.needsMigration).length +
      (report.objects.config.needsMigration ? 1 : 0),
  });

  return Response.json(report);
}

/**
 * GET /setup/migration/report?reportId=<report-id>
 * Fetch a previously generated dry-run migration report by ID.
 */
export async function handleSetupMigrationReportGet(
  request: Request,
  opts: SetupMigrationHandlerOptions,
): Promise<Response> {
  const requestId = opts.requestId ?? "";
  const ownerHash = opts.provider.ownerTokenSha256();
  if (!opts.ownerVerified) {
    if (!ownerHash) {
      return apiError(503, "config_invalid", "オーナートークンハッシュを解決できません。", requestId);
    }
    if (!(await isOwnerTokenHash(request, ownerHash))) {
      return unauthorized(requestId);
    }
  }

  const url = new URL(request.url);
  const reportId = url.searchParams.get("reportId");
  if (!isValidMigrationReportId(reportId)) {
    return apiError(
      400,
      "invalid_argument",
      "有効な reportId クエリパラメータを指定してください。",
      requestId,
    );
  }
  const key = migrationReportKey(reportId);
  const raw = await opts.storage.get(key);
  if (raw === null) {
    return apiError(
      404,
      "not_found",
      `指定された移行レポート（${reportId}）が見つかりません。先に移行 dry-run を実行してください。`,
      requestId,
      { reportId },
    );
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    return apiError(
      422,
      "data_format_invalid",
      `移行レポート（${key}）の JSON が破損しています。新しく移行 dry-run を実行してください。`,
      requestId,
      { reportId, key },
    );
  }
  if (!isValidMigrationDryRunReport(parsed)) {
    return apiError(
      422,
      "data_format_invalid",
      `移行レポート（${key}）の形式が不正です。新しく移行 dry-run を実行してください。`,
      requestId,
      { reportId, key },
    );
  }
  return Response.json(parsed);
}

/**
 * POST /setup/migration/apply (spec §4.1)
 * Idempotent, resumable migration apply requiring a persisted dry-run `reportId`.
 * Runs in strict order: Markdown (per section, single-file putVersioned CAS, no journal)
 * -> Proposals (single-file CAS) -> Config (CAS + history; legacy creates `_system/config.json`
 * without deleting `CTXBASE_CONFIG`).
 */
export async function handleSetupMigrationApply(
  request: Request,
  opts: SetupMigrationHandlerOptions,
): Promise<Response> {
  const requestId = opts.requestId ?? "";
  const ownerHash = opts.provider.ownerTokenSha256();
  if (!opts.ownerVerified) {
    if (!ownerHash) {
      return apiError(503, "config_invalid", "オーナートークンハッシュを解決できません。", requestId);
    }
    if (!(await isOwnerTokenHash(request, ownerHash))) {
      return unauthorized(requestId);
    }
  }

  const snapshot = await opts.provider.getSnapshot(true);
  if (snapshot.state === "invalid") {
    return apiError(
      503,
      "config_invalid",
      "設定が破損しているため移行を適用できません。診断（GET /setup/diagnostics）と移行 dry-run で問題を確認し、設定の退避または復元を行ってください。",
      requestId,
      { configIssues: snapshot.error?.issues ?? [] },
    );
  }

  const read = await readSetupJsonBody(request, BODY_LIMITS.configAdmin, requestId);
  if (!read.ok) return read.response;
  const body = read.body;
  const unknown = rejectUnknownBodyKeys(body, MIGRATION_APPLY_ALLOWED_KEYS, requestId);
  if (unknown) return unknown;

  if (!isValidMigrationReportId(body.reportId)) {
    return apiError(
      400,
      "invalid_argument",
      "移行の適用には有効な reportId が必須です。先に移行 dry-run を実行して reportId を取得してください。",
      requestId,
    );
  }
  const reportId = body.reportId;

  if (body.confirmNoRollback === false) {
    return apiError(
      400,
      "confirmation_required",
      MIGRATION_ROLLBACK_NOTICE,
      requestId,
      { reportId },
    );
  }

  let backupPath: string | null = null;
  if (body.backupPath !== undefined && body.backupPath !== null) {
    if (
      typeof body.backupPath !== "string" ||
      body.backupPath.trim().length === 0 ||
      body.backupPath.length > 512 ||
      hasDisallowedControlChars(body.backupPath)
    ) {
      return apiError(
        400,
        "invalid_argument",
        "backupPath は 512 文字以内の制御文字を含まない文字列で指定してください。",
        requestId,
      );
    }
    backupPath = body.backupPath.trim();
  }

  const providedConfirmations = new Set<ConfigMigrationConfirmationKind>();
  if (body.confirmations !== undefined) {
    if (!Array.isArray(body.confirmations)) {
      return apiError(
        400,
        "invalid_argument",
        "confirmations は文字列の配列で指定してください。",
        requestId,
      );
    }
    for (const item of body.confirmations) {
      if (typeof item !== "string" || !ALLOWED_MIGRATION_CONFIRMATIONS.has(item as ConfigMigrationConfirmationKind)) {
        return apiError(
          400,
          "invalid_argument",
          `未対応の confirmations 項目です: ${String(item)}`,
          requestId,
        );
      }
      providedConfirmations.add(item as ConfigMigrationConfirmationKind);
    }
  }

  const reportKey = migrationReportKey(reportId);
  const rawReport = await opts.storage.get(reportKey);
  if (rawReport === null) {
    return apiError(
      404,
      "not_found",
      `指定された移行レポート（${reportId}）が見つかりません。先に移行 dry-run を実行してください。`,
      requestId,
      { reportId },
    );
  }
  let parsedReport: unknown;
  try {
    parsedReport = JSON.parse(rawReport);
  } catch {
    return apiError(
      422,
      "data_format_invalid",
      `移行レポート（${reportKey}）の JSON が破損しています。新しく移行 dry-run を実行してください。`,
      requestId,
      { reportId, key: reportKey },
    );
  }
  if (!isValidMigrationDryRunReport(parsedReport)) {
    return apiError(
      422,
      "data_format_invalid",
      `移行レポート（${reportKey}）の形式が不正です。新しく移行 dry-run を実行してください。`,
      requestId,
      { reportId, key: reportKey },
    );
  }
  const report = parsedReport;

  const livePendingJournals = await inspectPendingTransactions(opts.storage);
  if (livePendingJournals.length > 0) {
    return apiError(
      409,
      "pending_journal",
      `未完了のトランザクションジャーナルが ${livePendingJournals.length} 件あるため移行を適用できません。先に POST /setup/recovery/transactions で復旧してください。`,
      requestId,
      { reportId, pendingJournals: livePendingJournals },
    );
  }

  if (!report.canApply || report.blockers.length > 0) {
    return apiError(
      409,
      "migration_blocked",
      `移行を止める問題（blocker）が ${report.blockers.length} 件あるため適用できません。問題を解消してから新しく dry-run を実行してください。`,
      requestId,
      { reportId, blockers: report.blockers },
    );
  }

  const missingConfirmations = report.requiredConfirmations.filter((c) => !providedConfirmations.has(c));
  if (missingConfirmations.length > 0) {
    return apiError(
      409,
      "migration_confirmation_required",
      `オーナー確認が必要な設定項目が未確認のため移行を停止しました（未確認: ${missingConfirmations.join(", ")}）。dry-run レポートを確認のうえ明示的に確認を指定して再実行してください。`,
      requestId,
      {
        reportId,
        requiredConfirmations: report.requiredConfirmations,
        missingConfirmations,
      },
    );
  }

  const nowDate = new Date(opts.now ? opts.now() : Date.now());
  const outcome = await executeMigrationApply({
    report,
    storage: opts.storage,
    ownerTokenSha256: ownerHash,
    confirmations: {
      dropCustomRegex: providedConfirmations.has("drop_custom_regex"),
      clampLimits: providedConfirmations.has("clamp_limits"),
      dropUnknownFields: providedConfirmations.has("drop_unknown_fields"),
    },
    readLegacyConfigRaw: () => (opts.provider.legacyConfigRaw ? opts.provider.legacyConfigRaw() : null),
    saveConfigV2: async (cfg, expectedVersion) =>
      opts.provider.store.saveSystemConfigV2(cfg, expectedVersion, {
        ownerTokenSha256: ownerHash,
        now: nowDate,
        allowOverwriteLegacy: true,
      }),
    onConfigSaved: () => opts.provider.invalidateCache(),
  });

  if (!outcome.ok) {
    emitLog(opts.logger, {
      level: "warn",
      event: "migration_apply_failed",
      requestId,
      routeKind: "setup_migration_apply",
      method: "POST",
      status: outcome.httpStatus,
      errorCode: outcome.error,
      actor: "owner",
      reportId: outcome.reportId,
      section: outcome.section,
    });
    return apiError(outcome.httpStatus, outcome.error, outcome.message, requestId, {
      reportId: outcome.reportId,
      phase: outcome.phase,
      ...(outcome.conflictKey ? { conflictKey: outcome.conflictKey } : {}),
      ...(outcome.failedKey ? { failedKey: outcome.failedKey } : {}),
      ...(outcome.section ? { section: outcome.section } : {}),
      applied: outcome.applied,
      skipped: outcome.skipped,
      remaining: outcome.remaining,
      resumableWithSameReportId: outcome.resumableWithSameReportId,
    });
  }

  emitLog(opts.logger, {
    level: "info",
    event: "migration_apply_completed",
    requestId,
    routeKind: "setup_migration_apply",
    method: "POST",
    status: 200,
    actor: "owner",
    reportId: outcome.reportId,
    objectCount: outcome.applied.length + outcome.skipped.length,
  });

  return Response.json({
    ok: true,
    reportId: outcome.reportId,
    backupPath,
    rollbackNotice: MIGRATION_ROLLBACK_NOTICE,
    preservationNote: MIGRATION_PRESERVATION_NOTE,
    applied: outcome.applied,
    skipped: outcome.skipped,
    sectionsCompleted: outcome.sectionsCompleted,
    summary: outcome.summary,
    compatibility: report.compatibility,
    legacySecretNotice: outcome.legacySecretNotice,
  });
}

export interface DiagnosticsOptions {
  appends?: AppendExecutor;
  hasDurableObjectBinding?: boolean;
}

export async function handleSetupDiagnostics(
  request: Request,
  provider: ConfigProvider,
  storage: StoragePort,
  resolvePromotionLlm: () => Promise<PromotionLlmBinding>,
  rateLimiters?: RateLimiterBindings,
  requestId = "",
  oauthStore?: OAuthStore,
  diagOpts: DiagnosticsOptions = {},
): Promise<Response> {
  const ownerHash = provider.ownerTokenSha256();
  if (!ownerHash) {
    return apiError(
      503,
      "config_invalid",
      "オーナートークンハッシュを解決できないため診断できません。CTXBASE_OWNER_TOKEN_HASH を確認してください。",
      requestId,
    );
  }
  if (!(await isOwnerTokenHash(request, ownerHash))) {
    return unauthorized(requestId);
  }

  const effectiveOAuthStore = oauthStore ?? new OAuthStore(storage);
  const proposalStore = new ProposalStore(storage);

  // R2 health + object listing for backup readiness and storage summaries.
  let r2Health: { ok: boolean; objectCount: number; error?: string } = { ok: true, objectCount: 0 };
  let allSummaries: Awaited<ReturnType<StoragePort["listDetailed"]>> = [];
  try {
    allSummaries = await storage.listDetailed("");
    r2Health = { ok: true, objectCount: allSummaries.length };
  } catch {
    r2Health = { ok: false, objectCount: 0, error: "storage_unavailable" };
  }

  // Durable Object health check via `ping("shared")`.
  const hasDoBinding = Boolean(diagOpts.hasDurableObjectBinding);
  let durableObjectHealth: {
    configured: boolean;
    ok: boolean;
    mode: "durable_object" | "in_process";
    section: string;
    error?: string;
  };
  if (diagOpts.appends?.ping) {
    try {
      await diagOpts.appends.ping("shared");
      durableObjectHealth = {
        configured: hasDoBinding,
        ok: true,
        mode: hasDoBinding ? "durable_object" : "in_process",
        section: "shared",
      };
    } catch {
      durableObjectHealth = {
        configured: hasDoBinding,
        ok: false,
        mode: hasDoBinding ? "durable_object" : "in_process",
        section: "shared",
        error: "durable_object_unavailable",
      };
    }
  } else {
    durableObjectHealth = {
      configured: hasDoBinding,
      ok: true,
      mode: hasDoBinding ? "durable_object" : "in_process",
      section: "shared",
    };
  }

  const [
    snapshot,
    configHistory,
    spaceKeys,
    pendingTransactions,
    headerHistoryKeys,
    oauthSummary,
    proposalScan,
    llmBinding,
  ] = await Promise.all([
    provider.getSnapshot(true),
    provider.store.listConfigHistory(),
    storage.list("spaces/"),
    inspectPendingTransactions(storage),
    storage.list(SYSTEM_HEADER_HISTORY_PREFIX),
    effectiveOAuthStore.inspectDiagnostics(),
    proposalStore.listWithErrors(),
    resolvePromotionLlm(),
  ]);

  const migration = await inspectMigrationProgress({
    storage,
    spaceKeys,
    configState: snapshot.state,
    configRawObject: snapshot.rawV1,
    ownerTokenSha256: ownerHash,
    proposals: proposalScan.proposals,
    proposalErrors: proposalScan.errors,
  });

  // Backup readiness summary aligned with Stage 10 K manifest rules.
  const backupCandidates = filterBackupCandidateSummaries(allSummaries);
  const oauthCandidates = backupCandidates.filter((c) => c.classification.kind === "oauth_client");
  const approvedOAuthKeys = new Set<string>();
  if (oauthCandidates.length > 0) {
    const checks = await mapChunkedSetup(oauthCandidates, 8, async (item) => {
      const raw = await storage.get(item.summary.key);
      if (raw === null) return { key: item.summary.key, include: false };
      const inspected = inspectOAuthClientJson(raw, item.classification.clientId as string);
      return { key: item.summary.key, include: inspected.ok && inspected.approved };
    });
    for (const c of checks) {
      if (c.include) approvedOAuthKeys.add(c.key);
    }
  }
  let backupAllowlistedCount = 0;
  let backupTotalBytes = 0;
  for (const item of backupCandidates) {
    if (item.classification.kind === "oauth_client" && !approvedOAuthKeys.has(item.summary.key)) {
      continue;
    }
    backupAllowlistedCount++;
    backupTotalBytes += item.summary.size;
  }
  const backupBlockedReasons: string[] = [];
  if (pendingTransactions.length > 0) backupBlockedReasons.push("pending_journal");
  if (snapshot.state === "invalid") backupBlockedReasons.push("config_invalid");
  if (!r2Health.ok) backupBlockedReasons.push("storage_unavailable");

  const quarantinedConfigCount = allSummaries.filter((s) =>
    s.key.startsWith(SYSTEM_CONFIG_QUARANTINE_PREFIX),
  ).length;
  const quarantinedProposalCount = allSummaries.filter((s) =>
    s.key.startsWith(SYSTEM_PROPOSAL_QUARANTINE_PREFIX),
  ).length;

  const rateLimitBindings = inspectRateLimitBindings(rateLimiters);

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

  const migrationRequired = snapshot.migrationRequired || migration.required;

  const recoverySteps: string[] = [];
  if (!r2Health.ok) {
    recoverySteps.push("R2 バケットへの接続を確認してください。");
  }
  if (!durableObjectHealth.ok) {
    recoverySteps.push("Durable Object（SectionAppender）のバインディングと稼働状態を確認してください。");
  }
  if (!rateLimitBindings.ok) {
    recoverySteps.push(
      `Rate Limiting binding が不足しています（未設定: ${rateLimitBindings.missing.join(", ")}）。wrangler.toml の [[ratelimits]] 設定と Wrangler 4.36.0 以上でのデプロイを確認してください。`,
    );
  }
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
  } else if (migrationRequired) {
    const pendingHint =
      migration.pendingSections.length > 0
        ? `（未移行欄: ${migration.pendingSections.join(", ")} / 完了済み欄: ${migration.completedSections.join(", ") || "なし"}）`
        : "";
    recoverySteps.push(
      `旧形式データまたは設定が残っているため変更が制限されています${pendingHint}。設定込みバックアップ（npm run backup）を取得し、npm run migrate -- dry-run で確認してから npm run migrate -- apply --report <report-id> --backup <パス> を実行してください。`,
    );
  } else if (snapshot.state === "absent" && (spaceKeys.length > 0 || headerHistoryKeys.length > 0 || oauthSummary.approvedClientCount > 0)) {
    recoverySteps.push(
      "設定（_system/config.json）が未配置のまま記録やシステムオブジェクトが存在します（復元途中の可能性があります）。同じバックアップで `npm run restore -- <バックアップ> --apply` を再実行して完了するか、対象環境を確認してください。",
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
  if (proposalScan.errors.length > 0) {
    recoverySteps.push(
      `破損または不正形式のまとめ案が ${proposalScan.errors.length} 件あります（自動削除していません）。POST /setup/proposals/recover に section と action: "quarantine" または "delete" を指定して退避・削除してください。`,
    );
  }

  const backupReadiness = {
    backupFormatVersion: BACKUP_FORMAT_VERSION,
    canBackup: backupBlockedReasons.length === 0,
    blockedReasons: backupBlockedReasons,
    allowlistedObjectCount: backupAllowlistedCount,
    totalBytes: backupTotalBytes,
    excludedObjectCount: Math.max(0, allSummaries.length - backupAllowlistedCount),
    invalidArchiveKeyCount: archiveScan.invalid.length,
    quarantinedConfigCount,
    quarantinedProposalCount,
    manifestEndpoint: "/setup/backup/manifest",
  };

  const bindings = {
    r2: r2Health,
    durableObject: durableObjectHealth,
    rateLimitBindings,
    ownerTokenHashConfigured: Boolean(ownerHash),
    legacyConfigSecretPresent: Boolean(provider.legacyConfigRaw && provider.legacyConfigRaw()),
  };

  const recoveryPaths = {
    configRecovery: {
      endpoint: "POST /setup/recovery/config",
      historyEndpoint: "GET /setup/recovery/config/history",
      quarantinePrefix: SYSTEM_CONFIG_QUARANTINE_PREFIX,
      actions: ["quarantine", "restore_history", "restore_backup"],
    },
    transactionRecovery: {
      endpoint: "POST /setup/recovery/transactions",
      cli: "npm run admin -- recovery transactions [<欄名>]",
    },
    proposalRecovery: {
      endpoint: "POST /setup/proposals/recover",
      quarantinePrefix: SYSTEM_PROPOSAL_QUARANTINE_PREFIX,
      actions: ["quarantine", "delete"],
      cli: "npm run admin -- proposal recover <欄名> <--quarantine|--delete>",
    },
    backup: {
      manifestEndpoint: "GET /setup/backup/manifest",
      objectEndpoint: "GET /setup/backup/object",
      cli: "npm run backup -- <出力先ディレクトリ>",
    },
    restore: {
      preflightEndpoint: "POST /setup/restore/preflight",
      objectEndpoint: "POST /setup/restore/object",
      cli: "npm run restore -- <バックアップディレクトリ> [--apply]",
    },
    migration: {
      dryRunEndpoint: "POST /setup/migration/dry-run",
      applyEndpoint: "POST /setup/migration/apply",
      reportEndpoint: "GET /setup/migration/report?reportId=<report-id>",
      cliDryRun: "npm run migrate -- dry-run",
      cliApply: "npm run migrate -- apply --report <report-id> --backup <バックアップパス>",
    },
  };

  return Response.json({
    version: VERSION,
    configState: snapshot.state,
    configVersion: snapshot.version,
    schemaVersion: snapshot.state === "v2" ? 2 : snapshot.state === "v1" ? 1 : null,
    migrationRequired,
    configTarget,
    configIssues: snapshot.error?.issues ?? [],
    configHistory,
    r2: r2Health,
    durableObject: durableObjectHealth,
    bindings,
    migration,
    backupReadiness,
    pendingTransactionCount: pendingTransactions.length,
    pendingTransactions,
    proposalErrorCount: proposalScan.errors.length,
    proposalErrors: proposalScan.errors,
    rateLimitBindings,
    storageSummary: {
      currentSectionCount: currentSections.length,
      currentSections: currentSections.sort(),
      archiveFileCount,
      invalidArchiveKeyCount: archiveScan.invalid.length,
      invalidArchiveKeys: archiveScan.invalid,
      headerHistoryCount: headerHistoryKeys.length,
    },
    promotionLlm: buildPromotionLlmStatus(llmBinding.resolution),
    oauth: oauthSummary,
    recoveryPaths,
    recoverySteps,
  });
}

export async function handleSetupRecoveryTransactions(
  request: Request,
  provider: ConfigProvider,
  storage: StoragePort,
  appends: AppendExecutor,
  requestId = "",
): Promise<Response> {
  const ownerHash = provider.ownerTokenSha256();
  if (!ownerHash) {
    return apiError(503, "config_invalid", "オーナートークンハッシュを解決できません。", requestId);
  }
  if (!(await isOwnerTokenHash(request, ownerHash))) {
    return unauthorized(requestId);
  }

  const read = await readSetupJsonBody(request, BODY_LIMITS.configAdmin, requestId, { allowEmpty: true });
  if (!read.ok) return read.response;
  const obj = read.body;
  let targetSection: string | null = null;
  for (const k of Object.keys(obj)) {
    if (k !== "section") {
      return apiError(
        400,
        "unknown_field",
        `未知のフィールド "${k}" は許可されていません（journal のロールフォワードのみ実行できます）。`,
        requestId,
      );
    }
  }
  if (obj.section !== undefined) {
    if (typeof obj.section !== "string") {
      return apiError(400, "invalid_argument", "section は文字列で指定してください。", requestId);
    }
    try {
      validateSectionName(obj.section);
    } catch {
      return apiError(400, "invalid_argument", "メモ欄の名前が不正です。", requestId);
    }
    targetSection = obj.section;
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
          message: "ストレージ処理中に予期しないエラーが発生しました。",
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
  const message =
    error === "transaction_invalid"
      ? "破損したトランザクションジャーナルがあるため自動復旧できませんでした。"
      : error === "storage_unavailable"
        ? "一時的なストレージ障害のため一部または全部を復旧できませんでした。"
        : "トランザクション競合のため自動復旧を停止しました。";
  return apiError(status, error, message, requestId, {
    ok: false,
    results,
    remainingCount: remaining.length,
  });
}

export async function handleSetupConfigHistory(
  request: Request,
  provider: ConfigProvider,
  requestId = "",
): Promise<Response> {
  const ownerHash = provider.ownerTokenSha256();
  if (!ownerHash) {
    return apiError(503, "config_invalid", "オーナートークンハッシュを解決できません。", requestId);
  }
  if (!(await isOwnerTokenHash(request, ownerHash))) {
    return unauthorized(requestId);
  }
  const configHistory = await provider.store.listConfigHistory();
  return Response.json({ configHistory });
}

export async function handleSetupRecoveryConfig(
  request: Request,
  provider: ConfigProvider,
  requestId = "",
): Promise<Response> {
  const ownerHash = provider.ownerTokenSha256();
  if (!ownerHash) {
    return apiError(503, "config_invalid", "オーナートークンハッシュを解決できません。", requestId);
  }
  if (!(await isOwnerTokenHash(request, ownerHash))) {
    return unauthorized(requestId);
  }
  const read = await readSetupJsonBody(request, BODY_LIMITS.configAdmin, requestId);
  if (!read.ok) return read.response;
  const body = read.body;
  const unknown = rejectUnknownBodyKeys(body, RECOVERY_CONFIG_ALLOWED_KEYS, requestId);
  if (unknown) return unknown;
  const verCheck = extractExpectedConfigVersion(body, requestId);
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
        return apiError(
          400,
          "invalid_argument",
          "復元する履歴の operationId または historyKey を指定してください。",
          requestId,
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
        return apiError(
          400,
          "invalid_argument",
          "復元する config（v2 JSONオブジェクト）を指定してください。",
          requestId,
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
    return apiError(
      400,
      "invalid_argument",
      'action は "quarantine" | "restore_history" | "restore_backup" を指定してください。',
      requestId,
    );
  } catch (err) {
    const mapped = mapSetupError(err, requestId);
    if (mapped) return mapped;
    throw err;
  }
}

export async function handleSetupPage(request: Request, ctx: SetupContext): Promise<Response> {
  const auth = ctx.auth ?? (await authenticateOwner(request, ctx.deps));
  if (auth.kind === "cookie") {
    return renderSetupPageResponse({ authed: true, csrfToken: auth.csrfToken });
  }
  if (auth.kind === "bearer") {
    return renderSetupPageResponse({ authed: true, csrfToken: null });
  }
  const loginCsrf = await issueFormCsrfCookie({
    oauthSecret: ctx.deps.oauthSecret,
    ownerTokenSha256: ctx.deps.config.ownerTokenSha256,
    scope: "login",
  });
  return renderSetupPageResponse({
    authed: false,
    loginCsrfToken: loginCsrf.token,
    loginCsrfSetCookie: loginCsrf.setCookie,
    clearSessionCookie: auth.kind === "expired",
  });
}
