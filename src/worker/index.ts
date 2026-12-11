// ctxbase worker entrypoint: routing, auth, rate limiting, body limits, and adapter wiring.
//
// Routes:
//   POST /mcp                                  MCP endpoint (agent Bearer or OAuth access token)
//   POST /mcp/<agent-id>                       per-agent MCP endpoint: the URL fixes the caller's
//                                              provenance; mismatched credentials are a loud 401
//   GET  /export                               owner-only full export (owner token only)
//   GET  /setup , GET /setup/status            owner setup screen + status JSON (v0.1.1, GUI in v0.2)
//   POST /setup/login | /setup/logout          owner browser session (v0.2)
//   POST /setup/agents | /setup/token-hash | /setup/config | /setup/revoke | /setup/blocktest | /setup/header
//   POST /setup/proposals/preview | /setup/proposals/prompt | /setup/proposals/generate | /setup/proposals | /setup/proposals/approve | /setup/proposals/reject | /setup/proposals/recover
//   GET  /setup/export                         owner-only export for the GUI (v0.2)
//   GET  /setup/diagnostics | /setup/recovery/config/history
//   POST /setup/recovery/config | /setup/recovery/transactions
//   POST /setup/migration/dry-run | /setup/migration/apply | GET /setup/migration/report
//   GET  /.well-known/oauth-authorization-server
//   GET  /.well-known/oauth-protected-resource[/mcp/<agent-id>]
//   POST /oauth/register | GET,POST /oauth/authorize | POST /oauth/token
//   GET  / , GET /health
//
// v0.2: configuration is resolved per request through a ConfigProvider
// (R2 `_system/config.json` + legacy-secret fallback). Authentication
// failures force one cache-bypassing reload before being answered, so a
// credential created seconds earlier can never fail on a stale cache.

import {
  ConfigInvalidError,
  ConflictError,
  DataFormatError,
  MemoryService,
  MigrationRequiredError,
  NotFoundError,
  OnboardingStore,
  ProposalSnapshotError,
  ProposalSnapshotStore,
  ProposalStaleError,
  ProposalStore,
  ReservedStructureError,
  StorageAppendExecutor,
  StorageUnavailableError,
  TransactionConflictError,
  TransactionInvalidError,
  VERSION,
  ValidationError,
  canConfirmReadbackByReadContext,
  canConfirmReadbackBySearch,
  isChallengeExpired,
  isInbox,
  textMatchesChallengeCode,
  type AppendExecutor,
  type AppendResultSummary,
  type ArchiveOptions,
  type CtxbaseConfig,
  type Entry,
  type HeaderUpdateOptions,
  type HeaderUpdateSummary,
  type PromotionProposal,
  type ProposalApproveResult,
  type ProposalRecoverResult,
  type ProposalRecoveryAction,
  type ProposalRejectResult,
  type ProposalSaveOptions,
  type RecoverTransactionResult,
  type ReservedStructureReason,
  type StoragePort,
} from "../core/index.js";
import { SectionAppender } from "./append-do.js";
import { AuditStore } from "./audit-store.js";
import { handleBackupTransferRoute } from "./backup.js";
import {
  StaticConfigProvider,
  StorageConfigProvider,
  isOwnerToken,
  isOwnerTokenHash,
  resolveIdentity,
  type ConfigCacheBox,
  type ConfigProvider,
  type ConfigSnapshot,
  type WorkerDeps,
} from "./config.js";
import {
  BODY_LIMITS,
  HttpRequestError,
  apiError,
  assertContentLengthWithinLimit,
  assertContentType,
  emitLog,
  generateRequestId,
  httpRequestErrorResponse,
  internalErrorResponse,
  methodNotAllowedResponse,
  notFoundResponse,
  rateLimitedResponse,
  readLimitedText,
  withRequestId,
  type ErrorSurface,
  type StructuredLogger,
} from "./http.js";
import { applySecurityHeaders } from "./http-security.js";
import { handleMcp, type McpActivityEvent } from "./mcp.js";
import {
  authorizationServerMetadata,
  handleAuthorizeGet,
  handleAuthorizePost,
  handleRegister,
  handleToken,
  protectedResourceMetadata,
} from "./oauth.js";
import { OAuthStore } from "./oauth-store.js";
import {
  resolveManualProposalClient,
  type ManualProposalGenerator,
  type PromotionLlmEnv,
  type PromotionProvider,
} from "./promotion-llm.js";
import {
  checkRateLimit,
  extractUnauthClientKey,
  isOwnerTransferPath,
  type RateLimitBucket,
  type RateLimiterBindings,
} from "./rate-limit.js";
import { hasOwnerSessionCookie, issueFormCsrfCookie } from "./session.js";
import {
  authenticateOwner,
  enforceCookieCsrf,
  handleSetupAgents,
  handleSetupAudit,
  handleSetupBlocktest,
  handleSetupConfig,
  handleSetupConfigHistory,
  handleSetupDiagnostics,
  handleSetupExport,
  handleSetupHeader,
  handleSetupLogin,
  handleSetupLogout,
  handleSetupMigrationApply,
  handleSetupMigrationDryRun,
  handleSetupMigrationReportGet,
  handleSetupOnboardingChallenge,
  handleSetupOnboardingComplete,
  handleSetupOnboardingConfirmWrite,
  handleSetupOnboardingGet,
  handleSetupOnboardingSkip,
  handleSetupPage,
  handleSetupProposalApprove,
  handleSetupProposalGenerate,
  handleSetupProposalPreview,
  handleSetupProposalPrompt,
  handleSetupProposalRecover,
  handleSetupProposalReject,
  handleSetupProposalSave,
  handleSetupRecoveryConfig,
  handleSetupRecoveryTransactions,
  handleSetupRevoke,
  handleSetupSessionRevokeAll,
  handleSetupStatus,
  handleSetupTokenHash,
  renderSetupPageResponse,
  sessionExpiredResponse,
  type PromotionLlmBinding,
  type SetupContext,
} from "./setup.js";
import { R2Storage } from "./r2-storage.js";

const MCP_AGENT_PATH_RE = /^\/mcp\/([a-z0-9][a-z0-9-]*)$/;
const RESOURCE_AGENT_PATH_RE = /^\/\.well-known\/oauth-protected-resource\/mcp\/([a-z0-9][a-z0-9-]*)$/;

export { SectionAppender };

export interface Env extends PromotionLlmEnv {
  CTXBASE_R2: R2Bucket;
  /** v0.2: SHA-256 hex of the owner token (secret). Preferred owner root. */
  CTXBASE_OWNER_TOKEN_HASH?: string;
  /** Legacy (v0.1.x) combined config JSON secret. Still read as the
   *  migration fallback until the owner saves settings from the GUI. */
  CTXBASE_CONFIG?: string;
  /** HMAC secret for OAuth codes/tokens (store as a secret). */
  CTXBASE_OAUTH_SECRET: string;
  /** Optional Durable Object namespace for per-section append serialization. */
  SECTION_APPENDER?: DurableObjectNamespace;
  /** Workers Rate Limiting bindings (spec §3.J, fixed namespace_id "1001"-"1005"). */
  PUBLIC_RATE_LIMITER?: RateLimit;
  AUTH_RATE_LIMITER?: RateLimit;
  MCP_RATE_LIMITER?: RateLimit;
  EXPENSIVE_RATE_LIMITER?: RateLimit;
  OWNER_TRANSFER_RATE_LIMITER?: RateLimit;
}

export type OwnerTransferHandler = (
  request: Request,
  ctx: {
    pathname: string;
    requestId: string;
    storage: StoragePort;
    provider: ConfigProvider;
    logger?: StructuredLogger;
    audit?: AuditStore;
    now?: () => number;
  },
) => Promise<Response>;

async function rethrowDoError(res: Response): Promise<never> {
  const data = (await res.json().catch(() => null)) as {
    error?: string;
    message?: string;
    reason?: string;
    section?: string;
    key?: string;
    line?: number;
    repairHint?: string;
    operationId?: string;
    conflictKey?: string;
    hasPendingJournal?: boolean;
  } | null;
  if (data?.error === "not_found") {
    throw new NotFoundError(data.message ?? "対象が見つかりません。");
  }
  if (data?.error === "snapshot_expired" || data?.error === "snapshot_mismatch") {
    throw new ProposalSnapshotError(data.error, data.message);
  }
  if (data?.error === "proposal_stale") {
    throw new ProposalStaleError(data.message);
  }
  if (data?.error === "conflict") {
    throw new ConflictError(
      data.message ?? "読み込み後に冒頭のまとめが更新されています。最新の状態を読み直してからもう一度お試しください。",
    );
  }
  if (data?.error === "migration_required") {
    throw new MigrationRequiredError(data.section, data.key, data.message);
  }
  if (data?.error === "reserved_memory_structure") {
    throw new ReservedStructureError(
      (data.reason as ReservedStructureReason | undefined) ?? "reserved_marker",
      data.message ?? "予約構造が含まれているため保存できません。",
    );
  }
  if (data?.error === "invalid_argument") {
    throw new ValidationError(data.message ?? "入力が不正です。");
  }
  if (data?.error === "data_format_invalid") {
    throw new DataFormatError(data.message ?? "データ形式が不正です。", {
      key: data.key,
      section: data.section,
      line: data.line,
      reason: data.reason,
      repairHint: data.repairHint,
    });
  }
  if (data?.error === "transaction_conflict") {
    throw new TransactionConflictError(
      {
        section: data.section ?? "",
        operationId: data.operationId ?? "",
        conflictKey: data.conflictKey ?? "",
        reason: data.reason,
      },
      data.message,
    );
  }
  if (data?.error === "transaction_invalid") {
    throw new TransactionInvalidError(
      {
        section: data.section ?? "",
        key: data.key ?? "",
        reason: data.reason,
      },
      data.message,
    );
  }
  if (data?.error === "storage_unavailable") {
    throw new StorageUnavailableError(data.message, {
      hasPendingJournal: data.hasPendingJournal,
      section: data.section,
      operationId: data.operationId,
    });
  }
  throw new StorageUnavailableError(`append DO failed: ${res.status}`, { hasPendingJournal: false });
}

/** Routes all section mutations through the per-section Durable Object (see append-do.ts).
 *  The current archive settings travel with each append job, so GUI edits apply
 *  to the DO path immediately as well. */
class DoAppendExecutor implements AppendExecutor {
  constructor(
    private readonly ns: DurableObjectNamespace,
    private readonly getArchive?: () => Promise<ArchiveOptions>,
  ) {}

  private async post(section: string, payload: Record<string, unknown>): Promise<Response> {
    const stub = this.ns.get(this.ns.idFromName(section));
    const res = await stub.fetch("https://append.internal/", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(payload),
    });
    if (!res.ok) await rethrowDoError(res);
    return res;
  }

  async append(section: string, entry: Entry): Promise<AppendResultSummary> {
    const archive = this.getArchive ? await this.getArchive() : undefined;
    const res = await this.post(section, { op: "append", section, entry, archive });
    return (await res.json()) as AppendResultSummary;
  }

  async updateHeader(
    section: string,
    header: string,
    opts?: HeaderUpdateOptions,
  ): Promise<HeaderUpdateSummary> {
    const res = await this.post(section, {
      op: "updateHeader",
      section,
      header,
      expectedHeaderSha256: opts?.expectedHeaderSha256,
      coveredEntryIds: opts?.coveredEntryIds,
    });
    return (await res.json()) as HeaderUpdateSummary;
  }

  async saveProposal(
    section: string,
    proposal: PromotionProposal,
    opts?: ProposalSaveOptions,
  ): Promise<PromotionProposal> {
    const res = await this.post(section, {
      op: "saveProposal",
      section,
      proposal,
      expectedHeaderSha256: opts?.expectedHeaderSha256,
      expectedSnapshotId: opts?.expectedSnapshotId,
      nowMs: opts?.nowMs,
    });
    return (await res.json()) as PromotionProposal;
  }

  async approveProposal(
    section: string,
    proposalId: string,
    finalHeader?: string,
  ): Promise<ProposalApproveResult> {
    const res = await this.post(section, {
      op: "approveProposal",
      section,
      proposalId,
      ...(finalHeader !== undefined ? { header: finalHeader } : {}),
    });
    return (await res.json()) as ProposalApproveResult;
  }

  async rejectProposal(section: string, proposalId?: string): Promise<ProposalRejectResult> {
    const res = await this.post(section, {
      op: "rejectProposal",
      section,
      ...(proposalId !== undefined ? { proposalId } : {}),
    });
    return (await res.json()) as ProposalRejectResult;
  }

  async recoverProposal(section: string, action: ProposalRecoveryAction): Promise<ProposalRecoverResult> {
    const res = await this.post(section, {
      op: "recoverProposal",
      section,
      action,
    });
    return (await res.json()) as ProposalRecoverResult;
  }

  async recover(section: string): Promise<RecoverTransactionResult> {
    const res = await this.post(section, { op: "recover", section });
    return (await res.json()) as RecoverTransactionResult;
  }

  async ping(section: string): Promise<{ ok: true; section: string }> {
    const res = await this.post(section, { op: "ping", section });
    return (await res.json()) as { ok: true; section: string };
  }
}

export interface WorkerHandle {
  fetch(request: Request): Promise<Response>;
}

function hasBearerHeader(request: Request): boolean {
  const header = request.headers.get("authorization") ?? "";
  return /^Bearer\s+.+$/i.test(header.trim());
}

function hasAuthAttemptHeader(request: Request): boolean {
  return Boolean(request.headers.get("authorization") || request.headers.get("cookie"));
}

function surfaceForPath(pathname: string): ErrorSurface {
  if (pathname.startsWith("/oauth/")) return "oauth";
  if (pathname === "/mcp" || MCP_AGENT_PATH_RE.test(pathname)) return "mcp";
  return "admin";
}

function routeKindForPath(pathname: string): string {
  if (pathname === "/health") return "health";
  if (pathname === "/") return "root";
  if (pathname.startsWith("/.well-known/oauth-")) return "oauth_metadata";
  if (pathname === "/oauth/register") return "oauth_register";
  if (pathname === "/oauth/authorize") return "oauth_authorize";
  if (pathname === "/oauth/token") return "oauth_token";
  if (pathname === "/mcp" || MCP_AGENT_PATH_RE.test(pathname)) return "mcp";
  if (pathname === "/export" || pathname === "/setup/export") return "export";
  if (pathname === "/setup/login") return "setup_login";
  if (pathname === "/setup/logout") return "setup_logout";
  if (pathname === "/setup/session/revoke-all") return "setup_session_revoke_all";
  if (pathname === "/setup/diagnostics") return "setup_diagnostics";
  if (pathname === "/setup/audit") return "setup_audit";
  if (pathname === "/setup/migration/dry-run") return "setup_migration_dry_run";
  if (pathname === "/setup/migration/apply") return "setup_migration_apply";
  if (pathname === "/setup/migration/report") return "setup_migration_report";
  if (pathname === "/setup/proposals/preview") return "setup_proposal_preview";
  if (pathname === "/setup/proposals/generate") return "setup_proposal_generate";
  if (pathname === "/setup/proposals/recover") return "setup_proposal_recover";
  if (isOwnerTransferPath(pathname)) return "owner_transfer";
  if (pathname === "/setup" || pathname.startsWith("/setup/")) return "setup_admin";
  return "unknown";
}

export function createWorker(deps: {
  storage: StoragePort;
  config?: CtxbaseConfig;
  configProvider?: ConfigProvider;
  oauthSecret: string;
  appends?: AppendExecutor;
  /** Worker env secrets/vars for owner-initiated manual proposal generation (resolved per call). */
  promotionEnv?: PromotionLlmEnv;
  /** Optional custom fetch implementation for manual proposal generation (tests). */
  promotionFetch?: typeof globalThis.fetch;
  /** Optional timeout override in ms for manual proposal generation (default 30s). */
  promotionTimeoutMs?: number;
  /** Optional input byte cap override for manual proposal generation (default 128KiB). */
  promotionMaxInputBytes?: number;
  /** Optional response byte cap override for manual proposal generation (default 1MiB). */
  promotionMaxResponseBytes?: number;
  /** Optional pre-built manual proposal generator (tests / smoke harness). */
  proposalGenerator?: ManualProposalGenerator | null;
  /** Optional background runner (used only for expired OAuth auth-code cleanup; NEVER for external LLM calls). */
  scheduleBackground?: (task: Promise<unknown>) => void;
  /** Cloudflare Workers Rate Limiting bindings (spec §3.J). */
  rateLimiters?: RateLimiterBindings;
  /** Structured logger sink (spec §4.2). */
  logger?: StructuredLogger;
  /** Optional backup/restore transfer handler hook (wired to OWNER_TRANSFER_RATE_LIMITER; full impl in Stage 10 K). */
  transferHandler?: OwnerTransferHandler;
  /** Optional custom OAuthStore (for tests / deterministic clock). */
  oauthStore?: OAuthStore;
  /** Optional explicit flag indicating whether a Durable Object binding is wired (for diagnostics). */
  hasDurableObjectBinding?: boolean;
  /** Optional clock override returning epoch ms (default Date.now). */
  now?: () => number;
}): WorkerHandle {
  const provider: ConfigProvider =
    deps.configProvider ?? new StaticConfigProvider(deps.config as CtxbaseConfig, deps.storage);
  const appends: AppendExecutor =
    deps.appends ??
    new StorageAppendExecutor(deps.storage, async () => (await provider.get()).archive);
  const proposals = new ProposalStore(deps.storage);
  const snapshots = new ProposalSnapshotStore(deps.storage);
  const onboarding = new OnboardingStore(deps.storage);
  const nowFn = deps.now ?? (() => Date.now());
  const oauthStore = deps.oauthStore ?? new OAuthStore(deps.storage, { now: nowFn });
  const warnedMissingBindings = new Set<string>();

  const resolvePromotionLlm = async (): Promise<PromotionLlmBinding> => {
    if (deps.promotionEnv) {
      return resolveManualProposalClient(deps.promotionEnv, {
        fetchImpl: deps.promotionFetch,
        timeoutMs: deps.promotionTimeoutMs,
        maxInputBytes: deps.promotionMaxInputBytes,
        maxResponseBytes: deps.promotionMaxResponseBytes,
      });
    }
    if (deps.proposalGenerator) {
      const gen = deps.proposalGenerator;
      return {
        resolution: {
          status: "ready",
          provider: gen.provider as PromotionProvider,
          model: gen.model,
          baseUrl: gen.baseUrl,
          fingerprint: gen.destinationFingerprint,
          configuredProviders: [gen.provider as PromotionProvider],
        },
        client: gen,
      };
    }
    return {
      resolution: { status: "unconfigured", configuredProviders: [] },
      client: null,
    };
  };

  const scopedLogger: StructuredLogger = (entry) => {
    if (entry.event === "rate_limit_binding_missing" && entry.bindingName) {
      if (warnedMissingBindings.has(entry.bindingName)) return;
      warnedMissingBindings.add(entry.bindingName);
    }
    emitLog(deps.logger, entry);
  };
  const auditStore = new AuditStore(deps.storage, { now: nowFn, logger: scopedLogger });

  interface RequestContext {
    snapshot: ConfigSnapshot;
    config: CtxbaseConfig;
    workerDeps: WorkerDeps;
    service: MemoryService;
    setup: SetupContext;
  }

  function contextFromSnapshot(snapshot: ConfigSnapshot, requestId: string): RequestContext {
    if (snapshot.state === "invalid" || !snapshot.combined) {
      throw (
        snapshot.error ??
        new ConfigInvalidError(
          [{ path: "$", code: "config_invalid", message: "設定が破損しています。" }],
          "r2",
        )
      );
    }
    const config = snapshot.combined;
    const workerDeps: WorkerDeps = {
      config,
      oauthSecret: deps.oauthSecret,
      recordSeen: (agentId) => provider.status.recordSeen(agentId, new Date(nowFn())),
      scheduleBackground: deps.scheduleBackground,
    };
    const service = new MemoryService(deps.storage, config, appends, () => new Date(nowFn()));
    return {
      snapshot,
      config,
      workerDeps,
      service,
      setup: {
        deps: workerDeps,
        provider,
        snapshot,
        service,
        appends,
        storage: deps.storage,
        proposals,
        snapshots,
        onboarding,
        resolvePromotionLlm,
        requestId,
        now: nowFn,
        logger: scopedLogger,
        audit: auditStore,
      },
    };
  }

  async function buildContext(requestId: string, force = false): Promise<RequestContext> {
    const snapshot = await provider.getSnapshot(force);
    return contextFromSnapshot(snapshot, requestId);
  }

  function isAgentOrOAuthSurface(pathname: string): boolean {
    return (
      pathname === "/mcp" ||
      MCP_AGENT_PATH_RE.test(pathname) ||
      pathname.startsWith("/oauth/") ||
      pathname.startsWith("/.well-known/oauth-")
    );
  }

  function failClosedConfigResponse(pathname: string, requestId: string): Response {
    if (pathname.startsWith("/oauth/")) {
      return withRequestId(
        new Response(
          JSON.stringify({
            error: "temporarily_unavailable",
            error_description: "サーバー設定に問題があるため一時停止しています。",
          }),
          { status: 503, headers: { "content-type": "application/json; charset=utf-8" } },
        ),
        requestId,
      );
    }
    if (isAgentOrOAuthSurface(pathname)) {
      // Never expose config contents, field paths, or internal failure details to agents/OAuth clients.
      return apiError(
        503,
        "service_unavailable",
        "サーバー設定に問題があるため一時停止しています。オーナーに確認を依頼してください。",
        requestId,
      );
    }
    return apiError(
      503,
      "config_invalid",
      "設定に問題があるため通常の管理操作を停止しています。オーナートークンで診断（GET /setup/diagnostics）を確認し、設定の退避または復元を行ってください。",
      requestId,
    );
  }

  async function enforceLimit(opts: {
    bucket: RateLimitBucket;
    host: string;
    routeKind: string;
    actor: string;
    requestId: string;
    method: string;
    surface: ErrorSurface;
  }): Promise<Response | null> {
    const res = await checkRateLimit({
      bindings: deps.rateLimiters,
      bucket: opts.bucket,
      host: opts.host,
      routeKind: opts.routeKind,
      actor: opts.actor,
      requestId: opts.requestId,
      method: opts.method,
      logger: scopedLogger,
    });
    if (!res.allowed) {
      return rateLimitedResponse(opts.requestId, opts.surface, res.retryAfterSeconds);
    }
    return null;
  }

  /**
   * Shared MCP route handler (spec §3.J rate-limit & body-limit order):
   * 1. Method check (405)
   * 2. Split by Authorization Bearer presence:
   *    - Absent -> PUBLIC_RATE_LIMITER -> 404 (unknown per-agent URL) or 401
   *    - Present -> NO PUBLIC_RATE_LIMITER; upfront Content-Length check (413);
   *      resolve identity -> failure counts ONLY against AUTH_RATE_LIMITER (429/401/404);
   *      success counts against MCP_RATE_LIMITER -> Content-Type + bounded JSON read ->
   *      if `tools/call` `search`, ALSO counts against EXPENSIVE_RATE_LIMITER.
   */
  async function mcpRoute(
    request: Request,
    url: URL,
    boundAgent: string | null,
    requestId: string,
  ): Promise<Response> {
    const origin = url.origin;
    const host = url.host;
    const clientIp = extractUnauthClientKey(request);
    const metadataPath = boundAgent
      ? `/.well-known/oauth-protected-resource/mcp/${boundAgent}`
      : "/.well-known/oauth-protected-resource";
    const authenticate = `Bearer resource_metadata="${origin}${metadataPath}"`;

    if (request.method !== "POST") {
      return methodNotAllowedResponse(["POST"], requestId, "mcp");
    }

    // Step A: Unauthenticated requests hit PUBLIC_RATE_LIMITER only, never read body.
    if (!hasBearerHeader(request)) {
      const limited = await enforceLimit({
        bucket: "public",
        host,
        routeKind: "mcp_unauth",
        actor: clientIp,
        requestId,
        method: request.method,
        surface: "mcp",
      });
      if (limited) return limited;

      if (boundAgent) {
        const ctx = await buildContext(requestId);
        if (!ctx.config.agents.some((a) => a.id === boundAgent)) {
          const fresh = await buildContext(requestId, true);
          if (!fresh.config.agents.some((a) => a.id === boundAgent)) {
            return notFoundResponse(requestId, "mcp");
          }
        }
      }
      return apiError(401, "unauthorized", "認証が必要です。", requestId, undefined, {
        "www-authenticate": authenticate,
      });
    }

    // Step B: Authenticated request path — NEVER capped by PUBLIC_RATE_LIMITER.
    // Upfront Content-Length check before touching R2 or reading the stream.
    assertContentLengthWithinLimit(request, BODY_LIMITS.mcp);

    let ctx = await buildContext(requestId);
    if (boundAgent && !ctx.config.agents.some((a) => a.id === boundAgent)) {
      const fresh = await buildContext(requestId, true);
      if (!fresh.config.agents.some((a) => a.id === boundAgent)) {
        const limited = await enforceLimit({
          bucket: "auth",
          host,
          routeKind: "mcp_auth_fail",
          actor: clientIp,
          requestId,
          method: request.method,
          surface: "mcp",
        });
        if (limited) return limited;
        return notFoundResponse(requestId, "mcp");
      }
      ctx = fresh;
    }

    const nowSeconds = Math.floor(nowFn() / 1000);
    const identityOpts = {
      expectedResource: boundAgent ? `${origin}/mcp/${boundAgent}` : null,
      origin,
      boundAgent,
    };
    let identity = await resolveIdentity(request, ctx.workerDeps, nowSeconds, identityOpts);
    if (!identity) {
      // A credential created moments ago (GUI token issue / config save in
      // another isolate) must not fail on this isolate's stale cache:
      // reload once, bypassing the cache, before answering 401.
      const fresh = await buildContext(requestId, true);
      if (fresh.config !== ctx.config) {
        ctx = fresh;
        identity = await resolveIdentity(request, ctx.workerDeps, nowSeconds, identityOpts);
      }
    }

    if (!identity) {
      const limited = await enforceLimit({
        bucket: "auth",
        host,
        routeKind: "mcp_auth_fail",
        actor: clientIp,
        requestId,
        method: request.method,
        surface: "mcp",
      });
      if (limited) return limited;
      return apiError(401, "unauthorized", "認証に失敗しました。", requestId, undefined, {
        "www-authenticate": authenticate,
      });
    }

    if (boundAgent && identity.id !== boundAgent) {
      const limited = await enforceLimit({
        bucket: "auth",
        host,
        routeKind: "mcp_auth_fail",
        actor: clientIp,
        requestId,
        method: request.method,
        surface: "mcp",
      });
      if (limited) return limited;
      return apiError(
        401,
        "agent_mismatch",
        `この URL（/mcp/${boundAgent}）は agent "${boundAgent}" 専用です。` +
          `提示された資格情報の名乗りは "${identity.id}" でした。` +
          "URL とトークンの組み合わせを確認してください。",
        requestId,
        undefined,
        { "www-authenticate": authenticate },
      );
    }

    // Authenticated MCP call -> apply MCP_RATE_LIMITER keyed per host + agent.
    const mcpLimited = await enforceLimit({
      bucket: "mcp",
      host,
      routeKind: "mcp",
      actor: identity.id,
      requestId,
      method: request.method,
      surface: "mcp",
    });
    if (mcpLimited) return mcpLimited;

    // Enforce Content-Type and bounded streaming read ONCE (no request.clone().json()).
    assertContentType(request, ["application/json"]);
    const rawBody = await readLimitedText(request, BODY_LIMITS.mcp);
    let parsedBody: unknown;
    try {
      parsedBody = JSON.parse(rawBody);
    } catch {
      return Response.json({
        jsonrpc: "2.0",
        id: null,
        error: { code: -32700, message: "parse error", data: { error: "parse_error", requestId } },
      });
    }

    let method: string | null = null;
    let toolName: string | null = null;
    if (typeof parsedBody === "object" && parsedBody !== null && !Array.isArray(parsedBody)) {
      const probe = parsedBody as {
        method?: unknown;
        params?: { name?: unknown };
      };
      if (typeof probe.method === "string") method = probe.method;
      if (method === "tools/call" && probe.params && typeof probe.params === "object") {
        if (typeof probe.params.name === "string") toolName = probe.params.name;
      }
    }

    // Search additionally consumes EXPENSIVE_RATE_LIMITER (spec §3.J).
    if (method === "tools/call" && toolName === "search") {
      const searchLimited = await enforceLimit({
        bucket: "expensive",
        host,
        routeKind: "mcp_search",
        actor: identity.id,
        requestId,
        method: request.method,
        surface: "mcp",
      });
      if (searchLimited) return searchLimited;
    }

    async function handleMcpActivityEvent(event: McpActivityEvent): Promise<void> {
      if (event.agent.role !== "agent") return;
      const nowMs = nowFn();
      const nowDate = new Date(nowMs);
      const nowIso = nowDate.toISOString();

      if (event.kind === "initialize") {
        await provider.status.recordAgentActivity(event.agent.id, "initialize", nowDate);
        return;
      }
      if (event.kind === "tools_list") {
        await provider.status.recordAgentActivity(event.agent.id, "seen", nowDate);
        return;
      }
      if (event.kind === "remember") {
        await provider.status.recordAgentActivity(event.agent.id, "write", nowDate);
        const ch = await onboarding.load();
        if (
          ch &&
          !ch.writeConfirmedAt &&
          !isChallengeExpired(ch, nowMs) &&
          ch.senderAgentId === event.agent.id &&
          ch.targetSection === event.section &&
          Date.parse(event.at) >= Date.parse(ch.createdAt) &&
          (await textMatchesChallengeCode(event.text, ch.codeHash))
        ) {
          const inboxTarget = isInbox(ch.targetSection);
          await onboarding.update((cur) => {
            if (!cur || cur.challengeId !== ch.challengeId || cur.writeConfirmedAt) return null;
            return {
              ...cur,
              writeConfirmedAt: nowIso,
              writeEntryId: event.entryId,
              writeMethod: "code_match",
              ...(inboxTarget
                ? {
                    readbackConfirmedAt: nowIso,
                    readbackMethod: "not_required_inbox",
                  }
                : {}),
            };
          });
          if (inboxTarget) {
            await provider.status.markAgentVerified(ch.senderAgentId, ch.challengeId, nowDate);
          }
        }
        return;
      }
      if (event.kind === "read_context") {
        await provider.status.recordAgentActivity(event.agent.id, "read", nowDate);
        const ch = await onboarding.load();
        if (
          ch &&
          canConfirmReadbackByReadContext({
            challenge: ch,
            readerAgentId: event.agent.id,
            sectionsRead: event.sections,
            nowMs,
          })
        ) {
          const updated = await onboarding.update((cur) => {
            if (!cur || cur.challengeId !== ch.challengeId || cur.readbackConfirmedAt) return null;
            return {
              ...cur,
              readbackConfirmedAt: nowIso,
              readbackAgentId: event.agent.id,
              readbackMethod: "other_agent_read_context",
            };
          });
          if (updated?.readbackConfirmedAt) {
            await Promise.all([
              provider.status.markAgentVerified(ch.senderAgentId, ch.challengeId, nowDate),
              provider.status.markAgentVerified(event.agent.id, ch.challengeId, nowDate),
            ]);
          }
        }
        return;
      }
      if (event.kind === "search") {
        await provider.status.recordAgentActivity(event.agent.id, "read", nowDate);
        const ch = await onboarding.load();
        if (
          ch &&
          (await canConfirmReadbackBySearch({
            challenge: ch,
            readerAgentId: event.agent.id,
            query: event.query,
            hitSections: event.hitSections,
            hitEntryIds: event.hitEntryIds,
            nowMs,
          }))
        ) {
          const updated = await onboarding.update((cur) => {
            if (!cur || cur.challengeId !== ch.challengeId || cur.readbackConfirmedAt) return null;
            return {
              ...cur,
              readbackConfirmedAt: nowIso,
              readbackAgentId: event.agent.id,
              readbackMethod: "other_agent_search",
            };
          });
          if (updated?.readbackConfirmedAt) {
            await Promise.all([
              provider.status.markAgentVerified(ch.senderAgentId, ch.challengeId, nowDate),
              provider.status.markAgentVerified(event.agent.id, ch.challengeId, nowDate),
            ]);
          }
        }
      }
    }

    const res = await handleMcp(request, ctx.service, identity, {
      parsedBody,
      requestId,
      onEvent: handleMcpActivityEvent,
    });
    // Spec §3.E: No automatic external LLM calls are ever triggered from MCP traffic.
    return res;
  }

  async function requireOwnerWithRateLimit(opts: {
    request: Request;
    ctx: RequestContext;
    host: string;
    bucket: "mcp" | "expensive";
    routeKind: string;
    requestId: string;
    requireCsrf?: boolean;
  }): Promise<{ ok: true; ctx: RequestContext } | { ok: false; response: Response }> {
    let effectiveCtx = opts.ctx;
    let auth = await authenticateOwner(opts.request, effectiveCtx.workerDeps);
    if (auth.kind === "expired" && auth.newerEpoch) {
      // A fresh epoch bump / login from another isolate may outpace this isolate's 3s cache:
      // reload once before rejecting as session_expired.
      const fresh = await buildContext(opts.requestId, true);
      effectiveCtx = fresh;
      auth = await authenticateOwner(opts.request, effectiveCtx.workerDeps);
    }

    if (auth.kind === "unauthenticated") {
      const clientIp = extractUnauthClientKey(opts.request);
      const authFailed = hasAuthAttemptHeader(opts.request);
      const limited = await enforceLimit({
        bucket: authFailed ? "auth" : "public",
        host: opts.host,
        routeKind: authFailed ? "auth_fail" : "public",
        actor: clientIp,
        requestId: opts.requestId,
        method: opts.request.method,
        surface: "admin",
      });
      if (limited) return { ok: false, response: limited };
      return {
        ok: false,
        response: apiError(401, "unauthorized", "オーナー認証が必要です。", opts.requestId),
      };
    }

    if (auth.kind === "expired") {
      const clientIp = extractUnauthClientKey(opts.request);
      const limited = await enforceLimit({
        bucket: "auth",
        host: opts.host,
        routeKind: "auth_fail",
        actor: clientIp,
        requestId: opts.requestId,
        method: opts.request.method,
        surface: "admin",
      });
      if (limited) return { ok: false, response: limited };
      const loginCsrf = await issueFormCsrfCookie({
        oauthSecret: effectiveCtx.workerDeps.oauthSecret,
        ownerTokenSha256: effectiveCtx.workerDeps.config.ownerTokenSha256,
        scope: "login",
      });
      return { ok: false, response: sessionExpiredResponse(opts.requestId, loginCsrf) };
    }

    if (opts.requireCsrf && auth.kind === "cookie") {
      const csrfErr = await enforceCookieCsrf(
        opts.request,
        auth,
        effectiveCtx.workerDeps,
        opts.requestId,
      );
      if (csrfErr) return { ok: false, response: csrfErr };
    }

    const limited = await enforceLimit({
      bucket: opts.bucket,
      host: opts.host,
      routeKind: opts.routeKind,
      actor: "owner",
      requestId: opts.requestId,
      method: opts.request.method,
      surface: "admin",
    });
    if (limited) return { ok: false, response: limited };

    effectiveCtx.setup.auth = auth;
    return { ok: true, ctx: effectiveCtx };
  }

  async function requireOwnerTokenWithRateLimit(opts: {
    request: Request;
    ownerHash: string;
    host: string;
    bucket: "mcp" | "expensive" | "owner_transfer";
    routeKind: string;
    requestId: string;
    unauthStatus?: 401 | 403;
  }): Promise<Response | null> {
    if (!opts.ownerHash) {
      return apiError(
        503,
        "config_invalid",
        "オーナートークンハッシュを解決できません。CTXBASE_OWNER_TOKEN_HASH を確認してください。",
        opts.requestId,
      );
    }
    if (!(await isOwnerTokenHash(opts.request, opts.ownerHash))) {
      const clientIp = extractUnauthClientKey(opts.request);
      const authFailed = hasAuthAttemptHeader(opts.request);
      const limited = await enforceLimit({
        bucket: authFailed ? "auth" : "public",
        host: opts.host,
        routeKind: authFailed ? "auth_fail" : "public",
        actor: clientIp,
        requestId: opts.requestId,
        method: opts.request.method,
        surface: "admin",
      });
      if (limited) return limited;
      if (opts.unauthStatus === 403) {
        return apiError(403, "forbidden", "オーナートークンが必要です。", opts.requestId);
      }
      return apiError(401, "unauthorized", "オーナー認証が必要です。", opts.requestId);
    }
    return enforceLimit({
      bucket: opts.bucket,
      host: opts.host,
      routeKind: opts.routeKind,
      actor: "owner",
      requestId: opts.requestId,
      method: opts.request.method,
      surface: "admin",
    });
  }

  async function dispatch(request: Request, url: URL, requestId: string): Promise<Response> {
    const origin = url.origin;
    const host = url.host;
    const pathname = url.pathname;
    const clientIp = extractUnauthClientKey(request);

    // Public health check never reads or leaks config/R2 state or raw internal errors.
    if (pathname === "/health") {
      if (request.method !== "GET") {
        return methodNotAllowedResponse(["GET"], requestId, "admin");
      }
      const limited = await enforceLimit({
        bucket: "public",
        host,
        routeKind: "health",
        actor: clientIp,
        requestId,
        method: request.method,
        surface: "admin",
      });
      if (limited) return limited;
      return Response.json({ ok: true, version: VERSION });
    }

    if (pathname === "/") {
      if (request.method !== "GET") {
        return methodNotAllowedResponse(["GET"], requestId, "admin");
      }
      const limited = await enforceLimit({
        bucket: "public",
        host,
        routeKind: "root",
        actor: clientIp,
        requestId,
        method: request.method,
        surface: "admin",
      });
      if (limited) return limited;
      return new Response(
        `ctxbase (AI共有記憶パッケージ) v${VERSION}\nMCP endpoint: /mcp（agent 専用: /mcp/<agent-id>）\nOwner export: /export\nSetup: /setup\n`,
        { headers: { "content-type": "text/plain; charset=utf-8" } },
      );
    }

    // MCP routes (split auth / unauth rate-limiting order inside mcpRoute).
    if (pathname === "/mcp") {
      return await mcpRoute(request, url, null, requestId);
    }
    const mcpAgent = MCP_AGENT_PATH_RE.exec(pathname);
    if (mcpAgent) {
      return await mcpRoute(request, url, mcpAgent[1] as string, requestId);
    }

    // Owner-token-only diagnostics & recovery routes remain available even when config is `invalid`.
    if (pathname === "/setup/diagnostics") {
      if (request.method !== "GET") {
        return methodNotAllowedResponse(["GET"], requestId, "admin");
      }
      const gate = await requireOwnerTokenWithRateLimit({
        request,
        ownerHash: provider.ownerTokenSha256(),
        host,
        bucket: "expensive",
        routeKind: "expensive",
        requestId,
      });
      if (gate) return gate;
      return await handleSetupDiagnostics(
        request,
        provider,
        deps.storage,
        resolvePromotionLlm,
        deps.rateLimiters,
        requestId,
        oauthStore,
        {
          appends,
          hasDurableObjectBinding:
            deps.hasDurableObjectBinding ?? appends instanceof DoAppendExecutor,
          audit: auditStore,
          now: nowFn,
          logger: scopedLogger,
        },
      );
    }

    if (pathname === "/setup/audit") {
      if (request.method !== "GET") {
        return methodNotAllowedResponse(["GET"], requestId, "admin");
      }
      const gate = await requireOwnerTokenWithRateLimit({
        request,
        ownerHash: provider.ownerTokenSha256(),
        host,
        bucket: "mcp",
        routeKind: "setup_audit",
        requestId,
      });
      if (gate) return gate;
      return await handleSetupAudit(request, provider, deps.storage, requestId, {
        audit: auditStore,
        now: nowFn,
        logger: scopedLogger,
      });
    }

    // Migration dry-run & report read:
    // - Owner Bearer token works even when `_system/config.json` is `invalid` (spec §3.D).
    // - Owner Cookie session works only when config is NOT `invalid`, enforcing Origin + CSRF on POST (spec §3.I).
    // - Rate-limited under EXPENSIVE_RATE_LIMITER (spec §3.J).
    if (pathname === "/setup/migration/dry-run" || pathname === "/setup/migration/report") {
      const isDryRun = pathname === "/setup/migration/dry-run";
      const expectedMethod = isDryRun ? "POST" : "GET";
      if (request.method !== expectedMethod) {
        return methodNotAllowedResponse([expectedMethod], requestId, "admin");
      }
      if (isDryRun) {
        assertContentLengthWithinLimit(request, BODY_LIMITS.configAdmin);
      }
      const ownerHash = provider.ownerTokenSha256();
      if (!ownerHash) {
        return apiError(
          503,
          "config_invalid",
          "オーナートークンハッシュを解決できません。CTXBASE_OWNER_TOKEN_HASH を確認してください。",
          requestId,
        );
      }
      const routeKind = isDryRun ? "setup_migration_dry_run" : "setup_migration_report";
      if (await isOwnerTokenHash(request, ownerHash)) {
        const limited = await enforceLimit({
          bucket: "expensive",
          host,
          routeKind,
          actor: "owner",
          requestId,
          method: request.method,
          surface: "admin",
        });
        if (limited) return limited;
      } else {
        const snap = await provider.getSnapshot(true);
        if (snap.state === "invalid") {
          const authFailed = hasAuthAttemptHeader(request);
          const limited = await enforceLimit({
            bucket: authFailed ? "auth" : "public",
            host,
            routeKind: authFailed ? "auth_fail" : "public",
            actor: clientIp,
            requestId,
            method: request.method,
            surface: "admin",
          });
          if (limited) return limited;
          return apiError(401, "unauthorized", "オーナー認証が必要です。", requestId);
        }
        const ctx = contextFromSnapshot(snap, requestId);
        const gate = await requireOwnerWithRateLimit({
          request,
          ctx,
          host,
          bucket: "expensive",
          routeKind,
          requestId,
          requireCsrf: isDryRun,
        });
        if (!gate.ok) return gate.response;
      }
      const migOpts = {
        provider,
        storage: deps.storage,
        requestId,
        now: nowFn,
        logger: scopedLogger,
        ownerVerified: true,
      };
      return isDryRun
        ? await handleSetupMigrationDryRun(request, migOpts)
        : await handleSetupMigrationReportGet(request, migOpts);
    }
    if (pathname === "/setup/recovery/config/history") {
      if (request.method !== "GET") {
        return methodNotAllowedResponse(["GET"], requestId, "admin");
      }
      const gate = await requireOwnerTokenWithRateLimit({
        request,
        ownerHash: provider.ownerTokenSha256(),
        host,
        bucket: "mcp",
        routeKind: "admin",
        requestId,
      });
      if (gate) return gate;
      return await handleSetupConfigHistory(request, provider, requestId);
    }
    if (pathname === "/setup/recovery/config") {
      if (request.method !== "POST") {
        return methodNotAllowedResponse(["POST"], requestId, "admin");
      }
      assertContentLengthWithinLimit(request, BODY_LIMITS.configAdmin);
      const gate = await requireOwnerTokenWithRateLimit({
        request,
        ownerHash: provider.ownerTokenSha256(),
        host,
        bucket: "mcp",
        routeKind: "admin",
        requestId,
      });
      if (gate) return gate;
      return await handleSetupRecoveryConfig(request, provider, requestId, {
        storage: deps.storage,
        audit: auditStore,
        now: nowFn,
        logger: scopedLogger,
      });
    }
    if (pathname === "/setup/recovery/transactions") {
      if (request.method !== "POST") {
        return methodNotAllowedResponse(["POST"], requestId, "admin");
      }
      assertContentLengthWithinLimit(request, BODY_LIMITS.configAdmin);
      const gate = await requireOwnerTokenWithRateLimit({
        request,
        ownerHash: provider.ownerTokenSha256(),
        host,
        bucket: "mcp",
        routeKind: "admin",
        requestId,
      });
      if (gate) return gate;
      return await handleSetupRecoveryTransactions(request, provider, deps.storage, appends, requestId, {
        audit: auditStore,
        now: nowFn,
        logger: scopedLogger,
      });
    }

    // Backup/restore object transfer wiring (Stage 10 K): uses OWNER_TRANSFER_RATE_LIMITER
    // (600/60s) instead of EXPENSIVE_RATE_LIMITER (30/60s) so 50+ object transfers never self-DoS.
    if (isOwnerTransferPath(pathname)) {
      const isPostTransfer =
        pathname === "/setup/restore/object" || pathname === "/setup/restore/preflight";
      const expectedMethod = isPostTransfer ? "POST" : "GET";
      if (request.method !== expectedMethod) {
        return methodNotAllowedResponse([expectedMethod], requestId, "admin");
      }
      if (isPostTransfer) {
        const limit =
          pathname === "/setup/restore/object"
            ? BODY_LIMITS.restoreObject
            : BODY_LIMITS.headerProposal;
        assertContentLengthWithinLimit(request, limit);
      }
      const gate = await requireOwnerTokenWithRateLimit({
        request,
        ownerHash: provider.ownerTokenSha256(),
        host,
        bucket: "owner_transfer",
        routeKind: "owner_transfer",
        requestId,
      });
      if (gate) return gate;
      const transferHandler = deps.transferHandler ?? handleBackupTransferRoute;
      return await transferHandler(request, {
        pathname,
        requestId,
        storage: deps.storage,
        provider,
        logger: scopedLogger,
        audit: auditStore,
        now: nowFn,
      });
    }

    // Unauthenticated static HTML shell for GET /setup carries no sensitive data (0 R2 ops).
    // Any request carrying a session cookie or Authorization header MUST go through
    // ConfigProvider below to verify config health and ownerSessionEpoch (spec §3.I).
    if (
      pathname === "/setup" &&
      request.method === "GET" &&
      !request.headers.get("authorization") &&
      !hasOwnerSessionCookie(request)
    ) {
      const limited = await enforceLimit({
        bucket: "public",
        host,
        routeKind: "public",
        actor: clientIp,
        requestId,
        method: request.method,
        surface: "admin",
      });
      if (limited) return limited;
      const loginCsrf = await issueFormCsrfCookie({
        oauthSecret: deps.oauthSecret,
        ownerTokenSha256: provider.ownerTokenSha256(),
        scope: "login",
      });
      return renderSetupPageResponse({
        authed: false,
        loginCsrfToken: loginCsrf.token,
        loginCsrfSetCookie: loginCsrf.setCookie,
      });
    }

    // Unauthenticated GET /setup/status with no credentials at all rejects immediately
    // without touching R2 or leaking config health. Any Cookie or Authorization header
    // goes through ConfigProvider below (no zero-R2 Cookie fast path, spec §3.I).
    if (
      pathname === "/setup/status" &&
      request.method === "GET" &&
      !request.headers.get("authorization") &&
      !hasOwnerSessionCookie(request)
    ) {
      const limited = await enforceLimit({
        bucket: "public",
        host,
        routeKind: "public",
        actor: clientIp,
        requestId,
        method: request.method,
        surface: "admin",
      });
      if (limited) return limited;
      return apiError(401, "unauthorized", "オーナー認証が必要です。", requestId);
    }

    if (pathname === "/setup/logout") {
      if (request.method !== "POST") {
        return methodNotAllowedResponse(["POST"], requestId, "admin");
      }
      assertContentLengthWithinLimit(request, BODY_LIMITS.login);
      if (!request.headers.get("authorization") && !hasOwnerSessionCookie(request)) {
        const limited = await enforceLimit({
          bucket: "public",
          host,
          routeKind: "public",
          actor: clientIp,
          requestId,
          method: request.method,
          surface: "admin",
        });
        if (limited) return limited;
        return apiError(401, "unauthorized", "オーナー認証が必要です。", requestId);
      }
      const ctx = await buildContext(requestId);
      const gate = await requireOwnerWithRateLimit({
        request,
        ctx,
        host,
        bucket: "mcp",
        routeKind: "admin",
        requestId,
        requireCsrf: true,
      });
      if (!gate.ok) return gate.response;
      return await handleSetupLogout(request, gate.ctx.setup);
    }

    // OAuth discovery metadata (public).
    if (pathname === "/.well-known/oauth-authorization-server") {
      if (request.method !== "GET") {
        return methodNotAllowedResponse(["GET"], requestId, "admin");
      }
      const limited = await enforceLimit({
        bucket: "public",
        host,
        routeKind: "oauth_metadata",
        actor: clientIp,
        requestId,
        method: request.method,
        surface: "admin",
      });
      if (limited) return limited;
      await buildContext(requestId);
      return Response.json(authorizationServerMetadata(origin));
    }
    if (pathname === "/.well-known/oauth-protected-resource") {
      if (request.method !== "GET") {
        return methodNotAllowedResponse(["GET"], requestId, "admin");
      }
      const limited = await enforceLimit({
        bucket: "public",
        host,
        routeKind: "oauth_metadata",
        actor: clientIp,
        requestId,
        method: request.method,
        surface: "admin",
      });
      if (limited) return limited;
      await buildContext(requestId);
      return Response.json(protectedResourceMetadata(origin));
    }
    const resourceAgent = RESOURCE_AGENT_PATH_RE.exec(pathname);
    if (resourceAgent) {
      if (request.method !== "GET") {
        return methodNotAllowedResponse(["GET"], requestId, "admin");
      }
      const limited = await enforceLimit({
        bucket: "public",
        host,
        routeKind: "oauth_metadata",
        actor: clientIp,
        requestId,
        method: request.method,
        surface: "admin",
      });
      if (limited) return limited;
      const agentId = resourceAgent[1] as string;
      const ctx = await buildContext(requestId);
      if (!ctx.config.agents.some((a) => a.id === agentId)) {
        const fresh = await buildContext(requestId, true);
        if (!fresh.config.agents.some((a) => a.id === agentId)) {
          return notFoundResponse(requestId, "admin");
        }
      }
      return Response.json(protectedResourceMetadata(origin, agentId));
    }

    // OAuth endpoints (all rate-limited under AUTH_RATE_LIMITER).
    if (pathname === "/oauth/register") {
      if (request.method !== "POST") {
        return methodNotAllowedResponse(["POST"], requestId, "oauth");
      }
      const limited = await enforceLimit({
        bucket: "auth",
        host,
        routeKind: "oauth_register",
        actor: clientIp,
        requestId,
        method: request.method,
        surface: "oauth",
      });
      if (limited) return limited;
      assertContentLengthWithinLimit(request, BODY_LIMITS.oauth);
      // Fail closed if config is invalid.
      await buildContext(requestId);
      return await handleRegister(request, oauthStore, requestId);
    }
    if (pathname === "/oauth/authorize") {
      if (request.method !== "GET" && request.method !== "POST") {
        return methodNotAllowedResponse(["GET", "POST"], requestId, "oauth");
      }
      const limited = await enforceLimit({
        bucket: "auth",
        host,
        routeKind: "oauth_authorize",
        actor: clientIp,
        requestId,
        method: request.method,
        surface: "oauth",
      });
      if (limited) return limited;
      if (request.method === "POST") {
        assertContentLengthWithinLimit(request, BODY_LIMITS.oauth);
      }
      const ctx = await buildContext(requestId, request.method === "POST");
      if (request.method === "GET") return await handleAuthorizeGet(request, ctx.workerDeps, oauthStore);
      return await handleAuthorizePost(request, ctx.workerDeps, oauthStore, requestId);
    }
    if (pathname === "/oauth/token") {
      if (request.method !== "POST") {
        return methodNotAllowedResponse(["POST"], requestId, "oauth");
      }
      const limited = await enforceLimit({
        bucket: "auth",
        host,
        routeKind: "oauth_token",
        actor: clientIp,
        requestId,
        method: request.method,
        surface: "oauth",
      });
      if (limited) return limited;
      assertContentLengthWithinLimit(request, BODY_LIMITS.oauth);
      const ctx = await buildContext(requestId, true);
      return await handleToken(request, ctx.workerDeps, oauthStore, requestId);
    }

    // Login (AUTH_RATE_LIMITER + 8 KiB body cap).
    if (pathname === "/setup/login") {
      if (request.method !== "POST") {
        return methodNotAllowedResponse(["POST"], requestId, "admin");
      }
      const limited = await enforceLimit({
        bucket: "auth",
        host,
        routeKind: "setup_login",
        actor: clientIp,
        requestId,
        method: request.method,
        surface: "admin",
      });
      if (limited) return limited;
      assertContentLengthWithinLimit(request, BODY_LIMITS.login);
      const ctx = await buildContext(requestId);
      return await handleSetupLogin(request, ctx.setup);
    }

    // Remaining setup & export routes (check method + upfront Content-Length before config load).
    const setupRouteMethodMap: Record<string, { method: "GET" | "POST"; maxBytes?: number; bucket: "mcp" | "expensive" }> = {
      "/setup": { method: "GET", bucket: "mcp" },
      "/setup/status": { method: "GET", bucket: "mcp" },
      "/setup/onboarding": { method: "GET", bucket: "mcp" },
      "/setup/onboarding/challenge": { method: "POST", maxBytes: BODY_LIMITS.configAdmin, bucket: "mcp" },
      "/setup/onboarding/confirm-write": { method: "POST", maxBytes: BODY_LIMITS.configAdmin, bucket: "mcp" },
      "/setup/onboarding/skip": { method: "POST", maxBytes: BODY_LIMITS.configAdmin, bucket: "mcp" },
      "/setup/onboarding/complete": { method: "POST", maxBytes: BODY_LIMITS.configAdmin, bucket: "mcp" },
      "/setup/session/revoke-all": { method: "POST", maxBytes: BODY_LIMITS.configAdmin, bucket: "mcp" },
      "/setup/agents": { method: "POST", maxBytes: BODY_LIMITS.configAdmin, bucket: "mcp" },
      "/setup/token-hash": { method: "POST", maxBytes: BODY_LIMITS.configAdmin, bucket: "mcp" },
      "/setup/config": { method: "POST", maxBytes: BODY_LIMITS.configAdmin, bucket: "mcp" },
      "/setup/revoke": { method: "POST", maxBytes: BODY_LIMITS.configAdmin, bucket: "mcp" },
      "/setup/blocktest": { method: "POST", maxBytes: BODY_LIMITS.blocktest, bucket: "mcp" },
      "/setup/header": { method: "POST", maxBytes: BODY_LIMITS.headerProposal, bucket: "mcp" },
      "/setup/proposals/preview": { method: "POST", maxBytes: BODY_LIMITS.configAdmin, bucket: "mcp" },
      "/setup/proposals/prompt": { method: "POST", maxBytes: BODY_LIMITS.configAdmin, bucket: "mcp" },
      "/setup/proposals/generate": { method: "POST", maxBytes: BODY_LIMITS.configAdmin, bucket: "expensive" },
      "/setup/proposals": { method: "POST", maxBytes: BODY_LIMITS.headerProposal, bucket: "mcp" },
      "/setup/proposals/approve": { method: "POST", maxBytes: BODY_LIMITS.headerProposal, bucket: "mcp" },
      "/setup/proposals/reject": { method: "POST", maxBytes: BODY_LIMITS.configAdmin, bucket: "mcp" },
      "/setup/proposals/recover": { method: "POST", maxBytes: BODY_LIMITS.configAdmin, bucket: "mcp" },
      "/setup/migration/apply": { method: "POST", maxBytes: BODY_LIMITS.configAdmin, bucket: "expensive" },
      "/setup/export": { method: "GET", bucket: "expensive" },
      "/export": { method: "GET", bucket: "expensive" },
    };

    const routeSpec = setupRouteMethodMap[pathname];
    if (routeSpec) {
      if (request.method !== routeSpec.method) {
        return methodNotAllowedResponse([routeSpec.method], requestId, "admin");
      }
      if (routeSpec.maxBytes !== undefined) {
        assertContentLengthWithinLimit(request, routeSpec.maxBytes);
      }

      const isSetupMutation = pathname.startsWith("/setup/") && request.method === "POST";
      let ctx = await buildContext(requestId, isSetupMutation);

      if (pathname === "/export") {
        // Owner token only: OAuth access tokens, agent tokens, and browser cookies are refused,
        // so /export can never become an ACL bypass for connected AIs or browsers.
        const gate = await requireOwnerTokenWithRateLimit({
          request,
          ownerHash: ctx.config.ownerTokenSha256,
          host,
          bucket: "expensive",
          routeKind: "expensive",
          requestId,
          unauthStatus: 403,
        });
        if (gate) return gate;
        const files = await ctx.service.exportAll();
        return Response.json({ exportedAt: new Date().toISOString(), files });
      }

      if (pathname === "/setup") {
        let auth = await authenticateOwner(request, ctx.workerDeps);
        if (auth.kind === "expired" && auth.newerEpoch) {
          ctx = await buildContext(requestId, true);
          auth = await authenticateOwner(request, ctx.workerDeps);
        }
        const authed = auth.kind === "bearer" || auth.kind === "cookie";
        const limited = await enforceLimit({
          bucket: authed ? "mcp" : auth.kind === "expired" ? "auth" : "public",
          host,
          routeKind: authed ? "admin" : auth.kind === "expired" ? "auth_fail" : "public",
          actor: authed ? "owner" : clientIp,
          requestId,
          method: request.method,
          surface: "admin",
        });
        if (limited) return limited;
        ctx.setup.auth = auth;
        return await handleSetupPage(request, ctx.setup);
      }

      const gate = await requireOwnerWithRateLimit({
        request,
        ctx,
        host,
        bucket: routeSpec.bucket,
        routeKind: routeSpec.bucket === "expensive" ? "expensive" : "admin",
        requestId,
        requireCsrf: isSetupMutation,
      });
      if (!gate.ok) return gate.response;
      const setupCtx = gate.ctx.setup;

      switch (pathname) {
        case "/setup/status":
          return await handleSetupStatus(request, setupCtx);
        case "/setup/onboarding":
          return await handleSetupOnboardingGet(request, setupCtx);
        case "/setup/onboarding/challenge":
          return await handleSetupOnboardingChallenge(request, setupCtx);
        case "/setup/onboarding/confirm-write":
          return await handleSetupOnboardingConfirmWrite(request, setupCtx);
        case "/setup/onboarding/skip":
          return await handleSetupOnboardingSkip(request, setupCtx);
        case "/setup/onboarding/complete":
          return await handleSetupOnboardingComplete(request, setupCtx);
        case "/setup/session/revoke-all":
          return await handleSetupSessionRevokeAll(request, setupCtx);
        case "/setup/agents":
          return await handleSetupAgents(request, setupCtx);
        case "/setup/token-hash":
          return await handleSetupTokenHash(request, setupCtx);
        case "/setup/config":
          return await handleSetupConfig(request, setupCtx);
        case "/setup/revoke":
          return await handleSetupRevoke(request, setupCtx);
        case "/setup/blocktest":
          return await handleSetupBlocktest(request, setupCtx);
        case "/setup/header":
          return await handleSetupHeader(request, setupCtx);
        case "/setup/proposals/preview":
          return await handleSetupProposalPreview(request, setupCtx);
        case "/setup/proposals/prompt":
          return await handleSetupProposalPrompt(request, setupCtx);
        case "/setup/proposals/generate":
          return await handleSetupProposalGenerate(request, setupCtx);
        case "/setup/proposals":
          return await handleSetupProposalSave(request, setupCtx);
        case "/setup/proposals/approve":
          return await handleSetupProposalApprove(request, setupCtx);
        case "/setup/proposals/reject":
          return await handleSetupProposalReject(request, setupCtx);
        case "/setup/proposals/recover":
          return await handleSetupProposalRecover(request, setupCtx);
        case "/setup/migration/apply":
          return await handleSetupMigrationApply(request, {
            provider,
            storage: deps.storage,
            requestId,
            now: nowFn,
            logger: scopedLogger,
            audit: auditStore,
            authMethod: setupCtx.auth?.kind === "cookie" ? "cookie" : "bearer",
            ownerVerified: true,
          });
        case "/setup/export":
          return await handleSetupExport(request, setupCtx);
      }
    }

    // Unknown route -> PUBLIC_RATE_LIMITER + 405 for OPTIONS (no CORS) or 404.
    const limited = await enforceLimit({
      bucket: "public",
      host,
      routeKind: "unknown",
      actor: clientIp,
      requestId,
      method: request.method,
      surface: "admin",
    });
    if (limited) return limited;
    if (request.method === "OPTIONS") {
      return methodNotAllowedResponse(["GET", "POST"], requestId, "admin");
    }
    return notFoundResponse(requestId, "admin");
  }

  async function fetch(request: Request): Promise<Response> {
    const requestId = generateRequestId();
    const startedAt = Date.now();
    const url = new URL(request.url);
    const surface = surfaceForPath(url.pathname);
    const routeKind = routeKindForPath(url.pathname);

    let response: Response;
    try {
      response = await dispatch(request, url, requestId);
    } catch (err) {
      if (err instanceof HttpRequestError) {
        response = httpRequestErrorResponse(err, requestId, surface);
      } else if (err instanceof ConfigInvalidError) {
        response = failClosedConfigResponse(url.pathname, requestId);
      } else if (
        err instanceof StorageUnavailableError ||
        err instanceof TransactionInvalidError ||
        err instanceof TransactionConflictError
      ) {
        response = apiError(503, err.code, err.message, requestId, {
          ...(err instanceof TransactionConflictError
            ? { section: err.section, operationId: err.operationId, conflictKey: err.conflictKey }
            : {}),
          ...(err instanceof TransactionInvalidError ? { section: err.section, key: err.key } : {}),
          ...(err instanceof StorageUnavailableError ? { hasPendingJournal: err.hasPendingJournal } : {}),
        });
      } else {
        // Log only §4.2 safe metadata — NEVER err.message, stack, body, headers, secrets, or IP.
        emitLog(deps.logger, {
          level: "error",
          event: "internal_error",
          requestId,
          routeKind,
          method: request.method,
          status: 500,
          errorCode: "internal_error",
          durationMs: Date.now() - startedAt,
          errorName: err instanceof Error ? err.name : "UnknownError",
        });
        response = internalErrorResponse(requestId, surface);
      }
    }
    return applySecurityHeaders(response, { url, requestId });
  }

  return { fetch };
}

const isolateConfigCache: ConfigCacheBox = { entry: null };

export default {
  async fetch(request: Request, env: Env, execCtx?: ExecutionContext): Promise<Response> {
    const storage = new R2Storage(env.CTXBASE_R2);
    const provider = new StorageConfigProvider(storage, {
      legacyConfigJson: env.CTXBASE_CONFIG ?? null,
      ownerTokenHash: env.CTXBASE_OWNER_TOKEN_HASH ?? null,
      sharedCache: isolateConfigCache,
    });
    const appends = env.SECTION_APPENDER
      ? new DoAppendExecutor(env.SECTION_APPENDER, async () => (await provider.get()).archive)
      : undefined;
    const worker = createWorker({
      storage,
      configProvider: provider,
      oauthSecret: env.CTXBASE_OAUTH_SECRET,
      appends,
      promotionEnv: env,
      scheduleBackground: execCtx ? (task) => execCtx.waitUntil(task) : undefined,
      rateLimiters: {
        PUBLIC_RATE_LIMITER: env.PUBLIC_RATE_LIMITER,
        AUTH_RATE_LIMITER: env.AUTH_RATE_LIMITER,
        MCP_RATE_LIMITER: env.MCP_RATE_LIMITER,
        EXPENSIVE_RATE_LIMITER: env.EXPENSIVE_RATE_LIMITER,
        OWNER_TRANSFER_RATE_LIMITER: env.OWNER_TRANSFER_RATE_LIMITER,
      },
    });
    return worker.fetch(request);
  },
};
