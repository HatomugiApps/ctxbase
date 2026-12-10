// ctxbase worker entrypoint: routing, auth, and adapter wiring.
//
// Routes:
//   POST /mcp                                  MCP endpoint (agent Bearer or OAuth access token)
//   POST /mcp/<agent-id>                       per-agent MCP endpoint: the URL fixes the caller's
//                                              provenance; mismatched credentials are a loud 401
//   GET  /export                               owner-only full export (owner token only)
//   GET  /setup , GET /setup/status            owner setup screen + status JSON (v0.1.1, GUI in v0.2)
//   POST /setup/login | /setup/logout          owner browser session (v0.2)
//   POST /setup/agents | /setup/token-hash | /setup/config | /setup/revoke | /setup/blocktest | /setup/header
//   POST /setup/proposals | /setup/proposals/prompt | /setup/proposals/generate | /setup/proposals/approve | /setup/proposals/reject
//   GET  /setup/export                         owner-only export for the GUI (v0.2)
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
  ProposalStaleError,
  ProposalStore,
  ReservedStructureError,
  StorageAppendExecutor,
  StorageUnavailableError,
  TransactionConflictError,
  TransactionInvalidError,
  VERSION,
  ValidationError,
  isValidEntryId,
  sha256Hex,
  validateProposedHeader,
  validateSectionName,
  type AppendExecutor,
  type AppendResultSummary,
  type ArchiveOptions,
  type CtxbaseConfig,
  type Entry,
  type HeaderUpdateOptions,
  type HeaderUpdateSummary,
  type PromotionProposal,
  type ProposalApproveResult,
  type ProposalRejectResult,
  type ProposalSaveOptions,
  type RecoverTransactionResult,
  type ReservedStructureReason,
  type StoragePort,
} from "../core/index.js";
import { SectionAppender } from "./append-do.js";
import {
  StaticConfigProvider,
  StorageConfigProvider,
  resolveIdentity,
  type ConfigCacheBox,
  type ConfigProvider,
  type ConfigSnapshot,
  type WorkerDeps,
} from "./config.js";
import { isOwnerToken } from "./config.js";
import { handleMcp } from "./mcp.js";
import {
  authorizationServerMetadata,
  handleAuthorizeGet,
  handleAuthorizePost,
  handleRegister,
  handleToken,
  protectedResourceMetadata,
} from "./oauth.js";
import {
  resolveProposalGenerator,
  type PromotionLlmEnv,
  type ProposalGenerator,
} from "./promotion-llm.js";
import { hasOwnerSession } from "./session.js";
import {
  buildPreviewResponse,
  buildStatus,
  handleSetupAgents,
  handleSetupBlocktest,
  handleSetupConfig,
  handleSetupConfigHistory,
  handleSetupDiagnostics,
  handleSetupExport,
  handleSetupHeader,
  handleSetupLogin,
  handleSetupLogout,
  handleSetupPage,
  handleSetupProposalApprove,
  handleSetupProposalGenerate,
  handleSetupProposalPrompt,
  handleSetupProposalReject,
  handleSetupProposalSave,
  handleSetupRecoveryConfig,
  handleSetupRecoveryTransactions,
  handleSetupRevoke,
  handleSetupStatus,
  handleSetupTokenHash,
  renderSetupPageResponse,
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
}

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
      onlyIfAbsent: opts?.onlyIfAbsent,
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

export function createWorker(deps: {
  storage: StoragePort;
  config?: CtxbaseConfig;
  configProvider?: ConfigProvider;
  oauthSecret: string;
  appends?: AppendExecutor;
  proposalGenerator?: ProposalGenerator | null;
  /** Optional background runner (Cloudflare ExecutionContext.waitUntil in production). */
  scheduleBackground?: (task: Promise<unknown>) => void;
}): WorkerHandle {
  const provider: ConfigProvider =
    deps.configProvider ?? new StaticConfigProvider(deps.config as CtxbaseConfig, deps.storage);
  const appends: AppendExecutor =
    deps.appends ??
    new StorageAppendExecutor(deps.storage, async () => (await provider.get()).archive);
  const proposals = new ProposalStore(deps.storage);

  interface RequestContext {
    snapshot: ConfigSnapshot;
    config: CtxbaseConfig;
    workerDeps: WorkerDeps;
    service: MemoryService;
    setup: SetupContext;
  }

  function contextFromSnapshot(snapshot: ConfigSnapshot): RequestContext {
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
      recordSeen: (agentId) => provider.status.recordSeen(agentId),
    };
    const service = new MemoryService(deps.storage, config, appends);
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
        proposalGenerator: deps.proposalGenerator ?? null,
      },
    };
  }

  async function buildContext(force = false): Promise<RequestContext> {
    const snapshot = await provider.getSnapshot(force);
    return contextFromSnapshot(snapshot);
  }

  function isAgentOrOAuthSurface(pathname: string): boolean {
    return (
      pathname === "/mcp" ||
      MCP_AGENT_PATH_RE.test(pathname) ||
      pathname.startsWith("/oauth/") ||
      pathname.startsWith("/.well-known/oauth-")
    );
  }

  function failClosedConfigResponse(pathname: string): Response {
    if (isAgentOrOAuthSurface(pathname)) {
      // Never expose config contents, field paths, or internal failure details to agents/OAuth clients.
      return Response.json(
        {
          error: "service_unavailable",
          message: "サーバー設定に問題があるため一時停止しています。オーナーに確認を依頼してください。",
        },
        { status: 503 },
      );
    }
    return Response.json(
      {
        error: "config_invalid",
        message:
          "設定に問題があるため通常の管理操作を停止しています。オーナートークンで診断（GET /setup/diagnostics）を確認し、設定の退避または復元を行ってください。",
      },
      { status: 503 },
    );
  }

  /**
   * Shared MCP route handler. When `boundAgent` is set (per-agent URL), the
   * authenticated identity must be exactly that agent: anything else —
   * another agent's token, an OAuth token issued for a different agent, even
   * the owner token — is a 401 with an explicit mismatch message, never a
   * silent fallback to the credential's own identity.
   */
  async function mcpRoute(
    request: Request,
    origin: string,
    boundAgent: string | null,
    initial: RequestContext,
  ): Promise<Response> {
    const nowSeconds = Math.floor(Date.now() / 1000);
    let ctx = initial;
    let identity = await resolveIdentity(request, ctx.workerDeps, nowSeconds);
    if (!identity) {
      // A credential created moments ago (GUI token issue / config save in
      // another isolate) must not fail on this isolate's stale cache:
      // reload once, bypassing the cache, before answering 401.
      const fresh = await buildContext(true);
      if (fresh.config !== ctx.config) {
        ctx = fresh;
        identity = await resolveIdentity(request, ctx.workerDeps, nowSeconds);
      }
    }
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
    // Connection detection for the setup GUI: a successful initialize or
    // tools/list marks the agent as seen — no test write is ever required.
    let method: string | null = null;
    let toolName: string | null = null;
    let toolSection: string | null = null;
    try {
      const probe = (await request.clone().json()) as {
        method?: unknown;
        params?: { name?: unknown; arguments?: { section?: unknown } };
      };
      if (typeof probe.method === "string") method = probe.method;
      if (method === "tools/call" && probe.params && typeof probe.params === "object") {
        if (typeof probe.params.name === "string") toolName = probe.params.name;
        if (
          probe.params.arguments &&
          typeof probe.params.arguments === "object" &&
          typeof probe.params.arguments.section === "string"
        ) {
          toolSection = probe.params.arguments.section;
        }
      }
    } catch {
      // unparseable bodies are handleMcp's problem, not the heartbeat's
    }
    const res = await handleMcp(request, ctx.service, identity);
    if (
      res.status === 200 &&
      identity.role === "agent" &&
      (method === "initialize" || method === "tools/list")
    ) {
      await provider.status.recordSeen(identity.id);
    }
    // Zero-touch background maintenance: when entries accumulate past half of
    // archive.maxEntries and an LLM generator is configured, pre-draft a
    // summary proposal in `_system/proposals/<section>.json` off the response
    // path. Never mutates `spaces/*` — owner approval remains mandatory.
    if (
      res.status === 200 &&
      method === "tools/call" &&
      toolName === "remember" &&
      toolSection &&
      toolSection !== "inbox" &&
      deps.proposalGenerator &&
      deps.scheduleBackground
    ) {
      const section = toolSection;
      const generator = deps.proposalGenerator;
      deps.scheduleBackground(
        (async () => {
          try {
            validateSectionName(section);
            const threshold = Math.max(10, Math.floor(ctx.config.archive.maxEntries * 0.5));
            const { formatVersion, header, entries } = await ctx.service.sectionFile(section);
            if (formatVersion !== 2) return;
            if (entries.length < threshold) return;
            if (await proposals.get(section)) return;
            const sourceEntryIds = entries.map((e) => e.id).filter((id): id is string => isValidEntryId(id));
            if (sourceEntryIds.length !== entries.length) return;
            const draft = await generator.generate({ section, header, entries });
            validateProposedHeader(draft.proposedHeader);
            if (await proposals.get(section)) return;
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
            await appends.saveProposal(section, proposal, {
              expectedHeaderSha256: proposal.baseHeaderSha256,
              onlyIfAbsent: true,
            });
          } catch {
            // best-effort background draft; never impacts MCP callers
          }
        })(),
      );
    }
    return res;
  }

  async function fetch(request: Request): Promise<Response> {
    const url = new URL(request.url);
    const origin = url.origin;
    try {
      // Public health check never reads or leaks config/R2 state.
      if (url.pathname === "/health" && request.method === "GET") {
        return new Response("ok");
      }

      // Owner-token-only diagnostics & config recovery routes remain available
      // even when `_system/config.json` or legacy config is `invalid`.
      if (url.pathname === "/setup/diagnostics") {
        if (request.method !== "GET") return new Response("not found", { status: 404 });
        return await handleSetupDiagnostics(request, provider, deps.storage, deps.proposalGenerator);
      }
      if (url.pathname === "/setup/recovery/config/history") {
        if (request.method !== "GET") return new Response("not found", { status: 404 });
        return await handleSetupConfigHistory(request, provider);
      }
      if (url.pathname === "/setup/recovery/config") {
        if (request.method !== "POST") return new Response("not found", { status: 404 });
        return await handleSetupRecoveryConfig(request, provider);
      }
      if (url.pathname === "/setup/recovery/transactions") {
        if (request.method !== "POST") return new Response("not found", { status: 404 });
        return await handleSetupRecoveryTransactions(request, provider, deps.storage, appends);
      }

      // Static HTML shell for /setup carries no sensitive data or memory content.
      if (url.pathname === "/setup" && request.method === "GET" && !request.headers.get("authorization")) {
        const authed = await hasOwnerSession(request, deps.oauthSecret);
        return renderSetupPageResponse(authed);
      }

      // All /setup/status* routes (including ?preview=...) MUST validate config state
      // via ConfigProvider so corrupt config never leaks memory content through a fast path.
      if (
        url.pathname === "/setup/status" &&
        request.method === "GET" &&
        !request.headers.get("authorization")
      ) {
        if (!(await hasOwnerSession(request, deps.oauthSecret))) {
          return Response.json({ error: "unauthorized" }, { status: 401 });
        }
        if (url.searchParams.has("preview")) {
          const snap = await provider.getSnapshot();
          if (snap.state === "invalid") {
            return failClosedConfigResponse(url.pathname);
          }
          return await buildPreviewResponse(deps.storage, url.searchParams.get("preview") ?? "", appends);
        }
        const isLiteOrBoot =
          url.searchParams.get("lite") === "1" || url.searchParams.get("boot") === "1";
        if (isLiteOrBoot) {
          const [ctxFast, preloadedStatus] = await Promise.all([
            buildContext(),
            provider.status.loadStatus(),
          ]);
          return await handleSetupStatus(request, ctxFast.setup, preloadedStatus);
        }
        const [ctxFast, preloadedStatus, rawSpaceKeys, preloadedProposals] = await Promise.all([
          buildContext(),
          provider.status.loadStatus(),
          deps.storage.list("spaces/"),
          proposals.list(),
        ]);
        return Response.json(
          await buildStatus(
            ctxFast.setup,
            ctxFast.snapshot.system ?? (await provider.getSystem()),
            preloadedStatus,
            rawSpaceKeys,
            preloadedProposals,
          ),
        );
      }
      if (url.pathname === "/setup/logout" && request.method === "POST") {
        return await handleSetupLogout(request, {} as SetupContext);
      }

      const isSetupMutation =
        url.pathname.startsWith("/setup/") &&
        request.method === "POST" &&
        url.pathname !== "/setup/login";
      const ctx = await buildContext(isSetupMutation);
      const agentExists = (c: RequestContext, id: string) => c.config.agents.some((a) => a.id === id);

      const mcpAgent = MCP_AGENT_PATH_RE.exec(url.pathname);
      if (mcpAgent) {
        const agentId = mcpAgent[1] as string;
        if (!agentExists(ctx, agentId)) {
          const fresh = await buildContext(true);
          if (!agentExists(fresh, agentId)) return new Response("not found", { status: 404 });
          return await mcpRoute(request, origin, agentId, fresh);
        }
        return await mcpRoute(request, origin, agentId, ctx);
      }
      const resourceAgent = RESOURCE_AGENT_PATH_RE.exec(url.pathname);
      if (resourceAgent) {
        const agentId = resourceAgent[1] as string;
        if (!agentExists(ctx, agentId)) {
          const fresh = await buildContext(true);
          if (!agentExists(fresh, agentId)) return new Response("not found", { status: 404 });
        }
        return Response.json(protectedResourceMetadata(origin, agentId));
      }
      if (url.pathname === "/setup") {
        if (request.method !== "GET") return new Response("not found", { status: 404 });
        return await handleSetupPage(request, ctx.setup);
      }
      if (url.pathname === "/setup/status") {
        if (request.method !== "GET") return new Response("not found", { status: 404 });
        return await handleSetupStatus(request, ctx.setup);
      }
      if (url.pathname === "/setup/login") {
        if (request.method !== "POST") return new Response("not found", { status: 404 });
        return await handleSetupLogin(request, ctx.setup);
      }
      if (url.pathname === "/setup/logout") {
        if (request.method !== "POST") return new Response("not found", { status: 404 });
        return await handleSetupLogout(request, ctx.setup);
      }
      if (url.pathname === "/setup/agents") {
        if (request.method !== "POST") return new Response("not found", { status: 404 });
        return await handleSetupAgents(request, ctx.setup);
      }
      if (url.pathname === "/setup/token-hash") {
        if (request.method !== "POST") return new Response("not found", { status: 404 });
        return await handleSetupTokenHash(request, ctx.setup);
      }
      if (url.pathname === "/setup/config") {
        if (request.method !== "POST") return new Response("not found", { status: 404 });
        return await handleSetupConfig(request, ctx.setup);
      }
      if (url.pathname === "/setup/revoke") {
        if (request.method !== "POST") return new Response("not found", { status: 404 });
        return await handleSetupRevoke(request, ctx.setup);
      }
      if (url.pathname === "/setup/blocktest") {
        if (request.method !== "POST") return new Response("not found", { status: 404 });
        return await handleSetupBlocktest(request, ctx.setup);
      }
      if (url.pathname === "/setup/header") {
        if (request.method !== "POST") return new Response("not found", { status: 404 });
        return await handleSetupHeader(request, ctx.setup);
      }
      if (url.pathname === "/setup/proposals/prompt") {
        if (request.method !== "POST") return new Response("not found", { status: 404 });
        return await handleSetupProposalPrompt(request, ctx.setup);
      }
      if (url.pathname === "/setup/proposals/generate") {
        if (request.method !== "POST") return new Response("not found", { status: 404 });
        return await handleSetupProposalGenerate(request, ctx.setup);
      }
      if (url.pathname === "/setup/proposals") {
        if (request.method !== "POST") return new Response("not found", { status: 404 });
        return await handleSetupProposalSave(request, ctx.setup);
      }
      if (url.pathname === "/setup/proposals/approve") {
        if (request.method !== "POST") return new Response("not found", { status: 404 });
        return await handleSetupProposalApprove(request, ctx.setup);
      }
      if (url.pathname === "/setup/proposals/reject") {
        if (request.method !== "POST") return new Response("not found", { status: 404 });
        return await handleSetupProposalReject(request, ctx.setup);
      }
      if (url.pathname === "/setup/export") {
        if (request.method !== "GET") return new Response("not found", { status: 404 });
        return await handleSetupExport(request, ctx.setup);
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
          if (request.method === "GET") return await handleAuthorizeGet(request, ctx.workerDeps);
          if (request.method === "POST") return await handleAuthorizePost(request, ctx.workerDeps);
          break;
        case "/oauth/token":
          if (request.method !== "POST") break;
          return await handleToken(request, ctx.workerDeps);
        case "/mcp":
          return await mcpRoute(request, origin, null, ctx);
        case "/export": {
          if (request.method !== "GET") break;
          // Owner token only: OAuth access tokens and agent tokens are refused,
          // so /export can never become an ACL bypass for connected AIs.
          if (!(await isOwnerToken(request, ctx.workerDeps))) {
            return new Response("forbidden", { status: 403 });
          }
          const files = await ctx.service.exportAll();
          return Response.json({ exportedAt: new Date().toISOString(), files });
        }
      }
      return new Response("not found", { status: 404 });
    } catch (err) {
      if (err instanceof ConfigInvalidError) {
        return failClosedConfigResponse(url.pathname);
      }
      if (
        err instanceof StorageUnavailableError ||
        err instanceof TransactionInvalidError ||
        err instanceof TransactionConflictError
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
      return Response.json(
        { error: "internal_error", message: err instanceof Error ? err.message : String(err) },
        { status: 500 },
      );
    }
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
      proposalGenerator: resolveProposalGenerator(env),
      scheduleBackground: execCtx ? (task) => execCtx.waitUntil(task) : undefined,
    });
    return worker.fetch(request);
  },
};
