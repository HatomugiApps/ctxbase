// Built-in LLM client strictly for owner-initiated manual promotion-proposal generation.
//
// Zero external dependencies (standard fetch only). Supports Gemini, Anthropic,
// and OpenAI with:
// - Per-call destination resolution (provider, single fixed model, validated HTTPS base URL)
// - Ambiguous-provider refusal when multiple API keys exist without PROMOTION_PROVIDER
// - No model fallback, no automatic retries, no background/automatic entrypoints
// - 128 KiB input limit (refused before sending), 30s AbortController timeout,
//   1 MiB bounded response body reading
// - Sanitized error codes only (never leaks raw upstream error bodies, API keys, or prompts)

import {
  CtxbaseError,
  MAX_PROPOSAL_INPUT_BYTES,
  MAX_PROPOSAL_RESPONSE_BYTES,
  PROPOSAL_LLM_TIMEOUT_MS,
  byteLength,
  hasDisallowedControlChars,
  parseProposalOutput,
  sha256Hex,
  type GeneratedProposalDraft,
} from "../core/index.js";

export type PromotionProvider = "gemini" | "anthropic" | "openai";

export type PromotionLlmErrorCode =
  | "llm_not_configured"
  | "ambiguous_provider"
  | "invalid_provider"
  | "invalid_base_url"
  | "invalid_model"
  | "destination_changed"
  | "input_too_large"
  | "timeout"
  | "provider_http_429"
  | "provider_http_5xx"
  | "provider_http_4xx"
  | "response_too_large"
  | "invalid_response"
  | "network_error";

export class PromotionLlmError extends CtxbaseError {
  readonly httpStatus: number;
  /** False when stopped before contacting any external LLM; true when a request was sent and failed. */
  readonly sent: boolean;

  constructor(code: PromotionLlmErrorCode, httpStatus: number, sent: boolean, message: string) {
    super(code, message);
    this.httpStatus = httpStatus;
    this.sent = sent;
  }
}

export interface PromotionLlmEnv {
  PROMOTION_PROVIDER?: string;
  PROMOTION_MODEL?: string;
  GEMINI_API_KEY?: string;
  GEMINI_MODEL?: string;
  GEMINI_BASE_URL?: string;
  OPENAI_API_KEY?: string;
  OPENAI_MODEL?: string;
  OPENAI_BASE_URL?: string;
  ANTHROPIC_API_KEY?: string;
  ANTHROPIC_MODEL?: string;
  ANTHROPIC_BASE_URL?: string;
}

export interface ResolvedPromotionDestination {
  status: "ready";
  provider: PromotionProvider;
  model: string;
  baseUrl: string;
  fingerprint: string;
  configuredProviders: PromotionProvider[];
}

export type PromotionDestinationResolution =
  | ResolvedPromotionDestination
  | {
      status: "unconfigured";
      configuredProviders: PromotionProvider[];
    }
  | {
      status: "ambiguous_provider";
      configuredProviders: PromotionProvider[];
      message: string;
    }
  | {
      status: "invalid_config";
      code: "invalid_provider" | "invalid_base_url" | "invalid_model";
      configuredProviders: PromotionProvider[];
      message: string;
    };

export interface ManualProposalGenerator {
  readonly provider: string;
  readonly model: string;
  readonly baseUrl: string;
  readonly destinationFingerprint: string;
  generateFromPrompt(input: {
    section: string;
    prompt: string;
    snapshotId: string;
  }): Promise<GeneratedProposalDraft>;
}

export const DEFAULT_GEMINI_MODEL = "gemini-3.8-flash";
export const DEFAULT_GEMINI_BASE_URL = "https://generativelanguage.googleapis.com/v1beta";
export const DEFAULT_OPENAI_MODEL = "gpt-4.1-mini";
export const DEFAULT_OPENAI_BASE_URL = "https://api.openai.com/v1";
export const DEFAULT_ANTHROPIC_MODEL = "claude-sonnet-4-5";
export const DEFAULT_ANTHROPIC_BASE_URL = "https://api.anthropic.com/v1";

const VALID_PROVIDERS = new Set<PromotionProvider>(["gemini", "anthropic", "openai"]);

/**
 * Compute the stable destination fingerprint bound between preview and generate.
 */
export async function computeDestinationFingerprint(dest: {
  provider: string;
  model: string;
  baseUrl: string;
}): Promise<string> {
  return sha256Hex(JSON.stringify([dest.provider, dest.model, dest.baseUrl]));
}

/**
 * Strictly validate an external LLM base URL (spec §3.E):
 * - HTTPS only (no HTTP, even for localhost)
 * - No userinfo (username / password)
 * - No query string
 * - No fragment
 */
export function validatePromotionBaseUrl(raw: string): { ok: true; baseUrl: string } | { ok: false; message: string } {
  const trimmed = raw.trim();
  if (!trimmed || hasDisallowedControlChars(trimmed)) {
    return { ok: false, message: "送信先 base URL が空または不正な文字を含んでいます。" };
  }
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    return { ok: false, message: "送信先 base URL の形式が不正です。" };
  }
  if (parsed.protocol !== "https:") {
    return { ok: false, message: "送信先 base URL は HTTPS のみ許可されています。" };
  }
  if (parsed.username !== "" || parsed.password !== "") {
    return { ok: false, message: "送信先 base URL に認証情報（userinfo）を含めることはできません。" };
  }
  if (parsed.search !== "" || trimmed.includes("?")) {
    return { ok: false, message: "送信先 base URL にクエリ文字列を含めることはできません。" };
  }
  if (parsed.hash !== "" || trimmed.includes("#")) {
    return { ok: false, message: "送信先 base URL にフラグメント（#）を含めることはできません。" };
  }
  if (!parsed.hostname) {
    return { ok: false, message: "送信先 base URL にホスト名が指定されていません。" };
  }
  const normalized = `${parsed.origin}${parsed.pathname}`.replace(/\/+$/, "");
  return { ok: true, baseUrl: normalized };
}

function validateModelName(raw: string): { ok: true; model: string } | { ok: false; message: string } {
  const trimmed = raw.trim();
  if (
    !trimmed ||
    trimmed.length > 128 ||
    hasDisallowedControlChars(trimmed) ||
    /[\s/?#]/.test(trimmed)
  ) {
    return { ok: false, message: "送信先モデル名の形式が不正です。" };
  }
  return { ok: true, model: trimmed };
}

function listConfiguredProviders(env: PromotionLlmEnv): PromotionProvider[] {
  const out: PromotionProvider[] = [];
  if (typeof env.GEMINI_API_KEY === "string" && env.GEMINI_API_KEY.trim().length > 0) out.push("gemini");
  if (typeof env.ANTHROPIC_API_KEY === "string" && env.ANTHROPIC_API_KEY.trim().length > 0) out.push("anthropic");
  if (typeof env.OPENAI_API_KEY === "string" && env.OPENAI_API_KEY.trim().length > 0) out.push("openai");
  return out;
}

/**
 * Determine the exact external LLM destination on every call (spec §3.E).
 * When multiple API keys exist and PROMOTION_PROVIDER is unset, refuses with
 * `ambiguous_provider` rather than picking a provider by priority.
 */
export async function resolvePromotionDestination(
  env: PromotionLlmEnv,
): Promise<PromotionDestinationResolution> {
  const configuredProviders = listConfiguredProviders(env);
  const explicitRaw = typeof env.PROMOTION_PROVIDER === "string" ? env.PROMOTION_PROVIDER.trim().toLowerCase() : "";

  let provider: PromotionProvider;
  if (explicitRaw) {
    if (!VALID_PROVIDERS.has(explicitRaw as PromotionProvider)) {
      return {
        status: "invalid_config",
        code: "invalid_provider",
        configuredProviders,
        message: 'PROMOTION_PROVIDER は "gemini"、"anthropic"、"openai" のいずれかを指定してください。',
      };
    }
    provider = explicitRaw as PromotionProvider;
    if (!configuredProviders.includes(provider)) {
      return { status: "unconfigured", configuredProviders };
    }
  } else {
    if (configuredProviders.length === 0) {
      return { status: "unconfigured", configuredProviders };
    }
    if (configuredProviders.length > 1) {
      return {
        status: "ambiguous_provider",
        configuredProviders,
        message: `複数の LLM API キーが設定されているため送信先を自動で選べません（設定済み: ${configuredProviders.join(", ")}）。PROMOTION_PROVIDER を明示的に指定してください。`,
      };
    }
    provider = configuredProviders[0]!;
  }

  let rawModel: string;
  let rawBaseUrl: string;
  if (provider === "gemini") {
    rawModel = env.PROMOTION_MODEL?.trim() || env.GEMINI_MODEL?.trim() || DEFAULT_GEMINI_MODEL;
    rawBaseUrl = env.GEMINI_BASE_URL?.trim() || DEFAULT_GEMINI_BASE_URL;
  } else if (provider === "anthropic") {
    rawModel = env.PROMOTION_MODEL?.trim() || env.ANTHROPIC_MODEL?.trim() || DEFAULT_ANTHROPIC_MODEL;
    rawBaseUrl = env.ANTHROPIC_BASE_URL?.trim() || DEFAULT_ANTHROPIC_BASE_URL;
  } else {
    rawModel = env.PROMOTION_MODEL?.trim() || env.OPENAI_MODEL?.trim() || DEFAULT_OPENAI_MODEL;
    rawBaseUrl = env.OPENAI_BASE_URL?.trim() || DEFAULT_OPENAI_BASE_URL;
  }

  const modelCheck = validateModelName(rawModel);
  if (!modelCheck.ok) {
    return {
      status: "invalid_config",
      code: "invalid_model",
      configuredProviders,
      message: modelCheck.message,
    };
  }
  const urlCheck = validatePromotionBaseUrl(rawBaseUrl);
  if (!urlCheck.ok) {
    return {
      status: "invalid_config",
      code: "invalid_base_url",
      configuredProviders,
      message: urlCheck.message,
    };
  }

  const fingerprint = await computeDestinationFingerprint({
    provider,
    model: modelCheck.model,
    baseUrl: urlCheck.baseUrl,
  });

  return {
    status: "ready",
    provider,
    model: modelCheck.model,
    baseUrl: urlCheck.baseUrl,
    fingerprint,
    configuredProviders,
  };
}

/**
 * Invoke fetch without binding it to a client instance.
 *
 * In Cloudflare Workers (workerd), calling the global `fetch` as a method on
 * another object (e.g. `this.fetchImpl(...)`) throws:
 *   TypeError: Illegal invocation: function called with incorrect `this` reference.
 */
function invokeFetch(
  fetchImpl: typeof fetch | undefined,
  input: Parameters<typeof fetch>[0],
  init?: Parameters<typeof fetch>[1],
): ReturnType<typeof fetch> {
  if (!fetchImpl || fetchImpl === globalThis.fetch) {
    return globalThis.fetch(input, init);
  }
  return fetchImpl(input, init);
}

/**
 * Read an HTTP response body while enforcing a hard UTF-8 byte ceiling (1 MiB).
 * Cancels the stream immediately if the ceiling is exceeded.
 */
async function readBoundedResponseText(res: Response, maxBytes: number): Promise<string> {
  const cl = res.headers.get("content-length");
  if (cl !== null && cl.trim() !== "") {
    const declared = Number(cl);
    if (Number.isFinite(declared) && declared > maxBytes) {
      await res.body?.cancel().catch(() => {});
      throw new PromotionLlmError(
        "response_too_large",
        502,
        true,
        "外部AIからの応答サイズが上限（1MiB）を超えたため打ち切りました。自動再試行は行っていません。",
      );
    }
  }

  if (!res.body) {
    const text = await res.text();
    if (byteLength(text) > maxBytes) {
      throw new PromotionLlmError(
        "response_too_large",
        502,
        true,
        "外部AIからの応答サイズが上限（1MiB）を超えたため打ち切りました。自動再試行は行っていません。",
      );
    }
    return text;
  }

  const reader = res.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (!value) continue;
      total += value.byteLength;
      if (total > maxBytes) {
        await reader.cancel().catch(() => {});
        throw new PromotionLlmError(
          "response_too_large",
          502,
          true,
          "外部AIからの応答サイズが上限（1MiB）を超えたため打ち切りました。自動再試行は行っていません。",
        );
      }
      chunks.push(value);
    }
  } catch (err) {
    if (err instanceof PromotionLlmError) throw err;
    throw new PromotionLlmError(
      "network_error",
      502,
      true,
      "外部AIからの応答受信中に通信エラーが発生しました。自動再試行は行っていません。",
    );
  } finally {
    reader.releaseLock();
  }

  const merged = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    merged.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return new TextDecoder("utf-8").decode(merged);
}

function classifyHttpError(status: number): PromotionLlmError {
  if (status === 429) {
    return new PromotionLlmError(
      "provider_http_429",
      502,
      true,
      "外部AIからレート制限（HTTP 429）が返されました。時間をおいて手動で再実行してください（自動再試行は行っていません）。",
    );
  }
  if (status >= 500) {
    return new PromotionLlmError(
      "provider_http_5xx",
      502,
      true,
      `外部AIでサーバーエラー（HTTP ${status}）が発生しました。自動再試行は行っていません。`,
    );
  }
  return new PromotionLlmError(
    "provider_http_4xx",
    502,
    true,
    `外部AIからエラー（HTTP ${status}）が返されました。送信先設定やAPIキーを確認してください（自動再試行は行っていません）。`,
  );
}

function isAbortLikeError(err: unknown, signal: AbortSignal): boolean {
  if (signal.aborted) return true;
  if (err && typeof err === "object" && "name" in err && (err as { name?: unknown }).name === "AbortError") {
    return true;
  }
  return false;
}

function buildProviderRequest(params: {
  provider: PromotionProvider;
  apiKey: string;
  model: string;
  baseUrl: string;
  prompt: string;
}): { url: string; headers: Record<string, string>; body: string } {
  const { provider, apiKey, model, baseUrl, prompt } = params;
  if (provider === "gemini") {
    return {
      url: `${baseUrl}/models/${encodeURIComponent(model)}:generateContent`,
      headers: {
        "content-type": "application/json",
        "x-goog-api-key": apiKey,
      },
      body: JSON.stringify({
        contents: [{ role: "user", parts: [{ text: prompt }] }],
        generationConfig: { responseMimeType: "application/json" },
      }),
    };
  }
  if (provider === "anthropic") {
    return {
      url: `${baseUrl}/messages`,
      headers: {
        "content-type": "application/json",
        "x-api-key": apiKey,
        "anthropic-version": "2023-06-01",
      },
      body: JSON.stringify({
        model,
        max_tokens: 8192,
        messages: [{ role: "user", content: prompt }],
      }),
    };
  }
  return {
    url: `${baseUrl}/chat/completions`,
    headers: {
      "content-type": "application/json",
      authorization: `Bearer ${apiKey}`,
    },
    body: JSON.stringify({
      model,
      response_format: { type: "json_object" },
      messages: [{ role: "user", content: prompt }],
    }),
  };
}

function extractProviderRawText(provider: PromotionProvider, json: unknown): string {
  if (typeof json !== "object" || json === null || Array.isArray(json)) return "";
  if (provider === "gemini") {
    const data = json as { candidates?: { content?: { parts?: { text?: unknown }[] } }[] };
    const parts = data.candidates?.[0]?.content?.parts;
    if (!Array.isArray(parts)) return "";
    return parts.map((p) => (typeof p?.text === "string" ? p.text : "")).join("");
  }
  if (provider === "anthropic") {
    const data = json as { content?: { type?: unknown; text?: unknown }[] };
    if (!Array.isArray(data.content)) return "";
    return data.content
      .filter((b) => b?.type === "text" && typeof b?.text === "string")
      .map((b) => b.text as string)
      .join("");
  }
  const data = json as { choices?: { message?: { content?: unknown } }[] };
  return typeof data.choices?.[0]?.message?.content === "string"
    ? data.choices[0].message.content
    : "";
}

/**
 * Single-shot manual LLM proposal generator bound to one fixed provider,
 * single fixed model (never falls back), and validated HTTPS base URL.
 */
export class ManualPromotionLlmClient implements ManualProposalGenerator {
  readonly provider: PromotionProvider;
  readonly model: string;
  readonly baseUrl: string;
  readonly destinationFingerprint: string;

  constructor(
    private readonly config: {
      provider: PromotionProvider;
      apiKey: string;
      model: string;
      baseUrl: string;
      destinationFingerprint: string;
      fetchImpl?: typeof fetch;
      timeoutMs?: number;
      maxInputBytes?: number;
      maxResponseBytes?: number;
    },
  ) {
    this.provider = config.provider;
    this.model = config.model;
    this.baseUrl = config.baseUrl;
    this.destinationFingerprint = config.destinationFingerprint;
  }

  async generateFromPrompt(input: {
    section: string;
    prompt: string;
    snapshotId: string;
  }): Promise<GeneratedProposalDraft> {
    const maxInputBytes = this.config.maxInputBytes ?? MAX_PROPOSAL_INPUT_BYTES;
    if (byteLength(input.prompt) > maxInputBytes) {
      throw new PromotionLlmError(
        "input_too_large",
        400,
        false,
        "送信対象のサイズが上限（128KiB）を超えているため外部AIへ送信しませんでした。対象を絞るか、外部AI用依頼文コピーをご利用ください。",
      );
    }

    const req = buildProviderRequest({
      provider: this.provider,
      apiKey: this.config.apiKey,
      model: this.model,
      baseUrl: this.baseUrl,
      prompt: input.prompt,
    });

    const timeoutMs = this.config.timeoutMs ?? PROPOSAL_LLM_TIMEOUT_MS;
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);

    let res: Response;
    try {
      res = await invokeFetch(this.config.fetchImpl, req.url, {
        method: "POST",
        headers: req.headers,
        body: req.body,
        signal: controller.signal,
      });
    } catch (err) {
      clearTimeout(timer);
      if (isAbortLikeError(err, controller.signal)) {
        throw new PromotionLlmError(
          "timeout",
          504,
          true,
          "外部AIへの送信がタイムアウトしました（30秒）。自動再試行は行っていません。",
        );
      }
      throw new PromotionLlmError(
        "network_error",
        502,
        true,
        "外部AIへの接続に失敗しました。自動再試行は行っていません。",
      );
    }

    try {
      if (!res.ok) {
        // Discard upstream body without ever echoing it into errors or logs.
        await res.body?.cancel().catch(() => {});
        throw classifyHttpError(res.status);
      }

      const maxResponseBytes = this.config.maxResponseBytes ?? MAX_PROPOSAL_RESPONSE_BYTES;
      const bodyText = await readBoundedResponseText(res, maxResponseBytes);
      let envelope: unknown;
      try {
        envelope = JSON.parse(bodyText);
      } catch {
        throw new PromotionLlmError(
          "invalid_response",
          502,
          true,
          "外部AIから有効な JSON 応答を受け取れませんでした。自動再試行は行っていません。",
        );
      }
      const rawText = extractProviderRawText(this.provider, envelope);
      if (!rawText.trim()) {
        throw new PromotionLlmError(
          "invalid_response",
          502,
          true,
          "外部AIの応答からまとめ案の本文を取得できませんでした。自動再試行は行っていません。",
        );
      }
      try {
        return parseProposalOutput(rawText, `${this.provider}:${this.model}`);
      } catch {
        throw new PromotionLlmError(
          "invalid_response",
          502,
          true,
          "外部AIが返したまとめ案の JSON 形式または内容が不正です。自動再試行は行っていません。",
        );
      }
    } catch (err) {
      if (err instanceof PromotionLlmError) throw err;
      if (isAbortLikeError(err, controller.signal)) {
        throw new PromotionLlmError(
          "timeout",
          504,
          true,
          "外部AIへの送信がタイムアウトしました（30秒）。自動再試行は行っていません。",
        );
      }
      throw new PromotionLlmError(
        "invalid_response",
        502,
        true,
        "外部AIからの応答処理に失敗しました。自動再試行は行っていません。",
      );
    } finally {
      clearTimeout(timer);
    }
  }
}

function apiKeyForProvider(env: PromotionLlmEnv, provider: PromotionProvider): string {
  if (provider === "gemini") return (env.GEMINI_API_KEY ?? "").trim();
  if (provider === "anthropic") return (env.ANTHROPIC_API_KEY ?? "").trim();
  return (env.OPENAI_API_KEY ?? "").trim();
}

/**
 * Resolve destination and build a single-shot manual LLM client for the current
 * request. Never returns a client when multiple keys are ambiguous or base URL
 * fails HTTPS validation.
 */
export async function resolveManualProposalClient(
  env: PromotionLlmEnv,
  opts?: {
    fetchImpl?: typeof fetch;
    timeoutMs?: number;
    maxInputBytes?: number;
    maxResponseBytes?: number;
  },
): Promise<
  | { resolution: ResolvedPromotionDestination; client: ManualPromotionLlmClient }
  | { resolution: Exclude<PromotionDestinationResolution, ResolvedPromotionDestination>; client: null }
> {
  const resolution = await resolvePromotionDestination(env);
  if (resolution.status !== "ready") {
    return { resolution, client: null };
  }
  const client = new ManualPromotionLlmClient({
    provider: resolution.provider,
    apiKey: apiKeyForProvider(env, resolution.provider),
    model: resolution.model,
    baseUrl: resolution.baseUrl,
    destinationFingerprint: resolution.fingerprint,
    fetchImpl: opts?.fetchImpl,
    timeoutMs: opts?.timeoutMs,
    maxInputBytes: opts?.maxInputBytes,
    maxResponseBytes: opts?.maxResponseBytes,
  });
  return { resolution, client };
}

/**
 * Convert a non-ready destination resolution into the corresponding pre-send
 * `PromotionLlmError` (`sent: false`).
 */
export function destinationResolutionToError(
  resolution: Exclude<PromotionDestinationResolution, ResolvedPromotionDestination>,
): PromotionLlmError {
  if (resolution.status === "unconfigured") {
    return new PromotionLlmError(
      "llm_not_configured",
      503,
      false,
      "サーバーにAPIキーが未設定です。Worker の Secret に GEMINI_API_KEY / ANTHROPIC_API_KEY / OPENAI_API_KEY を設定するか、依頼文をコピーして手元のAIで作成してください。",
    );
  }
  if (resolution.status === "ambiguous_provider") {
    return new PromotionLlmError("ambiguous_provider", 409, false, resolution.message);
  }
  return new PromotionLlmError(resolution.code, 400, false, resolution.message);
}
