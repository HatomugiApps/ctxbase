// Shared HTTP body limits, Content-Type validation, request IDs,
// standardized error responses, and secret-free structured logging (spec §3.J, §4.2).
//
// Invariants:
// - Never call request.json() or request.formData() without enforcing byte limits.
// - Check Content-Length upfront AND enforce the byte cap while streaming chunks
//   so chunked / unknown-length bodies are aborted with 413 without unbounded buffering.
// - 413 and 500 responses never echo request bodies, exception messages, stacks, or secrets.
// - Structured logs never record memory bodies, queries, tokens, cookies, secrets,
//   Bearer hashes, regex bodies, matched blocklist text, or client IP addresses.

export const KIB = 1024;
export const MIB = 1024 * 1024;

/** Per-route request body byte caps (spec §3.J). */
export const BODY_LIMITS = {
  mcp: 256 * KIB,
  oauth: 32 * KIB,
  login: 8 * KIB,
  configAdmin: 256 * KIB,
  headerProposal: 1 * MIB,
  blocktest: 64 * KIB,
  restoreObject: 16 * MIB,
} as const;

export type ErrorSurface = "admin" | "oauth" | "mcp";

export interface StructuredLogEntry {
  ts: string;
  level: "info" | "warn" | "error";
  event: string;
  requestId: string;
  routeKind?: string;
  method?: string;
  status?: number;
  errorCode?: string;
  durationMs?: number;
  actor?: string;
  section?: string;
  operationId?: string;
  reportId?: string;
  entryId?: string;
  bucket?: string;
  bindingName?: string;
  missingBinding?: boolean;
  errorName?: string;
  provider?: string;
  model?: string;
  inputBytes?: number;
  sent?: boolean;
  objectCount?: number;
  keyKind?: string;
  auditType?: string;
  auditOutcome?: "success" | "failure";
  targetAgentId?: string;
  action?: string;
  count?: number;
}

export type StructuredLogger = (entry: StructuredLogEntry) => void;

export const defaultStructuredLogger: StructuredLogger = (entry) => {
  const line = JSON.stringify(entry);
  if (entry.level === "error") console.error(line);
  else if (entry.level === "warn") console.warn(line);
  else console.log(line);
};

export function emitLog(
  logger: StructuredLogger | undefined,
  entry: Omit<StructuredLogEntry, "ts">,
): void {
  const fn = logger ?? defaultStructuredLogger;
  try {
    fn({ ts: new Date().toISOString(), ...entry });
  } catch {
    // Logging must never crash request handling.
  }
}

export class HttpRequestError extends Error {
  readonly status: number;
  readonly code: string;

  constructor(status: number, code: string, message: string) {
    super(message);
    this.name = "HttpRequestError";
    this.status = status;
    this.code = code;
  }
}

export function generateRequestId(): string {
  return crypto.randomUUID();
}

/** Ensure every HTTP response carries `X-Request-Id`. */
export function withRequestId(response: Response, requestId: string): Response {
  try {
    if (response.headers.get("x-request-id") === requestId) {
      return response;
    }
    const headers = new Headers(response.headers);
    headers.set("x-request-id", requestId);
    return new Response(response.body, {
      status: response.status,
      statusText: response.statusText,
      headers,
    });
  } catch {
    const headers = new Headers(response.headers);
    headers.set("x-request-id", requestId);
    return new Response(response.body, {
      status: response.status,
      statusText: response.statusText,
      headers,
    });
  }
}

export function apiError(
  status: number,
  code: string,
  message: string,
  requestId: string,
  extra?: Record<string, unknown>,
  extraHeaders?: Record<string, string>,
): Response {
  const headers: Record<string, string> = {
    "content-type": "application/json; charset=utf-8",
    "x-request-id": requestId,
    ...(extraHeaders ?? {}),
  };
  return new Response(
    JSON.stringify({
      error: code,
      message,
      requestId,
      ...(extra ?? {}),
    }),
    { status, headers },
  );
}

export function oauthError(
  status: number,
  code: string,
  description: string,
  requestId: string,
  extraHeaders?: Record<string, string>,
): Response {
  const headers: Record<string, string> = {
    "content-type": "application/json; charset=utf-8",
    "x-request-id": requestId,
    ...(extraHeaders ?? {}),
  };
  return new Response(
    JSON.stringify({
      error: code,
      error_description: description,
    }),
    { status, headers },
  );
}

export function surfaceError(
  surface: ErrorSurface,
  status: number,
  code: string,
  message: string,
  requestId: string,
  extraHeaders?: Record<string, string>,
): Response {
  if (surface === "oauth") {
    const oauthCode =
      status === 413 || status === 415 || status === 400 || status === 405
        ? "invalid_request"
        : status === 429
          ? "temporarily_unavailable"
          : status === 500
            ? "server_error"
            : code;
    return oauthError(status, oauthCode, message, requestId, extraHeaders);
  }
  return apiError(status, code, message, requestId, undefined, extraHeaders);
}

export function notFoundResponse(requestId: string, surface: ErrorSurface = "admin"): Response {
  return surfaceError(surface, 404, "not_found", "指定された経路は見つかりません。", requestId);
}

export function methodNotAllowedResponse(
  allowed: readonly string[],
  requestId: string,
  surface: ErrorSurface = "admin",
): Response {
  const allow = allowed.join(", ");
  return surfaceError(
    surface,
    405,
    "method_not_allowed",
    `この経路では許可されていない HTTP メソッドです（許可: ${allow}）。`,
    requestId,
    { allow },
  );
}

export function rateLimitedResponse(
  requestId: string,
  surface: ErrorSurface = "admin",
  retryAfterSeconds = 60,
): Response {
  return surfaceError(
    surface,
    429,
    "rate_limited",
    `リクエストが多すぎます。${retryAfterSeconds} 秒ほど待ってからもう一度お試しください。`,
    requestId,
    { "retry-after": String(retryAfterSeconds) },
  );
}

export function internalErrorResponse(requestId: string, surface: ErrorSurface = "admin"): Response {
  return surfaceError(
    surface,
    500,
    "internal_error",
    "内部エラーが発生しました。",
    requestId,
  );
}

export function httpRequestErrorResponse(
  err: HttpRequestError,
  requestId: string,
  surface: ErrorSurface = "admin",
): Response {
  return surfaceError(surface, err.status, err.code, err.message, requestId);
}

/** Extract lowercased MIME media type without parameters (e.g. "application/json"). */
export function parseMediaType(contentTypeHeader: string | null): string {
  if (!contentTypeHeader) return "";
  const semi = contentTypeHeader.indexOf(";");
  const raw = semi >= 0 ? contentTypeHeader.slice(0, semi) : contentTypeHeader;
  return raw.trim().toLowerCase();
}

export function assertContentType(
  request: Request,
  allowedMediaTypes: readonly string[],
): string {
  const mediaType = parseMediaType(request.headers.get("content-type"));
  if (!mediaType || !allowedMediaTypes.includes(mediaType)) {
    throw new HttpRequestError(
      415,
      "unsupported_media_type",
      `Content-Type は ${allowedMediaTypes.join(" または ")} を指定してください。`,
    );
  }
  return mediaType;
}

/** Pre-check Content-Length header against `maxBytes` before reading any bytes. */
export function assertContentLengthWithinLimit(request: Request, maxBytes: number): void {
  const raw = request.headers.get("content-length");
  if (raw === null) return;
  const trimmed = raw.trim();
  if (!/^\d+$/.test(trimmed)) return;
  const len = Number(trimmed);
  if (Number.isFinite(len) && len > maxBytes) {
    // Best-effort cancel so streams do not linger when rejected upfront.
    if (request.body) {
      void request.body.cancel().catch(() => {});
    }
    throw new HttpRequestError(
      413,
      "payload_too_large",
      `リクエスト本文が上限（${maxBytes} バイト）を超えています。`,
    );
  }
}

/**
 * Read a request body into a Uint8Array while enforcing `maxBytes`.
 * Performs both an upfront Content-Length check and a streaming byte-count cap
 * so chunked/unknown-length payloads are aborted as soon as they exceed `maxBytes`.
 */
export async function readLimitedBytes(request: Request, maxBytes: number): Promise<Uint8Array> {
  assertContentLengthWithinLimit(request, maxBytes);
  if (!request.body) {
    return new Uint8Array(0);
  }
  const reader = request.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (!value || value.byteLength === 0) continue;
      total += value.byteLength;
      if (total > maxBytes) {
        await reader.cancel().catch(() => {});
        throw new HttpRequestError(
          413,
          "payload_too_large",
          `リクエスト本文が上限（${maxBytes} バイト）を超えています。`,
        );
      }
      chunks.push(value);
    }
  } finally {
    reader.releaseLock();
  }
  const out = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    out.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return out;
}

export async function readLimitedText(request: Request, maxBytes: number): Promise<string> {
  const bytes = await readLimitedBytes(request, maxBytes);
  return new TextDecoder("utf-8").decode(bytes);
}

/**
 * Read and parse a JSON object body within `maxBytes`, enforcing `application/json`.
 * Throws HttpRequestError (413 / 415 / 400) on limit, media-type, or JSON failures.
 */
export async function readLimitedJsonObject(
  request: Request,
  maxBytes: number,
  opts: { allowEmpty?: boolean } = {},
): Promise<Record<string, unknown>> {
  assertContentLengthWithinLimit(request, maxBytes);
  const rawCt = request.headers.get("content-type");
  if (opts.allowEmpty && !rawCt) {
    const text = await readLimitedText(request, maxBytes);
    if (text.trim().length === 0) return {};
    // Non-empty body without Content-Type is rejected.
    throw new HttpRequestError(
      415,
      "unsupported_media_type",
      "Content-Type は application/json を指定してください。",
    );
  }
  assertContentType(request, ["application/json"]);
  const text = await readLimitedText(request, maxBytes);
  if (opts.allowEmpty && text.trim().length === 0) return {};
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    throw new HttpRequestError(400, "invalid_json", "JSON 本文の構文が不正です。");
  }
  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
    throw new HttpRequestError(400, "invalid_argument", "JSON 本文はオブジェクト形式で指定してください。");
  }
  return parsed as Record<string, unknown>;
}

/**
 * Read and parse an `application/x-www-form-urlencoded` body within `maxBytes`.
 */
export async function readLimitedFormUrlEncoded(
  request: Request,
  maxBytes: number,
): Promise<URLSearchParams> {
  assertContentLengthWithinLimit(request, maxBytes);
  assertContentType(request, ["application/x-www-form-urlencoded"]);
  const text = await readLimitedText(request, maxBytes);
  return new URLSearchParams(text);
}
