// Worker-side HTTP handlers for config-inclusive backup & empty-environment
// restore (spec §3.K, §4.2, §4.3, §4.4).
//
// Routes (all owner-token-only under OWNER_TRANSFER_RATE_LIMITER):
//   GET  /setup/backup/manifest
//   GET  /setup/backup/object?key=...&etag=...
//   POST /setup/restore/preflight
//   POST /setup/restore/object
//
// Security invariants:
// - Never include Worker Secrets, owner token hashes, OAuth signing keys,
//   LLM API keys, OAuth authorization codes, unapproved OAuth clients,
//   pending transaction journals, or proposal snapshots in backups.
// - Reject unsafe paths (including Windows backslashes), disallowed keys,
//   checksum mismatches, corrupt Markdown/config, pending journals, and
//   non-empty target environments.
// - Never log memory bodies, Bearer hashes, owner tokens, or credentials.

import {
  BACKUP_EXCLUDED_ITEMS,
  BACKUP_FORMAT_VERSION,
  BACKUP_POST_RESTORE_ACTIONS,
  BackupError,
  SYSTEM_CONFIG_KEY,
  SYSTEM_TRANSACTIONS_PREFIX,
  VERSION,
  assertAllowedBackupKey,
  byteLength,
  createBackupOperationId,
  evaluateRestoreTargetState,
  filterBackupCandidateSummaries,
  inspectOAuthClientJson,
  inspectPendingTransactions,
  sha256Hex,
  validateBackupObjectContent,
  verifyBackupObjectChecksum,
  type BackupObjectKind,
  type StoragePort,
} from "../core/index.js";
import { AuditStore } from "./audit-store.js";
import type { ConfigProvider } from "./config.js";
import {
  BODY_LIMITS,
  apiError,
  emitLog,
  readLimitedJsonObject,
  type StructuredLogger,
} from "./http.js";

const SHA256_HEX_RE = /^[0-9a-f]{64}$/;
const OPERATION_ID_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/;
const MAX_FETCH_CONCURRENCY = 8;

export interface BackupTransferContext {
  pathname: string;
  requestId: string;
  storage: StoragePort;
  provider: ConfigProvider;
  logger?: StructuredLogger;
  audit?: AuditStore;
  now?: () => number;
}

function getBackupAuditStore(ctx: BackupTransferContext): AuditStore {
  return ctx.audit ?? new AuditStore(ctx.storage, { now: ctx.now, logger: ctx.logger });
}

async function mapChunked<T, R>(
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

function backupErrorToResponse(err: BackupError, requestId: string, operationId?: string): Response {
  const status =
    err.code === "pending_journal" || err.code === "target_not_empty"
      ? 409
      : 400;
  return apiError(status, err.code, err.message, requestId, {
    ...(operationId ? { operationId } : {}),
    ...(err.key ? { key: err.key } : {}),
    ...(err.details ?? {}),
  });
}

function resolveOperationId(raw: unknown, prefix: "bkp" | "rst"): string {
  if (typeof raw === "string" && OPERATION_ID_RE.test(raw)) {
    return raw;
  }
  return createBackupOperationId(prefix);
}

/**
 * GET /setup/backup/manifest
 * Returns allowlisted backup candidate keys, etags, byte sizes, format/config versions,
 * and pending journal status. Refuses (409 `pending_journal`) when any pending
 * transaction journal exists so incomplete writes are recovered before backup.
 */
export async function handleBackupManifest(
  _request: Request,
  ctx: BackupTransferContext,
): Promise<Response> {
  const operationId = createBackupOperationId("bkp");
  emitLog(ctx.logger, {
    level: "info",
    event: "backup_manifest_started",
    requestId: ctx.requestId,
    routeKind: "owner_transfer",
    method: "GET",
    actor: "owner",
    operationId,
  });

  const [allSummaries, pendingJournals, snapshot] = await Promise.all([
    ctx.storage.listDetailed(""),
    inspectPendingTransactions(ctx.storage),
    ctx.provider.getSnapshot(true),
  ]);

  if (pendingJournals.length > 0) {
    emitLog(ctx.logger, {
      level: "warn",
      event: "backup_manifest_failed",
      requestId: ctx.requestId,
      routeKind: "owner_transfer",
      method: "GET",
      status: 409,
      errorCode: "pending_journal",
      actor: "owner",
      operationId,
      objectCount: pendingJournals.length,
    });
    return apiError(
      409,
      "pending_journal",
      `未完了のトランザクションジャーナルが ${pendingJournals.length} 件あるためバックアップを開始できません。先に復旧（POST /setup/recovery/transactions または npm run admin -- recovery transactions）を実行してください。`,
      ctx.requestId,
      {
        operationId,
        appVersion: VERSION,
        hasPendingJournal: true,
        pendingJournals,
      },
    );
  }

  if (snapshot.state === "invalid") {
    emitLog(ctx.logger, {
      level: "warn",
      event: "backup_manifest_failed",
      requestId: ctx.requestId,
      routeKind: "owner_transfer",
      method: "GET",
      status: 503,
      errorCode: "config_invalid",
      actor: "owner",
      operationId,
    });
    return apiError(
      503,
      "config_invalid",
      "設定ファイルが破損しているため設定込みバックアップを作成できません。GET /setup/diagnostics で状態を確認し、破損設定を退避または復旧してから再実行してください。",
      ctx.requestId,
      {
        operationId,
        configIssues: snapshot.error?.issues ?? [],
      },
    );
  }

  const candidates = filterBackupCandidateSummaries(allSummaries);
  const oauthCandidates = candidates.filter((c) => c.classification.kind === "oauth_client");
  const approvedOAuthKeys = new Set<string>();

  if (oauthCandidates.length > 0) {
    const checks = await mapChunked(oauthCandidates, MAX_FETCH_CONCURRENCY, async (item) => {
      const raw = await ctx.storage.get(item.summary.key);
      if (raw === null) return { key: item.summary.key, include: false };
      const inspected = inspectOAuthClientJson(raw, item.classification.clientId as string);
      return { key: item.summary.key, include: inspected.ok && inspected.approved };
    });
    for (const c of checks) {
      if (c.include) approvedOAuthKeys.add(c.key);
    }
  }

  const objects: Array<{
    key: string;
    kind: BackupObjectKind;
    etag: string;
    size: number;
    contentType: string;
  }> = [];

  for (const item of candidates) {
    if (item.classification.kind === "oauth_client" && !approvedOAuthKeys.has(item.summary.key)) {
      continue;
    }
    objects.push({
      key: item.summary.key,
      kind: item.classification.kind,
      etag: item.summary.etag,
      size: item.summary.size,
      contentType: item.classification.contentType,
    });
  }

  const configSchema = snapshot.state === "v2" ? 2 : snapshot.state === "v1" ? 1 : null;

  emitLog(ctx.logger, {
    level: "info",
    event: "backup_manifest_completed",
    requestId: ctx.requestId,
    routeKind: "owner_transfer",
    method: "GET",
    status: 200,
    actor: "owner",
    operationId,
    objectCount: objects.length,
  });

  return Response.json(
    {
      operationId,
      backupFormatVersion: BACKUP_FORMAT_VERSION,
      appVersion: VERSION,
      configState: snapshot.state,
      configSchema,
      hasPendingJournal: false,
      pendingJournals: [],
      objects,
      excluded: [...BACKUP_EXCLUDED_ITEMS],
      postRestoreActions: BACKUP_POST_RESTORE_ACTIONS,
    },
    { headers: { "x-request-id": ctx.requestId } },
  );
}

/**
 * GET /setup/backup/object?key=...&etag=...
 * Returns the raw UTF-8 body ONLY if the key is allowlisted, safe, approved
 * (for OAuth clients), and its current version/etag matches the requested `etag`.
 */
export async function handleBackupObject(
  request: Request,
  ctx: BackupTransferContext,
): Promise<Response> {
  const url = new URL(request.url);
  const key = url.searchParams.get("key");
  const expectedEtag = url.searchParams.get("etag");

  if (!key) {
    return apiError(400, "invalid_argument", "key クエリパラメータを指定してください。", ctx.requestId);
  }
  let cls;
  try {
    cls = assertAllowedBackupKey(key);
  } catch (err) {
    if (err instanceof BackupError) return backupErrorToResponse(err, ctx.requestId);
    throw err;
  }

  if (!expectedEtag || expectedEtag.trim().length === 0) {
    return apiError(400, "invalid_argument", "etag クエリパラメータを指定してください。", ctx.requestId, {
      key: cls.key,
    });
  }

  const versioned = await ctx.storage.getVersioned(cls.key);
  if (!versioned) {
    return apiError(404, "not_found", `指定されたオブジェクトが見つかりません: ${cls.key}`, ctx.requestId, {
      key: cls.key,
    });
  }

  // Never serve unapproved OAuth clients even if requested directly.
  if (cls.kind === "oauth_client") {
    const inspected = inspectOAuthClientJson(versioned.value, cls.clientId as string);
    if (!inspected.ok || !inspected.approved) {
      return apiError(
        404,
        "not_found",
        `未承認または不正な OAuth client はバックアップ対象外です: ${cls.key}`,
        ctx.requestId,
        { key: cls.key },
      );
    }
  }

  if (versioned.version !== expectedEtag) {
    emitLog(ctx.logger, {
      level: "warn",
      event: "backup_object_etag_mismatch",
      requestId: ctx.requestId,
      routeKind: "owner_transfer",
      method: "GET",
      status: 409,
      errorCode: "etag_mismatch",
      actor: "owner",
      keyKind: cls.kind,
    });
    return apiError(
      409,
      "etag_mismatch",
      `オブジェクト（${cls.key}）が manifest 取得後に変更されました。manifest からやり直してください。`,
      ctx.requestId,
      { key: cls.key },
    );
  }

  const sha256 = await sha256Hex(versioned.value);
  const bytes = byteLength(versioned.value);

  return new Response(versioned.value, {
    status: 200,
    headers: {
      "content-type": cls.contentType,
      "x-request-id": ctx.requestId,
      "x-ctxbase-key": cls.key,
      "x-ctxbase-etag": versioned.version,
      "x-ctxbase-sha256": sha256,
      "x-ctxbase-bytes": String(bytes),
    },
  });
}

function parseManifestChecksumsMap(
  raw: unknown,
): { ok: true; map: Map<string, string> } | { ok: false; code: "unsafe_path" | "disallowed_key" | "invalid_argument"; message: string } {
  if (typeof raw !== "object" || raw === null || Array.isArray(raw)) {
    return { ok: false, code: "invalid_argument", message: "manifestChecksums はキーと SHA-256 のオブジェクトで指定してください。" };
  }
  const map = new Map<string, string>();
  for (const [k, v] of Object.entries(raw as Record<string, unknown>)) {
    try {
      assertAllowedBackupKey(k);
    } catch (err) {
      if (err instanceof BackupError && (err.code === "unsafe_path" || err.code === "disallowed_key")) {
        return { ok: false, code: err.code, message: err.message };
      }
      throw err;
    }
    if (typeof v !== "string" || !SHA256_HEX_RE.test(v)) {
      return { ok: false, code: "invalid_argument", message: `manifestChecksums の SHA-256 が不正です: ${k}` };
    }
    map.set(k, v);
  }
  return { ok: true, map };
}

/**
 * POST /setup/restore/preflight
 * Verifies without mutating anything that the target environment is either
 * completely empty or contains only a checksum-verified subset of the same
 * backup (with `_system/config.json` not yet placed).
 */
export async function handleRestorePreflight(
  request: Request,
  ctx: BackupTransferContext,
): Promise<Response> {
  const body = await readLimitedJsonObject(request, BODY_LIMITS.headerProposal);
  const operationId = resolveOperationId(body.operationId, "rst");

  if (!Array.isArray(body.objects)) {
    return apiError(400, "invalid_argument", "objects は配列で指定してください。", ctx.requestId, { operationId });
  }

  const manifestObjects: Array<{ key: string; sha256: string }> = [];
  const seen = new Set<string>();
  for (let i = 0; i < body.objects.length; i++) {
    const item = body.objects[i];
    if (typeof item !== "object" || item === null || Array.isArray(item)) {
      return apiError(400, "invalid_argument", `objects[${i}] はオブジェクトである必要があります。`, ctx.requestId, {
        operationId,
      });
    }
    const rec = item as Record<string, unknown>;
    let cls;
    try {
      cls = assertAllowedBackupKey(rec.key);
    } catch (err) {
      if (err instanceof BackupError) return backupErrorToResponse(err, ctx.requestId, operationId);
      throw err;
    }
    if (seen.has(cls.key)) {
      return apiError(400, "invalid_argument", `objects に重複したキーがあります: ${cls.key}`, ctx.requestId, {
        operationId,
      });
    }
    seen.add(cls.key);
    if (typeof rec.sha256 !== "string" || !SHA256_HEX_RE.test(rec.sha256)) {
      return apiError(400, "invalid_argument", `objects[${i}].sha256 の形式が不正です。`, ctx.requestId, {
        operationId,
      });
    }
    manifestObjects.push({ key: cls.key, sha256: rec.sha256 });
  }

  emitLog(ctx.logger, {
    level: "info",
    event: "restore_preflight_started",
    requestId: ctx.requestId,
    routeKind: "owner_transfer",
    method: "POST",
    actor: "owner",
    operationId,
    objectCount: manifestObjects.length,
  });

  const [snapshot, pendingJournals, existingKeys] = await Promise.all([
    ctx.provider.getSnapshot(true),
    inspectPendingTransactions(ctx.storage),
    ctx.storage.list(""),
  ]);

  let existingObjects: Array<{ key: string; sha256: string }> = [];
  if (snapshot.state === "absent" && pendingJournals.length === 0 && existingKeys.length > 0) {
    const hashed = await mapChunked(existingKeys, MAX_FETCH_CONCURRENCY, async (key) => {
      const raw = await ctx.storage.get(key);
      if (raw === null) return null;
      return { key, sha256: await sha256Hex(raw) };
    });
    existingObjects = hashed.filter((x): x is { key: string; sha256: string } => x !== null);
  }

  const evaluation = evaluateRestoreTargetState({
    configState: snapshot.state,
    pendingJournalCount: pendingJournals.length,
    existingObjects,
    manifestObjects,
  });

  if (!evaluation.allowed) {
    emitLog(ctx.logger, {
      level: "warn",
      event: "restore_preflight_failed",
      requestId: ctx.requestId,
      routeKind: "owner_transfer",
      method: "POST",
      status: 409,
      errorCode: evaluation.code,
      actor: "owner",
      operationId,
      objectCount: existingObjects.length,
    });
    // Record failure into `_system/audit.json` only on non-empty existing environments
    // so an empty target environment is never polluted before restore starts.
    if (snapshot.state !== "absent") {
      await getBackupAuditStore(ctx).record({
        type: "restore",
        outcome: "failure",
        authMethod: "bearer",
        requestId: ctx.requestId,
        action: "preflight",
        operationId,
        errorCode: evaluation.code,
      });
    }
    return apiError(409, evaluation.code, evaluation.message, ctx.requestId, {
      operationId,
      reason: evaluation.reason,
      unexpectedKeys: evaluation.unexpectedKeys,
      mismatchedKeys: evaluation.mismatchedKeys,
    });
  }

  emitLog(ctx.logger, {
    level: "info",
    event: "restore_preflight_completed",
    requestId: ctx.requestId,
    routeKind: "owner_transfer",
    method: "POST",
    status: 200,
    actor: "owner",
    operationId,
    objectCount: evaluation.pendingUploadKeys.length,
  });

  return Response.json(
    {
      ok: true,
      operationId,
      targetState: evaluation.targetState,
      existingCount: existingObjects.length,
      alreadyPresentKeys: evaluation.alreadyPresentKeys,
      pendingUploadKeys: evaluation.pendingUploadKeys,
      postRestoreActions: BACKUP_POST_RESTORE_ACTIONS,
    },
    { headers: { "x-request-id": ctx.requestId } },
  );
}

/**
 * POST /setup/restore/object
 * Restores a single verified object into an empty (or same-backup resumable)
 * environment. Re-verifies allowlist, path safety, SHA-256 checksum, byte length,
 * object content schema (Markdown / config / proposal / approved OAuth client),
 * and empty/subset invariants before writing with `putVersioned(..., null)`.
 */
export async function handleRestoreObject(
  request: Request,
  ctx: BackupTransferContext,
): Promise<Response> {
  const body = await readLimitedJsonObject(request, BODY_LIMITS.restoreObject);
  const operationId = resolveOperationId(body.operationId, "rst");

  let cls;
  try {
    cls = assertAllowedBackupKey(body.key);
  } catch (err) {
    if (err instanceof BackupError) return backupErrorToResponse(err, ctx.requestId, operationId);
    throw err;
  }

  if (typeof body.sha256 !== "string" || !SHA256_HEX_RE.test(body.sha256)) {
    return apiError(400, "checksum_mismatch", `sha256 の形式が不正です: ${cls.key}`, ctx.requestId, {
      operationId,
      key: cls.key,
    });
  }
  if (typeof body.bytes !== "number" || !Number.isSafeInteger(body.bytes) || body.bytes < 0) {
    return apiError(400, "checksum_mismatch", `bytes の形式が不正です: ${cls.key}`, ctx.requestId, {
      operationId,
      key: cls.key,
    });
  }
  if (typeof body.content !== "string") {
    return apiError(400, "invalid_argument", "content は文字列で指定してください。", ctx.requestId, {
      operationId,
      key: cls.key,
    });
  }

  let manifestMap: Map<string, string> | null = null;
  if (body.manifestChecksums !== undefined) {
    const parsedMap = parseManifestChecksumsMap(body.manifestChecksums);
    if (!parsedMap.ok) {
      return apiError(400, parsedMap.code, parsedMap.message, ctx.requestId, { operationId });
    }
    if (parsedMap.map.get(cls.key) !== body.sha256) {
      return apiError(
        400,
        "checksum_mismatch",
        `送信されたオブジェクト（${cls.key}）のチェックサムが manifestChecksums と一致しません。`,
        ctx.requestId,
        { operationId, key: cls.key },
      );
    }
    manifestMap = parsedMap.map;
  }

  // 1. Re-verify checksum and byte size server-side.
  try {
    await verifyBackupObjectChecksum(cls.key, body.content, body.sha256, body.bytes);
  } catch (err) {
    if (err instanceof BackupError) {
      emitLog(ctx.logger, {
        level: "warn",
        event: "restore_object_failed",
        requestId: ctx.requestId,
        routeKind: "owner_transfer",
        method: "POST",
        status: 400,
        errorCode: err.code,
        actor: "owner",
        operationId,
        keyKind: cls.kind,
      });
      return backupErrorToResponse(err, ctx.requestId, operationId);
    }
    throw err;
  }

  // 2. Re-verify object content (Markdown, config v2/v1, approved OAuth client, etc.).
  try {
    validateBackupObjectContent(cls.key, body.content, {
      ownerTokenSha256: ctx.provider.ownerTokenSha256(),
    });
  } catch (err) {
    if (err instanceof BackupError) {
      emitLog(ctx.logger, {
        level: "warn",
        event: "restore_object_failed",
        requestId: ctx.requestId,
        routeKind: "owner_transfer",
        method: "POST",
        status: 400,
        errorCode: err.code,
        actor: "owner",
        operationId,
        keyKind: cls.kind,
      });
      return backupErrorToResponse(err, ctx.requestId, operationId);
    }
    throw err;
  }

  // 3. Enforce empty-target / same-backup-resumable invariants (never overwrite existing env).
  const [snapshot, existingKeys] = await Promise.all([
    ctx.provider.getSnapshot(true),
    ctx.storage.list(""),
  ]);

  if (existingKeys.some((k) => k.startsWith(SYSTEM_TRANSACTIONS_PREFIX))) {
    return apiError(
      409,
      "pending_journal",
      "復元先の環境に未完了のトランザクションジャーナルが存在するため復元を拒否しました。",
      ctx.requestId,
      { operationId, key: cls.key },
    );
  }
  if (snapshot.state !== "absent" || existingKeys.includes(SYSTEM_CONFIG_KEY)) {
    await getBackupAuditStore(ctx).record({
      type: "restore",
      outcome: "failure",
      authMethod: "bearer",
      requestId: ctx.requestId,
      action: "object",
      operationId,
      keyKind: cls.kind,
      errorCode: "target_not_empty",
    });
    return apiError(
      409,
      "target_not_empty",
      "復元先の環境には既存の設定が存在するため復元を拒否しました（空の環境への新規復元のみ対応しています）。",
      ctx.requestId,
      { operationId, key: cls.key, reason: "existing_config" },
    );
  }

  if (existingKeys.length > 0) {
    if (!manifestMap) {
      // Without a manifest subset proof, only idempotent replay of the exact same single key is allowed.
      const onlySameKey = existingKeys.length === 1 && existingKeys[0] === cls.key;
      if (!onlySameKey) {
        return apiError(
          409,
          "target_not_empty",
          "復元先の環境に既存オブジェクトがあるため復元を拒否しました。空の環境を用意するか、同一バックアップの事前確認（preflight）経由で再実行してください。",
          ctx.requestId,
          { operationId, key: cls.key, reason: "unexpected_objects" },
        );
      }
    } else {
      const unexpectedKeys = existingKeys.filter((k) => !manifestMap.has(k));
      if (unexpectedKeys.length > 0) {
        return apiError(
          409,
          "target_not_empty",
          `復元先の環境にバックアップ外の既存オブジェクトが ${unexpectedKeys.length} 件あるため復元を拒否しました。`,
          ctx.requestId,
          { operationId, key: cls.key, reason: "unexpected_objects", unexpectedKeys },
        );
      }

      // Before finalizing `_system/config.json`, verify every existing object matches
      // its manifest checksum and that all non-config objects have been placed first.
      if (cls.key === SYSTEM_CONFIG_KEY) {
        const missingNonConfig: string[] = [];
        const existingSet = new Set(existingKeys);
        for (const mk of manifestMap.keys()) {
          if (mk !== SYSTEM_CONFIG_KEY && !existingSet.has(mk)) {
            missingNonConfig.push(mk);
          }
        }
        if (missingNonConfig.length > 0) {
          return apiError(
            409,
            "invalid_restore_order",
            `_system/config.json は他のすべてのオブジェクトを配置した最後に復元してください（未配置: ${missingNonConfig.length} 件）。`,
            ctx.requestId,
            { operationId, key: cls.key, missingCount: missingNonConfig.length },
          );
        }

        const checks = await mapChunked(existingKeys, MAX_FETCH_CONCURRENCY, async (ek) => {
          const raw = await ctx.storage.get(ek);
          if (raw === null) return { key: ek, ok: false };
          const actual = await sha256Hex(raw);
          return { key: ek, ok: actual === manifestMap.get(ek) };
        });
        const mismatchedKeys = checks.filter((c) => !c.ok).map((c) => c.key).sort();
        if (mismatchedKeys.length > 0) {
          return apiError(
            409,
            "target_not_empty",
            `復元先の既存オブジェクトのうち ${mismatchedKeys.length} 件のチェックサムが一致しないため設定の確定を拒否しました。`,
            ctx.requestId,
            { operationId, key: cls.key, reason: "checksum_mismatch", mismatchedKeys },
          );
        }
      }
    }
  } else if (cls.key === SYSTEM_CONFIG_KEY && manifestMap && manifestMap.size > 1) {
    const missingCount = [...manifestMap.keys()].filter((k) => k !== SYSTEM_CONFIG_KEY).length;
    return apiError(
      409,
      "invalid_restore_order",
      `_system/config.json は他のすべてのオブジェクトを配置した最後に復元してください（未配置: ${missingCount} 件）。`,
      ctx.requestId,
      { operationId, key: cls.key, missingCount },
    );
  }

  // 4. Write only when absent (CAS); if already present with identical checksum, skip idempotently.
  if (existingKeys.includes(cls.key)) {
    const current = await ctx.storage.get(cls.key);
    if (current !== null && (await sha256Hex(current)) === body.sha256) {
      emitLog(ctx.logger, {
        level: "info",
        event: "restore_object_skipped",
        requestId: ctx.requestId,
        routeKind: "owner_transfer",
        method: "POST",
        status: 200,
        actor: "owner",
        operationId,
        keyKind: cls.kind,
        inputBytes: body.bytes,
      });
      return Response.json(
        {
          ok: true,
          status: "skipped_existing",
          operationId,
          key: cls.key,
          kind: cls.kind,
          sha256: body.sha256,
          bytes: body.bytes,
        },
        { headers: { "x-request-id": ctx.requestId } },
      );
    }
    return apiError(
      409,
      "target_not_empty",
      `復元先に内容の異なる既存オブジェクト（${cls.key}）が存在するため上書きを拒否しました。`,
      ctx.requestId,
      { operationId, key: cls.key, reason: "checksum_mismatch", mismatchedKeys: [cls.key] },
    );
  }

  const version = await ctx.storage.putVersioned(cls.key, body.content, null);
  if (version === null) {
    const raced = await ctx.storage.get(cls.key);
    if (raced !== null && (await sha256Hex(raced)) === body.sha256) {
      if (cls.key === SYSTEM_CONFIG_KEY) ctx.provider.invalidateCache();
      return Response.json(
        {
          ok: true,
          status: "skipped_existing",
          operationId,
          key: cls.key,
          kind: cls.kind,
          sha256: body.sha256,
          bytes: body.bytes,
        },
        { headers: { "x-request-id": ctx.requestId } },
      );
    }
    return apiError(
      409,
      "target_not_empty",
      `オブジェクト（${cls.key}）の書き込み中に競合が発生しました。空の環境であることを確認してください。`,
      ctx.requestId,
      { operationId, key: cls.key, reason: "checksum_mismatch" },
    );
  }

  if (cls.key === SYSTEM_CONFIG_KEY) {
    ctx.provider.invalidateCache();
    await getBackupAuditStore(ctx).record({
      type: "restore",
      outcome: "success",
      authMethod: "bearer",
      requestId: ctx.requestId,
      action: "finalize",
      operationId,
      keyKind: cls.kind,
      ...(manifestMap ? { count: manifestMap.size } : {}),
    });
  }

  emitLog(ctx.logger, {
    level: "info",
    event: cls.key === SYSTEM_CONFIG_KEY ? "restore_config_finalized" : "restore_object_written",
    requestId: ctx.requestId,
    routeKind: "owner_transfer",
    method: "POST",
    status: 200,
    actor: "owner",
    operationId,
    keyKind: cls.kind,
    inputBytes: body.bytes,
  });

  return Response.json(
    {
      ok: true,
      status: "written",
      operationId,
      key: cls.key,
      kind: cls.kind,
      sha256: body.sha256,
      bytes: body.bytes,
    },
    { headers: { "x-request-id": ctx.requestId } },
  );
}

export async function handleBackupTransferRoute(
  request: Request,
  ctx: BackupTransferContext,
): Promise<Response> {
  if (ctx.pathname === "/setup/backup/manifest") {
    return handleBackupManifest(request, ctx);
  }
  if (ctx.pathname === "/setup/backup/object") {
    return handleBackupObject(request, ctx);
  }
  if (ctx.pathname === "/setup/restore/preflight") {
    return handleRestorePreflight(request, ctx);
  }
  if (ctx.pathname === "/setup/restore/object") {
    return handleRestoreObject(request, ctx);
  }
  return apiError(404, "not_found", "指定された転送経路は見つかりません。", ctx.requestId);
}
