// Shared owner CLI client library (spec §3.G / §3.F):
// - Rejects `--token` CLI arguments (owner tokens must come only from env vars or owner env files).
// - Enforces HTTPS URLs, allowing HTTP only for `localhost` and `127.0.0.1`.
// - Provides interactive confirmation / `--yes` gating for destructive operations.
// - Formats owner API errors consistently without ever echoing secrets.

import { existsSync, readFileSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";
import { createInterface } from "node:readline/promises";

export class OwnerCliError extends Error {
  constructor(message, code = "cli_error") {
    super(message);
    this.code = code;
  }
}

/**
 * Refuse any `--token` / `--token=...` CLI argument so owner tokens are never
 * passed via process argv (which leaks into shell history and process listings).
 */
export function assertNoTokenArg(argv) {
  for (const arg of argv) {
    if (arg === "--token" || arg.startsWith("--token=")) {
      throw new OwnerCliError(
        "エラー: --token オプションはセキュリティ上の理由で廃止されました。オーナートークンは環境変数 CTXBASE_OWNER_TOKEN または所有者用設定ファイル（~/.config/ctxbase/owner.env や ./.env）に設定してください。",
        "token_arg_forbidden",
      );
    }
  }
}

/**
 * Validate the ctxbase base URL:
 * - Only `https:` is allowed, except `http:` strictly for `localhost` or `127.0.0.1`.
 * - Rejects embedded userinfo, query strings, fragments, and non-HTTP(S) schemes.
 */
export function validateOwnerUrl(rawUrl) {
  if (typeof rawUrl !== "string" || !rawUrl.trim()) {
    throw new OwnerCliError(
      "エラー: CTXBASE_URL を指定してください（https://... または開発用の http://localhost / http://127.0.0.1）。",
      "missing_url",
    );
  }
  let parsed;
  try {
    parsed = new URL(rawUrl.trim());
  } catch {
    throw new OwnerCliError(`エラー: URL の形式が不正です: ${rawUrl}`, "invalid_url");
  }
  if (parsed.username || parsed.password) {
    throw new OwnerCliError("エラー: URL に認証情報（user:pass@）を含めることはできません。", "invalid_url");
  }
  if (parsed.search || parsed.hash) {
    throw new OwnerCliError("エラー: ベースURLにクエリ文字列やフラグメントを含めることはできません。", "invalid_url");
  }
  const proto = parsed.protocol.toLowerCase();
  const host = parsed.hostname.toLowerCase();
  if (proto === "https:") {
    return rawUrl.trim().replace(/\/+$/, "");
  }
  if (proto === "http:") {
    if (host === "localhost" || host === "127.0.0.1") {
      return rawUrl.trim().replace(/\/+$/, "");
    }
    throw new OwnerCliError(
      "エラー: HTTP URL は localhost と 127.0.0.1 のみ許可されています。外部サーバーには https:// を指定してください。",
      "insecure_http_url",
    );
  }
  throw new OwnerCliError(
    `エラー: 未対応の URL スキームです（${proto}）。https:// を指定してください。`,
    "invalid_url_scheme",
  );
}

/**
 * Load owner configuration from home (`~/.config/ctxbase/env`, `~/.config/ctxbase/owner.env`)
 * and project-local (`.env`, `.ctxbase/owner.env`) files.
 * Project-local files take precedence over home files, and process environment variables
 * always take precedence over all files.
 */
export function loadOwnerEnvFiles(opts = {}) {
  const cwd = opts.cwd ?? process.cwd();
  const home = opts.home ?? homedir();
  const out = {};
  // Loaded from lowest to highest precedence (later files override earlier ones).
  const candidates = [
    join(home, ".config", "ctxbase", "env"),
    join(home, ".config", "ctxbase", "owner.env"),
    join(cwd, ".env"),
    join(cwd, ".ctxbase", "owner.env"),
  ];
  for (const file of candidates) {
    if (!existsSync(file)) continue;
    try {
      const lines = readFileSync(file, "utf8").split(/\r?\n/);
      for (const raw of lines) {
        const line = raw.trim();
        if (!line || line.startsWith("#")) continue;
        const eq = line.indexOf("=");
        if (eq <= 0) continue;
        const key = line.slice(0, eq).trim();
        let val = line.slice(eq + 1).trim();
        if ((val.startsWith('"') && val.endsWith('"')) || (val.startsWith("'") && val.endsWith("'"))) {
          val = val.slice(1, -1);
        }
        if (val) out[key] = val;
      }
    } catch {
      // ignore unreadable env file
    }
  }
  return out;
}

export function takeOption(args, flag) {
  const idx = args.indexOf(flag);
  if (idx < 0) return undefined;
  const val = args[idx + 1];
  args.splice(idx, 2);
  return val;
}

export function takeBool(args, flag) {
  const idx = args.indexOf(flag);
  if (idx < 0) return false;
  args.splice(idx, 1);
  return true;
}

/**
 * Resolve validated base URL and owner token from argv (`--url` only), env vars,
 * and owner env files. Always rejects `--token` in argv.
 */
export function resolveOwnerConfig(argv, opts = {}) {
  assertNoTokenArg(argv);
  const args = [...argv];
  const env = opts.env ?? process.env;
  const fileEnv = loadOwnerEnvFiles({ cwd: opts.cwd, home: opts.home });
  const baseRaw = takeOption(args, "--url") ?? env.CTXBASE_URL ?? fileEnv.CTXBASE_URL ?? "";
  const ownerToken = env.CTXBASE_OWNER_TOKEN ?? fileEnv.CTXBASE_OWNER_TOKEN ?? "";

  if (!baseRaw || !ownerToken) {
    throw new OwnerCliError(
      "エラー: CTXBASE_URL と CTXBASE_OWNER_TOKEN を環境変数または ~/.config/ctxbase/owner.env に設定してください（--help で使い方表示）。",
      "missing_credentials",
    );
  }
  const base = validateOwnerUrl(baseRaw);
  return { base, ownerToken, args };
}

/**
 * Gate destructive CLI operations behind interactive confirmation or `--yes`.
 * In non-TTY contexts without `--yes`, always refuses with an actionable error.
 */
export async function confirmDestructive(opts) {
  const {
    prompt,
    yes = false,
    stdin = process.stdin,
    stdout = process.stdout,
    log = console.log,
    cancelMessage = "中止しました（変更は行っていません）。",
  } = opts;
  if (yes) return true;
  if (!stdin.isTTY) {
    throw new OwnerCliError(
      "確認なしではこの操作を実行しません。対話端末で確認するか --yes を指定してください。",
      "confirmation_required",
    );
  }
  const rl = createInterface({ input: stdin, output: stdout });
  let answer = "";
  try {
    answer = (await rl.question(`${prompt} [y/N]: `)).trim().toLowerCase();
  } finally {
    rl.close();
  }
  if (answer !== "y" && answer !== "yes") {
    log(cancelMessage);
    return false;
  }
  return true;
}

export function formatOwnerApiError(path, status, json, reqId = "") {
  const msg = (json && (json.message || json.error)) || `HTTP ${status}`;
  const sentNote =
    json && typeof json.sent === "boolean"
      ? json.sent
        ? " [外部AIへ送信後に失敗・自動再試行なし]"
        : " [外部AIへ送信していません]"
      : "";
  return `失敗 (${path}, HTTP ${status}${reqId ? `, requestId=${reqId}` : ""})${sentNote}: ${msg}`;
}

export function createOwnerClient({ base, ownerToken, fetchImpl = fetch }) {
  async function requestJson(path, opts = {}) {
    const method = opts.method ?? "GET";
    const body = opts.body;
    const headers = { authorization: `Bearer ${ownerToken}` };
    if (body !== undefined) headers["content-type"] = "application/json";
    let res;
    try {
      res = await fetchImpl(`${base}${path}`, {
        method,
        headers,
        body: body !== undefined ? JSON.stringify(body) : undefined,
      });
    } catch {
      throw new OwnerCliError(
        `失敗 (${path}): サーバーへ接続できませんでした（${base}）。URL と通信状況を確認してください。`,
        "network_error",
      );
    }
    const json = await res.json().catch(() => null);
    const reqId = (json && json.requestId) || res.headers.get("x-request-id") || "";
    const retryAfter = res.headers.get("retry-after") || "";
    return { ok: res.ok, status: res.status, json, reqId, retryAfter };
  }

  async function callSetup(path, method = "GET", body = undefined) {
    let result;
    try {
      result = await requestJson(path, { method, body });
    } catch (err) {
      console.error(err instanceof Error ? err.message : String(err));
      process.exit(1);
    }
    const { ok, status, json, reqId, retryAfter } = result;
    if (!ok) {
      console.error(formatOwnerApiError(path, status, json, reqId));
      if (status === 409 && json?.error === "config_conflict") {
        console.error("再実行する前に `npm run admin -- status` で最新の設定を確認してください。");
      } else if (status === 409 && json?.error === "token_already_exists") {
        console.error("既存の接続キーを上書きする場合は `npm run admin -- agent issue-token <id> --yes` を実行してください。");
      } else if (status === 503 && json?.error === "config_invalid") {
        console.error("`npm run admin -- diagnostics` で壊れた設定の詳細と復旧手順を確認してください。");
      } else if (status === 400 && json?.error === "blocked_content" && json?.canOverride) {
        console.error(`一致した禁止パターン: ${json.label ?? "不明"}`);
        console.error("秘密情報ではなく誤検知であることを確認した場合は、--allow-blocked-override を付けて再実行してください。");
      } else if (status === 429) {
        console.error(`レート制限に達しました。${retryAfter || "60"} 秒ほど待ってから再実行してください。`);
      }
      process.exit(1);
    }
    return json;
  }

  return {
    base,
    requestJson,
    callSetup,
    getDiagnostics: () => requestJson("/setup/diagnostics", { method: "GET" }),
    getAudit: (limit = 50) =>
      requestJson(`/setup/audit?limit=${encodeURIComponent(String(limit))}`, { method: "GET" }),
    getBackupManifest: () => requestJson("/setup/backup/manifest", { method: "GET" }),
    migrationDryRun: () => requestJson("/setup/migration/dry-run", { method: "POST", body: {} }),
    getMigrationReport: (reportId) =>
      requestJson(`/setup/migration/report?reportId=${encodeURIComponent(reportId)}`, { method: "GET" }),
    migrationApply: (payload) => requestJson("/setup/migration/apply", { method: "POST", body: payload }),
  };
}

/**
 * Format `GET /setup/diagnostics` JSON into consistent human-readable Japanese lines
 * without ever emitting memory bodies or secrets.
 */
export function formatDiagnosticsLines(diag, base = "") {
  const lines = [];
  lines.push(`ctxbase v${diag.version} 診断${base ? ` (${base})` : ""}`);
  lines.push(
    `設定状態: ${diag.configState} / schema=${String(diag.schemaVersion ?? "null")} / 対象: ${diag.configTarget} / configVersion=${diag.configVersion ?? "null"}`,
  );
  lines.push(`移行要否: ${diag.migrationRequired ? "必要" : "不要"}`);

  if (diag.migration) {
    const m = diag.migration;
    lines.push("\n[移行状況]");
    lines.push(
      `  データ形式: ${m.dataFormat} / 設定移行: ${m.configNeedsMigration ? "必要" : "不要"} / オブジェクト: 完了 ${m.objects?.migratedCount ?? 0} / 未移行 ${m.objects?.pendingCount ?? 0} / 破損 ${m.objects?.invalidCount ?? 0}（合計 ${m.objects?.totalCount ?? 0}）`,
    );
    lines.push(`  完了済み欄: ${(m.completedSections || []).join(", ") || "なし"}`);
    lines.push(`  未移行欄: ${(m.pendingSections || []).join(", ") || "なし"}`);
    if (Array.isArray(m.invalidSections) && m.invalidSections.length > 0) {
      lines.push(`  破損欄: ${m.invalidSections.join(", ")}`);
    }
    if (Array.isArray(m.objects?.pendingKeys) && m.objects.pendingKeys.length > 0) {
      lines.push(`  未移行キー: ${m.objects.pendingKeys.join(", ")}`);
    }
    if (m.compatibility) {
      lines.push(
        `  Bearer継続: ${m.compatibility.bearerTokensPreserved ? "可能" : "要修正"} / OAuth再認可: ${m.compatibility.oauthReauthorizationRequired ? "必要（移行後1回）" : "不要"} / 自動下書き: なし（手動生成のみ）`,
      );
    }
    if (Array.isArray(m.latestReports) && m.latestReports.length > 0) {
      lines.push(`  直近移行レポート (${m.latestReports.length} 件):`);
      for (const rep of m.latestReports.slice(0, 5)) {
        lines.push(
          `    - ${rep.reportId} (${rep.createdAt ?? "日時不明"} / canApply=${String(rep.canApply)} / migrationNeeded=${String(rep.migrationNeeded)})`,
        );
      }
    }
  }

  if (diag.r2 || diag.durableObject || diag.rateLimitBindings) {
    lines.push("\n[基盤・binding]");
    if (diag.r2) {
      lines.push(`  R2: ${diag.r2.ok ? `OK (オブジェクト ${diag.r2.objectCount} 件)` : `エラー (${diag.r2.error ?? "不明"})`}`);
    }
    if (diag.durableObject) {
      lines.push(
        `  Durable Object: ${diag.durableObject.ok ? "OK" : `エラー (${diag.durableObject.error ?? "不明"})`} (mode=${diag.durableObject.mode}, configured=${String(diag.durableObject.configured)})`,
      );
    }
    if (diag.rateLimitBindings) {
      const rl = diag.rateLimitBindings;
      lines.push(
        `  レート制限 binding: ${rl.ok ? "OK" : `不足あり（未設定: ${(rl.missing || []).join(", ")}）`}`,
      );
    }
    if (diag.bindings) {
      lines.push(
        `  オーナートークンハッシュ: ${diag.bindings.ownerTokenHashConfigured ? "設定済み" : "未設定"} / 旧 CTXBASE_CONFIG Secret: ${diag.bindings.legacyConfigSecretPresent ? "あり" : "なし"}`,
      );
    }
  }

  if (diag.storageSummary) {
    const ss = diag.storageSummary;
    lines.push("\n[ストレージ要約]");
    lines.push(
      `  現行欄: ${ss.currentSectionCount} 件 / archive: ${ss.archiveFileCount} 件 / 無効archiveキー: ${ss.invalidArchiveKeyCount} 件 / header履歴: ${ss.headerHistoryCount} 件`,
    );
    if (Array.isArray(ss.invalidArchiveKeys) && ss.invalidArchiveKeys.length > 0) {
      for (const inv of ss.invalidArchiveKeys) {
        lines.push(`    - [無効archive] ${inv.key}: ${inv.message}`);
      }
    }
  }

  if (diag.backupReadiness) {
    const br = diag.backupReadiness;
    lines.push("\n[バックアップ整合性要約]");
    lines.push(
      `  実行可否: ${br.canBackup ? "可能" : `不可（理由: ${(br.blockedReasons || []).join(", ")}）`} / 対象オブジェクト: ${br.allowlistedObjectCount} 件 (${br.totalBytes} B) / 除外: ${br.excludedObjectCount} 件`,
    );
    if ((br.quarantinedConfigCount ?? 0) > 0 || (br.quarantinedProposalCount ?? 0) > 0) {
      lines.push(
        `  退避済みオブジェクト: 設定 ${br.quarantinedConfigCount ?? 0} 件 / まとめ案 ${br.quarantinedProposalCount ?? 0} 件`,
      );
    }
  }

  if (diag.oauth) {
    const o = diag.oauth;
    lines.push("\n[OAuth client]");
    lines.push(
      `  承認済み: ${o.approvedClientCount} 件 / 未承認: ${o.unapprovedClientCount} 件（期限切れ未承認: ${o.expiredUnapprovedClientCount ?? 0} 件、不正: ${o.invalidClientCount ?? 0} 件） / 認可コード: ${o.codeCount ?? 0} 件`,
    );
  }

  if (Array.isArray(diag.configIssues) && diag.configIssues.length > 0) {
    lines.push("\n[設定の問題]");
    for (const issue of diag.configIssues) {
      lines.push(`  - ${issue.path} [${issue.code}]: ${issue.message}`);
    }
  }
  if (Array.isArray(diag.configHistory) && diag.configHistory.length > 0) {
    lines.push(`\n[設定履歴] ${diag.configHistory.length} 件`);
    for (const h of diag.configHistory) {
      lines.push(`  - ${h.operationId} (${h.savedAt ?? "日時不明"})`);
    }
  }
  if (Array.isArray(diag.pendingTransactions) && diag.pendingTransactions.length > 0) {
    lines.push(`\n[未完了のトランザクション] ${diag.pendingTransactions.length} 件`);
    for (const tx of diag.pendingTransactions) {
      if (tx.valid) {
        lines.push(
          `  - ${tx.section}: ${tx.type} (op=${tx.operationId}, archives=${tx.archiveMoveCount}, createdAt=${tx.createdAt})`,
        );
      } else {
        lines.push(`  - ${tx.key} [破損]: ${tx.error ?? "解析不可"}`);
      }
    }
  }
  if (Array.isArray(diag.proposalErrors) && diag.proposalErrors.length > 0) {
    lines.push(`\n[破損したまとめ案] ${diag.proposalErrors.length} 件`);
    for (const pe of diag.proposalErrors) {
      lines.push(`  - ${pe.section ?? pe.key} [${pe.code}]: ${pe.message}`);
    }
  }
  if (diag.promotionLlm) {
    const llm = diag.promotionLlm;
    lines.push("\n[まとめ案の手動生成（外部LLM）]");
    lines.push(`  APIキー: ${llm.hasApiKey ? "あり" : "なし"} / 送信先確定: ${llm.canResolveDestination ? "可能" : "不可"}`);
    if (llm.canResolveDestination) {
      lines.push(`  送信先: ${llm.provider} / ${llm.model} (${llm.baseUrl})`);
    } else if (llm.message) {
      lines.push(`  理由: ${llm.message}`);
    }
  }
  if (diag.operationalState) {
    const op = diag.operationalState;
    lines.push("\n[現在の動作状態（確認できた事実のみ）]");
    if (op.reads) lines.push(`  読み取り: ${op.reads.status} — ${op.reads.summary}`);
    if (op.writes) lines.push(`  書き込み: ${op.writes.status} — ${op.writes.summary}`);
    if (op.externalSend) lines.push(`  外部送信: ${op.externalSend.status} — ${op.externalSend.summary}`);
    if (Array.isArray(op.nextChecks) && op.nextChecks.length > 0) {
      lines.push("  次に確認する場所:");
      for (const item of op.nextChecks) {
        lines.push(`    - ${item}`);
      }
    }
  }

  if (diag.audit) {
    const a = diag.audit;
    lines.push("\n[監査リングバッファ要約]");
    lines.push(
      `  状態: ${a.status} / 保持: ${a.retainedCount ?? 0} 件（最大 ${a.maxEvents ?? 200} 件、累計 ${a.totalRecorded ?? 0} 件、押し出し ${a.droppedCount ?? 0} 件）`,
    );
    if (a.coverageNote) {
      lines.push(`  注意: ${a.coverageNote}`);
    }
    if (Array.isArray(a.recentEvents) && a.recentEvents.length > 0) {
      for (const ev of a.recentEvents.slice(0, 10)) {
        lines.push(`  - ${formatAuditEventLine(ev)}`);
      }
    }
  }

  if (diag.incidentPaths) {
    const inc = diag.incidentPaths;
    lines.push("\n[漏えい・緊急時の対処導線]");
    if (inc.sessionRevokeAll?.cli) lines.push(`  全セッション失効:       ${inc.sessionRevokeAll.cli}`);
    if (inc.ownerTokenReset?.cli) lines.push(`  オーナートークン再発行: ${inc.ownerTokenReset.cli}`);
    if (inc.agentRevoke?.cli) lines.push(`  AI個別の接続失効:       ${inc.agentRevoke.cli}`);
    if (inc.bearerReissue?.cli) lines.push(`  Bearerトークン再発行:   ${inc.bearerReissue.cli}`);
    if (inc.oauthSecretRotate?.cli) lines.push(`  OAuth署名鍵の切替:      ${inc.oauthSecretRotate.cli}`);
    if (inc.auditInspect?.cli) lines.push(`  監査ログ確認:           ${inc.auditInspect.cli}`);
    if (inc.llmApiKeyReplace?.note) lines.push(`  LLM APIキー差し替え:    ${inc.llmApiKeyReplace.note}`);
    if (inc.operationsDoc) lines.push(`  運用手順書:             ${inc.operationsDoc} / 撤去手順書: ${inc.removalDoc ?? "docs/removal.md"}`);
  }

  if (Array.isArray(diag.recoverySteps) && diag.recoverySteps.length > 0) {
    lines.push("\n[復旧・次の手順]");
    for (const step of diag.recoverySteps) {
      lines.push(`  - ${step}`);
    }
  }
  return lines;
}

export function formatAuditEventLine(ev) {
  const details = [];
  if (ev.targetAgentId) details.push(`agent=${ev.targetAgentId}`);
  if (ev.section) details.push(`section=${ev.section}`);
  if (ev.action) details.push(`action=${ev.action}`);
  if (ev.provider) details.push(`provider=${ev.provider}`);
  if (ev.model) details.push(`model=${ev.model}`);
  if (ev.reportId) details.push(`report=${ev.reportId}`);
  if (ev.operationId) details.push(`op=${ev.operationId}`);
  if (typeof ev.count === "number") details.push(`count=${ev.count}`);
  if (ev.errorCode) details.push(`error=${ev.errorCode}`);
  return `${ev.at ?? "日時不明"} [${ev.outcome ?? "unknown"}] ${ev.type ?? "unknown"}${details.length > 0 ? ` (${details.join(", ")})` : ""}`;
}

export function formatAuditLines(audit, base = "") {
  const lines = [];
  lines.push(`ctxbase 監査リングバッファ${base ? ` (${base})` : ""}`);
  lines.push(
    `状態: ${audit.status} / 保持: ${audit.retainedCount ?? 0} 件（最大 ${audit.maxEvents ?? 200} 件、累計 ${audit.totalRecorded ?? 0} 件、押し出し ${audit.droppedCount ?? 0} 件）`,
  );
  if (audit.oldestEventAt || audit.latestEventAt) {
    lines.push(`保持範囲: ${audit.oldestEventAt ?? "なし"} 〜 ${audit.latestEventAt ?? "なし"}`);
  }
  if (audit.coverageNote) {
    lines.push(`注意: ${audit.coverageNote}`);
  }
  if (audit.error) {
    lines.push(`エラー: ${audit.error}`);
  }
  const events = Array.isArray(audit.recentEvents) ? audit.recentEvents : [];
  if (events.length === 0) {
    lines.push("\n（表示対象の監査イベントはありません）");
  } else {
    lines.push(`\n[直近の監査イベント (${events.length} 件・新しい順)]`);
    for (const ev of events) {
      lines.push(`  - ${formatAuditEventLine(ev)}`);
    }
  }
  return lines;
}
