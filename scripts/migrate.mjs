// Single-purpose owner migration CLI (spec §4.1 & §3.F):
//   npm run migrate -- dry-run [--json] [--url <URL>]
//   npm run migrate -- apply --report <report-id> [--backup <移行前バックアップパス>]
//                      [--confirm-drop-custom-regex] [--confirm-clamp-limits]
//                      [--confirm-drop-unknown-fields] [--yes] [--json] [--url <URL>]
//
// Security & operational invariants:
// - `--token` CLI arguments are refused; owner token comes only from env / owner.env.
// - Only HTTPS URLs are accepted (except HTTP on localhost / 127.0.0.1).
// - Never prints memory bodies, tokens, Bearer hashes, Secrets, API keys, or custom regex bodies.
// - Before `apply`, always displays the mandatory rollback warning together with the backup path
//   and requires interactive confirmation or `--yes` (plus explicit `--confirm-*` flags for any
//   confirmable config changes).
// - On partial failure, reports progress and instructs resuming with the same `--report <id>`.

import { resolve as resolvePath } from "node:path";
import { fileURLToPath } from "node:url";

import {
  OwnerCliError,
  assertNoTokenArg,
  confirmDestructive,
  createOwnerClient,
  formatOwnerApiError,
  resolveOwnerConfig,
  takeBool,
  takeOption,
} from "./lib/owner-client.mjs";

const ROLLBACK_NOTICE =
  "移行後は旧バージョンへロールバックできません。移行前バックアップのパスを確認してください。";

const PRESERVATION_NOTE =
  "原本の保全は、移行前バックアップ（npm run backup）とレポート内の旧ハッシュ（SHA-256）による同定で行います。";

const CONFIRMATION_FLAG_MAP = {
  drop_custom_regex: "--confirm-drop-custom-regex",
  clamp_limits: "--confirm-clamp-limits",
  drop_unknown_fields: "--confirm-drop-unknown-fields",
};

const HELP = `ctxbase 移行 CLI（データ形式 v2 / 設定 schema v2 への明示的移行）

環境変数（または ~/.config/ctxbase/owner.env / ./.env）:
  CTXBASE_URL          例: https://ctxbase.example.workers.dev（HTTP は localhost / 127.0.0.1 のみ許可）
  CTXBASE_OWNER_TOKEN  オーナートークン（ctxo_...。--token 引数は使用不可）

コマンド:
  npm run migrate -- dry-run [--json] [--url <URL>]
      移行対象・件数・疑わしい構造・設定の問題・SHA-256ハッシュを監査し、
      _system/migration-reports/<report-id>.json へ保存して要約を表示します（データは変更しません）。

  npm run migrate -- apply --report <report-id> [--backup <移行前バックアップパス>] [確認オプション] [--yes] [--json] [--url <URL>]
      dry-run で発行された report ID を使って v2 へ移行します（冪等・途中失敗時は同じ report ID で再開可能）。
      確認オプション（dry-run で要確認となった場合のみ）:
        --confirm-drop-custom-regex   旧カスタム正規表現の無効化を確認して移行する
        --confirm-clamp-limits        範囲外の上限値を v2 の推奨値へ変更することを確認して移行する
        --confirm-drop-unknown-fields 旧設定の未知フィールドを除外することを確認して移行する
`;

function shortSha(sha) {
  if (!sha || typeof sha !== "string") return "-";
  return `${sha.slice(0, 12)}...`;
}

export function formatDryRunReportLines(report) {
  const lines = [];
  lines.push("=== ctxbase 移行 dry-run レポート（データは変更していません） ===");
  lines.push(`report ID: ${report.reportId}`);
  lines.push(`保存キー: ${report.reportKey}`);
  lines.push(`作成日時: ${report.createdAt} / アプリ版: v${report.appVersion}`);
  lines.push(
    `現在状態: データ形式=${report.currentDataFormat} / 設定=${report.currentConfigState} (schema=${String(report.currentConfigSchema ?? "null")})`,
  );
  lines.push(
    `移行要否: ${report.migrationNeeded ? "必要" : "不要（対象ゼロ）"} / apply可否: ${report.canApply ? (report.requiredConfirmations?.length ? "要オーナー確認" : "可能") : "不可（blockerあり）"}`,
  );

  const mdTargets = report.objects?.markdown ?? [];
  const mdPending = mdTargets.filter((m) => m.needsMigration);
  lines.push(`\n[欄ごとの状況] 全 ${report.sections?.length ?? 0} 欄（移行対象ファイル: ${mdPending.length} / ${mdTargets.length} 件）`);
  for (const s of report.sections ?? []) {
    const curLabel = s.current ? `現行=${s.current.formatVersion}(${s.current.entryCount}件)` : "現行なし";
    lines.push(
      `  - ${s.section} [${s.format}] ${curLabel} / archive=${s.archiveCount}件 / 合計entry=${s.totalEntryCount}件${s.needsMigration ? " [要移行]" : " [v2済]"}`,
    );
    if (s.current) {
      lines.push(
        `      ${s.current.key}: sha256=${shortSha(s.current.beforeSha256)}${s.current.needsMigration && s.current.afterSha256 ? ` -> ${shortSha(s.current.afterSha256)}` : ""}`,
      );
    }
    for (const arch of s.archives ?? []) {
      lines.push(
        `      ${arch.key}: sha256=${shortSha(arch.beforeSha256)}${arch.needsMigration && arch.afterSha256 ? ` -> ${shortSha(arch.afterSha256)}` : ""}`,
      );
    }
  }

  const proposals = report.objects?.proposals ?? [];
  if (proposals.length > 0) {
    lines.push(`\n[まとめ案] ${proposals.length} 件`);
    for (const p of proposals) {
      lines.push(
        `  - ${p.section || p.key}: ${p.outcome} (対象 ${p.sourceEntryCount} 件)${p.reason ? ` — ${p.reason}` : ""}`,
      );
    }
  }

  const cfg = report.objects?.config;
  if (cfg) {
    lines.push(
      `\n[設定] 状態=${cfg.state} / 対象=${cfg.key ?? "なし"} / 移行=${cfg.needsMigration ? "必要" : "不要"}`,
    );
    if (cfg.beforeSha256) {
      lines.push(
        `  sha256: ${shortSha(cfg.beforeSha256)}${cfg.needsMigration && cfg.afterSha256 ? ` -> ${shortSha(cfg.afterSha256)}` : ""}`,
      );
    }
    if (cfg.customRegex?.present) {
      lines.push(
        `  カスタム正規表現: ${cfg.customRegex.count} 件（ラベル: ${(cfg.customRegex.labels || []).join(", ")}。パターン本文は非表示）`,
      );
    }
    if (Array.isArray(cfg.autoFixes) && cfg.autoFixes.length > 0) {
      lines.push("  自動正規化予定:");
      for (const fix of cfg.autoFixes) lines.push(`    - ${fix}`);
    }
    if (cfg.legacySecretNotice) {
      lines.push(`  補足: ${cfg.legacySecretNotice}`);
    }
  }

  const susp = report.suspiciousSummary;
  if (susp && susp.totalCount > 0) {
    lines.push(`\n[疑わしい構造・監査所見] 合計 ${susp.totalCount} 件（本文は含みません）`);
    for (const [k, cnt] of Object.entries(susp.byKind || {})) {
      lines.push(`  - ${k}: ${cnt} 件`);
    }
    for (const item of (susp.items || []).slice(0, 30)) {
      const meta = [
        item.line !== undefined ? `line=${item.line}` : null,
        item.at ? `at=${item.at}` : null,
        item.via ? `via=${item.via}` : null,
      ]
        .filter(Boolean)
        .join(", ");
      lines.push(`    * [${item.severity}] ${item.kind} (${item.key}${meta ? ` / ${meta}` : ""}): ${item.message}`);
    }
  }

  if (Array.isArray(report.blockers) && report.blockers.length > 0) {
    lines.push(`\n[apply を止める問題 (blocker)] ${report.blockers.length} 件`);
    for (const b of report.blockers) {
      lines.push(`  - [${b.category}/${b.code}] ${b.key ?? b.path ?? ""}: ${b.message}`);
    }
  }

  if (Array.isArray(report.warnings) && report.warnings.length > 0) {
    lines.push(`\n[確認事項・警告 (warning)] ${report.warnings.length} 件`);
    for (const w of report.warnings) {
      const flagHint = w.confirmationKind ? ` (要確認: ${CONFIRMATION_FLAG_MAP[w.confirmationKind]})` : "";
      lines.push(`  - [${w.category}/${w.code}] ${w.key ?? w.path ?? ""}${flagHint}: ${w.message}`);
    }
  }

  if (report.compatibility) {
    const c = report.compatibility;
    lines.push("\n[移行後の互換性と影響]");
    lines.push(`  - Bearer: ${c.bearerTokensPreserved ? "継続利用可能" : "要修正"}（${c.bearerNote}）`);
    lines.push(`  - OAuth: ${c.oauthReauthorizationRequired ? "移行後1回の再認可が必要" : "再認可不要"}（${c.oauthReauthorizationScope?.note ?? ""}）`);
    lines.push(`  - ブラウザ管理画面: ${c.browserReloginRequired ? "移行後1回の再ログインが必要" : "再ログイン不要"}`);
    lines.push(`  - まとめ案生成: ${c.autoDraftNote}`);
    lines.push(`  - ロールバック不可: ${c.rollbackNotice}`);
    lines.push(`  - 原本保全: ${c.preservationNote}`);
  }

  if (report.migrationNeeded && report.canApply) {
    const extraFlags = (report.requiredConfirmations || [])
      .map((k) => CONFIRMATION_FLAG_MAP[k])
      .filter(Boolean)
      .join(" ");
    lines.push("\n[次の手順]");
    lines.push("  1. まだの場合は移行前バックアップを取得: npm run backup -- <出力先ディレクトリ>");
    lines.push(
      `  2. 移行を実行: npm run migrate -- apply --report ${report.reportId} --backup <バックアップパス>${extraFlags ? ` ${extraFlags}` : ""}`,
    );
  }
  return lines;
}

export async function runMigrateCli(argv, opts = {}) {
  assertNoTokenArg(argv);
  const log = opts.log ?? ((line) => console.log(line));
  const errLog = opts.error ?? ((line) => console.error(line));

  if (argv.length === 0 || argv.includes("--help") || argv.includes("-h") || argv[0] === "help") {
    log(HELP.trimEnd());
    return { ok: true, help: true };
  }

  const resolved = resolveOwnerConfig(argv, {
    env: opts.env,
    cwd: opts.cwd,
    home: opts.home,
  });
  const { base, ownerToken, args } = resolved;
  const jsonOutput = takeBool(args, "--json");
  const client = createOwnerClient({ base, ownerToken, fetchImpl: opts.fetchImpl });

  const sub = args.shift();
  if (sub === "dry-run") {
    const res = await client.migrationDryRun();
    if (!res.ok) {
      throw new OwnerCliError(
        formatOwnerApiError("/setup/migration/dry-run", res.status, res.json, res.reqId),
        res.json?.error || "migration_dry_run_failed",
      );
    }
    if (jsonOutput) {
      log(JSON.stringify(res.json, null, 2));
    } else {
      for (const line of formatDryRunReportLines(res.json)) log(line);
    }
    return { ok: true, command: "dry-run", report: res.json };
  }

  if (sub === "apply") {
    const reportOpt = takeOption(args, "--report") ?? takeOption(args, "--report-id");
    const backupOpt = takeOption(args, "--backup") ?? takeOption(args, "--backup-path");
    const yes = takeBool(args, "--yes") || takeBool(args, "-y");
    const confirmDropRegex = takeBool(args, "--confirm-drop-custom-regex");
    const confirmClampLimits = takeBool(args, "--confirm-clamp-limits");
    const confirmDropUnknown = takeBool(args, "--confirm-drop-unknown-fields");
    const positionalReport = args.shift();
    const reportId = reportOpt ?? positionalReport;

    if (!reportId) {
      throw new OwnerCliError(
        "エラー: apply には dry-run で発行された --report <report-id> が必須です。先に `npm run migrate -- dry-run` を実行してください。",
        "missing_report_id",
      );
    }

    const reportRes = await client.getMigrationReport(reportId);
    if (!reportRes.ok) {
      throw new OwnerCliError(
        formatOwnerApiError("/setup/migration/report", reportRes.status, reportRes.json, reportRes.reqId),
        reportRes.json?.error || "report_fetch_failed",
      );
    }
    const report = reportRes.json;

    if (!report.canApply || (Array.isArray(report.blockers) && report.blockers.length > 0)) {
      errLog(`移行レポート（${reportId}）には apply を止める問題（blocker）が ${report.blockers?.length ?? 0} 件あります:`);
      for (const b of report.blockers || []) {
        errLog(`  - [${b.category}/${b.code}] ${b.key ?? b.path ?? ""}: ${b.message}`);
      }
      throw new OwnerCliError(
        "blocker が残っているため apply を実行できません。問題を解消してから新しく dry-run を実行してください。",
        "migration_blocked",
      );
    }

    const confirmations = [];
    if (confirmDropRegex) confirmations.push("drop_custom_regex");
    if (confirmClampLimits) confirmations.push("clamp_limits");
    if (confirmDropUnknown) confirmations.push("drop_unknown_fields");

    const requiredConfirmations = Array.isArray(report.requiredConfirmations)
      ? report.requiredConfirmations
      : [];
    const missingConfirmations = requiredConfirmations.filter((c) => !confirmations.includes(c));
    if (missingConfirmations.length > 0) {
      const neededFlags = missingConfirmations.map((c) => CONFIRMATION_FLAG_MAP[c] || c);
      throw new OwnerCliError(
        `オーナー確認が必要な設定項目が未指定です（${missingConfirmations.join(", ")}）。dry-run レポートを確認のうえ ${neededFlags.join(" ")} を付けて再実行してください。`,
        "migration_confirmation_required",
      );
    }

    const resolvedBackupPath = backupOpt ? resolvePath(opts.cwd ?? process.cwd(), backupOpt) : null;
    const backupDisplay = resolvedBackupPath ?? "（未指定: --backup <移行前バックアップのパス> で指定してください）";

    if (!jsonOutput) {
      log("=== 移行 apply 実行前の最終確認 ===");
      log(`report ID: ${reportId}`);
      log(ROLLBACK_NOTICE);
      log(`移行前バックアップのパス: ${backupDisplay}`);
      log(PRESERVATION_NOTE);
    }

    const confirmed = await confirmDestructive({
      prompt: `${ROLLBACK_NOTICE} 移行前バックアップのパス（${backupDisplay}）を確認済みで、report ${reportId} を適用しますか？`,
      yes,
      stdin: opts.stdin,
      stdout: opts.stdout,
    });
    if (!confirmed) {
      return { ok: false, cancelled: true, reportId };
    }

    const payload = {
      reportId,
      confirmNoRollback: true,
      ...(confirmations.length > 0 ? { confirmations } : {}),
      ...(resolvedBackupPath ? { backupPath: resolvedBackupPath } : {}),
    };
    const applyRes = await client.migrationApply(payload);
    if (!applyRes.ok) {
      const errJson = applyRes.json;
      const baseMsg = formatOwnerApiError("/setup/migration/apply", applyRes.status, errJson, applyRes.reqId);
      const detailLines = [baseMsg];
      if (applyRes.status === 409 && errJson?.error === "migration_conflict") {
        detailLines.push(`競合キー: ${errJson.conflictKey ?? "不明"}`);
        detailLines.push("対象が dry-run 後から変更されています。新しく `npm run migrate -- dry-run` を実行してください。");
      } else if (applyRes.status === 503 && errJson?.resumableWithSameReportId) {
        detailLines.push(
          `中断箇所: ${errJson.failedKey ?? "不明"}（適用済み: ${errJson.applied?.length ?? 0} 件 / スキップ: ${errJson.skipped?.length ?? 0} 件 / 残り: ${errJson.remaining?.length ?? 0} 件）`,
        );
        detailLines.push(
          `同じ report ID で再開できます: npm run migrate -- apply --report ${reportId}${resolvedBackupPath ? ` --backup "${resolvedBackupPath}"` : ""}`,
        );
      }
      throw new OwnerCliError(detailLines.join("\n"), errJson?.error || "migration_apply_failed");
    }

    const result = applyRes.json;
    if (jsonOutput) {
      log(JSON.stringify(result, null, 2));
    } else {
      const sum = result.summary ?? {};
      log(`\n移行が完了しました (reportId=${result.reportId})。`);
      log(
        `  Markdown: 変換 ${sum.markdownMigrated ?? 0} 件 / 完了済みスキップ ${sum.markdownSkipped ?? 0} 件`,
      );
      log(
        `  まとめ案: 変換 ${sum.proposalsMigrated ?? 0} 件 / stale化 ${sum.proposalsMarkedStale ?? 0} 件 / スキップ ${sum.proposalsSkipped ?? 0} 件`,
      );
      log(`  設定: ${sum.configStatus ?? "unknown"}`);
      log(`  完了欄: ${(result.sectionsCompleted || []).join(", ") || "なし"}`);
      if (result.backupPath) {
        log(`  確認済み移行前バックアップ: ${result.backupPath}`);
      }
      log(`  原本保全: ${result.preservationNote ?? PRESERVATION_NOTE}`);
      if (result.legacySecretNotice) {
        log(`  旧Secret: ${result.legacySecretNotice}`);
      }
      if (result.compatibility) {
        log("\n[移行後の確認事項]");
        log(`  - ${result.compatibility.bearerNote}`);
        if (result.compatibility.oauthReauthorizationScope?.note) {
          log(`  - ${result.compatibility.oauthReauthorizationScope.note}`);
        }
        if (result.compatibility.browserReloginNote) {
          log(`  - ${result.compatibility.browserReloginNote}`);
        }
        log(`  - ${result.compatibility.autoDraftNote}`);
      }
      log("\n次の手順: `npm run admin -- diagnostics` で移行後の状態を確認してください。");
    }
    return { ok: true, command: "apply", result };
  }

  throw new OwnerCliError(
    `不明なコマンドです: ${sub ?? ""}（dry-run または apply を指定してください。--help で使い方表示）`,
    "unknown_command",
  );
}

const isDirectRun =
  process.argv[1] && resolvePath(process.argv[1]) === resolvePath(fileURLToPath(import.meta.url));

if (isDirectRun) {
  try {
    await runMigrateCli(process.argv.slice(2));
  } catch (err) {
    console.error(err instanceof Error ? err.message : String(err));
    process.exit(1);
  }
}
