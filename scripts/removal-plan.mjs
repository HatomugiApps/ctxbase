#!/usr/bin/env node
// Read-only removal guide & target confirmation CLI (spec §L).
//
// Usage:
//   npm run removal-plan -- [--account-id <ID>] [--config <path>] [--offline]
//
// Security & safety invariants:
// - ALWAYS dry-run / read-only: NEVER deletes Workers, Durable Objects, R2 buckets,
//   R2 objects, Secrets, or local files.
// - Intentionally provides NO `--delete` / `--execute` / `--apply` / `--force` flag;
//   refuses with a clear message if any destructive execution flag is passed.
// - Reads `wrangler.toml` as the single source of truth (never mutates it) and inspects
//   the logged-in Cloudflare account (unless `--offline`) so the operator confirms the
//   exact account, Worker name, R2 bucket name, and Durable Object class before running
//   any removal command manually.

import { resolve } from "node:path";
import { fileURLToPath } from "node:url";

import {
  OwnerCliError,
  assertNoTokenArg,
  takeBool,
  takeOption,
} from "./lib/owner-client.mjs";
import { ProjectConfigError, loadProjectConfig } from "./lib/project-config.mjs";
import {
  WranglerError,
  createWranglerClient,
  sanitizeSensitiveText,
} from "./lib/wrangler.mjs";

export const REMOVAL_PLAN_HELP = `ctxbase removal-plan（撤去対象の確認と手順案内 CLI・読み取り専用）

役割:
  対象アカウント、Worker 名、R2 バケット名、Durable Object クラス、登録済み Secret 名を確認し、
  安全な撤去順序と実行コマンドを dry-run として表示します。
  ※ このコマンドはいかなるリソースやファイルも変更・削除しません。
  ※ すべてを無確認で削除するワンコマンドは安全のため提供していません。

使い方:
  npm run removal-plan -- [オプション]

オプション:
  --account-id <ID>     対象の Cloudflare アカウント ID（環境変数 CLOUDFLARE_ACCOUNT_ID より優先）
  --config <path>       読み取る wrangler.toml のパス（既定: wrangler.toml。変更はしません）
  --local-only          Wrangler でのリモート照会を行わず、wrangler.toml の内容だけから計画を表示（--offline も可）
  -h, --help            このヘルプを表示
`;

const FORBIDDEN_EXECUTE_FLAGS = new Set([
  "--delete",
  "--execute",
  "--apply",
  "--force",
  "--destroy",
  "--yes",
  "-y",
]);

function nextMigrationTag(migrations) {
  const used = new Set(
    (Array.isArray(migrations) ? migrations : [])
      .map((m) => (typeof m?.tag === "string" ? m.tag.trim() : ""))
      .filter(Boolean),
  );
  for (let n = 2; n <= 99; n++) {
    const tag = `v${n}-remove-do`;
    if (!used.has(tag)) return tag;
  }
  return "v99-remove-do";
}

export async function runRemovalPlanCli(argv, opts = {}) {
  assertNoTokenArg(argv);
  const log = opts.log ?? ((line) => console.log(line));
  const cwd = opts.cwd ?? process.cwd();
  const env = opts.env ?? process.env;

  const args = [...argv];
  if (args.includes("--help") || args.includes("-h") || args[0] === "help") {
    log(REMOVAL_PLAN_HELP.trimEnd());
    return { ok: true, help: true, dryRun: true, executedDeletion: false };
  }

  for (const a of args) {
    if (FORBIDDEN_EXECUTE_FLAGS.has(a)) {
      throw new OwnerCliError(
        `安全のため、撤去を一括自動実行するオプション（${a}）は提供していません。npm run removal-plan で対象を確認したうえで、docs/removal.md の手順を1つずつ手動実行してください。`,
        "destructive_execution_forbidden",
      );
    }
  }

  const offline = takeBool(args, "--local-only") || takeBool(args, "--offline");
  takeBool(args, "--dry-run"); // accepted as explicit no-op; dry-run is always the only mode
  const explicitAccountId = takeOption(args, "--account-id");
  const configOpt = takeOption(args, "--config");

  for (const a of args) {
    throw new OwnerCliError(`不明な引数です: ${a}（--help で使い方表示）`, "invalid_argument");
  }

  let projectConfig;
  try {
    projectConfig = loadProjectConfig({ cwd, configPath: configOpt });
  } catch (err) {
    if (err instanceof ProjectConfigError) {
      throw new OwnerCliError(err.message, err.code);
    }
    throw err;
  }

  let accountInfo = null;
  let remoteWorkerExists = null;
  let remoteBucketInfo = null;
  let remoteSecretNames = null;
  const inspectWarnings = [];

  if (!offline) {
    const wrangler =
      opts.wrangler ??
      createWranglerClient({
        cwd,
        env,
        configPath: configOpt,
        accountId: explicitAccountId ?? env.CLOUDFLARE_ACCOUNT_ID ?? "",
        execImpl: opts.execWrangler,
      });

    let who;
    try {
      who = wrangler.whoami();
    } catch (err) {
      throw new OwnerCliError(
        err instanceof Error ? err.message : String(err),
        err instanceof WranglerError ? err.code : "wrangler_error",
      );
    }

    const requestedAccountId = (explicitAccountId ?? env.CLOUDFLARE_ACCOUNT_ID ?? "").trim();
    if (who.accounts.length === 0) {
      throw new OwnerCliError(
        "利用可能な Cloudflare アカウントが見つかりません。`npx wrangler login` を実行するか、wrangler.toml のみ確認する場合は `--offline` を指定してください。",
        "not_logged_in",
      );
    }
    if (requestedAccountId) {
      accountInfo = who.accounts.find((a) => a.id === requestedAccountId) ?? null;
      if (!accountInfo) {
        throw new OwnerCliError(
          `指定されたアカウント ID（${requestedAccountId}）がログイン先に見つかりません。CLOUDFLARE_ACCOUNT_ID を確認してください。`,
          "account_mismatch",
        );
      }
    } else if (who.accounts.length > 1) {
      const list = who.accounts.map((a) => `  - ${a.name || "(無名)"} (${a.id})`).join("\n");
      throw new OwnerCliError(
        `複数の Cloudflare アカウントがあります。取り違え防止のため CLOUDFLARE_ACCOUNT_ID または --account-id で対象を固定してください:\n${list}`,
        "multiple_accounts",
      );
    } else {
      accountInfo = who.accounts[0];
    }
    wrangler.setAccountId(accountInfo.id);

    // Best-effort read-only inspection of current resources.
    try {
      const dep = wrangler.deploymentsList(projectConfig.workerName);
      remoteWorkerExists = dep.exists;
    } catch (err) {
      inspectWarnings.push(`Worker 存在確認をスキップしました: ${err instanceof Error ? err.message : String(err)}`);
    }
    try {
      const bi = wrangler.r2BucketInfo(projectConfig.bucketName);
      remoteBucketInfo = bi;
    } catch (err) {
      inspectWarnings.push(`R2 バケット確認をスキップしました: ${err instanceof Error ? err.message : String(err)}`);
    }
    try {
      const sl = wrangler.secretList(projectConfig.workerName);
      remoteSecretNames = sl.exists ? sl.names : [];
    } catch (err) {
      inspectWarnings.push(`Secret 一覧確認をスキップしました: ${err instanceof Error ? err.message : String(err)}`);
    }
  }

  const doClasses = projectConfig.durableObjects.map((d) => d.className).filter(Boolean);
  const effectiveDoClasses = doClasses.length > 0 ? doClasses : ["SectionAppender"];
  const deleteMigrationTag = nextMigrationTag(projectConfig.migrations);
  const accountLabel = accountInfo
    ? `${accountInfo.name ? `${accountInfo.name} (${accountInfo.id})` : accountInfo.id}`
    : explicitAccountId || env.CLOUDFLARE_ACCOUNT_ID || "（未照会: --local-only モード。実行前に npx wrangler whoami で確認してください）";
  const accountEnvPrefix = accountInfo?.id ? `CLOUDFLARE_ACCOUNT_ID=${accountInfo.id} ` : "";

  const commands = {
    backup: "npm run backup -- ./backup-final",
    deployDoRemoval: `${accountEnvPrefix}npx wrangler deploy`,
    deleteWorker: `${accountEnvPrefix}npx wrangler delete --name ${projectConfig.workerName}`,
    listSecrets: `${accountEnvPrefix}npx wrangler secret list --format json --name ${projectConfig.workerName}`,
    deleteSecretTemplate: `${accountEnvPrefix}npx wrangler secret delete <SECRET_NAME> --name ${projectConfig.workerName}`,
    deleteBucket: `${accountEnvPrefix}npx wrangler r2 bucket delete ${projectConfig.bucketName}`,
  };

  log("ctxbase removal-plan (dry-run / 読み取り専用: リソースは一切削除しません)");
  log("");
  log("=== 撤去対象の確認 ===");
  log(`  Cloudflare アカウント: ${accountLabel}`);
  log(
    `  Worker 名:            ${projectConfig.workerName}（正本: wrangler.toml${
      remoteWorkerExists === true ? " / リモート存在あり" : remoteWorkerExists === false ? " / リモート未存在" : ""
    }）`,
  );
  const hasBucketObjectCount =
    remoteBucketInfo?.exists && typeof remoteBucketInfo.info?.objectCount === "number";
  log(
    `  R2 バケット名:        ${projectConfig.bucketName}（正本: wrangler.toml${
      remoteBucketInfo
        ? remoteBucketInfo.exists
          ? ` / リモート存在あり${hasBucketObjectCount ? `・bucket info 集計値 ${remoteBucketInfo.info.objectCount} 件（遅延あり・目安）` : ""}`
          : " / リモート未存在"
        : ""
    }）`,
  );
  if (hasBucketObjectCount) {
    log(
      "                        ※ この件数は bucket info の集計値で遅延があり、実件数と異なる場合があります（0 件でも空の証明にはなりません）。",
    );
  }
  log(`  Durable Object:       ${effectiveDoClasses.join(", ")}`);
  if (remoteSecretNames !== null) {
    log(`  確認できた Secret 名: ${remoteSecretNames.length > 0 ? remoteSecretNames.join(", ") : "なし"}`);
  } else {
    log("  想定 Secret 名:       CTXBASE_OWNER_TOKEN_HASH, CTXBASE_OAUTH_SECRET（および登録済みの LLM API キー等）");
  }
  if (inspectWarnings.length > 0) {
    log("");
    log("[リモート照会の補足]");
    for (const w of inspectWarnings) log(`  - ${w}`);
  }

  log("");
  log("=== 撤去手順（対象を確認のうえ、上から順に手動実行してください） ===");
  log("");
  log("1. 必要なら設定込みバックアップを取得する:");
  log(`   ${commands.backup}`);
  log("");
  log("2. 接続中の AI アプリ側（Claude / ChatGPT / Claude Code / Gemini CLI 等）から ctxbase コネクタを削除する。");
  log("");
  log("3. 上記の対象アカウント・Worker 名・R2 バケット名が撤去対象と一致していることを再確認する。");
  log("");
  log("4. Durable Object を外してから Worker と Secret を削除する（Error 10064 回避のため順序必須）:");
  log("   4a. 一時的に wrangler.toml から [durable_objects] バインディングを外し、次のマイグレーションを追加してデプロイする:");
  log("       [[migrations]]");
  log(`       tag = "${deleteMigrationTag}"`);
  log(`       deleted_classes = [${effectiveDoClasses.map((c) => JSON.stringify(c)).join(", ")}]`);
  log(`       実行コマンド: ${commands.deployDoRemoval}`);
  log("       ※ バインディングを残したまま deleted_classes を当てるとエラーになります。");
  log("   4b. Worker を削除する:");
  log(`       ${commands.deleteWorker}`);
  log("   4c. Secret の残存を確認し、残っている場合は削除する:");
  log(`       ${commands.listSecrets}`);
  log(`       ${commands.deleteSecretTemplate}`);
  log("");
  log("5. R2 バケットを空にしてから削除する:");
  log(`   5a. 正規手順: Cloudflare ダッシュボードで R2 バケット "${projectConfig.bucketName}" を開き「Empty Bucket」を実行する。`);
  log("       （CLI で大量オブジェクトを空にする場合は rclone / aws cli（S3 互換 API）、または1日後失効の一時ライフサイクルルールを使用）");
  log("   5b. バケットが空になったことを確認してからバケットを削除する:");
  log(`       ${commands.deleteBucket}`);
  log("");
  log("6. 手元の設定・キャッシュ・資格情報を確認して不要なものを削除する:");
  log("   - .env / .ctxbase/ / ~/.config/ctxbase/owner.env");
  log("   - ローカルのバックアップディレクトリ・export JSON");
  log("   - 各 AI アプリ側に保存した Bearer トークンや MCP 設定");
  log("");
  log("7. ctxbase 専用に作成した外部 LLM API キーや Cloudflare API トークンがある場合のみ、提供者側で失効・削除する。");
  log("");
  log("注意（実環境確認が必要な範囲）:");
  log("  - Durable Object の deleted_classes マイグレーションで Error 10064 が出ないこと、");
  log("    Worker 削除時の Secret の残り方と再作成時の挙動、R2 の Empty Bucket 挙動は実環境での確認が必要です。");
  log("  - 詳細手順: docs/removal.md");

  return {
    ok: true,
    dryRun: true,
    executedDeletion: false,
    target: {
      accountId: accountInfo?.id ?? null,
      accountName: accountInfo?.name ?? null,
      workerName: projectConfig.workerName,
      bucketName: projectConfig.bucketName,
      durableObjectClasses: effectiveDoClasses,
      secretNames: remoteSecretNames,
    },
    commands,
  };
}

const isDirectRun =
  process.argv[1] && resolve(process.argv[1]) === resolve(fileURLToPath(import.meta.url));

if (isDirectRun) {
  try {
    await runRemovalPlanCli(process.argv.slice(2));
  } catch (err) {
    console.error(sanitizeSensitiveText(err instanceof Error ? err.message : String(err)));
    process.exit(1);
  }
}
