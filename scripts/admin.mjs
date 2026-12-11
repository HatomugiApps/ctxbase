// Owner CLI for day-to-day administration without opening /setup in a browser.
//
// Usage:
//   CTXBASE_URL=https://your-worker.example.workers.dev \
//   CTXBASE_OWNER_TOKEN=ctxo_... \
//   npm run admin -- <command> [args]
//
// Or store CTXBASE_URL / CTXBASE_OWNER_TOKEN once in ~/.config/ctxbase/owner.env
// (or ./.env) and run `npm run admin -- status` directly.
//
// Security invariants (spec §3.G):
// - `--token` CLI arguments are forbidden (env var or owner env file only).
// - Only HTTPS URLs are accepted, except HTTP on `localhost` and `127.0.0.1`.
// - Bearer tokens are generated locally in this process; only their SHA-256 hash
//   is sent to the server. Re-issuing an existing key requires confirmation and
//   `replaceExisting: true`. Re-adding an existing agent never issues a new key.
// - Destructive operations require interactive confirmation or `--yes`.
import { createHash, randomBytes } from "node:crypto";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, resolve } from "node:path";

import { runBackupCli, runRestoreCli } from "./lib/backup-cli.mjs";
import {
  OwnerCliError,
  assertNoTokenArg,
  confirmDestructive,
  createOwnerClient,
  formatAuditLines,
  formatDiagnosticsLines,
  resolveOwnerConfig,
  takeBool,
  takeOption,
} from "./lib/owner-client.mjs";

const HELP = `ctxbase owner admin CLI（ブラウザを開かずに管理操作を実行）

環境変数（または ~/.config/ctxbase/owner.env / ./.env）:
  CTXBASE_URL          例: https://ctxbase.example.workers.dev（HTTP は localhost / 127.0.0.1 のみ許可）
  CTXBASE_OWNER_TOKEN  オーナートークン（ctxo_...。--token 引数は使用不可）

コマンド:
  npm run admin -- status
  npm run admin -- diagnostics [--json]
  npm run admin -- audit [--limit <1..200>] [--json]
  npm run admin -- session revoke-all [--yes]
  npm run admin -- recovery transactions [<欄名>]
  npm run admin -- recovery config history
  npm run admin -- recovery config quarantine [--yes]
  npm run admin -- recovery config restore-history <operationId> [--yes]
  npm run admin -- recovery config restore-backup <設定JSONパス> [--yes]
  npm run admin -- inbox
  npm run admin -- recent [<欄名>]
  npm run admin -- agent add <id> [--bearer|--oauth] [--label <表示名>] [--preset <none|standard|careful>]
  npm run admin -- agent issue-token <id> [--yes]
  npm run admin -- agent revoke <id> [--yes]
  npm run admin -- agent remove <id> [--yes]
  npm run admin -- section add <欄名>
  npm run admin -- section remove <欄名> [--yes]
  npm run admin -- acl --preset <standard|careful|none>
  npm run admin -- acl <id> [--read shared,work] [--write shared,inbox]
  npm run admin -- block list
  npm run admin -- block add <語句>
  npm run admin -- block remove <語句>
  npm run admin -- block test <判定したい文字列>
  npm run admin -- proposal list
  npm run admin -- proposal show <欄名>
  npm run admin -- proposal preview <欄名>
  npm run admin -- proposal prompt <欄名> [--snapshot <snapshotId>]
  npm run admin -- proposal save <欄名> <JSONファイルパス> --snapshot <snapshotId>
  npm run admin -- proposal generate <欄名> [--yes]
  npm run admin -- proposal approve <欄名> [--file <手直し後のMarkdownパス>] [--allow-blocked-override] [--yes]
  npm run admin -- proposal reject <欄名> [--yes]
  npm run admin -- proposal recover <欄名> <--quarantine|--delete> [--yes]
  npm run admin -- header show <欄名>
  npm run admin -- header set <欄名> <Markdownファイルパス> [--allow-blocked-override] [--yes]
  npm run admin -- rules show
  npm run admin -- rules set <テキストファイルパス>
  npm run admin -- rules reset [--yes]
  npm run admin -- limits [--threshold-bytes <N>] [--max-entries <N>] [--keep-entries <N>] [--max-entry-chars <N>]
  npm run admin -- export [<出力先JSONパス>]        （記録だけのJSON出力。設定は含みません）
  npm run admin -- backup [<出力先ディレクトリ>]      （設定込みバックアップ。\`npm run backup\` と同じ共通処理）
  npm run admin -- restore <バックアップ> [--apply [--yes]] （空環境への復元・既定dry-run。\`npm run restore\` と同じ共通処理）
  npm run migrate -- dry-run | apply --report <id>    （データ形式 v2 / 設定 schema v2 への移行専用CLI）
  npm run bootstrap -- [--dry-run]                    （新規構築専用CLI・既存環境保護）
  npm run reset-owner-token -- [--dry-run] [--yes]    （オーナートークン再発行専用CLI）
  npm run rotate-oauth-secret -- [--dry-run] [--yes]  （OAuth署名鍵ローテーション専用CLI）
  npm run removal-plan -- [--config <path>]           （撤去対象確認・手順案内CLI・既定dry-run）
`;

const argv = process.argv.slice(2);
try {
  assertNoTokenArg(argv);
} catch (err) {
  console.error(err instanceof Error ? err.message : String(err));
  process.exit(1);
}

// Delegate `backup` and `restore` directly to the shared CLI engine so
// `npm run admin -- backup|restore` and `npm run backup|restore` share identical behavior.
if (argv[0] === "backup" || argv[0] === "restore") {
  try {
    if (argv[0] === "backup") {
      await runBackupCli(argv.slice(1));
    } else {
      await runRestoreCli(argv.slice(1));
    }
    process.exit(0);
  } catch (err) {
    console.error(err instanceof Error ? err.message : String(err));
    process.exit(1);
  }
}

if (argv.length === 0 || argv.includes("--help") || argv.includes("-h") || argv[0] === "help") {
  console.log(HELP.trimEnd());
  process.exit(0);
}

let resolved;
try {
  resolved = resolveOwnerConfig(argv);
} catch (err) {
  console.error(err instanceof Error ? err.message : String(err));
  process.exit(1);
}
const { base, ownerToken, args } = resolved;
const { callSetup } = createOwnerClient({ base, ownerToken });

const sha256Hex = (s) => createHash("sha256").update(s).digest("hex");

function versionOf(st) {
  return st && Object.prototype.hasOwnProperty.call(st, "configVersion") ? st.configVersion : null;
}

function connectionStateLabel(a) {
  const s = a.connectionState || (a.verifiedAt ? "verified" : a.connected || a.lastSeenAt ? "connected_unverified" : "not_connected");
  if (s === "verified") return "確認済み";
  if (s === "connected_unverified") return "接続済み・未確認";
  return "未接続";
}

function onboardingStateLabel(ob) {
  if (!ob || !ob.status) return "未開始";
  if (ob.status === "completed") return ob.legacy ? "移行済み（旧設定・未確認）" : "確認済み";
  if (ob.status === "skipped") return "スキップ済み（未確認）";
  if (ob.status === "in_progress") return "設定中";
  return "未開始";
}

function snippetFor(agentId, token) {
  const url = `${base}/mcp/${agentId}`;
  if (agentId === "claude-code") {
    return `claude mcp add --transport http ctxbase ${url} --header "Authorization: Bearer ${token}"`;
  }
  if (agentId === "gemini-cli") {
    return JSON.stringify(
      { mcpServers: { ctxbase: { httpUrl: url, headers: { Authorization: `Bearer ${token}` } } } },
      null,
      2,
    );
  }
  return `接続URL: ${url}\nAuthorization: Bearer ${token}`;
}

async function issueLocalBearerToken(agentId, expectedConfigVersion, replaceExisting = false) {
  const b64 = randomBytes(32).toString("base64url");
  const token = `ctxb_${agentId}_${b64}`;
  const body = {
    expectedConfigVersion,
    agentId,
    tokenSha256: sha256Hex(token),
  };
  if (replaceExisting) body.replaceExisting = true;
  await callSetup("/setup/token-hash?lite=1", "POST", body);
  return token;
}

function parseCsv(val) {
  if (!val || val === "none" || val === "-") return [];
  return val
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);
}

async function requireConfirmOrExit(prompt, yes) {
  try {
    const ok = await confirmDestructive({ prompt, yes });
    if (!ok) process.exit(0);
  } catch (err) {
    if (err instanceof OwnerCliError) {
      console.error(err.message);
      process.exit(1);
    }
    throw err;
  }
}

const cmd = args.shift();

if (cmd === "status") {
  const st = await callSetup("/setup/status");
  console.log(`ctxbase v${st.version} (${base})`);
  console.log(
    `設定状態: ${st.configState ?? "unknown"} / configVersion=${st.configVersion ?? "null"}${st.migrationRequired ? "（移行が必要）" : ""}`,
  );
  console.log(`初回確認: ${onboardingStateLabel(st.onboarding)}`);
  console.log("\n[つないでいるAI]");
  if (!st.agents || st.agents.length === 0) {
    console.log("  （なし）");
  } else {
    for (const a of st.agents) {
      const name = a.label && a.label !== a.id ? `${a.label} (${a.id})` : a.id;
      const stateText = connectionStateLabel(a);
      const timestamps = [
        a.lastSeenAt ? `最終通信=${a.lastSeenAt}` : null,
        a.lastInitializeAt ? `初期化=${a.lastInitializeAt}` : null,
        a.lastReadAt ? `読取=${a.lastReadAt}` : null,
        a.lastWriteAt ? `書込=${a.lastWriteAt}` : null,
      ]
        .filter(Boolean)
        .join(" / ");
      console.log(`  - ${name} [${a.authKind}] ${stateText}${timestamps ? ` (${timestamps})` : ""}`);
      console.log(`    read=${(a.read || []).join(",") || "なし"} / write=${(a.write || []).join(",") || "なし"}`);
    }
  }
  console.log("\n[メモ欄]");
  for (const s of st.sections || []) {
    const hdr = s.header ? `まとめ ${s.header.length}文字` : "まとめなし";
    console.log(`  - ${s.name}: 追記 ${s.entryCount} 件（${hdr}）`);
  }
  const props = st.proposals || [];
  console.log(`\n[確認待ちのまとめ案] ${props.length} 件`);
  for (const p of props) {
    const statusTag = p.status === "stale" ? " [stale/承認不可]" : "";
    console.log(`  - ${p.section}${statusTag}: 対象 ${p.sourceEntryCount} 件 (${p.model}) — ${p.summary}`);
  }
  const propErrs = st.proposalErrors || [];
  if (propErrs.length > 0) {
    console.log(`\n[破損したまとめ案] ${propErrs.length} 件（自動削除していません）`);
    for (const pe of propErrs) {
      console.log(`  - ${pe.section ?? pe.key} [${pe.code}]: ${pe.message}`);
    }
  }
} else if (cmd === "diagnostics") {
  const jsonOutput = takeBool(args, "--json");
  const diag = await callSetup("/setup/diagnostics");
  if (jsonOutput) {
    console.log(JSON.stringify(diag, null, 2));
  } else {
    for (const line of formatDiagnosticsLines(diag, base)) {
      console.log(line);
    }
  }
} else if (cmd === "audit") {
  const jsonOutput = takeBool(args, "--json");
  const limitRaw = takeOption(args, "--limit");
  let query = "";
  if (limitRaw !== undefined) {
    if (!/^\d+$/.test(limitRaw) || Number(limitRaw) < 1 || Number(limitRaw) > 200) {
      console.error("エラー: --limit は 1〜200 の整数で指定してください。");
      process.exit(1);
    }
    query = `?limit=${encodeURIComponent(limitRaw)}`;
  }
  const payload = await callSetup(`/setup/audit${query}`);
  if (jsonOutput) {
    console.log(JSON.stringify(payload, null, 2));
  } else {
    for (const line of formatAuditLines(payload.audit, base)) {
      console.log(line);
    }
  }
} else if (cmd === "session") {
  const sub = args.shift();
  if (sub === "revoke-all") {
    const yes = takeBool(args, "--yes") || takeBool(args, "-y");
    await requireConfirmOrExit("すべてのサインイン済みブラウザのオーナーセッションを無効にしますか？", yes);
    const st = await callSetup("/setup/status?lite=1");
    const res = await callSetup("/setup/session/revoke-all", "POST", {
      expectedConfigVersion: versionOf(st),
    });
    console.log(
      `すべてのオーナーセッションを無効にしました（ownerSessionEpoch=${res.ownerSessionEpoch}）。サインイン済みのブラウザは再ログインが必要です。`,
    );
  } else {
    console.error("使い方: npm run admin -- session revoke-all [--yes]");
    process.exit(1);
  }
} else if (cmd === "recovery") {
  const sub = args.shift();
  if (sub === "transactions") {
    const section = args.shift();
    const res = await callSetup(
      "/setup/recovery/transactions",
      "POST",
      section ? { section } : {},
    );
    const items = res.results || [];
    if (items.length === 0) {
      console.log("未完了のトランザクションはありませんでした。");
    } else {
      for (const item of items) {
        const label = item.section ?? item.key;
        console.log(
          `  - ${label}: ${item.status}${item.operationId ? ` (op=${item.operationId})` : ""}${item.message ? ` — ${item.message}` : ""}`,
        );
      }
    }
    console.log(`残存トランザクション: ${res.remainingCount ?? 0} 件`);
  } else if (sub === "config") {
    const action = args.shift();
    if (action === "history") {
      const res = await callSetup("/setup/recovery/config/history");
      const items = res.configHistory || [];
      if (items.length === 0) {
        console.log("利用可能な設定履歴はありません。");
      } else {
        console.log(`[設定履歴] ${items.length} 件（新しい順）`);
        for (const h of items) {
          console.log(`  - ${h.operationId} (${h.savedAt ?? "日時不明"} / key=${h.key}${h.corrupt ? " [破損]" : ""})`);
        }
      }
    } else if (action === "quarantine") {
      const yes = takeBool(args, "--yes") || takeBool(args, "-y");
      await requireConfirmOrExit(
        "破損した _system/config.json を _system/config-quarantine/ へ退避して現行設定を外しますか？",
        yes,
      );
      const diag = await callSetup("/setup/diagnostics");
      const res = await callSetup("/setup/recovery/config", "POST", {
        expectedConfigVersion: diag.configVersion ?? null,
        action: "quarantine",
      });
      console.log(`破損設定を退避しました（退避先: ${res.quarantineKey} / 現在の状態: ${res.configState}）。`);
    } else if (action === "restore-history") {
      const yes = takeBool(args, "--yes") || takeBool(args, "-y");
      const operationId = args.shift();
      if (!operationId) {
        console.error("使い方: npm run admin -- recovery config restore-history <operationId> [--yes]");
        process.exit(1);
      }
      await requireConfirmOrExit(
        `設定履歴（${operationId}）から _system/config.json を復元しますか？（現行設定が破損している場合は先に退避します）`,
        yes,
      );
      const diag = await callSetup("/setup/diagnostics");
      const res = await callSetup("/setup/recovery/config", "POST", {
        expectedConfigVersion: diag.configVersion ?? null,
        action: "restore_history",
        operationId,
      });
      console.log(
        `設定履歴から復元しました（configVersion=${res.configVersion ?? "null"}${res.quarantineKey ? ` / 破損設定退避先=${res.quarantineKey}` : ""}）。`,
      );
    } else if (action === "restore-backup") {
      const yes = takeBool(args, "--yes") || takeBool(args, "-y");
      const filePath = args.shift();
      if (!filePath) {
        console.error("使い方: npm run admin -- recovery config restore-backup <設定JSONパス> [--yes]");
        process.exit(1);
      }
      let parsedConfig;
      try {
        parsedConfig = JSON.parse(readFileSync(filePath, "utf8"));
      } catch {
        console.error(`エラー: 指定されたファイル（${filePath}）を JSON として読み込めませんでした。`);
        process.exit(1);
      }
      await requireConfirmOrExit(
        `ファイル（${filePath}）の内容で _system/config.json を復元しますか？（現行設定が破損している場合は先に退避します）`,
        yes,
      );
      const diag = await callSetup("/setup/diagnostics");
      const res = await callSetup("/setup/recovery/config", "POST", {
        expectedConfigVersion: diag.configVersion ?? null,
        action: "restore_backup",
        config: parsedConfig,
      });
      console.log(
        `バックアップから設定を復元しました（configVersion=${res.configVersion ?? "null"}${res.quarantineKey ? ` / 破損設定退避先=${res.quarantineKey}` : ""}）。`,
      );
    } else {
      console.error(
        "使い方: npm run admin -- recovery config <history|quarantine|restore-history <opId>|restore-backup <JSONパス>> [--yes]",
      );
      process.exit(1);
    }
  } else {
    console.error("使い方: npm run admin -- recovery transactions [<欄名>] または recovery config <history|quarantine|restore-history|restore-backup>");
    process.exit(1);
  }
} else if (cmd === "inbox") {
  const exp = await callSetup("/export");
  const raw = exp?.files?.["spaces/inbox.md"] ?? "";
  if (!raw.trim()) {
    console.log("一時預かり（inbox）に届いている記録はありません。");
  } else {
    console.log("=== 一時預かり（spaces/inbox.md 全文）===\n");
    console.log(raw.trimEnd());
  }
} else if (cmd === "agent") {
  const sub = args.shift();
  if (sub === "add") {
    const isOAuth = takeBool(args, "--oauth");
    takeBool(args, "--bearer");
    const label = takeOption(args, "--label");
    const presetRaw = takeOption(args, "--preset");
    const preset = presetRaw ?? "none";
    if (preset !== "none" && preset !== "standard" && preset !== "careful") {
      console.error("エラー: --preset は none | standard | careful のいずれかを指定してください（既定: none）。");
      process.exit(1);
    }
    const id = args.shift();
    if (!id) {
      console.error("使い方: npm run admin -- agent add <id> [--bearer|--oauth] [--label <表示名>] [--preset <none|standard|careful>]");
      process.exit(1);
    }
    const st = await callSetup("/setup/status?lite=1");
    const existing = (st.agents || []).find((a) => a.id === id);
    if (existing) {
      // Spec §3.G: re-adding an existing agent MUST NEVER issue a new Bearer token.
      console.log(`指定されたAI（${id}）はすでに登録されています。新しい接続キーは発行していません。`);
      console.log("接続キーを再発行する場合は `npm run admin -- agent issue-token " + id + " --yes` を実行してください。");
      process.exit(0);
    }
    const authKind = isOAuth ? "oauth" : "bearer";
    const addPayload = { id, authKind };
    if (label) addPayload.label = label;
    let latest = await callSetup("/setup/agents?lite=1", "POST", {
      expectedConfigVersion: versionOf(st),
      add: addPayload,
    });
    if (preset === "standard" || preset === "careful") {
      const read = ["shared"];
      const write = preset === "standard" ? ["shared", "inbox"] : ["inbox"];
      const known = [...new Set(["shared", "inbox", ...(latest.knownSections || [])])];
      latest = await callSetup("/setup/config?lite=1", "POST", {
        expectedConfigVersion: versionOf(latest),
        knownSections: known,
        agents: [{ id, read, write }],
      });
    }
    const presetDesc =
      preset === "standard"
        ? "（標準設定: shared 読み書き, inbox 書き込み）"
        : preset === "careful"
          ? "（慎重な設定: shared 読み取り, inbox 書き込み）"
          : "（権限なし。必要に応じて `npm run admin -- acl` で設定してください）";
    console.log(`追加しました: ${label ? `${label} (${id})` : id} [${authKind}]${presetDesc}`);
    if (authKind === "oauth") {
      console.log(`専用接続URL: ${base}/mcp/${id}`);
    } else {
      const token = await issueLocalBearerToken(id, versionOf(latest), false);
      console.log("接続設定（キーの再表示はできません）:\n");
      console.log(snippetFor(id, token));
    }
  } else if (sub === "issue-token") {
    const yes = takeBool(args, "--yes") || takeBool(args, "-y");
    const id = args.shift();
    if (!id) {
      console.error("使い方: npm run admin -- agent issue-token <id> [--yes]");
      process.exit(1);
    }
    const st = await callSetup("/setup/status?lite=1");
    const target = (st.agents || []).find((a) => a.id === id);
    if (!target) {
      console.error(`指定されたAI（${id}）は登録されていません。`);
      process.exit(1);
    }
    const replaceExisting = Boolean(target.bearerConfigured);
    if (replaceExisting) {
      await requireConfirmOrExit(
        `${id} の接続キーを再発行しますか？現在設定されている接続はすぐ停止します。`,
        yes,
      );
    }
    const token = await issueLocalBearerToken(id, versionOf(st), replaceExisting);
    console.log(`${id} の接続キーを${replaceExisting ? "再発行" : "発行"}しました（キーの再表示はできません）:\n`);
    console.log(snippetFor(id, token));
  } else if (sub === "revoke") {
    const yes = takeBool(args, "--yes") || takeBool(args, "-y");
    const id = args.shift();
    if (!id) {
      console.error("使い方: npm run admin -- agent revoke <id> [--yes]");
      process.exit(1);
    }
    await requireConfirmOrExit(
      `${id} の接続資格情報（Bearer / OAuth）を無効にしますか？現在接続中のアプリはすぐ使えなくなります。`,
      yes,
    );
    const st = await callSetup("/setup/status?lite=1");
    await callSetup("/setup/revoke?lite=1", "POST", {
      expectedConfigVersion: versionOf(st),
      agentId: id,
    });
    console.log(`${id} の接続を無効にしました。`);
  } else if (sub === "remove") {
    const yes = takeBool(args, "--yes") || takeBool(args, "-y");
    const id = args.shift();
    if (!id) {
      console.error("使い方: npm run admin -- agent remove <id> [--yes]");
      process.exit(1);
    }
    await requireConfirmOrExit(
      `${id} を一覧から削除しますか？このAIからの接続は停止します（過去の記録は残ります）。`,
      yes,
    );
    const st = await callSetup("/setup/status?lite=1");
    await callSetup("/setup/agents?lite=1", "POST", {
      expectedConfigVersion: versionOf(st),
      remove: id,
    });
    console.log(`${id} を一覧から削除しました（過去の記録は残っています）。`);
  } else {
    console.error(`不明な agent サブコマンドです: ${sub ?? ""}`);
    process.exit(1);
  }
} else if (cmd === "section") {
  const sub = args.shift();
  if (sub === "add") {
    // Kept as a no-op flag for compatibility; spec §3.G requires new sections to start with no AI permissions.
    takeBool(args, "--no-grant");
    const name = args.shift();
    if (!name || name.startsWith("agent-")) {
      console.error("使い方: npm run admin -- section add <欄名>（agent- で始まる名前は予約済み）");
      process.exit(1);
    }
    const st = await callSetup("/setup/status?lite=1");
    const known = [...new Set(["shared", "inbox", ...(st.knownSections || []), name])];
    await callSetup("/setup/config?lite=1", "POST", {
      expectedConfigVersion: versionOf(st),
      knownSections: known,
    });
    console.log(`共有メモ欄 ${name} を追加しました（どのAIにも権限がない状態です。必要に応じて \`npm run admin -- acl\` で設定してください）。`);
  } else if (sub === "remove") {
    const yes = takeBool(args, "--yes") || takeBool(args, "-y");
    const name = args.shift();
    if (!name || name === "shared" || name === "inbox" || name.startsWith("agent-")) {
      console.error("使い方: npm run admin -- section remove <欄名> [--yes]（shared / inbox / agent-* は削除できません）");
      process.exit(1);
    }
    await requireConfirmOrExit(
      `共有メモ欄 ${name} を設定一覧から外し、全AIのこの欄への権限を外しますか？（保存済みの記録ファイルは消えません）`,
      yes,
    );
    const st = await callSetup("/setup/status?lite=1");
    const known = (st.knownSections || []).filter((s) => s !== name);
    const patchAgents = (st.agents || []).map((a) => ({
      id: a.id,
      read: (a.read || []).filter((s) => s !== name),
      write: (a.write || []).filter((s) => s !== name),
    }));
    await callSetup("/setup/config?lite=1", "POST", {
      expectedConfigVersion: versionOf(st),
      knownSections: known,
      agents: patchAgents,
    });
    console.log(`共有メモ欄 ${name} を設定一覧から外しました（保存済みの記録ファイルは消えません）。`);
  } else {
    console.error(`不明な section サブコマンドです: ${sub ?? ""}`);
    process.exit(1);
  }
} else if (cmd === "acl") {
  const presetOpt = takeOption(args, "--preset");
  if (presetOpt !== undefined) {
    if (presetOpt !== "standard" && presetOpt !== "careful" && presetOpt !== "none") {
      console.error("使い方: npm run admin -- acl --preset <standard|careful|none>");
      process.exit(1);
    }
    const st = await callSetup("/setup/status?lite=1");
    const patchAgents = (st.agents || []).map((a) => {
      const othersRead = (a.read || []).filter((s) => s !== "shared" && s !== "inbox");
      const othersWrite = (a.write || []).filter((s) => s !== "shared" && s !== "inbox");
      if (presetOpt === "none") {
        return { id: a.id, read: othersRead, write: othersWrite };
      }
      const sharedWrite = presetOpt === "standard" ? ["shared"] : [];
      return {
        id: a.id,
        read: [...new Set(["shared", ...othersRead])],
        write: [...new Set([...sharedWrite, "inbox", ...othersWrite])],
      };
    });
    const known = [...new Set(["shared", "inbox", ...(st.knownSections || [])])];
    await callSetup("/setup/config?lite=1", "POST", {
      expectedConfigVersion: versionOf(st),
      knownSections: known,
      agents: patchAgents,
    });
    console.log(
      presetOpt === "careful"
        ? "共有範囲を更新しました: 慎重な設定（全AIに共有メモの読み取りと一時預かりへの書き込み）"
        : presetOpt === "standard"
          ? "共有範囲を更新しました: 標準設定（全AIに共有メモの読み書きと一時預かりへの書き込み）"
          : "共有範囲を更新しました: 共有メモと一時預かりの権限をすべて外しました（none）",
    );
  } else {
    const readOpt = takeOption(args, "--read");
    const writeOpt = takeOption(args, "--write");
    const id = args.shift();
    if (!id || (readOpt === undefined && writeOpt === undefined)) {
      console.error("使い方: npm run admin -- acl <id> [--read shared,work] [--write shared,inbox] または acl --preset <standard|careful|none>");
      process.exit(1);
    }
    const st = await callSetup("/setup/status?lite=1");
    const target = (st.agents || []).find((a) => a.id === id);
    if (!target) {
      console.error(`指定されたAI（${id}）は登録されていません。`);
      process.exit(1);
    }
    const nextRead = readOpt !== undefined ? parseCsv(readOpt) : target.read;
    const nextWrite = writeOpt !== undefined ? parseCsv(writeOpt) : target.write;
    const known = new Set(["shared", "inbox", ...(st.knownSections || [])]);
    for (const s of [...nextRead, ...nextWrite]) {
      if (!s.startsWith("agent-")) known.add(s);
    }
    const patchAgents = st.agents.map((a) =>
      a.id === id ? { id: a.id, read: nextRead, write: nextWrite } : { id: a.id, read: a.read, write: a.write },
    );
    await callSetup("/setup/config?lite=1", "POST", {
      expectedConfigVersion: versionOf(st),
      agents: patchAgents,
      knownSections: [...known],
    });
    console.log(`${id} の共有範囲を更新しました: read=[${nextRead.join(",")}] write=[${nextWrite.join(",")}]`);
  }
} else if (cmd === "block") {
  const sub = args.shift();
  if (sub === "list") {
    const st = await callSetup("/setup/status?lite=1");
    console.log("最初から拒否:", (st.builtinBlockLabels || []).join("、"));
    console.log("追加語句:", (st.extraBlockLiterals || []).join(", ") || "（なし）");
    if (Array.isArray(st.extraBlockPatterns) && st.extraBlockPatterns.length > 0) {
      console.log(`旧設定のカスタム正規表現: ${st.extraBlockPatterns.length} 件（v2では廃止）`);
    }
  } else if (sub === "add") {
    const isRegex = takeBool(args, "--regex");
    if (isRegex) {
      console.error("エラー: カスタム正規表現（--regex）は設定schema v2で廃止されました。リテラル語句のみ追加できます。");
      process.exit(1);
    }
    const word = args.join(" ").trim();
    if (!word) {
      console.error("使い方: npm run admin -- block add <語句>");
      process.exit(1);
    }
    const st = await callSetup("/setup/status?lite=1");
    const next = [...new Set([...(st.extraBlockLiterals || []), word])];
    await callSetup("/setup/config?lite=1", "POST", {
      expectedConfigVersion: versionOf(st),
      extraBlockLiterals: next,
    });
    console.log(`拒否語句を追加しました: ${word}`);
  } else if (sub === "remove") {
    const word = args.join(" ").trim();
    if (!word) {
      console.error("使い方: npm run admin -- block remove <語句>");
      process.exit(1);
    }
    const st = await callSetup("/setup/status?lite=1");
    const nextLit = (st.extraBlockLiterals || []).filter((x) => x !== word);
    await callSetup("/setup/config?lite=1", "POST", {
      expectedConfigVersion: versionOf(st),
      extraBlockLiterals: nextLit,
    });
    console.log(`拒否語句を削除しました: ${word}`);
  } else if (sub === "test") {
    const text = args.join(" ");
    const res = await callSetup("/setup/blocktest", "POST", { text });
    console.log(res.matched ? `保存を拒否します（一致: ${res.matched}）` : "保存できます（該当なし）");
  } else {
    console.error(`不明な block サブコマンドです: ${sub ?? ""}`);
    process.exit(1);
  }
} else if (cmd === "proposal") {
  const sub = args.shift();
  const printPreviewSummary = (pv, out = console.log) => {
    out(`対象欄: ${pv.section} (${pv.sectionScope ?? pv.sectionKind ?? "normal"})`);
    out(`対象範囲: 冒頭のまとめ ${pv.headerBytes} B ＋ 追記 ${pv.entryCount} 件 (${pv.entriesBytes} B)`);
    out(`送信形式: 平文`);
    out(`スナップショットID: ${pv.snapshotId}`);
    out(`有効期限: ${pv.expiresAt}`);
    if (pv.destination?.status === "ready") {
      out(`送信先: ${pv.destination.provider} / ${pv.destination.model} (${pv.destination.baseUrl})`);
      out(`APIキー: 登録済みAPIキーを1回使用`);
    } else if (pv.destination?.status === "ambiguous_provider") {
      out(`送信先: 未確定（${pv.destination.message}）`);
      out(`APIキー: 複数設定済み（PROMOTION_PROVIDER 未指定）`);
    } else if (pv.destination?.status === "invalid_config") {
      out(`送信先: 設定不正（${pv.destination.message}）`);
    } else {
      out(`送信先: 未設定（APIキー未登録）`);
      out(`APIキー: 使用しない`);
    }
    if (pv.inputTooLarge) {
      out(`注意: 入力サイズ（${pv.promptBytes} B）が上限 ${pv.maxInputBytes} B を超えています。対象を絞るか依頼文コピーをご利用ください。`);
    }
  };

  if (sub === "list") {
    const st = await callSetup("/setup/status");
    const props = st.proposals || [];
    if (props.length === 0) {
      console.log("確認待ちのまとめ案はありません。");
    } else {
      for (const p of props) {
        const stTag = p.status === "stale" ? " [stale/承認不可]" : "";
        console.log(`- ${p.section}${stTag} (id=${p.id}, 対象 ${p.sourceEntryCount} 件, model=${p.model})\n  ${p.summary}`);
      }
    }
    const errs = st.proposalErrors || [];
    if (errs.length > 0) {
      console.log(`\n破損したまとめ案 (${errs.length} 件):`);
      for (const pe of errs) {
        console.log(`- ${pe.section ?? pe.key} [${pe.code}]: ${pe.message}`);
      }
    }
  } else if (sub === "show") {
    const section = args.shift();
    if (!section) {
      console.error("使い方: npm run admin -- proposal show <欄名>");
      process.exit(1);
    }
    const st = await callSetup("/setup/status");
    const p = (st.proposals || []).find((x) => x.section === section);
    if (!p) {
      console.error(`${section} に確認待ちのまとめ案はありません。`);
      process.exit(1);
    }
    console.log(`=== ${p.section} (${p.model} / 対象 ${p.sourceEntryCount} 件${p.snapshotId ? ` / snapshot=${p.snapshotId}` : ""}) ===`);
    if (p.generationMethod === "manual_generate" && p.destination) {
      console.log(`生成方法: 手動生成 (${p.destination.provider} / ${p.destination.model} / ${p.destination.baseUrl})`);
    } else if (p.generationMethod === "paste") {
      console.log("生成方法: 貼り付け保存");
    }
    if (p.status === "stale") console.log("状態: stale（承認不可・破棄して作り直してください）");
    console.log(`概要: ${p.summary}\n`);
    console.log("--- 更新後のまとめ ---");
    console.log(p.proposedHeader);
  } else if (sub === "preview") {
    const section = args.shift();
    if (!section) {
      console.error("使い方: npm run admin -- proposal preview <欄名>");
      process.exit(1);
    }
    const pv = await callSetup("/setup/proposals/preview", "POST", { section });
    console.log("=== まとめ案プレビュー（外部AIへは送信していません）===");
    printPreviewSummary(pv);
  } else if (sub === "prompt") {
    const snapshotOpt = takeOption(args, "--snapshot");
    const section = args.shift();
    if (!section) {
      console.error("使い方: npm run admin -- proposal prompt <欄名> [--snapshot <snapshotId>]");
      process.exit(1);
    }
    let snapshotId = snapshotOpt;
    if (!snapshotId) {
      const pv = await callSetup("/setup/proposals/preview", "POST", { section });
      snapshotId = pv.snapshotId;
      console.error(`[外部AI用依頼文・平文] 対象欄=${pv.section}, 件数=${pv.entryCount}件 (${pv.entriesBytes} B), snapshotId=${pv.snapshotId}, 期限=${pv.expiresAt}`);
    }
    const res = await callSetup("/setup/proposals/prompt", "POST", { section, snapshotId });
    console.log(res.prompt);
  } else if (sub === "save") {
    const snapshotOpt = takeOption(args, "--snapshot");
    const section = args.shift();
    const jsonPath = args.shift();
    if (!section || !jsonPath || !snapshotOpt) {
      console.error("使い方: npm run admin -- proposal save <欄名> <JSONファイルパス> --snapshot <snapshotId>");
      process.exit(1);
    }
    const rawJson = readFileSync(jsonPath, "utf8");
    const res = await callSetup("/setup/proposals", "POST", { section, snapshotId: snapshotOpt, rawJson });
    console.log(`${section} のまとめ案を下書きしました (id=${res.proposal.id}, snapshot=${res.proposal.snapshotId}, 対象 ${res.proposal.sourceEntryCount} 件)`);
    console.log(`概要: ${res.proposal.summary}`);
  } else if (sub === "generate") {
    const yes = takeBool(args, "--yes") || takeBool(args, "-y");
    const section = args.shift();
    if (!section) {
      console.error("使い方: npm run admin -- proposal generate <欄名> [--yes]");
      process.exit(1);
    }
    const pv = await callSetup("/setup/proposals/preview", "POST", { section });
    console.log("=== 手動生成の送信前確認 ===");
    printPreviewSummary(pv);
    if (pv.destination?.status !== "ready" || !pv.destinationFingerprint) {
      console.error("エラー: 送信先が確定できないため外部AIへ送信しませんでした。");
      process.exit(1);
    }
    if (pv.inputTooLarge) {
      console.error("エラー: 入力サイズが上限（128KiB）を超えているため外部AIへ送信しませんでした。対象を絞るか依頼文コピーをご利用ください。");
      process.exit(1);
    }
    await requireConfirmOrExit(
      "上記の送信先へ平文を送り、登録済みAPIキーで1回だけ生成しますか？",
      yes,
    );
    const res = await callSetup("/setup/proposals/generate", "POST", {
      section,
      snapshotId: pv.snapshotId,
      destinationFingerprint: pv.destinationFingerprint,
    });
    console.log(`${section} のまとめ案を下書きしました (id=${res.proposal.id}, snapshot=${res.proposal.snapshotId}, 対象 ${res.proposal.sourceEntryCount} 件)`);
    console.log(`概要: ${res.proposal.summary}`);
  } else if (sub === "approve") {
    const fileOpt = takeOption(args, "--file");
    const allowBlockedOverride = takeBool(args, "--allow-blocked-override");
    const yes = takeBool(args, "--yes") || takeBool(args, "-y");
    const section = args.shift();
    if (!section) {
      console.error("使い方: npm run admin -- proposal approve <欄名> [--file <手直し後のMarkdownパス>] [--allow-blocked-override] [--yes]");
      process.exit(1);
    }
    const st = await callSetup("/setup/status");
    const p = (st.proposals || []).find((x) => x.section === section);
    if (!p) {
      console.error(`${section} に確認待ちのまとめ案はありません。`);
      process.exit(1);
    }
    await requireConfirmOrExit(
      `${section} のまとめ案（対象 ${p.sourceEntryCount} 件）を承認して冒頭のまとめを更新し、対象エントリを過去ログへ移動しますか？`,
      yes,
    );
    const reqBody = { section, proposalId: p.id };
    if (fileOpt) reqBody.header = readFileSync(fileOpt, "utf8");
    if (allowBlockedOverride) reqBody.allowBlockedOverride = true;
    const res = await callSetup("/setup/proposals/approve", "POST", reqBody);
    console.log(
      `${section} のまとめを更新しました（過去ログ移動: ${res.archivedCount} 件、維持: ${res.keptCount} 件）。`,
    );
  } else if (sub === "reject") {
    const yes = takeBool(args, "--yes") || takeBool(args, "-y");
    const section = args.shift();
    if (!section) {
      console.error("使い方: npm run admin -- proposal reject <欄名> [--yes]");
      process.exit(1);
    }
    await requireConfirmOrExit(`${section} の確認待ちまとめ案を破棄しますか？`, yes);
    const st = await callSetup("/setup/status");
    const p = (st.proposals || []).find((x) => x.section === section);
    if (!p) {
      console.error(`${section} に確認待ちのまとめ案はありません。`);
      process.exit(1);
    }
    await callSetup("/setup/proposals/reject", "POST", { section, proposalId: p.id });
    console.log(`${section} のまとめ案を破棄しました。`);
  } else if (sub === "recover") {
    const doQuarantine = takeBool(args, "--quarantine");
    const doDelete = takeBool(args, "--delete");
    const yes = takeBool(args, "--yes") || takeBool(args, "-y");
    const section = args.shift();
    if (!section || doQuarantine === doDelete) {
      console.error("使い方: npm run admin -- proposal recover <欄名> <--quarantine|--delete> [--yes]");
      process.exit(1);
    }
    const action = doQuarantine ? "quarantine" : "delete";
    await requireConfirmOrExit(
      `${section} の破損したまとめ案を${action === "quarantine" ? "退避" : "削除"}しますか？`,
      yes,
    );
    const res = await callSetup("/setup/proposals/recover", "POST", { section, action });
    if (action === "quarantine") {
      console.log(`${section} の破損したまとめ案を退避しました（${res.quarantineKey}）。`);
    } else {
      console.log(`${section} の破損したまとめ案を削除しました。`);
    }
  } else {
    console.error(`不明な proposal サブコマンドです: ${sub ?? ""}`);
    process.exit(1);
  }
} else if (cmd === "header") {
  const sub = args.shift();
  if (sub === "show") {
    const section = args.shift();
    if (!section) {
      console.error("使い方: npm run admin -- header show <欄名>");
      process.exit(1);
    }
    const st = await callSetup("/setup/status");
    const sec = (st.sections || []).find((s) => s.name === section);
    if (!sec) {
      console.error(`欄 ${section} は見つかりません。`);
      process.exit(1);
    }
    console.log(sec.header || "");
  } else if (sub === "set") {
    const allowBlockedOverride = takeBool(args, "--allow-blocked-override");
    const yes = takeBool(args, "--yes") || takeBool(args, "-y");
    const section = args.shift();
    const filePath = args.shift();
    if (!section || !filePath) {
      console.error("使い方: npm run admin -- header set <欄名> <Markdownファイルパス> [--allow-blocked-override] [--yes]");
      process.exit(1);
    }
    await requireConfirmOrExit(
      `${section} の冒頭のまとめを更新し、既存の追記を過去ログへ移動しますか？`,
      yes,
    );
    const header = readFileSync(filePath, "utf8");
    const st = await callSetup("/setup/status");
    const sec = (st.sections || []).find((s) => s.name === section);
    const expectedHeaderSha256 =
      sec && typeof sec.headerSha256 === "string" ? sec.headerSha256 : sha256Hex("");
    const reqBody = {
      section,
      header,
      expectedHeaderSha256,
    };
    if (allowBlockedOverride) reqBody.allowBlockedOverride = true;
    const res = await callSetup("/setup/header", "POST", reqBody);
    console.log(
      `${section} のまとめを更新しました（過去ログ移動: ${res.archivedCount || 0} 件${res.operationId ? `, op=${res.operationId}` : ""}）。`,
    );
  } else {
    console.error(`不明な header サブコマンドです: ${sub ?? ""}`);
    process.exit(1);
  }
} else if (cmd === "rules") {
  const sub = args.shift();
  if (sub === "show") {
    const st = await callSetup("/setup/status?lite=1");
    console.log(st.mandatoryRules || "");
    console.log("");
    console.log(st.rulesText ?? st.defaultRules ?? "");
  } else if (sub === "set") {
    const filePath = args.shift();
    if (!filePath) {
      console.error("使い方: npm run admin -- rules set <テキストファイルパス>");
      process.exit(1);
    }
    const rawRules = readFileSync(filePath, "utf8");
    const rulesText = rawRules.trim().length === 0 ? null : rawRules;
    const st = await callSetup("/setup/status?lite=1");
    await callSetup("/setup/config?lite=1", "POST", {
      expectedConfigVersion: versionOf(st),
      rulesText,
    });
    console.log(rulesText === null ? "空欄のため標準ルールに戻しました。" : "共通ルールを更新しました。");
  } else if (sub === "reset") {
    const yes = takeBool(args, "--yes") || takeBool(args, "-y");
    await requireConfirmOrExit("カスタムルールを破棄して標準ルールに戻しますか？", yes);
    const st = await callSetup("/setup/status?lite=1");
    await callSetup("/setup/config?lite=1", "POST", {
      expectedConfigVersion: versionOf(st),
      rulesText: null,
    });
    console.log("標準ルールに戻しました。");
  } else {
    console.error(`不明な rules サブコマンドです: ${sub ?? ""}`);
    process.exit(1);
  }
} else if (cmd === "recent") {
  const section = args.shift() ?? "shared";
  const st = await callSetup("/setup/status");
  const sec = (st.sections || []).find((s) => s.name === section);
  if (!sec) {
    console.error(`指定された欄（${section}）は見つかりません。`);
    process.exit(1);
  }
  console.log(`=== ${sec.name}（記録 ${sec.entryCount} 件${sec.header ? `、まとめ ${sec.header.length} 文字` : ""}）===`);
  if (!sec.recent || sec.recent.length === 0) {
    console.log("（まだ記録はありません）");
  } else {
    for (const e of sec.recent) {
      console.log(`\n[${e.at} | 記録元: ${e.via}]\n${e.body}`);
    }
  }
} else if (cmd === "limits") {
  const thOpt = takeOption(args, "--threshold-bytes");
  const mxOpt = takeOption(args, "--max-entries");
  const kpOpt = takeOption(args, "--keep-entries");
  const mcOpt = takeOption(args, "--max-entry-chars");
  const st = await callSetup("/setup/status?lite=1");
  if (thOpt === undefined && mxOpt === undefined && kpOpt === undefined && mcOpt === undefined) {
    console.log(
      `thresholdBytes=${st.archive.thresholdBytes} maxEntries=${st.archive.maxEntries} keepEntries=${st.archive.keepEntries} maxEntryChars=${st.maxEntryChars}`,
    );
  } else {
    const archive = {
      thresholdBytes: thOpt !== undefined ? Number(thOpt) : st.archive.thresholdBytes,
      maxEntries: mxOpt !== undefined ? Number(mxOpt) : st.archive.maxEntries,
      keepEntries: kpOpt !== undefined ? Number(kpOpt) : st.archive.keepEntries,
    };
    const maxEntryChars = mcOpt !== undefined ? Number(mcOpt) : st.maxEntryChars;
    const updated = await callSetup("/setup/config?lite=1", "POST", {
      expectedConfigVersion: versionOf(st),
      archive,
      maxEntryChars,
    });
    console.log(
      `上限を更新しました: thresholdBytes=${updated.archive.thresholdBytes} maxEntries=${updated.archive.maxEntries} keepEntries=${updated.archive.keepEntries} maxEntryChars=${updated.maxEntryChars}`,
    );
  }
} else if (cmd === "export") {
  const outPath = resolve(process.cwd(), args.shift() ?? "backup/ctxbase-export.json");
  const payload = await callSetup("/setup/export");
  mkdirSync(dirname(outPath), { recursive: true });
  writeFileSync(outPath, JSON.stringify(payload, null, 2), "utf8");
  const count = Object.keys(payload.files || {}).length;
  console.log(`記録だけのエクスポート完了 (${count} ファイル): ${outPath}`);
  console.log("※ 設定・まとめ案・履歴を含むバックアップは `npm run backup` を使用してください。");
} else {
  console.error(`不明なコマンドです: ${cmd}（--help で使い方表示）`);
  process.exit(1);
}
