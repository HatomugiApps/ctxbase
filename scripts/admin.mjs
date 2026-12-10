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
// Security invariant: Bearer tokens are generated locally in this process;
// only their SHA-256 hash is sent to the server, matching the browser flow.
import { createHash, randomBytes } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { createInterface } from "node:readline/promises";

const HELP = `ctxbase owner admin CLI（ブラウザを開かずに管理操作を実行）

環境変数（または ~/.config/ctxbase/owner.env / ./.env）:
  CTXBASE_URL          例: https://ctxbase.example.workers.dev
  CTXBASE_OWNER_TOKEN  オーナートークン（ctxo_...）

コマンド:
  npm run admin -- status
  npm run admin -- diagnostics
  npm run admin -- session revoke-all
  npm run admin -- recovery transactions [<欄名>]
  npm run admin -- inbox
  npm run admin -- recent [<欄名>]
  npm run admin -- agent add <id> [--bearer|--oauth] [--label <表示名>]
  npm run admin -- agent issue-token <id>
  npm run admin -- agent revoke <id>
  npm run admin -- agent remove <id>
  npm run admin -- section add <欄名> [--no-grant]
  npm run admin -- section remove <欄名>
  npm run admin -- acl --preset <standard|careful>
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
  npm run admin -- proposal approve <欄名> [--file <手直し後のMarkdownパス>] [--allow-blocked-override]
  npm run admin -- proposal reject <欄名>
  npm run admin -- proposal recover <欄名> <--quarantine|--delete>
  npm run admin -- header show <欄名>
  npm run admin -- header set <欄名> <Markdownファイルパス> [--allow-blocked-override]
  npm run admin -- rules show
  npm run admin -- rules set <テキストファイルパス>
  npm run admin -- rules reset
  npm run admin -- limits [--threshold-bytes <N>] [--max-entries <N>] [--keep-entries <N>] [--max-entry-chars <N>]
  npm run admin -- export [<出力先JSONパス>]
`;

const argv = process.argv.slice(2);
if (argv.length === 0 || argv.includes("--help") || argv.includes("-h") || argv[0] === "help") {
  console.log(HELP.trimEnd());
  process.exit(0);
}

function loadDotEnvFiles() {
  const out = {};
  const candidates = [
    join(process.cwd(), ".env"),
    join(homedir(), ".config", "ctxbase", "env"),
    join(homedir(), ".config", "ctxbase", "owner.env"),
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

function takeOption(args, flag) {
  const idx = args.indexOf(flag);
  if (idx < 0) return undefined;
  const val = args[idx + 1];
  args.splice(idx, 2);
  return val;
}

function takeBool(args, flag) {
  const idx = args.indexOf(flag);
  if (idx < 0) return false;
  args.splice(idx, 1);
  return true;
}

const fileEnv = loadDotEnvFiles();
const args = [...argv];
const baseRaw = takeOption(args, "--url") ?? process.env.CTXBASE_URL ?? fileEnv.CTXBASE_URL ?? "";
const ownerToken = takeOption(args, "--token") ?? process.env.CTXBASE_OWNER_TOKEN ?? fileEnv.CTXBASE_OWNER_TOKEN ?? "";
const base = baseRaw.replace(/\/$/, "");

if (!base || !ownerToken) {
  console.error("エラー: CTXBASE_URL と CTXBASE_OWNER_TOKEN を環境変数または ~/.config/ctxbase/owner.env に設定してください（--help で使い方表示）。");
  process.exit(1);
}

const sha256Hex = (s) => createHash("sha256").update(s).digest("hex");

async function callSetup(path, method = "GET", body = undefined) {
  const headers = { authorization: `Bearer ${ownerToken}` };
  if (body !== undefined) headers["content-type"] = "application/json";
  const res = await fetch(`${base}${path}`, {
    method,
    headers,
    body: body !== undefined ? JSON.stringify(body) : undefined,
  });
  const json = await res.json().catch(() => null);
  if (!res.ok) {
    const reqId = (json && json.requestId) || res.headers.get("x-request-id") || "";
    const msg = (json && (json.message || json.error)) || `HTTP ${res.status}`;
    const sentNote =
      json && typeof json.sent === "boolean"
        ? json.sent
          ? " [外部AIへ送信後に失敗・自動再試行なし]"
          : " [外部AIへ送信していません]"
        : "";
    console.error(`失敗 (${path}, HTTP ${res.status}${reqId ? `, requestId=${reqId}` : ""})${sentNote}: ${msg}`);
    if (res.status === 409 && json?.error === "config_conflict") {
      console.error("再実行する前に `npm run admin -- status` で最新の設定を確認してください。");
    } else if (res.status === 503 && json?.error === "config_invalid") {
      console.error("`npm run admin -- diagnostics` で壊れた設定の詳細と復旧手順を確認してください。");
    } else if (res.status === 400 && json?.error === "blocked_content" && json?.canOverride) {
      console.error(`一致した禁止パターン: ${json.label ?? "不明"}`);
      console.error("秘密情報ではなく誤検知であることを確認した場合は、--allow-blocked-override を付けて再実行してください。");
    } else if (res.status === 429) {
      const retryAfter = res.headers.get("retry-after") || "60";
      console.error(`レート制限に達しました。${retryAfter} 秒ほど待ってから再実行してください。`);
    }
    process.exit(1);
  }
  return json;
}

function versionOf(st) {
  return st && Object.prototype.hasOwnProperty.call(st, "configVersion") ? st.configVersion : null;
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

async function issueLocalBearerToken(agentId, expectedConfigVersion) {
  const b64 = randomBytes(32).toString("base64url");
  const token = `ctxb_${agentId}_${b64}`;
  await callSetup("/setup/token-hash?lite=1", "POST", {
    expectedConfigVersion,
    agentId,
    tokenSha256: sha256Hex(token),
  });
  return token;
}

function parseCsv(val) {
  if (!val || val === "none" || val === "-") return [];
  return val
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);
}

const cmd = args.shift();

if (cmd === "status") {
  const st = await callSetup("/setup/status");
  console.log(`ctxbase v${st.version} (${base})`);
  console.log(
    `設定状態: ${st.configState ?? "unknown"} / configVersion=${st.configVersion ?? "null"}${st.migrationRequired ? "（移行が必要）" : ""}`,
  );
  console.log("\n[つないでいるAI]");
  if (!st.agents || st.agents.length === 0) {
    console.log("  （なし）");
  } else {
    for (const a of st.agents) {
      const name = a.label && a.label !== a.id ? `${a.label} (${a.id})` : a.id;
      const state = a.connected ? `接続済み (${a.lastSeenAt})` : "未接続";
      console.log(`  - ${name} [${a.authKind}] ${state}`);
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
  const diag = await callSetup("/setup/diagnostics");
  console.log(`ctxbase v${diag.version} 診断 (${base})`);
  console.log(`設定状態: ${diag.configState} / 対象: ${diag.configTarget} / configVersion=${diag.configVersion ?? "null"}`);
  if (diag.migrationRequired) console.log("移行要否: 必要");
  if (Array.isArray(diag.configIssues) && diag.configIssues.length > 0) {
    console.log("\n[設定の問題]");
    for (const issue of diag.configIssues) {
      console.log(`  - ${issue.path} [${issue.code}]: ${issue.message}`);
    }
  }
  if (Array.isArray(diag.configHistory) && diag.configHistory.length > 0) {
    console.log(`\n[設定履歴] ${diag.configHistory.length} 件`);
    for (const h of diag.configHistory) {
      console.log(`  - ${h.operationId} (${h.savedAt ?? "日時不明"})`);
    }
  }
  if (Array.isArray(diag.pendingTransactions) && diag.pendingTransactions.length > 0) {
    console.log(`\n[未完了のトランザクション] ${diag.pendingTransactions.length} 件`);
    for (const tx of diag.pendingTransactions) {
      if (tx.valid) {
        console.log(
          `  - ${tx.section}: ${tx.type} (op=${tx.operationId}, archives=${tx.archiveMoveCount}, createdAt=${tx.createdAt})`,
        );
      } else {
        console.log(`  - ${tx.key} [破損]: ${tx.error ?? "解析不可"}`);
      }
    }
  }
  if (Array.isArray(diag.proposalErrors) && diag.proposalErrors.length > 0) {
    console.log(`\n[破損したまとめ案] ${diag.proposalErrors.length} 件`);
    for (const pe of diag.proposalErrors) {
      console.log(`  - ${pe.section ?? pe.key} [${pe.code}]: ${pe.message}`);
    }
  }
  if (diag.promotionLlm) {
    const llm = diag.promotionLlm;
    console.log("\n[まとめ案の手動生成（外部LLM）]");
    console.log(`  APIキー: ${llm.hasApiKey ? "あり" : "なし"} / 送信先確定: ${llm.canResolveDestination ? "可能" : "不可"}`);
    if (llm.canResolveDestination) {
      console.log(`  送信先: ${llm.provider} / ${llm.model} (${llm.baseUrl})`);
    } else if (llm.message) {
      console.log(`  理由: ${llm.message}`);
    }
  }
  if (diag.rateLimitBindings) {
    const rl = diag.rateLimitBindings;
    console.log(
      `\n[レート制限 binding] ${rl.ok ? "OK" : `不足あり（未設定: ${(rl.missing || []).join(", ")}）`}`,
    );
  }
  if (Array.isArray(diag.recoverySteps) && diag.recoverySteps.length > 0) {
    console.log("\n[復旧手順]");
    for (const step of diag.recoverySteps) {
      console.log(`  - ${step}`);
    }
  }
} else if (cmd === "session") {
  const sub = args.shift();
  if (sub === "revoke-all") {
    const st = await callSetup("/setup/status?lite=1");
    const res = await callSetup("/setup/session/revoke-all", "POST", {
      expectedConfigVersion: versionOf(st),
    });
    console.log(
      `すべてのオーナーセッションを無効にしました（ownerSessionEpoch=${res.ownerSessionEpoch}）。サインイン済みのブラウザは再ログインが必要です。`,
    );
  } else {
    console.error("使い方: npm run admin -- session revoke-all");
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
  } else {
    console.error("使い方: npm run admin -- recovery transactions [<欄名>]");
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
    const id = args.shift();
    if (!id) {
      console.error("使い方: npm run admin -- agent add <id> [--bearer|--oauth] [--label <表示名>]");
      process.exit(1);
    }
    const authKind = isOAuth ? "oauth" : "bearer";
    const addPayload = { id, authKind };
    if (label) addPayload.label = label;
    const st = await callSetup("/setup/status?lite=1");
    const addedRes = await callSetup("/setup/agents?lite=1", "POST", {
      expectedConfigVersion: versionOf(st),
      add: addPayload,
    });
    console.log(`追加しました: ${label ? `${label} (${id})` : id} [${authKind}]`);
    if (authKind === "oauth") {
      console.log(`専用接続URL: ${base}/mcp/${id}`);
    } else {
      const token = await issueLocalBearerToken(id, versionOf(addedRes));
      console.log("接続設定（キーの再表示はできません）:\n");
      console.log(snippetFor(id, token));
    }
  } else if (sub === "issue-token") {
    const id = args.shift();
    if (!id) {
      console.error("使い方: npm run admin -- agent issue-token <id>");
      process.exit(1);
    }
    const st = await callSetup("/setup/status?lite=1");
    const token = await issueLocalBearerToken(id, versionOf(st));
    console.log(`${id} の接続キーを発行しました（キーの再表示はできません）:\n`);
    console.log(snippetFor(id, token));
  } else if (sub === "revoke") {
    const id = args.shift();
    if (!id) {
      console.error("使い方: npm run admin -- agent revoke <id>");
      process.exit(1);
    }
    const st = await callSetup("/setup/status?lite=1");
    await callSetup("/setup/revoke?lite=1", "POST", {
      expectedConfigVersion: versionOf(st),
      agentId: id,
    });
    console.log(`${id} の接続を無効にしました。`);
  } else if (sub === "remove") {
    const id = args.shift();
    if (!id) {
      console.error("使い方: npm run admin -- agent remove <id>");
      process.exit(1);
    }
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
    const noGrant = takeBool(args, "--no-grant");
    const name = args.shift();
    if (!name || name.startsWith("agent-")) {
      console.error("使い方: npm run admin -- section add <欄名> [--no-grant]（agent- で始まる名前は予約済み）");
      process.exit(1);
    }
    const st = await callSetup("/setup/status?lite=1");
    const known = [...new Set(["shared", "inbox", ...(st.knownSections || []), name])];
    const patch = { expectedConfigVersion: versionOf(st), knownSections: known };
    if (!noGrant) {
      patch.agents = (st.agents || []).map((a) => ({
        id: a.id,
        read: [...new Set([...(a.read || []), name])],
        write: [...new Set([...(a.write || []), name])],
      }));
    }
    await callSetup("/setup/config?lite=1", "POST", patch);
    console.log(`共有メモ欄 ${name} を追加しました${noGrant ? "" : "（登録済みAIに読み書きを許可）"}。`);
  } else if (sub === "remove") {
    const name = args.shift();
    if (!name || name === "shared" || name === "inbox" || name.startsWith("agent-")) {
      console.error("使い方: npm run admin -- section remove <欄名>（shared / inbox / agent-* は削除できません）");
      process.exit(1);
    }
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
    if (presetOpt !== "standard" && presetOpt !== "careful") {
      console.error("使い方: npm run admin -- acl --preset <standard|careful>");
      process.exit(1);
    }
    const st = await callSetup("/setup/status?lite=1");
    const patchAgents = (st.agents || []).map((a) => {
      const othersRead = (a.read || []).filter((s) => s !== "shared" && s !== "inbox");
      const othersWrite = (a.write || []).filter((s) => s !== "shared" && s !== "inbox");
      const sharedWrite = presetOpt === "careful" && a.authKind === "oauth" ? [] : ["shared"];
      return {
        id: a.id,
        read: [...new Set(["shared", ...othersRead])],
        write: [...new Set([...sharedWrite, "inbox", ...othersWrite])],
      };
    });
    await callSetup("/setup/config?lite=1", "POST", {
      expectedConfigVersion: versionOf(st),
      agents: patchAgents,
    });
    console.log(
      presetOpt === "careful"
        ? "共有範囲を更新しました: ブラウザ承認のAIは共有メモを読むだけ＋一時預かり送信のみ、接続キーのAIは読み書き"
        : "共有範囲を更新しました: すべてのAIで共有メモを読み書き可能",
    );
  } else {
    const readOpt = takeOption(args, "--read");
    const writeOpt = takeOption(args, "--write");
    const id = args.shift();
    if (!id || (readOpt === undefined && writeOpt === undefined)) {
      console.error("使い方: npm run admin -- acl <id> [--read shared,work] [--write shared,inbox] または acl --preset <standard|careful>");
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
    if (!yes) {
      if (!process.stdin.isTTY) {
        console.error("確認なしでは外部AIへ送信しません。対話端末で確認するか --yes を指定してください。");
        process.exit(1);
      }
      const rl = createInterface({ input: process.stdin, output: process.stdout });
      let answer = "";
      try {
        answer = (await rl.question("上記の送信先へ平文を送り、登録済みAPIキーで1回だけ生成しますか？ [y/N]: ")).trim().toLowerCase();
      } finally {
        rl.close();
      }
      if (answer !== "y" && answer !== "yes") {
        console.log("中止しました（外部AIへは送信していません）。");
        process.exit(0);
      }
    }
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
    const section = args.shift();
    if (!section) {
      console.error("使い方: npm run admin -- proposal approve <欄名> [--file <手直し後のMarkdownパス>] [--allow-blocked-override]");
      process.exit(1);
    }
    const st = await callSetup("/setup/status");
    const p = (st.proposals || []).find((x) => x.section === section);
    if (!p) {
      console.error(`${section} に確認待ちのまとめ案はありません。`);
      process.exit(1);
    }
    const reqBody = { section, proposalId: p.id };
    if (fileOpt) reqBody.header = readFileSync(fileOpt, "utf8");
    if (allowBlockedOverride) reqBody.allowBlockedOverride = true;
    const res = await callSetup("/setup/proposals/approve", "POST", reqBody);
    console.log(
      `${section} のまとめを更新しました（過去ログ移動: ${res.archivedCount} 件、維持: ${res.keptCount} 件）。`,
    );
  } else if (sub === "reject") {
    const section = args.shift();
    if (!section) {
      console.error("使い方: npm run admin -- proposal reject <欄名>");
      process.exit(1);
    }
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
    const section = args.shift();
    if (!section || doQuarantine === doDelete) {
      console.error("使い方: npm run admin -- proposal recover <欄名> <--quarantine|--delete>");
      process.exit(1);
    }
    const action = doQuarantine ? "quarantine" : "delete";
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
    const section = args.shift();
    const filePath = args.shift();
    if (!section || !filePath) {
      console.error("使い方: npm run admin -- header set <欄名> <Markdownファイルパス> [--allow-blocked-override]");
      process.exit(1);
    }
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
  console.log(`エクスポート完了 (${count} ファイル): ${outPath}`);
} else {
  console.error(`不明なコマンドです: ${cmd}（--help で使い方表示）`);
  process.exit(1);
}
