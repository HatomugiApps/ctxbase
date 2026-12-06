// Owner-only setup screen (v0.1.1): GET /setup + GET /setup/status.
//
// The page is a single self-contained HTML file (no external assets). All
// data flows through /setup/status, which requires the owner token; the
// page itself renders an unlock form when it cannot fetch that endpoint.
//
// Token secrecy: the server stores only SHA-256 hashes of Bearer tokens,
// so this screen can never display a plaintext token. Snippets use a
// placeholder and say so — showing a hash here would be worse than useless.

import { VERSION, type MemoryService } from "../core/index.js";
import { isOwnerToken, type WorkerDeps } from "./config.js";

const SETUP_HTML = `<!doctype html>
<html lang="ja"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>ctxbase — セットアップ</title>
<style>
  body { font-family: system-ui, sans-serif; margin: 2rem auto; max-width: 880px; padding: 0 1rem; line-height: 1.6; }
  h1 { font-size: 1.4rem; }
  .card { border: 1px solid #ccc; border-radius: 8px; padding: 1rem 1.25rem; margin: 1rem 0; }
  .card h2 { margin-top: 0; font-size: 1.15rem; }
  code, pre { background: #f4f4f4; border-radius: 4px; }
  code { padding: 0.1em 0.35em; }
  pre { padding: 0.75rem; overflow-x: auto; }
  .url { word-break: break-all; }
  .badge { display: inline-block; padding: 0.05em 0.6em; border-radius: 999px; font-size: 0.85em; border: 1px solid #888; }
  .ok { border-color: #2e7d32; color: #2e7d32; }
  .none { border-color: #b71c1c; color: #b71c1c; }
  .muted { color: #666; font-size: 0.9em; }
  button { cursor: pointer; }
  .err { color: #b71c1c; }
  table { border-collapse: collapse; width: 100%; }
  td, th { border-bottom: 1px solid #ddd; padding: 0.35rem 0.5rem; text-align: left; vertical-align: top; }
</style></head>
<body>
<h1>ctxbase セットアップ <span class="muted">v${VERSION}</span></h1>
<p>接続する AI ごとの接続 URL・設定スニペットと、接続確認の状態を表示します。この画面はオーナー専用です。</p>

<div id="unlock">
  <label>オーナートークン: <input type="password" id="token" autocomplete="off" size="48"></label>
  <button id="unlock-btn" type="button">表示する</button>
  <p id="unlock-err" class="err"></p>
  <p class="muted">トークンはこのページの表示中だけブラウザのメモリに保持し、保存はしません。</p>
</div>

<div id="main" hidden>
  <h2>AI ごとの接続情報</h2>
  <div id="agents"></div>
  <h2>欄 shared の最近の記録（接続確認）</h2>
  <p class="muted">各 AI に「ctxbase に接続テストと覚えておいて」と頼み、下の表にその AI の名乗り（via）で記録が増えれば接続完了です。名乗りはサーバーが認証情報から付けるため、AI が自分で名乗った名前とは限りません。</p>
  <table><thead><tr><th>日時</th><th>via</th><th>本文（先頭）</th></tr></thead><tbody id="recent"></tbody></table>
  <p class="muted" id="refreshed"></p>
</div>

<script>
"use strict";
let ownerToken = "";
const $ = (id) => document.getElementById(id);

function el(tag, text) {
  const e = document.createElement(tag);
  if (text !== undefined) e.textContent = text;
  return e;
}

async function fetchStatus() {
  const res = await fetch("/setup/status", { headers: { authorization: "Bearer " + ownerToken } });
  if (!res.ok) throw new Error("status " + res.status);
  return res.json();
}

function copyButton(text) {
  const b = el("button", "コピー");
  b.type = "button";
  b.addEventListener("click", async () => {
    try { await navigator.clipboard.writeText(text); b.textContent = "コピーしました"; }
    catch { b.textContent = "コピーできませんでした"; }
    setTimeout(() => { b.textContent = "コピー"; }, 2000);
  });
  return b;
}

function renderAgent(a) {
  const card = document.createElement("section");
  card.className = "card";
  const h = el("h2");
  h.append(document.createTextNode(a.id + " "));
  const badge = el("span", a.sharedRecorded ? "✓ via: " + a.id + " の記録あり" : "まだ記録なし");
  badge.className = "badge " + (a.sharedRecorded ? "ok" : "none");
  h.append(badge);
  card.append(h);
  if (a.sharedLastAt) card.append(el("p", "shared での最終記録: " + a.sharedLastAt));

  const oauthUrl = location.origin + "/mcp/" + a.id;
  const oauthH = el("h3", "OAuth でつなぐ（Claude / ChatGPT など）");
  card.append(oauthH);
  const urlP = el("p");
  const urlCode = el("code", oauthUrl);
  urlCode.className = "url";
  urlP.append(urlCode, document.createTextNode(" "), copyButton(oauthUrl));
  card.append(urlP);
  card.append(el("p", "手順：アプリのコネクタ追加でこの URL を貼る → 承認画面でオーナートークンを入力して承認する。名乗りは URL から固定されるため、承認画面で AI を選ぶ工程はありません。"));

  const bearerH = el("h3", "Bearer トークンでつなぐ（CLI 系）");
  card.append(bearerH);
  if (a.bearerConfigured) {
    const snippet = JSON.stringify({
      mcpServers: {
        ctxbase: {
          httpUrl: location.origin + "/mcp",
          headers: { Authorization: "Bearer <発行済みトークンの平文をここに貼る>" }
        }
      }
    }, null, 2);
    const pre = el("pre", snippet);
    card.append(pre);
    card.append(el("p", "トークンの平文はサーバーに保存されていないため、この画面には表示できません。発行時のものを貼ってください。"));
    card.append(el("p", "URL を " + location.origin + "/mcp/" + a.id + " にすると、トークンと agent が食い違う場合に 401 エラーで明示されます（取り違え防止）。"));
  } else {
    card.append(el("p", "この AI には Bearer トークンが登録されていません。OAuth で接続してください。"));
  }

  const acl = el("p", "読める欄: " + (a.read.join(", ") || "なし") + " ／ 書ける欄: " + (a.write.join(", ") || "なし"));
  acl.className = "muted";
  card.append(acl);
  return card;
}

function render(data) {
  const agents = $("agents");
  agents.textContent = "";
  for (const a of data.agents) agents.append(renderAgent(a));
  const tbody = $("recent");
  tbody.textContent = "";
  if (data.recentShared.length === 0) {
    const tr = document.createElement("tr");
    const td = el("td", "（まだ記録がありません）");
    td.colSpan = 3;
    tr.append(td);
    tbody.append(tr);
  }
  for (const e of data.recentShared) {
    const tr = document.createElement("tr");
    tr.append(el("td", e.at), el("td", e.via), el("td", e.excerpt));
    tbody.append(tr);
  }
  $("refreshed").textContent = "最終更新: " + new Date().toLocaleString();
}

async function refresh() {
  try { render(await fetchStatus()); } catch { /* keep last render */ }
}

$("unlock-btn").addEventListener("click", async () => {
  ownerToken = $("token").value.trim();
  try {
    const data = await fetchStatus();
    $("unlock").hidden = true;
    $("main").hidden = false;
    render(data);
    setInterval(refresh, 15000);
  } catch {
    $("unlock-err").textContent = "オーナートークンが違うか、サーバーに接続できません。";
  }
});
</script>
</body></html>`;

/**
 * The page shell carries no data (everything sensitive comes from
 * /setup/status), but the route still answers 401 without the owner token:
 * the 401 body is the unlock screen itself, which browsers render as-is
 * (no WWW-Authenticate header is sent, so no basic-auth prompt appears).
 * Entering the token unlocks the screen via /setup/status.
 */
export async function handleSetupPage(request: Request, deps: WorkerDeps): Promise<Response> {
  const authed = await isOwnerToken(request, deps);
  return new Response(SETUP_HTML, {
    status: authed ? 200 : 401,
    headers: { "content-type": "text/html; charset=utf-8" },
  });
}

export async function handleSetupStatus(
  request: Request,
  deps: WorkerDeps,
  service: MemoryService,
): Promise<Response> {
  if (!(await isOwnerToken(request, deps))) {
    return Response.json({ error: "unauthorized" }, { status: 401 });
  }
  const entries = await service.recentEntries("shared", 100);
  const agents = deps.config.agents.map((a) => {
    const mine = entries.filter((e) => e.via === a.id);
    const last = mine[mine.length - 1];
    return {
      id: a.id,
      bearerConfigured: Boolean(a.tokenSha256),
      read: a.read,
      write: a.write,
      sharedRecorded: mine.length > 0,
      sharedLastAt: last ? last.at : null,
    };
  });
  const recentShared = [...entries]
    .reverse()
    .slice(0, 10)
    .map((e) => ({ at: e.at, via: e.via, excerpt: e.body.slice(0, 80) }));
  return Response.json({ version: VERSION, agents, recentShared });
}
