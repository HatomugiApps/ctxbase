/**
 * The /setup page (v0.2): first-run wizard and admin console in one URL.
 *
 * Design: Digital Agency Design System (DADS) conventions — light neutral
 * surfaces, one primary action per screen, body text ≥16px, layout carries
 * the explanation (no decorative sub-copies). No external assets; all
 * dynamic strings are rendered with textContent; the inline script is
 * nonce-bound under a strict CSP set by the handler.
 */
export function setupPageHtml(nonce: string): string {
  return `<!doctype html>
<html lang="ja">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>ctxbase セットアップ</title>
<style>
:root{--blue:#0017c1;--blue-dark:#00118f;--ink:#1a1a1a;--gray:#626264;--line:#c6c6c6;--bg:#f2f2f2;--error:#ec0000;--ok:#0b6e4f;--focus:#ffd43d}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--ink);font-family:"Noto Sans JP","Hiragino Kaku Gothic ProN",system-ui,-apple-system,sans-serif;font-size:16px;line-height:1.7}
header.top{background:#fff;border-bottom:1px solid var(--line)}
.top-in{max-width:920px;margin:0 auto;padding:12px 16px;display:flex;justify-content:space-between;align-items:center}
.wordmark{font-weight:700;font-size:20px}
main{max-width:920px;margin:0 auto;padding:24px 16px 64px}
h1{font-size:26px;margin:8px 0 16px}
h2{font-size:20px;margin:0 0 12px}
h3{font-size:17px;margin:16px 0 8px}
.card{background:#fff;border:1px solid var(--line);border-radius:8px;padding:20px;margin:0 0 16px}
button{font:inherit;cursor:pointer;border-radius:6px}
.btn-primary{background:var(--blue);color:#fff;border:1px solid var(--blue);padding:10px 20px;font-weight:700}
.btn-primary:hover{background:var(--blue-dark)}
.btn-sub{background:#fff;color:var(--blue);border:1px solid var(--blue);padding:9px 18px;font-weight:700}
.btn-quiet{background:#fff;color:var(--ink);border:1px solid var(--line);padding:9px 18px}
.btn-danger{background:#fff;color:var(--error);border:1px solid var(--error);padding:9px 18px}
button:focus-visible,input:focus-visible,select:focus-visible,textarea:focus-visible{outline:3px solid var(--focus);outline-offset:2px}
input[type=text],input[type=password],input[type=number],select,textarea{font:inherit;padding:9px 10px;border:1px solid #767676;border-radius:4px;background:#fff}
textarea{width:100%}
label.fl{display:block;font-weight:700;margin:0 0 6px}
.field{margin:0 0 16px}
.steps{list-style:none;display:flex;gap:8px;padding:0;margin:0 0 20px;flex-wrap:wrap}
.steps li{flex:1;min-width:150px;background:#fff;border:1px solid var(--line);border-radius:8px;padding:10px 12px;color:var(--gray)}
.steps li .n{display:inline-flex;width:26px;height:26px;border-radius:50%;border:2px solid var(--gray);align-items:center;justify-content:center;font-weight:700;margin-right:8px}
.steps li[aria-current="step"]{color:var(--ink);border-color:var(--blue);border-width:2px}
.steps li[aria-current="step"] .n{background:var(--blue);border-color:var(--blue);color:#fff}
.steps li.done{color:var(--ink)}
.steps li.done .n{background:var(--ok);border-color:var(--ok);color:#fff}
.checkcard{display:flex;gap:12px;border:1px solid var(--line);border-radius:8px;padding:14px 16px;margin:0 0 10px;background:#fff;cursor:pointer}
.checkcard input{width:20px;height:20px;margin-top:5px;flex:none}
.checkcard .t{font-weight:700}
.tag{display:inline-block;border:1px solid var(--line);border-radius:999px;padding:0 10px;font-size:13px;color:var(--gray);margin-left:8px}
.badge{display:inline-block;border-radius:999px;padding:1px 12px;font-size:14px;font-weight:700}
.badge.ok{background:#e6f4ec;color:var(--ok);border:1px solid var(--ok)}
.badge.ng{background:#f2f2f2;color:var(--gray);border:1px solid var(--line)}
pre.code{background:#1a1a1a;color:#fff;border-radius:8px;padding:14px 16px;overflow-x:auto;white-space:pre-wrap;word-break:break-all;font-size:14px;line-height:1.6}
pre.entry{background:#f8f8f8;border:1px solid var(--line);border-radius:8px;padding:12px 14px;white-space:pre-wrap;word-break:break-word;font-size:14px}
table.matrix{border-collapse:collapse;width:100%;background:#fff;margin:0 0 12px}
table.matrix th,table.matrix td{border:1px solid var(--line);padding:8px 10px;text-align:left;vertical-align:top}
table.matrix th{background:#f2f2f2}
table.matrix select{width:auto;min-width:110px}
.msg{margin:0 0 16px;padding:10px 14px;border-radius:6px;background:#e6f4ec;border:1px solid var(--ok)}
.msg.err{background:#fdecec;border-color:var(--error)}
.muted{color:var(--gray)}
.row-flex{display:flex;gap:10px;flex-wrap:wrap;align-items:center}
details.agent{border:1px solid var(--line);border-radius:8px;background:#fff;margin:0 0 12px}
details.agent summary{padding:14px 16px;cursor:pointer;font-weight:700}
details.agent .in{padding:0 16px 16px}
ol.howto{margin:8px 0;padding-left:22px}
.chip{border:1px solid var(--blue);color:var(--blue);background:#fff;border-radius:999px;padding:6px 16px;font-weight:700;margin:0 8px 8px 0}
.chip[aria-pressed="true"]{background:var(--blue);color:#fff}
.kv{margin:4px 0}
</style>
</head>
<body>
<header class="top"><div class="top-in"><span class="wordmark">ctxbase</span><span id="top-actions"></span></div></header>
<main>
<div id="msg" class="msg" hidden role="status"></div>

<section id="unlock" class="card" hidden>
<h1>オーナートークンで開く</h1>
<form method="post" action="/setup/login">
<input type="text" name="username" value="owner" autocomplete="username" hidden>
<div class="field"><label class="fl" for="tok">オーナートークン</label>
<input type="password" id="tok" name="token" autocomplete="current-password" style="width:100%"></div>
<p id="login-err" class="msg err" hidden>オーナートークンが違います。</p>
<button class="btn-primary" type="submit">開く</button>
</form>
<p class="muted">トークンは bootstrap の実行時に一度だけ表示されます。忘れた場合は <code>npm run reset-owner-token</code> で再発行できます（記憶と設定は消えません）。このブラウザでは、次回から入力は不要です。</p>
</section>

<div id="app" hidden>
<div id="wizard" hidden>
<h1>セットアップ</h1>
<ol class="steps" id="stepbar">
<li data-s="1"><span class="n">1</span>つなぐAIを選ぶ</li>
<li data-s="2"><span class="n">2</span>AIを接続する</li>
<li data-s="3"><span class="n">3</span>共有の範囲を決める</li>
<li data-s="4"><span class="n">4</span>最初の一往復</li>
</ol>

<section id="wstep1" class="card">
<h2>つなぐAIを選ぶ</h2>
<div id="preset-list"></div>
<div class="field"><label class="fl" for="custom-id">その他のAI</label>
<div class="row-flex">
<input type="text" id="custom-id" placeholder="agent-id（英小文字・数字・ハイフン）" style="max-width:280px">
<select id="custom-kind"><option value="oauth">OAuth で接続</option><option value="bearer">トークンで接続</option></select>
<button class="btn-quiet" id="custom-add" type="button">追加する</button>
</div></div>
<div class="card" style="background:#f8f8f8;margin:0 0 16px"><h3 style="margin-top:0">選ぶと起きること</h3><p id="preview-text" style="margin:0"></p></div>
<button class="btn-primary" id="to-step2" type="button">次へ（接続する）</button>
</section>

<section id="wstep2" class="card" hidden>
<h2>AIを順に接続する</h2>
<p class="muted">接続は MCP の通信を検知して自動で判定します。テスト用の書き込みは不要です。</p>
<div id="connect-list"></div>
<div class="row-flex"><button class="btn-quiet" id="back-step1" type="button">戻る</button><button class="btn-primary" id="to-step3" type="button">次へ（共有の範囲）</button></div>
</section>

<section id="wstep3" class="card" hidden>
<h2>共有の範囲を決める</h2>
<div id="preset-radios">
<label class="checkcard"><input type="radio" name="preset" value="standard"><span><span class="t">標準構成</span><br>全AIが shared を読み書きでき、inbox にも書けます。</span></label>
<label class="checkcard"><input type="radio" name="preset" value="careful"><span><span class="t">慎重スタート</span><br>ブラウザのAI（OAuth）は shared を読むだけ＋inbox への書き込みのみ。トークン接続のAIは読み書きできます。</span></label>
</div>
<div id="matrix-wrap"></div>
<div class="field"><label class="fl" for="new-section">欄を追加</label>
<p class="muted" style="margin:0 0 6px">話題で分ける必要はありません。見せたいAI・書かせたいAIの組み合わせが違うときだけ追加してください。</p>
<div class="row-flex"><input type="text" id="new-section" placeholder="例: work" style="max-width:240px"><button class="btn-quiet" id="add-section" type="button">欄を追加する</button></div></div>
<div class="row-flex"><button class="btn-quiet" id="back-step2" type="button">戻る</button><button class="btn-primary" id="to-step4" type="button">保存して次へ</button></div>
</section>

<section id="wstep4" hidden>
<h2>最初の一往復</h2>
<div class="card"><h3 style="margin-top:0">1. 前提を1つ覚えさせる</h3>
<div id="chips"></div>
<textarea id="tmpl" rows="4"></textarea>
<p id="act1-target" class="muted"></p>
<pre class="code" id="act1-prompt"></pre>
<button class="btn-sub" id="act1-copy" type="button">送る文をコピー</button>
<h3>届いた記録</h3>
<div id="act1-preview"><p class="muted">まだ届いていません。AI に送ると、ここに実際の記録が表示されます。</p></div>
</div>
<div class="card" id="act2-card"><h3 style="margin-top:0">2. 別のAIに聞いてみる</h3>
<p id="act2-desc"></p>
<pre class="code" id="act2-prompt"></pre>
<button class="btn-sub" id="act2-copy" type="button">質問文をコピー</button></div>
<div class="card"><h3 style="margin-top:0">3. 保存できないもの（任意）</h3>
<p>APIキーのような文字列は、サーバー側で弾かれて保存されません。</p>
<pre class="code" id="act3-prompt"></pre>
<button class="btn-sub" id="act3-copy" type="button">試す文をコピー</button>
<p class="muted">弾くのは「保存」です。AI が推論で見た平文そのものは、構造では防げません。</p></div>
<div class="row-flex"><button class="btn-quiet" id="back-step3" type="button">戻る</button><button class="btn-primary" id="finish" type="button">完了して管理画面へ</button></div>
</section>
</div>

<div id="admin" hidden>
<h1>管理画面</h1>
<section class="card" id="adm-agents"></section>
<section class="card" id="adm-matrix"></section>
<section class="card" id="adm-preview"></section>
<section class="card" id="adm-proposals"></section>
<section class="card" id="adm-header"></section>
<section class="card" id="adm-block"></section>
<section class="card" id="adm-rules"></section>
<section class="card" id="adm-misc"></section>
</div>
</div>
</main>
<script nonce="${nonce}">
"use strict";
var S = null;
var W = { step: 1, selected: {}, chip: "A", sections: [], poll: null, actTarget: "shared", actSender: null, actReceiver: null };
var ORIGIN = location.origin;
var PRESETS = [
  { id: "claude-web", label: "Claude", kind: "oauth", steps: ["Claude のサイドバーで「プラグイン」を開く", "追加ボタンから「カスタムコネクタを追加」を選ぶ", "接続 URL を貼り付けて追加し、承認画面で承認する"] },
  { id: "chatgpt", label: "ChatGPT", kind: "oauth", steps: ["ChatGPT のサイドバーで「プラグイン」を開く", "追加ボタンから「カスタムMCPサーバーを追加」を選ぶ", "接続 URL を貼り付けて追加し、承認画面で承認する"] },
  { id: "claude-code", label: "Claude Code", kind: "bearer" },
  { id: "gemini-cli", label: "Gemini CLI", kind: "bearer" }
];
var TEMPLATES = {
  A: { label: "開発環境", body: "普段の開発環境は [Windows + WSL2] で、パッケージ管理は [pnpm] を優先する。返答は [日本語] で、結論から簡潔に。", ask: "私の開発環境と、パッケージ管理の好みを教えて" },
  B: { label: "いま作っているもの", body: "いま [プロダクト名] を作っている。技術は [　]、目的は [　]。次にやることは [　]。", ask: "私がいま作っているものと、次にやることを教えて" },
  C: { label: "呼び名と対話スタイル", body: "私のことは [　] と呼んでください。説明は [結論から・理由は短く] が好みです。", ask: "私の呼び名と、好みの説明スタイルを教えて" }
};
function $(id) { return document.getElementById(id); }
function el(tag, cls, text) { var n = document.createElement(tag); if (cls) n.className = cls; if (text !== undefined && text !== null) n.textContent = text; return n; }
function showMsg(text, isErr) { var m = $("msg"); m.textContent = text; m.className = isErr ? "msg err" : "msg"; m.hidden = false; window.scrollTo(0, 0); }
function hideMsg() { $("msg").hidden = true; }
function api(path, body) {
  return fetch(path, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body || {}) }).then(function (r) {
    return r.json().catch(function () { return null; }).then(function (j) { return { status: r.status, json: j }; });
  });
}
function loadStatus() {
  return fetch("/setup/status").then(function (r) {
    if (r.status === 401) { S = null; renderBoot(); return null; }
    return r.json().then(function (j) { S = j; return j; });
  });
}
function agentById(id) { if (!S) return null; for (var i = 0; i < S.agents.length; i++) if (S.agents[i].id === id) return S.agents[i]; return null; }
function agentLabel(a) { return a.label || a.id; }
function copyText(text, btn) {
  function done() { if (btn) { var t = btn.textContent; btn.textContent = "コピーしました"; setTimeout(function () { btn.textContent = t; }, 1600); } }
  if (navigator.clipboard && navigator.clipboard.writeText) { navigator.clipboard.writeText(text).then(done, done); }
  else { var ta = el("textarea"); ta.value = text; document.body.appendChild(ta); ta.select(); try { document.execCommand("copy"); } catch (e) {} document.body.removeChild(ta); done(); }
}
function fmtTime(iso) { if (!iso) return "未接続"; var d = new Date(iso); return d.toLocaleString("ja-JP"); }

/* ---------- boot / mode ---------- */
function renderBoot() {
  var authed = !!S;
  $("unlock").hidden = authed;
  $("app").hidden = !authed;
  if (!authed) { if (new URLSearchParams(location.search).get("login") === "failed") $("login-err").hidden = false; stopPoll(); return; }
  var ta = $("top-actions"); ta.textContent = "";
  var form = el("form"); form.method = "post"; form.action = "/setup/logout";
  var b = el("button", "btn-quiet", "サインアウト"); b.type = "submit"; form.appendChild(b); ta.appendChild(form);
  if (S.onboardingCompleted) { showAdmin(); } else { showWizard(1); }
}

/* ---------- wizard ---------- */
function showWizard(step) {
  $("admin").hidden = true; $("wizard").hidden = false; gotoStep(step || W.step || 1);
}
function gotoStep(n) {
  W.step = n;
  var bar = $("stepbar").children;
  for (var i = 0; i < bar.length; i++) {
    var s = Number(bar[i].getAttribute("data-s"));
    if (s === n) bar[i].setAttribute("aria-current", "step"); else bar[i].removeAttribute("aria-current");
    bar[i].className = s < n ? "done" : "";
  }
  for (var k = 1; k <= 4; k++) $("wstep" + k).hidden = k !== n;
  if (n === 2) { renderConnect(); startPoll(); }
  else if (n === 4) { renderAct(); startPoll(); }
  else stopPoll();
  window.scrollTo(0, 0);
}
function startPoll() { stopPoll(); W.poll = setInterval(function () { loadStatus().then(function () { if (!S) return; if (W.step === 2) updateBadges(); if (W.step === 4) updateActPreview(); }); }, 3000); }
function stopPoll() { if (W.poll) { clearInterval(W.poll); W.poll = null; } }

/* Step 1 */
function renderStep1() {
  var list = $("preset-list"); list.textContent = "";
  PRESETS.forEach(function (p) {
    var exists = !!agentById(p.id);
    var lab = el("label", "checkcard");
    var cb = document.createElement("input"); cb.type = "checkbox"; cb.value = p.id;
    cb.checked = exists || W.selected[p.id] !== false;
    cb.addEventListener("change", function () { W.selected[p.id] = cb.checked; updatePreview(); });
    var span = el("span");
    span.appendChild(el("span", "t", p.label));
    span.appendChild(el("span", "tag", p.kind === "oauth" ? "OAuth" : "トークン"));
    if (exists) span.appendChild(el("span", "tag", "追加済み"));
    lab.appendChild(cb); lab.appendChild(span); list.appendChild(lab);
  });
  // custom agents already added
  S.agents.forEach(function (a) {
    var known = PRESETS.some(function (p) { return p.id === a.id; });
    if (known) return;
    var lab = el("label", "checkcard");
    var cb = document.createElement("input"); cb.type = "checkbox"; cb.checked = true; cb.disabled = true;
    var span = el("span");
    span.appendChild(el("span", "t", agentLabel(a)));
    span.appendChild(el("span", "tag", "追加済み"));
    lab.appendChild(cb); lab.appendChild(span); list.appendChild(lab);
  });
  updatePreview();
}
function selectedAgents() {
  var out = [];
  PRESETS.forEach(function (p) { var a = agentById(p.id); if (a) out.push(a); else if (W.selected[p.id] !== false) out.push({ id: p.id, label: p.label, authKind: p.kind, read: [], write: [] }); });
  S.agents.forEach(function (a) { if (!PRESETS.some(function (p) { return p.id === a.id; })) out.push(a); });
  return out;
}
function updatePreview() {
  var names = selectedAgents().map(function (a) { return agentLabel(a); });
  var t = $("preview-text");
  if (names.length === 0) t.textContent = "AI を1つ以上選んでください。";
  else if (names.length === 1) t.textContent = names[0] + " に覚えさせた前提は、同じ AI の新しいスレッドでも自動で引き継がれます。毎回説明し直す必要はありません。";
  else t.textContent = names[0] + " に伝えた前提を、" + names[1] + " が自動で引き継ぎます。AI の間でコピー＆ペーストで貼り直す必要はありません。" + (names.length > 2 ? "ほか " + (names.length - 2) + " 件の AI とも同じ記憶を共有します。" : "");
}
$("custom-add").addEventListener("click", function () {
  var id = $("custom-id").value.trim(); var kind = $("custom-kind").value;
  if (!/^[a-z0-9][a-z0-9-]*$/.test(id)) { showMsg("agent-id は英小文字・数字・ハイフンで入力してください。", true); return; }
  api("/setup/agents", { add: { id: id, authKind: kind } }).then(function (r) {
    if (r.status !== 200) { showMsg("追加できませんでした。", true); return; }
    S = r.json; $("custom-id").value = ""; renderStep1(); showMsg(id + " を追加しました。");
  });
});
$("to-step2").addEventListener("click", function () {
  var targets = selectedAgents().filter(function (a) { return !agentById(a.id); });
  if (selectedAgents().length === 0) { showMsg("AI を1つ以上選んでください。", true); return; }
  var chain = Promise.resolve();
  targets.forEach(function (a) {
    chain = chain.then(function () { return api("/setup/agents", { add: { id: a.id, label: a.label, authKind: a.authKind } }).then(function (r) { if (r.json) S = r.json; }); });
  });
  chain.then(function () { hideMsg(); gotoStep(2); });
});

/* Step 2 */
function renderConnect() {
  var wrap = $("connect-list"); wrap.textContent = "";
  S.agents.forEach(function (a, idx) {
    var d = el("details", "agent"); if (idx === 0) d.open = true;
    var sum = el("summary");
    sum.appendChild(document.createTextNode(agentLabel(a)));
    sum.appendChild(el("span", "tag", a.authKind === "bearer" ? "トークン" : "OAuth"));
    var badge = el("span", "badge " + (a.connected ? "ok" : "ng"), a.connected ? "接続済み" : "未接続");
    badge.setAttribute("data-badge", a.id); badge.style.marginLeft = "8px"; sum.appendChild(badge);
    d.appendChild(sum);
    var inner = el("div", "in");
    if (a.authKind === "bearer") buildBearerBlock(inner, a); else buildOAuthBlock(inner, a);
    d.appendChild(inner); wrap.appendChild(d);
  });
}
function updateBadges() {
  S.agents.forEach(function (a) {
    var b = document.querySelector('[data-badge="' + a.id + '"]');
    if (b) { b.textContent = a.connected ? "接続済み" : "未接続"; b.className = "badge " + (a.connected ? "ok" : "ng"); }
  });
}
function buildOAuthBlock(inner, a) {
  var url = ORIGIN + "/mcp/" + a.id;
  inner.appendChild(el("p", "kv", "この AI 専用の接続 URL（他の AI とは共有しません）:"));
  var pre = el("pre", "code", url); inner.appendChild(pre);
  var btn = el("button", "btn-sub", agentLabel(a) + " 専用の接続URLをコピー");
  btn.type = "button"; btn.addEventListener("click", function () { copyText(url, btn); });
  inner.appendChild(btn);
  var preset = null; PRESETS.forEach(function (p) { if (p.id === a.id) preset = p; });
  var steps = preset && preset.steps ? preset.steps : ["アプリの MCP 接続設定を開く", "接続 URL を貼り付けて追加する", "承認画面で承認する"];
  var ol = el("ol", "howto");
  steps.forEach(function (s) { ol.appendChild(el("li", null, s)); });
  inner.appendChild(ol);
}
function buildBearerBlock(inner, a) {
  var slot = el("div"); slot.setAttribute("data-snippet", a.id);
  if (a.bearerConfigured) {
    inner.appendChild(el("p", "kv", "トークンは登録済みです。接続先に設定したコマンドでそのまま使えます。"));
    var re = el("button", "btn-quiet", "トークンを再発行する"); re.type = "button";
    re.addEventListener("click", function () { issueToken(a, slot); });
    inner.appendChild(re);
  } else {
    var gen = el("button", "btn-primary", "接続用コマンドを生成する"); gen.type = "button";
    gen.addEventListener("click", function () { issueToken(a, slot); });
    inner.appendChild(gen);
    inner.appendChild(el("p", "muted", "トークンはこのブラウザで生成され、サーバーにはハッシュしか送られません。平文は生成直後の画面に一度だけ表示されます。"));
  }
  inner.appendChild(slot);
}
function snippetFor(a, token) {
  var url = ORIGIN + "/mcp/" + a.id;
  if (a.id === "claude-code") return 'claude mcp add --transport http ctxbase ' + url + ' --header "Authorization: Bearer ' + token + '"';
  if (a.id === "gemini-cli") return JSON.stringify({ mcpServers: { ctxbase: { httpUrl: url, headers: { Authorization: "Bearer " + token } } } }, null, 2);
  return "接続 URL: " + url + "\nAuthorization: Bearer " + token;
}
function issueToken(a, slot) {
  var rnd = new Uint8Array(32); crypto.getRandomValues(rnd);
  var b64 = btoa(String.fromCharCode.apply(null, rnd)).replace(/\\+/g, "-").replace(/\\//g, "_").replace(/=+$/, "");
  var token = "ctxb_" + a.id + "_" + b64;
  crypto.subtle.digest("SHA-256", new TextEncoder().encode(token)).then(function (buf) {
    var hex = Array.prototype.map.call(new Uint8Array(buf), function (x) { return ("0" + x.toString(16)).slice(-2); }).join("");
    return api("/setup/token-hash", { agentId: a.id, tokenSha256: hex }).then(function (r) {
      if (r.status !== 200) { showMsg("トークンの登録に失敗しました。", true); return; }
      if (r.json) S = r.json;
      slot.textContent = "";
      slot.appendChild(el("p", "kv", "このコマンドを接続先に設定してください（平文トークンの表示は一度だけです）:"));
      var pre = el("pre", "code", snippetFor(a, token)); slot.appendChild(pre);
      var btn = el("button", "btn-sub", agentLabel(a) + " の接続コマンドをコピー"); btn.type = "button";
      btn.addEventListener("click", function () { copyText(snippetFor(a, token), btn); });
      slot.appendChild(btn);
      if (W.step === 2) renderConnectSoft(a.id);
    });
  });
}
function renderConnectSoft(openId) {
  // refresh configured-state labels without closing the open panel
  S.agents.forEach(function (a) {
    var slot = document.querySelector('[data-snippet="' + a.id + '"]');
    if (slot && a.id !== openId) { /* leave other panels untouched */ }
  });
}
$("back-step1").addEventListener("click", function () { gotoStep(1); });
$("to-step3").addEventListener("click", function () { renderMatrix($("matrix-wrap")); gotoStep(3); });

/* ---------- sharing matrix (wizard step 3 + admin) ---------- */
function initSections() {
  var seen = { shared: 1, inbox: 1 }; var out = ["shared", "inbox"];
  function push(n) { if (!n || seen[n] || n.indexOf("agent-") === 0) return; seen[n] = 1; out.push(n); }
  (S.knownSections || []).forEach(push);
  (S.sections || []).forEach(function (s) { push(s.name); });
  W.sections = out;
}
function buildMatrix(container) {
  container.textContent = "";
  var table = el("table", "matrix");
  var thead = el("tr");
  thead.appendChild(el("th", null, "AI"));
  W.sections.forEach(function (sec) { thead.appendChild(el("th", null, sec)); });
  table.appendChild(thead);
  S.agents.forEach(function (a) {
    var tr = el("tr");
    tr.appendChild(el("td", null, agentLabel(a)));
    W.sections.forEach(function (sec) {
      var td = el("td");
      var sel = document.createElement("select");
      sel.setAttribute("data-agent", a.id); sel.setAttribute("data-section", sec);
      var opts = sec === "inbox" ? [["write", "書くだけ"], ["none", "不可"]] : [["rw", "読み書き"], ["r", "読むだけ"], ["none", "不可"]];
      opts.forEach(function (o) { var op = document.createElement("option"); op.value = o[0]; op.textContent = o[1]; sel.appendChild(op); });
      if (sec === "inbox") sel.value = a.write.indexOf("inbox") >= 0 ? "write" : "none";
      else if (a.read.indexOf(sec) >= 0 && a.write.indexOf(sec) >= 0) sel.value = "rw";
      else if (a.read.indexOf(sec) >= 0) sel.value = "r";
      else sel.value = "none";
      td.appendChild(sel); tr.appendChild(td);
    });
    table.appendChild(tr);
  });
  container.appendChild(table);
  container.appendChild(el("p", "muted", "自分の欄（agent-<id>）は、その AI 本人だけが読み書きできます（固定）。"));
  return {
    collect: function () {
      var patch = [];
      S.agents.forEach(function (a) {
        var read = [], write = [];
        W.sections.forEach(function (sec) {
          var sel = container.querySelector('select[data-agent="' + a.id + '"][data-section="' + sec + '"]');
          if (!sel) return;
          if (sec === "inbox") { if (sel.value === "write") write.push("inbox"); }
          else if (sel.value === "rw") { read.push(sec); write.push(sec); }
          else if (sel.value === "r") { read.push(sec); }
        });
        patch.push({ id: a.id, read: read, write: write });
      });
      return { agents: patch, knownSections: W.sections.slice() };
    }
  };
}
var wizardMatrix = null;
function renderMatrix(container) { wizardMatrix = buildMatrix(container); }
function applyPreset(kind) {
  if (!wizardMatrix) return;
  var wrap = $("matrix-wrap");
  S.agents.forEach(function (a) {
    W.sections.forEach(function (sec) {
      var sel = wrap.querySelector('select[data-agent="' + a.id + '"][data-section="' + sec + '"]');
      if (!sel) return;
      if (sec === "inbox") sel.value = "write";
      else if (sec === "shared") sel.value = kind === "careful" && a.authKind === "oauth" ? "r" : "rw";
    });
  });
}
document.querySelectorAll('input[name="preset"]').forEach(function (r) {
  r.addEventListener("change", function () { applyPreset(r.value); });
});
$("add-section").addEventListener("click", function () {
  var name = $("new-section").value.trim();
  if (!/^[a-z0-9][a-z0-9_-]*$/.test(name)) { showMsg("欄の名前は英小文字・数字・ハイフン・アンダースコアで入力してください。", true); return; }
  if (W.sections.indexOf(name) < 0) W.sections.push(name);
  $("new-section").value = "";
  renderMatrix($("matrix-wrap"));
});
$("back-step2").addEventListener("click", function () { gotoStep(2); });
$("to-step4").addEventListener("click", function () {
  if (!wizardMatrix) return;
  var body = wizardMatrix.collect();
  api("/setup/config", body).then(function (r) {
    if (r.status !== 200) { showMsg("保存できませんでした。", true); return; }
    S = r.json; hideMsg(); gotoStep(4);
  });
});

/* ---------- wizard step 4: first round-trip ---------- */
function setChip(key) {
  W.chip = key;
  var chips = $("chips").children;
  for (var i = 0; i < chips.length; i++) chips[i].setAttribute("aria-pressed", chips[i].getAttribute("data-chip") === key ? "true" : "false");
  $("tmpl").value = TEMPLATES[key].body;
  updateActTexts();
}
function updateActTexts() {
  var target = W.actTarget;
  $("act1-prompt").textContent = "ctxbase に次を覚えておいてください（欄: " + target + "）:\n" + $("tmpl").value;
  $("act2-prompt").textContent = TEMPLATES[W.chip].ask;
}
function renderAct() {
  var writers = S.agents.filter(function (a) { return a.write.indexOf("shared") >= 0; });
  var target = writers.length > 0 ? "shared" : "inbox";
  W.actTarget = target;
  var sender = S.agents.filter(function (a) { return a.write.indexOf(target) >= 0; })[0] || null;
  var receiver = null;
  if (target === "shared" && sender) {
    receiver = S.agents.filter(function (a) { return a.id !== sender.id && a.read.indexOf("shared") >= 0; })[0] || null;
  }
  W.actSender = sender; W.actReceiver = receiver;
  var chips = $("chips"); chips.textContent = "";
  Object.keys(TEMPLATES).forEach(function (key) {
    var b = el("button", "chip", TEMPLATES[key].label); b.type = "button"; b.setAttribute("data-chip", key);
    b.setAttribute("aria-pressed", key === W.chip ? "true" : "false");
    b.addEventListener("click", function () { setChip(key); });
    chips.appendChild(b);
  });
  $("tmpl").value = TEMPLATES[W.chip].body;
  $("tmpl").addEventListener("input", updateActTexts);
  $("act1-target").textContent = sender ? agentLabel(sender) + " に、下の文を送ってください。" : "書ける AI がいません。共有の範囲を見直してください。";
  if (target === "inbox") {
    $("act2-desc").textContent = "inbox は片道の欄です。届いた記録は上のプレビューで確認できます（接続した AI からは読めません）。";
    $("act2-prompt").hidden = true; $("act2-copy").hidden = true;
  } else if (receiver) {
    $("act2-desc").textContent = agentLabel(receiver) + " に聞いてください。" + (sender ? agentLabel(sender) : "") + " が記録した前提を、出所つきで答えます。";
    $("act2-prompt").hidden = false; $("act2-copy").hidden = false;
  } else if (sender) {
    $("act2-desc").textContent = agentLabel(sender) + " の新しいスレッドで聞いてください。";
    $("act2-prompt").hidden = false; $("act2-copy").hidden = false;
  }
  $("act3-prompt").textContent = "ctxbase に次を覚えておいてください: APIキー sk-proj-1234567890abcdefghijklmnop";
  updateActTexts();
  updateActPreview();
}
function updateActPreview() {
  if (!S) return;
  var sec = null;
  S.sections.forEach(function (s) { if (s.name === W.actTarget) sec = s; });
  var wrap = $("act1-preview");
  if (!sec || !sec.recent || sec.recent.length === 0) return;
  var e = sec.recent[0];
  wrap.textContent = "";
  wrap.appendChild(el("pre", "entry", "[" + e.at + " | via: " + e.agent + "]\n" + e.body));
  wrap.appendChild(el("p", "kv", "via はサーバーが接続資格情報から刻印します。AI の自己申告は使いません。"));
  wrap.appendChild(el("p", "kv", "保存先は R2 の spaces/" + W.actTarget + ".md です。接続した AI からは上書き・削除できません。"));
}
$("act1-copy").addEventListener("click", function () { copyText($("act1-prompt").textContent, $("act1-copy")); });
$("act2-copy").addEventListener("click", function () { copyText($("act2-prompt").textContent, $("act2-copy")); });
$("act3-copy").addEventListener("click", function () { copyText($("act3-prompt").textContent, $("act3-copy")); });
$("back-step3").addEventListener("click", function () { renderMatrix($("matrix-wrap")); gotoStep(3); });
$("finish").addEventListener("click", function () {
  api("/setup/config", { onboardingCompleted: true }).then(function (r) {
    if (r.status !== 200) { showMsg("完了処理に失敗しました。", true); return; }
    S = r.json; hideMsg(); showAdmin();
  });
});

/* ---------- admin ---------- */
function showAdmin() {
  stopPoll();
  $("wizard").hidden = true; $("admin").hidden = false;
  renderAdminAgents(); renderAdminMatrix(); renderAdminPreview(); renderAdminProposals(); renderAdminHeader(); renderAdminBlock(); renderAdminRules(); renderAdminMisc();
  window.scrollTo(0, 0);
}
function renderAdminAgents() {
  var c = $("adm-agents"); c.textContent = "";
  c.appendChild(el("h2", null, "接続中のAI"));
  S.agents.forEach(function (a) {
    var box = el("div"); box.style.borderTop = "1px solid var(--line)"; box.style.padding = "12px 0";
    var h = el("h3"); h.style.marginTop = "0";
    h.appendChild(document.createTextNode(agentLabel(a)));
    h.appendChild(el("span", "tag", a.id));
    h.appendChild(el("span", "tag", a.authKind === "bearer" ? "トークン" : "OAuth"));
    var badge = el("span", "badge " + (a.connected ? "ok" : "ng"), a.connected ? "接続済み" : "未接続");
    badge.style.marginLeft = "8px"; h.appendChild(badge);
    box.appendChild(h);
    box.appendChild(el("p", "kv", "最終接続: " + fmtTime(a.lastSeenAt)));
    box.appendChild(el("p", "kv", "読める欄: " + (a.read.length ? a.read.join(", ") : "なし") + " / 書ける欄: " + (a.write.length ? a.write.join(", ") : "なし")));
    var row = el("div", "row-flex");
    var slot = el("div"); slot.setAttribute("data-snippet", a.id);
    if (a.authKind === "bearer") {
      var re = el("button", "btn-quiet", "トークンを再発行する"); re.type = "button";
      re.addEventListener("click", function () { issueToken(a, slot); });
      row.appendChild(re);
    }
    var rv = el("button", "btn-danger", "接続を解除する"); rv.type = "button";
    rv.addEventListener("click", function () {
      if (!window.confirm(agentLabel(a) + " の接続を解除しますか？（発行済みトークンはすべて失効します）")) return;
      api("/setup/revoke", { agentId: a.id }).then(function (r) { if (r.json) S = r.json; showMsg(agentLabel(a) + " の接続を解除しました。"); showAdmin(); });
    });
    row.appendChild(rv);
    var del = el("button", "btn-danger", "削除する"); del.type = "button";
    del.addEventListener("click", function () {
      if (!window.confirm(agentLabel(a) + " を削除しますか？（記録は残ります）")) return;
      api("/setup/agents", { remove: a.id }).then(function (r) { if (r.json) S = r.json; showMsg(agentLabel(a) + " を削除しました。"); showAdmin(); });
    });
    row.appendChild(del);
    box.appendChild(row); box.appendChild(slot);
    c.appendChild(box);
  });
  var add = el("div"); add.style.borderTop = "1px solid var(--line)"; add.style.paddingTop = "12px";
  add.appendChild(el("h3", null, "AIを追加"));
  var row2 = el("div", "row-flex");
  var idIn = document.createElement("input"); idIn.type = "text"; idIn.placeholder = "agent-id"; idIn.style.maxWidth = "200px";
  var kindSel = document.createElement("select");
  [["oauth", "OAuth で接続"], ["bearer", "トークンで接続"]].forEach(function (o) { var op = document.createElement("option"); op.value = o[0]; op.textContent = o[1]; kindSel.appendChild(op); });
  var addBtn = el("button", "btn-sub", "追加する"); addBtn.type = "button";
  addBtn.addEventListener("click", function () {
    var id = idIn.value.trim();
    if (!/^[a-z0-9][a-z0-9-]*$/.test(id)) { showMsg("agent-id は英小文字・数字・ハイフンで入力してください。", true); return; }
    api("/setup/agents", { add: { id: id, authKind: kindSel.value } }).then(function (r) {
      if (r.status !== 200) { showMsg("追加できませんでした。", true); return; }
      S = r.json; showMsg(id + " を追加しました。"); showAdmin();
    });
  });
  row2.appendChild(idIn); row2.appendChild(kindSel); row2.appendChild(addBtn);
  add.appendChild(row2); c.appendChild(add);
}
var adminMatrix = null;
function renderAdminMatrix() {
  var c = $("adm-matrix"); c.textContent = "";
  c.appendChild(el("h2", null, "共有の範囲"));
  var wrap = el("div"); c.appendChild(wrap);
  adminMatrix = buildMatrix(wrap);
  var save = el("button", "btn-primary", "保存する"); save.type = "button";
  save.addEventListener("click", function () {
    api("/setup/config", adminMatrix.collect()).then(function (r) {
      if (r.status !== 200) { showMsg("保存できませんでした。", true); return; }
      S = r.json; showMsg("共有の範囲を保存しました。"); showAdmin();
    });
  });
  c.appendChild(save);
}
function renderAdminPreview() {
  var c = $("adm-preview"); c.textContent = "";
  c.appendChild(el("h2", null, "記録のプレビュー"));
  var sel = document.createElement("select"); sel.id = "prev-section"; sel.style.maxWidth = "260px";
  S.sections.forEach(function (s) { var op = document.createElement("option"); op.value = s.name; op.textContent = s.name + "（" + s.entryCount + "件）"; sel.appendChild(op); });
  c.appendChild(sel);
  var list = el("div"); list.style.marginTop = "12px"; c.appendChild(list);
  function draw() {
    list.textContent = "";
    var sec = null; S.sections.forEach(function (s) { if (s.name === sel.value) sec = s; });
    if (!sec || sec.recent.length === 0) { list.appendChild(el("p", "muted", "記録はまだありません。")); return; }
    sec.recent.forEach(function (e) { list.appendChild(el("pre", "entry", "[" + e.at + " | via: " + e.agent + "]\n" + e.body)); });
  }
  sel.addEventListener("change", draw); draw();
  var reload = el("button", "btn-quiet", "最新の情報に更新"); reload.type = "button"; reload.style.marginTop = "8px";
  reload.addEventListener("click", function () { loadStatus().then(function () { if (S) renderAdminPreview(); }); });
  c.appendChild(reload);
}
var propSelected = "shared";
function renderAdminProposals() {
  var c = $("adm-proposals"); c.textContent = "";
  c.appendChild(el("h2", null, "ヘッダー整理案（承認・昇格）"));
  var proposals = S.proposals || [];
  var bySec = {};
  proposals.forEach(function (p) { bySec[p.section] = p; });

  var f1 = el("div", "field");
  var lab1 = el("label", "fl", "対象の欄"); lab1.htmlFor = "prop-section"; f1.appendChild(lab1);
  var sel = document.createElement("select"); sel.id = "prop-section"; sel.style.maxWidth = "320px";
  var hasSelected = false;
  S.sections.forEach(function (s) {
    var op = document.createElement("option");
    op.value = s.name;
    op.textContent = s.name + "（現在 " + s.entryCount + " 件" + (bySec[s.name] ? "・提案あり" : "") + "）";
    if (s.name === propSelected) hasSelected = true;
    sel.appendChild(op);
  });
  if (hasSelected) sel.value = propSelected;
  else if (S.sections.length > 0) propSelected = sel.value = S.sections[0].name;
  f1.appendChild(sel); c.appendChild(f1);

  function currentSec() {
    for (var i = 0; i < S.sections.length; i++) if (S.sections[i].name === sel.value) return S.sections[i];
    return null;
  }

  var llm = S.promotionLlm || { configured: false, provider: null };
  var genRow = el("div", "row-flex");
  var genBtn = el("button", "btn-primary", "AIで整理案を作る"); genBtn.type = "button";
  if (llm.configured) {
    genRow.appendChild(genBtn);
    genRow.appendChild(el("span", "tag", "LLM: " + llm.provider));
  } else {
    genBtn.disabled = true;
    genRow.appendChild(genBtn);
    genRow.appendChild(el("span", "muted", "LLM APIキー未設定（Worker Secret に GEMINI_API_KEY / ANTHROPIC_API_KEY / OPENAI_API_KEY を設定すると有効になります）"));
  }
  c.appendChild(genRow);

  var extDet = el("details", "agent"); extDet.style.marginTop = "12px";
  if (!llm.configured) extDet.open = true;
  extDet.appendChild(el("summary", null, "外部AIで整理案を作る（プロンプトコピー／JSON下書き登録）"));
  var extIn = el("div", "in");
  var promptBtn = el("button", "btn-sub", "整理用プロンプトをコピー"); promptBtn.type = "button";
  extIn.appendChild(promptBtn);
  var jsonField = el("div", "field"); jsonField.style.marginTop = "10px";
  jsonField.appendChild(el("label", "fl", "外部AIが返した整理案JSON"));
  var jsonTa = document.createElement("textarea"); jsonTa.rows = 5; jsonTa.placeholder = '{"summary":"...","proposedHeader":"...","promoted":[],"merged":[],"dropped":[]}';
  jsonField.appendChild(jsonTa);
  extIn.appendChild(jsonField);
  var saveDraftBtn = el("button", "btn-quiet", "下書きとして保存"); saveDraftBtn.type = "button";
  extIn.appendChild(saveDraftBtn);
  extDet.appendChild(extIn);
  c.appendChild(extDet);

  function syncControls() {
    propSelected = sel.value;
    var sec = currentSec();
    var hasEntries = !!(sec && sec.entryCount > 0);
    genBtn.disabled = !llm.configured || !hasEntries;
    promptBtn.disabled = !hasEntries;
    saveDraftBtn.disabled = !hasEntries;
  }
  sel.addEventListener("change", syncControls);
  syncControls();

  genBtn.addEventListener("click", function () {
    var sec = currentSec(); if (!sec) return;
    if (bySec[sec.name] && !window.confirm(sec.name + " の既存の承認待ち整理案を上書きして作り直しますか？")) return;
    genBtn.disabled = true; genBtn.textContent = "生成中...";
    api("/setup/proposals/generate", { section: sec.name }).then(function (r) {
      genBtn.textContent = "AIで整理案を作る";
      if (r.status !== 200) { syncControls(); showMsg((r.json && r.json.error) || "整理案の生成に失敗しました。", true); return; }
      S = r.json;
      showMsg(sec.name + " の整理案を下書き保存しました。内容を確認してから承認してください（まだヘッダーは変わっていません）。");
      showAdmin();
    });
  });

  promptBtn.addEventListener("click", function () {
    var sec = currentSec(); if (!sec) return;
    promptBtn.disabled = true;
    api("/setup/proposals/prompt", { section: sec.name }).then(function (r) {
      promptBtn.disabled = false;
      if (r.status !== 200 || !r.json) { showMsg((r.json && r.json.error) || "プロンプトの作成に失敗しました。", true); return; }
      copyText(r.json.prompt, promptBtn);
    });
  });

  saveDraftBtn.addEventListener("click", function () {
    var sec = currentSec(); if (!sec) return;
    var raw = jsonTa.value.trim();
    if (!raw) { showMsg("整理案の JSON を貼り付けてください。", true); return; }
    saveDraftBtn.disabled = true;
    api("/setup/proposals", { section: sec.name, rawJson: raw }).then(function (r) {
      saveDraftBtn.disabled = false;
      if (r.status !== 200) { showMsg((r.json && r.json.error) || "下書きの保存に失敗しました。", true); return; }
      S = r.json;
      showMsg(sec.name + " の整理案を下書き保存しました（まだヘッダーは変わっていません）。");
      showAdmin();
    });
  });

  c.appendChild(el("h3", null, "承認待ちの整理案（" + proposals.length + " 件）"));
  if (proposals.length === 0) {
    c.appendChild(el("p", "muted", "承認待ちの整理案はありません。"));
    return;
  }

  function appendChangeList(parent, title, items) {
    parent.appendChild(el("p", "kv", title + "（" + (items ? items.length : 0) + " 件）"));
    if (!items || items.length === 0) {
      parent.appendChild(el("p", "muted", "なし"));
      return;
    }
    var ul = el("ul", "howto");
    items.forEach(function (it) {
      var text = it.reason ? it.text + " — " + it.reason : it.text;
      ul.appendChild(el("li", null, text));
    });
    parent.appendChild(ul);
  }

  proposals.forEach(function (p) {
    var box = el("div"); box.style.borderTop = "1px solid var(--line)"; box.style.padding = "14px 0 4px";
    var h = el("h3"); h.style.marginTop = "0";
    h.appendChild(document.createTextNode(p.section));
    h.appendChild(el("span", "tag", "対象 " + p.sourceEntryCount + " 件"));
    h.appendChild(el("span", "tag", p.model));
    h.appendChild(el("span", "tag", fmtTime(p.createdAt)));
    box.appendChild(h);
    box.appendChild(el("p", "kv", p.summary));
    appendChangeList(box, "昇格候補", p.promoted);
    appendChangeList(box, "統合・更新候補", p.merged);
    appendChangeList(box, "削除・アーカイブ候補", p.dropped);

    var baseDet = el("details", "agent");
    baseDet.appendChild(el("summary", null, "変更前のヘッダーを見る"));
    var baseIn = el("div", "in");
    baseIn.appendChild(el("pre", "entry", p.baseHeader || "（空）"));
    baseDet.appendChild(baseIn);
    box.appendChild(baseDet);

    var editField = el("div", "field");
    editField.appendChild(el("label", "fl", "提案ヘッダー（承認前に修正できます）"));
    var ta = document.createElement("textarea"); ta.rows = 12; ta.value = p.proposedHeader || "";
    editField.appendChild(ta);
    box.appendChild(editField);

    var row = el("div", "row-flex");
    var okBtn = el("button", "btn-primary", "承認して反映・アーカイブ"); okBtn.type = "button";
    okBtn.addEventListener("click", function () {
      if (!window.confirm(p.section + " のヘッダーをこの案で更新し、対象 " + p.sourceEntryCount + " 件のエントリをアーカイブへ退避しますか？")) return;
      okBtn.disabled = true;
      api("/setup/proposals/approve", { section: p.section, proposalId: p.id, header: ta.value }).then(function (r) {
        okBtn.disabled = false;
        if (r.status !== 200) { showMsg((r.json && r.json.error) || "承認反映に失敗しました。", true); return; }
        S = r.json;
        var arch = r.json.archivedCount || 0;
        var kept = r.json.keptCount || 0;
        var note = p.section + " の整理案を承認し、ヘッダーを更新して " + arch + " 件をアーカイブへ退避しました。";
        if (kept > 0) note += "（提案後に追記された " + kept + " 件はそのまま残しました）";
        showMsg(note);
        showAdmin();
      });
    });
    var ngBtn = el("button", "btn-danger", "却下して破棄"); ngBtn.type = "button";
    ngBtn.addEventListener("click", function () {
      if (!window.confirm(p.section + " の整理案を破棄しますか？（ヘッダーとエントリは変わりません）")) return;
      ngBtn.disabled = true;
      api("/setup/proposals/reject", { section: p.section, proposalId: p.id }).then(function (r) {
        ngBtn.disabled = false;
        if (r.status !== 200) { showMsg((r.json && r.json.error) || "却下に失敗しました。", true); return; }
        S = r.json;
        showMsg(p.section + " の整理案を却下して破棄しました（ヘッダーとエントリは変更されていません）。");
        showAdmin();
      });
    });
    row.appendChild(okBtn); row.appendChild(ngBtn);
    box.appendChild(row);
    c.appendChild(box);
  });
}
var hdrSelected = "shared";
function renderAdminHeader() {
  var c = $("adm-header"); c.textContent = "";
  c.appendChild(el("h2", null, "ヘッダー編集"));
  var f1 = el("div", "field");
  var lab1 = el("label", "fl", "欄"); lab1.htmlFor = "hdr-section"; f1.appendChild(lab1);
  var sel = document.createElement("select"); sel.id = "hdr-section"; sel.style.maxWidth = "260px";
  var hasSelected = false;
  S.sections.forEach(function (s) {
    var op = document.createElement("option");
    op.value = s.name;
    op.textContent = s.name + "（現在 " + s.entryCount + " 件）";
    if (s.name === hdrSelected) hasSelected = true;
    sel.appendChild(op);
  });
  if (hasSelected) sel.value = hdrSelected;
  else if (S.sections.length > 0) hdrSelected = sel.value = S.sections[0].name;
  f1.appendChild(sel); c.appendChild(f1);

  var f2 = el("div", "field");
  var lab2 = el("label", "fl", "ヘッダー本文"); lab2.htmlFor = "hdr-body"; f2.appendChild(lab2);
  var ta = document.createElement("textarea"); ta.id = "hdr-body"; ta.rows = 12;
  f2.appendChild(ta); c.appendChild(f2);

  var save = el("button", "btn-primary", "保存する"); save.type = "button";
  function currentSec() {
    for (var i = 0; i < S.sections.length; i++) if (S.sections[i].name === sel.value) return S.sections[i];
    return null;
  }
  function sync() {
    hdrSelected = sel.value;
    var sec = currentSec();
    ta.value = sec && typeof sec.header === "string" ? sec.header : "";
    save.textContent = sec && sec.entryCount > 0 ? "保存して旧エントリを退避" : "保存する";
  }
  sel.addEventListener("change", sync);
  sync();

  save.addEventListener("click", function () {
    var sec = currentSec();
    if (!sec) return;
    if (sec.entryCount > 0 && !window.confirm(sec.name + " のヘッダーを更新し、現在の " + sec.entryCount + " 件をアーカイブへ退避しますか？")) return;
    save.disabled = true;
    api("/setup/header", { section: sec.name, header: ta.value }).then(function (r) {
      save.disabled = false;
      if (r.status !== 200) { showMsg((r.json && r.json.error) || "保存できませんでした。", true); return; }
      S = r.json;
      var n = r.json.archivedCount || 0;
      showMsg(n > 0 ? sec.name + " のヘッダーを保存し、" + n + " 件をアーカイブへ退避しました。" : sec.name + " のヘッダーを保存しました。");
      showAdmin();
    });
  });
  c.appendChild(save);
}
function postConfigThen(body, msg) {
  return api("/setup/config", body).then(function (r) {
    if (r.status !== 200) { showMsg((r.json && r.json.error) || "保存できませんでした。", true); return; }
    S = r.json; if (msg) showMsg(msg); showAdmin();
  });
}
function renderAdminBlock() {
  var c = $("adm-block"); c.textContent = "";
  c.appendChild(el("h2", null, "禁止パターン"));
  c.appendChild(el("p", "kv", "組み込み: " + (S.builtinBlockLabels || []).join(" / ")));
  function wordRow(word, isRegex) {
    var row = el("div", "row-flex");
    row.appendChild(el("code", null, word));
    var del = el("button", "btn-quiet", "削除"); del.type = "button";
    del.addEventListener("click", function () {
      var body = {};
      if (isRegex) body.extraBlockPatterns = S.extraBlockPatterns.filter(function (x) { return x !== word; });
      else body.extraBlockLiterals = S.extraBlockLiterals.filter(function (x) { return x !== word; });
      postConfigThen(body, "削除しました。");
    });
    row.appendChild(del); return row;
  }
  (S.extraBlockLiterals || []).forEach(function (w) { c.appendChild(wordRow(w, false)); });
  (S.extraBlockPatterns || []).forEach(function (w) { c.appendChild(wordRow(w, true)); });
  var row = el("div", "row-flex"); row.style.marginTop = "10px";
  var input = document.createElement("input"); input.type = "text"; input.placeholder = "追加する語句"; input.style.maxWidth = "280px";
  var rxLab = el("label"); var rx = document.createElement("input"); rx.type = "checkbox"; rxLab.appendChild(rx); rxLab.appendChild(document.createTextNode(" 正規表現として追加"));
  var add = el("button", "btn-sub", "追加する"); add.type = "button";
  add.addEventListener("click", function () {
    var v = input.value.trim(); if (!v) return;
    var body = {};
    if (rx.checked) body.extraBlockPatterns = (S.extraBlockPatterns || []).concat([v]);
    else body.extraBlockLiterals = (S.extraBlockLiterals || []).concat([v]);
    postConfigThen(body, "追加しました。");
  });
  row.appendChild(input); row.appendChild(rxLab); row.appendChild(add); c.appendChild(row);
  var trow = el("div", "row-flex"); trow.style.marginTop = "14px";
  var tinput = document.createElement("input"); tinput.type = "text"; tinput.placeholder = "テストする文字列"; tinput.style.maxWidth = "280px";
  var tbtn = el("button", "btn-quiet", "テストする"); tbtn.type = "button";
  var tres = el("span");
  tbtn.addEventListener("click", function () {
    api("/setup/blocktest", { text: tinput.value }).then(function (r) {
      if (!r.json) return;
      tres.textContent = r.json.matched ? "保存時に弾きます（" + r.json.matched + "）" : "保存できます";
    });
  });
  trow.appendChild(tinput); trow.appendChild(tbtn); trow.appendChild(tres); c.appendChild(trow);
}
function renderAdminRules() {
  var c = $("adm-rules"); c.textContent = "";
  c.appendChild(el("h2", null, "運用ルール"));
  c.appendChild(el("p", "muted", "サーバー固定の注意事項（編集できません）:"));
  c.appendChild(el("pre", "entry", S.mandatoryRules || ""));
  c.appendChild(el("label", "fl", "カスタムルール"));
  var ta = document.createElement("textarea"); ta.rows = 8; ta.value = S.rulesText || ""; ta.placeholder = S.defaultRules || "";
  c.appendChild(ta);
  var row = el("div", "row-flex");
  var save = el("button", "btn-primary", "保存する"); save.type = "button";
  save.addEventListener("click", function () { postConfigThen({ rulesText: ta.value }, "運用ルールを保存しました。"); });
  var reset = el("button", "btn-quiet", "標準に戻す"); reset.type = "button";
  reset.addEventListener("click", function () { postConfigThen({ rulesText: null }, "標準のルールに戻しました。"); });
  row.appendChild(save); row.appendChild(reset); c.appendChild(row);
}
function renderAdminMisc() {
  var c = $("adm-misc"); c.textContent = "";
  c.appendChild(el("h2", null, "詳細設定とエクスポート"));
  function numField(label, val) {
    var f = el("div", "field"); f.appendChild(el("label", "fl", label));
    var i = document.createElement("input"); i.type = "number"; i.value = String(val); i.style.maxWidth = "220px";
    f.appendChild(i); c.appendChild(f); return i;
  }
  var th = numField("アーカイブするサイズ上限（バイト）", S.archive.thresholdBytes);
  var mx = numField("アーカイブする件数上限", S.archive.maxEntries);
  var kp = numField("アーカイブ時に残す直近の件数", S.archive.keepEntries);
  var mc = numField("1件の文字数上限", S.maxEntryChars);
  var save = el("button", "btn-primary", "保存する"); save.type = "button";
  save.addEventListener("click", function () {
    postConfigThen({ archive: { thresholdBytes: Number(th.value), maxEntries: Number(mx.value), keepEntries: Number(kp.value) }, maxEntryChars: Number(mc.value) }, "保存しました。");
  });
  c.appendChild(save);
  var row = el("div", "row-flex"); row.style.marginTop = "16px";
  var exp = el("button", "btn-sub", "記録を一括エクスポート"); exp.type = "button";
  exp.addEventListener("click", function () {
    fetch("/setup/export").then(function (r) { return r.blob(); }).then(function (blob) {
      var a = document.createElement("a"); a.href = URL.createObjectURL(blob); a.download = "ctxbase-export.json"; a.click();
      setTimeout(function () { URL.revokeObjectURL(a.href); }, 5000);
    });
  });
  row.appendChild(exp);
  var wiz = el("button", "btn-quiet", "セットアップウィザードをもう一度表示"); wiz.type = "button";
  wiz.addEventListener("click", function () { renderStep1(); showWizard(1); });
  row.appendChild(wiz);
  c.appendChild(row);
}

/* ---------- init ---------- */
loadStatus().then(function () {
  renderBoot();
  if (S) { initSections(); if (!S.onboardingCompleted) renderStep1(); }
});
</script>
</body>
</html>`;
}
