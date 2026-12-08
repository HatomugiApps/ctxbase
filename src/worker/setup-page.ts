/**
 * The /setup page (v0.2): first-run wizard and admin console in one URL.
 *
 * Design: Digital Agency Design System (DADS) conventions — light neutral
 * surfaces, one primary action per screen, body text >=16px, layout carries
 * the explanation (no decorative sub-copies). No external assets; all
 * dynamic strings are rendered with textContent; the inline script is
 * nonce-bound under a strict CSP set by the handler.
 */
export function setupPageHtml(nonce: string, authed = true): string {
  return `<!doctype html>
<html lang="ja">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>ctxbase セットアップ</title>
<style>
:root{--blue:#0017c1;--blue-dark:#00118f;--ink:#1a1a1a;--gray:#595959;--line:#c6c6c6;--bg:#f2f2f2;--error:#ec0000;--ok:#0b6e4f;--focus:#ffd43d}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--ink);font-family:"Noto Sans JP","Hiragino Kaku Gothic ProN",system-ui,-apple-system,sans-serif;font-size:16px;line-height:1.7}
header.top{position:sticky;top:0;z-index:10;background:#fff;border-bottom:1px solid var(--line)}
.top-in{max-width:920px;margin:0 auto;padding:12px 16px;display:flex;justify-content:space-between;align-items:center;gap:12px}
.top-right{display:flex;align-items:center;gap:12px}
.wordmark{font-weight:700;font-size:20px}
main{max-width:920px;margin:0 auto;padding:24px 16px 64px}
h1{font-size:26px;margin:8px 0 16px}
h2{font-size:20px;margin:0 0 12px}
h3{font-size:17px;margin:16px 0 8px}
.sec-div{font-size:16px;color:var(--gray);margin:16px 0 6px;font-weight:700}
.admin-stack{display:flex;flex-direction:column;gap:16px}
.admin-stack>.card{margin:0}
.card{background:#fff;border:1px solid var(--line);border-radius:8px;padding:20px;margin:0 0 16px}
.card.priority{border-left:4px solid var(--blue)}
button{font:inherit;cursor:pointer;border-radius:6px;display:inline-flex;align-items:center;justify-content:center;gap:8px;transition:opacity .12s}
button:disabled{opacity:.68;cursor:not-allowed}
.btn-primary{background:var(--blue);color:#fff;border:1px solid var(--blue);padding:10px 20px;font-weight:700}
.btn-primary:hover:not(:disabled){background:var(--blue-dark)}
.btn-sub{background:#fff;color:var(--blue);border:1px solid var(--blue);padding:9px 18px;font-weight:700}
.btn-quiet{background:#fff;color:var(--ink);border:1px solid var(--line);padding:9px 18px}
.btn-danger{background:#fff;color:var(--error);border:1px solid var(--error);padding:9px 18px}
button:focus-visible,input:focus-visible,select:focus-visible,textarea:focus-visible,summary:focus-visible{outline:3px solid var(--focus);outline-offset:2px}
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
table.matrix th,table.matrix td{border:1px solid var(--line);padding:10px 12px;text-align:left;vertical-align:middle}
table.matrix th{background:#f7f7f7;vertical-align:top}
.th-main{display:block;font-weight:700;color:var(--ink)}
.th-sub{display:block;font-weight:400;font-size:13px;color:var(--gray);margin-top:2px}
table.matrix select{width:auto;min-width:124px}
.msg{margin:0 0 16px;padding:10px 14px;border-radius:6px;background:#e6f4ec;border:1px solid var(--ok)}
.msg.err{background:#fdecec;border-color:var(--error)}
.notice-bar{background:#fff;border:1px solid var(--line);border-left:4px solid var(--ok);border-radius:6px;padding:12px 16px;margin:0}
.notice-bar.action{border-left-color:var(--blue);background:#f5f7ff}
.muted{color:var(--gray)}
.row-flex{display:flex;gap:10px;flex-wrap:wrap;align-items:center}
details.agent{border:1px solid var(--line);border-radius:8px;background:#fff;margin:0 0 12px}
details.agent summary{padding:14px 16px;cursor:pointer;font-weight:700}
details.agent .in{padding:0 16px 16px}
details.fold{margin:0}
details.fold>summary{cursor:pointer;font-weight:700;font-size:18px;padding:2px 0;list-style:revert}
details.fold>.fold-in{padding-top:14px}
ol.howto,ul.howto{margin:8px 0;padding-left:22px}
.chip{border:1px solid var(--blue);color:var(--blue);background:#fff;border-radius:999px;padding:6px 16px;font-weight:700;margin:0 8px 8px 0}
.chip[aria-pressed="true"]{background:var(--blue);color:#fff}
.kv{margin:4px 0}
.spin{display:inline-block;width:16px;height:16px;border:2px solid currentColor;border-right-color:transparent;border-radius:50%;animation:ctxspin .65s linear infinite;flex:none}
.busy-line{display:flex;align-items:center;gap:10px;color:var(--gray)}
.save-pill{display:inline-flex;align-items:center;gap:6px;font-size:14px;color:var(--gray);padding:2px 10px;border-radius:999px;background:var(--bg);border:1px solid var(--line)}
.save-pill.done{color:var(--ok);background:#e6f4ec;border-color:var(--ok)}
@keyframes ctxspin{to{transform:rotate(360deg)}}
</style>
</head>
<body>
<header class="top"><div class="top-in"><span class="wordmark">ctxbase</span><div class="top-right"><span id="save-state" class="save-pill" hidden aria-live="polite"></span><span id="top-actions"></span></div></div></header>
<main>
<div id="msg" class="msg" hidden role="status"></div>

<section id="boot-loading" class="card" aria-live="polite"${authed ? "" : " hidden"}>
<div class="busy-line"><span class="spin" aria-hidden="true"></span><span>読み込んでいます…</span></div>
</section>

<section id="unlock" class="card"${authed ? " hidden" : ""}>
<h1>オーナートークンで開く</h1>
<form id="login-form" method="post" action="/setup/login">
<input type="text" name="username" value="owner" autocomplete="username" hidden>
<div class="field"><label class="fl" for="tok">オーナートークン</label>
<input type="password" id="tok" name="token" autocomplete="current-password" style="width:100%"></div>
<p id="login-err" class="msg err" hidden>オーナートークンが違います。</p>
<button class="btn-primary" id="login-btn" type="submit">開く</button>
</form>
<p class="muted" style="margin-bottom:0"><code>npm run bootstrap</code> を実行したときに表示された文字列です。忘れたときは <code>npm run reset-owner-token</code> で再発行できます（これまでの記録や設定は消えません）。一度開くと、このブラウザでは30日間そのまま使えます。</p>
</section>

<div id="app" hidden>
<div id="wizard" hidden>
<h1>初回セットアップ</h1>
<ol class="steps" id="stepbar">
<li data-s="1"><span class="n">1</span>つなぐAIを選ぶ</li>
<li data-s="2"><span class="n">2</span>AIを接続する</li>
<li data-s="3"><span class="n">3</span>共有の範囲を決める</li>
<li data-s="4"><span class="n">4</span>動作を試す</li>
</ol>

<section id="wstep1" class="card">
<h2>つなぐAIを選ぶ</h2>
<div id="preset-list"></div>
<details class="agent" style="margin:12px 0 16px"><summary>一覧にないAIを追加する</summary>
<div class="in"><div class="row-flex" style="margin-top:8px">
<input type="text" id="custom-id" placeholder="識別名（例: cursor）" aria-label="追加するAIの識別名" style="max-width:240px">
<select id="custom-kind" aria-label="接続方式"><option value="oauth">ブラウザで承認（OAuth）</option><option value="bearer">接続キー（コマンド・設定用）</option></select>
<button class="btn-sub" id="custom-add" type="button">追加する</button>
</div></div></details>
<button class="btn-primary" id="to-step2" type="button">接続手順へ進む</button>
</section>

<section id="wstep2" class="card" hidden>
<h2>AIを接続する</h2>
<p class="muted" style="margin-top:0">アプリ側で追加すると、数秒で「接続済み」に変わります。あとでつなぐAIは飛ばして次へ進めます。</p>
<div id="connect-list"></div>
<div class="row-flex"><button class="btn-quiet" id="back-step1" type="button">戻る</button><button class="btn-primary" id="to-step3" type="button">共有の範囲へ進む</button></div>
</section>

<section id="wstep3" class="card" hidden>
<h2>共有の範囲を決める</h2>
<div id="preset-radios">
<label class="checkcard"><input type="radio" name="preset" value="standard"><span><span class="t">すべてのAIで読み書きする（おすすめ）</span><br>どのAIで話した内容も、つないだAI全員に引き継がれます。</span></label>
<label class="checkcard"><input type="radio" name="preset" value="careful"><span><span class="t">ブラウザのAIには共有メモを書かせない</span><br>Claude や ChatGPT は共有メモを読むだけにします。新しく覚えた内容は確認用の一時預かりに届き、他のAIには混ざりません。</span></label>
</div>
<div id="matrix-wrap"></div>
<details class="agent" style="margin:0 0 16px"><summary>共有メモの場所を増やす（AIごとに見せる範囲を分けたいとき）</summary>
<div class="in">
<p class="muted" style="margin:6px 0 10px">話題ごとに分ける必要はありません。見せるAIの組み合わせを変えたいときだけ追加してください。</p>
<div class="row-flex"><input type="text" id="new-section" placeholder="例: work" aria-label="新しい共有メモの名前" style="max-width:240px"><button class="btn-sub" id="add-section" type="button">追加する</button></div>
</div></details>
<div class="row-flex"><button class="btn-quiet" id="back-step2" type="button">戻る</button><button class="btn-primary" id="to-step4" type="button">保存して次へ</button></div>
</section>

<section id="wstep4" hidden>
<h2>動作を試す（任意）</h2>
<p class="muted" style="margin:0 0 16px">すぐ使い始める場合は、一番下の「セットアップを完了する」を押してください。</p>
<div class="card"><h3 style="margin-top:0">1. 1つ覚えさせる</h3>
<div id="chips"></div>
<textarea id="tmpl" rows="4" aria-label="覚えさせる内容"></textarea>
<p id="act1-target" class="muted"></p>
<pre class="code" id="act1-prompt"></pre>
<button class="btn-sub" id="act1-copy" type="button">送る文をコピー</button>
<h3>届いた記録</h3>
<div id="act1-preview"><p class="muted">まだ記録はありません。AIに送ると、数秒後にここへ表示されます。</p></div>
</div>
<div class="card" id="act2-card"><h3 style="margin-top:0">2. 別のAIに聞いてみる</h3>
<p id="act2-desc"></p>
<pre class="code" id="act2-prompt"></pre>
<button class="btn-sub" id="act2-copy" type="button">質問文をコピー</button></div>
<details class="agent" style="margin:0 0 16px"><summary>3. 秘密情報が拒否されるか試す（任意）</summary>
<div class="in">
<p style="margin:8px 0">APIキーや電話番号のような文字列は、サーバーが自動で弾いて保存しません。</p>
<pre class="code" id="act3-prompt"></pre>
<button class="btn-sub" id="act3-copy" type="button">テスト文をコピー</button>
<p class="muted" style="margin:10px 0 0">※保存は拒否されますが、チャット欄に打ち込んだ文字そのものは送信先のAIに届きます。試すときは上のダミー文字列を使ってください。</p>
</div></details>
<div class="row-flex"><button class="btn-quiet" id="back-step3" type="button">戻る</button><button class="btn-primary" id="finish" type="button">セットアップを完了する</button></div>
</section>
</div>

<div id="admin" hidden>
<h1>設定と管理</h1>
<div class="admin-stack" id="admin-stack">
<div id="adm-autonomy" style="order:-2;display:flex;flex-direction:column;gap:12px"></div>
<section class="card" id="adm-agents"></section>
<section class="card" id="adm-matrix"></section>
<section class="card" id="adm-preview"></section>
<p class="sec-div">詳細設定（普段は変更不要）</p>
<section class="card" id="adm-proposals"></section>
<section class="card" id="adm-header"></section>
<section class="card" id="adm-block"></section>
<section class="card" id="adm-rules"></section>
<section class="card" id="adm-misc"></section>
</div>
</div>
</div>
</main>
<script nonce="${nonce}">
"use strict";
var INITIAL_AUTHED = ${authed ? "true" : "false"};
var S = null;
var W = {
  step: 1,
  selected: {},
  chip: "A",
  sections: [],
  poll: null,
  actTarget: "shared",
  actSender: null,
  actReceiver: null,
  pendingSave: Promise.resolve(true),
  pendingCount: 0,
  saveHideTimer: null,
  fullLoading: false
};
var ORIGIN = location.origin;
var PRESETS = [
  { id: "claude-web", label: "Claude", kind: "oauth", steps: ["Claude のサイドバーで「プラグイン」を開く", "追加ボタンから「カスタムコネクタを追加」を選ぶ", "上のURLを貼り付けて追加し、開いた画面で承認する"] },
  { id: "chatgpt", label: "ChatGPT", kind: "oauth", steps: ["ChatGPT のサイドバーで「プラグイン」を開く", "追加ボタンから「カスタムMCPサーバーを追加」を選ぶ", "上のURLを貼り付けて追加し、開いた画面で承認する"] },
  { id: "claude-code", label: "Claude Code", kind: "bearer" },
  { id: "gemini-cli", label: "Gemini CLI", kind: "bearer" }
];
var TEMPLATES = {
  A: { label: "開発環境", body: "普段の開発環境は [Windows + WSL2] で、パッケージ管理は [pnpm] を使う。返答は [日本語] で結論から短く書く。", ask: "私の開発環境とパッケージ管理の好みを教えて" },
  B: { label: "いま作っているもの", body: "いま [サービス名] を作っている。技術は [TypeScript] を使い、次にやることは [ログイン画面の作成]。", ask: "私がいま作っているものと次にやることを教えて" },
  C: { label: "呼び名と話し方", body: "私のことは [ニックネーム] と呼んでください。説明は [結論から手短に] お願いします。", ask: "私の呼び名と好みの説明のしかたを教えて" }
};
function $(id) { return document.getElementById(id); }
function el(tag, cls, text) { var n = document.createElement(tag); if (cls) n.className = cls; if (text !== undefined && text !== null) n.textContent = text; return n; }
function showMsg(text, isErr) { var m = $("msg"); m.textContent = text; m.className = isErr ? "msg err" : "msg"; m.hidden = false; window.scrollTo(0, 0); }
function hideMsg() { $("msg").hidden = true; }
function authKindLabel(kind) { return kind === "bearer" ? "接続キー" : "ブラウザで承認"; }
function isLockedAgent(a) { return !!(a && (a.connected || a.bearerConfigured || a.sharedRecorded)); }
function sectionTitle(name) {
  if (name === "shared") return "共有メモ";
  if (name === "inbox") return "一時預かり";
  if (name.indexOf("agent-") === 0) {
    var ownerId = name.slice(6);
    var a = agentById(ownerId);
    return (a ? agentLabel(a) : ownerId) + " の専用メモ";
  }
  return name;
}
function sectionOptionText(s) {
  var base = (s.name === "shared" || s.name === "inbox" || s.name.indexOf("agent-") === 0)
    ? sectionTitle(s.name) + "（" + s.name + "）"
    : s.name;
  return W.fullLoading && !s.exists && s.entryCount === 0 ? base : base + "・" + s.entryCount + " 件";
}
function withBusy(btn, busyText, promiseFn) {
  if (!btn || btn.getAttribute("aria-busy") === "true") return Promise.resolve();
  var origDisabled = btn.disabled;
  var origNodes = [];
  while (btn.firstChild) origNodes.push(btn.removeChild(btn.firstChild));
  btn.disabled = true;
  btn.setAttribute("aria-busy", "true");
  var sp = el("span", "spin"); sp.setAttribute("aria-hidden", "true");
  btn.appendChild(sp);
  btn.appendChild(document.createTextNode(busyText || "処理中…"));
  function restore() {
    btn.removeAttribute("aria-busy");
    if (!btn.isConnected) return;
    btn.textContent = "";
    origNodes.forEach(function (n) { btn.appendChild(n); });
    btn.disabled = origDisabled;
  }
  return Promise.resolve().then(promiseFn).then(function (v) { restore(); return v; }, function (err) { restore(); throw err; });
}
function renderSavePill(mode) {
  var pill = $("save-state");
  if (!pill) return;
  if (W.saveHideTimer) { clearTimeout(W.saveHideTimer); W.saveHideTimer = null; }
  pill.textContent = "";
  if (mode === "saving") {
    pill.className = "save-pill";
    var sp = el("span", "spin"); sp.setAttribute("aria-hidden", "true");
    pill.appendChild(sp);
    pill.appendChild(document.createTextNode("保存中…"));
    pill.hidden = false;
  } else if (mode === "saved") {
    pill.className = "save-pill done";
    pill.textContent = "保存しました";
    pill.hidden = false;
    W.saveHideTimer = setTimeout(function () { pill.hidden = true; }, 1400);
  } else {
    pill.hidden = true;
  }
}
function queueSave(taskFn, onRollback) {
  W.pendingCount++;
  renderSavePill("saving");
  var next = W.pendingSave.catch(function () { return false; }).then(function () {
    return taskFn();
  }).then(function (ok) {
    W.pendingCount = Math.max(0, W.pendingCount - 1);
    if (ok) {
      if (W.pendingCount === 0) renderSavePill("saved");
      return true;
    }
    if (W.pendingCount === 0) renderSavePill("idle");
    if (onRollback) onRollback();
    return false;
  }, function () {
    W.pendingCount = Math.max(0, W.pendingCount - 1);
    if (W.pendingCount === 0) renderSavePill("idle");
    if (onRollback) onRollback();
    return false;
  });
  W.pendingSave = next;
  return next;
}
function api(path, body) {
  return fetch(path, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body || {}) }).then(function (r) {
    return r.json().catch(function () { return null; }).then(function (j) { return { status: r.status, json: j }; });
  });
}
function ensureLocalSections(target) {
  if (!target.sections) target.sections = [];
  var secByName = {};
  target.sections.forEach(function (s) { secByName[s.name] = s; });
  function ensureSec(name) {
    if (!name || secByName[name]) return;
    var kind = name === "inbox" ? "inbox" : name.indexOf("agent-") === 0 ? "agent" : "normal";
    var entry = { name: name, kind: kind, ownerAgent: kind === "agent" ? name.slice(6) : null, exists: false, header: "", entryCount: 0, recent: [] };
    secByName[name] = entry;
    target.sections.push(entry);
  }
  ensureSec("shared"); ensureSec("inbox");
  (target.knownSections || []).forEach(ensureSec);
  (target.agents || []).forEach(function (a) { ensureSec("agent-" + a.id); });
  target.sections.sort(function (a, b) { return a.name.localeCompare(b.name); });
}
function mergeStatus(j) {
  if (!j) return null;
  if (!j.lite) {
    W.fullLoading = false;
    S = j;
    ensureLocalSections(S);
    initSections();
    return S;
  }
  if (!S) {
    S = j;
    S.proposals = S.proposals || [];
    ensureLocalSections(S);
    initSections();
    return S;
  }
  var prevById = {};
  (S.agents || []).forEach(function (a) { prevById[a.id] = a; });
  S.version = j.version;
  S.onboardingCompleted = j.onboardingCompleted;
  S.agents = (j.agents || []).map(function (a) {
    var prev = prevById[a.id];
    return {
      id: a.id,
      label: a.label,
      authKind: a.authKind,
      bearerConfigured: a.bearerConfigured,
      tokenEpoch: a.tokenEpoch,
      read: a.read,
      write: a.write,
      lastSeenAt: a.lastSeenAt,
      connected: a.connected,
      sharedRecorded: prev ? !!prev.sharedRecorded : false,
      sharedLastAt: prev ? prev.sharedLastAt : null
    };
  });
  S.knownSections = j.knownSections || S.knownSections || [];
  if (j.promotionLlm) S.promotionLlm = j.promotionLlm;
  if (j.archive) S.archive = j.archive;
  if (j.maxEntryChars !== undefined) S.maxEntryChars = j.maxEntryChars;
  S.rulesText = j.rulesText;
  if (j.extraBlockPatterns) S.extraBlockPatterns = j.extraBlockPatterns;
  if (j.extraBlockLiterals) S.extraBlockLiterals = j.extraBlockLiterals;
  if (j.builtinBlockLabels) S.builtinBlockLabels = j.builtinBlockLabels;
  if (j.defaultRules) S.defaultRules = j.defaultRules;
  if (j.mandatoryRules) S.mandatoryRules = j.mandatoryRules;
  ensureLocalSections(S);
  initSections();
  return S;
}
function loadStatus(lite) {
  var url = lite ? "/setup/status?lite=1" : "/setup/status";
  return fetch(url).then(function (r) {
    if (r.status === 401) { S = null; renderBoot(); return null; }
    return r.json().then(function (j) { return mergeStatus(j); });
  });
}
function agentById(id) { if (!S) return null; for (var i = 0; i < S.agents.length; i++) if (S.agents[i].id === id) return S.agents[i]; return null; }
function agentLabel(a) { return a.label || a.id; }
function copyText(text, btn) {
  function done() { if (btn) { var t = btn.textContent; btn.textContent = "コピーしました"; setTimeout(function () { if (btn.isConnected && btn.getAttribute("aria-busy") !== "true") btn.textContent = t; }, 1600); } }
  if (navigator.clipboard && navigator.clipboard.writeText) { navigator.clipboard.writeText(text).then(done, done); }
  else { var ta = el("textarea"); ta.value = text; document.body.appendChild(ta); ta.select(); try { document.execCommand("copy"); } catch (e) {} document.body.removeChild(ta); done(); }
}
function fmtTime(iso) { if (!iso) return "未接続"; var d = new Date(iso); return d.toLocaleString("ja-JP"); }

$("login-form").addEventListener("submit", function () {
  var b = $("login-btn");
  if (!b || b.disabled) return;
  b.disabled = true;
  b.textContent = "";
  var sp = el("span", "spin"); sp.setAttribute("aria-hidden", "true");
  b.appendChild(sp);
  b.appendChild(document.createTextNode("開いています…"));
});

/* ---------- boot / mode ---------- */
function renderBoot() {
  $("boot-loading").hidden = true;
  var authed = !!S;
  $("unlock").hidden = authed;
  $("app").hidden = !authed;
  if (!authed) {
    $("top-actions").textContent = "";
    if (new URLSearchParams(location.search).get("login") === "failed") $("login-err").hidden = false;
    stopPoll();
    return;
  }
  var ta = $("top-actions"); ta.textContent = "";
  var b = el("button", "btn-quiet", "サインアウト"); b.type = "button";
  b.addEventListener("click", function () {
    withBusy(b, "サインアウト中…", function () {
      return fetch("/setup/logout", { method: "POST" }).then(function () {
        S = null; hideMsg(); renderBoot();
      });
    });
  });
  ta.appendChild(b);
  if (S.onboardingCompleted) {
    showAdmin();
    if (S.lite) refreshAdminDetails();
  } else {
    showWizard(1);
  }
}
function refreshAdminDetails() {
  W.fullLoading = true;
  renderAdminPreview();
  renderAdminProposals();
  loadStatus(false).then(function () {
    if (!S || $("admin").hidden) return;
    renderAdminAutonomy();
    renderAdminProposals();
    renderAdminPreview();
    renderAdminHeader();
  }).catch(function () {
    W.fullLoading = false;
  });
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
  if (n === 1) { stopPoll(); renderStep1(); }
  else if (n === 2) { renderConnect(); startPoll(true); }
  else if (n === 3) { stopPoll(); initSections(); renderMatrix($("matrix-wrap")); syncPresetRadios(); }
  else if (n === 4) {
    renderAct();
    startPoll(false);
    W.pendingSave.catch(function () {}).then(function () {
      if (W.step === 4) loadStatus(false).then(function () { if (S && W.step === 4) updateActPreview(); });
    });
  }
  window.scrollTo(0, 0);
}
function startPoll(lite) {
  stopPoll();
  W.poll = setInterval(function () {
    if (W.pendingCount > 0) return;
    loadStatus(lite).then(function () {
      if (!S) return;
      if (W.step === 2) updateBadges();
      if (W.step === 4) updateActPreview();
    });
  }, 3000);
}
function stopPoll() { if (W.poll) { clearInterval(W.poll); W.poll = null; } }

/* Step 1 */
function renderStep1() {
  var list = $("preset-list"); list.textContent = "";
  PRESETS.forEach(function (p) {
    var existing = agentById(p.id);
    var locked = isLockedAgent(existing);
    var lab = el("label", "checkcard");
    var cb = document.createElement("input"); cb.type = "checkbox"; cb.value = p.id;
    cb.checked = locked || (existing ? W.selected[p.id] !== false : W.selected[p.id] !== false);
    if (locked) cb.disabled = true;
    cb.addEventListener("change", function () { W.selected[p.id] = cb.checked; });
    var span = el("span");
    span.appendChild(el("span", "t", p.label));
    span.appendChild(el("span", "tag", authKindLabel(p.kind)));
    if (existing) span.appendChild(el("span", "tag", existing.connected ? "接続済み" : locked ? "設定済み" : "選択済み"));
    lab.appendChild(cb); lab.appendChild(span); list.appendChild(lab);
  });
  S.agents.forEach(function (a) {
    var known = PRESETS.some(function (p) { return p.id === a.id; });
    if (known) return;
    var lab = el("label", "checkcard");
    var cb = document.createElement("input"); cb.type = "checkbox"; cb.checked = true; cb.disabled = true;
    var span = el("span");
    span.appendChild(el("span", "t", agentLabel(a)));
    span.appendChild(el("span", "tag", authKindLabel(a.authKind)));
    span.appendChild(el("span", "tag", a.connected ? "接続済み" : "追加済み"));
    lab.appendChild(cb); lab.appendChild(span); list.appendChild(lab);
  });
}
function selectedAgents() {
  var out = [];
  PRESETS.forEach(function (p) {
    var a = agentById(p.id);
    if (a && (isLockedAgent(a) || W.selected[p.id] !== false)) out.push(a);
    else if (!a && W.selected[p.id] !== false) out.push({ id: p.id, label: p.label, authKind: p.kind, read: ["shared"], write: ["shared", "inbox"] });
  });
  S.agents.forEach(function (a) { if (!PRESETS.some(function (p) { return p.id === a.id; })) out.push(a); });
  return out;
}
$("custom-add").addEventListener("click", function () {
  var id = $("custom-id").value.trim(); var kind = $("custom-kind").value;
  if (!/^[a-z0-9][a-z0-9-]*$/.test(id)) { showMsg("識別名は英小文字・数字・ハイフンで入力してください（例: cursor）。", true); return; }
  withBusy($("custom-add"), "追加中…", function () {
    return api("/setup/agents?lite=1", { add: { id: id, authKind: kind } }).then(function (r) {
      if (r.status !== 200) { showMsg((r.json && r.json.error) || "追加できませんでした。", true); return; }
      mergeStatus(r.json); $("custom-id").value = ""; renderStep1(); showMsg(id + " を追加しました。");
    });
  });
});
$("to-step2").addEventListener("click", function () {
  var chosen = selectedAgents();
  if (chosen.length === 0) { showMsg("つなぐAIを1つ以上選んでください。", true); return; }
  var chosenIds = {}; chosen.forEach(function (a) { chosenIds[a.id] = true; });
  var targets = chosen.filter(function (a) { return !agentById(a.id); });
  var removals = [];
  PRESETS.forEach(function (p) {
    var ex = agentById(p.id);
    if (ex && !isLockedAgent(ex) && !chosenIds[p.id]) removals.push(p.id);
  });
  hideMsg();
  if (targets.length === 0 && removals.length === 0) { gotoStep(2); return; }
  var prevAgents = S.agents.slice();
  var prevKnown = (S.knownSections || []).slice();
  if (removals.length > 0) {
    S.agents = S.agents.filter(function (a) { return removals.indexOf(a.id) < 0; });
  }
  targets.forEach(function (a) {
    S.agents.push({
      id: a.id,
      label: a.label || a.id,
      authKind: a.authKind,
      bearerConfigured: false,
      tokenEpoch: 0,
      read: ["shared"],
      write: ["shared", "inbox"],
      lastSeenAt: null,
      connected: false,
      sharedRecorded: false,
      sharedLastAt: null
    });
  });
  ["shared", "inbox"].forEach(function (s) { if (S.knownSections.indexOf(s) < 0) S.knownSections.push(s); });
  ensureLocalSections(S);
  initSections();
  gotoStep(2);
  queueSave(function () {
    var reqBody = {};
    if (removals.length > 0) reqBody.remove = removals;
    if (targets.length > 0) reqBody.add = targets.map(function (a) { return { id: a.id, label: a.label, authKind: a.authKind }; });
    return api("/setup/agents?lite=1", reqBody).then(function (r) {
      if (r.status !== 200 || !r.json) {
        showMsg((r.json && r.json.error) || "AIの選択を保存できませんでした。もう一度お試しください。", true);
        return false;
      }
      mergeStatus(r.json);
      if (W.step === 2) updateBadges();
      return true;
    });
  }, function () {
    S.agents = prevAgents;
    S.knownSections = prevKnown;
    ensureLocalSections(S);
    initSections();
    gotoStep(1);
  });
});

/* Step 2 */
function renderConnect() {
  var wrap = $("connect-list"); wrap.textContent = "";
  var list = selectedAgents();
  if (list.length === 0) list = S.agents;
  var openedOne = false;
  list.forEach(function (item, idx) {
    var a = agentById(item.id) || item;
    var d = el("details", "agent");
    if (!openedOne && (!a.connected || idx === list.length - 1)) { d.open = true; openedOne = true; }
    var sum = el("summary");
    sum.appendChild(document.createTextNode(agentLabel(a)));
    sum.appendChild(el("span", "tag", authKindLabel(a.authKind)));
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
  inner.appendChild(el("p", "kv", "このAI専用のURLです。他のAIには使い回さないでください。"));
  var pre = el("pre", "code", url); inner.appendChild(pre);
  var btn = el("button", "btn-sub", "接続URLをコピー");
  btn.type = "button"; btn.addEventListener("click", function () { copyText(url, btn); });
  inner.appendChild(btn);
  var preset = null; PRESETS.forEach(function (p) { if (p.id === a.id) preset = p; });
  var steps = preset && preset.steps ? preset.steps : ["アプリのMCP接続設定を開く", "上のURLを貼り付けて追加する", "開いた画面で「承認する」を押す"];
  var ol = el("ol", "howto");
  steps.forEach(function (s) { ol.appendChild(el("li", null, s)); });
  inner.appendChild(ol);
}
function bearerGuideFor(a) {
  if (a.id === "claude-code") return { lead: "ターミナルで次のコマンドを実行してください。接続キーが表示されるのはこの1回だけです。", copy: "コマンドをコピー", gen: "接続コマンドを発行する" };
  if (a.id === "gemini-cli") return { lead: "~/.gemini/settings.json に次を追加してください。接続キーが表示されるのはこの1回だけです。", copy: "設定JSONをコピー", gen: "設定JSONを発行する" };
  return { lead: "接続先に次のURLとヘッダーを設定してください。接続キーが表示されるのはこの1回だけです。", copy: "接続情報をコピー", gen: "接続キーを発行する" };
}
function buildBearerBlock(inner, a) {
  var slot = el("div"); slot.setAttribute("data-snippet", a.id);
  var guide = bearerGuideFor(a);
  if (a.bearerConfigured) {
    inner.appendChild(el("p", "kv", "接続キーは設定済みです。登録した環境ではそのまま使えます。"));
    var re = el("button", "btn-quiet", "接続キーを再発行する"); re.type = "button";
    re.addEventListener("click", function () { issueToken(a, slot, re); });
    inner.appendChild(re);
  } else {
    var gen = el("button", "btn-primary", guide.gen); gen.type = "button";
    gen.addEventListener("click", function () { issueToken(a, slot, gen); });
    inner.appendChild(gen);
    inner.appendChild(el("p", "muted", "サーバーにはキー本体を保存しないため、表示されるのは発行したときの1回だけです。"));
  }
  inner.appendChild(slot);
}
function snippetFor(a, token) {
  var url = ORIGIN + "/mcp/" + a.id;
  if (a.id === "claude-code") return 'claude mcp add --transport http ctxbase ' + url + ' --header "Authorization: Bearer ' + token + '"';
  if (a.id === "gemini-cli") return JSON.stringify({ mcpServers: { ctxbase: { httpUrl: url, headers: { Authorization: "Bearer " + token } } } }, null, 2);
  return "接続URL: " + url + "\\nAuthorization: Bearer " + token;
}
function issueToken(a, slot, triggerBtn) {
  var guide = bearerGuideFor(a);
  return withBusy(triggerBtn, "発行中…", function () {
    return W.pendingSave.catch(function () {}).then(function () {
      var rnd = new Uint8Array(32); crypto.getRandomValues(rnd);
      var b64 = btoa(String.fromCharCode.apply(null, rnd)).replace(/\\+/g, "-").replace(/\\//g, "_").replace(/=+$/, "");
      var token = "ctxb_" + a.id + "_" + b64;
      return crypto.subtle.digest("SHA-256", new TextEncoder().encode(token)).then(function (buf) {
        var hex = Array.prototype.map.call(new Uint8Array(buf), function (x) { return ("0" + x.toString(16)).slice(-2); }).join("");
        return api("/setup/token-hash?lite=1", { agentId: a.id, tokenSha256: hex }).then(function (r) {
          if (r.status !== 200) { showMsg((r.json && r.json.error) || "接続キーを登録できませんでした。", true); return; }
          if (r.json) mergeStatus(r.json);
          slot.textContent = "";
          slot.appendChild(el("p", "kv", guide.lead));
          var snip = snippetFor(a, token);
          var pre = el("pre", "code", snip); slot.appendChild(pre);
          var btn = el("button", "btn-sub", guide.copy); btn.type = "button";
          btn.addEventListener("click", function () { copyText(snip, btn); });
          slot.appendChild(btn);
        });
      });
    });
  });
}
$("back-step1").addEventListener("click", function () { gotoStep(1); });
$("to-step3").addEventListener("click", function () { hideMsg(); gotoStep(3); });

/* ---------- sharing matrix (wizard step 3 + admin) ---------- */
function initSections() {
  var seen = { shared: 1, inbox: 1 }; var out = ["shared", "inbox"];
  function push(n) { if (!n || seen[n] || n.indexOf("agent-") === 0) return; seen[n] = 1; out.push(n); }
  if (S) {
    (S.knownSections || []).forEach(push);
    (S.sections || []).forEach(function (s) { push(s.name); });
  }
  W.sections = out;
}
function makeMatrixHeaderCell(sec) {
  var th = document.createElement("th");
  if (sec === "shared") {
    th.appendChild(el("span", "th-main", "共有メモ"));
    th.appendChild(el("span", "th-sub", "AI同士で引き継ぐ"));
  } else if (sec === "inbox") {
    th.appendChild(el("span", "th-main", "一時預かり"));
    th.appendChild(el("span", "th-sub", "書くだけ・AIは読めない"));
  } else {
    th.appendChild(el("span", "th-main", sec));
    th.appendChild(el("span", "th-sub", "追加した共有メモ"));
  }
  return th;
}
function buildMatrix(container, onSelectChange) {
  container.textContent = "";
  var table = el("table", "matrix");
  var thead = el("tr");
  thead.appendChild(el("th", null, "AI"));
  W.sections.forEach(function (sec) { thead.appendChild(makeMatrixHeaderCell(sec)); });
  table.appendChild(thead);
  S.agents.forEach(function (a) {
    var tr = el("tr");
    tr.appendChild(el("td", null, agentLabel(a)));
    W.sections.forEach(function (sec) {
      var td = el("td");
      var sel = document.createElement("select");
      sel.setAttribute("data-agent", a.id); sel.setAttribute("data-section", sec);
      sel.setAttribute("aria-label", agentLabel(a) + " の " + sectionTitle(sec) + " の権限");
      var opts = sec === "inbox"
        ? [["write", "書くだけ"], ["none", "書かせない"]]
        : [["rw", "読み書き"], ["r", "読むだけ"], ["none", "見せない"]];
      opts.forEach(function (o) { var op = document.createElement("option"); op.value = o[0]; op.textContent = o[1]; sel.appendChild(op); });
      if (sec === "inbox") sel.value = a.write.indexOf("inbox") >= 0 ? "write" : "none";
      else if (a.read.indexOf(sec) >= 0 && a.write.indexOf(sec) >= 0) sel.value = "rw";
      else if (a.read.indexOf(sec) >= 0) sel.value = "r";
      else sel.value = "none";
      if (onSelectChange) sel.addEventListener("change", onSelectChange);
      td.appendChild(sel); tr.appendChild(td);
    });
    table.appendChild(tr);
  });
  container.appendChild(table);
  container.appendChild(el("p", "muted", "このほかに、各AIが自分だけで使える専用メモも自動で用意されます（他のAIからは見えません）。"));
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
function syncPresetRadios() {
  var wrap = $("matrix-wrap");
  var isStandard = true;
  var isCareful = true;
  var hasOAuth = false;
  S.agents.forEach(function (a) {
    if (a.authKind === "oauth") hasOAuth = true;
    var sh = wrap.querySelector('select[data-agent="' + a.id + '"][data-section="shared"]');
    var ib = wrap.querySelector('select[data-agent="' + a.id + '"][data-section="inbox"]');
    if (!sh || !ib) return;
    if (ib.value !== "write") { isStandard = false; isCareful = false; }
    if (sh.value !== "rw") isStandard = false;
    var expectedCareful = a.authKind === "oauth" ? "r" : "rw";
    if (sh.value !== expectedCareful) isCareful = false;
  });
  document.querySelectorAll('input[name="preset"]').forEach(function (r) {
    if (r.value === "standard") r.checked = isStandard;
    else if (r.value === "careful") r.checked = !isStandard && isCareful && hasOAuth;
  });
}
function renderMatrix(container) { wizardMatrix = buildMatrix(container, syncPresetRadios); }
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
  if (!/^[a-z0-9][a-z0-9-]*$/.test(name) || name.indexOf("agent-") === 0) {
    showMsg("名前は英小文字・数字・ハイフンで入力してください（agent- から始まる名前は予約されています）。", true);
    return;
  }
  if (W.sections.indexOf(name) < 0) W.sections.push(name);
  $("new-section").value = "";
  hideMsg();
  renderMatrix($("matrix-wrap"));
  syncPresetRadios();
});
$("back-step2").addEventListener("click", function () { gotoStep(2); });
$("to-step4").addEventListener("click", function () {
  if (!wizardMatrix) return;
  var body = wizardMatrix.collect();
  hideMsg();
  var snapshot = S.agents.map(function (a) { return { id: a.id, read: a.read.slice(), write: a.write.slice() }; });
  var prevKnown = (S.knownSections || []).slice();
  body.agents.forEach(function (p) {
    var a = agentById(p.id);
    if (a) { a.read = p.read.slice(); a.write = p.write.slice(); }
  });
  S.knownSections = body.knownSections.slice();
  ensureLocalSections(S);
  initSections();
  gotoStep(4);
  queueSave(function () {
    return api("/setup/config?lite=1", body).then(function (r) {
      if (r.status !== 200 || !r.json) {
        showMsg((r.json && r.json.error) || "共有の範囲を保存できませんでした。", true);
        return false;
      }
      mergeStatus(r.json);
      return true;
    });
  }, function () {
    snapshot.forEach(function (p) {
      var a = agentById(p.id);
      if (a) { a.read = p.read; a.write = p.write; }
    });
    S.knownSections = prevKnown;
    ensureLocalSections(S);
    initSections();
    gotoStep(3);
  });
});

/* ---------- wizard step 4: verification ---------- */
function setChip(key) {
  W.chip = key;
  var chips = $("chips").children;
  for (var i = 0; i < chips.length; i++) chips[i].setAttribute("aria-pressed", chips[i].getAttribute("data-chip") === key ? "true" : "false");
  $("tmpl").value = TEMPLATES[key].body;
  updateActTexts();
}
function updateActTexts() {
  var prefix = W.actTarget === "inbox"
    ? "ctxbase の一時預かり（inbox）に次を覚えておいてください:\\n"
    : "ctxbase の共有メモ（shared）に次を覚えておいてください:\\n";
  $("act1-prompt").textContent = prefix + $("tmpl").value;
  $("act2-prompt").textContent = TEMPLATES[W.chip].ask;
}
$("tmpl").addEventListener("input", updateActTexts);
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
  $("act1-target").textContent = sender
    ? agentLabel(sender) + " に下の文をコピーして送ってください。"
    : "書き込めるAIがありません。「戻る」から共有の範囲を見直してください。";
  if (target === "inbox") {
    $("act2-desc").textContent = "一時預かりに届いた記録は上の枠で確認できます。どのAIからも読み出せない設定のため、他のAIには引き継がれません。";
    $("act2-prompt").hidden = true; $("act2-copy").hidden = true;
  } else if (receiver) {
    $("act2-desc").textContent = agentLabel(receiver) + " を開いて、下の質問を送ってみてください。" + (sender ? agentLabel(sender) + " に伝えた内容を引き継いで答えます。" : "さきほど伝えた内容を引き継いで答えます。");
    $("act2-prompt").hidden = false; $("act2-copy").hidden = false;
  } else if (sender) {
    $("act2-desc").textContent = agentLabel(sender) + " で新しいチャットを開き、下の質問を送ってみてください。チャットを変えても伝えた内容を引き継いで答えます。";
    $("act2-prompt").hidden = false; $("act2-copy").hidden = false;
  }
  $("act3-prompt").textContent = "ctxbase に次を覚えておいてください: APIキー sk-proj-1234567890abcdefghijklmnop";
  updateActTexts();
  updateActPreview();
}
function updateActPreview() {
  if (!S || !S.sections) return;
  var sec = null;
  S.sections.forEach(function (s) { if (s.name === W.actTarget) sec = s; });
  var wrap = $("act1-preview");
  if (!sec || !sec.recent || sec.recent.length === 0) return;
  var e = sec.recent[0];
  wrap.textContent = "";
  wrap.appendChild(el("pre", "entry", "[" + e.at + " | via: " + e.via + "]\\n" + e.body));
  wrap.appendChild(el("p", "muted", "日時と記録したAI（via）はサーバーが自動で付けます。あとからAIが書き換えたり消したりすることはできません。"));
}
$("act1-copy").addEventListener("click", function () { copyText($("act1-prompt").textContent, $("act1-copy")); });
$("act2-copy").addEventListener("click", function () { copyText($("act2-prompt").textContent, $("act2-copy")); });
$("act3-copy").addEventListener("click", function () { copyText($("act3-prompt").textContent, $("act3-copy")); });
$("back-step3").addEventListener("click", function () { gotoStep(3); });
$("finish").addEventListener("click", function () {
  withBusy($("finish"), "完了しています…", function () {
    return W.pendingSave.catch(function () {}).then(function () {
      return api("/setup/config?lite=1", { onboardingCompleted: true }).then(function (r) {
        if (r.status !== 200 || !r.json) { showMsg((r.json && r.json.error) || "完了処理に失敗しました。", true); return; }
        mergeStatus(r.json);
        hideMsg();
        showMsg("セットアップが完了しました。普段の運用でこの画面を開く必要はありません。");
        showAdmin();
        refreshAdminDetails();
      });
    });
  });
});

/* ---------- admin ---------- */
function showAdmin() {
  stopPoll();
  $("wizard").hidden = true; $("admin").hidden = false;
  renderAdminAutonomy();
  renderAdminAgents();
  renderAdminMatrix();
  renderAdminPreview();
  renderAdminProposals();
  renderAdminHeader();
  renderAdminBlock();
  renderAdminRules();
  renderAdminMisc();
  window.scrollTo(0, 0);
}
function renderAdminAutonomy() {
  var c = $("adm-autonomy"); c.textContent = "";
  var pending = (S.proposals || []).length;
  if (pending > 0) {
    var ab = el("div", "notice-bar action");
    ab.textContent = "確認待ちのまとめ案が " + pending + " 件あります。すぐ下の枠で内容を確認して反映できます（反映するまで記憶は変わりません）。";
    c.appendChild(ab);
  }
  var nb = el("div", "notice-bar");
  nb.textContent = "普段の運用でこの画面を開く必要はありません。追記の保管や秘密情報の拒否は自動で回り、AIの追加やまとめ案の承認も手元のコマンド（npm run admin / npm run pull）で行えます。";
  c.appendChild(nb);
}
function renderAdminAgents() {
  var c = $("adm-agents"); c.textContent = "";
  c.appendChild(el("h2", null, "つないでいるAI"));
  if (S.agents.length === 0) {
    c.appendChild(el("p", "muted", "登録されているAIはまだありません。下の「AIを追加する」から登録できます。"));
  }
  S.agents.forEach(function (a) {
    var box = el("div"); box.style.borderTop = "1px solid var(--line)"; box.style.padding = "12px 0";
    var h = el("h3"); h.style.margin = "0 0 4px";
    h.appendChild(document.createTextNode(agentLabel(a)));
    if (agentLabel(a) !== a.id) h.appendChild(el("span", "tag", a.id));
    h.appendChild(el("span", "tag", authKindLabel(a.authKind)));
    var badge = el("span", "badge " + (a.connected ? "ok" : "ng"), a.connected ? "接続済み" : "未接続");
    badge.style.marginLeft = "8px"; h.appendChild(badge);
    box.appendChild(h);
    box.appendChild(el("p", "kv muted", "最終接続: " + fmtTime(a.lastSeenAt)));
    var row = el("div", "row-flex"); row.style.marginTop = "8px";
    var slot = el("div"); slot.setAttribute("data-snippet", a.id);
    if (a.authKind === "bearer") {
      var re = el("button", "btn-quiet", a.bearerConfigured ? "接続キーを再発行" : "接続キーを発行"); re.type = "button";
      re.addEventListener("click", function () { issueToken(a, slot, re); });
      row.appendChild(re);
    } else {
      var urlBtn = el("button", "btn-quiet", "接続URLをコピー"); urlBtn.type = "button";
      urlBtn.addEventListener("click", function () { copyText(ORIGIN + "/mcp/" + a.id, urlBtn); });
      row.appendChild(urlBtn);
    }
    var rv = el("button", "btn-danger", "接続を無効にする"); rv.type = "button";
    rv.addEventListener("click", function () {
      if (!window.confirm(agentLabel(a) + " の接続を無効にしますか？発行済みのキーや承認はすぐ使えなくなります（記録は消えません）。")) return;
      withBusy(rv, "無効化中…", function () {
        return api("/setup/revoke?lite=1", { agentId: a.id }).then(function (r) {
          if (r.status !== 200 || !r.json) { showMsg((r.json && r.json.error) || "接続を無効にできませんでした。", true); return; }
          mergeStatus(r.json); showMsg(agentLabel(a) + " の接続を無効にしました。"); showAdmin();
        });
      });
    });
    row.appendChild(rv);
    var del = el("button", "btn-danger", "一覧から削除"); del.type = "button";
    del.addEventListener("click", function () {
      if (!window.confirm(agentLabel(a) + " を一覧から削除しますか？（これまでの記録はそのまま残ります）")) return;
      withBusy(del, "削除中…", function () {
        return api("/setup/agents?lite=1", { remove: a.id }).then(function (r) {
          if (r.status !== 200 || !r.json) { showMsg((r.json && r.json.error) || "削除できませんでした。", true); return; }
          mergeStatus(r.json); showMsg(agentLabel(a) + " を一覧から削除しました。"); showAdmin();
        });
      });
    });
    row.appendChild(del);
    box.appendChild(row); box.appendChild(slot);
    c.appendChild(box);
  });
  var addDet = el("details", "agent"); addDet.style.margin = "8px 0 0";
  if (S.agents.length === 0) addDet.open = true;
  addDet.appendChild(el("summary", null, "AIを追加する"));
  var addIn = el("div", "in");
  var row2 = el("div", "row-flex"); row2.style.marginTop = "8px";
  var idIn = document.createElement("input"); idIn.type = "text"; idIn.placeholder = "識別名（例: cursor）"; idIn.setAttribute("aria-label", "追加するAIの識別名"); idIn.style.maxWidth = "200px";
  var labelIn = document.createElement("input"); labelIn.type = "text"; labelIn.placeholder = "表示名（省略可）"; idIn.id = "adm-add-id"; labelIn.setAttribute("aria-label", "表示名（省略可）"); labelIn.style.maxWidth = "200px";
  var kindSel = document.createElement("select"); kindSel.setAttribute("aria-label", "接続方式");
  [["oauth", "ブラウザで承認（OAuth）"], ["bearer", "接続キー（コマンド・設定用）"]].forEach(function (o) { var op = document.createElement("option"); op.value = o[0]; op.textContent = o[1]; kindSel.appendChild(op); });
  var addBtn = el("button", "btn-sub", "追加する"); addBtn.type = "button";
  addBtn.addEventListener("click", function () {
    var id = idIn.value.trim();
    var label = labelIn.value.trim();
    if (!/^[a-z0-9][a-z0-9-]*$/.test(id)) { showMsg("識別名は英小文字・数字・ハイフンで入力してください（例: cursor）。", true); return; }
    withBusy(addBtn, "追加中…", function () {
      var item = { id: id, authKind: kindSel.value };
      if (label) item.label = label;
      return api("/setup/agents?lite=1", { add: item }).then(function (r) {
        if (r.status !== 200 || !r.json) { showMsg((r.json && r.json.error) || "追加できませんでした。", true); return; }
        mergeStatus(r.json); showMsg((label || id) + " を追加しました。"); showAdmin();
      });
    });
  });
  row2.appendChild(idIn); row2.appendChild(labelIn); row2.appendChild(kindSel); row2.appendChild(addBtn);
  addIn.appendChild(row2); addDet.appendChild(addIn); c.appendChild(addDet);
}
var adminMatrix = null;
function renderAdminMatrix() {
  var c = $("adm-matrix"); c.textContent = "";
  c.appendChild(el("h2", null, "共有の範囲"));
  var wrap = el("div"); c.appendChild(wrap);
  adminMatrix = buildMatrix(wrap);
  var secDet = el("details", "agent"); secDet.style.margin = "0 0 12px";
  secDet.appendChild(el("summary", null, "共有メモの場所を増やす"));
  var secIn = el("div", "in");
  var secRow = el("div", "row-flex"); secRow.style.marginTop = "8px";
  var secInput = document.createElement("input"); secInput.type = "text"; secInput.placeholder = "例: work"; secInput.setAttribute("aria-label", "新しい共有メモの名前"); secInput.style.maxWidth = "220px";
  var secBtn = el("button", "btn-sub", "追加する"); secBtn.type = "button";
  secBtn.addEventListener("click", function () {
    var name = secInput.value.trim();
    if (!/^[a-z0-9][a-z0-9-]*$/.test(name) || name.indexOf("agent-") === 0) {
      showMsg("名前は英小文字・数字・ハイフンで入力してください（agent- から始まる名前は予約されています）。", true);
      return;
    }
    if (W.sections.indexOf(name) < 0) W.sections.push(name);
    secInput.value = "";
    adminMatrix = buildMatrix(wrap);
  });
  secRow.appendChild(secInput); secRow.appendChild(secBtn); secIn.appendChild(secRow); secDet.appendChild(secIn);
  c.appendChild(secDet);

  var save = el("button", "btn-primary", "変更を保存"); save.type = "button";
  save.addEventListener("click", function () {
    withBusy(save, "保存中…", function () {
      return api("/setup/config?lite=1", adminMatrix.collect()).then(function (r) {
        if (r.status !== 200 || !r.json) { showMsg((r.json && r.json.error) || "保存できませんでした。", true); return; }
        mergeStatus(r.json); showMsg("共有の範囲を保存しました。"); showAdmin();
      });
    });
  });
  c.appendChild(save);
}
var prevSelected = "shared";
function renderAdminPreview() {
  var c = $("adm-preview"); c.textContent = "";
  c.appendChild(el("h2", null, "最近の記録"));
  var sel = document.createElement("select"); sel.id = "prev-section"; sel.setAttribute("aria-label", "表示する場所"); sel.style.maxWidth = "340px";
  var hasPrev = false;
  S.sections.forEach(function (s) {
    var op = document.createElement("option"); op.value = s.name; op.textContent = sectionOptionText(s);
    if (s.name === prevSelected) hasPrev = true;
    sel.appendChild(op);
  });
  if (hasPrev) sel.value = prevSelected;
  c.appendChild(sel);
  var list = el("div"); list.style.marginTop = "12px"; c.appendChild(list);
  function draw() {
    prevSelected = sel.value;
    list.textContent = "";
    if (W.fullLoading) {
      var bl = el("div", "busy-line");
      var sp = el("span", "spin"); sp.setAttribute("aria-hidden", "true");
      bl.appendChild(sp); bl.appendChild(el("span", null, "記録を読み込んでいます…"));
      list.appendChild(bl);
      return;
    }
    var sec = null; S.sections.forEach(function (s) { if (s.name === sel.value) sec = s; });
    if (sec && sec.header && sec.header.trim()) {
      var hd = el("details", "agent");
      hd.appendChild(el("summary", null, "冒頭のまとめを見る（" + sec.header.length + " 文字）"));
      var hdIn = el("div", "in");
      hdIn.appendChild(el("pre", "entry", sec.header));
      hd.appendChild(hdIn);
      list.appendChild(hd);
    }
    if (!sec || sec.recent.length === 0) { list.appendChild(el("p", "muted", "まだ記録はありません。")); return; }
    sec.recent.forEach(function (e) { list.appendChild(el("pre", "entry", "[" + e.at + " | via: " + e.via + "]\\n" + e.body)); });
  }
  sel.addEventListener("change", draw); draw();
  var reload = el("button", "btn-quiet", "表示を更新"); reload.type = "button"; reload.style.marginTop = "8px";
  reload.addEventListener("click", function () {
    withBusy(reload, "更新中…", function () {
      return loadStatus(false).then(function () { if (S) renderAdminPreview(); });
    });
  });
  c.appendChild(reload);
}
var propSelected = "shared";
function renderAdminProposals() {
  var c = $("adm-proposals"); c.textContent = "";
  var proposals = S.proposals || [];
  c.className = proposals.length > 0 ? "card priority" : "card";
  c.style.order = proposals.length > 0 ? "-1" : "";
  var det = el("details", "fold");
  det.open = proposals.length > 0;
  det.appendChild(el("summary", null, "記録のまとめ案（確認待ち " + proposals.length + " 件）"));
  var body = el("div", "fold-in");
  body.appendChild(el("p", "muted", "追記が増えたとき、よく使う前提をファイル冒頭のまとめへ整理できます。下書きを作っただけでは記憶は書き換わりません。"));
  var bySec = {};
  proposals.forEach(function (p) { bySec[p.section] = p; });

  var f1 = el("div", "field");
  var lab1 = el("label", "fl", "対象"); lab1.htmlFor = "prop-section"; f1.appendChild(lab1);
  var sel = document.createElement("select"); sel.id = "prop-section"; sel.style.maxWidth = "360px";
  var hasSelected = false;
  S.sections.forEach(function (s) {
    if (s.name === "inbox") return;
    var op = document.createElement("option");
    op.value = s.name;
    op.textContent = sectionOptionText(s) + (bySec[s.name] ? "・確認待ちあり" : "");
    if (s.name === propSelected) hasSelected = true;
    sel.appendChild(op);
  });
  if (hasSelected) sel.value = propSelected;
  else if (sel.options.length > 0) propSelected = sel.value = sel.options[0].value;
  f1.appendChild(sel); body.appendChild(f1);

  function currentSec() {
    for (var i = 0; i < S.sections.length; i++) if (S.sections[i].name === sel.value) return S.sections[i];
    return null;
  }

  var llm = S.promotionLlm || { configured: false, provider: null };
  var genRow = el("div", "row-flex");
  var genBtn = el("button", "btn-primary", "AIでまとめ案を下書きする"); genBtn.type = "button";
  if (llm.configured) {
    genRow.appendChild(genBtn);
    genRow.appendChild(el("span", "tag", "自動下書き有効: " + llm.provider));
  } else {
    genBtn.disabled = true;
    genRow.appendChild(genBtn);
    genRow.appendChild(el("span", "muted", "サーバーにAPIキーが未設定のため、下の「手元のAIで作る」を使ってください（Worker Secret に GEMINI_API_KEY などを登録すると自動下書きも有効になります）。"));
  }
  body.appendChild(genRow);

  var extDet = el("details", "agent"); extDet.style.marginTop = "12px";
  if (!llm.configured) extDet.open = true;
  extDet.appendChild(el("summary", null, "手元のAIでまとめ案を作る（依頼文コピー・JSON貼り付け）"));
  var extIn = el("div", "in");
  var promptBtn = el("button", "btn-sub", "AIへの依頼文をコピー"); promptBtn.type = "button";
  extIn.appendChild(promptBtn);
  var jsonField = el("div", "field"); jsonField.style.marginTop = "10px";
  jsonField.appendChild(el("label", "fl", "AIが返したJSONを貼り付け"));
  var jsonTa = document.createElement("textarea"); jsonTa.rows = 5; jsonTa.placeholder = '{"summary":"...","proposedHeader":"...","promoted":[],"merged":[],"dropped":[]}';
  jsonField.appendChild(jsonTa);
  extIn.appendChild(jsonField);
  var saveDraftBtn = el("button", "btn-quiet", "下書きとして読み込む"); saveDraftBtn.type = "button";
  extIn.appendChild(saveDraftBtn);
  extDet.appendChild(extIn);
  body.appendChild(extDet);

  function syncControls() {
    propSelected = sel.value;
    var sec = currentSec();
    var hasEntries = !!(sec && sec.entryCount > 0);
    if (genBtn.getAttribute("aria-busy") !== "true") genBtn.disabled = !llm.configured || !hasEntries;
    if (promptBtn.getAttribute("aria-busy") !== "true") promptBtn.disabled = !hasEntries;
    if (saveDraftBtn.getAttribute("aria-busy") !== "true") saveDraftBtn.disabled = !hasEntries;
  }
  sel.addEventListener("change", syncControls);
  syncControls();

  genBtn.addEventListener("click", function () {
    var sec = currentSec(); if (!sec) return;
    if (bySec[sec.name] && !window.confirm(sectionTitle(sec.name) + " の既存の下書き案を作り直しますか？")) return;
    withBusy(genBtn, "下書きを作成中…", function () {
      return api("/setup/proposals/generate", { section: sec.name }).then(function (r) {
        if (r.status !== 200 || !r.json) { showMsg((r.json && r.json.error) || "まとめ案の作成に失敗しました。", true); return; }
        mergeStatus(r.json);
        showMsg(sectionTitle(sec.name) + " のまとめ案を下書きしました。「この内容でまとめを更新する」を押すまで記憶は書き換わりません。");
        showAdmin();
      });
    }).then(syncControls, syncControls);
  });

  promptBtn.addEventListener("click", function () {
    var sec = currentSec(); if (!sec) return;
    withBusy(promptBtn, "作成中…", function () {
      return api("/setup/proposals/prompt", { section: sec.name }).then(function (r) {
        if (r.status !== 200 || !r.json) { showMsg((r.json && r.json.error) || "依頼文の作成に失敗しました。", true); return; }
        copyText(r.json.prompt, promptBtn);
      });
    });
  });

  saveDraftBtn.addEventListener("click", function () {
    var sec = currentSec(); if (!sec) return;
    var raw = jsonTa.value.trim();
    if (!raw) { showMsg("AIが返したJSONを貼り付けてください。", true); return; }
    withBusy(saveDraftBtn, "読み込み中…", function () {
      return api("/setup/proposals", { section: sec.name, rawJson: raw }).then(function (r) {
        if (r.status !== 200 || !r.json) { showMsg((r.json && r.json.error) || "下書きの読み込みに失敗しました。", true); return; }
        mergeStatus(r.json);
        showMsg(sectionTitle(sec.name) + " のまとめ案を下書きしました（まだ記憶は書き換わっていません）。");
        showAdmin();
      });
    });
  });

  body.appendChild(el("h3", null, "確認待ちのまとめ案（" + proposals.length + " 件）"));
  if (proposals.length === 0) {
    body.appendChild(el("p", "muted", "確認待ちのまとめ案はありません。"));
    det.appendChild(body); c.appendChild(det);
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
      var text = it.reason ? it.text + "（" + it.reason + "）" : it.text;
      ul.appendChild(el("li", null, text));
    });
    parent.appendChild(ul);
  }

  proposals.forEach(function (p) {
    var box = el("div"); box.style.borderTop = "1px solid var(--line)"; box.style.padding = "14px 0 4px";
    var h = el("h3"); h.style.marginTop = "0";
    h.appendChild(document.createTextNode(sectionTitle(p.section) + "（" + p.section + "）"));
    h.appendChild(el("span", "tag", "対象 " + p.sourceEntryCount + " 件"));
    h.appendChild(el("span", "tag", p.model));
    h.appendChild(el("span", "tag", fmtTime(p.createdAt)));
    box.appendChild(h);
    box.appendChild(el("p", "kv", p.summary));
    appendChangeList(box, "新しくまとめに加える内容", p.promoted);
    appendChangeList(box, "既存のまとめを更新する内容", p.merged);
    appendChangeList(box, "まとめに載せず過去ログへ移す記録", p.dropped);

    var baseDet = el("details", "agent");
    baseDet.appendChild(el("summary", null, "現在のまとめを見る"));
    var baseIn = el("div", "in");
    baseIn.appendChild(el("pre", "entry", p.baseHeader || "（まだありません）"));
    baseDet.appendChild(baseIn);
    box.appendChild(baseDet);

    var editField = el("div", "field");
    editField.appendChild(el("label", "fl", "更新後のまとめ（反映前に手直しできます）"));
    var ta = document.createElement("textarea"); ta.rows = 12; ta.value = p.proposedHeader || "";
    editField.appendChild(ta);
    box.appendChild(editField);

    var row = el("div", "row-flex");
    var okBtn = el("button", "btn-primary", "この内容でまとめを更新する"); okBtn.type = "button";
    okBtn.addEventListener("click", function () {
      if (!window.confirm(sectionTitle(p.section) + " の冒頭のまとめを更新しますか？もとになった " + p.sourceEntryCount + " 件の記録は過去ログに移り、検索からは引き続き参照できます。")) return;
      withBusy(okBtn, "更新中…", function () {
        return api("/setup/proposals/approve", { section: p.section, proposalId: p.id, header: ta.value }).then(function (r) {
          if (r.status !== 200 || !r.json) { showMsg((r.json && r.json.error) || "まとめの更新に失敗しました。", true); return; }
          mergeStatus(r.json);
          var arch = r.json.archivedCount || 0;
          var kept = r.json.keptCount || 0;
          var note = sectionTitle(p.section) + " のまとめを更新しました（" + arch + " 件を過去ログに移しました";
          if (kept > 0) note += "。下書き作成後に届いた新しい " + kept + " 件はそのまま残しています";
          note += "）。";
          showMsg(note);
          showAdmin();
        });
      });
    });
    var ngBtn = el("button", "btn-danger", "この案を破棄する"); ngBtn.type = "button";
    ngBtn.addEventListener("click", function () {
      if (!window.confirm(sectionTitle(p.section) + " のまとめ案を破棄しますか？（現在の記憶は変わりません）")) return;
      withBusy(ngBtn, "破棄中…", function () {
        return api("/setup/proposals/reject", { section: p.section, proposalId: p.id }).then(function (r) {
          if (r.status !== 200 || !r.json) { showMsg((r.json && r.json.error) || "破棄に失敗しました。", true); return; }
          mergeStatus(r.json);
          showMsg(sectionTitle(p.section) + " のまとめ案を破棄しました（記憶は変更されていません）。");
          showAdmin();
        });
      });
    });
    row.appendChild(okBtn); row.appendChild(ngBtn);
    box.appendChild(row);
    body.appendChild(box);
  });
  det.appendChild(body);
  c.appendChild(det);
}
var hdrSelected = "shared";
function renderAdminHeader() {
  var c = $("adm-header"); c.textContent = "";
  var det = el("details", "fold");
  det.appendChild(el("summary", null, "冒頭のまとめを直接編集する"));
  var body = el("div", "fold-in");
  var f1 = el("div", "field");
  var lab1 = el("label", "fl", "対象"); lab1.htmlFor = "hdr-section"; f1.appendChild(lab1);
  var sel = document.createElement("select"); sel.id = "hdr-section"; sel.style.maxWidth = "340px";
  var hasSelected = false;
  S.sections.forEach(function (s) {
    var op = document.createElement("option");
    op.value = s.name;
    op.textContent = sectionOptionText(s);
    if (s.name === hdrSelected) hasSelected = true;
    sel.appendChild(op);
  });
  if (hasSelected) sel.value = hdrSelected;
  else if (S.sections.length > 0) hdrSelected = sel.value = S.sections[0].name;
  f1.appendChild(sel); body.appendChild(f1);

  var f2 = el("div", "field");
  var lab2 = el("label", "fl", "冒頭のまとめ（毎回AIに渡される文章）"); lab2.htmlFor = "hdr-body"; f2.appendChild(lab2);
  var ta = document.createElement("textarea"); ta.id = "hdr-body"; ta.rows = 12;
  f2.appendChild(ta); body.appendChild(f2);

  var save = el("button", "btn-primary", "まとめを保存"); save.type = "button";
  function currentSec() {
    for (var i = 0; i < S.sections.length; i++) if (S.sections[i].name === sel.value) return S.sections[i];
    return null;
  }
  function sync() {
    hdrSelected = sel.value;
    var sec = currentSec();
    ta.value = sec && typeof sec.header === "string" ? sec.header : "";
    if (save.getAttribute("aria-busy") !== "true") {
      save.textContent = sec && sec.entryCount > 0 ? "まとめを保存（現在の追記を過去ログへ移す）" : "まとめを保存";
    }
  }
  sel.addEventListener("change", sync);
  sync();

  save.addEventListener("click", function () {
    var sec = currentSec();
    if (!sec) return;
    if (sec.entryCount > 0 && !window.confirm(sectionTitle(sec.name) + " の冒頭のまとめを更新しますか？現在ある " + sec.entryCount + " 件の記録は過去ログに移り、検索からは引き続き参照できます。")) return;
    withBusy(save, "保存中…", function () {
      return api("/setup/header", { section: sec.name, header: ta.value }).then(function (r) {
        if (r.status !== 200 || !r.json) { showMsg((r.json && r.json.error) || "保存できませんでした。", true); return; }
        mergeStatus(r.json);
        var n = r.json.archivedCount || 0;
        showMsg(n > 0 ? sectionTitle(sec.name) + " のまとめを保存しました（" + n + " 件を過去ログに移しました）。" : sectionTitle(sec.name) + " のまとめを保存しました。");
        showAdmin();
      });
    });
  });
  body.appendChild(save);
  det.appendChild(body);
  c.appendChild(det);
}
function postConfigThen(btn, busyText, body, msg) {
  return withBusy(btn, busyText || "保存中…", function () {
    return api("/setup/config?lite=1", body).then(function (r) {
      if (r.status !== 200 || !r.json) { showMsg((r.json && r.json.error) || "保存できませんでした。", true); return; }
      mergeStatus(r.json); if (msg) showMsg(msg); showAdmin();
    });
  });
}
function renderAdminBlock() {
  var c = $("adm-block"); c.textContent = "";
  var det = el("details", "fold");
  var customCount = (S.extraBlockLiterals || []).length + (S.extraBlockPatterns || []).length;
  det.appendChild(el("summary", null, "保存を拒否する語句（追加登録 " + customCount + " 件）"));
  var body = el("div", "fold-in");
  body.appendChild(el("p", "kv", "最初から自動で拒否される項目: " + (S.builtinBlockLabels || []).join("、")));
  body.appendChild(el("p", "muted", "社名や案件名など、記憶に残したくない固有名詞があるときだけ追加してください。"));
  function wordRow(item, isRegex) {
    var display = isRegex && typeof item === "object" && item !== null ? item.pattern : String(item);
    var row = el("div", "row-flex"); row.style.marginBottom = "6px";
    row.appendChild(el("code", null, display));
    if (isRegex) row.appendChild(el("span", "tag", "正規表現"));
    var del = el("button", "btn-quiet", "削除"); del.type = "button";
    del.addEventListener("click", function () {
      var patch = {};
      if (isRegex) {
        patch.extraBlockPatterns = (S.extraBlockPatterns || []).filter(function (x) {
          return (typeof x === "object" && x !== null ? x.pattern : String(x)) !== display;
        });
      } else {
        patch.extraBlockLiterals = (S.extraBlockLiterals || []).filter(function (x) { return x !== display; });
      }
      postConfigThen(del, "削除中…", patch, "拒否語句を削除しました。");
    });
    row.appendChild(del); return row;
  }
  (S.extraBlockLiterals || []).forEach(function (w) { body.appendChild(wordRow(w, false)); });
  (S.extraBlockPatterns || []).forEach(function (w) { body.appendChild(wordRow(w, true)); });
  var row = el("div", "row-flex"); row.style.marginTop = "10px";
  var input = document.createElement("input"); input.type = "text"; input.placeholder = "拒否したい語句（例: 社外秘案件名）"; input.setAttribute("aria-label", "拒否したい語句"); input.style.maxWidth = "280px";
  var rxLab = el("label"); var rx = document.createElement("input"); rx.type = "checkbox"; rxLab.appendChild(rx); rxLab.appendChild(document.createTextNode(" 正規表現で指定する"));
  var add = el("button", "btn-sub", "追加する"); add.type = "button";
  add.addEventListener("click", function () {
    var v = input.value.trim(); if (!v) return;
    var patch = {};
    if (rx.checked) patch.extraBlockPatterns = (S.extraBlockPatterns || []).concat([{ label: "カスタム正規表現", pattern: v }]);
    else patch.extraBlockLiterals = (S.extraBlockLiterals || []).concat([v]);
    postConfigThen(add, "追加中…", patch, "拒否語句を追加しました。");
  });
  row.appendChild(input); row.appendChild(rxLab); row.appendChild(add); body.appendChild(row);
  var trow = el("div", "row-flex"); trow.style.marginTop = "14px";
  var tinput = document.createElement("input"); tinput.type = "text"; tinput.placeholder = "判定したい文章を入力"; tinput.setAttribute("aria-label", "判定したい文章"); tinput.style.maxWidth = "280px";
  var tbtn = el("button", "btn-quiet", "判定する"); tbtn.type = "button";
  var tres = el("span");
  tbtn.addEventListener("click", function () {
    withBusy(tbtn, "判定中…", function () {
      return api("/setup/blocktest", { text: tinput.value }).then(function (r) {
        if (!r.json) return;
        tres.textContent = r.json.matched ? "保存を拒否します（一致: " + r.json.matched + "）" : "保存できます（該当なし）";
      });
    });
  });
  trow.appendChild(tinput); trow.appendChild(tbtn); trow.appendChild(tres); body.appendChild(trow);
  det.appendChild(body);
  c.appendChild(det);
}
function renderAdminRules() {
  var c = $("adm-rules"); c.textContent = "";
  var det = el("details", "fold");
  det.appendChild(el("summary", null, "AIに配る共通ルール" + (S.rulesText ? "（カスタム設定中）" : "（標準）")));
  var body = el("div", "fold-in");
  body.appendChild(el("p", "muted", "サーバーが必ず添える安全ルール（変更不可）"));
  body.appendChild(el("pre", "entry", S.mandatoryRules || ""));
  var lab = el("label", "fl", "追加・変更するルール（空欄なら標準ルールを配布）"); lab.htmlFor = "rules-ta";
  body.appendChild(lab);
  var ta = document.createElement("textarea"); ta.id = "rules-ta"; ta.rows = 8; ta.value = S.rulesText || ""; ta.placeholder = S.defaultRules || "";
  body.appendChild(ta);
  var row = el("div", "row-flex"); row.style.marginTop = "10px";
  var save = el("button", "btn-primary", "ルールを保存"); save.type = "button";
  save.addEventListener("click", function () { postConfigThen(save, "保存中…", { rulesText: ta.value }, "共通ルールを保存しました。"); });
  var reset = el("button", "btn-quiet", "標準ルールに戻す"); reset.type = "button";
  reset.addEventListener("click", function () { postConfigThen(reset, "リセット中…", { rulesText: null }, "標準ルールに戻しました。"); });
  row.appendChild(save); row.appendChild(reset); body.appendChild(row);
  det.appendChild(body);
  c.appendChild(det);
}
function renderAdminMisc() {
  var c = $("adm-misc"); c.textContent = "";
  var det = el("details", "fold");
  det.appendChild(el("summary", null, "バックアップと自動保管の上限"));
  var body = el("div", "fold-in");
  body.appendChild(el("p", "muted", "手元のターミナルで npm run pull を実行すると、この画面を開かずに全ファイルを Markdown のまま ./backup/ へ保存できます。"));
  var topRow = el("div", "row-flex"); topRow.style.marginBottom = "18px";
  var exp = el("button", "btn-sub", "すべての記録をダウンロード（JSON）"); exp.type = "button";
  exp.addEventListener("click", function () {
    withBusy(exp, "ダウンロード準備中…", function () {
      return fetch("/setup/export").then(function (r) { return r.blob(); }).then(function (blob) {
        var a = document.createElement("a"); a.href = URL.createObjectURL(blob); a.download = "ctxbase-export.json"; a.click();
        setTimeout(function () { URL.revokeObjectURL(a.href); }, 5000);
      });
    });
  });
  topRow.appendChild(exp);
  var wiz = el("button", "btn-quiet", "初回セットアップ画面を見直す"); wiz.type = "button";
  wiz.addEventListener("click", function () { showWizard(1); });
  topRow.appendChild(wiz);
  body.appendChild(topRow);

  function numField(label, val) {
    var f = el("div", "field"); f.appendChild(el("label", "fl", label));
    var i = document.createElement("input"); i.type = "number"; i.value = String(val); i.style.maxWidth = "220px";
    f.appendChild(i); body.appendChild(f); return i;
  }
  var th = numField("過去ログへ移すファイルサイズ上限（バイト）", S.archive.thresholdBytes);
  var mx = numField("過去ログへ移す追記件数の上限", S.archive.maxEntries);
  var kp = numField("過去ログへ移すときに手元へ残す最新件数", S.archive.keepEntries);
  var mc = numField("1回の追記で受け付ける最大文字数", S.maxEntryChars);
  var save = el("button", "btn-primary", "上限を保存"); save.type = "button";
  save.addEventListener("click", function () {
    postConfigThen(save, "保存中…", { archive: { thresholdBytes: Number(th.value), maxEntries: Number(mx.value), keepEntries: Number(kp.value) }, maxEntryChars: Number(mc.value) }, "上限の設定を保存しました。");
  });
  body.appendChild(save);
  det.appendChild(body);
  c.appendChild(det);
}

/* ---------- init ---------- */
if (!INITIAL_AUTHED) {
  renderBoot();
} else {
  loadStatus(true).then(function () {
    renderBoot();
  }).catch(function () {
    $("boot-loading").hidden = true;
    showMsg("サーバーの状態を読み込めませんでした。ページを再読み込みしてください。", true);
  });
}
</script>
</body>
</html>`;
}
