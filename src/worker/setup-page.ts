/**
 * The /setup page (v0.2): first-run wizard and admin console in one URL.
 *
 * Design: Digital Agency Design System (DADS) conventions — light neutral
 * surfaces, >=3:1 component borders, DADS black+yellow focus ring, >=44px
 * interactive targets, concentric border radii, one primary action per
 * screen, body text >=16px (14px minimum for auxiliary cells/tags), and
 * layout carrying the explanation without decorative sub-copies.
 * No external assets; all dynamic strings are rendered with textContent;
 * the inline script is nonce-bound under a strict CSP set by the handler.
 */
function escAttr(s: string): string {
  return s
    .replace(/&/g, "&amp;")
    .replace(/"/g, "&quot;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;");
}

export function setupPageHtml(
  nonce: string,
  authed = true,
  csrfToken: string | null = null,
  loginCsrfToken = "",
): string {
  return `<!doctype html>
<html lang="ja">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>ctxbase セットアップ</title>
<style>
:root{--blue:#0017c1;--blue-dark:#00118f;--blue-active:#000060;--blue-pale:#e8f1fe;--ink:#333333;--gray:#666666;--border:#949494;--border-in:#666666;--divider:#cccccc;--bg:#f2f2f2;--error:#ec0000;--error-dark:#ce0000;--ok:#197a4b;--warn:#7a4b00;--warn-bg:#fff4d6;--warn-border:#b57400;--focus:#ffd43d}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--ink);font-family:"Noto Sans JP","Hiragino Kaku Gothic ProN",system-ui,-apple-system,sans-serif;font-size:16px;line-height:1.7;overflow-wrap:anywhere}
header.top{position:sticky;top:0;z-index:10;background:#fff;border-bottom:1px solid var(--divider)}
.top-in{max-width:920px;margin:0 auto;padding:10px 16px;display:flex;justify-content:space-between;align-items:center;gap:12px;flex-wrap:wrap}
.top-right{display:flex;align-items:center;gap:12px;flex-wrap:wrap}
.wordmark{font-weight:700;font-size:20px;letter-spacing:.01em}
main{max-width:920px;margin:0 auto;padding:24px 16px 64px}
h1{font-size:26px;line-height:1.5;margin:4px 0 16px}
h2{font-size:20px;line-height:1.5;margin:0 0 12px}
h3{font-size:18px;line-height:1.5;margin:16px 0 8px}
#adm-proposals{margin-top:28px}
.card{background:#fff;border:1px solid var(--border);border-radius:16px;padding:20px;margin:0 0 16px}
button{font:inherit;cursor:pointer;border-radius:8px;min-height:44px;max-width:100%;display:inline-flex;align-items:center;justify-content:center;gap:8px;transition:opacity .15s,background-color .15s}
button:disabled{opacity:.65;cursor:not-allowed}
.btn-primary{background:var(--blue);color:#fff;border:1px solid var(--blue);padding:10px 20px;font-weight:700}
.btn-primary:hover:not(:disabled){background:var(--blue-dark);border-color:var(--blue-dark)}
.btn-primary:active:not(:disabled){background:var(--blue-active);border-color:var(--blue-active)}
.btn-sub{background:#fff;color:var(--blue);border:1px solid var(--blue);padding:9px 18px;font-weight:700}
.btn-sub:hover:not(:disabled){background:var(--blue-pale)}
.btn-quiet{background:#fff;color:var(--ink);border:1px solid var(--border);padding:9px 18px}
.btn-quiet:hover:not(:disabled){background:#f7f7f7}
.btn-danger{background:#fff;color:var(--error-dark);border:1px solid var(--error);padding:9px 18px}
.btn-danger:hover:not(:disabled){background:#fdecec}
button:focus-visible,input:focus-visible,select:focus-visible,textarea:focus-visible,summary:focus-visible,[tabindex="-1"]:focus-visible{outline:4px solid #000;outline-offset:2px;box-shadow:0 0 0 2px var(--focus)}
input[type=text],input[type=password],input[type=number],select,textarea{font:inherit;padding:9px 12px;border:1px solid var(--border-in);border-radius:8px;background:#fff;color:var(--ink);max-width:100%}
input[type=text]:hover:not(:disabled),input[type=password]:hover:not(:disabled),input[type=number]:hover:not(:disabled),select:hover:not(:disabled),textarea:hover:not(:disabled){border-color:#000}
input[type=text],input[type=password],input[type=number],select{min-height:44px}
textarea{width:100%}
label.fl{display:block;font-weight:700;margin:0 0 6px}
.field{margin:0 0 16px}
.steps{list-style:none;display:flex;gap:8px;padding:0;margin:0 0 20px;flex-wrap:wrap}
.steps li{flex:1 1 130px;min-width:0;background:#fff;border:1px solid var(--border);border-radius:12px;padding:10px 12px;color:var(--gray);display:flex;align-items:center}
.steps li .n{display:inline-flex;width:26px;height:26px;border-radius:50%;border:2px solid var(--gray);align-items:center;justify-content:center;font-weight:700;margin-right:8px;flex:none}
.steps li[aria-current="step"]{color:var(--ink);border-color:var(--blue);border-width:2px;font-weight:700}
.steps li[aria-current="step"] .n{background:var(--blue);border-color:var(--blue);color:#fff}
.steps li.done{color:var(--ink)}
.steps li.done .n{background:var(--ok);border-color:var(--ok);color:#fff}
.checkcard{display:flex;gap:12px;border:1px solid var(--border);border-radius:12px;padding:14px 16px;margin:0 0 10px;background:#fff;cursor:pointer;min-height:44px}
.checkcard:hover{background:#fafafa}
.checkcard input{width:20px;height:20px;margin-top:4px;flex:none}
.checkcard .t{font-weight:700}
.custom-role-card{border:1px dashed var(--border);border-radius:12px;padding:14px 16px;margin:0 0 14px;background:#fafafa}
.custom-role-title{font-weight:700;margin:0 0 10px}
.tag{display:inline-block;border:1px solid var(--border);border-radius:999px;padding:1px 10px;font-size:14px;color:var(--gray);margin-left:8px;font-weight:400}
.badge{display:inline-block;border-radius:999px;padding:1px 12px;font-size:14px;font-weight:700}
.badge.ok{background:#e6f4ec;color:var(--ok);border:1px solid var(--ok)}
.badge.warn{background:var(--warn-bg);color:var(--warn);border:1px solid var(--warn-border)}
.badge.ng{background:#f2f2f2;color:var(--gray);border:1px solid var(--border)}
.msg.warn{background:var(--warn-bg);border-color:var(--warn-border);color:var(--ink)}
.copy-err{margin:8px 0 0;padding:10px 14px;font-size:14px}
.meta-grid{display:flex;flex-wrap:wrap;gap:6px 16px;font-size:14px;color:var(--gray);margin:4px 0 8px}
@media (max-width:480px){.card{padding:14px}main{padding:16px 12px 48px}.top-in{padding:8px 12px}.spec-grid{grid-template-columns:1fr}.checkcard{padding:12px}}
pre.code{background:#1a1a1a;color:#fff;border-radius:8px;padding:14px 16px;overflow-x:auto;white-space:pre-wrap;word-break:break-all;font-size:14px;line-height:1.6;margin:8px 0 12px}
pre.entry{background:#f8f8f8;border:1px solid var(--divider);border-radius:8px;padding:12px 14px;white-space:pre-wrap;word-break:break-word;font-size:14px;margin:0}
.entry-card{border:1px solid var(--border);border-radius:12px;background:#fff;margin:0 0 10px;overflow:hidden}
.entry-meta{display:flex;justify-content:space-between;align-items:center;gap:12px;flex-wrap:wrap;padding:8px 14px;background:#f7f7f7;border-bottom:1px solid var(--divider);font-size:14px}
.entry-who{font-weight:700}
.entry-card pre.entry{border:0;border-radius:0;background:#fff}
.table-scroll{overflow-x:auto;margin:0 0 12px}
table.matrix{border-collapse:collapse;width:100%;background:#fff}
table.matrix th,table.matrix td{border:1px solid var(--border);padding:10px 12px;text-align:left;vertical-align:middle}
table.matrix th{background:#f7f7f7;vertical-align:top}
.th-main{display:block;font-weight:700;color:var(--ink)}
.th-sub{display:block;font-weight:400;font-size:14px;color:var(--gray);margin-top:2px}
.fixed-cell{color:var(--gray);font-size:14px;background:#fafafa;white-space:nowrap}
table.matrix select{width:auto;min-width:128px}
.msg{margin:0 0 16px;padding:12px 16px;border-radius:8px;background:#e6f4ec;border:1px solid var(--ok)}
.msg.err{background:#fdecec;border-color:var(--error)}
.conflict-bar{margin:0 0 16px;padding:12px 16px;border-radius:8px;background:#fdecec;border:1px solid var(--error);display:flex;justify-content:space-between;align-items:center;gap:12px;flex-wrap:wrap}
.conflict-bar[hidden]{display:none}
.muted{color:var(--gray)}
.row-flex{display:flex;gap:10px;flex-wrap:wrap;align-items:center}
.row-between{display:flex;justify-content:space-between;align-items:center;gap:12px;flex-wrap:wrap;margin:0 0 12px}
.row-between h2{margin:0}
details.agent{border:1px solid var(--border);border-radius:12px;background:#fff;margin:0 0 12px}
details.agent summary{padding:12px 16px;cursor:pointer;font-weight:700;min-height:44px}
details.agent .in{padding:0 16px 16px}
details.fold{margin:0}
details.fold>summary{cursor:pointer;font-weight:700;font-size:18px;padding:4px 0;min-height:44px;list-style:revert}
details.fold>.fold-in{padding-top:14px}
ol.howto,ul.howto{margin:10px 0 4px;padding-left:22px}
.chip{border:1px solid var(--border);color:var(--ink);background:#fff;border-radius:999px;padding:8px 16px;font-weight:700;margin:0 8px 8px 0}
.chip:hover:not(:disabled){background:#f7f7f7}
.chip[aria-pressed="true"]{background:var(--blue-pale);color:var(--blue);border:2px solid var(--blue);padding:7px 15px}
.kv{margin:4px 0}
.spec-grid{display:grid;grid-template-columns:minmax(110px,150px) 1fr;gap:6px 12px;margin:10px 0 14px;padding:12px 14px;background:#f7f7f7;border:1px solid var(--border);border-radius:8px;font-size:14px}
.spec-grid dt{font-weight:700;color:var(--ink);margin:0}
.spec-grid dd{margin:0;color:var(--ink);word-break:break-all}
.chk-inline{display:inline-flex;align-items:center;gap:8px;min-height:44px;cursor:pointer}
.chk-inline input{width:18px;height:18px}
.spin{display:inline-block;width:16px;height:16px;border:2px solid currentColor;border-right-color:transparent;border-radius:50%;animation:ctxspin .65s linear infinite;flex:none}
.busy-line{display:flex;align-items:center;gap:10px;color:var(--gray)}
.save-pill{display:inline-flex;align-items:center;gap:6px;font-size:14px;color:var(--gray);padding:4px 12px;border-radius:999px;background:var(--bg);border:1px solid var(--border)}
.save-pill.done{color:var(--ok);background:#e6f4ec;border-color:var(--ok)}
@keyframes ctxspin{to{transform:rotate(360deg)}}
@media (prefers-reduced-motion:reduce){.spin{animation-duration:2s}button{transition:none}}
</style>
</head>
<body>
<header class="top"><div class="top-in"><span class="wordmark">ctxbase</span><div class="top-right"><span id="save-state" class="save-pill" hidden aria-live="polite"></span><span id="top-actions"></span></div></div></header>
<main>
<div id="msg" class="msg" hidden role="status"></div>
<div id="conflict-bar" class="conflict-bar" hidden role="alert"></div>

<section id="boot-loading" class="card" aria-live="polite"${authed ? "" : " hidden"}>
<div class="busy-line"><span class="spin" aria-hidden="true"></span><span>状態を読み込んでいます…</span></div>
</section>

<section id="unlock" class="card"${authed ? " hidden" : ""}>
<h1>オーナートークンで開く</h1>
<form id="login-form" method="post" action="/setup/login">
<input type="hidden" name="csrf_token" id="login-csrf" value="${escAttr(loginCsrfToken)}">
<input type="text" name="username" value="owner" autocomplete="username" hidden>
<div class="field"><label class="fl" for="tok">オーナートークン</label>
<input type="password" id="tok" name="token" autocomplete="current-password" style="width:100%"></div>
<p id="login-err" class="msg err" hidden>オーナートークンが違います。</p>
<button class="btn-primary" id="login-btn" type="submit">開く</button>
</form>
<p class="muted" style="margin-bottom:0">初期設定（<code>npm run bootstrap</code>）の実行中、Secret 登録の前に1回だけ表示された文字列です。忘れたときは <code>npm run reset-owner-token</code> で再発行でき、保存済みの記録と設定は消えません。一度開けばこのブラウザでは30日間そのまま使えます。</p>
</section>

<div id="app" hidden>
<div id="wizard" hidden>
<h1>初回セットアップ</h1>
<ol class="steps" id="stepbar">
<li data-s="1"><span class="n">1</span>つなぐAIを選ぶ</li>
<li data-s="2"><span class="n">2</span>AIを接続する</li>
<li data-s="3"><span class="n">3</span>共有の範囲を決める</li>
<li data-s="4"><span class="n">4</span>動作を確かめる</li>
</ol>

<section id="wstep1" class="card">
<h2>つなぐAIや役割を選ぶ</h2>
<div id="preset-list"></div>
<div class="custom-role-card" id="custom-role-box">
<div class="custom-role-title">カスタム役割を追加</div>
<div class="row-flex">
<input type="text" id="custom-id" placeholder="識別名（例: cursor, reviewer）" aria-label="カスタム役割の識別名" style="max-width:220px">
<input type="text" id="custom-label" placeholder="表示名（例: コードレビュー担当）" aria-label="カスタム役割の表示名" style="max-width:220px">
<select id="custom-kind" aria-label="接続方式"><option value="oauth">ブラウザで承認</option><option value="bearer">接続キー</option></select>
<button class="btn-sub" id="custom-add" type="button">一覧に追加</button>
</div>
<p id="custom-err" class="msg err" hidden role="alert" style="margin:10px 0 0"></p>
</div>
<p id="step1-err" class="msg err" hidden role="alert"></p>
<button class="btn-primary" id="to-step2" type="button" disabled>接続手順へ進む</button>
</section>

<section id="wstep2" class="card" hidden>
<h2>AIを接続する</h2>
<div id="step2-err" class="msg err" hidden role="alert"></div>
<div id="connect-list"></div>
<div class="row-flex"><button class="btn-quiet" id="back-step1" type="button">戻る</button><button class="btn-primary" id="to-step3" type="button">共有の範囲へ進む</button></div>
</section>

<section id="wstep3" class="card" hidden>
<h2>共有の範囲を決める</h2>
<div id="preset-radios">
<label class="checkcard"><input type="radio" name="preset" value="standard"><span><span class="t">標準設定</span><br>すべてのAIに共有メモの読み書きと一時預かりへの送信を許可</span></label>
<label class="checkcard"><input type="radio" name="preset" value="careful"><span><span class="t">慎重な設定</span><br>すべてのAIに共有メモの読み取りと一時預かりへの送信を許可</span></label>
</div>
<div id="matrix-wrap"></div>
<details class="agent" style="margin:0 0 16px"><summary>共有メモを増やす</summary>
<div class="in">
<div class="row-flex" style="margin-top:8px"><input type="text" id="new-section" placeholder="例: work" aria-label="新しいメモ欄の名前" style="max-width:240px"><button class="btn-sub" id="add-section" type="button">メモ欄を追加する</button></div>
<p id="new-section-err" class="msg err" hidden role="alert" style="margin:10px 0 0"></p>
</div></details>
<p id="step3-err" class="msg err" hidden role="alert"></p>
<div class="row-flex"><button class="btn-quiet" id="back-step2" type="button">戻る</button><button class="btn-primary" id="to-step4" type="button">保存して次へ</button></div>
</section>

<section id="wstep4" hidden>
<div class="row-between">
<h2>最初の一往復を確かめる</h2>
<div class="row-flex" id="step4-skip-wrap">
<button class="btn-quiet" id="skip-finish" type="button">確認を飛ばして終了</button>
<button class="btn-quiet" id="exit-unconnected" type="button" hidden>接続せずに終了</button>
</div>
</div>
<div id="step4-unconnected-note" class="msg warn" hidden role="status">接続済みのAIがまだないため、通常の完了はできません。AIを接続してから試すか、「接続せずに終了」を選んでください。</div>
<div id="step4-err" class="msg err" hidden role="alert"></div>
<div class="card">
<div class="row-between"><h3 style="margin:0">1. 今回の確認文を送って書き込む</h3><span id="act1-badge" class="badge ng">未確認</span></div>
<div class="row-flex" style="margin:8px 0 12px">
<div class="field" style="margin:0"><label class="fl" for="act-sender">送信するAI</label><select id="act-sender"></select></div>
<div class="field" style="margin:0"><label class="fl" for="act-section">書き込むメモ欄</label><select id="act-section"></select></div>
<button class="btn-quiet" id="act-refresh-challenge" type="button" style="align-self:flex-end">確認文を作り直す</button>
</div>
<div id="chips"></div>
<textarea id="tmpl" rows="3" aria-label="確認文に含めるメモ"></textarea>
<p id="act1-target" class="muted"></p>
<p id="act1-expiry" class="muted" style="font-size:14px;margin:4px 0"></p>
<div id="act1-loading" hidden></div>
<pre class="code" id="act1-prompt"></pre>
<div class="row-flex">
<button class="btn-sub" id="act1-copy" type="button">確認文をコピー</button>
<button class="btn-quiet" id="act1-recheck" type="button">状態を再確認</button>
</div>
<p id="act1-copy-err" class="msg err copy-err" hidden role="alert"></p>
<h3>書き込みの確認結果</h3>
<div id="act1-preview"></div>
</div>
<div class="card" id="act2-card">
<div class="row-between"><h3 style="margin:0">2. 読み戻しを確認する</h3><span id="act2-badge" class="badge ng">未確認</span></div>
<p id="act2-desc"></p>
<pre class="code" id="act2-prompt"></pre>
<div class="row-flex">
<button class="btn-sub" id="act2-copy" type="button">確認用の質問文をコピー</button>
</div>
<p id="act2-copy-err" class="msg err copy-err" hidden role="alert"></p>
<div id="act2-single-wrap" hidden style="margin-top:12px">
<label class="chk-inline"><input type="checkbox" id="act2-single-confirm"><span>新しい会話で読み戻したことを確認しました</span></label>
</div>
</div>
<details class="agent" style="margin:0 0 16px"><summary>3. 秘密情報が拒否されるか試す（任意）</summary>
<div class="in">
<p style="margin:8px 0">APIキーや電話番号のような文字列はサーバーが自動で拒否して保存しません。</p>
<pre class="code" id="act3-prompt"></pre>
<button class="btn-sub" id="act3-copy" type="button">テスト文をコピー</button>
<p id="act3-copy-err" class="msg err copy-err" hidden role="alert"></p>
<p class="muted" style="margin:10px 0 0">保存は拒否されますが、チャット欄に送った文字はその場のAIには届きます。本物のキーではなく上のダミー文字列で試してください。</p>
</div></details>
<div class="row-flex"><button class="btn-quiet" id="back-step3" type="button">戻る</button><button class="btn-primary" id="finish" type="button" disabled>確認を完了する</button></div>
</section>
</div>

<div id="admin" hidden>
<h1>設定と管理</h1>
<section class="card" id="adm-onboarding-banner" hidden></section>
<section class="card" id="adm-proposals-top" hidden></section>
<section class="card" id="adm-preview"></section>
<section class="card" id="adm-agents"></section>
<section class="card" id="adm-matrix"></section>
<section class="card" id="adm-proposals"></section>
<section class="card" id="adm-header"></section>
<section class="card" id="adm-block"></section>
<section class="card" id="adm-rules"></section>
<section class="card" id="adm-misc"></section>
<section class="card" id="adm-audit"></section>
<section class="card" id="adm-sessions"></section>
</div>
</div>
</main>
<script nonce="${nonce}">
"use strict";
var INITIAL_AUTHED = ${authed ? "true" : "false"};
var INITIAL_CSRF = ${csrfToken ? JSON.stringify(csrfToken) : "null"};
var S = null;
var currentConfigVersion = null;
var currentCsrfToken = INITIAL_CSRF;
var savedDrafts = null;
var W = {
  step: 1,
  selected: {},
  chip: "A",
  sections: [],
  poll: null,
  actTarget: "shared",
  actSender: null,
  actReceiver: null,
  actLoading: false,
  challenge: null,
  challengePrompt: "",
  challengeCode: "",
  challengeTag: "",
  onboardingState: null,
  pendingSave: Promise.resolve(true),
  pendingCount: 0,
  saveHideTimer: null
};
var ORIGIN = location.origin;
var PRESETS = [
  { id: "claude-web", label: "Claude", kind: "oauth", steps: ["Claude のサイドバーで「プラグイン」を開く", "追加ボタンから「カスタムコネクタを追加」を選ぶ", "上の接続URLを貼り付けて追加し、開いた画面で承認する"] },
  { id: "chatgpt", label: "ChatGPT", kind: "oauth", steps: ["ChatGPT のサイドバーで「プラグイン」を開く", "追加ボタンから「カスタムMCPサーバーを追加」を選ぶ", "上の接続URLを貼り付けて追加し、開いた画面で承認する"] },
  { id: "claude-code", label: "Claude Code", kind: "bearer" },
  { id: "gemini-cli", label: "Gemini CLI", kind: "bearer" }
];
var TEMPLATES = {
  A: { label: "開発環境", body: "普段の開発環境は [Windows + WSL2] で、パッケージ管理は [pnpm] を使う。返答は [日本語] で結論から短く書く。", ask: "私の開発環境とパッケージ管理の好みを教えて" },
  B: { label: "いま作っているもの", body: "いま [サービス名] を作っている。技術は [TypeScript] を使い、まずは [ログイン画面] から作る。", ask: "私がいま作っているものと次にやることを教えて" },
  C: { label: "呼び名と話し方", body: "私のことは [ニックネーム] と呼んでください。説明は [結論から手短に] お願いします。", ask: "私の呼び名と好みの話し方を教えて" }
};
function $(id) { return document.getElementById(id); }
function el(tag, cls, text) { var n = document.createElement(tag); if (cls) n.className = cls; if (text !== undefined && text !== null) n.textContent = text; return n; }
function busyLine(text) {
  var d = el("div", "busy-line");
  var sp = el("span", "spin"); sp.setAttribute("aria-hidden", "true");
  d.appendChild(sp); d.appendChild(el("span", null, text));
  return d;
}
function showMsg(text, isErr, focusMsg) {
  var m = $("msg");
  m.textContent = text;
  m.className = isErr ? "msg err" : "msg";
  m.setAttribute("role", isErr ? "alert" : "status");
  m.hidden = false;
  if (isErr && focusMsg) {
    m.tabIndex = -1;
    m.focus();
  } else {
    window.scrollTo(0, 0);
  }
}
function hideMsg() { $("msg").hidden = true; }
function hideConflictBanner() { var cb = $("conflict-bar"); if (cb) { cb.hidden = true; cb.textContent = ""; } }
function isConfigConflict(r) { return !!(r && r.status === 409 && r.json && r.json.error === "config_conflict"); }
function showConflictBanner(message) {
  var cb = $("conflict-bar");
  if (!cb) return;
  cb.textContent = "";
  cb.appendChild(el("span", null, message || "別の画面またはCLIで設定が変わりました。古い内容は保存していません。"));
  var btn = el("button", "btn-sub", "最新の設定を読み直す");
  btn.id = "conflict-reload";
  btn.type = "button";
  btn.addEventListener("click", function () {
    withBusy(btn, "読み込み中…", function () {
      return loadStatus(false).then(function (loaded) {
        if (!loaded) return;
        hideConflictBanner();
        hideMsg();
        showMsg("最新の設定を読み込みました。");
        if (!$("admin").hidden) renderAllAdminSections();
        else if (!$("wizard").hidden) gotoStep(W.step || 1);
      });
    });
  });
  cb.appendChild(btn);
  cb.hidden = false;
  window.scrollTo(0, 0);
}
function handleConfigFailure(r, fallback, errEl, inputEl) {
  var text = errText(r, fallback);
  if (isConfigConflict(r)) {
    if (errEl) setFieldError(errEl, inputEl, text, true);
    showConflictBanner(text);
    return;
  }
  if (errEl) setFieldError(errEl, inputEl, text, true);
  else showMsg(text, true, true);
}
function errText(r, fallback) { return (r && r.json && (r.json.message || r.json.error)) || fallback; }
function setFieldError(errEl, inputEl, text, focusTarget) {
  if (!errEl) return;
  errEl.textContent = text || "";
  errEl.hidden = !text;
  if (inputEl) {
    if (text) inputEl.setAttribute("aria-invalid", "true");
    else inputEl.removeAttribute("aria-invalid");
  }
  if (text && focusTarget) {
    if (inputEl && typeof inputEl.focus === "function") {
      inputEl.focus();
    } else {
      errEl.tabIndex = -1;
      errEl.focus();
    }
  }
}
function authKindLabel(kind) { return kind === "bearer" ? "接続キー" : "ブラウザで承認"; }
function connectionStateOf(a) {
  if (!a) return "not_connected";
  if (a.connectionState === "verified" || a.connectionState === "connected_unverified" || a.connectionState === "not_connected") {
    return a.connectionState;
  }
  if (a.verifiedAt) return "verified";
  if (a.connected || a.lastSeenAt || a.lastInitializeAt || a.lastReadAt || a.lastWriteAt) return "connected_unverified";
  return "not_connected";
}
function connectionBadgeClass(state) {
  if (state === "verified") return "badge ok";
  if (state === "connected_unverified") return "badge warn";
  return "badge ng";
}
function connectionBadgeLabel(state) {
  if (state === "verified") return "確認済み";
  if (state === "connected_unverified") return "接続済み・未確認";
  return "未接続";
}
function renderActivityMeta(a) {
  var grid = el("div", "meta-grid");
  grid.appendChild(el("span", null, "最終通信: " + (a.lastSeenAt ? fmtTime(a.lastSeenAt) : "なし")));
  if (a.lastInitializeAt) grid.appendChild(el("span", null, "初期化: " + fmtTime(a.lastInitializeAt)));
  if (a.lastReadAt) grid.appendChild(el("span", null, "読み取り: " + fmtTime(a.lastReadAt)));
  if (a.lastWriteAt) grid.appendChild(el("span", null, "書き込み: " + fmtTime(a.lastWriteAt)));
  return grid;
}
function agentById(id) { if (!S || !S.agents) return null; for (var i = 0; i < S.agents.length; i++) if (S.agents[i].id === id) return S.agents[i]; return null; }
function agentLabel(a) { return a.label || a.id; }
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
function sectionOptionText(s, hasProposal) {
  return sectionTitle(s.name) + "（追記 " + s.entryCount + " 件" + (hasProposal ? "・確認待ち" : "") + "）";
}
function wasFoldOpen(cardEl) {
  var prev = cardEl && cardEl.querySelector("details.fold");
  return !!(prev && prev.open);
}
function senderNameFor(via) {
  if (!via) return "不明";
  var a = agentById(via);
  return a ? agentLabel(a) : via;
}
function renderEntryCard(e) {
  var card = el("div", "entry-card");
  var meta = el("div", "entry-meta");
  meta.appendChild(el("span", "entry-who", "記録元: " + senderNameFor(e.via)));
  meta.appendChild(el("span", "muted", fmtTime(e.at)));
  card.appendChild(meta);
  card.appendChild(el("pre", "entry", e.body));
  return card;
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
function setLoginCsrf(token) {
  var inp = $("login-csrf");
  if (inp && typeof token === "string" && token) inp.value = token;
}
function captureDrafts() {
  var drafts = {};
  var hdrTa = $("hdr-body");
  var hdrDet = document.querySelector("#adm-header details.fold");
  if (hdrTa && hdrDet && hdrDet.open) {
    drafts.hdrBody = hdrTa.value;
    drafts.hdrSection = hdrSelected;
  }
  var rulesTa = $("rules-ta");
  var rulesDet = document.querySelector("#adm-rules details.fold");
  if (rulesTa && rulesDet && rulesDet.open) {
    drafts.rulesTa = rulesTa.value;
  }
  savedDrafts = Object.keys(drafts).length > 0 ? drafts : null;
}
function restoreDrafts() {
  if (!savedDrafts) return;
  if (savedDrafts.hdrBody !== undefined) {
    var hdrDet = document.querySelector("#adm-header details.fold");
    if (hdrDet) hdrDet.open = true;
    var hdrSel = $("hdr-section");
    if (hdrSel && savedDrafts.hdrSection) {
      hdrSel.value = savedDrafts.hdrSection;
      hdrSelected = savedDrafts.hdrSection;
    }
    var hdrTa = $("hdr-body");
    if (hdrTa) hdrTa.value = savedDrafts.hdrBody;
  }
  if (savedDrafts.rulesTa !== undefined) {
    var rulesDet = document.querySelector("#adm-rules details.fold");
    if (rulesDet) rulesDet.open = true;
    var rulesTa = $("rules-ta");
    if (rulesTa) rulesTa.value = savedDrafts.rulesTa;
  }
  savedDrafts = null;
}
function handleSessionExpired(r) {
  captureDrafts();
  if (r && r.json && r.json.loginCsrfToken) setLoginCsrf(r.json.loginCsrfToken);
  S = null;
  currentConfigVersion = null;
  currentCsrfToken = null;
  hideConflictBanner();
  renderBoot();
  showMsg(errText(r, "セッションの有効期限が切れたか、無効化されています。もう一度オーナートークンで開いてください。"), true);
}
function api(path, body, opts) {
  var headers = { "content-type": "application/json" };
  var csrf = opts && opts.csrfToken !== undefined ? opts.csrfToken : currentCsrfToken;
  if (csrf) headers["x-ctxbase-csrf"] = csrf;
  return fetch(path, { method: "POST", headers: headers, body: JSON.stringify(body || {}) }).then(function (r) {
    return r.json().catch(function () { return null; }).then(function (j) {
      var res = { status: r.status, json: j };
      if (res.status === 401 && !(opts && opts.skipExpiredHandler) && res.json && res.json.error === "session_expired") {
        handleSessionExpired(res);
      }
      return res;
    });
  }, function () {
    return { status: 0, networkError: true, json: { error: "network_error", message: "サーバーと通信できませんでした。通信状況を確認してもう一度お試しください。" } };
  });
}
function apiConfig(path, bodyOrFn) {
  // Always read the single latest currentConfigVersion at execution time,
  // never capturing a stale version when the request was enqueued.
  var raw = typeof bodyOrFn === "function" ? bodyOrFn() : bodyOrFn;
  var payload = {};
  if (raw && typeof raw === "object") {
    Object.keys(raw).forEach(function (k) { payload[k] = raw[k]; });
  }
  payload.expectedConfigVersion = currentConfigVersion;
  return api(path, payload);
}
function runAfterQueue(fn) {
  var next = W.pendingSave.catch(function () { return false; }).then(function () {
    return fn();
  });
  W.pendingSave = next.then(function () { return true; }, function () { return false; });
  return next;
}
function ensureSectionEntries(target) {
  if (!target) return;
  if (!Array.isArray(target.sections)) target.sections = [];
  if (!Array.isArray(target.proposals)) target.proposals = [];
  if (!Array.isArray(target.proposalErrors)) target.proposalErrors = [];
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
function mergePreview(preview) {
  if (!S || !preview || !preview.name) return;
  ensureSectionEntries(S);
  var found = false;
  for (var i = 0; i < S.sections.length; i++) {
    if (S.sections[i].name === preview.name) {
      S.sections[i] = preview;
      found = true;
      break;
    }
  }
  if (!found) {
    S.sections.push(preview);
    S.sections.sort(function (a, b) { return a.name.localeCompare(b.name); });
  }
}
function mergeStatus(j) {
  if (!j) return null;
  if (typeof j.csrfToken === "string" && j.csrfToken) {
    currentCsrfToken = j.csrfToken;
  }
  if (j.preview) {
    mergePreview(j.preview);
    return S;
  }
  if (Object.prototype.hasOwnProperty.call(j, "configVersion")) {
    currentConfigVersion = j.configVersion;
  }
  if (!j.lite) {
    S = j;
    S.lite = false;
    ensureSectionEntries(S);
    initSections();
    return S;
  }
  if (!S) {
    S = j;
    S.lite = true;
    ensureSectionEntries(S);
    initSections();
    return S;
  }
  var prevById = {};
  (S.agents || []).forEach(function (a) { prevById[a.id] = a; });
  S.version = j.version;
  if (Object.prototype.hasOwnProperty.call(j, "configVersion")) S.configVersion = j.configVersion;
  if (j.configState !== undefined) S.configState = j.configState;
  if (j.schemaVersion !== undefined) S.schemaVersion = j.schemaVersion;
  if (j.migrationRequired !== undefined) S.migrationRequired = j.migrationRequired;
  if (j.onboarding !== undefined) S.onboarding = j.onboarding;
  S.onboardingCompleted = j.onboardingCompleted;
  if (j.onboardingDismissed !== undefined) S.onboardingDismissed = j.onboardingDismissed;
  if (j.ownerSessionEpoch !== undefined) S.ownerSessionEpoch = j.ownerSessionEpoch;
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
      connectionState: a.connectionState || connectionStateOf(a),
      lastSeenAt: a.lastSeenAt,
      lastInitializeAt: a.lastInitializeAt || null,
      lastReadAt: a.lastReadAt || null,
      lastWriteAt: a.lastWriteAt || null,
      verifiedAt: a.verifiedAt || null,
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
  else delete S.extraBlockPatterns;
  if (j.extraBlockLiterals) S.extraBlockLiterals = j.extraBlockLiterals;
  if (j.builtinBlockLabels) S.builtinBlockLabels = j.builtinBlockLabels;
  if (j.defaultRules !== undefined) S.defaultRules = j.defaultRules;
  if (j.mandatoryRules !== undefined) S.mandatoryRules = j.mandatoryRules;
  ensureSectionEntries(S);
  initSections();
  return S;
}
function loadStatus(mode) {
  var url = "/setup/status";
  if (mode === "boot") url = "/setup/status?boot=1";
  else if (mode === true) url = "/setup/status?lite=1";
  else if (typeof mode === "string" && mode.indexOf("preview:") === 0) url = "/setup/status?preview=" + encodeURIComponent(mode.slice(8));
  return fetch(url).then(function (r) {
    if (r.status === 401) {
      return r.json().catch(function () { return null; }).then(function (j) {
        if (j && j.loginCsrfToken) setLoginCsrf(j.loginCsrfToken);
        if (j && j.error === "session_expired") {
          handleSessionExpired({ status: 401, json: j });
        } else {
          S = null; currentConfigVersion = null; currentCsrfToken = null; renderBoot();
        }
        return null;
      });
    }
    if (r.status === 503) {
      return r.json().catch(function () { return null; }).then(function (j) {
        $("boot-loading").hidden = true;
        showMsg((j && (j.message || j.error)) || "設定に問題があるため管理操作を一時停止しています。オーナートークンで診断を確認してください。", true);
        return null;
      });
    }
    if (!r.ok) {
      return r.json().catch(function () { return null; }).then(function (j) {
        showMsg((j && (j.message || j.error)) || "サーバーの状態を読み込めませんでした。", true);
        return null;
      });
    }
    return r.json().then(function (j) { return mergeStatus(j); });
  });
}
function copyText(text, btn, feedbackEl) {
  function clearFeedback() {
    if (feedbackEl) {
      feedbackEl.textContent = "";
      feedbackEl.hidden = true;
    }
  }
  function onSuccess() {
    clearFeedback();
    if (!btn) return;
    var orig = btn.getAttribute("data-orig-label");
    if (!orig) { orig = btn.textContent; btn.setAttribute("data-orig-label", orig); }
    btn.textContent = "コピーしました";
    setTimeout(function () {
      if (btn.isConnected && btn.getAttribute("aria-busy") !== "true") {
        btn.textContent = orig;
        btn.removeAttribute("data-orig-label");
      }
    }, 1600);
  }
  function onFailure() {
    var msg = "クリップボードへコピーできませんでした。上の枠の文字を手動で選択してコピーしてください。";
    if (feedbackEl) {
      feedbackEl.textContent = msg;
      feedbackEl.className = "msg err copy-err";
      feedbackEl.setAttribute("role", "alert");
      feedbackEl.hidden = false;
      feedbackEl.tabIndex = -1;
      feedbackEl.focus();
    } else {
      showMsg(msg, true, true);
    }
  }
  if (navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
    navigator.clipboard.writeText(text).then(onSuccess, onFailure);
    return;
  }
  var ta = el("textarea");
  ta.value = text;
  ta.style.position = "fixed";
  ta.style.opacity = "0";
  document.body.appendChild(ta);
  ta.select();
  var ok = false;
  try { ok = !!document.execCommand("copy"); } catch (e) { ok = false; }
  document.body.removeChild(ta);
  if (ok) onSuccess();
  else onFailure();
}
function fmtTime(iso) { if (!iso) return "未接続"; var d = new Date(iso); return d.toLocaleString("ja-JP"); }

$("login-form").addEventListener("submit", function (ev) {
  ev.preventDefault();
  var b = $("login-btn");
  var tok = $("tok").value;
  var loginCsrf = $("login-csrf") ? $("login-csrf").value : "";
  $("login-err").hidden = true;
  withBusy(b, "開いています…", function () {
    return api("/setup/login?boot=1", { token: tok }, { csrfToken: loginCsrf, skipExpiredHandler: true }).then(function (r) {
      if (r.status === 503) {
        showMsg(errText(r, "設定に問題があるため開けません。オーナートークンで診断を確認してください。"), true);
        return;
      }
      if (r.status !== 200 || !r.json) {
        $("login-err").textContent = r.status === 401 ? "オーナートークンが違います。" : errText(r, "開けませんでした。ページを再読み込みしてからもう一度お試しください。");
        $("login-err").hidden = false;
        return;
      }
      if (typeof r.json.csrfToken === "string" && r.json.csrfToken) {
        currentCsrfToken = r.json.csrfToken;
      }
      hideMsg();
      if (r.json.status) {
        mergeStatus(r.json.status);
        $("tok").value = "";
        renderBoot();
        restoreDrafts();
        return;
      }
      return loadStatus("boot").then(function () { $("tok").value = ""; renderBoot(); restoreDrafts(); });
    });
  });
});

/* ---------- boot / mode ---------- */
function isOnboardingEnteredAdmin() {
  if (!S) return false;
  if (S.onboardingDismissed === true || S.onboardingCompleted === true) return true;
  return !!(S.onboarding && (S.onboarding.status === "completed" || S.onboarding.status === "skipped"));
}
function renderTopActions() {
  var ta = $("top-actions"); ta.textContent = "";
  if (!S) return;
  ta.className = "row-flex";
  if (isOnboardingEnteredAdmin() && !$("wizard").hidden) {
    var backAdm = el("button", "btn-quiet", "設定と管理へ戻る"); backAdm.type = "button";
    backAdm.addEventListener("click", function () { hideMsg(); showAdmin(); });
    ta.appendChild(backAdm);
  }
  var b = el("button", "btn-quiet", "サインアウト"); b.type = "button";
  b.addEventListener("click", function () {
    withBusy(b, "サインアウト中…", function () {
      return api("/setup/logout", {}).then(function (r) {
        if (r.status !== 200 || !r.json) {
          if (r.status !== 401) showMsg(errText(r, "サインアウトに失敗しました。ページを再読み込みしてからもう一度お試しください。"), true, true);
          return;
        }
        if (r.json.loginCsrfToken) setLoginCsrf(r.json.loginCsrfToken);
        S = null; currentConfigVersion = null; currentCsrfToken = null; savedDrafts = null;
        hideConflictBanner(); hideMsg(); renderBoot();
      });
    });
  });
  ta.appendChild(b);
}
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
  if (isOnboardingEnteredAdmin()) { showAdmin(); } else { showWizard(1); }
}

/* ---------- wizard ---------- */
function showWizard(step) {
  $("admin").hidden = true; $("wizard").hidden = false; renderTopActions(); gotoStep(step || W.step || 1);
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
  else if (n === 2) { renderConnect(); startPoll("lite"); }
  else if (n === 3) { stopPoll(); initSections(); renderMatrix($("matrix-wrap")); syncPresetRadios(); }
  else if (n === 4) {
    renderAct();
    startPoll("onboarding");
  }
  window.scrollTo(0, 0);
}
function startPoll(kind) {
  stopPoll();
  W.poll = setInterval(function () {
    if (W.pendingCount > 0) return;
    if (kind === "onboarding") {
      pollOnboardingState();
      return;
    }
    var mode = kind === "lite" ? true : false;
    loadStatus(mode).then(function (loaded) {
      if (!S) return;
      if (W.step === 2) {
        if (loaded) {
          setFieldError($("step2-err"), null, "");
          updateBadges();
        } else {
          showStep2RetryError();
        }
      }
    }, function () {
      if (W.step === 2) showStep2RetryError();
    });
  }, 3000);
}
function stopPoll() { if (W.poll) { clearInterval(W.poll); W.poll = null; } }
function showStep2RetryError() {
  var box = $("step2-err");
  if (!box) return;
  box.textContent = "";
  box.appendChild(el("span", null, "接続状態の取得に失敗しました。"));
  var retry = el("button", "btn-quiet", "再試行"); retry.type = "button"; retry.style.marginLeft = "10px";
  retry.addEventListener("click", function () {
    withBusy(retry, "確認中…", function () {
      return loadStatus(true).then(function (ok) {
        if (ok) { setFieldError(box, null, ""); updateBadges(); }
      });
    });
  });
  box.appendChild(retry);
  box.hidden = false;
}

/* Step 1 */
function isLockedAgent(a) { return !!(a && (connectionStateOf(a) !== "not_connected" || a.bearerConfigured)); }
function updateStep1NextButton() {
  var chosen = selectedAgents();
  var nextBtn = $("to-step2");
  if (nextBtn) nextBtn.disabled = chosen.length === 0;
  if (chosen.length > 0) setFieldError($("step1-err"), null, "");
}
function renderStep1() {
  var list = $("preset-list"); list.textContent = "";
  setFieldError($("custom-err"), $("custom-id"), "");
  setFieldError($("step1-err"), null, "");
  PRESETS.forEach(function (p) {
    var existing = agentById(p.id);
    var locked = isLockedAgent(existing);
    var lab = el("label", "checkcard");
    var cb = document.createElement("input"); cb.type = "checkbox"; cb.value = p.id;
    if (locked) {
      cb.checked = true;
      cb.disabled = true;
      W.selected[p.id] = true;
    } else if (W.selected[p.id] !== undefined) {
      cb.checked = !!W.selected[p.id];
    } else {
      cb.checked = !!existing;
      W.selected[p.id] = cb.checked;
    }
    cb.addEventListener("change", function () {
      W.selected[p.id] = cb.checked;
      updateStep1NextButton();
    });
    var span = el("span");
    span.appendChild(el("span", "t", p.label));
    span.appendChild(el("span", "tag", authKindLabel(p.kind)));
    if (existing) {
      var st = connectionStateOf(existing);
      span.appendChild(el("span", "tag", st !== "not_connected" ? connectionBadgeLabel(st) : existing.bearerConfigured ? "キー発行済み" : "登録済み"));
    }
    lab.appendChild(cb); lab.appendChild(span); list.appendChild(lab);
  });
  S.agents.forEach(function (a) {
    var known = PRESETS.some(function (p) { return p.id === a.id; });
    if (known) return;
    var locked = isLockedAgent(a);
    var lab = el("label", "checkcard");
    var cb = document.createElement("input"); cb.type = "checkbox"; cb.value = a.id;
    if (locked) {
      cb.checked = true;
      cb.disabled = true;
      W.selected[a.id] = true;
    } else {
      if (W.selected[a.id] === undefined) W.selected[a.id] = true;
      cb.checked = !!W.selected[a.id];
      cb.addEventListener("change", function () {
        W.selected[a.id] = cb.checked;
        updateStep1NextButton();
      });
    }
    var span = el("span");
    span.appendChild(el("span", "t", agentLabel(a)));
    span.appendChild(el("span", "tag", "カスタム役割"));
    span.appendChild(el("span", "tag", authKindLabel(a.authKind)));
    var st = connectionStateOf(a);
    span.appendChild(el("span", "tag", st !== "not_connected" ? connectionBadgeLabel(st) : a.bearerConfigured ? "キー発行済み" : "登録済み"));
    lab.appendChild(cb); lab.appendChild(span); list.appendChild(lab);
  });
  updateStep1NextButton();
}
function selectedAgents() {
  var out = [];
  PRESETS.forEach(function (p) {
    var a = agentById(p.id);
    if (a && (isLockedAgent(a) || W.selected[p.id] === true)) out.push(a);
    else if (!a && W.selected[p.id] === true) out.push({ id: p.id, label: p.label, authKind: p.kind, read: [], write: [] });
  });
  S.agents.forEach(function (a) {
    if (PRESETS.some(function (p) { return p.id === a.id; })) return;
    if (isLockedAgent(a) || W.selected[a.id] === true) out.push(a);
  });
  return out;
}
$("custom-id").addEventListener("input", function () { setFieldError($("custom-err"), $("custom-id"), ""); });
$("custom-add").addEventListener("click", function () {
  var idInput = $("custom-id");
  var id = idInput.value.trim(); var label = $("custom-label").value.trim(); var kind = $("custom-kind").value;
  if (!/^[a-z0-9][a-z0-9-]*$/.test(id)) {
    setFieldError($("custom-err"), idInput, "識別名は英小文字・数字・ハイフンで入力してください（例: cursor, reviewer）。", true);
    return;
  }
  setFieldError($("custom-err"), idInput, "");
  withBusy($("custom-add"), "追加中…", function () {
    return runAfterQueue(function () {
      var item = { id: id, authKind: kind };
      if (label) item.label = label;
      return apiConfig("/setup/agents?lite=1", { add: item }).then(function (r) {
        if (r.status !== 200 || !r.json) { handleConfigFailure(r, "追加できませんでした。", $("custom-err"), idInput); return; }
        hideConflictBanner();
        W.selected[id] = true;
        mergeStatus(r.json); idInput.value = ""; $("custom-label").value = ""; renderStep1(); showMsg((label || id) + " を一覧に追加しました。");
      });
    });
  });
});
$("to-step2").addEventListener("click", function () {
  var chosen = selectedAgents();
  if (chosen.length === 0) {
    setFieldError($("step1-err"), null, "つなぐAIまたはカスタム役割を1つ以上選んでください。", true);
    return;
  }
  setFieldError($("step1-err"), null, "");
  var chosenMap = {};
  chosen.forEach(function (a) { chosenMap[a.id] = true; });
  var targets = chosen.filter(function (a) { return !agentById(a.id); });
  var removals = S.agents.filter(function (a) { return !chosenMap[a.id] && !isLockedAgent(a); }).map(function (a) { return a.id; });
  hideMsg();
  if (targets.length === 0 && removals.length === 0) { gotoStep(2); return; }
  // Optimistic transition: update local state (no permissions by default per spec §3.G)
  // and move to Step 2 immediately while syncing in one lite request.
  var prevAgents = S.agents.slice();
  var prevKnown = (S.knownSections || []).slice();
  if (removals.length > 0) {
    var rmSet = {};
    removals.forEach(function (id) { rmSet[id] = true; });
    S.agents = S.agents.filter(function (a) { return !rmSet[a.id]; });
  }
  targets.forEach(function (a) {
    S.agents.push({
      id: a.id,
      label: a.label || a.id,
      authKind: a.authKind,
      bearerConfigured: false,
      tokenEpoch: 0,
      read: [],
      write: [],
      connectionState: "not_connected",
      lastSeenAt: null,
      lastInitializeAt: null,
      lastReadAt: null,
      lastWriteAt: null,
      verifiedAt: null,
      connected: false,
      sharedRecorded: false,
      sharedLastAt: null
    });
  });
  ensureSectionEntries(S);
  initSections();
  queueSave(function () {
    var reqBody = {};
    if (removals.length > 0) reqBody.remove = removals;
    if (targets.length > 0) reqBody.add = targets.map(function (a) { return { id: a.id, label: a.label, authKind: a.authKind }; });
    return apiConfig("/setup/agents?lite=1", reqBody).then(function (r) {
      if (r.status !== 200 || !r.json) {
        handleConfigFailure(r, "AIの登録を保存できませんでした。もう一度お試しください。");
        return false;
      }
      hideConflictBanner();
      mergeStatus(r.json);
      if (W.step === 2) updateBadges();
      return true;
    });
  }, function () {
    S.agents = prevAgents;
    S.knownSections = prevKnown;
    ensureSectionEntries(S);
    initSections();
    gotoStep(1);
  });
  gotoStep(2);
});

/* Step 2 */
function renderConnect() {
  var wrap = $("connect-list"); wrap.textContent = "";
  setFieldError($("step2-err"), null, "");
  var list = selectedAgents();
  if (list.length === 0) list = S.agents;
  list.forEach(function (item, idx) {
    var a = agentById(item.id) || item;
    var state = connectionStateOf(a);
    var d = el("details", "agent"); if (idx === 0) d.open = true;
    var sum = el("summary");
    sum.appendChild(document.createTextNode(agentLabel(a)));
    sum.appendChild(el("span", "tag", authKindLabel(a.authKind)));
    var badge = el("span", connectionBadgeClass(state), connectionBadgeLabel(state));
    badge.setAttribute("data-badge", a.id); badge.style.marginLeft = "8px"; sum.appendChild(badge);
    d.appendChild(sum);
    var inner = el("div", "in");
    var metaSlot = el("div"); metaSlot.setAttribute("data-meta", a.id);
    metaSlot.appendChild(renderActivityMeta(a));
    inner.appendChild(metaSlot);
    if (a.authKind === "bearer") buildBearerBlock(inner, a); else buildOAuthBlock(inner, a);
    d.appendChild(inner); wrap.appendChild(d);
  });
}
function updateBadges() {
  S.agents.forEach(function (a) {
    var state = connectionStateOf(a);
    var b = document.querySelector('[data-badge="' + a.id + '"]');
    if (b) { b.textContent = connectionBadgeLabel(state); b.className = connectionBadgeClass(state); }
    var m = document.querySelector('[data-meta="' + a.id + '"]');
    if (m) { m.textContent = ""; m.appendChild(renderActivityMeta(a)); }
  });
}
function buildOAuthBlock(inner, a) {
  var url = ORIGIN + "/mcp/" + a.id;
  inner.appendChild(el("p", "kv", "このAI専用の接続URL（他のAIには使い回せません）"));
  var pre = el("pre", "code", url); inner.appendChild(pre);
  var btn = el("button", "btn-sub", "接続URLをコピー");
  var copyErr = el("p", "msg err copy-err"); copyErr.hidden = true;
  btn.type = "button"; btn.addEventListener("click", function () { copyText(url, btn, copyErr); });
  inner.appendChild(btn);
  inner.appendChild(copyErr);
  var preset = null; PRESETS.forEach(function (p) { if (p.id === a.id) preset = p; });
  var steps = preset && preset.steps ? preset.steps : ["AIアプリのMCP接続設定を開く", "上の接続URLを貼り付けて追加する", "開いた画面で承認する"];
  var ol = el("ol", "howto");
  steps.forEach(function (s) { ol.appendChild(el("li", null, s)); });
  inner.appendChild(ol);
}
function bearerGuideFor(a) {
  if (a.id === "claude-code") return { lead: "ターミナルで実行してください（キーの再表示はできません）", copy: "コマンドをコピー", gen: "接続コマンドを発行する" };
  if (a.id === "gemini-cli") return { lead: "~/.gemini/settings.json に追加してください（キーの再表示はできません）", copy: "設定JSONをコピー", gen: "設定JSONを発行する" };
  return { lead: "接続先に設定してください（キーの再表示はできません）", copy: "接続情報をコピー", gen: "接続キーを発行する" };
}
function buildBearerBlock(inner, a) {
  var slot = el("div"); slot.setAttribute("data-snippet", a.id);
  var guide = bearerGuideFor(a);
  if (a.bearerConfigured) {
    inner.appendChild(el("p", "kv", "接続キーは登録済みです。設定済みの環境ではそのまま使えます。"));
    var re = el("button", "btn-quiet", "接続キーを再発行する"); re.type = "button";
    re.addEventListener("click", function () { issueToken(a, slot, re); });
    inner.appendChild(re);
  } else {
    var gen = el("button", "btn-sub", guide.gen); gen.type = "button";
    gen.addEventListener("click", function () { issueToken(a, slot, gen); });
    inner.appendChild(gen);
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
  var live = agentById(a.id) || a;
  var replaceExisting = !!live.bearerConfigured;
  if (replaceExisting) {
    if (!window.confirm(agentLabel(live) + " の接続キーを再発行しますか？現在設定されている接続はすぐ使えなくなります。")) return Promise.resolve();
  }
  var guide = bearerGuideFor(live);
  var issued = false;
  return withBusy(triggerBtn, "発行中…", function () {
    return runAfterQueue(function () {
      var rnd = new Uint8Array(32); crypto.getRandomValues(rnd);
      var b64 = btoa(String.fromCharCode.apply(null, rnd)).replace(/\\+/g, "-").replace(/\\//g, "_").replace(/=+$/, "");
      var token = "ctxb_" + live.id + "_" + b64;
      return crypto.subtle.digest("SHA-256", new TextEncoder().encode(token)).then(function (buf) {
        var hex = Array.prototype.map.call(new Uint8Array(buf), function (x) { return ("0" + x.toString(16)).slice(-2); }).join("");
        var body = { agentId: live.id, tokenSha256: hex };
        if (replaceExisting) body.replaceExisting = true;
        return apiConfig("/setup/token-hash?lite=1", body).then(function (r) {
          if (r.status !== 200 || !r.json) { handleConfigFailure(r, "接続キーの登録に失敗しました。"); return; }
          hideConflictBanner();
          issued = true;
          mergeStatus(r.json);
          slot.textContent = "";
          slot.style.marginTop = "10px";
          slot.appendChild(el("p", "kv", guide.lead));
          var snip = snippetFor(live, token);
          var pre = el("pre", "code", snip); slot.appendChild(pre);
          var btn = el("button", "btn-sub", guide.copy); btn.type = "button";
          var copyErr = el("p", "msg err copy-err"); copyErr.hidden = true;
          btn.addEventListener("click", function () { copyText(snip, btn, copyErr); });
          slot.appendChild(btn);
          slot.appendChild(copyErr);
        });
      });
    });
  }).then(function () {
    if (issued && triggerBtn && triggerBtn.isConnected) {
      triggerBtn.className = "btn-quiet";
      triggerBtn.textContent = $("admin").hidden ? "接続キーを再発行する" : "接続キーを再発行";
    }
  });
}
$("back-step1").addEventListener("click", function () { gotoStep(1); });
$("to-step3").addEventListener("click", function () { hideMsg(); gotoStep(3); });

/* ---------- sharing matrix (wizard step 3 + admin) ---------- */
function initSections() {
  var seen = { shared: 1, inbox: 1 };
  var custom = [];
  function push(n) { if (!n || seen[n] || n.indexOf("agent-") === 0) return; seen[n] = 1; custom.push(n); }
  if (S) {
    (S.knownSections || []).forEach(push);
    (S.sections || []).forEach(function (s) { push(s.name); });
  }
  W.sections = ["shared"].concat(custom, ["inbox"]);
}
function validateNewSectionName(name) {
  if (name.indexOf("agent-") === 0) {
    return "その名前はAI別の専用メモ用に予約されているため使えません。";
  }
  if (!/^[a-z0-9][a-z0-9-]*$/.test(name)) {
    return "メモ欄の名前は英小文字・数字・ハイフンで入力してください（例: work）。";
  }
  return null;
}
function makeMatrixHeaderCell(sec) {
  var th = document.createElement("th");
  if (sec === "shared") {
    th.appendChild(el("span", "th-main", "共有メモ"));
    th.appendChild(el("span", "th-sub", "AI同士で共有"));
  } else if (sec === "inbox") {
    th.appendChild(el("span", "th-main", "一時預かり"));
    th.appendChild(el("span", "th-sub", "AIは送るだけ・あなた専用"));
  } else {
    th.appendChild(el("span", "th-main", sec));
    th.appendChild(el("span", "th-sub", "追加した共有メモ"));
  }
  return th;
}
function makePrivateHeaderCell() {
  var th = document.createElement("th");
  th.appendChild(el("span", "th-main", "AI別の専用メモ"));
  th.appendChild(el("span", "th-sub", "そのAI本人だけ"));
  return th;
}
function buildMatrix(container, onSelectChange, draftSnapshot, newSecDefaultFn) {
  container.textContent = "";
  var draftByAgent = {};
  if (draftSnapshot && Array.isArray(draftSnapshot.agents)) {
    draftSnapshot.agents.forEach(function (p) { draftByAgent[p.id] = p; });
  }
  var knownInDraft = {};
  if (draftSnapshot && Array.isArray(draftSnapshot.knownSections)) {
    draftSnapshot.knownSections.forEach(function (s) { knownInDraft[s] = true; });
  }
  var scroll = el("div", "table-scroll");
  var table = el("table", "matrix");
  var thead = el("tr");
  thead.appendChild(el("th", null, "AI"));
  W.sections.forEach(function (sec) { thead.appendChild(makeMatrixHeaderCell(sec)); });
  thead.appendChild(makePrivateHeaderCell());
  table.appendChild(thead);
  S.agents.forEach(function (a) {
    var src = draftByAgent[a.id] || a;
    var tr = el("tr");
    tr.appendChild(el("td", null, agentLabel(a)));
    W.sections.forEach(function (sec) {
      var td = el("td");
      var sel = document.createElement("select");
      sel.setAttribute("data-agent", a.id); sel.setAttribute("data-section", sec);
      sel.setAttribute("aria-label", agentLabel(a) + " の " + sectionTitle(sec) + " の権限");
      var opts = sec === "inbox"
        ? [["write", "送るだけ"], ["none", "使わせない"]]
        : [["rw", "読み書き"], ["r", "読むだけ"], ["none", "見せない"]];
      opts.forEach(function (o) { var op = document.createElement("option"); op.value = o[0]; op.textContent = o[1]; sel.appendChild(op); });
      if (draftSnapshot && !knownInDraft[sec] && sec !== "shared" && sec !== "inbox" && newSecDefaultFn) {
        sel.value = newSecDefaultFn(a);
      } else if (sec === "inbox") {
        sel.value = src.write.indexOf("inbox") >= 0 ? "write" : "none";
      } else if (src.read.indexOf(sec) >= 0 && src.write.indexOf(sec) >= 0) {
        sel.value = "rw";
      } else if (src.read.indexOf(sec) >= 0) {
        sel.value = "r";
      } else {
        sel.value = "none";
      }
      if (onSelectChange) sel.addEventListener("change", onSelectChange);
      td.appendChild(sel); tr.appendChild(td);
    });
    tr.appendChild(el("td", "fixed-cell", "本人のみ読み書き"));
    table.appendChild(tr);
  });
  scroll.appendChild(table);
  container.appendChild(scroll);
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
  var isStandard = S.agents.length > 0;
  var isCareful = S.agents.length > 0;
  S.agents.forEach(function (a) {
    var sh = wrap.querySelector('select[data-agent="' + a.id + '"][data-section="shared"]');
    var ib = wrap.querySelector('select[data-agent="' + a.id + '"][data-section="inbox"]');
    if (!sh || !ib) return;
    if (ib.value !== "write") { isStandard = false; isCareful = false; }
    if (sh.value !== "rw") isStandard = false;
    if (sh.value !== "r") isCareful = false;
  });
  $("preset-radios").hidden = S.agents.length === 0;
  document.querySelectorAll('input[name="preset"]').forEach(function (r) {
    if (r.value === "standard") r.checked = isStandard;
    else if (r.value === "careful") r.checked = !isStandard && isCareful;
  });
}
function renderMatrix(container, draftSnapshot, newSecDefaultFn) {
  wizardMatrix = buildMatrix(container, syncPresetRadios, draftSnapshot, newSecDefaultFn);
}
function applyPreset(kind) {
  if (!wizardMatrix) return;
  var wrap = $("matrix-wrap");
  S.agents.forEach(function (a) {
    W.sections.forEach(function (sec) {
      var sel = wrap.querySelector('select[data-agent="' + a.id + '"][data-section="' + sec + '"]');
      if (!sel) return;
      if (sec === "inbox") sel.value = "write";
      else if (sec === "shared") sel.value = kind === "careful" ? "r" : "rw";
    });
  });
  syncPresetRadios();
}
document.querySelectorAll('input[name="preset"]').forEach(function (r) {
  r.addEventListener("change", function () { applyPreset(r.value); });
});
function insertCustomSection(name) {
  if (W.sections.indexOf(name) >= 0) return;
  var ibIdx = W.sections.indexOf("inbox");
  if (ibIdx >= 0) W.sections.splice(ibIdx, 0, name);
  else W.sections.push(name);
}
$("new-section").addEventListener("input", function () { setFieldError($("new-section-err"), $("new-section"), ""); });
$("add-section").addEventListener("click", function () {
  var inp = $("new-section");
  var name = inp.value.trim();
  var err = validateNewSectionName(name);
  if (err) { setFieldError($("new-section-err"), inp, err, true); return; }
  setFieldError($("new-section-err"), inp, "");
  var snap = wizardMatrix ? wizardMatrix.collect() : null;
  insertCustomSection(name);
  inp.value = "";
  hideMsg();
  // Spec §3.G: new sections always start with no permissions for any AI.
  renderMatrix($("matrix-wrap"), snap, function () { return "none"; });
  syncPresetRadios();
});
$("back-step2").addEventListener("click", function () { gotoStep(2); });
$("to-step4").addEventListener("click", function () {
  if (!wizardMatrix) return;
  var body = wizardMatrix.collect();
  hideMsg();
  setFieldError($("step3-err"), null, "");
  var snapshot = S.agents.map(function (a) { return { id: a.id, read: a.read.slice(), write: a.write.slice() }; });
  var prevKnown = (S.knownSections || []).slice();
  body.agents.forEach(function (p) {
    var a = agentById(p.id);
    if (a) { a.read = p.read.slice(); a.write = p.write.slice(); }
  });
  S.knownSections = body.knownSections.slice();
  ensureSectionEntries(S);
  initSections();
  queueSave(function () {
    return apiConfig("/setup/config?lite=1", body).then(function (r) {
      if (r.status !== 200 || !r.json) {
        handleConfigFailure(r, "共有の範囲を保存できませんでした。", $("step3-err"), null);
        return false;
      }
      hideConflictBanner();
      mergeStatus(r.json);
      return true;
    });
  }, function () {
    snapshot.forEach(function (p) {
      var a = agentById(p.id);
      if (a) { a.read = p.read; a.write = p.write; }
    });
    S.knownSections = prevKnown;
    ensureSectionEntries(S);
    initSections();
    gotoStep(3);
  });
  gotoStep(4);
});

/* ---------- wizard step 4: onboarding challenge verification ---------- */
function setChip(key) {
  W.chip = key;
  var chips = $("chips").children;
  for (var i = 0; i < chips.length; i++) chips[i].setAttribute("aria-pressed", chips[i].getAttribute("data-chip") === key ? "true" : "false");
  $("tmpl").value = TEMPLATES[key].body;
  updateStep4PromptsFromLocal();
}
function updateStep4PromptsFromLocal() {
  if (W.challenge && W.challengeTag) {
    var target = W.actTarget;
    var secLabel = target === "shared"
      ? "共有メモ（section: shared）"
      : target === "inbox"
        ? "一時預かり（section: inbox）"
        : "メモ欄「" + target + "」（section: " + target + "）";
    var body = ($("tmpl").value || "").trim();
    var line = "確認コード " + W.challengeTag + " を省略せずそのまま remember に含めてください。";
    $("act1-prompt").textContent = body
      ? "ctxbase の " + secLabel + " に次を覚えておいてください。\\n" + line + "\\n\\n" + body + "\\n" + W.challengeTag
      : "ctxbase の " + secLabel + " に接続確認の記録を1件残してください。\\n" + line + "\\n\\n接続確認メモ " + W.challengeTag;
    $("act2-prompt").textContent = TEMPLATES[W.chip].ask + "（または確認コード " + W.challengeCode + " を検索して内容を教えてください）";
  } else {
    $("act1-prompt").textContent = "確認文を作成しています…";
    $("act2-prompt").textContent = TEMPLATES[W.chip].ask;
  }
}
$("tmpl").addEventListener("input", updateStep4PromptsFromLocal);
function pickPreferredAgent(pool) {
  for (var i = 0; i < pool.length; i++) if (connectionStateOf(pool[i]) === "connected_unverified") return pool[i];
  for (var j = 0; j < pool.length; j++) if (connectionStateOf(pool[j]) === "verified") return pool[j];
  for (var k = 0; k < pool.length; k++) if (pool[k].bearerConfigured) return pool[k];
  return pool[0] || null;
}
function writableSectionsForAgent(a) {
  if (!a) return [];
  var out = [];
  if ((a.write || []).indexOf("shared") >= 0) out.push("shared");
  (a.write || []).forEach(function (s) {
    if (s !== "shared" && s !== "inbox" && out.indexOf(s) < 0) out.push(s);
  });
  if ((a.write || []).indexOf("inbox") >= 0) out.push("inbox");
  return out;
}
function populateStep4Selectors() {
  var senderSel = $("act-sender");
  var sectionSel = $("act-section");
  senderSel.textContent = "";
  sectionSel.textContent = "";
  var writableAgents = S.agents.filter(function (a) { return writableSectionsForAgent(a).length > 0; });
  if (writableAgents.length === 0) {
    var op0 = document.createElement("option"); op0.value = ""; op0.textContent = "書き込みできるAIがありません";
    senderSel.appendChild(op0);
    senderSel.disabled = true;
    sectionSel.disabled = true;
    W.actSender = null;
    W.actTarget = "shared";
    return false;
  }
  senderSel.disabled = false;
  sectionSel.disabled = false;
  writableAgents.forEach(function (a) {
    var op = document.createElement("option");
    op.value = a.id;
    op.textContent = agentLabel(a) + "（" + connectionBadgeLabel(connectionStateOf(a)) + "）";
    senderSel.appendChild(op);
  });
  var chosenSender = (W.actSender && writableAgents.find(function (a) { return a.id === W.actSender.id; })) || pickPreferredAgent(writableAgents);
  W.actSender = chosenSender;
  senderSel.value = chosenSender.id;

  var secs = writableSectionsForAgent(chosenSender);
  secs.forEach(function (s) {
    var op = document.createElement("option");
    op.value = s;
    op.textContent = sectionTitle(s);
    sectionSel.appendChild(op);
  });
  if (secs.indexOf(W.actTarget) < 0) W.actTarget = secs[0];
  sectionSel.value = W.actTarget;
  return true;
}
function renderAct() {
  setFieldError($("step4-err"), null, "");
  setFieldError($("act1-copy-err"), null, "");
  setFieldError($("act2-copy-err"), null, "");
  setFieldError($("act3-copy-err"), null, "");
  var chips = $("chips"); chips.textContent = "";
  Object.keys(TEMPLATES).forEach(function (key) {
    var b = el("button", "chip", TEMPLATES[key].label); b.type = "button"; b.setAttribute("data-chip", key);
    b.setAttribute("aria-pressed", key === W.chip ? "true" : "false");
    b.addEventListener("click", function () { setChip(key); });
    chips.appendChild(b);
  });
  $("tmpl").value = TEMPLATES[W.chip].body;
  $("act3-prompt").textContent = "ctxbase に次を覚えておいてください: APIキー sk-proj-1234567890abcdefghijklmnop";
  var hasWriter = populateStep4Selectors();
  if (!hasWriter) {
    W.challenge = null; W.challengePrompt = ""; W.challengeCode = ""; W.challengeTag = "";
    $("act1-target").textContent = "書き込み権限のあるAIがありません。前の画面に戻って共有の範囲を設定してください。";
    $("act1-prompt").textContent = "";
    $("act1-expiry").textContent = "";
    $("act1-copy").disabled = true;
    renderOnboardingUi();
    return;
  }
  $("act1-copy").disabled = false;
  createChallengeForSelection();
}
function createChallengeForSelection(triggerBtn) {
  if (!W.actSender || !W.actTarget) return Promise.resolve();
  setFieldError($("step4-err"), null, "");
  var loadingBox = $("act1-loading");
  loadingBox.textContent = "";
  loadingBox.appendChild(busyLine("今回の確認文を作成しています…"));
  loadingBox.hidden = false;
  var run = function () {
    return runAfterQueue(function () {
      if (W.step !== 4 || !W.actSender || !W.actTarget) {
        loadingBox.hidden = true;
        return;
      }
      return api("/setup/onboarding/challenge", {
        senderAgentId: W.actSender.id,
        targetSection: W.actTarget,
        templateText: $("tmpl").value
      }).then(function (r) {
        loadingBox.hidden = true;
        if (r.status !== 200 || !r.json) {
          W.challenge = null; W.challengeCode = ""; W.challengeTag = "";
          showStep4ErrorWithRetry(errText(r, "確認文の作成に失敗しました。"), function () { createChallengeForSelection(); });
          renderOnboardingUi();
          return;
        }
        W.challenge = r.json;
        W.challengePrompt = r.json.promptText || "";
        W.challengeCode = r.json.verificationCode || "";
        W.challengeTag = r.json.verificationTag || "";
        $("act1-prompt").textContent = W.challengePrompt;
        $("act1-expiry").textContent = "有効期限: " + fmtTime(r.json.expiresAt);
        $("act2-single-confirm").checked = false;
        updateStep4PromptsFromLocal();
        return pollOnboardingState();
      });
    });
  };
  return triggerBtn ? withBusy(triggerBtn, "作成中…", run) : run();
}
function showStep4ErrorWithRetry(message, retryFn) {
  var box = $("step4-err");
  box.textContent = "";
  box.appendChild(el("span", null, message));
  if (retryFn) {
    var btn = el("button", "btn-quiet", "再試行"); btn.type = "button"; btn.style.marginLeft = "10px";
    btn.addEventListener("click", function () { retryFn(); });
    box.appendChild(btn);
  }
  box.hidden = false;
  box.tabIndex = -1;
  box.focus();
}
function pollOnboardingState(triggerBtn) {
  var run = function () {
    return fetch("/setup/onboarding").then(function (r) {
      if (r.status === 401) {
        return r.json().catch(function () { return null; }).then(function (j) {
          if (j && j.error === "session_expired") handleSessionExpired({ status: 401, json: j });
          else showStep4ErrorWithRetry("認証に失敗しました。ページを再読み込みしてサインインし直してください。");
          return null;
        });
      }
      if (!r.ok) {
        return r.json().catch(function () { return null; }).then(function (j) {
          showStep4ErrorWithRetry((j && (j.message || j.error)) || "確認状態の取得に失敗しました。", function () { pollOnboardingState(); });
          return null;
        });
      }
      return r.json().then(function (j) {
        if (j && typeof j.csrfToken === "string" && j.csrfToken) currentCsrfToken = j.csrfToken;
        W.onboardingState = j;
        if (j && Array.isArray(j.agents) && S) {
          S.agents = j.agents;
        }
        renderOnboardingUi();
        return j;
      });
    }, function () {
      showStep4ErrorWithRetry("サーバーと通信できませんでした。通信状況を確認して再試行してください。", function () { pollOnboardingState(); });
      return null;
    });
  };
  return triggerBtn ? withBusy(triggerBtn, "確認中…", run) : run();
}
function renderOnboardingUi() {
  var st = W.onboardingState;
  var ch = st && st.challenge ? st.challenge : null;
  var allUnconnected = st ? !!st.allAgentsUnconnected : (S.agents.length === 0 || S.agents.every(function (a) { return connectionStateOf(a) === "not_connected"; }));
  $("step4-unconnected-note").hidden = !allUnconnected;
  $("exit-unconnected").hidden = !allUnconnected;
  $("skip-finish").hidden = allUnconnected;

  var sender = W.actSender ? (agentById(W.actSender.id) || W.actSender) : null;
  var target = W.actTarget;
  $("act1-target").textContent = sender
    ? agentLabel(sender) + " に下の確認文をコピーして送ってください（" + sectionTitle(target) + " に書き込みます）。"
    : "書き込み権限のあるAIがありません。前の画面に戻って共有の範囲を設定してください。";

  var b1 = $("act1-badge");
  var b2 = $("act2-badge");
  var wrap = $("act1-preview");
  wrap.textContent = "";

  var writeConfirmed = !!(ch && ch.writeConfirmed);
  var expired = !!(ch && ch.expired);
  var readbackMode = ch ? ch.readbackMode : (target === "inbox" ? "not_required_inbox" : (W.challenge ? W.challenge.readbackMode : "single_agent_manual"));
  var readbackConfirmed = !!(ch && ch.readbackConfirmed);
  var receiverIds = ch && Array.isArray(ch.receiverAgentIds) ? ch.receiverAgentIds : (W.challenge && Array.isArray(W.challenge.receiverAgentIds) ? W.challenge.receiverAgentIds : []);
  var receiver = receiverIds.length > 0 ? agentById(receiverIds[0]) : null;

  if (expired) {
    b1.className = "badge ng"; b1.textContent = "期限切れ";
    var expBox = el("div", "msg err");
    expBox.appendChild(el("p", "kv", "この確認文の有効期限が切れました。新しい確認文を作り直してもう一度送ってください。"));
    var reBtn = el("button", "btn-sub", "新しい確認文を作る"); reBtn.type = "button";
    reBtn.addEventListener("click", function () { createChallengeForSelection(reBtn); });
    expBox.appendChild(reBtn);
    wrap.appendChild(expBox);
  } else if (writeConfirmed) {
    b1.className = "badge ok";
    b1.textContent = ch.writeMethod === "visual_fallback" ? "目視で確定済み" : "書き込み確認済み";
    if (ch.writeEntry) {
      wrap.appendChild(renderEntryCard(ch.writeEntry));
    }
    wrap.appendChild(el("p", "kv", ch.writeMethod === "visual_fallback"
      ? "届いた記録を目視で確定しました。"
      : "今回の確認コードと出所（" + senderNameFor(ch.senderAgentId) + "）で書き込みを確認しました。"));
  } else {
    b1.className = "badge warn"; b1.textContent = "書き込み待ち";
    var cands = ch && Array.isArray(ch.fallbackCandidates) ? ch.fallbackCandidates : [];
    if (cands.length > 0) {
      wrap.appendChild(el("p", "kv", "確認コードを含まない新規記録が届いています。今回の確認で送った記録であれば、下のボタンで1クリック確定できます。"));
      cands.forEach(function (cand) {
        wrap.appendChild(renderEntryCard(cand));
        var fbBtn = el("button", "btn-sub btn-fallback-confirm", "この記録が届いています（確認済みにする）");
        fbBtn.type = "button";
        fbBtn.style.marginBottom = "12px";
        fbBtn.setAttribute("data-entry-id", cand.id);
        fbBtn.addEventListener("click", function () {
          setFieldError($("step4-err"), null, "");
          withBusy(fbBtn, "確定中…", function () {
            return api("/setup/onboarding/confirm-write", {
              challengeId: ch.challengeId,
              entryId: cand.id
            }).then(function (r) {
              if (r.status !== 200 || !r.json) {
                showStep4ErrorWithRetry(errText(r, "記録の確定に失敗しました。"));
                return;
              }
              W.onboardingState = r.json;
              if (Array.isArray(r.json.agents)) S.agents = r.json.agents;
              renderOnboardingUi();
            });
          });
        });
        wrap.appendChild(fbBtn);
      });
    } else {
      wrap.appendChild(el("p", "muted", "まだ今回の確認文による記録は届いていません。AIに送ると数秒後にここへ反映されます。"));
    }
  }

  var singleWrap = $("act2-single-wrap");
  var singleChk = $("act2-single-confirm");
  if (readbackMode === "not_required_inbox") {
    b2.className = writeConfirmed ? "badge ok" : "badge ng";
    b2.textContent = writeConfirmed ? "不要（書き込み確認済み）" : "読み戻し不要";
    $("act2-desc").textContent = "一時預かりはどのAIからも読み取れない構造のため、書き込み確認だけで確認済みにできます（読み戻し不要）。";
    $("act2-prompt").hidden = true; $("act2-copy").hidden = true; singleWrap.hidden = true;
  } else if (readbackMode === "other_agent") {
    b2.className = readbackConfirmed ? "badge ok" : "badge warn";
    b2.textContent = readbackConfirmed ? "読み戻し確認済み" : "読み戻し待ち";
    if (readbackConfirmed) {
      var who = ch.readbackAgentId ? senderNameFor(ch.readbackAgentId) : "別のAI";
      $("act2-desc").textContent = who + " からの読み戻しを確認しました。";
    } else {
      $("act2-desc").textContent = (receiver ? agentLabel(receiver) : "別のAI") + " を開いて下の質問文を送るか、共有メモの読み込み・確認コードの検索を行ってください。";
    }
    $("act2-prompt").hidden = false; $("act2-copy").hidden = false; singleWrap.hidden = true;
  } else {
    b2.className = readbackConfirmed ? "badge ok" : (writeConfirmed && singleChk.checked ? "badge ok" : "badge warn");
    b2.textContent = readbackConfirmed ? "確認済み" : (writeConfirmed && singleChk.checked ? "手動確認済み" : "新しい会話で確認");
    $("act2-desc").textContent = (sender ? agentLabel(sender) : "接続したAI") + " で新しい会話を開いて下の質問文を送り、記憶を読み戻せたことを確認してから下のチェックを入れてください。";
    $("act2-prompt").hidden = false; $("act2-copy").hidden = false;
    singleWrap.hidden = false;
    singleChk.disabled = !writeConfirmed || expired;
  }

  var canComplete = !allUnconnected && !expired && writeConfirmed && (
    readbackMode === "not_required_inbox" ||
    readbackConfirmed ||
    (readbackMode === "single_agent_manual" && singleChk.checked)
  );
  $("finish").disabled = !canComplete;
}
$("act-sender").addEventListener("change", function () {
  var a = agentById($("act-sender").value);
  if (!a) return;
  W.actSender = a;
  var secs = writableSectionsForAgent(a);
  var secSel = $("act-section");
  secSel.textContent = "";
  secs.forEach(function (s) {
    var op = document.createElement("option"); op.value = s; op.textContent = sectionTitle(s); secSel.appendChild(op);
  });
  W.actTarget = secs[0] || "shared";
  secSel.value = W.actTarget;
  createChallengeForSelection();
});
$("act-section").addEventListener("change", function () {
  W.actTarget = $("act-section").value;
  createChallengeForSelection();
});
$("act-refresh-challenge").addEventListener("click", function () { createChallengeForSelection($("act-refresh-challenge")); });
$("act1-recheck").addEventListener("click", function () { pollOnboardingState($("act1-recheck")); });
$("act2-single-confirm").addEventListener("change", renderOnboardingUi);
$("act1-copy").addEventListener("click", function () { copyText($("act1-prompt").textContent, $("act1-copy"), $("act1-copy-err")); });
$("act2-copy").addEventListener("click", function () { copyText($("act2-prompt").textContent, $("act2-copy"), $("act2-copy-err")); });
$("act3-copy").addEventListener("click", function () { copyText($("act3-prompt").textContent, $("act3-copy"), $("act3-copy-err")); });
$("back-step3").addEventListener("click", function () { gotoStep(3); });

function completeOnboarding(btn) {
  setFieldError($("step4-err"), null, "");
  var ch = W.onboardingState && W.onboardingState.challenge ? W.onboardingState.challenge : null;
  withBusy(btn, "完了しています…", function () {
    return runAfterQueue(function () {
      var body = {};
      if (ch && ch.challengeId) body.challengeId = ch.challengeId;
      if ($("act2-single-confirm") && $("act2-single-confirm").checked) body.confirmSingleAgentReadback = true;
      return apiConfig("/setup/onboarding/complete?lite=1", body).then(function (r) {
        if (r.status !== 200 || !r.json) {
          handleConfigFailure(r, "完了処理に失敗しました。", $("step4-err"), null);
          return;
        }
        hideConflictBanner();
        mergeStatus(r.json);
        hideMsg();
        showMsg("確認を完了しました。これからの記録や過去ログの保管は自動で進みます。");
        showAdmin();
      });
    });
  });
}
function skipOnboarding(btn, reason) {
  setFieldError($("step4-err"), null, "");
  withBusy(btn, "終了しています…", function () {
    return runAfterQueue(function () {
      return apiConfig("/setup/onboarding/skip?lite=1", { reason: reason }).then(function (r) {
        if (r.status !== 200 || !r.json) {
          handleConfigFailure(r, "終了処理に失敗しました。", $("step4-err"), null);
          return;
        }
        hideConflictBanner();
        mergeStatus(r.json);
        hideMsg();
        showMsg(reason === "unconnected_exit"
          ? "未接続のまま初回セットアップを終了しました（未確認）。接続したあとで確認を実行できます。"
          : "動作確認をスキップして管理画面へ移動しました（未確認）。いつでも確認を実行できます。");
        showAdmin();
      });
    });
  });
}
$("finish").addEventListener("click", function () { completeOnboarding($("finish")); });
$("skip-finish").addEventListener("click", function () { skipOnboarding($("skip-finish"), "skipped"); });
$("exit-unconnected").addEventListener("click", function () { skipOnboarding($("exit-unconnected"), "unconnected_exit"); });

/* ---------- admin ---------- */
function renderAdminOnboardingBanner() {
  var c = $("adm-onboarding-banner");
  if (!c) return;
  c.textContent = "";
  var ob = S && S.onboarding ? S.onboarding : null;
  if (ob && ob.status === "skipped") {
    c.hidden = false;
    var row = el("div", "row-between");
    var txt = el("div");
    txt.appendChild(el("h2", null, "初回の動作確認は未完了です（スキップ済み）"));
    txt.appendChild(el("p", "muted", "確認済みにはなっていません。AIをつないだら、最初の一往復を確認できます。"));
    row.appendChild(txt);
    var go = el("button", "btn-sub", "最初の一往復を確かめる"); go.type = "button";
    go.addEventListener("click", function () { showWizard(4); });
    row.appendChild(go);
    c.appendChild(row);
    return;
  }
  if (ob && ob.legacy) {
    var hasUnverified = (S.agents || []).some(function (a) { return connectionStateOf(a) !== "verified"; });
    if (hasUnverified) {
      c.hidden = false;
      var row2 = el("div", "row-between");
      var txt2 = el("div");
      txt2.appendChild(el("h2", null, "旧設定から移行済み（動作未確認のAIがあります）"));
      txt2.appendChild(el("p", "muted", "過去の記録だけでは確認済みになりません。必要に応じて最初の一往復を確認できます。"));
      row2.appendChild(txt2);
      var go2 = el("button", "btn-quiet", "動作を確認する"); go2.type = "button";
      go2.addEventListener("click", function () { showWizard(4); });
      row2.appendChild(go2);
      c.appendChild(row2);
      return;
    }
  }
  c.hidden = true;
}
function renderAllAdminSections() {
  renderAdminOnboardingBanner();
  renderAdminProposals();
  renderAdminPreview();
  renderAdminAgents();
  renderAdminMatrix();
  renderAdminHeader();
  renderAdminBlock();
  renderAdminRules();
  renderAdminMisc();
  renderAdminAudit();
  renderAdminSessions();
}
function showAdmin() {
  stopPoll();
  initSections();
  $("wizard").hidden = true; $("admin").hidden = false;
  renderTopActions();
  renderAllAdminSections();
  window.scrollTo(0, 0);
  if (S && S.lite) {
    loadStatus(false).then(function () {
      if (S && !$("admin").hidden) renderAllAdminSections();
    });
  }
}
var prevSelected = "shared";
function renderAdminPreview() {
  var c = $("adm-preview"); c.textContent = "";
  var top = el("div", "row-between");
  top.appendChild(el("h2", null, "最近の記録"));
  var reload = el("button", "btn-quiet", "表示を更新"); reload.type = "button";
  reload.addEventListener("click", function () {
    withBusy(reload, "更新中…", function () {
      return loadStatus(false).then(function () { if (S) renderAllAdminSections(); });
    });
  });
  top.appendChild(reload);
  c.appendChild(top);
  if (S.lite) {
    c.appendChild(busyLine("記録を読み込んでいます…"));
    return;
  }
  var sel = document.createElement("select"); sel.id = "prev-section"; sel.setAttribute("aria-label", "表示するメモ欄"); sel.style.maxWidth = "340px";
  var hasPrev = false;
  S.sections.forEach(function (s) {
    var op = document.createElement("option"); op.value = s.name; op.textContent = sectionOptionText(s, false);
    if (s.name === prevSelected) hasPrev = true;
    sel.appendChild(op);
  });
  if (hasPrev) sel.value = prevSelected;
  else if (S.sections.length > 0) prevSelected = sel.value = S.sections[0].name;
  c.appendChild(sel);
  var list = el("div"); list.style.marginTop = "12px"; c.appendChild(list);
  function draw() {
    prevSelected = sel.value;
    list.textContent = "";
    var sec = null; S.sections.forEach(function (s) { if (s.name === sel.value) sec = s; });
    if (sec && sec.header && sec.header.trim()) {
      var hd = el("details", "agent");
      hd.appendChild(el("summary", null, "冒頭のまとめを見る（" + sec.header.length + " 文字）"));
      var hdIn = el("div", "in");
      hdIn.appendChild(el("pre", "entry", sec.header));
      hd.appendChild(hdIn);
      list.appendChild(hd);
    }
    if (!sec || sec.recent.length === 0) { list.appendChild(el("p", "muted", "まだ追記された記録はありません。")); return; }
    sec.recent.forEach(function (e) { list.appendChild(renderEntryCard(e)); });
  }
  sel.addEventListener("change", draw); draw();
}
function renderAdminAgents() {
  var c = $("adm-agents"); c.textContent = "";
  c.appendChild(el("h2", null, "つないでいるAI"));
  if (S.agents.length === 0) {
    c.appendChild(el("p", "muted", "登録されているAIはありません。"));
  }
  S.agents.forEach(function (a) {
    var state = connectionStateOf(a);
    var box = el("div"); box.style.borderTop = "1px solid var(--divider)"; box.style.padding = "12px 0";
    var h = el("h3"); h.style.marginTop = "0";
    h.appendChild(document.createTextNode(agentLabel(a)));
    if (agentLabel(a) !== a.id) h.appendChild(el("span", "tag", a.id));
    h.appendChild(el("span", "tag", authKindLabel(a.authKind)));
    var badge = el("span", connectionBadgeClass(state), connectionBadgeLabel(state));
    badge.style.marginLeft = "8px"; h.appendChild(badge);
    box.appendChild(h);
    box.appendChild(renderActivityMeta(a));
    var row = el("div", "row-flex"); row.style.marginTop = "8px";
    var slot = el("div"); slot.setAttribute("data-snippet", a.id);
    var copyErr = el("p", "msg err copy-err"); copyErr.hidden = true;
    if (a.authKind === "bearer") {
      var re = el("button", "btn-quiet", a.bearerConfigured ? "接続キーを再発行" : "接続キーを発行"); re.type = "button";
      re.addEventListener("click", function () { issueToken(a, slot, re); });
      row.appendChild(re);
    } else {
      var urlBtn = el("button", "btn-quiet", "接続URLをコピー"); urlBtn.type = "button";
      urlBtn.addEventListener("click", function () { copyText(ORIGIN + "/mcp/" + a.id, urlBtn, copyErr); });
      row.appendChild(urlBtn);
    }
    var rv = el("button", "btn-danger", "接続を無効にする"); rv.type = "button";
    rv.addEventListener("click", function () {
      if (!window.confirm(agentLabel(a) + " の接続を無効にしますか？発行済みのキーや承認はすぐ使えなくなります。これまでの記録は消えません。")) return;
      withBusy(rv, "無効化中…", function () {
        return runAfterQueue(function () {
          return apiConfig("/setup/revoke?lite=1", { agentId: a.id }).then(function (r) {
            if (r.status !== 200 || !r.json) { handleConfigFailure(r, "接続を無効にできませんでした。"); return; }
            hideConflictBanner();
            mergeStatus(r.json); showMsg(agentLabel(a) + " の接続を無効にしました。"); renderAllAdminSections();
          });
        });
      });
    });
    row.appendChild(rv);
    var del = el("button", "btn-danger", "一覧から削除"); del.type = "button";
    del.addEventListener("click", function () {
      if (!window.confirm(agentLabel(a) + " を一覧から削除しますか？これまでの記録はそのまま残ります。")) return;
      withBusy(del, "削除中…", function () {
        return runAfterQueue(function () {
          return apiConfig("/setup/agents?lite=1", { remove: a.id }).then(function (r) {
            if (r.status !== 200 || !r.json) { handleConfigFailure(r, "削除できませんでした。"); return; }
            hideConflictBanner();
            mergeStatus(r.json); showMsg(agentLabel(a) + " を一覧から削除しました。"); renderAllAdminSections();
          });
        });
      });
    });
    row.appendChild(del);
    box.appendChild(row); box.appendChild(copyErr); box.appendChild(slot);
    c.appendChild(box);
  });
  var addDet = el("details", "agent"); addDet.style.margin = "8px 0 0";
  if (S.agents.length === 0) addDet.open = true;
  addDet.appendChild(el("summary", null, "AIやカスタム役割を追加する"));
  var addIn = el("div", "in");
  var row2 = el("div", "row-flex"); row2.style.marginTop = "8px";
  var idIn = document.createElement("input"); idIn.type = "text"; idIn.placeholder = "識別名（例: cursor, reviewer）"; idIn.setAttribute("aria-label", "追加するAIの識別名"); idIn.style.maxWidth = "220px";
  var labelIn = document.createElement("input"); labelIn.type = "text"; labelIn.placeholder = "表示名（省略可）"; labelIn.setAttribute("aria-label", "表示名（省略可）"); labelIn.style.maxWidth = "220px";
  var kindSel = document.createElement("select"); kindSel.setAttribute("aria-label", "接続方式");
  [["oauth", "ブラウザで承認"], ["bearer", "接続キー"]].forEach(function (o) { var op = document.createElement("option"); op.value = o[0]; op.textContent = o[1]; kindSel.appendChild(op); });
  var addBtn = el("button", "btn-sub", "追加する"); addBtn.type = "button";
  var addErr = el("p", "msg err"); addErr.setAttribute("role", "alert"); addErr.hidden = true; addErr.style.margin = "10px 0 0";
  idIn.addEventListener("input", function () { setFieldError(addErr, idIn, ""); });
  addBtn.addEventListener("click", function () {
    var id = idIn.value.trim();
    var label = labelIn.value.trim();
    if (!/^[a-z0-9][a-z0-9-]*$/.test(id)) { setFieldError(addErr, idIn, "識別名は英小文字・数字・ハイフンで入力してください（例: cursor, reviewer）。", true); return; }
    setFieldError(addErr, idIn, "");
    withBusy(addBtn, "追加中…", function () {
      return runAfterQueue(function () {
        var item = { id: id, authKind: kindSel.value };
        if (label) item.label = label;
        return apiConfig("/setup/agents?lite=1", { add: item }).then(function (r) {
          if (r.status !== 200 || !r.json) { handleConfigFailure(r, "追加できませんでした。", addErr, idIn); return; }
          hideConflictBanner();
          mergeStatus(r.json); showMsg((label || id) + " を追加しました（権限なし）。下の表で共有の範囲を設定してください。"); renderAllAdminSections();
        });
      });
    });
  });
  row2.appendChild(idIn); row2.appendChild(labelIn); row2.appendChild(kindSel); row2.appendChild(addBtn);
  addIn.appendChild(row2); addIn.appendChild(addErr); addDet.appendChild(addIn); c.appendChild(addDet);
}
var adminMatrix = null;
function renderAdminMatrix() {
  if (!W.sections || W.sections.length === 0) initSections();
  var c = $("adm-matrix"); c.textContent = "";
  c.appendChild(el("h2", null, "共有の範囲"));
  var wrap = el("div"); c.appendChild(wrap);
  adminMatrix = buildMatrix(wrap);
  var secDet = el("details", "agent"); secDet.style.margin = "0 0 12px";
  secDet.appendChild(el("summary", null, "共有メモを増やす"));
  var secIn = el("div", "in");
  var secRow = el("div", "row-flex"); secRow.style.marginTop = "8px";
  var secInput = document.createElement("input"); secInput.type = "text"; secInput.placeholder = "例: work"; secInput.setAttribute("aria-label", "新しいメモ欄の名前"); secInput.style.maxWidth = "220px";
  var secBtn = el("button", "btn-sub", "メモ欄を追加する"); secBtn.type = "button";
  var secErr = el("p", "msg err"); secErr.setAttribute("role", "alert"); secErr.hidden = true; secErr.style.margin = "10px 0 0";
  secInput.addEventListener("input", function () { setFieldError(secErr, secInput, ""); });
  secBtn.addEventListener("click", function () {
    var name = secInput.value.trim();
    var err = validateNewSectionName(name);
    if (err) { setFieldError(secErr, secInput, err, true); return; }
    setFieldError(secErr, secInput, "");
    var snap = adminMatrix ? adminMatrix.collect() : null;
    insertCustomSection(name);
    secInput.value = "";
    hideMsg();
    // Spec §3.G: new sections always start with no permissions for any AI.
    adminMatrix = buildMatrix(wrap, null, snap, function () { return "none"; });
  });
  secRow.appendChild(secInput); secRow.appendChild(secBtn); secIn.appendChild(secRow); secIn.appendChild(secErr); secDet.appendChild(secIn);
  c.appendChild(secDet);

  var hasPendingProposal = !S.lite && (S.proposals || []).length > 0;
  var save = el("button", hasPendingProposal ? "btn-sub" : "btn-primary", "共有の範囲を保存"); save.type = "button";
  save.addEventListener("click", function () {
    withBusy(save, "保存中…", function () {
      return runAfterQueue(function () {
        return apiConfig("/setup/config?lite=1", function () { return adminMatrix.collect(); }).then(function (r) {
          if (r.status !== 200 || !r.json) { handleConfigFailure(r, "保存できませんでした。"); return; }
          hideConflictBanner();
          mergeStatus(r.json); showMsg("共有の範囲を保存しました。"); renderAllAdminSections();
        });
      });
    });
  });
  c.appendChild(save);
}
var propSelected = "shared";
var propPreviews = {};
function fmtBytes(n) {
  if (typeof n !== "number" || !isFinite(n)) return "0 B";
  if (n >= 1024) return (Math.round((n / 1024) * 10) / 10) + " KiB (" + n + " B)";
  return n + " B";
}
function scopeLabel(scope, readableAgents) {
  if (scope === "agent") return "専用欄";
  if (scope === "restricted") {
    var who = Array.isArray(readableAgents) && readableAgents.length > 0 ? readableAgents.join(", ") : "閲覧AIなし";
    return "制限欄（閲覧可: " + who + "）";
  }
  return "共有欄";
}
function renderAdminProposals() {
  var topCard = $("adm-proposals-top");
  var bottomCard = $("adm-proposals");
  var keepOpen = wasFoldOpen(bottomCard);
  topCard.textContent = "";
  bottomCard.textContent = "";
  if (S.lite) {
    topCard.hidden = true;
    bottomCard.hidden = false;
    var waitDet = el("details", "fold");
    waitDet.appendChild(el("summary", null, "記録のまとめ案"));
    var waitIn = el("div", "fold-in");
    waitIn.appendChild(busyLine("まとめ案を確認しています…"));
    waitDet.appendChild(waitIn);
    bottomCard.appendChild(waitDet);
    return;
  }
  var proposals = S.proposals || [];
  var proposalErrors = S.proposalErrors || [];
  var bySec = {};
  proposals.forEach(function (p) { bySec[p.section] = p; });

  function appendChangeList(parent, title, items) {
    if (!items || items.length === 0) return;
    parent.appendChild(el("p", "kv", title + "（" + items.length + " 件）"));
    var ul = el("ul", "howto");
    items.forEach(function (it) {
      var text = it.reason ? it.text + "（" + it.reason + "）" : it.text;
      ul.appendChild(el("li", null, text));
    });
    parent.appendChild(ul);
  }

  if (proposals.length > 0 || proposalErrors.length > 0) {
    topCard.hidden = false;
    if (proposalErrors.length > 0) {
      topCard.appendChild(el("h2", null, "破損したまとめ案（" + proposalErrors.length + " 件）"));
      proposalErrors.forEach(function (pe) {
        var ebox = el("div", "msg err");
        ebox.setAttribute("role", "alert");
        var label = pe.section ? sectionTitle(pe.section) + "（" + pe.key + "）" : pe.key;
        ebox.appendChild(el("p", "kv", label + ": " + (pe.message || pe.code)));
        if (pe.section) {
          var erow = el("div", "row-flex"); erow.style.marginTop = "8px";
          var qBtn = el("button", "btn-sub", "退避する"); qBtn.type = "button";
          qBtn.addEventListener("click", function () {
            if (!window.confirm(sectionTitle(pe.section) + " の壊れたまとめ案を退避しますか？元のデータは _system/proposal-quarantine/ に保全されます。")) return;
            withBusy(qBtn, "退避中…", function () {
              return api("/setup/proposals/recover", { section: pe.section, action: "quarantine" }).then(function (r) {
                if (r.status !== 200 || !r.json) { showMsg(errText(r, "退避に失敗しました。"), true); return; }
                mergeStatus(r.json);
                showMsg(sectionTitle(pe.section) + " の破損したまとめ案を退避しました。");
                renderAllAdminSections();
              });
            });
          });
          var dBtn = el("button", "btn-danger", "削除する"); dBtn.type = "button";
          dBtn.addEventListener("click", function () {
            if (!window.confirm(sectionTitle(pe.section) + " の壊れたまとめ案を削除しますか？記憶正本は変わりません。")) return;
            withBusy(dBtn, "削除中…", function () {
              return api("/setup/proposals/recover", { section: pe.section, action: "delete" }).then(function (r) {
                if (r.status !== 200 || !r.json) { showMsg(errText(r, "削除に失敗しました。"), true); return; }
                mergeStatus(r.json);
                showMsg(sectionTitle(pe.section) + " の破損したまとめ案を削除しました。");
                renderAllAdminSections();
              });
            });
          });
          erow.appendChild(qBtn); erow.appendChild(dBtn);
          ebox.appendChild(erow);
        }
        topCard.appendChild(ebox);
      });
    }
    if (proposals.length > 0) {
      topCard.appendChild(el("h2", null, "確認待ちのまとめ案（" + proposals.length + " 件）"));
      proposals.forEach(function (p, idx) {
        var title = sectionTitle(p.section);
        var isStale = p.status === "stale";
        var box = el("div");
        if (idx > 0) { box.style.borderTop = "1px solid var(--divider)"; box.style.paddingTop = "16px"; box.style.marginTop = "16px"; }
        var h = el("h3"); h.style.marginTop = "0";
        h.appendChild(document.createTextNode(title));
        h.appendChild(el("span", "tag", "対象の追記 " + p.sourceEntryCount + " 件"));
        if (p.generationMethod === "manual_generate" && p.destination) {
          h.appendChild(el("span", "tag", "手動生成: " + p.destination.provider + " / " + p.destination.model));
        } else if (p.generationMethod === "paste") {
          h.appendChild(el("span", "tag", "貼り付け保存"));
        } else {
          h.appendChild(el("span", "tag", p.model === "external-ai" ? "貼り付け保存" : p.model === "manual" ? "手動作成" : p.model));
        }
        if (p.snapshotId) h.appendChild(el("span", "tag", "snapshot: " + p.snapshotId));
        if (isStale) h.appendChild(el("span", "tag", "承認不可（stale）"));
        h.appendChild(el("span", "tag", fmtTime(p.createdAt)));
        box.appendChild(h);
        if (p.generationMethod === "manual_generate" && p.destination && p.destination.baseUrl) {
          box.appendChild(el("p", "kv muted", "送信先URL: " + p.destination.baseUrl));
        }
        if (isStale) {
          var staleNote = el("p", "msg err", "対象エントリを ID へ一意に対応づけられないため承認できません。破棄して作り直してください。");
          box.appendChild(staleNote);
        }
        box.appendChild(el("p", "kv", p.summary));
        appendChangeList(box, "新しくまとめに加える内容", p.promoted);
        appendChangeList(box, "既存のまとめを書き換える内容", p.merged);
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
        if (isStale) ta.disabled = true;
        editField.appendChild(ta);
        var approveErr = el("p", "msg err prop-approve-err"); approveErr.setAttribute("role", "alert"); approveErr.hidden = true;
        editField.appendChild(approveErr);
        ta.addEventListener("input", function () { setFieldError(approveErr, ta, ""); });
        box.appendChild(editField);

        var row = el("div", "row-flex");
        var okBtn = el("button", idx === 0 ? "btn-primary" : "btn-sub", "この内容でまとめを更新する"); okBtn.type = "button";
        if (isStale) okBtn.disabled = true;
        okBtn.addEventListener("click", function () {
          if (isStale) return;
          if (!window.confirm(title + " の冒頭のまとめを更新しますか？もとになった " + p.sourceEntryCount + " 件の追記は過去ログへ移り、AIの検索からは引き続き探せます。")) return;
          setFieldError(approveErr, ta, "");
          function submitApprove(allowOverride) {
            var payload = { section: p.section, proposalId: p.id, header: ta.value };
            if (allowOverride) payload.allowBlockedOverride = true;
            return api("/setup/proposals/approve", payload).then(function (r) {
              if (!allowOverride && r.status === 400 && r.json && r.json.error === "blocked_content" && r.json.canOverride) {
                var label = r.json.label || "共有禁止情報";
                if (window.confirm("禁止パターン（" + label + "）に一致しました。秘密情報でなければ、このまま保存しますか？")) {
                  return submitApprove(true);
                }
              }
              if (r.status !== 200 || !r.json) { setFieldError(approveErr, ta, errText(r, "まとめの更新に失敗しました。")); return; }
              mergeStatus(r.json);
              delete propPreviews[p.section];
              var arch = r.json.archivedCount || 0;
              var kept = r.json.keptCount || 0;
              var note = title + " のまとめを更新しました。もとになった " + arch + " 件の追記は過去ログへ移しました。";
              if (kept > 0) note += "スナップショット後に届いた新しい " + kept + " 件はそのまま残しています。";
              showMsg(note);
              renderAllAdminSections();
            });
          }
          withBusy(okBtn, "反映中…", function () {
            return submitApprove(false);
          });
        });
        var ngBtn = el("button", "btn-danger", "この案を破棄する"); ngBtn.type = "button";
        ngBtn.addEventListener("click", function () {
          if (!window.confirm(title + " のまとめ案を破棄しますか？現在の記憶は変わりません。")) return;
          withBusy(ngBtn, "破棄中…", function () {
            return api("/setup/proposals/reject", { section: p.section, proposalId: p.id }).then(function (r) {
              if (r.status !== 200 || !r.json) { showMsg(errText(r, "破棄に失敗しました。"), true); return; }
              mergeStatus(r.json);
              showMsg(title + " のまとめ案を破棄しました。");
              renderAllAdminSections();
            });
          });
        });
        row.appendChild(okBtn); row.appendChild(ngBtn);
        box.appendChild(row);
        topCard.appendChild(box);
      });
    }
  } else {
    topCard.hidden = true;
  }

  bottomCard.hidden = false;
  var det = el("details", "fold");
  det.open = keepOpen;
  det.appendChild(el("summary", null, "記録のまとめ案を作る"));
  var body = el("div", "fold-in");

  var eligibleSections = (S.sections || []).filter(function (s) { return s.name !== "inbox"; });
  var f1 = el("div", "field");
  var lab1 = el("label", "fl", "整理するメモ欄"); lab1.htmlFor = "prop-section"; f1.appendChild(lab1);
  var selRow = el("div", "row-flex");
  var sel = document.createElement("select"); sel.id = "prop-section"; sel.style.maxWidth = "360px";
  var hasSelected = false;
  eligibleSections.forEach(function (s) {
    var op = document.createElement("option");
    op.value = s.name;
    op.textContent = sectionOptionText(s, !!bySec[s.name]);
    if (s.name === propSelected) hasSelected = true;
    sel.appendChild(op);
  });
  if (hasSelected) sel.value = propSelected;
  else if (eligibleSections.length > 0) propSelected = sel.value = eligibleSections[0].name;
  var previewBtn = el("button", "btn-sub", "対象を固定して確認する"); previewBtn.id = "prop-preview-btn"; previewBtn.type = "button";
  selRow.appendChild(sel); selRow.appendChild(previewBtn);
  f1.appendChild(selRow);
  body.appendChild(f1);

  var previewErr = el("p", "msg err"); previewErr.id = "prop-preview-err"; previewErr.setAttribute("role", "alert"); previewErr.hidden = true;
  body.appendChild(previewErr);

  function currentSec() {
    for (var i = 0; i < eligibleSections.length; i++) if (eligibleSections[i].name === sel.value) return eligibleSections[i];
    return null;
  }

  var llm = S.promotionLlm || { configured: false, status: "unconfigured", hasApiKey: false, provider: null, model: null, baseUrl: null };

  // Manual generation section with destination + scope layout directly above action controls
  var manBox = el("div", "field"); manBox.id = "prop-manual-box";
  manBox.appendChild(el("h3", null, "手動生成（外部AIへ1回送信）"));
  var scopeDl = el("dl", "spec-grid"); scopeDl.id = "prop-scope-grid";
  manBox.appendChild(scopeDl);

  var confirmLab = el("label", "chk-inline");
  var confirmChk = document.createElement("input"); confirmChk.type = "checkbox"; confirmChk.id = "prop-gen-confirm";
  confirmLab.appendChild(confirmChk);
  confirmLab.appendChild(document.createTextNode("上記の送信先・範囲（平文）とAPIキー使用を確認して1回だけ送信する"));
  manBox.appendChild(confirmLab);

  var genRow = el("div", "row-flex"); genRow.style.marginTop = "8px";
  var genBtn = el("button", "btn-sub", "外部AIへ送信して下書きを作る"); genBtn.id = "prop-gen-btn"; genBtn.type = "button";
  genRow.appendChild(genBtn);
  manBox.appendChild(genRow);

  var genErr = el("p", "msg err"); genErr.id = "prop-gen-err"; genErr.setAttribute("role", "alert"); genErr.hidden = true;
  manBox.appendChild(genErr);
  body.appendChild(manBox);

  // External AI prompt copy & paste section
  var extDet = el("details", "agent"); extDet.id = "prop-ext-details"; extDet.style.marginTop = "12px";
  if (!llm.configured) extDet.open = true;
  extDet.appendChild(el("summary", null, "手元のAIでまとめ案を作る（依頼文コピー・貼り付け保存）"));
  var extIn = el("div", "in");
  var extDl = el("dl", "spec-grid"); extDl.id = "prop-ext-grid";
  extIn.appendChild(extDl);
  var promptBtn = el("button", "btn-sub", "AIへの依頼文をコピー"); promptBtn.id = "prop-prompt-btn"; promptBtn.type = "button";
  var promptCopyErr = el("p", "msg err copy-err"); promptCopyErr.hidden = true;
  extIn.appendChild(promptBtn);
  extIn.appendChild(promptCopyErr);
  var jsonField = el("div", "field"); jsonField.style.marginTop = "12px";
  var jsonLab = el("label", "fl", "AIが返したJSONを貼り付け"); jsonLab.htmlFor = "prop-draft-ta";
  jsonField.appendChild(jsonLab);
  var jsonTa = document.createElement("textarea"); jsonTa.id = "prop-draft-ta"; jsonTa.rows = 5; jsonTa.placeholder = '{"summary":"...","proposedHeader":"...","promoted":[],"merged":[],"dropped":[]}';
  jsonField.appendChild(jsonTa);
  var draftErr = el("p", "msg err"); draftErr.id = "prop-draft-err"; draftErr.setAttribute("role", "alert"); draftErr.hidden = true;
  jsonField.appendChild(draftErr);
  jsonTa.addEventListener("input", function () { setFieldError(draftErr, jsonTa, ""); });
  extIn.appendChild(jsonField);
  var saveDraftBtn = el("button", "btn-quiet", "下書きとして読み込む"); saveDraftBtn.id = "prop-save-draft-btn"; saveDraftBtn.type = "button";
  extIn.appendChild(saveDraftBtn);
  extDet.appendChild(extIn);
  body.appendChild(extDet);

  function addSpecRow(dl, k, v) {
    dl.appendChild(el("dt", null, k));
    dl.appendChild(el("dd", null, v));
  }

  function renderScopePanels() {
    propSelected = sel.value;
    var sec = currentSec();
    var hasEntries = !!(sec && sec.entryCount > 0);
    var pv = sec ? propPreviews[sec.name] || null : null;
    scopeDl.textContent = "";
    extDl.textContent = "";

    var secText = sec ? sectionTitle(sec.name) + "（" + sec.name + "）" : "未選択";
    if (pv) secText += " / " + scopeLabel(pv.sectionScope, pv.readableAgents);
    var rangeText = pv
      ? "冒頭のまとめ " + fmtBytes(pv.headerBytes) + " ＋ 追記 " + pv.entryCount + " 件（" + fmtBytes(pv.entriesBytes) + "）"
      : sec
        ? "追記 " + sec.entryCount + " 件（対象未固定）"
        : "—";
    var dest = pv ? pv.destination : llm;
    var destReady = !!(dest && (dest.status === "ready" || dest.configured));
    var destText = destReady
      ? dest.provider + " / " + dest.model + " / " + dest.baseUrl
      : dest && dest.status === "ambiguous_provider"
        ? "未確定（複数APIキー設定済み・PROMOTION_PROVIDER 未指定）"
        : dest && dest.status === "invalid_config"
          ? "設定不正（" + (dest.message || dest.error || "確認が必要") + "）"
          : "未設定（APIキー未登録）";
    var apiKeyText = destReady ? "登録済みAPIキーを使用（手動実行1回のみ）" : "使用しない";
    var snapText = pv ? pv.snapshotId + "（期限: " + fmtTime(pv.expiresAt) + "）" : "未固定（「対象を固定して確認する」で作成）";

    addSpecRow(scopeDl, "対象欄", secText);
    addSpecRow(scopeDl, "送信範囲", rangeText);
    addSpecRow(scopeDl, "送信形式", "平文");
    addSpecRow(scopeDl, "送信先", destText);
    addSpecRow(scopeDl, "APIキー", apiKeyText);
    addSpecRow(scopeDl, "スナップショット", snapText);
    if (pv && pv.inputTooLarge) {
      addSpecRow(scopeDl, "入力サイズ", fmtBytes(pv.promptBytes) + "（上限 128 KiB 超過のため送信不可・依頼文コピーを利用）");
    }

    addSpecRow(extDl, "形式", "平文（選択した外部AIへ貼り付け）");
    addSpecRow(extDl, "対象欄", secText);
    addSpecRow(extDl, "対象件数", pv ? pv.entryCount + " 件（" + fmtBytes(pv.entriesBytes) + "）" : (sec ? sec.entryCount + " 件" : "0 件"));
    addSpecRow(extDl, "スナップショットID", pv ? pv.snapshotId : "未固定");

    var canGen = !!(pv && destReady && pv.destinationFingerprint && !pv.inputTooLarge && hasEntries);
    confirmChk.disabled = !canGen;
    if (!canGen) confirmChk.checked = false;
    if (previewBtn.getAttribute("aria-busy") !== "true") previewBtn.disabled = !hasEntries;
    if (genBtn.getAttribute("aria-busy") !== "true") genBtn.disabled = !canGen || !confirmChk.checked;
    if (promptBtn.getAttribute("aria-busy") !== "true") promptBtn.disabled = !pv || !hasEntries;
    if (saveDraftBtn.getAttribute("aria-busy") !== "true") saveDraftBtn.disabled = !pv || !hasEntries;
  }

  sel.addEventListener("change", function () {
    confirmChk.checked = false;
    setFieldError(previewErr, null, "");
    setFieldError(genErr, null, "");
    setFieldError(draftErr, jsonTa, "");
    renderScopePanels();
  });
  confirmChk.addEventListener("change", renderScopePanels);
  renderScopePanels();

  previewBtn.addEventListener("click", function () {
    var sec = currentSec(); if (!sec) return;
    setFieldError(previewErr, null, "");
    setFieldError(genErr, null, "");
    withBusy(previewBtn, "確認中…", function () {
      return api("/setup/proposals/preview", { section: sec.name }).then(function (r) {
        if (r.status !== 200 || !r.json) {
          setFieldError(previewErr, null, errText(r, "対象の固定に失敗しました。"));
          return;
        }
        propPreviews[sec.name] = r.json;
        confirmChk.checked = false;
        renderScopePanels();
      });
    }).then(renderScopePanels, renderScopePanels);
  });

  genBtn.addEventListener("click", function () {
    var sec = currentSec(); if (!sec) return;
    var pv = propPreviews[sec.name];
    if (!pv || !pv.snapshotId || !pv.destinationFingerprint || !confirmChk.checked) return;
    var title = sectionTitle(sec.name);
    if (bySec[sec.name] && !window.confirm(title + " の既存の下書き案を上書きしますか？")) return;
    setFieldError(genErr, null, "");
    withBusy(genBtn, "送信中…", function () {
      return api("/setup/proposals/generate", {
        section: sec.name,
        snapshotId: pv.snapshotId,
        destinationFingerprint: pv.destinationFingerprint
      }).then(function (r) {
        if (r.status !== 200 || !r.json) {
          var sentFlag = r.json && typeof r.json.sent === "boolean" ? r.json.sent : null;
          var prefix = sentFlag === false ? "【送信しませんでした】" : sentFlag === true ? "【送信後に失敗しました・自動再試行なし】" : "";
          setFieldError(genErr, null, prefix + errText(r, "まとめ案の作成に失敗しました。"));
          return;
        }
        mergeStatus(r.json);
        delete propPreviews[sec.name];
        showMsg(title + " のまとめ案を下書きしました。画面上部で内容を確認して反映できます。");
        renderAllAdminSections();
      });
    }).then(renderScopePanels, renderScopePanels);
  });

  promptBtn.addEventListener("click", function () {
    var sec = currentSec(); if (!sec) return;
    var pv = propPreviews[sec.name];
    if (!pv || !pv.snapshotId) {
      setFieldError(previewErr, null, "先に「対象を固定して確認する」を押してスナップショットを作成してください。");
      return;
    }
    setFieldError(previewErr, null, "");
    withBusy(promptBtn, "作成中…", function () {
      return api("/setup/proposals/prompt", { section: sec.name, snapshotId: pv.snapshotId }).then(function (r) {
        if (r.status !== 200 || !r.json) { setFieldError(previewErr, null, errText(r, "依頼文の作成に失敗しました。"), true); return; }
        copyText(r.json.prompt, promptBtn, promptCopyErr);
      });
    });
  });

  saveDraftBtn.addEventListener("click", function () {
    var sec = currentSec(); if (!sec) return;
    var pv = propPreviews[sec.name];
    if (!pv || !pv.snapshotId) {
      setFieldError(draftErr, jsonTa, "先に「対象を固定して確認する」を押してスナップショットを作成してください。");
      return;
    }
    var title = sectionTitle(sec.name);
    var raw = jsonTa.value.trim();
    if (!raw) { setFieldError(draftErr, jsonTa, "AIが返したJSONを貼り付けてください。"); return; }
    setFieldError(draftErr, jsonTa, "");
    withBusy(saveDraftBtn, "読み込み中…", function () {
      return api("/setup/proposals", { section: sec.name, snapshotId: pv.snapshotId, rawJson: raw }).then(function (r) {
        if (r.status !== 200 || !r.json) { setFieldError(draftErr, jsonTa, errText(r, "下書きの読み込みに失敗しました。")); return; }
        mergeStatus(r.json);
        delete propPreviews[sec.name];
        showMsg(title + " のまとめ案を下書きしました。画面上部で内容を確認して反映できます。");
        renderAllAdminSections();
      });
    });
  });

  det.appendChild(body);
  bottomCard.appendChild(det);
}
var hdrSelected = "shared";
function renderAdminHeader() {
  var c = $("adm-header"); var keepOpen = wasFoldOpen(c); c.textContent = "";
  var det = el("details", "fold"); det.open = keepOpen;
  det.appendChild(el("summary", null, "冒頭のまとめを直接編集する"));
  var body = el("div", "fold-in");
  if (S.lite) {
    body.appendChild(busyLine("読み込み中…"));
    det.appendChild(body); c.appendChild(det);
    return;
  }
  var f1 = el("div", "field");
  var lab1 = el("label", "fl", "編集するメモ欄"); lab1.htmlFor = "hdr-section"; f1.appendChild(lab1);
  var sel = document.createElement("select"); sel.id = "hdr-section"; sel.style.maxWidth = "340px";
  var hasSelected = false;
  S.sections.forEach(function (s) {
    var op = document.createElement("option");
    op.value = s.name;
    op.textContent = sectionOptionText(s, false);
    if (s.name === hdrSelected) hasSelected = true;
    sel.appendChild(op);
  });
  if (hasSelected) sel.value = hdrSelected;
  else if (S.sections.length > 0) hdrSelected = sel.value = S.sections[0].name;
  f1.appendChild(sel); body.appendChild(f1);

  var f2 = el("div", "field");
  var lab2 = el("label", "fl", "冒頭のまとめ（会話の最初に毎回AIへ渡される文章）"); lab2.htmlFor = "hdr-body"; f2.appendChild(lab2);
  var ta = document.createElement("textarea"); ta.id = "hdr-body"; ta.rows = 12;
  f2.appendChild(ta);
  var hdrErr = el("p", "msg err"); hdrErr.id = "hdr-err"; hdrErr.setAttribute("role", "alert"); hdrErr.hidden = true;
  f2.appendChild(hdrErr);
  ta.addEventListener("input", function () { setFieldError(hdrErr, ta, ""); });
  body.appendChild(f2);

  var save = el("button", "btn-sub", "まとめを保存"); save.type = "button";
  function currentSec() {
    for (var i = 0; i < S.sections.length; i++) if (S.sections[i].name === sel.value) return S.sections[i];
    return null;
  }
  function sync() {
    hdrSelected = sel.value;
    var sec = currentSec();
    ta.value = sec && typeof sec.header === "string" ? sec.header : "";
    setFieldError(hdrErr, ta, "");
    if (save.getAttribute("aria-busy") !== "true") {
      save.textContent = sec && sec.entryCount > 0 ? "まとめを保存（現在の追記を過去ログへ移す）" : "まとめを保存";
    }
  }
  sel.addEventListener("change", sync);
  sync();

  save.addEventListener("click", function () {
    var sec = currentSec();
    if (!sec) return;
    var title = sectionTitle(sec.name);
    if (sec.entryCount > 0 && !window.confirm(title + " の冒頭のまとめを更新しますか？現在ある " + sec.entryCount + " 件の追記は過去ログへ移り、AIの検索からは引き続き探せます。")) return;
    setFieldError(hdrErr, ta, "");
    function submitHeader(allowOverride) {
      var payload = { section: sec.name, header: ta.value, expectedHeaderSha256: sec.headerSha256 };
      if (allowOverride) payload.allowBlockedOverride = true;
      return api("/setup/header", payload).then(function (r) {
        if (!allowOverride && r.status === 400 && r.json && r.json.error === "blocked_content" && r.json.canOverride) {
          var label = r.json.label || "共有禁止情報";
          if (window.confirm("禁止パターン（" + label + "）に一致しました。秘密情報でなければ、このまま保存しますか？")) {
            return submitHeader(true);
          }
        }
        if (r.status !== 200 || !r.json) { setFieldError(hdrErr, ta, errText(r, "保存できませんでした。")); return; }
        mergeStatus(r.json);
        var n = r.json.archivedCount || 0;
        showMsg(n > 0 ? title + " のまとめを保存しました。現在あった " + n + " 件の追記は過去ログへ移しました。" : title + " のまとめを保存しました。");
        renderAllAdminSections();
      });
    }
    withBusy(save, "保存中…", function () {
      return submitHeader(false);
    });
  });
  body.appendChild(save);
  det.appendChild(body);
  c.appendChild(det);
}
function postConfigThen(btn, busyText, body, msg, errEl, inputEl) {
  if (errEl) setFieldError(errEl, inputEl, "");
  return withBusy(btn, busyText || "保存中…", function () {
    return runAfterQueue(function () {
      return apiConfig("/setup/config?lite=1", body).then(function (r) {
        if (r.status !== 200 || !r.json) {
          handleConfigFailure(r, "保存できませんでした。", errEl, inputEl);
          return;
        }
        hideConflictBanner();
        mergeStatus(r.json); if (msg) showMsg(msg); renderAllAdminSections();
      });
    });
  });
}
function renderAdminBlock() {
  var c = $("adm-block"); var keepOpen = wasFoldOpen(c); c.textContent = "";
  var det = el("details", "fold"); det.open = keepOpen;
  var literals = S.extraBlockLiterals || [];
  var legacyPatterns = S.extraBlockPatterns || [];
  var customCount = literals.length + legacyPatterns.length;
  det.appendChild(el("summary", null, "保存を拒否する語句（追加 " + customCount + " 件）"));
  var body = el("div", "fold-in");
  body.appendChild(el("p", "kv", "最初から自動で拒否される項目: " + (S.builtinBlockLabels || []).join("、")));
  literals.forEach(function (w, i) {
    var row = el("div", "row-flex"); row.style.marginBottom = "6px";
    row.appendChild(el("code", null, String(w)));
    var del = el("button", "btn-quiet", "削除"); del.type = "button";
    del.addEventListener("click", function () {
      var patch = { extraBlockLiterals: (S.extraBlockLiterals || []).filter(function (_, idx) { return idx !== i; }) };
      postConfigThen(del, "削除中…", patch, "拒否語句を削除しました。");
    });
    row.appendChild(del);
    body.appendChild(row);
  });
  if (legacyPatterns.length > 0) {
    body.appendChild(el("p", "muted", "旧設定のカスタム正規表現（" + legacyPatterns.length + " 件）は読み取り専用です。v2 移行時に無効化を確認します。"));
  }
  var row = el("div", "row-flex"); row.style.marginTop = "10px";
  var input = document.createElement("input"); input.type = "text"; input.placeholder = "残したくない社名や案件名"; input.setAttribute("aria-label", "拒否したい語句"); input.style.maxWidth = "280px";
  var add = el("button", "btn-sub", "追加する"); add.type = "button";
  add.addEventListener("click", function () {
    var v = input.value.trim(); if (!v) return;
    var patch = { extraBlockLiterals: (S.extraBlockLiterals || []).concat([v]) };
    postConfigThen(add, "追加中…", patch, "拒否語句を追加しました。");
  });
  row.appendChild(input); row.appendChild(add); body.appendChild(row);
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
  var c = $("adm-rules"); var keepOpen = wasFoldOpen(c); c.textContent = "";
  var det = el("details", "fold"); det.open = keepOpen;
  det.appendChild(el("summary", null, "AIに配る共通ルール" + (S.rulesText ? "（カスタム設定中）" : "（標準）")));
  var body = el("div", "fold-in");
  body.appendChild(el("p", "muted", "サーバーが必ず添える注意事項（変更不可）"));
  body.appendChild(el("pre", "entry", S.mandatoryRules || ""));
  var lab = el("label", "fl", "追加・変更するルール（空欄なら標準ルールに戻ります）"); lab.htmlFor = "rules-ta"; lab.style.marginTop = "14px";
  body.appendChild(lab);
  var ta = document.createElement("textarea"); ta.id = "rules-ta"; ta.rows = 8; ta.value = S.rulesText || ""; ta.placeholder = S.defaultRules || "";
  body.appendChild(ta);
  var rulesErr = el("p", "msg err"); rulesErr.id = "rules-err"; rulesErr.setAttribute("role", "alert"); rulesErr.hidden = true;
  body.appendChild(rulesErr);
  ta.addEventListener("input", function () { setFieldError(rulesErr, ta, ""); });
  var row = el("div", "row-flex"); row.style.marginTop = "10px";
  var save = el("button", "btn-sub", "ルールを保存"); save.type = "button";
  save.addEventListener("click", function () {
    var trimmed = ta.value.trim();
    if (trimmed.length === 0) {
      postConfigThen(save, "戻しています…", { rulesText: null }, "標準ルールに戻しました。", rulesErr, ta);
      return;
    }
    postConfigThen(save, "保存中…", { rulesText: ta.value }, "共通ルールを保存しました。", rulesErr, ta);
  });
  var reset = el("button", "btn-quiet", "標準ルールに戻す"); reset.type = "button";
  reset.addEventListener("click", function () { postConfigThen(reset, "戻しています…", { rulesText: null }, "標準ルールに戻しました。", rulesErr, ta); });
  row.appendChild(save); row.appendChild(reset); body.appendChild(row);
  det.appendChild(body);
  c.appendChild(det);
}
function renderAdminMisc() {
  var c = $("adm-misc"); var keepOpen = wasFoldOpen(c); c.textContent = "";
  var det = el("details", "fold"); det.open = keepOpen;
  det.appendChild(el("summary", null, "バックアップと保管件数の上限"));
  var body = el("div", "fold-in");
  body.appendChild(el("p", "muted", "手元への一括保存は npm run pull、コマンドからの設定変更は npm run admin で実行できます。"));
  var topRow = el("div", "row-flex"); topRow.style.marginBottom = "18px";
  var exp = el("button", "btn-sub", "すべての記録をダウンロード（JSON）"); exp.type = "button";
  exp.addEventListener("click", function () {
    withBusy(exp, "準備中…", function () {
      return fetch("/setup/export").then(function (r) {
        if (r.status === 401) {
          return r.json().catch(function () { return null; }).then(function (j) {
            if (j && j.loginCsrfToken) setLoginCsrf(j.loginCsrfToken);
            if (j && j.error === "session_expired") handleSessionExpired({ status: 401, json: j });
            else { S = null; currentConfigVersion = null; currentCsrfToken = null; renderBoot(); }
            return null;
          });
        }
        if (!r.ok) { showMsg("記録のダウンロードに失敗しました。", true); return null; }
        return r.blob();
      }).then(function (blob) {
        if (!blob) return;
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
  var save = el("button", "btn-sub", "上限を保存"); save.type = "button";
  save.addEventListener("click", function () {
    postConfigThen(save, "保存中…", { archive: { thresholdBytes: Number(th.value), maxEntries: Number(mx.value), keepEntries: Number(kp.value) }, maxEntryChars: Number(mc.value) }, "上限の設定を保存しました。");
  });
  body.appendChild(save);
  det.appendChild(body);
  c.appendChild(det);
}
function auditTypeLabel(t) {
  var map = {
    config_update: "設定変更",
    agent_add: "AI追加",
    agent_remove: "AI削除",
    agent_revoke: "AI接続失効",
    agent_token_issue: "接続キー発行",
    header_update: "まとめ更新",
    proposal_generate: "まとめ案生成",
    proposal_save: "まとめ案保存",
    proposal_approve: "まとめ案承認",
    proposal_reject: "まとめ案破棄",
    proposal_recover: "まとめ案復旧",
    migration_apply: "移行適用",
    config_recover: "設定復旧",
    transaction_recover: "トランザクション復旧",
    restore: "復元",
    session_revoke_all: "全ブラウザサインアウト"
  };
  return map[t] || t || "不明";
}
function renderAdminAudit() {
  var c = $("adm-audit"); var keepOpen = wasFoldOpen(c); c.textContent = "";
  var summary = S && S.auditSummary ? S.auditSummary : null;
  var countLabel = summary && summary.status === "present"
    ? "（直近" + summary.retainedCount + "件 / 最大" + summary.maxEvents + "件）"
    : summary && summary.status === "corrupt"
      ? "（読み取り不可）"
      : "";
  var det = el("details", "fold"); det.open = keepOpen;
  det.appendChild(el("summary", null, "直近の管理操作と緊急時の対処" + countLabel));
  var body = el("div", "fold-in");
  if (!summary) {
    body.appendChild(el("p", "muted", "読み込み中…"));
  } else {
    body.appendChild(el("p", "muted", summary.coverageNote || ""));
    if (summary.status === "corrupt") {
      body.appendChild(el("p", "msg err", summary.error || "監査記録を読み取れませんでした。"));
    } else if (!summary.recentEvents || summary.recentEvents.length === 0) {
      body.appendChild(el("p", "muted", "記録された管理操作はまだありません。"));
    } else {
      var list = el("div", "audit-list");
      summary.recentEvents.forEach(function (ev) {
        var row = el("div", "row-between");
        row.style.padding = "8px 0";
        row.style.borderBottom = "1px solid var(--line)";
        var left = el("div");
        var targetParts = [];
        if (ev.targetAgentId) targetParts.push("AI: " + ev.targetAgentId);
        if (ev.section) targetParts.push("欄: " + ev.section);
        if (ev.action) targetParts.push(ev.action);
        if (ev.errorCode) targetParts.push(ev.errorCode);
        left.appendChild(el("strong", null, auditTypeLabel(ev.type)));
        if (targetParts.length > 0) {
          left.appendChild(document.createTextNode("  " + targetParts.join(" / ")));
        }
        var meta = el("div", "muted");
        meta.style.fontSize = "0.85rem";
        meta.textContent = ev.at || "";
        left.appendChild(meta);
        var badge = el("span", "badge " + (ev.outcome === "success" ? "ok" : "ng"), ev.outcome === "success" ? "成功" : "失敗");
        row.appendChild(left);
        row.appendChild(badge);
        list.appendChild(row);
      });
      body.appendChild(list);
    }
  }
  var guide = el("div");
  guide.style.marginTop = "16px";
  guide.appendChild(el("h3", null, "漏えい・障害時のコマンド"));
  var cmds = el("pre", "code");
  cmds.textContent =
    "状態診断:             npm run admin -- diagnostics\\n" +
    "監査ログ一覧:         npm run admin -- audit\\n" +
    "全セッション失効:     npm run admin -- session revoke-all\\n" +
    "AI個別の失効:         npm run admin -- agent revoke <id>\\n" +
    "オーナートークン再発行: npm run reset-owner-token\\n" +
    "OAuth署名鍵の切替:    npm run rotate-oauth-secret\\n" +
    "撤去計画の確認:       npm run removal-plan";
  guide.appendChild(cmds);
  body.appendChild(guide);
  det.appendChild(body);
  c.appendChild(det);
}
function renderAdminSessions() {
  var c = $("adm-sessions"); var keepOpen = wasFoldOpen(c); c.textContent = "";
  var det = el("details", "fold"); det.open = keepOpen;
  det.appendChild(el("summary", null, "ブラウザのサインイン管理"));
  var body = el("div", "fold-in");
  var revAll = el("button", "btn-danger", "すべてのブラウザをサインアウト");
  revAll.id = "revoke-all-sessions";
  revAll.type = "button";
  revAll.addEventListener("click", function () {
    if (!window.confirm("このブラウザを含むすべてのサインイン済みブラウザをサインアウトしますか？再度開くにはオーナートークンが必要です。")) return;
    withBusy(revAll, "処理中…", function () {
      return runAfterQueue(function () {
        return apiConfig("/setup/session/revoke-all", {}).then(function (r) {
          if (r.status !== 200 || !r.json) {
            if (r.status !== 401) handleConfigFailure(r, "すべてのブラウザのサインアウトに失敗しました。");
            return;
          }
          if (r.json.loginCsrfToken) setLoginCsrf(r.json.loginCsrfToken);
          S = null; currentConfigVersion = null; currentCsrfToken = null; savedDrafts = null;
          hideConflictBanner();
          renderBoot();
          showMsg("すべてのブラウザをサインアウトしました。もう一度オーナートークンで開いてください。");
        });
      });
    });
  });
  body.appendChild(revAll);
  det.appendChild(body);
  c.appendChild(det);
}

/* ---------- init ---------- */
if (!INITIAL_AUTHED) {
  renderBoot();
} else {
  loadStatus("boot").then(function () {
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
