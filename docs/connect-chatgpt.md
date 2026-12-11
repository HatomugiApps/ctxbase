# 接続手順：ChatGPT（サブスク型チャット）

対象：ChatGPT の有料プラン（カスタム MCP コネクタが使えるプラン）。接続方式は **リモート MCP ＋ OAuth v2** です。

## 手順

1. 自分の ctxbase をデプロイし、`/setup` で接続する `agent`（例：`chatgpt`、認証方式 OAuth）を登録しておきます（[self-host.md](self-host.md)）。
2. `/setup` に表示される専用 URL `https://<あなたの Worker の URL>/mcp/chatgpt` をコピーします。
   - OAuth 接続では専用 URL（`/mcp/<agent-id>`）が必須です。素の `/mcp` は拒否されます。
3. ChatGPT（Web）のサイドバーで「プラグイン」を開き、「カスタム MCP サーバーを追加」から名前と Server URL（専用 URL）を入力します。Authentication は OAuth を選び、確認事項を読んで作成します。
4. OAuth 承認画面が開いたら、サーバーが確認した `agent` ID と URL が意図どおりかを確認し（クライアント名 `client_name` は未検証情報として分けて表示されます）、オーナートークンで承認します（同じブラウザで有効なセッションがある間は承認ボタンのみになります）。
5. `/setup` に戻り、対象 AI の状態を確認します。
   - 認証済み通信があると **「未確認（`connected_unverified`）」** になります。
6. `/setup` の案内に従って確認コード（`[ctxbase-check:<CODE>]`、有効期限 30 分）を使い、**最初の一往復** を確認してください。完了すると **「確認済み（`verified`）」** になります（プランによっては読み取り専用になる場合があります）。

## 再認可が必要なとき

次の場合は、ChatGPT 側でコネクタを再認証または作り直し、専用 URL（`/mcp/chatgpt`）からオーナー承認をやり直してください。

- `0.2.x` 以前から `0.3.0` へ移行した直後（旧 OAuth トークン `ctxa1` / `ctxr1` は無効になります）
- `npm run admin -- agent revoke chatgpt` や `/setup` で接続を失効したあと
- `npm run rotate-oauth-secret` で OAuth 署名鍵を切り替えたあと、または空環境へ `npm run restore` したあと

## つまずき対処

- **認証がループする**: PKCE（`S256`）に対応したクライアントが必要です。ctxbase は `S256` 以外の方式を受け付けません。
- **401（`agent_mismatch`）になる**: Server URL 末尾の ID と、承認済みの名乗りが食い違っています。URL が `/mcp/chatgpt` になっているか確認してください。
- **接続できない／素の `/mcp` エラーが出る**: 素の `/mcp` への OAuth は拒否されます。コネクタの URL を `/mcp/chatgpt` にして再承認してください。

## 動作確認状況

最新の確認状況（確認日・項目別の確認済み／未確認・ctxbase の版）は [対応アプリ一覧（docs/compatibility.md）](compatibility.md) を参照してください。
