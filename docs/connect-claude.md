# 接続手順：Claude（サブスク型チャット）

対象：Claude の有料プラン（カスタムコネクタ＝リモート MCP が使えるプラン）。接続方式は **リモート MCP ＋ OAuth v2** です。

## 手順

1. 自分の ctxbase をデプロイし、`/setup` で接続する `agent`（例：`claude-web`、認証方式 OAuth）を登録しておきます（[self-host.md](self-host.md)）。
2. `/setup` に表示される専用 URL `https://<あなたの Worker の URL>/mcp/claude-web` をコピーします。
   - OAuth 接続では専用 URL（`/mcp/<agent-id>`）が必須です。素の `/mcp` は拒否されます。
   - URL 末尾の ID は、この接続に名乗らせる `agent` の ID に合わせます。
3. Claude のサイドバーで「プラグイン」を開き、「カスタムコネクタを追加」から名前と専用 URL を入力して追加します。
4. OAuth 承認画面が開いたら、次の点を確認して承認します。
   - 画面上部の「サーバーが確認した接続先（`agent` ID と URL）」が意図した相手であること。
   - クライアント名（`client_name`）は未検証の申告情報として分けて表示されます。
   - 初回はオーナートークンを入力して承認します（同じブラウザで有効なセッションがある間は承認ボタンのみになります）。
5. `/setup` に戻り、対象 AI の状態を確認します。
   - 接続直後は **「未確認（`connected_unverified`）」** になります（通信があっただけの状態では「確認済み」になりません）。
6. `/setup` の案内に従って確認コード（`[ctxbase-check:<CODE>]`、有効期限 30 分）を使い、Claude にテスト追記と読み戻しの **最初の一往復** を行ってください。完了すると状態が **「確認済み（`verified`）」** になります。

## 再認可が必要なとき

次の場合は、Claude 側で一度コネクタを切断または再認証し、同じ専用 URL（`/mcp/claude-web`）からオーナー承認をやり直してください。

- `0.2.x` 以前から `0.3.0` へ移行した直後（旧 OAuth トークン `ctxa1` / `ctxr1` は無効になります）
- `npm run admin -- agent revoke claude-web` や `/setup` で接続を失効したあと
- `npm run rotate-oauth-secret` で OAuth 署名鍵を切り替えたあと、または空環境へ `npm run restore` したあと

## つまずき対処

- **401（`agent_mismatch`）になる**: コネクタの URL 末尾の ID と、承認済みの名乗りが食い違っています。URL が `/mcp/claude-web` になっているか確認してください。
- **OAuth 画面に進めない／素の `/mcp` エラーが出る**: コネクタ URL が `/mcp/<agent-id>` で終わっているか、`/.well-known/oauth-authorization-server` にアクセスできるか確認してください。
- **承認画面でエラーになる**: PKCE（`S256`）と登録済み `redirect_uri` の完全一致が必要です。認可コードは 1 回限り（有効期限 5 分）のため、時間切れや再送信時はコネクタ側から認証をやり直してください。

## 動作確認状況

最新の確認状況（確認日・項目別の確認済み／未確認・ctxbase の版）は [対応アプリ一覧（docs/compatibility.md）](compatibility.md) を参照してください。
