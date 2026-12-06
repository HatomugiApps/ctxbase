# 接続手順：Claude（サブスク型チャット）

対象：Claude の有料プラン（カスタムコネクタ＝リモート MCP が使えるプラン）。

## 手順

1. 自分の ctxbase をデプロイしておく（[self-host.md](self-host.md)）。
2. Claude で「Customize > Connectors」（設定画面の「Connectors」からも開ける）を開き、「+ Add」→「Add custom connector」で、名前と URL `https://<あなたの Worker の URL>/mcp` を入力して追加する。
3. 認証が求められたら OAuth の画面に進む。ctxbase 側の承認画面が開くので、オーナートークンを入力し、このクライアントに名乗らせる AI（例：`claude-web`）を選んで承認する。
4. 接続後の確認は、Claude に「ctxbase に『接続テストOK（claude）』と覚えておいて」と頼むのが確実。サーバー側の記録に、その追記が `via: claude-web` で付けば完了。

## つまずき対処

- 401 になる：承認した AI が設定 JSON の `agents` に存在するか確認する。存在しない agent のトークンは受け付けない。
- コネクタが OAuth 画面に進まない：URL が `/mcp` で終わっているか、`/.well-known/oauth-authorization-server` にブラウザでアクセスできるか確認する。

## 動作確認スナップショット

接続方式：リモート MCP ＋ OAuth。2026-12-07 に接続確認済み（所要時間の実測は README のスナップショット表を参照）。
