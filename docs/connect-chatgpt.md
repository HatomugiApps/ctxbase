# 接続手順：ChatGPT（サブスク型チャット）

対象：ChatGPT の有料プラン（カスタム MCP コネクタが使えるプラン）。

## 手順

1. 自分の ctxbase をデプロイしておく（[self-host.md](self-host.md)）。
2. ChatGPT（Web）のサイドバーから「Plugins」ページを開き、右上の「Add」→「Add custom MCP server」で、名前と Server URL `https://<あなたの Worker の URL>/mcp` を入力する。Authentication は OAuth を選び、警告を確認して作成する（旧来の開発者モードは廃止された）。
3. OAuth の認証画面に進んだら、ctxbase 側の承認画面でオーナートークンを入力し、このクライアントに名乗らせる AI（例：`chatgpt`）を選んで承認する。
4. 接続後の確認は、ChatGPT に「ctxbase に『接続テストOK（chatgpt）』と覚えておいて」と頼むのが確実。サーバー側の記録に、その追記が `via: chatgpt` で付けば完了。プランによっては読み取り専用になる場合があり、そのときは書き込みの確認だけできない。

## つまずき対処

- 認証がループする：PKCE（S256）に対応したクライアントであること。ctxbase は S256 以外の方式を受け付けない。
- 401 になる：承認した AI が設定 JSON の `agents` に存在するか確認する。

## 動作確認スナップショット

接続方式：リモート MCP ＋ OAuth。2026-12-07 に接続確認済み（所要時間の実測は README のスナップショット表を参照）。
