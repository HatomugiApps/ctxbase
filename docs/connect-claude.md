# 接続手順：Claude（サブスク型チャット）

対象：Claude の有料プラン（カスタムコネクタ＝リモート MCP が使えるプラン）。

## 手順

1. 自分の ctxbase をデプロイしておく（[self-host.md](self-host.md)）。
2. Claude のサイドバーで「プラグイン」を開き、追加ボタンから「カスタムコネクタを追加」で、名前と URL `https://<あなたの Worker の URL>/mcp/claude-web` を入力して追加する。URL の末尾は、このアプリに名乗らせる AI の ID（例：`claude-web`）にする。
3. 認証が求められたら OAuth の画面に進む。ctxbase 側の承認画面が開いたら、オーナートークンを入力して承認する。名乗りは URL から固定されていて、承認画面には「この接続は `claude-web` として記録されます」と表示される（選ぶ工程はない）。
4. 接続後の確認は、Claude に「ctxbase に『接続テストOK（claude）』と覚えておいて」と頼むのが確実。サーバー側の記録に、その追記が `via: claude-web` で付けば完了。オーナーは `/setup` 画面でも確認できる。

## つまずき対処

- 401（agent_mismatch）になる：コネクタの URL の末尾の ID と、承認済みの名乗りが食い違っている。URL が `/mcp/claude-web` になっているか確認する。別の AI の URL を貼っているとこのエラーになる。
- 記録の出所が別の AI 名で付く：コネクタの URL がその AI 用のもの（`/mcp/<そのAIのID>`）になっているか確認する。承認画面で名乗りは選べない設計なので、直す場所は URL だけ。
- コネクタが OAuth 画面に進まない：URL が `/mcp/claude-web` で終わっているか、`/.well-known/oauth-authorization-server` にブラウザでアクセスできるか確認する。

## 動作確認スナップショット

接続方式：リモート MCP ＋ OAuth。2026-12-07 に接続確認済み（所要時間の実測は README のスナップショット表を参照）。
