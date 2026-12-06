# 接続手順：Claude Code（エージェント型）

対象：Claude Code。接続は agent ごとの Bearer トークンを使う。

## 手順

1. 自分の ctxbase をデプロイしておく（[self-host.md](self-host.md)）。
2. MCP サーバーを登録する。

   ```bash
   claude mcp add --transport http ctxbase https://<あなたの Worker の URL>/mcp \
     --header "Authorization: Bearer <claude-code 用に発行したトークン>"
   ```

3. トークンは、設定 JSON の `agents` に登録した該当 agent（例：`claude-code`）のものを使う。出所はこのトークンからサーバーが決めるため、別の AI の名前を名乗ることはできない。
4. セッション開始後の確認は、Claude Code に「ctxbase に『接続テストOK（claude-code）』と覚えておいて」と頼むのが確実。サーバー側の記録に、その追記が `via: claude-code` で付けば完了（セッションを開いただけでは記録は増えない）。

## つまずき対処

- 401 になる：トークンのハッシュが設定 JSON の `tokenSha256` と一致しているか（`node scripts/hash-token.mjs <トークン>` で再計算して比べる）。
- トークンの取り違えをエラーで分かるようにしたい：URL を `https://<あなたの Worker の URL>/mcp/claude-code` にすると、その agent のトークン以外は 401（agent_mismatch）で明示的に拒否される。黙って別の AI の名乗りで書き込まれることはない。
- 自分の作業メモ欄が欲しい：欄 `agent-claude-code` は本人のトークンでだけ読み書きできる（他の AI からは見えない）。

## 動作確認スナップショット

接続方式：リモート MCP ＋ Bearer。2026-12-07 に接続確認済み（所要時間の実測は README のスナップショット表を参照）。
