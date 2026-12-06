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
4. セッション開始後、`read_context` の呼び出しと、追記の出所が `via: claude-code` になることを確認する。

## つまずき対処

- 401 になる：トークンのハッシュが設定 JSON の `tokenSha256` と一致しているか（`node scripts/hash-token.mjs <トークン>` で再計算して比べる）。
- 自分の作業メモ欄が欲しい：欄 `agent-claude-code` は本人のトークンでだけ読み書きできる（他の AI からは見えない）。

## 動作確認スナップショット

<!-- 公開時点の実測で埋める：接続方式 / 所要時間 / 確認日 -->
（実測待ち）
