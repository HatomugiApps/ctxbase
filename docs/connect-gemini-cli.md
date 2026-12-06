# 接続手順：Gemini CLI（エージェント型）

対象：Gemini CLI。Gemini のアプリ本体はカスタム MCP 接続の自由度が低いため、v0.1 の公式対象は CLI 経由とし、接続は agent ごとの Bearer トークンを使う。

## 手順

1. 自分の ctxbase をデプロイしておく（[self-host.md](self-host.md)）。
2. Gemini CLI の MCP 設定（`settings.json` の `mcpServers`）に、リモートサーバーとして登録する。

   ```json
   {
     "mcpServers": {
       "ctxbase": {
         "httpUrl": "https://<あなたの Worker の URL>/mcp",
         "headers": {
           "Authorization": "Bearer <gemini-cli 用に発行したトークン>"
         }
       }
     }
   }
   ```

3. トークンは、設定 JSON の `agents` に登録した該当 agent（例：`gemini-cli`）のものを使う。出所はこのトークンからサーバーが決める。
4. 起動後、`read_context` の呼び出しと、追記の出所が `via: gemini-cli` になることを確認する。

## つまずき対処

- 401 になる：トークンのハッシュが設定 JSON の `tokenSha256` と一致しているか（`node scripts/hash-token.mjs <トークン>` で再計算して比べる）。

## 動作確認スナップショット

<!-- 公開時点の実測で埋める：接続方式 / 所要時間 / 確認日 -->
（実測待ち）
