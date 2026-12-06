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
4. 起動後の確認は、Gemini CLI に「ctxbase に『接続テストOK（gemini-cli）』と覚えておいて」と頼むのが確実。サーバー側の記録に、その追記が `via: gemini-cli` で付けば完了（起動しただけでは記録は増えない）。

## つまずき対処

- 401 になる：トークンのハッシュが設定 JSON の `tokenSha256` と一致しているか（`node scripts/hash-token.mjs <トークン>` で再計算して比べる）。
- トークンの取り違えをエラーで分かるようにしたい：URL を `https://<あなたの Worker の URL>/mcp/gemini-cli` にすると、その agent のトークン以外は 401（agent_mismatch）で明示的に拒否される。黙って別の AI の名乗りで書き込まれることはない。

## 動作確認スナップショット

接続方式：リモート MCP ＋ Bearer。2026-12-07 に接続確認済み（所要時間の実測は README のスナップショット表を参照）。
