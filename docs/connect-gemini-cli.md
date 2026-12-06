# 接続手順：Gemini CLI（エージェント型）

対象：Gemini CLI。Gemini のアプリ本体はカスタム MCP 接続の自由度が低いため、v0.1 の公式対象は CLI 経由とし、接続は agent ごとの Bearer トークンを使う。

## 手順

1. 自分の ctxbase をデプロイしておく（[self-host.md](self-host.md)）。
2. `/setup`（管理画面）で対象の AI（例：`gemini-cli`）の「接続用コマンドを生成する」を押すと、トークン入りの設定スニペットが表示されます。それを Gemini CLI の MCP 設定（`settings.json` の `mcpServers`）に貼ります。

   ```json
   {
     "mcpServers": {
       "ctxbase": {
         "httpUrl": "https://<あなたの Worker の URL>/mcp/gemini-cli",
         "headers": {
           "Authorization": "Bearer <表示されたトークン>"
         }
       }
     }
   }
   ```

   トークンはブラウザで生成され、サーバーにはハッシュしか送られません。平文の表示は一度だけです。出所はこのトークンからサーバーが決めます。

3. 接続の確認は `/setup` 画面で自動判定されます（対象の AI が「接続済み」になれば完了）。テスト用の書き込みは不要です。

## つまずき対処

- 401 になる：`/setup` で「トークンを再発行する」を行い、表示されるスニペットで設定し直すのが確実です（再発行すると以前のトークンは使えなくなります）。
- トークンの取り違えをエラーで分かるようにしたい：URL を `https://<あなたの Worker の URL>/mcp/gemini-cli` にすると、その agent のトークン以外は 401（agent_mismatch）で明示的に拒否される。黙って別の AI の名乗りで書き込まれることはない。

## 動作確認スナップショット

接続方式：リモート MCP ＋ Bearer。2026-12-07 に接続確認済み（所要時間の実測は README のスナップショット表を参照）。
