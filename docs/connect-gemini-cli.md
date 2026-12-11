# 接続手順：Gemini CLI（エージェント型）

> [!NOTE]
> Gemini のアプリ本体は対象外です。Gemini CLI については本手順書を用意していますが、リポジトリ内に実バイナリでの確認証跡がないため、現時点では **「手順あり・実バイナリ確認待ち」** として扱っています（実測済みではありません）。最新の確認状況は [対応アプリ一覧（docs/compatibility.md）](compatibility.md) を参照してください。

接続方式：**リモート MCP ＋ Bearer トークン**。

## 手順

1. 自分の ctxbase をデプロイし、`/setup` または `npm run admin -- agent add gemini-cli --bearer` で `agent` を登録しておきます（[self-host.md](self-host.md)）。
2. `/setup` で対象の AI（例：`gemini-cli`）の設定スニペットを生成するか、`npm run admin -- agent issue-token gemini-cli` を実行して Bearer トークンを発行します。表示された内容を Gemini CLI の MCP 設定（`settings.json` の `mcpServers`）へ設定します。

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

   - 専用 URL（`/mcp/gemini-cli`）を使うと、別の AI のトークンを誤って貼った場合に 401（`agent_mismatch`）で明示的に検知できます。
   - トークンは手元（ブラウザまたは管理 CLI プロセス）で生成され、サーバーには SHA-256 ハッシュのみ送信されます。平文の表示は一度だけです。
3. Gemini CLI から接続すると、`/setup` 上の状態はまず **「未確認（`connected_unverified`）」** になります。
4. `/setup` の案内に従って確認コード（`[ctxbase-check:<CODE>]`、有効期限 30 分）を使った **最初の一往復** を実行すると、状態が **「確認済み（`verified`）」** になります。

## トークンの再発行・失効

- 漏えいや設定し直しが必要なときは、`npm run admin -- agent issue-token gemini-cli` または `/setup` でトークンを再発行してください（以前のトークンは即座に無効になります）。
- 接続を止めたい場合は `npm run admin -- agent revoke gemini-cli` を実行します。

## つまずき対処

- **401 になる**: トークンの入力ミス、失効済み、または URL の ID とトークンの不一致（`agent_mismatch`）が原因です。専用 URL `/mcp/gemini-cli` と最新トークンで設定し直してください。
- **Gemini CLI 側の設定キー名が異なる場合**: Gemini CLI のアップデートで設定ファイル形式が変わることがあります。利用しているバージョンの公式ドキュメントでリモート HTTP MCP サーバーの設定キーを確認してください。

## 動作確認状況

**手順あり・実バイナリ確認待ち**（`0.3.0` での実バイナリ確認は未実施）。詳細は [対応アプリ一覧（docs/compatibility.md）](compatibility.md) を参照してください。
