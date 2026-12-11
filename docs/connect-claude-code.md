# 接続手順：Claude Code（エージェント型）

対象：Claude Code。接続方式は **リモート MCP ＋ Bearer トークン** です。

## 手順

1. 自分の ctxbase をデプロイし、`/setup` または `npm run admin -- agent add claude-code --bearer` で `agent` を登録しておきます（[self-host.md](self-host.md)）。
2. `/setup` で対象の AI（例：`claude-code`）の接続用コマンドを生成するか、`npm run admin -- agent issue-token claude-code` を実行して Bearer トークンを発行します。表示されたコマンドで MCP サーバーを登録します。

   ```bash
   claude mcp add --transport http ctxbase https://<あなたの Worker の URL>/mcp/claude-code \
     --header "Authorization: Bearer <表示されたトークン>"
   ```

   - 専用 URL（`/mcp/claude-code`）を使うと、別の AI のトークンを誤って設定した場合に 401（`agent_mismatch`）で明示的に検知できます。
   - トークンは手元（ブラウザまたは管理 CLI プロセス）で生成され、サーバーには SHA-256 ハッシュのみ送信されます。平文の表示は一度だけなので、その場で登録してください。
3. Claude Code から接続すると、`/setup` 上の状態はまず **「未確認（`connected_unverified`）」** になります。
4. `/setup` の案内に従って確認コード（`[ctxbase-check:<CODE>]`、有効期限 30 分）を使った **最初の一往復** を実行すると、状態が **「確認済み（`verified`）」** になります。

## トークンの再発行・失効

- 漏えいや設定し直しが必要なときは、`npm run admin -- agent issue-token claude-code` または `/setup` でトークンを再発行してください（再発行すると以前のトークンは即座に無効になります）。
- いったん接続を止めたい場合は `npm run admin -- agent revoke claude-code` を実行します。
- `0.2.x` 以前から `0.3.0` へ移行する場合、agent ID やトークンハッシュの条件を保っていれば Bearer トークンはそのまま継続できます。

## つまずき対処

- **401 になる**: トークンの入力ミス、失効済み、または URL の ID とトークンの不一致（`agent_mismatch`）が原因です。専用 URL `/mcp/claude-code` と最新トークンで登録し直してください。
- **自分専用の作業メモ欄を使いたい**: 欄 `agent-claude-code` は通常の API では本人（とオーナー）だけが読み書きできます。

## 動作確認状況

最新の確認状況（確認日・項目別の確認済み／未確認・ctxbase の版）は [対応アプリ一覧（docs/compatibility.md）](compatibility.md) を参照してください。
