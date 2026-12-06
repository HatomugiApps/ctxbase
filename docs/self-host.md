# セルフホスト手順

自分の Cloudflare アカウントに ctxbase を立てる手順です。目安：初回のサーバー構築に約15〜20分、構築後の AI クライアント接続は1アプリあたり約5分（いずれも開発者環境での実測ベースの目安です）。

## 前提

- Cloudflare アカウント（Workers と R2 が使えること。R2 は無料枠があります）
- Node.js 20 以上

## 手順

1. リポジトリを取得して依存を入れます。

   ```bash
   git clone <このリポジトリ> ctxbase
   cd ctxbase
   npm install
   ```

2. R2 バケットを作ります。

   ```bash
   npx wrangler r2 bucket create ctxbase
   ```

   バケット名を変える場合は `wrangler.toml` の `bucket_name` も合わせてください。

3. トークンを決めて、ハッシュ化します。必要なのは、オーナートークン1つと、接続する AI ごとのトークンです。

   ```bash
   node scripts/hash-token.mjs <決めたトークン>
   ```

4. 設定 JSON を作ります。`presets/config.example.json` を土台に、agent の一覧と権限、トークンのハッシュを自分の内容に書き換えます。

5. シークレットを登録します。設定 JSON はファイルではなくシークレットとして渡します。

   ```bash
   npx wrangler secret put CTXBASE_CONFIG      # 手順4の JSON を貼る
   npx wrangler secret put CTXBASE_OAUTH_SECRET # ランダムな長い文字列
   ```

6. デプロイします。

   ```bash
   npm run deploy
   ```

7. 動作確認をします。

   ```bash
   curl https://<あなたの Worker の URL>/health   # -> ok
   ```

8. AI アプリを接続します（docs/connect-*.md を参照）。

## 運用メモ

- 正本は R2 上の `spaces/*.md` です。手元への一括バックアップは `npm run pull`（環境変数 `CTXBASE_URL` と `CTXBASE_OWNER_TOKEN` が必要）。
- 個人用の NG ワードは、設定 JSON の `extraBlockPatterns` にだけ追加してください（リポジトリにコミットしない）。
- 運用ルールの文面を変える場合は、設定 JSON の `rulesText` に差し替え文面を入れます。
