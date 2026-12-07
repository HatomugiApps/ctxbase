# セルフホスト手順

自分の Cloudflare アカウントに ctxbase を立てる手順です。やることは、リポジトリをコピーして、コマンドを1つ実行して、表示された住所をブラウザで開く、それだけです。目安は数分です。その後の AI の接続や設定変更は、ブラウザの設定画面（/setup）から行います。

設定画面は、デプロイされた Worker の住所の下にあります。たとえば住所が `https://ctxbase.example.workers.dev` なら、設定画面は `https://ctxbase.example.workers.dev/setup` です。

## 前提

- Cloudflare アカウント（無料で始められます）
- Node.js 20 以上

## 手順

1. リポジトリを取得して依存を入れます。

   ```bash
   git clone https://github.com/HatomugiApps/ctxbase.git
   cd ctxbase
   npm install
   ```

2. Cloudflare にログインします。ブラウザが開くので、許可するだけです。

   ```bash
   npx wrangler login
   ```

3. bootstrap を実行します。

   ```bash
   npm run bootstrap
   ```

   このコマンドが自動で行うこと：

   - R2 バケット `ctxbase` の確認（無ければ作成）
   - オーナートークンと OAuth 署名鍵の自動生成
   - Secret の登録（`CTXBASE_OWNER_TOKEN_HASH` ＝オーナートークンの SHA-256 ハッシュ、`CTXBASE_OAUTH_SECRET`）。平文のオーナートークンがサーバー側に保存されることはありません
   - Worker のデプロイ

   完了時に、セットアップ画面の URL とオーナートークンが一度だけ表示されます。オーナートークンはパスワード管理ツールに保存してください。

4. 表示された URL（あなたの住所＋`/setup`）をブラウザで開き、オーナートークンを入力します。初回はセットアップウィザードが始まります。

   1. つなぐ AI を選ぶ
   2. AI を順に接続する（接続は通信検知で自動判定されます）
   3. 共有の範囲を決める（プリセット＋マトリクス）
   4. 最初の一往復を体験する

   完了後は、同じ /setup が管理画面になります（AI の追加・削除・失効、権限変更、禁止ワード、ルール編集、エクスポート）。

5. AI アプリを接続します（docs/connect-*.md を参照）。接続に使う URL やコマンドは、ウィザードと管理画面が完成形で表示します。

## オーナートークンを忘れたら

```bash
npm run reset-owner-token
```

記憶と設定には触れず、オーナートークンだけを再発行します（以前のトークンは使えなくなります）。新しいトークンは一度だけ表示されます。

## 運用メモ

- 実行時設定（AI 一覧・権限・禁止パターン・ルール文面）は R2 の `_system/config.json` に保存され、/setup からの変更は即時反映されます。再デプロイは要りません。
- 正本は R2 上の `spaces/*.md` です。手元への一括バックアップは /setup の一括エクスポート、または `npm run pull`（環境変数 `CTXBASE_URL` と `CTXBASE_OWNER_TOKEN` が必要）。
- 個人用の NG ワードは /setup の「禁止パターン」から追加してください（リポジトリにコミットされません）。

## v0.1.x から移行する場合

- 既存の `CTXBASE_CONFIG` シークレットはそのまま使えます（フォールバックとして読まれます）。/setup で最初に保存した時点で、設定は `_system/config.json` に移行します。
- OAuth で素の `/mcp` に接続していた AI（v0.1.x の承認が残っているもの）は、v0.2 では接続できません。コネクタの URL を `/mcp/<agent-id>` に変えて再承認してください（単発の作業です）。
- 記憶データ（`spaces/*.md`）には一切変更ありません。

## 上級者向け：手動セットアップ（CI など）

bootstrap を使わずに Secret を直接登録することもできます。

1. R2 バケットを作成：`npx wrangler r2 bucket create ctxbase`
2. オーナートークンを決め、`node scripts/hash-token.mjs <トークン>` でハッシュ化する
3. Secret を登録する：
   - `CTXBASE_OWNER_TOKEN_HASH`：手順2のハッシュ
   - `CTXBASE_OAUTH_SECRET`：ランダムな長い文字列
   - （旧方式の互換用）`CTXBASE_CONFIG`：`presets/config.example.json` を土台にした設定 JSON 全体。登録した場合も、AI の追加や権限変更は /setup から行えます
4. `npm run deploy`
5. `curl https://<あなたの Worker の URL>/health` で `ok` を確認する
