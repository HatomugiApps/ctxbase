# セルフホスト手順

自分の Cloudflare アカウントに ctxbase を立てる手順です。やることは、リポジトリをコピーして、コマンドを1つ実行して、表示された住所をブラウザで開く、それだけです。目安は数分です。その後の AI の接続や設定変更は、ブラウザの設定画面（/setup）から行います。

設定画面は、デプロイされた Worker の住所の下にあります。たとえば住所が `https://ctxbase.example.workers.dev` なら、設定画面は `https://ctxbase.example.workers.dev/setup` です。

## 前提

- Cloudflare アカウント（無料で始められます。R2 未有効化の場合は Cloudflare ダッシュボードで R2 を有効化しておきます）
- Node.js 22 LTS 以上（Wrangler 4 系は `npm install` で同梱されます）
- 複数の Cloudflare アカウントに所属している場合は、環境変数 `CLOUDFLARE_ACCOUNT_ID`（または `--account-id`）で対象アカウントを固定します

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

3. bootstrap を実行します（新規構築専用・既存保護）。まず確認したい場合は `npm run bootstrap -- --dry-run` を実行できます（トークン生成もリソース変更も行いません）。

   ```bash
   npm run bootstrap
   ```

   このコマンドは `wrangler.toml` を正本として自動で行います（`wrangler.toml` を書き換えることはありません）：

   - Node.js 22 LTS 以上・Wrangler 4 系・ログイン先アカウント・`wrangler deploy --dry-run` の事前確認
   - R2 バケット・Worker・Secret・既存設定の有無を調査し、状態を「新規」「再開可能」「構築済み」「競合」に判定（構築済みや競合時は何も変更せず停止）
   - R2 バケットの作成（未存在の場合のみ）
   - 新しいオーナートークンの生成と **Secret 登録前の1回限り表示・保存確認**（保存確認後に `CTXBASE_OWNER_TOKEN_HASH` と `CTXBASE_OAUTH_SECRET` を登録。既存 Secret は作り直しません）
   - Worker のデプロイ
   - デプロイ後の `GET /health`（`{"ok":true,"version":"..."}`）とオーナートークンによる `GET /setup/diagnostics` の検証（上限つき再試行）

   すべて確認できて初めて完了となり、セットアップ画面の URL（`/setup`）が表示されます。途中失敗した場合は、保存したオーナートークンを `CTXBASE_OWNER_TOKEN` に設定して同じコマンドで再開できます（トークンが分からない場合は `npm run reset-owner-token` を明示実行してください）。

   ※ 既存環境の更新には `npm run bootstrap` を使わず、単機能コマンド（`npm run backup` → `npm run deploy` → 必要時 `npm run migrate -- dry-run` / `apply` → `npm run admin -- diagnostics`）を順に進めます。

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

記憶と設定には触れず、オーナートークンだけを再発行します（以前のトークンとサインイン済みブラウザセッションはすべて無効になります）。対話確認（非対話環境では `--yes`）のうえ、新しいトークンは Secret 登録前に一度だけ表示されます。

## 運用メモ

- 実行時設定（AI 一覧・権限・禁止パターン・ルール文面）は R2 の `_system/config.json` に保存され、/setup からの変更は即時反映されます。再デプロイは要りません。
- 正本は R2 上の `spaces/*.md` です。設定・まとめ案・履歴を含むバックアップは `npm run backup`、空環境への復元は `npm run restore -- <バックアップディレクトリ> [--apply]`、記録だけの軽量取得は `npm run pull` を使用します（いずれも環境変数 `CTXBASE_URL` と `CTXBASE_OWNER_TOKEN` が必要）。
- 個人用の NG ワードは /setup の「禁止パターン」から追加してください（リポジトリにコミットされません）。
- 各単機能コマンドは `--help` で役割・オプション・安全な確認手順を確認できます（`bootstrap` / `backup` / `restore` / `migrate` / `reset-owner-token` / `rotate-oauth-secret` / `removal-plan` / `admin` / `pull`）。
- 紛失・漏えい・設定破損・依存サービス障害への対処は [運用・障害対応手順](operations.md)、環境を完全に削除する手順は [撤去手順](removal.md) を参照してください。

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
5. `curl https://<あなたの Worker の URL>/health` で `{"ok":true,"version":"0.2.0"}` を確認し、続いて `CTXBASE_URL=https://<あなたの Worker の URL> CTXBASE_OWNER_TOKEN=<トークン> npm run admin -- diagnostics` で R2・Durable Object・binding を確認する
