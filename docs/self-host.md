# セルフホスト手順

自分の Cloudflare アカウントに ctxbase `0.3.0`（早期公開／開発者向けプレビュー）を構築・更新・移行・バックアップするための手順です。

構築後の AI 接続や日々の設定変更は、デプロイした Worker の `/setup` 画面または管理 CLI（`npm run admin`）から行います。たとえば Worker の URL が `https://ctxbase.example.workers.dev` なら、設定画面は `https://ctxbase.example.workers.dev/setup` です。

---

## 前提条件

- **Cloudflare アカウント**: 無料プランから始められます。R2 が未有効化の場合は、Cloudflare ダッシュボードで R2 を有効化しておいてください。
- **Node.js 22.12.0 以上（22 LTS）**: 同梱の Wrangler 4 系（`npm install` で導入）は Node.js 22.12.0 以上を必要とします。
- **複数アカウントに所属している場合**: 環境変数 `CLOUDFLARE_ACCOUNT_ID`（または `--account-id`）で対象アカウントを固定してください。

---

## 1. 新規構築（bootstrap）

所要時間はアカウントの準備状況や回線環境によって異なります（初回構築とアプリ接続を分けた目安・実測条件は [対応アプリ一覧](compatibility.md) を参照してください）。

1. リポジトリを取得し、利用する公開タグをチェックアウトして依存を入れます。

   ```bash
   git clone https://github.com/HatomugiApps/ctxbase.git
   cd ctxbase
   # 公開後は利用する公開タグをチェックアウトしてから進めます（例: git checkout v0.3.0）
   npm install
   ```

2. Cloudflare にログインします。

   ```bash
   npx wrangler login
   ```

3. `bootstrap` を実行します（**新規構築専用・既存環境保護**）。変更せずに事前確認だけ行いたい場合は `npm run bootstrap -- --dry-run` を先に実行してください。

   ```bash
   npm run bootstrap
   ```

   `bootstrap` は `wrangler.toml` を正本として次の処理を自動実行します（`wrangler.toml` は書き換えません）。

   - Node.js 22.12.0 以上・Wrangler 4 系・ログイン先アカウント・`wrangler deploy --dry-run` の確認
   - R2 バケット・Worker・Secret・既存設定の有無を調査し、「新規」「再開可能」「構築済み」「競合」を判定（構築済み・競合時は何も変更せず停止）
   - R2 バケットの作成（未存在時のみ）
   - 新しいオーナートークンの生成と **Secret 登録前の 1 回限り表示・保存確認**（保存確認後に `CTXBASE_OWNER_TOKEN_HASH` と `CTXBASE_OAUTH_SECRET` を登録。既存 Secret は上書きしません）
   - Worker のデプロイ
   - デプロイ後の `GET /health`（`{"ok":true,"version":"0.3.0"}`）および `GET /setup/diagnostics` による稼働確認（上限付き再試行）

   途中失敗した場合は、保存したオーナートークンを `CTXBASE_OWNER_TOKEN` に設定して同じコマンドで再開できます（トークンを控える前に中断した場合は `npm run reset-owner-token` で再発行してください）。

4. 完了後に表示される `/setup` URL をブラウザで開き、オーナートークンでサインインします。初回ウィザードに沿って AI の追加、専用 URL・トークンの設定、共有範囲の選択、確認コードによる最初の一往復まで進めます。

5. 各 AI アプリの接続手順は [対応アプリ一覧](compatibility.md) と各 `docs/connect-*.md` を参照してください。

---

## 2. 既存環境の更新手順

**既存環境の更新に `npm run bootstrap` は使いません。** また、通常運用では `master` ブランチの最新をそのまま追うのではなく、**公開タグ（例：`v0.3.0` のようなリリース済みタグ）を取得して更新する**ことを前提にしてください。

1. **更新前に設定込みバックアップを取る**

   ```bash
   npm run backup -- ./backup-before-update
   ```

2. **公開タグを取得して依存を更新する**

   ```bash
   git fetch --tags
   git checkout <公開タグ>
   npm install
   ```

3. **デプロイする**

   ```bash
   npm run deploy
   ```

4. **必要に応じてデータ・設定の移行を実行する**

   版をまたぐ形式変更がある場合は、デプロイ直後に `migrate` の `dry-run` → `apply` を続けて実行します（下の「3. 0.2.x 以前からの移行」を参照）。

5. **稼働と構成を診断する**

   ```bash
   curl https://<あなたの Worker の URL>/health
   # {"ok":true,"version":"0.3.0"}

   npm run admin -- diagnostics
   ```

---

## 3. 0.2.x 以前からの移行

0.2.x 以前（Markdown 形式 v1・設定 schema v1・旧 `CTXBASE_CONFIG`）から `0.3.0` へ上げる場合は、必ず次の順序で進めてください。移行後は旧バージョンへ戻せません。詳細と互換性の注意点は [CHANGELOG.md](../CHANGELOG.md) もあわせて確認してください。

1. **デプロイ前に設定込みバックアップを取得する**

   ```bash
   npm run backup -- ./backup-before-0.3.0
   ```

2. **`0.3.0` をデプロイする**

   ```bash
   npm run deploy
   ```

   ※ デプロイ完了後から移行完了までの間、読み取り（`read_context` / `search`）は継続できますが、`remember` や設定変更は `migration_required` エラーで止まります。間を置かずに手順 3 へ進んでください。

3. **移行の `dry-run` → `apply` を一気に終える**

   ```bash
   # 1) 対象件数・設定の変換点・report ID を確認（データ変更なし）
   npm run migrate -- dry-run

   # 2) 発行された report ID を指定して v2 へ移行
   npm run migrate -- apply --report <report-id> --backup ./backup-before-0.3.0
   ```

   旧設定にカスタム正規表現（`extraBlockPatterns`）、範囲外の上限値、未知フィールドが含まれる場合は、`dry-run` の案内に従って `--confirm-drop-custom-regex` / `--confirm-clamp-limits` / `--confirm-drop-unknown-fields` を付けて実行します。途中で中断した場合は、同じ `--report <report-id>` で再開できます。

4. **診断と再認可を行う**
   - `npm run admin -- diagnostics` で設定が `v2`・未移行 0 件・5 種 Rate Limiting binding 正常であることを確認します。
   - **OAuth 接続の AI アプリ**: 旧トークン（`ctxa1` / `ctxr1`）は無効になるため、専用 URL（`/mcp/<agent-id>`）から 1 回再認可してください。
   - **Bearer 接続の AI アプリ**: agent ID やトークンハッシュの条件を保っていれば継続できます。
   - **旧 `CTXBASE_CONFIG` Secret**: 移行後は `_system/config.json`（v2）が正本になります。旧 `CTXBASE_CONFIG` は移行元としてのみ扱われ、正規の設定手順としては使いません。移行完了・診断確認後に不要であれば `npx wrangler secret delete CTXBASE_CONFIG` で削除できます。

---

## 4. バックアップと復元（`backup` / `restore` と `pull` の違い）

| コマンド | 対象 | 環境全体の復元 | 取り扱い |
|---|---|---|---|
| `npm run backup -- [<出力先>]` | 記憶 Markdown（現行＋archive）、設定、設定履歴、header 履歴、まとめ案、接続状態、承認済み OAuth client、移行レポート、監査リングバッファ、manifest（SHA-256） | **空環境へ復元可**（`npm run restore`） | **Bearer トークンハッシュを含むため機密扱い** |
| `npm run pull` / `GET /export` | 記憶 Markdown（`spaces/*.md`・`spaces/archive/*.md`）のみ | **不可**（設定・履歴を含まない） | 記録の軽量な手元保存用 |

### 設定込みバックアップに含まれないもの

以下はバックアップに含まれません。復元先環境で個別に用意・再認可してください。

- Worker Secret、オーナートークンハッシュ（`CTXBASE_OWNER_TOKEN_HASH`）、OAuth 署名鍵（`CTXBASE_OAUTH_SECRET`）、外部 LLM API キー
- OAuth 認可コード、未承認 OAuth client、pending transaction journal、proposal snapshot、平文の資格情報

### 空環境への復元手順

`npm run restore` は既存環境への上書き（`--replace`）を行いません。新しく作った空の ctxbase 環境に対して実行します。

```bash
# 1) 事前検証（既定で dry-run・変更なし）
CTXBASE_URL=https://<新しい空環境 URL> CTXBASE_OWNER_TOKEN=<新環境のオーナートークン> \
  npm run restore -- ./backup-dir

# 2) 問題がなければ適用
CTXBASE_URL=https://<新しい空環境 URL> CTXBASE_OWNER_TOKEN=<新環境のオーナートークン> \
  npm run restore -- ./backup-dir --apply
```

復元後は、新しい環境の OAuth 署名鍵に合わせて OAuth 接続アプリを再認可し、まとめ案の手動生成を使う場合は外部 LLM API キーを再登録してください。

---

## 5. 管理 CLI とオーナートークンの安全な渡し方

`npm run admin`、`npm run backup`、`npm run restore`、`npm run migrate`、`npm run pull` では、シェル履歴への残留を防ぐため `--token` 引数を禁止しています。`CTXBASE_URL`・`CTXBASE_OWNER_TOKEN` は環境変数または設定ファイルで指定します。

読み込みの優先順位は次のとおりです（上が優先され、上位で未設定のキーは下位のファイルから補完されます）。

1. コマンドライン引数 `--url`（`CTXBASE_URL` のみ）
2. プロセスの環境変数（`CTXBASE_URL`・`CTXBASE_OWNER_TOKEN`）
3. プロジェクトの `.ctxbase/owner.env`（設定ファイル内で最優先）
4. プロジェクトの `.env`
5. `~/.config/ctxbase/owner.env`
6. `~/.config/ctxbase/env`

```bash
# .ctxbase/owner.env や ~/.config/ctxbase/owner.env の例（パーミッション 600 推奨）
CTXBASE_URL=https://ctxbase.example.workers.dev
CTXBASE_OWNER_TOKEN=ctxo_...
```

オーナートークンを紛失・漏えいした場合は、記憶と設定を保ったまま再発行できます（旧トークンと全ブラウザセッションが無効になります）。

```bash
npm run reset-owner-token
```

---

## 6. 運用・障害対応・撤去への導線

- 紛失・漏えい・誤権限・設定破損・pending journal・Cloudflare 障害などの対処: [運用・障害対応手順（docs/operations.md）](operations.md)
- 環境を完全に削除する手順（読み取り専用の `npm run removal-plan` から開始）: [撤去手順（docs/removal.md）](removal.md)
- 日々のカスタマイズと管理 CLI 一覧: [カスタマイズ早見表（docs/customization.md）](customization.md)
- 脆弱性報告の窓口: [SECURITY.md](../SECURITY.md)

---

## 参考：bootstrap を使わない手動セットアップ（上級者・CI 向け）

`npm run bootstrap` を使わずに新規構築する手順です。設定本体は Worker Secret ではなく、デプロイ後に `/setup` または `npm run admin` で `_system/config.json`（v2）へ作成します（旧 `CTXBASE_CONFIG` は新規構築では使いません）。

1. R2 バケットを作成する：`npx wrangler r2 bucket create ctxbase`
2. オーナートークンを用意し、`node scripts/hash-token.mjs <トークン>` で SHA-256 ハッシュを作る
3. 必須の Worker Secret 2 つを登録する（`npx wrangler secret put`）：
   - `CTXBASE_OWNER_TOKEN_HASH`：手順 2 のハッシュ
   - `CTXBASE_OAUTH_SECRET`：ランダムな長い署名鍵
4. `npm run deploy`
5. `curl https://<あなたの Worker の URL>/health` で `{"ok":true,"version":"0.3.0"}` を確認し、続いて `CTXBASE_URL=https://<あなたの Worker の URL> CTXBASE_OWNER_TOKEN=<トークン> npm run admin -- diagnostics` で R2・Durable Object・5 種 Rate Limiting binding を確認する
6. ブラウザで `/setup` を開いて初期設定を完了する
