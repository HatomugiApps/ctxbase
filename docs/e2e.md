# 空環境 E2E 検証手順（ローカルハーネス / 実 Cloudflare 環境）

この文書は、ctxbase v0.3.0 を**空の環境から構築・接続・共有・バックアップ／復元・診断・撤去計画確認まで一通り通す**ための手順と、実 Cloudflare 環境での検証時に残す記録項目をまとめたものです。

- ローカル／モック検証（段階 14）: `npm run e2e:local`（`scripts/e2e-local.mjs`）でローカルの `wrangler dev --local` に対して全 10 段を実行します。
- 実 Cloudflare 環境 E2E・実 AI アプリ確認（段階 15）: 公開前の最終確認として、実アカウントと実クライアントで同じ手順を通し、下記の記録テンプレートに実測結果を残します。

> **注意**: 現時点（v0.3.0 公開前プレビュー）では実 Cloudflare 環境での所要時間や実測値はまだ計測していません。実環境の所要時間は段階 15 の実測後にのみ追記してください。

---

## 1. ローカル空環境 E2E ハーネス（`npm run e2e:local`）

### 前提

- Node.js 22.12.0 以上（22 LTS）
- `npm ci`（または `npm install`）済みで、固定版の Wrangler（`package.json` の `4.172.1`）がローカルに導入されていること
- インターネット接続や Cloudflare ログインは不要です

### 実行方法

```bash
npm run e2e:local
```

ヘルプ表示:

```bash
npm run e2e:local -- --help
```

### 安全ガード

`scripts/e2e-local.mjs` は以下の安全ガードを開始前に適用します。

- 環境変数の `CTXBASE_URL`・`CTXBASE_OWNER_TOKEN`・`CLOUDFLARE_*`・外部 LLM API キーを子プロセス環境から遮断し、独立した一時 `HOME` を割り当てるため、手元の `~/.config/ctxbase/owner.env` や既存 `.wrangler` / `.ctxbase` を読み込みません。
- 対象 URL が `http://localhost` または `http://127.0.0.1` 以外の場合、あるいは永続化先が一時ディレクトリ配下でない場合は開始前に停止します。
- 途中の段で失敗しても必ず停止し、起動した `wrangler dev --local` プロセスと一時ディレクトリを片付けます。

### 検証する 10 段階

| 段 | 内容 | 備考 |
|---|---|---|
| 1 | 一時ディレクトリとローカル永続化先の作成 | 既存環境・本番環境変数を遮断 |
| 2 | `bootstrap --dry-run` のローカル範囲確認 | Node/設定/Wrangler版・実 `wrangler deploy --dry-run` を実行（Cloudflare への通信なし） |
| 3 | `wrangler dev --local` 起動と `/health` 確認 | `{ ok: true, version: "0.3.0" }` と初期 `configState=absent` を確認 |
| 4 | オーナー初期設定・AI 登録・接続キー発行 | `scripts/admin.mjs` で 2 つの AI（`standard` / `careful`）を作成しチャレンジ発行 |
| 5 | 1 つ目の AI で MCP 一往復 | `initialize` → `read_context` → `remember` → `search` と `via: <agent>` 出所を確認（`npm run smoke` と重なる動作を実 `workerd` + DO で検証） |
| 6 | 2 つ目の AI で読み戻し・初回確認完了 | 別 AI からの読み戻し後に `/setup/onboarding/complete` で `verified` へ進むことを確認 |
| 7 | 設定込みバックアップ → 別の空環境へ復元 | `backup` → 空の 2 台目へ `restore`（dry-run 後に `--apply --yes`）し、記録・権限（ACL 拒否含む）・検索の復元を確認 |
| 8 | 稼働診断の確認 | `admin diagnostics --json` で版・設定状態・R2/DO/Rate Limit binding・移行要否・監査リングバッファを確認 |
| 9 | `removal-plan` の dry-run 確認 | `--dry-run --local-only` で削除が実行されないこと、`--delete` が拒否されること、ローカル環境が無傷であることを確認 |
| 10 | 後片付け | 起動した全プロセス停止と一時ディレクトリ削除（失敗時も必ず実行） |

---

## 2. 実 Cloudflare 環境 E2E での確認手順と記録項目（段階 15 向け）

段階 15 で実 Cloudflare 環境・実ブラウザ・実 AI アプリに対して同じ流れを通す際は、次の順序で実行し、結果と実測時間を下のテンプレートへ記録します。

### 実施順序の対応

1. **空環境構築**: `npm run bootstrap -- --dry-run` → `npm run bootstrap`（R2 バケット作成、Secret 登録、デプロイ、`/health`・`/setup/diagnostics` 確認）
2. **オーナー初期設定**: 実ブラウザで `/setup` を開き、AI 登録・権限設定・Bearer キー発行または OAuth 接続準備を行う
3. **1 つ目の AI アプリで一往復**: 実 AI アプリから接続し、`read_context`・`remember`・`search` の一往復と出所（`via: <agent>`）を確認
4. **2 つ目の AI アプリで読み戻し**: 別の AI アプリ（または別クライアント）から読み戻し、初回確認が「確認済み（`verified`）」へ進むことを確認
5. **バックアップと空環境復元**: `npm run backup` で設定込みバックアップを取得し、別の空の Worker／R2 環境へ `npm run restore`（dry-run → `--apply`）して記録・権限・検索の復元を確認
6. **診断と監査の確認**: `npm run admin -- diagnostics` と `npm run admin -- audit` で版・設定状態・全 binding（R2・DO・Rate Limit 5 種）・移行要否・監査履歴を確認
7. **撤去計画と撤去検証**: `npm run removal-plan` で対象を確認し、`docs/removal.md` に従って Durable Object の `deleted_classes` 移行・Worker 削除・Secret 確認・R2 バケット削除までを検証（テスト用環境のみ）

### 記録テンプレート（段階 15 で記入）

実 Cloudflare 環境での検証 1 回につき、次の項目を漏れなく記録します。

```markdown
## 実環境 E2E 検証記録

### 環境情報
- OS: （例: Windows 11 24H2 / macOS 15 / Ubuntu 24.04）
- Node.js: （`node --version` の出力）
- npm: （`npm --version` の出力）
- wrangler: （`npx --no-install wrangler --version` の出力）
- ブラウザ: （例: Google Chrome 1xx.x）
- AI アプリとプラン:
  - 1 つ目: （例: Claude Code / プラン名・版）
  - 2 つ目: （例: Claude / ChatGPT / Gemini CLI / プラン名・版）
- ctxbase の版とコミット: （例: `0.3.0` / `<git rev-parse --short HEAD>`）

### 実施時刻
- 開始時刻: （YYYY-MM-DD HH:MM TZ）
- 終了時刻: （YYYY-MM-DD HH:MM TZ）

### 所要時間の内訳（実測後に記入）
- 前提準備・Cloudflare ログイン／R2 有効化: （実測値）
- `bootstrap`（新規構築〜`/health`・診断確認）: （実測値）
- オーナー初期設定・AI 登録・接続設定: （実測値）
- 1 つ目の AI 接続・一往復確認: （実測値）
- 2 つ目の AI 接続・読み戻し・確認済み完了: （実測値）
- 設定込みバックアップ・空環境復元・復元後確認: （実測値）
- 診断・監査確認: （実測値）
- `removal-plan`・撤去手順の実確認: （実測値）
- 合計: （実測値）

### 結果サマリー
- 通った段:
- 通らなかった段・再試行した段:

### つまずいた場所と対処
- 発生箇所（段・コマンド・画面）:
- 症状・エラー内容（資格情報やトークン実値は記載しない）:
- 原因と対処（文書・CLI・UI・CI のどこに直すか）:
```

> **記録時の注意**: オーナートークン、Bearer キー、OAuth Secret、Cloudflare API トークン、アカウント ID などの機密値は記録に含めないでください。
