# 撤去手順（ctxbase を完全に削除する）

自分の Cloudflare アカウントから ctxbase を安全に撤去する手順です。

障害・漏えい時の対処は [運用・障害対応手順（docs/operations.md）](operations.md)、構築・バックアップ・移行手順は [セルフホスト手順（docs/self-host.md）](self-host.md)、脆弱性報告は [SECURITY.md](../SECURITY.md) を参照してください。

## 安全方針

- **すべてを無確認で消すワンコマンドは提供していません。** 誤ったアカウントや本番バケットの削除を防ぐためです。
- まず読み取り専用の案内コマンド `npm run removal-plan`（既定で dry-run、削除は一切実行しません）で **対象アカウント・Worker 名・R2 バケット名・Durable Object クラス・手順コマンド** を確認してから、以下の手順を 1 つずつ手動実行します。

```bash
# 対象アカウント・Worker名・バケット名と実行コマンドを確認（読み取り専用・削除なし）
npm run removal-plan

# 複数アカウント所属時は対象アカウントを固定
CLOUDFLARE_ACCOUNT_ID=<アカウントID> npm run removal-plan

# Wrangler でリモート照会せず wrangler.toml だけから手順を確認したい場合
npm run removal-plan -- --local-only
```

---

## 撤去の手順（1〜7）

### 1. 必要なら設定込みバックアップを取る

削除後の復元はできません。記憶や設定を残しておきたい場合は、撤去前に設定込みバックアップを取得します。

```bash
npm run backup -- ./backup-final
```

記録（Markdown）だけ軽く手元に保存したい場合は `npm run pull` でも取得できます。

### 2. AI アプリ側のコネクタを外す

接続していた各 AI アプリ（Claude / ChatGPT / Claude Code / Gemini CLI など）から、ctxbase の MCP コネクタや設定を削除します。これにより、撤去中に不要な再接続・エラー通知が飛び続けるのを防ぎます。

### 3. 対象アカウント・Worker 名・R2 バケット名を確認する

`npm run removal-plan` を実行し、表示された次の 3 点が **本当に撤去したい環境と一致していること** を目視確認します。

- Cloudflare アカウント（アカウント名・アカウント ID）
- Worker 名（正本: `wrangler.toml` の `name`）
- R2 バケット名（正本: `wrangler.toml` の `[[r2_buckets]]` の `bucket_name`）

複数アカウントに所属している場合は、以降のすべての Wrangler コマンドで `CLOUDFLARE_ACCOUNT_ID=<アカウントID>` を明示して実行してください。

### 4. Durable Object を外してから Worker と Secret を削除する

ctxbase は欄単位の追記直列化に Durable Object クラス `SectionAppender` を使っています。

- Durable Object クラスがバインドされたまま Worker を削除しようとすると、Cloudflare API の **Error 10064**（`script still in use by a durable object namespace`）で失敗することがあります。
- また、`[durable_objects]` バインディングを `wrangler.toml` に残したまま `deleted_classes` マイグレーションを当ててもエラーになります。

そのため、必ず次の順序で進めます。

#### 4a. バインディング削除と `deleted_classes` マイグレーション適用

1. 手元の作業コピーの `wrangler.toml` から `[durable_objects]` セクションを一時的に削除します（Git にコミットする必要はありません）。
2. 同じ `wrangler.toml` の末尾に、新しい `tag`（既存の `v1` と重ならない名前、例: `v2-remove-do`）で `deleted_classes = ["SectionAppender"]` のマイグレーションを追加します。

   ```toml
   [[migrations]]
   tag = "v2-remove-do"
   deleted_classes = ["SectionAppender"]
   ```

3. デプロイして Durable Object クラスを削除します。

   ```bash
   npx wrangler deploy
   ```

#### 4b. Worker を削除する

```bash
npx wrangler delete --name <Worker名>
```

#### 4c. Secret の確認と削除

Worker 削除後に Secret が残っていないか確認し、残っている場合は削除します。

```bash
npx wrangler secret list --format json --name <Worker名>
# 残存する Secret がある場合のみ、名前ごとに削除
npx wrangler secret delete <SECRET_NAME> --name <Worker名>
```

### 5. R2 バケットを空にしてから削除する

R2 バケットは中身が空でないと削除できません。また、Wrangler にはバケットを一括で空にするコマンドがないため、**何百件もあるオブジェクトを 1 件ずつ `wrangler r2 object delete` で消す手順は正規にしません**。

#### 5a. バケットを空にする

- **正規手順（推奨）**: Cloudflare ダッシュボード（`R2 Object Storage` → 対象バケット → `Settings`）から **「Empty Bucket」** を実行し、全オブジェクトを削除します。
- **CLI で空にしたい場合（代替手順）**:
  - **S3 互換 CLI（`rclone` または `aws cli`）**: R2 の S3 API トークンを使い、バケット内を一括削除します（例: `aws s3 rm s3://<バケット名> --recursive --endpoint-url https://<アカウントID>.r2.cloudflarestorage.com` や `rclone purge`）。使い終えた R2 API トークンは手順 7 で削除してください。
  - **一時ライフサイクルルール（1 日後失効）**: Cloudflare ダッシュボードのバケット設定で全オブジェクト対象のライフサイクルルール（1 日後に期限切れ削除）を設定し、空になった翌日以降にバケットを削除します。

#### 5b. R2 バケットを削除する

バケットが空になったことを確認してから削除します。

```bash
npx wrangler r2 bucket delete <バケット名>
```

### 6. 手元のファイル・設定・トークンを確認する

手元の端末やリポジトリに残っている設定・バックアップ・資格情報を確認し、不要なものを削除します。

- リポジトリ直下の `.env`
- リポジトリ直下の `.ctxbase/`（bootstrap の途中状態ファイルなど）
- 所有者用設定ファイル `~/.config/ctxbase/owner.env`（または `~/.config/ctxbase/env`）
- 手元に保存したバックアップディレクトリや `ctxbase-export.json`
- 各 AI アプリ側に保存した Bearer トークンや MCP 接続設定
- 4a で一時編集した `wrangler.toml`（リポジトリを残す場合は `git checkout -- wrangler.toml` 等で戻す）

### 7. 専用に作った API キー・トークンを止める

**ctxbase 専用に作成した場合だけ**、以下を提供者側で停止・削除します（他のアプリと共用しているキーを誤って止めないよう確認してください）。

- 外部 LLM API キー（Gemini / OpenAI / Anthropic など）
- Cloudflare API トークン（CLI デプロイや R2 S3 空化用に作ったもの）

---

## 実環境での確認が必要な範囲

次の項目は、実際の Cloudflare アカウント上のリソース削除を伴うため、ローカル検証（単体・統合テスト、fake Wrangler、ローカル workerd）だけでは実測できません。実環境での撤去・再作成を行う際は実際の応答を確認してください。

- **Durable Object 削除マイグレーション**: `[durable_objects]` バインディング削除＋`deleted_classes = ["SectionAppender"]` の `wrangler deploy` 後に `wrangler delete` で実際に Error 10064 が出ないこと
- **Worker 削除時の Secret の残り方と再作成時の挙動**: `wrangler delete` 後に `wrangler secret list` で Secret が完全に消えるか、または同名 Worker を再作成したときに旧 Secret が引き継がれるか
- **Cloudflare ダッシュボードの「Empty Bucket」と R2 バケット削除**: 実バケットの空化完了までの反映時間および `wrangler r2 bucket delete` の完了挙動
