# 変更履歴（CHANGELOG）

ctxbase の主な変更点と、既存環境からの移行時の注意点をまとめています。

## [0.3.0] - 公開準備中（早期公開／開発者向けプレビュー）

> ※ この版はまだタグ作成および一般公開を行っていません。ローカルでの検証・整備を進めている段階であり、配布済みリリースではありません。

### 公開範囲の位置づけ

0.3.0 は **早期公開（開発者向けプレビュー）** です。自分の Cloudflare 環境で Markdown 正本を管理し、MCP の 3 ツール（`read_context` / `remember` / `search`）で複数の AI と記憶を共有するための最小構成と、オーナー向けの運用・保護機能を備えています。

### 主な変更点

- **Markdown 形式 v2 と entry ID**: 記憶ファイル先頭に形式マーカー（`<!-- ctxbase:format=2 -->`）、各エントリにサーバー付与の一意 ID（`<!-- ctxbase:entry=ent_... -->`）を導入。予約構造の書き込み拒否と、モデル出力時の境界タグ無害化を追加。旧形式（v1）は移行完了まで読み取り専用で互換維持。
- **設定 schema v2 と破損時 fail-closed**: `_system/config.json` に `schemaVersion: 2` と厳密なスキーマ検証、CAS（楽観的排他）、直前 5 世代の設定履歴を導入。設定が破損している間は通常の読み書きを止め、オーナートークンによる診断・復旧経路だけを開く。
- **欄と archive の厳密なキー判定・検索制御**: `spaces/<section>.md` と `spaces/archive/<section>-YYYY-MM.md` の厳密なキー検証と ACL 共通化を実施。検索に並び順、重複排除、上限（50 件／128 KB）での打ち切り明示、並列取得上限（8）を追加。
- **差分 transaction journal と header 履歴**: 欄単位の追記・archive 移動・固定 header 更新・まとめ案承認を Durable Object（`SectionAppender`）で直列化し、差分 journal（`_system/transactions/<section>.json`）による roll-forward 復旧と、header の直前 5 世代履歴（`_system/header-history/`）を追加。
- **まとめ案の自動下書き廃止と手動生成／依頼文コピーへの一本化**: 外部 LLM への自動下書き・自動送信経路を削除。オーナーが送信先と対象範囲（24 時間有効の snapshot）を確認して明示的に実行する手動生成と、外部 AI 用依頼文コピー／貼り付け保存のみに変更。破損したまとめ案は自動削除せず退避できるようにした。
- **OAuth v2 の永続化と厳密な束縛**: 動的クライアント登録を R2 へ永続化（未承認 30 分 TTL・上限 50 件／承認済み上限 100 件）。認可コードは 32 バイト以上の不透明ランダム値とし R2 CAS で一回限り消費。署名トークンを v2（`ctxa2` / `ctxr2`）へ刷新し、`agent`・`clientId`・`resource`・`scope`・`tokenEpoch`・`jti` を束縛。
- **オーナーセッションと HTTP 防御**: 署名付きセッション Cookie（`ctxs2`、有効期限 30 日）に `ownerSessionEpoch` による一括失効を導入。状態変更リクエストに `Origin` / `Sec-Fetch-Site`・`X-Ctxbase-CSRF`（または double-submit CSRF）・厳格な CSP・`X-Frame-Options: DENY`・`Cache-Control: no-store` 原則・CORS 非提供を徹底。
- **本文上限・5 種レート制限・エラー形式統一・書き込み検査改善**: エンドポイント別のリクエスト本文上限（`BODY_LIMITS`）、Workers Rate Limiting binding 5 種（概算・60 秒窓）、`X-Request-Id` 付きの統一エラー形式、秘密情報を含まない構造化ログを導入。書き込み検査はクレジットカード番号の Luhn＋IIN/BIN 検証とマイナンバー形式のチェックディジット検証を追加し、個人用追加ブロックはリテラル語句（`extraBlockLiterals`）のみとした。MCP プロトコル版ネゴシエーション（`2024-11-05` / `2025-03-26` / `2025-06-18`）に対応。
- **接続状態の 3 分離と確認コード一往復**: 接続状態を「未接続（`not_connected`）」「未確認（`connected_unverified`）」「確認済み（`verified`）」に分離し、確認コード（`[ctxbase-check:<CODE>]`）を使った最初の一往復で動作を確認する流れを導入。管理 CLI では `--token` 引数を禁止し、環境変数または設定ファイルのみとした。
- **設定込みバックアップと空環境復元**: `npm run backup` で設定・履歴・まとめ案・承認済み OAuth client を含むバックアップ（manifest＋SHA-256 検証付き）を取得し、`npm run restore` で空環境へ復元できるようにした（既存環境への上書き復元は意図的に未提供）。記録だけの `npm run pull` / `GET /export` もパス検証と原子的差し替えで安全化。
- **bootstrap 安全化と Wrangler 4 系移行**: `npm run bootstrap` を新規構築専用・既存環境保護に改め、Wrangler 4 系への移行、5 種 Rate Limiting binding の実検証、単機能コマンド群（`migrate` / `backup` / `restore` / `reset-owner-token` / `rotate-oauth-secret` / `removal-plan`）を整備。
- **監査リングバッファと運用・撤去手順**: 管理操作の成功・失敗を記録する直近 200 件のリングバッファ（`_system/audit.json`）と、[運用・障害対応手順（docs/operations.md）](docs/operations.md)、[撤去手順（docs/removal.md）](docs/removal.md)、[セキュリティポリシー（SECURITY.md）](SECURITY.md)、[対応アプリ一覧（docs/compatibility.md）](docs/compatibility.md) を整備。

### 0.2.x 以前からの移行チェックリスト

0.2.x 以前から 0.3.0 へ上げる場合は、必ず次の順序で進めてください。移行後は旧バージョンへ戻せないため、移行前バックアップの保全が前提です。

1. **デプロイ前に設定込みバックアップを取る**
   - `npm run backup -- ./backup-before-0.3.0` を実行し、現在の記憶と設定を手元へ保全します（設定込みバックアップには Bearer ハッシュが含まれるため、機密として安全に保管してください）。
2. **0.3.0 をデプロイする**
   - 公開タグを取得した状態で `npm run deploy` を実行します（既存環境の更新に `npm run bootstrap` は使いません）。
3. **デプロイ直後に移行を dry-run → apply まで一気に終える**
   - `npm run migrate -- dry-run` を実行し、対象件数・設定の変換点・発行された `report-id` を確認します。
   - 続けて `npm run migrate -- apply --report <report-id> --backup ./backup-before-0.3.0` を実行し、移行を完了させます（旧設定にカスタム正規表現や範囲外上限値・未知フィールドがある場合は、案内される `--confirm-*` オプションを付けて実行します）。
4. **移行完了を確認する**
   - `npm run admin -- diagnostics` で設定状態が `v2`、未移行オブジェクトが 0 件、Rate Limiting binding や Durable Object が正常であることを確認します。
5. **必要なアプリを再認可・再ログインする**
   - OAuth 接続していた AI アプリを専用 URL（`/mcp/<agent-id>`）で再認可します。
   - 必要に応じて `/setup` へ再ログインします。

### 互換性と移行時の注意点

- **移行完了までの書き込み停止**: デプロイ後から `migrate apply` が完了するまでの間、記憶の読み取り（`read_context` / `search`）は引き続き可能ですが、`remember` や設定変更などの書き込みは `migration_required` エラーで止まります。デプロイ後は間を置かずに移行を完了してください。
- **Bearer トークン**: agent ID やトークンハッシュなどの設定条件を維持したまま移行すれば、既存の Bearer トークン接続はそのまま継続できます。
- **旧 OAuth トークン（`ctxa1` / `ctxr1`）**: 0.3.0 では無効になります。OAuth で接続していたすべての AI アプリ（Claude / ChatGPT 等）は、移行後に専用 URL（`/mcp/<agent-id>`）から 1 回再認可が必要です。
- **ブラウザ再ログインが必要な場合**: 旧形式のセッション Cookie を使っていた場合や、セッション全失効（`session revoke-all`）、オーナートークン再発行（`reset-owner-token`）、OAuth 署名鍵の切り替え（`rotate-oauth-secret`）を行った場合は、`/setup` 画面での再ログインが必要です。
- **自動下書きの廃止**: 0.2.x にあったまとめ案の自動下書き機能はなくなりました。0.3.0 以降は、外部 LLM API キーが設定されていても自動送信は行われません。まとめ案の作成はオーナーが明示的に実行する手動生成（`proposal preview` → `generate`）と、外部 AI 用依頼文コピー／貼り付け保存（`proposal prompt` / `save`）だけです。
- **カスタム禁止正規表現の廃止**: 旧設定の `extraBlockPatterns`（カスタム正規表現）は 0.3.0 では実行されなくなり、個人用の追加ブロックはリテラル語句（`extraBlockLiterals`）だけになります。必要な語句はリテラル語句として登録し直してください。
- **旧 `CTXBASE_CONFIG` Secret**: 移行元としての読み取り専用互換のみ残しています。新規構築や通常運用の設定先には使いません。

---

## [0.2.0] - 過去の版

- `npm run bootstrap` による初期構築、`/setup` の初回ウィザード＋管理画面化、設定の `_system/config.json` 分離、OAuth の専用 URL 必須化とリフレッシュトークン追加、サーバー固定の必須運用ルール導入。

## [0.1.1] - 過去の版

- agent 別 URL（`/mcp/<agent-id>`）による名乗りの固定、サーバーによる接続身元の申告、オーナー向けセットアップ画面 `/setup` の初期版を追加。

## [0.1.0] - 過去の版

- 初回プロトタイプ公開。Cloudflare Workers ＋ R2 上の Markdown 正本、MCP 3 ツール（`read_context` / `remember` / `search`）、欄単位 ACL、片道 `inbox`、OAuth / Bearer 認証、`GET /export`。
