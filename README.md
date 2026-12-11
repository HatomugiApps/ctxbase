# ctxbase 0.3.0（早期公開／開発者向けプレビュー）

自分の Cloudflare 環境（Workers ＋ R2 ＋ Durable Objects）に Markdown 正本を置き、複数の AI アプリからリモート MCP で同じ記憶を読み書きするためのセルフホスト型サーバーです。

自分で Cloudflare アカウントを用意し、Worker のデプロイやバックアップ・資格情報の管理を行える開発者向けに提供しています。

## このプロジェクトで提供するもの

- **核となる仕組み**: 自分の Cloudflare 環境、R2 上の Markdown 正本（形式 v2）、MCP の 3 ツール（`read_context` / `remember` / `search`）、agent ごとの専用 URL（`/mcp/<agent-id>`）、サーバー付与の出所、欄単位の権限、追記専用の接続 AI、運用ルールのサーバー配布。
- **オーナー向けの運用機能**: ブラウザ画面（`/setup`）、管理 CLI（`npm run admin`）、欄ごとの固定 header（冒頭のまとめ・直前 5 世代履歴）、まとめ案のオーナー承認、設定込みバックアップと空環境への復元、データ・設定の移行と診断、直近 200 件の監査リングバッファ、運用・撤去手順。
- **まとめ案の生成**: オーナーが送信先と対象範囲を確認したうえで明示的に実行する手動生成と、外部 AI 用依頼文コピー／貼り付け保存のみ。外部 LLM への自動下書き・自動送信はありません。

## 約束しないもの（対象外）

- 第三者向けのホスティング提供
- AI 同士の交流広場、家族やチームでのマルチテナント共有
- ベクトル検索や意味ベースの自動想起
- 書き込みの自動承認、LLM による自動下書き・自動送信
- すべての MCP クライアントとの接続（確認済みの範囲は [対応アプリ一覧](docs/compatibility.md) のみ）
- 秘密情報の完全な検出
- 記憶本文に書かれた指示を接続先 AI が必ず無視することの保証

## `agent` とは何か

ctxbase における `agent` は、製品名そのものではなく、**出所（`via`）・読み書き権限・専用欄（`agent-<id>`）を共有する「役割／人格の単位」** です。

初期プリセットでは `claude-web`、`chatgpt`、`claude-code` のようにアプリ単位で分けていますが、これは既定の例にすぎません。同じ役割を複数のアプリで共有することも、同じアプリから別の役割を使い分けるために `agent` を分けて登録することもできます。

## データの流れと保存される記録の実物

```text
複数の AI アプリ
  │  リモート MCP（OAuth v2 / Bearer トークン、専用 URL: /mcp/<agent-id>）
  ▼
ctxbase (Cloudflare Workers + Durable Objects)
  サーバー付与の出所 ・ 欄単位の権限確認 ・ 追記専用＋直列化
  差分 transaction journal ・ 書き込み検査 ・ 運用ルールのサーバー配布
  │
  ▼
自分の R2 上の Markdown 正本（spaces/*.md・spaces/archive/*.md）
  ├─ 設定込みバックアップ: npm run backup（空環境への復元に対応）
  └─ 記録だけの取り出し:   npm run pull / GET /export
```

R2 に保存される記憶ファイル（形式 v2）は、次の姿です。

```markdown
<!-- ctxbase:format=2 -->
# 共有記憶

---
[2026-12-10T09:15:00.000Z | via: claude-code]
<!-- ctxbase:entry=ent_01234567-89ab-cdef-0123-456789abcdef -->

好きなケーキはティラミス。次に聞かれたら候補の先頭に出す。
```

日時、`via`（書いた agent ID）、entry ID はサーバーが認証情報から自動で付けます。接続した AI の自己申告は使いません。

## サーバーの仕組みで守れる範囲・緩和策・防げない範囲

実装で防げること、プロンプト層の緩和にとどまること、仕組みでは防げない限界を分けて明記します。より詳しい比較や Q&A は [よくある質問（docs/faq.md）](docs/faq.md) を参照してください。

### 通常の API 経路でサーバーが確認・制御すること

- **出所の付与**: 書き手の識別子（`via`）はツール引数ではなく、OAuth トークンまたは個別 Bearer トークンからサーバーが決定します。専用 URL（`/mcp/<agent-id>`）では資格情報と URL の不一致を 401（`agent_mismatch`）で拒否します。
- **欄単位のアクセス制御**: 通常の API（`read_context` / `remember` / `search`）では、権限のない欄を読み取り・検索・書き込みの対象にせず、サーバー側で権限を確認します。`inbox` は AI からの書き込み専用（読み戻せるのはオーナーのみ）、`agent-<id>` は該当 agent 本人とオーナーのみが扱えます。
- **追記専用の接続 AI と復旧の仕組み**: 接続 AI に提供するツールは `read_context` / `remember` / `search` の 3 つだけで、書き換え・削除ツールはありません。同一欄への追記は Durable Object（`SectionAppender`）で直列化し、archive 移動や固定 header 更新には差分 transaction journal と復旧手順を備えています。
- **書き込み時のパターン検査**: すべての追記はサーバー側の検査を通過し、登録パターン（組み込みの秘密鍵・API キー・電話番号・Luhn 検証付きカード番号・チェックディジット検証付きマイナンバー形式、および運用者が登録したリテラル語句）に一致したものを拒否します。拒否時は一致したラベルだけを返し、一致文字列自体は返しません。
- **承認の区別**: 接続 AI による通常の書き込み（`remember`）に承認ゲートはありません。そのまま共有欄へ書かせたくない相手は書き込み先を `inbox` に限定してください。一方、各欄の固定 header（冒頭のまとめ）へまとめ案を反映する操作には、オーナーによる明示的な承認が必要です。

### 緩和にとどまること

- **間接プロンプトインジェクション対策**: `read_context` の応答にサーバー固定の運用ルールを同梱し、記憶データを `<memory_entries trust="data-only">` などの境界タグで囲んで返します（出力時に本文内の予約タグも無害化します）。これらはプロンプト層の緩和策であり、記憶本文に書かれた指示を接続先 AI が必ず無視するとは約束できません。
- **秘密情報の誤送信防止**: クレジットカード番号やマイナンバー形式では検証式で誤検知を抑えていますが、登録パターンに一致しない言い換えや未登録形式は通過し得ます（完全な検出はできません）。

### 仕組みでは防げないこと

- **インフラ・資格情報・設定起因のリスク**: Cloudflare アカウントや R2 バケットへ直接アクセスできる権限、盗まれたオーナートークンや AI の資格情報、誤って広く設定された権限（ACL）までは ctxbase の API 構造では防げません。
- **データ消失の絶対保証**: オーナー自身による操作、環境や R2 バケットの削除、Cloudflare アカウント侵害や提供者側の障害まで保証するものではありません。定期的なバックアップが必要です。
- **外部 AI 側での扱い**: 読み出した記憶は、推論時に各接続先 AI ベンダーのサーバー上で平文として処理されます。
- **ファイル内の部分制限**: アクセス制御の境界はファイル（欄）単位です。ファイル内の見出しや区切り線で権限を分けることはできません。

## バックアップと記録だけの取り出しの違い

- **設定込みバックアップ（`npm run backup`）**: 記憶 Markdown（現行＋archive）に加え、設定（`_system/config.json`）、設定履歴、冒頭のまとめ履歴、まとめ案、接続状態、承認済み OAuth client 定義、移行レポート、監査リングバッファ等を manifest（SHA-256 チェックサム）付きで保存します。空環境への復元（`npm run restore`）に使えますが、**Bearer トークンの SHA-256 ハッシュを含むため機密として保管してください**。
  - 含まれないもの: Worker Secret、オーナートークンハッシュ、OAuth 署名鍵、外部 LLM API キー、OAuth 認可コード、未承認 OAuth client、pending transaction journal、proposal snapshot、平文の資格情報。
- **記録だけの取り出し（`npm run pull` / `GET /export`）**: R2 上の記憶 Markdown（`spaces/*.md` および `spaces/archive/*.md`）だけを手元へ保存します。設定や履歴を含まないため、環境全体の復元には使えません。

## 導入の入口

前提：Cloudflare アカウント（R2 有効化済み）、Node.js 22.12.0 以上（22 LTS）。

```bash
git clone https://github.com/HatomugiApps/ctxbase.git
cd ctxbase
npm install
npx wrangler login
npm run bootstrap
```

1. `npm run bootstrap` は新規構築専用です（既存環境を検知すると変更せず停止します）。まず確認だけしたい場合は `npm run bootstrap -- --dry-run` を実行してください。
2. Secret 登録前にオーナートークンが一度だけ表示されます。パスワード管理ツールへ保存してから続行してください。
3. デプロイと稼働診断が完了したら、表示された `/setup` URL をブラウザで開き、オーナートークンでサインインして AI の登録・接続・最初の一往復の確認へ進みます。

所要時間は環境や準備状況によって異なります（初回構築、1 アプリの接続、複数アプリの接続合計の目安と実測条件は [対応アプリ一覧（docs/compatibility.md）](docs/compatibility.md) を参照してください）。

既存の `0.2.x` 以前から更新・移行する場合は `npm run bootstrap` を使わず、[CHANGELOG.md](CHANGELOG.md) の移行チェックリストと [セルフホスト手順（docs/self-host.md）](docs/self-host.md) に従ってください。

## ドキュメント一覧

- **仕様・変更・安全**: [設計契約（docs/spec.md）](docs/spec.md) ／ [変更履歴・移行（CHANGELOG.md）](CHANGELOG.md) ／ [セキュリティポリシー（SECURITY.md）](SECURITY.md)
- **対応状況と導入**: [対応アプリ一覧（docs/compatibility.md）](docs/compatibility.md) ／ [セルフホスト手順（docs/self-host.md）](docs/self-host.md) ／ [カスタマイズ早見表（docs/customization.md）](docs/customization.md)
- **アプリ別の接続手順**: [Claude](docs/connect-claude.md) ／ [ChatGPT](docs/connect-chatgpt.md) ／ [Claude Code](docs/connect-claude-code.md) ／ [Gemini CLI（実バイナリ確認待ち）](docs/connect-gemini-cli.md)
- **運用・判断・例**: [運用・障害対応手順（docs/operations.md）](docs/operations.md) ／ [撤去手順（docs/removal.md）](docs/removal.md) ／ [よくある質問（docs/faq.md）](docs/faq.md) ／ [ユースケース集（docs/use-cases.md）](docs/use-cases.md)

## リポジトリ構成

```text
src/core/    プラットフォーム非依存コア（Markdown 形式 v2、設定 schema v2、欄単位 ACL、
             差分 transaction journal、書き込み検査、運用ルール、まとめ案、バックアップ、移行、監査）
src/worker/  Cloudflare Workers アダプター（MCP、OAuth v2 / Bearer 認証、Durable Object 直列化、
             R2 ストレージ、HTTP 防御・レート制限、/setup 画面、手動まとめ案 LLM クライアント）
presets/     設定見本（v2 設定見本、リテラル禁止語句見本、運用ルール文面、wrangler 設定見本）
docs/        設計契約、セルフホスト手順、対応表、接続手順、運用・撤去手順、FAQ、ユースケース
scripts/     オーナー用 CLI（bootstrap / admin / backup / restore / migrate / pull /
             reset-owner-token / rotate-oauth-secret / removal-plan / hash-token / smoke）
tests/       単体・統合・障害注入・文書整合テスト（npm test）
```

## 開発・ローカル確認

```bash
npm install
npm run typecheck # TypeScript 型チェック
npm test          # ビルド＋全テスト
npm run smoke     # ローカル実 HTTP 往復スモークテスト
npm run dev       # wrangler dev（Cloudflare 設定が必要）
```

## 報告と貢献の方針

- 通常のバグや「意図しない記憶の読み書き」は Issue テンプレートから報告してください。
- セキュリティ上の脆弱性は公開 Issue には書かず、[SECURITY.md](SECURITY.md) に従って GitHub の Private Vulnerability Reporting から報告してください。
- 初期公開期間は設計の一貫性を保つため、コア実装の修正は原則として作者が行い、外部 PR はドキュメントや手順書の改善を中心に受け付けます。

## ライセンス

Apache License 2.0（[LICENSE](LICENSE)）。

なお Apache License 2.0 第 6 条に基づき、このプロジェクトの固有名（ctxbase）を冠した第三者の商用ホスティング提供はライセンスの許諾範囲外です。
