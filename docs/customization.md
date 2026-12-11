# カスタマイズ早見表

初回セットアップ完了後、日々の記録の追記、閾値超過時のアーカイブ移動、登録パターンに一致する秘密情報の書き込み拒否はサーバー側で動作します。まとめ案の作成と固定 header への反映は自動では行われず、オーナーの明示的な操作と承認が必要です。

設定変更や状態確認は、手元のターミナルから `npm run admin`（環境変数または `~/.config/ctxbase/owner.env` の `CTXBASE_URL` と `CTXBASE_OWNER_TOKEN` を使用、`--token` 引数は不可）で実行でき、同じ操作はブラウザの `/setup` からも即時反映されます（再デプロイ不要）。

| やりたいこと | 管理 CLI（手元・ブラウザ不要） | ブラウザ画面（`/setup`） | 反映 |
|---|---|---|---|
| 全体状態・接続状況の確認 | `npm run admin -- status` | 「設定と管理」トップ | — |
| 稼働・設定・binding 診断 | `npm run admin -- diagnostics` | — | — |
| 監査リングバッファ確認（直近 200 件） | `npm run admin -- audit [--limit N]` | 直近要約 | — |
| 一時預かり（`inbox`）の確認 | `npm run admin -- inbox` | 「最近の記録」→ 一時預かり | — |
| 最近の記録の確認 | `npm run admin -- recent [<欄名>]` | 「最近の記録」 | — |
| 接続する AI（`agent`）の追加 | `npm run admin -- agent add <id> [--bearer\|--oauth] [--label <名>]` | 「つないでいるAI」→ AIを追加する | 即時 |
| AI の削除 | `npm run admin -- agent remove <id>` | 「つないでいるAI」→ 一覧から削除（記録は残る） | 即時 |
| AI の接続失効（Bearer 削除＋OAuth epoch 更新） | `npm run admin -- agent revoke <id>` | 「つないでいるAI」→ 接続を無効にする | 即時 |
| Bearer トークンの発行・再発行 | `npm run admin -- agent issue-token <id>` | 「つないでいるAI」→ 接続キーを再発行 | 即時 |
| 共有メモ欄の追加・解除 | `npm run admin -- section add\|remove <欄名>` | 「共有の範囲」→ 共有メモを増やす | 即時 |
| AI ごとの共有範囲の変更 | `npm run admin -- acl <id> --read ... --write ...`（一括: `acl --preset standard\|careful\|none`） | 「共有の範囲」表 | 即時 |
| 固定 header（冒頭のまとめ）の確認・直接更新 | `npm run admin -- header show\|set <欄名> <Markdownファイル>` | 「冒頭のまとめを直接編集する」 | 即時 |
| まとめ案の事前確認（snapshot 作成） | `npm run admin -- proposal preview <欄名>` | 「記録のまとめ案を作る」 | — |
| 外部 AI 用依頼文の取得・結果の貼り付け保存 | `npm run admin -- proposal prompt <欄名>` ／ `proposal save <欄名> <JSONファイル> --snapshot <id>` | 「外部AI用依頼文をコピー」／「貼り付け保存」 | 即時 |
| 外部 LLM でのまとめ案手動生成 | `npm run admin -- proposal generate <欄名>` | 「まとめ案を手動生成する」 | 即時 |
| まとめ案の確認・承認（header 反映）・破棄 | `npm run admin -- proposal list\|show\|approve\|reject <欄名>` | 「確認待ちのまとめ案」 | 即時 |
| 破損したまとめ案の退避・削除 | `npm run admin -- proposal recover <欄名> --quarantine\|--delete` | — | 即時 |
| 保存を拒否する語句（リテラル）の追加・判定 | `npm run admin -- block list\|add\|remove\|test` | 「保存を拒否する語句」 | 即時 |
| AI に配るカスタム運用ルールの変更 | `npm run admin -- rules show\|set <ファイル>\|reset` | 「AIに配る共通ルール」 | 即時 |
| 保管件数・文字数の上限変更 | `npm run admin -- limits [--max-entries <N> ...]` | 「バックアップと保管件数の上限」 | 即時 |
| 全ブラウザセッションの一括失効 | `npm run admin -- session revoke-all` | — | 即時 |
| オーナートークンの再発行 | `npm run reset-owner-token`（記憶と設定は消えない） | — | Secret 更新後すぐ |
| OAuth 署名鍵のローテーション | `npm run rotate-oauth-secret` | — | Secret 更新後すぐ |
| 設定込みバックアップ（空環境へ復元可） | `npm run backup -- [<出力先>]`（`npm run admin -- backup` でも同じ） | — | — |
| 記録（Markdown）だけの取り出し | `npm run pull`（`spaces/*.md` のみ保存） | 「すべての記録をダウンロード（JSON）」 | — |

---

## 欄と権限（ACL）の設計

- 欄は「話題」ごとではなく、**見せたい・書かせたい AI（`agent`）の組み合わせが違うとき** にだけ分けます。
- `agent` はアプリ名そのものではなく、出所・権限・専用欄（`agent-<id>`）を共有する役割の単位です。同じ役割を複数アプリで共有することも、別役割を同じアプリから使い分けるために `agent` を分けることもできます。
- 書き込みをそのまま共有欄へ任せたくない AI には、書き込み先を片道受け箱 `inbox` に限定してください（`inbox` はオーナーだけが読めます）。

---

## 固定 header（冒頭のまとめ）と履歴

各メモ欄の冒頭には、会話の最初に毎回 AI へ渡される前提（固定 header）を置けます。古い追記がアーカイブ（`spaces/archive/<欄>-YYYY-MM.md`）へ移っても、固定 header は現行ファイルに残ります。

- オーナーは `npm run admin -- header set <欄名> <Markdownファイル>` または `/setup` から固定 header を直接置き換えられます（上限 512 KiB）。
- 直接更新・まとめ案承認のどちらでも、変更前の header は `_system/header-history/<欄名>/` に **直前 5 世代** まで履歴として保存されます。

---

## まとめ案の作成（手動生成と依頼文コピーのみ）

**ctxbase にはまとめ案の自動下書き機能や外部 LLM への自動送信経路がありません。** 外部 LLM API キーが設定されていても、オーナーが明示的に実行しない限り外部へ送信されません。

まとめ案の作成方法は次の 2 つだけです。いずれも作成直後は確認待ちとして保存され、オーナーが承認したときだけ固定 header へ反映されます。

### 方法 A：外部 AI 用依頼文コピー／貼り付け保存（API キー不要）

1. 対象欄のスナップショット（24 時間有効）と依頼文を取得します。

   ```bash
   npm run admin -- proposal preview shared
   npm run admin -- proposal prompt shared
   ```

2. 表示された依頼文を普段使っている AI へ貼り付け、返ってきた JSON をファイルに保存して取り込みます。

   ```bash
   npm run admin -- proposal save shared ./draft.json --snapshot <snapshotId>
   ```

3. 内容を確認し、問題なければ承認します（手直しした Markdown ファイルで承認することもできます）。

   ```bash
   npm run admin -- proposal show shared
   npm run admin -- proposal approve shared
   ```

### 方法 B：オーナーによる手動生成（Worker に外部 LLM API キーを設定している場合）

1. まず `proposal preview` で **送信先（provider / model / base URL）・対象欄・対象件数・平文送信であること** を確認します。複数の外部 LLM API キーを登録している場合は、`PROMOTION_PROVIDER` で送信先を 1 つに固定しておく必要があります。

   ```bash
   npm run admin -- proposal preview shared
   ```

2. 内容を確認したうえで手動生成を実行します（入力上限 128 KiB・タイムアウト 30 秒・自動再試行なし）。

   ```bash
   npm run admin -- proposal generate shared
   ```

3. 生成されたまとめ案を確認し、オーナーが承認または破棄します。

   ```bash
   npm run admin -- proposal show shared
   npm run admin -- proposal approve shared
   # 破棄する場合: npm run admin -- proposal reject shared
   ```

---

## 書き込み検査（禁止語句）と運用ルール

- **保存を拒否する語句**: 組み込みパターン（秘密鍵ヘッダ・各種 API キー形式・JWT・日本の電話番号・Luhn 検証付きカード番号・チェックディジット検証付きマイナンバー形式）に加え、オーナーが **リテラル語句（`extraBlockLiterals`、最大 100 件）** を追加できます。カスタム正規表現は実行されません。登録パターンに一致しない言い換え等は通過し得るため、秘密情報は書かせない運用と併用してください。
- **運用ルール**: `read_context` には「サーバー固定の注意事項（変更不可）」の後ろにカスタム運用ルールが同梱されます。運用ルールを変えたい場合は `npm run admin -- rules set <ファイル>` または `/setup` から更新します。

---

## クライアント側で「毎回自動で読ませる」設定

ctxbase は呼ばれたら返すサーバーです。各 AI にセッション開始時に `read_context` を呼ばせるかどうかは、クライアント側の設定で決まります。

- **Claude Code**: `CLAUDE.md` や個人設定に指示を書く、または SessionStart フックを使う。
- **Gemini CLI**: `GEMINI.md` に同趣旨の指示を置く（Gemini CLI は現在「手順あり・実バイナリ確認待ち」です。詳細は [docs/compatibility.md](compatibility.md) を参照）。
- **チャット型（Claude / ChatGPT）**: カスタム指示やプロジェクト指示に書く。

文面の例：

```text
セッションの開始時に、必ず ctxbase の read_context を呼んで共有記憶を確認してから作業を始めること。
```

---

## 定期バックアップと `pull` の使い分け

- 環境全体の復旧に備える定期バックアップは **設定込みバックアップ（`npm run backup`）** を使います（Bearer ハッシュを含むため、保存先ディレクトリは権限を絞って安全に保管してください）。
- 記憶 Markdown（`spaces/*.md`）だけを軽く手元へ同期したい場合は **`npm run pull`** を使えます（設定や履歴は含まないため、環境全体の復元には使えません）。

```bash
# 例：毎日 23:30 に記録だけを手元へ同期（cron）
30 23 * * * cd /path/to/ctxbase && npm run pull
```
