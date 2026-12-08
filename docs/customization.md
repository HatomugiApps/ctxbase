# カスタマイズ早見表

初回セットアップ完了後、日々の運用でブラウザの設定画面（`/setup`）を開く必要はありません。記録の追記、古くなった記録の過去ログ保管、秘密情報の保存拒否、まとめ案の自動下書き（APIキー設定時）はすべて自動で回ります。

設定を変えたいときは、手元のターミナルから `npm run admin`（環境変数または `~/.config/ctxbase/owner.env` の `CTXBASE_URL` と `CTXBASE_OWNER_TOKEN` を使用）でブラウザを開かずに実行でき、同じ操作は `/setup` からも即時反映されます（再デプロイ不要）。

| やりたいこと | ブラウザ不要のコマンド（手元 / CLI） | ブラウザ画面（/setup） | 反映 |
|---|---|---|---|
| 全体状態・接続状況の確認 | `npm run admin -- status` | 「設定と管理」トップ | — |
| 一時預かり（inbox）の全文確認 | `npm run admin -- inbox` | 「最近の記録」→ 一時預かり | — |
| 最近の記録の確認 | `npm run admin -- recent [<欄名>]` | 「最近の記録」 | — |
| 接続する AI の追加 | `npm run admin -- agent add <id> [--bearer\|--oauth] [--label <名>]` | 「つないでいるAI」→ AIを追加する | 即時 |
| AI の削除 | `npm run admin -- agent remove <id>` | 「つないでいるAI」→ 一覧から削除（記録は残ります） | 即時 |
| AI の接続無効化（失効） | `npm run admin -- agent revoke <id>` | 「つないでいるAI」→ 接続を無効にする | 即時 |
| 接続キー（Bearer）の再発行 | `npm run admin -- agent issue-token <id>` | 「つないでいるAI」→ 接続キーを再発行 | 即時 |
| 共有メモ欄の追加・解除 | `npm run admin -- section add\|remove <欄名>` | 「共有の範囲」→ 共有メモを増やす | 即時 |
| AI ごとの共有範囲の変更 | `npm run admin -- acl <id> --read ... --write ...`（一括: `acl --preset standard\|careful`） | 「共有の範囲」表 | 即時 |
| まとめ案の確認・作成・反映・破棄 | `npm run admin -- proposal list\|show\|prompt\|save\|generate\|approve\|reject` | 「確認待ちのまとめ案」／「記録のまとめ案を作る」 | 即時 |
| 冒頭のまとめの直接更新 | `npm run admin -- header show\|set <欄名> <file>` | 「冒頭のまとめを直接編集する」 | 即時 |
| 保存を拒否する語句の追加・判定 | `npm run admin -- block list\|add\|remove\|test` | 「保存を拒否する語句」 | 即時 |
| AI に配る共通ルールの変更 | `npm run admin -- rules show\|set <file>\|reset` | 「AIに配る共通ルール」 | 即時 |
| 保管件数・文字数の上限変更 | `npm run admin -- limits [--max-entries <N> ...]` | 「バックアップと保管件数の上限」 | 即時 |
| オーナートークンの再発行 | `npm run reset-owner-token`（記憶と設定は消えません） | — | Secret 更新後すぐ |
| 記録の一括バックアップ | `npm run pull`（Markdown のまま `./backup/` へ保存＋未確認通知） | 「すべての記録をダウンロード（JSON）」 | — |

## クライアント側で「毎回自動で読ませる」設定

ctxbase は「呼ばれたら返す」サーバーです。各 AI にセッションの冒頭で read_context を呼ばせるかどうかは、クライアント側の設定で決まります。代表的な置き場所：

- **Claude Code**：プロジェクトの `CLAUDE.md` や個人設定に「セッション開始時に ctxbase の read_context を呼ぶ」と書く／SessionStart フックから MCP ツールを呼ぶ。
- **Gemini CLI**：`GEMINI.md` に同趣旨の一文を置く。
- **チャット型（Claude / ChatGPT）**：カスタム指示やプロジェクト指示に「会話の冒頭で ctxbase の共有記憶を読む」と書く。

書く文面の例：

```text
セッションの開始時に、必ず ctxbase の read_context を呼んで共有記憶を確認してから作業を始めること。
```

## 冒頭のまとめ（固定ヘッダ）の扱い

各メモ欄ファイルの冒頭には、会話の最初に毎回 AI へ渡される前提（まとめ）を置けます。古い追記が過去ログへ移るときも冒頭のまとめは現行ファイルに残ります。追記が上限の半分（既定50件）を超えると、Worker に `GEMINI_API_KEY` / `ANTHROPIC_API_KEY` / `OPENAI_API_KEY` のいずれかが設定されていれば裏で自動的にまとめ案が下書きされます（反映はオーナーが `npm run admin -- proposal approve <欄名>` または `/setup` で承認したときだけ行われます）。

## pull の定期実行レシピ

手元への一括同期（`npm run pull`）は、cron やタスクスケジューラで定期実行できます。環境変数または `~/.config/ctxbase/owner.env` に `CTXBASE_URL` と `CTXBASE_OWNER_TOKEN` を設定したうえで：

```bash
# 例：毎日 23:30 に同期（cron）
30 23 * * * cd /path/to/ctxbase && npm run pull
```

取得先は R2 の正本そのものなので、同期物はそのままバックアップになります。あわせて一時預かりのメモや確認待ちのまとめ案がある場合は標準出力に1行通知が出ます。
