# 運用・障害・インシデント対応手順

紛失、漏えい、誤った権限、データ・設定の破損、依存サービスの障害が起きたときの対処手順です。各事象は **止める順序**・**確認方法**・**戻し方** に分けて記載しています。

撤去（環境を完全に消す手順）は [撤去手順（docs/removal.md）](removal.md)、脆弱性の非公開報告は [SECURITY.md](../SECURITY.md)、構築・移行手順は [セルフホスト手順（docs/self-host.md）](self-host.md)・[CHANGELOG.md](../CHANGELOG.md)、仕様詳細は [設計契約（docs/spec.md）](spec.md) を参照してください。

---

## 基本原則と確認の道具

### 1. 確認できた事実だけを分けて見る

障害や異常が起きたときは、推測で「Cloudflare の障害」「ctxbase の不具合」と決めつけず、次の 4 点を切り分けて確認します。

1. **読み取りができるか**: 記憶（`spaces/*.md`）と設定を読める状態か
2. **書き込みを止めているか**: 設定破損・未移行・Durable Object 不調・pending journal 等で更新が止まっているか
3. **外部送信を止めているか**: ctxbase には自動送信がありません。手動生成用の API キー有無と送信先確定状態を確認します
4. **次に確認する場所**: 診断結果（`operationalState.nextChecks` と `recoverySteps`）、Worker の構造化ログ、各提供者の公式ステータス

まずオーナー用 CLI で診断を実行します（オーナートークンは環境変数 `CTXBASE_OWNER_TOKEN` または `~/.config/ctxbase/owner.env` で渡し、`--token` 引数は使いません）。

```bash
npm run admin -- diagnostics
```

設定が破損している状態でも、`GET /setup/diagnostics`、`GET /setup/audit`、`GET /setup/recovery/config/history`、`POST /setup/recovery/config`、`POST /setup/recovery/transactions` はオーナートークンで利用できます。

### 2. 監査リングバッファの仕様と限界

ctxbase の監査は、**Worker の構造化ログ** と **R2 の `_system/audit.json`（直近 200 件の単一リングバッファ）** で記録します。日別・イベント別ファイルの長期保存や管理画面での長期閲覧は P0 の対象外（P1）です。

- **記録対象（成功・失敗を区別して記録）**: 設定変更、AI（agent）の追加・削除・失効・トークン発行／再発行、冒頭のまとめ（header）更新、まとめ案の手動生成・保存・承認・破棄・破損復旧、移行適用、設定復旧、トランザクション復旧、空環境復元の確定（および既存環境への誤復元拒否）、全ブラウザセッション失効
- **記録しないもの**: 記憶本文、冒頭のまとめ本文、運用ルール本文、禁止語句、オーナートークン、Bearer トークン・ハッシュ、OAuth トークン・署名鍵、Worker Secret、外部 LLM API キー、外部 API の生エラー文
- **保持上限と未記録期間の注意**:
  - 200 件を超えた古い記録から順にリングバッファから押し出されます（200 件より前は `_system/audit.json` に残りません）。
  - 旧バージョンから移行した環境では、`_system/audit.json` が導入される前の未記録期間があります。
  - **「監査リングバッファに記録がない」ことは「何も起きていない」ことを意味しません。** 必要に応じて Cloudflare 側の Worker ログやアクセス状況もあわせて確認してください。

```bash
# 直近の監査イベントを確認（既定 50 件、最大 200 件）
npm run admin -- audit
npm run admin -- audit --limit 200
```

---

## 事象別の対応手順

### 1. オーナートークン紛失

#### 止める順序
1. `npm run reset-owner-token` で新しいオーナートークンを発行し、`CTXBASE_OWNER_TOKEN_HASH` を差し替えます（記憶と権限設定には触れません）。
2. 新しいトークンは Secret 登録前に 1 回だけ表示されるため、パスワード管理ツールへ保存してから続行します。

```bash
# 事前確認（トークン生成なし・変更なし）
npm run reset-owner-token -- --dry-run

# 再発行と反映確認（URL 指定時は新トークン診断・全セッション失効記録まで実行）
npm run reset-owner-token -- --url https://<あなたの Worker URL>
```

#### 確認方法
1. 新しいオーナートークンで診断が通ることを確認します。
   ```bash
   CTXBASE_OWNER_TOKEN=<新しいオーナートークン> npm run admin -- diagnostics
   ```
2. 既にサインインしていたブラウザで `/setup` を開き、再ログイン要求（401）になることを確認します（旧トークンと全ブラウザセッションが停止しています）。

#### 戻し方
- 記憶（`spaces/*.md`）、設定（`_system/config.json`）、AI の接続（Bearer / OAuth）はそのまま継続します。
- 手元の `~/.config/ctxbase/owner.env` や `.env` を使っている場合は、新しいオーナートークンへ更新します。

---

### 2. オーナートークン漏えい

#### 止める順序
1. **最優先でオーナートークンを再発行**します（`CTXBASE_OWNER_TOKEN_HASH` の差し替えにより、旧トークンと全ブラウザセッションの署名鍵が即座に無効になります）。
   ```bash
   npm run reset-owner-token -- --url https://<あなたの Worker URL>
   ```
2. 念のため全ブラウザセッションの世代も進めます（`--url` 付き再発行で自動実行されますが、単独実行も可能です）。
   ```bash
   CTXBASE_OWNER_TOKEN=<新しいオーナートークン> npm run admin -- session revoke-all
   ```

#### 確認方法
1. 監査リングバッファを確認し、身に覚えのない設定変更・AI 追加・トークン発行・header 更新・まとめ案操作・セッション失効がないか点検します。
   ```bash
   npm run admin -- audit --limit 200
   ```
2. 登録されている AI 一覧、各 AI の読み書き権限、最近の記録を確認します。
   ```bash
   npm run admin -- status
   npm run admin -- recent shared
   npm run admin -- inbox
   ```
3. 各欄の冒頭のまとめ（header）に不審な書き換えがないか確認します。
   ```bash
   npm run admin -- header show shared
   ```
4. ※ 監査リングバッファは直近 200 件のみ保持されます。200 件を超える操作や読み取り履歴は `_system/audit.json` だけでは網羅できないため、Worker ログもあわせて確認してください。

#### 戻し方
- 身に覚えのない AI が追加されていたら `npm run admin -- agent remove <id>` で削除します。
- 既存 AI のトークンが再発行されていた・権限が広げられていた疑いがある場合は、対象 AI を `npm run admin -- agent revoke <id>` で失効させ、権限を `npm run admin -- acl` で戻してから再発行・再認可します。
- 冒頭のまとめが改変されていた場合は、`npm run admin -- header set <欄名> <修正済みMarkdown>`、またはバックアップから復旧します。

---

### 3. Bearer トークン漏えい

#### 止める順序
1. 対象 AI のトークンを即座に失効、または新しいトークンへ再発行します。
   ```bash
   # いったん完全停止する（Bearer ハッシュ削除＋OAuth tokenEpoch 増加）
   npm run admin -- agent revoke <agent-id>

   # あるいは新しい Bearer トークンへ即時差し替える（旧トークンは即座に無効）
   npm run admin -- agent issue-token <agent-id>
   ```

#### 確認方法
1. `npm run admin -- status` で対象 AI の権限（read / write）と最終通信時刻（`lastReadAt` / `lastWriteAt`）を確認します。
2. 対象 AI に書き込み権限があった欄の最近の記録（`npm run admin -- recent <欄名>` / `npm run admin -- inbox`）を確認します。
3. 監査リングバッファ（`npm run admin -- audit`）で対象 AI の失効・再発行が記録されていることを確認します。

#### 戻し方
- 継続利用する AI であれば `npm run admin -- agent issue-token <agent-id>` で新しいトークンを発行し、正規のクライアント設定（Claude Code / Gemini CLI 等）へ差し替えます。
- 不審な追記が見つかった場合は、追記がどの欄に入ったかを確認し、必要ならバックアップを取ったうえで手作業で整理します。

---

### 4. OAuth 漏えい（特定 AI の OAuth トークン漏えい）

#### 止める順序
1. 対象 AI の接続を失効します。`POST /setup/revoke`（または `npm run admin -- agent revoke <agent-id>`）により対象 AI の `tokenEpoch` が増加し、その AI 宛ての既存の OAuth アクセストークン・リフレッシュトークンが即座にすべて無効になります。
   ```bash
   npm run admin -- agent revoke <agent-id>
   ```
   ※ OAuth client の個別削除 UI／API は P1 の範囲のため、P0 では `agent` 単位の `tokenEpoch` 増加で即時失効させます。

#### 確認方法
1. `npm run admin -- diagnostics` で OAuth client 数（承認済み・未承認）と監査要約を確認します。
2. `npm run admin -- status` で対象 AI の権限と最終読み書き時刻を確認し、対象欄の最近の記録（`npm run admin -- recent <欄名>` / `npm run admin -- inbox`）を点検します。

#### 戻し方
1. 対象 AI アプリ側で一度コネクタを切断し、専用 URL（`/mcp/<agent-id>`）からオーナー承認をやり直して再認可します。
2. 権限の見直しが必要なら、再認可前に `npm run admin -- acl` で最小限の権限へ絞ります。

---

### 5. OAuth 署名鍵（`CTXBASE_OAUTH_SECRET`）漏えい

#### 止める順序
1. `npm run rotate-oauth-secret` で `CTXBASE_OAUTH_SECRET` を新しいランダム鍵へ差し替えます。
   - 発行済みの **全 OAuth トークン（アクセス／リフレッシュ）** と **全ブラウザセッション（`/setup`・OAuth 承認画面）** が即座にすべて無効になります。
   - `rotate-oauth-secret` は切替前に確認用セッションを取得し、切替後に旧セッションが 401 で止まること（新署名鍵が Worker に実反映されたこと）と診断疎通を確認してから完了表示します。

```bash
# 事前確認（鍵生成なし・変更なし）
npm run rotate-oauth-secret -- --dry-run

# ローテーションと失効確認
npm run rotate-oauth-secret
```

#### 確認方法
1. コマンド出力で「切替前ブラウザセッション失効確認: OK」「全 OAuth トークン失効確認: OK」が出たことを確認します。
2. `npm run admin -- diagnostics` と `npm run admin -- audit` を確認します。
3. 既存の OAuth 接続 AI から呼び出しを試した際に再認可要求（401）になることを確認します。

#### 戻し方
1. OAuth で接続しているすべての AI アプリ（Claude / ChatGPT 等）を順番に再認可します。
2. Bearer トークン接続と保存済みの記憶・設定は維持されるため、Bearer 側の再設定は不要です（ただし Cloudflare アカウント侵害を疑う場合は「11. Cloudflare アカウント侵害の疑い」に従ってください）。

---

### 6. 外部 LLM API キー漏えい

#### 止める順序
1. **外部 AI 提供者（Gemini / OpenAI / Anthropic 等）の管理画面で、漏えいした API キーを直ちに停止・削除**します。
   - ctxbase には外部 LLM への自動送信経路がないため、キーを止めるまでの間に ctxbase が記憶を勝手に外部へ送信することはありません。
2. 提供者側で新しい API キーを発行し、Cloudflare Worker Secret（例: `GEMINI_API_KEY` / `OPENAI_API_KEY` / `ANTHROPIC_API_KEY`）を差し替えます。
   ```bash
   npx wrangler secret put <SECRET_NAME>
   ```

#### 確認方法
1. `npm run admin -- diagnostics` の `[まとめ案の手動生成（外部LLM）]` で、API キー有無と送信先（provider / model / base URL）が意図どおりであることを確認します。
2. 監査リングバッファ（`npm run admin -- audit`）で身に覚えのない `proposal_generate` がないか確認します。

#### 戻し方
- 次回まとめ案を手動生成するときは、必ず `proposal preview`（または `/setup` のプレビュー画面）で送信先・対象欄・件数・平文送信を再確認してから実行します。
  ```bash
  npm run admin -- proposal preview <欄名>
  ```

---

### 7. 誤った権限（意図しない読み書き権限の付与）

#### 止める順序
1. **先に権限を狭めます**（または必要に応じて一時的に `agent revoke` で接続を止めます）。
   ```bash
   # 例: 読み取り・書き込みを最小限に絞る
   npm run admin -- acl <agent-id> --read shared --write inbox

   # 全権限を外す場合
   npm run admin -- acl <agent-id> --read none --write none
   ```

#### 確認方法
1. `npm run admin -- audit` で権限変更の履歴を確認します。
2. `npm run admin -- status` で対象 AI の `lastReadAt` / `lastWriteAt` を確認します。
3. 誤って書き込み権限を与えていた欄の最近の記録（`npm run admin -- recent <欄名>`）を確認します。
4. **重要な限界**: 誤って読み取り権限を与えていた期間に **どの記憶が AI 側で実際に読まれ、会話やプロンプトに持ち出されたかは、サーバー側の記録だけでは完全には特定できません**（`lastReadAt` や監査ログは「読まれた内容そのもの」を保持しないため）。機密が含まれていた可能性がある場合は、該当する資格情報のローテーションなど内容側の対処もあわせて行ってください。

#### 戻し方
- 意図どおりの最小権限へ設定し直したうえで、`npm run admin -- status` で全 AI の権限マトリクスを再確認します。

---

### 8. 壊れた設定（`_system/config.json` または旧 `CTXBASE_CONFIG` の破損）

設定が破損している間、ctxbase は安全側（fail-closed）で通常の MCP 読み書きと `/setup` 管理画面を停止します。オーナートークンによる診断・復旧経路のみ利用可能です。

#### 止める順序
- 破損検知時点で通常操作はサーバー側が自動停止しています。追加の変更を行わず、まず診断します。

#### 確認方法
1. 診断で破損対象（`configTarget`）・問題箇所（`configIssues`）・利用可能な設定履歴（`configHistory`）を確認します。
   ```bash
   npm run admin -- diagnostics
   npm run admin -- recovery config history
   ```

#### 戻し方
- **設定履歴から戻す場合**（直近 5 世代の正常な設定がある場合。破損中の現行設定は `_system/config-quarantine/` へ自動退避されます）:
  ```bash
  npm run admin -- recovery config restore-history <operationId>
  ```
- **設定込みバックアップから戻す場合**（バックアップ内の `objects/_system/config.json` を指定）:
  ```bash
  npm run admin -- recovery config restore-backup <バックアップ内の_system/config.jsonパス>
  ```
- **壊れた設定をまず退避だけ行う場合**:
  ```bash
  npm run admin -- recovery config quarantine
  ```
- 復元後、`npm run admin -- diagnostics` で `configState: v2` になったことと、`npm run admin -- status` で AI・権限が意図どおりであることを確認します。

---

### 9. 壊れた Markdown、pending journal、壊れたまとめ案

ctxbase はこれらを **自動削除しません**。常に **診断 → バックアップ → roll-forward → 手作業確認** の順で進めます。

#### 止める順序
- 不整合を広げないため、対象欄への手動 header 更新やまとめ案承認を止めます。

#### 確認方法
1. 診断で未完了トランザクション（`pendingTransactions`）、破損したまとめ案（`proposalErrors`）、形式不正ファイル（`migration.objects.invalidCount` / `storageSummary.invalidArchiveKeys`）を確認します。
   ```bash
   npm run admin -- diagnostics
   ```

#### 戻し方
1. **pending journal（未完了トランザクション）**:
   - 有効な pending journal がある場合は roll-forward 復旧を実行します（pending journal がある間は設定込みバックアップも安全のため停止します）。
     ```bash
     npm run admin -- recovery transactions
     # 特定の欄だけ復旧する場合
     npm run admin -- recovery transactions <欄名>
     ```
   - 破損した journal（`valid: false`）は自動削除されません。`npm run admin -- export` や `npm run pull` 等で読める記録を手元へ退避し、R2 オブジェクトを手作業で確認してから対処します。
2. **バックアップ取得**:
   - pending journal が 0 件になったら、手作業修正の前に必ず設定込みバックアップを取得します。
     ```bash
     npm run backup -- ./backup-before-repair
     ```
3. **壊れたまとめ案（`proposalErrors`）**:
   - 自動削除されていません。まず退避（`--quarantine`）して内容を手元で確認し、不要であれば `--delete` します。
     ```bash
     npm run admin -- proposal recover <欄名> --quarantine
     ```
4. **壊れた Markdown・無効な archive キー**:
   - `npm run migrate -- dry-run`（または診断の `invalidArchiveKeys`）で対象キーと行・理由を確認します。
   - バックアップを取ったうえで対象ファイルを修復し、必要なら空環境へ復元して切り替えます。

---

### 10. Cloudflare 障害

#### 止める順序
- 障害発生中に設定変更・移行・再デプロイ・削除を慌てて実行しないでください（中途半端な状態や pending journal を増やす原因になります）。

#### 確認方法
**SNS の情報や浅い `GET /health`（Worker が起動して 200 を返すだけの応答）だけで「安全」「危険」「復旧済み」を断定しません。** 次の 4 つを分けて確認します。

1. **Cloudflare 公式ステータス**: https://www.cloudflarestatus.com/ （Workers / R2 / Durable Objects / Dashboard / API の対象リージョンと影響範囲）
2. **提供者の公式発表・インシデント更新**: 事後報告や回避策の有無
3. **自分の Worker ログ**: Cloudflare ダッシュボードまたは `npx wrangler tail` で `requestId`・`errorCode`・発生時刻を確認
4. **実際の読み書き結果**: `npm run admin -- diagnostics` で R2・Durable Object・binding・`pendingTransactions` を確認し、必要なら実際の読み書きで挙動を確かめる

#### 戻し方
- 公式ステータス回復後、`npm run admin -- diagnostics` を実行します。
- 障害中の書き込み中断で `pendingTransactions` が残っている場合は、`npm run admin -- recovery transactions` で roll-forward 復旧します。
- `operationalState` で読み取り・書き込みが `available` に戻ったことを確認してから通常運用を再開します。

---

### 11. Cloudflare アカウント侵害の疑い

#### 止める順序（アカウント防御を最優先）
1. **Cloudflare アカウントの認証を守る**: パスワード変更、多要素認証（MFA / パスキー）の強化、不審なログインセッション・メンバーの強制削除。
2. **Cloudflare API トークンをすべて見直し・失効**: 侵害の疑いがある API トークン・Global API Key を直ちに失効・ローテーション。
3. **Worker Secret をすべて差し替える**:
   - `CTXBASE_OAUTH_SECRET`: `npm run rotate-oauth-secret`
   - `CTXBASE_OWNER_TOKEN_HASH`: `npm run reset-owner-token`
   - 登録済みの外部 LLM API キー Secret
4. **全 AI の認証資格情報を差し替える**:
   - 全 agent に対して `npm run admin -- agent revoke <id>`（Bearer は再発行、OAuth は再認可）。
5. **外部 LLM API キーを外部提供者側で失効・再発行**する。

#### 確認方法
1. 現在の R2 内容を保全するため、設定込みバックアップを取得します（不審な改変の証拠保全と復旧基準のため）。
   ```bash
   npm run backup -- ./backup-incident-snapshot
   ```
2. 監査リングバッファ（`npm run admin -- audit --limit 200`）、Cloudflare 側の Audit Log、Worker デプロイ履歴（`npx wrangler deployments list --json`）を確認します。
3. 記憶データ（`spaces/*.md`）と設定（`_system/config.json`）に不正な改変・不審な AI 追加がないか、事前の正常なバックアップと比較します。

#### 戻し方
- Worker コードに改ざんの疑いがある場合は、信頼できる Git リポジトリから `npm run deploy` し直します。
- R2 の記憶や設定に不正な改変がある場合は、侵害前の正常な設定込みバックアップから新しい空環境へ `npm run restore` で再構築します。

---

### 12. 外部 LLM 障害

#### 止める順序
- **自動再試行は行われません。** 障害が落ち着くまでまとめ案の「手動生成」の実行を控えるだけで十分です。

#### 確認方法
1. 外部 LLM 提供者の公式ステータスと、`proposal generate` 失敗時の応答（`sent: true` か `sent: false` か、`error` コード、`requestId`）を確認します。
2. `npm run admin -- diagnostics` で `operationalState.reads` と `operationalState.writes` が `available` であることを確認します（外部 LLM 障害は記憶の読み書きには影響しません）。

#### 戻し方
- 記憶の読み書き（`read_context` / `remember` / `search`）はそのまま継続できます。
- まとめ案を作りたい場合は、外部 LLM を使わずに依頼文コピー（`npm run admin -- proposal prompt <欄名>`）と手動貼り付け保存（`npm run admin -- proposal save`）を使うか、提供者復旧後に改めて `proposal preview` → `proposal generate` を実行します。

---

### 13. AI アプリ側の変更（クライアント仕様変更・OAuth 不具合等）

#### 止める順序
- 接続が不安定な AI だけを必要に応じて停止する場合は、対象 AI の権限を絞るか `npm run admin -- agent revoke <id>` を実行します（他の AI の記憶読み書きには影響しません）。

#### 確認方法
1. 各クライアント接続手順（`docs/connect-*.md`）および [対応アプリ一覧（docs/compatibility.md）](compatibility.md) を確認します。
2. `npm run admin -- status` で対象 AI の接続状態（`lastInitializeAt` / `lastReadAt` / `lastWriteAt`）と、Worker の構造化ログ（MCP プロトコル版、OAuth エラーコード）を確認します。
3. OAuth 側だけの変更か、Bearer トークン接続へ切り替え可能かを確認します（クライアントがカスタム HTTP ヘッダーに対応している場合は Bearer 方式へ切り替え可能）。

#### 戻し方
- OAuth 側の変更で再認可が必要な場合は、対象 AI アプリでコネクタを再登録し、専用 URL（`/mcp/<agent-id>`）で再認可します。
- Bearer 方式へ切り替える場合は、新しい AI 識別子または Bearer 設定で `npm run admin -- agent issue-token <id>` を発行し、クライアントへ設定します。
