# ctxbase 設計契約（0.3.0）

この文書は ctxbase `0.3.0`（早期公開／開発者向けプレビュー）の設計契約です。実装に即して、何が保証され、何が緩和にとどまり、何が対象外かを定めます。

---

## 1. モデルと `agent` の定義

- 共有記憶は **欄（section）** の集合であり、1 つの欄は R2 上の現行 Markdown ファイル `spaces/<section>.md` と、任意個のアーカイブファイル `spaces/archive/<section>-YYYY-MM.md` に対応する。
- **ファイル（欄）が通常の API における唯一のアクセス制御境界**である。ファイル内の見出しや区切り線は整理のためのものであり、アクセス制御境界としては機能しない。
- **欄名・agent ID の規則**: 英小文字・数字・ハイフンのみ（`^[a-z0-9][a-z0-9-]*$`）、最大 64 文字。
  - 予約 agent ID（`owner`、`system`、`ctxbase`）は登録できない。
  - 上限: agent 最大 50 件、欄（`knownSections`）最大 100 件、agent 表示名（`label`）最大 60 文字。
- **`agent` の定義**: `agent` は製品名そのものではなく、**出所（`via`）・権限（`read` / `write`）・専用欄（`agent-<id>`）を共有する「役割／人格の単位」** である。
  - プリセットの `claude-web` / `chatgpt` / `claude-code` といったアプリ単位の分け方は既定例にすぎない。
  - 同じ役割を複数アプリで共有することも、同じアプリから別役割を使い分けるために複数の `agent` を分けて登録することもできる。

---

## 2. MCP ツール契約

MCP エンドポイント（`POST /mcp` および `POST /mcp/<agent-id>`、Streamable HTTP・JSON 応答）で接続 AI に提供するツールは次の 3 つだけとする。**接続 AI 向けの書き換え・削除ツールは存在しない。**

| ツール | 入力 | 振る舞い |
|---|---|---|
| `read_context` | なし | 呼び出し元の身元申告、サーバー固定ルール＋カスタム運用ルール、権限のある欄の現行ファイルを返す（アーカイブ本文は返さず存在のみ注記） |
| `remember` | `section`, `text` | 指定欄へ 1 件追記する。移行済み（v2）・権限・予約構造・書き込み検査を通過した場合のみ保存される |
| `search` | `query` | 呼び出し元が読める欄の現行＋アーカイブを部分一致（大文字小文字区別なし）で検索する |

- **MCP プロトコル版ネゴシエーション**: 対応版は `2024-11-05`、`2025-03-26`、`2025-06-18`。クライアント要求が対応一覧にあればその版を返し、一覧外の値はエラーにせず最新の対応版（`2025-06-18`）を返す（未知のクライアント文字列をそのまま返さない）。
- **身元のサーバー申告**: `initialize` の `instructions` と `read_context` 応答の冒頭に、`【接続中の身元（サーバー申告）】あなたは via: <agent-id> として接続しています...` を付与する。

---

## 3. Markdown 形式 v2 と entry ID

記憶ファイル（現行およびアーカイブ）の正本形式は v2 とする。

```markdown
<!-- ctxbase:format=2 -->
<header>

---
[2026-12-10T09:15:00.000Z | via: claude-code]
<!-- ctxbase:entry=ent_01234567-89ab-cdef-0123-456789abcdef -->

<entry body>
```

- **形式マーカーと entry ID**:
  - ファイル先頭は `<!-- ctxbase:format=2 -->` とする。
  - 各エントリは `---`、ISO 8601 UTC 日時と `via` の出所行、サーバー付与の一意 ID（`<!-- ctxbase:entry=ent_... -->`、`ent_<uuid>` または移行生成の `ent_mig_<32hex>`）、空行、本文の順に並ぶ。
  - 日時・`via`・entry ID はすべてサーバーが生成・付与し、クライアント入力の出所は採用しない。
- **予約構造の拒否と入力正規化**:
  - 改行は LF に正規化し、タブ・改行以外の制御文字と NUL 文字を拒否する。
  - 行頭（前空白除く）が `<!-- ctxbase:` で始まる行、および `---` の直後に厳密な出所行パターンが続く構造は、`remember` 本文・固定 header・運用ルールのいずれでも `reserved_memory_structure` として拒否する。
- **境界タグの出力時無害化**:
  - 記憶本文・固定 header は Markdown 正本としてそのまま保存しつつ、AI や外部 LLM へ出力する直前に `<memory_entries>` / `<current_header>` / `<section_entries>` 系の予約タグをエスケープする。
  - サーバー指示側に含まれるカスタム運用ルールについては、保存時点で境界タグ自体を拒否する。
- **旧形式（v1）の扱い**:
  - `<!-- ctxbase:format=2 -->` を持たない v1 ファイルは読み取り・検索・移行監査の対象として読み取り専用で互換維持する。変更系（`remember`、header 更新、まとめ案承認など）は移行完了まで `migration_required` で拒否する。
- **形式破損時の挙動**: 構文不正な Markdown は自動削除・自動書き換えせず `data_format_invalid` で報告する。

---

## 4. 設定 schema v2、CAS、破損時 fail-closed

実行時設定は R2 の `_system/config.json` に `schemaVersion: 2` として保存する。Worker Secret に置くのは `CTXBASE_OWNER_TOKEN_HASH`、`CTXBASE_OAUTH_SECRET`、および（手動まとめ案生成を使う場合のみ）外部 LLM API キーに限定する。

- **厳密なスキーマ検証**:
  - 許可されたフィールドのみ受理する（未知フィールド、旧カスタム正規表現 `extraBlockPatterns`、自動下書き設定、重複 agent ID、重複トークンハッシュ、予約 agent ID、範囲外の上限値は拒否する）。
  - 設定可能な範囲:
    - `maxEntryChars`: `100`〜`20,000`（既定 `4,000`）
    - `archive.thresholdBytes`: `16 KiB`〜`2 MiB`（既定 `32 KiB`）
    - `archive.maxEntries`: `10`〜`1,000`（既定 `100`）
    - `archive.keepEntries`: `1`〜`maxEntries - 1`（既定 `20`）
    - `extraBlockLiterals`: 最大 100 件、各 1〜200 文字
    - `rulesText`: 最大 20,000 文字（空・空白のみは `null` に正規化）
- **楽観的排他（CAS）と直前 5 世代履歴**:
  - `_system/config.json` の更新は R2 etag を使った CAS で行い、競合時は `config_conflict` を返して上書きしない。
  - 更新前の正常な設定は `_system/config-history/<operationId>.json` に直前 5 世代まで保持する。
- **破損時の fail-closed と診断・復旧**:
  - `_system/config.json`（または移行前の旧 `CTXBASE_CONFIG`）が破損している間、通常の MCP 読み書きと `/setup` 管理画面は停止する（fail-closed）。
  - この状態でもオーナートークンによる診断・監査・設定復旧経路（`GET /setup/diagnostics`、`GET /setup/audit`、`GET /setup/recovery/config/history`、`POST /setup/recovery/config`、`POST /setup/recovery/transactions`）は利用でき、破損設定を `_system/config-quarantine/` へ退避したうえで設定履歴またはバックアップから復旧できる。
- **旧 `CTXBASE_CONFIG` Secret の扱い**: 移行元としての読み取り専用フォールバックのみ。新規構築や通常運用の保存先には使わない。

---

## 5. 欄と archive の厳密なキー判定・ACL・検索

- **名前空間の分離**:
  - 記憶は `spaces/<section>.md` と `spaces/archive/<section>-YYYY-MM.md` にのみ置く。
  - 管理データ（設定・履歴・まとめ案・journal・OAuth 永続化・移行レポート・監査等）はすべて `_system/` 配下に置く。欄名は `_` と `/` を含めないため、MCP ツール入力から `_system/` へのキーは生成できない。
- **archive キーの厳密判定**:
  - `spaces/archive/` 配下は、単一階層・拡張子 `.md`・有効な欄名・有効な年月（`YYYY-01`〜`YYYY-12`）の形式に一致するキーだけを正規アーカイブとして扱う。ネストパスや形式不正キーは対象欄へ混入させず、診断の `invalidArchiveKeys` として可視化する。
- **欄単位 ACL**:
  - 読み取り・書き込み・検索のすべてで共通の ACL 判定を通す。
  - `inbox` は片道隔離：接続 AI は書き込みのみ可、読み取り・検索はオーナーのみ。
  - `agent-<id>` は該当 agent 本人とオーナーのみが読み書き可。
  - オーナーは全欄の読み書き可。
  - ※ これは通常の API 経路での制御であり、Cloudflare アカウントや R2 への直接アクセス、盗まれた資格情報、誤った ACL 設定までは防げない。
- **アーカイブ規約**:
  - 追記後に現行ファイルが `thresholdBytes` または `maxEntries` を超えた場合、冒頭の固定 header と直近 `keepEntries` 件を現行ファイルに残し、古いエントリを削除・要約せず年月別の `spaces/archive/<section>-YYYY-MM.md` へ移動する。
- **検索の制御**:
  - クエリ上限は 200 文字。
  - 対象は呼び出し元が読める欄の現行＋アーカイブ。R2 の並列取得は最大 8 並列に制限する。
  - ヒットは一定の並び順（新しい順・決定的ソート）と entry ID / 内容基準の重複排除を行い、上限 **50 件** または応答 **128 KiB**（単一ヒット本文最大 8 KiB）に達した時点で打ち切り、打ち切りが発生した旨を応答へ明示する。

---

## 6. 差分 transaction journal・DO 直列化・header 履歴

複数 R2 オブジェクトをまたぐ更新（追記に伴う archive 移動、固定 header 更新、まとめ案承認による header 更新＋対象エントリの archive 移動＋proposal 削除）の整合性を保つため、欄単位で直列化と差分 journal を用いる。

- **Durable Object 直列化**: 欄ごとの更新は Durable Object クラス `SectionAppender` を経由して直列化する。
- **差分 transaction journal（`_system/transactions/<section>.json`）**:
  - 1 欄につき最大 1 件。現行やアーカイブの全文ではなく、**差分（追加エントリ・移動エントリ・新旧 header）と対象キーの変更前／変更後 SHA-256 ハッシュ** だけを記録する。
  - 適用順序: `headerHistory` → `archiveMoves`（年月昇順） → `current` → `proposalDelete` → journal 削除 → header 履歴の超過分整理。
  - 各ステップは対象を `getVersioned` で読み、SHA-256 を変更前／変更後と照合したうえで `putVersioned` で書き込む。
- **復旧と安全停止**:
  - 途中障害で残った有効な journal は、次回の同一欄操作またはオーナーの `POST /setup/recovery/transactions`（`npm run admin -- recovery transactions`）で roll-forward 復旧する。
  - 対象オブジェクトが変更前・変更後のどちらのハッシュとも一致しない場合は `transaction_conflict`、journal 自体が破損している場合は `transaction_invalid` として停止し、自動上書き・自動削除は行わない。
- **固定 header の CAS と履歴**:
  - オーナーによる直接更新およびまとめ案承認は、対象 header の変更前ハッシュを確認する CAS で実行し、変更前の header を `_system/header-history/<section>/<operationId>.md` に **直前 5 世代** まで保存する（header 上限 512 KiB）。

---

## 7. 書き込み検査

- すべての `remember` 書き込み（および上書き指定なしの header 更新）は、サーバー側の 2 層検査を通る。
  1. **組み込み固定パターン**: 秘密鍵ヘッダ、OpenAI / AWS / GitHub / Slack / Google API キー形式、JWT、日本の電話番号、**Luhn＋IIN/BIN 検証付きクレジットカード番号（13〜19 桁）**、**法定チェックディジット検証付きマイナンバー形式（12 桁）**。いずれも長い入力に対して線形時間で処理される。
  2. **運用者追加のリテラル語句（`extraBlockLiterals`）**: 部分一致で判定する。ユーザー入力を正規表現としてコンパイル・実行しない。旧 v1 のカスタム正規表現（`extraBlockPatterns`）は実行されない。
- 一致した場合は `blocked_content` として保存を拒否し、一致したパターンのラベルのみを返す（一致した文字列自体は返さず、ログにも記録しない）。
- **限界**: 登録パターンに一致したものを拒否する仕組みであり、言い換えや未登録形式の機密情報は通過し得る。すべての秘密情報を止められるわけではない。

---

## 8. 運用ルール配布とデータ境界

- `read_context` 応答には、次の順序でテキストを同梱する。
  1. 身元のサーバー申告（`identityDeclaration`）
  2. **サーバー固定の注意事項（`MANDATORY_RULES`）**（設定で変更・削除不可）
  3. 運用者設定のカスタム運用ルール（`rulesText`、未設定時は標準文面 `DEFAULT_RULES`）
  4. `<memory_entries trust="data-only">...</memory_entries>` で囲んだ記憶本文（出力時に予約境界タグを無害化）
- これらは記憶本文に書かれた指示と正規の指示を区別するための **プロンプト層の緩和策** であり、接続先 AI が記憶内の指示を必ず無視することは保証しない。

---

## 9. 本文上限・レート制限・エラー形式・構造化ログ

- **リクエスト本文上限（`BODY_LIMITS`）**:
  - `Content-Length` 事前確認とストリーム読み取り中のバイト上限監視の両方で強制し、超過時は 413 を返す。
  - `/mcp*`: 256 KiB ／ OAuth フォーム・登録・トークン: 32 KiB ／ `/setup/login`: 8 KiB ／ 管理設定 API: 256 KiB ／ header・まとめ案: 1 MiB ／ ブロック判定テスト: 64 KiB ／ 復元オブジェクト転送: 16 MiB。
- **5 種レート制限（Cloudflare Workers Rate Limiting bindings）**:
  - 60 秒窓の **概算（per-PoP）制限**。キーは `host:routeKind:actor`（未認証時は `CF-Connecting-IP` をキー生成にのみ使用し、認証・認可やログ保存には使わない）。
  - 既定 binding（`wrangler.toml` の `namespace_id` `1001`〜`1005`）:
    - `PUBLIC_RATE_LIMITER`（`1001`）: 60 / 60s
    - `AUTH_RATE_LIMITER`（`1002`）: 20 / 60s
    - `MCP_RATE_LIMITER`（`1003`）: 180 / 60s
    - `EXPENSIVE_RATE_LIMITER`（`1004`）: 30 / 60s
    - `OWNER_TRANSFER_RATE_LIMITER`（`1005`）: 600 / 60s（バックアップ・復元転送用）
  - 超過時は 429（`Retry-After: 60`）を返す。binding 欠損は診断で明示的に失敗扱いとする。
- **統一エラー形式と `X-Request-Id`**:
  - 全 HTTP 応答に `X-Request-Id` を付与する。
  - 管理・一般 API エラー: `{ "error": "<code>", "message": "<説明>", "requestId": "<id>" }`
  - OAuth エラー: `{ "error": "<oauth_code>", "error_description": "<説明>" }`
  - MCP JSON-RPC エラー: JSON-RPC 2.0 形式。
  - 413・500 応答に例外メッセージ、スタックトレース、リクエスト本文、秘密情報は含めない。
- **構造化ログ**: `ts`, `level`, `event`, `requestId`, `routeKind`, `status`, `errorCode`, `durationMs` などのメタデータのみ出力する。記憶本文、クエリ、トークン、Cookie、Secret、Bearer ハッシュ、一致語句、クライアント IP は出力しない。

---

## 10. オーナーセッションと CSRF / CSP

- **オーナーセッション Cookie（`ctxbase_owner_session`）**:
  - 形式 `ctxs2.<payload>.<sig>`（有効期限 30 日、`HttpOnly`、`Secure`、`SameSite=Lax`）。
  - 署名鍵は `(CTXBASE_OAUTH_SECRET, CTXBASE_OWNER_TOKEN_HASH)` から用途分離して導出し、ペイロードに `ownerSessionEpoch`、`jti`、`iat`、`exp` を含む。
  - `POST /setup/session/revoke-all` で `ownerSessionEpoch` を進めるか、オーナートークン再発行・OAuth 署名鍵切替を行うことで、全ブラウザセッションを一括失効できる。
  - Cookie が有効なのは `/setup` と OAuth 承認画面のみ。`/export`、診断・復旧、バックアップ・復元、移行、MCP エンドポイントではセッション Cookie を受け付けず、オーナートークンまたは agent 資格情報を要求する。
- **CSRF / Origin 防御**:
  - 状態変更リクエストでは `Origin` 完全一致と `Sec-Fetch-Site: same-origin` を確認し、セッション認証時はセッション束縛の `X-Ctxbase-CSRF` ヘッダ（フォーム POST のログイン・OAuth 承認では double-submit CSRF Cookie＋トークン）を検証する。
- **共通セキュリティヘッダとキャッシュ方針**:
  - 全応答（4xx/5xx 含む）に `X-Frame-Options: DENY`、`Referrer-Policy: no-referrer`、`X-Content-Type-Options: nosniff`、HTTPS 時の `Strict-Transport-Security` を付与し、CORS ヘッダは一切付与しない。
  - `/setup` は `nonce` 付き厳格 CSP（`default-src 'none'; script-src 'nonce-...' ... frame-ancestors 'none'`）、OAuth 承認画面は `script` なし・`form-action` を `'self'` と検証済み `redirect_uri` のみに制限した CSP を適用する。
  - `Cache-Control` は OAuth discovery メタデータの 2xx 応答のみ `public, max-age=300`、それ以外はすべて `no-store`。

---

## 11. OAuth v2 の束縛と一回限り認可コード

- **専用 URL の必須化**:
  - OAuth 認可の `resource`（RFC 8707）は、登録済み agent に対応する `<origin>/mcp/<agent-id>` のみを許可する。素の `/mcp` への OAuth 認可リクエストは専用 URL の案内付きで拒否する。
  - discovery メタデータは `/.well-known/oauth-authorization-server`、`/.well-known/oauth-protected-resource`、`/.well-known/oauth-protected-resource/mcp/<agent-id>` で提供する。
- **動的クライアント登録の永続化（`_system/oauth/clients/`）**:
  - `POST /oauth/register` で登録されたクライアントは未承認（`approved: false`、TTL 30 分）として R2 へ保存する。未承認は最大 50 件（超過時は古い未承認のみ押し出し）、承認済みは最大 100 件（承認済みは自動押し出ししない）。
  - オーナー承認完了時に `approved: true` へ昇格する。
  - 承認画面ではクライアント申告の `client_name` を未検証情報として分離表示し、許可されている欄名の一覧は画面へ露出しない。
- **一回限り認可コード（`_system/oauth/codes/<sha256>.json`）**:
  - 32 バイト以上（256 bit）の不透明ランダム文字列を発行し、R2 へ SHA-256 ハッシュをキーとして保存（有効期限 5 分）。
  - PKCE（`S256`）を必須とし、`POST /oauth/token` で R2 CAS により **1 回限り** 消費する。再利用は拒否する。
- **署名トークン v2 と束縛**:
  - アクセストークン（`ctxa2.<payload>.<sig>`、1 時間）とリフレッシュトークン（`ctxr2.<payload>.<sig>`、30 日・ローテーション）は用途分離鍵で HMAC 署名し、`sub`（agent ID）・`clientId`・`resource`・`scope`・`tokenEpoch`・`jti`・`iat`・`exp` を束縛する。
  - `POST /setup/revoke`（または `npm run admin -- agent revoke <id>`）で対象 agent の `tokenEpoch` を進めると、その agent の OAuth トークンが一括無効になる。
  - 旧 0.2 系の `ctxa1` / `ctxr1` トークンは受理せず、移行後に 1 回の再認可が必要。

---

## 12. まとめ案（手動生成と依頼文コピーのみ）

各欄の固定 header（冒頭のまとめ）を更新するためのまとめ案は、**オーナーの明示的な操作だけで作成し、オーナーが承認したときだけ固定 header へ反映**する。

- **自動下書き・自動送信なし**: 追記件数が閾値を超えても外部 LLM へ自動送信する経路は存在しない。
- **2 つの作成方法**:
  1. **外部 AI 用依頼文コピー／貼り付け保存**: `proposal preview` で対象 snapshot（24 時間有効、`_system/proposal-snapshots/<section>.json`）を固定し、`proposal prompt` で依頼文を取得、手元の AI で作成した JSON を `proposal save` で保存する。
  2. **オーナーによる手動生成**: `proposal preview` で送信先（provider / model / base URL / fingerprint）、対象欄、件数、平文送信であることを確認したうえで `proposal generate` を明示実行する。複数 LLM API キーがある場合は `PROMOTION_PROVIDER` が未指定なら送信せず拒否する。入力上限 128 KiB（超過時は送信前拒否）、タイムアウト 30 秒、応答読み取り上限 1 MiB、自動再試行・モデル自動フォールバックなし。
- **承認と破損対応**:
  - まとめ案は `_system/proposals/<section>.json`（`schemaVersion: 2`、`sourceEntryIds` と `baseHeaderSha256` を保持）に保存され、承認時に Durable Object 経由のトランザクションで固定 header 更新・対象エントリの archive 移動・header 履歴保存・proposal 削除を行う。
  - 破損したまとめ案は自動削除せず、診断で `proposalErrors` として報告し、`proposal recover <section> --quarantine|--delete` でオーナーが退避・削除できる。

---

## 13. 接続状態の 3 分離と確認コード一往復

各 agent の状態は `_system/agent-status/<agent-id>.json` に記録し、次の 3 段階で区別する。

1. **未接続（`not_connected`）**: 認証済み通信の記録がない。
2. **未確認（`connected_unverified`）**: 認証済み通信（`initialize` / `read_context` / `remember` 等）はあるが、最初の一往復確認がまだ完了していない。
3. **確認済み（`verified`）**: 確認コード（`[ctxbase-check:<CODE>]`、有効期限 30 分、ハッシュのみ `_system/onboarding.json` に保存）を使った追記と読み戻し（または `inbox` 書き込み・目視フォールバック）が完了している。

過去の記録や `lastSeenAt` だけで自動的に「確認済み」へ昇格させない。

---

## 14. バックアップ形式・空環境復元・`export` / `pull` との違い

- **設定込みバックアップ（`npm run backup`）**:
  - 形式 `backupFormatVersion: 1`。`manifest.json`（`appVersion`, `dataFormat`, `configSchema`, `operationId`, `containsSensitiveConfig: true`, `objects` の SHA-256 とサイズ、`excluded`, `postRestoreActions`）と `objects/` 配下の許可済みオブジェクトを保存する。
  - pending transaction journal が存在する間は不整合防止のため停止し、取得中に元データが変化した場合も検知して失敗とする。
  - **含めるもの**: `spaces/*.md`、`spaces/archive/*.md`、`_system/config.json`、`_system/config-history/`、`_system/header-history/`、`_system/proposals/`、`_system/agent-status/`、`_system/onboarding.json`、承認済み OAuth client（`_system/oauth/clients/` のうち `approved: true`）、`_system/migration-reports/`、`_system/audit.json`。
  - **含めないもの**: Worker Secret、オーナートークンハッシュ、OAuth 署名鍵、外部 LLM API キー、OAuth 認可コード、未承認 OAuth client、pending transaction journal、proposal snapshot、平文資格情報。
  - Bearer トークンの SHA-256 ハッシュを含むため、機密ファイルとして扱う。
- **空環境への復元（`npm run restore`）**:
  - 既定は dry-run、`--apply` で実行。manifest・パストラバーサル・チェックサム・Markdown・設定スキーマを検証したうえで、**空の復元先環境へのみ**復元する（既存環境への上書き `--replace` は提供しない）。復元後、OAuth 接続アプリは新しい環境の OAuth 署名鍵に合わせて再認可が必要。
- **記録だけの取り出し（`GET /export`・`npm run pull`）**:
  - オーナートークン専用（MCP ツールにしない）。`spaces/*.md` と `spaces/archive/*.md` のみを返し、設定や履歴は含まないため環境全体の復元には使えない。

---

## 15. 移行と診断

- **移行（`npm run migrate`）**:
  - `dry-run` で全対象・件数・疑わしい構造・設定の問題・旧 SHA-256 ハッシュを監査し、`_system/migration-reports/<report-id>.json` を保存する（データ変更なし）。
  - `apply --report <report-id>` で v2 へ冪等に移行する（途中失敗時は同一 `report-id` で再開可能）。旧カスタム正規表現の無効化、範囲外上限値の調整、未知フィールド除外がある場合は明示的な `--confirm-*` 確認を要求する。
- **診断（`GET /setup/diagnostics` / `npm run admin -- diagnostics`）**:
  - R2・Durable Object・5 種 Rate Limiting binding・設定状態・未移行件数・pending journal・破損まとめ案・無効 archive キー・外部 LLM 設定状態・OAuth client 数・監査要約・次の確認項目を一括返却する。

---

## 16. 監査リングバッファ

- Worker の構造化ログに加え、R2 の `_system/audit.json` に管理操作の成功・失敗を **直近 200 件の単一リングバッファ** として記録する（`npm run admin -- audit`）。
- 記録対象: 設定変更、agent 追加・削除・失効・トークン発行、header 更新、まとめ案生成・保存・承認・破棄・破損復旧、移行適用、設定復旧、トランザクション復旧、空環境復元（および既存環境への誤復元拒否）、全ブラウザセッション失効。
- 記憶本文、header、ルール、禁止語句、トークン、ハッシュ、Secret、API キー、外部生エラー文は記録しない。
- **限界**: 200 件を超えた古い記録から押し出されるため、リングバッファに記録がないことは「何も起きていない」ことを意味しない。移行前の未記録期間も存在する。

---

## 17. 約束しないもの（非スコープ）

- ホスティング提供、AI 同士の広場、家族・チーム共有（マルチテナント）
- ベクトル検索、自動要約・自動承認、LLM 自動下書き・自動送信
- すべての MCP クライアントとの接続保証、MCP 非対応アプリ向けの独自 REST API
- 完全な秘密情報検出、記憶本文の指示を AI が必ず無視することの保証
- 既存環境への上書き復元（`--replace`）、監査ログの長期日別保管（P1 以降）
