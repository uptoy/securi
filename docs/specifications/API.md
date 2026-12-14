# API (HTTP正本。詳細な証拠はD07原簿)

権威: docs/generated/API-SCHEMA.json (9経路+静的帳票2)。診断受付はJSON APIではなくフォームPOSTのみ。存在しないもの: /api/* 一覧取得・取消し用エンドポイント、起動引数 (--port等)。

| 経路 | 方法 | 備考 |
|---|---|---|
| /healthz | GET/HEAD | 認証不要、固定本文ok |
| / | GET/HEAD | 完全一致。クエリ・末尾スラッシュ不可 |
| /assets/audit-progress.js | GET/HEAD | 進捗スクリプト配信 |
| /diagnosis | POST | form-urlencoded、本文2048B以下、urlちょうど1件、Origin完全一致必須。成功303。429は受付のみ |
| /results/:id | GET/HEAD | 所有者スコープID。期限切れ・他人のIDはHTML404 |
| /results/:id/status | GET/HEAD | 成功時のみJSON {state,step,message?}。失敗系はHTML |
| /results/:id/report.html / .pdf | GET/HEAD |  |
| /results/:id/run | POST | 失敗でも303 (理由は結果画面)。GETでは開始不可 |
| /report.html /report.pdf | GET/HEAD | 静的帳票モード時のみ (portfolio.mjs登録) |

エラー形式は三系統: 診断失敗=HTML、入口失敗=短い平文、進捗成功=JSON。POST+未対応経路は405、GET+未対応は404 (D07-02)。
認証はBasic/Cloudflare/IAP/none切替 (portfolio.mjs)。診断設定がある場合はBasicまたは明示的公開モード (none) 必須。一般利用者向けに会員登録・ログインを求めない方針が2026-12-14に正式承認されています（[APPROVAL-REGISTRY](../operations/APPROVAL-REGISTRY.md)）。設定は起動引数ではなく環境変数で行う（正本は各モジュールの `process.env` 読み取り。件数は転記しない）。roleは解決されるが権限判定に使われない (D07-08/R08-02)。
CLI契約は入口ごとに違う (diagnose/diagnose-shared/diagnose-offline/run-lab)。終了コードと--helpの有無はD07-10/11/12参照。OpenAPI自動生成は不可 (手書き部分スキーマのみ可、D07-13)。

## フォーム mode の写像 (`/diagnosis`、D07-04)

フォーム入力として許されるのは `simple` / `detailed` / `public` / `verified` / `challenge` の5値 (`poc/src/web-audit-routes.mts` の `FORM_MODES`。`simple` / `detailed` が登録モード)。設定フラグ (`PORTFOLIO_AUDIT_PUBLIC_CHECKS` / `PORTFOLIO_AUDIT_PUBLIC_LOOKUP`、下表) で内部の記録モードが決まる。これを省略すると、フォームの値をそのまま診断モードと読み誤る。

| フォーム入力 | 条件 | 内部の記録モードと扱い |
|---|---|---|
| `challenge` | 公開チェック設定あり | ジョブは作らず、DNS TXT の確認コードを表示するだけ |
| `verified` | 公開チェック設定あり | `verified`。実行時 (`/run`) に所有証明を再確認し、無ければ失敗にする |
| `detailed` | 公開検索設定あり、かつ自ホスト以外 | `public-detailed`（公開専用。対象ホスト単独を許可し、監査モードは `detailed` 相当） |
| `simple` | 公開検索設定あり | `public-simple`（公開専用。監査モードは `simple` 相当） |
| `public`、または未登録ホスト | いずれかの公開設定あり | `public`（公開専用） |
| `simple` / `detailed` | 登録ホストへの通常入力 | そのまま（登録モード） |
| `challenge` / `verified` | 公開チェック設定なし | 使えない旨を表示し、別診断へ黙って落とさない |
| 任意 | 公開設定が両方なし、かつ未登録ホスト | 拒否（従来の登録モードと同じ） |

- 詳細診断（`detailed`）は自社ドメインに限る旨が入口で強制される。自ホスト以外は上表の `public-detailed` になる場合だけ通る。
- 同意台帳の受付可否はこの内部モードで決まる（公開系はチェックボックスの passive 記録で足り、詳細系は所有証明が必要）。詳細は [AUTHORIZATION](../security/AUTHORIZATION.md) と [CONSENT-POLICY](../security/CONSENT-POLICY.md) を参照。

## Lab の入口（二系統、D07-12）

Lab には到達方法の異なる2系統があり、混同しない。

1. スタンドアロンCLI: `poc/tools/lab/run-lab.mjs` の `main()` が条件付きランナーを直列に実行し、要約JSONを標準出力する。終了コードは 0=ok（未導入・未実行を含む）、2=rejected（拒否・使い方違反）、1=failed/timeout/aborted、および要約の保存失敗。診断CLI（`diagnose.mjs` 等）とは別入口である。
2. 結果変換の経路: ランナーの生結果を共通形にする層で、(a) `poc/tools/lab/lab-normalize-bridge.mjs` はツール別アダプタで `Finding[]` を作る（例外を投げない契約）、(b) `poc/src/web-lab-result.mts` の `normalizeLabResult` は共通の結果封筒（installed/not-installed/rejected/succeeded/failed）を作る。両層は別物であり、(a) は (b) を適用しない。
   - 封筒の既定の終了コード対応は 0→succeeded、2→rejected、それ以外→failed。ただし未導入は終了コード0でも明示分類を優先し、Trivy/Semgrep の「指摘あり」による終了コード1は走査完了として succeeded に読み替える（`web-lab-result.mts` 冒頭の対応表）。

Lab の実行には stage-engine の共通イメージを使わない（Lab はツリーから実行する。ADR-008 参照）。

## 環境変数一覧

件数は転記しない（AGENTS.md の数値の扱い）。本表の行数を数えるか、下記の抽出範囲で再照合すること。

抽出範囲: `poc/src/` と `poc/bin/` の `.mts` / `.mjs` における `env.*`、`env?.*`、`env[...]`、`process.env.*` の直接参照 (`poc/bin/portfolio.mjs` の `loadPortfolioAuditSettings(env = process.env)` と `startPortfolio(env = process.env)` を含む)。直接参照のほかに定数経由の間接参照がある（`SECURI_CONSENT_INTEGRITY_KEY` は `CONSENT_INTEGRITY_KEY_ENV` 定数を `process.env[...]` で読む）。コメントだけに現れる名前は数えない。`poc/src/exec.mjs` の `CHILD_ENV_KEYS` は `process.env[key]` 経由の動的継承であり、本表の直接参照には数えない。`SECURi_VERIFIER_PATH` は大文字小文字が異なる別の名前としてコードに現れるため、別行に数える。

既定値は各参照箇所の分岐から読んだ。真偽系は正確に `'1'` のときだけ有効で、未設定時は無効である。ファイル系は未設定時に設定キー自体が作られないものがある。

| 変数名 | 既定値（未設定時） | 用途 | 根拠 |
|---|---|---|---|
| `HOME` | そのまま未定義で渡される | 子ツールと Docker 実行時の HOME として継承する | `poc/bin/engine-profile.mjs:302`、`poc/bin/diagnose-offline.mjs:16` |
| `PORT` | 必須（cloud-run 時） | Cloud Run 時の待ち受けポート | `poc/bin/portfolio.mjs:565` |
| `PORTFOLIO_ACCESS_AUD` | なし | Cloudflare Access 検証の audience（IAP 時は未使用） | `poc/bin/portfolio.mjs:582` |
| `PORTFOLIO_ACCESS_ISSUER` | なし | Cloudflare Access の issuer（正確な形式が必須） | `poc/bin/portfolio.mjs:581` |
| `PORTFOLIO_ACCESS_JWKS` | なし | Cloudflare Access 検証用ローカル JWKS のパス | `poc/bin/portfolio.mjs:583` |
| `PORTFOLIO_AUDIT_ADVISORIES` | キーなし | 診断用 advisories JSON のパス（512KiB 上限） | `poc/bin/portfolio.mjs:528` |
| `PORTFOLIO_AUDIT_AUDIENCE` | `internal`（経路の既定） | 報告書の提示先区分 `internal` / `external` | `poc/bin/portfolio.mjs:486` |
| `PORTFOLIO_AUDIT_CARPATHIAN` | キーなし | Carpathian 投影 JSON のパス | `poc/bin/portfolio.mjs:546` |
| `PORTFOLIO_AUDIT_CARPATHIAN_REFRESH` | 無効 | Carpathian フィードの再取得を許可する | `poc/bin/portfolio.mjs:550` |
| `PORTFOLIO_AUDIT_CARPATHIAN_SHA256` | なし（検証で不一致） | Carpathian 投影の期待 SHA-256 | `poc/bin/portfolio.mjs:548` |
| `PORTFOLIO_AUDIT_CRAWL` | 無効 | クロール検査を有効にする | `poc/bin/portfolio.mjs:496` |
| `PORTFOLIO_AUDIT_CRAWL_MAX_PAGES` | 未設定時は既定の予算のまま | クロールの最大ページ数の運用上限。非負整数だけを受け付け、`MAX_CRAWL_PAGES`（10）を超える値は切り詰める（予算を広げない） | `poc/bin/portfolio.mjs:536`、`poc/bin/portfolio.mjs:457`、`poc/src/web-crawl.mts:52` |
| `PORTFOLIO_AUDIT_DKIM` | キーなし | ホスト別 DKIM セレクタの JSON 文字列 | `poc/bin/portfolio.mjs:527` |
| `PORTFOLIO_AUDIT_DNSSEC` | 検証なし | `unbound` のときだけ DNSSEC 検証を有効にする | `poc/bin/portfolio.mjs:522` |
| `PORTFOLIO_AUDIT_EOL` | キーなし | EOL 投影 JSON のパス（64KiB 上限） | `poc/bin/portfolio.mjs:543` |
| `PORTFOLIO_AUDIT_FEODO_COLLECTED_AT` | なし（検証で失敗） | Feodo ファイルの収集日時（file 指定時） | `poc/bin/portfolio.mjs:479` |
| `PORTFOLIO_AUDIT_FEODO_FILE` | キーなし | Feodo スナップショット JSON のパス（512KiB 上限） | `poc/bin/portfolio.mjs:478` |
| `PORTFOLIO_AUDIT_FEODO_SHA256` | なし（検証で不一致） | Feodo ファイルの期待 SHA-256 | `poc/bin/portfolio.mjs:479` |
| `PORTFOLIO_AUDIT_HOSTS` | 診断設定なし | 診断許可ホストの列挙（カンマ区切り、空白は除去） | `poc/bin/portfolio.mjs:485` |
| `PORTFOLIO_AUDIT_KEV` | キーなし | KEV 投影 JSON のパス（512KiB 上限） | `poc/bin/portfolio.mjs:541` |
| `PORTFOLIO_AUDIT_ORIGIN` | なし（診断設定時は必要） | 診断フォームの Origin として許可する正確な origin | `poc/bin/portfolio.mjs:488` |
| `PORTFOLIO_AUDIT_OWN_SCRIPTS` | 無効 | 自ホストのスクリプト検査を有効にする | `poc/bin/portfolio.mjs:490` |
| `PORTFOLIO_AUDIT_PRODUCT_ADVISORIES` | キーなし | 製品勧告 JSON のパス（SHA-256 の固定が必須） | `poc/bin/portfolio.mjs:537` |
| `PORTFOLIO_AUDIT_PRODUCT_ADVISORIES_SHA256` | なし（検証で失敗） | 製品勧告ファイルの期待 SHA-256 | `poc/bin/portfolio.mjs:539` |
| `PORTFOLIO_AUDIT_PROOF_SECRET` | なし | DNS TXT 証明の HMAC 素材（Cloud Run で公開検査時は32文字以上が必須） | `poc/bin/portfolio.mjs:526` |
| `PORTFOLIO_AUDIT_PUBLIC_CHECKS` | 無効 | 公開検査（proof 付き詳細診断）を許可する | `poc/bin/portfolio.mjs:524` |
| `PORTFOLIO_AUDIT_PUBLIC_LOOKUP` | 無効 | 公開ドメインの検索を許可する | `poc/bin/portfolio.mjs:525` |
| `PORTFOLIO_AUDIT_ROLES` | キーなし | `owner=role` 形式の役割対応表（不正形式は起動時エラー） | `poc/bin/portfolio.mjs:465` |
| `PORTFOLIO_AUDIT_TLS_MODERN` | 無効 | 現代 TLS の追加検査を有効にする | `poc/bin/portfolio.mjs:495` |
| `PORTFOLIO_AUDIT_TLS_REFERENCE` | キーなし | TLS 参照証跡のパス（8KiB 上限） | `poc/bin/portfolio.mjs:505` |
| `PORTFOLIO_AUDIT_TLS_REFERENCE_SHA256` | なし | TLS 参照証跡の期待 SHA-256 | `poc/bin/portfolio.mjs:507` |
| `PORTFOLIO_AUDIT_VERIFICATION_ORIGIN` | なし | タグ付き Cloud Run 検証用 origin の例外許可 | `poc/bin/portfolio.mjs:489` |
| `PORTFOLIO_AUTH` | `cloudflare` | 認証方式の切替（`basic` / `cloudflare` / `iap`） | `poc/bin/portfolio.mjs:570` |
| `PORTFOLIO_BASIC_CREDENTIALS` | なし（Basic 時は必須） | Basic 資格情報ハッシュ列 | `poc/bin/portfolio.mjs:579` |
| `PORTFOLIO_CONSENT` | 無効 | 同意台帳ストアを有効にする（正確な `'1'` のみ） | `poc/bin/portfolio.mjs:484` |
| `PORTFOLIO_CONSENT_DENIAL_FILE` | 同意台帳パス＋`.denials.jsonl` | 拒否行の追記先ファイル | `poc/bin/portfolio.mjs:418` |
| `PORTFOLIO_CONSENT_FILE` | なし（同意有効時は必須） | 同意台帳ファイルのパス | `poc/bin/portfolio.mjs:410` |
| `PORTFOLIO_CONSENT_HEAD_FILE` | `<PORTFOLIO_CONSENT_FILE>.head.json` | 同意台帳の先頭記録（head）ファイルのパス。台帳と世代・先頭の整合を読み取りごとに照合する | `poc/bin/portfolio.mjs:482` |
| `PORTFOLIO_CONSENT_INTERVAL_MS` | キーなし | 同意の再検証間隔の設定値（整数10〜600000以外は起動時エラー） | `poc/bin/portfolio.mjs:414` |
| `PORTFOLIO_CONSENT_TTL_HOURS` | キーなし | 同意レコードの有効期間の設定値（整数1〜8760時間をmsへ変換） | `poc/bin/portfolio.mjs:415` |
| `PORTFOLIO_DIAGNOSTIC_LEASE` | 無効 | 診断リース取得を有効にする | `poc/bin/portfolio.mjs:493` |
| `PORTFOLIO_IAP_AUDIENCE` | なし | IAP 検証の audience（IAP 時は必須で形式検査あり） | `poc/bin/portfolio.mjs:582` |
| `PORTFOLIO_IAP_JWKS` | なし | IAP 検証用ローカル JWKS のパス | `poc/bin/portfolio.mjs:583` |
| `PORTFOLIO_LOCAL_FEODO_DIR` | なし | ローカル Feodo キャッシュのディレクトリ（cloud-run や file 指定との併用は起動時エラー） | `poc/bin/portfolio.mjs:467` |
| `PORTFOLIO_LOCAL_PSBL` | キーなし | ローカル PSBL のパス（cloud-run 時は無効） | `poc/bin/portfolio.mjs:551` |
| `PORTFOLIO_LOCAL_PSBL_COLLECTED_AT` | なし（検証で失敗） | PSBL の収集日時 | `poc/bin/portfolio.mjs:554` |
| `PORTFOLIO_LOCAL_PSBL_SHA256` | なし（検証で不一致） | PSBL の期待 SHA-256 | `poc/bin/portfolio.mjs:554` |
| `PORTFOLIO_OFFLINE_REVOCATION` | 無効 | オフライン CRL 失効ローダーを有効にする（診断ホスト設定時） | `poc/bin/portfolio.mjs:482` |
| `PORTFOLIO_OFFLINE_REVOCATION_DIR` | マニフェストのディレクトリ | 相対証跡パスの解決基準ディレクトリ | `poc/bin/portfolio.mjs:338` |
| `PORTFOLIO_OFFLINE_REVOCATION_MANIFEST` | なし（ローダー有効時は必須） | オフライン失効マニフェストのパス | `poc/bin/portfolio.mjs:328` |
| `PORTFOLIO_OFFLINE_REVOCATION_MANIFEST_SHA256` | なし（固定検証なし） | マニフェストの期待 SHA-256（設定時は不一致で起動時エラー） | `poc/bin/portfolio.mjs:333` |
| `PORTFOLIO_PORT` | `8787` | ローカル時の待ち受けポート（cloud-run 時は未使用） | `poc/bin/portfolio.mjs:565` |
| `PORTFOLIO_REPLAY_SOCKET` | 無効 | 自ページのオフライン再生を有効にする | `poc/bin/portfolio.mjs:491` |
| `PORTFOLIO_REPORT_DIR` | 必須（なしは起動時エラー） | 静的帳票 `report.html` / `report.pdf` のディレクトリ | `poc/bin/portfolio.mjs:577` |
| `PORTFOLIO_RUNTIME` | ローカル扱い | `cloud-run` のときだけ Cloud Run 扱い、それ以外の設定値は起動時エラー | `poc/bin/portfolio.mjs:466` |
| `PORTFOLIO_WEB_CHECK` | 無効 | Web-Check ブリッジを有効にする（既定 OFF、ADR-002） | `poc/bin/portfolio.mjs:502` |
| `PORTFOLIO_WEB_CHECK_BASE_URL` | ブリッジ既定のループバック宛先 | Web-Check の宛先（ループバック以外は拒否） | `poc/bin/portfolio.mjs:504` |
| `SECURI_CONSENT_INTEGRITY_KEY` | なし（未設定・空白・デコード後32バイト未満は拒否。fail-closed） | 同意レコード完全性の HMAC 鍵。hex / base64（base64url 可）/ UTF-8 の順に解釈し、明示指定があれば優先する。定数 `CONSENT_INTEGRITY_KEY_ENV` 経由で読む（間接参照） | `poc/src/web-consent.mts:133`、`poc/src/web-consent.mts:1416` |
| `SECURI_OWN_HOST` | なし（未設定・空白は fail-closed のエラー） | 承認済みの自社ホスト。自ホスト解決（`getOwnHost`）の時点で読み、import 時には読まない。テストの既定は `poc/package.json` の test スクリプトが `example.test` を設定する | `poc/src/own-host.mts:21` |
| `SECURI_TLS_TARGET_IP` | 空文字列（一致なし、fail closed） | 承認済み TLS 対象 IP の照合値 | `poc/bin/render-engine-profile.mjs:34` |
| `SECURI_VERIFIER_PATH` | なし（検証器なし） | オフライン失効検証器の実行パス候補 | `poc/bin/portfolio.mjs:350` |
| `SECURi_VERIFIER_PATH` | なし（検証器なし） | 同上の代替表記の実行パス候補 | `poc/bin/portfolio.mjs:350` |
| `TRIVY_CACHE_DIR` | `~/.cache/trivy`（homedir 基準） | Trivy キャッシュ先の上書き。絶対パスのときだけ採用し、相対・空白は既定へ落とす | `poc/src/modes.mts:2029`、`poc/src/modes.mjs:1402` |
