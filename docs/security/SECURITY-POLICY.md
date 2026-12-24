# SECURITY-POLICY

この文書がセキュリティ正本。詳細は同階層 (THREAT-MODEL / AUTHORIZATION / CONSENT-POLICY / NETWORK-SAFETY / SECRET-HANDLING)。不変条件は AGENTS.md 要約が入口。コードと矛盾する場合はコード実物を優先し、本書の訂正を別タスクにする。同意系の残件は R09-01〜05 のうち本番台帳の有効化（R09-01/R09-02）のみで、R09-03〜05 はコード修正済みである（§2.2）。有効化は条件付き承認済みであるが、本番ホストで有効化済みかどうかは未確認であり本書では断定しない（確認手順と記入欄は [APPROVAL-REGISTRY](../operations/APPROVAL-REGISTRY.md) の「現在の正本」節を正とする）。本書は現行の意図と未保証の範囲を分けて書き、未解消を隠さない。

本書の各不変条件は、AGENTS.md の不変条件と現行コードの実在する分岐を照合したものである。コードで強制される条件と、運用規則として守る条件と、現在は保証されていない条件を区別する。

## 1. コードで強制される不変条件

### 1.1 公開診断の接続先 (NETWORK-SAFETY)

対象範囲: `poc/src/web-passive.mjs` の公開診断経路。

- 対象の構文を固定する。`parsePublicAuditTarget` は `https://` のルート URL（省略可能な `:443` と `/` のみ）だけを受け付け、長さ・ホスト名の正規形・末尾ラベルの文字種・IP 表記でないことを検査する。
- 登録ホストの範囲を固定する。`validatePassiveTarget` は、解決したホスト名が呼び出し側の許可集合に含まれなければ `host-not-allowed` で拒否する。
- DNS の全結果を検査する。`resolvePublicAddress` は `resolve4` の結果が空でなく、全件が IPv4 で、特殊用途ブロック (`NONPUBLIC`) のいずれにも属さない場合だけ先頭アドレスを返す。1 件でも非公開アドレスが混ざれば `address-not-allowed` で拒否する。
- 接続先を固定する。`requestRoot` は解決済みの固定 IP へ直接接続し、Host ヘッダーと TLS の SNI には登録ホスト名を置く。ポートは HTTPS が 443、HTTP 側の確認が 80 で、HTTPS では `rejectUnauthorized: true` と登録ホスト名に対する `checkServerIdentity` を要求する。
- リダイレクトを追従しない。HTTP 側の確認は固定 IP のポート 80 への単一の HEAD 応答だけを読み、`redirectCheck` は `Location` が同一登録ホストの HTTPS origin を指すかだけを比較する。転送先へは接続しない。
- ページとスクリプトの取得も同じ固定方式を使う。`createPinnedPageReader` は許可ホストと公開 IPv4 の組だけを受け付け、同一 origin の URL（パスとクエリの長さ上限付き）に限り、固定 IP のポート 443 へ接続する。
- 一部の取得箇所はリダイレクトを明示的に拒否する。`poc/bin/portfolio.mjs` の `webCheckFetchJson`、`poc/src/web-carpathian-feed.mts`、`poc/src/kev.mjs`、`poc/bin/fetch-eol.mts` の `refreshEol` は `redirect: 'error'` を指定する。Feodo 取得（`poc/src/web-reputation-feodo.mts` の `download`）は `redirect: 'manual'` で取り、3xx 応答を拒否する。これらの取得箇所も IP 固定はしておらず、固定方式とは異なる（[NETWORK-SAFETY](NETWORK-SAFETY.md) の「固定フィードとブリッジの取得」節を参照）。

### 1.2 CLI の対象範囲 (Lab)

対象範囲: `poc/src/policy.mts`（生成物 `policy.mjs`）の `classifyTarget` と `assertModeAllowed`。

- URL に認証情報を含む入力は分類の早い段階で拒否する。
- 自社ホストは既定ポート（http: 80、https: 443）のときだけ `own` として扱い、それ以外のポートは拒否する。
- `simple` と `tls` モードは `own` だけを許可する。
- 能動的診断 (`detail`) は Lab だけを許可し、さらに `http://127.0.0.1:3000` の完全一致（scheme・host・port）を要求する。`localhost` の名前や別ポートは受け付けない。
- 未知のモードと `refused` の対象は例外で拒否する。

### 1.3 判定不能を安全や合格に書き換えない

- Web 側: `poc/src/web-score.mjs` の `normalizeWebStatus` は文字列でない値、未知の状態値、契約外の値をすべて `unconfirmed`（未知の別名 `unverified` も同じ）へ寄せる。未知の状態を「設定なし」や「設定を確認」にはしない。
- Web 側の採点: `unconfirmed` の項目は配点の対象から除外し、0 点にもしない（`scoreNote` の「未確認のため採点から除外（0点にしない）」）。
- CLI 側: `poc/src/evaluate.mjs` の `aggregate` は、等級の集合に無い未知の等級表記を未確認として数える。`evaluateSite` は応答ヘッダー自体が取得できていない場合、各ヘッダーの項目を「なし」ではなく未確認にする。

### 1.4 認証・所有者スコープ・Origin

対象範囲: `poc/bin/portfolio.mjs` と `poc/src/web-audit-routes.mjs`。

- 一般利用者向けに会員登録・ログインを求めない方針が2026-12-14に正式承認されています（[APPROVAL-REGISTRY](../operations/APPROVAL-REGISTRY.md)）。以下の記述はコード上の認証条件の説明であり、一般公開面への反映状況はコード・配置の実物で確認してください。

- `/healthz` は認証方式によらず認証前に処理される。GET と HEAD のみを受け付け、固定の平文 `ok` を返す。認証方式が設定された配置では、それ以外の経路は認証子の検証を通らなければ 401 で終わる。
- 認証方式は `basic`、`cloudflare`、`iap`、`none`（公開モード）から選ぶ。診断設定がある場合は `basic` か `none` が必須であり、それ以外では `createPortfolioServer` が起動時に例外を投げる。`none` では一般利用者向け Basic 認証は求めず、公開モードでは同意台帳ストアが設定されていなければ起動時例外になる（`poc/bin/portfolio.mts` の `createPortfolioServer` と `startPortfolio`）。
- 結果は所有者にスコープされる。結果 ID の経路（状態・報告書・再実行）は、記録の所有者と一致しない場合や期限切れの場合に HTML の 404 を返す。他人の ID で結果を読めない。公開モードでは所有者は発行したクライアント Cookie の無作為値から導く（`tokenOwnerOf`）。
- フォーム送信は Origin の完全一致を要求する。`acceptsFormOrigin` は Origin ヘッダーが正確に 1 件で、設定 origin（または検証用 origin と一致する host の組）と一致する場合だけを受け付ける。この検査は診断の受付 (`POST /diagnosis`) と再実行 (`POST /results/:id/run`) の両方に掛かる。設定 origin 自体は HTTPS（またはループバックの HTTP）で完全一致でなければ経路を作れない。管理 API の POST（`/admin/crm/*`）にも同型の Origin 検証が掛かる。
- ログイン保持のためのセッションは発行しない。一方で公開モードでは所有者識別用の Cookie `securi_client` を発行する（`ensureClientCookie`。`HttpOnly`・`SameSite=Lax`・`Max-Age` 付きで、`Secure` は origin が HTTPS のときだけ付く）。Cookie を保存したクライアントだけが後続要求で同一所有者になり、他人の結果を読めない。CSRF 対策の実効部は上記の Origin 一致である。
- role は管理経路の認可に使われる。`PORTFOLIO_AUDIT_ROLES` を解決し（不正形式は起動時エラー）、`resolveActorRole` が `admin` と判定した所有者だけに `/admin`、`/admin/statistics`、`/admin/crm/*` を許可する。権限がない場合は 404 で終わる。それ以外の結果経路は role ではなく所有者一致で判定する（`AUTHORIZATION.md` 参照）。

## 2. 条件付きで強制される不変条件: 同意ゲート

同意ゲートは「記録が供給された場合にだけ」強制される。無条件の保証ではないため、保証される範囲とされない範囲を分ける。

### 2.1 記録が供給された場合は強制される

対象範囲: `poc/src/web-audit.mjs` の `createWebAudit` と `poc/src/web-consent-watch.mts`。

- `consentRecord` が供給された場合だけ、通信に先立って同意監視を開始し、開始時の検証を通らなければ診断を始めない。
- 実行中は再検証間隔ごとに同意を再確認し、監視の信号を診断全体の中断信号へ合成する。工程の境界では `assertConsent()` が同意の喪失や陳腐化を例外にする。同意喪失は部分的な結果として返さず、`ConsentWatchError` として失敗させる（外部中断だけが部分結果を返す）。
- 判定に使えない状態は fail-closed として扱う。検査の例外・拒否・判別不能な結果は「同意喪失」側に寄せ、キャッシュした過去の判定で続行しない。

### 2.2 現在は保証されていない範囲（既知の欠陥）

- Web 経路: 台帳ファイル（`PORTFOLIO_CONSENT_FILE`）が設定されれば同意ゲートが既定で有効になり、送信時（admission）と実行時（run）の両方で対象ホストと診断種別の有効な記録を確認し、実行中は記録を再読込して取消しで中断する（詳細は `CONSENT-POLICY.md`）。台帳ファイル未設定の配信（公開モード以外）ではゲートが働かない経路が残る。公開モード（`PORTFOLIO_AUTH=none`）では台帳ストア未設定で起動時例外になるため、公開配信では台帳設定が起動条件に含まれる。これは R09-01 の残件（本番台帳の有効化）であり、コード側の配線は済んでいる。有効化は条件付き承認済みであるが、本番ホストで有効化済みかどうかは未確認であり断定しない（`APPROVAL-REGISTRY.md` の確認欄を正とする）。受動検査（簡易・詳細・本格）はチェックのみで内部記録を作成して受付し、利用者に事前登録を求めない。
- `PORTFOLIO_CONSENT=0` だけが明示的な無効化であり、`PORTFOLIO_CONSENT=1` は従来どおり台帳ファイル必須である。環境変数の設定値を過大に解釈しない（各変数の実際の扱いは `docs/specifications/API.md` の環境変数表を参照）。
- CLI 経路も、台帳ファイルが設定されれば Web 経路と同一の台帳・ストアで同じゲートを通す（R09-02 はコード修正済み）。台帳未設定時は従来どおり対象範囲の強制（1.2 の分類、`policy`）のみであり、同意の証明にはならない。
- R09-03〜05 はコード修正済みである（並行書込みでの取消し復活、取消し検出の盲目期間、中断後も通信し得る工程への対処。台帳では RESOLVED。ただし R09-05 には transport 内部競合の残留注記がある）。詳細は `CONSENT-POLICY.md` と原簿側の記録を正とする。本書はこれらを仕様として固定しない。

運用規則: 同意確認を迂回する変更をしない。`consentRecord === undefined` の扱いを変える場合は R09 原簿の再現条件で検証する（`CONSENT-POLICY.md`、`AGENTS.md`）。

## 3. 報告書の不変条件

- 禁止語は `poc/src/policy.mts` の `BANNED_PHRASES` が正本である（「脆弱性がある」「危険」「攻撃されやすい」「法令に適合」「安全を保証」「放置すると」）。
- CLI の報告書生成は生成物に禁止語が含まれれば例外で止まる（`poc/bin/diagnose.mjs` の `assertNoBannedPhrases`）。営業向け文面は `poc/src/sales.mjs` で `BANNED_PHRASES` に営業向け追加語 (`SALES_EXTRA_BANNED`) を加えて検査する。
- 見込み向け文章の検査 (`lintProspectText`) は、全角半角の正規化と空白・ゼロ幅文字を取り除いた形の両方で禁止語を見て、等級の記号・点数や CVSS の数値・KEV への言及も問題として返す。対象は見込み向け文章の面であり、全画面への一般規則ではない。
- 免責文の正本はコード `REPORT_DISCLAIMER`（`poc/src/web-score.mts`）である。旧草案 [REPORT_DESIGN](../history/REPORT_DESIGN.md)（`docs/history/` へ移動済み）は履歴であり正本にしない。面ごとの変形は `docs/specifications/REPORT-SPEC.md` を参照する。本書は免責文の本文を複製しない。

## 4. 秘密の扱い

- 秘密はコードや文書へ転記しない。環境ファイルは `.gitignore` の `.env*`（サンプルと example を除く）で除外し、置き場所は `docs/operations/INFRASTRUCTURE.md` の表に従う（`docs/security/SECRET-HANDLING.md` 参照）。
- コミット前の検査 (`scripts/check-secrets.sh`) はステージ済み追加行を走査し、秘密らしき値に一致すれば一致した断片を表示せずにブロックする。パターンには秘密鍵ブロック、クラウドや API のトークン形式、ローカルの個人パス、公開 IPv4、`PORTFOLIO_BASIC_CREDENTIALS` の値形式が含まれる。
- 出力面ごとのマスキングは既存の仕組みを使い分ける。`maskSecrets`（`poc/src/web-assets.mts`）、`maskSecretValues`（`poc/src/web-js-analysis.mts`）、`redactSecrets`（`poc/src/web-lab-result.mts`）が資産本文・断片・Lab 結果の既存の呼び出し箇所で使われている。`poc/src/policy.mts` の `redactUrl` は URL から認証情報・検索文字列・フラグメントを取り除き、解析できない入力では内容を出さない。新しい出力面を追加する場合は既存マスカーのうち最も広いものを前提にテストする（`SECRET-HANDLING.md`）。
- 子プロセスへの環境継承は限定される。`poc/src/exec.mjs` は `CHILD_ENV_KEYS` に列挙された名前だけを親環境から継承し、呼び出し側が明示的に渡した環境を上乗せするだけである。
- 起動失敗の表示は詳細を出さない。`poc/bin/portfolio.mjs` のメイン分岐は、設定やファイルのエラーをそのまま表示せず、固定の案内文だけを出力して終了コードを設定する。

## 5. 変更時の運用規則（コードの強制ではない）

次は AGENTS.md の運用規則であり、コードが自動で強制する条件ではない。完了条件として別途確認する。

- 生成物 `.mjs` を直接編集しない。必ず `.mts` を編集し、`npm run build:ts` と `npm run check:drift` を通す（ADR-001）。
- vendored OSS 本体（`web-check/`、`retire.js/`、`tools/*` の本体）は変更しない（`http-observatory/`、`WhatWeb/` は2026-12-24に削除済み）。改変は `poc/src/` の bridge / adapter / normalize に隔離する（ADR-002 は Web-Check の接続方式）。
- `poc/src/target-lock.mts` は移行済みの正本であり、`poc/src/target-lock.mjs` はその生成物である。変更は `.mts` で行い、`npm run build:ts` と `npm run check:drift` を通したうえで `test/target-lock.test.mjs` を必ず通す。
- 本番反映・能動診断・外部送信・営業資料の公開は承認を要する。「沈黙は承認ではない」。
- Web-Check の既定 OFF と条件付きリスクには注意する。有効化の条件と緩和策は ADR-002 のとおりであり、R10-01 のリスクが解消したとは本書では主張しない。

## 6. 照合の範囲

- 本書の 1〜4 節は、AGENTS.md の不変条件と `poc/src/web-passive.mjs`、`poc/src/policy.mts`、`poc/src/web-score.mjs`、`poc/src/evaluate.mjs`、`poc/src/web-audit.mjs`、`poc/src/web-consent-watch.mts`、`poc/src/web-audit-routes.mjs`、`poc/bin/portfolio.mjs`、`poc/bin/diagnose.mjs`、`poc/src/sales.mjs`、`poc/src/exec.mjs`、`poc/src/web-reputation-feodo.mts`、`poc/bin/fetch-eol.mts`、`scripts/check-secrets.sh` の実在分岐を照合したものである。
- 同階層の THREAT-MODEL / AUTHORIZATION / CONSENT-POLICY / NETWORK-SAFETY / SECRET-HANDLING は詳細を補う文書であり、矛盾する場合はコード実物を優先し、本書の訂正を別タスクにする。
- 診断項目の規則そのものは本書の対象外である（`docs/specifications/DIAGNOSTIC-RULES.md` が要約し、コードが正本）。

