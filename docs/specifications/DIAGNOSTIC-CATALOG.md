# DIAGNOSTIC-CATALOG（診断項目 正本一覧）

コードが正本である。本表は現行コードの診断項目を実際に抽出した一覧であり、判定条件の正本ではない。条件の正本は各チェックの `criterion` 文字列と判定関数であり、本表の「出しうる状態」はその要約にすぎない。要約とコードが食い違う場合はコードを正とする。

## 抽出方法と件数

- 対象コード: `poc/src/` のモジュールは `.mts`（正本）と同階層の生成物 `.mjs`（実行時）のペアで存在する。`evaluate`、`web-passive`、`web-score` を含め、`.mts` の無い実行モジュールは前提にしない（ペアの有無は `npm run check:drift` と `docs/generated/FILE-INVENTORY.json` の `unmigrated_mjs_only` で確認する）。判定の正本は `.mts` とする。一方、静的抽出ツール `poc/tools/check-diagnostic-catalog.mjs` は生産者ファイルの `.mjs` 字面を読むため、本表の「出典」のモジュール表記は `.mjs` とし、同一モジュールの `.mts` を指すものとして読む。
- 抽出手順: (1) CLI は `evaluate.mts` の `evaluateSite` が作る `item({ id: ... })` 全件と `referenceItems` 全件。(2) Web は `web-audit.mjs` の `createWebAudit` が組み立てる `checks[]` の全生産者をたどり、各生産関数のチェックオブジェクト字面（`id`・`title`・`category`・`scoreable`・`status` の代入）を読み取った。(3) 分野は `web-score.mjs` の `GROUPS` 全件。
- 件数: 本節に件数を固定転記しない。現在の ID 集合と本表の差分は、`poc/` で `node tools/check-diagnostic-catalog.mjs` を実行し、その出力（終了コードと既知の差異の一覧。既知差異はツール内の `KNOWN_WEB_CODE_ONLY` が案内する）を正とする。各節の見出しの件数はその時点の表の行数であり、コード変更時はチェッカーで再確認する（数値の正本は実測コマンドと生成 JSON であり、本書への転記を根拠にしない）。
- ID の重複に注意: 同じ ID 文字列でもエンジンが違えば別項目である（例: CLI の `spf` と Web の `spf`）。`cve-correlation` は `web-signals.mjs` の未照合行と `web-advisories.mjs` の照合行の二生産者であり、両方ある場合は後者が残る（`web-audit.mjs` で前者を除去）。`cms` の代替生産者 `web-cms-bridge.mjs` の `convertCmsResultToWebCheck` は現行配線に接続されていない。

## 共通の状態語彙

### Web（`web-score.mjs` の `WEB_STATUSES` と `normalizeWebStatus`）

| 状態値 | 表示 | 採点上の扱い（`WEB_SCORE_METHOD.points`） |
|---|---|---|
| `observed` | 設定を確認 | 100点 |
| `missing` | 設定なし | 0点 |
| `review` | 管理者による確認が必要 | 50点 |
| `unconfirmed` | 未確認 | 採点から除外する（0点にしない） |
| `not-applicable` | 対象外 | 採点から除外する |

- `unverified` は別名として `unconfirmed` へ寄せる（`STATUS_ALIASES`）。未知の状態値、非文字列、`evidenceLevel: 'unknown'` の行も未確認として扱う。
- 未確認時の総合への効きは分野で決まる。必須分野（`tls`・`https`・`headers`）が未完了なら総合等級は判定不能。任意の採点分野（`mail`・`mixed`）が未完了ならその分野を総合に含めず上限を A とする。採点外（`scoreable: false` または非採点分野）の未確認は点数に効かない。
- 同じ項目 ID の行が複数あり内容が一致すれば1件に統合し、異なれば未確認にする（`mergeDuplicates`）。

### CLI 簡易（`evaluate.mts` の `GradeLabel` と `aggregate`）

| 等級値 | 意味 | 集計上の扱い |
|---|---|---|
| `S` `A` `B` `C` `D` | 項目等級 | 分野は最低値、総合は分野の最低値 |
| `未確認` | 判定材料なし | 最低等級に数えない。分野と総合は A を上限とする |
| `対象外` | 検査対象なし | 分野の等級（全件対象外なら分野も対象外）と上限から除外する |
| `判定不能` | 総合のみ | 必須分野（通信の暗号化・安全なブラウザ設定）に未確認がある場合 |
| `参考` | 等級なし | 総合に含めない |

- 応答ヘッダー自体を取得できていない場合は、ヘッダー由来の全項目を設定なしにせず未確認にする（`evaluateSite` の `fromHeaders`）。

## A. CLI 簡易診断の評価項目（13件）

出典はすべて `evaluate.mts` の `evaluateSite` が呼ぶ各 `evaluate*` 関数である。「出しうる等級」はその関数の戻り値の集合である。

| ID | 名称 | 分野 | 出しうる等級 | 未確認時 | 出典の関数 |
|---|---|---|---|---|---|
| `spf` | SPF | メール認証 | S・A・B・C・D・未確認 | DNS失敗（null）は未確認。レコードなしは C、複数は D | `evaluateSpf` |
| `dmarc` | DMARC | メール認証 | S・A・B・C・D・未確認 | DNS失敗（null）は未確認。レコードなしは C | `evaluateDmarc` |
| `dkim` | DKIM | メール認証 | S・C・D・未確認 | セレクタ未指定とDNS失敗は未確認。鍵なしは C | `evaluateDkim` |
| `https` | HTTPS転送 | 通信の暗号化 | S・A・C・未確認 | 転送応答なしは未確認 | `evaluateHttpsRedirect` |
| `cert` | 証明書 | 通信の暗号化 | S・B・C・D・未確認 | 接続失敗は未確認、検証失敗は D と区別する | `evaluateCert` |
| `mixed` | 混在コンテンツ | 通信の暗号化 | S・C・未確認 | HTML未走査は未確認（混在なしとは判定しない） | `evaluateMixed` |
| `hsts` | HSTS | 安全なブラウザ設定 | S・A・B・C・D | ヘッダー取得自体ができなければ未確認に上書き | `evaluateHsts` |
| `csp` | CSP | 安全なブラウザ設定 | S・A・B・C | ヘッダー取得自体ができなければ未確認に上書き | `evaluateCsp` |
| `frame` | 埋め込み制限 | 安全なブラウザ設定 | S・A・B・C | ヘッダー取得自体ができなければ未確認に上書き | `evaluateFrame` |
| `nosniff` | nosniff | 安全なブラウザ設定 | S・C | ヘッダー取得自体ができなければ未確認に上書き | `evaluateNosniff` |
| `referrer` | Referrer-Policy | 安全なブラウザ設定 | S・A・B・C | ヘッダー取得自体ができなければ未確認に上書き | `evaluateReferrer` |
| `js` | JSライブラリ | ソフトウェア | A・C・未確認・対象外 | JS 0件は対象外、未取得・エラー・版不明は未確認 | `evaluateJsLibraries` |
| `cookie` | Cookie | Cookie | S・B・C・未確認・対象外 | Set-Cookie未取得は未確認、0件は対象外 | `evaluateCookies` |

## B. CLI 簡易診断の参考項目（8件、IDなし）

すべて `evaluate.mts` の `referenceItems` が作り、総合等級には含めない。ID は存在しない。

| 名称 | 未確認時 | 出典の関数 |
|---|---|---|
| 外部スクリプトの読み込み元 | 対象ホスト数の表示（未確認にはならない） | `referenceItems` |
| SRI（外部スクリプト） | 件数表示（未確認にはならない） | `referenceItems` |
| CAA | DNS失敗（null）は「確認できず」と表示 | `referenceItems` |
| Permissions-Policy | ヘッダー取得不可時は未確認と表示 | `referenceItems` |
| X-XSS-Protection（廃止） | ヘッダー取得不可時は未確認と表示 | `referenceItems` |
| Server | ヘッダー取得不可時は未確認と表示 | `referenceItems` |
| DNSSEC | 常時「未確認（この PoC では確認しない）」 | `referenceItems` |
| ブラックリスト | 常時「未確認（外部照会は行わない）」 | `referenceItems` |

## C. Web 受動基盤の項目（9件）

出典は `web-passive.mjs` の `runPassiveAudit` が返す `checks[]` である。`scoreable` の明示がない行は既定で採点対象であり、分野が採点分野なら点数に入る。

| ID | 名称 | 分野 | 採点 | 出しうる状態 | 未確認時 | 出典の関数 |
|---|---|---|---|---|---|---|
| `hsts` | HTTPS の強制（HSTS） | `headers` | 対象 | observed・missing・review | 非2xx時は行が出ず `head-response` が代替する | `evaluateHeaders`（`HEADER_CHECKS`） |
| `csp` | コンテンツ読み込みの制限（CSP） | `headers` | 対象 | observed・missing・review | 非2xx時は行が出ず `head-response` が代替する | `evaluateHeaders`（`HEADER_CHECKS`） |
| `nosniff` | コンテンツ種別の推測を抑止 | `headers` | 対象 | observed・missing・review | 非2xx時は行が出ず `head-response` が代替する | `evaluateHeaders`（`HEADER_CHECKS`） |
| `referrer` | 参照元情報の送信制限 | `headers` | 対象 | observed・missing・review | 非2xx時は行が出ず `head-response` が代替する | `evaluateHeaders`（`HEADER_CHECKS`） |
| `head-response` | 公開ルートの HEAD（または GET）応答 | `headers` | 対象 | unverified のみ | 非2xx時にヘッダー4項目の代替として1行だけ出す | `evaluateHeaders` |
| `cookie-flags` | 公開ルートの Cookie 属性 | `cookies` | 対象外（`scoreable: false`） | observed・review・unverified・not-applicable | 非2xxかつSet-Cookieなしは unverified、2xxで0件は not-applicable | `cookieCheck`（`summarizeCookieAttributes`） |
| `https-redirect` | 公開ルートの HTTP → HTTPS 転送 | `https` | 対象 | observed・review・unverified | HTTP応答なしは unverified の行を出す | `redirectCheck` |
| `tls-certificate` | TLS 証明書の検証・発行元・有効期限 | `tls` | 対象 | observed・review・unverified | 検証済み証明書なしは unverified、検証拒否は review（P1） | `tlsChecks` |
| `tls-negotiated` | 接続で選択された TLS バージョンと暗号スイート | `tls` | 対象 | observed・review・unverified | バージョン未取得は unverified | `tlsChecks` |

## D. Web HTML シグナルの項目（20件）

出典は `web-signals.mjs` の `inspectPublicHtml` とその内部の `markupChecks`・`pageSignalChecks`・`cmsCheck`・`componentCheck`・`serverCheck` である。`delivery-infrastructure` と `web-framework` は `separateInfrastructure` 時（公開HTML詳細）に `server-software` と `cms` を分割した行であり、通常時は出ない。

| ID | 名称 | 分野 | 採点 | 出しうる状態 | 未確認時 | 出典の関数 |
|---|---|---|---|---|---|---|
| `cms` | CMS・サイト構築基盤の公開情報 | `cms` | 対象外（分野） | observed・unverified | HTMLなし・手がかりなしは unverified の行を出す | `cmsCheck` |
| `wp-themes` | WordPress テーマの手がかり | `cms` | 対象外（分野） | observed・unverified・not-applicable | 高確度で他基盤を識別したときは not-applicable | `componentCheck` |
| `wp-plugins` | WordPress プラグインの手がかり | `cms` | 対象外（分野） | observed・unverified・not-applicable | 高確度で他基盤を識別したときは not-applicable | `componentCheck` |
| `js-inventory` | 公開 JavaScript のライブラリ名とバージョンの手がかり | `js` | 対象外（分野） | observed・unverified | HTMLなし・版の矛盾・未解析資産ありは unverified | `markupChecks` |
| `external-scripts` | 外部スクリプトの静的参照 | `external` | 対象外（分野） | observed・unverified | HTMLなし・未解析参照ありは unverified | `markupChecks` |
| `mixed-content` | 暗号化されていないコンテンツの参照 | `mixed` | 対象 | observed・review・unverified | 未解析参照ありは unverified、HTTP参照ありは review | `markupChecks` |
| `inline-event-handlers` | インラインイベントハンドラ属性 | `js` | 対象外（`scoreable: false`） | observed・review | HTMLなしは unverified の行を出す | `pageSignalChecks` |
| `inline-scripts` | インラインスクリプト | `js` | 対象外（`scoreable: false`） | observed・review | HTMLなしは unverified の行を出す | `pageSignalChecks` |
| `target-blank-noopener` | target="_blank" リンクの rel | `other` | 対象外（`scoreable: false`） | observed・review・not-applicable | 対象リンクなしは not-applicable | `pageSignalChecks` |
| `img-alt` | 画像の代替テキスト（alt） | `other` | 対象外（`scoreable: false`） | observed・review・not-applicable | 画像なしは not-applicable | `pageSignalChecks` |
| `img-size` | 画像の表示サイズ指定（width・height） | `other` | 対象外（`scoreable: false`） | observed・review・not-applicable | 画像なしは not-applicable | `pageSignalChecks` |
| `password-autocomplete` | パスワード入力欄の autocomplete | `other` | 対象外（`scoreable: false`） | observed・review・not-applicable | パスワード欄なしは not-applicable | `pageSignalChecks` |
| `meta-description` | meta description の宣言 | `other` | 対象外（`scoreable: false`） | observed・missing | HTMLなしは unverified の行を出す | `pageSignalChecks`（`declaration`） |
| `meta-viewport` | viewport メタタグの宣言 | `other` | 対象外（`scoreable: false`） | observed・missing | HTMLなしは unverified の行を出す | `pageSignalChecks`（`declaration`） |
| `html-lang` | html 要素の lang 属性 | `other` | 対象外（`scoreable: false`） | observed・missing | HTMLなしは unverified の行を出す | `pageSignalChecks`（`declaration`） |
| `document-charset` | 文字コードの宣言 | `other` | 対象外（`scoreable: false`） | observed・missing | HTMLなしは unverified の行を出す | `pageSignalChecks` |
| `server-software` | Web サーバー・配信経路の公開情報 | `server` | 対象外（`scoreable: false`） | observed・unverified | ヘッダー未入力・製品識別なしは unverified | `serverCheck` |
| `delivery-infrastructure` | CDN・プロキシ・ホスティングの手がかり | `server` | 対象外（`scoreable: false`） | observed・unverified | 分割表示時だけ出し、識別なしは unverified | `serverCheck`（`DELIVERY`） |
| `web-framework` | Web フレームワークの手がかり | `cms` | 対象外（`scoreable: false`） | observed・unverified | 分割表示時だけ出し、手がかりなしは unverified | `cmsCheck`（`FRAMEWORK`） |
| `cve-correlation` | 既知の脆弱性との照合 | `cve` | 対象外（分野） | unverified のみ | 常時 unverified。照合行（節J）があればそちらに置換される | `UNVERIFIED_CVE`（定数） |

## E. Web TLS 詳細の項目（10件）

出典は `web-tls-checks.mjs` である。先頭6件は `TLS_DETAIL_IDS` で、`passiveTlsChecks` が受動観測で埋める。残り4件は詳細モード時だけ追加される。すべて採点外である。

| ID | 名称 | 分野 | 採点 | 出しうる状態 | 未確認時 | 出典の関数 |
|---|---|---|---|---|---|---|
| `tls-protocols` | SSL・TLS のバージョン（提供の有無） | `tls` | 対象外（`scoreable: false`） | observed・unverified | TLS 1.2と1.3の両接続が成立したときだけ observed | `passiveTlsChecks` |
| `tls-cipher-suites` | 暗号スイート（非推奨の暗号方式） | `tls` | 対象外（`scoreable: false`） | unverified のみ | 選択されたスイート名は表示するが状態は unverified のまま | `passiveTlsChecks` |
| `tls-cert-chain` | 証明書チェーン（信頼性） | `tls` | 対象外（`scoreable: false`） | observed・unverified | 検証付き接続が成立したときだけ observed | `passiveTlsChecks` |
| `tls-cert-expiry` | 証明書の有効期間（サーバー証明書・中間証明書） | `tls` | 対象外（`scoreable: false`） | observed・review・unverified | 日付が取れなければ unverified、60日未満は review | `passiveTlsChecks` |
| `tls-cert-hostname` | 証明書のホスト名の一致 | `tls` | 対象外（`scoreable: false`） | observed・unverified | DNS SAN一致を確認できたときだけ observed | `passiveTlsChecks` |
| `tls-revocation` | 証明書の失効確認（OCSP・CRL） | `tls` | 対象外（`scoreable: false`） | unverified のみ | 受動経路では常時 unverified（結果は未照会） | `passiveTlsChecks` |
| `tls-cert-signature-algorithm` | サーバー証明書の署名アルゴリズム | `tls` | 対象外（`scoreable: false`） | observed・review・unverified | MD5とSHA-1は review、識別不能は unverified。公開HTML詳細時のみ追加 | `passiveCertificateSignatureCheck` |
| `tls-revocation-leaf-crl` | サーバー証明書の失効リスト照合 | `tls` | 対象外（`scoreable: false`） | observed・review・unverified | 一致する保存CRL証跡がなければ unverified。詳細時のみ追加 | `detailedTlsRevocationChecks`（`crlCheck`） |
| `tls-revocation-intermediate-crl` | 保存CRLが対象とする中間証明書の照合 | `tls` | 対象外（`scoreable: false`） | observed・review・unverified | 一致する保存CRL証跡がなければ unverified。詳細時のみ追加 | `detailedTlsRevocationChecks`（`crlCheck`） |
| `tls-negotiated-cipher-policy` | TLS 1.2・1.3で選ばれた暗号方式の確認 | `tls` | 対象外（`scoreable: false`） | observed・review・unverified | 両接続のスイートが取れなければ unverified。詳細時のみ追加 | `detailedNegotiatedCipherCheck` |

## F. Web 詳細応答ヘッダーの項目（11件）

出典は `web-detailed-response.mjs` の `inspectDetailedPublicResponse`（`POLICIES`）である。詳細モードでのみ追加される。すべて採点外である。ヘッダーが無いことは欠落所見にせず observed（宣言なし）とするため、missing は出ない。

| ID | 名称 | 分野 | 採点 | 出しうる状態 | 未確認時 | 出典の定数 |
|---|---|---|---|---|---|---|
| `frame-options` | フレーム埋め込み制御（X-Frame-Options） | `headers` | 対象外（`scoreable: false`） | observed・unverified | 応答なしは unverified、値が解釈不能なら unverified | `POLICIES` |
| `cross-origin-opener` | 外部ウィンドウとの分離（COOP） | `headers` | 対象外（`scoreable: false`） | observed・unverified | 応答なし・値が解釈不能なら unverified | `POLICIES` |
| `cross-origin-embedder` | 外部リソースの読み込み方針（COEP） | `headers` | 対象外（`scoreable: false`） | observed・unverified | 応答なし・値が解釈不能なら unverified | `POLICIES` |
| `cross-origin-resource` | 他サイトによる応答の読み込み方針（CORP） | `headers` | 対象外（`scoreable: false`） | observed・unverified | 応答なし・値が解釈不能なら unverified | `POLICIES` |
| `permissions-policy` | カメラ等の機能利用制限（Permissions-Policy） | `headers` | 対象外（`scoreable: false`） | observed・unverified | 応答なし・宣言が解釈不能なら unverified | `POLICIES` |
| `origin-agent-cluster` | オリジン単位の処理分離要求 | `headers` | 対象外（`scoreable: false`） | observed・unverified | 応答なし・値が解釈不能なら unverified | `POLICIES` |
| `declared-cors` | 外部サイトへの読み取り許可（CORS） | `headers` | 対象外（`scoreable: false`） | observed・unverified・review | ワイルドカード `*` のときだけ候補所見として review を上書きする | `POLICIES`（`wildcardCorsFinding`） |
| `public-response-cache` | ルート応答のキャッシュ制御 | `headers` | 対象外（`scoreable: false`） | observed・unverified | 応答なし・指示名が解釈不能なら unverified | `POLICIES` |
| `public-response-media-type` | ルート応答のメディア型 | `headers` | 対象外（`scoreable: false`） | observed・unverified | 応答なし・値が解釈不能なら unverified | `POLICIES` |
| `csp-report-only` | コンテンツ制限の報告専用モード | `headers` | 対象外（`scoreable: false`） | observed・unverified | 応答なしは unverified | `POLICIES` |
| `dns-prefetch-control` | リンクの DNS 先読み制御 | `headers` | 対象外（`scoreable: false`） | observed・unverified | 応答なし・値が解釈不能なら unverified | `POLICIES` |

## G. Web メール認証と公開 DNS の項目（7件）

出典は `web-mail.mjs` の `inspectMailDns` と `web-dns.mjs` の `inspectPublicDns` である。DKIM はセレクタが設定されれば `dkim-<n>`（n は1始まりの連番、`dkim-1`・`dkim-2` など）として複数行出る。複数セレクタのうち採点に含むのは1行だけである（`dkimScoreIndex`）。

| ID | 名称 | 分野 | 採点 | 出しうる状態 | 未確認時 | 出典の関数 |
|---|---|---|---|---|---|---|
| `spf` | SPF（送信元の認証） | `mail` | 対象 | observed・missing・review・unverified | DNS失敗は unverified、レコードなしは missing | `inspectMailDns`（`reportSpf`） |
| `dmarc` | DMARC（なりすまし対策） | `mail` | 対象 | observed・missing・review・unverified | DNS失敗は unverified、レコードなしは missing | `inspectMailDns`（`reportDmarc`） |
| `dkim` | DKIM（公開鍵） | `mail` | 対象外（`scoreable: false`） | unverified のみ | セレクタ未登録時は照会せず unverified（設定なしとは扱わない） | `inspectMailDns`（`dkimRow`） |
| `dkim-<n>` | DKIM（公開鍵）— セレクタ名 | `mail` | 条件付き（1行だけ対象） | observed・review・unverified | DNS失敗は unverified、鍵なしは review | `inspectMailDns`（`reportDkim`） |
| `dns-mx` | MX（メール配送先） | `dns` | 対象外（`scoreable: false`） | observed・review・unverified | 照会失敗は unverified、MX 0件は observed | `inspectPublicDns`（`mxResult`） |
| `dns-caa` | CAA（証明書発行の認可） | `dns` | 対象外（`scoreable: false`） | observed・missing・review・unverified | 照会失敗は unverified、CAAなしは missing（P3） | `inspectPublicDns`（`caaResult`） |
| `dns-dnssec` | DNSSEC（DNS 応答の署名） | `dns` | 対象外（`scoreable: false`） | observed・review・unverified | 検証器なしは照会せず unverified、検証失敗は unverified | `inspectPublicDns`（`dnssecResult`・`DNSSEC_RESULTS`） |

## H. Web 資源読み込み（静的・動的）の項目（5件）

出典は `web-dynamic.mjs` の `inspectResourceLoading` である。すべて採点外である。動的2件はブラウザー実行結果がなければ理由付きで unverified の行を出す。

| ID | 名称 | 分野 | 採点 | 出しうる状態 | 未確認時 | 出典の関数 |
|---|---|---|---|---|---|---|
| `sri-coverage` | 外部スクリプト・スタイルシートの改ざん検知（SRI） | `external` | 対象外（`scoreable: false`） | observed・review・unverified・not-applicable | 未解析参照ありは unverified、対象資産なしは not-applicable | `sriCheck` |
| `external-domains` | 外部ドメインからの読み込み（静的な参照） | `external` | 対象外（`scoreable: false`） | observed・unverified | 未解析参照ありは unverified | `externalDomainsCheck` |
| `mixed-content-extra` | フォーム・埋め込み・先読み・CSS の HTTP 参照と種類別の内訳 | `mixed` | 対象外（`scoreable: false`） | observed・review・unverified・not-applicable | HTTPS以外は not-applicable、未解析ありは unverified | `mixedExtraCheck` |
| `dynamic-loads` | スクリプトが実行時に決める読み込み先 | `external` | 対象外（`scoreable: false`） | observed・review・unverified | 動的解析なし・失敗・対象不一致は理由付き unverified。HTTP要求ありは review | `inspectResourceLoading`（動的部） |
| `dynamic-cookies` | スクリプトが設定する Cookie の属性 | `cookies` | 対象外（`scoreable: false`） | observed・review・unverified・not-applicable | 動的解析なしは unverified、観測Cookie 0件は not-applicable。判定規則は `cookie-flags` と共有 | `inspectResourceLoading`（動的部） |

## I. Web クロール項目（3件）

出典は `web-crawl.mjs` の `crawlChecksOf` である。すべて採点外である。クロール自体が失敗しても3件とも unconfirmed の行を出す（分母を縮めない）。

| ID | 名称 | 分野 | 採点 | 出しうる状態 | 未確認時 | 出典の関数 |
|---|---|---|---|---|---|---|
| `robots-txt` | robots.txt の公開 | `other` | 対象外（`scoreable: false`） | observed・not-applicable・unconfirmed | 404は not-applicable（任意ファイル）、取得失敗は unconfirmed | `crawlChecksOf` |
| `sitemap-xml` | sitemap.xml の公開 | `other` | 対象外（`scoreable: false`） | observed・not-applicable・unconfirmed | 404は not-applicable（任意ファイル）、取得失敗は unconfirmed | `crawlChecksOf` |
| `subpage-headers` | 下層ページのセキュリティヘッダー | `other` | 対象外（`scoreable: false`） | observed・missing・unconfirmed | 下層ページ0件は unconfirmed、不足ページありは missing | `crawlChecksOf` |

## J. Web 照合系の項目（7件）

出典は `web-advisories.mjs`・`web-product-advisories.mjs`・`web-eol.mjs`・`web-reputation.mjs` である。すべて採点外である。

| ID | 名称 | 分野 | 採点 | 出しうる状態 | 未確認時 | 出典の関数 |
|---|---|---|---|---|---|---|
| `cve-correlation` | 既知の CVE 照合 | `cve` | 対象外（`scoreable: false`） | review・unverified | データなし・候補なしは unverified（節Dの未照合行を置換する） | `inspectAdvisoryChecks` |
| `kev-correlation` | CISA KEV 収載状況 | `kev` | 対象外（`scoreable: false`） | review・unconfirmed | カタログなし・鮮度不足・候補なしは unconfirmed（未照合） | `inspectAdvisoryChecks` |
| `product-cve-correlation` | CMS・プラグイン・Web サーバーの CVE 照合 | `cve` | 対象外（`scoreable: false`） | review・unverified | 製品情報なし・鮮度不足は unverified | `inspectProductAdvisories` |
| `eol` | JavaScript のサポート終了 | `eol` | 対象外（`scoreable: false`） | observed・review・unverified | データなし・一部照合は unverified、終了ありは review | `inspectLifecycle` |
| `blacklist-carpathian` | 接続IPの照合（Carpathian の観測リスト） | `blacklist` | 対象外（`scoreable: false`） | observed・review・unverified | スナップショットなし・鮮度不足は unverified | `inspectCarpathianSnapshot` |
| `blacklist` | ブラックリスト照合（PSBL） | `blacklist` | 対象外（`scoreable: false`） | observed・review・unverified | スナップショットなし・鮮度不足は unverified | `inspectLocalPsbl` |
| `blacklist-feodo` | 接続先IPの掲載照合（Feodo Tracker） | `blacklist` | 対象外（`scoreable: false`） | observed・review・unverified | スナップショットなし・鮮度不足・0件は unverified | `inspectFeodoSnapshot` |

## K. Web 資産本体の項目（6件）

出典は `web-asset-checks.mjs` の `buildWebAssetChecks`（詳細モードの資産取得経路）である。すべて採点外であり候補所見である。`asset-secret-masking`・`asset-source-map-candidates`・`asset-directory-listing-candidates` は候補があるときだけ行が出て、無いときは行自体が出ない（null を除く）。

| ID | 名称 | 分野 | 採点 | 出しうる状態 | 未確認時 | 出典の関数 |
|---|---|---|---|---|---|---|
| `js-library-versions` | JavaScript ライブラリの明示版候補 | `js` | 対象外（`scoreable: false`） | observed・unverified・not-applicable | 資産本体なしは unverified、CSSのみ解析時は not-applicable | `libraryCheck` |
| `asset-external-references` | 資産本体内の外部参照の棚卸し | `external` | 対象外（`scoreable: false`） | observed・unverified | 解析可能な資産なしは unverified | `externalCheck` |
| `js-dangerous-api-candidates` | 危険な旧式 API の出現候補 | `js` | 対象外（`scoreable: false`） | observed・review・unverified・not-applicable | 候補0件は observed、資産なしは unverified、CSSのみは not-applicable | `dangerousApiCheck` |
| `asset-secret-masking` | 機密らしき文字列のマスク実施 | `other` | 対象外（`scoreable: false`） | review のみ | マスク0件かつ候補0件なら行を出さない | `maskingCheck` |
| `asset-source-map-candidates` | ソースマップ参照コメントの候補 | `other` | 対象外（`scoreable: false`） | review のみ | 候補0件なら行を出さない | `sourceMapCheck` |
| `asset-directory-listing-candidates` | ディレクトリ一覧表示の候補 | `other` | 対象外（`scoreable: false`） | review のみ | 候補0件なら行を出さない（単一の語句では候補にしない） | `directoryListingCheck` |

## L. Web ガード・合成行（4件）

出典は `web-audit.mjs` である。失敗や限定範囲を明示するための行であり、通常経路の判定項目ではない。

| ID | 名称 | 分野 | 採点 | 出しうる状態 | 未確認時 | 出典の関数 |
|---|---|---|---|---|---|---|
| `offline-isolated-browser` | 隔離ブラウザーでのページ実行 | `external` | 対象外（`scoreable: false`） | observed・unverified | 隔離再生の観測なしは unverified | `isolatedReplayCheck` |
| `public-dns-unavailable` | 公開DNS情報 | `dns` | 対象外（`scoreable: false`） | unverified のみ | DNS照会処理の失敗時の代替行（成功時は `dns-mx` 等に展開されうる） | `createWebAudit`（`readDns`・`expandUnavailableModeChecks`） |
| `limited-scope` | 公開設定の簡易チェック | `dns` | 対象外（`scoreable: false`） | observed のみ | 公開限定かつモード未指定時の範囲宣言行 | `createWebAudit` |
| `mail-dns-unavailable` | メール認証の公開DNS | `mail` | 対象外（`scoreable: false`） | unverified のみ | メールDNS照会の失敗時の代替行（成功時は `spf` 等に展開されうる） | `createWebAudit`（`expandUnavailableModeChecks`） |

## M. Web-Check ブリッジの項目（13件）

出典は `web-check-adapter.mjs` の `adaptWebCheckFinding` と `unconfirmedWebCheckChecks` である。ID は `web-check-<handler>` の形で、ハンドラごとに1行を作る。すべて採点外である。詳細モードでのみ有効であり、段階が失敗・未設定・結果欠落の場合は全ハンドラ分を unconfirmed の行として合成する（分母を縮めない）。

| ID | 名称 | 分野 | 採点 | 出しうる状態 | 未確認時 | 出典の定数 |
|---|---|---|---|---|---|---|
| `web-check-dns` | Web-Check: DNS レコード | `dns` | 対象外（`scoreable: false`） | observed・unconfirmed | 結果なし・失敗時は unconfirmed の行を出す | `WEB_CHECK_HANDLER_TITLES` |
| `web-check-caa-records` | Web-Check: CAA レコード | `dns` | 対象外（`scoreable: false`） | observed・unconfirmed | 結果なし・失敗時は unconfirmed の行を出す | `WEB_CHECK_HANDLER_TITLES` |
| `web-check-mail-config` | Web-Check: メール設定（SPF・DMARC） | `mail` | 対象外（`scoreable: false`） | observed・unconfirmed | 結果なし・失敗時は unconfirmed の行を出す | `WEB_CHECK_HANDLER_TITLES` |
| `web-check-hsts` | Web-Check: HSTS | `headers` | 対象外（`scoreable: false`） | observed・unconfirmed | 結果なし・失敗時は unconfirmed の行を出す | `WEB_CHECK_HANDLER_TITLES` |
| `web-check-headers` | Web-Check: 応答ヘッダー | `headers` | 対象外（`scoreable: false`） | observed・unconfirmed | 結果なし・失敗時は unconfirmed の行を出す | `WEB_CHECK_HANDLER_TITLES` |
| `web-check-http-security` | Web-Check: HTTP セキュリティヘッダー | `headers` | 対象外（`scoreable: false`） | observed・unconfirmed | 結果なし・失敗時は unconfirmed の行を出す | `WEB_CHECK_HANDLER_TITLES` |
| `web-check-redirects` | Web-Check: リダイレクト | `https` | 対象外（`scoreable: false`） | observed・unconfirmed | 結果なし・失敗時は unconfirmed の行を出す | `WEB_CHECK_HANDLER_TITLES` |
| `web-check-mixed-content` | Web-Check: 混在コンテンツ | `mixed` | 対象外（`scoreable: false`） | observed・unconfirmed | 結果なし・失敗時は unconfirmed の行を出す | `WEB_CHECK_HANDLER_TITLES` |
| `web-check-ssl` | Web-Check: TLS 証明書 | `tls` | 対象外（`scoreable: false`） | observed・unconfirmed | 結果なし・失敗時は unconfirmed の行を出す | `WEB_CHECK_HANDLER_TITLES` |
| `web-check-robots-txt` | Web-Check: robots.txt | `other` | 対象外（`scoreable: false`） | observed・unconfirmed | 結果なし・失敗時は unconfirmed の行を出す | `WEB_CHECK_HANDLER_TITLES` |
| `web-check-security-txt` | Web-Check: security.txt | `other` | 対象外（`scoreable: false`） | observed・unconfirmed | 結果なし・失敗時は unconfirmed の行を出す | `WEB_CHECK_HANDLER_TITLES` |
| `web-check-sitemap` | Web-Check: サイトマップ | `other` | 対象外（`scoreable: false`） | observed・unconfirmed | 結果なし・失敗時は unconfirmed の行を出す | `WEB_CHECK_HANDLER_TITLES` |
| `web-check-breaches-local-filter` | Web-Check: 漏えい歴（ドメイン絞り込み） | `other` | 対象外（`scoreable: false`） | observed・unconfirmed | 結果なし・失敗時は unconfirmed の行を出す | `WEB_CHECK_HANDLER_TITLES` |

## N. Web 採点分野（16件）

出典は `web-score.mjs` の `GROUPS` と `summarizeCategory` である。総合等級は分野等級の最低値ではなく、完了した採点分野の項目平均を `WEB_SCORE_METHOD` の閾値で等級化したものである。必須分野が1つでも未完了なら総合は判定不能であり、任意の採点分野が未完了ならその分野を除いて上限 A とする。

| 分野ID | 名称 | 採点対象 | 必須 | 最低項目数 | 出典 |
|---|---|---|---|---|---|
| `tls` | SSL・TLS | 対象 | 必須 | 1 | `GROUPS` |
| `https` | HTTPS・リダイレクト | 対象 | 必須 | 1 | `GROUPS` |
| `headers` | HTTPヘッダー | 対象 | 必須 | 4（`hsts`・`csp`・`nosniff`・`referrer`） | `GROUPS`（`HEADER_IDS`） |
| `mail` | メール認証 | 対象 | 任意 | 1 | `GROUPS` |
| `mixed` | 混在コンテンツ | 対象 | 任意 | 1 | `GROUPS` |
| `cms` | CMS・WordPress | 対象外 | - | - | `GROUPS` |
| `js` | JavaScript | 対象外 | - | - | `GROUPS` |
| `cve` | 既知の脆弱性 | 対象外 | - | - | `GROUPS` |
| `dns` | 公開 DNS | 対象外 | - | - | `GROUPS` |
| `cookies` | Cookie 設定 | 対象外 | - | - | `GROUPS` |
| `server` | Web サーバー・配信経路 | 対象外 | - | - | `GROUPS` |
| `external` | 外部スクリプト | 対象外 | - | - | `GROUPS` |
| `kev` | CISA KEV 照合 | 対象外 | - | - | `GROUPS` |
| `eol` | サポート終了 | 対象外 | - | - | `GROUPS` |
| `blacklist` | ブラックリスト | 対象外 | - | - | `GROUPS` |
| `other` | その他（分類なし） | 対象外 | - | - | `GROUPS` |

- 分野が未指定の行は `CATEGORY_BY_ID` で既知IDから補完する。未知IDで分野も無い行は `other` に落ち、採点されない。
- 簡易表示（simple）は全項目の表示投影であり、内部の全項目を消すものではない。伏せた項目は未実施として分母に残る（`web-mode-policy.mjs` の `selectModeChecks`、`web-mode-projection.mjs` の `projectForMode`）。

## O. 本表に含めない ID 群

以下はコード中に現れるが診断項目（`checks[]` の行）ではないため、本表の項目数には数えない。

| 群 | 例 | 理由 |
|---|---|---|
| 製品指紋のID | `wordpress`・`nginx`・`php` など | `web-cms-detect.mjs` の検出候補であり、1行の所見ではない |
| 報告書の節ID | `rpt-confirmed` ほか | `web-report.mjs` の表示節であり検査ではない |
| TLSプロトコル目録 | `SSLv2`・`TLS1_2` など | `web-tls.mjs` の比較目録であり項目ではない |
| 営業向け見本の所見 | `sales.mjs` の `spf` ほか | 見本報告書の本文生成であり、エンジンの判定項目ではない |
| Lab ツールの所見 | `normalize/*` の各ツール出力 | CLI detail（検証環境）の外部ツール結果であり、評価エンジンの項目ではない |

## P. 生成スクリプト化の可否

- ID・名称・分野・`scoreable` はチェックオブジェクト字面からの静的抽出で機械的に得られる。本表の抽出もこの方法（字面の走査）で行い、出典の関数名は字面を囲む関数から付けた。
- 「出しうる状態」と「未確認時の扱い」は分岐条件（応答の有無、解析可否、鮮度など）を読む必要があり、字面走査だけでは過不足が出る。生成スクリプト化する場合は、ID一覧の自動照合（コードにあって表に無い項目の検出）までを自動化し、状態列は手作業で維持する形が現実的である。
- 本表は手作業抽出の成果物であり、生成物ではない。コードと表の乖離検出は上記の照合を別に行うこと。

### 自動照合スクリプト

- `poc/tools/check-diagnostic-catalog.mjs` が ID 集合の照合を行う。リポジトリのルートから `node poc/tools/check-diagnostic-catalog.mjs` で実行する。読み取り専用の静的走査であり、対象モジュールは読み込まない。実行場所によらず、スクリプトの位置からリポジトリのルートを決める。
- 抽出は本書の「抽出方法と件数」の節に追随する。CLI は `evaluate.mjs` の `evaluateSite` の `item({ id })` と `referenceItems` の件数、Web は `createWebAudit` の生産者ファイル（スクリプトの `WEB_PRODUCER_FILES` が正本）のチェックオブジェクト字面、分野は `web-score.mjs` の `GROUPS` である。動的な ID は字面だけでは得られないため、`TLS_DETAIL_IDS` の一覧、`POLICIES` の各行の先頭要素、`WEB_CHECK_HANDLER_TITLES` の鍵から作る `web-check-<handler>`、`dkim-<n>` の形、`expandUnavailableModeChecks` の置換行を個別に補う。
- 終了コードは `0` が説明されていない差異なし、`1` が説明されていない差異あり、`2` が抽出の失敗（ファイルや節が無い）である。状態列と名称列の正しさはこのスクリプトの対象外であり、引き続き手作業で維持する（上記のとおり字面走査だけでは過不足が出るため）。
- 追加時点の現行ツリーでの実行結果は次のとおりである。CLI 評価項目はコード側と表の双方で相異なる ID が 13 種、参考項目は双方で 8 件、Web 採点分野は双方で 16 件であり、差異は無い。Web 項目は表が 95 行（相異なる ID は 94 種）であるのに対し、コード側の相異なる ID は 103 種であり、9 件の既知の差異がある（2026-12-14 再確認）。

既知の差異（コード側にあり表に無い ID）:

- `dns-a`、`dns-aaaa`、`dns-cname`、`dns-ns`: `poc/src/web-dns.mjs` の `inspectPublicDns` が返す行であり、`poc/src/web-audit.mjs` の `expandUnavailableModeChecks` の DNS 置換行にも現れる。第 G 節は `dns-mx`・`dns-caa`・`dns-dnssec` だけを数えるため、これら 4 件は表に無い。
- `frame`: `poc/src/web-audit.mjs` の `expandUnavailableModeChecks` が `head-response` の置換として作る行である。第 C 節に Web の `frame` は無く、第 A 節の CLI の `frame` とは別エンジンの項目である。
- `asset-fetch-coverage`: `poc/src/web-asset-checks.mts` の `ASSET_FETCH_COVERAGE_CHECK_ID` が作る資産取得カバレッジの集計行である（2026-12-14 追加確認）。
- `debug-error-disclosure`: `poc/src/web-signals.mts` が返す静的解析の候補行（分野 server、採点外、候補のみ）である（2026-12-14 追加確認）。
- `inline-script-secrets`: `poc/src/web-signals.mts` が返す静的解析の候補行（分野 js、採点外）である（2026-12-14 追加確認）。
- `tls-revocation-leaf-ocsp-staple`: `poc/src/web-tls-checks.mts` が返す OCSP ステープル検証行（分野 tls、採点外）である（2026-12-14 追加確認）。

- スクリプトはこの 9 件だけを `KNOWN_WEB_CODE_ONLY` の既知の差異として扱い（理由を併記する）、それ以外の差異があれば非ゼロで終わる。表に行を追加してコード側と一致させた場合は、この一覧から外すこと。一覧に残したまま一致した場合は、未使用の許容として報告されるが終了コードは変わらない。
