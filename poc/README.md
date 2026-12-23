# securi/poc — [自社ドメイン] 診断ツール（PoC）

> **【履歴を含む運用文書】** 等級・採点の現行方針は v3（[DIAGNOSTIC-RULES](../docs/specifications/DIAGNOSTIC-RULES.md)、`poc/src/web-score.mts` の `WEB_SCORE_METHOD`）を正とする。本文中の旧版評価・旧数値スコア付きの実測は時点記録であり、現行等級ではない。外部サービスへの送信記録の承認区分は [APPROVAL-REGISTRY](../docs/operations/APPROVAL-REGISTRY.md) を参照する。

## 本番公開版

インフラ値（イメージ名・サービス名・ポート・ダイジェスト）の正本は [INFRASTRUCTURE](../docs/operations/INFRASTRUCTURE.md) です。本節の URL は正本を写した参照で、数値の正本ではありません。

現行の正規URLは https://securi.aigent-works.com/ です。入口は Caddy です。一般利用者向けに会員登録・ログインを求めない方針が2026-12-14に正式承認されています（詳細は [APPROVAL-REGISTRY](../docs/operations/APPROVAL-REGISTRY.md) を参照。反映状況はコード・配置の実物で確認してください）。トップの許可対象は登録済みホスト（[自社ドメイン] など）が基本ですが、公開設定チェック（`PORTFOLIO_AUDIT_PUBLIC_LOOKUP=1`）を有効にした環境では、登録されていない公開ドメインも対象にできます（下表および「さくらのVPS公開版の運用」を参照）。入力フォーム、結果画面、HTML・PDF に対応します。旧 Cloud Run 版は履歴であり、現行の公開先ではありません。

公開設定チェックを有効にした環境では、登録されていない公開ドメインにも HTTPS の証明書・ヘッダーと公開DNSの簡易チェックを実行できます。通常診断は登録済みホスト、または DNS TXT を使って所有権を確認したホストで利用できます。入力URLは同じホストのHTTPSルートに正規化します。設定方法は [Cloud Run の配置手順](deploy/cloud-run/README.md) を参照してください。


## Web 簡易診断 r2（本番配信）

ローカルの共通ビルドは `bin/stage-engine.mjs` と `deploy/cloud-run/Dockerfile.engine` を使用します。Web と CLI の同一イメージ、実測・直列実行の結果は [共通イメージ検証](research/COMMON-ENGINE-VERIFICATION.md) を参照してください。

ローカルでは `node bin/diagnose-shared.mjs <新しい出力ディレクトリ>` で、Cloud Run の Web 管理画面と同じ診断エンジンと環境変数設定を使用できます。保存済み TLS 詳細と隔離 Chromium の参考所見を別に検証する場合は `bin/diagnose-offline.mjs` を使用します。[共通化の計測結果](research/R4-SHARED-ENGINE-VERIFICATION.md)

自社サイト `[自社ドメイン]` をローカルの入力フォームから2回診断し、いずれも HTTPS 200、A・90点を得ました。【r2時点（2026-12-13）の実測であり、現行の等級ではない】実測・画面・HTML・PDF・未確認事項は [r2 実サイト検証](research/R2-LIVE-VERIFICATION.md) を参照してください。

トップ `/` に登録済み URL の入力欄を表示します。`/results/:id` に進捗、総合所見、設定別結果、改善方法、HTML・PDF の取得リンクを表示します。登録対象の通常診断は公開 HTTPS ルートの GET、HTTP 転送確認の HEAD、公開 DNS を使います。取得できなかった版、外部資料未設定の照合、TLS 詳細は未確認とします。[Cloud Run 設定](deploy/cloud-run/README.md)

Web診断のHTTP経路は次のとおりです（コードの正本は `src/web-audit-routes.mjs` と `bin/portfolio.mjs`）。JSON APIはなく、診断の受付はフォームPOSTだけです。

| 経路 | 方法 | 認証・条件 |
|---|---|---|
| `/healthz` | GET、HEAD | 認証不要。正確なパスのみ。本文は `ok`。他の方法は405 |
| `/` | GET、HEAD | ログイン不要（一般公開方針）。診断フォーム |
| `/assets/audit-progress.js` | GET、HEAD | ログイン不要（一般公開方針）。進捗ポーリングのスクリプト |
| `/diagnosis` | POST | ログイン不要（一般公開方針）。`Origin` が自オリジンと完全一致すること（不一致は403）。`application/x-www-form-urlencoded` で `url` 必須、`mode` は `simple`、`detailed`、`public`、`verified`、`challenge` のいずれか（`verified` と `challenge` は公開設定チェック有効時だけ）、フォームの同意チェック（`consent=1`）付き。成功時は303で `/results/:id` へ転送し、`challenge` はジョブを作らず確認コードを表示します |
| `/results/:id` | GET、HEAD | ログイン不要（一般公開方針）。診断を実行した利用者のみ。他人の結果と期限切れ（30分保持）は404 |
| `/results/:id/status` | GET、HEAD | ログイン不要（一般公開方針）。診断した利用者のみ。JSON（`state`、`step`、`message`）を返します |
| `/results/:id/report.html`、`report.pdf` | GET、HEAD | ログイン不要（一般公開方針）。診断した利用者のみ。生成前は404 |
| `/results/:id/run` | POST | ログイン不要（一般公開方針）。`Origin` 一致必須（不一致は403）。待機中の診断を開始し、303で結果画面へ戻ります。JavaScript無し環境の開始ボタンも同じ経路です |

診断は同時に1件だけで、次の受付は10秒あけて直列です。保存枠は20件で、空くまでの時間は `Retry-After` 付きの429で返します。結果はプロセス内に30分保持します（再起動で消えます）。

診断設定が無い閲覧専用の配信では `/`、`report.html`、`report.pdf` が静的な見本ファイルを返します（GET、HEADのみ。他の方法は405）。診断の経路は診断設定のある配信でのみ有効で、閲覧専用の Cloudflare Access と IAP では診断を開始できません。一般利用者向けのログイン要否は [APPROVAL-REGISTRY](../docs/operations/APPROVAL-REGISTRY.md) の方針に従います。同意台帳（`PORTFOLIO_CONSENT=1`）を有効にした場合、チェックだけでは簡易診断までで、詳細診断には DNS TXTによる所有権確認の記録が必要です。

（履歴）通常の本番配信は `portfolio-r3-b0a50f` の100%でした。現行はさくらVPS（https://securi.aigent-works.com/）です。LPから診断を始められます。LP には診断例、分野別レーダー、対象範囲、利用条件、データの取り扱い、上下の診断フォームがあります。以下の M1 配信構成は従来案です。

Cloud Run の r3 実測では DNSSEC の A 応答、TLS 1.2・1.3、登録済み DKIM 公開鍵、Carpathian の観測リストを照合しました。判定済み28/39、未確認10、対象外1、カバー率71.8%、A・91点です。【r3 Cloud Run時点の実測であり、現行の等級ではない】[実測とリリース状況](research/R2-LIVE-VERIFICATION.md)

## 限定閲覧ポートフォリオ

Cloudflare Tunnel＋Access と M1 Mac を採用する。閲覧サービスは架空データの HTML・PDF を配信する。診断処理と生の結果は運営側のローカル環境で管理する。一般公開の方針は [APPROVAL-REGISTRY](../docs/operations/APPROVAL-REGISTRY.md) を参照する。

Node.js 22 以上で `node bin/build-portfolio-demo.mjs <未作成の出力ディレクトリ>` を実行すると見本を生成する。既定では製品の `src/web-report.mjs` の `renderAuditHtml`・`renderAuditPdf` で HTML と PDF を生成する（Chrome で印刷しない）。HTML のみは `--html-only`（従来の見本 HTML）。閲覧サービスの設定と検証は [M1 配置手順](deploy/README.md) を参照。Cloudflare の設定変更と外部公開は別途承認後に実施する。

以下の診断機能・検証記録は従来のローカル PoC の履歴。閲覧用には Nikto と Wapiti 経由の Nikto データ、条件未確認の素材、生の診断結果を含めない。

最終更新: 2026-12-12（完成・品質検証、コードレビュー後の修正を反映）

この文書は使い方と現在の仕様を示します。設計の判断理由は [DESIGN.md](DESIGN.md)、承認の状態は [docs/operations/APPROVAL-REGISTRY.md](../docs/operations/APPROVAL-REGISTRY.md) を参照してください（RESUME.md は履歴文書として削除済みで、現行の正本ではありません）。securi/ は親リポジトリで git 除外済みです。

## 1. 目的と範囲

無料・ローカル実行で、次の 4 モードの診断を行い、同じ形式（findings.json）で結果を残します。

| モード | 対象 | 内容 | 位置づけ |
|---|---|---|---|
| simple | 自社（[自社ドメイン]） | HTTP ヘッダ、TLS 証明書、HTTPS への転送、混在コンテンツ、DNS の公開レコード（SPF・DMARC・CAA）、同一オリジンの JS（Retire.js）、既存の HTTP Observatory 結果の参照 | 営業・初期調査。読み取りのみ |
| tls | 自社（[自社ドメイン]） | testssl.sh による TLS の詳細診断 | 1 回のみ実行する |
| detail | 検証環境（http://127.0.0.1:3000/、Juice Shop） | Nuclei、Wapiti、ZAP（Nikto はオプトイン）による能動的診断 | 本番には実行しない |
| internal | このリポジトリ（依存関係） | Trivy（脆弱性のみ。secret 検査は無効） | 内部診断 |

- 無料で、ローカルで動かす。有料サービスは使わない。Docker は使わない。
- 外部へ送るのは、データ源の取得（Nuclei テンプレート、Trivy DB、Retire.js のリポジトリ、CISA KEV の公開 JSON）だけ。対象の情報は送らない（取得の通信は egress.json に記録される）。
- コードレビューのため、securi/poc のコードを Codex と Muse のサービスへ送った（対象のデータは送っていない）。【2026-12-12 のコードレビュー実施時の記録であり、恒常的な外部送信の承認ではない。承認区分は [APPROVAL-REGISTRY](../docs/operations/APPROVAL-REGISTRY.md) を参照する】

## 2. 実行範囲（コードで強制する方針）

| 対象 | 許可する処理 | 拒否する処理 |
|---|---|---|
| http://127.0.0.1:3000/（Juice Shop） | detail（Nuclei、Wapiti、ZAP。Nikto はオプトイン） | 他のポート、localhost（名前）、他のホスト |
| [自社ドメイン]、[自社ドメイン] | simple（読み取り）、tls（1 回） | detail（能動的ツール）。別途承認が必要。自社の既定以外のポート |
| その他のドメイン | なし（CLI診断では拒否） | すべて拒否。別途承認が必要。Webの公開設定チェック（`PORTFOLIO_AUDIT_PUBLIC_LOOKUP=1`）を有効にした環境では公開ドメインも対象にできる（「本番公開版」および「さくらのVPS公開版の運用」を参照） |

- 1 回の実行で対象は 1 つ。リストや一括の入力は受け付けない。
- 認証情報（ユーザー名・パスワード）を含む URL は、ホストが正しくても拒否する。
- detail の実行前に、次を確かめる：待ち受けが 127.0.0.1 と [::1] だけであること（lsof の NAME 列の完全一致）、Juice Shop の版の応答（GET /rest/admin/application-version）が 20.5.0 であること。どれかを満たさなければ拒否する。
- 管理画面・非公開ファイルの探索は行わない。Wapiti の backup・buster・file・nikto、Nuclei の exposure・panel は無効にする。
- 能動的診断は、検証環境以外には実行しない。自社の本番（[自社ドメイン]）への能動的診断は、人の別途承認を待つ。
- 対象へのアクセスと重い処理は、ロック（out/.target-lock）を取って直列に行う。ロックの持ち主が無くなっていれば（異常終了の残り）、解放して取り直す。持ち主が分からないロックは消さない。待ち時間は 2 時間が上限。

## 3. 検証環境（Juice Shop）の起動

Juice Shop（git clone、MIT）を 127.0.0.1 だけで待ち受けさせます。

```sh
cd securi/tools/juice-shop
node --import ../lab/loopback-only.mjs build/app
```

- `securi/tools/lab/loopback-only.mjs`（正本は `loopback-only.mts`）は、listen で host を省略したサーバーを 127.0.0.1 に限定する。OSS 本体は変更しない。
- 前提：sqlite3 のネイティブモジュールを、この環境の Node で再ビルドする（`npm rebuild sqlite3`）。Node を変えたら、同じ再ビルドが必要。実行時の Node は v26.9.0（2026-12-12 に確認）。
- 確認：`lsof -nP -iTCP:3000 -sTCP:LISTEN` の結果が 127.0.0.1:3000 だけであること。版は `curl http://127.0.0.1:3000/rest/admin/application-version` で 20.5.0。
- 検証が終わったら停止する（待ち受けが無くなったことを確かめる）。

## 4. 導入ツール（確認日 2026-12-12）

| ツール | 版 | ライセンス（確認元） | 導入方法 | 使うモード |
|---|---|---|---|---|
| Retire.js | 6.1.2 | Apache-2.0（LICENSE.md） | securi/tools/retire（npm） | simple |
| HTTP Observatory | Dockerfile.local の固定版（httpobs 0.9.3） | MPL-2.0（LICENSE） | securi/tools/httpobs-venv（Docker は使わない） | simple（既存結果の参照） |
| OWASP ZAP | 2.17.1 | Apache-2.0（GitHub API） | cask（/Applications/ZAP.app） | detail |
| Nuclei | 3.11.1 | MIT（GitHub API、brew） | brew（arm64 の bottle） | detail |
| Nuclei テンプレート | commit b26700f（14,729 件の YAML） | MIT（GitHub API） | git clone（securi/tools/nuclei-templates、--depth 1） | detail |
| Wapiti | 3.2.3（依存：greenlet 3.5.6） | GPL-2.0（GitHub API） | securi/tools/wapiti-venv（pip） | detail |
| Nikto | 2.6.1 | コードは GPL-3.0（COPYING）。データベースファイルは GPL の対象外で、Nikto の公式パッケージの一部としてのみ配布でき、Nikto 専用。商用利用の方針は cirt.net（未確認。人が確認する） | git clone（securi/tools/nikto）。既定では不使用（`--tools nikto` でオプトイン） | detail（オプトイン） |
| testssl.sh | 3.3dev | GPL-2.0（GitHub API） | git clone（securi/tools/testssl.sh） | tls |
| Trivy | 0.77.0 | Apache-2.0（brew） | brew（arm64 の bottle） | internal |
| OWASP Juice Shop | 20.5.0 | MIT（GitHub API） | git clone（securi/tools/juice-shop）。sqlite3 を再ビルド | 検証対象 |

- 採用しない：Web-Check（対象の情報を第三者の API に送るモジュールが多く、重複も大きい）。OSV-Scanner（Trivy と重複。online モードは依存情報を外部へ送る）。
- データ源：Nuclei テンプレート（MIT）、Trivy DB（Apache-2.0。初回に公開の DB を取得する）、CISA KEV（CC0 1.0。固定カタログを共通 Web 診断で照合する）。
- ライセンスの一覧は [A4 の報告](research/A4-licenses.md)、KEV の出典と投影の範囲は [出典記録](research/S2-data-provenance-20261213.md) を参照。Nikto の商用条件は未確認。

## 5. 出力（securi/poc/out/、git 除外）

`out/<モード>-<対象>-<日時>-<4 桁の乱数>/` に次を出力します。

| ファイル | 内容 |
|---|---|
| findings.json | 正規化された指摘（§6）と件数の要約 |
| items.json | simple の項目の等級と既存 Retire.js 出力から分類した版・候補の根拠（simple のみ） |
| tls-checks.json | TLS 詳細6項目の判定と根拠（tls のみ） |
| request-log.json | 読み取りの記録（simple のみ） |
| prospect.txt | 見込み先向けの文章（simple のみ。等級・点数・CVSS・KEV を含めない） |
| report.html、report.pdf | 内部用の報告書（ポートフォリオの PDF は `src/web-report.mjs` が手組みする。Noto Sans JP サブセットを埋め込む（読めない環境でのみ事前定義の HeiseiKakuGo CID フォントへフォールバック）【現行】。Chrome headless で印刷する経路（Skia）は旧 CLI `bin/diagnose.mjs` 専用で、通信はローカルのプロキシ 127.0.0.1:9 で止める） |
| egress.json | 工程ごとの通信先（lsof で 1 秒間隔に採取。TCP のみ。PDF の工程を含む） |
| timings.json | 工程ごとの版、処理時間、終了コード、時間超過 |
| tool-outputs/、tool-logs/ | 各ツールの生の出力と標準出力・標準エラー |

- CLI は終了時に、失敗した工程（failedRuns）を JSON で表示する。1 つでも失敗があれば終了コードは 1。
- 通信の採取は標本。0 件は「観測なし」と書く（通信しなかった証明ではない）。採取に失敗した工程は、報告書に注記する。

## 6. 指摘の形式と確度

findings.json の項目：id、source（ツール名と版）、mode、category、title、severity（info・low・medium・high・critical）、target、evidence（秘密情報を含まない短い抜粋）、confidence、cve、cvss（内部のみ）、kev（内部のみ）、dedupe_key、sources（統合元）、remediation。

確度（confidence）：

- **確認済み**：ヘッダの値、証明書の期限、TLS の設定値、版の文字列など、決定的に読めたもの。
- **推定**：スキャナの警告や DB の照合（Retire.js、Trivy、ZAP、Wapiti、Nuclei、Nikto）。信頼度が高くても、手動の検証が必要。
- **未確認**：確認していない項目（例：DKIM のセレクタ未指定、DNSSEC、ブラックリスト、DNS の一時的な失敗で確認できなかった項目）。

ZAP は、アラートの箇所（instances）ごとに指摘にする。信頼度 0（誤検知）は除く。

## 7. 等級と禁止語（simple）

- 等級（S〜D）は、プログラムの規則で決める（REPORT_DESIGN.md §3。暫定規則）。説明文だけを AI が書く。
- 未確認の項目がある分野・総合は、A を上限にする。対象外の分野は総合に入れない。
- 見込み先向けの文章には、点数・等級・CVSS・KEV を含めない。
- 禁止語：「脆弱性がある」「危険」「攻撃されやすい」「法令に適合」「安全を保証」「放置すると」。生成時に検査し、含まれていれば失敗させる。検査は全角・半角の違い、空白・ゼロ幅・書式制御文字の挿入を考慮する。
- 必須の免責：「今回確認した範囲の設定評価であり、安全性を保証するものではない」

## 8. 実行方法

モードごとの実行（CLI）。出力は `out/<モード>-<対象>-<日時>-<乱数>/` に出る。

```sh
cd securi/poc
node bin/diagnose.mjs --mode simple   --target https://[自社ドメイン]/     # 自社の読み取り（簡易診断）
node bin/diagnose.mjs --mode tls      --target https://[自社ドメイン]/     # 自社の TLS 詳細（testssl.sh、1 回）
node bin/diagnose.mjs --mode detail   --target http://127.0.0.1:3000/      # 検証環境（Juice Shop）の能動的診断
node bin/diagnose.mjs --mode detail   --target http://127.0.0.1:3000/ --tools nuclei,wapiti,zap,nikto   # Nikto を含める（オプトイン）
node bin/diagnose.mjs --mode internal --repo ../..                         # 依存関係（Trivy、脆弱性のみ）
npm test                                                                    # 単体テスト（node --test）
```

- 引数はモードごとに決まっている。使えない引数（例：simple に --repo）や、同じ引数の重複は拒否する。`--tools` の工程名は重複・空を拒否する。
- `--mode detail` の対象は http://127.0.0.1:3000/ だけ。localhost や別のポートは拒否する。
- `--mode internal` の対象は、このリポジトリのルート（.git がある）。securi/ 配下は指定できない（OSS とツールの複製を避けるため）。シンボリックリンクは解決してから判定する。
- 簡易診断の出力：findings.json、items.json（項目の等級）、prospect.txt（見込み向け文章。等級なし）、report.html と report.pdf（内部用）、request-log.json（読み取りの記録）、timings.json、egress.json、js/（取得した同一オリジンの JS）、tool-outputs/ と tool-logs/。
- Retire.js のデータ（脆弱性 DB）は、初回と期限切れのときに raw.githubusercontent.com から取得する（inbound。対象の情報は送らない）。キャッシュは securi/poc/cache/retire。

個別のツールの設定（コードの値。2026-12-12 時点）：

- Nuclei：`-t securi/tools/nuclei-templates/http -tags misconfig,tech,cve,xss,sqli -etags dos,fuzz,intrusive,brute-force,default-login,token-spray,oast,exposure,panel,ssrf,lfi,rce,file-upload -eid <N1除外マニフェスト（コードの `NUCLEI_N1_EID`）> -ni -duc -rl 20 -timeout 10 -jsonl`。`-duc` は更新確認を止める。XSS と SQLi のテンプレートは能動的（検証環境だけで実行する）。
- ZAP：`zap.sh -silent -dir <作業用> -config oast.callback.localaddr=127.0.0.1 -config callback.localaddr=127.0.0.1 -cmd -autorun <plan>`。計画は `securi/poc/zap/plan-lab.template.yaml` から作る。spider は robots.txt・sitemap・.git・SVN を読まない。能動的ルールは XSS（40012・40014・40016・40017）、SQLi（40018〜40022。40024（SQLite）は 2.17.1 の同梱版に無いため外した）、CRLF（40003）に限り、defaultThreshold を off にして他を無効にする。OAST のコールバックは 127.0.0.1 だけで待ち受ける（既定の 0.0.0.0 を上書き。2026-12-12 に観察して確認）。
- Wapiti：`--scope folder -s <対象>/rest/products/search?q=apple -s <対象>/api/Products -m xss,sql,crlf,csrf,cookieflags,csp,http_headers,permanentxss,redirect --max-scan-time 300 --max-attack-time 240 --max-links-per-page 40 --max-files-per-dir 10 --max-parameters 10 --tasks 3 --timeout 10 --no-bugreport -f json`
- Nikto（オプトイン）：`-Tuning 49b -Format json -nointeractive -nocheck -maxtime 300s -timeout 10`。2349b は管理画面・非公開らしい URI を検出したため使わない（規則「管理画面・非公開ファイルは探索しない」と矛盾）。
- testssl（tls）：`--quiet --color 0 --warnings batch --openssl <openssl@3> --jsonfile <file> <host>:443`。タイムアウトは 30 分。`--sneaky` などの検査を弱める引数は使わない。
- Trivy（internal）：`fs --scanners vuln --format json --output <file> --disable-telemetry --skip-version-check --cache-dir <resolved> --skip-db-update --skip-policy-update --skip-dirs securi,node_modules,.git,out <repo>`。キャッシュは `TRIVY_CACHE_DIR` が絶対パスのときだけその値を使い、相対値（空・空白を含む）は無視して全 OS で `~/.cache/trivy` に落とす。internal はオフライン固定で DB を取得しない（`--skip-db-update`）。開発依存は既定で除外（テーマのロックファイル 1,519 件中 1,448 件が開発依存）。

## 9. 実装状況（2026-12-12、完成・品質検証の結果）

| 項目 | 状態 | 備考 |
|---|---|---|
| 設計書（DESIGN.md） | 更新済み | §7 に完成・品質検証と残存課題 |
| 本書（README.md） | 更新済み | 仕様が変わるたびに更新する |
| OSS の導入（§4） | 完了 | git clone、brew、cask、venv |
| 簡易診断（simple、自社） | 実行済み（3 回。最後は 18:48、コードレビュー後の修正より前）。レビュー後の修正（html.mjs、evaluate.mjs など）を反映した簡易診断は未実行 | 総合 B。PDF 成功。通信は Retire.js の取得だけ（最後の実行）。再実行は、人の判断（自社サイトへの追加の読み取り）を経て行う |
| TLS 詳細（tls、自社、1 回） | 実行済み（134 秒、終了コード 0） | 指摘 127 件（testssl の出力の件数）。通信先 [旧IP]:443（対象サーバーと見られる。未照合） |
| 内部診断（internal、Trivy） | 実行済み（26 秒、終了コード 0） | 指摘 36 件。通信 1 件（公開 DB の取得と見られる） |
| 検証環境の詳細（detail） | 実行済み（4 工程、334 秒、終了コード 0） | 指摘 23 件（すべて推定）。通信は 127.0.0.1:3000 だけ。ZAP の待ち受けは 127.0.0.1 だけ（実行中に確認）。その後の短い確認（Wapiti と ZAP、36 秒、終了コード 0）で、ZAP の設定と通信先を確認 |
| 正規化、重複統合、確度の付与（src/normalize/） | 実装済み、テスト通過 | 各ツールの形式に対応。解析の失敗は、行番号や工程の失敗として残す |
| simple の評価（src/evaluate.mjs） | 実装済み、テスト通過 | DNS の未確認、CAA、総合の上限、対象外の分野 |
| 報告書（HTML、PDF）、見込み向けの文章 | 実装済み、確認済み | 見込み向けは禁止語（「放置すると」を含む）と数値を生成時に検査 |
| 見本（営業向け、sales.mjs） | 実装済み、テスト通過 | 対象は自社のドメインだけ。証跡が無ければ作らない。PDF の送付・公開は別途承認 |
| 通信の採取（egress.json） | 実装済み（exec.mjs、lsof の 1 秒間隔） | 標本。TCP のみ。0 件は「観測なし」 |
| テスト | [r2 の検証記録](research/R2-INTEGRATION.md) | 現行の単体・統合・表示検証を記録 |
| コードレビュー（7 体） | 実施済み。主な指摘は修正済み | 残りは §11 |

## 10. 仕様変更の履歴

- 2026-12-12（v0.1）：設計（DESIGN.md）。検証環境では能動的ツールを使う。自社の本番への能動的診断は別途承認。Web-Check と OSV-Scanner は採用しない。Docker は使わない。
- 2026-12-12：本格診断用 OSS の追加指示を反映。detail（検証）と internal（Trivy）のモードを追加。
- 2026-12-12：Nuclei のテンプレートを `nuclei -ut` から git clone（b26700f）に変更（取得の再現性のため）。Juice Shop は sqlite3 を再ビルドして起動し直した（§3）。Wapiti の依存に greenlet を追加。
- 2026-12-12：ZAP の検証用プラン（zap/plan-lab.template.yaml）を追加。robots.txt・sitemap・.git・SVN の参照を無効にし、能動的ルールを XSS・SQLi・CRLF の少数に限定。
- 2026-12-12：ZAP のプランから、未認識のポリシー名（lab-limited）とルール 40024（2.17.1 では未知）を外した。
- 2026-12-12：簡易診断（simple）、CLI（bin/diagnose.mjs）、評価・正規化・報告書・通信の採取を実装。Retire.js のキャッシュ先の親ディレクトリを作成するように修正。
- 2026-12-12：Nikto を既定の詳細診断から外し、オプトインに変更。ZAP の SQLi のルールは 40018〜40022。正規化を src/normalize/ にツール別に分割。ロック（out/.target-lock）で、対象へのアクセスと重い処理を直列にする。
- 2026-12-12（完成・品質検証）：
  - 担当ごとに監査し、安全境界（検証環境の固定、認証情報の拒否、自社の既定ポートのみ、別ホストへの転送の拒否）、子プロセスの停止（グループ単位、SIGINT・SIGTERM で停止）、通信の採取の失敗の区別を修正した。
  - ZAP の待ち受けを 127.0.0.1 に限定（oast.callback.localaddr）。
  - 工程ごとの失敗（終了コード・時間超過・出力の欠落・解析の失敗）を、成功として残さないようにした。CLI の終了コードに反映する。
  - DNS の一時的な失敗を「未確認」にした（「記録なし」と区別）。
  - Nikto の既定は -nocheck（外部の更新確認を止める）。README の旧い例（-nocheck なし）を、コードの値に合わせた。
  - 検証環境の版の照合（20.5.0）と、引数の検証（モードごと）を追加。
  - 禁止語に「放置すると」を追加。User-Agent は中立な名前（site-check-poc）に変更（会社名を送らない）。
  - PDF（Chrome）の通信を egress.json に記録し、PDF の失敗を CLI の終了コードに反映。
  - テストを 227 件から 249 件に増やした（review-fixes.test.mjs、safety-fixes.test.mjs を含む）。

## 11. 既知の制約・残存課題

- 自社の本番への能動的診断は未実施（別途承認）。
- testssl の WARN の扱いは未決（人が判断する。TODO のテストに理由を記録）。
- CISA KEV の照合は、使用可能な鮮度のカタログと CVE 候補が得られた場合に実施する。内部向け帳票に表示し、必要なデータを取得できない場合は未確認とする。
- Nikto の商用利用条件は、cirt.net の方針を人が確認する（コードは GPL-3.0。データベースは GPL の対象外で、公式パッケージの一部としてのみ配布可。cirt.net の該当ページは確認できなかった）。
- ロックは、pid の再利用と、確認と解放の間の競合を完全には防げない（同時に 2 つの古いロックの回収が起きた場合）。
- 検証環境の版の照合は、照合の後に別のプロセスへ入れ替わるケースを防がない（時間差は小さい）。
- 通信の採取は 1 秒間隔・TCP のみの標本。短い接続は取り逃がす。0 件は「観測なし」。
- Chrome（PDF）の通信は、ローカルのプロキシ（127.0.0.1:9）だけで止めている。OS レベルの遮断は行っていない。
- 簡易診断：同一オリジンの JS が上限（2 MB）を超えた場合の扱いは、部分的な取得として注記していない。動的 import と modulepreload は取り逃がす。
- 検出の集約（dedupe）は、HTTP メソッド・入力位置・Cookie 名を区別しない（同じパスの同じ種類の指摘が統合されうる）。統合の元は残る。
- 報告書の文言：評価の状態（設定なし、緩い、解釈不能）の区別、DKIM の未確認の理由、項目ごとの取得日時は、改善の余地がある。
- 見本（営業向け）の送付・公開は別途承認。法務論点 P1 の結論待ち。
- Juice Shop の結果は、検証環境での挙動であり、本番の評価ではない。
- 誤検知の精査は手動の検証が必要。
- 未確認：Nikto の商用条件、KEV と NVD の利用条件。
- 外部へ送ったもの：コードレビューのため、securi/poc のコードを Codex と Muse のサービスへ送った。（2026-12-12 実施。承認区分は [APPROVAL-REGISTRY](../docs/operations/APPROVAL-REGISTRY.md) を参照する）

### 診断結果の読み方

接続・転送・DNS・Cookie 属性は公開応答に基づきます。CMS、JS の版、CVE・KEV・サポート終了は表示を区別し、公開HTMLからの推定とデータ上の候補を、対象サイトへの影響確定として扱いません。Web画面の状態は「設定を確認」「設定なし」「管理者による確認が必要」「未確認」「対象外」に分けます（表示ラベルの正本は [FINDING-STATES](../docs/specifications/FINDING-STATES.md) と `poc/src/web-score.mts` の `WEB_STATUS_LABELS`。「要確認」は表示ラベルではない）。[参考サービスとの比較・ライセンス](research/WEB-AUDIT-COMPARISON.md)

Web の公開設定評価 v2 は、TLS・HTTPS 転送・HTTP ヘッダーの所見が不足すると総合等級を判定不能にします。メール認証・混在コンテンツの所見が不足する場合は総合等級の上限が A になります。ポートフォリオの結果画面・HTML・PDF は同じ評価データを使います。営業向け出力では等級・点数・配点根拠・内部用 KEV 情報を非表示にします。CLI 簡易診断の等級は別の評価規則に従います。【旧版。本段落は公開設定評価 v2 時点の記述。現行は v3（2026-12-14）。エンジン別の扱いは [DIAGNOSTIC-RULES](../docs/specifications/DIAGNOSTIC-RULES.md)と [ADR-004](../docs/adr/ADR-004-two-diagnostic-engines.md)を参照する】

TLS 詳細は取得済み出力の6項目を表示します。証明書期限の注意基準は60日、保存済み結果の鮮度は7日です。CBC と静的 RSA は P3、詳細判定は Web の採点外です。失効照会の外部送信は既定で無効です。

### ローカル CLI の出力と隔離

出力は poc/out 配下に限定し、--out で指定するサブディレクトリにシンボリックリンクは使えません。保存する URL から認証情報・クエリ・フラグメントを外します。子プロセスの標準出力と標準エラーは合計 8 MiB で打ち切り、ログの中断を未確認の理由として残します。起動時の環境は PATH やロケールなど必要な項目と明示設定に限ります。旧形式の残留ロックは、新しい診断のロックを消さないため自動削除しません。

## さくらのVPS公開版の運用

正規URLは [Securi](https://securi.aigent-works.com/)。入口は Caddy です。一般利用者向けのログイン要否は [APPROVAL-REGISTRY](../docs/operations/APPROVAL-REGISTRY.md) の方針に従い、反映状況はコード・配置の実物で確認してください。許可済みのURLを入力して簡易・詳細・本格を選び、進捗の後に結果画面、HTML、PDFを開きます。簡易は公開情報の基本点検。詳細では登録済み対象に対する追加の通常TLS接続を行い、診断時の観測と、該当する保存済みの測定や隔離再生を表示します。実サイトの署名付き失効応答を取得できない場合は未確認です。承認の状態は [APPROVAL-REGISTRY.md](../docs/operations/APPROVAL-REGISTRY.md) を参照してください。

公開ポートは Caddy が受け、アプリはループバックに限定します。現行の公開コンテナは systemd が起動順序を管理します。VPSには Docker Compose もあります。候補と公開版を同じ共有ロックに接続し、切り替えるときは稼働イメージと旧コンテナを残します。起動できない場合は旧コンテナの名前を復元して `securi-public` と Caddy を起動し、公開状態と許可済み診断の帳票を確認します（認証を設定した配置では匿名401もあわせて確認します）。コンテナ再起動に伴いメモリ内の診断結果は消失します。

Basic 認証の現行パスワードは推測されやすいため、変更する場合はパスワードマネージャーで固有の長いランダム値を生成してください。保護された操作端末で資格情報ごとの scrypt ハッシュを作成し、候補版で新しい認証の成功と旧認証の拒否を確認してから本番を切り替えます。認証情報はチャット・リポジトリ・作業ログに貼り付けないでください。

モード別カバー率は対象外を除いた診断対象のうち、判定済みの割合です。詳細固有の所見は別枠に表示し、共通スコアは同じ基準です。診断フォームと両PDFの1ページ目で、簡易・詳細の確認範囲を比較できます。

任意入力を有効にするさくらVPSの設定は `PORTFOLIO_AUDIT_PUBLIC_LOOKUP=1` です。公開ドメインは登録なしで簡易・詳細を選べます。スキームなしのドメイン名も入力できます。一般の公開ドメインでは、検証済みの公開IPv4へのHTTPSルートGET 1回と公開DNSを使います。取得したHTMLは静的に読み取り、CMS・JavaScriptの参照、Cookie属性、混在コンテンツを確認します。詳細では追加ヘッダーと証明書情報を確認します。リダイレクト追従、外部資産へのアクセス、HTML内のコード実行、新規CA照会は行いません。[自社ドメイン] 固有の隔離ブラウザー再生や保存済み証跡の照合は、従来の経路で行います。

診断項目ごとの出典・適用範囲は [参照規格の索引](research/STANDARDS-INDEX.md)、採点対象・配点・カバー率は [Securiの採点方法](research/standards-scoring.md) を参照してください。

品質ゲートとして、型検査（`npm run typecheck`）、型の負テスト（`npm run test:types`）、型付きlint（`npm run lint`、error級・warning級とも0件を維持）、生成ドリフト検査（`npm run check:drift`）、依存方向検査（`npm run check:deps`）、動的import検査（`npm run check:imports`）、禁止パターン検査（`npm run check:no-new-violations`）、品質ラチェット（`npm run check:ratchet`）、診断カタログ検査と全テストを、CI（`.github/workflows/poc-checks.yml`）で必須ゲートとして実行します。詳細は [Type Safety Gates](../docs/development/TYPE-SAFETY.md) を参照してください。
