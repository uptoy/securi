# A4：OSS・データ源のライセンスと利用条件

- 確認日：2026-12-12（全行）
- 担当：A4。書いたのはこのファイルだけ。コードは変更していない。
- 対象（Juice Shop、自社サイト）へ通信していない。検索と取得は、ツール名・資料名などの一般的な語だけを使った。利用者の会社名・ドメイン・個人名は含めていない。
- 状態：v1.1。取得できなかった項目は「未確認」と明記した。未確認を完了扱いにしていない。
- r2（2026-12-12、担当 S7）：§11 を追記した。Cloud Run のイメージに同梱するデータ、端末内照合のデータ、詳細診断ツールを Cloud Run に入れる場合の論点、Nikto を営業用途から除外できているかの確認結果。§0〜§10 の本文は変更していない。
- 引用の扱い：ローカルのファイルの引用は原文の抜粋。Web の引用は WebFetch が抽出した文言で、原文との照合は人が行う。GitHub の引用は、リポジトリのソースを gh で取得したもの。

## 0. 結論（要点）

1. 表 1 の採用ツール 10 件のコードは、MIT・Apache-2.0・GPL-2.0-only（testssl.sh）・GPL-2.0-or-later（Wapiti）・GPL-3.0-only（Nikto のコード）・MPL-2.0 のいずれか。いずれも商用利用を禁じていない（LICENSE と GitHub API で確認）。例外は Nikto の DB ファイル（§5.1）。
2. 今回の内部実行では再配布は発生しない。FSF の FAQ でも、組織内で複製するだけなら配布にあたらない。営業資料への掲載は、ライセンス文より「ツールの出力」と「データ源の条件」で決まる。
3. Trivy の DB は、今の内部診断（リポジトリの lockfile の診断）に関係する上流だけを見ると、GHSA（CC BY 4.0。表示が必要）、PHP のアドバイザリ DB（Unlicense）、Node.js のアドバイザリ WG（MIT）、NVD（NIST の一般条件）。Wolfi・Chainguard（CC BY-NC-ND 4.0）と Alpine・Ubuntu（CC BY-SA 4.0）は、OS パッケージやイメージのスキャンでだけ関係する（推定。最初の実行で確認する。§5.3）。
4. CISA KEV は CC0 1.0（表示義務なし）。ただし CISA・DHS のロゴ使用と、推奨と解釈される表示は不可（KEV のライセンス本文）。
5. Nikto の DB は、公式ホームページの記載で「他のソフトウェア製品で使うには作者の商用ライセンスが必要」。営業資料や報告書へ DB 由来の文言を転載することは保留を推奨。商用ライセンスの条件と料金は未確認（cirt.net/Nikto-Licensing は 404）。
6. HTTP Observatory：上流は deprecated で、GitHub 上は archived。simple は保存済みの結果を読むだけで、外部への通信はコード上に無い。保存結果の作成経緯は未確認。
7. NVD と CVE：NVD 固有の利用条件は未確認（公式ページの本文を取得できず）。NIST の一般条件は取得済み（公開情報、出典表示の依頼、推奨ではないことの明示。米国外では著作権の余地がある）。CVE は、公式サイトのソースで、MITRE の著作権表示と同じライセンスをコピーに含めることが条件と確認（現行ページとの一致は未確認）。
8. モード別の営業への露出：見込み向けの文章は simple だけから作る（README §5 の prospect.txt）。simple が使う外部データは、Retire.js の既定の取得先（jsrepository、§5.8）と、内部用報告書にのみ載る保存済みの HTTP Observatory 結果。detail は検証環境（Juice Shop）のみで、営業資料に含めない方針。internal は内部用。よって、Nikto の DB、Wolfi・Chainguard の NC、NVD の論点は、今の営業の経路には関係しない。経路が変わるときに、この表で再判断する。

## 1. 方法と版

- ローカル：LICENSE・COPYING・NOTICE、DB の頭書き、パッケージの METADATA、ソースのヘッダー、/Applications/ZAP.app、Homebrew の Cellar、poc と retire のソース（呼び出しの引数）。
- GitHub API（gh）：license、repos のメタ（archived、pushed_at）、README、contents、commits（kev-data の版）。
- Web（WebFetch・WebSearch）：各公式サイトの利用条件。取得できなかったページは「未確認」。
- 版：ツールが持つ版の定数（nikto.pl、httpobs/__init__.py、package.json、brew info、node_modules の package.json、ZAP の Info.plist）から取り、README の記載と突き合わせた。

## 2. 表 1：採用ツール（コード）

| ツール | 版 | ライセンス（SPDX・確認元） | 商用利用 | 再配布条件 | データ利用条件 | 有料依存 | 営業資料への掲載（条件上） | 出典 | 確認日 | 未確認事項 |
|---|---|---|---|---|---|---|---|---|---|---|
| Retire.js | 6.1.2（node_modules/retire/package.json） | Apache-2.0（LICENSE.md。GitHub API：Apache-2.0） | 可 | Apache-2.0 §4（ライセンス文の同梱、変更の表示、NOTICE の保持）。内部実行のみでは発生しない | 脆弱性データは既定の取得先から（§5.8）。外部 API（OSV・deps.dev）は、poc では呼ばない（§5.8） | なし | 条件上の制限なし。検出は「推定」と表示する | retire.js/LICENSE.md、NOTICE.md、repository/README.md；node_modules/retire/package.json、lib/cli.js、lib/scanner.js、src/modes.mjs；GitHub API | 2026-12-12 | 上流データ（個々の CVE・GHSA 番号）の条件（推定：リポジトリの条件に含まれる） |
| HTTP Observatory（既存結果の参照） | 0.9.3（httpobs/__init__.py の VERSION） | MPL-2.0（LICENSE。GitHub API：MPL-2.0） | 可（MPL-2.0 は商用利用を制限しない） | 改変したファイルを配布するときだけ、そのファイルのソースを MPL-2.0 で提供する。内部実行のみでは発生しない | 上流は deprecated。GitHub API は archived=true（最終 push 2024-10-22）。後継は mdn/mdn-http-observatory（MPL-2.0）。poc は保存済みの結果を読むだけで、外部通信はコード上に無い（§5.2） | なし（公開サービスを呼ぶ処理は poc に無い） | 保留。保存結果の作成経緯が未確認（§5.2） | http-observatory/LICENSE、README；src/modes.mjs:129；GitHub API | 2026-12-12 | 保存結果の作成経緯。公開 API（v1）の終了時期と条件（A4 の範囲外） |
| ZAP（公式名：Zed Attack Proxy（ZAP）） | 2.17.1（ZAP.app の Info.plist） | Apache-2.0（GitHub API：zaproxy/zaproxy。ZAP.app/Contents/Java/license/ に ApacheLicense-2.0.txt。zaproxy.org のページには記載なし） | 可 | Apache-2.0 §4。同梱の第三者ライセンス（gpl-2.0.txt、lgpl-3.0.txt など）は別に従う | 自動更新・アドオン取得の通信先は未確認（egress.json で確認する） | 無料（zaproxy.org：「Free and open source」） | 条件上の制限なし（出力は問題にならない） | GitHub API；ZAP.app；zaproxy.org（WebFetch） | 2026-12-12 | 通信先（egress で確認） |
| Nuclei | 3.11.1（brew info の stable。Cellar の LICENSE.md） | MIT（LICENSE.md、Copyright (c) 2025 ProjectDiscovery, Inc.。GitHub API：MIT） | 可 | MIT の表示（著作権表示と許諾文の同梱） | poc は -ni（対話の無効化）、-duc（更新確認の無効化）、OAST テンプレートの除外を指定。クラウド版は別サービスと README が説明し、poc は使わない（§5.9） | なし（OSS 版） | 条件上の制限なし | Cellar LICENSE.md；brew info；GitHub API；README | 2026-12-12 | 通信先（egress で確認） |
| Nuclei テンプレート | commit b26700f（b26700ffefd642a4934a70c309169b2db02bcd49、2026-12-12 03:09 UTC） | MIT（LICENSE.md。GitHub API：MIT） | 可 | MIT の表示 | 取得は git clone（無料）。テンプレート内の参照（CVE など）は、その出典の条件に従う | なし | 条件上の制限なし（個別の出典は別） | tools/nuclei-templates（LICENSE.md、git log）；GitHub API | 2026-12-12 | なし（主要） |
| Wapiti | 3.2.3（wapiti3-3.2.3.dist-info） | GPL-2.0-or-later（wapitiCore のヘッダーに "either version 2 of the License, or (at your option) any later version" が 115 行。GitHub API は GPL-2.0） | 可（GPL は商用利用を禁じない） | 配布するときは GPL-2.0 に従い、ソースを同じ条件で提供する。内部実行のみでは発生しない（§5.5） | 依存は MIT・BSD・Apache-2.0 などのほか、LGPL（ldap3、browser-cookie3）を含む（§5.7）。同梱データの個別条件は未確認 | なし | 条件上可（出力は、プログラムの文言を大量に複製しない限り GPL の対象外。§5.5） | wapiti3 の METADATA と licenses/LICENSE；wapitiCore；GitHub API | 2026-12-12 | 同梱データの条件 |
| Nikto | 2.6.1（program/nikto.pl の version。マニュアルは 2.5 と表示＝資料の不整合） | コード：GPL-3.0-only（COPYING。nikto.pl の SPDX 表記 GPL-3.0-only。cirt.net/nikto も GPLv3 と記載）。LibWhisker：LW2（BSD 系）。DB（program/databases/、15 ファイル）：GPL の対象外。GitHub API は NOASSERTION（判定できず） | コード：可。DB：Nikto のパッケージの中でのみ使用・配布でき、他のソフトウェア製品で使うには作者の商用ライセンスが必要（cirt.net/nikto）。料金と手続きは未確認 | コード：GPL-3.0 に従う。DB：公式パッケージの一部としてのみ配布可 | DB の頭書き：「他のソフトウェア製品と一緒に使うには Chris Sullo の書面による許可が必要」（§5.1） | なし（無料版）。CIRT への版情報の送信は許可制 | 保留を推奨（DB 由来の文言の転載は、商用ライセンスの要否を作者に確認するまで行わない） | COPYING、COPYING.LibWhisker、program/databases/db_*、documentation/nikto.1、program/nikto.pl、program/nikto.conf.default；cirt.net/nikto（WebFetch）；GitHub API sullo/nikto | 2026-12-12 | cirt.net/Nikto-Licensing（404）。商用ライセンスの条件と料金。著作権者名の表記（§5.1） |
| testssl.sh | 3.3dev（スクリプトの VERSION。commit f14f661、2026-11-25） | GPL-2.0-only（LICENSE は GNU GPL v2 全文。スクリプトのヘッダーは GPLv2 で「or later」の記載なし。brew は GPL-2.0-only。GitHub API：GPL-2.0） | 可 | GPL-2.0 に従い、ソースを同じ条件で提供する。内部実行のみでは発生しない | 自社への TLS 接続は承認済みの 1 回のみ。失効確認で CA 側へ問い合わせる機能の有無は未確認 | なし | 条件上可（通常の出力は対象外。ツールの定型文を大量に転載する場合は人が確認） | LICENSE；testssl.sh（ヘッダーと VERSION）；git log；GitHub API | 2026-12-12 | 失効確認の通信先 |
| Trivy（CLI・ビルドコード） | 0.77.0（brew info の stable。Cellar の LICENSE・NOTICE） | Apache-2.0（LICENSE。brew と GitHub API：Apache-2.0） | 可 | Apache-2.0 §4（ライセンス文の同梱、NOTICE の保持）。内部実行のみでは発生しない | CLI のコードの条件と DB の条件は別（表 2） | なし（OSS 版） | CLI の出力は表 2 の DB 由来の情報を含む。表 2 の条件に従う | LICENSE、NOTICE（Cellar）；brew info；GitHub API | 2026-12-12 | 表 2 |
| OWASP Juice Shop（検証対象） | 20.5.0（package.json）。HEAD 9fdb1f8（2026-12-08） | MIT（LICENSE：Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors。GitHub API：MIT） | 可 | MIT の表示 | 検証環境（127.0.0.1）でのみ実行。依存する npm パッケージはそれぞれの条件 | なし | 対象の名称として記載するのは可。OWASP の商標の規定に従う（§5.6） | LICENSE、package.json、git log；GitHub API；OWASP の商標ガイドライン（WebFetch） | 2026-12-12 | 営業資料で名称を使う場合の表示（人の判断） |

## 3. 表 2：データ源（コードのライセンスとは別の条件）

| データ源 | 版 | 利用の形態 | ライセンス・条件（確認元） | 商用利用 | 表示・再配布の条件 | 有料・制限 | 営業資料への掲載（条件上） | 出典 | 確認日 | 未確認事項 |
|---|---|---|---|---|---|---|---|---|---|---|
| Trivy DB（脆弱性 DB 全体） | 取得時（未実行のため未記録） | 内部診断で取得。既定のレジストリは ghcr.io と mirror.gcr.io | コード：Apache-2.0。DB 自体の条件は Trivy のドキュメントに記載なし。内容は上流ごと（下の行） | 内容の条件による | DB を再配布するときは上流の条件に従う。自前のレジストリに置くことは Trivy が案内している | 極端な負荷時はレート制限の可能性（Trivy のドキュメント） | 保留（源ごとに判断） | trivy.dev（Connectivity、OCI Databases；WebFetch）；trivy-db README；pkg/vulnsrc（GitHub API） | 2026-12-12 | DB 全体の扱い（Trivy 側に記載なし） |
| GHSA（GitHub Advisory Database。リポジトリ診断の npm・PyPI・Composer の上流を含む） | 取得時（未記録） | Trivy DB 経由（pkg/vulnsrc/ghsa。Trivy のデータ源一覧にも記載） | CC BY 4.0（github/advisory-database の LICENSE.md。GitHub API：CC-BY-4.0） | 可（CC BY 4.0 は商用を含むあらゆる目的での共有を認める） | 表示が必要（クレジット、ライセンスへのリンク、改変の有無） | なし | 掲載するなら出典表示が必要 | GitHub API；creativecommons.org（WebFetch） | 2026-12-12 | なし（主要） |
| PHP Security Advisories Database（FriendsOfPHP） | 取得時（未記録） | Trivy DB 経由（Composer の lockfile の診断。Trivy のデータ源一覧に PHP として記載） | Unlicense（FriendsOfPHP/security-advisories の LICENSE。GitHub API：Unlicense） | 可（条件なし。パブリックドメイン相当の献辞） | 表示義務なし（ただし出典の明示は任意） | なし | 条件上の制限なし | GitHub API（FriendsOfPHP/security-advisories） | 2026-12-12 | なし（主要） |
| Ecosystem Security Working Group（Node.js。nodejs/security-wg） | 取得時（未記録） | Trivy DB 経由（npm の lockfile の診断。Trivy のデータ源一覧に Node.js として記載） | MIT（nodejs/security-wg の LICENSE.md。GitHub API：MIT） | 可 | MIT の表示 | なし | 条件上の制限なし（MIT の表示） | GitHub API（nodejs/security-wg） | 2026-12-12 | なし（主要） |
| Wolfi・Chainguard の feed（secdb と OSV） | 取得時（未記録） | Trivy の上流（Trivy のデータ源一覧に secdb として記載）。OS パッケージ（apk）の検出でだけ関係する想定（§5.3） | CC BY-NC-ND 4.0（Chainguard の公式文書。OSV の表示も同じ）。商用スキャナ（SCA 提供者）には別の "Chainguard License for Commercial Scanners" が適用される | 商用目的には使えない条件（NC） | 表示が必要。改変（ND）して配布しない | 商用スキャナと競合の定義がある（ライセンス本文）。poc の利用者が商用スキャナに当たるかは人（法務）の判断 | 保留（営業資料には載せない） | Chainguard の公式文書（GitHub API で取得）；chainguard.dev/legal（WebFetch）；OSV（WebFetch） | 2026-12-12 | イメージ・rootfs のスキャンを追加するときの扱い（人の判断） |
| Alpine secdb・Ubuntu（OSV の一覧で CC BY-SA 4.0 と表示） | 取得時（未記録） | Trivy の上流（secdb、Ubuntu CVE Tracker）。OS パッケージの検出でだけ関係する想定 | CC BY-SA 4.0（OSV の一覧の表示。一次資料は未確認） | 可 | 表示が必要。改変物を配布するときは同じ条件（ShareAlike） | なし | 出典表示が必要。改変して配布するなら CC BY-SA の条件 | OSV（WebFetch）；Trivy のデータ源一覧（WebFetch） | 2026-12-12 | 各 secdb の一次資料 |
| Retire.js の脆弱性データ（jsrepository） | 取得時（既定の取得先：…/repository/jsrepository-v5.json。版は未記録） | Retire.js の検出に使う（既定の取得先は raw.githubusercontent.com） | リポジトリの Apache-2.0 に含まれると読める（推定）。データ個別の条件は repository/README.md に無い | 可（推定） | Apache-2.0 に従う | なし | 条件上の制限なし（推定の表示） | retire.js/LICENSE.md；repository/README.md；lib/cli.js:91 | 2026-12-12 | データ個別の条件（推定） |
| CISA KEV（公開 JSON） | kev-data の最新コミット 1f882a9b1（2026-12-12 07:00 UTC）。取得日 2026-12-12 | 内部報告書で KEV 掲載を表示（poc の方針） | CC0 1.0（cisa.gov の license.txt の本文。kev-data の LICENSE と README も同じ。GitHub API は NOASSERTION だが LICENSE 本文は CC0） | 可（"any legal manner"） | 表示義務なし。CISA のロゴ・DHS の紋章は使えず、CISA・DHS の推奨と解釈される使い方は不可。KEV 内の第三者リンク先の情報は、そのサイトの条件に従う | なし | 掲載は条件上可。ただし上の制限を守る。「内部用に限る」は設計判断であり、法的要件ではない | cisa.gov license.txt（WebFetch）；cisa.gov/intellectual-property-policy（WebFetch）；kev-data（GitHub API） | 2026-12-12 | なし（主要）。CISA の標章は書面の許可が必要 |
| NVD（nvd.nist.gov） | —（直接利用なし。poc の src に NVD の参照なし） | Trivy DB の上流（CVSS が無いときの重大度の代替元）として間接利用 | NIST の一般条件（nist.gov/disclaimer と nist.gov/open の著作権ページ）：NIST が作成したデータは、SRD 法の対象外のものが 17 U.S.C. §105 により、米国内では著作権の保護対象外が原則。ただし外国では著作権の保護がありうる（NIST）。NIST サイトの情報は公開情報（著作権表示のあるものを除く）。出典表示（byline）を依頼。推奨ではないと明示。NVD 固有の条件は未取得 | NIST の一般条件では可。NVD 固有は未確認 | 出典表示の依頼（requested）。推奨と誤解させない | 未確認（NVD の利用条件を取得できず） | 保留（NVD 固有の表示が未確認。米国外の著作権の余地の判断は人） | nist.gov/disclaimer；nist.gov/open/copyright-fair-use-and-licensing-statements（WebFetch）；nvd.nist.gov（本文なし） | 2026-12-12 | NVD 固有の利用条件（原文）。米国外の著作権の扱い（法務の判断） |
| CVE レコード（CVE Program・MITRE） | —（NVD と Trivy DB 経由で入る CVE 番号と記述） | 報告書に CVE 番号と記述を載せる | MITRE のライセンス（CVEProject/cve-website の src/views/Legal/TermsOfUse.vue。公式サイトのソース）："MITRE hereby grants you a perpetual, worldwide, non-exclusive, no-charge, royalty-free, irrevocable copyright license to reproduce, prepare derivative works of, publicly display, publicly perform, sublicense, and distribute Common Vulnerabilities and Exposures (CVE™). Any copy you make for such purposes is authorized provided that you reproduce MITRE's copyright designation and this license in any such copy." | 可（ライセンスは商用を含む） | コピーには MITRE の著作権表示とこのライセンスを含める（表示義務） | 未確認（この条件はソースに基づく。ライブ版との一致は未確認） | 条件上は可（表示を付ければ）。ただし NVD 経由の記述の扱いは上の NVD の行に従う | CVEProject/cve-website（GitHub API）；cve.org（WebFetch は本文なし） | 2026-12-12 | ライブ版（cve.org）との一致。CNA ルール v4.0 の PDF は本文を抽出できず |
| CVSS（FIRST） | —（cvss 値は内部のみ。値の出典は NVD と Trivy DB） | 内部報告書の値（poc の方針。見込み向けには載せない） | CVSS v4.0 仕様書（first.org）：FIRST が所有し、条件付きで公衆に無償利用を許諾。出典表示（where applicable）。スコアを公表するときは、スコアとベクトル文字列の両方を示す | 可（条件付き） | 出典表示（CVSS は FIRST の所有で、許諾により使用している旨）。公表時はベクトル文字列を併記 | なし | 見込み向け文章には載せない方針（poc）。載せる場合はベクトルと出典を併記 | first.org/cvss/specification-document（WebFetch） | 2026-12-12 | 仕様書の末尾 290 字（フッターのリンク）は未読 |
| OSV（osv.dev） | —（不採用） | 不採用（参考）。Trivy DB の上流の一部（OSV 由来の源）として間接に含まれる可能性 | OSV 全体の条件は記載なし（源ごとの条件）。源の例：CC0 1.0、MIT、Apache-2.0、BSD、CC BY 4.0、CC BY-SA 4.0、CC BY-NC-ND 4.0（OSV の一覧）。google/osv-scanner は Apache-2.0（GitHub API） | 源による | 源による | online モードは依存情報を外部へ送る（DESIGN.md） | 源による（NC の源を含む） | google.github.io/osv.dev/data（WebFetch）；GitHub API | 2026-12-12 | OSV の一括ダンプに含まれる源の一覧 |

## 4. 表 3：参考・不採用

| ツール | 版 | ライセンス | 商用利用 | 再配布 | データ利用・有料依存 | 営業資料 | 出典 | 確認日 | 未確認事項 |
|---|---|---|---|---|---|---|---|---|---|
| Web-Check（不採用・参考） | HEAD d7b2ea8（2026-12-02。"Bump version to 2.4.7"） | MIT（LICENSE：Copyright (c) 2023 Alicia Sykes。GitHub API：MIT） | 可 | MIT の表示 | README：一部機能に第三者の API キーを要する（Google Cloud の PageSpeed Insights と Safe Browsing、Shodan、Cloudmersive、Tranco、GitHub、CertSpotter）。料金と規約は未確認 | 不採用のため該当なし | web-check/LICENSE、README、git log；GitHub API | 2026-12-12 | 各 API の規約と料金 |
| Mediowl（参考。公開ページのみ） | 未確認 | 未確認 | 未確認 | 未確認 | 公開ページのみを読み、スキャンフォームには対象を入力しない | 未確認 | A4 と A6 の検索（計 5 回）。同名の製品・会社は特定できず。A6 の報告書も「公開の報告書・構成は見つからず未確認」 | 2026-12-12 | 公式の URL を人が提示すれば、その公開ページを確認する |

## 5. 注記

### 5.1 Nikto

- 公式ホームページ cirt.net/nikto（WebFetch の抽出）：「The Nikto 2.6 code is licensed under the GPLv3 license.」「The Nikto database files may only be distributed with, and for use in, the Nikto program/package, and may not be used in any other software product without a commercial license obtained from the author.」フッターは「© 2026 Hack LLC. All rights reserved.」。
- cirt.net/Nikto-Licensing（COPYING が案内する URL）：404。取得できなかった。
- 取得できた範囲では、商用ライセンスの条件・料金・手続き、サービスや報告書への利用、スキャン結果の扱いについての記載は見当たらない（未確認）。
- DB の頭書き（program/databases/db_options。ローカル原文の抜粋。db_headers_suggested、db_multiple_index、db_favicon、db_server_msgs にも同じ頭書き）："This file may only be distributed and used with the full Nikto package." "This file may not be used with any software product without written permission from Chris Sullo (sullo@cirt.net)" "By submitting updates to this file you are transferring any and all copyright interest in the data to Chris Sullo so it can modified, incorporated into this product relicensed or reused."
- COPYING（ローカル原文）："Database files are NOT licensed under the GPL and may only be distributed as part of the official Nikto package or installer, for use exclusively with Nikto."
- A4 の見立て（法的判断は人が行う）：poc が Nikto を公式パッケージのまま実行し、結果を内部用に使うだけなら、DB は Nikto の中で使われている。DB 由来の文言（message、references）を営業資料へ転載する、または poc の生成物に組み込んで外へ渡すと、「他のソフトウェア製品」での使用に当たる恐れがある。作者に商用ライセンスの要否と条件を確認するまで、転載は保留することを推奨する。
- 著作権者の表記が 3 通りある：COPYING は "Copyright (C) 2001–2026 Chris Sullo"、documentation/nikto.1 は "All code is Copyright CIRT, Inc., except LibWhisker"、cirt.net のフッターは "Hack LLC"。報告書に表記するときの正しい名義は人が確認する。
- CIRT への送信：program/nikto.conf.default に "Nikto can submit updated version strings to CIRT.net. It won't do this w/o permission." とある。poc の実行で送信されないことは egress.json で確認する。
- 現状の位置づけ：DESIGN §3 は Nikto を「評価のみ。実測後に判断」としている。営業の経路には入っていない（§0 の 8）。

### 5.2 HTTP Observatory

- README 冒頭（原文）："This code repository is now deprecated." "Archival: The repository will be archived soon, making it read-only." 後継は mdn/mdn-http-observatory（MPL-2.0）。移行ガイドは「public v1 API から v2 API への移行」を扱う。
- GitHub API（2026-12-12）：mozilla/http-observatory は archived=true、最終 push 2024-10-22。README の「まもなく archive」と API の状態は一致していない。両方を記録する。
- poc の処理：src/modes.mjs:129 が securi/results/2026-12-12/http-observatory-aigent-ace.json を読む。src/ と bin/ に外部 API を呼ぶ処理は無い（grep で確認）。simple の実行で対象の情報が第三者へ送られることは、コード上は無い。
- 保存結果の作成経緯は未確認。ファイルのトップレベルは "scan" と "tests" のキーを持つ（形式の確認のみ）。作成時の方法が公開サービスへの送信だった場合、対象の情報は第三者へ渡っている。RESUME.md の指示どおり、経緯を確認するまで削除・再実行しない。
- 版：httpobs/__init__.py の VERSION = '0.9.3'（clone で確認）。

### 5.3 Trivy DB の上流（内部診断の範囲に合わせた整理）

- 内部診断の対象（--repo ../.. の範囲。aigent-ace-theme の lockfile）：composer.lock、package-lock.json、aigent-ace-seo-platform/pnpm-lock.yaml、requirements-analytics.txt、requirements-analytics-dev.txt、gbizinfo-research/requirements.txt（find で確認。vendor/、node_modules/、securi/ は除く）。
- これらの生態系（Composer、npm、PyPI）の脆弱性データは、Trivy のデータ源一覧では次に当たる：GitHub Advisory Database（CC BY 4.0。表示が必要）、PHP Security Advisories Database（FriendsOfPHP/security-advisories：Unlicense）、Ecosystem Security Working Group（Node.js：nodejs/security-wg：MIT）。CVSS が無い脆弱性の重大度は NVD が代替元（§5.4）。
- 推定（最初の Trivy 実行で確認する）：リポジトリ診断では、NC（非営利）の Wolfi・Chainguard と、SA の Alpine・Ubuntu は関係しない。OS パッケージや rootfs を検出していないことが条件。よって、表示（GHSA の出典）と NIST の一般条件が主な条件になる。
- イメージや rootfs のスキャンを追加する場合は、Wolfi・Chainguard の NC 条件（商用目的に使えない）を人が判断してから有効にする。
- DB 全体の扱い：Trivy の DB は一つの取得物だが、内容は上の源ごとに条件が違う。DB を再配布しない限り、内部用の診断では表示義務の範囲で足りると読める（推定）。

### 5.4 KEV・NVD・CVE・CVSS

- KEV（cisa.gov/sites/default/files/licenses/kev/license.txt；WebFetch）："The KEV database is distributed under the Creative Commons 0 1.0 License." "...information provided at any 3rd party links included in the KEV database are bound by the policies and licenses of those 3rd party websites." "Use of the information does not authorize you to use the CISA Logo or DHS Seal, nor should such use be interpreted as an endorsement by CISA or DHS."
- CISA の知的財産ポリシー（cisa.gov/intellectual-property-policy；WebFetch）：CISA の公式ロゴなどの標章は、事前の書面による申請と許可が必要（licensing@cisa.dhs.gov）。URL の一部として標章を使う申請は却下される。
- NVD：NIST の著作権ページ（nist.gov/open/copyright-fair-use-and-licensing-statements-srd-data-software-and-technical-series-publications；WebFetch）："Data/works created by NIST employees that are not covered by the Standard Reference Data Act are subject to 17 U.S.C. §105 and generally are not subject to copyright protection within the United States." "NIST data or other works may be subject to copyright protection in foreign countries." → 米国内では原則として保護外、ただし外国では保護の余地。日本での扱いは人（法務）が判断する。
- NIST の一般条件（nist.gov/disclaimer；WebFetch）："information presented on NIST sites are considered public information and may be distributed or copied"（著作権表示のあるものを除く）。"Use of appropriate byline/photo/image credits is requested."。"it does not imply recommendation or endorsement by NIST."
- NVD 固有の利用条件（nvd.nist.gov）は、ページを静的に取得できず、何度試してもタイトル（"NVD - Home"）だけだった。検索結果の要約では、NVD のデータを使うアプリに「NVD による推奨・認証ではない」旨の表示を求める記載があるとされるが、原文は未確認。API 利用者だけに適用されるかも未確認。
- NVD API は poc から直接呼ばれていない。Trivy DB 経由の NVD 由来データは、NVD 固有の規約ではなく、NIST の一般条件と Trivy DB の上流条件の範囲で扱う（法的判断は人）。
- CVE（CVEProject/cve-website の src/views/Legal/TermsOfUse.vue。CVE Program の公式サイトのソース）：「CVE Usage: MITRE hereby grants you a perpetual, worldwide, non-exclusive, no-charge, royalty-free, irrevocable copyright license to reproduce, prepare derivative works of, publicly display, publicly perform, sublicense, and distribute Common Vulnerabilities and Exposures (CVE™). Any copy you make for such purposes is authorized provided that you reproduce MITRE's copyright designation and this license in any such copy.」→ 表示義務：コピーに MITRE の著作権表示とこのライセンスを含める。ライブ版（cve.org）との一致は未確認。
- CVSS（FIRST、CVSS v4.0 仕様書；WebFetch）："FIRST owns all rights and interest in CVSS, it licenses it to the public freely for use, subject to the conditions below." "FIRST does, however, require that any individual or entity using CVSS give proper attribution, where applicable, that CVSS is owned by FIRST and used by permission." "FIRST requires as a condition of use that any individual or entity which publishes CVSS data ... provides both the score and the vector string so others can understand how the score was derived."

### 5.5 GPL の出力と内部利用（FSF の GPL FAQ；WebFetch）

- GPLOutput（出力）："In general this is legally impossible; copyright law does not give you any say in the use of the output people make from their data using your program." "So the only way you have a say in the use of the output is if substantial parts of the output are copied (more or less) from text in your program." → Wapiti・testssl・Nikto のコードの出力は、プログラムの文言を大量に複製しない限り GPL の対象外と読める。ただし Nikto の出力は DB 由来の文言を含むため、DB の条件（§5.1）が別に適用される。
- InternalDistribution（組織内の複製）："No, in that case the organization is just making the copies for itself." "However, when the organization transfers copies to other organizations or individuals, that is distribution." → 内部実行は配布にあたらない。poc の一式を外部の業者へ渡すと、配布にあたる。
- DoesTheGPLAllowMoney："Yes, the GPL allows everyone to do this." → 有償での販売は GPL で禁じられていない。

### 5.6 ZAP の名称と OWASP の表示

- ZAP：zaproxy.org（WebFetch）の正式名称は "Zed Attack Proxy (ZAP)"。ページは "by Checkmarx" と表示し、"ZAP is an independent Open Source project" と記す。OWASP の語はページに無い。ライセンスは同ページに記載なし（GitHub API と ZAP.app の license/ では Apache-2.0）。README の「OWASP ZAP」は、正式名称に合わせて変更を提案する。
- OWASP の商標（owasp.org/www-policy/operational/mark-usage-guidelines；WebFetch の抽出）："NO USE IN COMPANY NAMES"（OWASP の語を、会社名・製品名・サービス名に使わない）。"NO MISREPRESENTATION AS TO MEANING"（OWASP が特定の会社や製品を推奨すると示唆しない）。"ATTRIBUTION"（OWASP の商標・ロゴを示すマーケティング資料などには、OWASP がそれを所有する旨の表示が必要）。撤回の規定は、このページには無い（権利は署名した契約に基づくとされる）。
- Juice Shop の名称を報告書に書くのは、検証対象の名称としての参照に限る。営業資料で使うなら、推奨と誤解させない表示と、商標の表示を人が確認する。

### 5.7 Wapiti の依存（METADATA の License 欄）

- LGPL：ldap3（LGPL v3）、browser-cookie3（lgpl）
- MPL-2.0：certifi、publicsuffix2（MIT and MPL-2.0）
- そのほかは MIT、BSD、Apache-2.0、PSF-2.0、ISC など。
- 今回は内部実行のみで再配布しない。依存の LGPL が問題になるのは、再配布のときである。

### 5.8 Retire.js の取得先と外部 API

- 既定の取得先：https://raw.githubusercontent.com/RetireJS/retire.js/master/repository/jsrepository-v5.json（lib/cli.js:91）。キャッシュは poc の cacheDir。
- 外部 API：api.osv.dev と api.deps.dev への問い合わせは --includeOsv のときだけ（lib/scanner.js:56-57、depsdev.js）。poc の呼び出し（src/modes.mjs:112）は --path、-v、--outputformat json、--outputpath、--cachedir、--exitwith 0 のみで、--includeOsv を含まない。現行のコードでは、これらの API へ送信しない。
- ライブラリの検出結果（名前と版）を外部 API へ送るのは、--includeOsv を付けたときだけ。その場合は、README の「対象の情報は送らない」に反するので、別承認が要る。
- repository/README.md（47 行）は、提出手順と jsrepository-master.json の書式を説明するだけで、データの利用条件は述べていない。LICENSE.md（Apache-2.0）と NOTICE.md（Copyright 2018 Erlend Oftedal）が、リポジトリ全体の条件。データも同じ条件と読むのが妥当（推定）。

### 5.9 Nuclei のクラウド機能

- README は、クラウド版を「Nuclei OSS の上に作られた、企業向けのクラウドサービス」と説明する。poc のコマンドはクラウド機能を指定していない（-ni、-duc、除外タグのみ）。

## 6. 取得できなかったもの（未確認の一覧）

- cirt.net/Nikto-Licensing（404）。商用ライセンスの条件、料金、手続き、サービスや報告書への利用、スキャン結果の扱い
- NVD 固有の利用条件（nvd.nist.gov の本文を取得できず。/developers、/developers/request-an-api-key、/general/faq-sections/general-faqs、/developers/terms-of-use などすべてタイトルのみ）
- CVE のライブ版（cve.org）との一致（ソースでは確認済み）。CNA ルール v4.0 の PDF は本文を抽出できず
- Mediowl（A4 と A6 の検索で特定できず。公式 URL の提示が必要）
- Mozilla の公開 API（v1）の利用条件と終了時期（A4 の範囲外）
- 保存済みの HTTP Observatory 結果の作成経緯（ローカル。人の確認）
- Nikto の著作権者名（3 通り）
- Trivy DB の取得時の版（未実行）。Trivy の実行結果で、実際に使われた源の確認（§5.3）
- Web-Check の各 API の規約と料金（不採用）
- OSV の一括ダンプに含まれる源の一覧（ページでは特定できない）
- Alpine secdb・Ubuntu の一次資料（OSV の表示のみ）

## 7. 人の判断が必要な事項

- Nikto の DB 由来の文言を営業資料へ転載するか（保留を推奨。作者への商用ライセンスの要否と条件）
- Trivy のイメージや rootfs のスキャンを追加するか。追加するなら Wolfi・Chainguard の NC 条件を判断する（リポジトリ診断では関係しない想定）
- 保存済み HTTP Observatory 結果の作成経緯（確認まで削除・再実行しない）
- 営業資料への KEV の掲載（CC0 上は可。内部用に限る方針を維持するかは設計判断）
- NVD の掲載（NVD 固有の条件の確認後。米国外の著作権の余地の判断を含む）。CVE は表示義務（MITRE の表示とライセンス）を満たせば、条件上は可
- Nikto の著作権者の表記（3 通り）
- 営業資料で Juice Shop（OWASP）の名称を使うか
- Retire.js で --includeOsv を使うか（使うなら外部送信の承認）

## 8. メイン担当への反映案（README・DESIGN・RESUME）

- README §4「Trivy DB（Apache-2.0）」→「Trivy DB：コードは Apache-2.0。DB の内容は上流ごとの条件（リポジトリ診断では GHSA の CC BY 4.0 の表示、FriendsOfPHP の Unlicense、Node.js WG の MIT、NVD の NIST 一般条件。Wolfi・Chainguard は CC BY-NC-ND 4.0 で、イメージ・rootfs のスキャンを追加するときだけ関係する）」
- README §4「OWASP ZAP」→「ZAP（Zed Attack Proxy）」（zaproxy.org の正式名称。Apache-2.0）
- README §4 の Nikto：「公式パッケージの一部としてのみ配布可、Nikto 専用」に加えて「他のソフトウェア製品で使うには作者の商用ライセンスが必要（cirt.net/nikto）」を記載する。
- README §4 の Wapiti、DESIGN §3 の Wapiti：「GPL-2.0」→「GPL-2.0-or-later（ヘッダー）」
- README §4 の testssl、DESIGN §3 の testssl：「GPL-2.0」→「GPL-2.0-only（ヘッダーに or later の記載なし。brew と一致）」
- README §4 の HTTP Observatory：上流は deprecated で、GitHub 上は archived。後継は mdn/mdn-http-observatory（MPL-2.0）。simple は外部へ送らない（コード上）。保存結果の作成経緯は未確認として残す。
- README §4 と DESIGN §3 の KEV：「利用条件は未確認」→「CC0 1.0（KEV の license.txt）。CISA のロゴ・DHS の紋章は使わない」。RESUME「人の判断が残るもの」の KEV も更新する。
- README §4 のデータ源に、GHSA（CC BY 4.0）、FriendsOfPHP（Unlicense）、Node.js WG（MIT）、Wolfi・Chainguard（CC BY-NC-ND 4.0。イメージスキャン時のみ）、Alpine・Ubuntu（CC BY-SA 4.0。OSV の表示）を追記する。
- README §5 と DESIGN §2：Retire.js の既定の取得先（jsrepository-v5.json）と、--includeOsv を付けない（OSV・deps.dev へ送らない）ことを記載する。
- DESIGN §3 と RESUME の Nikto：「商用利用の方針は未確認」は、§5.1 の内容（cirt.net/nikto の記載）に更新する。

## 9. ossTable の文言案（src/render.mjs。A6 が所有するため、A4 は編集しない）

現在の列は「ツール／版／ライセンス」の 3 列。内部用の報告書で、renderSimpleReport と renderFindingsReport の 2 箇所から呼ばれる。案：

| ツール | 版 | ライセンス |
|---|---|---|
| Retire.js | 6.1.2 | Apache-2.0 |
| HTTP Observatory（既存結果の参照） | 0.9.3 | MPL-2.0。上流は deprecated で archived |
| ZAP（Zed Attack Proxy） | 2.17.1 | Apache-2.0 |
| Nuclei | 3.11.1 | MIT |
| Nuclei テンプレート | commit b26700f | MIT |
| Wapiti | 3.2.3 | GPL-2.0-or-later |
| Nikto | 2.6.1 | コードは GPL-3.0-only。DB は Nikto の中でのみ使用・配布できる。他のソフトウェア製品で使うには作者の商用ライセンスが必要（条件は確認中） |
| testssl.sh | 3.3dev | GPL-2.0-only |
| Trivy | 0.77.0 | Apache-2.0（コード）。DB の内容は下表の上流ごと |
| OWASP Juice Shop（検証対象） | 20.5.0 | MIT |

データ源の案（別表）：

| データ源 | 版・取得 | 条件 |
|---|---|---|
| Trivy DB | 取得時の版（実行時に記録） | 上流ごと。リポジトリ診断では GHSA は CC BY 4.0（表示）、FriendsOfPHP は Unlicense、Node.js WG は MIT。イメージスキャンを追加する場合は Wolfi・Chainguard の CC BY-NC-ND 4.0（非営利、改変不可）を別途判断 |
| CISA KEV | 公開 JSON（取得日時を記録） | CC0 1.0。CISA・DHS のロゴは使わない。推奨と誤解される表示はしない |
| Retire.js 脆弱性データ | 取得時の版（既定の取得先を記録） | リポジトリの Apache-2.0 に含まれると読める（推定） |
| NVD | 取得時 | NIST の一般条件（公開情報。出典表示を依頼。米国外では著作権の余地あり）。NVD 固有の条件は未確認 |
| CVE | 取得時 | MITRE の表示義務（著作権表示とライセンスをコピーに含める） |
| CVSS | 取得時 | FIRST の出典表示と、公表時のベクトル文字列の併記 |

注記の案：「ライセンスは 2026-12-12 時点の LICENSE・COPYING と、公式サイトの記載に基づく。データ源の条件は別表。商用利用の判断は人が行う。」

## 10. 付録：確認したファイル・版・コミット

- securi/tools/nikto：HEAD 312645d（2026-08-15）。program/nikto.pl の version 2.6.1。COPYING、COPYING.LibWhisker、program/databases/db_options（頭書き）、program/nikto.conf.default。
- securi/tools/testssl.sh：HEAD f14f661（2026-11-25）。VERSION 3.3dev。LICENSE（GPL v2）。
- securi/tools/nuclei-templates：HEAD b26700f（2026-12-12 03:09 UTC）。LICENSE.md（MIT）。
- securi/tools/juice-shop：HEAD 9fdb1f8（2026-12-08）。package.json の version 20.5.0。LICENSE（MIT）。
- securi/tools/retire：node_modules/retire の version 6.1.2、license Apache-2.0。lib/cli.js（既定の取得先）、lib/scanner.js（--includeOsv の分岐）、lib/depsdev.js。
- securi/retire.js：LICENSE.md（Apache-2.0）、NOTICE.md、repository/README.md。
- securi/http-observatory：LICENSE（MPL-2.0）。httpobs/__init__.py の VERSION 0.9.3。
- securi/web-check：LICENSE（MIT）。HEAD d7b2ea8（2026-12-02）。
- securi/tools/wapiti-venv：wapiti3-3.2.3.dist-info の METADATA と licenses/LICENSE（GPL v2 全文）。wapitiCore のヘッダー（or later）。
- /Applications/ZAP.app：CFBundleShortVersionString 2.17.1。Contents/Java/license/ に同梱の各ライセンス。
- /opt/homebrew/Cellar：nuclei 3.11.1（LICENSE.md、MIT）、trivy 0.77.0（LICENSE、NOTICE。Apache-2.0）。
- aigent-ace-theme のリポジトリ（内部診断の範囲）：composer.lock、package-lock.json、aigent-ace-seo-platform/pnpm-lock.yaml、requirements-analytics.txt、requirements-analytics-dev.txt、gbizinfo-research/requirements.txt（find で確認）。
- GitHub API（gh）：license と repos のメタ（zaproxy/zaproxy、projectdiscovery/nuclei、projectdiscovery/nuclei-templates、wapiti-scanner/wapiti、sullo/nikto、drwetter/testssl.sh、aquasecurity/trivy、aquasecurity/trivy-db、juice-shop/juice-shop、RetireJS/retire.js、mozilla/http-observatory、mdn/mdn-http-observatory、google/osv-scanner、Lissy93/web-check、cisagov/kev-data（最新コミット 1f882a9b1）、github/advisory-database、chainguard-dev/vulnerability-scanner-support、FriendsOfPHP/security-advisories、nodejs/security-wg、CVEProject/cve-website の TermsOfUse.vue）。
- Web（WebFetch・WebSearch、2026-12-12）：cirt.net/nikto、cisa.gov の license.txt と intellectual-property-policy、zaproxy.org、gnu.org の GPL FAQ、trivy.dev（脆弱性のデータ源、Connectivity・OCI Databases）、google.github.io/osv.dev/data、chainguard.dev/legal、nist.gov/disclaimer、nist.gov/open の著作権ページ、first.org の CVSS v4.0 仕様書、owasp.org の mark-usage-guidelines、creativecommons.org の by/4.0。取得できなかった：cirt.net/Nikto-Licensing（404）、nvd.nist.gov（本文なし）、cve.org の Terms of Use（本文なし。ソースで代替）、Mediowl（検索で特定できず）。

## 11. r2 の追記（2026-12-12、担当 S7）

### 11.1 方法

- ネットワークからの取得は 1 回だけ：psbl.org/howto/（WebFetch。抽出した文言で、原文との照合は人が行う）。
- そのほかはローカルの一次資料で確認した。
  - LICENSE・NOTICE の本文。
  - clone のファイル構成：securi/retire.js、HEAD 432538543ac1、2026-12-11。
  - Dockerfile.basic の同梱一覧。
- A4 v1.1 と主担当の記録から引き継いだ項目は、「r2 で再取得せず」と書く。

### 11.2 利用中の OSS・データの状態

| 対象 | 使う場所 | 条件（要点） | 状態 | 根拠 |
|---|---|---|---|---|
| Retire.js の脆弱性データ（jsrepository-v6.json の投影） | Cloud Run のイメージ（retire-projection.json） | リポジトリ直下の LICENSE.md（Apache-2.0）が全体に適用される。repository/ に別の条件のファイルは無い。投影には数値の範囲・ライブラリ名・CVE ID だけを取り出す。LICENSE-Retire.md と NOTICE-Retire.md（Copyright 2018 Erlend Oftedal）を同梱する | 確認済み（リポジトリの条件として）。§3 の「推定」を更新 | securi/retire.js の LICENSE.md・NOTICE.md・ファイル構成；Dockerfile.basic 12 行；deploy/cloud-run/README.md「拡張診断のビルド」 |
| CISA KEV（投影） | Cloud Run のイメージ（kev-projection.json：CVE ID と版、元データのハッシュ） | CC0 1.0。CISA のロゴ・DHS の紋章を使わない。推奨と解釈される表示をしない | 確認済み（A4 §3・§5.4。r2 で再取得せず） | §5.4 |
| endoflife.date（投影） | Cloud Run のイメージ（eol-projection.json と LICENSE-endoflife.date.txt） | 同梱のライセンス本文は MIT（Copyright 2020 endoflife.date contributors） | ライセンス本文は確認済み（r2 でローカルの本文を読んだ）。API のデータにこの MIT が適用されることは、主担当の判断（WEB-AUDIT-COMPARISON.md の出典 discussions/5254）。r2 では原文を再取得していないため未確認 | data/eol/LICENSE-endoflife.date.txt |
| Feodo Tracker（abuse.ch） | 任意の端末内照合。Cloud Run のイメージには含めない | abuse.ch 利用規約 §3.4 で CC0 | 主担当が確認（RESUME.md「IP掲載照合の検証」）。r2 で再取得せず | RESUME.md |
| PSBL | 端末内照合だけ。Cloud Run には含めない | 公式ページの記載："Anybody is free to use PSBL."、"The DNSBL can be rsynced as a plain text file."。再配布、商用サービスでの提供、問い合わせ量の制限、料金の記載は無い | 利用は確認済み（公式ページの記載）。再配布と、商用サービスで結果を提供することの可否は未確認 | psbl.org/howto/（WebFetch、2026-12-12） |
| Node.js（Cloud Run のベースイメージ node:22-slim、digest 固定） | Cloud Run | Node.js 本体は MIT。同梱の第三者部品は LICENSE に列挙された各条件 | 本体の MIT はローカルの Node.js 26.9.0 の LICENSE で確認。イメージの 22 系の LICENSE そのものと、Debian の各パッケージ（GPL を含む）の条件の一覧は未確認 | ~/.nvm の node v26.9.0 の LICENSE；Dockerfile.basic 1 行 |
| Nuclei・テンプレート・ZAP・Wapiti・testssl.sh・Trivy・Juice Shop | ローカルの CLI（detail・tls・internal）。Cloud Run には含めない | §2 のとおり | 確認済み（A4 §2。r2 で再取得せず） | §2 |
| Nikto | ローカルの CLI の detail だけ（オプトイン）。Cloud Run には含めない | コードは GPL-3.0-only。DB は Nikto のパッケージの中でのみ使用・配布でき、他のソフトウェア製品での使用には作者の商用ライセンスが必要 | 商用ライセンスの条件・料金は未確認（§5.1、§6。r2 で再取得せず） | §5.1 |

### 11.3 詳細診断ツールを Cloud Run に入れる場合の論点（完成指示 §4 に対応）

- 現行の Cloud Run のイメージには、どの診断ツールも入れていない。test/S7-active-scope.test.mjs が Dockerfile.basic の同梱一覧で固定している。
- 仮に入れる場合の論点（法的な判断は人が行う）
  - 自社のプロジェクトの Registry に置いて自社で実行するだけなら、組織内の複製として扱える読み方がある（§5.5、FSF の GPL FAQ）。
  - イメージを第三者に渡すと配布になる。Wapiti（GPL-2.0-or-later）と testssl.sh（GPL-2.0-only）は、ソースの提供が要る。
  - ネットワーク越しに結果だけを提供する場合の扱いも、人が判断する。
- Nikto の DB：公式パッケージの外では使えない。他の製品での使用には商用ライセンスが要る。イメージに入れない。営業用途に使わない。
- Trivy の DB をイメージに焼き込む場合：内容は上流ごとの条件に従う（§3・§5.3）。
  - GHSA は CC BY 4.0 で、表示が要る。
  - OS パッケージを走査する場合は、Wolfi・Chainguard の CC BY-NC-ND 4.0 が関係する。
- 資源と費用の見積りは research/cost-model-r2.md §4。結論は「Cloud Run に置かない」。

### 11.4 Nikto を営業用途から除外できているか（r2 の確認結果）

| 経路 | 結果 | 根拠 |
|---|---|---|
| 詳細診断の既定の工程 | 除外されている。CLI の既定も nuclei,wapiti,zap | src/modes.mjs の DEFAULT_LAB_TOOLS；bin/diagnose.mjs；test/S7-active-scope.test.mjs |
| Wapiti の nikto モジュール（Nikto の DB を使う） | 使っていない | src/modes.mjs の WAPITI_MODULES；同テスト |
| Cloud Run のイメージ | 含めていない | Dockerfile.basic；同テスト |
| 営業資料の検証環境の節（src/sales.mjs の salesLabFromDetail） | **除外されていない**。Nikto だけが出した指摘も、区分ごとの件数に数える（r2 で再現） | 本番コードからの呼び出しは無く、テストだけが呼ぶ。修正案は S7 の報告（scratchpad/final/S7-report-r2.md） |
| 内部報告書の OSS 表（src/render.mjs 153 行） | Nikto の文言が §5.1 より古い（「商用利用の方針は未確認」） | §9 の文言案 |

結論：Nikto を営業用途から除外できているのは、既定の工程・Wapiti・イメージの 3 経路まで。営業資料の関数は修正が済むまで「除外を確認できた」と扱わない。

### 11.5 未確認（r2 時点）

- PSBL：再配布の可否と、商用サービスで結果を提供することの可否。公式ページに記載が無い。運営者への確認が必要。
- endoflife.date：API のデータへの MIT の適用（r2 では原文を再取得していない）。
- Cloud Run のベースイメージ：22 系の Node.js の LICENSE と、Debian の各パッケージの条件の一覧。
- §6 の未確認の項目（Nikto の商用ライセンス、NVD 固有の条件、CVE のライブ版ほか）は変わっていない。
