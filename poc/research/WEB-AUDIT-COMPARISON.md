# Web 簡易診断と参考画面の比較

比較対象は提供された coremeo-check の FireShot PDF と Mediowl の結果 PNG。撮影時の機能・画面を設計参考として記録する。ユーザー指定により、競合との検出精度の比較は完了条件から除外した。

| 分野 | 参考画面 | Cloud Run 用新版 | 残る差 |
|---|---|---|---|
| HTTP ヘッダー | coremeo-check に応答ヘッダー評価 | HSTS、CSP、nosniff、Referrer-Policy の観測・基準・対策 | CSP は有無と構成名を確認。ブラウザでの適用確認は未実施 |
| HTTPS 転送 | coremeo-check に HTTPS 転送 | HTTP HEAD で同じ登録ホストの HTTPS 転送を確認 | 転送先と転送チェーンは未確認 |
| SSL・TLS | coremeo-check に証明書期限・発行元・信頼性、最大2接続先 | 検証済み公開 IPv4 一つの証明書・期限・発行元・合意した TLS | 別IP・旧暗号・失効状況は未確認 |
| メール認証 | coremeo-check に SPF・DMARC・DKIM。Mediowl に SPF・DMARC | SPF・DMARC、登録済み DKIM 最大3セレクタ | セレクタ推測・親ポリシー継承・実メール署名は未確認 |
| CMS | 両者に WordPress 公開情報。Mediowl はプラグイン名・版も表示 | 公開HTMLの WordPress の痕跡 | 同一オリジンのプラグイン静的参照は推定。実ファイルと全体像は未確認 |
| JavaScript・CVE | Mediowl に既知・悪用確認済み・サポート終了の集計 | 静的参照名から推定した版と Retire.js の CVE 候補照合 | JS 実体・コード指紋・動的依存・パッチは未確認。版の確定や網羅的な CVE 照合は未実施 |
| 混在コンテンツ | coremeo-check にトップページの結果 | 公開HTMLの静的な HTTP 資産参照。未公開のローカル改善版は img・picture の srcset も対象 | CSS 内部・動的 DOM・他ページ・ブラウザーが選択した画像は未確認 |
| ブラックリスト | coremeo-check に PSBL | PSBL は端末内照合。別途 CC0 の Feodo Tracker 推奨リストをローカル実装で任意照合 | PSBL の再配布許諾は未確認。Feodo はメール評判と用途が異なり、取得した公式データは2026-03-04更新で鮮度不足。Cloud Run 版は未照合 |
| 等級と根拠 | coremeo-check に S・7/8分野・レーダー・対策段階。Mediowl に A/98・件数 | S〜D、分野別点数、採点分母、レーダー、件数、P1〜P3、観測値・出典・改善方法 | 他社と異なる判定基準。対策段階やサポート終了集計は未実装 |
| HTML・PDF | 結果保存の導線を確認 | 同じ採点値・件数・分野バー・レーダー・根拠 | PDF の日本語 CID フォントはビューアーの代替表示に依存 |

| CISA KEV・EOL | Mediowl に悪用確認済みとサポート終了の件数 | CVE候補を CISA KEV に照合。EOL は jQuery・Vue・Bootstrap の系列を照合 | ホストの悪用有無、全製品の EOL、契約固有のサポートは未確認 |
| Cookie・外部スクリプト・DNS | Mediowl に外部読み込みと主な通信先の所見 | HTTPS ルートで受信した Cookie 属性、静的な外部スクリプト参照件数、公開 DNS | Cookieの用途、認証済みページ、スクリプト実行、動的読込は未確認 |

## 品質と運用の比較

| 観点 | Mediowl PNG | coremeo-check PDF | 本ツール |
|---|---|---|---|
| 検出精度 | 比較可能な正解データ・誤検出率の記載は確認できず | 評価範囲と基準は表示。誤検出率は確認できず | 合成ケースで検証。実行観測は許可済み自社の1ホストで、一般化できない |
| 情報量・判定根拠 | 対策・構成・版・件数を簡潔に表示 | 評価基準版・範囲・所見を分野ごとに表示 | 観測値・出典・判断条件・優先度・再確認方法を報告 |
| UI／UX | PDF導線と総合評価の後に対策・結果 | 入力から総合評価・レーダー・分野別詳細 | 入力画面と結果画面に分離。進捗・採点分母・グラフ・再診断 |
| PDF品質 | PNGにはPDF導線を表示。実物は未提供 | この添付は FireShot キャプチャ。製品PDFの比較は未実施 | 日本語のベクター文字とグラフを生成。ビューアーのフォント代替の影響あり |
| 速度 | 同じ対象・時点の計測なし | 同じ対象・時点の計測なし | Linuxローカル実測あり。Cloud Run のコールドスタート未測定 |
| 安全性 | 実装・接続制限は未確認 | 実装・接続制限は未確認 | 完全一致の許可ホスト、公開 IPv4 固定、転送非追従、Basic 認証、利用者ごとの結果隔離 |
| 運用費用 | 実運用費は未確認 | 実運用費は未確認 | DB・有料APIの追加なし。Cloud Run は無料枠共有、使用量次第で課金 |

## データと費用

Retire.js の既存スナップショットを使用。安定版の数値範囲、対象ライブラリ名、CVE ID だけを抜粋し、例外条件付き範囲、プレリリース、第三者説明とリンクは除外。コミット・元ファイルの SHA-256 を記録し、LICENSE・NOTICE をイメージに同梱する。 [Retire.js LICENSE](https://github.com/RetireJS/retire.js/blob/master/LICENSE.md) · [NOTICE](https://github.com/RetireJS/retire.js/blob/master/NOTICE.md)

公開HTMLは非圧縮・UTF-8の完全な応答に限り512 KiBまで解析。外部資産・転送先への接続は行わない。DNS 2.5秒、HTTPS 5秒、HTTP 3秒。HTTP と HTTPS、メール TXT は並行処理する。

月1,000件・各15秒、1 vCPU・512 MiBを仮定すると15,000 vCPU秒と7,500 GiB秒。共有無料枠に余りがあれば追加CPU・メモリ費は0円、消費済みなら約0.38米ドル（150円/USDで約57円）。起動・追加リクエスト・転送・保管は別。実請求額と無料枠残量は未確認。 [Cloud Run 料金](https://cloud.google.com/run/pricing) · [Artifact Registry 料金](https://cloud.google.com/artifact-registry/pricing)


## OSS 採否とライセンスの境界

| OSS・データ | 上流の条件と用途 | 今回の扱い |
|---|---|---|
| Retire.js、CISA KEV、endoflife.date | Apache-2.0、CC0、MIT。元データの版・ハッシュ・帰属を記録 | 承認対象のローカル投影だけを配布。上流説明や外部リンク素材は収録しない |
| webappanalyzer・WhatWeb | GPL 系。技術指紋と公開応答を分類 | フィンガープリントと配布条件・精度を今後照合。現在は既存HTML解析で既知の手がかりだけ取得 |
| Web-Check・HTTP Observatory・Playwright | 外部照会・ランタイム・ブラウザー処理で用途が異なる | HTTP Observatory は参照、Playwright は画面検証。外部診断サービスには問い合わせない |
| GHSA・NVD | GHSA は CC BY 4.0。NIST 作成データと第三者レコード・API条項は別途確認 | 追加フィードを無断で配布しない。現行の候補照合は Retire.js の範囲 |
| testssl.sh | GPLv2。ローカル検証の過去記録134秒 | Cloud Run 側は既存 HTTPS 接続のみを観測。複数方式の能動試行は配布版に含めない |
| Nuclei・ZAP・Wapiti | MIT、Apache-2.0、GPLv2。テンプレート・追加DBは個別条件。詳細4ツールの過去ローカル実測334秒 | 公開診断のハンドラーから隔離。Wapiti の Nikto 由来 DB は利用条件を確認できるまで除外 |
| Trivy | Apache-2.0。DB v2の診断利用可、上流データ再配布は個別条件。内部診断の過去ローカル実測26秒 | 内部のマニフェストやSBOM向け。公開URLへの診断では利用しない |

一次資料: [webappanalyzer](https://github.com/enthec/webappanalyzer/blob/main/CONTRIBUTING.md) · [WhatWeb](https://github.com/urbanadventurer/WhatWeb/blob/master/LICENSE) · [CISA KEV](https://github.com/cisagov/kev-data/blob/develop/LICENSE) · [endoflife.date](https://github.com/endoflife-date/endoflife.date/discussions/5254) · [GHSA](https://github.com/github/advisory-database/blob/main/LICENSE.md) · [NIST データ条件](https://www.nist.gov/open/license) · [PSBL](https://psbl.org/howto/) · [testssl.sh](https://testssl.sh/#license) · [Nuclei](https://github.com/projectdiscovery/nuclei/blob/main/LICENSE.md) · [ZAP](https://github.com/zaproxy/zaproxy/blob/main/LEGALNOTICE.md) · [Wapiti](https://github.com/wapiti-scanner/wapiti#licensing) · [Trivy DB](https://github.com/aquasecurity/trivy/discussions/1652)

### 月間利用件数別の試算

1件あたり15秒、1 vCPU・512 MiB、米ドル150円、CPU 0.000024 USD/vCPU秒・メモリ0.0000025 USD/GiB秒を仮定。実測の平均値ではなく、冷起動や個別対象の遅延を見込んだ計画用の単純モデル。

| 月間診断 | vCPU秒 | GiB秒 | 共有枠が残る場合の追加 CPU・メモリ | 無料枠使い切り時の CPU・メモリ |
|---|---:|---:|---:|---:|
| 100件 | 1,500 | 750 | 0円 | 約6円 |
| 1,000件 | 15,000 | 7,500 | 0円 | 約57円 |
| 10,000件 | 150,000 | 75,000 | 0円 | 約568円 |

共有無料枠は毎月180,000 vCPU秒、360,000 GiB秒と200万リクエスト。実際は起動・認証失敗・進捗・転送・保存も考慮する。月100円の支出上限はクレジット控除前の概算で判定されるため、無料枠に余裕があっても停止し得る。 [Cloud Run 料金](https://cloud.google.com/run/pricing) · [Artifact Registry 料金](https://cloud.google.com/artifact-registry/pricing) · [支出上限](https://docs.cloud.google.com/billing/docs/how-to/budgets-spend-caps)

### 許可済み自社サイトでの実測

aigent-ace.com の公開ルートを Linux amd64 のローカルコンテナ（1 CPU・512 MiB）で1回評価した。診断と HTML・PDF 生成は 363 ms、プロセス CPU 時間159 ms、ピーク RSS 94,984 KiB。コンテナの非ループバックインターフェースは受信277,984 bytes、送信3,618 bytes。HTML 26,042 bytes、PDF 73,193 bytes。Cloud Run のコールドスタートや閲覧・ポーリングのトラフィックはこの測定に含まない。

採点は A・90点（採点対象10項目）で結果画面と PDF が一致。Cookie は対象応答で発行0件、WordPress プラグイン候補3件、外部スクリプト静的参照1件を観測。JavaScript の実体やライブラリ版はこの対象では未確認のため、CVE・KEV・EOL の該当有無を判定していない。

実測のような条件が仮に反復する場合、100／1,000／10,000件で対象側の受信は約28 MB／278 MB／2.78 GB。各PDFを1回配信すると約7.3 MB／73 MB／732 MB。請求に適用される転送方向・リージョンと、実際の請求枠を別途確認する。

### 本番確認

Cloud Run 拡張版 portfolio-00003-5mc で許可済み自社ルート1件を評価。処理1.08秒、フォーム送信から評価表示1.765秒。画面と A4 PDF 10ページで A・90点、採点対象10項目が一致。未認証の結果・HTML・PDF・進捗を拒否し、未登録 URL は送信前の対象検証で拒否。請求実績は未確認。

## さくらVPS向けの画面改修で反映した点

| 観点 | Mediowl | coremeo-check | Securiでの判断 |
|---|---|---|---|
| 最初の画面・操作 | 既存資料では短いURL入力から評価へ移動 | 管理対象の確認と3ステップの説明 | 2ページ構成を維持し、URL入力とモードの違いを最初の画面に集約 |
| 結果の情報設計 | 等級、検出件数、既知の脆弱性候補とサポート期限を表示 | 全体ランク、レーダー、色と文章で説明 | 等級、診断カバー率、重要度、先に改善する項目を同じ順に読める構成 |
| 改善の具体性 | 既存資料の製品別所見を参考 | 問題の説明、放置した場合の影響、依頼文 | 所見ごとの手順と条件付きの事業影響を共通モデルから画面・帳票に掲載 |
| 信頼性と範囲 | 製品の既知情報を短時間で照合 | 公開観測と判定範囲を説明 | 判定済み・未確認・対象外の母数、検出根拠、取得時刻、保存証跡の識別を表示 |
| スマートフォン | 既存資料では実機操作未確認 | 公式ガイドでPC・スマートフォン対応を明記 | 390px・320pxで表示、横方向のはみ出し、タップ可能な導線を検証 |
| 独自性 | 製品検出と既知情報の結果表 | 信号機式の状態、運用向け導線 | 同一所見をWeb・HTML・PDFで共有。許可対象限定、隔離再生を参考表示 |

比較元は既存の捕捉画像・PDFと公式説明。今回、競合に診断を送信していない。操作完了率や検出精度の優劣は未測定。 [Mediowlの発表](https://www.level-high.com/release_384063_1.html) · [coremeo-checkの公式利用ガイド](https://mintspark.co.jp/freesectool-cc-howto/)
