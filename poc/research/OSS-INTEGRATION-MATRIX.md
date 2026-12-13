# OSS・照合データの統合状況

## Cloud Run の追加実測

| 実行経路 | 実行時に確認した範囲 |
|---|---|
| 公開読み取り系 `portfolio-aia-fe591a` | 100%配信。配信率0%の同一イメージで実サイトの A・91点、28/39項目判定済み、OCSP 照会先の記載なしを Web・HTML・PDF で照合。[実測](../out/cloud-ocsp-aia-u4ov9xbw/candidate.json) |
| OpenSSL `portfolio-crypto-fixture-00002-mpr` | IAM 限定。OCSP と CRL の正常・失効・不正 DER の合成6件を実行。実サイトの署名済み応答は未入手。[実測](../out/cloud-crypto-fixture-ya5dkpnp/check.json) |
| testssl.sh `portfolio-tls-protocol-fixture-00001-fkh` | IAM 限定。固定ループバックで TLS 1.2・1.3 を実測。実サイトの検査経路には未接続。[実測](../out/cloud-tls-protocol-uomm03n8/check.json) |
| Trivy `portfolio-trivy-config-00001-bl6` | IAM 限定。固定 Dockerfile を実検査し通過25件・指摘2件。[実測](../out/cloud-trivy-config-utwiqr8u/check.json) |
| Trivy `portfolio-trivy-sbom-00001-ss9` | IAM 限定。承認済みイメージアーカイブから CycloneDX 1.7・310件を出力。[実測](../out/cloud-trivy-sbom-5lxp41c_/check.json) |
| Trivy `portfolio-trivy-advisories-00003-cps` | IAM 限定。固定 SBOM と、公式配布タグからダイジェストを確定した有効期限付き DB を照合し、所見564件・公開CVE 304種を集計。[実測](../out/cloud-trivy-advisories-g61yyzhu/check.json) |
| Retire.js `portfolio-retire-archive-00001-phq` | IAM 限定。保存済みの同一オリジン JavaScript 16本を実行時に照合。固定データでの版・CVE候補は0件。[実測](../out/cloud-retire-archive-3gz6e9md/check.json) |
| Playwright | 利用者の指示により Cloud Run 統合は保留。動的 JavaScript・Cookie 判定は未確認。 |

2026-12-13 JST。共通イメージのマニフェスト、ローカルの名前付きイメージ、保存済み実行記録、リリース記録を照合した。**同梱・起動・結果・帳票・本番配信**は別々の到達点。合成入力で得た結果と、実サイトでの観測は行ごとに記載する。この棚卸しではツールを再実行していない。

## どのイメージで確認したか

| 区分 | 成果物と確認済みの状態 |
|---|---|
| 共通 Web・CLI 候補 | `portfolio-cloud-run:shared-engine-local`。OCI 索引 `sha256:b4ea33778cb51889ae1e3ccbe46ff987651f8b67f1f02588d6ed53c2a6904fde`、amd64 マニフェスト `sha256:a172728d7d1dac65c6a412b4d1288da0478c94324630637b301124210c413c27`。同梱31ファイル／22モジュール、非 root、1 vCPU・512 MiB。合成 HTTP の認証と HTML・PDF、同一イメージの CLI による自社サイトの公開設定を確認。候補の Web 起動と共通 CLI の実サイト結果を区別する。 |
| 現行本番 | `portfolio-r3-b0a50f`、通常配信100%。OCI 索引 `sha256:1802867053368b34c1b591687904b67c0822db68ec68e6a059823283b9f58f0e`。同じイメージの一時認証リビジョンで A・91点、判定済み28/39、71.8%、Web・HTML・PDF の一致を確認した。最終リビジョンは一時資格情報を削除した後の配信と拒否を確認済み。既存招待資格情報での再診断は未実施。 |
| 独立ローカル | `securi-browser-replay:local`、`portfolio-crypto-tools:local`、`portfolio-retire-tools:local`、固定ダイジェストの Trivy 0.77.0 を確認。固定リストの実行結果と、各コンテナの cgroup 値は別に記録した。 |

根拠は [共通イメージの検証](COMMON-ENGINE-VERIFICATION.md)、[リリース記録](R2-LIVE-VERIFICATION.md)、[再開時の状態](../../RESUME.md)、[保存されたマニフェスト](../out/common-engine-live-65poAY/engine-manifest.json)。

## 現行経路と独立ローカル工程

追加検証では、固定のブラウザーイメージと、証明書に対応付けた合成 CRL の結果を3形式で確認した。実サイトの TLS 記録への指紋不一致は拒否した。[合成 CRL の検証記録](../out/common-engine-live-65poAY/synthetic-bound-revocation/provenance.json) · [Cloud Run の隔離条件](CLOUD-PLAYWRIGHT-ISOLATION-20261213.md)

| ツール・機能 | 同梱・配布単位 | 起動・実行の証跡 | 結果と帳票への接続 | Cloud Run の状態 |
|---|---|---|---|---|
| 共通 Web・CLI（Node.js 22） | 共通候補に Web・CLI の入口と依存 | 合成 Web の認証・診断・帳票。共通 CLI で自社サイトの公開設定を測定 | HTTPS 200、A・91点、1,970 ms、27/38判定済み、71.1%。候補の測定条件では Carpathian と任意製品 CVE 投影を構成していない | 共通候補はローカル検証済み。通常配信は r3 |
| Unbound 1.17.1・DNSSEC | 共通候補と r3 に署名済み Debian パッケージ、IANA と照合したルート信頼アンカー | 非 root・ループバック待ち受け。再帰構成の自社 A 応答をローカルと本番で確認 | 自社 A は署名保護なし。転送構成で検証結果が得られなかったケースは未確認 | r3 の Web・HTML・PDF で DNSSEC の結果を確認 |
| Node.js TLS／標準 TLS 接続 | 共通候補と r3 の受動診断 | 自社の TLS 1.2・1.3 の接続成立を確認 | 合意した版と暗号、証明書チェーン・SAN・観測した期限を表示。古い版・暗号の網羅、失効の有無は未確認 | r3 の Web・HTML・PDF で TLS 1.2・1.3 を確認 |
| Retire.js 投影（Web） | Retire.js v6 原本からの承認済み投影、Apache-2.0 の LICENSE・NOTICE。CLI バイナリーは別 | 共通エンジンが公開 HTML と許可された自社静的 JS を照合。合成入力でも照合 | 条件を満たす候補を表示。実サイトでは公開版の確定に至らず、CVE・KEV・EOL は未照合 | r3 の通常経路で投影を使用する構成 |
| Retire.js 6.1.2 CLI | 独立 `portfolio-retire-tools:local` に固定 npm ロック、依存、v5 原本・ライセンスを同梱 | ネットワーク無効・512 MiB の非 root コンテナで CLI を起動 | 合成旧版だけから CVE ID 6件。直列実行の HTML・PDF に件数を反映 | CLI 実行と当該合成結果は本番経路の範囲外 |
| Playwright 1.57.0／Chromium | 独立 `securi-browser-replay:local`。共通イメージの外 | 非 root・ネットワーク無効で保存済み入力を再生。合成入力と取得済み自社公開HTMLの記録あり | 合成で実行時の要求・遮断・Cookie 属性を観測。参考表示を Web プレビュー・HTML・PDF で確認。実サイトのオンライン挙動や採点の根拠には使用しない | 本番でのブラウザー起動と再生は未実施 |
| OpenSSL／OCSP 検証 | 独立 `portfolio-crypto-tools:local` の検証バイナリー | ネットワーク無効の Linux で合成署名済み応答を検証 | 正常・失効・不正 DER を区別。実サイトは通常接続でステープルを観測せず、失効の有無は未確認 | r3 はステープル応答有無の表示まで。独立検証器と CA 照会は本番経路の範囲外 |
| OpenSSL／CRL 検証 | 同じ独立検証イメージの CRL バイナリー | ネットワーク無効の Linux で合成署名済み CRL を検証 | 非掲載・失効・不正 DER を区別。対象の有効な CRL を得ていない。分割条件・デルタ等に制約 | 独立検証器と CA 照会は本番経路の範囲外 |
| testssl.sh の保存証跡 | 既存のローカルツールと保存出力。共通イメージで実行するツールではない | 今回は保存済み結果の対象・日時・SHA-256 を検証。ツール自身を起動した記録は旧 PoC | 保存証跡による TLS 参考所見をオフライン帳票に表示。今回の診断時点の観測と区別 | 通常経路に詳細 TLS スキャナーは未同梱 |
| Trivy 0.77.0 構成検査 | 公式の固定ダイジェストを持つ独立ローカルイメージ | ネットワーク無効で Dockerfile を実検査。終了0は処理の完了 | 保存 JSON に2件。HEALTHCHECK 未定義、`PORTFOLIO_AUTH=basic` の警告。後者は方式名への検出で、資格情報が埋め込まれた証拠ではない | Cloud Run の対サイト診断・帳票の採点とは独立 |
| Trivy の依存関係・DB | 旧内部診断の CLI とキャッシュ。今回の構成検査とは別用途 | 旧内部実測の記録あり。今回の固定リストは構成のみ | 過去の依存所見は内部資料。DB の再配布は上流別条件が残る | 本番の公開 URL 診断に採用していない |
| Trivy／共通イメージの SBOM | 同じ固定 Trivy イメージと、ローカルの共通イメージアーカイブ | ネットワーク無効・512 MiB。初回は96 MiB の一時領域不足で失敗。メモリ上限を維持し、一時領域を320 MiBにして並列度1で再実行 | CycloneDX 1.7、310コンポーネントを保存。構成の棚卸しで、対象サイトの脆弱性判定ではない | 本番経路と独立 |
| Node.js HTML・PDF レンダラー | 共通候補と r3 に同梱 | 合成と実サイトの HTML・PDF を生成。r3 は認証済み Web 画面も確認 | 本番 r3 の3形式で確認。同梱 PDF 例と生成された実測レポートは別成果物 | r3 で提供中 |
| Chrome headless の旧 PDF 工程 | 旧 CLI の端末ツール | 旧 CLI の PDF 生成記録 | 旧帳票。現行通常経路の PDF エンジンとは別 | 本番通常経路の実行対象外 |

根拠は [共通検証](COMMON-ENGINE-VERIFICATION.md)、[Retire.js の独立検証](RETIRE-OFFLINE-ENGINE.md)、[ブラウザー隔離の仕様](../deploy/cloud-run/browser-replay/README.md)、[証明書検証の合成データ実測](../deploy/cloud-run/crypto-tools/README.md)、[旧 PoC の測定記録](../README.md)、[固定リストの結果](../out/common-engine-live-65poAY/serial-profile.json)、[Trivy 構成検査 JSON](../out/common-engine-live-65poAY/trivy-config.json)。

## 照合データと候補情報

| データ源 | 同梱・確認結果 | 帳票・Cloud Run |
|---|---|---|
| CISA KEV | 公式上流と固定投影を照合済み。2026.12.11 版、1,826件。共通候補・r3 の投影同梱の記録あり | 内部表示のみ。候補と照合できる版が実サイトにない部分は未照合 |
| endoflife.date | 公式入力と投影の照合済み。jQuery・Vue・Bootstrap の3製品23系列。共通候補と r3 の投影同梱の記録あり | 対応製品・版・鮮度の範囲でサポート情報を表示。実サイトの版を確定できない部分は未照合 |
| Carpathian | 対象を送らず取得した公開ファイルの IPv4 投影。本番 r3 に同梱した測定時点では未掲載。共通候補の記載実測では構成なし | r3 の Web・HTML・PDF で表示を確認。2時間の鮮度を超える投影は未照合。単一の観測リストであり総合的な安全やメール送信元の証明にはならない |
| Feodo Tracker | 履歴の公開原本では鮮度条件を満たさず。ローカルキャッシュの仕組みあり | 最新の観測データの照合は未確認。実サイトの安全評価に加算しない |
| PSBL | 許可された端末用投影のみ。配布条件・商用結果提供は保留 | 本番の照合データには含めない |
| 製品別 CVE（nginx 等） | 固定した提供元の範囲に限って投影を検証。r4 の合成入力で候補、実サイトで照合できる版なし | 共通候補では任意。r3 の本番実測へは加算しない |
| GHSA・NVD・OSV データ | 他ツール上流の場合と、独自取得・直接使用を区別。利用条件・帰属・範囲に残件 | 全件を直接追加する機能は保留 |

根拠は [KEV・EOL 出典](S2-data-provenance-20261213.md)、[Carpathian 出典](S3-carpathian-reputation-20261213.md)、[Feodo・PSBL 出典](S3-reputation-source-20261213.md)、[r4 の製品別照合](R4-SHARED-ENGINE-VERIFICATION.md)、[ライセンス整理](A4-licenses.md)。

## 現行の共通イメージに入らない比較・履歴ツール

| ツール | ローカル所持・現在の到達点 | 過去の実行・結果 | 帳票・本番 |
|---|---|---|---|
| Nuclei 3.11.1／テンプレート | 旧端末ツール・テンプレートの記録と保存出力の変換 | 旧検証環境の保存出力あり。現行固定リストでの起動は対象外 | 旧内部の統合所見。共通候補・本番は未同梱 |
| OWASP ZAP 2.17.1 | 旧端末インストールと保存出力の変換 | 旧検証環境の実行記録あり。現行固定リストでの起動は対象外 | 旧内部の統合所見。共通候補・本番は未同梱 |
| Wapiti 3.2.3 | 旧 Python 環境と保存出力の変換 | 旧検証環境の保存出力あり。現行固定リストでの起動は対象外 | 旧内部の統合所見。共通候補・本番は未同梱 |
| Nikto 2.6.1 | ローカル原本と保存出力。DB の利用・配布条件を保留 | 旧検証環境の記録あり。現行固定リストでの起動は対象外 | DB 由来の素材を営業向けから除外。共通候補・本番は未同梱 |
| HTTP Observatory 0.9.3 | 保存済み JSON、旧ローカル環境、名前付きローカルイメージを確認 | 保存結果の作成経緯と今回の起動は未確認 | 旧 CLI は保存結果を参照。共通候補・本番は未同梱 |
| Web-Check | 参考用チェックアウト | 第三者 API と対象情報の送信を伴う機能があり採用保留。現行実行の証跡なし | 帳票・本番に未接続 |
| WhatWeb・webappanalyzer | 技術指紋の比較資料。WhatWeb はローカルチェックアウトあり | 現行実行の証跡なし。共通エンジンは自前の静的判定を使用 | 外部ツールの検出結果は未接続 |
| OSV-Scanner | 比較のみ | 内部用途が Trivy と重複。外部送信・条件確認が残る経路は採用保留 | 帳票・本番に未接続 |

根拠は [旧 PoC の履歴](../README.md)、[Nuclei・Wapiti の記録](A1-nuclei-wapiti.md)、[ZAP・Nikto の記録](A2-zap-nikto.md)、[Trivy・TLS・Retire の記録](A3-deps-tls-retire.md)、[設計・安全性の確認](S7-report-r2.md)、[ツールの比較・ライセンス](WEB-AUDIT-COMPARISON.md)。
