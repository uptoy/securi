# アドバイザリー・サポート・IP評判の評価基準

一次資料は2026年12月13日に閲覧。日付は版の公開日・ライフサイクル上の発表日など、意味が確認できるものだけを記載する。版番号のない運用ページは閲覧日を参照時点とする。下表の全項目は採点外（配点・重みなし）。

## 一次資料とSecuriでの位置付け

| 資料 | 版・日付と該当箇所 | 位置付け |
|---|---|---|
| [CVE Record Format](https://github.com/CVEProject/cve-schema/releases/tag/v5.2.0) | 5.2.0、CVE Recordのデータ構造 | CVE IDと影響製品情報の意味を確認する参考。SecuriはCVE JSONを取得・検証せず、投影済みアドバイザリーのIDを使用 |
| [NIST NVD General](https://nvd.nist.gov/general)・[Vulnerability Metrics](https://nvd.nist.gov/vuln-metrics/cvss) | 継続更新資料、Overview・CVSS enrichment | NVDによるCVEへのCVSS・CPE等の情報付与を確認。SecuriはNVDを自動照会・取込しない |
| [FIRST CVSS Specification](https://www.first.org/cvss/v4.0/specification-document) | CVSS v4.0（2023-11-01公開）、仕様書版1.2（2024-06-18）。Metric Groups、Qualitative Severity Rating Scale・表22、Vector String | 個別脆弱性の深刻度を記述する規格。SecuriはベクトルもCVSSも算出せず、設定の総合評価への換算もない |
| [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog)・[CISA公式データミラー](https://github.com/cisagov/kev-data) | 継続更新カタログ、catalogVersion・vulnerabilities[].cveID。実際に使った版日は帳票に表示 | 過去に悪用されたCVEの掲載をCVE IDで照合。対象サイトの悪用・被害・設定は判定範囲外 |
| [IPA・JVN](https://www.ipa.go.jp/en/security/vulnerabilities/jvn/about.html)・[JVN](https://jvn.jp/en/) | 継続更新、IPA公開2026年第3四半期報告は2026-11-18、JVN掲示の更新日は2026-12-11 | 国内の公表情報と対策の一次確認先。現行版はJVN・JVN iPediaを自動取込していない |
| [Retire.js](https://github.com/RetireJS/retire.js) | 同梱版はコミット固定URL・公開日・元データSHA-256を表示、JavaScriptライブラリのデータ | JavaScript版と影響範囲の照合用データ。CVE IDの照合候補を出す |
| [Vue 2公式EOL](https://v2.vuejs.org/eol/)・[Bootstrap 4公式EOL](https://getbootstrap.com/docs/4.6/end-of-life/)・[jQuery公式セキュリティ方針](https://github.com/jquery/jquery/security/policy) | Vue 2通常サポート終了2023-12-31、Bootstrap 3は2019-07-24、4は2023-01-01。jQueryはSupported Versions節で最新リリースを支持 | 公式の適用範囲と通常・延長サポートを確認する資料。現行EOL診断の直接データはendoflife.dateのローカル投影 |
| [nginx公式アドバイザリー](https://nginx.org/en/security_advisories.html)・[Apache公式アドバイザリー](https://httpd.apache.org/security/)・[WordPress公式ニュース](https://wordpress.org/news/) | 製品・リリース・個別CVEの適用版や修正版は各告知で確認 | 許可された製品提供元の例。ハッシュを検証した個別の手動レビュー済みデータが構成された場合のみ照合 |
| [PSBLの利用方法](https://psbl.org/howto/)・[Feodo Tracker](https://feodotracker.abuse.ch/blocklist/)・[Carpathian Threat Intelligence](https://carpathian.ai/threat-intelligence) | 運用ページ、PSBLはメール送信元用、Feodoはボットネット指令サーバー、Carpathianは自社インフラへの通信元観測 | 接続したIPv4と提供元が掲載したIPv4を完全一致で比較。掲載・未掲載の意味は各リストに限定 |

## 実装の項目別監査

| 項目ID・名前 | 対応資料・条項 | 現行判定・必要な証跡 | 未確認・対象外となる条件 | 整合性・推奨 |
|---|---|---|---|---|
| `cve-correlation` 既知のCVE照合 | Retire.jsのライブラリデータ、CVE Record Format 5.2.0 | 版名と影響範囲、プレリリース境界、除外を照合。本文版宣言・ハッシュとURL／名からの推定版を区別し、影響の候補を提示。元データの公開日とダイジェスト、実ファイルの版情報または公開参照が証跡 | データ未設定・45日超、版なし・範囲不明、配布元独自版・バックポート不明、照合上限超過は未確認。合致が0件でも一般的な安全判定はしない | 部分的に整合。CVEの識別子と版照合には使用できる。対象での悪用可能性、個別条件、パッチ、CVSSを推定しない。45日・入力上限はSecuri独自 |
| `product-cve-correlation` CMS・プラグイン・WebサーバーのCVE照合 | 提供元の製品別アドバイザリーの affected/fixed 情報 | ダイジェスト検証されたオプションの投影と公開の製品・版宣言を厳密な識別子と範囲で照合。明示的な修正版境界のみ出力 | 投影未設定時は診断経路から省略。45日超、版宣言の矛盾、根拠が資産ファイル名のみ、製品や版の不一致、マッチ0件は未確認 | 部分的に整合。提供元の情報を超えて修正版やCVSSを推測しない。範囲の上限と修正版は区別し、バックポートや構成までは評価しない |
| `kev-correlation` CISA KEV収載状況 | CISA KEV、catalogVersionとcveID | JavaScript照合候補と構成された製品照合候補のCVE IDをCISA KEV内で完全一致照合。カタログ版・ダイジェスト、照合候補が証跡 | 未構成・45日超・候補なし・配布元版不明・掲載候補0件では全体判定を未確認に維持。内部用帳票のみ扱う | 部分的に整合。収載はCVE単位の事実。対象での悪用確認やCVSSの代用には使わない。45日・日付の許容差・外部用出力制限はSecuri独自 |
| `eol` JavaScriptのサポート終了 | Vue、Bootstrap、jQueryの各公式方針、endoflife.dateの系列データ | jQuery・Vue・Bootstrapの安定版をローカル投影の最も詳細な系列に照合し、通常／セキュリティサポート状態と取得日・ダイジェストを記録 | 未設定・45日超・系列不明・プレリリース・配布元独自版は未確認。収録された終了フラグと公表期限が判定時のUTC日付に照らして矛盾する場合も未確認 | 部分的に整合。EOLは製品・版・提供元・サポート契約別に確認する。公式と照合できない古い投影や矛盾を根拠に断定しない |
| `blacklist` PSBL | PSBL How to use、Mail server節 | 管理者端末で取得したダイジェスト検証付きのリストと接続先IPv4を比較。取得から48時間以内 | リスト未設定・期限外・接続IP不明は未確認 | 独自基準。48時間は運用しきい値。Web接続先とメール送信元を混同しない |
| `blacklist-feodo` Feodo Tracker | Feodo Tracker Blocklist、推奨リスト | 推奨リストの公開更新から15分以内の完全なスナップショットと接続先IPv4を比較 | 未構成・取得失敗・不整合・古い・空・接続IP不明は未確認 | 独自基準。15分はSecuriの運用しきい値。対象ボットネットに関する掲載情報で、Webサイト全般の評判を推定しない |
| `blacklist-carpathian` Carpathian観測リスト | Carpathian Threat Intelligence Feeds、What is in the threat intelligence feed節 | ハッシュ検証済み　IPv4投影の生成から2時間以内に、接続先IPv4と掲載を比較 | フィードを構成しない診断では省略。古い・接続IP不明は未確認 | 独自基準。提供元自身への通信元観測に限定。単一リストの未掲載を安全と解釈しない |

**表の判断に含めないもの**　CVSSの数値と深刻度レンジ、NVDのCPE構成条件、JVNの独自識別子は、対応する出典がある場合の補足となる資料。現行ローカル投影に値がない場合は表示・採点しない。評価自体の100点や優先度をCVSSと読み替えない。
