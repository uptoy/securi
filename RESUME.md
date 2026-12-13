# 状態ファイル：aigent-ace.com 診断ツール（securi/poc）

> **履歴について:** このあとの先頭の節々は Cloud Run 時代（r2/r3）の履歴です。現在の本番はさくらVPSの [https://securi.aigent-works.com/](https://securi.aigent-works.com/) です。最新の状態は後段の「さくらのVPSでの再起動・独立診断検証」以降の節を参照してください。

## 共通イメージのローカル統合

- Cloud Run Sandbox の合成再生チェックを実装し、ローカル代替で起動・観測・異常時終了を検証。Cloud Run上の隔離・実行・課金は未確認。配信前検査はタグだけの測定を拒否する。通常配信は `portfolio-r3-b0a50f` の100%。[隔離の検証条件](poc/research/CLOUD-PLAYWRIGHT-ISOLATION-20261213.md)

- 専用イメージでの Playwright 実行と、保存した証明書に対応付けた CRL・OCSP の判定をオフライン帳票に接続した。合成 CRL で3形式・採点維持を確認し、実サイト証跡と不一致の指紋は拒否。Cloud Run Sandboxes Preview は実環境で未検証。[追加検証](poc/research/COMMON-ENGINE-VERIFICATION.md)

- 追加検証では Retire.js を専用イメージに同梱し、Retire.js・OCSP・CRL の直列実行をネットワーク無効の Docker に変更した。実行結果を HTML・PDF に保存し、共通 Web イメージ自体の CycloneDX SBOM も生成。Cloud Runへの反映は保留。[OSS・照合データの統合状況](poc/research/OSS-INTEGRATION-MATRIX.md)
- Web・CLI・Unbound の共通イメージを512 MiBでビルド・稼働。登録済み自社サイトはローカル実測 A・91点、1,970 ms。Retire.js CLI、Playwright、OpenSSL 検証、Trivy 設定検査を固定リストで個別に実行した。本番は `portfolio-r3-b0a50f` のまま。[構成・測定・保留条件](poc/research/COMMON-ENGINE-VERIFICATION.md)

## r4 診断エンジン共通化

- Web と CLI の診断エンジンと入力設定を共通化し、段階ごとの進捗を追加。ローカルLinux Dockerの実サイト診断は A・91点、1,495 ms、判定済み28/40、未確認11、対象外1。CMS・プラグイン・サーバー向け照合行を追加したため、旧版の39項目より分母が1増えている。
- 本番は `portfolio-r3-b0a50f`。オフラインの詳細 TLS とブラウザーはローカル統合検証済み。本番の詳細測定・ブラウザー実行は未統合のため r4 を未デプロイ。512 MiB、1 GiB、2 GiB の比較と保留項目は [r4 検証記録](poc/research/R4-SHARED-ENGINE-VERIFICATION.md) を参照。

## r3 の統合リリース

- `portfolio-r3-b0a50f` に通常配信100%。切り戻し先は `portfolio-recursive-3b0040`。認証した候補・正規URLで A・91点、28/39、71.8% と Web・HTML・PDF の一致を確認。最終リビジョンでは一時資格情報を除き、未認証とその一時資格情報をともに401で拒否することを確認した。
- Cloud Run は1 vCPU・512 MiB。既存510件合格。Playwright の実サイト公開HTML再生はネットワークを遮断したローカル Docker の記録で、本番の動的判定には入っていない。[実測・リリース記録](poc/research/R2-LIVE-VERIFICATION.md)

## r2 ローカル統合

- 2026-12-13 に `portfolio-recursive-3b0040` へ通常配信100%。同じイメージの一時認証リビジョンで、候補・正規URLから A・90点、24/37、64.9%、DNSSEC署名保護なしを確認。両方で Web・HTML・PDF が一致した。一時資格情報を除き、元の認証設定との完全一致と正規URLの未認証401を確認。切り戻し先は `portfolio-r2-lp-1213`。

- 最新候補は `portfolio-r2-recursive-1213`（Ready・配信0%）。Unbound のローカル Linux 再帰検証は自社サイトの A 応答を署名保護なしと判定。Cloud Run 上の最新候補は Basic 認証が401で、切り替え未実施。全510テスト合格。前候補の認証付きHTTPでは診断とHTML・PDFを取得済みで、転送DNS経由のDNSSECだけは検証結果を得られなかった。
- 追加候補 `portfolio-r2-trust-1213` は Ready・通常配信0%。ローカル実測62.2%（23/37）、A・90点。ローカル DNSSEC A 応答は未署名。候補の認証後診断と正規URL再診断は未確認で、通常配信は `portfolio-r2-lp-1213` 100%。[証跡](poc/research/R2-LIVE-VERIFICATION.md)
- カバー率改善候補 `portfolio-r2-coverage-1213` を配信0%でデプロイ。通常配信は `portfolio-r2-lp-1213` の100%。ローカル実測は37項目中22件判定済み、59.5%、A・90点。候補での認証後診断と正規URLからの再診断は未確認。[実測・リリース記録](poc/research/R2-LIVE-VERIFICATION.md)

- [診断項目と検証証跡](poc/research/R2-INTEGRATION.md) を参照。S1〜S7 の報告書は `poc/research/` に保管する。
- 2026-12-13 の本番反映・読み取り診断はユーザー承認済み。ローカルの Web フォームで自社サイトを2回診断し、A・90点と HTML・PDF を確認した。[実測・費用試算](poc/research/R2-LIVE-VERIFICATION.md)
- `portfolio-r2-lp-1213` は Cloud Run の通常配信100%。検証タグの Origin 不一致を修正し、招待制 LP を実装した。検証タグでログイン後に自社サイトを実測し、A・90点の結果画面・HTML・PDFを確認した。正規URLから認証後の再診断は未確認。切り戻し先は `portfolio-00005-6v2`。Cloud Monitoring は403だった。

## レビュー追加修正の本番反映

Cloud Run の portfolio-00005-6v2 に100%配信。全339テスト、Linux コンテナの78テスト、ネットワークなしの起動と Basic 認証を検証した。本番では未認証の結果・進捗・HTML・PDFが401、未登録対象は400、自社サイトの診断とPDF取得に成功。A・90点（10採点項目）、処理0.19秒。Muse 再レビューは利用枠上限で完了せず、ローカル検証と静的照合を判断に使用した。

## 再開時の確認

- Cloud Run の管理APIで `portfolio-00005-6v2` が稼働中で、配信比率100%であることを確認した。正規URLへの未認証のアクセスは HTTP 401。手元の全339テストも再実行して成功した。
- 本番での認証後の診断およびHTML・PDF取得は上記リリース時の実績。今回の再確認は配信状況と未認証の応答まで。
- Feodo は鮮度条件を満たすデータが未設定のため未照合。PSBL は再配布条件を確認できるまで端末内の照合に限定する。Cloud Run の実請求額と Muse の追加再レビューは未確認。
- 月100円は通知予算として記録されている。実請求額の強制上限としては扱わない。

## Muse 14体レビューの高優先度修正（ローカル）

検証用待ち受け、旧CLIの出力先・URL表示、ログ容量と環境変数、ロックの所有確認、結果保持、取得・出力失敗の区別、異なるオリジンの誤統合を修正。旧形式の残留ロックと PID 再利用時は安全側で待機する。Cloud Run への反映は未実施。

## Muse Code レビュー後の本番更新

Muse Code 1.4.28 に限定したソースと合成テストを渡してレビューし、取得済み所見を失う例外処理、資産参照の未解析扱い、照合データの検証、明示的な製品IDなどを修正。修正差分を再レビューしブロッカーなし。全327テスト、Linuxコンテナ74テストが成功。Cloud Run リビジョン portfolio-00004-vhg に100%配信。本番で Basic 認証、未登録URLの拒否、自社診断、HTML・PDF取得を確認。A・90点（10採点項目）、処理0.14秒、フォーム送信からPDF取得まで約1.83秒の1件実測。Feodo の鮮度を満たすフィードは構成せず、未照合表示。

## 接続失敗と部分結果（ローカル）

DNS取得失敗、HTTPS無応答、タイムアウトでは、取得できた公開DNSの所見を残す。Web側は未確認とし、総合等級を保留する。許可されないIPやプログラム上の異常は診断失敗として扱う。Cloud Run 本番は未更新。

## IP掲載照合の検証（ローカル）

Feodo Tracker 推奨リストの任意のオフライン照合を実装。abuse.ch 利用規約 §3.4 は Feodo を CC0 と明示。2026-12-12 に公式ファイルを取得したところ、提供元の更新は2026-03-04 14:28:39 UTC、掲載1件であり、鮮度ルールにより未照合となることを実データで確認。未照合の状態を安全判定に含めない。フィード本体は本番やイメージに追加していない。

## 比較範囲の変更と静的画像参照の改善

競合との検出精度比較は、ユーザー指定により実施対象から除外。機能構成と画面の比較資料は保持する。自社ツールの規則は合成HTMLで検証する。img と picture の srcset の混在参照をローカルで追加し、同一オリジンとパスで重複を除く。未知の候補が残る場合に「0件を確認」と判定しない。本番リビジョンは更新していない。

## Cloud Run 拡張版のリリース

最終承認後に portfolio-00003-5mc へ100%切り替え。Basic 認証、未登録 URL の拒否、認証なしの結果・HTML・PDF・進捗 API の拒否、認証後の診断と帳票生成を本番 HTTPS で確認。許可済み自社サイト1件の結果は A・90点（採点10項目）、処理1.08秒、ブラウザー操作から評価表示1.765秒。10ページのPDFと画面の採点が一致。全317テスト、Linux コンテナ64テスト。Cloud Run の請求実績は未確認。

## 公開設定監査の進捗（ローカル検証・未デプロイ）

- 公開情報から WordPress プラグインの静的な手がかり、Cookie 属性、合意した暗号スイート、MX・CAA、外部スクリプト参照を追加。Retire.js の候補に限った CISA KEV 照合と jQuery・Vue・Bootstrap の EOL スナップショットも追加。
- 許可済み自社ルート1件の Linux amd64 実測。Pod ではなくローカルコンテナ（1 CPU・512 MiB）。診断・HTML/PDF 生成 363 ms、CPU時間159 ms、最大RSS 94,984 KiB、コンテナIP通信の受信277,984 bytes・送信3,618 bytes。HTML 26,042 bytes、PDF 73,193 bytes。A 90点・採点10項目は画面とPDFで一致。
- Cloud Run 現行は Basic 認証の閲覧版。最小0・最大1、月100円の支出上限、Artifact Registry の直近2版保持、0:00停止・9:00再開は読み取り確認。デプロイ・課金設定の変更は未実施。
- 同等以上の検出精度は未立証。CVE・KEV・EOL は版候補が識別できた場合の限定照合。PSBL は端末用の割り当て済みスナップショット照合のみ、Cloud Run には配布しない。 [比較表、ライセンス、費用モデル](poc/research/WEB-AUDIT-COMPARISON.md)

## Web 簡易診断の強化（未デプロイ）

TLS、HTTPS 転送、公開 DNS、CMS・JS の手がかり、混在参照、Retire.js の CVE 候補照合を追加。ローカル Linux コンテナの実サイト確認は自社ドメインのみ。ブラウザー操作約0.9秒、プロセス最高 RSS 約96 MiB。画面と PDF は A（90点）、採点 10 項目で一致。Cloud Run 実環境は未検証。 [比較表](poc/research/WEB-AUDIT-COMPARISON.md)

## Web 簡易診断の追加（未デプロイ）

Basic 認証付きの `/` 入力画面と `/results/:id` 進捗・結果・HTML/PDF を実装。実環境の Cloud Run は閲覧版のまま。次回リビジョンは事前承認後に実際の登録対象と正規オリジンを指定して配布する。Chrome のローカル試験では合成応答を使用し、入力画面から結果画面への遷移、同じ画面での進捗表示、結果と PDF ダウンロードを確認した。

詳細診断の過去ローカル記録は4ツール約334秒。Cloud Run での実行・互換性・ピークメモリ・実費用は未検証。詳細診断は Web アプリの配布対象外。

## 現在の公開設定（Cloud Run時代・履歴）

- Cloud Run の閲覧サービスは Basic 認証に切り替え済み。IAP と Cloud Run Invoker IAM チェックを解除し、アプリ側で認証する。
- リビジョン `portfolio-00002-rcv`。本番 HTTPS のトップ、HTML、PDF すべてで GET・HEAD の匿名401、有効な資格情報200。誤パスワードは401。ローカルの全259テストも成功。
- 月100円の Cloud Run 支出上限、プロジェクト予算通知、最小0・最大1の構成。以下の IAP 記録は履歴。

## Cloud Run デプロイ結果

- 東京の `portfolio` に合成レポートのイメージをデプロイ。リビジョン `portfolio-00001-lb2` が Ready、トラフィック100%。最小0・最大1、IAP 有効、Cloud Run Invoker は IAP サービスエージェントのみ。
- Artifact Registry の `portfolio` リポジトリは有料の脆弱性スキャンを無効にして作成。ランタイムは専用サービスアカウント。
- 両 URL で匿名 PDF は IAP が遮断。IAP は OAuth クライアント未設定のため 502 を返す。初回の OAuth 初期化と招待者登録後にログインと認証後の HTML・PDF を再検証する。
- 月100円の Cloud Run 支出上限は CONFIGURED。対象プロジェクトの100円通知予算も設定済み。

## Cloud Run デプロイ前確認

- AIGENT ACE（`aigent-ace-1787626221131`）を gcloud で確認。JPY 請求先の対象プロジェクトに月100円の通知予算を作成し、実績50%・100%、予測100%を読み戻した。
- 東京、リクエストベース課金、最小0・最大1、直接 IAP を準備。ローカル linux/amd64 の IAP モードで HTML・PDF 200、匿名 PDF 401、全258テスト成功。
- Cloud Run・Artifact Registry API の有効化、イメージ登録、サービス作成、実招待の付与は最終承認前のため未実施。 [デプロイ手順](poc/deploy/cloud-run/README.md)

**当時の方針（履歴）**　閲覧先は Cloud Run を採用（現在はさくらVPSへ移行）。Mac で作成した合成レポートを認証付きで配信する。[Cloud Run 構成](poc/deploy/cloud-run/README.md)。ローカルで linux/amd64 イメージをビルドし、合成 JWT で HTML・PDF が 200、匿名 PDF が 401。全 257 テスト合格。外部デプロイは未実施。以下の M1 配信構成は従来案。

## 現行方針と公開前の状態

無料・招待制のポートフォリオを優先する。Cloudflare Tunnel＋Access と M1 Mac を使用し、閲覧対象は架空データの HTML・PDF に絞る。外部公開と Cloudflare の外部経路設定は別承認。下記の営業・診断検証記録は過去経緯として保存する。

- 閲覧アプリ、合成見本の生成、M1 用 LaunchDaemon テンプレートの手順は [配置手順](poc/deploy/README.md) に記載。
- Apple M3 の Node.js 26・ARM64 で全 257 テスト成功、失敗・TODO 0。合成 JWT の許可・拒否、PDF 直リンク、通信観測の終了競合、TLS WARN の3区分を検証。合成 HTML・A4 PDF の生成、PDF の根拠 ID 3件と日本語表示を確認。見本は `poc/out/portfolio-demo-20261212-194412/`。
- 実行端末は Apple M3。M1 は既知ホスト名の名前解決と既知 LAN 経路の SSH 接続が成立せず、実配置・再起動・スリープ復帰は未検証。
- Cloudflare の契約確認、招待と失効の実環境確認、全診断モードの実機動作と Docker のリソース上限は未検証。外部公開設定は未変更。

最終更新: 2026-12-12（完成指示の作業中）

この保存先は作業用の状態ファイルです（securi/ は親リポジトリで git 除外済み）。
ツールの使い方と仕様は securi/poc/README.md、設計の判断理由は securi/poc/DESIGN.md を参照。

## 完成指示（ユーザーの pasted_content id 4561）の進め方

- 指示書：scratchpad/final/brief.md（担当、所有ファイル、契約、完了の基準）。
- 担当 7 体（opus、effort max、並列）：S1 TLS、S2 詳細ツールと内部モード、S3 依存関係、S4 ライセンス（一次資料）、S5 評価・重複排除・精度、S6 報告書・営業資料、S7 ロック・安全性。報告は scratchpad/final/S1-report.md〜S7-report.md。
- 外部 AI へのコード送信は禁止（承認事項）。レビューは Claude のサブエージェントだけで行う。
- 同一ファイルの同時編集は禁止（所有表どおり）。主担当（メイン）は共有ファイル（src/normalize.mjs、test/safety-fixes.test.mjs、test/review-fixes.test.mjs、README.md、DESIGN.md、RESUME.md）だけを編集する。
- ライブ実行は、担当の作業が終わってから、主担当が直列で行う（承認済み：簡易、TLS 1 回、内部、詳細）。本番への能動的診断、第三者への診断、営業資料の送付・公開は禁止。

## 承認の範囲（人の指示、2026-12-12 の完成指示より）

- 検証環境のポート 3000 固定：承認（実装済み）。
- testssl の WARN：設定上の警告、診断処理の問題、判定不能を区別する（担当 S1）。
- CVSS・CISA KEV：内部報告書に掲載。営業向け報告書には掲載しない。
- Trivy：開発依存を診断対象に含め、本番依存と区別する（担当 S3、S2）。
- Nikto：商用利用条件が確認できるまで営業用途から除外（内部用の詳細診断には残す）。
- 自社の簡易診断・読み取り系 TLS の再実行、ローカル検証環境の詳細診断、自社リポジトリの内部診断：承認。
- 禁止（変えない）：本番の能動的診断、第三者サイトへの診断、営業資料の外部送付・公開、外部 AI への追加のコード送信。

## 決定事項（これまでの分）

- 検証環境は http://127.0.0.1:3000/ に固定。Juice Shop の版 20.5.0 を応答で照合（bin/diagnose.mjs）。
- ZAP の待ち受けは `-config oast.callback.localaddr=127.0.0.1` と `-config callback.localaddr=127.0.0.1` で 127.0.0.1 に限定（観察で確認）。
- ツールの失敗（終了コード、時間超過、出力の欠落・解析の失敗）は、成功として残さない。CLI の終了コードを 1 にする。
- DNS の一時的な失敗は「未確認」。ENODATA・ENOTFOUND だけを「記録なし」とする。
- 引数はモードごとに検査（使えない引数、重複、ツール名の重複・空）。実行 ID は一意にする。
- 中断：子プロセスを止めてから、ロックを解放する。
- 通信の採取：1 秒間隔のまま。0 件は「観測なし」。採取の失敗は報告書に注記。
- KEV のカタログは data/kev/known_exploited_vulnerabilities.json に保存（CISA の公開 JSON、版 2026.12.11、1,826 件、SHA-256 efe803f6ad8c0da7e5989c87c658b3ebc656f59d9b9bbc47e84506ddfc232c22、取得 2026-12-12）。

## 直前の確認（2026-12-12）

- テストの現行結果は [r2 ローカル統合の検証記録](poc/research/R2-INTEGRATION.md) を参照。
- レビュー（R1〜R7、Codex・Muse 利用分）の指摘のうち確からしいものは修正済み。残りは DESIGN.md §7.4 と README.md §11。
- Juice Shop：停止済み。ロック：空き。
- テスト用の秘密鍵 `securi/poc/out/_a7/osslcheck/`：参照なし（A7 の手作業の残り。テストは一時ディレクトリに鍵を作って消す）。削除は権限の判定で拒否された。人が `rm -r securi/poc/out/_a7/osslcheck` を実行する。

## 次の手

1. 担当 S1〜S7 の報告を待つ（scratchpad/final/S#-report.md）。
2. 主担当の統合：src/normalize.mjs の入口、共有テスト、契約の確認（observedAt、state、scopeFindings）、全テスト（todo 0 を目指す）。
3. KEV 照合の経路の確認（internal と detail の報告書）。
4. 直列のライブ検証：簡易、TLS、内部（二重スキャン）、詳細（Nuclei・Wapiti・ZAP・Nikto）。/usr/bin/time -l で時間・CPU・メモリを記録。Juice Shop の起動と停止（loopback 限定）。
5. 精度の検証：research/GROUND-TRUTH.md の項目を、curl で手作業で確認（loopback のみ）し、ツールの指摘と照合（母数を明示）。
6. 営業資料と報告書の生成確認（HTML・PDF。禁止語、点数、検証件数、Nikto が無いこと）。
7. 最終のクリティカルレビュー（Claude サブエージェント最大 7 体、並列、相互レビュー）→ 指摘の修正・再検証。
8. README.md、DESIGN.md、RESUME.md を最終状態に更新。最終報告。

## 人の判断が残るもの

- 本番（aigent-ace.com）への能動的診断（承認しない、と決定済み。変更なし）。
- 営業資料の送付・公開（承認しない、と決定済み）。
- 外部 AI へのコード送信の規約・機密性の確認（禁止のまま。確認するまで送らない）。
- CISA KEV・NVD・Nikto の商用条件（担当 S4 の結果で判断。確認できなければ除外）。
- 旧スキャン結果（16:29、16:33）の作成経緯の確認。
- Trivy の --include-dev-deps の扱い（決定済み：開発依存も含め、区別して表示）。
- 削除の残り：securi/poc/out/_a7/osslcheck/（参照なし。権限の判定で削除が拒否された。人が削除する）。
# 共通読み取り系エンジンの本番反映

- 最新の通常配信は `portfolio-aia-fe591a` が100%。切り戻し先は `portfolio-cp-clean-f3809b`。同一イメージの配信率0%候補で、OCSP 照会先の記載なし、A・91点、28/39項目判定済みが Web・HTML・PDF で一致した。切り替え後に正規URLの匿名401と一時タグの除去を確認。[検証結果](poc/out/cloud-ocsp-aia-u4ov9xbw/candidate.json)
- Cloud Run の通常配信は `portfolio-cp-clean-f3809b` が100%。切り戻し先は `portfolio-r3-b0a50f`。
- 共通イメージは `sha256:7455f51cb7b76808360cd642710d0163c357b85a1347331d04aca0757f53a3b0`。一時認証の配信率0%候補で aigent-ace.com を診断し、Web・HTML・PDF の主要指標が A・91点、28/39項目判定済み、71.8%で一致した。[検証結果](poc/out/cloud-shared-parity-rhqtnvpz/verification.json)
- 本番切替後は匿名のPDF取得が401、一時認証のタグURLが404。既存招待資格情報による正規URLでの再診断は未実施。
- PlaywrightのCloud Run隔離実行、残存OSSの統合、実請求額の検証は別に残る。

## さくらのVPSでの再起動・独立診断検証

- `securi.aigent-works.com` のホストを再起動し、起動IDの変更、4 GiB Swap、Docker、Caddy、公開診断コンテナの自動復旧を確認した。外部HTTPSで匿名401・認証後200、認証後の実サイト診断で Web・HTML・PDF が A・90点・26/38項目判定済みで一致した。[再起動検証](poc/out/sakura-reboot.2xolxb/recovery.txt) · [実測](poc/out/sakura-reboot.2xolxb/verification.json)
- 管理者向けにネットワーク無効・共有ロックで独立実行した。Playwright は再起動後の合成ページで JS と Cookie 各1件、ピーク229.8 MiB。testssl.sh は固定ループバックで TLS 1.2・1.3、ピーク53.7 MiB。Retire.js は保存JS16本、ピーク143.3 MiB。Trivy は承認済みDockerfileの構成検査、ピーク213.7 MiB。OCSP・CRL の合成検証は6件すべて合格、ピーク最大5.71 MiB。[管理者向け実行帳票](poc/out/sakura-offline-profile.G10G4C/report/execution.pdf)
- 管理者用 Trivy の SBOM 照合は VPS の 1 vCPU・1 GiB 制限で実行。承認済み SBOM に対し、公式 GHCR から検証済みダイジェストの DB だけを取得した。所見564件・公開CVE 304種、40.551秒、ピーク930.7 MiB、Swapピーク0。公開ポートは持たず固定入力のみ。[実行証跡](poc/out/sakura-trivy-advisories.e3UEJn/evidence.jsonl)
- 公開診断を専用 Docker ブリッジ `securi-public` へ移行。VPS公開IP・ブリッジゲートウェイ・メタデータ予約IPへの指定接続が拒否され、非ループバック IPv6 は0。公開ポートはCaddyのみでアプリは127.0.0.1。Caddyは通信制限ユニットを先に起動する。切り替え後の実サイト診断は A・90点・26/38項目で帳票一致。通信制限導入後の再起動試験は未実施。[隔離・再診断の証跡](poc/out/sakura-egress.9sLUVX/isolation.txt)
- 動的解析・詳細TLS・失効検証は公開フォームへ未接続。対応する実サイトの署名済み失効応答は未入手。能動診断経路は未確認。

- 通信制限→公開アプリ→Caddy の順に起動するよう systemd を設定し、追加の再起動試験で順序と 4 GiB Swap、匿名401、認証後の A・90点（26/38項目）を検証した。[再起動証跡](poc/out/sakura-guarded-reboot.739Wht/startup.txt)
- VPSで取得した承認済みの公開HTMLと同一オリジンJS 4本を、ネットワーク無効の Playwright に渡して元のオリジンを模した再生を実施した。最大106.0 MiB、資産4件、実行時スクリプト起点1件、遮断23件、Cookie0件。管理者向けの Web プレビュー・HTML・PDF に同じ参考結果を表示した。元サイトの通信や採点には加算しない。[報告PDF](poc/out/sakura-live-replay.oHedYw/report.pdf)

- 公開診断フォームに Playwright のオフライン再生を接続した。公開アプリに Docker ソケットを渡さず、権限0600の固定 Unix ソケットから、専用ワーカーが許可済み自社サイトの保存素材をネットワーク無効で再生する。正規 HTTPS で匿名401、認証後の診断で再生資産4件・実行時スクリプト起点1件・Cookie0件が Web・HTML・PDF で一致。詳細TLSと実サイトの失効検証は未接続。[公開版の検証証跡](poc/out/sakura-public-replay.2FYLVA/verification.json)

- Playwright 連携後に再起動し、`securi-replay` の専用ソケット（UID 1000、0600）が公開アプリより先に有効になったことを確認。通信制限、Caddy、4 GiB Swap も自動復旧。正規 HTTPS は匿名401、認証後は A・90点・26/38項目で Web・HTML・PDF が一致し、再生結果も資産4件・実行時スクリプト起点1件・Cookie0件で一致。[起動証跡](poc/out/sakura-replay-reboot.mJYgDo/startup.txt) · [再診断結果](poc/out/sakura-replay-reboot.mJYgDo/verification.json)

- さくらVPSの公開フォームに簡易（既定）・詳細モードを反映。詳細は登録済みの `aigent-ace.com` 限定。正規 HTTPS の検証で未認証401、簡易 A・90点・25/38、詳細 A・90点・26/38 が Web・HTML・PDF で一致。詳細には保存TLS測定、同じリーフに対応する署名済みCRLの「未掲載」、隔離Playwrightを参考表示した。期限切れまたはリーフ不一致の場合は証跡を表示しない。[簡易](poc/out/sakura-public-modes.pPmiWU/simple.json) · [詳細](poc/out/sakura-public-modes.pPmiWU/detailed.json)

- さくらのVPSで公開診断と管理者診断が同一の `diagnostic.lock` を使う構成を配信。公開診断は対象通信前に取得し、HTML/PDF用モデルの作成後に解放する。Playwright は取得済みリース内で実行する。管理者がロックを保持すると公開診断が開始されないことを正規 HTTPS で確認し、解放後の詳細診断と3形式の一致も確認済み。[排他の証跡](poc/out/sakura-public-lease.78m6mB/contention.json)

- 共有ロックの最終版をVPSに反映。期限は単調時計で測り、再生コンテナの後片付けが失敗した場合は期限までロックを保持する。稼働ファイルの SHA-256 を確認し、適用後に匿名401、詳細診断の Web・HTML・PDF 一致、完了後に管理者側がロックを取得できることを確認。[最終検証](poc/out/sakura-final-lease.3GEmMl/runtime.txt) · [再診断](poc/out/sakura-final-lease.3GEmMl/verification.json)

- ZAP・Nuclei・Wapiti は既存の保存記録を、ツール版・終了状態・件数・原本 SHA-256 だけを含む管理者向け HTML/PDF に変換した。さくらのVPSの非公開管理者ディレクトリ `/home/ubuntu/.local/share/securi/measurements/archived-tools.8QLNPC` へ SSH 転送し、JSON・HTML・PDF の SHA-256 を照合した。スキャナーの本番起動、能動診断の自動実行、公開ルートへの配信は実施していない。[保存記録の帳票](poc/out/archived-tool-receipts.svMW83/execution.pdf)

## さくらのVPS 本番受け入れの照合

| 項目 | 現在の証跡 |
|---|---|
| S1 詳細TLS | 固定ホストのプロトコル設定を実測し、単調時計で5.600秒を記録。詳細モードで保存測定を参考表示。[詳細TLS帳票](poc/out/sakura-live-tls-fixed.tjTmzM/report/execution.pdf) |
| S2 OCSP・CRL | 公式公開CRLを承認のもと1回取得し、ネットワーク無効のVPSコンテナで対応するリーフの未掲載を確認。中間証明書の失効とOCSP実応答は未確認。[厳格な検証結果](poc/out/sakura-real-crl-native.azDqNA/verification.txt) |
| S3 共有実行枠 | 管理者処理中に公開診断が開始されず、公開診断中に管理者ロックが取れず、完了後に解放されることを最終版で実証。[双方向の結果](poc/out/sakura-lock-bidirectional-037cg4bw/result.json) |
| S4〜S6 ZAP・Nuclei・Wapiti | 管理者向けの過去の実行証跡を非公開で保存。VPSの自動実行経路・新規測定は未実施。[保存記録](poc/out/archived-tool-receipts.svMW83/receipt.json) |
| S7 本番の受け入れ | 匿名PDF401、異なるOrigin403、未登録URL400、内部ポートへの接続不可を外部から確認。利用者用の簡易・詳細は配信済み。全項目完了は未確認。[受け入れ証跡](poc/out/sakura-acceptance-_2fi27jm/readback.json) |

- 最終ロック版の稼働中に、さくらVPSの systemd を読み取り確認した。通信制限・再生ワーカー・公開アプリ・Caddy の4サービスが有効かつ稼働中。実際の有効化時刻もこの順序で、公開アプリは通信制限と再生ワーカーを、Caddy は公開アプリを起動時の必須依存関係としていた。ワーカーソケットは UID 1000・0600、アプリのポートは `127.0.0.1:18789`、メモリは2GBクラス、Swap は4 GiB。最終ブローカーの SHA-256 は `4e5916a62347632cbea565bc726114c04042eed5495be1eb77df60bdca21d4cd` と一致。今回は再起動を実施していない。


## さくらVPS 品質改修の作業台帳

| ID | 優先度・担当 | 現状 | 依存関係と完了条件 |
|---|---|---|---|
| Q1 LP・フォーム・進捗 | 高・S1 | 完了 | S2の独立確認後に本番ブラウザーで入力、進捗、結果まで確認。画面はPC幅とモバイル幅を採取 |
| Q2 結果・図・改善案 | 高・S2 | 完了 | S6の表示モデルと照合し、長い暗号名のはみ出しを修正。PC幅とモバイル幅で再確認 |
| Q3 CMS・JS・照合 | 高・S3 | 完了 | S4が配布パスとファイル名の矛盾を確認し再修正。同一フィクスチャ49/54→54/54。実サイトのカバー率は同じ |
| Q4 DNS・メール・評判 | 高・S4 | 完了 | S5の指摘を受けてDMARC継承とSPF構文を修正。実サイトの根拠と未確認理由を照合 |
| Q5 診断時のTLS観測 | 高・S5 | 完了 | 承認対象の詳細診断で証明書別の識別子と観測日時を出力 |
| Q6 testssl・リアルタイム失効 | 高・S5 | 未統合 | 詳細検査は既存の保存証跡、外部の失効情報は承認済み取得分に限る |
| Q7 PDFと3形式一致 | 高・S6 | 完了 | 本番の簡易20ページ・詳細21ページを目視。主要判定・件数は3形式で一致。日本語CIDフォントは未埋め込み |
| Q8 本番切り替えと復旧 | 高・S7 | 完了 | 旧コンテナを保持し、反映後の実測・再起動復旧・認証と双方向排他を確認 |
| Q9 旧Cloud Runの整理 | 中・S7 | サービス削除・関連ジョブ停止済み | 承認後に旧 portfolio を削除。専用Schedulerジョブ2件を停止。請求設定の有効とArtifact Registryの残存を確認。実請求額は未確認 |
| Q10 指定の対象外 | 保留・S7 | 保留 | ZAP・Nuclei・Wapiti自動統合、Trivyの公開フォーム統合、会員管理、決済。既存証跡を保持 |

変更前の本番結果と比較画像は [PCフォーム](poc/out/sakura-ui-before.GyzPJb/desktop.png)、[モバイルフォーム](poc/out/sakura-ui-before.GyzPJb/mobile.png)、[PC結果](poc/out/sakura-ui-before.GyzPJb/result-desktop.png)、[モバイル結果](poc/out/sakura-ui-before.GyzPJb/result-mobile.png)、[PDF](poc/out/sakura-ui-before.GyzPJb/baseline-report.pdf)。ホストの基準値は[運用採取記録](poc/out/sakura-operations.mqwrQH/start.txt)。

### 本番反映後の検証（2026-12-13 JST）

- [正規URL](https://securi.aigent-works.com/) をイメージ `sha256:4f06d74e04813cc71c2f72f5722c6a44926df503456bb8176721d58aadb31960` に切り替え、boot ID の変更後に4サービスの自動復旧を確認。前版は停止状態の `securi-quality-rollback` として保持。[起動記録](poc/out/sakura-quality-production.3cUkix/recovery.txt)
- 本番で自社サイトの簡易 A・90点／25/38・65.8%、詳細 A・90点／26/38・68.4%。変更前と同じ母数・カバー率。画面・HTML・PDFで主要判定が一致。ブラウザーで工程4・6を観測。全体テスト518件、CMS・JSの同一フィクスチャ比較49/54→54/54。[簡易](poc/out/sakura-quality-production.3cUkix/simple.json) · [詳細](poc/out/sakura-quality-production.3cUkix/detailed.json) · [精度比較](poc/out/sakura-product-accuracy.vtg1Ir/after.txt)
- 画面は本番ChromiumのPC 1440px・モバイル390pxで確認。実機Safariやスクリーンリーダーは未確認。PDFはページ単位で画像化して簡易20ページ・詳細21ページを目視。[PCのLP比較](poc/out/sakura-quality-production.3cUkix/lp-compare-desktop.png) · [モバイルの結果比較](poc/out/sakura-quality-production.3cUkix/result-compare-mobile.png) · [詳細PDF](poc/out/sakura-quality-production.3cUkix/detailed.pdf)
- 再起動後の公開アプリcgroupピーク204.5 MiB・Swap 0 MiB。ホストは4 GiBのSwapを維持し、採取時使用0 MiB。SSD空き84 GiB。再生コンテナの単独ピークは今回未採取。[リソース](poc/out/sakura-quality-production.3cUkix/resources.txt)
- 未認証401、異なるOrigin403、未許可ドメイン400、アプリポートへの外部直接接続不可。管理者のロック保持中は公開診断が拒否され、公開診断中は管理者ロックが取れず、完了後に解除を確認。SSHは鍵認証有効、パスワード・rootログイン無効。Caddyの自動管理は起動ログで確認し、更新実行は未観測。[拒否の記録](poc/out/sakura-quality-production.3cUkix/acceptance.json) · [ブラウザーと排他](poc/out/sakura-quality-production.3cUkix/browser-flow.json)
- アプリの診断結果はメモリ内に保持し、30分後は参照不可。メモリからの期限切れ結果の掃除は次の受付に連動。コンテナの一時領域は32 MiBのtmpfs。バックアップは旧コンテナと旧イメージを保持し、ホスト全損からの復元は未検証。
- 現行のBasic認証パスワードは推測されやすい。今回変更していない。[変更手順](poc/README.md#さくらのvps公開版の運用)を参照。ホストのローカルAPT情報にはカーネル関連を含む更新候補6件が残る。今回ネットワークでの更新確認やOS更新は実施していない。[保守記録](poc/out/sakura-quality-production.3cUkix/maintenance.txt)
- 詳細TLSのtestssl自動実行と、CAへの新たな実応答取得・署名検証は未統合。診断時は承認済みホストの通常接続でTLSを観測し、証明書別に失効未確認を表示する。過去のCRLの確認結果は一致するリーフの参考証跡として表示する。

### 旧Cloud Runの停止（2026-12-13 JST）

- asia-northeast1 の旧 `portfolio` サービスを承認後に削除。Cloud Runで独自ドメインマッピングの一覧が空であること、正規URLがさくらVPSのIPに到達することを確認した。削除後のサービス照会は未検出、さくらVPSの正規URLは未認証401を確認。
- 旧サービスのスケーリング専用ジョブ `portfolio-morning-resume` と `portfolio-midnight-stop` は両方 PAUSED。Artifact Registryの `portfolio` は約664 MBを保持。プロジェクトの請求設定は削除前の照会で有効。実請求額は未確認。
- 削除後の読み取り棚卸しで、Artifact Registryの旧 `portfolio` に8パッケージ、74イメージバージョンが残っていることを確認。閲覧可能な同一プロジェクトのBigQueryデータセット1件・192テーブルには標準名の請求エクスポートが見つからなかった。別プロジェクトへのエクスポートや請求レポート、実請求額は未確認。
- 削除後の東京リージョン棚卸しでは Cloud Run Jobs は0件。補助サービス8件の設定に、同じArtifact Registryの `portfolio` 配下への参照が残る。該当は `portfolio-browser-runtime`、`portfolio-crypto-fixture`、`portfolio-retire-archive`、`portfolio-sandbox-canary`、`portfolio-tls-protocol-fixture`、`portfolio-trivy-advisories`、`portfolio-trivy-config`、`portfolio-trivy-sbom`。旧公開サービスの削除後も、レジストリ全体には参照元がある。補助サービスの実行有無・利用元・実請求額は未確認。
- 補助サービス8件すべてで、2026-12-13 11:41〜12:22 JSTに HTTP 200 のリクエスト記録を1件ずつ確認した。直近7日を各サービスの最新1件に絞って確認しており、利用件数、呼び出し元、費用は未確認。
- Cloud Audit Logs の削除記録は2026-12-13 15:16:13 JST。その時刻以降の東京リージョンの `portfolio-*` リクエストログを照会し、照会時点の該当は0件。削除前に確認した補助サービスのHTTP 200とは別の観測で、継続利用の有無や請求額は未確定。
- 取得済みの公開CRLでローカル回帰検証を追加。実リーフと発行元で未掲載、署名1ビット改変時と、実中間証明書をその発行元と組み合わせて同じCRLを適用した場合は未確認。新規取得なし。本番の自動照会は未統合。[検証記録](poc/out/crl-scope-regression.XAkQdR/result.txt)
- 保存済み証明書の拡張を読み取り、リーフのCRL配布先は `yr1.c.lencr.org/86.crl`、中間証明書 YR1 のCRL配布先は `yr.c.lencr.org/` と確認した。どちらにもOCSP照会先の記載なし。YR1とRoot YRのチェーンは保存済みの信頼ルートで検証した。中間証明書のCRLの新規取得は承認待ち。※追記で訂正（末尾の追記節を参照）。
- ユーザー承認後、上記の補助サービス8件を削除。Cloud Runサービス一覧で8件すべての消失を確認した。さくらVPSの正規URLは削除直後も同じIPから未認証401を返した。

### モード別の診断対象・比較表の本番反映（2026-12-13 JST）

- さくらVPSの本番を `sha256:eb18db20960938f334bfc8a18e360d6d249101b2c8d65c174d105355ad082a08` に切り替えた。旧版を `securi-mode-rollback` に保持。4サービス稼働、アプリのループバック限定、匿名PDF401、異なるOrigin403、未許可ドメイン400を確認。既存の通信隔離と共通ロックを保持。[本番状態](poc/out/sakura-modes-v2-production.3ncEQb/runtime.txt)
- `aigent-ace.com` 実測は簡易19/24対象・79.2%、詳細39/50対象・78.0%。両方とも対象外1件、総合A・90点。Web・HTML・PDFで同じ判定を確認した。[簡易](poc/out/sakura-modes-v2-production.3ncEQb/simple.json) · [詳細](poc/out/sakura-modes-v2-production.3ncEQb/detailed.json)
- フォームと両PDFの物理1ページ目で、指定の比較表14行を照合。簡易PDFは4ページ、詳細PDFは26ページを画像化して目視した。本番ブラウザーは1440px・390pxで横方向のはみ出しなし。回帰テスト524件が合格。[受け入れ証跡](poc/out/sakura-modes-v2-production.3ncEQb/acceptance.json) · [簡易PDF](poc/out/sakura-modes-v2-production.3ncEQb/simple.pdf) · [詳細PDF](poc/out/sakura-modes-v2-production.3ncEQb/detailed.pdf)
- 詳細でTLS 1.2・1.3の接続と合意された暗号方式、および隔離再生の実行を確認。承認された中間証明書のCRL取得はHTTPS接続1回でTLSハンドシェイクエラーとなり、未確認を維持。リーフの保存CRLは証明書が一致した場合に適用する。OCSPの署名済み応答がなく失効状態は未確認。診断毎のオンラインCA照会と全暗号スイートの列挙は未実施。[CRL取得結果](poc/out/approved-intermediate-crl.43pf4V/result.txt) ※追記で訂正（末尾の追記節を参照）。
- 公開サービスのコンテナピークは143.9 MiB、Swap使用ピークは0。ホストの4 GiB Swapを維持。[実測値](poc/out/sakura-modes-v2-production.3ncEQb/resources.txt)
- 追加承認を受け、YR1の証明書に記載されたHTTP配布先から公開CRLを1回取得（HTTP 200）。保存済みのRoot YRを使い、OpenSSLで署名、信頼チェーン、CRLの適用範囲と有効期間をオフライン検証した。CRLに失効エントリはなく、YR1は未掲載。発行日は2026-11-05 UTC、次回更新期限は2027-10-31 UTC。Securiの既存検証器では発行から7日以内という鮮度条件を満たさず未確認。鮮度ルールの変更および本番反映は行っていない。[照合ログ](poc/out/approved-intermediate-crl-http.9vhtP9/offline-openssl.txt) · [取得と既存検証器の結果](poc/out/approved-intermediate-crl-http.9vhtP9/result.txt)

### 任意の公開ドメイン入力（2026-12-13 JST）

- さくらVPS本番にドメイン名・URLの入力を追加した。未登録ドメインでは HTTPS HEAD と公開DNSに限定し、登録済みドメインでは従来どおり簡易・詳細を使う。Basic認証、共有ロック、公開IPのみへの接続制限は既存経路を再利用。入力を起点に所有権確認や詳細診断を有効化する経路は追加していない。
- 本番で `example.com` をスキームなしで入力してHTTPS応答200、診断完了、HTML・PDF生成を確認。未認証401、異なるOrigin403、内部アドレス・未登録詳細・所有権確認を経ない拡張モード400。関連の回帰テストを含む525件が合格。[本番結果](poc/out/sakura-public-lookup.zjAo1Y/verification.json)
- 任意入力の反映後も、登録済みの `aigent-ace.com` は簡易19/24・79.2%、詳細39/50・78.0%、共通A・90点で、Web・HTML・PDFが一致した。PC幅1440pxとモバイル幅390pxの画面に横方向のはみ出しなし。[登録済みドメインの再検証](poc/out/sakura-public-lookup.zjAo1Y/registered/)
- 任意の公開ドメインで詳細を選択できる版を本番へ反映。外部ホストの詳細は既存の公開HEAD・DNS経路で追加ヘッダーとメール認証を確認する。所有権検証を経ない拡張モード、予約IPおよび別Originを拒否。さくらVPS本番の未登録 `example.com` で簡易10項目、詳細24項目、両モードのHTMLとPDF生成を確認。回帰テスト526件が合格。[本番検証](poc/out/sakura-unregistered-production.34KH8B/verification.json)

### 一般公開ドメインの診断範囲拡張（2026-12-13 JST）

- さくらVPS本番を `sha256:81d6ef007f8ce12bcec6554ac7ad6d3ec61b1cd7978ca7baf4872dd988258d86` に切り替えた。直前版は停止状態で保持。公開IPへの固定HTTPSルートGET 1回と公開DNSに限定し、Basic認証と共通ロックを維持。未認証401、異なるOrigin403、ループバック・メタデータIP・非標準ポート・許可されていない拡張モード400を本番で確認。[本番記録](poc/out/sakura-public-evidence-production.oq4fr7/runtime.txt)
- 同じ合成応答をネットワーク無効のVPSコンテナに入力した改善前後比較。簡易は10→23項目・判定済み9→12、詳細は24→50項目・判定済み11→25。改善後は各モード1回だけ固定HTTPSルートのGETを発行する構成を模擬リクエストで確認。Cookie名・値・Path実値の非出力も確認。[項目一覧とカバー率](poc/out/sakura-public-evidence-production.oq4fr7/item-comparison.md)
- 正規URLからの `example.com` は簡易24項目（対象23、判定済み13、56.5%）、詳細51項目（対象49、判定済み30、61.2%）。登録済み `aigent-ace.com` は簡易19/24、詳細39/50、共通A・90点。Web・HTML・PDFの集計が一致。公開・登録済みの両経路で1440pxと390pxの画面を確認。全回帰テスト534件が合格。[本番実測](poc/out/sakura-public-evidence-production.oq4fr7/verification.json)
- アプリcgroupのメモリピーク145.1 MiB、Swapピーク0、ホストの4 GiB Swapを維持。一般ドメインでは追加資産の取得・実行、CAへの新規照会を行わない。対象に結び付く有効な署名済み失効証跡がなければ未確認。現行の照合データにないCVSS・ベンダー修正版は推定しない。[リソース](poc/out/sakura-public-evidence-production.oq4fr7/resources.txt)

### 初訪問者向けのフォームと評価基準（2026-12-13 JST）

- さくらVPSで初訪問者向け修正版を反映。一般サイトの採点なしを明示し、登録不要とログイン済みを区別。一般公開サイトの結果見本は優先する改善を表示し、架空の総合点を表示しない。320×568から1440×1000まで実画面上で入力欄・許可確認・CTAが初期表示内にある。[PC前後比較](poc/out/sakura-standards-clarity.lncgSQ/comparison-desktop.png) · [スマートフォン前後比較](poc/out/sakura-standards-clarity.lncgSQ/comparison-mobile.png)
- 本番の4帳票から観測54項目と条件付き10項目を索引化し、参照規格と独自採点を区別。HSTS、Referrer-Policy、CSP、CAA、DMARC、TLS暗号方式、EOLと混在参照の判定または説明を修正。PDFの1ページ目に評価基準の概要を載せ、簡易PDFにも各所見の判定基準と参照資料を追記した。[項目別参照規格](poc/research/STANDARDS-INDEX.md) · [配点](poc/research/standards-scoring.md)
- 本番で一般ドメインは簡易13/23・56.5%、詳細30/49・61.2%。運営元サイトは簡易19/24、詳細39/50で共通A・90点。Web・HTML・PDFの主要判定件数が一致し、回帰テスト537件が通過。CVEの自動照合ではCVSS/NVD/JVNを新規に組み込まず、調査資料と運用データを区別している。[本番帳票](poc/out/sakura-standards-clarity.lncgSQ/detailed.pdf)
- 最終再レビューへの修正を `sha256:455f2115c582b8b7838a560119e6394576548dbe1cbafeb07fb4855db5670a76` として反映。点検許可と総合点の条件を明記。DMARCは方針取得と試験モードの条項を分けて説明し、Cookieが対象外のときは未観測の操作での再確認、CVE未照合時は使用中の版の特定を案内する。内部状態名は帳票に出さない。両PDFの1ページ目の評価基準を再確認。[最終本番の証跡](poc/out/sakura-standards-clarity.lncgSQ/)
- 最終版をMuse muse-spark-1.3／xhighで独立再レビュー。規格・採点の再レビューでは指摘対象の重大な誤解なし。Cookie対象外項目の要約に一般論が残る旨の軽微な指摘あり。初訪問者向け画面は64/100で90点目標には未達。ログインとサイト登録の区別、対象者と点数条件の表現は改善余地あり。初期画面にCTAが収まらないとの画像評価に対し、本番Chromiumで320×568時のCTA下端は560pxと計測した。[UX再レビュー](poc/out/sakura-standards-clarity.lncgSQ/muse-review.md) · [評価基準再レビュー](poc/out/sakura-standards-clarity.lncgSQ/muse-standards-review.md) · [画面寸法](poc/out/sakura-standards-clarity.lncgSQ/viewport.json)

### 利用条件と結果の読み方の追加改善（2026-12-13 JST）

- `sha256:f10fca75eaff2d40ad26a9b8214e60b2de4bbe3e22ec71955ffad8b86c9a3805` をさくらVPSへ反映。ログイン済みと点検先登録不要を別表示。許可、一般サイトの項目別結果、運営元サイトの採点条件を分けて記載し、簡易・詳細を確認例で説明した。Cookieが対象外の場合は要約と明細で同じ再確認案内を使う。[本番のスマートフォン前後比較](poc/out/sakura-ux-followup-production.FB4PSr/comparison-mobile.png)
- 本番Chromiumの320×568で点検ボタン下端560px。一般ドメインの簡易13/23、詳細30/49でWeb・HTML・PDFの集計が一致し、回帰テスト537件が合格。Cookieの汎用的な設定変更指示は、対象外になった今回の簡易・詳細帳票に表示されないことを確認。[本番検証](poc/out/sakura-ux-followup-production.FB4PSr/verification.json)
- Museの追加再レビューは70/100（前版64/100）。利用条件の言い方、許可チェックの必須表示、狭幅のモード選択に改善余地。運営元サイトの両モードは共通A・90点、集計も従来と一致した。[Muse採点](poc/out/sakura-ux-followup-production.FB4PSr/muse-review.md)

### フォーム中心の情報設計と公開サイト帳票の再構成（2026-12-13 JST）

- 3案を同じフォームで描画。320×568でフォーム中心案だけがCTAまで表示され、採用。結果見本は直後に移設。公開例 `example.com` の実測から、確認できた通信、不足設定、影響と制作会社への依頼文を掲載。[3案の比較](poc/out/securi-ux-redesign.J0Yt88/concepts.md)
- 候補のレビュー後、320pxでモードを縦並びにし、同意必須と許可制限、一般サイトのカバー率は安全性の点数ではない旨を明示。公開サイト結果は先に見直す箇所を配置し、「判定不能」ではなく項目別結果を表示。採点ロジックや診断通信には変更なし。
- さくらVPSで `sha256:c12e8a94bae4c729e1047904bfd68c48b810dd81c03b04abb8913b8efecc3f0a` を配信。指定8サイズで入力・許可・ボタンが初期画面に収まり、キーボードとフォーム送信を模擬試験で確認。320×568のCTA下端557.5px。正規URLの一般サイト簡易13/23、詳細30/49、運営元サイトは共通A・90点。Web・HTML・PDFの集計が一致、回帰テスト537件通過。[スマートフォン比較](poc/out/sakura-ux-redesign-production.pInxSm/comparison-mobile.png) · [本番検証](poc/out/sakura-ux-redesign-production.pInxSm/viewport/browser-qa.json)
- 高優先度の再レビュー指摘を修正した最終版 `sha256:b5cd6768d8c6e4eba97caec371e60a43a78a2eb33998a9af43f10791ce5febce` を配信。許可確認前はボタンを待機色に変更。一般公開サイトの帳票区分を読み手に分かる表現に変更し、4種類の主要ヘッダーの影響説明と一般サイト向け優先所見名を書き分けた。採点ロジック・通信範囲は変更なし。最終版で8サイズと両対象の両モードを検証。テスト537件通過。[指摘別の改善前後](poc/out/sakura-ux-redesign-final.2QmyRP/review-changes.md) · [詳細PDF全文の先行レビュー](poc/out/sakura-ux-redesign-production.pInxSm/muse-all-pdf.md)
- 本番の独立レビューはUX75・独自性78、その高優先度修正版はUX80・独自性78。本番で未同意時の待機色、一般サイトの表示区分、非IT向けの改善項目名を確認した。追加の復帰案内版はUX76・独自性76。レビューの「人力間違い」は画像の読み違いで、実装と画面原文は「入力間違い」。320pxでCTAが見えないという記述も、実測下端557.5pxが568px以内であることを別に記録。[復帰案内版の評価](poc/out/sakura-ux-recovery-production.uU3I89/muse-review.md)
- 復帰案内版を本番反映。合成した接続失敗と混雑で、復帰案内が分かれることを確認。スマートフォン幅の本番で未登録 `example.com` の点検・自動進捗表示・結果表示を確認し、別途ブラウザーからPDFを保存した。[失敗画面の前後比較](poc/out/sakura-ux-recovery-production.uU3I89/failure-before-after.png) · [進捗実画面](poc/out/sakura-ux-recovery-production.uU3I89/real-progress-mobile.png)
- 取得の誤読を防ぐ修正版 `sha256:1325441d50ef033ba5ddd922f0cce2adec23ab64485d57cbf4376ae4f63d37c1` を配信。詳細はページに書かれた画像URLを見る項目と説明し、一般サイトの画像・外部ファイル本体を取得しない旨を比較の直前に表示。最終版の本番8サイズで初期表示とキーボード検証が通過、320×568のCTA下端559.2px。一般サイトの両モードでWeb・HTML・PDF集計一致、回帰テスト537件。[最終・スマートフォン前後比較](poc/out/sakura-ux-scope-production.9N6jdj/comparison-mobile.png) · [最終8サイズ](poc/out/sakura-ux-scope-production.9N6jdj/viewport/browser-qa.json)
- 最新本番のMuse再確認は、画像本体を診断するとの誤解が解消し、失敗時の次の一手も示されたと判定。新たな重大な誤解は確認されなかった。全体採点は復帰案内版のUX76・独自性76が最新。現行版の追加修正は指摘箇所のみ再確認。90点目標と実際の初訪問者の5秒理解は未達・未測定。[採点推移](poc/out/sakura-ux-scope-production.9N6jdj/review-scores.md) · [現行版の再確認](poc/out/sakura-ux-scope-production.9N6jdj/muse-targeted-review.md)

### HTMLレポートボタンの除去（2026-12-13 JST）

- 結果画面ツールバーの「HTML レポート」リンクを除去し、PDFダウンロードのみとした。`/report.html` の配信経路とトップページの書式見本リンクは維持。全体テスト537件が合格。
- さくらVPS本番を `sha256:30a8273b8c462f87e42880b06b67663cf6118a184c4d503fa1f04fba186fd822`（`securi-portfolio:sakura-htmlbtn`）に切り替え、直前版は停止状態の `securi-htmlbtn-rollback` として保持。未認証401を確認。
- 本番で `example.com` 簡易診断を完了し、結果画面にPDFリンクのみがありHTMLレポートリンクがないこと、PDF直接取得が200であることを確認。対象診断PDFは operator のダウンロードフォルダに保存済み。

### 表示再構成と取得範囲の拡充（クロール）の本番反映（2026-12-13 JST）

- 結果画面・HTML・PDFを表示再構成した。節順は要約→優先する改善→判定の内訳→確認できた設定→分野別スコア→診断所見→製品・脆弱性照合→未確認・対象外（折りたたみ、件数は見出しに常時表示）→診断範囲・評価基準。状態名は「設定を確認」「管理者による確認が必要」に改称し、未確認には改善方法でなく追加確認方法を出す。PDFは判定済み所見を本文、未確認・対象外を巻末付録に一度だけ掲載し、同一入力で29ページから14ページになった（証跡 `poc/out/securi-display-redesign/`）。
- 公開情報の取得を拡充した。詳細診断で同一オリジンの下層ページを最大6ページ（登録モード10ページ、深さ2）、robots.txt、sitemap.xml を取得する `src/web-crawl.mts` を追加（`scoreable:false` の3項目。採点・カバー率の式は不変）。固定接続リーダは `src/web-passive.mjs` の `createPinnedPageReader` を新設し、IP固定・証明書検証・同一オリジン・サイズ/時間/件数上限を維持。`PORTFOLIO_AUDIT_CRAWL=0` で無効化できる。
- 本番反映は薄層イメージ2段。`securi-portfolio:sakura-display-crawl`（sha256:45aae18a…）で初回反映後にライブ検証で「クロール項目が画面に出ない」配線漏れ（`createAuditRoutes` が `inspectCrawl` を `createWebAudit` へ転送していなかった）を発見し、`src/web-audit-routes.mjs` を修正して `securi-portfolio:sakura-display-crawl2`（sha256:38c79db1…）を反映。ロールバック用に `securi-display-rollback`（htmlbtn版）と `securi-displaycrawl-rollback`（初回クロール版）を停止状態で保持。ステージングは `~/.local/share/securi/releases/displaycrawl.lWnzCK` と `crawlfix.KYu9gQ`。
- 本番で `example.com` 詳細診断を再実行し検証した。結果画面の節順（要約→優先する改善→判定の内訳→確認できた設定→分野別スコア→診断所見→製品・脆弱性照合）、HTMLレポートリンク0件、折りたたみ60件中open0件、クロール3項目（robots.txt の公開、sitemap.xml の公開、下層ページのセキュリティヘッダー）の表示、PDF 200・18ページを確認。判定は54項目（従来51＋クロール3）、カバー率61.5%。全体回帰は543件合格、型チェック合格。
- 注意: コンテナ差し替えはメモリ上の診断ジョブを失うため、反映前に直近10分のログで活動がないことを確認してから実施した。今後の反映時も同様に確認すること。
- 独立レビュー第1回（Muse/Claude/Codex/AGY）で必須とされた項目は修正済み。Muse再レビューはUX 80点。Codex/Claude/AGYの再レビューとクロール安全性レビューは実施中（結果は `poc/out/securi-display-redesign/` に保存）。

### 再レビュー残必須の修正と第3版の反映（2026-12-13 JST）

- 再レビュー結果: Codex UX79点・AIっぽさ74点（残必須3件）、Claude UX77点・AIっぽさ64点（残必須2件）、AGY UX92点・AIっぽさ91点（残必須0件）。クロール安全性レビューも必須3件を指摘（結果は `poc/out/securi-display-redesign/rereview-*.md` ほか）。
- 修正内容: (1)robots.txt が200でも本文を読めない場合は未確認として下層ページ取得を中止する（fail-closed）。(2)クロール例外時も3項目を未確認として残し、カバー率の分母を縮めない。(3)`PORTFOLIO_AUDIT_CRAWL` は明示指定（=1）のときだけ有効にし、本番コンテナには環境変数を付与して作成。(4)クロール参考3項目には改善優先度を付けず、「優先する改善」に並ばないようにした（各項目に推奨文と不足ページのURL・ヘッダー名を追加）。(5)脆弱性情報の照合未完了は元の所見で判定し、外部表示でも「照合が未完了」と常に出るようにした。(6)簡易PDFの表紙に判定不能・上限の理由を表示する。(7)クロール結果に読取可否を持ち、sitemap も同様に扱う。
- `securi-portfolio:sakura-display-crawl3`（sha256:220c20199662adaf707c83a0dd5b369b0a5c80789de0a3273514d006897b526f）を反映。ロールバック用に `securi-crawl2-rollback` を停止状態で保持（旧ロールバック2件も保持）。ステージングは `~/.local/share/securi/releases/fix2.Eg4L68`。
- 本番で `example.com` 詳細診断を再実行し検証: 未認証401、結果ページでHTMLレポートリンク0件、クロール3項目の表示、優先する改善にクロール項目なし（P2は6件→4件）、折りたたみ60件中open0件、PDF 200・19ページ、PDFにも判定不能理由とクロール項目を確認。全体回帰は547件合格、型チェック合格。
- UX・AIっぽさ90点目標はAGYのみ達成（92/91）。Muse 80/64、Codex 79/74、Claude 77/64 は未達。必須修正は全て解消したが、推奨事項（依頼先案内、免責文の反復削減、PDF冒頭の件数重複、ナビの項目数）は残存する。

### Phase2（取得拡充）の残タスク記録（2026-12-13）

- 18〜21体並列でPhase2の実装・監査を大量に取り込んだ後、全エージェントを停止した。取り込み済みモジュール・Labランナー群・設計文書の一覧と、未着手21件・未対応指摘（a13/a14/a15/a18/a9）・部分成果物の場所は [残タスク記録](poc/out/phase2/REMAINING-TASKS.md) に集約した。再開時は同ファイルの優先順（資産配線→截断検査→Lab指摘修正）から着手すること。
- 本番へのPhase2反映は未実施（資産取得の配線が前提）。全体テスト1045件合格まで確認済みで、最終取り込み後の全体再実行と TYPESCRIPT.md 数値更新が親作業として残る。※追記で訂正（末尾の追記節を参照）。

## 追記（2026-12-13 JST、W3時点の更新と訂正）

本節は末尾追記であり、上記の日付付き履歴は書き換えていない。260行・268行・337行の記述には「※追記で訂正」マーカーを付け、本節が優先する。

1. 全体テストは1576件中1575件PASS・0件FAIL・1件SKIP（21:36、quiet実行、W3-292）。これが最新値であり、337行の1045件および331行の547件の叙述は置き換える。[TYPESCRIPT.md](poc/TYPESCRIPT.md) の検証状態（18行目付近）に1576件の記録がある。
2. TypeScript移行は `src/` で48/73（約66%）。`.mts` 48件、`.mjs` 73件、生成ペア48件、`.mts` のみ0件、`.mts` の無い `.mjs` 25件（未移行25件）、参照元のない孤児モジュールは0件。[TYPESCRIPT.md](poc/TYPESCRIPT.md) の「進捗（2026-12-13時点、実測）」を参照。
3. 候補イメージは本番未反映である。`securi-engine:staged8-20261213-amd64`（7dce51eb…）は3モジュールが古いSTALE状態であり（W3-337）、restage v6が保留中。`securi-poc-basic:rebuild8-20261213-amd64`（2c38a561…）は21:40時点のスナップショットでW3-316を含みW3-333／344を含まないため、mask修正後にrebuild9が保留中。本番は `securi-portfolio:sakura-display-crawl3`（sha256:220c20199662adaf707c83a0dd5b369b0a5c80789de0a3273514d006897b526f、330行）のまま変更なし。※追記で訂正: その後の切り替えにより現行本番は `securi-portfolio:sakura-display-crawl4`（sha256:fd6fae77c2ea10c8fcb0841d39589c87304d07298314d3f3611d5c944499569b）であり、crawl3はロールバック `securi-crawl3-rollback-20261213` として保全されている。本行は切り替え前の記録であり、現行本番については本節末尾「本番反映」（354-356行）を優先する。ローカルの `docker images` でstaged8／rebuild8のIDを確認済み。
4. Cloud Runの残存はライブ確認済みである（W3-286）。Artifact Registryの `portfolio` は663.9 MB、74イメージバージョン。254行の「約664 MB」および255行の74バージョンの棚卸し記録を精密化するもので、本番（さくらVPS）への影響はない。
5. `/healthz` と `HEALTHCHECK` の範囲はportfolio系Dockerfileに限る。[Dockerfile](poc/deploy/cloud-run/Dockerfile)、[Dockerfile.basic](poc/deploy/cloud-run/Dockerfile.basic)、[Dockerfile.engine](poc/deploy/cloud-run/Dockerfile.engine) の3件に `HEALTHCHECK` があり、未認証の `/healthz` をnodeで叩く。さくらVPS側にDockerfileのHEALTHCHECKはなく、systemdの [securi-public.service](poc/deploy/sakura/securi-public.service) が `ExecStartPost=/usr/local/sbin/securi-public-ready` で起動し、[securi-public-ready](poc/deploy/sakura/securi-public-ready) が `http://127.0.0.1:18789/healthz` をポーリングしてreadyを判定する。
6. 失効検証の読み方を監査項目5〜8・11の観点で明確化する。260行のとおりリーフ・中間証明書の両方にOCSP照会先（AIA）の記載がない場合は未確認であり、268行のとおり署名済みOCSP応答がない場合も未確認（「失効なし」とは判定しない）である。オフラインCRL検証は [web-revocation.mts](poc/src/web-revocation.mts)（生成物 `web-revocation.mjs`）に配線済みだが既定では無効（default-off）であり、実サイト証跡は [peer-revocation capture](poc/out/peer-revocation.HlZHRZ/capture/capture.json) に保存されている。

### 本番反映（2026-12-13 JST、部分反映）

- SSHホスト鍵の照合で接続先の取り違えを修正した。本番サーバーは `ik1-411-37579.vs.sakura.ne.jp`（153.127.26.83、ポート22）であり、ED25519指紋 `SHA256:nzfmwxw9r38vMDWkYphYuqmoyVwsWnLYRhpBVwZ312E` が固定値と一致した。旧ホスト名 `xs308733.xsrv.jp:10022` は別サーバー（162.43.101.21）であり、今後は使用しない。M1の公開鍵をサーバーの `authorized_keys` へ登録した。
- G0読み取り確認を実施した。本番イメージは `sha256:220c20199662adaf707c83a0dd5b369b0a5c80789de0a3273514d006897b526f` で一致した。RAMは2,062,004,224バイト、Swapは4GiBファイル、CPUは3コア、ディスク空きは83GBであった。診断ロックは空き、直近10分のログは0件であった。ライブユニットの `MemoryMax` はinfinityであり、ツリー側の512Mとは異なる（コンテナ容量は512mで一致）。
- 薄層イメージ `securi-portfolio:sakura-display-crawl4`（`sha256:fd6fae77c2ea10c8fcb0841d39589c87304d07298314d3f3611d5c944499569b`）を作成した。基盤は `sakura-display-crawl3` で、ステージングはv6エンジン構成（スナップショット2026-12-13 22:03）である。含まれる修正は、正規表現の二次時間対策、失敗時閉鎖マスキング、TLS過大表示の修正、TypeScript移行分（`web-dns`移行前）である。Web-CheckとオフラインCRLは既定無効のままである。
- プレビュー検証を実施した。`check-replay-candidate.py` が終了コード0で合格した。認証と隔離再生が合格した。
- 本番を切り替えた。旧コンテナは `securi-crawl3-rollback-20261213` として停止状態で保持した。新コンテナのイメージは上記ダイジェストである。ループバックの `/healthz` は200、匿名の `/` と `/report.pdf` は401、正規URLの匿名応答も401を確認した。認証付きの実診断は未実施である（資格情報はチャットへ入力しない方針のため）。プレビュー検証で同一イメージの認証と再生は確認済みである。
- ロールバック手順は、旧コンテナ名を戻して `securi-public` と `caddy` を起動することである。
