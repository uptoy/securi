# r2 実サイト診断とリリース検証

## aigent-ace.com 実測

2026-12-13 00:02–00:03 JST にローカルのポートフォリオ画面から診断し、同じ画面の再診断ボタンで2回目を実行した。対象サイトには通常の Web 診断で許可されている公開ルートと公開 DNS の処理だけを行った。ローカルのブラウザーコンテキストはアプリのループバック URL 以外の通信を拒否した。

| 指標 | 実測 |
|---|---|
| HTTP・総合 | 2回とも HTTPS 200、A・90点 |
| 分野別 | TLS 100、HTTPS 転送 100、HTTP ヘッダー 100、メール認証 50、混在コンテンツ 100 |
| 優先度 | P1 0、P2 0、P3 4 |
| 処理時間 | 455 ms、289 ms |
| ローカル Node プロセス CPU 時間 | 111.144 ms、76.782 ms（ユーザー・システム合計） |
| ローカル Node プロセス最大 RSS | 121.4 MiB、93.4 MiB（20 ms 間隔のサンプルと開始・終了値） |

WordPress、テーマ1候補、プラグイン4候補、nginx を観測。接続時に TLS 1.3、Let's Encrypt の証明書、同一ホストへの HTTPS 転送、HSTS・CSP・nosniff・Referrer-Policy を確認した。SPF は `~all`、DMARC は `p=none`。MX は1件、CAA と公開ルートの Set-Cookie は観測なし。DKIM は登録セレクタがなく未確認。確認した静的 HTTP 参照は0件で、外部スクリプト・スタイルシート各1件の SRI 属性は観測されなかった。

JavaScript の識別可能な版は得られず、CVE・KEV・EOL は未照合。ブラックリスト、DNSSEC、実行時 JavaScript、失効、Web 経路の TLS 詳細は未確認。Retire.js は Apache-2.0 のローカル原本を使用し、GHSA の項目を含めず投影した。KEV・EOL・Feodo・PSBL の原本はこの Web 実測に投入していない。

出力は `out/r2-live-v1UgoD/` の `diagnosis-1.json`、`diagnosis-2.json`、`report.html`、`report.pdf`、`top-desktop.png`、`top-mobile.png`、`result-desktop.png`、`result-mobile.png`。Chrome の1280px・390pxで結果画面に横はみ出しがなく、HTML と PDF の取得・本文を確認した。処理は短時間で完了し、ライブ診断中の途中ステップは捕捉できなかった。ローカルの測定値は Cloud Run の課金時間・リソース量と別で、通信量の実測も未取得。

## UI 比較

- Mediowl の共有キャプチャは PDF 導線、評価、CVE・KEV・EOL・設定不備の件数、優先対策が上部に並ぶ。現行版も PDF、評価、優先度と根拠を表示する。対策の詳細は分野別スコアと技術・照合結果に続く。
- coremeo-check の共有キャプチャは評価範囲、基準版、項目詳細へ移動するレーダーを備える。現行版には基準、レーダー、分野・項目別スコアと詳細があり、レーダー軸から所見へ移動する導線は未対応。

## 費用試算

東京のリクエスト課金で、1 vCPU・512 MiB、診断1件当たり課金時間1秒・8リクエスト、150円/USD を仮定。無料枠を控除する前の Cloud Run の概算は、月100件で約0.43円、1,000件で約4.27円、10,000件で約42.68円。コールドスタート、再試行、ゲストの失敗した Basic 認証、転送、ログ、税、Scheduler、Registry は別途。無料枠は請求先内の他サービス利用量に依存する。[Cloud Run 料金](https://cloud.google.com/run/pricing) · [Artifact Registry 料金](https://cloud.google.com/artifact-registry/pricing)

Cloud Run の Spend cap は設定対象サービスの概算支出で作動し、適用までの遅延や処理中リクエストによる超過があり得る。Artifact Registry の保管は別に課金される。[公式 Spend cap 仕様](https://docs.cloud.google.com/billing/docs/how-to/budgets-spend-caps)

## Cloud Run リリース

### 詳細項目をまとめた r3 の検証

- 同一 OCI イメージ `sha256:1802867053368b34c1b591687904b67c0822db68ec68e6a059823283b9f58f0e` の候補と正規URLで認証後の実サイト診断を確認。A・91点、28/39、71.8%、DNSSEC署名保護なし、TLS 1.2・1.3、DKIMセレクタ、Carpathian 所見の表示が Web・HTML・PDF で一致した。
- 一時資格情報を除いた `portfolio-r3-b0a50f` に100%配信。現行の環境設定と1 vCPU・512 MiB、同時受付8を読み戻した。正規URLは匿名と無効化した一時資格情報の双方で401。最終リビジョンでの既存招待資格情報を使った再診断は未実施。切り戻し先は `portfolio-recursive-3b0040`。機密情報を含まない証跡は `out/r2-integrated-live-QsVKbf/cloud-verification.json`。
- ローカルの Linux/amd64 統合コンテナで実サイトを測定した。A・91点、判定済み28/39、未確認10、対象外1、カバー率71.8%、診断処理1.1秒、cgroup の CPU 使用時間差668 ms、最大メモリ104.1 MiB。Web・HTML・PDF で DNSSEC、TLS 1.2・1.3、Carpathian の表示が一致。既存510テストは全件合格。
- 通常の証明書検証付き接続に、同じ公開 IPv4・SNI のもう一方の TLS 1.2 または1.3 接続を1回追加した。古いプロトコルや暗号の全数列挙は未確認。指定した `brevo1`・`brevo2` の公開鍵は両方取得した。実メールの署名検証は別。Carpathian の公開観測リストに接続先 IPv4 は未掲載だった。この投影の期限は2026-12-12 17:06 UTC。後続の取得に失敗したり期限を過ぎたりした場合は未照合。自動更新は登録していない。
- 実サイトの公開ルート HTML 267,925 B を1回取得し、資産なしの隔離 Playwright ワーカーで600 ms再生した。スクリプト関連要求18件（うち動的起点1件）、別オリジンの遮断27件、Cookie 0件。カウントには遮断された要求を含む。観測オリジンは `replay.invalid`、元サイトの実行結果は未確認。512 MiB 制限下の Linux cgroup peak は268.1 MiB。再生証跡は通常の採点・カバー率に含めない。
- 運用イメージは CPU・512 MiB のまま。1件につき1.1課金秒と8リクエスト、150円/USD を仮定した無料枠控除前の Cloud Run 概算は月100件0.46円、1,000件4.65円、10,000件46.46円。起動・再試行・ログ・転送や Registry を含まない。イメージ約93.45 MB圧縮。Playwright 専用イメージは約895 MBで、Cloud Run 上に再生ワーカーのネットワーク遮断を再現できていないため、Registry に追加していない。[Cloud Run 料金](https://cloud.google.com/run/pricing)
- ローカルの [CRL 検証コード](../bin/verify-crl-offline.c) は署名・発行元・鮮度などを検証し、分割・デルタ・IDP 付き CRL を拒否する。対象の実際の失効状態は未確認。完全な TLS 調査をする testssl.sh とブラウザー実行は本番 Web の経路に追加していない。
- 実測レポートと再生証跡の保存先は `out/r2-integrated-live-QsVKbf/`。[Carpathian の出典と投影](S3-carpathian-reputation-20261213.md)

### 再帰 DNSSEC の本番反映

- Basic 認証の401は、検証タグから正しいリビジョンの入口に到達して発生していた。旧版・前候補・再帰候補で Basic 設定、認証コード、許可ホスト、Origin が一致。履歴から、入力内容の不一致とヘッダー欠落のどちらかまでは特定できなかった。
- Basic 認証を維持したまま、一時資格情報を追加した `portfolio-verify-3b0040` で候補検証を行った。正規URLに100%配信した直後の再診断も成功し、いずれも A・90点、判定済み24、未確認12、対象外1、64.9%。**Unbound の公開 A 応答判定は署名の保護なし**で、同一ジョブの Web・HTML・PDF が一致した。
- 同じイメージの `portfolio-recursive-3b0040` で一時資格情報を外し、招待設定を含む元の環境変数と一致することを確認して100%へ切り替えた。正規URLの未認証アクセスは401。最終リビジョンで元の招待資格情報を使った診断は未実施。切り戻し先は `portfolio-r2-lp-1213`。
- 合成HTMLで Playwright のループバック隔離を検証した。許可 GET は3件、POST・別ポート・件数超過・WebSocket を遮断し、Service Worker を無効化。macOS Chrome 7プロセスの合計RSSは最大636.4 MiB。共有メモリを重複計上し得る測定でLinux/Cloud Runの実測ではないため、512 MiB での動作、外部 DNS・WebRTCの隔離は未確認。詳細 testssl とともに本番経路には追加していない。
- `bin/verify-ocsp-offline.c` を追加し、署名・応答者の権限・対象証明書・鮮度を合成データで検証した。対象の有効な応答は取得できておらず、失効は未確認。CAへの外部照会は行っていない。
- `bin/verify-release-feeds.mjs` を追加し、KEV 1,826件と EOL 3製品・23系列を保存原本から再現した。作業時点の投影・鮮度・読み込み制限は合格。実サイトでは版が確定せず、CVE・KEV・EOLは未照合。

### Cloud Run の DNSSEC 検証器と認証付き HTTP

- Unbound 1.17.1 の Debian 署名済みパッケージと IANA 照合済み KSK 38696 を同梱した。診断アプリからの問い合わせは固定ループバックの検証器に限り、Cloud Run の CPU・メモリ割当は変更していない。Linux コンテナ実測は HTTP 200、A・90点、23/37、1.1秒、CPU 約1.02秒、コンテナ最大 RSS 約93.2 MiB。
- Docker の既定 DNS 転送を通すと DNSSEC の根の署名を取得できず、Unbound が SERVFAIL と EDE 10 を返した。未署名の判定と分け、Web は未確認を返す。Cloud Run での認証付き実測も `portfolio-r2-dnssec-1213` では A・90点、23/37、62.2%、DNSSEC は検証結果を取得できなかった。HTTPS・Web・HTML・PDF の評価内容は一致した。
- 通常の HTTPS ハンドシェイクで OCSP stapling を要求し、実サイトで応答なしを確認した。失効の有無は未確認。CA への追加通信は行っていない。
- ブラウザー操作のタイムアウトは原因を特定できていない。認証付きのローカル端末コマンド `node bin/verify-cloud-run.mjs candidate` で代替し、既存 Basic 認証のパスワードは非表示で入力した。
- `portfolio-r2-recursive-1213` を Ready・配信0%で確認。OCI イメージは `sha256:d24ae6c06c4fdb8b981f8086923f75a024e6be31f1965dd4c4dc8bac4b48fa02`。固定の公開ルートヒントから DNSSEC の委任をたどり、メタデータ、特殊用途・プライベートアドレス、IPv6 は送信先から外す。ローカル Linux コンテナで自社サイトの A 応答を **unsigned** と判定した（1,211 ms）。Cloud Run の同候補は端末入力による Basic 認証で401だった。候補・前候補・配信版の資格情報設定は値を出力せず一致を照合した。候補の認証済み診断は未確認で、`portfolio-r2-lp-1213` が通常配信100%。

### 信頼チェーンと未確認項目の追加検証

- `portfolio-r2-trust-1213` を Ready・通常配信0%でデプロイ。コンテナは約80.3 MB、OCI イメージ `sha256:84c461e90b88f4eb8449aa23ca83eac8baf440b94aa734032b71b6712861566a`。既存テスト510件すべて合格。ローカルの Linux/amd64 コンテナはネットワーク無効で起動し、Basic 認証・HTML・PDFと、合成入力による照合を確認。認証済み候補の操作はブラウザー制御がタイムアウトしたため検証未完了。通常配信は `portfolio-r2-lp-1213` に100%。
- ローカルの更新版で実サイトを診断。HTTPS 200、946 ms、A・90点、採点10、判定23/37、未確認13、対象外1、カバー率62.2%。追加の判定は同じ HTTPS 接続での実行環境の信頼チェーン検証。取得できた中間証明書2件の期限も表示した。別の信頼ストア、提供プロトコル・暗号全体、証明書失効は引き続き未確認。
- Retire.js は既知ライブラリの正規ファイル名を優先し、同一パスのクエリ違いを後順位にした。再実測で16件中4件の本文を解析したが版の確定には至らなかった。保存されていた16件も再照合し版検出0件。実サイトの CVE・KEV・EOL は未照合のまま。HTML・PDF・JSON は `out/r2-trust-live-lqnPZV/`。
- DNSSEC は `bin/dnssec-local.mjs` を追加。macOS 標準 delv は暗号検証非対応のため、署名付き IANA ルート情報で確認した信頼アンカーと、既存の Unbound を用いた。公開 A 応答は 2026-12-13 00:35:23 JST に `unsigned`。これはローカル検証であり、Cloud Run レポートの62.2%には含まれない。[IANA](https://www.iana.org/dnssec/files)
- 失効は確認済みの OCSP ステープルがなく、CA 照会は実施していない。詳細TLS・動的スクリプト・動的Cookieは通常のCloud Run経路に接続していない。DKIMはセレクタが未登録。Feodoのデータ利用条件と取得認証、PSBLの商用結果提供と再配布の扱いは [一次資料の確認記録](S3-reputation-source-20261213.md) に記載。

### カバー率改善リリース候補

- `portfolio-r2-coverage-1213` を配信0%でデプロイ。候補イメージの OCI ダイジェストは `sha256:c4af50d65488dc56b3b56d77106a4a5fe22779b0880625af747099be5d711510`。通常配信は `portfolio-r2-lp-1213` の100%を維持。候補の [検証URL](https://r2-verify---portfolio-sa2557sbaa-an.a.run.app/) は認証後にフォーム表示を確認したが、ブラウザー操作が中断し、候補での診断成功は未確認。
- ローカルの同一診断処理で、実際の `aigent-ace.com` は HTTPS 200、A・90点、採点10項目、473 ms。全37項目の判定済みは20→22、未確認16→14、対象外1、カバー率54.1%→59.5%。設定済み自社ホストの同一オリジン JS 16件中4件を取得・照合したが、版を確認できたライブラリはなかった。追加の判定2件はサーバー証明書の有効期限と登録ホストの DNS SAN の一致。中間証明書の個別期限は対象に含めていない。
- `feeds` イメージには検証済みの CISA KEV・EOL 投影と通知・ライセンスを追加。コンテナ内では合成入力で CVE・KEV・EOL の照合を再現。実サイトでは照合できる版が得られず、未照合を維持。[データ出典](S2-data-provenance-20261213.md)
- HTML・PDF・JSON は `out/r2-coverage-live-CsYJvP/`。既存510件すべて合格。Linux/amd64 の既定・feeds ビルドとネットワーク無効での起動、Basic 認証、HTML・PDF取得を確認。
- Cloud Run の通常経路は詳細スキャン・ブラウザー実行を組み込まない。DNSSEC は検証器接続口までで、ローカルの `delv` は信頼アンカー未読込で検証不能だった。失効は未照会、DKIM はセレクタ未登録。Feodo は取得時の認証条件、PSBL は利用・配布条件の確認待ち。新規のスケジューラーや有料サービスは追加していない。

- プロジェクト `aigent-ace-1787626221131`（番号 `264012735928`）、東京の `portfolio`。現行の Basic 認証、1 vCPU・512 MiB、最小0・最大1、HTTP 同時受付8、日次の夜間停止と朝の再開を読み取った。Artifact Registry の直近2版保持・7日超削除ポリシーと、ビルド前の保管約81 MBを確認。リリースイメージの圧縮サイズは約80.3 MBで、push 時に基盤レイヤーの再利用を確認した。
- Billing Budget API で Cloud Run 対象の月100円 Spend cap が `CONFIGURED`、別の100円通知予算が存在することを確認。無料枠残量・実請求額は未確認。Cloud Monitoring のCPU・メモリ・リクエスト・通信メトリクスは `403 PERMISSION_DENIED`。
- 既存テストは510件合格、失敗0、スキップ0、todo 0。Linux/amd64 のリリースコンテナはネットワーク無効で起動し、Basic 認証とHTML・PDFを検証。実データの組み込みは出典付き Retire.js 投影に限定した。
- Artifact Registry に `viewer:20261213-r2` を登録した。イメージダイジェストは `sha256:4b2d6099756785f75f2a17a6a8706e5e5fbc2615745817d57c3960bcadf493b7`。同ダイジェストの `portfolio-r2-1213` をデプロイし Ready を確認。候補の [r2-verify](https://r2-verify---portfolio-sa2557sbaa-an.a.run.app/) では、無認証の画面とPDFが401。本番の [正規URL](https://portfolio-264012735928.asia-northeast1.run.app/) も無認証で401。
- 初回は `portfolio-00005-6v2` が通常トラフィック100%。認証後に検証タグのフォームが正規 Origin と異なるため403になる問題を確認し、タグの正確な Origin と Host の組み合わせを明示許可した。
- 招待制LPを追加した `portfolio-r2-lp-1213`（イメージ `sha256:c7d8519b21727c79cd1438e4a6213cc174a43f3a5427e32e2913db25e28d7c10`）を検証。Brave の認証済みセッションでトップから自社サイトを診断し、HTTP 200、A・90点、処理0.3秒、レーダー上の分野別得点、HTML の同じ結果、`out/r2-live-v1UgoD/cloud-run-lp-candidate.pdf` の同じ結果を確認。未認証の結果・HTML・PDF はすべて401。全510テスト合格後、通常トラフィックをこのリビジョンに100%切り替えた。
- 正規URLから認証後の再診断は未確認。切り戻し先は `portfolio-00005-6v2`。
