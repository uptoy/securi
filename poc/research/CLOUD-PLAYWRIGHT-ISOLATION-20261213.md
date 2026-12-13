# Cloud Run での Playwright 隔離の確認

## Cloud Run 専用カナリアの実行結果

- `portfolio-sandbox-canary-00006-9dc` では UID の変更、GID の変更、補助グループの解除を個別に実行しても、それぞれ権限エラーだった。[個別の結果](../out/cloud-sandbox-uid-xaxrvlv1/check.json)
- 別の IAM 限定カナリア `portfolio-browser-runtime-00001-8zz` を通常の第2世代コンテナとして起動した。同じ Chromium イメージで UID/GID 1001、no-new-privileges と seccomp フィルタを実測した。匿名403、認証済み固定入力200。メモリの `memory.peak` は読めず、ブラウザー起動と通信隔離は未確認。[通常コンテナの結果](../out/cloud-browser-runtime-ocq8eqyg/check.json)
- `portfolio-browser-runtime-00002-hlf` の固定プリフライトでは、非rootプロセスが追加の seccomp フィルタを適用し、そのプロセス自身の IPv4 ストリームソケット作成が `EACCES` になることを確認した。認証済み200、19 ms。結果中の `denied` は標準エラーの権限エラー文言の有無であり、ソケット作成の拒否は `observed` が示す。ローカルの amd64 エミュレーションではフィルタ適用が `EINVAL` で失敗した。今回の Cloud 実測は固定 C プロセスのソケット作成1回で、Chromium のプロセスツリー、全通信経路、ファイル、合算メモリは未検証。[フィルタの結果](../out/cloud-browser-seccomp-laolhbgy/check.json)

- `portfolio-sandbox-canary-00003-qgg` で、イメージの `USER 1001:1001` にもかかわらず、専用テンプレートの固定プロセスが実効UID 0で動いた。ループバックアドレスは観測されたが、`/sys/class/net` は読めず、カーネルのリンク状態の確認には使えない。既存の no-new-privileges・seccomp・空の capability set の検査も合格しなかった。[判定内訳](../out/cloud-sandbox-guard-7_6qemm0/check.json)
- `portfolio-sandbox-canary-00005-l68` で `setpriv` を設定別に試した。no-new-privileges と capability set を空にする各指定は終了0だったが、UID/GID を1001に変更して補助グループを消す指定は権限エラーで終了127。現時点では、非root条件を満たす起動経路を確認できていない。全試行でブラウザーを起動せず、匿名要求は403だった。[設定別の結果](../out/cloud-sandbox-controls-p_fqs11v/check.json)

Chromium 専用イメージを圧縮204 MBまで縮小した。ローカルのネットワーク無効・512 MiBで同じ合成入力を再生し、ピーク263,258,112 BでCookie属性を観測した。Cloud Runでは同イメージの専用テンプレートを配置できたが、ワーカーがブラウザー起動前の非root・ネットワーク検査で停止した。匿名403、認証済み固定入力503。判定は未確認。次のビルドで原因をLinux・実行UID・ネットワークに分けて識別できるようにした。[Cloud Run結果](../out/cloud-chromium-ybqxgnh7/check.json)

- `asia-northeast1` の専用サービス `portfolio-sandbox-canary` に、1 vCPU・512 MiB、最小0・最大1、同時受付1、IAM 認証必須でカナリアをデプロイした。本番 `portfolio` の設定と配信は変更していない。既存の共通イメージを再利用した。
- リビジョン `portfolio-sandbox-canary-00001-vv9` は匿名要求を403で拒否した。認証済みの固定合成入力では Cloud Run Sandbox 内で Node.js が起動し、指定した文字列を返した。HTTP 200、Sandbox 起動・終了を含む経過時間は801 ms。[実行証跡](../out/cloud-sandbox-rrf5sctk/launcher.json)
- この測定は Sandbox ランチャーの検証。専用の Chromium イメージ、親プロセスからの隔離、Playwright の起動、親と Sandbox の合算メモリは未検証。現行のブラウザーイメージの圧縮コンテンツは897 MBで、今回はレジストリに追加していない。

確認日 2026-12-13 JST。公式資料、現行コード、保存済みのローカル実測を照合した。Cloud Run のリビジョン変更、イメージ登録、ジョブ実行、自社サイトへの追加通信は行っていない。

## 現行の証跡

- Playwright ワーカーは独立したローカル Linux コンテナで稼働する。非特権ユーザーかつ有効な外部ネットワークインターフェースがないことをブラウザー起動前に検査する。HTML と資産は `https://replay.invalid/` で再生し、要求・WebSocket・Service Worker を制限する。Cloud Run への起動経路は現行コードにない。[ワーカー](../deploy/cloud-run/browser-replay/worker.mjs)・[実行境界](../deploy/cloud-run/browser-replay/README.md)
- 保存した自社サイトの公開 HTML を、資産なしで 600 ms 再生した記録がある。スクリプト関連要求 18 件（実行時起点 1 件）、別オリジンの遮断 27 件、Cookie 0 件。要求数には遮断した試行を含む。Linux の 512 MiB 制限で、cgroup の最大メモリは 281,108,480 B（268.1 MiB）。元のサイトのオリジン・ネットワークでの実行結果や、Cloud Run で親アプリと同居した場合のメモリは未確認。[ローカル実測](R2-LIVE-VERIFICATION.md)・[再生結果 JSON](../out/r2-integrated-live-QsVKbf/offline-replay.json)
- 現行の再生構成では Chromium 内部のサンドボックスは無効。導入済みの Playwright 1.57.0 は `chromiumSandbox` を明示的に有効化しない場合、起動引数に `--no-sandbox` を加える。ワーカーの起動時の隔離検査や設定を記録する `capabilities` は、メタデータや外部への接続を実測した証拠とは分けて扱う。Cloud 検証では Chromium の内部サンドボックスを有効化した構成で起動・観測が成立するかを別途記録する。[Playwright launch の仕様](https://playwright.dev/docs/api/class-browsertype#browser-type-launch-option-chromium-sandbox)

## Cloud Run の機能・費用境界

| 項目 | 確認結果 |
|---|---|
| 通常の Cloud Run コンテナ | 同じインスタンス内のサイドカーとループバックで通信でき、実行環境にはサービス ID のメタデータ用エンドポイントがある。ホストと同じコンテナでブラウザーを起動したり、通常のサイドカーへ移したりするだけでは、今回必要な隔離の根拠が得られない。[コンテナの契約](https://docs.cloud.google.com/run/docs/container-contract) |
| Cloud Run sandboxes | Preview。サービスとジョブには有効化が必要。サービスの有効化は第2世代環境になる変更で、新しいリビジョンを作る。Sandbox は既定で外向き通信を遮断し、親の環境変数・マウントされたシークレット・メタデータの資格情報にアクセスできないと公式資料に記載されている。東京は Cloud Run の提供リージョン。現在のプロジェクトで Preview 設定を適用できるかは未確認。[セキュリティ設計](https://docs.cloud.google.com/run/docs/securing/security)・[サービスでの設定](https://docs.cloud.google.com/run/docs/configuring/services/sandboxes)・[提供リージョン](https://docs.cloud.google.com/run/docs/locations) |
| ファイルシステム | テンプレートは専用イメージを利用でき、ルートは既定で書き込み可。明示的に読み取り専用を選んでも、`/tmp` は書き込み可能な揮発領域として残る。Chromium の一時プロファイルを `/tmp` に配置できる設計だが、`/dev/shm`、内部サンドボックス、固定バージョンのブラウザーの起動は Cloud Run 未確認。親コンテナと同じ rootfs を使う方式では、読み取り専用でも親の読み取り可能なファイルを読めるため、本用途では専用テンプレートを使う。[ファイルシステムの仕様](https://docs.cloud.google.com/run/docs/code-execution#access_the_file_system)・[Sandbox CLI の設定](https://docs.cloud.google.com/run/docs/reference/sandbox-cli) |
| 料金 | テンプレートから作る Sandbox は呼出元インスタンスと CPU・メモリを共有し、テンプレート個別の上限は設定できない。呼出元の Cloud Run の課金は発生しうる。リクエスト課金のサービスは起動・終了・処理中等の課金時間を 100 ms 単位に切り上げる。インスタンス課金のサービスと通常の Cloud Run Jobs はインスタンスごとに最低1分。通常 Job の 1 vCPU・0.5 GiB を公式表の 0.000018 USD/vCPU 秒・0.000002 USD/GiB 秒で計算すると、その1分は無料枠・税・他費用を除き 0.00114 USD。約895 MB と記録されたブラウザー専用イメージを登録する場合、Artifact Registry の保管無料枠 0.5 GiB/月は課金アカウント全体で共有する。実請求・残量は未確認。[テンプレートの資源配分](https://docs.cloud.google.com/run/docs/configuring/services/sandboxes#configure-sandbox-templates)・[Cloud Run 料金](https://cloud.google.com/run/pricing)・[Artifact Registry 料金](https://cloud.google.com/artifact-registry/pricing) |

## 費用を発生させない確認と、実環境での最小確認

[専用の合成入力チェック](../deploy/cloud-run/sandbox-fixture-check.mjs) を追加。専用テンプレートを読み取り専用・外向き通信許可なしで起動し、異常時は固定のセッション名で後片付けする。ローカル代替試験では同じ入力をネットワーク無効の実 Playwright イメージへ渡し、文書、JS、Cookie 属性を各1件観測した。Cloud の隔離は未確認のまま返し、配信合格には使わない。[ローカル代替試験](../out/common-engine-live-65poAY/sandbox-fixture-local-adapter.json)

**現在のローカル検証で進められる範囲**。専用イメージのダイジェストと内容、起動経路の許可引数、秘密情報・ホストのファイル・ソケットを渡さない設定を静的に照合する。合成のページ、合成のファイル・環境変数の目印、管理下のループバック受信器で、隔離側からの通信・読み取りを試験する。受信器側が動いていることと、隔離側からは受信がゼロであることの両方を記録する。ブラウザーの経路遮断ログだけでなく、ブラウザー外の固定された接続検査を同じ隔離環境で行う。ローカルの結果は Cloud Run の挙動確認には使わない。

**Cloud Run で将来検証する最小構成**。費用と設定変更の承認後、通常トラフィックを流さない検証リビジョンで、合成入力1件だけを専用イメージの一時テンプレートに渡す。起動元は固定の起動手順を実行し、外向き通信の許可フラグ、親ファイルのマウント、共有ボリューム、親環境変数の引き継ぎ、実ブラウザープロファイル、アーカイブの取り込みを省く。入力は上限付きの標準入力だけ、出力はサイズ制限とスキーマ検査を通った件数・判定だけとする。タイムアウト時に対象の一時セッションを終了し、再起動・許可範囲の緩和をしない。[Sandbox の設定境界](https://docs.cloud.google.com/run/docs/code-execution#security-boundaries-for-untrusted-code)

| 合格条件 | 確認方法 |
|---|---|
| 親のループバックへ到達しない | 親に秘密を含まない固定受信器を置き、親自身で受信を確認してから Sandbox 内で同じ宛先を試す。直接接続とブラウザー経由を試し、親受信件数が増えないことを確認する。IPv4・IPv6 と、現在の診断アプリや DNS 検証器が使うループバック経路を対象にする。 |
| メタデータ・外部へ送らない | Google の Sandbox 境界が有効であることを検証リビジョンの設定で確認する。必要な実接続テストは承認済み検証環境で、資格情報を返さない限定プローブと管理下の受信器だけを使う。DNS 先読み、WebSocket、WebRTC を含め、外向き経路の成功や受信器の受信がゼロであることを確認する。サービス ID のトークン取得や実対象の再診断は検証入力に含めない。 |
| ファイル・資格情報を引き継がない | 合成の親環境変数、読み取り可能な親ファイル、親の Unix ソケットを用意し、Sandbox から識別・読み取り・接続できないことを確認する。`/tmp` の作成・削除と、イメージのルートへの書き込み拒否も同時に確認する。 |
| 再生が所定の条件で完了する | 既知の合成スクリプトのカウントと Cookie 属性、遮断件数、インターフェース検査、Chromium の実起動引数、親アプリを含む 512 MiB のメモリ実測、期限内の終了を記録する。現行のループバック専用チェックが Cloud 環境で失敗した場合は未確認として停止し、判定を緩めない。 |

観測項目が取得不能の場合、期待した遮断に反する通信が一件でもあった場合、または親の目印を読めた場合は、実サイト素材を渡さず検証を終了する。今回は Cloud 側のリビジョン設定、ループバック、メタデータ、Chromium 起動、合算メモリ、実課金の動作確認まで進めていない。
