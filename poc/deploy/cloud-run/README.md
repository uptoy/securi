# Cloud Run 限定閲覧版（履歴）

> **履歴文書**: 本書の Cloud Run 配信（サービス候補名 `portfolio`、イメージ `portfolio-cloud-run:*`）は旧配信であり、現行の公開先ではない。現行本番はさくらVPS（crawl5、`securi-portfolio:sakura-replay`）で、正本は [docs/operations/INFRASTRUCTURE.md](../../../docs/operations/INFRASTRUCTURE.md) である。本書はビルド手順と実測の履歴証跡として保持する。手順を実行可能形のまま残しているため、利用前に履歴であることを確認すること（D18-02 / D18-10）。

対象（履歴）は既存の AIGENT ACE プロジェクト `aigent-ace-1787626221131`。リージョンは東京 `asia-northeast1`、サービスと Docker リポジトリの候補名は `portfolio` であった。Mac で作成した架空データの HTML・PDF をローカルでビルドし、限定配信用イメージに同梱する構成だった。

## ローカルのビルド

空のステージングディレクトリに Dockerfile、`bin/portfolio.mjs`、`node bin/build-portfolio-demo.mjs`（PDF は `src/web-report.mjs` の製品レンダラーで生成し、Chrome で印刷しない）で生成した `report.html`・`report.pdf`、IAP の公開検証鍵 `iap-public.jwks.json` を配置する。鍵の公式取得先は `https://www.gstatic.com/iap/verify/public_key-jwk`。ローカル試験には合成鍵の公開部分を使用する。

`docker build --platform linux/amd64 -t portfolio-cloud-run:local <ステージングディレクトリ>` でビルドする。アプリは既定でコンテナ内部の `0.0.0.0:$PORT` にバインドする。IAP の公開署名鍵は更新し、新しい鍵と従来鍵が重なる期間にリビジョンを差し替える。鍵が見つからない場合は拒否する。 [Cloud Run コンテナ要件](https://docs.cloud.google.com/run/docs/container-contract) · [IAP 署名検証仕様](https://docs.cloud.google.com/iap/docs/signed-headers-howto)

## 承認後のデプロイ

1. 対象プロジェクトを明示して Cloud Run・Artifact Registry・IAP の API を有効化し、同リージョンの標準 Docker リポジトリを確認する。ローカルビルド済みイメージだけを登録する。課金対象のスキャンと Cloud Build に依存しない。
2. Cloud Run に直接 IAP を適用。IAP サービスエージェントに対象サービスの invoker、招待者だけに対象サービスの IAP access 権限を付与する。組織外招待では OAuth の追加設定を確認する。 [Cloud Run の IAP 設定](https://docs.cloud.google.com/run/docs/securing/identity-aware-proxy-cloud-run)
3. サービス構成は `--min=0 --max=1 --cpu-throttling --cpu=1 --memory=512Mi --iap --no-allow-unauthenticated --invoker-iam-check`。`PORTFOLIO_IAP_AUDIENCE=/projects/264012735928/locations/asia-northeast1/services/portfolio` を与える。未使用時は0にスケールする。 [gcloud run deploy](https://docs.cloud.google.com/sdk/gcloud/reference/run/deploy)
4. 招待済みの閲覧、非招待・未認証アクセスの拒否、PDF の GET・HEAD、既定 URL を含むアクセス経路、招待取消後の拒否を確認する。

## 費用の前提

月1,000リクエスト、課金対象300秒、1 vCPU・512 MiB、Registry 保管と配信転送を各0.1 GiB、ログ0.01 GiBと仮定。共有無料枠に余裕があると月約0〜2円、全枠消費済みの同条件では概ね5円。1米ドル150円の試算。実際の JPY SKU、転送先、他プロジェクトとの共有枠によって変わる。Registry は先頭0.5 GiB月が請求先単位で無料。同リージョンの Cloud Run への転送は無料。基本 IAP は追加料金なし。

100円/月のプロジェクト予算は通知用。最大1インスタンスも課金上限として機能しない。 [Cloud Run 料金](https://cloud.google.com/run/pricing) · [Registry 料金](https://cloud.google.com/artifact-registry/pricing) · [IAP 料金](https://cloud.google.com/iap/pricing) · [予算アラート](https://docs.cloud.google.com/billing/docs/how-to/budgets)

## Basic 認証での閲覧

`Dockerfile.basic` の起動には `PORTFOLIO_BASIC_CREDENTIALS` が必須。招待者単位で、ユーザー名をキーとして `username:password` の SHA-256 を小文字16進で持つ JSON オブジェクトを、実行時の設定で渡す。パスワードは招待者ごとに暗号学的乱数32バイトから Base64URL で生成し、43文字を使う。指定された任意長のパスワードには、16バイトのランダムソルトと32バイトの scrypt ダイジェストを `scrypt:<salt hex>:<digest hex>` として用いる。平文パスワードはイメージやログに入れない。招待を取り消す場合は該当エントリを削除した設定をデプロイする。

HTML・PDF の GET と HEAD は同じ Basic 認証を要求する。Cloud Run の入口設定を変える前に、別のローカル環境で未認証・誤資格情報が401、有効な各招待資格情報が200になることを確認する。Cloud Run の入口を公開すると、不正なアクセスもコンテナに到達し、課金対象になり得る。PORTFOLIO_AUDIT_HOSTS が未設定の場合、診断ルートは無効。


## 毎日の稼働時間

東京リージョンの Cloud Scheduler が日本時間の0:00に `portfolio-midnight-stop` を実行し、Cloud Run を手動0台にする。9:00に `portfolio-morning-resume` が自動モードへ戻す。日中は従来の最小0・最大1を適用する。ジョブは専用サービスアカウントを使い、更新権限を `portfolio` に限定する。停止時間も Artifact Registry の保管は継続する。 [Cloud Run の定時スケーリング](https://docs.cloud.google.com/run/docs/configuring/services/manual-scaling#schedule-based-scaling-example) · [Cloud Scheduler 料金](https://cloud.google.com/scheduler/pricing)

## Web 簡易診断を有効にする

Basic 認証版のビルドコンテキストは「拡張診断のビルド」に従って用意する。

既存の Basic 認証設定に加えて、`PORTFOLIO_AUDIT_HOSTS` に承認済みの完全一致ホスト名をカンマ区切りで、`PORTFOLIO_AUDIT_ORIGIN` に正規の HTTPS オリジンを指定する。診断ルートは allowlist 設定時だけ有効。再デプロイ時は最小0・最大1、並行リクエスト数は進捗ポーリングを許す2以上を維持する。1台の中で診断は同時1件。

ポートフォリオの既定値 `PORTFOLIO_AUDIT_AUDIENCE=internal` では等級・点数を表示する。営業向けの表示には `PORTFOLIO_AUDIT_AUDIENCE=external` を指定する。結果画面・HTML・PDF で等級・点数・CISA KEV の照合結果を伏せる。

結果保持はメモリ内で最大20件、30分。スケールゼロ・夜間停止・再配置で消える。PDF は日本語の標準 CID フォントを参照し、ビューアーによる代替表示があり得る。Linux ローカル試験は外部通信を無効にした状態で、診断応答を合成して行う。

試算は診断1,000件、1件あたり10秒、1 vCPU・512 MiB。追加約10,000 vCPU秒と5,000 GiB秒。共有無料枠に余裕があればこの分の CPU・メモリは無料。枠消費済みなら米国基準料金相当で約0.25米ドル、1ドル150円換算で約38円（起動・追加リクエスト・転送・税を除く）。 [Cloud Run 料金](https://cloud.google.com/run/pricing)

### 費用の再試算と詳細診断の扱い（r2）

- 月100・1,000・10,000件の試算、支出上限の反映遅延と超過課金のリスク、実測の手順は [費用試算（r2）](../../research/cost-model-r2.md) にまとめた。1件あたり2秒と15秒の2つの場合で試算しており、上の10秒の試算より新しい。
- 月100円の上限の扱いは、文書間で「通知用」と「支出上限 CONFIGURED」の記録が食い違う。再デプロイの前に、対象・動作・判定の基準と遅延をコンソールで確認する。
- `artifact-cleanup.json` は Artifact Registry の保持方針で、`viewer` で始まるパッケージの最新2版を保持し7日超を削除する。**適用すると削除を伴う履歴の方針であり、現行本番（さくらVPS、`securi-portfolio:sakura-replay`）には関係しない。** 旧リポジトリ `portfolio` には 2026-12-13 の読み取り時点でこの方針が残り、`viewer` パッケージ 41 版が対象だった（[CLOUDRUN-CLEANUP §3](../../../securi-oss-audit-v2/CLOUDRUN-CLEANUP.md)。旧リポジトリの処分は承認 (h) 済みで、AK286 により削除完了と台帳に記録されている）。対象 prefix を `portfolio` や `securi-portfolio` に変えて適用しないこと。再適用・解除・prefix 変更は別承認のうえ、削除対象の一覧を先に取得して行う（[INFRASTRUCTURE §6](../../../docs/operations/INFRASTRUCTURE.md)）。
- Nuclei・ZAP・Wapiti・testssl.sh・Trivy・Nikto はこのイメージに入れない。
- Cloud Run の診断ルートは受動的な確認だけを行う。
  - 対象は、登録済みホストと所有確認済みホスト。
  - 公開チェックを有効にした場合は、登録外の公開ホストも対象になる。この場合は公開 DNS と HTTPS HEAD 1 回だけを確認する。
- 能動的診断は、ローカルの検証環境 http://127.0.0.1:3000 だけで行う。


## 拡張診断のビルド

### testssl.sh の固定ループバック検証

`Dockerfile.tls-fixture` は、コミット `f14f6610b86fa76735ec935a9b9d165e1eec51ee` の未改変の `testssl.sh`、`etc/`、GPL v2 の `LICENSE` を名前付きコンテキスト `testssl` から同梱する。専用イメージ内で使い捨て証明書の TLS サーバーをループバックに起動し、同じコンテナ内からプロトコルの設定だけを検査する。入力 URL・DNS 照会・外部送信・脆弱性検査の経路は設けない。公開診断の TLS 結果とは区別する。

リビジョン `portfolio-tls-protocol-fixture-00001-fkh` は匿名403、認証後200。固定ループバックで TLS 1.2・1.3 を観測し、処理時間は4.641秒。比較用のローカル Docker ではネットワーク無効・512 MiB で29.251秒。課金時間および実請求額は未確認。クラウド実行証跡（`out/cloud-tls-protocol-uomm03n8/check.json`、リポジトリ外） · HTML（`out/cloud-tls-protocol-uomm03n8/report/execution.html`、リポジトリ外） · PDF（`out/cloud-tls-protocol-uomm03n8/report/execution.pdf`、リポジトリ外）

### 管理者向け Trivy 構成検査

`trivy-advisories` ターゲットは、承認済み CycloneDX 文書と公式 Trivy DB の固定ダイジェストを指定して照合する。最初に DB だけを GHCR から取得し、有効期限とハッシュを確認したうえで、DB 更新を無効にして固定 SBOM を照合する。SBOM を GHCR に送信しない。これは公開診断の採点やサイトの悪用可否の判定には使用しない。

`portfolio-trivy-advisories-00003-cps`（1 vCPU・4 GiB）は、初回とキャッシュ期限後に公式 GHCR の `:2` マニフェストを取得し、本文・ダイジェストヘッダー・成果物の形式を照合する。DB 本体の取得と照合には解決済みの固定参照と空の作業ディレクトリを使う。エラー時は未確認を返し、60秒の待機後に再試行できる。過去の固定ダイジェストを指定するモードも利用できる。

最新候補は匿名403、認証後200。所見564件・重複を除いた公開CVE 304件を13.823秒で集計した。直後の再要求は76 msで同じ証跡を返した。期限切れを実時刻でまたぐ再照合と実請求額は未確認。実測（`out/cloud-trivy-advisories-g61yyzhu/check.json`、リポジトリ外） · HTML（`out/cloud-trivy-advisories-g61yyzhu/report/execution.html`、リポジトリ外） · PDF（`out/cloud-trivy-advisories-g61yyzhu/report/execution.pdf`、リポジトリ外）

同リビジョンの Monitoring で12:23 JST終了時点に観測した集計は、課金対象インスタンス時間12.046秒、CPU割当41.674 vCPU秒、メモリ割当46.930 GiB秒。成功2リクエストを含め東京の公開単価・1 USD＝150円で換算した参考額は約0.168円。無料枠・保管・転送・税および確定請求額は含まない。[Cloud Run 料金](https://cloud.google.com/run/pricing)

承認済みコンテナイメージの構成一覧を取得するときは、`Dockerfile.trivy-config` の `trivy-sbom` ターゲットを使う。名前付きコンテキスト `approved` に、対象の `linux/amd64` イメージを書き出した `image.tar` と、対応する Trivy の `LICENSE` を用意する。ビルド引数 `ARCHIVE_SHA256` にアーカイブのダイジェストを指定する。ワーカーは起動時にも検証する。IAM 限定の `POST /approved-sbom` は固定アーカイブの集計を返し、`POST /approved-sbom/document` は生成した CycloneDX を返す。文書の SHA-256 は集計と照合できる。CVE またはシークレットの検査には使わない。

`portfolio-trivy-sbom-00001-ss9`（1 vCPU・1 GiB）で、承認済みの共通エンジンイメージから310コンポーネントの CycloneDX 1.7 を7.764秒で生成した。匿名403、認証済み200、SBOM 文書は集計に記録した SHA-256 と一致した。課金対象時間・実請求額は未確認。実行証跡（`out/cloud-trivy-sbom-5lxp41c_/check.json`、リポジトリ外） · HTML（`out/cloud-trivy-sbom-5lxp41c_/report/execution.html`、リポジトリ外） · PDF（`out/cloud-trivy-sbom-5lxp41c_/report/execution.pdf`、リポジトリ外）

`Dockerfile.trivy-config` は固定 Trivy バイナリと、承認済み Dockerfile 1件を同梱する。名前付きコンテキスト `approved` に `Dockerfile` と Trivy 版に対応する `LICENSE` だけを置き、ビルド引数 `INPUT_SHA256` に入力の SHA-256 を指定する。構成検査ではチェックの更新・バージョン確認・テレメトリーを無効にする。公開フォームと分離し、IAM 付き `POST /approved-config` で固定入力だけを実行する。

Cloud Run リビジョン `portfolio-trivy-config-00001-bl6` で、共通エンジンの Dockerfile に対する検査を実行した。匿名403、認証済み GET は404、認証済み POST は200。通過25・指摘2・例外0、検査時間3.095秒。課金対象時間・実請求額は未確認。対象の脆弱性評価や公開診断の採点には含めない。実行証跡（`out/cloud-trivy-config-utwiqr8u/check.json`、リポジトリ外） · HTML帳票（`out/cloud-trivy-config-utwiqr8u/report/execution.html`、リポジトリ外） · PDF帳票（`out/cloud-trivy-config-utwiqr8u/report/execution.pdf`、リポジトリ外）

### Web とローカル CLI の共通イメージ

`securi/poc` から、`node bin/stage-engine.mjs <新規ステージングディレクトリ> <検証済みデータと見本のディレクトリ>` を実行する。生成される `bin/` と `src/` は Web と共通 CLI の依存ファイル、`demo/` と `data/` は見本と承認済みの Retire・KEV・EOL 投影およびライセンスです。元のリポジトリ全体を名前付きビルドコンテキストに渡さない。

`docker build --platform linux/amd64 --pull=false --build-context engine=<ステージングディレクトリ> --build-arg ENGINE_MANIFEST_SHA256=<ステージングディレクトリ>/engine-manifest.json の sha256> -f deploy/cloud-run/Dockerfile.engine -t portfolio-cloud-run:shared-engine-local deploy/cloud-run` で共通イメージを作る。`ENGINE_MANIFEST_SHA256` は必須で、欠落・不一致では `Dockerfile.engine` の照合 `RUN` が失敗する（T-042）。ステージング自体も valibot 同梱物の lock integrity 照合に失敗すると止まる（T-051）。実行ファイルとデータはイメージ内で読み取り専用になる。起動時に非 root の Unbound と Web を開始する。DNS の既定は `platform` で、承認済みの再帰構成は `PORTFOLIO_DNSSEC_RESOLUTION=recursive` を実行時に指定する。

#### 認証既定の一覧（`PORTFOLIO_AUTH`、T-052）

イメージごとに既定は割り、一律には統一しない（入口が対象ごとに異なるため）。実行時の `-e` / `--env-file` がイメージ既定を上書きする。選択は以下の表に従い、Dockerfile 冒頭のコメントにも同じ一覧を置く。

| 対象 | `PORTFOLIO_AUTH` 既定 | 備考 |
|---|---|---|
| `deploy/cloud-run/Dockerfile` | `iap` | Cloud Run IAP 専用（履歴） |
| `deploy/cloud-run/Dockerfile.basic` | `basic` | Basic 認証版 |
| `deploy/cloud-run/Dockerfile.engine` | `basic` | 共通エンジン（現行の主経路） |
| `bin/portfolio.mjs`（env 未設定） | `cloudflare` | コード側既定。さくら等は runtime env で上書き |
| その他の deploy Dockerfile（`Dockerfile.dnssec` は基底継承、browser-replay / crypto-tools / retire-tools / tls-fixture / trivy-config はツール・fixture） | 設定なし | Web 配信イメージではない |

Carpathian 照合を提供する場合は、検証済みの `carpathian-ipv4.json` をステージング入力に置く。ローカルと Cloud Run の双方で同じイメージを使い、`PORTFOLIO_AUDIT_CARPATHIAN=/app/data/carpathian-ipv4.json` と `PORTFOLIO_AUDIT_CARPATHIAN_SHA256` にマニフェストで照合した SHA-256 を指定する。鮮度を超えたデータの判定は未確認になる。

共通イメージの `PORTFOLIO_AUDIT_CARPATHIAN_REFRESH=1` は、最初の通常診断とキャッシュ期限後に公式の公開マニフェストと IP リストを取得する。取得先は固定され、対象 URL・接続先 IP・認証情報は送らない。提供元の生成時刻、配布条件、件数、形式を既存 CLI と同じ規則で検証し、返されたリストをローカルで照合する。通信失敗時は有効な保持データを使い、期限切れなら未確認を表示する。[Carpathian 利用条件](https://carpathian.ai/threat-intelligence)

ローカル CLI は、同じ環境変数を使って起動した共通イメージのコンテナ内で `docker exec <コンテナ> node /app/bin/diagnose-shared.mjs /out/<新規出力ディレクトリ>` を実行する。`/out` は実行ユーザーが書き込める出力専用のマウントとする。対象通信を伴う実行は承認済みの対象と範囲に限る。オフラインのブラウザー再生と署名検証は、それぞれ独立したローカル工程で扱う。

### 従来の Basic 認証イメージ

空のステージングディレクトリに、`Dockerfile.basic` の `base` ステージの各 `COPY` で指定されたファイルを配置する。

`Dockerfile.basic` の COPY 全件に対応するステージング配置は次のとおり。`base` の COPY に加え、`feeds` / `full` ターゲットの COPY も含める。

| ステージング内の位置 | ファイル | 備考 |
|---|---|---|
| 直下 | `deploy/cloud-run/Dockerfile.basic`、`bin/portfolio.mjs`、`bin/diagnose-shared.mjs`、合成データの `report.html`・`report.pdf` | `base` |
| 直下 | `src/` から Dockerfile に列挙された `.mjs`（サブディレクトリ付きの指定を除く） | `base` |
| `detect/` | `src/detect/fingerprints.mjs` | `base` |
| `normalize/` | `src/normalize/common.mjs` | `base` |
| 直下 | `retire-projection.json`・`LICENSE-Retire.md`・`NOTICE-Retire.md` | `base` |
| `fonts/` | `fonts/NotoSansJP-Regular-subset.ttf`・`fonts/cidmap.json`・`fonts/OFL.txt`（取得元は `poc/data/fonts/`） | `base`。`/app/data/fonts/` へ COPY される |
| 直下 | `kev-projection.json`、`eol-projection.json`、`LICENSE-endoflife.date.txt` | `feeds` 以降 |
| 直下 | `LICENSE-CISA-KEV.txt`（取得元は `poc/data/kev/`） | `feeds` 以降。`kev-projection.json` と対で配置する |
| 直下 | `product-advisories.json` | `feeds` 以降の COPY に含まれる。ただし読込用 env（`PORTFOLIO_AUDIT_PRODUCT_ADVISORIES` / `_SHA256`）は Dockerfile に設定されず、ファイル同梱のみで機能は opt-in のままである |
| 直下 | `carpathian-ipv4.json` | `full` 専用。外部取得・投影が前提でリポジトリ単体には無い（下記「full ターゲットの生成手順」） |

`bin/project-web-advisories.mjs` に、版確認済み Retire.js の `jsrepository-v6.json`、40桁のコミットID、出力パス、そのコミットの検証済み日時（ISO 8601）を順に指定して `retire-projection.json` を生成する。投影には版の識別パターン・照合用ハッシュ・CVE ID・影響範囲を収録する。Web 診断は取得済み HTML 内の参照名を照合する。同じコミットの `LICENSE.md` と `NOTICE.md` を `LICENSE-Retire.md`、`NOTICE-Retire.md` としてステージングに追加する。`PORTFOLIO_AUDIT_DKIM` は登録ホスト別に既知の DKIM セレクタ（最大3件）を設定する任意の JSON。

既定のターゲットでは KEV・EOL の投影をステージングに含めず、起動時は両方とも未照合になる。投影を同梱しないイメージに切り替える場合は、イメージ内の旧パスを指している `PORTFOLIO_AUDIT_KEV`・`PORTFOLIO_AUDIT_EOL` の設定を解除する。

両データの同梱を承認したリリースでのみ、ステージングの直下に検証済みの `kev-projection.json`・`eol-projection.json` と、対応する `LICENSE-CISA-KEV.txt`（取得元は `poc/data/kev/`）・`LICENSE-endoflife.date.txt`、`product-advisories.json` を配置し（上表参照）、ビルド時に `--target feeds` を指定する。起動時に `/app/data/` の各投影を読み込む。投影の元ファイルはステージングに含めない。データの鮮度と SHA-256 の検証結果をリリース記録に残す。

`full` ターゲットは外部の鮮度付き入力を前提とするため、リポジトリ単体ではビルドできない。`carpathian-ipv4.json` はリポジトリに同梱されておらず、生成から2時間以内の投影と `CARPATHIAN_SHA256` ビルド引数（必須）が要る。本番フローでは `full` は未使用であり、現行経路は共通エンジン（`Dockerfile.engine`）が主である（INFRASTRUCTURE §8）。

#### full ターゲットの生成手順

`securi/poc` から次を順に実行し、生成後2時間以内にビルドする。

```sh
# 1. manifest と blocklist を取得する（固定オリジン。取得先はコードで固定）
curl -fsS -o manifest.json https://api.carpathian.ai/public/threat-intel/manifest
curl -fsS -o blocklist.txt https://api.carpathian.ai/public/threat-intel/blocklist.txt
# 2. 原本（blocklist.txt）の SHA-256 を記録する
shasum -a 256 blocklist.txt   # 出力の先頭列が <原本SHA-256>
# 3. 投影を生成する（出力先は未作成ファイルであること）
node bin/project-web-carpathian.mjs project manifest.json blocklist.txt <原本SHA-256> carpathian-ipv4.json
# 4. 投影を検証する（CLI 出力が投影の SHA-256 を返す）
node bin/project-web-carpathian.mjs verify manifest.json blocklist.txt <原本SHA-256> carpathian-ipv4.json
# 5. 生成後2時間以内に、投影の SHA-256 を --build-arg に渡してビルドする
docker build --platform linux/amd64 --network none --target full \
  --build-arg CARPATHIAN_SHA256=<投影のSHA-256> \
  -f <ステージングディレクトリ>/Dockerfile.basic -t portfolio-cloud-run:r2-full-local <ステージングディレクトリ>
```

Carpathian の同梱を承認したリリースでは、`feeds` の入力に検証済みの `carpathian-ipv4.json` を追加し、上記手順で `--target full` ビルドする。ビルドと起動の両方で投影のハッシュを照合する。投影のみを同梱し、帰属・ライセンス・加工内容は投影と照合結果に記録する。提供元の生成日時から 2 時間を超えた投影は未照合として表示する。[Carpathian の利用条件](https://carpathian.ai/threat-intelligence) · [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/)

**直接ビルドはできない**: コンテキストを `poc/deploy/cloud-run` のまま `docker build -f Dockerfile.basic .` と実行しても失敗する（Docker 実測で確認済み）。`Dockerfile.basic` の COPY は平坦ステージング前提であり（`portfolio.mjs`、`src/` の `.mjs`、`report.html`・`report.pdf`、投影 JSON 等がコンテキスト直下にあることが前提）、`poc/deploy/cloud-run/` 直下にはこれらのファイルが存在しないため COPY が解決できない。正しい手順は、上表のとおり平坦ステージングを別ディレクトリに組み立ててからビルドすることである。

固定ベースイメージがローカルにある場合は、`docker build --platform linux/amd64 --network none -f <ステージングディレクトリ>/Dockerfile.basic -t portfolio-cloud-run:r2-local <ステージングディレクトリ>` で起動確認用のイメージを作る。コンテナを `--network none` で起動し、`PORT=8080`、合成の Basic 認証設定、`PORTFOLIO_AUDIT_HOSTS=site.example` と `PORTFOLIO_AUDIT_ORIGIN=https://portfolio.example` を渡す。コンテナ内のループバックから未認証の 401、認証済みダッシュボードの 200、見本 PDF の GET・HEAD を確認する。ローカルで任意データの経路を試す場合は、合成投影を読み取り専用で個別にマウントし、対応する環境変数にコンテナ内のパスを渡す。

[診断比較と費用試算](../../research/WEB-AUDIT-COMPARISON.md)

### DNSSEC 検証器を同梱する任意の構成

検証器の同梱を承認した場合は、ローカルで起動を確認した `feeds` または `full` のイメージを用意し、`Dockerfile.dnssec`、`start-dnssec.mjs`、`unbound-portfolio.conf`、`unbound-recursive.conf` を別のステージングディレクトリに置く。ビルド時に `--platform linux/amd64 --pull=false --build-arg PORTFOLIO_BASE=<検証済みローカルイメージ名> -f <ステージングディレクトリ>/Dockerfile.dnssec` を指定する。

`PORTFOLIO_DNSSEC_RESOLUTION=recursive` は信頼アンカーと同じ署名付きパッケージのルートヒントから公開DNSの委任をたどる opt-in 設定。IPv6、プライベート・特殊用途 IPv4、メタデータ、実行環境の DNS アドレスを Unbound の反復問い合わせ先から除外する。既定は実行環境 DNS だけに転送する `platform`。プラットフォーム DNS が必要な署名を返さず、再帰モードが外部 DNS に到達できない環境では未確認を返す。

ビルド時に署名検証済み Debian Bookworm リポジトリの `unbound` 1.17.1-2+deb12u4 と `dns-root-data` 2024071801~deb12u1 を使用する。配布パッケージのルート DS を、IANA の現行ルート鍵タグ 38696 の SHA-256 DS と一致することを検証して組み込む。ルート鍵の変更時は参照先を確認し、イメージを再ビルドする。[Debian Unbound](https://packages.debian.org/bookworm/unbound) · [IANA の DNSSEC 信頼アンカー](https://www.iana.org/dnssec/files)

起動用プロセスはアプリと検証器を同一コンテナの非 root ユーザーで開始する。Unbound の待受は `127.0.0.1:15353`、転送先は実行環境が `/etc/resolv.conf` に設定した数値の DNS アドレスのポート 53 に限定する。別のネットワーク・クラウドリソースは追加しない。署名・委任データを転送先から取得できないときはアプリで未確認と扱う。既存の 1 vCPU・512 MiB を共有するため、リリース前に同じ割当のローカルコンテナで両プロセスの起動・認証・終了を確認し、本番での処理時間と課金は実測値として別記する。

### ローカル照合データの更新

- CISA KEV は利用を承認した環境で、`bin/project-web-kev.mjs` に取得済み正本、確認済み SHA-256、ローカルの出力先を渡す。投影には CVE ID と版・元データのハッシュが入る。実行時の `PORTFOLIO_AUDIT_KEV` に投影のパスを指定する。
- endoflife.date は API データへのライセンス適用と配布条件を確認してから、必要な系列情報の投影を用意し、`PORTFOLIO_AUDIT_EOL` に投影のパスを指定する。取得先は各製品の `api/v1/products/{name}/`。45日を超えたスナップショットは未確認として扱う。
- PSBL は再配布条件が未確認なので Cloud Run には含めない。管理端末で利用条件を確認して取得したローカルスナップショットを使う場合だけ、PORTFOLIO_LOCAL_PSBL、PORTFOLIO_LOCAL_PSBL_COLLECTED_AT、PORTFOLIO_LOCAL_PSBL_SHA256 を設定する。48時間を超えたデータは未照合。

### ブラウザーの隔離検証

再生ワーカーは、取得済みの素材だけをローカルで検証する独立した工程として実行する。Cloud Run のビルドコンテキストは `Dockerfile.basic` と `Dockerfile.dnssec` が列挙したファイルに限り、ワーカー、ブラウザーイメージ、取得済み素材はローカルに保管する。

Cloud Run への反映前には linux/amd64 の候補を `--network none --cpus=1 --memory=512m` で起動し、合成データで認証・帳票生成・CPU とメモリの計測を行う。ローカルの cgroup 計測値は、実サービスの監視値や課金実績と区別する。Cloud Run の無料枠と Artifact Registry の保管無料枠はいずれも請求先アカウントで共有する。[Cloud Run 料金](https://cloud.google.com/run/pricing) · [Artifact Registry 料金](https://cloud.google.com/artifact-registry/pricing)

### Feodo Tracker のスナップショット（任意）

条件を満たす推奨リストが用意できる場合、固定ファイルを PORTFOLIO_AUDIT_FEODO_FILE に設定し、PORTFOLIO_AUDIT_FEODO_COLLECTED_AT に取得日時、PORTFOLIO_AUDIT_FEODO_SHA256 に原本の SHA-256 を渡す。ファイルから提供元の更新日時と終端件数を検証する。提供元時刻から15分を超えたデータ、空データ、接続IP未確認は「未照合」。配布イメージにはデータを含めず、診断時の外部API呼び出しや定期ジョブも設けない。掲載の照合は特定のボットネット指令サーバーに限り、メールやサイト全体の評判を評価しない。 [Feodo Tracker](https://feodotracker.abuse.ch/blocklist/) · [abuse.ch 利用規約 §3.4](https://abuse.ch/terms-of-use/)

### 公開設定の簡易チェックとDNS所有権確認

この機能を有効にする構成では、既存の認証・登録ホストに加えて
`PORTFOLIO_AUDIT_PUBLIC_CHECKS=1` と、32文字以上のランダムな
`PORTFOLIO_AUDIT_PROOF_SECRET` を設定する。Cloud Run では確認コードを
インスタンス再起動後も維持するため、後者に固定のシークレット参照を使う。

- 未登録ドメインは公開IPv4へのHTTPS HEAD、証明書および公開DNSの簡易チェックを行う。総合評価は保留。
- 通常診断を行うには、表示された `_securi-verify.<ホスト名>` のTXTを登録する。確認はホスト単位・利用者単位で、診断開始時に毎回行う。
- 入力したパス・クエリ・フラグメントは破棄し、同じホストのHTTPSルートを確認する。IPアドレス指定、非標準ポート、認証情報付きURLは拒否する。
- 利用者のアクセス制御、公開IP検証・DNSピンニング、接続先の固定、処理時間と診断件数の制限を適用する。
