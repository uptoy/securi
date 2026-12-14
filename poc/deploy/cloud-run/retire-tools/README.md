# Retire.js 専用ローカルイメージ

> 本書のイメージ（`portfolio-retire-tools:local` 等）はローカル検証用であり、現行本番イメージ（`securi-portfolio:sakura-replay`、crawl5）ではない。インフラの正本は [INFRASTRUCTURE](../../../../docs/operations/INFRASTRUCTURE.md)、Cloud Run の実測記録は履歴である。

## 承認済み JavaScript の Cloud Run 実行

ローカルと同じ `engine-retire.mjs` を、Node の権限モデルで Retire.js 子プロセスにネットワーク権限を付けずに起動できる固定 Node 26 イメージで動かす。Cloud Run ワーカーへは、管理者が承認した保存済みの同一オリジン JavaScript と、ファイル名・SHA-256・保存アーカイブ名を指定するマニフェストだけを渡す。IAM 限定の `POST /approved-scripts` は固定入力だけを実行する。対象サイトからの取得、ブラウザーでの実行、公開診断の採点には使わない。

Cloud 用のベースは `RETIRE_NODE_IMAGE=node@sha256:d1bc497dd8ceb2b022365a924f667bca16d1cfe64079911ede70f426a8346818 RETIRE_PLATFORM=linux/amd64 sh deploy/cloud-run/retire-tools/build.sh portfolio-retire-tools:cloud-base` でビルドする。承認済みの `manifest.json` と `scripts/` を名前付きコンテキスト `approved` に置き、`Dockerfile.approved` に渡す。

Cloud Run リビジョン `portfolio-retire-archive-00001-phq` で、保存済みの自社サイトの同一オリジン JavaScript 16本を実行対象にした。匿名403、認証済み200、854 ms。入力のダイジェストは全件一致し、固定データで識別された入力と CVE ID はともに0件。対象サイトの現行バージョンや脆弱性の有無は未確認。課金対象時間・実請求額は未確認。[結果](../../../out/cloud-retire-archive-3gz6e9md/check.json)

## ローカル実行

PoC ルートから、固定ダイジェストの Node イメージが既にローカルにあり、`tools/retire/` にロックファイル（`package.json`、`package-lock.json`）と `retire.js/` の固定リポジトリがある環境で実行する。

```sh
sh deploy/cloud-run/retire-tools/build.sh
sh deploy/cloud-run/retire-tools/smoke.sh
```

ビルドのステージングにはローカルランナー、固定の v5 アドバイザリーデータ、ライセンスを配置する。ホストの `tools/retire/node_modules` はコピーしない。ロック済み npm パッケージ 6 件は、ステージ内で `npm ci --ignore-scripts --no-bin-links` によりロックどおりに導入する（npm がロックの整合性ハッシュで各パッケージを検証する）。ビルド時にインストール済みの版と npm ロック、シンボリックリンクの不在、各パッケージのライセンス、データの LICENSE・NOTICE を確認する。ランナーは起動時に固定データと CLI・ロック・Retire.js ライセンスの SHA-256 も検証する。 [配布物とハッシュの記録](../../../research/RETIRE-OFFLINE-ENGINE.md)

既定のイメージ名は `portfolio-retire-tools:local`。実行時は対象のローカル JavaScript ファイルを読み取り専用でマウントし、イメージ名の後にコンテナ内のパスを明示する。合成スモークは外部ネットワークを無効化し、読み取り専用ファイルシステム、512 MiB のメモリ上限、スワップ無効、書き込み可能な一時領域だけで実行する。入力の順番、ハッシュ、版、公開 CVE ID が JSON で出力される。

検証では Linux arm64 の Node 22.24.0、UID 1000、実効メモリ上限 536,870,912 バイト、スワップ上限 0 を確認した。合成 3 入力から 2 件のライブラリを識別し、陽性対照だけで CVE ID 6 件を検出した。
