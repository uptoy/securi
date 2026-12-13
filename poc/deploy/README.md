# M1 Mac の限定閲覧サービス

> **範囲の注意**: 本書は M1 限定閲覧テンプレート（subset）の手順である。`poc/deploy/` 全体の現行本番はさくらVPS（crawl5、`securi-portfolio:sakura-replay`）であり、正本は [docs/operations/INFRASTRUCTURE.md](../../docs/operations/INFRASTRUCTURE.md) である。さくら現場の入口は [sakura/README](sakura/README.md)、Cloud Run 資料は履歴（[cloud-run/README](cloud-run/README.md) 冒頭参照）。イメージ名・サービス名・ポートの出典は INFRASTRUCTURE に一本化されているため、本書の `8787` を本番診断のポートと混同しないこと。

このディレクトリには実配置前に確認する LaunchDaemon テンプレートを置く。閲覧サービスは M1 上の `127.0.0.1:8787` から承認済みの HTML と PDF を読み出す。Cloudflare の外部経路は公開承認までは設定・起動しない。

## ローカル設置と起動確認

1. M1 上で `uname -m` が `arm64` であること、システムからアクセス可能な Node のフルパスと `process.arch` が `arm64` であることを確認する。サービス実行には専用の非管理者アカウントを使用する。
2. 運用者だけが更新できるディレクトリに `bin/portfolio.mjs` を配置する。閲覧資料には承認済みの `report.html` と `report.pdf`、設定には署名検証用の公開 JWKS だけを配置する。アプリ、設定、資料はサービスユーザーに必要な読み取り・通過権限のみを与える。診断の作業領域や原結果はサービスユーザーのアクセス範囲に入れない。
3. まずフォアグラウンドで合成の署名鍵と見本を使い、ループバックで検証する。実機常駐を行う場合は、テンプレートの `REPLACE_WITH_` を埋めた別ファイルを作り、`plutil -lint` を通す。実際の Access 設定では発行者 URL とアプリの AUD を固定する。公開 JWKS は対象チームの公式 `/cdn-cgi/access/certs` から別工程で取得し、ローカルに配置する。アプリからは取得しない。鍵が変わったら公開 JWKS を入れ替えてプロセスを再起動する。
4. 検証済みの plist を root 所有かつ非管理ユーザーが書き込めない状態で `/Library/LaunchDaemons/com.aigentace.portfolio.plist` に配置して `sudo launchctl bootstrap system /Library/LaunchDaemons/com.aigentace.portfolio.plist` で登録する。状態は `launchctl print system/com.aigentace.portfolio` で確認する。停止は `sudo launchctl bootout system/com.aigentace.portfolio`。DB、Docker、Cloudflare Tunnel の起動はこの plist に含まない。 [Apple の LaunchDaemon ガイド](https://developer.apple.com/library/archive/documentation/MacOSX/Conceptual/BPSystemStartup/Chapters/CreatingLaunchdJobs.html) · [Cloudflare JWT 検証資料](https://developers.cloudflare.com/cloudflare-one/access-controls/applications/http-apps/authorization-cookie/validating-json/)

## 合格条件

| 環境 | 確認 |
| --- | --- |
| ローカル | `lsof -nP -iTCP:8787 -sTCP:LISTEN` の待受は `127.0.0.1` のみ。署名・AUD・期限が正しい合成 JWT は HTML・PDF を取得でき、匿名、期限切れ、別 AUD、改ざん済み JWT を拒否する。PDF の直接 URL の GET・HEAD と検索インデックス・キャッシュ抑止ヘッダーも確認する。 |
| 実機の再起動 | M1 再起動後はストレージを利用可能にし、GUI へのサインインに頼らず LaunchDaemon が開始することを確認する。FileVault の解錠条件を記録する。Docker Desktop の起動はサインイン時なので、閲覧サービスの復旧とは別に確認する。 |
| 実機のスリープ | AC 接続時にディスプレイが消灯しても自動スリープを抑止できることを設定と表示状態から確認する。画面ロック後とスリープ復帰後に待受・応答を採取する。 |
| 外部公開承認後 | 既存ホスト名全体に Access と招待リストを適用し、名前付き Tunnel で `Protect with Access` を有効化してからループバックへ接続する。招待者、未認証、招待取消、期限切れ、直接 PDF URL、別経路の有無を検証する。Cloudflare の無料契約とシート残数を確認する。 |

[Apple のスリープ設定](https://support.apple.com/guide/mac-help/set-sleep-and-wake-settings-mchle41a6ccd/mac) · [Docker Desktop のサインイン時起動](https://docs.docker.com/desktop/settings-and-maintenance/settings/) · [Cloudflare Access のセルフホスト構成](https://developers.cloudflare.com/cloudflare-one/access-controls/applications/http-apps/self-hosted-public-app/)
