# RESOURCE-LIMITS

インフラの正本は [INFRASTRUCTURE](INFRASTRUCTURE.md) である。現行コードの実行制限（アプリ 512m / 1CPU / 128PID、ログ10m×3、ブローカー上限等）は INFRASTRUCTURE §1 を参照し、本書に転記しない。

- 設計契約2048MiB、steady cap 合計1152MiB（原簿 R16。pin するテストの実ファイルはツリー内に確認できないため、数値の出典は原簿とコードの `--memory` 等を優先する）。
- 未適用ドラフトの実在状況: `poc/deploy/sakura/journald-securi-limits.conf` と `caddy-securi-limits.conf` はツリーに存在し、DRAFT（未適用）である。「DRAFT — do not install」を適用済みと誤認しない。一方 `docker-daemon-limits.json` は `install-guarded-startup.sh` に配線済みであり、新規ホストの初回起動時にのみ `/etc/docker/daemon.json` へ導入される（既存ファイルと異なる場合は上書きせず拒否して手作業での統合を促す。R21-13）。
- `Dockerfile.basic` の `NODE_OPTIONS=--max-old-space-size=384` は追加済みで、Sakuraインストーラ（`install-public-replay.sh` / `install-public-egress.sh` の512mコンテナ）にも配線済みである。VPSでの実測は未実施である（R16-01）。
- Trivy アドバイザリ実行は 1g cap で Lab 専用。本番同時実行禁止の技術ガードは無い（R21-06）。
