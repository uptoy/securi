# RESOURCE-LIMITS

インフラの正本は [INFRASTRUCTURE](INFRASTRUCTURE.md) である。現行コードの実行制限（アプリ 512m / 1CPU / 128PID、ログ10m×3、ブローカー上限等）は INFRASTRUCTURE §1 を参照し、本書に転記しない。

- 設計契約2048MiB、steady cap 合計1152MiB（原簿 R16。pin するテストの実ファイルはツリー内に確認できないため、数値の出典は原簿とコードの `--memory` 等を優先する）。
- 未適用ドラフトの実在状況: `poc/deploy/sakura/journald-securi-limits.conf` のみがツリーに存在し、DRAFT（未適用）である。`caddy-securi-limits.conf` と `docker-daemon-limits.json` はツリーに存在しない。「DRAFT — do not install」を適用済みと誤認しない（R16-06 / R21-13）。
- `Dockerfile.basic` の `NODE_OPTIONS=--max-old-space-size=384` は追加済みだが、ビルド・測定は未実施である。
- Trivy アドバイザリ実行は 1g cap で Lab 専用。本番同時実行禁止の技術ガードは無い（R21-06）。
