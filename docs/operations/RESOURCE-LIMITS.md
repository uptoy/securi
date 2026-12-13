# RESOURCE-LIMITS

- 設計契約2048MiB、steady cap合計1152MiB (vps-caps.testが実ファイルからpin、R16)。
- appコンテナ 512m/1CPU/128PID、ログ10m×3。ブローカー256M等は原簿R16参照。
- 未適用ドラフト: caddy-securi-limits.conf / journald-securi-limits.conf / docker-daemon-limits.json — 「DRAFT — do not install」を適用済みと誤認しない (R16-06/R21-13)。
- 今回Dockerfile.basicへNODE_OPTIONS=--max-old-space-size=384を追加 (未ビルド・未測定)。
- Trivyアドバイザリ実行は1g capでLab専用。本番同時実行禁止の技術ガードは無い (R21-06)。
