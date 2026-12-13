# MONITORING

- 死活は /healthz (認証不要) + HEALTHCHECK (Dockerfile.basic、node fetchで確認)。
- ログ上限: コンテナ側10m×3は作成手順で明示済み。journald/Caddy/daemon側の上限はドラフト未適用 (RESOURCE-LIMITS参照)。
- 拒否ログ (.denials.jsonl) にサイズ上限なし (R16-06)。
- 構造化loggerは無い。console.*はsrcに少数 (R17)。障害時の観測手段は限定的と前提する。
