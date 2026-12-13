# MONITORING

インフラの正本は [INFRASTRUCTURE](INFRASTRUCTURE.md) である。死活確認の定義（`/healthz`、HEALTHCHECK の対象、切替後確認の順序）は INFRASTRUCTURE §1 を参照する。

- ログ上限: コンテナ側10m×3は作成手順で明示済み。journald / Caddy / daemon 側の上限はドラフト未適用（[RESOURCE-LIMITS](RESOURCE-LIMITS.md)）。
- 拒否ログ（`.denials.jsonl`）にサイズ上限なし（R16-06）。
- 構造化 logger は無い。`console.*` は src に少数（R17）。障害時の観測手段は限定的と前提する。
