# OSS-INTEGRATION (接続状態が正。存在≠実行)

注記（2026-12-24 ALL FIX）: WhatWeb と HTTP Observatory の vendored 本体は未配線のため削除した（T-049）。`modes.mts` の `hoResult` は vendored 本体ではなく `results/` 保存済みJSONの参照表示として残存する（再実行はしない）。

| OSS | 版 | 接続状態 |
|---|---|---|
| Retire.js | 6.1.2 (npm tools/retire) + vendored DB jsrepository-v5 | Lab実行。binとDBは別pin (R13-07) |
| Web-Check | 2.4.7 | bridge→adapter→web-audit。既定OFF (PORTFOLIO_WEB_CHECK=0)。sidecar未同梱 |
| Nikto | 2.6.1 | Lab時opt-inのみ。DB配布制限あり (商用条件未確認) |
| testssl.sh | 3.3dev | TLS詳細で実行 |
| nuclei | 本体v3.11.1 (PATH) + templates pin | Lab実行。版スタンプは固定文字列 (R13-04) |
| ZAP | 2.17.1 (/Applications固定パス) | Lab実行 |
| Semgrep | 1.189.0 (venv) | normalize (`normalizeSemgrep`) と Lab runner (`poc/tools/lab/semgrep-runner.mjs`) はあるが、CLI診断経路 (`src/modes.mts`) からは呼ばれない。診断結果に Semgrep 所見は出ない (D10-03確定) |
| Trivy/Wapiti/Playwright | 0.77.0 / 3.2.3 / replay隔離worker | Lab/隔離実行。Playwrightは共有エンジンで禁止 (D10-04) |

## bridge という名の区別 (D10-02)

bridge という語は接続状態の正反対を指すため、本表で区別する。

| モジュール | 状態 |
|---|---|
| `poc/src/web-check-bridge.mts` | 接続済み・既定OFF。adapter 経由で `web-audit` の詳細診断に組み込まれ、`PORTFOLIO_WEB_CHECK=1` のときだけ動く (ADR-002) |
| `poc/src/web-cms-bridge.mts` | NOT-WIRED（隔離）。冒頭宣言のとおりルートから参照されず、単体テストでのみ使う。本番のCMS検出は `web-signals.mts` が担う |
| `poc/tools/lab/lab-normalize-bridge.mjs` | Lab専用の変換層。ランナー出力を `Finding[]` にする（例外を投げない契約）。`web-lab-result.mts` の結果封筒は適用しない別層 |

stage-engineはOSSバイナリを同梱せずLab経路を除外する (D10-05、境界は ADR-008)。供給元固定は tools/fetch-vendored.sh (tools4はtree検証済、root4は検証不能 R13-01)。
ライセンス混在と配布義務はCODE-REVIEW-FINDINGS R13-03参照。配布前にNOTICE同梱とNikto DB判断が必要。
