# OSS-INTEGRATION (接続状態が正。存在≠実行)

| OSS | 版 | 接続状態 |
|---|---|---|
| HTTP Observatory | 0.9.3 | 実行せず保存済みJSON参照のみ (modes.mts) |
| Retire.js | 6.1.2 (npm tools/retire) + vendored DB jsrepository-v5 | Lab実行。binとDBは別pin (R13-07) |
| Web-Check | 2.4.7 | bridge→adapter→web-audit。既定OFF (PORTFOLIO_WEB_CHECK=0)。sidecar未同梱 |
| WhatWeb | 0.6.4 | 参照のみ。runner/normalize無し |
| Nikto | 2.6.1 | Lab時opt-inのみ。DB配布制限あり (商用条件未確認) |
| testssl.sh | 3.3dev | TLS詳細で実行 |
| nuclei | 本体v3.11.1 (PATH) + templates pin | Lab実行。版スタンプは固定文字列 (R13-04) |
| ZAP | 2.17.1 (/Applications固定パス) | Lab実行 |
| Semgrep | 1.189.0 (venv) | normalize/lab接続はあるが診断経路への接続は要確認 (D10-03表記不一致) |
| Trivy/Wapiti/Playwright | 0.77.0 / 3.2.3 / replay隔離worker | Lab/隔離実行。Playwrightは共有エンジンで禁止 (D10-04) |

stage-engineはOSSバイナリを同梱せずLab経路を除外する (D10-05)。供給元固定は tools/fetch-vendored.sh (tools4はtree検証済、root4は検証不能 R13-01)。
ライセンス混在と配布義務はCODE-REVIEW-FINDINGS R13-03参照。配布前にNOTICE同梱とNikto DB判断が必要。
