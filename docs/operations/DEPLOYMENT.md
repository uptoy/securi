# DEPLOYMENT

- さくら切替の正本手順は poc/README.md 運用節 + 本書の警告。install-public-*.sh は事前配置済み前提 (D18-05) で、新規ホスト再構築は未整備。
- install-guarded-startup.sh は**一回限りのブートストラップ** (無条件reboot含む)。通常の再実行禁止 (D18-04/R21-10)。
- crawl5の保護はdeploy/外のDEPLOY-GATES.mdにしか無い (D18-03)。承認行に名前のある変更だけを同梱し、既定無効行を別承認なしに有効化しない。
- 切替後確認: 疎通→匿名401→認証付き診断→replayソケット (D18-12)。
- 承認必須: 本番反映そのもの。手順のdry-run形はinstall-journald-limits.shが手本 (D18良い手本)。
