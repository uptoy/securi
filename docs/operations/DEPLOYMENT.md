# DEPLOYMENT

インフラの正本は [INFRASTRUCTURE](INFRASTRUCTURE.md) である。本書はポインタと主題別の注意書きのみを置き、イメージ名・サービス名・ポート・手順を転記しない。

- さくら切替の手順は INFRASTRUCTURE §4、デプロイゲートは §5 を読む。`poc/README.md` 運用節は概要であり、手順の正本ではない。
- `install-public-*.sh` は事前配置済み前提（INFRASTRUCTURE §3）で、新規ホスト再構築は未整備である。
- `install-guarded-startup.sh` は一回限りのブートストラップ（無条件 reboot を含む）。通常の再実行禁止（D18-04 / R21-10）。
- 切替後確認は INFRASTRUCTURE §4 の順序（疎通 → 公開状態 → 診断の成功 → リプレイポケット）に従う（D18-12。認証を設定した配置では匿名401と認証付き診断も確認する）。
- 本番反映そのものが承認必須であり、install スクリプトに dry-run 形式はない。
