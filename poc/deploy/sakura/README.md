# さくらVPS 公開版（現行本番 crawl5）

現行本番の正本は [docs/operations/INFRASTRUCTURE.md](../../../docs/operations/INFRASTRUCTURE.md) である。本書は現場の入口ポインタであり、イメージ名・サービス名・ポート・手順を転記しない。

- 現行イメージは `securi-portfolio:sakura-replay`（`--modes` 時は `sakura-modes`）、稼働コンテナは `securi-works-candidate`。詳細は INFRASTRUCTURE §1・§2。
- install の順序は egress → guarded startup（初回のみ、reboot を含む）→ public-replay。事前配置前提と切替後確認は INFRASTRUCTURE §3・§4。
- デプロイゲート（承認行の変更のみ同梱、既定無効オプションの無承認有効化禁止）は INFRASTRUCTURE §5。
- ロールバックは INFRASTRUCTURE §6。`securi-public-replay.conf` drop-in の実ホスト適用有無は要確認（同 §3）。

このディレクトリのスクリプトと unit が稼働コードの正であり、手順の詳細は各ファイル自体を読むこと。
