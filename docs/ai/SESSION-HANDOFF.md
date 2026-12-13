# SESSION-HANDOFF (雛形)

終了時・圧縮時・別AIへの切替時に以下を残す。秘密は書かない。

- 現在のGoal / 対象ブランチ・コミット (git rev-parse HEAD)
- 完了済み / 実装中 (所有者) / 未着手タスク
- 変更ファイル一覧 (git status --porcelain)
- テスト結果 (コマンドとexit code、件数は転記せず再実行方法を書く)
- 既知の不具合と未解消P0/P1 (CODE-REVIEW-FINDINGS.json のIDで参照)
- 承認待ち事項 / 本番反映状況
- 次に実施する作業 (参照すべき docs/ の節)
