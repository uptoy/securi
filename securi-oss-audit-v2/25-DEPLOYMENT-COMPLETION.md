# 成果物・完了条件

> **【履歴】** 本書は `securi-oss-audit-v2/` の時点記録（履歴コーパス）です。現行の主張は [docs/INDEX.md](../docs/INDEX.md) の正本で確認してください。承認状態は [APPROVAL-REGISTRY](../docs/operations/APPROVAL-REGISTRY.md)、インフラの数値は [INFRASTRUCTURE](../docs/operations/INFRASTRUCTURE.md) が正本です。本文の数値や主張は、記録された時点のものとして読んでください。

M1プロジェクト内に以下を保存する。
- OSS-INVENTORY.md：全体要約と版別調査根拠
- OSS-FEATURES.json / .csv：全機能台帳
- URL-COVERAGE.md：URL診断の対応表・限界
- LICENSE-AUDIT.md：商用利用・再配布条件
- INTEGRATION-GAPS.md：未統合機能と優先順位
- BENCHMARK.md：測定条件・結果・競合比較
- REMAINING-TASKS.md：残件・担当・証拠・承認待ち

機能棚卸し率＝確認済み機能数/固定版の確認可能な全機能数。採用率＝採用済み/採用可能と判定した機能数。統合率と検証率を別計測する。各100%を目標とするが、不明な分母や未測定値を捏造しない。

採用可能な機能の実装・統合・テスト・独立レビュー・修正まで実施する。承認済み機能のみ本番反映し、ロールバックと稼働確認を行う。未承認作業は具体的な承認事項と再開手順を記録する。親セッションは実行可能な残件がある限り終了しない。

M1で依存再構築、Linux amd64候補ビルド、VPS 2GB/4GiB swapで直列実行を検証。CPU・メモリ・ディスク・異常終了復旧を実測。現行イメージ保全、候補検証、承認、本番切替、正規URL確認、ロールバック確認の順。無断増強・秘密変更・外部送信禁止。各タスクに担当、依存、状態、証拠、テスト、反映状況、ブロッカーを記録。
