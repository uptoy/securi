# 並列実行計画

> **【履歴】** 本書は `securi-oss-audit-v2/` の時点記録（履歴コーパス）です。現行の主張は [docs/INDEX.md](../docs/INDEX.md) の正本で確認してください。承認状態は [APPROVAL-REGISTRY](../docs/operations/APPROVAL-REGISTRY.md)、インフラの数値は [INFRASTRUCTURE](../docs/operations/INFRASTRUCTURE.md) が正本です。本文の数値や主張は、記録された時点のものとして読んでください。

最大21体を実際に同時稼働させる目標。実行枠が不足する場合は全枠を維持し、待機と稼働を区別する。
- S01: 現状監査
- S02: 機能台帳
- S03: Web-Check
- S04: WhatWeb
- S05: WebAppAnalyzer
- S06: Retire.js
- S07: testssl
- S08: Observatory
- S09: Playwright
- S10: ZAP受動・Lab
- S11: Nuclei Lab
- S12: WPScan
- S13: Wapiti・Nikto Lab
- S14: 内部資産OSS
- S15: 共通型
- S16: 統合判定
- S17: 脆弱性DB
- S18: 競合・精度測定
- S19: UI・PDF
- S20: 安全性・ライセンス
- S21: 統合テスト・運用

親は先に共通型と編集境界を確定。監査は並列、統合は契約確定後、デプロイは全ゲート通過後。担当ごとに変更ファイル・テスト・未解決事項を報告。完了枠へ次の仕事を即時割当。独立レビュー担当は自身の実装を採点しない。VPS診断は直列。
