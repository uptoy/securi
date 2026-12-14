# 型契約

> **【履歴】** 本書は `securi-oss-audit-v2/` の時点記録（履歴コーパス）です。現行の主張は [docs/INDEX.md](../docs/INDEX.md) の正本で確認してください。承認状態は [APPROVAL-REGISTRY](../docs/operations/APPROVAL-REGISTRY.md)、インフラの数値は [INFRASTRUCTURE](../docs/operations/INFRASTRUCTURE.md) が正本です。本文の数値や主張は、記録された時点のものとして読んでください。

strictを有効化し既存ESMを維持。外部入力はunknownから実行時検証。
- Asset: id, scopeId, origin, observedAt
- Component: assetId, product, version|null, evidenceIds
- Evidence: id, source, toolVersion, observedAt, digest, redactedSummary
- Finding: id, assetId, classification, confidence, evidenceIds, references, remediation
- Coverage: eligible, attempted, evaluated, unknown, excluded, reasons
- ScanJob: id, scopeId, state, startedAt, endedAt, errorCode
状態は discriminated union で管理。queued/running/completed/partial/failed/cancelled を区別。型の詳細は既存実装と照合して確定。共通型の重複、anyによる回避を禁止。スキーマ版と移行テストを用意。
