# 型契約
strictを有効化し既存ESMを維持。外部入力はunknownから実行時検証。
- Asset: id, scopeId, origin, observedAt
- Component: assetId, product, version|null, evidenceIds
- Evidence: id, source, toolVersion, observedAt, digest, redactedSummary
- Finding: id, assetId, classification, confidence, evidenceIds, references, remediation
- Coverage: eligible, attempted, evaluated, unknown, excluded, reasons
- ScanJob: id, scopeId, state, startedAt, endedAt, errorCode
状態は discriminated union で管理。queued/running/completed/partial/failed/cancelled を区別。型の詳細は既存実装と照合して確定。共通型の重複、anyによる回避を禁止。スキーマ版と移行テストを用意。
