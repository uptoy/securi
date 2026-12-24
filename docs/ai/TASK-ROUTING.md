# TASK-ROUTING 必須参照表

正本の優先順位は [AGENTS.md](../../AGENTS.md) を正とし、各行は作業の入口である。主張が文書間で食い違う場合は優先順位の上位（コード実物→生成 JSON→正本文書）を正とし、下位の文書を本表の行に沿って直す。数値（件数・行数・テスト数）は本表にも転記せず、実測コマンドまたは `docs/generated/*.json` を参照する（再生成手順は [COMMANDS](../development/COMMANDS.md)）。

| 作業 | 必須参照 |
|---|---|
| API追加 | docs/specifications/API.md / DATA-SCHEMA.md / docs/security/AUTHORIZATION.md / TESTING.md |
| 診断項目追加 | DIAGNOSTIC-RULES.md / OSS-INTEGRATION.md / criterion所在 (web-passive.mts/web-signals.mts) / 件数の確認は `node tools/check-diagnostic-catalog.mjs`（DIAGNOSTIC-CATALOG.md の抽出方法） |
| UI変更 | docs/specifications/REPORT-SPEC.md / FINDING-STATES.md / web-ui.mts |
| PDF変更 | REPORT-SPEC.md / SECRET-HANDLING.md (マスキング) / web-pdf-equivalenceテスト |
| OSS追加 | OSS-INTEGRATION.md / NETWORK-SAFETY.md / ライセンス (R13-03) |
| TypeScript移行 | docs/development/TYPESCRIPT.md / generated/MODULE-MAP.json / 型検査範囲は `poc/tsconfig.json` の `include` 実物 |
| バグ修正 | 対象モジュール (MODULE-MAP) / 関連テスト / COMMON-MISTAKES.md |
| 本番反映 | docs/operations/INFRASTRUCTURE.md（手順の正本）/ 承認の有無は APPROVAL-REGISTRY.md / 承認必須事項 (AGENTS.md) |
| 本番同意台帳の状態確認 | APPROVAL-REGISTRY.md の「現在の正本」節（確認欄）/ INFRASTRUCTURE.md §3 要ホスト確認事項・§6 / SECURITY-POLICY.md §2.2。本番実態は未確認を既定とし、実測後に確認日・確認方法を記入する |
| 管理API・Cookie・認証方式の変更 | docs/security/AUTHORIZATION.md / SECURITY-POLICY.md §1.4 / `poc/bin/portfolio.mts`・`poc/src/web-audit-routes.mts` の実物分岐 |
| フィード取得面の追加 | docs/security/NETWORK-SAFETY.md（固定フィード節と照合範囲）/ SECURITY-POLICY.md §1.1 |
| ロールバック・復旧 | docs/operations/INFRASTRUCTURE.md §6（手順の正本）/ RECOVERY.md（ポインタ） |
| データ更新 | docs/operations/DATA-UPDATE.md |
| 数値の確認・引用 | 実測コマンドまたは docs/generated/*.json。本表・正本文書への数値転記を根拠にしない（COMMANDS.md の再生成手順） |
