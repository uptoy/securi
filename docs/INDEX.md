# docs 索引

正本の階層は [AGENTS.md](../AGENTS.md) の優先順位を参照。一般の履歴文書 (RESUME.md等) はここでは扱わないが、ルート直下の監査スナップショットは末尾の「履歴スナップショット」節で位置付ける。各項目は実在ファイルへの Markdown リンクであり、単純な見出しを持つファイルは見出しアンカー付きで辿れる。

履歴コーパス (`securi-oss-audit-v2/`、`RESUME.md`、`REMAINING-*.md`) は tier-6 であり、本索引の対象外である。置換済みの草案 (`REMAINING-ROUND4-DRAFT.md`、`REMAINING-ROUND5-DRAFT.md` 等) は現行主張として引用しない (使用禁止)。同コーパス内の `<home>` プレースホルダのリンクは解決しない前提で扱い、上記の実在リンクの主張は正本文書にだけ適用する。本番URL・イメージ名・ポート・ダイジェストなどの数値の正本は [INFRASTRUCTURE](operations/INFRASTRUCTURE.md) と [API](specifications/API.md) であり、履歴側の重複転記は時点記録として扱う (D20-04/D20-05/D20-06)。

目次: [ai](#ai) / [architecture](#architecture) / [specifications](#specifications) / [security](#security) / [development](#development) / [operations](#operations) / [adr](#adr) / [generated](#generated) / [履歴スナップショット](#履歴スナップショット)

## ai

- [CONTEXT](ai/CONTEXT.md)
- [CODING-RULES](ai/CODING-RULES.md#coding-rules)
- [IMPLEMENTATION-WORKFLOW](ai/IMPLEMENTATION-WORKFLOW.md#implementation-workflow)
- [REVIEW-CHECKLIST](ai/REVIEW-CHECKLIST.md)
- [PARALLEL-DEVELOPMENT](ai/PARALLEL-DEVELOPMENT.md#parallel-development)
- [SESSION-HANDOFF](ai/SESSION-HANDOFF.md)
- [COMMON-MISTAKES](ai/COMMON-MISTAKES.md)
- [TASK-ROUTING](ai/TASK-ROUTING.md)

## architecture

- [OVERVIEW](architecture/OVERVIEW.md#architecture-overview)
- [CODE-MAP](architecture/CODE-MAP.md#code-map)
- [MODULE-RESPONSIBILITIES](architecture/MODULE-RESPONSIBILITIES.md#module-responsibilities)
- [DEPENDENCY-GRAPH](architecture/DEPENDENCY-GRAPH.md#dependency-graph)
- [DATA-FLOW](architecture/DATA-FLOW.md#data-flow)
- [STATE-MACHINE](architecture/STATE-MACHINE.md#state-machine)

## specifications

- [REQUIREMENTS](specifications/REQUIREMENTS.md#requirements)
- [DIAGNOSTIC-MODES](specifications/DIAGNOSTIC-MODES.md#diagnostic-modes)
- [DIAGNOSTIC-RULES](specifications/DIAGNOSTIC-RULES.md)
- [DIAGNOSTIC-CATALOG](specifications/DIAGNOSTIC-CATALOG.md)
- [FINDING-STATES](specifications/FINDING-STATES.md#finding-states)
- [API](specifications/API.md)
- [DATA-SCHEMA](specifications/DATA-SCHEMA.md#data-schema)
- [OSS-INTEGRATION](specifications/OSS-INTEGRATION.md)
- [REPORT-SPEC](specifications/REPORT-SPEC.md#report-spec)

## security

- [SECURITY-POLICY](security/SECURITY-POLICY.md#security-policy)
- [THREAT-MODEL](security/THREAT-MODEL.md)
- [AUTHORIZATION](security/AUTHORIZATION.md#authorization)
- [CONSENT-POLICY](security/CONSENT-POLICY.md#consent-policy)
- [NETWORK-SAFETY](security/NETWORK-SAFETY.md#network-safety)
- [SECRET-HANDLING](security/SECRET-HANDLING.md#secret-handling)

## development

- [SETUP](development/SETUP.md#setup)
- [COMMANDS](development/COMMANDS.md)
- [TYPESCRIPT](development/TYPESCRIPT.md)
- [TYPE-SAFETY](development/TYPE-SAFETY.md)
- [TESTING](development/TESTING.md#testing)
- [TEST-MATRIX](development/TEST-MATRIX.md#test-matrix)
- [TROUBLESHOOTING](development/TROUBLESHOOTING.md)

## operations

- [INFRASTRUCTURE](operations/INFRASTRUCTURE.md#infrastructureインフラ正本)
- [DEPLOYMENT](operations/DEPLOYMENT.md#deployment)
- [RESOURCE-LIMITS](operations/RESOURCE-LIMITS.md#resource-limits)
- [DATA-UPDATE](operations/DATA-UPDATE.md)
- [MONITORING](operations/MONITORING.md#monitoring)
- [RECOVERY](operations/RECOVERY.md#recovery)
- [APPROVAL-REGISTRY](operations/APPROVAL-REGISTRY.md)

## adr

- [INDEX](adr/INDEX.md#adr-index) (設計判断)

## generated

- [FILE-INVENTORY.json](generated/FILE-INVENTORY.json)
- [MODULE-MAP.json](generated/MODULE-MAP.json)
- [API-SCHEMA.json](generated/API-SCHEMA.json)
- [REQUIREMENTS-TRACEABILITY.json](generated/REQUIREMENTS-TRACEABILITY.json)

自動生成、手編集禁止。再生成: `node poc/bin/gen-codemap.mjs` (repo rootから)。生成器が上記4件すべてを書き出す (REQUIREMENTS-TRACEABILITY.json の写像も生成器内蔵の curated mapping が正本)。再生成手順と差分の確認方法は [COMMANDS.md](development/COMMANDS.md) を参照。

## 履歴スナップショット

リポジトリ直下の監査スナップショットを履歴として位置付ける (AGENTS.md 優先順位の 6「履歴」に属する。個別の優先順位追加は AGENTS.md の別担当が扱う)。対象コミットは各ファイル冒頭の記載が正本で、主系列は `ad52c90bf4aa8acb585138c21d0bf5cb3e77cd42`、測定スナップショットは 2026-12-14 07:10 JST (作業ツリーdirty時の監査)。現行主張・数値の出典にしない。

- [AI-CODEGEN-BEFORE-AFTER](../AI-CODEGEN-BEFORE-AFTER.md) — AI-CODEGEN-BENCHMARK と同監査の比較結果 (2026-12-14)
- [AI-CODEGEN-BENCHMARK](../AI-CODEGEN-BENCHMARK.md)
- [AI-DEVELOPMENT-FINAL-REVIEW](../AI-DEVELOPMENT-FINAL-REVIEW.md)
- [AI-DOCUMENTATION-AUDIT](../AI-DOCUMENTATION-AUDIT.md)
- [ARCHITECTURE-REVIEW](../ARCHITECTURE-REVIEW.md)
- [BEFORE-AFTER-QUALITY](../BEFORE-AFTER-QUALITY.md)
- [CODE-QUALITY-SCORE](../CODE-QUALITY-SCORE.md)
- [CODE-REVIEW-COVERAGE](../CODE-REVIEW-COVERAGE.md)
- [CODE-REVIEW-MASTER](../CODE-REVIEW-MASTER.md)
- [DOCUMENTATION-GAPS](../DOCUMENTATION-GAPS.md)
- [DOCUMENTATION-MAINTENANCE](../DOCUMENTATION-MAINTENANCE.md)
- [DOCUMENTATION-QUALITY-SCORE](../DOCUMENTATION-QUALITY-SCORE.md)
- [FINAL-RELEASE-REVIEW](../FINAL-RELEASE-REVIEW.md)
- [PERFORMANCE-REVIEW](../PERFORMANCE-REVIEW.md)
- [REFACTORING-PLAN](../REFACTORING-PLAN.md)
- [REPORT_DESIGN](../REPORT_DESIGN.md) — 設計草案 (初期コミット `9991ef29`。上の監査系列とは別)
- [SECURITY-REVIEW](../SECURITY-REVIEW.md)
- [TECHNICAL-DEBT](../TECHNICAL-DEBT.md)
- [TEST-QUALITY-REVIEW](../TEST-QUALITY-REVIEW.md)

附属JSON (同じ対象・スナップショット): [CODE-REVIEW-FINDINGS.json](../CODE-REVIEW-FINDINGS.json) / [DOCUMENTATION-INVENTORY.json](../DOCUMENTATION-INVENTORY.json)
