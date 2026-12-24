# docs 索引

正本の階層は [AGENTS.md](../AGENTS.md) の優先順位を参照。一般の履歴文書 (RESUME.md等) はここでは扱わないが、ルート直下の監査スナップショットは末尾の「履歴スナップショット」節で位置付ける。各項目は実在ファイルへの Markdown リンクであり、単純な見出しを持つファイルは見出しアンカー付きで辿れる。

履歴コーパス (`securi-oss-audit-v2/`、`RESUME.md`、`REMAINING-*.md`) は tier-6 であり、本索引の対象外である。置換済みの草案 (`REMAINING-ROUND4-DRAFT.md`、`REMAINING-ROUND5-DRAFT.md` 等) は現行主張として引用しない (使用禁止)。同コーパスのプレースホルダ付きリンク（`<home>/Desktop/securi/...`）は、正本への相対リンクに直すか、未追跡の参照先として平文化した（D20-04）。コード片や表の中の `<home>` はホームディレクトリの記法であり、リンクではない。上記の実在リンクの主張は正本文書にだけ適用する。本番URL・イメージ名・ポート・ダイジェストなどの数値の正本は [INFRASTRUCTURE](operations/INFRASTRUCTURE.md) と [API](specifications/API.md) であり、履歴側の重複転記は時点記録として扱う (D20-04/D20-05/D20-06)。

目次: [ai](#ai) / [architecture](#architecture) / [specifications](#specifications) / [security](#security) / [development](#development) / [operations](#operations) / [adr](#adr) / [generated](#generated) / [未リンクツリーへのポインタ](#未リンクツリーへのポインタ) / [履歴スナップショット](#履歴スナップショット)

## 正本・履歴の区分

各事実の正本は次の1か所に限る。他の文書に同じ事実がある場合は、その文書の先頭か該当箇所が正本へのポインタになっている（数値は転記しない。D20-06）。

| 事実 | 正本 |
|---|---|
| 承認の有無・区分・決定日 | [APPROVAL-REGISTRY](operations/APPROVAL-REGISTRY.md)。`securi-oss-audit-v2/` の承認シート・承認待ち・ゲート一覧は未追跡の運用記録で、正本ではない |
| 本番・インフラ（URL、イメージ名、サービス名、ポート、ダイジェスト） | [INFRASTRUCTURE](operations/INFRASTRUCTURE.md) |
| HTTP API の経路・形 | [API](specifications/API.md)（権威は [API-SCHEMA.json](generated/API-SCHEMA.json)） |
| 等級・判定規則・採点方式 | [DIAGNOSTIC-RULES](specifications/DIAGNOSTIC-RULES.md)、`poc/src/web-score.mts` の `WEB_SCORE_METHOD` |
| TypeScript の方針 | [TYPESCRIPT](development/TYPESCRIPT.md)。段階と実測値は [TYPE-SAFETY](development/TYPE-SAFETY.md) |
| 件数（テスト数、移行数、行数） | 実測コマンド、または `generated/*.json`（[COMMANDS](development/COMMANDS.md) の再生成手順） |
| 実装の振る舞い | `poc/src/*.mts`（生成物 `.mjs` は手で直さない） |
| 第三者コンポーネントの来歴・版・ライセンス・同梱形態 | [THIRD-PARTY-COMPONENTS](../THIRD-PARTY-COMPONENTS.md) |

履歴（時点記録）は現行の主張として引用しない。`securi-oss-audit-v2/` の各文書の先頭には、履歴であることを示すバナーがある。このうち置換済みの草案（`REMAINING-DELTA.md`、`REMAINING-ROUND4-DRAFT.md`、`REMAINING-ROUND5-DRAFT.md`、`TS-NEXT.md`、`TS-REMAINING25-TRIAGE.md`）には「使用禁止・履歴」のバナーを付けた。`RESUME.md`、`REMAINING-*.md`、`poc/research/`、`poc/DESIGN.md`、`poc/TYPESCRIPT.md` も履歴であり、それぞれ先頭か本文に正本へのポインタがある。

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
- [追加設計案 (2026-12-14提案・未承認)](architecture/additional-design-20261214/00-README.md) — DB基盤・スキーマ・ジョブ/アクセス・訪問者データ・保持/プライバシー・サイト分類・診断モード・UI可視化・企業情報補完・営業CRM・運用分析・容量・ロードマップ。設計候補であり実装済みではない。各段階は個別承認後。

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

## 未リンクツリーへのポインタ

下のツリーは個別ファイルへのリンクを本索引へ置かず、入口ファイルから辿る。現行主張の出典は各ツリーの入口ファイルが案内する正本であり、ツリー内の時点記録・レビュー記録を現行主張として引用しない。件数は転記せず、`find docs -name '*.md' | wc -l` と本索引のリンクの差分で実測する。

| ツリー | 入口 | 扱い |
|---|---|---|
| `docs/adr/` | [ADR INDEX](adr/INDEX.md) | 個別 ADR への案内は ADR INDEX が正本。本節の「adr」節から辿る |
| `docs/architecture/additional-design-20261214/` | [追加設計案](architecture/additional-design-20261214/00-README.md) | 2026-12-14 提案・未承認の設計候補。個別ファイル（01〜13）は入口から辿る |
| `docs/design-implementation/` | [IMPLEMENTATION-STATUS](design-implementation/IMPLEMENTATION-STATUS.md) | 設計実装系の仕様群。現行の正本は各ファイル冒頭の案内に従う |
| `docs/goal-2026-12-14/` | [FINAL-REPORT](goal-2026-12-14/FINAL-REPORT.md) | Goal 実施時の時点記録（履歴）。現行主張の出典にしない |
| `docs/ui-review-2026-12-14/` | [UI-UX-CRITICAL-REVIEW](ui-review-2026-12-14/UI-UX-CRITICAL-REVIEW.md) | UI レビュー時点の記録（履歴）。現行仕様は [REPORT-SPEC](specifications/REPORT-SPEC.md) 等の正本から辿る |
| `docs/security/` の追加ファイル | [EXCEPTIONS](security/EXCEPTIONS.md) | `ALLFIX_LEDGER`・`F02_*`・監査記録等は時点記録。現行の不変条件は [SECURITY-POLICY](security/SECURITY-POLICY.md) を正とする |
| `docs/operations/BROKER-SEPARATION-DESIGN.md` | [BROKER-SEPARATION-DESIGN](operations/BROKER-SEPARATION-DESIGN.md) | ブローカー分離の設計記録。現行運用の正本は [INFRASTRUCTURE](operations/INFRASTRUCTURE.md) |
| `docs/history/` | [REPORT_DESIGN](history/REPORT_DESIGN.md) | 履歴（草案）。現行の免責文の正本はコード `REPORT_DISCLAIMER`（[REPORT-SPEC](specifications/REPORT-SPEC.md)） |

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
- [REPORT_DESIGN](history/REPORT_DESIGN.md) — 設計草案 (初期コミット `9991ef29`。上の監査系列とは別)
- [SECURITY-REVIEW](../SECURITY-REVIEW.md)
- [TECHNICAL-DEBT](../TECHNICAL-DEBT.md)
- [TEST-QUALITY-REVIEW](../TEST-QUALITY-REVIEW.md)

附属JSON (同じ対象・スナップショット): [CODE-REVIEW-FINDINGS.json](../CODE-REVIEW-FINDINGS.json) / [DOCUMENTATION-INVENTORY.json](../DOCUMENTATION-INVENTORY.json)
