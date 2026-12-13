# REQUIREMENTS

- 製品目標仕様の正本は securi-spec-v3/securi-spec-v3/ (版3.1、二重ネスト配置。目標仕様であり現行実装ではない)。現行との写像は securi-oss-audit-v2/SPEC03-LEDGER.md (要再集計 D01) と、機械可読版の docs/generated/REQUIREMENTS-TRACEABILITY.json (生成: node poc/bin/gen-codemap.mjs。写像の正本は生成器内の curated mapping)。
- 現行仕様の正本は本docs/階層 + poc/README.md運用節 + poc/DESIGN.md。矛盾時はAGENTS.mdの優先順位に従う。
- 診断項目カタログは securi-spec-v3/securi-spec-v3/02-check-catalog.md (目標一覧)。現行項目の正は各モジュールの criterion 文字列 (DIAGNOSTIC-RULES.md)。
