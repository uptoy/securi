# Type Safety Gates（TS厳格化レジャー）

正本の機械検証仕様は同梱仕様（typescript-strict-ai 01〜12）の写しではなく、本ファイルと
`poc/tsconfig.json`、`poc/eslint.config.mjs`、`poc/type-tests/`、`poc/package.json` の
scripts が正です。Rust同等の保証（所有権・ライフタイム・データ競合防止）は主張しません。

## ゲートと現状（2026-12-14 実測）

| ゲート | コマンド | Before | 現在 |
|---|---|---|---|
| 型検査 | `npm run typecheck` | 0件（TS 7.0.2） | 0件（TS 5.9.3、tsc 2.2s） |
| 型負テスト | `npm run test:types` | なし | `type-tests/`（ts-expect-error はこのdirのみ許可） |
| 生成ドリフト | `npm run check:drift` | 75ペア0件 | 76ペア0件 |
| 型付きlint | `npm run lint` | なし | 導入済み。error級を波次修正中（下記）。CIはラチェット検査で配線済み |
| 依存検査 | 未導入 | S7クロージャ試験のみ | `npm run check:deps`（dependency-cruiser）導入済み |
| 計算import検査 | なし | S7ピン試験のみ | `npm run check:imports`（computed-specifier import の検出）導入済み |
| CI | `.github/workflows/poc-checks.yml` | typecheck/drift/test/secrets | typecheck/test:types/drift/deps/imports/no-new-violations/test/secrets を配線済み。`npm run lint`（--max-warnings 0）は warn級が残る間は未配線で、正本はラチェット検査 |

TypeScript は typescript-eslint 8.75 の peer 範囲（<6.1.0）に合わせ 5.9.3 へ固定した。
TS 5.9 と 7.0 の emit は全ペアで同一であることをコピーで確認済み（差分0件）。
`@types/node` 22.20.8 を導入し、動的読込＋最小型パターンを静的型付き import へ移行する。

## tsconfig 段階（実測エラー数）

- 導入済み: strict一式の明示、strictBuiltinIteratorReturn、noImplicitReturns、
  noImplicitOverride、noUncheckedSideEffectImports、allowUnreachableCode:false、
  allowUnusedLabels:false、skipLibCheck:false、noUnusedLocals、noUnusedParameters。
- 修正波で導入済み: noPropertyAccessFromIndexSignature（67件）、
  noUncheckedIndexedAccess（289件。C1波116件＋C2波173件を解消し、試行0件で有効化）。
- 残件: exactOptionalPropertyTypes は86件のうち68件を解消済み（EO1/EO2波）。
  残り18件（web-passive 9、web-signals 3、web-report 3、web-mail 3）をEO3波で
  解消後、試行0件を確認して有効化する。

## lint 違反ベースライン（2026-12-14 再実測、strictTypeChecked + spec03追加規則）

error級 409件（修正波で0を目指す）: no-base-to-string 97、
no-unsafe-member-access 89、no-unnecessary-type-assertion 59、
no-unsafe-argument 18、no-confusing-void-expression 17、
no-unnecessary-type-conversion 17、no-unsafe-assignment 16、no-unsafe-call 14、
no-non-null-assertion 12、restrict-plus-operands 11、
prefer-promise-reject-errors 8、no-redundant-type-constituents 8、
no-unused-vars 7、no-floating-promises 7 ほか少件。多いファイルは
evaluate 60、web-active-findings 37、web-score 36、web-finding-lifecycle 27、
web-passive 20。error級が0件になった規則から `lint-baseline.json` の
上限を0へ下げ、増加を機械的に拒否する。

warn級 2524件（レジャー管理、増加禁止）: consistent-type-assertions 805、
no-unsafe-type-assertion 594、restrict-template-expressions 551、
strict-boolean-expressions 413、no-unnecessary-condition 161。

## 例外台帳（承認済み例外のみ。期限なしの恒久除外は禁止）

| ID | 対象 | 理由 | 期限・解消条件 |
|---|---|---|---|
| EX-T1 | `as` アサーション（consistent-type-assertions warn） | 検証済み境界アダプタ（動的import絞込・JSON→unknown→検証→view型）が現行設計。@types/node移行で動的読込由来を解消し残存を検証境界のみへ限定する | 移行波の完了時に対象件数を再計測し、検証済み境界以外はerrorへ昇格 |
| EX-T2 | no-unsafe-type-assertion warn | EX-T1と同根。unknown経由キャストは実行時検証後に限る | EX-T1と同条件 |
| EX-T3 | restrict-template-expressions / strict-boolean-expressions / no-unnecessary-condition warn | 文字列化・真値判定の暗黙変換は既存表示・判定と直結し、一括書き換えは退行リスクが高い | 波次でファイル単位に解消し `check:no-new-violations` の上限を下げる |
| EX-T4 | 型負テスト内の `@ts-expect-error` | 意図的に誤った型使用を拒否されることの証明（spec 08）。src/ への拡張は禁止 | 恒常（負テストの仕組み自体） |
| EX-A1 | `modes.mts` から未移行の `bin/revocation-process.mjs` への計算specifier動的読込（dependency-cruiser の warn 規則） | 検証器は子プロセス実行が本質で、静的import化すると起動経路と同梱閉包（S7）が変わる。specifierは定数 `revocationSpecifier` へ固定し、`check:imports` が新規の計算importを拒否する。対象はこの1辺のみ | revocation-process が .mts へ移行し静的import化できた時点で解消 |

増加禁止の機械検査（`check:no-new-violations`）はwarn級の規則別件数をレジャー値と照合し、
増加・新規ファイルへの拡散・対象外し・suppression追加を拒否する。error級は0件を維持する。
