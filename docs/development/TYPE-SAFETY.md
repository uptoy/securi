# Type Safety Gates（TS厳格化レジャー）

正本の機械検証仕様は同梱仕様（typescript-strict-ai 01〜12）の写しではなく、本ファイルと
`poc/tsconfig.json`、`poc/eslint.config.mjs`、`poc/type-tests/`、`poc/package.json` の
scripts が正です。Rust同等の保証（所有権・ライフタイム・データ競合防止）は主張しません。

## ゲートと現状（2026-12-14 実測）

| ゲート | コマンド | Before | 現在 |
|---|---|---|---|
| 型検査 | `npm run typecheck` | 0件（TS 7.0.2） | 0件（TS 5.9.3、tsc 2.2s） |
| 型負テスト | `npm run test:types` | なし | `type-tests/`（ts-expect-error はこのdirのみ許可） |
| 生成ドリフト | `npm run check:drift` | 75ペア0件 | 75ペア0件 |
| 型付きlint | `npm run lint` | なし | 導入済み。core違反を波次修正中（下記） |
| 依存検査 | 未導入 | S7クロージャ試験のみ | dependency-cruiser 導入波で追加予定 |
| CI | `.github/workflows/poc-checks.yml` | typecheck/drift/test/secrets | lint/arch は緑化後に配線 |

TypeScript は typescript-eslint 8.75 の peer 範囲（<6.1.0）に合わせ 5.9.3 へ固定した。
TS 5.9 と 7.0 の emit は全ペアで同一であることをコピーで確認済み（差分0件）。
`@types/node` 22.20.8 を導入し、動的読込＋最小型パターンを静的型付き import へ移行する。

## tsconfig 段階（実測エラー数）

- 導入済み: strict一式の明示、strictBuiltinIteratorReturn、noImplicitReturns、
  noImplicitOverride、noUncheckedSideEffectImports、allowUnreachableCode:false、
  allowUnusedLabels:false、skipLibCheck:false、noUnusedLocals、noUnusedParameters。
- 修正波で導入: noPropertyAccessFromIndexSignature（67件）、
  exactOptionalPropertyTypes（86件）、noUncheckedIndexedAccess（289件）。
  合計449件はファイル担当別コピー波で解消し、tsconfigへは解消後に追加する。

## lint 違反ベースライン（2026-12-14、strictTypeChecked + spec03追加規則）

error級 約430件（修正波で0を目指す）: no-unnecessary-type-assertion 105、
no-base-to-string 95、no-unsafe-member-access 89、no-unsafe-argument 18、
no-confusing-void-expression 17、no-unnecessary-type-conversion 17、
no-unsafe-assignment 16、no-unsafe-call 14、no-non-null-assertion 12、
prefer-promise-reject-errors 8、no-redundant-type-constituents 8、
no-unused-vars 7、restrict-plus-operands 7 ほか少件。

warn級（レジャー管理、増加禁止）: consistent-type-assertions 911、
no-unsafe-type-assertion 625、restrict-template-expressions 532、
strict-boolean-expressions 403、no-unnecessary-condition 255。

## 例外台帳（承認済み例外のみ。期限なしの恒久除外は禁止）

| ID | 対象 | 理由 | 期限・解消条件 |
|---|---|---|---|
| EX-T1 | `as` アサーション（consistent-type-assertions warn） | 検証済み境界アダプタ（動的import絞込・JSON→unknown→検証→view型）が現行設計。@types/node移行で動的読込由来を解消し残存を検証境界のみへ限定する | 移行波の完了時に対象件数を再計測し、検証済み境界以外はerrorへ昇格 |
| EX-T2 | no-unsafe-type-assertion warn | EX-T1と同根。unknown経由キャストは実行時検証後に限る | EX-T1と同条件 |
| EX-T3 | restrict-template-expressions / strict-boolean-expressions / no-unnecessary-condition warn | 文字列化・真値判定の暗黙変換は既存表示・判定と直結し、一括書き換えは退行リスクが高い | 波次でファイル単位に解消し `check:no-new-violations` の上限を下げる |
| EX-T4 | 型負テスト内の `@ts-expect-error` | 意図的に誤った型使用を拒否されることの証明（spec 08）。src/ への拡張は禁止 | 恒常（負テストの仕組み自体） |

増加禁止の機械検査（`check:no-new-violations`）はwarn級の規則別件数をレジャー値と照合し、
増加・新規ファイルへの拡散・対象外し・suppression追加を拒否する。error級は0件を維持する。
