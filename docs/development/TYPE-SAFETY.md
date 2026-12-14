# Type Safety Gates（TS厳格化レジャー）

正本の機械検証仕様は同梱仕様（typescript-strict-ai 01〜12）の写しではなく、本ファイルと
`poc/tsconfig.json`、`poc/eslint.config.mjs`、`poc/type-tests/`、`poc/package.json` の
scripts が正です。Rust同等の保証（所有権・ライフタイム・データ競合防止）は主張しません。

## ゲートと現状（2026-12-14 実測）

| ゲート | コマンド | Before | 現在 |
|---|---|---|---|
| 型検査 | `npm run typecheck` | 0件（TS 7.0.2） | 0件（TS 5.9.3、tsc 2.2s） |
| 型負テスト | `npm run test:types` | なし | `type-tests/`（ts-expect-error はこのdirのみ許可） |
| 生成ドリフト | `npm run check:drift` | 0件 | 0件（ペア数は転記しない。`docs/generated/FILE-INVENTORY.json` と drift コマンド出力を参照） |
| 型付きlint | `npm run lint` | なし | 導入済み。全体でerror級・warn級とも0件（2026-12-14実測）。追跡級5規則は2026-12-14にerrorへ昇格済み。CIはラチェット検査とlintの両方を配線済み |
| 依存検査 | 未導入 | S7クロージャ試験のみ | `npm run check:deps`（dependency-cruiser）導入済み |
| 計算import検査 | なし | S7ピン試験のみ | `npm run check:imports`（computed-specifier import の検出）導入済み |
| CI | `.github/workflows/poc-checks.yml` | typecheck/drift/test/secrets | typecheck/test:types/drift/deps/imports/no-new-violations/test/secrets を配線済み。`npm run lint`（--max-warnings 0）も配線済み（`src/`・`bin/`・`tools/` 全体でerror級・warn級とも0件。2026-12-14実測）。ラチェット検査は全error級規則をベースライン0で守る維持検査として併存する |

TypeScript は typescript-eslint 8.75 の peer 範囲（<6.1.0）に合わせ 5.9.3 へ固定した。
TS 5.9 と 7.0 の emit は全ペアで同一であることをコピーで確認済み（差分0件）。
`@types/node` 22.20.8 を導入し、動的読込＋最小型パターンを静的型付き import へ移行する。

## tsconfig 段階（実測エラー数）

- 導入済み: strict一式の明示、strictBuiltinIteratorReturn、noImplicitReturns、
  noImplicitOverride、noUncheckedSideEffectImports、allowUnreachableCode:false、
  allowUnusedLabels:false、skipLibCheck:false、noUnusedLocals、noUnusedParameters。
- 修正波で導入済み: noPropertyAccessFromIndexSignature（67件）、
  noUncheckedIndexedAccess（289件。C1波116件＋C2波173件を解消し、試行0件で有効化）。
- 解消済み: exactOptionalPropertyTypes は残件を解消し、`poc/tsconfig.json` で有効化済み（true）。段階導入の残件はない。

## lint 違反ベースライン（2026-12-14 再実測、strictTypeChecked + spec03追加規則）

2026-12-14に追跡級5規則（consistent-type-assertions、no-unsafe-type-assertion、
restrict-template-expressions、strict-boolean-expressions、
no-unnecessary-condition）を warn から error へ昇格した。昇格時点の実測は
error級0件・warn級0件（`src/**/*.mts`。件数は転記せず `npx eslint "src/**/*.mts" -f json` の計測結果を参照）で、
`tools/lint-baseline.json` は全エントリ0へ再生成済み。以後、これら規則の新規違反は
`npm run lint` でもerrorとして報告され、ラチェット検査でもベースライン超過として拒否される。
昇格前の件数（error級409件・warn級2524件）は履歴として残すが、現行の上限はいずれも0である。

## 例外台帳（承認済み例外のみ。期限なしの恒久除外は禁止）

| ID | 対象 | 理由 | 期限・解消条件 |
|---|---|---|---|
| EX-T1 | `as` アサーション（consistent-type-assertions、2026-12-14 error昇格済み） | 検証済み境界アダプタ（動的import絞込・JSON→unknown→検証→view型）が現行設計。@types/node移行で動的読込由来を解消し残存を検証境界のみへ限定する | 昇格済み（2026-12-14、実測0件）。検証済み境界を含む全域で新規違反をerrorとして拒否する |
| EX-T2 | no-unsafe-type-assertion（2026-12-14 error昇格済み） | EX-T1と同根。unknown経由キャストは実行時検証後に限る | EX-T1と同条件（昇格済み） |
| EX-T3 | restrict-template-expressions / strict-boolean-expressions / no-unnecessary-condition（2026-12-14 error昇格済み） | 文字列化・真値判定の暗黙変換は既存表示・判定と直結し、一括書き換えは退行リスクが高い | 昇格済み（2026-12-14、実測0件）。波次解消は完了し、以降はerrorとして維持する |
| EX-T4 | 型負テスト内の `@ts-expect-error` | 意図的に誤った型使用を拒否されることの証明（spec 08）。src/ への拡張は禁止 | 恒常（負テストの仕組み自体） |
| EX-A1 | （解消済み）`modes.mts` から `bin/revocation-process.mjs` への計算specifier動的読込 | 失効検証器を `src/revocation-process.mts` へ移行し、`modes.mts` は静的importする（R01-05）。bin側は再公開のみで、src→binの辺は0。旧例外の対象はこの1辺だけだった | 2026-12-14 解消。`.dependency-cruiser.mjs` の EX-A1 対応規則はテスト（architecture-fitness）が参照するため残す |

増加禁止の機械検査（`check:no-new-violations`）は全error級規則の規則別件数を
`tools/lint-baseline.json`（全エントリ0）と照合し、件数がベースラインを超えることと
新規規則の出現を拒否する。ベースライン0が正であり、今後は下げる余地のない維持検査として働く。
