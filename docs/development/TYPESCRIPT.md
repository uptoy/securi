# TYPESCRIPT (方針。件数は転記しない)

- 方式: .mtsが正本、build:tsが同階層.mjsを生成、ランタイムは.mjs。型検査対象はsrc/**/*.mtsのみ (bin/testの.mjsは型検査外。driftゲートで生成物を担保する)。
- tsconfig: strict一式を明示し、段階導入オプション (noUnusedLocals/noUnusedParameters/noPropertyAccessFromIndexSignature 等) を実測のうえ追加する。skipLibCheck=false。段階と実測値は [TYPE-SAFETY](TYPE-SAFETY.md) の台帳が正本。
- any/@ts-ignore禁止。暗黙anyは型エラーで検出されるため証明はtsc exit0で行う。型情報付きESLint (strictTypeChecked) と型負テスト (`npm run test:types`、type-tests/) が必須ゲート。expect-error指示は type-tests/ のみ許可。
- @types/node導入済み。node: モジュールは静的型付きimportを基本とし、文字列指定子の動的読込+最小型は移行対象として残存分のみ (sibling .mjs の遅延読込は閉包制約のため維持しうる)。型重複の集約先はweb-types.mts。
- TypeScriptは5.9.3に固定 (typescript-eslint のpeer範囲。emit同一性は ADR-006参照)。
- 現行件数は docs/generated/FILE-INVENTORY.json を参照 (転記しない)。未移行はtarget-lock.mjsのみ (生成時に再確認)。
