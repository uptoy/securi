# TYPESCRIPT (方針。件数は転記しない)

- 方式: .mtsが正本、build:tsが同階層.mjsを生成、ランタイムは.mjs。型検査対象は `poc/tsconfig.json` の `include` が正本であり、現行は `src/**/*.mts`、`bin/**/*.mts`、`tools/**/*.mts`、`deploy/**/*.mts`、`test/**/*.mts`、`eslint.config.mts`、`.dependency-cruiser.mts` の全ツリーである (生成物の .mjs は型検査の対象文でない。driftゲートで生成物を担保する)。対象範囲の主張は本書に転記せず、`poc/tsconfig.json` の `include` を参照する。
- tsconfig: strict一式を明示し、noUnusedLocals/noUnusedParameters/noPropertyAccessFromIndexSignature 等の追加オプションも poc/tsconfig.json で有効化済み。skipLibCheck=false。有効化の経緯と実測値は [TYPE-SAFETY](TYPE-SAFETY.md) の台帳が正本。現行の設定は poc/tsconfig.json を参照する。
- any/@ts-ignore禁止。暗黙anyは型エラーで検出されるため証明はtsc exit0で行う。型情報付きESLint (strictTypeChecked) と型負テスト (`npm run test:types`、type-tests/) が必須ゲート。expect-error指示は type-tests/ のみ許可。
- @types/node導入済み。node: モジュールは静的型付きimportを基本とし、文字列指定子の動的読込+最小型は移行対象として残存分のみ (sibling .mjs の遅延読込は閉包制約のため維持しうる)。型重複の集約先はweb-types.mts。
- TypeScriptは5.9.3に固定 (typescript-eslint のpeer範囲。emit同一性は ADR-006参照)。
- 現行件数は docs/generated/FILE-INVENTORY.json を参照 (転記しない)。`.mts` の無い `.mjs` (未移行) は同JSONの `unmigrated_mjs_only` で確認する (target-lock は移行済み)。実測コマンドは poc/TYPESCRIPT.md の「現行状態」節を参照。
