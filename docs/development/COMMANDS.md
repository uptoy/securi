# COMMANDS (正表)

| コマンド (cwd=poc) | 意味 |
|---|---|
| npm run build:ts | .mts→同階層.mjs生成 (outDir=src) |
| npm run typecheck | tsc --noEmit (src/**/*.mtsのみ対象) |
| npm run check:drift | 生成物と.mtsのバイト一致検査 (exit1=diff, 2=build失敗) |
| npm test | drift + 全テスト (SECURI_OWN_HOST既定example.test) |
| node bin/check-ts-drift.mjs --help | driftゲートの使い方 |
| node poc/bin/gen-codemap.mjs (repo rootから) | docs/generated/ 再生成 |

注意: diagnose系CLIに--helpは無い (`--help`は値としてエラー)。終了コード0は「問題なし」と限らないツールがある (D07-10)。
