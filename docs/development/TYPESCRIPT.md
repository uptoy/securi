# TYPESCRIPT (方針。件数は転記しない)

- 方式: .mtsが正本、build:tsが同階層.mjsを生成、ランタイムは.mjs。対象はsrc/**/*.mtsのみ (bin/testは型検査外、R03-11)。
- tsconfig: strict/noImplicitAny/strictNullChecks/noEmitOnError/noFallthroughCasesInSwitch。skipLibCheck=true。
- any/@ts-ignore禁止は維持 (R03-03)。暗黙anyは型エラーで検出されるため証明はtsc exit0で行う。現行件数は転記しない。
- @types/node不在のためnode:は文字列指定子の動的読込+最小型という作法がある (R01-01。対象ファイル数は転記しない。範囲は docs/architecture/DEPENDENCY-GRAPH.md 参照)。型重複の集約先はweb-types.mts。
- 現行件数は docs/generated/FILE-INVENTORY.json を参照 (転記しない)。未移行はtarget-lock.mjsのみ (生成時に再確認)。
