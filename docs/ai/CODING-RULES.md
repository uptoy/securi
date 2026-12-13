# CODING-RULES

- .mts編集→build:ts→typecheck→check:drift→test の順 (順序の正本は AGENTS.md の必須コマンド)。生成物.mjs直接編集禁止。
- any / @ts-ignore / @ts-expect-error 禁止。外部入力は unknown で受け検証後に絞る。適合の証明は tsc の結果で行う (docs/development/TYPESCRIPT.md)。
- 共通型は poc/src/web-types.mts へ集約。局所の同名型を作らない (R01-03で重複指摘済み)。
- node: モジュールの動的読込作法は既存モジュールの作法に従う (動的読込の範囲は docs/architecture/DEPENDENCY-GRAPH.md。件数は転記しない)。新規に静的importへ変える場合はdrift+stage確認と併せて行う。
- 命名: 既存の parse*/is*/create* 接頭辞規約に従う。生成物冒頭コメントに自己言及を書かない (R04-01)。
