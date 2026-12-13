# CODING-RULES

- .mts編集→build:ts→check:drift→typecheck→test の順。生成物.mjs直接編集禁止。
- any / @ts-ignore / @ts-expect-error 禁止 (0件を維持)。外部入力は unknown で受け検証後に絞る。
- 共通型は poc/src/web-types.mts へ集約。局所の同名型を作らない (R01-03で12組の重複が指摘済み)。
- node: モジュールの動的読込作法は既存31ファイルに従う。新規に静的importへ変える場合はdrift+stage確認と併せて行う。
- 命名: 既存の parse*/is*/create* 接頭辞規約に従う。生成物冒頭コメントに自己言及を書かない (R04-01)。
