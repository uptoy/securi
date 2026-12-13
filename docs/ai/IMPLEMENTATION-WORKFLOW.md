# IMPLEMENTATION-WORKFLOW

1. TASK-ROUTING.md で必須参照を決める。docs/generated/MODULE-MAP.json で再利用先を探す (重複実装禁止)。
2. 対象モジュールのテストを先に読む。同名テストでもimport先を確認する (D16-04)。
3. .mts を編集し build:ts + typecheck + check:drift + 対象テストを実行する (順序の正本は AGENTS.md の必須コマンド)。
4. 仕様に触れたら docs/specifications/ の正本を更新し、ADRが必要か判断する (docs/adr/INDEX.md)。
5. 数値を文書へ転記しない。実測コマンドの出力か generated JSON を参照させる。
