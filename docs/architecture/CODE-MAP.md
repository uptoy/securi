# CODE-MAP

機械可読版は docs/generated/MODULE-MAP.json (生成: node poc/bin/gen-codemap.mjs)。
各モジュール: path_mts/path_mjs, 責務 (冒頭コメント抽出), exports, imports, 副作用候補, 直接テスト。
注意: 副作用は候補であり完全性は保証しない。HTTP経由の到達はimportグラフに現れない。責務の正確さは人の確認が要る (D03)。

カバー範囲 (D16-05解消、2026-12-14): 生成器は `poc/src` の `.mts` ペア76件に加え、拡張範囲として `poc/bin/**/*.mjs`、`poc/tools/lab/**/*.mjs`、`poc/tools/bench-synth/*.mjs` の計46件を含み、合計122モジュールを記録する (拡張側は `pair_status: standalone`、`entry_point` はshebang有無)。`poc/tools/` 直下の検査ツール5件と検証用C 2件は範囲外。モジュール数は本書に転記せず、生成JSONの `counts` か `poc/test/codemap-coverage.test.mjs` の検査で測る。マップの更新は repo root から `node poc/bin/gen-codemap.mjs` を再実行し差分を確認して行う (生成JSONの手編集は禁止。手順は [COMMANDS](../development/COMMANDS.md))。
