# CODE-MAP

機械可読版は docs/generated/MODULE-MAP.json (生成: node poc/bin/gen-codemap.mjs)。
各モジュール: path_mts/path_mjs, 責務 (冒頭コメント抽出), exports, imports, 副作用候補, 直接テスト。
注意: 副作用は候補であり完全性は保証しない。HTTP経由の到達はimportグラフに現れない。責務の正確さは人の確認が要る (D03)。

カバー範囲の注意 (D16-05): 生成器が見るのは `poc/src` の `.mts` ペアだけであり、`poc/bin/` と `poc/tools/lab/` は MODULE-MAP に含まれない。bin/tools-lab の対応は本マップからは読めない (2026-12-14実測: bin の `.mjs` 26件と検証用C 2件、tools/lab の `.mjs` 13件)。現在の MODULE-MAP.json は生成時点の集合を写しており現行より古い場合があるため、モジュール数は転記せず `find poc/src -name '*.mts' | wc -l` で測る。マップの更新は repo root から `node poc/bin/gen-codemap.mjs` を再実行し差分を確認して行う (生成JSONの手編集は禁止。手順は [COMMANDS](../development/COMMANDS.md))。bin/tools-lab をマップに含めるかは生成器の拡張判断であり、本書では決めない。
