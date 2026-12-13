# CODE-MAP

機械可読版は docs/generated/MODULE-MAP.json (生成: node poc/bin/gen-codemap.mjs)。
各モジュール: path_mts/path_mjs, 責務 (冒頭コメント抽出), exports, imports, 副作用候補, 直接テスト。
注意: 副作用は候補であり完全性は保証しない。HTTP経由の到達はimportグラフに現れない。責務の正確さは人の確認が要る (D03)。
