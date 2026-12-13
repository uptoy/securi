# ARCHITECTURE OVERVIEW

- 入口: Web (portfolio.mjs) / CLI診断 (diagnose.mjs) / Lab (poc/tools/lab/run-lab.mjs) / 離線 (diagnose-offline.mjs)
- Web診断フロー: routes受付→web-audit直列フェーズ (consent再検証→passive→DNS/mail→WebCheck任意→assets→crawl→offlineRevocation→TLS→Carpathian→replay) → web-score採点 → web-report描画 (D08)
- 依存方向は bin→src が原則。例外: src/modes.mts→bin/revocation-process.mjs の逆流 (R01-05、修正方針は原簿参照)
- 循環依存はないとされた (R01)。辺数とfan-inの実数は転記せず、DEPENDENCY-GRAPH.md と docs/generated/MODULE-MAP.json の imports から求める
- 生成物同居方式: .mts正本→tsc→同階層.mjs。VPS薄層イメージは生成物のみcopyするため (poc/TYPESCRIPT.md方式節)
