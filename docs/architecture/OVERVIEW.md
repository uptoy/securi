# ARCHITECTURE OVERVIEW

- 入口: Web (portfolio.mjs) / CLI診断 (diagnose.mjs) / Lab (poc/tools/lab/run-lab.mjs) / 離線 (diagnose-offline.mjs)
- Web診断フロー: routes受付→web-audit直列フェーズ (consent再検証→passive→DNS/mail→WebCheck任意→assets→crawl→offlineRevocation→TLS→Carpathian→replay) → web-score採点 → web-report描画 (D08)
- 依存方向は bin→src が原則。例外: src/modes.mts→bin/revocation-process.mjs の逆流 (R01-05、修正方針は原簿参照)
- 循環依存はないとされた (R01)。辺数とfan-inの実数は転記せず、DEPENDENCY-GRAPH.md と docs/generated/MODULE-MAP.json の imports から求める
- 生成物同居方式: .mts正本→tsc→同階層.mjs。VPS薄層イメージは生成物のみcopyするため (poc/TYPESCRIPT.md方式節)
- stage-engine契約: `poc/bin/stage-engine.mjs` が共通イメージの閉包ステージングを行う。対象は `COMPONENTS` の portfolio+diagnose-shared のみで、Lab/OSSバイナリは同梱しない（禁止集合に diagnose/modes/exec/probe/target-lock とブラウザ自動化系を含む）。境界は ADR-008 を参照
- Dockerの範囲: 「Dockerも使わない」（poc/DESIGN.mdの旧方針）は検証環境ツールの実行方式に関する2026-12-12時点の選択であり、現行の共通エンジンイメージとさくら本番コンテナには適用しない。インフラの正本は INFRASTRUCTURE.md
- Labの入口は二系統: スタンドアロンCLI `poc/tools/lab/run-lab.mjs`（終了コード0/1/2）と、ランナー結果を共通形へ変換する経路（lab-normalize-bridge / web-lab-result）。区別と終了コード対応は API.md のCLI契約を参照
