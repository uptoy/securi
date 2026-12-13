# DATA-FLOW

Web: フォームPOST (/diagnosis) → ジョブ保持 (web-audit-routes) → web-audit直列フェーズ → レポートJSON → 投影 (mode) → HTML/PDF (web-report、同一モデル buildAuditReportModel) (D08/R19)
CLI: diagnose.mjs → modes.mts (runSimple/runTls/runDetailLab/runInternal) → ツール実行/取得 → evaluate/normalize → findings.json
Lab: poc/tools/lab/run-lab.mjs → runner群 (fake検証のみのテストあり R20-04) → normalize bridge
状態の詳細は STATE-MACHINE.md、判定は specifications/DIAGNOSTIC-RULES.md。
