# CONTEXT — AI向け全体像 (要約)

- Securiは診断PoC。Web経路 (poc/bin/portfolio.mjs → poc/src/web-audit-routes.mts → web-audit.mts) とCLI経路 (poc/bin/diagnose.mjs → poc/src/modes.mts) が別パイプライン (D08-06)。
- 判定は2エンジン: Web採点 summarizeWebAudit (web-score.mts) と CLI簡易 evaluateSite (evaluate.mts)。規則を流用しない (D09-04)。
- 型の正本は .mts、実行は生成 .mjs。driftゲートがバイト一致を検証する。
- モジュール一覧とexport/テスト対応は docs/generated/MODULE-MAP.json が正。
