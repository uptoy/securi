# REVIEW-CHECKLIST (完了条件)

- [ ] build:ts / typecheck / check:drift / npm test の実行結果を添付した (exit code含む)
- [ ] 失敗を合格させるための期待値変更でないことを説明した
- [ ] 新規API・型・ルートを捏造していない (docs/generated/API-SCHEMA.jsonと突合)
- [ ] 既存関数の重複実装でない (MODULE-MAP.jsonで検索済み)
- [ ] 同意・SSRF・マスキングの不変条件に触れていないか確認した (docs/security/)
- [ ] 変更ファイルの所有者と競合がない (docs/ai/PARALLEL-DEVELOPMENT.md)
- [ ] 既知の赤 (AL11等) と混同していない。未解消P0/P1は理由付きで台帳化した
