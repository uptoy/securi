# ADR INDEX

形式: 背景 / 問題 / 選択肢 / 採用 / 理由 / 不採用理由 / トレードオフ / 影響 / 承認 / 再検討条件。各判断を1ファイルにし、本索引へ行を追加する。

正式ADR:
- [ADR-001](ADR-001-mts-source-mjs-sibling.md) 生成物.mjs同居方式 (.mts正本+同階層生成+driftゲート) — 採用中、再検討条件: VPS薄層方式の変更時
- [ADR-002](ADR-002-web-check-default-off-bridge.md) Web-Check既定OFFとbridge隔離 — 採用中 (R10-01条件付きリスクあり)
- [ADR-004](ADR-004-two-diagnostic-engines.md) 診断は2エンジン併存 (Web採点/CLI簡易) — 現状追認。統合可否は未決定 (R12-03)
- [ADR-006](ADR-006-typescript-type-safety-gates.md) TypeScript型安全性ゲート (strict段階導入・typed lint・例外台帳) — 採用中。再検討条件: TS7対応時・warn級0件時
- [ADR-007](ADR-007-staged-privilege-expansion.md) 権限境界の段階的拡大 (PoCの公開診断と正式サービスの権限確認) — 採用中 (PoC方針の追認)。再検討条件: 権限確認の追加時・同意台帳の本番有効化時

既存判断の移管候補 (D19原簿より。要承認):
- ADR-001 生成物.mjs同居方式 (.mts正本+同階層生成+driftゲート) — 採用中、再検討条件: VPS薄層方式の変更時 (正式化済み: ADR-001)
- ADR-002 Web-Check既定OFFとbridge隔離 — 採用中 (R10-01条件付きリスクあり) (正式化済み: ADR-002)
- ADR-003 vendored管理方針 (submoduleかfetch統一か) — 未決定 (R02-07/R13-01が前提)
- ADR-004 診断は2エンジン併存 (Web採点/CLI簡易) — 現状追認。統合可否は未決定 (R12-03) (正式化済み: ADR-004)
- ADR-005 stage-engineによる閉包ステージングとDockerfile手列挙の併存 — 解消方針未決定 (R01-06)

新規ADRは実装前に作成し、却下案も理由付きで残す。
