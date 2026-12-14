# 営業スコアリング・CRM 仕様

## 状態: 管理者限定で実装済み（自動送信なし）

営業メール・問い合わせフォームの自動送信は実装しない。連絡は人間の確認後に手動で行う前提で、記録だけを担う。診断への同意を営業への同意として扱わない。

## データモデル（`poc/src/web-db.mts`）

- `companies`: 公開企業情報（営業用に `scan_jobs` と分離）。ドメインで一意。
- `crm_contacts`: 公開窓口。根拠（basis: `public` / `explicit_permission`）が無ければ連絡不可。拒否リストに該当すれば根拠があっても連絡不可にする。
- `crm_suppressions`: 営業拒否リスト（メール・ドメイン等キー単位）。
- `crm_scores`: ルーブリック6項目。未知はNULLで保存し、合計は全部そろったときだけ算出する（`poc/src/web-sales-scoring.mts`）。
- `crm_proposals`: 提案分類（9種）+人手レビュー（承認/却下・担当者・日時）。未承認の提案は連絡に使わない運用とする。
- `crm_deals`: 商談段階・金額・成約/失注・失注理由・次回対応。
- `crm_activities`: 営業履歴（手入力のみ）。

## スコア（初期案ルーブリック `2026-12-14-v1`）

改善必要性20、EOL技術の使用15、システム刷新需要15、企業規模との適合性15、得意領域との一致15、明示的な相談・関心20（計100）。スコアは仮説であり受注確率ではない。情報充足率（既知項目の配点合計/100）と一緒に表示する。一覧は `minScore` で絞れるが、部分スコア（合計null）は閾値比較に含めない。

## エンドポイント（すべて管理者限定・非管理者は404）

| 方法 | パス | 概要 |
| --- | --- | --- |
| POST | `/admin/crm/companies` | 企業登録・更新（ドメインで名寄せ） |
| GET | `/admin/crm/companies?minScore=` | 企業一覧（最新スコア付き） |
| GET | `/admin/crm/companies.csv` | CSV出力 |
| POST | `/admin/crm/companies/:id/contacts` | 公開窓口の登録（拒否照合付き） |
| POST/GET | `/admin/crm/suppressions` / `check?key=` | 拒否リスト登録・照合 |
| POST | `/admin/crm/companies/:id/scores` | スコア登録（範囲外は400） |
| POST | `/admin/crm/proposals` / `:id/review` | 提案登録・人手レビュー |
| POST | `/admin/crm/deals` | 商談の登録・更新 |
| POST/GET | `/admin/crm/companies/:id/activities` | 営業履歴の記録・参照 |

## 運用ルール

- 拒否リストのキーは連絡先の値とドメインの両方を照合する。
- スコアや提案は診断入力URLから自動生成しない。企業レコードは運用者が出典付きで登録する。
- 診断結果の表示（利用者向け画面・PDF）に営業スコアを持ち込まない。
