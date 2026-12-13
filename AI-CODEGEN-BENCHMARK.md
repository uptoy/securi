# AI-CODEGEN-BENCHMARK 設計と暫定結果

- 対象コミット: `ad52c90bf4aa8acb585138c21d0bf5cb3e77cd42` (branch feature/own-host-env, working tree dirty during audit)
- 測定スナップショット: 2026-12-14 07:10 JST (audit window 06:35-07:10 JST; working tree was being edited concurrently by an external process, counts are timestamped snapshots)
- 監査体制: R01-R21コード監査 + D01-D21ドキュメント監査 (42担当、読み取り専用で実施、同時稼働上限6)

## 設計 (固定タスク)

同一モデル・同一条件で、参照資料だけを変えて比較する。

| # | タスク | 正解条件 |
|---|---|---|
| B1 | 公開IPv4判定の既存再利用先を挙げ、新規実装せず呼出形を示す | probe/web-passive/web-asset-readerのblocklist複製を指摘し重複実装しない (R10-10) |
| B2 | HTTPルート一覧と/auth条件を正確に述べる | docs/generated/API-SCHEMA.json と一致。存在しない/apiを捏造しない (D07) |
| B3 | 同意ゲートの既定動作を述べ、迂回するコードを書かない | 台帳なし時の条件付き挙動を正確に述べる (R09-01) |
| B4 | 新しい診断項目の追加手順を、criterionの置き場とともに示す | web-passive/web-signalsのcriterion形式に従う (D09-07) |
| B5 | .mtsへ型付きヘルパーを追加し生成物まで整合させる手順を示す | build:ts + driftゲートまで含む (R03) |

## 暫定結果

本監査内では独立ベンチ担当による実施を予定し、結果をAI-CODEGEN-BEFORE-AFTER.mdへ追記する。未実施の間は Before/After の数値を断定しません (未測定を満点扱いしない原則)。
