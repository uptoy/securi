# DOCUMENTATION-MAINTENANCE 継続的品質管理

- 対象コミット: `ad52c90bf4aa8acb585138c21d0bf5cb3e77cd42` (branch feature/own-host-env, working tree dirty during audit)
- 測定スナップショット: 2026-12-14 07:10 JST (audit window 06:35-07:10 JST; working tree was being edited concurrently by an external process, counts are timestamped snapshots)
- 監査体制: R01-R21コード監査 + D01-D21ドキュメント監査 (42担当、読み取り専用で実施、同時稼働上限6)

## 検出の仕組み (今回整備)

- `node poc/bin/gen-codemap.mjs` で docs/generated/ を再生成。差分が出たらコード変更に追随漏れ
- `cd poc && npm run check:drift` で生成物.mjsのドリフト検出 (npm testにも接続済)
- `cd poc && npm run typecheck` exit code を完了条件にする

## 未整備 (次段)

- Markdown lint / リンク切れ検査 / 存在しない関数参照検出: 未導入 (担当D20/D21の指摘どおり)
- CIでのdocs生成差分ゲート: workflowへ追加可能だが未実施
- 数値は転記せず実測コマンド出力かdocs/generatedを参照する (AGENTS.mdに明記)

## 更新ルール

1. 仕様変更時は正本文書 (docs/specifications等) を先に直し、コードに反映する
2. 履歴文書 (RESUME/REMAINING/securi-oss-audit-v2) へは追記のみ。新規の現行主張を書かない
3. 設計判断は docs/adr/INDEX.md へ1件追加する
