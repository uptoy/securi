# TEST-QUALITY-REVIEW テスト品質

- 対象コミット: `ad52c90bf4aa8acb585138c21d0bf5cb3e77cd42` (branch feature/own-host-env, working tree dirty during audit)
- 測定スナップショット: 2026-12-14 07:10 JST (audit window 06:35-07:10 JST; working tree was being edited concurrently by an external process, counts are timestamped snapshots)
- 監査体制: R01-R21コード監査 + D01-D21ドキュメント監査 (42担当、読み取り専用で実施、同時稼働上限6)

## 実測 (R20、2回一致)

tests 2303 / pass 2294 / fail 7 (AL11-F1〜F5意図的赤) / skipped 2。coverage line 91.08% / branch 85.15% / funcs 92.61%。
恒常成功assert 0件(.only 0件)。弱点は runner引数includes検証 (R20-05)、主CLI入口diagnose.mjs未import (R20-06)、実バイナリ統合なし (R20-04)。

今回の変更: npm testへdriftゲートを接続しCI workflowを追加 (R20-02/03部分対応)。AL11の恒常赤は未解消のためCIは赤が正しい状態です。

| ID | 優先度 | 状態 | 内容 |
|---|---|---|---|
| R20-01 | P1 | open | R20-01 [P1] 常時赤いスイート（AL11-F* 7件が恒常fail） |
| R20-02 | P1 | partial: .github/workflows/poc-checks.yml added (not run remotely); AL11 red blocks green CI | R20-02 [P1] CI/CDが存在しない |
| R20-03 | P1 | partial: drift gate in npm test/CI; runtime equivalence still 3 modules only | R20-03 [P1] TypeScript同等性の検証空白（64モジュール中3モジュールのみruntime比較、drift gate未配線） |
| R20-04 | P1 | open | R20-04 [P1/P2] 実バイナリ統合が存在しない（lab runner群はモック検証のみ） |
| R20-05 | P2 | open | R20-05 [P2] runnerの引数検証が `includes` 中心で弱い（余分な引数を検知できない） |
| R20-06 | P2 | open | R20-06 [P2] 重要処理の除外（低カバレッジ＋主CLI入口が未テスト） |
| R20-07 | P2 | open | R20-07 [P2] 環境依存（SECURI_OWN_HOST必須の単体実行不可、opensslパス固定） |
| R20-08 | P2 | open | R20-08 [P2] skipの可視性（発動時の検知手段がない。規約と実態の乖離） |
| R20-09 | P2 | open | R20-09 [P2/P3] タイミング依存（flaky予備軍）と堅牢な箇所の混在 |
| R20-10 | P3 | open | R20-10 [P3] 重複テスト（並行実装の二重検証とヘルパー未共有） |
| R20-11 | P3 | open | R20-11 [P3] 弱いassertの残存（少数派） |
| R20-12 | P3 | open | R20-12 [P3] ベンチの凍結ピンとベンチ実行系のsuite外し |
| D16-01 | P1 | open | D16-01 テスト総数・ファイル数の主張が陳腐化し相互に矛盾する |
| D16-02 | P1 | open | D16-02 TESTING.md / TEST-MATRIX.md が存在しない |
| D16-03 | P1 | open | D16-03 `SECURI_OWN_HOST` が主要文書に無く、実行方法が矛盾する |
| D16-04 | P1 | open | D16-04 モジュール↔テスト対応表が無く、直接テストの無いモジュール6件の扱いが未定義 |
| D16-05 | P1 | open | D16-05 `bin/`・`tools/lab/` の対応がimportだけでは読めない |
| D16-06 | P1 | open | D16-06 skip理由の台帳が無く、件数だけが文書に残る |
| D16-07 | P2 | open | D16-07 カバレッジ方針が文書にもスクリプトにも無い |
| D16-08 | P1 | open | D16-08 package.json scripts の前提と対象範囲が未文書化 |
| D16-09 | P3 | open | D16-09 単体ファイル実行の慣例がファイル間で不統一 |
| D16-10 | P3 | open | D16-10 フィクスチャの2方式と前提ツールが未文書化 |
