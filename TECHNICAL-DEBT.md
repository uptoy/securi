# TECHNICAL-DEBT 技術的負債

- 対象コミット: `ad52c90bf4aa8acb585138c21d0bf5cb3e77cd42` (branch feature/own-host-env, working tree dirty during audit)
- 測定スナップショット: 2026-12-14 07:10 JST (audit window 06:35-07:10 JST; working tree was being edited concurrently by an external process, counts are timestamped snapshots)
- 監査体制: R01-R21コード監査 + D01-D21ドキュメント監査 (42担当、読み取り専用で実施、同時稼働上限6)

## 定量

- src .mts 74件 42,969行 (R06実測)、500行超36件、1000行超13件、最大web-score.mts 1870行
- 関数: Cyclomatic>20が57件、>30が22件、Cognitive>30が23件 (R06簡易計測、限界明記あり)
- 重複: isRecord局所定義15-17件、動的読込定型106件/31ファイル、マスキング複製 (R05/R06)
- 未使用export 52値+395型の主張 (R05、要再検証)

| ID | 優先度 | 状態 | 内容 |
|---|---|---|---|
| R04-01 | P2 | open | R04-01 生成物の自己言及コメントで編集先を誤らせる |
| R04-02 | P2 | open | R04-02 未使用importと紛らわしいUA名（`src/modes`） |
| R04-03 | P2 | open | R04-03 マスクと伏字化の関数名が交換可能に見える |
| R04-04 | P3 | open | R04-04 `short` と `shortText` の既定値と除去内容の違い |
| R04-05 | P3 | open | R04-05 長大な関数と深いネスト（クロージャ） |
| R04-06 | P3 | open | R04-06 ツール実行時間の裸の数値 |
| R04-07 | P3 | open | R04-07 重複する範囲判定と裸のプロトコル定数 |
| R04-08 | P3 | open | R04-08 検証環境の住所の二重管理 |
| R04-09 | P4 | open | R04-09 import順の一貫性のなさ |
| R04-10 | P4 | open | R04-10 汎用名 `raw` と別名だけの変数、`run` |
| R04-11 | P4 | open | R04-11 極端に長い行（署名とテンプレート） |
| R05-01 | P1 | open | R05-01 PEMマスクの4重実装【優先度案: 高】 |
| R05-02 | P2 | open | R05-02 normalize 配下の横断ヘルパー複製【優先度案: 中】 |
| R05-03 | P2 | open | R05-03 isRecord の局所再定義15ファイル【優先度案: 中】 |
| R05-04 | P2 | open | R05-04 consent-watch の二重実装（src と tools/lab）【優先度案: 中】 |
| R05-05 | P2 | open | R05-05 旧CLIエンジンと現行webエンジンの並行重複【優先度案: 中・判断事項】 |
| R05-06 | P2 | open | R05-06 NOT-WIRED隔離3モジュールと signals 側の複写【優先度案: 中】 |
| R05-07 | P2 | open | R05-07 web-dynamic と web-signals のHTML部品複写【優先度案: 中】 |
| R05-08 | P2 | open | R05-08 動的読込compat定型の散在【優先度案: 中】 |
| R05-09 | P2 | open | R05-09 sales.mts の到達不能【優先度案: 中】 |
| R05-10 | P3 | open | R05-10 kev.mts の本番到達不能と定数エイリアス【優先度案: 低〜中】 |
| R05-11 | P3 | open | R05-11 web-reputation-feodo の再export shim【優先度案: 低】 |
| R05-12 | P3 | open | R05-12 外部参照0のexport 52値＋395型【優先度案: 低】 |
| R05-13 | P3 | open | R05-13 tsc 未使用局所変数と modes.mts の未移行【優先度案: 低（ただし要再実行）】 |
| R05-14 | P3 | open | R05-14 bin入口の重複整理【優先度案: 低】 |
| R05-15 | P3 | open | R05-15 normalize barrel の互換層【優先度案: 低】 |
| R05-16 | P3 | open | R05-16 target-lock.mjs の孤児ペアと旧形式分岐【優先度案: 低】 |
| R05-17 | P2 | open | R05-17 参考: 同名だが非同一の局所イディオム群【優先度案: 参考】 |
| R06-01 | P1 | open | R06-01 生成物 `.mjs` の同居コミット（二重保守） |
| R06-02 | P1 | open | R06-02 `node:` 動的 import シムのシステム化 |
| R06-03 | P1 | open | R06-03 シークレット・マスキング処理の複製（セキュリティ近接） |
| R06-04 | P2 | open | R06-04 巨大ファクトリと戻り値アロー（`web-audit` / `web-audit-routes`） |
| R06-05 | P2 | open | R06-05 `selectMarkup` の単一パス肥大化 |
| R06-06 | P2 | open | R06-06 失効検証の並行実装 |
| R06-07 | P2 | open | R06-07 `web-report.mts` の HTML＋手書きPDFエンジン同居 |
| R06-08 | P2 | open | R06-08 `web-score.mts` の採点＋表示モデル同居（デプロイ制約由来） |
| R06-09 | P3 | open | R06-09 小ヘルパーの複製（`isRecord` / `stringField`） |
| R06-10 | P3 | open | R06-10 テストのみの本番モジュールと過剰な細分化 |
