# ARCHITECTURE-REVIEW 設計レビュー

- 対象コミット: `ad52c90bf4aa8acb585138c21d0bf5cb3e77cd42` (branch feature/own-host-env, working tree dirty during audit)
- 測定スナップショット: 2026-12-14 07:10 JST (audit window 06:35-07:10 JST; working tree was being edited concurrently by an external process, counts are timestamped snapshots)
- 監査体制: R01-R21コード監査 + D01-D21ドキュメント監査 (42担当、読み取り専用で実施、同時稼働上限6)

## 要約

循環依存0件、依存方向は概ね bin→src で健全です。負債の根は2つの制約です: (1)生成物.mjs同居+Dockerfile手書きCOPYがモジュール配置を規定する、(2)@types/node不在が31ファイルの手作り動的ローダーを生む (R06総括)。

## 指摘 (R01/R02/R05/R06 + D04/D05)

| ID | 優先度 | 状態 | 内容 |
|---|---|---|---|
| R01-01 | P2 | open | R01-01 手作り動的ローダーの量産 |
| R01-02 | P2 | open | R01-02 巨大モジュールと単一責任の崩れ |
| R01-03 | P2 | open | R01-03 型の二重定義と SSoT 違反 |
| R01-04 | P2 | open | R01-04 定数の二重定義と型の弱体化 |
| R01-05 | P1 | open | R01-05 逆方向依存とゲート回避の動的読込 |
| R01-06 | P2 | open | R01-06 ステージング方式の二重化 |
| R01-07 | P2 | open | R01-07 設定の分散（ツールパスと環境キャッシュ） |
| R01-08 | P2 | open | R01-08 [portfolio.mjs](poc/bin/portfolio.mjs) の神モジュール化 |
| R01-09 | P2 | open | R01-09 互換層と古い移行記録の残存 |
| R01-10 | P1 | partial: drift gate wired into npm test + check:drift script + CI workflow (CI not yet run on remote) | R01-10 生成物の同梱と drift ゲートの未接続 |
| R01-11 | P2 | open | R01-11 隔離モジュールの残置と論理の鏡写し |
| R02-01 | P1 | mitigated: snapshot timestamps + hashes recorded; external concurrent editing continued, final counts must be re-measured at freeze | R02-01 監査中に作業ツリーが変化し、skip-list宣言と実態が食い違う |
| R02-02 | P2 | open | R02-02 生成物`.mjs`とソース`.mts`が同一ディレクトリに共居し、追跡状態が非対称 |
| R02-03 | P2 | open | R02-03 `normalize.mjs` barrelと`normalize/`ディレクトリの同名衝突、`.mts`側が`.mjs`をimportする型/実行の混線 |
| R02-04 | P2 | open | R02-04 `web-`接頭辞が境界として機能しない（共有コアが`web-types`名） |
| R02-05 | P2 | open | R02-05 層の逆転：`src/`が`bin/`をimportする／共有コードが`bin/`に置かれる |
| R02-06 | P2 | open | R02-06 フラットな`poc/src/`（131エントリ）に巨大モジュールが同居し、サブ分割が非対称 |
| R02-07 | P2 | open | R02-07 vendoredツリーの二重モデル：親リポ追跡済みと「re-fetch」方針が矛盾 |
| R02-08 | P3 | open | R02-08 生成物・実行残滓がソースツリー内に同居（gitignore済みでも判読を阻害） |
| R02-09 | P2 | open | R02-09 ツール統合・再生処理の置き場が三重化（`src`／`tools/lab`／`deploy`） |
| R02-10 | P2 | open | R02-10 死にツリー／孤立配置：`poc/zap`単独ファイル、`securi-spec-v3`二重ネスト、`.c`ファイルの置き場 |
| R02-11 | P2 | open | R02-11 命名の一貫性：`bin/`の動詞混在、Dockerfile亜種、`test/`の接頭辞混在と削除済みモジュール名の残存 |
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
| D04-01 | P1 | open | D04-01 生成物 `.mjs` の直接編集トラップ、driftゲート未配線 |
| D04-02 | P1 | open | D04-02 [poc/TYPESCRIPT.md](poc/TYPESCRIPT.md) の数値と skip-list が陳腐化 |
| D04-03 | P1 | open | D04-03 アーキテクチャの正本が定まらず、文書が多重である |
| D04-04 | P1 | open | D04-04 [poc/DESIGN.md](poc/DESIGN.md) 内部の矛盾と陳腐化 |
| D04-05 | P1 | open | D04-05 [REPORT_DESIGN.md](REPORT_DESIGN.md) が草案のまま実装と乖離する |
| D04-06 | P2 | open | D04-06 `bin → src` の依存方向は守られるが、原則として文書化されていない |
| D04-07 | P1 | open | D04-07 stage-engine の契約がコードに閉じており、文書から辿れない |
| D04-08 | P1 | open | D04-08 型の二重語彙（Finding と WebFinding と WebCheck）が文書で未整理である |
| D04-09 | P1 | open | D04-09 文書索引側の文書自体が陳腐化している |
| D04-10 | P1 | open | D04-10 spec-v3 の目標アーキテクチャは行単位で現行と区別されない |
| D04-11 | P1 | open | D04-11 単一責任とモジュール地図が文書化されず、大規模モジュールに責務が集中する |
| D05-01 | P1 | open | D05-01 中央索引と依存方向の文書が存在しない【P1】 |
| D05-02 | P2 | open | D05-02 ヘッダの機械発見性が落ちる3件と無ヘッダ2件【P2、ただしweb-scoreはP1】 |
| D05-03 | P1 | open | D05-03 `web-score.mts` — 採点と表示モデルが1ファイルに混在【P1】 |
| D05-04 | P2 | open | D05-04 `web-report.mts` — HTML描画と手組みPDFエンジンが同居【P2】 |
| D05-05 | P2 | open | D05-05 `web-passive.mts` — 1,763行に区切りなく5責任が混在【P2】 |
| D05-06 | P1 | open | D05-06 `web-signals.mts` がNOT-WIRED資産の鏡像実装を抱える（重複実装の実例）【P1】 |
| D05-07 | P1 | open | D05-07 依存方向が静的grepで見えない（動的読込と巨大fan-out【P1】） |
| D05-08 | P1 | open | D05-08 同名・近接ヘルパの重複が再利用発見を阻害【P1（深刻度系）／P2（その他）】 |
| D05-09 | P2 | open | D05-09 公開関数の文書化が薄いモジュールと、ヘッダが中身より狭い型モジュール【P2】 |
