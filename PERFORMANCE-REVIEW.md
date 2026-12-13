# PERFORMANCE-REVIEW 性能・リソース

- 対象コミット: `ad52c90bf4aa8acb585138c21d0bf5cb3e77cd42` (branch feature/own-host-env, working tree dirty during audit)
- 測定スナップショット: 2026-12-14 07:10 JST (audit window 06:35-07:10 JST; working tree was being edited concurrently by an external process, counts are timestamped snapshots)
- 監査体制: R01-R21コード監査 + D01-D21ドキュメント監査 (42担当、読み取り専用で実施、同時稼働上限6)

## 前提

さくらVPS 2GBクラス: 実測RAM 2,062,004,224B (1.9GiB)、CPU 3コア、Swap 4GiB の記録あり (R16、VPS-RESOURCES.md)。契約保証値としての裏付けはrepo内になし。設計契約は2048MiB、steady cap合計1152MiB (vps-caps.testがpin)。

## 要点

- R16-01 Nodeヒープ上限なし → Dockerfile.basicへ384MBを追加 (未ビルド)
- R16-02/R15-04 abort後も背景ステージ継続が実効リスク (同時1ジョブ不変量の形骸化)
- 良好: ジョブ直列化+429、資産取得直列、予算キャップ、ブローカー同時1件 等 (R16原簿)

| ID | 優先度 | 状態 | 内容 |
|---|---|---|---|
| R15-01 | P1 | fixed: target-lock stale-empty-dir reclaim + tests (4/4 pass) | R15-01 対象ロックの空ディレクトリが永久に回収されず、次回以降の診断が詰まる |
| R15-02 | P3 | fixed: AbortSignal support + wait validation + tests | R15-02 対象ロック取得の待ちが中断できず、待ち時間の検証もない |
| R15-03 | P2 | open | R15-03 死んだ所有者のPIDが再利用されると、古いロックが回収されない |
| R15-04 | P2 | open | R15-04 中断や同意喪失の後も、DNS・メール・WebCheck・オフライン検証が背景で続く |
| R15-05 | P2 | open | R15-05 クロールに中断信号がなく、中断エラーも失敗として飲み込んで続行する |
| R15-06 | P2 | open | R15-06 同意監視の単回検証に制限時間がなく、固まると監視自体が沈黙する |
| R15-07 | P3 | open | R15-07 同意の鮮度判定に偽陽性の窓があり、正当な同意でも失敗し得る |
| R15-08 | P2 | open | R15-08 子プロセス停止の非同期処理が完了前に競合し、遅れた停止が無関係プロセスを狙い得る |
| R15-09 | P3 | open | R15-09 子プロセス起動エラーの完了経路が、採取の後片付けを待たない |
| R15-10 | P2 | open | R15-10 Lab統括の期限と中断は結果を捨てるだけで、PlaywrightとZAPはキャンセルされない |
| R15-11 | P2 | open | R15-11 オフライン検証の同期子プロセスがサーバ全体を止め、同意タイマーも遅らせる |
| R15-12 | P2 | open | R15-12 Web診断に全体の期限がなく、固まると実行枠が永久に塞がる |
| R15-13 | P2 | open | R15-13 信号合成のリスナーが要求ごとに残り、`withTimeoutSignal` は未使用で解除漏れ型の立場です |
| R15-14 | P3 | open | R15-14 ルート応答の本文読みに拒否側の受け口がなく、将来の例外でPromiseが固まる余地がある |
| R16-01 | P1 | partial: NODE_OPTIONS=--max-old-space-size=384 in Dockerfile.basic; Sakura unit env pending | R16-01 Nodeヒープ上限が512m cgroupと無関係（P1・高） |
| R16-02 | P1 | open | R16-02 abort/deadline後も背景ステージが継続する（P1・高） |
| R16-03 | P2 | open | R16-03 完了ジョブの保持と期限切れの遅延回収、HTML再生成（P2・中） |
| R16-04 | P2 | open | R16-04 静的レポート全文をプロセス寿命中保持（P2・中低） |
| R16-05 | P2 | open | R16-05 同意台帳の全文再読込・再parse（P2・中低） |
| R16-06 | P2 | open | R16-06 ログ肥大の未適用ドラフトと無上限な拒否ログ（P2・中） |
| R16-07 | P3 | open | R16-07 クロールの発見キューが予算ではなく発見量で膨らむ（P3・低） |
| R16-08 | P3 | open | R16-08 資産予算APIに上限クランプがない（P3・低） |
| R16-09 | P2 | open | R16-09 同期CPU処理がイベントループを塞ぐ（P2・中） |
| R16-10 | P3 | open | R16-10 scrypt認証の同時実行メモリ（P3・観察） |
| R16-11 | P2 | open | R16-11 Lab診断経路の全文読込と `out/` 無制限蓄積（P2・中／Lab限定） |
| R16-12 | P3 | open | R16-12 `runTool` サンプラの子プロセス頻度（P3・低／Lab限定） |
| R16-13 | P3 | open | R16-13 CRLテキスト化の64MBバッファ（P3・観察／opt-in限定） |

## 実測追補 (2026-12-14)

- Docker amd64: 既定ターゲットと feeds のビルド・起動に成功。`/healthz` 200、未認証401、認証済み200。ヒープ上限384MiBは有効（実測432MiB）。
- 負荷 (Linux arm64, Node 22, 1コア, 512MiB): production最大常駐約70MiBで上限の約14%、OOMイベント0件。
- 長時間保持 (amd64イメージ、QEMU、10分・23サンプル): 166.4→167.3MiBで横ばい。リーク傾向なし（10分範囲のみ、無期限保証ではない）。
- 未測定: VPS実機のcgroupピーク、同時16件の大きなページ組合せ、PDF生成を含む長時間負荷。
