# S1 CMS・WordPress・配信製品 検出報告 r2

## 1. 確認したファイル

- 検出カタログは `src/detect/fingerprints.mjs`、判定処理は `src/web-signals.mjs`。
- 接続先は `src/web-audit.mjs` と `src/web-passive.mjs`。テストは `test/detect-*.test.mjs` と `test/web-signals.test.mjs`。
- この棚卸しで追加したファイルは本報告。担当停止時点のソースの新規・変更の区別は記録未確認。

## 2. 実装と出典

- 公開ルートの HTML、同一オリジンの静的資産参照、応答ヘッダーの製品表記から CMS・サイト作成サービス・フレームワーク、WordPress 本体・テーマ・プラグイン、Web サーバー・配信経路の候補を抽出する。
- 各候補に `kind`、`product`、`name`、`version`、`versionBasis`、`confidence`、`basis`（根拠コードと表示名）を保存する。WordPress 本体と同じ資産の `ver` はテーマ・プラグインの版候補から除外する。複数の版が衝突する場合は版を未確認とする。CDN とプロキシの表記は配信経路として扱う。
- 個々の所見に観測元を記録する。検出カタログは製品の公開出力をもとに記述したものとソースに明記されている。WordPress 同梱 JS の版の手がかりには公式の [wp_default_scripts](https://developer.wordpress.org/reference/functions/wp_default_scripts/) を記載する。

## 3. 検証

PoC ルートで `node --test test/detect*.test.mjs test/web-signals.test.mjs` を実行。50 件合格、失敗 0、スキップ 0、todo 0。停止前の自己申告 101 件は、この再実行と対象範囲が同一か未確認。

## 4. 棚卸し時点の残件

- Web 通常診断は HTML による検出を呼び出していた。応答ヘッダーを渡していなかったため、ヘッダー由来の製品は未確認のままだった。統合後の到達性は統合検証結果を参照すること。
- 観測できる公開表記は製品・版の候補で、実際の稼働版、非公開の構成、個々の CVE の適用可否は未確認。追加の取得を必要とする確認は今回の棚卸しに含めていない。

## 5. 統合で確認する契約

公開ルートの同一応答から検出に必要なヘッダーだけを内部で渡し、レポートには構造化した候補と根拠を表示する。ヘッダー欠落時は未確認とし、Set-Cookie を受け渡さないことをローカルテストで確認する。

## 6. 外部・本番への操作

保存済みソースと合成フィクスチャを確認した。外部照会、ライブ診断、本番変更は実施していない。
