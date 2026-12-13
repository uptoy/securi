# KEV・EOL の出典と配布条件の確認

確認日 2026-12-13（JST）。診断先、本番、クラウドには接続していない。提供元の公開ファイルとライセンス資料だけを取得した。

## CISA KEV

- CISA の公式ミラーは、このリポジトリのデータを公式 KEV カタログから取得していると説明している。ライセンス本文は KEV データベースに CC0 1.0 を適用する。CISA ロゴ・DHS 紋章の使用や CISA・DHS の推奨を示す表示は認めていない。収録リンクの参照先には各サイトの条件が適用される。 [CISA 公式ミラーの説明](https://github.com/cisagov/kev-data) [ライセンス](https://github.com/cisagov/kev-data/blob/develop/LICENSE)
- 提供元の公式ミラーから取得した JSON は保存済み原本とバイト単位で一致した。版 `2026.12.11`、公表日時 `2026-12-11T20:18:40.5654Z`、1,826 件、1,937,523 バイト。原本 SHA-256 は `efe803f6ad8c0da7e5989c87c658b3ebc656f59d9b9bbc47e84506ddfc232c22`。 [公式ミラーの JSON](https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json)
- 既存の `bin/project-web-kev.mjs` で再投影した。出力は版、元データのハッシュ、CVE ID 1,826 件を含む。説明、第三者のリンク、ロゴは投影から除外されている。投影版の SHA-256 は `f2a90b0171d514beaeb4cf5bdab88a5ffb01ecd2c45c1a001ade0ae55f2e96cc`（30,515 バイト）。

## endoflife.date

- 公式 Discussion #5254 の回答は、API のサービス利用を認め、データを MIT として出典表示を求めている。リポジトリの MIT 本文は著作権表示と許諾文の保持を定めている。取得したライセンス本文は保存済みの本文とバイト単位で一致した。 [サービス利用に関する回答](https://github.com/endoflife-date/endoflife.date/discussions/5254) [ライセンス](https://github.com/endoflife-date/endoflife.date/blob/master/LICENSE)
- 公式 API 応答を製品ごとに取得して SHA-256 を計算した。今回の 3 製品はすべて `2026-12-12T13:05:48.000Z` 生成。新しい応答と以前の保存済み投影では生成時刻と原本のハッシュが異なるが、製品ごとに抽出した全系列の値は一致した。

| 製品 | 系列数 | 今回の API 応答の SHA-256 |
|---|---:|---|
| [jQuery](https://endoflife.date/api/v1/products/jquery/) | 4 | `1dc4d0be32f2ae97ccedc80aa0af022da0c4bc8c48c50e35db740835791d708d` |
| [Vue](https://endoflife.date/api/v1/products/vue/) | 15 | `a89e3e5d61d33e75e4cddac934afd4314bdce9b13ddc1171933b6de5ca6a36ac` |
| [Bootstrap](https://endoflife.date/api/v1/products/bootstrap/) | 4 | `ee8382bc8e857fb8658662d7f756ad36ad3a9e99a4443ba9468bc23c2e131ba9` |

- 既存の `projectLifecycle` で 23 系列に絞り、`prepareLifecycle` で検証した。投影の SHA-256 は `a9bf422679ca0843d58c6d65ff4c6e18aa4b13c2f5fc72ed1fdec15f854310ee`（2,388 バイト）。投影には製品名、生成日時、原本ハッシュ、系列、サポート状態、セキュリティサポート終了日だけを保持する。

## 引き継ぎ

- 今回の投影、原本、ライセンスを `/private/tmp/securi-release-feeds.lGhKCGw5/` に保存した。リポジトリ内の既存データはそのまま残し、各 `SOURCE.json` に今回のライセンス確認を追記した。
- ライセンスと投影の確認は完了。利用承認を得た後、対応する実行時データパスを指定する。EOL の配布物は MIT 本文を保持し、診断結果には endoflife.date の出典を表示する。KEV は既存方針に従い内部報告書に限る。どちらのデータも既定のイメージには含まれない。
- 投影の鮮度は既存の 45 日で判定する。取得時にカタログ版・生成日時と SHA-256 を記録し、期限を超えたデータは未照合として表示する。
