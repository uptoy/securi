# Retire.js のオフライン実行と同梱物

```sh
node bin/engine-retire.mjs test/fixtures/retire/control-banner.js test/fixtures/retire/control-banner-clean.js
```

指定したローカルの `.js`・`.mjs`・`.cjs` を、最大 16 件、各 2 MiB まで読み込む。原本の SHA-256 と順番を記録し、一時ディレクトリに同名のコピーを作って静的に検査する。出力の番号は引数の順番を示す。Retire.js が認識できるライブラリと、固定のデータベース内で照合できる範囲に限る。「確認済み」は版の検出根拠であり、対象システムでの悪用、実行、修正の適用状況は未確認。

Retire.js は固定ハッシュを検証したローカルの v5 リポジトリを指定して起動し、ダウンロードや OSV 連携は行わない。現行 Node 26 では Node のネットワーク権限とサブプロセス権限も与えない。Node 22 でプロセスの通信を遮断する場合は、実行環境のネットワークを無効にする。出力は入力のハッシュ、ライブラリ名、版、検出方法、公開 CVE ID に絞る。

## 個別のオフライン検証環境に必要なファイル

| 相対位置 | 同梱物 |
|---|---|
| `securi/poc/` | `bin/engine-retire.mjs` と `src/web-advisories.mjs` |
| `securi/tools/retire/` | 既存の `package-lock.json` と、そのロックでインストール済みの `node_modules` |
| `securi/retire.js/` | コミット `432538543ac16b1ab3c1d22f89a103d50624a130` の `repository/jsrepository-v5.json`・`LICENSE.md`・`NOTICE.md` |

Retire.js は 6.1.2（Apache-2.0）。同梱する場合はリポジトリの LICENSE と NOTICE に加え、npm パッケージに含まれるライセンス表記を保持する。ローカルのロック済み依存は astronomical 3.2.0（Apache-2.0）、commander 14.0.3・walkdir 0.4.1・zod 4.6.7（MIT）、meriyah 7.4.5（ISC）。 [固定版のリポジトリ](https://github.com/RetireJS/retire.js/tree/432538543ac16b1ab3c1d22f89a103d50624a130)

- データベース SHA-256 `d715ddfe6ccdf167abcb74293a29a6d600e6292deed7fb19d1a68a90da334cd2`
- CLI ファイル SHA-256 `a3a72f80f3383c4a6226561b2eed24b0530ae57d7f2dd24d3ac54e3bb25d1f66`
- npm ロック SHA-256 `61979b5ed87dc94c6869079cca69476176559638600c3f5eb3c712b7e86c8fc6`

検査は固定データベースの時点に依存する。更新時はコミット・上流データ・ライセンス・ロックの確認を行い、コードの固定ハッシュも更新する。通常の Web 配布イメージにはこのエンジンを含めない。

## 確認結果

macOS の Node 26 と、ネットワークを無効にした Linux コンテナの Node 22 で既存の合成コントロールを実行した。jQuery の旧版を示す合成バナーから CVE ID 6 件を得た。対照の新しい版は版の識別のみで、CVE 候補は 0 件だった。実サイトへの接続は未実施。
