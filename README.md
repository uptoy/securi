# securi/：既存OSSによるローカル診断の検証環境

既存のOSSセキュリティツールをローカルで動かし、その結果を比較・検証するためのワークスペースです。独自の診断エンジン（`poc/`）と、各OSSの導入記録・検証結果をまとめています。

- **対象（検証の範囲）**：自社サイトと、ローカルの検証環境（Juice Shop など）だけ。第三者のサイトは、同意を得てから対象にします。
- **外部の有料APIは使いません。** 能動的な検査（ZAP、ポートスキャン）は検証環境だけで実行します。

## 課題と対象ユーザー

- 自社サイトの公開設定を、外部の有料サービスに頼らずローカルで確認し、結果を比較・検証できるようにします。製品目標仕様の位置付けは [REQUIREMENTS](docs/specifications/REQUIREMENTS.md) を参照してください（目標仕様であり現行実装そのものではありません）。現行の診断範囲と運用は [poc/README.md](poc/README.md) を正とします。

## 差別化

- 独自の診断エンジンを新規に作るのではなく、既存OSSを現地で実行し結果を統合・比較します。各OSSの接続状態の正本は [OSS-INTEGRATION](docs/specifications/OSS-INTEGRATION.md) です（存在と実行は区別します）。

## アーキテクチャ概要

- 入口と診断フロー、依存方向の要約は [OVERVIEW](docs/architecture/OVERVIEW.md)、モジュール対応は [CODE-MAP](docs/architecture/CODE-MAP.md) を参照してください。本書には構成の要点だけを置き、詳細は正本へ委ねます。

## サイトURL

| 用途 | URL |
|---|---|
| 本番（現行の公開先、Caddy と Basic 認証） | https://securi.aigent-works.com/ |

- 本番は限定公開で、入口は Basic 認証です。トップの診断対象は登録済みホスト（自社サイトなど）が基本ですが、公開設定チェックを有効にした環境では登録されていない公開ドメインも対象にできます（[poc/README.md](poc/README.md) の経路表を参照）。
- 旧 Cloud Run 版（`*.run.app`）は履歴であり、現在の公開先ではありません。

## 構成

| パス | 内容 |
|---|---|
| [`poc/`](poc/README.md) | 独自の診断エンジン（CLIの simple / tls / detail / internal の4モード。Web診断の入口は simple / detailed などで別経路）、HTML・PDF 生成、ローカル閲覧アプリ。設計は [DESIGN.md](poc/DESIGN.md) |
| [`securi-oss-audit-v2/`](securi-oss-audit-v2/) | OSS の調査メモ（ツールごとの評価、ライセンス確認、承認記録、テスト計画） |
| `results/` | 実行結果の保存先（日付ごと）。生データを含むため、公開しない前提で扱う |
| [REPORT_DESIGN](docs/history/REPORT_DESIGN.md) | 履歴（初期の設計草案）。現行の報告書仕様の正本は [REPORT-SPEC](docs/specifications/REPORT-SPEC.md) |
| `REMAINING-2026-12-13.md` / `RESUME.md` | 作業の進捗と未決定事項の記録 |
| `web-check/`、`WhatWeb/`、`retire.js/`、`http-observatory/` | 各OSSの作業ツリー（上流のクローン。`.git` は含みません。後述） |
| `tools/` | 取得スクリプトと検証用の補助（`lab/`）。上流のコピーは含みません |

## 状態（2026-12-12 時点）

| ツール | 場所 | 版・コミット | 状態 |
|---|---|---|---|
| Web-Check | `web-check/` | `d7b2ea8`（MIT） | 待ち受けを `127.0.0.1` に変更（承認済み）。headers と healthz の応答を確認。停止済み |
| WhatWeb | `WhatWeb/` | `d279d930`（GPL-2.0）、版 0.6.4 | 実行確認済み（[自社ドメイン] に1回のリクエスト） |
| Retire.js | `retire.js/`、`tools/retire/`（CLI） | `4325385`（Apache-2.0）、CLI 6.1.2 | 自社トップの同一オリジン JS 16 件を検査。既知の脆弱性なし（陽性対照で検出を確認） |
| HTTP Observatory | `http-observatory/` | `8b59e6e`（MPL-2.0、アーカイブ済み） | 単発スキャン済み（[自社ドメイン]）。評価 A+（参考値）。OSS の `Dockerfile` は失敗するため、検証用の `tools/httpobs/Dockerfile.local` を使用 |
| testssl.sh | `tools/testssl.sh`（vendored） | 3.3dev | 導入済み。自社ホストの TLS 詳細診断を1回実行。loopback lab の安定化コピーは `poc/out/lab-evidence-20261213/testssl-loopback.json`（[BENCHMARK.md §23](securi-oss-audit-v2/BENCHMARK.md)） |
| webappanalyzer | 未導入 | — | 対象外 |

環境（2026-12-14 時点の開発環境例）：Mac（arm64）、Node 22（必須。`poc/.nvmrc`、リポジトリ直下の `.nvmrc` を参照）、Ruby 3.3.5、Python 3.11.6、git 2.47.0、Docker Desktop 4.102.0。

## 導入と取得

上流のクローンと vendored ツールは `.gitignore` で除外しています。再取得には次を使います。

`poc/` の初回セットアップ（Node 22、`npm ci`、テスト実行）と必須コマンドは [SETUP](docs/development/SETUP.md) と [COMMANDS](docs/development/COMMANDS.md) を参照してください。テストの実行に vendored 実ツールの取得は不要です（実スキャンを行う場合だけ取得します）。

```bash
DRY_RUN=1 tools/fetch-vendored.sh   # 実行せず、コマンドだけ表示
tools/fetch-vendored.sh             # nuclei-templates、juice-shop、testssl.sh、nikto を取得
```

`fetch-vendored.sh` の対象は4つです。`retire`、`httpobs` の検証用ファイルは、このリポジトリの `tools/` にあります。

## 各ツールの実行方法

### WhatWeb

```bash
ruby WhatWeb/whatweb --no-errors https://[自社ドメイン]
```

- 既定の aggression は 1（stealthy）。対象1つにつき GET を1回送り、リダイレクトに従います。
- aggression 3 以上は使いません（追加のリクエストが増えるため）。

### Web-Check API（停止中）

```bash
cd web-check
PORT=3001 DISABLE_GUI=true \
API_ENABLED_CHECKS="get-ip,headers,hsts,http-security,ssl,cookies,mixed-content,mail-config,dns,caa-records,dnssec,redirects,security-txt,robots-txt" \
node server.js
# 別のターミナルで
curl "http://127.0.0.1:3001/api/headers?url=https://[自社ドメイン]"
```

- `API_ENABLED_CHECKS` で、外部APIを使う検査（Shodan、Google、CertSpotter など）と、能動的な検査（ports、trace-route）を除外しています。
- 検証用の変更（承認済み）：`server.js` の `app.listen(port, '127.0.0.1', ...)`。既定の `app.listen(port, ...)` は全インターフェースで待ち受けるためです。
- Node は `^22.23.4 || ^24.16.0 || >=26.3.0` を要求します。
- 上流の既知の助言：GHSA-5qg5（2.0.0 未満）、GHSA-7fc3（2.1.3〜2.3.0）。導入版 2.4.7 は範囲外です。

### Retire.js

自社トップが読み込む同一オリジンの JS だけを取得し、読み取り専用でマウントして検査します。取得物は実行しません。

```bash
# 検査（retire 6.1.2 の CLI を Node コンテナで実行）
docker run --rm -v <取得フォルダ>:/js:ro -v "$PWD/tools/retire:/tool:ro" node:22-slim \
  node /tool/node_modules/.bin/retire --path /js --outputformat json
```

- 結果：`results/2026-12-12/retire-aigent-ace.json`（既知の脆弱性なし）。
- 陽性対照として、旧版 jQuery 1.6.1 のサンプルを検査し、CVE 付きで検出されることを確認しています。
- 範囲の限界：自社の同一オリジン JS だけです。第三者のスクリプト（タグマネージャー、計測ツールなど）は対象外です。

### HTTP Observatory

OSS 本体の `Dockerfile` は `poetry install` が失敗するため、単発スキャンに必要な3パッケージ（bs4、publicsuffixlist、requests）を `poetry.lock` の版で固定した `tools/httpobs/Dockerfile.local` を使います。OSS 本体の `docker-compose.yml` は、全インターフェースに公開してしまうため使いません。

```bash
# 1回だけ：イメージを作成（build context は OSS の作業ツリー）
docker build -f tools/httpobs/Dockerfile.local -t aigent-httpobs-local http-observatory
# スキャン（公開ポートなし、DB なし、終了後に破棄）
docker run --rm aigent-httpobs-local --format json [自社ドメイン] > results/<日付>/http-observatory-aigent-ace.json
```

- 結果（2026-12-12）：grade A+、score 100、テスト 10 件中 9 件合格（SRI のみ不合格、-5）。
- Observatory はアーカイブ済みで、MDN 版への移行が推奨されています。評価は参考値で、等級判定の根拠にはしません。差分の履歴記録は [REPORT_DESIGN](docs/history/REPORT_DESIGN.md) §9（見直し可能で、現行仕様ではありません）。現行の判定規則は [DIAGNOSTIC-RULES](docs/specifications/DIAGNOSTIC-RULES.md)、報告書の仕様は [REPORT-SPEC](docs/specifications/REPORT-SPEC.md) を正とします。

### PoC 診断エンジン（`poc/`）

```bash
cd poc
npm test          # node --test test/*.test.mjs
npm run typecheck # tsc --noEmit
```

- ローカルの診断は `node bin/diagnose-shared.mjs <新しい出力ディレクトリ>` で実行します（出力先は新規のディレクトリを指定）。
- 限定閲覧用の見本は `node bin/build-portfolio-demo.mjs <出力ディレクトリ>` で生成します（架空データ）。
- 本番の配置（Caddy と Basic 認証）と Cloud Run の手順は [deploy/](poc/deploy/) を参照してください。

## デモ

- 架空データの見本（HTML・PDF）は `node bin/build-portfolio-demo.mjs <出力ディレクトリ>` で生成します（[poc/README.md](poc/README.md) の「限定閲覧ポートフォリオ」を参照）。報告書の形式の正本は [REPORT-SPEC](docs/specifications/REPORT-SPEC.md) です。

## 診断精度の方法論とベンチ

- 判定の正本は各チェックの criterion と [DIAGNOSTIC-RULES](docs/specifications/DIAGNOSTIC-RULES.md)、項目一覧は [DIAGNOSTIC-CATALOG](docs/specifications/DIAGNOSTIC-CATALOG.md) です。判定不能を「安全」や「設定なし」に書き換えません。
- 合成サイトで検知を測る土台は [bench-synth](poc/tools/bench-synth/README.md)、実測の記録と解釈は [BENCHMARK](securi-oss-audit-v2/BENCHMARK.md) を参照してください。本書には数値を転記しません。ベンチの適合率等は埋め込んだ問題への検出指標であり、実サイトの安全性を測るものではありません。

## 安全制約の要点

- 公開診断の接続先の固定方法の正本は [NETWORK-SAFETY](docs/security/NETWORK-SAFETY.md)、全体方針は [SECURITY-POLICY](docs/security/SECURITY-POLICY.md) です。承認の有無の正本は [APPROVAL-REGISTRY](docs/operations/APPROVAL-REGISTRY.md) で、沈黙は承認ではありません。本番反映・能動診断・外部送信は承認が必要です。要点だけを次節に残し、詳細は正本を参照してください。

## 実行範囲のルール（`poc/` が強制する方針）

| 対象 | 許可する処理 | 拒否する処理 |
|---|---|---|
| 検証環境（Juice Shop、ローカルのみ） | detail（Nuclei、Wapiti、ZAP。Nikto はオプトイン） | 他のポート、他のホスト |
| `[自社ドメイン]`、`[自社ドメイン]` | simple（読み取り）、tls（1回） | detail（能動的ツール）。別途承認が必要 |
| その他のドメイン | なし | すべて拒否。別途承認が必要 |

- 1回の実行で対象は1つです。リストや一括の入力は受け付けません。
- ユーザー名・パスワードを含む URL は、ホストが正しくても拒否します。

## 情報源と利用条件

- **NVD**：利用規約あり。NVD の名前は出典の表示に使えますが、推奨や承認を示す使い方はできません。API キーは共有しません。
- **endoflife.date**：GitHub で MIT と表示。LICENSE 本文は未確認です。
- **CISA KEV**：`poc/data/kev/SOURCE.json` は CC0 1.0 と記載。ライセンス全文は `poc/data/kev/LICENSE-CISA-KEV.txt` に保持され、エンジン同梱時もステージされます（[THIRD-PARTY-COMPONENTS.md](THIRD-PARTY-COMPONENTS.md) 参照）。
- **Docker Desktop**：従業員 250 人未満かつ年商 1,000 万ドル未満の事業者は無償とされています。適用条件は公式の全文で人が確認してください（出典：https://docs.docker.com/subscription/desktop-license/）。
- **Wordfence Intelligence**：未確認（未使用）。

## ライセンス

Securi が開発したコードはプロプライエタリです（[LICENSE](LICENSE)）。同梱の第三者コンポーネントは、それぞれのライセンス（GPL-2.0、Apache-2.0、MPL-2.0、MIT など）に従います。一覧は [THIRD-PARTY-COMPONENTS.md](THIRD-PARTY-COMPONENTS.md) です。

## 未確認・未決定

- 判定ルールと HTTP Observatory の差分の最終判断（履歴記録は [REPORT_DESIGN](docs/history/REPORT_DESIGN.md) §9。現行の正本は [DIAGNOSTIC-RULES](docs/specifications/DIAGNOSTIC-RULES.md) と [REPORT-SPEC](docs/specifications/REPORT-SPEC.md)）。
- 情報源（NVD・KEV・endoflife.date）の公式全文の確認。
- ARM64 での各ツールの動作。実行を確認したのは、Web-Check の API、WhatWeb、Retire.js、HTTP Observatory（Docker）です。
- Docker Desktop の商用ライセンスの適用、Homebrew の cask 記録（`sudo` が必要）。

