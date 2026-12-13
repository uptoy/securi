# securi/：既存OSSによるローカル診断の検証環境

## 現行の成果物

無料の限定閲覧ポートフォリオを優先します。ローカル閲覧アプリ、架空データの HTML・PDF 生成、M1 向け起動手順は [PoC README](poc/README.md) と [M1 配置手順](poc/deploy/README.md) を参照してください。以下は従来の診断検証の記録です。

目的：既存のOSSをローカルで動かし、自社サイト（aigent-ace.com）だけで検証する。
（履歴）当初は独自実装をしない方針だった（承認前）。現在は poc/ に独自の診断エンジンがあり、testssl.sh 3.3dev を自社ホスト（aigent-ace.com）向けに vendored 利用している。外部の有料APIは使わない。
Docker Desktop は 2026-12-12 に人の承認を得て導入した（4.102.0）。
このフォルダは親リポジトリに追跡されない（`.git/info/exclude` で除外済み）。

## 状態（2026-12-12 時点）

| ツール | 場所 | 版・コミット | 状態 |
|---|---|---|---|
| Web-Check | `web-check/` | `d7b2ea8`（MIT） | 待ち受けを `127.0.0.1` に変更（承認済み）。headers と healthz の応答を確認し、停止済み |
| WhatWeb | `WhatWeb/` | `d279d930`（GPL-2.0）、版 0.6.4 | 実行確認済み（aigent-ace.com に1回のリクエスト） |
| Retire.js | `retire.js/`（clone）、`tools/retire/`（CLI） | `4325385`（Apache-2.0）、CLI 6.1.2 | 自社トップの同一オリジン JS 16 件を検査。既知の脆弱性なし（陽性対照で検出を確認） |
| HTTP Observatory | `http-observatory/` | `8b59e6e`（MPL-2.0、アーカイブ済み） | 単発スキャンを実行済み（aigent-ace.com）。評価 A+（参考値）。OSS の Dockerfile は失敗するため、検証用の `tools/httpobs/Dockerfile.local` を使う |
| testssl.sh | `tools/testssl.sh`（vendored） | 3.3dev | 導入済み。自社ホスト（aigent-ace.com）向けTLS詳細診断に1回実行 |
| webappanalyzer | 未導入 | — | 対象外（今回の範囲に入れていない） |

環境：Mac arm64、macOS 26.7.1、Node 26.9.0、Ruby 3.3.5、Python 3.11.6、git 2.47.0。
Docker Desktop 4.102.0（Engine 29.10.1、Compose v5.8.1）。起動したまま。

## 各ツールの実行方法

### WhatWeb（確認済み）

```bash
ruby securi/WhatWeb/whatweb --no-errors https://aigent-ace.com
```

- 既定の aggression は 1（stealthy）。対象1つにつき GET を1回送り、リダイレクトに従う。
- 高い aggression（3 以上）は使わない。追加のリクエストが増える。

### Web-Check API（確認済み、停止中）

```bash
cd securi/web-check
PORT=3001 DISABLE_GUI=true \
API_ENABLED_CHECKS="get-ip,headers,hsts,http-security,ssl,cookies,mixed-content,mail-config,dns,caa-records,dnssec,redirects,security-txt,robots-txt" \
node server.js
# 別のターミナルで
curl "http://127.0.0.1:3001/api/headers?url=https://aigent-ace.com"
curl "http://127.0.0.1:3001/api/mail-config?url=https://aigent-ace.com"
```

- `API_ENABLED_CHECKS` で、外部APIを使う検査（Shodan、Google、CertSpotter など）と、能動的な検査（ports、trace-route）を除外している。
- 検証用の変更（OSS 本体の1行、承認済み）：`server.js` の `app.listen(port, '127.0.0.1', ...)`。既定の `app.listen(port, ...)` は全インターフェースで待ち受けるため。
- 2026-12-12 の確認：`lsof` で `127.0.0.1:3001` のみの待ち受けを確認。`/healthz` と `/api/headers` の応答を確認し、停止済み。
- Node は `^22.23.4 || ^24.16.0 || >=26.3.0` を要求する（現在 26.9.0 で満たす）。
- Web-Check の既知の助言：GHSA-5qg5（2.0.0 未満、Screenshot API のコマンドインジェクション）、GHSA-7fc3（2.1.3〜2.3.0、リソース消費）。導入版 2.4.7 は、助言の範囲外。

### Retire.js（実行確認済み）

自社トップが読み込む同一オリジンの JS だけを取得して、そのフォルダを検査する。取得物は実行せず、読み取り専用でマウントする。Docker の Node コンテナで実行した。

```bash
# 1. 取得（自社ドメインのトップページと、同一オリジンの <script src> のみ。16 件）
#    scratchpad の retire-js/ へ保存。取得の手順は python:3.11-slim の一時コンテナで実行した
# 2. 検査（retire 6.1.2 の CLI を Node コンテナで実行）
docker run --rm -v <取得フォルダ>:/js:ro -v "$PWD/securi/tools/retire:/tool:ro" node:22-slim \
  node /tool/node_modules/.bin/retire --path /js --outputformat json
```

- 結果：`securi/results/2026-12-12/retire-aigent-ace.json`。`data` は空（既知の脆弱性なし）。
- 陽性対照：同じ CLI で旧版 jQuery 1.6.1 のサンプルを検査し、CVE 付きで検出されることを確認した。
- 範囲の限界：自社の同一オリジン JS だけ。第三者のスクリプト（タグマネージャー、計測ツールなど）は対象外。

### HTTP Observatory（確認済み）

OSS 本体の `Dockerfile` は `poetry install` がシステム Python に対して失敗する（uWSGI の導入中に virtualenv の差し替えで停止）。OSS 側のファイルは変更していない。単発スキャンに必要なのは bs4、publicsuffixlist、requests の3件だけなので、それを poetry.lock の版に固定した `tools/httpobs/Dockerfile.local` で実行する。

```bash
cd /Users/admin/Desktop/president/projects/aigent-ace-theme
# 1回だけ：イメージを作る（build context は OSS の作業ツリー）
docker build -f securi/tools/httpobs/Dockerfile.local -t aigent-httpobs-local securi/http-observatory
# スキャン（公開ポートなし、DB なし、終了後に破棄）
docker run --rm aigent-httpobs-local --format json aigent-ace.com > securi/results/<日付>/http-observatory-aigent-ace.json
```

- OSS 本体の `docker-compose.yml` は使わない。`57001:57001` を全インターフェースに公開するため。
- 結果（2026-12-12）：`securi/results/2026-12-12/http-observatory-aigent-ace.json`。grade A+、score 100、テスト 10 件中 9 件合格（SRI のみ不合格、-5）。

#### 交差検証と暫定決定

- Observatory はアーカイブ済みで、MDN 版への移行が推奨されている。評価は参考値であり、当社の等級判定の根拠にしない。
- 判定の差分と暫定決定は `securi/REPORT_DESIGN.md` §9 に記録した。CSP の `style-src` だけの unsafe-inline は A、SRI は参考項目（等級なし）。「all承認」を受けた暫定決定で、見直せる。

### Docker Desktop の導入メモ（2026-12-12）

- 導入方法：Homebrew の cask `docker-desktop` は、旧版（4.59.1）の登録が残った状態だった。再インストールは旧版の削除で `sudo` のパスワードを求め、停止した。そのため、キャッシュ済みの DMG から `Docker.app` を `/Applications` にコピーして導入した。DMG の sha256 は cask 定義の arm64 用の値と一致することを確認している。
- 検疫属性（com.apple.quarantine）は、署名（TeamIdentifier 9BNSXJN65R）と `spctl` の検証を通過した後に削除した。検疫属性が付いたまま起動すると AppTranslocation（一時パスでの実行）になるため。
- 未解決：
  - Homebrew の cask 記録が 4.59.1 のまま。直すには `sudo` が要る（人が `brew reinstall --cask docker-desktop` を実行する必要がある）。
  - `/Library/PrivilegedHelperTools/com.docker.socket` と `com.docker.vmnetd` は 2026-02 版のまま。初回起動時の特権ヘルパーの更新に、人が管理者パスワードで応じたかは未確認。
- 商用利用の条件（Docker の公式ドキュメントの要約、2026-12-12 検索）：Docker Desktop は、従業員 250 人未満かつ年商 1,000 万ドル未満の小規模事業者は無償で使える。どちらかを超えると有償プランが必要。ただし、この条件の公式の全文と適用日は未読で、人が Docker Subscription Service Agreement で確認する。出典：https://docs.docker.com/subscription/desktop-license/

## 情報源の利用条件（2026-12-12 検索で確認、公式の全文は未読）

- NVD：利用規約あり（https://nvd.nist.gov/developers/terms-of-use）。NVD の名前は出典の表示に使えるが、推奨や承認を示す使い方はできない。データを改変した場合は NVD を出典として示せない。API キーは共有しない。キーなしのアクセスには公開のレート制限がある。
- endoflife.date：GitHub（https://github.com/endoflife-date/endoflife.date）で MIT と表示されている。LICENSE 本文は未確認。
- CISA KEV：データセットは catalogVersion 2026.12.11。`poc/data/kev/SOURCE.json` は CC0 1.0 と記載する（公式ミラーで確認し、SHA-256 照合済み）。ただしライセンスファイル（`LICENSE-CISA-KEV.txt`）はリポジトリにまだなく、配布 packaging のブロッカー。配布前の条件確認は未了。
- Wordfence Intelligence：未確認（未使用）。

## 検証の範囲

- 検査対象は、当面 aigent-ace.com（自社ドメイン）だけ。第三者のサイトは、同意を得てから。
- 能動的な検査（ZAP、ポートスキャン）と、外部の有料API は、この検証の対象外。

## 未確認・未決定

- 当社の規則と Observatory の差分の最終判断（暫定決定は `REPORT_DESIGN.md` §9）。
- 情報源（NVD・KEV・endoflife.date）の公式全文の確認。上記は検索結果の要約。
- ARM64 での各ツールの動作。実行を確認したのは、Web-Check の API、WhatWeb、Retire.js、HTTP Observatory（Docker、arm64 ホスト）。
- Docker Desktop の商用ライセンスの適用（規模の条件を人が確認）と、Homebrew の cask 記録（人が `sudo` で直す）。
