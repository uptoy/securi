# 第三者コンポーネント一覧

Securi リポジトリに含まれる第三者部品の来歴台帳です。部品名・版・ライセンス・同梱形態・出典を一か所に集約します。

- 基準: 2026-12-14 時点のツリー（`fix/license-provenance` ブランチ）。版とピンは各部品のツリー内表示と `tools/fetch-vendored.sh`（`HEADS` / `FULL_HEADS` / `TREE_HASHES`）を出典とします。
- ルートの `LICENSE` は Securi が開発したコードにのみ適用されます。第三者部品は各ライセンスの下にあり、その著作権表示とライセンス全文はツリー内に保持されます。
- ライセンス条件の詳細な調査（再配布条件・データ利用条件・未確認事項）は `poc/research/A4-licenses.md`、接続状態の台帳は `docs/specifications/OSS-INTEGRATION.md` を参照してください。本ファイルは来歴と同梱形態の索引であり、法的判断の代替ではありません。
- Vendored ツリーのピンと内容ハッシュの検証方法は `tools/fetch-vendored.sh` 冒頭の注記（root4 は親リポジトリ追跡ファイルだけの集計）を参照してください。

## 区分

| 区分 | 定義 |
|---|---|
| 配布イメージ同梱分 | Dockerfile 等により配布イメージへコピーされる部品。ライセンスと表示の保持が配布条件に直結します。 |
| リポジトリ同梱分 | Git で追跡される vendored ソース・データ。クローンに含まれ、そのまま渡り得ます。 |
| 参考のみ（同梱しない） | 配布物には入れない部品。実行時の PATH 依存・venv・取得チェックアウト・参照のみを含みます。内部実行が前提です。 |

## 配布イメージ同梱分

| 部品 | 版 | ライセンス | 同梱形態 | 出典 |
|---|---|---|---|---|
| Retire.js（npm 実行体） | 6.1.2 | Apache-2.0 | `poc/deploy/cloud-run/retire-tools/Dockerfile` が `poc/`・`tools/retire/`・`retire.js/` をコピーし、イメージ内で `LICENSE.md`・`NOTICE.md` と `node_modules/retire/LICENSE.md` の存在を検証します。リポジトリ側では実行体は Git 管理外（`tools/retire/`、fetch スクリプトの埋込 bootstrap が再生成）で、脆弱性 DB の正本は追跡ツリー側にあります。 | `retire.js/node/package.json`、`retire.js/LICENSE.md`、`retire.js/NOTICE.md`、`tools/fetch-vendored.sh`（埋込 `tools/retire` の package.json / lock。retire 6.1.2 の integrity 固定） |
| Retire.js 脆弱性データ投影（`retire-projection.json`） | 上流コミット `432538543ac16b1ab3c1d22f89a103d50624a130`（2026-12-11） | Apache-2.0 | エンジンイメージの `data/` へ同梱されます。同梱時に `LICENSE-Retire.md` と `NOTICE-Retire.md` もステージされます。 | `poc/data/retire/SOURCE.json`（上流 `retire.js/repository/jsrepository-v6.json` の取得先・SHA-256・生成コマンド）、`poc/data/LICENSE-Retire.md`、`poc/data/NOTICE-Retire.md`、`poc/bin/stage-engine.mjs`。なお `poc/src/modes.mjs` の `TOOLS.retireRepository` は `jsrepository-v5.json` を指しており、投影の出典（v6）と版ずれがあります（R13-07）。データ個別条件は `poc/research/A4-licenses.md` §5.8（推定の明記あり）。 |
| CISA KEV カタログ投影（`kev-projection.json`） | カタログ版 `2026.12.11`（`poc/data/kev/SOURCE.json` 記録） | CC0 1.0 | エンジンイメージの `data/` へ同梱されます。同梱時に `LICENSE-CISA-KEV.txt`（CC0 全文）もステージされます。正本 JSON と出典記録はリポジトリ追跡下です。表示義務はありませんが、CISA のロゴ・DHS の紋章の使用と推奨と解釈される表示はできません（CC0 本文の注記どおり）。「内部報告にだけ表示する」範囲は設計上の判断であり、ライセンスの要件ではありません。 | `poc/data/kev/LICENSE-CISA-KEV.txt`、`poc/data/kev/SOURCE.json`、`poc/bin/stage-engine.mjs` |
| endoflife.date 投影（`eol-projection.json`） | 取得情報は `poc/data/eol/SOURCE.json` に記録 | MIT | エンジンイメージの `data/` へ同梱されます。同梱時に `LICENSE-endoflife.date.txt` もステージされます。 | `poc/data/LICENSE-endoflife.date.txt`、`poc/data/eol/LICENSE-endoflife.date.txt`、`poc/data/eol/SOURCE.json`、`poc/bin/stage-engine.mjs` |
| Carpathian 脅威フィード投影（`carpathian-ipv4.json`、条件付き同梱） | 実行時取得（版はスナップショット側に記録） | CC BY 4.0（帰属表示はコード内にあり） | **未整備**: 投影ファイルが存在すれば `stage-engine.mjs` の `OPTIONAL_DATA` としてエンジン同梱対象になりますが、CC BY 4.0 の全文はリポジトリにもステージ対象にも含まれていません（本変更では追加していません）。配布前に全文の同梱要否を判断してください。 | `poc/src/web-reputation.mjs`（帰属文字列「Carpathian, LLC ／ CC BY 4.0」）、`poc/src/web-carpathian-feed.mts`、`poc/bin/stage-engine.mjs` |
| Trivy CLI（設定・SBOM・アドバイザリ実行イメージ） | イメージ digest 固定（`aquasec/trivy@sha256:6c905f47…`）。CLI の版表記は Dockerfile にありません | Apache-2.0 | `poc/deploy/cloud-run/Dockerfile.trivy-config` が公式イメージからバイナリをコピーし、`/LICENSE` を `/usr/share/doc/trivy/LICENSE` として同梱します。DB の上流データの条件は別途あります（`poc/research/A4-licenses.md` 表 2）。ローカル診断での PATH 実行（`poc/src/modes.mjs` の `TOOLS.trivy`、0.77.0）は参考のみ側の実行形態です。 | `poc/deploy/cloud-run/Dockerfile.trivy-config`、`poc/research/A4-licenses.md` 表 1・表 2、`docs/specifications/OSS-INTEGRATION.md` |
| Playwright / Chromium（再現隔離ワーカー） | 公式イメージ `mcr.microsoft.com/playwright:v1.57.0-noble@sha256:3bed4b1a…`、`playwright-core` 1.57.0（Dockerfile 内で版を検証） | イメージ内保持（本一覧では未検証） | `poc/deploy/cloud-run/browser-replay/Dockerfile` が隔離ワーカーイメージへ同梱します。共有エンジンには入れません。 | `poc/deploy/cloud-run/browser-replay/Dockerfile`、`docs/specifications/OSS-INTEGRATION.md` |
| ベースイメージ（Node.js、Python 等） | digest 固定（例: `node:22-slim@sha256:bb1bfa8e…`） | イメージ内保持 | 各 Dockerfile の `FROM` 行で固定されます。ライセンス全文は配布イメージ内に保持される前提で、本台帳では個別列挙しません。 | `poc/deploy/cloud-run/Dockerfile` ほか各 Dockerfile、`tools/fetch-vendored.sh` 埋込の `tools/httpobs/Dockerfile.local`（`python:3.11-slim`、PyPI 依存は版固定） |

## リポジトリ同梱分

Retire.js 本体（`retire.js/`）と KEV・endoflife.date の正本データは、上記の配布イメージ同梱分の行に併記しました。

| 部品 | 版 | ライセンス | 同梱形態 | 出典 |
|---|---|---|---|---|
| HTTP Observatory | 0.9.3、ピン `8b59e6e1cef14221b6ba75a59a5005dd4bd930b4` | MPL-2.0 | `http-observatory/` を Git 追跡（82 ファイル）。内容ハッシュは `tools/fetch-vendored.sh` の `TREE_HASHES` に記録済みです（親リポジトリ追跡ファイルだけの集計）。poc の経路は保存済み結果 JSON の参照のみで、実行しません。単発スキャン用の検証イメージ定義（`tools/httpobs/Dockerfile.local`、fetch スクリプト内埋込）がありますが、配布イメージへの同梱ではありません。PyPI 依存（beautifulsoup4 等）の個別ライセンスは構築イメージ内保持です。 | `http-observatory/LICENSE`、`http-observatory/httpobs/__init__.py`（`VERSION = '0.9.3'`）、`poc/src/modes.mjs`（`TOOLS.hoResult`）、`docs/specifications/OSS-INTEGRATION.md`、`tools/fetch-vendored.sh` |
| WhatWeb | 0.6.4、ピン `d279d93042d034f3fd29d5a893d44ccc0595d3f8` | GPL-2.0-or-later | `WhatWeb/` を Git 追跡（1942 ファイル、内容ハッシュ記録済み）。poc に runner / normalize はなく、参照のみです。Ruby 依存は版固定がなく、`Gemfile.lock` はありません（R13-09）。 | `WhatWeb/LICENSE`（GPLv2 全文）、`WhatWeb/README.md`（版表示 0.6.4）、`docs/specifications/OSS-INTEGRATION.md` |
| Web-Check | 2.4.7、ピン `d7b2ea8b04de30d533373bcc213e5a21f9562c2b` | MIT（Copyright (c) 2023 Alicia Sykes） | `web-check/` を Git 追跡（354 ファイル。記録ハッシュは裸の HEAD ツリーです）。ローカル sidecar をブリッジ経由で呼ぶ設計で、既定 OFF・sidecar 未同梱です。**注意**: Securi 側の硬化（loopback 束縛）のパッチセットが未整備です（R13-02）。裸のピンのまま全インターフェースで起動しないでください。 | `web-check/LICENSE`、`web-check/package.json`、`poc/src/web-check-bridge.mts`、`tools/fetch-vendored.sh`（SECURITY-WARN） |
| Noto Sans JP サブセットフォント | Regular（weight 400）のサブセット。上流は google/fonts の可変フォント | SIL Open Font License 1.1 | **ライセンス全文のみ追跡**します（`poc/data/fonts/OFL.txt`、本変更）。フォント実体・`cidmap.json`・生成スクリプト `subset-font.py`・`SOURCE.json` は Git 未追跡の作業ツリー生成物です（HEAD に `poc/data/fonts/` はありません）。本変更時点の HEAD コードは `data/fonts` を参照しません。出典・ハッシュ・生成手順は作業ツリーの `SOURCE.json` に記録されています。 | `poc/data/fonts/OFL.txt`（Copyright 2014-2021 Adobe、Reserved Font Name 'Source'。SHA-256 は `SOURCE.json` の `licenseSha256` と一致を確認）、上流 `https://github.com/google/fonts`（`ofl/notosansjp`） |

## 参考のみ（同梱しない）

| 部品 | 版 | ライセンス | 同梱形態 | 出典 |
|---|---|---|---|---|
| testssl.sh | 3.3dev、ピン `f14f6610b86fa76735ec935a9b9d165e1eec51ee` | GPL-2.0-only | 同梱しません。`tools/testssl.sh/` は Git 管理外の取得チェックアウト（fetch 対象 tools4）で、TLS 詳細のローカル実行に使います。 | `tools/fetch-vendored.sh`、`poc/src/modes.mjs`（`TOOLS.testssl`）、`poc/research/A4-licenses.md` 表 1 |
| Nikto | 2.6.1、ピン `312645d873478a77986627ab1fc8cffe595e85d4` | コードは GPL-3.0-only。DB ファイルは GPL の対象外で、Nikto パッケージ内でのみ使用・配布できます（他製品での使用には作者の商用ライセンスが必要と記載） | 同梱しません。`tools/nikto/` は取得チェックアウトで、Lab 時の opt-in のみです。DB 由来の文言の転載は保留を推奨します（商用ライセンスの条件と料金は未確認）。 | `tools/fetch-vendored.sh`、`poc/research/A4-licenses.md` §5.1・表 1、`docs/specifications/OSS-INTEGRATION.md` |
| Nuclei（本体） | 3.11.1 相当（PATH 依存。版は固定されず、版スタンプも固定文字列です。R13-04） | MIT | 同梱しません。Lab 実行時の PATH バイナリです。 | `poc/src/modes.mjs`（`TOOLS.nuclei` = `'nuclei'`）、`poc/research/A4-licenses.md` 表 1 |
| Nuclei テンプレート | ピン `b26700ffefd642a4934a70c309169b2db02bcd49` | MIT | 同梱しません。`tools/nuclei-templates/` は取得チェックアウト（Git 管理外）で、`tools/nuclei-templates/http` を参照します。 | `tools/fetch-vendored.sh`、`poc/src/modes.mjs`（`TOOLS.nucleiTemplates`）、`poc/research/A4-licenses.md` 表 1 |
| Wapiti | 3.2.3（venv。依存の固定記録はありません。R13-08） | GPL-2.0-or-later | 同梱しません。`tools/wapiti-venv/` の venv で Lab 実行します。 | `poc/src/modes.mjs`（`TOOLS.wapiti`）、`poc/research/A4-licenses.md` 表 1 |
| ZAP | 2.17.1（`/Applications` 固定パス） | Apache-2.0 | 同梱しません。Lab 実行します。 | `poc/src/modes.mjs`（`TOOLS.zap`）、`poc/research/A4-licenses.md` 表 1 |
| Semgrep | 1.189.0（venv） | **未検証**（`poc/research/A4-licenses.md` の対象外。本一覧で新規に確認していません） | 同梱しません。`poc/tools/semgrep-venv/` の venv 実行です。診断経路への接続は要確認と台帳にあります。 | `docs/specifications/OSS-INTEGRATION.md`、`CODE-REVIEW-FINDINGS.json`（R13-08） |
| OWASP Juice Shop | 20.5.0、ピン `9fdb1f8f09d13bf12b18219ace3d8f7c3d77222f` | MIT | 同梱しません（配布対象ではなく検証対象）。`tools/juice-shop/` は取得チェックアウトで、ローカル検証環境でのみ実行します。 | `tools/fetch-vendored.sh`、`poc/research/A4-licenses.md` 表 1、README の実行範囲の表 |

## 注記

- 配布時の義務は同梱形態で発生します。内部実行のみでは再配布に当たらない形態でも、配布イメージへの同梱や営業資料への転載が始まれば判断が変わります（`poc/research/A4-licenses.md` §0・§5）。配布前の判断事項として、Nikto DB の商用条件と Carpathian の CC BY 4.0 全文の同梱要否が残っています。
- 推移的依存（配布イメージ内で取得される npm / Python パッケージ等）のライセンス全文はイメージ内に保持される前提で、本台帳は直接同梱する部品を対象にします。
- Vendored ツリーを更新するときは、`tools/fetch-vendored.sh` のピンと `TREE_HASHES` を更新し（基準は親リポジトリ追跡ファイルのみ。汚染された作業ツリー全体のハッシュは記録しない）、本台帳の版と出典を合わせて更新してください。
