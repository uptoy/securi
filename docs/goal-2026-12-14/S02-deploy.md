# S02 デプロイスクリプト統合（調査のみ・コード未変更）

- 対象: リポジトリ `poc/deploy/sakura/*` と本番ホスト `public-candidate/*`（読み取り専用 `ssh` で実測）
- 結論: 本番スクリプトはリポジトリ版に **UI/UX 対応パッチ5件** が上乗せされた状態である。統合は「本番パッチをリポジトリへ取り込む」一方向でよい。ただし1件はそのまま転記できない（実ドメイン直書き）。`install-guarded-startup.sh` / `install-public-egress.sh` は逆にリポジトリ版が新しい正本であり、ホスト側は旧スナップショットであるため取り込まない。
- 本番稼働: イメージ `securi-portfolio:sakura-replay`、コンテナ `securi-works-candidate` が `Up`、4サービス（egress / public / replay / caddy）すべて `active` を実測確認した（2026-12-14 23時台、読み取り専用）。

## 1. 現状（実測とコード確認の区別）

### 1.1 対象ファイルの所在

| ファイル | リポジトリ | ホスト `public-candidate/` | 備考 |
|---|---|---|---|
| `install-public-replay.sh` | `poc/deploy/sakura/` 250行 | 現行13794 byte / `.bak-uiux` 版 / `.bak-20261214-pre-consent` 版の3世代が同居 | 現行が稼働正本。`.bak-uiux` は直前世代 |
| `check-replay-candidate.py` | 同上 94行 | 現行 / `.bak-uiux` の2世代 | 現行が稼働正本 |
| `install-guarded-startup.sh` | 97行（.rollback trap・daemon limits 付き） | 33行程度の旧版（Dec 13） | **リポジトリが新しい** |
| `install-public-egress.sh` | 74行（env化・heap cap・healthz 付き） | 旧版（Dec 13、IP直書き・`/report.pdf` 401待ち） | **リポジトリが新しい** |
| `securi-public.service` ほか unit 群 | 現行版 | Dec 13版が残存 | 稼働中の実 unit は `/etc/systemd/system/` 側。ホスト staging コピーは旧い |
| `securi-public-ready` | `/healthz`（body `ok`）待ち20回 | 同一内容 | 一致。ただし後述の通り「誰が `/usr/local/sbin/` へ入れるか」が差分になっている |

- 【実測】ホスト `public-candidate/` にはリポジトリにある `docker-daemon-limits.json`、`egress.env.example`、`install-journald-limits.sh`、`journald-securi-limits.conf`、`caddy-securi-limits.conf`、`inspect-approved-tls.sh`、`run-trivy-advisories.sh` が存在しない。staging が不完全なまま運用されており、稼働中サービスには影響していないが、再インストール時の前提ファイルとして不足する。
- 【実測】ホストには運用残骸（`replay-validation.*` が複数、`replay-broker.previous.*`、`replay-broker.final.mjs`、macOS の `._*` ファイル）が残っている。本タスクの統合対象外だが、整理を推奨する。
- 【コード確認】リポジトリの `poc/deploy/sakura/` には未コミット変更がない（`git diff` 空）。本番パッチはローカル未コミット変更（`poc/src/*.mts` 等）とは独立した差分である。

### 1.2 `install-public-replay.sh` の差分（リポジトリ → 本番現行、全5ハンク）

`diff -u` で全件確認済み。差分は以下の5件のみであり、それ以外は同一である。

1. **同意コメントの承認状態**【コード確認】: リポジトリは「separate approval, not done here」、本番は条件付き承認済み（2026-12-14、台帳参照）の旨に更新されている。実質コード変更ではなく文言だが、台帳と整合させるべきである。
2. **`securi-public-ready` の設置を `install_replay_dropin()` に追加**【コード確認】: 本番は replay drop-in のインストール時に `/usr/local/sbin/securi-public-ready` も設置する。理由はコメント明記があり、readiness gate が `/healthz` 前提であること、公開モードでは旧来の `/report.pdf` 401 期待が無限ループになることへの対策である。リポジトリ版は `install-guarded-startup.sh` 側でしか設置しないため、guarded startup を再実行しない `--modes` 更新経路では ready スクリプトが入らない穴がある。
3. **`PORTFOLIO_AUDIT_CRAWL_MAX_PAGES` のパススルー**【コード確認】: オペレータのシェルに設定された場合のみ `make_app` が `-e` で渡す（上限はアプリ側 clamp）。未設定時は従来通り。kill switch（R21-07）である。
4. **プレビュー用の一時台帳マウント**【コード確認】: `SECURI_CONSENT_DIR` 設定時、従来は active コンテナにのみ `--mount` していたが、本番は preview コンテナにも `$proof/consent`（プレビュー専用の一時ディレクトリ）を mount する。preview が本番台帳を共有しない（書くプロセスは1つ）という原則は維持されている。
5. **プレビュー用台帳ディレクトリの作成と chown**【コード確認】: `make_app "$preview" ...` の直前に `mkdir -m 0700 "$proof/consent"` と `chown 1000:1000`（コンテナ内 `node` ユーザーの uid）を行う。4とセットであり、台帳アダプタは `mkdir` しないため preview 検証が `fail closed` にならないための必須処理である。`.bak-uiux`（直前世代）との差分はこの4・5のみであることも確認した。

### 1.3 `check-replay-candidate.py` の差分（リポジトリ → 本番現行）

課題に挙げられた5点（XFF、クッキー保持、完了ポーリング、簡易診断既定、公開モード対応）を含め、差分は以下の通りである。`.bak-uiux` との差分も併記する。

1. **対象 URL の決め方（要注意）**【コード確認】: リポジトリは環境変数 `SECURI_OWN_HOST` から対象を組み立てる（未設定なら即失敗）。本番現行と `.bak-uiux` は実ドメインを直書きしている。**この直書きはリポジトリへそのまま取り込めない**（「実ドメインを git に置かない」という既存方針に反する）。統合時はリポジトリ方式（env）を維持し、パッチ1〜5のみ取り込むこと。
2. **X-Forwarded-For**【コード確認】本番現行のみ: 全リクエストに `X-Forwarded-For: 127.0.0.1` を付け、loopback 由来の診断を成立させる。`.bak-uiux` にはない（現行で追加されたものである）。
3. **クッキー保持**【コード確認】本番現行のみ: `Set-Cookie` を辞書に保持して次リクエストへ `Cookie` で送り返す。`.bak-uiux` にはない。同意フローがクッキー前提になったため必須である。なおクッキー値は一時メモリのみでファイルには書かない実装であり、保持方法として問題はない。
4. **同意チェック**【コード確認】本番現行のみ: `start_diagnosis` の POST に `consent=1` を追加する。`.bak-uiux` にはない。
5. **完了ポーリング**【コード確認】本番現行のみ: `diagnose()` が `/report.html` を即時1回取得するのをやめ、最大240秒・2秒間隔でポーリングしてから本文検証と PDF 検証を行う。`.bak-uiux` にはない。診断完了待ちが無いと検証が不安定になるための修正である。
6. **公開モード対応**【コード確認】本番現行のみ: 起動待ちで匿名リクエストが `401` でなければ `200`（公開ランディング）も受け付ける。`.bak-uiux` にはない。
7. **既定モードを簡易診断へ**【コード確認】本番現行のみ: 引数なし経路の `diagnose(None)` が `diagnose("simple")` になる。`.bak-uiux` は `None` のままである。`--both-modes` / `--shared-lock` 経路はリポジトリと同一である。

まとめると `.bak-uiux` は「対象 URL 直書き」を除けばリポジトリ版とほぼ同一であり、実質のパッチは本番現行で入った1〜7である。`.bak-uiux` は履歴として残す価値はあるが、統合の正本にはしない。

### 1.4 egress / guarded-startup（public 系含む）の順序と前提

【コード確認】順序は `egress → guarded startup（初回のみ・reboot 含む）→ public-replay` であり、`poc/deploy/sakura/README.md` と各スクリプト冒頭が一致している。

- **前提（egress）**: `install-public-egress.sh` は `securi-public` ネットワーク（bridge / IPv6 無効 / `enable_icc=false`）を作成・検証し、`guest-egress.sh` と `securi-egress.service` を設置、iptables ルールを冪等に追加する。コンテナが他ネットワークにある場合のみ再作成し、失敗時は rollback trap で旧コンテナに戻す。本番 IP は環境変数経由（リポジトリ版）であり、unit 側も環境変数展開で `REJECT` ルールを追加する。
- **前提（guarded startup）**: `securi-egress.service` が `active` であること、稼働コンテナのネットワークが `securi-public` であることを冒頭で検証する。その後 `securi-public.service` と ready スクリプトを設置し、コンテナの再起動方針を `no` に切り替えて systemd 管理下に移行し、Caddy に `Requires=securi-public.service` の drop-in を追加する。リポジトリ版には失敗時 rollback（旧ファイル復元・コンテナ返却・reboot しない）と Docker daemon limits の設置が追加されているが、**ホスト側の旧版にはこれらがない**。ホスト版を再実行すると rollback なしで reboot まで進むため、ホスト版は二度と実行してはならない。
- **前提（public-replay）**: `SECURI_OWN_HOST` が非空であること（冒頭で fail loud）、同意ディレクトリを使う場合は実在・700・実パス解決後の拒否リスト（host root / replay run dir）を満たすこと、検証用の preview コンテナ（`127.0.0.1:18790`）で `check-replay-candidate.py` が通ること。その後にのみ active コンテナ（`127.0.0.1:18789`）を再作成し、失敗時は `recover` trap で旧コンテナへ戻す。
- **起動順序（unit）**【実測】: 稼働中の `/etc/systemd/system/securi-public.service.d/securi-public-replay.conf` は `Requires/After=securi-replay.service` と worker.sock の `1000:600` 待ち `ExecStartPre` を持ち、`securi-public.service` は `ExecStartPost` で ready スクリプトを実行する。4サービスすべて `active` を実測した。
- 【コード確認】リポジトリの unit 群はホスト staging 版より新しい（limits・StartLimit・PROD_IP の env 化など）。稼働中の実 unit とリポジトリ unit の差は「staging が古い」ことによるものであり、稼働状態への影響は確認されていない。ただし次回デプロイ時に staging からコピーすると巻き戻りが起きるため、staging の更新が統合の前提になる。

## 2. Goal 目標との差分

- 本番が正として先行している差分（デプロイスクリプト2ファイル）がリポジトリに未反映であり、「リポジトリを唯一の正本」という決定事項と矛盾している。特に `check-replay-candidate.py` のクッキー保持・完了ポーリング・同意チェック・公開モード対応・簡易既定は、公開モード（ログイン不要・同意チェックのみ・簡易/詳細/本格の3択）を検証するための必須パッチであり、取り込まなければリポジトリからデプロイした検証スクリプトが本番仕様で失敗する。
- 逆方向の差分（guarded startup / egress / unit 群）ではリポジトリが先行しており、ホスト staging が旧いままである。次回の本番デプロイで staging の旧ファイルを配布すると、rollback なし・IP 直書き・`/report.pdf` 401 待ちへ巻き戻る危険がある。
- `securi-public-ready` の設置責任がリポジトリ版で `install-public-replay.sh` 側にないため、guarded startup を経ない更新（`--modes`）で ready 欠落が起きうる。本番パッチ2がこの穴を塞いでいる。

## 3. 具体的実装タスク

コード編集は本フェーズでは行わない。以下は次フェーズの実装タスクである。

| # | 対象ファイル | 変更内容 | テスト | 工数 | 優先度 |
|---|---|---|---|---|---|
| S02-1 | `poc/deploy/sakura/install-public-replay.sh` | 本番差分1〜5を取り込む（承認文言、`securi-public-ready` 設置、crawl kill switch のパススルー、preview 一時台帳 mount、`mkdir`+`chown`） | `sh -n` 構文確認。`--dry-run` で staging 前提チェックが通ること。本番反映時は preview 検証（`check-replay-candidate.py`）通過を確認 | 0.5人日 | 高 |
| S02-2 | `poc/deploy/sakura/check-replay-candidate.py` | 本番差分2〜7を取り込む（XFF、クッキー保持、consent、240秒ポーリング、公開モード 200 受け入れ、既定 `simple`）。差分1（対象 URL 直書き）は**取り込まない**。リポジトリの `SECURI_OWN_HOST` 方式を維持する | `python3 -m py_compile`。モックサーバでクッキー保持・ポーリング・モード別本文検証を単体模擬。本番 preview での実検証はデプロイ時に実施 | 0.5人日 | 高 |
| S02-3 | ホスト staging の更新手順（運用） | リポジトリ版 `install-guarded-startup.sh` / `install-public-egress.sh` / unit 群 / 不足資産（daemon limits 等）を `public-candidate/` へ再配布する手順を文書化する。ホストの旧 guarded/egress は実行禁止として明記する | 配布前後で `sha256sum` を比較し、staging とリポジトリが一致することを確認。systemd unit は `systemd-analyze verify` | 0.5人日 | 高 |
| S02-4 | `poc/deploy/sakura/README.md` / 運用文書へのポインタ | 順序（egress → guarded → public-replay）と「ホスト staging は配布物であり正本ではない」こと、`.bak-uiux` は履歴であることを追記する | レビュー確認のみ | 0.25人日 | 中 |

合計 約1.75人日。S02-1 と S02-2 は同一ファイル編集の競合を避けるため直列に実施する。

## 4. ブロッカー

- **承認**: 本番への反映（staging 更新・installer 再実行）は本番反映にあたるため、APPROVAL-REGISTRY の承認とオペレータ作業が前提になる。本フェーズでは実施しない。
- **対象 URL の扱い**: `check-replay-candidate.py` の本番直書きをリポジトリ方式（環境変数）へ戻す判断は、既存方針（実ドメインを git に置かない）に沿うためブロッカーではないが、統合時にレビューで明示確認すること。
- **preview 台帳の uid**: `chown 1000:1000` はイメージ内 `node` ユーザーの uid 前提である。イメージの uid が変わる場合は壊れるため、S02-1 のレビューで uid の根拠をコメントに残すこと。

## 5. 検証方法

1. リポジトリ側: `sh -n poc/deploy/sakura/install-public-replay.sh`、`python3 -m py_compile poc/deploy/sakura/check-replay-candidate.py`、および既存契約 `cd poc && npm run build:ts && npm run typecheck && npm run check:drift && npm test` が通ること（deploy スクリプトは TS ビルド対象外だが、回帰確認として実施する）。
2. 差分監査: 統合前後で `diff -u` し、本番現行との意図しない差分が残っていないことを全行確認する。対象 URL の決め方だけは意図的にリポジトリ方式を残すので、その1点は許容差分として記録する。
3. 本番反映時（別フェーズ・承認後）: `install-public-replay.sh --dry-run` の事前チェック通過 → preview コンテナでの `check-replay-candidate.py` 通過 → active 切替後に `/healthz` が `ok`、4サービス `active`、公開ランディング表示を確認する。失敗時は既存の `recover` trap による旧コンテナ復帰を確認する。
4. staging 一致確認: 配布後にホスト側 `sha256sum` とリポジトリ側が一致すること、およびホストの旧 guarded/egress を実行していないことを `journalctl` / 履歴で確認する。

## 6. 未解決・要判断

- ホストに残る運用残骸（検証ディレクトリ、`replay-broker.final.mjs`、ブローカーの旧世代コピー）の整理要否は要判断。削除は本フェーズでは行わない。
- 稼働中 unit とリポジトリ unit の差分のうち、意図的なもの（ホストで調整済み）と陳腐化の切り分けは、本タスクでは staging 側が古いことを確認するところまでとし、個別 unit の採否は S02-3 の配布時にオペレータと確認する。
- スクリーンショットは不要（デプロイスクリプトが対象のため画面証跡に意味がない）。
