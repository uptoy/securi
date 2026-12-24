# INFRASTRUCTURE（インフラ正本）

本書は Securi のインフラに関する**正本**である。本書と稼働コード（`poc/deploy/sakura/` の install スクリプト・systemd unit・Dockerfile）が優先し、他の運用文書は本書へのポインタとして読む。矛盾を見つけた場合は本書とコードを直し、他文書の記述を本書に合わせる。本番イメージ名・サービス名・ポートの数値は本書の表が唯一の出典であり、他文書に転記しない（D18-01 / D18-02 是正）。

- 現行本番: さくらVPS の公開リプレイ（公開モード版の記録がある世代。稼働イメージは `securi-portfolio:sakura-replay` タグの世代で、Git HEAD が唯一の正本）。同意台帳の本番有効化の有無は本書では断定せず、要ホスト確認事項と [APPROVAL-REGISTRY](APPROVAL-REGISTRY.md) の確認欄を正とする。正規 URL は https://securi.aigent-works.com/
- Cloud Run は履歴。現行の公開先ではない（実行可能な手順の形で残っていることに注意、D18-10）。
- M1 は検証・ステージング専用。さくら用 amd64 成果物と混同しない（D18-08）。

## 1. 現行本番（さくらVPS / 公開モード版）

### イメージとコンテナ

| 項目 | 現行値 | 出典 |
| --- | --- | --- |
| アプリイメージ（通常） | `securi-portfolio:sakura-replay` | `poc/deploy/sakura/install-public-replay.sh` の `image=` |
| アプリイメージ（`--modes` 時） | `securi-portfolio:sakura-modes`（TLS 参照 SHA-256 付き） | 同上。`--lease` 併用時は診断リース共有 |
| 稼働コンテナ | `securi-works-candidate` | `securi-public.service` の `ExecStart` |
| 検証用プレビューコンテナ | `securi-replay-preview`（ポート 18790 固定） | `install-public-replay.sh` の `make_app` 呼び出し |
| ブラウザ再生ワーカーイメージ | `replay-broker.mjs` 固定の digest（`sha256:99280d18…`） | `poc/deploy/sakura/replay-broker.mjs` の `IMAGE` |
| ネットワーク | `securi-public`（bridge 名 `securi-br0`、IPv6 無効、ICC 無効） | `install-public-egress.sh` |

`portfolio-cloud-run:*`、`portfolio` サービス名、Cloud Runのリビジョン名はすべて履歴であり、現行本番の名前ではない。再作成の前には必ず稼働中コンテナのイメージを確認する（`docker inspect securi-works-candidate`）。

### ポート

| ポート | 場所 | 用途 |
| --- | --- | --- |
| 8080 | コンテナ内 | アプリ待受（`PORT` の既定値）。Cloud Run は `PORT` を注入する |
| 18789 | VPS ループバック `127.0.0.1` | 稼働コンテナの公開ポート。Caddy が受けて転送する |
| 18790 | VPS ループバック `127.0.0.1` | リプレイ切替前の検証用プレビュー |
| 15353 | コンテナ内ループバック | Unbound（DNSSEC 転送用） |
| 8787 | M1 ローカル `127.0.0.1` | M1 LaunchDaemon の限定閲覧テンプレートのみ。本番診断とは別物 |
| 3000 | ローカル検証環境 | Juice Shop / Web-Check 参照先。既定無効 |

公開側は Caddy が受け、アプリはループバックに限定する。コンテナ内ポートは Dockerfile の `ENV PORT=8080` が既定で、実行時環境変数で上書きする。

### サービス（systemd）

| ユニット | 役割 | 起動するもの |
| --- | --- | --- |
| `securi-egress.service` | egress 制御（oneshot、`RemainAfterExit=yes`） | iptables の `SECURI-EGRESS` チェーン |
| `securi-public.service` | 公開アプリ | `docker start --attach securi-works-candidate`。`ExecStartPost` で `/healthz` を待つ |
| `securi-replay.service` | 隔離 Chromium 再生ブローカー | `/usr/local/libexec/securi/replay-broker.mjs`。ソケット `/run/securi-replay/worker.sock`（UID 1000、mode 0600） |
| `caddy.service` | 公開入口 | VPS 上の Caddy（本リポジトリ外で管理） |

起動順序は `docker → securi-egress → securi-public → caddy`、再生は `securi-replay` が先行する。Compose は本番の起動経路に使わない（`securi-public.service` が `docker start --attach` でコンテナを直接管理する）。

### 実行制限（現行コードの値）

- アプリコンテナ: `--memory 512m --memory-swap 512m --cpus 1 --pids-limit 128`、`--cap-drop ALL`、`--read-only`、`/tmp` は 32m の tmpfs、ログ上限は 10m×3（json-file）。
- Node のヒープ上限は作成時の `-e NODE_OPTIONS=--max-old-space-size=384` で固定される（R16-01）。
- `securi-public.service` の `MemoryMax=128M` / `TasksMax=128` / `CPUQuota=100%` は `docker start --attach` クライアント側の上限であり、コンテナ自体の上限ではない（コンテナ側は作成時の `--memory` 等で固定される）。
- 再生ブローカー（`securi-replay.service`）: `MemoryMax=256M` / `TasksMax=256` / `CPUQuota=100%`。`replay-broker.mjs` の入力上限 2 MiB（`INPUT_LIMIT`）、出力上限 64 KiB（`OUTPUT_LIMIT`）、リース有効期間 120 秒（`LEASE_LIFETIME`）。
- 設計契約と全体上限の詳細は [RESOURCE-LIMITS](RESOURCE-LIMITS.md) を参照する。二重に転記しない。

### 死活確認

- `GET /healthz` は認証不要で `ok` を返す。`securi-public-ready` は `http://127.0.0.1:18789/healthz` を最大20回試す。
- Dockerfile の `HEALTHCHECK` は `Dockerfile`、`Dockerfile.basic`、`Dockerfile.engine` のすべてにあり、コンテナ内の `PORT`（既定8080）の `/healthz` を node で確認する。現行本番イメージ（`securi-portfolio:sakura-replay` 系）の基礎は stage-engine がステージする共通エンジン（`poc/deploy/cloud-run/Dockerfile.engine`）であり、`Dockerfile.basic`（旧 r2 系）と `Dockerfile`（IAP版）は履歴である。さくら用の薄層 Dockerfile 自体はツリーに無くホスト側にあるため、再現ビルドの正本は `Dockerfile.engine` と stage-engine 手順とする（D18-09）。
- 切替後確認の順序は §4 を参照する（疎通 → 公開状態 → 診断の成功 → リプレイポケット、D18-12。認証を設定した配置では匿名401と認証付き診断も確認する）。

## 2. 世代（crawl）の定義

| 世代 | 内容 | 状態 |
| --- | --- | --- |
| crawl5 | さくらVPS 公開リプレイ（`securi-portfolio:sakura-replay` / `sakura-modes`） | 履歴（公開モード版の前世代。ロールバック候補） |
| 公開モード版 | `securi-portfolio:sakura-replay` への公開モード（認証なし・3方式・所有者分離）反映世代 | **現行本番** |
| crawl4 | さくら公開リプレイの前世代 | 履歴 / ロールバック候補 |
| crawl3 | それ以前の世代 | 履歴 / ロールバック候補 |
| Cloud Run `portfolio` 系 | `portfolio-r3-b0a50f` 等の旧配信と検証リビジョン群 | 履歴（現行の公開先ではない） |

過去世代への言及は履歴として保持してよいが、現行と誤認される表現（現在形の「本番は…」「既定のイメージは…」）で書いてはならない。本番への反映は直列・承認制が既定である。上の「現行本番」の区分はイメージ世代の記録であり、同意台帳の有効化状態（`PORTFOLIO_CONSENT_FILE` の設定有無）は証明しない。有効化の有無は下の要ホスト確認事項で実測し、[APPROVAL-REGISTRY](APPROVAL-REGISTRY.md) の確認欄へ日付付きで記入する。未確認の間は「本番で有効化済み」「本番は未有効化」のいずれも主張しない。

## 3. ホスト前提と配置物

install スクリプトは事前配置済みのツリーを前提とする（D18-05）。新規ホストの再構築手順は未整備であり、本書もそれを代替しない。

| 配置物 | 場所 | 備考 |
| --- | --- | --- |
| 作業ツリー | `/home/ubuntu/.local/share/securi/public-candidate` | install スクリプトの `base`。units、ブローカー、検証スクリプト一式が配置済み |
| 認証 env | `$base/works-auth.env` | `PORTFOLIO_BASIC_CREDENTIALS` 等。`docker create --env-file` でコンテナ作成時に固定される。ツリー外の秘密情報であり git に入れない |
| egress env | `/etc/securi/egress.env` | 必須: `SECURI_OWN_HOST`（install-public-egress.sh / install-public-replay.sh が未設定なら失敗する。`securi-replay.service` も読む）、`SECURI_PROD_IP`（`securi-egress.service` と install-public-egress.sh）。任意: `SECURI_TLS_TARGET_IP`（承認済み TLS 観測の対象 IP、`poc/bin/render-engine-profile.mjs`）、`SECURI_CONSENT_DIR`（既定オフ、install-public-replay.sh のみ）。雛形は `poc/deploy/sakura/egress.env.example`。本番 VPS IP と own host は git に保存しない |
| 実行ファイル | `/usr/local/libexec/securi/node`、`replay-broker.mjs` | install スクリプトが作業ツリーから配置する |
| systemd unit | `/etc/systemd/system/securi-{egress,public,replay}.service` | 対応する `poc/deploy/sakura/*.service` から配置する |
| systemd drop-in（public） | `/etc/systemd/system/securi-public.service.d/securi-public-replay.conf` | `poc/deploy/sakura/securi-public-replay.conf` を install-public-replay.sh（`install_replay_dropin`）が配置する |
| Caddy drop-in | `/etc/systemd/system/caddy.service.d/` | egress 用 `securi-egress.conf`（install-public-egress.sh）と public 用 `securi-public.conf`（install-guarded-startup.sh）を書き出す |

環境変数の置き場の規則（D18-11）:

- コンテナの環境変数はイメージの `ENV`、実行時 `-e` / `--env-file`、コンテナ作成時の値で決まる。`securi-public.service` へ `Environment=` を追加しても稼働中コンテナには効かない。変えるときはコンテナを再作成する手順で反映する。
- `securi-egress.service` は `/etc/securi/egress.env` を読むが、ExecStart で使うのは `SECURI_PROD_IP` だけである。`SECURI_OWN_HOST` などの他の変数は egress unit では使われず、コンテナへは install スクリプトが作成時に `-e SECURI_OWN_HOST=...` として渡す。
- Web-Check ブリッジは既定無効（`PORTFOLIO_WEB_CHECK=0`）。有効化には実行時の `PORTFOLIO_WEB_CHECK=1` とループバックの `PORTFOLIO_WEB_CHECK_BASE_URL` が必要で、別途承認がいる（§5）。

要ホスト確認事項:

- 本番同意台帳の有効化状態: 稼働コンテナの設定に `PORTFOLIO_CONSENT_FILE` が含まれるか、`PORTFOLIO_CONSENT=0` の明示無効化がないか、および台帳レコード（ファイル台帳、または DB モードでは台帳封筒）が実在するかを確認する。確認は環境変数名の有無とレコード有無に限り、値を本書へ転記しない。結果は [APPROVAL-REGISTRY](APPROVAL-REGISTRY.md) の確認欄へ日付・確認方法とともに記入する。

- `poc/deploy/sakura/securi-public-replay.conf`（`securi-public` への drop-in。`securi-replay.service` への Requires/After と、ソケットが `1000:600` になるまでの待機を `ExecStartPre` に追加する）は `install-public-replay.sh` が `/etc/systemd/system/securi-public.service.d/` へ配置する（`--modes` 指定時も同じ）。ホストへの適用状態は再デプロイ前に `systemctl cat securi-public` で確認すること。
- DRAFT（未適用）の制限ファイルが 3 つツリーにある。`journald-securi-limits.conf`（適用は `install-journald-limits.sh --apply` のみ。既定は `--dry-run`、root、承認必須）、`caddy-securi-limits.conf`（どの install スクリプトからも参照されない）。`docker-daemon-limits.json` は §4 の guarded startup が初回のみ導入する。詳細は [RESOURCE-LIMITS](RESOURCE-LIMITS.md)。

## 4. install 手順（コードからの再構成）

手順はスクリプトの実行順序を正とし、詳細は各スクリプト自体を読む。

1. **egress**: `install-public-egress.sh`。Docker network `securi-public` を作成し、`SECURI-EGRESS` チェーンと `securi-egress.service` を有効化する。稼働コンテナが `securi-public` 上にない場合のみ、旧コンテナを保持して再作成し、`/healthz` を確認する（認証を設定した配置では匿名401も確認する）。
2. **guarded startup（初回のみ）**: `install-guarded-startup.sh` は**一回限りのブートストラップ**であり、無条件で `systemctl reboot` を含む。通常運用での再実行は禁止する（D18-04 / R21-10）。`securi-public.service` を有効化し、Caddy の依存 drop-in（`securi-public.conf`）をつけてから再起動する。`docker-daemon-limits.json` は、既存の `/etc/docker/daemon.json` と異なれば拒否し、無い場合にのみ導入して reboot で反映する（R21-13）。
3. **公開リプレイ**: `install-public-replay.sh`（root）。先頭引数 `--dry-run` は前提確認と計画表示だけを行い、変更しない。通常実行では drop-in を配置し、再生ブローカーと `securi-replay.service` を配置・有効化してから、プレビューコンテナ（18790）で候補を検証する。その後、旧コンテナを保持したまま稼働コンテナ（18789）を差し替える（`securi-works-pre-replay-*` として旧版を保持）。引数 `--modes <tls-reference-sha256>` で `sakura-modes` イメージを使い、`--lease` は `--modes` と併用して（`--modes <sha256> --lease`）診断リース共有を有効化する。

切替後の確認は次の順序で行う（D18-12）: 疎通（`/healthz` が `ok`）→ 公開状態の確認 → 診断の成功 → リプレイポケット `/run/securi-replay/worker.sock` の所有者と権限（1000:600）。一般利用者向けのログイン要否は [APPROVAL-REGISTRY](APPROVAL-REGISTRY.md) の方針に従い、認証を設定した配置では匿名401と認証付き診断の確認をあわせて行う。いずれか失敗したら §6 のロールバックを行う。

承認がいる操作: 本番への反映そのもの、guarded startup の実行、DRAFT 制限ファイルの適用、既定無効オプションの有効化。dry-run は `install-public-replay.sh --dry-run` と、既定が dry-run の `install-journald-limits.sh` にある。`install-public-egress.sh` と `install-guarded-startup.sh` には dry-run がない。

## 5. デプロイゲート（D18-03 の内包）

crawl5 の保護規則は従来 `deploy/` 外の DEPLOY-GATES.md にしか無かったため、本書に内包する（ツリー内に同名ファイルは存在しない）。

- 承認行に名前のある変更だけをイメージに同梱する。承認に名前のない変更を便乗させない。
- 既定無効の行・オプション（例: `PORTFOLIO_WEB_CHECK=0`、公開設定チェック、任意入力）を、別承認なしに有効化しない。有効化は実行時設定の変更であり、イメージ同梱とは別の承認事項として扱う。
- 本番反映は直列・承認制。Lab 実行も直列を既定とする。
- Basic 認証情報を変えるときは、保護された操作端末で新しいハッシュを作り、候補版で新認証の成功と旧認証の拒否を確認してから切り替える。認証情報はチャット・リポジトリ・作業ログに貼り付けない。

## 6. ロールバックと復旧

- 一般のロールバックの正本は本書とする（従来の「poc/README.md 運用節が正本」という扱いは廃止する。poc/README の運用節は概要であり、手順の正本ではない）。
- install スクリプトには復旧の仕組みがある: egress は再作成失敗時に旧コンテナへ名前を戻す `rollback` trap、リプレイ切替は失敗時に旧コンテナ名を復元して `securi-public` と Caddy を起動する `recover` trap。journald 制限の `install-journald-limits.sh`（DRAFT 未適用）は既存 drop-in をバックアップし、再起動失敗時に戻す。guarded startup は失敗時に rollback trap が `securi-public-ready`・`securi-public.service`・public 用 Caddy drop-in を戻し、コンテナを `unless-stopped` で起動し直して Caddy を起動し、reboot せずに終了する（R21-10）。成功後の再実行は禁止（D18-04）。
- 手動ロールバックの要点: 旧コンテナを保持したまま名前を復元し、`securi-public` と Caddy を起動して、公開状態と診断の成功を確認する（認証を設定した配置では匿名401と認証付き診断も確認する）。コンテナ再起動でメモリ内の診断結果は消失する。
- Artifact Registry の保持方針（`poc/deploy/cloud-run/artifact-cleanup.json`）は、`viewer` で始まるパッケージの最新2版を保持し7日超を削除する。旧リポジトリ `portfolio`（Cloud Run 旧配信）は 2026-12-13 時点で残存が確認され、処分は承認 (h) 済み（AK286 で削除完了と `APPROVAL-REGISTRY.md` に記録）だった。`viewer` 41 版が対象だった（[CLOUDRUN-CLEANUP §3](../../securi-oss-audit-v2/CLOUDRUN-CLEANUP.md)）。第3版以降へのロールバックは削除後に不可能になる（R21 補足）。
- **注意**: 現行本番（さくらVPS、`securi-portfolio:sakura-replay`）の資産にはこの方針は効かない。対象 prefix を `portfolio` や `securi-portfolio` に変えて適用すると、そのパッケージ名を持つリポジトリで旧版が削除対象になり得る。変更・再適用・解除は承認後に、削除対象の一覧（パッケージ・版・作成日時）を先に取得して行う。
- リリース tar は非再現である。同一 commit から同一 SHA を再現する手順は未整備のため、配布物ハッシュでの同一性証明はできない（R21-11）。

- 同意ゲートのロールバック: 台帳破損・権限不正・ヘッド不一致（`invalid-ledger` / `invalid-permissions`）で診断サーバーが起動できない場合、または台帳が 1 MiB 上限に達して書込みが停止した場合に限り、環境変数へ `PORTFOLIO_CONSENT=0` を設定して再起動する（唯一の明示的な無効化手段。`poc/bin/portfolio.mjs` の `isConsentGateEnabled`）。切替え後は匿名401と認証付き診断を確認し、同意検証が無効化されている間は診断対象ホストの同意を運用側で代替確認する。無効化と切替えの理由は運用記録に残し、復旧後に台帳とヘッドの検証と記録の棚卸しを行う。台帳ファイルを削除したり空にしたりしてもゲートは有効なまま（空台帳は全拒否）であり、無効化はファイル操作では行わない。逆に `PORTFOLIO_CONSENT_FILE` だけを設定してもゲートは有効になる（R09-01）ため、無効化時は `PORTFOLIO_CONSENT=0` の設定を忘れない。
- 台帳とヘッドの世代整合: 台帳ファイルとヘッドファイル（既定は `<台帳>.head.json`、`PORTFOLIO_CONSENT_HEAD_FILE` で変更可）は世代単位の対であり、片方だけをバックアップから戻すと generation / head の不一致で起動しない。復旧時は両方を同一時点の世代で揃えて戻す。両方の同時ロールバックは検知できない（Tier C アンカー未実装）ため、世代を揃えたバックアップの保管は運用側の責任とする。prune も台帳とヘッドを次世代として書き切るため、実行中・直後に片方だけをコピーしたり巻き戻したりしない。
- 同意台帳の prune 運用: `pruneExpired` は本番経路から呼ばれないため、運用者が `node bin/prune-consent-ledger.mjs [--retention-days DAYS]` を明示的に実行する。必須 env は `PORTFOLIO_CONSENT_FILE` と `SECURI_CONSENT_INTEGRITY_KEY`（いずれも値は出力されず、欠落時は名前だけを示して exit 2）。保持日数は引数 `--retention-days`、なければ `PORTFOLIO_CONSENT_RETENTION_DAYS`、既定 30 日。出力は `prunedCount` / `keptCount` の件数のみ。実行前に診断サーバーを止め、台帳とヘッドの世代整合を確認してから行う。頻度の目安は週1回程度とし、台帳ファイルのサイズが 1 MiB 上限に近づいたら臨時実行する（上限に達すると書込みが停止する前に掃除する。期限切れ・失効から保持日数未満の記録は残る）。

詳細な復旧メモは [RECOVERY](RECOVERY.md) に残すが、手順の出典は本書とスクリプトとする。

## 7. M1（検証・ステージング専用）

- M1 は arm64 専用。`poc/deploy/m1/stage-release.sh` が `engine` と `build`（Dockerfile.engine 等）を tar 化し、`deploy-image.sh` が Colima 上で `securi-portfolio:<release-sha256>`（linux/arm64）をビルドする。ホスト名と path は `deploy-image.sh` 内の `host='<user>@<mac-host>'` プレースホルダを環境に合わせて置き換える。
- プレビューコンテナは `securi-m1-preview`。`keep-preview-running.sh` が Colima の起動と guest egress（`guest-egress.sh`、bridge `securi-br0`、チェーン `SECURI-EGRESS`）の適用後にコンテナを起動する。M1 側の bridge 名とチェーン名はさくら側と同名だが、別ホストの別物である。
- M1 でビルドした arm64 イメージ（`securi-portfolio:<release-sha256>`）をさくら本番の amd64 イメージと混同しない。arm64 イメージはそのままさくらへ配布しない。
- `poc/deploy/com.aigentace.portfolio.plist.example` と LaunchDaemon 手順（`poc/deploy/README.md`）は、限定閲覧用の HTML・PDF 配信テンプレート（`127.0.0.1:8787`、Cloudflare Access 前提）であり、現行の診断本番（Caddy + さくらVPS。一般利用者向けのログイン要否は [APPROVAL-REGISTRY](APPROVAL-REGISTRY.md) の方針に従う）とは別物である。

## 8. Cloud Run（履歴）

- `poc/deploy/cloud-run/README.md` は旧配信（プロジェクト `aigent-ace-1787626221131`、東京 `asia-northeast1`、サービス候補名 `portfolio`）のビルド・デプロイ手順と実測記録の**履歴文書**である。現行の公開先ではなく、手順を実行可能形のまま残す場合は履歴であることを利用時に明示すること（D18-10）。
- 履歴イメージ名の例: `portfolio-cloud-run:local`（IAP 版）、`portfolio-cloud-run:shared-engine-local`（共通エンジン）、`portfolio-cloud-run:r2-local`（Basic 版）。いずれも現行本番名ではない。
- リビジョン実測（`portfolio-trivy-*`、`portfolio-crypto-fixture-*` 等）は履歴証跡として保持する。課金実績とは区別する。

## 9. ツール・Lab イメージ（本番アプリとは別物）

| イメージ / 固定値 | 用途 | 文書 |
| --- | --- | --- |
| `securi-browser-replay:local` | オフライン再生ワーカー（ローカル） | `poc/deploy/cloud-run/browser-replay/README.md` |
| `portfolio-crypto-tools:local` | 失効証跡のローカル検証 | `poc/deploy/cloud-run/crypto-tools/README.md` |
| `portfolio-retire-tools:local` / `:cloud-base` | Retire.js 専用ローカルイメージ | `poc/deploy/cloud-run/retire-tools/README.md` |
| `sha256:917aae2e…`（1g cap） | さくら管理者向け Trivy アドバイザリ実行（Lab 専用） | `poc/deploy/sakura/run-trivy-advisories.sh` |
| `sha256:d0de6dd3…` | さくら管理者向け TLS プロトコル検査（testssl、固定ジョブ） | `poc/deploy/sakura/inspect-approved-tls.sh` |
| `sha256:99280d18…`（`IMAGE`） | 再生ブローカーが起動するワーカー | `poc/deploy/sakura/replay-broker.mjs` |

Trivy アドバイザリ実行は 1g の cap で Lab 専用であり、本番診断との同時実行を技術的に防ぐガードはない（R21-06、人的運用で直列を守る）。

## 10. 関連文書の優先順位

1. 本書（イメージ名・サービス名・ポート・手順・ゲート）
2. 稼働コード（`poc/deploy/sakura/*.sh`、`*.service`、Dockerfile）
3. [DEPLOYMENT](DEPLOYMENT.md) / [RECOVERY](RECOVERY.md) / [MONITORING](MONITORING.md) / [RESOURCE-LIMITS](RESOURCE-LIMITS.md) / [DATA-UPDATE](DATA-UPDATE.md)（本書へのポインタと主題別の注意書き）
4. `poc/deploy/README.md`（M1 限定閲覧テンプレートの subset 手順）、`poc/deploy/sakura/README.md`（さくら現場の入口ポインタ）
5. `poc/deploy/cloud-run/README.md` と配下のツール README（履歴・Lab）
6. `poc/README.md` 運用節（概要。手順の正本ではない）

データ更新（KEV / EOL / Retire / Carpathian 等の投影生成）は [DATA-UPDATE](DATA-UPDATE.md) を参照する。

## 11. root所有デプロイへの移行（S03手順）

目標形: デプロイヤー・チェッカー・staging を `/usr/local/libexec/securi/deploy/` に root所有で配置し、sudoers はその絶対パスと固定引数形のみを許可する（SETENVなし）。実装は `poc/deploy/sakura/deploy-public-replay.sh`（デプロイヤー本体）、`poc/deploy/sakura/securi-deploy.sudoers`（雛形）、`poc/deploy/sakura/install-public-replay.sh` の `SECURIP_PUBLIC_BASE` 上書き対応。静的テストは `poc/test/deploy-root-owned.test.mjs`。

オペレータのコンソール1回作業（rootコンソールを開いたまま実施し、検証完了まで閉じない）:

1. 現行 sudoers と配置スクリプトの棚卸し（値は転記しない）。旧 sudoers を root のみ読める場所へ退避する。
2. `/etc/securi/egress.env` を root所有0640で作成する（キーは `poc/deploy/sakura/egress.env.example` の許可キーのみ。値はコンソールでのみ入力）。
3. リポジトリからデプロイヤー・チェッカー・installer・staging雛形を取り出し、`/usr/local/libexec/securi/deploy/` へ root所有で配置する。`works-auth.env` は root所有0600で同所へ置く（ubuntu所有コピーは使わない）。配置後に ubuntu から書換え不可であることを確認する。
4. `securi-deploy.sudoers` を一時ファイルへ0440で書き、`visudo -cf` で検証してから `/etc/sudoers.d/securi-deploy` へ置換する。
5. 新規SSHセッションで `deploy-public-replay --dry-run <release-dir>` が通り、想定外のsudoが拒否されることを確認する。失敗したら退避した旧sudoersへ戻す。

移行後の通常デプロイ: ubuntu が `~/.local/share/securi/releases/<release-id>/` を作成（`image.tar`・`image.tar.sha256`・`overlay/`）。`sudo /usr/local/libexec/securi/deploy/deploy-public-replay <release-dir>` を実行し、結果を読み取り専用で確認する。ロールバックは `deploy-public-replay --rollback`。guarded startup（reboot付き）と egress 再構築は従来どおりコンソール作業に残す。

未移行の間は現行経路（ubuntu所有 `public-candidate/` の installer を NOPASSWD+SETENV で root実行）を維持するが、これは既知の残存リスク（R21-01/R21-08）であり、移行完了後に旧sudoers行と旧経路を無効化する。ubuntu の docker グループ所属の扱いは移行時にオーナーが決定する（外す場合は読み取り診断の代替手段を用意してから行う）。

## 12. Caddy圧縮・HSTS・キャッシュと再起動時の意味

正本は `poc/deploy/sakura/Caddyfile`。ライブ反映（`/etc/caddy/Caddyfile` への配置と `caddy reload`）は root コンソール作業であり、手順は次とする（検証完了までコンソールを閉じない）:

1. 変更前のライブファイルと正本の差分を読み取り確認する（値は転記しない）。
2. 正本を一時ファイルへ出し、Caddy の設定検証（`caddy validate` 相当）を通す。
3. ライブファイルを退避してから正本で置換し、`caddy reload` する。
4. 読み取り確認: `Accept-Encoding: gzip` 付き応答で圧縮されること、`Strict-Transport-Security` が付くこと（このサイトブロックは HTTPS 終端のみ）、`/assets/` の JS に短い `Cache-Control (max-age=60)` が付くこと、診断トップが従来どおり返ること。

未反映の間は現行 Caddyfile（圧縮・HSTS・キャッシュなし）が既知の残存事項として残る。

再起動時の意味（R17-03）: 診断ジョブ・証明鍵・リースはプロセス内メモリにあり、既定では再起動で失われる（診断中のジョブは失敗扱い、結果は開けなくなる）。証明鍵は環境変数 `PORTFOLIO_AUDIT_PROOF_SECRET` を設定すれば再起動後も同一鍵になり、DNS所有権キャッシュ（`securi=` クッキー）の整合が保たれる。鍵未設定の場合は再起動のたびに新しい鍵が生成され、既存クッキーは無効になる（再診断で再発行される）。`SECURI_DB_PATH` を設定した場合の永続化と復旧の意味は §13 を参照する（未設定時は従来どおり再診断で取り直す）。

## 13. SQLite 永続化（`SECURI_DB_PATH`、任意・オプトイン）

同意台帳と診断ジョブを Node 標準の `node:sqlite`（ WAL + busy timeout 5000ms）で永続化する。実装は `poc/src/web-db.mts`（DB 基盤）と `poc/src/web-consent-db.mts`（台帳 I/O の差し替え）、配線は `poc/bin/portfolio.mjs` の `buildConsentStore`。

- 有効化: 環境変数 `SECURI_DB_PATH` に DB ファイルのパスを設定する。同意ゲート有効時（`PORTFOLIO_CONSENT_FILE` 設定時）にのみ効く。
- スキーマ（v1）: `audit_meta`（台帳封筒テキスト verbatim + 版数）、`consent_records`（検査用の行写し）、`consent_denials`（拒否ログ行）、`scan_jobs`（所有者ハッシュ・状態・レポート JSON・PDF）。台帳の検証・署名・直列化は従来どおり同意ストアが担う。
- フォールバック: `node:sqlite` が使えない実行環境では DB を開かず、従来のファイル台帳 + インメモリジョブで起動する（同意ゲートは DB の有無に依存しない）。
- DB モードでは分離ヘッドファイル（Tier B）は使わず、台帳内ヘッドのみの Tier A 検証になる。既存ファイル台帳は初回読み取り時のシードとして一度だけ取り込まれる。
- 復旧: 再起動時は期限内の完了済みジョブを復旧し、実行中だったジョブは「サーバーの再起動により診断が中断されました」という失敗として表示する。期限切れジョブは起動時に除去する。保有者照合は所有者文字列の SHA-256 ハッシュで行うため、DB には所有者の生文字列を保存しない。一般公開モードでは所有者トークンの署名鍵がプロセス内生成のため、再起動後の復旧ジョブは新しいトークンと照合できず開けない（実質失効する）。
- バックアップ: `PRAGMA wal_checkpoint(TRUNCATE)` 相当のチェックポイント後に DB 本体（-wal / -shm を含む一式）を複製するか、SQLite CLI の `.backup` で取得する。復元はファイルを配置して再起動するだけである（マイグレーションは起動時の冪等な DDL で行う）。
- 保持期間: 既定は30分。`PORTFOLIO_JOB_RETENTION_HOURS`（1〜720時間）で延長でき、画面の保存期間表記にも反映される。30分超は DB 有効時のみ許可し（未設定の場合は起動失敗）、上限30日は承認済み（[APPROVAL-REGISTRY.md](APPROVAL-REGISTRY.md)）。本番は720時間（30日）を設定済み。
- 本番反映: 済み（2026-12-14）。イメージ `securi-portfolio:sakura-replay` は新世代（SQLite 永続化・管理者集計・サイト種別判定・保持期間延長を含む）で、DB ディレクトリを `/run/securi-db` へマウントする。旧世代は `securi-portfolio:sakura-replay-pre-69e64af` に保持。ライブラリは追加していない（Node 標準のみ）。
- 世代更新: 済み（2026-12-15）。DBスキーマ版2・管理者集計拡張・サイト種別ラベル拡張・診断履歴比較・営業CRM基盤・企業補完基盤（外部取得無効）を含む世代へ切替済みで、反映前にDBバックアップを検証済み。旧世代は `securi-portfolio:sakura-replay-pre-38251d1` に保持。訪問イベント収集は未設定（無効）のまま。
- ロールバック注意（DB モード）: 同意台帳の書込み先はデータベースになるため、DB 有効化後に作成された同意記録はファイル台帳へ自動では戻らない。旧世代へ戻す場合は、切替前に退避した台帳ファイルとヘッドの世代で復旧するか、データベース側の台帳封筒をファイルへ書き戻して世代を揃える（§6 の台帳とヘッドの世代整合を参照）。
- 管理者集計: `GET /admin/statistics`（admin ロールのみ、DB 有効時のみ）。分母・抑制規則は [METRICS.md](METRICS.md) を参照。
- サイト種別判定: `poc/src/web-site-classification.mts` が診断結果（検出製品・確認ページ）から EC / SaaS・Webアプリ / 企業サイト等を根拠付きで推定し、結果画面に表示する（推定のみで共通検査は省略しない）。
- スキーマv2（2026-12-14追加）: `usage_events`（訪問イベント、収集は既定無効）とCRM系テーブル（`companies` / `crm_*`、管理者限定）を追加。ジョブ・台帳の既存フォーマットは不変。詳細は [DATABASE-SCHEMA.md](../design-implementation/DATABASE-SCHEMA.md)。

## 付録: 是正した矛盾（D18 是正記録）

| # | 矛盾 | 是正 |
| --- | --- | --- |
| D18-01 | 正本のインフラ文書が無く、正本宣言が文書ごとに食い違う | 本書を正本に定め、他文書をポインタに統一 |
| D18-02 | 本番イメージ名が資料ごとに食い違う（`portfolio-cloud-run:*` / `portfolio` vs `securi-portfolio:sakura-replay`） | 現行は `securi-portfolio:sakura-replay`（crawl5）に統一し、他は履歴と明記（**取消し**: 世代の現行区分は §2 を正とし、本行の「(crawl5)」は現行主張としては取り消す。D18 是正当時の表記として履歴に残す） |
| D18-03 | crawl5 の保護規則がツリー外にしか無い | §5 にゲート規則を内包 |
| D18-04 | guarded startup の一回限り性が警告止まり | §4 でブートストラップとして明示し再実行禁止を正本化 |
| D18-05 | install の事前配置前提が文書に無い | §3・§4 に前提と未整備を明記 |
| D18-07 | ロールバック正本が poc/README とされるが手順が無い | §6 を正本とし、trap の実態を転記 |
| D18-08 | M1 arm64 とさくら amd64 の混同 | §7 で分離を明記 |
| D18-10 | Cloud Run が現行手順形のまま残存 | §8 で履歴と明記し、冒頭バナーで警告 |
| D18-11 | env の置き場の説明が曖昧 | §3 の規則表で固定 |
| D18-12 | 切替後確認の順序が散在 | §1・§4 に集約 |

