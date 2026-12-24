# NETWORK-SAFETY

本書は各経路の接続先の固定の仕方を、コードの関数に対応付けて書く。正本は `SECURITY-POLICY.md` の公開診断の接続先の節であり、矛盾する場合はコード実物を優先する。対象は公開診断（`poc/src/web-passive.mjs`）、CLI の読み取り経路（`poc/src/probe.mjs`）、固定フィードとブリッジの取得、Lab の二つの入口、Sakura の egress の定義である。

## 公開診断の経路（固定 IP 接続）

- 対象の構文を固定する。`parsePublicAuditTarget` は `https://` のルート URL（省略可能な `:443` と `/` のみ）だけを受け付け、長さ・ホスト名の正規形・末尾ラベルの文字種・IP 表記でないことを検査する。数値表記や末尾のドットを含む名前はこの検査で落ちる。
- 登録ホストの範囲を固定する。`validatePassiveTarget` は、解決したホスト名が呼び出し側の許可集合に含まれなければ `host-not-allowed` で拒否する。
- DNS の全結果を検査する。`resolvePublicAddress` は `resolve4` の結果が空でなく、全件が IPv4 で、特殊用途ブロック（`NONPUBLIC`）のいずれにも属さない場合だけ先頭アドレスを返す。1 件でも非公開アドレスが混ざれば `address-not-allowed` で拒否する。IPv6 のアドレスはこの経路では解決も接続もしない。
- 接続先を固定する。`runPassiveAudit` は解決済みの固定 IP を `requestRoot` へ渡し、`requestRoot` はそのアドレスへ直接接続して、Host ヘッダーと TLS の SNI には登録ホスト名を置く。ポートは HTTPS が 443、HTTP 側の確認が 80 で、HTTPS では `rejectUnauthorized: true` と登録ホスト名に対する `checkServerIdentity` を要求する。HTTP 側の確認をしない構成では、ポート 80 への接続自体を行わない。
- リダイレクトを追従しない。HTTP 側の確認は固定 IP のポート 80 への単一の HEAD 応答だけを読み、`redirectCheck` は `Location` が同一登録ホストの HTTPS origin を指し認証情報を含まないかだけを比較する。転送先へは接続しない。
- ページとスクリプトの取得も同じ固定方式を使う。`createPinnedPageReader` は許可ホストと公開 IPv4 の組だけを受け付け、同一 origin の URL（パスとクエリの長さ上限付き）に限り、固定 IP のポート 443 へ接続する。`createPinnedScriptReader` は静的 JavaScript の URL の形と取得予算をさらに制限する。いずれも取得の総量と時間に予算があり、超過は例外になる (`poc/src/web-passive.mjs`)。

## CLI の読み取り経路（probe 層）

- 毎回の要求の前に分類を再検査する。`poc/src/probe.mjs` の `guard` は `classifyTarget` の結果で許可の種別を確認し、`fetchPage` は転送の各跳で `guard` を呼び直す。ただしアドレスの解決は最初の対象で一度だけ行い、同一ホストへの転送では固定したアドレスを使い回す。解決のし直しはしない。
- 転送は同一ホストの中だけを追う。`fetchPage` は転送先のホスト（ポートを含む）が最初のホストと異なれば要求せずに拒否し、追従回数には上限（`maxRedirects`）がある。
- 固定の条件は種別で決まる。`resolvePinnedAddress` は自社の対象では全アドレスが公開 IPv4 の場合だけ許可し、検証環境では全アドレスがループバックの場合だけ許可する。IP リテラルの入力は解決せずにそのまま固定する（検証環境の `127.0.0.1` の扱い）。
- 固定したアドレスへだけ接続する。`pinnedRequestOnce` は `hostname` に固定アドレスを入れ、名前は Host ヘッダーと TLS の `servername` と証明書の検証にだけ残す。名前の対象でない IP リテラルには SNI を付けない。`probeHttpRedirect` は転送先へ追わず `Location` だけを返し、`probeCert` は証明書の検証を外さない接続で確認する。

## 固定フィードとブリッジの取得（リダイレクト拒否、IP 固定なし）

- KEV の取得は宛先を固定する。`poc/src/kev.mjs` の `refreshKev` は URL が公式フィードの定数と正確に一致する場合だけを取得し、`fetchImpl` が渡されなければ例外にする。取得時のオプションは `redirect: 'error'` であり、明示的に渡された取得関数だけを使う。
- Carpathian の取得は宛先の基点を固定する。`poc/src/web-carpathian-feed.mts` の `fetchBounded` は定数の origin に名前を付けた URL だけを取得し、`redirect: 'error'` を指定してサイズの上限付きで読む。内容の検証は取得後の投影とスナップショットの検証に委ねる。
- Feodo の取得は宛先を定数 URL に固定し、転送を追わない。`poc/src/web-reputation-feodo.mts` の `download` は定数 `FEODO_FEED.url` だけを `redirect: 'manual'` で取得し、opaque redirect または 3xx 応答を拒否してサイズ上限付きで読む。既定の取得関数は `globalThis.fetch` のアダプタであり、名前解決の結果を接続に使う。
- EOL の取得は許可一覧の製品だけを対象にする。`poc/bin/fetch-eol.mts` の `eolSourceUrl` は許可一覧にない製品を拒否し、`refreshEol` は構築した URL を `redirect: 'error'` で取得する。取得関数の注入が必須であり、IP 固定はしない。
- Web-Check の取得はブリッジの検証の後に行われる。`poc/bin/portfolio.mjs` の `webCheckFetchJson` は `credentials: 'omit'` と `redirect: 'error'` を付け、非 2xx 応答では例外にする。例外はブリッジ側で未確認の所見になる（`docs/adr/ADR-002-web-check-default-off-bridge.md` が正本）。
- 検証環境の版の確認もリダイレクトを拒否する。`poc/bin/diagnose.mjs` の `assertLabEnvironment` は検証環境の対象から作った URL を取得する際に `redirect: 'error'` を指定し、取得できなければ版の不一致として拒否する。
- 留保として明記する。これらの取得箇所は IP を固定しない。宛先の制限は URL の定数または一致検査とリダイレクトの拒否であり、名前解決から接続までの固定方式とは異なる。固定方式と同じ保証をこれらの箇所へ広げて主張しない。

## Lab の入口の区別

- 診断の詳細モードの入口（`poc/src/modes.mjs`）は対象をループバックの正確な一つの待ち受けに固定する。`assertLabTarget` は `poc/src/policy.mts` の `assertModeAllowed` で完全一致を要求し、URL に使える文字種も制限する。`labToolArgs` はその対象を各ツールへ渡し、ZAP の計画は `zapIncludePattern` が同じ検査を通った対象から作られ、コールバックの待ち受けは `ZAP_LOOPBACK_CONFIG` でループバックに限る。
- 検証用ランナーの入口（`poc/tools/lab/run-lab.mjs`）はループバックへの固定ではない。`evaluateCommonGate` は呼び出し側が渡した許可一覧（完全一致と `*.suffix`）で判定し、各ランナー（`nuclei-runner.mjs` の `evaluateGate`、`zap-runner.mjs` の `assertHostAllowed` など）が自分のゲートで再検査する。したがって「Lab の能動ツールは対象文字列をループバックに固定する」とは言えず、入口ごとに境界が違う。
- 留保として明記する。ツールへ渡す対象の文字列を固定しても、ツールプロセス自身の内部の転送の追従やクロールの範囲をコードで止める保証は無い。`poc/src/exec.mjs` は子プロセスをプロセスグループ単位で止めることはできるが、通信先を固定する仕組みではなく、通信先の採取は標本にすぎない。

## egress とホストの境界

- Sakura の定義では egress の鎖が作られる。`poc/deploy/sakura/install-public-egress.sh` は Docker ネットワーク `securi-public` を作り、`SECURI-EGRESS` の鎖でリンクローカル帯域と本番ホストのアドレスへの転送を拒否し、ブリッジからの新規接続をその鎖と拒否規則へ通す。`poc/deploy/sakura/securi-egress.service` は本番ホストのアドレスへの拒否規則を追加する。本番ホストのアドレスは `/etc/securi/egress.env` から読み、本書に転記しない。
- 留保として明記する。`install-public-egress.sh` が配置ツリーから `/usr/local/sbin/securi-guest-egress` へ入れるゲスト側スクリプトの本体はこのツリーに無く、その中身は本書で主張しない。ユニットが適用済みかはホストの状態であり、ツリーからは断定できない（`docs/operations/INFRASTRUCTURE.md` の要ホスト確認事項を参照する）。
- Cloud Run 側の強制はコード外であり未確認である。`poc/deploy/cloud-run/` のツリーに egress を強制する設定は無く、`docs/operations/INFRASTRUCTURE.md` は Cloud Run を履歴としており現行の公開先ではないとする。本書は Cloud Run の egress について何も断定しない。

## 運用規則（コードの強制ではない）

- 新しい取得面を追加する場合は、IP 固定で止めるか、宛先の定数化とリダイレクト拒否で止めるかを選び、`SECURITY-POLICY.md` の公開診断の接続先の作法に寄せてテストする。名前解決の結果を接続に使う取得面を、固定方式があるかのように書かない。

## 照合の範囲

- 本書は `poc/src/web-passive.mts` の `parsePublicAuditTarget`、`validatePassiveTarget`、`resolvePublicAddress`、`requestRoot`、`redirectCheck`、`createPinnedPageReader`、`createPinnedScriptReader`、`runPassiveAudit`、`poc/src/probe.mts` の `guard`、`resolvePinnedAddress`、`pinnedRequestOnce`、`fetchPage`、`probeHttpRedirect`、`probeCert`、`poc/src/kev.mts` の `refreshKev`、`poc/src/web-carpathian-feed.mts` の `fetchBounded`、`poc/src/web-reputation-feodo.mts` の `download` と `defaultFetch`、`poc/bin/fetch-eol.mts` の `refreshEol` と `eolSourceUrl`、`poc/bin/portfolio.mts` の `webCheckFetchJson`、`poc/bin/diagnose.mts` の `assertLabEnvironment`、`poc/src/modes.mts` の `assertLabTarget`、`labToolArgs`、`zapIncludePattern`、`poc/tools/lab/run-lab.mts` の `evaluateCommonGate`、`poc/deploy/sakura/install-public-egress.sh`、`poc/deploy/sakura/securi-egress.service` の実在する分岐を照合したものである。照合範囲に含まれる取得面は、公開診断経路（固定 IP）、CLI 読み取り経路（固定 IP）、固定フィードとブリッジ（定数宛先＋転送拒否、IP 固定なし）、Lab の二つの入口、Sakura egress の定義であり、実 egress の範囲はこの列挙を正とする。
