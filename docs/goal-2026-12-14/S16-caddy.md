# S16 Caddy・HSTS・圧縮（調査のみ・設定未適用）

- 対象: 本番 Caddy（読み取り専用 `ssh` で実測）、本番 HTTPS 応答ヘッダー実測、ローカル正本 `poc/bin/portfolio.mjs` と `poc/src/web-audit-routes.mts`
- 結論: 本番 Caddyfile は `reverse_proxy` のみの3行設定であり、圧縮（`encode`）も HSTS も `Cache-Control` 上書きもない。`Cache-Control: private, no-store` は Caddy ではなくアプリ側が全応答に付けている。HTTPS の前提（証明書・自動リダイレクト・HTTP/2・HTTP/3）は揃っているため、HSTS と圧縮は「前提確認済み・未設定」であり、設定追加はオペレータ作業（承認制）として手順化できる。本フェーズでは何も適用していない。
- 本番稼働: Caddy 2.6.2、4サービス（egress / public / replay / caddy）すべて `active`、稼働イメージ `securi-portfolio:sakura-replay`（元リリース `public-20261214-uiux2`）を実測確認した（2026-12-14）。

## 1. 現状（実測とコード確認の区別）

### 1.1 本番 Caddyfile【実測】

読み取り専用 `ssh` で `/etc/caddy/Caddyfile`（60 byte、2026-12-13 更新）を読んだ。全文は次の通りである。

```
securi.aigent-works.com {
  reverse_proxy 127.0.0.1:18789
}
```

- 【実測】`encode` 指令なし、`header` 指令なし、`tls` 指令なし。`caddy adapt` の出力も `reverse_proxy` 1ルートのみであった。
- 【実測】Caddy 2.6.2。`caddy list-modules` に `http.encoders.gzip`、`http.encoders.zstd`、`http.handlers.encode`、`http.handlers.headers` が存在するため、`encode zstd gzip` と `header` による HSTS 付与はこのバイナリで可能である（モジュール存在の確認まで。実際に有効化した実績はない）。
- 【実測】`journalctl -u caddy` に自動 HTTPS（証明書管理・HTTP→HTTPS リダイレクト有効化・HTTP/3 リスナー有効化）の起動記録がある。
- 【実測】systemd drop-in（`/etc/systemd/system/caddy.service.d/`）は依存関係と再起動方針のみで、リソース上限はない（`MemoryMax=infinity`、`CPUQuotaPerSecUSec=infinity`）。`poc/deploy/sakura/caddy-securi-limits.conf` は DRAFT（未適用）のままである（【コード確認】同ファイル冒頭）。
- 【コード確認】リポジトリに Caddyfile は存在しない。`docs/operations/INFRASTRUCTURE.md` は Caddy を「本リポジトリ外で管理」とし、ポートとサービス名だけを正本として持つ。`poc/deploy/sakura/caddy-securi-limits.conf` は systemd 制限制限のドラフトであり、Caddyfile ではない。
- 【実測】ホストの `public-candidate/` にある `Caddyfile` コピーは別ドメイン・別ポート（18788）を指す旧世代であり、稼働中の `/etc/caddy/Caddyfile` とは異なる。混同しないこと。

### 1.2 応答ヘッダーの出所【実測＋コード確認】

本番 HTTPS 応答（`/`、`Accept-Encoding: gzip, br, zstd` 付き含む）で確認したヘッダーは次の通りである。

| ヘッダー | 実測値 | 出所 |
|---|---|---|
| `Server` / `Alt-Svc` | `Caddy` / `h3=":443"` | Caddy（組み込み） |
| `Cache-Control` | `private, no-store`（全URL共通） | アプリ（下記） |
| `Content-Security-Policy` | ダッシュボードCSP（`/`）または既定CSP（静的資産） | アプリ |
| `Referrer-Policy` | `same-origin`（`/`）/ `no-referrer`（静的資産） | アプリ |
| `X-Content-Type-Options` / `X-Robots-Tag` | `nosniff` / `noindex, nofollow` | アプリ |
| `Set-Cookie` | 所有者クッキー（`Secure`・`HttpOnly`・`SameSite=Lax`） | アプリ（値は転記しない） |
| `Strict-Transport-Security` | **なし** | どちらにもなし |
| `Content-Encoding` | **なし**（gzip・br・zstd を受け付けても返らない） | 圧縮なし |

- 【コード確認】`Cache-Control` は `poc/bin/portfolio.mjs:19-25` の `SECURITY_HEADERS` が定義し、同 `:242` でルーティング前に**全応答へ一律に**設定する。値の変更はこの1箇所が起点になる（生成物 `.mjs` が実行正本である点に注意）。
- 【コード確認】`poc/src/web-audit-routes.mts:382-385` の `html()` は `Content-Type`・CSP・`Referrer-Policy` のみを返し、`Cache-Control` は持たない。`/assets/audit-progress.js`（同 `:716`）、ステータスJSON（同 `:754`）、PDF（同 `:763`）も個別の `Cache-Control` を持たない。つまり現行ポリシーは「アプリ全体で `no-store`」であり、パス別の切り分けは存在しない。
- 【実測】ループバック（`127.0.0.1:18789`）へ直接 `curl` しても同じ `Cache-Control: private, no-store` が返るため、出所がアプリであることを裏付けた（Caddy 経由での付与ではない）。
- 【実測】HTTP アクセスは `308 Permanent Redirect` で同一パスを HTTPS へ誘導する（Caddy の自動リダイレクト）。証明書は Let's Encrypt 発行（有効期間 2026-12-13 〜 2027-03-13、SAN は運用ドメイン1件）を確認した。証明書の発行者・日付以外の細部は転記しない。

### 1.3 HSTS【実測＋コード確認】

- 【実測】HTTPS 応答にもリダイレクト応答にも `Strict-Transport-Security` は無い。
- 【実測】HTTPS 前提は揃っている: 証明書の自動管理、HTTP→HTTPS の常時リダイレクト、HTTP/2 と HTTP/3（`Alt-Svc: h3`）の応答。`activate-https.sh`（ホスト側）で 80/443 を開き Caddy を有効化した経緯も確認した。
- 【コード確認】自サイト診断の採点では、HSTS が無い場合 `evaluate.mts` の `evaluateHsts` が C 評価（「Strict-Transport-Security なし」）とする。すなわち自サイトをそのまま診断すると HSTS 項目で減点される状態である。採点の上限条件は `max-age` が半年以上で A、1年以上＋`includeSubDomains` で S である（同ファイルの実装値）。
- 【コード確認】アプリはループバック HTTP（18789）とプレビュー（18790）でも動くため、HSTS をアプリ側で無条件に付けると平文側の応答にも付いてしまう。付ける場所は HTTPS を終端する Caddy 側が適切である。

### 1.4 圧縮【実測＋コード確認】

- 【実測】`Accept-Encoding: gzip, br, zstd` を送っても `Content-Encoding` は返らず、転送量は無圧縮と同一である。Caddyfile に `encode` が無いことと一致する。
- 【コード確認】アプリ側（`portfolio.mjs`、`web-audit-routes.mts`）に圧縮処理は無い。PDF は生成時に deflate 済みのため圧縮対象外が正しいが、HTML と JavaScript は無圧縮で送っている。
- 【実測】同一 HTML をローカルで圧縮した換算値（転送実測ではない）: 無圧縮 34,909 B → gzip 約 9,552 B、zstd（圧縮率19）約 9,106 B、zstd（既定率3）約 10,644 B。zstd の既定率は gzip の既定率より大きく、zstd を使う場合は率の指定が要る（S16-1 で扱う）。

### 1.5 キャッシュ【実測＋コード確認】

- 【実測】`/`、`/assets/audit-progress.js`、`/report.html`、`/report.pdf`、`/healthz` のすべてで `Cache-Control: private, no-store` が返る。再訪問でも毎回フル転送になる。
- 【コード確認】`/` の本文は所有者ごとの最近ジョブ一覧を含む（`web-audit-routes.mts:712` の `recentJobsFor(owner)`）。全応答に所有者クッキーの発行が伴う。したがって `no-store` は結果・進捗・PDF・同意を含む画面には必須であり、緩和できるのは「誰が見ても同一内容」の静的部のみである。
- 【コード確認】唯一「誰が見ても同一」の確実な候補は `/assets/audit-progress.js`（固定スクリプト文字列、2,431 B）である。`/healthz` は2 byte のためキャッシュ対象にする意味がほぼ無い。`/` は個人化されているため、分割しない限り緩和できない。

## 2. パフォーマンス実測値（設定提案とは分離）

2026-12-14、検証者環境からの `curl` 実測（Tokyo 近辺の単一地点、診断送信なし、受動取得のみ）である。ブラウザ計測（FCP 等）は `docs/ui-review-2026-12-14/19-performance.md` の記録を参照し、ここでは転送と応答時間の再実測だけを置く。

| URL | TTFB（3回範囲） | total（3回範囲） | 転送サイズ |
|---|---|---|---|
| `/` | 87〜100 ms | 115〜131 ms | 34,909 B（3回とも同一） |
| `/assets/audit-progress.js` | 112 ms | 112 ms | 2,431 B |
| `/report.html` | 80 ms | 109 ms | 34,156 B |
| `/favicon.ico` | 85 ms（404） | 86 ms | 11 B（404） |

- 【実測】`/report.pdf` は HEAD のみ取得し、`Content-Length` は 1,425,977 B だった。本体は取得していない。旧レビュー（19-performance）の 296,515 B はホスト上の `demo.pdf` のサイズと一致し、現行配信値とは異なるため、旧値は履歴として扱う。
- 【実測】旧レビューの `/report.html` 3,518 B は現行の 34,156 B と異なる。UI 変更で見本ページの内容が変わったためとみられるが、差分の理由までは本担当では特定していない（コード確認の範囲外として未解決に残す）。
- 解釈: TTFB と合計時間が短いのは「1リクエスト・無圧縮でも36 KB級」という現行構成の軽さによる。圧縮の効果は転送量（回線が細い端末）に出るもので、TTFB 自体は圧縮では改善しない。設定変更の前後比較では、転送サイズと `Content-Encoding` の有無を主指標とし、TTFB は回線条件の記録として添える。

## 3. Goal 目標との差分

- 「Git リポジトリを唯一の正本」という決定事項に対し、Caddyfile がリポジトリ外（`/etc/caddy/Caddyfile` のみ）にある。ホスト上のコピーも稼働版と食い違う旧世代であり、正本が一意に定まらない。
- 一般公開仕様（ログイン不要・3択診断）は現行のまま維持でき、圧縮と HSTS は公開仕様を変更しない。HSTS は HTTPS 強制を強める方向であり、公開導線（URL入力と同意チェック）には影響しない。
- 自サイトを自診断基準で測ると HSTS 項目が C になる。公開サイト自身のヘッダーが診断対象として減点される状態は、販売資料の信頼性とも相容れないため差分として残す。
- 設計 zip（`/tmp/securi-design/`）に Caddy・HSTS・圧縮の設定値の記載は無かった（「キャッシュ条件」等の語のみ）。本担当の提案値が正本であり、設計 zip との矛盾は生じない。

## 4. 具体的実装タスク

コード編集と本番適用は本フェーズでは行わない。以下は次フェーズのタスクであり、適用はすべて承認制のオペレータ作業である。

| # | 対象ファイル | 変更内容 | テスト | 工数 | 優先度 |
|---|---|---|---|---|---|
| S16-1 | 本番 `/etc/caddy/Caddyfile`（リポジトリ正本を新設し複製） | `encode` を追加する。対象は `text/html` と `text/javascript`（および `application/json` ステータス）に限る。書式例: `encode zstd gzip` に `match` で型を指定する。zstd は既定率では gzip より大きかった実測（1.4）を踏まえ、率を指定するか gzip 優先とするかを検証で決める。PDF は対象外（圧縮済み）のまま | 適用前後に `curl -H "Accept-Encoding: gzip"` / `zstd` で `Content-Encoding` と転送量を比較する。`/`・`/assets/audit-progress.js`・PDF の3系統で確認し、PDF に `Content-Encoding` が付かないこと、JSON ステータスが壊れないことを確認する | 0.5人日 | 高 |
| S16-2 | 同上 | HSTS を Caddy 側でのみ付ける。提案値: `Strict-Transport-Security: max-age=31536000; includeSubDomains`（自診断で S になる組合せ。`evaluate.mts` の実装値と合わせた）。`preload` は付けない（プリロード登録は不可逆に近く、サブドメイン全件の HTTPS 確認が先行条件のため別途判断） | `curl -sI` で HTTPS 応答に値が1つだけ返ること、HTTP リダイレクト応答には付かないこと（リダイレクト自体は HTTPS へ飛ぶため付いても害はないが、付与範囲を記録する）、自サイト診断で HSTS 項目が S になることを確認する。付加前にサブドメインの HTTPS 対応を棚卸しする | 0.5人日（棚卸し込み） | 高 |
| S16-3 | `poc/deploy/sakura/Caddyfile`（新設、リポジトリ正本） | 稼働版 Caddyfile をリポジトリへ正本化する。サイトアドレスは運用ドメインをそのまま書く（既存のインフラ正本にも記載済みであり新規の秘密ではない）。逆転送先はループバック固定。S16-1・S16-2 の変更はこの正本へ先に入れ、本番へは複製適用とする | `caddy fmt` と `caddy validate` を作業機（またはホストの読み取り確認）で通す。ホストの旧コピー（`public-candidate/Caddyfile`）は正本ではないことを冒頭コメントに明記する | 0.25人日 | 高 |
| S16-4 | `poc/bin/portfolio.mjs`（実行正本。対応する `.mts` があればそちら起点。`SECURITY_HEADERS` の定義元を確認してから編集する） | キャッシュの切り分けは**アプリ側**で行う（Caddy 側の上書きはアプリが全応答に付ける値と競合し、経路ごとの意図が追いにくくなるため採らない）。変更範囲は `/assets/audit-progress.js` のみに限り、例: `Cache-Control: private, max-age=3600`（固定スクリプトのため個人情報なし）。`/`・結果・進捗・PDF・同意では `private, no-store` を維持する。`/` の緩和は個人化の分割が前提のため本タスクでは行わない | 既存テスト一式（`cd poc && npm run build:ts && npm run typecheck && npm run check:drift && npm test`）。加えて対象パスと対象外パス（`/`、結果、PDF）のヘッダー差分を `curl` で確認する。テストが `SECURITY_HEADERS` の一律値を前提にしている場合は期待値の更新範囲をレビューで明示する | 0.5人日 | 中 |

合計 約1.75人日（S16-1〜4）。S16-3（正本化）を先に置き、S16-1・S16-2 は正本経由で適用する。S16-4 はアプリ変更を伴うため単独で承認を取り、イメージ再構築（`securi-portfolio:sakura-replay` 系）を伴う点に注意する。

## 5. 変更内容（提案設定の骨子）

以下は提案であり、本フェーズでは適用していない。ドメイン名は既存の公開情報のため記載する。転送先はループバックである。

```
securi.aigent-works.com {
	encode zstd gzip

	header {
		Strict-Transport-Security "max-age=31536000; includeSubDomains"
	}

	reverse_proxy 127.0.0.1:18789
}
```

- `encode` の型制限は本番適用時に Caddyfile のマッチャーで明示し、PDF（`application/pdf`）と小さな応答（`/healthz`。2 byte）は対象外にする。Caddy の `encode` は既に圧縮済みの型を自動で避けるが、明示する方が意図が残る。
- HSTS は Caddy の HTTPS 応答にのみ付く。アプリのループバック応答（開発・プレビュー）には付かないため、平文検証環境への影響はない。
- `Cache-Control` の既定（`private, no-store`）はアプリ側に残置する。Caddy で上書きしない（S16-4 の方針）。

## 6. オペレータ適用手順（承認後に実施。本フェーズでは実行しない）

1. 承認: `docs/operations/APPROVAL-REGISTRY.md` への記録と承認者が前提である。沈黙は承認ではない（`AGENTS.md`）。
2. バックアップ: 適用前に `/etc/caddy/Caddyfile` を日時付きで複製し、権限（0644、root 所有）を記録する。`caddy adapt` の現行出力も保存する。
3. 正本の反映: リポジトリの `poc/deploy/sakura/Caddyfile`（S16-3）をホストへ配置し、`sha256sum` で正本と一致を確認する。
4. 事前検証: `caddy fmt --diff`、`caddy validate --config /etc/caddy/Caddyfile`、`caddy adapt` の出力確認を通す。失敗したら適用せず終了する。
5. 反映: 設定ファイルを差し替え、`systemctl reload caddy`（または `caddy reload`）で無停止反映する。再起動が必要な変更ではないため、サービス停止を伴う手順にしない。
6. 反映後確認: §8 の検証をすべて通す。1つでも失敗したら手順7へ進む。
7. ロールバック: バックアップを復元し、`caddy validate` の後に reload する。復元後も §8 の疎通確認（HTTPS 応答と `/healthz`）を行う。
8. 記録: 適用日時、変更した指令、検証結果を運用記録に残す。イメージ再構築は不要（Caddyfile のみの変更）であることを明記する。S16-4（アプリ側キャッシュ）は別承認・別反映とする。

## 7. ブロッカー

- **承認**: 本番 Caddyfile の変更、アプリのイメージ再構築はいずれも本番反映にあたるため、承認とオペレータ作業が前提になる。本フェーズでは実施しない。
- **`includeSubDomains` の前提**: 運用ドメイン配下のサブドメインがすべて HTTPS 対応であることの棚卸しが先行条件である。HTTP のみのサブドメインがある場合、その名前へのアクセスがブラウザにより強制 HTTPS 化され接続できなくなる。棚卸しの結果次第では `includeSubDomains` を外し A 評価相当（`max-age=31536000` のみ）で開始する。
- **ホスト資源**: VPS は2 GB級であり `MemoryMax` 等の Caddy 制限は未適用（DRAFT のみ）。圧縮は応答ごとの CPU 変換を伴うが、現行応答は数十 KB 級のため負荷は小さいと見込まれる。適用時に `systemctl show caddy.service` の `MemoryCurrent` と応答時間を併せて記録し、悪化時は対象型を HTML のみに絞る。
- **アプリの正本確認（S16-4 の前提）**: `SECURITY_HEADERS` は実行正本 `poc/bin/portfolio.mjs` にある。対応する TypeScript 正本の有無を編集前に確認し、生成物のみを編集しないこと（`AGENTS.md` の凍結規則）。
- **`/report.html` 配信内容の履歴差分**: 旧レビューのサイズと現行が異なる理由は未特定である。圧縮対象の判断（HTML は対象）には影響しないためブロッカーにはしないが、未解決として残す。

## 8. 検証方法

設定変更の前後で次を確認する。数値は本書 §2 の実測と同条件（単一地点・受動取得）で取り直し、設定の有無と性能値を混ぜない。

1. 圧縮: `curl -sI -H "Accept-Encoding: gzip"`、`-H "Accept-Encoding: zstd"`、`Accept-Encoding` なし、の3条件で `Content-Encoding` の有無と転送サイズを比較する。ブラウザの Navigation Timing（転送量・FCP・TTFB）を3ビューポートで再計測する（旧レビュー 19-performance の方法に合わせる）。
2. HSTS: `curl -sI https://securi.aigent-works.com/` で `Strict-Transport-Security` が1件だけ返ること、`http://` のリダイレクトが `308` のままで HTTPS へ着地すること、ブラウザで証明書エラーが出ないことを確認する。自サイト診断（簡易モード）を1回行い、HSTS 項目の評価が提案値どおり変わることを確認する（診断実行自体の可否は運用判断に従う）。
3. キャッシュ（S16-4 を実施した場合のみ）: `/assets/audit-progress.js` の `Cache-Control` が提案値になり、`/`・結果・PDF が `private, no-store` のままであることをパスごとに確認する。同意フローとクッキー発行が従来どおりであることをプレビュー環境で先に確認する。
4. 回帰: 疎通（`GET /healthz` が `ok`）、公開ランディング表示、進捗自動更新（スクリプト取得とステータス取得）が従来どおりであること。アプリ変更を伴う場合は既存テスト一式（`npm run build:ts`、`typecheck`、`check:drift`、`npm test` の順）を通す。
5. 不変条件の確認: 診断対象への接続仕様（DNS・固定IP・80/443・リダイレクト不追従）は Caddy の圧縮とは無関係であり、変更の対象外であることを対象ファイルの差分で確認する。

## 9. 未解決・要判断

- `includeSubDomains` を付けるかはサブドメイン棚卸しの結果待ちである（S16-2）。`preload` は当面付けない方針とし、登録の可否は別途判断する。
- zstd の率（Caddy `encode` の水準指定の要否）は、適用時の実測で決める。zstd 非対応クライアントには gzip へ落ちることを確認する。
- `/` のキャッシュ緩和は個人化（最近ジョブ一覧）の分割が前提であり、本担当の範囲では実施可否を決めない。緩和する場合は「個人化部を分離したうえで静的部のみ `max-age`」を別タスクとして切り分ける。
- `favicon.ico` の 404 は本担当の対象外である（19-performance の F6 を参照）。圧縮の対象にもしない。
- スクリーンショットは不要（応答ヘッダーと設定ファイルが対象のため画面証跡に意味がない）。

