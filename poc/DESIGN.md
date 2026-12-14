# 診断ツール設計（securi/poc）

> **【履歴文書】** 本書は tier-4 の時点記録である。等級・カバー率などの現行方針は [DIAGNOSTIC-RULES](../docs/specifications/DIAGNOSTIC-RULES.md)（公開設定評価 v3）と `poc/src/web-score.mts` の `WEB_SCORE_METHOD` を正とする。本文は当時の判断として保存する。現行と矛盾する現在形の主張は履歴として読み、訂正は上記正本で行う。承認の正本台帳は [APPROVAL-REGISTRY](../docs/operations/APPROVAL-REGISTRY.md)。インフラ値（イメージ・ポート・ダイジェスト等）の正本は [INFRASTRUCTURE](../docs/operations/INFRASTRUCTURE.md)。

## 現行デプロイ（さくらVPS）

現行はさくらVPS（https://securi.aigent-works.com/）です。旧 Cloud Run（履歴）は `portfolio-r3-b0a50f` に100%配信でした。切り戻し先は `portfolio-recursive-3b0040`。以下は旧 Cloud Run の仕様（履歴）です：Basic 認証、東京、1 vCPU・512 MiB、リクエストベース課金、最小0・最大1、HTTP 同時受付8、診断同時1。許可対象は [自社ドメイン] のみ。夜間の停止・再開は従来の Scheduler を維持。

## Web 簡易診断の実行境界

- 新しい共通イメージは、Web と CLI のモジュール依存から生成した、マニフェスト付きのステージングを取り込む。アプリの個別ファイルを Dockerfile に列挙する方式を新規ビルドで使わない。隔離したローカル処理は固定エンジン項目の直列プロファイルで検証する。

- Web とローカル CLI は `loadPortfolioAuditSettings` と `createWebAudit` を共有する。公開応答、DNS とメール、資産、必要時の追加 TLS、照合を順に行い、Web の進捗 API と CLI は同じ段階名を使う。
- ベンダーの確認済み製品範囲は、`PORTFOLIO_AUDIT_PRODUCT_ADVISORIES` と `PORTFOLIO_AUDIT_PRODUCT_ADVISORIES_SHA256` で局所的に構成する。公開宣言の正確な版・提供元・製品が一致する候補だけを照合し、JS とは別表示で KEV に候補 ID を渡す。
- 保存済み詳細 TLS と Chromium は、再生時に診断先へ接続しないオフライン経路で扱う。原本の対象・時刻・鮮度・ハッシュを照合し、別々の段階で実行して、結果を実測の採点と区別する。

- 自社向け詳細観測は、登録済みホストから得た同一の公開 IPv4 に対し、TLS 1.2 または1.3 のうち通常接続で選ばれなかった方で、証明書検証付き接続を1回だけ行う。結果は接続を確認したバージョンと選ばれた暗号に限る。暗号の全列挙や旧バージョンの探索は実行しない。
- DKIM は運用記録と公開 DNS で確認したセレクタだけを登録する。受信メールの署名結果は別に扱う。Carpathian は配布ファイルのダイジェスト・出典・生成時刻を確認した投影だけをオフラインで照合する。
- Playwright は Linux の専用ローカルコンテナで `--network none` を必須とし、保存済み入力だけを600 ms再生する。観測データは参考として表示でき、診断対象への接続、総合評価、カバー率から分離する。

- カバー率改善候補では、`PORTFOLIO_AUDIT_OWN_SCRIPTS=1` の場合のみ事前登録した `[自社ドメイン]` の公開ルートに明記された同一オリジンの静的 JS を最大4件取得する。HTTPS 接続に使った公開 IPv4 に固定し、1ファイル128 KiB、取得全体3秒、転送なし。取得本文は Retire.js の規則照合に使う。外部資産、任意ドメイン、DNS 所有確認で追加されたドメインは対象外。
- `feeds` ターゲットは原本・ライセンスを確認した KEV・EOL 投影を使う。カバー率は表示対象の判定済み項目を全表示項目で割る。採点項目数は独立表示する。【旧定義。現行のカバー率定義はコードが正（[DIAGNOSTIC-RULES](../docs/specifications/DIAGNOSTIC-RULES.md)参照）】
- TLS の信頼チェーンは接続時に実行環境が信頼した経路を示す。個別の期限は実際の接続から得られた証明書だけを対象にする。OCSP ステープルの受信有無は通常接続で観測し、署名と鮮度を検証していない応答は失効判定に使わない。
- オプションの DNSSEC イメージは固定ループバックで非 root の Unbound を動かす。アプリ側は登録済み自社ホストの A 応答だけを照合し、署名検証済み、署名保護なし、検証失敗、取得不能を区別する。信頼アンカーを構成しても、上流が必要な署名を返さなければ取得不能になる。

LP では公開設定の観測価値と限界、合成レポート、利用条件を示す。検証用タグのフォームは、明示設定した HTTPS Origin とそのリクエスト先ホストがともに一致する場合に受け付ける。正規URL用の固定 Origin 検証も継続する。

固定 Origin 検証後に受け付け、結果をリクエストした利用者にだけ表示する。一般利用者向けのログイン要否は [APPROVAL-REGISTRY](../docs/operations/APPROVAL-REGISTRY.md) の方針に従う。DNS は公開 IPv4 のみ許容し、検証済み IP に接続先を固定する。HTTPS 証明書は登録ホスト名で検証し、リダイレクトを追跡しない。DNS 2.5秒・HTTPS 5秒、同時1件、受付間隔10秒。結果はインスタンス内の最大20件、保存30分。縮退、再配置、夜間停止で消える。

登録画面と結果画面を分離し、結果画面が開始 POST を送る。処理中はそのリクエストを保持し、画面内で状態を取得する。有料DB、ブラウザー実行、詳細診断ツールの追加を必要としない。

閲覧先は Cloud Run。【履歴】現行の公開先はさくらVPS（本書冒頭を参照）。ポートフォリオの合成レポートと診断結果を配信する（認証の要否は [APPROVAL-REGISTRY](../docs/operations/APPROVAL-REGISTRY.md) の方針に従う）。以下の M1 配信構成は従来案。[Cloud Run 構成](deploy/cloud-run/README.md)

## 限定閲覧の設計

- 閲覧プロセスはループバックで待ち受け、固定された HTML・PDF のみを返す。Access の署名、発行者、対象アプリ、期限を検証する。署名鍵の公開 JWKS は運用者がローカルに配置する。認証とルーティングの異常時は拒否する。
- 閲覧サーバーに診断実行、任意 URL の取得、ファイル一覧を持たせない。閲覧データを生結果・診断ログから分離する。応答にキャッシュ抑止とインデックス抑止ヘッダーを付ける。
- 閲覧と診断の実行領域を分離する。Apple Silicon 向け診断コンテナの隔離、CPU・メモリ・並列数制限は実機検証項目。閲覧資料はローカルファイルで足りるため SQLite は導入しない。
- ライセンス確認では利用、成果物への転載、再配布を用途ごとに照合する。Nikto 由来データと用途別条件が未確認の素材は限定閲覧から除外する。商用利用条件は将来の判断資料として扱う。
- Cloudflare Zero Trust Free のシート上限内で運用し、既存のドメインと名前付き Tunnel を使用する。既存アカウントのプラン、シート残数とホスト名の割り当ては公開前に照合する。 [Cloudflare プラン](https://www.cloudflare.com/plans/) · [Access トークン](https://developers.cloudflare.com/cloudflare-one/access-controls/applications/http-apps/authorization-cookie/application-token/)

状態：設計と実装（2026-12-12）。承認の範囲は [APPROVAL-REGISTRY](../docs/operations/APPROVAL-REGISTRY.md) を参照する（RESUME.md は tier-6 の履歴であり、承認の参照先ではない）。
securi/ 配下のため、親リポジトリには追跡されない。

## 1. 目的と範囲

- 無料・ローカル実行で、次の 4 種を同じ形式の結果にする。【現行】CLIのモードは simple/tls/detail/internal の4種（`bin/diagnose.mjs`）。
  - 簡易診断：自社サイトの設定診断（営業・初期調査向け）。
  - TLS詳細：自社サイトのTLS設定の詳細診断（testssl.sh、1回）。
  - 詳細診断：検証環境（ローカルの OWASP Juice Shop）での能動的診断。
  - 内部診断：このリポジトリの依存関係（脆弱性のみ）。
- 対象は 1 回の実行で 1 つ。一括・リスト入力は実装しない。
- 営業資料としての有用性、見込み先への送信は人が判断する。送信は別途承認。

## 2. 実行範囲（コードで強制する）

| 対象 | 位置づけ | 許可される処理 |
|---|---|---|
| http://127.0.0.1:3000/（Juice Shop、版 20.5.0 を応答で確認） | 検証環境 | 能動的ツール（Nuclei、Wapiti、ZAP。Nikto はオプトイン）。待ち受けが 127.0.0.1 と [::1] だけであることを lsof で確認してから実行する。通信は egress.json で記録する |
| [自社ドメイン]（www を含む） | 自社の本番 | 読み取り系のみ。トップページ 1 回、同一オリジンの JS（上限つき）、TLS 証明書 1 回、DNS の公開レコード、testssl 1 回 |
| その他のドメイン | 第三者 | 実装しない（コードで拒否）。別途承認が必要 |

- 自社の本番への能動的診断（ZAP、Wapiti、Nikto、Nuclei の攻撃系）は未実施。別途承認が必要。
- 管理画面・非公開ファイルの探索は、既定の構成には含めない（Wapiti の backup・buster・file・nikto、Nuclei の exposure・panel は無効）。

## 3. 導入 OSS と判断（確認日 2026-12-12）

| ツール | 版 | ライセンス（確認元） | ARM64 | 有料機能 | 役割 | 判断 |
|---|---|---|---|---|---|---|
| Retire.js | 6.1.2 | Apache-2.0（LICENSE.md） | Node（ネイティブなし） | なし | 同一オリジン JS のライブラリ検出 | 採用 |
| HTTP Observatory | Dockerfile.local の固定版（0.9.3） | MPL-2.0（LICENSE） | Python（venv） | なし | HTTP ヘッダの診断。既存結果の参照、検証環境での実行 | 採用（Docker は使わない） |
| Web-Check | リポジトリの版 | MIT（LICENSE） | Node | なし | 公開情報の取得 | 不採用（今回）。api/ の多くが対象のドメインや IP を第三者の API に送る（subdomains、tls-labs、location、threats、whois、archives、breaches、quality、shodan、social-presence など）。重複も大きい 【現行 2026-12-14】不採用の判断は置換済み。既定OFFでbridge接続済み（ADR-002。`PORTFOLIO_WEB_CHECK=1` のみ有効、sidecar未同梱）。amd64本番での有効化は未達（QEMU amd64ビルドでのSIGILLが確認されており、ネイティブ検証が必要） |
| OWASP ZAP | 2.17.1 | Apache-2.0（GitHub API） | aarch64 の dmg（cask） | なし（無料） | Web アプリ診断（XSS、SQLi など） | 採用（検証環境のみ） |
| Nuclei | 3.11.1 | MIT（GitHub API、brew） | arm64 の bottle | なし（クラウド機能は使わない） | 既知の脆弱性・設定不備 | 採用（`-ni`、`-duc`、除外タグあり） |
| nuclei-templates | 取得時の版 | MIT（GitHub API） | — | — | テンプレート（取得は inbound） | データ |
| Wapiti | 3.2.3 | GPL-2.0（GitHub API） | Python（純粋） | なし | Web アプリ診断 | 採用（モジュールを限定） |
| Nikto | 2.6.1（git clone） | コードは GPL-3.0（COPYING）。データベースは GPL の対象外（Nikto の公式パッケージの一部としてのみ配布可、Nikto 専用）。商用利用の方針は未確認（cirt.net、人が確認） | Perl | なし | Web サーバー診断 | オプトイン（`--tools nikto`）。既定では不使用。49b（2349b は管理画面らしい URI を検出するため不採用）、`-nocheck`（更新確認で外部へ通信しない）、`-maxtime 300s` |
| testssl.sh | 3.3dev（git clone） | GPL-2.0（GitHub API、brew の GPL-2.0-only） | bash 5 + openssl@3 | なし | TLS の詳細診断 | 採用（自社の本番 1 回） |
| Trivy | 0.77.0 | Apache-2.0（brew） | arm64 の bottle | なし | 依存関係の脆弱性（内部診断） | 採用（`--scanners vuln` のみ。secret は無効） |
| trivy-db | 取得時の版 | Apache-2.0（GitHub API） | — | — | 脆弱性 DB（取得は inbound） | データ |
| OSV-Scanner | — | Apache-2.0（GitHub API） | — | — | 依存関係 | 不採用。Trivy と重複。online モードは依存情報を外部 API に送る 【現行も不採用】OSV-Scanner本体は診断経路に接続していない。検証環境向けに外部送信しないオフライン照合モジュール `poc/tools/lab/osv-offline-matcher.mjs`（`README-osv.md`）があるが、本番同梱・実行は対象外。新規採用には別途承認を要し、記録先は [APPROVAL-REGISTRY](../docs/operations/APPROVAL-REGISTRY.md) |
| OWASP Juice Shop | 20.5.0（git clone） | MIT（GitHub API） | Node 22–26（この環境の Node 26 で可） | — | 検証対象（127.0.0.1 のみ） | 採用 |

- 有料機能は使わない。Docker も使わない。【現行】Docker不使用は検証環境ツールの旧方針であり、現行の共通エンジン・さくら本番コンテナ（Docker）には適用しない（[OVERVIEW](../docs/architecture/OVERVIEW.md)、[INFRASTRUCTURE](../docs/operations/INFRASTRUCTURE.md)）。
- 外部データの取得（inbound）：Nuclei テンプレート、Trivy DB、Retire.js のリポジトリ、CISA KEV の公開 JSON。対象の情報は送らない。取得時間は別に記録する。
- CISA KEV（catalogVersion 2026.12.11）は `poc/data/kev/SOURCE.json` で CC0 1.0 と記載される（SHA-256 照合済み）が、ライセンスファイルはリポジトリにまだなく配布 packaging のブロッカー。報告書では内部用にだけ表示する。配布前の条件確認は未了。【現行 2026-12-14】ライセンスファイルは収録済みである（`poc/data/kev/LICENSE-CISA-KEV.txt`。出典と条件は `poc/data/kev/SOURCE.json` に記録）。「まだなく」は解消した。

## 4. 出力と共通形式

- findings.json：正規化された指摘。項目は、id、source（ツール名と版）、mode、category、title、severity（info・low・medium・high・critical）、target、evidence（短い抜粋。秘密情報は含めない）、confidence、cve、cvss（内部のみ）、kev（内部のみ）、dedupe_key、sources（統合元）、remediation。
- confidence：
  - 確認済み：ヘッダの値、証明書の期限、TLS の設定値、版の文字列など、決定的に読めたもの。
  - 推定：スキャナの警告や DB の照合。信頼度が高くても、手動の検証が必要。
  - 未確認：確認していない項目（例：DKIM のセレクタ未指定、DNSSEC、ブラックリスト）。
- 統合の鍵：Web は（分類、パス）、依存は（部品、版、CVE）、TLS は（項目 ID）。統合元を残す。
- 報告書：内部用（HTML と PDF）。簡易診断だけは、S〜D の総合等級と項目別レーダーを内部用に示す（REPORT_DESIGN.md §5）。
- 見込み先向けの文章：簡易診断から作り、等級・点数・CVSS・KEV を含めない。禁止語を含めない。

## 5. 受け入れ条件と検証方法

| 番号 | 条件 | 検証方法 |
|---|---|---|
| AC1 | 検証環境の能動的診断で、127.0.0.1 以外へ通信しない | ツールの動作中に lsof で採取し、egress.json を残す（検証環境の対象） |
| AC2 | 許可外の対象、本番への能動的モードを拒否する | テスト（policy.test.mjs） |
| AC3 | 通信量と時間に上限がある | ツールの設定値（Wapiti の時間とリンク数、ZAP の時間、Nuclei の rate-limit、Nikto の maxtime）を報告書に記載 |
| AC4 | 見込み先向けの出力に、禁止語・点数・等級・CVSS がない | 生成時チェック（テスト、出力への grep） |
| AC5 | 各ツールの出力を共通形式に変換する | fixture を使うテスト（normalize.test.mjs） |
| AC6 | 処理時間、版、件数を実測して記録する | `/usr/bin/time -l` と timings.json |
| AC7 | 報告書を HTML と PDF で出す | ポートフォリオの PDF は `src/web-report.mjs` の手組み PDF（埋め込みフォントなし、事前定義の HeiseiKakuGo CID フォント）で作成し、ページ数を確認する。当初の Chrome headless による作成（Skia）は旧 CLI `bin/diagnose.mjs` 専用の経路として残る。【現行】「埋め込みフォントなし」は旧記述であり、現行の手組みPDFは Noto Sans JP サブセットを埋め込む（`poc/src/web-report.mts`。サブセットが読めない環境でのみ HeiseiKakuGo へフォールバック） |
| AC8 | 導入 OSS とライセンスを記載する | 本書の 3 章と報告書の OSS 表 |

## 6. 残存課題（設計時点）

- 自社の本番への能動的診断は未実施（別途承認）。
- CISA KEV の条件確認は配布 packaging 向けに未了（`poc/data/kev/SOURCE.json` は CC0 1.0 と記載するが、ライセンスファイル未収録）。【現行】ライセンスファイルは収録済み（本書3章の【現行】注記を参照）。
- Nikto の商用利用条件は、COPYING の独自条文を人が確認する。
- Juice Shop の結果は検証環境での挙動であり、本番の評価ではない。
- 誤検知の精査は手動の検証が必要。本ツールの範囲外。
- 残存課題（2026-12-12、コードレビュー後）は §7.4 を参照。

## 7. 完成・品質検証（2026-12-12）と、コードレビュー後の判断

### 7.1 検証の方法

- 既存テストは `node --test test/*.test.mjs` で実行する。r2 の結果は [統合・検証記録](research/R2-INTEGRATION.md) に記載する。
- 実機の確認（直列、ロックの下）：簡易（自社、読み取り）、TLS（自社、1 回）、内部（Trivy）、詳細（Juice Shop、Nuclei・Wapiti・ZAP・Nikto）。各工程は終了コード 0。通信は 127.0.0.1:3000 と、対象サーバーと見られる宛先（TLS）、公開 DB の取得（内部）だけ。
- コードレビュー：Codex（gpt-6.2-sol、low）と Muse（muse-spark-1.3、xhigh）に、担当を分けて 7 体で依頼した（R1 bin/diagnose.mjs、R2 exec.mjs、R3 policy・probe、R4 modes.mjs、R5 evaluate・render、R6 テスト、R7 正規化・見本・KEV・HTML）。指示書は scratchpad/review/brief.md。レビューに送ったのは securi/poc のコードだけ（out/・results/・tools/ は送らない）。

### 7.2 レビューで確定し、修正した主な点

- 検証環境：対象を http://127.0.0.1:3000/ に固定（ホスト・ポートの両方）。Juice Shop の版（20.5.0）を応答で照合する。
- 工程の失敗：ツールごとに、終了コード・時間超過・出力の欠落・解析の失敗を失敗として残し、CLI の終了コードを 1 にする（Nuclei、Wapiti、ZAP、Nikto、testssl、Trivy、Retire.js、PDF）。報告書に注記する。
- 中断：子プロセスを止めてから、ロックを解放する（SIGINT・SIGTERM）。pid が書けないロックは取り消す。古いロックは持ち主の生死を確かめてから解放する。
- DNS：一時的な失敗（ETIMEOUT・SERVFAIL など）は「未確認」。「記録なし」（ENODATA・ENOTFOUND）と区別する。
- 評価：DMARC・SPF のバージョンは完全一致（v=DMARC10 を DMARC1 と読まない）、DKIM の空の鍵を鍵ありと数えない、HSTS・Cookie の属性は区切りで読む、frame-ancestors * は埋め込みを制限しない、無効な日付は D、接続失敗は未確認、別ホストへの転送は HTTPS 化と数えない、SRI の分子は外部スクリプトに限る。
- HTML：data-* の属性を src と読まない、引用符の中の > でタグを切らない、コメントを除く、<base href> と実体参照を扱う。
- ZAP：箇所（instances）ごとに指摘にする。OAST のコールバックを 127.0.0.1 に限る（§7.3）。
- 見本：対象は自社のドメインだけ。証跡（request-log）が空なら作らない。
- 禁止語に「放置すると」を追加。等級の検出は英数字に挟まれた文字を除く（B2B）。CVSS・KEV は大小を区別しない。書式制御文字を除いて照合する。
- 引数：モードに合わない引数と重複を拒否する。ツール名の重複と空を拒否する。実行 ID は一意にする。

### 7.3 ZAP の待ち受けの原因と対策（2026-12-12）

- 観察：ZAP の起動直後、Java プロセスが `*:port`（全インターフェース）で待ち受けていた。ZAP のログは「CallbackService - Started callback service on 0.0.0.0:…」。
- 原因：oast アドオンの `CallbackService` は、設定 `oast.callback.localaddr` の既定値が `0.0.0.0`。core の `callback.localaddr` も同様に扱う。
- 対策：起動引数に `-config oast.callback.localaddr=127.0.0.1` と `-config callback.localaddr=127.0.0.1` を付ける（modes.mjs の ZAP_LOOPBACK_CONFIG）。設定後、観察と本実行（詳細）の両方で 127.0.0.1 だけを確認。

### 7.4 残存課題と判断（人が判断するもの、または次の作業）

- 未決：testssl の WARN の扱い（設定の警告と走査の問題の警告が混在する。現状は low の確認済み指摘）。
- 人の判断：検証環境のポートを 3000 に固定した（Juice Shop の既定）。別のポートの検証環境を使うなら、判断して変える。
- 人の判断：内部報告（HTML）に CVSS や KEV を出すか。見本（営業向け）には出さない（現行の方針）。KEV の照合は、この PoC のパイプラインでは実行していない。
- 残存（設計どおり、または影響が小さい）：
  - ロックは、pid の再利用と、確認と解放の間の競合を完全には防げない（同時に 2 つの古いロック回収が起きた場合）。
  - 検証環境の版の照合は、照合と実行の間に別のプロセスに入れ替わるケースを防がない（時間差は小さい）。
  - 通信の採取は 1 秒間隔・TCP のみの標本。短い接続は取り逃がす。0 件は「観測なし」と書く。
  - Chrome（PDF）の通信を、ローカルのプロキシ（127.0.0.1:9）だけで止めている。OS レベルの遮断は行っていない。
  - 簡易診断：同一オリジンの JS が上限（2 MB）を超えた場合は、その JS を部分的に扱う（評価の注記は未整備）。動的 import と modulepreload は取り逃がす。
  - 動的に決まる読み込み先（JS の中で読むもの）は未確認と明記する。
  - 報告書の一部の文言（状態の区別、DKIM の未確認の理由、取得日時の表示）は改善の余地がある。
  - 検出の集約（dedupe）の鍵は、HTTP メソッド・入力位置・Cookie 名を区別しない（同じパスの同じ種類の指摘が統合されうる）。統合の元は残る。
  - 正規化の防御（不正な要素の型、未知の重大度の警告、CWE の対応表）は一部のみ。
  - Trivy の DB は初回に公開の DB を 1 回取得する（外部。対象の情報は送らない）。
  - Juice Shop は、ロックの下で、対象の確認後に起動・停止する（検証の後に停止すること）。
- 未確認：NVD の利用条件。CISA KEV（2026.12.11）は CC0 1.0 と記載されるが、ライセンスファイル未収録のため配布 packaging の確認は未了。【現行】KEVのライセンスファイルは収録済み。Nikto の商用条件（cirt.net の方針は 404 で確認できず）。
- 外部へ送ったもの：コードレビューのため、securi/poc のコードを Codex と Muse のサービスへ送った（対象のデータは送っていない）。

## 公開診断の追加検証と評価

- Retire.js の Web 照合は、CMS・JS の棚卸しと同じ HTML 解析で抽出した実行可能なスクリプト参照とスクリプト用プリロードを用いる。テンプレート内、スクリプトの文字列内、SVG 内の参照は製品照合から除外する。CLI の Retire.js はローカルの v5 原本を明示し、処理エラーがあれば確認済みの構造化根拠を出力しない。
- 基本コンテナには Retire.js の投影と同ライセンス文書を含める。KEV・EOL は個別の投影ファイルを設定した環境のみで照合し、設定がなければ未照合を返す。実サイトの測定値と課金前提は [r2 実サイト検証](research/R2-LIVE-VERIFICATION.md) を参照。

- 許可済み IPv4 に固定した HTTPS GET と HTTP HEAD は各1回。外部スクリプト、転送先、CMS の管理用パスに接続しない。MX・CAA・SPF・DMARC・登録済み DKIM は公開 DNS を照会する。
- 証明書と合意した暗号スイート、Cookie 属性は既存の HTTPS 応答で観測。TLS 設定全体、実メールの検証、Cookie の用途、JavaScript の実行は未確認。
- WordPress プラグインと JavaScript の版は静的参照からの推定。Retire.js、CISA KEV、endoflife.date のローカル投影データで確認できる候補だけを表示する。
- 公開設定評価 v2 では、未確認・対象外・参考項目を採点から除外する。契約外の状態は未確認に正規化し、同一項目の同じ所見は統合、異なる所見は未確認とする。必須3分野の不足は総合等級を判定不能とし、メール認証・混在コンテンツの不足は上限 A とする。Web 画面・HTML・PDF は同じ表示モデルを使う。【旧版。本行は公開設定評価 v2 時点の記述。現行は v3（2026-12-14）】
- 表示モデルは内部用と営業・外部提示用を受け付ける。後者では等級、点数、配点根拠、内部用 KEV 情報を出力しない。CLI 簡易診断は既存の等級方式を使う。
- 利用者別の結果保護を全ページに適用する。一般利用者向けのログイン要否は [APPROVAL-REGISTRY](../docs/operations/APPROVAL-REGISTRY.md) の方針に従う。1リビジョンのプロセス内で同時診断1件。Cloud Run のスケーリング上限は運用設定であり、リビジョン切り替えなどで複数プロセスが動く時間帯にアプリ内ロックを共有しない。
## 公開TLS診断の失効情報

接続時に受信した OCSP stapling の有無に加え、検証済みのリーフ証明書に OCSP 照会先の URI が記載されているかを観測する。この情報を使った外部照会は行わず、署名済みの応答を検証していない場合は失効状態を未確認とする。


## さくらVPS向けの表示と診断根拠

- LPと結果の2ページ構成。状態画面は実際のジョブ工程を表示し、完了と失敗はサーバーの状態を使う。ブラウザーで通信が途切れた場合も同じ状態を確認し、起動要求は自動再送しない。
- Web、HTML、PDFは同じ診断モデルを使う。経営者向けの改善候補は既存の重要度から最大3件を抽出し、技術的な詳細へ案内する。診断カバー率は判定済み件数と既存の対象件数に基づく。【現行定義はコードが正（[DIAGNOSTIC-RULES](../docs/specifications/DIAGNOSTIC-RULES.md)）】
- JSの本文証拠は対応する同一資産の推定に限定して優先する。配布パスとファイル名の矛盾が解消できない資産は、対象バージョンの既知問題と結び付けない。
- DNSSECは署名付きの否定応答を正の応答と区別する。メール認証では明示されたセレクターを使う。データ提供元の記録を検証できない評判照合は未確認とする。
- 詳細モードのTLS証跡には現在の接続時刻と証明書別のSHA-256を記録する。ステープルの受信だけでは失効状態を判定しない。保存済みの署名検証結果を参照する場合は、対象の証明書と鮮度の一致を確認する。

### モード別の診断項目とカバー率（設計案）

- 簡易は公開情報の基本確認20〜30項目、詳細は共通項目と追加の確認を合わせて50〜80項目を目標とする。数値は設計目標。項目は独立した判定と根拠を持つ単位で数え、同じ観測の表示分割は加算しない。
- 共通スコアは両モードで同じ項目ID、配点、評価基準を使う。詳細でのみ得た所見は追加診断として別枠に掲載する。比較可能なスコアを維持するため、詳細固有の所見は共通スコアに含めない。
- モード別カバー率は「判定済み ÷（判定済み＋未確認）」とする。実行予定だった検査の取得不能は未確認とし、構造上適用されない検査は対象外として件数を別記する。モードで選択されない検査はそのモードの分母から外す。診断対象が0件の場合は割合を表示しない。【旧定義。現行定義はコードが正（[DIAGNOSTIC-RULES](../docs/specifications/DIAGNOSTIC-RULES.md)、`WEB_SCORE_METHOD.coverage`）】
- 簡易PDFは総合評価、優先改善、主要な判定根拠を掲載する。詳細PDFはそれらに追加の確認結果、証跡、未確認理由を加える。Web・HTML・PDFが同じ共通スコアとモード別件数を表示することを受け入れ条件とする。

### 一般公開ドメインの静的観測

明示的な簡易・詳細モードでは、全回答の公開IPv4検証後に一つのIPへ固定し、SNIと証明書のホスト名を検証してHTTPSルートを1回GETします。HTMLは512 KiBを上限とし、条件外の本文は未確認とします。リダイレクト追従や資産の取得は行わず、本文の記述と公開DNSを解析します。CDNの参照がパッケージ名とファイルの版に矛盾する場合は照合候補から外します。Cookie名・値やDomain・Pathの実値を出力せず、属性は観測した応答の集計です。

CVE・KEV・EOLは配信済みデータから照合し、版が不明な場合は未確認です。失効状態は有効な署名付き証跡が対象の証明書と一致した場合に限って判断します。一般ドメインの診断では外部のCAに問い合わせません。診断対象の設定で適用外になった項目はカバー率の分母から除きます。

品質ゲートとして、型検査（`npm run typecheck`）、型の負テスト（`npm run test:types`）、型付きlint（`npm run lint`、error級・warning級とも0件を維持）、生成ドリフト検査（`npm run check:drift`）、依存方向検査（`npm run check:deps`）、動的import検査（`npm run check:imports`）、禁止パターン検査（`npm run check:no-new-violations`）、品質ラチェット（`npm run check:ratchet`）、診断カタログ検査と全テストを、CI（`.github/workflows/poc-checks.yml`）で必須ゲートとして実行します。詳細は [Type Safety Gates](../docs/development/TYPE-SAFETY.md) を参照してください。
