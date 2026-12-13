# Securi 診断項目と参照資料の索引

2026年12月13日のさくらVPS本番検証で生成された4種類のHTML帳票から、診断所見に出力されたIDを抽出しました。公開診断の受付・実行に関わる項目の索引です。別プロファイル、設定条件、取得失敗に応じる項目は下部に記載します。

| 記号 | 本番観測の対象 | 出力件数 |
|---|---|---:|
| A | [一般公開ドメインの簡易](../out/sakura-public-evidence-production.oq4fr7/simple.html) | 24 |
| B | [一般公開ドメインの詳細](../out/sakura-public-evidence-production.oq4fr7/detailed.html) | 51 |
| C | [登録済みドメインの簡易](../out/sakura-public-evidence-production.oq4fr7/registered/simple.html) | 25 |
| D | [登録済みドメインの詳細](../out/sakura-public-evidence-production.oq4fr7/registered/detailed.html) | 51 |

4本の帳票で観測されたIDの和集合は54件です。モード欄はこの実測での出力有無を示します。対象サイトやデータの状態が異なる場合に同じ項目が適用されることまで示すものではありません。

各分野の監査表には、項目ごとの公式資料・規格の版・該当箇所・現行判定・必要な証跡・未確認条件・配点・推奨事項を記載しています。項目により、規格との部分的な対応、参照資料との照合、Securi独自の確認範囲が異なります。

## HTTP・ヘッダー

[分野別監査表](standards-http.md)

| 診断項目ID | 本番帳票の項目名 | 観測したモード |
|---|---|---|
| `cross-origin-embedder` | 外部リソースの読み込み方針（COEP） | B・D |
| `cross-origin-opener` | 外部ウィンドウとの分離（COOP） | B・D |
| `cross-origin-resource` | 他サイトによる応答の読み込み方針（CORP） | B・D |
| `csp` | コンテンツ読み込みの制限（CSP） | A・B・C・D |
| `csp-report-only` | コンテンツ制限の報告専用モード | B・D |
| `declared-cors` | 外部サイトへの読み取り許可（CORS） | B・D |
| `dns-prefetch-control` | リンクの DNS 先読み制御 | B・D |
| `frame-options` | フレーム埋め込み制御（X-Frame-Options） | B・D |
| `hsts` | HTTPS の強制（HSTS） | A・B・C・D |
| `https-redirect` | 公開ルートの HTTP → HTTPS 転送 | C・D |
| `nosniff` | コンテンツ種別の推測を抑止 | A・B・C・D |
| `origin-agent-cluster` | オリジン単位の処理分離要求 | B・D |
| `permissions-policy` | カメラ等の機能利用制限（Permissions-Policy） | B・D |
| `public-response-cache` | ルート応答のキャッシュ制御 | B・D |
| `public-response-media-type` | ルート応答のメディア型 | B・D |
| `referrer` | 参照元情報の送信制限 | A・B・C・D |

## TLS・証明書

[分野別監査表](standards-tls.md)

| 診断項目ID | 本番帳票の項目名 | 観測したモード |
|---|---|---|
| `tls-cert-chain` | 観測接続の証明書チェーン（実行環境の信頼ストア） | B・D |
| `tls-cert-expiry` | サーバー証明書と観測できた中間証明書の有効期限 | B・D |
| `tls-cert-hostname` | 証明書のホスト名の一致 | B・D |
| `tls-cert-signature-algorithm` | サーバー証明書の署名アルゴリズム | B |
| `tls-certificate` | TLS 証明書の検証・発行元・有効期限 | A・B・C・D |
| `tls-cipher-suites` | 暗号スイート（非推奨の暗号方式） | B・D |
| `tls-negotiated` | 接続で選択された TLS バージョンと暗号スイート | A・B・C・D |
| `tls-negotiated-cipher-policy` | TLS 1.2・1.3で選ばれた暗号方式の確認 | D |
| `tls-protocols` | TLS 1.2・1.3 の接続可否 | B・D |
| `tls-revocation` | OCSPの応答と照会先 | B・D |
| `tls-revocation-intermediate-crl` | 保存CRLが対象とする中間証明書の照合 | B・D |
| `tls-revocation-leaf-crl` | サーバー証明書の失効リスト照合 | B・D |

## DNS・メール認証

[分野別監査表](standards-dns.md)

| 診断項目ID | 本番帳票の項目名 | 観測したモード |
|---|---|---|
| `dkim` | DKIM（公開鍵） | A・B・C・D |
| `dmarc` | DMARC（なりすまし対策） | A・B・C・D |
| `dns-caa` | CAA（証明書発行の認可） | A・B・C・D |
| `dns-dnssec` | DNSSEC（DNS 応答の署名） | A・B・C・D |
| `dns-mx` | MX（メール配送先） | A・B・C・D |
| `spf` | SPF（送信元の認証） | A・B・C・D |

## CMS・JS・Cookie・混在コンテンツ

[分野別監査表](standards-client.md)

| 診断項目ID | 本番帳票の項目名 | 観測したモード |
|---|---|---|
| `cms` | CMS・サイト構築基盤の公開情報 | A・B・C・D |
| `cookie-flags` | 公開ルートの Cookie 属性 | A・B・C・D |
| `delivery-infrastructure` | CDN・プロキシ・ホスティングの手がかり | B |
| `external-domains` | 外部ドメインからの読み込み（静的な参照） | B・D |
| `external-scripts` | 外部スクリプトの静的参照 | A・B・C・D |
| `js-inventory` | 公開 JavaScript のライブラリ名とバージョンの手がかり | A・B・C・D |
| `mixed-content` | 暗号化されていないコンテンツの参照 | A・B・C・D |
| `mixed-content-extra` | フォーム・埋め込み・先読み・CSS の HTTP 参照と種類別の内訳 | B・D |
| `offline-isolated-browser` | 隔離ブラウザーでのページ実行 | D |
| `server-software` | Web サーバー・配信経路の公開情報 | A・B・C・D |
| `sri-coverage` | 外部スクリプト・スタイルシートの改ざん検知（SRI） | B・D |
| `web-framework` | Web フレームワークの手がかり | B |
| `wp-plugins` | WordPress プラグインの手がかり | A・B・C・D |
| `wp-themes` | WordPress テーマの手がかり | A・B・C・D |

## CVE・KEV・EOL・IP評判

[分野別監査表](standards-advisories.md)

| 診断項目ID | 本番帳票の項目名 | 観測したモード |
|---|---|---|
| `blacklist` | ブラックリスト照合（PSBL） | B・D |
| `blacklist-carpathian` | 接続IPの照合（Carpathian の観測リスト） | A・B・C・D |
| `blacklist-feodo` | 接続先IPの掲載照合（Feodo Tracker） | B・D |
| `cve-correlation` | 既知の CVE 照合 | A・B・C・D |
| `eol` | JavaScript のサポート終了 | A・B・C・D |
| `kev-correlation` | CISA KEV 収載状況 | A・B・C・D |

## 条件によって出力されるID

次のIDは4本の本番帳票では観測されませんでした。モードの既定経路と混同を避けるため、到達条件を併記します。

| 診断項目ID | 発生条件と範囲 | 対応資料 |
|---|---|---|
| `head-response` | 公開ルートの応答・ヘッダーを取得できない時の代替行。通常の明示モードでは未確認の個別行に展開。 | [HTTP](standards-http.md) |
| `mail-dns-unavailable` | メール認証DNS照会の処理に失敗した時の代替行。明示モードでは未確認の個別行に展開。 | [DNS](standards-dns.md) |
| `public-dns-unavailable` | 公開DNS照会の処理に失敗した時の代替行。明示モードでは未確認の個別行に展開。 | [DNS](standards-dns.md) |
| `dkim-1`、`dkim-2`、`dkim-3` | 管理者が対象の既知セレクターを設定した場合。1件以上3件まで。未設定時は `dkim` を出力。 | [DNS](standards-dns.md) |
| `product-cve-correlation` | ハッシュ検証された製品アドバイザリーの投影が構成された時だけ出力。 | [アドバイザリー](standards-advisories.md) |
| `limited-scope` | 明示モードを持たない従来互換の公開設定確認で、HEAD応答と公開DNSに限った確認範囲を記す採点外の行。公開HTTPの利用方法はRFC 9110 §9.3.2を参照。Securi独自の表示。 | [RFC 9110 §9.3.2](https://www.rfc-editor.org/rfc/rfc9110#section-9.3.2) |
| `dynamic-loads`、`dynamic-cookies` | 明示モード外の旧実装で、ブラウザー観測の有無を表示する。現在の明示モードはこの2行を出さず、運営元の詳細のみ隔離再生結果を表示する場合がある。 | [CMS・JS・Cookie・混在コンテンツ](standards-client.md) |
