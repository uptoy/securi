# HTTP・ブラウザー応答ヘッダーの評価基準監査

確認日 2026-12-13。対象はSecuriのWeb診断で使う公開ルートの観測。簡易・詳細の共通採点は Securi の独自規則で、サーバー全体やブラウザー上の効果を認証するものではない。

## 公式情報源

- OWASP ASVS v5.0.0（2025年5月、公式配布の安定版）。V3.4 の 3.4.1〜3.4.8 は HSTS、CORS、CSP、nosniff、参照元、埋め込み、違反報告、COOP のアプリケーション全体の要件。Securiは公開ルートに限った観測として参照する。 [公式配布](https://asvs.owasp.org/downloads/) · [v5.0.0 V3](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x12-V3-Web-Frontend-Security.md)
- OWASP Top 10 2025 の A02 は設定不備を含むリスク分類。個々のヘッダー検査の合否やSecuriの配点を定めない。 [公式 A02:2025](https://top10.owasp.org/2025/A02_2025-Security_Misconfiguration/)
- OWASP Secure Headers Project は応答ヘッダーの運用資料。固定の規格バージョンとして扱わない。 [OWASP公式プロジェクト](https://owasp.org/projects/secure-headers-project) · [公式資料](https://secure-headers-project.owasp.org/)
- RFC 6797（2012年11月）§6.1、§7.2、§8.1、RFC 9110（2022年6月）§8.3、§9.3、§10.2.2、§15.4、RFC 9111（2022年6月）§5.2、RFC 7034（2013年10月、Informational）§2.1。各行のリンクで具体的な条項を示す。
- W3C Content Security Policy Level 3（2026-12-08 Working Draft）、Referrer Policy（2026-03-20 Editor’s Draft）、Permissions Policy（2026-10-26 Working Draft）。成熟度を確定済み標準と同一視しない。 [CSP3](https://www.w3.org/TR/CSP3/) · [Referrer Policy](https://w3c.github.io/webappsec-referrer-policy/) · [Permissions Policy](https://www.w3.org/TR/2026/WD-permissions-policy-1-20261026/)
- WHATWG HTML Living Standard のページ表示は2026-12-13更新。Fetch Living Standard は2026-12-13参照。MDN の実装資料は補助とし、X-DNS-Prefetch-Control の資料（2025-11-21更新）では現行規格に含まれないと説明される。 [HTML](https://html.spec.whatwg.org/multipage/browsers.html) · [Fetch](https://fetch.spec.whatwg.org/) · [MDN DNS先読み](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/X-DNS-Prefetch-Control)

## 行ごとの対応

共通の応答証跡は、対象のHTTPSルートに対する1回のGET（経路によってHEAD）、その応答状態と対象ヘッダー。公開ルートの成功応答を得られなければ次の個別項目は未確認となる。追加ヘッダーではヘッダーが無いことを正常応答から観測できれば、存在確認は「確認済み（宣言なし）」となる。設定の推奨や安全性の合格を示さない。

「共通」は条件に合う項目が既存の等重みの採点対象となる。通常の状態別点は確認済み100、要確認50、設定なし0。未確認・対象外・採点外は平均から除外。詳細の追加ヘッダーはすべて採点しない。

| ID・項目 | 参照・条項 | 現行の判定と証跡 | 推奨基準・改善 | 整合性・配点・未確認／対象外 |
|---|---|---|---|---|
| `head-response` 公開ルート応答 | [RFC 9110 §9.3.1–9.3.2](https://www.rfc-editor.org/rfc/rfc9110.html#section-9.3.1)・[§15.3](https://www.rfc-editor.org/rfc/rfc9110.html#section-15.3) | 2xxが無ければ、HTTPS応答コードまたは取得失敗を記録。明示モードでは当該見出しを個別の未確認へ展開 | 応答エラーをヘッダー未設定に置き換えず、転送先を推測しない。現行の失敗時表示を継続 | **独自基準**。採点値を付けない。不成功・取得不能時のみ |
| `https-redirect` HTTPからHTTPSへの転送 | [RFC 9110 §10.2.2・§15.4](https://www.rfc-editor.org/rfc/rfc9110.html#section-10.2.2)・[RFC 6797 §7.2](https://www.rfc-editor.org/rfc/rfc6797.html#section-7.2) | ポート80のルートHEADで301・302・307・308と同一ホスト・HTTPS既定ポートの Location を確認。転送追従なし | HTTPS転送は必須の評価範囲を定義するSecuri規則。永続転送を行う運用なら301または308を検討し、意図した別ホストは手動確認 | **独自基準**。共通。未応答は未確認。一般公開モードは平文HTTPを要求しないため範囲外 |
| `hsts` HTTPS接続の強制 | [RFC 6797 §6.1・§8.1](https://www.rfc-editor.org/rfc/rfc6797.html#section-6.1)・[ASVS v5.0.0 §3.4.1](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x12-V3-Web-Frontend-Security.md#v34-http-response-header-security) | HTTPSルートで一意のディレクティブと約6か月以上の max-age。includeSubDomains の有無は証跡に表示 | RFCに沿い重複や不正値を肯定しない。6か月はSecuriの現行目安。ASVS L1は全応答で1年以上、L2以上はサブドメインを含むため、ASVS適合評価には追加確認が必要 | **部分的に整合**。共通。成功応答のヘッダーなしは設定なし、短い値・解析できない値は要確認 |
| `csp` コンテンツ読み込みの制限 | [W3C CSP3 §3.1](https://www.w3.org/TR/CSP3/#csp-header)・[ASVS v5.0.0 §3.4.3・3.4.7](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x12-V3-Web-Frontend-Security.md#v34-http-response-header-security) | 強制ヘッダーの既知の制限・保護ディレクティブ名を限定観測。値・nonce・許可先は保持しない | 報告専用と強制を区別。実効ポリシーや内容の厳格さは別途確認し、検証済みとは表示しない | **部分的に整合**。共通。成功応答に強制ヘッダーが無ければ設定なし。既知の制限・保護名がなければ要確認 |
| `nosniff` コンテンツ種別の推測抑止 | [WHATWG Fetch Living Standard・X-Content-Type-Options](https://fetch.spec.whatwg.org/#x-content-type-options-header)・[ASVS v5.0.0 §3.4.4](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x12-V3-Web-Frontend-Security.md#v34-http-response-header-security) | X-Content-Type-Options の単一の明示値 nosniff を照合 | 適切な Content-Type と単一の nosniff を使う。全資産の MIME と実ブラウザー動作は手動確認 | **部分的に整合**。共通。ヘッダーなしは設定なし、単一既知値でない場合は要確認 |
| `referrer` 参照元情報の送信制限 | [W3C Referrer Policy §8.1](https://w3c.github.io/webappsec-referrer-policy/#parse-referrer-policy-from-header)・[ASVS v5.0.0 §3.4.5](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x12-V3-Web-Frontend-Security.md#v34-http-response-header-security) | ヘッダーの最後の既知トークンを選び、Securiの4つの推奨値と照合。HTML属性・ブラウザー実測は対象外 | fallback の最後の既知ポリシーを評価し、認識できない入力を肯定しない。アプリの情報露出を別途確認 | **部分的に整合**。共通。無ければ設定なし、非推奨・未知値は要確認 |
| `frame-options` 埋め込み制御の宣言 | [RFC 7034 §2.1](https://www.rfc-editor.org/rfc/rfc7034.html#section-2.1)・[ASVS v5.0.0 §3.4.6](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x12-V3-Web-Frontend-Security.md#v34-http-response-header-security) | X-Frame-Options の DENY・SAMEORIGIN、宣言なし、解析不能を区別。CSPとの組合せなし | ASVSの実効保護要件は CSP frame-ancestors。XFOは互換の参考にとどめる | **部分的に整合**。採点外。非対応値は未確認 |
| `cross-origin-opener` 外部ウィンドウとの分離 | [WHATWG HTML Living Standard §7.1.3.1](https://html.spec.whatwg.org/multipage/browsers.html#cross-origin-opener-policies)・[ASVS v5.0.0 §3.4.8](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x12-V3-Web-Frontend-Security.md#v34-http-response-header-security) | COOP の既知値・限定構文、宣言なしを観測。unsafe-none の存在は分離の実証にしない | アプリのポップアップ要件に応じて選び、分離やログイン連携を実ブラウザーで確認 | **部分的に整合**。採点外。非対応構文・応答失敗は未確認 |
| `cross-origin-embedder` 外部リソースの読み込み方針 | [WHATWG HTML Living Standard §7.1.4.1](https://html.spec.whatwg.org/multipage/browsers.html#coep) | COEP の既知値・限定構文、宣言なしを観測。参照先応答は未取得 | 参照先が返すCORPやCORSと合わせて確認。宣言単体で実効を判断しない | **部分的に整合**。採点外。非対応構文・応答失敗は未確認 |
| `cross-origin-resource` 外部からの応答利用方針 | [WHATWG Fetch Living Standard・CORP check](https://fetch.spec.whatwg.org/#cross-origin-resource-policy-header) | CORP の same-origin・same-site・cross-origin、宣言なしを観測 | 配信する資産と利用元の関係に合わせて選択。ルートの値から他のファイルへ一般化しない | **整合**（静的な既知値の観測範囲）。採点外。非対応値・応答失敗は未確認 |
| `permissions-policy` ブラウザー機能の宣言 | [W3C Permissions Policy・HTTPヘッダー](https://www.w3.org/TR/2026/WD-permissions-policy-1-20261026/#permissions-policy-http-header-field) | 対応した構文の件数を表示。名前・許可先は非表示。ブラウザーの実効ポリシーは読まない | 機能既定値・固有設定・iframe継承の確認は別途。未対応の構文に不適合と断定しない | **部分的に整合**。採点外。非対応構文は未確認 |
| `origin-agent-cluster` オリジン単位の分離要求 | [WHATWG HTML Living Standard §7.1.2](https://html.spec.whatwg.org/multipage/browsers.html#origin-keyed-agent-clusters) | Origin-Agent-Cluster の ?0・?1、宣言なしを観測 | 実際の処理分離はブラウザー側で確認 | **整合**（宣言確認）。採点外。値が不明または応答失敗なら未確認 |
| `declared-cors` 外部からの応答読み取り許可 | [WHATWG Fetch Living Standard・CORS protocol and credentials](https://fetch.spec.whatwg.org/#cors-protocol-and-credentials)・[ASVS v5.0.0 §3.4.2](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x12-V3-Web-Frontend-Security.md#v34-http-response-header-security) | 通常応答から許可宣言・資格情報の状態を分類。許可元は非表示。Originやプリフライトを送らない | ASVSの許可リスト、実際の認証付き応答、内容の機微性は手動で確認。ワイルドカードは資格情報付きの成功を示さない | **部分的に整合**。採点外。非対応値・応答失敗は未確認 |
| `public-response-cache` キャッシュ制御 | [RFC 9111 §5.2](https://www.rfc-editor.org/rfc/rfc9111.html#section-5.2) | 対応した Cache-Control 指示名のみ表示。引数や個人別応答は観測しない | 対応外の標準構文は未確認として残す。実際のキャッシュや機密情報の保持は手動確認 | **部分的に整合**。採点外。解析不能・応答失敗は未確認 |
| `public-response-media-type` 応答のメディア型 | [RFC 9110 §8.3](https://www.rfc-editor.org/rfc/rfc9110.html#section-8.3) | Content-Type の type/subtype を限定的に構文認識。パラメーターは非表示 | 本文との一致と他資産の型を別途確認 | **部分的に整合**。採点外。構文非対応・応答失敗は未確認 |
| `csp-report-only` 報告専用モードの宣言 | [W3C CSP3 §3.2](https://www.w3.org/TR/CSP3/#cspro-header)・[ASVS v5.0.0 §3.4.7](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x12-V3-Web-Frontend-Security.md#v34-http-response-header-security) | Content-Security-Policy-Report-Only の有無を観測。値・送信先は非表示 | 報告専用宣言は制限を強制しない。報告の宛先、有効性、受信は別途確認 | **整合**（存在と非強制の区別）。採点外。応答失敗は未確認 |
| `dns-prefetch-control` DNS先読み制御の宣言 | [MDN X-DNS-Prefetch-Control](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/X-DNS-Prefetch-Control)（実装資料） | X-DNS-Prefetch-Control の on・off、宣言なし。DNS問い合わせの動作は取得しない | 規格準拠の評価から除外し、ブラウザー依存の参考観測にとどめる | **独自基準**。採点外。非対応値・応答失敗は未確認 |

### 受け入れ時の注意

HSTSの一意性・引用付き秒数、参照元ポリシーのフォールバック順、CSPで報告専用や未知の宣言だけに確認済みを与えないことを回帰検証した。直近本番の許可済み自社ドメインのHTML帳票には default-src・script-src・style-src・img-src・connect-src の観測記録があり、いずれも新しい限定リストに含まれる。HSTS・CSP・nosniff・参照元をASVSの全応答適用や方針の実効性に換算しない。追加ヘッダーが存在すること、存在しないこと、実際のブラウザーの安全性を同じ意味にしない。
