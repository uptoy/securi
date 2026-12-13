# クライアント・製品観測の評価基準監査

確認日 2026-12-13。HTML Living Standard は版固定でないため、確認日を併記する。配点「対象外」は所見やカバー率の集計対象になり得るが、総合スコアには加えない。[WHATWG HTML](https://html.spec.whatwg.org/multipage/scripting.html#the-script-element)

## 一次資料

| 資料 | 確認した版と該当条項 |
|---|---|
| IETF Cookie | RFC 6265（2011-04）§4.1.2、§5.2、§8.4。後継のIETF文書は 6265bis-22 として掲載された Internet-Draft。SameSite は後継文書と MDN の実装向け解説を併用する。[RFC 6265](https://www.rfc-editor.org/rfc/rfc6265.html#section-4.1.2) · [IETF 6265bis](https://datatracker.ietf.org/doc/draft-ietf-httpbis-rfc6265bis/) · [MDN Set-Cookie、2026-09-01更新](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Set-Cookie#attributes) |
| W3C Mixed Content | Candidate Recommendation Draft、2023-02-23。§2の定義、§3.1–3.2 の分類、§4.1・§4.4–4.5 のブラウザー側処理。[W3C Mixed Content](https://www.w3.org/TR/2023/CRD-mixed-content-20230223/) |
| W3C SRI | 2026-03-20 Working Draft §3.1–3.4。HTML属性と取得した本文の整合性確認を区別する。[W3C SRI](https://www.w3.org/TR/2026/WD-sri-2-20260320/) |
| WHATWG HTML / Fetch | HTML Living Standard（2026-12-13更新）§4.12.1・§4.12.1.1 の script と処理モデル、generator メタデータと URL 解決。[HTML script](https://html.spec.whatwg.org/multipage/scripting.html#the-script-element) · [HTML generator](https://html.spec.whatwg.org/multipage/semantics.html#meta-generator) · [WHATWG Fetch](https://fetch.spec.whatwg.org/#main-fetch) |
| WordPress・HTTP・Retire.js | WordPress公式の資産登録引数 ver・管理者のプラグイン一覧、RFC 9110（2022-06）§10.2.4 Server、Retire.js公式のコンポーネント識別とカタログ。[WordPress ver](https://developer.wordpress.org/reference/functions/wp_enqueue_script/) · [WordPress Manage Plugins](https://wordpress.org/documentation/article/manage-plugins/) · [RFC 9110](https://www.rfc-editor.org/rfc/rfc9110.html#section-10.2.4) · [Retire.js](https://github.com/RetireJS/retire.js) |

## 項目別の対応

| ID・項目 | 規格・評価の分類 | 現行ロジックと必要な証跡 | 判定・配点・改善 |
|---|---|---|---|
| `cookie-flags` 公開ルートのCookie属性 | 部分的に整合。RFC 6265 §4.1.2、6265bis Set-Cookie、MDN属性。 | 公開ルートの Set-Cookie の Secure・HttpOnly・SameSite と Domain・Path・Expires・Max-Age の記載有無を集計。名前、値、属性値をレポートへ出さない。 | 属性がない場合の注意は用途確認を前提とする。応答未取得・判読不能は未確認、取得できた応答に発行がなければ対象外。用途、設定値の意味、実ブラウザーへの適用は未確認。対象外。 |
| `dynamic-cookies` Cookieストア | 部分的に整合。RFC 6265 §5.3、MDN属性。 | 保存されたブラウザー観測の属性を集計。操作前後で結果が変わるため静的な Set-Cookie と区別。 | 結果未取得や隔離失敗は未確認、範囲内で0件は対象外。打ち切り時は確認範囲が限定される。対象外。 |
| `mixed-content` 混在HTTP参照 | 部分的に整合。W3C Mixed Content §2–4。 | HTTPS ルートに記載された対応タグの解決可能な HTTP 資産をオリジン＋パス別に数える。 | 参照ありは要確認、未解決参照や本文なしは未確認。自動HTTPS化、遮断、リダイレクトは推測せず、管理者の通信記録と照合する。混在コンテンツ分野の独自採点対象。 |
| `mixed-content-extra` 追加参照と種類別内訳 | 部分的に整合。W3C Mixed Content §3–5・§7.1。 | フォーム、埋め込み、先読み、CSSなどの追加参照を集計し、基本項目を含む種類別内訳を別記。 | HTTPSでなければ対象外、本文なし・未解析は未確認。基本項目の参照と追加項目を分け、CSPによる実際の書き換え・通信は未確認に留める。採点対象外。 |
| `sri-coverage` 外部資産の整合性属性 | 部分的に整合。W3C SRI §3.1–3.4。 | 別オリジンの外部スクリプト・スタイルシートの integrity 書式、通常の取得の crossorigin 指定を検査。 | 属性の充足は内容一致やCORS許可の確認には使わない。参照のない完全な解析は対象外、解析失敗は未確認。採点対象外。 |
| `external-scripts` 外部スクリプト参照 | 独自基準。WHATWG HTML §4.12.1 と WHATWG Fetch を参考。 | 解決した HTTP(S) の script src の別オリジン参照をタグ単位で集計。 | 本文・解決失敗は未確認。実際の通信、動的追加、リダイレクトによる最終到達はブラウザーの観測で別途確認する。採点対象外。 |
| `external-domains` 外部ドメイン参照 | 独自基準。WHATWG HTML と URL 解決モデルを参考。 | src・href・srcset・action等の解決可能な別ホスト参照を集計。 | 本文なし・未解決参照ありは未確認。同じ組織の別ホストを含み得るので第三者とは判定しない。採点対象外。 |
| `dynamic-loads` 実行時の取得 | 独自基準。WHATWG Fetch・HTML §4.12.1.1 を参考。 | 認められた観測で取得・遮断された要求の件数を記録。 | 観測なし、許可外、失敗、打ち切り、対象不一致などは未確認。実サイトのすべての通信を表さない。採点対象外。 |
| `offline-isolated-browser` 隔離再生 | 独自基準。WHATWG HTML §4.12.1.1 を参考。 | 保存素材を承認済み隔離環境で実行。証跡の形式・ガード条件を検証。 | 取得できない場合は未確認。実サイトの通信や実際の資産の安全性とは切り離して表示。採点対象外。 |
| `cms` CMS公開情報 | 独自基準。WHATWG HTML generator と各製品資料を参考。 | generator や製品ヘッダーの宣言、資産パス、要素属性、配信元から証拠の種類を分け、確度を付ける。 | 競合する版は版未確認。識別子が得られない場合は未確認。管理台帳で有効製品と版を確認する。採点対象外。 |
| `web-framework` フレームワーク | 独自基準。WHATWG HTML、製品資料を参考。 | 詳細公開モードで、資産パスや製品固有構造、応答宣言からフレームワークを候補表示。 | 矛盾や候補なしは未確認。管理者の構成情報で確認する。採点対象外。 |
| `wp-themes` WordPressテーマ | 独自基準。WordPress公式 ver 引数を参考。 | 同一オリジンの wp-content/themes の公開参照。ver はキャッシュ更新の情報としても使われるため、テーマ版は候補のみ。 | 参照なし・競合・本文取得不可では有効テーマや版は未確認。管理画面・構成台帳で照合。採点対象外。 |
| `wp-plugins` WordPressプラグイン | 独自基準。WordPress公式の ver 引数とプラグイン管理を参考。 | 同一オリジンの wp-content/plugins、製品固有の宣言・構造、ver を候補として扱う。 | 導入・有効化・実際の版は管理画面で確認する。版に根拠がない場合は未確認。採点対象外。 |
| `js-inventory` JavaScript版の手がかり | 独自基準。WHATWG HTML §4.12.1、Retire.js を参考。 | ファイル名、固定された対応CDNパス、同一オリジンの既知パスの ver を推定根拠とする。同一資産の競合を除外。 | 一般公開診断で資産本文は取得しない。版の確定には管理台帳・ロックファイル、承認済みファイルの根拠が必要。採点対象外。 |
| `server-software` サーバー公開表記 | 独自基準。RFC 9110 §10.2.4 を参考。 | Server、X-Powered-By、製品固有応答の候補。Server は任意の公開表記で、数値の版や製品は応答が示す候補。 | 表記なしでも構成や安全性は未確認。構成台帳を優先する。採点対象外。 |
| `delivery-infrastructure` CDN・配信情報 | 独自基準。RFC 9110 §10.2.4 とベンダー資料を参考。 | 詳細公開モードで既知のCDN・プロキシ・ホスティングのヘッダーを分類。 | 実サーバーや全経路は未確認。管理者の配信構成で照合する。採点対象外。 |

`cve-correlation` は製品・版から照合する項目で、判定詳細は脆弱性情報の監査を参照。版候補を観測しても、現地の悪用可能性や脆弱性の存在を確定しない。
