# Securi spec-v3 vs 実装 差分マトリクス（実装waveのマスタ文書）

- 対象仕様: [securi-spec-v3/securi-spec-v3/](../securi-spec-v3/securi-spec-v3/) 12ファイル（01〜11 + README、版3.0草案 2026-12-13）
- ベースライン: [THREE-TIER-AUDIT.md](THREE-TIER-AUDIT.md)（コード証拠のみ、ライブホストの環境変数値は未検証）
- 実装対象: `poc/` Web経路を主対象。CLI/Labのみの経路は明記する。`web-check/`、`http-observatory/`、`WhatWeb/`、`retire.js/` ツリー自体は対象外で、呼び出し有無で判定する
- 判定語: `implemented`（既定の出荷定義で到達可能かつ仕様どおり） / `partial`（実装はあるが既定off・データ依存・意味の狭まり・層のずれあり） / `missing`（到達可能な実装なし） / `contradicts-current`（仕様は現行挙動の逆を要求し、現行を直す必要がある）
- 行番号は監査時点の作業ツリー。コード変更後に再確認すること。テストの合格/不合格は本書では判定しない（静的証拠のみ）

## 0. ハイライト（実装前に決める4点）

### 0.1 判定状態の語彙ギャップ（最重要の意味差分）

仕様04は6状態を要求する: `OBSERVED_OK` / `REVIEW` / `CONFIRMED` / `UNKNOWN` / `NOT_APPLICABLE` / `NOT_RUN`。

現行Webの正規状態は5値である: `observed` / `missing` / `review` / `unconfirmed` / `not-applicable`（[web-score.mjs](../poc/src/web-score.mjs:66)）。対応は次のとおりで、単純な改名では済まない。

| 仕様04 | 現行 | 差分の本質 |
|---|---|---|
| OBSERVED_OK 確認済み | `observed` 設定を確認 | 近い。ただし現行は「ヘッダー不在を観測した」詳細行や棚卸し手がかりにも `observed` を使うため、「期待条件を満たした」ことと区別できない（[web-detailed-response.mjs](../poc/src/web-detailed-response.mjs:128)） |
| REVIEW 要確認 | `review` 管理者による確認が必要 | 存在する。ただし現行の `missing`（設定なし、0点）側に候補所見が混ざる余地があり、仕様の「証拠不足は原則REVIEWかUNKNOWN」と衝突する箇所がある |
| CONFIRMED 問題を確認 | （なし） | **欠落**。現行 `missing` は「この応答に無かった」事実であり、仕様のCONFIRMED（十分な証拠で問題条件を確認）とは別概念。現行はREVIEWとCONFIRMEDを `missing` / `review` の2値に圧縮している |
| UNKNOWN 未確認 | `unconfirmed` ＋別名 `unverified` | 意味は一致するが綴りが2系統あり、正規化で寄せている（[web-score.mjs](../poc/src/web-score.mjs:70)、[web-score.mjs](../poc/src/web-score.mjs:105)）。生成側は `unverified` が多数。移行時にどちらを正にするか決める必要がある |
| NOT_APPLICABLE 対象外 | `not-applicable` 対象外 | ほぼ一致する |
| NOT_RUN 未実施 | （なし） | **欠落**。プラン外・権限外・停止・予算超過は、現行では (a) 簡易投影で withheld として消える、(b) 未確認行 `unverified` / `unconfirmed` として描かれる、のどちらかになる。理由（プラン外か失敗か）を状態から区別できない（[web-mode-projection.mjs](../poc/src/web-mode-projection.mjs:13)、[web-audit.mjs](../poc/src/web-audit.mjs:46)） |

付随する独立軸の不足も大きい。仕様は重要度（重大・高・中・低・情報）、証拠信頼度（高・中・低）、状態を独立させる。現行Webチェックは原則として状態＋派生優先度P1〜P3（[web-score.mjs](../poc/src/web-score.mjs:206)）しか持たず、severity / confidence は例外行（ワイルドカードCORS、デバッグ情報開示）にしか付かない（[web-detailed-response.mjs](../poc/src/web-detailed-response.mjs:119)、[web-signals.mjs](../poc/src/web-signals.mjs:1225)）。共通所見型 [web-finding-types.mjs](../poc/src/web-finding-types.mjs:16) は分類8区分・深刻度・信頼度を持つが、これはドラフト型でありWebチェックの状態とは配線されていない。

結論: `implemented` と数えられるのは REVIEW / NOT_APPLICABLE の2状態だけである。OBSERVED_OK は部分一致、UNKNOWN は部分一致（綴りの統一が必要）、CONFIRMED と NOT_RUN は `missing` である。実装waveでは「状態を足す」だけでなく、`missing` の意味を RESPONSE-ABSENT / REVIEW / CONFIRMED に分解し直す設計判断が必要である。

### 0.2 カバー率の分母定義の差分

仕様08: 分母 = 対象かつ実行許可されたチェック。対象外は分母から除外し、未確認・未実施は分母に残す。適用可否自体が不明なチェックは別表示。分母0は算出不可。件数を併記し計算基準を公開すること。

現行: `coverage.determined = observed + missing + review`、`applicable = total - notApplicable`（[web-score.mjs](../poc/src/web-score.mjs:305)）。表示率は `denominator = mode ? applicable : total` で、明示モード（simple / detailed）があるときだけ分母から対象外を除く（[web-score.mjs](../poc/src/web-score.mjs:904)）。

| 論点 | 仕様08 | 現行 | 判定 |
|---|---|---|---|
| 対象外を分母から除く | 必須 | 明示モード時のみ。モードなし（legacy / verified / 公開限定）は分母=全件で対象外を含む | partial |
| 未確認を分母に残す | 必須 | 残る（applicable に含まれるため一致する） | implemented |
| 未実施（NOT_RUN）を分母に残す | 必須 | 状態自体がないため残らない。投影で消えた行は分母にも入らない | missing |
| 実行許可（permitted）で分母を切る | 分母=applicableかつpermitted | 許可の概念が分母計算に入らない。簡易時は投影後の表示行だけが母数になる | missing |
| 適用可否不明を別表示 | 必須 | なし。`unverified` と `unconfirmed` が混在し（正規化で一本化）、適用不明だけを分ける表示はない | missing |
| 分母0の扱い | 算出不可 | 文字列「集計対象なし」を出す（[web-score.mjs](../poc/src/web-score.mjs:906)）。数値にせず不可と明示する点は合うが、状態コードとしては未整備 | partial |
| 件数併記・基準公開 | 必須 | `coverageLine` に件数を出す（[web-score.mjs](../poc/src/web-score.mjs:907)）。FAQ文にも定義がある（[web-ui.mjs](../poc/src/web-ui.mjs:305)） | implemented |

なお型 [web-types.mjs](../poc/src/web-types.mjs:195) の Coverage は `eligible / attempted / evaluated / unknown / excluded / reasons` を持つが、実行時レポートの `summary.coverage` 形状とは別物であり、表示は後者を使っている。2つの coverage 概念が併存すること自体が差分の原因である。

### 0.3 PDFのプラン別バリアント

仕様01/08: 簡易=簡易、詳細=詳細、本格=専門版の3バリアント。

現行: PDFは `renderAuditPdf(report, {audience})` の単一生成器で、画面・HTML・PDFは同一表示モデル `buildAuditReportModel` を共有する（[web-report.mjs](../poc/src/web-report.mjs:924)、[web-score.mjs](../poc/src/web-score.mjs:874)）。簡易/詳細の区別は比較表の文言（[web-mode-comparison.mjs](../poc/src/web-mode-comparison.mjs:15)、公開版は [web-mode-comparison.mjs](../poc/src/web-mode-comparison.mjs:30)）と、投影による項目数の差であって、生成器の分岐ではない。本格の専門版は存在しない。

判定: 簡易・詳細の「同じモデルから出す」原則は `implemented`。ただし比較表が約束する簡易版/詳細版の情報量差は、実際には投影と既定offステージの有無で決まるため `partial`。専門版は `missing`。またPDFはジョブ完了時にメモリへ生成して保持する方式であり（[web-audit-routes.mjs](../poc/src/web-audit-routes.mjs:263)）、仕様の「結果スナップショットから生成」とは生成時点がずれる（同一モデル共有のため内容の一致は保たれるが、再生成・版固定の形跡はない）。

### 0.4 総合点の方針

仕様01/08/README: 一般公開資産では総合点・サイト安全ランクを表示しない。運営元サイトの既存採点は対象を分離し、独自基準・適用・重み・除外・基準版を明示すること。

現行はこの方針にほぼ沿っている。公開検索（publicLookup）では総合点を付けず項目別表示に切り替える（[web-score.mjs](../poc/src/web-score.mjs:458)、[web-ui.mjs](../poc/src/web-ui.mjs:403)、[web-ui.mjs](../poc/src/web-ui.mjs:409)）。運営元（internal）では総合等級・総合点を表示するが、基準版・配点・除外規則を `WEB_SCORE_METHOD` に明文化している（[web-score.mjs](../poc/src/web-score.mjs:6)）。

残る差分は2点ある。第一に、UIの主ボタンが全モードで「無料で点検する」であり（[web-ui.mjs](../poc/src/web-ui.mjs:269)）、仕様07のプラン別ボタン文言（簡易=無料で点検する、詳細=詳細診断を開始、本格=診断権限を確認する）とは一致しない。第二に、総合点なしの扱いが `publicLookup` フラグ依存であり、登録済み簡易/詳細でも必須分野が欠ければ「判定不能」として総合を止める（[web-score.mjs](../poc/src/web-score.mjs:451)）。これは仕様の「一般公開資産では付けない」とは別の条件であり、対象の切り分けとして文書化されていない。判定自体は `partial`（方針は合うが適用条件の説明がコードと文言で一致しない）。

### 0.5 総括カウント（目安）

§02カタログ29行は、厳密一致で `implemented` が大半を占めるが、既定offの詳細ステージに依存する行は `partial` が多い。本格（V-01 / V-02）は `missing`。§06の状態遷移とデータモデルは現行形状と大きくずれるため、移行計画なしに置換できない。§03の通信制御は現行が最良実装の部類に入る一方、許可レコードの enforce（実行時再評価）は部分的にしか効いていない。

## 01 サービス・診断プラン（[01-product-and-plans.md](../securi-spec-v3/securi-spec-v3/01-product-and-plans.md)）

| 仕様要求 | 現在 | 判定 | 根拠 |
|---|---|---|---|
| 利用者は非IT担当者と制作会社の2読者 | 経営者向け要約＋項目別証拠の2層表示はある。ただし3プランの読者切分けは文言レベル | partial | [web-score.mjs](../poc/src/web-score.mjs:954)、[web-ui.mjs](../poc/src/web-ui.mjs:301) |
| 診断は侵入試験・安全性保証・規格認証ではないと明示 | 免責文言あり | implemented | [web-score.mjs](../poc/src/web-score.mjs:324)、[web-score.mjs](../poc/src/web-score.mjs:27) |
| プランは簡易BASIC / 詳細DETAIL / 本格VERIFIEDの3段階をサーバー側で定義 | Webは `simple` / `detailed` の2値のみ。本格に相当する値なし。派生値（public / verified等）は別語彙 | contradicts-current | [web-ui.mjs](../poc/src/web-ui.mjs:211)、[web-audit-routes.mjs](../poc/src/web-audit-routes.mjs:16)、[web-types.mjs](../poc/src/web-types.mjs:65) |
| 簡易の対象は許可された公開ルート | 公開検索時はルート限定。登録済み時は許可リストのルート | implemented | [web-passive.mjs](../poc/src/web-passive.mjs:57)、[web-audit-routes.mjs](../poc/src/web-audit-routes.mjs:332) |
| 詳細の対象は原則公開ルート、拡張取得は承認時のみ | 詳細でも原則ルート。資産取得は詳細時のみ許可リスト内同一ホストに限る | partial | [web-audit.mjs](../poc/src/web-audit.mjs:71)、[web-audit.mjs](../poc/src/web-audit.mjs:570) |
| 本格の対象は権限確認を厳格に済ませた資産 | 本格というモードが存在しない。最も近いのはDNS TXT確認済みの `verified`（TXT証明＋完全パイプライン）であり、本格とは別物 | missing | [web-audit-routes.mjs](../poc/src/web-audit-routes.mjs:241)、[web-audit.mjs](../poc/src/web-audit.mjs:383) |
| ブラウザー実行は一般公開ではなし。本格のみ隔離実行を別承認で可 | 一般公開では実行しない。再生は保存素材のオフライン再生でありライブ実行ではない | implemented | [web-audit.mjs](../poc/src/web-audit.mjs:678)、[web-score.mjs](../poc/src/web-score.mjs:962) |
| 外部資産本体は簡易・詳細では取得しない | 公開詳細では同一ホスト参照の資産（最大4件）を取る。外部オリジン本体は取らない。文言「取得しない」と実装はおおむね一致するが、同一ホスト取得の有無が比較表とずれる | partial | [web-audit.mjs](../poc/src/web-audit.mjs:75)、[web-mode-comparison.mjs](../poc/src/web-mode-comparison.mjs:32) |
| 認証後ページは初期リリース対象外 | 対象外で一致する | implemented | [web-ui.mjs](../poc/src/web-ui.mjs:343) |
| 下層ページ: 簡易なし、詳細は初期値なしで許可＋機能検証が前提 | 簡易はなし。詳細のクロールは実装済みだが既定off。ただし画面の範囲文は「下層ページは範囲外」と断定しており、コードと文言が矛盾する | contradicts-current | [web-crawl.mjs](../poc/src/web-crawl.mjs:2)、[web-ui.mjs](../poc/src/web-ui.mjs:349)、[portfolio.mjs](../poc/bin/portfolio.mjs:463) |
| PDF: 簡易=簡易、詳細=詳細、本格=専門版 | 生成器は単一。差は投影項目数と文言のみ。本格版なし | partial | [web-report.mjs](../poc/src/web-report.mjs:924)、[web-mode-comparison.mjs](../poc/src/web-mode-comparison.mjs:15) |
| 総合点は全プランなし（一般公開資産） | 公開検索ではなし。運営元では総合等級あり（次行参照） | partial | [web-score.mjs](../poc/src/web-score.mjs:458)、[web-ui.mjs](../poc/src/web-ui.mjs:409) |
| 運営元サイトの既存採点は対象を厳格分離し基準を明示 | 基準版・配点・除外を明文化。分離は audience / publicLookup で実施 | implemented | [web-score.mjs](../poc/src/web-score.mjs:6)、[web-score.mjs](../poc/src/web-score.mjs:877) |
| 公開画面の「トップページのみ」と「詳細では下層も確認」の矛盾を解消 | 未解消。範囲文はルート限定、クロール実装は存在する | contradicts-current | [web-ui.mjs](../poc/src/web-ui.mjs:348)、[web-crawl.mjs](../poc/src/web-crawl.mjs:175) |
| 招待制・ログイン必須を尊重。登録不要は権限確認不要を意味しない | 招待制文言あり。ログイン必須はサーバー側Basic/IAPゲート。登録不要の注記は公開補足にある | partial | [web-ui.mjs](../poc/src/web-ui.mjs:312)、[THREE-TIER-AUDIT.md](THREE-TIER-AUDIT.md:205) |
| 簡易・詳細は利用者に権限を確認。本格は自己申告のみでは開始不可 | 簡易=チェック同意、詳細=証明済み記録を要求（同意台帳が有効な場合のみ）。台帳が無効だと詳細ゲート自体が無効化される | partial | [web-audit-routes.mjs](../poc/src/web-audit-routes.mjs:384)、[portfolio.mjs](../poc/bin/portfolio.mjs:451) |
| 一般利用者・承認済み診断担当者・管理者を分離 | 役割分離の型はない。所有者はジョブの `owner` 文字列で判定するのみ | missing | [web-audit-routes.mjs](../poc/src/web-audit-routes.mjs:208) |
| 本格は審査済み機能単位で段階開放。未実装なら準備中か非表示 | UIに本格の入口自体がないため非表示に相当する。ただし「準備中」表示もない | partial | [web-ui.mjs](../poc/src/web-ui.mjs:213) |
| 基本無料を維持。詳細・本格の価格・回数・時間は保証しない | 無料の断定は基本に限らず全般に書かれている。所要時間の目安は数秒〜十数秒と固定文言がある | partial | [web-ui.mjs](../poc/src/web-ui.mjs:301)、[web-ui.mjs](../poc/src/web-ui.mjs:8) |
| 項目数はサイト依存。24/51は実測例としてのみ扱う | 実測例として注記あり（良い）。ただし比較表の固定○―表が項目数の代替印象を与える | partial | [web-ui.mjs](../poc/src/web-ui.mjs:235) |

## 02 診断項目カタログ（[02-check-catalog.md](../securi-spec-v3/securi-spec-v3/02-check-catalog.md)）

前提: 仕様の恒久ID（NET-01等）は現行コードに存在しない。現行IDは `https-redirect`、`tls-certificate`、`hsts` 等の小文字スラッグであり、チェックレジストリとしての一元表もない。判定は「仕様ID → 現行スラッグ」への読み替えで下す。カタログ台帳（対象プラン・取得方法・権限・適用条件・成功/未確認条件・証拠・参照・改善例・制限・テストを1行に持つ表）は存在しないため、全行で台帳面は `missing` を含む。

| 仕様ID / 項目 | 仕様のプラン | 現行スラッグと到達性 | 判定 | 根拠 |
|---|---|---|---|---|
| NET-01 HTTPS到達・リダイレクト | B/D/V | `https-redirect` ＋ `head-response` ＋ `tls-certificate` に分散。公開限定時は転送観測を省く分岐あり | partial | [web-passive.mjs](../poc/src/web-passive.mjs:747)、[web-audit.mjs](../poc/src/web-audit.mjs:388) |
| TLS-01 証明書の期限・名前・信頼性 | B/D/V | `tls-certificate`。通常接続で観測した情報に限定する点は一致 | implemented | [web-passive.mjs](../poc/src/web-passive.mjs:790) |
| TLS-02 証明書チェーン追加情報 | D/V | 詳細時の署名アルゴリズム／失効行が該当。チェーン全体の追加情報という形ではない | partial | [web-tls-checks.mjs](../poc/src/web-tls-checks.mjs:264)、[web-audit.mjs](../poc/src/web-audit.mjs:661) |
| TLS-03 失効情報 OCSP/CRL | D条件付き / V条件付き | オフラインCRLは詳細時のみ・ローダ供給時のみ。OCSPステープル行あり。証拠がなければ未確認へ落とす点は一致 | partial | [web-audit.mjs](../poc/src/web-audit.mjs:624)、[web-tls-checks.mjs](../poc/src/web-tls-checks.mjs:307) |
| TLS-04 TLS構成の追加確認 | V条件付き | Web詳細は2回目ハンドシェイク＋交渉済み暗号行まで。総覧スイープはCLI `runTls`（testssl）のみでWebから到達不可 | partial | [web-audit.mjs](../poc/src/web-audit.mjs:637)、[modes.mjs](../poc/src/modes.mjs:655) |
| HDR-01 HSTS | B/D/V | `hsts`。両プランで到達可能。用途配慮は評価文に含まれる | implemented | [web-passive.mjs](../poc/src/web-passive.mjs:847) |
| HDR-02 CSP | B/D/V | `csp`。強制適用とReport-Onlyの区別は詳細行 `csp-report-only` で実施 | implemented | [web-passive.mjs](../poc/src/web-passive.mjs:861)、[web-detailed-response.mjs](../poc/src/web-detailed-response.mjs:100) |
| HDR-03 X-Content-Type-Options | B/D/V | `nosniff` | implemented | [web-passive.mjs](../poc/src/web-passive.mjs:884) |
| HDR-04 フレーム埋込み対策 | B/D/V | 簡易はCSP側の文言のみ。`X-Frame-Options` 行 `frame-options` は詳細のみ。仕様は全プラン○のため簡易が弱い | partial | [web-detailed-response.mjs](../poc/src/web-detailed-response.mjs:73)、[web-mode-policy.mjs](../poc/src/web-mode-policy.mjs:1) |
| HDR-05 Referrer-Policy | B/D/V | `referrer` | implemented | [web-passive.mjs](../poc/src/web-passive.mjs:894) |
| HDR-06 Permissions-Policy | D/V | `permissions-policy`（詳細応答行）。必須と断定しない文言あり | partial | [web-detailed-response.mjs](../poc/src/web-detailed-response.mjs:85)、[web-audit.mjs](../poc/src/web-audit.mjs:676) |
| HDR-07 COOP/COEP/CORP | D/V | `cross-origin-opener` / `cross-origin-embedder` / `cross-origin-resource`（詳細応答行） | partial | [web-detailed-response.mjs](../poc/src/web-detailed-response.mjs:77) |
| HDR-08 CORS関連ヘッダー | 観測 / 観測 / 条件付き | `declared-cors`（詳細応答行）。観測だけで断定しない点は一致（ワイルドカードは候補行止まり） | partial | [web-detailed-response.mjs](../poc/src/web-detailed-response.mjs:91) |
| CK-01 Secure/HttpOnly/SameSite | B/D/V | `cookie-flags`。未発行は対象外、用途不明は確認候補として扱う点は一致。簡易にも含まれる | implemented | [web-passive.mjs](../poc/src/web-passive.mjs:395)、[web-passive.mjs](../poc/src/web-passive.mjs:412) |
| HTML-01 Mixed Content静的参照 | B一部 / D/V | `mixed-content`（簡易にも含まれる）＋ `mixed-content-extra`。ブラウザー挙動と区別する文言あり | implemented | [web-signals.mjs](../poc/src/web-signals.mjs:756)、[web-dynamic.mjs](../poc/src/web-dynamic.mjs:567) |
| HTML-02 外部スクリプト参照・SRI | D/V | `external-scripts` は簡易にも含まれるが本体は取らない。SRI行 `sri-coverage` は詳細側の静的解析に依存 | partial | [web-signals.mjs](../poc/src/web-signals.mjs:749)、[web-dynamic.mjs](../poc/src/web-dynamic.mjs:552) |
| SW-01 CMS・フレームワーク手がかり | B/D/V | `cms` / `web-framework` / `wp-themes` / `wp-plugins`。確定と推定を分ける表示あり。ただし孤児モジュール `web-cms-*` は未配線 | partial | [web-signals.mjs](../poc/src/web-signals.mjs:715)、[web-signals.mjs](../poc/src/web-signals.mjs:984) |
| SW-02 JSライブラリ・版情報 | B/D/V | `js-inventory`。ファイル名だけの版推定は低確度として表示する点は一致 | implemented | [web-signals.mjs](../poc/src/web-signals.mjs:742)、[web-score.mjs](../poc/src/web-score.mjs:554) |
| SW-03 サーバー技術の公開情報 | B/D/V | `server-software` ＋ `delivery-infrastructure`。偽装・中継への注意文言あり | implemented | [web-signals.mjs](../poc/src/web-signals.mjs:971) |
| DNS-01 A/AAAA/CNAME/MX/NS | B/D/V | 行としては MX / CAA のみ。A/AAAAは接続先解決に使うのみで診断行にならない。CNAME/NS行なし | partial | [web-dns.mjs](../poc/src/web-dns.mjs:50)、[web-passive.mjs](../poc/src/web-passive.mjs:96) |
| DNS-02 SPF/DMARC | B/D/V | `spf` / `dmarc`。登録ドメインと対象ホストの区別は実装にある | implemented | [web-mail.mjs](../poc/src/web-mail.mjs:485) |
| DNS-03 DKIM | 全プラン条件付き | `dkim` / `dkim-1..3`。セレクター不明なら未確認へ落とす点は一致 | implemented | [web-mail.mjs](../poc/src/web-mail.mjs:500) |
| DNS-04 DNSSEC関連情報 | D/V | `dns-dnssec` は簡易にも含まれる。検証はunbound有効時のみ（運営元非公開経路） | partial | [web-dns.mjs](../poc/src/web-dns.mjs:141)、[web-audit.mjs](../poc/src/web-audit.mjs:377) |
| INT-01 CVE照合 | B/D/V | `cve-correlation` ＋ `product-cve-correlation`。製品・版・影響範囲の分離は部品単位で実施。データファイル無しでは未確認 | partial | [web-advisories.mjs](../poc/src/web-advisories.mjs:920)、[web-product-advisories.mjs](../poc/src/web-product-advisories.mjs:70) |
| INT-02 CISA KEV照合 | B/D/V | `kev-correlation`。外部提示時は除外される。悪用記録と侵害の区別文言あり | partial | [web-advisories.mjs](../poc/src/web-advisories.mjs:1079)、[web-score.mjs](../poc/src/web-score.mjs:884) |
| INT-03 EOL照合 | B/D/V | `eol`。ベンダー版・保守条件の区別は行の文言に含まれる。データ依存 | partial | [web-eol.mjs](../poc/src/web-eol.mjs:164) |
| INT-04 公開評判データ | B/D/V | `blacklist` / `blacklist-feodo` / `blacklist-carpathian`。未掲載を安全としない文言あり。データ依存 | partial | [web-reputation.mjs](../poc/src/web-reputation.mjs:113) |
| V-01 承認済みの構成確認 | V条件付き | Web経路に存在しない。CLI `runInternal` はTrivyのfsスキャンであり構成確認とは別物 | missing | [modes.mjs](../poc/src/modes.mjs:965) |
| V-02 認可済み非破壊的検証 | V条件付き | Lab `runDetailLab` のみ。loopback完全一致以外に到達不可 | missing | [modes.mjs](../poc/src/modes.mjs:801)、[policy.mjs](../poc/src/policy.mjs:96) |

## 03 診断権限・安全制御（[03-permission-and-safety.md](../securi-spec-v3/securi-spec-v3/03-permission-and-safety.md)）

| 仕様要求 | 現在 | 判定 | 根拠 |
|---|---|---|---|
| 手順1 ログイン済み利用者が対象とプランを入力 | ログインゲートあり。プランはフォーム値 | partial | [web-audit-routes.mjs](../poc/src/web-audit-routes.mjs:317) |
| 手順2 利用条件・対象・範囲・方法への明示同意 | チェックボックス同意。台帳がある場合のみ記録される | partial | [web-audit-routes.mjs](../poc/src/web-audit-routes.mjs:401)、[web-ui.mjs](../poc/src/web-ui.mjs:267) |
| 手順3 本格はDNS TXTまたはHTTPS検証トークンで管理権限確認。確認手段にも通信制限を適用 | DNS TXT証明は `verified` 向けに存在し、解決に2.5秒上限あり。HTTPSトークン方式なし。本格モード自体がないため手順3は未達 | partial | [web-audit-routes.mjs](../poc/src/web-audit-routes.mjs:161)、[web-audit-routes.mjs](../poc/src/web-audit-routes.mjs:168) |
| 手順4 対象・許可パス・実施可能チェック・時間帯・期限・上限を許可レコードに固定 | 同意レコードはホスト範囲・期限・種別を持つ。許可パス・実施可能チェックID・時間帯・通信上限の欄はない | partial | [web-consent.mjs](../poc/src/web-consent.mjs:311) |
| 手順5 受付時と実行直前・各追加通信前に許可と境界を再評価 | 受付時ゲートと実行時watch（ホスト範囲・期限・取消）あり。ただし種別 `allowedDiagnosisKinds` は実行時に強制しない | partial | [web-audit.mjs](../poc/src/web-audit.mjs:353)、[web-consent-watch.mjs](../poc/src/web-consent-watch.mjs:47) |
| 手順6 取消・期限切れ・異常応答・負荷超過で停止し続行不可 | 取消/期限切れはwatchで中止。負荷超過は429。異常応答時の全停止は個別チェックの未確認化が中心 | partial | [web-audit-routes.mjs](../poc/src/web-audit-routes.mjs:267)、[web-audit-routes.mjs](../poc/src/web-audit-routes.mjs:427) |
| 証明は第三者サービスへの診断権まで保証しない。共有基盤への能動確認は別承認なしでは不可 | 能動確認自体が本番にないため事実上守られている。文言での限定は弱い | partial | [policy.mjs](../poc/src/policy.mjs:96) |
| HTTP/HTTPSのみ。正規化と表示用原文を分離。認証情報付きURL・危険形式・内部宛先を拒否 | HTTPSルート正規形のみ許可。認証情報付きは拒否。IP書き込みも拒否。表示は正規化値のみ | implemented | [web-passive.mjs](../poc/src/web-passive.mjs:13)、[web-passive.mjs](../poc/src/web-passive.mjs:57)、[web-audit-routes.mjs](../poc/src/web-audit-routes.mjs:329) |
| DNS解決後の全候補と実接続先を検査。非公開・loopback・link-local・予約・メタデータを到達不可にしIPv4/IPv6変換を一貫処理 | IPv4全候補を非公開ブロック表で検査し先頭アドレスに固定して接続（pinning）。IPv6は解決も接続もしない設計のため一貫はするが、IPv6-onlyホストは未確認になる | partial | [web-passive.mjs](../poc/src/web-passive.mjs:38)、[web-passive.mjs](../poc/src/web-passive.mjs:102) |
| DNS再解決・接続先変更・リダイレクトの各段階で再検証。範囲外への接続を禁止 | 固定アドレス再利用のため再解決なし。リダイレクト先には接続しない（転送の有無を観測するのみ） | implemented | [web-passive.mjs](../poc/src/web-passive.mjs:745)、[web-passive.mjs](../poc/src/web-passive.mjs:208) |
| ワーカーの直接通信をネットワーク側でも遮断。外部資料更新と診断通信を分離 | Sakura egress（iptables）でメタデータ帯域と自IPを遮断。資料同期はファイル投入であり診断通信と分離。ただしCloud Runイメージ側のネットワーク遮断はデプロイ定義に依存しコードからは未確認 | partial | [install-public-egress.sh](../poc/deploy/sakura/install-public-egress.sh)、[Dockerfile.basic](../poc/deploy/cloud-run/Dockerfile.basic) |
| 時間・リクエスト数・並列数・応答サイズ・リダイレクト数・圧縮展開の上限を強制 | DNS/リクエスト/HTML/資産の制限あり。並列数は単一実行で担保。リダイレクト数は「接続しない」ことで回避。圧縮展開の上限は明示コードを確認できなかった | partial | [web-passive.mjs](../poc/src/web-passive.mjs:14)、[web-audit.mjs](../poc/src/web-audit.mjs:71) |
| ユーザー・対象・全体のレート制限、重複ジョブ抑制、キルスイッチ | 全体は単一実行＋10秒間隔＋最大20ジョブで担保。ユーザー/対象単位の制限とキルスイッチはなし（環境変数で止める運用のみ） | partial | [web-audit-routes.mjs](../poc/src/web-audit-routes.mjs:13)、[web-audit-routes.mjs](../poc/src/web-audit-routes.mjs:221) |
| コマンド文字列に利用者入力を連結しない。引数を型・許可リストで検証し権限と作業領域を制限 | Web経路は子プロセスを呼ばない。CLI/Labは引数配列で固定し対象を検証する | implemented | [stage-engine.mjs](../poc/bin/stage-engine.mjs:21)、[modes.mjs](../poc/src/modes.mjs:764) |
| 不正なHTMLをUIにそのまま描画しない。ログ・PDFにも信頼しない文字列として扱う | エスケープ関数で描画。PDFはUTF-16BE16進で埋め込むため注入面は小さい | implemented | [web-report.mjs](../poc/src/web-report.mjs:7) |
| 各チェックを実行前レビューして許可リストへ登録。未知テンプレート・自動更新定義・外部コールバック・書込みを自動許可しない | チェックはコード内固定であり自動更新の経路がない。ただしレビュー台帳（副作用・負荷・個人情報・停止可能性の記録表）はない | partial | [web-audit.mjs](../poc/src/web-audit.mjs:657) |
| 事故時はジョブと必要に応じて全体を停止し監査情報を保全して管理者が再開判断 | ジョブ失敗時の錯誤表示はある。全体停止の仕組み（キルスイッチ）と再開判断の記録はない | missing | [web-audit-routes.mjs](../poc/src/web-audit-routes.mjs:266) |
| 受入条件: 権限不明・取消・期限切れ・範囲外通信・上限超過のすべてで安全側に停止。理由を記録し内部情報を出さない | 権限なし/取消/期限切れは停止する。範囲外は接続前に拒否する。上限超過は429。内部詳細を出さない点は概ね一致。ただし台帳無効時は権限確認自体が無効化される点が受入条件に反する | partial | [web-audit-routes.mjs](../poc/src/web-audit-routes.mjs:367)、[web-audit-routes.mjs](../poc/src/web-audit-routes.mjs:208) |

## 04 判定・検知精度・エビデンス（[04-detection-and-evidence.md](../securi-spec-v3/securi-spec-v3/04-detection-and-evidence.md)）

| 仕様要求 | 現在 | 判定 | 根拠 |
|---|---|---|---|
| OBSERVED_OK 確認済み | `observed` 設定を確認。詳細行では不在の観測にも使うため期待充足と区別できない | partial | [web-score.mjs](../poc/src/web-score.mjs:66)、[web-detailed-response.mjs](../poc/src/web-detailed-response.mjs:145) |
| REVIEW 要確認 | `review` 管理者による確認が必要 | implemented | [web-score.mjs](../poc/src/web-score.mjs:68) |
| CONFIRMED 問題を確認 | 状態なし。最も近いのは `missing` 設定なしだが、これは応答内不在の事実であり十分な証拠による確定ではない | missing | [web-passive.mjs](../poc/src/web-passive.mjs:954) |
| UNKNOWN 未確認 | `unconfirmed`（表示は未確認）。生成側の `unverified` は別名として寄せる | partial | [web-score.mjs](../poc/src/web-score.mjs:70)、[web-audit.mjs](../poc/src/web-audit.mjs:46) |
| NOT_APPLICABLE 対象外 | `not-applicable` 対象外 | implemented | [web-score.mjs](../poc/src/web-score.mjs:66) |
| NOT_RUN 未実施 | 状態なし。プラン外は投影で消え、予算外は未確認行になる。理由の区別ができない | missing | [web-mode-policy.mjs](../poc/src/web-mode-policy.mjs:10)、[web-check-adapter.mjs](../poc/src/web-check-adapter.mjs:152) |
| 重要度・信頼度・状態を独立させる | Webチェックは状態＋派生P1〜P3のみ。深刻度は例外2行のみ。共通所見型は独立軸を持つが未配線 | partial | [web-score.mjs](../poc/src/web-score.mjs:206)、[web-finding-types.mjs](../poc/src/web-finding-types.mjs:33) |
| CVEの存在だけで侵害・悪用・影響を断定しない。証拠不足は原則REVIEWかUNKNOWN | 候補表示に留める文言はある。ただし `missing` は0点で確定寄りの扱いであり、REVIEW/UNKNOWNへの寄せは行単位で不統一 | partial | [web-score.mjs](../poc/src/web-score.mjs:9)、[web-score.mjs](../poc/src/web-score.mjs:922) |
| 根拠に観測時刻・対象・チェックID/版・プラン・取得方式・最小抜粋・資料名/更新日/URL・理由・信頼度を持つ | 時刻・対象・出典URL・観測値は行に持つ。チェック版（ruleVersion）とプラン版の保持はレポート全体の基準版のみ | partial | [web-passive.mjs](../poc/src/web-passive.mjs:747)、[web-score.mjs](../poc/src/web-score.mjs:7) |
| ヘッダー欠落は当該応答で見つからなかったと言う。サイト全体の未設定を断定しない | 概ね守られている（当該応答の不在として書く） | implemented | [web-passive.mjs](../poc/src/web-passive.mjs:794) |
| Cookie未発行は合否を判定できない。用途不明なら改善候補 | 未発行は対象外。用途不明の扱いは文言あり | implemented | [web-passive.mjs](../poc/src/web-passive.mjs:412) |
| 製品候補・版候補・証拠を個別管理し独立観測を優先、矛盾を隠さない | 部品（components）と検出（detections）を分離。重複矛盾は未確認化して両方を残す | implemented | [web-score.mjs](../poc/src/web-score.mjs:129)、[web-score.mjs](../poc/src/web-score.mjs:526) |
| CVEは同一性・版範囲・設定条件・バックポート・修正有無を分離。条件不明は影響未確定 | 版一致ベースの候補に留め、影響断定を避ける文言あり。バックポート/修正有無の分離はデータ次第 | partial | [web-advisories.mjs](../poc/src/web-advisories.mjs:920) |
| EOLは製品系列・サポート契約・配布元を考慮 | EOL行の文言に条件分岐あり。契約情報は持たない | partial | [web-eol.mjs](../poc/src/web-eol.mjs:164) |
| 公開脅威情報は資料内照合として扱い未掲載≠安全とする | その趣旨の文言あり | implemented | [web-score.mjs](../poc/src/web-score.mjs:921) |
| 外部資料の取得失敗・古さ・利用条件を記録。障害時は未確認とし古い情報を最新扱いしない | 鮮度検査と未確認化あり。利用条件（ライセンス）の記録はデータ同梱のLICENSE保持に依存 | partial | [Dockerfile.basic](../poc/deploy/cloud-run/Dockerfile.basic)、[web-audit.mjs](../poc/src/web-audit.mjs:191) |
| 同一資産・チェック・問題条件・証拠対象で集約し転載を加算しない。相反結果は両方と原因候補を保持 | 同一IDの重複は内容一致時のみ統合し、相違時は未確認＋conflicts保持。独立性の記録はない | partial | [web-score.mjs](../poc/src/web-score.mjs:130) |
| 正解付きテストセットで適合率・再現率・未確認率・誤判定内訳を測定し分母/件数/測定日/条件を提示 | 92テストファイルはあるが、ベンチマーク指標（precision/recall）の一元提示はない。少数例で100%を宣伝しない姿勢は文言上守る | partial | [web-bench-metrics.mjs](../poc/src/web-bench-metrics.mjs:24) |

## 05 アーキテクチャ・OSS・VPS（[05-architecture-and-oss.md](../securi-spec-v3/securi-spec-v3/05-architecture-and-oss.md)）

| 仕様要求 | 現在 | 判定 | 根拠 |
|---|---|---|---|
| 論理構成はUI→認証/API→権限判定→キュー→ワーカー→結果DB→PDF生成で、軽量/重量/資料同期を分離しAPI内で長時間診断を実行しない | 単一HTTPサーバーに統合。診断はリクエストハンドラ内で同期実行（単一飛行）。キューも永続ワーカーもない。資料同期は手動ファイル投入 | contradicts-current | [web-audit-routes.mjs](../poc/src/web-audit-routes.mjs:222)、[web-audit-routes.mjs](../poc/src/web-audit-routes.mjs:158) |
| サーバー側のプラン定義とチェックレジストリを唯一の正とする | プラン定義はフォーム値と分岐条件に分散。チェック一覧は各生成器に散在し、レジストリ表はない | contradicts-current | [web-audit-routes.mjs](../poc/src/web-audit-routes.mjs:326)、[web-mode-policy.mjs](../poc/src/web-mode-policy.mjs:1) |
| ワーカーは許可されたチェックと対象だけを受け付ける。フロントから任意のツール設定を渡せない | フロントからツール設定は渡せない。ただし許可チェックの列挙は許可レコードにない | partial | [web-audit-routes.mjs](../poc/src/web-audit-routes.mjs:247) |
| ジョブIDの冪等性、リース、心拍、再試行制限、失敗キュー、キャンセル | ジョブ記録はメモリMapのみ。冪等キーなし、キャンセル経路なし、再試行/失敗キューなし。リースは再生ブローカー用のみ | missing | [web-audit-routes.mjs](../poc/src/web-audit-routes.mjs:442)、[web-audit-routes.mjs](../poc/src/web-audit-routes.mjs:234) |
| 再試行も元の通信予算と有効期限を超えない。重複を防ぐ | 二重実行は `running` フラグで防ぐが、再実行は新規フォーム送信であり予算の引継ぎはない | partial | [web-audit-routes.mjs](../poc/src/web-audit-routes.mjs:221) |
| 外部資料同期はライセンス・利用制限・キャッシュ・鮮度・有効期限を管理する | 鮮度検査とSHA固定投入はある。ライセンス/利用条件の一元台帳はデータ同梱に依存 | partial | [web-audit.mjs](../poc/src/web-audit.mjs:191)、[Dockerfile.basic](../poc/deploy/cloud-run/Dockerfile.basic) |
| PDF生成はネットワークアクセスを原則禁止し保存済み結果を使う | ネットワークアクセスなしで生成する点は一致。ただし保存済みスナップショットからではなく完了直後のメモリ内レポートから生成する | partial | [web-report.mjs](../poc/src/web-report.mjs:924)、[web-audit-routes.mjs](../poc/src/web-audit-routes.mjs:263) |
| OSS台帳（名称/版/取得元/ライセンス、できること/できないこと、プラン/チェック、NW/権限/副作用、入出力/誤判定/失敗、CPU/RAM/時間/ディスク、更新/停止/rollback、状態）を作成する | 導入済み/未導入の棚卸し文書は存在するが、チェックID紐付けと実測資源量を持つ実行時台帳はない。状態区分（候補/導入/検証/利用可能/停止）もコードにない | partial | [THREE-TIER-AUDIT.md](THREE-TIER-AUDIT.md:298)、[web-check-bridge.mjs](../poc/src/web-check-bridge.mjs:26) |
| 導入していないOSSを実装済みと宣伝しない。既定設定に範囲を委ねず独自制御を適用する | 未導入を未導入と書く姿勢はある（WPScan等）。ただし詳細の既定offステージが宣伝と実態をずらす箇所がある | partial | [render.mjs](../poc/src/render.mjs:183) |
| 1G VPSはWeb/API中心・軽量診断を低並列で開始。2Gでも重量級が安定すると保証しない | 実際は2GBホストで直列実行を前提とし、コンテナ512m制限がある。1Gの害・並列数は未分離 | partial | [securi-public.service](../poc/deploy/sakura/securi-public.service:32) |
| ワーカー単位のメモリ/CPU上限、タイムアウト、キュー長上限、ディスク空き容量チェック | systemd/dockerのメモリ/CPU上限あり。キューはメモリMapの上限（20）で代替。ディスク空き検査はコードにない | partial | [securi-public.service](../poc/deploy/sakura/securi-public.service:32)、[web-audit-routes.mjs](../poc/src/web-audit-routes.mjs:435) |
| 初期実験は同時診断1件から負荷計測し上限は実測後に決める | 同時1件（単一飛行）は実装済み。実測に基づく上限決定の記録は台帳化されていない | partial | [web-audit-routes.mjs](../poc/src/web-audit-routes.mjs:221) |
| OOM時の自動無限再試行は禁止。重い処理は拒否し明確な状態を返す | 再試行自体がないため無限再試行は起きない。拒否時は429と文章で返す | implemented | [web-audit-routes.mjs](../poc/src/web-audit-routes.mjs:427) |
| 別ワーカー（Mac等）は専用認証・暗号化・最小データ・送信元制限・秘密分離・断時停止を前提に検討 | 該当する別ワーカー構成はWeb経路にない。再生ブローカーはloopbackソケット経由 | missing | [web-passive.mjs](../poc/src/web-passive.mjs:1023) |
| 待機時/診断時/PDF時のRSS・CPU・応答時間・OOM・キュー待機を計測し成立した構成のみ採用 | 診断時間の表示はある。RSS/OOM/キュー待機の一元計測はない | partial | [web-score.mjs](../poc/src/web-score.mjs:947) |

## 06 API・データ契約（[06-api-and-data.md](../securi-spec-v3/securi-spec-v3/06-api-and-data.md)）

| 仕様要求 | 現在 | 判定 | 根拠 |
|---|---|---|---|
| API案: GET /api/plans（利用可否と理由を返す） | プラン取得APIなし。利用可否はフォームのdisabled状態とサーバー拒否文で表現 | missing | [web-ui.mjs](../poc/src/web-ui.mjs:222) |
| API案: POST /api/authorizations ＋ GET /api/authorizations/:id | 権限確認はフォームの `challenge` 投稿とDNS TXT表示であり、永続APIはない。同意台帳の記録は内部ストア経由 | missing | [web-audit-routes.mjs](../poc/src/web-audit-routes.mjs:334)、[web-ui.mjs](../poc/src/web-ui.mjs:354) |
| API案: POST /api/diagnoses（同意・許可・予算・プラン） | POST /diagnosis（フォーム）で代替。同意版・予算の指定はない | partial | [web-audit-routes.mjs](../poc/src/web-audit-routes.mjs:312) |
| API案: GET /api/diagnoses/:id（所有者のみ） | GET /results/:id で所有者一致を確認する | implemented | [web-audit-routes.mjs](../poc/src/web-audit-routes.mjs:208) |
| API案: POST /api/diagnoses/:id/cancel | キャンセル経路なし | missing | [web-audit-routes.mjs](../poc/src/web-audit-routes.mjs:212) |
| API案: GET /api/diagnoses/:id/results（所有者または承認済み共有） | 結果はHTMLページ表示のみ。共有の仕組みなし | partial | [web-audit-routes.mjs](../poc/src/web-audit-routes.mjs:300) |
| API案: GET /api/diagnoses/:id/report（同一アクセス制御） | GET /results/:id/report.pdf・report.html で所有者確認あり | implemented | [web-audit-routes.mjs](../poc/src/web-audit-routes.mjs:304) |
| 受付例の target / plan / consentVersion / authorizationId / idempotencyKey をサーバーで検証しチェック選択と予算をサーバー決定 | targetとmodeは検証する。consentVersion / authorizationId / idempotencyKey の欄はなく、予算はモード固定値 | partial | [web-audit-routes.mjs](../poc/src/web-audit-routes.mjs:321)、[web-audit.mjs](../poc/src/web-audit.mjs:71) |
| 状態遷移 QUEUED→RUNNING→COMPLETED/PARTIAL/FAILED/CANCELLED/EXPIRED | 実行時状態は queued / running / completed / failed の4値のみ。型には partial / cancelled があるが経路からは生成されない。EXPIRED は状態ではなく削除（期限切れで404）として扱う | contradicts-current | [web-audit-routes.mjs](../poc/src/web-audit-routes.mjs:265)、[web-types.mjs](../poc/src/web-types.mjs:12)、[web-audit-routes.mjs](../poc/src/web-audit-routes.mjs:208) |
| 権限確認待ちは診断キューと分離する | チャレンジはジョブを作らないため分離は事実上ある | implemented | [web-audit-routes.mjs](../poc/src/web-audit-routes.mjs:335) |
| PARTIALでは未実施・未確認の理由を明示する | PARTIAL状態自体がない。部分的な未確認は行単位で表示するのみ | missing | [web-audit-routes.mjs](../poc/src/web-audit-routes.mjs:265) |
| 終端状態からの再実行は新規ジョブ扱い。取消済みで追加通信しない | 再診断は新規フォーム送信で新規ジョブを作る。取消の概念がない | partial | [web-ui.mjs](../poc/src/web-ui.mjs:376) |
| User: id / role / status | ユーザー型なし。ジョブの `owner` 文字列のみ | missing | [web-audit-routes.mjs](../poc/src/web-audit-routes.mjs:442) |
| TargetAuthorization: id / ownerId / host / allowedPaths / allowedCheckIds / method / validatedAt / expiresAt / revokedAt / limits | ConsentRecordは id相当なし（ストア側付与）・targetHosts・method・期限・取消を持つ。allowedPaths / allowedCheckIds / limits の欄はない | partial | [web-consent.mjs](../poc/src/web-consent.mjs:311) |
| PlanDefinition: key / version / enabled / eligibleRoles / checkIds / limits | 型なし。プラン定義は分散した分岐と定数 | missing | [web-audit-routes.mjs](../poc/src/web-audit-routes.mjs:16) |
| DiagnosisJob: id / userId / canonicalTarget / planVersion / authorizationId / status / timestamps / budget / errorCode | ジョブ記録は id / owner / target / mode / state / expires / consentId。planVersion / budget / errorCode の保持なし。型 ScanJob は state別必須欄を持つが実行時記録とは別 | partial | [web-audit-routes.mjs](../poc/src/web-audit-routes.mjs:442)、[web-types.mjs](../poc/src/web-types.mjs:227) |
| CheckResult: checkId / ruleVersion / applicability / status / severity / confidence / evidenceIds / reason / remediation | 現行行は id / category / title / status / observedValue / evidence / recommendation / verify / source / sourceUrl / scoreable 等。checkId→id、reason→evidence、remediation→recommendation+verify に読み替え可能だが、ruleVersion / applicability / severity / confidence / evidenceIds の欄は行にない（severity/confidence は例外行のみ） | partial | [web-passive.mjs](../poc/src/web-passive.mjs:747)、[web-score.mjs](../poc/src/web-score.mjs:66) |
| Evidence: id / observedAt / resource / method / redactedExcerpt / sourceReference / sourceUpdatedAt | 型Evidenceは id / source / toolVersion / observedAt / digest / redactedSummary。resource / method / sourceUpdatedAt はなく、実行時行は evidence 文字列に埋め込む | partial | [web-types.mjs](../poc/src/web-types.mjs:133) |
| Report: jobId / reportVersion / generatedAt / snapshotId / accessPolicy | レポートはジョブ記録に同居。reportVersion は基準版（methodVersion）のみ。snapshotId / accessPolicy の欄はない | partial | [web-audit-routes.mjs](../poc/src/web-audit-routes.mjs:264)、[web-score.mjs](../poc/src/web-score.mjs:281) |
| AuditEvent: actorId / time / action / targetId / outcome / policyVersion | 拒否ログ（denial）はあるが監査イベント型はない | partial | [web-audit-routes.mjs](../poc/src/web-audit-routes.mjs:270) |
| API品質: 入力検証・認可・CSRF・レート制限・エラーコード・監査・所有者以外拒否。秘密/例外/他者資料を返さない | 入力検証・Origin確認・所有者確認・429はある。構造化エラーコードと監査の型はない。CSRFはOrigin一致で代替 | partial | [web-audit-routes.mjs](../poc/src/web-audit-routes.mjs:146)、[web-audit-routes.mjs](../poc/src/web-audit-routes.mjs:208) |
| 結果スナップショットとPDFの判定ルール版を統一する | 表示モデル共有により一致は保たれる。版は基準版のみでチェック別版はない | partial | [web-score.mjs](../poc/src/web-score.mjs:874) |

## 07 UI/UX・公開文言（[07-ui-ux-and-copy.md](../securi-spec-v3/securi-spec-v3/07-ui-ux-and-copy.md)）

| 仕様要求 | 現在 | 判定 | 根拠 |
|---|---|---|---|
| 見出し案は「自社サイトのセキュリティ設定を点検」 | 同旨の見出しあり（無料で点検を含む） | implemented | [web-ui.mjs](../poc/src/web-ui.mjs:397) |
| URL欄の下に3プランを一つのラジオグループで表示し選択時に範囲・許可・費用・時間を更新する | 2プランのラジオのみ。選択連動の更新はない（静的文言） | contradicts-current | [web-ui.mjs](../poc/src/web-ui.mjs:213) |
| 初期選択は簡易 | 簡易がchecked | implemented | [web-ui.mjs](../poc/src/web-ui.mjs:218) |
| 無料と表示するのは確認済みプランのみ | 全モードで「無料で点検する」ボタン。詳細にも無料を掲示する | contradicts-current | [web-ui.mjs](../poc/src/web-ui.mjs:269)、[web-ui.mjs](../poc/src/web-ui.mjs:301) |
| プラン説明: 簡易=公開ページの基本通信・設定、詳細=証明書や読み込み先の追加確認 | 概ね同旨 | implemented | [web-ui.mjs](../poc/src/web-ui.mjs:219)、[web-ui.mjs](../poc/src/web-ui.mjs:223) |
| ボタン: 簡易=無料で点検する、詳細=詳細診断を開始、本格=診断権限を確認する | 単一ボタン「無料で点検する」。本格ボタンなし。DNS確認ボタンは公開チェック時のみ別枠 | contradicts-current | [web-ui.mjs](../poc/src/web-ui.mjs:269)、[web-ui.mjs](../poc/src/web-ui.mjs:271) |
| 未提供プランは準備中表示か非表示 | 本格は非表示（入口なし）。準備中表示はない | partial | [web-ui.mjs](../poc/src/web-ui.mjs:213) |
| 本格は権限確認前に診断ボタンを有効化しない | 本格ボタン自体がないため守られる（消極的一致） | implemented | [web-ui.mjs](../poc/src/web-ui.mjs:213) |
| 簡易/詳細の同意文（管理・許可サイトであること、確認範囲、データ取扱い） | 管理・許可の同意チェックはある。範囲と取扱いの同意はフッター文に分離 | partial | [web-ui.mjs](../poc/src/web-ui.mjs:267)、[web-ui.mjs](../poc/src/web-ui.mjs:313) |
| URLミス・対象外・権限不足・混雑・停止を明確に表示 | 各種の拒否文はある。「停止」の表示区分は failed に混在する | partial | [web-audit-routes.mjs](../poc/src/web-audit-routes.mjs:429)、[web-ui.mjs](../poc/src/web-ui.mjs:318) |
| 状態表示は待機→確認中→完了/一部完了/失敗/取消。根拠のない進捗率や固定時間を表示しない | 待機/実行中/完了/失敗の表示はあり。一部完了と取消の区分はなし。固定時間の目安は数秒〜十数秒と明示する | partial | [web-ui.mjs](../poc/src/web-ui.mjs:331)、[web-ui.mjs](../poc/src/web-ui.mjs:8) |
| カバー率の表示時は判定できた割合と分母を説明しサイト全体の網羅率ではないと明示 | 分母説明あり。詳細は§08参照 | partial | [web-ui.mjs](../poc/src/web-ui.mjs:305)、[web-score.mjs](../poc/src/web-score.mjs:907) |
| 結果画面の上部に対象・日時・プラン・診断範囲・実行状態を表示し、優先事項・確認済み・未確認・対象外を区分する | 対象・日時・モード・範囲は meta にある。区分表示は優先度カードと状態カードで行う | implemented | [web-score.mjs](../poc/src/web-score.mjs:943)、[web-score.mjs](../poc/src/web-score.mjs:971) |
| 各項目は概要・理由・観測証拠・改善方法・出典を展開可能にする | 折りたたみ詳細に行はある（観測値・根拠・基準・改善・再確認・出典） | implemented | [web-score.mjs](../poc/src/web-score.mjs:676) |
| 見出しは「被害なし」ではなく「今回の診断で観測できた内容」。未確認の侵害・不正利用を断定しない | 断定しない文言を徹底する。観測できた範囲を示す | implemented | [web-score.mjs](../poc/src/web-score.mjs:337) |
| トップ・フォーム・比較表・サンプル・FAQ・範囲・利用条件・データ取扱い・PDFで同一プラン定義を使う | 定義の一元化がないため文言のずれが残る（下層ページ、無料、PDF版など） | contradicts-current | [web-ui.mjs](../poc/src/web-ui.mjs:349)、[web-mode-comparison.mjs](../poc/src/web-mode-comparison.mjs:15) |
| 「公開ルートのみ」と「下層ページも確認」の矛盾は最優先で解消する | 未解消（01と重複） | contradicts-current | [web-ui.mjs](../poc/src/web-ui.mjs:348) |
| サンプルは実測/架空の区別、日時、対象、対応ルール版を明示する | example.com実測例と日付はある。ルール版の対応表示はない | partial | [web-ui.mjs](../poc/src/web-ui.mjs:235)、[web-ui.mjs](../poc/src/web-ui.mjs:279) |
| アクセシビリティ: キーボード選択、明示ラベル、フォーカス、エラー理由、色に依存しない表示、読み上げ、モバイル/長いドメイン確認 | ラジオとラベル、色以外の状態名表示、進捗のaria属性はある。長いドメインの検証記録はテスト側に依存 | partial | [web-ui.mjs](../poc/src/web-ui.mjs:213)、[web-ui.mjs](../poc/src/web-ui.mjs:331) |

## 08 評価とPDFレポート（[08-report-and-scoring.md](../securi-spec-v3/securi-spec-v3/08-report-and-scoring.md)）

| 仕様要求 | 現在 | 判定 | 根拠 |
|---|---|---|---|
| 方針: 一般公開資産では総合点や安全ランクを表示しない。運営元採点は対象分離・独自基準・適用・重み・除外・基準版を明示し安全性保証に使わない | 公開検索では総合なし。運営元では基準版・配点・除外を明示。「重み」は項目数比例である旨を明記 | implemented | [web-score.mjs](../poc/src/web-score.mjs:14)、[web-score.mjs](../poc/src/web-score.mjs:458) |
| 内容1 経営者向け要約（対象・日付・範囲・重要確認事項・制作会社への依頼） | 要約カードと優先対応の表示あり | implemented | [web-score.mjs](../poc/src/web-score.mjs:954) |
| 内容2 項目別結果（状態・重要度・信頼度・影響条件・証拠・出典） | 状態・証拠・出典はある。重要度はP1〜P3派生、信頼度は推定群の表示に留まる | partial | [web-score.mjs](../poc/src/web-score.mjs:331)、[web-score.mjs](../poc/src/web-score.mjs:342) |
| 内容3 未確認・対象外・異常終了の理由と追加確認方法 | 未確認/対象外の分離表示と追加確認方法あり。異常終了は失敗画面で案内 | implemented | [web-score.mjs](../poc/src/web-score.mjs:992)、[web-ui.mjs](../poc/src/web-ui.mjs:318) |
| 内容4 改善計画（優先度・具体的対応・影響確認・修正後再検証・判断事項） | 優先度・対応・再確認方法はある。影響確認と判断事項の独立節はない | partial | [web-score.mjs](../poc/src/web-score.mjs:676) |
| 内容5 診断方法・制限（プラン・ルール版・通信範囲・参照資料・免責・必要に応じ承認範囲） | 方法・制限・参照・免責はある。承認範囲の表示は本格に相当する情報がない | partial | [web-score.mjs](../poc/src/web-score.mjs:999) |
| 簡易: 要約中心で重要項目・未確認・制限を掲載 | 投影により簡易はsubset表示。簡易PDFの生成分岐はない | partial | [web-mode-policy.mjs](../poc/src/web-mode-policy.mjs:1) |
| 詳細: チェック一覧・出典と証拠・追加確認の条件を掲載 | 詳細時のみ追加行が増える。既定offステージでは一覧が薄くなる | partial | [web-audit.mjs](../poc/src/web-audit.mjs:661) |
| 本格: 承認範囲・検証状態・専門家根拠・再確認条件・停止/除外事項を掲載。機密証拠は限定アクセスとマスキング | 本格レポートなし | missing | [web-report.mjs](../poc/src/web-report.mjs:924) |
| 表示例の factual / impact / request / limit の4部構成を守る | CSP例のような4部はサンプル文に近い形で存在する。一般の行は理由/影響/改善/制限に分かれる | partial | [web-ui.mjs](../poc/src/web-ui.mjs:281)、[web-score.mjs](../poc/src/web-score.mjs:346) |
| カバー率: 分母=対象かつ実行許可。対象外は除外、未確認・未実施は分母に残す。適用不明は別表示。分母0は算出不可。件数併記と基準公開 | §0.2参照。モードなし時は対象外を分母に含み、許可と未実施と適用不明の区分がない | partial | [web-score.mjs](../poc/src/web-score.mjs:904)、[web-score.mjs](../poc/src/web-score.mjs:305) |
| PDF品質: 同一スナップショットから生成し内容を変化させない | 画面/HTML/PDFは同一表示モデルを共有する。ただし生成は完了直後のメモリ内処理でありスナップショット保存ではない | partial | [web-score.mjs](../poc/src/web-score.mjs:874) |
| PDF品質: 日本語フォント・長いURL・改ページ・表はみ出し・マスキング・アクセス制御を検証 | UniJISフォント埋込とToUnicode写像あり。折返し計算あり。アクセスは所有者ゲート。検証記録はテストに依存 | partial | [web-report.mjs](../poc/src/web-report.mjs:945) |
| URLを経由したPDF生成時の外部ファイル取得を防ぐ | PDF生成に外部取得はない | implemented | [web-report.mjs](../poc/src/web-report.mjs:924) |
| 検知件数やCVE件数を誇張しない | 件数表示はある。誇張を防ぐ文言（候補であること）はある | implemented | [web-score.mjs](../poc/src/web-score.mjs:922) |

## 09 プライバシー・運用・監査（[09-privacy-and-operations.md](../securi-spec-v3/securi-spec-v3/09-privacy-and-operations.md)）

| 仕様要求 | 現在 | 判定 | 根拠 |
|---|---|---|---|
| 取得対象をURL・最小抜粋・DNS・証明書・照合資料・ジョブ/権限記録に限定し、秘密・トークン・Cookie値・個人情報を除去して属性と根拠のみ保持 | Cookie名値や属性値は表示しない方針がコードの文言にある。保持対象はメモリ内ジョブ記録が中心で、DB保存はない | partial | [web-passive.mjs](../poc/src/web-passive.mjs:432)、[web-audit-routes.mjs](../poc/src/web-audit-routes.mjs:158) |
| ログに生の秘密や全文HTMLを保存しない | 全文HTMLをレポートに載せない設計。ログ保持のコードは同意拒否ログのみを目視確認 | partial | [web-passive.mjs](../poc/src/web-passive.mjs:984) |
| 同意・取得項目・目的・共有先・保持期間・削除手順を文言と実装で一致させる | 保持30分の文言と実装は一致する。共有先と削除手順の明記は弱い | partial | [web-ui.mjs](../poc/src/web-ui.mjs:314)、[web-audit-routes.mjs](../poc/src/web-audit-routes.mjs:15) |
| 要決定: 結果・PDFの保持期間（運営者承認。未決定のまま公開しない） | 30分で公開されている。承認の記録はコードからは確認できない | partial | [web-ui.mjs](../poc/src/web-ui.mjs:314) |
| 要決定: 一時データは完了/取消時に速やかに削除し異常終了も回収 | 期限切れで記録を消す。取消の概念がないため取消時削除は該当なし | partial | [web-audit-routes.mjs](../poc/src/web-audit-routes.mjs:432) |
| 要決定: 監査ログ保持（運営者承認） | 拒否ログの保持期間の定めはコードに見えない | missing | [web-audit-routes.mjs](../poc/src/web-audit-routes.mjs:270) |
| 要決定: 診断の最大時間・通信量（安全性テストと実測で決定） | 個別タイムアウトは固定値で存在するが、ジョブ全体の最大時間・通信量の決定記録はない | partial | [web-passive.mjs](../poc/src/web-passive.mjs:14) |
| 要決定: バックアップ/RPO/RTO（決定し復元試験で裏付ける） | ジョブはメモリ保持のためバックアップ対象外。復元試験の記録はコードに見えない | missing | [web-audit-routes.mjs](../poc/src/web-audit-routes.mjs:158) |
| 要決定: 通知先（運営担当者と代替担当者） | コードからは確認できない | missing | [web-audit-routes.mjs](../poc/src/web-audit-routes.mjs:192) |
| TLS・秘密管理・最小権限・アクセス制御・ジョブ境界・データ保護 | TLS終端と秘密の環境変数化、最小権限のコンテナ設定はデプロイ側にある。ジョブ境界は所有者一致 | partial | [Dockerfile.basic](../poc/deploy/cloud-run/Dockerfile.basic)、[web-audit-routes.mjs](../poc/src/web-audit-routes.mjs:208) |
| キュー待ち・実行時間・成功/部分/失敗/取消・拒否通信・上限・OOM・資料鮮度を監視 | 実行時間の表示のみ。監視指標の一元化はない | partial | [web-score.mjs](../poc/src/web-score.mjs:947) |
| 同一ユーザー・同一対象の濫用を抑止し発生時は停止・通知・調査 | 全体直列化で事実上抑止するがユーザー/対象単位の抑止と通知はない | partial | [web-audit-routes.mjs](../poc/src/web-audit-routes.mjs:427) |
| 報告資料を他ユーザーから参照できないことを検証。共有は明示同意・期限・取消を設ける | 他者参照は所有者不一致で遮断する。共有機能自体がない | partial | [web-audit-routes.mjs](../poc/src/web-audit-routes.mjs:208) |
| 診断定義・OSS・依存関係を版固定し更新前検証と切戻しを用意する | ベースイメージはSHA固定。データはSHA固定投入。切戻し手順のコードはない | partial | [Dockerfile.basic](../poc/deploy/cloud-run/Dockerfile.basic) |
| 障害時は安全に停止し部分結果の状態を正しく表示し、再実行は権限・予算を再確認する | 失敗表示はあるが部分結果の状態区分がない。再実行時の再確認は受付ゲートで実施 | partial | [web-ui.mjs](../poc/src/web-ui.mjs:318)、[web-audit-routes.mjs](../poc/src/web-audit-routes.mjs:367) |
| 利用条件（診断の限界・許可理由・第三者扱い・停止権限・結果利用・窓口）を明文化し法務レビューを経る | フッターに運営・条件・データ取扱いの節はある。窓口と第三者サービス扱いの明記は弱い | partial | [web-ui.mjs](../poc/src/web-ui.mjs:310) |

## 10 テスト・受入・リリース（[10-testing-and-release.md](../securi-spec-v3/securi-spec-v3/10-testing-and-release.md)）

前提: 仕様のT01〜T16という識別子はテストコードに存在しない。判定は「合格条件を満たすテストが存在し、対象コードに到達するか」で下す。テストの実行結果は本書では未確認（静的監査のため）であり、存在だけをもって合格とはしない。

| ID | 仕様の合格条件 | 対応する既存テスト（抜粋） | 判定 | 根拠 |
|---|---|---|---|---|
| T01 | プラン表示と権限: APIと画面で同じ利用可否、未実装は実行不可 | `three-tier-gating.test.mjs`（フォーム→auditMode引継ぎ）、`web-ui-three-tier.test.mjs`、`web-audit-routes.test.mjs` | partial | [web-audit-routes.mjs](../poc/src/web-audit-routes.mjs:16)、[three-tier-gating.test.mjs](../poc/test/three-tier-gating.test.mjs) |
| T02 | プラン別取得範囲: 指定資産以外への診断通信なし | `web-passive.test.mjs`、`web-asset-reader` 系、`S7-web-security.test.mjs` | partial | [web-passive.mjs](../poc/src/web-passive.mjs:38)、[web-assets.mjs](../poc/src/web-assets.mjs) |
| T03 | 本格診断の権限: 未確認・取消・期限切れでは開始/継続不可 | `web-consent.test.mjs`、`web-consent-store.test.mjs`、`web-consent-watch.test.mjs`、`web-audit-consent.test.mjs`。本格モード自体がないため開始不可の証明は空虚 | partial | [web-consent.mjs](../poc/src/web-consent.mjs:22)、[web-audit-routes.mjs](../poc/src/web-audit-routes.mjs:384) |
| T04 | 接続先境界: 管理下環境で禁止宛先・許可外遷移を遮断 | `web-passive.test.mjs`（非公開アドレス拒否、固定接続）、`policy.test.mjs` | partial | [web-passive.mjs](../poc/src/web-passive.mjs:102)、[policy.mjs](../poc/src/policy.mjs:48) |
| T05 | 資源制御: 過大応答・時間切れ・高負荷・キュー上限で安全停止 | `web-audit-routes.test.mjs`（429系）、`web-passive.test.mjs`（サイズ/時間上限） | partial | [web-audit-routes.mjs](../poc/src/web-audit-routes.mjs:427)、[web-passive.mjs](../poc/src/web-passive.mjs:17) |
| T06 | 取得例外: DNS/TLS/HTTPエラーを未確認理由とともに表示 | `web-passive.test.mjs`、`web-audit.test.mjs`（不完全輸送レポート） | implemented | [web-audit.mjs](../poc/src/web-audit.mjs:46) |
| T07 | 判定正確性: 正常・異常・曖昧・対象外の正解セットと一致 | `web-header-standards.test.mjs`、`web-signals.test.mjs`、`evaluate.test.mjs`、`detect-*.test.mjs`。正解セットの一元台帳と指標提示はない | partial | [web-passive.mjs](../poc/src/web-passive.mjs:847)、[evaluate.mjs](../poc/src/evaluate.mjs:13) |
| T08 | CVE照合: 版不明・修正済み・条件不明を安易に確定しない | `web-advisories-correlation.test.mjs`、`web-advisories-detection.test.mjs`、`web-kev.test.mjs` | partial | [web-advisories.mjs](../poc/src/web-advisories.mjs:920) |
| T09 | 重複・中断: 冪等な受付、取消後の通信なし、状態整合 | 冪等キーの概念なし。取消経路なし。状態整合は4値のみで検証可能 | missing | [web-audit-routes.mjs](../poc/src/web-audit-routes.mjs:442) |
| T10 | 結果とPDF: 同一スナップショットで項目・判定・証拠が一致 | `web-report.test.mjs`、`web-report-diff.test.mjs`。同一モデル共有のため一致は設計上保たれるがスナップショット検証ではない | partial | [web-score.mjs](../poc/src/web-score.mjs:874) |
| T11 | アクセス制御: 他ユーザーのジョブ・結果・PDF・権限情報を取得できない | `web-audit-routes.test.mjs`（所有者不一致404） | implemented | [web-audit-routes.mjs](../poc/src/web-audit-routes.mjs:208) |
| T12 | マスキング: 秘密・Cookie値・個人情報を不用意に保存/表示しない | `precision-guard.test.mjs`、`review-fixes.test.mjs`、`safety-fixes.test.mjs` | partial | [web-passive.mjs](../poc/src/web-passive.mjs:432) |
| T13 | UI表示: 長い日本語・URL、モバイル、キーボード操作で利用可能 | `web-ui-three-tier.test.mjs`。実ブラウザーでの表示確認記録はコードからは確認できない | partial | [web-ui.mjs](../poc/src/web-ui.mjs:168) |
| T14 | 1G/2G負荷: 実測値が承認上限内、OOM・無限再試行なし | 負荷実測の自動テストは見当たらない。ベンチ指標ファイルのみ | missing | [web-bench-metrics.mjs](../poc/src/web-bench-metrics.mjs:24) |
| T15 | 障害復旧: 停止・復旧・再開とrollbackが安全に成立 | `target-lock.test.mjs`、`lab-abort.test.mjs` はあるが、本番の復旧/rollback検証はない | partial | [target-lock.mjs](../poc/src/target-lock.mjs) |
| T16 | 公開文言: 診断範囲・制限・料金・件数が実装と一致 | `web-ui-three-tier.test.mjs` はあるが、下層ページ文言と無料表示のずれにより一致していない | contradicts-current | [web-ui.mjs](../poc/src/web-ui.mjs:349)、[web-ui.mjs](../poc/src/web-ui.mjs:269) |

リリース順序（仕様10）への対応: 手順1（現状調査と機能台帳）は本書とTHREE-TIER-AUDITで充足するが、台帳の恒続更新の仕組みはない。手順2（安全性差分・プラン定義・権限/通信制御）は§03のpartial群が残るため未達。手順3（既存簡易/詳細の回帰と文言整合）は文言側が未達（T16）。手順4（本格は未提供で接続し権限確認と検証済みチェックのみ実装）はUI/API接続自体が未達。手順5（負荷検証・管理者限定試験・段階提供・監視）はT14/T15のとおり未達。手順6（不合格機能は公開しない・バックアップ/切戻し）は部分的。

## 付録A: README・11との対応

| 仕様要求 | 現在 | 判定 | 根拠 |
|---|---|---|---|
| README絶対条件: 未確認を安全と扱わない | 未確認は安全扱いしない文言と0点にしない処理あり | implemented | [web-score.mjs](../poc/src/web-score.mjs:221) |
| README絶対条件: 一般公開の総合点は表示しない | §0.4参照 | partial | [web-score.mjs](../poc/src/web-score.mjs:458) |
| README絶対条件: 未実装機能を利用可能と表示しない | 本格は入口なしで守る。詳細の既定offステージは利用可能と読める表示が残る | partial | [web-ui.mjs](../poc/src/web-ui.mjs:222) |
| README絶対条件: 画面・PDF・サイト説明・APIでプランと範囲を統一する | APIがフォームであり定義は分散する | contradicts-current | [web-audit-routes.mjs](../poc/src/web-audit-routes.mjs:312) |
| 11最優先: 3段階設計と現行2画面の差分を特定する | THREE-TIER-AUDITと本書で特定済み | implemented | [THREE-TIER-AUDIT.md](THREE-TIER-AUDIT.md:8) |
| 11最優先: 本格の可否を証拠付きで示し導入/呼出/動作検証を区別する | §6の5ロックと§8の到達性分類で実施済み | implemented | [THREE-TIER-AUDIT.md](THREE-TIER-AUDIT.md:240) |
| 11最優先: ルート限定と下層確認の矛盾を通信ログ・テストから解消する | 未解消 | contradicts-current | [web-ui.mjs](../poc/src/web-ui.mjs:349) |
| 11成果物: 現状監査・差分マトリクス・修正コードとテスト・フラグと文言・カタログ/OSS台帳/根拠台帳・PDFサンプル・測定・GO/NO-GO | 監査とマトリクスはある。修正コード、台帳、測定、判定は実装waveの対象 | partial | [THREE-TIER-AUDIT.md](THREE-TIER-AUDIT.md:466) |

## 付録B: 実装waveの順序（本書の差分から導出）

優先順は THREE-TIER-AUDIT の G1〜G12 を仕様v3の節に対応させたものである。順序の理由は「安全ゲート → 意味の正しさ → 表面の整合」の順である。

1. 判定状態の設計判断（§04）: CONFIRMED / NOT_RUN を新設するか、現行5値に意味を割り付け直すかを決める。あわせて `unverified` / `unconfirmed` の正綴りを一本化し、coverage の分母定義（§0.2）を状態と同時に固定する。ここを決めないと§02カタログ、§06データ、§08レポートがすべてぶれる。
2. プラン定義とチェックレジストリの一元化（§01・§02・§05）: 恒久ID（NET-01等）への読み替え表を作成し、サーバー側の唯一の正とする。簡易/詳細の既定offステージを台帳に落とし、比較文言を既定off実態に合わせる（THREE-TIER G7/G9）。
3. 権限レコードの拡張と enforce（§03・§06）: allowedPaths / allowedCheckIds / limits を追加し、watchで種別も強制する。本格を入れる場合は harness（UI値・モード・auditMode・ラベル）を4層で通す（THREE-TIER G1/G2/G3）。
4. ジョブ基盤（§05・§06）: 永続キュー/ワーカー、冪等キー、キャンセル、PARTIAL/CANCELLED/EXPIRED の状態、スナップショット保存を入れる。本格の重量スキャンはここなしには載らない（THREE-TIER G4/G5）。
5. API（§06）: /api/plans、/api/authorizations、/api/diagnoses への移行計画を作る。既存フォーム経路は移行期間中併存させるか、壊す変更として明記する。
6. UI文言（§07）: プラン別ボタン、無料表示の限定、下層ページ矛盾の解消、固定時間文言の見直しを一括で行う（T16を合格させる）。
7. 本格の段階開放（§01・§02 V行）: 検証済みチェックから順に許可レコードで開け、専門版PDF（§08）を用意する。未達の間は入口を出さない。
8. 運用値の決定（§09）: 保持期間・監査ログ・最大時間/通信量・通知先を運営者が決めて文書化し、文言と実装を一致させる。

## 付録C: 方法と限界

- 読み取り: 仕様12ファイル全文、THREE-TIER-AUDIT全文、`poc/src/` の主要モジュール（web-audit、web-audit-routes、web-ui、web-score、web-report、web-passive、web-mode-*、web-consent*、web-types、web-finding-types、policy、own-host、modes）、`poc/bin/`（portfolio、stage-engine）、`poc/deploy/`（Dockerfile、Sakura systemd/egress）。テストはファイル名と代表ファイルで到達性を確認したのみで、実行はしていない。
- 未検証: ライブホストの環境変数値、インストール済みバイナリの有無、テストの合格/不合格、WPScan/WhatWeb等の上流条件。判定はコード＋出荷デプロイ定義に基づく。
- 判定の目安: `implemented` の行でも、仕様が求める台帳・記録の形（カタログ台帳、OSS台帳、機能台帳）が欠ける場合は行全体として `partial` に寄せた。厳密に数え直す場合は各行の「現在」欄を参照すること。
- 行番号のずれ（監査中の並行編集）: 監査中に `web-ui.mjs` と `web-score.mjs` が編集され、一部の行番号がずれた（例: カバー率分母は現在 [web-score.mjs:911](../poc/src/web-score.mjs:911)、率は [web-score.mjs:912](../poc/src/web-score.mjs:912) / 「無料で点検する」ボタンは現在 [web-ui.mjs:283](../poc/src/web-ui.mjs:283) / 範囲文は現在 [web-ui.mjs:362](../poc/src/web-ui.mjs:362)）。また `modeChoice` に範囲・時間・権限の詳細表示が追加され、下層ページ文言は条件付きの表現に変わりつつある。判定の方向（ラジオ2値、単一の無料ボタン、分母の条件分岐）は変わらないが、§01下層ページ行と§07の該当行は実装waveで最新文言を見て再判定すること。





