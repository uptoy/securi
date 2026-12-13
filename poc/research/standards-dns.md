# 公開 DNS とメール認証の評価基準

公式資料の確認日 2026-12-13 JST。RFC番号は規格の版を識別する。ここでいう整合性は記載した観測または判定に限る。実配送・受信側の検証や、個別ドメインのRFC準拠を認定するものではない。

| 項目ID・表示名 | 公式一次資料・発行年月・条項 | 現行判定・必要な証跡 | 整合性と改善判断 | 採点・未確認・対象外 |
|---|---|---|---|---|
| `dns-mx` MX（メール配送先） | [RFC 7505 §3・§4（2015-06）](https://www.rfc-editor.org/rfc/rfc7505.html#section-3)、[RFC 5321 §5.1（2008-10）](https://www.rfc-editor.org/rfc/rfc5321.html#section-5.1) | 対象名の MX 応答の件数を数え、空またはドットの配送先・優先度0・単独を Null MX と認識する。混在や優先度不一致は要確認。 | **整合（Null MX の構造と件数）**。MX が空なら暗黙 MX による A・AAAA 宛の配送があり得るため、受信不可とは判定しない。配送先へ接続しない。 | 採点外。DNS失敗は未確認。MX 0件は件数の観測、SMTP到達性・受信設定は未確認。 |
| `dns-caa` CAA（証明書発行の認可） | [RFC 8659 §3（2019-11）](https://www.rfc-editor.org/rfc/rfc8659.html#section-3)、[§4.1 の重要フラグ](https://www.rfc-editor.org/rfc/rfc8659.html#section-4.1)、[§4.2 の issue](https://www.rfc-editor.org/rfc/rfc8659.html#section-4.2)、[§4.3 の issuewild](https://www.rfc-editor.org/rfc/rfc8659.html#section-4.3) | 対象名から親へ、最初に得た空でない CAA 集合のタグ種別と件数を記録。通常名の `issue` とワイルドカード専用の `issuewild` を区別し、通常名に `issue` がない場合は要確認。未知の重要タグも要確認。 | **部分的に整合**。RFCの探索はルート手前のTLDまで対象だが、診断ではTLDを照会しない。CNAMEはリゾルバー応答に依存し、別名の追跡とCA固有の拡張処理、発行済み証明書の適合は検証外。確認済みはタグの観測を示す。今回 `issuewild` のみを通常名の制限と取り違える判定を修正した。 | 採点外。空は照会した範囲の「設定なし」P3。途中エラーは適用元を断定せず未確認。 |
| `dns-dnssec` DNSSEC（DNS 応答の署名） | [RFC 4035 §3.2.3・§5（2005-03）](https://www.rfc-editor.org/rfc/rfc4035.html#section-5)、[RFC 6840 §5.7・§5.8（2013-02）](https://www.rfc-editor.org/rfc/rfc6840.html#section-5.7) | 信頼したローカルUnboundのA照会を使える場合だけ、署名検証成功、署名で証明された不存在、署名保護なし、検証エラー、取得不能を分離する。必要な証跡は検証器の当該照会結果。 | **部分的に整合**。ADと信頼できる検証器は組み合わせて判断する。指定A照会の結果は別のレコード型やゾーン全体を証明しない。通常のNode DNS照会からDNSSECを推定しない。 | 採点外。検証器なし・照会失敗は未確認。認証された否定応答は「署名で不存在を確認」であり、Aレコードが存在することは意味しない。 |
| `spf` SPF（送信元の認証） | [RFC 7208 §3（2014-04）](https://www.rfc-editor.org/rfc/rfc7208.html#section-3)、[§4.5〜§4.6.4](https://www.rfc-editor.org/rfc/rfc7208.html#section-4.6.4)、[§5.1 の all](https://www.rfc-editor.org/rfc/rfc7208.html#section-5.1)、[§6.1 の redirect](https://www.rfc-editor.org/rfc/rfc7208.html#section-6.1) | 対象名の単一の SPF1 TXT に対し、構文、`all` の修飾子、`redirect`、機構、トップレベルの照会負荷を観測する。複数、`+all` や誤解釈リスクは要確認。 | **部分的に整合＋独自基準**。受信時に実行された機構の合計は10まで。参照先や実SMTPの MAIL FROM・HELO・送信IPを調べないため、再帰的な上限やパス、送信元認証の成否は未確定。 `~all` とDMARCの組み合わせによる設定評価はSecuri独自。 | メール認証分野。適用可能な採点行は確認済み100点、要確認50点、設定なし0点の等重み。期限切れや `redirect` のみで有効な方針を確認できない場合は未確認。 |
| `dmarc` DMARC（なりすまし対策） | [RFC 9989 §4.7（2026-05）](https://www.rfc-editor.org/rfc/rfc9989.html#section-4.7)、[§4.10.1–2](https://www.rfc-editor.org/rfc/rfc9989.html#section-4.10)、[付録 A.6](https://www.rfc-editor.org/rfc/rfc9989.html#appendix-A.6) | 対象の `_dmarc` TXT と必要に応じた親の応答から、単一記録、`psd`、`p`、`sp`、`np`、`t`、集計報告指定の有無を観測。 `t=y` や旧 `pct<100` は要確認。 `np` と存在する子ドメイン向けの方針が異なり、どちらを適用するか判定する証拠がなければ未確認。 | **部分的に整合＋独自基準**。RFC 9989 は RFC 7489・9091 を廃止。DNS Tree Walk はTLDを除き最大8照会。 `pct` の扱いは旧実装との互換性を知らせる独自条件。手元の送信メール・受信側結果・報告先URIの妥当性を検証しない。 `reject` と `quarantine` の順位づけは規格の採点ではない。 | メール認証分野。同じ100／50／0点。期限切れや適用方針の確定に必要な情報が不足した場合は未確認。TLDの方針や受信者の処理方針は未確認。 |
| `dkim`、`dkim-1`～`dkim-3` DKIM（公開鍵） | [RFC 6376 §3.6.1–2（2011-09）](https://www.rfc-editor.org/rfc/rfc6376.html#section-3.6.1)、[RFC 8301 §3.1–2（2018-01）](https://www.rfc-editor.org/rfc/rfc8301.html#section-3.2)、[RFC 8463 §4.2（2018-09）](https://www.rfc-editor.org/rfc/rfc8463.html#section-4.2) | 登録済みセレクタ最大3件の TXT から単一鍵、構文、RSA鍵長、Ed25519形式、`p=` の失効、試験モード・ハッシュ・用途を観測。生の公開鍵を報告しない。 | **部分的に整合＋独自基準**。RSA 1024ビットは最低条件、2048ビット以上の推奨を要確認に反映。Ed25519は32バイト。公開鍵取得で鍵の実運用・署名合格は立証できない。鍵なしを全体の設定なしとしない。 | メール認証分野で最大1行（利用可能な形式の鍵、取得不能、先頭の順）。別セレクタは採点外。未登録は照会せず未確認・採点外。DNS失敗は未確認。 |
| `public-dns-unavailable`、`mail-dns-unavailable` 取得失敗表示 | DNSSECでは[RFC 4035 §5（2005-03）](https://www.rfc-editor.org/rfc/rfc4035.html#section-5)の結果分類を参考にし、取得不能の集約自体はSecuriの表示仕様。 | 補助照会の失敗情報。明示モードでは可能な場合に個別の予定項目へ未確認を引き継ぐ。 | **独自基準**。エラーはMX・CAA・認証ポリシーの不存在や安全を示さない。 | DNS側は採点外。メール側に予定項目の不足があれば未確認となり、0点ではなく分野の合算を保留する。 |

メール認証は任意の採点分野。適用可能な予定項目すべてを評価できた場合だけ総合点に含める。未確認・不足がある場合は分野を総合から除き、必須分野が揃う場合でも等級の上限をAとする。この集計はSecuri独自で、RFCの認定値ではない。

## 診断範囲と再確認

- 公開レコードの情報は送信・受信・認証の運用を証明しない。改善後は既存のテストメールの信頼できる受信側ヘッダーと集計報告を確認する。
- SPFの再帰照会、DKIMセレクタの推測、メール送受信試験、CAAの発行可否の実証、TLDの設定観測は現在の診断に加えない。
- CAAの `issuewild` 単独判定とDMARCの `np` が異なる継承判定は、外部に接続しない合成DNSテストで検証する。
