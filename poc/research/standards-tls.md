# TLS・証明書・失効確認の項目監査

一次資料の確認日は2026年12月13日。表の整合性は記載した観測条件の範囲に限る。実行環境の信頼ストアでの一時点の検証と、全クライアントに対する設定検証は異なる。参照資料は判定の根拠と改善方向を示すもので、認証や準拠判定を意味しない。

## 一次資料の版と使い分け

| 一次資料 | 版・公開日 | 対応箇所と適用範囲 |
|---|---|---|
| TLSRef Server-Side TLS | 6.0。公開日の日付表示なし、確認日2026-12-13 | IntermediateプロファイルをTLS 1.2/1.3の公衆向け参考設定として使用。Modernは対応クライアントが限定できる場合のTLS 1.3向け。旧Mozilla資料はTLSRefへ誘導している。[Mozilla移管案内](https://mozilla.github.io/server-side-tls/) ・ [TLSRef 6.0](https://docs.tlsref.org/server-side-tls#intermediate-compatibility) |
| NIST SP 800-52 Rev.2 | 2019年8月の最終版。2026年11月19日付の改訂予告は最終要件と区別 | §3.1・§3.2・§3.3。米連邦システム向けTLSプロファイルを背景資料として扱う。SecuriではFIPS検証済みモジュール、管理上の条件、全暗号構成を検証しない。[NIST最終版](https://csrc.nist.gov/pubs/sp/800/52/r2/final) ・ [PDF](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-52r2.pdf) |
| RFC 9325 | 2022年11月、BCP 195 | §3.1.1、§4.2、§7.5。TLSバージョン、暗号スイート、失効の基礎参照。公開後のRFC 10015と9852の更新を併読。[RFC 9325](https://www.rfc-editor.org/rfc/rfc9325.html) |
| RFC 10015 | 2026年7月 | §§2–4。TLS 1.2における有限体DHとRSA鍵交換の選択禁止。ECDHE-RSAのRSAはサーバー認証の署名を表し、RSA鍵交換と同一視しない。[RFC 10015](https://www.rfc-editor.org/rfc/rfc10015.html#section-2) |
| RFC 9852 | 2026年7月、BCP 195 | §2。TLSを使用する新規プロトコルのTLS 1.3要件。既存の一般公開HTTPSすべてをTLS 1.3専用にする根拠には使わない。[RFC 9852](https://www.rfc-editor.org/rfc/rfc9852.html#section-2) |
| RFC 9846 | 2026年7月、RFC 8446を廃止 | §9.1、Appendix B.4。TLS 1.3の実装要件と暗号スイート。採用する比較用セットはSecuri独自。[RFC 9846](https://www.rfc-editor.org/rfc/rfc9846.html#section-9.1) |
| RFC 8996 | 2021年3月、BCP 195 | §§4–5。TLS 1.0・1.1を使わない。[RFC 8996](https://www.rfc-editor.org/rfc/rfc8996.html) |
| RFC 9525 | 2023年11月 | §6.3、§6.4。サービスID照合とワイルドカード。DNS SAN一致と通常のクライアント接続成功を区別する。[RFC 9525](https://www.rfc-editor.org/rfc/rfc9525.html#section-6.3) |
| RFC 5280 | 2008年5月 | §4.1.1.2、§4.1.2.5、§5.1.2.4–6、§5.2.5、§6.1、§6.3。証明書署名、有効期間、CRLの時刻、範囲、信頼経路を参照。[RFC 5280](https://www.rfc-editor.org/rfc/rfc5280.html) |
| RFC 6960 | 2013年6月 | §2.4、§4.2.2.2、§4.2.2.3、§3.2。OCSPの各時刻、署名者、適用対象、応答を受理する条件を参照。[RFC 6960](https://www.rfc-editor.org/rfc/rfc6960.html) |

## 診断項目と判定

採点欄が「等加重」の項目は、共通スコアのSSL・TLS分野で他の採点対象と同じ重みを持つ。観測結果のない行は点数に足さない。詳細の観測項目と保存証跡は採点外。

| ID・表示名 | 適用資料・条項 | 現行判定と必要な証跡 | 未確認・対象外 | 整合性と推奨改善 | 配点 |
|---|---|---|---|---|---|
| `tls-certificate` TLS証明書の検証・発行元・有効期限 | [RFC 5280 §4.1.2.5・§6.1](https://www.rfc-editor.org/rfc/rfc5280.html#section-6.1)、[RFC 9525 §6.3](https://www.rfc-editor.org/rfc/rfc9525.html#section-6.3) | 実行環境が拒絶した証明書は要確認。信頼されたリーフの発行元・期限を表示し、残り60日未満を要確認。 | 検証済みメタデータや日時を取得できない場合は未確認。失効は別項目。 | 部分的に整合。60日は更新作業の余裕を確保する独自の注意閾値で、RFCの有効期間と同一視しない。短期証明書では自動更新の状態を別途確認する。 | 等加重 |
| `tls-negotiated` 接続で選択されたTLSバージョンと暗号スイート | [RFC 9325 §3.1.1](https://www.rfc-editor.org/rfc/rfc9325.html#section-3.1.1)、[RFC 9846](https://www.rfc-editor.org/rfc/rfc9846.html) | 一度の接続で選ばれたTLS 1.2または1.3を確認済みとし、同じ接続の暗号スイート名を記録。 | バージョン不明は未確認。提供される方式の全体と旧版の有無は対象外。 | 部分的に整合。接続が成立したプロトコルとサーバーの提供ポリシーを区別する。 | 等加重 |
| `tls-protocols` TLS 1.2・1.3の接続可否／保存測定時の提供状況 | [RFC 9325 §3.1.1](https://www.rfc-editor.org/rfc/rfc9325.html#section-3.1.1)、[RFC 8996 §§4–5](https://www.rfc-editor.org/rfc/rfc8996.html#section-4) | 許可済み接続先の2接続で両版を検証できた時に観測済み。保管資料は測定時の版別提供状況を表示。 | 通常の公開接続では追加測定を行わない。両版確認ができなければ未確認。旧版禁止は有効な別証跡が必要。 | 部分的に整合。実接続2件と全版の提供可否を混同しない。TLS 1.3専用サーバーを不適合扱いしない。 | なし |
| `tls-cipher-suites` 暗号スイートの観測 | [RFC 9325 §4.2](https://www.rfc-editor.org/rfc/rfc9325.html#section-4.2)、[RFC 10015 §§2–4](https://www.rfc-editor.org/rfc/rfc10015.html#section-2) | 通常の報告では接続で選ばれた方式を参考表示。保存された詳細測定を取り込む経路では弱い方式・CBC・鍵交換を観測範囲内で評価。 | 接続で選ばれていない方式の提供可否は未確認。公開診断では提供方式の列挙を行わない。 | 部分的に整合。TLS 1.2の鍵交換推奨表現を2026年版のRFC 10015に更新した。 | なし |
| `tls-negotiated-cipher-policy` TLS 1.2・1.3で選ばれた暗号方式の確認 | [RFC 9325 §4.2](https://www.rfc-editor.org/rfc/rfc9325.html#section-4.2)、[RFC 10015 §§2–4](https://www.rfc-editor.org/rfc/rfc10015.html#section-2)、[RFC 9846 §9.1](https://www.rfc-editor.org/rfc/rfc9846.html#section-9.1)、[TLSRef 6.0](https://docs.tlsref.org/server-side-tls#intermediate-compatibility) | TLS 1.2はECDHEとAES-GCMまたはChaCha20、1.3はAES-GCMまたはChaCha20を採用。2接続の観測を要し、比較対象外の方式は要確認。 | 許可条件外のホストは追加接続なし。両方式の観測不足は未確認。 | 独自基準。TLSRefの推奨にもあるTLS 1.2 ECDHE-ChaCha20の誤警告を修正。TLS 1.3のCCM系を一律に安全でないと説明せず、採用プロファイル外とする。 | なし |
| `tls-cert-chain` 観測接続の証明書チェーン | [RFC 5280 §6.1](https://www.rfc-editor.org/rfc/rfc5280.html#section-6.1) | 通常接続の証明書検証を無効化せず、実行環境の信頼ストアで成立した経路を確認。 | 信頼の成立を観測できなければ未確認。他の信頼ストアや別の経路は対象外。 | 部分的に整合。信頼ストアを明示し、全証明書の個別失効確認とは区別する。 | なし |
| `tls-cert-expiry` リーフと観測した中間証明書の期限 | [RFC 5280 §4.1.2.5](https://www.rfc-editor.org/rfc/rfc5280.html#section-4.1.2.5) | 観測時刻とリーフ期限、収集できた中間証明書の最短期限を比較。期限まで60日未満は要確認。30日未満等は運用優先度を引き上げる。 | リーフ期限不明は未確認。収集できていない中間の個別期限は未確認と併記。 | 部分的に整合。60日と優先度区分は独自で、証明書の有効・無効の基準は有効期間に従う。 | なし |
| `tls-cert-hostname` 証明書ホスト名の一致 | [RFC 9525 §6.3–6.4](https://www.rfc-editor.org/rfc/rfc9525.html#section-6.3) | 通常接続の検証に加え、対象とDNS SANの一致を観測できた場合だけ項目を確認済みとする。オフラインでCNだけ一致は要確認。 | 通常接続成功でも、DNS SANでの一致を独立して読めなければ未確認。 | 部分的に整合。TLSライブラリのレガシーCN受け入れと、DNS SANに根拠を置く判定を区別する。 | なし |
| `tls-cert-signature-algorithm` サーバー証明書の署名アルゴリズム | [RFC 5280 §4.1.1.2](https://www.rfc-editor.org/rfc/rfc5280.html#section-4.1.1.2)、[NIST SP 800-52 Rev.2 §3.2](https://csrc.nist.gov/pubs/sp/800/52/r2/final) | HTTPSで提示されたリーフの署名識別子を読める場合だけ表示し、MD5/SHA-1を要確認とする。 | 識別できない方式は未確認。中間署名とすべてのアルゴリズムパラメーターは対象外。 | 部分的に整合。署名名だけで証明書・暗号モジュールの暗号要件への準拠を主張しない。 | なし |
| `tls-revocation` OCSP応答・照会先の観測 | [RFC 6960 §2.4・§3.2・§4.2.2.2–3](https://www.rfc-editor.org/rfc/rfc6960.html#section-3.2) | 通常接続でステープル受信の有無・指紋、CA照会先の記載の有無を表示。オフラインの署名付きOCSP照合は別経路。 | ステープル有無や照会先だけでは失効を未確認。発行局・署名権限・CertID・時刻・証明書との一致を検証した署名応答が必要。 | 部分的に整合。公開診断で外部のOCSPへ自動照会しない。照会先の記載なしも異常と断定しない。 | なし |
| `tls-revocation-leaf-crl` リーフの保存CRL照合 | [RFC 5280 §5.1.2.4–6・§5.2.5・§6.3](https://www.rfc-editor.org/rfc/rfc5280.html#section-6.3) | 検証済み接続の対象ホスト・リーフ指紋が保存証跡に一致し、署名・直接発行者・適用範囲・期間を検証済みなら、対象の掲載有無を表示。 | 指紋や範囲不一致、失効リストなし、期限到来、鮮度制限、未対応の差分等は未確認。 | 部分的に整合。結果は該当CRLの掲載有無のみに限定する。 | なし |
| `tls-revocation-intermediate-crl` 保存CRLが対象とする中間証明書の照合 | [RFC 5280 §5.2.5・§6.3](https://www.rfc-editor.org/rfc/rfc5280.html#section-6.3) | 観測した中間証明書の指紋が、その中間を対象とする発行元の保存済みCRLに対応した場合にのみ掲載有無を報告。同じ接続にある他の中間は個別に未確認。 | リーフ向けCRLの使い回し、対象外の中間、期限・鮮度切れは未確認。 | 部分的に整合。中間一件の結果をチェーン全体に一般化しない。 | なし |

## 証跡の鮮度方針

- RFC 5280 §5.1.2.4 の `thisUpdate` はそのCRLの発行日時、§5.1.2.5 の `nextUpdate` は次のCRLが発行される期限である。署名、発行者、対象、適用範囲を照合した後で時刻も確認する。次のCRLはその期限より前にも発行され得る。 [RFC 5280](https://www.rfc-editor.org/rfc/rfc5280.html#section-5.1.2.5)
- Securiの既存オフライン検証器は、`thisUpdate` が検証時点から7日以内かつ未来でなく、`nextUpdate` が未来であることをすべて求める。さらに保存結果を表示する際は、検証日時から7日以内かつ `nextUpdate` 前を求め、ホストと証明書の指紋も照合する。7日制限は保存データだけで過去の掲載有無を長期間にわたり現在の判定に使うことを避けるためのSecuri独自の保守的制限である。RFCは全発行者一律の7日制限を定めていない。
- 既存の YR1 用取得記録ではCRLの署名と適用範囲・期限は別途確認できたが、発行から7日超過のためSecuriは未確認を維持する。7日制限を維持したまま、期限条件と発行・保存の鮮度条件を帳票で区別した。
- RFC 6960のOCSPには `thisUpdate`、`nextUpdate`、`producedAt` があり、別々の時刻を表す。Securiのオフライン検証は署名者・対象・時刻を検証し、通常Webでは応答の有無を観測するだけで現在の失効状態を判定しない。[RFC 6960 §2.4](https://www.rfc-editor.org/rfc/rfc6960.html#section-2.4)
