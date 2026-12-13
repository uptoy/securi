# DKIM セレクタの登録と証跡

2026-08-26 のサイト監査には、`aigent-ace.com` で Brevo の `brevo1` と `brevo2` の CNAME を追加し、受信メールの署名ドメインを確認した記録がある。2026-12-12 の監査では、稼働中のセレクタは未確認だった。この記録だけで現行設定を変更しない。 [8月の対応記録](../../../docs/hp_audit_2026-08-26.md#障害3-送信元が-brevosendcom-だった) · [12月の確認記録](../../../docs/website-audit-2026-12-12/19-security-config-plan.md)

1. 管理者が既存の受信メールを開き、同じ `DKIM-Signature` の `d=` と `s=` を確認する。送信サービスや DNS の管理画面で現行の設定を確認する方法もある。設定元と確認日時を記録し、メールの本文、宛先、署名値、認証情報は転記しない。 [RFC 6376 §3.5](https://www.rfc-editor.org/rfc/rfc6376.html#section-3.5)
2. `d=` が診断対象の登録ホストと完全一致したセレクタを、最大3件まで `PORTFOLIO_AUDIT_DKIM` に小文字で登録する。例は `{"aigent-ace.com":["confirmed-selector"]}`。例示値は実際に確認した値に置き換える。候補を推測して登録しない。DNS 管理画面に `s._domainkey.d` の CNAME がある構成でも、登録する値は CNAME の転送先ではなく `s`。
3. 承認済みの環境で診断を実行し、対象名の公開鍵、鍵長、状態を確認する。登録結果の `dkim.selectorSource` は `operator-configured` で、照会が行われた範囲を示す。実際の配信メールの署名が有効だった証拠には、そのメールの受信側が付けた信頼できる `Authentication-Results` の `dkim=pass` と、該当する署名ドメイン・セレクタの一致を用いる。診断の `dkim.messageSignatureVerified` は `false`。 [RFC 6376 §3.6.2.1](https://www.rfc-editor.org/rfc/rfc6376.html#section-3.6.2.1) · [RFC 8601](https://www.rfc-editor.org/rfc/rfc8601.html)

セレクタが未登録の場合は、その名前を照会せず「未確認」と表示する。登録済みのセレクタで TXT が返らない場合は、運用停止、ローテーション、入力誤りを区別できないため「要確認」とする。DNS への書き込み、メール送信、構成変更の手順はこの確認に含まれない。
