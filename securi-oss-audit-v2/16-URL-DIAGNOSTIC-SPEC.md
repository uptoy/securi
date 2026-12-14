# URLのみの診断機能監査

> **【履歴】** 本書は `securi-oss-audit-v2/` の時点記録（履歴コーパス）です。現行の主張は [docs/INDEX.md](../docs/INDEX.md) の正本で確認してください。承認状態は [APPROVAL-REGISTRY](../docs/operations/APPROVAL-REGISTRY.md)、インフラの数値は [INFRASTRUCTURE](../docs/operations/INFRASTRUCTURE.md) が正本です。本文の数値や主張は、記録された時点のものとして読んでください。

Web-Check：公開DNS、証明書、HTTP、Cookie、リダイレクト、サイトマップ、robots、技術識別、公開脅威情報など。
WhatWeb・WebAppAnalyzer：製品・CMS・フレームワーク・ライブラリの識別、バージョン証拠、識別ルール、構造化出力。
Retire.js：公開JSの静的解析、既知脆弱性照合、データ更新、SBOM対応の実態。
testssl.sh：TLS、暗号方式、証明書、OCSP Stapling、出力形式。CRL等は当該版の対応を確認し、別実装と区別。
HTTP Observatory：HTTP設定評価と採点基準。
Playwright：許可済みページのDOM、通常閲覧時の通信、Cookie属性、混在コンテンツ、外部依存関係。
ZAP：受動解析と追加機能の適用範囲。

通常閲覧で得られる情報と追加通信・能動検査を分離する。所有者が許可した範囲で公開ページと資産を解析する。外部ドメインは別途許可が必要。URLだけで内部構成や全依存関係が分かるとは扱わない。

各機能の採用可否、既存実装との差分、必要な証拠、未確認時の扱いを記録する。項目数の水増しを禁止する。

入力はURLのみ。許可範囲は別途確認し、認証情報やソース提供を前提としない。各項目に観測対象、必要証拠、判定条件、適用外条件、未確認理由を定義する。通常閲覧で得た公開資産を優先し、取得失敗・遮断・切断を区別する。外部資産は参照情報のみを基本とする。
