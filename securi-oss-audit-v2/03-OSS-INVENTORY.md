# 全OSSの実態監査

> **【履歴】** 本書は `securi-oss-audit-v2/` の時点記録（履歴コーパス）です。現行の主張は [docs/INDEX.md](../docs/INDEX.md) の正本で確認してください。承認状態は [APPROVAL-REGISTRY](../docs/operations/APPROVAL-REGISTRY.md)、インフラの数値は [INFRASTRUCTURE](../docs/operations/INFRASTRUCTURE.md) が正本です。本文の数値や主張は、記録された時点のものとして読んでください。

対象候補：Web-Check、WhatWeb、WebAppAnalyzer、Retire.js、testssl.sh、HTTP Observatory、Playwright、OWASP ZAP、Nuclei、WPScan、Wapiti、Nikto、Trivy、OSV-Scanner、Semgrep。実際の依存関係・追加OSSも確認する。候補を導入済みと決めつけない。

各OSSの固定バージョン、コミット、配布元、公式文書、CLIヘルプ、設定スキーマ、プラグイン・拡張一覧、検査ルールのメタデータ、入出力形式を調査する。全機能を機械可読な台帳に記録し、件数と抽出元を照合する。ルール本体や攻撃ペイロードを報告書に転載しない。

台帳列：OSS、版、機能ID、公式名称、分類、説明、公式出典、必要入力、URLのみで可否、追加権限、受動/能動、ライセンス、データ鮮度、導入状態、統合状態、本番状態、検証状態、重複、採否、理由。

未確認は未確認と記載し、分母不明の棚卸し率100%を宣言しない。公式文書と実装の差異を記録する。秘密情報は出力しない。

抽出は固定版の公式文書、ヘルプ、設定スキーマ、登録済み機能のメタデータを照合する。機能・オプション・ルールを別階層で数え、別名や重複を二重計上しない。抽出不能な項目と理由を別表にする。各行にテストIDと担当を付ける。
