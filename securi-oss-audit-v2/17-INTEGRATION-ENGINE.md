# 統合判定エンジン

> **【履歴】** 本書は `securi-oss-audit-v2/` の時点記録（履歴コーパス）です。現行の主張は [docs/INDEX.md](../docs/INDEX.md) の正本で確認してください。承認状態は [APPROVAL-REGISTRY](../docs/operations/APPROVAL-REGISTRY.md)、インフラの数値は [INFRASTRUCTURE](../docs/operations/INFRASTRUCTURE.md) が正本です。本文の数値や主張は、記録された時点のものとして読んでください。

Phase2資産取得の未接続を優先確認する。既存モジュールを再利用し、新規コードは原則TypeScript、既存JSは段階移行。strict型チェックと外部出力の実行時検証を実施する。

共通型：Asset、Component、Scope、Finding、Evidence、Coverage、Remediation。各OSSの出力を正規化し、取得日時、ツール版、証拠、公式参照、影響条件を保持する。重複排除し、独立性のない証拠を多数決に使わない。

CVE/NVD/KEV/JVN/OSV/ベンダー情報/EOLを照合し、鮮度を管理する。バージョン一致だけで脆弱性を確定しない。バックポートと適用条件を考慮する。

確認済み脆弱性、候補、設定不備、EOL、未確認、対象外を区別する。未照合を0件と表示しない。Web・HTML・PDF・CLIの集計を一致させる。未確認の詳細は折りたたむが、件数・診断範囲・カバー率は表示する。

処理順：権限確認→公開情報収集→許可済み解析→正規化→公式情報照合→所見判定→レポート。各段階で入力検証、タイムアウト、取消、部分失敗、監査記録を扱う。未承認の能動機能は別プロセス・別モードで隔離する。
