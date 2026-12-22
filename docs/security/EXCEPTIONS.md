# セキュリティ例外台帳 — securi

DevSecOps v1.0（2026-12-22）導入。スキャナの誤検知・許容リスクを恒久化せず、
Finding ID と期限付きで管理する。形式検証は `scripts/security/check-exceptions.py`。

## 現在アクティブな例外

なし（2026-12-22 時点）。gitleaks 履歴スキャンの初回実行で誤検知が出た場合は、
本台帳に EXC 番号で登録してから `.gitleaksignore` にフィンガープリントを置くこと。

ルール:

- Critical / High の例外は登録できない（修正するか本番影響を封じ込める）
- 有効期限は作成から90日以内。再評価日を必ず設定する
- Requester と Approver は同一人物にできない
- ワイルドカード（リポジトリ全体等）のスコープは禁止
- `.gitleaksignore` の各フィンガープリントブロックは `# EXC-YYYY-NNN` コメントで本台帳に紐付ける
- 既存の `secretscan:allow`（scripts/check-secrets.sh）はテストフィクスチャ専用とし、新規の黙認には使わない

## 記録テンプレート（見出しは実登録時のみ使用すること）

見出し形式: `## EXC-YYYY-NNN`（YYYY=西暦、NNN=連番）。必須項目:

- Tool+Rule / Fingerprint / Severity / Reason / Scope / CompensatingControls
- Requester / Approver / Created / Expiry / Reevaluation / Status
