# セキュリティ例外台帳 — securi

DevSecOps v1.0（2026-12-22）導入。スキャナの誤検知・許容リスクを恒久化せず、
Finding ID と期限付きで管理する。形式検証は `scripts/security/check-exceptions.py`。

## 現在アクティブな例外

## EXC-2026-001

- Tool+Rule: gitleaks protect --staged（private-key / generic-api-key / jwt）
- Fingerprint: .gitleaksignore の EXC-2026-001 ブロック87件（file:rule:line）
- Severity: info false-positive synthetic fixtures
- Reason: TypeScript移行で再生成された poc/test の .mts/.mjs 双子および scripts/security/tests のスキャナ検出テストが、検出・マスキング検証のために合成PEM/JWT/APIキー形状の文字列（`${CANARY}` プレースホルダ・切断された偽の鍵本体）を埋め込む。いずれも有効な認証情報ではなく、実在の秘密は含まれないことを各フィクスチャ行で確認した。check-secrets.sh（R11-01）は poc/test を設計上除外済みだが、gitleaks にはパス許容がないためフィンガープリントで個別に登録する。
- Scope: poc/test 配下24ファイル（normalize-common / precision-guard / normalize-semgrep / web-asset-checks / web-assets / web-consent-anomaly / web-history-sink / web-js-analysis / web-lab-result / web-pdf-equivalence / web-pem-variants / web-report / web-score の .mts/.mjs 双子）と scripts/security/tests/test_ai_dev_security.py
- CompensatingControls: フィンガープリントは file:rule:line で固定され、対象外の新規行はゲートで失敗する。実秘密の流入は check-secrets.sh（R11-01）が poc/test 以外の全パスで引き続き遮断する。対象フィクスチャに有効な鍵材料が無いことを登録時に確認する。
- Requester: TS移行作業セッション（muse-ember-1.1）
- Approver: uptoy（リポジトリ所有者、2026-12-24 のコミット指示）
- Created: 2026-12-24
- Expiry: 2027-03-24
- Reevaluation: 2027-02-24
- Status: Active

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
