# 06 API・データ契約

本章は目標契約である。現行のHTTP面は `POST /diagnosis`（form）、
`POST /results/:id/run`、`GET /results/:id/status` 等の非REST経路であり、
結果はプロセス内保持（最大20件、30分）で、永続DBは持たない。
目標契約への移行は本章末尾の移行手順に従う。パス・認証・ストアを
「実装確認後に合わせる」と先送りせず、写像表で現行との対応を固定する。
本章の REST／DB 構成は将来案であり、現行実装の記述ではない。

## 名称の写像（正）

| 仕様プラン | 表示名 | 現行コードモード | 備考 |
|---|---|---|---|
| 簡易 BASIC | 簡易診断 | simple（公開経路では public-simple を含む） |  |
| 詳細 DETAIL | 詳細診断 | detailed（公開経路では public-detailed を含む） | CLIの detail とは別物 |
| 本格 VERIFIED | 本格診断 | （現行にWebモードなし。CLI detail はloopback検証用） | 現行コードの verified は受動TXT証明であり、本格とは別種別 |

`CheckResult.checkId` は `02` の恒久IDを正とし、コードIDは `02` の写像列に従う。
判定 `status` は `04` の判定状態表と現行コード値の写像を正とする
（`CONFIRMED` は現行Web値なしで新設、`NOT_RUN` は現行では未確認に畳まれる、
`missing` は `MISSING` に対応する）。

## 現行のHTTP面

| 操作 | 現行パス | 備考 |
|---|---|---|
| 画面表示 | GET / | form は `method="post" action="/diagnosis"` |
| 診断受付 | POST /diagnosis（form） | JSON受付なし。同意は checkbox |
| 結果・状態 | GET\|HEAD /results/:id（report.html／report.pdf／status） | 進捗は status ポーリング |
| 再実行 | POST /results/:id/run | プロセス内ジョブ（最大20件、30分保持）。DB依存なし |

## API案（将来案）

現行→目標の対応は上表を正とする。移行完了までは現行経路を存続させ、
下表のパスを現行と混同しない。

| 操作 | パス例 | 認可・主な条件 |
|---|---|---|
| プラン取得 | GET /api/plans | 利用可否・理由を返す |
| 権限確認開始 | POST /api/authorizations | 本人認証、対象を正規化 |
| 権限確認状態 | GET /api/authorizations/:id | 所有者・管理権限 |
| 診断受付 | POST /api/diagnoses | 同意、許可、予算、プラン |
| 状態取得 | GET /api/diagnoses/:id | ジョブ所有者のみ |
| 中断 | POST /api/diagnoses/:id/cancel | 所有者または管理者 |
| 結果取得 | GET /api/diagnoses/:id/results | 所有者または承認済み共有 |
| PDF取得 | GET /api/diagnoses/:id/report | 同じアクセス制御を適用 |

診断受付例（将来案）:
```json
{
  "target": "https://example.com/",
  "plan": "DETAIL",
  "consentVersion": "terms-2026-12-13",
  "consentSchemaVersion": 1,
  "authorizationId": null,
  "idempotencyKey": "client-generated-uuid-v4"
}
```
サーバーで正規化し、利用可能なプラン、同意版、許可、対象、利用上限を検証。チェックの選択と通信予算はサーバーで決定する。

idempotencyKey の有効範囲は認証ユーザー×正規化対象×プランとし、保持期間は
ジョブ保持期間と同じとする。同一キー・同一ペイロードの再送は同一ジョブIDを返し
追加通信しない。同一キー・異なるペイロードは 409 を返す。
form経路ではサーバーが二重送信検出用の非可視キー（トークン）を発行し、
JavaScript無し環境でも同じ規則を適用する。
consentVersion は画面に表示した同意文の版、consentSchemaVersion は
同意レコードのschema版であり、混同しない。同意文の改訂時は旧版の同意を失効させ、
再同意を要する。

## 状態遷移

QUEUED → RUNNING → COMPLETED / PARTIAL / FAILED / CANCELLED / EXPIRED。
UI表示への対応は次を正とする: QUEUED=待機、RUNNING=確認中、
COMPLETED=完了、PARTIAL=一部完了、FAILED=失敗、CANCELLED=取消、
EXPIRED=期限切れ（結果は表示できない旨を明示する）。
PARTIAL とは、実行許可されたチェックのうち少なくとも1件が判定可能な状態で
完了したものを指す。判定可能なチェックが0件の場合は FAILED とする。
権限確認待ちは診断キューと分離する。終端状態からの再実行は新規ジョブ扱いとする。
取消は実行中ワーカーへ伝達し、伝達後の追加通信が無いことを通信ログで検証する。

## エラーコード（初期表）

| errorCode | HTTP | 利用者表示 | 再試行 |
|---|---|---|---|
| invalid-target | 400 | URLの形式を確認してください | 修正後に再試行可 |
| target-out-of-scope | 403 | 診断対象外です | 不可（権限確認後に再試行可） |
| authorization-required | 403 | 診断権限の確認が必要です | 権限確認後に再試行可 |
| authorization-expired | 403 | 権限の有効期限が切れています | 再確認後に再試行可 |
| consent-version-stale | 409 | 利用条件が更新されています。再同意してください | 再同意後に再試行可 |
| idempotency-conflict | 409 | 同じ送信キーが異なる内容で使われています | 新しいキーで再試行可 |
| busy | 429 | ただいま混雑しています | しばらくして再試行可 |
| budget-exceeded | 429 | 本日の診断上限に達しました | 翌日以降に再試行可 |
| job-expired | 410 | 結果の保持期限が切れています | 新規ジョブで再試行可 |
| internal-error | 500 | 診断を完了できませんでした | 再試行可（内部詳細は返さない） |

（内部例外・スタックトレース・内部ネットワーク情報は返さない。`03:27`参照。）

## データモデル案

- User（目標）: id, role, status。現行はBasic認証の資格名が所有者識別子であり、
  ロール・ステータスは持たない。ロール導入は認証方式の変更として移行手順で扱う。
- TargetAuthorization: id, ownerId, kind（passive／active-authenticated等）, host,
  allowedPaths, allowedCheckIds, method, validatedAt, expiresAt, revokedAt, limits
- ConsentRecord: id, ownerId, consentVersion, schemaVersion, kind, agreedAt
- PlanDefinition: key, version, enabled, eligibleRoles, checkIds, limits
- DiagnosisJob: id, userId, canonicalTarget, planVersion, authorizationId, status,
  timestamps, budget, errorCode（本章のエラーコード表に従う）
- CheckResult: checkId, ruleVersion, applicability, status, severity, confidence, evidenceIds, reason, remediation
- Evidence: id, observedAt, resource, method, redactedExcerpt, sourceReference, sourceUpdatedAt
- Report: jobId, reportVersion, generatedAt, snapshotId, accessPolicy
- AuditEvent: actorId, time, action, targetId, outcome, policyVersion

時刻系は全てISO 8601 UTCで保存し、表示変換は `04` に従う。

## API品質
入力検証、認証認可、CSRF対策（方式に応じて）、レート制限、エラーコード、監査、所有者以外のアクセス拒否。秘密、内部例外、スタックトレース、他ユーザー資料を返さない。結果スナップショットとPDFの判定ルール版を統一する。

## 移行手順（現行 → 目標）

1. 現行form経路を残したまま、JSON受付を並行に用意し、同一ジョブ保持規則で検証する。
2. プロセス内保持を永続ストアへ移す際は、保持期間と失効規則を先に決定してから切り替える。
3. 取消APIはワーカーへの取消伝達が検証できた後に公開する。
4. 旧経路の廃止は、結果スナップショット（`08`）が新旧で一致することを
   ゴールデンサンプルで確認してから行う。
