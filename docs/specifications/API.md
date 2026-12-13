# API (HTTP正本。詳細な証拠はD07原簿)

権威: docs/generated/API-SCHEMA.json (9経路+静的帳票2)。診断受付はJSON APIではなくフォームPOSTのみ。存在しないもの: /api/* 一覧取得・取消し用エンドポイント、起動引数 (--port等)。

| 経路 | 方法 | 備考 |
|---|---|---|
| /healthz | GET/HEAD | 認証不要、固定本文ok |
| / | GET/HEAD | 完全一致。クエリ・末尾スラッシュ不可 |
| /assets/audit-progress.js | GET/HEAD | 進捗スクリプト配信 |
| /diagnosis | POST | form-urlencoded、本文2048B以下、urlちょうど1件、Origin完全一致必須。成功303。429は受付のみ |
| /results/:id | GET/HEAD | 所有者スコープID。期限切れ・他人のIDはHTML404 |
| /results/:id/status | GET/HEAD | 成功時のみJSON {state,step,message?}。失敗系はHTML |
| /results/:id/report.html / .pdf | GET/HEAD |  |
| /results/:id/run | POST | 失敗でも303 (理由は結果画面)。GETでは開始不可 |
| /report.html /report.pdf | GET/HEAD | 静的帳票モード時のみ (portfolio.mjs登録) |

エラー形式は三系統: 診断失敗=HTML、入口失敗=短い平文、進捗成功=JSON。POST+未対応経路は405、GET+未対応は404 (D07-02)。
認証はBasic/Cloudflare/IAP切替 (portfolio.mjs)。診断設定がある場合はBasic必須。環境変数は約50件で起動引数なし。roleは解決されるが権限判定に使われない (D07-08/R08-02)。
CLI契約は入口ごとに違う (diagnose/diagnose-shared/diagnose-offline/run-lab)。終了コードと--helpの有無はD07-10/11/12参照。OpenAPI自動生成は不可 (手書き部分スキーマのみ可、D07-13)。
