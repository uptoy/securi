# データベーススキーマ（実装版）

正本は `poc/src/web-db.mts` のDDLとRepositoryメソッド。SQLite（node:sqlite、WAL、busy_timeout 5000ms、foreign_keys ON）を単一プロセスで使う。外部キーで参照するテーブルは `companies` のみ（連絡先・スコア・提案・商談・履歴が参照）。外部キーは親行を削除しない設計のため、削除時の扱いは発生しない。

## テーブル

| テーブル | 保持内容 | 構造化の理由 |
| --- | --- | --- |
| `audit_meta` | スキーマ版数、同意台帳の封筒テキスト verbatim | 台帳の検証・署名は同意ストアが担い、DBは保存先に徹する |
| `consent_records` | 台帳レコードの行写し（検査用） | 全体書換えの保存先。payloadが正本 |
| `consent_denials` | 拒否ログ行 | 追記専用の監査ログとして検索・期限削除が要るため構造化 |
| `scan_jobs` | ジョブ状態、所有者ハッシュ、レポートJSON、PDF | 期限削除・所有者分離・集計に状態列が必要。レポート本体はJSONで十分（分割すると整合コストが増える） |
| `usage_events` | 訪問イベント（収集フラグ有効時のみ） | 日別傾向の集計に構造化が必要。生IPは持たない |
| `companies` | 公開企業情報（営業用に分離） | 診断履歴と混ぜない。domainで名寄せ |
| `crm_contacts` | 公開窓口・連絡可否 | 拒否リスト照合結果（contactable）を保存 |
| `crm_suppressions` | 営業拒否リスト | 連絡前の必須照合先 |
| `crm_scores` | ルーブリック6項目（未知はNULL） | 合計は算出時に出す。部分スコアで順位付けしない |
| `crm_proposals` | 提案分類と人手レビュー状態 | 承認前は連絡不可の運用ゲート |
| `crm_deals` | 商談段階・金額・成約/失注 | 営業管理 |
| `crm_activities` | 営業履歴（手入力のみ） | 自動送信はしない。記録専用 |

## 構造化しないもの（設計候補の見送り理由）

`scan_results` / `scan_findings` / `scan_evidence` / `detected_technologies` / `vulnerability_matches` / `certificates` / `dns_records` / `scanned_pages` はレポートJSON内にあり、表示と単一所有者の取得にしか使わないため分割しない。横断検索（CVE別・製品別）が必要になったら、その時点で分割する。`sessions` は所有者ハッシュで代替し、`targets` / `reports` / `scan_cache` / `feedback` / `daily_statistics` は現時点で検索需要がないため作らない（日別集計は `scan_jobs` から都度計算）。

## マイグレーション

- スキーマ版数は `audit_meta.schema_version`（現行2）。起動時に冪等DDL（CREATE IF NOT EXISTS / ALTER追加）を適用してから版数を記録する。
- 既存データは移行不要（新規テーブルは空で始まる）。同意台帳のファイル→DB取り込みは、DBが空のときの起動時シードで行う。
- 索引: `scan_jobs(expires_at, owner_hash, created_at)`、`usage_events(ts)`、`crm_* (company_id)`。

## Repositoryと検証

- 型付きメソッドを `web-db.mts` の `AuditDatabase` が担う。呼び出し側はルート層の境界検証（項目・長さ・数値範囲）を経てから書く。
- 環境変数の境界検証はValibot（`poc/bin/portfolio.mjs`）。CRMペイロードはルート層で厳格に検証し、不正な型・範囲は400で拒否する。
- トランザクションは台帳の全体置換で使用。単行のupsert/追加は単文の原子性に依存する。
