# 設計資料14件 実装対応表

設計資料は `securi-design.zip`（設計資料zip、00〜13）（00〜13）。本番反映は2026-12-15に完了（コミット `38251d16`、訪問収集と企業情報の外部取得は無効のまま）。状態の定義: 実装済み / 部分実装 / 未実装 / 承認待ち（無効化して実装済みを含む）。

| 資料 | 区分 | 状態 | 根拠・備考 |
| --- | --- | --- | --- |
| 00 README | 全体方針 | 実装済み | 追加機能は承認後段階導入の原則で運用。未承認収集・外部取得は既定無効 |
| 01 database | SQLite WAL・単一書き込み・バックアップ | 部分実装 | `poc/src/web-db.mts`（WAL/busy_timeout/冪等DDL）。バックアップは `poc/bin/backup-audit-db.mjs`（チェックポイント+世代管理）。自動実行のタイマーと復元訓練は未実施（[BACKUP-RECOVERY](BACKUP-RECOVERY.md)） |
| 02 schema | 論理スキーマ28候補 | 部分実装 | 実装は scan_jobs / consent_records / consent_denials / audit_meta / usage_events / companies / crm_* の12テーブル。結果JSONの分割テーブルは検索需要がないため未作成（[DATABASE-SCHEMA](DATABASE-SCHEMA.md)） |
| 03 jobs-access | ジョブ・アクセス制御 | 部分実装 | 状態遷移・再起動復旧・期限・再試行上限・所有者トークンのハッシュ保存は実装済み。冪等キーは未実装（受付制限と保持枠で抑制） |
| 04 visitor-data | 入力者情報 | 無効化して実装済み | 収集基盤（`usage_events`・UA粗分類・参照元ホスト化・UTM許可リスト）は実装済みだが既定無効。本番収集は未開始（[VISITOR-DATA-SPEC](VISITOR-DATA-SPEC.md)） |
| 05 retention-privacy | 保存期限 | 部分実装 | ジョブ30日（承認・本番設定済み）、訪問イベント90日削除、拒否ログ180日削除を実装。PDFの24時間分離と匿名集計1年の管理は未整備（[DATA-RETENTION-POLICY](DATA-RETENTION-POLICY.md)） |
| 06 site-classification | 種別・業種判定 | 部分実装 | ラベル拡張済み（EC/SaaS/企業/ブログ/ニュース/採用/LP/ポータル/予約/会員制）。業種の自動判定は根拠データ不足のため未実装。重点観点は表示のみ |
| 07 diagnostic-modes | 診断方式 | 実装済み | 3方式・比較表・受動限定・未確認分離は実装済み |
| 08 ui-visualization | 可視化 | 部分実装 | カバー率・積み上げ棒・件数・進捗・PDF共通モデルは実装済み。履歴比較の時系列グラフとPDF比較は未実装 |
| 09 company-enrichment | 企業情報補完 | 無効化して実装済み | 正規化・名寄せ・JSON-LD抽出と無効化アダプターを実装。外部取得は未承認のため通信しない（[COMPANY-ENRICHMENT-SPEC](COMPANY-ENRICHMENT-SPEC.md)） |
| 10 sales-crm | 営業・CRM | 部分実装 | 企業・連絡先・拒否リスト・スコア・提案・商談・履歴・CSVを管理者限定で実装。自動送信は実装せず、提案は人手レビュー前提（[SALES-CRM-SPEC](SALES-CRM-SPEC.md)） |
| 11 analytics | 運営分析 | 部分実装 | 日別集計（方式別・中央値・P95・少数抑制）と管理画面を実装。週次/月次・再診断率・OSS別失敗・営業指標は未実装（[ADMIN-DASHBOARD-SPEC](ADMIN-DASHBOARD-SPEC.md)） |
| 12 capacity-operations | 容量・運用 | 部分実装 | 制限類は維持。DB/WAL容量は管理画面で表示。負荷試験と本番復元訓練は未実施 |
| 13 roadmap-acceptance | 順序・受入 | 部分実装 | 順序どおり基盤→収集→判定→CRMを実装。品質95点の再採点は未実施（61点は旧スナップショット） |

## 同時に直した欠陥

- root所有デプロイヤーの環境変数名の綴り不一致（`SECURIP_PUBLIC_BASE`）を修正し、allowlistへ `SECURI_DB_DIR` を追加（[deploy-root-owned.test.mjs](../../poc/test/deploy-root-owned.test.mjs)）。
- `web-js-analysis` の精密化は統合時点で大半が同等化済みと確認。残る2点の意味差（改行を跨ぐ引用符探索、PEMの枠必須）は要否判断待ち（[REMAINING-TASKS](REMAINING-TASKS.md)）。
