# 保存データ・論理スキーマ
|テーブル|主要項目|
|---|---|
|sessions|ID、token_hash、作成・期限・失効日時|
|targets|正規化URL、host、登録可能ドメイン|
|scan_jobs|session/target/consent ID、要求・実行モード、状態、進捗、試行、heartbeat、開始終了、期限|
|scan_results|job ID、ルール版、schema版、各状態件数、期限|
|scan_findings|result ID、rule ID、分類、状態、重要度、確度、影響、改善策、根拠URL|
|scan_evidence|finding ID、取得元、OSS版、マスク済み根拠、hash、取得時刻|
|scan_steps / scan_errors|工程、時刻、エラーコード|
|detected_technologies / vulnerability_matches|製品、版、確度、CVE、CVSS、KEV、EOL、照合根拠|
|certificates / dns_records / scanned_pages|証明書期限、DNS設定、対象ページと応答|
|consent_records / authorized_targets|同意範囲、規約版、取消、署名、別途確認済み許可|
|access_tokens / rate_limits / audit_logs / blocked_requests|権限、期限、制限、監査、拒否理由|
|reports / scan_cache|生成版、参照、期限、キャッシュ条件|
|engine_versions / data_source_versions|エンジン・データ版、更新日時|
|system_metrics / deployment_history|資源、稼働、リリース証跡|
|usage_events / daily_statistics / feedback|匿名イベント、集計、任意評価|
論理候補28テーブル。実装時は既存構造を確認し、不要な分割・重複を避ける。集計は個別結果と整合させる。
