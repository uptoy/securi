# DB基盤
さくらVPS 2GBではSQLite WALを第一候補とする。永続ボリューム、外部ポートなし、外部キー、トランザクション、SQLマイグレーション、Valibot境界検証、バックアップAPI、復元試験。Drizzleは既存依存と比較して採否判断。単一書き込み主体、busy timeout、WAL容量監視。PostgreSQL移行は競合・負荷の実測で判断。
