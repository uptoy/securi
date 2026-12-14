# DATA-UPDATE (D13原簿が詳細)

インフラの正本は [INFRASTRUCTURE](INFRASTRUCTURE.md) である。本書はデータ投影の生成手順のみを置く（イメージ名・サービス名・ポートは転記しない）。

対象: KEV / EOL / Retire投影 / 製品アドバイザリ / Carpathian。
- KEV: refreshKev (fetchImpl明示) → SOURCE.json各欄更新 → bin/project-web-kev.mjs で投影再生成 → verify-release-feeds/stage-engine検証。実行CLIはbinに無い (D13-02)。
- EOL: bin/fetch-eol.mjs は data/eol-projection.json を更新し、既定パスでは data/eol/projection.json への原子ミラーと SOURCE.json 同期も行う（明示出力パス時は行わない）。期限基準はgeneratedAt+45日 (D13-03)。
- Retire: 確認済みコミット日時 (正規ISO、未来不可) で project-web-advisories.mjs (CVE+GHSA 含む、R14-01修正済み)。出所・生成日時・生成コマンド・件数は poc/data/retire/SOURCE.json に記録する。
- 製品アドバイザリ: reviewedAtを手で進めない。提供元確認の都度記録し直す。出所・件数・SHA-256は poc/data/product-advisories/SOURCE.json に記録する。
- Carpathian: 生成から2時間で失効。古い投影を使い回さない (D13-07)。
- 鮮度判定は種別ごとに実装が分かれる (web-data-freshness.mtsは診断経路に未配線、D13-06)。失敗時挙動の表はD13-08。
