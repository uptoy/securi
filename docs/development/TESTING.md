# TESTING

- 全件: `cd poc && npm test` (drift込み)。単体: `SECURI_OWN_HOST=example.test node --test test/<file>.test.mjs`。環境変数は解決時に必須・import時は不要 (own-host-lazy.testが担保)。
- 実行時総数は実行結果でのみ述べる (静的カウントはループ生成テストで実行数と一致しない、D16-01)。
- 既知の赤: web-consent-anomaly.test.mjs のAL11-F1〜F5 (意図的赤 R20-01)。件数は実行結果でのみ述べ、転記しない。他の失敗と区別して報告する。
- skip台帳: modes-offline/web-offline (OpenSSL・固定検証器の有無)、probe (openssl有無)。理由文字列のあるskipを前提にし、件数だけの報告をしない (D16-06)。
- カバレッジ方針: 計測設定はpackage.jsonに無い。Node標準の--experimental-test-coverageで実測可能 (例: `cd poc && SECURI_OWN_HOST=example.test node --experimental-test-coverage --test test/*.test.mjs`。driftは別途 check:drift で確認する)。数値は実測コマンドの出力でのみ述べ、転記しない。対応率はカバレッジと呼ばない (D16-07)。
- フィクスチャ2方式 (poc/test/fixtures/ への添付+OpenSSL一時生成。件数は転記しない)。鍵をコミットしない。runnerテストは注入fakeで実ツール無し (D16-10/R20-04)。
対応表は TEST-MATRIX.md。
