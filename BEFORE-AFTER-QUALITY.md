# BEFORE-AFTER-QUALITY 修正前後比較

- 対象コミット: `ad52c90bf4aa8acb585138c21d0bf5cb3e77cd42` (branch feature/own-host-env, working tree dirty during audit)
- 測定スナップショット: 2026-12-14 07:10 JST (audit window 06:35-07:10 JST; working tree was being edited concurrently by an external process, counts are timestamped snapshots)
- 監査体制: R01-R21コード監査 + D01-D21ドキュメント監査 (42担当、読み取り専用で実施、同時稼働上限6)

## 比較 (暫定)

| 項目 | Before (監査開始時) | After (今回適用後) | 証拠 |
|---|---|---|---|
| tsc | modes移行途中で277件→132件 | tsconfig硬化後exit0 (07:0x測定)、その後外部編集で一時赤 | 本セッション実行記録 |
| drift | 未接続で赤放置され得る | npm test/CIへ接続 (外部編集中は赤もあり得る) | package.json, workflow |
| target-lock | 空dirで永久詰まり | reclaim+signal、テスト4/4 PASS | test/target-lock.test.mjs |
| secrets hook | 命中断片を表示 / BASIC素通り | 表示なし / BLOCKED exit1確認 | /tmp一時repo実測 |
| heap上限 | なし | Dockerfile.basicへ384MB (未ビルド) | Dockerfile.basic |
| CI | なし | workflow追加 (未実行) | .github/workflows/poc-checks.yml |
| コードマップ | なし | gen-codemapで74 modules生成 | docs/generated/ |
| テスト総数 | 2303件 fail7 (R20) | 再実行は最終検証で確認 (AL11未解消ならfail継続) | 最終検証ログ参照 |

診断精度・セキュリティの退行有無は同一条件ベンチ未実施のため**未検証**と明記します (ツリー固定不能)。スコアはCODE-QUALITY-SCORE.md参照 (暫定48/100、修正で+数点の見込みだがP0/P1残存で不合格は不変)。
