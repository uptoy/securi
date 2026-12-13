# TROUBLESHOOTING (症状→参照)

| 症状 | 参照 |
|---|---|
| drift FAIL (DIFF) | .mtsを直してbuild:tsを再実行。生成物.mjsを直接直さない |
| drift BUILD-FAILED | tscエラーが先。型エラーを直すまでdriftは進まない |
| SECURI_OWN_HOST未設定で失敗 | 単体実行にも環境変数を付ける (TESTING.md) |
| TLSテストがskipされる | probe.testのopenssl探査はmacOSパス固定 (R20-07)。CIではskipが正常動作として扱われる |
| lockが詰まる | target-lockの古い空dir/markerを確認。stale reclaim実装済み (R15-01修正) |
| テストが常時7件赤 | AL11既知赤 (R20-01)。新規失敗と混同しない |
| 診断が429になる | 同時1ジョブ+間隔制御 (R16良好層)。実行枠が固着していないか確認 (R15-12) |
