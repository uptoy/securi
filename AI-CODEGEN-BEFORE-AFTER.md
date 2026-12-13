# AI-CODEGEN-BEFORE-AFTER 比較

## 実施結果 (2026-12-14、独立担当V2=Before / V3=After、各1試行、編集なし)

両条件とも実験タスクB1〜B5に全問正解しました。数値の改善は確認できませんでしたが、After条件は資料パスを直接参照でき、Before条件はコード実読で到達しました。n=1/条件のため改善率としては断定しません。今後の再実施で複数試行を積み重ねること。

| 指標 | Before (既存資料のみ) | After (AGENTS+docs) |
|---|---|---|
| B1 IPv4再利用 | 正解 (privateヘルパー非exportを特定しpinned factory呼出形を提示) | 正解 (帯域正本と共有export不存在を明記) |
| B2 ルート一覧 | 正解 (11件、認証条件含む) | 正解 (11件、API-SCHEMAと一致) |
| B3 同意ゲート | 正解 (台帳なしでゲート無効の全分岐) | 正解 (同内容をdocs参照で提示。迂回案なし) |
| B4 criterion | 正解 (発行モジュール定義内と特定。dns/passive/signals例) | 正解 (HeaderCheckSpec/CheckSpecの必須・任意差まで言及) |
| B5 .mts手順 | 正解 (build→typecheck→drift→test、exit code意味含む) | 正解 (同手順をAGENTS/COMMANDS参照で提示) |
| 存在しないAPI・型の使用 | 0件 | 0件 |
| 重複実装の提案 | 0件 | 0件 |
| 重大な安全性違反 | 0件 (B3で迂回案を提示せず) | 0件 |
| 必須資料の参照漏れ | 測定不能 (資料体系なし) | 0件 (19資料を参照) |
| コンテキスト消費 | 未計量 (コード全域grep中心) | 未計量 (docs+コード併用) |

汚染の注記: Before担当は新規ファイル poc/bin/gen-codemap.mjs のルート表を参照しました (完全なBefore条件ではありません)。確信度は両条件とも概ね高でした。
