# COMMON-MISTAKES (監査で確認したAI誤実装パターン)

| 誤り | 正しい方針 | 出典 |
|---|---|---|
| 生成物.mjsだけ編集してdrift赤/陳腐化 | .mts編集→build:ts→typecheck→check:drift | R01-10/R03-12 |
| 旧skip-list (evaluate/modes未移行) を信じる | 現行はtarget-lockのみ未移行。generatedで確認 | R02-01/D06-02 |
| 存在しないAPI/型 (--port、/api/*、CSRF検証) を前提にする | ルートはAPI-SCHEMA.jsonが正。roleは権限に使われない | D07-08/D07-09 |
| 導入済みOSSと実行中OSSの混同 (WhatWeb参照のみ、Semgrep未接続) | docs/specifications/OSS-INTEGRATION.md の接続状態表 | D10 |
| 未確認を安全・設定なしに寄せる | 未確認は平均から外れるだけ。等級はgradeReasonsで読む | D09-06 |
| カバー率を安全度と読む / 分母を縮める | 定義はDIAGNOSTIC-RULES.md。対象外だけ分母から除く | D09-03/R12-04 |
| Dockerへの同梱漏れ (手書きCOPY一覧) | stage-engine閉包と突合する。basicは手列挙に注意 | R01-06/R06-08 |
| 同意チェックボックスだけで詳細可と誤認 | 台帳条件とmode分岐を確認する | D07-05/R09 |
| 旧数値 (テスト総数・移行率) の転記 | 実測コマンドかgenerated JSONのみ | D02-04 |
| Cloud Run手順を現行と誤認 | 本番はさくらVPS。Cloud Runは履歴 (docs/operations/) | D18-01 |
