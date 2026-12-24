# Removed / simplified features — ALL FIX wave (2026-12-24)

記録日: 2026-12-24。根拠は `remaining-tasks.csv` の再評価（Phase 0）と git diff 実測。
数値はすべて実行コマンドの出力に基づく。

## 削除（REMOVE）

| 対象 | 理由 | 影響範囲と確認 |
|---|---|---|
| `WhatWeb/`（vendored OSS一式、tracked 1942ファイル） | 未配線の死荷重（T-049）。製品コードから一度も参照されていなかった | `git rm` で削除（ステージ済み）。`poc/src` の import は元々無し。`THIRD-PARTY-COMPONENTS.md` の行を削除。描画側OSS表の WhatWeb 行を `poc/src/render.mts` から削除し、関連テスト期待を是正 |
| `http-observatory/`（vendored OSS一式、tracked 82ファイル） | 未配線の死荷重（T-049）。製品は自前の passive チェックで代替済み | 同上。`poc/test/vps-caps.test.mts` の compose 検証から observatory ブロックを除去 |
| `tools/fetch-vendored.sh` の WhatWeb / http-observatory 取得ピン | 上記削除に伴う追随 | スクリプト内の該当ピンと取得先を削除。自作スクリプト自体は維持 |

削除規模（git 実測）: staged 2024ファイル、1,383,958行削除（大半はvendored本体とそのテストデータ）。
製品コード（`poc/src`）の公開インターフェースへの影響は無い（両ディレクトリへの import・動的 import は無し）。ただし保存済み HTTP Observatory 結果（`results/2026-12-12/` 固定JSON）の表示経路（`hoResult`/`HoReference`）は削除せず意図的に残存させており、これは死コード寄りの残存リスクとして再監査で記録した。

## 簡素化（SIMPLIFY）

| 対象 | 内容 | 理由 |
|---|---|---|
| 冪等性キー | 「owner+target+分単位時刻」の自動生成キーを廃止し、クライアント明示 `idempotency-key` ヘッダがある場合のみ重複排除（`poc/src/web-audit-routes.mts`） | 自動キーは同一対象の別診断・件数制限・所有者枠を潰していた（T-026の副作用是正） |
| ツール解決順 | 候補絶対パス優先から「env上書き→PATH→候補」の順へ変更（`poc/src/modes.mts` `resolveToolPath`） | 候補優先はPATH上の実行環境スタブと運用者のPATHを無視し、実nucleiを意図せず長時間実行する事故を起こした。安全性は版ピン照合（fail-closed）で担保 |
| 鮮度判定 | フィード毎の個別実装を `poc/src/web-data-freshness.mts` の共有判定へ一本化（上限45日＋未来誤差1日） | T-007（45日一斉失効）の根本原因は個別実装の不揃い。境界の定義を1箇所にした |
| 免責文 | `poc/src/policy.mts` の `REPORT_DISCLAIMER` を正本とし、web-ui 側の複製文言を統一 | 文言の二重管理による乖離防止（T-045/T-046関連） |
| 非公開化したexport | `RETIRE_MAX_DATA_AGE_DAYS`（evaluate）と `validateValibotLockfile`（stage-engine）は内部利用のみのため `export` を外した | knip ラチェット（baseline 140件）を上げずに新規内部部品を増やすため |

## 削除しなかったもの（意図的に残した）

- Web-Check bridge/adapter（`poc/src/web-check-*.mts`）: 既定OFFで配線済み。無効化時の「未確認」表示は保持（T-050は部分対応として残存リスクを記録）。
- Semgrep 孤立実装: 実行経路は存在する（main lab 詳細）。削除は再監査で要否を再判定する。
- 旧FortiGate等の互換コード: 実コードで使用中のため削除対象外とした。
