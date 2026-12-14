# DATA-SCHEMA

- 型の正本は poc/src/web-types.mts (共通Finding等)。実行時データは生成物.mjs側の検証を通るものだけを信頼する。
- Web報告形: target/observedAt/httpStatus/checks を核とし検査行は開放形 (未知欄許容、D07-13)。CLIのfindings.jsonとは別物。
- 診断データ投影: data/kev-projection.json / eol-projection.json / retire-projection.json / product-advisories.json。鮮度と更新手順は operations/DATA-UPDATE.md。

## 型の語彙（Finding / WebFinding / WebCheck は別物）

定義の正本は `poc/src/web-types.mts`。自動変換はしない。

| 語彙 | 定義 | 用途と表記 |
|---|---|---|
| `Finding` / `FindingInput` / `FindingSeverity` | `normalize/common.mts` が生成（型は web-types.mts） | CLI `findings.json` の指摘形。深刻度は小文字（`info`〜`critical`）、未知値は `info` に寄る（既知の問題として FINDING-STATES.md に明記） |
| `WebFinding` / `WebFindingSeverity` | web-types.mts（Goal3共通所見） | Web診断の共通所見形。深刻度は大文字（`Critical`〜`Info`）で根拠（`severityBasis`）が必須。不正な深刻度は拒否し、`info` へ寄せない |
| `WebCheck` / `WebCheckStatus` | web-types.mts | Web報告の1項目行。`status` は observed/missing/review/unconfirmed/not-applicable の5値で、深刻度ではない状態軸。行は開放形（未知欄を保持） |

- 変換層は `web-finding-normalize.mts`（`LegacyFindingInput` を `FindingInput` 基礎に広げた入力）と web-types.mts の検証述語・変換（`parseWebFinding`、`toWebFindingSeverity`）である。欄名の対応（例: `detectedBy`↔`tool`、`vulnerabilityName`↔`title`）は WebFinding の定義コメントに従う。
