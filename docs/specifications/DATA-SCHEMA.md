# DATA-SCHEMA

- 型の正本は poc/src/web-types.mts (共通Finding等)。実行時データは生成物.mjs側の検証を通るものだけを信頼する。
- Web報告形: target/observedAt/httpStatus/checks を核とし検査行は開放形 (未知欄許容、D07-13)。CLIのfindings.jsonとは別物。
- 診断データ投影: data/kev-projection.json / eol-projection.json / retire-projection.json / product-advisories.json。鮮度と更新手順は operations/DATA-UPDATE.md。
