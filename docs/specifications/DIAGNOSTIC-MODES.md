# DIAGNOSTIC-MODES

- Web mode語彙: simple/detailed/public等 (web-types.mts)。CLI語彙: simple/tls/detail (policy.mts)。体系を混同しない (D09-10)。detailedをCLIへ直接渡すと未知モードで拒否される。
- 簡易表示は subset の表示投影であり、内部実行とは別。伏せた項目は未実施として分母に残る (R12-13)。
- 本格診断に当たる単一の入口は無い (R12-13)。Web詳細とCLI Lab詳細は別系統。
