# DIAGNOSTIC-MODES

- Web mode語彙: simple/detailed/public等 (web-types.mts)。CLI語彙: simple/tls/detail (policy.mts)。体系を混同しない (D09-10)。detailedをCLIへ直接渡すと未知モードで拒否される。
- 簡易表示は subset の表示投影であり、内部実行とは別。伏せた項目は未実施として分母に残る (R12-13)。
- 本格診断 (honkaku) は、簡易診断と詳細診断の確認項目をすべて受動的に確認する方式として受理される (public-honkaku、publicOnly)。ページの巡回は行わない。能動検査はこの入口では実行されず、事前許可済み対象向けの管理者Lab環境に限る。Web詳細とCLI Lab詳細は別系統のままである。
