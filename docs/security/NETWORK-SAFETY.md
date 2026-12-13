# NETWORK-SAFETY

- 公開経路: validatePassiveTarget (登録ホスト一致・数値/IP表記・IDN・末尾ドット拒否) → DNS全件解決し非公開を含めば拒否 → 固定IPへ接続 (Host/SNIは登録名)、ポート80/443、証明書検証、リダイレクト追従なし (R10良好層)。
- リダイレクト確認は接続せず同一ホストHTTPSのみ (web-passive)。probe層は同一ホスト・上限2回・毎回再検査。
- 固定allowlistフィードもリダイレクト拒否。IP固定は無い (R10-06、証明書が実質バリア)。
- egress: Sakuraはiptables等 (R10-08原簿)。Cloud Run側の強制はコード外で未確認 — 断定しない。
- Lab能動ツールは対象文字列をloopback固定するが、ツール自身のリダイレクト/クロールはコードで止められない (R10-04)。
