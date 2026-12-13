# CONSENT-POLICY

現行の意図と既知の欠陥を分けて書く。欠陥を仕様として固定しない。

意図:
- 対象ホストの同意記録に基づき診断範囲 (passive/detailed等) を判定する (web-consent.mts/web-mode-policy.mts)
- 取消後は通信を止める。監視はweb-consent-watch.mts

既知の欠陥 (未修正、CODE-REVIEW-FINDINGS参照):
- R09-01 台帳なしではWeb経路の同意ゲートが既定無効になる条件がある
- R09-02 CLI経路は台帳を読まない
- R09-03 並行書込みで取消しが復活し得る (AL11-F3)
- R09-04 取消し検出に最大600秒の盲目期間があり得る
- R09-05 信号を持たない工程は中断後も裏で通信する (R15-04同根)

新規コードで同意確認を迂回しないこと。consentRecord===undefined の扱いを変える場合はR09原簿の再現条件で検証する。
