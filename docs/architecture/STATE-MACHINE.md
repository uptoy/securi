# STATE-MACHINE

- ジョブ状態 (Web): queued|running|completed|failed (D07-07)。中断した診断がcompletedに畳まれる既知の非対称あり (D08-03)
- 進捗step: 0〜7 (web-audit.mts段階名)。未知段階ではstep=0、message省略があり得る
- 同意: 台帳記録は二値 (有効/失効)。実行時は派生判定+監視状態が重なる (D08-09)。詳細は CONSENT-POLICY.md
- 所見状態は層ごとに語彙が異なる (FINDING-STATES.md)。相互変換は自動で行わない
