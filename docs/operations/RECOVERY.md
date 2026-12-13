# RECOVERY

- egress/replayインストーラにはrecover trap、journaldインストーラにはバックアップ復旧がある。guarded-startupには復旧が無い (R21-10)。
- 一般のロールバックは poc/README.md 運用節が正本。旧コンテナ保持と名前復元、securi-public+Caddy起動、匿名401と認証付き診断の確認を一手順で行う (D18-07)。
- artifact-cleanupは最新2版保持/7日超削除。第3版ロールバックはクリーンアップ後に不可能 (R21補足)。
- リリースtarは非再現 (R21-11)。同一commitから同一SHAを再現する手順は未整備のため、配布物hashでの同一性証明はできない。
