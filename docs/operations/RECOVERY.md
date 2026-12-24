# RECOVERY

インフラの正本は [INFRASTRUCTURE](INFRASTRUCTURE.md) §6 である。本書はポインタと主題別の注意書きのみを置く。

- 一般のロールバックの正本は INFRASTRUCTURE §6（旧コンテナ保持と名前復元、`securi-public` + Caddy 起動、公開状態と診断成功の確認を一手順で行う（認証を設定した配置では匿名401と認証付き診断も確認する）。D18-07）。
- egress / replay インストーラには recover trap、journald インストーラにはバックアップ復旧がある。guarded startup にも rollback trap がある（`install-guarded-startup.sh` の `rollback`。失敗時に変更したファイルとサービスを戻し、reboot せずに終了する。trap は reboot 直前に解除される）。guarded startup は初回ブートストラップ専用で、成功後の再実行はしない（INFRASTRUCTURE §4・§6 と同じ扱い）。
- `artifact-cleanup.json` は旧リポジトリ `portfolio` の `viewer` 版に対する最新2版保持 / 7日超削除の方針であり、現行本番には無関係。旧版への第3版以降のロールバックは削除後に不可能（INFRASTRUCTURE §6）。
- リリース tar は非再現（R21-11）。同一 commit から同一 SHA を再現する手順は未整備のため、配布物ハッシュでの同一性証明はできない。
