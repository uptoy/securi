# ブローカ権限分離の設計（R21-01、設計のみ・実施は承認後）

現行: replay ブローカ（`replay-broker.mjs`、systemd `securi-replay.service`）は `User=ubuntu` で動作し、補助グループ `docker` を持つため、Docker ソケット経由でホスト root 相当の操作ができる。ブローカが侵害されるとホスト全体が危険にさらされる。

## 目標形

- ブローカ専用システムユーザ `securi-broker` を作り、`User=securi-broker`、`Group=securi-broker`、`SupplementaryGroups=` なしで起動する。
- ブローカは Docker ソケットを直接触らず、root 所有の固定引数ヘルパー（`/usr/local/libexec/securi/deploy/` 配下。デプロイヤーと同居）経由でのみコンテナ操作を依頼する。ヘルパーは許可された操作（起動・停止・状態照会・ログ取得）のみ受け、引数は固定形に検証する。
- ブローカの権限は「ヘルパー実行」と作業ディレクトリ書き込みのみに限定される。`NoNewPrivileges`・`ProtectSystem`・`PrivateTmp` は現行設定を維持する。
- ubuntu の `docker` グループ所属は移行時にオーナーが決定する（外す場合は読み取り診断の代替手段を用意してから行う。Phase1 の root 所有移行と合わせて実施する）。

## 実施手順（承認後・ホストコンソール作業）

1. 専用ユーザ作成とヘルパー配置（root 所有・検証付き）。
2. systemd unit の `User=` 切替とヘルパー呼び出しへの差し替え（リプレイ経路の回帰確認を先に）。
3. 読み取り専用確認（ブローカから Docker ソケットへ直接触れないこと、ヘルパー以外を実行できないこと）。
4. 失敗時は unit とヘルパーを戻す（コンソールを開いたまま実施）。

## 非目標

- ブローカの機能変更（リプレイの仕様・入出力は変更しない）。
- コンテナ実行基盤の変更（rootless Docker / Podman 等は別途検討）。
