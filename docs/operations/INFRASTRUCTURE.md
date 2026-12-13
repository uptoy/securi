# INFRASTRUCTURE

本番はさくらVPS。Cloud Runは履歴 (実行可能な手順の形で残っていることに注意、D18-10)。M1は検証・ステージング専用 (arm64ビルド、さくら用と混同しない D18-08)。

- ホスト前提ファイル: /etc/securi/egress.env、作業ディレクトリ、認証env (works-auth.env)。実体はツリー外。
- 環境変数の置き場: egress.env.example参照。ユニット側へenvを追加しても効かない場合がある (securi-public.service注記、D18-11)。
- Docker: poc/deploy/** はdigest固定基底・非root・cap-drop/read-only。ARG基底のdigest強制なし (R21-04)。
- 本番イメージ名の資料間不一致に注意 (D18-02)。再作成前に稼働中コンテナのイメージを確認する。
