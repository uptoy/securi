# 失効証跡のローカル検証コンテナ

> 本書のイメージ（`portfolio-crypto-tools:local` 等）は検証用であり、現行本番イメージ（`securi-portfolio:sakura-replay`、crawl5）ではない。インフラの正本は [INFRASTRUCTURE](../../../../docs/operations/INFRASTRUCTURE.md)、Cloud Run の実測記録は履歴である。

## Cloud Run での合成フィクスチャ検証

`Dockerfile.fixture` は既存の検証イメージを継承し、期限付きの合成公開証明書・署名済み応答だけを追加する。外部照会や任意入力は扱わない。専用の IAM 限定サービス `portfolio-crypto-fixture` で、匿名アクセスは403、認証済みの固定フィクスチャは200。リビジョン `portfolio-crypto-fixture-00002-mpr` で OCSP・CRL とも正常、失効、不正 DER の3件すべてが期待どおりだった。各検証プロセスの時間は4〜26 ms。課金対象時間と実請求額は未確認。[証跡](../../../out/cloud-crypto-fixture-ya5dkpnp/check.json)

合成フィクスチャは `sh deploy/cloud-run/crypto-tools/smoke.sh --public-fixtures /absolute/new-directory` で生成する。公開証明書と応答だけを名前付きコンテキスト `fixture` に渡す。この検証用サービスは公開診断の入力経路・採点とは独立している。実サイトの失効判定には証明書と対応する署名済み応答が必要。

## ローカルの管理者向け検証

### 承認済み保存証跡用 Cloud Run ワーカー

`Dockerfile.approved` は既存のローカル検証と同じ証明書・アーカイブ照合を実行する。ビルドの名前付きコンテキスト `approved` に、管理者が承認した `manifest.json`、公開の `leaf.pem`、`issuer.pem`、`roots.pem`、`response.der`、および対象の `archive/<元の保存ディレクトリ名>/` を用意する。アーカイブから同梱するのは `timings.json`、`egress.json`、`tool-outputs/testssl.json`、`tool-logs/testssl.stdout` の4点。秘密鍵や認証情報をビルドコンテキストに入れない。

マニフェストには `kind`（`ocsp` または `crl`）、`archive`（元のディレクトリ名）、`sourceSha256`（承認済みの `testssl.json` の SHA-256）を記載する。ビルドの `TLS_ARCHIVE` に同じディレクトリ名を指定し、実証済みの検証器イメージを `CRYPTO_IMAGE` に指定する。起動時には実際に使った検証器の SHA-256 を `VERIFIER_IMAGE_DIGEST` に設定する。Cloud Run 側は IAM を必須とし、`POST /approved-revocation` が固定ファイルだけを処理する。証拠が一致しなければ422と未確認を返す。

このワーカーはローカルの非 root・ネットワーク無効の Linux コンテナで起動し、実サイトの保存アーカイブに合成証明書を組み合わせた入力を422で拒否した。一致する実サイトの証明書と署名済み応答は未入手のため、ワーカーの Cloud Run デプロイや実サイトの失効判定は未実施。

### 通常の HTTPS 接続を証跡に使う場合

`node bin/capture-revocation-peer.mjs <新規出力ディレクトリ>` は登録済みの `[自社ドメイン]` に通常の検証付き HTTPS HEAD を1回送り、リーフと発行元の公開証明書、観測日時、両証明書の SHA-256 を保存する。stapling 応答があれば上限内の DER も保存する。現行実測では応答を受信しなかった。[観測証跡](../../../out/peer-revocation.HlZHRZ/capture/capture.json)

承認済みの信頼ルート束と署名済みの応答を用意した場合は、`Dockerfile.approved` の `captured` ターゲットを使う。コンテキストに `capture.json`、`leaf.pem`、`issuer.pem`、`roots.pem`、`response.der` と `manifest.json` を置く。マニフェストは `capture: true`、`kind`、`sourceSha256`（承認済み `capture.json` の SHA-256）を指定する。照合はその接続で観測したリーフ証明書に限る。

このイメージは、管理者が別途取得して保存した OCSP 応答または CRL と、対象の証明書チェーンを検証する。ポートフォリオのサービスイメージとは独立しており、Cloud Run への登録・配信や CA・対象サイトへの通信を伴わない。ビルドでは Debian の署名付きパッケージを使用し、OpenSSL の開発用・実行用パッケージを同じ版に固定する。コンパイラーはビルド段階に置き、最終段階では非 root で実行する。

`securi/poc` からビルドする。ビルドコンテキストに含めるのは検証用の C ソース2本。合成証明書・署名・失効データを使うスモークの生成にはローカルの OpenSSL、計測には Docker の cgroup v2 が必要。

```sh
docker build --platform linux/amd64 --pull=false \
  -t portfolio-crypto-tools:local -f deploy/cloud-run/crypto-tools/Dockerfile .
sh deploy/cloud-run/crypto-tools/smoke.sh portfolio-crypto-tools:local
```

保存用の JSON は `sh deploy/cloud-run/crypto-tools/smoke.sh --json` で出力する。実行時に Docker のローカル Unix ソケットとイメージ ID を確認し、各ケースでは cgroup の CPU 割当とメモリ上限を読み戻す。`cgroupCpuUs` は実行前後の `cpu.stat` の差分で、シェルの実行分も含む。ホストで測ったプロセス RSS や Cloud Run の課金時間とは別の値。

取得済みのファイルを照合するときは、公開証明書と署名済みデータだけを読み取り専用で渡す。`trusted-roots.pem` は管理者が承認済みの信頼アンカーで、対象サーバーから受け取ったチェーンと独立に用意する。

```sh
docker run --rm --pull=never --platform linux/amd64 --network none --read-only \
  --cap-drop ALL --security-opt no-new-privileges --pids-limit 64 \
  --cpus 1 --memory 512m --memory-swap 512m \
  --mount type=bind,src=/absolute/public-evidence,dst=/evidence,readonly \
  --entrypoint verify-ocsp-offline portfolio-crypto-tools:local \
  /evidence/leaf.pem /evidence/issuer.pem /evidence/trusted-roots.pem /evidence/response.der
```

CRL ではエントリーポイントを `verify-crl-offline` に変更し、最後の入力に `/evidence/crl.der` を指定する。終了コードは 0 が OCSP の正常または CRL に未掲載、1 が失効を確認、2 が未確認。判定は入力した証拠の対象・範囲・有効期間に限られる。

## 2026-12-13 JST の合成データ実測

Linux/amd64、CPU 1、512 MiB、ネットワーク無効。各ケースは新規コンテナ。処理時間はコンテナ内の壁時計でプロセス起動を含み、メモリは測定用シェルも含む cgroup 全体の最大値。

| 証跡 | 判定 | 時間 | cgroup 最大値 |
|---|---|---:|---:|
| OCSP 正常 | verified-good (0) | 89.050 ms | 8,527,872 B |
| OCSP 失効 | verified-revoked (1) | 112.736 ms | 8,503,296 B |
| OCSP 不正 DER | unverified (2) | 84.292 ms | 8,577,024 B |
| CRL 非掲載 | verified-not-listed (0) | 121.051 ms | 9,338,880 B |
| CRL 失効 | verified-revoked (1) | 134.842 ms | 8,372,224 B |
| CRL 不正 DER | unverified (2) | 220.209 ms | 8,089,600 B |

フィクスチャ生成と6コンテナの実行を含むスモーク全体は3.03秒。検証イメージのローカル ID は `sha256:6d72df93648ba8044f41d5df8dec3fc016fafaf7a13a5318602e210b0a94ff0d`、ローカル非圧縮サイズは334,959,053 B。実サイト由来の失効証拠と Cloud Run の処理時間・費用は未測定。

01:17 JST の追加計測でも6件すべて合格。実行時間は64.428〜115.956 ms、cgroup の CPU 時間は42.198〜87.556 ms、cgroup の最大メモリは6,561,792〜8,843,264 B。 [計測 JSON](../../../out/r4-crypto-docker-4uQ57B/results.json)
