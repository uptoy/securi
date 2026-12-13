# オフライン・ブラウザー再生

> 本書のイメージ（`securi-browser-replay:local`）はローカル検証用であり、現行本番イメージ（`securi-portfolio:sakura-replay`、crawl5）ではない。インフラの正本は [INFRASTRUCTURE](../../../../docs/operations/INFRASTRUCTURE.md) である。

承認済みの保存済みフィクスチャ、または合成フィクスチャを Chromium で短時間再生するローカル向けワーカーです。独立したコンテナで JSON を標準入力から読み、観測結果の JSON 1 行を標準出力に返します。

## 入出力

- 入力は `{"html":"...","assets":[{"path":"/app.js","contentType":"application/javascript","body":"..."}]}` です。HTML は `https://replay.invalid/`、資産は同じオリジンの入力で指定したパスとクエリにだけ割り当てます。元の取得先の情報や認証情報を含まない、再生を許可済みの入力を使います。
- スクリプト参照の件数と、Chromium がメインページで記録したスクリプト起点の要求件数を返します。これらの件数には遮断された要求も含めます。資産の応答、未登録資産、別オリジン、GET・HEAD 以外、追加の画面遷移、WebSocket を区別します。
- Cookie は再生後にブラウザーに残った、名前と値を除いた属性を返します。今回の入力は HTTP の Set-Cookie ヘッダーを再生しません。元のサイトの動作、元のオリジン固有の扱い、観測時間外の要求は未確認です。
- 観測結果の `capabilities` は、Chromium の版、起動時に通過したプロセス・ネットワーク確認、ブラウザーの通信設定です。ブラウザー内蔵の Chromium サンドボックスは無効で、隔離にはコンテナのプロセス制限と専用ネットワーク名前空間を使います。
- 観測時間はページ応答開始の確定から 600 ms、ブラウザーによる HTTP(S) 要求の処理上限は 100 件です。入力上限は 2 MiB、HTML は 512 KiB、資産は 48 個かつ各 128 KiB です。失敗時は `unverified` と理由を出力して終了コード 1 を返します。

## 既存のローカル環境で実行

テーマのルートから実行します。独立したオプションのビルドターゲットが、ローカルに保存済みの固定版 Playwright イメージと、導入済みの同じ版の `playwright-core` を使います。`docker image inspect` が失敗した場合は、ローカルのベースイメージが用意されるまでビルドを保留してください。

```sh
replay_dir=securi/poc/deploy/cloud-run/browser-replay
replay_base=mcr.microsoft.com/playwright@sha256:3bed4b1a12f2338642f3d8cba28e291deef3c66bd4a964bbeb3e57bbff511dbd
docker image inspect "$replay_base" >/dev/null &&
  docker build --platform linux/amd64 --target browser-replay --pull=false --network none \
    --build-context playwright_core="$PWD/node_modules/playwright-core" \
    -f "$replay_dir/Dockerfile" \
    -t securi-browser-replay:local securi/poc
```

```sh
docker run --pull=never --platform linux/amd64 --rm -i --init \
  --network none --cap-drop ALL --security-opt no-new-privileges \
  --read-only --tmpfs /tmp:rw,nosuid,nodev,size=96m --pids-limit 128 \
  --memory 512m --memory-swap 512m --cpus 1 \
  securi-browser-replay:local < fixture.json
```

専用のネットワーク名前空間を使い、ホストのサービスや他のコンテナの名前空間を共有しないでください。ワーカーはブラウザーを起動する前に、有効なネットワークリンクがループバックだけであること、非root、Linux capabilities が空であること、no-new-privileges と seccomp フィルタが有効であることを確認します。Playwright で Service Worker をブロックし、HTTP(S) を入力だけで応答し、WebSocket を閉じます。ブラウザー自体の外向き通信はコンテナのネットワーク隔離で遮断します。

cgroup v2 の `memory.peak` が読める場合は、ブラウザーを閉じた後にコンテナ全体のピークと制限をバイト数で返します。合成フィクスチャでの値は、そのコンテナ・ブラウザー・入力での結果です。
