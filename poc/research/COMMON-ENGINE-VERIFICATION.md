# 共通診断イメージの統合検証

## イメージと実サイト

- `bin/stage-engine.mjs` は Web とローカル CLI の入口から到達するモジュールを解決し、検証済みデータとライセンス・通知ファイルを追加する。今回のマニフェストは31ファイル、22モジュール。再作成したマニフェストの一致を確認した。ローカル全ツリーや資格情報はビルドコンテキストに含めない。
- `Dockerfile.engine` はこの名前付きコンテキストから、Web・CLI・Unbound を含む同一イメージを生成する。amd64 イメージは `sha256:a172728d7d1dac65c6a412b4d1288da0478c94324630637b301124210c413c27`、約93.4 MB。1 vCPU・512 MiB、非 root、ネットワークなしで認証、同梱ファイルの読み取り専用属性、合成診断の HTML・PDF を確認。
- 同じイメージを1 vCPU・512 MiBで起動し、共通 CLI から `aigent-ace.com` の公開設定を実測した。HTTPS 200、A・91点、1,970 ms、コンテナピーク約132.8 MiB。Unbound の DNSSEC は署名保護なし、TLS 1.2・1.3 は接続成立。判定済み27/38、71.1%。このビルドの実測では期限付き Carpathian と任意の製品別 CVE 投影を構成していないため、既存本番とは項目範囲が異なる。

## 固定リストによる直列実行

追試では Retire.js・OCSP・CRL を専用ローカル Docker イメージで実行し、固定リストの7工程を再び直列で通した。Retire.js と両証明書ツールの結果・コンテナ最大メモリを HTML・PDF に出力した。詳細は [OSS 統合状況](OSS-INTEGRATION-MATRIX.md) と `out/common-engine-live-65poAY/execution-report/`。

`bin/engine-profile.mjs` の固定リストで7工程を1回ずつ順に実行し、すべて完了した。表の時間はホスト経過時間。コンテナの行は補足の隔離コンテナ測定で、直列プロファイルのホスト RSS と別に扱う。

| 工程 | 直列実測 | 結果とメモリ |
|---|---:|---|
| KEV・EOL データ検証 | 77 ms | 保存原本と投影の同一性・鮮度を照合、ホスト最大約68 MiB |
| testssl.sh 保存証跡の検証 | 63 ms | 取得済みの記録の対象・取得時刻・ハッシュを検証。testssl.sh 自身は起動していない |
| Retire.js 6.1.2 | 225 ms | 実際の CLI を起動。合成の旧版で6 CVE、新版の対照で0。ホスト最大約93 MiB。別途ネットワーク無効のLinuxも合格 |
| Playwright 再生と帳票 | 6,996 ms | 実ブラウザーを隔離コンテナで起動。合成入力の Cookie 属性と遮断を観測。独立した512 MiBコンテナのピーク約256 MiB |
| OCSP 証跡検証 | 212 ms | 合成署名済み応答を検証 |
| CRL 証跡検証 | 191 ms | 合成署名済み失効リストを検証。OCSP・CRL の独立したLinuxコンテナ各試験で1回84〜220 ms、ピーク約8.9 MiB |
| Trivy 0.77.0 構成検査 | 2,372 ms | 公式固定イメージで Dockerfile をオフライン検査。独立試験は2,326 ms、ピーク約142.8 MiB。未定義 HEALTHCHECK の指摘と、方式指定 `PORTFOLIO_AUTH=basic` の資格情報警告を確認した。イメージに認証情報は含めていない |

Playwright、OpenSSL 証跡検証、Retire.js CLI、Trivy は通常のオンライン問い合わせから分離されている。ネットワーク無効コンテナの結果を Cloud Run での実行結果または全サイトのピーク値として扱わない。現行デプロイの本番イメージと今回の候補は別ダイジェスト。

## 追加検証

- オフライン帳票は専用の Playwright イメージをローカルで照合してそのイメージ ID で起動する。ソースや npm 依存のホストマウントを使わず、保存済み実測と合成再生入力で Web プレビュー・HTML・PDF の一致を確認した。
- 失効証跡は対象証明書の SHA-256、SAN、保存測定時の有効期限を照合し、ネットワーク無効のコンテナで検証する。合成 CRL の非掲載は3形式で一致し、実サイトの保存 TLS 測定に一致しない合成証明書は帳票作成前に拒否した。元の採点・カバー率と実サイトの失効判定は変更していない。
- Chrome 内蔵のサンドボックスを有効にした起動は現在のローカルコンテナで `No usable sandbox`。Cloud Run Sandboxes Preview とローカル gcloud の設定オプションを確認した。Cloud での起動・隔離・課金は未検証。[隔離の検証条件](CLOUD-PLAYWRIGHT-ISOLATION-20261213.md)
- 共通イメージの出荷証跡は31ファイル、14レイヤーの DiffID、310 SBOM コンポーネント、7工程と既存帳票を照合した。元の実サイト計測記録の参照はタグであり、ダイジェストに直接対応付けた実行証跡ではない。

## 費用とリリース条件

厳密な配信前検査では、Linux/amd64 のマニフェスト、計測時のコンテナ ID、ステージングと HTML・PDF の SHA-256、計測時に独立に記録した計測ファイルの SHA-256 を照合する。現行の保存計測はタグ参照だけのため `Release evidence hold: contemporaneous immutable measurement receipt is missing.` を返し、終了コード1になる。ローカルの照合は Cloud Run の動作証明と区別する。

1 vCPU・512 MiB、東京のリクエスト課金、8リクエスト/件、20課金秒/件、1 USD＝150円を仮定。月100件は約7.62円、1,000件は76.23円、10,000件は762.30円。無料枠、起動超過、保管、転送、ログ、税は含まない。ホスト時間やRSSを実課金時間に置き換えない。[Cloud Run 料金](https://cloud.google.com/run/pricing)

共通イメージをローカルで確認した。本番デプロイは行っていない。能動的な診断を組み込む条件と、各実行環境の隔離を Cloud Run 上で満たした証跡がそろっていない。収録したフィードとツール出典は従来記録、Retire.js の Apache-2.0 と依存は [実行ログとライセンス](RETIRE-OFFLINE-ENGINE.md) を参照。Trivy の取得元は [公式配布案内](https://trivy.dev/docs/latest/getting-started/installation/)。

実測HTML・PDF、同梱マニフェスト、直列結果と費用試算は `out/common-engine-live-65poAY/`。
