# Carpathian 公開 IP データのローカル照合候補

2026-12-13 JST に、Carpathian 公式の公開資料、マニフェスト、IP 一覧を確認した。取得したのは全体の固定ファイルで、診断対象の IP やドメインはリクエストに含めていない。

## 利用条件と観測範囲

- 公式ページは、アカウントや API キーなしで取得できると案内している。商用製品での利用と、改変を含む再配布を CC BY 4.0 で認めている。配布物と表示に `Carpathian, LLC`、公式ページ、ライセンスのリンク、加工の内容を保持する。提供元の推奨を示す表示は避ける。 [提供元の利用条件](https://carpathian.ai/threat-intelligence) [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/)
- 収録元は Carpathian 自社インフラに到達し、その検出基準で遮断された通信。誤検知、共有 IP、アドレス移転の影響があり、配信ファイルが新しくても、個々の観測の新しさはこの形式では分からない。Web 診断では、接続先 IPv4 と「提供元のスナップショットへの掲載」をローカルで照合する用途に限る。Feodo の C2 情報、PSBL のメール送信元情報とは評価対象が異なる。 [観測方法と誤検知に関する説明](https://carpathian.ai/threat-intelligence)
- Spamhaus DROP は無償のネットワーク防御用データだが、固有の利用条件 §3.1 が知的財産権のライセンス付与を定めず、§3.2 は商用資料での提供元やデータへの言及を制限する。この候補では選定しなかった。 [Spamhaus DROP の利用条件](https://www.spamhaus.org/blocklists/drop-fair-use-policy/)

## 取得済み版による試験

公式の [公開マニフェスト](https://api.carpathian.ai/public/threat-intel/manifest) と [Plain IP list](https://api.carpathian.ai/public/threat-intel/blocklist.txt) を各 1 回取得した。マニフェストとファイルヘッダーの生成時刻・件数、マニフェスト記載のバイト数が一致した。

| 項目 | 検証値 |
|---|---|
| 生成日時 | `2026-12-12T15:06:00.000Z` |
| 原本 | 37,262 バイト、IPv4 2,626 件、IPv6 0 件 |
| 原本 SHA-256 | `412a05e751cbfa291c09fc50517d6988f1da376afcc48355e7abcfbf54a961c9` |
| マニフェスト SHA-256 | `566736df4bb06016428db5d8ec30e23c7d49f2ab00223826a1dfa363276779ab` |
| 投影 SHA-256 | `d612da6f41d59605625acd40fe434a5c54735d2b5933c48031ad41051b71d5c3` |

取得済みの原本と投影は `/private/tmp/securi-carpathian.xemEP223/` に隔離して保存した。今回の投影は `2026-12-12T17:06:00.000Z` で期限となるため、後日の動作確認は合成入力を使う。

## オフライン投影・検証

```sh
node bin/project-web-carpathian.mjs project manifest.json blocklist.txt "$CARPATHIAN_ORIGIN_SHA256" carpathian-ipv4.json
node bin/project-web-carpathian.mjs verify manifest.json blocklist.txt "$CARPATHIAN_ORIGIN_SHA256" carpathian-ipv4.json
```

`project` は記録済みの原本 SHA-256、提供元・ライセンス・件数・サイズ、生成時刻を照合し、IPv4 のみを抽出して新規ファイルに保存する。`verify` は同じ原本から投影を再計算し、指定ファイルとの一致を確認する。原本マニフェストにはバイト数があるが署名やファイルハッシュはない。SHA-256 は取得後の同一性を確認するための値として扱う。

公式案内の再生成間隔は 1 時間。ローカルの採用基準として、生成から 2 時間を超えた原本と将来日時を拒否する。公式ページの時刻表示に合わせ、原本にタイムゾーンがない時刻は UTC として読む。合成入力で IPv6 除外、上書き拒否、ハッシュの不一致、投影の変更、件数不一致、重複、期限切れ、将来日時の拒否を確認した。

この追加はローカルの投影と検証まで。診断への組み込み、定期取得、配布、Cloud Run の設定変更は未実施。
