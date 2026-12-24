# bench-synth — 合成ベンチマーク環境

2つの合成サイト（設定不備のある `vulnerable/` と、設定の整った `healthy/`）を用意し、
静的HTML診断の「正解」を固定（[`ground-truth.json`](./ground-truth.json)）したうえで、
診断スクリプトの検知結果との適合率（precision）/ 再現率（recall）を数値化する土台です。

## 目的

- 診断ロジック（ヘッダ欠落の模擬、既知脆弱版ライブラリ参照、mixed content 等）の回帰検知を、
  ネットワークなし・ローカルファイルのみで再現可能にすること
- 「意図的に壊した版」と「直した版」で検知差が出ることを、正解データとの突合で機械的に確認すること

## レイアウト

```
bench-synth/
├── vulnerable/              設定不備のある合成サイト（index.html / about.html / charset.html / bom.html / assets/）
├── healthy/                 同内容で設定を直した合成サイト（同ファイル構成）
├── ground-truth.json        サイト×ページ×検知項目ID の期待有無（present/absent、HTMLベンチ、全42エントリ）
├── run.mjs                  診断＋突合＋適合率/再現率の出力（ネットワークアクセスなし）
├── run-production.mjs       本番モジュール（inspectPublicHtml）の静的ファイル版
├── serve.mjs                フィクスチャを 127.0.0.1（ephemeral ポート）で配信するサーバ secretscan:allow
├── run-loopback.mjs         ループバックHTTP経由で本番パッシブ診断を実行する版
├── vuln-assets/             設定不備のある合成アセットサイト（index.html / assets/）
├── healthy-assets/          設定の整った合成アセットサイト（同ファイル構成）
├── ground-truth-assets.json サイト相対パス×アセット検知項目ID の期待有無（アセットベンチ、全70エントリ）
├── run-assets.mjs           JS/CSSアセット本文の診断＋突合（ネットワークアクセスなし）
├── juice-ground-truth.json  Juice Shop チャレンジ由来の正解データ（全122アイテム、juice-v1 として凍結済み。後述）
└── juice-adapter.mjs        juice-ground-truth.json をベンチスコアラ用に投影するアダプタ
```

HTMLベンチ、アセットベンチ、Juice正解データは別々に採点します。スコアを混ぜないでください。

両サイトの本文テキストは同一で、差分は設定（meta群・参照URL・属性・ライブラリ版数）のみに
限定しています。検知項目ID（finding）は「問題あり＝present」として定義します。

| ID | 意味 | vulnerable/index.html での植え込み |
|---|---|---|
| `CSP_MISSING` | CSP（meta）欠落 | `<head>` に CSP meta なし |
| `XCTO_MISSING` | X-Content-Type-Options 欠落 | meta なし |
| `FRAME_PROTECTION_MISSING` | クリックジャッキング対策欠落 | X-Frame-Options も CSP `frame-ancestors` もなし |
| `REFERRER_MISSING` | Referrer-Policy 欠落 | meta なし |
| `MIXED_CONTENT` | `http://` 参照 | CDN CSS/JS・ヒーロー画像・旧リンク・フォームaction |
| `VULN_LIB_VERSION` | 既知脆弱版ライブラリ | `jquery-1.12.4` / `bootstrap-3.3.7` 参照 |
| `SRI_MISSING` | 外部アセットの integrity 欠落 | CDN参照に `integrity` なし |
| `INLINE_EVENT_HANDLER` | インラインイベントハンドラ | `onclick=` 属性 |
| `INLINE_SCRIPT` | インライン `<script>` | `document.write` するブロック |
| `TARGET_BLANK_NOOPENER` | `rel=noopener` 欠落 | `target="_blank"` リンク |
| `IMG_ALT_MISSING` | `alt` 欠落/空 | ロゴ（空alt）・ヒーロー画像（altなし） |
| `IMG_SIZE_MISSING` | `width`/`height` 欠落 | サイズ属性なし |
| `FORM_HTTP_ACTION` | フォームの `http://` action | ログイン form |
| `PASSWORD_AUTOCOMPLETE_MISSING` | パスワード欄の `autocomplete` 欠落 | password input |
| `META_DESCRIPTION_MISSING` | meta description 欠落 | about.html（旧テンプレート側に植え込み） |
| `VIEWPORT_MISSING` | viewport 欠落 | about.html |
| `LANG_MISSING` | `lang` 属性欠落 | about.html |
| `CHARSET_MISSING` | charset 宣言欠落（BOM・meta・Content-Type ヘッダーのすべてなし） | charset.html（serve.mjs がヘッダー charset なしで配信）。about.html は meta なしだがヘッダー宣言があるため不在を期待。bom.html は meta・ヘッダー宣言なしだが先頭 BOM が宣言となるため不在を期待 |
| `TITLE_MISSING` | （対照）両サイトとも不在を期待 | `<title>` は両方にある |
| `DEPRECATED_TAG` | （対照）両サイトとも不在を期待 | `marquee`/`blink`/`font` なし |

`healthy/` では上記すべてが解消済み（CSP、`nosniff`、`DENY`、`strict-origin-when-cross-origin`、
https/相対参照、`jquery-3.7.1`/`bootstrap-5.3.3`＋`integrity`、外部ハンドラなし、`alt`＋寸法、
`rel="noopener noreferrer"`、https form、`autocomplete="current-password"`、各meta完備）です。

## 使い方

リポジトリルートから（`npm ci` は不要。 Node の標準機能のみ使用）:

```sh
node poc/tools/bench-synth/run.mjs
```

- 各サイトの各ページを診断し、[`ground-truth.json`](./ground-truth.json) の全エントリと突合します
- サイト別と全体の TP/FP/FN/TN、適合率 / 再現率 / F1 を出力します
- 全エントリ一致なら終了コード 0、1件でも不一致なら 1、致命的エラーなら 2 を返します
- 実行ディレクトリには依存しません（パスはスクリプト位置から解決します）
- ネットワークアクセスはありません。フィクスチャ内の URL（`cdn.example.com` 等）は一切取得しません

ループバックHTTP版（実ヘッダーで本番診断を通す版）:

```sh
node poc/tools/bench-synth/run-loopback.mjs
node poc/tools/bench-synth/serve.mjs   # 単独サーバ（URLを表示して待機）
```

- `serve.mjs` が `vulnerable/`（セキュリティヘッダなし）と `healthy/`（CSP/HSTS/nosniff/XFO/Referrer-Policy 等あり）を `127.0.0.1` の ephemeral ポートで配信します secretscan:allow
- 本番の `runPassiveAudit` 等はループバック/IP/`http://` ターゲットを検証で拒否するため、runner は注入シーム（resolver と `httpsRequest`）で実ループバック応答を本番コードに渡します。外部ネットワークには一切接続しません
- 計測結果と未カバーカテゴリは `securi-oss-audit-v2/BENCHMARK.md` 第9節「Loopback-HTTP production bench — measured 2026-12-13」参照（同ファイルにはもう1つの第9節「Juice Shop detail-run scoring」があるため、見出しで区別してください）

本番モジュール版（静的ファイル版）:

```sh
node poc/tools/bench-synth/run-production.mjs
```

- 予測は2層です。`MIXED_CONTENT` と `VULN_LIB_VERSION` は `projectForMode(checks, 'simple')` の表示チェックから予測します（従来どおり）。残り10項目（ページ属性チェック）は simple モードでは withheld されるため、`inspectPublicHtml` の全チェック行（詳細面。[`run-loopback.mjs`](./run-loopback.mjs) が予測に使う生の信号面と同じ）から予測します。合わせて本番のアダプタに対応する検知項目は12項目です。これら10項目のスコアは詳細面での検知カバレッジであり、simple モード表示スコアではありません
- 計測値（2026-12-13 再実行で確認。全42エントリ）: マッパブル部分集合（26エントリ、positives=12 / negatives=14）では TP=12 FP=1 FN=0（precision 0.923 / recall 1.000）。全体では TP=12 FP=1 FN=6 TN=23（precision 0.923 / recall 0.667）です
- FP=1 は `CHARSET_MISSING`（`vulnerable/about.html`、期待 absent）だけです。この静的版は Content-Type ヘッダーを渡さないため meta なしで `document-charset` が missing となり、正解データ（[`serve.mjs`](./serve.mjs) のヘッダー宣言により absent）に対して FP になります。実ヘッダーを渡すループバック版では同項目は absent と判定され（TN）、`vulnerable/charset.html` は TP のままです。`vulnerable/bom.html` はこの静的版でも TN です（`readFileSync` の utf8 読み取りが先頭 BOM を保持し、`document-charset` が BOM で observed になるため）
- FN=6 は `vulnerable/index.html` の `CSP_MISSING` / `XCTO_MISSING` / `FRAME_PROTECTION_MISSING` / `REFERRER_MISSING` / `SRI_MISSING` / `FORM_HTTP_ACTION` です。これらは HTTP ヘッダー／リソース検査側の項目で、この静的ダンプ版が通す `inspectPublicHtml` には対応チェックがなく `NOT_APPLICABLE` として出力され、見逃し（FN）に数えます。実ヘッダー経由のループバック版（[`run-loopback.mjs`](./run-loopback.mjs)、TP=18 FP=0 FN=0、全42エントリ）でカバーされます。残る `NOT_APPLICABLE` の `TITLE_MISSING` / `DEPRECATED_TAG` は両サイトとも absent 期待の対照項目です
- 終了コードは `run.mjs` と違います。最後まで実行できれば 0（見逃しがあっても結果であり、実行失敗ではありません）、致命的エラーで 2 です

アセットベンチ版:

```sh
node poc/tools/bench-synth/run-assets.mjs
```

- `vuln-assets/` と `healthy-assets/` のJS/CSS/HTMLを [`ground-truth-assets.json`](./ground-truth-assets.json)（全70エントリ）と突合します。終了コードは `run.mjs` と同じく、全件一致で 0、不一致で 1、致命的エラーで 2 です

Juice Shop正解データ（`juice-ground-truth.json`）:

```sh
node poc/tools/bench-synth/juice-adapter.mjs --validate
node poc/tools/bench-synth/juice-adapter.mjs --self-test
```

- 全122アイテム（チャレンジ118件＋陰性対照4件）です。プライマリ採点対象は5件だけです（受動検知可能2件＋受動候補のみ3件）。残り117件はプライマリ採点から除外されます（受動検知不可113件＋陰性対照4件）
- この正解データは juice-v1 として凍結済みです（2026-12-13、プライマリ5件はライブ確認済み。凍結情報は `juice-ground-truth.json` の `freezeStatus` を参照）。`--self-test` は合成予測での往復確認であり、実ターゲットの計測ではありません

## 診断に使うモジュールについて（重要）

`poc/src/web-signals.mjs` は現在存在しますが、`analyze` / `diagnose` / `analyzeHtml` は
export していません。本番の入口は `inspectPublicHtml`（チェック行を返す）です。
そのため [`run.mjs`](./run.mjs) は次の順で動作します。

1. `poc/src/web-signals.mjs` が存在し、`analyze` / `diagnose` / `analyzeHtml` のいずれかを
   export していればそれを使います（finding ID の配列、または `id` を持つオブジェクトの配列を返す想定）。
2. なければ、HTML文字列に対する純粋な静的ルール解析（正規表現ベースの組み込みアナライザ）に
   フォールバックし、その旨を標準出力に明示します。

現在のチェックアウトでは2のフォールバックが使われます（`web-signals.mjs found but exports no analyze/diagnose`）。
本番モジュールは [`run-production.mjs`](./run-production.mjs) と [`run-loopback.mjs`](./run-loopback.mjs) が
`inspectPublicHtml` 経由で使います。2つの数値は別物です。混ぜないでください。

`run.mjs` に本番シグネチャを合わせる場合は、上記の export 規約に合わせるか、
[`run.mjs`](./run.mjs) の `loadAnalyzer()` を実シグネチャに合わせて調整してください。

## ground-truth の形式

```json
{ "sites": { "vulnerable": { "index.html": [ { "id": "CSP_MISSING", "expect": "present", "note": "..." } ] } } }
```

- `expect: "present"` = そのページで問題を検知できるはず、 `"absent"` = 検知してはいけない
- スコアは ground-truth エントリ単位（HTMLベンチは42エントリ）で算出します。
  エントリに無い項目の検知は採点対象外です（新規IDを足す場合はここにもエントリを追加してください）
- アセットベンチは [`ground-truth-assets.json`](./ground-truth-assets.json)（70エントリ）、
  Juice正解データは [`juice-ground-truth.json`](./juice-ground-truth.json)（122アイテム）で、採点単位が違います

## 既知の限界

- **ヘッダではなく meta の有無で模擬しています。** HSTS や実CSPヘッダ、`X-Frame-Options` ヘッダは
  静的HTMLでは再現できないため、meta 提示の有無で代替しています。実サイト診断（HTTPレスポンス
  ヘッダ検査）とは別物です。
- **静的解析のみです。** JS実行で生成されるDOM、遅延読み込み、サーバ側レンダリング結果は見えません。
  正規表現ベースのため、引用符なし属性・改行混じりタグ・難読化されたHTMLには弱いです。
- **合成データは意図的に分離可能です。** 植え込みは明確な文字列パターンなので、
  組み込みアナライザでは適合率/再現率 1.0 になるのが正常です。これは実サイトでの性能推定ではありません。
- **ライブラリ版数判定は固定リストです。** [`run.mjs`](./run.mjs) の `VULN_LIB_PATTERNS` に
  列挙した旧版（jQuery 1.x/2.x、Bootstrap 3.x、Moment 2.24以前、Lodash 4.17.15以前、AngularJS 1.5以前）の
  ファイル名パターンのみを検知します。CDNのバージョン解決やCVEデータベース照合はしません。
- **対象ページは2ページ＋charset専用1ページ＋bom専用1ページです（HTMLベンチ）。** サイト全体走査（リンク辿り・クロール）は行いません。
- **`CHARSET_MISSING` の定義（2026-12-13改定）は BOM・meta・Content-Type ヘッダーのいずれにも宣言がないことです。** 静的版（`run.mjs`）はファイルだけではヘッダーを見られないため、[`serve.mjs`](./serve.mjs) の配信ポリシー（`headerDeclaresCharset`）を import して同じ輸送条件で判定します（先頭 BOM はファイルから直接読めます）。`vulnerable/charset.html` はページ単位オーバーライドでヘッダー charset なし配信＋meta なしの真陽性フィクスチャです。`vulnerable/bom.html` は同じオーバーライドで配信しつつ先頭の UTF-8 BOM だけが宣言となるフィクスチャで、不在を期待します（本番 `document-charset` の BOM 対応 W4-70 のベンチカバレッジ）。根拠と改定経緯は [`BENCH-MISS-CLASSIFICATION.md`](../../securi-oss-audit-v2/BENCH-MISS-CLASSIFICATION.md) 末尾の addendum 参照。
- フィクスチャは識別用ドメイン（`example.com` / `example.org` / `cdn.example.com`）のみ参照します。
  実在サイトへのアクセスや、本番デプロイを意図したものではありません。
