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
├── ground-truth.json        サイト×ページ×検知項目ID の期待有無（present/absent、HTMLベンチ、全63エントリ＝present 18 / absent 45）
├── run.mjs                  本番静的アナライザ（inspectPublicHtml＋inspectResourceLoading静的版）診断＋突合＋適合率/再現率（ネットワークアクセスなし、AK252〜）
├── run-production.mjs       本番モジュールのHTTP版（`createWebAudit` detailed+public をループバックHTTP（`serve.mjs`）経由で実行し実ヘッダーで採点、header-4拡張込み。`run-loopback.mjs` はHTTP witnessとして当面併存）
├── serve.mjs                フィクスチャを 127.0.0.1（ephemeral ポート）で配信するサーバ
├── run-loopback.mjs         ループバックHTTP経由で本番パッシブ診断を実行する版
├── vuln-assets/             設定不備のある合成アセットサイト（index.html / assets/）
├── healthy-assets/          設定の整った合成アセットサイト（同ファイル構成）
├── ground-truth-assets.json サイト相対パス×アセット検知項目ID の期待有無（アセットベンチ、全70エントリ）
├── run-assets.mjs           JS/CSSアセット本文の診断＋突合（ネットワークアクセスなし）
├── juice-ground-truth.json  Juice Shop チャレンジ由来の正解データ（全122アイテム、juice-v1 FROZEN・プライマリ5件ライブ確認済み。後述）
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
- 最後まで実行できれば終了コード 0（見逃しは結果として出力します。旧フォールバック版の「1件でも不一致なら 1」は AK252 で廃止）、致命的エラーなら 2 を返します
- 実行ディレクトリには依存しません（パスはスクリプト位置から解決します）
- ネットワークアクセスはありません。フィクスチャ内の URL（`cdn.example.com` 等）は一切取得しません
- 計測値（2026-12-14、AK252 再実行・2回 byte-identical、全63エントリ、[BENCHMARK.md §26](../../../securi-oss-audit-v2/BENCHMARK.md)）: 全体 TP=14 FP=0 FN=4 TN=45（precision 1.000 / recall 0.778 / F1 0.875）。マッパブル部分集合は SUBSET-ORIGINAL（12項目・40エントリ）TP=12 FP=0 FN=0、SUBSET-EXTENDED（14項目・46エントリ）TP=14 FP=0 FN=0 で両方 1.000。FN=4 は実ヘッダー依存の `CSP_MISSING` / `XCTO_MISSING` / `FRAME_PROTECTION_MISSING` / `REFERRER_MISSING`（`vulnerable/index.html`、静的版では `NOT_APPLICABLE`。ループバック系（`run-loopback.mjs` と AK304 本番HTTP版）でのみ実ヘッダーで検知）。全体 TN=45 のうち 13 は `NOT_APPLICABLE` 不在（ヘッダー系 absent 9件＋対照2項目4件）で、引用時は内訳を添えてください。終了コードは完走で 0。生出力は ephemeral な `/tmp/securi-wave/AK252-static-bench-run1.txt` / `-run2.txt`（sha256 両者 `6aa5b6fb…`）
- 歴史的注記（AK252 で置き換え）: AK222 までの `run.mjs` は組み込みフォールバックアナライザを測っており、全63エントリで TP=18 FP=5 FN=0 TN=40（0.783 / 1.000 / 0.878、終了コード1）でした。これは本番アナライザのスコアではなくハーネス側の穴（fallback）の記録です。フォールバックコードは AK252 で削除済みで、この数値を本番性能として引用しないでください（詳細は [BENCHMARK.md §26](../../../securi-oss-audit-v2/BENCHMARK.md)）。旧 FP=5 のうち `fixed-inline-script` / `fixed-img-alt-decorative` は本番チェックで正しく不在になり、ヘッダー系3件は「予測しないことによる TN」（ヘッダーを見たことにはなりません）です

ループバックHTTP版（実ヘッダーで本番診断を通す版）:

```sh
node poc/tools/bench-synth/run-loopback.mjs
node poc/tools/bench-synth/serve.mjs   # 単独サーバ（URLを表示して待機）
```

- `serve.mjs` が `vulnerable/`（セキュリティヘッダなし）と `healthy/`（CSP/HSTS/nosniff/XFO/Referrer-Policy 等あり）を `127.0.0.1` の ephemeral ポートで配信します
- 本番の `runPassiveAudit` 等はループバック/IP/`http://` ターゲットを検証で拒否するため、runner は注入シーム（resolver と `httpsRequest`）で実ループバック応答を本番コードに渡します。外部ネットワークには一切接続しません
- 計測結果と未カバーカテゴリは `securi-oss-audit-v2/BENCHMARK.md` 第9節「Loopback-HTTP production bench — measured 2026-12-13」参照（同ファイルにはもう1つの第9節「Juice Shop detail-run scoring」があるため、見出しで区別してください）

本番モジュール版（HTTP版、AK304〜）:

```sh
node poc/tools/bench-synth/run-production.mjs
```

- 予測は詳細面（`createWebAudit` detailed+public の詳細行）＋ header-4 拡張です。`MIXED_CONTENT` と `VULN_LIB_VERSION` は simple 表示チェック、残り10項目（ページ属性、evidenceLevel ゲート付き）と `SRI_MISSING`（`sri-coverage` missing>0）／`FORM_HTTP_ACTION`（`mixed-content-extra` フォームバケツ）は判定ルール凍結のまま詳細行から予測し、header-4（`CSP_MISSING`／`XCTO_MISSING`／`REFERRER_MISSING` は passive 行 missing|review、`FRAME_PROTECTION_MISSING` は実ヘッダー述語）はループバックの実レスポンスヘッダーから予測します。対応項目は18項目です。静的版 [`run.mjs`](./run.mjs)（AK252〜）は同一の凍結マッピングの静的アナライザ版で、数値を引用するときは runner 名を分けてください（詳細は [`BENCHMARK.md` §28](../../../securi-oss-audit-v2/BENCHMARK.md)）
- 計測値（2026-12-14、AK304・3回 byte-identical、全63エントリ。現行値は [`BENCHMARK.md` §28](../../../securi-oss-audit-v2/BENCHMARK.md)）: 全体 TP=18 FP=0 FN=0 TN=45（precision/recall/F1 1.000/1.000/1.000）。SUBSET-ORIGINAL（40エントリ）TP=12 FP=0 FN=0、SUBSET-EXTENDED（46エントリ）TP=14 FP=0 FN=0、SUBSET-FULL（59エントリ、+header-4）TP=18 FP=0 FN=0 でいずれも 1.000。`NOT_APPLICABLE` は2項目、未採点予測295件、診断不一致0。旧静的版（§25）の TP=14/FN=4 は履歴です
- FP=0 です。AK304 後はループバックHTTPの実 Content-Type がそのまま届くため（静的版の AK93 Content-Type-only パスと同条件。[`run-production.mjs`](./run-production.mjs) 冒頭参照）、`vulnerable/about.html` はヘッダー宣言（`text/html; charset=utf-8`）で `document-charset` が observed となり、正解データ（同ヘッダー宣言により absent）に対して TN です。`vulnerable/charset.html` はヘッダーに charset パラメータがなく meta もないため missing のまま TP で、`vulnerable/bom.html` も TN のままです（先頭 BOM が宣言として読まれるため）。歴史的注記：2026-12-13 計測（[`BENCHMARK.md` §21](../../../securi-oss-audit-v2/BENCHMARK.md)）では Content-Type を渡しておらず、同じ `CHARSET_MISSING`（`vulnerable/about.html`、期待 absent）が FP=1 の唯一の内訳でしたが、AK93 で解消し、2026-12-14 計測（§22）では FP=0 になりました（§24、AK185 で再実行確認）
- header-4 はライブヘッダーで検知します。`vulnerable/index.html` の `CSP_MISSING` / `XCTO_MISSING` / `FRAME_PROTECTION_MISSING` / `REFERRER_MISSING` はループバックHTTPの実レスポンスヘッダーから予測され、両サイトで PASS（TP/TN）です（静的版では対応チェックがなく `NOT_APPLICABLE` として FN に数えます。旧静的本番版 §25 の FN=4 は履歴で、現行の静的 FN=4 は [`run.mjs`](./run.mjs) のみ（§26）。`SRI_MISSING` / `FORM_HTTP_ACTION` は AK220 で静的リソース検査から検知可能になり FN を離れました）。残る `NOT_APPLICABLE` の `TITLE_MISSING` / `DEPRECATED_TAG` は両サイトとも absent 期待の対照項目です
- 注記（AK209、2026-12-14）: 上記 §22 の FP=0（本番・ループバックとも）は 2026-12-14 に RERUN-VERIFIED されました。AK184 ループバック再実行 TP=18 FP=0 FN=0、AK185 本番再実行 TP=12 FP=0 FN=6（マッパブル部分集合 1.000）で、要約は [`BENCHMARK.md` §24](../../../securi-oss-audit-v2/BENCHMARK.md) にあります（生出力は ephemeral な `/tmp/securi-wave/AK184-loopback-bench.txt` と `/tmp/securi-wave/AK185-prod-bench.txt`）。これは AK183 が同日に加えた「再実行未検証」の文言を置き換えるものです（[`BENCHMARK.md` §20注記・§22 caveat 5](../../../securi-oss-audit-v2/BENCHMARK.md)）。対象は合成ベンチのみで、競合他社とのパリティは依然未証明です（競合は実行していません）。AK304 後継版の計測は §28（TP=18 FP=0 FN=0 TN=45、3回 byte-identical）です。
- 終了コードは、最後まで実行できれば 0（見逃しがあっても結果であり、実行失敗ではありません）、致命的エラーで 2、別のベンチ実行中なら 3 です（AK304〜）

アセットベンチ版:

```sh
node poc/tools/bench-synth/run-assets.mjs
```

- `vuln-assets/` と `healthy-assets/` のJS/CSS/HTMLを [`ground-truth-assets.json`](./ground-truth-assets.json)（全70エントリ）と突合します。終了コードは全件一致で 0、不一致で 1、致命的エラーで 2 です（[`run.mjs`](./run.mjs) の「完走で 0」とは異なります）

Juice Shop正解データ（`juice-ground-truth.json`）:

```sh
node poc/tools/bench-synth/juice-adapter.mjs --validate
node poc/tools/bench-synth/juice-adapter.mjs --self-test
```

- 全122アイテム（チャレンジ118件＋陰性対照4件）です。プライマリ採点対象は5件だけです（受動検知可能2件＋受動候補のみ3件）。残り117件はプライマリ採点から除外されます（受動検知不可113件＋陰性対照4件）
- この正解データは `juice-v1` として FROZEN（2026-12-13、プライマリ5件すべてライブ確認済み。ファイル冒頭 `freezeStatus` 参照）であり、`juice-adapter` 経由でベンチ計測に使えます（このファイルをスコアラへ直接渡さないでください）。`--self-test` は合成予測での往復確認であり、実ターゲットの計測ではありません

## 診断に使うモジュールについて（重要）

`poc/src/web-signals.mjs` は `analyze` / `diagnose` / `analyzeHtml` を export していません。
本番の静的入口はチェック行を返す `inspectPublicHtml`（`web-signals.mjs`）と
`inspectResourceLoading`（静的版、`web-dynamic.mjs`）です。

AK252 までは [`run.mjs`](./run.mjs) がこれらを探して見つからず、正規表現ベースの
組み込みフォールバックアナライザに落ちていました。そのため旧「静的版」の数値
（AK222: TP=18 FP=5 FN=0）は本番コードを測っていません。

現在の [`run.mjs`](./run.mjs) はフォールバックを削除し、本番モジュールを直接使います。

1. `inspectPublicHtml(html, { target: https://bench.example/<page>, headers })`。
   `headers` は [`serve.mjs`](./serve.mjs) の Content-Type のみ（AK93 パス。charset 判定用）。
2. `inspectResourceLoading(html, { target, includeStaticHostNames: false, includeDynamic: false })`（静的版）。
3. `projectForMode(checks, 'simple')` で表示面を作り、凍結マッピング（`run-production.mjs` と同一）
   でチェック行を検知項目 ID に変換します。各項目の予測条件は [`run.mjs`](./run.mjs) 冒頭に明記しています。

`createWebAudit` はトランスポート駆動（公開ホスト検証・pinned reader）でファイル静的モードを
持たないため静的版では使っていませんが、AK304〜 [`run-production.mjs`](./run-production.mjs) は
トランスポートシームのトランスレータ経由で `createWebAudit` detailed+public を実際に呼び、
実ヘッダーで採点します（ファイル静的モードの主張はありません）。[`run.mjs`](./run.mjs) は
静的アナライザ版として同一の凍結マッピングを持ち、採点器だけが異なります。数値を引用するときは
runner 名を分けて添えてください（静的 TP=14/FN=4 は `run.mjs` のみ、本番 HTTP 版は TP=18/FN=0）。フォールバック時代の数値は
ハーネスの穴の履歴としてのみ残し、本番性能として引用しないでください。

## ground-truth の形式

```json
{ "sites": { "vulnerable": { "index.html": [ { "id": "CSP_MISSING", "expect": "present", "note": "..." } ] } } }
```

- `expect: "present"` = そのページで問題を検知できるはず、 `"absent"` = 検知してはいけない
- スコアは ground-truth エントリ単位（HTMLベンチは63エントリ＝present 18 / absent 45）で算出します。
  エントリに無い項目の検知は採点対象外です（新規IDを足す場合はここにもエントリを追加してください）
- アセットベンチは [`ground-truth-assets.json`](./ground-truth-assets.json)（70エントリ）、
  Juice正解データは [`juice-ground-truth.json`](./juice-ground-truth.json)（122アイテム）で、採点単位が違います

## 既知の限界

- **ヘッダではなく meta の有無で模擬しています。** HSTS や実CSPヘッダ、`X-Frame-Options` ヘッダは
  静的HTMLでは再現できないため、meta 提示の有無で代替しています。実サイト診断（HTTPレスポンス
  ヘッダ検査）とは別物です。
- **静的解析のみです。** JS実行で生成されるDOM、遅延読み込み、サーバ側レンダリング結果は見えません。
  本番の `inspectPublicHtml` / `inspectResourceLoading` 静的版が HTML 文字列に対して行う検査だけです。
- **合成データは意図的に分離可能です。** 本番アナライザでもマッパブル部分集合は 1.000 になります。
  全体では実ヘッダー依存の4項目が静的版 [`run.mjs`](./run.mjs) でのみ `NOT_APPLICABLE`（FN）として残ります（AK252 計測 TP=14 FP=0 FN=4）。HTTP版 [`run-production.mjs`](./run-production.mjs)（AK304〜）は実ヘッダーで4項目を検知し TP=18 FP=0 FN=0 です。
  これは実サイトでの性能推定ではありません。
- **ライブラリ版数判定はベンチ側の閾値です。** 本番 `js-inventory` が抽出した名前＋版数に、
  アダプタの閾値（jQuery <3.0.0、Bootstrap <4.0.0、Lodash <4.17.16、AngularJS <1.6.0）を適用します。
  CDNのバージョン解決やCVEデータベース照合（Retire.js/KEV）はしません。
- **対象ページは2ページ＋charset専用1ページ＋bom専用1ページです（HTMLベンチ）。** サイト全体走査（リンク辿り・クロール）は行いません。
- **`CHARSET_MISSING` の定義（2026-12-13改定）は BOM・meta・Content-Type ヘッダーのいずれにも宣言がないことです。** 静的版（`run.mjs`、AK252〜）はファイルだけではヘッダーを見られないため、[`serve.mjs`](./serve.mjs) の配信ポリシー（`benchContentType`）から Content-Type だけを本番 `inspectPublicHtml` に渡して同じ輸送条件で判定します（先頭 BOM はファイルから直接読めます）。`vulnerable/charset.html` はページ単位オーバーライドでヘッダー charset なし配信＋meta なしの真陽性フィクスチャです。`vulnerable/bom.html` は同じオーバーライドで配信しつつ先頭の UTF-8 BOM だけが宣言となるフィクスチャで、不在を期待します（本番 `document-charset` の BOM 対応 W4-70 のベンチカバレッジ）。根拠と改定経緯は [`BENCH-MISS-CLASSIFICATION.md`](../../securi-oss-audit-v2/BENCH-MISS-CLASSIFICATION.md) 末尾の addendum 参照。
- フィクスチャは識別用ドメイン（`example.com` / `example.org` / `cdn.example.com`）のみ参照します。
  実在サイトへのアクセスや、本番デプロイを意図したものではありません。
