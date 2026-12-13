# S5 報告（r2）— 動的スクリプト・外部リソース・Cookie・混在コンテンツ

作成: 2026-12-12 23:45 頃。作業ディレクトリ: securi/poc。読んだ資料: brief-r2.md → RESUME.md → DESIGN.md → README.md → 担当ファイルと利用側（web-audit.mjs・web-signals.mjs・html.mjs・evaluate.mjs・web-score.mjs・web-report.mjs・web-ui.mjs）。

## 0. 要約

- 静的解析で、SRI・外部ドメイン一覧・既存の混在項目が対象にしない HTTP 参照（フォーム・object・embed・先読み・アイコン・CSS の url()・meta refresh）を判定する新モジュール src/web-dynamic.mjs を追加した。
- 動的解析（ブラウザー実行）は、差し替え可能な口（observer）、通信先の規則（検証環境 127.0.0.1:3000 だけ・GET/HEAD・上限 300 件）、隔離失敗の検出まで実装した。ブラウザーは起動していない。observer が未接続の間、`dynamic-loads`・`dynamic-cookies` は常に「未確認」と明記する。
- 静的と動的は、`analysis: 'static' | 'dynamic'`・別の項目 ID・`dynamicState`（未実施の理由）・出典文の先頭（「静的解析（…）」「動的解析…」）の 4 つでデータ上も表示上も区別できる。
- 採点（総合点・等級・分母）は変えない。新しい所見はすべて `scoreable: false`、または採点外の分野に置いた。テストと組み込みの再現で、追加の前後で点数が同じことを確認した。
- 担当分のテストは 33 件すべて合格（失敗 0・todo 0）。全体の失敗 3 件は他担当のファイル（web-kev）によるもので、私の変更とは無関係。

## 1. 変更ファイル一覧

| 区分 | ファイル | 行数 | 内容 |
|---|---|---:|---|
| 新規 | src/web-dynamic.mjs | 783 | 静的解析（SRI・外部ドメイン・HTTP 参照の内訳・動的読み込みの手がかり）、動的解析の口、通信先の規則、観測結果の検証、隔離用の起動引数（設計値） |
| 新規 | test/web-dynamic.test.mjs | 374 | 17 テスト（フィクスチャのみ。ブラウザー・通信なし） |
| 変更 | src/web-passive.mjs | 476 | `cspDirectiveNames`・`summarizeCookieAttributes` を公開、全所見に `analysis: 'static'`、Cookie の出典・根拠の文言、`onHtml` の第 2 引数 |
| 変更 | test/web-passive.test.mjs | 404 | 3 テストを追加（13 → 16）。既存 13 テストは無変更で合格 |

上記以外のファイルは編集していない。検証用の一時スクリプト 2 本は scratchpad に置いた（成果物ではない）。
- smoke-dynamic.mjs
- integration-check.mjs

## 2. 実装内容（完成指示との対応）

| 完成指示 | 対応 |
|---|---|
| Playwright など既存 OSS の活用検討。新規依存なし。動的部分は差し替え可能な口 | §4.1 に、導入の是非・ライセンス・費用・サプライチェーンを記載。口は `runDynamicAnalysis(target, { observer })` と `observer.observe({ target, decide, signal })`。依存は追加していない |
| 外部スクリプト・外部ドメイン・混在コンテンツの確認 | `external-domains` と `mixed-content-extra` を新設。既存の `external-scripts`・`mixed-content`（web-signals.mjs、採点対象）は変えていない。外部スクリプトの件数と未解析の判定が既存項目と一致することをテストで照合している |
| SRI の確認 | `sri-coverage` を新設 |
| Cookie の Secure・HttpOnly・SameSite | 既存の `cookie-flags`（Set-Cookie。静的）の集計を共通関数に移した。動的側の `dynamic-cookies` も同じ関数・同じ文言で集計する。JS が設定する Cookie は未確認と明記 |
| 静的と動的を区別できるデータ | `analysis`、別 ID、`dynamicState`、出典文の先頭の表記 |
| 動的に決まる読み込み先は「未確認」と明記 | `dynamic-loads` は、検証済みの動的観測がない限り常に `unverified`。根拠に「ブラウザーでの実行が必要なため未確認」と書く |
| 未許可の通信先へのアクセス制御（ブラウザー隔離）の設計と制約 | `createRequestPolicy`（既定で拒否）、隔離失敗の検出（`isolation-breach`）、`browserIsolationArgs`（未検証の設計値）を実装。制約は §4.2 |

### 2.1 新しい所見（すべて web-dynamic.mjs の `inspectResourceLoading(html, { target, upgradeInsecureRequests, dynamic })`）

| ID | 分野 | 採点 | analysis | 状態の規則 |
|---|---|---|---|---|
| `sri-coverage` | external | 対象外 | static | 対象は別オリジンの script src と link rel=stylesheet。integrity の欠落・書式不正・ハッシュ長不正・crossorigin なし（通常のスクリプトとスタイルシートは読み込みが止まる。type=module は CORS で取得されるため除外）が 1 件でもあれば `review`。問題がなく未解析があれば `unverified`。対象 0 件なら `not-applicable`。全件が有効なら `observed` |
| `external-domains` | external | 対象外 | static | ページと異なるホスト名を、ホストごと・種類別に件数で示す（最大 20 ホスト、残りは「ほか N 件」）。未解析があれば `unverified`、なければ `observed` |
| `mixed-content-extra` | mixed | `scoreable: false` | static | 既存の mixed-content が対象にしない箇所の HTTP 参照があれば `review`。未解析があれば `unverified`、なければ `observed`。HTTP のページは `not-applicable`。全 HTTP 参照を種類別に示す（遮断される種類・自動 HTTPS 化の対象・フォーム・その他）。upgrade-insecure-requests の有無も示す（ヘッダー・meta） |
| `dynamic-loads` | external | 対象外 | dynamic | 未実施なら `unverified`（`dynamicState` に理由）。静的な手がかり（外部・同一オリジン・インラインのスクリプト数、イベント属性、iframe、インライン JS の読み込み記述の種類別件数、JS 内の URL 文字列のホスト候補）を併記する。観測ありの場合、遮断・打ち切りがあれば `unverified`、HTTPS ページで HTTP の要求があれば `review`、どちらもなければ `observed` |
| `dynamic-cookies` | cookies | 対象外 | dynamic | 未実施なら `unverified`（インライン JS の document.cookie 代入の件数を併記）。観測ありなら cookie-flags と同じ規則（0 件は `not-applicable`） |

- 状態値は既存の契約（observed・review・unverified・not-applicable）だけを使う。SRI の未設定は `missing` にせず `review` とした。内容が随時変わる第三者配信には SRI を付けられないため、要否の判断が要るからである。
- 出力するのはホスト名と件数だけ。次のものは出さない。いずれもテストで `doesNotMatch` を確認している。
  - パス、クエリ、フラグメント
  - URL 内の認証情報
  - Cookie の名前と値
  - インライン JS のコード
  - タグ ID（GTM-…）
- 解析は線形時間。CSS コメントの除去は indexOf で走査する。病的な入力（512 KiB 規模）が 5 秒未満で終わることをテストで確認した（実測は約 20 ms）。
- 読み取れなかった参照は「問題なし」にしない。対象は次の 6 種類で、テストで確認した。
  - エスケープや空白を含む url()
  - 未対応の文字参照
  - 認証情報付きの URL
  - 解読できない rel
  - 解読できない base
  - 上限（2048 件）超過
- テスト中に見つけた不具合を 1 件直した。`url(http\3a //…)` が解析されず、未解析にも数えられないまま `observed` になっていた。修正後は `url(` と `@import` の出現数と解析できた数の差を未解析として数える。

### 2.2 web-passive.mjs の変更（既存の ID・状態・観測値の形式は不変）

- 全所見に `analysis: 'static'` を付けた。
- cookie-flags の出典を「静的解析（…応答の Set-Cookie。スクリプトは実行していません）」に変えた。根拠には「JavaScript（document.cookie）や外部スクリプトが設定する Cookie と、他の応答の Cookie は未確認」を追記した。
- `summarizeCookieAttributes(list, { label })` を公開した。静的（Set-Cookie）と動的（ブラウザーの Cookie ストア）で同じ判定関数・同じ文言を使う。
- `cspDirectiveNames(value)` を公開した。既存の CSP の表示もこの関数に寄せた（出力は同一）。
- `onHtml(html, { upgradeInsecureRequests })` に第 2 引数を追加した。値は 3 通り。
  - true：強制モードの CSP に指令がある
  - false：指令がない
  - null：2xx 以外の応答
  - CSP の値（nonce・ホスト）は渡さない。既存の呼び出し側は第 2 引数を無視するため、互換性は保たれる。

### 2.3 動的解析の口と通信先の規則

- **許可する対象**：`APPROVED_DYNAMIC_ORIGINS = ['http://127.0.0.1:3000']` に固定した（引数で広げられない）。次はすべて `not-approved` になり、observer を呼ばない。
  - aigent-ace.com
  - 第三者のサイト
  - localhost
  - 別のポート
  - https の 127.0.0.1
  - 認証情報付きの URL
- **要求ごとの判定（decide）**：検証環境のオリジンへの GET と HEAD だけを許可する。ws はこのオリジンと同じ扱い。data:・blob:・about: は通信しないため許可。それ以外の宛先・スキーム・メソッド・認証情報付き URL は拒否する。許可した要求が 300 件を超えると `budget-exceeded`。
- **観測結果の検証（normalizeDynamicObservation）**：観測結果は信用しない。
  - 遮断していない許可外の要求があれば、結果全体を捨てる（`isolation-breach`）。
  - 形式が不正なら `invalid`。
  - 件数は上限で打ち切り、`truncated` を付ける（要求 1000 件・Cookie 200 件）。
  - 残すのはホスト名・要求の種類・Cookie の 3 属性だけ。
- **runDynamicAnalysis の状態**：observer がなければ `not-run`。例外は `failed`、時間超過は `timeout`（AbortSignal で observer へ中断を通知）。生のエラー文は返さない。
- **対象の照合**：観測の対象と診断の対象が異なれば `target-mismatch`。

## 3. 実行したテストと結果

| コマンド（securi/poc で実行） | 結果 |
|---|---|
| `node --test test/web-passive.test.mjs test/web-dynamic.test.mjs`（担当分） | 33 件中 33 件合格。失敗 0・todo 0・skip 0（web-passive 16、web-dynamic 17） |
| `node --test test/web-audit.test.mjs test/web-score.test.mjs test/web-report.test.mjs test/web-signals.test.mjs test/portfolio.test.mjs`（利用側） | 64 件中 64 件合格。失敗 0 |
| `npm test`（全体、23:42:56 終了） | 496 件中 492 件合格。失敗 3・todo 1・skip 0 |
| 変更前の基準（作業開始時） | 担当分 13/13、全体 344/344 合格（todo 0） |

- 全体の失敗 3 件は、すべて test/web-kev.test.mjs のもの。
  - 期待値は `'CVE-2024-11111'`、実際の値は `'CVE 候補 1件：CVE-2024-11111'`。
  - 原因は、他担当が 23:41 に更新した src/web-advisories.mjs の表示形式の変更。私の変更範囲（web-passive.mjs・web-dynamic.mjs）とは無関係。
- todo 1 件は test/S7-active-scope.test.mjs のもの。理由は「Dockerfile.basic に未同梱: src/detect/fingerprints.mjs」で、S7 の範囲。
- 途中の全体実行で test/web-advisories-detection.test.mjs が 2 件失敗したが、他担当の編集途中による一時的なもので、再実行では 10 件すべて合格した。
- 組み込みの再現（一時スクリプト integration-check.mjs）では、共有ファイルを編集せず、提案する web-audit の組み込みと同じ順序で再現した。
  - 既存 21 件との ID 重複はなかった。
  - 総合は追加の前後とも 89 点・A・確定で、採点分母（評価 9・予定 9・総合 9）も同じ。
  - 改善優先度 P3 は 2 件増えた。内訳は SRI 未設定と HTTP のフォーム送信先で、いずれも新しい観点。
  - HTML の報告書には新しい 5 件の所見と、静的・動的の表記が出た。PDF も生成できた（147,487 bytes）。
  - パス・ID・Cookie の値は漏れていない。
- S7 の経路規則（Web 診断の経路から外部に接続できるのは web-passive.mjs だけ、child_process・playwright を読み込まない）を web-dynamic.mjs に当てはめ、問題がないことを事前に確認した。読み込むのは `./web-passive.mjs` だけで、接続処理はない。

## 4. 未確認・未実装・残件

### 4.1 Playwright 導入の是非（ライセンス・費用・サプライチェーン）

確認した事実（ローカルの読み取りだけ。通信はしていない）：

- **ブリーフとの違い**：securi/poc には node_modules も依存もない。ブリーフの「未導入」は poc については正しい。ただし親のテーマ（aigent-ace-theme）には E2E テスト用の Playwright がある。
  - package.json の devDependencies に `@playwright/test ^1.44.1` がある。
  - 導入済みの版は playwright と playwright-core がともに 1.57.0。ライセンスは Apache-2.0（LICENSE と NOTICE を確認）。
  - インストール時に実行されるスクリプトはない。playwright-core の実行時の依存は 0 件。
  - poc から親の node_modules を読むのは、宣言していない依存になるため使っていない（推奨しない）。
- **ブラウザーの版のずれ**：playwright-core 1.57.0 は Chromium revision 1200（143.0.7499.4）を前提にしている（browsers.json）。一方、~/Library/Caches/ms-playwright にあるのは chromium 1254・1255 と headless shell 1208・1254・1255 で、1200 はない。
  - この版で同梱の Chromium を起動すると、"Executable doesn't exist" で失敗し、`npx playwright install` を求められる（lib/server/registry/index.js で確認）。
  - その場合の取得先は cdn.playwright.dev と playwright.download.prss.microsoft.com で、外部からの取得になる。
- システムの Chrome（/Applications/Google Chrome.app）は、既に PDF 生成で使っている。
- Node v26.9.0 には組み込みの `WebSocket` がある。これを使えば、依存なしで Chrome DevTools Protocol（CDP）を扱える。

選択肢と評価：

| 案 | 内容 | 新しい依存 | 費用 | サプライチェーンの論点 |
|---|---|---|---|---|
| A（推奨・要承認） | playwright-core を完全な版で固定し、システムの Chrome（`channel: 'chrome'` または `executablePath`）で動かす | 1 件（実行時の依存は 0） | 0 円（ローカル実行） | ブラウザーの取得はない。Chrome の自動更新と playwright-core の対応範囲がずれうる。lockfile とハッシュで固定する |
| B | 依存なしで CDP を使う（`--remote-debugging-pipe`、またはポートと組み込み WebSocket） | 0 | 0 円。実装と保守が約 200〜300 行増える | 追加はない。自前実装の不具合が起きやすい |
| C | playwright 本体と同梱ブラウザーを取得する | 1 件以上と、ブラウザーのバイナリ（Microsoft の CDN から取得） | 0 円。保存領域を使う | 取得物が増えるため推奨しない |
| D | 親の node_modules を流用する | 宣言していない依存 | 0 円 | 版を親の E2E テスト環境が決めることになるため不可 |

推奨：

1. 動的解析は Cloud Run と本番に入れない。
   - S7 のテストは Web 診断の経路で playwright・child_process を禁じている。
   - Chromium が 512 MiB に収まるかは未検証。
   - 本番に対してブラウザーで描画すると、承認範囲（トップ 1 回と JS の上限つき取得）を超える要求が出る。第三者のリソースを取得しないよう遮断しても、自社の静的資産をまとめて取得する。
2. 検証環境（127.0.0.1:3000）で使う場合は、bin/ 側の CLI から、ロックの下で observer として実装する。案 A（承認が得られなければ案 B）を推奨する。導入の可否は人が判断する。

### 4.2 ブラウザー隔離の設計と制約（実装は判定規則まで。ブラウザーは起動していない）

- **第 1 層（要求ごと）**：全要求で `decide` を呼び、拒否された要求を中断する（Playwright は `context.route`、CDP は `Fetch.requestPaused`）。遮断した要求も記録し、記録に遮断していない許可外の要求があれば結果を捨てる。
- **第 2 層（ブラウザー）**：Service Worker の経由を防ぐため `serviceWorkers: 'block'` にする。WebSocket は Playwright なら `routeWebSocket` で塞ぐ。CDP の Fetch は WebSocket を捕捉しないため、第 3 層に頼る。毎回新しい一時プロファイルを使い、拡張機能は入れない。
- **第 3 層（ネットワーク）**：`browserIsolationArgs()` の値を使う。いずれも未検証の設計値。
  - `--proxy-server=http://127.0.0.1:9`：到達しないプロキシ。ループバックは Chrome の既定で直結する、という前提。
  - `--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1`
  - `--disable-background-networking` などの背景通信の停止
  - `--force-webrtc-ip-handling-policy=disable_non_proxied_udp`
- **制約**：
  - 未検証の点が 3 つある。
    - ループバックがプロキシを通らずに直結するか
    - preconnect・DNS 先読み・Chrome の背景通信を完全に止められるか
    - IP 直指定の WebRTC STUN を止められるか
    - 外れた場合は検証環境に到達できず失敗する（外へ漏れない側に倒れる）ことを想定しているが、これも未検証。
  - OS レベルでの遮断はしていない（既存の PDF 工程と同じ）。強くするには、外部へ出られないネットワークの名前空間やコンテナ、pf などが必要で、人の判断になる。
  - 遮断した通信先の先で読み込まれるもの（2 段目以降）は分からない。そのため、遮断があれば `dynamic-loads` を `unverified` にする。
  - 予算は、要求 300 件・20 秒・GET と HEAD のみ・画面操作なし。

### 4.3 静的解析で未確認として扱うもの（いずれも出力に明記済み）

- JS ファイル（外部・同一オリジン）の中身。Web 経路では JS を取得しない。
- iframe の中身、外部 CSS の中身、noscript の中身（JS が有効なブラウザーを前提とする）。
- video の poster、CSS の image-set()、url() を使わない文字列、SVG の image href。
- インライン JS の手がかりは正規表現によるため、コメントや文字列を誤って拾うことがある。表示は「手がかり」「候補・未確認」にしている。
- 第三者か同じ組織かの判定。Public Suffix List を使っていないので判定しない、と明記している。
- 配信中のファイルと SRI のハッシュの照合。第三者のファイルを取得する必要があり、禁止事項にあたる。
- 混在コンテンツの種類別の扱い（遮断・自動 HTTPS 化）は仕様の知識による分類で、実ブラウザーでは確認していない。

### 4.4 一次資料を今回は再確認していない仕様（第三者サイトへのアクセスをしなかったため）

- SRI：通常の（CORS なしの）取得に integrity を付けると読み込みが止まる。type=module は CORS で取得される。crossorigin の不正値は anonymous として扱われる。integrity の書式が無効なら検証は行われない。
- Mixed Content：自動 HTTPS 化の対象は img・audio・video の src で、srcset と picture は遮断される。
- CSP の upgrade-insecure-requests の対象範囲。
- 出典 URL（MDN の SRI と Mixed_content のページ）。旧い URL は転送される想定。
- 必要なら、S4 か主担当が一次資料で確認してほしい。

### 4.5 その他の残件

- CLI の simple モードの不整合：evaluate.mjs の参考表示「SRI（外部スクリプト）」は html.mjs の `hasValue` を使っており、書式が無効な integrity も「あり」と数える。Web 側の `sri-coverage` と判定が異なり、「同じ判定は同じ関数」の原則から外れる。両ファイルとも私の範囲外。§5.6 を参照。
- 字句解析の規則が web-signals.mjs と重複している：約 80 行を複製した。件数一致テストで差が出ないようにしてあるが、共通化が望ましい（§5.5）。
- 本番（Cloud Run）には反映していない（禁止事項どおり）。

## 5. 主担当への依頼

### 5.1 src/web-audit.mjs の差分案（組み込み。採点は変わらないことを確認済み）

```diff
 import { PassiveAuditError, runPassiveAudit, validatePassiveTarget } from './web-passive.mjs';
 import { inspectPublicHtml } from './web-signals.mjs';
+import { inspectResourceLoading } from './web-dynamic.mjs';
@@
     let markup = null;
+    let upgradeInsecureRequests = null;
     let address;
@@
-        onHtml: (value) => { markup = value; },
+        onHtml: (value, meta) => { markup = value; upgradeInsecureRequests = meta?.upgradeInsecureRequests ?? null; },
@@
       }).catch(error => {
         const partial = incompleteTransportReport(canonical, error);
         markup = null;
+        upgradeInsecureRequests = null;
         address = undefined;
         return partial;
       }),
@@
     const signals = inspectPublicHtml(markup, { target: canonical });
+    // 静的解析（SRI・外部ドメイン・HTTP 参照の内訳）と、動的解析が未実施であること（未確認）を別 ID で追加する。採点には影響しない。
+    const resources = inspectResourceLoading(markup, { target: canonical, upgradeInsecureRequests });
@@
       ...result.checks, ...mailChecks, ...dnsChecks, ...signals.filter(check => !advisoryIds.has(check.id)),
+      ...resources,
       ...advisoryChecks, inspectLifecycle(components, eol),
```

- publicOnly（公開設定チェック）では追加しない。HTML を取得しないため。
- テストの追加案（test/web-audit.test.mjs）：transport の `onHtml(html, { upgradeInsecureRequests: true })` を受けて、次を確かめる。
  - `mixed-content-extra` の観測値に「応答ヘッダー あり」が出る。
  - 5 件の ID が 1 回ずつ出る。
  - `summarizeWebAudit` の点数が、追加しない場合と同じ。

### 5.2 deploy/cloud-run/Dockerfile.basic（5.1 を入れる場合に必須）

- 11 行目の COPY に `web-dynamic.mjs` を加える。入れないと、S7 のテストが同梱漏れ（todo）として示し、再デプロイ後に診断ルートが起動しない。
- 再デプロイは人の承認後に限る。私はデプロイしていない。

### 5.3 契約の追加（README・DESIGN への追記案。既存の契約は壊していない）

- `analysis: 'static' | 'dynamic'`：所見の観測方法を示す。値がない場合は static とみなす（現在、スクリプトを実行する工程はない）。
- `dynamicState`（動的の所見だけ）：未実施の理由を示す。
  - 未実施の理由：not-run、not-approved、failed、timeout、invalid、isolation-breach、target-mismatch
  - 観測あり：observed
- `metrics`（任意）：整数の件数だけを入れる。表示はしない（検証用）。
- web-score.mjs の `CATEGORY_BY_ID` への追加は任意。新しい所見は category を常に持つため不要。

### 5.4 表示（web-report.mjs・web-ui.mjs の所有者へ。任意）

- 出典文に「静的解析」「動的解析」と出るため、現状でも HTML と PDF の両方で区別は表示される。
- 行として明示するなら、共通の関数（例：`analysisLabel(check)`）で `解析方法` の行を `detailsFor`（HTML・PDF 共通）と `renderCheck` の両方に追加する案がある。表記は「静的解析（スクリプト未実行）」と「動的解析（ブラウザー実行）・未実施の理由」。

### 5.5 web-signals.mjs の所有者へ（共通化の提案）

- 資産の一覧（tag・ref・integrity・crossorigin・module）を返す関数を公開してほしい。web-dynamic.mjs の字句解析と置き換えて重複をなくせる。それまでは、件数一致テスト（PARITY_FIXTURES の 9 例。上限超過や共有上限の境界を含む）で差を検出する。

### 5.6 evaluate.mjs・html.mjs（CLI の simple モード）

- SRI の参考表示を、Web 側と同じ判定（書式不正・crossorigin なしを区別する）に合わせることを提案する。
- 必要なら、私の側で `sriState` 相当を公開する関数を追加できる（web-dynamic.mjs の範囲内）。

### 5.7 人の判断が必要なもの

- 動的解析のための依存の導入（§4.1 の案 A または B）と、検証環境での実行の承認。
- 本番と第三者サイトでの動的解析は、コードで拒否している。変える場合は承認が必要。
- OS レベルでの遮断（ネットワークの名前空間・コンテナ・pf）を採用するか。

### 5.8 ブリーフとの食い違い（報告のみ）

- 「node_modules に Playwright は未導入」：poc については正しいが、親のテーマには 1.57.0 がある（§4.1）。
- §4「新規ファイルは自分の担当名の接頭辞に限る」と、指定されたファイル名 `web-dynamic.*`：指定されたファイル名を優先した。
- web-score.mjs は作業中に他担当が v2 に更新した（重複の統合、`scoreKind` の追加）。私のテストは、点数・等級・分母・分野の採点値と、`scoreKind !== 'scored'` だけに依存している。

## 6. 外部・本番に影響する操作の自己申告

- **なし**：次の操作はいずれも行っていない。
  - aigent-ace.com・第三者サイト・127.0.0.1:3000 への通信
  - ブラウザーの起動
  - npm のインストール
  - デプロイと gcloud・Cloudflare の操作
  - git の操作
  - ファイルの削除・移動
  - 外部の AI への送信
  - 自動化の登録
- **ローカルの読み取りだけ行ったもの**：
  - 親テーマの node_modules にある playwright・playwright-core・@playwright/test のメタデータ（package.json、browsers.json、registry/index.js の該当箇所、LICENSE、NOTICE）
  - ~/Library/Caches/ms-playwright の一覧
  - 親テーマの package.json
- **テスト**：単体テストと、HTML・オブジェクトのフィクスチャだけ。私のテストはループバックも使っていない。
