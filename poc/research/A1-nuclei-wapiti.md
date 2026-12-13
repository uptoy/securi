# A1：Nuclei・Wapiti の詳細診断の検証

作成日：2026-12-12　担当：A1（所有：src/normalize/nuclei.mjs、src/normalize/wapiti.mjs、test/normalize-nuclei-wapiti.test.mjs、research/A1-nuclei-wapiti.md、test/fixtures/a1-*）

対象の出力：`out/detail-127.0.0.1_3000_-20261212-175333/`（読み取りのみ。既存の成果物は削除・上書きしていない）

## 1. 結論

- Nuclei・Wapiti の変換を検証し、実データを使うテスト 17 件を追加した。既存の normalize テスト 11 件は通過している。
- 変換の誤りを 7 件直した（Nuclei 5 件、Wapiti 2 件。§5）。最も影響が大きいのは、Nuclei の検出テンプレートがタグ `xss` で XSS に分類されていた点（`addeventlistener-detect`）。
- 依存：`nuclei.mjs` は A5 の `common.mjs` の `classifyParts` を使う。A1 と A5 は同時に取り込むこと（§9.6）。
- 実データの照合：Wapiti の SQLi と CSP は、GET の再確認（ロック内、7 回）で事実どおりと確認した。Nuclei の 11 行のうち、ヘッダ不足 7 件は事実どおり。技術検出 3 件のうち Wappalyzer と OWASP Juice Shop は事実どおりで、FingerprintHub（`qm-system`）は誤検出の疑いが強い。
- 検出漏れの候補：検索の XSS（DOM 型）は HTTP 上に現れないため、このツール構成では見えない。JSONP の callback（`/rest/user/whoami`）は、反映を GET で確認したが、Wapiti の seed に無く未検査。Nuclei の SQLi・XSS 汎用テンプレートは、`-t` が `http/` だけを指し、`-dast` も無いため動いていない（§7）。
- Wapiti の 2.4 秒は、上限（300・240 秒）に達せず、巡回 10 ページ × 8 モジュールと注入点 1 件で決まっている（§8）。
- Nuclei テンプレートは MIT（リポジトリ直下 `LICENSE.md`、commit b26700f）（§10）。

「Nuclei の 6 件」について：生の JSONL は **11 行**（テンプレート 5 種。`http-missing-security-headers` が 7 行）。生成済みの `findings.json`（旧版の統合）では Nuclei 由来が 6 件に畳まれていた。旧版は、技術検出 3 件を 1 件に、ヘッダ 4 件を 1 件に統合していた。現行の `common.mjs`（A5 の版）では統合されず、Nuclei の 11 件は残る（CSP だけが Wapiti と統合される）。

## 2. 変更したファイルと追加したテスト

| 種別 | ファイル | 内容 |
|---|---|---|
| 変更 | `src/normalize/nuclei.mjs` | 分類を `classifyParts`（名前・ID・一致箇所を先に、タグは最後）へ。情報（info）の検出は、タグのうち tech と discovery だけを使う。証拠は一致箇所の名前（無ければテンプレート ID）。CVE の大文字化、CVSS の数値化。壊れた行は行番号付きで失敗。source の表記を `nuclei 3.11.1` に |
| 変更 | `src/normalize/wapiti.mjs` | 証拠に送った要求の 1 行目を追加（ヘッダは入れない）。source の表記を `wapiti 3.2.3` に。level の対応に出典を明記 |
| 新規 | `test/normalize-nuclei-wapiti.test.mjs` | 17 件（§3） |
| 新規 | `test/fixtures/a1-nuclei-juiceshop.jsonl` | 実出力の 11 行を抜粋（request・response・curl-command を除く。変換が読む項目だけ残す） |
| 新規 | `test/fixtures/a1-wapiti-juiceshop.json` | 実出力の infos・分類（2 件分）・vulnerabilities（2 件）・anomalies・additionals |
| 新規 | `test/fixtures/a1-nuclei-cve-synthetic.jsonl` | **合成**。テンプレート `http/cves/2013/CVE-2013-7240.yaml` の classification の形を写し、大文字・文字列の CVSS・分類なしの 3 行。実行結果ではない（各行の `_note` に明記） |
| 新規 | `research/A1-nuclei-wapiti.md` | 本書 |

変更していない（所有者は別）：`src/normalize/common.mjs`（A5）、`src/modes.mjs`・`README.md`・`DESIGN.md`・`RESUME.md`（メイン）、`src/normalize.mjs`（メイン）。

fixture の作成には、プロジェクトの外（scratchpad）の生成スクリプトを使った。実出力は読み取りのみ。

## 3. 実行したコマンドと結果

| コマンド | 結果 |
|---|---|
| `nuclei -version`、`nuclei -h` | v3.11.1。`-ni`（no-interactsh）、`-duc`（disable-update-check）、`-etags`（exclude-tags）、`-rl`（既定 150）、`-H`、`-or`（omit-raw）を確認。`-dast`（DAST テンプレートの実行）、`-im`（入力の形式：list・burp・jsonl・yaml・openapi・swagger）、`-l`（一行に一つの対象）を確認 |
| `wapiti --version`、`wapiti --help` | 3.2.3。`-A`（user-agent）、`-s`（start URL）、`--scope {url,page,folder,subdomain,domain,punk}`、`--max-scan-time SECONDS`、`--max-attack-time SECONDS`、`--no-bugreport` を確認 |
| `node --test --test-reporter=tap test/normalize-nuclei-wapiti.test.mjs` | 17 件すべて成功 |
| `node --test --test-reporter=tap test/normalize.test.mjs` | 11 件すべて成功（既存の期待値は変えていない） |
| `npm test`（全体）：作業開始時 | 56 件、53 件成功、3 件失敗（`test/normalize-zap-nikto.test.mjs`。A2 が作業中で、A1 の変更とは無関係） |
| `npm test`（全体）：最終確認時 | 208 件、205 件成功、1 件失敗（A2 の Nikto の文面統合テスト。A2 のファイル）、A3 の TODO 1 件。A1 の 17 件と既存の normalize 11 件は成功 |
| 対象への GET（ロック内、3 回取得・解放） | 7 回。すべて 127.0.0.1:3000 への GET。外部への通信なし（§6） |

テストの一覧（17 件）：Nuclei の基本（件数 11、推定、深刻度、対象）、source の形、タグ xss の誤分類の回帰、ヘッダ名ごとの分類、証拠（一致箇所・テンプレート ID の fallback）、応答本文の非混入、統合で件数が減らないこと、壊れた行の失敗、合成 CVE（大文字化・数値化・空）、合成の info 検出（タグ xss は使わない・タグ tech は info-leak）、Wapiti SQLi（重大・経路・param・要求の 1 行目・ヘッダ無し）、Wapiti CSP（低・ルート・証拠）、source の形、level の対応（0〜4・文字列・未知）、anomalies と additionals の非変換、分類なしの扱い、Nuclei と Wapiti の CSP の統合。

テストは A5 の分類規則（`classifyParts`、ヘッダ規則）に依存する。A5 が規則を変えたら、期待値の見直しが要る（⚠️）。

## 4. フラグの確認（README §8 との対応）

| README のフラグ | 実在 | 意味（help の説明） | 判定 |
|---|---|---|---|
| Nuclei `-ni` | あり | `-no-interactsh`：OAST（interactsh）を使わない | ✅ 意味どおり。外部への通信の抑止に効く |
| Nuclei `-duc` | あり | `-disable-update-check`：テンプレートの更新確認を止める | ✅ |
| Nuclei `-etags` | あり | `-exclude-tags`：タグで除外 | ✅ |
| Wapiti `--no-bugreport` | あり | モジュールが失敗したとき、自動のバグ報告を送らない（help の説明） | ✅ 外部送信の抑止に当たる。残す |
| Wapiti `-A` | あり | `--user-agent` | ✅ |
| Wapiti `-s` | あり | `--start URL`：開始 URL を追加する | ✅ |
| Wapiti `--scope` | あり | `folder` ほか | ✅ 値は `folder` で良い（対象はルートのため、実質はホスト全体） |
| Wapiti `--max-scan-time` | あり | 秒（小数可） | ✅ README の単位「秒」は正しい |

補足：README の Nuclei の `-rl 20` は存在する（既定 150）。Wapiti の `--max-attack-time` は「モジュールごとの秒数」。

## 5. 変換の確認（修正前後）

| 項目 | 修正前 | 修正後 | 根拠 |
|---|---|---|---|
| 分類（Nuclei） | `classifyText` にタグを含めた。`addeventlistener-detect` が `xss` に | `classifyParts`（名前・ID・一致箇所を先に）。情報（info）の検出は、タグのうち tech と discovery だけを使う | 実データ。旧版の `findings.json` の `xss\|/` がこの誤り。tech の検出を info-leak に残すため、タグを全部捨てはしない |
| 証拠（Nuclei） | `matcher-name` のみ。一致箇所が無いと空（`addeventlistener-detect`、`owasp-juice-shop-detect`） | 一致箇所の名前。無ければテンプレート ID。抽出結果があれば添える | 実データ 11 行中 2 行が空だった |
| CVE・CVSS（Nuclei） | 大文字化なし。CVSS は元の値のまま（文字列なら文字列） | CVE は大文字化し、形式（CVE-年-番号）に合うものだけ。CVSS は数値。読めない値は null | 実データに CVE は 0 件。合成の行で確認 |
| 壊れた行（Nuclei） | 素の SyntaxError（行番号なし） | 「Nuclei の JSONL を読めません（N 行目）」で失敗 | 途中の行を黙って飛ばさない |
| source（Nuclei） | `nuclei nuclei 3.11.1`（二重） | `nuclei 3.11.1` | 生成済みの `findings.json` で確認 |
| 証拠（Wapiti） | 説明文と param のみ。根拠（送った値）が読めない | 説明文 ＋ `[param: q]` ＋ 送った要求の 1 行目（例：`GET /rest/products/search?q=apple%C2%BF%27%22%28 HTTP/1.1`）。ヘッダは入れない | 検出の根拠は、送った要求にある |
| source（Wapiti） | `wapiti Wapiti 3.2.3`（重複） | `wapiti 3.2.3`（Nuclei と同じ小文字の接頭辞） | 読み手を確認。`src/` で finding の `.source` を接頭辞で判定する箇所は無い（`render.mjs`・`evaluate.mjs` の `source` は別の項目） |
| 深刻度（Wapiti） | 変更なし（level 0〜4 → info〜critical） | 変更なし。出典を注釈に明記 | `wapitiCore/language/vulnerability.py`：`CRITICAL_LEVEL = 4`、`HIGH_LEVEL = 3`、`MEDIUM_LEVEL = 2`、`LOW_LEVEL = 1`、`INFO_LEVEL = 0`（確認済み） |
| 対象 URL | `infos.target` ＋ `path` を `joinTarget` で結合 | 変更なし | 実データ：`http://127.0.0.1:3000/rest/products/search`、`http://127.0.0.1:3000/` |
| 分類（Wapiti） | `classifyText`（名前・module・info） | 変更なし | SQLi → `sqli`、CSP → `header:csp` |
| anomalies・additionals | 捨てる（指摘にしない） | 変更なし（仕様として明記し、テストで固定） | 本実行は全 0 件。`jsonreportgenerator.py` の定義：anomalies は「エラーメッセージとタイムアウト（重要度の低い項目）」 |
| 対処（remediation） | `classifications[name].sol` | 変更なし。分類が無ければ空 | 実データで両方とも非空 |

## 6. 実データの照合（Juice Shop）

手順：ロックを取り（`out/.target-lock`、mkdir）、trap で解放。GET のみ、127.0.0.1:3000 のみ。応答本文は保存せず、件数と短い抜粋だけ確認した。Juice Shop は停止していない（pid 88012。停止はメイン）。

| 指摘 | 由来（重大度） | 照合の結果 | 判定 |
|---|---|---|---|
| SQL Injection（`/rest/products/search` の `q`） | Wapiti（critical） | 通常の `q=apple` は 200・application/json。Wapiti の送信値では 500・text/html で、本文に SQLite の語が 2 件 | ✅ 真陽性（GET で再現） |
| CSP 未設定（`/`） | Wapiti（low）＋ Nuclei（info）を統合 | `/` の応答に Content-Security-Policy なし | ✅ 事実どおり。重要度は検証環境の文脈で判断 |
| HSTS 未設定 | Nuclei（info） | 応答に無し。ただし HTTP（平文）の origin では HSTS は効力が無い | ⚠️ 事実どおり。報告書では「平文 HTTP の検証環境では効力が無い」と文脈を付ける |
| X-Permitted-Cross-Domain-Policies・Referrer-Policy・COEP・COOP・CORP 未設定 | Nuclei（info） | いずれも応答に無し | ✅ 事実どおり（info） |
| X-Frame-Options・X-Content-Type-Options | （指摘なし） | 応答にあり（SAMEORIGIN、nosniff）。Wapiti の http_headers も OK と判定 | ✅ 一致（指摘しないのが正しい） |
| Wappalyzer Technology Detection（`google-font-api`） | Nuclei（info） | `/` の本文に fonts.googleapis の参照が 1 件（ローカルのビルド版 index.html でも 1 件） | ✅ 真陽性（技術の検出）。タイトルが汎用的で、検出した対象が分かりにくい |
| OWASP Juice Shop（`owasp-juice-shop-detect`） | Nuclei（info） | 既知の対象。本文に juice の語が 2 件（ローカルの index.html） | ✅ 真陽性（検出） |
| FingerprintHub（`qm-system`） | Nuclei（info） | テンプレートの一致条件は word `src="polyfills.js`（`http/technologies/fingerprinthub-web-fingerprints.yaml` の 10224 行付近）。Juice Shop の index.html に同じ参照がある（1 件） | ⚠️ **誤検出の疑いが強い**。一般的なスクリプト名の一致で、CMS 固有の特徴ではない。別の特徴が無いことを手動で確認するまで確定しない |
| Add DOM EventListener - Detection（`addeventlistener-detect`） | Nuclei（info） | JS 内の addEventListener の存在（ローカルの JS に有り）。脆弱性ではなく検出 | ✅ 検出は正しい。**旧版の分類（xss）は誤り**（修正済み） |

JSONP の callback（`/rest/user/whoami?callback=`）：GET の応答は text/javascript（73 バイト、nosniff あり）。本文は `/**/ typeof <callback> === 'function' && <callback>({"user":{}});`。callback の名前が 2 回反映されている（確認済み）。悪用の可否は未確認（`typeof` の判定の範囲で制約がある）。

## 7. 検出漏れの候補

| 候補 | 根拠 | 状態 | 理由 |
|---|---|---|---|
| 検索の XSS（DOM 型、SPA の `#/search?q=`） | 既知の項目。GET の応答（JSON）は入力を反映しない（確認済み：マーカーの反映 0 件） | ⚠️ 未確認 | DOM 型は URL のフラグメントで、HTTP の要求に現れない。確認にはブラウザが要る（Firefox・geckodriver は未導入） |
| JSONP の callback 反映（`/rest/user/whoami?callback=`） | GET で反映を確認（§6） | ⚠️ 未検査（候補） | Wapiti の seed に無く、クロールでも到達しなかった（paths 表に無い）。seed に加えると検査できる（§9.2） |
| 検索 API の不正入力で出る 500（text/html）への反映 | 500 は確認済み（SQLite の語あり） | ⚠️ 未確認 | 本文を保存していないため、入力の反映は確認していない |
| 認証の不備（ログイン・トークン） | 既知項目の多くは POST（ログイン）を使う | ⚠️ 未確認 | GET 限定の方針。README の探索禁止（管理画面・非公開の経路）に従い、管理系の経路は確認しない |
| `/api/Users` の認証 | GET（認証なし）は 401 | ✅ 保護されていた（この経路では不備なし） | — |
| Cookie の属性 | `/` の応答に Set-Cookie なし。Wapiti の cookieflags は 0 件 | ⚠️ 他のページは未確認 | 応答に Cookie が無い |
| Nuclei の SQLi・XSS 汎用テンプレート | 主因：modes.mjs の `-t` が `http/` だけを指すため、`dast/` のテンプレートを読み込んでいない（`dast/` は sqli を含む YAML 5 件、xss を含む YAML 195 件。ローカルの grep）。加えて `-dast` を指定していない。`fuzz` タグは `-etags` で除外 | ✅ 設定上の限界（実行していない） | DAST テンプレートは、パラメータ付きの入力 URL（例：`…/rest/products/search?q=apple`）を要する。対象を一覧（`-l`・`-im`）で渡すのは、README の「対象は 1 つ」に反する。`-dast` は追加の要求を送る（§9.1 の周辺で提案。未実施） |
| 他の注入点（`/rest/track-order/:id` など、server.ts の GET 経路） | ローカルのソースで確認 | ⚠️ 未検査 | クロールは JS を実行せず、seed も 2 件のみ |

## 8. Wapiti の所要時間の説明

実測：`timings.json` で 2,420 ms（終了コード 0、タイムアウトなし）。

- 上限は効いていない：`--max-scan-time 300`（秒）、`--max-attack-time 240`（秒）。上限は天井で、所要時間を決めない。
- 巡回：10 ページ（`infos.crawled_pages_nbr` = 10。`paths` 表で確認）。内訳は HTML と API が 3 件、JS ファイルが 7 件。Wapiti は JS を実行しないため、SPA の API を見つけられない。
- 攻撃：攻撃ログは 80 行（8 モジュール × 10 ページ。xss・sql・redirect・permanentxss・http_headers・csp・crlf・cookieflags）。csrf は記録が無い（理由は未確認）。攻撃で作られた経路（evil = 1）は 2 件（検索と `/`）。
- 注入点：1 件（`/rest/products/search` の `q`。`params` 表で確認）。モジュールの試行は少なく、各試行はローカルで数ミリ秒。
- まとめ：時間は「ページ数 × モジュール数」と「注入点の数」で決まる。`--max-links-per-page 40` の上限には達していない（ページが 10 件のため）。README §9 の「2.9 秒」は、この出力に無い別の実行の値（未確認）。

`-l 2`（攻撃レベル 2）について：`must_attack_query_string` は `attack_level == 2` のとき真になり、xss・sql・permanentxss・ssrf・xxe などのモジュールに `qs_inject` を渡す。効果（試行数と検出の変化）は実測していない（未確認）。

## 9. 改善案の差分（メインが判断する。ファイルは変更していない）

### 9.1 modes.mjs（メイン）：Nuclei の引数

```js
// 修正前（src/modes.mjs の runLabTool の nuclei）
'-ni', '-duc', '-rl', '20', '-timeout', '10', '-jsonl', '-o', file, '-silent', '-no-color',

// 修正後（案）
'-ni', '-duc', '-or', '-rl', '20', '-timeout', '10', '-jsonl', '-o', file, '-silent', '-no-color',
```

理由：`-or`（omit-raw）は request・response を JSONL に出さない。現在の 11 行は 135,577 バイト（1 行あたり約 12 KB）で、応答本文を含む。正規化は読まない。サイズの削減量は未実測。

DAST（§7）を実行する場合は、`-t` に `dast/` の対象を加え、`-dast` を指定し、入力は 1 つのパラメータ付き URL にする。追加の要求が増えるため、メインが判断する（未実施）。

### 9.2 modes.mjs（メイン）：Wapiti の seed

```js
// 修正前
'-s', `${target.replace(/\/$/, '')}/rest/products/search?q=apple`,
'-s', `${target.replace(/\/$/, '')}/api/Products`,

// 修正後（案。ロックを取った次回の実行で確認する）
'-s', `${target.replace(/\/$/, '')}/rest/products/search?q=apple`,
'-s', `${target.replace(/\/$/, '')}/api/Products`,
'-s', `${target.replace(/\/$/, '')}/rest/user/whoami?callback=wapiti`,
```

理由：`/rest/user/whoami` は `req.query.callback` を使う（`routes/currentUser.ts` の 54〜58 行）。GET で callback の反映を確認済み（§6）。注入点が 1 件から 2 件になる。`/api/Products` は残す（クロールで見つかった経路で、パラメータは無いが、削ると経路が減る）。

除外した候補：`/redirect?to=`（server.ts 697 行）。外部へのリダイレクトを追うと、AC1（外部への通信 0 件）に反する恐れがあるため。web3 系（server.ts 680〜681 行）も、外部の呼び出しの有無を確認していないため除外。

`--swagger`：不適。`swagger.yml` は B2B の `/b2b/v2/orders` の 1 経路のみで、メインの REST API を含まない（確認済み）。

### 9.3 modes.mjs（メイン）：タイムアウトの表記と版の記録

- `timings.json` の `version` が空。`runTool` の戻り値に版が無い。版は modes.mjs で `nuclei -version`、`wapiti --version` を取って入れる案（exec.mjs は A7 の所有）。
- README §8 の Wapiti の上限（120・90・30）と `modes.mjs` の値（300・240・40）が一致しない。どちらかに合わせる。どちらも天井であることを README に書く。

### 9.4 common.mjs（A5、任意）

分類の表示名について。`INFO_LEAK` は検出の語（`detect`・`fingerprint`・`technolog`）にも当たるため、技術の検出が「info-leak（情報漏えい）」として表示される。情報漏えいと技術の検出は別物なので、次の差分を提案する（低優先）：

```js
// 修正前（classifyKnown の INFO_LEAK の判定）
if (INFO_LEAK.test(t) || ...) return 'info-leak';

// 修正後（案）
const TECH_DETECT = /fingerprint|technolog|wappalyzer|\bdetect(?:ion|ed|s)?\b/i;
// classifyKnown 内、INFO_LEAK の判定より前に：
if (TECH_DETECT.test(t)) return 'tech-detect';   // CATCH_ALL_CATEGORIES に 'tech-detect' を足す
```

トラバーサルの規則は無い（低優先）。`WordPress Plugin ... - Directory Traversal` は `web-other` になる（合成の行で確認）。

```js
// 提案（classifyKnown の HEADER_RULES の後）
if (/traversal|\blfi\b|local file inclusion/i.test(t)) return 'path-traversal';
```

### 9.5 検証の手順（メイン）

生成済みの `findings.json`（17:58、旧版の正規化）は、現行の正規化と一致しない。再生成は、保存済みのツール出力から行える（対象への通信は不要）。既存ファイルは上書きせず、別名で出す。

### 9.6 取り込みの順序（メイン）

`nuclei.mjs` は、A5 の `common.mjs` が出す `classifyParts` を import する。A1 だけを取り込むと、`src/normalize.mjs` の読み込みが失敗し、すべてのモードとテストが壊れる。A5 が `classifyParts` の名前を変えた場合も同じ影響がある。**A1 と A5 を同時に取り込むこと。**

## 10. Nuclei テンプレートのライセンス

- 取得先：`securi/tools/nuclei-templates`（git clone）。HEAD は `b26700ffefd642a4934a70c309169b2db02bcd49`（短縮 b26700f。"chore: sign templates"、2026-12-12 03:09:22 +0000）。
- ライセンス：リポジトリ直下の `LICENSE.md` は **MIT License**（Copyright (c) 2025 ProjectDiscovery, Inc.）。ファイル名は `LICENSE`（拡張子なし）ではなく `LICENSE.md`。
- テンプレートの数：YAML 全体 14,729 件（README と一致）。実行に使った `http/` は 12,288 件。
- 個別のファイルのライセンス表記：確認していない（未確認）。

## 11. 問題一覧（重大度と優先度つき）

| 重大度 | 優先度 | 問題 | 状態 |
|---|---|---|---|
| 中 | — | Nuclei の検出テンプレートが、タグ xss で XSS に分類されていた | 修正済み（§5） |
| 低 | — | info の検出で、タグの xss が分類に使われ得た（tech・discovery 以外のタグを使わないように変更） | 修正済み（合成の行で確認） |
| 中 | — | Wapiti の証拠に、送った値が無く、根拠が読めなかった | 修正済み（§5） |
| 中 | — | 旧版の統合で、技術検出 3 件とヘッダ 4 件が一つに潰れていた | 現行の common.mjs で解消（テストで回帰を防止） |
| 低 | — | source の二重接頭辞（`nuclei nuclei 3.11.1`、`wapiti Wapiti 3.2.3`） | 修正済み（小文字の接頭辞にそろえた） |
| 低 | — | 一致箇所の無いテンプレートの証拠が空 | 修正済み（テンプレート ID を使う） |
| 低 | — | CVE の大文字化なし、CVSS の読み取り、壊れた行の行番号なし | 修正済み |
| 中 | 高 | 注入点が 1 件（`q`）のみ。JSONP を含め、SPA の API が seed・クロールに無い | 未修正。メインが §9.2 を判断（ロックを取った次回の実行で確認） |
| 中 | 中 | Nuclei の SQLi・XSS 汎用テンプレートが動いていない（`-t` が http/ のみ、`-dast` 未指定） | 未修正。DAST は入力 URL のパラメータを要する（§7）。メインが判断 |
| 中 | 高 | A1 と A5 の依存（`classifyParts`）。片方だけ取り込むと読み込みが失敗する | 未了。メインが併合（§9.6） |
| 中 | 中 | README と modes.mjs の値・所要時間・件数のずれ、timings.json の版が空 | 未修正（§9.3。メイン） |
| 低 | 低 | FingerprintHub `qm-system` の誤検出の疑い | 未修正。除外するか、手動の確認を運用に入れるかは人が決める |
| 低 | 低 | HSTS の指摘は平文 HTTP では効力が無い（文脈の問題） | 未修正。報告書の文脈で扱う（A6） |
| 低 | 低 | 分類の表示名（info-leak が技術の検出を含む）、Directory Traversal の規則が無い | 未修正（§9.4。A5） |
| 低 | 低 | 生の JSONL に応答本文が入る（約 12 KB/行） | 未修正（§9.1 の `-or` を提案） |
| 情報 | — | anomalies は 0 件（本実行）。捨てている | 仕様として記録（テストで固定）。件数を報告書の限界に出す案はメインへ |

## 12. 合格条件の検証結果

依頼の作業項目から導いた合格条件。

| 合格条件 | 結果 |
|---|---|
| 変換の検証（深刻度・分類・対象・証拠・CVE/CVSS）を、実データを使うテストで行う | ✅ 17 件成功（§3） |
| 既存のテストを壊さない | ✅ normalize.test.mjs 11 件成功 |
| README のフラグが実在し、意味どおりか確認する | ✅ 8 件すべて確認（§4） |
| 実データの照合：誤検出の疑いと検出漏れの候補を一覧にする | ✅ 一覧にした（§6・§7）。ただし DOM XSS・認証（POST）・500 応答の反映は ⚠️ 未確認 |
| 対象への通信はロック内、GET のみ、127.0.0.1 のみ | ✅ 3 回取得して解放。GET 7 回。外部への通信なし |
| Wapiti の所要時間の説明と、modes.mjs の差分案 | ✅ 説明（§8）。差分案（§9）。`-l 2` の効果は ⚠️ 未実測 |
| Nuclei テンプレートのライセンス（MIT、LICENSE） | ✅ MIT（§10） |
| 禁止事項：commit・push・デプロイなし。既存成果物の削除・上書きなし。秘密情報を表示しない。禁止語を本文に書かない | ✅（本文の禁止語は検査済み）。既存の `out/` の出力は読み取りのみ |
| 他のファイルへの改善案は差分（修正前後）で書く | ✅ §9.1〜9.4 |
| 依存（A1 と A5 の取り込み順序） | ⚠️ 同時に取り込むこと（§9.6） |
| 件数の食い違い（「Nuclei の 6 件」「Wapiti 2.4 秒」） | ⚠️ 説明した（冒頭と §8）。README の 2.9 秒は未確認 |

## 13. 未確認事項

- 検索の XSS（DOM 型）：ブラウザが無いため未確認。
- 認証の不備（ログイン）：POST が要るため、GET 限定の方針で未確認。
- 500 応答（text/html）への入力の反映：本文を保存していないため未確認。
- JSONP の callback の悪用可否：反映は確認したが、悪用の可否は未確認。
- `-l 2` の試行数と検出の変化：未実測。
- `-or` によるファイルサイズの削減量：未実測。
- DAST（`-dast`）の検出の効果：未実測（§7、§9.1）。
- FingerprintHub `qm-system` の誤検出：テンプレートの条件と本文の一致から判断。CMS の別の特徴が無いことは手動で確認していない。
- Nuclei の個別のファイルのライセンス表記：未確認（リポジトリ直下の `LICENSE.md` のみ）。
- README §9 の「2.9 秒」の実行：この出力に無いため未確認。
- 分類の規則（`classifyParts`、ヘッダ規則）は A5 の作業中の版に依存。A5 が変えたら、テストの期待値を見直す。
- `findings.json`（17:58）は旧版の正規化で作られている。現行の正規化で再生成していない。

## 14. 人間による最終確認が必要な箇所

- A1 と A5 を同時に取り込む（§9.6）。片方だけでは読み込みが失敗する。
- 検証環境への追加の通信（Nuclei の `-dast`、Wapiti の seed の追加、`-l 2`）は、ロックを取ったうえで、メインが決める。
- `qm-system` の誤検出を、除外するか、手動の確認を運用に入れるか。
- HSTS の指摘を、平文 HTTP の検証環境の報告書でどう扱うか（A6 の文面）。
- anomalies の件数を報告書の「限界」に出すか。
