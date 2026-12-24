# Benchmark results — Phase 2 精度実測（W14）

測定日: 2026-12-24（JST）。担当: ALL FIX W14（fix-bench）。
対象タスク: [remaining-tasks.csv](remaining-tasks.csv) の T-011（CVE照合の版範囲依存・EPSS/CVSS不使用）と T-033（外部ツールの実バイナリ未実行）、および [security-critical-review.md](security-critical-review.md) の診断精度節・T-009/T-010（非2xx・gzip・タイムアウト）の再実測。

本書の数値はすべて Node v22.24.0（`~/.nvm/versions/node/v22.24.0/bin` を PATH 先頭に固定）で実測した。製品コードは一切編集していない（読み取り専用）。自作スクリプトは `/tmp/w14-bench/` 配下のみ（`juice-offline.mjs`、`boundary-probe.mjs`。リポジトリには本書だけを新規作成した）。

## 結論の要約

- 合成ベンチ3本は前回監査の記録値と一致した。loopback版とassets版は完全一致（P/R/F1=1.000）、本番静的版はヘッダー項目6件の欠落で recall 0.667（loopback版がカバーする、欠陥ではない）。
- Juice Shop実出力の抜粋fixturesは、既存normalize経由でカテゴリ一致 13/13（P/R/F1=1.000）だった。ただし juice-ground-truth のプライマリ5件に対しては、位置・証跡まで見ると一致は1件（CSP）のみで、残りはカテゴリ偶然一致か不在だった（§3）。
- 境界条件は設計どおり（問題どおり）に振る舞った。401では項目別判定が消えて `head-response=unverified` 1行になる。gzip 200ではヘッダー判定は出るが本文HTMLが `null` になり本文由来チェックは実行不能になる。6500ms遅延では約5秒で `PassiveAuditError: request-timeout` をthrowし、部分結果は返らない（T-009/T-010を実測で確認。§4）。
- T-011のCVE照合精度（版×期待結果）とT-033の実バイナリ互換は今回も測定できていない（§6）。本書の1.000系の数値は合成データ・抜粋fixturesに対するもので、実サイト精度ではない。

## 1. 合成ベンチ（poc/tools/bench-synth）

実行コマンド（リポジトリルートから、Node 22 PATH固定、`npm ci` 不要）:

```sh
export PATH="$HOME/.nvm/versions/node/v22.24.0/bin:$PATH"
/usr/bin/time -l node poc/tools/bench-synth/run-loopback.mjs
/usr/bin/time -l node poc/tools/bench-synth/run-assets.mjs
/usr/bin/time -l node poc/tools/bench-synth/run-production.mjs
```

### 1.1 総合表（エンジン別）

| ベンチ | エンジン/経路 | n | TP | FP | FN | TN | Precision | Recall | F1 (micro) | exit |
|---|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| run-loopback | 本番パッシブ診断（実ヘッダー経由、detailed） | 42 | 18 | 0 | 0 | 24 | 1.000 | 1.000 | 1.000 | 0 |
| run-assets | アセット静的解析（web-js-analysis） | 70 | 25 | 0 | 0 | 45 | 1.000 | 1.000 | 1.000 | 0 |
| run-production | 本番モジュール静的ファイル版（ヘッダー無しダンプ） | 42 | 12 | 1 | 6 | 23 | 0.923 | 0.667 | 0.774 | 0 |

補足（ランナー出力どおり）:

- run-loopback: macro P/R/F1=1.000（カテゴリ18件)、SUBSET(mappable-only, n=38) も TP=18 FP=0 FN=0。未採点の本番予測が15件（`vulnerable/about.html`・`charset.html`・`bom.html` へのヘッダー4項目。serve.mjsのサイト単位ヘッダー適用による範囲アーティファクトで、本番の見逃しではないとランナー自体がラベルしている）。`TITLE_MISSING`/`DEPRECATED_TAG` は本番チェックが無く NOT_APPLICABLE（両サイトとも absent 期待のため TN として PASS）。
- run-assets: vuln-assets 側 TP=22 FP=0 FN=0 TN=18、healthy-assets 側 TP=3（LIBRARY_IDENTIFIED の対照） FP=0 FN=0 TN=27、総合 TP=25 FP=0 FN=0 TN=45。
- run-production: SUBSET(mappable-only, entries=26, positives=12, negatives=14) では TP=12 FP=1 FN=0（P=0.923, R=1.000, F1=0.960)。全体のFN=6は `vulnerable/index.html` の CSP_MISSING / XCTO_MISSING / FRAME_PROTECTION_MISSING / REFERRER_MISSING / SRI_MISSING / FORM_HTTP_ACTION で、この静的版にHTTPヘッダー/リソース検査が無く NOT_APPLICABLE になるためのもの（loopback版で全てTP）。FP=1は CHARSET_MISSING（`vulnerable/about.html`、期待 absent）で、静的版が Content-Typeヘッダーを渡さずmeta無しを missing と判定するため。実ヘッダー版（loopback）ではTNになる。

前回記録（security-critical-review.md 診断精度節）とのdiff: 無し。3本とも TP/FP/FN/P/R が一致した。

### 1.2 run-loopback カテゴリ別（全18カテゴリ同一値）

| カテゴリID | TP | FP | FN | P | R | F1 |
|---|---:|---:|---:|---:|---:|---:|
| CHARSET_MISSING | 1 | 0 | 0 | 1.000 | 1.000 | 1.000 |
| CSP_MISSING | 1 | 0 | 0 | 1.000 | 1.000 | 1.000 |
| FORM_HTTP_ACTION | 1 | 0 | 0 | 1.000 | 1.000 | 1.000 |
| FRAME_PROTECTION_MISSING | 1 | 0 | 0 | 1.000 | 1.000 | 1.000 |
| IMG_ALT_MISSING | 1 | 0 | 0 | 1.000 | 1.000 | 1.000 |
| IMG_SIZE_MISSING | 1 | 0 | 0 | 1.000 | 1.000 | 1.000 |
| INLINE_EVENT_HANDLER | 1 | 0 | 0 | 1.000 | 1.000 | 1.000 |
| INLINE_SCRIPT | 1 | 0 | 0 | 1.000 | 1.000 | 1.000 |
| LANG_MISSING | 1 | 0 | 0 | 1.000 | 1.000 | 1.000 |
| META_DESCRIPTION_MISSING | 1 | 0 | 0 | 1.000 | 1.000 | 1.000 |
| MIXED_CONTENT | 1 | 0 | 0 | 1.000 | 1.000 | 1.000 |
| PASSWORD_AUTOCOMPLETE_MISSING | 1 | 0 | 0 | 1.000 | 1.000 | 1.000 |
| REFERRER_MISSING | 1 | 0 | 0 | 1.000 | 1.000 | 1.000 |
| SRI_MISSING | 1 | 0 | 0 | 1.000 | 1.000 | 1.000 |
| TARGET_BLANK_NOOPENER | 1 | 0 | 0 | 1.000 | 1.000 | 1.000 |
| VIEWPORT_MISSING | 1 | 0 | 0 | 1.000 | 1.000 | 1.000 |
| VULN_LIB_VERSION | 1 | 0 | 0 | 1.000 | 1.000 | 1.000 |
| XCTO_MISSING | 1 | 0 | 0 | 1.000 | 1.000 | 1.000 |

注: VULN_LIB_VERSION はベンチ固定の版境界（jQuery <3.0.0 等）による候補判定であり、CVE/KEV照合（T-011の対象）ではない。SRIは frozen adapter（`metrics.missing>0`）で絞っており、healthy側の production `review`（unmatchable=2由来）は adapter-note として抑制されTN扱いになる（ランナー出力に明記あり）。

### 1.3 run-production カテゴリ別（静的版）

| カテゴリID | TP | FP | FN | P | R | F1 |
|---|---:|---:|---:|---:|---:|---:|
| CHARSET_MISSING | 1 | 1 | 0 | 0.500 | 1.000 | 0.667 |
| CSP_MISSING | 0 | 0 | 1 | — | 0.000 | — |
| FORM_HTTP_ACTION | 0 | 0 | 1 | — | 0.000 | — |
| FRAME_PROTECTION_MISSING | 0 | 0 | 1 | — | 0.000 | — |
| IMG_ALT_MISSING | 1 | 0 | 0 | 1.000 | 1.000 | 1.000 |
| IMG_SIZE_MISSING | 1 | 0 | 0 | 1.000 | 1.000 | 1.000 |
| INLINE_EVENT_HANDLER | 1 | 0 | 0 | 1.000 | 1.000 | 1.000 |
| INLINE_SCRIPT | 1 | 0 | 0 | 1.000 | 1.000 | 1.000 |
| LANG_MISSING | 1 | 0 | 0 | 1.000 | 1.000 | 1.000 |
| META_DESCRIPTION_MISSING | 1 | 0 | 0 | 1.000 | 1.000 | 1.000 |
| MIXED_CONTENT | 1 | 0 | 0 | 1.000 | 1.000 | 1.000 |
| PASSWORD_AUTOCOMPLETE_MISSING | 1 | 0 | 0 | 1.000 | 1.000 | 1.000 |
| REFERRER_MISSING | 1 | 0 | 0 | 1.000 | 1.000 | 1.000 |
| SRI_MISSING | 0 | 0 | 1 | — | 0.000 | — |
| TARGET_BLANK_NOOPENER | 1 | 0 | 0 | 1.000 | 1.000 | 1.000 |
| VIEWPORT_MISSING | 1 | 0 | 0 | 1.000 | 1.000 | 1.000 |
| VULN_LIB_VERSION | 1 | 0 | 0 | 1.000 | 1.000 | 1.000 |
| XCTO_MISSING | 0 | 0 | 1 | — | 0.000 | — |

ランナー出力の macro は P=0.958 / R=0.667 / F1=0.972（カテゴリ18件）。FNの6カテゴリは本番チェック不在（NOT_APPLICABLE）であり、判定ロジックの誤りではなく静的ダンプ版の入力不足である。

### 1.4 run-assets カテゴリ別（ground-truth-assets.json 全70エントリ、全件PASSのため TP=present数・TN=absent数）

| カテゴリID | TP | FP | FN | TN | P | R | F1 |
|---|---:|---:|---:|---:|---:|---:|---:|
| CSS_EXTERNAL_REFERENCE | 1 | 0 | 0 | 3 | 1.000 | 1.000 | 1.000 |
| DANGEROUS_API_DOCUMENT_WRITE | 2 | 0 | 0 | 3 | 1.000 | 1.000 | 1.000 |
| DANGEROUS_API_EVAL | 1 | 0 | 0 | 5 | 1.000 | 1.000 | 1.000 |
| DANGEROUS_API_INNER_HTML | 1 | 0 | 0 | 1 | 1.000 | 1.000 | 1.000 |
| DANGEROUS_API_JAVASCRIPT_URL | 1 | 0 | 0 | 1 | 1.000 | 1.000 | 1.000 |
| DANGEROUS_API_NEW_FUNCTION | 1 | 0 | 0 | 2 | 1.000 | 1.000 | 1.000 |
| DANGEROUS_API_OUTER_HTML | 1 | 0 | 0 | 0 | 1.000 | 1.000 | 1.000 |
| DANGEROUS_API_STRING_TIMER | 1 | 0 | 0 | 1 | 1.000 | 1.000 | 1.000 |
| EXTERNAL_REFERENCE | 4 | 0 | 0 | 8 | 1.000 | 1.000 | 1.000 |
| LIBRARY_IDENTIFIED | 6 | 0 | 0 | 4 | 1.000 | 1.000 | 1.000 |
| SECRET_CANDIDATE | 1 | 0 | 0 | 4 | 1.000 | 1.000 | 1.000 |
| SOURCEMAP_REFERENCE | 2 | 0 | 0 | 7 | 1.000 | 1.000 | 1.000 |
| VULN_LIB_VERSION | 3 | 0 | 0 | 6 | 1.000 | 1.000 | 1.000 |

注: SECRET_CANDIDATE は候補の有無のみを数え、値は出力していない。VULN_LIB_VERSION はここでもベンチ固定境界による候補判定でありCVE照合ではない。

### 1.5 実行時間・メモリ（/usr/bin/time -l、最大常駐セットサイズ）

| 実行 | real | user | sys | max RSS |
|---|---:|---:|---:|---:|
| run-loopback.mjs | 0.36s | 0.18s | 0.03s | 69,779,456 B（66.5 MiB） |
| run-assets.mjs | 0.17s | 0.12s | 0.02s | 59,834,368 B（57.1 MiB） |
| run-production.mjs | 0.48s | 0.08s | 0.02s | 53,592,064 B（51.1 MiB） |
| juice-offline.mjs（§3、/tmp） | 0.12s | 0.06s | 0.01s | 53,051,392 B（50.6 MiB） |
| boundary-probe.mjs（§4、/tmp） | 5.19s | 0.12s | 0.03s | 64,552,960 B（61.6 MiB） |

boundary-probe の real 5.19s の大半は遅延ケースの5秒タイムアウト待ちである。

## 2. 前回監査の記録値との比較

[security-critical-review.md](security-critical-review.md) の診断精度節が記録した run-loopback TP=18 FP=0 FN=0、run-assets TP=25 FP=0 FN=0、run-production TP=12 FP=1 FN=6 と、今回の実測は全て一致した。合成ベンチの数値的回帰は無い（構造的な限界は§5のとおり不変）。

## 3. Juice Shop 実出力fixturesのオフライン変換（エンジン別）

対象: `poc/test/fixtures/a1-nuclei-juiceshop.jsonl`（生11行）と `poc/test/fixtures/a1-wapiti-juiceshop.json`（生の脆弱性2件）。いずれも最新の詳細診断（Juice Shop）実出力から変換に使う項目だけを残した抜粋であり、全出力ではない（poc/test/normalize-nuclei-wapiti.test.mts 冒頭の注記）。実バイナリは実行していない（記録済み出力の再変換のみ。T-033未検証のままである理由は§6）。

スクリプト: `/tmp/w14-bench/juice-offline.mjs`（既存 `poc/src/normalize.mjs` の `normalizeNuclei` / `normalizeWapiti` / `dedupe` をそのまま使用、ネットワーク無し）。期待カテゴリは生行（template-id と matcher-name、Wapitiの分類名とinfo）からの独立な読みで固定し、変換後に突合した。

### 3.1 カテゴリ一致（fixtures内部の期待に対する変換精度）

| エンジン | 生件数 | 変換件数 | TP（カテゴリ一致） | FP | FN | P | R | F1 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| nuclei 3.11.1（meta） | 11 | 11 | 11 | 0 | 0 | 1.000 | 1.000 | 1.000 |
| wapiti 3.2.3（meta） | 2 | 2 | 2 | 0 | 0 | 1.000 | 1.000 | 1.000 |
| 合計（dedupe前） | 13 | 13 | 13 | 0 | 0 | 1.000 | 1.000 | 1.000 |

内訳（nuclei）: `fingerprinthub-web-fingerprints|qm-system`→info-leak、`tech-detect|google-font-api`→info-leak、`addeventlistener-detect`→info-leak（タグ `xss` でXSS化しないこと）、`owasp-juice-shop-detect`→info-leak、ヘッダ不足7行→header:hsts / header:csp / header:xpcdp / header:referrer / header:coep / header:coop / header:corp が各1件。
内訳（wapiti）: `Content Security Policy Configuration`（level 1）→header:csp・low、`SQL Injection`（level 4、`/rest/products/search` の q）→sqli・critical。
深刻度・確度の分布: nuclei は全11件が info・推定（CONFIDENCE.estimated）、wapiti は low 1件・critical 1件で全件 推定。未知深刻度のinfo潰れ（T-006）に該当する入力はこの抜粋には含まれていない（全行 info か数値level持ちのため）。dedupe は 13件→12件となり、header:csp は nuclei+wapiti に統合され severity=low、sources=[nuclei, wapiti] になった（既存テストの想定どおり）。

### 3.2 juice-ground-truth プライマリ5件との対応（位置・証跡まで含む厳密判定）

`poc/tools/bench-synth/juice-ground-truth.json` は全122件（チャレンジ118件＋陰性対照4件）で、自身の freezeStatus によれば juice-v1 として凍結済み（2026-12-13、プライマリ5件はライブ確認済みと記録）。採点対象（excludeFromPrimary=false）は次の5件のみで、これら2つの抜粋fixturesがカバーするのはその一部である。

| 項目 | 期待カテゴリ | 期待path | fixturesに一致する証跡 | 判定 |
|---|---|---|---|---|
| JS-CSP-001 usernameXssChallenge | header:csp | `/` | nuclei matcher `content-security-policy`（`http://127.0.0.1:3000/`）＋wapiti CSP（`/`、low） | 一致（カテゴリ・位置）。ただし深刻度は期待 medium に対し info/low、確度は期待 confirmed 最低に対し 推定 |
| JS-CORS-001 emailLeakChallenge | header:cors | `/` | 無し（CORSは存在するがワイルドカードであり、ヘッダ不足の行には含まれない） | FN |
| JS-DIRLIST-001 directoryListingChallenge | info-leak | `/ftp/legal.md` | 無し（info-leakの4件は技術検出であり `/ftp/` 配下の証跡ではない） | FN（カテゴリだけなら偶然一致するので、位置まで見るとFN） |
| JS-VULNCOMP-004 csafChallenge | outdated-component | `/.well-known/security.txt` | 無し（版付きコンポーネントの検出は抜粋に無い） | FN |
| JS-CREDS-001 exposedCredentialsChallenge | info-leak | `/`（バンドル内） | 無し（技術フィンガープリントであり資格情報の証跡ではない） | FN（カテゴリだけなら偶然一致。深刻度期待 high） |

集計: カテゴリ名だけの存在一致では 3/5 だが、位置と証跡まで含む一致は **1/5（TP=1, FN=4）** である。残りの陰性対照4件（nosniff/frame/poweredby/perm-pol）は fixtures の範囲外で採点不能、プライマリ外113件（受動検知不可）もこの抜粋では採点しない。wapitiのSQLiとnucleiのヘッダ不足6件（hsts/coep/coop/corp/xpcdp/referrer）は Juice Shop 上の実観測だがプライマリ5件に対応項目が無いため、5件採点でのFPには数えない（fixtureの範囲外の観測を誤検知扱いしないため）。逆に言えば、この抜粋だけでは「Juice Shopに対する検出精度」はいずれの定義でも算出できない。算出にはライブ対象への全工程実行と juice-adapter 経由の採点が必要であり、本測定の範囲外である。

## 4. 境界環境（401・gzip・遅延）での受動チェックの挙動

自作サーバ: `/tmp/w14-bench/boundary-probe.mjs`。bench-synth の `serve.mjs` と同じ発想で、`vulnerable/index.html`（1695 bytes）を 127.0.0.1 のみで配信し、応答だけを変えた4ケースを、本番 `runPassiveAudit`（poc/src/web-passive.mjs、includeHtml=true、detailedHeaders=true）へ注入シーム経由で通した（resolver二重化＋httpsRequest翻訳。run-loopback.mjs と同じ公開シームだが、翻訳はバイナリ安全＋AbortSignal追従に作り直した。理由: run-loopback の翻訳は utf8 文字列化でgzipバイト列を壊し、シグナルも無視するため境界測定には使えない）。外部ネットワーク接続は無い。観測したのは受動診断層（runPassiveAudit）の戻り値とコールバックであり、web-audit 全体合成（部分報告書の生成可否）はこの層の外側のため未検証（§6）。

| ケース | throw | 返された httpStatus | 判定項目が出たか | HTML本文 | 所要（プローブ内） |
|---|---|---|---|---|---|
| 対照 200 identity | なし | 200 | 出た（9項目） | 取得できた（1375 chars） | 23ms |
| 401（nosniffのみ付与、他ヘッダー欠落） | なし | 401 | 出なかった（`head-response=unverified` を含む5項目のみ） | `null`（エラー本文1695 bytesは onErrorResponse 経由で受け取れたが、signalHeaders へは渡らない） | 5ms |
| 200 gzip（同本文をgzip、970 bytes） | なし | 200 | ヘッダー項目は出た（対照と同じ9項目） | `null`（content-encoding が identity でないため捕捉しない） | 6ms |
| 遅延 6500ms（200で応答） | あり（`PassiveAuditError` code=`request-timeout`、約5秒で遮断） | — | 出なかった（部分結果なし、コールバック全て未発火） | —（未取得） | 5001ms |

詳細:

- 対照200: `hsts=missing, csp=missing, nosniff=missing, referrer=missing, frame=review, cookie-flags=not-applicable, https-redirect=unverified, tls-certificate=unverified, tls-negotiated=unverified` の9項目。
- 401: `head-response=unverified, cookie-flags=unverified, https-redirect=unverified, tls-certificate=unverified, tls-negotiated=unverified` の5項目。受信した `x-content-type-options: nosniff` は項目別に評価されず（present として報われない）、欠落したCSP/HSTS等も missing にならない（T-009 の「非2xxではヘッダー5項目が生成されず head-response未確認1行のみ」を実測で再現）。全体失敗にはならず、診断自体は「未確認」として返る。
- gzip 200: ヘッダー9項目は対照と同一に出る一方、本文が `null` のため、本文由来の項目（mixed-content、inline-*、img-*、meta-*、document-charset、js-inventory、sri、form等）をこの層では一切生成できない（T-009 の「gzipサイトは全体未確認」を、ヘッダー側だけ部分的に出る形で実測）。なお本番の応答は `accept-encoding: identity` を要求するため、通常の実サイト診断ではgzipで返ること自体が起きにくい。CDN等がその指定を無視してgzipで返す場合に起きうるため、コード上の経路として存在する。
- 遅延: 6500msかかる応答は本番の5秒要求タイムアウトで遮断され、`runPassiveAudit` が例外を再throwして部分結果を返さない（T-010 の「ルート取得タイムアウトで診断全体が失敗」を受動診断層で実測）。呼び出し側（web-audit）で部分報告書が残るかは未検証。

## 5. 合成データの限界（実サイト精度でない理由）

以下は本書の数値にもそのまま適用される。1.000系の結果を実サイトでの検出精度として引用してはならない。

- **植え込みが明確なパターンである。** 合成サイトの欠陥は意図的に分離可能（meta欠落、旧版ライブラリ参照、明示的な `eval` 等）なため、適合率1.0は正常値であり、実サイトの曖昧さ（バンドル内コピー、後方互換パッチ、動的生成DOM、難読化）を何も測っていない。bench-synth README 自体が「合成データは意図的に分離可能であり実サイトでの性能推定ではない」と明記している。
- **ヘッダーは meta の代替である（静的版）。** run-production と run.mjs 系ではHTTPヘッダーを模擬できない項目があり、その欠落がそのままFNに数えられる。逆に loopback版は実ヘッダーを通すが、それでも対象は合成2サイト（ページ数も数ページ）に限られる。
- **正解データの範囲が狭い。** HTMLベンチ42エントリ、アセットベンチ70エントリは固定の倚せである。エントリに無い項目の検出は採点対象外（未採点として表示されるのみ）であり、未知カテゴリでのFPは数えられない。
- **ライブラリ版判定はベンチ固定境界である。** VULN_LIB_VERSION は jQuery <3.0.0等の固定リストによる候補判定であり、CVE/KEV/GHSAデータベースとの照合（T-011）ではない。バックポート修正版を脆弱版と誤判定する問題（T-011）はこのベンチでは原理的に検出できない。
- **Juice Shop fixtures は抜粋である。** 11行＋2件は変換の固定に足るが、検出精度の母集団としては小さく、選択バイアス（変換しやすい行だけが残っている可能性）を排除できない。深刻度も全行 info か単一のlevel値であり、未知深刻度（T-006）やCVSS統合（T-011）の経路はこの抜粋では踏まれない。
- **単回実行である。** 各ベンチ1回、アセット・変換も1回ずつの実測で、VMスキャンの時間予算やDNS/HTTPタイムアウトに依存する揺れ（T-008等）はこの測定では観測していない。境界プローブも各条件1回である。
- **受動診断の範囲に限られる。** 能動診断（XSS/SQLi等の実証）は製品範囲外（Lab限定）であり、本書の数値はその未実装を評価していない。Juice Shop の113件の「受動検知不可」チャレンジも同様に採点対象外である。

## 6. 測定できなかった項目と理由

| 項目 | 理由 | 次に必要なもの |
|---|---|---|
| 実サイトでの精度（検知率・誤検知率） | 外部ネットワーク接続禁止の指示と、同意・所有権の手続きが前提のため対象実サイトを診断できない。合成で代用できるのは回帰検知まで | 同意済み検証サイト（自己所有のステージング等）での診断と正解ラベル付け、が前提 |
| T-011: CVE照合の精度（版範囲のみ、EPSS/CVSS不使用・候補と確認済みの混在） | 「版×期待結果」のラベル付きコーパスが存在せず（T-011完了条件自体が新規作成を求めている）、抜粋fixturesにCVE行が無い（nuclei Juice行は `cve-id: null`）。ベンチの VULN_LIB_VERSION は固定境界であり照合基盤を通らない | 版・期待結果（脆弱/修正済み/バックポート）のラベル付きコーパスの作成と、実照合経路への投入 |
| T-033: 実バイナリ互換（nuclei/wapiti/testssl/retire/zap等の版・引数・終了コード・出力形式） | 本測定は記録済み出力のオフライン再変換に限定し、実バイナリもJuice Shopライブ対象も起動していない（外部接続禁止・範囲外） | 版ピンした実バイナリでのスモークゲート（T-033の修正方針どおり、nightly等での全量検証） |
| Juice Shop プライマリ5件の正式採点 | fixtures が抜粋であり、ライブ対象への全工程実行（受動診断＋ juice-adapter 採点）を実施していない | ライブJuice Shopに対する受動診断の実行と `juice-adapter.mjs` 経由の採点（過去のライブ記録 scores.json の再現確認を含む） |
| 401/gzip/遅延での最終報告書（web-audit合成後の部分結果・表示） | 本プローブは `runPassiveAudit` 層までで、web-audit / projectForMode の合成（未確認項目の列挙、部分報告書の存続）はその外側。特に遅延時の「呼び出し側で部分報告書が残るか」（T-010で未検証とされた点）は未確定のまま | 低速・非2xx・gzipフィクスチャでの web-audit 層のテスト（T-009/T-010の完了条件そのもの） |
| フィード鮮度・失効境界（T-007） | 実行日固定のデータを現在時刻で読むだけでは境界前後の振る舞いを比較できない（時刻注入が必要） | nowを境界前後に置く鮮度境界テスト |
| CLI/Web判定の一致（T-012） | 本測定はWeb受動経路のみで、CLI evaluate 経路は実行していない | 同一フィクスチャでのCLI/Web突合テスト |
| 繰り返し実行での安定性 | 各1回のみの実測 | 複数回実行とVM予算・タイムアウト依存の揺れの記録 |

## 7. 再現手順

```sh
# Node 22 を PATH 先頭に固定（v26等の他版では完了とみなさない。AGENTS.md と同じ扱い）
export PATH="$HOME/.nvm/versions/node/v22.24.0/bin:$PATH"
node --version   # v22.24.0

# 合成ベンチ（リポジトリルートから。npm ci 不要、ネットワーク無し）
/usr/bin/time -l node poc/tools/bench-synth/run-loopback.mjs
/usr/bin/time -l node poc/tools/bench-synth/run-assets.mjs
/usr/bin/time -l node poc/tools/bench-synth/run-production.mjs

# Juice Shop fixtures のオフライン変換（/tmp の自作スクリプト。リポジトリは読み取りのみ）
/usr/bin/time -l node /tmp/w14-bench/juice-offline.mjs

# 境界プローブ（/tmp の自作サーバ。127.0.0.1 のみ、約5秒のタイムアウト待ちを含む）
/usr/bin/time -l node /tmp/w14-bench/boundary-probe.mjs
```

スクリプトの所在: `/tmp/w14-bench/juice-offline.mjs`、`/tmp/w14-bench/boundary-probe.mjs`（出力は同ディレクトリの `*.out` / `*.time` に保存）。ポートは全て ephemeral で、外部ネットワークへの接続は無い。製品コード・fixtures・正解データは変更していない。

## 8. ALL FIX 後の再実測（2026-12-24、修正後コード）

同じ手順で修正後に再実行した結果を追補する。本書§1〜§6は修正前ベースラインであり、数値は混同しない。

### 8.1 合成ベンチ（修正後）

| ベンチ | TP | FP | FN | Precision | Recall | F1 (micro) | 前回比 |
|---|---:|---:|---:|---:|---:|---:|---|
| run-loopback | 18 | 0 | 0 | 1.000 | 1.000 | 1.000 | 同一 |
| run-assets | 25 | 0 | 0 | 1.000 | 1.000 | 1.000 | 同一（max RSS 約60MB） |
| run-production | 12 | 1 | 6 | 0.923 | 0.667 | 0.774 | 同一（静的版のヘッダー無しによる既知の差分） |

合成ベンチは回帰検知であり、実サイト精度を保証しない（§6の結論は修正後も不変）。

### 8.2 境界プローブ（修正後）— T-008/T-009/T-010 の実測改善

| ケース | 修正前 | 修正後（実測） |
|---|---|---|
| 401（ヘッダー1件あり） | 項目別判定が消え `head-response=unverified` 1行 | 9チェックが返り `nosniff=observed` を判定（他ヘッダーは missing）。本文HTMLは取得しないため `html=null` |
| gzip 200 | ヘッダー判定は出るが本文HTMLが `null`（本文由来チェック実行不能） | gzip/deflateを展開し `html` 1375文字を取得。本文由来チェックが実行可能 |
| 6500ms遅延 | 約5秒で `PassiveAuditError: request-timeout` をthrow、部分結果なし | throwせず、約5004msで部分結果（5項目すべて `unverified`）を返す。失敗と未診断を区別できる |

### 8.3 実バイナリによるライブ測定（修正後、新規）

- **nuclei 3.11.1（実バイナリ）× Juice Shop（127.0.0.1:3000 の検証用実体）**: `runDetailLab` 経由で版ピン照合（`ensureTool`）を通して実行し、所要時間 202,824ms。検出は記録済みfixtures（11件）とカテゴリ一致した（ヘッダ不足7件＋情報漏洩4件）。
  - プライマリ5件の厳密採点（位置・証跡まで一致）: **TP=1（JS-CSP-001）、FN=4、Recall=0.200**。カテゴリ存在のみでは 3/5。残り4件（CORSワイルドカード、`/ftp/` ディレクトリ一覧、security.txt の旧コンポーネント、バンドル内資格情報）は nuclei テンプレートの検知範囲外だった。受動診断そのものが原理的に検知できない項目ではない（2026-12-13 の受動ライブ採点では candidate 込みで5件検出の記録がある）。この Recall は「Juice Shop の全脆弱性に対する検知率」ではなく、プライマリ5件という狭い定義に対する値であることを明記する。
- **trivy 0.77.0（実バイナリ）× `poc/`**: `trivy fs --severity HIGH,CRITICAL`（脆弱性DB取得込み、40.3秒）で `package-lock.json` の HIGH/CRITICAL は **0件**。テストfixturesと生成物ディレクトリ配下のみ検出あり（製品依存対象外）。
- **実バイナリスモークゲート**: `SECURI_REAL_BINARY_SMOKE=1` で nuclei/trivy/testssl の3件が実バイナリで pass（通常時は理由付きskip）。

### 8.4 クリーン環境・コンテナ（修正後、新規）

- クリーンコピー（`.mjs` を全削除）からの `npm ci` → `build:ts` → `check:drift`（297ペア0差分）→ 代表テスト48件pass を確認。
- `Dockerfile.engine` を正規手順（`stage-engine`＋`ENGINE_MANIFEST_SHA256`）でビルドし、コンテナを起動して `/healthz` 200（Basic認証付き200も確認）、unbound起動と "Portfolio origin listening" を実測。コンテナ内からの外部診断は未実施（残存検証項目）。
- 再監査後の是正コードで再ステージ・再ビルドし、`/healthz` 200を再確認。`Dockerfile.basic` はvalibot sha256検証RUNを追加し、正常時はビルド成功、篡改時は `FAILED` でビルド失敗することを実測した。


