# S7 報告（r2）：安全性・ライセンス・性能・費用・テスト

- 作成：2026-12-12、担当 S7。
- 作業ディレクトリ：securi/poc。
- 編集したのは所有ファイルと、S7 の新規ファイル（接頭辞 S7・指定の cost-model-r2.md）だけ。
- 共有ファイル・他担当のファイル・deploy/cloud-run の設定ファイルは編集していない。

## 完了条件の確認

| 条件 | 結果 |
|---|---|
| SSRF・プライベート IP・許可範囲・Basic 認証のテストが、npm test の担当分で成功する | ✅ S7 担当分 89 件：合格 88、失敗 0、todo 1。todo は Dockerfile.basic の同梱漏れの検出で、セキュリティのテストではない（§5 の依頼 1） |
| 費用試算を明記する | ✅ research/cost-model-r2.md。要点は §2.3 |
| ライセンス確認の状態（確認済み／未確認）を明記する | ✅ research/A4-licenses.md §11。要点は §2.4 |
| 報告を指定のパスに書く | ✅ 本書 |

## 1. 変更ファイル一覧

| 区分 | ファイル | 内容 |
|---|---|---|
| 新規 | test/S7-active-scope.test.mjs | 能動的診断の範囲、Nikto の除外、Web 診断の経路と Cloud Run のイメージの分離（10 件、うち todo 1） |
| 新規 | test/S7-web-security.test.mjs | Basic 認証、noindex、利用者間の分離、SSRF・メタデータ・DNS rebinding、外部資産、制限、秘密情報、許可範囲（17 件） |
| 新規 | research/cost-model-r2.md | §7 の費用試算、支出上限の評価、実測の手順、§4 の詳細診断ツールの Cloud Run 上での実行可能性 |
| 変更 | src/policy.mjs | `LAB_ORIGIN` を追加。`assertModeAllowed('detail')` で scheme・ホスト・ポートの完全一致（http://127.0.0.1:3000）を要求 |
| 変更 | src/modes.mjs | ツールの範囲の設定を定数にした：`DEFAULT_LAB_TOOLS`・`NUCLEI_TAGS`・`NUCLEI_EXCLUDED_TAGS`・`WAPITI_MODULES`・`NIKTO_TUNING`。引数の生成を `labToolArgs` に、ZAP の対象パターンを `zapIncludePattern` に分けた。`runDetailLab` は `assertLabTarget` で対象を確かめる |
| 変更 | test/policy.test.mjs | detail の対象の固定のテストを 1 件追加。既存の 1 件の名前を、分類（lab）と可否を区別する表現に変更 |
| 変更 | research/A4-licenses.md | 冒頭に r2 の注記を 1 行追加。§11 を追記（§0〜§10 は変更なし） |
| 変更 | deploy/cloud-run/README.md | 「費用の再試算と詳細診断の扱い（r2）」の節を追加（文書のみ） |
| 点検のみ・変更なし | src/exec.mjs、src/target-lock.mjs、src/web-audit-routes.mjs、src/probe.mjs、test/exec・target-lock・probe・loopback-shim、deploy/README.md | 欠陥は見つからなかった。残件は §4 |

modes.mjs の変更前後で、4 ツールの引数の配列は完全に一致することを確かめた（scratchpad/s7/args-compare.mjs）。

挙動が変わったのは次の 2 点だけ。
1. ZAP の対象パターン：`http://127\.0\.0\.1:3000.*` から `http://127\.0\.0\.1:3000(?:/.*)?` に変えた。
2. detail の対象：ライブラリ層でも 127.0.0.1:3000 以外を拒否するようにした。

## 2. 実装内容（完成指示の項目との対応）

### 2.1 §8 セキュリティ対策の点検

| 項目 | 状態 | 根拠（コード） | テスト |
|---|---|---|---|
| Basic 認証を全ページ・API・PDF に適用 | ✅ | bin/portfolio.mjs はルーティングより前に認証する。Web 診断は Basic 認証の構成でだけ有効 | S7-web 1〜3：12 経路 × GET・HEAD と、POST・PUT・DELETE・OPTIONS を、7 種の無効な資格情報で試して全件 401 |
| SSRF・DNS rebinding 対策の維持 | ✅（Web 経路） | web-passive.mjs：DNS を 1 回引き、全アドレスが公開 IPv4 なら先頭に固定する。Host と SNI は登録ホスト、agent なし | S7-web 8：2 回目以降の DNS が 169.254.169.254 を返しても DNS は 1 回、HTTPS・HTTP とも 8.8.8.8 に接続 |
| リダイレクト先・外部リソースの接続先 | ✅ | 転送は追わない。HTML は静的に解析するだけ | S7-web 9：外部の script・img・iframe・meta refresh・form と、301 の転送先があっても、接続は HTTPS 1・HTTP 1。fetch 0、DNS 1 |
| プライベート IP・クラウドのメタデータへの接続禁止 | ✅ | NONPUBLIC は、IANA の特殊用途 IPv4 のうち、グローバルに到達しない区画をすべて含む（169.254/16、100.64/10 を含む）。IPv6 は使わない（resolve4・family 4） | S7-web 5〜7：メタデータ（GCP・AWS・ECS・Alibaba）、RFC1918、IPv4 の 10・8・16 進と短縮、IPv6、非標準ポート、認証情報、http(s) 以外 |
| 診断対象の許可範囲の強制 | ✅ | 許可リストは完全一致（最大 20 件）。公開チェックは受動的な確認だけ。DNS TXT の確認コードは HMAC(ホスト, 利用者)。detail は 127.0.0.1:3000 だけ（r2 でライブラリ層にも追加） | S7-web 14〜17、S7-active 6・7、policy |
| 同時診断数・通信量・処理時間の制限 | ✅（残件 1） | 同時 1 件、受付間隔 10 秒、保存 20 件・30 分、フォーム 2 KiB、HTML 512 KiB、ヘッダー 16 KiB、DNS 2.5 秒・HTTPS 5 秒・HTTP 3 秒 | S7-web 10・11（429 と Retry-After、待機中の他人の診断は失敗扱い）、8（AbortSignal と maxHeaderSize） |
| 結果の利用者間の漏洩防止 | ✅ | 持ち主の確認。他人の ID は、存在しない ID と同じ 404 | S7-web 4（ページ・status・html・pdf の GET・HEAD と run） |
| 認証情報・秘密情報をログに出さない | ✅ | 要求の処理でログを出さない。起動失敗は固定の文言。子プロセスの環境変数は許可リスト。通信ログは URL を伏せる | S7-web 12（console と応答に、誤ったパスワード・確認用の秘密・例外の文言が出ない）、13（不正な資格情報で起動したとき、標準エラーが固定の 1 行） |
| 検索エンジンへの登録の防止 | ✅ | X-Robots-Tag: noindex, nofollow を認証前に全応答へ付ける。HTML に meta robots。Cache-Control: private, no-store | S7-web 1・2（401・404・405・PDF・JSON・JS を含む全応答） |

テストが欠陥を検出できることの確認（ミューテーション）：
- scratchpad のコピーに 11 種の欠陥を入れ、すべて検出した。復元後は全件合格（scratchpad/s7/mutate.mjs）。
- 入れた欠陥：持ち主の確認の削除、X-Robots-Tag の削除、DNS の固定の削除、ポート固定の削除、ZAP のパターンの緩和、169.254/16 の削除、Origin の確認の削除、Wapiti に nikto を追加、結果の経路で認証を回避、確認コードを利用者に結び付けない、イメージに modes.mjs を同梱。

### 2.2 §4 詳細診断の統合検討

詳細は research/cost-model-r2.md §4。

- **結論**：Nuclei・ZAP・Wapiti・testssl.sh・Trivy は Cloud Run に置かない。
  - 方針上の理由：能動的診断の対象は 127.0.0.1:3000 だけで、その対象は Cloud Run の中に無い。testssl は自社 1 回の承認で、公開サービスに置くと任意のホストへの TLS 走査に使われ得る。Trivy の対象は内部リポジトリ。
  - 資源の理由：Trivy の DB は 2,006,134,784 バイトある。Cloud Run の書き込み領域はメモリを消費する（コンテナ契約の記載として理解。原文は再取得していない）ため、512 MiB に収まらない。ZAP の JVM も不足の見込み（未実測）。
- **見積り**（実測は既存記録、容量は macOS の導入量で参考値）

| ツール | 所要時間 | 導入容量 |
|---|---|---|
| Nuclei | 約 260 秒 | 236 MB |
| ZAP | 33.6〜66 秒 | ZAP と JDK で 721 MB |
| Wapiti | 1.7〜4.0 秒 | 166 MB |
| testssl.sh | 131.5 秒 | 22 MB と openssl |
| Trivy | 25.1 秒 | 213 MB と DB 2.0 GB |

  - 仮に 2 vCPU・4 GiB・334 秒で動かすと、1 回あたり控除前で約 2.9 円。
  - 無料枠で賄えるのは月約 269 回まで。控除前で判定する 100 円の上限には、月約 34 回で達する。
- **SQLi・XSS・内部依存関係と簡易診断の分離**：policy（モードと対象の種別）、modes（labToolArgs が検証環境以外を拒否）、Web 診断の経路の import とイメージの同梱一覧で強制し、テストで固定した。
  - 任意の公開 URL に詳細診断を実行できる構成ではないことの根拠は次の 3 つ。
    1. Web 経路に modes・exec・child_process・ブラウザー自動化が無い。
    2. 接続するのは web-passive.mjs だけ。
    3. Dockerfile.basic に診断ツールが無い。
- **Nikto**
  - 除外を確認できた経路：既定の工程（DEFAULT_LAB_TOOLS と CLI の既定 `nuclei,wapiti,zap`）、Wapiti の nikto モジュール、Cloud Run のイメージ。いずれもテストで固定した。
  - **営業資料の関数 `salesLabFromDetail`（src/sales.mjs）は Nikto 由来の指摘を件数に数える**（実証済み）。本番コードからの呼び出しは無い。修正案は §5 の依頼 2。
  - 「営業用途から除外されていることを確認できた」とは、まだ言えない。
- ZAP の対象パターンの修正
  - `3000.*` は、`http://127.0.0.1:30001/` と `http://127.0.0.1:3000@別ホスト/` にも一致していた。spider がこうしたリンクを見つけると、範囲外がコンテキストに入り得た。ポートの直後で区切るように直した。

### 2.3 §7 インフラ・費用

詳細は research/cost-model-r2.md §1〜§3。単価は既存資料の記録値で、r2 では再取得していない。リクエスト料・送信料は仮定。1 USD = 150 円。

| 月間件数 | 共有の無料枠が残る場合 | 無料枠を使い切った場合（2 秒／件、標準 12 リクエスト） | 同（15 秒／件、最大 70 リクエスト） | 送信量（送信料の仮定） |
|---:|---:|---:|---:|---:|
| 100 | 0 円 | 約 0.8 円 | 約 6.1 円 | 17 MB（約 0.3 円） |
| 1,000 | 0 円 | 約 8.3 円 | 約 61 円 | 0.17 GB（約 3 円） |
| 10,000 | 0 円 | 約 83 円 | 約 610 円 | 1.6 GiB（約 29 円） |

- **支出上限**
  - 控除前の概算で判定する場合、100 円には 15 秒／件で約 1,640〜1,760 件、2 秒／件で約 12,100〜13,200 件で達する。
  - 10,000 件／月は、上限が停止なら途中で停止、通知なら超過課金になる。
- **反映遅延**：数値は未確認（一次資料を取得していない）。遅延の D 時間の間の課金は、停止しても請求される。
- **超過課金の主因**：未認証の要求もコンテナに届くため、リクエスト料は最大 1 インスタンスでは抑えられない。
  - CPU とメモリの上限は約 204 円／日（15 時間稼働）。
  - 例：1,000 件／秒の不正なアクセスが D = 24 時間続くと、約 3,450 円（上限で計算）。
- **記録の矛盾**：RESUME 12 行は「通知予算、強制上限として扱わない」とする。一方、42・59・66 行は「支出上限 CONFIGURED」とし、deploy README 22 行は「通知用」、WEB-AUDIT-COMPARISON 66 行は「控除前の概算で停止し得る」とする。どれが現状かを、人がコンソールで確認する必要がある。
- **自動整理**：artifact-cleanup.json の対象は `viewer` で始まるパッケージだけ。実際のイメージ名の記録が無く、一致は未確認。
- **実測の手順**：cost-model-r2.md §3 に準備した（Linux コンテナ 1 CPU・512 MiB、cgroup の CPU・メモリと eth0 の計数、イメージ容量、冷起動）。実行していない。

### 2.4 §9 ライセンス確認

A4 §11 に追記した。ネットワークからの取得は psbl.org/howto/ の 1 回だけ。

| 対象 | 状態 |
|---|---|
| Retire.js の脆弱性データの投影（Cloud Run に同梱） | 確認済み。リポジトリ直下の Apache-2.0 が全体に適用され、repository/ に別条件のファイルは無い。A4 の「推定」を更新した |
| CISA KEV の投影 | 確認済み（CC0。A4 から引き継ぎ） |
| endoflife.date の投影 | 同梱のライセンス本文（MIT）は確認済み。API データへの適用は未確認（原文を再取得していない） |
| Feodo | 主担当の記録で CC0（r2 で再取得していない） |
| PSBL | 利用は確認済み（"Anybody is free to use PSBL."、rsync の取得の記載）。再配布と、商用サービスでの提供は未確認（記載なし）。現行の扱い（端末内照合だけ）を維持する |
| Node.js のベースイメージ | 本体の MIT はローカルの 26.9.0 で確認。22 系の LICENSE と、Debian の各パッケージの条件は未確認 |
| 詳細診断ツール | A4 §2 から変更なし。Nikto の商用ライセンス、NVD、CVE のライブ版は未確認のまま |

## 3. 実行したテストと結果

| コマンド | 結果 |
|---|---|
| `npm test`（作業開始時の基準） | 344 件：合格 344、失敗 0、todo 0 |
| `node --test test/policy.test.mjs` | 22 件：合格 22 |
| `node --test test/S7-active-scope.test.mjs` | 10 件：合格 9、失敗 0、todo 1 |
| `node --test test/S7-web-security.test.mjs` | 17 件：合格 17 |
| S7 担当分の 7 ファイル（policy・target-lock・exec・probe・loopback-shim・S7-active-scope・S7-web-security） | 89 件：合格 88、失敗 0、todo 1 |
| `npm test`（最終。他担当の作業中の変更を含む） | 489 件：合格 485、失敗 3、todo 1 |
| ミューテーション確認（scratchpad のコピー） | 11 種すべて検出。復元後は全件合格 |
| 引数の同一性の確認（scratchpad/s7/args-compare.mjs） | 4 ツールすべて変更前と一致 |

- todo 1 件：`Dockerfile.basic に未同梱: src/detect/fingerprints.mjs`（依頼 1）。
  - 同梱漏れは、再デプロイ後に診断ルートの起動失敗につながる。
  - Dockerfile.basic は S7 の編集範囲外のため、理由付きの todo として表示する。漏れが無くなると、自動で通常のテストになる。
- 最終の失敗 3 件：KEV のテスト（"KEV intersects all matched CVE IDs…"、"KEV marks only CVE candidates…"、"the passive audit reports KEV…"）。
  - S7 のファイルではない。他担当が作業中の変更によるものと見られ、調べていない。
  - 途中の実行では、web-signals のテストの失敗も一時的に出ていた。

## 4. 未確認・未実装・残件

1. **CLI の簡易診断（src/probe.mjs）は、自社ホストの DNS を固定していない**
   - 状態：fetch を使い、接続のたびに OS が名前を解決する。公開 IP かどうかの検査も無い。
   - 安全性：低。対象は policy で自社に固定され、読み取りの GET だけで、結果はローカルに残るだけ。Cloud Run の経路は固定済み。
   - 代替案：node:https の `lookup` で、検証済みの IP に固定する。ただし request-log の形（sales.mjs の assertReadOnlyLog が検査する）と、圧縮・ヘッダーの扱いが変わる。簡易診断のライブの再確認が必要になるため、r2 では実装していない。
2. **保存枠 20 件が全利用者で共有**
   - 1 人の招待者が 30 分間、枠を埋められる（可用性の問題。漏洩ではない）。
   - 利用者ごとの上限（例：5 件）を入れると、所有外の portfolio.test.mjs「full result storage」の前提が変わるため、入れていない。
3. **未認証の要求の課金**：アプリ内の Basic 認証では防げない。対策の候補（IAM・IAP、自動停止、監視）は cost-model-r2.md §2.4。どれも人の承認が要る。
4. **ZAP の対象パターンの変更**：JavaScript の正規表現で検証した。ZAP（Java の正規表現）での実際の動作は、主担当のライブ検証で確認してほしい。確認の方法は、前回の detail の実行と、spider の URL 数・アラート数を比べること。
5. **未確認**
   - 支出上限の仕様（対象・動作・判定の基準・遅延・停止後の復旧）。
   - リクエスト料・送信料・Registry の超過分の単価。冷起動の時間の課金。IAM で拒否された要求の課金。
   - 無料枠の残量。
   - イメージ名と自動整理の一致。
   - 各ツールのメモリ使用量。
   - PSBL の再配布と商用サービスでの提供。
   - endoflife.date の API データへの MIT の適用。
   - ベースイメージ内のパッケージの条件。
   - Nikto の商用ライセンス、NVD、CVE のライブ版。
6. **実測**：手順だけを準備した（cost-model-r2.md §3）。実行は主担当が直列で行う。
7. **web-dynamic.mjs（他担当）の LAB_ORIGIN**：policy.mjs と同じ値を別に定義している。policy.mjs は Cloud Run のイメージに入らないため、そのままで支障は無い。値を変えるときは両方を揃える。
8. **後片付け**：scratchpad に PoC のコード（out/・cache/・data/kev を除く）のコピーが 2 つ残っている（s7/mut1、s7/mut2）。資格情報は含まない。削除は人が行う。

## 5. 主担当への依頼（差分案・契約）

### 依頼 1：Dockerfile.basic に detect/fingerprints.mjs を同梱する（重要）

web-signals.mjs が `./detect/fingerprints.mjs` を読み込むようになった。このまま再デプロイすると、PORTFOLIO_AUDIT_HOSTS を設定した起動で import に失敗する。

```diff
-RUN mkdir -m 0755 /app/demo /app/bin /app/src /app/data
+RUN mkdir -m 0755 /app/demo /app/bin /app/src /app/src/detect /app/data
 COPY --chmod=0444 portfolio.mjs /app/bin/
 COPY --chmod=0444 web-audit-routes.mjs web-passive.mjs ... evaluate.mjs html.mjs /app/src/
+COPY --chmod=0444 detect/fingerprints.mjs /app/src/detect/
```

- ステージングに `detect/fingerprints.mjs` を置くように、deploy/cloud-run/README.md「拡張診断のビルド」の一覧も更新する（S7 が担当可）。
- 修正後は、S7-active-scope の todo が自動で通常のテストとして合格する。

### 依頼 2：src/sales.mjs の salesLabFromDetail で Nikto を拒否する（所有者へ）

```diff
 export function salesLabFromDetail({ findings }) {
   if (!Array.isArray(findings) || findings.length === 0) throw new Error('検証環境の指摘がありません');
+  // Nikto は DB の商用利用条件を確認するまで営業用途に使わない（統合で混ざった指摘を含む）。
+  const fromNikto = findings.filter((f) => f?.tool === 'nikto' || (Array.isArray(f?.sources) && f.sources.includes('nikto')));
+  if (fromNikto.length > 0) {
+    throw new Error(`Nikto 由来の指摘 ${fromNikto.length} 件は営業資料に使えません。Nikto を含めない詳細診断の結果を使ってください。`);
+  }
   const counts = new Map();
```

テスト案：

```js
assert.throws(() => salesLabFromDetail({ findings: [{ tool: 'nikto', sources: ['nikto'], category: 'info-leak' }] }), /Nikto/);
assert.throws(() => salesLabFromDetail({ findings: [{ tool: 'zap', sources: ['nikto', 'zap'], category: 'xss' }] }), /Nikto/);
```

### 依頼 3：文言の更新（所有者へ）

- zap/plan-lab.template.yaml 3 行目のコメントの例を `http://127\.0\.0\.1:3000(?:/.*)?` に更新する。
- src/render.mjs 153 行目の Nikto の文言を、A4 §9 の案に更新する：「コードは GPL-3.0-only。DB は Nikto の中でのみ使用・配布できる。他のソフトウェア製品で使うには作者の商用ライセンスが必要（条件は確認中）」。

### 依頼 4：共有文書（README・DESIGN・RESUME）への反映案

- README §2・§8、DESIGN §2
  - detail の対象の固定（127.0.0.1:3000）を、CLI だけでなく src/policy.mjs の assertModeAllowed と src/modes.mjs の labToolArgs でも強制するようにした。
  - ZAP の includePaths は `http://127\.0\.0\.1:3000(?:/.*)?`。
- README §9・DESIGN §7.4
  - テスト件数を更新する。
  - 残件として、CLI の簡易診断の DNS 未固定（低）と、保存枠の共有を追加する。
  - 費用は research/cost-model-r2.md、ライセンスは A4 §11 へのリンクを張る。
- RESUME：月 100 円の上限の記述を、人が確認した後に一つへ揃える（§2.3 の矛盾の一覧）。

### 契約

finding の形式と状態の区分は変更していない。

追加した export は次のとおり（追加のみ）。
- policy.mjs：`LAB_ORIGIN`。
- modes.mjs：`DEFAULT_LAB_TOOLS`・`NUCLEI_TAGS`・`NUCLEI_EXCLUDED_TAGS`・`WAPITI_MODULES`・`NIKTO_TUNING`・`labToolArgs`・`zapIncludePattern`。

`assertModeAllowed('detail')` は厳しくなった。127.0.0.1:3000 以外の loopback を渡す呼び出し元は無い（共有テストは 127.0.0.1:3000 を使っていることを確認済み）。

## 6. 外部・本番に影響する操作の自己申告

- Cloud Run・gcloud・Artifact Registry・Cloudflare：操作も照会もしていない。デプロイなし。
- git：commit・push なし。リポジトリ内の削除・移動なし。
  - scratchpad の作業用ディレクトリを `rm -rf` で作り直すコマンドを 1 回試みたが、権限の判定で拒否され、実行されていない。以後は削除・移動を使わない方法に切り替えた。
- ネットワーク
  - WebFetch で https://psbl.org/howto/ を 1 回取得した（公開ページ。プロジェクトや利用者の情報は送っていない）。
  - aigent-ace.com・第三者サイト・Juice Shop へのアクセスはなし。
- ローカルだけの操作
  - 単体テスト：127.0.0.1 の一時ポートのテスト用サーバー。DNS と対象への接続はスタブ。
  - 不正な設定での `node bin/portfolio.mjs` の起動 1 回（起動失敗で終了し、待ち受けなし）。
  - 導入済みツールの容量の読み取り（du）。
  - 画面のサイズのローカル描画。
- npm の依存の追加なし。自動化の登録なし。テスト・報告に実際の認証情報は書いていない（テストの資格情報は合成の値）。
