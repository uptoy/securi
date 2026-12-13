# A5 報告：診断精度・誤検出・検出漏れ・脆弱性情報の鮮度

- 日付：2026-12-12
- 担当：A5（securi/poc）。編集したのは所有ファイルだけ（src/normalize/common.mjs、src/kev.mjs（新規）、test/normalize-common.test.mjs（新規）、research/A5-accuracy.md（新規））。他のファイルへの変更は差分の提案として §10 に書き、適用していない。
- 通信：なし。対象（127.0.0.1:3000、aigent-ace.com）への通信も、外部への通信もしていない。能動的ツールは実行していない。既存の出力は読み取りのみ（out/、results/ は変更していない）。コミット、push、デプロイはしていない。

## 1. 結論

- **最も重大：同じパス上の別の指摘が統合され、検出が隠れていた。** Nuclei の詳細診断の実出力では、11 件が 6 件に減っていた。4 件のヘッダ欠落（COEP、COOP、CORP、X-Permitted-Cross-Domain）が 1 件に、3 件の技術検出（FingerprintHub、Wappalyzer、Juice Shop）が 1 件になっていた。修正後は 11 件のまま。Nuclei のサンプル（10 件）も同様で、修正前は 5 件に減っていた。修正後は 10 件。
- **実データの 3 ツール統合（Nuclei、Wapiti、Nikto を一度に統合）：** 同じ実行の出力を一度に統合すると、現在のコードは 36 件 → 35 件。統合は CSP の欠落 1 件（Nuclei と Wapiti）だけ。旧 findings.json の 28 件は A2 の Nikto の鍵の修正より前の実行で、差は Nuclei の 5 件（統合の解除）と Nikto の 2 件（013587 の HSTS と referrer の復元）（§4.3）。
- **伏せ字の回帰（直した）：** Cookie の伏せ字が、ZAP の証拠の「（件数…、信頼度…）」の注記まで消していた。名前=値の組の値だけを伏せるように直し、ZAP の形のテストで確認した（normalize-common.test.mjs の Cookie 関連の 4 件）。
- **作業中の版にあった回帰を、レビューで見つけて直した。** 問い合わせ（?q=）を鍵に入れる案では、ZAP（URL に ?q= を含む）と Wapiti（パスと欄の名前に分ける）の同じ SQL 注入が別々になった。実データの Wapiti は path が /rest/products/search（問い合わせ無し）、parameter が q。欄の名前を鍵にする形に直し、実データと同じ形の出力で確認した（§4）。
- 依存関係：CVE の無い GHSA だけの指摘が、同じ lockfile の中で 1 件に統合される欠陥を修正（深刻度の高い指摘が消えるため優先度は高い）。
- 分類：タグ由来の誤分類（xss）、版の範囲の主張の誤分類（xss）、X-XSS-Protection（xss）、NoSQL（sqli）、ヘッダ名の取りこぼし（ハイフンの無い表記、CSRF の正式名）、略語（Corp）による誤分類を修正。
- 深刻度：Wapiti の定数は確認した（一致）。testssl の WARN は走査の問題であり、low の確認済み指摘にするのは誤り。A3 のファイルのため todo テストで記録（A3 の修正待ち）。
- KEV：読み込み関数と取得関数を作成。テストは fixture のみ。取得は一度も実行していない。利用条件は A4 の報告（CC0 1.0。CISA の一次資料は未確認）。
- 鮮度：Nuclei テンプレート（commit b26700f）と Retire.js（取得時刻と sha256）は読み取れた。Trivy DB は未作成のため未確認。提案は §7。
- テスト（スナップショット、最終の実行）：本担当のテスト 58 件（通過 57、todo 1、失敗 0）。全体 227 件のうち 215 件が通過、11 件が失敗（他の担当の作業中のテストを含む）。内訳：(1) A2 の『同じ検査 ID でも文面が違う Nikto の指摘は、統合せず別々に残す』は、順序の期待（入力の順）が本担当の変更（入力の順に依らない並び）と合わない。件数は正しく 3 件。本担当の変更による失敗であり、テストの期待を直す依頼を §10 に書いた。(2) A6 の営業向けのテスト 10 件は、「Cookie の項目は見本の文面に未対応です」（sales.mjs）で失敗する。Cookie の項目は evaluate.mjs から入るもので、本担当の変更とは無関係。A6 が対応する。

## 2. 作業項目ごとの結果

| # | 依頼 | 結果 |
|---|---|---|
| 1 | classifyText の誤分類を列挙・修正・テスト | ✅ 既存の実出力（Nuclei 11 件、Wapiti 2 件、Nikto 23 件）と典型的な ZAP の名称 32 件で監査。修正と反例テストは §3 |
| 2 | dedupe の鍵の統合と反例テスト | ✅ 実データで誤統合を確認して修正。反例テスト 10 件（別の問題を統合しない）、正の統合テスト 3 件、実データと同じ形の ZAP・Wapiti の統合テスト 2 件（§4） |
| 3 | 深刻度の対応の一貫性 | ⚠️ 対応表を作成（§5）。Wapiti は定数を確認。testssl の WARN は誤り（A3 の修正待ち）。未知の値の info への寄せは記録のみ |
| 4 | src/kev.mjs（loadKevIds、refreshKev、fixture テスト） | ✅ 作成。通常の診断からは呼ばない（未配線）。取得は未実施。利用条件は A4 の結果を引用し、CISA の一次資料は未確認（§6） |
| 5 | 鮮度（データ源の版と取得時刻）の提案 | ⚠️ 提案のみ（§7）。実装はメイン。Trivy DB は未確認 |
| 6 | 再現性（id と順序の安定性）のテスト | ✅ 同一入力の反復、入力順の全並べ替え（4 件で 24 通り）、Nuclei 行の逆順、id の決まり方を確認（§8） |

## 3. 分類（classifyText）

既存の実出力（詳細診断の Nuclei 11 件、Wapiti 2 件、Nikto 23 件。Nikto は FAIL を除く）と合成の名称で確認した。ZAP の出力は空（zap-report が無い）ため、ZAP の分類は合成データだけで確認した（実データなし）。

| 入力 | 修正前 | 修正後 | 理由 |
|---|---|---|---|
| Nuclei「Add DOM EventListener - Detection」（タグに xss） | xss | info-leak（classifyParts。A1 が nuclei.mjs に適用済みを確認） | タグだけに xss が付く検出テンプレート。タグは名前より弱い |
| Nikto 007303「JAMon … Versions 2.7 and earlier contain XSS vulnerabilities」 | xss | outdated-component | 版の範囲による既知の脆弱性の主張。注入の指摘ではない。修正前は ZAP の XSS と統合されうる |
| 「Web Browser XSS Protection Not Enabled」（合成） | xss | header:xss-protection | `\bxss\b` がヘッダ名に当たっていた。ヘッダ名を先に見る |
| 「NoSQL Injection」（合成） | sqli | nosqli | `sql injection` が NoSQL にも当たっていた |
| Nikto「Database SQL?.」 | web-other | web-other（変更なし） | SQL の語だけでは sqli にしない（反例テスト） |
| 「Cross-Site Request Forgery」（合成） | web-other | csrf | 正式名に csrf の語が無かった |
| 「Permissions Policy Header Not Set」（合成） | web-other | header:permissions | 旧パターンはハイフンのみだった（ZAP は空白区切り） |
| 「Strict Transport Security Header Not Set」「Referrer Policy Header Not Set」（合成） | web-other | header:hsts、header:referrer | 同上（空白区切り） |
| Nuclei matcher「cross-origin-embedder-policy」など | header:other | header:coep、header:coop、header:corp、header:xpcdp | ヘッダごとに分ける（§4 の誤統合の原因） |
| Nikto「Retrieved access-control-allow-origin header」 | web-other | header:cors | CORS のヘッダ |
| 「Sec-Fetch-Dest Header is Missing」（合成） | web-other | header:other | 欠落の語の位置を問わない |
| 「Cookie No HttpOnly Flag」など | cookie | cookie（分類名は据え置き） | 属性による分けは統合の鍵で行う（§4）。分類名を変えると A2 の既存テストが壊れるため |
| 「Redirect to a versioned path」（合成） | info-leak | web-other | version の語だけでは開示にしない。開示の語（disclos、leak、banner、header など）と並んだときだけ情報漏えい |
| 「SQL error message disclosure」（合成） | sqli | info-leak | DB エラーの表示は注入ではなく情報漏えい |
| 「Vulnerable JS Library」（ZAP の名称、合成） | web-other | js-lib | 古い JS 部品の指摘 |
| 「OWASP Juice Shop」（タグ tech、discovery） | info-leak（'juice shop' の直書き） | info-leak（タグと検出語で判定。直書きは削除） | 検出テンプレートは名前、タグの順で見る |

確認したこと：
- 版の範囲の規則は、注入の語より先に当たる。版の範囲の文を含む注入の指摘は outdated-component になる（文面だけでは区別できない限界）。
- COEP、COOP、CORP は、クロスオリジンの語句が無ければヘッダにしない。作業中の版では「Microsoft Corp IIS」「Oracle Corp」が header:corp になっていた。レビューで指摘され、今はテストで確認している。
- 既存の classifyText の検査（normalize.test.mjs の 11 件）は変更なしで通過。
- 典型的な ZAP の名称 32 件の一覧（scratchpad の a5-table-check.mjs）で、想定外の分類は見つからなかった。ただし ZAP の実出力では未確認。
- classifyFromCwe（CWE 番号の対応）は記憶に基づく。CWE の公式定義とは照合していない（未確認。ネットワークを使わないため）。

## 4. 統合（dedupe）

### 4.1 修正前の鍵の問題

- 修正前の鍵は「カテゴリ|パス」だった（CVE があるときは CVE|パス、依存関係は CVE だけ）。カテゴリが広い（header:other、info-leak）と、同じパスの別の問題がすべて 1 件になる。
- 実データ（Nuclei 詳細）：header:other|/ に 4 件、info-leak|/ に 3 件が統合されていた（11 件 → 6 件）。
- 修正前の鍵の式を写して再現した誤統合（scratchpad の a5-old-keys.mjs。6 件すべて統合された）：
  - Cookie の HttpOnly と Secure が 1 件に統合された。
  - GHSA だけの依存関係が、同じ lockfile の中で 1 件に統合された（鍵が「dependency|package-lock.json」）。
  - 同じ CVE でも別の部品（example と other）が 1 件に統合された（鍵が CVE だけ）。
  - XSS の別のパラメータ（q と id）が 1 件に統合された（鍵がパスだけ）。
  - Juice Shop の経路（/#/login と /#/search）が、どちらも「/」になった（pathOf が # を落とす）。
  - NoSQL と SQL が同じ sqli として統合されうる。

### 4.2 修正後の鍵

| 分類 | 鍵 | 理由 |
|---|---|---|
| CVE があり、依存関係（dependency、js-lib、outdated-component） | cve|CVE|部品名 | 同じ CVE・同じ部品だけを統合 |
| CVE があり、それ以外 | cve|CVE|パス（注入の分類は欄も） | 同じ CVE・同じ場所だけを統合 |
| CVE が無く、依存関係 | 分類|対象|タイトル | GHSA は ID とタイトルで分ける |
| Cookie | cookie|属性|パス（属性が不明のときだけタイトル） | HttpOnly、Secure、SameSite を分ける。属性はタイトル、無ければ証拠の文面から判定 |
| 注入（xss、sqli、nosqli、crlf） | 分類|パス|欄 | 欄は [param: X] の印を優先し、無ければ対象 URL の問い合わせのキー。欄が違えば別の問題 |
| 広い分類（web-other、info-leak、header:other） | 分類|パス|タイトル | 同じタイトルだけ統合（統合しすぎない） |
| それ以外（header:csp、csrf など） | 分類|パス | 問い合わせに依らない（ヘッダは URL の性質ではない） |

「パス」は、パスと、ハッシュの経路（#/ 以降）。問い合わせ（?）は鍵に入れない。ツールごとに入れ方が違うため（ZAP は URL に含め、Wapiti はパスと欄の名前に分ける）。

### 4.3 結果と確認

- 実データ：Nuclei 詳細は 11 件 → 11 件（修正前は 6 件）。Nuclei サンプルは 10 件 → 10 件（修正前は 5 件）。
- 3 ツールの統合（実データ、同じ実行の出力を一度に統合。scratchpad の a5-combined.mjs）：現在のコードは 36 件 → 35 件。統合は、Nuclei と Wapiti の CSP の欠落 1 件だけ（Nikto は explicit な鍵のため別々）。Nikto の鍵を外す提案を模擬すると 36 件 → 32 件。統合は、HSTS（Nuclei と Nikto の 013587）、CSP（Nuclei、Wapiti、Nikto の 013587）、referrer（Nuclei と Nikto の 013587）。ほかに意図しない統合は無かった。旧 findings.json（28 件）は A2 の Nikto の鍵の修正より前の実行で、差は Nuclei の 5 件（統合の解除）と Nikto の 2 件（013587 の HSTS と referrer の復元）。
- 修正の途中の回帰（直した）：問い合わせを鍵に入れる案では、実データの Wapiti（path /rest/products/search、parameter q）と ZAP（uri ?q=）が別々になった。欄の名前を鍵にする形に直した。
- 実データと同じ形の統合テスト（normalizeZap と normalizeWapiti を通す。makeFinding を直接使わない）：同じ欄の SQL 注入は 1 件（sources は wapiti と zap）、欄が違えば 2 件。
- 反例テスト 10 件（別の問題が統合されないこと）と、統合の正のテスト 3 件（Cookie の同じ属性、同じ CVE と同じ部品、CSP の欠落）。CSP の欠落の統合は合成データだけで確認した（ZAP の実出力は空。ZAP の URI は先頭の instance（深いページ）になりうる）。
- 問い合わせのキーを欄の代わりに使うのは、欄の印が無いときだけ（Nuclei など）。欄の印が無い注入の指摘は、問い合わせのキーで比べる。
- 残る制約（既知）：
  - 同じヘッダの「欠落」と「弱い設定」（例：CSP の unsafe-inline）は、同じ鍵になる。弱い設定の分類は未実装。
  - 欄の印の無い注入（Nuclei で問い合わせが無い場合など）は、同じ分類・同じパスなら統合される。
  - Nikto は explicit な鍵を使うため、ツールをまたぐ統合が起きない（§10 の A2 への提案）。
  - Trivy と Retire.js の統合は、鍵の形としては成り立つ（部品名と CVE）。ただし現在の実行では重ならない（simple と internal は別の実行で、dedupe は実行ごと。Retire は別の鍵を使う）。このため A3 への変更は提案しない。

### 4.4 統合の方針

- 統合しすぎると検出が隠れ、統合しなさすぎると重複が見える。隠れる方を避ける。
- 統合の代表は、深刻度が最も高い指摘（同じなら鍵・ツール・対象の順）。統合元（sources）と CVE は和集合で、並べ替えて記録する。
- KEV の印は統合で失わない（OR）。

## 5. 深刻度

| ツール | 元の値 | 写し先 | 根拠と状態 |
|---|---|---|---|
| ZAP | riskcode 0、1、2、3 | info、low、medium、high | テストで確認。ZAP の公式定義とは未照合（未確認）。信頼度 0（誤検知）は A2 が除外する（確認済み） |
| Wapiti | level 0〜4 | info〜critical | wapitiCore/language/vulnerability.py の定数（INFO 0、LOW 1、MEDIUM 2、HIGH 3、CRITICAL 4）を読み取りで確認。一致 |
| Nuclei | info、low、medium、high、critical | 同じ | 一致。未知の値（例：unknown）は info に寄る（黙って寄せる。isKnownSeverity で検出できる） |
| Trivy | UNKNOWN、LOW、MEDIUM、HIGH、CRITICAL | info〜critical | 一致。UNKNOWN は info に寄る（黙って寄せる） |
| testssl | CRITICAL、HIGH、MEDIUM、LOW、INFO | 同じ | 一致 |
| testssl | WARN | （現在は low、確認済み） | 誤り。testssl.sh のソースで「WARN と FATAL は走査の問題を表す」と書かれている（set_severity_level 付近）。指摘として扱うべきでない。A3 の修正待ち（todo テスト） |
| testssl | FATAL | （指摘から黙って除外） | 走査の問題として数えるべき。A3 の修正待ち |
| Retire.js | low、medium、high | 同じ | 一致 |
| Nikto | 深刻度なし | 常に info | 方針。Nikto に深刻度が無いため。確度は推定 |

- 統合時の深刻度は最大。例：CSP の欠落は ZAP（medium）と Nuclei（info）→ 統合後は medium（合成データで確認）。
- unknown の寄せ先（info）は、件数の集計で info に入るため、検出が見えなくなることがある。normalizer 側で記録する案は未実装（isKnownSeverity を用意）。
- common.mjs の alias から 'warn' を外した（WARN を low の深刻度として扱わない）。

## 6. KEV（src/kev.mjs）

- 関数：parseKev(json)、loadKev(path)（sha256 を含む）、loadKevIds(path)（CVE の Set を返す）、refreshKev({ fetchImpl, path, url, timeoutMs, now })、KEV_FEED_URL。
- 検査：vulnerabilities の配列が必要。cveID は大文字にしてから CVE の形式を確認（不正なら例外）。count があれば件数と一致を確認（途中切れを検出）。
- 取得：fetchImpl は必須（既定の fetch は使わない）。タイムアウトは 30 秒。再試行はしない（人が 1 回だけ実行する前提。失敗は例外で報告）。
- 書き込み：検査に通った本文だけを、一時ファイルに書いてから rename する。失敗時は既存の一覧を変えず、一時ファイルも残らない（テストで確認）。
- テスト：fixture と fake fetch だけ。通信しない。loadKevIds は global fetch を差し替えても失敗しない（通信しないこと）。
- 配線：未配線。src と bin のどこからも呼んでいない（grep で確認）。通常の診断からは呼ばない。
- 利用条件：A4 の報告（research/A4-licenses.md）では、kev-data の LICENSE と README に基づき CC0 1.0 で、表示義務は無い。CISA・DHS のロゴは使えない。CISA の一次資料（license.txt）は A4 が取得中（未確認）。「内部用に限る」は設計判断であり、法的要件ではない。
- 未確認：項目名（cveID、vulnerabilities、count、catalogVersion、dateReleased）は公開スキーマに基づく想定で、実物との照合は未実施。KEV_FEED_URL は未確認（一度も取得していない）。

## 7. 鮮度（データ源の版と取得時刻）の提案

| データ源 | 記録する値 | 今回の読み取り結果 |
|---|---|---|
| Nuclei テンプレート | git の HEAD（commit）と commit 日時 | b26700ffefd642a4934a70c309169b2db02bcd49（2026-12-12T03:09:22Z）。`git -C securi/tools/nuclei-templates` で読み取り |
| Retire.js 本体 | 取得元の URL、取得時刻、本体の sha256 | 取得元は master を参照（版は固定されない）。取得時刻 2026-12-12T08:51:40.906Z（index.json の epoch ms）。sha256 は c0f3e1ae3396ebfebbbdfad8cb86e63a99adb4a5dff4dfbf4763366570bf7d1d（読み取り） |
| Trivy DB | DB の版、UpdatedAt、DownloadedAt | 未確認。securi/tools/trivy-cache が無い（内部診断は未実行）。db/metadata.json の形式も未確認 |
| CISA KEV | catalogVersion、dateReleased、件数、sha256、取得時刻 | loadKev、refreshKev が返す（fixture で確認）。実取得はしていない |
| ZAP、Wapiti、Nikto、Juice Shop、Retire.js の版 | 既存の timings.json の version | 変更不要 |

提案（メインが実装する。timings.json は配列のまま残す。読み手が壊れないようにするため）：

src/modes.mjs（追加案）：

```js
import { createHash } from 'node:crypto';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
const execFileAsync = promisify(execFile);

export async function collectDataSources({ retireCacheDir, nucleiRepoDir, trivyCacheDir, kevMeta }) {
  const sources = [];
  const index = (await readJsonOrNull(join(retireCacheDir, 'index.json'))) ?? {};
  for (const [url, entry] of Object.entries(index)) {
    const bytes = await readFile(join(retireCacheDir, entry.file));
    sources.push({ name: 'retire-jsrepository', url, fetchedAt: new Date(entry.date).toISOString(),
      sha256: createHash('sha256').update(bytes).digest('hex'), pinned: false });
  }
  const { stdout } = await execFileAsync('git', ['-C', nucleiRepoDir, 'rev-parse', 'HEAD']);
  sources.push({ name: 'nuclei-templates', commit: stdout.trim() });
  const trivy = await readJsonOrNull(join(trivyCacheDir, 'db', 'metadata.json'));
  sources.push(trivy ? { name: 'trivy-db', ...trivy } : { name: 'trivy-db', status: '未確認（キャッシュ未作成）' });
  if (kevMeta) sources.push({ name: 'cisa-kev', ...kevMeta });
  return sources;
}
```

- nucleiRepoDir は `join(SECURI_ROOT, 'tools/nuclei-templates')`（TOOLS.nucleiTemplates は /http の下なので使わない）。
- retireCacheDir は runRetireOn の cacheDir（join(SECURI_ROOT, 'poc/cache/retire')）と同じ。
- trivyCacheDir は `join(SECURI_ROOT, 'tools/trivy-cache')`。

bin/diagnose.mjs（差分）：

```diff
-  await writeFile(join(runDir, 'findings.json'), JSON.stringify({ runId, mode, summary: summarize(findings), findings }, null, 2));
+  const dataSources = await collectDataSources({ retireCacheDir, nucleiRepoDir, trivyCacheDir, kevMeta });
+  await writeFile(join(runDir, 'findings.json'), JSON.stringify({ runId, mode, dataSources, summary: summarize(findings), findings }, null, 2));
```

- kevMeta は、--kev <path> を指定したときだけ loadKev の結果（sha256 など）を入れる。指定が無ければ KEV は「未配線」と報告に書く。
- markKev は dedupe の後に使う（KEV の印は統合でも失われないが、順序は守る）。

## 8. 再現性（id と順序）

- 同一入力の 2 回の実行：JSON が一致（テスト）。
- 入力の順を変える：4 件の入力で 24 通りすべての並べ替えで、dedupe の出力（id を含む）が一致（テスト）。
- Nuclei の行の順を逆にする：統合後の出力が一致（テスト）。Nuclei は並列に走るため、行の順は実行ごとに変わりうる。
- id は「ツール・鍵・タイトル・対象」で決まる。深刻度や証拠の変更では変わらない（テスト）。鍵の形式を変えたため、今回の変更で id は一度変わる。id を参照している箇所は src と bin に見当たらない（grep。it.id や finding ではないものだけ）。ただし、保存済みの id は確認していない。
- 出力の順は、深刻度の高い順 → 鍵 → ツール → 対象 → タイトル の固定順。report の行の並びも変わる。
- summarize の確度の件数は CONFIDENCE の定義順（テスト）。

## 9. 実行した検査

| 検査 | 結果 |
|---|---|
| node --check（src/normalize/common.mjs、src/kev.mjs、test/normalize-common.test.mjs） | 構文エラーなし |
| node --test test/normalize-common.test.mjs（最終） | 58 件、通過 57、失敗 0、todo 1（testssl の WARN。A3 の修正待ち）。終了コード 0 |
| node --test test/normalize.test.mjs（既存） | 11 件、通過 11、終了コード 0 |
| node --test test/*.test.mjs（全体、最終の 1 回） | 227 件、通過 215、失敗 11、todo 1（本担当）。失敗の内訳：(1) A2 の『同じ検査 ID でも文面が違う Nikto の指摘は、統合せず別々に残す』。件数は 3 件で正しく、順序の期待（入力の順）だけが合わない。原因は本担当の変更（入力の順に依らない並び）。(2) A6 の営業向けのテスト 10 件（「Cookie の項目は見本の文面に未対応です」。本担当とは無関係）。終了コード 1 |
| 実データの 3 ツール統合（scratchpad の a5-combined.mjs、読み取りのみ） | 36 件 → 35 件（現在）、32 件（Nikto の鍵を外す提案の模擬）。意図しない統合なし（§4.3） |
| 既存の実出力の読み取り（scratchpad の a5-classify-audit.mjs、a5-dedupe-evidence.mjs） | 出力先は標準出力のみ。out/ は変更なし |
| 修正前の鍵の式の再現（scratchpad の a5-old-keys.mjs） | 合成の 6 件すべて統合（§4.1）。Wapiti 2 件、Nikto 23 件（FAIL を除く）、Nuclei 11 件の件数も確認 |
| 典型的な ZAP の名称 32 件（scratchpad の a5-table-check.mjs） | 分類を表示。想定外は見つからず |
| 深刻度の元の定義（wapitiCore の vulnerability.py、testssl.sh） | 読み取りで確認（§5） |
| nuclei-templates の HEAD、retire cache の sha256 | 読み取りで確認（§7） |
| 禁止語の検査（grep） | 本担当のファイルと本報告書に禁止語は含まれない（§12） |

- 実行していないもの：Juice Shop、ZAP、Wapiti、Nikto、Nuclei、Trivy、testssl、refreshKev（取得）。対象への通信なし。

## 10. 他担当・メインへの依頼（差分の提案。未適用）

確認（現在のファイルを読み取りで確認。§10 の各差分は、この版に当てはまる）：A1 の nuclei.mjs は classifyParts を使うよう変更済み（適用済み。提案は不要）。

### A2：src/normalize/zap.mjs（40 行目）

```diff
-import { makeFinding, classifyText, CONFIDENCE } from './common.mjs';
+import { makeFinding, classifyText, classifyFromCwe, CONFIDENCE } from './common.mjs';
...
-          category: classifyText(`${name} ${alert.cweid ?? ''}`),
+          category: classifyFromCwe(alert.cweid) ?? classifyText(name),
```

効果：CWE の番号が対応表にあるときは番号で分類し、無いときは名称で分類する。CWE の対応は未確認（A2 が CWE の定義を確認してから使う）。

### A2：src/normalize/nikto.mjs（39 行目と、その上の messageKey）

```diff
-          dedupe_key: `nikto|${v.id}|${pathOf(target)}|${messageKey(v.msg)}`,
```

（行を削除する。messageKey（17〜20 行）と、使われなくなった pathOf の import を削除する。）

効果（実データで模擬して確認。§4.3）：013587 の 3 件はヘッダ名ごとの分類（header:hsts、header:referrer、header:csp）になり、Nuclei の同じヘッダと統合される（HSTS と referrer は Nuclei と、CSP は Nuclei と Wapiti と統合される）。意図しない統合は無かった。統合後の件数は 36 件 → 32 件。Nikto のタイトルには検査 ID が入るため、web-other の鍵も ID ごとに分かれる（模擬では変化なし）。

### A2：test/normalize-zap-nikto.test.mjs（109 行目）

```diff
-  assert.deepEqual(out.map((f) => f.category), ['header:hsts', 'header:referrer', 'header:csp']);
+  assert.deepEqual(out.map((f) => f.category).sort(), ['header:csp', 'header:hsts', 'header:referrer']);
```

理由：dedupe の出力は入力の順に依らない（§8）。入力の順を期待するテストは、順序を定めない形にする必要がある。これは本担当の変更による。A2 のファイルは編集していない。

### A3：src/normalize/testssl.mjs（8 行目と 57 行目）

```diff
-const SEVERITY_MAP = Object.freeze({ CRITICAL: 'critical', HIGH: 'high', MEDIUM: 'medium', LOW: 'low', WARN: 'low', INFO: 'info' });
+const SEVERITY_MAP = Object.freeze({ CRITICAL: 'critical', HIGH: 'high', MEDIUM: 'medium', LOW: 'low', INFO: 'info' });
```

57 行目の `if (!Object.hasOwn(SEVERITY_MAP, sev)) continue;` により、WARN と FATAL は指摘から外れる。そのうえで、WARN と FATAL の件数を走査の注意（scanProblems）として modes.mjs の結果に載せる。効果：todo テストが通り、走査の問題が low の確認済み指摘として見えなくなる。

### retire.mjs

変更不要。retireDedupeKey による explicit な鍵は、現在の実行で Trivy や Nikto と重ならないため、提案しない（§4.3）。

### メイン：src/modes.mjs と bin/diagnose.mjs

- §7 の dataSources（collectDataSources と findings.json への追加）。
- KEV の配線：--kev <path> を指定したときだけ loadKev を呼ぶ。指定が無ければ「未配線」と報告に書く。refreshKev は、人が明示的に指示したときだけ呼ぶ（CLI の別のフラグ）。
- src/normalize.mjs は `export *` のため、新しい関数（classifyParts、classifyFromCwe、isKnownSeverity、compareFindings、sortFindings）は変更なしで再輸出される。

### 欄の印（長期の対応）

- A1 と A2 へ：Nuclei と ZAP と Wapiti の出力に、param（欄の名前）を独立したフィールドとして入れる。現在は evidence の [param: X] の印から読んでいる。フィールドにすれば、印の文面に依らず、欄の比較が確実になる。

## 11. 未修正の課題（優先度）

| 優先度 | 課題 | 担当 |
|---|---|---|
| 高 | Nikto の順序の期待で A2 のテストが失敗（本担当の変更による。§10） | A2（テストの期待を直す依頼） |
| 高 | 営業向けのテスト 10 件が失敗（Cookie の項目が見本の文面に未対応。evaluate.mjs から入る） | A6（本担当とは無関係） |
| 高 | testssl の WARN と FATAL の扱い（todo テスト）。WARN は低い深刻度の確認済み指摘として出る | A3（§10） |
| 中 | ZAP の 1 件のアラートに複数の URL があるとき、先頭の URL だけを使う。件数は証拠の文面に残るが、URL の一覧は失われる | A2 |
| 中 | CSP の欠落と CSP の弱い設定が同じ鍵になる（弱い設定の分類が無い） | A5（今後） |
| 中 | 欄の印（[param: X]）は evidence の文面からの読み取り。Nuclei は欄の印が無いため、問い合わせのキーで比べる（完全ではない） | A1、A2（§10 の欄の印） |
| 中 | CWE の対応表（classifyFromCwe）は記憶に基づく。CWE の公式定義と未照合 | A5 と A2（人の照合が必要） |
| 低 | unknown の深刻度が info に寄る。寄せた事実を記録していない（isKnownSeverity のみ） | A1、A3（次の版で） |
| 低 | 実データでの統合は、ZAP の出力が空のため未確認（ZAP と Wapiti の統合は合成の形で確認） | 次回の ZAP 実行後に確認 |
| 未確認 | KEV の項目名、KEV_FEED_URL、CISA の一次資料（license.txt） | A4（利用条件）、人 |
| 未確認 | Trivy DB のキャッシュ形式（db/metadata.json）。内部診断が未実行 | メイン（内部診断の後） |
| 未確認 | ZAP riskcode の公式定義、CWE の対応 | 人が照合 |

## 12. 禁止語と人の判断

- 禁止語（報告書の本文とコードの grep）：本担当のファイルと本報告書に、禁止語は含まれない。検査の語は名前を挙げていない。
- 人の判断が必要なもの：KEV の取得を実行するか（人の指示が必要）。KEV を内部用の報告書だけに載せる方針の確認（A4 の結論を待つ）。CWE の対応表の照合。
- 一部の確認は、この環境で実データを持っていないため未確認のまま（ZAP の実出力、Trivy DB、KEV の実物）。
