# A3 報告：Trivy・testssl・Retire.js の検証（2026-12-12）

担当：A3。所有：src/evaluate.mjs、src/normalize/trivy.mjs、testssl.mjs、retire.mjs、test/normalize-deps-tls.test.mjs、test/evaluate-retire.test.mjs、test/fixtures/。
この報告は、A3 の最終メッセージを、メインが research/ に保存したもの（A3 は .md を作らなかったため）。

## 1. 要点

- Retire.js の JS 行「未確認」は故障ではない。自社の同一オリジン 16 ファイルに、既知の版付き署名に一致するものが無いため。陽性対照（合成の jQuery 1.6.1 バナー）は検出された。「ライブラリが無い」の証明ではないので、未確認のまま残し、理由を状態の文面に出すようにした。
- testssl は、中断・結果なしを「指摘なし」に見せず、未確認の一件として残すようにした。
- Trivy の既定は npm の開発依存を除外する（テーマのロック 1,519 件中 1,448 件が開発依存）。扱いは親が決める。

## 2. 変更（所有ファイル）

- src/evaluate.mjs：JS を 対象外／未確認（理由つき）／A／C に分けた。evaluateSite は jsFetched と retireError を受け取る。絶対パスは scrubPaths で除く。
- src/normalize/retire.mjs：脆弱性の付いた検出だけを指摘にする。CVE は CVE 形式のみ。鍵は dep|部品|版|（CVE・GHSA・要約）。EOL の項目は「サポート終了」の助言。urlByFile は resolve して照合。
- src/normalize/trivy.mjs：鍵は dep|パッケージ|版|ID。同じロックの別項目が潰れない。CVSS は NVD を優先（CVE-2026-4800 は GHSA 8.1、NVD 9.8 → 9.8）。複数の修正版と >= を整形。
- src/normalize/testssl.mjs：scanTime と FATAL は指摘にせず、中断・結果なしは未確認の一件（tls|scan-status）。engine_problem・cmdline_* など対象外の警告は除外。testsslScanStatus を追加。
- 新規：test/evaluate-retire.test.mjs、test/normalize-deps-tls.test.mjs、test/fixtures/{retire,trivy,testssl}/。実際の出力で、パスだけ書き換えた。testssl の writer-format 見本のみ合成。

## 3. 検査

- 自分の 4 ファイル（新規 2 と既存の evaluate・normalize）：67/67 通過。
- 全体：225 件、通過 223、失敗 1、TODO 1。どちらも他者の所有。
  - 失敗：test/normalize-zap-nikto.test.mjs「Nikto の統合」。並び順の不一致で、common.mjs の並べ替えの変更と見られる（A5 の所有）。
  - TODO：test/normalize-common.test.mjs（A5）。
- 描画：JS の 5 状態と TLS 中断の行を確認。NaN・絶対パス・禁止語なし。
- Trivy（ロック下、計 5 回）：lodash 4.17.15・minimist 1.2.0・axios 1.20.0 の小さいロックで確認。既定は 0 件、--include-dev-deps で 8 件。キャッシュは scratch 側。
- testssl（ロック下、1 回）：127.0.0.1:65000 にのみ実行。aigent-ace.com には実行していない。閉じたポートでの終了コードは 246。
- Retire：陽性対照は filecontent で 1.6.1、脆弱性 7 件。バナーに版が無いと結果が出ないため、「無い」と「版が取れない」は区別できない。
- ロックは解放済み。古いロックは見つからなかった。

## 4. JS 行（aigent-ace.com、2026-12-12）

- 未確認のまま（設計どおり）。根拠は、16 ファイルに既知ライブラリ名・バナー・版付き文字列が無いこと。10.js に動的 import やチャンク参照は無く、Vite manifest でも main.ts に import が無い。axios と dompurify はソースで未使用。
- 「対象外」案は採らなかった。署名が無いだけで総合の上限を外すため。このサイトの総合 B は SPF と DMARC で決まり、どちらでも変わらない。
- 初回の失敗（キャッシュ先の ENOENT）は親側で修正済み。

## 5. 残件（優先度順）

1. 高：modes.mjs の差分（§6）。未適用だと、失敗時に理由が出ない。
2. 高：Trivy 内部診断の範囲。既定では npm の開発依存を見ない。--include-dev-deps の採否を親が決める。DB は約 148 MiB のダウンロード。キャッシュは約 1.9 GB（scratch 側に残存）。
3. 中：fetchScripts の保存名（01.js …）では、retire の filename・uri による版の抽出が効かない。元のファイル名を残す案（probe.mjs、A7 の所有）。
4. 中：aggregate の 2 点。最初の分野が未確認だと総合が「未確認」になる（[未確認, B] → 未確認。期待は B）。対象外の分野は分野表から消える（REPORT_DESIGN §4 に反する）。
5. 低：REPORT_DESIGN §3 と §9 に、対象外と未確認の区別を反映する。§9 の陽性対照は、引用先の retire-aigent-ace.json（検出 0 件）では裏付けられない。
6. 注：common.mjs（A5）は CVE を並べ替え、既定の鍵は cve|id|component。A3 は明示的な鍵を使っている。どちらかに統一が必要。

## 6. 親への依頼（modes.mjs の差分）

1. runRetireOn：errors があっても report を null にしない。
   return { report, summary: errors.length ? { ...run, error: errors.join('; ') } : run };
2. runSimple：evaluateSite に retireError: retire.summary?.error と jsFetched: scripts.length を渡す。normalizeRetire には urlByFile: Object.fromEntries(scripts.map((s) => [s.file, s.url])) を渡す。
3. runInternal：--include-dev-deps の採否を決める（既定のまま：開発依存は含めない。報告書に明記）。
4. runTls：変更は不要。空と中断は、正規化が未確認の行にする。
5. evaluate.mjs の aggregate（A3 は指示により未適用）：
   const overallLowest = areaResults.filter((a) => a.grade in GRADE_RANK).reduce((min, a) => (min === null || GRADE_RANK[a.grade] < GRADE_RANK[min] ? a.grade : min), null);

## 7. 注意

- test/fixtures/testssl/target-writer-format.json は合成（書式の見本）。
- scratch に約 1.9 GB の Trivy キャッシュが残っている（削除は親の判断）。
- Retire は repository のエラーで --exitwith 0 でも終了コード 1 になる。
