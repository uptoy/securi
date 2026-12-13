# REMAINING 第4ラウンド草案（2026-12-13 深夜の検証済み差分・改訂）

- 状態: 草案のみ。本ファイルは [REMAINING-2026-12-13.md](/Users/m1/Desktop/securi/REMAINING-2026-12-13.md) への統合前の下書きです。同ファイルは編集していません。
- 基準: [REMAINING-2026-12-13.md](/Users/m1/Desktop/securi/REMAINING-2026-12-13.md) 第3ラウンド（19行目）と [DEPLOY-GATES.md](/Users/m1/Desktop/securi/securi-oss-audit-v2/DEPLOY-GATES.md) ゲート (a)–(h)。本改訂は W3-175 のブロッカーリストを全ソースから再導出して反映したものです。
- 方法: 読み取り専用の確認のみ（文書、コード、`poc/out/`、`poc/demo/` 成果物、Dockerイメージ一覧、`/tmp` の実行ログとスモーク成果物）。スキャンの新規実行はしていません。
- 注意: 数値とハッシュは改訂時点のスナップショットです。統合時に再確認してください。未検証の項目は検証済みに昇格させず、保留として明記します。

## 検証済みの差分（2026-12-13 深夜）

1. **同意の診断経路への接続が完了した。閉包は41モジュール、S7は12/12。** `poc/src/web-audit.mjs` は同意ウォッチの開始時検証（301–308行目）、実行中の再検証（`assertConsent`）、`finally` での停止（604行目）を持ち、合成は `combineSignals` 経由です。`poc/deploy/cloud-run/Dockerfile.basic:9` のCOPYに `web-consent-watch.mjs` と `web-consent.mjs` が含まれ（`rebuild5` ビルドログで確認）、ステージ済みエンジンのマニフェスト（`/tmp/securi-staged-engine-20261213/engine-manifest.json`、全50ファイル）は `.mjs` が41個です。第3ラウンド草案の「2テスト未解決」（S7閉包テストとLab取消し中断テスト）は、このCOPY修正により解消しました。S7スイートは W3-175 で12/12と報告されています。同意の424ゲートは W3-175 の報告では完了扱いですが、現行ツリーの `poc/src`・`bin`・`tools`・`test` にリテラル `424` は見つからなかったため、統合時に根拠箇所（ファイルと行）を付す必要があります（下記のチェックリスト参照）。

2. **review2の再レビューは全件FIXED。N3a・N3b（172）とN4（171）も修正・検証済み。** 根拠: [REVIEW2-FIX-CHECK.md](/Users/m1/Desktop/securi/securi-oss-audit-v2/REVIEW2-FIX-CHECK.md)（21:07 JST時点）。対象4件はいずれもFIXEDです（ライフサイクル空虚カバレッジ19/19、射影プロトタイプ分類10/10、ブリッジ完全性・タイムアウト・深刻度15/15＋アダプタ9/9、コンバータ逆方向検証21/21）。同書が挙げた軽微な新規エッジ2件と隣接問題1件は、その後の修正で解消しています。N3a（大文字小文字で偽陰性になる抽出再フィルタ）は `normalizeDomain` による両側小文字化で修正済み（`poc/src/web-check-bridge.mts:560,575`）。N3b（`timeoutMs: 0.5` が床関数で0になる）は整数検証の厳格化で修正済み（同164–170行目、0.5は `TypeError` になります）。N4（プロトタイプ名の信頼度キーを素通しするパーサ）は `Object.hasOwn` ガードで修正済み（`poc/src/web-types.mts:402-403`）。ただし射影については後述の未解決（W3-137）があるため、21:07時点のFIXED判定と最新の中断実行の両方を併記します。

3. **ZAPのライブ実行は12件・約50秒（修正前草案の「14件」は誤り）。** ラッパー `poc/tools/lab/zap-baseline-wrapper.py` 経由の実行が `poc/out/zap-live-20261213T210608/zap-report.json` に安定保存されています（ZAP 2.17.1、対象 `http://127.0.0.1:3000`）。3アラート型のインスタンス合計は12件です（CSPヘッダーなし4件、クロスドメイン設定ミス3件、モダンWebアプリケーション5件）。正規化ブリッジでは12件が全て候補（推定）所見になりました。第3ラウンドの「LabでのZAP実行確認は W3-108 で保留」は解消しました。根拠: [BENCHMARK.md](/Users/m1/Desktop/securi/securi-oss-audit-v2/BENCHMARK.md) §14。

4. **Juice Shopの拡張候補は確定2/5・候補込み5/5。** 対象は `poc/out/passive-juice-20261213/` の受動プリミティブ実行（§10）と、その3件の未検出（`/ftp` 配信、security.txtのCSA F advisories、`main.js` のテスト資格情報ペア）を候補所見として追加した拡張実行（§13）です。確定系列は TP=2/FP=0/FN=3（F1 0.571）のまま変わらず、候補を加えた結合系列では5件全てが対象・カテゴリ・深刻度の完全一致で検出されます（TP=5/FP=0、部分一致0件）。確定化への昇格は行っていません（凍結した候補表面と本システムの信頼度規約に従うため）。根拠: [BENCHMARK.md](/Users/m1/Desktop/securi/securi-oss-audit-v2/BENCHMARK.md) §10・§13。

5. **合成ループバックベンチの実測（P=1.000、R=0.444、F1=0.615、TP=8）。** これは第3ラウンド草案の数値と一致し、正しいことを再確認しました。同じ合成フィクスチャを `127.0.0.1` の実HTTPで配信し、本番の受動・HTML・詳細チェックで採点した結果、全体のマイクロ集計は TP=8、FP=0、FN=10、TN=22（n=40）です。写像可能な8カテゴリだけでは全て1.000です。合成フィクスチャの結果であり、実サイトやJuice Shopの推定値ではありません。根拠: [BENCHMARK.md](/Users/m1/Desktop/securi/securi-oss-audit-v2/BENCHMARK.md) §9。

6. **PDFのToUnicodeが `uni=yes` になった（W3-79のうち抽出側のみ完了）。デモPDFは127,978バイト、SHA e127d240…。** 手書きPDFのライター `buildPdf`（`poc/src/web-report.mjs`）がオブジェクト7として `/ToUnicode` CMapを出力し、F1フォントが `/ToUnicode 7 0 R` を参照します。写像は `pdfToUnicodeCMap` による恒等写像で、`bfchar` は100件ずつに分割されます。検証はPoppler（`pdffonts` で `uni=yes`、`pdftotext -layout` で日本語の完全一致）と `pypdf` の一致です。BMP外の文字（> 0xFFFF、サロゲートペアの絵文字を含む）はPopplerが4バイトの `bfchar` を拒否するため除外されます。デモ成果物 `poc/demo/report.pdf` は127,978バイト、SHA-256 `e127d2404621d7786c252de1a95e8092da1ac8ce888a9e725e76f97a70365a23` で、ステージ済みエンジンの `demo/report.pdf` およびスモーク取得PDFと一致します。根拠: [PDF-CHECK.md](/Users/m1/Desktop/securi/securi-oss-audit-v2/PDF-CHECK.md) §6。フォント埋め込みは未了です（下記の未解決参照）。

7. **メインガードの閉包が両方向で効くようになった。ガードの横展開は9ファイル。** 対象バイナリの `isMainModule` は入口（`process.argv[1]`）とモジュール側（`import.meta.url`）の両方を `realpathSync` で解決して比較します（例: `poc/bin/build-portfolio-demo.mjs` の `isMainModule`）。対象テスト `poc/test/main-guard-symlink.test.mjs` が3入口（`dnssec-local.mjs`、`verify-site-sbom.mjs`、`web-reputation-feodo.mjs`）で、直接実行とシンボリックリンク経由の実行では使い方を表示して終了コード2、importしただけではメインが走らないことを確認しています。

8. **診断のtransportに中断競合（abort race）が配線された。** `raceWithAbort`（`poc/src/web-audit.mjs:109`）がステージのPromiseを外部シグナルと競合させ、シグナルを無視するステージでも速やかに止まります。transport呼び出しは `poc/src/web-audit.mjs:314` でこの競合に包まれ、同じ競合がDNS、メール、Web-Check、アセット、クロールにも適用されます。競合に負けた遅延結果は破棄されます。合成は `poc/src/web-abort.mjs` の `combineSignals` です。

9. **Labのnucleiで `-t` 修正が入った。** `poc/tools/lab/nuclei-runner.mjs` は `-templates-directory` フラグを使わず、`-t` にテンプレートディレクトリ（指定がなければ同梱の `tools/nuclei-templates/http` 部分集合）を渡します（239行目。裸の実行や全テンプレート既定を出さない方針は195–197行目のコメント）。対照として、修正前のLab実行は `flag provided but not defined: -templates-directory` で失敗しています（`/tmp/securi-lab-detail-20261213-205025/summary.json`。一時領域のため統合時に成果物を写してください）。

10. **Semgrepが `run-lab` に配線され、Labテストは357件合格した。** `poc/tools/lab/run-lab.mjs` が `runSemgrep` を取り込み（53行目）、`SUPPORTED_TOOLS` に `semgrep` を含み（62行目）、専用ハンドラを持ちます（398行目）。部分集合ログ `/tmp/lab-subset.log` の末尾は `tests 357 / pass 357 / fail 0` です。ただしSemgrepバイナリ自体は未導入のままです（基準: [LAB-BINARIES.md](/Users/m1/Desktop/securi/securi-oss-audit-v2/LAB-BINARIES.md) §7）。配線の完了であり、実行時の通過ではありません。ライセンスと規則の判断も未完了です。

11. **CORSのワイルドカードは候補（candidate）層になった。** `wildcardCorsFinding`（`poc/src/web-detailed-response.mjs`、利用側は136行目）は `Access-Control-Allow-Origin: *` を `status: review`、`confidence: candidate`、`candidateOnly: true`、`confirmedVulnerability: false` の候補所見として記録します。深刻度は資格情報許可（`Access-Control-Allow-Credentials: true`）があるときだけ `high`、なければ `info` です。確定所見にはなりません。これは [BENCHMARK.md](/Users/m1/Desktop/securi/securi-oss-audit-v2/BENCHMARK.md) §11 で `JS-CORS-001` がFNになる理由と表裏です（`declared-cors` は存在のみを報告し、`CHECK_TO_CATEGORY` に候補の入口はありません）。

12. **詳細Lab実行の内訳が確定した（nuclei 284秒、WapitiのSQLi）。** 実行 `poc/out/detail-127.0.0.1_3000_-20261213-205431-7c7c` の `timings.json` で、nuclei 3.11.1 は283,984ms（約284秒、exit 0）、Wapiti 3.2.3 は3,620msです。`findings.json` の12件（候補12件）のうち非infoは2件で、WapitiのSQL Injection（critical、`/rest/products/search` の `q`、DBMSはSQLite）とCSP設定（low、対象 `/`）です。採点は [BENCHMARK.md](/Users/m1/Desktop/securi/securi-oss-audit-v2/BENCHMARK.md) §12 にあります。SQLiは受動の主項目5件の外（Track L）であり、主系列のFPは分母の人工物です。

13. **イメージは rebuild5（basic）と staged5／staged4（engine）がビルド・スモーク済み。ステージ済みの正準モジュール数は41。** `docker images` に `securi-poc-basic:rebuild5-20261213-amd64`（`4e153a5e618f`）、`securi-engine:staged5-20261213-amd64`（`b8a671247d0d`）、`securi-engine:staged4-20261213-amd64`（`9cc8220cf52b`）が存在します。スモークは `/tmp/securi-smoke-rebuild5.sh`、`/tmp/securi-smoke-engine-staged4.sh`、`/tmp/securi-smoke-engine-staged5.sh` で実施され、取得したレポートPDF（`/tmp/smoke4-report.pdf`、`/tmp/smoke5-report.pdf`）は127,978バイトで、smoke5のSHAがデモPDFと一致します（項目6参照）。ステージ済みエンジンの `.mjs` は41個が正準値です（項目1参照。第3ラウンド草案の「39か41か」は解消しました）。本番イメージは引き続き `securi-portfolio:sakura-display-crawl3` で、本番反映は未実施です。根拠: [IMAGE-INVENTORY.md](/Users/m1/Desktop/securi/securi-oss-audit-v2/IMAGE-INVENTORY.md)（21:10 JSTスナップショット。staged5はその後のビルドです）。

14. **Retire検査の失敗時ソフト化（softening）が完了した。** `poc/src/web-advisories.mjs` の検査側（`repositoryIndex`／`retireIndex`、288行目のコメント参照）は、不正な投影を例外ではなくnullインデックスに写像し、同一性でWeakMapにキャッシュします。準備側の `prepareRetireCatalog` はフェイルクローズのままです（「prepareRetireCatalog stays fail-closed; only inspection is softened」）。KEV検査も同様の失敗時ソフト化です（853行目）。

15. **TypeScript移行の進捗は39–42／73（再集計待ち）。** 文書基準は `poc/TYPESCRIPT.md` の38 `.mts`／35 `.mjs` のみ（52%）で、21:09 JSTスナップショットの実測は39 `.mts`／34 `.mjs` のみの73ファイルでした（`web-abort` の双子がその間に入ったため）。その後も並行して移行が入っており、正確な単一数値は W3-194 の再集計待ちです。本草案では範囲「39–42／73」としてのみ記載し、単一の数値を断定しません。根拠: [TS-NEXT.md](/Users/m1/Desktop/securi/securi-oss-audit-v2/TS-NEXT.md)。

## 未解決（UNRESOLVED）

- **中断された射影テストの2件失敗（W3-137）が未解決。** review2時点（21:07 JST）では `web-mode-projection` は10/10でFIXEDと判定されました（項目2）。しかしその後の中断された実行では射影系の失敗が2件報告されており、切り分けが未完了です。静止した状態での再実行（下記の W3-191）で確定するまで、本項目は未解決としてください。FIXED判定を覆す確定情報ではありませんが、クリーンな証拠としても扱えません。
- **全体スイートの静止再実行（W3-191）が未実施。** 残っている全体ログ（`/tmp/full-after.txt` はfail 2、`/tmp/full-after2.txt` はfail 1でtests 1523、Lab側 `/tmp/lab-suite-24953.log` はtests 335でfail 1）は、全て同意COPY修正（項目1）より前のスナップショットです。旧ログの失敗（S7閉包テストのCOPY漏れ、Labの取消し中断テストの `'aborted' !== 'ok'`）は修正後の現行ツリーでは再実行されていません。静止状態での全体再実行が揃うまで、スイートはクリーンな証拠として扱えません。旧草案の「6件失敗の保留」はこの1項目に置き換えます。
- **testssl 121件の成果物が特定できていない。** 数値は深夜差分の報告値です。実行側は `poc/tools/lab/testssl-runner.mjs` です。草案作成時点では、121件を示す成果物パスを監査文書内に特定できませんでした。統合前に実行成果物（JSON出力の場所と対象URL）を添付してください。
- **競合他社との同等性は未証明（UNPROVEN）。** Mediowl向けの実行もcoremeo-check向けの実行も行われておらず、提出の承認も標的サイトもありません。付録CのSecuri単独の基準値は同等性を証明しません。根拠: [PARITY-PROTOCOL.md](/Users/m1/Desktop/securi/securi-oss-audit-v2/PARITY-PROTOCOL.md) 付録C.4 と [DEPLOY-GATES.md](/Users/m1/Desktop/securi/securi-oss-audit-v2/DEPLOY-GATES.md) ゲート (g)。
- **フォント埋め込みはライセンスで止まっている。** `/ToUnicode` は抽出と検索だけを直し、グリフを埋め込みません。F1は定義済みCIDフォントのままで `/FontFile*` はありません。埋め込みと部分集合化の判断（ライセンス含む）は人の所有物として残ります。根拠: [PDF-CHECK.md](/Users/m1/Desktop/securi/securi-oss-audit-v2/PDF-CHECK.md) §6の範囲制限と§5の1項目目。
- **失効検証は休止中のまま（設計のみ完了）。** `web-revocation.mjs` には本番の呼び出し元が無く、オフラインCRL配線の設計（アダプタ、失敗時閉鎖のマージ、テスト計画）だけが [REVOCATION-WIRING.md](/Users/m1/Desktop/securi/securi-oss-audit-v2/REVOCATION-WIRING.md) にあります。実装は未了です。
- **デプロイの不整合 M1–M10 が未解決。** ポート既定のずれ（M1・M2）、Web-Checkの未配線（M3)、非root・メモリ制限の欠落（M4・M5）、ヘルスチェックとEXPOSEの欠落（M6・M7）、`MemoryMax` の意味論（M8）、エラーメッセージの誤記（M9)、composeのポート固定（M10）です。根拠: [DEPLOY-CONSISTENCY.md](/Users/m1/Desktop/securi/securi-oss-audit-v2/DEPLOY-CONSISTENCY.md)。
- **承認は全て保留中。** [DEPLOY-GATES.md](/Users/m1/Desktop/securi/securi-oss-audit-v2/DEPLOY-GATES.md) のチェックリスト (a)–(h) は1件も承認されていません。すなわち、Git初期化と初回push、本番反映、テスト鍵の削除、Basic認証の強化、ルートLICENSEの決定、レポート設計の承認、競合他社への提出、旧Artifact Registryの処分は全て未承認です。第4ラウンドの差分は承認を意味しません。

## 第3ラウンドからの置き換え（統合時の注意）

- W3-79の「ToUnicodeは未出力（IN-FLIGHT）」は、`uni=yes` の完了に置き換えます。埋め込みの未解決は残ります。
- I37の「診断経路への同意参照なし（IN-FLIGHT）」と前草案の「2テスト未解決」は、配線完了・閉包41・S7 12/12に置き換えます（ただし424の根拠箇所の添付と静止再実行は残ります）。
- ZAPの「Lab実行は W3-108 で保留」は、ライブラッパー実行12件・約50秒に置き換えます。件数14は誤りです（成果物は `poc/out/zap-live-20261213T210608/` に安定保存済み）。
- review2の「再レビューの判定は文書内にまだありません」は、全件FIXED（＋N3a・N3b・N4の修正検証済み）に置き換えます。射影のW3-137の2件失敗は未解決として併記します。
- ステージ済みエンジンの「39か41か」は41に確定しました（39は同意モジュール追加前のstaged2時点の値）。
- Semgrepの「バイナリ未導入」は維持します。ただし `run-lab` への配線とLabテスト357件合格を追記します。
- 旧草案の「6件失敗の保留」は、W3-137（射影2件）とW3-191（静止再実行）に置き換えます。
- 承認待ちの節と第3ラウンドの「すべて BLOCKED-APPROVAL」はそのまま維持します。

## 統合前チェックリスト

証拠が揃った項目は閉じ、残りは保留として正直に残します。

- [x] ZAP成果物を安定した場所へ写す — 完了。`poc/out/zap-live-20261213T210608/zap-report.json`（3アラート型・12インスタンス）を確認しました。
- [x] ステージ済みエンジンのモジュール数を数え直す — 完了。正準値は41 `.mjs`（全50ファイル）です。
- [x] review2の再レビュー判定を文書化する — 完了。[REVIEW2-FIX-CHECK.md](/Users/m1/Desktop/securi/securi-oss-audit-v2/REVIEW2-FIX-CHECK.md) に全件FIXEDが記録されています（N3a・N3b・N4の修正は現行コードでも確認済み）。
- [x] 同意のS7閉包テスト（COPY漏れ）を解消する — 完了。`Dockerfile.basic:9` に両モジュールが含まれ、S7は12/12と報告されています。
- [ ] 同意の424ゲートの根拠箇所（ファイル・行）を特定して添付する。現行ツリーにリテラル `424` は見つかっていません。
- [ ] 失敗したnuclei実行のサマリー（`/tmp/securi-lab-detail-20261213-205025/summary.json`）を安定した場所へ写す。
- [ ] testssl 121件の成果物パスと対象を特定して添付する。
- [ ] 中断された射影テストの2件失敗（W3-137）の失敗テスト名一覧を添付する。
- [ ] 全体スイートの静止再実行（W3-191）を実施し、結果を添付する（Labの取消し中断テストの現行状態もここで確定します）。
- [ ] TypeScript移行数を再集計する（W3-194）。確定するまで「39–42／73」の範囲表記のままにします。
