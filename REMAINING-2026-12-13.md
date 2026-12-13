# 残タスク一覧（2026-12-13 再検証済み）

このファイルは、残作業の洗い出しを元データで再検証した結果です。
検証日: 2026-12-13。再検証は読み取り専用コマンドで行いました。

## 再検証で確認した事実

- ローカル `main` のみに6件あります（`git log origin/main..main` で6件）。
- `main` に対して未マージは11本です（`git branch --no-merged main` で11本）。
- Phase2の資産配線はローカルツリーで接続済みです（DONE-VERIFIED）。`web-audit.mjs` が資産を取得し診断へ組み入れます（根拠: `securi-oss-audit-v2/REMAINING-DELTA.md` 1。本番反映は BLOCKED-APPROVAL のまま）。
- 本番 `securi.aigent-works.com` は未認証で401を返します（直接確認）。
- 本番イメージは `securi-portfolio:sakura-display-crawl3` です（RESUME.md:328）。
- Phase2は本番未反映です（RESUME.md:335）。
- 親テーマの保全コミット対象118ファイルがステージ済みです。
- `securi/` の複写はM1 Desktopへ完了しています（25,431ファイル、ハッシュ一致）。
- 本ファイルへの統合根拠は `securi-oss-audit-v2/REMAINING-DELTA.md`（8件）と `securi-oss-audit-v2/WAVE1-DELTA.md`（28件）です。分類は両deltaの8クラスを使います。テスト数はdeltaに記録された値だけを引用し、新規に数え上げません。
- 第2ラウンド（2026-12-13、読み取り専用で再確認）で次を確認しました。スキーマP0（`web-types`）、Labバイナリの復旧（trivy 0.77.0、nuclei v3.11.1、wapiti 3.2.3のvenv）、Semgrep変換のMEDIUM対応と実行側ゲート、Trivy実行側の厳格化、I37のLab側配線、射影3点の再生成、PDFリンク注釈の実装、renderのOSS表の再適用です。根拠は `securi-oss-audit-v2/KEV-EOL.md`、`securi-oss-audit-v2/LAB-BINARIES.md`、`securi-oss-audit-v2/DEPLOY-GATES.md` です。第2ラウンドで実行した確認は対象テストファイルの実行のみで、スキャンは実行していません。承認項目は第1ラウンドのまま BLOCKED-APPROVAL です。
- `LAB-BINARIES.md` は復旧前の基準記録です。trivyとnucleiは同書では「PATHにない」となっていますが、第2ラウンドの直接確認では両方ともPATHにあり版表示もできました。射影については `KEV-EOL.md` §2の「不在」は古くなりましたが、同書§4の `LICENSE-CISA-KEV.txt` 不在（配置上のブロッカー）は第2ラウンドでも解消していません。
- 第3ラウンド（2026-12-13、文書のみの統合）で次を反映しました。KEVライセンスの同梱と射影3点の配置と `stage-engine` 合格、Trivyの端末間（e2e）確認、ZAP 2.17.1の復旧（Lab実行は W3-108 で保留）、I36のLab側中断配線と I37のLab側配線、スキーマP0の変換器とLab結果への `diagnosticFindings`、P1射影の配線とレポート件数、web-checkブリッジの第1・第2段の配線（環境変数で既定オフ）、PDF注釈とデモ再生成、S7の `diagnose-shared` 許可リスト化、内部診断の出力先ディレクトリ修正、Semgrepの修正とブリッジです。根拠は `securi-oss-audit-v2/KEV-LICENSE-SOURCE.md`、`securi-oss-audit-v2/KEV-EOL.md`、`securi-oss-audit-v2/LAB-BINARIES.md`、`securi-oss-audit-v2/WEBCHECK-WIRING.md`、`securi-oss-audit-v2/PDF-CHECK.md`、`securi-oss-audit-v2/DEPLOY-GATES.md` です。ただし `KEV-EOL.md`、`LAB-BINARIES.md` の要約表、`PDF-CHECK.md`、`WEBCHECK-WIRING.md`、`KEV-LICENSE-SOURCE.md` はいずれも修正前の基準記録であり、本文中の「不在」「未配線」などの記述は部分的に古くなっています（各所で注記します）。作業中（IN-FLIGHT、完了ではありません）: 同意の診断経路への接続 W3-111、診断側の中断の完全配線 W3-96、PDFのToUnicode W3-79、Juice Shopの採点 W3-104/W3-107 です。承認項目は第3ラウンドでもすべて BLOCKED-APPROVAL のままです。KEVテキストの同梱はローカルツリーへの配置完了を指し、本番反映・Git初期化・pushの承認を意味しません。

## A. ブロッカー（先に解消するもの）

- [ ] 保全コミットの文章検査エラー2,142件を解消する。内訳は監査文書が中心です（上位: `20-design-consistency-audit.md` 760件、`missing-info.md` 224件、`03-technical-audit.md` 147件）。自動修正するか、文書を対象から外すか決めます。
- [ ] 保全コミットとwipブランチへのpushを行う（未実施。現在はステージ済みのみ）。
- [ ] M1で再生成物を作り直す。転送から除外した物です（`node_modules`、Trivy DB約1.9GB、Python venv約195MB）。うちTrivyのキャッシュ解決先一本化は DONE-VERIFIED（`TRIVY_CACHE_DIR`、なければ `~/.cache/trivy`。根拠: REMAINING-DELTA.md 4）、生成物と秘密の扱いとvendored再取得は CONFIG-FIXED（`.gitignore` と `tools/fetch-vendored.sh`、根拠: 同7）です。Trivyバイナリは復旧済みです（Homebrew版0.77.0で版表示を確認。基準は `securi-oss-audit-v2/LAB-BINARIES.md` §8）。DBキャッシュは既存の1.9GBを使う前提です（同§8）。第3ラウンドで、PATH上のTrivy 0.77.0を使った端末間（e2e）の確認が完了したと報告されています。本番への投入や公開フォーム統合は引き続き承認ゲートの対象です（WAVE1-DELTA.md 22、`securi-oss-audit-v2/DEPLOY-GATES.md` (b)）。
- [ ] VPSのSSHホスト鍵を固定値で照合できる状態にする。今回取得した指紋は `SHA256:nzfmwxw9r38vMDWkYphYuqmoyVwsWnLYRhpBVwZ312E` です。

## B. securi Phase2（配線は概ね完了。作業中の項目と本番反映・残りの統合が中心）

- [x] 資産取得の診断配線（I42）。DONE-VERIFIED（ローカルツリーのみ、`web-audit.mjs:303`-`:325` で取得して `:364` で診断へ組み入れ。根拠: REMAINING-DELTA.md 1）。
- [x] 資産取得の上限の引数化（I41）と截断検査（I44）。DONE-VERIFIED（詳細モードのみ、公開側4件と1MiB、同一ホスト側8件と2MiB、`web-audit.mjs:66`。截断検査は `web-assets.mts:364`。根拠: REMAINING-DELTA.md 1）。
- [x] Lab出力の正規化橋渡し（I38）。`poc/tools/lab/lab-normalize-bridge.mjs` が存在します（根拠: WAVE1-DELTA.md 冒頭の除外一覧）。
- [x] 中断配管のコア（I36）。DONE-CODE（`web-abort.mjs` と実行側のシグナル対応が存在。根拠: WAVE1-DELTA.md 13）。
- [x] 中断のLab側配線（I36、Lab側）。DONE-VERIFIED（第3ラウンドで報告。`run-lab.mjs` が外部シグナルを各ツールへ渡し、中断時は `aborted` として集約して後続ツールを止めます。Labテスト354件の合格が報告されています。対象テストは `poc/test/lab-abort.test.mjs` を含むLab一式です）。
  - [ ] 中断の診断側の完全配線（I36残り、W3-96）。IN-FLIGHT（作業中、完了ではありません）。`web-audit.mjs` にはシグナル競合の配線が入りましたが、`modes.mjs` 側の配線と全体の通し確認が残ります（根拠: WAVE1-DELTA.md 13）。
- [x] 同意管理のコア（I37）。台帳と保管側が存在します（根拠: WAVE1-DELTA.md 14）。
- [x] 同意の実行中再検証（I37、Lab側）。DONE-CODE（`poc/tools/lab/consent-watch.mjs` の定期再確認タイマーと、`run-lab.mjs` の接続を確認。開始時検証、ツールごとの再検証、期限切れ時は後続ツールを止める配線があります。第3ラウンドでもLab側配線済みとして報告されています）。
  - [ ] 同意の診断経路への接続（I37残り、W3-111）。IN-FLIGHT（作業中、完了ではありません）。`web-audit.mjs` と `modes.mjs` に同意参照はありません（第3ラウンドで再確認）。診断経路での開始時検証と実行中再確認は未接続です。
- [x] LabランナーのF1/F3修正のコア（I39）。testsslとnucleiの数値上限と、nucleiのポートと資格情報の除去が存在します（根拠: WAVE1-DELTA.md 15）。
  - [ ] Labゲートと共有ポリシーの完了（I39残り）。Lab側nucleiの危険タグ遮断、`shell:false` の明示、testssl共有ポリシーの失敗時遮断、`policy.mjs` の対象分類の参照が残ります（根拠: WAVE1-DELTA.md 15）。
- [ ] 所見型統合（I40）、CMS統合ポリシー（I43）、深刻度表示ヘルパー（I33、ドラフトが隔離ワークツリーに残存）、レポートJSON変換（I35）、項目ラベル辞書（I45）。OPEN（根拠: WAVE1-DELTA.md 16、17、18、19）。
- [ ] 未作成の設計文書9件（A16独立レビュー、A19型安全性監査、A20横断総括、A21反映手順書、A22クロール残課題設計、A23採点v3是正、A24結合テスト設計、A25 Lab共有ポリシー設計、A26資産予算一本化設計）。OPEN（根拠: WAVE1-DELTA.md 26）。
- [x] S7系の失敗修正（コード側）。DONE-CODE（WAVE1-DELTA.md 冒頭で「S7 fix」を未完了から除外済み）。記録済みの全体結果は1155/1156でS7系1件の失敗を切り分け中とします（根拠: REMAINING-DELTA.md 2、`TYPESCRIPT.md:18`）。新規の1156/1156は主張しません。第3ラウンドで、`stage-engine` の許可リストに `bin/diagnose-shared.mjs` が含まれるようになったことが報告されています（共有診断の入口をステージ対象に明示）。全体テストの再実行は下記のまま残ります。
  - [ ] 最終取り込み後の全体テスト再実行。新規の全体結果の記録が必要です（根拠: REMAINING-DELTA.md 2、8）。
- [x] `TYPESCRIPT.md` 数値更新。DOC-UPDATED（旧「3/89」は解消）。記録値は `.mts` 31件と `.mjs` 65件と移行率31/66（47%）で、実測との差異を PARTIAL とします（根拠: REMAINING-DELTA.md 3）。統合時の実測は `.mts` 33件、`.mjs` 68件、テスト75件でした。移行率と末尾のテスト件数の残差異は次回更新で直します。
- [x] 診断スキーマP0。DONE-CODE（第2ラウンドで確認。`poc/src/web-types.mts` と `.mjs` に診断スキーマ版1の型と、外部入力の実行時検証（`parse*` と `is*`）が存在します。対象テスト `poc/test/web-types-schema.test.mjs` は第2ラウンドの実行で全件合格でした）。第3ラウンドで、変換器とLab結果への受け入れが加わりました。`web-diagnostic-convert.mts` が既存結果を診断スキーマ形へ変換し、`web-lab-result.mts` が任意欄 `diagnosticFindings` を検証して保持します（対象テストは `poc/test/web-diagnostic-convert.test.mjs` と `poc/test/web-lab-result.test.mjs`）。
- [x] P1射影の配線とレポート件数。DONE-CODE（第3ラウンドで報告。`web-mode-projection.mts` の非破壊的な表示射影が配線され、レポート側に件数行と射影行が表示されます。根拠: `poc/src/web-report.mjs` の `countsLine` と `modeProjectionLine`、`poc/src/render.mjs` の等級別件数。対象テストは `poc/test/web-mode-projection.test.mjs`）。
- [x] 射影とKEVライセンスの配置。DONE-VERIFIED（ローカルツリーのみ。第3ラウンドで、射影3点（`kev-projection.json`、`retire-projection.json`、`eol-projection.json`）と `LICENSE-Retire.md`・`NOTICE-Retire.md`・`LICENSE-endoflife.date.txt` が `poc/data/` に配置され、CISA KEVのCC0本文 `LICENSE-CISA-KEV.txt` が同梱されました。`stage-engine` の合格が報告されています。根拠: `securi-oss-audit-v2/KEV-LICENSE-SOURCE.md`（公式カタログからリンクされた `cisa.gov` の `license.txt` が正本。取得7,592バイトの本文と一致）、`securi-oss-audit-v2/KEV-EOL.md` §1・§3（必須ファイル一覧と再生成手順）、`securi-oss-audit-v2/DEPLOY-GATES.md` (e)。注記: `KEV-EOL.md` と `KEV-LICENSE-SOURCE.md` は同梱前の基準記録であり、同書中の「不在」「未作成」の記述はこの項目については古くなっています。残りはイメージのビルドと本番反映であり、ゲート (b) と G4 の承認が必要です）。
- [x] Trivyキャッシュの一本化。DONE-VERIFIED（環境変数優先、なければ `~/.cache/trivy`、オフライン固定。根拠: REMAINING-DELTA.md 4）。
- [x] Trivy実行側の厳格化。DONE-CODE（第2ラウンドで確認。Lab側の引数構築でDB更新とポリシー更新を固定で止め、不正な深刻度指定を拒否し、キャッシュ先を実パス基準で許可範囲に閉じます。内部診断側もオフライン固定で、空の出力は「指摘なし」にしません）。第3ラウンドで、内部診断（`runInternal`）の出力先ディレクトリの修正が報告されています（実行前に `tool-outputs` と `tool-logs` を作り、除外対象として `securi,node_modules,.git,out` を渡します。根拠: `poc/src/modes.mjs` の `runInternal`）。
- [ ] Labバイナリの残り。trivy（0.77.0）とnuclei（v3.11.1）はPATHで復旧を確認し、wapitiはvenvで3.2.3を確認しました（基準: `securi-oss-audit-v2/LAB-BINARIES.md` §2、§3、§8。要約表は復旧前のため古くなっています）。ZAPは第3ラウンドで復旧が報告されています（cask版2.17.1とkeg-onlyのOpenJDK 17。根拠: 同§1。診断側（`modes.mjs`）の起動条件は満たしましたが、Labでの実行確認は W3-108 で保留中です。Labの起動経路では `zap-baseline.py` の解決も要ります）。semgrepのバイナリは未導入のままです（同§7）。
- [x] Semgrep変換器とLab実行側。DONE-CODE（正規化の変換器とローカルLab実行側が存在し、変換器のテスト15件と実行側のテスト25件が存在。根拠: REMAINING-DELTA.md 5）。第2ラウンドで、深刻度MEDIUM（WARNING）への対応と、実行ゲート（許可ルート内のみ、ローカル規則のみ、シェルなし実行）を確認しました。第3ラウンドで、変換器の修正とブリッジ側の更新が報告されています。バイナリは未導入で、ライセンスと規則の判断は未完了です（WAVE1-DELTA.md 22、`securi-oss-audit-v2/LAB-BINARIES.md` §7）。
- [x] web-checkの待ち受け（ループバック既定）。CONFIG-FIXED（既定は `127.0.0.1`。根拠: REMAINING-DELTA.md 6）。Docker公開時の明示設定は未決定です（同6の注意書き）。
- [x] web-checkブリッジの診断経路への配線（第1段・第2段）。DONE-CODE（第3ラウンドで報告。`web-audit.mjs` がブリッジを作成して診断チェックへ変換するアダプタ経由で組み入れます。既定では無効で、`PORTFOLIO_WEB_CHECK=1` のときだけ有効になります。根拠: `securi-oss-audit-v2/WEBCHECK-WIRING.md`（配線前の計画記録。「未配線」の記述はこの項目については古くなっています）、`poc/bin/portfolio.mjs` の `PORTFOLIO_WEB_CHECK` 判定。対象テストは `poc/test/web-check-bridge.test.mjs` と `poc/test/web-check-adapter.test.mjs`）。
- [x] `probe.mjs` のDNS固定。`resolve4` と `NONPUBLIC` と `servername` が存在します（根拠: WAVE1-DELTA.md 冒頭の除外一覧）。
- [x] Dockerfileの明示コピー（資産3点を含む、目録コピーなし）。DONE-CODE（静的に整合。最終確認は全体再実行に依存。根拠: REMAINING-DELTA.md 8）。
- [ ] 本番へのPhase2反映（資産配線と手順書A21が前提）。BLOCKED-APPROVAL: 本番反映は未実施で、現行イメージは `securi-portfolio:sakura-display-crawl3` です（根拠: REMAINING-DELTA.md 末尾、WAVE1-DELTA.md 10）。
- [ ] CLI側の残件。レビュー後修正を反映した簡易診断の再実行（根拠: WAVE1-DELTA.md 24）。DNS固定は完了済みです。次2件は第2ラウンドでツリーを確認しました。
- [x] PDFのリンク注釈。DONE-CODE（第2ラウンドで確認。手書きPDF側がページごとに `/Annots` とURIリンク注釈を出力します。根拠: `poc/src/web-report.mjs`。対象テストは未確認のため、表示確認は残ります）。第3ラウンドで、デモ報告書（`poc/demo/report.html` と `report.pdf`）の再生成が報告されています。
  - [ ] PDFのフォント埋め込みとToUnicode（W3-79）。IN-FLIGHT（作業中、完了ではありません）。手書きPDF側に埋め込みフォントはなく、`/ToUnicode` CMapも出力されません（根拠: `securi-oss-audit-v2/PDF-CHECK.md` §1a。注記: 同書の注釈なしの記録は修正前であり、リンク注釈については古くなっています）。
- [ ] Juice Shopの採点（W3-104、W3-107）。IN-FLIGHT（作業中、完了ではありません）。受動確認の出力は残っていますが、採点への組み入れは完了していません。
- [x] renderのOSS表の再適用。DONE-CODE（第2ラウンドで確認。`poc/src/render.mjs` のOSS表が簡易診断と検証環境の両報告書で使われ、対象テスト `poc/test/render.test.mjs` は第2ラウンドの実行で全件合格でした）。

## C. securi運用の未確認・未統合

- [ ] Q6の詳細TLS（testssl自動実行）とリアルタイム失効を統合する（未統合）。
- [ ] 実サイトの署名済みOCSP応答を入手する。中間証明書の失効は未確認です。
- [ ] 鮮度規則（発行から7日以内）の扱いを判断する。YR1 CRLは取得済みですが鮮度条件に合わず未確認です。
- [ ] VPSの自動実行経路（ZAP・Nuclei・Wapiti）とTrivy公開フォーム統合の可否を決める。BLOCKED-APPROVAL: 保留中で、現在の境界はループバック限定のLab利用です（根拠: WAVE1-DELTA.md 9）。Semgrepの変換器とLab実行側は DONE-CODE ですが、ライセンスとバイナリと規則の判断が前提です（同22）。
- [ ] 実機Safariとスクリーンリーダーの確認、Caddy更新実行の観測、ホスト全損からの復元検証、OS更新（更新候補6件）を行う。
- [ ] 精度の同等性を立証する（未立証）。GROUND-TRUTH項目の手作業照合が残ります。
- [ ] 品質目標の未達を扱う（90点目標と初訪問者の5秒理解は未測定。UX/AGY以外の数値は未達）。

## D. 承認待ちとライセンス確認

- [ ] 診断レポート設計（草案）の承認。BLOCKED-APPROVAL: 承認前は実装しません。見込み先資料への等級利用、規則の閾値、「確認できなかったこと」の文言も未確定です（根拠: WAVE1-DELTA.md 1）。この判断が表示の有効化の前提です。
- [ ] 当社規則とHTTP Observatoryの差分の最終判断（現在は暫定決定）。
- [ ] 情報源の利用条件を確認する。BLOCKED-APPROVAL: KEVはCC0と判明して解決済みですが、NVDの公式全文、Niktoの商用とデータベース再公開、PSBLの再配布、FeodoとCarpathianの取得条件、GHSAの取り込み方針が残ります（根拠: WAVE1-DELTA.md 3）。KEVのCC0本文ファイル `LICENSE-CISA-KEV.txt` は第3ラウンドで同梱されました（根拠: `securi-oss-audit-v2/KEV-LICENSE-SOURCE.md`、`securi-oss-audit-v2/DEPLOY-GATES.md` (e1)）。ただし `feeds`・`engine` イメージのビルドと本番反映はゲート (b) と G4 の承認待ちであり、Securi自体の根のLICENSEの決定（ゲート (e2)）も未了です。この項目の残りの承認はまだありません。
- [ ] Homebrew cask記録の修正とDocker特権ヘルパーへの管理者対応、Docker商用ライセンス適用確認（人が実行）。
- [ ] DKIMセレクタ登録（管理者待ち）。
- [ ] テスト用秘密鍵の残置物の削除。BLOCKED-APPROVAL: 人が実行します。対象ファイルが現ツリーに残存します（根拠: WAVE1-DELTA.md 6）。
- [ ] 現行Basic認証パスワードの強化。BLOCKED-APPROVAL: 推測されやすく未変更です（根拠: WAVE1-DELTA.md 7）。

## E. 親テーマ統合（origin/main基準）

- [ ] `origin/main` から新規統合ブランチと専用worktreeを作る（現在の汚い作業ツリーには触れません）。
- [ ] ローカル `main` 固有の障害対応2件（`a13db4dd`、`2cea95ef`）を検証してから採用する。採用前に終了コードの不整合1件とwp-cli引数仕様の未検証1件を解消します。
- [ ] sync系4件（`d5e5b89b`、`6ce4b1ca`、`3b4389b3`、`21ddaa12`）は取り込みません。内容はoriginに既にあります。
- [ ] 未コミット差分は必要な分だけ段階的に統合します。順序はテスト基盤→画像パス→障害対応→文言SEO→フォーム堅牢化→記事→デザイン統合（最後）です。
- [ ] 上書き禁止33件を維持します。wip側の `deploy.yml` 草案は戻しません。originの `deploy-controlled.yml` を正とします。
- [ ] 競合予想33件を個別に解決します（protected pathsのうち相違する10件が中心）。
- [ ] 未マージの `release/*` 等11本の処分を決めます（`ci/capture-approved-nav`、`release/design-only-p95sr6`、`release/diagnosis-data-notice-only`、`release/diagnosis-syntax-only`、`release/fee-faq-resume-only`、`release/full-preserve-live`、`release/intern-wage-only`、`release/public-route-design-only`、`release/verified-copy-only`、`release/verified-navigation-only`、`release/verified-page-design-only`）。
- [ ] デザイン統合の未検証を解消します（全面統一・実機操作・フォーム送信は未完了または未検証）。
- [ ] マージ済み6本のブランチ残存を整理します（削除は別承認）。

## F. 文書の是正

- [ ] [README.md](/Users/admin/Desktop/president/projects/aigent-ace-theme/securi/README.md) の冒頭宣言と状態表を現行実装に合わせます。OPEN: 「独自実装はしない」「testssl未導入」などの陳腐化が残ります（根拠: WAVE1-DELTA.md 27）。
- [ ] [RESUME.md](/Users/admin/Desktop/president/projects/aigent-ace-theme/securi/RESUME.md) の冒頭（Cloud Run時代）を履歴として明記し、現行参照は末尾に寄せます。
- [ ] `poc/README.md` 冒頭のCloud Run正規URLを、さくらVPSの正規URLへ直します。OPEN（根拠: WAVE1-DELTA.md 27）。

## G. 分離した旧Cloud Run / GCP始末（現行タスクに混ぜない）

- [ ] Artifact Registry約664MB（8パッケージ・74版）の削除要否を判断します。
- [ ] 停止中ジョブ定義、予算と支出上限設定の要否を判断します。
- [ ] 最終実請求額を確認します（未確認）。

## 承認待ち（実行前に確認するもの）

- [ ] 新規worktreeと統合ブランチの作成
- [ ] 障害対応2件の採用可否
- [ ] 未コミット差分の統合範囲（保全コミット118ファイルの是非を含む）
- [ ] コミット、push、PRマージ。BLOCKED-APPROVAL: GitとGitHubの初期化とpushは未実施で、入れ子チェックアウト8件の扱いも未決定です（根拠: WAVE1-DELTA.md 12）。
- [ ] 本番反映（上記とは別に確認します）。BLOCKED-APPROVAL: Phase2の本番反映には別承認が必要です（根拠: WAVE1-DELTA.md 10）。

## 洗い出しとして完了したこと

- 残タスクの抽出と優先順位付けは完了しています。
- 本番VPSの実稼働は直接確認済みで、期待イメージと一致しています。
- `securi/` のM1 Desktopへの複写と検証は完了しています。
- 未実施なのは統合・コミット・push・本番反映です。

## 第4ラウンド（2026-12-13 深夜追記・読み取り専用で再確認）

この節は追記専用です。第3ラウンドまでの本文は書き換えていません。根拠は改訂草案 `securi-oss-audit-v2/REMAINING-ROUND4-DRAFT.md`（W3-195で改訂）と、草案以降の更新報告です。本統合では冒頭の3検証（同意COPY、ステージ済み41モジュール、デモPDF）と追記3件（W3-137の閉包、TypeScript 42/73、M1・M2・M9のツリー内修正）を実物で再確認しました。残りの差分項目は改訂草案の再導出結果を転記しています。新規スキャンは実行していません。承認項目 (a)–(h) と競合他社との同等性（未証明）は第4ラウンドでも変わりません。

### 検証済みの差分（第4ラウンド）

1. **同意の診断経路への接続が完了し、閉包は41モジュール、S7は12/12です。** `poc/src/web-audit.mjs` は同意ウォッチの開始時検証、実行中の再検証（`assertConsent`）、`finally` での停止を持ちます。`poc/deploy/cloud-run/Dockerfile.basic` の `src` へのCOPYに `web-consent-watch.mjs` と `web-consent.mjs` が含まれます（統合時に実物で確認。草案の「9行目」は執筆後のM1・M3向けヘッダー追加でずれ、本統合時点では16行目です）。ステージ済みエンジン `/tmp/securi-staged-engine-20261213/engine-manifest.json` は全50ファイルで `.mjs` は41個（`src` 39個と `bin` 2個）でした。第3ラウンド草案の「2テスト未解決」はこのCOPY修正で解消し、S7スイートは W3-175 で12/12と報告されています。同意の424ゲートは完了扱いの報告ですが、現行ツリーにリテラル `424` は見つかっていないため、根拠箇所（ファイルと行）の添付が残ります。
2. **review2の再レビューは全件FIXEDです。N3a・N3b（W3-172）とN4（W3-171）も修正・検証済みです。** 根拠は `securi-oss-audit-v2/REVIEW2-FIX-CHECK.md`（21:07 JST時点）です。対象4件はいずれもFIXEDです（ライフサイクル空虚カバレッジ19/19、射影プロトタイプ分類10/10、ブリッジ完全性・タイムアウト・深刻度15/15とアダプタ9/9、コンバータ逆方向検証21/21）。N3aは `normalizeDomain` による両側小文字化（`poc/src/web-check-bridge.mts:560,575`）、N3bは整数検証の厳格化（同164–170行目、0.5は `TypeError`）、N4は `Object.hasOwn` ガード（`poc/src/web-types.mts:402-403`）で修正済みです（草案時点の行番号です）。
3. **中断された射影テストの2件失敗（W3-137）は閉包しました（草案の「未解決」を置き換えます）。** W3-200で85/85、W3-193で診断側の検証が報告されています。本統合時の対象再実行でも、`poc/test/web-mode-projection.test.mjs` は14/14合格（中断時の簡易・詳細・事前中断の3ケースを含む）で、`web-diagnostic-convert` と `web-audit` 系は64/64合格でした。全スイートの静止再実行（W3-191）は下記のとおり未完了であり、この閉包は対象テストの証拠に基づきます。
4. **ZAPのライブ実行は12件・約50秒です。** ラッパー `poc/tools/lab/zap-baseline-wrapper.py` 経由の実行が `poc/out/zap-live-20261213T210608/zap-report.json` に安定保存されています（ZAP 2.17.1、対象 `http://127.0.0.1:3000`、3アラート型のインスタンス合計12件）。正規化ブリッジでは12件が全て候補所見になりました。第3ラウンドの「LabでのZAP実行確認は W3-108 で保留」は解消しました（草案の旧「14件」は誤りです）。根拠は `securi-oss-audit-v2/BENCHMARK.md` §14です。
5. **Juice Shopの拡張候補は確定2/5・候補込み5/5です。** 確定系列は TP=2/FP=0/FN=3（F1 0.571）のまま変わりません。候補を加えた結合系列では5件全てが完全一致で検出されます（TP=5/FP=0）。確定化への昇格は行っていません。根拠は `securi-oss-audit-v2/BENCHMARK.md` §10・§13です。
6. **合成ループバックベンチの実測は P=1.000、R=0.444、F1=0.615、TP=8です。** 全体のマイクロ集計は TP=8、FP=0、FN=10、TN=22（n=40）です。合成フィクスチャの結果であり、実サイトやJuice Shopの推定値ではありません。根拠は `securi-oss-audit-v2/BENCHMARK.md` §9です。
7. **PDFのToUnicodeが `uni=yes` になりました（W3-79のうち抽出側のみ完了）。** デモ成果物 `poc/demo/report.pdf` は127,978バイト、SHA-256 `e127d2404621d7786c252de1a95e8092da1ac8ce888a9e725e76f97a70365a23` であり、本統合時に実ファイルとステージ済みコピーの両方で一致を確認しました。フォント埋め込みは未了です（下記の未解決参照）。根拠は `securi-oss-audit-v2/PDF-CHECK.md` §6です。
8. **メインガードの閉包が両方向で効くようになりました。** 対象バイナリの `isMainModule` は入口とモジュール側の両方を `realpathSync` で解決して比較します。対象テスト `poc/test/main-guard-symlink.test.mjs` が3入口で、直接実行とシンボリックリンク経由では使い方を表示して終了コード2、importしただけではメインが走らないことを確認しています（草案転記）。
9. **診断のtransportに中断競合（abort race）が配線されました。** 草案時点では `raceWithAbort`（`poc/src/web-audit.mjs:109`）がステージのPromiseを外部シグナルと競合させ、transport呼び出し（同314行目）を含む各ステージに同じ競合が適用されます。合成は `poc/src/web-abort.mjs` の `combineSignals` です（草案転記。行番号は草案時点のスナップショットです）。
10. **Labのnucleiで `-t` 修正が入りました。** `poc/tools/lab/nuclei-runner.mjs` は `-templates-directory` フラグを使わず、`-t` にテンプレートディレクトリを渡します（草案時点239行目）。修正前の実行は `flag provided but not defined: -templates-directory` で失敗しています（`/tmp/securi-lab-detail-20261213-205025/summary.json`。一時領域のため安定した場所への写しが残ります）。
11. **Semgrepが `run-lab` に配線され、Labテストは357件合格しました。** バイナリ自体は未導入のままです（基準は `securi-oss-audit-v2/LAB-BINARIES.md` §7）。配線の完了であり、実行時の通過ではありません。ライセンスと規則の判断も未完了です（草案転記）。
12. **CORSのワイルドカードは候補層になりました。** `wildcardCorsFinding`（`poc/src/web-detailed-response.mjs`）は `Access-Control-Allow-Origin: *` を候補所見として記録します。確定所見にはなりません（草案転記。根拠は `securi-oss-audit-v2/BENCHMARK.md` §11です）。
13. **詳細Lab実行の内訳が確定しました。** nuclei 3.11.1 は約284秒で終了し、Wapiti 3.2.3 のSQL Injection（critical）とCSP設定（low）が非infoの2件です。採点は `securi-oss-audit-v2/BENCHMARK.md` §12にあります（草案転記）。
14. **イメージは rebuild5（basic）と staged5／staged4（engine）がビルド・スモーク済みです。** ステージ済みの正準モジュール数は41です（項目1で実物確認済み）。本番イメージは引き続き `securi-portfolio:sakura-display-crawl3` で、本番反映は未実施です（草案転記。根拠は `securi-oss-audit-v2/IMAGE-INVENTORY.md` です）。
15. **Retire検査の失敗時ソフト化が完了しました。** 検査側は不正な投影を例外ではなくnullインデックスに写像します。準備側の `prepareRetireCatalog` はフェイルクローズのままです（草案転記）。
16. **TypeScript移行は42/73です（草案の範囲表記「39–42／73」を置き換えます）。** 本統合時に `poc/src` を再帰集計し、`.mts` 42件と `.mjs` 73件を確認しました（`html.mts` の移行を含む。`poc/TYPESCRIPT.md` の42/73の記載と一致します）。生成物との同等性スイープ（parity sweep）も不一致0件でクリーンでした。正式な再集計（W3-194）による記録の確定は下記のチェックリストに残します。次候補の根拠は `securi-oss-audit-v2/TS-NEXT.md` です（同書の39/73のスナップショットは古くなっています）。
17. **デプロイ不整合のうちM1・M2・M9がツリー内で修正されました（W3-196／W3-198の報告）。** 本統合時に実物で確認しました。M1は `Dockerfile.basic` と `Dockerfile.engine` の両方に `ENV PORT=8080` があります。M2はブリッジの既定先が `http://127.0.0.1:3000` になり、サーバー側の既定3000と揃いました（`poc/src/web-check-bridge.mjs:22` と `web-check/server.js:36`）。M9は起動エラーが失敗した変数名（cloud-run時は `PORT`）を表示します（`poc/bin/portfolio.mjs:325`）。残りのM3–M8とM10は未解決です。根拠は `securi-oss-audit-v2/DEPLOY-CONSISTENCY.md` です（同書のM1・M2・M9の記述は修正前のため、この3件については古くなっています）。

### 未解決（第4ラウンド時点）

- **全体スイートの静止再実行（W3-191）が未完了です。** 旧ログは全て同意COPY修正前のスナップショットです。新規の静止実行は本統合時点（21:15 JSTのログ）でも要約行が無く、完了後の入力スナップショットもありませんでした。完了結果を添付するまで、スイートはクリーンな証拠として扱えません。射影（W3-137）自体は項目3で閉包しました。
- **testssl 121件の成果物が特定できていません。** 数値は深夜差分の報告値です。統合前に実行成果物（JSON出力の場所と対象URL）の添付が必要です。
- **競合他社との同等性は未証明（UNPROVEN）のままです。** Mediowl向けの実行もcoremeo-check向けの実行も行われておらず、提出の承認も標的サイトもありません。Securi単独の基準値は同等性を証明しません。根拠は `securi-oss-audit-v2/PARITY-PROTOCOL.md` 付録C.4と `securi-oss-audit-v2/DEPLOY-GATES.md` ゲート (g) です。
- **フォント埋め込みはライセンスで止まっています。** `/ToUnicode` は抽出と検索だけを直し、グリフを埋め込みません。埋め込みと部分集合化の判断（ライセンス含む）は人の所有物として残ります。根拠は `securi-oss-audit-v2/PDF-CHECK.md` §6と§5の1項目目です。
- **失効検証は休止中のままです（設計のみ完了）。** `web-revocation.mjs` には本番の呼び出し元が無く、オフラインCRL配線の設計だけが `securi-oss-audit-v2/REVOCATION-WIRING.md` にあります。実装は未了です。
- **デプロイの不整合の残りはM3–M8とM10です。** Web-Checkの未配線（M3)、非root・メモリ制限の欠落（M4・M5）、ヘルスチェックとEXPOSEの欠落（M6・M7）、`MemoryMax` の意味論（M8）、composeのポート固定（M10）です。M1・M2・M9は項目17で閉包しました。根拠は `securi-oss-audit-v2/DEPLOY-CONSISTENCY.md` です。
- **Semgrepのバイナリ導入とライセンス・規則の判断が残ります。** `run-lab` への配線（項目11）は完了していますが、これは実行時の通過を意味しません。
- **承認は全て保留中です。** `securi-oss-audit-v2/DEPLOY-GATES.md` のゲート (a)–(h) は1件も承認されていません。すなわち、Git初期化と初回push (a)、本番反映 (b)、テスト鍵の削除 (c)、Basic認証の強化 (d)、ルートLICENSEの決定などライセンス確認 (e)、レポート設計の承認 (f)、競合他社への提出 (g)、旧Artifact Registryの処分 (h) は全て未承認です。第4ラウンドの差分は承認を意味しません。

### 第3ラウンドからの置き換え

- W3-79の「ToUnicodeは未出力（IN-FLIGHT）」は、`uni=yes` の完了に置き換えます。埋め込みの未解決は残ります。
- I37の「診断経路への同意参照なし（IN-FLIGHT）」と前草案の「2テスト未解決」は、配線完了・閉包41・S7 12/12に置き換えます（424の根拠箇所の添付とW3-191は残ります）。
- ZAPの「Lab実行は W3-108 で保留」は、ライブラッパー実行12件・約50秒に置き換えます。件数14は誤りです。
- review2の「再レビューの判定は文書内にまだありません」は、全件FIXED（N3a・N3b・N4の修正検証済み）に置き換えます。射影のW3-137の2件失敗は、草案では未解決でしたが、第4ラウンドで閉包しました。
- ステージ済みエンジンの「39か41か」は41に確定しました（39は同意モジュール追加前のstaged2時点の値です）。
- TypeScript移行の範囲表記「39–42／73」は42/73に置き換えます（`html.mts` の移行と同等性スイープのクリーンを含みます）。
- デプロイ不整合M1–M10の全件未解決は、M1・M2・M9のツリー内修正の閉包に置き換えます。M3–M8とM10は残ります。
- Semgrepの「バイナリ未導入」は維持します。ただし `run-lab` への配線とLabテスト357件合格を追記します。
- 旧草案の「6件失敗の保留」は、W3-191（静止再実行）の1項目に置き換えます（W3-137は閉包しました）。
- 承認待ちの節と第3ラウンドの「すべて BLOCKED-APPROVAL」はそのまま維持します。

### 統合前チェックリスト（第4ラウンド時点）

- [x] ZAP成果物を安定した場所へ写す — 完了。`poc/out/zap-live-20261213T210608/zap-report.json`（3アラート型・12インスタンス）を確認しました。
- [x] ステージ済みエンジンのモジュール数を数え直す — 完了。正準値は41 `.mjs`（全50ファイル）です。
- [x] review2の再レビュー判定を文書化する — 完了。`securi-oss-audit-v2/REVIEW2-FIX-CHECK.md` に全件FIXEDが記録されています。
- [x] 同意のS7閉包テスト（COPY漏れ）を解消する — 完了。`Dockerfile.basic` のCOPYに両モジュールが含まれ、S7は12/12と報告されています。
- [x] 中断された射影テストの2件失敗（W3-137）を閉包する — 完了。W3-200（85/85）とW3-193（診断側）の報告に加え、本統合時の対象再実行（射影14/14、診断と監査64/64）で確認しました。
- [x] TypeScript移行数を再集計する（42/73） — 本統合時の再帰集計で完了（`.mts` 42件、`.mjs` 73件、同等性スイープも不一致0件）。正式な再集計による記録確定（W3-194）は下記に残します。
- [ ] 同意の424ゲートの根拠箇所（ファイル・行）を特定して添付する。現行ツリーにリテラル `424` は見つかっていません。
- [ ] 失敗したnuclei実行のサマリー（`/tmp/securi-lab-detail-20261213-205025/summary.json`）を安定した場所へ写す。
- [ ] testssl 121件の成果物パスと対象を特定して添付する。
- [ ] 全体スイートの静止再実行（W3-191）を完了させ、結果を添付する。本統合時点では実行中であり、要約行のある完了ログがありません。
- [ ] TypeScript移行数の正式な再集計（W3-194）で記録を確定する。確定するまで42/73の値を本節の再帰集計に基づくものとして扱います。

## 第5ラウンド（2026-12-13、統合済み）

- 本節は [REMAINING-ROUND5-DRAFT.md](/Users/m1/Desktop/securi/securi-oss-audit-v2/REMAINING-ROUND5-DRAFT.md)（草案74行）を基にし、統合時点（2026-12-13夜）のツリーで再確認して4点を訂正しました。(1) `HEALTHCHECK` の範囲とIAP版 `EXPOSE` の不在、(2) 正規表現修正の `.mjs` へのビルド同期、(3) 失効検証の統合試験（環境変数名 `SECURi_VERIFIER_PATH`、差し替え検証器で8/8を確認、既定環境では1件skip）、(4) quiet全体スイートの記録（1572件中1571 PASS・0 FAIL・1 SKIP、ただし実行窓にeditors-burstが重なり凍結受入は保留）。第1ラウンド〜第4ラウンドの本文は書き換えていません。

### 検証済みの差分（第4ラウンド統合後）

1. **`/healthz` と `HEALTHCHECK` が portfolio 系イメージと web-check に入った。ただし「全イメージ」ではない。** アプリ側は未認証の `GET`/`HEAD /healthz`（`ok` を返し、認証器の前に処理）が `poc/bin/portfolio.mjs:202` にあります（非GET/HEADは405）。`HEALTHCHECK` は `poc/deploy/cloud-run/Dockerfile.basic:24-25`、`Dockerfile.engine:53-54`、`Dockerfile:19-20`（IAP版）と `web-check/Dockerfile:76` にあります。ポートフォリオ系のプローブは slim イメージにHTTPクライアントが無いため node 自身で `/healthz` を引く形で、web-check は同梱の `healthcheck.js` です。欠落が残るのは `Dockerfile.dnssec`、`Dockerfile.trivy-config`（3ステージとも、ただし各サービスは8080で待ち受ける）、`Dockerfile.tls-fixture`、`browser-replay/Dockerfile`、`crypto-tools/Dockerfile`、`retire-tools/Dockerfile` です。統合時点でも `HEALTHCHECK` のgrepは上記4ファイルのみで、範囲は portfolio basic／engine／IAP と web-check に限られます。「全イメージ完了」と書かず、導入済みと未導入を分けて記載してください。根拠: [DEPLOY-CONSISTENCY.md](/Users/m1/Desktop/securi/securi-oss-audit-v2/DEPLOY-CONSISTENCY.md) Status update 表 M6。

2. **`EXPOSE` は basic／engine と web-check にある。IAP版（`Dockerfile`）にはまだ無い。** `EXPOSE 8080` が `Dockerfile.basic:26` と `Dockerfile.engine:55`、`EXPOSE 3000` が `web-check/Dockerfile:59` にあります。`Dockerfile`（IAP版）には `HEALTHCHECK` はありますが `EXPOSE` はありません。統合時点で `poc/deploy/cloud-run/Dockerfile` をgrepしても `EXPOSE` は無いため、W3-298によるIAP版への追加はツリーに反映されていません。M7 はこの範囲で部分解消です（根拠: 上記の各Dockerfile。第4ラウンド草案の「ヘルスチェックとEXPOSEの欠落（M6・M7）」はこの形に置き換えます）。

3. **M1（`PORT=8080`）・M2（Web-Checkポート）・M3（`PORTFOLIO_WEB_CHECK`）・M9（起動時エラーメッセージ）がツリーで修正済み。** M1は `ENV PORT=8080` が `Dockerfile.basic:7`、`Dockerfile.engine:40`、`Dockerfile:6` に入りました（Cloud Runが注入する `PORT` が実行時に優先します。IAP版の検証は同表でPENDINGのままです）。M2はブリッジ既定が `http://127.0.0.1:3000` になりサーバー既定と一致しました（`poc/src/web-check-bridge.mjs:22`。旧3001は解消）。M3は `PORTFOLIO_WEB_CHECK=0` と空の `PORTFOLIO_WEB_CHECK_BASE_URL` が8つのデプロイファイルに明示され（`Dockerfile.basic:12-13`、`Dockerfile.engine:48-49`、`Dockerfile:11-12`、`Dockerfile.dnssec:19-20`、さくらのinstall系2件、plist例、unitの注記）、機能はオプトインのまま明示的既定オフになりました。サイドカーは依然としてデプロイされていません。M9は起動時エラーがモード-awareになり、cloud-run時は `PORT`、それ以外は `PORTFOLIO_PORT` と表示します（`poc/bin/portfolio.mjs:339`）。根拠: [DEPLOY-CONSISTENCY.md](/Users/m1/Desktop/securi/securi-oss-audit-v2/DEPLOY-CONSISTENCY.md) Status update 表 M1・M2・M3・M9。

4. **compose はローカルビルドになり、M4／M5（非root・メモリ上限）もツリーで修正済み。ただし効果はイメージ再ビルド後。** `web-check/docker-compose.yml` は `build: .` と `image: securi-web-check:local` でローカルビルドを設定し、ホスト側は `${WEB_CHECK_PORT_BIND:-127.0.0.1:3000}:3000` のループバック既定、`mem_limit: 512m`、`WEB_CHECK_BIND=0.0.0.0`（コンテナ内）、`logging` json-file 10m×3 を持ちます。`web-check/Dockerfile` には `USER node` があります（M4）。[DEPLOY-CONSISTENCY.md](/Users/m1/Desktop/securi/securi-oss-audit-v2/DEPLOY-CONSISTENCY.md) のM4／M5行にある「composeは上流イメージをpullする（`:5`）」という注記は現行composeに対して古くなっています（置き換えてください）。ただし `USER node` の効果は再ビルドしたイメージでのみ有効で、amd64再ビルドは未了です（項目15のSIGILLブロッカー、追跡 W3-208）。M10（composeのコンテナ側ポート固定とサーバー `PORT` 上書きの不整合）は残ります。根拠: `web-check/docker-compose.yml`、`web-check/Dockerfile`、[DEPLOY-CONSISTENCY.md](/Users/m1/Desktop/securi/securi-oss-audit-v2/DEPLOY-CONSISTENCY.md) Status update 表 M4／M5。

5. **さくらのreadiness probeが `/healthz` を引くようになった。** `poc/deploy/sakura/securi-public-ready:4` は `http://127.0.0.1:18789/healthz` を最大20回（1秒間隔）引き、本文が `ok` になったら成功します。`install-public-egress.sh:47` も同じプローブを使い、その後に認証なし `/` が401であることも確認します（`:52`）。[DEPLOY-CONSISTENCY.md](/Users/m1/Desktop/securi/securi-oss-audit-v2/DEPLOY-CONSISTENCY.md) M6行の「`securi-public-ready` は依然として `/report.pdf` の401を引く」という注記は現行ツリーに対して古くなっています（置き換えてください）。

6. **journald上限はドラフトとしてツリーに入った。インストールはされていない。** `poc/deploy/sakura/journald-securi-limits.conf` は `SystemMaxUse=500M`、`SystemKeepFree=1G`、`LogRateLimitIntervalSec=30s`、`LogRateLimitBurst=1000` のdrop-inドラフトで、冒頭に「DRAFT — do not install without approval」と明記されています。背景は [VPS-LIMITS-AUDIT.md](/Users/m1/Desktop/securi/securi-oss-audit-v2/VPS-LIMITS-AUDIT.md) のL2（ツリー内にjournald設定が無く既定値がUNKNOWNだった空白）です。インストールは G3（本番変更ゲート）の承認が必要で、承認前の前提確認としてVPSルートファイルシステムの空き（`df -h /`）がファイル内に記録されています。ドラフトの存在であり、適用ではありません。

7. **さくら側コンテナのログ上限（log opts）が入った。** `--log-driver json-file --log-opt max-size=10m --log-opt max-file=3` が `poc/deploy/sakura/install-public-egress.sh:40`、`install-public-replay.sh:32` と `:70`、`inspect-approved-tls.sh:20`、`run-trivy-advisories.sh:13`、`replay-broker.mjs:195` にあります。compose側の `logging`（項目4）と同値10m×3です（追跡 W3-211／W3-222）。根拠: [DEPLOY-CONSISTENCY.md](/Users/m1/Desktop/securi/securi-oss-audit-v2/DEPLOY-CONSISTENCY.md) Status update 表「Log rotation」。

8. **unitの停止タイムアウトが3件とも入った。** `TimeoutStopSec=30s` が `poc/deploy/sakura/securi-egress.service:15`、`securi-public.service:23`、`securi-replay.service:21` にあります（追跡 W3-212／W3-224、検証済みと同表）。`RuntimeMaxSec` を意図的に未設定とする注記と、`MemoryMax` は `docker start --attach` クライアント側にしか効かない（M8の意味論）という注記もunit内に明記されています。M8自体は未解決のままです。根拠: [DEPLOY-CONSISTENCY.md](/Users/m1/Desktop/securi/securi-oss-audit-v2/DEPLOY-CONSISTENCY.md) Status update 表「systemd stop timeouts」。

9. **秘密情報スキャンは候補ゾーンでクリーンだった（REAL-SECRET 0件）。** [SECRET-SCAN.md](/Users/m1/Desktop/securi/securi-oss-audit-v2/SECRET-SCAN.md) の判定は、候補ファイル19,552件で REAL-SECRET=0、TEST-FIXTURE=795、PLACEHOLDER=255、第一者ゾーン55件でもREAL-SECRET=0です。除外ゾーン（`.gitignore` 対象の `poc/out/`）には既知の1件（`poc/out/_a7/osslcheck/key.pem`）が残り、削除は承認 (c) のまま未実施です。「クリーン」は候補ゾーンについての記述として統合してください。

10. **Semgrep 1.189.0 が導入された（venv内。PATHには無い）。** `poc/tools/semgrep-venv/bin/semgrep --version` は `1.189.0` を返します（Python 3.11.14 の専用venv、約330MB、`.gitignore` 対象で同梱されません）。`command -v semgrep` は依然として空で、PATHへ前置しない限りランナーは従来どおり `not-installed` に倒れます（明示パス指定が最優先）。実Labスキャン（evalフィクスチャに対してローカルルール1件で1所見、`status: ok`）と `lab-semgrep-runner.test.mjs` 25/25 の記録が [LAB-BINARIES.md](/Users/m1/Desktop/securi/securi-oss-audit-v2/LAB-BINARIES.md) 末尾の追補節にあります。第4ラウンド草案の「バイナリ自体は未導入」はこの形に置き換えます。ただし導入はlab-only・自前ルール限定の条件付き利用であり、エンジンとRegistryルールのライセンス判断は [README-semgrep.md](/Users/m1/Desktop/securi/poc/tools/lab/README-semgrep.md) §2 のとおり未完了のままです。本番SAST利用の承認ではありません。

11. **失効検証のオフラインCRL配線が実装され、固定検証器での統合試験は差し替え検証器でパスを確認済み。** `poc/src/modes.mjs:20` が `verifyCrlRevocation` を取り込み、`loadOfflineCrlRevocation`（`:606`〜）がmanifestのローカルファイルだけから証明書と保存CRLを検証します（既定検証器は `/usr/local/bin/verify-crl-offline`）。`runTls` は `offlineManifest` が渡され出力エラーが無いときだけこれを呼び、`evaluateTestsslTls` へ `offlineCrl` を渡します（`modes.mjs:665-678`）。判定側は `poc/src/web-tls.mjs:478` 〜でオフライン結果を統合し、失効はtestsslの `not-revoked` より優先して要確認（P1）になり、検証済みの `good` は照会なしでも「失効なし（確認済み）」になります（`poc/test/web-tls.test.mjs:441` 〜の3テスト）。`offlineCrl` を省略・null・undefined のいずれにしても従来判定と同一です（`modes.mjs:665` の分岐と `web-tls.mjs:480` のnull処理で確認。既定オフは維持）。統合試験の環境変数名は `SECURi_VERIFIER_PATH` です（`poc/test/modes-offline-revocation.test.mjs:18`、既定は `/usr/local/bin/verify-crl-offline`）。統合時点の再実行では、環境変数なしで7 pass・1 skip（固定検証器が無い環境のため統合試験 `:261` がskip）、`SECURi_VERIFIER_PATH=/tmp/verify-crl-offline` で8 pass・0 skipとなり、実バイナリでの検証を確認しました。既定パスへの固定検証器の設置は未了であり、既定環境ではskipが意図どおり働く形です（設置先の判断が残ります）。[REVOCATION-WIRING.md](/Users/m1/Desktop/securi/securi-oss-audit-v2/REVOCATION-WIRING.md) の「本番importなし・設計のみ」は古くなっています（置き換えてください）。ライブCA／OCSP取得は従来どおり承認ゲートの外で、オフラインのみです。

12. **正規表現の二次時間（quadratic DoS）の修正は `.mts` と生成物 `.mjs` の双方に入った（ビルド同期を確認）。** 対象は `maskSecrets`（`poc/src/web-assets.mjs`）と `findPossibleSecrets`（`poc/src/web-js-analysis.mjs`）の秘密代入パターンです。旧来の `*keyword*` 分割regexがキーワード密集入力で二次時間になる問題に対し、トークン走査（上限64文字、`{0,63}`）とキーワード判定への置換で線形時間にした実装が、`poc/src/web-assets.mts:136` の `SECRET_KEYWORD` と `maskSecretAssignments`（`:146`〜）、および生成物 `poc/src/web-assets.mjs:29`（`SECRET_KEYWORD`）と `maskSecretAssignments`（`:37`〜）の双方にあります。`web-js-analysis` 側も `scanSecretAssignments` が `poc/src/web-js-analysis.mts:211` と生成物 `poc/src/web-js-analysis.mjs:107` の双方にあり、旧 `SECRET_ASSIGNMENT` regexと `assignmentRe` は両 `.mjs` から無くなっています（統合時点でgrep確認）。計測用probe `/tmp/securi-regex-probe.mjs` は存在しますが（`token` 10万字、終端なしバッククォート19万字、512KB全'a'等のケース）、結果の記録はツリー内にまだありません。第4ラウンド時点の [BENCHMARK.md](/Users/m1/Desktop/securi/securi-oss-audit-v2/BENCHMARK.md) §16「word-boundary anchorで二次バックトラッキングを回避（W3-166）」だけではカバーしきれないケースがある、という位置づけで統合してください。probe結果の記録が揃うまで、本項目の効果測定は検証済みに昇格させません。

13. **TypeScript移行は46／73で確定した。型チェックはexit 0。** [TYPESCRIPT.md](/Users/m1/Desktop/securi/poc/TYPESCRIPT.md) の実測は `.mts` 46件、`.mts` の無い `.mjs` 27件、論理モジュール73件中46件（約63%）です。第4ラウンド草案の「39–42／73（再集計待ち、W3-194）」はこの確定値に置き換えます。`npx tsc --noEmit -p tsconfig.json` はexit 0で、生成物は46件すべて配置済みと同書に記録されています（`/tmp/securi-quiet-typecheck2.log` も空の成功ログです）。

14. **web系スイートは788/788（W3-166時点、区切り実行）。** 根拠は [BENCHMARK.md](/Users/m1/Desktop/securi/securi-oss-audit-v2/BENCHMARK.md) §16 です（`web-assets.test` 19/19を337msで含む）。これはweb系部分集合の数値であり、全体スイートの数値ではありません（「未解決」のquiet項目参照）。

15. **イメージは rebuild7／staged7（amd64）と bindfix2（arm64）まで進んだ。bindfix2のamd64版はSIGILLで止まっている。** 現行 `docker images` と `inspect` で確認した最新は、`securi-poc-basic:rebuild7-20261213-amd64`（`73b789a6f2d1`、amd64）、`securi-engine:staged7-20261213-amd64`（`7b333973999e`、amd64）、`securi-web-check:bindfix2-20261213` と `:bindfix2-20261213-arm64`（同一ID `42ca3c7b56fa`、`Architecture` はarm64）です。bindfix2のamd64タグは存在しません。親報告ではamd64版はSIGILL（不正命令）でブロックされていますが、ツリー内にその根拠成果物（失敗ログ等）はまだ特定できていません（統合時に添付してください）。スモーク用スクリプト `/tmp/securi-rebuild7-smoke.sh`（`/healthz` を含む）と `/tmp/securi-smoke-engine-staged7.sh` は存在しますが、結果は本節では引用しません。第4ラウンド草案の「rebuild5／staged5」はこの形に置き換えます。本番イメージは引き続き `securi-portfolio:sakura-display-crawl3` で、本節の範囲では本番反映の証拠はありません。在庫の経緯は [IMAGE-INVENTORY.md](/Users/m1/Desktop/securi/securi-oss-audit-v2/IMAGE-INVENTORY.md)（21:20 JST更新まで。rebuild7／staged7はそれ以降のビルドです）。

### 未解決（UNRESOLVED）

- **quietな全体スイート確認が保留中。** `/tmp/securi-quiet-full.log` の末尾は tests 1572／pass 1571／fail 0／skipped 1です。実行メタ `/tmp/securi-quiet-full-meta.log` に記録があるのは1回分（FULL_START 21:24:38、FULL_EXIT=0、END 21:24:55）で、[TYPESCRIPT.md](/Users/m1/Desktop/securi/poc/TYPESCRIPT.md) の「1572件中1571 PASS・0 FAIL・1 SKIP」とも一致します。ただし実行窓の前後にツリー変更が続いており（`/tmp/securi-quiet-changes.log` のpollは21:20〜21:21に失効検証テストや `web-audit` 等の編集を記録し、snapshot `confirm`（21:24）から `postrun2`（21:28）の間にbuild:tsによる `.mjs` 一括再生成が入っています）、editors-burstが重なった実行であり、親報告でもquiet freezeとしての受入は保留中です。第4ラウンドのW3-191（静止再実行）とW3-137（射影2件失敗）はこの1項目に置き換えます。freezeした状態での再実行が揃うまで、クリーンな証拠として扱わないでください。skip 1件は固定検証器の統合試験（項目11）です。
- **失効検証の固定検証器が既定パスに設置されていない。** 実装と差し替え検証器での統合試験（8/8）までは項目11のとおり確認済みですが、既定の `/usr/local/bin/verify-crl-offline` が無いため、既定環境では統合試験がskipされます。固定検証器の設置先を決めるか、差し替えパスでの運用で足りるかを判断してください。
- **正規表現DoSの効果測定の記録が未添付。** 修正とビルド同期は項目12のとおり確認済みですが、probe（`/tmp/securi-regex-probe.mjs`）の結果記録と回帰の証拠がツリー内にありません。添付が揃うまで保留です。
- **bindfix2のamd64版がSIGILLでブロックされている。** arm64版（項目15）は存在しますが、本番（さくらVPS）向けのamd64候補にはなっていません。`USER node`（M4）とcomposeのローカルビルドの効果もamd64再ビルドまでは本番候補に反映されません（W3-208）。SIGILLの根拠成果物の添付が必要です。
- **M7の残り、M8、M10が未解決。** IAP版 `Dockerfile` の `EXPOSE` 欠落（項目2）、sidecar／fixture系イメージの `HEALTHCHECK` 欠落（項目1）、unitの `MemoryMax` がコンテナを縛らない意味論（M8、unit内に注記あり）、composeのコンテナ側ポート固定とサーバー `PORT` 上書きの不整合（M10）は従来どおりです。根拠: [DEPLOY-CONSISTENCY.md](/Users/m1/Desktop/securi/securi-oss-audit-v2/DEPLOY-CONSISTENCY.md) M7・M8・M10。
- **第4ラウンドから据え置き（本ラウンドで新規証拠なし。統合時に再確認してください）。** PDFフォント埋め込みはライセンス判断待ち（[PDF-CHECK.md](/Users/m1/Desktop/securi/securi-oss-audit-v2/PDF-CHECK.md) §6、承認 (l)）、競合との同等性は未証明（[PARITY-PROTOCOL.md](/Users/m1/Desktop/securi/securi-oss-audit-v2/PARITY-PROTOCOL.md) 付録C.4、ゲート (g)）、testssl 121件の成果物パスは未特定、同意の424ゲートの根拠箇所（ファイル・行）は未特定です。

### 承認ポインタ（OPEN approvals）

- 承認は全て保留中のままです。最新の確認先は [APPROVALS-PENDING.md](/Users/m1/Desktop/securi/securi-oss-audit-v2/APPROVALS-PENDING.md)（(a)〜(l) の12項目）と [DEPLOY-GATES.md](/Users/m1/Desktop/securi/securi-oss-audit-v2/DEPLOY-GATES.md) ゲート (a)〜(h) です。本節の差分（`HEALTHCHECK`、M1〜M3・M9の修正、journaldドラフト、Semgrep導入、失効配線）は1件も承認を意味しません。
- 特に次の3件は、それぞれ別の判断が必要です。journaldドラフトのインストール（項目6）は (b)／G3の本番変更承認に含まれません。Semgrepの本番利用（項目10）はエンジンとRegistryルールのライセンス判断が別途必要で、(a)〜(l)のいずれの承認でも代替されません。bindfix2（項目15）の本番反映は (b) の候補確定とamd64再ビルドが前提になります。

### 第4ラウンドからの置き換え（統合時の注意）

- 「デプロイの不整合 M1–M10 が未解決」は、M1・M2・M3・M9とM4／M5のツリー修正、M6の大部分（IAP版とsidecar系を除く）、M7の部分解消（basic／engineとweb-check）に置き換えます。M8とM10は未解決として残します。[DEPLOY-CONSISTENCY.md](/Users/m1/Desktop/securi/securi-oss-audit-v2/DEPLOY-CONSISTENCY.md) Status update 表の「composeは上流イメージをpullする」「`securi-public-ready` は依然 `/report.pdf` を引く」という2注記は現行ツリーに対して古いため、統合時に合わせて直してください。
- 「失効検証は休止中のまま（設計のみ完了）」は、オフラインCRL配線の実装完了と、差し替え検証器での統合試験8/8パス（既定環境では固定検証器不在のため1件skip）に置き換えます。[REVOCATION-WIRING.md](/Users/m1/Desktop/securi/securi-oss-audit-v2/REVOCATION-WIRING.md) の「本番importなし」は置き換えてください。
- 正規表現の二次時間の修正は、`.mts` のみの段階から、生成物 `.mjs` へのビルド同期済みに更新します（`maskSecretAssignments` は `web-assets.mjs:37`、`scanSecretAssignments` は `web-js-analysis.mjs:107`。probe結果の記録は残ります）。
- Semgrepの「バイナリは未導入」は「1.189.0をvenvに導入済み（PATH外、lab-only、ライセンス判断は未完了）」に置き換えます。
- TypeScriptの「39–42／73（再集計待ち）」は「46／73（確定、型チェックexit 0）」に置き換えます。
- 「全体スイートの静止再実行（W3-191）未実施」と「射影2件失敗（W3-137）」は、「exit 0の実行記録はあるがquiet freeze受入が保留中（editors-burstが重なったため）」の1項目に置き換えます。
- 「イメージはrebuild5／staged5」は「rebuild7／staged7（amd64）、bindfix2（arm64のみ、amd64はSIGILLブロッカー）」に置き換えます。本番未反映は維持します。
- 新規に、秘密情報スキャンクリーンの判定（候補ゾーン、REAL-SECRET 0件）を追加します。除外ゾーンの既知鍵1件は承認 (c) のままです。

### 統合前チェックリスト（第5ラウンド時点）

証拠が揃った項目は閉じ、残りは保留として正直に残します。

- [ ] quiet freeze状態での全体スイート再実行を実施し、結果（1572件系列の確定値とskip内訳）を添付する。現行のexit 0記録は `/tmp` ログであり、editors-burstが重なったため凍結受入までは保留です。
- [ ] 失効検証の固定検証器の設置先（既定パス `/usr/local/bin/verify-crl-offline` への配置可否）を判断する。差し替え検証器（`SECURi_VERIFIER_PATH=/tmp/verify-crl-offline`）での8/8は本統合時に再実行して確認済みであり、既定環境では1件skipが意図どおり働きます。
- [ ] 正規表現DoS修正について、probe（`/tmp/securi-regex-probe.mjs`）の結果と回帰の記録を添付する。修正と `.mjs` へのビルド同期自体は確認済みです。
- [ ] bindfix2 amd64版のSIGILLブロッカーについて、失敗ログ等の根拠成果物を特定して添付する。
- [ ] IAP版 `Dockerfile` の `EXPOSE` を追加するか、追加しない判断を記録する。sidecar／fixture系イメージの `HEALTHCHECK` 要否も合わせて判断してください。
- [ ] journaldドラフトは未インストールのまま維持し、インストールする場合は (b)／G3の承認と `df -h /` の前提確認を別途取得する。
- [ ] （据え置き）testssl 121件の成果物パス、同意424ゲートの根拠箇所を特定して添付する。

### 正誤・追補（第5ラウンド統合後の競合訂正）

本節は第5ラウンド統合後に競合した変更への訂正です。本文は書き換えず、次回統合時に置き換えてください。

1. **IAP版 `Dockerfile` の `EXPOSE 8080` は追加済みです（W3-298、`poc/deploy/cloud-run/Dockerfile:21`）。** 第5ラウンド項目2の「IAP版にはまだ無い」は、統合と競合したため古くなっています。M7のIAP版部分は解消済みとして扱い、sidecar／fixture系の `HEALTHCHECK` 残り（項目1）とは分けてください。
2. **失効検証の環境変数は両名を受け付けます（W3-307）。** `SECURI_VERIFIER_PATH`（優先）と `SECURi_VERIFIER_PATH` の双方を `poc/test/modes-offline-revocation.test.mjs:19` で読みます。第5ラウンド項目11の「環境変数名は `SECURi_VERIFIER_PATH`」はこの形に置き換えます。既定パスの固定検証器が無い環境では統合試験がskipされる点は従来どおりです。
3. **TypeScript移行は48／73（65.8%）です（W3-305／W3-314）。** `.mts` の無い `.mjs` は25件、孤立モジュール（orphan）は0件です。第5ラウンド項目13の「46／73」はこの確定値に置き換えます。
4. **全体スイートは1576件（1575 PASS・1 SKIP）に増えました。** migrator実行（non-quiet）での数値です。第5ラウンドの1572件系列とは別窓の記録として扱います。quietでの再実行（rerun2、W3-292）は保留中のままで、凍結受入は従来どおり保留です。
5. **rebuild7／staged7 はいずれも STALE です。rebuild8／staged8 が進行中です（W3-301／W3-320）。** 第5ラウンド項目15の「rebuild7／staged7まで進んだ」は、最新候補としては置き換えてください。本番未反映の位置づけは維持します。
6. **正規表現の残存する二次時間が見つかり、修正が入りました（発見 W3-290、修正 W3-316）。** 第5ラウンド項目12の `.mts`／`.mjs` 同期の記録に加えて扱います。併せて、TLSの文言に関するHIGH所見（W3-282）は修正済みです（W3-324）。効果測定の記録添付（統合前チェックリスト）は引き続き必要です。
