# REMAINING 第6ラウンド草案（第5ラウンド訂正後の差分・2026-12-13）

- 状態: 草案のみ。本ファイルは [REMAINING-2026-12-13.md](/Users/m1/Desktop/securi/REMAINING-2026-12-13.md) への統合前の下書きです。同ファイルは編集していません。
- 基準: [REMAINING-2026-12-13.md](/Users/m1/Desktop/securi/REMAINING-2026-12-13.md) 第5ラウンド節と「正誤・追補（第5ラウンド統合後の競合訂正）」6件からの差分だけを扱います。差分のない項目は「未解決（UNRESOLVED）」に据え置きとして明記します。
- 方法: 読み取り専用の確認のみ（文書、コード、`poc/TYPESCRIPT.md`、Dockerイメージ一覧と `inspect`、`/tmp` のquiet#3実行ログ）。新規スキャンと本番への接続はしていません。本番の事実は [RESUME.md](/Users/m1/Desktop/securi/RESUME.md) 末尾「本番反映（2026-12-13 JST、部分反映）」節を根拠とし、親セッションから報告された項目（quiet#3 の受入保留 W4-09）は「親報告」と明記してツリー・ログの根拠と区別します。
- 注意: 数値とダイジェストは起草時点のスナップショット（2026-12-13夜）です。統合時に再確認してください。未検証の項目は検証済みに昇格させません。第5ラウンド訂正の「48／73」は本草案で置き換えますが、起草時の実ツリー再集計は第1項のとおり48／73でも51／73でもなく53件です。この差異を隠さず併記してください。

## 検証済みの差分（第5ラウンド訂正後）

1. **TypeScript移行は第49〜51件で `web-eol` → `web-reputation` → `web-dns` と進み、マイルストーン表示は51／73です。ただし起草時の実ツリー再集計は53 `.mts` ／73 `.mjs`（未移行20件）であり、`poc/TYPESCRIPT.md` の進捗見出し「52／73」は既に1〜2件古くなっています。** 根拠は次です。(a) `poc/src/web-eol.mts`、`poc/src/web-reputation.mts`、`poc/src/web-dns.mts` の3ファイルが生成物 `.mjs` と対で存在します。(b) [TYPESCRIPT.md](/Users/m1/Desktop/securi/poc/TYPESCRIPT.md)「検証状態」に、`web-eol.mts` 移行時に全スイート1582件中1581件PASS・0件FAIL・1件SKIP、`web-reputation.mts` 移行時に1600件中1599件PASS・0件FAIL・1件SKIP、`web-dns.mts` 移行時に1600件中1599件PASS・0件FAIL・1件SKIPと記録されています（いずれも型チェックexit 0を伴います）(c)起草時の再帰集計では `.mts` 53件、`.mjs` 73件、`.mts` の無い `.mjs` は20件（`evaluate`、`exec`、`kev`、`modes`、`probe`、`render`、`sales`、`target-lock`、`web-advisories`、`web-audit-routes`、`web-audit`、`web-dynamic`、`web-passive`、`web-product-advisories`、`web-report`、`web-score`、`web-signals`、`web-tls-checks`、`web-tls`、`web-ui`）でした。`poc/TYPESCRIPT.md` の「移行済み（51件）」列挙と「52／73（約71%）」見出しは、`web-reputation-feodo.mts`（第52件）と `web-mail.mts`（第53件）の既入を反映していません。統合時は「51／73」に固定せず、再集計の確定値（53／73、未移行20件、孤児0件の再確認を含む）に置き換えてください。`web-dns` の移行自体は本番の crawl4 には含まれていません（項目7参照）。根拠: [TYPESCRIPT.md](/Users/m1/Desktop/securi/poc/TYPESCRIPT.md)、`poc/src/` 再帰集計（起草時）。

2. **全体スイートは1600件です（non-quiet 1599件PASS・0件FAIL・1件SKIP）。quiet#3 の実行自体はクリーンに終了しましたが、凍結受入（W4-09）は親報告で保留中のため、引用できる確定値はnon-quietの1600件系列とします。** non-quiet側は上記 [TYPESCRIPT.md](/Users/m1/Desktop/securi/poc/TYPESCRIPT.md)「検証状態」の1600／1599／0／1（`web-reputation`、`web-dns`、`web-reputation-feodo` の各移行時）が根拠です。quiet#3側は `/tmp/securi-quiet3-meta.log` の `TEST_SUMMARY tests=1600 suites=102 pass=1599 fail=0 cancelled=0 skipped=1`（`npm test` exit 0、17.355秒）と、凍結の証拠として `PRE->POST content_changed=0 added=0 removed=0`（集計ハッシュ `65b0c4b0…` がpre／postbuild／postで一致）、poll `/tmp/securi-quiet3-poll.log` の119秒超の安定（`STABLE120`、`bursts=0`、`changed_files_total=0`）、`build:ts` と `typecheck` のexit 0（`/tmp/securi-quiet3-build.log`、`/tmp/securi-quiet3-typecheck.log`）があります。実行ログは `/tmp/securi-quiet3-full.log` です。ここで「受入保留」とは、実行結果の棄却ではなく、REMAININGへの凍結証拠としての登録（W4-09）が未了という意味です（親報告）。第5ラウンド訂正4の「1576件（non-quiet）」「quiet rerun2保留」は、この1600件系列とquiet#3の実行完了に置き換えてください。ただしW4-09の受入記録が付くまでは、quiet#3を「クリーンな証拠」として断定せず、「実行は完了、受入は保留」と併記してください。skip 1件は従来どおり固定検証器の統合試験です（項目8参照）。

3. **本番は DEPLOYED です。第5ラウンド訂正5・第5ラウンド項目15の「本番未反映」は置き換えてください。** 現行本番イメージは `securi-portfolio:sakura-display-crawl4`（`sha256:fd6fae77c2ea10c8fcb0841d39589c87304d07298314d3f3611d5c944499569b`）であり、薄層（thin-layer）として基盤 `sakura-display-crawl3` の上に載っています。ステージングはv6エンジン構成（スナップショット2026-12-13 22:03 JST）です。切替後の確認は、ループバック `/healthz` 200、匿名 `/` と `/report.pdf` の401、正規URLの匿名応答401です（[RESUME.md](/Users/m1/Desktop/securi/RESUME.md:354) の「本番反映」節。プレビュー検証 `check-replay-candidate.py` は終了コード0で合格し、認証と隔離再生を確認済みです）。認証付きの実診断は本番で未実施であり、資格情報をチャットへ入力しない方針が理由として明記されています。本番反映の範囲は crawl4 の薄層のみであり、後述の staged9／rebuild10 はローカル候補のままです（項目6）。根拠: [RESUME.md](/Users/m1/Desktop/securi/RESUME.md:352)、[APPROVAL-DECISION-SHEET.md](/Users/m1/Desktop/securi/securi-oss-audit-v2/APPROVAL-DECISION-SHEET.md) 項目 (b)「PARTIALLY DEPLOYED 2026-12-13」。

4. **ロールバックは保全済みです。** 旧本番イメージ `securi-portfolio:sakura-display-crawl3`（`sha256:220c20199662adaf707c83a0dd5b369b0a5c80789de0a3273514d006897b526f`）は現行コンテナの基盤イメージとして残り、旧コンテナは `securi-crawl3-rollback-20261213` として停止状態で保持されています（旧ロールバック2件も保持）。戻し手順は旧コンテナ名を戻して `securi-public` と `caddy` を起動することです（[RESUME.md](/Users/m1/Desktop/securi/RESUME.md)「本番反映」節の末尾2行）。G0の期待ダイジェストは今後 `fd6fae77…` とし、旧 `220c2019…` はロールバック参照として扱ってください（[APPROVAL-DECISION-SHEET.md](/Users/m1/Desktop/securi/securi-oss-audit-v2/APPROVAL-DECISION-SHEET.md) 項目 (b)）。ロールバック用コンテナの存在確認は切替手順の一部として完了扱いですが、ディスク上の保持期間と削除時期は未定です（「未解決」参照）。

5. **G0ホスト鍵の取り違えインシデントは解決済みです。旧参照を訂正してください。** 本番サーバーは `ik1-411-37579.vs.sakura.ne.jp`（153.127.26.83、ポート22）であり、ED25519指紋 `SHA256:nzfmwxw9r38vMDWkYphYuqmoyVwsWnLYRhpBVwZ312E` が固定値と一致しました。旧ホスト名 `xs308733.xsrv.jp:10022` は別サーバー（162.43.101.21）であり、今後は使用しません。M1の公開鍵をサーバーの `authorized_keys` へ登録済みです（[RESUME.md](/Users/m1/Desktop/securi/RESUME.md:352)）。起草時の文言検索では、文字列 `xs308733` を含むファイルは [RESUME.md](/Users/m1/Desktop/securi/RESUME.md)、[APPROVAL-DECISION-SHEET.md](/Users/m1/Desktop/securi/securi-oss-audit-v2/APPROVAL-DECISION-SHEET.md)、[DOCS-INDEX-AUDIT.md](/Users/m1/Desktop/securi/securi-oss-audit-v2/DOCS-INDEX-AUDIT.md) の3件のみで、いずれも訂正の注記としての言及です。[DOCS-INDEX-AUDIT.md](/Users/m1/Desktop/securi/securi-oss-audit-v2/DOCS-INDEX-AUDIT.md) の判定は「HOST verdict: zero stale claims」であり、旧ホストを本番として提示する記述は残っていません。統合時は、[REMAINING-2026-12-13.md](/Users/m1/Desktop/securi/REMAINING-2026-12-13.md) 冒頭の「VPSのSSHホスト鍵を固定値で照合できる状態にする」というブロッカー項目を「解決済み（実対象153.127.26.83:22、指紋nzfm…）」に置き換え、旧ホスト名への言及は訂正履歴としての注記に限定してください。G0読み取り確認の数値（本番イメージ `220c2019…` の一致、RAM 2,062,004,224バイト、Swap 4GiB、CPU 3コア、ディスク空き83GB、診断ロック空き、直近10分ログ0件）は切替前の確認値です（[RESUME.md](/Users/m1/Desktop/securi/RESUME.md:353)）。切替後に期待値が `fd6fae77…` へ移った点と合わせて統合してください。

6. **ローカル候補は staged9／rebuild10 まで進んでいます（いずれも amd64、本番未反映）。第5ラウンド訂正5の「rebuild8／staged8進行中」は置き換えてください。** 起草時の `docker inspect` では、`securi-engine:staged9-20261213-amd64` は `sha256:285a887ba28773651ef67116a757bebd23003aef0296bf45b6ae84b856ee8c4b`（amd64、作成2026-12-13T22:03:35+09:00）、`securi-poc-basic:rebuild10-20261213-amd64` は `sha256:8667ab00e42c52e0a91edf81f4e598b7574178a687a39b0caba51187a2e98396`（amd64、同22:03:35）です。本番の crawl4（項目3）とは別物であり、次回の本番反映候補としての位置づけです。`web-dns` 移行分を含むかは起草時点では未確認のため、反映前にステージ内容とダイジェストを再確認してください。根拠: ローカル `docker inspect`（起草時）、[RESUME.md](/Users/m1/Desktop/securi/RESUME.md) 追記節3の staged8 STALE／rebuild9保留の記録（これも過去値として扱ってください）。

7. **crawl4 に含まれる修正は、正規表現の二次時間対策・失敗時閉鎖マスキング・TLS過大表示の修正・TypeScript移行分（`web-dns` 移行前まで）です。** これは [RESUME.md](/Users/m1/Desktop/securi/RESUME.md:354)「本番反映」節の明記です。第5ラウンド項目12の正規表現修正（`SECRET_KEYWORD` トークン走査）と第5ラウンド訂正6の残存問題（発見W3-290、修正W3-316）とTLS文言のHIGH所見（W3-282、修正W3-324）は、ソース側の修正に加えて本番反映まで到達した形です。ただし次の2点は crawl4 に含まれません。(a) `web-dns.mts` の移行分（「`web-dns`移行前」が明記）、(b) Web-CheckブリッジとオフラインCRL（いずれも既定無効のまま）。[RESUME.md](/Users/m1/Desktop/securi/RESUME.md) 追記節6のとおり、オフラインCRL検証は `web-revocation.mts`（生成物 `web-revocation.mjs`）に配線済みですが既定では無効です。統合時は第5ラウンドの「正規表現DoSは `.mts`／`.mjs` 同期済み（効果測定の記録は未添付）」を「crawl4に本番反映済み。ただしprobe結果の記録添付は引き続き未了」に更新してください。

8. **ライブユニットの `MemoryMax` は infinity であり、ツリー側の512Mとは異なるドリフトがあります。** ツリー側は `poc/deploy/sakura/securi-public.service:29`、`securi-replay.service:34`、`securi-egress.service:17` の3件とも `MemoryMax=512M` です。G0確認ではライブユニットの `MemoryMax` は `infinity` でした（[RESUME.md](/Users/m1/Desktop/securi/RESUME.md:353)）。コンテナ側の容量は512mで一致しています。M8の意味論自体は不変です。すなわち `MemoryMax` は `docker start --attach` クライアント側のcgroupにしか効かず、コンテナ自体は `docker run` の `--memory=512m` で縛られています（unit内注記、第5ラウンド項目8）。ドリフトの解消（ライブユニットをツリー値へ揃えるか、ツリーをライブ値へ合わせるか）は本番変更に当たるため、承認 (b) の範囲で個別に判断してください。本草案ではドリフトの事実のみを記録し、自動修正を前提にしません。

9. **web-check の amd64 候補とライブ失効検証は引き続きブロックされています。** web-check側は `securi-web-check:bindfix2-20261213`（同一ID `42ca3c7b56fa…`）が arm64 のみで、amd64タグは存在しません（起草時の `docker inspect` で `Architecture=arm64` を確認。第5ラウンド項目15・SIGILLの位置づけは不変）。[APPROVAL-DECISION-SHEET.md](/Users/m1/Desktop/securi/securi-oss-audit-v2/APPROVAL-DECISION-SHEET.md) 項目 (b) の記録では、現行QEMU 7.0（`qemu64`、AVX2系未実装）では `astro check` でSIGILL（推定）とされ、有効化には Rosetta有効化とColima VM再作成、またはネイティブamd64ホスト／CIでのビルドとVPSへのpullが必要で、いずれも別承認です。失効検証側は、実装と差し替え検証器での統合試験（8/8）までは第5ラウンド項目11のとおりですが、既定パス `/usr/local/bin/verify-crl-offline` への固定検証器の設置は未了であり（承認 (m)、ハッシュ `49d181eb…` 一致時のみ設置可）、ライブCA／OCSP取得は承認 (k)(iii) の保留のままです。crawl4 でも両機能とも既定無効です（項目7）。

## 未解決（UNRESOLVED）

- **quiet#3 の凍結受入（W4-09）が保留中です。** 実行自体は項目2のとおりクリーンに終了していますが、凍結証拠としての受入記録が付くまでは、確定値としてnon-quietの1600件系列（1599 PASS・0 FAIL・1 SKIP）を引用してください。ログは `/tmp` 配下であり、統合時に安定した場所への写しが残ります。
- **TypeScript移行数の確定値が未固定です。** マイルストーンは51／73（`web-dns` まで）ですが、起草時の実ツリーは53 `.mts`（未移行20件）であり、[TYPESCRIPT.md](/Users/m1/Desktop/securi/poc/TYPESCRIPT.md) の見出し「52／73」と列挙「51件」は相互に食い違います。統合前に再集計と同書の訂正が必要です。`web-dns` 移行分はcrawl4に含まれていません（項目7）。
- **認証付きの本番診断が未実施です。** crawl4切替後の確認は未認証401とプレビューでの認証・再生確認までであり、資格情報をチャットへ入力しない方針が理由として明記されています（[RESUME.md](/Users/m1/Desktop/securi/RESUME.md)「本番反映」節）。実診断でのHTML／PDF一致確認は残ります。
- **ライブユニットの `MemoryMax` ドリフトが未解消です。** ライブは `infinity`、ツリーは512Mです（項目8）。どちらへ揃えるかを承認 (b) の範囲で判断してください。コンテナ容量512mは一致しているため、即時の危険はありませんが、ドリフト自体は残ります。
- **正規表現DoSの効果測定の記録が未添付です。** 修正と `.mjs` 同期、crawl4への反映（項目7）は確認済みですが、probe（`/tmp/securi-regex-probe.mjs`）の結果記録と回帰の証拠はツリー内にありません。第5ラウンドのチェックリスト項目を引き継ぎます。
- **web-check amd64とライブ失効検証はブロックされたままです。** bindfix2はarm64のみ（項目9）。`USER node`（M4）とcomposeローカルビルドの効果もamd64再ビルドまでは本番候補に反映されません。固定検証器の設置先判断（承認 (m)）とライブCA／OCSP（承認 (k)(iii)）も未了です。
- **M7の残り、M8、M10が未解決です。** sidecar／fixture系イメージの `HEALTHCHECK` 欠落、unitの `MemoryMax` の意味論（M8、項目8のドリフトと併せて扱う）、composeのコンテナ側ポート固定とサーバー `PORT` 上書きの不整合（M10）は従来どおりです。根拠: [DEPLOY-CONSISTENCY.md](/Users/m1/Desktop/securi/securi-oss-audit-v2/DEPLOY-CONSISTENCY.md) M7・M8・M10。
- **第5ラウンドから据え置き（本ラウンドで新規証拠なし。統合時に再確認してください）。** PDFフォント埋め込みはライセンス判断待ち（[PDF-CHECK.md](/Users/m1/Desktop/securi/securi-oss-audit-v2/PDF-CHECK.md) §6、承認 (l)）、競合との同等性は未証明（[PARITY-PROTOCOL.md](/Users/m1/Desktop/securi/securi-oss-audit-v2/PARITY-PROTOCOL.md) 付録C.4、ゲート (g)）、testssl 121件の成果物パスは未特定、同意424ゲートの根拠箇所（ファイル・行）は未特定です。journaldドラフトは未インストールのままです（第5ラウンド項目6、承認 (n)）。

## 承認ポインタ（OPEN approvals、(a)〜(o)）

- 最新の判断先は [APPROVAL-DECISION-SHEET.md](/Users/m1/Desktop/securi/securi-oss-audit-v2/APPROVAL-DECISION-SHEET.md)（(a1)(a2)(b)〜(o) の15区分）です。[APPROVALS-PENDING.md](/Users/m1/Desktop/securi/securi-oss-audit-v2/APPROVALS-PENDING.md) は (a)〜(l) の本文であり、(m)〜(o) を含みません。統合時はこちらのシートを正とし、[DEPLOY-GATES.md](/Users/m1/Desktop/securi/securi-oss-audit-v2/DEPLOY-GATES.md) ゲート (a)〜(h) との対応を注記してください。第5ラウンドの「承認は全て保留中」は、次の1点だけが変わります。

| # | 項目 | 第6ラウンド時点の状態 |
|---|---|---|
| (a1) | Git初期化＋非公開リポジトリ作成（pushなし） | 未承認。pushは分離して保留（シート推奨は条件付き承認） |
| (a2) | vendor／submodule／exclude+fetch の決定 | 未決定。推奨デフォルトはexclude+fetch（`web-check` はownerの明示選択が必要） |
| (b) | 本番反映 | **PARTIALLY DEPLOYED 2026-12-13。crawl4 `fd6fae77…` のみlive。残部（staged9／rebuild10、web-check amd64、ライブ失効）は保留。** ロールバックは `securi-crawl3-rollback-20261213` に保全済み |
| (c) | テスト用秘密鍵の削除 | 未実施。`poc/out/_a7/osslcheck/` の3ファイルのみ（シート推奨は承認） |
| (d) | Basic認証パスワードの強化 | 未実施。現行パスワードは推測されやすいまま（シート推奨は条件付き承認） |
| (e) | LICENSE（CC0本文とルートLICENSE） | (e1) KEV同梱はローカル配置済み。(e2) ルートLICENSEの選択と氏名は未記入 |
| (f) | REPORT_DESIGNの等級・閾値・文言 | 未承認。草案どおりの固定が推奨 |
| (g) | 競合サービスへの提出（Mediowl／coremeo） | 保留。同等性は未証明のまま |
| (h) | Cloud Run Artifact Registryの削除（約664MB） | 未実施。在庫と参照なしの確認が前提 |
| (i) | 陳腐化したDockerイメージの削除 | 未実施。旧タグ5件（シート推奨は承認） |
| (j) | `probe`／`evaluate` のTypeScript移行 | 保留（延期継続）。未移行20件の中核 |
| (k) | 外部CA／OSVへの問い合わせ | (i)オフライン維持が推奨。(ii)オフラインCRL配線は実装済み。(iii)ライブ化は保留 |
| (l) | PDFフォント埋め込み | 未決定。埋め込まない場合は受容の記録が必要 |
| (m) | オフラインCRL検証器のインストール | 条件付き承認の対象。ハッシュ `49d181eb…` 一致時のみ `/usr/local/bin/verify-crl-offline` へ設置可。未実施 |
| (n) | journald制限のインストール | 条件付き承認の対象。`df -h /` の空き確認後に適用可。ドラフトは未インストール |
| (o) | `kev.mjs` ＋ `sales.mjs` の移行か廃止か | 保留。両者は0 production importers。B1バッチ前にownerが決定 |

- crawl4 の本番反映（項目3）は承認 (b) の部分実施です。それ以外の差分（TypeScript移行、quiet#3の実行、staged9／rebuild10のローカルビルド）は1件も承認を意味しません。特に、journaldのインストール (n)、固定検証器の設置 (m)、web-check amd64化は (b) とは別の判断が必要です。

## 第5ラウンド訂正からの置き換え（統合時の注意）

- TypeScriptの「48／73（65.8%）」は「マイルストーン51／73（`web-eol` 第49件、`web-reputation` 第50件、`web-dns` 第51件）。起草時の実ツリー再集計は53／73で確定値の固定は未了」に置き換えます。[TYPESCRIPT.md](/Users/m1/Desktop/securi/poc/TYPESCRIPT.md) の「52／73」見出しと「51件」列挙の食い違いも合わせて直してください。
- 全体スイートの「1576件（1575 PASS・1 SKIP、non-quiet）」と「quiet rerun2保留」は、「1600件（1599 PASS・0 FAIL・1 SKIP、non-quiet）。quiet#3の実行は完了（1600／1599／0／1、内容ハッシュ不変）だが凍結受入W4-09は保留」に置き換えます。
- 「本番は `sakura-display-crawl3` のまま変更なし」「本番未反映」は、「本番は crawl4 `fd6fae77…`（crawl3基盤の薄層、ロールバック保全済み）」に置き換えます。第1ラウンド以来の本番イメージ記述（冒頭の事実節、Phase2節の「本番へのPhase2反映」項目）も合わせて直してください。
- 「rebuild8／staged8が進行中」「rebuild7／staged7はSTALE」は「staged9（`285a887b…`）／rebuild10（`8667ab00…`）がローカルに存在。[RESUME.md](/Users/m1/Desktop/securi/RESUME.md) 追記節のstaged8 STALE記録は過去値」に置き換えます。
- 「VPSのSSHホスト鍵を固定値で照合できる状態にする（ブロッカー）」は「解決済み。実対象 `ik1-411-37579.vs.sakura.ne.jp`（153.127.26.83:22、指紋 `nzfm…`）。旧 `xs308733`（162.43.101.21）は別ホストであり使用しない」に置き換えます。旧ホスト名の残存言及は訂正注記のみです（項目5）。
- 正規表現とTLS文言の修正は「ソース修正済み」から「crawl4に本番反映済み（`web-dns` 移行分とWeb-Check／オフラインCRLの既定無効を除く）」に更新します。probe結果の記録添付は引き続き必要です。
- 新規に、ライブユニットの `MemoryMax=infinity` ドリフト（ツリー512Mとは不一致）を未解決項目として追加します。M8の意味論は不変です。
- 承認ポインタの「(a)〜(l) の12項目」は「[APPROVAL-DECISION-SHEET.md](/Users/m1/Desktop/securi/securi-oss-audit-v2/APPROVAL-DECISION-SHEET.md) (a1)(a2)(b)〜(o)」に置き換えます。(b) は PARTIALLY DEPLOYED です。

## 統合前チェックリスト（第6ラウンド時点）

証拠が揃った項目は閉じ、残りは保留として正直に残します。

- [ ] TypeScript移行数を再集計して確定する（起草時の実ツリーは53 `.mts` ／未移行20件）。[TYPESCRIPT.md](/Users/m1/Desktop/securi/poc/TYPESCRIPT.md) の見出しと列挙を訂正する。
- [ ] quiet#3（W4-09）の凍結受入を判断し、結果を記録する。実行ログ `/tmp/securi-quiet3-full.log` とメタ `/tmp/securi-quiet3-meta.log` を安定した場所へ写す。
- [ ] crawl4切替後の認証付き実診断（HTML／PDF一致）を実施するか、未実施のまま記録するかを判断する。
- [ ] ライブユニットの `MemoryMax` ドリフト（`infinity`）を、ツリー512Mへ揃えるかツリー側を合わせるか判断する（承認 (b) の範囲）。
- [ ] staged9／rebuild10 のステージ内容（`web-dns` 移行分を含むか）とダイジェストを再確認する。
- [ ] 正規表現DoS修正について、probe（`/tmp/securi-regex-probe.mjs`）の結果と回帰の記録を添付する。
- [ ] bindfix2 amd64版のSIGILLブロッカーについて、失敗ログ等の根拠成果物を特定して添付する。
- [ ] IAP版 `Dockerfile` の `EXPOSE` を追加するか、追加しない判断を記録する（第5ラウンド訂正1で追加済みのため、現行ツリーの再確認で閉じる）。sidecar／fixture系イメージの `HEALTHCHECK` 要否も合わせて判断してください。
- [ ] journaldドラフトは未インストールのまま維持し、インストールする場合は (n) の承認と `df -h /` の前提確認を別途取得する。
- [ ] （据え置き）testssl 121件の成果物パス、同意424ゲートの根拠箇所を特定して添付する。


