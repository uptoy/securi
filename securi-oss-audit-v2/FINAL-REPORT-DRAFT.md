# Securi 最終セッション報告（骨格・草案）

- 状態: 草案。骨格のみ。本ファイルは証拠ポインタの索引であり、測定の代替ではない。
- 基準日: 2026-12-13。対象ツリー: `/Users/m1/Desktop/securi`
- 読み方: 各主張の末尾に「証拠:」として根拠ファイルを示す。ポインタのない数値は引用しない。
- 保留の定義: 【保留】は未完了。完了扱いにしない。全体テストの静かなウィンドウでの再実行は保留である（第12節、課題253）。review3 は完了し、LOW の仕分けも済んだ（第5節）。
- 同等性に関する注意: 競合同等性は未証明である（第13節）。ベンチマーク数値を同等性の証拠として使わない。

## 1. 環境と M1 再構築

- 開発ホストは Apple M1（arm64）、macOS 27.0.1、RAM 16 GiB、8コアである。証拠: [LAB-BINARIES.md](/Users/m1/Desktop/securi/securi-oss-audit-v2/LAB-BINARIES.md) 冒頭。
- M1 配備スクリプトは `deploy-image.sh`、`stage-release.sh`、`guest-egress.sh`、`keep-preview-running.sh` の4件である。証拠: `poc/deploy/m1/`。
- 再構築イメージの最新タグは `securi-engine:staged7-20261213-amd64`（`7b333973999e`、2026-12-13 21:26作成）と `securi-poc-basic:rebuild7-20261213-amd64`（`73b789a6f2d1`、21:23作成）である。2026-12-13 21:30 JST に `docker images` と `docker inspect` で存在とアーキテクチャ（amd64）を確認した。その前の最新は [IMAGE-INVENTORY.md](/Users/m1/Desktop/securi/securi-oss-audit-v2/IMAGE-INVENTORY.md) 追補（約21:20）の `rebuild6-20261213-amd64`（`48877f926f6f`）と `staged6-20261213-amd64`（`11772846d244`）であり、`staged7` と `rebuild7` はその後のビルドのため一覧への転記は保留である（第8節・第12節）。証拠: `docker images` / `docker inspect`（2026-12-13 21:30 JST）、[IMAGE-INVENTORY.md](/Users/m1/Desktop/securi/securi-oss-audit-v2/IMAGE-INVENTORY.md)、[REMAINING-ROUND4-DRAFT.md](/Users/m1/Desktop/securi/securi-oss-audit-v2/REMAINING-ROUND4-DRAFT.md) 第13項。
- ステージ済みエンジンの正準モジュール数は `.mjs` 41個である。`staged7` の `engine-manifest.json` でも `src/` 配下39件と `bin/` 配下2件の計41件である（2026-12-13 21:30 JST にイメージからマニフェストを取得して数えた）。スモーク取得PDFは各127,978バイトで、smoke5のSHA-256はデモPDFと一致する。なおこのスモーク結果は `staged5` 時点のものであり、`staged7` へ流用しない。証拠: [REMAINING-ROUND4-DRAFT.md](/Users/m1/Desktop/securi/securi-oss-audit-v2/REMAINING-ROUND4-DRAFT.md) 第1項・第6項・第13項、`securi-engine:staged7-20261213-amd64` の `/app/engine-manifest.json`（2026-12-13 21:30 JST 取得）。
- 本番イメージは `securi-portfolio:sakura-display-crawl4`（`sha256:fd6fae77c2ea10c8fcb0841d39589c87304d07298314d3f3611d5c944499569b`）であり、crawl4に含まれる修正範囲は本番反映済みである（2026-12-13切替）。旧本番 `securi-portfolio:sakura-display-crawl3`（`sha256:220c20199662adaf707c83a0dd5b369b0a5c80789de0a3273514d006897b526f`）はロールバック `securi-crawl3-rollback-20261213` として停止状態で保全されている。証拠: [RESUME.md](/Users/m1/Desktop/securi/RESUME.md) 354-356行、[VPS-RESOURCES.md](/Users/m1/Desktop/securi/securi-oss-audit-v2/VPS-RESOURCES.md) 第10節。

## 2. Phase 2 資産配線と同意（consent）配線

### 2.1 Phase 2 資産取得の診断本体への接続

- 資産取得は診断本体へ接続済みである（ローカルツリー範囲。本番反映は承認待ち）。取り込みは `poc/src/web-audit.mjs:15-17`、モード別予算は同66行目付近、取得と検査生成は同303-325行目、結果の統合は同364行目である。証拠: [REMAINING-DELTA.md](/Users/m1/Desktop/securi/securi-oss-audit-v2/REMAINING-DELTA.md) 第1節。
- 予算ゲートは詳細モードのみである。公開層はスクリプト4件・1 MiB・3000 ms、自ホスト層は8件・2 MiB・8000 msである。証拠: [REMAINING-DELTA.md](/Users/m1/Desktop/securi/securi-oss-audit-v2/REMAINING-DELTA.md) 第1節。
- 切断（truncation）検出は `poc/src/web-assets.mts:364` にある。証拠: [REMAINING-DELTA.md](/Users/m1/Desktop/securi/securi-oss-audit-v2/REMAINING-DELTA.md) 第1節。
- 守備テストは `poc/test/S7-active-scope.test.mjs:153` にある。証拠: [REMAINING-DELTA.md](/Users/m1/Desktop/securi/securi-oss-audit-v2/REMAINING-DELTA.md) 第1節。

### 2.2 同意ウォッチの配線

- 同意ウォッチは診断開始時に検証し、実行中は各段階で再検証し、終了時に停止する。実装は `poc/src/web-audit.mjs:301-310`（`createConsentWatch`、`assertValid`、`combinedSignal`）と `assertConsent` の各段階呼び出しである。証拠: `poc/src/web-audit.mjs`、[REMAINING-ROUND4-DRAFT.md](/Users/m1/Desktop/securi/securi-oss-audit-v2/REMAINING-ROUND4-DRAFT.md) 第1項。
- 閉包は41モジュールであり、S7 スイートは12/12と報告されている。`Dockerfile.basic` の COPY に同意モジュール2件が含まれている。証拠: [REMAINING-ROUND4-DRAFT.md](/Users/m1/Desktop/securi/securi-oss-audit-v2/REMAINING-ROUND4-DRAFT.md) 第1項、`poc/deploy/cloud-run/Dockerfile.basic:9`。
- 未解決の注記: 「424ゲート」のリテラル根拠箇所は現行ツリーで未特定のため、統合時にファイルと行を付す必要がある。【保留】証拠: [REMAINING-ROUND4-DRAFT.md](/Users/m1/Desktop/securi/securi-oss-audit-v2/REMAINING-ROUND4-DRAFT.md) 第1項。

## 3. OSS 統合

### 3.1 Web-Check ブリッジ（既定オフ）

- ブリッジは既定でオフである。入口の既定値は `inspectWebCheck = false` であり、予算内のハンドラがあるときだけ実行される。証拠: `poc/src/web-audit.mjs:221`、同385行目。
- ブリッジ出力は原生の採点対象にしない。全行が `scoreable: false` であり、IDは `web-check-<handler>` に名前空間化される。証拠: `poc/src/web-check-adapter.mts`、[WEBCHECK-WIRING.md](/Users/m1/Desktop/securi/securi-oss-audit-v2/WEBCHECK-WIRING.md) 第2節。
- 3つの結果形状（ブリッジ `Finding`、監査 `WebCheck`、`WebFinding`）は別物として扱う。変換なしの直投入は採点側で劣化するため、専用アダプタを経由する。証拠: [WEBCHECK-WIRING.md](/Users/m1/Desktop/securi/securi-oss-audit-v2/WEBCHECK-WIRING.md) 第2節、`poc/src/web-types.mts`、`poc/src/web-finding-types.mts`。
- 許容ハンドラ13件すべてに抽出器があり、形状不一致は未確認になる。証拠: [REVIEW2-FIX-CHECK.md](/Users/m1/Desktop/securi/securi-oss-audit-v2/REVIEW2-FIX-CHECK.md) 第3節、`poc/src/web-check-bridge.mts:592-606`。

### 3.2 Lab ツール（loopback 証拠）

| ツール | 配線と実行証拠 | 状態 |
|---|---|---|
| ZAP | `poc/tools/lab/zap-runner.mjs` と `zap-baseline-wrapper.py`。ラッパーは非loopback対象を拒否する。ライブ実行は約50秒で12件を記録した | 実行済み（第6.4節） |
| nuclei | `poc/tools/lab/nuclei-runner.mjs`。`-t` へテンプレートディレクトリを渡す修正済み | 詳細実行済み（第6.5節） |
| Wapiti | `poc/tools/lab/wapiti-runner.mjs`。venv 3.2.3 が検証済み | 詳細実行済み（第6.5節） |
| Trivy | `poc/tools/lab/trivy-runner.mjs`。キャッシュ解決を一本化した | 配線済み |
| Semgrep | `poc/tools/lab/semgrep-runner.mjs` と `run-lab.mjs` への配線済み。バイナリ自体は未導入 | 配線のみ。【保留】実行 |
| testssl | `poc/tools/lab/testssl-runner.mjs`。診断の証明書失効はステープルOCSPと保存CRL（オフライン）の統合結果で判定する | 配線済み（オフラインCRL実装済み） |

- ZAP の証拠: [BENCHMARK.md](/Users/m1/Desktop/securi/securi-oss-audit-v2/BENCHMARK.md) 第14節、成果物 `poc/out/zap-live-20261213T210608/zap-report.json`。
- nuclei の証拠: [REMAINING-ROUND4-DRAFT.md](/Users/m1/Desktop/securi/securi-oss-audit-v2/REMAINING-ROUND4-DRAFT.md) 第9項、[BENCHMARK.md](/Users/m1/Desktop/securi/securi-oss-audit-v2/BENCHMARK.md) 第12節。
- Wapiti の証拠: [LAB-BINARIES.md](/Users/m1/Desktop/securi/securi-oss-audit-v2/LAB-BINARIES.md) 第3節、[BENCHMARK.md](/Users/m1/Desktop/securi/securi-oss-audit-v2/BENCHMARK.md) 第12節。
- Trivy キャッシュ一本化の証拠: `poc/src/modes.mjs:479-498`、`poc/tools/lab/trivy-runner.mjs:217-239`、[REMAINING-DELTA.md](/Users/m1/Desktop/securi/securi-oss-audit-v2/REMAINING-DELTA.md) 第4節。
- Semgrep 配線の証拠: `poc/tools/lab/run-lab.mjs:53,62,398`。バイナリ未導入の証拠: [LAB-BINARIES.md](/Users/m1/Desktop/securi/securi-oss-audit-v2/LAB-BINARIES.md) 第7節。
- testssl と失効判定の証拠: [REVOCATION-WIRING.md](/Users/m1/Desktop/securi/securi-oss-audit-v2/REVOCATION-WIRING.md)、`poc/src/web-revocation.mjs`。
- 証明書失効のオフラインCRL配線は実装済みである。保存CRLとマニフェスト（証明書・発行者・ルート・CRLのSHA-256固定）を `poc/src/modes.mjs` が読み込み、固定検証器 `verify-crl-offline` の結果を `verifyCrlRevocation` へ渡し、`poc/src/web-tls.mjs` の `revocationVerdict` がステープルOCSPの結果と統合する。ライブCRL取得、ライブOCSP、`--phone-out` は対象外のままである。設計文書 [REVOCATION-WIRING.md](/Users/m1/Desktop/securi/securi-oss-audit-v2/REVOCATION-WIRING.md) は設計のみで実装前の文書（2026-12-13 21:11 JST）であり、実装の証拠はコードとテストを正とする。専用テスト `poc/test/modes-offline-revocation.test.mjs` は2026-12-13 21:30 JST の単体実行では合格した（`web-assets` テストとの合計29件中28件合格・1件スキップ・0件失敗。全体の静かな再実行は保留、第12節）。証拠: `poc/src/modes.mjs:20`（`verifyCrlRevocation` の取り込み）、同590行目付近（検証器結果の受け渡し）、同665-678行目（`loadOfflineCrlRevocation` と評価への統合）、`poc/src/web-tls.mjs:548`（`revocationVerdict`）、`poc/test/modes-offline-revocation.test.mjs`、[REVOCATION-WIRING.md](/Users/m1/Desktop/securi/securi-oss-audit-v2/REVOCATION-WIRING.md)（設計範囲）。

## 4. スキーマ、正規化、ライフサイクル

- 共通型は Asset、Component、Evidence、Finding、Coverage、ScanJob である。外部入力は `unknown` から実行時検証する。証拠: [18-TYPESCRIPT-SCHEMA.md](/Users/m1/Desktop/securi/securi-oss-audit-v2/18-TYPESCRIPT-SCHEMA.md)。
- 処理順は権限確認、公開情報収集、許可済み解析、正規化、公式情報照合、所見判定、レポートである。各段階で入力検証、タイムアウト、取消、部分失敗を扱う。証拠: [17-INTEGRATION-ENGINE.md](/Users/m1/Desktop/securi/securi-oss-audit-v2/17-INTEGRATION-ENGINE.md)。
- 版一致だけでは脆弱性を確定しない。確定所見、候補、設定不備、EOL、未確認、対象外を区別し、未照合を0件と表示しない。証拠: [19-FALSE-POSITIVE.md](/Users/m1/Desktop/securi/securi-oss-audit-v2/19-FALSE-POSITIVE.md)、[17-INTEGRATION-ENGINE.md](/Users/m1/Desktop/securi/securi-oss-audit-v2/17-INTEGRATION-ENGINE.md)。
- ライフサイクルの空虚カバレッジ修正: 比較可能条件に `eligible > 0`、`evaluated > 0`、`unknown === 0`、`evaluated >= eligible` を要求する。証拠: `poc/src/web-finding-lifecycle.mts:180-189`、[REVIEW2-FIX-CHECK.md](/Users/m1/Desktop/securi/securi-oss-audit-v2/REVIEW2-FIX-CHECK.md) 第1節。
- 射影のプロトタイプ汚染修正: withheld件数は `Map` に蓄積し、`Object.fromEntries` で通常オブジェクトとして具体化する。証拠: `poc/src/web-mode-projection.mts:48-54`、[REVIEW2-FIX-CHECK.md](/Users/m1/Desktop/securi/securi-oss-audit-v2/REVIEW2-FIX-CHECK.md) 第2節。
- コンバータの逆方向検証と Lab 結果の検証がある。証拠: `poc/src/web-diagnostic-convert.mts`、`poc/src/web-lab-result.mts`、[REVIEW2-FIX-CHECK.md](/Users/m1/Desktop/securi/securi-oss-audit-v2/REVIEW2-FIX-CHECK.md) 第4節。
- 中断競合は配線済みである。`raceWithAbort` が各ステージを外部シグナルと競合させ、合成は `combineSignals` 経由である。証拠: `poc/src/web-audit.mjs:109`、同314行目、`poc/src/web-abort.mjs`、[REMAINING-ROUND4-DRAFT.md](/Users/m1/Desktop/securi/securi-oss-audit-v2/REMAINING-ROUND4-DRAFT.md) 第8項。
- 機密マスクの正規表現DoSは根本原因を特定し、修正済みである（W3-269）。旧実装の `SECRET_ASSIGNMENT` はキーワード分割の正規表現であり、区切りのないキーワード密集入力で二次時間になっていた。新実装は識別子トークンを上限つきで線形に走査し、キーワードを含むキーへの代入だけをマスクする。2026-12-13 21:30 JST 時点で `poc/src/web-assets.mts`（21:30:06 更新）に対しコンパイル済み `poc/src/web-assets.mjs`（21:30:35 更新）が追随し、専用テスト `masking: keyword-dense separator-free input completes in linear time`（`poc/test/web-assets.test.mjs:226`、同21:30:15 更新）が追加されている。同21:30 JST の単体実行では当該テストを含む2ファイル合計29件中28件合格・1件スキップ・0件失敗であった。全体テストの静かなウィンドウでの再実行では未確認であり、完了扱いは第12節の保留に残す。証拠: `poc/src/web-assets.mts` の `maskSecretAssignments`（トークン走査とキーワード判定）、`poc/src/web-assets.mjs`（同関数を含む再生成済み）、`poc/test/web-assets.test.mjs:226`、各ファイルの更新時刻（2026-12-13 21:30 JST に確認）。

## 5. レビュー

- review2 は全件 FIXED である。内訳はライフサイクル19/19、射影10/10、ブリッジ15/15とアダプタ9/9、コンバータ21/21であり、隣接回帰の `web-audit` は29/29である。証拠: [REVIEW2-FIX-CHECK.md](/Users/m1/Desktop/securi/securi-oss-audit-v2/REVIEW2-FIX-CHECK.md) 判定表（2026-12-13 21:07 JST）。
- review2 で残った軽微な3件もその後に修正と検証が済んでいる。大文字小文字の偽陰性、分数ミリ秒のタイムアウト、プロトタイプ名キーの素通しである。証拠: [REMAINING-ROUND4-DRAFT.md](/Users/m1/Desktop/securi/securi-oss-audit-v2/REMAINING-ROUND4-DRAFT.md) 第2項。
- review3 は完了した。全8件 PASS、237テスト、LOW 8件である。証拠: [REVIEW3.md](/Users/m1/Desktop/securi/securi-oss-audit-v2/REVIEW3.md) 判定表。
- review3 のLOWは9件（L1a、L1b、L1c、L2、L4、L6a、L6b、L7、L8。6項目にまたがる）として仕分け済みである。内訳は [REVIEW3-LOW-TRIAGE.md](/Users/m1/Desktop/securi/securi-oss-audit-v2/REVIEW3-LOW-TRIAGE.md) を正とする。証拠: [REVIEW3-LOW-TRIAGE.md](/Users/m1/Desktop/securi/securi-oss-audit-v2/REVIEW3-LOW-TRIAGE.md) 冒頭と表。
- L4は修正済みである。分数のWeb-Check締切を受け付ける問題に対し、`webCheckDeadlineMs` は正の整数であることを要求するようになった。証拠: `poc/src/web-audit.mjs:251-254`、`poc/test/web-audit.test.mjs:678`（`(L4, sibling of N3b)`）、[REVIEW3-LOW-TRIAGE.md](/Users/m1/Desktop/securi/securi-oss-audit-v2/REVIEW3-LOW-TRIAGE.md) のL4節。
- L1aは一部修正済みである。DNS段階からメール段階への境界では同意を再検証するようになり、同意喪失時はメール段階を実行せず `ConsentWatchError` を投げる。残りは3箇所のawait（第2回TLS観察、Carpathian供給、再演）の即時性であり、優先度P3として残っている。証拠: `poc/src/web-audit.mjs:366-375`（境界の検証）、`poc/test/web-audit-consent.test.mjs:202`（`(L1a)`）、[REVIEW3-LOW-TRIAGE.md](/Users/m1/Desktop/securi/securi-oss-audit-v2/REVIEW3-LOW-TRIAGE.md) のL1a節。
- 残りのLOWはP3（L6a、L1a残り、L8）とP4（L2、L7、L6b、L1b、L1c）に割り当てられている。P0からP2の残件はない。証拠: [REVIEW3-LOW-TRIAGE.md](/Users/m1/Desktop/securi/securi-oss-audit-v2/REVIEW3-LOW-TRIAGE.md) の要約表と末尾の優先順位。

## 6. ベンチマーク

- 注意: これらの数値は合成フィクスチャと loopback 対象の測定である。実サイトの性能や競合との同等性の推定値ではない。証拠: [BENCHMARK.md](/Users/m1/Desktop/securi/securi-oss-audit-v2/BENCHMARK.md) 第1節・第9節。

### 6.1 合成ループバックベンチ

- 全体マイクロ集計は TP=8、FP=0、FN=10、TN=22（n=40）、Precision=1.000、Recall=0.444、F1=0.615である。証拠: [BENCHMARK.md](/Users/m1/Desktop/securi/securi-oss-audit-v2/BENCHMARK.md) 第9節。
- 写像可能な8カテゴリだけでは TP=8、FP=0、FN=0 で全指標1.000である。全体の代表値としてはマイクロF1 0.615を引用する。証拠: [BENCHMARK.md](/Users/m1/Desktop/securi/securi-oss-audit-v2/BENCHMARK.md) 第9節。

### 6.2 Juice Shop（受動診断）

- 確定系列は TP=2、FP=0、FN=3（F1 0.571）であり、確定検出は2/5である。証拠: [BENCHMARK.md](/Users/m1/Desktop/securi/securi-oss-audit-v2/BENCHMARK.md) 第10節。
- 候補系列を加えた結合系列では TP=5、FP=0、部分一致0件であり、候補込みで5/5を完全一致で検出する。候補の確定化への昇格は行っていない。証拠: [BENCHMARK.md](/Users/m1/Desktop/securi/securi-oss-audit-v2/BENCHMARK.md) 第13節、[REMAINING-ROUND4-DRAFT.md](/Users/m1/Desktop/securi/securi-oss-audit-v2/REMAINING-ROUND4-DRAFT.md) 第4項。

### 6.3 CORS（candidateExact）

- ワイルドカードCORSは候補層（candidateExactとして集計）であり、確定所見にはならない。`status: review`、`confidence: candidate`、`candidateOnly: true`、`confirmedVulnerability: false` である。深刻度は資格情報許可時のみ `high`、それ以外は `info` である。証拠: `poc/src/web-detailed-response.mjs`（`wildcardCorsFinding`、利用側136行目）、[REMAINING-ROUND4-DRAFT.md](/Users/m1/Desktop/securi/securi-oss-audit-v2/REMAINING-ROUND4-DRAFT.md) 第11項。
- 確定系列で `JS-CORS-001` が FN になるのは、候補層に確定への入口がないためである。証拠: [BENCHMARK.md](/Users/m1/Desktop/securi/securi-oss-audit-v2/BENCHMARK.md) 第11節。

### 6.4 ZAP ライブ実行

- ライブ実行は12件、約50秒である。内訳はCSPヘッダーなし4件、クロスドメイン設定ミス3件、モダンWebアプリケーション5件である。正規化後は12件すべて候補所見になる。証拠: [BENCHMARK.md](/Users/m1/Desktop/securi/securi-oss-audit-v2/BENCHMARK.md) 第14節、[REMAINING-ROUND4-DRAFT.md](/Users/m1/Desktop/securi/securi-oss-audit-v2/REMAINING-ROUND4-DRAFT.md) 第3項。
- 旧草案の「14件」は誤りであり、12件を正とする。証拠: [REMAINING-ROUND4-DRAFT.md](/Users/m1/Desktop/securi/securi-oss-audit-v2/REMAINING-ROUND4-DRAFT.md) 第3項。

### 6.5 詳細Lab実行（nucleiとWapiti）

- 詳細実行 `poc/out/detail-127.0.0.1_3000_-20261213-205431-7c7c` において、nuclei 3.11.1 は283,984 ms（約284秒、exit 0）、Wapiti 3.2.3 は3,620 msである。証拠: 同実行の `timings.json`、[BENCHMARK.md](/Users/m1/Desktop/securi/securi-oss-audit-v2/BENCHMARK.md) 第12節。
- 所見12件はすべて候補である。非 `info` は2件で、WapitiのSQL Injection（critical、`/rest/products/search` の `q`）とCSP設定（low、対象 `/`）である。証拠: 同実行の `findings.json`、[BENCHMARK.md](/Users/m1/Desktop/securi/securi-oss-audit-v2/BENCHMARK.md) 第12節。
- SQL Injection は受動の主項目5件の外（Track L）であり、主系列のFPとして扱わない。証拠: [BENCHMARK.md](/Users/m1/Desktop/securi/securi-oss-audit-v2/BENCHMARK.md) 第12節。

## 7. TypeScript 移行（48/73）

- 現在の集計は `.mts` 48件 / `.mjs` 73件（`poc/src` 再帰）である。2026-12-13 21:32 JST に再集計した値であり、引用時はこの基準日を併記する（その後にさらに増える可能性がある）。46件 / 73件から `web-dnssec-unbound.mts` と `web-carpathian-feed.mts` の追加で48件になった。証拠: `poc/src/**/*.mts` 48件、`poc/src/**/*.mjs` 73件（2026-12-13 21:32 JST 再集計）。
- 直近のスナップショット文書は39件 / 73件であり、移行が進んで48件になった。引用する際は基準日と集計範囲を併記する。証拠: [TS-NEXT.md](/Users/m1/Desktop/securi/securi-oss-audit-v2/TS-NEXT.md) 冒頭（2026-12-13 21:09 JST、39/73）。
- 規約は strict、`any` と `@ts-ignore` の禁止、`unknown` からの実行時検証、共有型は `src/web-types.mts` に集約である。証拠: `poc/TYPESCRIPT.md`、[TS-NEXT.md](/Users/m1/Desktop/securi/securi-oss-audit-v2/TS-NEXT.md) 冒頭。
- 次候補の順序は文書化されている。現行版の数え直しを確認してから着手する。証拠: [TS-NEXT.md](/Users/m1/Desktop/securi/securi-oss-audit-v2/TS-NEXT.md)（順位表）。

## 8. 配備候補イメージ

- 現行候補は `rebuild7`（basic）と `staged7`（engine）である（第1節）。その前の `rebuild6` と `staged6` は [IMAGE-INVENTORY.md](/Users/m1/Desktop/securi/securi-oss-audit-v2/IMAGE-INVENTORY.md) 追補（約21:20）にあり、`staged7` と `rebuild7` はその後のビルドのため一覧への転記と再棚卸しは保留である（第12節）。陳腐化タグ5件は承認ゲート付きの削除候補であり、削除は実行していない。証拠: [IMAGE-INVENTORY.md](/Users/m1/Desktop/securi/securi-oss-audit-v2/IMAGE-INVENTORY.md)（第「Deletion candidates」節）、`docker images`（2026-12-13 21:30 JST）。
- Web-Checkイメージの最新は `securi-web-check:bindfix2-20261213` と `securi-web-check:bindfix2-20261213-arm64` であり、同一イメージID `42ca3c7b56fa` の2タグである。アーキテクチャはarm64である。amd64タグでのQEMU経由実行はSIGILLとなり確認できていないため、amd64版の実行確認は【保留】である。証拠: [IMAGE-INVENTORY.md](/Users/m1/Desktop/securi/securi-oss-audit-v2/IMAGE-INVENTORY.md)（追補の表）、`docker inspect`（2026-12-13 21:30 JST、アーキテクチャarm64を確認）。
- ヘルスチェックと配備整合（M1からM10）の状態は [DEPLOY-CONSISTENCY.md](/Users/m1/Desktop/securi/securi-oss-audit-v2/DEPLOY-CONSISTENCY.md) の2026-12-13状態表を正とする。`GET` と `HEAD` の `/healthz` は未認証で `ok` を返し、認証器より前に処理される。`HEALTHCHECK` はbasicとengineの両イメージにある。一方、Sakuraの公開準備確認は旧来どおり `/report.pdf` の401を数え、IAPとdnssecのイメージには `HEALTHCHECK` がない。M1、M2、M3、M9はツリー内で修正済みであり、M4とM5はツリー内で修正済みだがイメージ再構築が保留（W3-208）である。M7、M8、M10は状態表では未変更扱いである。なお現行のbasicとengineには `EXPOSE 8080` があるため、状態表のM7の扱いは再確認が必要である。証拠: [DEPLOY-CONSISTENCY.md](/Users/m1/Desktop/securi/securi-oss-audit-v2/DEPLOY-CONSISTENCY.md) の状態表とM6の節、`poc/bin/portfolio.mjs:202`（`/healthz`）、`poc/deploy/cloud-run/Dockerfile.basic:24-26`、`poc/deploy/cloud-run/Dockerfile.engine:53-55`。
- 回収見込みは名目容量ではなく固有容量で約5 MBである。`rebuild2` と `rebuild3` は同一イメージIDを共有するため、両タグを合わせて判断する。証拠: [IMAGE-INVENTORY.md](/Users/m1/Desktop/securi/securi-oss-audit-v2/IMAGE-INVENTORY.md)。
- 本番反映は未実施である。本番は旧イメージのままである。証拠: [REMAINING-ROUND4-DRAFT.md](/Users/m1/Desktop/securi/securi-oss-audit-v2/REMAINING-ROUND4-DRAFT.md) 第13項、[APPROVALS-PENDING.md](/Users/m1/Desktop/securi/securi-oss-audit-v2/APPROVALS-PENDING.md) 項目2。

## 9. 秘密情報スキャン（clean）

- 候補ゾーンの結果は REAL-SECRET=0 である。対象は19,552ファイルであり、内訳は TEST-FIXTURE 795件と PLACEHOLDER 255件である。第一当事者ゾーン55件にも REAL-SECRET はない。証拠: [SECRET-SCAN.md](/Users/m1/Desktop/securi/securi-oss-audit-v2/SECRET-SCAN.md)「Verdict」節。
- 除外ゾーン（`poc/out/`、gitignore済み）には秘密鍵ファイル1件がある。`poc/out/_a7/osslcheck/key.pem` であり、承認待ちで未削除である。証拠: [SECRET-SCAN.md](/Users/m1/Desktop/securi/securi-oss-audit-v2/SECRET-SCAN.md) 第5節、[APPROVALS-PENDING.md](/Users/m1/Desktop/securi/securi-oss-audit-v2/APPROVALS-PENDING.md) 項目3。
- したがって「clean」は候補ゾーンに限る表現とする。除外ゾーンの1件を併記する。

## 10. VPS リソース上限の所見

- 契約は診断直列、RAM 2 GB、Swap 4 GiBである。証拠: [00-GOAL.md](/Users/m1/Desktop/securi/securi-oss-audit-v2/00-GOAL.md)（9行目付近）、[VPS-LIMITS-AUDIT.md](/Users/m1/Desktop/securi/securi-oss-audit-v2/VPS-LIMITS-AUDIT.md) 冒頭。
- F1（上限の超過）: 並行上限の合計は詳細診断時などに2048 MiB（100%）へ達し、管理作業のTrivy時には2560 MiB（125%）になる。OS、Docker、Caddyは別に残る。証拠: [VPS-LIMITS-AUDIT.md](/Users/m1/Desktop/securi/securi-oss-audit-v2/VPS-LIMITS-AUDIT.md) 第2節・第3節F1。
- F2（Caddyに上限なし）: CaddyのユニットとCaddyfileはツリーにない。実値の上限は UNKNOWN である。証拠: [VPS-LIMITS-AUDIT.md](/Users/m1/Desktop/securi/securi-oss-audit-v2/VPS-LIMITS-AUDIT.md) 第3節F2。
- F3（Dockerデーモンに上限なし）: `daemon.json` はツリーにない。証拠: [VPS-LIMITS-AUDIT.md](/Users/m1/Desktop/securi/securi-oss-audit-v2/VPS-LIMITS-AUDIT.md) 第3節F3。
- F4（補助コンテナに上限なし）: インストール時の補助コンテナ1件に上限フラグがない。証拠: `poc/deploy/sakura/install-public-replay.sh:32`、[VPS-LIMITS-AUDIT.md](/Users/m1/Desktop/securi/securi-oss-audit-v2/VPS-LIMITS-AUDIT.md) 第3節F4。
- F5とF6: systemdユニットに `MemorySwapMax` はなく、ホストプロセスの `TasksMax` もない。証拠: [VPS-LIMITS-AUDIT.md](/Users/m1/Desktop/securi/securi-oss-audit-v2/VPS-LIMITS-AUDIT.md) 第3節F5・F6。
- F7（過大な一時上限）: egress の oneshot に512Mが付くが、常駐はほぼ0である。証拠: [VPS-LIMITS-AUDIT.md](/Users/m1/Desktop/securi/securi-oss-audit-v2/VPS-LIMITS-AUDIT.md) 第3節F7。
- Trivy管理作業は例外として1g上限である。実測ピークは930.7 MiB（上限比90.9%、n=1）であり、容量合計の超過は解消しない。証拠: [VPS-LIMITS-AUDIT.md](/Users/m1/Desktop/securi/securi-oss-audit-v2/VPS-LIMITS-AUDIT.md) 第10節。
- 実ホストの実値は UNKNOWN である。ツリーの上限は上限値の合計であり、実使用量ではない。証拠: [VPS-LIMITS-AUDIT.md](/Users/m1/Desktop/securi/securi-oss-audit-v2/VPS-LIMITS-AUDIT.md) 冒頭・第9節、[VPS-RESOURCES.md](/Users/m1/Desktop/securi/securi-oss-audit-v2/VPS-RESOURCES.md)。

## 11. 承認待ち

- 承認待ち一覧は12項目（(a)〜(l)）である。各項目は個別の明示承認を要し、沈黙は承認ではない。証拠: [APPROVALS-PENDING.md](/Users/m1/Desktop/securi/securi-oss-audit-v2/APPROVALS-PENDING.md) 冒頭と一覧表。
- 手続の詳細（ゲート(a)〜(h)）は別文書にある。証拠: [DEPLOY-GATES.md](/Users/m1/Desktop/securi/securi-oss-audit-v2/DEPLOY-GATES.md)。
- 本報告のいずれの節も承認を代替しない。特に本番反映、Git初期化、秘密鍵削除、競合提出、イメージ削除は個別承認を要する。証拠: [APPROVALS-PENDING.md](/Users/m1/Desktop/securi/securi-oss-audit-v2/APPROVALS-PENDING.md) 項目1・2・3・7・9。

## 12. 保留と未検証

- 【保留】全体テストの静かなウィンドウでの再実行（spin-fix後、課題253）: ログ履歴は、20:45時点で1308/1308（consent COPY追加前）であり、最新実行は1536テスト中1535件合格・0件失敗・1件キャンセル（web-assetsのハング）である。最新実行は編集と重なっており、spin-fix後の静かなウィンドウでの再実行はまだ保留である。2026-12-13 21:30 JST の単体実行（オフラインCRLとweb-assetsの2ファイル、合計29件中28件合格・1件スキップ・0件失敗）はこの保留を代替しない。証拠: テスト実行ログ履歴（W3-236検証）、2026-12-13 21:30 JST の単体実行。
- review3 は完了した（第5節）。全8件 PASS、237テスト、LOW 8件である。LOWの仕分けは [REVIEW3-LOW-TRIAGE.md](/Users/m1/Desktop/securi/securi-oss-audit-v2/REVIEW3-LOW-TRIAGE.md) にある。L4は修正済みであり、L1aは一部修正済みで残りはP3である。証拠: [REVIEW3.md](/Users/m1/Desktop/securi/securi-oss-audit-v2/REVIEW3.md) 判定表、[REVIEW3-LOW-TRIAGE.md](/Users/m1/Desktop/securi/securi-oss-audit-v2/REVIEW3-LOW-TRIAGE.md)。
- 【保留】正規表現DoS修正（W3-269）の全体確認: 修正と専用テストは揃った（第4節）が、全体テストの静かなウィンドウでの再実行では未確認である。証拠: `poc/src/web-assets.mts`、`poc/src/web-assets.mjs`、`poc/test/web-assets.test.mjs:226`（2026-12-13 21:30 JST の更新時刻で確認）。
- 【保留】Web-Check amd64版の実行確認: 最新の `bindfix2` はarm64で存在を確認したが、amd64タグのQEMU経由実行はSIGILLとなり確認できていない（第8節）。証拠: [IMAGE-INVENTORY.md](/Users/m1/Desktop/securi/securi-oss-audit-v2/IMAGE-INVENTORY.md) 追補、`docker inspect`（2026-12-13 21:30 JST）。
- 【保留】Semgrepバイナリの実行時通過: 配線は済みだがバイナリ未導入のため、実行結果はない。証拠: [LAB-BINARIES.md](/Users/m1/Desktop/securi/securi-oss-audit-v2/LAB-BINARIES.md) 第7節、[REMAINING-ROUND4-DRAFT.md](/Users/m1/Desktop/securi/securi-oss-audit-v2/REMAINING-ROUND4-DRAFT.md) 第10項。
- 【保留】424ゲートの根拠箇所: 第2.2節のとおり行の特定が必要である。証拠: [REMAINING-ROUND4-DRAFT.md](/Users/m1/Desktop/securi/securi-oss-audit-v2/REMAINING-ROUND4-DRAFT.md) 第1項。
- 【保留】IMAGE-INVENTORY の再棚卸し: `staged7` と `rebuild7` は追補（約21:20、最新は `staged6` と `rebuild6`）の後のビルドのため、一覧の更新が必要である。証拠: [IMAGE-INVENTORY.md](/Users/m1/Desktop/securi/securi-oss-audit-v2/IMAGE-INVENTORY.md)、`docker images`（2026-12-13 21:30 JST）、[REMAINING-ROUND4-DRAFT.md](/Users/m1/Desktop/securi/securi-oss-audit-v2/REMAINING-ROUND4-DRAFT.md) 第13項。

## 13. 競合同等性（UNPROVEN）

- 同等性は未証明（UNPROVEN）である。今日は測定されておらず、測定もできない。証拠: [PARITY-PROTOCOL.md](/Users/m1/Desktop/securi/securi-oss-audit-v2/PARITY-PROTOCOL.md) 第0節。
- 阻害要因は、競合への提出が未実施かつ未承認であること、loopback対象は競合へ提出できないこと、実アプリのグラウンドトゥルースと変換アダプタがないこと、WebGoatとDVWAがないことである。証拠: [PARITY-PROTOCOL.md](/Users/m1/Desktop/securi/securi-oss-audit-v2/PARITY-PROTOCOL.md) 第0節。
- 同等性の測定は Track P（公開URLでの同一範囲測定）だけが証明と反証の対象である。Track L（loopback Lab）は競合との同等性に使わない。証拠: [PARITY-PROTOCOL.md](/Users/m1/Desktop/securi/securi-oss-audit-v2/PARITY-PROTOCOL.md) 第1.2節。
- 「未測定」は0点でも満点でもない。機能数や合成ベンチ1.000を同等性の証拠にしない。証拠: [PARITY-PROTOCOL.md](/Users/m1/Desktop/securi/securi-oss-audit-v2/PARITY-PROTOCOL.md) 第0節・第1.1節、[BENCHMARK.md](/Users/m1/Desktop/securi/securi-oss-audit-v2/BENCHMARK.md) 第1節。

## 付録A. 完了条件チェック

- [ ] 全体テストを spin-fix 後の静かなウィンドウで再実行し、結果を記録した（現在は【保留】、課題253。第12節。最新ログは1536テスト中1535件合格・0件失敗・1件キャンセル）。
- [x] review3 を実施し、判定表を本書第5節へ転記した（完了。全8件 PASS、237テスト、LOW 8件。証拠: [REVIEW3.md](/Users/m1/Desktop/securi/securi-oss-audit-v2/REVIEW3.md)）。
- [x] review3 のLOWを仕分けし、L4の修正とL1aの一部修正を本書第5節へ転記した（完了。残りはP3とP4。証拠: [REVIEW3-LOW-TRIAGE.md](/Users/m1/Desktop/securi/securi-oss-audit-v2/REVIEW3-LOW-TRIAGE.md)）。
- [ ] `staged7` と `rebuild7` と `bindfix2` を含むイメージ一覧を再作成した（現在は【保留】、第12節）。
- [ ] 424ゲートの根拠ファイルと行を第2.2節へ付した（現在は【保留】）。
- [ ] Semgrepバイナリで実行時通過を記録した（現在は【保留】、第3.2節）。

付録B. 主要ポインタ一覧: [BENCHMARK.md](/Users/m1/Desktop/securi/securi-oss-audit-v2/BENCHMARK.md)、[IMAGE-INVENTORY.md](/Users/m1/Desktop/securi/securi-oss-audit-v2/IMAGE-INVENTORY.md)、[SECRET-SCAN.md](/Users/m1/Desktop/securi/securi-oss-audit-v2/SECRET-SCAN.md)、[VPS-LIMITS-AUDIT.md](/Users/m1/Desktop/securi/securi-oss-audit-v2/VPS-LIMITS-AUDIT.md)、[APPROVALS-PENDING.md](/Users/m1/Desktop/securi/securi-oss-audit-v2/APPROVALS-PENDING.md)、[PARITY-PROTOCOL.md](/Users/m1/Desktop/securi/securi-oss-audit-v2/PARITY-PROTOCOL.md)、[REVIEW2-FIX-CHECK.md](/Users/m1/Desktop/securi/securi-oss-audit-v2/REVIEW2-FIX-CHECK.md)、[REVIEW3.md](/Users/m1/Desktop/securi/securi-oss-audit-v2/REVIEW3.md)、[REVIEW3-LOW-TRIAGE.md](/Users/m1/Desktop/securi/securi-oss-audit-v2/REVIEW3-LOW-TRIAGE.md)、[REVOCATION-WIRING.md](/Users/m1/Desktop/securi/securi-oss-audit-v2/REVOCATION-WIRING.md)、[DEPLOY-CONSISTENCY.md](/Users/m1/Desktop/securi/securi-oss-audit-v2/DEPLOY-CONSISTENCY.md)。

## 追記 2026-12-13 夜

- 【訂正】`staged7` は STALE である。W3-295 の証拠によれば、現行 `poc/src` に対して7モジュールが古い: `carpathian-projection`、`web-assets`、`web-audit`、`web-detailed-response`、`web-dnssec-unbound`、`web-feodo-cache`、`web-js-analysis`。イメージ内マニフェスト `ab9d4fd2` は v4 と 50/50 で一致するが、v4 は現行 `poc/src` と一致しない。第1節・第8節の `staged7` を現行候補として引用しないこと。【保留】証拠: W3-295。
- 【保留】再ステージ v5 と `staged8` 再構築が進行中である（W3-301）。完了するまで配備候補は未確定である。証拠: W3-301。
- 【保留】TypeScript 件数は日中に移動した（46→47→48）。第7節の48/73は時点値であり、数え直し（W3-305）は保留である。証拠: 第7節、W3-305。
- 【保留】全体テストの静かなウィンドウでの再実行2回目（rerun2）は保留である（W3-292）。第12節・付録Aの保留は解消していない。証拠: W3-292、第12節。

## 追記 2026-12-13

- TS移行の着地: W3-272（`web-dnssec-unbound`）と W3-278（`web-carpathian-feed`）が着地した。TypeScriptは48/73（65.8%、未移行25件、孤児0件。W3-305）。証拠: W3-272、W3-278、W3-305、第7節。
- 【保留】全体テストの静かなウィンドウでの再実行: 両移行に伴う全体実行は1576件中1575件合格・0件失敗・1件スキップであったが、編集者が活動中の実行であり静かなウィンドウでの実行ではない。したがって静かな全体テストのラベルは【保留】のままとし、W3-292 rerun2 を待つ。第12節・付録Aの保留は解消していない。証拠: W3-292、第12節。
- 正規表現レビュー: W3-290 は残存する二次時間の箇所と64文字超の漏洩を見つけた。修正 W3-316 は進行中である。【保留】証拠: W3-290、W3-316。




## 追記 2026-12-13（quiet rerun2 CLEAN PASS、W3-292）

- 【解消】全体テストの静かなウィンドウでの再実行（rerun2、W3-292）は CLEAN PASS である。1576テスト中1575件合格・0件失敗・1件スキップ（verifier不在）であり、buildとtypecheckは exit 0 であった。実行ウィンドウは 2026-12-13 21:36:01–21:36:19 JST で、実行中の編集はなかった。証拠: `/tmp/securi-rerun2.log`。
- 初回試行は汚染（tainted）として正直に破棄した。再実行のみを根拠とする。証拠: W3-292。
- したがって静かな全体テストの【保留】は本スナップショットについて解除できる。ただし本スナップショットは W3-316／W3-324 の編集より前のものであり、それらの編集後の全体確認は別途要する。証拠: W3-292、第12節。
