# S6 報告（r2）— UI/UX・評価ロジック・HTML/PDF レポート

作成：2026-12-12（S6）。作業ディレクトリ securi/poc。編集は S6 の所有ファイルだけ。src の新規ファイルはなし（理由は §2-0）。

## 1. 変更ファイル一覧

| 区分 | ファイル | 主な変更 |
|---|---|---|
| 変更 | src/web-score.mjs | 評価基準 v2（採点・判定不能・上限・内訳・状態の正規化・重複・分類補完）と、結果画面・HTML・PDF 共通の表示モデル `buildAuditReportModel` |
| 変更 | src/web-report.mjs | 共通の本文部品 `renderReportSections` と HTML 版、同じモデルを描く PDF 版。既存の export（renderAuditHtml / renderAuditPdf / renderAuditSummary / AUDIT_SUMMARY_CSS）は維持 |
| 変更 | src/web-ui.mjs | 結果画面を共通モデル・共通部品で描画。画面だけにあったヘッダー用レーダーと `planned > 0` の絞り込みは削除。`audience` 引数を追加（既定は internal） |
| 変更 | src/evaluate.mjs | CLI 評価：未確認を安全・設定なしと扱わない修正、判定不能、内訳、評価規則の版（EVALUATION_METHOD） |
| 変更 | src/render.mjs | CLI 内部報告に、判定の状態・理由・内訳・評価規則を表示 |
| 変更 | src/html.mjs | CLI 走査の検出漏れ・誤検出の改善（modulepreload、srcset、object/embed、非実行の script type） |
| 変更なし | src/sales.mjs | 営業用の KEV・CVSS 排除は既存の仕組みで満たす（テストを追加） |
| 変更 | test/web-score.test.mjs | 5→14 件 |
| 変更 | test/web-report.test.mjs | 4→10 件（HTML・PDF 同一性、外部提示用、出典リンク、製品・版） |
| 変更 | test/portfolio.test.mjs | 自分の変更で壊れた2件を修正（件数 13 のまま）。結果画面と HTML の本文の一致、audience を確認 |
| 変更 | test/evaluate.test.mjs | 14→22 件 |
| 変更 | test/render.test.mjs | 19→21 件 |
| 変更 | test/html.test.mjs | 3→6 件 |
| 変更なし | test/portfolio-demo.test.mjs | — |

プロジェクト外（scratchpad のみ）：`visual/generate.mjs`（合成データで HTML・PDF を生成）、`visual/out*/`、`visual/shots/`、`visual/pdf*/`。

## 2. 実装内容（完成指示との対応）

### 2-0. 構成の判断
- deploy/cloud-run/Dockerfile.basic は src のファイルを名前で個別に複製する。web の経路に新しい `src/report-*.mjs` を足すと、次のイメージが起動時に失敗する。このため表示モデルは既存の web-score.mjs、描画は web-report.mjs に置いた。新しい実行時ファイルはない（import 経路を確認済み）。
- evaluate.mjs と html.mjs はイメージに含まれるため、新しい依存を追加していない。

### 2-1. §6 評価ロジック（src/web-score.mjs、評価基準「公開設定評価 v2」）
- **未確認を0点にしない**：未確認・対象外・採点外は配点 null とし、採点から除外する。分野の点数は 0 ではなく「未評価」と表示する。項目ごとに `points`、`scoreKind`（scored / unconfirmed / not-applicable / unscored）、`scoreNote` を返す。
- **未確認を安全判定にしない**：
  - 状態は5種（observed / missing / review / unconfirmed / not-applicable）。`unverified` は未確認として扱う。
  - pass / ok / fail / warn など契約外の値と型の誤りは、片方向で未確認にする。元の値は `rawStatus` に残す。
  - 未確認の項目には改善優先度を付けない。旧版の画面で pass / ok が「設定を確認」と表示される不一致も解消した。
- **診断範囲が不足する場合の制限**：
  - 必須分野（SSL・TLS、HTTPS転送、HTTPヘッダー）に未確認または所見の不足がある場合、`grade: null`、`gradeStatus: 'withheld'`（判定不能）とし、理由を付ける。
  - メール認証・混在コンテンツに未確認または不足がある場合、その分野は総合に含めず、上限を A とする（`gradeStatus: 'capped'`、`capApplied`、理由）。
  - 採点外の棚卸し・照合（DKIM セレクタ未登録、CVE、KEV、ブラックリストなど）の未確認は上限に影響しない。S に到達できることをテストで確認。
- **採点対象数・未確認数・対象外数の表示**：`scoring` に以下の内訳を返し、結果画面・HTML・PDF の3形式に同じ文字列で表示する。
  - planned / evaluated / unconfirmed / absent（所見なし）/ included / notApplicable / unscored / invalid / duplicates
- **評価基準・配点・版の明文化**：`WEB_SCORE_METHOD` に次を持たせ、3形式の「評価基準と配点」に表示する。
  - version「公開設定評価 v2」、適用日
  - points（100 / 50 / 0）、thresholds（S95・A85・B70・C50）
  - 必須分野、上限 A の規則、状態、重複、範囲、変更履歴
- **誤検出・検出漏れ・重複検出の改善**：
  - 同じ項目IDの結果が同一内容なら1件に統合する（`duplicateCount`）。異なる内容なら未確認にし、元の結果（状態・観測値・根拠・出典）を `conflicts` に残す。旧版は同一内容でも未確認にし、観測値を消していた。
  - 分野の指定がない既知の項目IDは、IDから分類する（spf、dkim-N、tls-*、https-redirect、mixed-content、wp-themes、server-software など）。それ以外は「その他」に入れ、黙って落とさない。
  - IDのない結果は `invalid` として件数を表示する。
  - 新しい分野 `server`（Web サーバー・配信経路。他担当が追加）に対応した。
- **証跡の追跡**：
  - 各所見に証跡ID（=項目ID）とアンカー（`#check-…`）を付ける。分野ごとに「採点に使った証跡」の一覧を表示する。
  - 製品・版、未確認の一覧からも同じIDへリンクする。
  - 各所見の明細に、取得日時・確認した設定・観測値・根拠・判定基準・出典を表示する。
- **CLI（src/evaluate.mjs、「簡易診断の評価規則 v2」）**：
  - `evaluateMixed(undefined)` は従来の S を改め未確認にした。
  - `headers` が無い場合のヘッダー5項目は、従来の「なし（C）」を改め未確認にした。参考項目も同様。
  - `setCookies` が無い場合は、従来の対象外を改め未確認にした（`[]` は対象外のまま）。
  - 通信の暗号化・安全なブラウザ設定に未確認がある場合、`overall` を「判定不能」にする。
  - `overallStatus`、`overallReasons`、`coverage`（等級付き・未確認・対象外・参考）、`method` を追加した。
  - 他担当が import する evaluateCert / Hsts / HttpsRedirect / Spf / Dkim の戻り値は変更していない。

### 2-2. §5 UI/UX・レポート（src/web-report.mjs・src/web-ui.mjs）
3形式（結果画面・HTML・PDF）は同じ `buildAuditReportModel(report)`（内部で `summarizeWebAudit`）だけで描く。結果画面とダウンロード用 HTML の本文は、折りたたみの差を除いてバイト単位で一致する（テストで確認）。

表示する内容は次のとおり。
- 総合等級（S〜D／判定不能）、総合点、状態（確定・上限あり・判定不能）と理由、免責
- 採点の内訳カード（7種）
- リスク別件数カード：改善優先度 P1〜P3（説明付き）と判定の内訳（確認済み・設定なし・要確認・未確認・対象外）
- 分野別スコア：レーダー（採点済みの分野が3つ以上のとき）、分野ごとのスコアバー、採点外の分野の件数
- 項目別スコアバー：採点対象分野の各項目。未確認は「採点から除外」と表示し、0 の棒にしない
- 検出した製品・版：種別・名称・版（版の由来）・確度・根拠・証跡
  - 他担当の新しい構造化データ `detections` を優先して使う。
  - 無い場合だけ、既知の表示形式を読む。読めなければ原文を表示する。
- 既知の脆弱性情報：CVE 候補の表（cve.org へのリンク付き）、CISA KEV の収載（内部用のみ）、EOL の表、照合の要約
- 診断所見：改善優先度の順。観測・推定・未確認・対象外に分類し、各所見に観測値・判定根拠・判定基準・改善方法・再確認方法・出典を示す
  - 出典のリンクは許可したオリジンだけに付ける：rfc-editor、MDN、nodejs、cisa、endoflife、abuse.ch、psbl、developer.wordpress.org、cve.org、Retire.js の固定コミット。
  - それ以外の出典は文字列として表示する。
- 未確認の項目一覧、対象外の項目一覧、診断範囲外の一覧、診断範囲、評価基準と配点、報告の区分
- PDF ダウンロード・再診断ボタン：結果画面に維持（HTML レポートは CSP の form-action 'none' のため置かない）
- KEV は内部用のみ：`audience: 'internal'`（既定。現在の本番の動作と同じ）では KEV を表示する。`'external'` では入力の段階で KEV を除き、HTML・PDF・結果画面のいずれにも「KEV」が出ない（テストで確認）。点数・等級は変わらない。
- 営業用（sales.mjs・renderProspectText）は、既存の禁止語・入力キーの検査で KEV・CVSS を排除している。これを確認するテストを追加した。

PC・スマートフォンでの表示確認（合成データ、ローカルの file:// のみ。§6 を参照）で見つけた次の点を修正した。
- PDF の見出しがページ末尾に取り残される
- PDF の棒グラフが文字に重なる
- スマートフォンでカードが1列に並び縦に長い
- 「評価基準」の表記の重複
- 所見の無い採点外の分野の空行

## 3. 実行したテストと結果
- 着手時：`node --test test/*.test.mjs` は 344 件中 344 件合格（失敗 0、todo 0）。
- 担当分の最終実行：`node --test test/evaluate.test.mjs test/web-score.test.mjs test/web-report.test.mjs test/render.test.mjs test/html.test.mjs test/portfolio.test.mjs test/portfolio-demo.test.mjs` は 88 件中 88 件合格（失敗 0、todo 0）。
- 担当モジュールを import する他のテストファイル：evaluate-retire、review-fixes、safety-fixes、web-audit、他担当の新規 web-dynamic と web-tls。85 件中 85 件合格（失敗 0）。
- 全体の最終実行（23:43 頃）：489 件中 485 件合格、失敗 3、todo 1。
  - 失敗3件は test/web-kev.test.mjs（:55、:83、:95）。src/web-advisories.mjs が 23:41:54 に他担当により変更された。このテストは担当モジュールを import していない。修正していない。
  - todo 1件は test/S7-active-scope.test.mjs:166（S7）。
  - 途中で web-dns、web-mail、web-signals のテストが一時的に失敗した。いずれも他担当の編集中の変更が原因で、担当ファイルの関数は無関係。最終実行では解消していた。
- 完了条件の確認（いずれも単体テスト）：
  - 未確認を0点にしない：web-score「未確認は0点にしない」、web-report「未確認は 0 点として表示せず…」
  - 採点対象数・未確認数・対象外数の表示：web-score「…内訳として返す」、web-report（HTML・PDF の両方で文字列を確認）
  - 判定不能への制限：web-score「判定不能：必須分野…」「未確認を安全と判定しない…上限」、evaluate「…判定不能」
  - HTML と PDF が同じ評価関数を使う：web-report「HTML と PDF は同じ評価関数の結果…」（150件超の値が両方に含まれ、grade・score が summarizeWebAudit と一致）、portfolio（結果画面と HTML の本文の一致）

## 4. 未確認・未実装・残件
1. **CVE・KEV・EOL の表は、表示用の文字列を解析している。**
   - 理由：web-advisories・web-eol の結果に構造化された配列がない。
   - リスク：他担当が表示形式を変えると、表が空になり要約だけが残る。現に web-signals は作業中に形式が変わったが、`detections` に対応して解消した。
   - 代替案：§5 の構造化項目を追加する。モデルは既に `candidates`、`listed`、`matches` を優先して読む。
2. **PDF のリンク注釈（/Annots）は未実装。**
   - 現状：URL を本文に文字で印字している（多くのビューアは自動でリンクにする）。
   - 理由：xref とストリーム長の整合を崩す危険がある。費用は小さく、追加のテストで対応できる。
3. **PDF の日本語フォントは埋め込んでいない**（既存のまま、CID フォント HeiseiKakuGo-W5 を名前で指定）。
   - 確認できたもの：poppler（pdftoppm）での描画。
   - 未確認：Preview、Acrobat、スマートフォンのビューア。
   - 埋め込むには、ライセンスを確認したフォント（例：OFL の Noto Sans JP）とサブセット化が必要で、新しい依存の承認が要る。
4. **表示確認の範囲。** agent-browser（Chrome 157 headless）で、1280×1300 と iPhone 14 のエミュレーション（390×844）を確認した。横方向のはみ出しはなし（scrollWidth 390）。PDF は pdftoppm で 9 ページ（A4）を目視した。未確認のものは次のとおり。
   - 実機（iOS Safari・Android Chrome）
   - ブラウザからの印刷
   - スクリーンリーダー
   - Cloud Run 上の表示
5. **本番は v1 のまま（portfolio-00005-6v2）。** v2 を反映すると次の点が変わる。再デプロイは人の承認後。
   - メール認証・混在コンテンツの未確認で、等級は S から A に制限される。
   - 表示の構成が変わる。
   - 自社の過去の結果（A・90点）は、上限 A の範囲内なので等級は変わらない見込み。ただし未検証。
6. **CLI の動作の変更。** 通信の暗号化・安全なブラウザ設定に未確認があると、items.json の `overall` が「判定不能」になる。従来は上限 A。sales.mjs は items を読むため影響しない。
7. **html.mjs の検出強化により、次回の CLI 簡易診断で取得する JS が増える可能性がある。** modulepreload と preload as=script の同一オリジン JS も取得対象になる（自社への読み取り GET、modes.mjs の上限は適用）。ライブ実行は主担当の判断。
8. **設計書との矛盾（人の判断）。**
   - REPORT_DESIGN.md §5「数値の点数（0〜100）は使わない」と、完成指示「総合スコア・分野別スコア」が食い違う。Web 版は完成指示に従い点数を表示した。CLI 版は等級だけのまま。
   - CLI（最低等級）と Web（点数の平均）の2つの採点方式は統合していない。
9. **結果画面の区分（内部用か外部提示用か）は人の判断。** 現在の routes は audience を渡さないため、内部用（KEV を表示）になる。招待者が見込み先にあたる場合は external にする。
10. **能動的な診断・本番の確認・実データでの確認は実施していない。** 合成データ（.example）だけを使った。

## 5. 主担当への依頼（共有・他担当のファイル。差分案）
1. **web-audit-routes.mjs と bin/portfolio.mjs の所有者へ：audience の受け渡し。** 区分の値は人が決める。
   ```diff
   -export function createAuditRoutes({ allowPublicChecks = false, proofSecret,
   +export function createAuditRoutes({ allowPublicChecks = false, proofSecret, reportAudience = 'internal',
   -          record.pdf = renderAuditPdf(report);
   +          record.pdf = renderAuditPdf(report, { audience: reportAudience });
   -        html(response, 200, renderAuditPage({ job: record, allowPublicChecks, allowedHosts }), request.method === 'HEAD');
   +        html(response, 200, renderAuditPage({ job: record, allowPublicChecks, allowedHosts, audience: reportAudience }), request.method === 'HEAD');
   -        html(response, 200, renderAuditHtml(record.report), request.method === 'HEAD');
   +        html(response, 200, renderAuditHtml(record.report, { audience: reportAudience }), request.method === 'HEAD');
   ```
   bin/portfolio.mjs の案：`reportAudience: env.PORTFOLIO_AUDIT_AUDIENCE === 'external' ? 'external' : 'internal'`
2. **web-advisories.mjs・web-eol.mjs の所有者へ：構造化項目の追加（契約への追加のみ、既存項目は不変）。**
   - cve-correlation：`candidates: [{ component, version, cve }]`
     - `matches.set(..., { label, id, component: name, version })` とし、check に `candidates: candidates.map(({ component, version, id }) => ({ component, version, cve: id }))` を追加する。
   - kev-correlation：`listed: [CVE ID]`
   - eol：`matches: [{ name, version, state }]`
   - web-advisories.mjs は 23:41 に他担当が変更中のため、行の位置は合わせ直しが必要。
3. **Dockerfile.basic と deploy/cloud-run/README.md（再デプロイの前に必須）。**
   - web-signals.mjs が新しく `./detect/fingerprints.mjs` を import している（他担当）。
   - Dockerfile.basic はファイルを /app/src/ 直下に平らに複製するため、このままではイメージが起動時に失敗する。
   - 例：`RUN mkdir -m 0755 /app/src/detect` と `COPY --chmod=0444 fingerprints.mjs /app/src/detect/`。ビルドコンテキストの説明も更新する。
   - S6 の変更は新しい実行時ファイルを追加していない（web-audit-routes.mjs からの import 経路で確認）。
4. **README.md・DESIGN.md の更新案。**
   - README §7 と「診断結果の読み方」：
     - Web は「公開設定評価 v2」：必須3分野の未確認・不足は判定不能、メール認証・混在コンテンツの未確認・不足は上限 A
     - 採点対象・未確認・対象外・採点外の内訳を表示する
     - 結果画面・HTML・PDF は同じ表示モデル
     - KEV は内部用（external では非表示）
   - CLI は「簡易診断の評価規則 v2」：必須分野の未確認は判定不能。取得できなかったヘッダー・HTML・Set-Cookie は未確認。
   - DESIGN.md「公開診断の追加検証と評価」に v2 の規則（状態の正規化、重複、分類の補完）を追記する。
   - README §11 の残課題「報告書の文言…取得日時」は対応済み。
5. **契約。**
   - 状態の契約は不変（5状態 + `unverified` は未確認として扱う）。
   - summarizeWebAudit の戻り値には項目を追加しただけ。grade は従来どおり null または S〜D の文字。
   - 新たに読む任意の入力項目：`detections`、`components`、`candidates`、`listed`、`matches`、各項目の `observedAt`。

## 6. 外部・本番に影響する操作の自己申告
- 本番・Cloud Run・Artifact Registry・Cloudflare・gcloud の操作：なし。デプロイ：なし。git の commit・push：なし。ファイルの削除・移動：なし。
- web-score.mjs への追記が、シェルの別名（`cat` が `cat -n`）のため行番号付きで混入した。node で元の 259 行に戻した（同じファイルの書き直し）。
- 対象サイト・第三者への通信：なし。外部 AI へのコード送信：なし。有料サービス・新しい npm 依存：なし。
- ブラウザの起動：S6 の完成指示（PC・スマートフォンの表示確認）に従い、agent-browser のセッション s6visual を起動した。`set offline on` で通信を止め、scratchpad の file:// だけを開いた。確認後に close 済み。
  - その後に届いた主担当の連絡（S5 宛て、「ブラウザ起動の禁止は従来どおり」）より前の実施。以降は起動していない。
  - agent-browser の Chrome 157 が最新安定版より古いという警告が出た（ローカルのツール。更新は未実施）。
- テストの実行：ローカルのみ。portfolio のテストは 127.0.0.1 の一時ポートで動く既存の仕組み。
