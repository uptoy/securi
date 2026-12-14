# S11 診断結果ダッシュボード

- 担当: 結論先頭・優先順位・未確認常時表示の実装有無を本番版で検証し、カバー率の定義と表示データ、重要度分布のデータ源、次アクション導線、完了・失敗・期限切れ状態の表示を特定する
- 調査日: 2026-12-14
- 証跡の区別: 「実測」= 本番コンテナ・リリースファイルの読み取りとトップ応答で確認した事実、「コード確認」= ローカル `.mts` 読解の事実。本番への書込み・診断送信・sudo・デプロイはしていないため、送信後の結果画面の撮影はしていない（未解決に記載）。
- 対象の特定（実測）: 稼働コンテナは `securi-portfolio:sakura-replay`（イメージID `dcf43c83eb96`、起動中）。元ツリーは `releases/public-20261214-uiux2`。ローカルは未コミット変更ありの作業ツリーをそのまま読んだ（直していない・戻していない）。

## 現状

### 結論先頭・優先順位・未確認常時表示は本番版で未達（コード確認＋実測）

結果画面と HTML レポートと PDF は同じ表示モデル `buildAuditReportModel` を共有し、本文は `renderReportSections` が組み立てる（`poc/src/web-report.mts:620`、結果画面は `collapsible: true` で呼ぶ `poc/src/web-ui.mts:629`）。順序は経路で変わる。

| 観点 | ローカル作業ツリー（コード確認） | 本番版 `public-20261214-uiux2`（実測） | 判定 |
|---|---|---|---|
| 結論（総合評価）の位置 | 折りたたみ時も先頭は `head`（総合評価）。コメントに「結論（総合評価）は先頭に置き」と明記（`:619,665` の `[head, dashboard, priority, nav]`） | 先頭は件数カード、その後に優先する改善、結論は3番目（`[dashboard, priority, head, nav]`）。コメントは「内訳と根拠を折りたたみ…」で結論先頭の文言なし | 本番は未達。ローカルは達しているが未反映 |
| 優先する改善 | `executive.actions` の上位3件を常時表示（`web-score.mts:1995` の `slice(0, 3)`、`prioritySection`）。優先度バッジ・影響・推奨対応・所見詳細へのアンカー付き | 同じ部品が存在する（位置だけ2番目） | 実装済み。本番もあり |
| 未確認・対象外の常時表示 | `gapsSection` は見出し込みで常時展開（`foldSection(..., false)`、`:587`）。コメントに「折りたたまず常時表示」と明記 | `foldSection(..., true)` で常時折りたたみ。見出し「未確認・対象外（未確認 N件・対象外 M件）」だけが見える（行番号572の関数本体で確認） | 本番は未達（件数は見えるが詳細は隠れる）。ローカルは達しているが未反映 |

補足（コード確認）:

- 結論セクション自体は公開点検でも出す。内訳は `publicLookup` で切り替わり、一般向けは見出し「項目ごとの点検結果」＋件数行で等級を伏せる（`web-score.mts:1191,1907`、`web-report.mts:424,437`）。承認済み決定「一般利用者向け総合スコアは非表示」と整合する。内部向けは等級1文字バッジ＋状態ラベル（確定／上限あり／判定不能）を出す（`overviewSection`）。
- ダッシュボード（改善項目の概要）は画面専用。ダウンロード用 HTML・PDF（`collapsible: false`）には入れない（順序配列の分岐で確認。`poc/test/portfolio.test.mjs` もダウンロード側にカードが無いことを固定している）。
- 本番版のダッシュボード見出しはラベルだけ（例「優先対応」）で、ローカル版は「P1 優先対応」のように優先度キーを付ける。件数自体は同じデータ源（`riskCards`）。

### 現在のダッシュボードの中身（コード確認）

画面の先頭付近にあるダッシュボードは次の3点だけである（`web-report.mts:657-663`）。

1. `riskCards` の3カード（P1 優先対応／P2 改善推奨／P3 確認推奨の件数）。
2. 「未確認・対象外を確認する」リンク1本（アンカー `#rpt-gaps`）。
3. カバー率・判定の内訳・状態別件数はダッシュボードには無い。下位の「判定の内訳」節（`riskSection`、`web-report.mts:494-512`）に、優先度カード再掲＋判定済み／未確認／対象外／未実施の件数カード＋`coverageLine` の1行＋状態カードが置かれる。

つまり「ダッシュボード」と呼べる常時表示は優先度件数だけであり、設計資料（`/tmp/securi-design/08-ui-visualization.md` の「件数カード、カバー率ドーナツ、分野別積み上げ棒、重要度分布、改善優先順位」）のうち件数カードと優先順位以外は未実装である。

### カバー率の定義と表示データ（コード確認）

- 定義の正本はコード `WEB_SCORE_METHOD.coverage`（`web-score.mts:579`）と `docs/specifications/DIAGNOSTIC-RULES.md`。式は「判定済み ÷（対象かつ実行許可された項目 − 対象外）」。判定済みは `observed + missing + review`、分母は「表示項目数 − 対象外 ＋ 未実施（簡易表示で伏せた件数）＋ 項目IDなし結果」。未確認と未実施は分母に残し、対象外だけを除く。分母0では割合を出さず件数だけにする。安全度ではない。
- 算出場所は `summarizeWebAudit`（`web-score.mts:927-930,957-977`）。表示モデル `ReportModel.coverage`（`CoverageSummary`）に次のフィールドで運ばれる。ダッシュボード実装で使うのはこのうち太字の組である。

| フィールド | 意味 |
|---|---|
| **`percent`** | カバー率（小数1桁）。分母0は `null` |
| **`determined` / `denominator`** | 判定済み件数と分母件数（`applicable`・`eligible` は分母の別名） |
| **`unconfirmed` / `notApplicable` / `notRun` / `invalid`** | 未確認・対象外・未実施・項目IDなしの件数（`unknown = unconfirmed + notRun + invalid`、`excluded = notApplicable`、`attempted = total + invalid`） |
| `total` / `evaluated` / `planned` / `included` | 表示項目総数と採点対象分野の内訳。カバー率とは別物（混同しない） |

- 表示用に整形済みの文字列が `ReportModel.coverageLine`（例「診断結果 N 項目 ／ 判定済み N 項目 ／ … ／ 診断カバー率 X.X%（判定済み N ÷ 対象 N 項目）」、`web-score.mts:1931-1936`）。`riskSection` と PDF 表紙・PDF 要約がこれを表示する。ダッシュボードから使う場合は文字列を再解析せず、`coverage` の数値フィールドから組み立てること（文字列は PDF 改行処理で書き換えられるため正本にしない）。
- 未実施の内訳は `modeProjection.withheldCounts`（分類別件数）と、検証済みの写しがある場合だけの `withheldItems`（項目名一覧）から出す（`web-report.mts:386-399` の `notRunHtml`）。簡易表示の内部検査数の行は結果画面では簡易モードだけに載せる制御がある（`web-ui.mts:616-618` の `withoutModeProjection`）。
- 既存テストが定義を固定している（`poc/test/web-score.test.mjs` のカバー率テスト、`poc/test/web-report.test.mjs:1044`）。分母0で `%` を出さないこと、未実施を分母に含めることを変えてはいけない。

### 重要度分布のデータ源（コード確認）

Web の表示モデルに「深刻度（critical〜info）」の分布は無い。使えるのは次の3軸だけであり、設計資料の「重要度分布」は優先度分布として実装するのが正本に沿う。

1. 改善優先度 P1〜P3（主軸）: `ReportModel.riskCards`（`{key, label, description, count}`）。元の集計は `summarizeWebAudit` の `priorityCounts` で、各所見の優先度は `priorityOf`（`web-score.mts:822-831`）が付ける。規則は「`missing` または `review` の所見だけに付く。宣言された優先度があればそれを尊重する。無ければ TLS・HTTPS 分野の `missing` は P1、その他の `missing` は P2、`review` は P3。クロール参考項目と、採点外で `missing` の所見は数えない」である。
2. 判定状態の分布（5値）: `ReportModel.statusCards`（設定を確認／設定なし／管理者による確認が必要／未確認／対象外の件数、`web-score.mts:2018-2021`）。`riskSection` がカードで表示済み。ダッシュボードの積み上げ棒はこの5値＋未実施（`coverage.notRun`）で組む。
3. 仕様状態の分布: `ReportModel.specStatusCounts`（`OBSERVED_OK` 等6分類、`web-score.mts:1958-1963`）。算出はされるが画面のどこにも表示されていない。ダッシュボードの主軸には使わない（状態軸と混同させるため）。

注意: Lab・CLI 側の `Finding.severity`（`web-types.mts`）は Web の `ReportModel` には入らない。Web 画面で CVSS 深刻度別の棒を出すには新規集計が要るが、承認範囲（一般公開仕様の維持）と `DIAGNOSTIC-RULES.md` の「未知の深刻度が info に寄る」既知問題を考えると、優先度分布で代替する案を推奨する。

### 分野別表示とレーダーの現在地（コード確認＋実測）

- 承認済み決定は「一般利用者向け総合スコアは非表示」「レーダーは件数付き積み上げ棒グラフ等へ置換する」である。現状は、一般向けも内部向けも数値スコアを常時伏せる v3 方式（`describeSummary` が常に `score: null` を返す）ため、レーダーの軸条件を満たせず `htmlRadar` は常に空文字を返し、PDF の `pdfRadar` も到達不能である。分野節の `meter` も `score === null` のため常に非表示で、実質テキストの一覧だけが残る（死にコード）。
- 分野ごとの表示データは `SummaryView.categories`（分野名、等級テキスト「A｜ 3 / 5 項目」または公開向けの「3 / 5 項目」、証跡IDの一覧）にあり、状態別（確認・要確認・設定なし・未確認）の内訳は分野単位では持たない。積み上げ棒を作るには、表示層で `model.findings`（分野＋状態を持つ）を集計するか、`SummaryCategoryView` に内訳件数を足す必要がある。
- 本番版でもレーダー部品と CSS は残存する（実測: `public-20261214-uiux2/src/web-report.mts` に `htmlRadar` 定義あり）。置換は未実施。

### 次アクション導線の現在地（コード確認）

あるもの:

- 優先する改善の各行に推奨対応と「この所見の詳細」アンカー。画面表示では制作会社への依頼文（読み取り専用テキスト欄の折りたたみ）も付く（`web-report.mts:484-487`）。ただし依頼文は表示切替の対象区分に入るため、Web担当者向け表示では隠れる点は既存レビュー（`docs/ui-review-2026-12-14/12-results.md` F4）で指摘済み。
- ページ内移動ナビ（優先する改善／判定の内訳／確認できた設定／分野別等級／診断所見／追加診断／検出したソフトウェア／脆弱性情報／未確認・対象外／診断範囲／評価基準）。
- ツールバー（先頭と末尾の2か所）: PDFダウンロード、トップへ、再診断フォーム（`web-ui.mts:504-513`）。最近の診断の一覧にも再診断がある。
- 未確認への導線はダッシュボードのリンク1本とナビの1本。

無いもの:

- 「次に何をするか」の順序付き帯（優先項目を読む → 依頼文を送る → 修正後に再診断）。結果画面のフローはツールバーのボタン列だけである。
- 問い合わせへの導線。ローカル・本番版とも結果画面に問い合わせリンクは無い（`web-report.mts`・`web-ui.mts`・`web-score.mts` を検索して0件、実測）。承認済み決定は既存の問い合わせ窓口への誘導のみでメール欄の追加なしのため、実装はテキストリンク1本に限る。リンク先URLはこのファイルでは断定せず、実装時に運営確認を取る（ブロッカー参照）。
- 保存期限（30分）の残り時間の表示。再診断ボタンはあるが「あと何分で見られなくなるか」が読めない。

### 完了・失敗・期限切れの状態表示（コード確認＋実測）

ジョブ状態は `queued`（受付済み）／`running`（診断中）／`completed`（完了）／`failed`（失敗）の4値である（`web-ui.mts:515-517` の `RECENT_STATE_LABELS`、`web-audit-routes.mts` の状態遷移）。`ScanJob` 型にある `partial`・`cancelled` は Web ジョブでは使わない。

| 状態 | 現在の表示 | 評価 |
|---|---|---|
| 完了 | ダッシュボード＋全節。ツールバーに PDF と再診断 | 問題なし |
| 実行中・順番待ち | フェーズ進捗（段階リスト＋進捗バー）、自動更新の案内、「保存期限内（30分）」の注記。閉じても診断は続く旨あり（`web-ui.mts:439-466`） | 問題なし。ただし残り時間は数値で出ない |
| 失敗 | エラー文＋接続系なら確認手順3点（アドレス誤り／ブラウザで開けるか／社内・ログイン必須でないか）＋「アドレスを入力し直す」回復リンク（`web-ui.mts:440-447`） | 問題なし。再診断フォーム自体はツールバー側にある |
| 期限切れ（30分経過） | 専用画面なし。期限切れ・不明ID・他人の結果はすべて同じ 404「診断結果が見つかりません。」（`web-audit-routes.mts:723,728`、本番版も同文で実測）。最近の診断の一覧からは無言で消える（`recentJobsFor` が期限切れを除外、`web-audit-routes.mts:697`）。レポート未生成の別404「レポートはまだ生成されていません。」もある | 未達。利用者は「期限切れ」か「URL誤り」か判別できない |

保存期限の仕組み（コード確認）: 受付時に `expires = now + 30分`、完了処理の終了時にも `record.expires = Date.now() + retentionMs` で30分に延長される（`web-audit-routes.mts:626,960`）。画面側の型（`AuditJobLike`・`RecentJobLike`）は `expires` を持たないため、残り時間を表示するにはルート側から時刻を渡す配線が要る。

## Goal目標との差分

| # | Goal目標（承認済み決定＋設計資料） | 差分 | 深刻度 |
|---|---|---|---|
| D1 | 結論を先頭に置く | 本番版は結論が3番目。ローカルは先頭だが未反映で正本が割れている | 高（正本の決定が必要） |
| D2 | 未確認を常時表示する（判定不能≠安全を見落とさない） | 本番版は見出し件数のみ表示で詳細が折りたたみ。件数カードもダッシュボードに無い | 高 |
| D3 | カバー率を件数と併記して見せる | ダッシュボードにカバー率が無い。判定の内訳節の1行テキストだけ。割合（`percent`）の視覚表現なし | 中 |
| D4 | 重要度分布を見せる | 優先度3カードだけ。状態5値の分布は下位節のカード止まりで、積み上げ棒なし | 中 |
| D5 | レーダーを件数付き積み上げ棒へ置換する | レーダーは死にコードのまま残存。置換未実施。分野節も `meter` が死にテキストのみ | 中 |
| D6 | 次アクションへ誘導する | 順序付きの次手順帯なし。問い合わせリンクなし（メール欄なしの決定とは矛盾しない） | 中 |
| D7 | 完了・失敗・期限切れを区別して見せる | 期限切れが汎用404に埋もれる。残り時間の表示なし。一覧から無言で消える | 中 |

## 具体的実装タスク

前提: 正本は Git リポジトリ（ローカル `.mts`）。本番版の順序・折りたたみはローカル側へ寄せること（本番を正本にしない）。計算（`summarizeWebAudit`・`priorityOf`・カバー率の式）は変えない。表示は `buildAuditReportModel` の値だけを使う既存原則を守る。禁止語は `poc/src/policy.mts` の `BANNED_PHRASES` を避ける。

| ID | タスク | 対象ファイル | 変更内容 | テスト | 工数 | 優先度 |
|---|---|---|---|---|---|---|
| T1 | 順序と未確認常時表示をローカル正本へ統一 | `poc/src/web-report.mts` の `renderReportSections` と `gapsSection` | 折りたたみ時の順序を `[head, dashboardに追加要素, priority, nav]` とし、未確認節を常時展開（現行ローカルの形を維持）。本番版で潰れた「結論先頭」「未確認常時表示」の文言をコメントに残す。反映は別途承認 | `poc/test/web-report.test.mjs`（順序の固定テストを追加）、`poc/test/web-pdf-equivalence.test.mjs` | 0.5人日 | 高 |
| T2 | ダッシュボード拡張（カバー率＋判定内訳＋未確認カード） | `poc/src/web-report.mts`（`renderReportSections` の `dashboard` 部と `AUDIT_SUMMARY_CSS`）、必要なら `poc/src/web-score.mts` の `describeSummary` | 下記の実装案HTMLのとおり、`model.coverage` と `model.statusCards` から件数カードと積み上げ棒を組む。`percent === null` のときは割合を出さず件数だけにする。一般向けは等級・総合点を出さない（現行の `showScore`・`showScores` 制御をそのまま使う）。PDF・ダウンロードHTMLには入れない現行方針を維持 | `poc/test/web-report.test.mjs`（分母0・公開向け・内部向けの3形）、`poc/test/portfolio.test.mjs`（ダウンロード側にカードが無いこと） | 1.5人日 | 高 |
| T3 | 分野別積み上げ棒への置換とレーダー死にコード整理 | `poc/src/web-report.mts`（`categoriesSection`・`htmlRadar`・`pdfRadar` と PDF 側）、`poc/src/web-score.mts`（`SummaryCategoryView` への内訳追加を採否） | レーダーと `meter` を撤去し、分野ごとに「確認できた項目数／対象項目数」と状態内訳の件数付き積み上げ棒を表示する（色＋直接ラベル＋`aria-label` に内訳全文）。内訳は表示層で `model.findings` を集計するか、モデルに足すかを実装時に決める。PDF の `pdfCategories` と情報量を揃える | `poc/test/web-report.test.mjs`、`poc/test/web-pdf-equivalence.test.mjs`、`poc/test/web-score.test.mjs` | 1.5〜2人日 | 中 |
| T4 | 次アクション帯と問い合わせ導線 | `poc/src/web-report.mts`（ダッシュボード直下または優先節の直前）、`poc/src/web-ui.mts`（ツールバー周辺） | 「次の手順」帯を1本追加する: 1 優先する改善を読む（`#rpt-actions`）→ 2 依頼文をコピーする（優先節へのアンカー）→ 3 PDFを保存する（既存ダウンロードリンク）→ 4 修正後に再診断する（既存再診断フォームへのアンカーまたは注記）。末尾に問い合わせ窓口へのテキストリンクを1本置く（URLは運営確認後。メールフォームは作らない） | `poc/test/web-report.test.mjs`、`poc/test/web-ui-three-tier.test.mjs`、禁止語検査 | 0.5人日（URL確認は別） | 中 |
| T5 | 期限切れの専用表示と残り時間の配線 | `poc/src/web-audit-routes.mts`（404分岐とジョブの受け渡し）、`poc/src/web-ui.mts`（`AuditJobLike`・`RecentJobLike`・`statusMessage`・`recentJobsSection`） | 期限切れ（本人のジョブで期限超過）を汎用404から分け、「保存期限（30分）が過ぎたため結果を表示できません。再診断してください」の専用画面にする。他人の結果と不明IDは従来どおり汎用404（情報漏洩防止のため区別を逆にしない）。`expires` を画面型へ渡し、完了画面と最近の一覧に「あと約N分」の残り時間を表示する（サーバー描画の固定値でよい。タイマーJSは追加しない） | `poc/test/web-audit-routes.test.mjs`、`poc/test/restart-semantics.test.mjs`、期限超過ケースの追加 | 1人日 | 中 |
| T6 | 重要度分布の見せ方（積み上げ棒への統合） | `poc/src/web-report.mts`（T2のダッシュボードと共用） | 重要度は新規軸を作らず、優先度分布（`riskCards`）＋状態分布（`statusCards`＋未実施）の2行積み上げ棒で見せる。棒の分母は「表示項目＋未実施＋項目IDなし」でカバー率の分母と揃え、各区間に件数を直接描く。`specStatusCounts` は主軸にしない | `poc/test/web-report.test.mjs`（件数の合計一致） | T2に含む（追加0.5人日） | 中 |

完了条件の共通コマンド（`AGENTS.md`）: `cd poc && npm run build:ts && npm run typecheck && npm run check:drift && npm test`。生成物 `.mjs` は直接編集せず、必ず `.mts` から再生成する。本番反映は直列・承認制のため、このファイルの作成だけでは反映しない。

### 実装案（HTML）

ダッシュボード拡張（T2・T4・T6）の骨格。数値はすべて `ReportModel` から取る（`model.coverage`、`model.statusCards`、`model.riskCards`、`model.summary`）。等級と総合点は `showScore` の制御に従い、一般向けでは見出しと件数だけになる。色だけに頼らず、各区間に件数を書く。

```html
<section aria-labelledby="rpt-summary">
  <h2 id="rpt-summary">診断結果の概要</h2>
  <!-- T1: 結論を先頭に置く（head をこの節の前に置く順序は renderReportSections 側で担保） -->

  <!-- カバー率カード: percent が null のとき割合行を出さない -->
  <dl class="rpt-summary-cards">
    <div><dt>判定できた項目</dt><dd><span class="rpt-n">判定済みN</span> 項目
      <small>診断カバー率 X.X%（判定済み N ÷ 対象 M 項目）／
      未確認 N件・対象外 N件・未実施 N件／
      ※確認できた割合で、安全性の点数ではありません</small></dd></div>
    <div><dt>未確認（判定できていません）</dt><dd><span class="rpt-n">N</span> 件</dd></div>
  </dl>

  <!-- 重要度分布: 優先度はカード、状態は件数つき積み上げ棒（分母はカバー率の分母） -->
  <p>改善優先度: P1 優先対応 N件 ／ P2 改善推奨 N件 ／ P3 確認推奨 N件</p>
  <div class="rpt-bars" role="img" aria-label="設定を確認 N件、管理者による確認が必要 N件、設定なし N件、未確認 N件、未実施 N件、対象外 N件">
    <!-- 区間幅は件数比率。対象外は分母に含めないため棒の外に件数だけを添える -->
    <span>設定を確認 N件</span><span>管理者による確認が必要 N件</span>
    <span>設定なし N件</span><span>未確認 N件</span><span>未実施 N件</span>
    <span>対象外 N件（分母に含みません）</span>
  </div>
  <p><a href="#rpt-gaps">未確認・対象外を確認する</a></p>

  <!-- 次アクション帯（T4） -->
  <nav aria-label="次の手順">
    <ol>
      <li><a href="#rpt-actions">優先する改善を読む</a></li>
      <li><a href="#rpt-actions">制作会社への依頼文をコピーする</a></li>
      <li><a href="/results/&lt;id&gt;/report.pdf" download>PDFを保存する</a></li>
      <li>修正が終わったら再診断する（画面上部の再診断ボタン）</li>
    </ol>
    <p>ご不明な点は<a href="（運営確認後の問い合わせURL）">既存の問い合わせ窓口</a>からご連絡ください。</p>
    <p>結果を表示できるのは保存期限内（30分）です。あと約N分です（T5で配線）。</p>
  </nav>
</section>
```

分野別積み上げ棒（T3）の1行の形:

```html
<li>
  <div><strong>HTTPヘッダー</strong> <span>3 / 5 項目（内部向けのみ等級を添える）</span></div>
  <div role="img" aria-label="HTTPヘッダー: 設定を確認2件、管理者による確認が必要1件、未確認1件、所見なし1件">
    <span>確認2</span><span>要確認1</span><span>未確認1</span>
  </div>
</li>
```

期限切れ専用画面（T5）の文案骨格:

```html
<section>
  <h2>結果の保存期限が過ぎました</h2>
  <p>この診断結果は保存期限（30分）を過ぎたため表示できません。
     診断結果は再作成が必要です。</p>
  <p><a href="/#diagnosis">新しい診断を始める</a></p>
</section>
```

## ブロッカー

- 正本の順序決定: 本番版（結論3番目・未確認折りたたみ）とローカル（結論先頭・常時展開）が割れている。承認済み決定と既存原則からはローカル側が正しいが、本番へ寄せる反映は承認制である。実装前に「ローカル順序を正本として本番を追従させる」ことの承認が要る。
- 問い合わせリンク先URL: 結果画面に既存導線が無いため、リンク先は運営確認なしに書けない。メール欄・通知の追加は承認済み決定で禁止のため、テキストリンクのみとする。
- PDF と画面の情報量の揃え方: ダッシュボードは画面専用が現行方針であり、T2で付け足したカバー率・分布を PDF にも出すかは仕様判断が要る。`REPORT-SPEC.md` は同一モデルの共有を原則とするが、画面専用カードの扱いは既存テストが固定しているため、変更する場合はテストと仕様の更新をセットにする。
- 期限切れと他人の結果の区別: 本人の期限切れだけを専用表示にし、他人のIDは汎用404のままにする境界を守る必要がある。実装時に所有者判定の既存条件（`owner` 一致）を崩さないこと。

## 検証方法（本調査で実施したこと・再現手順）

- コード確認: `poc/src/web-report.mts`（`renderReportSections`・`dashboard`・`riskSection`・`gapsSection`・`categoriesSection`・PDF側）、`poc/src/web-score.mts`（`summarizeWebAudit` のカバー率算出、`priorityOf`、`buildAuditReportModel`、`describeSummary`）、`poc/src/web-ui.mts`（`statusMessage`・`toolbar`・`recentJobsSection`）、`poc/src/web-audit-routes.mts`（期限と404分岐）、`poc/src/web-types.mts`（状態型）、仕様書 `REPORT-SPEC.md`・`DIAGNOSTIC-RULES.md`・`DIAGNOSTIC-MODES.md`、設計資料 `/tmp/securi-design/08-ui-visualization.md`、既存レビュー `docs/ui-review-2026-12-14/12-results.md` と `05-dataviz.md`。
- 実測（本番・読み取りのみ）: `docker ps`・`docker images` で稼働イメージを特定し、`releases/public-20261214-uiux2/src/web-report.mts` の順序配列・`gapsSection` 本体・カバー率算出・404分岐を読み取り、コンテナ内のトップ応答が200であることを確認した。診断送信はしていないため、送信後の結果画面のスクリーンショットは取得していない。
- 実装後の検証: 上記タスク表のテストに加え、`SECURI_OWN_HOST=example.test node --test test/web-report.test.mjs` 等の単体実行と、公開向け・内部向け・分母0・期限切れの4形の目視（ローカル描画）を行う。本番反映後の目視は承認後に別途行う。

## Key files

- [web-report.mts](poc/src/web-report.mts)
- [web-score.mts](poc/src/web-score.mts)
- [web-ui.mts](poc/src/web-ui.mts)
- [web-audit-routes.mts](poc/src/web-audit-routes.mts)
