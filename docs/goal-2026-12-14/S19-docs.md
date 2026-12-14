# S19 ドキュメント・仕様整合性 — 所見

- 担当: S19（調査と実装計画のみ。ソース編集なし、コミットなし）
- 調査日: 2026-12-14。対象は `docs/specifications/`、`docs/security/`、`docs/operations/`、`docs/architecture/` と現行実装（ローカル `.mts` 実物＋本番公開仕様の実測記録は S01/S05 の実測を出典として引用し、本書では本番へ新規接続していない）。
- 方法の区別: 「コード確認」はファイルを開いて分岐を読んだこと。「実測（引用）」は S01/S05 が本番読み取りで得た記録。「文書確認」は仕様書本文の照合。本書に本番 IP・パスワード・env 値・クッキー値は書かない（ドメイン名と設定キー名は可）。

## 結論の要点

1. 仕様書群は「ローカル HEAD 世代」（ログイン必須・2択表示・同意検証は条件付き）の記述で止まっており、承認済み決定「一般公開仕様を維持する」（ログイン不要、URL入力と同意チェックのみ、簡易・詳細・本格の3択、能動診断の実行制限は維持）と本番公開モードの実態の双方と矛盾する箇所が6系統ある（§2）。
2. 最も危険なのは認証・モード語彙・同意の3点で、正本化（S01）が済む前に仕様だけ直すと「どのコードの仕様か」が固定できない。順序は S01（Git単一正本化）→ 本書 T1〜T4（安全境界の仕様）→ T5〜T10 の順を提案する。
3. 文書同士の矛盾（コードを引くまでもなく食い違う）も2件ある。`DIAGNOSTIC-CATALOG` §N の採点方式と `DIAGNOSTIC-RULES`、および免責文の正本を巡る `SECURITY-POLICY` §3 と `REPORT-SPEC` である。
4. `docs/operations/APPROVAL-REGISTRY.md` は更新要。同意有効化について「別承認のまま」と「本番反映済みではない」と「公開モードで本番反映済み」が同居し、現行本番の記述（crawl5）が本番実態（公開モード版ツリー）より古い（実測・引用：S05、S04）。
5. 設計 zip（`/tmp/securi-design/` 00〜13）は「設計候補であり実装済みとは扱わない」と自己規定しており、Goal §10 保留項目（SQLite 等の新規導入、CRM、企業情報補完、分析、ダークモード、メール欄）と概ね対応する。ただし zip は `/tmp` 上で非正本であり、repo 内のどこからも参照先として固定されていない（§4 対応表）。

## 1. 現状（実測・引用とコード確認・文書確認を分ける）

### 1.1 本番公開仕様の実態（実測・引用：S01/S05）

- 本番は同意ゲート有効＋公開モード＋サーバー発行トークンによる所有者分離で稼働する。公開モードでは固定の公開所有者を常時返し、`Authorization` ヘッダは読まれない（ログイン不要）。稼働イメージの元は `releases/public-20261214-uiux2` で、公開機能一式（本格選択可 `honkaku`→`public-honkaku`、`publicAccess`、IP受付制限、クライアントトークン）は Git の `integrate/20261214` と一致する（S01 実測）。
- 本格（`honkaku`）は受動検査の最大実施であり、能動検査ではない。未実施項目は報告書に明示される（S01 コード確認）。
- チェックボックス由来の記録は `passive-check` のみで、能動検査や `content-check` へ昇格しない。本番は自社ドメイン詳細でもチェックがあれば受動ティア（`public-detailed`）へ降格して受理する分岐を持つ（S05 コード確認）。

### 1.2 ローカル HEAD の実態（コード確認：本書で開いた）

- `poc/src/web-audit-routes.mts:298-299`: `REGISTERED_MODES = simple/detailed`、`FORM_MODES = simple/detailed/public/verified/challenge`。`honkaku` はフォーム許可リストに無い。
- `poc/src/web-ui.mts:290-293,317,365,424,474`: 本格診断は「表示専用の案内」で「フォームからは利用できません」「管理者向けLab環境でのみ」と明記される表示専用扱い。ラジオは `simple`/`detailed` の2択（`:302,306`）。すなわちローカルは本番と異なる2択・本格表示専用形である。
- `poc/src/web-ui.mts:380`: 同意チェックは `name="consent" value="1" required` で送信される（S05 確認どおり）。`poc/bin/portfolio.mjs:656`: `PORTFOLIO_AUTH` の許可値は `cloudflare`/`iap`/`basic` のみで、公開モード値はローカルに無い。`:466-470` の `isConsentGateEnabled` は `PORTFOLIO_CONSENT=0` のみ無効化、台帳ファイル設定でも有効化する条件付き既定である。
- スコア非表示: `poc/src/web-score.mts:1147,1906` と `describeSummary` は公開情報の点検（`publicLookup`）では総合点・等級・項目／分野配点を表示せず内部値だけを残す。`showScore = internal && !publicLookup`。一般利用者向け総合スコア非表示はコードでは実現済み（ローカル・本番共通の方向）。
- レーダー残存: `poc/src/web-report.mts:266-277,334,450`、`poc/src/render.mts:241,400`、`poc/src/web-score.mts:1218` にレーダー描画が残る。承認済み決定「レーダーは件数付き積み上げ棒グラフ等へ置換」と未整合（実装側タスクは S12 担当、本書は仕様側の欠落を扱う）。
- 問い合わせ導線: `poc/src/web-ui.mts`、`web-report.mts`、`render.mts` に問い合わせ窓口へのリンクは存在しない（`aigent-ace.com` の文字列は `AUTHORIZATION.md` のホスト条件の記述のみ、コード確認）。メール欄・メール通知の実装も無い（承認済み決定どおり「追加しない」状態だが、誘導先リンク自体が未設置）。

### 1.3 仕様書群の現行記述（文書確認）

- `DIAGNOSTIC-MODES.md`（全3行）: 「本格診断に当たる単一の入口は無い (R12-13)」「簡易表示は subset の表示投影」。
- `API.md`: フォーム mode 写像表に `honkaku`/`public-honkaku` が無い。認証は「診断設定がある場合はBasic必須」、環境変数は58種、`role` は権限判定に使わない。
- `SECURITY-POLICY.md` §1.4/§2.2、`AUTHORIZATION.md`、`THREAT-MODEL.md`: 「診断設定がある場合はBasic認証が必須」「セッションとCookieは発行しない」「`/healthz` 以外は認証子の検証で所有者が解決されなければ401」「詳細は `https://aigent-ace.com/` だけハードコード」「チェックボックスには `name` 属性が無く送信されない」。
- `CONSENT-POLICY.md`: R09-01/R09-02 は修正済みとして「全診断モードで有効な記録が必須（simple/public系は passive-check、detailed系は content-check）」と書く。一方 `SECURITY-POLICY.md` §2.2 は「Web経路では記録が供給されない」「CLI経路は台帳を読まない」が未解消の欠陥として残存する。
- `DIAGNOSTIC-RULES.md`: 総合等級は分野等級の最低値（v3）。`DIAGNOSTIC-CATALOG.md` §N（`:249`）: 「総合等級は分野等級の最低値ではなく、項目平均を閾値で等級化」。
- `REPORT-SPEC.md`: 免責文の正本はコード `REPORT_DISCLAIMER`（`web-score.mts`）。`SECURITY-POLICY.md` §3: 「免責文の正本は `REPORT_DESIGN.md` の必須文」。
- `INFRASTRUCTURE.md`: 現行本番は crawl5、切替後確認は「匿名401→認証付き診断」。`APPROVAL-REGISTRY.md`: (b)「同意とoffline CRLはOFF」「本番crawl5」、同意有効化「別承認のまま」、追加承認表の同意行「本番反映済みではない」、同表の UI/UX 行「本番公開ツリー（公開モード・本格診断選択可）へ3方向マージ…本番反映済み」。

## 2. Goal目標との差分（矛盾箇所の列挙）

承認済み決定「一般公開仕様を維持する。本番の一般公開仕様を維持する（ログイン不要、URL入力と同意チェックのみ、簡易・詳細・本格の3択、能動診断の実行制限は維持）。一般利用者向け総合スコアは非表示。レーダーは置換。ダークモードは保留。問い合わせは既存窓口へ誘導。メール欄・メール通知は追加しない。SQLite等の新規導入は別フェーズで保留」に対する差分を、重要度順に列挙する。

| # | 領域 | 仕様書の記述 | 本番公開仕様／承認済み決定 | 判定 |
|---|---|---|---|---|
| D1 | 認証 | 診断設定時はBasic必須、他経路は401、Cookie発行なし（API/SECURITY-POLICY/AUTHORIZATION/THREAT-MODEL） | ログイン不要の公開モード（固定公開所有者、トークン所有分離、Cookie発行あり）（実測・引用 S05） | 矛盾。安全境界の正本が誤り |
| D2 | 診断方式・本格 | 本格に単一入口なし、FORM_MODES 5値、詳細は自社ドメイン限定（DIAGNOSTIC-MODES/API） | 3択（簡易・詳細・本格）選択可、本格は受動最大実施、外部ドメイン詳細は `public-detailed`（実測・引用 S01） | 矛盾。ローカル2択表示専用形とも不一致 |
| D3 | 同意ゲート | 文書間で矛盾（下記） | 台帳有効時は受付・実行の両方で検証、チェック記録は passive のみ、本番は自社詳細を降格受理（S05） | 矛盾。条件付き既定の説明も不一致 |
| D4 | 総合スコア非表示 | 公開時に伏せる規則が仕様に無い。採点分野表だけが残る（DIAGNOSTIC-RULES/CATALOG/REPORT-SPEC） | 一般利用者向け総合スコアは非表示（コード実現済み：`web-score.mts`） | 欠落。コードにあって仕様に無い |
| D5 | 採点方式 | CATALOG §N は項目平均、RULES は分野最低値 | コードは v3 最低値（`WEB_SCORE_METHOD`） | 文書同士の矛盾。CATALOG §N が古い |
| D6 | レーダー | REPORT-SPEC に可視化の規定が無い | レーダーは件数付き積み上げ棒等へ置換（承認済み決定） | 欠落＋実装残存（S12担当） |
| D7 | 問い合わせ導線 | 仕様に窓口・配置の規定が無い | 既存の AIGENT ACE 株式会社問い合わせ窓口へ誘導、メール欄は追加しない | 欠落。実装もリンク未設置 |
| D8 | 現行本番の同一性 | crawl5 が現行、匿名401が切替後確認（INFRASTRUCTURE/DEPLOYMENT/APPROVAL-REGISTRY 一部行） | 現行は公開モード版ツリー（`public-20261214-uiux2` 由来イメージ）、匿名は同意画面が返る（S01/S05実測） | 矛盾。運用手順が本番を誤らせる |
| D9 | 免責文の正本 | SECURITY-POLICY §3 は REPORT_DESIGN.md、REPORT-SPEC はコード | コード `REPORT_DISCLAIMER` が正本（AGENTS.md 優先順位） | 文書同士の矛盾 |
| D10 | 詳細診断の許可条件 | 詳細受理は特定ホストのハードコード条件のみ、チェックは名前なしで送信されない（AUTHORIZATION） | チェックは `name="consent"` で送信されサーバー記録を作る。本番は降格受理（S05） | 矛盾。少なくともチェック属性の記述は事実誤認 |

補足（D3 の内訳）: `CONSENT-POLICY.md` は R09-01/02 を修正済みとして「detailed系は content-check が必須」と書くが、ローカルコードは自社詳細をチェックのみで受理せず拒否し（`web-audit-routes.mts:891` の専用メッセージ）、本番は降格受理する（S05）。`SECURITY-POLICY.md` §2.2 の「記録は供給されない／CLIは台帳を読まない」は S04/S05 の再検証で解消確認済みであり古い。3文書が3つの異なる同意像を書いている。

補足（数値非表示の範囲）: 承認済み決定は「一般利用者向け総合スコアは非表示」であり、コードは総合点・等級に加え項目・分野配点まで伏せる（内部向けのみ表示）。仕様には「何を・どの面で・どの条件で伏せるか」の定義が無いため、T4 で内部／外部の面ごとの規則として書き、等級凍結の承認（APPROVAL-REGISTRY (f)）とは分けて記録する必要がある。

## 3. 具体的実装タスク（文書訂正。コード変更を伴う項目は担当フェーズを明記）

前提の順序: T1〜T3 は S01 の Git 単一正本化（どのブランチを正本とするか）の決定後に着手する。正本が決まる前に仕様を書くと、ローカルの2択表示専用形と本番の3択公開モード形のどちらを仕様化するかが固定できない。いずれのタスクも本フェーズでは実施せず、次フェーズの計画として記載する。

| ID | 対象ファイル | 変更内容 | テスト・確認 | 工数 | 優先度 |
|---|---|---|---|---|---|
| T1 | `docs/specifications/DIAGNOSTIC-MODES.md`、`docs/specifications/API.md` | モード語彙を正本分支に合わせて再定義する。本格（`honkaku`）は受動検査の最大実施であり能動検査ではないこと、フォーム値から内部記録モード（`public-honkaku` 等）への写像、未実施項目の明示、3択の比較表の正本をここに固定する。CLI語彙（simple/tls/detail）との混同禁止は維持する | `grep -n honkaku` で写像表とコード `FORM_MODES` の一致を確認。既存テスト `web-ui-three-tier.test.mjs` の期待値と用語が一致すること | 0.2人日 | P0（ブロッカー：S01の正本決定） |
| T2 | `docs/security/AUTHORIZATION.md`、`docs/security/SECURITY-POLICY.md` §1.4、`docs/security/THREAT-MODEL.md`、`docs/specifications/API.md`（認証段落と env 表） | 公開モードを正規の認証分岐として書き加える。`PORTFOLIO_AUTH` の公開モード値、固定公開所有者、トークン所有分離（Cookie発行の事実と失効条件）、「診断設定時はBasic必須」の例外条件、公開時に同意ゲート無効なら起動拒否のガードを明記する。Basic/Cloudflare/IAP の記述は非公開モードの条件付き規則として残す | 公開モードの起動時ガードと所有者分離の結合試験（S05 の追跡先）が存在すること。仕様中の env キー名が `portfolio.mjs` の実物と一致すること（値は書かない） | 0.3人日 | P0（ブロッカー：S01） |
| T3 | `docs/security/CONSENT-POLICY.md`、`docs/security/SECURITY-POLICY.md` §2、`docs/security/AUTHORIZATION.md`（詳細許可節） | 同意像を1つに統一する。台帳設定時は受付・実行の両方で検証すること、チェック記録は `passive-check` のみで昇格しないこと、条件付き既定（台帳未設定・明示無効時は検証なし）を「保証されない範囲」として正直に残すこと、自社詳細の扱い（ローカルは拒否、本番は降格受理のどちらを正本仕様とするか）を正本分支の実装に合わせて一文で固定すること。R09-03〜05 の残余は欠陥として維持し仕様化しない | S04/S05 の再現条件で検証する旨を残す。`web-audit-routes` の受付分岐と `web-consent-watch` の再検証の記述がコードと一致すること | 0.3人日 | P0（ブロッカー：S01＋S05の最終決定） |
| T4 | `docs/specifications/DIAGNOSTIC-RULES.md`、`docs/specifications/REPORT-SPEC.md`、`docs/specifications/FINDING-STATES.md`、`docs/specifications/DIAGNOSTIC-CATALOG.md` §N | (a) 公開面での数値非表示の規則を追加する：一般利用者向けは総合点・等級・項目／分野配点を表示せず、内部面のみ表示する。内部scoreが表示等級と一致しない既存の注意は維持する。(b) CATALOG §N の「項目平均」を v3 の「分野等級の最低値」へ訂正する | `web-score.mts` の `showScore`／`showScores` の条件と仕様文が一致すること。CATALOG の等級表（分野最低値の記述がある冒頭節）と §N が矛盾しないこと | 0.2人日 | P0 |
| T5 | `docs/specifications/REPORT-SPEC.md`、`docs/specifications/DIAGNOSTIC-RULES.md` | 可視化の仕様を追加する：レーダーは使わず、分野別は件数付き積み上げ棒等とし、未確認・未実施・対象外を分母の扱いと合わせて定義する。実装は S12 担当に委ね、本書は仕様側の受け入れ条件だけを置く | S12 の置換実装後に、HTML/PDFの両面でレーダー描画が無いことを確認する検査に対応づける | 0.1人日 | P1 |
| T6 | `docs/specifications/REPORT-SPEC.md`（新規節）、`docs/specifications/API.md`（フォーム節） | 問い合わせ導線の仕様を置く：誘導先は既存の AIGENT ACE 株式会社問い合わせ窓口とし、メール欄・メール通知は追加しない。配置（トップ・結果・PDFフッターのどこに置くか）は実装フェーズで決めるが、仕様には「診断結果からの任意相談への導線を優先し、個人情報を集めない」旨を固定する。誘導先URLの正確な値はオペレータ確認後にだけ転記する（本書では値を推測しない） | リンク設置後に、メール入力欄が増えていないこと、禁止語検査（`policy.mts`）を通ること | 0.1人日（URL確認を除く） | P1（ブロッカー：窓口URLのオペレータ確認） |
| T7 | `docs/operations/APPROVAL-REGISTRY.md` | 更新規則に従い追記で是正する（旧行は履歴として残す）。(a) 同意有効化：決定一覧の「別承認のまま」と追加承認表の「本番反映済みではない」に、公開モード本番反映（2026-12-14、UI/UX行が記録済み）により同意ゲート有効で稼働中である旨の追記行を足し、読み方の注意（承認済み≠反映済み）を維持する。(b) crawl5 の「現行本番」行に、公開モード版ツリーへ置き換わった旨の追記行を足す。(c) 公開モード自体（ログイン不要、トークン所有分離）の承認行が台帳に無いため、決定名と日付を付けて新規追記する（承認の有無はオペレータ確認後に書く） | 台帳内の「本番はcrawl5」「本番反映済みではない」が現行主張として残っていないこと（追記行で置換関係が分かること） | 0.2人日 | P0 |
| T8 | `docs/operations/INFRASTRUCTURE.md`、`docs/operations/DEPLOYMENT.md` | 現行本番の同一性と切替後確認を公開モードに合わせて訂正する：現行は公開モード版ツリー由来イメージであること、切替後確認の「匿名401→認証付き診断」は公開モードでは「匿名で同意画面が返る→同意チェック付き簡易診断の完了→トークン所有分離の確認」へ置き換えること（非公開モードの確認手順は条件付きとして残す） | S01/S05 の実測手順と一致すること。本番の確認は読み取り専用で再現できること | 0.2人日 | P1 |
| T9 | `docs/security/SECURITY-POLICY.md` §3 | 免責文の正本をコード `REPORT_DISCLAIMER` に統一し、`REPORT-SPEC.md` と矛盾しない形へ訂正する（`REPORT_DESIGN.md` は草案として扱う） | `grep -rn REPORT_DISCLAIMER docs/` で正本の記述が1系統に揃うこと | 0.1人日 | P1 |
| T10 | `docs/architecture/OVERVIEW.md`、`docs/architecture/DATA-FLOW.md` | 正本化後に、公開モードの実フロー（受付→トークン所有者→同意再検証→3モード投影→非表示規則付き描画）をデータフローへ追記する。Lab二系統とCLI語彙の区別は維持する | フロー図の語彙が T1 の確定語彙と一致すること | 0.1人日 | P2 |

合計は約1.8人日（文書作業のみ。コード変更を伴う T5 の置換実装、T6 のリンク設置、S01/S05 の正本化作業は含まない）。

## 4. 設計 zip（/tmp/securi-design/）と Goal §10 保留項目の対応表

設計 zip の自己規定は「設計候補であり、実装済みとは扱わない。各追加機能は承認後に段階導入する」であり、Goal の承認済み決定（SQLite等の新規導入は別フェーズで保留、DB/CRM等は保留フェーズ）と方向が一致する。ただし zip は `/tmp` 上にあり repo から参照できないため、この対応表自体が「どの設計文書が・どの保留フェーズに・どの条件で解禁されるか」の台帳として機能する必要がある。

| 設計文書 | 内容の要約 | Goal §10 保留項目との対応 | 扱い |
|---|---|---|---|
| 00-README | 追加設計案の総論。入力はURL・方式・同意のみ | 保留の総則 | 参照のみ。正本化しない |
| 01-database | SQLite WAL を第一候補とするDB基盤 | 保留（SQLite等の新規導入は別フェーズ） | 解禁は別フェーズの承認後。本フェーズでは導入しない |
| 02-schema | 28テーブルの論理スキーマ候補 | 01 と一体の保留 | 同上。現行の型正本は `web-types.mts` のまま |
| 03-jobs-access | ジョブ状態遷移、トークン所有分離、Cookie属性 | 部分的に現行化済み（本番トークン所有分離は稼働中）。永続化・再起動復旧は保留 | 所有分離の仕様化は T2。永続ジョブは 01 解禁後 |
| 04-visitor-data | IP・UA等の取得可能範囲、指紋採取の禁止 | 保留（分析フェーズ）。現行は収集しない | 収集を始める前にプライバシー承認が必要 |
| 05-retention-privacy | 保存期限の提案（現行30分保持からの延長は別途承認） | 保留。延長は未承認 | 現行保持の方針を仕様に明記するだけなら T8 の範囲。延長は別承認 |
| 06-site-classification | サイト種別・業種の自動判定 | 保留（精度フェーズ） | 共通検査を省略しない原則は現行仕様と整合。導入は別フェーズ |
| 07-diagnostic-modes | 簡易・詳細・本格の3択、本格でも受動に限定 | 現行化の対象（承認済み決定の範囲内） | T1 で仕様化する。本格の能動化はしない |
| 08-ui-visualization | 件数カード、積み上げ棒、カバー率、PDF経営者要約 | 部分は現行化対象（スコア非表示・レーダー置換は承認済み） | T4/T5 で仕様化。総合点の扱いは「既存承認仕様に従う」とし T4 で固定 |
| 09-company-enrichment | 公開企業情報の補完、出典・確度の保存 | 保留（営業フェーズ） | 診断入力URLの無条件転用禁止が前提。別フェーズ |
| 10-sales-crm | 営業スコア、商談管理、人間レビュー必須 | 保留（CRMフェーズ） | 禁止語・免責の現行規則と矛盾しない範囲でのみ将来導入 |
| 11-analytics | 運営・営業分析の集計項目 | 保留（効果測定フェーズ） | 04 と一体。匿名集計の再識別防止が条件 |
| 12-capacity-operations | 容量概算、2GB VPSでの検証項目 | 保留（01解禁時の一体条件） | DB導入時に一緒に検証する |
| 13-roadmap-acceptance | 実装順序1〜8、受入条件、95点目標 | 全体の工程表 | 順序1（P0/P1・公開安全性・3択・同意台帳・本番確認）は現行フェーズ、2以降は保留 |

注記: Goal §10 の原文は本調査の範囲では repo 内に所在を確認できなかった（承認済み決定の写しは本書冒頭と各 S 担当書に分散する）。上表の「保留項目」はタスク指示書に明記された承認済み決定から起こした対応であり、§10 原文との突合は未解決として §5 に残す。

## 5. ブロッカーと未解決

- ブロッカー1（T1〜T3、T10）: S01 の Git 単一正本化の決定。正本ブランチが `integrate/20261214` 形（3択公開モード）かローカル HEAD 形（2択表示専用）かで、仕様の正文が変わる。本書は「現行は本番公開仕様、承認済み決定は3択維持」を前提条件として書いており、正本決定が逆転した場合は T1〜T3 の前提が崩れる。
- ブロッカー2（T6）: 問い合わせ窓口の正確な URL（または配置先の指定）はオペレータ確認が必要。本書では URL を推測・転記していない。
- ブロッカー3（T7）: 公開モードの承認行を台帳へ追記するには、承認の決定名・日付・範囲の原記録の確認が必要。「本番反映済み」の事実（S01/S05実測）と「承認の記録」は別物であり、実測だけから承認を逆算して書かない。
- 未解決: Goal §10 原文の所在が repo 内に見当たらないこと（§4 注記）。原文が提示されれば対応表の列「保留項目の対応」を再突合する必要がある。
- 未解決: 本番イメージ内 `.mts` と `.mjs` の一部不一致（S01 で4ファイルの手編集が確認済み）がある間、仕様が指す「現行実装」の一点が定まらない。仕様訂正の完了条件には、再ビルド後の `.mjs` が正本 `.mts` と一致すること（drift検査が緑であること）を含めるべきであり、これは文書タスクの範囲外である。

## 6. 検証方法

- 文書検査（次フェーズの実施時に行う）: `grep` で「Basic必須」「401」「Cookieは発行しない」「本格診断に当たる単一の入口は無い」「項目平均」「現行本番:」「本番反映済みではない」などの古い主張が現行文として残っていないことを確認する。履歴として残す場合は「履歴」の注記付きであること。
- コード突合: T1 の語彙は `web-audit-routes.mts` の `FORM_MODES` と `web-ui.mts` のラジオ定義、T2 の公開モードは `portfolio.mjs` の所有者解決、T3 の同意は受付分岐と `web-consent-watch.mts`、T4 の非表示は `web-score.mts` の `showScore`／`showScores` 条件と、それぞれ1対1で対応づける。
- 回帰: 文書のみの変更では `npm test` の結果は変わらないはずであり、変わった場合は文書がコードの実態を誤って固定した兆候として差し戻す。必須コマンド（`build:ts`、`typecheck`、`check:drift`、`npm test`）は S01 の正本化作業と合わせて実行する（本書の執筆時点では未実行。コードに触れていないため）。

## 7. 参照した実物

- 仕様書: `docs/specifications/API.md`、`DIAGNOSTIC-CATALOG.md`、`DIAGNOSTIC-MODES.md`、`DIAGNOSTIC-RULES.md`、`FINDING-STATES.md`、`REPORT-SPEC.md`、`REQUIREMENTS.md`、`DATA-SCHEMA.md`、`OSS-INTEGRATION.md`
- セキュリティ: `docs/security/SECURITY-POLICY.md`、`AUTHORIZATION.md`、`CONSENT-POLICY.md`、`NETWORK-SAFETY.md`、`THREAT-MODEL.md`、`SECRET-HANDLING.md`
- 運用・アーキテクチャ: `docs/operations/APPROVAL-REGISTRY.md`、`INFRASTRUCTURE.md`、`DEPLOYMENT.md`、`docs/architecture/OVERVIEW.md`、`DATA-FLOW.md`、`CODE-MAP.md`、`docs/adr/ADR-009-spec-v3-goal-vs-current.md`
- 実装（コード確認）: `poc/src/web-audit-routes.mts`、`poc/src/web-ui.mts`、`poc/src/web-score.mts`、`poc/src/web-report.mts`、`poc/src/render.mts`、`poc/bin/portfolio.mjs`
- 先行担当の実測記録（引用）: `docs/goal-2026-12-14/S01-prodg.md`、`S04-p0p1.md`、`S05-consent.md`
- 設計 zip: `/tmp/securi-design/00-README.md` 〜 `13-roadmap-acceptance.md`（全14ファイルを開いて確認）

