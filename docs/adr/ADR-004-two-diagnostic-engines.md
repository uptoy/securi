# ADR-004 診断は 2 エンジン併存（Web 採点／CLI 簡易）

- 状態: 現状追認。統合可否は未決定（`docs/adr/INDEX.md` の移管候補 ADR-004、R12-03）
- 対象範囲: Web 診断の採点（`poc/src/web-score.mjs`）と CLI 簡易診断の評価（`poc/src/evaluate.mjs`）

## 背景

Securi には異なる入口と異なる評価規則を持つ診断経路が 2 つある。

1. Web 診断: `poc/bin/portfolio.mjs` が起動する HTTP サーバの診断設定で実行される。検査行の集合を `poc/src/web-score.mjs` の `summarizeWebAudit` が採点し、`buildAuditReportModel` が結果画面・HTML・PDF の共通モデルを作る。
2. CLI 簡易診断: `poc/bin/diagnose.mjs` の `simple` モード等で実行される。取得済みの値を `poc/src/evaluate.mjs` の `evaluateSite` が項目・分野・総合の等級に集約し、`poc/src/render.mjs` 等が報告書を作る。

現行コードで確認できる規則の違いは次のとおりである。

- Web 採点（`WEB_SCORE_METHOD`、公開設定評価 v2）: 項目の状態は `observed` / `review` / `missing` / `unconfirmed` / `not-applicable` の 5 種で、未知の状態値は `normalizeWebStatus` が `unconfirmed` へ寄せる。配点は確認 100 点・要確認 50 点・設定なし 0 点で、未確認と対象外は採点から除外し（0 点にしない）、必須分野が未完了なら総合等級は判定不能、任意の採点分野が未完了ならその分野を総合に含めず上限を A とする。総合点は含めた項目の平均で、等級は閾値（S 95 点以上から D 50 点未満）で付ける。
- CLI 簡易診断（`EVALUATION_METHOD`、簡易診断の評価規則 v2）: 数値の点数は使わない。項目等級は規則で決め、分野等級はその分野の項目等級の最も低いもの、総合等級は分野等級の最も低いものに合わせる。未確認の項目は最低等級の計算からは除くが、その分野と総合の上限を A とする。必須分野（通信の暗号化・安全なブラウザ設定）に未確認があれば総合は判定不能とする。未知の等級表記は未確認として扱う（`aggregate` のコメントが R12-06 への対応を示す）。
- 入出力の形も違う。Web 側の核は検査行（`status` と `category` を持つ `checks`）であり、CLI 側は応答ヘッダーや DNS 記録等の取得値から `evaluateSite` が項目を作る（`docs/specifications/DATA-SCHEMA.md` の「Web 報告形と CLI の findings.json とは別物」という記載と一致する）。

## 問題

同じ対象でも、評価規則が違えば総合等級は一致しないことがある。このまま併存させるか、どちらか一方へ統一するかを決めずに規則を寄せ合うと、どちらの経路の報告も根拠を失う。

## 比較した選択肢

### 選択肢 A: 2 エンジン併存を追認し、統合は未決定として残す（採用）

- Web は `WEB_SCORE_METHOD`、CLI は `EVALUATION_METHOD` の現行規則をそれぞれ正とする。
- 規則の差異はエンジンごとに明文化された定数（版付き）で保持し、片方へ寄せる変更は統合の決定を待つ。

### 選択肢 B: CLI 簡易診断を Web 採点へ統一する

- 検査行の集合を作って Web の採点器へ渡す形にすれば、総合等級の方式は 1 つになる。
- しかし CLI の入力（取得値から項目等級を決める規則）は Web の検査行とは別の形で書かれており、統一には項目側の規則まで寄せる必要がある。CLI の報告書（`render.mjs` 系）と Web の共通モデル（`buildAuditReportModel`）の出力差も吸収しなければならない。

### 選択肢 C: Web 診断を CLI の等級集約へ統一する

- Web 側も「最も低い分野等級」方式に寄せられるが、Web の必須分野の扱い（未完了で判定不能、任意分野は除外して上限 A）と、未確認を採点から除外する現行の配点方式を捨てることになる。結果画面・HTML・PDF が共有する `buildAuditReportModel` の前提も変わる。

### 選択肢 D: 両エンジンの規則を今すぐ同一化する

- 差異を解消する形だけを先に決めると、どちらの規則が正しいかを検証する根拠なしに報告書の意味が変わる。R12-03 の統合可否の判断が先行すべきであり、本書では扱わない。

## 採用方針

選択肢 A を採用する。本 ADR の決定は「現状の併存を追認し、統合可否は未決定のまま残す」ことであり、統合そのものは決めない。

- Web 採点の正本は `poc/src/web-score.mjs` の `WEB_SCORE_METHOD` と `summarizeWebAudit`。
- CLI 簡易診断の正本は `poc/src/evaluate.mjs` の `EVALUATION_METHOD` と `aggregate` / `evaluateSite`。
- どちらか一方の規則を他方へ転用する変更は、統合の決定（R12-03 の扱い）なしには行わない。
- 共通方針として両方に言える原則（判定不能≠安全、未知の状態や等級は未確認として扱う）だけは維持する。

## 採用理由

- 両エンジンの規則は版付きの定数としてコード内に明文化されており、入力の形と出力の消費者（Web は共通レポートモデル、CLI は個別の描画）が異なるため、現行のままでは分離が成立している。
- 統合には項目規則と報告書モデルの統一が伴い、小さな寄せでは済まない。影響範囲を見積もったうえで判断すべきであり、INDEX.md も統合可否を未決定としている。
- 併存を追認しつつ規則の所在を定めることで、「どちらの経路の等級か」を追跡可能にできる。

## 不採用理由

- 選択肢 B・C は規則と出力モデルの双方を変えるため、統合の決定なしに進めると報告の意味を変えてしまう。
- 選択肢 D は検証なき同一化であり、現行コードの差異（配点方式と最低等級方式の違い）を根拠なく消すことになる。

## トレードオフ

- 同じ対象について、入口によって総合等級が異なる場合がある。利用者への説明では経路ごとに規則が別であることを前提にしなければならない。
- 項目の見直しは両エンジンで行う必要がある。片方だけ直した規則は、もう一方へ自動では反映されない。
- Web 側の規則は `docs/specifications/DIAGNOSTIC-RULES.md` の要約と細部で表現が異なる場合がある。矛盾する場合は AGENTS.md の優先順位どおりコード実物を正とし、本書もコードに追随する。

## 影響範囲

- 報告書: Web の画面・HTML・PDF は `buildAuditReportModel` のモデルを共有し（`docs/specifications/REPORT-SPEC.md`）、CLI の報告書は別経路で描画される。等級の見せ方を変える変更は両経路の確認を要する。
- 診断規則の変更: `WEB_SCORE_METHOD` と `EVALUATION_METHOD` の変更は版と変更履歴の更新を伴う（両定数が版と履歴を持つ）。一方だけの変更を他方の仕様として扱わない。
- 診断項目の一覧表は本 ADR の対象外であり、別途扱う。

## 承認

- 本 ADR は `docs/adr/INDEX.md` の移管候補 ADR-004 を、現行コード（`poc/src/web-score.mjs`、`poc/src/evaluate.mjs`）と照合して「現状追認・統合未決定」として正式化したものである。統合の可否と時期は決めていない。

## 再検討条件

- R12-03 の統合可否が決定されたとき。
- 両エンジンの入力モデル（検査行の形）が統一され、規則寄せの見積もりが変わったとき。
- 併存による等級の不一致が利用者への説明や報告の正しさに影響すると具体的に示されたとき。

## 根拠（コードとの照合先）

- `poc/src/web-score.mjs`（`WEB_SCORE_METHOD`、`normalizeWebStatus`、`summarizeWebAudit`、`buildAuditReportModel`）
- `poc/src/evaluate.mjs`（`EVALUATION_METHOD`、`aggregate`、`evaluateSite`、未知等級を未確認として扱う分岐）
- `poc/bin/diagnose.mjs`（CLI 入口とモード）、`poc/bin/portfolio.mjs`（Web 入口）
- `docs/specifications/DIAGNOSTIC-RULES.md`、`docs/specifications/DATA-SCHEMA.md`、`docs/specifications/REPORT-SPEC.md`（エンジン別の扱いの要約）
- `docs/adr/INDEX.md`（移管候補 ADR-004 の状態と R12-03）
