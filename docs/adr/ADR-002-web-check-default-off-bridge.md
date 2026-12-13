# ADR-002 Web-Check 既定 OFF と bridge 隔離

- 状態: 採用中（R10-01 条件付きリスクあり。`docs/adr/INDEX.md` の移管候補 ADR-002 を正式化）
- 対象範囲: vendored OSS `web-check/` の利用方法と `poc/src/web-check-bridge.mts` / `poc/src/web-check-adapter.mts` による接続

## 背景

Web-Check は vendored OSS として `web-check/` に同居するローカル診断ツールである。Securi 本体は `poc/` であり、vendored OSS 本体は変更禁止とされている（AGENTS.md）。Web-Check の結果を診断に取り込むには、本体を触らずに接続する隔離層が必要だった。

現行コードで確認できる前提は次のとおりである。

- 入口は `poc/bin/portfolio.mjs` の `loadPortfolioAuditSettings` で、`PORTFOLIO_WEB_CHECK` が正確に `'1'` のときだけ `inspectWebCheck`、`webCheckFetchJson`、`webCheckBaseUrl` を設定する。未設定時は `inspectWebCheck` が `false` となり、fetch 関数も base URL も渡されない。
- `poc/src/web-audit.mjs` は `inspectWebCheck` が真で、かつ詳細モードの Web-Check 予算にハンドラがある場合だけ橋を通す。`webCheckBudgetForMode` は詳細モード以外では空のハンドラ列を返し、公開取得のみの詳細モードではハンドラの部分集合、自ホストの詳細モードでは許可ハンドラの全件を返す。
- ブリッジ本体は `poc/src/web-check-bridge.mts` で、Web-Check 本体ではなく新規ファイルとして作る方針が冒頭コメントに明記されている。宛先は既定 `http://127.0.0.1:3000` で、ループバック（127.0.0.1 / localhost / ::1）以外は `TypeError` として拒否する（`normalizeBaseUrl`）。
- ブリッジは集約エンドポイント `GET /api` を呼ばず、各チェックを個別に呼ぶ。許可ハンドラは `ALLOWED_WEB_CHECK_HANDLERS` の列挙に限られ、タイムアウト・`{ skipped }` / `{ error }` / 異形ペイロードはすべて未確認の所見になる。成功扱いにはしない。
- 実際の取得は `poc/bin/portfolio.mjs` の `webCheckFetchJson` で、`redirect: 'error'` と `credentials: 'omit'` を付けている。コメントは、侵害されたループバック Web-Check が内部宛先へ誘導できないようにする意図を R10-01 への言及とともに残している。
- 変換は `poc/src/web-check-adapter.mts` が担い、所見は Web 診断の検査行へ寄せる。確度と深刻度は専用欄に残し、通常の状態値へは寄せない。

## 問題

外部ツールである Web-Check を診断経路へ組み込む場合、次を同時に満たす必要があった。

1. 既定では診断の動作を変えないこと（有効化は運用者の明示的な選択に限る）。
2. Web-Check 本体を変更せず、侵害や誤設定の影響を橋の境界で止められること。
3. Web-Check 側の失敗を「合格」や「設定なし」へ書き換えないこと。

## 比較した選択肢

### 選択肢 A: 既定 OFF＋bridge 隔離（採用）

- `PORTFOLIO_WEB_CHECK=1` の明示設定でのみ有効化し、既定は OFF。
- 接続は `poc/src/web-check-bridge.mts`（取得）と `poc/src/web-check-adapter.mts`（変換）に隔離し、`web-check/` 本体には手を入れない。
- 宛先はループバック限定、リダイレクトは拒否、呼び方はチェック単位に限定する。
- 失敗時は未確認の所見を生成し、診断全体の成功とも失敗ともしない。

### 選択肢 B: Web-Check を既定で有効化し、本体を直接組み込む

- 結果は常時得られるが、既定 OFF という安全側の前提を失い、vendored 本体の変更や、その内部の通信制御に依存することになる。診断対象 URL が外部ツールへ渡る範囲も広がる。

### 選択肢 C: Web-Check を使わず、同等の検査を Securi 側で再実装する

- 隔離の必要は消えるが、Web-Check が持つ検査範囲を自前で再現するコストが発生する。現行の橋が既に持つ「個別呼び出し・未確認への落とし込み」という境界も作り直すことになる。

### 選択肢 D: Web-Check の集約エンドポイントで全件取得する

- 呼び出し回数は減るが、ブリッジ冒頭コメントが前提とする「対象 URL を外部へ送らない」「1 件ずつ呼ぶ」方針と矛盾する。失敗時の個別判定も難しくなる。

## 採用方針

選択肢 A を採用し、現行方式を追認する。

- 有効化は `PORTFOLIO_WEB_CHECK=1` の明示設定に限る。既定 OFF を崩す変更はこの ADR の再検討を伴う。
- `web-check/` 本体は変更しない。改変は `poc/src/` の bridge / adapter / normalize に隔離する（AGENTS.md）。
- 宛先はループバック限定とし、リダイレクト追従は許可しない。集約エンドポイントは呼ばない。
- Web-Check の失敗・skip・タイムアウトは未確認として扱い、合格へ書き換えない。

## 採用理由

- 既定 OFF のため、未設定の環境では診断設定自体に Web-Check のキーが入らず、従来の動作が保たれる。設定コメント（`poc/bin/portfolio.mjs` の Web-Check bridge 節）が「opt-in only」と明記している。
- ループバック限定と `redirect: 'error'` により、橋の境界で宛先の誘導を止められる。非ループバックの base URL はブリッジ生成時に `TypeError` で拒否される。
- 失敗を未確認に落とす変換がブリッジとアダプタの両方にあり、「判定不能≠安全」（`docs/specifications/DIAGNOSTIC-RULES.md`、AGENTS.md）の原則と整合する。

## 不採用理由

- 選択肢 B は本体系の前提である vendored 本体不変更と既定 OFF を両方崩す。
- 選択肢 C は検査の再実装と保守を引き受けることになり、現時点で採用する必然性がコード上に示されていない。
- 選択肢 D は個別チェックの失敗を分離できず、対象 URL の送信範囲に関するブリッジの前提を壊す。

## トレードオフ

- 既定 OFF のため、Web-Check の検査範囲は明示的に有効化した環境でしか得られない。結果の有無が環境設定に依存する。
- ループバック限定のため、Web-Check を別ホストで運用する構成は取れない。base URL の変更はループバックの範囲内に限られる。
- R10-01 の条件付きリスクは残るものとして INDEX.md と `docs/security/THREAT-MODEL.md` に記録されている。リダイレクト拒否とループバック限定はコードで確認できる緩和策だが、本 ADR はリスクの解消を主張しない。有効化時は両文書の記載を前提に運用する。
- ブリッジはチェックごとに所見を作るため、Web-Check 側の応答形式変更は橋とアダプタの追随を必要とする。

## 影響範囲

- 設定: `PORTFOLIO_WEB_CHECK` と `PORTFOLIO_WEB_CHECK_BASE_URL` の扱いは `docs/specifications/API.md` の環境変数表に従う。有効化には Basic 認証が前提となる診断設定の枠組み（`poc/bin/portfolio.mjs`）の中でだけ設定される。
- 診断範囲: Web-Check の呼び出しは詳細モードの予算内（`poc/src/web-audit.mjs` の `webCheckBudgetForMode`）に限られる。モードを広げる変更はこの隔離の前提を変える。
- vendored 管理: `web-check/` の更新方法自体は ADR-003（未決定）の対象であり、本 ADR は接続方式だけを定める。

## 承認

- 本 ADR は `docs/adr/INDEX.md` の移管候補 ADR-002 を、現行コード（`poc/bin/portfolio.mjs`、`poc/src/web-audit.mjs`、`poc/src/web-check-bridge.mts`、`poc/src/web-check-adapter.mts`）と照合して正式化したものである。R10-01 のリスク評価自体は原簿側の記録に委ね、本書では緩和策の範囲だけをコードで確認した。

## 再検討条件

- R10-01 の評価が変わり、有効化の条件や緩和策の追加が決まったとき。
- Web-Check を別ホスト運用にする要件が生じ、ループバック限定の前提を見直すとき。
- vendored 管理方針（ADR-003）が決まり、Web-Check の更新と検証の手順が変わるとき。
- 既定 OFF を改める判断が別途承認されたとき。

## 根拠（コードとの照合先）

- `poc/bin/portfolio.mjs`（`PORTFOLIO_WEB_CHECK` のゲート、`webCheckFetchJson` の `redirect: 'error'`）
- `poc/src/web-audit.mjs`（`webCheckBudgetForMode`、詳細モードへの限定、失敗時の未確認生成）
- `poc/src/web-check-bridge.mts`（冒頭の前提コメント、ループバック検証、許可ハンドラ列挙、未確認への落とし込み）
- `poc/src/web-check-adapter.mts`（所見への変換、確度と深刻度の保持）
- `docs/security/THREAT-MODEL.md`、`docs/adr/INDEX.md`（R10-01 条件付きリスクの記録）
