# S06 487件監査台帳 — 現状と最新化設計（2026-12-14調査）

- 調査基準: リポジトリ HEAD `09317f36`（`git rev-parse --short HEAD` 実測）。作業ツリーには他セッションの未コミット変更があるため、数値が HEAD と作業ツリーで食い違う場合は `git grep HEAD` の値を正とし、その旨を明記する。
- 本ファイルは調査と計画のみである。台帳ファイル自体は編集していない。コミットしていない。

## 1. 台帳の特定

487件台帳はルートの `CODE-REVIEW-FINDINGS.json` である（tracked、`git ls-files` で確認）。混同しやすい別物を先に区別する。

| ファイル | 件数 | 位置づけ | 現在の状態 |
|---|---|---|---|
| `CODE-REVIEW-FINDINGS.json` | 487 | 本調査の対象。R01-R21 コード監査 + D01-D21 ドキュメント監査の全指摘 | tracked。最終更新コミット `dd0004c0` |
| `LEDGER-487-REFRESH-20261214.md` | — | 487台帳の初回リフレッシュ報告（156行） | tracked。`7379100e` で台帳と同梱 |
| `UNVERIFIED50-TRIAGE-20261214.md` | 50行の振り分け | リフレッシュ時点の UNVERIFIED 50件の再検証提案 | tracked。台帳へは `ee008784` で適用済み |
| `securi-oss-audit-v2/SPEC03-LEDGER.md` | 31行 | 別物。spec-v3 §02カタログ29行 + 帳外2行の写像台帳 | **untracked**（`git status --short` で `??`）。487台帳とは無関係 |
| `REMAINING-2026-12-13.md` | — | 履歴（AGENTS.md 優先順位6）。冒頭で現行値でないことを自己宣言 | tracked。現行主張の根拠にしない |

`CODE-REVIEW-MASTER.md` は監査時点（`ad52c90bf4aa`、2026-12-14 07:10 JST）の要約であり、現行の状態区分は持たない。現在値の正本は JSON 側の `status_updated` である。

## 2. 構造（実測）

`CODE-REVIEW-FINDINGS.json` を `python3` で読み取り集計した（本調査の実測）。

トップレベルキー: `commit` / `stamp` / `priority_counts` / `refresh` / `summary` / `findings`。

| フィールド | 内容と実測 |
|---|---|
| `commit` | `ad52c90bf4aa8acb585138c21d0bf5cb3e77cd42`（監査起点。現在HEADではない） |
| `stamp` | `2026-12-14 07:10 JST（監査ウィンドウ06:35-07:10、同時編集中スナップショット）` |
| `priority_counts` | P0=27 / P1=150 / P2=237 / P3=70 / P4=3（合計487） |
| `refresh` | `refreshedAt=2026-12-14`、`head=c6435275bd09...`、`baseReverify=0d9e9259（177行）`、`deltaCommits=0d9e925..HEAD（23コミット）` |
| `summary` | 優先度別 × `status_updated` の内訳 + `TOTAL` + `byStatus`。本調査で再計算し全件一致を確認 |
| `findings[]` | 487行。ID一意487、順序は `R01-01` 始まり `D21-17` 終わり |

各行は13フィールドが全行共通で存在する。

| フィールド | 実測 |
|---|---|
| `id` / `role` / `title` | 例 `R01-01` / `R01` / `R01-01 手作り動的ローダーの量産` |
| `priority` | P0-P4（`priority_counts` と一致） |
| `priority_raw_segment` | 原簿の抜粋。最大200字、118行が200字で切断されている（切断が UNVERIFIED 化の根本原因） |
| `files` | 引用ファイル列。HEADに不在のものが10件ある（§3参照） |
| `track` | `code` 273件 / `documentation` 214件 |
| `status` | 監査時の自由文原文。`open` 441件 + 自由文46件（`fixed: ...`、`duplicate of ...` 等）。原本として不変 |
| `review` | `open` 475件 / `pending-independent-review` 12件 |
| `status_updated` | 現在の状態区分（統制語彙7種、下表）。消費者はこちらを読む |
| `evidence_updated` | 現在HEADでの根拠文。長さ38-525字 |
| `updatedAt` | 全487行が `2026-12-14` で一括。行単位の再検証日は追えない |
| `method` | 2系統のみ。P0/P1 177行 = `0d9e925` 再検証 + `c6435275` への23コミット差分。P2-P4 310行 = `c6435275` 時点のプローブ |

## 3. 現在状態（実測集計）

`status_updated` × 優先度の実測（`summary` と一致を検証済み）。

| Sev | RESOLVED | OPEN | OWNER-GATED | DUPLICATE | FALSE-POSITIVE | DEFERRED-BY-DESIGN | UNVERIFIED | 計 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| P0 | 23 | 1 | 2 | 1 | 0 | 0 | 0 | 27 |
| P1 | 107 | 14 | 5 | 14 | 1 | 9 | 0 | 150 |
| P2 | 50 | 172 | 4 | 4 | 2 | 2 | 3 | 237 |
| P3 | 13 | 49 | 0 | 0 | 1 | 3 | 2 | 70 |
| P4 | 0 | 3 | 0 | 0 | 0 | 0 | 1 | 3 |
| 計 | 193 | 239 | 11 | 19 | 6 | 14 | 5 | 487 |

更新履歴（`git log --oneline -- CODE-REVIEW-FINDINGS.json` 実測）: `4b7d72b0` 台帳化 → `7379100e` リフレッシュ適用（RESOLVED 184 / OPEN 208 / UNVERIFIED 50）→ `8bfce914` D21-15 訂正のサマリ同期 → `ee008784` UNVERIFIED50 トリアージ適用（UNVERIFIED 50→5、OPEN 208→239）→ `e6065985` D15-10 を OPEN 化 → `dd0004c0` R19-01 解決（P1 OPEN 15→14）。HEAD `09317f36` 時点で台帳の最終更新は `dd0004c0` である。

引用ファイルのうち HEAD に不在のものは10件（`poc/src/web-finding-types.mts` / `.mjs`、`poc/node_modules/playwright-core/package.json`、`poc/DATA-FLOW.md`、`poc/STATE-MACHINE.md`、`poc/SECURITY-POLICY.md`、`poc/THREAT-MODEL.md`、`poc/AGENTS.md`、`poc/TEST-MATRIX.md`、`poc/TESTING.md`）。初回リフレッシュ報告の「10 distinct cited paths absent」と一致する（本調査でも再現）。

コード確認（実測ではなくコード読み）: 台帳を検証するスクリプト・テスト・CI はリポジトリに無い。`scripts/` は `check-secrets.sh` のみで、JSON への参照は `docs/ai/SESSION-HANDOFF.md:9` のID参照だけである。前回リフレッシュの不変条件チェック（487行維持・ID順序同一・原本フィールド byte-equal）は `/tmp/securi-wave/` の使い捨てスクリプトで実行され、リポジトリに残っていない（`LEDGER-487-REFRESH-20261214.md` 冒頭と Sanity 節に明記）。

## 4. 陳腐化の実例（HEAD実測と台帳値の差）

以下は本調査で HEAD と台帳を突き合わせて確認した具体的なずれである。いずれも「台帳が間違っている」というより「更新手順が属人的で、コミットと台帳の同期が漏れる」ことを示す。

1. **基準HEADの記録が止まっている。** `refresh.head` は `c6435275` のまま。最終更新コミット `dd0004c0` を記録する欄が無い。`commit` フィールドは監査起点 `ad52c90` であり現在値ではないため、読み手が現在HEADと誤認する余地がある。
2. **R06-02（P1 OPEN）の数値が三者不一致。** 台帳 `evidence_updated` は「57 import( sites（c6435275時）」。`dd0004c0` のコミットメッセージは「57->56」。HEAD での `git grep -c "import(" HEAD -- "poc/src/*.mts"` の合計は55行。数え方（行数かサイト数か、作業ツリーかHEADか）が固定されていない。
3. **R20-03（P1 OPEN）の証拠が未更新。** 台帳は「runtime equivalence extended to 7 modules」。`dd0004c0` は「equivalence 7->10」と主張するが、同コミットの JSON 差分は R19-01 行と `summary` のみで R20-03 行は無変更である（`git show dd0004c0 -- CODE-REVIEW-FINDINGS.json` で確認）。テスト側は `poc/test/ts-skiplist-equivalence.test.mjs:1350` に `EXTRA_PAIRS` が存在する。
4. **最終更新後の5コミットが未反映。** `dd0004c0..09317f36` の `0ec55201`（Stryker）、`783d0bc8` / `f0dd3819` / `eadff75d` / `09317f36`（UX）は `poc/src/web-ui.mts`、`poc/src/web-report.mts` とテストを変更したが、台帳は無変更である。R18/R19 系の行番号を含む証拠は再検証待ち（個別の状態反転の有無は本調査では判定していない）。
5. **行単位の鮮度が追えない。** 全行 `updatedAt=2026-12-14`、`method` は2系統の固定文のみ。どの行をどのHEADで再検証したかが行単位で判別できない。

なお D19-04（P0 OPEN）は現時点でも OPEN が正しいことを確認した。`securi-oss-audit-v2/APPROVAL-DECISION-SHEET.md` は `git ls-files` で空（未追跡のまま）である。

## 5. 更新ドラフト表

最新化の確定手順は §6 のタスクで定義する。本節はその作業表であり、確定時は台帳JSON側へ反映する。状態の提案は「コード確認済み」と「要再検証」を区別する。

### 5.1 P0/P1 の OPEN 15件（D19-04 + P1 14件）

| ID | Sev | 現行状態 | 提案 | 根拠・次アクション |
|---|---|---|---|---|
| D19-04 | P0 | OPEN | OPEN維持 | 本調査で未追跡を確認。APPROVAL-DECISION-SHEET の追跡は他セッション所有（登録簿側も追跡不完了を明記）。追跡された時点で部分解消としてevidence更新 |
| R01-05 | P1 | OPEN | 要再検証 | `poc/src/modes.mts` の逆方向動的読込と許可リストの現存をHEADで再grep |
| R06-02 | P1 | OPEN | OPEN維持・evidence是正 | §4-2の三者不一致を解消する。数え方を `git grep -c` のコマンド全文で固定し、57/56/55の差異理由（行数 vs サイト数）をevidenceに明記 |
| R11-01 | P1 | OPEN | OPEN維持 | 履歴不変は性質上解消不能。流入ゲートの現存確認のみ。CLOSEDにはしない設計を明記 |
| R17-03 | P1 | OPEN | 要再検証 | 永続ストア未導入（SQLITE等は別フェーズ保留の承認事項）のため原則OPEN維持。jobs/proofKey の現行位置を行番号で再確認 |
| R20-03 | P1 | OPEN | OPEN維持・evidence是正 | §4-3。7→10の根拠（`dd0004c0` とテスト側 `EXTRA_PAIRS`）をevidenceへ反映し、76対中10対の残差を明記 |
| R21-01 | P1 | OPEN | OPEN維持 | `User=ubuntu` + dockerグループはインフラ設計判断。承認台帳に決定が無い限りOPEN（DESIGNと混同しない） |
| R21-02 | P1 | OPEN | OPEN維持 | Chromiumサンドボックス無効化の現存を `git grep` で確認 |
| R21-06 | P1 | OPEN | 要再検証 | `dd0004c0` の前段 `cea96cdc` は Trivy ガード導入を主張するが台帳はOPENのまま。ガードの実効範囲をコードで確認し、残差（手動実行の技術的排除の有無）をevidenceに書き分ける |
| R21-07 | P1 | OPEN | 要再検証 | `cea96cdc` は crawl kill-switch を主張するが台帳はOPENのまま。deploy側バジェットが実在するかコード確認。主張と実在が食い違えばOPEN維持が正しく、その記録自体をevidenceにする |
| R21-08 | P1 | OPEN | OPEN維持 | 平文env注入は運用緩和のみで機構不変。緩和策の記録をevidenceに追記 |
| R21-12 | P1 | OPEN | 要再検証 | retire-tools の `node_modules` コピー残存をHEADで確認 |
| D20-04 | P1 | OPEN | 要再検証 | `securi-oss-audit-v2/` 内の疑似リンク残存を再grep。作業ツリーに同ディレクトリの未コミット変更があるためHEAD固定で判定 |
| D20-05 | P1 | OPEN | 要再検証 | 禁止バナー不在の範囲を再grep（`f6108b9e` の見送り主張との突合を含む） |
| D20-06 | P1 | OPEN | OPEN維持 | 事実複製の解消は文書側作業。正本ポインタの現存のみ確認 |

### 5.2 OWNER-GATED 11件

コード上は進んでいても、決定の所有者がオーナーであるため台帳上は閉じない。決定の正本は `docs/operations/APPROVAL-REGISTRY.md` と APPROVAL-LOG であり、本台帳はそれを指すだけにする（状態変更は決定記録後にのみ行う）。

| グループ | ID | Sev | 現行 | 更新条件 |
|---|---|---|---|---|
| consent-enable（本番台帳マウント有効化） | R09-01 | P0 | OWNER-GATED | コード修正済み（コミット記録あり）。本番で同意ファイルを設定しゲートが既定ONになった実測が条件。**P0のまま台帳に残すこと自体が正しい設計** |
| consent-enable | R09-02 | P0 | OWNER-GATED | 同上（CLI経路） |
| consent-enable | R08-01 | P2 | OWNER-GATED | 同上（ファイル未設定デプロイの扱い） |
| 実行証跡ポリシー D5 | R09-09 | P1 | OWNER-GATED | `appendAudit*` の本番配線には D5 決定が前提。配線を読んでも状態は動かさない |
| エンジン統一（ADR-004未決） | R12-03 / D09-04 / R05-05 | P1/P1/P2 | OWNER-GATED | ADR-004 の決定変更が条件。現行は両エンジン共存が設計 |
| 等級凍結 | D09-02 | P1 | OWNER-GATED | APPROVAL-LOG (f) の凍結決定が条件 |
| vendored配置 | D10-06 / R02-07 | P1/P2 | OWNER-GATED | (a2) 承認（exclude+fetch・未追跡化）が条件 |
| dedup配線判断 | R14-09 | P2 | OWNER-GATED | キー半分は修正済み。診断経路への配線判断が条件 |

### 5.3 UNVERIFIED 残り5件

| ID | Sev | 欠けている証拠（何があれば決着するか） |
|---|---|---|
| R03-08 | P2 | 判別共用体の弱い箇所リスト。原簿 `priority_raw_segment` は200字切断で消失。原簿（監査results）の所在確認が前提 |
| R03-09 | P2 | API境界の列挙。同じく原簿の所在が前提（消失なら再監査として生成） |
| R16-10 | P3 | scrypt 4並行時のRSS実測とデプロイ側cgroup上限。負荷実測はLab実行（直列・承認制） |
| R18-14 | P3 | a11yサブクレームの列挙（web-ui / web-report の面別監査から） |
| R19-07 | P2 | 公開点検の HTML/PDF フィクスチャ差分（簡易・詳細両モード） |

### 5.4 P2-P4 の OPEN 224件（グループ別ドラフト）

全件列挙は台帳JSON自体が正本であるため、本節はグループと方針のみ示す。確定時はJSONの各行へ当日付evidenceを付ける。

| グループ | 件数 | 現行 | 最新化方針 | 工数 |
|---|---:|---|---|---|
| P2 OPEN（うち上記以外） | 169 | OPEN | テーマ別一括プローブ方式（gates / wiring / canonical docs を一度確認し行別引用を付ける前回方式を継承）。変更ファイルに紐づく行を優先 | T4に含む |
| P3 OPEN | 49 | OPEN | 同上。R18/R19系は §4-4 のUX5コミット影響分を優先再検証 | T4に含む |
| P4 OPEN | 3 | OPEN | 同上（低優先。ついでに判定） | T4に含む |
| P2/P3 UNVERIFIED | 5 | UNVERIFIED | §5.3のとおり。決着条件が揃うまで推測分類しない | T5 |

## 6. 実装タスク（次フェーズ向け。本フェーズでは実施しない）

前提: 台帳JSONは手編集ではなくスクリプト更新を正とする。根拠は検証済み。`docs/generated/*.json` は自動生成で手編集禁止の領域であり、本台帳はルートの curated ファイルであるため、移動先候補から除外する（生成器を作らない限り）。

| ID | タスク | 対象ファイル | 変更内容 | テスト・検証 | 工数 | 優先度 |
|---|---|---|---|---|---|---|
| T1 | 台帳検証スクリプトをリポジトリに固定 | `scripts/check-ledger487.mjs`（新規） | JSON parse、487件、ID一意、原本（`ad52c90` 版）に対する原本フィールド byte-equal、`status_updated` 語彙7種、`summary` と `priority_counts` の再計算一致、`refresh.head` と実HEADの差分警告をexit 0のまま出力。`node scripts/check-ledger487.mjs` 直接実行を正とする（ルートにpackage.jsonは無い） | 異常系（summary不一致フィクスチャ）でexit 1になることを `/tmp` で確認。正常系でexit 0 | 0.5人日 | 高 |
| T2 | 差分再検証（`c6435275..HEAD`） | `CODE-REVIEW-FINDINGS.json`、`LEDGER-487-REFRESH-20261214.md` | P0/P1 177行は再検証持ち越し + 差分上書き。P2-P4は変更ファイル紐づき行を優先。R06-02 / R20-03 の陳腐化2件（§4-2,3）を是正し、数え方をコマンド全文でevidenceに固定 | T1スクリプトexit 0。引用行をHEADで再grep。`cd poc && npm run build:ts && npm run typecheck && npm run check:drift && npm test` は台帳更新に影響しないが最終確認として実行 | 1人日 | 高 |
| T3 | メタデータ是正 | `CODE-REVIEW-FINDINGS.json` の `refresh` | `refresh.head` を更新し、`refresh.history[]`（日付 / HEAD / 件数サマリ / 実行方式）を追記。`commit` は監査起点である旨を注記。変更行のみ `updatedAt` を当日付に更新し全行一括更新を禁止。`status`（監査時自由文）は原本として不変であることをヘッダ注記 | T1で `history` 整合を検査。`git diff` で原本フィールド無変更を確認 | 0.5人日 | 高 |
| T4 | P2-P4 全310行の再検証 | `CODE-REVIEW-FINDINGS.json` | テーマ別プローブ方式で各行に当日付evidence + methodを付ける。終了条件は「全行に根拠文あり、UNVERIFIEDは理由明記のみ」 | T1 exit 0。サンプル行を独立再grep | 2-3人日 | 中 |
| T5 | UNVERIFIED 5件の決着 | `CODE-REVIEW-FINDINGS.json`（該当5行） | §5.3の決着条件ごとに実施。R16-10 はLab実測（直列・承認制） | フィクスチャ差分・実測ログをevidenceに引用 | 1人日 | 中 |
| T6 | OWNER-GATED 突合表 | `CODE-REVIEW-FINDINGS.json`（11行）+ `docs/operations/APPROVAL-REGISTRY.md`（参照のみ） | 11件が承認台帳の決定と1対1に対応することを確認し、決定IDをevidenceに記録。状態は決定記録まで動かさない | 登録簿とのID突合表を作業記録に残す | 0.5人日 | 中 |
| T7 | 確定手順の文書化 | `docs/development/` の既存ファイルに1節追加（実装フェーズで作成） | 「台帳更新 = JSON差分 + T1実行 + history追記を同一コミットに含める。原本フィールドは触らない。全行updatedAt一括更新禁止」を手順として明記 | 手順どおりに1回更新しT1が通ること | 0.5人日 | 中 |
| T8 | SPEC03台帳の追跡判断 | `securi-oss-audit-v2/SPEC03-LEDGER.md` | tracked化するか履歴として隔離するかのオーナー決定（本タスクは判断の記録まで。487台帳とは別物であることを明記） | 決定後に `git ls-files` で状態確認 | 0.5人日 | 低 |

合計の目安は約7人日（T4に幅がある）。T1-T3が先行して完了条件の核であり、T4-T6は並行可能である。

## 7. ブロッカーと要承認・要オペレータ作業

- R16-10 の RSS 実測にはデプロイ側 cgroup 上限の提示（オペレータ）と Lab での負荷実行（直列・承認制）が必要である。本番への書込みや負荷は本フェーズの範囲外。
- R03-08 / R03-09 は原簿の所在が前提である。監査作業域（リポジトリ外）の結果ファイルが消失している場合は、再監査として列挙を作り直すしかない（工数を別途見積もる）。
- R09-01 / R09-02 の解消は本番有効化の承認事項である。台帳上 OWNER-GATED に留める設計は正しく、勝手に RESOLVED へ動かしてはならない。
- 作業ツリーに他セッションの未コミット変更（`poc/src/render.*`、`web-ui.*`、`web-report.*`、`web-audit-routes.*`、`docs/operations/APPROVAL-REGISTRY.md`、`securi-oss-audit-v2/` 複数ファイル等）がある。再検証は HEAD 固定または専用worktreeで行い、作業ツリーの数値を根拠にしないこと。
- SPEC03台帳（31行）は未追跡であり、消失リスクがある。追跡可否の判断はオーナー事項（T8）。

## 8. 検証方法（本調査の再現コマンド）

```bash
git rev-parse --short HEAD                        # 09317f36
wc -l CODE-REVIEW-FINDINGS.json                   # 9008
python3 -c "import json,collections; d=json.load(open('CODE-REVIEW-FINDINGS.json')); print(len(d['findings']), collections.Counter(r['status_updated'] for r in d['findings']))"
git log --oneline -12 -- CODE-REVIEW-FINDINGS.json
git show dd0004c0 -- CODE-REVIEW-FINDINGS.json    # R19-01 のみ更新されたこと
git grep -c "import(" HEAD -- "poc/src/*.mts"     # R06-02 の数え直し（合計55行）
git ls-files securi-oss-audit-v2/APPROVAL-DECISION-SHEET.md   # 空 = D19-04 は OPEN 維持
git log --oneline dd0004c0..HEAD                  # 台帳未反映の5コミット
```

本調査では対象台帳・コード・テストの編集は行っていない。本ファイルの新規作成のみである。スクリーンショットは画面を扱う担当ではないため取得していない。


