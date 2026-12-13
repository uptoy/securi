# CODE-REVIEW-MASTER 全体監査結果

- 対象コミット: `ad52c90bf4aa8acb585138c21d0bf5cb3e77cd42` (branch feature/own-host-env, working tree dirty during audit)
- 測定スナップショット: 2026-12-14 07:10 JST (audit window 06:35-07:10 JST; working tree was being edited concurrently by an external process, counts are timestamped snapshots)
- 監査体制: R01-R21コード監査 + D01-D21ドキュメント監査 (42担当、読み取り専用で実施、同時稼働上限6)

## 結論

リリース判定は**不合格**です。P0/P1が残存します（下表）。総合点は暫定で約49/100、今回の安全な修正適用後もP0/P1の解消には遠く、95点目標には未達です。作業ツリーは監査中も外部プロセスにより編集され続け、型検査は測定時刻により赤と緑が変動しました（07:0x JSTの当方tsconfig硬化直後はexit 0、その後外部編集中のweb-assets.mtsでTS2552となりexit 1）。数値はすべて時刻付きスナップショットとして扱ってください。

## 規模の実測（2026-12-14 06:40-07:05 JST）

- poc/src: .mts 74件 / .mjs 75件 / 生成ペア74 / 未移行はtarget-lock.mjsのみ1件
- poc/bin: .mjs 24件 + .c 2件（+今回gen-codemap.mjsを追加）
- poc/test: *.test.mjs 112→113件（外部編集中に増加）
- テスト実行 (R20実測、2回一致): tests 2303 / pass 2294 / fail 7 (web-consent-anomaly AL11-F1〜F5、意図的赤) / skipped 2 (固定検証器不在)
- カバレッジ (R20、Node標準): line 91.08% / branch 85.15% / funcs 92.61%
- 型検査: 監査開始時はmodes.mts移行途中で277件→132件→0件へ収束（外部移行作業の完了）。any系・@ts-ignore系は0件を複数担当が確認。asキャスト814行、二重キャスト87件。
- TODO/FIXME/HACK真の残件0件 (R04)。console.*はsrcに3行のみ。

## 最重要指摘 (P0)

| ID | 担当 | 内容 |
|---|---|---|
| R09-01 | R09/R08/D12 | 同意ゲート既定無効 (Web経路、台帳なしで同意検証なしに詳細診断が通る条件付き) |
| R09-02 | R09 | CLI経路が台帳を一切読まない |
| R09-03 | R09/R20-AL11-F3 | 台帳の跨プロセス競合で取消しが復活する |
| R09-04 | R09 | 取消し検出に最大intervalMsの盲目期間 (既定30秒・最大600秒) |
| R09-05 | R09/R15-04 | 信号を持たない工程は中断後も裏で通信継続 |

## 主要なP1群

- 判定正確性: R12-01 CSP補助ディレクティブのみでS、R12-02 Web平均化でreviewが薄まる、R12-03 CLI/Web体系的乖離
- 照合漏れ: R14-01 GHSAのみ87件が配布データから欠落、R14-03 大文字/+build版を無言で捨てる
- 運用: R20-01 常時赤7件、R20-02 CI不存在(今回workflow追加)、R02-07 vendored二重モデル、R13-01 root4来歴検証不能、R13-03 ライセンス混在(Nikto DB制限)
- 性能: R16-02 abort後背景ステージ継続 (R15-04同根)
- テスト基盤: R01-10/R03-12 driftゲート未接続 (今回npm testへ接続)

全指摘は CODE-REVIEW-FINDINGS.json (機械抽出 487件、優先度は担当者表記を正規化)。担当別詳細の原簿は /tmp/securi-audit/results/R01.txt〜R21.txt に保存し、本ファイル群は要約と索引です。

## 良好な点 (証拠付きで複数担当が確認)

- 循環依存0件 (R01、静的import 201辺)、依存方向は概ねbin→src
- 公開経路のSSRF対策は強い: DNS全件検査→IP固定接続、80/443固定、リダイレクト追従なし (R10)
- IDOR対策実装済み、所有者スコープの結果ID (R08)
- マスキング・BANNED_PHRASESの運用 (R04/R19は面別差分を指摘)
- 最終イメージ非root、digest固定基底、cap-drop/read-only/no-new-privileges (R21)
- driftゲート設計自体は正しい (一時dir生成+バイト比較、exit2で空成功を報告しない) (R03/R06)

## 今回適用した修正

| 対象 | 内容 | 検証 |
|---|---|---|
| poc/src/target-lock.mjs + test | R15-01 stale empty reclaim, R15-02 AbortSignal+validation | target-lockテスト4/4 PASS |
| scripts/check-secrets.sh | R11-04 命中断片を表示しない / R21-09 BASIC_CREDENTIALS検出 | 一時repoでBLOCKED exit1を確認。通常行はR21実測でexit0 |
| .gitignore | works-auth.env明示 | git check-ignore一致を確認 |
| Dockerfile.basic | NODE_OPTIONS=--max-old-space-size=384 (R16-01部分) | 未ビルド (未測定) |
| poc/tsconfig.json | noEmitOnError + noFallthroughCasesInSwitch (R03-02部分) | 適用直後tsc exit0 |
| poc/package.json | driftをnpm testへ接続 + check:drift (R01-10部分) | 外部編集中はdrift赤となる時期あり |
| .github/workflows/poc-checks.yml | CI新設 (R20-02部分) | リモート未実行 |
| poc/.nvmrc | 22固定 (R13-10部分) | - |
| poc/bin/gen-codemap.mjs + docs/generated/ | コードマップ自動生成 | 74 modules / unmigrated 1 / tests 113 を出力 |

## 未実施・未測定 (満点扱いしない)

- Dockerビルド、候補イメージ起動、負荷試験、Mutation Testing、実バイナリ統合 (nuclei等7runnerはfake検証のみ R20-04)
- 修正前後同一条件の診断精度ベンチ再実行 (外部編集でツリーが固定できないため)
- 本番ホスト実効値 (Caddy/journald上限、env権限、Cloud Run egress設定) はツリー外で未確認
