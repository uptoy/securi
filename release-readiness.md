# Release readiness — Securi ALL FIX後の判定（2026-12-24）

## 判定

**NO-GO（商用公開はまだ不可）**。総合 65/100（修正前58点）。詳細は [security-critical-review.md](security-critical-review.md) の再監査節。

点数を上げるための基準変更・未検証項目の除外・課題の過小評価は行っていない。残存は大半がfail-closed側（診断できない/未確認と明示される）であり、誤って「安全」と断定する方向の既知欠陥は主要経路では解消した。ただし商用公開の完了条件（P0/P1未解決0、実サイト精度の実測、ホステッドCIでの検証、本番同意台帳の実態確定）は満たしていない。

## 完了条件チェック

| # | 条件 | 状態 | 証跡 |
|---|---|---|---|
| 1 | 既存58件の再評価完了 | 達成 | Phase 0分類＋再監査判定を [remaining-tasks.csv](remaining-tasks.csv) に記録（完了6・削除1・部分34・残存9・延期4・BLOCKED4） |
| 2 | 新規発見課題の管理 | 達成 | N-01〜N-12を追加し管理総数70件 |
| 3 | P0・P1未解決0 | **未達** | P1残存: T-003（本番台帳BLOCKED）、N-01（ホステッドCI課金）、N-02（更新スケジューラ未登録） |
| 4 | 商用提供に必要なP2の解消 | **未達** | N-03〜N-12等のP2が残存（一部は是正済みとして記録） |
| 5 | 全テスト成功 | 達成 | `npm test` 2805件 pass 2801 / fail 0 / skip 4 |
| 6 | 未説明のSKIPなし | 達成 | 4件すべて理由付き（固定検証器不在2件、残存リスク可視化2件） |
| 7 | 実バイナリ検証完了 | 部分 | nuclei実スキャン（Juice Shop、202.8秒・11件）とtrivy fs（HIGH/CRITICAL 0件）を実測。恒常スモークはversion/helpのみでCI未配線 |
| 8 | 許可環境での診断精度測定 | 部分 | 合成ベンチ・境界プローブ・Juice Shop実測を実施。実サイトP/Rとラベル付きコーパスは未測定 |
| 9 | 診断同意・範囲制御の実動作確認 | 部分 | 公開面はfail-closedをテストで確認。CLI・台帳なし認証経路の残存あり、本番実態は未確認 |
| 10 | 外部ツールの安全な実行確認 | 部分 | 版ピン・出力上限・プロセス回収は実測。隔離はホスト層依存 |
| 11 | 本番相当環境の検証 | 部分 | engine/basic両イメージのビルドと起動・healthzを実測。コンテナ内診断は未実施 |
| 12 | セキュリティゲートの実効性確認 | 達成（ローカル） | lint/typecheck/drift/deps/imports/unused/knip/ratchet/catalog/audit（high=0）すべて通過。ホステッドCIは課金停止で未実行（N-01） |
| 13 | ドキュメントと実装の整合性 | 部分 | 主要な陳腐化（削除済みvendored参照等）は是正。規格写像表の版固定・突合は未整備 |
| 14 | 独立した再監査完了 | 達成 | 修正担当と異なる14体が読み取り専用で再監査し、指摘の一部を主担当が是正・再テスト済み |
| 15 | 重大な未検証項目なし | **未達** | 実サイト精度、実DNS/TLS wire、コンテナ内診断、本番台帳実態が未検証 |
| 16 | 商用公開GO判定 | **NO-GO** | 上記未達項目のため |

## BLOCKED項目と必要な対応

| ID | ブロッカー | 必要な対応（承認・外部条件） | 残存リスク |
|---|---|---|---|
| T-003 | 本番ホストへのアクセス手段がない | 本番で同意台帳envの実測手順（[APPROVAL-REGISTRY.md](docs/operations/APPROVAL-REGISTRY.md)）を実行し証跡を残す | 台帳無効のまま公開している可能性 |
| T-039 / N-01 | GitHubプラン制限（403）と課金停止 | GitHub Pro化または公開化の判断、課金回復後に緑の実行を確認 | mainへの無検証マージ |
| N-02 | フィード更新スケジューラの登録権限 | cron/systemd等の登録を運用者が実施（手順はrefresh-feeds.sh） | 2027-01-25頃の第二失効波 |
| T-041 | Semgrep digestの確定・attestation基盤 | digestを実測で確定（捏造しない） | 供給網の弱いアンカー |
| T-048 / N-06 | ライセンス外部確認（Nikto DB等） | 提供元確認とNOTICE整備 | 配布時の法務リスク |
| T-015 / N-03 | ホスト層隔離（namespace/seccomp） | コンテナ実行を必須手順として整備・実測 | ツール脆弱性時のホスト侵害 |

## 検証証跡（2026-12-24、Node v22.24.0）

- `npm run build:ts && npm run typecheck && npm run check:drift`（297ペア0差分）・`npm run lint` 通過
- `npm test`: 2805件中 pass 2801 / fail 0 / skip 4（全skip理由付き）
- ゲート群: test:types / check:deps / check:imports / check:unused / check:knip-baseline（140件維持）/ check:no-new-violations / check:ratchet / diagnostic-catalog すべてOK。`npm audit --audit-level=high` は high 0 / moderate 4
- 実バイナリ: `SECURI_REAL_BINARY_SMOKE=1` で nuclei/trivy/testssl 3/3 pass。実nuclei×Juice Shop 11件検出（202,824ms）。実trivy fs は製品lockfileでHIGH/CRITICAL 0件（40.3秒）
- ベンチ: loopback/assets は P/R/F1=1.000（合成・回帰検知であり実サイト精度ではない）、production静的版 0.923/0.667（既知の差分）
- コンテナ: engineイメージ再ビルド＋起動＋`/healthz` 200。basicイメージはvalibot改ざんでビルド失敗を実測
- クリーン環境: `.mjs` 全削除コピーから `npm ci`→build→drift→代表テスト48件pass

## 次にGOへ進むための最小順序

1. 本番同意台帳の実測（T-003）とCLI残存の扱い決定（T-001）。
2. フィード更新スケジューラの登録（N-02）と次回失効（2027-01-25）前の更新確認。
3. 課金回復＋ブランチ保護の判断（N-01/T-039）。
4. 隔離環境でのツール実行実測（N-03）とライセンス確定（N-06）。
5. 実サイト精度の測定（同意済み検証サイトでのラベル付きコーパス、N-08）と実DNS/TLS E2E（N-07）。
