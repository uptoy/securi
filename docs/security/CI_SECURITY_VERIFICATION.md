# CI/CDセキュリティゲート実効性検証 v3.0（2026-12-22）

結論先行: ローカル検査基盤は強化し実効を確認したが、**クラウドCIは現在存在しない**
（`security-policy.yml` は全リポジトリでリモート未push）。GitHub無料＋プライベートでは
ブランチ保護もEnvironmentレビュアーも使えないことをAPIで確認したため、強制力は
「デプロイ側ゲート」へ寄せた設計とし、実装（ローカル）は完了した。
クラウド実行検証（Phase 7）は承認後に実施する。全体判定は **NO-GO**（詳細は§9）。

## 1. Phase 1 実行前確認（実測）

- セッション権限: YOLO（承認バイパス＋sandbox無効）起動中。本ゴールは隔離・ダミー
  検証のみとし、Push・クラウド設定変更は行っていない。
- 未コミット: securi 23件 / demo 17件 / theme 140件。`security-policy.yml` と
  チェッカー群は全リポジトリで未追跡（`??`）＝**リモートに存在しない**。
- リモート実態（contents API）: securi=PCA系2本、demo=2本、theme=8本＋ブランチ専用18本
  （計27登録・67ブランチ。SSH_*シークレットを使用する分岐もあり棚卸し対象）。
- GitHubプラン: プライベート＋無料。ブランチ保護APIは
  `"Upgrade to GitHub Pro or make this repository public"` を返し制約を確認。
  `production` Environmentは存在するが `protection_rules: []`（レビュアーなし）。
  `staging` Environmentは存在しない。
- Git履歴再走査（最新META版）: 完了。13窓・1211コミット・LEAK 5窓
  （2025-12/2026-01/02/04/09）で exit 1。F-02分類スキャンは継続中。
- シークレット登録名（値ではない）: themeリポジトリ直下に legacy `SSH_*`×4＋
  `FTP_*`×8＋`DEPLOY_PATH_*`×2。`CONTROLLED_PROD_*`×6はproduction環境スコープ。
  `DEMO_*`/`CONTROLLED_STAGE_*`/`SSH_KNOWN_HOSTS` は未登録。
  securi/demoのリポジトリシークレットは0（検証ジョブが本番鍵に触れない構成）。

## 2. 検査レイヤー別の実効性（Phase 2/3、隔離検証）

| レイヤー | 検証結果 | 判定 |
|---|---|---|
| Git Hooks（秘密混入） | ダミーAKIA（20字）/複数IP行/`+`始まり行を阻止。ツール異常終了時はfail-closed。ただし `SECSKIP=1` と `git commit --no-verify` は迂回可能（文書化済み設計、CIが後段） | PARTIAL |
| Gitleaks | ローカル不在時はwarn-pass（正規表現層は継続）。異常終了はfail-closedを確認 | PARTIAL |
| Semgrep | themeは `inc/` のみが対象（スコープ狭小を指摘。拡大はPhase 7で要否判断） | PARTIAL |
| Trivy/SCA | demo `quality.yml` のtrivyのみ。securi/themeにSCAジョブなし | PARTIAL |
| Compose検査 | privilegedの検出を確認。**未登録compose・入れ子override・include先が素通りする迂回を発見し修正**（全域発見＋include解決。vendoredツリーは除外） | 修正済み（要再監査） |
| Workflow検査 | `continue-on-error` 拒否を確認。**ゲートジョブ削除が素通りする迂回を発見し修正**（必須ゲート規則をコメント/echo/`if:false`耐性付きで実装） | 修正済み（要再監査） |
| 例外管理 | 期限切れ・自己承認・90日超過を拒否を確認 | PASS |
| 共通マニフェスト | 単独改ざんは検出。**マニフェスト同時改ざんは素通り**（既知の限界。gitレビューが後段） | PARTIAL |
| 回帰テスト | チェッカー25→35件に拡張（ゲート削除/コメント偽装/echo偽装/無効化ジョブ/未登録compose/include）。3リポジトリで全通過 | PASS |
| SBOM | securi/themeのsecurity-policyに生成ジョブ（ローカル未push）。デプロイはSBOMを検証していない | PARTIAL |

## 3. 発見した迂回経路と修正内容

1. **ゲート削除の素通り**（重要）: `gitleaks`ジョブを削除してもチェッカーが通過した。
   修正: `WF-REQUIRED-GATE` を実行位置ベースに強化（コメント除去、`if:false`除外、
   `python3 <script>`・`gitleaks detect|protect`・`semgrep scan` の実行形を要求、
   push/PRトリガ必須、対象は security-policy/secret-scan/quality のみに限定）。
2. **未登録Composeの素通り**: `scan:` リスト外のcompose.yaml・別ディレクトリの
   override・`include:` 先が未検査だった。修正: リポジトリ全域発見（vendored除外）＋
   include解決（解決不能なincludeはFAIL）。
3. **`check-secrets.sh` のパターン迂回**: `+`始まり行が未検査、行内2つ目以降の
   公開IPが見逃されていた。修正: 先頭`+`を1文字だけ除去して全行検査、行内全IPを判定。
   またgit失敗を握り潰していた箇所をexit 2に是正。
4. **デプロイのCI未確認**: 手動dispatch時にSHA一致のみでCI成功を見ていなかった。
   修正: デプロイジョブ冒頭で両ゲートワークフローの当該SHA成功（30日以内）をAPI確認し、
   なければ拒否（無料プランで実装可能な代替強制）。
5. **secret-scanのブランチ限定**: themeはmain/developのみ走査。修正: 全ブランチへ拡大。
6. **demoの履歴スキャン欠落**: 差分範囲のみのgitleaks-actionだった。修正: security-policyへ
   全履歴detectジョブ（ピン留め＋チェックサム検証）を追加。
7. **`environment: production` の無防護**: 宣言しただけで環境シークレットが読める。
   修正: `deploy-controlled.yml` 以外のproduction宣言をFAIL化（無料プランでは
   レビュアー設定自体が不可のため、宣言先の限定で代替）。

残存する迂回・限界: マニフェスト同時改ざん、`secretscan:allow`裸マーカー（登録制への
移行は未実施）、SECSKIP/--no-verify、同一コミットによるゲート自体の弱体化
（自己信頼問題。§6参照）、`history-scan.sh` の状態ファイル偽装（ローカル監査専用で
CI未実行のため影響は限定的）、pre-pushのpython3欠落時warn-pass。

## 4. ランナー権限マトリクス（実測）

| 対象 | ランナー | 触れるシークレット | 備考 |
|---|---|---|---|
| securi/demo の全ワークフロー | GitHub-hosted | なし（登録0） | 検証専用として安全。ただしゲート自体が未push |
| theme CI各種 | GitHub-hosted | リポジトリ直下 `SSH_*`（一部ジョブ） | monitoring/backup-freshnessが本番SSH使用。`SSH_KNOWN_HOSTS`未登録でpin検証が成立していない疑い（UNVERIFIED） |
| theme demo-audit | GitHub-hosted | `DEMO_*`（未登録） | 常時スキップ成功（監視の盲点） |
| theme 本番デプロイ | **self-hosted（開発Mac）** | production環境の `CONTROLLED_PROD_*`×6 | アカウント侵害時にMac実行＋本番鍵到達。ラベルを名指しする任意WFも同Macで実行可能 |
| theme ステージング | GitHub-hosted（予定） | `CONTROLLED_STAGE_*`（未登録） | Environment自体が存在せず、現状は不発 |

## 5. 無料プランの強制ゲート設計（Phase 5比較）

確認済み制約: プライベート＋無料ではブランチ保護・Rulesets・Environment保護が不可。
リポジトリを公開すれば無料で使えるが、F-02の履歴漏洩があるため不可。

| 方式 | 強制力 | 迂回耐性 | 費用 | 運用負荷 | アカウント侵害時 |
|---|---|---|---|---|---|
| 1. GitHub Pro化＋ブランチ保護 | 高（マージ強制） | 高 | 月額要確認（課金前確認が必要） | 低 | 中（保護設定もアカウント権限内） |
| 2. デプロイ側CI検証ゲート（実装済み） | 中〜高（デプロイ強制） | 中（同一コミットでゲート弱体化は防げない） | 無料 | 低 | 中（CIをすり抜ける変更はデプロイ可能） |
| 3. 検査済み成果物のみ受け入れる方式 | 高（内容一致まで保証） | 高 | 無料〜構成費 | 中 | 高（鍵はデプロイ側のみ） |
| 4. デプロイ権限の分離（専用ランナー/手動化） | 中 | 中〜高 | VPS月額要確認 or 無料（手動） | 中 | 高（Mac/本番鍵への到達を断つ） |
| 5. 手動承認付き限定デプロイ（現行＋ゲート） | 中 | 中 | 無料 | 高（人手） | 中 |

選定: **方式2を即時基盤とし、方式4（ランナー分離）を承認後に段階移行**。
マージ強制（方式1）は有料化の判断とセットで承認事項。いずれもpushは承認後。

## 6. 成果物の完全性（Phase 6）

- 対象SHA一致: デプロイ時に `expected_sha == GITHUB_SHA` を検証（既存）。✓
- CI成功のSHA紐付け: §3-4で新規確認（30日以内）。これにより「未検査コミットの
  デプロイ」は拒否される（ローカル実装済み、クラウド未検証）。
- ビルドはデプロイランナー上で再構築され、CI成果物とは一致しない
  （検査済みコード＝デプロイコードのSHA一致まで。バイナリ一致は保証外）。
- SBOMは生成のみでデプロイが消費していない（来歴の記録に留まる）。
- キャッシュ: setup-nodeのnpmキャッシュがランナーに残る（汚染時はSHA検証で顕在化）。

## 7. Phase 7 クラウドCI実行検証（実施済み・一部は枠超過で保留）

方式B（実リポジトリへpush）を承認・実施した。

| リポジトリ | 正常系の証拠 | 異常系 |
|---|---|---|
| securi | main `65f8b4fb` → Run 51037079807 **success**（policy/gitleaks/semgrep/sbom全通過） | ローカル隔離で実証済み。クラウド異常系は枠超過のため未実施 |
| demo | PR #5 → main `cd15242` → Run 51037345503 **success**。履歴gitleaksも通過 | 同上 |
| theme | PR #62初回Run 51037652766で実ゲートが3件を検出（semgrep変数include 5箇所・例外不整合13件・SBOM成果物名不正）。是正して再push（`ef31baba`）→ main `3d82bd0e` へマージ。**成功Runの取得は枠超過で未完了** | 同上 |

**無料枠の超過（重要な運用所見）**: 検証途中で全リポジトリのジョブが即時失敗/queuedに
転じた（2026-12-22 10:46Z頃〜）。billing APIは権限不足で直接確認できないが、
全社同時・ランナー割当なしの即時失敗という症状から無料枠（2,000分/月）の超過と
判断される。枠回復までクラウド異常系の実証とtheme成功Runの取得は保留。
デプロイゲートは失敗時に閉じるため、枠超過中は本番デプロイdispatchも拒否される
（設計通りだが運用上の注意）。異常系はローカル隔離で全て実証済み（§2）。 その後の残存修正v2.0（緊急ゲートv3・E2Eフィルタv4・ローカル監視・timeout規則）はpush済みでローカル検証まで完了したが、クラウドでの再検証（theme成功Run・異常系・フィルタ振る舞い）は未実施でありPASSとは主張しない（計画はCI_COST_OPTIMIZATION.md §5）。

## 8. 継続運用（Phase 8）

- 無料枠2,000分/月に対し、需要が大幅超過: theme監視（15分cron＋5WF同時発火）が
  主因、securi夜間mutation（約1,500分/月相当）、demo quality（1回約30分）。
  課金/停止の実害は未確認（billing APIは権限不足で取得不可）。
  監視頻度の引き下げ・同時発火の整理は承認後にワークフロー改修として実施する。
- 定期検査の停止検知: demo-auditが常時スキップ成功のため、監視が止まっても
  緑のまま。必須ゲート規則で「トークン消失」は検出できるが「シークレット未登録による
  スキップ」は検出できない（DEMO_*登録の是非と合わせて判断）。

## 9. 判定（Phase 16相当）

| 領域 | 判定 | 理由 |
|---|---|---|
| ローカル検査基盤 | Conditional GO | 迂回を発見し修正・回帰追加済み。残存は§3の限界を明示 |
| クラウドCI | Conditional GO | securi/demoは成功Runを実証。themeは実欠陥3件を検出・是正したが成功Runは枠超過で未取得。異常系のクラウド実証は枠回復後に実施 |
| マージ制御 | NO-GO | 無料＋プライベートで強制手段なし。マージは無制限 |
| 本番デプロイ制御 | NO-GO（現行） | ゲート実装はローカル完了。push＋Phase 7検証後に再判定 |
| ランナーセキュリティ | NO-GO | 開発Mac上のself-hosted＋単一アカウント集中。分離は承認後 |
| CI/CD全体 | NO-GO | 上記の通り。改善パスは承認パッケージ§7と方式2→4の移行 |

## 10. 承認待ち項目（操作単位）

1. 【実施済み】Phase 7方式B（実リポジトリへpush）。クラウド異常系の再実証は
   無料枠の回復後に同一手順で実施すること（§7）。
2. 【実施済み】実リポジトリへの `security-policy.yml` 等のpush（securi/demo/theme）。
3. 【実施済み】陳腐化シークレット削除: theme `FTP_*`×8 を削除（全ブランチ未参照を
   実証）。`DEPLOY_PATH_*`×2 は develop/派生ブランチのデプロイWFで現役参照が
   あるため存続させた。
4. 監視頻度・同時発火の整理（ワークフロー改修）。
5. ランナー分離の方式決定と費用承認（専用VPS等。価格は提供元で要確認）。
6. GitHub Pro化の是非（有料化は事前承認必須）。

ロールバック: 検証リポジトリ削除／ブランチ削除／シークレット再登録／
ワークフローの旧版復元でいずれも即時可。本番への変更は含まない。
