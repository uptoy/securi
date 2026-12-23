# 最終セキュリティ監査 v6.0（ALL DONE 引き継ぎ評価）

作成: 2026-12-22（ローカル検証範囲。本番変更なし）
正本台帳: [ALLFIX_LEDGER.md](ALLFIX_LEDGER.md) / 関連: [SECURITY_AUDIT.md](SECURITY_AUDIT.md), [CI_SECURITY_VERIFICATION.md](CI_SECURITY_VERIFICATION.md), [CI_COST_OPTIMIZATION.md](CI_COST_OPTIMIZATION.md), [AI_DEVELOPMENT_SECURITY.md](AI_DEVELOPMENT_SECURITY.md), [INCIDENT_RESPONSE.md](INCIDENT_RESPONSE.md)

## エグゼクティブサマリー

- **総合判定: NO-GO**（theme履歴内の確認済み認証情報漏洩 F-02 が未失効のまま残存するため。path: A1失効証明＋A20 push後に CONDITIONAL GO へ移行可能）
- ローカル基盤（チェッカー40件回帰・緊急ゲートv3・SSRFガード是正・利用量監視）は検証済みだが、**本番適用は一切未実施**。本番判定をローカル成果で代替しない。
- クラウドCIは課金/上限失敗により全リポジトリ即時失敗状態（2026-12-22 11:23Z時点、ジョブ未割当を確認）。theme成功Run・異常系クラウド検証は **UNVERIFIED（PASSと主張しない）**。
- 追加月額費用: 0円（GitHub無料プラン維持）。残存リスクの大半は「承認待ち操作」と「アカウント側の支払い/上限解消」というユーザー操作で解消可能。

## 最終判定

| 対象 | 判定 | 根拠（要約） |
|---|---|---|
| aigent-ace-theme | **NO-GO** | F-02確認済み真陽性（Firebase AdminSDK秘密鍵）が未失効。F-16完全移行・本番適用未実施 |
| aigent-ace-demo | 判定保留 | ローカル修正・旧成功Run（51037345503）はあるが本番実効設定が未検証、履歴スキャン未実施 |
| securi | 判定保留 | F-11是正はローカル検証済み（12/12）。本番未適用、fly.toml実利用未確認 |
| SEO基盤 | 判定保留 | 本番読み取り棚卸し（A8）未実施のため未検証 |
| AI開発環境 | Conditional GO | deny/sandbox/keychain移行は実施済み。残存: Muse読み取り制限なし・Claude deny実効性は課金失敗で未検証、Time Machine未整備 |
| GitHub・CI/CD | NO-GO | マージ強制手段なし（無料+私有）、self-hosted分離未実施、クラウド再検証は枠失敗で未完了 |
| VPS・インフラ | 判定保留 | rootスナップショット（A4）未取得。本番実効設定ドリフト未確認 |
| AI API・課金制御 | 判定保留 | アプリ内予算は是正済みだがプロバイダー側ハードキャップ未設定のため最大損失は算定不能 |
| 監視・インシデント対応 | Conditional GO | ローカル利用量監視のハートビート実証済み。prod-audit結線（A5）と机上訓練の実人数実施は未完 |
| バックアップ・復旧 | 判定保留 | 合成DB復元drillのみ。本番データ復元・RTO/RPO実測なし |

## Before / After

| 項目 | 改善前 | 問題 | 改善内容 | 改善後（ローカル） | 検証根拠 |
|---|---|---|---|---|---|
| theme gitleaks設定 | ルールゼロで無検出 | 履歴漏洩を見逃し | `[extend] useDefault`＋分割履歴スキャン | 全13窓走査完了、LEAK 5窓を検出 | META状態ファイル＋分類JSON（秘密値は出力せず集計） |
| F-02分類 | 件数・範囲が不明 | どこまで失効すべきか不明 | 重複排除21→11件、種別分類 | 確認済み1種＋有力2種＋未検証8種に特定 | Phase 12レビュー（下記） |
| SSRF（F-11） | TOCTOU・IPv6埋め込み迂回・認証転送 | 内部到達・認証漏洩 | IPピン留め＋埋め込みIPv4判定＋リダイレクト時認証除去 | 12/12テスト通過 | http-guard.test.mjs（v6.0で3件追加） |
| 緊急デプロイ | 自己申告で通過 | 申告偽装で迂回可能 | 固定版ランナー再検証＋台帳一回消費＋成果物ハッシュ | レイアウト不備を是正し模擬36→40件通過 | deploy-controlled.yml 是正＋pinレイアウト模擬実行 |
| self-hosted timeout | 規則自体が未コミット | クラウドで強制されず | 複数行/大小文字/ステップ偽装/範囲外を検出 | 40件回帰通過・3リポ同期・マニフェスト.11 | test_selfhosted_* 4件追加 |
| AI課金（F-12） | Gemini埋め込み無制限・再試行未計上 | 予期せぬ課金 | 長さ/日次上限・試行毎予約（回数側） | JPY予算の試行毎予約は未完（残存として明記） | Go/PHPテスト（モックのみ） |

## Finding管理表（状態分類付き）

状態区分: OPEN / IN_PROGRESS / FIXED_LOCAL / VERIFIED_LOCAL / APPROVAL_REQUIRED / DEPLOYED / VERIFIED_PRODUCTION / BLOCKED / ACCEPTED_RISK / FALSE_POSITIVE / NOT_APPLICABLE。本番適用済みは **0件**（すべて未適用）。

| ID | 重大度 | 状態 | ローカル検証 | 本番適用/検証 | 残存リスク |
|---|---|---|---|---|---|
| F-01 MediaOS認可 | High→Med | FIXED_LOCAL（残存OPEN） | MediaOS関連24件通過 | 未適用/未検証 | CASはv7.0で是正済み。PLAN subject_hashは外部platform依存で未検証。有効化時の前提条件 |
| F-02 履歴内認証情報 | High（潜在Critical） | **OPEN / APPROVAL_REQUIRED** | theme全窓走査＋分類完了 | 未適用/未検証 | 旧鍵の失効証明なし（本判定のNO-GO理由） |
| F-03 Dockerマウント | Med→Low | VERIFIED_LOCAL（ローカル専用） | checker 0 FAIL | 対象外 | whole-tree bind存続（ro＋隠蔽で局所化） |
| F-04 HSTS欠落 | Med→Low | APPROVAL_REQUIRED | 検知器検証済み | 未適用 | ライブCaddyにHSTS未付与 |
| F-05 CDN・SRI | Med→Low | FIXED_LOCAL | SRI突合済み | 未適用 | 他CDN棚卸し継続 |
| F-06 WP認証 | High | FIXED_LOCAL（残存OPEN） | テスト6件通過 | 未適用 | プラグイン/MFA/アプリパスワード棚卸し未実施（A8） |
| F-07 GAS・PII | Med→Low | FIXED_LOCAL（残存OPEN） | テスト4件通過 | 未適用 | HMAC任意・署名対象が限定・リプレイ窓あり。受信側はリポジトリ外 |
| F-08 監視・通知 | Med→Low | IN_PROGRESS | SKIP/FAIL意味論検証 | 未適用（A5） | VPS結線・通知到達確認なし |
| F-09 self-hosted | High | IN_PROGRESS / APPROVAL_REQUIRED | timeout規則是正・40件通過（未push） | 未適用 | 開発Mac＋本番鍵集中は未解消（A7） |
| F-10 Actions権限 | Med→Low | IN_PROGRESS / BLOCKED | 0 FAIL・マニフェスト.11 | 未適用 | マージ強制なし。クラウド再検証は枠失敗でBLOCKED（A10） |
| F-11 web-check SSRF | Med | **VERIFIED_LOCAL**（v6.0是正） | 12/12通過 | 未適用 | 本番デプロイ後に再検証が必要 |
| F-12 AI課金経路 | Med | FIXED_LOCAL（残存OPEN） | DemoBudgetLimitTest 14件通過（モックのみ） | 未適用 | JPY予算はv7.0で最悪ケース（2試行分）予約へ是正。プロバイダー上限なし（A9）は残存 |
| F-13 バックアップ | Med | IN_PROGRESS / APPROVAL_REQUIRED | 合成DB復元drill PASS | 未適用 | オフサイト化・本番復元なし（A6） |
| F-14 VPS権限 | Med | APPROVAL_REQUIRED | SKIP意味論検証 | 未検証 | rootスナップショット未取得（A4） |
| F-15 vendored SCA | Low | OPEN | WARN検出 | 未適用 | digest固定未実施（A16） |
| F-16 systemInstruction | Med | FIXED_LOCAL（残存OPEN） | テスト通過 | 未適用 | 完全なサーバー所有化はA19（本番アセット棚卸し後） |

D-01〜D-15 は VERIFIED_LOCAL（台帳参照）。v6.0で追加: D-16（F-11 IPv6/認証転送是正）、D-17（timeout規則の迂回是正＋未コミット状態の解消に向けた同期）、D-18（緊急ゲート取得レイアウト・重複キー・台帳ページング・gitleaks設定ピン留め）。

## F-02 分類結果（Phase 1・秘密値は含まない）

gitleaks全履歴走査（theme、全13窓・1,211コミット、META指紋一致を確認）でLEAK窓は 2025-12 / 2026-01 / 2026-02 / 2026-04 / 2026-09 の5窓。raw 21件を (RuleID, File, Commit) で重複排除すると **11件・7コミット**。

| 分類 | 件数 | 対象 |
|---|---|---|
| 確認済み真陽性 | 1 | Firebase AdminSDKサービスアカウントJSONの秘密鍵（commit 9951a489、2026-01-08）。ファイル名様式＋PEM規則で credential ファイルと確定。HEADから削除済みだが履歴に残存し、発行者側の失効証明はない |
| 強い真陽性 | 2 | `opcache_reset.php` と `scripts/deploy.sh` の同一コミット（696f4d0a）のgeneric-api-key。コミット題名自体が共有シークレット追加を述べる運用ファイル |
| 未検証 | 8 | example/import_source の生成サンプル内の curl認証ヘッダ（3ファイル）とgenericキー（3ファイル）、`APIモック生成AI.php`、IndexNowテスト（22d9bf14 は `fix-sitemap-indexing-issue` ブランチのみに存在しHEADにない） |

注記: 区分はファイル種別・コミット文脈からの判定であり、漏洩値の再生・照合は行っていない。真贋の最終確定は発行者側の鍵在庫（鍵ID・作成日）との指紋照合が必要（A1）。v7.0で残走査も完了: theme再走査（1,222コミット、LEAK窓は同一5窓、2026-12 clean）、demo初回走査（52コミット clean）、securi初回走査（392コミット、2026-12窓82件は全件が poc/test フィクスチャと vendored WhatWeb/retire.js フィクスチャで運用ファイルなし＝FALSE_POSITIVEと分類）。指紋一覧は [F02_FINGERPRINT_INVENTORY.md](F02_FINGERPRINT_INVENTORY.md)。

## アーキテクチャと信頼境界（確認済み範囲）

```mermaid
flowchart LR
  U[外部ユーザー] --> CF[Cloudflare / DNS]
  CF --> VPX[さくらVPS: Caddy / demo / securi]
  U --> XS[Xserver: WordPress / theme]
  GH[GitHub リポジトリ+Actions] -->|theme 本番デプロイ: self-hosted Mac| XS
  GH -->|緊急時: ランナー再検証+台帳Issue| XS
  MAC[開発Mac: AIエージェント/self-hosted] -->|SSH鍵| VPX
  VPX --> AI[OpenAI / Gemini API]
  XS --> AI
  GAS[GAS受信側（リポジトリ外）] <-- HMAC任意 --> XS
```

- 未確認: VPS上の実効設定（公開ポート・firewall・Docker実態）、Caddyドリフト、Xserver側プラグイン実態は A4/A8 の承認後読み取りまで **UNVERIFIED**。
- 単一侵害点の残存: 開発Mac（GitHub認証＋VPS SSH鍵＋self-hostedランナー＋本番デプロイ鍵到達が同一主体に集中）、GitHub単一アカウント（push→CI→緊急台帳まで同一権限内）。

## 多層防御マトリクス（現時点）

| 侵害シナリオ | 侵入防止 | 被害局所化 | 情報流出防止 | 検知 | 封じ込め | 復旧 |
|---|---|---|---|---|---|---|
| Web/APIコンテナ侵害 | PARTIAL | PARTIAL | PARTIAL | UNVERIFIED | UNVERIFIED | UNVERIFIED |
| DB認証情報漏洩 | FAIL（履歴内鍵が未失効） | PARTIAL | FAIL | UNVERIFIED | PARTIAL | UNVERIFIED |
| VPSホスト侵害 | UNVERIFIED | UNVERIFIED | UNVERIFIED | UNVERIFIED | UNVERIFIED | UNVERIFIED |
| GitHubアカウント侵害 | PARTIAL（ゲート実装済み・未push是正含む） | FAIL（Mac実行到達） | PARTIAL | PARTIAL | PARTIAL | PARTIAL |
| self-hostedランナー侵害 | FAIL（開発Mac共存） | FAIL | FAIL | UNVERIFIED | PARTIAL | PARTIAL |
| AIエージェント侵害 | PARTIAL（write制限は実証、read制限なし） | PARTIAL | FAIL（600権限ファイルを読める） | PARTIAL | PARTIAL | PARTIAL |
| APIキー漏洩（課金） | PARTIAL（アプリ内予算） | PARTIAL | N/A | PARTIAL | PARTIAL（緊急停止あり） | PARTIAL |

## CI/CD・コスト実測

- ローカル: チェッカー回帰 **40件**（3リポジトリとも通過、securi/demoは1件skip、themeはskipなし）。共通マニフェスト v2026-12-22.11 で0問題。check-workflows 実リポジトリ0 FAIL。
- クラウド（枠回復後に実績のある証拠）: securi Run 51037079807 success、demo Run 51037345503 success。theme成功Runと異常系は支払い/上限失敗で **UNVERIFIED**。2026-12-22 11:23Z 時点も全リポジトリのジョブがステップなしで即時失敗（ランナー未割当）を確認。
- 利用量監視: ローカルウォッチドッグの全3リポジトリ初回計測が完了（2026-12-22T11:26:29Z、failures=[]、`last_success_ts` 更新を確認）。直近30日合算 **7,740分**（securi 1,250分/117 runs、demo 1,950分/106 runs、theme 4,540分/713 runs、ceil換算）。30日ローリング合計であり暦月枠2,000分とは直接は対応しないが、バースト期の超過が実測で裏付けられた。監視自体の停止はハートビート陳腐化（10日超）で検知する設計で、Mac停止中は検知できない残存あり。
- 月間見通し: 静かなペースで約1,200分/月（無料枠2,000分以内）。バースト月は超過しうる（[CI_COST_OPTIMIZATION.md](CI_COST_OPTIMIZATION.md) §2）。

## 監視・バックアップ・復旧

- prod-audit.sh / check-headers.sh は実装済みだが VPS 結線（A5）前であり、本番監視としては **未稼働**。通知経路の到達確認なし。
- バックアップ復元drillは合成SQLiteのみ成功。本番データ（WP/demo/securi実データ）からの復元、オフサイト保存、世代管理は未整備（A6）。**RTO/RPOは未実測**であり目標値も未確定。
- 机上訓練: [INCIDENT_RESPONSE.md](INCIDENT_RESPONSE.md) の手順に沿った侵害シナリオ（WP/VPS/コンテナ/GitHub/ランナー/開発Mac/エージェント/鍵漏洩/異常課金/サプライチェーン）の読み上げ点検は文書上で実施したが、実人数・実時間での訓練実施記録はないため PARTIAL とする。

## 完了条件チェック（§5）

満たしたもの: なし（本番適用を伴う条件が大半のため「ローカル完了」を完了条件充足と数えない）。

未充足の内訳: Critical/High未解決（F-02・F-09・F-01残存）/ 漏洩鍵の失効証明なし / ランナー分離未実施 / クラウド正常系・異常系の未検証（BLOCKED）/ 未検査成果物の拒否はローカル実装のみ / VPS・Docker実効設定未確認 / WP認証未検証 / AI課金のプロバイダー上限なし / 本番適用ゼロ / 本番監視未稼働 / 外部バックアップなし / 本番復元なし / RTO・RPO未実測 / 独立レビューは3観点実施済み（全体の14観点のうち残り11観点は未実施）。

## 承認パッケージ（操作単位・優先順）

| ID | 操作 | 影響範囲 | 費用 | ロールバック |
|---|---|---|---|---|
| A20 | v6.0ローカル是正一式のpush（check-workflows.py強化・test_checkers 40件・マニフェスト.11を3リポ、http.js埋め込み対策、deploy-controlled.yml是正、文書更新） | GitHubリポジトリのみ。本番デプロイは起動しない | 無料 | 旧版への差し戻しコミット |
| A1 | F-02失効・ローテーション（AdminSDK鍵削除→再発行、opcache共有シークレット再生成、curl/indexnow鍵の発行者照合後に失効、securi/demo履歴の初回走査と残10コミット上乗せ） | Firebase/GCPプロジェクト・WP/demo/securi連携。切替手順を事前に整備 | 無料 | 再発行のみ（旧鍵は復活しない） |
| A10 | 枠回復後のクラウド再検証（theme成功Run・異常系・E2Eフィルタ・緊急経路模擬） | GitHub上の検証ブランチのみ | 無料（枠内） | ブランチ削除 |
| A4+A8 | VPS root読み取りスナップショット＋WP/MFA/GAS/MediaOS本番読み取り棚卸し | 読み取りのみ | 無料 | 不要 |
| A5/A12 | prod-audit結線＋死活監視登録 | VPSにスクリプト配置のみ | 無料枠〜低額 | timer停止・登録解除 |
| A3 | ライブCaddyfile是正＋HSTS適用 | VPS上の2サービス（reload） | 無料 | 旧Caddyfile復旧 |
| A6 | オフサイト暗号化バックアップ＋隔離復元drill（RTO/RPO実測） | 保存先追加、復元は隔離環境のみ | 低額（保存先による） | バックアップ削除 |
| A7 | ランナー専用ユーザー移行（手順書は作成済み） | 開発Macの設定変更 | 無料 | 旧ランナー再有効化 |
| A9 | プロバイダー側ハードキャップ・クォータ設定 | AI連携全体 | 無料 | 設定戻し |
| A2/A13 | ブランチ保護・Environmentレビュアー（有料プラン前提の判断を含む） | マージ/デプロイ運用 | 要確認（課金判断） | ルール無効化 |
| A11/A16 | Semgrep/Dockerベースイメージのdigest固定 | CI/ビルド | 無料 | タグ参照へ戻す |
| A19 | F-16完全移行（デモ個別指示のサーバー所有化） | A8棚卸し後 | 無料 | 旧Proxyへ差し戻し |
| A18 | FIXED_LOCAL一式の本番適用枠組み | 本番デプロイ全体 | 無料 | 項目別ロールバック |

アカウント側で必要なユーザー操作: GitHubの支払い失敗/上限状態の解消（金額設定は課金判断のため本書では扱わない）。

## 継続運用スケジュール

- 毎push/PR: セキュリティポリシーゲート（秘密・SAST・SCA・ポリシー・マニフェスト）
- 毎週: 利用量ウォッチドッグ（ローカルlaunchd）＋ハートビート陳腐化検知、週次mutation
- 月次: 例外再評価（期限2027-03-22）、履歴スキャン残窓、依存更新、料金/枠の見直し
- 四半期: バックアップ復元drill、机上訓練、権限マトリクス再照合

運用負荷: 追加の常時プロセスなし（ローカル週次1回＋CI内蔵）。月額費用0円を維持。

## 残存リスクと再開条件

1. F-02の失効証明が得られるまで全体判定はNO-GOを維持する。
2. GitHub枠が回復したら A10 を実施し、theme成功Runと異常系の証拠を取得するまでクラウドCIをPASSとしない。
3. 本番適用（A18）は A4/A8 の読み取り結果とA1の鍵切替計画が揃ってからサービス単位で段階適用し、実効設定を再検証する。
4. 独立レビューの残り観点（OS/ネットワーク、依存関係、バックアップ復旧の深掘り等）は A20 push 後の差分を対象に追加実施する。

