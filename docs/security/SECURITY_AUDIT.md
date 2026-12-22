# セキュリティ総合監査レポート（2026-12-22）

対象: aigent-ace-theme / aigent-ace-demo / securi（SEO基盤・http-observatory含む）。
正本: securi `docs/security/SECURITY_AUDIT.md`（theme/demoの同名ファイルは複写）。
基準: OWASP Top 10 / OWASP ASVS / CIS Benchmarks の観点で実施。前提台帳は
`ALLFIX_LEDGER.md`（F-01〜F-15・D-01〜D-15・承認A1〜A18）。本書の判定は
PASS（実装・検証済み）/ FAIL（問題あり）/ PARTIAL（対策不十分）/
UNKNOWN（確認不能）/ N/A（対象外・理由記載）。

## 1. サマリー

- ローカル修正可能な問題は是正し、回帰テストで固定した（§5・§7）。
- 残存する重大事項はすべて「承認・権限・外部設定」起因であり、ローカルでは
  証明できない: 旧認証情報の失効証明（F-02）、本番適用、VPS実態、クラウドCI実実行。
- 本番公開判定は **NO-GO**（§10）。条件充足により CONDITIONAL GO へ移行可能。

## 2. 監査項目判定一覧

### A. 開発環境

| 項目 | 判定 | 根拠 |
|---|---|---|
| AIツールの信頼性・データポリシー | UNKNOWN | 利用ツールのポリシーはリポジトリ外の契約事項 |
| AIエージェントのアクセス・実行権限 | PARTIAL | Hooks（pre-commit/pre-push）とチェッカーで変更を検査。サンドボックス自体はホスト設定 |
| サンドボックス・NW制限 | UNKNOWN | 実行環境側の設定でリポジトリに記録なし |
| MCP・プラグインの信頼性 | UNKNOWN | 同上。導入物の棚卸し記録なし |
| APIキー・秘密鍵の管理 | PARTIAL | コード内平文は検知対象（gitleaks）。保管場所自体は環境依存 |
| `.env`・`.gitignore` | PASS | 3リポジトリとも `.env*` 系をignore。追跡中の実`.env`なし（`git ls-files`確認） |
| Git履歴のシークレット漏洩 | FAIL | theme履歴スキャンで5窓LEAK検出（F-02）。失効証明なし |
| 開発・検証・本番の分離 | PARTIAL | demo/securiはVPS上に本番と同居。開発Macのself-hostedランナーが本番SSH鍵を保持（F-09） |
| 本番データの開発混入 | UNKNOWN | 混入の有無を証明する記録なし |
| 依存ライブラリの信頼性 | PARTIAL | Lockfileあり。Dependabotはthemeのみ→3リポジトリへ追加済み（本書§4） |
| AIによる意図せぬ変更防止 | PASS | Hooks＋CIポリシー＋マニフェスト同期で検知可能 |

### B. アプリケーション

| 項目 | 判定 | 根拠 |
|---|---|---|
| 情報の機密レベル・公開範囲 | PARTIAL | 資産棚卸しは台帳に整備。本番データの範囲確認は棚卸し承認待ち（A8） |
| 認証・認可の実装 | PASS（ローカル） | MediaOS認可・BOLA回帰テスト通過。本番状態はUNKNOWN |
| SSO・MFA・セッション | UNKNOWN | WP管理者MFAの実態は本番確認が必要（A8） |
| 水平・垂直権限昇格 | PASS（ローカル） | 認証・認可マトリクスと回帰固定済み（F-01） |
| IDOR・BOLA・テナント漏洩 | PASS（ローカル） | 同上。本番適用後に再検証が必要 |
| SQLインジェクション | PASS | プリペアード＋入力検証のコード確認と回帰テスト。静的検証範囲 |
| XSS・CSRF・SSRF | PARTIAL | SSRFはpoc側ガード＋web-check側ガード追加済み（F-11）。DNSリバインディング残存 |
| コマンドインジェクション | PASS | 静的検証範囲。危険な実行経路の検出なし |
| パストラバーサル | PASS | 静的検証範囲 |
| オープンリダイレクト | PASS | 静的検証範囲 |
| 入力検証・出力エスケープ | PASS | サニタイズ層と回帰テスト |
| ファイルアップロード安全性 | PASS | OcrUploadProxy: nonce検証・マジックバイト判定・画素数上限（`inc/AI/OcrUploadProxy.php`） |
| レート制限・サイズ制限 | PASS（ローカル） | RateLimiter＋予算ガード。web-check APIはenv有効時のみレート制限 |
| CORS・Cookie・ヘッダー | PARTIAL | ライブ実測: ace/demo PASS、securi はHSTS欠落（§7）。CORSはweb-checkの`*`既定を廃止済み |
| エラーからの情報漏洩 | PASS | 共通エラーハンドリングで構造化。秘密のログ混入テストあり |
| 個人情報の暗号化・マスキング | PARTIAL | GAS送信側はTLS必須化・長さ上限追加済み。GAS受信側はUNKNOWN（A8） |
| 管理画面・管理API制御 | PASS（ローカル） | 権限ゲート＋推測困難な管理経路の回帰固定 |
| デバッグ機能の公開 | PASS | WP_DEBUG連動の範囲に限定。pprof等の露出なし（コード確認） |
| プロンプトインジェクション | PARTIAL | DemoProxyにサーバー所有ガード指示を常時先頭固定し、クライアント分は後段の補助指示としてのみ連結（合計上限で拒否）。完全なサーバー所有化は本番アセット棚卸し後に移行（F-16/A19） |

### C. インフラ・ネットワーク

| 項目 | 判定 | 根拠 |
|---|---|---|
| HTTPS・TLS | PARTIAL | ライブ応答はHTTPS。TLS詳細設定はVPS未確認 |
| ファイアウォール・公開ポート | UNKNOWN | VPS rootスナップショット未取得（A4） |
| WAF・DDoS対策 | UNKNOWN | Cloudflare設定の実態未確認 |
| SSH・rootログイン制限 | UNKNOWN | prod-auditは実装済みだが本番未結線（A4/A5）。ツール側の沈黙通過は是正済み |
| IP制限・VPN・プロキシ | UNKNOWN | 同上 |
| IAM・サービスアカウント最小権限 | PARTIAL | 台帳の権限マトリクスを作成。実権限の棚卸しは承認待ち |
| DBの外部公開 | UNKNOWN | VPS未確認（A4）。ローカルComposeのDBポートはloopback既定 |
| ストレージ公開設定 | UNKNOWN | 同上 |
| コンテナ非root・権限制限 | PARTIAL | ローカルComposeに制限追加。VPS実態はUNKNOWN |
| Outbound通信制限 | PARTIAL | アプリ側SSRFガードあり。ホスト側egress制御は未確認 |
| CPU・メモリ制限 | PARTIAL | themeローカルComposeに追加済み。本番値は未確認 |
| ヘルスチェック・正常終了 | PASS（ローカル） | 各サービスのhealthz/定義を確認 |
| OS・ミドルウェア脆弱性 | UNKNOWN | VPS未確認（A4） |
| 本番への直接アクセス制限 | PARTIAL | 管理経路は存在するが最小化は承認待ちの移行判断（A7） |

### D. CI/CD・サプライチェーン

| 項目 | 判定 | 根拠 |
|---|---|---|
| コミット前シークレット検知 | PASS（ローカル） | Hooks＋gitleaks設定。クラウド実効はA10 |
| SAST | PASS（ローカル） | Semgrep実エンジン1.189.0で両リポジトリ0件を実測。digest固定は承認待ち（A11） |
| SCA | PARTIAL | Trivy既存（demo）。vendoredの扱いは台帳明記 |
| DAST | FAIL | 動的スキャンの導入なし（§8に導入手順を記録） |
| コンテナイメージスキャン | PARTIAL | demoに既存。securi/themeはSBOMジョブを追加済みでTrivyは未導入 |
| IaCスキャン | PARTIAL | 独自チェッカー（workflow/compose）で代替。Checkov等は未導入 |
| SBOM生成 | PASS（ローカル定義） | demo既存。securi/themeへ同型ジョブを追加（クラウド実効はA10） |
| Lockfile管理 | PASS | 各エコシステムのlockfileを追跡 |
| CI権限・秘密管理 | PASS（ローカル） | SHA固定・permissions・persist無効化をFAILゲート化 |
| ブランチ保護・レビュー必須 | FAIL | 未設定（プラン制約の確認含め承認待ちA2/A13） |
| 失敗時デプロイ停止 | UNKNOWN | クラウドCIでの阻止実証が未実施（A10） |
| Dependabot等更新管理 | PASS（定義） | theme既存＋securi/demoへ本書作業で追加。実効はマージ運用次第 |
| ロールバック | PARTIAL | 台帳に項目別ロールバックを明記。本番での実績なし |

### E. 運用・障害対応

| 項目 | 判定 | 根拠 |
|---|---|---|
| GitHub・クラウド等のMFA | UNKNOWN | アカウント側設定の確認が必要 |
| アカウント発行・削除・退職者対応 | UNKNOWN | 運用記録なし |
| 定期脆弱性確認・更新 | PARTIAL | 定期運用の最小形を台帳に定義。実績はこれから |
| 緊急脆弱性対応 | PARTIAL | IR手順書に経路を明記。訓練実績なし |
| 自動バックアップ・保存期間 | PARTIAL | securi SQLiteのツール＋drill実証済み。定期化・世代は承認待ち（A6） |
| バックアップ暗号化・分離 | FAIL | オフサイト・暗号化の実装なし（A6で計画化済み） |
| 復元テスト | PARTIAL | securi合成DBのみ実証（restore-drill.sh）。WP/demoは未実施 |
| RPO・RTO定義 | PARTIAL | 目標値の明記は台帳に集約。実測は合成DBのみ |
| 監査ログ・アクセスログ | PARTIAL | アプリ側ログ基盤あり。集中保管は未整備 |
| 不正アクセス・異常通信検知 | PARTIAL | prod-audit/check-headers実装済み。本番結線は承認待ち（A5） |
| ログへの秘密混入防止 | PASS | マスキング＋回帰テスト |
| IR手順 | PARTIAL | 手順書を作成・死参照是正済み。机上訓練の実施記録なし |
| 課金・利用量アラート | PARTIAL | アプリ側予算ガードあり。プロバイダー側アラート/上限は承認待ち（A9） |
| クォータ・サーキットブレーカー | PARTIAL | 緊急停止（envで即時有効化可）を実装。プロバイダー強制上限は存在しない事実を確認 |
| 異常課金・枯渇対策 | PASS（ローカル） | 予約・決済・上限の回帰固定済み |

## 3. 検出した問題と根拠

重大度は対象資産・公開範囲・悪用可能性で判定（CVSS単独評価ではない）。

| ID | 深刻度 | 問題 | 根拠 | 状態 |
|---|---|---|---|---|
| F-02 | High（潜在Critical） | Git履歴内認証情報の失効未証明 | theme履歴スキャン13窓中5窓LEAK（2025-12/2026-01/02/04/09） | OPEN（承認A1/A15） |
| F-16 | Medium | DemoProxyがクライアント指定のsystemInstructionを受け入れる | `aigent-ace-theme/inc/AI/DemoProxy.php`（`with_server_instruction`）。サーバーガード指示を常時先頭に固定しクライアント分を後段の補助指示としてのみ連結。緩和: 長さ上限・予算・Turnstile・ツール権限なし・出力は要求者本人のみ | PARTIAL→緩和済み。完全なサーバー所有化（デモ個別指示の移行）はA19 |
| F-04 | Medium | ライブCaddyにHSTS未付与（正本は付与済みで乖離） | ライブ実測でHSTS欠落を確認（§7）。正本 `securi/poc/deploy/sakura/Caddyfile` | OPEN（承認A3） |
| F-09 | High | 本番デプロイが開発Mac上のself-hostedランナー（本番SSH鍵保持）に依存 | 台帳F-09 | OPEN（承認A7） |
| F-10 | Medium | ブランチ保護・必須チェック未設定、陳腐化FTPシークレット残存 | 台帳F-10 | OPEN（承認A2/A13/A14） |
| DAST不在 | Medium | 動的スキャンが全リポジトリ未導入 | ワークフロー検索で該当なし（§8） | OPEN（導入手順§8） |
| F-01/F-03/F-05/F-06/F-07/F-11/F-12/F-13/F-14 | — | 前ゴールでローカル是正済み（台帳参照） | 台帳Finding管理表 | FIXED_LOCAL（本番未適用） |

補足の実測事実（問題なしと確認）:
- 追跡中の証明書類: `http-observatory/httpobs/conf/amazon-rds.pem` は公開Root CA証明書で秘密ではない。
  `retire.js` 配下の `test-key.pem` は上流テストフィクスチャのダミー鍵で本番使用なし。
- `docs/audits/.../D1-ga4-credentials-structure.txt` は値を含まない構造のみの記録だった。

## 4. 修正したファイルと変更内容

本ゴール（総合監査）での変更:
- `securi/.github/dependabot.yml` / `aigent-ace-demo/.github/dependabot.yml`: 新規作成
  （securi: npm×2＋actions、demo: gomod＋npm＋actions、weekly/monthly）。
- `securi/.github/workflows/security-policy.yml` / `aigent-ace-theme/.github/workflows/security-policy.yml`:
  SBOM（Syft, SHA固定）ジョブを追加。demo `quality.yml` の既存方式と同一ピン。
- 本書 `SECURITY_AUDIT.md`（securi正本＋theme/demo複写）。

前提ゴール（ALL FIX v3.0）での変更は台帳Finding管理表を参照（MediaOS既定OFF化と
公開状態ガード、GAS送信堅牢化、Gemini埋め込み上限、OpenAI試行毎予約、Go決済と
緊急停止live化、web-check SSRFガードとCORS既定無効化、Swiper固定+SRI、
history-scan是正、manifest WARN可視化、prod-audit沈黙通過の是正、restore-drill永続化）。

## 5. 追加したセキュリティテスト

- theme: MediaOS認可（`MediaOSRestPermissionTest`）、PublisherGate fail-closed
  （`MediaOsDomainTest`）、SecurityHardener権限ゲート、埋め込み上限・予算（`DemoBudgetLimitTest`）。
- demo: 緊急停止live化・失敗時決済の消費計上（`security_regression_test.go`）。
- securi: web-check SSRFガード（`api/_common/http-guard.test.mjs` 6件）、
  チェッカー回帰25件（ManifestSync/HistoryScan含む、3リポジトリ複写）。
- 復元drill: `securi/scripts/security/restore-drill.sh`（sha256＋integrity＋件数）。

## 6. CI/CD・再発防止の実装内容

- ローカル: Husky/.githooks（pre-commit差分秘密＋ポリシー、pre-pushポリシー＋マニフェスト）。
- CI: security-policy（ポリシー3点＋マニフェスト＋回帰テスト＋gitleaks履歴＋Semgrep＋SBOM）、
  secret-scan、quality（demo: Trivy/SBOM/型・テスト）。すべてSHA固定・persist無効化・timeout有り。
  チェッカーはFAILゲートとして維持し、WARNは理由付きで台帳管理。
- 本番運用側の自動化（監視結線・通知）は承認待ち（A5/A12）で未整備。

## 7. 実行したテストと実行結果（2026-12-22実測）

| 対象 | 結果 |
|---|---|
| theme PHPUnit | 420 tests / 13642 assertions OK |
| demo Go（apps/api） | 全テスト OK |
| チェッカー回帰（3リポジトリ） | 各25 tests OK（securi/demoはallowlistケース1件skip） |
| ポリシーチェッカー | workflows 0 FAIL（securi 1W / demo 0W / theme 7W）、compose 0 FAIL、exceptions 0、manifest 0問題×3 |
| Semgrep 1.189.0（実エンジン） | theme `inc/` 0件/128ファイル、securi poc 0件 |
| gitleaks履歴（theme） | 13窓走査完了、LEAK 5窓、exit 1（旧スクリプト）。新スクリプトでの再走査を実行中 |
| web-checkガード | 8/8 OK（検証済みIPへのピン留め・リダイレクト・gzip含む） |
| securi poc | S7 17/17、security-regression 2/2、backup-audit-db 4/4（`npm test`環境変数下） |
| restore-drill | PASS（backup→削除→restore、sha256一致、integrity ok、3行） |
| ライブヘッダー実測 | aigent-ace.com PASS / demo.aigent-ace.com PASS / securi.aigent-works.com FAIL（HSTS欠落） |

未実行: クラウドCIの実走（承認A10）、DAST、WP/demoの復元、本番環境での全検証。

## 8. 残存リスク・未検証項目

- F-02の失効証明がない限り、履歴内認証情報の悪用可能性は否定できない（最優先の残存リスク）。
- VPS実態（sshd/iptables/公開ポート/TLS詳細）が UNKNOWN のまま（A4）。
- クラウドCIが実際にゲートとして働くか未証明（A10）。ブランチ保護も未設定（A2）。
- DAST未導入。導入手順: OWASP ZAP baseline を検証ブランチでローカルサーバー宛に実行し、
  ベースライン結果をアーティファクト化するジョブを追加する（イメージ取得とジョブ追加は
  承認後に実施し、クラウド実効をA10で確認する）。
- バックアップのオフサイト化・暗号化・世代管理が未整備（A6）。
- プロバイダー側の強制課金上限は存在しない（アラートのみ）ことを確認済み。代替はアプリ側ガード（A9）。
- MediaOS/WPの本番実態（登録有無・プラグイン・MFA）は未確認（A8）。

## 9. 手動対応が必要な項目（承認パッケージ要約）

詳細は台帳の承認パッケージA1〜A18。優先順の要点:
1. A15→A1: LEAK窓の真贋判定と旧鍵（Firebase AdminSDK/Google API）の失効・ローテーション。
2. A3: ライブCaddyfileと正本の乖離解消＋HSTS適用。
3. A4→A5: VPSスナップショット監査とprod-audit結線（＋A12死活監視の登録可否）。
4. A10: クラウドCI実実行検証（検証ブランチ使用、本番secretsは渡さない）。
5. A2/A13/A14: ブランチ保護・Environmentレビュアー・陳腐化シークレット整理。
6. A6/A7/A8/A9/A11/A16/A17/A18: バックアップオフサイト化、ランナー分離、本番棚卸し、
   プロバイダー上限確認、digest固定、ローカルSemgrep修復可否、本番適用の承認枠組み。

## 10. 本番公開可否と判定根拠

**NO-GO**（現行本番の公開継続および新規公開の両観点）。

根拠:
- 機密情報の履歴漏洩が確認され（F-02）、失効が証明されていない。
- 本番環境（VPS/WP/Cloudflare）の重要項目が UNKNOWN のまま。
- 必須CIゲートのクラウド実効が未証明で、ブランチ保護も未設定。
- ライブでHSTS欠落を確認（securi）。

移行条件:
- A15（真贋判定）＋A1（失効・ローテーション証明）の完了で **CONDITIONAL GO** へ。
  その際の条件は A3（HSTS）、A10（CI実効証明）、A5（監視結線）の期限付き対応。
- 検査基盤（チェッカー/Semgrep/履歴スキャン/回帰テスト群）は実測で裏付けられており、
  この領域単独では GO 水準。ただし本番公開判定としては上記理由により全体は NO-GO とする。
