# ALL FIX v3.0 残課題台帳（2026-12-22 時点）

対象: aigent-ace-theme / aigent-ace-demo / securi / SEO基盤 / GitHub・VPS・AI API。
本台帳は正本（securi）。対応状況は以下の区分で管理する:
OPEN / IN_PROGRESS / FIXED_LOCAL / VERIFIED_LOCAL / APPROVAL_REQUIRED /
DEPLOYED / VERIFIED_PRODUCTION / FALSE_POSITIVE / NOT_APPLICABLE /
BLOCKED / ACCEPTED_RISK。「ローカル修正済み」と「本番修正済み」は混同しない。

## Finding管理表

| ID | 重大度 | 修正内容（ローカル） | ローカル検証 | 本番適用 | 本番検証 | 残存リスク |
|---|---|---|---|---|---|---|
| F-01 MediaOS認可 | High→Medium | REST登録を既定OFF化（定数/フィルタで明示有効化）。承認決定の0更新行を409化。manual-confirmに公開状態ガード（PUBLISHED/UNKNOWNの確定を409で拒否）を追加し、PublisherGateの期限・予定の空欄すり抜けをfail-closed化 | MediaOSRestPermissionTest 4件＋MediaOsDomainTest（ゲート含む）通過 | 未適用 | 未検証 | 本番での名前空間登録有無・テーブル実在は未確認（承認待ち読み取り） |
| F-02 履歴内認証情報 | High（潜在Critical） | 分割履歴スキャン `history-scan.sh` を実装（月次窓・再開可能・META指紋でstate偽装を検知）。設定の[extend]修正はv1.0で完了 | theme全13窓の走査完了（exit 1、LEAK 5窓: 2025-12/2026-01/02/04/09、18分45秒）。新スクリプト同期後の初回再実行で全窓再走査が必要（A15）。securi/demoは未実行 | 未適用 | 未検証 | **旧鍵の失効・ローテーション証明なし（承認待ち）**。証明されるまで解決扱いしない |
| F-03 Docker過剰マウント | Medium→Low | demo/securi Composeは既に硬化済みを確認。themeローカルComposeにメモリ/PID制限を追加し（v3.0）、v4.0で根本是正: テーマbindを読み取り専用化し、`.git`/`node_modules`をtmpfsで隠蔽、`.env`を/dev/nullで覆う（未マッピングの鍵がコンテナ内PHPから読めない）。書き込みはwp_dataボリューム側に分離 | check-compose 0 FAIL＋`docker compose config`検証通過（themeはEXC-2026-002でローカル専用例外。例外範囲は「読み取り専用bind＋メタデータ隠蔽済み」へ縮小） | 未適用（ローカル専用） | 対象外 | whole-tree bind自体はライブ編集の都合で存続（読み取り専用＋隠蔽で影響を局所化） |
| F-04 HSTS欠落 | Medium→Low | check-headers.shで検知可能化（スタブ検証済み） | フィクスチャ PASS/FAIL 両ケース検証済み | **未適用（Caddyfile変更は承認待ち）** | 未検証 | ライブCaddyにHSTS未付与のまま |
| F-05 CDN・SRI | Medium→Low | Swiperを浮動@11から11.2.10固定＋SRI（sha384）適用。実バイト同一を確認してから固定 | SRIハッシュ計算・突合済み。UI回帰は未実施（同一バイトのため低リスク） | 未適用 | 未検証 | 他CDN参照の棚卸しは継続課題 |
| F-06 WP認証 | High | コード側は既存対策（列挙制限・ログイン抑止・XML-RPC無効化フィルタ）を確認。列挙ゲートのログイン済み迂回を `list_users` 権限所持者のみに限定（購読者相当の列挙を遮断） | SecurityHardenerテスト6件通過 | 未適用 | 未検証 | **プラグイン棚卸し・MFA・アプリケーションパスワード利用状況は承認待ち** |
| F-07 GAS・PII | Medium→Low | 送信側は項目allowlist・サニタイズ・TLS検証・エラー時PII非記録を確認。堅牢化を追加: 送信先https強制、form_type許可リスト、フィールド長上限（レビュー指摘）。v4.0で送信側の受信認証準備を追加: 共有シークレット設定時にHMAC署名（`ts.form_type.lead_key.transaction_id`）＋タイムスタンプを付与（受信側は±5分窓で検証する仕様をコードコメントに明記） | GasLeadKeyPayloadTest 4件通過（署名検証含む）＋コードレビュー | 未適用 | 未検証 | **GAS受信側の認証・保持期間はリポジトリ外（承認待ち）** |
| F-08 監視・通知 | Medium→Low | prod-audit.sh/check-headers.shを実装（FAIL≠沈黙、SKIP明示） | ローカル実行でSKIP/FAIL意味論を検証 | 未適用（VPS結線は承認待ち） | 未検証 | 定期実行・通知経路の到達確認は未実施 |
| F-09 self-hostedランナー | High | persist-credentials無効化を全checkoutに展開。ランナー分離自体は未実施 | check-workflowsで自己ホスト検出可能（deploy-controlledが対象） | 未適用 | 未検証 | **themeデプロイが開発Mac上のself-hosted（本番SSH鍵保持）に依存（承認待ちで移行判断）**。v3.0: デプロイ側CI検証ゲートを実装（ローカル）。分離自体は未実施。v2.0(残存修正): 緊急ゲートv3＝自己申告廃止・ランナーでの固定版再検証・台帳主導の一回限り消費・成果物ハッシュ記録（push済み・模擬検証済み）。self-hosted timeout必須ルール追加。専用ユーザー移行は手順書のみ（実施は承認待ち） |
| F-10 Actions権限 | Medium→Low | 全Actions SHA固定・permissions値検証・persist無効化をFAILゲート化 | フィクスチャ＋実リポジトリ0 FAIL | 未適用 | 未検証 | **ブランチ保護・必須チェック・陳腐化FTPシークレット削除は承認待ち**。v3.0: 無料＋プライベートでは保護不可をAPI確認。WF-REQUIRED-GATE強化・Compose全域発見・FTP未使用（main）を実証。削除は承認待ち。v2.0: FTP_*×8削除済み（DEPLOY_PATHは現役参照のため存続）。E2E差分フィルタv4化＋PR権限修正。利用量監視（ローカルlaunchd登録済み・ハートビート検証済み securi 1244分/30d）。クラウド再検証は枠回復後に実施（未実施・PASS主張なし） |
| F-11 web-check SSRF | Medium（単独公開時High）→Medium | web-check API取得経路にSSRFガードを追加（リテラルprivate/localhost/解決結果の遮断＋リダイレクト毎ホップ再検証）。CORSの `*` 既定を廃止（env明示時のみ）。bindはコード既定loopback、コンテナ内0.0.0.0はポート公開に必要でホスト側公開は127.0.0.1:3000既定。v4.0でTOCTOUを解消: 検証済みIPへ接続をピン留め（Host/SNIは元のホスト名、poc側probeと同型）し、リダイレクトもホップ毎に再解決・再検証。実取得はpoc側nonpublicガード＋回帰テスト（既存） | http-guard.test.mjs 8/8通過（ピン留め・リダイレクト・gzip含む） | 未適用 | 未検証 | fly.tomlの実利用は未確認 |
| F-12 AI課金経路 | Medium | demo Goはreserve/settle＋緊急停止を回帰テストで固定。レビュー指摘を是正: 送信後失敗（unknown）の決済で予約円を消費計上、緊急停止を `AI_EMERGENCY_STOP=1` で再起動不要のlive確認に。theme DemoProxyは多層制限を確認。**未制御だったGemini埋め込みに長さ上限＋日次予算ガードを追加**し、OpenAI再試行は試行ごとに予約するよう是正 | Goセキュリティテスト（新規2件含む）・PHP埋め込み2件通過（モックのみ・実課金なし） | 未適用 | 未検証 | **プロバイダー側ハードキャップは承認待ち**（アラート≠ハードキャップ） |
| F-13 バックアップ・復旧 | Medium | securi同意台帳SQLiteのバックアップ→削除→復元drillを `scripts/security/restore-drill.sh` として永続化（pocツールで複製、sha256一致＋integrity_check＋3行復旧を検証）。合成データのみ | restore-drill PASS（2026-12-22実測） | 未適用 | 未検証 | **オフサイト保存・世代・WP/demo復元は承認待ち** |
| F-14 VPS権限 | Medium | prod-audit.sh sshd節を実装（root実行時のみ実効設定判定、非rootはSKIP明示）。レビューで発見した沈黙通過分岐（prohibit-password等で無言）を常時1行emitに是正 | ローカルでSKIP意味論を検証 | 未適用 | 未検証 | **rootスナップショット（sshd -T/iptables/sudo/docker群）は承認待ち** |
| F-15 vendored SCA | Low | demoはTrivy既存。securiのvendoredチェックアウトは第一方SCA対象外として明記。ベースイメージdigestは未固定のままWARN | check-composeで浮動タグをWARN検出 | 未適用 | 未検証 | digest固定は承認待ち（取得自体は可能だが適用判断が要る） |
| F-16 クライアント指定systemInstruction | Medium | DemoProxyがクライアントのsystemInstruction/instructionsをそのままsystem指示に転送していた。v4.0でサーバー所有ガード指示を常時先頭に固定し、クライアント分は後段の補助指示（信頼できない入力）としてのみ連結（合計上限4000字で拒否）。3経路すべて（OpenAI直接/Gemini互換/レガシーGemini）で適用 | DemoBudgetLimitTestの回帰テスト通過（先頭固定・空時・上限超過） | 未適用 | 未検証 | 完全なサーバー所有化（デモ個別指示の移行）は本番アセット棚卸し後に実施する計画（A19） |

検証環境の注記: securi poc のテストは `npm test` が設定する環境変数（`SECURI_OWN_HOST` / `SECURI_CONSENT_INTEGRITY_KEY`）が前提。素の `node --test` では S7 が10件失敗するが、これは環境変数不足でジョブが失敗するためであり、コードの問題ではない。同環境で再実行し S7 17/17 通過を確認済み（ローカル既定node）。security-regression（2件）と backup-audit-db（4件）も通過。

## 追加発見（D-*）と対処

| ID | 内容 | 対処 | 状況 |
|---|---|---|---|
| D-01 | theme gitleaks設定がルールゼロで無検出だった | `[extend] useDefault` へ修正＋フィクスチャで検出・allowlist抑制を実証 | VERIFIED_LOCAL |
| D-02 | securi差分スキャンCIのfail-open（HEAD~1フォールバック） | merge-base基準＋fail-closedに修正 | VERIFIED_LOCAL（コードレビュー。クラウドCI実行は承認待ち） |
| D-03 | theme pre-pushの破壊的クリーンアップ（未コミット変更を消し得る） | 削除 | VERIFIED_LOCAL |
| D-04 | theme qa監査ジョブの`\|\| true`マスク | 終了コード解釈＋成果物化に変更、jq不在ガード追加 | VERIFIED_LOCAL |
| D-05 | demo Hooks未有効化・theme陳腐化Hook残骸 | hooksPath設定・残骸削除 | VERIFIED_LOCAL |
| D-06 | demo Semgrep `--config auto`（レジストリ依存） | コミット済みルールへ置換 | VERIFIED_LOCAL |
| D-07 | 独立レビューによる迂回経路 High 2 / Medium 8 | 全件修正＋再プローブ10/10 | VERIFIED_LOCAL |
| D-08 | 共通スクリプトの同期漏れ検知なし | shared-manifest.json＋check-shared-manifest.pyをCI/Hooks結線 | VERIFIED_LOCAL |
| D-09 | チェッカー検証コードが/tmp止まり | tests/test_checkers.py（19件）として永続化しCI結線 | VERIFIED_LOCAL |
| D-10 | GeminiClient埋め込みの無制限課金経路 | 長さ上限＋日次予算ガード追加（F-12に統合） | VERIFIED_LOCAL |
| D-11 | MediaOS承認決定の0更新行を成功と誤認 | 409化（F-01に統合） | VERIFIED_LOCAL |
| D-12 | theme Semgrep CIが初回実行で赤くなる（6件の可変include検出） | 全6箇所をコード構築の固定パスと確認し個別 `nosemgrep` で理由付きに抑制 | VERIFIED_LOCAL（実エンジン1.189.0で0件確認） |
| D-13 | history-scanの潜在不備（ローカルTZ依存・08/09八進数・月初境界の取りこぼし・state偽装でexit 0） | UTC固定・ゼロ除去・初窓の前日拡張・META指紋＋書込失敗をexit 2化。フィクスチャ3件を永続テストへ追加 | VERIFIED_LOCAL（test_checkers 25件中HistoryScan3件通過） |
| D-14 | manifestチェッカーが未掲載ファイルとmanifest改変を検知できない | 未掲載ファイルをWARN可視化＋ `.repo-local-files.txt` 宣言方式。manifest改変はgitレビューを後段防御と明記 | VERIFIED_LOCAL（ManifestSync3件＋3リポジトリ0問題） |
| D-15 | prod-audit sshd節の沈黙通過（prohibit-password等） | 常時1行emitに再構成（F-14に統合） | VERIFIED_LOCAL |

## WARN再評価（Phase 7）

- **修正済み**: theme timeouts（全ジョブに設定。値は10/15/20/30分の混在）・concurrency（monitoring除く）・persist-credentials（全checkout、lint.ymlの4箇所はレビューで発覚し2026-12-22補完）、demo persist（quality 6＋security-policy 1＋nightly 2の計9checkout）・concurrency、securi poc-checks/mutationのconcurrency。theme WARNは34→7件（2026-12-22再計測。起点34件の根拠記録は台帳にないため未検証扱い）。
- **残存WARNと判断**:
  - WF-ENV-SCOPE ×4（theme demo-audit/monitoring）: 改善推奨。Environment化は本番承認フローと絡むため承認待ち。
  - WF-CONCURRENCY（theme monitoring）: 正当な例外。15分毎スケジュールにcancel/queue semanticsを持ち込まないため意図的に未設定。
  - WF-OR-TRUE ×2（theme lint/qaの診断行）: 対象外（独立レビューで非ゲートと確認済み）。
  - EXC-2026-001（gitleaks FP）/ EXC-2026-002（ローカルCompose）: 正当な例外。期限2027-03-22、再評価2027-03-01。実体ファイルはthemeの `docs/security/EXCEPTIONS.md` のみ（securi/demoは「アクティブな例外なし」）。
  - check-composeのWARN群（read_only/USER/制限欠落/浮動タグ）: 改善推奨。FAIL昇格は実害確認後に判断（警告を消すため緩和しない）。

## 承認パッケージ（まとめて承認を求める項目）

| # | 項目 | 変更内容 | 影響範囲 | 費用 | ロールバック |
|---|---|---|---|---|---|
| A1 | 旧認証情報の失効・ローテーション（F-02） | Firebase AdminSDK鍵とGoogle APIキーの失効・再発行、利用制限設定 | WP/demo/securiのAI・Firebase連携。切替手順の事前整備が必要 | 無料 | 旧鍵失効前のバックアップ保持期間中のみ可能。再発行後の巻き戻しは再々発行 |
| A2 | GitHubブランチ保護・必須チェック（F-10） | security-policy＋既存必須ジョブをRulesets/保護に登録 | 全リポジトリのマージ運用。プラン制約（Pro要否）をAPIで再確認してから適用 | 無料〜Pro月額（要確認） | ルールを無効化すれば即時復旧 |
| A3 | ライブCaddyfileと正本の乖離解消＋HSTS適用（F-04） | リポジトリ正本（poc/deploy/sakura/Caddyfile）はincludeSubDomains付きHSTSを既に含む。ライブとの差分を確認し、正本適用（includeSubDomainsあり）か最小値（なし）かを選んでライブへ適用 | VPS上の2サービス。サブドメイン全HTTPS前提の確認が先行条件。構文検証→reload | 無料 | 旧Caddyfileへ戻してreload |
| A4 | VPS rootスナップショット監査（F-14） | 読み取り専用で sshd -T / iptables / sudo・docker群 / 公開ポートを取得 | なし（読み取りのみ） | 無料 | 不要 |
| A5 | prod-audit/check-headersのVPS結線（F-08） | systemd timer（日次）＋失敗時通知。期待ハッシュ登録 | VPSにスクリプト配置のみ。本番設定は変更しない | 無料（healthchecks.io等の死活通知は登録判断） | timer停止で即時無効化 |
| A6 | バックアップのオフサイト化＋復元検証（F-13） | 暗号化バックアップをVPS外へ世代保持。WP/demoの隔離復元drill実施 | ストレージ追加。復元は隔離環境のみ | 低額（保存先による） | バックアップ側の削除のみ |
| A7 | self-hostedデプロイランナーの分離（F-09） | GitHub-hosted化または専用機化＋短命認証の検討 | themeデプロイ経路 | 無料〜専用機費用 | 旧ランナー再有効化 | v2.0: 手順書を作成（CI_COST_OPTIMIZATION.md §6）。実施はマシン設定変更のため承認待ち |
| A8 | WPプラグイン/MFA棚卸し（F-06）＋GAS受信側確認（F-07）＋MediaOS本番読み取り（F-01） | 本番読み取り棚卸し（プラグイン一覧・MFA状態・アプリケーションパスワード利用、GAS受信側の認証・保持期間、MediaOSの名前空間登録有無とテーブル実在）と保持ポリシー確定 | なし（棚卸し）／削除は別途承認 | 無料 | 不要 |
| A9 | AIプロバイダー側ハードキャップ（F-12） | プロジェクト分離・クォータ・請求アラート設定の確認と可能な範囲での上限化 | AI連携全体 | 無料（超過時の課金リスク低減） | 設定戻し |
| A10 | クラウドCI実行検証（Phase 6） | 検証ブランチでpush→CI成功/失敗・デプロイ阻止を確認 | GitHub上のみ。本番secretsは検証ジョブに渡さない構成で実施 | 無料 | ブランチ削除 | v3.0で方式B push実施（securi/demo成功Run実証。theme成功Runと異常系は支払い/上限失敗で保留中）。v2.0再検証計画をCI_COST_OPTIMIZATION.md §5に確定。未実施項目はPASSとしない |
| A11 | Semgrepイメージのdigest固定 | `semgrep/semgrep:1.189.0` のdigestを取得して全CI参照を固定 | CIのみ | 無料 | タグ参照へ戻す |
| A12 | 死活監視の登録可否（F-08） | healthchecks.io等の死活通知サービスへの登録判断（VPS上のprod-audit/バックアップジョブのdead-man検知） | 外部サービス登録。ジョブ内容は送信しない設計が前提 | 無料枠〜低額 | 登録解除 |
| A13 | 本番Environmentのレビュアー設定（F-10） | theme deploy-controlled / securi本番Environmentに承認レビュアーを設定 | デプロイ運用フロー | 無料 | ルール無効化 |
| A14 | 陳腐化したFTPシークレットの削除・ローテーション（F-10） | 未使用FTPシークレットの利用状況を確認し削除またはローテーション | themeデプロイ経路の確認が先行 | 無料 | 再登録 | v3.0実施済み: FTP_*×8削除（全ブランチ未参照を実証）。DEPLOY_PATH_*は現役参照のため存続 |
| A15 | F-02のLEAK真贋判定と再走査（F-02） | 新history-scan（META付き）でtheme全窓再走査（約19分）＋5つのLEAK窓（2025-12/2026-01/02/04/09）の検出物ごとの真贋判定。securi/demo/historyも初回実行 | ローカルのみ（再走査）。判定結果はA1の失効範囲を確定する | 無料 | 不要（読み取りのみ） |
| A16 | ベースイメージのdigest固定（F-15） | 全Compose/Dockerfileのベースイメージをdigest固定 | ビルド・デプロイ経路 | 無料 | タグ参照へ戻す |
| A17 | ローカルSemgrepバイナリの修復可否（Phase 5.2） | stale venv shebangの修復手順の実施、またはCI実行専用と割り切る判断 | ローカル開発環境のみ | 無料 | 不要 |
| A18 | FIXED_LOCAL一式の本番適用承認（横断） | 本台帳のFIXED_LOCAL項目を本番へ出す順序・ロールバック単位の承認枠組み | 本番デプロイ全体 | 無料 | 項目ごとのロールバック |

## 認証情報・権限マトリクス（実値なし）

| 主体 | 保有資産 | アクセス可能範囲 | 漏洩時の最大被害 | 失効・差替手段 |
|---|---|---|---|---|
| 開発者（Mac） | VPS SSH鍵・GitHub認証 | VPS全体・GitHub全リポジトリ・self-hostedランナー | 本番侵害＋コード侵害の同時成立 | 鍵失効・パスワード再発行（承認待ちA4/A7） |
| WordPress管理者 | WP管理画面セッション | サイト全体の読み書き | 顧客情報・記事の改ざん/流出 | パスワード変更・セッション切断 |
| theme FTPデプロイ | FTP資格情報（環境変数名のみ台帳管理） | Xserver上のテーマファイル | サイト改ざん・マルウェア設置 | パスワード変更（承認待ちA14） |
| GitHub Actions | GITHUB_TOKEN（ジョブ単位・短命） | リポジトリ操作（permissionsで制限） | コード・CIの改ざん | 設定変更で即時無効化可 |
| demo/securi DB | DB認証情報（コンテナ環境変数） | 各サービスDB | 同意台帳・利用データの流出/破壊 | パスワード変更＋再起動（承認待ち） |
| OpenAI / Gemini | APIキー | 課金API（予算ガードで上限あり） | 無制限課金（プロバイダー上限なし） | キー失効・差替（承認待ちA9） |
| Firebase / Google API | AdminSDK鍵・APIキー（F-02対象） | Firebase/GCPプロジェクト | プロジェクト侵害（範囲確認中） | 失効・再発行（承認待ちA1） |
| GAS Web App | Web App URL（秘密URL） | リード送信先（受信側はリポジトリ外） | 不正リード登録 | URL再発行（受信側確認はA8） |
| Cloudflare | DNS管理権限 | ドメイン全体 | 全サービスへの経路改変 | トークン失効 |

## 定期運用（Phase 11 の最小形）

- コミット時: pre-commit（差分秘密＋ポリシー）／Push時: pre-push（ポリシー＋マニフェスト）
- PR・push時: CI security-policy（ポリシー3点＋マニフェスト＋チェッカー回帰テスト＋gitleaks履歴＋Semgrep）
- 毎日〜週次: VPS上prod-audit（承認後結線）＋check-headers手動/定期
- 月次: EXCEPTIONS再評価（期限2027-03-22前に更新判断）、gitleaks分割履歴の残窓完了確認、依存更新確認
- ジョブ停止検知: CIスケジュールジョブ自体の最終成功時刻を監視対象にする（結線はA5と併せて判断）
