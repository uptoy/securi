# セキュリティ自動検査基盤 — 運用手順書（DevSecOps v1.0, 2026-12-22）

対象: securi / aigent-ace-demo / aigent-ace-theme（本書は3リポジトリ共通版）

## 1. 全体像（多層防御）

```mermaid
flowchart TB
    DEV[開発者ローカル<br/>pre-commit / pre-push] -->|SEC-SKIP可・早期検知| CI
    subgraph CI[GitHub Actions]
        SP[security-policy<br/>check-workflows/compose/exceptions + gitleaks履歴]
        QI[既存CI<br/>quality/pipeline/poc-checks: テスト・Trivy・SBOM・SCA]
    end
    DEV --> SP
    DEV --> QI
    SP -->|FAILで赤| GATE{品質ゲート}
    QI --> GATE
    GATE -->|ブランチ保護は承認待ち| MAIN[main]
    MAIN --> DEPLOY[デプロイ<br/>既存経路]
    subgraph PROD[本番 VPS / Xserver]
        PA[prod-audit.sh<br/>実効設定の差分監査]
        MON[既存監視<br/>monitoring.yml 等]
        PA -->|FAIL/SKIPを明示| ALERT[運用者]
        MON --> ALERT
    end
    DEPLOY --> PROD
    HDR[check-headers.sh 手動] -.->|ヘッダ回帰| PROD
```

図中の「ブランチ保護は承認待ち」が現時点の強制力の境界である（CIは赤くなるがマージ自体は止めない）。

| レイヤー | 検査 | 実行場所 | 失敗時の扱い |
|---|---|---|---|
| 開発時 | IDE上のlint/typecheck（既存） | ローカル | 開発者判断 |
| pre-commit | 差分シークレット検査 + ポリシーチェッカー | Git Hooks | コミット阻止（ローカル）。バイナリ不在時は警告のみ（CIが正） |
| pre-push | ポリシーチェッカー（workflow/compose/exceptions） | Git Hooks | プッシュ阻止（ローカル） |
| PR・CI | security-policy（ポリシー3点 + gitleaks履歴）＋既存CI（品質・テスト・SCA・SBOM） | GitHub Actions | ジョブ失敗でCIが赤くなる。マージ阻止への昇格（ブランチ保護・必須チェック）は承認待ち |
| デプロイ前 | demo: quality.ymlのTrivy/hadolint/SBOM。theme: pipeline/qa。securi: poc-checks | GitHub Actions | 既存ゲートに委ねる（新規デプロイジョブは未追加） |
| 本番運用 | prod-audit.sh（listeners/docker強化/TLS/ディスク/メモリ/sshd/Caddyfile hash） | VPS上（手動 or cron） | JSONL出力。FAIL=exit1、SKIPのみ=exit2（沈黙PASS禁止） |
| 定期 | check-headers.sh（手動実行。本番URLは --allow-prod 明示時のみ低負荷HEAD 1回/URL）+ 既存監視（theme monitoring.yml） | 手動/CD（定期結線は承認待ち） | FAILを報告 |

**原則**: ローカルHooksは迂回可能（`SECSKIP=1` / `--no-verify`）であるため、セキュリティの正否はCI側で担保する。ローカルでツールが無い場合もCIが最終ゲートになる。

## 2. 共通スクリプト（正本: securi/scripts/security/）

各リポジトリへバイト同一でコピーする（冒頭に `shared-version` / `shared-source` ヘッダ）。サブモジュールや再利用ワークフローは採用しない（クロスリポジトリ認証情報の連鎖を避けるため）。

| スクリプト | 内容 | 依存 |
|---|---|---|
| check-workflows.py | ActionsピンのSHA固定・permissions・式注入・`‖ true`マスク・persist-credentials等 | stdlib Pythonのみ |
| check-compose.py | privileged/cap_add/DBポート/.*envマウント/docker.sock/イメージタグ/USER/リソース制限等。設定は compose-policy.json | stdlib Pythonのみ |
| check-exceptions.py | EXCEPTIONS.md形式検証（90日上限・High禁止・自己承認禁止・期限失効）+ .gitleaksignore連動 | stdlib Pythonのみ |
| check-headers.sh | セキュリティヘッダー回帰（HSTS/CSP/XFO/nosniff/Cookie属性）。Cookie値は常にマスク。非ローカルURLは --allow-prod 必須 | curl |
| prod-audit.sh | VPS実効設定監査（securi|demoプロファイル）。envファイル・inspect全量JSONは読まない | ss/docker/openssl（無ければSKIP） |

実測（2026-12-22, 開発機）: チェッカー3種は各 **約0.03秒**。pre-pushへの追加負荷は無視できる水準。重量級検査（全履歴gitleaks、Trivy、テストスイート）はCI側。

## 3. シークレット検査

- gitleaks 8.24.3 をピン留め（sha256検証）してCI実行。ローカルは `gitleaks protect --staged`（pre-commit）。
- 設定は各リポジトリの `.gitleaks.toml`。**重要**: デフォルトルールは `[extend] useDefault = true` で取り込むこと。トップレベルの `useDefault = true` は gitleaks v8 では無視され、ルールゼロのまま「無検出」になる（2026-12-22フィクスチャで検出・修正済み）。
- 誤検知はパスallowlistで広く握り潰さず、`.gitleaksignore` + EXCEPTIONS.md（EXC番号）で期限付き管理する。

## 4. 例外管理

EXCEPTIONS.md（各リポジトリ `docs/security/`）に Finding ID・理由・スコープ・代替防御策・申請者・承認者・作成日・有効期限（≤90日）・再評価日・状態を必須とする。Critical/Highの例外登録はチェッカーが禁止する（修正するか影響を封じ込める）。`.gitleaksignore` の各ブロックは `# EXC-YYYY-NNN` コメントで台帳に紐付ける（check-exceptions.pyが検証）。

## 5. Finding → 自動検査 対応表（監査v2.0/v2.1）

| ID | 内容 | 自動化 | 状態 |
|---|---|---|---|
| F-01 | MediaOS認可（theme） | SecurityHardener回帰テスト（ユーザー列挙ゲート） | 実装済み・検証済み |
| F-02 | Git履歴内認証情報（theme） | gitleaks履歴スキャン + [extend]修正 | 部分（themeのsecret-scanは設計上ツリーのみで履歴対象外。履歴スキャンはsecuriのsecurity-policyジョブ。鍵のローテーション証明は承認待ち運用課題） |
| F-03 | Docker過剰マウント | check-compose（SEC-VOL-*） | 部分（privileged/cap_add/docker.sock と FAIL* ポリシーはFAILゲート。read_only/USER/リソース制限/ワイルドカードポートはWARN） |
| F-04 | HSTS欠落（live Caddy） | check-headers.sh（手動実行・CI未結線） | 部分（スクリプトの検知は検証済み。ヘッダ自体の付与はサーバ側課題で未実施） |
| F-05 | CDN/SRI | .semgrep.yml（innerHTML等） | 部分（SRI検証は静的解析の範囲外） |
| F-06 | MFA・認証制限 | — | 自動検知不可（設定監査は手動。WP側棚卸し承認待ち） |
| F-07 | GAS受信認証・PII保持 | — | 自動検知不可（対象コードがリポジトリ外） |
| F-08 | 監視・通知不足 | prod-audit.sh + 既存monitoring | 部分（通知経路の到達確認は未検証） |
| F-09 | self-hostedランナー混在 | check-workflows（runs-on監視はWARN）+ securiピンのSHA固定 | 部分（ランナー分離は運用課題・承認待ち） |
| F-10 | Actions権限・固定 | check-workflows（WF-PIN/WF-PERMISSIONS/WF-OR-TRUE） | 部分（SHAピン・権限値(write-all/contents:write禁止)・式注入・ゲート||trueマスクはFAILゲート。persist/timeout/concurrency/env-scopeはWARN残存） |
| F-11 | web-check SSRF | securi回帰テスト（isLoopback分類） | 部分（URL解決時の検証自体はアプリ側課題） |
| F-12 | demo AI利用上限 | demo Go回帰テスト（緊急停止/既定OFF/IP上限/未要求時無消費） | 実装済み・検証済み |
| F-13 | バックアップ復元未検証×3 | — | 自動検知不可（復元テスト手順の整備が課題） |
| F-14 | VPS sudo+docker / sshd未確認 | prod-audit.sh sshd節（root実行時） | 部分（非rootではSKIPと明示） |
| F-15 | vendored SCA | Trivy/e2e既存 + check-compose | 部分 |

## 6. 自動検知できないリスク（明示）

- 認証情報が「有効かどうか」「誰が発行できるか」（発行者側の棚卸しが必要）
- 本番サーバー実効設定とリポジトリ設定の差異（prod-auditの範囲外: iptables/sshd詳細はrootスナップショット承認待ち）
- バックアップの実際の復元可能性（F-13）
- AI APIプロバイダ側の課金上限設定（プロバイダ側ハードキャップは承認待ち）
- ビジネスロジックの認可不備全般（回帰テストで固定した不変条件以外は手動レビュー）
- Semgrepルールの有効性（ローカルバイナリ破損・イメージdigest承認待ちのため未検証）

## 7. ロールバック

- 本基盤の変更はすべてファイル単位で完結する。各リポジトリで該当ファイルを `git checkout` / 削除すれば戻せる（Hooksは `core.hooksPath` を戻せば無効化）。
- themeの `.husky/pre-push` から削除した成果物クリーンアップ（`git checkout -- assets/dist` 等）は、作業ツリーの未コミット変更を破壊するため**戻さないこと**。
- CIのsecurity-policyジョブが初回実行で赤くなる場合は、検出内容をEXCEPTIONS.mdに登録するか実問題として修正する（ジョブ自体の無効化は最終手段）。

## 8. 承認待ち項目（本書の範囲外）

1. GitHubブランチ保護/Rulesets・必須ステータスチェック（プラン制約の確認含む）
2. 本番Environmentのレビュアー設定
3. Semgrepイメージダイジェストピン + 初回ルール検証（securiのローカルsemgrep修復も含む）
4. AI APIプロバイダ側ハードキャップ設定
5. VPS rootスナップショット監査（iptables/sshd -T/環境変数名）
6. WPプラグイン/MFA棚卸し、theme側FTP系シークレットの棚卸し
7. healthchecks.io等の死活通知の契約
8. prod-audit.sh のVPSへの配置とcron登録、Caddyfile期待ハッシュの記録
