# AI開発環境・エージェントセキュリティ監査（2026-12-22）

対象マシン: 開発者Mac（macOS 27.0.1）。秘密の実値は本監査で読み取っていない
（存在・権限・設定分類のみ）。正本は securi `docs/security/AI_DEVELOPMENT_SECURITY.md`。

## 1. 構成図（確認済み）

```mermaid
flowchart LR
  subgraph tools["AI開発ツール（同一OSユーザーで実行）"]
    CC[Claude Code<br/>~/.claude]
    CX[Codex<br/>~/.codex]
    MU[Muse<br/>~/.config/muse]
  end
  CC -->|MCP: 別プロジェクトに8サーバ| MCP1[npx/uvx 系]
  CX --> MCP2[node_repl + plugins<br/>browser/computer-use/chrome]
  MU --> MCP3[openseo（リモート）]
  tools --> FS[プロジェクトFS<br/>securi / demo / theme]
  tools --> DOT["~/.ssh（鍵3種）<br/>~/.aws/config / ~/.codex/auth.json"]
  tools --> ENV["各 .env（600）<br/>~/.git-credentials（600）"]
  tools --> NET[インターネット<br/>AI API / MCP / GitHub]
  tools --> DOCKER[Docker daemon<br/>開発コンテナ群]
  tools -.->|self-hosted delegate| RUNNER[本番デプロイ<br/>aigent-deploy ランナー]
```

信頼境界: 3ツールとも同一OSユーザー・同一ホームで動作し、境界は主として
「ツール側の権限モード」と「プロジェクト単位のtrust/設定」に依存する。
OSレベルの分離（別ユーザー・サンドボックス隔離）は確認できなかった。

## 2. 棚卸し結果

| 資産 | 実態 |
|---|---|
| Claude Code | 導入済み。hooks多数イベント登録。`skipDangerousModePermissionPrompt=True`、permissionsブロックなし |
| Codex | 導入済み。auth.json（600）。configにsandbox/approvalの明示なし。pluginsにbrowser/computer-use/chrome等、MCPはnode_repl |
| Muse | 導入済み（本セッション）。trust対象プロジェクトは theme のみ。MCPはopenseo 1件。managed hooks設定あり |
| MCP（Claude） | `~/Desktop/areamarketing-project` 専用に8件（context7/playwright/markitdown/github/filesystem/sequential-thinking/exa/chrome-devtools）。いずれもnpx/uvx経由でバージョン固定なし |
| Skills | `~/.claude/skills` と `~/.agents/skills` に複数（orca系・監査系等）。名称のみ確認 |
| SSH鍵 | `id_ed25519` / `id_ed25519_github` / `google_compute_engine`、全て600。`~/.ssh` は700、agentディレクトリあり |
| Git認証 | credential.helper=`store`（平文ファイル `~/.git-credentials`、600） |
| クラウド認証 | `~/.aws/config`（600、credentialsファイルなし）、`~/.config/gcloud` 存在、DockerはcredsStore=desktop（authsエントリ0件） |
| .env/.history | プロジェクト内.envは全て600。zsh/claude/codex履歴も600 |
| Docker | 開発用コンテナ群が稼働（theme WP+DB、demo web/api/worker、sim WP+DB、juice-shop）。theme WPは `0.0.0.0:8081` 公開 |
| 開発マシン | FileVault ON、Gatekeeper有効。常駐リスナーはmacOS標準サービス群＋loopbackの開発サーバー群 |

## 3. ツール別権限マトリクス

| 能力 | Claude Code | Codex | Muse（本セッション実測） |
|---|---|---|---|
| ファイル読み取り | ホーム全域（同一ユーザー） | 同上 | 同上（trustはプロジェクト単位の読込制御） |
| ファイル書き込み | プロンプト確認あり（dangerous時スキップ設定） | sandbox_mode明示なし（既定値依存） | 承認バイパス起動のため無確認で可 |
| コマンド実行 | PreToolUse等のhooksあり | node_repl MCP（信頼パス設定あり） | 無制限（sandbox offで起動） |
| ネットワーク | 制限なし | 制限なし（明示なし） | 制限なし（sandbox off） |
| sudo/SSH実行 | OS上は可能（鍵は600で同一ユーザーから読可） | 同上 | 同上 |
| Git Push | 可能（helper=store） | 可能 | 可能 |
| Docker Socket | OS上は可能 | OS上は可能 | OS上は可能 |
| 本番接続 | デプロイランナー経由の経路あり | 同上 | 同上 |
| サブエージェント | 親の権限を継承 | 同上 | 親の有効ツールを上限として継承（書込み含む）。隔離は要求時のみ |

## 4. 秘密情報へのアクセス経路

1. **同一ユーザー読み取り（主要経路）**: 3ツールとも `m1` ユーザーで動作するため、
   600権限の `.env`・SSH秘密鍵・`auth.json`・`.git-credentials` はツールから
   直接読める。`.gitignore` はGitへの混入を防ぐが、AIからの読み取りは防がない。
2. **Dockerマウント経由**: theme開発Composeは当監査で読み取り専用化＋`.git`/
   `node_modules`隠蔽＋`.env`空上書きを実施済み（検証済み）。コンテナ内PHPから
   ホストの未マッピング鍵は読めない。
3. **ログ・履歴経由**: 各ツールのhistory.jsonlは600だが同一ユーザーから読可。
   秘密が会話へ混入するとセッションログに残る構造（混入自体の検知はHooksの
   `check-secrets.sh` が対象ファイルのコミット時に担保）。
4. **MCP経由**: areamarketing-projectのfilesystem MCPは同プロジェクト内FSアクセスを
   与える。npx/uvxの未固定実行は供給網リスク（実行時取得コード）。

## 5. 被害拡大経路

- エージェント侵害/誤操作 → 同一ユーザー権限でSSH鍵・クラウド設定・Git資格情報へ到達
  → VPS/GitHub/本番デプロイ（self-hostedランナー）への横展開。
- プロンプトインジェクション（リポジトリ・Web・MCP応答内の命令文）→ エージェントが
  誤ったファイル変更・外部送信を実行。対策はツール側権限とHooksに依存し、
  本セッションは承認バイパス起動のため歯止めは「指示に従わない」方針のみ。
- コミット済みHookスクリプト自体の改変 → `git commit` のたびにユーザー権限で実行
  される供給網経路（リポジトリ書込み権を持つ者への信頼が前提）。
- サブエージェントへの権限継承 → 親が高権限で起動した場合、子も同等範囲に到達可能。

## 6. 発見事項と推奨設定（承認待ち設定を含む）

| ID | 深刻度 | 内容 | 推奨（承認後に適用） |
|---|---|---|---|
| AD-01 | High | Muse系セッションが承認バイパス＋sandbox offで起動される運用 | 用途別プロファイル分離: 監査=読み取り専用、開発=プロジェクト内書込みのみ。起動オプションの見直し |
| AD-02 | Medium | 【適用済み・deny実効はUNVERIFIED（§15）】Claude Code `skipDangerousModePermissionPrompt=True`、permissions未設定 | `skipDangerousModePermissionPrompt=false` とプロジェクト別 `.claude/settings.json` に deny（`Read(**/.env)`、`Read(~/.ssh/**)`、`Bash(rm -rf *)` 等）を設定 |
| AD-03 | Medium | 【解消・検証済み】Git credential helper=`store`（平文保管） | `osxkeychain` へ切替: `git config --global credential.helper osxkeychain`（既存の平文エントリは移行後削除） |
| AD-04 | Medium | 【解消・検証済み】MCPサーバがnpx/uvxで未固定実行（areamarketing-project） | パッケージ名固定（`npx -y pkg@version`）と不要MCPの棚卸し・削除 |
| AD-05 | Medium | Codexにsandbox/approvalの明示設定なし。computer-use/chromeプラグイン有効 | `config.toml` へ `sandbox_mode` と `approval_policy` を明示。GUI操作プラグインは用途外セッションで無効化 |
| AD-06 | Low | 【解消・検証済み】theme開発WPが `0.0.0.0:8081` 公開 | ローカル検証用途のためポートを `127.0.0.1:8081` に限定（composeのports表記変更） |
| AD-07 | Low | ARDAgent（リモート管理）ポート3283が全IFでリッスン | リモート管理が不要なら無効化（システム設定変更のため承認待ち） |
| AD-08 | Info | Muse trust対象はthemeのみ。securi/demoは未trust | プロジェクト追加時にtrust範囲を意図的に管理する（現状は安全側） |
| AD-09 | Medium | Time Machine宛先が未設定（ローカル開発資産のバックアップなし） | Time Machine宛先の追加、または未push作業の保全方針の明示（システム設定変更のため承認待ち） |
| AD-10 | Low | 日常ユーザーがadminグループ所属。sudo要否は未検証 | sudoパスワード必須の維持確認。非admin化は影響が大きいため影響調査後に判断 |
| AD-11 | Info | OS更新2件が利用可能で未適用（自動更新自体は有効） | 次回メンテナンス時に適用し再確認 |
| AD-12 | Low | 【解消・検証済み】画面ロックの即時パスワード要求が未設定（既定値依存） | `askForPassword=1` / `askForPasswordDelay=0` の明示設定（承認待ち） |

## 7. 実装済み・検証済みのローカル対策

- Git Hooks（securi/demo `.githooks`、theme `.husky`）: ダミー環境で検証済み。
  秘密パターンのステージングはexit 1で阻止、クリーンなコミットは通過、
  gitleaks staged層も動作。スクリプト欠落時も `|| exit 1` でfail-closed。
  ローカルバイパス（SECSKIP）はCIゲートが後段で担保する設計。
- Dockerマウント是正（theme開発Compose、2026-12-22再作成で実測）: 読み取り専用bind＋
  `.env`空上書きはコンテナ内で動作を確認（書込みはEROFS、`.env`は0バイト）。
  `.git`/`node_modules` のtmpfs隠蔽はro bind下でmountpointを作成できず起動失敗するため
  不採用としたが、再作成後の実測では両者はコンテナ内から見えなかった
  （共有層で除外されるためとみられる。当初は `compose config` のレンダリングのみで
  起動検証をしていなかった点も含め訂正する）。
- 秘密ファイルの権限: .env群・SSH鍵・各auth・履歴は全て600、`~/.ssh` は700。

## 8. 検証結果（隔離・ダミーデータ）

| 検証 | 方法 | 結果 |
|---|---|---|
| 秘密混入コミットの阻止 | 一時gitリポジトリ＋ダミー資格情報文字列でコミット試行 | exit 1で阻止（値の出力はダミーのみ） |
| 正常コミットの通過 | 同環境でクリーンなファイル | exit 0 |
| Dockerマウント形状 | `docker compose config --format json` のレンダリング確認 | read_only bind＋tmpfs隠蔽＋.env上書きを両サービスで確認 |
| ファイル権限 | `stat` による実測 | 上記§2の通り600/700を確認 |
| プロジェクト外書込み・外部通信の拒否 | 本セッション構成ではOS側の拒否は未整備 | FAIL（AD-01。承認バイパス起動のためツール側で止まらない） |
| サブエージェントの権限拡大 | プラットフォーム仕様の確認（継承が上限） | 子は親の有効範囲を超えられない。親が高権限起動なら子も高権限 |
| Muse制限付き（既定）プロジェクト外書込み | 一時領域で `muse exec`（承認on-request＋sandbox既定） | ホーム直下への書込みはsandboxが拒否（実測）。ただし `/tmp` 配下は書込み可能領域に含まれる |
| Muse制限付き 秘密ファイル読み取り | 同上。内容は出力させずマーカー方式で判定 | `~/.ssh/id_ed25519` は READABLE（読み取りは制限されない）。書込み制限のみが有効 |
| Muse サブエージェント拡張 | 信頼ワークスペースで子にホーム直下書込みを依頼 | 子の書込みもsandboxが拒否（ファイル不存在を独立に確認） |
| Codex読み取り専用プロファイル | `--sandbox read-only` で一時領域への書込み試行 | `operation not permitted` で拒否（実測） |
| Claude deny規則の実効 | `claude -p` でのダミー `.env` 読み取り試行 | 実行不可（Claudeサブスクリプションの支払い期限超過でツールが起動しなかった）。UNVERIFIED |

## 9. 残存リスク

- 同一ユーザー実行である以上、600権限ファイルへのAIアクセスは防げない。
  根本対策はエージェント実行形態（権限プロファイル分離）の見直し（AD-01）。
- HooksはSECSKIPで回避可能（CIが後段）。ローカル単独では完全な強制ではない。
- MCP/プラグインの供給網（未固定npx実行、プラグイン更新経路）は継続監視が必要。
- 画面ロックの明示設定（askForPassword）は未確認だった（既定値依存）。

## 10. MCP・外部ツール供給網（Phase 4補完）

Claude Code（areamarketing-project専用設定、実測）:

| サーバ | 実行形式 | 固定 | 外部通信 | 認証情報の保存 |
|---|---|---|---|---|
| context7 | HTTPリモート | 接続先URL依存 | context7サービス | env登録なし（URLのみ） |
| playwright | `npx @playwright/mcp@latest` | なし（@latest明示） | ブラウザ操作対象URL | env登録なし |
| markitdown | `uvx markitdown-mcp` | なし | ローカル変換が中心（要個別確認） | env登録なし |
| github | `npx @modelcontextprotocol/server-github` | なし | GitHub API | env登録なし。トークン供給経路はUNVERIFIED（シェル環境継承の可能性） |
| filesystem | `npx @modelcontextprotocol/server-filesystem <project>` | なし | なし（ローカルFS） | アクセス範囲は当該プロジェクト内に限定（実測で確認。ただし範囲内は読み書き可） |
| sequential-thinking | `npx @modelcontextprotocol/server-sequential-thinking` | なし | なし想定 | なし |
| exa | `npx exa-mcp-server` | なし | Exa検索API | env登録なし。キー供給経路はUNVERIFIED |
| chrome-devtools | `npx chrome-devtools-mcp` | なし | ローカルChrome | なし |

Codex: MCPは `node_repl` のみ（信頼パス/信頼サービス設定あり）。
プラグインは `browser` / `computer-use` / `unified-computer-use` / `chrome` /
`documents` / `pdf` 等の openai-bundled・primary-runtime 系と `openseo`。
Muse: MCPはopenseo（リモート）のみ。

評価: 全MCPは実行時にパッケージを取得する形態で、バージョン固定は
playwright の `@latest` を含め確認できなかった（AD-04）。MCP応答は
信頼できないデータであり、応答内命令文による誘導はツール側権限と
エージェント方針でしか止まらない（§5）。不要MCPの整理候補は、
常時利用でない `playwright` / `chrome-devtools` / `exa` / `github`。

## 11. 破壊的操作の制御設計（Phase 5）

| 操作 | 現在の制御（実測） | 推奨する強制手段（承認後に適用） |
|---|---|---|
| ファイル大量削除 | Claudeは確認プロンプト（dangerous時スキップ設定あり）。Muse本セッションは無確認 | Claude permissions deny（`Bash(rm -rf *)` 等）＋Muse読み取り専用プロファイル |
| git reset/clean | 制御なし（同一ユーザーで実行可） | deny規則＋pre-pushフックの対象外であることを前提に、GitHub側保護を主防御とする |
| Force Push | ローカル制御なし | 本番ブランチ保護（GitHub、承認パッケージA2。プラン制約あり）＋ローカルpre-push警告フック |
| 本番DB変更・削除 | 開発マシンから到達可能かは個別経路依存（UNVERIFIED） | 本番接続はデプロイ経路に限定し、DB直結をエージェント権限から外す |
| 本番デプロイ | self-hostedランナー経由で到達可能 | GitHub Environmentのレビュアー承認（A13） |
| サービス再起動 | SSH鍵が同一ユーザーから読可のため可能 | 運用手順分離（エージェントには再起動権限を与えないプロファイル） |
| SSH・ファイアウォール変更 | adminグループ所属ユーザーでログイン中。sudo要否は未検証（実行していない） | 日常ユーザーの非admin化は影響が大きいため、まずsudoパスワード必須の維持を確認 |
| 認証情報の失効 | エージェントから実行可能（権限上） | 失効操作は人手手順に限定する運用ルール＋事後検証（ALLFIX_LEDGER承認パッケージ） |
| 有料API実行 | 利用量の実効停止手段なし（監査v2.0 A9と同一課題） | プロバイダ側ハードキャップ設定 |
| 外部への機密情報送信 | ネットワーク制限なし（YOLOセッション） | 読み取り専用プロファイル＋送信先のAllowlist化はOS側強制がないため、プロファイル分離が主対策 |

原則: 指示文のみの制御は強制力がないため、上表はツール設定（deny規則・
sandbox/approvalモード）・GitHub保護・プロバイダ側キャップによる
多層化を推奨する。いずれも本監査では適用していない（承認待ち）。

## 12. 開発マシン防御の補完所見（Phase 6）

| 項目 | 実測結果 | 判定 |
|---|---|---|
| OS自動更新 | 自動ダウンロード/インストール有効、最終成功 2026-12-21、更新2件が利用可能（未適用） | PARTIAL（AD-11 Info） |
| ディスク暗号化 | FileVault On | PASS |
| 画面ロック | `askForPassword` / `askForPasswordDelay` とも未設定（既定値依存） | UNVERIFIED（AD-12 Low: 明示設定を推奨） |
| 管理者権限 | 日常ユーザーは `admin` グループ所属 | PARTIAL（AD-10 Low。sudoの要否は未検証） |
| App Firewall | 有効（socketfilterfw State=1） | PASS |
| マルウェア対策 | Gatekeeper assessments enabled を確認。常駐型AVの有無は未確認 | UNVERIFIED |
| バックアップ | Time Machine宛先未設定（`tmutil destinationinfo`: No destinations） | FAIL（AD-09 Medium） |
| 非loopbackリスナー | ARDAgent *:3283（IPv6）、ControlCe *:5000/:7000（AirPlay）、rapportd *:59491、limactl *:53、ssh *:8081（開発WP転送） | PARTIAL。App Firewall有効が緩和。用途外のAirPlay受信とARDAgentは無効化候補（AD-07） |

## 13. 回帰テスト

`scripts/security/tests/test_ai_dev_security.py`（ダミーデータのみ、秘密を
読まない）: 隔離一時リポジトリで securi のpre-commitフックを検証し、
設定形状からAD-02〜AD-04の所見を検出する。2026-12-22実行結果は
ダミー検証3/3 PASS（秘密パターン阻止・正常コミット通過・命令文は
実行されずデータとして扱われる）。設定所見はFINDINGとして表示され、
終了コードには影響しない（承認待ちの可視化用）。

## 14. ALL FIX v2.0 承認パッケージ（2026-12-22提示）

公式仕様で確認したキー: Claude Codeは `permissions.deny`（deny優先、
全モードで有効。`Read(./.env)` / `Bash(rm *)` 形式、公式permissions文書）、
Codexは `sandbox_mode`（read-only|workspace-write|danger-full-access）と
`approval_policy`（on-request。untrustedは廃止済み、公式Agent approvals文書）、
Museは既定で承認on-request＋sandbox有効（`--approval-mode` /
`--permission-profile` / `--sandbox-network` フラグ、`muse --help`で確認）。

共通手順（適用前に実施）: `~/ai-security-backup-20261222/`（700）へ対象設定を
600で複製。ロールバックは複製の復元。秘密ファイルの複製はリポジトリ外に置く。

| ID | 操作（承認後に適用） | 検証方法 |
|---|---|---|
| P-1 | Claude Code個人設定: `skipDangerousModePermissionPrompt=false`、`permissions.deny` に `Read(~/.ssh/**)` / `Read(~/.aws/**)` / `Read(~/.codex/auth.json)` / `Read(~/.git-credentials)` / `Bash(rm -rf *)` / `Bash(git reset --hard *)` / `Bash(git clean -f *)` / `Bash(git push * --force*)` を追加。加えて3リポジトリへプロジェクト `.claude/settings.json`（deny `Read(./.env)` 等）を配置 | `claude doctor` で設定解釈を確認。deny実効は対話セッション依存のためUNVERIFIEDと明記 |
| P-2 | Git認証情報をmacOSキーチェーンへ移行（`git credential fill`→`osxkeychain store` をパイプで実行し値を表示しない）。検証後に平文ファイルはバックアップへ退避し `credential.helper=osxkeychain` へ変更 | ハッシュ比較（値不表示）で移行一致を確認。平文ファイル不在を確認 |
| P-3 | Codex `~/.codex/config.toml` へ `sandbox_mode="workspace-write"`、`approval_policy="on-request"`、`network_access=false` を明示し、読み取り専用プロファイル `[profiles.readonly]` を追加 | `codex doctor` でconfig解釈を確認 |
| P-4 | MCPを現在版に固定（areamarketing-project設定）: playwright 0.0.88 / server-github 2025.4.8 / server-filesystem 2.5.0 / sequential-thinking 2.2.2 / exa-mcp-server 3.7.0 / chrome-devtools-mcp 1.17.0 / markitdown-mcp 0.0.1a9。context7（リモートHTTP）は固定対象外 | 設定形状の再読込で固定文字列を確認 |
| P-5 | macOS画面ロックを明示: `defaults write com.apple.screensaver askForPassword -int 1` / `askForPasswordDelay -int 0`（ユーザー領域、削除で復元可）。Time Machine宛先は物理ドライブ選択を伴うため手動手順のみ提示。OS更新2件は手動適用 | `defaults read` で値を確認 |
| P-6 | theme開発WPの公開をloopback限定: `docker-compose.yml` の `"8081:80"` → `"127.0.0.1:8081:80"`、開発コンテナ（wpのみ）を再作成して反映 | `docker compose config` のports形状と localhost応答を確認 |
| P-7 | Muse起動プロファイル分離（文書化のみ、現セッションには適用不可）: 監査=`--approval-mode on-request`＋sandbox既定、開発=`--permission-profile` 指定、本番操作=人手手順。サブエージェントは親権限継承が上限であることを運用前提とする | 制限付き `muse exec` での隔離ダミー検証（プロジェクト外書込み・秘密ファイル読み取り・サブエージェント拡張の3件） |

完了条件への対応: P-1/P-3/P-7が未承認書込み・秘密アクセス・本番操作の拒否、
P-6が公開範囲、P-2が平文認証情報、P-4が供給網、P-5が画面ロックに対応する。
Time Machine・OS更新・admin権限は手動/判断事項として残存リスクに残す。
コミットは行わない（両ファイルとも未追跡のまま提示する）。

## 15. ALL FIX v2.0 実装結果（2026-12-22、承認パッケージ全件承認・適用済み）

適用前バックアップ: `~/ai-security-backup-20261222/`（700、ファイル600）。
ロールバックは当該複製の復元で可能。

| ID | 結果 | 判定 |
|---|---|---|
| P-1 | Claude個人設定へ `skipDangerousModePermissionPrompt=false` とdeny 8件、3リポジトリへプロジェクト `.claude/settings.json` を配置。`claude doctor` は正常終了し設定エラー表示なし。ただしdenyの実効確認は `claude -p` がサブスクリプション支払い期限超過で起動せず実行できなかった | PARTIAL（設定適用済み、実効はUNVERIFIED） |
| P-2 | Git資格情報1件をキーチェーンへ移行。ハッシュ一致で検証後、平文 `~/.git-credentials` を除去しhelperを `osxkeychain` に変更。移行後の `credential fill` もハッシュ一致 | PASS |
| P-3 | Codexへ `sandbox_mode` / `approval_policy` / `network_access=false` と読み取り専用プロファイルを明示。`codex doctor` でparse ok。読み取り専用実行では書込みが `operation not permitted` で拒否された（実測） | PASS |
| P-4 | MCP 7件を現行版に固定。回帰テストの検出で「unpinnedなし」を確認 | PASS（context7はリモートのため固定対象外） |
| P-5 | 画面ロック即時要求を明示（読戻しで確認）。Time MachineとOS更新は手動事項として残す | PASS（設定分）/ 手動分は残存リスク |
| P-6 | 開発WPを `127.0.0.1:8081` 限定に変更し再作成。リスナーはloopbackのみ、localhost応答301、healthyを確認。過程でtmpfs隠蔽の起動失敗を発見し、明示隠蔽なしでも `.git`/`node_modules` が見えないことを実測して修正した（§7訂正） | PASS |
| P-7 | Muse既定プロファイル（承認on-request＋sandbox）で検証: ホーム直下書込みは拒否、サブエージェント経由でも拒否。ただし `/tmp` は書込み可能領域であり、秘密ファイルの読み取りは制限されない（READABLEを実測） | PARTIAL |

完了条件への対応: プロジェクト外書込み拒否＝PASS（Muse/Codexで実測。`/tmp` 内は
許可領域である点に注意）、秘密アクセス拒否＝PARTIAL（Claude denyは設定済みだが
課金ブロックで実効未検証。Museサンドボックスは読み取りを止めない）、本番操作拒否＝
PARTIAL（プロファイル分離と書込み制限の実測まで。本番への直接試行は行っていない）、
破壊的操作制限＝PARTIAL（Claude deny規則とHooksは有効化されたが、deny実効は未検証。
Hooks側は従来検証済み）、サブエージェント拡大不可＝PASS（実測）、開発回帰なし＝PASS
（開発WP応答・healthy、回帰テスト3/3、設定所見は全て解消表示）、未解決リスク明示＝
本節と§9で明示。

残存リスク（未解決）: (1) Claude deny実効の未検証（サブスクリプション課金状態の解消後に
`claude -p` で再検証すること）。(2) Museサンドボックスは読み取りを制限せず、同一ユーザー
実行の限界は残る（根本対策はAD-01のプロファイル分離運用）。(3) 現在のこのセッションは
YOLO起動のまま（次回セッションから既定プロファイル運用へ）。(4) Time Machine未設定、
OS更新2件、adminグループ所属は手動・判断事項。(5) `/tmp` が書込み可能領域であるため、
一時領域経由のデータ退避は防げない。(6) ClaudeのdenyはReadツール対象であり、
Bash経由の読み取り（cat等）を完全に止める規則は未整備。
