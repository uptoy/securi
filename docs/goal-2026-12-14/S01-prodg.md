# S01 本番・Git統合 — ローカルと本番uiux2の全差分と単一正本化手順

- 担当: S01（調査と実装計画のみ。ソース編集なし、コミットなし）
- 調査日: 2026-12-14
- 対象: ローカル `feature/own-host-env`（HEAD `09317f36`）＋作業ツリー未コミット変更 と、本番リリースツリー `public-20261214-uiux2`（稼働イメージ `securi-portfolio:sakura-replay` の元）
- 方法の区別: 「実測」は本ファイル作成時に実行したハッシュ比較・`tsc` 再ビルド・`docker ps/images/inspect`・`rsync` 読み取りコピー（`/tmp/s01-prod-uiux2/`、検証用コピーのみ、本番への書込みなし）の結果。「コード確認」はファイル内容を読んで確認したこと。

## 1. 現状

### 1.1 ローカル側（実測）

- 現在ブランチは `feature/own-host-env`、HEADは `09317f36a1051b4499079532018d66642993f2ab`（`Keep diagnosis start in the smallest viewport`）。`origin/feature/own-host-env` より15コミット先行。
- 作業ツリーに未コミット変更がある（直さない・戻さない前提）。`poc/` 内は14ファイル: `bin/build-portfolio-demo.mjs`、`deploy/m1/deploy-image.sh`、`src/render.{mts,mjs}`、`src/web-audit-routes.{mts,mjs}`、`src/web-report.{mts,mjs}`、`src/web-ui.{mts,mjs}`、テスト4件（`render.test.mjs`、`ux-f2-runtime.test.mjs`、`web-report.test.mjs`、`web-ui-three-tier.test.mjs`）。`.mts` の変更は上記4モジュールのみで、`.mjs` は `.mts` の再生成結果として一致している（`bin/check-ts-drift.mjs` 実測: `checked 76 pair(s), 0 diff(s)`、終了コード0）。
- 未コミット変更の中身（コード確認）: `web-ui` は出典付きチップ・手順リスト・表のモバイル積み上げ化などのアクセシビリティ／見た目の改善、`web-report` はバッジ記号・フォーカス表示・文字サイズなどの表示改善、`web-audit-routes` は検証済み入力の再表示範囲の拡大、`render` は免責文の1語変更。いずれもローカル2択（簡易・詳細）体験の改善であり、本番公開機能（本格選択可・トークン等）は含まない。

### 1.2 本番側（実測）

- 稼働コンテナは `securi-works-candidate`、イメージは `securi-portfolio:sakura-replay`（イメージIDは公開タグ `...-public-20261214-uiux2` と同一ハッシュ）。旧版タグ `sakura-replay-pre-uiux2` と `...-public-20261214-hnt0001` は同値（同一イメージID）で残存する。
- リリースツリーは本番ホストの `~/.local/share/securi/releases/public-20261214-uiux2/`（構成: `Dockerfile`、`bin/`、`src/`、`data/`、`demo/`、`node_modules/`、`engine-manifest.json`）。コンテナのマウントは同意台帳とリプレイ用ソケットのみで、`src` はマウントでなくイメージ内蔵である。
- コンテナ環境変数はキー名のみ確認した（値は記録しない）: `PORTFOLIO_AUTH`、`PORTFOLIO_CONSENT`、`PORTFOLIO_CONSENT_FILE`、`SECURI_CONSENT_INTEGRITY_KEY` などが存在し、公開モードの前提（認証設定キー＋同意台帳＋整合キー）が揃う構成である（実測）。

### 1.3 決定的な事実: 本番公開機能は「本番だけ」ではなく Git の統合ブランチにある（実測＋コード確認）

- `integrate/20261214` ブランチが存在し、HEAD（`09317f36`）をマージ基底として41コミット先行している（`git merge-base` 実測で基底＝HEAD、つまり fast-forward 可能）。
- 本番ツリーと統合ブランチの `.mts` をハッシュ比較した結果、公開機能に関わる全ファイルで本番 `.mts` ＝ 統合ブランチ `.mts` が一致した。内訳（コード確認）:
  - 本格選択可: `web-ui.mts` の3択ラジオ（`simple`/`detailed`/`honkaku`、本格は受動検査の最大実施として説明）、`web-audit-routes.mts` のフォーム許可リストへの `honkaku` 追加と `public-honkaku` 解決、`web-audit.mts` の本格向け明示予算（ハンドラ・タイムアウト固定）、`web-score.mts` と `web-report.mts` の本格ラベル・比較表3列化。
  - 公開アクセス制御: `web-audit-routes.mts` の `publicAccess` オプション（公開時は外部向け表示に固定）、IP受付制限（直前1分の上限、`X-Forwarded-For` 末尾を信頼、IPが取れない接続を公開時に拒否）、サーバー発行クライアントトークンによる利用者分離（署名付きクッキー、秘密はプロセス毎、再起動で失効。クッキー値は本書に記載しない）。
  - 認証なし公開モード: `bin/portfolio.mjs` の `PUBLIC_OWNER` 固定所有者、`PORTFOLIO_AUTH` の公開モード値の許可リスト追加、同意台帳必須・外部向け表示必須の起動時検証、所有権確認を経ないジョブ受付（閲覧は推測困難な能力URL＋所有者一致）。
  - スキップリンク: `web-ui.mts` の非ランディング画面への `lp-skip` リンクと `main id="content"`。
  - 上記は統合ブランチ上のコミット（例: 公開PoCの認証なしモード、署名付きトークン所有分離、同意台帳必須化、本格表示のグルーピング）としてHistoryに残る。つまり移植に必要な正本は既にGit内にある。
- 静的import化（`kev`、`web-dns`、`web-dnssec-unbound`、`web-feodo-cache`、`web-audit` の `Buffer` 等）も統合ブランチ側にあり、本番 `.mts` はそちらと一致する。ローカルHEADは動的読込の旧作法のままである（実測: ハッシュ不一致の中身は作法の置換のみで、公開機能の差ではない）。

### 1.4 本番だけが持つ差分（実測）: 4ファイルの `.mjs` 手編集と1ファイルのexport差のみ

- 本番ツリー内蔵の `.mts` を `tsc` で再ビルドして同梱 `.mjs` と比較した結果、73ペア中4件が不一致だった: `render.mts`、`web-audit-routes.mts`、`web-report.mts`、`web-ui.mts`（実測）。不一致の中身は、ローカル作業ツリーのUI改善が `.mjs` 側だけに反映されたものである（例: `web-ui.mjs` のチップ・手順リストCSS、表の積み上げ化、メタ説明文。`render.mjs` は免責文の新文言を持つ一方、本番 `.mts` は旧文言のまま）。
- 逆方向に確認すると、本番 `.mts`（＝統合ブランチ）を再ビルドした成果物と本番 `.mjs` の差分は、上記UI改善分そのものであった（実測）。すなわち2026-12-14の3方向マージは「`.mts`＝統合ブランチ、`.mjs`＝統合ブランチ＋ローカルUI改善を `.mjs` に直接重ねた形」で本番反映された。生成物 `.mjs` の直接編集であり、AGENTS.mdの「生成物 `.mjs` を直接編集しない」に反する状態が本番にだけ存在する。
- `web-score.mts` は本番だけが異なる例外（実測）: 統合ブランチの「未使用exportを外す」コミット（`b92efc34`）で外された export（規格概要・参照一覧・報告書タイトル等）と、削除された `isValidScore` が本番 `.mts` には残る。本格ラベル化（honkaku対応）の3箇所は本番と統合ブランチで一致する。export差は動作に影響しないが、統合ブランチへ fast-forward すると本番の `.mts` と食い違う唯一の点になる。
- 統合ブランチにだけある変更のうち、本番に未反映のものが14ファイルある（実測: 本番＝HEAD）。`web-carpathian-feed`、`web-data-freshness`、`web-finding-lifecycle`、`web-history-sink`、`web-reputation`、`web-reputation-feodo`、`web-revocation`、`web-types` の各 `.mts`/`.mjs`（静的import化と軽微な整形）である。本番は旧作法のまま稼働しており、機能差ではないため「本番から移植すべきもの」ではない（統合ブランチのまま次回デプロイ時に取り込むか判断する対象）。

### 1.5 分類まとめ（指示の分類に対応、実測に基づく）

| 分類 | 該当 | 正本の所在 |
|---|---|---|
| (a) 公開機能 | honkaku選択可、`publicAccess`、`PUBLIC_OWNER`認証なし、クライアントトークン、IP受付制限、`PORTFOLIO_AUTH`公開モード、スキップリンク | Git `integrate/20261214`（本番 `.mts` と一致）。本番ファイルからの手移植は不要 |
| (b) UI変更でマージ済み | ローカル作業ツリーのUI改善（チップ等）＋統合ブランチの表示変更の合成結果 | 本番では `.mjs` にのみ存在する合成形。正本は未存在（要 §3 で `.mts` へ再構築） |
| (c) ホスト固有 | `revocation-process` の `src` 移行と再公開、`bin/prune-consent-ledger.mjs`、リリースツリーの `engine-manifest.json`/`data`/`demo`/`node_modules`、`Dockerfile` の土台イメージ継承（`sakura-modes`） | 前2者はGit `integrate/20261214` 内（コミット済み）。後者はビルド成果物・ホスト層でありGit正本に入れない |

- 補足（コード確認）: `revocation-process` は統合ブランチで `src/revocation-process.mts` へ移し、`bin/` 側を再公開だけにしたコミット（`073e9326`）が正本である。本番ツリーの同ファイルもそれと一致する。`bin/prune-consent-ledger.mjs` も統合ブランチのコミット（`f411a750`）が正本で、本番と一致する。したがって (c) のうちコードは既にGitにある。残るホスト固有要素は成果物（`engine-manifest.json`、`demo/` の報告書、`data/` 投影）と土台イメージ名のみである。
- ローカル作業ツリーの `bin/build-portfolio-demo.mjs` 変更（小画面表の積み上げ化）は本番・統合ブランチのどちらにも入っていない（実測: 本番＝HEAD≠作業ツリー）。これはUI改善側の未反映分として §3 の再構築に含める。

## 2. Goal目標との差分

- 承認済み決定「Gitリポジトリを唯一の正本とする」との差分: 正本候補は実質2系統ある。稼働中の `feature/own-host-env`（HEAD）と、公開機能を持つ `integrate/20261214` で、本番は後者に作業ツリーUI改善を `.mjs` 重ねした第3の形である。単一正本化には (1) 統合ブランチを主線にする、(2) 作業ツリーUI改善を `.mts` へ取り込んで `.mjs` を再生成し、本番 `.mjs` 手編集を廃棄する、の2点が必要。
- 承認済み決定「一般公開仕様を維持する」（ログイン不要、URL入力と同意チェックのみ、簡易・詳細・本格の3択、能動診断の実行制限は維持）との関係: 統合ブランチの実装はこの仕様を満たす（コード確認: 本格も受動検査のみで能動検査は未実施表示、同意台帳必須、公開モードではログイン不要）。差分は仕様ではなく正本の所在だけである。
- 危険な近道（やらないこと）: 本番ツリーをそのままコピーして `.mts`/`.mjs` を上書きすると、(i) `.mjs` 手編集が正本化され drift ゲートが恒常的に赤くなる、(ii) `web-score` のexport差と未反映の静的import化14ファイルが混ざり、どのコミットが本番相当か分からなくなる。したがって本番ファイルは「参照（特に `.mjs` のUI合成結果の確認用）」に留め、取り込みはGit側で完結させる。

## 3. 具体的実装タスク（Git単一正本化の手順）

前提: 本フェーズは調査と計画のみであり、以下は次フェーズの実施タスクである。順序を守ること（特に「作業ツリーを退避してから fast-forward」）。

### T1. 作業ツリーの退避（必須・先行）

- 対象: `poc/src/web-ui.{mts,mjs}`、`poc/src/web-report.{mts,mjs}`、`poc/src/web-audit-routes.{mts,mjs}`、`poc/src/render.{mts,mjs}`、`poc/bin/build-portfolio-demo.mjs`、`poc/deploy/m1/deploy-image.sh` とテスト4件（`git diff HEAD -- poc/` の全14ファイル）。
- 内容: `git stash push -m "S01-ui-merge-source" -- poc/` で退避するか、専用ブランチへコミットしてから作業ツリーを空ける。`securi-oss-audit-v2/` 配下や `web-check/` の変更は本作業と無関係なため触らない（退避対象は `poc/` のみ）。退避前に `node bin/check-ts-drift.mjs` が緑であることを記録する（実測済み: 0 diff）。
- テスト影響: なし（退避のみ）。退避後に `git status --porcelain -- poc/` が空であることを確認する。
- 工数: 0.1人日。優先度: 最優先（ブロッカー回避）。

### T2. 統合ブランチへの fast-forward（主線の切替）

- 対象: 現在ブランチ `feature/own-host-env`（または新規に切る正本ブランチ）。
- 内容: 作業ツリーが空になった状態で `git merge --ff-only integrate/20261214`。マージ基底＝現在HEADのため競合は発生しない（実測根拠: `merge-base` ＝ HEAD）。これにより公開機能一式（§1.3）、静的import化、`revocation-process` 移行、`prune-consent-ledger`、テスト13ファイルの変更（新規3件: `public-mode`、`consent-ledger-e2e`、`prune-consent-ledger`）が主線に入る。
- 注意: `web-score.mts` は本番と異なる（export削除が入る）。これは意図通りとして受け入れる。本番 `.mjs` が参照する export があればテストで検出されるよう、T4で全テストを通すこと。必要なら別コミットで export 復活を判断する（本作業では行わない）。
- 工数: 0.1人日。優先度: 最優先。

### T3. ローカルUI改善の `.mts` への再適用と再生成（本番 `.mjs` 手編集の正本化替え）

- 対象ファイル: `poc/src/web-ui.mts`、`poc/src/web-report.mts`、`poc/src/web-audit-routes.mts`、`poc/src/render.mts`、`poc/bin/build-portfolio-demo.mjs`。
- 内容: T1の退避差分（HEAD基底のUI改善）を、統合ブランチ形の `.mts` へ手で再適用する。退避差分をそのまま `git stash pop` すると3ファイルで競合するため、(b) の合成結果を本番 `.mjs` で確認しながら `.mts` 側に写す。特に `web-ui.mts` は統合ブランチが3択化・スキップリンク化しているため、作業ツリー版（2択前提）の単純上書きは禁止。本番 `.mjs` にある合成結果（例: 3択ラジオ＋チップ＋積み上げ表＋スキップリンクの共存形）を正とし、`.mts` に同内容を実装してから `npm run build:ts` で `.mjs` を再生成する。再生成後は本番 `.mjs` との差分が残0または意図した差のみであることを `diff` で確認する（`web-score` のexport差分が再生成で解消されることもここで確認する）。
- `render.mts` は免責文の新文言（作業ツリー側）を採用し、本番 `.mts` の旧文言で上書きしないこと。
- テスト: `poc/test/web-ui-three-tier.test.mjs`、`poc/test/web-report.test.mjs`、`poc/test/render.test.mjs`、`poc/test/ux-f2-runtime.test.mjs`（退避時に含めたテスト変更は、統合ブランチ側のテスト変更と重なるため、内容を見て統合する。重複テストは統合ブランチ側を正として調整する）。
- 工数: 0.5〜1人日（競合3ファイルの手合成が本体）。優先度: 高。

### T4. 検証ゲート一括実行

- 対象: `poc/` 配下全体。
- 内容: AGENTS.md所定の `npm run build:ts && npm run typecheck && npm run check:drift && npm test` を実行する。統合ブランチのテスト追加（公開モード・同意台帳・等価性）を含む全件が緑であること。失敗時は本番 `.mjs` を正とせず、`.mts` 側を直す（生成物を直接編集しない）。
- 工数: 0.2人日（実行と失敗時調査を含むと0.5人日）。優先度: 高。

### T5. 本番ツリーとの最終照合（読み取りのみ）

- 内容: 再生成後のローカル `poc/src`・`poc/bin` を本番ツリーとハッシュ比較する。期待状態: `.mts` は全一致（`web-score` のexport差は解消済みとして一致）、`.mjs` は一致。本番に未反映だった静的import化14ファイルは、次回デプロイで取り込むかどうかの判断材料として差分一覧に残す（直ちに本番へ出す場合は別途デプロイ承認が必要。本作業範囲外）。
- 工数: 0.1人日。優先度: 中。

### T6. ブランチ整理（単一正本の確定）

- 内容: 正本ブランチを `integrate/20261214` 相当の主線に一本化し、旧 `feature/own-host-env` の先行15コミットと統合ブランチの41コミットの関係をコミット履歴で辿れる形に固定する（fast-forward のため履歴は直線で追える）。`origin` への反映は別途承認のうえで行う（本フェーズでは行わない）。
- 工数: 0.1人日。優先度: 中。

## 4. ブロッカー

- 作業ツリーが汚れたままだと fast-forward できない（T1が先行必須）。退避を省略しての上書きは、公開機能の消失またはUI改善の消失のどちらかを引き起こす。
- 退避差分の `stash pop` は3ファイルで競合する（予測。根拠: 退避対象4モジュールは統合ブランチでも変更済み）。手合成の際は本番 `.mjs` を参照用に残すこと（削除はT3完了後。本番ホスト側のファイルは本作業では削除しない）。
- `web-score` のexport削除（統合ブランチ側）が本番運用コードの参照を壊す可能性は、コード確認では否定も肯定もできないため、T4の全テストで確定させる。テストが壊れる場合は export 復活を別タスクとして切り出す（本番 `.mts` のコピーで済ませない）。
- 本番イメージの土台層（`sakura-modes`）と `engine-manifest.json` の生成手順はGit正本の外にある。単一正本化後も「どのコミットからイメージを焼くか」の記録（タグ名へのコミット埋め込み等）は別途決める必要がある。

## 5. 検証方法

- 正本化の完了条件: (1) `check:drift` が0 diff、(2) `npm test` 全件緑、(3) ローカル `poc/src`・`poc/bin` の `.mts`/`.mjs` が本番ツリーと一致（意図した差分一覧を除く）、(4) 本番 `.mjs` 手編集分が `.mts` 由来の再生成物に置き換わったことが `diff` で確認できること。
- 再現手順（本書の実測）: 本番ツリーを `/tmp` へ `rsync`（読み取り）→ `poc/src`・`poc/bin` とハッシュ比較（152ファイル中131一致、21不一致＋本番のみ2ファイル）→ 本番 `.mts` を `/tmp` で `tsc` 再ビルドして同梱 `.mjs` と比較（73ペア中4件不一致）→ 統合ブランチを `git archive` で `/tmp` に展開して再ビルドし全件一致を確認 → 本番 `.mts` と統合ブランチ `.mts` のハッシュ一致を全ファイルで確認。
- スクリーンショット: 本担当はコードとハッシュの照合で完結するため不要（実画面の確認はUI担当が担う想定）。

## 6. 付記: 数値の扱い

- 本書の件数（152ファイル、131一致、41コミット、13テスト等）は2026-12-14調査時点の実測であり、再転記する場合は再実測すること。AGENTS.mdに従い、件数を正本情報としては固定しない。
