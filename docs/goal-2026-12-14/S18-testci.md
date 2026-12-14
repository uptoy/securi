# S18 テスト・CI・Mutation（調査と実装計画のみ・実行なし）

- 対象: `poc/package.json`、`poc/tsconfig.json`、`poc/tsconfig.build.json`、`poc/eslint.config.mjs`、`poc/.dependency-cruiser.mjs`、`poc/knip.json`、`poc/stryker.conf.json`、`poc/type-tests/`、`.github/workflows/poc-checks.yml`、`.github/workflows/poc-mutation-nightly.yml`、`.githooks/pre-commit`、`scripts/check-secrets.sh`、ゲート実装 `poc/bin/check-ts-drift.mjs`、`poc/bin/check-computed-imports.mjs`、`poc/tools/check-*.mjs`、`poc/tools/quality-metrics.mjs` とベースライン4件、関連文書 `docs/development/COMMANDS.md`、`TESTING.md`、`TEST-MATRIX.md`、`SETUP.md`、`TYPE-SAFETY.md`、`docs/ai/REVIEW-CHECKLIST.md`、`AGENTS.md`、`poc/README.md` の品質ゲート節。
- 結論: PR ゲートは型・lint・drift・依存方向・未使用・計算import・ラチェット・診断カタログ・全テスト・秘密情報の10系統（実ステップ13）が `.github/workflows/poc-checks.yml` に直列配線され、Mutation は別ワークフローで nightly 限定である。骨格は強い。一方で、カバレッジは設定も閾値も CI も無く手動実測のみであり、テスト件数の減少（ファイル削除や skip 化）は PR ラチェットが `test.*` を意図的に飛ばすため検出できない。`build:ts` はローカル必須コマンドだが CI には無く（drift が代替）、nightly は `npx` 直書きで `AGENTS.md` の禁止規約と食い違う。文書の陳腐化（TypeScript 版数、既知の赤の記述、パッケージ説明文、CI ゲート表）が数件ある。
- 本フェーズの扱い: 指示によりゲートの実行は行っていない。本書の「現状」はすべてファイルを開いたコード確認と静的なファイル数観察であり、「実測」と書いた箇所はベースライン JSON や文書に記録された過去の実測値をその出所付きで引いたものである。未コミット変更（`git status` で確認した `poc/src/render`、`web-audit-routes`、`web-report`、`web-ui` の `.mts`/`.mjs` ペアと関連テスト等の変更）は直さない・戻さない。CI が検証するのはコミット済みツリーであり、汚れた作業ツリーの結果は CI 結果へ転用できない。

## 1. 現状（コード確認。実行はしていない）

### 1.1 品質ゲート一覧【コード確認】

`poc/package.json` の `scripts` は15件、`devDependencies` は exact pin（`typescript 5.9.3`、`eslint 10.17.0`、`typescript-eslint 8.75.0`、`dependency-cruiser 18.9.1`、`knip 6.56.0`、`@stryker-mutator/core 10.1.1`、`@types/node 22.20.8`、`@eslint/js 10.0.1`）、実行時依存は `valibot 1.6.0` のみである。`engines.node` は `>=22`、`poc/.nvmrc` は `22`、CI は `node-version-file: poc/.nvmrc` で Node 22 系へ寄せる（パッチ版は浮動）。

| # | ゲート | コマンド（cwd=`poc`） | 設定・実装の正本 | 失敗条件 | PR CI | nightly |
|---|---|---|---|---|---|---|
| 1 | 生成 | `npm run build:ts` | `tsconfig.build.json`（`outDir`/`rootDir` とも `src`） | tsc エラー | なし（#4 が代替） | なし |
| 2 | 型検査 | `npm run typecheck` | `tsconfig.json`（`strict` 一式、`skipLibCheck: false`、対象 `src/**/*.mts` のみ） | tsc 非0終了 | あり（先頭） | なし |
| 3 | 型負テスト | `npm run test:types` | `type-tests/tsconfig.json`＋4件の `.test-d.mts` | `@ts-expect-error` 経路の崩れ | あり | なし |
| 4 | drift | `npm run check:drift` | `bin/check-ts-drift.mjs`（一時ビルドとバイト比較、孤児双方向検出、exit 0/1/2） | 差分・孤児は 1、ビルド失敗は 2 | あり（明示ステップ＋`npm test` 内でも実行） | Mutation 前にあり |
| 5 | lint | `npm run lint` | `eslint.config.mjs`（`src/**/*.mts` は `strictTypeChecked`＋追加規則、`--max-warnings 0`） | error・warning とも0件維持 | あり（後尾） | なし |
| 6 | 禁止パターン | `npm run check:no-new-violations` | `tools/check-no-new-violations.mjs`＋`tools/lint-baseline.json`（全規則0） | 規則別件数がベースライン超過または新規規則出現 | あり | なし |
| 7 | 依存方向 | `npm run check:deps` | `.dependency-cruiser.mjs`（17規則、`src`・`bin` 対象） | error 規則違反 | あり | なし |
| 8 | 計算import | `npm run check:imports` | `bin/check-computed-imports.mjs`（許容は `bin/portfolio.mjs` の1件のみ） | リテラル／定数文字列でない動的 import | あり | なし |
| 9 | 未使用 | `npm run check:unused` | `knip.json`（`files`・依存系は error、残りは warn） | error 級の未使用ファイル・依存 | あり | なし |
| 10 | 未使用ラチェット | `npm run check:knip-baseline` | `tools/check-knip-baseline.mjs`＋`tools/knip-baseline.json` | カテゴリ別件数が上限超過 | あり | なし |
| 11 | 品質ラチェット | `npm run check:ratchet` | `tools/quality-metrics.mjs`＋`tools/check-quality-ratchet.mjs`＋`tools/quality-baseline.json` | lower-better 増加／higher-better 減少 | あり（高速部分集合） | なし（`--with-tests` 経路は未配線。1.6） |
| 12 | 診断カタログ | `node tools/check-diagnostic-catalog.mjs`（npm script なし） | `tools/check-diagnostic-catalog.mjs`（既知の差異9件を明示列挙） | 未説明の ID 差異は 1、抽出失敗は 2 | あり（直書き） | なし |
| 13 | 全テスト | `npm test` | `test` script＝drift＋`node --test test/*.test.mjs`（環境変数のテスト専用既定値を内蔵） | 1件でも失敗 | あり（末尾） | なし |
| 14 | 秘密情報 | CI job と `.githooks/pre-commit` | `scripts/check-secrets.sh`（鍵・トークン形式・個人パス・公開 IPv4・`*.local`・`*.run.app` 等） | 追加行に一致（ベース決定は 1.5） | あり（別 job `secrets`） | なし |
| 15 | Mutation | `npm run mutation`（script は存在）／nightly は `npx stryker run` 直書き | `stryker.conf.json`＋`tools/check-mutation-baseline.mjs`＋`tools/mutation-baseline.json` | スコアがベースライン未満（nightly のみ） | なし（意図的） | あり（schedule＋手動実行） |

補足の設計判断【コード確認】:

- `check:drift` は書込みをしない。一時ディレクトリへ `tsconfig.build.json` 派生設定でビルドし、コミット済み `.mjs` とバイト比較する。`npm test` の先頭でも同じ検査が走るため、PR CI では drift が二重に実行される（明示ステップが先に失敗すればテスト前に止まる）。
- `tsconfig.json` は `strict` に加え `noUncheckedIndexedAccess`、`exactOptionalPropertyTypes`、`noPropertyAccessFromIndexSignature`、`noUnusedLocals`/`noUnusedParameters`、`allowUnreachableCode: false` 等を明示し、`skipLibCheck: false` である。対象は `src/**/*.mts` のみで、`bin`・`test`・`tools` の手書き `.mjs` には型検査が無い（#5 の無型 lint と `no-new-violations` の対象も `src/**/*.mts` のみ）。
- lint は `src/**/*.mts` だけが型付き（`strictTypeChecked` に `no-explicit-any`、`no-unsafe-*` 群、`no-non-null-assertion`、`no-floating-promises`、`switch-exhaustiveness-check`、`consistent-type-assertion`（`never`）等の追加規則を error 固定）。`bin`・`tools`・`test`・`deploy` は `@eslint/js` recommended の無型構成で、Node グローバルを列挙宣言する。`reportUnusedDisableDirectives: 'error'` 付き。型負テスト用に `type-tests/**/*.mts` だけ `@ts-expect-error` の説明付き許可がある。
- depcruise はコンパイル済み `.mjs` 上で回り、文字列リテラルの動的 import を解決する。識別子束縛の動的 import は解決できない盲点があり（設定冒頭コメントに明記）、そこは #8 と S7 クロージャ試験で担保する構造である。`src-never-to-bin`（EX-A1 追跡）は warn で、コマンドに `--fail-on-warn` 相当が無いため PR を直接は止めない。実効ゲートは `*-except-ex-a1` の error 規則（`modes` から `bin/revocation-process.mjs` への1辺のみ許容）である。
- knip は `files`・`dependencies`・`devDependencies` を error、残りを warn とし、#10 が warn 側をカテゴリ別上限で凍結する。ベースライン記録値は `exports 161`（上限として凍結。新規削除は同コミットで引き下げ）、`duplicates 5` グループ（lab の意図的エイリアス）、他はすべて0である。Docker 投入時のステージング特殊指定子や `pdftotext` バイナリは設定側で明示除外済みである。
- 品質ラチェット（#11）の高速部分集合は、ESLint 4区分の件数、型検査エラー数、drift のペア数・差分数・孤児数、depcruise の違反数、unsafe 操作の代理カウント（`as any`、`@ts-ignore`、`eslint-disable` 等、現在すべて0）、各領域 LOC（`info` 方向でゲートしない）である。ベースラインは全件0系＋`drift.pairs 76`（higher-better）で、改善時は「ベースライン更新を同コミットに含める」注記を出すが CI 自体は失敗させない。ベースラインの引き上げ（悪化の追認）はレビュー付きコミットでのみ行う運用である。
- 全テスト（#13）は `test/*.test.mjs` のシェル展開で、ファイル追加は自動で集に入る。環境変数は解決時必須・import 時不要という設計で、`npm test` script がテスト専用既定値を供給する。単体実行は `docs/development/TESTING.md` の形（`SECURI_OWN_HOST=example.test node --test test/<file>.test.mjs`）である。

### 1.2 CI の配線と実行条件【コード確認】

- `poc-checks.yml`: `push` と `pull_request`（ブランチ絞り込みなし）で発火。`permissions: contents: read`、`timeout-minutes: 20`、`working-directory: poc`。手順は `actions/checkout@v4`、`actions/setup-node@v4`（`node-version-file: poc/.nvmrc`）、`npm ci`、その後 #2 → #3 → #4 → #7 → #9 → #10 → #8 → #6 → #11 → #12（直書き）→ #5 → #13 の順。安い検査から順に並び、最も重い全テストが末尾である。ステップは同一 job 内で直列であり、1ステップ失敗で後続は止まるため、lint の失敗は全テストの前に表面化する。
- `secrets` job: `timeout-minutes: 5`、`fetch-depth: 0` で履歴を全取得し、PR では base SHA、push では before SHA を基準に `scripts/check-secrets.sh <base>` を実行する。基準が解決できない場合の後段（1.5）を除き、差分走査である。
- `poc-mutation-nightly.yml`: schedule は `0 18 * * *`（コメントによれば 03:00 JST）、`workflow_dispatch` 手動実行可。`timeout-minutes: 60`。手順は `npm ci` → `npm run check:drift` → `npx stryker run stryker.conf.json` → `node tools/check-mutation-baseline.mjs` → レポートを artifact 保存（`if: always()`、ファイル不在は error）。`poc-checks.yml` には手動実行の入口が無い。
- 両ワークフローとも `actions/*@v4` のタグ参照（SHA 固定ではない）、npm キャッシュ設定なし、`concurrency` グループなし（PR 更新連打時の旧実行キャンセルなし）、Node マトリクスなし（22 系単一）、`persist-credentials` 明示なし。テストレポートやカバレッジの artifact 保存は Mutation レポートのみである。
- ブランチ保護でどのチェックを必須にするかはリポジトリ内ファイルからは確認できない（GitHub 側設定）。ワークフローが存在しても必須チェック未登録であればマージを通してしまうため、別途確認が要る（第3節の差分として扱う）。

### 1.3 Mutation の現設定【コード確認】

- 対象は4ファイルに限定される: `src/normalize/common.mjs`、`src/policy.mjs`、`src/nonpublic.mjs`、`src/web-bench-metrics.mjs`。被験テストは5件（`normalize-common`、`policy`、`nonpublic`、`web-bench-metrics`、`fuzz-normalize`）。`src` 配下の生成ペアは静的確認で76件あるため、対象は全体の約5%である。
- 実行は command runner、`coverageAnalysis: "off"`、`concurrency: 2`、`timeoutMS: 20000`・`timeoutFactor: 2`、reporter は `progress`＋`json`（`reports/mutation/mutation.json`）。閾値は `high: 80`、`low: 60`、`break: null` で、Stryker 自体はスコアでビルドを止めない。実効ゲートは nightly のベースライン照合（#15）だけである。
- ベースライン記録値【ベースライン JSON の記録。過去の実測】: 記録日 2026-12-14、総合スコア 97.08（killed 1403、survived 43、timeout 25、算入 1471）、ファイル別は `normalize/common` 99.55、`policy` 97.14、`nonpublic` 92.31、`web-bench-metrics` 91.62。所要時間 1790秒（local 8コア、Node v26.11.1 記録）。CI 4vCPU 見積りは 35〜50分と記録され、nightly timeout 60分に収める設計である。変異対象は `.mts` ではなく生成 `.mjs` であり、正しさは drift ゲートが前提になる（nightly は drift を先に実行する）。
- 既知の注意点【ベースライン JSON の記録】: 25件の timeout は `normalize/common.mjs` の正当なハング変異であり、Stryker は timeout を検出済みに数える。concurrency は壁時計アサーションのあるテスト（`fuzz-normalize` の呼び出し時間等）があるため2に固定され、旧 concurrency 6 実行では生存変異を偽検出して100%を誤報した記録がある。concurrency を上げる変更は生存変異の再検証なしには行えない。
- 照合は総合スコアの単一値である（ファイル別スコアはベースラインに記録されるが、ゲート判定は総合の低下のみ。`tools/check-mutation-baseline.mjs` 冒頭定義）。1ファイルの低下を他ファイルの改善が相殺しうる。

### 1.4 カバレッジの位置付け【コード確認】

- `poc/package.json` にカバレッジ計測の設定・script・依存は無い。`c8`、`istanbul` 等のツール導入も無い。`.gitignore` は `coverage/` と `.coverage` を除外するだけで、CI ステップも artifact 保存も無い。
- `docs/development/TESTING.md` は方針として「計測設定は package.json に無い。Node 標準の `--experimental-test-coverage` で実測可能」とし、手動コマンド例だけを置く。対応率（`docs/generated/MODULE-MAP.json` の `tests_direct`）をカバレッジと呼ばないことも明記されている。つまり現状は「測れるが、ゲートもベースラインも履歴も無い」状態である。
- 計測対象は実行される `.mjs` であり、`.mts` 行への対応付けは Node 標準カバレッジだけでは得られない。しきい値を置く場合は `.mjs` 行基準か、source map（現行 `sourceMap: false`）の導入かを先に決める必要がある。

### 1.5 秘密情報ゲートとフック【コード確認】

- `.githooks/pre-commit` は `scripts/check-secrets.sh`（引数なし＝ステージ済み追加行の走査）を呼ぶ。発動には `git config core.hooksPath .githooks` の有効化が要るが、確認した範囲では `SETUP.md` にも `AGENTS.md` にもその手順の記載が無い（`docs/security/SECRET-HANDLING.md` は仕組みの説明のみ）。未設定の clone ではローカルフックが効かず、CI の `secrets` job だけが最後の砦になる。
- CI 側は基準 SHA が解決できないと `HEAD~1`、それも無ければ「走査対象なし」で exit 0 とする（fail-open の逃げ道。初回コミットや浅い履歴で silent に通る）。走査の除外パスには vendored OSS、`poc/data`、`poc/test`、`poc/tools/bench-synth`、lock ファイルが含まれ、`secretscan:allow` の行は意図的に外す。除外の正本はスクリプト自体である。

### 1.6 テスト件数の扱いと既知の赤・skip【コード確認＋静的観察】

- 静的観察【ファイル数。本フェーズでの観察値】: `poc/src` 配下の再帰で `.mts` 76件・`.mjs` 76件（ベースラインの `drift.pairs 76` と一致）、`poc/test/*.test.mjs` は130ファイル。ただし実行時テスト総数はこれと一致しない。`TESTING.md` が明記する通り、ループ生成テストがあるため静的カウントを実行数として述べてはならない（D16-01）。件数の正本は実行結果の TAP 合計だけである。
- TAP 合計の機械取得は既にある。`quality-metrics.mjs --with-tests` は `npm test` を実行し TAP の `# tests`／pass／fail／skipped を解析して `test.*` 指標化し、`check-quality-ratchet.mjs --with-tests` がベースラインと比較する設計である。ところが PR CI の `check:ratchet` は `--with-tests` なしで実行され、`test.*` は両側に揃う場合だけ比較されるため、PR ではテスト件数の増減も skip 増もゲートされない。ベースライン JSON 自体にも `test.*` は意図的に入っていない（記録によれば、生成に使われた隔離コピーには兄弟チェックアウトが無く2件の環境由来失敗が出たため、完全チェックアウトでの `--with-tests` 実行後に投入する予定だった）。`--with-tests` を定期実行するワークフローも存在しない（Mutation nightly は Mutation のみ）。結果として、テストファイルの削除や一括 skip 化は「残ったテストが全て合格」なら PR を通ってしまう。
- 既知の赤の文書とコードのずれ【コード確認】: `TESTING.md` は `web-consent-anomaly.test.mjs` の AL11-F1〜F5 を「意図的赤」とするが、同ファイル冒頭と本文を確認すると、F1・F4・F5 は修正済みとして合格系で固定され、F2 も現在は拒否を assert する合格系になっている。残存するのは F3 の別 `ledger` オブジェクト（2プロセス相当）2件で、理由付き skip として残され、skip を外すと両方失敗する旨がコメントされている。文書の「意図的赤」という要約は現行コードより古い。
- skip の台帳は文書に散在する。OpenSSL の有無に依存する skip（`probe` 系、offline revocation 系の固定検証器依存等）は理由文字列付きが前提とされ、件数だけの報告はしない運用である。ただし skip 件数の自動監視は無いため、環境差で skip が増えても PR CI は気付かない。

### 1.7 クリーンチェックアウトの現行手順と検証記録【コード確認】

- `docs/development/SETUP.md` の手順: リポジトリ全体を clone する（生成 `.mjs` は追跡対象のため同梱される）→ `cd poc && npm ci` → `SECURI_OWN_HOST=example.test npm test`。型検査と drift は `AGENTS.md` の必須コマンドに従う。vendored 実ツールの再取得はテスト実行に不要（fake 設計）で、実スキャン時のみ `tools/fetch-vendored.sh` を使う。
- 同書は「clean checkout での再現は検証済み（2026-12-14）」としつつ、検証の記録は「実施セッション側に保管」とする。リポジトリ内に完了条件（コマンド列と exit code の一覧）は残っていないため、第三者が同条件で再現したかは損傷なく確認できない。PR CI の成功が実質的な再現記録の代替になるが、ローカル手順としての証跡は弱い。
- `poc` 単独コピーでの実行は完全ではない。ベースライン生成時の記録では、兄弟チェックアウト（`http-observatory` 等）を欠く隔離コピーで `../http-observatory/docker-compose.yml` の ENOENT 失敗2件が出ている。CI はリポジトリ全体を checkout するためこの問題は出ないが、手元の部分コピーでテストを回すと環境由来の失敗を実コードの失敗と混同しやすい。
- `docs/generated/` 4件（`FILE-INVENTORY.json`、`MODULE-MAP.json`、`API-SCHEMA.json`、`REQUIREMENTS-TRACEABILITY.json`）の再生成は `COMMANDS.md` の手順（コミット済みツリーで repo root から `node poc/bin/gen-codemap.mjs`、`git diff` で確認、写像は生成器側を編集）に従う手作業で、CI の鮮度ゲートは無い。どの程度決定的な出力か（時刻フィールドの有無等）は本担当で生成器本体までは追っていないため、自動ゲート化の可否は未確定である。

### 1.8 文書間の不整合【コード確認】

- `AGENTS.md` の技術欄は「TypeScript 7 strict」とするが、`poc/package.json` の実値は `typescript 5.9.3` である。`docs/development/TYPE-SAFETY.md` によれば、`typescript-eslint 8.75` の peer 範囲（`<6.1.0`）に合わせ 5.9.3 へ固定し、emit 同一性を確認済みが正である。入口文書（優先順位1位の `AGENTS.md`）の記述が古い。
- `AGENTS.md` の必須コマンドは `build:ts → typecheck → check:drift → npm test` の4段で、「npx直書き禁止」とする。対して nightly ワークフローは `npx stryker run` と `node tools/...` を直書きし、診断カタログも CI 直書きである。実害は小さいが、ローカル1コマンドと CI の対応表が崩れている。
- `docs/development/TYPE-SAFETY.md` のゲート表の版は、CI 配線済みの列挙に knip とラチェットと診断カタログが入っておらず（lint は追記済み）、`poc/README.md` の品質ゲート節の列挙とも順序・範囲が一致しない。完了条件の正本が文書ごとにずれている。
- `poc/package.json` の `description` は「親リポジトリで git 除外済み」を自称するが、現行ツリーでは `poc/` はリポジトリ内に追跡されている（`.github/workflows` や `docs/` が同居する）。説明文が現状と反する。

## 2. Goal 目標との差分

承認済み決定事項（Git リポジトリを唯一の正本とする等）の下で、本担当の観点での差分は次の通りである。

| 論点 | 現状 | 差分・リスク |
|---|---|---|
| ローカルと CI の同一性 | 必須コマンド4段、CI は13ステップ＋secrets、nightly は直書き混在 | 同じ完了条件を1コマンドで再現できない。「緑の基準」が人と場所でずれる |
| カバレッジ | 計測手段のみ。設定・gate・baseline・CI なし | テストの厚みを数値で守れない。未測可視化もできない |
| テスト件数 | TAP 解析と `--with-tests` ラチェットは実装済みだが PR・nightly のどちらにも定期配線なし。ベースラインに `test.*` なし | テスト削除・一括 skip・生成テスト縮小を PR が検出できない |
| Mutation 深度 | 4ファイル限定、総合スコアのみ、`break: null` | 対象外モジュール（生成ペアの残り大半）の回帰は Mutation で守られない。ファイル単位の悪化も相殺されうる |
| 設定の緩和検出 | ベースラインは全0維持検査だが、規則自体を外す変更は件数0のままで合格する | lint／depcruise／tsconfig の意図せぬ緩和を機械検出できない（レビュー頼み） |
| 依存の脆弱性・鮮度 | exact pin のみ。監査 gate・dependabot 設定なし | 既知脆弱性の混入と、ツール群の陳腐化を誰も警告しない |
| 生成文書の鮮度 | 手作業再生成。CI 比較なし | `docs/generated/` がコードとずれたままマージされうる |
| フックの発動 | `core.hooksPath` の手順が文書に無い。CI secrets は基準不在時に fail-open | clone 直後のローカル防御が効かず、初回系コミットは無検査で通る |
| 証跡の保存 | clean checkout 検証記録はセッション側。CI artifact は Mutation のみ | 「実行した」ことの再現可能性が弱い。完了条件のレビューが記憶頼みになる |
| 文書の陳腐化 | TS 版数・既知の赤・CI 列挙・package.json 説明が実物と不一致 | 入口文書を信じた作業が誤った前提で進む |

逆に、目標に照らして維持すべき強みはある。drift・型付き lint（error 昇格済み）・依存方向・計算 import・knip・ラチェットという多層ゲートと、ベースラインを「下げ方向だけレビュー付きで動かす」運用、`permissions: contents: read`、Mutation を PR から外して nightly に寄せる分離は妥当である。改善は回し方と穴埋めに限定し、既存ゲートの緩和はしない。

## 3. 具体的実装タスク

工数は人日（1人作業の目安。「テスト」はそのタスク自体の検証手順を指す）。優先度は P0＝先行必須、P1＝早期、P2＝余裕があれば、の順である。いずれも本フェーズでは実施していない（計画のみ）。

### S18-1 ゲート実行の統一（ローカル1コマンドと CI の対応固定）【P1・0.5〜1人日】

- 対象ファイル: `poc/package.json`、`.github/workflows/poc-checks.yml`、`.github/workflows/poc-mutation-nightly.yml`、`docs/development/COMMANDS.md`、`docs/development/TESTING.md`、`AGENTS.md`。
- 変更内容:
  1. 診断カタログ検査に npm script（例 `check:catalog`）を新設し、CI の直書き `node tools/check-diagnostic-catalog.mjs` を script 呼び出しへ置換する。
  2. nightly の `npx stryker run stryker.conf.json` を `npm run mutation` へ置換し、`node tools/check-mutation-baseline.mjs` を既存の `npm run check:mutation-baseline` へ置換する（`AGENTS.md` の npx 直書き禁止に揃える。現行 nightly はローカルにインストール済みの Stryker を `npx` 経由で解決しているため実害は小さいが、規約違反と解決経路の曖昧さが残る）。
  3. CI のステップ列と同順で全ゲートを1コマンド実行する集約 script（例 `check:all`）を新設し、`COMMANDS.md` の正表に script 一覧（意味・CI/nightly 区分・所要感覚）を置く。集約は drift の二重実行を避けるため、明示ステップと `npm test` 内部実行のどちらを正とするかもここで決める（推奨: 集約コマンドは `check:drift` を先頭に置き、テスト実行は drift なしの `node --test ...` 相当へ寄せる。ただし `npm test` の既存意味は変えない）。
  4. `build:ts` の扱いを明記する。CI は生成物 `.mjs` をコミット済みとして checkout するため build は不要であり、drift が書込みなしで同等を保証する。必須コマンドに `build:ts` を残す理由（ローカルで `.mts` 編集後に `.mjs` を配置する工程）と CI に無い理由を `COMMANDS.md` に併記する。
- テスト: script 追加のみでは既存テストに影響しない想定。検証は第4節のクリーン手順で exit code を確認し、nightly は `workflow_dispatch` で1回完走させて artifact が生成されることを確認する（本タスクの完了条件に含める）。

### S18-2 テスト件数・skip 数のラチェット配線【P1・1〜2人日】

- 対象ファイル: `.github/workflows/poc-mutation-nightly.yml`（または新規 nightly ワークフロー）、`poc/tools/quality-baseline.json`、`poc/tools/check-quality-ratchet.mjs`（必要なら許容規則の調整）、`docs/development/TESTING.md`、`docs/development/TEST-MATRIX.md`。
- 変更内容:
  1. 完全チェックアウト（リポジトリ全体）で `node tools/quality-metrics.mjs --with-tests` を実行し、`test.tests`／`test.pass`／`test.fail`／`test.skipped` を `quality-baseline.json` へ実測値で投入する。手編集で数値を合わせない（生成コマンドと出力要約をコミットメッセージまたは PR に残す）。環境由来失敗（兄弟チェックアウト欠落時の ENOENT 等）が出た場合は投入しない。
  2. nightly に `npm run check:ratchet -- --with-tests` 相当のステップを追加する（Mutation nightly への相乗りを避けるため、所要時間次第で別ワークフロー分離も可）。現行ラチェットは `test.*` の減少（higher-better の `test.tests`・`test.pass`）と skip 増加をどう扱うかを確認し、悪化方向を失敗に寄せる。
  3. skip 台帳の運用を機械可読に寄せる。理由文字列付き skip（AL11-F3 別モデル2件、OpenSSL 依存系等）は維持しつつ、`TESTING.md` の散在記述を「常時 skip 一覧（理由付き）」表へ集約し、TAP の skipped 合計と突合できる形にする。件数だけを転記する運用は継続しない。
  4. 既知の赤の記述をコードに合わせて訂正する（AL11-F1/F2/F4/F5 は合格系、残存は F3 別モデル2件の理由付き skip）。「意図的赤」という表現は廃止する。
- テスト: 意図的にテストファイルを1件削除したブランチで nightly 相当コマンドが件数減少を失敗として検出すること。逆にテスト追加では失敗しないこと。skip を1件増やす変更で検出できること（検証は使い捨てブランチで行い、本ツリーには残さない）。

### S18-3 カバレッジの可視化からゲート化へ【P2（可視化は P1）・2〜4人日】

- 対象ファイル: nightly ワークフロー追加分、`poc/package.json`（計測 script）、`docs/development/TESTING.md`、ベースラインを置く場合は `poc/tools/` 配下の新規 JSON。
- 変更内容:
  1. まずゲートにせず、nightly で `node --experimental-test-coverage --test test/*.test.mjs` 相当を1回実行し、ファイル別・行別の結果を artifact 保存する。drift は別途 `check:drift` で確認する旨を `TESTING.md` の手動例と揃える。
  2. 計測対象の基準を決める。推奨は「実行される `.mjs` 行」を正とし、`.mts` への読み替えは主張しない（`sourceMap: false` の現行設定では対応付けが得られないため）。source map を有効化して `.mts` 行に寄せる案は、emit が変わり drift の前提（バイト一致）が崩れるため別判断とする。
  3. 可視化の結果を見てから、しきい値は「全体の急落検出」程度に抑える（例: 前回ベースラインからの低下を警告、一定幅を超えたら失敗）。領域別（`src` の純ロジック系と `bin` の検証系等）の細分化は `TEST-MATRIX.md` の低カバレッジ指摘を踏まえて二段階目にする。
- テスト: ローカルの手動コマンドでカバレッジ表が出力されること。対象外（vendored、生成物でないフィクスチャ等）を除外条件で固定し、実行のたびに値がぶれないこと（日時や絶対パス混入の除去）。

### S18-4 Mutation の深度と判定の改善【P2・3〜5人日／区分けで段階投入】

- 対象ファイル: `poc/stryker.conf.json`、`poc/tools/mutation-baseline.json`、`poc/tools/check-mutation-baseline.mjs`、`.github/workflows/poc-mutation-nightly.yml`、`docs/development/TESTING.md`。
- 変更内容:
  1. ファイル別ラチェットを追加する。ベースラインの `perFile` を判定に使い、1ファイルのスコア低下を総合の改善で相殺しない。しきい値の下限は現行実測（最低 91.62）より下に置き、低下検出を主目的にする。
  2. `break` しきい値の扱いを決める。現行 `break: null` のまま判定をベースライン照合に寄せる／`break` を総合下限として併用する、のいずれか。併用する場合は nightly の timeout（60分）との関係を再見積する。
  3. 対象4ファイルを即時には広げず、純ロジックでテストが速いモジュールから順に区分け追加する。各区分の投入時にベースラインを再実測し、所要時間が timeout に収まることを確認してから次へ進む。concurrency は2を維持し、上げる場合は生存変異の再検証を前提条件とする（ベースライン記録の誤報経緯があるため）。
  4. timeout 変異の扱い（検出済みとして数える現行定義）をベースラインの注記と共に維持し、スコアの解釈を利用者向け文書でも「timeout を含む検出率」と正確に呼ぶ。
- テスト: 既知の弱いテスト（変異が生存する箇所）でファイル別ゲートが失敗すること。nightly 1回の完走と artifact 生成。所要時間の実測を添える。

### S18-5 CI の実行基盤整備【P2・1人日】

- 対象ファイル: `.github/workflows/poc-checks.yml`、`.github/workflows/poc-mutation-nightly.yml`。設定の確認作業はリポジトリ外（GitHub 側）になるため、オペレータ作業として切り分ける。
- 変更内容:
  1. PR ワークフローに `workflow_dispatch` を追加し、手動でクリーン実行を回せるようにする。
  2. `concurrency` グループ（同一 PR の旧実行キャンセル）を検討する。ただし必須チェック運用と組み合わせる場合は、キャンセルされた実行を必須条件として扱わないようブランチ保護側の設定と合わせて決める。
  3. `setup-node` の npm キャッシュ可否を実測する（`npm ci` の所要時間に占める割合を確認してから入れる。キャッシュキーは `package-lock.json` に連動させる）。
  4. job 分割（高速ゲート群と全テストの並行化）は、直列総時間が timeout 20分に対して実測で逼迫した場合のみ行う。現行は安い順の直列で十分なため、分割は「速くしたい」理由だけでは入れない。
  5. `actions/checkout` 等の参照を SHA 固定へ寄せるかは供給チェーン方針として別途決める（現行 `@v4` タグ参照）。固定する場合は更新手段（dependabot の `github-actions`）とセットにする（S18-6）。
  6. GitHub 側のブランチ保護で `poc` と `secrets` の両チェックを必須に登録する（オペレータ作業。本ファイルでは実行しない）。未登録のままではワークフローが存在してもマージを止められない。
- テスト: 手動実行1回で全ステップが走ること。キャッシュを入れる場合は2回目以降の時間短縮を実測で示す。

### S18-6 依存の脆弱性と鮮度の監視【P2・0.5人日＋初回トリアージ】

- 対象ファイル: 新規 `.github/dependabot.yml`（repo root）、nightly ワークフローへの監査ステップ（入れる場合）、`poc/package.json` は変更しない想定。
- 変更内容:
  1. dependabot は `npm`（対象ディレクトリは `poc`）と（S18-5で方針を決めた場合は）`github-actions` を月次程度で確認する設定にし、更新 PR は通常のゲート（poc-checks）を通す。
  2. `npm audit` はいきなり PR ゲートにせず、nightly で実行して結果を artifact＋要約に残すところから始める。fail 条件（重大度の下限）は、現行依存が `valibot` と開発ツール群のみであることを踏まえ、初回結果を見て決める。vendored OSS 配下（`web-check`、`retire.js` 等）は本監査の対象に含めない（それぞれ上流の管理下にあるため）。
- テスト: 監査コマンドがネットワーク到達可能な環境で完走すること。fail 条件を置く場合は、既知の脆弱性を含む依存を一時的に入れた検証ブランチで失敗することを確認する。

### S18-7 `docs/generated/` 鮮度ゲート【P2・0.5〜1人日】

- 対象ファイル: `.github/workflows/poc-checks.yml`、`poc/bin/gen-codemap.mjs`（決定的出力が必要な場合のみ）、`docs/development/COMMANDS.md`。
- 変更内容:
  1. 先に生成器の出力が決定的かを確認する（時刻フィールドや絶対パスが混ざる場合は比較対象から除外するか、生成器側で固定する。生成物の手編集は禁止のまま）。
  2. 決定的なら、CI で再生成して `git diff --exit-code -- docs/generated/` 相当を行う。失敗時は「生成器を再実行して同コミットに含める」旨を表示する。
  3. 決定的でない場合はゲート化を見送り、「変更時は `COMMANDS.md` 手順で再生成し差分を確認する」現行運用を維持する。その場合も本タスクは調査結果の記録で完了とする。
- テスト: 意図的にコードだけ変更した検証ブランチで鮮度ゲートが失敗すること。未変更ツリーで再生成しても差分が出ないこと（決定的であることの確認）。

### S18-8 設定緩和の検出（ベースライン全0の死角対策）【P2・1〜2人日】

- 対象ファイル: `poc/tools/quality-metrics.mjs`、`poc/tools/quality-baseline.json`、または新規の軽量スナップショット、`docs/development/TYPE-SAFETY.md`。
- 変更内容: 現行ラチェットは「件数」しか見ないため、`eslint.config.mjs` から規則を外す／`tsconfig.json` の strict 系を緩める／depcruise 規則を消す変更は件数0のままで合格する。対策は設定の「形」を軽く固定することである。推奨は、同一の高速計測に「有効規則数」「tsconfig の主要フラグ集合」「depcruise 規則名集合」のスナップショットを含め、ベースラインと差分が出たら失敗（意図的変更はレビュー付きでベースラインと同時に更新）とする。設定ファイル自体のハッシュ固定は、コメントのみの変更でも失敗するため粒度が粗い。
- テスト: 検証ブランチで規則を1つ外すと検出されること。コメントのみの変更では検出されないこと。

### S18-9 文書とフックの訂正【P1・0.5〜1人日（S18-1と同時が効率的）】

- 対象ファイル: `AGENTS.md`、`docs/development/TESTING.md`、`docs/development/TYPE-SAFETY.md`、`docs/development/SETUP.md`、`poc/package.json`（説明文のみ）、`poc/README.md`（品質ゲート節）。
- 変更内容:
  1. `AGENTS.md` の TypeScript 記述を実物（5.9.3 固定、理由は peer 範囲）に合わせる。
  2. `TYPE-SAFETY.md` のゲート表と `poc/README.md` の列挙を、`poc-checks.yml` の実ステップと一致させる（順序は実行順）。
  3. `SETUP.md` に `git config core.hooksPath .githooks` の有効化手順を追加し、clean checkout 検証の記録形式（コマンド列と exit code の一覧を残す場所）を定める。記録には秘密値を含めない。
  4. `poc/package.json` の `description` の「git 除外済み」を現状に合わせて訂正する。
  5. `secrets` job の fail-open（基準不在で exit 0）は、初回コミットを無検査で通す現行挙動を維持するかを明記する。維持する場合は理由（履歴が無いため走査不能）をスクリプトと文書に残し、緩和ではなく仕様として扱う。fail-closed へ寄せる場合は基準不在を失敗とし、導入圧力（初回 push の失敗）を許容できるかを利用者判断とする。
- テスト: 文書変更のみのため既存テストへの影響は無い想定。訂正後の手順どおりに clone からフック発動までを検証ブランチで確認する（フックは秘密形式文字列を含むステージ済み変更で失敗することを確認し、検証用変更は残さない）。

## 4. クリーン checkout での実行手順（提案の正形）

S18-1 完了後の形として、次の手順を正とする。現行手順との差分は、集約 script の新設とフック有効化、記録の残し方である。

1. リポジトリ全体を clone する（`poc` 単独コピーにしない。兄弟ディレクトリを必要とするテストがあるため）。生成物 `.mjs` は追跡対象なので clone 時点で揃っている。
2. `git config core.hooksPath .githooks` でローカルフックを有効化する（S18-9 で文書化）。
3. Node 22 系を確認する（`nvm` 使用環境は `poc/.nvmrc`）。`poc/` へ移動する。
4. `npm ci` を実行する（`package-lock.json` どおりに固定導入。`npm install` で置き換えない）。
5. 集約コマンド（S18-1 で新設する `check:all` 相当。未新設の現行は第1節表の順序で個別実行）で、型検査・型負テスト・drift・依存方向・未使用・計算import・禁止パターン・品質ラチェット・診断カタログ・lint を実行し、各 exit code を記録する。
6. `npm test` を実行する（環境変数のテスト専用既定値は script 内蔵。明示する場合は同名のテスト専用値を渡す）。TAP 合計（tests／pass／fail／skipped）を記録する。静的なファイル数で代替しない。
7. skip が TAP 合計に現れる場合は理由と共に記録する（環境なしに由来する skip と、AL11-F3 のような仕様上の skip を区別する）。
8. nightly 級の確認は別途行う（Mutation は `npm run mutation`＋`npm run check:mutation-baseline`、カバレッジは S18-3 の可視化手順、件数ラチェットは S18-2 の `--with-tests` 経路）。PR の完了条件に混ぜない。
9. `docs/generated/` の鮮度は、コード変更を伴うコミットでのみ repo root から再生成手順（`COMMANDS.md`）に従い差分を確認する。汚れた作業ツリーで生成した JSON を残さない。

## 5. テスト件数変動の検出方法（提案）

- 正本は実行時 TAP 合計のみとする（`node --test` の出力末尾 `# tests N` 等。`quality-metrics.mjs --with-tests` の解析が既にこの形を取る）。静的ファイル数（本担当の観察ではテスト130ファイル）と実行数が一致することは前提にしない。
- 検出規則（S18-2 で実装）: `test.fail` は現行でも0が前提。追加で、`test.tests` と `test.pass` の減少は失敗、`test.skipped` の増加は失敗（ただし環境依存 skip の増減は実行環境の記録と共に切り分ける）。増加方向は合格とし、ベースラインの追随更新はレビュー付きコミットで行う。
- ファイル単位の消失は TAP 合計だけでは理由が分からないため、件数差が出たコミットでは `git diff --name-status` でテストファイルの追加・削除・改名を説明に添える運用とする（機械ゲートではなくレビューチェック）。
- 隔離コピー等の不完全なツリーでは環境由来失敗（兄弟チェックアウト欠落の ENOENT 等）と件数不足が出るため、ベースライン投入と nightly 判定は完全チェックアウトでの実行に限定する。

## 6. ブロッカー

- GitHub 側のブランチ保護（必須チェックの登録）はリポジトリ外設定であり、本担当では確認も変更もできない。S18-5 にオペレータ作業として残る。これが未了だと、CI をすり抜けるマージをファイルだけでは防げない。
- ベースラインの再実測（`test.*`、カバレッジ、Mutation の区分追加）は全テスト実行や Mutation 実行を伴うため所要時間が読めず、本フェーズの「実行しない」制約の下では数値の確定ができない。実測は次フェーズの作業として工数に含めた。
- カバレッジの `.mts` 行対応は、現行 `sourceMap: false` と drift のバイト一致前提と衝突するため、行基準の決定が先行条件になる（S18-3）。
- `docs/generated/` の出力が決定的かどうかは生成器本体の確認が要る（S18-7 の前提調査）。
- `npm audit` や dependabot はネットワーク到達と外部サービス（GitHub の dependabot 機能）の利用を前提とする。環境ポリシーで到達できない場合は、nightly での手動監査コマンド実行に代替する。
- 既存の未コミット変更（本フェーズ開始時点で作業ツリーにある `poc/src` のペアとテスト等の変更）は本担当の対象外であり、ベースライン再実測や集約 script の検証はコミット済みツリーで行う必要がある。汚れたツリーでの実測値をベースラインに混ぜないこと。

## 7. 検証方法（次フェーズでの実施手順）

本フェーズでは実行していない。次フェーズで各タスクを完了とみなす条件は次の通りである。

- 共通: 第4節のクリーン手順を未変更のコピーで実行し、全ゲートの exit code と TAP 合計を記録する。失敗を合格させるための期待値変更やベースラインの手編集が無いことを、差分と記録で示す（`docs/ai/REVIEW-CHECKLIST.md` の完了条件に合わせる）。
- S18-1: 集約コマンドが CI と同じ結論（成功／失敗）になること。nightly を手動実行し、drift → Mutation → ベースライン照合 → artifact の順で完走すること。
- S18-2: テスト削除・skip 追加・テスト追加の3検証ブランチで、件数ラチェットが意図どおり失敗／合格すること。
- S18-3: カバレッジ表が手動コマンドで再現できること。しきい値を置く場合は、意図的にテストを弱めた検証ブランチで検出できること。
- S18-4: 弱いテストの検証ブランチでファイル別ゲートが失敗すること。nightly の所要時間と timeout の余裕を実測で示すこと。
- S18-5／S18-6: 手動実行とキャッシュ（入れる場合）の効果を実測で示すこと。監査は結果の要約を残し、fail 条件の根拠を示すこと。
- S18-7: 未変更ツリーで差分が出ないこと。コードのみ変更した検証ブランチで鮮度ゲートが失敗すること（決定的でないと判明した場合は、その記録をもって完了とする）。
- S18-8: 規則を1つ外した検証ブランチで検出され、コメントのみの変更では検出されないこと。
- S18-9: 訂正した手順どおりの clone でフックが発動すること（検証用変更は残さない）。

## 8. 未解決・要承認・要オペレータ作業

- 要オペレータ作業: GitHub のブランチ保護で `poc` と `secrets` を必須チェックに登録すること（S18-5）。登録前は「CI があること」と「マージが止められること」が一致しない。
- 要承認・要判断: `secrets` job の fail-open 維持可否（S18-9-5）。fail-closed 化は仕様変更であり、利用者の判断を要する。
- 要承認・要判断: カバレッジの行基準（`.mjs` 行を正とするか、source map 導入で `.mts` 行に寄せるか）。後者は emit と drift の前提に影響するため別フェーズ判断とする。
- 要承認・要判断: `npm audit` の fail 条件（重大度の下限）と dependabot の更新頻度。いきなりの PR ゲート化はしない前提で、nightly 可視化から始める案を置く。
- 未解決: `docs/generated/` 生成器出力の決定的性（時刻・絶対パスの混入有無）は未確認。鮮度ゲート化の可否はここに懸かる。
- 未解決: PR CI の実測所要時間（timeout 20分に対する余裕、job 分割の要否）は本フェーズで実行していないため不明。S18-5 の前提として次フェーズで実測する。
- 未解決: Mutation nightly の実際の所要時間と隔週・週次への寄せ方（daily 実行の費用対効果）。ベースライン記録は local 実測と CI 見積りのみであり、CI 実績の蓄積後に判断する。
- 記録の制約: 本書に本番の接続情報・秘密値・クッキー値は含まれない。環境変数は名前のみを記した。テスト専用既定値の具体的な文字列も転記していない。

