# ADR-001 生成物 .mjs 同居方式（.mts 正本＋同階層生成＋drift ゲート）

- 状態: 採用中
- 根拠: `docs/adr/INDEX.md` 移管候補 ADR-001（採用中、再検討条件は VPS 薄層方式の変更時）
- 対象範囲: `poc/src/` の TypeScript 移行モジュールとその生成物

## 背景

Securi 本体は `poc/` で、実行は Node の `.mjs` が担う。当初は `.mjs` が正本だったが、型付けのために `.mts`（TypeScript、strict）が導入された。実行形式を変えずに型チェックだけを追加するには、正本の置き場所と生成物の置き場所を決める必要があった。

現行コードで確認できる制約は次のとおりである。

- `poc/package.json` は TypeScript を devDependency（版を固定）に持ち、`build:ts`、`typecheck`、`check:drift`、`test` を script として持つ。`test` は drift チェックを先に実行する。ほかの開発依存（ESLint、型定義、解析ツール）と実行時依存（valibot）は同ファイルを参照する。
- `poc/tsconfig.build.json` は `outDir` と `rootDir` をどちらも `src` とし、`.mts` と同階層に `.mjs` を生成する。`poc/tsconfig.json` は `strict`、`noImplicitAny`、`strictNullChecks` を有効にする。
- 配置先イメージは生成物だけをコピーする薄層方式であることは `poc/TYPESCRIPT.md`「方式」節に明記されている。`poc/deploy/cloud-run/Dockerfile.basic` はステージングした `.mjs` 群を `/app/src/` へコピーし、`.mts` はコピー対象に含まれない。
- `poc/src/target-lock.mts` は移行済みの正本であり、`poc/src/target-lock.mjs` はその生成物である（凍結中ではない）。`.mts` の無い `.mjs`（未移行）の現行件数は `docs/generated/FILE-INVENTORY.json` の `unmigrated_mjs_only` で確認する（時点の記録は `poc/TYPESCRIPT.md` の履歴節に残る）。

## 問題

正本を `.mts` としつつ実行は `.mjs` を使う場合、次を同時に満たす方式が必要だった。

1. 生成物をリポジトリに配置でき、手元の実行とイメージ配置が同じファイルを見られること。
2. 生成物を手で直した場合や、`.mts` だけを変更して生成を忘れた場合を機械的に検出できること。
3. 既存の `.mjs` テストと実行系を壊さず、段階移行できること。

## 比較した選択肢

### 選択肢 A: `.mts` 正本＋同階層 `.mjs` 生成＋drift ゲート（採用）

- `.mts` を編集し、`npm run build:ts` で同階層の `.mjs` を生成して両方を配置する。
- `poc/bin/check-ts-drift.mjs` が一時ディレクトリへ再ビルドし、配置済み `.mjs` と byte 比較する。不一致は `DIFF`、`.mts` だけの孤児は `ORPHAN` として報告する。ビルド失敗は exit code 2 で、比較を省略して成功扱いにしない。
- `npm test` は drift チェックを先頭で実行するため、生成忘れはテスト開始前に失敗する。

### 選択肢 B: 生成物を配置せず、起動時に `.mts` をトランスパイルする

- 配置ファイルは `.mts` だけになり、drift は原理的に起きない。
- しかし薄層イメージは `.mjs` だけをコピーする現行方式（上記 Dockerfile）と合わず、実行時に TypeScript 処理系を同梱するか、ビルド工程をイメージ側へ移す必要がある。テストの多くは生成物 `.mjs` を直接 import しており、実行形式の変更が広い影響を持つ。

### 選択肢 C: `dist/` 等の別出力ディレクトリへ生成し、import 先を切り替える

- 生成物と正本が混ざらない利点はあるが、既存の相対 import（`./web-types.mjs` 等）を全面変更する必要があり、ステージング対象の列挙も変わる。段階移行中の `.mjs` だけのモジュールとの同居も複雑になる。

### 選択肢 D: `.mjs` のまま型を付けず、JSDoc 等で代替する

- 方式変更は最小だが、AGENTS.md が定める TypeScript strict な型チェック（`npm run typecheck`）は成立しない。既に移行済みモジュールの型資産も失う。

## 採用方針

選択肢 A を採用し、現行方式を追認する。

- 正本は `poc/src/**/*.mts`。生成物 `.mjs` は直接編集せず、`npm run build:ts` + `npm run check:drift` を変更の完了条件とする（AGENTS.md「変更禁止・凍結」）。
- drift ゲートは `poc/bin/check-ts-drift.mjs` とし、テストの先頭で常に実行する。
- 新規モジュールは `.mts` で実装する。`.mts` の無い `.mjs` は drift ゲートが孤児として失敗させるため、併存は許容されない（現行は 0 件を FILE-INVENTORY で確認）。`poc/src/target-lock.mts` は移行済みのため、変更は `.mts` で行い、`build:ts` と `check:drift` を通したうえで `test/target-lock.test.mjs` を通す。

## 採用理由

- 薄層イメージが生成物だけをコピーする既存の配置方式とそのまま整合する。実行形式を変えずに型チェックを導入できた。
- drift ゲートが byte 比較で「生成忘れ」と「生成物への手直し」を区別なく検出できる。ビルド失敗を exit code 2 として成功扱いにしない設計により、空虚な合格を防いでいる。
- `.mts` のみの新規モジュールや `.mjs` だけの既存モジュールを許容するため、移行を段階的に進められる。

## 不採用理由

- 選択肢 B は実行時トランスパイルの同梱が前提になり、薄層方式とテストの import 形式を同時に変えるため、得られる利益に対して影響範囲が大きい。
- 選択肢 C は import とステージング列挙の全面変更が必要で、段階移行の利点を失う。
- 選択肢 D は型チェックの完了条件自体を満たせない。

## トレードオフ

- 生成物をリポジトリに配置するため、1 モジュールの変更で `.mts` と `.mjs` の 2 ファイルが変わる。差分が二重に見える。
- drift ゲートは両方向の孤児を失敗させる（`.mts` のみは ORPHAN、`.mjs` のみも失敗扱い。`poc/bin/check-ts-drift.mjs`）。そのため `.mts` の無い `.mjs` を残すとゲートが落ちる。移行の空白は現行では存在しない（0 件）。
- `@types/node` は導入済みであり（`poc/package.json`）、`node:` モジュールは静的型付き import を基本とする。動的読込の残存分は最小型と実行時検証で補う（`docs/development/TYPESCRIPT.md` を参照）。型の厳密さと記述コストの釣り合いはモジュール側に残る。
- 配置方式が薄層イメージに依存するため、イメージ側が `.mts` のビルドを始めた場合に前提が崩れる。

## 影響範囲

- 開発手順: `.mts` 編集 → `build:ts` → `typecheck` → `check:drift` → `test` が必須手順になる（AGENTS.md「必須コマンド」）。
- 配置: `poc/deploy/` の各種 Dockerfile とステージングは `.mjs` を対象にし続ける。生成物の配置を止める変更はこの ADR の再検討を伴う。
- テスト: `poc/test/*.test.mjs` は生成物 `.mjs` を import する。`.mts` を直接 import するテストは例外的な扱いであり、生成物不要と判断したモジュールはその旨をファイル冒頭に残す（例: `poc/src/web-check-bridge.mts`）。

## 承認

- 本 ADR は `docs/adr/INDEX.md` の移管候補 ADR-001 を、現行コード（`poc/package.json`、`poc/tsconfig*.json`、`poc/bin/check-ts-drift.mjs`、`poc/deploy/cloud-run/Dockerfile.basic`）と照合して正式化したものである。新たな方式決定は含まない。

## 再検討条件

- VPS／Cloud Run の薄層方式を変更し、イメージ内で `.mts` をビルドする形になったとき（INDEX.md の再検討条件）。
- 生成物を配置しない実行形式（実行時トランスパイルや別出力ディレクトリ）へ移行することが決まったとき。
- `.mts` の無い `.mjs`（未移行）を再び持つ必要が生じ、drift の孤児判定（現行は失敗扱い）を変えるとき。

## 根拠（コードとの照合先）

- `poc/package.json`（`build:ts` / `typecheck` / `check:drift` / `test` の script 定義）
- `poc/tsconfig.json`、`poc/tsconfig.build.json`（strict と `outDir` / `rootDir` = `src`）
- `poc/bin/check-ts-drift.mjs`（一時ディレクトリへの再ビルドと byte 比較、exit code 0/1/2）
- `poc/TYPESCRIPT.md`（方式、未移行モジュールと理由の時点記録）
- `poc/deploy/cloud-run/Dockerfile.basic`（生成物 `.mjs` のコピー）
- `AGENTS.md`（生成物を直接編集しないこと、必須コマンド）
