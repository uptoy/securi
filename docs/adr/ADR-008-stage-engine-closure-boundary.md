# ADR-008 stage-engine の閉包境界（共有エンジンに Lab/OSS とブラウザ自動化を含めない）

- 状態: 採用中（現行コードの追認。境界の変更は再検討条件付き）
- 対象範囲: `poc/bin/stage-engine.mjs`（閉包ステージング）、共通エンジンイメージ（`poc/deploy/cloud-run/Dockerfile.engine`）、隔離再生ワーカー（`poc/deploy/cloud-run/browser-replay/worker.mjs`）

## 背景

共通イメージは `stage-engine` がモジュール依存の閉包をステージングして作る。現行コードの境界は次のとおりである。

- 対象コンポーネントは `COMPONENTS` の2件だけである（`bin/portfolio.mjs` と `bin/diagnose-shared.mjs`。`poc/bin/stage-engine.mjs:10`）。ステージングは `bin` / `src` 配下の `.mjs` に限られる。
- 禁止集合（`FORBIDDEN`、`poc/bin/stage-engine.mjs:30-32`）に、旧CLI診断（`bin/diagnose.mjs`、`src/modes.mjs`、`src/exec.mjs`、`src/probe.mjs`、`src/target-lock.mjs`）、子プロセス実行（`node:child_process` / `child_process`）、ブラウザ自動化（`playwright` / `playwright-core` / `puppeteer` / `puppeteer-core`）が含まれる。禁止集合に入った実行時依存はステージング時にエラーになる。
- 一方、Playwright は隔離再生ワーカーだけが使う（`poc/deploy/cloud-run/browser-replay/worker.mjs:221` の `playwright-core` の読込）。共有エンジンでの禁止と隔離ワーカーでの許可は、同じ名前で逆の扱いであり、文書化されていなかった（D10-04）。
- Lab のランナー（条件付き実行・外部ツール起動）は共有イメージの対象外である。Lab はツリーから実行する（`docs/specifications/API.md` の Lab の入口、D07-12/D10-05）。

## 問題

なぜ共有エンジンが Lab/OSS バイナリとブラウザ自動化を排除するかがコードに閉じており、入口文書から辿れなかった。事実分離（共有では禁止、隔離ワーカーでは許可）も判断として記録されていなかった。

## 比較した選択肢

### 選択肢 A: 閉包境界を追認し、禁止と隔離を正とする（採用）

- `COMPONENTS` の2件と禁止集合を現行どおり正とし、本ADRで境界を固定する。
- ブラウザ自動化は共有エンジンに入れず、隔離再生ワーカー（ネットワークなし・保存済み入力のみ）に限定する。再生の観測は採点から分離する。

### 選択肢 B: Lab/OSS バイナリを共有イメージに同梱する

- 1イメージで全経路が動くが、外部バイナリの供給検証と子プロセス実行の境界（禁止集合の `child_process`）を崩す。イメージの閉包も検証できなくなる。

### 選択肢 C: Playwright を共有エンジンで許可する

- ブラウザ観測を診断経路に直結できるが、隔離ワーカーの前提（診断先へ接続しない再生）が共有側に持ち込めず、禁止集合の意味がなくなる。

### 選択肢 D: 現状のまま記録しない

- コードは動くが、境界の理由が入口文書から辿れず、例外追加の判断根拠も残らない。

## 採用方針

選択肢 A を採用し、現行方式を追認する。

- 共有イメージの対象は `COMPONENTS` の閉包に限る。Lab 経路と OSS バイナリは同梱しない。
- ブラウザ自動化系の実行時依存は共有エンジンで禁止する。使うのは隔離再生ワーカーだけとする。
- 対象の追加や禁止集合の変更は、本ADRの再検討を伴う。

## 採用理由

- 禁止集合はコードで検証される（ステージング時のエラー）。境界を文書で正とすれば、例外の追加が判断として残る。
- 隔離ワーカーへの限定により、「診断先へ接続しない再生」という前提を共有エンジン側に持ち込まずに済む。

## 不採用理由

- 選択肢 B は子プロセス境界と供給検証を崩し、選択肢 C は隔離前提を崩す。いずれも現行コードの検証（閉包・マニフェスト）と矛盾する。
- 選択肢 D は D10-04 / D10-05 の指摘どおり、入口文書から境界を辿れない状態を残す。

## トレードオフ

- Lab は共有イメージでは実行できない。Lab の実行環境はツリー側で別に用意する。
- ブラウザ再生の所見は参考表示であり、総合評価とカバー率には含めない。

## 影響範囲

- 本ADRは閉包の境界だけを定める。Dockerfile の手列挙との併存の解消方針は、移管候補 ADR-005 のまま未決定であり、本ADRはそれを決めない。
- 例外の追加（対象コンポーネント、禁止集合、隔離ワーカー以外でのブラウザ自動化）は [APPROVAL-REGISTRY](../operations/APPROVAL-REGISTRY.md) の承認区分に従う。

## 承認

- 本ADRは docs wave P1（D10-04 / D10-05）として、現行コードと照合して境界を正式化したものである。イメージの変更や本番反映の承認ではない。

## 再検討条件

- Lab を共有イメージで実行する要件が生じたとき。
- ブラウザ自動化を共有エンジンで使う判断が別途承認されたとき。
- `COMPONENTS` へ入口を追加するとき。

## 根拠（コードとの照合先）

- `poc/bin/stage-engine.mjs`（`COMPONENTS`、`FORBIDDEN`、ステージング時の禁止検査。`MODULE_ROOTS` による `bin` / `src` 限定）
- `poc/deploy/cloud-run/Dockerfile.engine`（`engine` ステージからの閉包コピー）
- `poc/deploy/cloud-run/browser-replay/worker.mjs`（隔離ワーカーの `playwright-core` 読込）
- `docs/architecture/OVERVIEW.md`（stage-engine 契約の入口）、`docs/specifications/OSS-INTEGRATION.md`
