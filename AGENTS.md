# AGENTS.md — Securi AI開発入口 (唯一の入口)

## 優先順位 (矛盾時は上位が勝つ)
1. コード実物 (poc/src/*.mts が正本、実行は生成物 poc/src/*.mjs)
2. docs/generated/ 実測JSON (自動生成。手で直さない)
3. docs/specifications/ docs/security/ docs/development/ docs/operations/ docs/architecture/
4. poc/README.md 運用節 / poc/DESIGN.md
5. securi-spec-v3/securi-spec-v3/ (目標仕様・現行実装ではない。二重ネスト配置) / poc/research/ (時点記録)
6. 履歴: RESUME.md / REMAINING-*.md / securi-oss-audit-v2/ / ルートの監査スナップショット（AI-DOCUMENTATION-AUDIT.md 等）(追記のみ。新規の現行主張を書かない)

## プロジェクト
- Securi: 自社ドメイン向けセキュリティ診断PoC。既存OSSを現地実行し結果を統合 (poc/README.md)。
- 対象ディレクトリ: poc/ が自社コード本体。retire.js/ web-check/ はvendored OSS (本体変更禁止)。http-observatory/ と WhatWeb/ は2026-12-24に削除済み (removed-features.md)。tools/ 配下でvendoredなのは tools/fetch-vendored.sh の取得先サブディレクトリ (nuclei-templates、juice-shop、testssl.sh、nikto。取得先の除外範囲は .gitignore を参照) のみであり、tools/fetch-vendored.sh と tools/lab/loopback-only.cjs は自作 (vendoredではない)。
- 技術: Node >=22 (poc/.nvmrc=22)、TypeScript strict (.mts→build:ts→.mjs。TypeScript の版は poc/package.json で固定)。依存は poc/package.json を正本とする (実行時依存は valibot、ほかは開発依存: TypeScript、ESLint、型定義、解析ツール)。

## 変更禁止・凍結
- 生成物 .mjs を直接編集しない。必ず .mts を編集し `npm run build:ts` + `npm run check:drift`。
- vendored OSS本体 (web-check/src等) を変更しない。改変は poc/src のbridge/adapter/normalizeに隔離する。
- poc/src/target-lock.mts は移行済みの正本、poc/src/target-lock.mjs はその生成物。target-lock を変更するときは .mts を編集し、build:ts と check:drift を通したうえで同モジュールのテスト (test/target-lock.test.mjs) を必ず通す。
- 本番反映・能動診断・外部送信・営業資料公開は承認必須。「沈黙は承認ではない」。承認の正本台帳は docs/operations/APPROVAL-REGISTRY.md。

## 不変条件 (安全境界、要約。詳細は docs/security/)
- 公開診断は DNS解決→全件非公開検査→固定IP接続、ポート80/443、リダイレクト不追従 (docs/security/NETWORK-SAFETY.md)
- 同意ゲートの既定動作は条件付き: 台帳ファイル未設定の配信では同意検証が走らない (R09-01/R09-02 のコード配線は済み、本番有効化は条件付き承認済み・導入設定待ち)。迂回する変更をしない
- 判定不能≠安全。未確認を「設定なし」「合格」に書き換えない (docs/specifications/DIAGNOSTIC-RULES.md)
- 報告書の禁止語と免責文を守る (poc/src/policy.mts BANNED_PHRASES、docs/specifications/REPORT-SPEC.md)
- 秘密を new files に転記しない。envはファイル配置を守る (docs/security/SECRET-HANDLING.md)

## 必須コマンド (完了条件。npx直書き禁止)
```
cd poc && npm run build:ts && npm run typecheck && npm run check:drift && npm test
```
- 必ず Node 22 で実行する（poc/.nvmrc、CI、本番コンテナ node:22-slim と同じ版。package.json の engines は 22.x、poc/.npmrc の engine-strict により他の版では npm install / npm ci が止まる）。nvm なら `cd poc && nvm use`。他の版で通っても完了とみなさない
- npm test は drift + 全テスト (SECURI_OWN_HOST 既定example.test)。単体: `SECURI_OWN_HOST=example.test SECURI_CONSENT_INTEGRITY_KEY=securi-test-only-consent-integrity-key-not-for-production node --test test/<file>.test.mjs`（鍵は `poc/package.json` の test script が設定する test-only 値。未設定では同意系テストが失敗する）
- CI (.github/workflows/poc-checks.yml) は上記に加えて test:types、check:deps、check:unused、check:knip-baseline、check:imports、check:no-new-violations、check:ratchet、`node tools/check-diagnostic-catalog.mjs`、lint を実行する。push 前にこれらも確認する。`cd poc && npm run ci:local` で、同じ手順を Linux・Node 22 の Docker コンテナ（一般ユーザー）で一括実行できる（手順は poc-checks.yml から読む。手元のファイルは書き換えない）。

## 並列開発
- 同一ファイルの同時編集禁止。編集前に所有者を確認し、完了したら共有版を更新する (docs/ai/PARALLEL-DEVELOPMENT.md)
- 本番 (crawl5系) への反映は直列・承認制。Lab実行も直列を既定

## 数値の扱い
- テスト総数・移行率・行数は転記しない。実測コマンド出力か docs/generated/*.json を参照する (旧文書の数値は履歴)。generated JSON の再生成手順は docs/development/COMMANDS.md を参照し、JSONを手編集しない

## 詳細資料
- 入口索引: docs/INDEX.md / タスク別参照: docs/ai/TASK-ROUTING.md / よくある誤り: docs/ai/COMMON-MISTAKES.md
- 完了条件と証跡: docs/ai/REVIEW-CHECKLIST.md / 引継ぎ: docs/ai/SESSION-HANDOFF.md
