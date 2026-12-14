# ADR-006 TypeScript型安全性ゲート（strict段階導入・typed lint・例外台帳）

- 状態: 採用中（2026-12-14導入。詳細台帳は `docs/development/TYPE-SAFETY.md`）
- 対象範囲: `poc/tsconfig*.json`、`poc/eslint.config.mjs`、`poc/type-tests/`、`poc/.dependency-cruiser.mjs`、CIゲート

## 背景

- 従来は `strict` のみで、候補オプション11件が未設定、typed lint が無く、型負テストも無かった。AI生成コードの型違反・境界違反を機械的に拒否できなかった。
- 実測（段階導入前）: 型検査0件。候補オプションを全件ONにすると449件のエラー（noUncheckedIndexedAccess 289、exactOptionalPropertyTypes 86、noPropertyAccessFromIndexSignature 67、noUnused* 6、残り0件）。
- typescript-eslint 8.75 の peer 範囲は typescript >=4.8.4 <6.1.0 であり、導入当時の TypeScript 7.0.2 では型情報付きlintが使えない。

## 比較した選択肢

1. TypeScript 7 のまま型なしlintのみ: typed lint（no-unsafe-*、no-floating-promises等）を諦めることになり、仕様03の中核を満たせない。
2. TypeScript 5.9.3 へ固定し typed lint を有効化: emit が7.0と全ペア同一であることをコピーで実証済みのため移行リスクが小さい。
3. 全オプション一括ON＋全lint違反の一括修正: 449件+約430件の同時変更となり、レビューと退行確認が破綻する。

## 採用した方針

- 選択肢2を採用。typescript 5.9.3、typescript-eslint 8.75.0、eslint 10.17.0、@types/node 22.20.8、dependency-cruiser 18.9.1 をexact pinする。
- tsconfigは実測で段階導入する（0件オプション→noUnused*→propertyAccess→exactOptional→indexedAccessの順で、解消後にONにする）。
- lintはcore規則をerror、アサーション系（consistent-type-assertions等）はwarn+件数凍結（`check:no-new-violations`）で管理し、例外台帳EX-T1〜T4で期限と解消条件を明示する。恒久除外は認めない。
- 動的読込＋最小型パターンは @types/node 導入により静的型付きimportへ移行する（S7クロージャ制約を維持）。

## トレードオフと影響

- TypeScript 7 の速度優位（ネイティブ実行）は失う。型検査は約2.2秒で実用上問題ない。
- warn級の残存は技術的負債として台帳に残る。緑ゲートの主張はせず、件数と波次で管理する。
- 現行状態の追記（2026-12-14）: 追跡級5規則は error へ昇格済みで warn 級は 0 件になった。上記の warn 前提の記述は導入時点の記録であり、現行状態は `docs/development/TYPE-SAFETY.md` を正とする。
- 依存はdevDependenciesのみで、配布イメージの実行時依存は増えない。

## 再検討条件

- typescript-eslint が TypeScript 7 に対応した時点で 7 系への追随を再評価する。
- warn級が0件になった時点で全規則error昇格と `check:no-new-violations` の撤去を検討する。
