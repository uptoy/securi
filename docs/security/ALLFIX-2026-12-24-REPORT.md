# ALL FIX 最終報告（2026-12-24）

ベースライン HEAD `3f2df892` に対する品質改善セッションの結果。数値はすべて本セッションの実測コマンド出力に基づく（転記数値なし）。

## 判定

**NO-GO（条件付き）**。重大・高リスクの未解決脆弱性は発見されず、回帰テストと必須CI相当ゲートは通過した。一方で必須条件のうち「クリーン環境での動作確認（Docker）」「診断精度（実サイト）」「ライセンス上の重大な未解決事項なし」が未達のため、90点到達とGO判定は主張しない。

## 品質評価（監査者判断。未検証項目へは推定点を付けていない）

| 項目 | 配点 | ベースライン | 修正後 | 根拠 |
|---|---:|---:|---:|---|
| コード品質 | 15 | 8 | 10 | 重複デコード／キー伏せの集約、例外握り潰しの是正、リソース後始末。巨大モジュールは未分割 |
| アーキテクチャ | 15 | 7 | 9 | 到達不能13ファイルの棚卸し完了。削除・統合は未実施（大規模リファクタ禁止のため） |
| セキュリティ | 20 | 13 | 16 | 下記P0修正を適用し回帰テストで固定。残存は文書化済み（後述） |
| 診断精度 | 20 | 8 | 10 | 合成ベンチは修正前後とも完全一致（下記）。実サイト精度は未検証のため上限を付けた |
| テスト品質 | 10 | 7 | 8 | 全2726件通過、新規回帰6件。mutation／カバレッジ分母の制約は残存 |
| 再現性 | 10 | 5 | 6 | ルート `.nvmrc` 追加。Docker（ci:local）は本セッション未実行 |
| パフォーマンス | 5 | 2 | 2 | 改善実測なし（ベンチ壁時間は合成fixtureのみ）。推定での加点なし |
| ドキュメント | 5 | 3 | 4 | README入口整備、履歴3件を `docs/history/` へ移動し参照更新 |
| **合計** | **100** | **53** | **65** | 目標90には未達 |

## 診断精度の実測（修正後再測。ベースラインと同一結果）

- `poc/tools/bench-synth/run-loopback.mjs`（loopback、本番パイプライン）: n=42、TP=18 FP=0 FN=0 TN=24、precision/recall/F1=1.000（micro/macro）。計測対象18カテゴリ全て TP=1 FP=0 FN=0。
- `poc/tools/bench-synth/run-assets.mjs`: n=70、TP=25 FP=0 FN=0 TN=45、precision/recall/F1=1.000。
- 留意: 分離可能な合成fixtureでの測定であり、実サイトでの検出率の推定ではない。未計測の予測（TITLE_MISSING 等の NOT_APPLICABLE、header artifact）はベンチREADMEの注記どおり未検証。

## 既存OSSとの比較

同一条件ベンチは存在しないため、構造比較（波1監査）のみ。詳細は監査台帳参照。

| ツール | 診断範囲 | 精度比較 | 劣る点 |
|---|---|---|---|
| Web-Check | 44 checks（既定OFF、7件がpublic-detailed採用） | 同一条件未検証 | 採用率が低い |
| WhatWeb | 1832 fingerprint plugin（判定ではない） | 比較不能 | 指紋網羅性でSecuriが劣る |
| Retire.js | 80 libs/835件 vs Securi射影78components/750rules | 分母が異なる | v5 CLIとv6射影の乖離（R13-07） |
| HTTP Observatory | 10 tests（非推奨・アーカイブ済み、実行せず保存JSONのみ） | 比較不能 | — |
| testssl.sh | TLS詳細（Securiは1800秒上限で呼出） | passive経路でTLS詳細が弱い | 実行時間上限 |

## テスト・CI実行結果（Node v22.24.0）

- ベースライン: build/typecheck/drift OK（83 pairs, 0 diff）、テスト2720件（pass 2716, fail 0, skipped 4）。
- 修正後: `npm run build:ts && npm run typecheck && npm run check:drift && npm test` 全通過。テスト2726件（pass 2722, fail 0, skipped 4）。
- 追加ゲート全通過: test:types、check:deps（214 modules/663 deps、違反0）、check:imports、check:no-new-violations、check:ratchet、diagnostic-catalog（94 ids、known code-only 9）、lint、check:unused（exit 0）、check:knip-baseline。
- 途中、全体テストで4件失敗（同意ストア候補検証の追随不足3件＋AL01等価性の並行負荷時flake 1件）を特定し、テストスタブ側の正当な追随で解消。AL01は最終full再実行で通過。
- peerセッションの `poc/bin/*.mts` 移行WIPが型エラーを出した期間があったが、fetch-kev側は本側の型拡張で解消し、diagnose-shared側はpeerが修正した。移行で追加された `toAuditRequest` アダプタが socket を落とし公開モード診断が429になる回帰（7件失敗）を特定し、peerがsocket素通しを追加して解消した。最終再実行: drift 112ペア（src 83＋bin 29）0 diff、全テスト2726件 pass 2722 / fail 0 / skipped 4 で通過。

## 修正した課題（poc/src/*.mts。生成物.mjsはbuild:tsで再生成）

1. probe: IPリテラルを素通しせず分類条件で検証、own-hostの構文・IPリテラル拒否（遅延解決を維持）、ownの既定ポート強制、タイムアウト範囲検証、URL補間前のホスト文字検証。
2. web-audit-routes: CRM POSTへのOrigin検証必須化とContent-Type application/json必須化（全POST 403の回帰をテストヘルパー追随で吸収）、XFF信頼をloopbackソケット時に限定、同意ストア候補を型どおり3メソッド必須に、永続化・キュー失敗の汎用ログ、HTML/静的JSへのnosniff、CSVの数式注入無害化とCRクォート、復元レポートの構造検証。
3. web-consent-store: ロック奪い直し直前の dev/ino/mtime 再確認（TOCTOU窓の縮小）。
4. web-db: 初期化失敗時の接続close、破損と空きの区別、拒否ログの不正JSONで例外（挿入なし）、新規DBファイルの0600化。
5. exec: spawn同期例外・標準ストリーム取得不能時の子／ストリーム後始末、finished拒否をstreamErrorに記録、floating promiseのlint違反をcatchで是正。
6. web-dns/web-mail: abortリスナーの名前付き保持とfinally除去。
7. html/web-assets/web-js-analysis: 重複デコードと秘密キー伏せを leaf モジュールへ集約しcanonical export化。
8. web-report: linkのhttps許可リスト化（不正スキームはテキスト化）、tableセル既定エスケープ。
9. evaluate: DNS未照会（undefined）を「設定なし(C)」ではなく未確認へ（DMARC/SPF/DKIM）。
10. normalize/common: 未知の確度ラベルを「推定」から「未確認」へ。
11. kev: JSON.parseのラップ、本文16MiB上限つきストリーミング読み取り、実fetch Response互換の型拡張。
12. modes: HTTP Observatory参照の pass を厳格な `=== true` 判定に、testssl引数を検証済みビルダーへ統一。
13. 新規回帰テスト `poc/test/allfix-regression.test.mjs`（6件）で上記の判定不能寄せ・入力検証強化を固定。

## 整理した文書・コード

- 履歴文書3件（REPORT_DESIGN.md、LEDGER-487-REFRESH-20261214.md、UNVERIFIED50-TRIAGE-20261214.md）を `docs/history/` へ移動（git mv、履歴は保持）。現行文書の参照を更新。`docs/goal-2026-12-14/` 内の当時記録は履歴として未変更。
- READMEに課題／対象ユーザー／差別化／アーキテクチャ概要を追加し、Node版数表記を22へ是正。ルート `.nvmrc` を新規追加。
- `docs/generated/` を生成器で再生成（手編集なし）。
- コード削除は行っていない。重複実装の到達不能コピーは棚卸し済みだが、削除は波及検証を要するため未実施。

## 未解決・残存リスク

- 仕様判断待ち（勝手に変更していない）: 未知severityの既定 info、証明書null→D、CLI SPF/DKIM最小検査→S、未指定confidence既定、mergeFindings の確度不一致→推定。
- 構造的負債: 到達不能13ファイル（6943行、重複実装を含む）、1700行超モジュール群、god factory、動的importの依存グラフ盲点、カバレッジ分母からbin/tools除外、mutation対象4ファイルのみ。
- 供給網・ライセンス: `npm audit` moderate 4件（開発依存）。リポジトリ全体SBOMはCIゲートなし（CycloneDX 1.5、339 componentsを手動生成で確認、GPL系はnpm依存になし）。vendored GPL/MPL/CC-BY等の配布義務は法務未確認。
- ネットワーク残存: フィード取得面（kev は上限追加済みだが固定IP接続なし）、同意ロックの残存TOCTOU窓、DB作成直後のumask窓、IPv6非公開表なし（IPv4限定のため現状は安全）。
- 未検証: 実サイト診断精度、Docker（ci:local）でのクリーン環境確認、性能の前後比較（p50/p95等）、OSS同一条件ベンチ。

## 第三者による再現手順

```
cd poc && nvm use        # ルート .nvmrc / poc/.nvmrc = 22
npm run build:ts && npm run typecheck && npm run check:drift && npm test
node poc/tools/bench-synth/run-loopback.mjs
node poc/tools/bench-synth/run-assets.mjs
npm run lint && npm run check:deps && npm run check:imports
```

## コミット

本セッションではコミットを作成していない（レビュー用に作業ツリーに留置）。履歴移動のみ git mv でステージ済み。コミット分割はレビュー後に行うこと。
