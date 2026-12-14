# MODULE-RESPONSIBILITIES

正本は docs/generated/MODULE-MAP.json。本書は主要モジュールの手書き要約のみを置く (重複させない)。行数などの実測値は本書に転記しない。

- web-audit.mts: Web診断オーケストレーション (オプションファクトリ。肥大は R06-04)
- web-score.mts: 採点 + 表示モデル同居 (R06-08 で肥大指摘)。総合等級は分野最低値
- evaluate.mts: CLI簡易判定 (evaluateSite)。必須分野の未確認で判定不能
- web-passive.mts: 公開HTTP観測とピン固定取得
- web-signals.mts: ページ属性シグナルとCMS検出 (selectMarkup肥大 R06-05)
- modes.mts: CLIモード実行の束ね (Lab/tool実行、revocation含む)
- normalize/*: ツール出力→Finding正規化 (common基盤 + ツール別モジュール。一覧と実数は docs/generated/MODULE-MAP.json を参照)
- web-consent*.mts: 同意記録・台帳・監視 (詳細はdocs/security/CONSENT-POLICY.md)
- html.mts/render.mts/web-report.mts/web-ui.mts: 表示層 (REPORT-SPEC.md)
- target-lock.mts: 対象ロック (移行済み。正本は .mts、生成物 target-lock.mjs と対で配置。変更は .mts で行う)
