# S2 JS・CVE・KEV・EOL 報告 r2

## 1. 確認したファイル

- 参照抽出と出力は `src/web-signals.mjs` と `src/web-report.mjs`。照合は `src/web-advisories.mjs`、`src/web-eol.mjs` と CLI の Retire.js 経路。
- ローカル出典記録は `data/kev/SOURCE.json` と `data/eol/SOURCE.json`。投影コマンドは `bin/project-web-advisories.mjs` と `bin/project-web-kev.mjs`。
- この棚卸しで追加したファイルは本報告。停止時点のソースの新規・変更の区別は記録未確認。

## 2. 実装と出典

- 公開 HTML の JS 参照から製品・版候補を抽出する。Retire.js とのバージョン照合は CVE 候補、KEV はカタログ掲載の有無、EOL は検出した製品の版に対するサポート期間の情報として扱う。
- 表示に使える構造化結果は `candidates: [{ component, version, cve }]`、`listed: [CVE ID]`、`matches: [{ name, version, state }]`。
- KEV の手元の CISA 原本の SHA-256 は `SOURCE.json` と一致した。EOL は jQuery・Vue・Bootstrap の取得元と投影時の SHA-256 が記録されている。元の API 応答が残っていないため、元データの再ハッシュは未確認。
- GitHub Advisory Database の保存済みライセンス文書では CC BY 4.0 を確認した。取り込み承認・出典表示、本番でのデータ提供条件は別途確認が必要。CISA と EOL についてもローカル出典記録と実際の再配布判断を区別する。

## 3. 検証

PoC ルートで `node --test test/web-{advisories-correlation,advisories-detection,eol,kev}.test.mjs test/evaluate-retire.test.mjs` を実行。50 件合格、失敗 0、スキップ 0、todo 0。KEV 原本は `shasum -a 256 data/kev/known_exploited_vulnerabilities.json` で照合した。

## 4. 棚卸し時点の残件

- 公開 HTML の観測結果と、CLI で既に許可範囲内で取得した JS の観測結果の構造化契約を統合し、Web・HTML・PDF の出力を検証する。
- Retire.js 投影コマンドが照合側で読める契約を生成できるか確認する。利用条件を確認できていないデータの追加取得・再配布と、上流データの鮮度の実測は保留。
- 静的参照だけの版・CVE は候補。JS 実体が観測されていない場合とカタログが不足・古い場合は、未確認を表示する。

## 5. 統合で確認する契約

既存の表示文字列を保持し、構造化項目を優先して読む。実体を確認していない参照を確定版として扱わない。営業向け出力への内部用 KEV 情報の混入は合成データで確認する。

## 6. 外部・本番への操作

保存済みデータ、ローカルの出典記録と合成フィクスチャを確認した。外部取得、ライブ診断、本番変更は実施していない。
