# Trivy 条件付きランナー（lab 用）

`trivy-runner.mjs` は、Trivy を **依存関係スキャン用途で条件付き実行する**ためのラボ用ランナーです。
通常の CI や本番運用に組み込むものではなく、「ローカル検証ディレクトリ内の lockfile だけを、
明示した条件でスキャンし、結果を既存の正規化器へ渡す」ための安全側の受け口です。

## 位置づけ

- 対象はプロセスが引数で受け取る **許可ルート配下の lockfile / マニフェストのみ**です。
  既定の許可ルートは `poc/`（このファイルから見て `tools/lab/../../`）です。
- イメージスキャン、サーバーモード、レジストリ取得は **提供しません**。
- Trivy 未導入の環境では「未導入」として正常終了します。代替スキャンはしません。
- DB のダウンロードは自動実行しません。鮮度チェックは「所在と最終更新の報告」のみです。

## 導入条件（実スキャンを始める前に運用者が確認すること）

このランナーは Trivy 本体も脆弱性 DB も自動で取得しません。実スキャンには次の準備が別途必要です。

| 項目 | 条件 | 備考 |
| --- | --- | --- |
| Trivy 本体 | 運用者がバイナリを導入済みであること（`trivy` が PATH 上にあること） | 未導入時は `not-installed` で正常終了します |
| 脆弱性 DB | 運用者が手動で DB を取得し、キャッシュに配置済みであること | ランナーは `--skip-db-update` で取得を抑止します |
| ディスク容量 | DB とキャッシュの置き場所に空きがあること | DB は **数百 MB 規模のダウンロード、展開で GB 級になり得る**大きさです。版によって変わるため、取得前に空き容量を確認してください |
| ネットワーク | DB 取得時だけ外部通信が許可されること | スキャン自体はキャッシュ済み DB で行います（取得は運用者の手動操作） |
| 実行範囲 | 許可ルート配下の検証用ディレクトリであること | 任意パス・任意ホストはゲートで拒否されます |

DB が無い／古い場合は、ランナーの結果にある `dbFreshness`（所在・最終更新・`fresh`／`stale`／`missing`）を見て、
必要なら運用者が手動で DB を取得し直してください。ランナーが勝手に取りに行くことはありません。

## ゲート（拒否条件）

次のものは実行前に拒否され（ライブラリでは `TrivyGateError`、CLI では終了コード `2`）、フェイク実行でも実バイナリでもスキャンは行われません。

- 許可ルート外のパス、`..` を含むパス、symlink 経由でルート外を指すパス
- URL・ホスト・レジストリ／イメージ名（例: `https://…`、`docker.io/library/alpine:latest`）
- `-` で始まる対象（フラグ注入の防止）、未知の CLI フラグ、位置引数（`image` 等の動詞）
- allowlist 外のファイル（lockfile とマニフェストのみ許可）
- 許可ルート外への出力ファイル（`.json` のみ、許可ルート配下のみ）
- 許可ルート配下でも既定キャッシュ配下でもない `--cache-dir`
- `trivy` 以外の実行バイナリ名

allowlist のファイル名は `LOCKFILE_BASENAMES` / `MANIFEST_BASENAMES` を参照してください
（例: `package-lock.json`, `yarn.lock`, `pnpm-lock.yaml`, `composer.lock`, `poetry.lock`, `go.sum`, `Cargo.lock`, `Gemfile.lock`, `package.json`, `composer.json`, `pyproject.toml`, `go.mod` など）。

## 実行仕様

- **直列実行**: 同一プロセス内では同時に 1 件だけを実行します（モジュール内キュー）。
  複数プロセスを並行させる場合は、運用側で直列にしてください。
- **タイムアウト**: 既定 120 秒、上限 300 秒（`--timeout-ms` で 1000〜300000 の範囲で指定）。
  超過時は `status: 'timeout'` で返却します。
- **DB 鮮度**: 既定では報告のみでスキャンを続けます。止めたい場合は `--require-fresh-db`
  を付けます（`status: 'db-not-fresh'`、終了コード `4`）。鮮度の既定しきい値は 7 日で、
  `--max-db-age-hours` で変更できます。境界（ちょうどしきい値）は fresh 扱いです。
- **実行引数**: ランナーが組み立てます。依存関係（`--scanners vuln`）・JSON 形式に固定し、
  `--skip-db-update` と `--skip-policy-update` を付けるため、サーバー接続や DB ダウンロードは発生しません。

## 使い方

`poc/` から実行します。対象の相対パスは `--root`（既定は `poc/`）基準で解決されます。

```bash
# DB の所在と鮮度だけを報告する（ダウンロードはしない）
node tools/lab/trivy-runner.mjs --check-db

# lockfile をスキャンし、結果を poc/ 配下の JSON に保存する
node tools/lab/trivy-runner.mjs \
  --target package-lock.json \
  --output tools/lab/output/trivy-package-lock.json

# 深刻度とタイムアウトを指定する
node tools/lab/trivy-runner.mjs \
  --target sub/composer.lock \
  --severity HIGH,CRITICAL \
  --ignore-unfixed \
  --timeout-ms 60000
```

ライブラリとして使う場合:

```js
import { runTrivyScan } from './tools/lab/trivy-runner.mjs';
// import { normalizeTrivy } from './src/normalize/trivy.mjs'; // 既存の正規化器

const result = await runTrivyScan({
  targetPath: 'package-lock.json',   // 許可ルート基準の相対パス、またはルート配下の絶対パス
  outputPath: 'tools/lab/output/trivy-package-lock.json', // 任意。保存してパスも返る
});

if (result.status === 'scanned') {
  // result.trivyJson が Trivy の生 JSON。そのまま正規化器へ渡せる。
  // 正規化器がファイル前提の場合は result.outputPath を渡す。
  // normalizeTrivy(result.trivyJson);
} else if (result.status === 'not-installed') {
  // 未導入のため未実施。代替スキャンはしない。
}
// result.dbFreshness, result.args, result.durationMs も返却される。
```

## 結果ステータスと終了コード

| status | 終了コード | 意味 |
| --- | --- | --- |
| `scanned` | 0 | スキャン完了。`trivyJson`（生 JSON）と保存済みファイルが使える |
| `not-installed` | 0 | Trivy 未導入のため未実施（正常終了として扱う） |
| `db-not-fresh` | 4 | `--require-fresh-db` 指定時に DB が新鮮でないため停止 |
| `timeout` | 3 | 導入確認またはスキャンがタイムアウト |
| `error` | 3 | 実行失敗・出力の JSON 解釈失敗・保存失敗 |
| ゲート拒否（`rejected`） | 2 | 対象・出力先・キャッシュ先・引数が条件を満たさない |

## テスト

実スキャンは含みません。フェイク実行でゲート・引数構築・未導入動作・鮮度判定を検証します。

```bash
cd poc
node --test test/lab-trivy-runner.test.mjs
```

## 禁止事項

- 任意パス・任意ホスト・イメージ名を対象にすること
- ランナー経由で脆弱性 DB や Java DB を自動ダウンロードすること
- Trivy 未導入時に自前パーサなどの代替スキャンで代替すること
- 本番ディレクトリや本番ホストを対象にすること

## 制約

- 直列実行は同一プロセス内での保証です。複数プロセスの同時実行は運用で避けてください。
- バックスラッシュを含むパスは拒否します（POSIX 表記での指定を前提としています）。
- キャッシュ DB の候補は `cache/db/trivy.db`、`cache/trivy.db`、`cache/db/metadata.json` です。
  Trivy の版で配置が変わる場合は、報告される `dbPath`／`mtimeISO` を見て運用側で確認してください。

