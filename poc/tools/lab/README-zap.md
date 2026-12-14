# ZAP JSON 取込ランナー（zap-runner.mjs）

OWASP ZAP が生成した JSON レポートを、検証して取り込むためのランナーです。

## 位置づけと制約

- ZAP 本体はメモリを多く使うため、2GB VPS での常駐運用には適しません。
  そのため本ランナーは **管理機で実行した ZAP の JSON レポートを取り込む用途に限定**します。
- 既定では ZAP 本体を起動しません。起動は **明示フラグ（`--launch-zap`）＋許可リストの
  両方を満たした場合のみ**で、既定は無効です。権限のない対象へのスキャンには使わないでください。
- 起動する場合も `shell` を経由せず `execFile` で引数を渡すため、シェルインジェクションの余地はありません。

## `poc/src/normalize/zap.mjs` について（重要）

**このワークツリーには `poc/src/normalize/zap.mjs` は存在しません**
（`poc/` ディレクトリ自体が新規作成です）。

そのため本ランナーは normalize を行わず、**標準的な ZAP JSON 形
（トップレベルの `site[].alerts[]`）を保持したまま検証のみを行い**、
検証済みのレポートをそのまま返却・保存します。

将来 `poc/src/normalize/zap.mjs` が配置された場合は、そのまま渡せるよう
`ingestZapJsonText` / `ingestZapReportFile` / `main` の `deps` に
`normalizeFn` の注入点を用意しています（未指定なら `normalized: null`）。

```js
import { ingestZapReportFile } from './zap-runner.mjs';
// normalize 側が用意されたら、例えば:
// import { normalizeZap } from '../../src/normalize/zap.mjs';
// const result = await ingestZapReportFile({
//   inputPath: 'report.json', allowlist: ['example.com'], normalizeFn: normalizeZap,
// });
// result.report      // 標準形のまま保持されたレポート
// result.normalized  // normalizeFn の返り値（未指定時は null）
// result.summary     // { hosts, siteCount, alertCount, sites }
```

本ランナーは存在しない normalize モジュールを import しません
（定数 `NORMALIZE_MODULE_PATH` は想定配置の記録のみです）。

## 取込前提条件

取り込めるのは、次の条件をすべて満たすレポートだけです。不正な入力は理由コード付きで拒否されます。

1. **由来**: 管理機上で ZAP（例: `zap-baseline.py -t <url> -J report.json`）が生成した JSON であること。
2. **JSON の形**: パース可能な JSON で、トップレベルに配列 `site` があり、
   各 `site` 要素が `@name`（http/https URL）または `@host` と配列 `alerts` を持つこと。
   `@name` と `@host` の両方がある場合はホストが一致すること。
3. **alert の形**: 各 alert が `alert`（名前）または `pluginId` を持ち、
   `riskcode` がある場合は `0`〜`3`、`uri` / `instances[].uri` がある場合は
   解釈可能な http/https URL であること。
4. **許可リスト**: 対象ホスト（site のホストに加え、alert の `uri` 等のホストも含む）が
   すべて `--allow-host` で指定した許可リスト内であること。
   - 許可リスト未指定（空）の場合は fail-closed で **全対象を拒否**します。
   - `*.example.com` はサブドメインのみに一致し、apex の `example.com` には一致しません。
   - 単独 `*` や `*.com` のような広すぎる指定、スキーム・ポート付きの指定は拒否します。
5. **対象プロトコル**: http / https のみ（ftp 等は拒否します）。

## 使い方

### 取込モード（既定。管理機で生成した JSON を検証して取り込む）

```bash
node zap-runner.mjs --input report.json --allow-host example.com
node zap-runner.mjs --input report.json --allow-host example.com,staging.example.com --output ingested.json
```

- `--output` を付けた場合のみ、検証済みレポート（元の形のまま）をそのパスへ保存します。
- 標準出力にはサマリ JSON（`ok` / `mode` / `hosts` / `siteCount` / `alertCount` / `writtenPath`）を1行で出します。

### 起動モード（明示フラグ＋許可リストの裏のみ。既定無効）

```bash
node zap-runner.mjs --launch-zap --target http://127.0.0.1:18080/ \
  --allow-host 127.0.0.1 --output report.json --zap-script zap-baseline.py
```

- `--launch-zap` が無い場合は起動しません（`launch_disabled`）。
- 対象ホストが許可リスト外の場合は起動せずに拒否します（`host_not_allowed`）。
- 起動対象は loopback（`127.0.0.1` / `localhost` / `::1`）だけです。許可リスト内でも非 loopback は拒否し（`non_loopback_host`）、資格情報付き URL も拒否します（`invalid_url`）。この制限は取込モードにはかかりません。
- 起動するスクリプトは既定では次の順序で解決します（`resolveZapScript`）:
  1. `--zap-script` の明示指定
  2. `zap.sh`（既定 `/Applications/ZAP.app/Contents/Java/zap.sh`）のあるディレクトリの
     本物の `zap-baseline.py`
  3. 同梱ラッパー `zap-baseline-wrapper.py`（`-t` / `-J` を
     `zap.sh -cmd -quickurl` / `-quickout` へ写像する loopback 専用ラッパー）

  どれも見つからない場合は `zap_script_not_found` で起動せずに拒否します（fail-closed）。
  ラッパーは loopback（`127.0.0.1` / `localhost` / `::1`）以外の対象を終了コード 2 で
  拒否します。本物の `zap-baseline.py` 経由でも、ランナーの起動ゲート
  （許可リスト＋loopback のみ）が先に対象を拒否するため、どちらの経路でも
  非 loopback 対象は起動できません。
  ラッパーの `JAVA_HOME` は環境変数 `JAVA_HOME`、なければ
  `/opt/homebrew/opt/openjdk@17/libexec/openjdk.jdk/Contents/Home` を使います。
- 起動後、生成されたレポートを同じ許可リストで検証してからサマリを出します。
- ZAP の常駐運用ではなく、管理機での実行が前提です。このモードは必要な場合の
  明示的な起動手段としてのみ使ってください。

### オプション一覧

| オプション | 説明 |
| --- | --- |
| `--input <path>` | 取込元の ZAP JSON（取込モードで必須） |
| `--output <path>` | 取込先パス（取込時）／レポート生成先（起動時・必須） |
| `--allow-host <host>` | 許可ホスト。カンマ区切り・繰り返し可。`*.example.com` 可。未指定なら全拒否 |
| `--launch-zap` | ZAP 起動の明示許可（既定無効） |
| `--target <url>` | 起動モードの対象 URL（http/https、loopback かつ許可ホスト内のみ） |
| `--zap-script <path>` | 起動する ZAP スクリプト（既定: `zap.sh` 隣接の `zap-baseline.py`、なければ同梱ラッパー） |
| `--help`, `-h` | 使い方を表示 |

`--flag=value` 形式も使えます。不明なオプション・位置引数・値の欠けは拒否します。

## 終了コードとエラーコード

| 終了コード | 意味 | 主なコード |
| --- | --- | --- |
| `0` | 成功 | — |
| `2` | 検証・ゲート・使い方の違反 | `invalid_json`, `missing_site`, `missing_alerts`, `invalid_url`, `invalid_url_protocol`, `site_host_mismatch`, `host_not_allowed`, `allowlist_empty`, `launch_disabled`, `non_loopback_host`, `usage`, `usage_unknown_option`, `usage_missing_value`, `usage_unexpected_argument` など |
| `1` | I/O・未導入などの実行エラー | `input_not_found`, `io_error`, `output_write_failed`, `zap_not_found`, `zap_script_not_found`, `zap_launch_failed` |

エラーは標準エラーに `error: <code>: <message>` 形式で出ます。

## ライブラリとしての使い方

純粋部（検証・引数構築・引数解析）は副作用なしで exported されており、
ファイル I/O とプロセス実行はいずれも注入できます。

- `validateZapReport(report, { allowlist })` — レポート検証とサマリ集計
- `ingestZapJsonText(text, { allowlist, normalizeFn })` — JSON 文字列の検証・取込
- `ingestZapReportFile({ inputPath, outputPath, allowlist, normalizeFn, readFileFn, writeFileFn })`
- `resolveZapScript({ zapScript, zapShPath, wrapperPath, existsFn })` — スクリプト解決（明示指定 > zap.sh 隣接の本物 > ラッパー。無ければ `zap_script_not_found`）
- `buildZapBaselineArgs({ targetUrl, outputPath, allowlist, allowLaunch })` — 起動引数構築（実行しない）
- `launchZapBaseline({ ..., execFileFn })` — ゲート付き起動（フェイク注入可）
- `checkZapAvailability({ zapScript, execFileFn })` — 未導入でも例外にせず `{ available: false, reason }` を返す
- `parseAllowlist(input)` / `isHostAllowed(host, allowlist)` / `assertHostAllowed(host, allowlist)` / `parseTargetUrl(url)`
- `parseArgs(argv)` / `main(argv, deps)` — CLI 本体（終了コードを返す）

## テスト

ZAP 実バイナリは実行せず、フェイク（`execFileFn` / `readFileFn` / `writeFileFn`）で検証します。

```bash
cd poc
node --test test/lab-zap-runner.test.mjs
```

カバー内容: 許可/拒否（ホスト・ワイルドカード・alert / instances の uri・空許可リストの fail-closed）、
検証失敗（不正 JSON・必須キー欠け・ホスト不一致・非 http(s)・不正な riskcode など）、
未導入動作（`zap_not_found` / `checkZapAvailability`）、
フラグなし起動の拒否とフェイク実行、引数解析、CLI の終了コード、
スクリプト解決の順序（明示指定 > zap.sh 隣接の本物 > ラッパー）と解決失敗時の fail-closed、
ラッパーの非 loopback 拒否と `-quickurl` / `-quickout` 写像（偽 `zap.sh` で検証し実スキャンはしない）。

## 注意事項

- レポート JSON は信頼せず、必ず本検証を通してから後続処理へ渡してください。
- 許可リストはスキャン対象の許可証ではありません。対象へのスキャン権限は別途確認してください。
- 本ランナーはレポートの生成（スキャン）自体を目的とせず、生成済み JSON の取込検証が責務です。
