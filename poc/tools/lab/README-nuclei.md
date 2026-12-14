# Nuclei 条件付きランナー（lab 用）

`poc/tools/lab/nuclei-runner.mjs` は、**許可済み／ローカル検証対象のみ**を条件に Nuclei を実行するランナーです。許可リストにないホストは即座に拒否し、テンプレートはタグ／ID で明示指定されたものだけを使い、実行は直列・タイムアウト付きです。Nuclei が未導入の環境では「未導入」として正常終了し、代替スキャンは行いません。

## 導入条件

実スキャンを行うには、次の2つが揃っている必要があります。どちらか一方でも欠ける場合は実行されません。

### 1. Nuclei バイナリ

- 公式配布物のいずれかで導入します（例: リリースバイナリの配置、`go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest`、または OS のパッケージマネージャ経由）。
- 配置場所の優先順位: `--binary <path>` > 環境変数 `NUCLEI_BIN` > `PATH` 上の `nuclei`。
- 導入確認は `nuclei -version` で行います。ランナー自体はバイナリを実行して存在確認をせず、ファイルの存在と実行権限だけを見ます。
- フラグ名（`-t`／`-templates`、`-disable-update-check` など）は Nuclei のバージョンで差異があるため、導入した版の `nuclei -h` で確認してください。

### 2. テンプレート配置

- テンプレートディレクトリは常に `-t <templatesDir>` として渡されます。既定値はリポジトリ内の `tools/nuclei-templates/http`（`DEFAULT_TEMPLATES_DIR`、`poc/src/modes.mjs` の `TOOLS.nucleiTemplates` と同じ配置）で、`--templates-dir <dir>` を指定した場合のみその値に置き換わります。
- テンプレート全件を自動更新するような使い方はしません（`-disable-update-check` を常時付与）。テンプレートの更新は手動で行い、版を固定してください。

## ゲート（許可判定）

- 対象が loopback（`127.0.0.1` / `localhost` / `::1`）で、かつ `--allow-host` の許可リストに**完全一致**する場合のみ実行します。許可リストにある非 loopback ホストも拒否します（`non-loopback-host`）。ワイルドカードや親ドメインからの包含（例: `example.com` の許可で `sub.example.com` を許可）はしません。
- 許可リストが空／未指定の場合はすべて拒否します。判定はホスト名のみで行い、ポートは問いません（許可リスト側もホスト名として正規化されます）。
- 複数対象を指定した場合、1つでも拒否されれば全体を実行しません（部分実行なし）。
- テンプレートは `--tag`／`--id` のいずれか一方以上が必須です。未指定なら拒否し、全テンプレート実行をデフォルトにはしません。`*` やパスを含むトークンも拒否します。
- タグ拒否リスト（`poc/src/modes.mjs` の `NUCLEI_EXCLUDED_TAGS` と同内容: `dos,fuzz,intrusive,brute-force,default-login,token-spray,oast,exposure,panel,ssrf,lfi,rce,file-upload`）は大文字小文字を区別せず拒否します。実行時には常に `-etags <拒否リスト>` と `-ni`（interactsh 無効化）を渡すため、ID 指定でも除外タグ付きテンプレートは選ばれません。
- パッシブテンプレートツリーはオプトインです。`--passive-tree dns|ssl|javascript`（繰り返し可、カンマ区切り可）または `--passive`（3 ツリーすべて）で `-passive` と追加の `-t <tools/nuclei-templates/<tree>>` が付きます。未指定時は従来どおり `http` サブセットのみです。`dns/ssl/javascript` 以外は拒否します。

### パッシブツリーの測定結果と N1 M1（2026-12-13、`securi-oss-audit-v2/NUCLEI-N1-SPIKE.md` §4/§6/§7.2）

- `dns`／`ssl`／`javascript` を modes 側の passive ツリーとして追加するのは **NO-GO** です。`ssl` ツリーに `-passive` を付けると実行時に 0 テンプレートとなり exit 1 で終了します（`-tl` の一覧には 39 件出ますが、実行時にすべて落ちます）。`javascript` ツリーは 138 件すべてがコード実行または除外タグ付きで、コード実行でないテンプレートは 0 件です。`dns` ツリーは loopback 対象に HTTP シグナルがありません。
- 本ランナーの `--passive-tree` は引き続きオプトインとして残しますが、上記の注意書き付きです。既定は `http` サブセットのみで、ツリーを足しても modes の passive にはしません。
- Lab 実行（`poc/src/modes.mjs` の `labToolArgs`）は `-tags` のタグ選択をそのままに `-eid <manifest>` を常時付けます（N1 M1）。マニフェストは `poc/tools/lab/manifests/nuclei-n1-tagged-fails-eid.txt`（480 id、GET-only フィルタ外の `tech`／`misconfig` テンプレート）で、パスはテンプレートツリーと同じ解決済み絶対パスで参照します。`nuclei -tl` の一覧検証では対象範囲が 1,524 → 1,044 件になります。`javascript:` 実行ブロックを持つ `cookies-without-httponly` と `cookies-without-secure` もこの除外に含まれるため、Lab 実行でテンプレートの JavaScript が実行されることはありません。
- M2（`-tags` を `-id` マニフェスト選択へ置き換えるプロファイル）は**未実装**です。将来課題であり、`cve`／`xss`／`sqli` 分の N0 マニフェストのレビューが前提になります。

## 使い方

まず `--dry-run` で実行計画（ゲート結果と引数）を確認してから実行します。

```sh
# 計画のみ（実行しない）
node poc/tools/lab/nuclei-runner.mjs --dry-run \
  --target http://127.0.0.1:8080/ --allow-host 127.0.0.1 \
  --id <template-id> --tag <template-tag>

# 実行（単一対象・JSONL 出力をファイルに保存）
node poc/tools/lab/nuclei-runner.mjs \
  --target http://127.0.0.1:8080/ --allow-host 127.0.0.1 \
  --id <template-id> --out poc/lab-nuclei-output.jsonl
```

- パッシブツリー込みの計画だけ確認する例: `node poc/tools/lab/nuclei-runner.mjs --dry-run --target http://127.0.0.1:8080/ --allow-host 127.0.0.1 --tag tech --passive-tree dns --passive-tree ssl`
- 複数対象は `--target` を繰り返し指定します。直列に1件ずつ実行し、タイムアウト／失敗で即停止します（残りは実行しません）。
- 既定値: 外側 exec タイムアウト 300 秒／対象（`--exec-timeout-ms`）、リクエスト毎タイムアウト（argv `-timeout`）10 秒（`--per-request-timeout-ms`）、レート制限 10 req/s、同時実行数 1（`-c 1`）。旧 `--timeout-ms` は外側 exec タイムアウトの別名として残ります（リクエスト毎には効きません。W5-02）。`--rate-limit` でも変更できます。

## 終了コードとステータス

| status | 終了コード | 意味 |
|---|---|---|
| `ok` | 0 | 実行完了し、出力を検証できた |
| `not-installed` | 0 | Nuclei 未導入のため実行しなかった（正常終了） |
| `dry-run` | 0 | 計画のみ表示した |
| `denied` | 2 | 許可リスト外（または対象なし）のため実行しなかった |
| `invalid` | 2 | テンプレート未指定など入力不正のため実行しなかった |
| `failed` / `timeout` / `invalid-output` | 1 | 実行失敗・タイムアウト・出力検証失敗 |

## 出力

- `--out <file>` 指定時は Nuclei の JSONL 出力がそのまま保存されます。標準出力には概要 JSON（status、ゲート結果、引数、レコード件数、検証エラー、および pass-through のレコード）が表示されます。
- レコードは一切加工せず保持するため、`poc/src/normalize/nuclei.mjs` の後段正規化（normalize）へそのまま渡せます。各レコードには少なくとも `template-id` と `host`／`matched-at` が必要で、欠けるレコードや JSON として不正な行は `errors` に報告され除外されます。
- `--normalize` を付けると、存在する場合に `poc/src/normalize/nuclei.mjs` を動的 import し、認識できるエクスポート（`normalizeNuclei` 等）があればレコードに適用して結果に含めます。存在しない場合はレコードをそのまま返します（ランナーは単体で動作します）。

## 禁止事項

- 非 loopback ホスト（許可リストにある場合でも）、本番環境、第三者の資産へのスキャン。
- 許可ゲートを迂回するためのホスト名の偽装、タグ／ID を指定しない全件実行。
- 未導入環境での代替スキャン（別のスキャナでの代用）。

## テスト

フェイク実行のみで検証します（実バイナリは実行しません）。

```sh
node --test test/lab-nuclei-runner.test.mjs
```
