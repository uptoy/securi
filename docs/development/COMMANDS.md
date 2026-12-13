# COMMANDS (正表)

| コマンド (cwd=poc) | 意味 |
|---|---|
| npm run build:ts | .mts→同階層.mjs生成 (outDir=src) |
| npm run typecheck | tsc --noEmit (src/**/*.mtsのみ対象) |
| npm run check:drift | 生成物と.mtsのバイト一致検査 (exit1=diff, 2=build失敗) |
| npm test | drift + 全テスト (SECURI_OWN_HOST既定example.test) |
| node bin/check-ts-drift.mjs --help | driftゲートの使い方 |
| node poc/bin/gen-codemap.mjs (repo rootから) | docs/generated/ の4件 (FILE-INVENTORY.json / MODULE-MAP.json / API-SCHEMA.json / REQUIREMENTS-TRACEABILITY.json) を再生成 |

docs/generated/ の再生成手順:

1. コミット済みの poc/src を対象に行う。未コミットの .mts 移行ファイルを含むツリーで生成したJSONは、移行をコミットする前に残さない (生成JSONが未追跡ファイルを含み、チェックアウトしたツリーと食い違う原因になる)。
2. repo rootで `node poc/bin/gen-codemap.mjs` を実行する。生成器は4件すべてを書き出す。REQUIREMENTS-TRACEABILITY.json の写像も生成器内蔵の curated mapping が正本であり、生成元は存在する。
3. 実行後に `git diff -- docs/generated/` で差分を確認する。行数・件数の変化がコード変更と一致するかを見る。mapping path の WARNING が出た場合は、そのツリーで実在しないパスとして扱い、写像側のパスの誤りか未コミット移行かを切り分ける。
4. 写像 (コード対応や状態) を変える場合はJSONを手編集せず、poc/bin/gen-codemap.mjs の traceability mapping を編集してから再生成する。API-SCHEMA のルート表も同様に生成器側を編集する。

注意: diagnose系CLIに--helpは無い (`--help`は値としてエラー)。終了コード0は「問題なし」と限らないツールがある (D07-10)。
