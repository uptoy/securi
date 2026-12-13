# Semgrep 条件付きランナー（PoC ラボ用）

## 1. 位置づけ

`semgrep-runner.mjs` は、Semgrep を「ローカル検証環境内の自前ルールのみ」で試すための条件付きランナーです。

- Semgrep 本体（バイナリ）とルールセットは**同梱しません**。外部ルールセットの自動取得も行いません。
- スキャン対象は、許可ルート（既定: `poc/tools/` 配下）内の検証用ソースに限定します。本番コードのスキャンはできません。
- Semgrep が未導入の環境では、エラーにせず「未導入」として正常終了します。代替スキャンは行いません。

導入の可否自体は未確定です。本書は、その判断に必要な材料をまとめたものです。

## 2. ライセンス上の注意点（未確定事項を含む）

> 本節は法的助言ではありません。導入前に必ず公式のライセンス文本と利用条件を確認してください。

### 未確定事項

| 項目 | 状態 | 確認方法 |
| --- | --- | --- |
| Semgrep エンジン本体のライセンス条件（バージョン・配布形態ごとの差異） | 未確定 | 公式リポジトリの LICENSE を確認する |
| Semgrep Registry のルールセット利用条件（`p/...` 等） | 未確定 | Registry の利用規約を確認する。本ランナーは取得自体を行わない |
| Pro / 有償機能（高度な taint 解析、ファイル間解析など）の条件 | 未確定 | 公式の提供条件・料金形態を確認する |
| 社内配布・CI 実行への利用可否 | 未確定 | 上記条件と社内規程の突き合わせ |

### 前提（本ランナーの設計）

- バイナリの同梱・再配布を行わないため、利用は各開発者のローカル環境に委ねます。
- 外部ルールセット（Registry の `p/` `r/` `a/` 記法、URL、`auto`）はゲートで拒否します。使用できるのは検証環境内に自前で置いたローカルルール（YAML）のみです。
- テレメトリ送信とバージョン確認は無効化します（`--metrics=off`、`--disable-version-check`、`SEMGREP_SEND_METRICS=off`）。子プロセス環境から `SEMGREP_APP_TOKEN` も除去し、Registry へのアクセスを防ぎます。

### 導入可否の判断材料

1. エンジン本体と Registry ルールのライセンス条件を一次情報で確認できるか
2. 自前ルールのみで、検証したい観点（例: `eval` 使用などの危険パターン検出）をカバーできるか
3. ルールの保守コスト（誤検出の調整、Semgrep 本体の更新追従）を誰が持つか
4. 既存の静的解析（PHPStan / PHPCS 等）と役割が重複しないか。重複する場合は Semgrep を導入する理由が残るか
5. オフライン実行（ネットワークなし）で要件を満たすか。本ランナーはオフライン前提です

## 3. ゲート仕様

対象パス・設定パス・出力パスはすべて許可ルート内にある場合のみ実行できます。

| 検証対象 | 規則 |
| --- | --- |
| `--target` | 1 件以上必須。許可ルート外は拒否 |
| `--config` | 1 件以上必須。ローカルパスのみ。URL、`p/` `r/` `a/` 記法、`auto` は拒否。許可ルート外は拒否 |
| `--output` | 指定時は許可ルート内のみ。未指定なら標準出力の JSON を返却 |
| シンボリックリンク | 実パスで判定するため、許可ルート内から外へ向くリンクは拒否 |
| `..` トラバーサル | 正規化後に判定するため、ルート外への脱出は拒否 |

許可ルートの既定は `poc/tools/` です。`--allowed-root` を繰り返し指定すると上書きできます。

## 4. 使い方

```sh
# 自前ルールで検証用サンプルをスキャンし、JSON を保存する
node poc/tools/lab/semgrep-runner.mjs \
  --target poc/tools/lab/samples/sample.php \
  --config poc/tools/lab/rules/local.yaml \
  --output poc/tools/lab/semgrep-result.json
```

- `--config` を省略した場合、`poc/tools/lab/rules/` が存在すればそれを使います。
- Semgrep が PATH に無い場合は `status: "not-installed"` を返し、終了コード 0 で終わります（未導入の確認は `command -v semgrep` でも可能です）。

### 終了コード

| コード | 意味 |
| --- | --- |
| 0 | スキャン完了（検出の有無によらない）、または Semgrep 未導入 |
| 2 | ゲート違反（対象・設定・出力パスが許可ルート外、外部ルール参照など）、または引数エラー |
| 3 | スキャン実行エラー、または出力 JSON の検証失敗 |

### 結果ステータス（`status` フィールド）

`ok` / `not-installed` / `rejected` / `invalid-output` / `error`

`ok` の場合は、保存された JSON と返却値（`findings`）に Semgrep の結果が含まれます。

## 5. テスト

実バイナリを使わず、フェイク実行系で純粋部（ゲート・引数構築・出力検証）を検証します。

```sh
cd poc
node --test test/lab-semgrep-runner.test.mjs
```

## 6. 制約・非対応

- 本番コード、WordPress テーマ本体、リポジトリ全体などのスキャンは意図的にできません。
- 外部ルールセットの取得・自動更新は行いません。ルールは検証環境内に人が置く前提です。
- CI への組み込みは未対応です。導入可否の判断後に別途設計します。

## 7. 導入状態（このホスト、2026-12-13 追記）

このホストでは Semgrep **1.189.0** を `poc/tools/semgrep-venv/`（Python **3.11.14**、約 330 MB、`.gitignore` 対象）に固定導入済みです。バイナリ自体は同梱されません（第 1 節の方針は不変）。

ランナーはコード変更なく、この venv を PATH に前置することで解決します（`findSemgrepExecutable()` の PATH 探索。明示指定の `--semgrep-path` が最優先）。

```sh
PATH="/Users/m1/Desktop/securi/poc/tools/semgrep-venv/bin:$PATH" \
  node poc/tools/lab/semgrep-runner.mjs \
  --target poc/tools/lab/samples/sample.php \
  --config poc/tools/lab/rules/local.yaml
```

venv が無い環境では従来どおり `status: "not-installed"` となります。再作成手順:

```sh
~/.local/bin/python3.11 -m venv /Users/m1/Desktop/securi/poc/tools/semgrep-venv
/Users/m1/Desktop/securi/poc/tools/semgrep-venv/bin/pip install 'semgrep==1.189.0'
```

検証済み（2026-12-13）: `eval` フィクスチャへの実スキャンで検出 1 件（`status: "ok"`）、`test/lab-semgrep-runner.test.mjs` は 25/25 合格。第 2 節のライセンス上の未確定事項は導入後も不変です。
