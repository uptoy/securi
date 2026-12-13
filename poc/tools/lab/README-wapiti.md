# Wapiti 条件付きランナー（lab 用）

Wapiti（GPL-2.0）は Web アプリケーション脆弱性スキャナーです。
本ランナーは Wapiti を**別プロセスとしてのみ条件付き実行**する薄いラッパーです。

## ライセンス上の分離方針

- Wapiti 本体は本リポジトリに**同梱しません**。ベンダリング・埋め込み・
  モジュールとしてのリンク・import・再配布はいずれも行いません。
- 本リポジトリが提供するのは「許可リスト検査、argv 構築、子プロセス起動、
  結果の受け渡し」を行う接着コード（`wapiti-runner.mjs`）だけです。
- Wapiti の導入・更新・削除は利用者自身の責任で行います。
  導入した Wapiti バイナリには GPL-2.0 が適用されます。配布形態で義務が
  生じる場合は利用者側でライセンス全文を確認してください。
- ランナーは Wapiti のソースコードや内部 API に依存しません。
  コマンドライン（argv）と JSON 出力ファイルだけに依存します。

## 導入条件

| 条件 | 内容 |
| --- | --- |
| バイナリ | 利用者が別途導入した `wapiti` が `PATH` 上にあること（未導入時は後述） |
| 対象 | loopback（`127.0.0.1` / `localhost` / `::1`）かつ許可リスト（`--allow-host`）に明示したホストのみ。既定値・環境変数による自動許可なし |
| 環境 | スキャン対象は自組織のラボ・検証環境に限ること。本番・第三者サイトへの無許可スキャン禁止 |
| 実行者 | スキャン対象について認可を持つ担当者。ワンショット実行のみ（常駐・定期実行はしない） |

未導入環境では、ランナーは例外を投げず `status: "not-installed"` を返して
正常終了します（終了コード 0）。**代替スキャンは行いません。**
未導入のまま成功を装う出力は出しません。

## 安全ゲート

1. **ホスト許可リスト（fail-closed）**
   - 対象 URL のホストが `--allow-host` に完全一致する場合のみ実行します。
   - 起動対象は loopback（`127.0.0.1` / `localhost` / `::1`）のみです。許可リストに
     名前があっても非 loopback 対象は拒否します（`NON_LOOPBACK_HOST`）。
   - リストが空の場合はすべて拒否します。
2. **攻撃的モジュールの既定無効化**
   - 既定は読み取り中心モジュールのみ有効です:
     `cookieflags, csp, ssl, wapp, http_headers, https_redirect, htp`
   - `xss`, `sql`, `exec`, `file`, `upload`, `ssrf`, `csrf`, `brute_login_form`,
     `all` など攻撃的・破壊的モジュールは、引数で明示しても拒否します
     （`FORBIDDEN_MODULE`）。読み取り中心リストにない未知モジュールも拒否します。
   - 攻撃レベル引き上げ（`--level 2` 等）、runner 所有引数
     （`-u` / `-o` / `-f` / `-m`）の再指定、`--`、シェルメタ文字を含む引数は拒否します。
   - 生成 argv は `--level 1 --scope url` を明示し、対象 URL 範囲に限定します。
3. **直列・タイムアウト・shell 禁止**
   - 実行はプロセス内で直列キューにより 1 件ずつ行います。並列スキャンはしません。
     プロセスを跨ぐ並列化は呼び出し側の責任とし、本ランナーでは推奨しません。
   - タイムアウト付きで実行します（既定 120 秒、`--timeout-ms` で 1 秒〜3600 秒の範囲で変更可）。
   - 子プロセスは argv 配列で起動し、`shell: false` を固定します。文字列連結による実行はしません。

## 使い方

```sh
# まず実行せず argv だけ確認する（推奨）
node poc/tools/lab/wapiti-runner.mjs \
  --url http://127.0.0.1:8080/ \
  --allow-host 127.0.0.1 \
  --dry-run

# lab 環境でのみ実行する
node poc/tools/lab/wapiti-runner.mjs \
  --url http://127.0.0.1:8080/ \
  --allow-host 127.0.0.1 \
  --output wapiti-report.json \
  --timeout-ms 180000
```

- `--allow-host` は繰り返し指定でき、カンマ区切りでも書けます。
- `--modules` は読み取り中心モジュールの部分集合だけを指定できます。
- 自由形式の引数パススルーは CLI では受け付けません（未知引数は拒否）。

## 終了コード

| コード | 意味 |
| --- | --- |
| 0 | `ok` / `not-installed` / `dry-run` |
| 2 | 許可リスト外ホスト、禁止モジュール、不正引数（ゲート違反。子プロセスは開始しません） |
| 1 | スキャン失敗（`failed`）またはタイムアウト（`timeout`） |

## 出力と正規化モジュールへの受け渡し

- 標準出力に結果 JSON（`tool`, `target`, `modules`, `argv`, `outputFile`, `status`, `data` 等）を 1 行で返します。
- `status: "ok"` のとき、`data` は Wapiti が書き出した JSON 出力ファイル
  （`--output` で指定したファイル）を解析したものです。
  これを `poc/src/normalize/wapiti.mjs` の正規化関数へそのまま渡せる形にしています。
- レポートファイルが欠落・解析不能でも `status` は `ok` のままとし、
  `data: null` と `reportError` に理由を残します。失敗を隠しません。
- ライブラリ利用時は `toNormalizeInput(result)` が成功時の `data` だけを取り出します。

## ライブラリとしての使い方

```js
import { runWapiti, toNormalizeInput } from './wapiti-runner.mjs';

const result = await runWapiti({
  targetUrl: 'http://127.0.0.1:8080/',
  allowlist: ['127.0.0.1'],
  outputFile: 'wapiti-report.json',
});

if (result.status === 'ok') {
  const raw = toNormalizeInput(result); // 正規化関数へ渡す入力
} else if (result.status === 'not-installed') {
  // 未導入として扱う。代替スキャンはしない。
}
```

検証エラー（許可リスト違反、禁止モジュールなど）は `WapitiRunnerError`
（`code` 付き）として投げられます。この場合は子プロセスを開始しません。
未導入・タイムアウト・一般失敗は投げず、`status` 付き結果で返します。

## テスト

Wapiti 実バイナリは実行しません。フェイク実行で検証します。

```sh
cd poc
node --test test/lab-wapiti-runner.test.mjs
```
