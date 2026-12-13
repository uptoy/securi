# Playwright 再生ランナー（隔離オフライン再生の枠組み）

`playwright-replay-runner.mjs` は、保存済みHTMLを隔離環境で再再生する工程の
「実行条件ゲート」と「結果収集の枠組み」だけを実装する。実ブラウザでの収集は
再生器（別工程）が担い、本ランナーはその出力JSONの検証・整形のみを行う。

## 前提

- 対象はローカル検証用HTMLファイルのみ。外部URLへの自動アクセスはしない。
- フォーム送信・認証操作は行わない（ポリシーとして固定し、緩和オプションも拒否する）。
- Playwright 未導入環境ではブラウザを起動せず、「未導入」として正常終了する。
- 本ランナー自体は実ブラウザを起動しない（起動は注入される `launcher` の責務）。

## ポリシー（固定）

| 項目 | 値 |
|---|---|
| `offlineOnly` | `true` |
| `allowExternalNetwork` | `false` |
| `allowFormSubmission` | `false` |
| `allowAuthentication` | `false` |
| `targetKind` | `local-html-file-only` |

## ゲート（引数検証）

- 対象は `.html` / `.htm` のローカルファイルだけを受ける。実在とファイルであることも確認する。
- `http:` / `https:` / `ws:` / `data:` / `javascript:` 等の外部URLと `//host/...` は拒否する（`file:` とWindowsの drive letter のみローカルとして扱う）。
- `--url`、`--allow-network`、`--online`、`--submit-forms`、`--auth`、`--login` は拒否する。
- 違反は `GateError`（`code` 付き）。CLIでは終了コード2で終了する。

## 収集項目（型）

再生器の出力JSONは次の形とし、本ランナーが検証・正規化して件数付きレポートにする。
未知フィールドは捨て、欠けた任意項目は既定値で補う。

| 項目 | 型の要点 |
|---|---|
| `requests[]` | 実行時リクエスト先の一覧。`url`（必須）、`method`（既定 `GET`）、`resourceType`、`status` |
| `dynamicAssets[]` | 動的読込アセット。`url`（必須）、`kind`（`script`/`style`/`image`/`font`/`fetch`/`other`）、`initiator` |
| `cookies[]` | Cookie属性。`name`（必須）、`value`、`domain`、`path`（既定 `/`）、`httpOnly`、`secure`、`sameSite` |
| `cspWarnings[]` | CSP警告。`directive`（必須）、`blockedUri`、`message`（必須）、`severity`（`info`/`warning`/`error`） |

## 使い方

```bash
# 導入有無とゲートだけ確認する（ブラウザは起動しない）
node playwright-replay-runner.mjs <local.html> --check

# 再生器の出力JSONを取り込んで検証・整形する
node playwright-replay-runner.mjs <local.html> --replay-json <result.json>

# データ源が無く Playwright 未導入なら、status: "not-installed" で正常終了する
node playwright-replay-runner.mjs <local.html>
```

プログラムから使う場合は `runReplay({ target, replayData })` /
`runReplay({ target, replayFile })` / `runReplay({ target, launcher, playwrightLoader })`
のいずれかでデータ源を渡す。導入検出（`detectPlaywright`）と起動（`launcher`）は
注入可能にし、テストではフェイクに差し替える（実ブラウザ起動なしで検証する）。

戻り値の `status` は `ok` / `not-installed` / `not-configured` のいずれか。
`not-installed` と `not-configured` は例外ではなく正常終了として返す。

## 導入条件（本作業では導入しない）

実際にブラウザ再生を行う環境では、再生工程側で次を用意する。

```bash
npm install -D playwright   # または @playwright/test
npx playwright install chromium
```

本ランナーは上記が無い環境でも、ゲート検証と再生JSONの取り込み・整形はそのまま使える。

## テスト

```bash
# poc/ から実行する（フェイク注入のみ・実ブラウザ起動なし）
node --test test/lab-playwright-runner.test.mjs
```
