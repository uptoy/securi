# SETUP

前提: Node >=22 (poc/.nvmrc)。cwdは poc/。

```
cd poc && npm ci
SECURI_OWN_HOST=example.test npm test   # 単体実行も同形で環境変数を付ける
```

- clean checkout での再現は検証済みである（2026-12-14、clean clone から `npm ci` とテスト実行まで到達できることを確認。検証の記録は実施セッション側に保管）。手順: (1) clone する（生成物 `.mjs` は追跡対象のため同梱される）。(2) `cd poc && npm ci`。(3) `SECURI_OWN_HOST=example.test npm test`。型検査と drift のゲートは AGENTS.md の必須コマンド（`build:ts` / `typecheck` / `check:drift`）に従う。
- vendored再取得は tools/fetch-vendored.sh (root4はFETCH_ROOT4=1ゲート、tools4はtree検証済)。テストの実行にvendored実ツールの取得は不要である（下記 fake 設計）。実スキャンを行う場合だけ取得する。
- diagnose-shared (`poc/bin/diagnose-shared.mjs <新しい出力ディレクトリ>`) の必須環境変数: `SECURI_OWN_HOST`（自ホスト。未設定の場合は fail closed）と `PORTFOLIO_AUDIT_HOSTS`（自ホストを含むこと。未設定では診断設定が作られず起動エラー）。データ投影などの任意変数は [API.md](../specifications/API.md) の環境変数表を参照する（本書に転記しない）。
- Lab実ツール (nuclei/zap/trivy等) はPATH/固定パス依存。未導入でも単体テストはfakeで通る設計 (R20-04)。
