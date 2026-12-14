# THREAT-MODEL

本書は攻撃者・資産・境界の対応表である。セキュリティ上の正本は `SECURITY-POLICY.md` であり、コードと矛盾する場合はコード実物を優先する。各行は実在するファイルと関数に対応付け、コードで強制される条件と、条件付きの条件と、現在は保証されない条件を分ける。経路ごとの詳細な不変条件は `NETWORK-SAFETY.md`、`AUTHORIZATION.md`、`CONSENT-POLICY.md`、`SECRET-HANDLING.md` を正とする。

一般利用者向けに会員登録・ログインを求めない方針が2026-12-14に正式承認されています（[APPROVAL-REGISTRY](../operations/APPROVAL-REGISTRY.md)）。認証を前提とする記述はコード上の条件の説明として読み、一般公開面への反映状況はコード・配置の実物で確認してください。

## 攻撃者と入口

### 未認証のリモート利用者

- 入口は `poc/bin/portfolio.mjs` の `createPortfolioServer` である。`/healthz` を除くすべての経路は認証子の検証を通らなければ `401` で終わり、診断を実行できない。`/healthz` は GET と HEAD だけを受け付け、固定の平文を返すため、診断の実行には使えない。
- 認証を通過した利用者による診断の悪用は、同時実行数と受付間隔と保持件数で抑える。`poc/src/web-audit-routes.mjs` の `createAuditRoutes` は、実行中の診断がある間と前回開始から間隔を置く間は新しい診断を受け付けず、保持件数の上限を超えた場合も `429` を返す。保持記録は期限で掃除され、期限切れの結果は読めない。
- 残る範囲は運用上の前提である。認証済みの利用者が許可範囲内で診断を繰り返すこと自体は、上限の範囲では止められない。用途の認証はコードに無い。

### 悪意ある診断対象サーバ

- DNS を使った誘導は、名前を一度だけ解決して接続先アドレスを固定することで止める。公開診断は `poc/src/web-passive.mjs` の `resolvePublicAddress` が全結果を検査して先頭アドレスだけを返し、`requestRoot` がその固定アドレスへだけ接続する。CLI の読み取り経路は `poc/src/probe.mjs` の `resolvePinnedAddress` と `pinnedRequestOnce` が同じ固定方式を使う。詳細は `NETWORK-SAFETY.md` を参照する。
- リダイレクトを使った誘導は、転送先へ接続しないことで止める。公開診断の `redirectCheck` は `Location` の比較だけを行い（`poc/src/web-passive.mjs`）、CLI の `fetchPage` は同一ホスト内だけを上限付きで追従し別ホストへの転送を拒否する（`poc/src/probe.mjs`）。固定フィードの取得は `redirect: 'error'` を指定する（`NETWORK-SAFETY.md` の固定フィード節を参照する）。
- 応答内容による資源の浪費は、読み取り量と時間と件数の上限で抑える。公開診断は `poc/src/web-passive.mjs` の `createPinnedPageReader` と `createPinnedScriptReader` が取得量と取得時間の予算を持ち、超過を例外にする。ヘッダーサイズの上限も同モジュールの接続オプションで固定される。

### 侵害された Lab アプリケーションと Web-Check

- 外部ツールは配列引数で起動し、シェルを通さない。`poc/src/exec.mjs` の実行経路は `spawn(command, args)` の形で子を起こし、親環境から子へ継承する変数を `CHILD_ENV_KEYS` の列挙だけに限る。プロセスはグループ単位で止められるが、通信先そのものを固定する仕組みではない（同ファイルの冒頭コメントが、通信先の採取は標本であり網羅の証明ではないと明記する）。
- Web-Check はループバック宛先だけを受け付ける。`poc/src/web-check-bridge.mts` の `normalizeBaseUrl` はループバックでない宛先を `TypeError` で拒否し、実際の取得を行う `poc/bin/portfolio.mjs` の `webCheckFetchJson` はリダイレクトを拒否して認証情報を送らない。ただし侵害された Web-Check プロセス自体の内部通信はコードで止められず、この条件付きリスクは解消したとは主張しない。既定 OFF の扱いと緩和策の範囲は `docs/adr/ADR-002-web-check-default-off-bridge.md` を正とする。

### 設定ミスをする運用者

- 起動時の検証で落とす設定がある。診断設定があるのに Basic 認証でない場合は `createPortfolioServer` が例外を投げ、診断フォームの origin が完全一致でない場合と診断許可ホストの一覧が不正な場合は `createAuditRoutes` が例外を投げ、役割対応表が不正な場合は `parsePortfolioAuditRoles` が `TypeError` を投げる（いずれも `poc/bin/portfolio.mjs` と `poc/src/web-audit-routes.mjs`）。Cloud Run で公開検査を有効にする場合は、証明用秘密の長さの検査も起動時に行われる（`startPortfolio`）。
- 逆に、環境変数で意図的に広がる範囲がある。公開検査、公開検索、Web-Check は正確に文字列の `'1'` を設定したときだけ有効になり、未設定時は無効である（`loadPortfolioAuditSettings`）。これらの有効化は運用者の選択であり、コードは既定側に倒すだけで、誤って有効化された状態を検知する仕組みは無い。

## 資産と保護の対応

- 本番サービスの可用性は、資源上限と egress の境界に依存する。数値の正本は `docs/operations/INFRASTRUCTURE.md` の実行制限の節であり、本書に転記しない。egress の鎖の構成は `NETWORK-SAFETY.md` を参照する。
- 診断結果の機密性は所有者スコープで守る。結果の経路は記録の所有者と一致しない場合や期限切れの場合に `404` を返し（`createAuditRoutes`）、応答には `Cache-Control: private, no-store` を付ける（`createPortfolioServer` の `SECURITY_HEADERS`）。
- 同意台帳と拒否記録は、記録が供給された場合にだけ検証経路に入る。記録への完全性付与と検証は `poc/src/web-consent.mts` の `withIntegrity` と `parseConsentRecord` が行い、台帳の読み書きは `poc/src/web-consent-store.mts` の `createConsentStore` が担う。並行書込みでの取消しの復活など、現在は保証されない範囲は `CONSENT-POLICY.md` を正とし、本書はそれを仕様として固定しない。
- 秘密情報は環境ファイルに置き、コードや文書へ転記しない。置き場所の表は `docs/operations/INFRASTRUCTURE.md` を正とし、取り扱いの詳細は `SECRET-HANDLING.md` を参照する。
- 診断対象への不正アクセスをしないこと自体も資産である。公開診断は固定アドレスへの読み取りだけを行い、CLI は `poc/src/policy.mts` の `classifyTarget` と `assertModeAllowed` で対象の分類とモードの許可を固定し、能動的診断は検証環境の正確な一つの待ち受けだけを許可する。

## 既定 OFF と隔離の前提

- Web-Check は既定で無効である。`loadPortfolioAuditSettings` は環境変数が正確に `'1'` のときだけ設定のキーを作り、詳細モード以外では `poc/src/web-audit.mjs` の `webCheckBudgetForMode` がハンドラを空にする。リスクが残る前提での有効化条件は ADR-002 が正本である。
- Lab と本番の分離は実行時の分岐で強制される。能動的診断の対象の完全一致は `assertModeAllowed` が固定し、診断の入口では `poc/bin/diagnose.mjs` の `assertLabEnvironment` が待ち受けのアドレスと検証環境の版の応答を確認してからでないと実行しない。
- 一方で、隔離はホストとコンテナの境界にも依存する。Sakura の egress の鎖は `NETWORK-SAFETY.md` のとおりであり、Cloud Run 側の強制はツリーから確認できないため断定しない。ツリーに無い配置物の適用状態は `docs/operations/INFRASTRUCTURE.md` の要ホスト確認事項に従い、ホストで確認する。

## 照合の範囲

- 本書は `poc/bin/portfolio.mjs`、`poc/src/web-audit-routes.mjs`、`poc/src/web-passive.mjs`、`poc/src/probe.mjs`、`poc/src/exec.mjs`、`poc/src/web-check-bridge.mts`、`poc/src/web-audit.mjs`、`poc/src/policy.mts`、`poc/bin/diagnose.mjs`、`poc/src/web-consent.mts`、`poc/src/web-consent-store.mts` の実在する分岐を照合したものである。
- 原簿側の識別子で本書の行を引く場合は `CODE-REVIEW-FINDINGS.json` を参照する。番号だけを根拠に本書の記述を変えない。
