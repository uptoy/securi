# SECRET-HANDLING

本書は秘密の置き場所と、出力面ごとの伏字化の対応を、コードの関数に対応付けて書く。正本は `SECURITY-POLICY.md` の秘密の扱いの節であり、矛盾する場合はコード実物を優先する。秘密の値をコードや文書へ転記しないことが前提であり、本書にも値を書かない。

## 置き場所と除外（コードと設定で強制される部分）

- 環境ファイルはツリーの外に置く。認証用の環境ファイルと egress 用の環境ファイルの置き場所の表は `docs/operations/INFRASTRUCTURE.md` が正本であり、本書はその場所を転記しない。`poc/deploy/sakura/egress.env.example` は雛形であり、値を置く場所ではない。
- リポジトリ側の除外は `.gitignore` が固定する。`.env` で始まる名前（サンプルと example を除く）と認証 env の固定名、`*.pem`、`*.key`、`*.p12`、`*.pfx` が除外され、vendored な例外だけが明示的に追跡される。除外されることはコミットされないことであり、既に履歴に入った値を消すことではない。
- 起動時に読まれる秘密は、文書ではなく設定として扱う。Basic 資格情報は平文のパスワードではなくハッシュの列を保持する形式であり（`poc/bin/portfolio.mjs` の `parseBasicCredentialEntries` と `createBasicAuthenticator` のコメントと検査）、DNS 証明の HMAC の素材と同意記録の完全性の鍵も環境から渡される（`poc/src/web-audit-routes.mjs` の `proofFor`、`poc/src/web-consent.mts` の鍵解決）。鍵が得られない場合は検証側が拒否する方向に倒れる。

## コミット前の検査

- コミット前の検査は `.githooks/pre-commit` が `scripts/check-secrets.sh` を呼ぶ形である。検査はステージ済みの追加行だけを走査し、秘密鍵ブロック、クラウドや API のトークンの形式、ローカルの個人パス、公開 IPv4、資格情報の変数名と値の形式に一致すればブロックする。探索の対象から外れるパスと、検査を意図的に外す行の印はスクリプト自体が正本である。
- 命中した断片は表示しない。スクリプトは一致したパターンと対象ファイルだけを表示し、一致した文字列そのものは出力しない（末尾のコメントが意図を明記する）。したがってブロックは、値を端末やログに残さずに止める。
- 留保として明記する。この検査はステージ済みの追加行だけが対象であり、既存ファイルの書き換えや履歴の浄化を行うものではない。フックを有効にする設定自体はこのツリーに自動化が無く、運用側の設定に依存するため、常時有効であると本書では主張しない。

## 出力面ごとの伏字化（使い分け）

- 資産本文の面は `maskSecrets` を使う。`poc/src/web-assets.mts` の `maskSecrets` は資産本文に対して、秘密鍵ブロック全体、Authorization の値、秘密らしいキーワードへの代入、Bearer 形式、JWT、既知のトークン形式、URL の資格情報パラメータを置き換え、マスクした箇所数を返す。実際の呼び出しは同ファイルの資産取得の経路であり、マスク結果と件数だけが結果へ残る。
- 断片の面は `maskSecretValues` を使う。`poc/src/web-js-analysis.mts` の `maskSecretValues` は、秘密鍵ブロックを長さ付きの伏字へ置き換え、既知の秘密の形式と代入の形を走査して伏せる。呼び出し箇所は同ファイルの断片の記録と、`poc/src/web-asset-checks.mts` の危険な API 候補の断片である。
- Lab 結果の面は `redactSecrets` を使う。`poc/src/web-lab-result.mts` の `redactSecrets` はツール結果の文字列から代入の形、Bearer 形式、既知のトークン形式、`AKIA` 形式と秘密鍵の見出しを置き換える。検出の側の `containsSecretLike` が混入の判定に使われる。ここでの秘密鍵の扱いは見出し行だけの置換であり、本文までを伏せる実装ではない。
- URL の表示の面は `redactUrl` を使う。`poc/src/policy.mts` の `redactUrl` は URL から認証情報・検索文字列・フラグメントを取り除き、解釈できない入力では内容を出さず固定の文言を返す。例外の文言と表示対象はこの関数を通す（`poc/src/probe.mjs` の `guard`、`poc/bin/diagnose.mjs` の表示対象）。
- 保存の面は `redactTargetUrl` を使う。`poc/src/web-history-sink.mts` の `redactTargetUrl` は記録用に対象 URL を origin とパスだけへ寄せ、クエリを伏字に置換してフラグメントを取り除き、壊れた URL や対象外の入力では `null` を返す。
- 子プロセスへの環境の継承は限定される。`poc/src/exec.mjs` は `CHILD_ENV_KEYS` に列挙された名前だけを親環境から継承し、呼び出し側が明示的に渡した環境を上乗せする。起動失敗の表示は詳細を出さない。`poc/bin/portfolio.mjs` のメインの分岐は、設定やファイルのエラーをそのまま表示せず固定の案内文だけを出力する。

## 強さの一様でない部分（既知の留保）

- 秘密鍵ブロックの扱いは面ごとに強さが違う。資産本文と断片の面では BEGIN から END までを一つの塊として伏せ、END が無ければ終端までを伏せる（`maskSecrets` の `maskPrivateKeyBlocks`、`maskSecretValues` の `findPrivateKeyBlocks`）。Lab 結果の面では見出しだけを置換する（`redactSecrets`）。旧来の「4 重実装」という数え方は現行ツリーの面の数とは一致しないため、本書は数ではなく面ごとの強さを正とする。原簿側の識別子で引く場合は `CODE-REVIEW-FINDINGS.json` を参照する。
- 新しい出力面を追加する場合は、既存の伏字化のうち最も広いものを前提にテストする。これは運用規則であり、コードが自動で強制する条件ではない。

## ログとエラー文

- 通信ログへ入力の URL をそのまま残さない。`poc/src/probe.mjs` の `logEntry` は HTTP の対象に `redactUrl` を適用し、コメントが秘密を含めないことを明記する。
- 経路の失敗は固定文言で返す。`poc/src/web-audit-routes.mjs` の受付と実行の分岐は例外の内容を表示せず固定の案内文を表示し、認証の失敗も固定の平文で返す（`poc/bin/portfolio.mjs`）。例外の原文をそのまま応答へ出すコードは、照合した範囲の経路に無い。

## 履歴についての留保

- 履歴に残るインフラ情報の扱いは `docs/operations/INFRASTRUCTURE.md` と原簿側の記録を正とする。本書は履歴に秘密が無いことを主張せず、コミット前の検査が将来の追加行を止める仕組みだけを述べる。履歴の書換えは別途承認を要する事項であり、本書の範囲外である。

## 照合の範囲

- 本書は `.gitignore`、`scripts/check-secrets.sh`、`.githooks/pre-commit`、`poc/src/web-assets.mts` の `maskSecrets` と `maskPrivateKeyBlocks`、`poc/src/web-js-analysis.mts` の `maskSecretValues` と `findPrivateKeyBlocks`、`poc/src/web-asset-checks.mts` の呼び出し、`poc/src/web-lab-result.mts` の `redactSecrets` と `containsSecretLike`、`poc/src/policy.mts` の `redactUrl`、`poc/src/web-history-sink.mts` の `redactTargetUrl`、`poc/src/exec.mjs` の `CHILD_ENV_KEYS`、`poc/src/probe.mjs` の `logEntry` と `guard`、`poc/bin/portfolio.mjs` の `createBasicAuthenticator` とメイン分岐、`poc/src/web-audit-routes.mjs` の `proofFor`、`poc/src/web-consent.mts` の鍵解決の実在する分岐を照合したものである。
