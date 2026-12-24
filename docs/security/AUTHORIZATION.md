# AUTHORIZATION

本書は Web 入口の認証と認可の実効条件を、コードの分岐に対応付けて書く。正本は `SECURITY-POLICY.md` の認証・所有者スコープ・Origin の節であり、矛盾する場合はコード実物を優先する。本書の対象は `poc/bin/portfolio.mjs` と `poc/src/web-audit-routes.mjs` の経路である。一般利用者向けに会員登録・ログインを求めない方針が2026-12-14に正式承認されています（[APPROVAL-REGISTRY](../operations/APPROVAL-REGISTRY.md)）。本書の認証記述はコード上の切替機構の説明であり、一般公開面への反映状況はコード・配置の実物で確認してください。CLI の入口（`poc/bin/diagnose.mjs`）は Basic 認証の対象ではなく、対象の分類とモードの許可が境界であり、`poc/src/policy.mts` の `classifyTarget` と `assertModeAllowed` が正本である。

## 認証（コードで強制される）

- `/healthz` だけが認証前に処理される。`createPortfolioServer` はこの経路を認証子の検証より前に処理し、GET と HEAD だけを受け付けて固定の平文を返す。それ以外の経路は、認証子の検証で所有者が解決されなければ `401` で終わる。
- 認証方式は `createAuthenticator` が切り替える。`basic` は `createBasicAuthenticator` が資格情報ハッシュを検証し、`cloudflare` と `iap` はローカル JWKS で署名を検証する `validAccessToken` が所有者を解決する。`none` は公開モードで認証子の検証を行わず、所有者はクライアント Cookie から導く（後述）。未知の方式は起動時に例外になる。トークンを使う方式では、トークンは正確に1件でなければならない（`headersDistinct` の確認）。
- Basic の資格情報ハッシュは二つの形式を受ける。`parseBasicCredentialEntries` が JSON オブジェクト形式とカンマ区切り形式を同じ入口の一覧へ寄せ、`createBasicAuthenticator` が不正な形式、重複した利用者、件数の上限超過を起動時エラーにする。検証は `timingSafeEqual` で比較し、存在しない利用者に対してもダミーの比較を行う。scrypt の導出が混み合った場合は `AUTH_BUSY` を返し、サーバーは `503` を返す。

- Cloudflare 方式では issuer の形式が固定される。`createAuthenticator` は `*.cloudflareaccess.com` の形式でない issuer を拒否し、`validAccessToken` は `aud` の一致、`type`、`exp`、`iat`、`nbf` を検査する。JWKS は `readLocalFile` がシンボリックリンクを拒否して上限付きで読み、`loadKeys` が鍵の種別と用途と重複を検査する。
- IAP 方式では audience の形式が正規表現で固定される。`validAccessToken` は ES256 の検証に加えて、時計のずれの許容範囲とトークンの有効区間の長さを検査する。
- 診断設定がある場合は `basic` か `none`（公開モード）が必須である。`createPortfolioServer` は `auditSettings` があるのに認証方式がこの2つ以外であれば起動時に例外を投げる。認証方式の既定は `startPortfolio` の `cloudflare` であり、診断を有効にする構成では明示的に `basic` か `none` を選ぶ必要がある。`none` では同意台帳ストアが設定されていなければ起動時例外になる。

## 所有者スコープ（認可の実効部）

- 診断の記録は所有者に結び付く。`POST /diagnosis` の成功時に `jobs.set` される記録は認証で解決された所有者文字列を持ち、結果の経路（状態、報告書、再実行）は記録の所有者と一致しない場合、記録が存在しない場合、期限切れの場合（実行中の記録を除く）に HTML の `404` を返す（`createAuditRoutes` の結果経路の分岐）。他人の結果 ID で状態と報告書は読めない。
- 記録の保持には上限と期限がある。保持件数の上限を超えた受付は `429` になり、期限を過ぎた記録は受付時と実行後の掃除で除かれる。数値は `createAuditRoutes` の定数（`maxJobs`、`retentionMs`、`auditIntervalMs`）が正本であり、本書に転記しない。
- 静的な帳票の経路も認証後にだけ到達する。`createPortfolioServer` は認証子の検証を通過した後にしか帳票を返さず、未認証の利用者は帳票にも届かない。

## role は管理経路の認可に使われる

- 役割は解決され、管理経路の判定に使われる。`parsePortfolioAuditRoles` は `owner=role` の形式、`user`、`operator`、`admin` の集合、重複を検査し、不正な形式は起動時エラーにする。解決結果は設定の `roleByOwner` として渡され、`createAuditRoutes` は `resolveActorRole(owner, roleByOwner)` が `admin` と判定した場合だけ管理画面 `GET /admin`、集計 `GET /admin/statistics`（DB 有効時のみ）、CRM の `/admin/crm/*` を許可する。権限がない場合は 404 で終わる。それ以外の結果経路は role ではなく所有者一致で判定する。
- ポインタの訂正として明記する。`poc/bin/portfolio.mjs` のコメントは `web-audit-routes.mjs` の `ACTOR_ROLES` に触れているが、現行の `poc/src/web-audit-routes.mts` にその定数は無い。役割の集合の正本は `parsePortfolioAuditRoles` の `PORTFOLIO_ACTOR_ROLES` であり、判定は `resolveActorRole` が行う。

## CSRF 対策とセッションの不存在

- フォーム送信は Origin の完全一致を要求する。`acceptsFormOrigin` は Origin ヘッダーが正確に1件で、設定 origin と一致する場合だけを受け付け、検証用 origin を使う場合は host の組の一致も要求する。この検査は診断の受付（`POST /diagnosis`）と再実行（`POST /results/:id/run`）の両方に掛かり、失敗時は固定文言の `403` を返す。
- 設定 origin 自体も生成時に検証される。`createAuditRoutes` は origin が HTTPS（またはループバックの HTTP）で完全一致でなければ経路を作らず、検証用 origin は HTTPS でタグ付き Cloud Run の形式でなければ受け付けない。
- ログイン保持のためのセッションは発行しない。公開モードでは所有者識別用の Cookie `securi_client` を発行する。`ensureClientCookie`（`poc/src/web-audit-routes.mts`）が、トークン未提示の要求に対して無作為値と署名済み値を `Set-Cookie` で返し、その無作為値から導いた所有者をその要求の所有者にする。属性は `Path=/`、`HttpOnly`、`SameSite=Lax`、`Max-Age` 付きで、`Secure` は設定 origin が HTTPS のときだけ付く。Cookie を保存したクライアントだけが後続要求で同一所有者になり、`tokenOwnerOf` で導いた所有者文字列と記録の所有者が一致する場合だけ結果を読める。なお DNS 所有権証明の値 `securi=...`（`proofFor`）は検証画面が示す TXT レコードの値であり、ブラウザーへの Cookie 発行ではない。画面側の `poc/src/web-ui.mts` には `csrfField` と `csrfToken` の引数があるが、経路側の画面生成は `csrfToken` を渡さないため、隠しフィールドは出力されない。CSRF 対策の実効部は上記の Origin 一致である。

## 詳細診断の許可条件（経路の分岐）

- 登録ホストの経路では、対象は許可一覧のホストでなければならない。公開検査と公開検索の両方が無効な場合、受付は `validatePassiveTarget` で許可一覧への一致を要求する。詳細モードが登録ホストで受理されるのは、対象が `https://aigent-ace.com/` で許可一覧に含まれる場合だけである（`createAuditRoutes` の受付分岐にハードコードされた条件）。
- 公開検査の経路では、モードの語彙が固定される。フォームのモードは `FORM_MODES` の列挙に無ければ拒否され、`challenge` と `verified` は公開検査が無効な場合は利用できない。`challenge` では `proofFor` がホストと所有者の組に対する HMAC の証明値を発行して画面に表示し、`verified` の実行時は `hasProof` が DNS の TXT レコードを照合し、一致しなければ診断を失敗させる。証明の鍵は `proofSecret` が設定されなければプロセスごとに生成される一時値である。
- 公開検索の経路では、詳細モードと簡易モードが派生モードへ寄せられる。対象が自社ホストでない詳細は公開詳細として予算の部分集合で実行され、自社ホストの詳細は登録ホストの条件で実行される。モードの判定は `docs/specifications/DIAGNOSTIC-MODES.md` の語彙の区別と合わせて読む。
- 同意台帳は、台帳が設定された環境では Web 経路の許可条件に含まれる。`createAuditRoutes` は `consentStore` パラメータ（`poc/src/web-audit-routes.mts` の `CreateAuditRoutesOptions`）を受け取り、受付時に `loadByHost` で対象ホストの有効記録を確認し、実行時は `getById` の再読込ゲッターを診断へ渡す。拒否時は `appendDenial` で記録する。`poc/bin/portfolio.mjs` はゲート有効時に `buildConsentStore` のストアを診断設定へ渡す。ゲート無効な非公開配信ではキーを渡さず同意検証は走らないが、公開モード（`PORTFOLIO_AUTH=none`）ではストア未設定で起動時例外になるため、公開配信では同意検証が起動条件に含まれる。
- 環境変数の扱い: `PORTFOLIO_CONSENT=1` は台帳ファイル必須とし、`PORTFOLIO_CONSENT_FILE` の設定だけでもゲートは有効になる。明示的な無効化は `PORTFOLIO_CONSENT=0` のみである（`isConsentGateEnabled`、`CONSENT-POLICY.md`）。`buildConsentStore` は台帳ファイルが無ければ起動時エラーにし、構築直後に台帳を読み切って破損や権限の不正を起動時エラーにする。ただし本番ホストで有効化済みかどうかは未確認であり、本書では断定しない（確認手順と記入欄は [APPROVAL-REGISTRY](../operations/APPROVAL-REGISTRY.md) の「現在の正本」節）。コード上の経路は用意済みで、設定した環境でのみ許可条件に届く。
- チェックボックスはサーバー側の条件ではない。`poc/src/web-ui.mjs` の `targetForm` のチェックボックスには `name` 属性が無く、送信されずブラウザー内での必須入力としてだけ働く。受付側の `readTarget` は `url` と `mode` だけを読み、他のフォーム部品は同意の証拠として扱わない。DNS 証明の画面と再診断のフォームにはチェックボックス自体が無い。

## 運用規則（コードの強制ではない）

- 新しい経路を追加する場合は、認証を設定した配置では認証後に配置すること、所有者スコープを掛けること、フォーム送信には Origin 一致を掛けることの三点を前提にテストする。
- role による認可分岐を足す変更は、本書と `SECURITY-POLICY.md` の該当節の同時訂正を必要とする。解決されるだけの役割を、権限のように扱わない。

## 照合の範囲

- 本書は `poc/bin/portfolio.mts` の `createAuthenticator`、`createBasicAuthenticator`、`parseBasicCredentialEntries`、`validAccessToken`、`loadKeys`、`createPortfolioServer`、`startPortfolio`、`parsePortfolioAuditRoles`、`buildConsentStore`、`poc/src/web-audit-routes.mts` の `createAuditRoutes`、`acceptsFormOrigin`、`ensureClientCookie`、`tokenOwnerOf`、`clientTokenRandom`、`resolveActorRole`、`proofFor`、`hasProof`、`readTarget`、管理経路 `/admin`・`/admin/statistics`・`/admin/crm/*` の分岐、`poc/src/web-ui.mts` の `targetForm`、`csrfField` の実在する分岐を照合したものである。
