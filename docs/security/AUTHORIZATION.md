# AUTHORIZATION

- 認証: Basic/Cloudflare/IAP切替 (portfolio.mjs)。診断設定時はBasic必須。/healthzのみ認証前。
- 認可: 結果IDは所有者文字列にスコープされる (IDOR対策実装済み R08)。role (user/operator/admin) は解決されるが判定に使われない (R08-02) — 管理者専用APIは存在しないと前提する。
- セッション/Cookieなし。CSRF対策はOrigin完全一致のみ (R08-12)。
- 詳細診断の許可条件はmode+台帳+DNS証明の組合せ (API.md参照)。チェックボックス自己申告で記録が即時発行される点は既知の弱さ (R08-04/R09-07)。
