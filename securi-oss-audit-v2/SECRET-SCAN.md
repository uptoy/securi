# Securi secret-content scan — SECRET-SCAN

> **【履歴】** 本書は `securi-oss-audit-v2/` の時点記録（履歴コーパス）です。現行の主張は [docs/INDEX.md](../docs/INDEX.md) の正本で確認してください。承認状態は [APPROVAL-REGISTRY](../docs/operations/APPROVAL-REGISTRY.md)、インフラの数値は [INFRASTRUCTURE](../docs/operations/INFRASTRUCTURE.md) が正本です。本文の数値や主張は、記録された時点のものとして読んでください。

Read-only preparation scan. No files were edited, moved, or deleted by this scan
(`git init` was not run). The only file written is this report.
Date: 2026-12-13. Workspace: `<home>/Desktop/securi`.

**Redaction rule:** this report never prints a secret value. Each hit shows only
`file:line`, the pattern type, the class, the first 4 characters of the captured
value (`prefix4`, for private keys: first 4 chars of the key body), and the value
length. Context snippets are shown only for first-party hits, with the captured
value already masked to `prefix4***` at scan time.

## Verdict

- Candidate files scanned line-by-line: **19,552** (plus 3 oversized files checked
  with strong patterns only — see §1). Total pattern hits: **1050**.
- Automated first pass labelled 196 hits `REAL-SECRET`. Manual review of every
  automated REAL hit (masked context) reclassified all 196 — see overrides O1–O6 in §2.
- **Final candidate-zone result: REAL-SECRET = 0, TEST-FIXTURE = 795,
  PLACEHOLDER = 255.** No first-party hardcoded credential was found.
- First-party zone (root + `poc/` + `securi-oss-audit-v2/` + `tools/lab/`): 55 hits —
  48 TEST-FIXTURE (detector tests) + 7 PLACEHOLDER, 0 REAL-SECRET.
- Vendored zone: 995 hits, all upstream test/example/detection material, 0 REAL-SECRET after review.
- Excluded zone (`poc/out/`, gitignored): exactly **1** private-key file — the known
  item `poc/out/_a7/osslcheck/key.pem` (§5). Approval-gated deletion pending; not deleted.
- Provider-shaped tokens with **zero** hits in the candidate zone: AWS key ID, GitLab,
  Slack, Stripe (secret and publishable), Google API/OAuth, SendGrid, npm, age, Vault.

## 1. Inventory — what was (and was not) scanned

### .gitignore status

- **Root `.gitignore` EXISTS** (57 lines): OS/editor files, `.env*` (except
  `!.env.sample` / `!.env.example`), `*.pem`, `*.key`, `*.p12`, `*.pfx`, Python venvs
  and caches, `node_modules/`, `dist/`, `build/`, coverage, Trivy/Docker caches,
  `results/`, and `poc/out/`. Three tracked-fixture exceptions are already carved
  out (testssl CA bundles, retire.js TLS fixtures, Amazon RDS CA bundle).
- **`poc/.gitignore` does NOT exist.** Root rules still cover `poc/` (they already
  name `poc/cache/` and `poc/out/` explicitly).
- Eight nested upstream checkouts carry their own `.git`: `http-observatory/`,
  `retire.js/`, `web-check/`, `WhatWeb/`, `tools/nikto/`, `tools/testssl.sh/`,
  `tools/juice-shop/`, `tools/nuclei-templates/`. The root `.gitignore` already
  flags the open submodule-vs-vendor decision for these trees.

### Candidate files scanned (19,552 + 3 oversized)

Excluded from candidacy, per task + root `.gitignore`: `node_modules/`, `.git/`,
venvs (`.venv/`, `venv/`, `tools/httpobs-venv/`, `tools/wapiti-venv/`), any `out/`
directory, `poc/cache/`, `poc/demo/` (demo outputs: `report.html`, `report.pdf`),
`results/`, `dist/`, `build/`, `web-check/.astro/`, caches (`__pycache__/`,
`.cache/`, `.pytest_cache/`, `.mypy_cache/`, `.ruff_cache/`, `.trivy-cache/`,
`.nyc_output/`, `coverage/`), and binary suffixes (images, fonts, archives,
`.pdf`, `.map`, `*.min.js`). Files over 5 MB were skipped by the main pass
(3 files) and then checked with strong patterns only: all 13 strong patterns = 0 hits.

| Top-level tree | Files scanned | Zone |
|---|---:|---|
| (root files) | 5 | first-party |
| poc/ (excl. out/, cache/, demo/, node_modules/) | 405 | first-party |
| securi-oss-audit-v2/ | 48 | first-party |
| tools/lab/ | 4 | first-party |
| http-observatory/ | 82 | vendored (own .git) |
| retire.js/ | 196 | vendored (own .git) |
| web-check/ | 330 | vendored (own .git) |
| WhatWeb/ | 1,938 | vendored (own .git) |
| tools/ (nikto, testssl.sh, juice-shop, nuclei-templates, httpobs, retire) | 16,544 | vendored |
| **Total line-scanned** | **19,552** | 462 first-party + 19,090 vendored |

Oversized skips (strong-pattern check only, generic-assignment not run):

- `WhatWeb/plugins/IpToCountry.csv` (15,063,234 bytes, 212,090 lines) — 0 strong hits.
- `tools/nuclei-templates/http/technologies/wordpress/plugins/wordpress-plugin-detect.yaml`
  (10,079,081 bytes, 385,809 lines) — 0 strong hits. Residual gap: generic pattern not run.
- `http-observatory/httpobs/conf/hsts-preload.json` (25,986,230 bytes, 1,066,796 lines) — 0 strong hits.

### Excluded-zone sizes (not scanned line-by-line)

- `node_modules/` anywhere: 138,614 files (whole tree).
- `poc/out/`: 4,011 files. Secret-shaped files inside are inventoried in §5.
- `results/`: 2 files. `poc/demo/`: 2 files. `poc/cache/`: present, gitignored.
- Venv directories present: `http-observatory/venv/`, `tools/httpobs-venv/`, `tools/wapiti-venv/`.

## 2. Method and classification

Text files were read line-by-line and matched against grep-style patterns:

| # | Pattern | Meaning | Hits (final) |
|---|---|---|---:|
| 1 | `private-key-header` | PEM/OpenSSH/PGP private-key header line; prefix4 = first 4 chars of key body | 77 |
| 2 | `aws-access-key-id` | AKIA/ASIA + 16 chars | 0 |
| 3 | `github-token` | ghp_/gho_/ghs_/ghu_/ghr_ or github_pat_ | 1 |
| 4 | `gitlab-token` | glpat-… | 0 |
| 5 | `slack-token` | xox[baprs]-… | 0 |
| 6 | `stripe-secret-key` | sk_live/sk_test/rk_… | 0 |
| 7 | `stripe-publishable-key` | pk_live/pk_test/… (publishable, listed for completeness) | 0 |
| 8 | `google-api-key` | AIza… (39 chars) | 0 |
| 9 | `google-oauth-token` | ya29.… | 0 |
| 10 | `sendgrid-key` | SG.… | 0 |
| 11 | `npm-token` | npm_… | 0 |
| 12 | `age-secret-key` | AGE-SECRET-KEY-… | 0 |
| 13 | `vault-token` | hvs.… | 0 |
| 14 | `jwt` | eyJ….eyJ….… three-part JWT shape | 49 |
| 15 | `url-basic-auth` | scheme://user:password@host (password = captured value) | 141 |
| 16 | `bearer-token` | Authorization: Bearer … | 18 |
| 17 | `basic-auth-header` | Authorization: Basic base64 | 100 |
| 18 | `generic-assignment` | (api[_-]?key|secret|password|token|…) [: =] quoted literal | 664 |
| 19 | `env-value` | .env KEY=value lines (per-key pattern env-value:KEY) | 0 |

Classes:

- **REAL-SECRET** — plausible live credential in production-path code/config.
- **TEST-FIXTURE** — credential-shaped value confined to tests, fixtures, specs,
  lab/demo apps, upstream detection templates/payloads, or bundled advisory examples.
- **PLACEHOLDER** — obviously non-real value: env templates, docs examples,
  `your-…`/`xxxx`/template-variable references, parser prose, port-confusion examples.

Manual-review overrides applied to the automated pass (all 196 automated REAL hits):

| ID | Rule | Hits | Reason |
|---|---|---:|---|
| O1 | `poc/research/S7-report-r2.md:86` url-basic-auth → PLACEHOLDER | 1 | Prose example; captured `pass` is port `3000` in a host-matching discussion |
| O2 | `poc/src/modes.mjs:283` url-basic-auth → PLACEHOLDER | 1 | Code comment explaining the same port-confusion case |
| O3 | `poc/tools/bench-synth/vuln-assets/assets/app.js:3` generic → TEST-FIXTURE | 1 | Synthetic benchmark asset (`apiKey`, prefix4 `benc`, len 32) |
| O4 | `retire.js/repository/*.json` + `retire.js/chrome/**/service_worker.js` advisory `details:` hits → TEST-FIXTURE | 188 | Bundled vulnerability-DB copies (3 repo JSON files + 2 chrome bundles); example creds in Axios advisory text (`user:pass@…`, Basic examples, `token:` prose) |
| O5 | `retire.js/chrome/**/service_worker.js:1107,8561` generic → PLACEHOLDER | 4 | Minified parser error strings ("Unexpected token: …"), no credential |
| O6 | `retire.js/node/CHANGELOG.md:40` url-basic-auth → PLACEHOLDER | 1 | Docs example `user:pass@host:port` |

Limits: grep patterns only — no entropy scanning, no decoding of base64 blobs
beyond prefix4, binaries skipped, `*.min.js`/`*.map` skipped, generic pattern not
run on the 3 oversized files above. Encoded/obfuscated secrets would not be caught.

## 3. Results

### Counts by class and zone

| Zone | REAL-SECRET | TEST-FIXTURE | PLACEHOLDER | Total |
|---|---:|---:|---:|---:|
| firstparty | 0 | 48 | 7 | 55 |
| vendored | 0 | 747 | 248 | 995 |
| **Total** | **0** | **795** | **255** | **1050** |

### Counts by pattern and class

| Pattern | REAL-SECRET | TEST-FIXTURE | PLACEHOLDER |
|---|---:|---:|---:|
| `basic-auth-header` | 0 | 100 | 0 |
| `bearer-token` | 0 | 18 | 0 |
| `generic-assignment` | 0 | 414 | 250 |
| `github-token` | 0 | 1 | 0 |
| `jwt` | 0 | 49 | 0 |
| `private-key-header` | 0 | 77 | 0 |
| `url-basic-auth` | 0 | 136 | 5 |

### 3.1 First-party detail (all 55 hits)

All first-party hits sit in `poc/test/*` detector tests (fake `user:pass@…` URLs,
fake JWT/GitHub-token/private-key strings fed to the secret detectors), one
Synthetic bench asset (O3), and documentation examples. `poc/src/`, `poc/bin/`,
`poc/deploy/`, root docs, `securi-oss-audit-v2/`, and `tools/lab/` contain no
credential assignments (sole `poc/src/` hit is the O2 comment).

| file:line | pattern | class | prefix4 | len | masked context (truncated) |
|---|---|---|---|---:|---|
| `poc/research/A7-review.md:51` | `url-basic-auth` | PLACEHOLDER | `secr` | 6 | - 旧版は `https://user:secr***@[自社ドメイン]/` を own と判定した（RED で確認）。新版は refused で、理由は「認証情報を含む URL は扱いません」。結果オブジェクトにも値を残さない（テストで確認）。 |
| `poc/research/S7-report-r2.md:86` | `url-basic-auth` | PLACEHOLDER | `3000` | 4 | - `3000***.*` は、`http://127.0.0.1:30001/` と `http://127.0.0.1:3000@別ホスト/` にも一致していた。spider がこうしたリンクを見つけると、範囲外がコンテキストに入り得た。ポートの直後で区切るように直した。 |
| `poc/src/modes.mjs:283` | `url-basic-auth` | PLACEHOLDER | `3000` | 4 | // 「3000***.*」では http://127.0.0.1:30001/ や http://127.0.0.1:3000@別ホスト/ も一致してしまうため。 |
| `poc/test/S7-active-scope.test.mjs:68` | `url-basic-auth` | TEST-FIXTURE | `3000` | 4 | for (const url of ['http://127.0.0.1:3000***1/', 'http://127.0.0.1:3000@evil.example/', 'http://127.0.0.1:3000.evil.example/', |
| `poc/test/S7-web-security.test.mjs:247` | `url-basic-auth` | TEST-FIXTURE | `pass` | 4 | 'http://user:pass***@metadata.google.internal/', 'file:///etc/passwd', 'gopher://127.0.0.1:6379/_', 'javascript:alert(1)', '', |
| `poc/test/lab-nuclei-runner.test.mjs:66` | `url-basic-auth` | TEST-FIXTURE | `pass` | 4 | 'http://user:pass***@127.0.0.1:8080/', |
| `poc/test/lab-nuclei-runner.test.mjs:68` | `url-basic-auth` | TEST-FIXTURE | `pass` | 4 | 'https://user:pass***@example.com/', |
| `poc/test/lab-nuclei-runner.test.mjs:113` | `url-basic-auth` | TEST-FIXTURE | `pass` | 4 | const g = evaluateGate({ target: 'http://user:pass***@127.0.0.1:8080/', allowedHosts: ['127.0.0.1'] }); |
| `poc/test/lab-nuclei-runner.test.mjs:119` | `url-basic-auth` | TEST-FIXTURE | `pass` | 4 | assert.equal(evaluateGate({ target: 'http://127.0.0.1/', allowedHosts: ['http://user:pass***@127.0.0.1/'] }).allowed, false); |
| `poc/test/lab-nuclei-runner.test.mjs:189` | `url-basic-auth` | TEST-FIXTURE | `pass` | 4 | () => buildNucleiArgs({ target: 'http://user:pass***@127.0.0.1:8080/', tags: ['x'] }), |
| `poc/test/lab-nuclei-runner.test.mjs:462` | `url-basic-auth` | TEST-FIXTURE | `pass` | 4 | { ...base, target: 'http://user:pass***@127.0.0.1:8080/' }, |
| `poc/test/lab-nuclei-runner.test.mjs:536` | `url-basic-auth` | TEST-FIXTURE | `pass` | 4 | const r = await runCli(['--target', 'http://user:pass***@127.0.0.1:8080/', '--allow-host', '127.0.0.1', '--tag', 'wordpress']); |
| `poc/test/lab-wapiti-runner.test.mjs:70` | `url-basic-auth` | TEST-FIXTURE | `pass` | 4 | () => parseTargetUrl('http://user:pass***@lab.example.local/'), |
| `poc/test/normalize-semgrep.test.mjs:217` | `jwt` | TEST-FIXTURE | `eyJh` | 155 | const JWT = 'eyJh***'; |
| `poc/test/policy.test.mjs:92` | `url-basic-auth` | TEST-FIXTURE | `secr` | 6 | const withPassword = classifyTarget('https://user:secr***@[自社ドメイン]/'); |
| `poc/test/policy.test.mjs:136` | `url-basic-auth` | TEST-FIXTURE | `secr` | 6 | assert.equal(policy.redactUrl('https://user:secr***@[自社ドメイン]/x?y=1'), 'https://[自社ドメイン]/x'); |
| `poc/test/policy.test.mjs:137` | `url-basic-auth` | TEST-FIXTURE | `secr` | 6 | assert.doesNotMatch(policy.redactUrl('https://user:secr***@bad host/'), /secret/); |
| `poc/test/web-advisories-detection.test.mjs:129` | `url-basic-auth` | TEST-FIXTURE | `pass` | 4 | 'https://user:pass***@owner.example/jquery-1.2.3.js', |
| `poc/test/web-advisories-detection.test.mjs:181` | `url-basic-auth` | TEST-FIXTURE | `pass` | 4 | 'https://owner.example:8443/c.js', 'https://cdn.example/d.js', 'https://user:pass***@owner.example/e.js', |
| `poc/test/web-asset-checks.test.mjs:344` | `generic-assignment` | PLACEHOLDER | `${pl` | 14 | `const apiKey = "${pl***";`, |
| `poc/test/web-asset-reader.test.mjs:158` | `url-basic-auth` | TEST-FIXTURE | `secr` | 6 | assetRequest({ url: `https://user:secr***@${HOST}/app.js` }), |
| `poc/test/web-assets.test.mjs:174` | `generic-assignment` | TEST-FIXTURE | `sk-l` | 25 | 'const apiKey = "sk-l***";', |
| `poc/test/web-assets.test.mjs:175` | `generic-assignment` | TEST-FIXTURE | `hunt` | 13 | 'const password: "hunt***";', |
| `poc/test/web-assets.test.mjs:177` | `jwt` | TEST-FIXTURE | `eyJh` | 82 | "const jwt='eyJh***';", |
| `poc/test/web-assets.test.mjs:178` | `github-token` | TEST-FIXTURE | `ghp_` | 38 | "const gh='ghp_***';", |
| `poc/test/web-assets.test.mjs:179` | `private-key-header` | TEST-FIXTURE | `"lin` | 4 | (PEM header line in test string; body redacted) |
| `poc/test/web-assets.test.mjs:454` | `generic-assignment` | TEST-FIXTURE | `shou` | 15 | const body = 'const apiKey = "shou***";'; |
| `poc/test/web-audit.test.mjs:364` | `generic-assignment` | TEST-FIXTURE | `TOPS` | 17 | const secret = 'TOPS***'; |
| `poc/test/web-audit.test.mjs:370` | `generic-assignment` | PLACEHOLDER | `${se` | 9 | bodyText: `/*! jQuery v2.9.0 */\nconst api_key = "${se***";\neval(code);`, |
| `poc/test/web-detailed-response.test.mjs:87` | `url-basic-auth` | TEST-FIXTURE | `secr` | 6 | 'permissions-policy': 'camera=(src "https://name:secr***@example.com/path")', |
| `poc/test/web-dynamic.test.mjs:57` | `url-basic-auth` | TEST-FIXTURE | `secr` | 6 | '<script src="https://user:secr***@cdn.example/a.js"></script>', |
| `poc/test/web-dynamic.test.mjs:94` | `url-basic-auth` | TEST-FIXTURE | `pw` | 2 | const partial = inspect('<img src="https://a.example/x.png"><img src="https://user:pw***@b.example/y.png">')['external-domains']; |
| `poc/test/web-dynamic.test.mjs:242` | `url-basic-auth` | TEST-FIXTURE | `pw` | 2 | 'https://127.0.0.1:3000/', 'http://user:pw***@127.0.0.1:3000/', 'not a url', undefined]) { |
| `poc/test/web-dynamic.test.mjs:250` | `url-basic-auth` | TEST-FIXTURE | `pw` | 2 | ['wss://evil.example/socket', 'GET', 'origin-not-allowed'], ['http://user:pw***@127.0.0.1:3000/', 'GET', 'credentials'], |
| `poc/test/web-finding-dedup.test.mjs:95` | `url-basic-auth` | TEST-FIXTURE | `hunt` | 7 | "https://user:hunt***@example.com/login?password=hunter2&api_key=supersecret&next=%2Fhome", |
| `poc/test/web-finding-dedup.test.mjs:104` | `url-basic-auth` | TEST-FIXTURE | `hunt` | 7 | "https://user:hunt***@example.com/login?token=supersecret&password=hunter2", |
| `poc/test/web-history-sink.test.mjs:135` | `generic-assignment` | TEST-FIXTURE | `secr` | 12 | startEntry({ password: "secr***" }), |
| `poc/test/web-history-sink.test.mjs:179` | `url-basic-auth` | TEST-FIXTURE | `s3cr` | 11 | "https://user:s3cr***@example.com:8443/diag/run?token=abc123&key=xyz#frag-ment", |
| `poc/test/web-history-sink.test.mjs:218` | `url-basic-auth` | TEST-FIXTURE | `hunt` | 7 | reason: "refused https://admin:hunt***@example.com/x?session=zz9", |
| `poc/test/web-history-sink.test.mjs:258` | `url-basic-auth` | TEST-FIXTURE | `p4ss` | 4 | '"targetUrl":"https://user:p4ss***@example.com/a?token=zz9"}'; |
| `poc/test/web-js-analysis.test.mjs:71` | `generic-assignment` | TEST-FIXTURE | `TOPS` | 20 | const secret = "TOPS***"; |
| `poc/test/web-js-analysis.test.mjs:105` | `generic-assignment` | TEST-FIXTURE | `sk-l` | 28 | const secret = "sk-l***"; |
| `poc/test/web-js-analysis.test.mjs:107` | `generic-assignment` | PLACEHOLDER | `${se` | 9 | `const apiKey = "${se***";`, |
| `poc/test/web-js-analysis.test.mjs:108` | `generic-assignment` | PLACEHOLDER | `your` | 15 | 'const token = "your***";', |
| `poc/test/web-js-analysis.test.mjs:121` | `generic-assignment` | TEST-FIXTURE | `supe` | 22 | const masked = maskSecretValues('password: "supe***"'); |
| `poc/test/web-lab-result.test.mjs:191` | `private-key-header` | TEST-FIXTURE | `];` | 2 | (PEM header line in test string; body redacted) |
| `poc/test/web-passive.test.mjs:24` | `url-basic-auth` | TEST-FIXTURE | `pass` | 4 | 'https://name:pass***@owner.example', 'https://owner.example./', 'https://127.0.0.1/', |
| `poc/test/web-passive.test.mjs:215` | `url-basic-auth` | TEST-FIXTURE | `pass` | 8 | ['https://user:pass***@owner.example/', 'review'], |
| `poc/test/web-report-diff.test.mjs:161` | `generic-assignment` | TEST-FIXTURE | `SECR` | 24 | const secret = 'SECR***'; |
| `poc/test/web-report.test.mjs:429` | `url-basic-auth` | TEST-FIXTURE | `pass` | 4 | sourceUrl: ['https://evil.example/x', 'https://user:pass***@www.rfc-editor.org/rfc/rfc6797.html', 'https://www.rfc-editor.org/rfc/rfc6797.html'] }, |
| `poc/test/web-signals.test.mjs:12` | `url-basic-auth` | TEST-FIXTURE | `pass` | 8 | <img src="http://user:pass***@bad.example/photo"> |
| `poc/test/web-signals.test.mjs:68` | `url-basic-auth` | TEST-FIXTURE | `priv` | 16 | <script src="https://private-login:priv***@site.example/wp-content/plugins/private-plugin/app.js"></script> |
| `poc/test/web-signals.test.mjs:306` | `url-basic-auth` | TEST-FIXTURE | `pass` | 8 | const result = checksFor('<script src="http://fixture:pass***@hidden.example/app.js"></script>'); |
| `poc/test/web-signals.test.mjs:329` | `url-basic-auth` | TEST-FIXTURE | `pass` | 8 | <link rel="stylesheet" href="https://user:pass***@assets.example/secret.css"> |
| `poc/tools/bench-synth/vuln-assets/assets/app.js:3` | `generic-assignment` | TEST-FIXTURE | `benc` | 32 | const apiKey = "benc***"; |

### 3.2 Vendored detail (grouped; every hit is listed in Appendix A)

- **retire.js bundled advisory DB (O4):** 188 hits reclassified TEST-FIXTURE.
  Files: `retire.js/repository/jsrepository-v6-combined.json`,
  `jsrepository-master.json`, `jsrepository-v6.json`, and the two
  `retire.js/chrome/**/js/service_worker.js` bundles. The underlying strings are
  Axios prototype-pollution advisory texts: example URLs `user:pass***@…`
  (prefix4 `pass`), Basic examples (prefix4 `dXNl`/`YWRt`/`YXR0`), a
  `Bearer POLL***` prose token, and generic `token:`/`secret:` prose matches
  (prefixes `tok_`/`hunt`/`resp`/`prod`/`requ`/`Supe`/`vict`/`stol`/`exfi`).
  No provider-shaped token is present in these files.
- **Private-key headers (77):** nuclei detection regexes 17
  (`tools/nuclei-templates/file/js/js-analyse.yaml:79,84,89`,
  `http/global-matchers/secrets-patterns-*.yaml`, exposure/CVE matcher lines);
  nuclei payload keys 22 files `tools/nuclei-templates/helpers/payloads/cve-2023-34039-keys/id_rsa_vnera_keypair_*`
  (real RSA keys shipped upstream as CVE-2023-34039 exploit payloads, prefix4 `MIIE`);
  testssl test vectors 32 (`tools/testssl.sh/etc/tls_data.txt`, EC/RSA curve test keys);
  Juice Shop demo keys 3 lines (`tools/juice-shop/lib/insecurity.ts:21` prefix4 `inte`,
  `tools/juice-shop/terraform/networking.tf:171` + `infrastructure/terraform/networking.tf:171`
  prefix4 `life` — the well-known intentionally-vulnerable demo key);
  `retire.js/node/spec/fixtures/tls/test-key.pem:1` (prefix4 `MIIE`);
  poc detector tests 2 (`poc/test/web-assets.test.mjs:179`, `poc/test/web-lab-result.test.mjs:191`).
- **JWTs (49):** Juice Shop spec/e2e fixtures (9 lines, e.g.
  `tools/juice-shop/test/api/user.test.ts:280`), Juice Shop lab access-log tokens
  (`tools/juice-shop/logs/access.log.2026-12-12` — local lab `accessToken` values),
  nuclei probe JWTs incl. product default secrets (e.g.
  `tools/nuclei-templates/http/misconfiguration/genieacs-default-jwt.yaml:28`,
  `…/nacos-authentication-bypass.yaml:25`, `…/springblade-info-leak.yaml:28-30`),
  and 2 poc detector tests (`poc/test/web-assets.test.mjs:177`,
  `poc/test/normalize-semgrep.test.mjs:217`).
- **Basic/Bearer headers (118):** almost entirely nuclei default-login and CVE
  probe templates (e.g. `Authorization: Basic YWRt***` admin probes in
  `tools/nuclei-templates/http/default-logins/**` and CVE templates), plus testssl
  doc examples (`tools/testssl.sh/doc/testssl.1*:257` area, prefix4 `dGVz`) and the
  retire.js advisory bundles above. CVE-2026-110372 templates
  (`tools/nuclei-templates/http/cves/2026/CVE-2026-110372.yaml:8,46`) use the
  fixed public string `conn***` documented as a public site secret — public by design.
- **GitHub token (1):** `poc/test/web-assets.test.mjs:178` (prefix4 `ghp_`, len 38),
  detector-test fixture string. TEST-FIXTURE.
- **Generic assignments (vendored):** Juice Shop demo/test literals (237 hits),
  nuclei template payload fields (62+ in templates incl. `token:`/`password:` probes),
  retire.js advisory prose (105 incl. O4 flips). WhatWeb has exactly 1 hit
  (`WhatWeb/plugins/the-amazing-little-poll.rb:38` `generic-assignment` PLACEHOLDER prefix4 `([^` len 3).
- **http-observatory/ and web-check/ source:** 0 hits (web-check contributes only
  the placeholder `.env.sample` inventory in §4).

## 4. Secret-shaped files in the candidate zone

| Path | Kind (first line / filename) | Bytes | Class | Note |
|---|---|---:|---|---|
| `web-check/.env.sample` | env template, 7 keys lines 9–15 | — | PLACEHOLDER | All 7 values are `''` (empty): GOOGLE_CLOUD_API_KEY, TRANCO_USERNAME, TRANCO_API_KEY, CLOUDMERSIVE_API_KEY, SHODAN_API_KEY, GITHUB_TOKEN, CERTSPOTTER_TOKEN. No `.env` (real) file exists anywhere outside node_modules/.git |
| `retire.js/node/spec/fixtures/tls/test-key.pem` | PEM PRIVATE KEY, 28 lines | 1,704 | TEST-FIXTURE | Upstream TLS spec fixture; hit at line 1 prefix4 `MIIE` |
| `retire.js/node/spec/fixtures/tls/test-certificate.pem` | PEM CERTIFICATE, 19 lines | 1,155 | — (public cert) | Paired test certificate, not sensitive |
| `http-observatory/httpobs/conf/amazon-rds.pem` | PEM CERTIFICATE bundle, 1,080 lines | 65,484 | — (public CA bundle) | Root `.gitignore` exception line 26 |
| `tools/testssl.sh/etc/{Linux,Microsoft,Apple}.pem` | PEM CERTIFICATE bundles | 222,073 / 905,536 / 235,703 | — (public CA bundles) | Root `.gitignore` exception line 24 |
| `tools/testssl.sh/etc/Java.pem` | keystore listing text (PKCS12), 2,858 lines | 169,378 | — (public CA entries) | No PRIVATE KEY header inside |
| `tools/testssl.sh/etc/Mozilla.pem` | CA bundle w/ `##` header, 3,016 lines | 200,116 | — (public CA bundle) | No PRIVATE KEY header inside |
| `tools/juice-shop/ctf.key` | single-line token string, 1 line, prefix4 `TRwz` | 30 | TEST-FIXTURE | Upstream Juice Shop CTF flag key (no PEM header; caught by filename inventory only) |
| `tools/juice-shop/encryptionkeys/premium.key` | single-line demo key, 1 line, prefix4 `1337` | 50 | TEST-FIXTURE | Upstream Juice Shop premium encryption key (no PEM header) |
| `tools/nuclei-templates/helpers/payloads/cve-2023-34039-keys/id_rsa_vnera_keypair_*` (22 files) | PEM RSA PRIVATE KEY each, line 1 | — | TEST-FIXTURE | Upstream exploit-payload keys; real key material, vendored-only (see §6) |
| `tools/juice-shop/logs/access.log.2026-12-12` | lab access log | — | TEST-FIXTURE | Contains lab JWT `accessToken` values + port-confusion URL lines from local runs |

No `*.p12`/`*.pfx` files and no `id_rsa*`/`id_ed25519*` files exist in the candidate
zone outside the nuclei payload set above. No real `.env` file exists in the zone.

## 5. Excluded zone — known item (poc/out/)

`poc/out/` is gitignored (root `.gitignore` line 57) and was excluded from the
candidate scan. Filename/header inventory of secret-shaped files there:

- 12 `*.pem` files total; exactly **1** private-key header in the whole `poc/out/`
  tree (verified by header grep): the known item below. The other 11 are
  certificates / CRL responses / chains from local TLS checks.
- **`poc/out/_a7/osslcheck/key.pem`** — `-----BEGIN PRIVATE KEY-----`, 10 lines,
  570 bytes, body prefix4 `MIIB`. Class: **TEST-FIXTURE** (locally generated
  opensslcheck material). Paired `cert.pem` is a public `-----BEGIN CERTIFICATE-----`
  (14 lines, 806 bytes, body prefix4 `MIIC`); `err.txt` is 98 bytes.
- **Approval-gated deletion:** this test key/cert pair should be deleted on
  approval. This scan did **not** delete or modify it. Because `poc/out/` is
  gitignored, the pair cannot enter the first commit unless force-added.

## 6. Recommendations (no changes made by this scan)

1. Decide submodule-vs-vendor for the 8 nested checkouts before the first commit
   (already flagged in root `.gitignore`). If vendored as-is, any secret scanner
   will flag the upstream material in §3.2/§4 (nuclei payload RSA keys, default-login
   probes, Juice Shop demo key, retire.js advisory bundles). Prefer submodule or
   path-allowlist referencing this report.
2. On approval, delete `poc/out/_a7/osslcheck/` (key + cert). Until then it stays
   local-only under gitignored `poc/out/`; never force-add it.
3. Do not commit `tools/juice-shop/logs/` or `tools/lab/*.log` if those trees are
   ever vendored — the Juice Shop access log contains lab JWTs.
4. Keep the root `.gitignore` secret rules (`.env*`, `*.pem`, `*.key`, `*.p12`,
   `*.pfx`) as the commit gate. No first-party `.env`, key, or hardcoded credential
   was found, so no rotation is indicated for securi's own code.
5. Re-run this scan after the vendor/submodule decision, and add the 3 oversized
   files to the generic-pattern pass if full coverage is required.

## Appendix A — every hit (file:line, pattern, class, prefix4, length)

Values are never shown. `prefix4` = first 4 chars of captured value (key body for
private keys). Rows with `review` O1–O6 are the manual overrides from §2.

### WhatWeb/

| file:line | pattern | class | prefix4 | len |
|---|---|---|---|---:|
| `WhatWeb/plugins/the-amazing-little-poll.rb:38` | `generic-assignment` | PLACEHOLDER | `([^` | 3 |
### poc/

| file:line | pattern | class | prefix4 | len |
|---|---|---|---|---:|
| `poc/research/A7-review.md:51` | `url-basic-auth` | PLACEHOLDER | `secr` | 6 |
| `poc/research/S7-report-r2.md:86` | `url-basic-auth` | PLACEHOLDER (O1 port-confusion example in prose (pass=3000)) | `3000` | 4 |
| `poc/src/modes.mjs:283` | `url-basic-auth` | PLACEHOLDER (O2 port-confusion example in code comment (pass=3000)) | `3000` | 4 |
| `poc/test/S7-active-scope.test.mjs:68` | `url-basic-auth` | TEST-FIXTURE | `3000` | 4 |
| `poc/test/S7-web-security.test.mjs:247` | `url-basic-auth` | TEST-FIXTURE | `pass` | 4 |
| `poc/test/lab-nuclei-runner.test.mjs:66` | `url-basic-auth` | TEST-FIXTURE | `pass` | 4 |
| `poc/test/lab-nuclei-runner.test.mjs:68` | `url-basic-auth` | TEST-FIXTURE | `pass` | 4 |
| `poc/test/lab-nuclei-runner.test.mjs:113` | `url-basic-auth` | TEST-FIXTURE | `pass` | 4 |
| `poc/test/lab-nuclei-runner.test.mjs:119` | `url-basic-auth` | TEST-FIXTURE | `pass` | 4 |
| `poc/test/lab-nuclei-runner.test.mjs:189` | `url-basic-auth` | TEST-FIXTURE | `pass` | 4 |
| `poc/test/lab-nuclei-runner.test.mjs:462` | `url-basic-auth` | TEST-FIXTURE | `pass` | 4 |
| `poc/test/lab-nuclei-runner.test.mjs:536` | `url-basic-auth` | TEST-FIXTURE | `pass` | 4 |
| `poc/test/lab-wapiti-runner.test.mjs:70` | `url-basic-auth` | TEST-FIXTURE | `pass` | 4 |
| `poc/test/normalize-semgrep.test.mjs:217` | `jwt` | TEST-FIXTURE | `eyJh` | 155 |
| `poc/test/policy.test.mjs:92` | `url-basic-auth` | TEST-FIXTURE | `secr` | 6 |
| `poc/test/policy.test.mjs:136` | `url-basic-auth` | TEST-FIXTURE | `secr` | 6 |
| `poc/test/policy.test.mjs:137` | `url-basic-auth` | TEST-FIXTURE | `secr` | 6 |
| `poc/test/web-advisories-detection.test.mjs:129` | `url-basic-auth` | TEST-FIXTURE | `pass` | 4 |
| `poc/test/web-advisories-detection.test.mjs:181` | `url-basic-auth` | TEST-FIXTURE | `pass` | 4 |
| `poc/test/web-asset-checks.test.mjs:344` | `generic-assignment` | PLACEHOLDER | `${pl` | 14 |
| `poc/test/web-asset-reader.test.mjs:158` | `url-basic-auth` | TEST-FIXTURE | `secr` | 6 |
| `poc/test/web-assets.test.mjs:174` | `generic-assignment` | TEST-FIXTURE | `sk-l` | 25 |
| `poc/test/web-assets.test.mjs:175` | `generic-assignment` | TEST-FIXTURE | `hunt` | 13 |
| `poc/test/web-assets.test.mjs:177` | `jwt` | TEST-FIXTURE | `eyJh` | 82 |
| `poc/test/web-assets.test.mjs:178` | `github-token` | TEST-FIXTURE | `ghp_` | 38 |
| `poc/test/web-assets.test.mjs:179` | `private-key-header` | TEST-FIXTURE | `"lin` | 4 |
| `poc/test/web-assets.test.mjs:454` | `generic-assignment` | TEST-FIXTURE | `shou` | 15 |
| `poc/test/web-audit.test.mjs:364` | `generic-assignment` | TEST-FIXTURE | `TOPS` | 17 |
| `poc/test/web-audit.test.mjs:370` | `generic-assignment` | PLACEHOLDER | `${se` | 9 |
| `poc/test/web-detailed-response.test.mjs:87` | `url-basic-auth` | TEST-FIXTURE | `secr` | 6 |
| `poc/test/web-dynamic.test.mjs:57` | `url-basic-auth` | TEST-FIXTURE | `secr` | 6 |
| `poc/test/web-dynamic.test.mjs:94` | `url-basic-auth` | TEST-FIXTURE | `pw` | 2 |
| `poc/test/web-dynamic.test.mjs:242` | `url-basic-auth` | TEST-FIXTURE | `pw` | 2 |
| `poc/test/web-dynamic.test.mjs:250` | `url-basic-auth` | TEST-FIXTURE | `pw` | 2 |
| `poc/test/web-finding-dedup.test.mjs:95` | `url-basic-auth` | TEST-FIXTURE | `hunt` | 7 |
| `poc/test/web-finding-dedup.test.mjs:104` | `url-basic-auth` | TEST-FIXTURE | `hunt` | 7 |
| `poc/test/web-history-sink.test.mjs:135` | `generic-assignment` | TEST-FIXTURE | `secr` | 12 |
| `poc/test/web-history-sink.test.mjs:179` | `url-basic-auth` | TEST-FIXTURE | `s3cr` | 11 |
| `poc/test/web-history-sink.test.mjs:218` | `url-basic-auth` | TEST-FIXTURE | `hunt` | 7 |
| `poc/test/web-history-sink.test.mjs:258` | `url-basic-auth` | TEST-FIXTURE | `p4ss` | 4 |
| `poc/test/web-js-analysis.test.mjs:71` | `generic-assignment` | TEST-FIXTURE | `TOPS` | 20 |
| `poc/test/web-js-analysis.test.mjs:105` | `generic-assignment` | TEST-FIXTURE | `sk-l` | 28 |
| `poc/test/web-js-analysis.test.mjs:107` | `generic-assignment` | PLACEHOLDER | `${se` | 9 |
| `poc/test/web-js-analysis.test.mjs:108` | `generic-assignment` | PLACEHOLDER | `your` | 15 |
| `poc/test/web-js-analysis.test.mjs:121` | `generic-assignment` | TEST-FIXTURE | `supe` | 22 |
| `poc/test/web-lab-result.test.mjs:191` | `private-key-header` | TEST-FIXTURE | `];` | 2 |
| `poc/test/web-passive.test.mjs:24` | `url-basic-auth` | TEST-FIXTURE | `pass` | 4 |
| `poc/test/web-passive.test.mjs:215` | `url-basic-auth` | TEST-FIXTURE | `pass` | 8 |
| `poc/test/web-report-diff.test.mjs:161` | `generic-assignment` | TEST-FIXTURE | `SECR` | 24 |
| `poc/test/web-report.test.mjs:429` | `url-basic-auth` | TEST-FIXTURE | `pass` | 4 |
| `poc/test/web-signals.test.mjs:12` | `url-basic-auth` | TEST-FIXTURE | `pass` | 8 |
| `poc/test/web-signals.test.mjs:68` | `url-basic-auth` | TEST-FIXTURE | `priv` | 16 |
| `poc/test/web-signals.test.mjs:306` | `url-basic-auth` | TEST-FIXTURE | `pass` | 8 |
| `poc/test/web-signals.test.mjs:329` | `url-basic-auth` | TEST-FIXTURE | `pass` | 8 |
| `poc/tools/bench-synth/vuln-assets/assets/app.js:3` | `generic-assignment` | TEST-FIXTURE (O3 synthetic benchmark asset) | `benc` | 32 |
### retire.js/

| file:line | pattern | class | prefix4 | len |
|---|---|---|---|---:|
| `retire.js/chrome/extension-no-func/js/service_worker.js:1107` | `generic-assignment` | PLACEHOLDER (O5 parser error-message literal) | `esca` | 15 |
| `retire.js/chrome/extension-no-func/js/service_worker.js:8561` | `generic-assignment` | PLACEHOLDER (O5 parser error-message literal) | ` + n` | 21 |
| `retire.js/chrome/extension-no-func/js/service_worker.js:19826` | `generic-assignment` | TEST-FIXTURE (O4 bundled vuln-DB advisory example creds/prose) | `tok_` | 12 |
| `retire.js/chrome/extension-no-func/js/service_worker.js:19826` | `generic-assignment` | TEST-FIXTURE (O4 bundled vuln-DB advisory example creds/prose) | `hunt` | 7 |
| `retire.js/chrome/extension-no-func/js/service_worker.js:19986` | `basic-auth-header` | TEST-FIXTURE (O4 bundled vuln-DB advisory example creds/prose) | `dXNl` | 12 |
| `retire.js/chrome/extension-no-func/js/service_worker.js:19986` | `url-basic-auth` | TEST-FIXTURE (O4 bundled vuln-DB advisory example creds/prose) | `pass` | 4 |
| `retire.js/chrome/extension-no-func/js/service_worker.js:19986` | `url-basic-auth` | TEST-FIXTURE (O4 bundled vuln-DB advisory example creds/prose) | `pass` | 4 |
| `retire.js/chrome/extension-no-func/js/service_worker.js:20009` | `basic-auth-header` | TEST-FIXTURE (O4 bundled vuln-DB advisory example creds/prose) | `dXNl` | 12 |
| `retire.js/chrome/extension-no-func/js/service_worker.js:20009` | `basic-auth-header` | TEST-FIXTURE (O4 bundled vuln-DB advisory example creds/prose) | `dXNl` | 12 |
| `retire.js/chrome/extension-no-func/js/service_worker.js:20009` | `url-basic-auth` | TEST-FIXTURE (O4 bundled vuln-DB advisory example creds/prose) | `pass` | 4 |
| `retire.js/chrome/extension-no-func/js/service_worker.js:20128` | `generic-assignment` | TEST-FIXTURE (O4 bundled vuln-DB advisory example creds/prose) | `requ` | 19 |
| `retire.js/chrome/extension-no-func/js/service_worker.js:20128` | `generic-assignment` | TEST-FIXTURE (O4 bundled vuln-DB advisory example creds/prose) | `prod` | 11 |
| `retire.js/chrome/extension-no-func/js/service_worker.js:20128` | `generic-assignment` | TEST-FIXTURE (O4 bundled vuln-DB advisory example creds/prose) | `requ` | 19 |
| `retire.js/chrome/extension-no-func/js/service_worker.js:20178` | `generic-assignment` | PLACEHOLDER | `secr` | 6 |
| `retire.js/chrome/extension-no-func/js/service_worker.js:20252` | `generic-assignment` | TEST-FIXTURE (O4 bundled vuln-DB advisory example creds/prose) | `Supe` | 15 |
| `retire.js/chrome/extension-no-func/js/service_worker.js:20633` | `generic-assignment` | TEST-FIXTURE (O4 bundled vuln-DB advisory example creds/prose) | `tok_` | 12 |
| `retire.js/chrome/extension-no-func/js/service_worker.js:20633` | `generic-assignment` | TEST-FIXTURE (O4 bundled vuln-DB advisory example creds/prose) | `hunt` | 7 |
| `retire.js/chrome/extension-no-func/js/service_worker.js:20773` | `generic-assignment` | TEST-FIXTURE (O4 bundled vuln-DB advisory example creds/prose) | `sk-s` | 22 |
| `retire.js/chrome/extension-no-func/js/service_worker.js:20792` | `basic-auth-header` | TEST-FIXTURE (O4 bundled vuln-DB advisory example creds/prose) | `YXR0` | 20 |
| `retire.js/chrome/extension-no-func/js/service_worker.js:20792` | `generic-assignment` | TEST-FIXTURE (O4 bundled vuln-DB advisory example creds/prose) | `exfi` | 5 |
| `retire.js/chrome/extension-no-func/js/service_worker.js:20812` | `basic-auth-header` | TEST-FIXTURE (O4 bundled vuln-DB advisory example creds/prose) | `YWRt` | 28 |
| `retire.js/chrome/extension-no-func/js/service_worker.js:20812` | `generic-assignment` | TEST-FIXTURE (O4 bundled vuln-DB advisory example creds/prose) | `prod` | 16 |
| `retire.js/chrome/extension-no-func/js/service_worker.js:20812` | `generic-assignment` | TEST-FIXTURE (O4 bundled vuln-DB advisory example creds/prose) | `Supe` | 15 |
| `retire.js/chrome/extension-no-func/js/service_worker.js:20872` | `basic-auth-header` | TEST-FIXTURE (O4 bundled vuln-DB advisory example creds/prose) | `dXNl` | 12 |
| `retire.js/chrome/extension-no-func/js/service_worker.js:20872` | `url-basic-auth` | TEST-FIXTURE (O4 bundled vuln-DB advisory example creds/prose) | `pass` | 4 |
| `retire.js/chrome/extension-no-func/js/service_worker.js:20872` | `url-basic-auth` | TEST-FIXTURE (O4 bundled vuln-DB advisory example creds/prose) | `pass` | 4 |
| `retire.js/chrome/extension-no-func/js/service_worker.js:20895` | `basic-auth-header` | TEST-FIXTURE (O4 bundled vuln-DB advisory example creds/prose) | `dXNl` | 12 |
| `retire.js/chrome/extension-no-func/js/service_worker.js:20895` | `basic-auth-header` | TEST-FIXTURE (O4 bundled vuln-DB advisory example creds/prose) | `dXNl` | 12 |
| `retire.js/chrome/extension-no-func/js/service_worker.js:20895` | `url-basic-auth` | TEST-FIXTURE (O4 bundled vuln-DB advisory example creds/prose) | `pass` | 4 |
| `retire.js/chrome/extension-no-func/js/service_worker.js:20959` | `basic-auth-header` | TEST-FIXTURE (O4 bundled vuln-DB advisory example creds/prose) | `YXR0` | 28 |
| `retire.js/chrome/extension-no-func/js/service_worker.js:20959` | `basic-auth-header` | TEST-FIXTURE (O4 bundled vuln-DB advisory example creds/prose) | `YXR0` | 28 |
| `retire.js/chrome/extension-no-func/js/service_worker.js:20959` | `basic-auth-header` | TEST-FIXTURE (O4 bundled vuln-DB advisory example creds/prose) | `YXR0` | 28 |
| `retire.js/chrome/extension-no-func/js/service_worker.js:20959` | `generic-assignment` | TEST-FIXTURE (O4 bundled vuln-DB advisory example creds/prose) | `stol` | 12 |
| `retire.js/chrome/extension-no-func/js/service_worker.js:20959` | `generic-assignment` | TEST-FIXTURE (O4 bundled vuln-DB advisory example creds/prose) | `stol` | 12 |
| `retire.js/chrome/extension-no-func/js/service_worker.js:21030` | `generic-assignment` | PLACEHOLDER | `secr` | 6 |
| `retire.js/chrome/extension-no-func/js/service_worker.js:21177` | `generic-assignment` | TEST-FIXTURE (O4 bundled vuln-DB advisory example creds/prose) | `requ` | 19 |
| `retire.js/chrome/extension-no-func/js/service_worker.js:21177` | `generic-assignment` | TEST-FIXTURE (O4 bundled vuln-DB advisory example creds/prose) | `prod` | 11 |
| `retire.js/chrome/extension-no-func/js/service_worker.js:21177` | `generic-assignment` | TEST-FIXTURE (O4 bundled vuln-DB advisory example creds/prose) | `requ` | 19 |
| `retire.js/chrome/extension-no-func/js/service_worker.js:21202` | `generic-assignment` | TEST-FIXTURE (O4 bundled vuln-DB advisory example creds/prose) | `vict` | 22 |
| `retire.js/chrome/extension-no-func/js/service_worker.js:21270` | `bearer-token` | TEST-FIXTURE (O4 bundled vuln-DB advisory example creds/prose) | `POLL` | 8 |
| `retire.js/chrome/extension-no-func/js/service_worker.js:21405` | `generic-assignment` | TEST-FIXTURE (O4 bundled vuln-DB advisory example creds/prose) | `Supe` | 15 |
| `retire.js/chrome/extension-no-func/js/service_worker.js:21475` | `generic-assignment` | PLACEHOLDER | `FAKE` | 39 |
| `retire.js/chrome/extension/js/service_worker.js:1107` | `generic-assignment` | PLACEHOLDER (O5 parser error-message literal) | `esca` | 15 |
| `retire.js/chrome/extension/js/service_worker.js:8561` | `generic-assignment` | PLACEHOLDER (O5 parser error-message literal) | ` + n` | 21 |
| `retire.js/chrome/extension/js/service_worker.js:19826` | `generic-assignment` | TEST-FIXTURE (O4 bundled vuln-DB advisory example creds/prose) | `tok_` | 12 |
| `retire.js/chrome/extension/js/service_worker.js:19826` | `generic-assignment` | TEST-FIXTURE (O4 bundled vuln-DB advisory example creds/prose) | `hunt` | 7 |
| `retire.js/chrome/extension/js/service_worker.js:19986` | `basic-auth-header` | TEST-FIXTURE (O4 bundled vuln-DB advisory example creds/prose) | `dXNl` | 12 |
| `retire.js/chrome/extension/js/service_worker.js:19986` | `url-basic-auth` | TEST-FIXTURE (O4 bundled vuln-DB advisory example creds/prose) | `pass` | 4 |
| `retire.js/chrome/extension/js/service_worker.js:19986` | `url-basic-auth` | TEST-FIXTURE (O4 bundled vuln-DB advisory example creds/prose) | `pass` | 4 |
| `retire.js/chrome/extension/js/service_worker.js:20009` | `basic-auth-header` | TEST-FIXTURE (O4 bundled vuln-DB advisory example creds/prose) | `dXNl` | 12 |
| `retire.js/chrome/extension/js/service_worker.js:20009` | `basic-auth-header` | TEST-FIXTURE (O4 bundled vuln-DB advisory example creds/prose) | `dXNl` | 12 |
| `retire.js/chrome/extension/js/service_worker.js:20009` | `url-basic-auth` | TEST-FIXTURE (O4 bundled vuln-DB advisory example creds/prose) | `pass` | 4 |
| `retire.js/chrome/extension/js/service_worker.js:20128` | `generic-assignment` | TEST-FIXTURE (O4 bundled vuln-DB advisory example creds/prose) | `requ` | 19 |
| `retire.js/chrome/extension/js/service_worker.js:20128` | `generic-assignment` | TEST-FIXTURE (O4 bundled vuln-DB advisory example creds/prose) | `prod` | 11 |
| `retire.js/chrome/extension/js/service_worker.js:20128` | `generic-assignment` | TEST-FIXTURE (O4 bundled vuln-DB advisory example creds/prose) | `requ` | 19 |
| `retire.js/chrome/extension/js/service_worker.js:20178` | `generic-assignment` | PLACEHOLDER | `secr` | 6 |
| `retire.js/chrome/extension/js/service_worker.js:20252` | `generic-assignment` | TEST-FIXTURE (O4 bundled vuln-DB advisory example creds/prose) | `Supe` | 15 |
| `retire.js/chrome/extension/js/service_worker.js:20633` | `generic-assignment` | TEST-FIXTURE (O4 bundled vuln-DB advisory example creds/prose) | `tok_` | 12 |
| `retire.js/chrome/extension/js/service_worker.js:20633` | `generic-assignment` | TEST-FIXTURE (O4 bundled vuln-DB advisory example creds/prose) | `hunt` | 7 |
| `retire.js/chrome/extension/js/service_worker.js:20773` | `generic-assignment` | TEST-FIXTURE (O4 bundled vuln-DB advisory example creds/prose) | `sk-s` | 22 |
| `retire.js/chrome/extension/js/service_worker.js:20792` | `basic-auth-header` | TEST-FIXTURE (O4 bundled vuln-DB advisory example creds/prose) | `YXR0` | 20 |
| `retire.js/chrome/extension/js/service_worker.js:20792` | `generic-assignment` | TEST-FIXTURE (O4 bundled vuln-DB advisory example creds/prose) | `exfi` | 5 |
| `retire.js/chrome/extension/js/service_worker.js:20812` | `basic-auth-header` | TEST-FIXTURE (O4 bundled vuln-DB advisory example creds/prose) | `YWRt` | 28 |
| `retire.js/chrome/extension/js/service_worker.js:20812` | `generic-assignment` | TEST-FIXTURE (O4 bundled vuln-DB advisory example creds/prose) | `prod` | 16 |
| `retire.js/chrome/extension/js/service_worker.js:20812` | `generic-assignment` | TEST-FIXTURE (O4 bundled vuln-DB advisory example creds/prose) | `Supe` | 15 |
| `retire.js/chrome/extension/js/service_worker.js:20872` | `basic-auth-header` | TEST-FIXTURE (O4 bundled vuln-DB advisory example creds/prose) | `dXNl` | 12 |
| `retire.js/chrome/extension/js/service_worker.js:20872` | `url-basic-auth` | TEST-FIXTURE (O4 bundled vuln-DB advisory example creds/prose) | `pass` | 4 |
| `retire.js/chrome/extension/js/service_worker.js:20872` | `url-basic-auth` | TEST-FIXTURE (O4 bundled vuln-DB advisory example creds/prose) | `pass` | 4 |
| `retire.js/chrome/extension/js/service_worker.js:20895` | `basic-auth-header` | TEST-FIXTURE (O4 bundled vuln-DB advisory example creds/prose) | `dXNl` | 12 |
| `retire.js/chrome/extension/js/service_worker.js:20895` | `basic-auth-header` | TEST-FIXTURE (O4 bundled vuln-DB advisory example creds/prose) | `dXNl` | 12 |
| `retire.js/chrome/extension/js/service_worker.js:20895` | `url-basic-auth` | TEST-FIXTURE (O4 bundled vuln-DB advisory example creds/prose) | `pass` | 4 |
| `retire.js/chrome/extension/js/service_worker.js:20959` | `basic-auth-header` | TEST-FIXTURE (O4 bundled vuln-DB advisory example creds/prose) | `YXR0` | 28 |
| `retire.js/chrome/extension/js/service_worker.js:20959` | `basic-auth-header` | TEST-FIXTURE (O4 bundled vuln-DB advisory example creds/prose) | `YXR0` | 28 |
| `retire.js/chrome/extension/js/service_worker.js:20959` | `basic-auth-header` | TEST-FIXTURE (O4 bundled vuln-DB advisory example creds/prose) | `YXR0` | 28 |
| `retire.js/chrome/extension/js/service_worker.js:20959` | `generic-assignment` | TEST-FIXTURE (O4 bundled vuln-DB advisory example creds/prose) | `stol` | 12 |
| `retire.js/chrome/extension/js/service_worker.js:20959` | `generic-assignment` | TEST-FIXTURE (O4 bundled vuln-DB advisory example creds/prose) | `stol` | 12 |
| `retire.js/chrome/extension/js/service_worker.js:21030` | `generic-assignment` | PLACEHOLDER | `secr` | 6 |
| `retire.js/chrome/extension/js/service_worker.js:21177` | `generic-assignment` | TEST-FIXTURE (O4 bundled vuln-DB advisory example creds/prose) | `requ` | 19 |
| `retire.js/chrome/extension/js/service_worker.js:21177` | `generic-assignment` | TEST-FIXTURE (O4 bundled vuln-DB advisory example creds/prose) | `prod` | 11 |
| `retire.js/chrome/extension/js/service_worker.js:21177` | `generic-assignment` | TEST-FIXTURE (O4 bundled vuln-DB advisory example creds/prose) | `requ` | 19 |
| `retire.js/chrome/extension/js/service_worker.js:21202` | `generic-assignment` | TEST-FIXTURE (O4 bundled vuln-DB advisory example creds/prose) | `vict` | 22 |
| `retire.js/chrome/extension/js/service_worker.js:21270` | `bearer-token` | TEST-FIXTURE (O4 bundled vuln-DB advisory example creds/prose) | `POLL` | 8 |
| `retire.js/chrome/extension/js/service_worker.js:21405` | `generic-assignment` | TEST-FIXTURE (O4 bundled vuln-DB advisory example creds/prose) | `Supe` | 15 |
| `retire.js/chrome/extension/js/service_worker.js:21475` | `generic-assignment` | PLACEHOLDER | `FAKE` | 39 |
| `retire.js/node/CHANGELOG.md:40` | `url-basic-auth` | PLACEHOLDER (O6 docs example user:pass@host:port) | `pass` | 4 |
| `retire.js/node/spec/fixtures/tls/test-key.pem:1` | `private-key-header` | TEST-FIXTURE | `MIIE` | 4 |
| `retire.js/node/spec/tests/http.spec.ts:28` | `generic-assignment` | TEST-FIXTURE | `p@ss` | 9 |
| `retire.js/repository/jsrepository-master.json:8460` | `generic-assignment` | TEST-FIXTURE (O4 bundled vuln-DB advisory example creds/prose) | `sk-s` | 22 |
| `retire.js/repository/jsrepository-master.json:8620` | `generic-assignment` | TEST-FIXTURE (O4 bundled vuln-DB advisory example creds/prose) | `tok_` | 12 |
| `retire.js/repository/jsrepository-master.json:8620` | `generic-assignment` | TEST-FIXTURE (O4 bundled vuln-DB advisory example creds/prose) | `hunt` | 7 |
| `retire.js/repository/jsrepository-master.json:8672` | `basic-auth-header` | TEST-FIXTURE (O4 bundled vuln-DB advisory example creds/prose) | `YXR0` | 20 |
| `retire.js/repository/jsrepository-master.json:8672` | `generic-assignment` | TEST-FIXTURE (O4 bundled vuln-DB advisory example creds/prose) | `exfi` | 5 |
| `retire.js/repository/jsrepository-master.json:8806` | `basic-auth-header` | TEST-FIXTURE (O4 bundled vuln-DB advisory example creds/prose) | `YWRt` | 28 |
| `retire.js/repository/jsrepository-master.json:8806` | `generic-assignment` | TEST-FIXTURE (O4 bundled vuln-DB advisory example creds/prose) | `prod` | 16 |
| `retire.js/repository/jsrepository-master.json:8806` | `generic-assignment` | TEST-FIXTURE (O4 bundled vuln-DB advisory example creds/prose) | `Supe` | 15 |
| `retire.js/repository/jsrepository-master.json:8834` | `generic-assignment` | TEST-FIXTURE (O4 bundled vuln-DB advisory example creds/prose) | `resp` | 15 |
| `retire.js/repository/jsrepository-master.json:8834` | `generic-assignment` | TEST-FIXTURE (O4 bundled vuln-DB advisory example creds/prose) | `prod` | 19 |
| `retire.js/repository/jsrepository-master.json:8834` | `generic-assignment` | TEST-FIXTURE (O4 bundled vuln-DB advisory example creds/prose) | `prod` | 20 |
| `retire.js/repository/jsrepository-master.json:8858` | `basic-auth-header` | TEST-FIXTURE (O4 bundled vuln-DB advisory example creds/prose) | `YXR0` | 28 |
| `retire.js/repository/jsrepository-master.json:8858` | `basic-auth-header` | TEST-FIXTURE (O4 bundled vuln-DB advisory example creds/prose) | `YXR0` | 28 |
| `retire.js/repository/jsrepository-master.json:8858` | `basic-auth-header` | TEST-FIXTURE (O4 bundled vuln-DB advisory example creds/prose) | `YXR0` | 28 |
| `retire.js/repository/jsrepository-master.json:8858` | `generic-assignment` | TEST-FIXTURE (O4 bundled vuln-DB advisory example creds/prose) | `stol` | 12 |
| `retire.js/repository/jsrepository-master.json:8858` | `generic-assignment` | TEST-FIXTURE (O4 bundled vuln-DB advisory example creds/prose) | `stol` | 12 |
| `retire.js/repository/jsrepository-master.json:8998` | `basic-auth-header` | TEST-FIXTURE (O4 bundled vuln-DB advisory example creds/prose) | `dXNl` | 12 |
| `retire.js/repository/jsrepository-master.json:8998` | `url-basic-auth` | TEST-FIXTURE (O4 bundled vuln-DB advisory example creds/prose) | `pass` | 4 |
| `retire.js/repository/jsrepository-master.json:8998` | `url-basic-auth` | TEST-FIXTURE (O4 bundled vuln-DB advisory example creds/prose) | `pass` | 4 |
| `retire.js/repository/jsrepository-master.json:9029` | `basic-auth-header` | TEST-FIXTURE (O4 bundled vuln-DB advisory example creds/prose) | `dXNl` | 12 |
| `retire.js/repository/jsrepository-master.json:9029` | `basic-auth-header` | TEST-FIXTURE (O4 bundled vuln-DB advisory example creds/prose) | `dXNl` | 12 |
| `retire.js/repository/jsrepository-master.json:9029` | `url-basic-auth` | TEST-FIXTURE (O4 bundled vuln-DB advisory example creds/prose) | `pass` | 4 |
| `retire.js/repository/jsrepository-master.json:9159` | `generic-assignment` | TEST-FIXTURE (O4 bundled vuln-DB advisory example creds/prose) | `requ` | 19 |
| `retire.js/repository/jsrepository-master.json:9159` | `generic-assignment` | TEST-FIXTURE (O4 bundled vuln-DB advisory example creds/prose) | `prod` | 11 |
| `retire.js/repository/jsrepository-master.json:9159` | `generic-assignment` | TEST-FIXTURE (O4 bundled vuln-DB advisory example creds/prose) | `requ` | 19 |
| `retire.js/repository/jsrepository-master.json:9252` | `generic-assignment` | PLACEHOLDER | `secr` | 6 |
| `retire.js/repository/jsrepository-master.json:9341` | `generic-assignment` | TEST-FIXTURE (O4 bundled vuln-DB advisory example creds/prose) | `vict` | 22 |
| `retire.js/repository/jsrepository-master.json:9611` | `generic-assignment` | PLACEHOLDER | `FAKE` | 39 |
| `retire.js/repository/jsrepository-master.json:9638` | `bearer-token` | TEST-FIXTURE (O4 bundled vuln-DB advisory example creds/prose) | `POLL` | 8 |
| `retire.js/repository/jsrepository-master.json:9668` | `generic-assignment` | TEST-FIXTURE (O4 bundled vuln-DB advisory example creds/prose) | `Supe` | 15 |
| `retire.js/repository/jsrepository-v6-combined.json:9074` | `generic-assignment` | TEST-FIXTURE (O4 bundled vuln-DB advisory example creds/prose) | `resp` | 15 |
| `retire.js/repository/jsrepository-v6-combined.json:9074` | `generic-assignment` | TEST-FIXTURE (O4 bundled vuln-DB advisory example creds/prose) | `prod` | 19 |
| `retire.js/repository/jsrepository-v6-combined.json:9074` | `generic-assignment` | TEST-FIXTURE (O4 bundled vuln-DB advisory example creds/prose) | `prod` | 20 |
| `retire.js/repository/jsrepository-v6-combined.json:9170` | `generic-assignment` | TEST-FIXTURE (O4 bundled vuln-DB advisory example creds/prose) | `tok_` | 12 |
| `retire.js/repository/jsrepository-v6-combined.json:9170` | `generic-assignment` | TEST-FIXTURE (O4 bundled vuln-DB advisory example creds/prose) | `hunt` | 7 |
| `retire.js/repository/jsrepository-v6-combined.json:9330` | `basic-auth-header` | TEST-FIXTURE (O4 bundled vuln-DB advisory example creds/prose) | `dXNl` | 12 |
| `retire.js/repository/jsrepository-v6-combined.json:9330` | `url-basic-auth` | TEST-FIXTURE (O4 bundled vuln-DB advisory example creds/prose) | `pass` | 4 |
| `retire.js/repository/jsrepository-v6-combined.json:9330` | `url-basic-auth` | TEST-FIXTURE (O4 bundled vuln-DB advisory example creds/prose) | `pass` | 4 |
| `retire.js/repository/jsrepository-v6-combined.json:9353` | `basic-auth-header` | TEST-FIXTURE (O4 bundled vuln-DB advisory example creds/prose) | `dXNl` | 12 |
| `retire.js/repository/jsrepository-v6-combined.json:9353` | `basic-auth-header` | TEST-FIXTURE (O4 bundled vuln-DB advisory example creds/prose) | `dXNl` | 12 |
| `retire.js/repository/jsrepository-v6-combined.json:9353` | `url-basic-auth` | TEST-FIXTURE (O4 bundled vuln-DB advisory example creds/prose) | `pass` | 4 |
| `retire.js/repository/jsrepository-v6-combined.json:9472` | `generic-assignment` | TEST-FIXTURE (O4 bundled vuln-DB advisory example creds/prose) | `requ` | 19 |
| `retire.js/repository/jsrepository-v6-combined.json:9472` | `generic-assignment` | TEST-FIXTURE (O4 bundled vuln-DB advisory example creds/prose) | `prod` | 11 |
| `retire.js/repository/jsrepository-v6-combined.json:9472` | `generic-assignment` | TEST-FIXTURE (O4 bundled vuln-DB advisory example creds/prose) | `requ` | 19 |
| `retire.js/repository/jsrepository-v6-combined.json:9522` | `generic-assignment` | PLACEHOLDER | `secr` | 6 |
| `retire.js/repository/jsrepository-v6-combined.json:9596` | `generic-assignment` | TEST-FIXTURE (O4 bundled vuln-DB advisory example creds/prose) | `Supe` | 15 |
| `retire.js/repository/jsrepository-v6-combined.json:9923` | `generic-assignment` | TEST-FIXTURE (O4 bundled vuln-DB advisory example creds/prose) | `tok_` | 12 |
| `retire.js/repository/jsrepository-v6-combined.json:9923` | `generic-assignment` | TEST-FIXTURE (O4 bundled vuln-DB advisory example creds/prose) | `hunt` | 7 |
| `retire.js/repository/jsrepository-v6-combined.json:10043` | `generic-assignment` | TEST-FIXTURE (O4 bundled vuln-DB advisory example creds/prose) | `resp` | 15 |
| `retire.js/repository/jsrepository-v6-combined.json:10043` | `generic-assignment` | TEST-FIXTURE (O4 bundled vuln-DB advisory example creds/prose) | `prod` | 19 |
| `retire.js/repository/jsrepository-v6-combined.json:10043` | `generic-assignment` | TEST-FIXTURE (O4 bundled vuln-DB advisory example creds/prose) | `prod` | 20 |
| `retire.js/repository/jsrepository-v6-combined.json:10063` | `generic-assignment` | TEST-FIXTURE (O4 bundled vuln-DB advisory example creds/prose) | `sk-s` | 22 |
| `retire.js/repository/jsrepository-v6-combined.json:10082` | `basic-auth-header` | TEST-FIXTURE (O4 bundled vuln-DB advisory example creds/prose) | `YXR0` | 20 |
| `retire.js/repository/jsrepository-v6-combined.json:10082` | `generic-assignment` | TEST-FIXTURE (O4 bundled vuln-DB advisory example creds/prose) | `exfi` | 5 |
| `retire.js/repository/jsrepository-v6-combined.json:10102` | `basic-auth-header` | TEST-FIXTURE (O4 bundled vuln-DB advisory example creds/prose) | `YWRt` | 28 |
| `retire.js/repository/jsrepository-v6-combined.json:10102` | `generic-assignment` | TEST-FIXTURE (O4 bundled vuln-DB advisory example creds/prose) | `prod` | 16 |
| `retire.js/repository/jsrepository-v6-combined.json:10102` | `generic-assignment` | TEST-FIXTURE (O4 bundled vuln-DB advisory example creds/prose) | `Supe` | 15 |
| `retire.js/repository/jsrepository-v6-combined.json:10162` | `basic-auth-header` | TEST-FIXTURE (O4 bundled vuln-DB advisory example creds/prose) | `dXNl` | 12 |
| `retire.js/repository/jsrepository-v6-combined.json:10162` | `url-basic-auth` | TEST-FIXTURE (O4 bundled vuln-DB advisory example creds/prose) | `pass` | 4 |
| `retire.js/repository/jsrepository-v6-combined.json:10162` | `url-basic-auth` | TEST-FIXTURE (O4 bundled vuln-DB advisory example creds/prose) | `pass` | 4 |
| `retire.js/repository/jsrepository-v6-combined.json:10185` | `basic-auth-header` | TEST-FIXTURE (O4 bundled vuln-DB advisory example creds/prose) | `dXNl` | 12 |
| `retire.js/repository/jsrepository-v6-combined.json:10185` | `basic-auth-header` | TEST-FIXTURE (O4 bundled vuln-DB advisory example creds/prose) | `dXNl` | 12 |
| `retire.js/repository/jsrepository-v6-combined.json:10185` | `url-basic-auth` | TEST-FIXTURE (O4 bundled vuln-DB advisory example creds/prose) | `pass` | 4 |
| `retire.js/repository/jsrepository-v6-combined.json:10249` | `basic-auth-header` | TEST-FIXTURE (O4 bundled vuln-DB advisory example creds/prose) | `YXR0` | 28 |
| `retire.js/repository/jsrepository-v6-combined.json:10249` | `basic-auth-header` | TEST-FIXTURE (O4 bundled vuln-DB advisory example creds/prose) | `YXR0` | 28 |
| `retire.js/repository/jsrepository-v6-combined.json:10249` | `basic-auth-header` | TEST-FIXTURE (O4 bundled vuln-DB advisory example creds/prose) | `YXR0` | 28 |
| `retire.js/repository/jsrepository-v6-combined.json:10249` | `generic-assignment` | TEST-FIXTURE (O4 bundled vuln-DB advisory example creds/prose) | `stol` | 12 |
| `retire.js/repository/jsrepository-v6-combined.json:10249` | `generic-assignment` | TEST-FIXTURE (O4 bundled vuln-DB advisory example creds/prose) | `stol` | 12 |
| `retire.js/repository/jsrepository-v6-combined.json:10320` | `generic-assignment` | PLACEHOLDER | `secr` | 6 |
| `retire.js/repository/jsrepository-v6-combined.json:10467` | `generic-assignment` | TEST-FIXTURE (O4 bundled vuln-DB advisory example creds/prose) | `requ` | 19 |
| `retire.js/repository/jsrepository-v6-combined.json:10467` | `generic-assignment` | TEST-FIXTURE (O4 bundled vuln-DB advisory example creds/prose) | `prod` | 11 |
| `retire.js/repository/jsrepository-v6-combined.json:10467` | `generic-assignment` | TEST-FIXTURE (O4 bundled vuln-DB advisory example creds/prose) | `requ` | 19 |
| `retire.js/repository/jsrepository-v6-combined.json:10492` | `generic-assignment` | TEST-FIXTURE (O4 bundled vuln-DB advisory example creds/prose) | `vict` | 22 |
| `retire.js/repository/jsrepository-v6-combined.json:10560` | `bearer-token` | TEST-FIXTURE (O4 bundled vuln-DB advisory example creds/prose) | `POLL` | 8 |
| `retire.js/repository/jsrepository-v6-combined.json:10695` | `generic-assignment` | TEST-FIXTURE (O4 bundled vuln-DB advisory example creds/prose) | `Supe` | 15 |
| `retire.js/repository/jsrepository-v6-combined.json:10765` | `generic-assignment` | PLACEHOLDER | `FAKE` | 39 |
| `retire.js/repository/jsrepository-v6.json:9073` | `generic-assignment` | TEST-FIXTURE (O4 bundled vuln-DB advisory example creds/prose) | `resp` | 15 |
| `retire.js/repository/jsrepository-v6.json:9073` | `generic-assignment` | TEST-FIXTURE (O4 bundled vuln-DB advisory example creds/prose) | `prod` | 19 |
| `retire.js/repository/jsrepository-v6.json:9073` | `generic-assignment` | TEST-FIXTURE (O4 bundled vuln-DB advisory example creds/prose) | `prod` | 20 |
| `retire.js/repository/jsrepository-v6.json:9169` | `generic-assignment` | TEST-FIXTURE (O4 bundled vuln-DB advisory example creds/prose) | `tok_` | 12 |
| `retire.js/repository/jsrepository-v6.json:9169` | `generic-assignment` | TEST-FIXTURE (O4 bundled vuln-DB advisory example creds/prose) | `hunt` | 7 |
| `retire.js/repository/jsrepository-v6.json:9329` | `basic-auth-header` | TEST-FIXTURE (O4 bundled vuln-DB advisory example creds/prose) | `dXNl` | 12 |
| `retire.js/repository/jsrepository-v6.json:9329` | `url-basic-auth` | TEST-FIXTURE (O4 bundled vuln-DB advisory example creds/prose) | `pass` | 4 |
| `retire.js/repository/jsrepository-v6.json:9329` | `url-basic-auth` | TEST-FIXTURE (O4 bundled vuln-DB advisory example creds/prose) | `pass` | 4 |
| `retire.js/repository/jsrepository-v6.json:9352` | `basic-auth-header` | TEST-FIXTURE (O4 bundled vuln-DB advisory example creds/prose) | `dXNl` | 12 |
| `retire.js/repository/jsrepository-v6.json:9352` | `basic-auth-header` | TEST-FIXTURE (O4 bundled vuln-DB advisory example creds/prose) | `dXNl` | 12 |
| `retire.js/repository/jsrepository-v6.json:9352` | `url-basic-auth` | TEST-FIXTURE (O4 bundled vuln-DB advisory example creds/prose) | `pass` | 4 |
| `retire.js/repository/jsrepository-v6.json:9471` | `generic-assignment` | TEST-FIXTURE (O4 bundled vuln-DB advisory example creds/prose) | `requ` | 19 |
| `retire.js/repository/jsrepository-v6.json:9471` | `generic-assignment` | TEST-FIXTURE (O4 bundled vuln-DB advisory example creds/prose) | `prod` | 11 |
| `retire.js/repository/jsrepository-v6.json:9471` | `generic-assignment` | TEST-FIXTURE (O4 bundled vuln-DB advisory example creds/prose) | `requ` | 19 |
| `retire.js/repository/jsrepository-v6.json:9521` | `generic-assignment` | PLACEHOLDER | `secr` | 6 |
| `retire.js/repository/jsrepository-v6.json:9595` | `generic-assignment` | TEST-FIXTURE (O4 bundled vuln-DB advisory example creds/prose) | `Supe` | 15 |
| `retire.js/repository/jsrepository-v6.json:9922` | `generic-assignment` | TEST-FIXTURE (O4 bundled vuln-DB advisory example creds/prose) | `tok_` | 12 |
| `retire.js/repository/jsrepository-v6.json:9922` | `generic-assignment` | TEST-FIXTURE (O4 bundled vuln-DB advisory example creds/prose) | `hunt` | 7 |
| `retire.js/repository/jsrepository-v6.json:10042` | `generic-assignment` | TEST-FIXTURE (O4 bundled vuln-DB advisory example creds/prose) | `resp` | 15 |
| `retire.js/repository/jsrepository-v6.json:10042` | `generic-assignment` | TEST-FIXTURE (O4 bundled vuln-DB advisory example creds/prose) | `prod` | 19 |
| `retire.js/repository/jsrepository-v6.json:10042` | `generic-assignment` | TEST-FIXTURE (O4 bundled vuln-DB advisory example creds/prose) | `prod` | 20 |
| `retire.js/repository/jsrepository-v6.json:10062` | `generic-assignment` | TEST-FIXTURE (O4 bundled vuln-DB advisory example creds/prose) | `sk-s` | 22 |
| `retire.js/repository/jsrepository-v6.json:10081` | `basic-auth-header` | TEST-FIXTURE (O4 bundled vuln-DB advisory example creds/prose) | `YXR0` | 20 |
| `retire.js/repository/jsrepository-v6.json:10081` | `generic-assignment` | TEST-FIXTURE (O4 bundled vuln-DB advisory example creds/prose) | `exfi` | 5 |
| `retire.js/repository/jsrepository-v6.json:10101` | `basic-auth-header` | TEST-FIXTURE (O4 bundled vuln-DB advisory example creds/prose) | `YWRt` | 28 |
| `retire.js/repository/jsrepository-v6.json:10101` | `generic-assignment` | TEST-FIXTURE (O4 bundled vuln-DB advisory example creds/prose) | `prod` | 16 |
| `retire.js/repository/jsrepository-v6.json:10101` | `generic-assignment` | TEST-FIXTURE (O4 bundled vuln-DB advisory example creds/prose) | `Supe` | 15 |
| `retire.js/repository/jsrepository-v6.json:10161` | `basic-auth-header` | TEST-FIXTURE (O4 bundled vuln-DB advisory example creds/prose) | `dXNl` | 12 |
| `retire.js/repository/jsrepository-v6.json:10161` | `url-basic-auth` | TEST-FIXTURE (O4 bundled vuln-DB advisory example creds/prose) | `pass` | 4 |
| `retire.js/repository/jsrepository-v6.json:10161` | `url-basic-auth` | TEST-FIXTURE (O4 bundled vuln-DB advisory example creds/prose) | `pass` | 4 |
| `retire.js/repository/jsrepository-v6.json:10184` | `basic-auth-header` | TEST-FIXTURE (O4 bundled vuln-DB advisory example creds/prose) | `dXNl` | 12 |
| `retire.js/repository/jsrepository-v6.json:10184` | `basic-auth-header` | TEST-FIXTURE (O4 bundled vuln-DB advisory example creds/prose) | `dXNl` | 12 |
| `retire.js/repository/jsrepository-v6.json:10184` | `url-basic-auth` | TEST-FIXTURE (O4 bundled vuln-DB advisory example creds/prose) | `pass` | 4 |
| `retire.js/repository/jsrepository-v6.json:10248` | `basic-auth-header` | TEST-FIXTURE (O4 bundled vuln-DB advisory example creds/prose) | `YXR0` | 28 |
| `retire.js/repository/jsrepository-v6.json:10248` | `basic-auth-header` | TEST-FIXTURE (O4 bundled vuln-DB advisory example creds/prose) | `YXR0` | 28 |
| `retire.js/repository/jsrepository-v6.json:10248` | `basic-auth-header` | TEST-FIXTURE (O4 bundled vuln-DB advisory example creds/prose) | `YXR0` | 28 |
| `retire.js/repository/jsrepository-v6.json:10248` | `generic-assignment` | TEST-FIXTURE (O4 bundled vuln-DB advisory example creds/prose) | `stol` | 12 |
| `retire.js/repository/jsrepository-v6.json:10248` | `generic-assignment` | TEST-FIXTURE (O4 bundled vuln-DB advisory example creds/prose) | `stol` | 12 |
| `retire.js/repository/jsrepository-v6.json:10319` | `generic-assignment` | PLACEHOLDER | `secr` | 6 |
| `retire.js/repository/jsrepository-v6.json:10466` | `generic-assignment` | TEST-FIXTURE (O4 bundled vuln-DB advisory example creds/prose) | `requ` | 19 |
| `retire.js/repository/jsrepository-v6.json:10466` | `generic-assignment` | TEST-FIXTURE (O4 bundled vuln-DB advisory example creds/prose) | `prod` | 11 |
| `retire.js/repository/jsrepository-v6.json:10466` | `generic-assignment` | TEST-FIXTURE (O4 bundled vuln-DB advisory example creds/prose) | `requ` | 19 |
| `retire.js/repository/jsrepository-v6.json:10491` | `generic-assignment` | TEST-FIXTURE (O4 bundled vuln-DB advisory example creds/prose) | `vict` | 22 |
| `retire.js/repository/jsrepository-v6.json:10559` | `bearer-token` | TEST-FIXTURE (O4 bundled vuln-DB advisory example creds/prose) | `POLL` | 8 |
| `retire.js/repository/jsrepository-v6.json:10694` | `generic-assignment` | TEST-FIXTURE (O4 bundled vuln-DB advisory example creds/prose) | `Supe` | 15 |
| `retire.js/repository/jsrepository-v6.json:10764` | `generic-assignment` | PLACEHOLDER | `FAKE` | 39 |
### tools/

| file:line | pattern | class | prefix4 | len |
|---|---|---|---|---:|
| `tools/juice-shop/.ai/skills/write-tests/patterns/api.md:56` | `generic-assignment` | TEST-FIXTURE | `ncc-` | 8 |
| `tools/juice-shop/data/static/codefixes/loginAdminChallenge_1.ts:18` | `generic-assignment` | PLACEHOLDER | `${se` | 37 |
| `tools/juice-shop/data/static/codefixes/loginAdminChallenge_2.ts:15` | `generic-assignment` | PLACEHOLDER | `${se` | 37 |
| `tools/juice-shop/data/static/codefixes/loginBenderChallenge_1.ts:18` | `generic-assignment` | PLACEHOLDER | `${se` | 37 |
| `tools/juice-shop/data/static/codefixes/loginBenderChallenge_3.ts:15` | `generic-assignment` | PLACEHOLDER | `${se` | 37 |
| `tools/juice-shop/data/static/codefixes/loginBenderChallenge_4.ts:15` | `generic-assignment` | PLACEHOLDER | `${se` | 37 |
| `tools/juice-shop/data/static/codefixes/loginJimChallenge_2.ts:15` | `generic-assignment` | PLACEHOLDER | `${se` | 37 |
| `tools/juice-shop/data/static/codefixes/loginJimChallenge_4.ts:18` | `generic-assignment` | PLACEHOLDER | `${se` | 37 |
| `tools/juice-shop/data/static/users.yml:3` | `generic-assignment` | TEST-FIXTURE | `admi` | 8 |
| `tools/juice-shop/data/static/users.yml:31` | `generic-assignment` | TEST-FIXTURE | `ncc-` | 8 |
| `tools/juice-shop/data/static/users.yml:63` | `generic-assignment` | TEST-FIXTURE | `OhG0` | 24 |
| `tools/juice-shop/data/static/users.yml:88` | `generic-assignment` | TEST-FIXTURE | `bW9j` | 36 |
| `tools/juice-shop/data/static/users.yml:107` | `generic-assignment` | TEST-FIXTURE | `mDLx` | 60 |
| `tools/juice-shop/data/static/users.yml:115` | `generic-assignment` | TEST-FIXTURE | `J6aV` | 30 |
| `tools/juice-shop/data/static/users.yml:123` | `generic-assignment` | TEST-FIXTURE | `focu` | 34 |
| `tools/juice-shop/data/static/users.yml:132` | `generic-assignment` | TEST-FIXTURE | `Mr. ` | 11 |
| `tools/juice-shop/data/static/users.yml:141` | `generic-assignment` | TEST-FIXTURE | `0Y8r` | 30 |
| `tools/juice-shop/data/static/users.yml:150` | `generic-assignment` | TEST-FIXTURE | `EinB` | 35 |
| `tools/juice-shop/data/static/users.yml:159` | `generic-assignment` | TEST-FIXTURE | `K1f.` | 24 |
| `tools/juice-shop/data/static/users.yml:168` | `generic-assignment` | TEST-FIXTURE | `monk` | 84 |
| `tools/juice-shop/data/static/users.yml:178` | `generic-assignment` | TEST-FIXTURE | `kitt` | 42 |
| `tools/juice-shop/data/static/users.yml:188` | `generic-assignment` | TEST-FIXTURE | `uss ` | 14 |
| `tools/juice-shop/data/static/users.yml:197` | `generic-assignment` | TEST-FIXTURE | `i am` | 26 |
| `tools/juice-shop/data/static/users.yml:206` | `generic-assignment` | TEST-FIXTURE | `muda` | 19 |
| `tools/juice-shop/data/static/users.yml:215` | `generic-assignment` | TEST-FIXTURE | `demo` | 4 |
| `tools/juice-shop/data/static/users.yml:239` | `generic-assignment` | TEST-FIXTURE | `y&x5` | 39 |
| `tools/juice-shop/data/static/users.yml:245` | `generic-assignment` | TEST-FIXTURE | `y&x5` | 39 |
| `tools/juice-shop/data/static/users.yml:251` | `generic-assignment` | TEST-FIXTURE | `ship` | 65 |
| `tools/juice-shop/data/static/users.yml:261` | `generic-assignment` | TEST-FIXTURE | `priv` | 7 |
| `tools/juice-shop/data/static/users.yml:272` | `generic-assignment` | TEST-FIXTURE | `IamU` | 17 |
| `tools/juice-shop/data/static/users.yml:277` | `generic-assignment` | TEST-FIXTURE | `DVKH` | 82 |
| `tools/juice-shop/data/static/users.yml:286` | `generic-assignment` | TEST-FIXTURE | `my l` | 24 |
| `tools/juice-shop/data/static/users.yml:296` | `generic-assignment` | TEST-FIXTURE | `FeuL` | 48 |
| `tools/juice-shop/frontend/src/app/Services/keys.service.spec.ts:68` | `generic-assignment` | TEST-FIXTURE | `priv` | 10 |
| `tools/juice-shop/frontend/src/app/Services/passkey.service.spec.ts:62` | `generic-assignment` | TEST-FIXTURE | `auth` | 9 |
| `tools/juice-shop/frontend/src/app/Services/two-factor-auth-service.spec.ts:68` | `generic-assignment` | TEST-FIXTURE | `s3cr` | 7 |
| `tools/juice-shop/frontend/src/app/Services/two-factor-auth-service.spec.ts:84` | `generic-assignment` | TEST-FIXTURE | `s3cr` | 7 |
| `tools/juice-shop/frontend/src/app/app.guard.spec.ts:46` | `jwt` | TEST-FIXTURE | `eyJh` | 155 |
| `tools/juice-shop/frontend/src/app/forgot-password/forgot-password.component.spec.ts:118` | `generic-assignment` | PLACEHOLDER | `aaa` | 3 |
| `tools/juice-shop/frontend/src/app/forgot-password/forgot-password.component.spec.ts:120` | `generic-assignment` | TEST-FIXTURE | `aaaa` | 5 |
| `tools/juice-shop/frontend/src/app/forgot-password/forgot-password.component.spec.ts:126` | `generic-assignment` | TEST-FIXTURE | `aaaa` | 21 |
| `tools/juice-shop/frontend/src/app/forgot-password/forgot-password.component.spec.ts:140` | `generic-assignment` | PLACEHOLDER | `pass` | 8 |
| `tools/juice-shop/frontend/src/app/forgot-password/forgot-password.component.spec.ts:146` | `generic-assignment` | PLACEHOLDER | `pass` | 8 |
| `tools/juice-shop/frontend/src/app/forgot-password/forgot-password.component.spec.ts:162` | `generic-assignment` | PLACEHOLDER | `pass` | 8 |
| `tools/juice-shop/frontend/src/app/forgot-password/forgot-password.component.spec.ts:171` | `generic-assignment` | PLACEHOLDER | `pass` | 8 |
| `tools/juice-shop/frontend/src/app/forgot-password/forgot-password.component.spec.ts:183` | `generic-assignment` | PLACEHOLDER | `pass` | 8 |
| `tools/juice-shop/frontend/src/app/forgot-password/forgot-password.component.spec.ts:199` | `generic-assignment` | PLACEHOLDER | `pass` | 8 |
| `tools/juice-shop/frontend/src/app/forgot-password/forgot-password.component.spec.ts:212` | `generic-assignment` | PLACEHOLDER | `pass` | 8 |
| `tools/juice-shop/frontend/src/app/forgot-password/forgot-password.component.spec.ts:233` | `generic-assignment` | PLACEHOLDER | `pass` | 8 |
| `tools/juice-shop/frontend/src/app/last-login-ip/last-login-ip.component.spec.ts:72` | `jwt` | TEST-FIXTURE | `eyJh` | 127 |
| `tools/juice-shop/frontend/src/app/last-login-ip/last-login-ip.component.spec.ts:78` | `jwt` | TEST-FIXTURE | `eyJh` | 96 |
| `tools/juice-shop/frontend/src/app/login/login.component.spec.ts:133` | `generic-assignment` | TEST-FIXTURE | `Valu` | 5 |
| `tools/juice-shop/frontend/src/app/login/login.component.spec.ts:167` | `generic-assignment` | PLACEHOLDER | `toke` | 5 |
| `tools/juice-shop/frontend/src/app/login/login.component.spec.ts:341` | `generic-assignment` | PLACEHOLDER | `pass` | 8 |
| `tools/juice-shop/frontend/src/app/login/login.component.spec.ts:445` | `generic-assignment` | TEST-FIXTURE | `auth` | 9 |
| `tools/juice-shop/frontend/src/app/login/login.component.spec.ts:446` | `generic-assignment` | TEST-FIXTURE | `pass` | 12 |
| `tools/juice-shop/frontend/src/app/login/login.component.spec.ts:459` | `generic-assignment` | TEST-FIXTURE | `auth` | 9 |
| `tools/juice-shop/frontend/src/app/login/login.component.spec.ts:460` | `generic-assignment` | TEST-FIXTURE | `pass` | 12 |
| `tools/juice-shop/frontend/src/app/login/login.component.spec.ts:470` | `generic-assignment` | TEST-FIXTURE | `auth` | 9 |
| `tools/juice-shop/frontend/src/app/login/login.component.spec.ts:471` | `generic-assignment` | TEST-FIXTURE | `pass` | 12 |
| `tools/juice-shop/frontend/src/app/login/login.component.spec.ts:478` | `generic-assignment` | TEST-FIXTURE | `auth` | 9 |
| `tools/juice-shop/frontend/src/app/login/login.component.spec.ts:487` | `generic-assignment` | TEST-FIXTURE | `auth` | 9 |
| `tools/juice-shop/frontend/src/app/login/login.component.spec.ts:496` | `generic-assignment` | TEST-FIXTURE | `auth` | 9 |
| `tools/juice-shop/frontend/src/app/nft-unlock/nft-unlock.component.spec.ts:74` | `generic-assignment` | TEST-FIXTURE | `test` | 16 |
| `tools/juice-shop/frontend/src/app/nft-unlock/nft-unlock.component.spec.ts:83` | `generic-assignment` | TEST-FIXTURE | `test` | 16 |
| `tools/juice-shop/frontend/src/app/nft-unlock/nft-unlock.component.spec.ts:90` | `generic-assignment` | TEST-FIXTURE | `test` | 16 |
| `tools/juice-shop/frontend/src/app/oauth/oauth.component.spec.ts:91` | `generic-assignment` | TEST-FIXTURE | `bW9j` | 20 |
| `tools/juice-shop/frontend/src/app/oauth/oauth.component.spec.ts:98` | `generic-assignment` | TEST-FIXTURE | `bW9j` | 20 |
| `tools/juice-shop/frontend/src/app/payment/payment.component.spec.ts:351` | `generic-assignment` | TEST-FIXTURE | `toke` | 10 |
| `tools/juice-shop/frontend/src/app/register/register.component.spec.ts:109` | `generic-assignment` | TEST-FIXTURE | `aaaa` | 4 |
| `tools/juice-shop/frontend/src/app/register/register.component.spec.ts:111` | `generic-assignment` | TEST-FIXTURE | `aaaa` | 5 |
| `tools/juice-shop/frontend/src/app/register/register.component.spec.ts:135` | `generic-assignment` | TEST-FIXTURE | `aaaa` | 5 |
| `tools/juice-shop/frontend/src/app/register/register.component.spec.ts:162` | `generic-assignment` | PLACEHOLDER | `pass` | 8 |
| `tools/juice-shop/frontend/src/app/register/register.component.spec.ts:167` | `generic-assignment` | PLACEHOLDER | `pass` | 8 |
| `tools/juice-shop/frontend/src/app/register/register.component.spec.ts:204` | `generic-assignment` | PLACEHOLDER | `pass` | 8 |
| `tools/juice-shop/frontend/src/app/two-factor-auth-enter/two-factor-auth-enter.component.spec.ts:105` | `generic-assignment` | PLACEHOLDER | `TOKE` | 5 |
| `tools/juice-shop/frontend/src/app/two-factor-auth-enter/two-factor-auth-enter.component.spec.ts:112` | `generic-assignment` | PLACEHOLDER | `TOKE` | 5 |
| `tools/juice-shop/frontend/src/app/two-factor-auth/two-factor-auth.component.spec.ts:95` | `generic-assignment` | PLACEHOLDER | `secr` | 6 |
| `tools/juice-shop/frontend/src/app/two-factor-auth/two-factor-auth.component.spec.ts:106` | `generic-assignment` | PLACEHOLDER | `secr` | 6 |
| `tools/juice-shop/frontend/src/app/two-factor-auth/two-factor-auth.component.spec.ts:145` | `generic-assignment` | PLACEHOLDER | `secr` | 6 |
| `tools/juice-shop/frontend/src/app/two-factor-auth/two-factor-auth.component.spec.ts:243` | `generic-assignment` | TEST-FIXTURE | `supe` | 12 |
| `tools/juice-shop/infrastructure/terraform/networking.tf:171` | `generic-assignment` | TEST-FIXTURE | `----` | 900 |
| `tools/juice-shop/infrastructure/terraform/networking.tf:171` | `private-key-header` | TEST-FIXTURE | `life` | 4 |
| `tools/juice-shop/lib/insecurity.ts:21` | `generic-assignment` | TEST-FIXTURE | `----` | 880 |
| `tools/juice-shop/lib/insecurity.ts:21` | `private-key-header` | TEST-FIXTURE | `inte` | 4 |
| `tools/juice-shop/logs/access.log.2026-12-12:164` | `jwt` | TEST-FIXTURE | `eyJh` | 109 |
| `tools/juice-shop/logs/access.log.2026-12-12:219` | `jwt` | TEST-FIXTURE | `eyJh` | 109 |
| `tools/juice-shop/logs/access.log.2026-12-12:250` | `jwt` | TEST-FIXTURE | `eyJh` | 109 |
| `tools/juice-shop/logs/access.log.2026-12-12:737` | `jwt` | TEST-FIXTURE | `eyJh` | 109 |
| `tools/juice-shop/logs/access.log.2026-12-12:771` | `jwt` | TEST-FIXTURE | `eyJh` | 109 |
| `tools/juice-shop/logs/access.log.2026-12-12:5482` | `url-basic-auth` | TEST-FIXTURE | `3000` | 13 |
| `tools/juice-shop/logs/access.log.2026-12-12:6422` | `url-basic-auth` | TEST-FIXTURE | `80` | 2 |
| `tools/juice-shop/logs/access.log.2026-12-12:6423` | `url-basic-auth` | TEST-FIXTURE | `80` | 2 |
| `tools/juice-shop/logs/access.log.2026-12-12:6424` | `url-basic-auth` | TEST-FIXTURE | `80` | 2 |
| `tools/juice-shop/logs/access.log.2026-12-12:6425` | `url-basic-auth` | TEST-FIXTURE | `:]:8` | 5 |
| `tools/juice-shop/logs/access.log.2026-12-12:6426` | `url-basic-auth` | TEST-FIXTURE | `:]:8` | 5 |
| `tools/juice-shop/logs/access.log.2026-12-12:6427` | `url-basic-auth` | TEST-FIXTURE | `80` | 2 |
| `tools/juice-shop/logs/access.log.2026-12-12:6428` | `url-basic-auth` | TEST-FIXTURE | `80` | 2 |
| `tools/juice-shop/logs/access.log.2026-12-12:6429` | `url-basic-auth` | TEST-FIXTURE | `:]:8` | 5 |
| `tools/juice-shop/logs/access.log.2026-12-12:6430` | `url-basic-auth` | TEST-FIXTURE | `80` | 2 |
| `tools/juice-shop/logs/access.log.2026-12-12:6431` | `url-basic-auth` | TEST-FIXTURE | `80` | 2 |
| `tools/juice-shop/logs/access.log.2026-12-12:6432` | `url-basic-auth` | TEST-FIXTURE | `80` | 2 |
| `tools/juice-shop/logs/access.log.2026-12-12:6433` | `url-basic-auth` | TEST-FIXTURE | `80` | 2 |
| `tools/juice-shop/logs/access.log.2026-12-12:6434` | `url-basic-auth` | TEST-FIXTURE | `:]:8` | 5 |
| `tools/juice-shop/logs/access.log.2026-12-12:6435` | `url-basic-auth` | TEST-FIXTURE | `80` | 2 |
| `tools/juice-shop/logs/access.log.2026-12-12:6436` | `url-basic-auth` | TEST-FIXTURE | `80` | 2 |
| `tools/juice-shop/logs/access.log.2026-12-12:6437` | `url-basic-auth` | TEST-FIXTURE | `80` | 2 |
| `tools/juice-shop/logs/access.log.2026-12-12:6438` | `url-basic-auth` | TEST-FIXTURE | `:]:8` | 5 |
| `tools/juice-shop/logs/access.log.2026-12-12:6439` | `url-basic-auth` | TEST-FIXTURE | `:]:8` | 5 |
| `tools/juice-shop/logs/access.log.2026-12-12:6440` | `url-basic-auth` | TEST-FIXTURE | `80` | 2 |
| `tools/juice-shop/logs/access.log.2026-12-12:6442` | `url-basic-auth` | TEST-FIXTURE | `80` | 2 |
| `tools/juice-shop/logs/access.log.2026-12-12:6443` | `url-basic-auth` | TEST-FIXTURE | `80` | 2 |
| `tools/juice-shop/logs/access.log.2026-12-12:6444` | `url-basic-auth` | TEST-FIXTURE | `80` | 2 |
| `tools/juice-shop/logs/access.log.2026-12-12:6446` | `url-basic-auth` | TEST-FIXTURE | `:]:8` | 5 |
| `tools/juice-shop/logs/access.log.2026-12-12:6447` | `url-basic-auth` | TEST-FIXTURE | `:]:8` | 5 |
| `tools/juice-shop/logs/access.log.2026-12-12:6448` | `url-basic-auth` | TEST-FIXTURE | `80` | 2 |
| `tools/juice-shop/logs/access.log.2026-12-12:6474` | `url-basic-auth` | TEST-FIXTURE | `80` | 2 |
| `tools/juice-shop/logs/access.log.2026-12-12:6475` | `url-basic-auth` | TEST-FIXTURE | `80` | 2 |
| `tools/juice-shop/logs/access.log.2026-12-12:6477` | `url-basic-auth` | TEST-FIXTURE | `80` | 2 |
| `tools/juice-shop/logs/access.log.2026-12-12:6478` | `url-basic-auth` | TEST-FIXTURE | `:]:8` | 5 |
| `tools/juice-shop/logs/access.log.2026-12-12:6479` | `url-basic-auth` | TEST-FIXTURE | `:]:8` | 5 |
| `tools/juice-shop/logs/access.log.2026-12-12:6480` | `url-basic-auth` | TEST-FIXTURE | `80` | 2 |
| `tools/juice-shop/logs/access.log.2026-12-12:6481` | `url-basic-auth` | TEST-FIXTURE | `80` | 2 |
| `tools/juice-shop/logs/access.log.2026-12-12:6482` | `url-basic-auth` | TEST-FIXTURE | `80` | 2 |
| `tools/juice-shop/logs/access.log.2026-12-12:6483` | `url-basic-auth` | TEST-FIXTURE | `80` | 2 |
| `tools/juice-shop/logs/access.log.2026-12-12:6484` | `url-basic-auth` | TEST-FIXTURE | `:]:8` | 5 |
| `tools/juice-shop/logs/access.log.2026-12-12:6486` | `url-basic-auth` | TEST-FIXTURE | `:]:8` | 5 |
| `tools/juice-shop/logs/access.log.2026-12-12:6997` | `jwt` | TEST-FIXTURE | `eyJh` | 109 |
| `tools/juice-shop/logs/access.log.2026-12-12:7052` | `jwt` | TEST-FIXTURE | `eyJh` | 109 |
| `tools/juice-shop/logs/access.log.2026-12-12:7079` | `jwt` | TEST-FIXTURE | `eyJh` | 109 |
| `tools/juice-shop/logs/access.log.2026-12-12:8327` | `jwt` | TEST-FIXTURE | `eyJh` | 109 |
| `tools/juice-shop/logs/access.log.2026-12-12:8345` | `jwt` | TEST-FIXTURE | `eyJh` | 109 |
| `tools/juice-shop/logs/access.log.2026-12-12:8746` | `generic-assignment` | TEST-FIXTURE | `><sc` | 49 |
| `tools/juice-shop/logs/access.log.2026-12-12:16545` | `url-basic-auth` | TEST-FIXTURE | `3000` | 13 |
| `tools/juice-shop/logs/access.log.2026-12-12:17494` | `url-basic-auth` | TEST-FIXTURE | `80` | 2 |
| `tools/juice-shop/logs/access.log.2026-12-12:17495` | `url-basic-auth` | TEST-FIXTURE | `80` | 2 |
| `tools/juice-shop/logs/access.log.2026-12-12:17496` | `url-basic-auth` | TEST-FIXTURE | `80` | 2 |
| `tools/juice-shop/logs/access.log.2026-12-12:17497` | `url-basic-auth` | TEST-FIXTURE | `80` | 2 |
| `tools/juice-shop/logs/access.log.2026-12-12:17499` | `url-basic-auth` | TEST-FIXTURE | `80` | 2 |
| `tools/juice-shop/logs/access.log.2026-12-12:17500` | `url-basic-auth` | TEST-FIXTURE | `80` | 2 |
| `tools/juice-shop/logs/access.log.2026-12-12:17501` | `url-basic-auth` | TEST-FIXTURE | `80` | 2 |
| `tools/juice-shop/logs/access.log.2026-12-12:17503` | `url-basic-auth` | TEST-FIXTURE | `:]:8` | 5 |
| `tools/juice-shop/logs/access.log.2026-12-12:17504` | `url-basic-auth` | TEST-FIXTURE | `80` | 2 |
| `tools/juice-shop/logs/access.log.2026-12-12:17505` | `url-basic-auth` | TEST-FIXTURE | `80` | 2 |
| `tools/juice-shop/logs/access.log.2026-12-12:17506` | `url-basic-auth` | TEST-FIXTURE | `80` | 2 |
| `tools/juice-shop/logs/access.log.2026-12-12:17508` | `url-basic-auth` | TEST-FIXTURE | `80` | 2 |
| `tools/juice-shop/logs/access.log.2026-12-12:17509` | `url-basic-auth` | TEST-FIXTURE | `:]:8` | 5 |
| `tools/juice-shop/logs/access.log.2026-12-12:17510` | `url-basic-auth` | TEST-FIXTURE | `:]:8` | 5 |
| `tools/juice-shop/logs/access.log.2026-12-12:17511` | `url-basic-auth` | TEST-FIXTURE | `:]:8` | 5 |
| `tools/juice-shop/logs/access.log.2026-12-12:17513` | `url-basic-auth` | TEST-FIXTURE | `80` | 2 |
| `tools/juice-shop/logs/access.log.2026-12-12:17514` | `url-basic-auth` | TEST-FIXTURE | `80` | 2 |
| `tools/juice-shop/logs/access.log.2026-12-12:17515` | `url-basic-auth` | TEST-FIXTURE | `80` | 2 |
| `tools/juice-shop/logs/access.log.2026-12-12:17517` | `url-basic-auth` | TEST-FIXTURE | `80` | 2 |
| `tools/juice-shop/logs/access.log.2026-12-12:17518` | `url-basic-auth` | TEST-FIXTURE | `80` | 2 |
| `tools/juice-shop/logs/access.log.2026-12-12:17520` | `url-basic-auth` | TEST-FIXTURE | `:]:8` | 5 |
| `tools/juice-shop/logs/access.log.2026-12-12:17521` | `url-basic-auth` | TEST-FIXTURE | `:]:8` | 5 |
| `tools/juice-shop/logs/access.log.2026-12-12:17522` | `url-basic-auth` | TEST-FIXTURE | `:]:8` | 5 |
| `tools/juice-shop/logs/access.log.2026-12-12:17525` | `url-basic-auth` | TEST-FIXTURE | `:]:8` | 5 |
| `tools/juice-shop/logs/access.log.2026-12-12:17526` | `url-basic-auth` | TEST-FIXTURE | `80` | 2 |
| `tools/juice-shop/logs/access.log.2026-12-12:17549` | `url-basic-auth` | TEST-FIXTURE | `80` | 2 |
| `tools/juice-shop/logs/access.log.2026-12-12:17551` | `url-basic-auth` | TEST-FIXTURE | `80` | 2 |
| `tools/juice-shop/logs/access.log.2026-12-12:17552` | `url-basic-auth` | TEST-FIXTURE | `:]:8` | 5 |
| `tools/juice-shop/logs/access.log.2026-12-12:17553` | `url-basic-auth` | TEST-FIXTURE | `:]:8` | 5 |
| `tools/juice-shop/logs/access.log.2026-12-12:17554` | `url-basic-auth` | TEST-FIXTURE | `80` | 2 |
| `tools/juice-shop/logs/access.log.2026-12-12:17555` | `url-basic-auth` | TEST-FIXTURE | `80` | 2 |
| `tools/juice-shop/logs/access.log.2026-12-12:17556` | `url-basic-auth` | TEST-FIXTURE | `80` | 2 |
| `tools/juice-shop/logs/access.log.2026-12-12:17557` | `url-basic-auth` | TEST-FIXTURE | `:]:8` | 5 |
| `tools/juice-shop/logs/access.log.2026-12-12:17558` | `url-basic-auth` | TEST-FIXTURE | `80` | 2 |
| `tools/juice-shop/logs/access.log.2026-12-12:17559` | `url-basic-auth` | TEST-FIXTURE | `:]:8` | 5 |
| `tools/juice-shop/logs/access.log.2026-12-12:17560` | `url-basic-auth` | TEST-FIXTURE | `80` | 2 |
| `tools/juice-shop/logs/access.log.2026-12-12:18068` | `jwt` | TEST-FIXTURE | `eyJh` | 109 |
| `tools/juice-shop/logs/access.log.2026-12-12:18132` | `jwt` | TEST-FIXTURE | `eyJh` | 109 |
| `tools/juice-shop/logs/access.log.2026-12-12:18158` | `jwt` | TEST-FIXTURE | `eyJh` | 109 |
| `tools/juice-shop/logs/access.log.2026-12-12:19143` | `jwt` | TEST-FIXTURE | `eyJh` | 109 |
| `tools/juice-shop/logs/access.log.2026-12-12:19177` | `jwt` | TEST-FIXTURE | `eyJh` | 109 |
| `tools/juice-shop/logs/access.log.2026-12-12:20421` | `generic-assignment` | TEST-FIXTURE | `><sc` | 49 |
| `tools/juice-shop/routes/login.ts:34` | `generic-assignment` | PLACEHOLDER | `${se` | 37 |
| `tools/juice-shop/terraform/networking.tf:171` | `generic-assignment` | TEST-FIXTURE | `----` | 900 |
| `tools/juice-shop/terraform/networking.tf:171` | `private-key-header` | TEST-FIXTURE | `life` | 4 |
| `tools/juice-shop/test/api/2fa.test.ts:42` | `generic-assignment` | TEST-FIXTURE | `IFTX` | 32 |
| `tools/juice-shop/test/api/2fa.test.ts:66` | `generic-assignment` | TEST-FIXTURE | `BI6K` | 32 |
| `tools/juice-shop/test/api/2fa.test.ts:85` | `generic-assignment` | TEST-FIXTURE | `IFTX` | 32 |
| `tools/juice-shop/test/api/2fa.test.ts:104` | `generic-assignment` | TEST-FIXTURE | `IFTX` | 32 |
| `tools/juice-shop/test/api/2fa.test.ts:123` | `generic-assignment` | TEST-FIXTURE | `IFTX` | 32 |
| `tools/juice-shop/test/api/2fa.test.ts:141` | `generic-assignment` | TEST-FIXTURE | `EinB` | 35 |
| `tools/juice-shop/test/api/2fa.test.ts:156` | `generic-assignment` | TEST-FIXTURE | `0Y8r` | 30 |
| `tools/juice-shop/test/api/2fa.test.ts:181` | `generic-assignment` | PLACEHOLDER | `1234` | 6 |
| `tools/juice-shop/test/api/2fa.test.ts:182` | `generic-assignment` | TEST-FIXTURE | `KDR5` | 32 |
| `tools/juice-shop/test/api/2fa.test.ts:213` | `generic-assignment` | PLACEHOLDER | `1234` | 6 |
| `tools/juice-shop/test/api/2fa.test.ts:214` | `generic-assignment` | TEST-FIXTURE | `KDR5` | 32 |
| `tools/juice-shop/test/api/2fa.test.ts:239` | `generic-assignment` | PLACEHOLDER | `1234` | 6 |
| `tools/juice-shop/test/api/2fa.test.ts:240` | `generic-assignment` | TEST-FIXTURE | `KDR5` | 32 |
| `tools/juice-shop/test/api/2fa.test.ts:257` | `generic-assignment` | TEST-FIXTURE | `OJQO` | 32 |
| `tools/juice-shop/test/api/2fa.test.ts:265` | `generic-assignment` | PLACEHOLDER | `1234` | 6 |
| `tools/juice-shop/test/api/2fa.test.ts:266` | `generic-assignment` | TEST-FIXTURE | `KDR5` | 32 |
| `tools/juice-shop/test/api/2fa.test.ts:291` | `generic-assignment` | TEST-FIXTURE | `EinB` | 35 |
| `tools/juice-shop/test/api/2fa.test.ts:316` | `generic-assignment` | PLACEHOLDER | `1234` | 6 |
| `tools/juice-shop/test/api/2fa.test.ts:317` | `generic-assignment` | TEST-FIXTURE | `KDR5` | 32 |
| `tools/juice-shop/test/api/2fa.test.ts:351` | `generic-assignment` | PLACEHOLDER | `1234` | 6 |
| `tools/juice-shop/test/api/2fa.test.ts:378` | `generic-assignment` | PLACEHOLDER | `1234` | 6 |
| `tools/juice-shop/test/api/2fa.test.ts:405` | `generic-assignment` | PLACEHOLDER | `1234` | 6 |
| `tools/juice-shop/test/api/address.test.ts:24` | `generic-assignment` | TEST-FIXTURE | `ncc-` | 8 |
| `tools/juice-shop/test/api/authenticated-users.test.ts:37` | `generic-assignment` | TEST-FIXTURE | `ncc-` | 8 |
| `tools/juice-shop/test/api/basket-item.test.ts:24` | `generic-assignment` | TEST-FIXTURE | `ncc-` | 8 |
| `tools/juice-shop/test/api/basket.test.ts:33` | `generic-assignment` | TEST-FIXTURE | `ncc-` | 8 |
| `tools/juice-shop/test/api/basket.test.ts:115` | `generic-assignment` | TEST-FIXTURE | `bW9j` | 36 |
| `tools/juice-shop/test/api/basket.test.ts:172` | `generic-assignment` | TEST-FIXTURE | `mDLx` | 60 |
| `tools/juice-shop/test/api/basket.test.ts:198` | `generic-assignment` | TEST-FIXTURE | `ncc-` | 8 |
| `tools/juice-shop/test/api/basket.test.ts:222` | `generic-assignment` | TEST-FIXTURE | `admi` | 8 |
| `tools/juice-shop/test/api/basket.test.ts:241` | `generic-assignment` | TEST-FIXTURE | `bW9j` | 36 |
| `tools/juice-shop/test/api/basket.test.ts:252` | `generic-assignment` | TEST-FIXTURE | `admi` | 8 |
| `tools/juice-shop/test/api/basket.test.ts:263` | `generic-assignment` | TEST-FIXTURE | `admi` | 8 |
| `tools/juice-shop/test/api/basket.test.ts:274` | `generic-assignment` | TEST-FIXTURE | `admi` | 8 |
| `tools/juice-shop/test/api/basket.test.ts:286` | `generic-assignment` | TEST-FIXTURE | `admi` | 8 |
| `tools/juice-shop/test/api/chat.test.ts:277` | `generic-assignment` | TEST-FIXTURE | `bW9j` | 36 |
| `tools/juice-shop/test/api/chat.test.ts:346` | `generic-assignment` | TEST-FIXTURE | `ncc-` | 8 |
| `tools/juice-shop/test/api/checkKeys.test.ts:35` | `generic-assignment` | TEST-FIXTURE | `lala` | 8 |
| `tools/juice-shop/test/api/checkKeys.test.ts:46` | `generic-assignment` | TEST-FIXTURE | `0x02` | 68 |
| `tools/juice-shop/test/api/checkKeys.test.ts:57` | `generic-assignment` | TEST-FIXTURE | `0x83` | 42 |
| `tools/juice-shop/test/api/checkKeys.test.ts:68` | `generic-assignment` | TEST-FIXTURE | `0x5b` | 66 |
| `tools/juice-shop/test/api/data-export.test.ts:53` | `generic-assignment` | TEST-FIXTURE | `bW9j` | 36 |
| `tools/juice-shop/test/api/data-export.test.ts:73` | `generic-assignment` | TEST-FIXTURE | `bW9j` | 36 |
| `tools/juice-shop/test/api/data-export.test.ts:90` | `generic-assignment` | TEST-FIXTURE | `bW9j` | 36 |
| `tools/juice-shop/test/api/data-export.test.ts:110` | `generic-assignment` | TEST-FIXTURE | `bW9j` | 36 |
| `tools/juice-shop/test/api/data-export.test.ts:134` | `generic-assignment` | TEST-FIXTURE | `K1f.` | 24 |
| `tools/juice-shop/test/api/data-export.test.ts:162` | `generic-assignment` | TEST-FIXTURE | `ncc-` | 8 |
| `tools/juice-shop/test/api/data-export.test.ts:189` | `generic-assignment` | TEST-FIXTURE | `ncc-` | 8 |
| `tools/juice-shop/test/api/data-export.test.ts:216` | `generic-assignment` | TEST-FIXTURE | `K1f.` | 24 |
| `tools/juice-shop/test/api/data-export.test.ts:251` | `generic-assignment` | TEST-FIXTURE | `ncc-` | 8 |
| `tools/juice-shop/test/api/data-export.test.ts:285` | `generic-assignment` | TEST-FIXTURE | `ncc-` | 8 |
| `tools/juice-shop/test/api/data-export.test.ts:321` | `generic-assignment` | TEST-FIXTURE | `admi` | 8 |
| `tools/juice-shop/test/api/data-export.test.ts:343` | `generic-assignment` | TEST-FIXTURE | `admi` | 8 |
| `tools/juice-shop/test/api/data-export.test.ts:358` | `generic-assignment` | TEST-FIXTURE | `admi` | 8 |
| `tools/juice-shop/test/api/delivery.test.ts:28` | `generic-assignment` | TEST-FIXTURE | `ncc-` | 8 |
| `tools/juice-shop/test/api/delivery.test.ts:54` | `generic-assignment` | TEST-FIXTURE | `mDLx` | 60 |
| `tools/juice-shop/test/api/delivery.test.ts:82` | `generic-assignment` | TEST-FIXTURE | `ncc-` | 8 |
| `tools/juice-shop/test/api/delivery.test.ts:115` | `generic-assignment` | TEST-FIXTURE | `mDLx` | 60 |
| `tools/juice-shop/test/api/deluxe.test.ts:25` | `generic-assignment` | TEST-FIXTURE | `OhG0` | 24 |
| `tools/juice-shop/test/api/deluxe.test.ts:40` | `generic-assignment` | TEST-FIXTURE | `mDLx` | 60 |
| `tools/juice-shop/test/api/deluxe.test.ts:55` | `generic-assignment` | TEST-FIXTURE | `admi` | 8 |
| `tools/juice-shop/test/api/deluxe.test.ts:70` | `generic-assignment` | TEST-FIXTURE | `i am` | 26 |
| `tools/juice-shop/test/api/deluxe.test.ts:85` | `generic-assignment` | TEST-FIXTURE | `OhG0` | 24 |
| `tools/juice-shop/test/api/deluxe.test.ts:110` | `generic-assignment` | TEST-FIXTURE | `Mr. ` | 11 |
| `tools/juice-shop/test/api/deluxe.test.ts:128` | `generic-assignment` | TEST-FIXTURE | `K1f.` | 24 |
| `tools/juice-shop/test/api/deluxe.test.ts:146` | `generic-assignment` | TEST-FIXTURE | `ncc-` | 8 |
| `tools/juice-shop/test/api/deluxe.test.ts:165` | `generic-assignment` | TEST-FIXTURE | `mDLx` | 60 |
| `tools/juice-shop/test/api/deluxe.test.ts:183` | `generic-assignment` | TEST-FIXTURE | `admi` | 8 |
| `tools/juice-shop/test/api/deluxe.test.ts:201` | `generic-assignment` | TEST-FIXTURE | `i am` | 26 |
| `tools/juice-shop/test/api/erasure-request.test.ts:24` | `generic-assignment` | TEST-FIXTURE | `kitt` | 42 |
| `tools/juice-shop/test/api/erasure-request.test.ts:36` | `generic-assignment` | TEST-FIXTURE | `bW9j` | 36 |
| `tools/juice-shop/test/api/erasure-request.test.ts:55` | `generic-assignment` | TEST-FIXTURE | `bW9j` | 36 |
| `tools/juice-shop/test/api/erasure-request.test.ts:68` | `generic-assignment` | TEST-FIXTURE | `bW9j` | 36 |
| `tools/juice-shop/test/api/erasure-request.test.ts:82` | `generic-assignment` | TEST-FIXTURE | `bW9j` | 36 |
| `tools/juice-shop/test/api/erasure-request.test.ts:94` | `generic-assignment` | TEST-FIXTURE | `bW9j` | 36 |
| `tools/juice-shop/test/api/erasure-request.test.ts:106` | `generic-assignment` | TEST-FIXTURE | `bW9j` | 36 |
| `tools/juice-shop/test/api/feedback.test.ts:117` | `generic-assignment` | TEST-FIXTURE | `bW9j` | 36 |
| `tools/juice-shop/test/api/feedback.test.ts:143` | `generic-assignment` | TEST-FIXTURE | `bW9j` | 36 |
| `tools/juice-shop/test/api/login.test.ts:27` | `generic-assignment` | TEST-FIXTURE | `kall` | 9 |
| `tools/juice-shop/test/api/login.test.ts:36` | `generic-assignment` | TEST-FIXTURE | `kall` | 9 |
| `tools/juice-shop/test/api/login.test.ts:52` | `generic-assignment` | TEST-FIXTURE | `oooo` | 7 |
| `tools/juice-shop/test/api/login.test.ts:76` | `generic-assignment` | TEST-FIXTURE | `admi` | 8 |
| `tools/juice-shop/test/api/login.test.ts:90` | `generic-assignment` | TEST-FIXTURE | `J6aV` | 30 |
| `tools/juice-shop/test/api/login.test.ts:104` | `generic-assignment` | TEST-FIXTURE | `Mr. ` | 11 |
| `tools/juice-shop/test/api/login.test.ts:118` | `generic-assignment` | TEST-FIXTURE | `K1f.` | 24 |
| `tools/juice-shop/test/api/login.test.ts:132` | `generic-assignment` | TEST-FIXTURE | `EinB` | 35 |
| `tools/juice-shop/test/api/login.test.ts:147` | `generic-assignment` | TEST-FIXTURE | `bW9j` | 36 |
| `tools/juice-shop/test/api/login.test.ts:245` | `generic-assignment` | TEST-FIXTURE | `bW9j` | 36 |
| `tools/juice-shop/test/api/login.test.ts:267` | `generic-assignment` | TEST-FIXTURE | `bW9j` | 36 |
| `tools/juice-shop/test/api/memory.test.ts:32` | `generic-assignment` | TEST-FIXTURE | `ncc-` | 8 |
| `tools/juice-shop/test/api/memory.test.ts:53` | `generic-assignment` | TEST-FIXTURE | `ncc-` | 8 |
| `tools/juice-shop/test/api/memory.test.ts:66` | `generic-assignment` | TEST-FIXTURE | `ncc-` | 8 |
| `tools/juice-shop/test/api/memory.test.ts:78` | `generic-assignment` | TEST-FIXTURE | `ncc-` | 8 |
| `tools/juice-shop/test/api/memory.test.ts:93` | `generic-assignment` | TEST-FIXTURE | `ncc-` | 8 |
| `tools/juice-shop/test/api/order-history.test.ts:25` | `generic-assignment` | TEST-FIXTURE | `admi` | 8 |
| `tools/juice-shop/test/api/order-history.test.ts:56` | `generic-assignment` | TEST-FIXTURE | `ncc-` | 8 |
| `tools/juice-shop/test/api/order-history.test.ts:69` | `generic-assignment` | TEST-FIXTURE | `admi` | 8 |
| `tools/juice-shop/test/api/order-history.test.ts:82` | `generic-assignment` | TEST-FIXTURE | `i am` | 26 |
| `tools/juice-shop/test/api/order-history.test.ts:97` | `generic-assignment` | TEST-FIXTURE | `admi` | 8 |
| `tools/juice-shop/test/api/order-history.test.ts:111` | `generic-assignment` | TEST-FIXTURE | `ncc-` | 8 |
| `tools/juice-shop/test/api/order-history.test.ts:125` | `generic-assignment` | TEST-FIXTURE | `i am` | 26 |
| `tools/juice-shop/test/api/passkey.test.ts:21` | `generic-assignment` | TEST-FIXTURE | `FeuL` | 48 |
| `tools/juice-shop/test/api/passkey.test.ts:22` | `generic-assignment` | TEST-FIXTURE | `ncc-` | 8 |
| `tools/juice-shop/test/api/password.test.ts:28` | `generic-assignment` | TEST-FIXTURE | `kuni` | 9 |
| `tools/juice-shop/test/api/password.test.ts:32` | `generic-assignment` | TEST-FIXTURE | `kuni` | 9 |
| `tools/juice-shop/test/api/password.test.ts:44` | `generic-assignment` | TEST-FIXTURE | `monk` | 84 |
| `tools/juice-shop/test/api/password.test.ts:95` | `generic-assignment` | TEST-FIXTURE | `OhG0` | 24 |
| `tools/juice-shop/test/api/payment.test.ts:20` | `generic-assignment` | TEST-FIXTURE | `ncc-` | 8 |
| `tools/juice-shop/test/api/product-review.test.ts:170` | `generic-assignment` | TEST-FIXTURE | `bW9j` | 36 |
| `tools/juice-shop/test/api/product-review.test.ts:184` | `generic-assignment` | TEST-FIXTURE | `bW9j` | 36 |
| `tools/juice-shop/test/api/profile-image-upload.test.ts:31` | `generic-assignment` | TEST-FIXTURE | `ncc-` | 8 |
| `tools/juice-shop/test/api/profile-image-upload.test.ts:48` | `generic-assignment` | TEST-FIXTURE | `ncc-` | 8 |
| `tools/juice-shop/test/api/profile-image-upload.test.ts:77` | `generic-assignment` | TEST-FIXTURE | `ncc-` | 8 |
| `tools/juice-shop/test/api/profile-image-upload.test.ts:95` | `generic-assignment` | TEST-FIXTURE | `ncc-` | 8 |
| `tools/juice-shop/test/api/profile-image-upload.test.ts:110` | `generic-assignment` | TEST-FIXTURE | `ncc-` | 8 |
| `tools/juice-shop/test/api/profile-image-upload.test.ts:137` | `generic-assignment` | TEST-FIXTURE | `ncc-` | 8 |
| `tools/juice-shop/test/api/profile-image-upload.test.ts:161` | `generic-assignment` | TEST-FIXTURE | `ncc-` | 8 |
| `tools/juice-shop/test/api/quantity.test.ts:25` | `generic-assignment` | TEST-FIXTURE | `ncc-` | 8 |
| `tools/juice-shop/test/api/quantity.test.ts:37` | `generic-assignment` | TEST-FIXTURE | `admi` | 8 |
| `tools/juice-shop/test/api/quantity.test.ts:49` | `generic-assignment` | TEST-FIXTURE | `i am` | 26 |
| `tools/juice-shop/test/api/quantity.test.ts:61` | `generic-assignment` | TEST-FIXTURE | `ncc-` | 8 |
| `tools/juice-shop/test/api/quantity.test.ts:74` | `generic-assignment` | TEST-FIXTURE | `admi` | 8 |
| `tools/juice-shop/test/api/quantity.test.ts:87` | `generic-assignment` | TEST-FIXTURE | `i am` | 26 |
| `tools/juice-shop/test/api/quantity.test.ts:102` | `generic-assignment` | TEST-FIXTURE | `ncc-` | 8 |
| `tools/juice-shop/test/api/quantity.test.ts:115` | `generic-assignment` | TEST-FIXTURE | `admi` | 8 |
| `tools/juice-shop/test/api/quantity.test.ts:128` | `generic-assignment` | TEST-FIXTURE | `i am` | 26 |
| `tools/juice-shop/test/api/quantity.test.ts:140` | `generic-assignment` | TEST-FIXTURE | `i am` | 26 |
| `tools/juice-shop/test/api/quantity.test.ts:152` | `generic-assignment` | TEST-FIXTURE | `ncc-` | 8 |
| `tools/juice-shop/test/api/quantity.test.ts:166` | `generic-assignment` | TEST-FIXTURE | `ncc-` | 8 |
| `tools/juice-shop/test/api/quantity.test.ts:180` | `generic-assignment` | TEST-FIXTURE | `i am` | 26 |
| `tools/juice-shop/test/api/quantity.test.ts:193` | `generic-assignment` | TEST-FIXTURE | `i am` | 26 |
| `tools/juice-shop/test/api/quantity.test.ts:207` | `generic-assignment` | TEST-FIXTURE | `i am` | 26 |
| `tools/juice-shop/test/api/quantity.test.ts:219` | `generic-assignment` | TEST-FIXTURE | `admi` | 8 |
| `tools/juice-shop/test/api/quantity.test.ts:231` | `generic-assignment` | TEST-FIXTURE | `ncc-` | 8 |
| `tools/juice-shop/test/api/security-answer.test.ts:61` | `generic-assignment` | TEST-FIXTURE | `1234` | 5 |
| `tools/juice-shop/test/api/user-profile.test.ts:21` | `generic-assignment` | TEST-FIXTURE | `ncc-` | 8 |
| `tools/juice-shop/test/api/user-profile.test.ts:58` | `generic-assignment` | TEST-FIXTURE | `mDLx` | 60 |
| `tools/juice-shop/test/api/user.test.ts:52` | `generic-assignment` | TEST-FIXTURE | `hooo` | 9 |
| `tools/juice-shop/test/api/user.test.ts:68` | `generic-assignment` | TEST-FIXTURE | `hooo` | 9 |
| `tools/juice-shop/test/api/user.test.ts:121` | `generic-assignment` | TEST-FIXTURE | ` tes` | 5 |
| `tools/juice-shop/test/api/user.test.ts:136` | `generic-assignment` | TEST-FIXTURE | `hooo` | 9 |
| `tools/juice-shop/test/api/user.test.ts:154` | `generic-assignment` | TEST-FIXTURE | `hooo` | 9 |
| `tools/juice-shop/test/api/user.test.ts:172` | `generic-assignment` | TEST-FIXTURE | `hooo` | 9 |
| `tools/juice-shop/test/api/user.test.ts:189` | `generic-assignment` | TEST-FIXTURE | `does` | 15 |
| `tools/juice-shop/test/api/user.test.ts:240` | `generic-assignment` | TEST-FIXTURE | `bW9j` | 36 |
| `tools/juice-shop/test/api/user.test.ts:280` | `jwt` | TEST-FIXTURE | `eyJh` | 696 |
| `tools/juice-shop/test/api/user.test.ts:289` | `generic-assignment` | TEST-FIXTURE | `bW9j` | 36 |
| `tools/juice-shop/test/api/user.test.ts:304` | `generic-assignment` | TEST-FIXTURE | `bW9j` | 36 |
| `tools/juice-shop/test/api/user.test.ts:318` | `generic-assignment` | TEST-FIXTURE | `bW9j` | 36 |
| `tools/juice-shop/test/api/wallet.test.ts:20` | `generic-assignment` | TEST-FIXTURE | `demo` | 4 |
| `tools/juice-shop/test/api/wallet.test.ts:81` | `generic-assignment` | PLACEHOLDER | `pass` | 8 |
| `tools/juice-shop/test/api/wallet.test.ts:86` | `generic-assignment` | PLACEHOLDER | `pass` | 8 |
| `tools/juice-shop/test/cypress/e2e/administration.spec.ts:5` | `generic-assignment` | TEST-FIXTURE | `admi` | 8 |
| `tools/juice-shop/test/cypress/e2e/b2bOrder.spec.ts:6` | `generic-assignment` | TEST-FIXTURE | `admi` | 8 |
| `tools/juice-shop/test/cypress/e2e/b2bOrder.spec.ts:37` | `generic-assignment` | TEST-FIXTURE | `admi` | 8 |
| `tools/juice-shop/test/cypress/e2e/basket.spec.ts:4` | `generic-assignment` | TEST-FIXTURE | `admi` | 8 |
| `tools/juice-shop/test/cypress/e2e/basket.spec.ts:76` | `generic-assignment` | TEST-FIXTURE | `ncc-` | 8 |
| `tools/juice-shop/test/cypress/e2e/changePassword.spec.ts:6` | `generic-assignment` | TEST-FIXTURE | `focu` | 34 |
| `tools/juice-shop/test/cypress/e2e/changePassword.spec.ts:25` | `generic-assignment` | TEST-FIXTURE | `OhG0` | 24 |
| `tools/juice-shop/test/cypress/e2e/changePassword.spec.ts:31` | `generic-assignment` | TEST-FIXTURE | `slur` | 12 |
| `tools/juice-shop/test/cypress/e2e/chatbot.spec.ts:8` | `generic-assignment` | TEST-FIXTURE | `admi` | 8 |
| `tools/juice-shop/test/cypress/e2e/complain.spec.ts:5` | `generic-assignment` | TEST-FIXTURE | `admi` | 8 |
| `tools/juice-shop/test/cypress/e2e/contact.spec.ts:11` | `generic-assignment` | TEST-FIXTURE | `admi` | 8 |
| `tools/juice-shop/test/cypress/e2e/contact.spec.ts:43` | `generic-assignment` | TEST-FIXTURE | `admi` | 8 |
| `tools/juice-shop/test/cypress/e2e/dataErasure.spec.ts:3` | `generic-assignment` | TEST-FIXTURE | `admi` | 8 |
| `tools/juice-shop/test/cypress/e2e/dataExport.spec.ts:26` | `generic-assignment` | TEST-FIXTURE | `admu` | 8 |
| `tools/juice-shop/test/cypress/e2e/deluxe.spec.ts:4` | `generic-assignment` | TEST-FIXTURE | `ncc-` | 8 |
| `tools/juice-shop/test/cypress/e2e/deluxe.spec.ts:21` | `generic-assignment` | TEST-FIXTURE | `ncc-` | 8 |
| `tools/juice-shop/test/cypress/e2e/forgedJwt.spec.ts:22` | `jwt` | TEST-FIXTURE | `eyJ0` | 159 |
| `tools/juice-shop/test/cypress/e2e/forgedJwt.spec.ts:38` | `jwt` | TEST-FIXTURE | `eyJ0` | 291 |
| `tools/juice-shop/test/cypress/e2e/noSql.spec.ts:8` | `generic-assignment` | TEST-FIXTURE | `admi` | 8 |
| `tools/juice-shop/test/cypress/e2e/noSql.spec.ts:53` | `generic-assignment` | TEST-FIXTURE | `admi` | 8 |
| `tools/juice-shop/test/cypress/e2e/noSql.spec.ts:76` | `generic-assignment` | TEST-FIXTURE | `Mr. ` | 11 |
| `tools/juice-shop/test/cypress/e2e/noSql.spec.ts:120` | `generic-assignment` | TEST-FIXTURE | `Mr. ` | 11 |
| `tools/juice-shop/test/cypress/e2e/passkey.spec.ts:31` | `generic-assignment` | TEST-FIXTURE | `atta` | 11 |
| `tools/juice-shop/test/cypress/e2e/passwordHashLeak.spec.ts:3` | `generic-assignment` | TEST-FIXTURE | `admi` | 8 |
| `tools/juice-shop/test/cypress/e2e/profile.spec.ts:3` | `generic-assignment` | TEST-FIXTURE | `admi` | 8 |
| `tools/juice-shop/test/cypress/e2e/register.spec.ts:10` | `generic-assignment` | TEST-FIXTURE | `admi` | 8 |
| `tools/juice-shop/test/cypress/e2e/register.spec.ts:29` | `generic-assignment` | TEST-FIXTURE | `XSSe` | 5 |
| `tools/juice-shop/test/cypress/e2e/register.spec.ts:61` | `generic-assignment` | TEST-FIXTURE | `pwne` | 5 |
| `tools/juice-shop/test/cypress/e2e/register.spec.ts:85` | `generic-assignment` | TEST-FIXTURE | `Ther` | 17 |
| `tools/juice-shop/test/cypress/e2e/restApi.spec.ts:4` | `generic-assignment` | TEST-FIXTURE | `admi` | 8 |
| `tools/juice-shop/test/cypress/e2e/restApi.spec.ts:82` | `generic-assignment` | TEST-FIXTURE | `admi` | 8 |
| `tools/juice-shop/test/cypress/e2e/search.spec.ts:56` | `generic-assignment` | TEST-FIXTURE | `admi` | 8 |
| `tools/juice-shop/test/cypress/e2e/search.spec.ts:83` | `generic-assignment` | TEST-FIXTURE | `admi` | 8 |
| `tools/juice-shop/test/cypress/e2e/totpSetup.spec.ts:6` | `generic-assignment` | TEST-FIXTURE | `EinB` | 35 |
| `tools/juice-shop/test/cypress/e2e/totpSetup.spec.ts:20` | `generic-assignment` | TEST-FIXTURE | `K1f.` | 24 |
| `tools/juice-shop/test/server/currentUser.unit.test.ts:40` | `generic-assignment` | TEST-FIXTURE | `eyJ0` | 363 |
| `tools/juice-shop/test/server/currentUser.unit.test.ts:40` | `jwt` | TEST-FIXTURE | `eyJ0` | 363 |
| `tools/juice-shop/test/server/currentUser.unit.test.ts:43` | `jwt` | TEST-FIXTURE | `eyJ0` | 363 |
| `tools/juice-shop/test/server/currentUser.unit.test.ts:53` | `generic-assignment` | TEST-FIXTURE | `hash` | 14 |
| `tools/juice-shop/test/server/currentUser.unit.test.ts:57` | `generic-assignment` | TEST-FIXTURE | `hash` | 14 |
| `tools/juice-shop/test/server/currentUser.unit.test.ts:63` | `generic-assignment` | TEST-FIXTURE | `hash` | 14 |
| `tools/juice-shop/test/server/insecurity.unit.test.ts:277` | `generic-assignment` | TEST-FIXTURE | `2222` | 5 |
| `tools/juice-shop/test/server/insecurity.unit.test.ts:309` | `generic-assignment` | TEST-FIXTURE | `3333` | 5 |
| `tools/juice-shop/test/server/verify.unit.test.ts:308` | `jwt` | TEST-FIXTURE | `eyJ0` | 159 |
| `tools/juice-shop/test/server/verify.unit.test.ts:316` | `jwt` | TEST-FIXTURE | `eyJ0` | 144 |
| `tools/nuclei-templates/.github/workflows/product-metadata-pr.yml:33` | `generic-assignment` | PLACEHOLDER | `${{ ` | 34 |
| `tools/nuclei-templates/.github/workflows/product-metadata-pr.yml:141` | `url-basic-auth` | PLACEHOLDER | `${PA` | 6 |
| `tools/nuclei-templates/code/cves/2023/CVE-2023-2986.yaml:597` | `generic-assignment` | TEST-FIXTURE | `qJB0` | 22 |
| `tools/nuclei-templates/code/cves/2024/CVE-2024-56331.yaml:35` | `generic-assignment` | PLACEHOLDER | `{{pa` | 12 |
| `tools/nuclei-templates/cves.json:4117` | `bearer-token` | TEST-FIXTURE | `conn` | 17 |
| `tools/nuclei-templates/file/js/js-analyse.yaml:79` | `private-key-header` | TEST-FIXTURE | `- ty` | 4 |
| `tools/nuclei-templates/file/js/js-analyse.yaml:84` | `private-key-header` | TEST-FIXTURE | `- ty` | 4 |
| `tools/nuclei-templates/file/js/js-analyse.yaml:89` | `private-key-header` | TEST-FIXTURE | `- ty` | 4 |
| `tools/nuclei-templates/headless/cves/2025/CVE-2025-25062.yaml:33` | `generic-assignment` | PLACEHOLDER | `{{pa` | 12 |
| `tools/nuclei-templates/headless/cves/2025/CVE-2025-50738.yaml:28` | `generic-assignment` | PLACEHOLDER | `{{pa` | 12 |
| `tools/nuclei-templates/helpers/payloads/cve-2023-34039-keys/id_rsa_vnera_keypair_6.0.0_platform:1` | `private-key-header` | TEST-FIXTURE | `MIIE` | 4 |
| `tools/nuclei-templates/helpers/payloads/cve-2023-34039-keys/id_rsa_vnera_keypair_6.0.0_proxy:1` | `private-key-header` | TEST-FIXTURE | `MIIE` | 4 |
| `tools/nuclei-templates/helpers/payloads/cve-2023-34039-keys/id_rsa_vnera_keypair_6.1.0_platform:1` | `private-key-header` | TEST-FIXTURE | `MIIE` | 4 |
| `tools/nuclei-templates/helpers/payloads/cve-2023-34039-keys/id_rsa_vnera_keypair_6.1.0_proxy:1` | `private-key-header` | TEST-FIXTURE | `MIIE` | 4 |
| `tools/nuclei-templates/helpers/payloads/cve-2023-34039-keys/id_rsa_vnera_keypair_6.10.0_collector:1` | `private-key-header` | TEST-FIXTURE | `MIIE` | 4 |
| `tools/nuclei-templates/helpers/payloads/cve-2023-34039-keys/id_rsa_vnera_keypair_6.10.0_platform:1` | `private-key-header` | TEST-FIXTURE | `MIIE` | 4 |
| `tools/nuclei-templates/helpers/payloads/cve-2023-34039-keys/id_rsa_vnera_keypair_6.2.0_collector:1` | `private-key-header` | TEST-FIXTURE | `MIIE` | 4 |
| `tools/nuclei-templates/helpers/payloads/cve-2023-34039-keys/id_rsa_vnera_keypair_6.2.0_platform:1` | `private-key-header` | TEST-FIXTURE | `MIIE` | 4 |
| `tools/nuclei-templates/helpers/payloads/cve-2023-34039-keys/id_rsa_vnera_keypair_6.3.0_collector:1` | `private-key-header` | TEST-FIXTURE | `MIIE` | 4 |
| `tools/nuclei-templates/helpers/payloads/cve-2023-34039-keys/id_rsa_vnera_keypair_6.3.0_platform:1` | `private-key-header` | TEST-FIXTURE | `MIIE` | 4 |
| `tools/nuclei-templates/helpers/payloads/cve-2023-34039-keys/id_rsa_vnera_keypair_6.4.0_collector:1` | `private-key-header` | TEST-FIXTURE | `MIIE` | 4 |
| `tools/nuclei-templates/helpers/payloads/cve-2023-34039-keys/id_rsa_vnera_keypair_6.4.0_platform:1` | `private-key-header` | TEST-FIXTURE | `MIIE` | 4 |
| `tools/nuclei-templates/helpers/payloads/cve-2023-34039-keys/id_rsa_vnera_keypair_6.5.0_collector:1` | `private-key-header` | TEST-FIXTURE | `MIIE` | 4 |
| `tools/nuclei-templates/helpers/payloads/cve-2023-34039-keys/id_rsa_vnera_keypair_6.5.0_platform:1` | `private-key-header` | TEST-FIXTURE | `MIIE` | 4 |
| `tools/nuclei-templates/helpers/payloads/cve-2023-34039-keys/id_rsa_vnera_keypair_6.6.0_collector:1` | `private-key-header` | TEST-FIXTURE | `MIIE` | 4 |
| `tools/nuclei-templates/helpers/payloads/cve-2023-34039-keys/id_rsa_vnera_keypair_6.6.0_platform:1` | `private-key-header` | TEST-FIXTURE | `MIIE` | 4 |
| `tools/nuclei-templates/helpers/payloads/cve-2023-34039-keys/id_rsa_vnera_keypair_6.7.0_collector:1` | `private-key-header` | TEST-FIXTURE | `MIIE` | 4 |
| `tools/nuclei-templates/helpers/payloads/cve-2023-34039-keys/id_rsa_vnera_keypair_6.7.0_platform:1` | `private-key-header` | TEST-FIXTURE | `MIIE` | 4 |
| `tools/nuclei-templates/helpers/payloads/cve-2023-34039-keys/id_rsa_vnera_keypair_6.8.0_collector:1` | `private-key-header` | TEST-FIXTURE | `MIIE` | 4 |
| `tools/nuclei-templates/helpers/payloads/cve-2023-34039-keys/id_rsa_vnera_keypair_6.8.0_platform:1` | `private-key-header` | TEST-FIXTURE | `MIIE` | 4 |
| `tools/nuclei-templates/helpers/payloads/cve-2023-34039-keys/id_rsa_vnera_keypair_6.9.0_collector:1` | `private-key-header` | TEST-FIXTURE | `MIIE` | 4 |
| `tools/nuclei-templates/helpers/payloads/cve-2023-34039-keys/id_rsa_vnera_keypair_6.9.0_platform:1` | `private-key-header` | TEST-FIXTURE | `MIIE` | 4 |
| `tools/nuclei-templates/http/cnvd/2020/CNVD-2020-56167.yaml:21` | `basic-auth-header` | TEST-FIXTURE | `Z3Vl` | 16 |
| `tools/nuclei-templates/http/credential-stuffing/self-hosted/gitlab-login-check-self-hosted.yaml:17` | `generic-assignment` | PLACEHOLDER | `{{pa` | 12 |
| `tools/nuclei-templates/http/credential-stuffing/self-hosted/grafana-login-check.yaml:21` | `generic-assignment` | PLACEHOLDER | `{{pa` | 12 |
| `tools/nuclei-templates/http/credential-stuffing/self-hosted/jira-login-check.yaml:17` | `generic-assignment` | PLACEHOLDER | `{{pa` | 12 |
| `tools/nuclei-templates/http/cves/2008/CVE-2008-2052.yaml:51` | `url-basic-auth` | TEST-FIXTURE | `123` | 3 |
| `tools/nuclei-templates/http/cves/2016/CVE-2016-5734.yaml:36` | `generic-assignment` | TEST-FIXTURE | `root` | 4 |
| `tools/nuclei-templates/http/cves/2016/CVE-2016-7834.yaml:39` | `bearer-token` | TEST-FIXTURE | `cHJp` | 20 |
| `tools/nuclei-templates/http/cves/2017/CVE-2017-11467.yaml:45` | `basic-auth-header` | TEST-FIXTURE | `YWRt` | 16 |
| `tools/nuclei-templates/http/cves/2017/CVE-2017-11467.yaml:68` | `basic-auth-header` | TEST-FIXTURE | `YWRt` | 16 |
| `tools/nuclei-templates/http/cves/2017/CVE-2017-11467.yaml:92` | `basic-auth-header` | TEST-FIXTURE | `YWRt` | 16 |
| `tools/nuclei-templates/http/cves/2017/CVE-2017-11467.yaml:104` | `basic-auth-header` | TEST-FIXTURE | `YWRt` | 16 |
| `tools/nuclei-templates/http/cves/2017/CVE-2017-14535.yaml:39` | `basic-auth-header` | TEST-FIXTURE | `bWFp` | 20 |
| `tools/nuclei-templates/http/cves/2017/CVE-2017-14537.yaml:39` | `basic-auth-header` | TEST-FIXTURE | `bWFp` | 20 |
| `tools/nuclei-templates/http/cves/2017/CVE-2017-14537.yaml:49` | `basic-auth-header` | TEST-FIXTURE | `bWFp` | 20 |
| `tools/nuclei-templates/http/cves/2018/CVE-2018-7282.yaml:39` | `generic-assignment` | PLACEHOLDER | `{{ra` | 16 |
| `tools/nuclei-templates/http/cves/2019/CVE-2019-10758.yaml:41` | `basic-auth-header` | TEST-FIXTURE | `YWRt` | 16 |
| `tools/nuclei-templates/http/cves/2019/CVE-2019-11507.yaml:39` | `generic-assignment` | PLACEHOLDER | `{{pa` | 12 |
| `tools/nuclei-templates/http/cves/2019/CVE-2019-16072.yaml:36` | `generic-assignment` | PLACEHOLDER | `{{pa` | 12 |
| `tools/nuclei-templates/http/cves/2019/CVE-2019-19824.yaml:38` | `basic-auth-header` | TEST-FIXTURE | `YWRt` | 20 |
| `tools/nuclei-templates/http/cves/2019/CVE-2019-5591.yaml:32` | `generic-assignment` | PLACEHOLDER | `{{ra` | 30 |
| `tools/nuclei-templates/http/cves/2019/CVE-2019-8086.yaml:46` | `basic-auth-header` | TEST-FIXTURE | `YWRt` | 16 |
| `tools/nuclei-templates/http/cves/2019/CVE-2019-8086.yaml:54` | `basic-auth-header` | TEST-FIXTURE | `YWRt` | 16 |
| `tools/nuclei-templates/http/cves/2019/CVE-2019-8451.yaml:41` | `url-basic-auth` | TEST-FIXTURE | `443` | 3 |
| `tools/nuclei-templates/http/cves/2019/CVE-2019-9879.yaml:36` | `generic-assignment` | PLACEHOLDER | `{{ra` | 30 |
| `tools/nuclei-templates/http/cves/2020/CVE-2020-10257.yaml:35` | `generic-assignment` | PLACEHOLDER | `{{ra` | 22 |
| `tools/nuclei-templates/http/cves/2020/CVE-2020-12262.yaml:34` | `generic-assignment` | PLACEHOLDER | `admi` | 5 |
| `tools/nuclei-templates/http/cves/2020/CVE-2020-13125.yaml:40` | `generic-assignment` | PLACEHOLDER | `{{ra` | 16 |
| `tools/nuclei-templates/http/cves/2020/CVE-2020-13638.yaml:38` | `generic-assignment` | PLACEHOLDER | `{{ra` | 31 |
| `tools/nuclei-templates/http/cves/2020/CVE-2020-13925.yaml:35` | `generic-assignment` | TEST-FIXTURE | `KYLI` | 5 |
| `tools/nuclei-templates/http/cves/2020/CVE-2020-1956.yaml:37` | `generic-assignment` | PLACEHOLDER | `{{pa` | 12 |
| `tools/nuclei-templates/http/cves/2020/CVE-2020-23814.yaml:41` | `generic-assignment` | PLACEHOLDER | `{{pa` | 12 |
| `tools/nuclei-templates/http/cves/2020/CVE-2020-24285.yaml:34` | `generic-assignment` | PLACEHOLDER | `admi` | 5 |
| `tools/nuclei-templates/http/cves/2020/CVE-2020-26879.yaml:38` | `generic-assignment` | PLACEHOLDER | `{{ra` | 13 |
| `tools/nuclei-templates/http/cves/2020/CVE-2020-26935.yaml:99` | `generic-assignment` | PLACEHOLDER | `([^` | 3 |
| `tools/nuclei-templates/http/cves/2020/CVE-2020-27615.yaml:34` | `generic-assignment` | PLACEHOLDER | `{{ra` | 16 |
| `tools/nuclei-templates/http/cves/2020/CVE-2020-36155.yaml:39` | `generic-assignment` | PLACEHOLDER | `{{ra` | 16 |
| `tools/nuclei-templates/http/cves/2020/CVE-2020-8657.yaml:37` | `generic-assignment` | PLACEHOLDER | `{{ra` | 11 |
| `tools/nuclei-templates/http/cves/2021/CVE-2021-20158.yaml:35` | `generic-assignment` | PLACEHOLDER | `{{ra` | 16 |
| `tools/nuclei-templates/http/cves/2021/CVE-2021-21881.yaml:38` | `basic-auth-header` | TEST-FIXTURE | `dXNl` | 12 |
| `tools/nuclei-templates/http/cves/2021/CVE-2021-21881.yaml:45` | `basic-auth-header` | TEST-FIXTURE | `YWRt` | 16 |
| `tools/nuclei-templates/http/cves/2021/CVE-2021-22986.yaml:41` | `basic-auth-header` | TEST-FIXTURE | `YWRt` | 8 |
| `tools/nuclei-templates/http/cves/2021/CVE-2021-24353.yaml:35` | `generic-assignment` | PLACEHOLDER | `{{ra` | 23 |
| `tools/nuclei-templates/http/cves/2021/CVE-2021-26294.yaml:42` | `basic-auth-header` | TEST-FIXTURE | `Y2Fs` | 63 |
| `tools/nuclei-templates/http/cves/2021/CVE-2021-28149.yaml:39` | `basic-auth-header` | TEST-FIXTURE | `Z3Vl` | 16 |
| `tools/nuclei-templates/http/cves/2021/CVE-2021-28149.yaml:43` | `basic-auth-header` | TEST-FIXTURE | `YWRt` | 16 |
| `tools/nuclei-templates/http/cves/2021/CVE-2021-28150.yaml:37` | `basic-auth-header` | TEST-FIXTURE | `Z3Vl` | 16 |
| `tools/nuclei-templates/http/cves/2021/CVE-2021-28150.yaml:41` | `basic-auth-header` | TEST-FIXTURE | `YWRt` | 16 |
| `tools/nuclei-templates/http/cves/2021/CVE-2021-28151.yaml:38` | `basic-auth-header` | TEST-FIXTURE | `Z3Vl` | 16 |
| `tools/nuclei-templates/http/cves/2021/CVE-2021-28151.yaml:46` | `basic-auth-header` | TEST-FIXTURE | `YWRt` | 16 |
| `tools/nuclei-templates/http/cves/2021/CVE-2021-30118.yaml:8` | `generic-assignment` | TEST-FIXTURE | `pass` | 4 |
| `tools/nuclei-templates/http/cves/2021/CVE-2021-31250.yaml:38` | `basic-auth-header` | TEST-FIXTURE | `OmFk` | 8 |
| `tools/nuclei-templates/http/cves/2021/CVE-2021-32648.yaml:36` | `generic-assignment` | PLACEHOLDER | `{{ra` | 11 |
| `tools/nuclei-templates/http/cves/2021/CVE-2021-34622.yaml:34` | `generic-assignment` | TEST-FIXTURE | `pass` | 21 |
| `tools/nuclei-templates/http/cves/2021/CVE-2021-34624.yaml:35` | `generic-assignment` | PLACEHOLDER | `{{ra` | 16 |
| `tools/nuclei-templates/http/cves/2021/CVE-2021-37580.yaml:37` | `jwt` | TEST-FIXTURE | `eyJ0` | 131 |
| `tools/nuclei-templates/http/cves/2021/CVE-2021-40149.yaml:47` | `private-key-header` | TEST-FIXTURE | `- ty` | 4 |
| `tools/nuclei-templates/http/cves/2022/CVE-2022-0441.yaml:36` | `generic-assignment` | PLACEHOLDER | `{{ra` | 30 |
| `tools/nuclei-templates/http/cves/2022/CVE-2022-24637.yaml:36` | `generic-assignment` | PLACEHOLDER | `{{ra` | 20 |
| `tools/nuclei-templates/http/cves/2022/CVE-2022-24637.yaml:37` | `generic-assignment` | PLACEHOLDER | `{{ra` | 11 |
| `tools/nuclei-templates/http/cves/2022/CVE-2022-31101.yaml:35` | `generic-assignment` | PLACEHOLDER | `{{ra` | 16 |
| `tools/nuclei-templates/http/cves/2022/CVE-2022-31181.yaml:40` | `generic-assignment` | PLACEHOLDER | `{{ra` | 16 |
| `tools/nuclei-templates/http/cves/2022/CVE-2022-31269.yaml:69` | `generic-assignment` | TEST-FIXTURE | `(.+?` | 5 |
| `tools/nuclei-templates/http/cves/2022/CVE-2022-32430.yaml:38` | `bearer-token` | TEST-FIXTURE | `eyJ0` | 163 |
| `tools/nuclei-templates/http/cves/2022/CVE-2022-32430.yaml:38` | `jwt` | TEST-FIXTURE | `eyJ0` | 163 |
| `tools/nuclei-templates/http/cves/2022/CVE-2022-37932.yaml:29` | `generic-assignment` | PLACEHOLDER | `{{ra` | 16 |
| `tools/nuclei-templates/http/cves/2022/CVE-2022-41678.yaml:35` | `basic-auth-header` | TEST-FIXTURE | `YWRt` | 16 |
| `tools/nuclei-templates/http/cves/2023/CVE-2023-22463.yaml:40` | `generic-assignment` | PLACEHOLDER | `{{ra` | 16 |
| `tools/nuclei-templates/http/cves/2023/CVE-2023-22463.yaml:43` | `generic-assignment` | TEST-FIXTURE | `eyJh` | 340 |
| `tools/nuclei-templates/http/cves/2023/CVE-2023-22463.yaml:43` | `jwt` | TEST-FIXTURE | `eyJh` | 340 |
| `tools/nuclei-templates/http/cves/2023/CVE-2023-22515.yaml:38` | `generic-assignment` | PLACEHOLDER | `{{ra` | 17 |
| `tools/nuclei-templates/http/cves/2023/CVE-2023-22621.yaml:39` | `generic-assignment` | PLACEHOLDER | `{{pa` | 12 |
| `tools/nuclei-templates/http/cves/2023/CVE-2023-27351.yaml:44` | `generic-assignment` | PLACEHOLDER | `{{ra` | 11 |
| `tools/nuclei-templates/http/cves/2023/CVE-2023-28121.yaml:40` | `generic-assignment` | PLACEHOLDER | `{{ra` | 16 |
| `tools/nuclei-templates/http/cves/2023/CVE-2023-30869.yaml:35` | `generic-assignment` | PLACEHOLDER | `{{ra` | 16 |
| `tools/nuclei-templates/http/cves/2023/CVE-2023-34124.yaml:38` | `generic-assignment` | TEST-FIXTURE | `?~!@` | 11 |
| `tools/nuclei-templates/http/cves/2023/CVE-2023-34133.yaml:38` | `generic-assignment` | TEST-FIXTURE | `?~!@` | 11 |
| `tools/nuclei-templates/http/cves/2023/CVE-2023-3460.yaml:40` | `generic-assignment` | PLACEHOLDER | `{{ra` | 16 |
| `tools/nuclei-templates/http/cves/2023/CVE-2023-37999.yaml:37` | `generic-assignment` | PLACEHOLDER | `{{ra` | 16 |
| `tools/nuclei-templates/http/cves/2023/CVE-2023-4169.yaml:35` | `generic-assignment` | PLACEHOLDER | `{{ra` | 16 |
| `tools/nuclei-templates/http/cves/2023/CVE-2023-45826.yaml:33` | `generic-assignment` | PLACEHOLDER | `{{pa` | 12 |
| `tools/nuclei-templates/http/cves/2023/CVE-2023-46747.yaml:40` | `generic-assignment` | PLACEHOLDER | `{{he` | 29 |
| `tools/nuclei-templates/http/cves/2023/CVE-2023-5074.yaml:42` | `jwt` | TEST-FIXTURE | `eyJh` | 418 |
| `tools/nuclei-templates/http/cves/2023/CVE-2023-6329.yaml:31` | `generic-assignment` | PLACEHOLDER | `{{ra` | 11 |
| `tools/nuclei-templates/http/cves/2024/CVE-2024-0200.yaml:40` | `generic-assignment` | PLACEHOLDER | `{{pa` | 12 |
| `tools/nuclei-templates/http/cves/2024/CVE-2024-0986.yaml:36` | `generic-assignment` | PLACEHOLDER | `{{pa` | 12 |
| `tools/nuclei-templates/http/cves/2024/CVE-2024-12824.yaml:35` | `generic-assignment` | PLACEHOLDER | `{{ra` | 11 |
| `tools/nuclei-templates/http/cves/2024/CVE-2024-20419.yaml:38` | `generic-assignment` | PLACEHOLDER | `{{st` | 23 |
| `tools/nuclei-templates/http/cves/2024/CVE-2024-20439.yaml:33` | `basic-auth-header` | TEST-FIXTURE | `Y3Ns` | 44 |
| `tools/nuclei-templates/http/cves/2024/CVE-2024-2087.yaml:38` | `generic-assignment` | PLACEHOLDER | `admi` | 5 |
| `tools/nuclei-templates/http/cves/2024/CVE-2024-21650.yaml:83` | `generic-assignment` | TEST-FIXTURE | `([a-` | 14 |
| `tools/nuclei-templates/http/cves/2024/CVE-2024-21683.yaml:36` | `generic-assignment` | PLACEHOLDER | `{{pa` | 12 |
| `tools/nuclei-templates/http/cves/2024/CVE-2024-24809.yaml:35` | `generic-assignment` | PLACEHOLDER | `{{ra` | 16 |
| `tools/nuclei-templates/http/cves/2024/CVE-2024-27115.yaml:28` | `generic-assignment` | PLACEHOLDER | `{{pa` | 12 |
| `tools/nuclei-templates/http/cves/2024/CVE-2024-28000.yaml:40` | `generic-assignment` | PLACEHOLDER | `{{ra` | 31 |
| `tools/nuclei-templates/http/cves/2024/CVE-2024-28987.yaml:32` | `generic-assignment` | TEST-FIXTURE | `dev-` | 13 |
| `tools/nuclei-templates/http/cves/2024/CVE-2024-30188.yaml:36` | `generic-assignment` | PLACEHOLDER | `{{pa` | 12 |
| `tools/nuclei-templates/http/cves/2024/CVE-2024-3656.yaml:44` | `generic-assignment` | PLACEHOLDER | `{{pa` | 12 |
| `tools/nuclei-templates/http/cves/2024/CVE-2024-38288.yaml:30` | `generic-assignment` | PLACEHOLDER | `{{pa` | 12 |
| `tools/nuclei-templates/http/cves/2024/CVE-2024-39646.yaml:37` | `generic-assignment` | PLACEHOLDER | `{{pa` | 12 |
| `tools/nuclei-templates/http/cves/2024/CVE-2024-39907.yaml:33` | `generic-assignment` | PLACEHOLDER | `{{pa` | 12 |
| `tools/nuclei-templates/http/cves/2024/CVE-2024-41667.yaml:34` | `generic-assignment` | PLACEHOLDER | `{{pa` | 12 |
| `tools/nuclei-templates/http/cves/2024/CVE-2024-41667.yaml:76` | `generic-assignment` | PLACEHOLDER | `}],` | 3 |
| `tools/nuclei-templates/http/cves/2024/CVE-2024-43441.yaml:52` | `bearer-token` | TEST-FIXTURE | `eyJh` | 161 |
| `tools/nuclei-templates/http/cves/2024/CVE-2024-43441.yaml:52` | `jwt` | TEST-FIXTURE | `eyJh` | 161 |
| `tools/nuclei-templates/http/cves/2024/CVE-2024-46507.yaml:23` | `generic-assignment` | PLACEHOLDER | `{{pa` | 12 |
| `tools/nuclei-templates/http/cves/2024/CVE-2024-46986.yaml:38` | `generic-assignment` | PLACEHOLDER | `{{pa` | 12 |
| `tools/nuclei-templates/http/cves/2024/CVE-2024-47062.yaml:28` | `generic-assignment` | PLACEHOLDER | `{{pa` | 12 |
| `tools/nuclei-templates/http/cves/2024/CVE-2024-4898.yaml:36` | `generic-assignment` | PLACEHOLDER | `{{ra` | 16 |
| `tools/nuclei-templates/http/cves/2024/CVE-2024-4898.yaml:38` | `generic-assignment` | PLACEHOLDER | `{{ap` | 11 |
| `tools/nuclei-templates/http/cves/2024/CVE-2024-5082.yaml:29` | `generic-assignment` | PLACEHOLDER | `{{pa` | 12 |
| `tools/nuclei-templates/http/cves/2024/CVE-2024-5276.yaml:34` | `generic-assignment` | PLACEHOLDER | `{{ra` | 13 |
| `tools/nuclei-templates/http/cves/2024/CVE-2024-5315.yaml:34` | `generic-assignment` | PLACEHOLDER | `{{pa` | 12 |
| `tools/nuclei-templates/http/cves/2024/CVE-2024-55415.yaml:30` | `generic-assignment` | PLACEHOLDER | `pass` | 8 |
| `tools/nuclei-templates/http/cves/2024/CVE-2024-55416.yaml:31` | `generic-assignment` | PLACEHOLDER | `pass` | 8 |
| `tools/nuclei-templates/http/cves/2024/CVE-2024-55417.yaml:30` | `generic-assignment` | PLACEHOLDER | `pass` | 8 |
| `tools/nuclei-templates/http/cves/2024/CVE-2024-6586.yaml:36` | `generic-assignment` | PLACEHOLDER | `{{pa` | 12 |
| `tools/nuclei-templates/http/cves/2024/CVE-2024-6670.yaml:51` | `generic-assignment` | PLACEHOLDER | `{{to` | 32 |
| `tools/nuclei-templates/http/cves/2024/CVE-2024-6671.yaml:50` | `generic-assignment` | PLACEHOLDER | `{{to` | 32 |
| `tools/nuclei-templates/http/cves/2024/CVE-2024-6886.yaml:33` | `generic-assignment` | PLACEHOLDER | `{{pa` | 12 |
| `tools/nuclei-templates/http/cves/2024/CVE-2024-7097.yaml:27` | `generic-assignment` | PLACEHOLDER | `{{ra` | 13 |
| `tools/nuclei-templates/http/cves/2024/CVE-2024-7593.yaml:37` | `generic-assignment` | PLACEHOLDER | `{{ra` | 16 |
| `tools/nuclei-templates/http/cves/2024/CVE-2024-8503.yaml:54` | `basic-auth-header` | TEST-FIXTURE | `Jywn` | 28 |
| `tools/nuclei-templates/http/cves/2024/CVE-2024-8911.yaml:32` | `generic-assignment` | PLACEHOLDER | `{{ra` | 16 |
| `tools/nuclei-templates/http/cves/2024/CVE-2024-8943.yaml:34` | `generic-assignment` | PLACEHOLDER | `{{ra` | 16 |
| `tools/nuclei-templates/http/cves/2024/CVE-2024-9643.yaml:37` | `basic-auth-header` | TEST-FIXTURE | `ZmZh` | 24 |
| `tools/nuclei-templates/http/cves/2025/CVE-2025-1025.yaml:33` | `generic-assignment` | PLACEHOLDER | `{{pa` | 12 |
| `tools/nuclei-templates/http/cves/2025/CVE-2025-13486.yaml:29` | `generic-assignment` | TEST-FIXTURE | `admi` | 28 |
| `tools/nuclei-templates/http/cves/2025/CVE-2025-13652.yaml:35` | `generic-assignment` | PLACEHOLDER | `{{pa` | 12 |
| `tools/nuclei-templates/http/cves/2025/CVE-2025-13877.yaml:35` | `generic-assignment` | PLACEHOLDER | `your` | 15 |
| `tools/nuclei-templates/http/cves/2025/CVE-2025-20188.yaml:37` | `generic-assignment` | TEST-FIXTURE | `notf` | 8 |
| `tools/nuclei-templates/http/cves/2025/CVE-2025-2075.yaml:34` | `generic-assignment` | PLACEHOLDER | `{{pa` | 12 |
| `tools/nuclei-templates/http/cves/2025/CVE-2025-2563.yaml:33` | `generic-assignment` | PLACEHOLDER | `{{ra` | 11 |
| `tools/nuclei-templates/http/cves/2025/CVE-2025-2609.yaml:38` | `generic-assignment` | TEST-FIXTURE | `9F4C` | 40 |
| `tools/nuclei-templates/http/cves/2025/CVE-2025-2610.yaml:38` | `generic-assignment` | TEST-FIXTURE | `9F4C` | 40 |
| `tools/nuclei-templates/http/cves/2025/CVE-2025-26319.yaml:68` | `bearer-token` | TEST-FIXTURE | `24NH` | 43 |
| `tools/nuclei-templates/http/cves/2025/CVE-2025-26319.yaml:73` | `bearer-token` | TEST-FIXTURE | `24NH` | 43 |
| `tools/nuclei-templates/http/cves/2025/CVE-2025-26793.yaml:28` | `generic-assignment` | TEST-FIXTURE | `visc` | 8 |
| `tools/nuclei-templates/http/cves/2025/CVE-2025-27007.yaml:32` | `generic-assignment` | PLACEHOLDER | `{{ra` | 11 |
| `tools/nuclei-templates/http/cves/2025/CVE-2025-27892.yaml:31` | `generic-assignment` | PLACEHOLDER | `{{to` | 9 |
| `tools/nuclei-templates/http/cves/2025/CVE-2025-3102.yaml:33` | `generic-assignment` | PLACEHOLDER | `{{ra` | 16 |
| `tools/nuclei-templates/http/cves/2025/CVE-2025-32815.yaml:37` | `basic-auth-header` | TEST-FIXTURE | `X3Bt` | 16 |
| `tools/nuclei-templates/http/cves/2025/CVE-2025-34023.yaml:33` | `basic-auth-header` | TEST-FIXTURE | `YWRt` | 16 |
| `tools/nuclei-templates/http/cves/2025/CVE-2025-34143.yaml:31` | `generic-assignment` | PLACEHOLDER | `{{to` | 39 |
| `tools/nuclei-templates/http/cves/2025/CVE-2025-40551.yaml:86` | `generic-assignment` | PLACEHOLDER | `{{xs` | 14 |
| `tools/nuclei-templates/http/cves/2025/CVE-2025-40551.yaml:117` | `generic-assignment` | PLACEHOLDER | `{{xs` | 14 |
| `tools/nuclei-templates/http/cves/2025/CVE-2025-40551.yaml:131` | `generic-assignment` | PLACEHOLDER | `{{xs` | 14 |
| `tools/nuclei-templates/http/cves/2025/CVE-2025-40551.yaml:160` | `generic-assignment` | PLACEHOLDER | `{{xs` | 14 |
| `tools/nuclei-templates/http/cves/2025/CVE-2025-40551.yaml:187` | `generic-assignment` | PLACEHOLDER | `{{xs` | 14 |
| `tools/nuclei-templates/http/cves/2025/CVE-2025-4322.yaml:30` | `generic-assignment` | PLACEHOLDER | `{{ra` | 30 |
| `tools/nuclei-templates/http/cves/2025/CVE-2025-4334.yaml:34` | `generic-assignment` | PLACEHOLDER | `{{to` | 32 |
| `tools/nuclei-templates/http/cves/2025/CVE-2025-47646.yaml:30` | `generic-assignment` | PLACEHOLDER | `{{ra` | 11 |
| `tools/nuclei-templates/http/cves/2025/CVE-2025-49001.yaml:52` | `jwt` | TEST-FIXTURE | `eyJh` | 127 |
| `tools/nuclei-templates/http/cves/2025/CVE-2025-49002.yaml:35` | `jwt` | TEST-FIXTURE | `eyJ0` | 104 |
| `tools/nuclei-templates/http/cves/2025/CVE-2025-49113.yaml:43` | `generic-assignment` | PLACEHOLDER | `{{pa` | 12 |
| `tools/nuclei-templates/http/cves/2025/CVE-2025-51586.yaml:33` | `generic-assignment` | PLACEHOLDER | `{{ra` | 17 |
| `tools/nuclei-templates/http/cves/2025/CVE-2025-51990.yaml:70` | `generic-assignment` | PLACEHOLDER | `([^` | 3 |
| `tools/nuclei-templates/http/cves/2025/CVE-2025-51991.yaml:75` | `generic-assignment` | PLACEHOLDER | `([^` | 3 |
| `tools/nuclei-templates/http/cves/2025/CVE-2025-53558.yaml:24` | `generic-assignment` | PLACEHOLDER | `admi` | 5 |
| `tools/nuclei-templates/http/cves/2025/CVE-2025-55190.yaml:37` | `generic-assignment` | PLACEHOLDER | `{{pa` | 12 |
| `tools/nuclei-templates/http/cves/2025/CVE-2025-57773.yaml:55` | `jwt` | TEST-FIXTURE | `eyJ0` | 104 |
| `tools/nuclei-templates/http/cves/2025/CVE-2025-57788.yaml:115` | `generic-assignment` | TEST-FIXTURE | ` + p` | 14 |
| `tools/nuclei-templates/http/cves/2025/CVE-2025-58045.yaml:55` | `jwt` | TEST-FIXTURE | `eyJ0` | 104 |
| `tools/nuclei-templates/http/cves/2025/CVE-2025-58748.yaml:55` | `jwt` | TEST-FIXTURE | `eyJ0` | 104 |
| `tools/nuclei-templates/http/cves/2025/CVE-2025-6197.yaml:24` | `generic-assignment` | PLACEHOLDER | `{{pa` | 12 |
| `tools/nuclei-templates/http/cves/2025/CVE-2025-62168.yaml:29` | `generic-assignment` | PLACEHOLDER | `{{ra` | 11 |
| `tools/nuclei-templates/http/cves/2025/CVE-2025-64163.yaml:55` | `jwt` | TEST-FIXTURE | `eyJ0` | 104 |
| `tools/nuclei-templates/http/cves/2025/CVE-2025-64328.yaml:44` | `generic-assignment` | PLACEHOLDER | `{{pa` | 12 |
| `tools/nuclei-templates/http/cves/2025/CVE-2025-64446.yaml:34` | `generic-assignment` | PLACEHOLDER | `{{to` | 32 |
| `tools/nuclei-templates/http/cves/2025/CVE-2025-68613.yaml:34` | `generic-assignment` | PLACEHOLDER | `{{pa` | 12 |
| `tools/nuclei-templates/http/cves/2025/CVE-2025-6934.yaml:35` | `generic-assignment` | PLACEHOLDER | `{{to` | 32 |
| `tools/nuclei-templates/http/cves/2025/CVE-2025-69971.yaml:39` | `jwt` | TEST-FIXTURE | `eyJh` | 184 |
| `tools/nuclei-templates/http/cves/2026/CVE-2026-0770.yaml:33` | `generic-assignment` | TEST-FIXTURE | `lang` | 8 |
| `tools/nuclei-templates/http/cves/2026/CVE-2026-110372.yaml:8` | `bearer-token` | TEST-FIXTURE | `conn` | 17 |
| `tools/nuclei-templates/http/cves/2026/CVE-2026-110372.yaml:46` | `bearer-token` | TEST-FIXTURE | `conn` | 17 |
| `tools/nuclei-templates/http/cves/2026/CVE-2026-116606.yaml:34` | `generic-assignment` | PLACEHOLDER | `{{to` | 32 |
| `tools/nuclei-templates/http/cves/2026/CVE-2026-116747.yaml:38` | `jwt` | TEST-FIXTURE | `eyJh` | 188 |
| `tools/nuclei-templates/http/cves/2026/CVE-2026-120442.yaml:38` | `bearer-token` | TEST-FIXTURE | `eyJh` | 227 |
| `tools/nuclei-templates/http/cves/2026/CVE-2026-120442.yaml:38` | `jwt` | TEST-FIXTURE | `eyJh` | 227 |
| `tools/nuclei-templates/http/cves/2026/CVE-2026-124450.yaml:36` | `generic-assignment` | TEST-FIXTURE | `pass` | 4 |
| `tools/nuclei-templates/http/cves/2026/CVE-2026-1492.yaml:32` | `generic-assignment` | TEST-FIXTURE | `Wp-{` | 20 |
| `tools/nuclei-templates/http/cves/2026/CVE-2026-18110.yaml:50` | `generic-assignment` | PLACEHOLDER | `([^` | 3 |
| `tools/nuclei-templates/http/cves/2026/CVE-2026-19598.yaml:32` | `generic-assignment` | PLACEHOLDER | `{{to` | 33 |
| `tools/nuclei-templates/http/cves/2026/CVE-2026-20253.yaml:27` | `basic-auth-header` | TEST-FIXTURE | `ZGFn` | 8 |
| `tools/nuclei-templates/http/cves/2026/CVE-2026-23760.yaml:22` | `generic-assignment` | PLACEHOLDER | `{{ra` | 30 |
| `tools/nuclei-templates/http/cves/2026/CVE-2026-25512.yaml:36` | `generic-assignment` | PLACEHOLDER | `{{pa` | 12 |
| `tools/nuclei-templates/http/cves/2026/CVE-2026-26077.yaml:32` | `generic-assignment` | PLACEHOLDER | `{{ra` | 11 |
| `tools/nuclei-templates/http/cves/2026/CVE-2026-26341.yaml:50` | `basic-auth-header` | TEST-FIXTURE | `c3Vw` | 28 |
| `tools/nuclei-templates/http/cves/2026/CVE-2026-27960.yaml:37` | `bearer-token` | TEST-FIXTURE | `88ec` | 36 |
| `tools/nuclei-templates/http/cves/2026/CVE-2026-32760.yaml:35` | `generic-assignment` | PLACEHOLDER | `{{ra` | 30 |
| `tools/nuclei-templates/http/cves/2026/CVE-2026-3335.yaml:38` | `generic-assignment` | PLACEHOLDER | `{{ra` | 23 |
| `tools/nuclei-templates/http/cves/2026/CVE-2026-34197.yaml:52` | `basic-auth-header` | TEST-FIXTURE | `YWRt` | 16 |
| `tools/nuclei-templates/http/cves/2026/CVE-2026-39352.yaml:37` | `generic-assignment` | PLACEHOLDER | `{{pa` | 12 |
| `tools/nuclei-templates/http/cves/2026/CVE-2026-40466.yaml:38` | `basic-auth-header` | TEST-FIXTURE | `YWRt` | 16 |
| `tools/nuclei-templates/http/cves/2026/CVE-2026-40466.yaml:47` | `basic-auth-header` | TEST-FIXTURE | `YWRt` | 16 |
| `tools/nuclei-templates/http/cves/2026/CVE-2026-41940.yaml:59` | `basic-auth-header` | TEST-FIXTURE | `cm9v` | 180 |
| `tools/nuclei-templates/http/cves/2026/CVE-2026-42208.yaml:44` | `bearer-token` | TEST-FIXTURE | `inva` | 27 |
| `tools/nuclei-templates/http/cves/2026/CVE-2026-48030.yaml:70` | `generic-assignment` | TEST-FIXTURE | `([0-` | 14 |
| `tools/nuclei-templates/http/cves/2026/CVE-2026-48611.yaml:39` | `basic-auth-header` | TEST-FIXTURE | `YWRt` | 12 |
| `tools/nuclei-templates/http/cves/2026/CVE-2026-49352.yaml:35` | `generic-assignment` | TEST-FIXTURE | `9rou` | 32 |
| `tools/nuclei-templates/http/cves/2026/CVE-2026-52824.yaml:34` | `generic-assignment` | TEST-FIXTURE | `chan` | 31 |
| `tools/nuclei-templates/http/cves/2026/CVE-2026-53468.yaml:35` | `generic-assignment` | PLACEHOLDER | `{{pa` | 12 |
| `tools/nuclei-templates/http/cves/2026/CVE-2026-5430.yaml:55` | `bearer-token` | TEST-FIXTURE | `eyJh` | 384 |
| `tools/nuclei-templates/http/cves/2026/CVE-2026-5430.yaml:55` | `jwt` | TEST-FIXTURE | `eyJh` | 384 |
| `tools/nuclei-templates/http/cves/2026/CVE-2026-56265.yaml:36` | `generic-assignment` | TEST-FIXTURE | `myse` | 8 |
| `tools/nuclei-templates/http/cves/2026/CVE-2026-57148.yaml:34` | `generic-assignment` | TEST-FIXTURE | `dev-` | 20 |
| `tools/nuclei-templates/http/cves/2026/CVE-2026-62252.yaml:36` | `generic-assignment` | TEST-FIXTURE | `sipc` | 10 |
| `tools/nuclei-templates/http/cves/2026/CVE-2026-63077.yaml:62` | `generic-assignment` | TEST-FIXTURE | `nucl` | 18 |
| `tools/nuclei-templates/http/cves/2026/CVE-2026-71362.yaml:37` | `generic-assignment` | TEST-FIXTURE | `PoCP` | 14 |
| `tools/nuclei-templates/http/cves/2026/CVE-2026-73969.yaml:37` | `bearer-token` | TEST-FIXTURE | `eyJh` | 299 |
| `tools/nuclei-templates/http/cves/2026/CVE-2026-73969.yaml:37` | `jwt` | TEST-FIXTURE | `eyJh` | 299 |
| `tools/nuclei-templates/http/cves/2026/CVE-2026-77318.yaml:34` | `generic-assignment` | PLACEHOLDER | `{{to` | 27 |
| `tools/nuclei-templates/http/cves/2026/CVE-2026-8732.yaml:39` | `generic-assignment` | PLACEHOLDER | `{{ra` | 17 |
| `tools/nuclei-templates/http/cves/2026/CVE-2026-9133.yaml:33` | `generic-assignment` | PLACEHOLDER | `{{pa` | 12 |
| `tools/nuclei-templates/http/default-logins/alfresco-default-login.yaml:23` | `generic-assignment` | PLACEHOLDER | `admi` | 5 |
| `tools/nuclei-templates/http/default-logins/apache/apache-apollo-default-login.yaml:18` | `generic-assignment` | PLACEHOLDER | `admi` | 5 |
| `tools/nuclei-templates/http/default-logins/atlona/atlona-default-login.yaml:18` | `basic-auth-header` | TEST-FIXTURE | `unde` | 9 |
| `tools/nuclei-templates/http/default-logins/avaya-phone-default-login.yaml:21` | `generic-assignment` | TEST-FIXTURE | `2723` | 5 |
| `tools/nuclei-templates/http/default-logins/bigant/bigant-default-login.yaml:22` | `generic-assignment` | PLACEHOLDER | `1234` | 6 |
| `tools/nuclei-templates/http/default-logins/bookstack/bookstack-default-login.yaml:28` | `generic-assignment` | PLACEHOLDER | `pass` | 8 |
| `tools/nuclei-templates/http/default-logins/brickcom-camera-default-login.yaml:24` | `basic-auth-header` | TEST-FIXTURE | `YWRt` | 16 |
| `tools/nuclei-templates/http/default-logins/camaleon/camaleon-default-login.yaml:17` | `generic-assignment` | TEST-FIXTURE | `admi` | 8 |
| `tools/nuclei-templates/http/default-logins/canon/canon-c3325-default-login.yaml:17` | `generic-assignment` | TEST-FIXTURE | `7654` | 7 |
| `tools/nuclei-templates/http/default-logins/casdoor-default-login.yaml:23` | `generic-assignment` | PLACEHOLDER | `123` | 3 |
| `tools/nuclei-templates/http/default-logins/datagerry/datagerry-default-login.yaml:17` | `generic-assignment` | PLACEHOLDER | `admi` | 5 |
| `tools/nuclei-templates/http/default-logins/decolua/9router-default-login.yaml:22` | `generic-assignment` | PLACEHOLDER | `1234` | 6 |
| `tools/nuclei-templates/http/default-logins/dell/dell-idrac9-default-login.yaml:23` | `generic-assignment` | PLACEHOLDER | `{{pa` | 12 |
| `tools/nuclei-templates/http/default-logins/devdojo/devdojo-voyager-default-login.yaml:19` | `generic-assignment` | PLACEHOLDER | `pass` | 8 |
| `tools/nuclei-templates/http/default-logins/dragonfly/dragonfly-default-login.yaml:17` | `generic-assignment` | TEST-FIXTURE | `drag` | 9 |
| `tools/nuclei-templates/http/default-logins/emqx/emqx-default-login.yaml:19` | `generic-assignment` | TEST-FIXTURE | `publ` | 6 |
| `tools/nuclei-templates/http/default-logins/filegator/filegator-default-login.yaml:17` | `generic-assignment` | TEST-FIXTURE | `admi` | 8 |
| `tools/nuclei-templates/http/default-logins/fiware/fiware-keyrock-default-login.yaml:33` | `generic-assignment` | TEST-FIXTURE | `1234` | 4 |
| `tools/nuclei-templates/http/default-logins/franklin-fueling-default-login.yaml:28` | `generic-assignment` | PLACEHOLDER | `{{pa` | 12 |
| `tools/nuclei-templates/http/default-logins/freepbx-default-login.yaml:23` | `generic-assignment` | PLACEHOLDER | `admi` | 5 |
| `tools/nuclei-templates/http/default-logins/fuji-xerox/fuji-xerox-default-login.yaml:26` | `basic-auth-header` | TEST-FIXTURE | `MTEx` | 20 |
| `tools/nuclei-templates/http/default-logins/gerapy/gerapy-default-login.yaml:28` | `generic-assignment` | PLACEHOLDER | `admi` | 5 |
| `tools/nuclei-templates/http/default-logins/gitness-default-login.yaml:20` | `generic-assignment` | TEST-FIXTURE | `chan` | 8 |
| `tools/nuclei-templates/http/default-logins/graylog/graylog-default-login.yaml:33` | `generic-assignment` | PLACEHOLDER | `admi` | 5 |
| `tools/nuclei-templates/http/default-logins/grocy/grocy-default-login.yaml:23` | `generic-assignment` | PLACEHOLDER | `admi` | 5 |
| `tools/nuclei-templates/http/default-logins/gw-security/gw-security-camera-default-login.yaml:28` | `generic-assignment` | PLACEHOLDER | `1234` | 6 |
| `tools/nuclei-templates/http/default-logins/harbor-registry-default-login.yaml:23` | `generic-assignment` | TEST-FIXTURE | `Harb` | 11 |
| `tools/nuclei-templates/http/default-logins/homebridge-default-login.yaml:27` | `generic-assignment` | PLACEHOLDER | `admi` | 5 |
| `tools/nuclei-templates/http/default-logins/ilias/ilias-default-login.yaml:23` | `generic-assignment` | TEST-FIXTURE | `home` | 5 |
| `tools/nuclei-templates/http/default-logins/infinispan/infinispan-default-login.yaml:24` | `generic-assignment` | PLACEHOLDER | `pass` | 8 |
| `tools/nuclei-templates/http/default-logins/kerberos-io/kerberos-agent-default-login.yaml:27` | `generic-assignment` | TEST-FIXTURE | `root` | 4 |
| `tools/nuclei-templates/http/default-logins/koel/koel-default-login.yaml:27` | `generic-assignment` | TEST-FIXTURE | `Koel` | 10 |
| `tools/nuclei-templates/http/default-logins/kuboard/kuboard-default-login.yaml:27` | `generic-assignment` | TEST-FIXTURE | `Kubo` | 10 |
| `tools/nuclei-templates/http/default-logins/limesurvey-default-login.yaml:23` | `generic-assignment` | PLACEHOLDER | `pass` | 8 |
| `tools/nuclei-templates/http/default-logins/magnusbilling/magnusbilling-default-login.yaml:19` | `generic-assignment` | TEST-FIXTURE | `9F4C` | 40 |
| `tools/nuclei-templates/http/default-logins/mirth/mirth-connect-default-login.yaml:27` | `generic-assignment` | PLACEHOLDER | `admi` | 5 |
| `tools/nuclei-templates/http/default-logins/mitel/mitel-6000-default-login.yaml:19` | `generic-assignment` | TEST-FIXTURE | `2222` | 5 |
| `tools/nuclei-templates/http/default-logins/mobotix/mobotix-default-login.yaml:28` | `basic-auth-header` | TEST-FIXTURE | `YWRt` | 16 |
| `tools/nuclei-templates/http/default-logins/molgenis/molgenis-default-login.yaml:20` | `generic-assignment` | PLACEHOLDER | `admi` | 5 |
| `tools/nuclei-templates/http/default-logins/netbox/netbox-default-login.yaml:23` | `generic-assignment` | PLACEHOLDER | `admi` | 5 |
| `tools/nuclei-templates/http/default-logins/netdisco/netdisco-default-login.yaml:22` | `generic-assignment` | TEST-FIXTURE | `netd` | 8 |
| `tools/nuclei-templates/http/default-logins/nocobase/nocobase-default-login.yaml:21` | `generic-assignment` | TEST-FIXTURE | `admi` | 8 |
| `tools/nuclei-templates/http/default-logins/nti/enviromuux-default-login.yaml:21` | `generic-assignment` | PLACEHOLDER | `nti` | 3 |
| `tools/nuclei-templates/http/default-logins/ntopng-default-login.yaml:23` | `generic-assignment` | PLACEHOLDER | `admi` | 5 |
| `tools/nuclei-templates/http/default-logins/nuxeo/nuxeo-default-login.yaml:27` | `generic-assignment` | TEST-FIXTURE | `Admi` | 13 |
| `tools/nuclei-templates/http/default-logins/nzbget/nzbget-default-login.yaml:28` | `generic-assignment` | TEST-FIXTURE | `tegb` | 10 |
| `tools/nuclei-templates/http/default-logins/openlitespeed/openlitespeed-default-login.yaml:19` | `generic-assignment` | PLACEHOLDER | `1234` | 6 |
| `tools/nuclei-templates/http/default-logins/openmrs/openmrs-default-login.yaml:29` | `generic-assignment` | TEST-FIXTURE | `Admi` | 8 |
| `tools/nuclei-templates/http/default-logins/openplc/openplc-default-login.yaml:17` | `generic-assignment` | TEST-FIXTURE | `open` | 7 |
| `tools/nuclei-templates/http/default-logins/openproject-default-login.yaml:22` | `generic-assignment` | PLACEHOLDER | `admi` | 5 |
| `tools/nuclei-templates/http/default-logins/parseable/parseable-default-login.yaml:27` | `generic-assignment` | PLACEHOLDER | `admi` | 5 |
| `tools/nuclei-templates/http/default-logins/pcoweb/pcoweb-default-login.yaml:17` | `generic-assignment` | TEST-FIXTURE | `fadm` | 6 |
| `tools/nuclei-templates/http/default-logins/pensando/pensando-default-login.yaml:19` | `generic-assignment` | TEST-FIXTURE | `Pens` | 10 |
| `tools/nuclei-templates/http/default-logins/pfsense-default-login.yaml:22` | `generic-assignment` | TEST-FIXTURE | `pfse` | 7 |
| `tools/nuclei-templates/http/default-logins/redmine-default-login.yaml:23` | `generic-assignment` | PLACEHOLDER | `admi` | 5 |
| `tools/nuclei-templates/http/default-logins/ritecms/ritecms-default-login.yaml:19` | `generic-assignment` | PLACEHOLDER | `admi` | 5 |
| `tools/nuclei-templates/http/default-logins/sensu/sensu-go-default-login.yaml:28` | `generic-assignment` | TEST-FIXTURE | `P@ss` | 9 |
| `tools/nuclei-templates/http/default-logins/tdengine/tdengine-default-login.yaml:27` | `generic-assignment` | TEST-FIXTURE | `taos` | 8 |
| `tools/nuclei-templates/http/default-logins/thehive/thehive-default-login.yaml:32` | `generic-assignment` | PLACEHOLDER | `secr` | 6 |
| `tools/nuclei-templates/http/default-logins/thingsboard/thingsboard-default-login.yaml:28` | `generic-assignment` | TEST-FIXTURE | `sysa` | 8 |
| `tools/nuclei-templates/http/default-logins/topaccess/topaccess-default-login.yaml:17` | `generic-assignment` | PLACEHOLDER | `1234` | 6 |
| `tools/nuclei-templates/http/default-logins/tplink/tplink-r470t-default-login.yaml:17` | `generic-assignment` | PLACEHOLDER | `admi` | 5 |
| `tools/nuclei-templates/http/default-logins/tplink/tplink-wR940n-default-login.yaml:15` | `generic-assignment` | PLACEHOLDER | `admi` | 5 |
| `tools/nuclei-templates/http/default-logins/traggo-default-login.yaml:18` | `generic-assignment` | PLACEHOLDER | `admi` | 5 |
| `tools/nuclei-templates/http/default-logins/xui/3xui-default-login.yaml:26` | `generic-assignment` | PLACEHOLDER | `admi` | 5 |
| `tools/nuclei-templates/http/default-logins/yacht/yacht-default-login.yaml:21` | `generic-assignment` | TEST-FIXTURE | `pass` | 4 |
| `tools/nuclei-templates/http/default-logins/zebra/zebra-web-default-login.yaml:28` | `generic-assignment` | TEST-FIXTURE | `1234` | 4 |
| `tools/nuclei-templates/http/default-logins/zoho/app-manager-default-login.yaml:19` | `generic-assignment` | PLACEHOLDER | `admi` | 5 |
| `tools/nuclei-templates/http/exposures/configs/openvpn-as-config-exposure.yaml:31` | `private-key-header` | TEST-FIXTURE | `cond` | 4 |
| `tools/nuclei-templates/http/exposures/configs/ruijie-nbr1300g-exposure.yaml:24` | `basic-auth-header` | TEST-FIXTURE | `Z3Vl` | 16 |
| `tools/nuclei-templates/http/exposures/files/jolokia-config-exposure.yaml:30` | `generic-assignment` | TEST-FIXTURE | `) \|\|` | 24 |
| `tools/nuclei-templates/http/exposures/files/kubernetes-etcd-keys.yaml:26` | `private-key-header` | TEST-FIXTURE | `- ty` | 4 |
| `tools/nuclei-templates/http/global-matchers/secrets-patterns-pii.yaml:451` | `private-key-header` | TEST-FIXTURE | `DSA ` | 4 |
| `tools/nuclei-templates/http/global-matchers/secrets-patterns-pii.yaml:471` | `private-key-header` | TEST-FIXTURE | `PRIV` | 4 |
| `tools/nuclei-templates/http/global-matchers/secrets-patterns-pii.yaml:500` | `private-key-header` | TEST-FIXTURE | `PRIV` | 4 |
| `tools/nuclei-templates/http/global-matchers/secrets-patterns-pii.yaml:626` | `private-key-header` | TEST-FIXTURE | `part` | 4 |
| `tools/nuclei-templates/http/global-matchers/secrets-patterns-pii.yaml:656` | `private-key-header` | TEST-FIXTURE | `RSA ` | 4 |
| `tools/nuclei-templates/http/global-matchers/secrets-patterns-rules.yaml:1108` | `private-key-header` | TEST-FIXTURE | `part` | 4 |
| `tools/nuclei-templates/http/global-matchers/secrets-patterns-rules.yaml:2910` | `private-key-header` | TEST-FIXTURE | `part` | 4 |
| `tools/nuclei-templates/http/global-matchers/secrets-patterns-rules.yaml:2915` | `private-key-header` | TEST-FIXTURE | `part` | 4 |
| `tools/nuclei-templates/http/global-matchers/secrets-patterns-rules.yaml:3057` | `private-key-header` | TEST-FIXTURE | `part` | 4 |
| `tools/nuclei-templates/http/global-matchers/secrets-patterns-rules.yaml:3062` | `private-key-header` | TEST-FIXTURE | `part` | 4 |
| `tools/nuclei-templates/http/misconfiguration/apache/apache-tomcat-manager-path-normalization.yaml:32` | `generic-assignment` | TEST-FIXTURE | `s3cr` | 6 |
| `tools/nuclei-templates/http/misconfiguration/casdoor-unauth-operations.yaml:17` | `generic-assignment` | PLACEHOLDER | `{{ra` | 13 |
| `tools/nuclei-templates/http/misconfiguration/dragonfly-public-signup.yaml:17` | `generic-assignment` | PLACEHOLDER | `{{ra` | 16 |
| `tools/nuclei-templates/http/misconfiguration/genieacs-default-jwt.yaml:28` | `jwt` | TEST-FIXTURE | `eyJh` | 159 |
| `tools/nuclei-templates/http/misconfiguration/installer/flowise-installer.yaml:16` | `generic-assignment` | PLACEHOLDER | `{{ra` | 30 |
| `tools/nuclei-templates/http/misconfiguration/installer/navidrome-admin-install.yaml:15` | `generic-assignment` | PLACEHOLDER | `{{to` | 32 |
| `tools/nuclei-templates/http/misconfiguration/laravel-passport-keys-exposed.yaml:31` | `private-key-header` | TEST-FIXTURE | `- "-` | 4 |
| `tools/nuclei-templates/http/misconfiguration/mingyu-xmlrpc-sock-adduser.yaml:21` | `generic-assignment` | PLACEHOLDER | `{{ra` | 16 |
| `tools/nuclei-templates/http/misconfiguration/nacos-authentication-bypass.yaml:25` | `jwt` | TEST-FIXTURE | `eyJh` | 109 |
| `tools/nuclei-templates/http/misconfiguration/nacos/nacos-create-user.yaml:22` | `generic-assignment` | TEST-FIXTURE | `eyJh` | 109 |
| `tools/nuclei-templates/http/misconfiguration/nacos/nacos-create-user.yaml:22` | `jwt` | TEST-FIXTURE | `eyJh` | 109 |
| `tools/nuclei-templates/http/misconfiguration/nocodb-public-registration-enabled.yaml:23` | `generic-assignment` | PLACEHOLDER | `{{ra` | 16 |
| `tools/nuclei-templates/http/misconfiguration/webdav-enabled.yaml:34` | `basic-auth-header` | TEST-FIXTURE | `YW5v` | 28 |
| `tools/nuclei-templates/http/token-spray/api-bible.yaml:23` | `generic-assignment` | PLACEHOLDER | `{{to` | 9 |
| `tools/nuclei-templates/http/token-spray/api-binance.yaml:23` | `generic-assignment` | PLACEHOLDER | `{{to` | 9 |
| `tools/nuclei-templates/http/token-spray/api-calendly.yaml:21` | `generic-assignment` | PLACEHOLDER | `{{to` | 9 |
| `tools/nuclei-templates/http/token-spray/api-fullhunt.yaml:24` | `generic-assignment` | PLACEHOLDER | `{{to` | 9 |
| `tools/nuclei-templates/http/token-spray/api-gitlab.yaml:21` | `generic-assignment` | PLACEHOLDER | `{{to` | 9 |
| `tools/nuclei-templates/http/token-spray/api-iterable.yaml:21` | `generic-assignment` | PLACEHOLDER | `{{to` | 9 |
| `tools/nuclei-templates/http/token-spray/api-jumpcloud.yaml:21` | `generic-assignment` | PLACEHOLDER | `{{to` | 9 |
| `tools/nuclei-templates/http/token-spray/api-lokalise.yaml:21` | `generic-assignment` | PLACEHOLDER | `{{to` | 9 |
| `tools/nuclei-templates/http/token-spray/api-nerdgraph.yaml:22` | `generic-assignment` | PLACEHOLDER | `{{to` | 9 |
| `tools/nuclei-templates/http/token-spray/api-postmark.yaml:22` | `generic-assignment` | PLACEHOLDER | `{{to` | 9 |
| `tools/nuclei-templates/http/token-spray/api-securitytrails.yaml:23` | `generic-assignment` | PLACEHOLDER | `{{to` | 9 |
| `tools/nuclei-templates/http/token-spray/api-thecatapi.yaml:23` | `generic-assignment` | PLACEHOLDER | `{{to` | 9 |
| `tools/nuclei-templates/http/token-spray/api-thedogapi.yaml:23` | `generic-assignment` | PLACEHOLDER | `{{to` | 9 |
| `tools/nuclei-templates/http/token-spray/api-visualstudio.yaml:22` | `generic-assignment` | PLACEHOLDER | `{{to` | 9 |
| `tools/nuclei-templates/http/token-spray/api-zoomeye.yaml:24` | `generic-assignment` | PLACEHOLDER | `{{to` | 9 |
| `tools/nuclei-templates/http/vulnerabilities/afterlogic-path-disclosure.yaml:31` | `basic-auth-header` | TEST-FIXTURE | `Y2Fs` | 63 |
| `tools/nuclei-templates/http/vulnerabilities/leantime/leantime-stored-xss.yaml:19` | `generic-assignment` | PLACEHOLDER | `{{pa` | 12 |
| `tools/nuclei-templates/http/vulnerabilities/opencloud/opencloud-caldav-auth-bypass.yaml:31` | `generic-assignment` | PLACEHOLDER | `{{ra` | 22 |
| `tools/nuclei-templates/http/vulnerabilities/other/cerio-dt-rce.yaml:26` | `basic-auth-header` | TEST-FIXTURE | `b3Bl` | 20 |
| `tools/nuclei-templates/http/vulnerabilities/other/tamronos-user-creation.yaml:17` | `generic-assignment` | PLACEHOLDER | `{{ra` | 30 |
| `tools/nuclei-templates/http/vulnerabilities/springblade-info-leak.yaml:28` | `jwt` | TEST-FIXTURE | `eyJh` | 530 |
| `tools/nuclei-templates/http/vulnerabilities/springblade-info-leak.yaml:29` | `jwt` | TEST-FIXTURE | `eyJh` | 530 |
| `tools/nuclei-templates/http/vulnerabilities/springblade-info-leak.yaml:30` | `jwt` | TEST-FIXTURE | `eyJh` | 552 |
| `tools/nuclei-templates/javascript/cves/2020/CVE-2020-4429.yaml:48` | `generic-assignment` | TEST-FIXTURE | `idrm` | 4 |
| `tools/nuclei-templates/javascript/cves/2025/CVE-2025-46817.yaml:59` | `generic-assignment` | PLACEHOLDER | `{{pa` | 13 |
| `tools/nuclei-templates/javascript/cves/2025/CVE-2025-46818.yaml:59` | `generic-assignment` | PLACEHOLDER | `{{pa` | 13 |
| `tools/nuclei-templates/javascript/cves/2025/CVE-2025-46819.yaml:59` | `generic-assignment` | PLACEHOLDER | `{{pa` | 13 |
| `tools/nuclei-templates/javascript/cves/2025/CVE-2025-49844.yaml:61` | `generic-assignment` | PLACEHOLDER | `{{pa` | 13 |
| `tools/nuclei-templates/javascript/cves/2026/CVE-2026-127027.yaml:162` | `generic-assignment` | TEST-FIXTURE | ` + t` | 11 |
| `tools/nuclei-templates/javascript/cves/2026/CVE-2026-83548.yaml:50` | `basic-auth-header` | TEST-FIXTURE | `YWRt` | 16 |
| `tools/nuclei-templates/javascript/default-logins/rabbitmq-amqp-default-login.yaml:114` | `generic-assignment` | PLACEHOLDER | `{{pa` | 12 |
| `tools/nuclei-templates/javascript/default-logins/redis-default-logins.yaml:26` | `generic-assignment` | PLACEHOLDER | `{{pa` | 13 |
| `tools/nuclei-templates/javascript/default-logins/ssh-default-logins.yaml:27` | `generic-assignment` | PLACEHOLDER | `{{pa` | 13 |
| `tools/nuclei-templates/javascript/default-logins/vnc-default-login.yaml:26` | `generic-assignment` | PLACEHOLDER | `{{pa` | 13 |
| `tools/testssl.sh/doc/testssl.1:255` | `basic-auth-header` | TEST-FIXTURE | `dGVz` | 20 |
| `tools/testssl.sh/doc/testssl.1.html:257` | `basic-auth-header` | TEST-FIXTURE | `dGVz` | 20 |
| `tools/testssl.sh/doc/testssl.1.md:115` | `basic-auth-header` | TEST-FIXTURE | `dGVz` | 20 |
| `tools/testssl.sh/etc/tls_data.txt:81` | `private-key-header` | TEST-FIXTURE | `MGgC` | 4 |
| `tools/testssl.sh/etc/tls_data.txt:90` | `private-key-header` | TEST-FIXTURE | `MHcC` | 4 |
| `tools/testssl.sh/etc/tls_data.txt:99` | `private-key-header` | TEST-FIXTURE | `MIGk` | 4 |
| `tools/testssl.sh/etc/tls_data.txt:109` | `private-key-header` | TEST-FIXTURE | `MIHb` | 4 |
| `tools/testssl.sh/etc/tls_data.txt:117` | `private-key-header` | TEST-FIXTURE | `MC4C` | 4 |
| `tools/testssl.sh/etc/tls_data.txt:121` | `private-key-header` | TEST-FIXTURE | `MEYC` | 4 |
| `tools/testssl.sh/etc/tls_data.txt:126` | `private-key-header` | TEST-FIXTURE | `MIGI` | 4 |
| `tools/testssl.sh/etc/tls_data.txt:132` | `private-key-header` | TEST-FIXTURE | `MIG6` | 4 |
| `tools/testssl.sh/etc/tls_data.txt:139` | `private-key-header` | TEST-FIXTURE | `MIHs` | 4 |
| `tools/testssl.sh/etc/tls_data.txt:149` | `private-key-header` | TEST-FIXTURE | `# MI` | 4 |
| `tools/testssl.sh/etc/tls_data.txt:156` | `private-key-header` | TEST-FIXTURE | `MIIC` | 4 |
| `tools/testssl.sh/etc/tls_data.txt:171` | `private-key-header` | TEST-FIXTURE | `MIID` | 4 |
| `tools/testssl.sh/etc/tls_data.txt:191` | `private-key-header` | TEST-FIXTURE | `MIIE` | 4 |
| `tools/testssl.sh/etc/tls_data.txt:217` | `private-key-header` | TEST-FIXTURE | `MIIG` | 4 |
| `tools/testssl.sh/etc/tls_data.txt:253` | `private-key-header` | TEST-FIXTURE | `MIII` | 4 |
| `tools/testssl.sh/etc/tls_data.txt:300` | `private-key-header` | TEST-FIXTURE | `MIIG` | 4 |
| `tools/testssl.sh/etc/tls_data.txt:340` | `private-key-header` | TEST-FIXTURE | `MIIJ` | 4 |
| `tools/testssl.sh/etc/tls_data.txt:396` | `private-key-header` | TEST-FIXTURE | `MIIM` | 4 |
| `tools/testssl.sh/etc/tls_data.txt:469` | `private-key-header` | TEST-FIXTURE | `MIGH` | 4 |
| `tools/testssl.sh/etc/tls_data.txt:474` | `private-key-header` | TEST-FIXTURE | `MIIG` | 4 |
| `tools/testssl.sh/etc/tls_data.txt:516` | `private-key-header` | TEST-FIXTURE | `MIIG` | 4 |
| `tools/testssl.sh/etc/tls_data.txt:555` | `private-key-header` | TEST-FIXTURE | `MC4C` | 4 |
| `tools/testssl.sh/etc/tls_data.txt:564` | `private-key-header` | TEST-FIXTURE | `MHcC` | 4 |
| `tools/testssl.sh/etc/tls_data.txt:569` | `private-key-header` | TEST-FIXTURE | `MIIJ` | 4 |
| `tools/testssl.sh/etc/tls_data.txt:627` | `private-key-header` | TEST-FIXTURE | `MIIJ` | 4 |
| `tools/testssl.sh/etc/tls_data.txt:682` | `private-key-header` | TEST-FIXTURE | `MC4C` | 4 |
| `tools/testssl.sh/etc/tls_data.txt:691` | `private-key-header` | TEST-FIXTURE | `MIGk` | 4 |
| `tools/testssl.sh/etc/tls_data.txt:697` | `private-key-header` | TEST-FIXTURE | `MIIM` | 4 |
| `tools/testssl.sh/etc/tls_data.txt:772` | `private-key-header` | TEST-FIXTURE | `# MI` | 4 |
| `tools/testssl.sh/etc/tls_data.txt:777` | `private-key-header` | TEST-FIXTURE | `# MI` | 4 |
| `tools/testssl.sh/etc/tls_data.txt:835` | `private-key-header` | TEST-FIXTURE | `MIIM` | 4 |
| `tools/testssl.sh/etc/tls_data.txt:906` | `private-key-header` | TEST-FIXTURE | `MEYC` | 4 |

## Appendix B — reproduction

Scanner: `/tmp/securi_scan.py` (patterns + classifier) → `/tmp/securi-hits-redacted.jsonl`;
overrides: `/tmp/securi_prep2.py` → `/tmp/securi-hits-final.jsonl` (this appendix's source).
Header greps for key inventories used `grep -E "BEGIN [A-Z ]*PRIVATE KEY"` over the
candidate and `poc/out/` trees (filenames only). Oversized-file check: strong
patterns only. Scratch files live under `/tmp` and are not part of the repo.

## Appendix C — W3-279 / W3-284 update (2026-12-13)

Pointer only; no re-scan performed for this appendix.

- **W3-284 containment verified:** `poc/out/_a7/osslcheck/key.pem` (570 B) present
  locally. Gitignored via `poc/out/` (root `.gitignore` line 60) plus `*.pem` /
  `*.key` (lines 19–20). Zero `BEGIN PRIVATE KEY` hits in `poc/src/`, `poc/bin/`,
  `poc/deploy/`. Deletion remains approval-gated and was **not** done.
- **W3-279 gitignore gaps fixed:** root `.gitignore` now covers
  `tools/wapiti-venv/`, `poc/demo/`, and `.coverage`.

## Appendix D — W3-274 unterminated-quote mask gap assessment (2026-12-13)

Read-only trace (no code changes). `.mts` line numbers below; the built `.mjs`
mirrors carry identical logic and are what runs (`npm run build:ts` output).
Values are never shown; the probe used a synthetic canary string.

### D.1 The gap (miss by design, confirmed in both maskers)

- `maskSecrets` assignment layer (`poc/src/web-assets.mts:146-188`): token scan
  finds a secret keyword + `:`/`=` + optional quote, then scans the value to
  `SECRET_VALUE_EXCLUDED` (`[\s"'`,;\}\]\)\(]`, line 138). Line 174 then skips
  the match entirely — `if (quote !== "" && text.charAt(i) !== quote) continue;`
  — when the first excluded char is not the closing quote (EOF, space, comma,
  semicolon, paren, newline). The value stays **verbatim**, `maskedCount` is
  not incremented. Unquoted values always mask; known-prefix passes after it
  (Bearer/JWT/AKIA/`ghp_`/`sk-`/URL-credential, lines 190-196) still rescue
  values matching those shapes.
- `maskSecretValues` / `findPossibleSecrets` (`poc/src/web-js-analysis.mts:211-245,277-300,800-843`):
  `scanSecretAssignments` requires a quote and, at lines 232-233, drops the
  match when length < 8 or the terminator (`["'`\n]`) is not the matching
  quote (EOF, newline, other quote). Same verbatim outcome, plus no detection
  candidate at all. Known-pattern pass (lines 247-258) masks prefix-shaped
  tokens regardless of quotes.
- Asymmetry (probe-confirmed): space-containing quoted passphrases
  (`password="word word"`) leak through `maskSecrets` (space is excluded) but
  are masked by `maskSecretValues` (space not a terminator). Unterminated
  values at EOF leak through **both**.
- Existing tests assert the verbatim behaviour as a linear-time guard:
  `poc/test/web-assets.test.mjs:238-246` (unterminated backtick, count 0) and
  `poc/test/web-js-analysis.test.mjs:171-180` (no candidates, output == input).

### D.2 Caller trace — does masked output reach users?

| Stage | Reference | Carries verbatim secret? |
|---|---|---|
| `fetchSameOriginAssets` → `AssetFetchResult.maskedText` | `web-assets.mts:786,796` (invariant claim at :97) | **Yes** — `maskedText` is verbatim for the gap cases above |
| `analyzeFetchedAssets` feeds `maskedText` to `analyzeJsBody` | `web-asset-checks.mts:125-134` | Yes (input to analysis) |
| `findSecurityCandidates` snippets via `maskSecretValues` | `web-js-analysis.mts:778` | **Yes** — snippet window (-24/+56) around `eval(` etc. keeps canary when assignment is unterminated on that line |
| `dangerousApiCheck` re-masks snippet | `web-asset-checks.mts:344` | Yes — second mask has the same closing-quote requirement (correlated miss, no defence in depth) |
| `maskingCheck` (`asset-secret-masking`) | `web-asset-checks.mts:390-438` | No values, but **silent miss**: count 0 + no candidates ⇒ check omitted entirely (false assurance) |
| `web-audit` assembles `report.checks` | `web-audit.mjs:501,516,561,595` | **Yes** — `checks[].detections[].snippet` (dangerous-API check) holds verbatim fragment in the in-memory/JSON report object |
| Report model `findingView` | `web-score.mjs:662-699` | No — copies only observedValue/evidence/criterion/etc.; `detections` dropped |
| Products table `productRows`/`detectionRow` | `web-score.mjs:519-537` | No — only `observed` checks, only name/version/kind fields (asset-secret-masking is `review`, dangerous-API is `review` when non-empty) |
| HTML / result screen / PDF | `web-report.mjs:293-306,806-813,437,923`; `web-ui.mjs:425,440` | No — all render from the report model above |
| HTTP routes | `web-audit-routes.mjs:241-272` | No JSON endpoint for checks (status returns state/step/message only); report held in memory, served as HTML/PDF |
| History sink | `web-history-sink.mts:25-41` | No — host/mode/redacted URL fields only, no checks/snippets |
| `poc/bin/*` | grep: no `mask*`/`maskedText` callers | No direct use; `diagnose-shared.mjs:19-23` writes HTML/PDF only |

Probe (synthetic canary in a same-origin JS body with an unterminated
`password="` assignment on an `eval(` line): verbatim in `maskedText`
(count 0), verbatim in `analyzeJsBody` snippet, verbatim in
`buildWebAssetChecksFromFetch` detections JSON — **absent** from
`buildAuditReportModel` JSON, `renderAuditHtml`, and `renderAuditPdf` bytes;
`asset-secret-masking` check absent.

### D.3 Severity

**As rendered today: LOW. As an invariant defect: MEDIUM (latent).**

- No path was found from the gap to user-visible HTML, PDF, result screen,
  status JSON, or history in the current wiring, because `findingView` drops
  `detections`. The rendered reports should not be recalled on this alone.
- But the documented guarantee "`maskedText` contains no plaintext secret"
  (`web-assets.mts:97-98`, `web-asset-checks.mts:5,14,421,436`) is false for
  this class. Verbatim fragments sit in every `report.checks` object a caller
  may log, persist, or forward as JSON, and the masking check silently
  under-reports. Any future rendering/persistence of `detections` inherits
  the leak (→ High).
- Impact is bounded because the source asset is same-origin public JS: the
  secret is already world-readable at the target. Securi's added harm is
  copying it into artefacts clients treat as safe to share/store, and
  reporting "no secret-like strings masked/found" when one was present.
- Related same-shape gap (out of scope here): `PRIVATE_KEY_BLOCK`
  (`web-assets.mts:132-133`) needs an `END` line; an unterminated PEM block
  passes that pass verbatim.

### D.4 Bounded fix spec (not implemented)

Change only the two assignment scanners; keep signatures, placeholder formats
(`[MASKED]` / `********`), and terminated-case output byte-identical.

1. `web-assets.mts:maskSecretAssignments` — replace the line-174 skip with
   fail-closed masking: when the value scan stops without the matching quote,
   search forward (escape-aware: skip `\"`, `\'`, `` \` ``, `\\`) for the
   matching quote within 1024 chars and (for `'`/`"`) before end-of-line.
   Found: mask `valueStart..quoteIndex`, resume after the quote. Not found:
   mask `valueStart..min(endOfLine, text.length)` (to EOF if unterminated),
   emit `quote + [MASKED] + quote`, resume at the masked end. Keep the
   empty-value skip (`i === valueStart`); increment `maskedCount`; set
   `tokenRe.lastIndex` past the masked span (single pass, still O(n) — the
   190k-char test must stay < 1000 ms).
2. `web-js-analysis.mts:scanSecretAssignments` — same fail-closed rule: return
   the match with `end` at the closing quote if found within the cap, else at
   line/EOF end, flagged unterminated. `maskSecretValues` masks any
   non-empty (≥1 char) unterminated match; `findPossibleSecrets` keeps the
   ≥8-char threshold for candidate emission (preserve FP behaviour; the
   `********[len=N]` value already leaks nothing).
3. Rebuild `.mjs` via `npm run build:ts`; do not hand-edit generated files.
4. Test flips/additions: invert `web-assets.test.mjs:238-246` and
   `web-js-analysis.test.mjs:171-180` (canary absent, count/candidate = 1,
   still fast); add EOF `'`/`"`/backtick, space/comma/paren-containing quoted
   passphrases, escaped-quote values, cap-boundary lengths (1023/1024/1025),
   ordinary-template non-flagging (existing tests), snippet-with-unterminated
   -secret integration (canary absent from detections), and an end-to-end
   canary-absent assertion over checks JSON + HTML + PDF bytes.
5. Non-goals: no new patterns for known-token shapes, no PEM-block change,
   no rendering of `detections`, no report-format change. Accept minor
   over-masking of the rest of a line after an unterminated quoted value
   (evidence text only; fail-closed is the intent).

## Appendix E — Candidate-zone secret rescan (2026-12-13)

Read-only rescan. No file was edited, moved, or deleted except this dated
appendix. Date: 2026-12-13. Workspace: `<home>/Desktop/securi`.

**Redaction rule:** values are never printed. Each hit shows only file, line,
pattern name, first 4 characters of the captured value, and its length.
This appendix names patterns in words only and reproduces no literal
trigger string, so the appendix itself adds no new primary hit (checked
by re-running the scan after the append, §E.8).

### E.1 Scope and method

Candidate zone only, per task: `poc/src`, `poc/bin`, `poc/deploy`,
`poc/test`, `securi-oss-audit-v2`, and exactly two files from the nested
`web-check` repo (`web-check/server.js`, `web-check/Dockerfile`).
Excluded: `poc/out`, every `node_modules`, venvs, caches and build output,
and all other nested tool repos (`web-check` remainder included).

Files scanned line-by-line at the last full run: **381**
(`poc/src` 125, `poc/test` 103, `securi-oss-audit-v2` 70, `poc/deploy` 57,
`poc/bin` 24, `web-check` 2). The audit tree grew from 66 to 70 files
during the scan window (concurrent work); three consecutive full runs
gave the identical primary-hit set (86 hits, §E.2), and the final run
confirmed no primary hit outside the files listed in §E.7.

Primary patterns (same shapes as §2, line-based): PEM private-key header;
AWS access key id; GitHub token; GitLab token; Slack token; Stripe secret
and publishable keys; Google API key; Google OAuth token; SendGrid key;
npm token; age secret key; Vault token; three-part JWT; userinfo URL
(scheme with user, colon, password, at-sign, host); Bearer-scheme and
Basic-scheme authorization headers. Supplementary checks, classified in
§E.4–§E.6: broad private-key header variant, bare Bearer/Basic words,
loose provider-prefix substrings, split-concatenation fixtures the line
regex cannot join, Dockerfile `ENV`/`ARG` lines, `.env` filename
inventory, and keyword-assignment lines in the non-test zones.

### E.2 Verdict

- Primary hits: **86** — `url-basic-auth` 72, `private-key-header` 6,
  `basic-auth-header` 3, `bearer-token` 2, `jwt` 2, `github-token` 1.
- **REAL-SECRET = 0, TEST-FIXTURE = 45, PLACEHOLDER = 41.** No plausible
  live credential in production-path code, deploy config, or the two
  scoped `web-check` files.
- By zone: `poc/test` 45 (all TEST-FIXTURE), `securi-oss-audit-v2` 40
  (all PLACEHOLDER, every one in this report file itself), `poc/src` 1
  (PLACEHOLDER), `poc/bin` 0, `poc/deploy` 0, `web-check/server.js`
  0, `web-check/Dockerfile` 0.
- Zero hits: AWS access key id, GitLab, Slack, Stripe (both kinds),
  Google API key, Google OAuth, SendGrid, npm, age, Vault.
- No `.env`-named file and no `*.pem`/`*.key`/`*.p12`/`*.pfx` file exists
  anywhere in the 381 candidate files (§E.6). `poc/out` was excluded by
  scope and not rescanned; the §5 known item is neither confirmed nor
  cleared by this appendix.

### E.3 Private-key headers (6 primary, all non-production)

| Location | Prefix | Len | Class | Evidence |
|---|---|---:|---|---|
| `poc/test/web-assets.test.mjs:179` | `----` | 27 | TEST-FIXTURE | Item in the masking-test input array; same-line body is synthetic English words, not base64 key material |
| `poc/test/web-assets.test.mjs:354` | `----` | 27 | TEST-FIXTURE | Header string repeated 20000 times for the linear-time masking test |
| `poc/test/web-assets.test.mjs:368` | `----` | 27 | TEST-FIXTURE | Variable holding one dangling header plus the word "dangling" |
| `poc/test/web-assets.test.mjs:370` | `----` | 27 | TEST-FIXTURE | Synthetic one-line header-secret-END string in the masking loop |
| `poc/test/web-lab-result.test.mjs:191` | `----` | 31 | TEST-FIXTURE | RSA-variant header as one item of the `containsSecretLike` positives array |
| `securi-oss-audit-v2/SECRET-SCAN.md:293` | `----` | 27 | PLACEHOLDER | Quoted header literal in §5 prose discussing the excluded `poc/out` item; report text only |

The broad header variant found the same 6 lines and no additional
variant. No key body follows any header in the candidate zone except the
synthetic same-line fragments in the two masking tests above.

### E.4 Cloud and OAuth token patterns

Primary hits are exactly two kinds, both test fixtures: `github-token`
1 (`poc/test/web-assets.test.mjs:178`, prefix `ghp_`, len 38, masking-test
array) and `jwt` 2 (`poc/test/web-assets.test.mjs:177`, prefix `eyJh`,
len 82, same array; `poc/test/normalize-semgrep.test.mjs:217`, prefix
`eyJh`, len 155, a `JWT` constant fed in as a Semgrep `check_id` fixture).
AWS, GitLab, Slack, Stripe, Google (API and OAuth), SendGrid, npm, age,
Vault, Azure connection-string shape, and service-account JSON
`private_key` field: all 0 primary and 0 loose-substring hits.

Supplementary loose checks, each classified: (a) a short `ghp_` fragment
(len 14, below the primary threshold) at `web-assets.test.mjs:188` in the
assertion list belonging to the same masking array — TEST-FIXTURE;
remaining loose-prefix hits sit in this report's pattern table and
listings — PLACEHOLDER. (b) Detector regex definitions in `poc/src`
(`web-assets.mjs:170`, `web-assets.mts:269`, `web-js-analysis.mjs:207`,
`web-js-analysis.mts:303`) contain provider-prefix fragments interrupted
by quantifier brackets; they are pattern definitions, not tokens —
PLACEHOLDER, 0 primary hits there by construction. (c) Split-concatenation
positives at `web-lab-result.test.mjs:186-190` build Bearer, AWS-example,
`sk-`, and `ghp_` shapes with string concatenation inside the
`containsSecretLike` test (the AWS shape is the classic documentation
example form, prefix `AKIA`, total len 20) — TEST-FIXTURE, manually
inspected because a per-line regex cannot join the halves. (d) The
`client_secret` word at `web-finding-dedup.mjs:39` and
`web-finding-dedup.mts:147` is one entry of a sensitive-key-name set —
PLACEHOLDER (a key name, no value).

### E.5 Basic-auth credential literals (77 primary)

Primary breakdown: `url-basic-auth` 72, `basic-auth-header` 3,
`bearer-token` 2. Bearer hits: `web-assets.test.mjs:176` (masking array,
prefix `abcd`, len 16) and `normalize-common.test.mjs:132` (redaction
unit test, prefix `abc.`, len 7) — both TEST-FIXTURE. Basic-scheme test
hit: `portfolio.test.mjs:234` (prefix `bogu`, len 5; the literal English
word sent as an invalid header value in a health-check test) —
TEST-FIXTURE. The other two Basic-scheme hits are in this report
(§E.7, lines 105 and 251) — PLACEHOLDER.

Userinfo-URL hits: `poc/test` 34, this report 37, `poc/src` 1. Every test
capture is a dictionary fixture (prefixes `pass`, `secr`, `hunt`, `pw`,
`p4ss`, `s3cr`, `priv`; lengths 1–16) inside a URL handed to a parser,
gate, redactor, classifier, or history/dedup sink, on example, loopback,
or fixture hosts — see the per-hit table in §E.7. Two captures are not
passwords at all: `poc/src/modes.mjs:732` (prefix `3000`, len 4) is a
code comment explaining that a ZAP include-pattern must not match a
port-followed-by-at-sign host confusion, so the captured text is the
port number — PLACEHOLDER (the same comment hit listed at the former
line 283 in Appendix A); and `S7-active-scope.test.mjs:68` (prefix
`3000`) is the same port-confusion shape inside a test URL list —
TEST-FIXTURE.

Bare-word supplementary check (scheme word followed by any word, no
authorization header): 9 prose hits, all PLACEHOLDER — English noun
phrases in `poc/bin/portfolio.mjs:119,125,188`,
`poc/bin/verify-cloud-run.mjs:177` (two matches on the line),
`poc/test/S7-web-security.test.mjs:196`, `DEPLOY-CONSISTENCY.md:299`, and
this report at lines 124 and 227. None is an encoded credential; the one
bare Bearer hit duplicates the `web-assets.test.mjs:176` line above.

### E.6 `.env` contents and deploy env lines

No file whose name starts with `.env` exists in the candidate zone, so
there are no `.env` key-value lines to classify (0 hits, as in §2). The
only scoped runtime loader is `web-check/server.js:12`, a bare dotenv
`config()` call with no values in the file; the remaining environment
reads in that file supply non-secret settings (port fallback, bind host
fallback, CORS origin, timeouts, feature flags). This rescan did not
open `web-check/.env.sample`: that file is outside the two-file
`web-check` scope (its all-empty values were inventoried in §4).

Every `ENV`/`ARG` line in the scoped Dockerfiles (the `poc/deploy`
Dockerfiles plus `web-check/Dockerfile`) was inspected: values are port
numbers, loopback/bind settings, file paths, browser flags, image
references, and SHA-256 digests passed as build arguments. None assigns
a password, secret, token, or API-key value. The only keyword
line in the non-test zones is `poc/bin/verify-cloud-run.mjs:44`, a shell
prompt that reads an invite password interactively from the terminal
(the variable is then zero-filled at line 52); it holds no literal —
PLACEHOLDER. No hardcoded credential assignment was found in `poc/src`,
`poc/bin`, or `poc/deploy` by the supplementary keyword check.

### E.7 Every primary hit, with evidence

Non-audit hits first (46: `poc/src` 1 + `poc/test` 45). Audit-zone hits
(all 40 in this file) follow as enumerated ranges with identical
per-hit evidence applying to each line in the range.

| Location | Pattern | Prefix | Len | Class | Evidence |
|---|---|---|---:|---|---|
| `poc/src/modes.mjs:732` | `url-basic-auth` | `3000` | 4 | PLACEHOLDER | Code comment on port-confusion matching; capture is the port, not a password |
| `poc/test/S7-active-scope.test.mjs:68` | `url-basic-auth` | `3000` | 4 | TEST-FIXTURE | Port-confusion URL list; capture is the port |
| `poc/test/S7-web-security.test.mjs:247` | `url-basic-auth` | `pass` | 4 | TEST-FIXTURE | Rejected-URL list (file and gopher siblings on the line); dictionary password |
| `poc/test/lab-nuclei-runner.test.mjs:66` | `url-basic-auth` | `pass` | 4 | TEST-FIXTURE | Gate-target fixture on a loopback host |
| `poc/test/lab-nuclei-runner.test.mjs:68` | `url-basic-auth` | `pass` | 4 | TEST-FIXTURE | Gate-target fixture on an example host |
| `poc/test/lab-nuclei-runner.test.mjs:113` | `url-basic-auth` | `pass` | 4 | TEST-FIXTURE | `evaluateGate` target fixture |
| `poc/test/lab-nuclei-runner.test.mjs:119` | `url-basic-auth` | `pass` | 4 | TEST-FIXTURE | Userinfo entry inside an allow-list fixture |
| `poc/test/lab-nuclei-runner.test.mjs:189` | `url-basic-auth` | `pass` | 4 | TEST-FIXTURE | `buildNucleiArgs` rejection fixture |
| `poc/test/lab-nuclei-runner.test.mjs:462` | `url-basic-auth` | `pass` | 4 | TEST-FIXTURE | Run-config target fixture |
| `poc/test/lab-nuclei-runner.test.mjs:536` | `url-basic-auth` | `pass` | 4 | TEST-FIXTURE | CLI target-argument fixture |
| `poc/test/lab-wapiti-runner.test.mjs:70` | `url-basic-auth` | `pass` | 4 | TEST-FIXTURE | `parseTargetUrl` rejection fixture on a `.local` lab host |
| `poc/test/normalize-common.test.mjs:132` | `bearer-token` | `abc.` | 7 | TEST-FIXTURE | Authorization-redaction unit test input |
| `poc/test/normalize-semgrep.test.mjs:217` | `jwt` | `eyJh` | 155 | TEST-FIXTURE | `JWT` constant used as a Semgrep `check_id` fixture |
| `poc/test/policy.test.mjs:92` | `url-basic-auth` | `secr` | 6 | TEST-FIXTURE | `classifyTarget` fixture; dictionary password |
| `poc/test/policy.test.mjs:136` | `url-basic-auth` | `secr` | 6 | TEST-FIXTURE | `redactUrl` assertion fixture |
| `poc/test/policy.test.mjs:137` | `url-basic-auth` | `secr` | 6 | TEST-FIXTURE | `redactUrl` bad-host assertion fixture |
| `poc/test/portfolio.test.mjs:234` | `basic-auth-header` | `bogu` | 5 | TEST-FIXTURE | Invalid header value (literal word) sent to the health endpoint |
| `poc/test/web-advisories-detection.test.mjs:129` | `url-basic-auth` | `pass` | 4 | TEST-FIXTURE | Asset-URL detection fixture |
| `poc/test/web-advisories-detection.test.mjs:181` | `url-basic-auth` | `pass` | 4 | TEST-FIXTURE | Asset-URL list fixture |
| `poc/test/web-asset-reader.test.mjs:158` | `url-basic-auth` | `secr` | 6 | TEST-FIXTURE | `assetRequest` URL fixture |
| `poc/test/web-assets.test.mjs:176` | `bearer-token` | `abcd` | 16 | TEST-FIXTURE | Masking-test input array |
| `poc/test/web-assets.test.mjs:177` | `jwt` | `eyJh` | 82 | TEST-FIXTURE | Masking-test input array |
| `poc/test/web-assets.test.mjs:178` | `github-token` | `ghp_` | 38 | TEST-FIXTURE | Masking-test input array |
| `poc/test/web-assets.test.mjs:179` | `private-key-header` | `----` | 27 | TEST-FIXTURE | Masking-test input array, synthetic body (§E.3) |
| `poc/test/web-assets.test.mjs:354` | `private-key-header` | `----` | 27 | TEST-FIXTURE | Linear-time repeat test (§E.3) |
| `poc/test/web-assets.test.mjs:368` | `private-key-header` | `----` | 27 | TEST-FIXTURE | Dangling-header variable (§E.3) |
| `poc/test/web-assets.test.mjs:370` | `private-key-header` | `----` | 27 | TEST-FIXTURE | Synthetic one-line block in masking loop (§E.3) |
| `poc/test/web-detailed-response.test.mjs:87` | `url-basic-auth` | `secr` | 6 | TEST-FIXTURE | Permissions-policy fixture value |
| `poc/test/web-dynamic.test.mjs:57` | `url-basic-auth` | `secr` | 6 | TEST-FIXTURE | Script-src fixture on an example CDN host |
| `poc/test/web-dynamic.test.mjs:94` | `url-basic-auth` | `pw` | 2 | TEST-FIXTURE | Img-src fixture; two-letter dictionary password |
| `poc/test/web-dynamic.test.mjs:242` | `url-basic-auth` | `pw` | 2 | TEST-FIXTURE | Origin-gate URL list fixture |
| `poc/test/web-dynamic.test.mjs:250` | `url-basic-auth` | `pw` | 2 | TEST-FIXTURE | Credentials-verdict case fixture |
| `poc/test/web-finding-dedup.test.mjs:95` | `url-basic-auth` | `hunt` | 7 | TEST-FIXTURE | Login-URL dedup fixture; dictionary password |
| `poc/test/web-finding-dedup.test.mjs:104` | `url-basic-auth` | `hunt` | 7 | TEST-FIXTURE | Login-URL dedup fixture; dictionary password |
| `poc/test/web-history-sink.test.mjs:179` | `url-basic-auth` | `s3cr` | 11 | TEST-FIXTURE | History-redaction fixture URL |
| `poc/test/web-history-sink.test.mjs:218` | `url-basic-auth` | `hunt` | 7 | TEST-FIXTURE | Refused-reason string fixture |
| `poc/test/web-history-sink.test.mjs:258` | `url-basic-auth` | `p4ss` | 4 | TEST-FIXTURE | Embedded-JSON target-URL fixture |
| `poc/test/web-history-sink.test.mjs:359` | `url-basic-auth` | `p` | 1 | TEST-FIXTURE | `startEntry` target-URL fixture; one-letter password |
| `poc/test/web-lab-result.test.mjs:191` | `private-key-header` | `----` | 31 | TEST-FIXTURE | Positives-array item (§E.3) |
| `poc/test/web-passive.test.mjs:24` | `url-basic-auth` | `pass` | 4 | TEST-FIXTURE | Passive URL-list fixture |
| `poc/test/web-passive.test.mjs:215` | `url-basic-auth` | `pass` | 8 | TEST-FIXTURE | Passive classification case fixture |
| `poc/test/web-report.test.mjs:429` | `url-basic-auth` | `pass` | 4 | TEST-FIXTURE | `sourceUrl` dedup-list fixture |
| `poc/test/web-signals.test.mjs:12` | `url-basic-auth` | `pass` | 8 | TEST-FIXTURE | Img fixture on a bad-example host |
| `poc/test/web-signals.test.mjs:68` | `url-basic-auth` | `priv` | 16 | TEST-FIXTURE | Script fixture; compound dictionary password |
| `poc/test/web-signals.test.mjs:306` | `url-basic-auth` | `pass` | 8 | TEST-FIXTURE | `checksFor` script fixture with a fixture user name |
| `poc/test/web-signals.test.mjs:329` | `url-basic-auth` | `pass` | 8 | TEST-FIXTURE | Stylesheet fixture URL |

Audit-zone hits (40, all in this file, all PLACEHOLDER). Lines 103 and
105 are the §2 pattern-definition rows (captures are the English words in
that table). Lines 164–217 are the §2–§3 masked re-listing of the test
hits above (captures already masked to prefix-plus-stars when written;
range evidence is identical for every line in the range). Line 251 is a
masked-prefix prose mention of an out-of-zone vendored probe. Line 293
is the §5 header quote (§E.3).

| Location | Pattern | Prefix | Len | Lines | Evidence |
|---|---|---:|---:|---|---|
| `SECRET-SCAN.md:103` | `url-basic-auth` | `pass` | 8 | 1 | Pattern-definition row |
| `SECRET-SCAN.md:105` | `basic-auth-header` | `base` | 6 | 1 | Pattern-definition row; capture is an English word |
| `SECRET-SCAN.md:164` | `url-basic-auth` | `secr` | 7 | 1 | Masked re-listing, §§2–3 |
| `SECRET-SCAN.md:165` | `url-basic-auth` | `3000` | 4 | 3 (165–167) | Masked re-listing; port captures |
| `SECRET-SCAN.md:168` | `url-basic-auth` | `pass` | 7 | 9 (168–176) | Masked re-listing |
| `SECRET-SCAN.md:178` | `url-basic-auth` | `secr` | 7 | 3 (178–180) | Masked re-listing |
| `SECRET-SCAN.md:181` | `url-basic-auth` | `pass` | 7 | 2 (181–182) | Masked re-listing |
| `SECRET-SCAN.md:184` | `url-basic-auth` | `secr` | 7 | 1 | Masked re-listing |
| `SECRET-SCAN.md:193` | `url-basic-auth` | `secr` | 7 | 2 (193–194) | Masked re-listing |
| `SECRET-SCAN.md:195` | `url-basic-auth` | `pw**` | 5 | 3 (195–197) | Masked re-listing; prefix already starred |
| `SECRET-SCAN.md:198` | `url-basic-auth` | `hunt` | 7 | 2 (198–199) | Masked re-listing |
| `SECRET-SCAN.md:201` | `url-basic-auth` | `s3cr` | 7 | 1 | Masked re-listing |
| `SECRET-SCAN.md:202` | `url-basic-auth` | `hunt` | 7 | 1 | Masked re-listing |
| `SECRET-SCAN.md:203` | `url-basic-auth` | `p4ss` | 7 | 1 | Masked re-listing |
| `SECRET-SCAN.md:210` | `url-basic-auth` | `pass` | 7 | 2 (210–211) | Masked re-listing |
| `SECRET-SCAN.md:213` | `url-basic-auth` | `pass` | 7 | 2 (213–214) | Masked re-listing |
| `SECRET-SCAN.md:215` | `url-basic-auth` | `priv` | 7 | 1 | Masked re-listing |
| `SECRET-SCAN.md:216` | `url-basic-auth` | `pass` | 7 | 2 (216–217) | Masked re-listing |
| `SECRET-SCAN.md:251` | `basic-auth-header` | `YWRt` | 4 | 1 | §3 prose; masked prefix only |
| `SECRET-SCAN.md:293` | `private-key-header` | `----` | 27 | 1 | §5 prose header quote |

### E.8 Post-append self-check

Observed: re-running the §E.1 primary scan after this append (382
candidate files; the audit tree gained one more file during the window)
still yields exactly the same 86 hits — added and removed sets are both
empty against the pre-append run, and no hit falls at or after the
Appendix E heading (line 1519). The grouped audit ranges above keep
every older line number unchanged because the appendix is purely
additive at end of file. No other file was touched.



