# Passive URL-only coverage gap audit — Securi `poc/src/web-*`

> **【履歴】** 本書は `securi-oss-audit-v2/` の時点記録（履歴コーパス）です。現行の主張は [docs/INDEX.md](../docs/INDEX.md) の正本で確認してください。承認状態は [APPROVAL-REGISTRY](../docs/operations/APPROVAL-REGISTRY.md)、インフラの数値は [INFRASTRUCTURE](../docs/operations/INFRASTRUCTURE.md) が正本です。本文の数値や主張は、記録された時点のものとして読んでください。

Scope: read-only inventory of passive checks reachable from a single registered
public URL in `poc/src/web-passive.mjs`, `web-signals.mjs`, `web-audit.mjs`,
`web-asset-checks.mjs` (`.mts` source, `.mjs` runtime twin),
`web-tls-checks.mjs` (+ `web-passive.mjs` TLS probe), `web-mail.mjs`,
`web-dns.mjs`, plus the adjacent passive modules they wire in
(`web-detailed-response.mjs`, `web-dynamic.mjs`, `web-crawl.mjs`,
`web-js-analysis.mts`, `web-assets.mts`, `detect/fingerprints.mjs`).
No source was edited and no network probe was run for this audit.
Active modes (`modes.mjs`, testssl.sh TLS mode, lab runners) are out of scope
except where noted as the existing non-passive counterpart.

## What "passive" means here (tiers actually wired in `web-audit.mjs`)

| Tier | Gate | What runs |
|---|---|---|
| Core passive (always) | `runPassiveAudit` `web-passive.mjs:779` via `web-audit.mjs:323` | DNS pin to first public IPv4 (`web-passive.mjs:104`), one HTTPS root HEAD/GET (:528), optional port-80 HEAD for redirect (:605), TLS observation from that socket (:149). Checks: `hsts`, `csp`, `nosniff`, `referrer` (`HEADER_CHECKS:705`), `cookie-flags` (:316), `https-redirect` (:605), `tls-certificate`, `tls-negotiated` (:644). On non-2xx these collapse to one `head-response` unverified row (:758). |
| HTML signals | HTML captured (not public-limited mode) `web-audit.mjs:330,436` | `inspectPublicHtml` `web-signals.mjs:781`: `cms`, `wp-themes`, `wp-plugins`, `js-inventory`, `external-scripts`, `mixed-content`, `server-software` (+ `web-framework`/`delivery-infrastructure` split only when `publicHtml && detailed`, :439), `cve-correlation` unverified placeholder (:589). |
| Static resource loading | always in main path `web-audit.mjs:568` | `inspectResourceLoading` `web-dynamic.mjs:663`: `sri-coverage` (:447), `external-domains` (:455), `mixed-content-extra` (:462). `dynamic-loads`/`dynamic-cookies` rows only when no explicit mode (`includeDynamic: !explicitMode`, `web-audit.mjs:569`); in explicit simple/detailed they are omitted, not shown unverified. |
| Public DNS / mail | `inspectDns` `web-audit.mjs:365` | `inspectPublicDns` `web-dns.mjs:221`: `dns-mx`, `dns-caa`, `dns-dnssec`; `inspectMailDns` `web-mail.mjs:366`: `spf`, `dmarc`, `dkim[-n]`. |
| Passive TLS detail | always appended `web-audit.mjs:562` | `passiveTlsChecks` `web-tls-checks.mjs:123`: 6 rows `tls-protocols`, `tls-cipher-suites`, `tls-cert-chain`, `tls-cert-expiry`, `tls-cert-hostname`, `tls-revocation` — most stay `unverified` passively (see §3). |
| Detailed headers | `auditMode==='detailed'` only `web-audit.mjs:324,576` | `inspectDetailedPublicResponse` `web-detailed-response.mjs:126`: 11 rows (XFO/COOP/COEP/CORP/Permissions-Policy/OAC/CORS/Cache-Control/Content-Type/CSP-Report-Only/X-DNS-Prefetch). Headers are only forwarded when `detailedHeaders` is set (`web-passive.mjs:809`). |
| Detailed asset fetch | `assetBudgetForMode` detailed-only `web-audit.mjs:70` | Same-origin script+stylesheet bodies (public 4+4/1MiB, own-host 8+8/2MiB) → `buildWebAssetChecksFromFetch` `web-audit.mjs:498`: `js-library-versions`, `asset-external-references`, `js-dangerous-api-candidates`, `asset-secret-masking` (`web-asset-checks.mts:36`). Fetch errors are swallowed to `[]` (:517) — rows vanish instead of going unverified. |
| Own-host script content | `inspectOwnScripts && detailed && retire` `web-audit.mjs:462` (default `false`, :219) | Retire.js content/hash/license-header identification via `collectScriptEvidence`. Off unless the operator enables it. |
| Crawl | `inspectCrawl` default `false` `web-audit.mjs:220,524`; budget detailed-only `web-crawl.mjs:2` | `robots-txt`, `sitemap-xml`, `subpage-headers` (presence of HSTS/CSP/nosniff on ≤6–10 subpages). |
| Second modern TLS | `inspectModernTls && detailed` `web-audit.mjs:545` (default `false`) | One extra verified handshake at the other of TLS 1.2/1.3 — but hard-gated to `[自社ドメイン]` (`web-passive.mjs:204`). |
| Web-Check bridge | `inspectWebCheck` default `false`, detailed-only `web-audit.mjs:82,390` | External local service rows. Public detailed: `dns`, `caa-records`, `mail-config`, `hsts`, `http-security`, `ssl`, `security-txt` (:83). Own-host detailed adds `headers`, `redirects`, `mixed-content`, `robots-txt`, `sitemap`, `breaches-local-filter` (`web-check-bridge.mts:44`). Not native passive coverage; unconfigured bridge synthesizes unconfirmed rows (`web-audit.mjs:425`). |

Simple-mode display (`web-mode-policy.mts:5` `SIMPLE_IDS`) withholds the
detailed-header, TLS-detail, asset, crawl and Web-Check rows; they are counted
as withheld, not passed.

## Category map

Status: **Implemented** = dedicated check on the passive path ·
**Partial** = present but value-blind, single-observation, or tier-gated ·
**Missing** = no passive check anywhere in `poc/src/web-*`.
FP risk = false-positive risk of the *current* logic (or of the obvious naive
implementation where marked).

| # | Category | Status | Evidence (file:line) | False-positive risk |
|---|---|---|---|---|
| 1 | HSTS | Implemented | Core: parse+`max-age>=15768000` `web-passive.mjs:690,709`; detailed rows via bridge only as duplicate | Low. Strict parser rejects dup/unparseable → review. Gap: no preload-list membership (info only); `includeSubDomains` observed but not required (:714). |
| 2 | CSP (enforced) | Partial | Core: directive-name presence only `web-passive.mjs:246,723`; names reported, values never assessed | **High if read as "CSP is good"**: `default-src *`, `'unsafe-inline'`, `'unsafe-eval'`, `http:` all pass as `observed`. Code is honest in criterion text (:724) but consumers may over-read. |
| 3 | CSP Report-Only | Implemented (detailed) | `csp-report-only` `web-detailed-response.mjs:101` | Low. Presence-only by design. |
| 4 | `upgrade-insecure-requests` | Partial | Header directive names `web-passive.mjs:252`; surfaced in `mixed-content-extra` `web-dynamic.mjs:~540` | Low. Boolean only; browser effect unverified (stated). |
| 5 | X-Content-Type-Options | Implemented | Exact `nosniff` `web-passive.mjs:738` | Low. |
| 6 | X-Frame-Options | Partial (detailed) | `token(value,[deny,sameorigin])` `web-detailed-response.mjs:74` | Medium-low. Invalid/duplicated values → `unverified` not `review` (:144); CSP `frame-ancestors` interplay explicitly excluded (:76), so XFO-absent+CSP-present can look worse than it is. |
| 7 | Referrer-Policy | Implemented | Last-known-token, strict set `web-passive.mjs:685,748` | Low. `unsafe-url`/`origin` correctly → review. |
| 8 | Permissions-Policy | Partial (detailed) | Syntax/duplicate/origin validation only `web-detailed-response.mjs:13` | **High if read as safe**: `camera=*`, `microphone=*`, `geolocation=*` pass as a normal `observed` declaration count (:24). No wildcard-feature judgement. |
| 9 | COOP | Partial (detailed) | Token allow-list `web-detailed-response.mjs:77` | Low. `unsafe-none` is a valid token → `observed` declaration; absence also `observed` "no declaration" (:137) — must not be scored as pass. |
| 10 | COEP | Partial (detailed) | `web-detailed-response.mjs:80` | As COOP. |
| 11 | CORP | Partial (detailed) | `web-detailed-response.mjs:83` | As COOP. |
| 12 | Origin-Agent-Cluster, X-DNS-Prefetch-Control, Cache-Control, Content-Type (root) | Implemented (detailed) | `web-detailed-response.mjs:89,95,98,104` | Low. Inventory rows, `scoreable:false` (:131). |
| 13 | Cookies: Secure / SameSite | Implemented | `parseCookieFlags`+`summarizeCookieAttributes` `web-passive.mjs:258,287`; review iff any missing Secure or valid SameSite (:281); `SameSite=None` w/o Secure counted (:268) | Low-medium. Root response only; JS-set cookies unverified (stated, :285) except gated dynamic path. Non-session cookies counted equally — deliberate, criterion says so. |
| 14 | Cookies: HttpOnly | Partial | Counted `web-passive.mjs:266` but does **not** trigger `review` (:281) | Low FP (avoids flagging JS-needed cookies); risk is false reassurance if consumers read counts as criteria. |
| 15 | Cookies: `__Host-` / `__Secure-` prefixes | **Missing** | Name is syntax-checked then discarded `web-passive.mjs:288,353` ("名前・値…表示しません") | Implementation FP risk low if only prefix *booleans* are stored: `__Host-` requires Secure+Path=/+no Domain; `__Secure-` requires Secure. Currently a `__Host-` cookie missing `Path=/` is missed entirely. |
| 16 | Cookies: Domain/Path/Expires/Max-Age, Partitioned | Partial / Missing | Presence counts `web-passive.mjs:343` (values not judged); `Partitioned` attribute not parsed (:297) | Low. Presence ≠ correctness (e.g. `Domain=.other` not judged). |
| 17 | CORS: declared `*` / `null` / single origin + credentials flag | Partial (detailed) | `corsPolicy` `web-detailed-response.mjs:57`; wildcard → candidate review `wildcardCorsFinding:113` (status stays `observed`, `candidateOnly:true`) | Low FP by design: no `Origin` is sent (:94,111), so reflection is never claimed. `*`+credentials correctly noted as non-credentialed (:65). Multi-value ACAO → `unverified`. |
| 18 | CORS: origin reflection, Vary, preflight, ACA-Methods/Headers | **Missing** | No `Origin`/OPTIONS probe anywhere in passive path | Would be **high FP** if done naively (reflecting any origin ≠ exploitable without credentials+`Vary` analysis). Needs candidate-only treatment; see P2-3. |
| 19 | Mixed content (core) | Implemented | http: refs in script/img/iframe/audio/video/source/srcset/stylesheet, deduped origin+path `web-signals.mjs:639,747` | Low. Static HTML only; unresolved refs → `unverified` not clean (:771). Protocol-relative `//` inherits https, correctly not counted. |
| 20 | Mixed content (extra surfaces) | Implemented | form action/formaction, object/embed/track, non-stylesheet link, meta refresh, `<style> url()`, bucketed blockable/upgradable `web-dynamic.mjs:462` | Low-medium. CSS *file* bodies and JS-string URLs excluded (stated); `upgrade-insecure-requests` presence noted without claiming upgrade. |
| 21 | SRI for external assets | Implemented | `sri-coverage` `web-dynamic.mjs:447,473` (integrity format, crossorigin for classic scripts, module exempt) | Medium. Hash-vs-content match not verified (needs fetch; cross-origin bodies are not fetched passively) — code states this (:487 evidence). Tag-manager/dynamic scripts inherently `missing`-looking; criterion warns. |
| 22 | TLS: negotiated version (single connection) | Implemented | `tls-negotiated` `web-passive.mjs:663` | Low. One connection only; older version → review. |
| 23 | TLS: offered protocol versions (SSLv2–TLS 1.1 presence) | **Missing (passive)** | Only positive proof of 1.2+1.3 via second handshake `web-tls-checks.mjs:147`, and that is own-host-only (`web-passive.mjs:204`) for all other hosts `tls-protocols` stays `unverified` | Cannot be observed passively — offering weak versions *is* an active probe (testssl TLS mode exists separately). Any passive claim here would be fabrication. |
| 24 | TLS: negotiated cipher (single) | Implemented | Name shown `web-passive.mjs:667`; detailed pair check vs ECDHE+AEAD allow-list `web-tls-checks.mjs:324` (detailed, non-public only `web-audit.mjs:564`) | Medium: negotiated ≠ offered. A CBC/RSA suite negotiated on the one connection passes core `tls-negotiated` as `observed` (only version is gated). |
| 25 | TLS: offered cipher list / weak ciphers / FS / preference | **Missing (passive)** | `tls-cipher-suites` passive branch reports negotiated pair only `web-tls-checks.mjs:164` | Same active-probe boundary as #23. Stated honestly in evidence (:169). |
| 26 | TLS: cert expiry (leaf + observed intermediates) | Implemented | Leaf `validTo` <60d → review `web-passive.mjs:658` + `evaluate.mjs:237`; intermediates walked from presented chain `web-passive.mjs:167`, earliest expiry `web-tls-checks.mjs:185` | Low. Only certs the server presents on this connection/single IP; multi-IP/vhost variance unverified (stated for chain :180). |
| 27 | TLS: hostname/SAN, chain trust, signature algorithm | Implemented / Partial | SAN `checkHost` `web-passive.mjs:160` → `web-tls-checks.mjs:203`; chain = this runtime's store only (:172); signature alg (MD5/SHA1 → review) `web-tls-checks.mjs:258` but only emitted for detailed *public* (`web-audit.mjs:565`) — asymmetry: detailed own-host gets cipher-policy instead | Low. CN-only match → unverified, correctly. |
| 28 | TLS: revocation | Partial | Passive: staple received? + responder-advertised? + fingerprints only `web-tls-checks.mjs:218` (explicitly *not* verified, :250). Detailed: pinned offline CRL by SHA-256+freshness `web-tls-checks.mjs:306`. No live OCSP/CRL fetch | Delivery-side FP risk low because verdicts stay unverified; consumer risk if "staple received" is misread as "not revoked" — criterion text guards (:250). |
| 29 | HTTP→HTTPS redirect | Implemented | Port-80 HEAD, same-host https Location, target not fetched `web-passive.mjs:605` | Low. Chain/multi-hop and loop behaviour unverified (stated). Plaintext 2xx → P1 review (:636). |
| 30 | SPF | Implemented | Single-record, permerror cases (multi/unknown/bad syntax/>10 lookups in-record), `+all` review, DMARC-aware `~all` `web-mail.mjs:224` + `evaluate.mjs:184` | Low-medium. `include:`/`redirect=` targets not expanded (stated :236) so chain lookup-limit/permerror can be missed — false *negative*, not FP. |
| 31 | DMARC | Implemented | Org-domain walk ≤8, PSD/`sp`/`np`, duplicate-record discard, `t=y`/`pct<100` downgrade `web-mail.mjs:50,118` | Low. Existence `np≠applied` → unverified (:151) rather than guessed. `rua` presence noted, destination not judged. |
| 32 | DKIM | Partial by design | Only operator-configured selectors (≤3, `web-mail.mjs:23`); key parse RSA bits/Ed25519, `h/s/t` flags (:317). No selectors → `unverified` row, *no guessing* (:428). Public-HTML mode forces selectors `[]` `web-audit.mjs:372` | Low FP (the main risk is coverage): a configured-but-rotated selector looks identical to unset DKIM (:348 says so). Selector discovery from mail headers is impossible from a URL alone. |
| 33 | CAA | Implemented | Ancestor climb, `issue` vs `issuewild` distinction, unknown-critical-tag review, tags counted not named `web-dns.mjs:83,208` | Low. Inherited-vs-direct labelled; issuer match against the *actual* cert's CA not checked (could add, see P1-6). |
| 34 | MX / Null MX | Implemented | Count + RFC7505 form check, exchange hidden `web-dns.mjs:49` | Low. 0 MX ≠ "no mail" (implicit MX noted :65). Delivery not tested. |
| 35 | DNSSEC | Partial | Default: explicit unverified row "no query made" `web-dns.mjs:140,179`. Validated only if `validateDnssec` injected, and in `web-audit` only for own host `web-audit.mjs:317`; validates A only | Low FP. For public hosts the row is permanently unverified — coverage gap is wiring, not logic. |
| 36 | MTA-STS (`_mta-sts` TXT + policy) | **Missing** | No match in `poc/src/web-*` | DNS TXT half is trivially passive (P1-4). Policy fetch needs a GET to `mta-sts.<host>` — extra host, gate it. |
| 37 | TLS-RPT (`_smtp._tls` TXT), BIMI (`_bimi` TXT) | **Missing** | No match in `poc/src/web-*` | DNS-only inventory rows; absence is not a flaw (null-MX domains especially) → must emit `not-applicable`/info, not `missing` review. |
| 38 | SMTP STARTTLS / mail-server TLS | **Missing** | Out of passive URL scope; no SMTP probe in passive path | Active probe by nature. Defer (P2). |
| 39 | Technology/version disclosure (server) | Implemented | `Server`/`X-Powered-By`/product+version headers `web-signals.mjs:507` + catalog `detect/fingerprints.mjs:88`; unknown tokens counted not shown (:510) | Low. Declared evidence only, spoofable — confidence model states it; never feeds CVE alone (`cve-correlation` stays unverified :589). Versioned Server header → evidence note (:722). |
| 40 | Technology disclosure (CMS/framework/WP themes+plugins) | Implemented | Generator/X-Generator, paths, markers, host hints `web-signals.mjs:377,467`; WP component `ver` with core-default suppression + conflict→null version (:316,442) | Low-medium. `?ver=` is also a cache-buster — code treats single consistent values as *candidates* and suppresses WP-core values (:611). Residual FP: stale markup after migration (stated :672). |
| 41 | JS library versions from filenames/CDN paths | Implemented | 8 libs, basename+CDN-path+WP-stock-`ver`, disagreement→conflict `web-signals.mjs:31,537` | Medium-low. Filename-only inference is the weakest tier; conflicts/unknowns downgrade to unverified (:752). Bundled/renamed libs missed (false negative). |
| 42 | JS library versions from fetched bodies | Partial (detailed-gated) | 20-name known set + header/global/annotation evidence, version only if explicit `web-js-analysis.mts:117`, `web-asset-checks.mts:196` | Low FP (versionless candidates counted, never asserted :253). Same-origin fetched assets only, ≤4–8 files — most pages under-covered; fetch failure → rows vanish (`web-audit.mjs:517`) which reads as clean. |
| 43 | JS secrets in fetched bodies | Partial (detailed-gated) | 7 known patterns + keyword assignment (≥8 chars, placeholder-filtered) `web-js-analysis.mts:190,301`; masked at fetch `web-assets.mts:277`; row only if something masked `web-asset-checks.mts:390` | **Medium-high**: publishable-by-design keys (Maps/browser API keys, CSRF tokens), test fixtures, and JWTs in comments/strings all hit. Mitigated by masking+`candidateOnly`-style wording (:435) and never emitting plaintext — keep it that way. Inline `<script>` bodies are **not** scanned (tokenizer skips raw text `web-signals.mjs:232`; only fetched `src` assets reach the analyzer) — biggest hole, P0-4. |
| 44 | Dangerous JS APIs (eval etc.) | Partial (detailed-gated) | Candidate-only rows with line/snippet masked `web-asset-checks.mts:329`; static loader hints for inline scripts in `web-dynamic.mjs` | Medium: pattern hits in strings/comments/dead code. Correctly `confirmedVulnerability:false` (:345). |
| 45 | External references inside asset bodies | Implemented (detailed-gated) | JS+CSS external refs, origin/host only `web-asset-checks.mts:261` | Low. Inventory, not judgement. |
| 46 | Source maps (`sourceMappingURL`, `.map` exposure) | **Missing** | Zero matches for `sourceMappingURL`/`.map` handling in asset analysis; crawl explicitly skips `.map` `web-crawl.mjs:1` | Naive `.map`-exists check FP: maps for OSS bundles are public anyway; risk is only for first-party `sourcesContent`. Comment-presence in an already-fetched body is near-zero FP (P0-1). |
| 47 | Directory listing indicators | **Missing** | No `Index of`/autoindex detection in captured HTML; no dir probe | Root-HTML marker scan FP near-zero. Path probing (`/uploads/` etc.) is active crawling with SPA-fallback FP — defer (P2-4). |
| 48 | Error pages / debug disclosure | **Missing** | Non-2xx → `head-response` unverified, headers unevaluated `web-passive.mjs:758`; body capture is 2xx-only (:362); signal headers forwarded only on 2xx (:808) — so a verbose 500 page *and* its `Server` version are both invisible | Capturing the already-received error response FP is low with specific stack/debug signatures (P0-2). Probing a bogus path to force a 404 is beyond URL-only scope. |
| 49 | robots.txt exposure | Partial (crawl-gated) | Fetched pinned, `*`-Disallow count, 404→`not-applicable`, unreadable→halt `web-crawl.mjs:97,174` | Low. Not in core passive; `Sitemap:` lines not parsed; Disallow paths correctly not treated as findings. |
| 50 | sitemap.xml exposure | Partial (crawl-gated) | Single `/sitemap.xml` fetch, `<loc>` count ≤5000 `web-crawl.mjs:112` | Low. Sitemap-index children not followed; absent sitemap → `not-applicable` (correct). |
| 51 | `/.well-known/security.txt` | **Missing (native)**; bridge-only | Only Web-Check `security-txt` handler (`web-audit.mjs:83`, `web-check-bridge.mts:528`), detailed+bridge-gated | FP low: presence/absence is inventory (RFC 9116), not a vuln. Pinned same-origin GET fits existing `fetchText` reader (P1-3). |
| 52 | Subpage header consistency | Partial (crawl-gated) | HSTS/CSP/nosniff *presence* on crawled 200 pages `web-crawl.mjs:~162,218` | Low-medium: presence-only (weak CSP counts as present) and root≠subpage extrapolation is correctly avoided. Other headers/cookies on subpages unchecked. |
| 53 | Reputation (IP-based Feodo/PSBL/Carpathian) | Implemented (snapshot-gated) | `web-audit.mjs:572` over the pinned address | Low: snapshot absence → row omitted/unverified per module rules, not "clean". Not URL-content coverage; listed for completeness. |

## Cross-cutting traps found during inventory

1. **Detailed-header rows read as passes.** Absent header → `status:'observed'`,
   "この応答に宣言はありません" (`web-detailed-response.mjs:137`). Correct as
   inventory, dangerous if scored. They are `scoreable:false` (:131) — keep.
2. **Two TLS asymmetries.** (a) Second-handshake proof of TLS 1.2+1.3 works only
   for `[自社ドメイン]` (`web-passive.mjs:204`); every other host's
   `tls-protocols` is unverified even in detailed mode. (b) Signature-algorithm
   row is detailed-*public* only, cipher-policy row is detailed-*own* only
   (`web-audit.mjs:564`). Both look like wiring accidents, not policy.
3. **Asset-fetch failure disappears.** `catch { assetChecks = [] }`
   (`web-audit.mjs:517`) drops all four asset rows instead of emitting
   unverified rows — the one place the codebase breaks its own
   "unknown stays in the denominator" rule.
4. **Stale module header.** `web-asset-checks.mts:15` says "本モジュールは
   web-audit.mjs へ取り込まない" — it is wired (via the `.mjs` twin,
   `web-audit.mjs:17,516`). Doc drift only.
5. **Consent/scope exits are honest.** Limited-scope public mode filters
   cookies/https categories and says so (`web-audit.mjs:358`); transport
   failure expands placeholders (`expandUnavailableModeChecks:151`, which
   notably synthesizes only hsts/csp/nosniff/referrer/tls-negotiated/
   cookie-flags + spf/dmarc/dkim + mx/caa/dnssec — detailed rows have no
   placeholder expansion).

## Prioritized implementable gaps

All P0/P1 items use only responses/DNS already obtained, or ≤ a few
same-origin pinned GETs of the kind `web-crawl` already performs. None needs
new sending behaviour beyond what detailed mode already does.

### P0 — zero or near-zero extra requests, close real holes

- **P0-1 Source-map comment detection.** In `analyzeJsBody`/`analyzeCssBody`
  (`web-js-analysis.mts:~917`), regex `sourceMappingURL=` (line + `/*# … */`).
  Emit candidate-only row (url without query, comment target kind:
  external file vs inline `data:` vs remote http). Hook: fetched bodies
  already in hand. Extra requests: 0. FP guard: never fetch/guess the `.map`;
  remote/data maps are info-tier.
- **P0-2 Error-response capture.** `captureHtml` (`web-passive.mjs:362`) and
  `evaluateHeaders` (:758) discard non-2xx bodies/headers. Capture a bounded
  snippet (e.g. 8 KiB) of the *already received* error response, run it
  through `detectServer` (headers) and a small signature set (stack-trace
  frames, `DEBUG=True`/dev-mode banners, framework error footers with
  versions). Candidate-only, `scoreable:false`. Extra requests: 0.
- **P0-3 Directory-listing markers on captured HTML.** Scan root HTML (and
  crawled pages when crawl is on) for autoindex signatures (`Index of /`,
  `Parent Directory`, Apache/nginx listing chrome). Extra requests: 0.
  FP guard: require ≥2 markers or title+listing-link structure (SPA fallback
  defence).
- **P0-4 Inline-script secret/library scan.** `web-signals` tokenizer skips
  script bodies (`:232`) and `web-dynamic` hints never see secrets. Capture
  inline `<script>` bodies (already bounded by the 512 KiB HTML cap), run the
  existing `analyzeJsBody` on masked text, merge into the asset rows.
  Extra requests: 0. FP guard: same masking/placeholder rules as #43.
- **P0-5 CSP weakness tokens.** Extend `cspDirectiveNames` consumers
  (`web-passive.mjs:723`) with boolean flags for `unsafe-inline`/`unsafe-eval`
  in script/default, `*` or `http:` in script/default-src, missing
  `object-src`/`base-uri` when `default-src` absent. Store booleans only —
  never values/nonces (existing privacy rule :245). Turns row #2 from
  presence-only into a review trigger. FP guard: report-only CSP excluded;
  `unsafe-inline` with nonce/hash present → info not review.
- **P0-6 Cookie prefix validation.** `parseCookieFlags` (`web-passive.mjs:287`):
  retain booleans `__Host-`/`__Secure-` (not the name/value) and check
  Secure / `Path=/` / no-Domain conditions. Add counts to `cookie-flags`
  evidence and a review trigger only for malformed prefixed cookies.
  Also parse `Partitioned` presence count. Extra requests: 0.
- **P0-7 Asset-fetch failure → unverified rows.** Replace
  `catch { assetChecks = [] }` (`web-audit.mjs:517`) with the four ID rows at
  `unverified` (mirror `unverifiedTlsChecks` pattern). No coverage change,
  removes a silent-clean path.

### P1 — small, same-shape additions (DNS-only or detailed-gated pinned GETs)

- **P1-1 Generalize the second modern-TLS handshake.** Remove/replace the
  `host !== '[自社ドメイン]'` gate (`web-passive.mjs:204`) for the existing
  `inspectModernTls && detailed` call site (`web-audit.mjs:545`): same pinned
  IPv4, SNI + `rejectUnauthorized`, other-of-{1.2,1.3} only. Unlocks
  `tls-protocols` + `tls-cipher-suites` pairs + cipher-policy for all hosts.
  Extra requests: 1 handshake, no HTTP. This is the single highest-value
  TLS gap closure that stays passive.
- **P1-2 MTA-STS + TLS-RPT DNS rows.** `_mta-sts.<host>` TXT (`v=STSv1`) and
  `_smtp._tls.<host>` TXT checks in `web-mail.mjs` shape (failures →
  unverified via existing `classifyDnsError`). Policy-file fetch
  (`https://mta-sts.<host>/.well-known/mta-sts.txt`) is a *different host* —
  detailed-gated or skip; DNS presence alone must be worded "DNS declaration
  present, policy/enforcement unverified". Absence → info/`not-applicable`
  when MX is Null/absent, else inventory `observed`-absent, not a flaw.
- **P1-3 Native `security.txt` (+ robots/sitemap without full crawl).**
  Reuse `createPinnedPageReader.fetchText` (`web-passive.mjs:524`) for
  `/.well-known/security.txt`, `/robots.txt`, `/sitemap.xml` in detailed
  public mode (3 same-origin GETs, within existing crawl budgets). Parse
  `Sitemap:` lines from robots and count `<sitemap>` children of a
  sitemapindex — do not follow child sitemaps. Promotes rows #49–#51 from
  crawl/bridge-gated to deterministic detailed coverage.
- **P1-4 Permissions-Policy wildcard judgement.** In the existing parser
  (`web-detailed-response.mjs:13`), flag `camera|microphone|geolocation|
  payment|usb|serial|… = *` (or `()`-empty misuse) as candidate review.
  Values are directives, not secrets — but keep the current
  names/counts-only reporting for origins.
- **P1-5 XFO ↔ CSP `frame-ancestors` cross-check (detailed).** Pass a
  boolean "enforced CSP has frame-ancestors" from the core CSP parse into
  the detailed inspector; word XFO-absent+frame-ancestors-present as
  covered-by-CSP instead of bare absence. Extra requests: 0.
- **P1-6 CAA issuer vs presented cert.** Compare CAA `issue` values count
  against the observed issuer (already captured, `web-passive.mjs:156`) —
  boolean match only, CA names stay hidden per `web-dns.mjs:85` policy.
  Catches "CAA restricts to CA-X, cert is from CA-Y" with 0 extra requests.
- **P1-7 HSTS preload membership (offline).** `http-observatory` already
  bundles `hsts-preload.json` in-repo; a local list lookup adds an info row
  (preloaded / not preloaded) at zero network cost. Not-preloaded must not
  be a finding — preload is opt-in hardening.
- **P1-8 DNSSEC for public hosts.** Wire the existing
  `validateDnssec`/`web-dnssec-unbound.mts` path beyond own-host
  (`web-audit.mjs:317`) when a validator is configured. Logic exists
  (`web-dns.mjs:185`); this is pure wiring behind the same operator gate.

### P2 — active-lite; needs explicit mode/consent design, candidate-only

- **P2-1 CORS reflection probe.** One GET with a fixed foreign `Origin`
  (and `Vary` capture) in detailed mode. Reflect-any-origin + credentials
  `true` → candidate review; specific-origin reflection → inventory.
  Must never be confirmed-vuln from this alone (#18). Preflight OPTIONAL:
  skip — ACAO reflection on the actual response is the observable.
- **P2-2 Offered-TLS enumeration.** Deprecated-version offers, full cipher
  list, server preference, renegotiation/heartbeat/crime-class checks.
  Already exists as the separate active TLS mode (`modes.mjs` testssl);
  do not fold into passive `web-audit`. Just fix the wording boundary so
  `tls-protocols` unverified-passive is never displayed as a verdict.
- **P2-3 Source-map existence fetch.** Only when P0-1 finds an external
  `sourceMappingURL`: one pinned GET of that exact map URL, check
  `sourcesContent` presence for first-party paths. Guessing `.map` URLs
  without a comment is enumeration — exclude.
- **P2-4 Directory/error path probing.** Bogus-path 404 capture and
  common-directory listing probes. Beyond URL-only scope; SPA/WAF FP is
  high. P0-2/P0-3 cover the passive subset.
- **P2-5 SMTP probing** (STARTTLS, MTA-STS policy enforcement, open-relay
  style tests): out of scope for a URL diagnostic; DNS halves are P1-2.

## Summary counts

Implemented: HSTS, XCTO, Referrer-Policy, cookies (Secure/SameSite),
declared-CORS (candidate), mixed content ×2, SRI, TLS negotiated/expiry/
SAN/signature, redirect, SPF, DMARC, CAA, MX, server/CMS/WP disclosure,
filename libraries, root Cache-Control/Content-Type (detailed).
Partial: CSP values, XFO, Permissions-Policy, COOP/COEP/CORP, HttpOnly,
cookie prefixes/domains, DKIM, DNSSEC, TLS offered-surface + revocation,
fetched-body libraries/secrets/dangerous-APIs, robots/sitemap/security.txt.
Missing (passive-obtainable): source maps, error-page/debug disclosure,
directory-listing markers, MTA-STS, TLS-RPT, BIMI.
Missing (inherently active): offered TLS versions/ciphers, CORS reflection,
SMTP behaviour — correctly absent; the gaps worth closing are P0-1…P0-7
and P1-1…P1-3, all implementable inside the existing pinned-reader,
DNS-helper, and candidate-only row patterns without new trust boundaries.

