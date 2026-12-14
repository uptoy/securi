# URL-COVERAGE — DRAFT (URL-only check matrix)

> **【履歴】** 本書は `securi-oss-audit-v2/` の時点記録（履歴コーパス）です。現行の主張は [docs/INDEX.md](../docs/INDEX.md) の正本で確認してください。承認状態は [APPROVAL-REGISTRY](../docs/operations/APPROVAL-REGISTRY.md)、インフラの数値は [INFRASTRUCTURE](../docs/operations/INFRASTRUCTURE.md) が正本です。本文の数値や主張は、記録された時点のものとして読んでください。

- Status: DRAFT. Built only from workspace code/docs on this M1. No target was scanned to build this file.
- Scope: a single public URL, normal browsing / passive observation only. Active scanning, supplied-repo analysis, and Lab targets are listed at the end as excluded, not as URL coverage.
- Companion: `OSS-FEATURES.json` / `OSS-FEATURES.csv` in this directory (same audit folder chosen for all three deliverables).
- Spec sources: `securi-oss-audit-v2/16-URL-DIAGNOSTIC-SPEC.md`, `19-FALSE-POSITIVE.md`, `17-INTEGRATION-ENGINE.md`; code in `poc/src/web-*.mjs`, `poc/src/evaluate.mjs`, `poc/src/detect/fingerprints.mjs`.

## Verdict vocabulary (as emitted in code — two spellings coexist)

| State | Meaning | Caution |
|---|---|---|
| `observed` | Signal was directly read in the fetched response/DNS/certificate | Observation alone does not prove a vulnerability (web-finding-types.mjs mapping note) |
| `missing` | Required signal was looked for and affirmatively absent in a successful fetch | Only valid on success; on failure it must be `unverified`, never `missing` |
| `review` | Signal present but needs human/owner interpretation (weak value, conflict, inferred) | Must not be counted as confirmed |
| `unverified` / `unconfirmed` | Not established: fetch failed, blocked, truncated, catalog absent/stale, or mode-gated off | Both spellings appear (`unverified` in web-passive/web-tls-checks, `unconfirmed` in web-crawl/web-types). Treat identically: unknown, kept in denominator |
| `not-applicable` | Check does not apply (e.g. no cookies sent; robots 404 defined as not-applicable by web-crawl.mjs) | Needs an explicit applicability rule, not a silent skip |

Finding classifications (`poc/src/web-finding-types.mjs`): confirmed vulnerability / vulnerability candidate / configuration flaw / end-of-life /
needs-review / recommended-setting / unverified / not-applicable. Evidence confidence (normalize/common): confirmed / estimated / unverified.
Rule from `19-FALSE-POSITIVE.md`: product name only, unknown version, or version-match alone is at most a *candidate* — never confirmed.

## Matrix — passive core (default `web-audit` path, no extra sending)

| # | Check (id) | Source signal (file) | Verdict states | False-positive mitigation |
|---|---|---|---|---|
| 1 | `tls-certificate` | TLS handshake cert chain/SAN/expiry (`web-passive.mjs`, `web-tls-checks.mjs`) | observed / review / unverified | Cert failure ≠ "insecure site": connection failure yields `unverified` (incompleteTransportReport in web-audit.mjs); hostname/expiry judged on observed cert only |
| 2 | `tls-negotiated` | Negotiated version+cipher of the one passive connection (`web-passive.mjs`) | observed (TLS 1.2/1.3) / review (older) / unverified | One negotiated suite proves only that suite; no claim about unoffered suites (that needs testssl, excluded below) |
| 3 | `https-redirect` | Plain-HTTP probe response + Location (`web-passive.mjs`) | observed / review / unverified | Redirect target re-validated as same secure destination; failure/loop = unverified or review, never pass |
| 4 | `head-response` | Public-root HEAD/GET status+headers (`web-passive.mjs`) | observed / unverified | Non-2xx/transport failure expands to per-header `unverified` rows (expandUnavailableModeChecks) instead of disappearing from denominator |
| 5 | `hsts` | `Strict-Transport-Security` header (`web-passive.mjs`) | observed / missing / review | Header present-but-weak = review; absent on success = missing; absent on failure = unverified |
| 6 | `csp` | `Content-Security-Policy` header (`web-passive.mjs`) | observed / missing / review | Observatory-style nuance kept provisional (README §9): style-src-only unsafe-inline type diffs are recorded, not silently graded A |
| 7 | `nosniff` | `X-Content-Type-Options` (`web-passive.mjs`) | observed / missing / review | Value must match exactly; presence of a wrong value is review, not pass |
| 8 | `referrer` | `Referrer-Policy` (`web-passive.mjs`) | observed / missing / review | Same present/weak/absent split as HSTS |
| 9 | `cookie-flags` | `Set-Cookie` on public root (`web-passive.mjs`) | observed / review / not-applicable (0 cookies) / unverified | Zero cookies is N/A, not a pass; session-cookie judgement needs owner context — flagged review |

## Matrix — public DNS and mail (still URL/DNS only; DKIM needs a configured selector)

| # | Check (id) | Source signal (file) | Verdict states | False-positive mitigation |
|---|---|---|---|---|
| 10 | `dns-mx` | Public MX records (`web-dns.mjs`) | observed / missing / unverified | Resolver failure = unverified (auxiliaryDns), never "no mail problem" |
| 11 | `dns-caa` | Public CAA records (`web-dns.mjs`) | observed / missing / unverified | Absence is a fact about issuance policy, not a cert flaw |
| 12 | `dns-dnssec` | DS/DNSKEY data; validator only when configured (`web-dns.mjs`; unbound path env-gated in portfolio.mjs) | observed / missing / unverified | Title itself says "no query" in the passive spec — do not claim validation from record presence alone |
| 13 | `spf` | Public TXT SPF (`web-mail.mjs`, `evaluate.mjs` simple path) | observed / missing / unverified | Record existence ≠ mail actually passing SPF; scope text says so |
| 14 | `dmarc` | Public TXT `_dmarc` (`web-mail.mjs`) | observed / missing / unverified | Record existence ≠ enforcement/reporting health; rua destination not judged |
| 15 | `dkim`, `dkim-1..N` | Public TXT at *configured* selectors only (`web-mail.mjs`; selectors from dkimByHost) | observed / missing / unverified | No selector guessing/probing (evaluate.mjs notChecked); unconfigured = unverified-by-design |

## Matrix — markup signals and tech hints (declared/structural hints, not proof)

| # | Check (id) | Source signal (file) | Verdict states | False-positive mitigation |
|---|---|---|---|---|
| 16 | `cms` | Generator/meta, headers, paths, cookies (`web-signals.mjs` + `detect/fingerprints.mjs` + `web-cms-detect.mjs`) | observed / review / unverified | Evidence strengths ranked hint<structural<declared; same-group evidence never raises confidence (fingerprints.mjs head); spoofed generator alone cannot confirm |
| 17 | `wp-themes` / `wp-plugins` | `/wp-content/` themes/plugins paths (`web-signals.mjs`, `web-wp-detect.mjs`) | observed (hint) / unverified | Path hint only; theme/plugin *version* not claimed from `?ver=` query (web-cms-detect.mjs head) |
| 18 | `web-framework` | Root ids/meta/asset paths (`web-signals.mjs`) | observed (hint) / unverified | Scoreable=false; a hint is inventory, not a finding |
| 19 | `server-software` | `Server` / product headers (`web-signals.mjs`) | observed / unverified | Header is *declared* evidence — proxies/CDNs strip or forge it; never sole basis for CVE matching |
| 20 | `delivery-infrastructure` | CDN/proxy/hosting markers (`web-signals.mjs`) | observed (hint) / unverified | Host-based hints are weakest strength; cross-origin host match alone proves little |
| 21 | `js-inventory` | Script `src` list in fetched HTML (`web-signals.mjs`) | observed / unverified | Inventory of *references*; library version only when URL/content evidence validates (rows 22, 29) |
| 22 | `external-scripts` | Cross-origin script references (`web-signals.mjs`) | observed / unverified | Reference ≠ executed; third-party bodies are not fetched in the passive path |
| 23 | `mixed-content` | http:// subresources in https page (`web-signals.mjs`, `web-dynamic.mjs` static part) | observed / review / unverified | Static reference only; browser-blockable vs upgradable classes separated (web-dynamic KIND/MIXED labels); JS-injected loads remain unverified without dynamic run |

## Matrix — fetched same-origin assets (detailed mode only, budgeted; off by default)

Gate in code: `assetBudgetForMode` returns zero budget unless mode is `detailed`
(public detailed: 4 scripts + 4 stylesheets / 1 MiB; own-host detailed: 8 + 8 / 2 MiB),
and script-body inspection additionally needs `inspectOwnScripts` (env-gated).
In `simple` / public-simple modes these rows are *not attempted* — report them as gated-off, not as clean.

| # | Check (id) | Source signal (file) | Verdict states | False-positive mitigation |
|---|---|---|---|---|
| 24 | `js-library-versions` | Fetched script/style bodies vs Retire rules + license-header versions (`web-asset-checks.mjs`, `web-advisories.mjs` collectScriptEvidence) | observed / unverified | Content/hash/header methods outrank filename hints; truncated/oversize/unfetched assets stay unverified; cross-origin bodies only as reference hints |
| 25 | `asset-external-references` | External URLs inside fetched assets (`web-asset-checks.mjs`) | observed / unverified | Reference inventory only; blocked/unfetched external targets are not judged safe |
| 26 | `js-dangerous-api-candidates` | Static patterns: eval/Function, innerHTML, document.write, dynamic import, cookie writes (`web-dynamic.mjs` LOADER_HINTS, `web-asset-checks.mjs`) | review (candidate) / unverified | Pattern hit = candidate for review, never a confirmed vuln; strings/comments context limits apply |
| 27 | `asset-secret-masking` | Apparent secrets in fetched assets, masked (`web-asset-checks.mjs`) | review / unverified | Values are masked, not reproduced; a masked-pattern hit needs human confirmation before any claim |

## Matrix — advisory correlation (only as good as the configured catalogs)

Catalogs are injected (`advisories`, `kevCatalog`, `lifecycle`, `productAdvisories` in `web-audit.mjs`).
Without a catalog, or with a stale one, the honest verdict is `unverified` — never zero findings.

| # | Check (id) | Source signal (file) | Verdict states | False-positive mitigation |
|---|---|---|---|---|
| 28 | `cve-correlation` | Components (rows 21/24) vs Retire.js jsrepository projection (`web-advisories.mjs`, `web-finding-normalize.mjs`) | candidate / review / unverified | Version-match alone = candidate (19-FALSE-POSITIVE.md); unknown version or conflicting hints (`referenceConflicts`) block confirmation; backport/fixed-version check required before "confirmed" |
| 29 | `kev-correlation` | Component CVE vs CISA KEV catalog (`web-advisories.mjs`) | observed (listed) / unverified | KEV listing is exposure context, not proof the target is exploitable; catalog freshness must be shown |
| 30 | `product-cve-correlation` | CMS/plugin/server hints vs fixed product-advisory set (`web-product-advisories.mjs`) | candidate / unverified | Fixed provider scope only; hint-strength evidence cannot confirm; no-version = unverified |
| 31 | `eol` | Component + version vs lifecycle catalog (`web-eol.mjs`) | observed (EOL) / unverified | EOL is support status, counted separately from CVE (19-FALSE-POSITIVE.md); unknown version = unverified, not "supported" |

Reference-title map in web-audit.mjs (`COMPONENT_IDS`) covers only jQuery, jQuery Migrate, Bootstrap,
Vue, React, React DOM, Lodash, AngularJS for the Retire-reference path. Anything else needs the asset path (row 24) or stays a hint.

## Matrix — detailed TLS, replay, dynamic, crawl, reputation (each separately gated)

| # | Check (id) | Source signal (file) | Verdict states | False-positive mitigation |
|---|---|---|---|---|
| 32 | `tls-cert-signature-algorithm` | Leaf signature algorithm (`web-tls-checks.mjs`, detailed/public-detailed) | observed / review / unverified | Algorithm observation ≠ chain trust failure; stated separately from row 1 |
| 33 | `tls-negotiated-cipher-policy` | Negotiated cipher vs policy (`web-tls-checks.mjs`, detailed non-public) | observed / review / unverified | Policy judgement is Securi's, labelled as such; one connection still proves one suite only |
| 34 | Detailed revocation checks (function `detailedTlsRevocationChecks`) | Signed TLS reference record matched by host + leaf SHA-256 (`web-tls-checks.mjs`, `tls-reference.mjs`, web-audit `matchingTlsReference`) | verified-not-listed / verified-revoked / unverified | Reference must match leaf hash, be ≤7 days old, CRL verified ≤7 days and unexpired — otherwise unverified. The 7-day rule currently excludes the held YR1 CRL (REMAINING C), so real-site revocation is honestly unverified |
| 35 | `offline-isolated-browser` | Offline replay of *saved* own-page HTML/assets (`web-audit.mjs` isolatedReplayCheck; Playwright replay runner) | observed / unverified, scoreable=false | Replay evidence is labelled saved-fixture only; real-site browser behaviour, post-interaction behaviour, blocked-destination responses are explicitly unconfirmed (code evidence text) |
| 36 | Dynamic resource loading (`dynamic-loads`, `dynamic-cookies` via `inspectResourceLoading`) | Observer-supplied runtime requests/cookies (`web-dynamic.mjs`) | observed / unverified | Dynamic loads are unverified unless a dynamic observer actually ran; in explicit modes web-audit passes `includeDynamic: false`. If any unblocked disallowed request is seen, the whole dynamic result is discarded (web-dynamic.mjs head) |
| 37 | `robots-txt` | `GET /robots.txt` via crawler (`web-crawl.mjs`, env `PORTFOLIO_AUDIT_CRAWL=1` only) | observed / not-applicable (404) / unconfirmed | 404 = not-applicable by rule, fetch failure = unconfirmed; crawl failure still emits the row as unconfirmed so the denominator does not shrink |
| 38 | `sitemap-xml` | `GET /sitemap.xml` via crawler (`web-crawl.mjs`) | observed / not-applicable (404) / unconfirmed | Same 404-vs-failure split as robots |
| 39 | `subpage-headers` | Headers on crawled subpages (`web-crawl.mjs`) | observed / missing / unconfirmed | Root-page headers (rows 5–8) must not be extrapolated to subpages |
| 40 | `blacklist-carpathian` | Resolved IP vs Carpathian IPv4 projection (`web-reputation.mjs`) | observed (listed) / unverified | Single observation list; listing ≠ compromise, non-listing ≠ safe (OSS-INTEGRATION-MATRIX wording); >2h-stale projection = unverified |
| 41 | `blacklist-feodo` | Resolved IP vs Feodo snapshot (`web-reputation.mjs`) | observed (listed) / unverified | Freshness-gated; stale history snapshot must not clear a target (REMAINING/integration matrix: latest match unverified) |
| 42 | `blacklist` (PSBL) | Resolved IP vs local PSBL projection (`web-reputation.mjs`, local-only env) | observed (listed) / unverified / row omitted when unconfigured | Commercial redistribution unresolved (REMAINING D) — local-terminal projection only, never in production dataset |

## Matrix — Web-Check bridge (built, tested, NOT wired into web-audit)

Bridge: `poc/src/web-check-bridge.mts`; 13 allowed handlers: `dns`, `caa-records`, `mail-config`, `hsts`,
`headers`, `http-security`, `redirects`, `mixed-content`, `ssl`, `robots-txt`, `security-txt`, `sitemap`, `breaches-local-filter`.
It is imported only by its test. Until wired, none of this is current URL-diagnosis coverage — in particular `security-txt`
has no other URL-path source in web-audit today, and breaches are bridge-local filtering of a local list.

| # | Check (logical handler) | Source signal | Verdict states | False-positive mitigation (bridge code head) |
|---|---|---|---|---|
| 43 | Web-Check passive handlers (13 above) | Local Web-Check 2.4.7 API, one handler per call, loopback only | mapped Finding / unverified on `{skipped}`, `{error}`, bot-check, timeout, malformed payload | Explicit absence in a *successful* payload (`isPresent=false`) is kept as a negative finding; failure shapes become unverified, never pass. Aggregate `/api` endpoint is forbidden by design |

## Modes note — `poc/src/modes.mjs` (own-host CLI) is a different path

The CLI simple mode (`evaluate.mjs` items: spf/dmarc/dkim, https, cert, mixed, hsts/csp/frame/nosniff/referrer,
js (`js` inventory vs `js-inventory` in web-audit), cookie) overlaps rows 1–23 but is not the web-audit path.
Grades S/A/B/C/D there must not be mixed with web-audit statuses in one count (17-INTEGRATION-ENGINE: Web/HTML/PDF/CLI must agree).

## Excluded from URL-only coverage (do not report as covered)

| Capability | Why excluded | Where it belongs |
|---|---|---|
| testssl.sh full TLS scan | Many active handshakes; own-host `tls` mode / lab only; Q6 not integrated into web-audit (REMAINING C) | `tls` mode, approved host only |
| ZAP / Nuclei / Wapiti / Nikto active scans | Active probing; binaries absent on this M1 (ZAP/Nuclei/Wapiti) except Nikto clone; all Lab-loopback gated | `detail` lab mode, `http://127.0.0.1:3000/` only |
| Trivy / OSV-Scanner / Semgrep | Need operator-provided repo/lockfiles/source, not a URL; Trivy/Semgrep binaries absent here | `internal` mode / lab runners |
| WPScan | Not installed; licence/API unverified | Excluded pending audit |
| WhatWeb / WebAppAnalyzer engines | Reference-only (GPL); own fingerprint code substitutes (rows 16–20) | Comparison material only |
| HTTP Observatory live scan | Archived upstream; saved JSON reference only in CLI simple mode | Reference value, never the Securi grade |
| Form submission, auth, post-interaction behaviour | Forbidden by design (23-SECURITY-LICENSE; replay policy) | Out of scope entirely |

## Global false-positive rules applied above (from 19-FALSE-POSITIVE.md + code)

1. Version-match alone = candidate. Confirmation needs direct evidence plus affected-condition/backport/fixed-version checks.
2. Same-source evidence is not independent: multiple tools/fingerprints sharing one DB or one header must not majority-vote.
3. Contradictory evidence blocks confirmation (`referenceConflicts`, hint vs declared disagreements).
4. Failure/blocked/truncated/stale-catalog = `unverified`, kept in the denominator. Never render unverified as 0 findings.
5. Configuration flaws and CVEs are counted separately; EOL separately again.
6. Duplicates of the same asset+problem are merged with evidence retained (`web-finding-dedup.mjs`); serious findings stay marked "awaiting expert confirmation".
7. Specific known honesty markers in current code: real-site OCSP/CRL revocation unverified (row 34); dynamic JS loads unverified without observer (row 36); Feodo latest match unverified (row 41); Playwright online behaviour unconfirmed (row 35).

## Coverage denominator warning

Rows 24–42 are gated (detailed-only, env flags, injected catalogs, or unwired bridge).
A URL report must state, per check: attempted / evaluated / unverified / not-applicable / excluded-by-mode,
per `Coverage` in `securi-oss-audit-v2/18-TYPESCRIPT-SCHEMA.md`. Quoting only the passive-core rows as
"the diagnosis" without the gated rows silently shrinks the denominator — the exact failure 19-FALSE-POSITIVE.md forbids.


