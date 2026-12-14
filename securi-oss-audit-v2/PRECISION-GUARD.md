# Precision guard — keep precision ≥ 95% while raising recall

> **【履歴】** 本書は `securi-oss-audit-v2/` の時点記録（履歴コーパス）です。現行の主張は [docs/INDEX.md](../docs/INDEX.md) の正本で確認してください。承認状態は [APPROVAL-REGISTRY](../docs/operations/APPROVAL-REGISTRY.md)、インフラの数値は [INFRASTRUCTURE](../docs/operations/INFRASTRUCTURE.md) が正本です。本文の数値や主張は、記録された時点のものとして読んでください。

Status: design only. No source under `poc/src/` was changed for this document.
Probes were run from `/tmp/precision-probe.mjs` (throwaway, not a deliverable) against the
current checkout, plus the existing bench runners and unit tests named below.
Date of measurements: 2026-12-13 (same checkout as `BENCHMARK.md` §9 loopback section).

Goal restated as an implementable gate:

> No recall change ships if it creates a false positive (FP) on the frozen negative
> inventory in §2, and no scored series may drop below precision 0.95 with its counts shown.

Why the gate is effectively "zero FP today": precision is `TP / (TP + FP)` over
*confirmed* predictions only (see §1). At current bench scale the budgets are tiny:

| Series | TP if recall is perfect | FP allowed at ≥0.95 | Effect of 1 FP |
|---|---:|---:|---|
| Loopback mappable subset (8 IDs) | 8 | 0 | 8/9 = 0.889 — fail |
| Loopback overall (18 positives) | 18 | 0 | 18/19 = 0.947 — fail |
| Asset bench (25 positives) | 25 | 1 | 25/26 = 0.962 pass; 2 FP = 0.926 fail |
| Any future series | T | `FP ≤ T/19` | — |

So for the HTML/loopback bench, *one* new FP anywhere fails the 95% bar even if recall
doubles. The guard therefore works per-check (§4) and per-series (§6), not only on the
aggregate number. Never merge series: the built-in analyzer (`run.mjs`), the static
production path (`run-production.mjs`), the loopback production path
(`run-loopback.mjs`), the asset bench (`run-assets.mjs`), and the `createWebAudit`
probe in §5 measure different code paths. Each keeps its own denominator.

## 1. Scoring contract the guard relies on

Source of truth: `poc/src/web-bench-metrics.mjs` (`computeBenchmarkMetrics`), exercised by
`poc/test/web-bench-metrics.test.mjs` (12 tests, all passing in this run). Rules the guard
must preserve when recall work lands:

- **Main series counts confirmed predictions only.** A `candidate` prediction is never a
  main-series TP. Candidate matches live in the secondary candidate series
  (`候補のみ: 主系列はTPにならず副系列の候補系列でのみTPになる`).
- **`unverified` / `unconfirmed` is neither FP nor TN.** It stays in the recall
  denominator and is reported separately (`未確認: 再現率の分母に残し成功にも失敗にも数えない`).
- **Zero denominators return `null`, never 0 or 1**
  (`分母0: 空入力では割合を出さず null にし件数のみを報告する`). A healthy-only run with
  0 predictions has precision `null` and false-positive rate 0 on its negative items —
  quote counts, not "precision 1.000", for healthy-only evidence.
- **Duplicate confirmed prediction on one key is an FP**
  (`重複予測: 同一キーへの2件目の確定予測は誤検知になる`). Recall work must dedupe before scoring.
- **Negative items** (`expectedCategory: null`) with a confirmed prediction drive the
  negative false-positive rate (`陰性項目: 確定予測がある陰性項目で誤検知率を計算する`).

Production-side analogue: most passive checks carry `scoreable: false` and statuses
`observed` / `review` / `missing` / `unverified` / `not-applicable`, plus explicit
candidate markers (`confirmedVulnerability: false`, `candidateOnly: true`,
`evidenceLevel: 'inferred'`, advisory `basis: 'candidate' | 'confirmed' | 'indeterminate'`).
A check becoming `review` is **not** automatically a confirmed prediction. The bench
adapters already encode this (e.g. `SRI_MISSING` requires `sri-coverage` `review` **and**
`metrics.missing > 0` in `poc/tools/bench-synth/run-loopback.mjs` `predictIds`). Any recall
change that widens an adapter rule (e.g. "any `review` predicts") must re-pass §6.

## 2. Frozen negative inventory (must stay FP = 0)

### 2.1 HTML bench — healthy 20, loopback negatives 22 (overlap warning)

`poc/tools/bench-synth/ground-truth.json` (40 entries: 18 present, 22 absent):

- **Healthy 20 absent:** `healthy/index.html` ×16 (`CSP_MISSING`, `XCTO_MISSING`,
  `FRAME_PROTECTION_MISSING`, `REFERRER_MISSING`, `MIXED_CONTENT`, `VULN_LIB_VERSION`,
  `SRI_MISSING`, `INLINE_EVENT_HANDLER`, `INLINE_SCRIPT`, `TARGET_BLANK_NOOPENER`,
  `IMG_ALT_MISSING`, `IMG_SIZE_MISSING`, `FORM_HTTP_ACTION`,
  `PASSWORD_AUTOCOMPLETE_MISSING`, `TITLE_MISSING`, `DEPRECATED_TAG`) and
  `healthy/about.html` ×4 (`META_DESCRIPTION_MISSING`, `VIEWPORT_MISSING`, `LANG_MISSING`,
  `CHARSET_MISSING`).
- **Loopback negatives 22** = the healthy 20 **plus** the two absent controls on
  `vulnerable/index.html` (`TITLE_MISSING`, `DEPRECATED_TAG`). Do not add 20 + 22 = 42;
  they are the same items scored by two runners.
- Measured this run: `node poc/tools/bench-synth/run.mjs` → healthy TP=0 FP=0 TN=20,
  overall FP=0 (built-in fallback analyzer — *not* production code, see its header).
  `node poc/tools/bench-synth/run-loopback.mjs` → TP=8 FP=0 FN=10 TN=22,
  precision 1.000, recall 0.444, negative false alarms 0/22 (production path).
- The 10 loopback FNs are the recall backlog (6 on `vulnerable/index.html`:
  `INLINE_EVENT_HANDLER`, `INLINE_SCRIPT`, `TARGET_BLANK_NOOPENER`, `IMG_ALT_MISSING`,
  `IMG_SIZE_MISSING`, `PASSWORD_AUTOCOMPLETE_MISSING`; 4 on `vulnerable/about.html`:
  `META_DESCRIPTION_MISSING`, `VIEWPORT_MISSING`, `LANG_MISSING`, `CHARSET_MISSING`).
  They have **no production check today**. Precision guards for them in §7 (PG-20s) must
  exist *before* those checks are written, because the healthy counterparts are already
  frozen negatives.
- Scoping caveat already documented in `BENCHMARK.md` §9: production header predictions on
  `vulnerable/about.html` are true defects but have no ground-truth entry there, so the
  runner prints them as unscored extras (4). Extending `ground-truth.json` changes frozen
  denominators (§4.1/§8 of `BENCHMARK.md`); add a *new* ground-truth version instead of
  editing this file in place.

### 2.2 Asset bench — healthy-assets TN = 27, total absent = 45

`poc/tools/bench-synth/ground-truth-assets.json` (70 entries: 25 present, 45 absent).
Measured this run: `node poc/tools/bench-synth/run-assets.mjs` → FP=0 everywhere;
healthy-assets TP=3 FP=0 TN=27.

- Healthy-assets absent (27): `index.html` — `VULN_LIB_VERSION`, `EXTERNAL_REFERENCE`,
  `DANGEROUS_API_DOCUMENT_WRITE`, `SOURCEMAP_REFERENCE`, `SECRET_CANDIDATE`;
  `assets/app.js` — `DANGEROUS_API_EVAL`, `DANGEROUS_API_INNER_HTML`, `EXTERNAL_REFERENCE`,
  `SOURCEMAP_REFERENCE`, `SECRET_CANDIDATE`, `VULN_LIB_VERSION`, `LIBRARY_IDENTIFIED`;
  `assets/utils.js` — `DANGEROUS_API_DOCUMENT_WRITE`, `DANGEROUS_API_NEW_FUNCTION`,
  `DANGEROUS_API_STRING_TIMER`, `DANGEROUS_API_JAVASCRIPT_URL`, `EXTERNAL_REFERENCE`;
  `assets/jquery-3.7.1.min.js` — `VULN_LIB_VERSION`, `DANGEROUS_API_EVAL`,
  `EXTERNAL_REFERENCE`; `assets/bootstrap-5.3.3.min.css` — `VULN_LIB_VERSION`,
  `CSS_EXTERNAL_REFERENCE`, `EXTERNAL_REFERENCE`; `assets/style.css` —
  `CSS_EXTERNAL_REFERENCE`, `EXTERNAL_REFERENCE`, `SOURCEMAP_REFERENCE`,
  `LIBRARY_IDENTIFIED`.
- Healthy-assets *present* controls (3 × `LIBRARY_IDENTIFIED` on `index.html`,
  `jquery-3.7.1.min.js`, `bootstrap-5.3.3.min.css`): identification without a vulnerable
  version is expected. A recall change must not turn "identified + current version" into
  a vulnerability prediction.
- Vuln-assets absent controls (18) pin cross-file isolation: e.g. `DANGEROUS_API_EVAL`
  absent on `index.html`/`utils.js`/`jquery-1.12.4.min.js` while present in `app.js`.
  Guards must keep per-file attribution; a whole-site OR-merge would FP here.
- Informational production pipeline in the same run (`web-assets` + `web-asset-checks`):
  healthy-assets `js-dangerous-api-candidates=observed` with 0 detections,
  `asset-secret-masking` absent. Keep it that way (§7 PG-11).

### 2.3 Juice Shop negatives — excluded, do not guard on them yet

`poc/tools/bench-synth/juice-ground-truth.json`: 122 items, 4 negative controls, but the
file is `DRAFT … NOT live-verified` and only 5 items are primary-scored
(`poc/tools/bench-synth/README.md`, `juice-adapter.mjs`). Excluded from every denominator
in this guard until human review + live verification happens. Listing them as guard
evidence today would fabricate precision.

### 2.4 Known fixture defect: healthy SRI placeholders

`healthy/index.html` carries placeholder integrity strings
(`sha384-HEALTHYBOOTSTRAPCSSSRIHASH…`, `sha384-HEALTHYJQUERY311SRIHASH…`) whose digest
lengths are invalid. Production `sriState` (`poc/src/web-dynamic.mjs`) therefore returns
`unmatchable`, and `sri-coverage` is `review` on the healthy page in detailed mode
(probe §5: `missing=0, unmatchable=2`). This is a *fixture* FP, not a code FP — but it
means "healthy detailed = zero `review`" is currently false. Either replace the hashes
with length-valid digests (sha384 = 64 base64 chars) or pin the expectation as
`review ∧ missing=0 ∧ unmatchable=2` in the guard. The loopback adapter's
`metrics.missing > 0` condition is load-bearing; loosening it creates FP=1 immediately
(already noted as caveat 3 in `BENCHMARK.md` §9).

## 3. Existing negative unit fixtures in `poc/test` (already-guarded absences)

These tests already pin "must not fire / must stay unverified / must stay candidate-only"
behaviour. They are part of the guard: a recall change that breaks one is an FP-class
regression even if the bench stays green, because the bench fixtures are separable by
design (`BENCHMARK.md` §9 caveat 1). All suites below were re-run in this session:
181 tests pass across `web-passive`, `web-signals`, `web-js-analysis`, `web-asset-checks`,
`web-dynamic`, `web-detailed-response`, `web-header-standards`, `web-bench-metrics`,
`detect-platforms`, `detect-server`, `detect-wordpress`, `web-advisories-correlation`,
`web-advisories-detection`, `web-eol`, `html` (command in §5.4).

| Area | File + test (abbreviated) | Pinned negative behaviour |
|---|---|---|
| Target/transport | `web-passive.test.mjs`: *canonicalizes only…*, *blocks nonpublic…*, *distinguishes no Set-Cookie from an unverified response* | Loopback/IP/`http://` targets refused (`invalid-target`/`address-not-allowed`); no `Set-Cookie` on 2xx → `not-applicable`, non-2xx → `unverified` — never `missing`/`review` |
| Headers | `web-header-standards.test.mjs` (×3); `web-passive.test.mjs`: *CSP directive names are read without their values* | Duplicate/malformed HSTS withholds approval; Referrer last-recognized-token wins; CSP needs a known enforcement directive name, presence alone is `review` |
| Signals parsing | `web-signals.test.mjs`: *ignores apparent assets in script strings, comments, attributes and templates*; *non-executed script data blocks…*; *script MIME and HTML namespace…*; *foreign self-closing style…* | Apparent `http:`/library references inside comments, strings, templates, inert `<script type>`, foreign (SVG/MathML) content never count as assets |
| Signals versions | `web-signals.test.mjs`: *does not claim a version when references conflict or are unknown*; *keeps conflicting, duplicated, non-version and core-default hints unverified*; *same stock path with two possible releases is never resolved by document order*; *WP generator disagreement…*; *stock jQuery … CMS release as cache key remains unknown*; *credentialed-only … not reported as clean*; *overflowing … withholds a clean judgment* | Conflict/unknown/unparsed → `unverified`, component withheld; unresolved references block a clean `observed` |
| Signals CDN | `web-signals.test.mjs`: *Vue CDN … only a fixed release on an exact provider origin*; *fixed CDN paths … only when provider and package match* | Lookalike hosts/packages, `latest`/range versions → no version claim |
| HTTP scanning | `html.test.mjs`: *実行されない type の script は…数えない*; `web-signals.test.mjs`: *HTML character references are decoded…* | Inert scripts excluded from mixed/external counts; entity-encoded refs still resolved (no hiding) |
| Platform detect | `detect-platforms.test.mjs`: *near-miss and unreadable generators are not identified or not versioned*; *product paths count only on same origin*; *delivery host alone is a low-confidence hint and only counts for loaded assets* | Near-miss generator text, cross-origin product paths, unloaded host mentions → no detection or low-only |
| WordPress detect | `detect-wordpress.test.mjs`: *declarations inside templates, comments and script text are ignored*; *core wp-includes ver values suppress…*; *declared plugin version disagreeing with ver … left unconfirmed*; *WordPress-only checks are not applicable for another high-confidence platform, but not for frameworks* | Spoofed text in comments/scripts ignored; core `ver` never becomes a plugin/theme version; exclusivity only on high-confidence other platform |
| Server detect | `detect-server.test.mjs`: *unlisted tokens are counted but never shown, unreadable versions stay unconfirmed*; *product declared with two releases keeps no version* | Unknown `Server` tokens → count only, no product claim; version conflicts → version `null` |
| JS body | `web-js-analysis.test.mjs`: *clean code yields no candidates and no secrets*; *does not guess a version from a global variable alone*; *filename without explicit version yields null version*; *ordinary template literals without credential keys are not flagged*; *lists dangerous legacy APIs as candidates, not confirmed vulnerabilities* | Clean JS → empty arrays; name-only → `version: null`; dangerous APIs → `status: 'candidate'`, `confirmedVulnerability: false` |
| Asset checks | `web-asset-checks.test.mjs`: *library check keeps only libraries with an explicit version*; *is unverified when no explicit version exists*; *dangerous API check is observed with zero candidates*; *no masking notice when nothing was masked*; *css-only assets: js checks not-applicable* | Versionless libraries counted separately, never detections; zero candidates → `observed`; no masking → check absent |
| Resource loading | `web-dynamic.test.mjs`: *SRI is not applicable without cross-origin references, observed when all are protected, unverified when a reference cannot be read*; *mixed-content breakdown separates clean…*; *runtime-built load targets… stay unverified*; *missing/oversized HTML … every static check unverified* | No cross-origin refs → `not-applicable`; runtime loads without dynamic run → `unverified` (hints only) |
| Detailed response | `web-detailed-response.test.mjs`: *distinguish missing response, header absence and an unrecognized value*; *malformed permission origins and cache durations are unverified*; *wildcard CORS … candidate … never confirmed* (×3) | Absent header → `observed` presence record (scoreable false), malformed → `unverified`, wildcard CORS → candidate only |
| Advisories | `web-advisories-correlation.test.mjs`: *only backport-unknown matches keep CVE unverified and KEV unmatched*; *repository data outside freshness/provenance is not matched*; *structurally invalid catalogs are unverified downstream*; `web-advisories-detection.test.mjs`: *contradictory filename and URI … cannot supply a version*; *oversized/slow bodies reported as not inspected instead of clean*; *content evidence … suppresses an ambiguous body* | Distributor builds → indeterminate; stale/bad catalog → `unverified`; conflicts → no candidate |
| EOL | `web-eol.test.mjs`: *missing, stale, unmatched and prerelease versions stay unverified*; *distributor builds are not judged against upstream EOL* | No EOL `review` without a fresh, matching, stable series |
| Retire CLI/fixtures | `normalize-deps-tls.test.mjs`: *脆弱性の無い検出・結果なし・エラーは指摘を作らない* with `poc/test/fixtures/retire/retire-clean-jquery-3.7.1.json`, `retire-no-detection.json`, `retire-error-*.json`; `evaluate-retire.test.mjs`: no-detection/error → 未確認 (never grade A) | Clean/no-detection/error inputs → 0 findings; "not detected" ≠ "clean" |
| Other normalizers | `normalize-deps-tls.test.mjs`: Trivy default runtime-only (`fixtures/trivy/trivy-default-runtime-only.json`) → 0; testssl empty → unverified row, local warnings ≠ findings | Mode-scoped emptiness produces no findings; failures stay unconfirmed |
| Audit composition | `web-audit.test.mjs`: *conflicting pinned Vue URLs do not supply CVE candidates in either mode*; *asset findings never embed raw secrets or feed CVE correlation*; *simple and legacy public modes never invoke the asset reader and expose no asset checks*; *transport failure … never invoke asset reader* | Conflicts supply no CVE candidates; asset-body findings cannot create CVE rows; failure paths produce `unverified`, not findings |
| CMS bridge | `web-cms-bridge.test.mjs`: *低確度: クッキー名だけ… unverified に留める*; *他オリジンの製品パス参照は host の間接的な根拠として候補に留める*; *矛盾 … 版未確認* | Low-confidence hints bridged as candidates/unverified, never versioned facts |
| Scorer | `web-bench-metrics.test.mjs` (12 tests, §1) | Candidate ≠ main TP; unverified ≠ FP/TN; duplicates = FP; zero denominator = `null` |

**Gaps with no negative fixture today** (each becomes a PG test in §7 before touching the
area): healthy DNS/mail/TLS records (no bench fixture; only stubbed unit tests in
`web-dns.test.mjs` / `web-mail.test.mjs` / `web-tls.test.mjs`), JS dangerous-API mentions
inside strings/block comments/templates, secret-keyword substring identifiers
(`username`, `passwordHint`, …), first-party versioned filenames/banners, generic
banner names, filename-vs-banner version conflicts in `web-js-analysis`, delivery-host-only
platform hints beyond the already-pinned low-confidence rule, and header near-misses
(permissive CSP, short HSTS, non-strict Referrer, duplicate `nosniff`, flagless
non-session cookie) whose *intended* status is a product decision, not yet pinned.

## 4. Per-check FP risk inventory

Pattern-type key: **SUB** = substring/keyword match without anchoring to meaning;
**VER** = version-only match (name + version string, no body/proof the version is live);
**PRES** = presence-only (header/tag exists ⇒ pass, or absent ⇒ fail, value unchecked);
**THR** = threshold-by-design (strict Securi bar, fires on compliant-but-weaker configs);
**HOST** = host/path hint treated as product identity; **AGG** = aggregate count where one
bad item flags the whole check. Risk = chance a recall change here creates main-series FPs
if the guard is not added first. "Probe" refers to §5 outcomes.

### 4.1 Transport & headers — `poc/src/web-passive.mjs` (`runPassiveAudit`, `evaluateHeaders`, `HEADER_CHECKS`)

| Check | Trigger today | FP-prone pattern | Risk | Guard rule |
|---|---|---|---|---|
| `hsts` | `observedHsts` parses directives; `observed` iff `max-age ≥ 15_768_000`; duplicate/unparseable → `review` | PRES+THR: any short-but-valid HSTS (e.g. `max-age=100`, probe → `review`) flags; duplicate directive → `review` even if largest value is fine | Med | Pin short-HSTS and duplicate-HSTS statuses as *intended strictness* (PG-03) or explicitly accept as FP class; never let recall work treat `review`→confirmed vuln |
| `csp` | `observed` iff any enforcement directive **name** in `CSP_ENFORCEMENT_DIRECTIVES` (`cspDirectiveNames` splits on `;`/`,` and reads names only) | PRES (false-clean direction): `default-src 'self'; script-src *` → `observed` (probe). Report-Only header alone → `missing` (probe) | Med (recall-side) | Pin both probe outcomes; a stricter CSP assessor is a *recall* change needing PG-03 negatives (`script-src *`, `'unsafe-inline'`-only, report-only) first |
| `nosniff` | `observed` iff trimmed value `toLowerCase() === 'nosniff'` exactly | THR: duplicate/combined `nosniff, nosniff` → `review` (probe) | Low–Med | Pin duplicate case (PG-03); browsers behave per-token, so decide accept-vs-fix before widening |
| `referrer` | Last recognized token (`observedReferrerPolicy`, `findLast`); `observed` only for strict set {`no-referrer`,`same-origin`,`strict-origin`,`strict-origin-when-cross-origin`} | THR: valid `origin` / `no-referrer-when-downgrade` → `review` (probe `origin` → `review`); THR+fallback: `unsafe-url, strict-…` → `observed` | Med | Pin last-token-wins + non-strict=`review` as intended (PG-03) |
| `cookie-flags` | `summarizeCookieAttributes`: `review` iff any parsed cookie lacks `Secure` or valid `SameSite`; HttpOnly counted, not gating | AGG: one flagless non-session cookie (`theme=dark; Path=/`, probe → `review`) flags the check | **High** | Biggest by-design FP class. PG-04 must pin per-cookie-kind expectations before any cookie recall work; do not promote aggregate `review` to a confirmed finding |
| `https-redirect` | Observed only on 301/302/307/308 to same-host HTTPS default port (`redirectCheck` via `evaluateHttpsRedirect`) | PRES: HTTP 200 at root → `review`+P1 even if site is HTTPS-only by other means | Low | Failure/no-response → `unverified` (never FP); pin cross-host redirect → `review` wording is *unconfirmed transition* |
| `tls-certificate` | `review` on TLS verification failure or cert grade ≠ S (<60 days left) | THR: 59-day cert → `review` by design | Low | Expired/self-signed are true positives; pin 61-day vs 59-day boundary |
| `tls-negotiated` | `review` iff negotiated version ∉ {TLSv1.2, TLSv1.3} | PRES (single handshake only; evidence text says so) | Low | Never infer "server only allows old TLS" from one negotiation |
| `head-response` | Only on non-2xx root response | — | Low | Must stay `unverified`; pin redirect/error pages never emit header `missing` rows |

### 4.2 HTML signals — `poc/src/web-signals.mjs` (`inspectPublicHtml`, `analyzeMarkup`, `inspectLibraries`, `detectPlatforms`, `detectServer`; catalog in `poc/src/detect/fingerprints.mjs`)

| Check | Trigger today | FP-prone pattern | Risk | Guard rule |
|---|---|---|---|---|
| `mixed-content` | HTTPS page + resolved `http:` asset refs (script/img/iframe/audio/video/source/srcset/stylesheet href), deduped by origin+path | PRES: `http` img with `upgrade-insecure-requests` meta/header still `review` (probe) — browser would auto-upgrade; anchor `<a href=http:>` correctly ignored (probe) | Med | PG-05: upgradable-only pages must not become main-series `MIXED_CONTENT` if recall work adds upgrade-awareness; keep `mixed-content` vs `mixed-content-extra` bucket separation |
| `js-inventory` | `LIBRARY`/`VUE_DISTRIBUTION` anchored basename regex, exact-origin CDN paths (`CDN_LIBRARY_PATHS`), WP stock `ver=`; single unambiguous version → `components[]` | VER: filename-only version (`jquery-1.12.4.min.js?ver=3.7.1` non-WP → component `1.12.4`, probe); name-only → 版不明 ambiguity, correctly withheld (probe) | **High** | Components may feed only *candidate-basis* advisory rows (§4.5); PG-06 pins query-`ver` handling per path class (stock WP vs generic) |
| `external-scripts` | Count of cross-origin static `<script src>` | HOST: count only, `observed` — FP only if misread as a finding | Low | Keep scoreable-false inventory semantics |
| `cms` / `web-framework` | `PLATFORMS` rules: anchored generator/`X-Generator`/`X-Powered-By`/`Server` regexes, same-origin paths, markers, cross-origin **hosts** (`rule.hosts`) | HOST: CDN host alone → detection. Probe: only `https://cdn.shopify.com/…js` → `Shopify, low` observed. SUB mitigated by anchoring (`^WordPress(?:\s\|$)`, probe prose-generator → unverified) | **High** | Host-only evidence must stay `confidence: low`, must not trigger WP exclusivity (`EXCLUSIVE_KINDS` high-only) and must not feed product advisories as facts; PG-07 |
| `wp-themes` / `wp-plugins` | Same-origin `/wp-content/{themes,plugins}/<slug>/` paths + generator/schema declarations; `ver` accepted only if single, well-formed, ≠ core release | HOST+VER: any same-origin asset under a plugin path creates a slug candidate (active/inactive unknown, stated in evidence) | Med | Keep "candidate, active unknown" wording; core-`ver` suppression (`inspectWordPress`) is load-bearing — PG-07 |
| `server-software` / `delivery-infrastructure` | `SERVER_TOKENS` map on `Server` tokens, `POWERED_BY` regexes, product-header presence (`SERVER_HEADERS`), version headers | VER: header-declared version taken at face value (spoofable); token→product is allowlist-exact (probe `nginx/1.25.3` → nginx/high, correct) | Med | Unlisted tokens count-only (already pinned); version conflicts → `null` (already pinned); PG-07 pins spoofed-header case as declaration-only |
| `cve-correlation` (stub) | Always `unverified` here; replaced by §4.5 in `web-audit` | — | Low | The stub must never be scored as a clean result |

### 4.3 Resource loading — `poc/src/web-dynamic.mjs` (`inspectResourceLoading`, `sriState`, `mixedExtraCheck`, `LOADER_HINTS`, `inlineHints`)

| Check | Trigger today | FP-prone pattern | Risk | Guard rule |
|---|---|---|---|---|
| `sri-coverage` | Cross-origin script/stylesheet only; states `missing/invalid/unmatchable/no-cors` → `review` | PRES+AGG: tag managers/ads/analytics legitimately lack integrity → `review` (probe GTM-style → `review, missing=1`); classic script with valid hash but no `crossorigin` → `review/no-cors` (probe); healthy fixture placeholder hashes → `review/unmatchable=2` (§2.4) | **High** | PG-01/PG-08: pin `missing` vs `unmatchable` vs `no-cors` separately; adapter must require `missing>0` for `SRI_MISSING`; module scripts exempt from `no-cors` (probe `observed/protected=1`) — keep |
| `mixed-content-extra` | `http:` refs in form/object/embed/track/non-stylesheet links/meta-refresh/CSS `url()`; buckets blockable/upgradable/form/other | PRES: `http` form action → `extraHttp=1, form=1` even with upgrade meta (probe; forms are not auto-upgraded, evidence says unverified) | Med | PG-05 pins form bucket vs upgradable bucket; do not merge buckets in adapters |
| `external-domains` | Different-hostname static refs grouped by host/kind | HOST: same-org subdomains included (criterion text admits) | Low | Inventory only (`observed`); unresolved refs → `unverified`, never clean |
| `dynamic-loads` / `dynamic-cookies` | Only with observed dynamic run; otherwise `unverified` + static hints (`LOADER_HINTS` regexes over inline scripts, `URL_LITERAL` host candidates) | SUB: `fetch(` substring counts as network hint; URL literal docs string → candidate host (probe: other-host fetch literal → `api.example.com` listed as 候補・未確認; same-host literal correctly excluded) | Med | Hints must stay inside an `unverified` check; PG-09 pins same-host exclusion + candidate-host labelling; never promote hint hosts to `external-domains` facts |

### 4.4 Detailed response — `poc/src/web-detailed-response.mjs` (`inspectDetailedPublicResponse`, `POLICIES`)

All rows `scoreable: false`. Absent header → `status: 'observed'`, `この応答に宣言はありません。`
(presence record, explicitly "not a vulnerability"); present-but-unparseable → `unverified`.
Only `declared-cors` wildcard `*` produces a candidate finding (`status:'review'` +
`candidateOnly:true, confirmedVulnerability:false`, severity info/high by credentials).

| Check(s) | FP-prone pattern | Risk | Guard rule |
|---|---|---|---|
| `frame-options` | PRES: absent XFO → `observed` "no declaration" — the loopback adapter combines it with CSP `frame-ancestors` absence to predict `FRAME_PROTECTION_MISSING`. Exact-string adapter coupling (`NO_FRAME_DECLARATION`) is brittle | **High** (adapter-level) | PG-02: any wording change in `web-detailed-response` must update the adapter + re-run loopback; CSP `frame-ancestors` present ⇒ no prediction even if XFO absent |
| `cross-origin-opener/embedder/resource`, `origin-agent-cluster`, `dns-prefetch-control`, `csp-report-only` | PRES: exact-token allowlists (`token()`, `structuredPolicy()`); unknown-but-valid values → `unverified` | Low | Absence is never `review`; PG-10 pins absent→observed, garbage→unverified |
| `permissions-policy` | Strict declaration grammar; malformed → `unverified` | Low | Keep unverified-not-review |
| `public-response-cache` | Directive-name inventory; unknown directives skipped, malformed max-age → `unverified` | Low | Keep |
| `declared-cors` | SUB/PRES: `*` (+credentials) → candidate high; specific origin → plain observed | Med | Candidate-only forever (existing tests pin ×3); PG-10 |
| `public-response-media-type` | Media-type syntax only; body match unchecked (stated) | Low | Keep scope text |

### 4.5 Advisories, EOL, KEV — `poc/src/web-advisories.mjs`, `web-product-advisories.mjs`, `web-eol.mjs`, `web-kev.mjs` (via `createWebAudit`)

| Check | Trigger today | FP-prone pattern | Risk | Guard rule |
|---|---|---|---|---|
| `cve-correlation` | `evaluateAdvisories`: Retire ranges (legacy stable-only or repository with prerelease bounds/excludes) × components from §4.2/§4.6; rows split `confirmed` (served-file version) / `candidate` (filename/URL-inferred) / `indeterminate` (distributor/backport) / `excluded` | VER: filename-only old version → candidate-basis `review` (probe §5: vulnerable jquery-1.12.4 → `review` candidate; healthy 3.7.1 → `unverified`). Backported/distributor builds (`1.12.4-wp`) → indeterminate, correctly not `review` | **High** | PG-12: filename/URL-basis rows must never enter `confirmedCves` / main-series predictions; exclusion ranges (`atOrAbove`, `excludes`) and conflicts must suppress (already pinned) |
| `kev-correlation` | CVE IDs from confirmed **and candidate** rows × fresh CISA KEV catalog | VER propagation: one filename-only FP CVE that is also KEV-listed → second `review` check | Med–High | PG-12: KEV row must label candidate-derived listings (`CVE 候補` segment exists); scorer must not double-count one component as two independent confirmations |
| `product-cve-correlation` | Declared product versions from signals (`eligibleVersions`) × local product ranges | VER+HOST: spoofed/stale `Server`/`X-Generator` version → candidate CVE. Mitigated: `basis:'candidate'` always, fix versions only when range is exclusive-upper | Med | PG-12: keep candidate-only; low-confidence host-only detections must not supply versions |
| `eol` | `inspectLifecycle`: stable versions × endoflife.date cycles, fresh snapshot only; distributor → indeterminate; prerelease/non-stable → unverified | VER: `ended` → `review` even when version is filename-inferred (`confirmed:false` rows still count in `matches`) | Med | PG-12: pin inferred-basis EOL `review` as candidate-grade in scorer; never upgrade to confirmed |

### 4.6 Same-origin asset bodies — `poc/src/web-assets.mjs` (`fetchSameOriginAssets`, `maskSecrets`) + `poc/src/web-js-analysis.mjs` (`analyzeJsBody`, `identifyLibraries`, `findSecurityCandidates`, `findPossibleSecrets`, `extractExternalReferences`, `extractCssExternalReferences`) + `poc/src/web-asset-checks.mjs` (`buildWebAssetChecksFromFetch`)

Only same-origin assets are fetched (`resolved.origin !== origin` → external list, no fetch);
cross-origin bodies never enter these checks. All four asset checks are `scoreable: false`.

| Check | Trigger today | FP-prone pattern | Risk | Guard rule |
|---|---|---|---|---|
| `js-library-versions` | `identifyLibraries`: versioned filename stem (any name, high), CDN path segment (known names, medium), banner comments (known-version / generic `Name vX.Y.Z` / preserve-name), globals (`window.X`, version `null`) | VER+SUB: probe — `my-widget-1.2.3.js` → `my-widget:1.2.3:high:filename`; `/* Acme Widget v1.2.3 */` in first-party code → high; `window.$` → `jquery:null:low`; filename-vs-banner conflict silently keeps filename (`jquery-3.7.1` over banner `v1.12.4`, probe) unlike signals' conflict suppression | **High** | PG-11: versionless → counted, not detected (already pinned); generic-name identifications must stay advisory-only and never feed §4.5 (already pinned by *asset findings never feed CVE correlation* — keep); conflict case needs a decision + test (PG-11c) |
| `asset-external-references` | Absolute/protocol-relative/bare-host URLs in JS bodies; CSS `url()`/`@import`; cross-origin asset refs | SUB: probe — bare-host string `"mail.example.com"` → external ref; URL in a `//` comment → external ref; CSS `url()` inside a block comment → external ref. Relative CSS `url(bg.svg)` returns `external:false` (filtered here, probe) | Med | Inventory `observed` only; PG-11 pins comment/string mentions as inventory-grade, filtered `external:false` rows excluded |
| `js-dangerous-api-candidates` | Line regexes (`CANDIDATE_PATTERNS`): `eval(`, `document.write(`, `Function(`, string timers, `.innerHTML/.outerHTML =`, `javascript:` in quotes. Lines starting `//` or `*` skipped | SUB: probe — `"use eval()…"` string → `eval`; `/* eval(x) */` same-line block comment → `eval`; template literal ``el.innerHTML = x`` → `inner-html`; sanitized `innerHTML = escapeHtml(…)` → candidate (by design); `==` guard correctly silent (probe, `(?!=)`); `// eval` correctly silent | **High** if promoted | Candidate-only is the whole guard (`confirmedVulnerability:false` on every row + check text). PG-13 pins string/comment/template cases as *candidate occurrences* and forbids main-series promotion; check status `review` with any candidate is by design |
| `asset-secret-masking` | `maskSecrets` at fetch (substring keyword scan `SECRET_KEYWORD` in `web-assets.mjs`) + `findPossibleSecrets` (known patterns + assignments whose key matches `SECRET_KEYWORD` in `web-js-analysis.mjs`, value ≥8 chars, placeholder filter) | SUB: probe fires on all of `username="clinic-admin-01"`, `passwordHint="first-pet-name-2024"`, `tokenCount="123456789012"`, `secretQuestion="mother-maiden-name"` (keyword is a *substring* of the identifier token; `username` is itself a keyword). Placeholder prefix (`your-…`) correctly silent (probe) | **High** | Masking overreach is safe-direction (hides text), but a *finding* built on it is not. PG-14: pin these four identifiers as known-FP until keyword anchoring/segmentation is decided; known-pattern secrets (AKIA…, JWT, private-key blocks) stay high-grade |
| (none) CSS library versions | `analyzeCssBody` extracts references only; Bootstrap CSS version never reaches `js-library-versions` | — (recall gap, not FP) | — | Note for recall planning: asset-bench `VULN_LIB_VERSION` on CSS comes from the bench runner, not production |

### 4.7 DNS / mail / TLS-detail / reputation / crawl / Web-Check (in composed audit, stubbed in §5 probe)

| Check(s) | Module | FP-prone pattern | Risk | Guard rule |
|---|---|---|---|---|
| `dns-mx`, `dns-caa`, `dns-dnssec`, `public-dns-unavailable` | `web-dns.mjs` (`inspectPublicDns`) | PRES: absent record rendering. Unit tests stub resolver answers; no healthy-record bench fixture | Med | PG-15: pin valid-MX/CAA-present/DNSSEC-absent statuses before touching; resolver failure → `unverified` row, never `review` |
| `spf`, `dmarc`, `dkim[-n]` | `web-mail.mjs` (`inspectMailDns`) | PRES/PARSE: malformed/unknown records. Selectors only from config; public mode passes `[]` | Med | PG-15: pin `v=spf1 -all` (no sending) and missing-DMARC statuses explicitly; absence-for-non-senders is the classic FP trap |
| `tls-cert-signature-algorithm`, `tls-negotiated-cipher-policy`, `tls-protocols`/`tls-cipher-suites`/`tls-cert-chain`/`tls-cert-expiry`/`tls-cert-hostname`/`tls-revocation` (testssl-shaped) | `web-tls-checks.mjs`, `web-passive.mjs` | THR/PRES: weak-algorithm or old-protocol *offered* vs *negotiated* confusion; revocation "not checked" must stay unverified | Med | PG-15: negotiated-only claims; no-revocation-info ≠ revoked |
| `blacklist` (PSBL), `blacklist-feodo`, `blacklist-carpathian` | `web-reputation.mjs` | PRES: IP-in-list only; snapshot provenance validated (`validateReputationSnapshot` throws at startup on unverified shape) | Low | Keep fail-closed startup; stale snapshot → unverified |
| `robots-txt`, `sitemap-xml`, `subpage-headers` | `web-crawl.mjs` (`crawlChecksOf`) | PRES: absent robots/sitemap → `not-applicable`/`unconfirmed` (not findings); `subpage-headers missing` only from *observed* subpages | Low | PG-16 pin absent-file statuses; crawl failure synthesises unconfirmed rows (existing behaviour) |
| Web-Check rows (per handler: `dns`, `caa-records`, `mail-config`, `hsts`, `http-security`, `ssl`, `security-txt` + full set own-host) | `web-check-bridge.mjs` + `web-check-adapter.mjs` via `createWebAudit` | Third-party substring/version heuristics upstream; bridge failures → unconfirmed rows per handler | Med | PG-16: adapter must keep rows namespaced/unscored for bench purposes; malformed findings throw TypeError loudly (pinned) — recall changes must not soften this into silent findings |
| `offline-isolated-browser` | `web-audit.mjs` `isolatedReplayCheck` | Replay observation only when schema/mode/status all match | Low | Keep triple-match gate |

## 5. Probe evidence (this session, read-only + `/tmp` only)

### 5.1 `createWebAudit` over real loopback (`serve.mjs`)

`createWebAudit` (`poc/src/web-audit.mjs`) cannot take a loopback or path target directly:
`parsePublicAuditTarget` (`poc/src/web-passive.mjs`, `TARGET_SYNTAX`) accepts only
`https://<registered-host>/` (root, no path), and pinned-address checks reject loopback.
The probe therefore used the same public seams as `poc/test/web-audit.test.mjs` and
`run-loopback.mjs`, with no source edits:

- `startBenchServer()` from `poc/tools/bench-synth/serve.mjs` (127.0.0.1 ephemeral port;
  healthy site sends CSP/HSTS/nosniff/XFO/Referrer/Permissions/COOP headers, vulnerable
  sends none).
- Logical target `https://bench.example/` for every page (root-only validator; the
  translator maps it to `/<site>/<page>` on the loopback server, so `about.html` bodies
  are audited under the root URL — labels in the output below refer to fixture bodies).
- Factory: `allowedHosts:['bench.example']`, synthetic Retire snapshot via
  `projectRetireAdvisories` (jQuery `<3.0.0` → CVE-2020-12345, Bootstrap `<4.0.0` →
  CVE-2020-99999; provenance-shaped like the unit tests), `dns`/`mail` stubs returning
  `[]`, `pinnedAssetReader` serving fixture files from disk for same-origin assets,
  `transport` = `runPassiveAudit` with resolver double (synthetic public IPv4, no DNS)
  + `httpsRequest` translator performing real loopback GETs.
- Modes: `publicOnly:true` × `auditMode:'simple'|'detailed'` (47 detailed checks,
  17 simple checks observed).

Results (flagged = status `review` or `missing`):

| Fixture body | Mode | Flagged | Interpretation |
|---|---|---|---|
| healthy/index | simple | *(none)*; `cve-correlation=unverified` (1 identified candidate checked, unmatched) | Clean. Correct: jQuery 3.7.1 below no range |
| healthy/index | **detailed** | **`sri-coverage=review` `missing=0, unmatchable=2, protected=0`** | **The one healthy FP.** Cause is §2.4 placeholder hashes, not missing integrity. Adapter requiring `missing>0` stays clean |
| healthy/about | simple + detailed | *(none)* | Clean |
| vulnerable/index | simple | `hsts/csp/nosniff/referrer=missing`, `mixed-content=review` (3), `cve-correlation=review` (candidate basis, jquery 1.12.4) | All true positives |
| vulnerable/index | detailed | above + `sri-coverage=review missing=2`, `mixed-content-extra=review extraHttp=1 form=1` | All true positives |
| vulnerable/about | simple + detailed | `hsts/csp/nosniff/referrer=missing` | True positives (unscored in loopback bench, §2.1) |

No other healthy FP was produced by the full composed audit (headers, signals, resource
loading, detailed response, asset checks, advisories-with-synthetic-catalog, projection).
DNS/mail/TLS/reputation/crawl/Web-Check were stubbed/off in this probe — see §4.7 gaps.

### 5.2 Crafted-header probe (`runPassiveAudit` with transport double, no network)

| Case | Observed | Guard meaning |
|---|---|---|
| `CSP: default-src 'self'; script-src *` (+ good others) | `csp=observed` | Presence-of-directive-name pass; false-clean risk (§4.1) |
| Report-Only CSP only | `csp=missing` | Enforced-header-only semantics; pin it |
| Empty CSP value | `csp=missing` | — |
| `HSTS max-age=100` | `hsts=review` | THR by design |
| `HSTS …; preload` extra directive | `hsts=observed` | Unknown-flag tolerant |
| `Referrer: unsafe-url, strict-origin-when-cross-origin` | `referrer=observed` | Last-token-wins |
| `Referrer: origin` | `referrer=review` | THR strict-set |
| `XCTO: nosniff, nosniff` | `nosniff=review` | Exact-match THR |
| `Set-Cookie: theme=dark; Path=/` only | `cookie-flags=review` | AGG FP class (§4.1) |
| `Set-Cookie: sid=…; Secure; HttpOnly; SameSite=Lax` | `cookie-flags=observed` | Control |

### 5.3 Pure-function near-miss probe (`web-js-analysis`, `web-signals`, `web-dynamic`)

Fired (candidate/inventory-grade today — FP only if promoted):

- Dangerous APIs: string `"use eval() only in docs"` → `eval`; `/* eval(x) */` block
  comment → `eval`; template literal containing `el.innerHTML = x` → `inner-html`;
  `el.innerHTML = escapeHtml(userText)` → `inner-html` candidate (by design);
  `"javascript:void(0)"` string → `javascript-url`.
- Secrets: `username=`, `passwordHint=`, `tokenCount=`, `secretQuestion=` assignments
  (all ≥8-char values) → `secret-assignment` candidates. Keyword matching is substring
  over the identifier token (`SECRET_KEY_KEYWORD` in `web-js-analysis.mjs`;
  `SECRET_KEYWORD` likewise in `web-assets.mjs` `maskSecrets`).
- Libraries: `my-widget-1.2.3.js` → `my-widget:1.2.3:high:filename`;
  first-party banner `/* Acme Widget v1.2.3 */` → `acme widget:1.2.3:high`;
  `window.$ = myLib` → `jquery:null:low:global-variable`;
  filename `jquery-3.7.1.min.js` + banner `jQuery v1.12.4` → single record
  `jquery:3.7.1` with both evidence kinds and **no conflict flag**.
- External refs: bare-host string `"mail.example.com"` → `//mail.example.com`;
  `// see https://example.com/docs` comment → absolute-url ref;
  CSS `url(https://…)` inside `/* … */` comment → css-url ref.
- Signals: `jquery-1.12.4.min.js?ver=3.7.1` (generic path) → component `jQuery 1.12.4`;
  shopify-CDN-only script → `cms` observed `Shopify/low`;
  `http` img + upgrade-insecure-requests (meta and header) → `mixed-content=review`;
  GTM-style cross-origin script without integrity → `sri-coverage=review missing=1`;
  classic script valid sha384 (64-char digest) without `crossorigin` →
  `review noCors=1`; `http` form + upgrade meta → `mixed-content-extra=review form=1`.
- Dynamic hints (with `includeDynamic:true`): `fetch("https://api.example.com/x")` in an
  inline script → candidate host listed inside `dynamic-loads` (still `unverified`);
  same-host absolute fetch literal correctly produces no candidate host.

Correctly silent (controls):

- `// eval(x)` line comment; `setTimeout(fn,100)`; `if (el.innerHTML == "")`
  (the `(?!=)` guard); `el.textContent = …`.
- `apiKey = "your-api-key-here-1234"` placeholder prefix; ordinary clean code
  (no candidates/secrets/libraries/refs); CSS `data:` URLs skipped, relative
  `url(bg.svg)` returned with `external:false`.
- `notjquery-1.12.4.min.js` (anchored basename → unknown, no component);
  `jquery.min.js` name-only in signals (unverified, no component);
  commented-out `http` script and `http` img inside inline-script strings
  (both ignored, `mixed-content=observed`); `<a href="http://…">` navigation
  (not mixed content); prose generator `Powered by WordPress facts` (unverified);
  module script with valid integrity and no `crossorigin` (`sri=observed protected=1`).

### 5.4 Reproduction commands

```sh
node poc/tools/bench-synth/run.mjs            # built-in analyzer, FP=0 (not production)
node poc/tools/bench-synth/run-loopback.mjs   # production loopback, FP=0/22, recall 0.444
node poc/tools/bench-synth/run-assets.mjs     # asset bench, FP=0, healthy TN=27
node --test poc/test/web-passive.test.mjs poc/test/web-signals.test.mjs \
  poc/test/web-js-analysis.test.mjs poc/test/web-asset-checks.test.mjs \
  poc/test/web-dynamic.test.mjs poc/test/web-detailed-response.test.mjs \
  poc/test/web-header-standards.test.mjs poc/test/web-bench-metrics.test.mjs \
  poc/test/detect-platforms.test.mjs poc/test/detect-server.test.mjs \
  poc/test/detect-wordpress.test.mjs poc/test/web-advisories-correlation.test.mjs \
  poc/test/web-advisories-detection.test.mjs poc/test/web-eol.test.mjs poc/test/html.test.mjs
# 181 pass, 0 fail (this session)
```

The §5.1–5.3 probe script itself lives only in `/tmp` (`/tmp/precision-probe.mjs`,
output `/tmp/precision-probe.out.json`). PG-01…PG-16 in §7 are its durable form; until
they land as real tests, the probe is evidence, not a gate.

## 6. Gate procedure for every recall change

1. **Freeze denominators.** Do not edit `ground-truth.json` / `ground-truth-assets.json`
   in place to make a change pass. New expectations go in a new versioned file; old files
   keep scoring history (`BENCHMARK.md` §9 proves the convention).
2. **Run all four bench series separately** (commands in §5.4) and quote each with counts:
   loopback (n=40, negatives=22), assets (n=70, healthy TN=27), plus the relevant unit
   suites. `run.mjs` (built-in analyzer) is regression evidence for the fixture only —
   it must never be quoted as production precision.
3. **Zero-FP rule on frozen negatives:** any FP in loopback negatives (22), healthy-assets
   absent (27), or vuln-assets cross-file controls (18) blocks the change, regardless of
   recall gained — at TP≤18 one FP already breaks 0.95 (§0 table).
4. **Aggregate rule:** each scored series precision ≥ 0.95 **and** candidate secondary
   series reported separately. If the only way to hit recall is promoting candidates,
   say so explicitly; do not rename candidate rows to confirmed in adapters/scorer.
5. **Per-check budget:** a change touching one check (§4) must show zero new FPs for that
   check's PG tests, even if another check's TPs would compensate in aggregate.
   Compensation across checks hides exactly the substring/version-only FPs §4 lists.
6. **`unverified` honesty:** new recall paths must emit `unverified` (not `observed`/
   clean) on unresolved/conflicting/oversized inputs — the existing pattern in
   `web-signals`/`web-dynamic` (§3). A clean verdict earned by *not parsing* is an FP
   factory in reverse.
7. **Dedupe before scoring:** one key, one confirmed prediction
   (`web-bench-metrics` duplicate rule). Merge paths (signals + advisories + assets)
   must dedupe by (target, category) upstream.

## 7. Guard tests to add before implementing recall fixes

Suggested durable homes (not created by this design): a new
`poc/test/precision-guard.test.mjs` for pure-function pins, additions to the owning
suite per check, and a new versioned bench ground-truth file for fixture-level pins.
Each PG item states input → expected status. Items marked **[red today]** currently
fire; they must be decided (fix the matcher, or accept-and-document the FP class with
candidate-only containment) *before* the neighbouring recall work, because the recall
work would build on top of the same matcher.

### Bench-level (run first, cheapest)

- **PG-01 Frozen benches.** `run-loopback.mjs` FP=0/22 and `run-assets.mjs` FP=0
  (healthy TN=27) asserted in CI with counts printed. Healthy SRI: replace placeholder
  digests with length-valid sha384 values *or* pin `sri-coverage=review ∧ missing=0 ∧
  unmatchable=2` on healthy/index detailed. Adapter rule `missing>0` for `SRI_MISSING`
  gets an explicit regression test (healthy page must predict absent).
- **PG-02 Frame adapter.** CSP `frame-ancestors` present + XFO absent → no
  `FRAME_PROTECTION_MISSING`; XFO `DENY` → no prediction; wording change in
  `inspectDetailedPublicResponse` without adapter update must fail loopback loudly.

### Headers (`web-passive.mjs` / `web-header-standards.test.mjs`)

- **PG-03 Header near-misses** (transport-double fixtures like §5.2): short HSTS →
  `review` (pinned THR); duplicate HSTS → `review`; HSTS `preload` extra → `observed`;
  CSP `script-src *` → pinned current `observed` (any tightening is a recall change
  needing its own TP fixtures); Report-Only-only → `csp=missing`;
  `Referrer: origin` → `review`; `unsafe-url, strict-…` → `observed`;
  `nosniff, nosniff` → `review` (decision: accept or tokenise).
- **PG-04 Cookies.** Flagless theme cookie alone → `cookie-flags=review` pinned *or*
  reclassified by cookie purpose (decision needed, §8); session cookie with
  Secure/HttpOnly/SameSite=Lax → `observed`; `SameSite=None` without Secure →
  `review` + insecureNone count; invalid SameSite value → `review`;
  unparseable Set-Cookie → `unverified` counts, never clean. No cookie recall change
  (e.g. per-cookie rows) without these pins.

### HTML signals & resources (`web-signals.mjs`, `web-dynamic.mjs`)

- **PG-05 Mixed-content buckets.** `http` img + upgrade-insecure-requests →
  `mixed-content=review` today but `mixed-content-extra` upgradable=1/extraHttp=0:
  pin that adapters using `extraHttp` stay absent while signals-only adapters stay
  present (document the divergence); `http` form + upgrade → `form=1` pinned;
  anchor-only `http` → both observed-clean.
- **PG-06 Version-source pins.** Generic-path `jquery-1.12.4.min.js?ver=3.7.1` →
  component stays `1.12.4` (pinned VER behaviour; changing it is recall work);
  WP-stock path `?ver=` single valid → inferred candidate (existing tests);
  duplicate/conflicting `ver` → unverified (existing); `notjquery-…` → no component;
  name-only `jquery.min.js` → no component. Components feed advisories as candidate
  basis only (PG-12).
- **PG-07 Platform/server hints.** Shopify-CDN-only script → `cms` detection with
  `confidence:'low'` and **no** version, **no** WP exclusivity flip;
  cross-origin `/wp-content/plugins/…` reference → no plugin slug (same-origin only,
  partially pinned); spoofed `Server: nginx/1.25.3` on a non-nginx fixture → detection
  labelled declared/inferred (wording pin); prose generator → unverified (probe).
- **PG-08 SRI states.** No cross-origin refs → `not-applicable`; all-protected →
  `observed`; missing → `review/missing`; invalid-format → `review/invalid`;
  length-wrong → `review/unmatchable`; classic+hash+no-crossorigin →
  `review/noCors`; module+hash+no-crossorigin → `observed` (keep exemption);
  GTM-style dynamic tag without integrity → `review/missing` pinned as known
  by-design FP class (§8 decision).
- **PG-09 Dynamic hints.** Inline `fetch()` same-host literal → no candidate host;
  other-host literal → candidate host inside `dynamic-loads` with status
  `unverified`; `document.cookie=` hint count present but check unverified;
  hints never appear in `external-domains` metrics.

### Detailed response (`web-detailed-response.mjs`)

- **PG-10 Absence semantics.** For every `POLICIES` row: headers object without the
  field → `observed` + exact no-declaration wording; garbage value → `unverified`;
  wildcard CORS → candidate (info without credentials, high with, never confirmed —
  existing tests, keep); specific CORS origin → plain observed; `headers=undefined`
  (no successful response) → all `unverified`.

### Asset bodies (`web-js-analysis.mjs`, `web-asset-checks.mjs`, `web-assets.mjs`)

- **PG-11 Library identification.** (a) Versionless known filename → version `null`,
  counted not detected (existing). (b) **[red today]** `my-widget-1.2.3.js` and generic
  banner `Acme Widget v1.2.3` → currently high-confidence detections; pin as
  inventory-only or restrict generic identification to known names (decision §8).
  (c) **[red today]** filename-vs-banner conflict → currently silent filename win;
  pin desired behaviour (suppress-to-ambiguous like signals, recommended) before any
  banner-recall work. (d) `window.$` → `jquery:null:low` never a version detection.
  (e) Comment/string URL mentions and bare-host strings → inventory refs only;
  CSS relative `external:false` rows excluded from `asset-external-references`.
- **PG-13 Dangerous-API mentions [red today, candidate-contained].** String literal,
  same-line block comment, and template-literal occurrences of `eval(`/`innerHTML=`
  → candidates with `confirmedVulnerability:false` (pin occurrence counts so a future
  parser-aware matcher can tighten without breaking the *contract*); `//` line comment
  and `*`-continuation lines → silent (existing skip); `==` guard → silent;
  sanitized `innerHTML = escapeHtml(…)` → candidate (pinned by-design).
  Scorer-level: these candidates must score in the candidate secondary series only.
- **PG-14 Secret keywords [red today].** `username=`, `passwordHint=`, `tokenCount=`,
  `secretQuestion=` with ≥8-char values → currently `secret-assignment` candidates.
  Decide: anchor keywords to full identifier segments (e.g. split camelCase/`_`/`-`
  and match whole segments, drop bare `username` or keep it for *masking only*) —
  masking (`maskSecrets`, safe direction) and *candidate reporting*
  (`findPossibleSecrets`) may legitimately differ; pin both sides separately.
  Controls that must stay silent: placeholder prefixes (`your-…`, `example…`,
  repeated chars, `<…>`), values <8 chars, ordinary template literals without keys
  (existing). Known-pattern secrets (AWS/GitHub/`sk-`/Google/Slack/JWT/private-key)
  must keep firing.
- **PG-11f Cross-file isolation.** Asset-bench absent controls (§2.2) re-asserted
  against `buildWebAssetChecksFromFetch` on healthy-assets: dangerous-api `observed`
  with 0 detections, masking check absent, library detections exactly the
  versioned-current set (no vuln-labelled rows).

### Advisory propagation (`web-advisories.mjs`, `web-product-advisories.mjs`, `web-eol.mjs`)

- **PG-12 Basis separation.** Filename/URL-inferred old version → candidate rows only,
  `confirmedCves` empty; served-file (content/hash) same version → confirmed rows
  (existing correlation tests); distributor suffix (`-wp`) → indeterminate, CVE check
  `unverified`, KEV excludes it; excluded-range version (fixed release) → `excluded`,
  not `review`; conflicting filename/URI versions → no candidate (existing);
  stale/malformed catalogs → `unverified` (existing). KEV: candidate-derived CVE
  listed with candidate labelling, never merged into confirmed count. EOL:
  filename-inferred ended cycle → `review` pinned as inferred-grade; prerelease/
  distributor → unverified/indeterminate. Product advisories: spoofed declared
  version → candidate only, low-confidence detections supply no version.

### Composed-audit & stubbed areas

- **PG-15 DNS/mail/TLS negatives.** Resolver fixtures: valid MX/SPF (`v=spf1 -all`
  non-sender pinned explicitly)/DMARC/DKIM/CAA-present → `observed` per current
  criteria; absent records → pinned status per check (do not assume `review` is
  intended); resolver failure → `unverified` rows only. TLS: 61-day cert clean vs
  59-day `review` boundary; TLS1.3-negotiated clean; revocation not-checked →
  unverified. These areas have unit tests (`web-dns`, `web-mail`, `web-tls`) but no
  bench fixture — add the pins *before* any parser recall change.
- **PG-16 Crawl / reputation / Web-Check / replay.** Absent robots/sitemap →
  `not-applicable`/`unconfirmed` (not `missing` findings); crawl failure →
  unconfirmed rows (existing); reputation snapshot invalid → startup throw (existing),
  stale → unverified; Web-Check handler failure → unconfirmed rows (existing),
  malformed findings → TypeError (existing); replay schema/mode/status mismatch →
  no `offline-isolated-browser` observed row.
- **PG-17 Scorer pins** (mostly existing in `web-bench-metrics.test.mjs`): duplicate
  confirmed prediction counts FP; candidate-only prediction on a negative item is
  **not** a main-series FP (assert current semantics explicitly — this is the rule
  that makes PG-13/PG-14 safe); unverified prediction on a negative item is not FP;
  healthy-only run reports precision `null` + counts.
- **PG-18 `createWebAudit` composition.** Healthy loopback bodies (§5.1) in simple
  mode → zero `review`/`missing`; in detailed mode → exactly the PG-01 SRI pin and
  nothing else. Vulnerable bodies keep their flagged sets. Simple mode must not
  invoke the asset reader (existing test) and asset findings must not feed CVE rows
  (existing test) — re-pin both here because recall work often touches composition.

### Pins for the not-yet-built checks (write these *with* the recall features)

- **PG-20 Inline handlers/scripts, target=_blank, img alt/size, password autocomplete**
  (the 6 loopback FNs on `index.html`): healthy variants are frozen negatives —
  `alt=""` on a decorative/role=presentation image, `href` links without `target`,
  `<img>` inside `<picture>`/srcset, inert `<script type="text/plain">` blocks,
  JSON-LD scripts, password fields with `autocomplete="off"` *by design* in a
  password-manager flow (needs a product decision, §8), `rel="noopener"` without
  `noreferrer` (already safe), uppercase/unquoted attributes, entity-encoded attrs.
  Each new check ships with its healthy near-miss first.
- **PG-21 Meta checks** (4 loopback FNs on `about.html`): template-injected metas,
  charset via HTTP header instead of `<meta>`, viewport in a `<noscript>`/template,
  `lang` on `<svg>` root vs `<html>`, description present but empty. Header-vs-meta
  precedence must be pinned, or the check will FP every header-served site.

## 8. Decisions needed before the red items can go green

1. **Cookie aggregate** (§4.1): is one flagless theme cookie a `review` product
   requirement, or should purpose (session vs preference) gate it? This is the
   largest by-design FP class; recall work must not silently widen it.
2. **SRI dynamic tags** (§4.3): tag-manager/analytics scripts cannot carry SRI.
   Keep `review/missing` as inventory, or add an allowlist-by-host-kind rule?
   Either way PG-08 pins the choice.
3. **Secret keyword anchoring** (PG-14): segment-anchored keywords for *reporting*,
   substring for *masking*? And is `username` a secret keyword at all for reporting?
4. **Generic library identification** (PG-11b/c): restrict filename/banner
   identification to known library names, or keep generic high-confidence records
   walled off from advisories? And must filename/banner conflicts suppress
   (signals behaviour) in `web-js-analysis` too?
5. **Strictness thresholds** (PG-03): HSTS 6-month bar, strict Referrer set,
   exact `nosniff`, CSP directive-name-only pass. These are documented Securi bars;
   the guard pins them so tightening/loosening is a deliberate, scored change.
6. **Healthy fixture SRI hashes** (§2.4): fix lengths in the fixture (preferred —
   keeps "healthy detailed = clean" usable as a gate) or pin `unmatchable=2`.

## 9. Summary of current FP exposure

- **Bench-visible FP today: 0** on loopback negatives (22), built-in healthy (20),
  and asset absent entries (45), measured by the three runners in §5.4.
- **Composed-audit FP today: 1**, the healthy-fixture SRI `unmatchable=2` review in
  detailed mode — a fixture defect contained by the adapter's `missing>0` rule.
- **Latent FP classes if candidates are promoted or matchers widened:** substring
  secret keywords and dangerous-API mentions in strings/comments/templates
  (`web-js-analysis`), generic versioned-filename/banner identification,
  filename-vs-banner conflicts, filename-only advisory versions propagating to
  KEV/EOL, delivery-host-only platform identity, aggregate cookie `review`,
  and by-design strictness bars (HSTS/Referrer/nosniff/SRI-missing).
- **Unprobed surface:** DNS/mail/TLS-detail/reputation/crawl/Web-Check negatives
  (stubbed in §5.1) — PG-15/PG-16 close this before recall work touches them.

Implement PG-01…PG-04 and PG-17 first (they guard the already-scored series), then
the PG block for whichever check the recall change touches. No recall change should
land ahead of its own PG block.




