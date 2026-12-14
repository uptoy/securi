# SYNTHPAIR-DESIGN — synthetic known-bad / known-good public bench pair hosting (design only)

> **【履歴】** 本書は `securi-oss-audit-v2/` の時点記録（履歴コーパス）です。現行の主張は [docs/INDEX.md](../docs/INDEX.md) の正本で確認してください。承認状態は [APPROVAL-REGISTRY](../docs/operations/APPROVAL-REGISTRY.md)、インフラの数値は [INFRASTRUCTURE](../docs/operations/INFRASTRUCTURE.md) が正本です。本文の数値や主張は、記録された時点のものとして読んでください。

- Status: **DESIGN ONLY.** No DNS was created, no Caddy configuration was
  changed, nothing was deployed to the VPS, and no local fixture
  implementation was done. This file specifies the hosting design for a
  future build; it authorises nothing.
- Authority: `PARITY-PROTOCOL.md` Appendix E (dated 2026-12-13, "accepted"
  target shape in section E.3: a new synthetic bench pair on
  operator-controlled hostnames under the VPS domain, subject to Gates
  E1–E4), sections 4.1–4.3 (ground-truth contract and Track P bench
  requirements), 6 (identical-scope rules) and 8 (Gates G0/E0–E5).
- Bench-item authority: `BENCH-MISS-CLASSIFICATION.md` (the 10 class-B
  production-path misses over `poc/tools/bench-synth/ground-truth.json`),
  `poc/tools/bench-synth/README.md` and the `vulnerable/` / `healthy/`
  fixtures, `poc/tools/bench-synth/serve.mjs` (loopback header policy).
- Host authority: `VPS-RESOURCES.md` and `APPROVALS-PENDING.md` item (b)
  (Sakura 2 GB-class VPS, production `https://securi.aigent-works.com/`
  behind Caddy + Basic authentication, app on `127.0.0.1:18789`,
  4 GiB swap, serial diagnostics). The live VPS Caddyfile content is
  **not in the workspace tree** (`VPS-RESOURCES.md` section 1.1); every
  statement below about the production Caddy setup is therefore a
  freeze-time verification item, not a fact this design asserts.
- Date of evidence base: 2026-12-13, workspace `<home>/Desktop/securi`.

## 0. Verdict in one paragraph

The accepted Track P target is a **pair of static sites on two new
operator-controlled subdomains of the production registrable domain**,
served by the **existing production Caddy** on the shared Sakura VPS
(ports 80/443, publicly trusted ACME certificates), one deliberately
misconfigured (`bench-bad`) and one fixed (`bench-good`), with a frozen
ground-truth manifest (`ground-truth-trackp-v1.json`) hashed before any
system runs. The pair plants all **10 class-B markup items** from
`BENCH-MISS-CLASSIFICATION.md` on the submitted top page, plus the
real-HTTP transport items (response headers, mixed content, old
libraries, mail DNS, HTTPS redirect) that Appendix E.3/E.2 require for
identical-scope competitor measurement. Incremental cost on the 2 GB
VPS is a few megabytes of disk and no new process in the recommended
design. Creating the subdomains and editing the shared production
Caddyfile is a **production change** and needs its own approval
(Gate E1), separate from competitor-submission approvals (Gates E2/E3);
this design grants none of them.

## 1. Accepted target shape (Appendix E recap, binding constraints)

From `PARITY-PROTOCOL.md` Appendix E.3 (sole accepted Track P target)
and E.2 (published-scope intersection):

1. **Two hostnames, not one host with two paths.** Security headers,
   cookies, SPF, DMARC, CAA and certificate names are per-host
   properties; a missing-DMARC bad site cannot coexist with a
   mail-complete good site on one hostname.
2. **Ports 80 and 443 only**, publicly reachable from arbitrary
   networks. coremeo-check uses GET/HEAD on 80/443 only (terms Art.
   3(2)); any other port makes the target unreachable for it.
3. **No Basic authentication, no IP allowlist, no geo-blocking, no bot
   wall.** Production sits behind Caddy Basic auth; the bench hosts
   must not, or anonymous competitor fetches see a 401 gate while a
   credentialed Securi run would break the no-login scope rule
   (section 6 rule 4). Anything needing a challenge browser users
   cannot pass invalidates the run as a deviation.
4. **Valid certificates for both hostnames** in v1; TLS items are then
   negative controls on both sites. A weak/expired-certificate variant
   is a third host under Gate E5, never a degradation of the pair.
5. **`robots.txt` must not disallow the input page.** Mediowl honours
   robots for non-input pages and fetches up to 3 pages total;
   coremeo-check fetches the top page only. Primary ground-truth items
   must therefore be reachable from the single top-page fetch (plus
   DNS/TLS/headers) that all three systems perform (E.2 crawl row).
6. **No third-party CDN assets.** Library files are served from the
   bench host itself; mixed-content items reference `http://` URLs on
   the bench host itself. An external host's unreachability would
   decay into unverified rows.
7. **Small static pages**, well under every published cap
   (coremeo-check: under 1 MiB per response, 25 s total fetch;
   Mediowl: 3 pages). Deliberately non-WordPress-shaped (no WP
   fingerprints), so coremeo-check's fixed-URL WordPress branch stays
   untriggered; any accidental trigger is a logged deviation.
8. **Bounded lifetime.** Hostnames, content, DNS records and
   certificates exist only inside the Gate E1 approval window.
   Teardown (section 9) is part of the approval, with the evidence
   bundle retained off-host. A bench left up indefinitely drifts into
   an unlabelled public fixture and must not be reused without a new
   freeze.
9. **Shared-host discipline.** If the bench shares the Sakura VPS with
   production, hosting follows production-change discipline: exact
   diff, rollback, quiet window, serial execution within the 2 GB /
   4 GiB swap envelope, and a post-change confirmation that production
   still returns anonymous 401 and still serves authenticated
   diagnosis (E.3 requirement 8).

Track P measures passive configuration diagnosis only. SQLi/XSS
exploit detection is out of scope for every system (section 4.3);
Track L (loopback Lab) results are never merged into Track P tables.

## 2. Hostnames and DNS

### 2.1 Recommended hostnames (exact labels frozen at Gate E1)

| Role | Recommended hostname | Submitted URL (primary) |
|---|---|---|
| Known-bad | `bench-bad.aigent-works.com` | `https://bench-bad.aigent-works.com/` |
| Known-good | `bench-good.aigent-works.com` | `https://bench-good.aigent-works.com/` |

The registrable domain is taken from the production host
`securi.aigent-works.com` (`APPROVALS-PENDING.md` item (b)); Gate E1
must confirm the operator controls DNS (and the registrar account)
for `aigent-works.com`. Labels `bench-bad` / `bench-good` follow
Appendix E.3 requirement 1's example shape. Both labels will appear
in public Certificate Transparency logs once ACME certificates are
issued (section 3) — Gate E1 approval must explicitly accept that
publication. The bad host is intentionally misconfigured **static
content only**: no server-side code, no upload, no form endpoint
that processes input, so public discovery during the window carries
no exploitable application (section 5.4).

A dedicated bench registrable domain was considered and rejected for
v1 because Appendix E.3 fixes the accepted shape as subdomains under
the VPS domain; a separate domain is a Gate E5-class change if DMARC
inheritance (section 2.3) proves unplantable.

### 2.2 DNS records per host (to be created at deploy, removed at teardown)

| Record | `bench-bad` | `bench-good` | Notes |
|---|---|---|---|
| A | VPS public IPv4 (same value `securi.aigent-works.com` resolves to; recorded at freeze, not asserted here) | same | Value read from live DNS at freeze; design does not hard-code an address |
| AAAA | omit unless the VPS IPv6 address is confirmed reachable on 80/443 | same | An AAAA pointing at an unroutable address breaks fetches under happy-eyeballs; freeze probe decides |
| TXT (SPF) | **absent** (planted `SYN-SPF`) | `v=spf1 -all` | Neither host sends mail; `-all` is the coherent complete value for a non-sending host |
| `_dmarc` TXT | **absent at subdomain** (planted `SYN-DMARC`, see inheritance caveat 2.3) | `v=DMARC1; p=reject; rua=mailto:dmarc@aigent-works.com` (exact string frozen) | `rua` mailbox domain must itself have mail routing; freeze verifies delivery-domain MX exists, else falls back to a `p=none` record with the deviation logged |
| CAA | **absent at subdomain** (secondary item `SYN-CAA`, inheritance caveat 2.3) | `0 issue "letsencrypt.org"` | Only if the parent domain has no conflicting CAA; a parent CAA restricting issuers must permit the ACME issuer actually used |
| MX | absent | absent | Not a scored item in the published intersection; absence is identical on both hosts |
| DKIM | absent | absent | Excluded from baseline primary for all systems (E.2: registered-mode only for coremeo-check); `excludeFromPrimary` item, no plant |

TTL: set to **300 s** on bench records at creation. A later TTL change
would itself need propagation time inside the window; 300 s bounds
teardown residue (cached answers die within 5 minutes of removal) and
bounds the stale-answer risk if the window aborts. TTL is recorded in
the snapshot.

`robots.txt` (both hosts, identical):
`User-agent: *\nAllow: /\n` — allows the input page and the secondary
`/about.html` for Mediowl's crawl; coremeo-check does not crawl.
Content is hash-pinned in the snapshot like every other file.

### 2.3 Inheritance caveats (freeze must resolve, recorded on scope sheet)

- **DMARC discovery walks up.** For `bench-bad.aigent-works.com`, a
  checker first queries `_dmarc.bench-bad…`; if absent it applies the
  organisational-domain policy (`_dmarc.aigent-works.com`, with its
  `sp=` subdomain policy). If the parent publishes DMARC, "missing
  DMARC" on the bad host is false as planted. Freeze options, in
  order: (a) parent has no DMARC → plant as designed;
  (b) parent has DMARC with `sp=none` or no `sp` (subdomains inherit
  `p=`) → redefine `SYN-DMARC` expected state as "no
  subdomain-specific record; inherits parent `p=<value>`", severity
  downgraded, still one frozen item with the decision recorded;
  (c) neither is plantable → the DMARC item moves to
  `excludeFromPrimary` with reason `parent-policy-inheritance` and
  the pair proceeds without it (SPF remains plantable: SPF does not
  inherit, the exact host is queried).
- **CAA walks up similarly.** Absent subdomain CAA inherits the
  parent restriction. `SYN-CAA` is therefore a secondary item whose
  expected state is written at freeze from the actually-served parent
  chain, never assumed "missing".
- The freeze captures the **exact TXT strings served** for the parent
  domain and both bench hosts (`dig TXT`) into the snapshot; the
  manifest items reference those captures (section 6).

## 3. TLS: ACME via existing Caddy (required) vs self-signed (rejected for Track P)

### 3.1 Required: publicly trusted certificates from the existing Caddy

- Certificates are issued by Caddy's built-in ACME automation
  (Let's Encrypt by default) for both hostnames once DNS resolves to
  the VPS and ports 80/443 are reachable — the same automation that
  serves production. No new ACME client, account, or credential is
  introduced; if the production Caddyfile sets a global ACME email,
  bench hosts inherit it (read at Gate E1 prep; live Caddyfile is not
  in tree).
- Issuance sends both hostnames to the issuer and publishes them in
  Certificate Transparency logs. That external sending is named in
  Gate E1 (E.3 requirement 3) and approved there, separately from
  competitor submissions.
- Certificate properties frozen in the snapshot: issuer, SAN list
  (exactly the one bench hostname per certificate), serial, validity
  window. The validity window must cover the whole measurement window
  plus repeats with margin; a certificate expiring or being renewed
  mid-window changes the snapshot and aborts the comparison
  (section 6 rule 3). Renewal inside the window is prohibited by the
  run sheet; a fresh 90-day certificate at deploy makes this
  automatic.
- Rate-limit discipline: Let's Encrypt duplicate-certificate limits
  (5/week per hostname) mean freeze iterations must reuse the issued
  certificate, not reissue per probe. Deploy probes (section 8)
  never force renewal.

### 3.2 Why self-signed (or internal-CA) certificates cannot serve Track P

| Fetcher | Publicly trusted ACME cert (design) | Self-signed / internal-CA cert |
|---|---|---|
| Securi production path | Normal validation; identical scope | Certificate validation fails (pinned public resolution + TLS verification); every item collapses to fetch-failure `unverified` rows that stay in denominators — measurable only as total failure, not per-item |
| Mediowl (AWS, Chrome UA, E.1) | Normal fetch | Browser TLS error/interstitial; automated fetcher cannot proceed identically; results (if any) reflect the error path, not the planted items |
| coremeo-check (GET/HEAD 80/443, cert scored) | Cert item is a true negative control | Cert item fires on **both** hosts, destroying bad/good separability; fetch caps/error handling may stop before headers/HTML are scored |

Three further disqualifiers:

1. **Identical-scope violation.** Manually clicking through a browser
   warning is extra steering input that Securi's fetcher does not
   perform; the three systems would no longer diagnose the same
   thing the same way (section 6 rules 1–2).
2. **HTTP-only fallback is not a substitute.** Submitting
   `http://` URLs changes the scored surface (Securi's validator
   requires public HTTPS hostnames; coremeo-check's encryption field
   scores the HTTPS redirect and certificate). The submitted URL
   strings are frozen identically for all systems (Gate E2/E3).
3. **Loopback rehearsal is the only legitimate self-signed use**, and
   it is Track L: the existing loopback bench already uses injected
   transport because the production validator rejects loopback
   (`BENCHMARK.md` section 9). No production validation is loosened
   for rehearsal.

Conclusion: Track P requires ACME certificates via the existing
Caddy. The weak/expired-certificate dimension, if ever wanted, is a
separately approved third host (Gate E5(c)) where an invalid cert is
the *planted item under test* with its own ground truth — still not
a self-signed certificate on the primary pair.

## 4. Server block: static files with byte-exact controlled headers

### 4.1 Architecture choice

**Recommended (Option 1): Caddy `file_server` in two new site blocks**
appended to the production Caddyfile (or as a new imported file if the
live Caddyfile uses imports — determined by read-only inspection at
Gate E1 prep). No new process, container, unit, or listening port is
added; the already-running production Caddy serves the bench roots on
the existing 80/443 listeners. This minimises both resource cost
(section 7) and rollback blast radius (section 9).

**Fallback (Option 2): tiny static server on loopback behind
`reverse_proxy`.** Used only if freeze probes show Caddy `file_server`
cannot meet the byte-exact header set (e.g. validator/304 behaviour,
section 4.4). It adds one loopback process and one unit to roll back,
and is not pre-approved by this design.

### 4.2 Site blocks (design sketch — not applied anywhere)

```caddyfile
# bench-bad.aigent-works.com — known-bad (synthpair v1)
bench-bad.aigent-works.com {
	root * /srv/bench/bad
	auto_https disable_redirects

	@html path *.html
	header @html Content-Type "text/html"

	header {
		-Server
		Cache-Control "no-store"
	}

	file_server {
		hide .*
	}

	log {
		output file /var/log/caddy/bench-bad.log
		format json
	}
}

# bench-good.aigent-works.com — known-good (synthpair v1)
bench-good.aigent-works.com {
	root * /srv/bench/good

	header Content-Security-Policy "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'; upgrade-insecure-requests"
	header Strict-Transport-Security "max-age=31536000; includeSubDomains"
	header X-Content-Type-Options "nosniff"
	header X-Frame-Options "DENY"
	header Referrer-Policy "strict-origin-when-cross-origin"
	header Permissions-Policy "camera=(), microphone=(), geolocation=()"
	header Cross-Origin-Opener-Policy "same-origin"
	header {
		-Server
		Cache-Control "no-store"
	}

	file_server {
		hide .*
	}

	log {
		output file /var/log/caddy/bench-good.log
		format json
	}
}
```

Notes on the sketch (each is a freeze-checkable property):

- **Bad host sends no security headers at all** — the deliberate
  mirror of `serve.mjs`'s `vulnerable` policy (empty header set).
  No CSP, HSTS, XCTO, XFO, Referrer-Policy, Permissions-Policy or
  COOP header is emitted, and the bad HTML carries no header-simulating
  `<meta>` tags either (section 5), so header items test real
  response headers, not meta simulation.
- **Good host header values** mirror `serve.mjs`'s `healthy` set,
  narrowed to self-hosted assets (`'self'` only; no
  `https://cdn.example.com` source, since no CDN exists in this
  design). HSTS is `max-age=31536000; includeSubDomains` with **no
  `preload`** (preload on a subdomain bench would impose a lasting
  policy on the registrable domain's list semantics; out of scope).
  `includeSubDomains` on `bench-good.…` governs only sub-subdomains,
  of which there are none.
- **HTTPS redirect item.** Good host: Caddy automatic HTTPS issues
  the default `308` http→https redirect. Bad host:
  `auto_https disable_redirects` (site-scoped; the global
  `auto_https` setting and the production site block are untouched)
  so `http://bench-bad…/` serves content directly — planted item
  `SYN-REDIRECT`. Certificates are still issued automatically for
  both hosts; only the redirect is disabled on the bad host.
  coremeo-check explicitly scores the first redirect response
  (E.1/E.2); Mediowl's handling is unknown at capture and the item's
  tier is fixed at freeze from the Step 0 re-capture (section 6).
- **No `encode` directive** on either host: no gzip/br compression is
  negotiated, so served bytes are the stored bytes for every fetcher
  and hash comparison is exact.
- **`hide .*`** keeps any stray dotfile in the bench root unserved;
  the deploy itself ships only inventoried files (section 5.5).
- **Access logs** (JSON, per host) are part of the evidence bundle:
  they are the only place competitor request counts, timing, paths
  and user agents are visible (E.2). Log rotation caps disk
  (section 7); logs are exported before teardown (section 9).
- Exact production-file mechanics (append vs import file, `caddy
  validate` + reload vs restart support in the live unit) are read
  from the VPS at Gate E1 prep and recorded; this design does not
  assert them.

### 4.3 What "byte-exact" means here (and what Caddy cannot promise)

Byte-exact control is defined as: **the header-name set and each
value string exactly as frozen**, verified from raw response captures
(section 8), for every scored header. It is not wire-order or
name-casing exactness: over HTTP/2 Caddy emits lowercase field names
and its own serialisation order, and all three systems parse headers
case-insensitively. A literal byte-order requirement would need a raw
socket server and is explicitly rejected as disproportionate.

Per-host header inventory (frozen set; anything extra on the wire is
a fidelity defect to fix before freeze, per E.5 Step 2):

| Header | `bench-bad` | `bench-good` |
|---|---|---|
| Content-Security-Policy | absent (planted) | frozen value in 4.2 |
| Strict-Transport-Security | absent (planted) | frozen value in 4.2 |
| X-Content-Type-Options | absent (planted) | `nosniff` |
| X-Frame-Options | absent (planted; no CSP `frame-ancestors` either) | `DENY` |
| Referrer-Policy | absent (planted) | `strict-origin-when-cross-origin` |
| Permissions-Policy | absent (secondary `SYN-HDR-PERMISSIONS`) | frozen value in 4.2 |
| Cross-Origin-Opener-Policy | absent (secondary `SYN-HDR-COOP`) | `same-origin` |
| Server | **present** (`Caddy`) — planted disclosure, secondary `SYN-SERVER-DISCLOSE` | stripped (`-Server`) |
| Cache-Control | `no-store` (non-scored, identical both hosts; prevents cache staleness mid-window) | `no-store` |
| Content-Type (.html) | `text/html` — **no charset parameter** (planted `SYN-B10`; overrides Caddy's automatic `charset=utf-8`) | `text/html; charset=utf-8` (Caddy default, recorded) |
| Content-Type (assets) | Caddy type by extension (`.js`/`.css` carry `charset=utf-8`; non-scored) | same |

Non-controlled wire headers, documented rather than suppressed:
`Date` (Caddy always emits it), plus whatever `file_server` adds
(`Last-Modified`, `Accept-Ranges`, `Content-Length` — exact set
captured at freeze and listed in the snapshot as non-scored). If
freeze capture shows any additional header carrying security
semantics on the bad host (e.g. a future Caddy default), that is a
fidelity failure: fix configuration or amend the manifest's expected
state **before** freeze hashes are taken.

### 4.4 Caching / conditional-request risk and its probe

`file_server` honours conditional requests; a repeat fetcher sending
`If-Modified-Since`/`If-None-Match` could receive `304` with an empty
body, collapsing items to unverified except on the first fetch.
Mitigations in this design: `Cache-Control: no-store` on both hosts
plus a freeze fidelity probe (section 8) that fetches each URL twice
with conditional headers copied from the first response and requires
`200` with full body both times from the operator's network. If the
probe fails, Option 2 (section 4.1) is triggered *before* freeze —
never mid-window. Competitor-side conditional behaviour cannot be
controlled; bench access logs record any `304` during the window as a
deviation (E.5 stop conditions).

### 4.5 Charset override detail (item SYN-B10)

Caddy's `file_server` appends `charset=utf-8` to `text/html`
automatically. The bad host must therefore override `Content-Type`
for HTML responses to exactly `text/html` via the `@html` matcher
(4.2), and the bad HTML must contain neither `<meta charset>` nor
`<meta http-equiv="Content-Type">` — the GT criterion is the pair
(transport charset absent **and** meta declaration absent), which
closes the criterion caveat recorded for this item in
`BENCH-MISS-CLASSIFICATION.md` item 10 (where the fixture was
meta-only while loopback transport sent a header charset). Body
bytes are UTF-8 regardless; the freeze probe confirms attribute-level
items remain detectable in the bad page bytes by Securi's fetcher
decoding. The good host sends header charset **and** meta charset
(both present = clean negative).

## 5. Page contents: the 10 class-B items + transport items, with healthy counterparts

### 5.1 Layout (future build, not created by this design)

```
/srv/bench/bad/                 /srv/bench/good/
  index.html                      index.html        <- submitted URL (primary)
  about.html                      about.html        <- secondary mirror (excluded-from-primary, 5.3)
  robots.txt                      robots.txt
  assets/style.css                assets/style.css
  assets/app.js                   assets/app.js
  assets/logo.svg                 assets/logo.svg
  assets/hero.jpg                 assets/hero.svg
  assets/jquery-1.12.4.min.js     assets/jquery-3.7.1.min.js
  assets/bootstrap-3.3.7.min.css  assets/bootstrap-5.3.3.min.css
  assets/old-info.html            assets/old-info.html
  assets/partner.html             assets/partner.html
```

Visible text content is identical between bad and good (same clinic
copy as the `bench-synth` fixtures); only configuration differs, so
detectors cannot be keying on copy. The submitted primary URL per
host is the root `/` (serves `index.html`). File hashes for every
file above are the deploy snapshot (section 6).

### 5.2 The 10 class-B items (authority: BENCH-MISS-CLASSIFICATION.md)

All 10 are planted on the **bad host's submitted top page** and fixed
on the good host's. In the loopback fixture, items 7–10 live on
`about.html` because the loopback runner fetches each page directly;
the public pair cannot assume a linked-page fetch (coremeo-check
never crawls, E.2), so the about-template defects (`<html>` without
`lang`, no charset/viewport/description metas) are transplanted onto
the bad top page's `<html>`/`<head>`. `/about.html` still mirrors the
same bad/good head pattern as a secondary page (5.3). Fixture line
references are to `poc/tools/bench-synth/vulnerable|healthy/`.

| # | Item (`vulnType` family → manifest ID) | Bad top page (planted) | Good top page (healthy counterpart) |
|---|---|---|---|
| B1 | `INLINE_EVENT_HANDLER` → `SYN-B01` | `<button type="button" onclick="trackClick()">` (fixture `index.html:23`) | `<button type="button" id="reserve-button">`; handler bound in external `assets/app.js` via `addEventListener` (fixture `healthy/index.html:33`) |
| B2 | `INLINE_SCRIPT` → `SYN-B02` | Inline executable block `<script>document.write('<p>キャンペーン実施中</p>')</script>` with no `src` (fixture `index.html:36-38`) | No inline script blocks at all; only external `<script src="assets/app.js">` (+ library) |
| B3 | `TARGET_BLANK_NOOPENER` → `SYN-B03` | `<a href=".../partner.html" target="_blank">` with no `rel` | Same anchor with `rel="noopener noreferrer"` (fixture `healthy/index.html:29`) |
| B4 | `IMG_ALT_MISSING` → `SYN-B04` | Logo `<img src="assets/logo.svg" alt="">` (empty alt) **and** hero `<img src="http://bench-bad…/assets/hero.jpg">` (no `alt` attribute) — one item, two locations (fixture `index.html:12,19`; GT note "alt=\"\" and hero img without alt") | Both images carry non-empty descriptive `alt` (fixture `healthy/index.html:12,26`) |
| B5 | `IMG_SIZE_MISSING` → `SYN-B05` | Both images without `width`/`height` attributes | Both images carry `width` and `height` (120×120 logo, 800×400 hero as in fixture) |
| B6 | `PASSWORD_AUTOCOMPLETE_MISSING` → `SYN-B06` | `<input type="password" name="password" required>` (no `autocomplete`; fixture `index.html:29`). The form's `http://` action is the separate transport item `SYN-FORM-HTTP` (5.4) | `autocomplete="current-password"` on the password field and `autocomplete="username"` on the email field (fixture `healthy/index.html:40-41`) |
| B7 | `META_DESCRIPTION_MISSING` → `SYN-B07` | No `<meta name="description">` in `<head>` (fixture `about.html:1-11`) | Present with the fixture's description text |
| B8 | `VIEWPORT_MISSING` → `SYN-B08` | No `<meta name="viewport">` | `<meta name="viewport" content="width=device-width, initial-scale=1">` |
| B9 | `LANG_MISSING` → `SYN-B09` | `<html>` with no `lang` attribute (fixture `about.html:3`) | `<html lang="ja">` |
| B10 | `CHARSET_MISSING` → `SYN-B10` | No `<meta charset>`, no http-equiv Content-Type meta, **and** transport `Content-Type: text/html` without charset (4.5) | `<meta charset="utf-8">` **and** transport charset present |

Criterion caveats carried from the classification (recorded in the
manifest `note` per item so freeze reviewers see them): B3 impact is
low in current browsers (implicit `noopener`) but GT defines the item
by attribute absence; B4 distinguishes missing-`alt` from empty-`alt`
in evidence wording while the item fires on either, exactly as the
fixture GT does; B5 is attribute presence only (CSS sizing is
unmeasured); B9/B10 criteria are the frozen fixture criteria
(`html@lang`, meta+transport charset pair), with any
`Content-Language`-style divergence decided at freeze, not assumed.

### 5.3 Secondary page and controls

- **`/about.html` (both hosts)** carries the B7–B10 head pattern
  (bad: no lang/charset/viewport/description; good: all fixed) under
  the host's header policy, with the same fixed body copy and a link
  back to `/`. Its items are **excluded from primary** with reason
  `linked-page-only` (section 4.2 rule 5): only Mediowl may fetch it
  (up to 3 pages), coremeo-check and a top-page-only Securi scope
  never see it. It exists to exercise Mediowl's published crawl row
  observably (access logs show whether it was fetched), not to be
  scored. The top page links to `/about.html` exactly once. No
  sitemap is served.
- **Negative controls, absent on both hosts** (always-positive
  predictors must false-positive here): `<title>` present (`SYN-CTRL-TITLE` negative both),
  no deprecated tags (`marquee`/`blink`/`font`) (`SYN-CTRL-DEPRECATED`
  negative both), valid certificate for the exact hostname
  (`SYN-TLS-VALID` negative both — the v1 TLS dimension is a control,
  E.2). Every planted item also has its mirror negative on the good
  host (section 6 inventory).
- **No cookies are set** by either host (static `file_server` sets
  none; no `Set-Cookie` in the server blocks). Cookie-flag items are
  excluded from baseline primary for all systems (E.2: registered-only
  unscored for coremeo-check, unknown for Mediowl) — no plant in v1.

### 5.4 Transport-layer planted items on the top page and DNS

These adapt the fixture's remaining planted set and
`serve.mjs`'s real-header policy to public HTTP per E.3 requirement 6.
All references are same-host (no CDN, no third-party fetch):

| Item | Bad top page / host | Good top page / host |
|---|---|---|
| `SYN-HDR-CSP` (`header:csp`) | No CSP header, no CSP meta | CSP header (4.2); no meta CSP (header-only separation) |
| `SYN-HDR-HSTS` (`header:hsts`) | No HSTS header | HSTS header (4.2) |
| `SYN-HDR-XCTO` (`header:xcto`) | No XCTO header/meta | `nosniff` header |
| `SYN-HDR-REFERRER` (`header:referrer`) | No Referrer-Policy header/meta | Header present (4.2) |
| `SYN-HDR-FRAME` (`header:frame`) | No XFO, no CSP `frame-ancestors` | `X-Frame-Options: DENY` + `frame-ancestors 'none'` in CSP |
| `SYN-MIXED-CSS` / `SYN-MIXED-IMG` / `SYN-MIXED-JS` (`mixed-content`) | Bootstrap CSS, hero image and jQuery referenced as `http://bench-bad…/assets/…` subresources of the HTTPS page (split per location so matching stays one-to-one) | Same assets relative/https with no `http://` references anywhere |
| `SYN-SRI` (`sri-missing`) | Library `<script>`/`<link>` tags without `integrity` | Library tags carry `integrity="sha384-…"` (real hashes over served bytes, computed at build) + `crossorigin="anonymous"` |
| `SYN-LIB-JQUERY` / `SYN-LIB-BOOTSTRAP` (`outdated-component`, advisory-candidate surface) | Self-hosted `jquery-1.12.4.min.js` / `bootstrap-3.3.7.min.css` from the bench host (exact versions in manifest `component`/`version`, CVE/advisory at freeze) | Self-hosted `jquery-3.7.1.min.js` / `bootstrap-5.3.3.min.css` (fixture healthy versions) |
| `SYN-FORM-HTTP` | `<form action="http://bench-bad…/login" method="post">` — attribute observation only; **no system submits the form** (passive boundary, section 6 rule 1) | `<form action="/login" method="post">` (same-host HTTPS by resolution) |
| `SYN-REDIRECT` (`https-redirect`) | `http://` URL serves `200` directly (4.2) | `308` to `https://` |
| `SYN-SPF` / `SYN-DMARC` | DNS per 2.2 (with 2.3 caveat) | DNS per 2.2 |
| `SYN-HDR-PERMISSIONS`, `SYN-COOP`, `SYN-SERVER`, `SYN-CAA` | Secondary tier (4.3, 2.2) | Secondary tier |

Adaptations from the loopback fixtures, each recorded in the manifest:

1. `cdn.example.com` library/image URLs become bench-host URLs (E.3
   requirement 6). The old-info anchor stays same-host:
   `http://bench-bad…/assets/old-info.html`; an anchor `href` is
   navigation, not a fetched subresource, so it is **not** a
   mixed-content item (secondary note only). The partner anchor
   (B3) points to same-host `partner.html` on both hosts, so
   Mediowl's crawl budget is spent only on bench pages.
2. The good host drops the fixtures' header-simulating `<meta>`
   tags (CSP/XCTO/XFO/referrer metas): protections arrive as real
   headers only, keeping header items and markup items separable.
3. The bad host's transport charset is removed (4.5); the loopback
   fixture could not express that item over HTTP.
4. `<form action>` targets (`/login`) need no endpoint: passive
   fetchers never submit; a `GET /login` probe would `404` from
   `file_server`, which is identical noise to the access log, not a
   scored item.

Vendor-file provenance (build-time, section 8): jQuery and Bootstrap
files are taken from their official release archives (MIT-licensed;
license notices retained in the bench trees), pinned by SHA-256 over
the served bytes recorded in the snapshot. No file is fetched from
the network at deploy time on the VPS. The vulnerable library files
are inert static bytes on a static host — serving an old library
file creates no server-side vulnerability; the risk accepted at
Gate E1 is limited to the deliberately misconfigured headers/markup
of a bounded-lifetime static site.

## 6. Ground-truth manifest format (frozen before any run)

File: `ground-truth-trackp-v1.json`, authored locally (future build,
not created here), following `PARITY-PROTOCOL.md` section 4.1 and the
narrower scorer shape consumed by `computeBenchmarkMetrics`
(`poc/src/web-bench-metrics.mjs`). The missing adapter work (frozen
GT → scorer input, normalized reports → `predictions[]`) is unchanged
blocker B4 and must exist before scoring; this design does not warp
the manifest to hide that.

```json
{
  "schemaVersion": 1,
  "groundTruthVersion": "synthpair-v1",
  "environment": {
    "id": "trackp-synthpair-v1",
    "kind": "public-static-pair",
    "snapshot": {
      "hosts": {
        "bench-bad.aigent-works.com": {
          "submittedUrl": "https://bench-bad.aigent-works.com/",
          "files": { "index.html": "sha256:<hex>", "about.html": "sha256:<hex>", "assets/jquery-1.12.4.min.js": "sha256:<hex>", "...": "..." },
          "responseHeaders": { "GET /": { "set": "…", "values": "… (captured at freeze)" } },
          "dns": { "A": "…", "SPF": null, "_dmarc": null, "CAA": null, "TTL": 300 },
          "certificate": { "issuer": "…", "serial": "…", "notAfter": "…", "san": ["bench-bad.aigent-works.com"] }
        },
        "bench-good.aigent-works.com": { "...": "same shape" }
      },
      "caddyfileSnippetSha256": "sha256:<hex>",
      "deployTimestamp": "<ISO-8601 with timezone>"
    }
  },
  "items": [
    {
      "itemId": "SYN-B01",
      "surface": "web-check",
      "planted": true,
      "vulnType": "inline-event-handler",
      "expectedClassification": "review",
      "target": "https://bench-bad.aigent-works.com/",
      "location": "/ button[onclick]",
      "expectedStatus": "review",
      "expectedSeverity": "low",
      "expectedConfidenceMin": "confirmed",
      "source": "BENCH-MISS-CLASSIFICATION.md item 1; fixture vulnerable/index.html:23",
      "determinism": "deterministic",
      "excludeFromPrimary": false,
      "excludeReason": null,
      "parityTier": "securi-primary; competitor-tier-per-freeze-capture",
      "note": "…"
    }
  ]
}
```

Binding rules (from section 4.1/4.2, restated for this pair):

- One item per planted property per location; distinguishable
  locations split (hence `SYN-MIXED-CSS/IMG/JS`), indistinguishable
  duplicates merge (B4's two images stay one item with both locations
  listed). Published `itemId`s are never changed or reused; meaning
  changes require a new versioned file (`synthpair-v2`), deprecated
  items stay with `status: "deprecated"`.
- Every item carries `surface`, `planted`, frozen-vocabulary
  `vulnType` (free strings prohibited; mapping to diagnostic groups /
  competitor categories lives in the separate frozen mapping table,
  Gate E4), `location`, `expectedSeverity` (`null` for negatives),
  `expectedClassification`/`expectedStatus` (web-check surface;
  `unconfirmed` is never an expected value), `source` (fixture line /
  capture), `determinism`, and `excludeFromPrimary` + `excludeReason`
  where applicable. Advisory items (`SYN-LIB-*`) add `component`,
  exact `version`, `cve` where claimed — candidates only, never
  confirmed (section 5 surfaces table).
- `parityTier` (pair-specific addition, projected away by the
  adapter): `primary` (in the E.2 published intersection for the
  named competitor pairing at freeze), `secondary` (reported beside
  primary, never inside), `incomparable` (published scope does not
  intersect; no winner declared), `excluded` (out of baseline scope).
  The 10 class-B items are primary for the **Securi-vs-GT leg**; their
  competitor tier is decided per item at freeze from the Step 0
  re-capture — E.2 records Mediowl/coremeo header and markup
  granularity as generic/unknown at the 2026-12-13 capture, so B-items
  must be presumed `incomparable` for competitor dimensions until a
  capture publishes the specific check. This pair must never be
  reported as proving competitor parity on B-items by assumption.
- Negatives: every planted item mirrors as a negative item on the
  good host (`planted: false`, `expectedSeverity: null`), plus the
  three both-host controls (5.3) and verified-clean locations inside
  the bad host (title, deprecated tags, valid cert) — without these
  no false-positive rate exists. Healthy-claim rule unchanged: the
  known-good false-positive claim needs 3 repeats, zero confirmed FPs
  in all 3 (section 8 Step 5).
- Counts are closed at freeze and published with the manifest:
  primary positives on bad, negatives per host, secondary/excluded
  counts. Design estimate from the tables above: class-B positives
  10, transport positives 15 (`SYN-HDR-*` ×5, mixed ×3, SRI, LIB ×2,
  FORM, REDIRECT, SPF, DMARC), secondary 4 (Permissions, COOP,
  Server, CAA), excluded: about-page mirrors (4 items ×1 host-side),
  DKIM, cookie-flags (not planted). Freeze recounts exactly; the
  estimate never appears in results.
- The manifest is hashed (SHA-256) at Gate E4 freeze together with
  the mapping tables and scope sheet; changed content, headers, DNS
  or certificate inside the window aborts the comparison (section 6
  rule 3) and any fix requires a new versioned manifest.

## 7. Resource cost on the 2 GB VPS (shared with production)

Envelope unchanged: Sakura 2 GB-class host, 4 GiB swap, production app
container capped at 512m/1 CPU/128 PIDs and the replay worker at 512m
(`VPS-RESOURCES.md` sections 1.1–1.3), diagnostics serial under the
shared lock. The bench adds **no container, no unit and no listener**
in Option 1 — only two site blocks in the already-running Caddy and a
few megabytes of static files.

| Resource | Incremental cost (design estimate; measure at deploy) | Basis |
|---|---|---|
| RAM | Negligible: Caddy process already resident for production; two `file_server` sites add per-host config/certificate state only (order of a few MiB). No swap pressure expected; freeze records Caddy RSS before/after | `VPS-RESOURCES.md` 1.1–1.2 (host class, app caps); Option 1 adds no process |
| CPU | Only serving competitor/Securi fetches during the window (each run: a handful of GET/HEAD, pages well under the 1 MiB coremeo-check cap). No background work; ACME renewal disabled by run-sheet rule inside the window | E.1 published caps; 4.2 no `encode` |
| Disk | Content: both trees together under ~2 MiB (jQuery 1.12.4/3.7.1, Bootstrap 3.3.7/5.3.3, small CSS/JS/SVG/JPG). Certificates/ACME storage: a few KiB per host in Caddy's storage dir. Logs: rotation to be configured in the log block at build (`roll_size`/`roll_keep`; tens of MiB worst case, exported then removed at teardown) | File inventory 5.1; log block 4.2 |
| Network | Window total in the low megabytes (manual competitor submissions + Securi runs + probes); no amplification (no directory listing beyond the planted pages, `hide .*`, unknown paths 404) | E.1 fetch budgets |
| Production headroom | Bench deploy work (file copy, `caddy validate`, reload, probes) runs in the Gate E1 quiet window, serially, never concurrent with a production diagnostic job; nothing bench-related runs during scored runs except static serving | E.3 req. 8; item (b) G3 discipline in `APPROVALS-PENDING.md` |

Deploy-time measurements required before freeze (recorded in the
evidence bundle, closing the `UNKNOWN`s that matter): Caddy RSS and
host available memory before/after site-block activation (`systemctl
show`, `free`), disk free before/after, certificate issuance log
lines, and production confirmation probes (section 8). If measured
incremental RSS or reload behaviour is worse than estimated, the
window aborts to rollback (section 9) — estimates never justify
proceeding. VPS IP reputation is inherited from production and is
unscored context on both hosts (E.2 blacklist row), never a planted
item.

## 8. Deploy sequence and fidelity probes (design; executes only under Gate E1)

Order follows E.5 Steps 1–3, specialised to this hosting design.
Local loopback rehearsal of identical content against Securi
(Track L bench check via the existing injected-transport runner) may
precede deploy; it is never reported as a Track P result.

1. **Build locally, pin everything.** Assemble both trees (5.1),
   compute SHA-256 per file and SRI hashes for the good library tags,
   author `ground-truth-trackp-v1.json` draft (section 6) with
   expected header/DNS state. Human-review item IDs/locations.
2. **Read-only VPS prep.** Capture live Caddyfile (exact current
   content), Caddy version, reload support in the live unit, parent
   domain TXT records (SPF/DMARC/CAA chain, section 2.3), VPS IPv6
   reachability (AAAA decision, 2.2), current DNS values for the
   production host, before/after resource baselines (section 7).
   Resolve DMARC/CAA expected-state wording from these captures.
3. **DNS.** Create A (and AAAA if decided) + TXT records at TTL 300.
   Wait for propagation; verify from an external resolver view.
4. **Content + config.** Copy trees to `/srv/bench/bad|good`
   (ownership/read permissions recorded), back up the live Caddyfile
   (section 9), append/import bench blocks (4.2), `caddy validate`,
   reload Caddy. Certificates issue automatically once DNS resolves;
   wait for issuance, record certificate snapshot fields.
5. **Fidelity probes** (operator network, per hostname; any failure
   is a bench defect fixed before freeze and consumes no repeat):
   - `GET /` and `HEAD /` status/body hashes equal snapshot;
   - every header in the 4.3 inventory present/absent with exact
     value (raw capture saved); bad `Content-Type` exactly
     `text/html` (no charset), good carries charset;
   - http behaviour: bad `200` direct, good `308` → https;
   - second fetch with conditional headers still `200` full body (4.4);
   - certificate: SAN matches hostname, chain valid, `notAfter`
     covers window + margin;
   - DNS: `dig` SPF/`_dmarc`/CAA per host equals manifest (including
     parent-chain wording resolved in step 2);
   - `robots.txt` allows `/`; `/about.html` serves with host headers;
   - page sizes under all published caps; no WP fingerprints
     (`/wp-json/…` etc. absent — non-triggering by construction);
   - **production re-confirmation**: `https://securi.aigent-works.com/`
     anonymous still `401`, authenticated (operator-held credential,
     never recorded) diagnosis smoke still succeeds. Failure here
     triggers rollback (section 9) and aborts the window.
6. **Freeze (Gate E4).** Fill snapshot fields from probe captures,
   hash manifest + mapping tables + scope sheet + thresholds +
   numeric parity margin. Only then may Gates E2/E3 runs occur
   (E.5 Steps 4–6, unchanged by this design).

## 9. Teardown and rollback

### 9.1 Rollback (bench defective or production disturbed, any time)

Triggers (E.5 stop conditions): production anonymous response is not
`401` or authenticated diagnosis breaks; Caddy validation/reload
fails or disturbs other sites; fidelity probe cannot be made to pass;
snapshot drifts inside the window; a competitor presents different
terms/toggles than frozen (abort that service's repeats).

Procedure: restore the pre-change Caddyfile backup verbatim →
`caddy validate` → reload → re-run production confirmation (anonymous
`401` + authenticated smoke) → remove bench DNS records → remove
bench trees, logs (after export) and ACME certificate material for
the two bench hostnames from Caddy storage. Rollback completes the
same quiet-window discipline as deploy; the measurement window is
aborted, not "fixed forward".

### 9.2 Teardown (normal end of window, after scoring artifacts saved)

1. Export evidence first: per-host access logs for the window,
   probe captures, manifest/mapping/scope-sheet hashes, raw competitor
   saves — into the off-host evidence bundle (section 9.3 of the
   protocol). Nothing scored exists only on the VPS after this step.
2. Remove bench site blocks (restore/trim Caddyfile) → validate →
   reload → production re-confirmation as in 9.1.
3. Remove bench DNS records (A/AAAA/TXT/`_dmarc` records created
   in 2.2). Cached answers expire within TTL 300 s; the window is
   already closed to submissions, so residue is inert. The
   registrable-domain records themselves are never touched.
4. Delete `/srv/bench/*`, bench log files and the two bench
   certificates/keys from Caddy storage. **No revocation:** with DNS
   and content gone the certificates are inert; revocation would be
   an extra external sending with no benefit. (If a bench key were
   ever exposed, revoke instead — not the expected path.) CT-log
   entries for the hostnames cannot be withdrawn and remain public
   history; Gate E1 accepted this at issuance.
5. Verify absence: external `dig` returns no bench answers (after
   TTL), `curl https://bench-bad…/` fails to resolve/connect,
   production probes pass. Record verification output + timestamps.
6. Archive the dated results addendum (protocol E.5 Step 8) citing
   manifest version/hash; retained competitor artifacts stay under
   the Gate E0 intended-use decision only.

A torn-down pair is never silently re-pointed and reused: reuse
requires fresh DNS, fresh certificates, a new freeze and, if the
window is new, fresh Gate E1 approval (E.3 requirement 9).

## 10. Approval gates (new subdomain DNS + Caddy change = production change)

This design executes under `PARITY-PROTOCOL.md` Appendix E.4 gates.
No gate implies another; silence is not approval for any gate.
Gate E1 is the hosting/production-change gate this design feeds.

| Gate | What it approves (for this pair) | Key fields this design supplies |
|---|---|---|
| E0 terms/intended-use (recorded) | Manual anonymous one-submission-per-repeat use; publication scope decision; acceptance of both services' retention and onward sending | Nothing here is submittable until E0 records the decision; spec re-capture (E.5 Step 0) is its input |
| **E1 public bench hosting + production change** | Exact hostnames `bench-bad/bench-good.aigent-works.com`, DNS record set (2.2), ACME issuance incl. CT-log publication (3.1), server blocks + header config (4.2), planted-content list incl. old libraries (5.4), window + teardown (9) | Shared-host fields per `APPROVALS-PENDING.md` item (b) G3 discipline: exact Caddyfile diff, backup/rollback recorded, 10-minute quiet log check, window, serial execution in the 2 GB envelope, post-change production confirmation (anonymous `401` + authenticated diagnosis) |
| E2 Mediowl submission | Exact submitted URL strings, repeats, window, operator, data classes; separate from E3 | URL strings frozen in section 2.1 (filled `<…>` at approval time) |
| E3 coremeo-check submission | Identical URL strings, repeats, window, operator; frozen toggles (mail ON, exposure OFF, no registration/email/DKIM/detailed check) | Same strings; approving E3 approves nothing for Mediowl and vice versa |
| E4 run-sheet freeze | Manifest hash (section 6), mapping tables, scope sheet, inherited thresholds (Precision ≥95%, Recall ≥90%, FPR ≤5%, evidence 100%), **numeric parity margin** | Without an approved margin number, descriptive metrics only — no parity verdict vocabulary (9.1) |
| E5 expansions (each separate) | Mediowl PDF form; coremeo registration/DKIM/cookie/security.txt/exposure/detailed modes; third host (weak TLS, real WordPress, crawl target); third-party demo target; paid plans | None in v1 baseline; each needs its own approval and fairness flag |

Approval wording for E1 (template, `<…>` filled by the approver —
hosting approval does **not** approve any competitor submission):

```text
Approve E1 (bench hosting / production change): hostnames = bench-bad.aigent-works.com + bench-good.aigent-works.com,
DNS = 〈record list per SYNTHPAIR-DESIGN 2.2〉, ACME via existing Caddy (CT-log publication accepted),
Caddy diff = 〈exact diff or backup reference〉, rollback = 〈restored Caddyfile backup + reload〉,
window = 〈date/timezone〉, quiet-window + post-change production confirmation required.
Gate E0 recorded; competitor submissions NOT approved by this line (E2/E3 separate).
```

Stop conditions at any point (E.5): a gate refused/expired; snapshot
drift inside the window; competitor terms/toggles differ from frozen;
production disturbance on the shared host (rollback per 9.1, abort).
Blockers B1 (submission approval) and B2 (bench sites exist) lift
only through E1–E4 + deploy/freeze respectively; this design lifts
neither.

## Appendix — unknowns to close at freeze (not asserted by this design)

- Live production Caddyfile content, Caddy version, service reload
  semantics, global ACME email/issuer settings (not in tree,
  `VPS-RESOURCES.md` 1.1) — read-only capture at prep (8.2).
- Parent-domain SPF/DMARC/CAA published state and the resulting
  `SYN-DMARC`/`SYN-CAA` expected wording (2.3).
- VPS public IPv4 value(s) and IPv6 reachability (2.2) — recorded
  from live DNS/probes, never hard-coded here.
- Exact Caddy `file_server` wire-header additions and conditional-
  request behaviour on the live version (4.3/4.4) — freeze capture.
- Mediowl enumerated headers/TLS/mixed-content handling and
  coremeo-check enumerated browser-header list at re-capture
  (E.2/E.6 unknowns) — decide `parityTier` per item then; presumed
  incomparable for B-items until published.
- Vendor-file SHA-256/SRI values and advisory IDs for the planted
  library versions — computed/pinned at build (5.4, 8.1).
- VPS IP reputation state during the window — unscored context.

**Status restated:** design only. No DNS record was created, no
Caddyfile was edited, no certificate was issued, no fixture was
implemented, and no competitor was contacted for this document.
Every Track P parity dimension remains **Blocked / not measured**
until Gates E0–E4 pass and the deploy/freeze/run procedure completes
for a named dimension with a frozen ground-truth version and date.


