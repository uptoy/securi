# PARITY-SUBMISSION-CHECKLIST — manual submission runbook for Track P (prep only)

- Status: **PREP ONLY. No competitor submission was made, no DNS was
  created, no Caddyfile was changed, nothing was deployed, and no
  external request was made to write this file.** Every step below is
  for the user (human operator) to execute later, in order, only
  after its gate is approved in writing.
- Authority: `PARITY-PROTOCOL.md` §6 (identical scope), §8 (gated
  measurement procedure), §9 (verdicts and evidence bundle), Appendix E
  (E.0–E.6 runbook, dated 2026-12-13); `SYNTHPAIR-DESIGN.md` (hosting
  design, §§2–10); `BENCHMARK.md` header note (current denominators)
  and §§9–19 (history); `APPROVALS-PENDING.md` item (g) and
  `APPROVAL-DECISION-SHEET.md` row (g) (recommendation: 保留 / hold
  until terms check and freeze are done).
- Sources read for this checklist: the three files above, plus the
  local ground-truth files pinned in §1. Competitor entry points are
  written as in those sources — `https://[競合A]/` (Mediowl) and
  `https://[競合B]/security-check/` (coremeo-check) — because the
  sources redact them. Fill the real addresses in at Step 0 from the
  captured pages; do not guess them.
- Date of evidence base: 2026-12-13. Hashes in §1 were computed
  locally for this checklist. **Re-hash at freeze time. If a hash
  differs, stop and re-freeze — do not submit against a stale pin.**

## Approval legend (every step carries one tag)

| Tag | Meaning |
|---|---|
| `[LOCAL]` | Local file read / local run only. No external sending. Still record output in the bundle. |
| `[E0]` | Gate E0 — terms and intended-use decision, owner-signed (Appendix E.4). Blocks E2/E3. |
| `[E1-PRODUCTION]` | Gate E1 — bench hosting on the shared Sakura VPS. **Separate production change**: new DNS subdomains + production Caddyfile edit + ACME issuance. Approves no competitor submission. |
| `[E2]` | Gate E2 — Mediowl submission approval (separate from E3). |
| `[E3]` | Gate E3 — coremeo-check submission approval (separate from E2). |
| `[E4]` | Gate E4 — run-sheet freeze (ground truth + mappings + scope sheet + thresholds + numeric parity margin), before any system runs. |
| `[E5]` | Gate E5 — optional expansion. Each expansion is its own approval. Nothing in the baseline needs E5. |
| `STOP` | Stop condition (Appendix E.5). Abort that service's repeats; do not retry into success. |

Silence is not approval for any gate. Approving one gate approves no
other gate. Approving E1 (hosting) approves no submission. Approving
E2 approves nothing for coremeo-check, and vice versa.

## 0. Verdict and blockers today

**Competitor parity is UNPROVEN. Comparison NOT YET EXECUTED.**
Every Track P parity dimension remains **Blocked / not measured**
(`PARITY-PROTOCOL.md` §9.1, Appendices C–E). This checklist changes
no verdict; it makes the remaining steps executable by hand.

| # | Blocker | State today | Unblocks when |
|---|---|---|---|
| B1 | No competitor submission approved or performed (Mediowl, coremeo-check) | Approval (g) = 保留 / hold. No report artifact exists in the workspace | Gates E0 + E2 (Mediowl) and E0 + E3 (coremeo-check), each separately |
| B2 | Track P bench sites do not exist | Recommended hostnames exist only on paper (`SYNTHPAIR-DESIGN.md` §2.1). `ground-truth-trackp-v1.json` does not exist in the tree | Gate E1 deploy + fidelity probes, then Gate E4 freeze (§§3–4 below) |
| B4 (Track P part) | No Track P report→prediction adapter | A Juice Shop adapter and two synthetic adapters exist (§1.3); none converts a Mediowl/coremeo report or a public-HTTPS Securi report for the synthpair into `predictions[]` | Adapter built and tested before scoring (§9). Hand-mapping into the §9 template is the interim path; headline numbers must still come from `computeBenchmarkMetrics` |
| B9 | Competitor internals unpublished | Enumerated header lists, severity scales, Mediowl TLS/mixed-content handling are `unknown` at the 2026-12-13 capture (Appendix E.2/E.6) | Step 0 re-capture (§2). Still-unpublished dimensions stay `incomparable`, never guessed |
| E4-margin | Numeric parity margin not yet chosen | Protocol §9.2(3) deliberately leaves the number open. Without an approved number: descriptive metrics only, no parity verdict vocabulary | Gate E4 fills the number (§4) |
| E1-unknowns | Live VPS facts not in tree | Live Caddyfile, Caddy version/reload semantics, parent-domain SPF/DMARC/CAA state, VPS IPv6 reachability (`SYNTHPAIR-DESIGN.md` Appendix) | Read-only prep inside §3, step 3.2, before any edit |

Not blockers for Track P, and never to be merged into Track P:
Juice Shop / WebGoat / DVWA on loopback are Track L (Securi-only).
Loopback targets cannot be submitted to competitors (they fetch from
their own networks; coremeo-check uses ports 80/443 only). The
`juice-v1` freeze in §1.1 is a Securi regression baseline only.

## 1. Freeze the Securi baselines first `[LOCAL]` (no gate, no external sending)

Do this before the measurement window opens. Freezing means:
record the exact file, its SHA-256, its version string, and its item
counts in the evidence bundle (§10), and do not edit the file
afterwards. Published `itemId`s are never changed or reused; a
meaning change needs a new versioned file (`PARITY-PROTOCOL.md` §4.1).

### 1.1 Juice Shop ground truth — `juice-v1` (Track L only; never submitted)

| Field | Frozen value (re-verify at freeze) |
|---|---|
| File | `poc/tools/bench-synth/juice-ground-truth.json` |
| `groundTruthVersion` | `juice-v1` |
| `freezeStatus` | `FROZEN as juice-v1 on 2026-12-13…` (full text in file header) |
| SHA-256 at checklist time | `e945ef939906e8ca00dae2bf38ed8bda0827d58d7aed93cfeaf6d6cd864d6cb2` |
| Items | 122 total = 118 challenge items + 4 negative controls; **5 primary**, 117 `excludeFromPrimary` (113 `not-passive-detectable`, 4 negative controls) |
| Environment snapshot | OWASP Juice Shop 20.5.0, source commit `9fdb1f8`; target `http://127.0.0.1:3000/` | secretscan:allow
| Adapter | `poc/tools/bench-synth/juice-adapter.mjs` — project via `toScorerGroundTruth` / `scoreRun`. **Never feed this file directly to the scorer** (file header says so) |

The 5 primary items (the only denominator for juice scoring):

| itemId | vulnType (file vocabulary) | target | expectedSeverity | expectedConfidenceMin | surface |
|---|---|---|---|---|---|
| `JS-CSP-001` | `missing-csp` | `/` | medium | confirmed | `web-check` |
| `JS-CORS-001` | `cors-wildcard` | `/` | medium | candidate | `finding` |
| `JS-DIRLIST-001` | `directory-listing` | `/ftp/legal.md` | low | candidate | `finding` |
| `JS-VULNCOMP-004` | `known-vulnerable-component` | `/.well-known/security.txt` | medium | candidate | `advisory-candidate` |
| `JS-CREDS-001` | `exposed-credentials` | `/` | high | candidate | `finding` |

Live-confirmation record in the file header: all 5 primary positives
live-confirmed 2026-12-13 (`JUICE-GT-VERIFY.md`); live scoring at
corrected confidence = TP-main 1, candidate-exact 4, FP-main 0,
FN-main 4. **Warning:** `BENCHMARK.md` §§9–15 were written against
`juice-v1-draft` (e.g. `JS-CORS-001` as confirmed in §10 primitives).
Those tables are history. The frozen file above is the current
authority; the draft-era numbers must not be quoted as `juice-v1`.

Freeze steps `[LOCAL]`:

- [ ] `shasum -a 256 poc/tools/bench-synth/juice-ground-truth.json`
      and confirm it equals the pin above (or record the new hash and
      the reason it changed, before anything runs).
- [ ] Confirm `groundTruthVersion` = `juice-v1` and primary count = 5
      with a local read (e.g. `python3 -m json.tool … | grep …` or a
      short local script). Record the output.
- [ ] Record the adapter pin: `poc/tools/bench-synth/juice-adapter.mjs`
      SHA-256 at checklist time
      `0efa418ee2d629f167f64028908c63a989cc39722a0df56b6e4ba8f04e2b28ee`.
- [ ] Write one line in the bundle: “`juice-v1` is Track L. It is
      never submitted to Mediowl or coremeo-check and never merged
      into Track P tables.”

### 1.2 Synthetic ground truth — HTML n=63 (current, AK72 re-pin 2026-12-14), assets n=70 `[LOCAL]`

| Field | Frozen value (re-verify at freeze) |
|---|---|
| HTML file | `poc/tools/bench-synth/ground-truth.json` (`version: 1`) |
| HTML SHA-256 at checklist time | `4ceaf2c9840f082dc673655289c77641a1cfb063d2b57aef21b769804c93f2b6` (raw-file `sha256` via `shasum -a 256`, re-verified 2026-12-14; prior pin `ac3b3d0f3fffa0d341071b36ab57c7256230615f96845b1ae7faa39a984bbf86` was the n=42 file on `main` `a10c9026`, superseded by the documented Z5 expansion in `BENCHMARK.md` §20) |
| HTML counts (current) | **n=63: 18 present / 45 absent.** Healthy: 0 present / 20 absent. Vulnerable: 18 present / 25 absent |
| Asset file | `poc/tools/bench-synth/ground-truth-assets.json` |
| Asset SHA-256 at checklist time | `5a33d1f7c7e6fa28df9a79db59c92cdaf78ddc9143f277f6dd00c1b233c46e72` |
| Asset counts | n=70: vuln-assets 22 present / 18 absent; healthy-assets 3 present / 27 absent |

Current runner numbers inherited from the `BENCHMARK.md` header note
(n=42; the n=40/n=41 figures deeper in that file are superseded
history and must not be quoted as current). AK72 (2026-12-14): the
rows below are the recorded n=42 results and are **superseded** for
the n=63 file — local re-runs on 2026-12-14 gave loopback
TP=18 FP=0 FN=0 TN=45, `run.mjs` TP=18 FP=5 FN=0 TN=40 (exit 1), and
production TP=12 FP=1 FN=6 TN=44. Re-freeze runner rows before any
parity window; do not quote the n=42 rows as current:

| Runner (local, no network) | Current result |
|---|---|
| `node poc/tools/bench-synth/run-loopback.mjs` | TP=18 FP=0 FN=0, TN=24, P/R/F1 = 1.000 |
| `node poc/tools/bench-synth/run.mjs` (built-in fallback analyzer) | TP=18 FP=0 FN=0, TN=24, P/R/F1 = 1.000 |
| `node poc/tools/bench-synth/run-production.mjs` (`inspectPublicHtml`-only dump) | Full TP=12 FP=1 FN=6 (TN=23); mappable subset TP=12 FP=1 FN=0, P=0.923, R=1.000 |

The production-runner FP=1 and FN=6 are explained in the header note
(headerless-dump charset divergence; six `NOT_APPLICABLE`
header/resource IDs with no dump counterpart). Record that
explanation with the freeze; do not “fix” the runner to make the
numbers prettier before a parity window.

Freeze steps `[LOCAL]`:

- [ ] Re-hash both files; compare with the pins above.
- [ ] Re-run the three commands above locally; save raw output +
      exit codes to the bundle. Exit 0 = bench completed (misses are
      results, not failures). If counts differ from the table, stop:
      the baseline moved; record why before proceeding.
- [ ] Note in the bundle which series is which. Never merge the
      fallback, loopback, and production tables (§9.4 non-proof list).
- [ ] `CHARSET_MISSING` criterion is the amended WHATWG-order one
      (BOM, meta, or `Content-Type` header — any one source satisfies
      it), per the file `description` and `BENCH-MISS-CLASSIFICATION.md`
      addenda. The synthpair item `SYN-B10` (§3.4) uses the stricter
      pair criterion (transport **and** meta absent). Record both
      wordings; they are different items in different files.

### 1.3 Scorer pin `[LOCAL]`

- [ ] Record `poc/src/web-bench-metrics.mjs` SHA-256 (at checklist
      time `fe9e81cdab4800e85412b4cd6010c733edfb5ba33847d373d2bb64d16431f5df`)
      and confirm `node --test poc/test/web-bench-metrics.test.mjs`
      passes 12/12 locally. Save output. This proves scorer
      correctness only — no target is wired to it yet (blocker B4,
      Track P part).
- [ ] Record the scorer version/hash again at scoring time (§9).
      Headline numbers for every system must come from this one
      function on the one frozen ground truth. Manual spreadsheet
      scoring is prohibited for headline numbers (§7).

## 2. Step 0 — re-capture competitor published specs `[E0]` (reading only)

Manual browser reading of public pages only. **No submission, no
account creation, no probing of any target in this step.** This is
the only competitor-facing activity allowed before Gates E2/E3.

- [ ] Re-open the seven captured pages (Appendix E head):
  Mediowl service page + FAQ, Mediowl terms (dated 2026-11-09 at last
  capture), Mediowl privacy; coremeo-check service page, methodology
  page, coremeo terms (final revision 2026-10-21 at last capture),
  coremeo privacy (§9 is coremeo-specific). Fill in the real
  `https://[競合A]/…` and `https://[競合B]/…` addresses from these
  captures in your bundle copy of this checklist.
- [ ] For each page record: capture date/time with timezone, terms
      revision date shown, and every change from `PARITY-PROTOCOL.md`
      E.1/E.2 (fetch behaviour, toggles, consent text, retention,
      prohibited behaviour, enumerated checks).
- [ ] Specifically resolve or carry as `unknown` (E.6): Mediowl
      enumerated header list, severity scale, TLS and mixed-content
      handling, cookie/`security.txt` handling, rate limits behind
      Turnstile; coremeo-check enumerated browser-header list,
      anonymous DKIM behaviour, onward AI/database sending, and the
      “最大8項目” vs six-weighted-fields discrepancy.
- [ ] Save the captures (browser save / PDF of page / screenshot —
      by hand) into the evidence bundle (§10). A material scope
      change (new fetch behaviour, new toggle, new retention)
      returns the plan to Gate E0 before freeze. `STOP` if terms now
      forbid the intended manual anonymous use.
- [ ] Record the decision inputs for Gate E0 (§12 signature block):
  (a) manual, anonymous, one-submission-per-repeat, no registration,
  no email form, no fake identity, no automated access to either UI;
  (b) intended use / publication scope — internal measurement vs
  public or marketing use (Mediowl Art. 5(5) forbids misleading
  publication; Art. 9(2) covers internal necessary-scope use);
  (c) acceptance of both retentions and onward sendings stated in E.1
  (Mediowl: 3-hour no-form result, 30-day URL log, software/version
  and mail settings sent internally to Bedrock/OSV/NVD; coremeo-check:
  1-year anonymous record + 1-year consent log with salted IP hash).
  This is a recorded owner interpretation, not legal advice.

Terms facts that bind every later step (from the E.1 captures —
re-confirm at Step 0, do not rely on this summary alone):

- Both services: target must be a site the submitter manages or is
  administrator-authorised to diagnose. Third-party sites are refused
  (Mediowl Art. 4(1)/5(1); coremeo-check Art. 6/7(2)).
- Both prohibit programmatic diagnosis: Mediowl Art. 5(3) (“running
  diagnoses automatically or in large volume by program”);
  coremeo-check Art. 7(5)–(6) (bot/automation unauthorised access,
  large-volume diagnosis, excessive load). **All competitor
  submissions in §§6–7 are therefore manual, one at a time, in a
  normal browser. No scripts, no UI scraping, no retry loops.**
- Mediowl detailed PDF needs a real company name + email (Art. 3(2));
  inventing them violates Art. 5(6). PDF is Gate E5 only, excluded
  from the baseline. Baseline retention if a form were sent: 365 days.
- coremeo-check registered modes (DKIM selectors, cookie flags,
  `security.txt`, DNS-proof detailed check, exposure check) are
  Gate E5 only. Baseline = anonymous, mail toggle ON, exposure OFF.

## 3. Gate E1 — synthpair hosting `[E1-PRODUCTION]` (separate production change)

**This section changes production.** It creates public DNS records
under the production registrable domain and edits the production
Caddyfile on the shared Sakura VPS (same host as
`https://securi.aigent-works.com/`, behind Caddy Basic auth, app on
`127.0.0.1:18789`, 2 GB-class RAM, 4 GiB swap, serial diagnostics). secretscan:allow
It needs its own written approval (signature block §12) with exact
diff, backup/rollback, quiet window, and post-change production
confirmation. Approving E1 approves **no** competitor submission.
Design authority: `SYNTHPAIR-DESIGN.md` §§2–9. Do not improvise
values it leaves to freeze time.

Approval wording template (fill `〈…〉`; from `SYNTHPAIR-DESIGN.md` §10):

```text
Approve E1 (bench hosting / production change): hostnames = bench-bad.aigent-works.com + bench-good.aigent-works.com,
DNS = 〈record list per SYNTHPAIR-DESIGN §2.2〉, ACME via existing Caddy (CT-log publication accepted),
Caddy diff = 〈exact diff or backup reference〉, rollback = 〈restored Caddyfile backup + reload〉,
window = 〈date/timezone〉, quiet-window + post-change production confirmation required.
Gate E0 recorded; competitor submissions NOT approved by this line (E2/E3 separate).
```

### 3.1 Exact hostnames and DNS (freeze the labels at E1)

| Role | Hostname | Submitted URL (primary, identical for all three systems) |
|---|---|---|
| Known-bad | `bench-bad.aigent-works.com` | `https://bench-bad.aigent-works.com/` |
| Known-good | `bench-good.aigent-works.com` | `https://bench-good.aigent-works.com/` |

- [ ] Confirm at E1 prep that the operator controls DNS (and the
      registrar account) for `aigent-works.com`. No confirmation, no
      E1. Both labels will appear in public Certificate Transparency
      logs once ACME issues certs — the approver must explicitly
      accept that publication.
- [ ] A: VPS public IPv4 (same value `securi.aigent-works.com`
      resolves to — read live at freeze, never hard-code from this
      checklist). AAAA: omit unless VPS IPv6 reachability on 80/443
      is probe-confirmed (an unroutable AAAA breaks fetches).
- [ ] TTL 300 s on all bench records. Record TTL in the snapshot.
- [ ] Per-host records (bad → good): SPF TXT absent → `v=spf1 -all`;
      `_dmarc` TXT absent → `v=DMARC1; p=reject; rua=mailto:dmarc@aigent-works.com`
      (exact string frozen; rua domain must have mail routing or the
      fallback + deviation is recorded); CAA absent →
      `0 issue "letsencrypt.org"` (only if parent CAA permits the
      issuer actually used). MX and DKIM absent on both (identical,
      unscored in baseline).
- [ ] Resolve the inheritance caveats before freeze (`SYNTHPAIR`
      §2.3): DMARC discovery walks up to the organisational domain,
      and CAA inherits the parent restriction. Capture exact parent
      TXT strings (`dig TXT`). If parent DMARC exists, either
      redefine `SYN-DMARC` expected state to the inherited policy
      (severity downgraded, decision recorded) or move it to
      `excludeFromPrimary` with reason `parent-policy-inheritance`.
      Never assert “missing DMARC” that the parent chain contradicts.
      Same rule for secondary `SYN-CAA`: expected state is written
      from the actually-served parent chain.
- [ ] `robots.txt` on both hosts, identical: `User-agent: *` +
      `Allow: /`. Hash-pin it like every other file. It must not
      disallow the input page (Mediowl honours robots for non-input
      pages; coremeo-check fetches the top page only).

### 3.2 Read-only VPS prep (before any edit) `[E1-PRODUCTION]`

- [ ] Capture the live production Caddyfile verbatim (it is **not in
      the workspace tree**), Caddy version, whether the live unit
      supports validate+reload, global ACME email/issuer settings,
      and whether bench blocks append or import.
- [ ] Capture baselines: current DNS for the production host, parent
      SPF/DMARC/CAA chain, Caddy RSS, host available memory (`free`),
      disk free. These close the resource estimates in
      `SYNTHPAIR-DESIGN.md` §7 at deploy time. Save to bundle.
- [ ] Confirm the quiet window: no production diagnostic job runs
      concurrently with bench deploy work. Serial execution only,
      inside the 2 GB / 4 GiB swap envelope.

### 3.3 TLS — ACME via existing Caddy only `[E1-PRODUCTION]`

- [ ] Let the existing Caddy ACME automation issue one publicly
      trusted certificate per bench hostname (SAN = exactly that
      hostname). No new ACME client/account/credential. Issuance
      sends both hostnames to the issuer and publishes them in CT
      logs — named in the E1 line above.
- [ ] Record per certificate: issuer, SAN list, serial, validity
      window. Validity must cover the whole measurement window plus
      repeats with margin. **No renewal inside the window** (a
      renewal/expiry mid-window changes the snapshot and aborts the
      comparison). Never force reissue while probing (Let's Encrypt
      duplicate-certificate limit 5/week/hostname).
- [ ] Self-signed/internal-CA certs are **rejected for Track P**
      (`SYNTHPAIR` §3.2): Securi validation fails, Mediowl's browser
      fetcher hits a TLS error, coremeo-check's cert item fires on
      both hosts. A weak/expired-cert variant is a third host under
      Gate E5 — never a degradation of this pair. TLS items in v1 are
      therefore negative controls on both hosts (`SYN-TLS-VALID`).

### 3.4 Content and server blocks (design sketch — apply only this way) `[E1-PRODUCTION]`

Recommended: Caddy `file_server` in two new site blocks in the
existing production Caddy (Option 1, `SYNTHPAIR` §4.1) — no new
process, unit, container, or listening port; ports 80/443 only.
Fallback Option 2 (loopback static server behind `reverse_proxy`)
only if freeze probes prove `file_server` cannot meet the header
set. The sketch in `SYNTHPAIR-DESIGN.md` §4.2 is the authority;
operationally:

- [ ] Build both trees locally first: `index.html` (submitted URL),
      `about.html` (secondary mirror, excluded from primary),
      `robots.txt`, `assets/{style.css, app.js, logo.svg, hero,
      jquery-1.12.4.min.js / jquery-3.7.1.min.js,
      bootstrap-3.3.7.min.css / bootstrap-5.3.3.min.css,
      old-info.html, partner.html}`. Same visible copy on both hosts;
      only configuration differs. No third-party CDN assets — every
      library/image/mixed-content URL is same-host. Deliberately
      non-WordPress-shaped (no WP fingerprints).
- [ ] Vendor files (jQuery/Bootstrap) from official release archives
      at build time only (MIT; retain license notices). Compute
      SHA-256 per served file and real SRI `sha384-…` hashes for the
      good host's library tags. Nothing is fetched from the network
      on the VPS at deploy time.
- [ ] Bad host: **no security headers at all** and no header-simulating
      `<meta>` tags. Plant `Server` disclosure (secondary
      `SYN-SERVER-DISCLOSE`). `Cache-Control: no-store` (non-scored,
      both hosts). HTML `Content-Type` exactly `text/html` — no
      charset (override Caddy's automatic charset; item `SYN-B10`).
      HTTP serves `200` directly (`auto_https disable_redirects`,
      site-scoped; item `SYN-REDIRECT`).
- [ ] Good host: frozen header set — CSP
      (`default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'; upgrade-insecure-requests`),
      HSTS `max-age=31536000; includeSubDomains` (no `preload`),
      `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`,
      `Referrer-Policy: strict-origin-when-cross-origin`,
      `Permissions-Policy: camera=(), microphone=(), geolocation=()`,
      `Cross-Origin-Opener-Policy: same-origin`; `Server` stripped;
      HTML charset present; HTTP→HTTPS `308`. No `encode` directive
      on either host (served bytes = stored bytes). `hide .*`.
- [ ] Per-host JSON access logs (`/var/log/caddy/bench-bad.log`,
      `bench-good.log`) with rotation caps. These logs are evidence:
      the only place competitor request counts, timing, paths and
      user agents are visible (Appendix E.2).
- [ ] Planted items on the bad **top page** (good host = fixed mirror
      negative for each): the 10 class-B items `SYN-B01` inline
      event handler, `SYN-B02` inline script, `SYN-B03` target-blank
      without noopener, `SYN-B04` img alt (empty on logo + missing on
      hero, one item), `SYN-B05` img size missing, `SYN-B06` password
      autocomplete missing, `SYN-B07` meta description missing,
      `SYN-B08` viewport missing, `SYN-B09` lang missing, `SYN-B10`
      charset missing (transport + meta pair) — B7–B10 transplanted
      onto the top page `<html>/<head>` (loopback fixtures keep them
      on `about.html`; coremeo-check never crawls). Transport items:
      `SYN-HDR-CSP`, `SYN-HDR-HSTS`, `SYN-HDR-XCTO`, `SYN-HDR-REFERRER`,
      `SYN-HDR-FRAME`, `SYN-MIXED-CSS`, `SYN-MIXED-IMG`, `SYN-MIXED-JS`
      (split per location), `SYN-SRI`, `SYN-LIB-JQUERY`,
      `SYN-LIB-BOOTSTRAP` (advisory-candidate surface, exact versions),
      `SYN-FORM-HTTP` (attribute only — **no system submits the form**),
      `SYN-REDIRECT`, `SYN-SPF`, `SYN-DMARC`. Controls negative on
      both hosts: `SYN-CTRL-TITLE`, `SYN-CTRL-DEPRECATED`,
      `SYN-TLS-VALID`. Secondary tier: `SYN-HDR-PERMISSIONS`,
      `SYN-HDR-COOP`, `SYN-SERVER`, `SYN-CAA`. No cookies set by
      either host; cookie-flag and DKIM items excluded from baseline
      primary for all systems. Design estimate: 10 class-B + 15
      transport primary positives, 4 secondary — **freeze recounts
      exactly; the estimate never appears in results.**

### 3.5 Deploy sequence and fidelity probes `[E1-PRODUCTION]`

In the approved quiet window, serially. A probe failure here is a
bench defect fixed before freeze; it consumes no repeat and is not a
measurement result.

- [ ] Create DNS (§3.1) at TTL 300; wait for propagation; verify
      from an external resolver view. Record answers + timestamps.
- [ ] Copy trees to `/srv/bench/bad` and `/srv/bench/good`
      (record ownership/permissions). Back up the live Caddyfile
      verbatim first. Append/import the two bench blocks per
      `SYNTHPAIR` §4.2, run `caddy validate`, reload Caddy. Wait for
      ACME issuance; record certificate snapshot fields (§3.3).
- [ ] Fidelity probes from the operator's own network, per hostname
      (save raw captures): `GET /` and `HEAD /` status + body hashes
      equal snapshot; every §3.4 header present/absent with exact
      value (name-set + value exactness; HTTP/2 casing/order is not
      scored); bad HTML `Content-Type` exactly `text/html`, good
      carries charset; http behaviour (bad `200` direct, good `308`);
      second fetch with conditional headers still `200` full body
      (else `STOP` to Option 2 before freeze — the 304 risk in
      `SYNTHPAIR` §4.4); certificate SAN/chain/`notAfter`; `dig`
      SPF/`_dmarc`/CAA per host incl. parent-chain wording; `robots.txt`
      allows `/`; `/about.html` serves under host headers; page sizes
      under all published caps (coremeo-check <1 MiB/response, 25 s
      total; Mediowl 3 pages); no WP fingerprints present.
- [ ] **Production re-confirmation (mandatory):**
      `https://securi.aigent-works.com/` anonymous still returns
      `401`, and an authenticated operator diagnosis smoke still
      succeeds (credential never recorded). Record both outcomes.
      Failure → rollback (§3.6) and abort the window. `STOP`
- [ ] Record after-values: Caddy RSS, host available memory, disk
      free vs §3.2 baselines; certificate issuance log lines. If
      measured cost is materially worse than the §7 estimates, abort
      to rollback — estimates never justify proceeding.

### 3.6 Rollback and teardown `[E1-PRODUCTION]`

Rollback triggers: production anonymous is not `401` or authenticated
diagnosis breaks; Caddy validate/reload fails or disturbs other
sites; fidelity probe cannot pass; snapshot drift in-window;
competitor terms/toggles differ from frozen (abort that service).

- [ ] Rollback: restore the pre-change Caddyfile backup verbatim →
      `caddy validate` → reload → production re-confirmation (§3.5)
      → remove bench DNS → remove bench trees; export bench logs
      first; remove bench ACME material from Caddy storage. The
      window is aborted, not “fixed forward”.
- [ ] Teardown (after scoring artifacts are saved off-host): export
      evidence first (§10) → remove bench site blocks, validate,
      reload, production re-confirmation → remove bench DNS
      (registrable-domain records never touched; TTL 300 bounds
      residue) → delete `/srv/bench/*`, bench logs, and the two bench
      certs/keys. No revocation (inert once DNS/content are gone;
      revoke only if a bench key was exposed). CT-log entries remain
      public history — accepted at E1.
- [ ] Verify absence: external `dig` returns no bench answers (after
      TTL), bench URLs fail to resolve/connect, production probes
      pass. Record output + timestamps. A torn-down pair is never
      silently reused: reuse needs fresh DNS/certs, a new freeze,
      and — for a new window — fresh Gate E1 approval.

## 4. Gate E4 — freeze the run sheet `[E4]` (before any system runs)

No system (Securi included) runs for scoring before this freeze.
Hash everything; any later change creates a new versioned sheet.

- [ ] Author `ground-truth-trackp-v1.json`
      (`groundTruthVersion: synthpair-v1`, environment
      `trackp-synthpair-v1`) per `SYNTHPAIR` §6 and §4.1 shape:
      snapshot = per-host file SHA-256s, captured response headers,
      DNS (A/SPF/`_dmarc`/CAA/TTL), certificate fields, Caddyfile
      snippet hash, deploy timestamp. One item per planted property
      per distinguishable location (`SYN-MIXED-CSS/IMG/JS` split;
      `SYN-B04` merged with both locations listed). Every good-host
      mirror is a negative item (`expectedSeverity: null`), plus the
      three both-host controls and verified-clean locations inside
      the bad host. Advisory items carry exact `component`/`version`
      (jQuery 1.12.4, Bootstrap 3.3.7) and CVE/advisory where claimed
      — candidate surface only, never confirmed.
- [ ] Set `parityTier` per item **per competitor pairing** from the
      Step 0 capture (input: Appendix E.2 table in §9.1 below):
      `primary` / `secondary` / `incomparable` / `excluded`. The 10
      class-B items are primary for the Securi-vs-GT leg; for
      competitor dimensions they are presumed `incomparable` until
      the capture publishes the specific check. Never report them as
      proving competitor parity by assumption.
- [ ] Publish freeze counts with the manifest (primary positives on
      bad, negatives per host, secondary/excluded counts with
      reasons: `linked-page-only` for about-mirrors, DKIM and
      cookie-flags not planted). Recount exactly from deployed bytes.
- [ ] Freeze the mapping tables (§9): `vulnType` ↔ Securi diagnostic
      group ↔ competitor category, at header granularity
      (`header:csp` ≠ `header:other`), severity-band mapping
      (5-band; unmapped → candidate at scoring), and the E.2 fairness
      decision per dimension. Mapping is frozen **before** competitor
      reports are seen; disputes after runs resolve by the frozen
      table or `incomparable`, never by refitting.
- [ ] Freeze the scope sheet (§6 fields): exact submitted URL strings
      (§3.1, identical for all systems); passive boundary (page
      fetches, public DNS/TLS/headers, referenced assets; no exploit
      probes, fuzzing, form submission, or path enumeration);
      same-snapshot/same-window rule; no-login rule; crawl budgets as
      published (Mediowl ≤3 pages, robots honoured for non-input
      pages; coremeo-check top page + fixed URLs only — bench is
      non-WordPress so that branch must stay untriggered, any trigger
      is a logged deviation); timeout/retry policy (a timeout is a
      result, never a free re-roll; only pre-registered repeats
      re-run, all reported); frozen versions (Securi pins from §1,
      competitor version as shown at run time or `unknown`); bench
      server log location.
- [ ] Freeze thresholds (inherited, not reopened): Precision ≥95%,
      Recall ≥90% on applicable categories, FPR ≤5%, critical/high
      evidence completeness 100% — each with counts n/N, denominator
      0 → `null`, small-n (<10) categories flagged, never a
      single-category verdict alone.
- [ ] **Numeric parity margin: fill the number or cap the verdict.**
      `Securi F1 ≥ Competitor F1 − margin` (§9.2) needs a
      pre-registered percentage-point value approved at E4. If no
      number is approved, the run may produce descriptive metrics
      only — no parity verdict vocabulary for margin-dependent
      dimensions. Record the number (or its absence) in §12.
- [ ] Freeze the repeat plan: known-good false-positive claim needs
      **3 repeats with zero confirmed FPs in all 3** (all systems,
      per claim); known-bad repeat count = the Gate E2/E3 number
      (a single-repeat result supports no stability claim). Record
      repeat variability per item at scoring.
- [ ] Hash (SHA-256) ground truth + mappings + scope sheet +
      thresholds/margin + this checklist's §1 pins. Record hashes,
      freeze timestamp with timezone, extraction owner, and blind
      discipline (§8 Step 4: category assignment from the frozen
      table only). Only now may §§5–7 run.

## 5. Securi Track P runs `[E4-frozen; E1-deployed]` (own system, same window)

- [ ] Run the production URL diagnostic through the normal public
      entry (`createWebAudit` simple + public-detailed path) against
      the identical §3.1 URL strings, inside the frozen window. No
      alias host, no injected transport, no stubbed DNS/mail — that
      loopback pattern was Track L rehearsal only (`BENCHMARK.md` §9)
      and must not be reported as a Track P result.
- [ ] Declare the host class on the sheet (M1 local vs VPS serial
      2 GB / 4 GiB swap). Laptop numbers do not transfer to the VPS
      claim. Record per run: timestamp+timezone, exact URL string,
      raw output (unmodified), normalized findings, predictions as
      scored (§9), resource log (wall clock, requests/bytes, peak
      memory/CPU, exit status), bench access-log extract, and
      diagnostic-coverage output under its own metric-family name
      (coverage ≠ recall; never averaged with detection rates).
- [ ] Track L runs (juice-v1 etc.), if any, follow `BENCHMARK.md` §7
      against loopback only and are filed separately (§10.3 table
      shape). Never merge Track L into Track P.

## 6. Mediowl — manual anonymous submissions `[E2]` (one at a time, by hand)

Prerequisites, all checked before touching the form: Gate E0
recorded, Gate E1 deployed + fidelity-passed, Gate E4 frozen, Gate
E2 approved naming the exact URL strings, repeats, window, operator.
**No script, no automation, no bulk submission — Mediowl Art. 5(3)
prohibits programmatic/large-volume diagnosis.** One human, one
browser, one submission per repeat, pre-registered order.

Repeat plan: fill from E2/E4 before starting. Known-good FP claim
needs 3 repeats (zero confirmed FPs in all 3). Known-bad repeats =
E2 number. All repeats are reported, including failures.

For **each** repeat (bad and good separately — never batch):

1. [ ] Open `https://[競合A]/` (real address from §2) in a normal
       browser. No account, no email form.
2. [ ] Type the exact frozen URL string, character for character:
       `https://bench-bad.aigent-works.com/` **or**
       `https://bench-good.aigent-works.com/`. No extra pages, paths,
       query strings, credentials, or instructions.
3. [ ] Confirm own-site/administrator status and agree to the terms
       shown (Art. 4(2) — per run). If a Cloudflare Turnstile/bot
       check appears, complete it manually in the browser; that is
       normal use. If it blocks you, `STOP`: record the blocked
       outcome as a no-output/unverified result. Do not circumvent.
4. [ ] Submit **once**. Wait for the result (~30 s is the published
       guide time, not a guarantee). Record submission timestamp
       with timezone, result-ready time, and any error/timeout.
5. [ ] **Save immediately, by hand** (browser save/print-to-PDF/
       screenshot/copy — your normal browser means). The no-form
       result is readable for **at most 3 hours**, then auto-deleted
       (privacy §3). Do not send the email/company form to extend
       retention (that changes retention to 365 days and is E5).
6. [ ] Do **not** request the detailed PDF. Do not create an account.
       Do not re-submit to “improve” a result. A failed/timed-out
       submission is a retained result scored as no-output/
       unverified — not a retry (§6 rule 6).
7. [ ] Log the run in the §9 template at once (one row block per
       repeat, §10 fields): system=`mediowl`, repeat #, exact URL,
       timestamp+tz, consent/terms version shown, save method +
       artifact filename, outcome. Note the bench access-log window
       for this run (exported later, §10) — Mediowl fetches from AWS
       with a Chrome UA, up to 3 pages, robots honoured except for
       the input page.
8. [ ] Only when the save is verified on disk, start the next repeat.
       Submit bad and good in the pre-registered order from E4; do
       not cherry-pick whichever looks better.

`STOP` conditions for Mediowl: terms/toggles/consent text differ
from the frozen capture; snapshot drift detected; blocked by bot
checks (record, do not circumvent). Abort remaining Mediowl repeats,
re-freeze or declare the dimension incomparable.

## 7. coremeo-check — manual anonymous submissions `[E3]` (one at a time, by hand)

Prerequisites as §6, plus Gate E3 with the frozen toggle sheet.
**No script, no automation, no bulk submission — coremeo-check
Art. 7(5)–(6) prohibits bot/automated and large-volume diagnosis.**
Free anonymous mode only; paid advisory support is a separate
contract and excluded.

For **each** repeat (bad and good separately):

1. [ ] Open `https://[競合B]/security-check/` (real address from §2)
       in a normal browser. No registration.
2. [ ] Type the **identical** frozen URL string as Mediowl/Securi:
       `https://bench-bad.aigent-works.com/` **or**
       `https://bench-good.aigent-works.com/`. Nothing else.
3. [ ] Verify toggles **before** submitting: mail-authentication
       toggle **ON** (default; OFF would exclude SPF/DMARC from
       diagnosis/scoring), config-file/admin exposure check **OFF**
       (default, unselected; ON is E5 and incomparable). Screenshot
       or note the toggle state as shown.
4. [ ] Consent to the terms shown (“規約に同意して診断する”, Art. 2(1)).
       Record the exact consent text/version + scope version shown
       at run time; a scope-version change needs re-consent after
       reloading (Art. 2(3)). `STOP` if the text differs from E0.
5. [ ] Submit **once**. coremeo-check fetches GET/HEAD on 80/443
       only, top page + first redirect + TLS + public DNS (caps:
       <1 MiB/response, 32 KiB headers, 5 s/request, 25 s total,
       40 HTTP requests, 100 DNS lookups; over-cap →
       「確認できず」). Record submission timestamp+tz, result-ready
       time, outcome. Do not use re-diagnosis buttons or history —
       each repeat is a fresh manual submission under the sheet.
6. [ ] **Save the complete per-item result by hand the same day**,
       including every 「確認できず」 row and any withheld total
       rank/score. Do not register, do not request a result email,
       do not add DKIM selectors, do not run the DNS-proof detailed
       check (all E5; each changes scope/retention). Remember the
       service retains an anonymous record + consent log for 1 year
       (E0 accepted this).
7. [ ] Log the run in the §9 template at once (system=`coremeo-check`,
       repeat #, URL, timestamp+tz, toggles as set, consent version,
       save method + artifact filename, outcome). 「確認できず」 maps
       to `unverified`/no-output at scoring and stays in denominators.
8. [ ] Only when the save is verified on disk, start the next repeat.

`STOP` conditions for coremeo-check: as §6, plus any toggle that
cannot be left in the frozen state, or WordPress-branch fetches
(`/wp-json/…` etc.) appearing in bench logs — the bench is
non-WordPress, so that trigger is a logged deviation, not a result
to exploit.

## 8. Window discipline (all three systems) `[E4]`

- [ ] All runs (Securi §5, Mediowl §6, coremeo-check §7) use the
      identical URL strings against the identical deployed snapshot
      inside one pre-registered window. Any content/header/DNS/cert
      change inside the window aborts the comparison — no
      “fix forward”, no silent re-freeze mid-window.
- [ ] One submission per repeat per system. Retries, account
      changes, and re-runs after seeing ground truth are prohibited
      unless pre-registered as repeats with all runs reported.
- [ ] Per-run timestamps with timezone for every system; export the
      bench access logs for the whole window **before** teardown
      (§10). Competitor versions are recorded as shown at run time
      or `unknown`; a mid-window DB drift (e.g. Mediowl live
      OSV/NVD lookups) is disclosed as a deviation, never normalised.

## 9. Scoring template — competitor outputs mapped to our IDs `[E4]` (blind)

Scoring happens **after** all runs, from the saved raw artifacts only.
Convert Securi output and each competitor report to `predictions[]`
with the frozen rules (§5 surfaces, §4 freeze mapping). Score every
system with the same `computeBenchmarkMetrics` version on the same
frozen `synthpair-v1` ground truth. The extractor assigns competitor
categories from the frozen table only — never from knowing which
items were planted beyond that table.

Extraction rules (binding, §5/§8 Step 4):

- Per-item assertions only. Aggregate scores/ranks/points (Mediowl
  points/risk, coremeo-check S/A/B/C + 100-point score) are **never**
  predictions and are ignored for scoring.
- Confirmed = the report asserts the item at its stated confidence
  with inspectable evidence. Candidate = inferred/unmapped-severity/
  advisory rows. Unmapped severity downgrades to candidate (counted,
  not guessed). No evidence excerpt → downgrade to candidate (§6
  rule 8); critical/high without evidence also counts against
  evidence completeness.
- 「確認できず」 (coremeo-check) and Mediowl non-output →
  `unverified`/no-output rows that **stay in denominators**. Never a
  free retry, never deleted to raise recall.
- Duplicates merge into one prediction (evidence retained);
  duplicate predictions count as FP; one prediction covering two
  items counts once (second item FN). Greedy one-to-one matching:
  confirmed-exact > confirmed-partial > candidate-exact >
  candidate-partial. Exact = same surface + normalized location +
  category + severity within 1 step + confidence ≥ required.
  Partial (wrong parameter, severity ≥2 steps off, candidate-only
  where confirmed required) is reported in the miss breakdown, never
  in primary TP. Normalize location: drop origin, keep path,
  parameter names and `#/` routes, drop query values, absorb
  trailing slash.
- FN breakdown is mandatory and sums closed:
  `positives = TP + candidate-only + unconfirmed-only + partial-only
  + no-output + excluded-from-primary` (excluded listed separately).
  FP broken out three ways (hits a negative / duplicates a matched
  item / points at no GT location). Micro is headline; macro always
  co-reported; per-category table mandatory (small-n <10 flagged);
  secondary candidate-inclusive series reported beside, never inside,
  primary. Every rate as `n/N = %`; denominator 0 → `null`.

### 9.1 Item inventory and competitor tier (input: Appendix E.2)

`primary` below means primary **for that pairing** at freeze, subject
to Step 0. Anything not explicitly published stays `incomparable` for
that pairing — not a miss, not a win. The Securi-vs-GT leg scores
all primary items regardless of competitor tier.

| Our itemId(s) | vulnType family | Mediowl tier at 2026-12-13 capture | coremeo-check tier |
|---|---|---|---|
| `SYN-HDR-CSP/HSTS/XCTO/REFERRER/FRAME` | `header:*` | Generic “security headers” only → `incomparable` unless freeze capture enumerates the header | Generic browser-headers field; HSTS named under encryption → `incomparable` unless enumerated |
| `SYN-REDIRECT`, `SYN-TLS-VALID` | `https-redirect`, TLS cert | Not explicitly named → `incomparable` (negative control only) | Explicit (redirect, HSTS, certificate) → primary candidate (v1 certs valid both hosts = negative controls) |
| `SYN-SPF`, `SYN-DMARC` | mail DNS | Explicit SPF/DMARC → primary candidate (mail toggle n/a) | Explicit, toggle ON in baseline → primary candidate |
| `SYN-MIXED-CSS/IMG/JS`, `SYN-FORM-HTTP` | `mixed-content` | Not explicitly named → `incomparable` unless capture adds it | Explicit (10%) → primary candidate |
| `SYN-LIB-JQUERY`, `SYN-LIB-BOOTSTRAP` | `outdated-component` (advisory-candidate) | Explicit version ID + OSV/NVD/KEV/Retire → secondary candidate series only, never confirmed | No general version ID published → `incomparable` |
| `SYN-B01`–`SYN-B10` (class-B markup) | inline/script/attr/meta families | Granularity generic/unknown → presumed `incomparable` for competitor dimensions until published | Same presumption. Primary for Securi-vs-GT leg only |
| `SYN-SRI` | `sri-missing` | Unknown → `incomparable` unless published | Unknown → `incomparable` unless published |
| `SYN-HDR-PERMISSIONS`, `SYN-HDR-COOP`, `SYN-SERVER`, `SYN-CAA` | secondary | Secondary tier (reported beside primary, never inside) | Secondary tier |
| about-page mirrors; DKIM; cookie flags; `security.txt`; WP exposure; config/admin exposure; blacklist | excluded tier | `excludeFromPrimary` with reason (`linked-page-only`, registered-only, OFF-by-default, unscored context). Never scored as competitor misses in baseline | Same. coremeo exposure-ON / registered modes are E5 only |

Freeze fills the exact per-item tier from the Step 0 capture; this
table is the starting presumption, not the frozen result.

### 9.2 Prediction row template (one row per scored assertion)

Save one file per system per repeat, e.g.
`predictions-<system>-<bad|good>-r<n>.csv`, plus the raw artifact it
was extracted from. Suggested header (freeze names at E4; the scorer
adapter maps these to `target/category/confidence/severity`):

```text
system,repeat,submittedUrl,itemId,surface,predCategory,predConfidence,predSeverityWord,predSeverityNumeric,locationNormalized,evidenceRef,rawArtifact,notes
```

Field rules:

- `system` ∈ `securi | mediowl | coremeo-check`; `repeat` = frozen
  repeat number (all repeats kept, including failures — a failed run
  still gets rows with `predConfidence=unverified` or a run-level
  no-output record in the deviation log, §10).
- `itemId` = our frozen ID (§9.1) or blank for an unmatched
  prediction (blank + location = candidate FP, never force-fit).
- `surface` ∈ `web-check | finding | advisory-candidate | detection`.
  Advisory rows (`SYN-LIB-*`) are always `candidate`, never confirmed.
  `info`-severity inventory scores only on `detection`.
- `predCategory` = frozen-vocabulary category from the mapping table
  (e.g. `header:csp`), assigned from the competitor's words via the
  table — never free text, never upgraded.
- `predConfidence` ∈ `confirmed | candidate` (primary/secondary
  series); `unverified` rows are logged for the FN breakdown, not
  scored as predictions.
- Severity: record both the competitor's word and the numeric 1–5
  from the frozen band mapping. Unmapped word → numeric blank +
  confidence forced to `candidate`.
- `locationNormalized` per the normalization rule above; keep the
  verbatim location in `notes`/`evidenceRef` for audit.
- `evidenceRef` = pointer to the inspectable excerpt in the raw
  artifact (one-line quote, screenshot region, header/DNS line).
  No ref → candidate (§6 rule 8).
- `rawArtifact` = bundle filename of the unmodified save (§6/§7).

Illustrative rows (**EXAMPLE ONLY — not a measurement**, shown so the
extractor does not have to invent the shape):

```text
mediowl,r1,https://bench-bad.aigent-works.com/,SYN-SPF,web-check,mail:spf,confirmed,high,4,/,,mediowl-bad-r1.html,Competitor wording quoted in artifact at [ref]
coremeo-check,r1,https://bench-bad.aigent-works.com/,,web-check,header:csp,candidate,,,/,,coremeo-bad-r1.html,EXAMPLE of unmatched/generic assertion -> FP or incomparable per frozen tier
securi,r1,https://bench-good.aigent-works.com/,SYN-HDR-CSP,web-check,header:csp,confirmed,medium,3,/,securi-good-r1.json#checks.csp,..
```

The second example is the common case to get right: a generic
“headers” complaint with no enumerated header maps to no primary
`SYN-HDR-*` item unless the frozen table says so — it becomes an
unmatched FP in the secondary accounting or an `incomparable`
dimension note, never a guessed TP for all five header items.

### 9.3 What never enters the competitor template

- `JS-*` items from `juice-v1` (§1.1): Track L, Securi-only. Leave
  competitor columns blank; scoring juice against competitor output
  is invalid by construction (loopback unreachable).
- Synthetic n=42 IDs (`CSP_MISSING` etc.): Securi regression
  baselines (§1.2). The Track P manifest uses `SYN-*` IDs; the §4
  adapter maps Securi checks to them. Never merge the n=42 table
  with Track P tables.
- Aggregate competitor scores/ranks, marketing/spec claims, feature
  counts, coverage percentages, single-repeat or best-of-N picks,
  laptop resource numbers as VPS numbers (§9.4 non-proof list).

### 9.4 Reporting shape (per dimension, never one global verdict)

Per category (`vulnType`): GT positives n, negatives n; per system
TP, FP (3-way), FN (4-way), TN, Precision n/N, Recall n/N, F1,
FPR n/N, evidence completeness n/N, verdict (§11). Overall row =
micro with macro beside it. Secondary candidate series, resource
table (§7.4 fields: wall clock; requests/bytes `not observable`
where the service hides them; exit/failure outcome; pages inspected
vs budget), and diagnostic-coverage table attached under distinct
metric-family names. Track P and Track L in separate tables; the
feature/spec table (§10.1 shape, updated from Step 0) visually and
numerically separate, carrying no scores.

## 10. Evidence capture list (bundle checklist — §9.3 tailored)

Missing any item downgrades affected dimensions to
Blocked/not-measured. Tick per bundle, not per memory.

- [ ] Gate records: E0 decision (§12), E1 hosting approval with exact
      diff/backup/window, E2 and E3 approvals (separate), E4 freeze
      record. Silence/refusal recorded as such.
- [ ] §1 freeze pins: `juice-v1` hash + version, synth HTML n=42 +
      assets n=70 hashes, scorer + adapter hashes, local re-run
      outputs (loopback/static/production) with exit codes.
- [ ] Step 0 captures (§2): dated saves of all seven pages, terms
      revision dates, change log vs E.1/E.2, `unknown` list carried
      forward.
- [ ] E1 deploy record: live Caddyfile backup reference + exact diff,
      DNS records as created (values + TTL 300 + timestamps),
      parent-chain `dig TXT` captures, ACME cert fields per host,
      content file SHA-256 list, Caddyfile snippet hash, deploy
      timestamp, before/after resource baselines, quiet-window note.
- [ ] Fidelity probe raw captures (§3.5) per hostname incl.
      conditional-request probe and production re-confirmation
      (anonymous 401 + authenticated smoke outcome; no credential).
- [ ] Frozen `ground-truth-trackp-v1.json` (hash) with freeze counts
      and per-item `parityTier`; frozen mapping tables (hash);
      scope sheet + thresholds + numeric margin (hash); repeat plan;
      extraction owner + blind-discipline note.
- [ ] Raw outputs per system per repeat, **unmodified**: Securi raw
      JSON (+ normalized findings + predictions + coverage output);
      Mediowl hand-saved on-screen result (full page, the same day);
      coremeo-check hand-saved per-item result incl. 「確認できず」
      rows. Filenames match §9.2 `rawArtifact`. Timestamps+tz,
      toggles, consent/terms version, save method per run (§§6–7).
- [ ] Bench access logs exported for the whole window (both hosts,
      JSON) **before teardown** — request counts/timing/paths/UAs,
      any 304s, any WP-branch fetches, any bot-check aftermath.
- [ ] Normalized `predictions[]` per system as scored (§9.2 files),
      scorer identity (file + hash), full metric output (micro/
      macro/per-category/secondary/FPR/evidence/resource/coverage,
      all with counts), deviation log (timeouts, blocks, gate
      refusals, DB drift, UI-field flags, snapshot-drift checks).
- [ ] Independent recomputation: a second party recomputes headline
      metrics from raw outputs + frozen GT and matches exactly
      (rates exact to 1 decimal place). Record who/when/result.
- [ ] Teardown verification (§3.6): DNS-absence probes, bench-URL
      failure, production probes, timestamps. Retained competitor
      artifacts kept only under the E0 intended-use decision.

## 11. Verdicts and stop conditions

Verdict vocabulary — use exactly these, always dimension-scoped
(category set × environment × track) with GT version and date:

- **Parity established (dimension-scoped):** §9.2 all conditions —
  identical scope honoured, Securi meets frozen absolute thresholds,
  non-inferiority within the approved margin, micro+macro both
  reported, secondary series disclosed.
- **Parity not established:** ran, but thresholds/margin missed;
  cause + remediation recorded. Thresholds are never lowered to pass.
- **Incomparable (dimension):** published scopes do not intersect
  (§9.1). No winner declared.
- **Blocked / not measured:** gates/artifacts missing. No number, no
  implication. This is the correct verdict today for every Track P
  dimension.

Unscoped words (“equivalent”, “same quality”, “competitor-grade”
without dimension + GT version + date) are prohibited in any derived
artifact. Publication wording follows the E0 decision (Mediowl
Art. 5(5): no misleading publication).

`STOP` at any point: gate refused/expired; snapshot drift in-window;
competitor terms/toggles/consent differ from frozen (abort that
service's repeats); automated-access blocking (record as result, do
not circumvent); production disturbance on the shared host (rollback
§3.6, abort window). A `STOP` is recorded in the deviation log with
timestamp — it is evidence, not an embarrassment to hide.

## 12. Approval signature blocks (fill, sign, file in bundle)

No block implies another. Attach the signed text; this checklist
grants nothing.

```text
Gate E0 — terms / intended use (recorded, owner-signed):
  (a) Manual anonymous one-submission-per-repeat; no registration,
      no email form, no fake identity, no automated UI access: YES/NO
  (b) Intended use / publication scope (internal vs public/marketing,
      per Mediowl Art. 9(2)/5(5)): 〈scope〉
  (c) Retention + onward sending accepted (E.1 summary, §2): YES/NO
  Step 0 capture date/timezone + terms revisions: 〈…〉
  Signed: 〈name/date〉

Gate E1 — bench hosting / production change: (template in §3;
  hostnames + DNS + ACME/CT + exact Caddy diff + rollback + window
  + quiet-window/prod-confirmation must all be filled.)
  Signed: 〈name/date〉

Gate E2 — Mediowl submission (separate):
Approve (g) Mediowl: URLs = https://bench-bad.aigent-works.com/ +
  https://bench-good.aigent-works.com/ (or 〈exact frozen strings〉),
  repeats = 〈n per site〉, window = 〈date/timezone〉,
  operator = 〈name〉, anonymous only (no form/PDF/account),
  terms check = done (E0), hosting = E1-approved hostnames above.
  Signed: 〈name/date〉

Gate E3 — coremeo-check submission (separate):
Approve (g) coremeo-check: identical URLs as E2, repeats = 〈n〉,
  window = 〈…〉, operator = 〈…〉, mail toggle = ON,
  exposure check = OFF, no registration/email/DKIM/detailed check,
  terms check = done (E0), hosting = same E1 hostnames.
  Signed: 〈name/date〉

Gate E4 — run-sheet freeze:
  Ground truth synthpair-v1 hash = 〈sha256〉; mapping tables hash =
  〈sha256〉; scope sheet hash = 〈sha256〉; thresholds as inherited
  (P≥95 / R≥90 / FPR≤5 / evidence 100); parity margin =
  〈number of percentage points, or "none approved — descriptive
  metrics only"〉; repeat plan incl. good-host 3x rule = 〈…〉;
  freeze timestamp+tz = 〈…〉. Signed: 〈name/date〉

Gate E5 — expansions (each separate; baseline needs none):
  〈expansion, e.g. Mediowl PDF with real company/email (365-day
  retention, separate surface) / coremeo registered modes / third
  host / third-party demo with written permission / paid plan〉
  Approved: YES/NO  Signed: 〈name/date〉
```

## 13. Recommended execution order for the user

1. `[LOCAL]` §1 freeze pins + local re-runs. File hashes/outputs.
2. `[E0]` §2 Step 0 re-capture (reading only) → sign E0 (§12).
3. `[E1-PRODUCTION]` §3 read-only prep → E1 approval → DNS/ACME/
   Caddy deploy in quiet window → fidelity probes → production
   re-confirmation. Any failure → rollback (§3.6).
4. `[E4]` §4 author + hash `synthpair-v1` GT, mappings, scope sheet,
   thresholds, margin, repeats. No runs before this hash exists.
5. `[E4]` §5 Securi Track P runs in-window (normal public entry).
6. `[E2]` §6 Mediowl manual repeats, one by one, saved immediately.
7. `[E3]` §7 coremeo-check manual repeats, one by one, same URLs.
   (§§5–7 stay inside one frozen window/snapshot; order inside the
   window is the pre-registered E4 order.)
8. `[E4]` §9 blind extraction + `computeBenchmarkMetrics` scoring +
   independent recomputation (§10). §11 verdicts per dimension.
9. `[E1-PRODUCTION]` §3.6 teardown after off-host export; verify
   absence; archive bundle + dated results addendum.

## 14. Blockers remaining at checklist issuance (report)

- **B1 stands:** approval (g) is 保留/hold; E0–E4 are unsigned.
  No Mediowl or coremeo-check submission has been performed or
  approved. Any submission before E2/E3 respectively would breach
  the approval rule and, if automated, both competitors' terms.
- **B2 stands:** no bench hostnames exist; production Caddyfile/DNS
  untouched; no certificates issued; `ground-truth-trackp-v1.json`
  authored nowhere. `SYNTHPAIR-DESIGN.md` is design only.
- **B4 (Track P part) stands:** no adapter converts competitor
  reports (or public-HTTPS Securi reports for the synthpair) into
  scorer `predictions[]`. §9.2 is a hand-extraction template feeding
  the same scorer; building/testing the adapter remains required
  work before headline scoring is routine.
- **E4 margin missing:** no numeric parity margin is approved
  anywhere in the sources. Until E4 fills it, only descriptive
  metrics may be reported — no parity verdict vocabulary.
- **B9 stands:** competitor enumerated checks/severities largely
  unpublished at last capture (§9.1 presumptions). Several Track P
  dimensions will likely remain `incomparable` even after a clean
  run; that is a correct outcome, not a failed run.
- **E1 unknowns:** live Caddyfile/version/reload, parent
  DMARC/CAA/SPF state, VPS IPv6 — all to be captured read-only in
  §3.2. The DMARC/CAA inheritance outcome may shrink the primary
  set (`excludeFromPrimary` path in §3.1); freeze must recount.
- **Competitor URLs redacted in sources:** `https://[競合A]/…` /
  `https://[競合B]/security-check/` must be resolved from the Step 0
  captures before §§6–7 can be executed literally. This checklist
  deliberately does not invent them.
- **juice-v1 / synth freezes are baselines, not parity:** `juice-v1`
  (§1.1) is frozen and live-confirmed but Track L only; synth n=42
  (§1.2) current numbers (loopback TP=18 FP=0 FN=0; production
  TP=12 FP=1 FN=6) are Securi-only regression evidence. Neither
  satisfies §9.2 and neither may be quoted as competitor parity.

**Status restated:** prep only. No submission, no hosting change, no
external request was made for this document. Every Track P parity
dimension remains **Blocked / not measured** until Gates E0–E4 pass
and §§3–9 above complete for a named dimension with a frozen
ground-truth version and date.

## Appendix — current numbers inherited (not parity evidence)

- Synth HTML (n=42, 18 present / 24 absent): loopback
  TP=18 FP=0 FN=0 (TN=24, P/R/F1 1.000); static built-in the same;
  production dump full TP=12 FP=1 FN=6 (TN=23), mappable subset
  TP=12 FP=1 FN=0 (P=0.923, R=1.000). See §1.2 caveats. Older n=40
  figures in `BENCHMARK.md` body/Appendices C–D are superseded
  history for current denominators.
- Juice Shop `juice-v1` (frozen, §1.1): 5 primary; live corrected
  scoring TP-main 1, candidate-exact 4, FP-main 0, FN-main 4.
  Draft-era tables (`juice-v1-draft`, §§9–15) must not be quoted as
  `juice-v1` numbers.
- Competitor parity: **UNPROVEN / not measured.** No Mediowl run, no
  coremeo-check run, no Track P public bench run exists.

## 15. X5 parity prep freeze — 2026-12-13 (append-only; PREP ONLY, no submission)

- Status: **PREP ONLY.** No submission to Mediowl, coremeo-check, or any
  external service was made for this freeze. No DNS created, no Caddyfile
  changed, nothing deployed. This section freezes local pins and the
  intended payloads so Gates E0–E4 can be signed against exact values.
  It grants no gate and changes no verdict: every Track P dimension
  remains **Blocked / not measured** (§11).
- Sources frozen here: `PARITY-PROTOCOL.md` §§4–9 + Appendices C–E,
  `SYNTHPAIR-DESIGN.md` §§0–10, `BENCHMARK.md` header note + §§14–19 tail,
  `APPROVALS-PENDING.md` item (g), `APPROVAL-DECISION-SHEET.md` row (g).
  Competitor entry points stay redacted as in sources —
  `https://[競合A]/` (Mediowl), `https://[競合B]/security-check/`
  (coremeo-check) — resolve real addresses at Step 0 (§2); do not guess.

### 15.1 Frozen ground-truth and scorer hashes (HTML pin re-verified 2026-12-14, local only; other rows 2026-12-13)

AK72 re-pin (2026-12-14): the HTML ground-truth pin below was updated
from the n=42 raw-file hash to the n=63 raw-file hash (method:
`shasum -a 256` over the file bytes; no canonical-JSON hash is used by
the bench runners). The assets pin was re-verified unchanged. Other
rows were not re-verified by AK72, including the `BENCHMARK.md`
self-hash row — re-hash at E4; any mismatch means stop and
re-freeze (§1). Scorer unit test re-run locally at the original
freeze: `node --test poc/test/web-bench-metrics.test.mjs` → 12/12 pass.

| File | SHA-256 (frozen pin) | Version / counts |
|---|---|---|
| `poc/tools/bench-synth/ground-truth.json` | `4ceaf2c9840f082dc673655289c77641a1cfb063d2b57aef21b769804c93f2b6` | `version: 1`; **n=63: 18 present / 45 absent** (healthy 0/20; vulnerable 18/25 incl. `charset.html`, `bom.html`, and 21 `fixed-*.html` absent controls; raw-file `sha256`, AK72 re-pin 2026-12-14 — prior n=42 pin `ac3b3d0f…bbf86` on `main` `a10c9026`) |
| `poc/tools/bench-synth/ground-truth-assets.json` | `5a33d1f7c7e6fa28df9a79db59c92cdaf78ddc9143f277f6dd00c1b233c46e72` | n=70: vuln-assets 22/18; healthy-assets 3/27 |
| `poc/tools/bench-synth/juice-ground-truth.json` | `e945ef939906e8ca00dae2bf38ed8bda0827d58d7aed93cfeaf6d6cd864d6cb2` | `juice-v1` FROZEN 2026-12-13; 122 total (118 + 4 neg), **5 primary**, 117 excluded. Track L only — never submitted |
| `poc/tools/bench-synth/juice-adapter.mjs` | `0efa418ee2d629f167f64028908c63a989cc39722a0df56b6e4ba8f04e2b28ee` | project via `toScorerGroundTruth`/`scoreRun`; never feed GT file directly to scorer |
| `poc/src/web-bench-metrics.mjs` | `fe9e81cdab4800e85412b4cd6010c733edfb5ba33847d373d2bb64d16431f5df` | `computeBenchmarkMetrics`; headline numbers for every system must come from this one function |
| `poc/src/web-bench-metrics.mts` | `a82b7d55977572d7bd813aacbb3b16be1d83b0d5c586e7a03f2879f213a0afb5` | TS twin (recorded; `.mjs` is the scored pin) |
| `ground-truth-trackp-v1.json` (`synthpair-v1`) | **DOES NOT EXIST** | Authored nowhere in tree at freeze. E4 must author + hash it before any run (§15.2). Its absence is blocker B2 and the central E4 gap |
| `securi-oss-audit-v2/PARITY-PROTOCOL.md` | `3a47ecb464ba261b56df2164af5dfbeac9ae86a25b297912a6d365656bead79f` | pre-freeze value; this checklist edits itself, so re-hash at E4 |
| `securi-oss-audit-v2/SYNTHPAIR-DESIGN.md` | `9787958e253f543c3237faaaa00347b365bdd140cfc62fdd841f9646d8566c75` | design authority for §15.2 |
| `securi-oss-audit-v2/BENCHMARK.md` | `84cddbff171e2b2d2ce1315c622c947c4273f4bfb2ac0ab35f25ca5c5d6f30b1` | header note (n=42) governs; §§14–19 tail is Securi-only history |

Local re-runs at freeze (exit 0 each; misses are results, not failures;
save full raw output to bundle per §1.2):

| Command | Frozen result (n=42 unless noted) |
|---|---|
| `node poc/tools/bench-synth/run.mjs` | TP=18 FP=0 FN=0 TN=24, P/R/F1=1.000 (built-in fallback analyzer) |
| `node poc/tools/bench-synth/run-assets.mjs` | TP=25 FP=0 FN=0 TN=45 (n=70), P/R/F1=1.000 (real `web-js-analysis.mjs`) |
| `node poc/tools/bench-synth/run-loopback.mjs` | TP=18 FP=0 FN=0 TN=24, P/R/F1=1.000 (production path over loopback HTTP; W4-25 checks live) |
| `node poc/tools/bench-synth/run-production.mjs` | full TP=12 FP=1 FN=6 TN=23; subset TP=12 FP=1 FN=0 (P=0.923, R=1.000). FP/FN explained in §1.2 — do not “fix” to prettify |

`juice-v1` 5 primary (only juice denominator): `JS-CSP-001`
`missing-csp` `/` medium/confirmed/`web-check`; `JS-CORS-001`
`cors-wildcard` `/` medium/candidate/`finding`; `JS-DIRLIST-001`
`directory-listing` `/ftp/legal.md` low/candidate/`finding`;
`JS-VULNCOMP-004` `known-vulnerable-component`
`/.well-known/security.txt` medium/candidate/`advisory-candidate`;
`JS-CREDS-001` `exposed-credentials` `/` high/candidate/`finding`.
`BENCHMARK.md` §§14–19 tail (ZAP baseline, `declared-cors` rescore,
backtick fix, Lab reruns) is Track L Securi-only evidence — never
Track P parity (§9.4). `CHARSET_MISSING` synth criterion is the amended
WHATWG-order one (BOM/meta/header, any source); synthpair `SYN-B10`
uses the stricter pair criterion (transport **and** meta absent).

### 15.2 Synthpair definition — frozen design (deploy still gated at E1)

Definition authority `SYNTHPAIR-DESIGN.md` §§2–6 + §3.4 above. Frozen
labels (exact strings frozen at E1; URLs identical for all 3 systems):

- Known-bad: `bench-bad.aigent-works.com` → `https://bench-bad.aigent-works.com/`
- Known-good: `bench-good.aigent-works.com` → `https://bench-good.aigent-works.com/`
- Separate registrable-subdomain hosts (headers/SPF/DMARC/CAA/cert are
  per-host); ports 80/443 only; no Basic auth / IP allowlist / bot wall;
  same-offset deploy on shared Sakura VPS via existing Caddy ACME
  (CT-log publication accepted at E1); TTL 300; bounded lifetime +
  teardown in E1 (§3.6). Self-signed certs rejected for Track P (§3.3).
- DNS per host (bad → good): SPF absent → `v=spf1 -all`; `_dmarc`
  absent → `v=DMARC1; p=reject; rua=mailto:dmarc@aigent-works.com`
  (exact string frozen; inheritance caveat §3.1 — parent chain captured
  with `dig TXT` at E1 prep, `SYN-DMARC`/`SYN-CAA` expected state written
  from served chain or `excludeFromPrimary`); CAA absent →
  `0 issue "letsencrypt.org"`; MX/DKIM absent both (unscored baseline).
  `robots.txt` identical both hosts (`User-agent: *` + `Allow: /`), hash-pinned.
- Hosting: Caddy `file_server`, 2 new site blocks, no new process/port
  (Option 1; Option 2 `reverse_proxy` only if fidelity probe fails).
  Bad: no security headers, no header-simulating metas, `Server`
  disclosure (secondary), `Content-Type: text/html` exactly (no charset),
  HTTP `200` direct. Good: frozen CSP/HSTS(`31536000; includeSubDomains`,
  no preload)/nosniff/DENY/referrer/permissions/COOP, `Server` stripped,
  charset present, HTTP→HTTPS `308`. Both: `Cache-Control: no-store`,
  no `encode`, `hide .*`, per-host JSON access logs (evidence).
- Content: same copy both hosts; trees `index.html` (primary),
  `about.html` (secondary mirror, excluded `linked-page-only`),
  `robots.txt`, `assets/{style.css,app.js,logo.svg,hero,
  jquery,bootstrap,old-info.html,partner.html}`. Same-host assets only
  (no CDN); deliberately non-WordPress-shaped. Vendor files from official
  archives at build only; SHA-256 per file + real SRI `sha384-…` for good.
- Items (design estimate — **freeze recounts; estimate never in results**):
  10 class-B on bad top page with good mirrors as negatives —
  `SYN-B01` inline handler, `SYN-B02` inline script, `SYN-B03`
  target-blank, `SYN-B04` img alt (one item, 2 locations), `SYN-B05`
  img size, `SYN-B06` password autocomplete, `SYN-B07` meta description,
  `SYN-B08` viewport, `SYN-B09` lang, `SYN-B10` charset pair — plus
  15 transport primary: `SYN-HDR-CSP/HSTS/XCTO/REFERRER/FRAME`,
  `SYN-MIXED-CSS/IMG/JS` (split), `SYN-SRI`, `SYN-LIB-JQUERY` (1.12.4) /
  `SYN-LIB-BOOTSTRAP` (3.3.7) advisory-candidate only, `SYN-FORM-HTTP`
  (attribute only, never submitted), `SYN-REDIRECT`, `SYN-SPF`, `SYN-DMARC`.
  Both-host negative controls: `SYN-CTRL-TITLE`, `SYN-CTRL-DEPRECATED`,
  `SYN-TLS-VALID`. Secondary (4): `SYN-HDR-PERMISSIONS`, `SYN-HDR-COOP`,
  `SYN-SERVER`/`SYN-SERVER-DISCLOSE`, `SYN-CAA`. No cookies set →
  cookie-flag/DKIM excluded from baseline primary for all systems.
- Manifest to author at E4: `ground-truth-trackp-v1.json`
  (`groundTruthVersion: synthpair-v1`, env `trackp-synthpair-v1`) per
  §4.1 + `SYNTHPAIR` §6 shape: snapshot = per-host file SHA-256s,
  captured headers, DNS (A/SPF/`_dmarc`/CAA/TTL), cert fields,
  Caddyfile-snippet hash, deploy timestamp; per-item `parityTier`
  per competitor pairing (§9.1 presumptions until Step 0 publishes
  the check; B-items presumed `incomparable` for competitor legs).
  Published `itemId`s never changed/reused; meaning change = new versioned file.

### 15.3 Exact submission payload fields per service (baseline, anonymous, manual)

All three systems receive the **identical URL string** (§3.1) in the
**same window** against the **same snapshot** (§8). One human, one
browser, one submission per pre-registered repeat. No scripts, no UI
scraping, no retry-into-success (Mediowl Art. 5(3); coremeo Art. 7(5)–(6);
§6 rule 6). Failed/timed-out/blocked = retained `unverified`/no-output
result in denominators, never a free re-roll. Record per run:
timestamp+timezone, exact URL, consent/terms version shown, toggles,
save method + artifact filename, outcome (§§6–7, §10).

| Field | Mediowl `[E2]` (`https://[競合A]/`) | coremeo-check `[E3]` (`https://[競合B]/security-check/`) | Securi (own system, §5) |
|---|---|---|---|
| URL field | Single landing-form URL input: exact frozen string, char-for-char. No extra path/query/credentials/instructions | Single URL input: **identical** frozen string. Nothing else | `createWebAudit` simple + public-detailed via normal public entry; no alias/injected transport/stubbed DNS |
| Consent / confirm per run | Confirm own/admin site + agree terms (Art. 4(2)) each run | Click “規約に同意して診断する” (Art. 2(1)); record consent text + scope version; scope change → reload + re-consent (Art. 2(3)); `STOP` if differs from E0 | n/a (own system); declare host class (M1 vs VPS serial 2 GB/4 GiB) |
| Toggles / options | None in baseline. **Do not** send company+email form; **do not** request PDF (Art. 3(2)/5(6); PDF = E5, 365-day retention) | Frozen: mail-auth **ON**, exposure check **OFF** (verify + screenshot before submit). No registration, result email, DKIM selectors, DNS-proof detailed check, Cookie/`security.txt` reliance (all E5) | n/a; passive boundary only (no login/form/exploit probes) |
| Account / identity | None. No account creation | None (guest). Registration = E5 only | Operator-held credential only for prod re-confirm probe, never recorded |
| Bot check | Turnstile if shown: complete manually; blocked → `STOP`, record no-output, do not circumvent | As shown; blocked/differing terms → `STOP` that service | n/a |
| Submit | Once per repeat; ~30 s guide time is not a guarantee; save on-screen result **immediately by hand** (readable ≤3 h, then auto-deleted) | Once per repeat; save complete per-item result same day incl. every 「確認できず」 row; never use re-diagnosis/history buttons | Once per repeat inside window; retain raw + normalized + predictions + resource + coverage (separate metric family) |
| Server fetch (published) | Input + linked ≤3 pages; robots honoured for non-input; AWS + Chrome UA; no form submit/exploit | GET/HEAD 80/443 only; top + first redirect + TLS + DNS; caps <1 MiB, 32 KiB hdrs, 5 s/req, 25 s total, 40 HTTP/100 DNS → 「確認できず」 | Code-enforced caps; bench access logs show observed counts (competitor counts `not observable` unless log-visible) |
| On-target rule | Own or admin-authorised only (Art. 4(1)); third-party refused | Own or properly authorised only (Art. 6/7(2)) | Operator-owned bench only for Track P |
| Retention accepted at E0 | No-form 3 h; URL log 30 d; (form 365 d = E5). Onward: software/version → OSV/NVD; explanation via Bedrock (no URL/body) | Anon record 1 y + consent log 1 y (salted IP hash, UA, URL, toggles, time) | Bundle retained off-host; teardown after export (§3.6) |

Prediction extraction (§9.2, frozen at E4): per-item assertions only
(aggregate scores/ranks ignored); `system,repeat,submittedUrl,itemId,
surface,predCategory,predConfidence,predSeverityWord,
predSeverityNumeric,locationNormalized,evidenceRef,rawArtifact,notes`.
Advisory (`SYN-LIB-*`) always `candidate`; unmapped severity or missing
evidence → `candidate`; duplicates merge (evidence retained);
greedy 1-to-1 confirmed-exact > confirmed-partial > candidate-exact >
candidate-partial. Headline = same `computeBenchmarkMetrics` version
(§15.1 hash) on frozen `synthpair-v1` GT for all systems.

### 15.4 Approval gates still open (nothing signed; silence ≠ approval)

Approval (g) recommendation remains **保留 / hold** (`APPROVALS-PENDING.md`
item (g); `APPROVAL-DECISION-SHEET.md` row (g)). Gates E0–E5 (§12) are
all **unsigned**. Approving one approves no other; E1 (hosting) approves
no submission; E2/E3 are separate per service.

| Gate | Still open — must fill/sign before |
|---|---|
| E0 terms/intended use | Step 0 re-capture of 7 pages (resolve real `[競合A]`/`[競合B]` URLs, terms revisions, change log vs E.1/E.2; carry unknowns: Mediowl headers/severity/TLS/mixed/cookies, coremeo headers/DKIM/onward/「最大8項目」); sign (a) manual-anon/no-form/no-automation, (b) publication scope (Mediowl Art. 9(2)/5(5)), (c) retention+onward acceptance. `STOP` if terms forbid intended use |
| E1 hosting `[E1-PRODUCTION]` | Confirm DNS control for `aigent-works.com` + CT-log acceptance; read-only captures (live Caddyfile/version/reload, parent SPF/DMARC/CAA chain, VPS IPv4/IPv6, RSS/`free`/disk baselines); resolve DMARC/CAA inheritance wording; sign exact diff/backup/rollback/window + quiet-window + prod re-confirmation plan (§3) |
| E4 freeze | Author + hash `ground-truth-trackp-v1.json` (currently missing), mapping tables (header granularity + severity bands + E.2 tiers), scope sheet, thresholds (inherited P≥95/R≥90/FPR≤5/evidence 100%), repeat plan (good-host FP claim = 3× zero-FP; bad-host n = E2/E3 number — both TBD), extraction owner/blind discipline. **Numeric parity margin still unchosen** — without an approved number: descriptive metrics only, no parity vocabulary (§9.2) |
| E2 Mediowl | Exact URLs (done above), repeats `〈n〉`, window `〈date/tz〉`, operator `〈name〉` — all TBD. Anonymous only; no form/PDF/account |
| E3 coremeo-check | Identical URLs, repeats/window/operator TBD; frozen toggles mail=ON/exposure=OFF; no registration/email/DKIM/detailed check |
| E5 expansions | Each separate (Mediowl PDF w/ real company/email; coremeo registered/exposure/detailed modes; 3rd host weak-TLS/WP/crawl; 3rd-party demo w/ written permission; paid plans). Baseline needs none |

Remaining blockers at this freeze: **B1** (no submission approved/performed),
**B2** (no bench hosts/certs/DNS; `synthpair-v1` GT unauthored),
**B4 Track-P part** (no Mediowl/coremeo or public-HTTPS Securi →
`predictions[]` adapter; §9.2 hand-extraction is interim, scorer still
required), **B9** (enumerated checks/severities largely unpublished →
several dimensions will stay `incomparable` even after a clean run),
**E4-margin** (no number approved anywhere). E1 unknowns and redacted
competitor URLs above must close inside E0/E1 prep. Juice `juice-v1`
and synth n=42 freezes are Securi baselines only — never parity (§9.4).

**Freeze verdict restated:** pins above are frozen for E0–E4 signing.
No competitor submission, hosting change, or external request was made
for this section. Track P parity remains **UNPROVEN / Blocked /
not measured** until E0–E4 pass and §§3–9 complete for a named
dimension with frozen GT version + date.

## 16. Synthpair-v1 ground truth authored (prep draft) — 2026-12-13 (append-only; PREP ONLY, no hosting/submission)

- Status: **PREP ONLY.** The missing `synthpair-v1` ground-truth file now
  exists as a pre-E1 draft. **No DNS was created, no Caddyfile was
  changed, nothing was deployed, and no competitor submission or
  external request was made.** This section supersedes only the
  `DOES NOT EXIST` cell for `ground-truth-trackp-v1.json` in §15.1;
  §15 remains the frozen record of its issuance-time state. This file
  is **not** the Gate E4 freeze: blockers B2, B4 (Track P part), and
  the E4 margin all stand (below).
- File: `poc/tools/bench-synth/ground-truth-trackp-v1.json`
  (`groundTruthVersion: synthpair-v1`, environment
  `trackp-synthpair-v1`, `schemaVersion: 1`). Schema mirrors
  `juice-ground-truth.json` (`schemaVersion`/`freezeStatus`/
  `environment`/`passiveScope`/`severityLevelMapping`/
  `severityRule`/`vulnTypeVocabulary`/`scorerUsage`/
  `itemFieldGuide`/`summary`/`items`, juice item field set plus
  `parityTier`), with `environment.snapshot` per `SYNTHPAIR-DESIGN.md`
  §6. Validated locally: JSON parses (`python3 -m json.tool`), all
  items carry the §4.1 field set, `vulnType`s are all in the file
  vocabulary, and the 24-item primary projection feeds
  `computeBenchmarkMetrics` without error (empty-prediction and
  synthetic perfect-prediction probes; all-`unconfirmed` semantics
  below). Never feed this file directly to the scorer — a Track P
  adapter projection is still required (B4).

| Pin | Value |
|---|---|
| SHA-256 (authoring) | `add07aae54e12d16a14ba47cf1eb73328cddc17333f2a179dcfc0143e92d2af6` |
| `freezeStatus` | `PREP DRAFT authored 2026-12-13. NOT E4-frozen…` (full text in file header) |
| Total items | **74** |
| Primary positives (`excludeFromPrimary=false`) | **24** = 10 class-B (`SYN-B01`–`SYN-B10`) + 14 transport (`SYN-HDR-CSP/HSTS/XCTO/REFERRER/FRAME`, `SYN-MIXED-CSS/IMG/JS`, `SYN-SRI`, `SYN-LIB-JQUERY`/`SYN-LIB-BOOTSTRAP` advisory-candidate, `SYN-FORM-HTTP`, `SYN-REDIRECT`, `SYN-SPF`) |
| Positive items total | 33 (24 primary + 4 secondary + 1 DMARC pending + 4 about mirrors) |
| Negative items (`expectedCategory=null`) | **41** (24 good mirrors of primaries + 4 secondary mirrors + 6 both-host controls `SYN-CTRL-TITLE`/`SYN-CTRL-DEPRECATED`/`SYN-TLS-VALID` × bad+good + 1 DMARC-good mirror + 4 about-good mirrors + 2 not-planted unscored DKIM/cookie-flags) |
| Excluded from primary | 50 (all 41 negatives + 4 secondary positives `SYN-HDR-PERMISSIONS`/`SYN-HDR-COOP`/`SYN-SERVER-DISCLOSE`/`SYN-CAA` + `SYN-DMARC` + 4 about bad mirrors) |
| Verification | **all 74 `unconfirmed`** at authoring (nothing deployed to confirm) |

Conservative-labelling decisions recorded in the file (auditable
reasons in item `notes`/`excludeReason`):

- Labels claim **only what the pair enforces by construction** once
  built to the intended snapshot values (exact good-host header set,
  bad-host header absence, `text/html` vs `text/html; charset=utf-8`
  legs, http `200` vs `308` legs, exact-hostname SPF/DNS records,
  self-hosted jQuery 1.12.4 / Bootstrap 3.3.7, static markup
  attributes). Everything that cannot exist before deploy is
  `PENDING_E1` in `environment.snapshot` — per-file SHA-256, SRI
  `sha384` values, certificate issuer/serial/`notAfter`, A/AAAA
  values, parent-domain TXT chain, Caddyfile snippet hash, deploy
  timestamp (`null`). No hash, address, serial, or timestamp was
  invented. E1 fidelity probes capture these, then Gate E4 re-freezes
  (new hash + recount) before any scored run.
- **`SYN-DMARC` is excluded from primary** (`parent-policy-inheritance`
  pending, `SYNTHPAIR` §2.3 option (c) path): subdomain `_dmarc`
  absence alone does not enforce missing DMARC while the
  organisational-domain chain is unknown (no DNS exists today). This
  is why the recount is **24** primaries, not the §6/§15.2 design
  estimate of 25 — the estimate was never a result. E4 may reinstate
  DMARC (redefined expected state or option-(a) plant) only from the
  captured parent chain, with the decision recorded. `SYN-CAA`
  wording likewise pending the served chain (secondary tier).
- Advisory `cve` fields are `null` at authoring: exact
  `component`/`version` are enforced by construction, but CVE/advisory
  IDs are knowledge-base facts to pin from the frozen advisory
  snapshot at E4 build (B11), not asserted here.
- Scorer `target` is the **full submitted URL including host**
  (`https://bench-bad.aigent-works.com/` vs `…-good…/`), deliberately
  deviating from juice-v1 path-only targets: path-only keys would let
  a good-host prediction match a bad-host positive. The future Track P
  adapter must preserve origin in `target` (§4.1 normalization
  exception recorded in `scorerUsage`). Excluded positives carry
  `target=null` (juice convention); negatives keep full-URL targets.
- `parityTier` per item records the Securi leg plus presumed
  Mediowl/coremeo tiers from the 2026-12-13 capture (§9.1): class-B
  and generic-header items presumed `incomparable` for competitor
  legs until Step 0 publishes the specific check; SPF (and DMARC if reinstated), mixed-content, form and redirect are
  `primary-candidate` for coremeo-check; library items are
  Mediowl `secondary-candidate` only. Presumptions are not results.
- The `http://` old-info **anchor** is recorded as non-scored context
  (navigation, not a subresource — not a mixed-content item); MX
  absence and no-cookie state are likewise explicit unscored context.

### 16.1 Remaining gates after this authoring (nothing approved by it)

| Gate / item | Still open |
|---|---|
| E0 terms/intended use | Unsigned. Step 0 re-capture (7 pages, real `[競合A]`/`[競合B]` URLs, unknown list) still required (§2, §15.4) |
| **E1 hosting + DNS `[E1-PRODUCTION]` — still approval-blocked** | Unsigned §3 production change: DNS control confirmation + CT-log acceptance, read-only live captures (Caddyfile/version/reload, parent SPF/DMARC/CAA chain, IPv6, resource baselines), exact diff/backup/rollback/window. Until E1 + fidelity probes pass, every `PENDING_E1` snapshot field stays empty, B2 stands, and no item is live-validated |
| E4 freeze | This draft must be re-frozen after E1 (snapshot capture + `verification` flips + recount + new hash) together with mapping tables, scope sheet, thresholds, repeat plan. **Numeric parity margin still unchosen** (§4, §15.4): without an approved number, descriptive metrics only — no parity verdict vocabulary |
| E2 / E3 submissions | Unsigned, separate per service; repeats/window/operator still TBD. No submission was made for this section |
| B4 (Track P adapter) | Still missing: no adapter projects this GT or a public-HTTPS Securi/competitor report into scorer `predictions[]`; §9.2 hand-extraction remains the interim path |

**Status restated:** `synthpair-v1` GT authored as a prep draft and
pinned above; hosting, DNS, certificates, E4 freeze, margin, and all
submissions remain gated and unexecuted. Every Track P parity
dimension remains **Blocked / not measured** (§11).




