# Lab detail-mode passive expansion — design proposal (2026-12-13)

> **【履歴】** 本書は `securi-oss-audit-v2/` の時点記録（履歴コーパス）です。現行の主張は [docs/INDEX.md](../docs/INDEX.md) の正本で確認してください。承認状態は [APPROVAL-REGISTRY](../docs/operations/APPROVAL-REGISTRY.md)、インフラの数値は [INFRASTRUCTURE](../docs/operations/INFRASTRUCTURE.md) が正本です。本文の数値や主張は、記録された時点のものとして読んでください。

Status: **design only.** No runner was edited and no scan was run for this
document. Every count, version, and resource figure below comes from reading
source, listing vendored trees, or local binary introspection (`--help`,
`--list-modules`, `javap` on the installed ZAP add-on). Figures that were not
measured are marked `UNKNOWN` with the spike that must measure them (§9).

Scope: additive, **Lab-only** profiles for the existing detail-mode tools
(Nuclei, ZAP, Wapiti). Nothing here widens the production simple/tls paths,
widens `poc/src/policy.mjs`, or deploys anything to the 2 GB VPS. The VPS
column exists only to prove non-fit and to make accidental deployment
self-evidently wrong (§3).

## 1. Sources read

| Source | What was taken from it |
|---|---|
| `poc/src/modes.mjs` | Detail tool set and caps: `LAB_TOOLS`/`DEFAULT_LAB_TOOLS` (:702-704), `NUCLEI_TAGS`/`NUCLEI_EXCLUDED_TAGS` (:706-710), `WAPITI_MODULES` (:712-714), `NIKTO_TUNING` (:716), ZAP loopback config (:718-722), `assertLabTarget`/`zapIncludePattern` (:725-736), `labToolArgs` (:739-773), runners and timeouts (:801-915) |
| `poc/src/policy.mjs` | Target classification and the mode gate: `LAB_TARGET`/`LAB_ORIGIN` (:6-7), `classifyTarget` (:43-76), `assertModeAllowed` detail pin (:91-98) |
| `poc/zap/plan-lab.template.yaml` | Current ZAP automation plan: spider limits, `passiveScan-wait`, active-scan rule pin (:60-99) |
| `poc/tools/lab/nuclei-runner.mjs` | Lab gate, template-selection gate, argv builder, defaults (:22-31, :152-245) |
| `poc/tools/lab/wapiti-runner.mjs` | Read-only module allowlist, forbidden list, argv builder (:26-61, :212-235, :386-398) |
| `poc/tools/lab/zap-runner.mjs` + `zap-baseline-wrapper.py` | Ingest-first design, launch gate, script resolution, loopback wrapper (`zap-runner.mjs:5-13`, `:315-353`; wrapper :41-55, :61-64) |
| `poc/tools/lab/README-nuclei.md`, `README-wapiti.md`, `README-zap.md` | Documented gates and prohibitions each runner already enforces |
| `securi-oss-audit-v2/LAB-BINARIES.md` | Verified M1 availability: nuclei 3.11.1, wapiti 3.2.3 venv, ZAP 2.17.1 + JDK 17 (§1-3 and verified update) |
| `securi-oss-audit-v2/VPS-RESOURCES.md`, `VPS-LIMITS-AUDIT.md` | VPS 2 GB-class caps: 512m containers, scenario-B cap sum 2048/2048 MiB |
| `securi-oss-audit-v2/PASSIVE-COVERAGE-GAP.md` | Production passive confidence model (version evidence is candidate-only) |
| Vendored trees (read-only counts) | `tools/nuclei-templates/http/` category counts; `tools/wapiti-venv` 151 MB; ZAP `.app` 414 MB + home 201 MB |

Versions pinned by the existing code and verified present on this M1:
nuclei 3.11.1, wapiti 3.2.3 (`wapiti3` + `greenlet` 3.5.6), ZAP 2.17.1 with
keg-only OpenJDK 17 — `LAB-BINARIES.md` verified-update table.

## 2. Current detail-mode configuration (baseline)

### 2.1 Targets and gates

- `modes.mjs` detail accepts exactly one target:
  `http://127.0.0.1:3000` — `policy.mjs:6-7` (`LAB_TARGET`/`LAB_ORIGIN`) and
  the exact protocol/host/port check at `policy.mjs:95-97`. `localhost`, any
  other port, credentials in URL, and every non-loopback host are refused.
- `assertLabTarget` (`modes.mjs:725-729`) re-checks the mode gate at argv
  construction time and rejects URL characters that could affect regex/YAML.
- `run-lab.mjs` and the three lab runners use a *different*, operator-supplied
  allowlist mechanism (`--allow-host`, exact host match, empty list denies
  all; `nuclei-runner.mjs:152-165`, `wapiti-runner.mjs:350-363`,
  `zap-runner.mjs:69-104`). That mechanism can name a public host. §3.3
  proposes closing that gap for the new profiles before any of them launch.
- ZAP callback listeners are pinned to loopback in `modes.mjs`
  (`oast.callback.localaddr=127.0.0.1`, `callback.localaddr=127.0.0.1`,
  :718-722), and the lab launch wrapper refuses non-loopback targets before
  spawning (`zap-baseline-wrapper.py:41-55`).

### 2.2 Nuclei today

- `MODES`: tags `misconfig,tech,cve,xss,sqli`; excluded tags
  `dos,fuzz,intrusive,brute-force,default-login,token-spray,oast,exposure,panel,ssrf,lfi,rce,file-upload`
  (`modes.mjs:706-710`). Args: `-t tools/nuclei-templates/http -ni -duc
  -rl 20 -timeout 10`, JSONL out, 30 min tool timeout (:743-750, :816).
  `xss`/`sqli` are the only *active* (payload-sending) tags; the comment at
  :705 states this intent.
- Lab runner: caller must name tags and/or ids (`validateTemplateSelection`,
  `nuclei-runner.mjs:171-184`); `-c 1` serial, default rate 10/s, default
  timeout 180 s/target, `-disable-update-check` (:200-245). It has **no**
  built-in excluded-tag list — safety depends entirely on the caller's tags.
  Any expansion shipped through this runner must add the exclusion manifest
  (§4.1), because tags alone have already proven insufficient as a boundary.

### 2.3 Wapiti today (two different sets — keep both, do not merge silently)

- `modes.mjs` (Juice Shop detail): modules
  `xss,sql,crlf,csrf,cookieflags,csp,http_headers,permanentxss,redirect`
  (:712-714) — an *active* set, with folder scope, two GET seeds
  (`/rest/products/search?q=apple`, `/api/Products`), capped crawl
  (`--max-links-per-page 40`, `--max-parameters 10`, `--tasks 3`), 20 min
  timeout (:751-761, :832).
- Lab runner: read-only subset only — `cookieflags,csp,ssl,wapp`
  (`wapiti-runner.mjs:26-34`), `--level 1 --scope url`, timeout default
  120 s (:386-398); every active module name is rejected with
  `FORBIDDEN_MODULE` (:40-61, :223-232). `LAB-BINARIES.md` §3 already notes
  the two paths intentionally allow different sets.

### 2.4 ZAP today

- `modes.mjs` plan (`plan-lab.template.yaml`): context pinned to the lab
  URL regex, three GET spiders (root depth 3, two API seeds depth 1,
  robots/sitemap/git/svn parsing off), `passiveScan-wait` 2 min — i.e.
  **all default passive rules already run** — then an active scan pinned to
  ten rule IDs (40003, 40012, 40014, 40016-40022) at low strength with
  `defaultThreshold: off` (:57-99). 30 min tool timeout (`modes.mjs:880`).
- Lab runner: ingest-only by default; launch (`--launch-zap`) requires the
  explicit flag plus allowlist, resolves `zap-baseline.py` via explicit
  path → real script beside `zap.sh` → bundled loopback wrapper, fail-closed
  (`zap-runner.mjs:315-353`, :354-398).

### 2.5 Vendored nuclei template inventory (measured 2026-12-13)

`tools/nuclei-templates/http/` — 101 MB on disk, 17 categories:

| Category dir | Templates | Passive character (design judgement, §4.1) |
|---|---:|---|
| `cves/` | 4,849 | Mixed; filtered GET subset only |
| `vulnerabilities/` | 969 | Mixed (xss/sqli/ssrf/lfi/rce live here) — active, out of scope |
| `technologies/` | 1,182 | Mostly fingerprint GETs — passive-safe with filters |
| `misconfiguration/` | 1,018 | Mostly header/status checks — passive-safe with filters |
| `osint/` | 1,078 | DNS/data-source lookups — egress, defer |
| `exposures/` | 716 | Known-path GET probes (`.git`, `.env`, …) — lab GET-probe tier, not true passive |
| `exposed-panels/` | 1,600 | Admin-path probes — noisy, defer |
| `default-logins/` | 356 | Credential attempts — reject |
| `token-spray/` | 247 | Credential attempts — reject |
| `takeovers/` | 73 | DNS CNAME checks — meaningless on loopback, defer |
| `iot/` | 67 | Device probes — reject for web lab |
| `miscellaneous/` | 55 | Mixed; per-template review only |
| `cnvd/` | 43 | CVE-like; filtered GET subset candidate |
| `credential-stuffing/` | 14 | Reject |
| `fuzzing/` | 12 | Reject (fuzzing) |
| `honeypot/` | 5 | Reject (deception probes) |
| `javascript/` | 1 | JS-execution templates — reject for passive profiles |

A read-only tag sample (first 2,000 files) confirms the danger of tag-only
selection: `intrusive`/`fuzz` markers appear scattered across categories,
and `exposure`, `panel`, `oast`, `ssrf`, `rce` tags cross-cut folders. Hence
the manifest filter in §4.1 rather than a bigger `-tags` list.

## 3. The Lab-only firewall (applies to every proposal below)

"Lab-only" is enforced by five independent barriers. An expansion is shippable
only if all five still hold after it lands. VPS cost is irrelevant *because*
barriers 3-4 keep the tools off the VPS; if any barrier is removed, the VPS
column in §8 becomes the operative sizing — and every row there is NO-GO.

### 3.1 Network barrier — loopback target only

- `modes.mjs` profiles: target stays pinned to `http://127.0.0.1:3000`
  (`policy.mjs:95-97`). No proposal adds a host, port, scheme, or wildcard.
- ZAP listeners stay loopback-pinned (`modes.mjs:718-722`); the wrapper's
  `is_loopback_target` refusal stays in front of every lab launch
  (`zap-baseline-wrapper.py:53-55`).
- Nuclei/Wapiti expansions send only to that one origin. Known-path GET
  probes (§4.1 N3) still resolve to `127.0.0.1` — path probing a disposable
  loopback app is the accepted lab risk; the same templates against any
  routed host would be an active scan and are out of scope.

### 3.2 Code barrier — single argv construction site

- `modes.mjs labToolArgs` (:739-773) remains the only place detail argv is
  built; new profiles are new tag/module/rule constants beside
  `NUCLEI_TAGS`/`WAPITI_MODULES`, never caller-supplied strings.
- Lab-runner profiles get the loopback predicate of §3.3 *inside* each
  runner's gate, before argv construction — mirroring how
  `validateModules`/`validateTemplateSelection` already fail closed.

### 3.3 Lab-runner hardening required before launch profiles ship

The lab runners' operator allowlist can currently name a public host
(`run-lab.mjs:133-143` even accepts `*.suffix` wildcard entries at the common
gate, with per-runner re-checks). Before any *new* launch profile is enabled:

1. Add a shared `isLoopbackHost` predicate (127.0.0.1 / localhost / ::1 only,
   credentials and wildcard entries rejected) required by every new passive
   profile's `validate*Options`, in addition to the existing allowlist check.
   Existing ingest-only and modes paths are unchanged.
2. Unit tests with fake exec (the pattern all three lab runners already use)
   asserting: public host denied even when allowlisted, wildcard denied,
   credential-bearing URL denied, and argv contains no non-loopback target.
3. `zap-baseline-wrapper.py` keeps refusing non-loopback with exit 2
   (already true) — new ZAP launch profiles must route through it or through
   the `modes.mjs` plan, never a new direct `zap.sh -quickurl` call site.

### 3.4 Deployment barrier — nothing to deploy, nowhere to deploy it

- Verified by tree search for this design: no reference to nuclei, wapiti,
  or zap exists under `poc/deploy/`; binaries live only in `tools/`
  (vendored templates, `tools/wapiti-venv`, `/Applications/ZAP.app`), none
  of which any VPS install script copies.
- Acceptance test for landing any implementation: `grep -riE
  'nuclei|wapiti|zaproxy|zap\.sh' poc/deploy poc/src/web-*.mjs` must stay
  empty for production paths, and the VPS must still answer
  `command -v nuclei wapiti zap zap.sh` with *not found* (parent-run check,
  §9). A profile that needs a new binary on the VPS is rejected by design.
- Template/tool updates stay manual and version-pinned (nuclei
  `-ni -duc` / `-disable-update-check`; wapiti never `--update`; ZAP plan
  pins add-on versions) — no auto-update egress from the lab host either.

### 3.5 Resource barrier — the VPS could not run this accidentally

The production host is 2 GB-class with 512m/512m-swap-off container caps;
the steady detailed-diagnosis cap sum already reaches 2048/2048 MiB
(`VPS-LIMITS-AUDIT.md` scenario B). ZAP's JVM heap alone (1-2 GiB class,
`LAB-BINARIES.md` §1) exceeds a 512m cap, so an accidental deployment fails
loudly (OOM-kill) rather than degrading silently. That is a backstop, not a
plan — barriers 3.1-3.4 are the plan.

## 4. Proposals

Tiers used below. **P0 true passive**: conclusions drawn from responses to
GETs the crawl already makes (root/seeds), no extra target requests beyond
the existing spider/crawl budget. **P1 lab GET-probe**: extra GETs to
well-known paths on the disposable loopback app, no payloads, no methods
beyond GET, no credential/OAST behaviour. P1 is acceptable *only* because
the target is loopback Juice Shop; it must never be described as passive
for any other target. Existing active detail behaviour (nuclei `xss`/`sqli`
tags, wapiti active modules, ZAP active rule IDs) is unchanged and out of
scope for expansion.

### 4.1 Nuclei — passive-safe template categories

**Core design point: tags are not a safety boundary.** The vendored corpus
cross-cuts tags (`intrusive`, `oast`, `fuzz` appear inside otherwise
benign-looking categories), and the lab runner currently forwards caller
tags verbatim. Every nuclei profile below therefore requires a
**reviewed manifest filter** applied offline to the vendored YAML before a
template id may run:

- include only templates whose request is a single HTTP GET (method
  GET/HEAD, no `payloads:`, no `fuzzing:`, no `interactsh:`/OAST matcher,
  no `javascript:`/`code:` execution block, no `stop-at-first-match`
  multi-step flows, no credential or token spray variables);
- exclude any template carrying `intrusive`, `fuzz`, `oast`, `dos`,
  `brute-force`, `default-login`, `token-spray`, `ssrf`, `lfi`, `rce`,
  `file-upload` tags (the existing `NUCLEI_EXCLUDED_TAGS` set, reused);
- emit the surviving ids as a checked-in allowlist file with the template
  corpus version recorded beside it; regenerate-and-diff is part of any
  template update. Counts in §8 are `UNKNOWN` until the spike runs this
  filter — do not estimate them into an approval.

| Profile | Selection | Tier | Rationale / limits |
|---|---|---|---|
| **N0 (no change, harden)** | Existing `misconfig,tech,cve,xss,sqli` + existing exclusions, `modes.mjs` only | P0+P1+active today | Ship the manifest filter *under* the current tags first. This converts today's tag-trust into an auditable id list without changing coverage. `cve` templates that fail the filter drop out — expected FP/coverage delta must be reported, not hidden. |
| **N1 tech+misconfig completion** | `technologies/` (1,182) + `misconfiguration/` (1,018), manifest-filtered | P0 (root/seed GET responses) | These categories are already nominally in via `tech`/`misconfig` tags; N1 makes coverage explicit by directory+manifest instead of tag coincidence, and adds severity-info/low fingerprint templates the tag set may miss. Still GET-only, rate 20/s (modes) / 10/s (lab). |
| **N2 CVE GET subset** | `cves/` (4,849) + `cnvd/` (43), manifest-filtered, GET-only subset | P0/P1 boundary | Most CVE templates probe a version-specific path (P1); a minority match only the root response (P0). The manifest records which. Version-match findings stay **candidate-only** (spoofable `Server`/banner evidence, per `PASSIVE-COVERAGE-GAP.md` #39-40) — never upgraded to confirmed by this profile. Exclude `cve` templates needing OAST, payloads, or non-GET methods even if tagged `cve`. |
| **N3 exposures GET-probe** | `exposures/` (716), manifest-filtered, `exposure` tag *removed from exclusions for this profile only* | **P1 lab-only** | Well-known-path GETs (`.git/HEAD`, `.env`, debug/config paths). Genuine value on Juice Shop (also exercises SPA-fallback FP handling). Explicitly *not* passive: ~hundreds of extra GETs. Lab profile only; never added to a default tool set; findings require status+body confirmation in normalize, not status alone. |
| **N4 miscellaneous review** | `miscellaneous/` (55), per-template manifest review | Mixed | Small enough for manual review. Anything not clearly P0/P1 stays out. Low priority. |

Explicitly rejected for passive profiles (any tier):

- `default-logins/`, `credential-stuffing/`, `token-spray/` — credential attempts.
- `fuzzing/`, and any template with fuzzing/payload sections — fuzzing.
- `vulnerabilities/` injection families beyond the already-active
  `xss`/`sqli` tags — payload-sending; stays in the existing active profile.
- `exposed-panels/` (1,600) for now — admin-path probing is P1 at best,
  high request/noise cost, poor Juice Shop signal. Revisit only with
  measured FP data from N3.
- `osint/` (1,078) — third-party data-source/DNS egress; breaks the
  offline/no-egress posture (`-ni -duc`).
- `takeovers/` (73) — DNS CNAME analysis; meaningless for `127.0.0.1` and
  requires DNS egress. Defer indefinitely for loopback profiles.
- `iot/`, `honeypot/`, `javascript/`, `code:` templates — device probes,
  deception probes, and code execution respectively.

Implementation shape (for the implementing session, not done here):
one new exported constant beside `NUCLEI_TAGS` (e.g. passive-profile id
lists loaded from the manifest file), `-id` list passed by `labToolArgs`
for the chosen profile, existing `-etags` kept as belt-and-braces, rate and
timeout unchanged. Lab runner gains the same manifest check inside
`validateTemplateSelection`'s callers — caller tags alone no longer
sufficient for launch profiles (§3.3).

### 4.2 ZAP — passive scan rules

**Baseline fact:** passive rules already all run under `passiveScan-wait`
in the modes plan. The expansion value is therefore not "turn passive on"
but (a) *pinning* the passive set explicitly so add-on updates cannot
silently widen it, (b) demoting known noisy rules to candidate/info so
detail reports stop drowning signal, and (c) gaining the rules the current
plan's brevity under-uses on spidered API responses. Rule IDs below were
extracted 2026-12-13 from the installed `pscanrules-release-79.zap`
(`getPluginId` constants via `javap`); IDs marked `verify` must be
re-confirmed against the pinned add-on at implementation time — ZAP 2.17.1
bundles `pscanrules-release-79` and `ascanrules-release-84`
(`plan-lab.template.yaml:5`).

| Group | Rule (pluginId) | Disposition |
|---|---|---|
| Header/cookie/TLS core | CSP missing 10038, CSP 10055, HSTS 10035, `X-Content-Type-Options` 10021, anti-clickjacking 10020, content-type missing 10019, cache-control 10015, cookie Secure 10011, HttpOnly 10010, SameSite 10054, loosely-scoped cookie `verify` | **Z-P0 enabled, pinned.** Direct overlap with production passive checks — value is parity/diff against the lab app, and per-instance evidence ZAP attaches. |
| Disclosure (candidate-only) | Server header 10036, `X-Powered-By` 10037, server version 20020, `X-AspNet-Version` 10061, backend server 10039, Chrome logger 10052, X-Debug-Token 10056, debug errors 10023, suspicious comments 10027, hash disclosure 10097, timestamp 10096, in-page banner 10009, info-in-URL 10024, referrer disclosure 10025, session-id-in-URL `verify` (extraction returned 1 — re-check), private-address disclosure `verify` (same) | **Z-P0 enabled but normalized as candidate/info**, mirroring `PASSIVE-COVERAGE-GAP.md` confidence rules. Version-bearing rules never feed CVE confirmation alone. |
| Response-shape | Directory browsing 10033 (marker on spidered response), big redirects 10044, charset mismatch `verify`, user-controlled charset 10030 | **Z-P0 enabled.** Passive reading of already-fetched responses only. |
| Form/content, spider-fed | Mixed content 10040, cross-domain script inclusion 10017, cross-domain misconfiguration 10098, insecure form load 10041, insecure form POST 10042, CSRF countermeasures 10202, link target 10108, modern-app detection 10109, polyfill CDN 10115, SRI attribute `verify`, application error `verify` | **Z-P0 enabled.** Form rules judge token *presence* in fetched forms; no submission. |
| Noisy / reflection-observing | PII 10062, username-in-IDOR 10057, user-controlled cookie 10029, HTML attributes 10031, JS events 10043, open redirect 10028, retrieved-from-cache 10050, timestamp already above, ZAP version 10116 (self-disclosure noise on lab), ViewState 10032, JSF ViewState `verify`, JSONP/JSO `verify` | **Z-P1 candidate-only or disabled by default.** reflection rules need spidered parameters and are FP-prone; PII/IDOR patterns hit test data. Keep available behind an explicit profile flag; never in the default pin. |
| Probe-like, exclude from P0 | HeartBleed 10034 | **Excluded from passive profiles.** Despite living in the passive add-on, HeartBleed checking is probe-shaped; classify lab-active and leave to a separately approved profile if ever wanted. Against loopback Juice Shop over plain HTTP it has no signal anyway. |

Implementation shape: a new lab plan template (or `policyDefinition`-style
pinning for the passive scanner — exact automation-framework job/config
keys for `pscan-alpha-0.6.0` + `automation-beta-0.62.0` are a spike task,
§9; do not guess keys into code) with `failOnError: true` retained so an
unknown/stale rule ID fails the run instead of silently skipping. The
`modes.mjs` plan keeps its current default-passive behaviour until the
pinned profile is proven equal-or-better on Juice Shop; then modes adopts
the pin by swapping the template file only. Lab `zap-runner` ingest path
needs no change (it validates whatever JSON it is given); any new *launch*
profile routes through §3.3.

Resource character: passive-rule CPU is negligible next to JVM startup and
spidering. The cost driver is ZAP itself, unchanged by this proposal (§8).

### 4.3 Wapiti — passive modules and headless crawling

Module inventory verified with `wapiti --list-modules` (3.2.3, this host).
Current sets: modes active set (§2.3) and lab read-only set
`cookieflags,csp,ssl,wapp`. Proposed classification for expansion:

| Wapiti module | Tier | Disposition |
|---|---|---|
| `cookieflags`, `csp`, `http_headers`, `ssl` | P0 | **W-P0.** Header/cookie/cert judgement on fetched responses. `http_headers` is the one addition vs today's lab set; `ssl` already there. |
| `wapp`, `htp` | P0 | **W-P0.** Technology identification from fetched banners/bodies (`htp` = HashThePlanet). Candidate-only for version claims. |
| `https_redirect` | P0 (lab caveat) | **W-P0, lab-adapted.** Checks http→https redirect behaviour; against `127.0.0.1:3000` plain HTTP it will (correctly) report absence — useful as a negative control, expect a standing finding. |
| `cms`, `network_device` | P1 | **W-P1 optional.** Base/version-detection classes; detection uses known-path GETs. Enable only with the known-path budget counted, and only in lab profile. |
| `methods` | P1 | **W-P1 optional, lab only.** Probes uncommon HTTP methods (OPTIONS etc.). Extra requests beyond GET; not passive, not destructive. Off by default. |
| `csrf` | P1-borderline | **Defer to W-P1 review.** Form-token presence is passive, but the module's request behaviour should be confirmed in spike (access-log diff) before classification. Already in modes active set; do not also claim it passive until verified. |
| `takeover` | — | **Reject for loopback profiles.** DNS CNAME analysis; needs subdomain scope + DNS egress, no signal on 127.0.0.1. |
| `backup`, `buster`, `nikto`, `brute_login_form`, `wp_enum` | — | **Reject.** Path brute-force / credential / enumeration probing. (`buster`/`backup` also already excluded by modes comment :711.) |
| `exec`, `file`, `sql`, `timesql`, `ldap`, `xss`, `permanentxss`, `crlf`, `redirect`, `ssrf`, `upload`, `xxe`, `log4shell`, `shellshock`, `spring4shell`, `htaccess` | — | **Reject for passive profiles.** Payload-sending active modules. `xss,sql,crlf,permanentxss,redirect` remain available only in the existing modes active profile, unchanged. |

Headless profile **W-H1** (separate, last to ship): Wapiti 3.2.3 supports
`--headless {no,hidden,visible}` (Firefox headless crawler via
`wapiti_arsenic`, `--wait` settle time). Proposal: `--headless hidden`
with **W-P0 modules only**, `--scope folder` capped like modes today
(`--max-links-per-page`, `--max-parameters`, `--tasks 1` — headless is
single-browser serial), explicit `--wait` bound, session dir per-run as
today. Purpose: discover SPA/API endpoints the static crawler misses on
Juice Shop (the same gap the modes ZAP seeds paper over,
`plan-lab.template.yaml:32`). Honest labelling: headless browsing
*executes target JavaScript* — it is lab-active by nature, loopback-only,
and the enabling reason is endpoint discovery for the P0 modules, not
JS vulnerability hunting. `visible` mode is never used in automation.

Implementation shape: extend the lab runner's `READ_ONLY_MODULES` with
`http_headers`, `https_redirect`, `htp` (W-P0 becomes
`cookieflags,csp,ssl,wapp,http_headers,https_redirect,htp`); `cms`,
`methods` join only as an explicit opt-in list after spike verification.
`buildWapitiArgs` keeps `--level 1`; headless flags are runner-owned
constants, rejected from `extraArgs` like `--level` today
(`wapiti-runner.mjs:269-277`). Modes active set untouched.

## 5. What deliberately does not change

- Production simple/tls modes, `policy.mjs` gates, report wording, and the
  VPS deployment — untouched. No new normalizer is needed: nuclei JSONL,
  wapiti JSON, and ZAP JSON shapes are unchanged by profile selection;
  existing `normalizeNuclei`/`normalizeWapiti`/`normalizeZap` consume them.
  Candidate-only demotion (§4.1 N2, §4.2 disclosure group) is a
  normalize/severity-mapping decision for the implementing session.
- Nikto: no change (opt-in only, DB commercial-use question open,
  `modes.mjs:701-704`). Wapiti's `nikto` module stays forbidden in lab.
- Active detail coverage (nuclei xss/sqli, wapiti active modules, ZAP
  active IDs 40003/40012/40014/40016-40022): unchanged, neither expanded
  nor claimed as passive.

## 6. Sequencing (implementation order, for a later session)

1. **Harden first (no new coverage):** nuclei manifest filter under N0;
   lab-runner loopback predicate (§3.3) with fake-exec tests. Landing only
   these changes no findings — it makes every later profile auditable.
2. **N1 + N2:** manifest-filtered tech/misconfig completion and CVE GET
   subset in `modes.mjs` behind the same tags-plus-manifest check; report
   template-count and Juice Shop finding deltas vs baseline.
3. **Z-P0 pin:** spike the exact passive-policy schema (§9), land the
   pinned plan template, prove equal-or-better vs default-passive baseline
   on the same Juice Shop run, then swap the modes template.
4. **W-P0:** extend lab `READ_ONLY_MODULES`; modes keeps its active set.
   Verify `csrf` request behaviour here (access-log diff) before any
   W-P1 (`cms`/`methods`) opt-in.
5. **N3 exposures, then W-H1 headless — last, separately approved.** Both
   exceed P0 (extra GET probes; JS execution). Each needs its own
   finding-quality review on Juice Shop before becoming any default.

Each step: existing lab-runner unit tests stay green (fake exec, no real
binary), plus new argv/gate assertions for the profile added. No step
touches `poc/src/policy.mjs`, production web-* paths, or deploy scripts.

## 7. Risks and false-positive handling

- **Banner/version FP (N2, Z-P0 disclosure, W-P0 `wapp`/`htp`):** version
  evidence is spoofable and stale-able. All three proposals inherit the
  production rule: candidate-only, never sole-input CVE confirmation
  (`PASSIVE-COVERAGE-GAP.md` #39-40, #19).
- **SPA fallback FP (N3, W-P1 `cms`):** Juice Shop serves index.html for
  unknown paths, so status-only known-path checks will false-positive.
  N3 findings require body confirmation in normalize; measure the FP rate
  in spike before keeping the profile.
- **Reflection-rule noise (Z-P1):** user-controlled-* rules observe
  reflected spider input; on a training app they fire constantly. Default
  off, candidate-only if enabled.
- **Lab runner allowlist widening (§3.3):** the one pre-existing path by
  which a public host could be launched today. New profiles must not ship
  until the loopback predicate closes it for launch; ingest-only use is
  unaffected (it never launches).
- **Corpus drift:** nuclei templates and ZAP add-ons update independently
  of the pinned binaries. Manifest regeneration (§4.1) and rule-ID
  re-verification (§4.2) are required on every corpus/add-on bump; the
  version recorded beside the manifest/pin is the audit trail.
- **Headless JS execution (W-H1):** a browser crawl of even a loopback
  app executes whatever scripts the app serves. Acceptable for disposable
  Juice Shop; disqualifying for any real target. Hence last + separate.

## 8. Resource estimates — M1 Lab vs 2 GB VPS

Host facts: M1 lab = Apple M1, 8 cores, 16 GiB RAM, 211 GiB disk free
(`LAB-BINARIES.md` header; `hw.memsize` 17179869184 measured). VPS = 2 GB
class (±4 GiB swap), container caps 512m/512m except the 1g Trivy
exception; detailed-diagnosis cap sum already 2048/2048 MiB
(`VPS-LIMITS-AUDIT.md`). Estimates marked `~` are classes from
`LAB-BINARIES.md`, not measurements; peaks are `UNKNOWN` until the §9
spike. Because §3 keeps every profile off the VPS, VPS cost is
**irrelevant by construction** — the column records what deployment would
cost, as the tripwire.

| Proposal | Disk delta (Lab) | RAM / CPU on M1 Lab | Wall time (serial, rate-capped) | On 2 GB VPS (hypothetical) |
|---|---|---|---|---|
| N0 manifest filter only | 0 — corpus already vendored (101 MB) | Filter is offline text processing; runtime unchanged (nuclei binary tens-of-MB class, `LAB-BINARIES.md` §2) | Unchanged vs today (20/s modes, 30 min cap) | Irrelevant — never deployed. Hypothetical nuclei alone could fit 512m, but no deployment path exists (§3.4). |
| N1 tech+misconfig completion | 0 | ~+100-300 MB class template load over N0 (`UNKNOWN`, measure) | ~2,200 templates, many conditional on root response; at 20/s upper bound ≈ 2 min of pure send time, realistically minutes within existing 30 min cap (`UNKNOWN` until access-log count) | Irrelevant. Hypothetical: same NO-GO-by-policy; resource-fit alone would pass, which is exactly why the deployment barrier matters. |
| N2 CVE GET subset | 0 | Same class as N1; manifest-filtered subset of 4,892 (`UNKNOWN` count) | Minutes at 20/s within 30 min cap (`UNKNOWN`) | Irrelevant; NO-GO by policy if ever proposed for deploy without re-audit. |
| N3 exposures GET-probe | 0 | Same class | ~716 templates ≈ 36 s pure send at 20/s, minutes real (`UNKNOWN`); only profile adding hundreds of *path* requests | Irrelevant; NO-GO by policy (P1 probing has no production meaning). |
| Z-P0 passive pin (+Z-P1 off) | 0 — rules already in bundled `pscanrules-release-79` | Dominated by JVM: 1-2 GiB heap class + slow cold start (`LAB-BINARIES.md` §1); rule CPU negligible; spider unchanged (depth 3/30 children) | Unchanged profile: existing plan budgets spider 2 min + passive-wait 2 min + active 5 min inside 30 min tool cap | **NO-GO.** `.app` 414 MB + home 201 MB + JDK 17; heap class alone exceeds the 512m container cap and scenario-B already sums to 2048/2048 MiB. Would OOM, not degrade. |
| W-P0 passive modules | 0 — venv already present (151 MB measured) | Light-moderate Python; ~200-500 MB class (`UNKNOWN`, measure). Cheaper than today's active modes set (fewer attack requests) | Bounded by existing caps (lab 120 s default; modes-style 300 s scan / 240 s attack caps if reused) | Irrelevant. Hypothetical: only row that could resource-fit a 512m cap — still NO-GO by policy (§3.4), and Wapiti on-loopback has no production target to fit *for*. |
| W-P1 (`cms`/`methods` opt-in) | 0 | Same class + small probe volume | +known-path GETs / method probes (`UNKNOWN` count) | Irrelevant; NO-GO by policy. |
| W-H1 headless hidden | Firefox via `wapiti_arsenic` already in venv deps; browser profile `UNKNOWN` (measure) | Heaviest Wapiti mode: Firefox process ~0.5-1.5 GB class (`UNKNOWN`) + Python; `--tasks 1` serial | Slowest crawl class; `--wait` per page; must fit inside a raised lab timeout with `--max-scan-time` still binding (`UNKNOWN`) | **NO-GO.** No Firefox on VPS image; browser RAM exceeds 512m cap outright. |
| Lab-runner loopback predicate (§3.3) | 0 | Negligible (pure predicate + tests) | 0 | 0 — and it is the change that keeps the other rows irrelevant. |

Serial execution is already the rule everywhere (modes sequential tool
loop `modes.mjs:782`, lab `-c 1` / serial queues). No proposal adds
parallelism; M1 headroom (16 GiB vs ~1-2 GiB heaviest tool) is 8x, VPS
headroom is negative before any profile loads.

## 9. Spike checklist before implementation (parent-run, not done here)

1. Nuclei manifest filter: run the §4.1 filter over `tools/nuclei-templates/http/`,
   record surviving counts per profile (N1/N2/N3), and diff Juice Shop
   findings vs the current tag-only baseline. Measure peak RSS
   (`/usr/bin/time -l`) and Juice Shop access-log request counts per profile.
2. ZAP: confirm automation-framework keys for pinning/disabling passive
   rules under `pscan-alpha-0.6.0` + `automation-beta-0.62.0`; re-verify
   every `verify`-marked pluginId in §4.2 via `javap`; confirm unknown-ID
   behaviour fails the plan (`failOnError`) rather than skipping.
3. Wapiti: access-log diff for `csrf` (request count/methods) to settle
   its tier; measure W-P0 peak RSS; measure W-H1 Firefox RSS, page-settle
   needs (`--wait`), and whether `wapiti_arsenic` browser launch works
   headless on this host at all.
4. VPS non-deployment check: on the VPS, `command -v nuclei wapiti zap
   zap.sh zap-baseline.py` → all not-found; re-run the §3.4 grep. (Read-only
   probes; no install.)
5. Lab-runner tests: loopback predicate (public/wildcard/credential denied
   under fake exec) written before the profiles that depend on it.

## 10. Decision needed

Approve sequencing §6 steps 1-2 (manifest filter + §3.3 predicate) as the
first implementation slice? N3 and W-H1 (§6 step 5) should be approved
separately after spike FP/request measurements exist. No part of this
document authorizes a scan, a runner edit, or any VPS change.

