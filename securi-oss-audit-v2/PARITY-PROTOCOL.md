# PARITY-PROTOCOL — objective Mediowl / coremeo parity measurement (design only)

> **【履歴】** 本書は `securi-oss-audit-v2/` の時点記録（履歴コーパス）です。現行の主張は [docs/INDEX.md](../docs/INDEX.md) の正本で確認してください。承認状態は [APPROVAL-REGISTRY](../docs/operations/APPROVAL-REGISTRY.md)、インフラの数値は [INFRASTRUCTURE](../docs/operations/INFRASTRUCTURE.md) が正本です。本文の数値や主張は、記録された時点のものとして読んでください。

- Status: DESIGN ONLY. This protocol defines how parity *would* be measured.
  No competitor submission was performed or approved to write it. No scan was run.
  No code was edited. Nothing in this file is a measurement result.
- Date of evidence base: 2026-12-13, workspace `<home>/Desktop/securi`.
- Companions: `BENCHMARK.md` (what ground truth and binaries exist locally today),
  `21-COMPETITOR-BENCHMARK.md` (competitor comparison plan), `00-GOAL.md`
  (parity must never be declared without measurement), `22-TEST-ACCEPTANCE.md`
  (metric formulas and targets), `16-URL-DIAGNOSTIC-SPEC.md` (URL-only scope),
  `19-FALSE-POSITIVE.md` (candidate vs confirmed rules),
  `poc/out/phase2/a4-benchmark-metrics-design.md` (ground-truth and matching design),
  `poc/src/web-bench-metrics.mjs` (`computeBenchmarkMetrics`, the scorer).
- Language note: section headings and metric names follow `BENCHMARK.md`;
  canonical IDs (`itemId`, `vulnType`, verdict words) are kept verbatim.

## 0. Verdict in one paragraph

Parity between Securi and Mediowl / coremeo-check is **not measured today and
cannot be measured today**. The blockers are concrete, not procedural taste:
no competitor submission has been performed or approved; the loopback bench
targets cannot be submitted to public competitor services at all; the live-app
ground-truth file and the report-to-prediction adapter do not exist; WebGoat
and DVWA are absent; and most Lab scanner binaries are missing from PATH.
This protocol therefore does two things: it fixes an identical-scope,
identical-scorer measurement design that *could* prove or refute parity once
the blockers lift, and it states exactly which evidence would count as proof
so that no weaker evidence (feature counts, synthetic 1.000 scores, past tool
outputs) is ever presented as parity.

## 1. Scope of the comparison

### 1.1 Systems under comparison

| System | Public entry point (per `21-COMPETITOR-BENCHMARK.md`) | Category |
|---|---|---|
| Mediowl | `https://[競合A]/` | Automated URL diagnosis service |
| coremeo-check | `https://[競合B]/security-check/` (operator: mintspark) | Automated URL diagnosis service |
| Securi (this project) | Local `web-audit` URL diagnostic in `poc/` (passive public-info path) | Automated URL diagnosis, URL input only |

Rules inherited from `21-COMPETITOR-BENCHMARK.md` and `00-GOAL.md`:

1. Re-confirm each competitor's officially published specification at
   measurement time. Anything not published is recorded as **unknown**, never
   guessed. Public-spec comparison and measured comparison are reported in
   separate columns and never merged.
2. Koedotech (コエドテック) includes expert diagnosis and is a **different
   category**. It is excluded from automated parity scoring. It may appear in
   the feature table only, labelled as expert-inclusive.
3. Securi scope is URL-only passive diagnosis first (`16-URL-DIAGNOSTIC-SPEC.md`):
   input is a single public URL; no credentials, no supplied source, no repo
   analysis, no internal-asset diagnosis. Internal-asset and isolated-Lab
   functions are managed separately and are never silently added to the URL
   score (see Track P / Track L in section 3).
4. Parity is never declared from measurement absence. "Not measured" is a
   verdict, not a zero and not full marks (`BENCHMARK.md` section 6).

### 1.2 Two tracks — the central design decision

A competitor service diagnoses public Internet URLs from its own network.
It cannot reach `127.0.0.1`. A loopback-only target therefore *cannot* be
submitted identically to all systems, and any "parity" claim based on
loopback-only runs is invalid by construction. The protocol splits measurement:

- **Track P — public passive parity (the only competitor-parity track).**
  Bench sites are served on a publicly reachable, operator-owned host under
  explicit approval (section 8, Gate G1). All systems diagnose the *same
  public URL* in the *same time window* under the *same scope sheet*
  (section 6). Only passively observable properties are scored: HTTP/TLS/DNS/
  mail configuration, headers, cookies on public pages, mixed content,
  technology/version evidence visible in public responses, and known-vulnerable
  component candidates supported by public evidence. This track alone can
  prove or refute Mediowl/coremeo parity.
- **Track L — Lab active capability (Securi-only, never competitor parity).**
  Juice Shop / WebGoat / DVWA on loopback measure Securi Lab scanners
  (ZAP passive/active, Nuclei, Wapiti, Nikto gates in `poc/tools/lab/`).
  Competitors are not measured here: they cannot reach loopback, and pointing
  active probes at a third-party public host needs separate authorization and
  may breach the competitor's terms (`23-SECURITY-LICENSE.md`: active functions
  only in an isolated permitted Lab; never against arbitrary third-party sites
  or production). Track L results are reported as Securi capability evidence
  and must never be presented as competitor parity or superiority.

Any report that merges Track P and Track L numbers, or merges synthetic,
Juice Shop, and public-bench numbers into one table, violates this protocol
(`a4-benchmark-metrics-design.md` sections 0 and 4.1: never merge across
environment, mode, or surface).

## 2. Principles

1. **Same target, same scope, same time, same ground truth, same scorer.**
   If any one differs, the run is not a parity run. Deviations are recorded
   as incomparability, dimension by dimension (section 9).
2. **Pre-registration.** Ground truth, category mapping, scope sheet, pass
   thresholds, and the parity margin (section 9.2) are frozen and hashed
   *before* any system is run. Thresholds fitted after seeing results are
   invalid. The design spec deliberately leaves numeric pass marks to be fixed
   after a first live run (`BENCHMARK.md` section 6, item 13); this protocol
   requires the fix to happen before the parity run, not after it.
3. **Counts with every percentage.** Every rate is reported as `n/N = x.x%`
   with numerator and denominator visible. Denominator 0 yields `null` / `—`,
   never 0% or 100% (`22-TEST-ACCEPTANCE.md`; `computeBenchmarkMetrics`).
4. **Unconfirmed is failure-shaped, not invisible.** Unconfirmed items stay in
   the recall denominator and are broken out as candidate-only /
   unconfirmed-only / partial-only / no-output misses. Removing them from the
   denominator to raise recall is prohibited (`a4` section 3.4).
5. **Candidate is not confirmed.** Product name alone, unknown version, or
   version-string match alone is at most a *candidate*, never confirmed
   (`19-FALSE-POSITIVE.md`; `URL-COVERAGE.md` verdict vocabulary). Shared
   databases across OSS tools do not count as independent evidence.
6. **Raw artifacts are retained.** Every run keeps the unmodified tool/service
   output, the normalized predictions, the scorer version, and timestamps, so
   any score can be recomputed independently.
7. **No cherry-picking.** One submission per repeat per system. Retries,
   account changes, and re-runs after seeing ground truth are prohibited
   unless pre-registered as repeats with all runs reported.

## 3. Common ground-truth targets — inventory on workspace files

Inventory basis: `BENCHMARK.md` sections 2–3 (file inspection plus `command -v`
and `docker images` checks on 2026-12-13), re-verified by path listing for this
protocol. "Exists" below means a file, checkout, or image was present in the
workspace; it does **not** mean runnable, labelled, or parity-usable. Those are
separate columns precisely because conflating them produced past overclaims.

### 3.1 Synthetic known-good + known-bad (exists; labelled; static only)

Root: `poc/tools/bench-synth/`. Two paired benches, 110 labelled entries total.

| Artifact | Path | Content |
|---|---|---|
| HTML bench sites | `poc/tools/bench-synth/vulnerable/`, `.../healthy/` | Same pages (`index.html`, `about.html`, `assets/`); healthy fixes every planted issue |
| HTML ground truth | `poc/tools/bench-synth/ground-truth.json` | 40 entries (site × page × finding ID). Vulnerable: 18 present, 2 absent. Healthy: 0 present, 20 absent |
| HTML runner | `poc/tools/bench-synth/run.mjs` | Static file reads only, no network. Prints TP/FP/FN/TN and precision/recall/F1 |
| Asset bench sites | `poc/tools/bench-synth/vuln-assets/`, `.../healthy-assets/` | Same file set; healthy uses `jquery-3.7.1` / `bootstrap-5.3.3` |
| Asset ground truth | `poc/tools/bench-synth/ground-truth-assets.json` | 70 entries (path × label ID). Vuln-assets: 22 present, 18 absent. Healthy-assets: 3 present, 27 absent |
| Asset runner | `poc/tools/bench-synth/run-assets.mjs` | Static reads only; fixture JS/CSS read as text, never executed |

Measured today (for baseline honesty, **not** parity evidence): HTML bench
overall TP=18, FP=0, FN=0, TN=22, P/R/F1=1.000 — but the runner used its
built-in fallback analyzer because `poc/src/web-signals.mjs` exports no
`analyze`/`diagnose`/`analyzeHtml` (`BENCHMARK.md` section 4.1). Asset bench
overall TP=25, FP=0, FN=0, TN=45, P/R/F1=1.000 using the real
`poc/src/web-js-analysis.mjs` (section 4.2). Both benches state their limits:
header checks simulated with meta tags (real HTTP header checks differ),
static analysis only (no JS execution, no crawl), patterns deliberately
separable so 1.000 is expected and is not a real-site estimate, library checks
use a fixed bench list with no CVE matching (`poc/tools/bench-synth/README.md`).

Parity role: regression tripwire for Securi logic changes. **Not** a parity
target as-is: competitors cannot consume local files, and meta-simulated
headers do not test HTTP diagnosis. Track P needs HTTP-served equivalents
(section 4.3).

### 3.2 OWASP Juice Shop (source exists; ground truth does not)

| Item | Workspace fact |
|---|---|
| Checkout | `tools/juice-shop/`, version `20.5.0` (`package.json`), git HEAD `9fdb1f8` (pinned in `tools/fetch-vendored.sh`) |
| Build | `tools/juice-shop/build/app.js` and `build/server.js` present; `node_modules/` present |
| Challenge list | `tools/juice-shop/data/static/challenges.yml`: 118 `key:` entries. Exploit challenges, **not** converted ground truth |
| Docker | `docker-compose.test.yml` references `bkimminich/juice-shop:latest`; that image is **not** in local Docker images. No juice/zap/webgoat/dvwa image today |
| Running server | None. Probe of `http://127.0.0.1:3000/` at inventory time: no connection |

Why the 118 challenges are not ground truth: per `a4` section 2.4, challenge
success criteria themselves must not become expected results. Each item still
needs a judged expected category, location, severity, surface, and negative
counterparts, recorded by a human reviewer (`source`, `determinism`,
`expectedConfidenceMin` fields). No file in the `computeBenchmarkMetrics`
input shape (`itemId`/`target`/`expectedCategory`/`expectedSeverity`/
`verification`) exists for Juice Shop, and no adapter converts a normalized
report into `predictions[]` (`BENCHMARK.md` sections 4.3 and 7.10). Until both
exist, Juice Shop precision/recall/F1 cannot be produced without inventing
numbers. Recorded fixtures (`poc/test/fixtures/a1-wapiti-juiceshop.json`,
`a1-nuclei-juiceshop.jsonl`) prove conversion code only; they carry no
present/absent labels (`BENCHMARK.md` section 2.3).

Parity role: Track L only (loopback Lab capability). Never Track P.

### 3.3 WebGoat (absent)

No directory, no Docker image, no ground truth in the workspace. Becoming a
Track L target requires a pinned version, a frozen labelled ground-truth file,
and the same adapter work as Juice Shop. It can never be a Track P competitor
target from loopback.

### 3.4 DVWA (absent as an application)

No application directory and no Docker image. The only DVWA references are
detection-side: `WhatWeb/plugins/dvwa.rb` and a Nuclei headless template under
`tools/nuclei-templates/`. Fingerprint templates are not targets and must
never be counted as DVWA coverage. Same prerequisites as WebGoat apply.

### 3.5 Explicitly not targets

Mutillidae and bWAPP: no directory and no Docker image found. Historical tool
outputs in `poc/out/_a2-zap/`, `poc/out/_a2-nikto/`, `poc/out/_samples/` and
`poc/test/fixtures/` are past tool reports without matching frozen ground
truth; scoring them after the fact is prohibited (`BENCHMARK.md` sections 2.3,
6). The local Trivy Docker image (`aquasec/trivy` by digest) and Playwright
images exist, but no benchmark path uses them today.

### 3.6 Target readiness table (today)

| Target | Present locally | Labelled ground truth | Runnable today | Track P parity-usable | Track L usable |
|---|---|---|---|---|---|
| Synthetic HTML (`bench-synth`) | Yes | Yes (40) | Yes, static files | No (files, not HTTP; fallback analyzer) | Regression only |
| Synthetic assets (`bench-synth`) | Yes | Yes (70) | Yes, static files | No (files, not HTTP) | Regression only |
| Juice Shop 20.5.0 | Source + build yes | **No** | Server not started; start unverified | No (loopback unreachable by competitors) | Blocked on GT + adapter + binaries |
| WebGoat | **No** | No | No | No | Blocked on acquisition + GT |
| DVWA | **No** (templates only) | No | No | No | Blocked on acquisition + GT |
| Public Track P bench sites | **Do not exist yet** | To be authored (section 4.3) | No (no public host approved) | **The only parity path** | n/a |

## 4. Ground-truth contract (applies to every target, every track)

Design authority: `a4-benchmark-metrics-design.md` sections 2–3, implemented by
`computeBenchmarkMetrics` in `poc/src/web-bench-metrics.mjs` (12 unit tests
passing, `BENCHMARK.md` section 4.3). Summary of the binding rules:

### 4.1 File and item shape

One JSON file per environment per version (for example
`ground-truth-juiceshop-v1.json`, `ground-truth-trackp-v1.json`), header with
`schemaVersion`, `groundTruthVersion`, and `environment { id, kind, snapshot,
target }`. `snapshot` pins the exact thing measured: synthetic generation
parameters plus file hashes; Juice Shop version `20.5.0` plus image digest or
source commit (`9fdb1f8`); Track P bench: deployed file hashes plus deploy
timestamp. Changing an item's meaning requires a new versioned file; published
`itemId`s are never changed or reused (deprecated items stay with
`status: "deprecated"`).

Each item carries: `itemId` (environment prefix + type + serial, for example
`SYN-XSS-001`, `JS-SQLI-002`, `NEG-HDR-01`); `surface` (one of `web-check`,
`finding`, `advisory-candidate`, `detection`); `planted` (`true` = planted
problem, `false` = negative item checking absence); `vulnType` (frozen
benchmark vocabulary, mapped to diagnostic groups/finding categories/CWE in a
versioned table — free strings prohibited); `expectedClassification`;
`location` (path, parameter, header, cookie attribute, product+version, CVE,
as applicable); `expectedStatus` (web-check surface only; `unconfirmed` may
never be an expected value); `expectedSeverity` (`info`…`critical`, `null`
for negatives); `expectedConfidenceMin` where required; `cve`/`component`/
`version` on the advisory surface (exact planted version, not a range);
`source` (evidence for the label); `determinism` (`deterministic` vs
`state-dependent`); `excludeFromPrimary` + `excludeReason`.

The scorer consumes the narrower runtime shape: ground truth items with
`target`, `expectedCategory` (`null` = negative), `expectedSeverity`,
`verification`; predictions with `target`, `category`, `confidence`
(`confirmed`|`candidate`), numeric `severity`. The missing adapter must map
frozen ground truth to scorer input and normalized reports to predictions
without inventing fields (`BENCHMARK.md` section 7.10, steps 1–5).

### 4.2 Labelling rules

1. Synthetic: derive items mechanically from generation code/parameters, then
   human-review `itemId` and location before freezing. Generator output alone
   is not ground truth (generator bugs would poison labels).
2. Juice Shop / WebGoat / DVWA: derive candidate items from observed
   environment behaviour. Challenge success criteria are inputs to judgement,
   never the expected result itself. Unobservable items are listed as excluded
   with reasons, not silently dropped.
3. Every environment needs negative items per type (verified-clean locations),
   including inside the vulnerable environment. Without negatives, no
   false-positive rate exists. The healthy-environment claim is separate:
   same fixed conditions repeated 3 times, zero confirmed false positives in
   all 3 (`a4` section 5; single-run analogue today is FP=0 on synthetic
   healthy entries).
4. Indistinguishable duplicates merge into one item; distinguishable ones
   split by parameter/attribute so matching stays one-to-one.
5. `state-dependent` items (login/init dependent), `excludeFromPrimary` items,
   and version-unconfirmable advisory items leave the primary denominator and
   are reported in a secondary series with counts. They are never deleted.

### 4.3 Track P public bench sites (to be authored under Gate G1)

Track P needs new operator-owned public sites, modelled on `bench-synth`
pairs but served over real HTTP/TLS/DNS so passive diagnosis is testable:

- **Known-bad site:** missing/weak HSTS, CSP, nosniff, Referrer-Policy;
  missing cookie flags; http subresources / mixed content; outdated JS/CSS
  library versions with advisory candidates; missing SPF/DMARC/CAA;
  server-disclosing headers. Each planted issue is one ground-truth item with
  location and expected severity.
- **Known-good site:** the same site fixed (strong headers, HTTPS everywhere,
  current libraries with SRI where applicable, complete mail DNS). Every item
  becomes a negative item; extra negative controls (present title, HTTPS form
  action) guard against always-positive predictors.
- **Variant axes:** keep the pair minimal and separable first (like
  `bench-synth`), then optionally add ambiguous variants (weak-but-present
  header values, version-unknown libraries, conflicting evidence) as separate
  versioned items — never as silent difficulty inflation mid-run.
- Public reachability, certificate validity, and DNS control are part of the
  snapshot: a bench site that expires mid-measurement invalidates the run.

Track P measures passive configuration diagnosis only. SQLi/XSS exploit
detection is out of Track P scope for every system (principle: identical scope,
section 6). Claiming active-detection parity from Track P is prohibited.

## 5. Surfaces and prediction extraction (identical for all systems)

A prediction is extracted per surface; surfaces never borrow each other's
predictions (`a4` section 1). The same extraction discipline applies to
competitor reports: extract what the report actually asserts, at its stated
confidence, without upgrading candidates to confirmed or re-parsing prose.

| Surface | Securi source | Confirmed (primary) | Candidate (secondary) | Unconfirmed |
|---|---|---|---|---|
| Web-check (configuration) | `checks` with `status`, `evidenceLevel` (`web-score.mjs`) | `missing`/`review` with evidence not `unknown` (inferred-evidence `review` drops to candidate) | Inferred `missing`/`review`; advisory-candidate rows | `unconfirmed` (incl. unknown status strings), `unknown` evidence |
| Finding (detail scan) | Normalized findings (`normalize/common.mjs`: `confidence` confirmed/estimated/unverified) | `confirmed` | `candidate` (estimated) | `unverified` |
| Advisory-candidate | CVE/library correlation rows | — (never confirmed) | Always candidate | Version unconfirmable → excluded from primary |
| Detection (inventory) | Product/version detections | — (never confirmed) | High-confidence detections as candidates | Low-confidence detections not counted |

Severity `info` findings are inventory, not vulnerability predictions; they
score only on the detection surface. Verdict words follow `URL-COVERAGE.md`:
`observed` / `missing` / `review` / `unverified`=`unconfirmed` /
`not-applicable`, with `missing` legal only after a successful fetch; fetch
failure expands to per-check `unverified` rows that stay in denominators.

Matching (`a4` section 3.3; scorer rank order confirmed-exact >
confirmed-partial > candidate-exact > candidate-partial): normalize location
(drop origin, keep path incl. `#/` routes, keep parameter names, drop query
values, absorb trailing slash); map `vulnType` to diagnostic category via the
frozen table at header granularity (e.g. `header:csp` ≠ `header:other`),
parameter granularity for injection types, attribute granularity for cookies,
product+CVE for dependencies. **Exact match** = same surface + location +
category + severity within 1 step + confidence ≥ required. **Partial** =
nearby-only (wrong parameter, severity ≥2 steps off, candidate-only where
confirmed required): reported in the miss breakdown, never in primary TP.
Assignment is greedy one-to-one in deterministic order; duplicate predictions
count as FP, one prediction covering two items counts once (second item FN).

## 6. Identical scope rules (the fairness contract)

Every Track P run — Securi, Mediowl, coremeo-check — obeys the same scope
sheet. The sheet is filled before runs, hashed with the ground truth, and
published with results. Anything a system does beyond the sheet is recorded
as out-of-scope behaviour, not silently credited.

1. **Input.** Exactly one target URL string per run, submitted as-is. No
   additional pages, credentials, cookies, source, headers, or instructions.
   Authentication/authorization bypass, form submission, brute force, and
   data-changing requests are prohibited for all systems
   (`23-SECURITY-LICENSE.md`). Securi's URL-only rule
   (`16-URL-DIAGNOSTIC-SPEC.md`) is the reference input contract; if a
   competitor's public UI requires extra fields (for example an email
   address), the sheet records the field, the value used, and whether it can
   affect results — and the run is flagged if the field plausibly matters.
2. **Passive boundary.** Normal browsing observation only: page fetches,
   public DNS/TLS/HTTP responses, referenced-asset inspection within the
   public page scope. No exploit probes, no fuzzing, no path enumeration beyond
   ordinary link follows (robots/sitemap handling stated on the sheet).
   Lab active equivalents belong to Track L and never enter Track P scores.
3. **Same URL, same snapshot, same window.** All systems receive the identical
   URL string pointing at the identical deployed snapshot (file-hash list in
   the ground-truth header). Runs occur inside one pre-registered window
   (target change inside the window aborts the comparison). Submission
   timestamps (with timezone) are recorded per run.
4. **No-login, no-state.** Anonymous first-visit state only. Items needing
   login/session state are `state-dependent` and excluded from the primary
   series for *all* systems equally (section 4.2 rule 5).
5. **Crawl/page budget.** Max pages, max assets, max response size/time caps,
   redirect handling, and external-asset policy (reference-only vs fetch)
   fixed on the sheet. Securi enforces its caps in code; competitor-side caps
   are whatever the service does — recorded as observed request counts where
   visible, otherwise `not observable` (never assumed equal).
6. **Timeouts and retries.** Per-run wall-clock cap and retry policy fixed in
   advance and identical in intent for all systems. A timeout/error outcome
   is a result (`unverified` rows / failed run), never a free re-roll.
   Pre-registered repeats (section 8) are the only legitimate re-runs, and
   all repeat results are reported.
7. **Frozen knowledge.** Tool versions, rule/template sets, and vulnerability
   DB snapshots frozen and recorded: Securi side pins OSS versions and DB
   fetch dates (Retire.jsrepository, Nuclei templates `b26700f` where
   applicable, CVE/KEV/EOL projection dates); competitor side records the
   service version/date visible at run time, or `unknown` if unpublished.
   A DB update mid-window must be disclosed; undisclosed drift discovered
   later invalidates cross-system deltas for advisory items.
8. **Evidence requirement.** Every scored prediction must carry inspectable
   evidence (response/header/DNS excerpts, asset reference, advisory ID) or
   be downgraded to candidate for scoring. "Critical/high finding without
   evidence" counts against the evidence-completeness metric (section 7.5)
   even if its category/location match.
9. **Dedup and independence.** Duplicate findings for one asset/issue merge
   with evidence retained (`19-FALSE-POSITIVE.md`). Multiple tools reading
   the same DB are one evidence source, not corroboration. The same dedup
   expectation applies when reading competitor reports (repeated rows = one
   prediction).
10. **Safety gates (Securi side, binding regardless of competitor).** Lab
    runners fail closed: empty allowlist denies all, hosts outside
    `--allow-host`/`--allow` never execute (`poc/tools/lab/nuclei-runner.mjs`
    `evaluateGate`, `wapiti-runner.mjs` gate refusal exit 2). SSRF, DNS
    rebinding, private-IP blocking, redirect revalidation, rate/size/time
    caps, and abort wiring per `23-SECURITY-LICENSE.md` stay in force.
    Production VPS diagnosis stays serial within 2 GB RAM / 4 GiB swap
    (`00-GOAL.md`, `25-DEPLOYMENT-COMPLETION.md`).

Out-of-scope competitor behaviour discovered from published specs (for
example deeper crawling or active probes) does not disqualify the competitor;
it makes that dimension **incomparable** unless Securi runs a pre-registered
equivalent mode. Incomparable dimensions are reported as such, never scored
as Securi wins or losses.

## 7. Metrics

All detection metrics come from `computeBenchmarkMetrics`
(`poc/src/web-bench-metrics.mjs`, `metricFamily: "benchmark-detection"`),
applied identically to Securi predictions and competitor predictions. Manual
spreadsheet scoring is prohibited for headline numbers.

### 7.1 Primary series (headline)

Confirmed predictions × exact matches only.

- TP = exactly matched ground-truth items (one-to-one).
- FP = unmatched confirmed predictions (incl. duplicates and predictions on
  negative items; broken out three ways: hitting negatives, duplicating a
  matched item, pointing at no ground-truth location).
- FN = unmatched positive items, broken out as: candidate-only,
  unconfirmed-only, partial-only, no-output. Sum check required:
  `positives = TP + candidate-only + unconfirmed-only + partial-only +
  no-output + excluded-from-primary` (excluded listed separately).
- TN = negative items with no confirmed prediction (`observed` /
  `not-applicable` on web-check surface; no finding on detail surface).
  Negative items receiving only `unverified` are `unconfirmed-negatives`,
  neither TN nor FP.

Formulas (`22-TEST-ACCEPTANCE.md`):

- Precision = TP / (TP + FP)
- Recall = TP / (TP + FN), denominator = all primary positive items
- F1 = 2·P·R / (P + R); `null` if either is `null` or P+R = 0
- FPR (negative-item false-positive rate) = confirmed predictions hitting
  negatives / (those + TN). Unconfirmed-negatives leave this denominator;
  numerator and denominator always shown. FPR ≠ FDR.
- FDR (false discovery rate) = FP / (TP + FP) = 1 − Precision. Reported
  under this name only, never as "誤検知率".
- Miss rate = FN / (TP + FN) = 1 − Recall, always with the 4-way breakdown.

### 7.2 Aggregation and secondary series

- **Micro** (counts summed, then rates) is the headline overall. **Macro**
  (per-category rate mean, `null` categories excluded and noted) is always
  co-reported. Large micro/macro divergence must be explained by pointing at
  the dominant category.
- **Per-category table is mandatory:** per `vulnType` — TP, FP breakdown,
  FN breakdown, Precision, Recall, F1, with counts. Categories with
  denominator < 10 are flagged "small n"; single-category rates never carry
  a pass/fail verdict alone. Zero-denominator rows stay visible
  (`no ground-truth items` / `no predictions`), never deleted.
- **Stratifications, never merged:** by environment (known-bad vs known-good
  vs each app), by mode (simple vs detailed / Track P vs Track L), by
  surface, by expected severity (recall per severity band is mandatory —
  high/critical misses surface first), by tool (detail surface only).
- **Secondary series** (reported beside, never inside, primary):
  candidate-inclusive P/R/F1; partial-inclusive recall ceiling; strict series
  (severity must match exactly). Each computed closed within its own series.

### 7.3 Coverage — a different metric, never conflated

Diagnostic coverage = judged items / applicable items in one diagnostic run
(`summarizeWebAudit` / `buildAuditReportModel` in `poc/src/web-score.mjs`:
`coveragePercent`, `coverageLine`). A wrong judgement still counts as judged;
coverage says nothing about correctness and must never be averaged with,
substituted for, or displayed as benchmark recall. Parity reporting shows
both families side by side with distinct names and denominators
(`metricFamily: "benchmark-detection"` vs diagnostic coverage), per
`BENCHMARK.md` section 5 and `a4` section 6. Coverage is computable only from
an actual run's output; no run, no coverage number.

### 7.4 Resource metrics

Recorded per run per system (identical fields, `not observable` where the
service hides them):

| Field | Securi (local) | Competitor (hosted) |
|---|---|---|
| Wall-clock time, timeout/abort outcome | Measured | Measured (submission → report ready) |
| HTTP requests, bytes transferred | Counted (fetch layer) | Counted only if observable; else `not observable` |
| Peak memory / CPU | Measured (local process / VPS envelope 2 GB + 4 GiB swap) | `not observable` (provider-internal) |
| Exit status / failure reason | Exit code + stderr digest | Report status / error page digest |
| Pages/assets inspected | Counted vs sheet budget | As reported/observable |

Resource parity is judged on *observed* fields only. Inferring competitor
internal cost from latency alone is prohibited. Securi resource results must
also state the host class (M1 local vs VPS serial envelope); laptop results
do not transfer to the VPS claim (`25-DEPLOYMENT-COMPLETION.md`).

### 7.5 Evidence completeness

Share of confirmed critical/high predictions carrying inspectable evidence
(section 6 rule 8). Target 100% (`21-COMPETITOR-BENCHMARK.md`,
`22-TEST-ACCEPTANCE.md`). Reported per severity band with counts. A system
can win F1 and still fail parity on evidence completeness.

### 7.6 Pre-registered thresholds (freeze before runs)

Inherited targets (`21`/`22`): Precision ≥ 95%, Recall ≥ 90% on applicable
categories, FPR ≤ 5%, critical/high evidence 100%. This protocol adds: the
thresholds, the applicable-category list, and the parity margin (section 9.2)
are frozen in the run sheet *before* measurement; small-n categories are
excluded from threshold verdicts by pre-registered n rules, not by post-hoc
selection. Missing a threshold requires recorded cause and remediation
(`22`: 未達は理由と改善策を記録する), and the parity verdict degrades
accordingly (section 9) — thresholds are never silently lowered to pass.

## 8. Measurement procedure (gated; design only — no step executed today)

### Gate G0 — approvals before anything touches a competitor

- Written approval to submit the exact bench URL (and the data classes a
  submission entails: URL, fetching IPs/timing, any UI-required fields) to
  Mediowl and to coremeo-check respectively. `21-COMPETITOR-BENCHMARK.md`:
  external submission requires approval first; `00-GOAL.md` prohibits
  unapproved external sending. Approval scope names both services separately;
  approving one does not approve the other.
- Competitor terms/privacy check for benchmark submissions (automated
  queries against operator-owned bench sites; retention of submitted URLs
  and reports). Licence/terms findings recorded like the OSS licence ledger
  (`23-SECURITY-LICENSE.md`).
- Public bench hosting approval (Track P sites, certificates, DNS) as a
  separate item from competitor submission approval.

Until G0 passes, allowed competitor work is limited to reading published
specifications. No submission, no account creation for benchmarking, no
target probing — **the current state**.

### Step 1 — freeze the run sheet

Ground-truth files (section 4) + frozen `vulnType`→competitor-category mapping
tables + scope sheet (section 6) + thresholds and parity margin (sections 7.6,
9.2) + tool/version/DB pins. Hashes recorded. The competitor mapping is frozen
*before* competitor reports are seen; mapping disputes after runs are resolved
by the frozen table or declared incomparable, never by refitting to results.
Mapping construction input: each competitor's published check list at run time
(G0). Unpublished internal categories stay `unknown`.

### Step 2 — Securi runs

Run the URL diagnostic against the identical public URL(s) inside the window.
Retain raw output, normalized findings, predictions, resource log, and
diagnostic-coverage output separately (section 7.3). Track L runs (Juice Shop
etc.) follow `BENCHMARK.md` section 7 gated runner commands against loopback
only, with `--dry-run` first where supported; gate refusals (exit 2) and
`not-installed` (exit 0) are recorded as outcomes, not bypassed.

### Step 3 — competitor runs

Submit the identical URL string once per repeat per service, inside the same
window, with no extra steering input. Retain the full report artifact and
timestamps. If a service requires an account/email, the sheet's recorded
value is used for every repeat. Failed/timed-out submissions are results
(section 6 rule 6), retained and scored as no-output/unverified per surface —
not retried into success.

### Step 4 — scoring (blind discipline)

Convert Securi output and each competitor report to `predictions[]` using the
frozen extraction rules (section 5) and mapping tables. Score every system
with the same `computeBenchmarkMetrics` version on the same frozen ground
truth. The person assigning competitor categories works from the frozen table,
not from knowledge of which items were planted beyond the table. Severities
from competitor reports map through a frozen severity table (for example
5-band alignment); unmapped severities downgrade the prediction to candidate
and are counted, not guessed.

### Step 5 — repeats and the healthy claim

Minimum repeats are pre-registered. For the known-good site, the false-positive
claim requires 3 repeats with zero confirmed FPs in all 3 (`a4` section 5);
all repeats reported, including failures. Repeat variability (same system,
same target, different verdict) is itself reported per item as instability.

### Step 6 — reporting

Publish per section 10 templates, with the full evidence bundle (section 9.3).
Track P and Track L in separate tables, never merged. Feature/spec comparison
in its own table, visually and numerically separated from measured results.

## 9. What evidence proves parity — and what does not

### 9.1 Verdict vocabulary (use exactly these)

- **Parity established (dimension-scoped):** all conditions in 9.2 met for the
  named categories/environment. The claim always names its scope, for example
  "Track P passive-header parity on known-bad/known-good pair v1".
- **Parity not established:** measurement ran but thresholds/margin missed,
  with cause and remediation recorded. This is a failed claim, stated plainly.
- **Incomparable (dimension):** systems operate under different scopes for
  that dimension (active vs passive, crawl depth, unpublished categories).
  No winner is declared.
- **Blocked / not measured:** gates or artifacts missing (section 11).
  No number, no implication.

Unscoped words — "equivalent", "same quality", "competitor-grade" without a
dimension, ground-truth version, and date — are prohibited in any artifact
derived from this protocol (`00-GOAL.md`: 同等性は実測なしに宣言しない).

### 9.2 Parity conditions (all must hold; margin frozen before runs)

For each claimed dimension (category set × environment × track):

1. Identical scope sheet honoured by all systems (deviations move the
   dimension to incomparable, not to Securi-favourable).
2. Securi meets the frozen absolute thresholds (section 7.6) on the primary
   series: Precision, Recall, FPR, evidence completeness — each with counts.
3. Non-inferiority vs each competitor on primary F1 (and Recall separately):
   `Securi F1 ≥ Competitor F1 − margin`, where `margin` is a pre-registered
   number of percentage points (fixed at Step 1; this protocol does not pick
   the value — picking it here without a first live run would repeat the
   post-hoc fitting the design spec warns against). Superiority claims
   additionally require beating the competitor beyond the margin and are
   separate claims.
4. Micro and macro both reported; parity cannot rest on micro alone when
   macro diverges (dominant-category masking, section 7.2).
5. Secondary series disclosed (candidate-inclusive ceiling shows how much
   recall depends on unconfirmed output).

Failure of any condition downgrades the verdict per 9.1 for that dimension
only; other dimensions keep their own verdicts. A single overall "parity:
yes/no" without the dimension table is a reporting violation.

### 9.3 Required evidence bundle (proof artifact checklist)

- [ ] Approval records (G0, per service) and bench-hosting approval
- [ ] Frozen ground-truth file(s) with version, snapshot hashes, item counts
- [ ] Frozen mapping tables (vulnType ↔ diagnostic categories ↔ competitor
      categories ↔ severity bands) with freeze timestamp/hash
- [ ] Scope sheet (section 6 fields) + thresholds + parity margin, frozen
      before runs, with hash
- [ ] Tool/service versions and DB snapshot dates per run
- [ ] Raw outputs per system per repeat (unmodified) + timestamps
- [ ] Normalized predictions per system (`predictions[]` as scored)
- [ ] Scorer identity (`computeBenchmarkMetrics`, file + version/hash) and
      full metric output (micro/macro/per-category/secondary/FPR/coverage/
      resource/evidence tables with counts)
- [ ] Resource logs (section 7.4 fields)
- [ ] Competitor published-spec captures used for Step 1 mapping (dated)
- [ ] Deviation log (timeouts, gate refusals, DB drift, UI-field flags)
- [ ] Independent recomputation: a second party recomputes headline metrics
      from raw outputs + frozen ground truth and matches (tolerance: exact
      counts; rates exact to rounding at 1 decimal place)

Missing any item downgrades affected dimensions to blocked/not-measured.

### 9.4 Evidence that does NOT prove parity (explicit non-proof list)

- Synthetic `bench-synth` F1=1.000 (separable patterns; HTML run measured the
  fallback analyzer, not production `web-signals`) — regression evidence only.
- Feature-count or spec-table closeness (for example OSS-FEATURES row counts)
  — hypothesis for measurement, never a result.
- Past tool outputs without frozen ground truth (`poc/out/_a2-*`, fixtures)
  — conversion evidence only; after-the-fact scoring prohibited.
- Competitor marketing/spec claims unaccompanied by identical-target runs.
- Securi Track L (Juice Shop Lab) scores, however strong — loopback-only,
  competitors never measured there.
- Coverage percentages (judged/applicable) presented as detection quality.
- Single-repeat results, or best-of-N repeats.
- Laptop resource numbers presented as VPS (2 GB / 4 GiB swap serial) numbers.

## 10. Reporting templates

### 10.1 Feature/spec comparison (published specs only; no measurement claim)

Columns per `21-COMPETITOR-BENCHMARK.md`: feature, target scope, input
conditions, evidence shown, judgement behaviour, source + capture date,
measurable in Track P? (`yes` / `no` / `incomparable`). Non-public behaviour
entered as `unknown`. This table never carries scores.

### 10.2 Measured comparison (Track P; one table per environment version)

Per category (`vulnType`): ground-truth positives n, negatives n; then per
system (Securi / Mediowl / coremeo-check): TP, FP (3-way split), FN (4-way
split), TN, Precision n/N, Recall n/N, F1, FPR n/N, evidence completeness
n/N, verdict (9.1). Headline overall row = micro, with macro beside it.
Secondary series in an attached table. Diagnostic coverage and resource
tables attached, labelled as different metric families (sections 7.3–7.4).

### 10.3 Track L capability table (Securi only; never merged into 10.2)

Per target (Juice Shop version, later WebGoat/DVWA pins): ground-truth
version, per-tool and combined primary P/R/F1/FPR with counts, gate outcomes
(`not-installed`, refusals), resource log. Header of the table states:
"Loopback Lab capability. Competitors not measured. Not parity evidence."

## 11. Blockers today (explicit; each blocks the dimensions it touches)

| # | Blocker | Evidence | Effect |
|---|---|---|---|
| B1 | **No competitor submission performed or approved** for Mediowl or coremeo-check | `BENCHMARK.md` section 6 item 10: "not measured. No external service was contacted." Submission requires prior approval (`21`, `00-GOAL.md`) | All Track P parity dimensions blocked. Spec-only comparison allowed |
| B2 | **Track P bench sites do not exist** (no approved public known-good/known-bad hosts) | Section 3.6; loopback targets unreachable by public services | Track P cannot start even if B1 lifts alone |
| B3 | **Lab binaries missing from PATH**: `wapiti`, `nuclei`, `zap`/`zap-baseline.py`, `semgrep`, host `trivy` all `MISSING` by `command -v` | `BENCHMARK.md` section 3 table; re-checked by `command -v` loop for this protocol (all missing). Templates present (`tools/nuclei-templates/` @ `b26700f`), script present (`tools/nikto/program/nikto.pl`, `tools/testssl.sh/testssl.sh`), Retire CLI present (`tools/retire/node_modules/.bin/retire` 6.1.2), WhatWeb present (`WhatWeb/whatweb`) — none scored today | Track L scores blocked per tool; runners return `not-installed` (exit 0) rather than substituting |
| B4 | **No live ground truth in scorer shape + no report→prediction adapter** | `BENCHMARK.md` sections 4.3, 7.10: only the unit test imports `computeBenchmarkMetrics`; no caller in `poc/src`, `poc/tools`, `poc/bin` | Juice Shop / WebGoat / DVWA P/R/F1 cannot be produced; any such number today would be invented |
| B5 | **Juice Shop not running; Docker image absent** | `tools/juice-shop` @ `9fdb1f8` v20.5.0 with build present; `127.0.0.1:3000` no connection at inventory; no juice image in `docker images` | Track L runs blocked until verified loopback startup (port check before any scan, `BENCHMARK.md` 7.2) |
| B6 | **WebGoat and DVWA applications absent** | Section 3.3–3.4 (no dir, no image; DVWA fingerprint refs only) | Those Track L dimensions blocked at acquisition |
| B7 | **Production analyzer gap on HTML bench**: measured run used built-in fallback, `web-signals.mjs` exports no analyzer | `BENCHMARK.md` 4.1 analyzer line; `poc/tools/bench-synth/README.md` | Synthetic HTML scores do not evidence production-path quality |
| B8 | **Wapiti Lab runner refuses aggressive modules** (`sql`, `xss`, `exec`, `file`, `upload`, `ssrf`, `csrf`, `brute_login_form`, `all`) by design | `poc/tools/lab/wapiti-runner.mjs`; `BENCHMARK.md` 7.4 | Active-injection recall via this runner has a hard ceiling; SQLi parity claims need a separately authorised active path (Track L only) |
| B9 | **Competitor internals unknown**: unpublished specs, categories, severity scales, crawl budgets | `21`: 非公開仕様は不明とする | Mapping table (Step 1) may leave dimensions incomparable; severity mapping may downgrade competitor predictions to candidate by rule |
| B10 | **No diagnostic run output exists for coverage measurement** under the no-scan rule for inventories | `BENCHMARK.md` section 5 | Diagnostic-coverage parity dimensions blocked until an approved run exists |
| B11 | **DB staging/freshness incomplete** (Retire/KEV/EOL projections not staged; freshness rules undecided) | `WAVE1-DELTA.md` item 21; `REMAINING-2026-12-13.md` D-section licence queue | Advisory-surface parity blocked until snapshots frozen (section 6 rule 7) |

Blockers lift independently and dimensions unblock individually. B1+B2 together
unblock Track P; B3+B4+B5 unblock Juice Shop Track L; B6 adds WebGoat/DVWA.
No blocker is waived by enthusiasm, deadline, or partial evidence.

## 12. Execution order when blockers lift (no step authorised by this file)

1. G0 approvals (per service) + Track P hosting decision. (B1, B2)
2. Author Track P known-good/known-bad sites + frozen ground truth v1. (B2)
3. Build the report→prediction adapter; wire `computeBenchmarkMetrics` to a
   runner without changing its semantics; add conversion tests. (B4)
4. Freeze run sheet (mappings, thresholds, parity margin). (B9)
5. Install/pin Lab binaries locally with versions recorded; loopback-only
   Track L runs; Juice Shop GT v1 authored by judgement, not copied from
   challenges. (B3, B4, B5, B8)
6. Track P parity runs (Securi + approved competitor submissions), repeats
   per Step 5, scoring per Step 4, reporting per section 10.
7. WebGoat/DVWA acquisition + GT as later Track L expansion. (B6)

Each step needs its own approval where it crosses G0, production, or paid/
licence boundaries (`23-SECURITY-LICENSE.md`). This protocol grants none.

## Appendix A — workspace evidence index

- Goal and rules: `securi-oss-audit-v2/00-GOAL.md`, `21-COMPETITOR-BENCHMARK.md`,
  `22-TEST-ACCEPTANCE.md`, `16-URL-DIAGNOSTIC-SPEC.md`, `17-INTEGRATION-ENGINE.md`,
  `19-FALSE-POSITIVE.md`, `20-VULNERABILITY-DATABASE.md`,
  `23-SECURITY-LICENSE.md`, `25-DEPLOYMENT-COMPLETION.md`.
- Inventory and measured baseline: `securi-oss-audit-v2/BENCHMARK.md`
  (sections 2–7), `URL-COVERAGE.md`, `OSS-FEATURES.json`,
  `WAVE1-DELTA.md` items 21/28; `REMAINING-2026-12-13.md` sections B–D.
- Metric design and scorer: `poc/out/phase2/a4-benchmark-metrics-design.md`;
  `poc/src/web-bench-metrics.mjs` (+ `.mts` twin);
  `poc/test/web-bench-metrics.test.mjs` (12 tests);
  `poc/test/normalize-nuclei-wapiti.test.mjs` (18 tests, conversion only).
- Synthetic benches: `poc/tools/bench-synth/` (`ground-truth.json` 40 entries,
  `ground-truth-assets.json` 70 entries, `run.mjs`, `run-assets.mjs`, `README.md`).
- Live target source: `tools/juice-shop/` v20.5.0 @ `9fdb1f8`
  (`data/static/challenges.yml` 118 keys — not ground truth);
  pins in `tools/fetch-vendored.sh`.
- Lab gates: `poc/tools/lab/` (`nuclei-runner.mjs`, `wapiti-runner.mjs`,
  `zap-runner.mjs`, `trivy-runner.mjs`, `semgrep-runner.mjs`,
  `testssl-runner.mjs`, `playwright-replay-runner.mjs`,
  `osv-offline-matcher.mjs`, per-tool `README-*.md`).
- Coverage code: `poc/src/web-score.mjs` (`summarizeWebAudit`,
  `buildAuditReportModel`, `coveragePercent`, `coverageLine`).
- Binary presence (2026-12-13): PATH missing — wapiti, nuclei, zap,
  zap-baseline.py, nikto (bare name), semgrep, trivy (host), testssl.sh (bare
  name), whatweb (bare name), retire (bare name). Local copies present —
  `tools/nuclei-templates/`, `tools/nikto/program/nikto.pl`,
  `tools/testssl.sh/testssl.sh`, `WhatWeb/whatweb`,
  `tools/retire/node_modules/.bin/retire` 6.1.2. Docker images: no
  juice/zap/webgoat/dvwa; `aquasec/trivy` digest image present but unused by
  the Lab runner path.

## Appendix B — current numbers this protocol inherits (not parity evidence)

From `BENCHMARK.md` section 4 (commands cited there; exits 0):

- `node poc/tools/bench-synth/run.mjs` — overall TP=18 FP=0 FN=0 TN=22 n=40,
  P/R/F1=1.000, **fallback analyzer** (production `web-signals` unmeasured).
- `node poc/tools/bench-synth/run-assets.mjs` — overall TP=25 FP=0 FN=0
  TN=45 n=70, P/R/F1=1.000 via `web-js-analysis.mjs`. `VULN_LIB_VERSION`
  means below a bench bound, not a CVE match.
- `node --test poc/test/web-bench-metrics.test.mjs` — 12/12 pass (scorer
  correctness only; no target wired).
- `node --test poc/test/normalize-nuclei-wapiti.test.mjs` — 18/18 pass
  (conversion correctness only; no labels, no detection score).

Everything else in `BENCHMARK.md` section 6 stands as **not measured**:
Juice Shop P/R/F1/FPR/coverage, per-tool detection scores, WebGoat/DVWA,
competitor comparison, production-path quality, HTTP-level behaviour of the
synthetic sites, and pass-threshold judgements. This protocol changes none
of those verdicts; it only defines how they could legitimately change.

## Appendix C — Dated status update, 2026-12-13: measured Securi baselines; competitor parity UNPROVEN

This appendix is appended after the original protocol text. It records Securi-only
measurements that now exist in `BENCHMARK.md`. It does not amend sections 0–12.
No competitor was run for any result below.

### C.1 Production-path synthetic bench over loopback HTTP (`BENCHMARK.md` section 9, "Loopback-HTTP production bench")

Command: `node poc/tools/bench-synth/run-loopback.mjs` (exit 0; re-run on
2026-12-13 for this update with identical counts). The same synthetic fixtures
are served on `127.0.0.1` with real response headers and scored through the
production passive/HTML/detail checks, because the production validator rejects
loopback targets, so an injected transport performs only loopback GETs (see
`BENCHMARK.md` section 9 for the full translator statement). Ground truth:
`poc/tools/bench-synth/ground-truth.json`, n=40 (18 present, 22 absent).

| Series | TP | FP | FN | Precision | Recall | F1 |
|---|---|---|---|---|---|---|
| Overall micro (all 18 positive IDs) | 8 | 0 | 10 | 1.000 (8/8) | 0.444 (8/18) | 0.615 |
| Mappable subset (8 IDs, 16 entries) | 8 | 0 | 0 | 1.000 (8/8) | 1.000 (8/8) | 1.000 |

The 8 mappable categories are `CSP_MISSING`, `XCTO_MISSING`,
`REFERRER_MISSING`, `FRAME_PROTECTION_MISSING`, `MIXED_CONTENT`,
`SRI_MISSING`, `FORM_HTTP_ACTION`, and `VULN_LIB_VERSION`.

The 10 FN categories (all counted FN, none predicted) are:
`INLINE_EVENT_HANDLER`, `INLINE_SCRIPT`, `TARGET_BLANK_NOOPENER`,
`IMG_ALT_MISSING`, `IMG_SIZE_MISSING`, and `PASSWORD_AUTOCOMPLETE_MISSING`
(on vulnerable `index.html`), plus `META_DESCRIPTION_MISSING`,
`VIEWPORT_MISSING`, `LANG_MISSING`, and `CHARSET_MISSING` (on vulnerable
`about.html`). These are mostly non-vulnerability HTML-quality and meta items
(`IMG_ALT_MISSING`, `IMG_SIZE_MISSING`, `META_DESCRIPTION_MISSING`,
`VIEWPORT_MISSING`, `LANG_MISSING`, `CHARSET_MISSING`), with the remaining
four security-adjacent markup items (`INLINE_EVENT_HANDLER`, `INLINE_SCRIPT`,
`TARGET_BLANK_NOOPENER`, `PASSWORD_AUTOCOMPLETE_MISSING`). All 10 have no
standalone production check in the inspected path (`BENCHMARK.md` section 9:
inline counts appear only as hints inside the browser-dynamic check, which was
not run; the meta and attribute items have no production check at all).
`TITLE_MISSING` and `DEPRECATED_TAG` are absent controls, correctly not
predicted. Caveat, load-bearing: synthetic fixtures with deliberately
separable planted patterns, so the mappable-subset 1.000 is not a real-site
estimate, and this loopback run is not a Track P run (no public bench site, no
competitor).

### C.2 Juice Shop passive, draft ground truth (`BENCHMARK.md` sections 10–11)

Ground truth: `poc/tools/bench-synth/juice-ground-truth.json`, `juice-v1-draft`,
NOT live-verified, primary set of 5 items only (117 excluded items never
scored). Two different passive methods were measured. They must never be
merged or averaged.

| Method (`BENCHMARK.md`) | TP | FP | FN | Precision | Recall | F1 |
|---|---|---|---|---|---|---|
| Passive primitives, one `GET /` (section 10) | 2 | 0 | 3 | 1.000 (2/2) | 0.400 (2/5) | 0.571 |
| True `createWebAudit` simple + public-detailed (section 11) | 1 | 2 | 4 | 0.333 (1/3) | 0.200 (1/5) | 0.250 |

- Primitives (TP=2): `JS-CSP-001` and `JS-CORS-001`, via this run's documented
  header-to-finding mapping rule. This is **not** a `createWebAudit`
  measurement: the gated path refused the loopback target (`invalid-target`).
- `createWebAudit` (TP=1): `JS-CSP-001` only. The 2 FPs are `header:hsts` and
  `header:referrer` (true loopback observations with no primary-5 item), and
  `JS-CORS-001` is FN here because the production `declared-cors` check reports
  `Access-Control-Allow-Origin: *` as presence-only and never emits a scored
  prediction. This run used an alias target with a loopback-only transport
  driver and stubbed DNS/mail (section 11 caveat 1).

### C.3 Juice Shop detail Lab, Track L Securi-only (`BENCHMARK.md` section 9 "Juice Shop detail-run scoring" and section 12)

Detail-mode runs aggregate nuclei- and wapiti-sourced findings. Scored against
the same draft primary 5, the W3-56 run (section 12, 12 findings: 10
nuclei-sourced, 2 wapiti-sourced before dedup accounting in that section)
gives confirmed TP=0, FP=0, FN=5 (precision `null`, recall 0.000, F1 `null`),
with 0 candidate-exact TP, 2 candidate FP, and 1 candidate-partial match
(`JS-CSP-001` at low severity against expected medium). Its wapiti SQL
injection finding counts as a candidate FP against the passive primary 5 only
because no primary item has that target and category; `BENCHMARK.md` section 12
states explicitly that this is a denominator artifact, not a lab false alarm,
and that no lab precision or recall is stated because no frozen lab ground
truth was scored. ZAP has no scored detail result in `BENCHMARK.md` sections
9–12: the historical ZAP 2.17.1 report (6 alerts) remains unscored past tool
output, and no `zap` binary is on PATH (ingest mode only). All detail Lab
results are Track L capability evidence (section 1.2) and must never be
presented as competitor parity.

### C.4 Verdict

**Competitor parity is UNPROVEN.** No Mediowl run and no coremeo-check run has
been performed (no submission performed or approved, blocker B1; no Track P
public bench sites, blocker B2). In the verdict vocabulary of section 9.1,
every Track P parity dimension remains **Blocked / not measured**. Sections
C.1–C.3 are Securi-only regression and capability baselines under the
non-proof list in section 9.4. They establish no parity, non-inferiority, or
superiority claim against Mediowl, coremeo-check, or any other competitor.

## Appendix D — Dated Track P status, 2026-12-13: competitor parity UNPROVEN

This appendix is appended after Appendix C. It records the Track P status on
2026-12-13. It does not amend sections 0–12 or Appendix C. No code was edited
for this appendix and no competitor was run for any result below.

### D.1 Verdict

**Competitor parity is UNPROVEN.** No Mediowl submission or run and no
coremeo-check submission or run has been performed. In the verdict vocabulary
of section 9.1, every Track P parity dimension remains **Blocked / not
measured**. Internal Securi-only evidence (D.2) does not satisfy the parity
conditions in section 9.2, in particular identical scope across systems and
non-inferiority against each competitor, because no competitor was measured.

### D.2 Internal evidence now (Securi-only; not parity evidence)

- Synthetic production-path bench (loopback HTTP, production passive/HTML/detail
  checks; Appendix C.1): overall micro Precision 1.000 (8/8), Recall 0.444
  (8/18), F1 0.615; mappable subset 1.000. Synthetic separable fixtures on
  loopback; not a Track P run.
- Juice Shop passive primitives (draft ground truth `juice-v1-draft`, primary
  5; Appendix C.2): TP=2; candidate-combined 5/5. The primitives method and
  the `createWebAudit` method are distinct measurements and must not be
  merged or averaged.
- Juice Shop `createWebAudit` (same draft primary 5; Appendix C.2 as updated
  by the internal evidence recorded for this appendix): TP=1 primary, plus
  `JS-CORS-001` as candidate-exact. The CORS candidate-exact hit is secondary
  candidate evidence; it is not a second primary TP.
- ZAP live (Track L, loopback Lab): 12 findings. Live Lab finding count only;
  not a Track P score and not competitor parity evidence.
- Detail Lab, nuclei/wapiti (Track L, loopback Lab; Appendix C.3): Securi-only
  detail capability evidence. Competitors were not measured in the Lab and
  cannot be measured there identically (section 1.2); never parity evidence.

### D.3 Exact gaps to a parity claim

1. **Common ground-truth run vs competitors — missing.** There has been no run
   in which Securi, Mediowl, and coremeo-check diagnosed the identical public
   URL(s) in the same window under the same scope sheet (section 6) against
   the same frozen ground truth and were scored identically (section 8,
   Steps 4–6). Blockers B1 and B2 therefore still block every Track P parity
   dimension.
2. **Live-verified GT — missing.** The Juice Shop ground truth remains draft
   (`juice-v1-draft`, NOT live-verified, primary 5 only; Appendix C.2), and
   no frozen live-verified Track P ground truth v1 exists for public bench
   sites with deployed snapshot hashes (sections 4.1–4.3). Internal counts in
   D.2 do not close this gap.
3. **TLS lab-only — missing for Track P.** TLS evidence to date is lab/loopback
   only. No public Track P bench site with a real certificate and DNS snapshot
   has been measured identically across Securi and the competitors, so no TLS
   parity dimension can be claimed.

Until these gaps close and the procedure and evidence bundle in sections 8
and 9.3 are completed for a named dimension, the verdict stays **UNPROVEN /
Blocked / not measured** for that dimension. No parity, non-inferiority, or
superiority wording is permitted without a dimension, ground-truth version,
and date (sections 9.1, 9.4).

## Appendix E — Dated execution prep, 2026-12-13: competitor comparison runbook; comparison NOT YET EXECUTED

This appendix is appended after Appendix D. It does not amend sections 0–12
or Appendices C–D. It converts sections 6, 8, and 9 into an executable,
approval-gated runbook using only public competitor pages fetched on
2026-12-13. No competitor diagnosis was submitted, no account was created,
no target was scanned, and no code was edited for this appendix. Public
pages read on 2026-12-13 (GET only, no form submission):

- Mediowl: `https://[競合A]/` (service page and FAQ),
  `https://[競合A]/terms.html` (利用規約, dated
  2026-11-09), `https://[競合A]/privacy.html`
  (個人情報の取り扱いについて).
- coremeo-check (operator: 株式会社MintSpark):
  `https://[競合B]/security-check/` (service page, consent detail,
  and item table), `https://[競合B]/security-check-methodology/`
  (evaluation weights), `https://[競合B]/coremeo-check-terms/`
  (利用規約, final revision 2026-10-21),
  `https://[競合B]/privacy-policy/` (section 9 is coremeo-check
  specific).

Approval mapping: item (g) in `APPROVALS-PENDING.md` section 7 and the
(g) row of `APPROVAL-DECISION-SHEET.md`, whose current recommendation is
保留 (hold) until the terms check and the freeze below are done. This
appendix prepares (g); it does not grant it. Evidence search for any prior
competitor submission in the workspace found none recorded in
`BENCHMARK.md` section 6 item 10, Appendices C–D above, or the approval
files; no Mediowl or coremeo-check report artifact is inventoried in
sections 3 or Appendix A. Status is therefore stated plainly:

**Comparison NOT YET EXECUTED.** Blockers B1 (no approved submission) and
B2 (no Track P bench sites) both still stand. Every Track P parity
dimension remains **Blocked / not measured** (section 9.1).

### E.1 What each competitor publicly requires and allows (2026-12-13 captures)

| Item | Mediowl (`[競合A]`) | coremeo-check (`[競合B]/security-check/`) |
|---|---|---|
| Price for basic diagnosis | Free (terms Art. 3(1); FAQ "本当に無料ですか？") | Free (terms Art. 3(3)); paid advisory support is a separate contract and is excluded from this runbook |
| Input | One URL typed into the landing form; per run, confirm the site is own or permitted and agree to the terms (landing note; terms Art. 4(2)) | One URL plus a per-run consent click ("規約に同意して診断する") confirming administrator or permitted-operator status (terms Art. 2(1), Art. 6) |
| Registration / email for basic result | None. "診断するだけなら個人情報の入力は必要ありません" (privacy §1). A form with company name and email unlocks the detailed report and PDF (terms Art. 3(2); privacy §1(1)) | None for basic diagnosis ("登録不要・無料"). Optional free email-only registration (passwordless code) unlocks history, Cookie supplementary checks, and DKIM selector checks (terms Art. 4; service page) |
| Who may be a target | Only a site the submitter manages (including their corporation) or has administrator permission to diagnose (terms Art. 4(1)). Third-party sites are expressly refused (FAQ) | Only a site the submitter manages or is properly authorised for; diagnosing a third-party site without permission is prohibited (terms Art. 6) |
| Published scope | External public information only: software identification (CMS, libraries, server type and version from page/server responses), known-vulnerability matching, exploited-vulnerability flag, end-of-life check, and configuration flaws including security headers and SPF/DMARC (landing page, "この診断でできること"). Footer data sources: webappanalyzer (GPL-3.0), Retire.js (Apache-2.0), endoflife.date (MIT), OSV経由 GitHub Advisory / PyPI / Go / RustSec / OpenSSF, NVD, CISA KEV (CC0) | External public settings only. Scored fields and weights (methodology page): WordPress public information 25%, mail-spoofing countermeasures (SPF/DKIM/DMARC) 20%, encryption (HTTPS redirect, HSTS, certificate) 15%, browser safety settings (HTTP headers) 15%, config-file/admin-screen exposure 15% (only when the optional check is selected), mixed content 10%. A blacklist/threat-list result is included in the total score but not in the six field reference scores. The landing page says 最大8項目 while the methodology weights six scored fields; this discrepancy is recorded, not reconciled here |
| Fetch behaviour | Input page plus linked pages, 最大3ページ in total (input page plus linked contact/login-type pages); for pages other than the input page, robots.txt restrictions are honoured. No attack-like inspection and no form submission. Fetches from AWS with a normal Chrome user agent (FAQ). Terms Art. 3(3): no vulnerability exploitation, no login attempts, no form input/submission, no exploration of non-public files | GET and HEAD only, ports 80 and 443 only (terms Art. 3(2)). Basic check: top-page HTML and response headers, first HTTP→HTTPS redirect response, TLS certificate, public DNS. If WordPress-like features are found: GET `/wp-json/wp/v2/users` and `/xmlrpc.php`, HEAD `/readme.html` and `/license.txt`. Redirects followed only within the same domain or a www-only variant, at most twice, never HTTPS→HTTP. Caps: response body under 1 MiB per request, headers at most 32 KiB, 5 s wait per request, 25 s total fetch, HTTP 40 requests and DNS 100 lookups, then the item is shown as 「確認できず」 (terms, "診断で確認する範囲と方法"; landing page agrees). No login attempts, password submission, attacks, brute force, port scans, or full-page crawls (terms Art. 1(3), Art. 3(2)) |
| Optional modes that change scope | Detailed report / PDF only via the company-and-email form (above) | (a) Mail-authentication toggle, ON by default; OFF excludes SPF/DKIM/DMARC from diagnosis and scoring, intended only for domains that send no mail. (b) Config-file/admin exposure check, OFF by default, separate consent; HEAD against 12 fixed paths (`/.git/HEAD`, `/.git/config`, `/.env`, `/.env.local`, `/wp-config.php.bak`, `.old`, `~`, `/wp-config.txt`, `/phpinfo.php`, `/info.php`, `/.DS_Store`, `/.htaccess.bak`) plus GET (under 32 KiB each, password-field presence only) against `/administrator/`, `/admin/login.php`, `/user/login`. (c) Registered-only supplementary checks: top-page Cookie flags, `/.well-known/security.txt`, CNAME reference, DKIM selectors (at most 3, operator-supplied names); these supplementary items are unscored (採点対象外). (d) Registered detailed config check: requires registration, DNS proof of domain control (24 h validity), and separate consent; GETs the first 8 KiB of HEAD-200 candidates |
| Prohibited user behaviour | Terms Art. 5: diagnosing a site other than Art. 4(1) sites (1); using the service to hunt third-party weaknesses for attack or harassment (2); running diagnoses automatically or in large volume by program (3); obstructing operation or unauthorised access (4); altering results or publishing them in a misleading form (5); impersonation or false information (6); infringing rights (7). Result use is limited to the scope necessary for securing the diagnosed own site, including internal review and sharing with development/maintenance contractors (Art. 9(2)) | Terms Art. 7: illegal acts (1); diagnosing a site without management or proper authority (2); using obtained information for attacks or other improper purposes (3); reverse engineering or extracting source (4); unauthorised access by bot/automation tools or large-volume diagnosis (5); excessive server/network load (6); rights infringement (7) |
| Retention of the submitted URL and result | No-form result: held at most 3 hours so the form can still be sent, then unreadable and auto-deleted. Server logs retain the diagnosed URL (query string excluded) for 30 days. Form-submitted information plus the displayed result: 365 days. PDF download link: 30 days. PDF files themselves are not stored; each download regenerates the file (privacy §§3–4) | Guest (unregistered) diagnosis: not saved as account history, but an anonymous record (domain/host, score, per-item results; no name, contact, or IP identifying the requester) is kept 1 year then auto-deleted (terms Art. 5(5), Art. 13; privacy §9). Consent evidence log for every run, guest or registered: consent text, scope version, target URL, selected options, DKIM selector names if given, DNS-check time, fixed paths, salted SHA-256 hash of the source IP (plaintext not stored), user agent, and execution time, kept 1 year and not deleted on withdrawal (terms Art. 5(6)). Registered history and email: kept until withdrawal, then deleted immediately (Art. 5(1)–(4)). A result-email request needs no registration (Art. 14) |
| Onward sending inside the service | Explanation text is generated in part by AI (Amazon Bedrock Claude): detected software names/versions, vulnerability counts, configuration findings, and mail-auth settings including the domain name are sent; the diagnosed URL, page body, and form inputs are not sent, and Bedrock does not use sent data for training. Software name/version pairs are sent to OSV and NVD for vulnerability lookup; the diagnosed URL is not sent (privacy §4). Cloudflare Turnstile bot checks and Google analytics also run on the diagnosis pages (§§6–7) | No equivalent AI/database onward-sending statement was found on the captured pages; recorded as unknown, to be re-checked at freeze. Quality/statistics recording of domain and results is stated in terms Art. 13 |

Consequences that bind the runbook (these are facts from the captures, not
preferences):

1. Both services are usable at no cost and without an account in anonymous
   mode, so no paid contract and no account creation are required for the
   baseline comparison. Creating an account is nevertheless prohibited for
   this exercise until Gate E5 (section E.4), because registered modes add
   unscored or extra-scope checks and change retention.
2. Both prohibit programmatic or large-volume diagnosis (Mediowl Art. 5(3);
   coremeo-check Art. 7(5)). Competitor submissions in the runbook are
   therefore manual, one submission per pre-registered repeat, performed
   by a human in a normal browser. Automated submission, scraping of the
   competitor UI, and retry-until-success loops are prohibited. Saving the
   displayed report by hand (browser save, copy, screenshot) is the
   retention method assumed by section 8 Step 3.
3. Both restrict targets to own or authorised sites. A target that is not
   operator-owned or expressly authorised by its administrator cannot be
   submitted to either service, whatever its technical merits.
4. Mediowl's detailed PDF is not an anonymous surface: it needs a real
   company name and email. Inventing them would violate Art. 5(6) (false
   information) and changes retention to 365 days. The PDF is therefore
   excluded from the baseline; scoring uses the anonymous on-screen result
   only (Gate E5 optional expansion).
5. coremeo-check's anonymous scope is the only mode comparable to
   Mediowl's anonymous scope and to Securi's URL-only spec
   (`16-URL-DIAGNOSTIC-SPEC.md`: single URL, no credentials).
   Its optional exposure check (fixed config/admin paths), Cookie and
   security.txt supplementary checks, DKIM selectors, and DNS-proof
   detailed check are out-of-baseline expansions, each requiring its own
   gate and a fairness flag (section E.3).
6. Consent is per run on both services (Mediowl landing checkbox and
   Art. 4(2) confirmation each time; coremeo-check consent button per run,
   Art. 2(1)). The run sheet must record the exact consent text/version
   shown at run time; a scope-version change on coremeo-check requires
   re-consent after reloading (Art. 2(3)).

### E.2 Published-scope intersection — what can ever be scored identically

Section 6 rule 5 and the closing paragraph of section 6 require that a
dimension a competitor does not publish (or publishes only in a
different mode) be reported as **incomparable**, never as a Securi win or
loss. The table below applies that rule to the 2026-12-13 captures. It is
the input to the frozen mapping in Step 1 (section 8); the freeze must
re-capture the same pages, because unpublished granularity can change.
"Unknown" means the captured pages do not name the item; it does not mean
the service cannot do it, and it must never be scored as absence.

| Dimension (`vulnType` family) | Mediowl published | coremeo-check published | Baseline fairness decision |
|---|---|---|---|
| Security headers at header granularity (`header:csp`, `header:hsts`, `header:xcto`, `header:referrer`, `header:frame`, …) | Generic only: "セキュリティヘッダー" is confirmed; which headers, and at what severity, are not enumerated on the captured pages | Generic only: "ブラウザの安全設定" (15%) and "ブラウザに伝える安全設定（HTTPヘッダ）"; which headers are not enumerated on the captured pages. HSTS is named under the encryption field, not this field | Primary only for a header that both captures explicitly name at freeze time. Every other header is secondary/incomparable. Do not assume a standard header set for either service |
| HTTPS, redirect, TLS certificate | Not explicitly named on the captured landing/terms pages (software, vulnerability, EOL, headers, SPF/DMARC are named); recorded as unknown | Explicit: HTTPSへの転送、HSTS、証明書 (methodology); certificate expiry/domain and first redirect response (terms) | Mediowl TLS dimension is incomparable unless the freeze capture adds an explicit statement. Securi-vs-coremeo TLS scoring is possible in principle; the bench certs are valid for both sites (below), so TLS items are negative controls unless a separately approved weak-TLS host is added (Gate E5) |
| Mail DNS: SPF, DMARC | Explicit: SPF・DMARC (landing page) | Explicit: SPF/DKIM/DMARC public settings (methodology, 20%); toggle ON by default is part of baseline | SPF and DMARC are primary candidates for both services, provided the coremeo-check mail toggle stays ON and the bench DNS is planted per host (section E.3) |
| Mail DNS: DKIM | Not named on captured pages | Named in the scored mail field, but a DKIM selector check needs free registration and operator-supplied selector names (terms supplementary section); anonymous behaviour without a selector is unknown | Excluded from the anonymous baseline primary series for all systems. Registered-mode DKIM is Gate E5 only |
| Mixed content (`mixed-content`) | Not explicitly named on captured pages; unknown | Explicit: unencrypted images/scripts in the top page (methodology, 10%) | coremeo-check-vs-Securi dimension possible; Mediowl dimension incomparable unless freeze capture adds it |
| Software/product and version identification | Explicit: webappanalyzer detection of CMS, libraries, server type and version (landing page; footer sources) | Partial: WordPress public information only (user info, displayed version, fixed-URL responses); no general library/CMS identification published | Mediowl-vs-Securi detection dimension possible. For coremeo-check, general version identification is incomparable, not a miss |
| Known vulnerabilities, exploited flag, end-of-life | Explicit: OSV/NVD vulnerability matching, CISA KEV exploited flag, endoflife.date support-end check, Retire.js for JS libraries (landing page; footer) | Not published as a general capability on captured pages; recorded as unknown | Mediowl-vs-Securi advisory dimension possible in the candidate secondary series only (section 5: advisory rows are never confirmed). coremeo-check advisory dimension incomparable. A bench item must name product + exact planted version + CVE/advisory where claimed (section 4.1) |
| WordPress exposure (`/wp-json/wp/v2/users`, `/xmlrpc.php`, `/readme.html`, `/license.txt`) | Software detection may identify WordPress; exposure probing of these fixed URLs is not published | Explicit, fixed URLs and methods (terms; section E.1). Triggered only when WordPress-like features are found | Baseline bench is deliberately non-WordPress, so this is a negative-control dimension only (a correct service must not invent WordPress exposure). A WordPress bench variant is a separate hosting build (Gate E5), never a mid-run substitution |
| Config-file / admin-screen exposure (fixed paths) | Expressly out of scope: no exploration of non-public files (terms Art. 3(3)) | Optional check only, OFF by default, separate consent (terms Art. 2(3)); 12 HEAD paths plus 3 admin GET paths (section E.1) | Baseline OFF for coremeo-check. The ON mode is a coremeo-check-only dimension and is incomparable unless a pre-registered Securi equivalent mode is approved (Gate E5). Securi's URL-only spec does not include fixed-path enumeration beyond ordinary browsing (`16-URL-DIAGNOSTIC-SPEC.md`) |
| Cookie flags, `/.well-known/security.txt` | Not named on captured pages; unknown | Registered-only supplementary, explicitly unscored (採点対象外) | Excluded from baseline primary for all systems, including Securi (`cookie-flags` exists in Securi's detailed checks but is unscored here). Gate E5 only |
| IP blacklist / reputation | Not named on captured pages; unknown | Reference result included in the total score, excluded from the six field scores (methodology; landing table) | Excluded from primary. The bench host shares the VPS address history, which neither the operator nor the scorer controls; an observed listing is recorded as unscored context, never as a planted item |
| Page crawl beyond the input page | Input page plus linked pages, at most 3 pages total; robots honoured for non-input pages (FAQ) | No crawl: top page plus fixed WordPress URLs only; no full-site traversal (terms) | Primary ground-truth items must be reachable from the single top-page fetch (plus DNS/TLS/headers) that all three systems perform. Items needing a linked page are excluded-from-primary with reason (section 4.2 rule 5), because only Mediowl may reach them |
| Aggregate score / rank | Sample display: points (e.g. D48), risk level, counts per category | S/A/B/C rank plus a 100-point score; L1–L3 levels, L4/L5 explicitly out of reach | Scores and ranks are never predictions. Extraction uses per-item assertions only (section 5), mapped through the frozen severity table (section 8 Step 4) |

Two further asymmetries must be written onto the scope sheet (section 6),
because they are published facts, not defects:

- Fetch budgets differ by design: Mediowl up to 3 pages with a browser
  user agent from AWS; coremeo-check GET/HEAD only with the caps in
  section E.1. Securi's caps are enforced in code. Competitor-side
  request counts are recorded as observed where the bench server logs
  them, otherwise `not observable` (section 6 rule 5). The bench server
  access log is therefore part of the evidence bundle: it is the only
  place request counts, timing, and user agents from both competitors
  are visible.
- Report surfaces differ: Mediowl's anonymous surface is the on-screen
  result (detailed PDF behind the form); coremeo-check's anonymous
  surface is the on-screen per-item result with 「確認できず」 for
  unchecked items. 「確認できず」 and Mediowl non-output both map to
  `unverified`/no-output rows that stay in denominators (sections 5–7);
  neither is a free retry.

### E.3 Common target candidates — decision

Only the identical public URL can be scored (section 6 rule 3). The
candidates are decided as follows. "Authorised" below means authorised
under both competitor terms (own or administrator-permitted site) and
under this project's approval rules (`21-COMPETITOR-BENCHMARK.md`,
`00-GOAL.md`, `23-SECURITY-LICENSE.md`).

| Candidate | Decision | Reason |
|---|---|---|
| Loopback fixtures: Juice Shop on `127.0.0.1:3000`, synthetic loopback bench (`https://bench.example/` alias with injected transport, `BENCHMARK.md` sections 9–11) | **Reject for Track P; Track L only** | Competitor services fetch from their own networks (Mediowl: AWS, Chrome user agent; coremeo-check: ports 80/443). Neither can reach loopback, and `bench.example` does not resolve publicly. Submitting a loopback or reserved-name URL would at best produce a fetch failure on their side and a Securi-only number on ours — the invalid-by-construction case of section 1.2. Juice Shop GT also remains `juice-v1-draft` (Appendix D.3) |
| A demo target operated by Mediowl or MintSpark | **None found; reject unless discovered at freeze** | The captured pages show illustrative samples only: Mediowl's landing sample (`https://www.your-company.co.jp/`, D48 display) and coremeo-check's "診断結果の見本" result image. No diagnosed demo site, sample target URL offered for diagnosis, or hosted vulnerable fixture is published on the captured pages. A sample display is not a target. If a freeze re-capture finds an operator-run demo target, it still needs a pinned version, a snapshot, and ground truth authored against its deployed state before use |
| Third-party public vulnerable demos run by others (public Juice Shop instances, practice sites, any other host's site) | **Reject for the baseline** | Not operator-owned and no administrator permission is on record, so submission would breach Mediowl Art. 4/5(1) and coremeo-check Art. 6 simultaneously. Ground truth would also be uncontrolled: version, content, IP reputation, and availability are set by the third party, and the host's own terms are unknown. Reconsider only with the demo operator's written permission, a pinned version, a frozen snapshot, and a hosting-terms check — a new approval, not an assumption (Gate E5) |
| The production site itself, `https://securi.aigent-works.com/` | **Reject as a scored target** | It is operator-owned (so the terms' target rule could be met), but it sits behind Caddy Basic authentication: anonymous competitor fetches see a 401 gate, not the application, while a credentialed Securi run would violate the no-login scope (section 6 rule 4). Its configuration is production state, not planted ground truth, and it drifts with every deploy (`APPROVALS-PENDING.md` item (b)). Diagnosing it anyway would also send competitor traffic at the sole production entry point. At most it could be an unscored smoke observation under the production-change gates; it is not part of this runbook |
| **New synthetic bench pair on operator-controlled hostnames under the VPS domain (recommended sole Track P target)** | **Accept, subject to Gates E1–E4** | Operator-owned, publicly reachable, and authorisable under both terms. Hostnames, DNS, certificates, lifetime, and teardown are all under operator control, so a frozen ground truth with deployed snapshot hashes (section 4.1) is achievable. Exact hostnames are TBD in the Gate E1 approval; no bench hostname or Track P site exists today (blocker B2) |

Requirements for the accepted bench pair (each item is a freeze-checkable
property, recorded on the scope sheet):

1. Two hostnames, one known-bad (`bench-bad.<domain>`) and one known-good
   (`bench-good.<domain>`), under a domain the operator controls DNS for.
   Separate hostnames are required because security headers, cookies,
   SPF, CAA, and certificate names are per-host properties; a single host
   with two paths cannot plant a missing-DMARC bad site beside a
   mail-complete good site. DMARC for a subdomain is published at
   `_dmarc.<host>`; the freeze records the exact records served.
2. Public reachability from arbitrary networks on ports 80 and 443 only
   (coremeo-check never uses other ports). No Basic authentication, no IP
   allowlist, no geo-blocking, and no bot wall that would treat the
   competitor fetchers differently from the Securi fetcher. There is no
   evidence either service can pass a challenge that a normal browser
   fetch cannot; anything needing one invalidates the run as a deviation.
3. Valid certificates for both hostnames (TLS items are then negative
   controls on both sites). Certificate issuance (for example via ACME)
   sends the hostnames to the issuer — an external sending that needs
   its own approval line in Gate E1. A weak/expired-certificate variant
   is a third host under Gate E5, never a degradation of the pair.
4. `robots.txt` must not disallow the input page. Mediowl honours robots
   for non-input pages; the input page itself is fetched regardless.
   Linked pages from the bench top page are kept minimal and listed on
   the scope sheet, because Mediowl may open up to 3 pages while
   coremeo-check opens none beyond the top page (section E.2).
5. Documented HTTP→HTTPS behaviour per host (redirect or not, status,
   target), frozen in the snapshot. coremeo-check scores the first
   redirect response; Mediowl's handling is unknown and recorded as such.
6. Content adapted from the existing synthetic pair
   (`poc/tools/bench-synth/vulnerable/` and `healthy/`, sections 3.1,
   4.3) but served over real HTTP with real response headers configured
   on the server, real DNS records, and the bench library files served
   from the bench host itself (for example the vulnerable fixture's old
   jQuery). No third-party CDN assets: unreachability of an external
   host would decay into unverified rows. Mixed-content items, if
   planted, reference `http://` URLs on the bench host itself and the
   scope sheet records whether any system fetches them (coremeo-check
   fetch caps in section E.1 apply to its own fetches; a page referring
   to an http asset is an observation in the top-page HTML).
7. Bench pages are small static pages, well under every published cap
   (coremeo-check: 1 MiB per response, 25 s total; Mediowl: 3 pages).
   The bench must not be WordPress-shaped (no WP fingerprints), so the
   coremeo-check fixed-URL branch stays untriggered; any accidental
   trigger is a logged deviation.
8. If the bench shares the Sakura VPS with production
   (`securi.aigent-works.com`, Caddy plus loopback app, per
   `APPROVALS-PENDING.md` item (b)), the hosting change follows
   production-change discipline: exact diff, rollback, quiet window,
   serial execution within the 2 GB RAM / 4 GiB swap envelope, and a
   post-change confirmation that production still returns anonymous 401
   and still serves authenticated diagnosis. Bench hosting approval
   (Gate E1) is separate from competitor submission approval (Gates
   E2/E3); neither implies the other (`APPROVALS-PENDING.md` (g) items
   1–3).
9. Lifetime is bounded by the approval window. After scoring, teardown
   removes the bench hostnames, content, DNS records, and certificates
   (Gate E1 lists teardown as part of the approval, with the retained
   evidence bundle kept). A bench site left up indefinitely drifts into
   an unlabelled public fixture and must not be reused without a new
   freeze.

### E.4 Required approvals — exact gates (no gate implies another)

Approval (g) in `APPROVALS-PENDING.md` section 7 already requires three
separate approvals. This runbook splits them into five gates so that each
consent, each retention rule, and each external sending is approved by
name. Silence is not approval for any gate (`APPROVAL-DECISION-SHEET.md`
preamble). Nothing below grants any gate.

- **Gate E0 — terms and intended-use decision (recorded, owner-signed).**
  Inputs: the 2026-12-13 captures in section E.1, re-verified at freeze
  (Step 0). Decisions to record: (a) the run is manual, anonymous,
  one-submission-per-repeat, with no registration, no email form, no
  fake identity, and no automated access to either competitor UI;
  (b) intended use of the results — internal product measurement is
  within Mediowl Art. 9(2)'s necessary-scope wording, but public or
  marketing use ("parity with Mediowl") is constrained by Art. 5(5)
  (no misleading publication) and is not expressly granted, so the
  permitted publication scope must be decided and signed before any run,
  not after seeing results; (c) acceptance of the stated retention:
  Mediowl 3-hour no-form result plus 30-day URL log, and internal
  sending of detected software/version and mail settings (including the
  bench domain name) to Bedrock/OSV/NVD; coremeo-check 1-year anonymous
  diagnosis record and 1-year consent log with salted IP hash. This
  gate is a recorded owner/legal interpretation, not legal advice; if
  the interpretation is refused, the affected service stays blocked.
- **Gate E1 — public bench hosting (separate from all submissions).**
  Names: the exact known-bad and known-good hostnames, the registrable
  domain and DNS changes (A/AAAA, TXT for SPF, `_dmarc` records, CAA if
  used), certificate issuance for both hostnames (ACME or other external
  sending named), server and header configuration, planted-content
  list (including any deliberately old library files served from the
  bench host), and the deployment window plus teardown (removal of
  hosts, content, DNS, and certificates, with the evidence bundle
  retained). If the Sakura VPS is shared with production, this gate
  also carries the production-change fields for item (b): preserved
  production state, rollback, quiet window, and the post-change
  production confirmation. Hosting approval does not approve any
  competitor submission.
- **Gate E2 — Mediowl submission (separate).** Names: the exact bench
  URL strings for known-bad and known-good (the identical strings later
  submitted to coremeo-check and given to Securi), the pre-registered
  repeat count per site, the measurement window (date and timezone),
  the human operator, and the data classes accepted under Gate E0
  (URL, submission timestamp, source IP and address-derived logs,
  browser/user-agent and Turnstile telemetry on the diagnosis page,
  and Mediowl's internal onward sending in section E.1). The operator
  confirms own-site status and the terms on every run (Art. 4(2)). No
  email form, no PDF request, no account. Approving Mediowl approves
  nothing for coremeo-check.
- **Gate E3 — coremeo-check submission (separate).** Same exact URL
  strings, repeat count, window, and operator as Gate E2, plus the
  frozen toggle sheet: mail-authentication toggle ON, config-file/
  admin exposure check OFF, no registration, no result email, no DKIM
  selectors, no DNS-proof detailed check, no Cookie/security.txt
  supplementary reliance. Consent text/version shown at run time is
  recorded per run (Art. 2(1)); data classes accepted: URL, timestamp,
  user agent, salted SHA-256 hash of the source IP in the 1-year consent
  log, and the 1-year anonymous diagnosis record. Approving
  coremeo-check approves nothing for Mediowl.
- **Gate E4 — run-sheet freeze (before any competitor run).** See Step 3
  in section E.5. Includes one item this protocol deliberately left
  open: the numeric parity margin of section 9.2(3) must be filled in
  here. If no number is approved, the run may still produce descriptive
  per-system metrics, but no parity verdict in the section 9.1
  vocabulary is permitted — verdicts cap at incomparable/not-measured
  for margin-dependent dimensions. Inherited absolute thresholds are
  not reopened here: Precision ≥ 95%, Recall ≥ 90% on applicable
  categories, FPR ≤ 5%, critical/high evidence completeness 100%
  (sections 7.6, 21/22).
- **Gate E5 — optional expansions (each separate; none in baseline).**
  (a) Mediowl detailed PDF via its form using the operator's real
  company name and email (365-day retention; fairness flag: PDF-only
  findings become a separate surface, never merged into the anonymous
  surface). (b) coremeo-check free registration, DKIM selectors, Cookie
  or security.txt supplementary reliance, the optional exposure check
  ON, or the DNS-proof detailed config check (each changes scope and
  retention; the detailed check additionally needs the service's DNS
  proof procedure). (c) A third bench host: weak/expired TLS, a real
  WordPress build, or a linked-page crawl target. (d) Any third-party
  demo target with its operator's written permission (section E.3).
  (e) Any paid plan or advisory contract — not required by either
  service for the baseline and not approved by this runbook.

Approval wording (fill the 〈…〉 fields per service; template from
`APPROVALS-PENDING.md` item (g), extended with the gate fields):

```text
Approve (g): Mediowl submission of 〈exact bench-bad URL〉 and 〈exact bench-good URL〉 approved,
  repeats = 〈n per site〉, window = 〈date/timezone〉, anonymous only (no form/PDF/account),
  terms check = done (Gate E0 recorded), bench hosting = 〈hostnames〉 approved (Gate E1).
coremeo-check submission of the identical URLs approved,
  repeats = 〈n〉, window = 〈…〉, mail toggle = ON, exposure check = OFF,
  no registration/email/DKIM/detailed check, terms check = done (Gate E0 recorded),
  bench hosting = 〈same Gate E1 hostnames〉.
Run-sheet freeze (Gate E4): ground truth 〈version/hash〉, mappings 〈version/hash〉,
  thresholds as inherited, parity margin = 〈number of percentage points〉.
```

### E.5 Executable runbook (each step gated; stop means stop)

This is section 8 with the competitor constraints of section E.1 folded
in. A step that crosses Gates E0–E5 executes only after its gate is
approved in writing. Steps 0–1 (reading and local drafting) are the only
steps whose competitor-facing part is reading public pages.

- **Step 0 — Re-capture the published specifications (Gate E0 input).**
  Re-fetch the seven public URLs listed at the head of this appendix.
  Record capture date/time, the terms revision dates shown (Mediowl
  terms 2026-11-09; coremeo-check terms final revision 2026-10-21 at
  capture), and any change from section E.1 or E.2. Update the mapping
  inputs before freeze; a material scope change (new fetch behaviour,
  new toggle, new retention) returns the plan to Gate E0. Store the
  captures in the evidence bundle (section 9.3). Do not submit anything
  in this step.
- **Step 1 — Author the bench pair and its ground truth locally.**
  Build the HTTP-served known-bad/known-good pair of section E.3 from
  the `bench-synth` fixtures (real headers and DNS, not meta-tag
  simulation), plus `ground-truth-trackp-v1.json` in the section 4.1
  shape: one item per planted property, with negative items on the
  known-good site and verified-clean locations on the known-bad site,
  `expectedConfidenceMin`, determinism, and `excludeFromPrimary` with
  reasons for every item outside the published intersection (section
  E.2) or needing a linked page. Local loopback rehearsal of the same
  content against Securi is permitted as a bench check only; it is
  Track L rehearsal, is never reported as a Track P result, and — per
  `BENCHMARK.md` section 9 — still needs the injected-transport driver
  because the production validator rejects loopback targets. No
  production analyzer code is loosened to accept loopback for this
  rehearsal.
- **Step 2 — Deploy under Gate E1 and prove fidelity before freeze.**
  In the approved window: create DNS records, issue certificates, serve
  both hostnames on ports 80/443 with the frozen header/DNS/content
  configuration. Fidelity probes from the operator's own network must
  confirm, per hostname: HTTP status and redirect behaviour, every
  planted/missing header, certificate name and validity, DNS records
  (SPF, `_dmarc`, CAA if any), body hashes equal to the snapshot, and
  `robots.txt` not disallowing the input page. If production shares the
  host, confirm production afterwards (anonymous 401, authenticated
  diagnosis still works). A fidelity failure here is a bench defect:
  fix and re-probe before freeze; it is not a measurement result and
  consumes no repeat. Record deployed snapshot hashes and deploy
  timestamp for the ground-truth header (section 4.1).
- **Step 3 — Freeze the run sheet (Gate E4).** Before any system runs:
  hash the ground-truth file, the frozen `vulnType`↔competitor-category
  mapping tables built from the Step 0 captures (header granularity,
  severity-band mapping, per-dimension primary/secondary/incomparable
  decision from section E.2), the section 6 scope sheet (exact URL
  strings; passive boundary; same-snapshot/same-window rule; no-login
  rule; page/asset budgets as published in section E.1; timeout and
  retry policy; frozen tool/service/DB versions — Securi pins recorded
  locally, competitor version recorded as shown at run time or
  `unknown`), the inherited thresholds, the numeric parity margin, the
  repeat plan (known-good false-positive claim needs 3 repeats with
  zero confirmed FPs in all 3, section 8 Step 5; the known-bad repeat
  count is the Gate E2/E3 number — a single-repeat result supports no
  stability claim, section 9.4), the extraction owner and blind
  discipline (section 8 Step 4), and the bench server log location.
  Any change after freeze creates a new versioned sheet; published
  `itemId`s are never edited (section 4.1).
- **Step 4 — Securi runs inside the window.** Run the production URL
  diagnostic (`createWebAudit` simple/public-detailed path through the
  normal public entry — no alias host, no injected transport, no
  stubbed DNS/mail) against the identical URL strings, on the host
  class declared on the sheet (M1 or VPS serial within 2 GB / 4 GiB
  swap; laptop numbers do not transfer, section 7.4). Retain raw
  output, normalized findings, predictions, resource log, bench server
  log extract, and diagnostic-coverage output under its own metric
  family name (section 7.3). Track L runs, if any, follow
  `BENCHMARK.md` section 7 against loopback only and are filed
  separately (section 10.3).
- **Step 5 — Competitor runs inside the same window (Gates E2, E3).**
  Manual, human-operated, one submission per repeat per service, in the
  pre-registered order, with the identical URL string and no steering
  input beyond the frozen toggles:
  - Mediowl: open `https://[競合A]/` in a normal
    browser, enter the bench URL, confirm own-site status and agree to
    the terms, submit once. Wait for the result (~30 s is the published
    guide time, not a guarantee). Save the complete on-screen result by
    hand the same day (the no-form result is readable for at most
    3 hours, privacy §3 — save immediately, do not plan a later revisit;
    do not send the email form merely to extend retention). Do not
    request the PDF. A Turnstile or bot-check page completed manually
    in the browser is normal use; a blocked or failed submission is a
    retained result (no-output/unverified), not a retry.
  - coremeo-check: open `https://[競合B]/security-check/`, enter
    the identical URL, leave mail-authentication ON and the
    config-file/admin exposure check OFF (unselected, as shipped),
    consent to the terms shown, submit once, and save the complete
    per-item on-screen result by hand (including any 「確認できず」
    rows and the absence of a total rank where the service withholds
    it). Do not register, do not request a result email, do not add
    DKIM selectors. Re-diagnosis buttons and history features are not
    used; each repeat is a fresh manual submission under the frozen
    sheet, and all repeats are reported.
  Record per run: submission timestamp with timezone, exact URL string,
  toggles as set, consent text/version, result-ready time, save method,
  and any error/captcha/timeout outcome. Bench server logs for the
  window (source addresses as seen by the bench, user agents, paths,
  timing, response sizes) are exported into the bundle before teardown.
- **Step 6 — Blind scoring.** Convert Securi output and each saved
  competitor result to `predictions[]` with the frozen extraction rules
  (section 5): per-item assertions only, aggregate scores ignored,
  unmapped severity downgraded to candidate for scoring, duplicates
  merged with evidence retained, competitor categories assigned from
  the frozen table only. Score all systems with the same
  `computeBenchmarkMetrics` version on the frozen ground truth;
  publish micro, macro, per-category, secondary candidate series, FPR,
  evidence completeness, resource and coverage tables — each with
  counts (section 7). Independent recomputation from the raw artifacts
  must match headline counts exactly (section 9.3).
- **Step 7 — Verdicts per dimension.** Apply section 9.1/9.2 dimension
  by dimension (category set × environment × track). Dimensions the
  published scope does not intersect (section E.2) are incomparable;
  dimensions that ran but miss the frozen thresholds or margin are
  "parity not established" with cause and remediation; a run executed
  without an approved numeric margin (Gate E4) yields descriptive
  metrics only. Track P and Track L tables are never merged; the
  feature/spec table (section 10.1, updated from the Step 0 captures)
  stays visually and numerically separate from measured results.
  Publication wording follows the Gate E0 intended-use decision.
- **Step 8 — Teardown and archive.** Execute the Gate E1 teardown
  (bench hostnames, content, DNS, certificates removed; production
  re-confirmed where shared). Archive the full section 9.3 evidence
  bundle and append a dated results addendum to this protocol (or a
  companion report) using the section 10.2 template. Retained competitor
  result artifacts are kept under the Gate E0 use decision only.

Stop conditions at any point: a gate is refused or expires; the bench
snapshot drifts inside the window (content, headers, DNS, or certificate
change aborts the comparison, section 6 rule 3); a competitor presents
different terms, toggles, or consent text than frozen (record, abort
that service's remaining repeats, re-freeze or declare incomparable);
evidence of automated-access blocking (record as result, do not
circumvent); production disturbance on a shared host (rollback per Gate
E1, abort the window).

### E.6 Residual unknowns and honest status

- Unknown at capture, to be re-checked at Step 0 and carried as
  `unknown` if still unpublished: Mediowl's enumerated header list,
  severity scale, TLS and mixed-content handling, Cookie/security.txt
  handling, and any per-URL or per-IP rate limits behind Turnstile;
  coremeo-check's enumerated browser-header list, anonymous-mode DKIM
  behaviour, its onward AI/database sending (none found on captured
  pages), and the reconciliation of its "最大8項目" landing claim with
  the six weighted fields in its methodology. The temporary-result
  window in coremeo-check terms Art. 14 was partially captured (a
  1-hour browser-linked temporary result); re-confirm the full text at
  Step 0 before relying on any revisit window — the runbook assumes
  same-day manual saving regardless.
- The bench VPS address reputation (Step 2, section E.2 blacklist row),
  competitor-side IP-based rate limiting against the operator's address,
  and mid-window vulnerability-DB drift (Mediowl queries OSV/NVD live;
  section 6 rule 7 disclosure applies) remain uncontrolled factors.
  They are logged as deviations/context, never silently normalised away.
- No paid contract is needed for the baseline on either service, and no
  account creation is part of the baseline. Any statement that a
  competitor "requires registration" for this comparison would be false
  for the anonymous surfaces scored here; conversely, Mediowl PDF
  detail and coremeo-check registered/detailed surfaces must never be
  described as measured unless Gate E5 was approved and executed.

**Status restated:** comparison **NOT YET EXECUTED**. No Mediowl
submission, no coremeo-check submission, no bench deployment, and no
Track P run has occurred. Approval item (g) remains 保留. This appendix
changes no verdict in sections 0–12 or Appendices C–D: every Track P
parity dimension is still **Blocked / not measured** until Gates
E0–E4 pass and Steps 2–8 complete for a named dimension with a frozen
ground-truth version and date.














