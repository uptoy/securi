# Quality measures — UX90 rubric and baseline (N18)

Date: 2026-12-13. Scope: define the measurement protocol and record a
code-evidence baseline for the current Web UI. No human test, rendered-browser
test, or external-target run was performed for this baseline. Scores below are
code-inspections only; anything that needs people or a rendered browser is
marked UNMEASURED and excluded from the total.

Sources inspected (current code, not docs):

- `poc/src/web-ui.mjs` — landing, diagnosis form, plan picker, consent, status page
- `poc/src/web-report.mjs` — shared report sections (screen, HTML, PDF model)
- `poc/src/web-score.mjs` — status vocabulary, scoring exclusion, coverage formula
- `poc/src/web-mode-comparison.mjs` — plan comparison rows
- `poc/src/policy.mjs`, `poc/src/own-host.mjs`, `poc/bin/diagnose.mjs`,
  `poc/src/modes.mjs`, `poc/README.md` — CLI simple-diagnosis policy
- tests cited as supporting assertions (not re-run here):
  `poc/test/web-ui-three-tier.test.mjs`, `poc/test/web-report.test.mjs`,
  `poc/test/web-pdf-equivalence.test.mjs`

## 1. Rules that prevent invented scores

1. UX90 means 10 axes × 10 points = 100 points, target 90. That target is
   claimable only when all 10 axes are measured. See `24-UI-REPORT-QUALITY.md`:
   "UX90点目標は評価基準と独立レビューを記録し、未測定を合格としない"
   (record the rubric and independent review; never treat unmeasured as pass).
2. Each axis has 5 binary/partial checks worth 2 / 1 / 0 points (max 10).
   A 2 requires the named code element to be present for every user-facing
   variant it must cover; 1 is partial or variant-dependent; 0 is absent.
3. An axis is scored only if its checks can be settled from code alone
   (`measured-from-code`). If the pass condition is a person's comprehension,
   a rendered layout, or a keyboard/AT traversal, the axis is
   `needs-human-test` and its score is UNMEASURED (shown as —).
4. The total is summed only over measured axes, with the denominator stated
   as `score / (10 × measured axes)`. Unmeasured axes are never silently
   given 0 or full marks, and never carried into the denominator.
5. UI variants matter. `web-ui.mjs` branches on `allowPublicChecks`,
   `allowPublicLookup`, `audience`, and `consentEnabled` (e.g. form at
   `web-ui.mjs:280`, comparison at `web-ui.mjs:419`, scoring hidden for
   public lookup at `web-report.mjs:175`). A check that holds in only one
   variant earns at most 1 point, and the variant gap is named.

## 2. UX90 rubric

| # | Axis | Pass criteria (5 checks × 2 pts) | Class |
|---|---|---|---|
| 1 | First-view comprehension | First viewport states (a) what a diagnosis checks, (b) who it is for, (c) plan difference, (d) permission needed, (e) next action — as understood by a first-time visitor in 5 seconds (§4 test) | needs-human-test |
| 2 | Plan differentiation | Per plan: (a) scope, (b) time, (c) permission/eligibility, (d) limits, (e) unavailable plan + comparison table that agrees with the picker | measured-from-code |
| 3 | Consent clarity | (a) required own/permission checkbox, (b) honest reason text for what the tick does/does not prove, (c) detailed-mode ownership gate stated, (d) programmatic association + ≥44px target, (e) submit gated before consent | measured-from-code |
| 4 | Status language | (a) one canonical status vocabulary, (b) fail-closed unknown → unconfirmed, (c) unconfirmed/対象外 never scored 0, (d) status shown per finding, (e) one plain-language meaning per label wherever it appears | measured-from-code |
| 5 | Evidence visibility | Per finding: (a) observed details, (b) sources/reference, (c) category→finding trace, (d) evidence reachable without hunting (screen + HTML + PDF), (e) product/advisory basis + confidence + caveat | measured-from-code |
| 6 | Coverage display | (a) formula + denominator-zero rule, (b) counts line incl. 未実施/IDなし when present, (c) visual breakdown cards, (d) denominator explained to the user, (e) never presented as a safety score | measured-from-code |
| 7 | Error recovery | After a failed diagnosis the user can (a) see the error, (b) learn likely causes, (c) fix the input, (d) retry the same target, (e) complete recovery unaided — (e) is a human task (§6) | needs-human-test |
| 8 | Mobile 320px | Rendered at 320px: (a) no horizontal scroll/overflow, (b) single-column form and report, (c) targets ≥44px, (d) tables remain readable, (e) no content hidden by breakpoint — settled only by a rendered browser | needs-human-test |
| 9 | Keyboard / a11y | (a) visible focus, (b) skip link, (c) labelled controls/progress/meters, (d) full keyboard task completion, (e) contrast/AT spot-check — (d)+(e) need keyboard/AT operation | needs-human-test |
| 10 | Report hierarchy | (a) in-page jump nav, (b) executive priorities first with impact + fix + detail link, (c) confirmed / findings / gaps separated, gaps folded with counts, (d) scope + method sections present, (e) same model for screen, HTML, PDF | measured-from-code |

Axis 1 is deliberately not code-scored: presence of a hero headline is a
prerequisite, not comprehension. Its protocol is §4 and its status is
UNMEASURED (needs humans).

## 3. Baseline scores (code evidence only)

Measured-from-code axes (6 of 10): plan differentiation 8, consent clarity 9,
status language 8, evidence visibility 8, coverage display 9, report
hierarchy 9.

**Total over measured axes: 51 / 60 (85%).** Denominator is 60 because 4 axes
are unmeasured. 51/60 must not be read as "UX90 nearly met": UX90 requires
90/100 over all 10 axes, which cannot be assessed until §4–§6 are run.

| Axis | Score | Verdict |
|---|---|---|
| 1 First-view comprehension | — UNMEASURED | needs-human-test (§4) |
| 2 Plan differentiation | 8 / 10 | measured-from-code |
| 3 Consent clarity | 9 / 10 | measured-from-code |
| 4 Status language | 8 / 10 | measured-from-code |
| 5 Evidence visibility | 8 / 10 | measured-from-code |
| 6 Coverage display | 9 / 10 | measured-from-code |
| 7 Error recovery | — UNMEASURED | needs-human-test |
| 8 Mobile 320px | — UNMEASURED | needs rendered test |
| 9 Keyboard / a11y | — UNMEASURED | needs keyboard/AT test |
| 10 Report hierarchy | 9 / 10 | measured-from-code |
| **Total** | **51 / 60** | measured axes only |

Per-check evidence and deductions follow in §5. Code prerequisites observed
on the unmeasured axes are listed in §6 with no points awarded.

## 4. Five-second first-visit test protocol — UNMEASURED

Status: **UNMEASURED (needs humans).** No participants were run for this
baseline. Do not substitute the code prerequisites in §6 for this test.

- Participants: 10 first-time visitors matching the intended audience
  (site owners or operators who commission/check a website; no security
  tooling expertise assumed). Exclude Securi developers, anyone who has
  seen the landing page before, and anyone briefed on the plan names
  beforehand. Record for each: audience variant shown, viewport/device,
  browser, and whether mobile or desktop.
- Variants are separate measurements. The landing form differs by
  deployment (`allowPublicChecks` hides the plan picker,
  `web-ui.mjs:280`; `allowPublicLookup` changes the comparison heading and
  notes, `web-ui.mjs:247-249`). Run and report the test per variant; a pass
  in one variant does not transfer to another.
- Task / stimulus: show the first viewport only (no scroll, no interaction,
  no clicking) for exactly 5.0 seconds, then mask the page. Ask aloud, in
  this order, without showing the page again:
  1. "In your own words, what does this diagnosis do — what does it check?"
  2. "What is the difference between the diagnosis plans/methods offered?"
     (In a variant with a single plan, the correct answer names that only
     one check is offered here and does not invent a second plan.)
  3. "What permission do you need before running it, and on which sites?"
- Pass (per participant): all three answers are correct paraphrases.
  Acceptable substance — Q1: checks public settings of the entered site
  (headers/certificate/DNS etc. as visible), read-only/public information.
  Q2: simple = top-page basics, shorter; detailed = additional passive
  checks (certificate extras, same-origin assets/pages within caps),
  longer; full/active diagnosis unavailable from this form.
  Q3: only a site the visitor manages or has permission to check;
  detailed mode may additionally require DNS-TXT ownership proof where
  the consent ledger is enabled. Answers that claim a total safety
  verdict, active vulnerability scanning from this form, or "any site is
  fine" fail the relevant question.
- Coding: two independent raters code each answer pass/fail from the
  transcript against the substance above; disagreements are resolved by a
  third rater and recorded. Report per-question pass counts (n/10) as well
  as all-three pass count. Pre-registered axis pass: at least 8 of 10
  participants pass all three questions, in the tested variant. Report the
  raw counts even when the threshold is missed; do not average questions
  into a single percentage that hides a failed question.
- Ethics: test-participant consent for recording is separate from the
  diagnosis consent checkbox; collect no real target URLs during the test.

## 5. Measured axes — check-by-check evidence

### Axis 2 — Plan differentiation: 8/10

- (a) Scope 2: simple card states top-page public settings incl. header/
  certificate basics/DNS-mail/CMS hints (`web-ui.mjs:228`); detailed card
  states added certificate info and same-origin asset references
  (`web-ui.mjs:232`).
- (b) Time 2: simple "数秒〜1分程度" (`web-ui.mjs:228`), detailed "数十秒"
  (`web-ui.mjs:232`); duration estimate constant at `web-ui.mjs:8`.
- (c) Permission 2: simple own/permission-only (`web-ui.mjs:228`); detailed
  registered own domain, DNS-TXT ownership where the ledger is enabled
  (`web-ui.mjs:232`).
- (d) Limits 2: simple top-page only, no asset-body fetch or crawl
  (`web-ui.mjs:228`); detailed same-origin only, post-login excluded,
  crawl caps 6–10 pages/depth 2/robots (`web-ui.mjs:232`).
- (e) Unavailable plan + table 0: 本格診断 is disabled with no `name`/`value`
  so it cannot submit, with reason and conditions (`web-ui.mjs:234-237`),
  and the comparison table renders 14 rows from
  `web-mode-comparison.mjs` (`web-ui.mjs:250-254`). But the table renders
  only when `!allowPublicChecks && allowedHosts?.length`
  (`web-ui.mjs:419`), and in the public-checks variant the picker itself
  is replaced by an estimate paragraph (`web-ui.mjs:280`). In that
  variant the user cannot differentiate plans in the form at all, so (e)
  fails as a cross-variant check.
- Supporting test (not re-run): `poc/test/web-ui-three-tier.test.mjs`
  asserts the three-tier picker and server allowlist.

### Axis 3 — Consent clarity: 9/10

- (a) Required checkbox 2: `<input name="consent" required>` with label
  "自分で管理するか、点検の許可を得たサイトです" (`web-ui.mjs:281`).
- (b) Honest reason 2: `consent-reason` explains the ledger-enabled case
  (checkbox alone allows simple only) and the ledger-disabled case
  (checkbox is a pre-submit confirmation; no ownership check is performed)
  (`web-ui.mjs:282`). Conditional-copy tests:
  `web-ui-three-tier.test.mjs:119-134`.
- (c) Detailed gate stated 2: repeated in the detailed card permission
  line (`web-ui.mjs:232`) and the reason text (`web-ui.mjs:282`).
- (d) Association + target 2: `aria-describedby="consent-reason"`
  (`web-ui.mjs:281`); `.lp-consent` row has `min-height: 44px`
  (`web-ui.mjs:122`).
- (e) Submit gated 1: the submit button is never `disabled`; gating is
  visual only via `form:has(.lp-consent input:not(:checked))`
  (`web-ui.mjs:128`, button at `web-ui.mjs:283`) plus native `required`
  validation on submit. Partial, not a true pre-submit gate.

### Axis 4 — Status language: 8/10

- (a) Canonical five 2: `observed/missing/review/unconfirmed/
  not-applicable` with labels 設定を確認 / 設定なし /
  管理者による確認が必要 / 未確認 / 対象外
  (`poc/src/web-score.mjs:69-72`).
- (b) Fail-closed 2: unknown/non-string statuses normalize to
  `unconfirmed`; `unverified` is aliased to `unconfirmed`
  (`web-score.mjs:73`, `web-score.mjs:109-111`).
- (c) Never zero 1: model excludes unconfirmed/not-applicable from scoring
  (`web-score.mjs:221-224`) and the item table says so
  (`web-report.mjs:260`), but the "所見なし N 項目" absent line is captioned
  "未確認（採点から除外）" (`web-report.mjs:266`), conflating absent with
  unconfirmed at the point of display.
- (d) Per-finding status 2: status badge on every finding
  (`web-report.mjs:307`) and status cards in the breakdown
  (`web-report.mjs:243-253`).
- (e) One meaning per label 1: gaps copy states unconfirmed/対象外 items
  are judged neither safe nor missing (`web-report.mjs:334`), but two
  extra user-facing labels sit outside the canonical five without a
  point-of-use gloss: 手がかりあり for inferred-observed findings
  (`web-score.mjs:735`) and 判定不能/上限あり/確定 for the overall grade
  (`web-score.mjs:526`).

### Axis 5 — Evidence visibility: 8/10

- (a) Observed details 2: per-finding definition list from
  `finding.details` (`web-report.mjs:302-305`).
- (b) Sources/reference 1: reference and source rows are added only when
  present (`web-report.mjs:303-304`); the renderer does not guarantee a
  citation per finding.
- (c) Trace 2: category contributors link category → finding anchors
  ("採点に使った証跡", `web-report.mjs:210-211`).
- (d) Reachable 1: on the result screen all finding evidence sits inside
  per-finding `<details>` (screen passes `collapsible: true`,
  `web-ui.mjs:456`, `web-report.mjs:312`), and the gaps section is folded
  even in HTML (`web-report.mjs:337`); HTML confirmed findings and the PDF
  are expanded. Reachable in one native activation, but not visible by
  default on screen.
- (e) Basis + confidence 2: products table shows kind/name/version/
  confidence/basis/evidence with a "leads, verify on the admin side"
  caveat (`web-report.mjs:273-277`); advisories state candidates are
  estimates with patch/impact unconfirmed (`web-report.mjs:287`),
  including truncation notices (`web-report.mjs:293`).

### Axis 6 — Coverage display: 9/10

- (a) Formula 2: coverage = determined ÷ (eligible − not-applicable);
  unconfirmed, 未実施 (withheld in simple projection), and ID-less results
  stay in the denominator; denominator 0 yields `percent: null`, never
  0%/100% (`web-score.mjs:283-294`, `web-score.mjs:986-990`).
- (b) Counts line 2: total / determined / unconfirmed / not-applicable,
  plus 未実施 and 項目IDなし counts when non-zero
  (`web-score.mjs:986-988`).
- (c) Visual cards 2: 判定済み / 未確認 / 対象外 (+未実施 when present) cards
  with counts (`web-report.mjs:237-252`).
- (d) Explained 2: FAQ states unconfirmed stays in the denominator and
  not-applicable is excluded (`web-ui.mjs:319`); simple-mode projection
  line shows counts, not a percentage (`web-report.mjs:158-168`).
- (e) Not a safety score 1: public-lookup coverage line appends "安全性の
  点数ではありません" (`web-score.mjs:990`) and the method text says
  coverage is not site-wide safety (`web-score.mjs:21`), but the internal
  coverage line itself carries no such suffix.

### Axis 10 — Report hierarchy: 9/10

- (a) Jump nav 2: anchor nav to actions/breakdown/confirmed/scores/
  findings/products/advisories/gaps/scope/method (`web-report.mjs:391-398`).
- (b) Priorities first 2: overview → nav → 優先する改善 (priority, business
  impact, recommendation, link to finding detail) → breakdown
  (`web-report.mjs:217-233`, order at `web-report.mjs:399-404`).
- (c) Separation 2: findings partition into confirmed / residual / gaps
  (`web-report.mjs:374-385`); gaps section heading carries both counts
  and folds its detail (`web-report.mjs:331-338`).
- (d) Scope/method 2: 診断範囲 (incl. out-of-scope list) and 評価基準と配点
  sections, folded on screen, open references in non-collapsible output
  (`web-report.mjs:340-363`).
- (e) Same model 1: screen and HTML share `renderReportSections`
  (`web-ui.mjs:440-456`, `web-report.mjs:370`, `web-report.mjs:450-465`);
  the PDF redraws from the same model with separate hand-written code
  (`web-report.mjs:469` onward), so equivalence rests on the equivalence
  tests (`poc/test/web-pdf-equivalence.test.mjs`,
  `poc/test/web-report.test.mjs`) rather than a single renderer. Those
  tests were cited, not re-run, for this docs-only baseline.

## 6. Unmeasured axes — code prerequisites observed, no points

Prerequisites below are recorded so the follow-up test starts from evidence.
They earn no points: each axis pass condition needs a human, a rendered
browser, or keyboard/AT operation.

### Axis 1 — First-view comprehension: UNMEASURED (needs-human-test)

Observed prerequisites: hero `h1` "自社サイトのセキュリティ設定を無料で点検"
with lead sentence (`web-ui.mjs:411-412`); form inside the hero
(`web-ui.mjs:415`); desktop hero is two columns and stacks at
`max-width: 51rem` (`web-ui.mjs:109`, `web-ui.mjs:152`); a real-result sample
section exists for the internal audience (`web-ui.mjs:418`,
`web-ui.mjs:290-306`), hidden on narrow screens (`web-ui.mjs:161` hides
`.lp-hero-notes` at ≤39rem). None of this shows a first-time visitor
understands within 5 seconds. Protocol: §4.

### Axis 7 — Error recovery: UNMEASURED (needs-human-test)

Observed prerequisites: form/landing errors render with `role="alert"`
(`web-ui.mjs:408`, `web-ui.mjs:336`); connection-type failures add a
three-step checklist (address typo, open top page in browser, intranet/
login wall) (`web-ui.mjs:337-338`) and a link back to the form
(`web-ui.mjs:339`); completed/failed jobs get a "この URL を再診断" retry
form preserving target and mode (`web-ui.mjs:383-395`); queued jobs without
script get a noscript start button (`web-ui.mjs:352`) and a manual-refresh
link (`web-ui.mjs:353`). Follow-up human task: hand a participant an
unreachable-but-owned test target and a mistyped address; pass = the
participant diagnoses the cause class, corrects input, and completes a
retry unaided. Not run.

### Axis 8 — Mobile 320px: UNMEASURED (needs rendered test)

Observed prerequisites: single-column collapse at `max-width: 39rem`
(`web-ui.mjs:153-171`); a further compact layout at `max-width: 22rem`
(352px at a 16px root, so it applies at 320px, but 320px itself is not a
tested breakpoint) (`web-ui.mjs:172-185`); ≥44px targets for consent row,
submit, and mode options (`web-ui.mjs:122`, `web-ui.mjs:168`,
`web-ui.mjs:181`); mode-comparison table is `table-layout: fixed` with
`overflow-wrap: anywhere` (`web-ui.mjs:140-141`); report tables become
labelled blocks and coverage goes single-column at ≤39rem
(`web-report.mjs:78-89`). No rendered 320px evidence was found in the repo.
Follow-up: render landing, form, progress, and a full report at 320 CSS px
in a real browser engine; pass = `scrollWidth ≤ 320` on every page, no
clipped controls, targets ≥44px, table cells readable via their labels.
Not run.

### Axis 9 — Keyboard / a11y: UNMEASURED (needs keyboard/AT test)

Observed prerequisites: `:focus-visible` 3px outline (`web-ui.mjs:56`);
skip link to `#diagnosis` (`web-ui.mjs:403`, styled `web-ui.mjs:125-126`);
radios labelled/described by title+summary+details ids
(`web-ui.mjs:227`, `web-ui.mjs:231`, `web-ui.mjs:236`); progress labelled by
the phase text with `role="status"` and `aria-current="step"` on the
current stage (`web-ui.mjs:347-350`); meters carry `aria-label` with their
point values (`web-report.mjs:209`, `web-report.mjs:264`); radar SVG is
`role="img"` with a text description of every axis score
(`web-report.mjs:139`); disclosure widgets are native
`<details>/<summary>` (`web-ui.mjs:151`, `web-report.mjs:312`).
Not measured: keyboard-only completion of the whole task, focus order,
computed contrast, and screen-reader announcements. Follow-up: complete
form → run → report navigation keyboard-only, record focus path and any
trap/skip, compute contrast for body/hint/badge text, spot-check the
progress announcements with a screen reader. Not run.

## 7. CLI simple-diagnosis rerun readiness — protocol only, NOT RUN

Status: **NOT RUN in this baseline.** No external target was contacted.
The CLI `simple` mode is own-host only by code, so a loopback fixture
cannot substitute for it (detail mode is a different, active-scan mode).

### 7.1 Exact command (for the authorized rerun, not executed here)

```sh
cd poc
export SECURI_OWN_HOST='<own-host read from the host-local env file>'
node bin/diagnose.mjs --mode simple --target "https://$SECURI_OWN_HOST/"
```

Header form at `poc/bin/diagnose.mjs:3`; allowed simple args are only
`--mode/--target/--dkim-selector/--out` (`poc/bin/diagnose.mjs` ALLOWED_ARGS).
Output goes to `poc/out/simple-<slug>-<timestamp>-<random>/`.

### 7.2 Prerequisites and policy gates

- Own-host only: `classifyTarget` accepts own/www host at default port with
  no URL credentials as `own`, loopback as `lab`, everything else refused
  (`poc/src/policy.mjs:65-80`); `assertModeAllowed('simple', …)` requires
  `own` (`poc/src/policy.mjs:90-95`), and `runSimple` asserts it before any
  fetch (`poc/src/modes.mjs:98-99`). Loopback targets are therefore refused
  for CLI simple.
- `SECURI_OWN_HOST` must be set host-locally; unset/blank fails closed and
  the real value is never committed (`poc/src/own-host.mjs:10-21`).
- Human approval to re-read the own production site: `poc/README.md` §9
  records the last simple run predates later fixes and that a rerun needs
  a human decision. This docs-only baseline must not trigger it.
- Runtime/tools on disk: Node (README §3 recorded v26.9.0 on 2026-12-12 —
  recheck with `node --version`, do not assume), Retire.js 6.1.2 under
  `tools/retire`, the HTTP Observatory venv reference read by simple mode
  (`poc/src/modes.mjs:54`), Chrome headless for the PDF step (README §5).
  First/expired Retire DB fetch egresses to raw.githubusercontent.com
  (README §8); the target lock serializes runs (README §2).
- Target-shape abort: top page ≥400, non-HTML, or >2MB aborts evaluation
  rather than scoring a partial page (`poc/src/modes.mjs` `runSimple`).

### 7.3 Expected outputs and rerun pass criteria

`findings.json`, `items.json`, `request-log.json`, `prospect.txt`,
`report.html`/`report.pdf`, `timings.json`, `egress.json`, `js/`,
`tool-outputs/`, `tool-logs/` (README §5/§8). The rerun counts as measured
only if: exit code 0 with an empty `failedRuns` list in the closing JSON
(any failed stage forces exit 1, README §5), the banned-phrase assertion
passes (`poc/bin/diagnose.mjs` `assertNoBannedPhrases`), and
`timings.json`/`egress.json` are inspected. Finding counts need not match
an older run; the site and time differ.

### 7.4 Loopback alternative (detail mode — protocol only, not a simple rerun)

A loopback fixture exists on disk (`tools/juice-shop/build/app.js`,
`tools/lab/loopback-only.cjs`), but starting Juice Shop plus the active
scanners is not a trivial substitute for a simple rerun, so it is recorded
as protocol only and was not started here:

```sh
cd tools/juice-shop
node --require ../lab/loopback-only.cjs build/app   # listen on 127.0.0.1 only secretscan:allow
# separate shell, after verifying the listener and version 20.5.0:
cd poc
node bin/diagnose.mjs --mode detail --target http://127.0.0.1:3000/ secretscan:allow
```

Detail is pinned to exactly `http://127.0.0.1:3000/` (`poc/src/policy.mjs:100-102`); secretscan:allow
`diagnose.mjs` refuses unless `lsof` shows only loopback listeners and
`/rest/admin/application-version` returns 20.5.0 (README §2/§3). Stop the
fixture afterwards and confirm nothing is listening.

## 8. Unmeasured list and what unlocks a UX90 claim

| # | Axis | State | Unlocking measurement |
|---|---|---|---|
| 1 | First-view comprehension | UNMEASURED | §4 five-second test, per UI variant, ≥8/10 all-three pass |
| 7 | Error recovery | UNMEASURED | §6 human recovery task on owned test targets |
| 8 | Mobile 320px | UNMEASURED | §6 rendered-browser check at 320 CSS px, landing + report |
| 9 | Keyboard / a11y | UNMEASURED | §6 keyboard-only task + contrast + AT spot-check |
| — | CLI simple rerun | NOT RUN | §7 authorized own-host rerun, exit 0, empty failedRuns |

Until rows 1/7/8/9 are measured, report quality as "51/60 over the six
code-measurable axes; UX90 (90/100 over 10 axes) not assessable" — never as
a UX90 pass, and never by renormalizing 51/60 into a /100 claim.


