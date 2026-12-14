# A16 — Asset-acquisition review (narrow): caps, same-origin gates, truncation

- Date: 2026-12-13. Docs only; no code was edited for this review.
- Created per `securi-oss-audit-v2/DESIGN-DOCS-DECISION.md` §A16
  (CREATE, narrow, before crawl5). Budgets (A26) and wiring (I42) are
  treated as closed there; this doc re-verifies the acquisition path
  they landed in and records what still needs a fix-or-waive decision.
- Scope lock: `poc/src/web-assets.mts` (orchestrator),
  `poc/src/web-asset-reader.mts` (pinned reader),
  `poc/src/web-asset-checks.mts` / `poc/src/web-js-analysis.mts`
  (finding rules, evidence-mapping only), and the call site in
  `poc/src/web-audit.mjs`. Retire.js internals are out of scope except
  where they share the fetch budget (§7, R7).
- `.mts` is the source; `.mjs` mirrors are build output
  (`build:ts` in `poc/package.json`, `poc/tsconfig.build.json`:
  `include: src/**/*.mts`, `outDir: src`). Lines below cite `.mts`
  unless the call site is `.mjs`-only.

## Verdict

No Critical finding in the acquisition path as wired today. Tier
caps, same-origin splitting, and truncation rejection are enforced in
code, and fetch failure maps to `unverified` rows, never to silent
`observed` (re-verified I44 fix). Four Medium residuals need an
explicit fix-or-waive record before a crawl5 build: no phase deadline
(R1), empty/no-Content-Type bodies analysed as clean (R2), masked
snippet still leaves the module against A1 D9 (R5), and
budget-skipped assets are invisible in findings (R6). The rest defer.

## 1. Caps (`assetBudgetForMode`)

One budget source, set only in `poc/src/web-audit.mjs:72-79` and
passed as `limits` + `timeoutMs` at `poc/src/web-audit.mjs:580-607`.
This closes A18 findings 2–3 / A26 (see DECISION §A26).

| Tier | Gate | JS | CSS | Per asset | Total | `timeoutMs` |
|---|---|---|---|---|---|---|
| Off | `auditMode !== 'detailed'` | 0 | 0 | 0 | 0 | 0 |
| Tier1 | detailed + `publicOnly` | 4 | 4 | 128 KiB | 1 MiB | 3000 |
| Tier2 | detailed, non-public | 8 | 8 | 128 KiB | 2 MiB | 8000 |

Values match A1 D2/D3
(`poc/out/phase2/a1-js-css-acquisition-security.md:14-15`). Enforcement
inside `fetchSameOriginAssets`: per-kind count skips
(`poc/src/web-assets.mts:712`, `:729`, `skipReason: "over-count-limit"`),
total pre-check (`:735-746`), per-asset size (`:845`), total post-check
(`:862`). The fetch loop is sequential (`:648`), one reader call per
asset (`:752-759`).

Two qualifications, both recorded as residuals below:

- `timeoutMs` is a per-request timeout (reader-side
  `AbortSignal.timeout`, `poc/src/web-asset-reader.mts:560`), not the
  phase total A1 specifies. See R1.
- Module defaults (`poc/src/web-assets.mts:16-20`: 10/10, 512 KiB,
  2 MiB, 10 s) remain the fallback in `parseLimits` (`:351-365`) when
  limits are missing or invalid. The production caller always passes
  Tier limits, so this is fail-open only for direct module use. See R3.

## 2. Same-origin gates (three layers)

Cross-origin assets are never fetched. They are returned as reference
info only and inventoried by the external-references check.

| Layer | Rule | Evidence |
|---|---|---|
| Orchestrator split | `resolved.origin !== origin` (or non-http(s)) → `external[]`, no reader call | `poc/src/web-assets.mts:688-698` |
| Pinned reader request | request origin and URL origin must equal the factory origin exactly; `https:` only; credentials, fragment, and non-canonical URL spellings rejected; `redirect` must be `"error"` | `poc/src/web-asset-reader.mts:267-332` |
| Pinned connection | dials the caller-supplied pinned IPv4 only (`hostname` = address, `servername`/`Host` = registered host), `rejectUnauthorized: true` with host-match identity check, one GET, no redirect follow | `poc/src/web-asset-reader.mts:540-602` |

Supporting invariants: dedupe by kind+URL before counting
(`poc/src/web-assets.mts:681-687` area, `seen` set in the fetch loop),
asset URL length cap 8192 (`:650-665` area), and reader errors never
abort the loop — every asset gets its own result row. Subdomains count
as cross-origin by construction (origin equality), which matches the
Tier intent in A1 D2/D3.

## 3. Truncation handling

Truncation is rejected at every layer; a truncated body is never
masked, analysed, or counted as a success.

| Surface | Behaviour | Evidence |
|---|---|---|
| Pinned reader, declared length | `Content-Length > maxBytes` → throw `asset-too-large`, body destroyed | `poc/src/web-asset-reader.mts:435-438` |
| Pinned reader, streamed length | cumulative bytes `> maxBytes` → throw `asset-too-large` | `poc/src/web-asset-reader.mts:453-456` |
| Pinned reader, integrity | incomplete response or non-UTF-8 body → throw; strict `fatal: true` decode | `poc/src/web-asset-reader.mts:485` (in `readAssetResponse`, `:386-488`) |
| Orchestrator | reader result `truncated === true` → `error: "truncated"`, `maskedText: null` | `poc/src/web-assets.mts:530-539` |
| Orchestrator | post-checks: redirect (`:811`), non-2xx (`:818`), `sizeBytes > maxAssetBytes` (`:845`), total overflow (`:862`) all fail closed | `poc/src/web-assets.mts:800-868` |
| CVE candidates (Path B) | only `truncated === false` explicitly, `ok` assets, high/medium confidence, valid version may supply a candidate | `poc/src/web-asset-checks.mts:268-310` |

Note the contract asymmetry: the pinned reader never returns a
`truncated` flag (zero hits in `web-asset-reader.mts`); it throws
instead. The orchestrator's catch path converts the throw into a
failed result row preserving `status`/`truncated`/`contentType` when
present (`readerCatchInfo`, `poc/src/web-assets.mts:575-614`). The
`truncated: true` result path therefore only fires for injected
readers (tests, future readers) — covered by
`poc/test/web-assets.test.mjs` ("truncated reader result is rejected
before masking and echoed") and
`poc/test/web-asset-checks.test.mjs` ("Path B candidates: truncated,
failed or unmasked assets never supply a version").

### Failure-path mapping (I44 re-verified)

| Situation | Result |
|---|---|
| Whole fetch/analyse throws (non-abort) | `buildUnverifiedAssetChecks()` — five `unverified` rows (`poc/src/web-audit.mjs:580-607`; builder at `poc/src/web-asset-checks.mts:749`) |
| Abort or consent loss | partial report via `abortedReport`; no asset rows claimed clean (same block) |
| One asset fails / truncated / skipped | failed result row, `maskedText: null`; excluded from analysis (`poc/src/web-asset-checks.mts:178-205`, `analyzeFetchedAssets`) |
| All JS failed, CSS analysed | JS checks `not-applicable` with explicit wording; all failed → `unverified` (per-rule gates in §4) |
| Budget gate off (`maxScripts === 0`) or no address/markup | no asset rows at all — correct for simple/public modes, which must not invoke the reader (asserted in `poc/test/web-audit.test.mjs` per `PRECISION-GUARD.md` §4.6) |

## 4. Rule evidence map (candidate vs confirmed)

All six checks are `scoreable: false` (`poc/src/web-asset-checks.mts:1-20`,
ids at `:42-47`). No rule upgrades inferred evidence to confirmed;
every detection carries `confirmedVulnerability: false` /
`candidateOnly: true` where applicable.

| Check (builder) | Status rule | Separation guarantee |
|---|---|---|
| `js-library-versions` (`libraryCheck`, `:305`) | `observed` only with ≥1 explicit-version detection, then `evidenceLevel: "inferred"`; analysed-but-versionless → `unverified`; CSS-only → `not-applicable` | Versionless candidates counted separately, never detections; conflicting versions withheld upstream (`poc/src/web-js-analysis.mts:442`, conflict at `:461`) |
| `asset-external-references` (`externalCheck`, `:370`) | `observed` when any asset analysed or any external ref exists, else `unverified` | Origin/host only; URLs pass `urlWithoutQuery` (`:230`) |
| `js-dangerous-api-candidates` (`dangerousApiCheck`, `:438`) | candidates → `review`; analysed, zero candidates → `observed`; not analysed → `unverified`/`not-applicable` | `candidateOnly: true`, `confirmedVulnerability: false` on every path |
| `asset-secret-masking` (`maskingCheck`, `:499`) | present only when masked count or secret candidates > 0, then `review`; otherwise absent (returns `null`) | Masked values only (`********[len=N]` forms); no plaintext field exists |
| `asset-source-map-candidates` (`sourceMapCheck`, `:646`) | present only with ≥1 `sourceMappingURL` comment → `review` | Map body never fetched; `data:` targets recorded as kind only, query stripped |
| `asset-directory-listing-candidates` (`directoryListingCheck`, `:675`) | present only with ≥2 listing markers plus HTML structure → `review` | Single string hits never become candidates |

Path B separation at the call site: candidates use method
`asset-body-candidate` (`poc/src/web-asset-checks.mts:57`) and are
appended to CVE components only as candidates
(`poc/src/web-audit.mjs:600-603` block). The `js-inventory` version
upgrade filters by content method (`isContentMethod`), so Path B
candidates cannot upgrade `js-inventory` to `observed`
(`poc/src/web-audit.mjs:562-575` block). Precision evidence:
`securi-oss-audit-v2/PRECISION-GUARD.md` §2.2/§4.6 (asset bench
FP=0 via `poc/tools/bench-synth/run-assets.mjs`) — a guard suite,
not a substitute for this review.

## 5. Masking layers

Three layers now exist; the A18 C4 boundary layer landed after that
review and is verified present:

1. Fetch-time: `maskSecrets` on every successful body before storage;
   only `maskedText` is retained (`poc/src/web-assets.mts:283-319`,
   applied at `:869`).
2. Analysis-time: snippet lines are masked before the window is cut
   (`poc/src/web-js-analysis.mts:1021-1060`, masking first so a
   keyword split by the window edge cannot unmask an assignment);
   the checks module re-masks (`poc/src/web-asset-checks.mts:453`).
3. Report boundary: `maskReportModel` re-masks every finding text
   field, details pair, source, and summary lane with both masks
   (`poc/src/web-score.mjs:936-945`, applied `:974-976`).

## 6. Residual risks

- **R1 (Medium) — No phase deadline.** `timeoutMs` bounds each
  request, not the asset phase. Tier2 worst case is 16 sequential
  requests × 8 s ≈ 128 s (Tier1: 8 × 3 s ≈ 24 s) plus analysis,
  inside the diagnostic lock. A1 D2/D3 specify a phase total.
  Smallest fix: race the asset stage against one phase deadline
  (mirror the existing Web-Check deadline race in `web-audit.mjs`),
  discarding late results into the `unverified` path.
- **R2 (Medium) — Empty or typeless 200 analysed as clean.**
  `parseReaderResult` returns `ok: true` for a zero-byte body
  (`poc/src/web-assets.mts:553-559`) and skips the Content-Type match
  when the reader reports none (`:540-552`); the pinned reader also
  tolerates an absent header (`poc/src/web-asset-reader.mts:359-385`).
  A 200 empty or HTML interstitial therefore yields analysed-JS with
  zero candidates → dangerous-API `observed`. Smallest fix: treat
  0-byte 2xx script/style as failed, and require a matching
  Content-Type in the pinned reader; add the empty-body fixture to
  `poc/test/web-assets.test.mjs`.
- **R3 (Low) — Fail-open module defaults.** Missing/invalid limits
  fall back to 10/10, 512 KiB, 2 MiB, 10 s (`:16-20`, `:351-365`),
  above every tier. Production is safe while the single caller
  passes Tier limits. Smallest fix: clamp fallbacks to Tier1 values
  or throw when `limits` is absent.
- **R4 (Low) — Non-fatal `Uint8Array` decode.** The orchestrator
  decodes binary reader results with replacement characters
  (`poc/src/web-assets.mts:511-512`), bypassing strict UTF-8 failure.
  The pinned reader returns fatal-decoded strings
  (`poc/src/web-asset-reader.mts:485`), so only injected readers are
  affected. Smallest fix: `fatal: true` there too, or reject
  non-string bodies.
- **R5 (Medium) — Snippet and pathname still leave the module.**
  Dangerous-API detections carry a masked line excerpt
  (`poc/src/web-asset-checks.mts:453`, field at `:118`) and asset URLs
  keep their full pathname (`urlWithoutQuery`, `:230`). All three
  mask layers (§5) cover known patterns and listed query keys, but
  A1 D9 (`a1-...md:21`) forbids body excerpts outright, and neither
  unknown-format secrets in a snippet window nor signed-path tokens
  (`/assets/<token>/app.js`) are covered. Decision needed: accept
  masked snippets explicitly, or shrink detections to kind+line only.
- **R6 (Medium) — Budget skips invisible in findings.** No check
  reports how many selected assets were fetched vs skipped/failed,
  against A1 D11 (`a1-...md:23`: unfetched counts must be shown).
  A clean-looking `observed` can hide 12 of 16 assets budget-skipped.
  Smallest fix: append fetch coverage (ok/attempted/skipped/external
  counts from `FetchSameOriginAssetsResult`) to the library and
  dangerous-API `observedValue` strings.
- **R7 (Low) — Dual fetch on the own-host path.** Own-scripts Retire
  collection keeps its separate fixed budget (4 files, 250 ms ×,
  3 s total; `poc/src/web-audit.mjs:544-560`) through a second pinned
  reader, so the same URLs can be fetched twice under two attempt
  budgets. Bounded and own-host-only; record combined attempts when
  R1 is measured. Also note: private-key masking collapses a
  multi-line block to one placeholder line
  (`poc/src/web-assets.mts:140-168`), shifting later line numbers in
  masked text — Low accuracy nit, no test pins it.

### R2 fix record and R1 design note (2026-12-13)

R2 is fixed in code (no deploy in that change):

- Orchestrator (`poc/src/web-assets.mts`, `fetchSameOriginAssets`):
  a 2xx body that is empty (zero bytes or whitespace-only) is now a
  failed row (`error: "empty-body"`, `maskedText: null`, status and
  Content-Type preserved), checked after the redirect/non-2xx gates
  so those keep their existing errors. Failed assets are excluded by
  `analyzeFetchedAssets`, so an all-empty fetch yields `unverified`
  asset checks, never a clean `observed`.
- Pinned reader (`poc/src/web-asset-reader.mts`): a missing or blank
  `Content-Type` now throws `asset-type-mismatch` (status preserved
  on the error), and a zero-byte 2xx body throws `asset-empty-body`.
  A present-but-wrong Content-Type (for example an HTML interstitial
  served for a script) was already rejected at both layers.
- The orchestrator still tolerates an *undefined* Content-Type from
  injected readers (documented interface contract); the production
  pinned reader no longer lets a typeless response through.
- Tests: `poc/test/web-assets.test.mjs` (empty/whitespace/byte-array
  200 bodies fail; 404-empty keeps `http-404`; normal JS unaffected),
  `poc/test/web-asset-reader.test.mjs` (missing/blank Content-Type,
  HTML-for-script, 204-empty, and pinned-reader integration rows),
  `poc/test/web-asset-checks.test.mjs` (empty-200 fetch → dangerous-API
  and library checks `unverified`). Mirrors rebuilt with `build:ts`.

R1 (no phase deadline) — design note only, no code change here.
Smallest fix, mirroring the existing Web-Check deadline race
(`withWebCheckDeadline`, `poc/src/web-audit.mjs:97`): at the asset
call site (`poc/src/web-audit.mjs:580-607` block), race the asset
stage against one phase deadline and discard late results into the
existing `buildUnverifiedAssetChecks()` path. The pieces already
exist: `fetchSameOriginAssets` accepts an `AbortSignal` and breaks
its sequential loop when aborted (`poc/src/web-assets.mts`), and the
pinned reader already combines a factory signal with its per-request
timeout. So the change is: create a phase signal
(`AbortSignal.timeout(phaseDeadlineMs)` or an `AbortController`
timer), pass it as the fetch `signal`, and race the stage promise
the same way `withWebCheckDeadline` races the bridge call; on
timeout, fall through to unverified rows exactly like the current
whole-stage throw path. Open choice for the implementer: the budget
value — candidates are (a) reuse the Web-Check phase deadlines
(15 s Tier1 / 30 s Tier2, `poc/src/web-audit.mjs:89-91`), or
(b) an explicit asset-phase budget sized from the tier caps
(Tier1 8 assets / Tier2 16 assets) once own-host G2 timing data
(§7 checklist) exists. Option (a) needs no new constant and bounds
the worst case at 30 s instead of ~128 s; record the picked value
and the measured phase time when R1 is implemented.

Closed since A18 (verified, no action): adapter classification for
`truncated`/type/status (C1), single Tier budget source for the asset
pipeline (C2, §1), boundary masking (C4, §5), ambiguous-version
withholding (C3/D12 for Path B, §4).

## 7. Pre-crawl5 checklist (asset items)

Mirrors `securi-oss-audit-v2/DEPLOY-GATES.md` open items before any
crawl5 build (`:364-377`) plus the consolidated G0 checklist
(`:447-465`). This doc adds no new gate; Criticals would block.

- [ ] R1, R2, R5, R6 each fixed or explicitly waived in the approval
  line; R3/R4/R7 deferrable with a note.
- [ ] Approval line names the always-on detailed asset rows with
  Tier1/Tier2 budgets (DECISION §A21 delta: one G0 line, no runbook).
- [ ] Restage-and-recount picks up rebuilt `.mjs` mirrors for
  `web-assets`, `web-asset-checks`, `web-js-analysis`,
  `web-asset-reader` from current `.mts` (`build:ts`); stale staged
  images must not be reused.
- [ ] Targeted asset suites green at build time
  (`web-assets`, `web-asset-checks`, `web-asset-reader`, plus
  `web-audit` composition tests). Observed late 2026-12-13:
  143/144 across crawl/assets/score/report suites, single failure
  identity changing between runs during concurrent edits (first the
  `web-report.test.mjs` HTML/PDF metadata test, later the crawl
  consent-reason test — see A22 §4) — resolve or waive whichever is
  red at build time, never carry it silently; the quiescent
  full-suite rerun still gates the build.
- [ ] Own-host detailed G2 runs (≥3) include an asset-phase timing
  measurement to close R1 with data.

## Verdict

Acquisition is sound to carry into crawl5: caps enforced at one
source, same-origin enforced at three layers, truncation rejected
everywhere, failure → `unverified`. Blockers are procedural, not
Criticals: record fix-or-waive for R1/R2/R5/R6 in the crawl5 approval
line. R3/R4/R7 and the line-number nit defer post-crawl5.

## Appendix — R5 design note and R6 fix record (AK74, 2026-12-14)

### R5 (Medium) — masked snippet and signed pathname vs A1 D9: diagnose only

No code was changed for R5 in the R6 fix. This note records the design
options so the owner can accept, waive, or shrink.

Evidence today:

- Snippet: `findSecurityCandidates` masks the whole line first, then
  cuts a window (`-24/+56` chars) around the match
  (`poc/src/web-js-analysis.mts:1139-1142`; masking first is the PG-14
  guard). The window is stored on the candidate and copied, re-masked
  with `maskSecretValues`, into the finding detection
  (`poc/src/web-asset-checks.mts:121`, `:456`).
  `maskSecretValues` (`web-js-analysis.mts:453`) covers PEM blocks,
  the known-token patterns, and secret-shaped assignments. Unknown
  formats (custom token shapes, signed values not in assignment
  position) survive. A snippet is a body excerpt by construction,
  which A1 D9 forbids outright ("本文の抜粋…一切混ぜない",
  `poc/out/phase2/a1-js-css-acquisition-security.md:21`) — masking
  quality does not cure the D9 conflict, it only bounds it.
- Pathname: `urlWithoutQuery` keeps origin + full pathname verbatim
  (`web-asset-checks.mts:233`). Query secrets are stripped; path
  segments are not. Signed-token path prefixes
  (`/assets/<token>/app.js`), tenant/user ids, and UUIDs pass through
  into every detection `assetUrl`. The report-boundary mask
  (`maskReportModel`, `poc/src/web-score.mjs:946`) re-masks known
  patterns only, so the same residual class reaches the report.

Options:

| Surface | Option | Effect |
|---|---|---|
| Snippet | Drop it; keep kind + line + column | Full D9 compliance. Loses at-a-glance triage context; the asset URL + line still lets an admin open the file. Smallest code change. |
| Snippet | Waive D9 explicitly for masked excerpts ≤80 chars | Keeps triage value; accepts the unknown-format residual as a recorded decision amending D9. |
| Snippet | Replace excerpt with context-free markers (API name, counts) | Middle ground; more design work, weaker triage than a snippet. |
| Pathname | Basename only (reuse `filenameOf`) | No segment can leak; loses directory grouping in inventories. |
| Pathname | Redact token-shaped segments (`********[len=N]`, mirroring `maskedValue`) | Keeps structure; heuristic may miss shapes or over-redact long legit names. |
| Pathname | Keep full pathname by explicit waiver | Status quo, recorded. |

Recommendation: drop the snippet (full D9 compliance, smallest
change) and redact token-shaped pathname segments, falling back to
basename-only for detections if the heuristic is judged too clever.
Either way the decision — accept masked snippets explicitly, or
shrink — belongs to the report-design owner and must be recorded
against D9 before crawl5. The new R6 coverage row carries counts and
reason codes only, so it adds no pathname or excerpt exposure.

### R6 fix record (AK74, 2026-12-14)

Implemented as one dedicated row rather than appended
`observedValue` text: `buildWebAssetChecks` now emits
`asset-fetch-coverage` (`status: "unverified"`, `scoreable: false`,
category `other`, `detections: []`) only when budget-affected assets
exist — unattempted rows with a `skipReason`
(`over-count-limit` / `over-total-limit`, set at
`poc/src/web-assets.mts:832`, `:849`, `:866`) plus
attempted rows discarded at the total-bytes post-check
(`error: "over-total-limit"`, `web-assets.mts:1002`). The counting
logic is `budgetCoverageCheck` (`web-asset-checks.mts:716`). The row shows total and per-kind,
per-reason counts and ok/attempted/external totals; no asset URL is
included (A1 D9). Within-budget fetches emit no row, so existing
findings are unchanged. Existing per-rule statuses are not altered:
a partially analysed fetch keeps its `observed` rows and gains the
coverage row beside them. Tests: `poc/test/web-asset-checks.test.mjs`
(unit + real-fetch integration, count and total limits) and
`poc/test/web-audit.test.mjs` (Tier1 budget-exceeded and
within-budget detailed audits); `asset-fetch-coverage` also joined
the simple-mode absence guard list. R6 is closed by this fix; R5
remains open pending the decision above.
