# Securi 487-finding ledger refresh — 2026-12-14 (HEAD c6435275)

Read-only refresh. Original repo ledger untouched; updated copy: `/tmp/securi-wave/CODE-REVIEW-FINDINGS.updated.json`.
Base: audit ledger ad52c90bf4aa (487 rows) + P0/P1 reverify at 0d9e925 (177 rows) + delta 0d9e925..HEAD (23 commits). Gates run this session: `npm run typecheck` exit 0, `check:drift` 76/0/0/0 exit 0, `lint` exit 0 (read-only).

## Counts (severity x status)

| Sev | RESOLVED | OPEN | OWNER-GATED | DUPLICATE | FALSE-POSITIVE | DEFERRED-BY-DESIGN | UNVERIFIED | Total |
|---|---|---|---|---|---|---|---:|
| P0 | 23 | 1 | 2 | 1 | 0 | 0 | 0 | 27 |
| P1 | 103 | 18 | 5 | 14 | 1 | 9 | 0 | 150 |
| P2 | 47 | 149 | 4 | 4 | 2 | 1 | 30 | 237 |
| P3 | 10 | 39 | 0 | 0 | 1 | 1 | 19 | 70 |
| P4 | 0 | 2 | 0 | 0 | 0 | 0 | 1 | 3 |
| TOTAL | **183** | **209** | **11** | **19** | **4** | **11** | **50** | **487** |

Schema: original fields preserved verbatim (incl. audit-era `status`); added per-row `status_updated`, `evidence_updated`, `updatedAt=2026-12-14`, `method`. Top-level `summary` mirrors table. Ids/order unchanged (script-asserted).

## P0/P1 remaining OPEN

- D19-04 (P0): Partial only: APPROVAL-REGISTRY.md now in-repo canonical, but securi-oss-audit-v2/APPROVAL-DECISION-SHEET.md still untracked (git ls-files empty; registry itself :9 states tracking incomplete, other session owns); DESIGN approval delegation residual.
- D06-14 (P1): Still zero refs: grep TYPESCRIPT/typecheck/drift/build:ts in poc/README.md + poc/DESIGN.md = no hits at HEAD.
- D16-05 (P1): MODULE-MAP still src-only: docs/generated/MODULE-MAP.json 76 src modules (script-verified, zero bin/ modules); generator extension deferred in f6108b9e (parent follow-up).
- D20-04 (P1): Placeholder <home> links remain in securi-oss-audit-v2 corpus; docs/INDEX.md scoping paragraph limits real-link claim to canonical docs but links/gate unchanged.
- D20-05 (P1): In-file 使用禁止 banners still absent in securi-oss-audit-v2 drafts (INDEX marking only); f6108b9e deferred (other session owns corpus).
- D20-06 (P1): Factual duplication across corpus remains in place; canonical pointers exist (INFRASTRUCTURE/API/AGENTS) but historical copies unremoved.
- D21-15 (P1): DISCREPANCY vs f6108b9e claim ('dated undated claims D21-03/15'): README.md:40 environment line (Node 26.9.0/Ruby 3.3.5/Python 3.11.6/git 2.47.0) is byte-identical at HEAD with no date framing at the line (verified read).
- R01-05 (P1): Reverse dep persists: poc/src/modes.mts:457-458 ../bin/revocation-process.mjs dynamic import; allowlisted EX-A1 (poc/.dependency-cruiser.mjs:25,39).
- R06-02 (P1): Partial only: 57 import( sites in .mts at HEAD (grep-counted; was 66, 9 converted static in 0910ac20, rest categorized).
- R11-01 (P1): History immutable: inflow gates exist (scripts/check-secrets.sh + CI) but pre-existing history content remains by definition.
- R17-03 (P1): In-memory jobs/proofKey persist: web-audit-routes.mts:512 jobs Map, :513 proofKey randomBytes(32) unless env; UX-F2 (21f5dc49) auto-start queue is still in-memory (durable store explicitly untouched/gated).
- R19-01 (P1): Simple PDF still skips inventory: web-report.mts:1368 pdfSimpleResults vs :1372 pdfInventory branch; REPORT-SPEC.md:16 lists R19-01 as known unfixed inconsistency.
- R20-03 (P1): Partial only: runtime equivalence extended to 7 modules (skiplist probe/evaluate/modes/target-lock + CODE-3 normalize/common, web-cms-detect, kev: ts-skiplist-equivalence.test.mjs EXTRA_PAIRS) of 76 pairs; byte-equivalence covered repo-wide by drift gate (76/0 verified).
- R21-01 (P1): poc/deploy/sakura/securi-replay.service:15 User=ubuntu + :17 SupplementaryGroups=docker unchanged (root-equivalent via docker socket).
- R21-02 (P1): poc/deploy/cloud-run/browser-replay/worker.mjs:94 chromiumSandbox:false, :178 'disabled' unchanged.
- R21-06 (P1): Manual-only exclusion still comment+supervision: poc/deploy/sakura/run-trivy-advisories.sh:3-10 LAB-ONLY comment, --memory 1g --memory-swap 2g caps unchanged; no technical scheduling guard beyond absence of unit (flock added).
- R21-07 (P1): Budgets code-only: poc/src/web-crawl.mts:49-52 maxPages constants; only on/off env exists (poc/bin/portfolio.mjs:535 PORTFOLIO_AUDIT_CRAWL), no deploy-side budget kill switch.
- R21-08 (P1): Plaintext env-file injection remains: --env-file works-auth.env in sakura installers (approval (d) console-only distribution is operational mitigation, mechanism unchanged).
- R21-12 (P1): poc/deploy/cloud-run/retire-tools/build.sh:22 copies host tools/retire/node_modules/<dep> into stage (lockfile copied :20 but deps not npm-ci'd).

## OWNER-GATED (all severities, grouped by decision)

### consent-enable (prod ledger mount; APPROVAL-LOG consent-enable deferred)
- R09-01 (P0): Code fixed: poc/bin/portfolio.mjs:428-430 gate on when PORTFOLIO_CONSENT_FILE set (only =0 opts out), :510 buildConsentStore; commit 3c4a57e7. Prod enablement deferred: APPROVAL-LOG:30,44,86-88; poc/deploy/sakura/install
- R09-02 (P0): Code fixed: poc/bin/diagnose.mjs:201-213 builds store + getter, poc/src/modes.mts:572-611 resolveCliConsentRecord/createCliConsentRecordGetter; commit 3c4a57e7+e816717a. Same prod enablement gate as R09-01.
- R08-01 (P2): Code default-on when ledger file configured (portfolio.mjs isConsentGateEnabled: =0 only opt-out, =1 requires file) but file-unset deployments still run gate-less; prod ledger mount/enablement is separate consent-enable 

### consent execution-trail policy D5
- R09-09 (P1): Execution audit trail still unwired (appendAudit* web-consent-store.mts have zero prod callers in src/bin at HEAD, grep verified); wiring points mapped, needs owner D5 execution-trail policy; commit 0910ac20. OWNER-GATED

### engine unification (ADR-004 undecided)
- R12-03 (P1): Engines still differ by design: docs/adr/ADR-004-two-diagnostic-engines.md (coexist, unification undecided), docs/adr/INDEX.md:8; grade freeze approval APPROVAL-LOG:14 (f). Convergence decision awaits owner.
- D09-04 (P1): Unconfirmed/withheld conditions still differ across engines by ADR-004 design: docs/adr/ADR-004-two-diagnostic-engines.md; unification decision pending owner (INDEX.md:8).
- R05-05 (P2): Old CLI engine (modes/evaluate/probe) vs web engine duality ratified undecided in ADR-004; unification decision pending owner (INDEX). OWNER-GATED (engine unification), twin R12-03.

### grades freeze (APPROVAL-LOG (f))
- D09-02 (P1): Internal averaged score (poc/src/web-score.mts:866) still diverges from worst-category grade (:868-871,918) by frozen v3 design; documented docs/specifications/DIAGNOSTIC-RULES.md:3. Acceptance frozen per APPROVAL-LOG (f

### vendored layout (a2 exclude+fetch; D10-06 approved-layout + R02-07 untrack pending)
- D10-06 (P1): Vendored reproduction intentionally partial under approved layout: APPROVAL-LOG (a2)/(e) exclude+fetch default, web-check opt-in only; tools/fetch-vendored.sh group gates (root4 FETCH_ROOT4=1). Tree-hash verifiability it
- R02-07 (P2): Dual vendored model persists (root4 tracked incl web-check vs tools/ untracked: git ls-files tools/retire=0) pending approved (a2) untrack/.gitignore change (APPROVAL-REGISTRY (a2): 承認待ち). OWNER-GATED (vendored layout un

### dedup wiring decision
- R14-09 (P2): Key half fixed (web-finding-dedup.mts:499-505 dedupKey incl checkId+locationSummary; 806bb5b0) but module still unwired into diagnosis path (only self/test use; normalize imports severityRank from web-types). Wiring is o

Crawl6 deploy: no row gated on it in this refresh (crawl6 freeze approved separately; prod remains crawl5 per registry). Competitor (Mediowl/coremeo) staged gates E0-E4: no finding rows map to them (workflow gates, not defects).

## P0/P1 DEFERRED-BY-DESIGN

- D04-11 (P1): web-score scoring+display co-location (web-score.mts:966-968) split explicitly deferred to non-freeze wave; MODULE-MAP/MODULE-RESPONSIBILITIES now exist; commit 0910ac20. DEFERRED-BY-DESIGN.
- D05-03 (P1): Same web-score split deferral as D04-11 (scoring WEB_SCORE_METHOD:556 + display model co-located by Cloud Run copy constraint); commit 0910ac20. DEFERRED-BY-DESIGN.
- D05-08 (P1): Dual severityRank scales intentionally different, contracts documented + pinning tests, no behavior change: web-types.mts:723-733 (-1 unknown, no none) vs web-finding-dedup.mts:339-348 (none 0 > unknown -1); commit 1693f3ed. DEFERRED-BY-DES
- D09-05 (P1): Unknown-value asymmetry assessed intentional, contracts documented, no behavior change: normalize/common.mts unknown severity->info vs web-score.mts unknown status->unconfirmed; axes in docs/specifications/FINDING-STATES.md; commit 0910ac20
- D12-03 (P1): No active-tier hole assessed; ownership-proof schema change deferred (enum-only validation web-consent.mts:1597-1600 retained; HMAC covers ledger tamper); checkbox public-tier admission is owner policy 2026-12-14 (92395dc4); commit 0910ac20
- D15-04 (P1): audience default internal retained deliberately with caller map documented: web-score.mts:1867-1876 comment + default; web-report.mts:142-143 pass-through; commit 0910ac20. DEFERRED-BY-DESIGN (leak-side default accepted under documented cal
- D21-02 (P1): Code canonical: evaluate.mts excludes HttpOnly from grade (HttpOnlyは等級に影響しない) vs draft REPORT_DESIGN S-condition; web-passive observation-only; commit 0910ac20 flags doc lines for docs wave (draft bannered). DEFERRED-BY-DESIGN.
- D21-05 (P1): Code canonical: render.mts radar axes from grade items vs draft 12-axis/split spec; commit 0910ac20. DEFERRED-BY-DESIGN.
- D21-07 (P1): Code canonical two profiles: web-audit.mts:284-294 (4/128KiB/3s + 8/2MiB/8s) with stale-DESIGN flag comment :286; DESIGN max4 line retained as tier-4 history; commit 0910ac20. DEFERRED-BY-DESIGN.

## UNVERIFIED (50 rows — segment truncated to 200 chars in source; do not guess-classify)

- D05-09 (P2): Per-module doc-density (13 modules 0-comment counts) not recounted; MODULE-MAP responsibility strings mitigate partially, counts undecided. Ledger segment truncated to 200 chars in source JSON; marked
- D08-11 (P2): Progress-phase vs firing-position alignment needs runtime stage trace; static grep insufficient. Ledger segment truncated to 200 chars in source JSON; marked UNVERIFIED per instructions (do not guess-
- D10-09 (P2): License-abbreviation diffs per binary need THIRD-PARTY vs README vs render line-by-line check beyond spot probes. Ledger segment truncated to 200 chars in source JSON; marked UNVERIFIED per instructio
- D10-10 (P2): Bundle (Wappalyzer mixing + scattered ledgers): ledgers canonicalized (THIRD-PARTY/MODULE-MAP/registry) but Wappalyzer vendored state not re-verified. Ledger segment truncated to 200 chars in source J
- D11-07 (P2): Sales banned-word layer documented (sales.mts layer notes; D14-04 canonical) but inspection-asymmetry half not traced. Ledger segment truncated to 200 chars in source JSON; marked UNVERIFIED per instr
- D11-08 (P2): Lab isolation port definitions (policy loopback-unlimited vs runner fixed ports) not compared line-by-line this session. Ledger segment truncated to 200 chars in source JSON; marked UNVERIFIED per ins
- D12-08 (P2): Watch injection/stop surface + delay-cap documentation: CONSENT-POLICY grep for watch terms not decisive; checkConsentFn injection (web-consent-watch.mts) traced only partially. Ledger segment truncat
- D13-06 (P2): Freshness windows split (KEV tolerance/Retire future-reject per segment) vs shared-module options (evaluateFreshness exports verified, impl windows not read). Ledger segment truncated to 200 chars in 
- D13-09 (P2): DESIGN:83 KEV line fixed+annotated, but :112/:162 constraint sites cited in segment not re-read at HEAD numbering. Ledger segment truncated to 200 chars in source JSON; marked UNVERIFIED per instructi
- D15-10 (P2): PDF link-annotation coverage (write vs out routes) needs doc.write/doc.out call-site census. Ledger segment truncated to 200 chars in source JSON; marked UNVERIFIED per instructions (do not guess-clas
- R03-08 (P2): Discriminated-union exhaustiveness weak sites: segment truncates before site list; no exhaustive-switch audit run this session. Do not guess. Ledger segment truncated to 200 chars in source JSON; mark
- R03-09 (P2): API-boundary validation unevenness needs boundary-by-boundary enumeration beyond truncated segment; spot good examples exist (parseDiagnosticFinding) but full claim undecided. Ledger segment truncated
- R07-01 (P2): Owner-value typing: portfolio wiring now passes owner string (portfolio.mjs:258-268, JWT verify returns owner at HEAD) but full multi-site typing claim truncated; mixed evidence, undecided. Ledger seg
- R09-11 (P2): Bundle of small sub-claims (punycode-TLD rejection, IDN issuance, etc.) truncated at 200c; sub-claims need enumeration. Ledger segment truncated to 200 chars in source JSON; marked UNVERIFIED per inst
- R12-09 (P2): Advisory evidence-strength display loss (verified vs estimated version) not traced through CODE-2 display paths. Ledger segment truncated to 200 chars in source JSON; marked UNVERIFIED per instruction
- R12-10 (P2): Low-confidence CMS clue status mapping (observed vs unverified) not traced; catalog shows unverified possible, firing rule undecided. Ledger segment truncated to 200 chars in source JSON; marked UNVER
- R14-13 (P2): Freshness single-use boundary (staleAfterMs-only, epoch units) impl semantics not read. Ledger segment truncated to 200 chars in source JSON; marked UNVERIFIED per instructions (do not guess-classify)
- R16-03 (P2): Three sub-claims (retention hold, lazy expiry sweep, HTML regen): retention values confirmed (routes maxJobs/retentionMs) but sweep timing/regen behavior not traced. Ledger segment truncated to 200 ch
- R16-05 (P2): Ledger full reread/reparse: store IO abstraction hides read caching; grep inconclusive this session (no direct readFile/cache hit). Needs IO-path trace + measurement. Ledger segment truncated to 200 c
- R17-14 (P2): diagnose.mjs now masks (diagnose.mjs:358 maskErrorMessage) but offline/shared/engine-profile/fetch-eol stderr paths not all traced; scope undecided. Ledger segment truncated to 200 chars in source JSO
- R18-01 (P2): web-ui frame() defense specifics truncated (robots meta present web-ui.mts:267; CSP via portfolio SECURITY_HEADERS outer layer); diagnose-offline:141 site not read. Ledger segment truncated to 200 cha
- R18-03 (P2): Consent-UI misrecognition/input-loss: UX-F1/F2 mitigations landed (details form, 429 preserved input routes:800) but validation-error loss paths not traced. Ledger segment truncated to 200 chars in so
- R18-04 (P2): aria-describedby error linkage at HEAD lines (shifted by UX waves) not re-read. Ledger segment truncated to 200 chars in source JSON; marked UNVERIFIED per instructions (do not guess-classify).
- R18-06 (P2): Focus-display unevenness across ui/report CSS not audited rule-by-rule. Ledger segment truncated to 200 chars in source JSON; marked UNVERIFIED per instructions (do not guess-classify).
- R18-07 (P2): Print info-loss (gapsSection collapsible + print CSS) sites shifted; @media print exists (3 files) but loss specifics not traced. Ledger segment truncated to 200 chars in source JSON; marked UNVERIFIE
- R19-04 (P2): HTML/PDF classification divergence needs fixture-level diff (verified/observed/confidence-unknown buckets); line-shifted segment sites not re-traced. Ledger segment truncated to 200 chars in source JS
- R19-07 (P2): Public-check PDF annotation specifics (pdfCover publicLookup branches web-report.mts:402-424 inspected) — PDF-only note claim not isolated. Ledger segment truncated to 200 chars in source JSON; marked
- R19-11 (P2): Control/bidi handling HTML-vs-PDF sanitizer diff not traced (escape paths vs PDF blanking). Ledger segment truncated to 200 chars in source JSON; marked UNVERIFIED per instructions (do not guess-class
- R19-12 (P2): Compat summary masking bypass: renderAuditSummary path (web-report.mts:661+) masking call not traced vs maskReportModel. Ledger segment truncated to 200 chars in source JSON; marked UNVERIFIED per ins
- R20-06 (P2): Coverage exclusion + main-CLI-untested: ratchet metrics exist (tools/quality-metrics.mjs) but no coverage run this session to re-measure per-file exclusion. Ledger segment truncated to 200 chars in so
- D12-11 (P3): Record-level TTL cap: portfolio env parse caps hours 1..8760, but web-consent.mts record validation (expires>start only per segment) not re-read at HEAD lines. Ledger segment truncated to 200 chars in
- R02-08 (P3): Local artifact co-location (poc/out, venvs) is checkout-state dependent, not HEAD-determined; .gitignore covers tracked tree. Clean-clone state undecidable here. Ledger segment truncated to 200 chars 
- R04-06 (P3): Bare numeric tool times: modes timeout literals not censused this session. Ledger segment truncated to 200 chars in source JSON; marked UNVERIFIED per instructions (do not guess-classify).
- R04-07 (P3): Range-check duplication + bare protocol constants not censused. Ledger segment truncated to 200 chars in source JSON; marked UNVERIFIED per instructions (do not guess-classify).
- R04-08 (P3): Lab address dual management (loopback constants policy vs runners) not compared. Ledger segment truncated to 200 chars in source JSON; marked UNVERIFIED per instructions (do not guess-classify).
- R07-10 (P3): Consent host-count cap: targetHosts/excludedHosts parse site not located quickly (parseStringList 100-cap verified only for tools field web-consent.mts:1986; PSL data noise). Cap presence undecided. L
- R11-10 (P3): Multi-site bundle (free-string retention lengths + installer hostname on command lines) truncated; sites not re-grepped. Ledger segment truncated to 200 chars in source JSON; marked UNVERIFIED per ins
- R12-08 (P3): KEV review->P3 priority default mapping (web-score) not probed at HEAD lines. Ledger segment truncated to 200 chars in source JSON; marked UNVERIFIED per instructions (do not guess-classify).
- R12-13 (P3): Mode-name vs notRun-reality naming gap: CODE-2 notRun list mitigates display, naming specifics truncated. Ledger segment truncated to 200 chars in source JSON; marked UNVERIFIED per instructions (do n
- R12-14 (P3): Quarantine-asset semantics drift: documentation canonicalized (ADR-008/OSS) but code-semantics comparison not done. Ledger segment truncated to 200 chars in source JSON; marked UNVERIFIED per instruct
- R15-14 (P3): Root-response body-read reject-side hypothetical: exception paths in web-passive readers not traced. Ledger segment truncated to 200 chars in source JSON; marked UNVERIFIED per instructions (do not gu
- R16-10 (P3): Observation row: deriving cap 4 exists (portfolio.mjs:189 AUTH_BUSY) but residual scrypt memory vs cgroup judgment needs measurement. Ledger segment truncated to 200 chars in source JSON; marked UNVER
- R18-08 (P3): Heading hierarchy h2->h4 sites shifted by report rewrites; tag sequence not re-read. Ledger segment truncated to 200 chars in source JSON; marked UNVERIFIED per instructions (do not guess-classify).
- R18-09 (P3): Mobile thead-hiding semantics sites shifted; media-query rules not re-read. Ledger segment truncated to 200 chars in source JSON; marked UNVERIFIED per instructions (do not guess-classify).
- R18-12 (P3): Numeric-attribute interpolation sites (radar/meter) not traced for validation presence. Ledger segment truncated to 200 chars in source JSON; marked UNVERIFIED per instructions (do not guess-classify)
- R18-13 (P3): Consent-button :has disabled-look at HEAD (web-ui rewritten by UX-F1) not re-read. Ledger segment truncated to 200 chars in source JSON; marked UNVERIFIED per instructions (do not guess-classify).
- R18-14 (P3): A11y detail bundle (multiple surfaces) partially UX-improved; residual unevenness not audited. Ledger segment truncated to 200 chars in source JSON; marked UNVERIFIED per instructions (do not guess-cl
- R19-14 (P3): PDF-once vs HTML-regen caching: job record storage traced partially (report object retained) but cache invalidation claim undecided. Ledger segment truncated to 200 chars in source JSON; marked UNVERI
- R20-12 (P3): Bench freeze pins/suite exclusion: precision-guard pins not re-run; bench runner outside-suite status needs invocation trace. Ledger segment truncated to 200 chars in source JSON; marked UNVERIFIED pe
- R04-10 (P4): Generic names raw/run census not done (style row, low value vs cost). Ledger segment truncated to 200 chars in source JSON; marked UNVERIFIED per instructions (do not guess-classify).

## Discrepancies vs 177-row reverify (0d9e925) and commit claims

1. R09-09 OPEN -> OWNER-GATED: CODE-3 (0910ac20) maps wiring points and defers to owner D5 policy; code fact (zero prod callers) unchanged. Classification follows decision ownership, not code movement.
2. D21-15 claimed dated by f6108b9e but README.md:40 byte-identical bare line at HEAD -> kept OPEN (HEAD wins over commit message). D21-03 in same commit was verifiably dated.
3. D19-04 claimed 'closes partially' by 4c8ec142: registry landed, sheet still untracked -> kept OPEN (literal claim persists; registry notes incompleteness itself).
4. Tier-4 banner standard: D04-04/D04-05/D09-01/D09-03/D19-07/D02-08/D19-05/D19-06/D11-03 moved OPEN->RESOLVED where banners + inline 【現行】【履歴】annotations + canonical pointers now frame stale text as history. This matches project resolution practice for D04-05/D09-03 stated in f6108b9e; texts remain in place as history (not edited away). Parent may alternatively prefer OPEN-with-banner; flagged explicitly here.
5. R20-04 OPEN->RESOLVED: CODE-3 real-binary smokes (Trivy executed capability-gated; nuclei SECURI_LAB_REAL_SMOKE=1 gated explicit skip) falsify 'fake-only' wording; unit fakes retained by design.
6. R20-03 kept OPEN despite CODE-3 harness extension: 7/76 runtime-compared (was 4); drift byte-gate covers repo-wide equality but runtime-compare substance persists.
7. R06-02 kept OPEN despite 9 conversions: 57 sites remain (grep-counted).
8. D05-06 RESOLVED narrowly (confidence arithmetic extracted); web-signals.mts:1350 Mirror comment remains for CMS-conflict conversion — mirror-finalize residue tracked under R01-11/R05-06 OPEN, not D05-06.
9. Infrastructure needs-owner rows R21-01/02/06/07/08/12 kept OPEN (not OWNER-GATED): 43a6c2c4 assessed designs without approval-log decisions; OWNER-GATED reserved for recorded decisions (consent/engine/freeze/a2/D5/dedup).
10. New duplicate linkage D08-03 -> R17-02 (identical aborted-collapsed claim; canonical RESOLVED). No other new duplicates invented; tracks kept separate elsewhere (e.g. D05-04/R06-07 both OPEN).
11. R12-07 aligned to D09-05 DEFERRED-BY-DESIGN twin (same asymmetry, CODE-3 assessed intentional).
12. P2 surprises verified at HEAD (pre-wave fixes after audit snapshot): R14-02 multi-GHSA rows, R14-03 version regex, R14-04 freshness wiring, R12-04/05 coverage formulas, R10-10 nonpublic canonical, R02-02 symmetric drift — each grep/read-verified above, not taken from status field.

## Sanity

- JSON parses; 487 rows in = 487 out; id set/order identical; original fields byte-equal per row (script asserts).
- Cited-file census: 10 distinct cited paths absent at HEAD (deleted modules e.g. web-finding-types shim, .mjs-only audit refs, /Users absolute segment paths). Full list: /tmp/securi-wave/_refresh-missing.json.
- No repo writes, no commits by this refresh. Parent commits after review.

## Method note

P0/P1: reverify classifications at 0d9e925 carried forward, then delta overrides HEAD-verified (greps/reads quoted in evidence). P2-P4: each row checked via title + truncated segment + cited files at HEAD; themes probed once (gates, counts, canonical docs, wiring) then applied per-row with row-specific citations where probed. 50 rows UNVERIFIED where truncation + quick probes cannot decide (listed above). Workspace note: parallel-session modifications exist outside poc/ src (git status dirty in securi-oss-audit-v2 etc.); poc/ reads used = HEAD tracked content (poc/test tracked count 128 = ls count).
