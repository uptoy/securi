# Securi 487-finding ledger refresh — 2026-12-14 (HEAD b2000206, integrate/20261214)

Revision 2026-12-14 (HEAD 106ed53): R09-01/R09-02 reclassified OWNER-GATED -> RESOLVED. R21-07 reclassified OPEN -> RESOLVED (deploy-side crawl kill switch verified complete; P1 RESOLVED 111->112, OPEN 10->9).
Production switched to image 40a86d991fe9 (commit 106ed53); the consent ledger is enabled
in production and live-verified (anonymous top 200, no-consent 400, owner PDF 200,
cookie-less/other-IP PDF 404, direct no-XFF 429). Counts table below updated accordingly
(P0 RESOLVED 24->26, OWNER-GATED 2->0; TOTAL RESOLVED 198->200, OWNER-GATED 11->9).

Read-only refresh. This copy supersedes the earlier c6435275 snapshot section-by-section below;
classification source of truth is `CODE-REVIEW-FINDINGS.json` (`status_updated`) in this repo.
Base: audit ledger ad52c90bf4aa (487 rows) + P0/P1 reverify at 0d9e925 (177 rows), refreshed at
c6435275 and again at b2000206 (`refresh.head` in the JSON). Gates at this refresh (integration
worktree): `build:ts`, `typecheck`, `check:drift`, `lint`, `check:deps`, `check:ratchet`,
`test:types`, `check:knip-baseline`, full `npm test` — all exit 0 (counts are not transcribed here;
re-run the commands for current values per AGENTS.md).

## Counts (severity x status)

| Sev | RESOLVED | OPEN | OWNER-GATED | DUPLICATE | FALSE-POSITIVE | DEFERRED-BY-DESIGN | UNVERIFIED | Total |
|---|---|---|---|---|---|---|---|---:|
| P0 | 26 | 0 | 0 | 1 | 0 | 0 | 0 | 27 |
| P1 | 112 | 9 | 5 | 14 | 1 | 9 | 0 | 150 |
| P2 | 50 | 172 | 4 | 4 | 2 | 2 | 3 | 237 |
| P3 | 13 | 49 | 0 | 0 | 3 | 3 | 2 | 70 |
| P4 | 0 | 3 | 0 | 0 | 0 | 0 | 0 | 3 |
| TOTAL | **201** | **233** | **9** | **19** | **6** | **14** | **5** | **487** |

Schema: original fields preserved verbatim (incl. audit-era `status`); added per-row `status_updated`, `evidence_updated`, `updatedAt=2026-12-14`, `method`. Top-level `summary` mirrors table. Ids/order unchanged (script-asserted at each refresh).

## P0/P1 remaining OPEN

- R06-02 (P1): Partial only: 54 import( occurrences in poc/src/**/*.mts at integrate/20261214 (grep-counted; was 57 at the previous refresh, 66 originally). Remaining sites are categorized; conversion to static import continues module by module.
- R11-01 (P1): History immutable: inflow gates exist (scripts/check-secrets.sh + CI) but pre-existing history content remains by definition. OPEN.
- R17-03 (P1): In-memory jobs/proofKey persist: web-audit-routes.mts:512 jobs Map, :513 proofKey randomBytes(32) unless env; UX-F2 (21f5dc49) auto-start queue is still in-memory (durable store explicitly untouched/gated). OPEN.
- R20-03 (P1): Partial only: runtime invoke-equivalence extended to 23 modules (+normalize/nuclei, normalize/testssl, web-finding-dedup, web-finding-normalize, web-wp-detect, own-host; 80 tests pass 2026-12-14); byte-equivalence covered repo-wide by drift gate. Clock/async/IO modules remain uncovered. OPEN.
- R21-01 (P1): poc/deploy/sakura/securi-replay.service:15 User=ubuntu + :17 SupplementaryGroups=docker unchanged (root-equivalent via docker socket). | HEAD re-check: pattern unchanged (see P0P1 evidence; infra wave 43a6c2c4 assessed needs-owner design, no code change for this row).
- R21-02 (P1): poc/deploy/cloud-run/browser-replay/worker.mjs:94 chromiumSandbox:false, :178 'disabled' unchanged. | HEAD re-check: pattern unchanged (see P0P1 evidence; infra wave 43a6c2c4 assessed needs-owner design, no code change for this row).
- R21-06 (P1): Partially improved, still OPEN: a technical guard now rejects Trivy runs on production-adjacent units (poc/deploy/sakura/run-trivy-advisories.sh:19-20; cea96cdc + 1a8a4baf), but an override variable remains and the memory caps (:51) are unchanged. Override needs maintenance-window evidence.
- R21-07 (P1): RESOLVED 2026-12-14 — deploy-side kill switch complete (app clamp + installer passthrough + egress.env.example); see JSON evidence.
- R21-08 (P1): Plaintext env-file injection remains: --env-file works-auth.env in sakura installers (approval (d) console-only distribution is operational mitigation, mechanism unchanged). | HEAD re-check: pattern unchanged (see P0P1 evidence; infra wave 43a6c2c4 assessed needs-owner design, no code change for this row).
- D20-06 (P1): Partially mitigated, duplication remains: canonical single-source pointers are now attached (docs/INDEX.md canonical/history table; INFRASTRUCTURE/API/AGENTS), but factual copies remain in the tier-6 corpus as history. Kept OPEN.

## OWNER-GATED (all severities, grouped by decision)

### consent-enable (prod ledger mount; APPROVAL-LOG consent-enable deferred)
- R09-01 (P0): RESOLVED 2026-12-14 (revision above): code fixed (3c4a57e7) and prod-enabled (106ed53 deployment, live-verified).
- R09-02 (P0): RESOLVED 2026-12-14 (revision above): CLI gate wired (3c4a57e7+e816717a) and prod ledger configured by the same deployment.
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

## UNVERIFIED (5 rows — segment truncated to 200 chars in source; do not guess-classify)

- R03-08 (P2): Probed cited files: policy runtime switch throws on unknown mode (`poc/src/policy.mts:192` default) and AuditMode cases (`:186-191`); dedup `severityRank` switch covers all Severity members with no default (`poc/src/web-finding-dedup.mts:349-364`); `specStatusOf` defaults unknown status to UNKNOWN (`poc/src/web-score.mts:1425-1437`). Weak-site list is beyond the 200-char truncation. Missing: original weak-site enumeration. [triage-276 @9574b9cf, confidence n/a]
- R03-09 (P2): Strong parsers confirmed (unknown-in, null-out: `poc/src/web-types.mts:314-464`, `poc/src/kev.mts:137` parseKev) and tolerant header parser confirmed (`poc/src/evaluate.mts:147` parseCsp). Unevenness needs the boundary list, which is truncated away. Missing: enumerated weak boundaries beyond segment. [triage-276 @9574b9cf, confidence n/a]
- R16-10 (P3): Mitigation present: derivation capped at 4 concurrent scrypt operations, excess returns AUTH_BUSY (`poc/bin/portfolio.mjs:190-199`; busy handling `:260-263`). Residual memory judgment undecided. Missing: measured RSS with 4 concurrent derivations against the deployment cgroup limit (owner-supplied limit plus a load measurement). [triage-276 @9574b9cf, confidence n/a]
- R18-14 (P3): Bundle row: sub-claims beyond the 200-char segment (multiple surfaces at web-ui:537ff and web-report:508ff in the original numbering) were not enumerated. Missing: the original sub-claim list, then a surface-by-surface a11y audit. Partial UX improvements landed (R18-03/R18-04 mitigations) but residual unevenness cannot be bounded without the list. [triage-276 @9574b9cf, confidence n/a]
- R19-07 (P2): Partially probed: PDF cover in publicLookup simple mode adds counts and priority lines (`poc/src/web-report.mts:1083-1084`) and HTML overview suppresses scoring detail for publicLookup (`:402-424`), but the PDF-only annotation-line claim was not isolated. Missing: an HTML-vs-PDF fixture diff for publicLookup in both simple and detailed modes. [triage-276 @9574b9cf, confidence n/a]

The earlier 50-row UNVERIFIED set was triaged at ee008784 (UNVERIFIED50); the D15-10 row moved to OPEN. Rows above are the current residual UNVERIFIED set in the JSON.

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

13. b2000206 refresh (this revision): counts regenerated from CODE-REVIEW-FINDINGS.json at integrate/20261214. Reclassified on HEAD-verified evidence: R01-05, R21-12, D19-04 (P0), D20-04, D20-05 OPEN->RESOLVED; R21-06, R21-07, R06-02, R20-03, D20-06 evidence updated (still OPEN, partial improvements recorded). P0 OPEN is now 0 (2 P0 remain OWNER-GATED: R09-01/R09-02 prod ledger enablement). Prior c6435275 snapshot values in this file are superseded by the table above.

## Sanity

- JSON parses; 487 rows in = 487 out; id set/order identical; original fields byte-equal per row (script asserts).
- Cited-file census from the c6435275 refresh (10 distinct cited paths absent at that HEAD) is retained as history; re-run at b2000206 if a current census is needed.
- This b2000206 refresh writes only the two ledger files (`CODE-REVIEW-FINDINGS.json` and this MD); classification changes are confined to the 10 rows listed in discrepancy 13. Original fields byte-equal per row (script-asserted above).

## Method note

P0/P1: reverify classifications at 0d9e925 carried forward, then delta overrides HEAD-verified (greps/reads quoted in evidence). P2-P4: each row checked via title + truncated segment + cited files at HEAD; themes probed once (gates, counts, canonical docs, wiring) then applied per-row with row-specific citations where probed. At the c6435275 refresh, 50 rows were UNVERIFIED where truncation + quick probes could not decide; after the ee008784 triage the current residual UNVERIFIED set is the one listed in the UNVERIFIED section above. Workspace note: parallel-session modifications exist outside poc/ src (git status dirty in securi-oss-audit-v2 etc.); poc/ reads used = HEAD tracked content (poc/test tracked content at HEAD).
