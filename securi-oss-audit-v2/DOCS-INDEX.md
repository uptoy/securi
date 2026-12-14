# DOCS-INDEX — Securi docs index (refreshed 2026-12-13)

- Snapshot: 2026-12-13 23:36 JST. Scope: every `.md` in `securi-oss-audit-v2/` (84 files
  before this index, including `RESTART-SEMANTICS.md` landed mid-refresh at 23:36),
  `securi-spec-v3/securi-spec-v3/` (12 files), and root key docs
  `README.md`, `REMAINING-2026-12-13.md`, `RESUME.md`, `REPORT_DESIGN.md`,
  `poc/TYPESCRIPT.md` (5 files) = **101 indexed files**. This file is the 85th file in
  `securi-oss-audit-v2/` and 102nd in scope; it excludes itself from the 101.
- Predecessor: `DOCS-INDEX-AUDIT.md` (2026-12-13 22:34 snapshot, 70 files) is superseded
  as the index by this file and retained as the historical stale-claim audit. Its
  six-fact yardstick is itself stale (see below); its per-file P0–P3 findings were
  carried forward and re-checked against the 22:52–23:31 rewrites.
- Poll: target mtimes (`REMAINING-2026-12-13.md`, `poc/TYPESCRIPT.md`, `RESUME.md`,
  `DEPLOY-GATES.md`, `PARITY-SUBMISSION-CHECKLIST.md`) stable over 20 s
  (23:35:52–23:36:12 JST, sizes unchanged) before writing. Re-run `ls -l` before acting
  on any number below; sibling agents write append-only tails.
- Reading rule: `RESUME.md`, `REMAINING-2026-12-13.md` and `FINAL-REPORT-DRAFT.md` are
  append-only. Bodies are dated history; tail addenda win. Never quote a body number
  without a tail check.

## Current yardstick (2026-12-13 23:36 JST) — what "stale" means below

1. **TypeScript: 61/76** (61 `.mts`, 76 `.mjs`, 15 unmigrated, 0 orphans).
   Source: `poc/TYPESCRIPT.md` progress snapshot 23:34:49 JST. `REMAINING` round 8
   says 60/76 and already lags by one migration. Closed counts: 33/68, 39/73, 42/73,
   46/73, 48/73, 51/73, 53/73, 54/73, 60/76 are all superseded as current claims.
2. **Production: `securi-portfolio:sakura-display-crawl4` =
   `sha256:fd6fae77c2ea10c8fcb0841d39589c87304d07298314d3f3611d5c944499569b`**
   (partial switch, rollback `securi-crawl3-rollback-20261213` stopped).
   `crawl3` / `sha256:220c2019…` is the rollback/base image only. Any
   "`220c2019…` as current prod" or G0 equality gate on it is stale (DIG).
3. **Full suite: 1600 tests (1599 PASS / 0 FAIL / 1 SKIP)** is the latest chain
   recorded in `poc/TYPESCRIPT.md`. `REMAINING` round 8 reports a W5/W6 snapshot of
   1,889 PASS that was not re-run at integration; treat 1,889 as reported, not
   verified here. 1045 / 1494 / 1572 / 1576 / 1582 as "latest" are stale (SUITE).
4. **Local candidates: staged9 / rebuild10** (`285a887b…` / `8667ab00…`, amd64, not
   deployed) supersede staged8/rebuild8 and earlier. `APPROVALS-PENDING.md` now also
   tracks a crawl5 thin-layer candidate on crawl4; re-inspect digests before any
   deploy. staged7/rebuild7 are STALE — never deploy (CAND).
5. **Web-Check amd64: no amd64 image exists; blocked.** `bindfix2` is arm64-only;
   amd64 build fails on this M1 (QEMU lacks AVX2/BMI/FMA). Path: native amd64 host
   or CI, then load to VPS (WC64). Bare `bindfix2` without `-arm64` misleads.
6. **Host: prod is the Sakura VPS (`securi.aigent-works.com`, port 22).** The old
   host name appears only as a negated correction in `RESUME.md`. HOST verdict:
   zero stale claims (unchanged from the prior audit).

Flag codes: **TS** = TS count behind 61/76, **DIG** = `220c2019…` as current,
**CAND** = superseded candidate generation as current, **SUITE** = suite number
behind the 1600 chain, **NOTE** = dated-baseline drift short of a wrong current
claim, `—` = clean for facts 1–5 (not a guarantee of zero other drift).

Status codes: **C** = canonical-current (live source of truth, or current
audit/design still safe to act on), **H** = historical (accurate-then dated record;
read with its date and tail), **S** = superseded (do not cite as current; use the
successor named in the row).

## Root key docs (5)

| File | Purpose (one line) | Status | Stale flags |
|---|---|---|---|
| `../README.md` | Workspace lab overview: local OSS tools plus `poc/` engine record | H | NOTE — 2026-12-12 dated record; current artifacts live in `poc/README.md` |
| `../REMAINING-2026-12-13.md` | Canonical remaining-task list, append-only rounds 1–8 | C | TS, SUITE, DIG — in dated round bodies; rounds 7–8 tail wins (r8 TS 60/76 lags 61/76) |
| `../RESUME.md` | Canonical state/history file, append-only with tail corrections | C | TS, SUITE, DIG — in dated bodies (1045, 48/73, crawl3-as-prod), self-corrected at tail |
| `../REPORT_DESIGN.md` | Diagnostic report design draft (pre-approval) | H | — draft; no operational claims |
| `../poc/TYPESCRIPT.md` | TS migration record and suite chain; TS/suite source of truth | C | — (records 1600 chain; 1,889 in REMAINING r8 is outside this file) |

## Spec v3 — `securi-spec-v3/securi-spec-v3/` (12)

All version 3.1 (2026-12-13), revised after `SPEC-V3-REVIEW.md`; canonical-current.

| File | Purpose (one line) | Status | Stale flags |
|---|---|---|---|
| `README.md` | Spec v3.1 index, scope, and revision history | C | — |
| `01-product-and-plans.md` | Service purpose, audiences, and the three diagnostic plans | C | — |
| `02-check-catalog.md` | Check catalog: permanent IDs, plans, prerequisites per check | C | — |
| `03-permission-and-safety.md` | Permission model and safety controls for diagnosis | C | — |
| `04-detection-and-evidence.md` | Six-state judgement, severity/confidence, and evidence rules | C | — |
| `05-architecture-and-oss.md` | Target architecture, OSS placement, and VPS shape | C | — |
| `06-api-and-data.md` | Target API/data contract (current form POST noted inside) | C | — goal contract; do not confuse with live HTTP surface |
| `07-ui-ux-and-copy.md` | UI/UX, three-tier display rules, and public copy | C | — |
| `08-report-and-scoring.md` | Report structure and scoring policy (no public-mode total score) | C | — |
| `09-privacy-and-operations.md` | Privacy minimisation, operations, and audit logging | C | — |
| `10-testing-and-release.md` | Acceptance matrix T01–T16 and release gates | C | — |
| `11-implementation-prompt.md` | Implementation instruction to the development AI | C | — |

## Audit dir briefs `00`–`25` (26) — genesis goal/spec stubs

Short original briefs. Status H throughout: keep as the founding record; substance
now lives in the full audits and spec v3.1 below. All clean for facts 1–5.

| File | Purpose (one line) | Status | Stale flags |
|---|---|---|---|
| `00-GOAL.md` | Goal: full OSS inventory and URL-only diagnosis maximisation | H | — |
| `01-AGENT-ORCHESTRATION.md` | Parallel execution plan (up to 21 concurrent agents) | H | — |
| `02-CURRENT-STATE-AUDIT.md` | Brief current-state audit against tree, RESUME, TYPESCRIPT | H | — |
| `03-OSS-INVENTORY.md` | Brief full-OSS reality audit scope (stub; see `OSS-INVENTORY.md`) | H | — |
| `04-OSS-WEB-CHECK.md` | Web-Check detailed-audit brief (DNS/HTTP/cert/cookie scope) | H | — |
| `05-OSS-WHATWEB.md` | WhatWeb detailed-audit brief (CMS/server/framework ID) | H | — |
| `06-OSS-WEBAPPANALYZER.md` | WebAppAnalyzer detailed-audit brief (HTML/header/JS ID) | H | — |
| `07-OSS-RETIREJS.md` | Retire.js detailed-audit brief (JS lib vuln matching, SBOM) | H | — |
| `08-OSS-TESTSSL.md` | testssl.sh detailed-audit brief (TLS/cipher/cert scope) | H | — |
| `09-OSS-OBSERVATORY.md` | HTTP Observatory detailed-audit brief (header grading) | H | — |
| `10-OSS-PLAYWRIGHT.md` | Playwright detailed-audit brief (DOM/network/cookie attributes) | H | — |
| `11-OSS-ZAP.md` | OWASP ZAP detailed-audit brief (passive analysis, alerts) | H | — |
| `12-OSS-NUCLEI.md` | Nuclei detailed-audit brief (template/output inventory) | H | — |
| `13-OSS-WPSCAN.md` | WPScan detailed-audit brief (WordPress vuln data) | H | — |
| `14-OSS-WAPITI-NIKTO.md` | Wapiti/Nikto detailed-audit brief (check/output inventory) | H | — |
| `15-OSS-SCA-SAST.md` | Trivy/OSV-Scanner/Semgrep detailed-audit brief | H | — |
| `16-URL-DIAGNOSTIC-SPEC.md` | URL-only diagnostic capability spec brief | H | — |
| `17-INTEGRATION-ENGINE.md` | Integration judgement engine brief (reuse first, TS-first) | H | — |
| `18-TYPESCRIPT-SCHEMA.md` | Type-contract brief (strict, `unknown` + runtime validation) | H | — live contract is `poc/TYPESCRIPT.md` + `web-types` |
| `19-FALSE-POSITIVE.md` | Judgement-precision brief (version/evidence tiers) | H | — |
| `20-VULNERABILITY-DATABASE.md` | Vulnerability-data management brief (KEV/EOL freshness) | H | — |
| `21-COMPETITOR-BENCHMARK.md` | Competitor comparison brief (Mediowl/coremeo public specs) | H | — measurement design is `PARITY-PROTOCOL.md` |
| `22-TEST-ACCEPTANCE.md` | Acceptance-criteria brief (TP/FP/FN/TN, precision/recall) | H | — |
| `23-SECURITY-LICENSE.md` | Permission/licence/scope brief (active checks Lab-only) | H | — |
| `24-UI-REPORT-QUALITY.md` | UI/report-quality brief (layered report, no baseless total) | H | — |
| `25-DEPLOYMENT-COMPLETION.md` | Deliverables/completion-criteria brief (inventory rates) | H | — |

## Audit dir full documents (58 existing + this index file)

| File | Purpose (one line) | Status | Stale flags |
|---|---|---|---|
| `APPROVAL-DECISION-SHEET.md` | One-page approval decision sheet (items a–n; nothing approved by it) | C | CAND (minor) — staged-generation text; DIG fixed to crawl4 |
| `APPROVALS-PENDING.md` | User approval-waiting list (integrated edition, items a–n) | C | TS, CAND — dated bodies lag; DIG fixed to crawl4, now tracks crawl5 candidate |
| `ASM-HISTORY-DESIGN.md` | ASM history design: asset/component/scan/finding lifecycle | C | — |
| `BENCH-MISS-CLASSIFICATION.md` | Loopback bench production-path miss classification (10 FNs) | C | — |
| `BENCHMARK.md` | Benchmark inventory: two synthetic benches have complete scores | C | — no live-target benchmark exists |
| `CLOUDRUN-CLEANUP.md` | Cloud Run legacy cleanup prerequisites (read-only) | C | — legacy-scoped; prod pointers to Sakura correct |
| `CONSENT-SUPPLY-AUDIT.md` | Does production supply `consentRecord` to `createWebAudit`? | C | — |
| `DEFAULT-OFF-AUDIT.md` | Default-off audit: portfolio flag, CRL, crawl, replay socket | C | DIG — one `crawl3`-as-live line (§3.5); re-ask against crawl4 |
| `DEPLOY-CONSISTENCY.md` | Deploy-consistency audit across `poc` + `web-check` | C | CAND, SUITE — staged7 smoke and 1572-era pending text as current |
| `DEPLOY-GATES.md` | Approval procedures for every blocked deploy item (docs only) | C | SUITE — snapshot paragraph lags 1600 chain; DIG fixed to crawl4 (23:31) |
| `DOCS-INDEX-AUDIT.md` | Prior docs-index + stale-claim audit (22:34 snapshot, 70 files) | S | TS, DIG, CAND, SUITE — as index superseded by this file; findings retained |
| `ERROR-RESPONSE-CAPTURE-SPEC.md` | P0-2 error-response capture implementation spec (spec-only) | C | — |
| `FINAL-REPORT-DRAFT.md` | Final-session report skeleton/draft (append-only corrections) | H | TS, CAND, SUITE — §1/§8 bodies lag; DIG fixed to crawl4 at head |
| `GIT-NESTED-INVENTORY.md` | Nested-git inventory of the securi workspace (read-only) | C | — |
| `IMAGE-INVENTORY.md` | Docker image inventory (Colima `securi` profile, read-only) | C | CAND — chain correct through rebuild9; staged9/rebuild10 addendum still missing |
| `INTEGRATION-GAPS.md` | Integration-gaps draft (owner `web-types`, blocked by A11 D1–D7) | C | — (`crawl3` hit is a source-path citation) |
| `JUICE-GT-VERIFY.md` | Juice Shop ground-truth verification for `juice-v1-draft` | C | — |
| `KEV-EOL.md` | KEV/EOL vulnerability-intel inventory for the `poc` pipeline | C | NOTE — summary “absent” rows partly outdated by REMAINING rounds 2–3 |
| `KEV-LICENSE-SOURCE.md` | CISA KEV licence sourcing check (read-only) | C | NOTE — placement later completed per REMAINING round 3 |
| `LAB-BINARIES.md` | Lab-binary availability baseline on this M1 (read-only) | H | NOTE — pre-recovery baseline; trivy/nuclei now on PATH per REMAINING |
| `LAB-PASSIVE-EXPANSION.md` | Lab detail-mode passive-expansion design proposal (design only) | C | — |
| `LICENSE-AUDIT.md` | OSS licence audit draft (10-row `ossTable` dissection) | C | NOTE — “shipped in Cloud Run image” key wording predates Sakura shape |
| `NUCLEI-N1-SPIKE.md` | Nuclei N1 spike: `-eid` exclusion and timeout separation | C | — |
| `OSS-INVENTORY.md` | Full OSS inventory draft (workspace evidence only, distinct from `03`) | C | — |
| `OSS-UNUSED-REAUDIT.md` | OSS unused-feature re-audit (read-only) | C | — |
| `PARITY-PROTOCOL.md` | Mediowl/coremeo parity measurement protocol (design only) | C | — no competitor submission performed |
| `PARITY-SUBMISSION-CHECKLIST.md` | Manual Track-P submission runbook (prep only) | C | — nothing deployed by it |
| `PASSIVE-COVERAGE-GAP.md` | Passive URL-only coverage-gap audit of `poc/src/web-*` | C | — |
| `PDF-CHECK.md` | PDF/HTML generation-path check in `poc` (read-only) | C | NOTE — baseline record; later rounds (ToUnicode, links) moved on |
| `PRECISION-GUARD.md` | Precision guard: hold ≥95% precision while raising recall (design) | C | — REMAINING r8: all guards green, skip 0 |
| `PROBE-EVAL-TS.md` | Owner sign-off assessment for deferred `probe`/`evaluate` TS migration | H | NOTE — denominator moved (now 15 unmigrated); deferral argument stands |
| `PRODPATH-GAP.md` | Production-path vs static-bench per-check wiring trace | C | — |
| `REMAINING-DELTA.md` | Dated delta of REMAINING against its base file (8 items, 8 classes) | S | DIG, TS — delta-era record; successor is REMAINING rounds 4–8 |
| `REMAINING-ROUND4-DRAFT.md` | REMAINING round-4 draft (late-night verified diff) | S | TS, CAND — dated draft; integrated history lives in REMAINING |
| `REMAINING-ROUND5-DRAFT.md` | REMAINING round-5 draft (post-round-4 diff) | S | TS, CAND, SUITE — superseded wholesale via REMAINING + tail |
| `REMAINING-ROUND6-DRAFT.md` | REMAINING round-6 draft: UNMERGED pre-integration draft | S | TS, CAND, SUITE, DIG-as-history — **unmerged**; TS 53-recount and staged9/rebuild10 snapshot superseded by REMAINING r7/r8 + TYPESCRIPT 61/76; do not cite as canonical |
| `REVIEW2-FIX-CHECK.md` | REVIEW2 fix check (round-3 re-review, read-only) | H | — dated review record |
| `REVIEW3-LOW-TRIAGE.md` | REVIEW3 LOW-findings triage (doc only) | H | — dated triage record |
| `REVIEW3.md` | REVIEW3 critical review, round 3 (read-only) | H | — dated review record |
| `RESTART-SEMANTICS.md` | Restart semantics (T15): jobs not persisted; restart loses all jobs | C | — |
| `REVOCATION-WIRING.md` | Offline-CRL wiring design for the dormant verifier | C | — wired default-off per REMAINING r7 (W4-24) |
| `SECRET-SCAN.md` | Secret-content scan preparation record (read-only) | H | — dated scan; one `:73` hit is a path false positive |
| `SPEC-V3-DIFF.md` | Spec-v3 vs implementation diff matrix (implementation-wave master) | C | — |
| `SPEC-V3-REVIEW.md` | Critical review of spec v3 (C-01–C-05; drove v3.1) | C | — Criticals addressed in 3.1; retained as rationale |
| `STRAY-PROCS.md` | Stray process/container inventory (read-only, timed observation) | H | CAND — rebuild7 observations accurate-then; “superseded by rebuild8” itself superseded |
| `SYNTHPAIR-DESIGN.md` | Synthetic known-bad/known-good bench-pair hosting design (design only) | C | — |
| `THREE-TIER-AUDIT.md` | Three-tier audit: simple implemented / detailed partial / full unimplemented+hidden | C | — five locks; see REMAINING r8 item 1 |
| `THREE-TIER-RESOURCES.md` | Measured per-mode resource cost vs 512MiB cap (loopback) | C | — nuclei subset CONDITIONAL FAIL (430MiB median) |
| `THREE-TIER-TEXT.md` | Three-tier text/API consistency audit | C | — |
| `TLS-GAP.md` | TLS coverage-gap audit: production vs testssl.sh | C | — (`51 pass` = targeted tests, not TS count) |
| `TLS-PASSIVE-DEEP.md` | TLS passive-deep audit: testssl fields vs one-handshake obtainability | C | — |
| `TS-NEXT.md` | Next TS migration candidates (21:09 snapshot, 39/73 ranking) | S | TS — dated snapshot; several candidates since landed; do not plan from it |
| `TS-REMAINING25-TRIAGE.md` | Triage of the then-25 unmigrated `src/*.mjs` modules | S | TS — denominator now 15 unmigrated of 76; per-module risks partly reusable |
| `URL-COVERAGE.md` | URL-only check matrix draft | C | — |
| `VPS-LIMITS-AUDIT.md` | VPS limits audit: in-tree caps vs 2GB + 4GiB swap | C | — |
| `VPS-RESOURCES.md` | Sakura 2GB-host resource plan and G0 gates (read-only plan) | C | — (DIG fixed to crawl4 `fd6fae77…`; prefer route-relative G0 rule) |
| `WAVE1-DELTA.md` | Wave-1 delta, still-open items (basis: workflow results 1–24) | H | DIG — one `crawl3`-operation line superseded by crawl4 |
| `WEBCHECK-WIRING.md` | Web-Check wiring plan (read-only plan; WC64 §12 analysis current) | C | — native/CI amd64 path preferred, consistent with yardstick 5 |
| `DOCS-INDEX.md` (this file) | Refreshed index of all 101 in-scope docs + stale yardstick | C | self (excluded from the 101) |

## Totals and stale-flag summary

- Indexed: 101 files = root 5 + spec v3 12 + audit briefs 26 + audit full documents 58.
  Non-Markdown neighbours in the audit dir (`OSS-FEATURES.csv`, `OSS-FEATURES.json`,
  `nuclei-n1-*.txt`) are out of scope and unindexed.
- Status tally (101, this file excluded): **C 57, H 37, S 7**. S rows are
  `DOCS-INDEX-AUDIT.md` (as index), `REMAINING-DELTA.md`,
  `REMAINING-ROUND4-DRAFT.md`, `REMAINING-ROUND5-DRAFT.md`,
  `REMAINING-ROUND6-DRAFT.md` (unmerged), `TS-NEXT.md`, `TS-REMAINING25-TRIAGE.md`.
- Files carrying any TS/DIG/CAND/SUITE/NOTE stale flag: 25 of 101. HOST: none. WC64:
  no stale positive claim (all docs correctly state arm64-only/blocked).
- Fixed since the prior audit (verified by spot-check, 23:31–23:35): DIG-as-current
  in `DEPLOY-GATES.md`, `APPROVALS-PENDING.md`, `VPS-RESOURCES.md`,
  `FINAL-REPORT-DRAFT.md` head, `APPROVAL-DECISION-SHEET.md` now reads crawl4
  `fd6fae77…` with crawl3 as rollback. Remaining P0-class risk is gone only if
  readers use the tails; dated bodies in `RESUME.md` / `REMAINING` still contain
  the old numbers by design (append-only history).
- Still stale as current claims: TS counts everywhere below 61/76 (worst:
  `TS-NEXT.md` 39/73, `TS-REMAINING25-TRIAGE.md` 25-unmigrated denominator);
  CAND staged7/rebuild7 smoke text in `DEPLOY-CONSISTENCY.md` and the missing
  staged9/rebuild10 addendum in `IMAGE-INVENTORY.md`; SUITE 1572/1576-era
  “latest/pending” text in `DEPLOY-CONSISTENCY.md`, `DEPLOY-GATES.md`;
  DIG single lines in `DEFAULT-OFF-AUDIT.md` §3.5 and `WAVE1-DELTA.md`.
- **Superseded — do not cite as current:** `REMAINING-ROUND6-DRAFT.md` (unmerged
  draft; its 53-recount, suite-freeze and candidate snapshot predate REMAINING
  rounds 7–8 and TYPESCRIPT 61/76), `REMAINING-ROUND4/5-DRAFT.md`,
  `REMAINING-DELTA.md`, `TS-NEXT.md`, `TS-REMAINING25-TRIAGE.md`, and
  `DOCS-INDEX-AUDIT.md` as an index (its yardstick 51/73 + staged9/rebuild10
  is now history). Old digests: `220c2019…` (crawl3) anywhere as “current prod”.

## Method and limits

- Inventory by `ls`/`find` over the three scopes; purpose from each file’s first
  heading and opening paragraph; flags by full-text search for TS counts,
  `220c2019`, `fd6fae77`, `staged7`/`rebuild7`, and suite numbers, then
  spot-checked in context (digest-bearing gate docs re-read at head/tail).
- Six-fact scope only (TS, DIG, CAND, SUITE, WC64, HOST). Other drift (line
  counts inside BENCHMARK/PARITY, licence conclusions, binary versions, the
  1,889-suite report) was not re-verified and is not certified by the `—` mark.
- Doc-only refresh: no audited doc was edited. Line references to sibling docs
  will drift as append-only tails grow; re-run searches before acting.

