# Design-docs decision — remaining A16, A19–A26 and N1 five OPEN items

- Date: 2026-12-13. Scope: docs only. No code was edited for this decision.
- Source lists: `REMAINING-2026-12-13.md` §B (9 unwritten design docs;
  five OPEN items I40/I43/I33/I35/I45), defined in
  `poc/out/phase2/REMAINING-TASKS.md:30-38` and
  `securi-oss-audit-v2/WAVE1-DELTA.md:39` (item 26), `:29-32` (items 16–19).
- Existing phase2 docs confirmed on disk: `poc/out/phase2/` holds
  a1–a15, a17, a18 only. No a16/a19–a26 file exists there or in
  `securi-oss-audit-v2/`.
- "Before crawl5" test: `securi-oss-audit-v2/DEPLOY-GATES.md:364`
  (open items before any crawl5 build) plus the G0 checklist directly
  below it. A doc is marked CREATE only when no successor covers its
  topic and crawl5 (thin-layer on crawl4 `fd6fae77`, approval pending)
  would otherwise carry the undecided point into production.

## 1. The 9 unwritten design docs

| ID | Topic (short) | Recommendation | Before crawl5? |
|---|---|---|---|
| A16 | Independent review of asset findings | CREATE (narrow) | Yes, timeboxed |
| A19 | TS type-safety audit | OBSOLETE → `TYPESCRIPT.md` gate | No |
| A20 | Phase2 cross-cutting summary | OBSOLETE → `FINAL-REPORT-DRAFT.md` | No |
| A21 | Asset-wiring prod runbook | OBSOLETE → `DEPLOY-GATES.md` G0 | No |
| A22 | Crawl display residuals (a9) | CREATE (slim delta) | Yes |
| A23 | Scoring-v3 correction (a14) | DEFER post-crawl5 | No (blocked by gate f) |
| A24 | New-module integration tests | OBSOLETE → landed test suites | No |
| A25 | Lab shared-policy design (a15 F2) | OBSOLETE → implemented in runners | No |
| A26 | Asset-budget unification (a18) | OBSOLETE → implemented in `web-audit` | No |

### A16 — asset findings independent review: CREATE (narrow, before crawl5)

- No successor exists. `securi-oss-audit-v2/REVIEW3.md` reviews eight
  modules from a later fix batch (consent, abort, projection, bridge,
  types, lifecycle) but not `web-asset-checks` / `web-js-analysis`.
  `securi-oss-audit-v2/PRECISION-GUARD.md` measures asset-bench
  false positives (`run-assets.mjs`, FP=0) but is a guard suite, not a
  design review of the finding-generation rules.
- Still needed because the asset path is new attack/erroneous-output
  surface (`poc/src/web-audit.mjs:580-607`: fetch, analyse, build
  checks, CVE candidates) and crawl5 would carry it forward unchanged.
- Outline (advisory unless a Critical is found; does not expand the
  DEPLOY-GATES G0 list):
  1. Scope lock: `web-asset-checks.mts`, `web-js-analysis.mts`,
     `web-assets.mts` reader contract only. Out of scope: budgets (A26
     closed), wiring (I42 done).
  2. Rule-by-rule check: every `buildWebAssetChecks` rule traced to
     its evidence field; candidate vs confirmed separation; no rule
     upgrades inferred evidence to confirmed.
  3. Masking/leak check: masked text only leaves the module; secret
     candidates never echoed in findings (cross-ref A1 D11/D12, A18 C3).
  4. Failure-path table: fetch error / truncation / abort each map to
     `unverified`, never to silent `observed` (re-verify I44 fix).
  5. Verdict list by severity; Criticals block crawl5, others defer.

### A19 — TS safety audit: OBSOLETE (superseded by the gate)

- Successor evidence: `poc/TYPESCRIPT.md` (strict rules: no `any`,
  no `@ts-ignore` family, shared types only in `web-types.mts`) with
  `tsc --noEmit` exit 0 recorded in `REMAINING-2026-12-13.md` round 5
  item 13; migration state tracked in
  `securi-oss-audit-v2/TS-NEXT.md` and
  `securi-oss-audit-v2/TS-REMAINING25-TRIAGE.md`;
  `securi-oss-audit-v2/PROBE-EVAL-TS.md` covers the two deferred files.
- A one-off audit snapshot would be stale on arrival: migration moved
  42/73 → 48/73 → 54/73 → 60/76 during 2026-12-13 alone (REMAINING
  rounds 5/7/8). The continuous `tsc` gate plus REVIEW3 module probes
  (`securi-oss-audit-v2/REVIEW3.md`) supersede the standalone doc.
- Residual (not A19): runtime `parse*` guards for untyped input remain
  per-module review work, already the pattern in `web-types.mts`.

### A20 — cross-cutting summary: OBSOLETE (superseded by the index pair)

- Successor evidence: `securi-oss-audit-v2/FINAL-REPORT-DRAFT.md`
  (evidence-pointer index over the whole tree, incl. Phase2 asset and
  consent wiring in §2) and `securi-oss-audit-v2/DOCS-INDEX.md`
  (per-doc status table). `securi-oss-audit-v2/SPEC-V3-DIFF.md` adds
  the spec-vs-implementation matrix.
- Do not create a separate A20. The remaining work is to finish
  FINAL-REPORT-DRAFT (currently skeleton/draft), which is tracked
  there, not in a new phase2 doc.

### A21 — prod reflection runbook: OBSOLETE as a doc (DEPLOY-GATES owns it)

- Successor evidence: `securi-oss-audit-v2/DEPLOY-GATES.md` gate (b)
  plus "Crawl5 G0 consolidation" (G0 checklist: host-key match, crawl4
  digest `fd6fae77…`, rollback container, restage-and-recount,
  `SECURI_OWN_HOST` presence check, post-switch 401 + own-domain
  diagnosis). Install mechanics exist on disk under
  `poc/deploy/sakura/` (`install-public-egress.sh`,
  `install-public-replay.sh`, `securi-public-ready`).
- The asset-specific delta is one G0 line, not a doc: name the
  always-on asset rows in the approval line (budget tiers already
  fixed by `assetBudgetForMode`, see A26).
- Not closed by this decision: WAVE1 item 25 ops gaps
  (`poc/deploy/sakura/README.md`, `rollback.sh`, `backup.sh` absent;
  restore drill not done) remain open ops work, separate from A21.

### A22 — crawl display residuals: CREATE (slim delta, before crawl5)

- Source: `poc/out/phase2/a9-crawl-display-audit.md` problems 2, 4, 6, 7
  (1 and 3 were fixed by the parent; see `REMAINING-TASKS.md:34,48`).
- No successor dispositions them. `securi-oss-audit-v2/SPEC-V3-DIFF.md`
  covers only the wording contradiction subset (a9-3 class). Current
  tree still shows the a9-4 structure (`showScores` gate hides
  `scoreKind`/points externally, `poc/src/web-score.mjs:1093,761`) and
  the a9-2 split path (PDF detailed-mode group selection,
  `poc/src/web-report.mjs:1014`). A9-6 is improved (consent-gated skip
  now emits an explicit reason row, `poc/src/web-audit.mjs:622-650`)
  but the `address && markup` gate path still needs a stated decision.
- Outline (verify first, design only what still fails):
  1. Re-probe a9-2/4/6/7 against the current tree; close fixed items
     with file+line evidence.
  2. For each survivor: smallest display-layer design (placement,
     reference labelling on external view, silent-disappearance trace,
     wording details) with the exact failing fixture.
  3. Explicit waive-or-fix per item; anything affecting crawl5 display
     output blocks, the rest post-crawl5.

### A23 — scoring-v3 correction: DEFER post-crawl5

- `poc/out/phase2/a8-scoring-v3-design.md` + critical review
  `poc/out/phase2/a14-scoring-v3-review.md` exist; no corrected design
  (A23) exists. Interim denominator definition is fixed in
  `securi-oss-audit-v2/SPEC-V3-DIFF.md` §0.2.
- Deferred because scoring/grade display activation is blocked by
  REPORT_DESIGN approval (gate f, `REMAINING-2026-12-13.md` §D;
  WAVE1 item 1 blocks A23). Writing A23 before that decision would
  design against an unapproved grade/threshold policy.
- Post-crawl5 scope when unblocked: correct A8 for the three A14
  Criticals (TLS-detail current state, `planned/absent` reach,
  D-8 fixed-denominator danger), then shadow-recompute per A8 §5.

### A24 — integration-test design: OBSOLETE (tests landed without it)

- Successor evidence (landed suites, not a design): `poc/test/spec-v3-matrix.test.mjs`
  (spec T01–T16 gap fills), `poc/test/three-tier-gating.test.mjs` (20),
  `poc/test/web-assets.test.mjs`, `poc/test/web-asset-checks.test.mjs`,
  `poc/test/web-asset-reader.test.mjs`, S7 suite 12/12
  (`poc/test/S7-active-scope.test.mjs`), bench runners under
  `poc/tools/bench-synth/`.
- The open residual is execution evidence (quiescent full-suite rerun,
  W3-191), not test design. No design doc is needed.

### A25 — Lab shared-policy design: OBSOLETE (implemented in the runners)

- A15 finding F2 (`poc/out/phase2/a15-lab-runner-gate-audit.md:31`) is
  fixed in code for the audited runners: testssl now loads
  `policy.mjs` `classifyTarget` and fails closed when unavailable or
  denying (`poc/tools/lab/testssl-runner.mjs:254-270`); nuclei
  references the same shared classifier as defence in depth
  (`poc/tools/lab/nuclei-runner.mjs:205-215`) and now passes explicit
  `shell: false` (`poc/tools/lab/nuclei-runner.mjs:600`, closing F6);
  testssl spawn is `shell: false` argv-array
  (`poc/tools/lab/testssl-runner.mjs:221`). Trivy keeps its own
  `classifyTargetPath` for filesystem targets
  (`poc/tools/lab/trivy-runner.mjs:151`) — appropriate, different axis.
- A post-hoc design doc adds nothing. Residual beyond A15 scope
  (wapiti/zap/semgrep runners) is new audit scope, post-crawl5.

### A26 — asset-budget unification: OBSOLETE (implemented in web-audit)

- A18 findings 2–3 (`poc/out/phase2/a18-wiring-plan-review.md`) are
  closed in code: one budget source, `assetBudgetForMode`
  (Tier1 public detailed 4+4 / 128KB / 1MiB / 3s; Tier2 own-host 8+8 /
  128KB / 2MiB / 8s), passed as `limits` into `fetchSameOriginAssets`
  (`poc/src/web-audit.mjs:70-79`, `:592-598`); module defaults in
  `poc/src/web-assets.mts:17-21` are fallback-only via `parseLimits`
  (`:352-365`). Truncation handling (A18 finding 1 / I44) is in
  `web-assets.mts` `truncated` contract (`:52-63`). Failure path maps
  to unverified checks, not silent success (`web-audit.mjs:607`).
- No unification design doc is needed; the invariant to preserve is
  "budgets are set in web-audit only" (already the code shape).

## 2. N1 five OPEN items — current state

Note: no "AC1" record was found in the tree (searched
`securi-oss-audit-v2/*.md`, `poc/TYPESCRIPT.md`, `poc/src/*.mts`).
Statuses below are judged from tree evidence only. The parent's
"now AC1" tagging for I33/I45 is consistent with the tree outcome
(both landed inside `web-finding-types`), but AC1 itself could not
be verified from files.

| Item | Status | Evidence (tree) |
|---|---|---|
| I40 finding-type integration | in-progress | Partial adoption only; see below |
| I43 CMS policy | in-progress | Policy mirrored in live path; merge module absent |
| I33 severity helper | done (folded into I40 types) | `severityLabel` in finding-types, used by render |
| I35 report JSON conversion | open | No module, no route |
| I45 label dictionary | done (folded into I40 types) | `CHECK_LABELS` + `checkLabel`, used by report |

### I40 — finding-type integration: in-progress

- `poc/src/web-finding-types.mts` / `.mjs` exists (full `WebFinding`
  contract, `parseWebFinding`, classifications/severities), and
  `poc/src/render.mts:11` imports `severityLabel` /
  `compareSeverityDesc` from it — production use, beyond tests
  (supersedes WAVE1 item 16 "no production import").
- Not integrated: `poc/src/web-types.mts:23,151` still declares itself
  separate from `WebFinding`; `poc/src/web-finding-normalize.mts:25-43`
  mirrors field names/value ranges by comment rather than sharing the
  type; `web-audit.mjs` does not import finding-types. A11 plan
  (`poc/out/phase2/a11-finding-types-merge-plan.md`) decisions D1–D7
  remain unimplemented; gap recorded in
  `securi-oss-audit-v2/INTEGRATION-GAPS.md` gap 1 and
  `securi-oss-audit-v2/SPEC-V3-DIFF.md` §0.1.

### I43 — CMS policy: in-progress

- Still absent: `web-cms-merge.*` (no file, no reference outside
  WAVE1-DELTA). `poc/src/web-audit.mjs` imports neither
  `web-cms-detect` nor `web-cms-bridge` (import list `:1-23` verified);
  live CMS findings still come from `web-signals.mjs`.
- Progress since WAVE1: the live path now mirrors the new detector's
  conflict policy — version-conflict handling, competing-CMS
  downgrade, bridge conflict records
  (`poc/src/web-signals.mjs:453`, `:497`, `:1040`). Stage-0 decisions
  are therefore partially embodied in code, but no decisions document
  fixes them and no shadow wiring exists. A17 audit:
  `poc/out/phase2/a17-cms-integration-audit.md`.

### I33 — severity helper: done (as part of finding-types)

- No standalone `web-severity-label.*` in the tree (the isolated
  worktree draft noted in `REMAINING-TASKS.md` was never merged), but
  the helper landed inside `poc/src/web-finding-types.mts:125-186`:
  `SEVERITY_LABELS`, `canonicalSeverityKey`, `severityLabel`,
  `severityRank`, `compareSeverityDesc`, `toWebFindingSeverity`.
- Production evidence: `poc/src/render.mts:421,424` renders severity
  labels through it (`.mjs` mirror `render.mjs:292,295`). Remaining
  conflict surface (normalize/common, finding-normalize, testssl
  normalization each keeping lowercase vocabularies) belongs to I40,
  not to a separate I33 module.

### I35 — report JSON conversion: open

- No `web-report-json.*` module in `poc/src/` (only `web-report.*`
  and `web-report-diff.*`). No `/report.json` route:
  `poc/bin/portfolio.mjs:191-192` serves only `/report.html` and
  `/report.pdf`. WAVE1 item 19 stands unchanged.

### I45 — label dictionary: done (as part of finding-types)

- `CHECK_LABELS` (64 check ids; producer-verified by counting
  `Object.keys(CHECK_LABELS).length` in `web-finding-types.mjs`/`.mts`
  — the earlier 65 claim was wrong, label contents unchanged) and
  `checkLabel()` live in
  `poc/src/web-finding-types.mts:198-272` (`.mjs` mirror `:126-198`),
  including the `dkim-N` collapsing rule.
- Production evidence: `poc/src/web-report.mjs:12` rewrites
  id-as-title rows through `checkLabel`. No separate `web-labels`
  module exists or is needed. Coverage growth (new check ids) remains
  routine maintenance of the one dictionary.

## 3. Counts

- Design docs: CREATE 2 (A16, A22 — both before crawl5, narrow scope),
  OBSOLETE 6 (A19, A20, A21, A24, A25, A26), DEFER 1 (A23, blocked by
  gate f). No doc is recommended as a crawl5 blocker in its own right;
  A16/A22 block only on a Critical finding.
- N1 five: done 2 (I33, I45 — both folded into `web-finding-types`),
  in-progress 2 (I40, I43), open 1 (I35).
- This decision approves nothing and changes no gate state.
