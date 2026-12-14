# A22 — Crawl display residuals (slim delta): a9-2, a9-4, consent gate, defaults

- Date: 2026-12-13. Docs only; no code was edited for this delta.
- Created per `securi-oss-audit-v2/DESIGN-DOCS-DECISION.md` §A22
  (CREATE, slim delta, before crawl5). Source audit:
  `poc/out/phase2/a9-crawl-display-audit.md` (problems 1–7);
  parent fix record: `poc/out/phase2/REMAINING-TASKS.md:34,47`
  (a9-1 and a9-3 fixed by the parent; 2/4/6/7 residual).
- Method: re-probed a9-1…7 against the current tree (file+line
  below). "Z10" in the tasking is the crawl consent gate the tree
  labels C2 (`poc/src/web-audit.mjs:612-660`); no separate Z10 record
  exists in the tree, so this doc uses the tree's C2 name.

## Verdict

a9-1, a9-3, and a9-5 are closed in code (evidence in §1). a9-2
(screen/PDF placement split) and a9-4 (reference label hidden on
external views) survive at exactly the expected lines —
`poc/src/web-score.mjs:1093` and `poc/src/web-report.mjs:1014`
verified current. a9-6 splits: the consent-skip path suppresses
fetches, emits three `unconfirmed` rows, and now carries its reason
text again (`skippedReason` branch restored — §4, closed
2026-12-13); the `address && markup` gate still vanishes silently,
and the display layer has no simple-mode filter. a9-7 wording nits
survive (Low). The consent gate itself is fail-closed on fetches
when a consent source is configured and dormant otherwise; crawl
stays default-off at every layer. Line numbers were re-verified on
2026-12-13 (see §4 restore note). Per DECISION §A22: a9-2/a9-4 need fix-or-waive
recorded before crawl5; the code fix may land post-crawl5 only if
crawl stays env-off in the crawl5 image and the approval line says so.

## 1. Re-probe disposition (a9-1…7)

| # | Status today | Evidence |
|---|---|---|
| 1. Optional-file 404 shown as normal `missing` + pollutes counts/coverage | **Closed.** robots/sitemap 404 → `not-applicable`; denominator excludes `notApplicable` | `poc/src/web-crawl.mjs:184`, `:205`; `poc/src/web-score.mjs:292-293`; test `poc/test/web-crawl.test.mjs:150-172` (`counts.missing=2`, `notApplicable=2`) |
| 2. `observed` crawl placement differs screen vs PDF | **Survives** (§2) | `poc/src/web-report.mjs:402`, `:423`; `:1014-1015` |
| 3. Scope wording denies subpage checks | **Closed in score/report wording.** Conditional detailed wording now | `poc/src/web-score.mjs:403-410` (`OUT_OF_SCOPE`), `auditScope` CMS row `:768-776` area, intro `:1161-1165` area. UI copy (`web-ui.mjs`) still tracked separately in `SPEC-V3-DIFF.md` T16 — out of A22 scope |
| 4. "Reference" label hidden on external views | **Survives** (§3) | `poc/src/web-score.mjs:1093`, `:745`, `:761` |
| 5. Priority-exclusion test gap (`subpage-headers`) | **Closed.** Fixture now carries a lacking subpage (`missing`) and asserts no priority for all three ids | `poc/test/web-crawl.test.mjs:150-172` |
| 6. Silent disappearance + no display-layer simple gate | **Split** (§5): consent fetches suppressed and reason restored (§4, closed 2026-12-13); `address && markup` gate and display filter survive | `poc/src/web-audit.mjs:612`, `:644` (caller); `poc/src/web-crawl.mts:211-236` / `poc/src/web-crawl.mjs:174-199` (branch); `poc/src/web-score.mjs:1110` |
| 7. Wording accuracy (fixed string, Disallow scope, presence-only headers) | **Survives (Low)** (§5) | `poc/src/web-crawl.mjs:212`, `:179`, `:84-89`, `:235` |

Still correct and unchanged (A9 confirmed-good list holds):
priority/score exclusion (`poc/src/web-score.mjs:209-219`,
`CRAWL_REFERENCE_IDS`; `scoreNote` unscored at `:221-232`), no
double-render within one medium, robots-unreadable aborts the crawl
(`poc/src/web-crawl.mjs:122` area, `robotsUnreadable` gate), and
fetcher-throw keeps three `unconfirmed` rows
(`poc/src/web-audit.mjs:655-660`).

## 2. a9-2 — Screen merges, PDF splits (survives, Medium)

Cause chain, all verified current:

- Model split exists only in detailed mode:
  `commonIds` via `selectModeChecks(..., 'simple')`
  (`poc/src/web-score.mjs:1110`), rendered as
  `commonFindingGroups` / `additionalFindingGroups` (`:1219-1222`).
- Screen merges before rendering:
  `confirmed = [...common.confirmed, ...additional.confirmed]`
  (`poc/src/web-report.mjs:402`), shown in the head section
  `rpt-confirmed` "確認できた設定" (`:423-426`). Additional-section
  nav/section appears only for `additional.residual` (`:414`,
  `:431-434` area), so an additional `observed` never reaches it.
- PDF keeps the split:
  `pdfFindings(doc, detailed ? model.commonFindingGroups : ...)`
  then a second `pdfFindings(..., '詳細モードの追加診断')`
  (`poc/src/web-report.mjs:1013-1015`; first line `:1014`).

Failing fixture (required regression test): detailed report where
`subpage-headers` is `observed` (plus one common `observed`, e.g.
`hsts`). Today the subpage finding sits in screen `rpt-confirmed`
but in PDF "詳細モードの追加診断". `missing` agrees in both media;
`unconfirmed` agrees in both — only `observed` splits.

Smallest design (display layer only, no model change): align screen
to PDF — stop merging `additional.confirmed` into `rpt-confirmed`;
render additional confirmed inside the additional section (extend
its condition from `additional.residual.length` to any additional
finding). Rationale is A9's: `poc/test/web-report.test.mjs`
mode-separation intent distinguishes common vs detailed-only
findings. The reverse alignment (PDF merges) is also one-line-class
but weakens that comparison story; pick one explicitly.

Waive-or-fix: **fix or waive before crawl5 build** (affects display
output when crawl is enabled; see Verdict condition).

## 3. a9-4 — Reference label gated by `showScores` (survives, Medium)

- `showScores = internal && !publicLookup`
  (`poc/src/web-score.mjs:1093`); `internal` is
  `audience === 'internal'` (`:1065`). External audience and every
  publicLookup view therefore hide scores.
- The only "reference" wording sits in the gated 配点 row:
  `...(showScores ? [['配点', ...]] : [])` (`:745`, inside
  `findingView` at `:728`), and `points`/`scoreKind` are likewise
  stripped (`:761`). External detail rows keep 証跡ID・確度・観測値・
  判定の根拠 etc. with no unscored/reference marker.
- `specStatusLabel` ("要確認・参考" for unscored `missing`,
  `specStatusOf` `:716-727` area) is computed into the model but no
  renderer consumes it (grep: zero hits in
  `poc/src/web-report.mjs` / `poc/src/render.mjs`, 2026-12-13), and
  it does not fire for `observed` crawl rows anyway. The external
  summary is also absent (`view` only when internal, `:1091`), so
  the unscored count line (`:540`) never reaches external readers.

Smallest design: add one ungated detail row in `findingView`
(e.g. `['区分', '参考情報（採点・優先度対象外）']`) whenever
`check.scoreKind === 'unscored'` (covers all three crawl ids via
`scoreNote`), independent of `showScores`; keep `points`/`scoreKind`
fields gated. Regression test: external-audience detailed report
shows the row for `subpage-headers` observed/missing and for
robots/sitemap observed; internal view unchanged apart from the row.

Waive-or-fix: **fix or waive before crawl5 build** (same condition
as a9-2). Unify wording with the internal 採点外（参考・棚卸し）
label so the two surfaces cannot drift.

## 4. Crawl consent gate (C2, tasking name Z10)

Sequence inside `poc/src/web-audit.mjs:612-660`, after the
`inspectCrawl && address && markup` gate (`:612`) and budget check
(`:613-614`). Lines re-verified 2026-12-13. **Restore closed
2026-12-13:** the `skippedReason` branch that concurrent edits had
dropped is restored in `crawlChecksOf`
(`poc/src/web-crawl.mts:211-236`; compiled
`poc/src/web-crawl.mjs:174-199`), called from
`poc/src/web-audit.mjs:644`:

| Consent source state | Behaviour |
|---|---|
| None configured (`effectiveConsentRecord === undefined`) | Gate dormant; flag-gated crawl proceeds unchanged. This is today's production shape (§6). |
| Configured + `link-check` allowed for host | Crawl proceeds (`crawlSite`, `:649-653`). Getter-function records (routes style) resolve identically. |
| Configured + denied/missing/expired | No fetch (`fetchPage`/`fetchText` never called); three `unconfirmed` rows carrying the skip reason. **Reason restored (closed 2026-12-13):** the audit passes `skippedReason` (`poc/src/web-audit.mjs:644`) and `crawlChecksOf` handles it (`poc/src/web-crawl.mts:211-236`; `poc/src/web-crawl.mjs:174-199`) — each row states the reason instead of a generic fetch-failure shape. Top page only. |
| Configured + getter/check throws | Fail-closed skip (`check-error` reason set at `poc/src/web-audit.mjs:638`, then carried by the same restored `skippedReason` branch); audit continues — never a fetch, never an abort of the rest. |

Judgement is `checkConsentForDiagnosis(record, host, 'link-check', now)`
(`:632-633`), distinct from the earlier passive-check consent watch
(`createConsentWatch` in `poc/src/web-audit.mjs`) that guards
transport. Kind vocabulary: `poc/src/web-consent.mjs:22-31`
(`passive-check`, `link-check`, …). Tests by name in
`poc/test/web-crawl.test.mjs`: "crawl with consent but no link-check
consent is top-only and records the reason" (green after the
restore; fetch suppression and reason text both asserted) and
"crawl with link-check consent proceeds to subpage fetches"
(green). Reported suite counts after the restore: web-crawl 12/12
and consent 139/139 (per AK69; AK29–AK73 pending independent rerun).

Design note for the record: without `link-check`, robots/sitemap are
skipped too (whole-crawl skip), although robots.txt fetch alone is
passive-class. Conservative and denominator-preserving; keep unless
a future approval explicitly wants a robots-only probe. No change
needed for crawl5 while crawl stays off.

## 5. Remaining batch (a9-6 tails, a9-7)

- **a9-6a (Low-Medium) — `address && markup` gate still silent.**
  If `inspectCrawl` is on and budget > 0 but address/markup are
  missing, `crawlChecks` stays empty (`poc/src/web-audit.mjs:612`) —
  not even `unconfirmed` rows, unlike the throw path (`:655-660`)
  and consent path (`:638-641`). Smallest fix: emit the same trio
  (`failedCount: 1` shape) when the gate fails in detailed mode.
  Waive-or-fix before crawl5 only if crawl is env-enabled there;
  otherwise defer with a note.
- **a9-6b (Low) — No display-layer simple gate.** Generation-side
  exclusion is correct (budget 0 + `selectModeChecks`,
  `poc/src/web-mode-policy.mjs:10-17`), but a hand-fed `simple`
  report containing crawl checks renders them normally:
  `commonIds` splits only when `mode === 'detailed'`
  (`poc/src/web-score.mjs:1110`). Optional defence-in-depth: drop
  `CRAWL_REFERENCE_IDS` in `buildAuditReportModel` when
  `mode === 'simple'`, pinned by one test. Deferrable.
- **a9-7 (Low) — Wording accuracy.** (i) Sitemap `unconfirmed`
  observed value is one fixed string for every cause
  (`poc/src/web-crawl.mjs:212`) while robots splits by cause
  (`:192`); split sitemap likewise. (ii) `Disallow N件` (`:179`)
  counts only `User-agent: *` rules (`parseRobotsPathRules`,
  `:53-71`); qualify as `* 向け`. (iii) Subpage `observed` claims
  headers "ありました" (`:235`) on presence-only checks
  (`headerPresent`, `:84-89`); add "値の妥当性は未確認" to the
  evidence (already partly covered by the scope caveat at `:236`).
  Latent: `robotsTextRead !== false` (`:175`, sitemap `:196`) treats
  omitted as read — `crawlSite` always sets booleans today; hardening
  to `=== true` is opportunistic only. Batch post-crawl5.

## 6. Defaults off (verified, three layers)

| Layer | Default | Evidence |
|---|---|---|
| Audit factory | `inspectCrawl = false` | `poc/src/web-audit.mjs:267-268` |
| Routes factory | `inspectCrawl = false`, forwarded to `createWebAudit` | `poc/src/web-audit-routes.mjs:120`, `:157` |
| Production env | `inspectCrawl` only for exact `PORTFOLIO_AUDIT_CRAWL=1` | `poc/bin/portfolio.mjs:463` |

Consent source likewise: only `PORTFOLIO_CONSENT=1`
(`poc/bin/portfolio.mjs:451`), which then requires
`PORTFOLIO_CONSENT_FILE` (`:396-399`). No deploy key sets either
variable (`securi-oss-audit-v2/DEFAULT-OFF-AUDIT.md` §3, crawl
CONFIRMED off). Budgets when enabled (`poc/src/web-crawl.mjs:2-9`):
detailed public 6 pages/depth 2; detailed own-host 10/2; legacy
no-mode non-public 10/2 (dormant behind the flag); everything else
0/0 — simple mode never crawls even with the flag on.

Crawl5 condition: keep `PORTFOLIO_AUDIT_CRAWL` and
`PORTFOLIO_CONSENT` unset in the candidate (DEPLOY-GATES G0 requires
the approval line to state env-off states,
`securi-oss-audit-v2/DEPLOY-GATES.md:364-390`). Enabling crawl later
needs its own approval and re-opens a9-2/a9-4 as must-fix.

## 7. Pre-crawl5 checklist (crawl items)

- [ ] a9-2 and a9-4: fix landed with regression tests (§2/§3
  fixtures), or explicit waive + "crawl env-off in crawl5" recorded
  in the approval line.
- [ ] a9-6a: fix or waive (waive valid only while crawl stays off).
- [ ] Candidate env verified: neither `PORTFOLIO_AUDIT_CRAWL` nor
  `PORTFOLIO_CONSENT` set (names only, never values printed).
- [x] Consent-skip reason restored (§4, **closed 2026-12-13**):
  `skippedReason` branch in `crawlChecksOf`
  (`poc/src/web-crawl.mts:211-236`; `poc/src/web-crawl.mjs:174-199`;
  caller `poc/src/web-audit.mjs:644`) with its test green —
  web-crawl 12/12 + consent 139/139 per AK69 (AK29–AK73 pending
  independent rerun; quiescent rerun still gates below).
- [ ] Targeted suites green at build time (`web-crawl`, `web-score`,
  `web-report`). Observed late 2026-12-13 (tree under concurrent
  edit): 143/144 across crawl/assets/score/report suites, with the
  single failure's identity changing between runs (first the
  `web-report.test.mjs` HTML/PDF metadata test, later the crawl
  consent-reason test, now resolved by the §4 restore) — resolve or
  waive whichever is red at build time; quiescent full rerun still
  gates.
- [ ] Post-switch own-domain diagnosis shows no crawl rows while
  env-off (HTML/PDF agreement check in DEPLOY-GATES G0).

## Verdict

Display residuals are narrowed to a9-2 + a9-4 (Medium, fix-or-waive
before crawl5 build) plus the §5 Low batch. Consent gate (C2) is
sound and fail-closed with a source present; defaults-off holds at
factory, routes, and env layers. Nothing here blocks a crawl5 image
that keeps crawl env-off, provided the approval line records the
waivers above.
