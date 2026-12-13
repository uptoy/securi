# DOCS-INDEX-AUDIT — Securi docs index and stale-claim audit (read-only)

- Snapshot: 2026-12-13 22:34 JST. Scope: every `.md` under `securi-oss-audit-v2/` (66 files)
  plus root `README.md`, `RESUME.md`, `REMAINING-2026-12-13.md`, `REPORT_DESIGN.md`
  (70 files, 16,504 lines at snapshot). This file is the 67th audit-dir doc and is
  excluded from its own counts.
- Method: line counts by `wc -l`; full-text search for the six claim types below;
  ground truth re-checked live (`find poc/src`, `docker images` / `docker image inspect`,
  `poc/TYPESCRIPT.md`, `RESUME.md` tail). No audited doc was edited.
- Caveat: sibling agents were still writing during this audit (e.g. `BENCH-MISS-*`,
  `JUICE-GT-VERIFY`, `PARITY-PROTOCOL`, `OSS-UNUSED-REAUDIT` grew between passes).
  Line counts and line refs are as of the snapshot; re-run `wc -l` before acting.
- Reading rule found: `RESUME.md`, `REMAINING-2026-12-13.md` and `FINAL-REPORT-DRAFT.md`
  use append-only correction sections (追記). Bodies are deliberately unrewritten
  history. Always read the tail addenda first; body numbers without a tail check
  will mislead. This audit flags both the stale body claim and whether a tail
  correction already supersedes it.

## Verified current facts (2026-12-13 22:34 JST) — the yardstick for every flag below

1. **TypeScript: 51/73.** `poc/src` holds 51 `.mts` and 73 `.mjs` (51 generated pairs,
   0 `.mts`-only, 22 `.mjs`-only, 0 orphans; ~70%). Matches `poc/TYPESCRIPT.md`
   progress section. Any "current" claim of 48/73, 46/73, 42/73, 39/73, 38/73 or
   33/68 is superseded. (Historical dated snapshots are flagged P3, not errors.)
2. **Deploy candidates: staged7/rebuild7 are STALE, not current.** W3-295: staged7
   differs from current `poc/src` in 7 modules. Newest local amd64 images at snapshot:
   `securi-engine:staged9-20261213-amd64` (`285a887b…`) and
   `securi-poc-basic:rebuild10-20261213-amd64` (`8667ab00…`); rebuild9/staged8 exist
   but carry their own staleness caveats. Any doc naming staged7/rebuild7 (or
   staged8/rebuild8, rebuild5/staged5) as latest/current candidate is stale.
3. **Production host: `ik1-411-37579.vs.sakura.ne.jp` (153.127.26.83:22), ED25519
   `SHA256:nzfmwxw9r38vMDWkYphYuqmoyVwsWnLYRhpBVwZ312E`.** `xs308733.xsrv.jp:10022`
   (162.43.101.21) is a different server; do not use (`RESUME.md:352`). No audited
   doc presents xs308733 as the prod host — the only mention is that correction.
4. **Full suite: 1600 tests, 1599 PASS / 0 FAIL / 1 SKIP** (latest recorded in
   `poc/TYPESCRIPT.md`, at `web-reputation`/`web-dns` migrations). Chain:
   1572 (1571 PASS) → 1576 (1575 PASS, quiet rerun2 clean) → 1582 (1581 PASS) →
   1600 (1599 PASS). Claims of 1045, 1494/6-fail, or 1572/1576 as latest are stale.
5. **Web-Check amd64: no amd64 image exists; blocked, not ready.** `bindfix2`
   (`42ca3c7b…`, both tags) is arm64-only, verified by `docker image inspect`.
   amd64 build on this M1 fails (QEMU `qemu64` lacks AVX2/BMI/FMA; esbuild/Rollup/
   sharp prebuilts SIGILL; Rosetta non-functional). Correct path: native amd64 host
   or CI build, then load to VPS. Docs stating this are current; risk is only
   readers inferring the bare `bindfix2` tag is amd64-capable.
6. **Production digest: `securi-portfolio:sakura-display-crawl4` =
   `sha256:fd6fae77c2ea10c8fcb0841d39589c87304d07298314d3f3611d5c944499569b`**
   (`RESUME.md:354,356`, switched in; rollback `securi-crawl3-rollback-20261213`).
   `sha256:220c2019…` (crawl3) is now the rollback image. Every "current prod =
   crawl3 / 220c2019…" claim is stale — including hard-coded G0 equality gates,
   which will now fail against live prod.

Flag codes used in the index: **TS** = TS count, **CAND** = staged7/rebuild7-as-current,
**HOST** = xs308733-as-prod, **SUITE** = 1045/1572-era suite numbers, **WC64** =
web-check amd64 status, **DIG** = prod digest 220c2019-as-current. `—` = clean for
these six facts (not a claim that the file is free of other drift).

## Index (all files, snapshot line counts)

| File | Lines | Title (first heading, shortened) | Stale flags |
|---|---:|---|---|
| `README.md` (root) | 117 | securi/: local OSS diagnostic lab | — (dated 2026-12-12 lab record; see §P3) |
| `RESUME.md` (root) | 357 | State file: aigent-ace.com tools (poc) | TS, SUITE, DIG |
| `REMAINING-2026-12-13.md` (root) | 267 | Remaining tasks (re-verified 2026-12-13) | TS, CAND, SUITE, DIG |
| `REPORT_DESIGN.md` (root) | 151 | Diagnostic report design (draft) | — |
| `securi-oss-audit-v2/00-GOAL.md` | 13 | Securi: full OSS inventory goal | — |
| `securi-oss-audit-v2/01-AGENT-ORCHESTRATION.md` | 25 | Parallel execution plan | — |
| `securi-oss-audit-v2/02-CURRENT-STATE-AUDIT.md` | 7 | Current-state audit (brief) | — |
| `securi-oss-audit-v2/03-OSS-INVENTORY.md` | 11 | Full OSS reality audit (brief) | — |
| `securi-oss-audit-v2/04-OSS-WEB-CHECK.md` | 13 | Web-Check detailed audit | — |
| `securi-oss-audit-v2/05-OSS-WHATWEB.md` | 13 | WhatWeb detailed audit | — |
| `securi-oss-audit-v2/06-OSS-WEBAPPANALYZER.md` | 13 | WebAppAnalyzer detailed audit | — |
| `securi-oss-audit-v2/07-OSS-RETIREJS.md` | 13 | Retire.js detailed audit | — |
| `securi-oss-audit-v2/08-OSS-TESTSSL.md` | 13 | testssl.sh detailed audit | — |
| `securi-oss-audit-v2/09-OSS-OBSERVATORY.md` | 13 | HTTP Observatory detailed audit | — |
| `securi-oss-audit-v2/10-OSS-PLAYWRIGHT.md` | 13 | Playwright detailed audit | — |
| `securi-oss-audit-v2/11-OSS-ZAP.md` | 13 | OWASP ZAP detailed audit | — |
| `securi-oss-audit-v2/12-OSS-NUCLEI.md` | 13 | Nuclei detailed audit | — |
| `securi-oss-audit-v2/13-OSS-WPSCAN.md` | 13 | WPScan detailed audit | — |
| `securi-oss-audit-v2/14-OSS-WAPITI-NIKTO.md` | 13 | Wapiti/Nikto detailed audit | — |
| `securi-oss-audit-v2/15-OSS-SCA-SAST.md` | 13 | Trivy/OSV-Scanner/Semgrep audit | — |
| `securi-oss-audit-v2/16-URL-DIAGNOSTIC-SPEC.md` | 15 | URL-only diagnostic spec | — |
| `securi-oss-audit-v2/17-INTEGRATION-ENGINE.md` | 11 | Integration judgement engine | — |
| `securi-oss-audit-v2/18-TYPESCRIPT-SCHEMA.md` | 9 | Type contract | — |
| `securi-oss-audit-v2/19-FALSE-POSITIVE.md` | 3 | Judgement precision | — |
| `securi-oss-audit-v2/20-VULNERABILITY-DATABASE.md` | 2 | Vulnerability info mgmt | — |
| `securi-oss-audit-v2/21-COMPETITOR-BENCHMARK.md` | 11 | Precision / competitor compare | — |
| `securi-oss-audit-v2/22-TEST-ACCEPTANCE.md` | 2 | Acceptance criteria | — |
| `securi-oss-audit-v2/23-SECURITY-LICENSE.md` | 9 | Permissions/license/scope | — |
| `securi-oss-audit-v2/24-UI-REPORT-QUALITY.md` | 2 | UI/report quality | — |
| `securi-oss-audit-v2/25-DEPLOYMENT-COMPLETION.md` | 16 | Deliverables/completion terms | — |
| `securi-oss-audit-v2/APPROVAL-DECISION-SHEET.md` | 24 | Approval decision sheet (1 page) | CAND, DIG |
| `securi-oss-audit-v2/APPROVALS-PENDING.md` | 457 | Approval-waiting list (user edition) | TS, CAND, SUITE, DIG (+WC64 correct) |
| `securi-oss-audit-v2/ASM-HISTORY-DESIGN.md` | 632 | ASM history design | — |
| `securi-oss-audit-v2/BENCH-MISS-CLASSIFICATION.md` | 369 | Bench-synth miss classification | — |
| `securi-oss-audit-v2/BENCHMARK.md` | 725 | Benchmark inventory | — |
| `securi-oss-audit-v2/CLOUDRUN-CLEANUP.md` | 225 | Cloud Run cleanup prerequisites | — (legacy-scoped, correct) |
| `securi-oss-audit-v2/DEFAULT-OFF-AUDIT.md` | 695 | Default-off audit | DIG (1 line; CAND/WC64 current) |
| `securi-oss-audit-v2/DEPLOY-CONSISTENCY.md` | 300 | Deploy consistency audit | CAND, SUITE |
| `securi-oss-audit-v2/DEPLOY-GATES.md` | 279 | Deploy gates / approval procedures | SUITE, DIG |
| `securi-oss-audit-v2/FINAL-REPORT-DRAFT.md` | 198 | Final session report skeleton | TS, CAND, DIG (+WC64 correct) |
| `securi-oss-audit-v2/GIT-NESTED-INVENTORY.md` | 424 | Nested git inventory | — |
| `securi-oss-audit-v2/IMAGE-INVENTORY.md` | 427 | Docker image inventory | — (addenda correct; see P3 chain note) |
| `securi-oss-audit-v2/INTEGRATION-GAPS.md` | 136 | Integration gaps (draft) | — |
| `securi-oss-audit-v2/JUICE-GT-VERIFY.md` | 605 | Juice Shop ground-truth verify | — |
| `securi-oss-audit-v2/KEV-EOL.md` | 137 | KEV/EOL intel inventory | — |
| `securi-oss-audit-v2/KEV-LICENSE-SOURCE.md` | 118 | CISA KEV licence sourcing | — |
| `securi-oss-audit-v2/LAB-BINARIES.md` | 205 | Lab binaries on M1 | — |
| `securi-oss-audit-v2/LICENSE-AUDIT.md` | 73 | OSS licence audit (draft) | — (wording note P2) |
| `securi-oss-audit-v2/OSS-INVENTORY.md` | 327 | OSS inventory (draft) | — |
| `securi-oss-audit-v2/OSS-UNUSED-REAUDIT.md` | 464 | OSS unused-feature re-audit | — |
| `securi-oss-audit-v2/PARITY-PROTOCOL.md` | 1146 | Parity protocol (design only) | — |
| `securi-oss-audit-v2/PDF-CHECK.md` | 412 | PDF check | — |
| `securi-oss-audit-v2/PROBE-EVAL-TS.md` | 469 | probe/evaluate TS sign-off | — (see TS-REMAINING25 note) |
| `securi-oss-audit-v2/REMAINING-DELTA.md` | 120 | REMAINING delta | DIG (historical delta; P2) |
| `securi-oss-audit-v2/REMAINING-ROUND4-DRAFT.md` | 75 | REMAINING round-4 draft | TS/CAND as dated draft (P3) |
| `securi-oss-audit-v2/REMAINING-ROUND5-DRAFT.md` | 74 | REMAINING round-5 draft | TS, CAND, SUITE as draft (P2/P3) |
| `securi-oss-audit-v2/REVIEW2-FIX-CHECK.md` | 163 | REVIEW2 fix check | — |
| `securi-oss-audit-v2/REVIEW3-LOW-TRIAGE.md` | 191 | REVIEW3 LOW triage | — |
| `securi-oss-audit-v2/REVIEW3.md` | 310 | REVIEW3 critical review | — |
| `securi-oss-audit-v2/REVOCATION-WIRING.md` | 556 | Offline CRL wiring | — |
| `securi-oss-audit-v2/SECRET-SCAN.md` | 1518 | Secret-content scan | — (path `:73` hit is a false positive) |
| `securi-oss-audit-v2/STRAY-PROCS.md` | 149 | Stray process/container inventory | — (historical obs.; P3 note) |
| `securi-oss-audit-v2/TLS-GAP.md` | 334 | TLS coverage gap audit | — (`51 pass` = targeted tests, not TS count) |
| `securi-oss-audit-v2/TS-NEXT.md` | 182 | TS next migration candidates | TS dated snapshot 39/73 (P3) |
| `securi-oss-audit-v2/TS-REMAINING25-TRIAGE.md` | 171 | Triage of 25 unmigrated modules | TS denominator now 22 (P1) |
| `securi-oss-audit-v2/URL-COVERAGE.md` | 151 | URL-only check matrix | — |
| `securi-oss-audit-v2/VPS-LIMITS-AUDIT.md` | 472 | VPS limits audit | — |
| `securi-oss-audit-v2/VPS-RESOURCES.md` | 924 | VPS resources (read-only plan) | DIG (G0 gates; P0) |
| `securi-oss-audit-v2/WAVE1-DELTA.md` | 54 | Wave-1 delta, still open | DIG (P2) |
| `securi-oss-audit-v2/WEBCHECK-WIRING.md` | 1029 | Web-Check wiring plan | — (WC64 analysis current) |
| `securi-oss-audit-v2/DOCS-INDEX-AUDIT.md` (this file) | — | Docs index audit | self (excluded from totals) |

Totals at snapshot: 66 audit-dir files + 4 root files = 70 indexed files, 16,504 lines.
Non-Markdown neighbours not indexed (for orientation only): `OSS-FEATURES.csv`,
`OSS-FEATURES.json` in the audit dir. Root `poc/TYPESCRIPT.md` is outside scope but
is the TS/suite source of truth cited below.

## Per-file stale items (only files with findings; line refs at snapshot)

### `RESUME.md` (root, 357 lines) — TS, SUITE, DIG; HOST correct

- `RESUME.md:337` [SUITE] "全体テスト1045件合格まで確認済み" — superseded by its own
  tail correction at `:343` (1576) and now by 1600. Self-corrected in file; P2.
- `RESUME.md:343` [SUITE] "全体テストは1576件中1575件PASS…これが最新値" — was latest
  at 21:36; superseded by 1582 then 1600 in `poc/TYPESCRIPT.md`. P1.
- `RESUME.md:344` [TS] "TypeScript移行は48/73（約66%）…未移行25件" — now 51/73, 22
  unmigrated. P1.
- `RESUME.md:345` [DIG] "本番は…crawl3（220c2019…330行）のまま変更なし" — directly
  contradicted by `:354-356` (crawl4 `fd6fae77…` switched in). Internal
  contradiction; fix by deleting/qualifying `:345`. P0.
- `RESUME.md:330` [DIG, historical] crawl3 deploy record — accurate history; keep,
  but readers must not cite as current prod. `RESUME.md:353` G0 confirm of 220c2019
  was pre-switch and accurate then; now historical. P3 (banner only).
- `RESUME.md:352` [HOST, correct] Names `ik1-411-37579…:22` as prod and
  `xs308733.xsrv.jp:10022` as a different, never-use server. No fix.

### `REMAINING-2026-12-13.md` (root, 267 lines) — TS, CAND, SUITE, DIG

- `REMAINING-2026-12-13.md:12` [DIG] "本番イメージは…crawl3です（RESUME.md:328）" and
  `:57` [DIG] "現行イメージは…crawl3です" — now crawl4. P0.
- `REMAINING-2026-12-13.md:13` [DIG-related] "Phase2は本番未反映です" — the crawl4
  switch (`RESUME.md:354`) shipped regex/mask/TLS/TS fixes on a v6-stage base,
  pre-`web-dns` migration; whether "Phase2反映" now counts as partial needs an
  explicit restatement, not silent carry-over. P1 (wording decision for owner).
- `REMAINING-2026-12-13.md:45` [TS] "31/66（47%）…実測は33件/68件" — early-round
  record, superseded by `:144`→`:215`→`:264` chain and now 51/73. P3 (history).
- `REMAINING-2026-12-13.md:125,144,165,178,183` [TS] 42/73 round-4 integration —
  superseded in-file by `:215` (46/73) and `:264` (48/73), both now superseded
  by 51/73. Keep as round history; add tail pointer. P3.
- `REMAINING-2026-12-13.md:142` [CAND/DIG] rebuild5/staged5・staged4 + crawl3 prod —
  round-4 snapshot, superseded by `:219` then `:266`, then staged9/rebuild10 +
  crawl4. P3 as history, P0 if cited as current.
- `REMAINING-2026-12-13.md:197` [WC64, correct] compose local-build + bindfix2
  arm64-only / amd64 SIGILL — current. No fix.
- `REMAINING-2026-12-13.md:215,241` [TS] 46/73 "確定" — superseded by `:264`, now 51/73. P2.
- `REMAINING-2026-12-13.md:219` [CAND] "rebuild7/staged7まで進んだ…最新" and `:243`
  replacement note — superseded in-file by `:266` ("いずれもSTALE…rebuild8/staged8
  が進行中"), itself superseded by rebuild9/staged9/rebuild10 + crawl4 prod. P1.
- `REMAINING-2026-12-13.md:223` [SUITE] quiet 1572/1571 "保留中" — superseded:
  rerun2 clean at 1576 (`FINAL-REPORT-DRAFT.md:196`), latest 1600. P1.
- `REMAINING-2026-12-13.md:264` [TS] "48/73（65.8%）…25件" — latest in-file TS claim,
  now 51/73, 22 remain. P1.
- `REMAINING-2026-12-13.md:265` [SUITE] "1576件…quiet再実行は保留中" — both halves
  stale (1576 superseded by 1600; quiet rerun2 already clean, though pre-W3-316/324
  snapshot). P1.
- `REMAINING-2026-12-13.md:266` [CAND] correctly demotes rebuild7/staged7 to STALE
  but stops at rebuild8/staged8 "進行中" — update tail to staged9/rebuild10. P1.

### `securi-oss-audit-v2/APPROVALS-PENDING.md` (457 lines) — TS, CAND, SUITE, DIG

- `APPROVALS-PENDING.md:58` [CAND] heading "(b) …（rebuild5 / staged系最新候補）" —
  two generations behind; body at `:60` still spec'd on crawl3. P0 (approval text).
- `APPROVALS-PENDING.md:60` [DIG] "現行本番イメージは…crawl3（220c2019…）" — now
  crawl4 `fd6fae77…`; rollback target changed to `securi-crawl3-rollback-20261213`.
  P0.
- `APPROVALS-PENDING.md:251` [TS] "`poc/src/` は `.mts` 39件と `.mjs` のみの34件"
  — now 51/22. The probe/evaluate deferral argument may stand, but its numeric
  premise is 12 migrations old. P1.
- `APPROVALS-PENDING.md:361` [CAND/DIG] "在庫はrebuild5とstaged4最新…crawl3が未反映"
  — superseded by its own refresh at `:374-382`, itself stale (see next). P1.
- `APPROVALS-PENDING.md:376-377` [CAND] candidate table lists rebuild7/staged7 as
  the (b) candidates — both STALE (staged7 confirmed W3-295). Replace with
  staged9/rebuild10 digests after re-inspect. P0.
- `APPROVALS-PENDING.md:381` [WC64, correct] bindfix2 arm64-only, amd64 SIGILL
  unreproduced-parent-report, VPS cannot run it. No fix; keep the "未再現" hedge.
- `APPROVALS-PENDING.md:382` [DIG/CAND] "本番は引き続きcrawl3…rebuild7/staged7に
  置き換えて読んでください" — both halves now wrong (prod crawl4; candidates
  staged9/rebuild10). P0.
- `APPROVALS-PENDING.md:387` [SUITE] "全1572件中1571 PASS…生成46モジュール" —
  now 1600/1599, 51 modules. P1.
- `APPROVALS-PENDING.md:455` [SUITE] "quiet suite 1571/1572の完了メモで解消" —
  update closure evidence to rerun2 (1576) + latest 1600. P2.
- Host refs (`:60,:72,:75,:420,:436` + fingerprint) use Sakura/`securi.aigent-works.com`
  correctly; xs308733 never appears. No HOST fix.

### `securi-oss-audit-v2/VPS-RESOURCES.md` (924 lines) — DIG (P0, safety gates)

- `VPS-RESOURCES.md:52-54` [DIG] "Latest recorded production image: crawl3 /
  `220c2019…`" — now crawl4. P0.
- `VPS-RESOURCES.md:803-804` [DIG] Block D "Expected current image: crawl3 …
  `220c2019…`"; `:819-821` verdict rule "both equal `220c2019…`"; `:909-911` G0
  checklist item 4 same equality. Against live prod (crawl4) all three now
  hard-fail. Either update expected digest to `fd6fae77…` with a dated note, or
  (safer) change the rule to "record actual three-route IDs; stop on mismatch
  between routes, compare to RESUME latest" so the gate survives future switches.
  P0 — do not run G0 from this text as-is.
- `:814,:820,:823` inspect commands hard-code the crawl3 tag — same fix. P0.
- Host/resource facts (2 GiB, 4 GiB swap, fingerprint) unaffected. No HOST fix.

### `securi-oss-audit-v2/DEPLOY-GATES.md` (279 lines) — SUITE, DIG

- `DEPLOY-GATES.md:48` [DIG] "Latest recorded production image is crawl3 /
  `220c2019…`" + "Phase 2 wiring not reflected in production" — prod is now
  crawl4 (partial reflection, see REMAINING `:13` note). P0.
- `DEPLOY-GATES.md:227` [DIG] refresh note "remains crawl3 per gate (b)" and
  `:266` table "Prod is `sakura-display-crawl3`" — both stale. P0/P1.
- `DEPLOY-GATES.md:243-249` [SUITE] "last reported snapshot is 1494 pass / 6 fail…
  recorded here as the current reported snapshot… quiescent rerun still pending"
  — superseded by 1572→1576 rerun2-clean→1582→1600 (1599 PASS). The "treat suite
  as not yet clean evidence" caution should be rewritten to the current caveat:
  1600-suite is clean but post-dates the crawl4 snapshot base. P1.
- `DEPLOY-GATES.md:220-223` candidate digests (bindfix/rebuild4/staged3) are a
  dated refresh snapshot — history, P3; `:231-235` staged2/staged3 39-module
  count likewise dated. Do not cite as current candidates.

### `securi-oss-audit-v2/FINAL-REPORT-DRAFT.md` (198 lines) — TS, CAND, DIG

- `FINAL-REPORT-DRAFT.md:13` [CAND] "最新タグは staged7…/rebuild7…" (§1 body) —
  self-corrected at `:180` (staged7 STALE, W3-295) but §1 still reads as current
  to a skimmer. Add pointer banner in §1. P1.
- `FINAL-REPORT-DRAFT.md:14` [CAND-related] staged7 manifest 41-module smoke note —
  dated 21:30 snapshot; superseded by staged8/rebuild8/9/10 smokes in
  `IMAGE-INVENTORY.md`. P2.
- `FINAL-REPORT-DRAFT.md:15` [DIG] "本番イメージは引き続きcrawl3…本番反映は未実施" —
  no tail correction for the crawl4 switch; contradicted by `RESUME.md:354-356`.
  P0.
- `FINAL-REPORT-DRAFT.md:111,113` [TS] "48/73…2026-12-13 21:32 JSTに再集計" and
  `:182,:187` repeats — now 51/73. Dated correctly, but §7 headline will be
  quoted without the date. P1.
- `FINAL-REPORT-DRAFT.md:120` [CAND] "現行候補はrebuild7/staged7" (§8 body) — same
  stale-as-current pattern as `:13`; tail `:180-181` demotes staged7 but stops
  at staged8-in-flight. Extend tail to staged9/rebuild10. P1.
- `FINAL-REPORT-DRAFT.md:121,155` [WC64, correct] bindfix2 arm64-only, amd64
  SIGILL 【保留】. No fix.
- `FINAL-REPORT-DRAFT.md:158,172` [CAND] "IMAGE-INVENTORY再棚卸し保留（staged7/
  rebuild7は追補後）" — inventory has since absorbed staged8/rebuild8/rebuild9
  addenda (`IMAGE-INVENTORY.md:347-427`); staged9/rebuild10 still unrecorded
  there. P2.
- Suite handling (`:183,:188` retained 【保留】, `:196-198` rerun2-clean解消 with
  pre-W3-316/324 caveat) is honest and current for 1576; only the 1600 latest
  is missing. P2.

### `securi-oss-audit-v2/APPROVAL-DECISION-SHEET.md` (24 lines) — CAND, DIG

- `APPROVAL-DECISION-SHEET.md:3` [CAND] "(b)…配備候補`staged8`はW3-301保留中…
  `staged7`は陳腐化" — staged8 has since built (`7dce51eb…`) and been superseded
  by staged9; "digest未確定" is false. P1.
- `APPROVAL-DECISION-SHEET.md:9` [DIG/CAND/WC64] (b) row: "現行本番digest crawl3 =
  `220c2019…`も照合（不一致時は停止）" + staged8/W3-301 + Rosetta-fix path —
  digest gate now fails live prod; candidate is staged9/rebuild10; Rosetta path
  should be demoted below native/CI build (unverified end-to-end). P0 (digest),
  P1 (candidate/path). WC64 facts themselves (QEMU SIGILL, Rosetta broken) correct.

### `securi-oss-audit-v2/DEPLOY-CONSISTENCY.md` (300 lines) — CAND, SUITE

- `DEPLOY-CONSISTENCY.md:268` [CAND] "HEALTHCHECK verified healthy on staged7
  engine + rebuild7 basic" — true as a dated smoke, stale if cited as current
  candidate evidence; staged7 is STALE. Qualify with date + STALE warning. P1.
- `DEPLOY-CONSISTENCY.md:273-274` [SUITE] "PASS 1571/1572 pre-regexfix. Rerun2
  pending (W3-292)" — rerun2 landed clean (1576); latest 1600. P1.
- `DEPLOY-CONSISTENCY.md:277-278` [CAND] "Pending: staged7 staleness check
  (W3-295). Do not claim deploy-ready while W3-292 and W3-295 remain pending" —
  both resolved (W3-295 = STALE confirmed; W3-292 = clean). Rewrite to
  "staged7/rebuild7 must not be deployed; use staged9/rebuild10 + fresh rerun
  evidence". P1.

### `securi-oss-audit-v2/DEFAULT-OFF-AUDIT.md` (695 lines) — DIG (1 line only)

- `DEFAULT-OFF-AUDIT.md:432` [DIG] "live production image (`…crawl3`)" in §3.5 —
  now crawl4; the UNKNOWN it raises (does live image ship `web-crawl.mjs`?) must
  be re-asked against crawl4. P2. Everything else current: staged9/rebuild10
  refs (`:64-65,:233,:372,:674`), WC64 block (`:153-187` no amd64 image, SIGILL
  analysis, native/CI path) correct. Tail sections referencing crawl3 as a
  *contents* question (included fixes) should be rechecked against crawl4's
  v6-stage base (`RESUME.md:354`) before reuse.

### Remaining flagged files (short entries)

- `securi-oss-audit-v2/TS-REMAINING25-TRIAGE.md:1,4-5` [TS] Title/input assume
  "25 unmigrated / 48 migrated of 73" — now 22 remain of 51 migrated. Per-module
  rows for already-migrated modules (common/policy/normalize family, web-dns,
  web-reputation, web-eol, tls-reference, carpathian-*) need strike-through/next
  triage pass; risk ratings for the still-open 22 remain usable. P1.
- `securi-oss-audit-v2/TS-NEXT.md:1-18` (snapshot 2026-12-13 21:09 JST) [TS]
  39/73 ranking snapshot — superseded by 51/73; several "next" candidates have
  since landed. P3 (keep as dated snapshot; do not plan from it).
- `securi-oss-audit-v2/REMAINING-ROUND5-DRAFT.md:34,38,42,59,61,68` [TS/CAND/SUITE]
  Draft claims (46/73確定; rebuild7/staged7最新; 1572 quiet保留中) — all superseded
  via `REMAINING-2026-12-13.md` rounds + tail. P2: mark draft superseded wholesale
  rather than patching line by line. `:16` WC64/compose note correct.
- `securi-oss-audit-v2/REMAINING-ROUND4-DRAFT.md:34,38,75` [TS/CAND] 39–42/73 +
  rebuild5/staged5 snapshot — dated draft history. P3.
- `securi-oss-audit-v2/REMAINING-DELTA.md:53,112,120` [TS/DIG] "33/68/73" refresh
  target + "RESUME still records crawl3 as production" — delta-era records,
  superseded. `:50` test-file counts (73 tests) likewise dated. P2/P3.
- `securi-oss-audit-v2/WAVE1-DELTA.md:20` [DIG] "Production 401, `sakura-display-
  crawl3` operation…" — now crawl4 operation. P2.
- `securi-oss-audit-v2/IMAGE-INVENTORY.md` [CAND chain, bodies correct] `:308-326`
  correctly marks staged7 STALE; `:347-365` staged8 and `:367-382` rebuild8 carry
  honest caveats; `:405-427` rebuild9. Missing: staged9/rebuild10 addendum
  (images exist locally). Add one append-only section; do not rewrite history. P2.
- `securi-oss-audit-v2/STRAY-PROCS.md:109,141,146` [CAND, historical] rebuild7
  `eager_kapitsa` observations were accurate when taken; `:146` "superseded by
  rebuild8" is itself superseded (rebuild9/10). P3 note only.
- `securi-oss-audit-v2/LICENSE-AUDIT.md:6` [wording] "`bundle` = shipped in the
  Cloud Run image" — production shape is now the Sakura thin image; update the
  key definition at next licence pass. No factual licence conclusion affected. P2.
- `securi-oss-audit-v2/PROBE-EVAL-TS.md` — no hits for the six facts; its
  probe/evaluate deferral still references the pre-51 unmigrated set via
  `TS-REMAINING25-TRIAGE`/`APPROVALS-PENDING §10(j)`. Fix the denominator at the
  source docs above, not here. P3 pointer.

### Clean files (no hits for any of the six facts) and near-miss false positives

Clean with no per-line notes needed: `README.md` (2026-12-12 dated lab record —
see P3 banner note; contains no prod-digest/TS/suite claims and correctly defers
to `poc/README.md` for current artifacts), `REPORT_DESIGN.md` (design draft, no
operational claims), `00-GOAL.md`–`25-DEPLOYMENT-COMPLETION.md` stubs (goal/spec
text; `00-GOAL` 2 GB/4 GiB context still true), `ASM-HISTORY-DESIGN.md`,
`BENCH-MISS-CLASSIFICATION.md`, `BENCHMARK.md`, `CLOUDRUN-CLEANUP.md` (correctly
legacy-scoped; current-prod pointers to Sakura are right), `GIT-NESTED-INVENTORY.md`,
`INTEGRATION-GAPS.md` (`:119` Cloud Run Dockerfile path is a source-path citation,
not a current-prod claim), `JUICE-GT-VERIFY.md`, `KEV-EOL.md`,
`KEV-LICENSE-SOURCE.md`, `LAB-BINARIES.md`, `OSS-INVENTORY.md`,
`OSS-UNUSED-REAUDIT.md`, `PARITY-PROTOCOL.md`, `PDF-CHECK.md`,
`REVIEW2-FIX-CHECK.md`, `REVIEW3-LOW-TRIAGE.md`, `REVIEW3.md`,
`REVOCATION-WIRING.md`, `URL-COVERAGE.md`, `VPS-LIMITS-AUDIT.md`,
`WEBCHECK-WIRING.md` (WC64 §12 analysis current; `:994-1016` native/CI path
preferred — consistent with fact 5).

False positives explicitly cleared so fixers do not chase them: `TLS-GAP.md:283,331`
"51 pass" (targeted TLS tests, not TS migration count); `SECRET-SCAN.md:825`
`:73` (test file path); `REVIEW3.md:135`, `TLS-GAP.md:29`,
`REVIEW3-LOW-TRIAGE.md:50,55` "547" (source line numbers, not suite counts);
`WEBCHECK-WIRING.md:327,666,770` `:51-54` (code line refs); all `web-*.mts:NNN`
citations. **HOST verdict: zero stale claims.** The string `xs308733` occurs
exactly once in the indexed docs (`RESUME.md:352`, correctly negated). Grep any
new runbook/deploy script for it before use — docs are clean, scripts were out
of scope. **WC64 verdict: zero stale positive claims.** No doc asserts an amd64
web-check image exists or runs on the VPS; the stale risk is purely presentational
(bare `bindfix2` tag without `-arm64`).

## Fix priority

Do these in order. P0 items gate any G0/deploy action taken from the docs.

- **P0-1 Prod digest crawl3→crawl4 (safety gates).** Update expected-prod digest
  to `fd6fae77…` (or preferable: route-relative G0 rule) in `VPS-RESOURCES.md`
  `:54,:804,:814,:820-823,:910`, `APPROVALS-PENDING.md:60,:382`,
  `DEPLOY-GATES.md:48,:227,:266`, `APPROVAL-DECISION-SHEET.md:9`,
  `FINAL-REPORT-DRAFT.md:15`, root `REMAINING-2026-12-13.md:12,:57`, and delete or
  qualify `RESUME.md:345`. Record rollback as `securi-crawl3-rollback-20261213`.
- **P0-2 Candidate generation.** Replace staged7/rebuild7 (and staged8/rebuild8,
  rebuild5/staged5) "latest/current" claims with staged9/rebuild10 after fresh
  `docker image inspect` + drift check, in `APPROVALS-PENDING.md:58,:376-377,:382`,
  `APPROVAL-DECISION-SHEET.md:3,:9`, `FINAL-REPORT-DRAFT.md:13,:120` (banner +
  tail), `DEPLOY-CONSISTENCY.md:268,:277`, `REMAINING-2026-12-13.md:219,:243,:266`
  (tail update). Never deploy staged7/rebuild7.
- **P1-1 TS 51/73.** Update current claims to 51 `.mts` / 73 `.mjs`, 22 unmigrated
  in `RESUME.md:344`, `REMAINING-2026-12-13.md:264`, `FINAL-REPORT-DRAFT.md:111,113,187`,
  `APPROVALS-PENDING.md:251`; re-denominator `TS-REMAINING25-TRIAGE.md` (25→22).
- **P1-2 Suite 1600.** Update latest-suite claims to 1600 (1599 PASS/0 FAIL/1 SKIP)
  in `RESUME.md:343`, `REMAINING-2026-12-13.md:223,:265`, `APPROVALS-PENDING.md:387`,
  `DEPLOY-CONSISTENCY.md:273`, `DEPLOY-GATES.md:243-249`; note rerun2-clean (1576)
  as the quiet-window evidence and 1600 as latest recorded (see P3 recount note).
- **P1-3 Phase2-reflection wording.** Resolve `REMAINING-2026-12-13.md:13` vs the
  crawl4 partial switch: state exactly what crawl4 did/did not ship (v6-stage base,
  pre-`web-dns`) in `REMAINING` tail + `DEPLOY-GATES.md:48` + `APPROVALS-PENDING.md:60`.
- **P2 Compress/self-correct.** `RESUME.md:337` (1045, already self-corrected —
  collapse with `:343`), `REMAINING` round bodies (`:215,:264` chains — keep one
  tail line "TS 51/73, suite 1600, candidates staged9/rebuild10, prod crawl4"),
  `FINAL-REPORT-DRAFT.md` §1/§8 banners, `APPROVAL-DECISION-SHEET.md:9` Rosetta
  demotion, `DEPLOY-CONSISTENCY.md:277` resolved-pending rewrite,
  `APPROVALS-PENDING.md:455`, `DEFAULT-OFF-AUDIT.md:432` re-ask against crawl4,
  `WAVE1-DELTA.md:20`, `REMAINING-DELTA.md:112`, `LICENSE-AUDIT.md:6` wording,
  `IMAGE-INVENTORY.md` staged9/rebuild10 addendum, mark `REMAINING-ROUND5-DRAFT.md`
  superseded wholesale.
- **P3 Banners, not rewrites.** Add one-line "superseded — see DOCS-INDEX-AUDIT /
  RESUME tail" banners to dated snapshots: `TS-NEXT.md` (21:09, 39/73),
  `REMAINING-ROUND4-DRAFT.md`, `REMAINING-DELTA.md`, `STRAY-PROCS.md:146`,
  `RESUME.md:330,:353` historical records, root `README.md` (2026-12-12 lab
  record; current artifacts live in `poc/README.md`). Also recount-confirm the
  twin "1600/1599" entries in `poc/TYPESCRIPT.md` (web-reputation and web-dns
  entries repeat identical numbers — plausible only if test count froze between
  migrations; verify before citing as freeze evidence).

## Audit limits

- Six-fact scope only. Other drift (line counts inside BENCHMARK/PARITY/etc.,
  licence conclusions, binary versions) was not re-verified.
- Live prod was not re-queried over SSH in this audit; prod-digest fact 6 rests on
  `RESUME.md:354-356` + pre-switch G0 `:353`. Re-run G0 (with fixed P0 text) before
  next deploy. Local docker/TS facts were re-observed directly at snapshot.
- Line refs shift while siblings write. Re-grep (`220c2019`, `staged7`, `48/73`,
  `1572`, `xs308733`) before applying fixes.
- Post-snapshot arrivals (siblings still running): `PRECISION-GUARD.md` (280 lines,
  precision-guard design) appeared at 22:35 JST and is clean for the six facts;
  counts above do not include it. Re-run `wc -l securi-oss-audit-v2/*.md` for a
  fresh total before citing 16,504.

