# Wave-1 delta — still open

Count: **28 numbered items**.

Basis: wave-1 workflow index (results 1–24: S01–S21, critic, S01-corrected, synthesis), checked against current `REMAINING-2026-12-13.md`, `poc/TYPESCRIPT.md`, `poc/out/phase2/REMAINING-TASKS.md`, and quick code greps on 2026-12-13. No code was changed. No tests, scans, installs, or production probes were run for this delta.

Excluded, not counted (parent-directed or verified present in current code): Phase2 asset wiring, TS counts 31, S7 fix, web-check bridge, `.gitignore`; also I41/I44/`onStyleReferences`, legacy `probe.mjs` DNS pinning (`resolve4`/`NONPUBLIC`/`servername`), `poc/tools/lab/lab-normalize-bridge.mjs`, exec-level `AbortSignal` support, Retire CLI presence under `tools/retire/node_modules`, `tools/httpobs-venv/bin/python`, and `web-check/node_modules/.bin/astro`. Narrowed remnants of those areas are listed below. Parent-git claims (6 commits / 11 branches / 118 staged / 2142 lint) stay out of scope: no root `.git` exists here.

## Human approval gates (1–12)

1. **REPORT_DESIGN draft approval.** Grade/threshold use for prospects and 「確認できなかったこと」 wording are undecided. Web score v2 and CLI grade method remain ununified. Blocks display activation in items 16, 18, 19 and A23 in item 26.
2. **Observatory diff final judgment.** Still provisional in `REMAINING-2026-12-13.md:48`. No wave-1 agent inspected the diff itself.
3. **Narrowed license queue.** KEV=CC0 and endoflife=MIT are resolved and are not counted here. Still open: NVD full terms, Nikto commercial/DB republication, PSBL redistribution, Feodo/Carpathian terms, GHSA inclusion policy, and Wolfi/Chainguard if rootfs scanning is ever added.
4. **Docker commercial licence and Homebrew cask.** Human execution still required (`REMAINING-2026-12-13.md:50`). No current-file evidence closes this.
5. **DKIM selector registration.** DNS admin action still pending (`REMAINING-2026-12-13.md:51`). Code support exists; the TXT registration does not.
6. **Test key deletion.** `poc/out/_a7/osslcheck/key.pem` still exists in the current tree (names only checked; values not read).
7. **Basic-auth password strengthening.** Still listed at `REMAINING-2026-12-13.md:53`. The credential file lives outside the tree, so this check could not verify it.
8. **YR1 7-day freshness rule.** Intermediate YR1 CRL stays unverified under the Securi rule (about 38 days old when checked). The rule has no RFC basis; the leaf CRL evidence also had a 2026-12-22 `nextUpdate`. A human decision is required before any promotion.
9. **VPS automatic execution decision.** ZAP/Nuclei/Wapiti automatic paths and Trivy public-form integration remain held (`REMAINING-2026-12-13.md:40`, Q10). Loopback-only lab use is the current boundary.
10. **Phase2 production reflection and parent-serial probe.** Separate approval is still required. Production 401, `sakura-display-crawl3` operation, env projection freshness, and the real compose/Caddy state remain document-only from wave 1; this delta did not probe production.
11. **Old GCP closure.** Artifact Registry disposal (about 664MB), stopped Scheduler/budget disposition, and final billing confirmation are still undecided (`REMAINING-2026-12-13.md:75-77`).
12. **Git/GitHub gate.** Root `git init`, first commit, and push have not happened (no root `.git` today). Submodule-versus-vendor disposition for the eight nested checkouts is still undecided. `.gitignore` itself is excluded above.

## Implementation and evidence (13–28)

13. **I36 narrowed: abort wiring.** `poc/src/web-abort.mjs` and `exec.mjs` signal support now exist. But `modes.mjs` still has no signal use, and `runDetailLab` (lines 333–346) catches per-tool errors and proceeds to the next tool. `web-audit.mjs` has no abort wiring. An abort must stop subsequent tools.
14. **I37: consent in-run revalidation.** `web-consent-watch.*` is still absent. The consent ledger/store exists but is not wired into routes, audit, `run-lab`, or `modes`. There is no post-lock or pre-tool recheck and no expiry timer.
15. **I39 narrowed: Lab gate and shared policy.** Testssl/nuclei numeric bounds and nuclei port/credential stripping now exist. Still open: lab nuclei lacks modes-equivalent `-etags`/`-ni` and dangerous-tag fail-closed checks, `shell:false` is still not explicit in the lab runner, and testssl `consultSharedPolicy` remains fail-open (`testssl-runner.mjs:228-239,284-287`: unmatched policy exports, exception becomes `null`). Nuclei/Trivy/`run-lab` still do not consult `policy.mjs` `classifyTarget`.
16. **I40: finding-types integration.** `web-finding-types.mts`/`WebFinding` is still a separate draft. `web-finding-normalize.mts` duplicates its severity/classification constants. `web-types.mts` explicitly keeps them separate. No production import was found beyond tests.
17. **I43: CMS merge.** `web-cms-merge.*` is still absent. `web-cms-detect`/`web-cms-bridge`/`web-wp-detect` still have no `web-audit.mjs` import. Stage-0 decisions (header strength, independence groups, version validation, Set-Cookie use) are not fixed in a decisions document, and shadow wiring has not been done.
18. **I33+I45: severity labels and label dictionary.** `web-severity-label.*` is still absent from this copy (isolated worktree only). No `web-labels` dictionary exists. Severity rules still conflict across `normalize/common`, finding-types, finding-normalize, finding-dedup, and testssl normalization.
19. **I35: report JSON conversion.** No `web-report-json.*` module and no `/report.json` route exist. HTML/PDF/UI share an internal model, but there is no JSON schema or conversion entry point.
20. **Q6 narrowed: testssl auto-run and live revocation.** `web-audit.mjs` still has no testssl call (passive TLS only). `web-revocation` now exposes injectable `fetchAndVerify*` functions, but no real CRL/OCSP fetcher (SSRF, size, and time limits) is wired into audit/portfolio. Detailed revocation still uses saved CRL evidence only. No signed OCSP response exists because the leaf has no OCSP responder. `--phone-out` remains approval-gated.
21. **Projection staging artifacts.** Retire CLI presence is resolved, but staging outputs are still absent: no `retire-projection.json` (`poc/data/` has only `eol`, `iana-dnssec-root.keys`, `kev`), and no staged `kev-projection.json`/`eol-projection.json` with bundled licence files. The manual fetch → project → stage flow is coded but not executed or scheduled. Retire `publishedAt` clock semantics for the 45-day gate are still undecided.
22. **Lab real-binary verification and adoption decisions.** Today `command -v trivy zap.sh nuclei wapiti semgrep osv-scanner` returns nothing. Still open: ZAP binary/JDK17, passive-only plan, JVM heap cap, `*:64840` listener purpose, and `zap-baseline.py` reality; Nuclei M1 re-measurement (260s is old-machine record only); Wapiti venv (`tools/wapiti-venv` absent); Nikto licence/render wording; WPScan adoption/API-key decision (no implementation); Trivy binary/DB population, cache-dir unification, and `--include-dev-deps` decision-versus-code mismatch; Semgrep licence, binary, and `poc/tools/lab/rules/` (absent); OSV offline matcher wiring and local OSV export. WhatWeb's prior run remains uncorroborated (no saved output in `results/2026-12-12/`); WhatWeb/WebAppAnalyzer product integration itself stays excluded, and online OSV-Scanner stays rejected.
23. **Frontend a11y and UI.** Standalone report `DOC_CSS` (`web-report.mjs:406-418`) still has no `:focus-visible` and no skip link. Print CSS (`web-ui.mjs:181-186`) still does not expand closed `details`. Error focus/`aria-invalid`, summary-as-heading navigation, touch targets, and mode-comparison-versus-actual-gating mismatch remain. Real-device Safari/screen-reader checks and the 90-point/5-second comprehension measures are still unmeasured.
24. **PDF links and font embedding.** `web-report.mjs` still has no `/Annots`, no `/URI`, and no `FontFile` (grep: 0 hits). URLs are printed as text only. Font embedding still needs a human licence/dependency decision (for example OFL Noto Sans JP with subsetting).
25. **Deploy runbook, rollback, and restore.** `poc/deploy/sakura/README.md`, `rollback.sh`, and `backup.sh` are still absent. No in-tree sakura Caddyfile/compose exists. SSH host-key pinning (`SHA256:nzfmwxw9...`), full-loss restore drill, Caddy update observation, and OS updates are still not done. A21 is counted in item 26; this item is the runbook/scripts/drill itself.
26. **Design documents A16, A19–A26 (9 files).** Still absent. Current `poc/out/phase2/` holds a1–a15, a17, a18 only. This covers independent review, TS safety audit, cross-cutting summary, A21 reflection runbook design, crawl residual design, scoring-v3 correction, integration-test design (A24), shared Lab policy design (A25), and asset-budget unification (A26).
27. **Document canonicalisation (F3 and stale ledger).** Root `README.md:8,20` stale claims still stand, and its WhatWeb execution claim at lines 17/30 is uncorroborated. `poc/README.md:5` still gives the Cloud Run URL. `RESUME.md` head is still Cloud-Run-centric (27 mentions in the first 120 lines). `REMAINING-2026-12-13.md` still claims I42 unwired and keeps the B8-versus-Phase2-21 double-count. Fix in one docs-only pass.
28. **Precision evidence.** `poc/research/GROUND-TRUTH.md` is still absent, and the reason (never created or renamed) is unknown. `bench-synth` output still does not label whether the fallback analyzer or `web-signals analyze()` produced the result. Synthetic F1=1.000 is not real-site equivalence evidence.

## Remaining NEXT-WAVE order

This order adds no new items. It follows the wave-1 synthesis waves, minus the excluded items.

- **Decisions first:** item 1 before activating items 16, 18, 19 display behaviour; item 8 before promoting item 20 revocation; item 9 before any production active wiring in items 15 and 22.
- **Safety wiring:** items 13, 14, 15 (file-disjoint writers, as in synthesis Wave-1b/1c).
- **Findings and CMS:** item 17 stage-0 policy, then shadow wiring; items 16, 18, 19 after item 1.
- **Data and TLS:** item 21 staging (manual fetch, project, stage, 45-day verify), then item 20 fetcher/testssl design.
- **Lab verification:** item 22 only after item 9 and binary approvals, loopback only, one serial run per tool.
- **Frontend and PDF:** items 23 and 24 after item 1 wording approval.
- **Docs and precision:** item 27 in one docs-only pass at any point; item 28 before any equivalence claim.
- **Deploy last:** item 25 runbook/drill, then item 10 production reflection by parent-serial diagnosis only. Items 2–7, 11, and 12 are human or external and can proceed in parallel, subject to the dependencies above.
