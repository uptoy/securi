# DRAFT — Securi OSS Inventory (workspace evidence only)

> **【履歴】** 本書は `securi-oss-audit-v2/` の時点記録（履歴コーパス）です。現行の主張は [docs/INDEX.md](../docs/INDEX.md) の正本で確認してください。承認状態は [APPROVAL-REGISTRY](../docs/operations/APPROVAL-REGISTRY.md)、インフラの数値は [INFRASTRUCTURE](../docs/operations/INFRASTRUCTURE.md) が正本です。本文の数値や主張は、記録された時点のものとして読んでください。

Status: DRAFT. Date: 2026-12-13. Workspace: `<home>/Desktop/securi/` (M1).

Update (2026-12-13, later same day): Nuclei v3.11.1, Trivy 0.77.0 and
Wapiti 3.2.3 (`tools/wapiti-venv`) were installed on this M1 (brew + venv,
`--version` verified) and `wappalyzer` 6.10.66 was confirmed present in
`web-check` (V02). Rows 3, 6, 7 and 13 below reflect that. Installed does
not mean run-verified end-to-end: for Nuclei/Wapiti the end-to-end
lab run is still pending/in flight (LAB detail run W3-56); Trivy was
later verified on a fixture (see sync note below); see each row.

Sync (2026-12-13, later still): the Semgrep normalize adapter exists and
is wired as the 7th `lab-normalize-bridge` adapter, but the Semgrep
binary is still absent on this M1; ZAP restore/run verification is
pending (W3-70); the CISA KEV licence text is vendored and KEV
projections are staged under `poc/data/`; Trivy is end-to-end verified
on an 8-findings fixture. Rows 5, 13 and 15 and the cross-cutting list
below reflect that.

This file was compiled read-only from files in this workspace. No scans were
run and no code was edited for this inventory. "Present" below distinguishes
(a) source/checkout present in the tree on 2026-12-13 from (b) a runnable
binary on this M1 right now. Several tools recorded on 2026-12-12 in
`poc/research/A4-licenses.md` are **not found on PATH / at their recorded
paths on this M1 today**; those rows say so explicitly and do not claim the
binary is installed.

Sources used: `securi-oss-audit-v2/00-GOAL.md` … `25-DEPLOYMENT-COMPLETION.md`
(especially `03-OSS-INVENTORY.md`, `16-URL-DIAGNOSTIC-SPEC.md`,
`17-INTEGRATION-ENGINE.md`, `23-SECURITY-LICENSE.md`), `README.md` state table,
`REMAINING-2026-12-13.md`, `RESUME.md` (Q6/Q10 and replay entries),
`poc/research/OSS-INTEGRATION-MATRIX.md`, `poc/research/A1-nuclei-wapiti.md`,
`A2-zap-nikto.md`, `A3-deps-tls-retire.md`, `A4-licenses.md`,
`poc/src/modes.mjs` (TOOLS block), `poc/src/normalize/*.mjs`,
`poc/src/web-audit.mjs` imports, `poc/tools/lab/*`, and `tools/fetch-vendored.sh`.
License texts were spot-checked in-tree (e.g. `web-check/LICENSE`,
`WhatWeb/LICENSE`, `retire.js/LICENSE.md`, `http-observatory/LICENSE`,
`tools/testssl.sh/LICENSE`, `tools/nikto/COPYING`,
`tools/nuclei-templates/LICENSE.md`). Full legal verification is **not**
done here; see `poc/research/A4-licenses.md` and audit `23-SECURITY-LICENSE.md`.

Decision vocabulary (per task): `adopt` / `keep-lab` / `reference-only` / `hold`.
Mode vocabulary: `passive URL` (public URL only), `lab active` (isolated,
permissioned lab/detail only), `internal` (provided internal assets only).

## Summary table (15 OSS rows)

| # | OSS | Present? (this M1, 2026-12-13) | Version / commit in tree | Integrated into engine? | Mode | Normalizer exists? | License status | Decision |
|---|---|---|---|---|---|---|---|---|
| 1 | Web-Check | Source present (`web-check/`); server not running | 2.4.7, commit `d7b2ea8` | No — bridge draft only, not imported by `web-audit.mjs`/`modes.mjs` | passive URL (proposed, local handlers only) | Bridge only (`poc/src/web-check-bridge.mjs`); no `normalize/web-check.mjs` | MIT (in-tree LICENSE); third-party API terms unverified | reference-only |
| 2 | WhatWeb | Source present (`WhatWeb/`); not on PATH | 0.6.4, commit `d279d930` | No — comparison material only; engine uses own static detection | passive URL (aggression 1 historically) | No WhatWeb normalizer; own `web-cms-detect.mjs` is not WhatWeb | GPL-2.0 (in-tree LICENSE; SPDX variant per A4 to re-check) | reference-only |
| 3 | WebAppAnalyzer / Wappalyzer | Present in tree via web-check (V02) — `wappalyzer` 6.10.66 dependency in `web-check/package.json` with `web-check/node_modules/wappalyzer/` installed; no standalone checkout/binary on PATH | 6.10.66 (in web-check, per `web-check/node_modules/wappalyzer/package.json`) | No — present only as a web-check upstream dependency; not imported by `web-audit.mjs`/`modes.mjs` (only the `wappalyzer` INFO_LEAK regex string in `normalize/common.mjs`) | passive URL (proposed only) | No (no `normalize/wappalyzer.mjs`; regex string only) | GPL-3.0 per `web-check/node_modules/wappalyzer/package.json` `license` field; standalone upstream/DB terms for direct Securi use still to confirm | hold |
| 4 | Playwright | **Not installed locally** — no PATH binary, no `poc/package.json` dependency; pinned Docker deploy definition only | 1.57.0 / Chromium headless shell 1200, image digest `sha256:3bed4b1a…` in `poc/deploy/cloud-run/browser-replay/Dockerfile` | Partial — offline replay worker in `poc/deploy/`; not imported by `web-audit.mjs`; RESUME records VPS replay wiring (not re-verified on this M1) | passive URL (offline replay of saved HTML only; no live browsing in this evidence) | No `normalize/playwright.mjs`; replay runner + `web-lab-result.mjs` handling only | **Unverified in tree** — no LICENSE found under `browser-replay/`; do not assume upstream terms without check | keep-lab |
| 5 | OWASP ZAP | Bundle present on this M1 now — `/Applications/ZAP.app` (2.17.1 per bundle Info.plist, `zap.sh` present, checked this sync); not on PATH; **restore/run verification pending (W3-70) — not run-verified** | 2.17.1 (bundle Info.plist checked this sync; matches A2/A4/`modes.mjs` historical record) | Lab/detail only (`modes.mjs` TOOLS.zap, default lab set); not in public passive engine; VPS auto-run undecided; **restore pending (W3-70)** | lab active (activeScan in lab plan; JSON import in lab runner) | Yes — `poc/src/normalize/zap.mjs` | Apache-2.0 per A4 (2026-12-12) | keep-lab |
| 6 | Nuclei | **Installed 2026-12-13** — `/opt/homebrew/bin/nuclei` (brew), `--version` verified; templates present (`tools/nuclei-templates/`) | Binary v3.11.1 (verified 2026-12-13); templates commit `b26700f` in tree (matches `tools/fetch-vendored.sh`) | Lab/detail only (default lab set in `modes.mjs`); not bundled in common/production image per matrix; **installed, end-to-end lab run pending/in flight (W3-56) — not run-verified** | lab active | Yes — `poc/src/normalize/nuclei.mjs` (+ lab bridge) | MIT for binary and templates per A4 (2026-12-12) | keep-lab |
| 7 | Wapiti | **Installed 2026-12-13** — `tools/wapiti-venv/bin/wapiti` (wapiti3 3.2.3 in venv; matches `modes.mjs` TOOLS.wapiti path), `--version` verified | 3.2.3 (verified 2026-12-13) | Lab/detail only in `modes.mjs` (default lab set); lab runner is read-only-module gated — the two paths differ, see notes; **installed, end-to-end lab run pending/in flight (W3-56) — not run-verified** | lab active (`modes.mjs` detail) / read-only lab (`poc/tools/lab/`) | Yes — `poc/src/normalize/wapiti.mjs` | GPL-2.0-or-later code per A4; bundled-data terms unverified | keep-lab |
| 8 | Nikto | Source present (`tools/nikto/`); not on PATH as `nikto` | 2.6.1, checkout `312645d` (matches `tools/fetch-vendored.sh`; `nikto.pl` version 2.6.1) | Opt-in lab/detail only (`--tools nikto`); excluded from default lab set and from sales material | lab active (opt-in only) | Yes — `poc/src/normalize/nikto.mjs` (+ `niktoErrors`) | Code GPL-3.0-only; **DB separate — commercial use in other products needs author licence, terms/price unverified (A4 §5.1)** | keep-lab (DB: hold for commercial/sales use) |
| 9 | WPScan | **Absent** — no checkout, binary, runner, or code reference found in `poc/src`, `poc/tools`, README/RESUME/REMAINING (audit doc `13-OSS-WPSCAN.md` is a candidate spec only) | None in tree | No | Proposed: passive URL for identification, lab active for enumeration (23-SECURITY-LICENSE) — neither implemented | No (own `web-wp-detect.mjs` is passive surface detection, not WPScan) | **Unverified** — free/API/commercial terms not confirmed in tree | hold |
| 10 | Retire.js | Present — repo (`retire.js/`) and CLI (`tools/retire/node_modules/.bin/retire`) | Repo commit `4325385`; CLI 6.1.2 (matches `tools/retire/package.json`) | **Yes** — simple mode in `modes.mjs` (`runRetireOn`); public engine also uses a Retire-rules projection in `web-audit.mjs` (CLI binary is separate, see notes) | passive URL (saved same-origin JS, static match) | Yes — `poc/src/normalize/retire.mjs` | Apache-2.0 (in-tree LICENSE) | adopt |
| 11 | testssl.sh | Source present (`tools/testssl.sh/testssl.sh`); not on PATH as `testssl.sh` | 3.3dev, commit `f14f661` (matches `tools/fetch-vendored.sh`) | Partial — own-site TLS detail path in `modes.mjs` (`runTls`) + lab runner; **Q6 public auto-run is explicitly unintegrated** (REMAINING-2026-12-13.md §C, RESUME Q6) | lab active / internal (approved hosts only; active TLS probing) | Yes — `poc/src/normalize/testssl.mjs` | GPL-2.0-only per A4; in-tree LICENSE is GPL v2 text | keep-lab |
| 12 | HTTP Observatory | Source present (`http-observatory/`); venv present in tree root (`tools/httpobs-venv/`) not re-run here | 0.9.3 (`httpobs/__init__.py` VERSION), commit `8b59e6e` | Reference only — `modes.mjs` reads a saved 2026-12-12 JSON (`readHoReference`); no live scan in engine, not in common/production image | passive URL (historical single scan; reference value only) | No dedicated normalizer; inline saved-result reader in `modes.mjs` only | MPL-2.0 (in-tree LICENSE); upstream archived/deprecated per README/A4 | reference-only |
| 13 | Trivy | **Installed 2026-12-13** — `/opt/homebrew/bin/trivy` (brew), `trivy --version` verified | 0.77.0 (verified 2026-12-13) | Internal mode + lab runner only; public-form integration undecided/hold (REMAINING Q10); **end-to-end verified on fixture (8 findings)** | internal (lockfile/SBOM/Dockerfile provided assets) | Yes — `poc/src/normalize/trivy.mjs` | Code Apache-2.0 per A4; **DB upstream terms are mixed per-source (e.g. GHSA CC BY 4.0; Wolfi/Chainguard CC BY-NC-ND risk for OS/image scans)** | adopt — internal only |
| 14 | OSV-Scanner | **Scanner binary absent** — not on PATH, no vendored scanner found | None in tree (no scanner version) | No — lab offline matcher only (`poc/tools/lab/osv-offline-matcher.mjs`); online OSV API intentionally not used | internal (lab offline matching of provided deps + local OSV exports only) | No Finding normalizer; offline matcher only (undetermined ≠ safe) | Scanner Apache-2.0 per A4; OSV per-source DB terms mixed/unverified for bulk use | hold |
| 15 | Semgrep | **Binary absent** — not on PATH; no ruleset bundled | None in tree (no binary version pinned) | Lab only — `poc/tools/lab/semgrep-runner.mjs` via `run-lab.mjs`, adapter wired as 7th entry in `poc/tools/lab/lab-normalize-bridge.mjs` (`LAB_NORMALIZE_ADAPTERS`); not called from `modes.mjs`/public engine; binary absent, runtime unverified | internal (provided source, lab only, local rules only) | Yes — `poc/src/normalize/semgrep.mjs` (V07) + bridge adapter `normalizeSemgrepResult` (7th) | **Unverified** — engine/Registry/Pro terms explicitly unconfirmed in `poc/tools/lab/README-semgrep.md` | hold |

Row count: 15 OSS rows (rows 1–15 above). Summary counts by decision:
adopt = 2 (Retire.js; Trivy internal-only), keep-lab = 6 (Playwright, ZAP,
Nuclei, Wapiti, Nikto, testssl.sh), reference-only = 3 (Web-Check, WhatWeb,
HTTP Observatory), hold = 4 (WebAppAnalyzer/Wappalyzer, WPScan, OSV-Scanner,
Semgrep). Total = 15.

## Per-OSS evidence notes

### 1. Web-Check — reference-only
- Tree: `web-check/package.json` version 2.4.7; `git -C web-check` short HEAD
  `d7b2ea8`; in-tree `LICENSE` is MIT. README (2026-12-12) records loopback
  binding change and a stopped local API check — historical, not re-run here.
- Engine: `poc/src/web-check-bridge.mjs` header states it does **not** wire
  into `web-audit`/`modes` ("取り込みは行わない（統合は後続ステップ）").
  Search of `web-audit.mjs`, `modes.mjs`, `web-passive.mjs` found no
  web-check-bridge import. Matrix (`OSS-INTEGRATION-MATRIX.md`) likewise:
  third-party APIs send target info, adoption on hold, not connected to reports.
- Bridge allows only named local passive handlers and forbids the aggregate
  `/api` endpoint; that is a draft design, not an integrated engine path.
  Some upstream handlers (e.g. `ports`, `trace-route`, screenshot, external
  APIs) must stay excluded if this is ever adopted — not inventoried here.

### 2. WhatWeb — reference-only
- Tree: `WhatWeb/lib/whatweb/version.rb` VERSION 0.6.4; commit `d279d930`;
  README badge 0.6.4 / 1824 plugins (upstream claim, not counted here).
- Engine: no WhatWeb caller or normalizer found. The engine's own
  `poc/src/web-cms-detect.mjs` / `web-wp-detect.mjs` are original passive
  detectors ("第三者の指紋データベースは転載していない") and must not be
  reported as WhatWeb output. Matrix: comparison material, no current run.

### 3. WebAppAnalyzer / Wappalyzer — hold (present via web-check/V02, not integrated)
- V02 (updated 2026-12-13): `wappalyzer` 6.10.66 is present in tree as a
  web-check dependency — `"wappalyzer": "^6.10.66"` in
  `web-check/package.json`, installed at
  `web-check/node_modules/wappalyzer/` (its `package.json` reports version
  6.10.66, license GPL-3.0). There is no standalone WebAppAnalyzer checkout
  or PATH binary. README state table (2026-12-12) record "webappanalyzer
  未導入" predates this confirmation and refers to standalone adoption.
- Integration: none into the Securi engine. No import in `web-audit.mjs`/
  `modes.mjs`, no normalizer, no runner. Only string mentions are the
  classification regex text (`wappalyzer` in `normalize/common.mjs`
  INFO_LEAK) and Nuclei tech-detect template names in old lab output —
  neither is WebAppAnalyzer integration. Presence inside web-check does
  not make it run-verified as a Securi tool; decision stays `hold` until
  standalone licence/DB terms and integration are decided.

### 4. Playwright — keep-lab (offline replay only)
- Local install: none found (`command -v playwright` empty; no playwright
  entry in `poc/package.json`). Pinned definition:
  `poc/deploy/cloud-run/browser-replay/Dockerfile` uses
  `mcr.microsoft.com/playwright:v1.57.0-noble@sha256:3bed4b1a…` and asserts
  `playwright-core` 1.57.0; `worker.mjs` imports `playwright-core`.
- Lab framework: `poc/tools/lab/playwright-replay-runner.mjs` +
  `README-playwright.md` (local HTML file only, offline, no form/auth,
  `not-installed` when absent). `poc/src/web-dynamic.mjs` defines policy
  hooks; it is not itself a Playwright launcher.
- RESUME.md records later VPS public replay wiring via a dedicated
  `securi-replay` socket/worker (saved-material replay, reference display
  only, not added to score). That host state cannot be verified from this
  M1 tree alone, so this draft does **not** upgrade Playwright to `adopt`.
  License: no LICENSE file was found under `browser-replay/` — mark
  unverified until checked from primary sources.

### 5. OWASP ZAP — keep-lab
- Historical: A4/A2 record ZAP 2.17.1 at `/Applications/ZAP.app`, Apache-2.0,
  lab run against Juice Shop only. Checked in this sync (2026-12-13):
  `/Applications/ZAP.app` is present (Info.plist 2.17.1;
  `Contents/Java/zap.sh` present) but `zap.sh` is not on PATH; restore/run
  verification is pending (W3-70), so no runnable/run-verified claim is
  made here.
- Engine/lab: `modes.mjs` includes `zap` in `DEFAULT_LAB_TOOLS` with
  loopback listener config and plan template `poc/zap/plan-lab.template.yaml`;
  `normalize/zap.mjs` exists. `poc/tools/lab/zap-runner.mjs` by default only
  ingests JSON produced on a management machine (launch requires explicit
  flag + allowlist). Matrix/RESUME: not in common/production image; VPS
  auto-run path undecided (Q10 hold). A2 also flagged an unexplained
  `*:64840` listen during an old run — unresolved in that record.

### 6. Nuclei — keep-lab
- Installed 2026-12-13: `/opt/homebrew/bin/nuclei` (brew), `nuclei
  --version` verified v3.11.1 (same version as A1/A4/`modes.mjs` records).
  Templates are present at `tools/nuclei-templates` commit `b26700f`,
  matching `tools/fetch-vendored.sh` HEADS; in-tree LICENSE.md is MIT.
- Engine/lab: `modes.mjs` default lab set includes nuclei with restricted
  tags (`misconfig, tech, cve, xss, sqli`) and exclusions; lab runner is
  allowlist+explicit tag/id gated (`README-nuclei.md`). A1 notes DAST
  templates were not exercised by the old `-t http/` configuration.
  Production/common image: not bundled (matrix). Installed is not
  run-verified end-to-end: the LAB detail run (W3-56) is pending/in
  flight, so no end-to-end lab result is claimed here yet.

### 7. Wapiti — keep-lab
- Installed 2026-12-13: `tools/wapiti-venv/bin/wapiti` (wapiti3 3.2.3 in
  the venv), `--version` verified 3.2.3 (same version as A1/A4 records).
  This is the exact path `modes.mjs` TOOLS.wapiti points at
  (`tools/wapiti-venv/bin/wapiti`); `wapiti` is not on PATH outside the
  venv.
- Two different lab postures exist and must not be conflated: `modes.mjs`
  detail mode runs Wapiti module sets for Juice Shop verification, while
  `poc/tools/lab/README-wapiti.md` runner defaults to read-only modules
  (`cookieflags, csp, ssl, wapp`) and rejects offensive modules/level>1.
  Normalizer `normalize/wapiti.mjs` exists. Not in production image.
  Installed is not run-verified end-to-end: the LAB detail run (W3-56)
  is pending/in flight, so no end-to-end lab result is claimed here yet.

### 8. Nikto — keep-lab (DB hold for commercial/sales use)
- Tree: `tools/nikto` commit `312645d` (fetch-vendored list), `nikto.pl`
  version 2.6.1, COPYING present. A2 found the then-current `2349b` tuning
  probed admin/private-file URIs; `modes.mjs` now uses `49b` and opt-in only.
- License split is the blocker for anything beyond internal lab use:
  code GPL-3.0-only, but DB files (in-tree COPYING + DB headers, A4 §5.1)
  may only be used/distributed with Nikto itself; use in other software
  products needs the author's commercial licence (terms/price unverified,
  licensing URL 404 in A4). Sales/prospect output must exclude DB-derived
  text until resolved. Normalizer exists; severity/classification limits
  are recorded in A2.

### 9. WPScan — hold (absent)
- No WPScan checkout, binary, runner, normalizer, or code reference was
  found. `securi-oss-audit-v2/13-OSS-WPSCAN.md` is the audit task spec, not
  evidence of adoption. Audit `23-SECURITY-LICENSE.md` requires splitting
  publisher/API/commercial terms and keeping active features lab-only.
- Existing passive WordPress surface detection
  (`poc/src/web-wp-detect.mjs`, `web-cms-detect.mjs`, `web-cms-bridge.mjs`)
  is Securi's own code over already-fetched HTML/headers — not WPScan,
  no WPScan DB/API, no plugin enumeration scan. Do not report it as WPScan.

### 10. Retire.js — adopt
- Tree: `retire.js/` commit `4325385` (Apache-2.0 LICENSE in tree) plus CLI
  6.1.2 under `tools/retire/` with runnable `.bin/retire` present in tree.
- Integration (strongest of the 15): `modes.mjs` simple mode fetches
  same-origin JS and runs the CLI (`runRetireOn`), then
  `normalize/retire.mjs` converts only vuln-bearing detections; the public
  `web-audit.mjs` path additionally matches saved scripts against a
  Retire-rules projection/catalog (`prepareRetireCatalog`,
  `detectReferenceComponents`). Matrix distinguishes CLI-in-independent-image
  verification from the projection used in the normal r3 path — both are
  recorded there; this draft follows that distinction and does not claim
  the CLI binary itself ships in the production image.
- Limits from A3/README: same-origin JS only in CLI runs; minified/bannerless
  files can remain "unknown" (not "safe"); `results/2026-12-12/retire-*.json`
  on the historical own-site run had zero known-vuln hits with a positive
  control (old jQuery) detecting correctly.

### 11. testssl.sh — keep-lab
- Tree: `tools/testssl.sh` VERSION 3.3dev, commit `f14f661` (fetch-vendored
  list); LICENSE in tree is GPL v2 text (A4: GPL-2.0-only).
- Integration is partial by design/record: `modes.mjs` `runTls` runs it for
  the own-site TLS detail mode and `normalize/testssl.mjs` +
  `evaluateTestsslTls` exist; lab runner is allowlist-gated. But
  `REMAINING-2026-12-13.md` §C states Q6 (testssl auto-run + real-time
  revocation) is **unintegrated**, and RESUME Q6 agrees: the public detailed
  mode observes the normal TLS connection and shows revocation as
  unconfirmed/saved-evidence only. Do not describe public passive-URL
  diagnosis as testssl-powered.
- Mode caution: testssl actively probes TLS endpoints; keep to owned/
  approved hosts (lab/internal), serially, per audit `08-OSS-TESTSSL.md`.

### 12. HTTP Observatory — reference-only
- Tree: VERSION 0.9.3, commit `8b59e6e`, MPL-2.0 LICENSE in tree. README/A4:
  upstream archived/deprecated, MDN successor exists; own Dockerfile fails,
  local workaround image was used historically.
- Engine: only a saved-result reference is wired — `modes.mjs`
  `readHoReference()` parses `results/2026-12-12/http-observatory-*.json`
  (file present in tree). No live Observatory scan, no normalizer module,
  and matrix states not in common/production image. Securi grading is
  explicitly separate from Observatory grades (README cross-check,
  `REPORT_DESIGN.md` §9 provisional decision, still listed as pending
  final judgement in REMAINING §D).

### 13. Trivy — adopt (internal only)
- Installed 2026-12-13: `/opt/homebrew/bin/trivy` (brew), `trivy
  --version` verified 0.77.0 (same version as the historical A4 +
  `modes.mjs` record; also digest-pinned independent Docker verification
  in matrix/COMMON-ENGINE records). End-to-end verified on fixture
  (8 findings; small-lock `--include-dev-deps` record in
  `poc/research/A3-deps-tls-retire.md`).
- Integration: `modes.mjs` internal path (`normalizeTrivy`, mode
  `internal`, `--skip-db-update`) and gated lab runner
  (`poc/tools/lab/trivy-runner.mjs`, lockfile/manifest allowlist under an
  approved root, `README-trivy.md`). Public-form integration remains
  undecided (REMAINING Q10/§C) — hence internal-only adoption.
- License split (A4 Table 2): CLI Apache-2.0, but DB content follows
  upstream sources; image/OS scans can pull in NC/SA sources (Wolfi/
  Chainguard, Alpine/Ubuntu) requiring per-source judgement before any
  commercial redistribution or sales use.

### 14. OSV-Scanner — hold
- No scanner binary/checkout/version in tree. What exists is
  `poc/tools/lab/osv-offline-matcher.mjs` + `README-osv.md`: a pure,
  no-import, no-network matcher over caller-supplied deps and pre-placed
  local OSV exports, deliberately narrow (simple inequalities/events;
  everything else `undetermined`, never safe). That is **not** OSV-Scanner
  the CLI and not an online OSV query path (online would transmit dep info
  externally — rejected in lab README and DESIGN references in A4).
- Matrix: comparison only; overlaps Trivy for internal use; external-send
  path and terms unresolved → not connected to reports/production.
  Scanner licence itself is Apache-2.0 per A4, but per-source DB terms
  (including NC sources) remain the adoption blocker.

### 15. Semgrep — hold
- Binary absent, no version pinned, no rules bundled. What exists is a
  gated lab runner (`poc/tools/lab/semgrep-runner.mjs`: local rules only,
  registry/`p/`/`auto` rejected, metrics off, `SEMGREP_APP_TOKEN` stripped,
  `not-installed` = clean no-op) plus a Finding normalizer
  (`poc/src/normalize/semgrep.mjs`, labelled V07 in-file).
- Not invoked from `modes.mjs` or the public engine; reachable via the
  conditional lab runner (`run-lab.mjs`), and its normalizer is wired as
  the 7th adapter (`normalizeSemgrepResult`) in
  `poc/tools/lab/lab-normalize-bridge.mjs` `LAB_NORMALIZE_ADAPTERS`.
  Binary still absent on this M1, so runtime is unverified.
- License is the explicit hold reason: `README-semgrep.md` §2 marks engine
  licence (by version/distribution), Registry ruleset terms, and Pro terms
  as **unconfirmed**, with adoption criteria listed but not yet satisfied
  in evidence here.

## Cross-cutting unverified / absent list (do not upgrade without new evidence)

- Binaries missing on this M1 (PATH/app/venv checks, 2026-12-13):
  Playwright (local), OSV-Scanner, Semgrep, WPScan (ZAP bundle present
  but restore pending W3-70, not run-verified). Historical
  2026-12-12 records in A1–A4 do not prove current install state after
  the M1 copy (REMAINING §A notes `node_modules`, Trivy DB ~1.9GB, venvs
  were excluded from transfer and must be rebuilt).
- Installed 2026-12-13 (`--version` verified) but **not yet run-verified
  end-to-end** (LAB detail run W3-56 pending/in flight): Nuclei v3.11.1,
  Wapiti 3.2.3 in `tools/wapiti-venv`. Do not upgrade these rows to
  "verified" until W3-56 reports. Trivy 0.77.0 is excepted: end-to-end
  verified on an 8-findings fixture (see row 13).
- WebAppAnalyzer/Wappalyzer: present via web-check/V02 (6.10.66); standalone
  adoption/integration still pending (see row 3).
- WPScan: absent; licence/API terms unverified.
- Semgrep licence/ruleset terms: unverified (adapter + 7th bridge adapter
  present; binary absent). OSV bulk-DB terms: mixed.
- CISA KEV: licence text vendored at `poc/data/kev/LICENSE-CISA-KEV.txt`
  (CC0 1.0); projections staged at `poc/data/kev-projection.json`
  (catalog 2026.12.11) with source `poc/data/kev/known_exploited_vulnerabilities.json`
  + `poc/data/kev/SOURCE.json`.
- Nikto DB commercial terms: unresolved (lab-internal use only).
- Production/VPS wiring (Playwright replay socket, Phase2 asset wiring,
  Q6 testssl auto-run, ZAP/Nuclei/Wapiti VPS auto-run, Trivy public form):
  as recorded in RESUME/REMAINING they range from "recorded verified on VPS
  historically" to "explicitly unintegrated/undecided". This M1-tree draft
  only records what the files say; it does not re-verify VPS state.

## Counts and method note

- OSS rows in the table above: **15**.
- This inventory counts OSS-level rows only. It does not count upstream
  features/rules/templates (that is `OSS-FEATURES.json/.csv` per audit
  `25-DEPLOYMENT-COMPLETION.md`, not produced here) and does not claim any
  inventory/adoption/integration percentage, because denominators (full
  feature counts for pinned versions) were not established in this pass.
- Next verification steps (not done here): pin/restore remaining binaries
  per `tools/fetch-vendored.sh` + Docker digests, re-check `-version`
  output on this M1, complete the W3-56 end-to-end lab run for
  Nuclei/Wapiti (installed 2026-12-13, `--version` verified only; Trivy
  fixture-verified) and the ZAP restore (W3-70),
  decide standalone WebAppAnalyzer adoption beyond the web-check/V02
  presence, and complete licence rows for Semgrep/WPScan/OSV/Nikto-DB
  from primary texts with confirmation dates.
