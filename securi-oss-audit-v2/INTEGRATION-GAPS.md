# Securi integration gaps — DRAFT

> **【履歴】** 本書は `securi-oss-audit-v2/` の時点記録（履歴コーパス）です。現行の主張は [docs/INDEX.md](../docs/INDEX.md) の正本で確認してください。承認状態は [APPROVAL-REGISTRY](../docs/operations/APPROVAL-REGISTRY.md)、インフラの数値は [INFRASTRUCTURE](../docs/operations/INFRASTRUCTURE.md) が正本です。本文の数値や主張は、記録された時点のものとして読んでください。

- Status: DRAFT. Evidence date: 2026-12-13. Workspace: `<home>/Desktop/securi` (Apple M1, `arm64`).
- Method: read-only workspace inspection only. No code was edited for this draft.
- Scope: seven named integration gaps. Each gap lists severity, owner file, next step, and blocked-by.
- Gap count: **7**.

## Summary

| # | Gap | Severity | Owner file | Blocked by |
|---|---|---|---|---|
| 1 | Four coexisting Finding types; strict modules orphaned | High | `poc/src/web-types.mts` | A11 decisions D1–D7 (I40) |
| 2 | `SIMPLE_IDS` filter destructively drops checks in simple mode | Medium | `poc/src/web-mode-policy.mts` | None (product decision) |
| 3 | Six lab binaries missing on M1 (zap/nuclei/wapiti/wpscan/osv/semgrep) | High | `poc/tools/lab/run-lab.mjs` | Binary installs; WPScan/OSV wiring |
| 4 | Web-Check bridge built but not wired into audit/modes | Medium | `poc/src/web-audit.mjs` | Gap 1 contract decision |
| 5 | `probe.mjs` DNS pinning present in tree; W3-08 still in flight | Medium | `poc/src/probe.mjs` | W3-08 acceptance/verification |
| 6 | KEV/EOL runtime projections absent from the running image | Medium | `poc/bin/portfolio.mjs` | Release staging approval |
| 7 | Playwright replay pinned to linux/amd64; crashes under M1 emulation | Medium | `poc/deploy/sakura/replay-broker.mjs` | arm64 replay build or amd64 host |

---

## 1. Four coexisting Finding types; orphan strict modules

Severity: **High**. Owner: `poc/src/web-types.mts`. Blocked by: A11 decisions D1–D7; task I40.

Evidence — four distinct shapes coexist:

- Runtime `Finding` from `makeFinding`: `poc/src/web-types.mts:72` (`interface Finding`, lowercase severity at `:30`); generator `poc/src/normalize/common.mts:282`, runtime mirror `poc/src/normalize/common.mjs:249`. Unknown severities are folded to `info` (`poc/src/normalize/common.mts:52`).
- Strict draft `WebFinding` ("Goal3" contract): `poc/src/web-finding-types.mts:54`, guard `parseWebFinding` at `:171`; self-declared separate from `makeFinding` at `:3`.
- Conversion-layer `CommonFinding` / `LegacyFindingInput`: `poc/src/web-finding-normalize.mts:165` and `:67`; converter `convertFinding` at `:599`. Header at `:25` states output mirrors `WebFinding` field names but allows `null` for pending items.
- Loose dedup `FindingInput` (= `Finding`) plus `DeduplicatedFinding`: `poc/src/web-finding-dedup.mts:19`, `:60`, `:63`; entry point `deduplicateFindings` at `:631`.
- Adjacent fifth shape `WebCheck` (per-item result, not a finding): `poc/src/web-types.mts:9`. The `web-types` header (`:23`) explicitly warns `Finding` and `WebFinding` are different things.
- Merge design already written but unimplemented: `poc/out/phase2/a11-finding-types-merge-plan.md` (conclusion: draft `WebFinding` as external contract, `makeFinding` fields as derived layer); tracked as I40 in `poc/out/phase2/REMAINING-TASKS.md:24`.

Evidence — orphan status (search of `poc/src` imports, 2026-12-13):

- `web-finding-types`, `web-finding-normalize`, and `web-finding-dedup` each have **zero importers in `poc/src`**; each is imported only by its own test (`poc/test/web-finding-types.test.mjs:4`, `poc/test/web-finding-normalize.test.mjs:5`, `poc/test/web-finding-dedup.test.mjs:6`).
- Only the `makeFinding` shape is wired into production paths (normalizers under `poc/src/normalize/`, `poc/src/modes.mjs`, `poc/src/web-check-bridge.mts:20`).
- V08 map: **not present**. No `V08` reference exists in `securi-oss-audit-v2/` or `poc/research/` or `poc/src/`; the audit set holds the numbered briefs `00-GOAL.md`…`25-DEPLOYMENT-COMPLETION.md` (this file is the `25` deliverable `INTEGRATION-GAPS.md`). `V01` is referenced at `poc/src/web-check-bridge.mts:4`; `OSS-FEATURES.json` mentions only V02/V07 owners. Do not cite a V08 map until it exists.

Next step: adopt A11 (contract layer + derived layer, phased adapter migration); decide D1 severity casing, D2 CVE single-vs-array, D3 unknown-severity handling, D7 dedup relationship; then wire `parseWebFinding` at the boundary only.

## 2. `SIMPLE_IDS` destructive drop in simple mode

Severity: **Medium**. Owner: `poc/src/web-mode-policy.mts`. Blocked by: none; needs a product decision on whether dropped checks must remain countable.

Evidence:

- Allowlist of 28 IDs: `poc/src/web-mode-policy.mts:4` (`SIMPLE_IDS`, lines 4–11).
- Filter: `poc/src/web-mode-policy.mts:21` — in `simple` mode a check survives only if its ID is in `SIMPLE_IDS`, matches `dkim-[1-3]`, or is a scoreable check in a scoring category (`:13`, `:23`). Non-`simple` modes pass through untouched (`:19`).
- Applied destructively to the result: `poc/src/web-audit.mjs:8` (import), `:395` (replace `result.checks` with the filtered array; no dropped-check list or count is retained). Reused for detailed/common partitioning at `poc/src/web-score.mjs:882`.
- Concrete casualties: crawl checks `robots-txt` / `sitemap-xml` / `subpage-headers` (`poc/src/web-crawl.mjs:177`, `:198`, `:226`; category `other`, `scoreable: false`) and any detailed-only check such as `tls-cipher-suites` (`scoreable: false`) are removed from simple reports; test proof at `poc/test/web-report.test.mjs:87` asserts the simple HTML/PDF no longer contain it.
- Effect: the simple-mode coverage denominator shrinks silently. A reader cannot distinguish "not checked in simple mode" from "checked, nothing found", because the drop leaves no record.

Next step: keep the filtered view for display if desired, but retain dropped checks (or at least their IDs/count) in the result model so coverage stays auditable; add a regression test asserting simple-mode totals reconcile.

## 3. Missing lab binaries on M1

Severity: **High** (lab verification cannot run; runners fail closed as `not-installed`, so nothing is falsely reported safe). Owner: `poc/tools/lab/run-lab.mjs`. Blocked by: installs on this M1; WPScan and OSV-Scanner have no runner wiring at all.

Evidence — `command -v` on this M1 returns MISSING for all six:

| Tool | Expected path / resolution | State on M1 |
|---|---|---|
| zap | `poc/src/modes.mjs:43` (`/Applications/ZAP.app/Contents/Java/zap.sh`) | Absent; lab runner is ingest-only unless `--launch-zap` (`poc/tools/lab/README-zap.md`) |
| nuclei | `poc/src/modes.mjs:35` (`nuclei` on PATH) | Absent; templates exist at `tools/nuclei-templates/http`; runner reports `not-installed` (`poc/tools/lab/nuclei-runner.mjs:401`) |
| wapiti | `poc/src/modes.mjs:37` (`tools/wapiti-venv/bin/wapiti`) | Absent (no `wapiti-venv` under `tools/`); runner `not-installed` (`poc/tools/lab/wapiti-runner.mjs:510`) |
| wpscan | — | No binary, no `TOOLS` entry, no lab runner (zero hits in `poc/src`, `poc/tools`, `poc/test`); only the brief `securi-oss-audit-v2/13-OSS-WPSCAN.md` |
| osv | `osv-scanner` binary | Absent; `poc/tools/lab/osv-offline-matcher.mjs:1` is a pure matcher over caller-supplied records (no I/O, `poc/tools/lab/README-osv.md`), so there is no scanner/feed step to run |
| semgrep | PATH (`poc/tools/lab/semgrep-runner.mjs:216`) | Absent; README states binary and rules are not bundled (`poc/tools/lab/README-semgrep.md`) |

Contrast (present): `tools/testssl.sh/testssl.sh`, `tools/nikto/program/nikto.pl`, and `tools/retire/node_modules/.bin/retire` all exist. Adjacent note: `trivy` (`poc/src/modes.mjs:42`) is likewise absent from PATH.

Next step: install pinned binaries (or explicitly de-scope each tool), add WPScan/OSV-Scanner runners behind the same allowlist gate as `run-lab.mjs`, and record versions; until then every lab run aggregates these tools as `not-installed`.

## 4. Web-Check bridge not wired into audit/modes

Severity: **Medium**. Owner: `poc/src/web-audit.mjs`. Blocked by: Gap 1 contract decision (bridge emits `makeFinding` shape).

Evidence:

- Bridge exists and is tested: `createWebCheckBridge` at `poc/src/web-check-bridge.mts:652` (runtime pair `poc/src/web-check-bridge.mjs:447`); allowed local passive handlers listed at `poc/src/web-check-bridge.mts:31`.
- Deliberately unwired by its own header: `poc/src/web-check-bridge.mts:1` — "web-audit / modes への取り込みは行わない（統合は後続ステップ）" (new file only; integration is a later step).
- Zero wiring today: `poc/src/web-audit.mjs:1` imports no bridge; `poc/src/modes.mjs` imports no bridge; `poc/src/web-audit-routes.mjs:1` imports no bridge. The sole importer is the unit test `poc/test/web-check-bridge.test.mjs:13`.
- Stale doc note: `poc/TYPESCRIPT.md:13` says `web-check-bridge.mjs` is not yet generated; the file now exists (generated 2026-12-13), so the doc lags the tree. Wiring, not generation, is the remaining gap.
- Local Web-Check checkout is present at `web-check/` (own `package.json`, `server.js`), but no Securi code path calls it.

Next step: inject `createWebCheckBridge` (loopback `http://127.0.0.1:3001` only, per `poc/src/web-check-bridge.mts:25`) into `createWebAudit` behind a mode/flag gate, map its `Finding` output through the Gap 1 adapter, and cover the wiring with an integration test.

## 5. `probe.mjs` DNS pinning — implemented in tree, W3-08 in flight

Severity: **Medium**. Owner: `poc/src/probe.mjs`. Blocked by: W3-08 acceptance and verification (per task brief; no `W3-08` string exists in workspace docs yet — searched `poc/src`, `poc/test`, `poc/research`).

Evidence — pinning code is present (do not report this as "pinning missing"):

- `resolvePinnedAddress` resolves once and pins the address to remove the resolve/connect TOCTOU window: `poc/src/probe.mjs:44`, rationale comment at `:41`; non-public IPv4 blocklist at `:28`; pin timeout at `:39`.
- Connections use the pinned IPv4 with original hostname kept for Host/SNI/certificate checks: `poc/src/probe.mjs:118` (`pinnedRequestOnce`), `:127`, `:138` (`checkServerIdentity`).
- All connection paths pin: `fetchPage` (`:160`), `probeHttpRedirect` (`:199`), `probeCert` (`:218`), and per-host pinning in `fetchScripts` (`:335`).
- Tests exercise it: `poc/test/probe.test.mjs:357` (pinned body), `:380` (DNS timeout injection).

Residual gap:

- IPv4-only: resolution is `resolve4` (`poc/src/probe.mjs:58`); IPv6-only targets cannot pin.
- Record lookups (`probeDns`: TXT/MX/CAA) are queries, not connections, and stay unpinned by design (`poc/src/probe.mjs:268`).
- External lab tools (nuclei/zap/wapiti) resolve names themselves; `probe.mjs` pinning does not cover them.
- `poc/src/probe.mjs` is still unmigrated `.mjs` (`poc/TYPESCRIPT.md:23`).

Next step: complete W3-08 verification (rebinding + mixed-address + timeout cases against the real CLI path via `poc/src/modes.mjs:8`), then close or re-scope the remainder (IPv6, lab-tool resolution).

## 6. KEV/EOL runtime projections absent

Severity: **Medium** (checks render "未確認/unconfirmed", never a false zero). Owner: `poc/bin/portfolio.mjs`. Blocked by: release-staging approval to ship the `feeds`/`engine` image variant.

Evidence:

- Runtime code supports projections: KEV `prepareKevCatalog` at `poc/src/web-advisories.mjs:821`; EOL `prepareLifecycle` at `poc/src/web-eol.mjs:33`; loaded only when env vars are set — `poc/bin/portfolio.mjs:281` (`PORTFOLIO_AUDIT_KEV`), `:283` (`PORTFOLIO_AUDIT_EOL`), otherwise `undefined` → unconfirmed (`poc/src/web-advisories.mjs:870`).
- Source data exists locally but not in runtime shape: full catalog `poc/data/kev/known_exploited_vulnerabilities.json` (freshness to 2027-01-25 per `poc/data/kev/SOURCE.json`) and `poc/data/eol/projection.json` (to 2027-01-26 per `poc/data/eol/SOURCE.json`); `kev-projection.json` / `eol-projection.json` do **not** exist under `poc/data/`.
- Default image excludes them: `poc/deploy/cloud-run/Dockerfile.basic:16` adds KEV/EOL only in the `feeds` stage; the `base`/`default` stages (`:1`, `:28`) set neither env nor files. Stated plainly at `poc/deploy/cloud-run/README.md:110`: default target ships without projections, both checks unconfirmed at startup.
- Running Sakura service sets no `PORTFOLIO_AUDIT_KEV`/`PORTFOLIO_AUDIT_EOL` (`poc/deploy/sakura/securi-public.service`, plain `docker start`); the engine image that requires them (`poc/deploy/cloud-run/Dockerfile.engine:29`) is the Cloud Run staging path, not the current `securi-portfolio:sakura-display-crawl3` image.
- After 2027-01-25/26 the local snapshots also cross the 45-day freshness limit (`poc/src/web-eol.mjs:97`), so even a staged copy would go unconfirmed without refresh (`poc/src/kev.mjs:86` `refreshKev`, manual only).

Next step: generate `kev-projection.json` via `poc/bin/project-web-kev.mjs` from the verified catalog, stage `feeds` (or engine) image with both projections + licences, set the two env vars, and schedule catalog refresh before the January 2027 freshness deadlines.

## 7. Playwright replay amd64-on-arm64 crash

Severity: **Medium** (local M1 replay unusable; Sakura amd64 host unaffected). Owner: `poc/deploy/sakura/replay-broker.mjs`. Blocked by: an arm64 replay image build, or running replay only on amd64 hosts.

Evidence:

- This host is arm64: `uname -m` → `arm64` (Apple M1); Node `process.arch` → `arm64`; Docker server `linux/arm64`. The locally built replay image nevertheless inspects as `amd64 linux`.
- Replay is hard-pinned to amd64: broker image digest `poc/deploy/sakura/replay-broker.mjs:16`; exact-match gate requiring `linux/amd64 1001:1001` at `:186`; `--platform linux/amd64` at `:191`. Build/run recipes likewise: `poc/deploy/cloud-run/browser-replay/README.md:21`, `:27`; base `poc/deploy/cloud-run/browser-replay/Dockerfile:1`.
- On M1 the amd64 image runs under emulation, and the documented failure is the seccomp preflight: "ローカルの amd64 エミュレーションではフィルタ適用が `EINVAL` で失敗した" (`poc/research/CLOUD-PLAYWRIGHT-ISOLATION-20261213.md:7`). The worker then fails its isolation gates (`poc/deploy/cloud-run/browser-replay/worker.mjs:21` linux-required; `:43` non-root-linux-required; seccomp/no-new-privs checks in `checkIsolation`), surfacing as `browser-replay-failed`/`unverified`.
- Lab runner has no browser to fall back on here: no Playwright browsers directory under `~/Library/Caches/ms-playwright/` on this M1; `poc/tools/lab/playwright-replay-runner.mjs:473` returns `not-installed` (gate/validation only, per `poc/tools/lab/README-playwright.md`).

Next step: build a `linux/arm64` replay variant (arm64 Chromium headless shell + broker platform parameterised by `process.arch`) for local development, keep the amd64 pin for Sakura, and record which arch each environment uses.

