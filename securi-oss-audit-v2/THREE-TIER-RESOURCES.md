# Three-tier resources — measured per-mode cost vs 512MiB cap (loopback, 2026-12-13)

Fresh-process measurements on this Mac (Apple M1, 16 GiB, Node v26.11.1,
`/usr/bin/time -l` peak RSS cross-checked with `process.resourceUsage().maxRSS`).
Serial execution only. No production or VPS change. All sockets loopback
(`127.0.0.1` ephemeral). Fixtures: `poc/tools/bench-synth/vuln-assets/` secretscan:allow
(833 B HTML, 5 small assets) plus a synthetic near-cap variant (480 KiB HTML,
16 assets at about 96 KiB each, just under the code caps).

> Node version differs from production (`node:22-slim`,
> `poc/deploy/cloud-run/Dockerfile.basic:1`). Treat wall times as
> compute-only lower bounds and RSS deltas as representative, not exact.
> Production wall time is dominated by public DNS/TLS/HTTPS latency, which
> this loopback bench deliberately excludes (see Method exclusions).

## 1. Results — production web-audit path (`createWebAudit`)

Medians of N=3 fresh processes per mode. `durationMs` is the audit-internal
timer (`poc/src/web-audit.mjs:706`); process wall includes Node startup
(import floor: 0.15 s, 56.8 MiB with no audit run).

| Mode | Checks | durationMs median | Process wall median | Peak RSS median | RSS vs import floor |
|---|---|---|---|---|---|
| import-only (no audit) | — | — | 19 ms work / 0.15 s proc | 56.8 MiB | — |
| simple (own-host) | 18 | 18 ms | 0.17 s | 59.3 MiB | +2.5 MiB |
| detailed (own-host) | 61 | 32 ms | 0.20 s | 60.7 MiB | +3.9 MiB |
| public-detailed | 61 | 30 ms | 0.17 s | 60.5 MiB | +3.7 MiB |
| crawl-on detailed | 64 | 41 ms | 0.20 s | 61.3 MiB | +4.5 MiB |
| big-page simple (480 KiB) | 18 | 24 ms | 0.18 s | 64.2 MiB | +7.4 MiB |
| big-page detailed | 59 | 33 ms | 0.18 s | 66.0 MiB | +9.2 MiB |
| big-page crawl detailed | 62 | 49 ms | 0.21 s | 65.8 MiB | +9.0 MiB |

Raw runs (RSS MiB, `/usr/bin/time -l`): simple 59.4/59.3/59.2; detailed
60.8/60.6/60.7; public-detailed 60.7/60.4/60.5; crawl 61.1/61.3/61.3;
big-detailed 66.0/66.2/66.0. Node `maxRSS` agreed within 0.5 MiB on every run.

Reading:

- Mode deltas are a few MiB and tens of ms at fixture scale. Detailed adds
  asset fetching (Tier-2 budget below); crawl adds 3 rows and 5 subpage
  fetches for about +9 ms / +0.6 MiB over detailed.
- Even the near-cap page (480 KiB HTML + 16×96 KiB assets, the largest input
  the code accepts) peaks at 66 MiB fresh-process — 9.2 MiB over the import
  floor. Input-size caps, not heap growth, bound this path (section 4).
- These are cold-process peaks. A long-lived production process sits higher
  (recorded cgroup peaks 132–205 MiB, `securi-oss-audit-v2/VPS-RESOURCES.md`
  section 2.1) because of retained jobs and heap history. Section 5 sums
  both views before giving the verdict.

## 2. PDF and HTML rendering cost

PDF is generated in-process, synchronously, inside the audit request
(`poc/src/web-audit-routes.mjs:264` calls `renderAuditPdf`). Measured in a
fresh process over the saved 61-check detailed report (293,675 B PDF,
88,385 B HTML):

| Operation | Time | Notes |
|---|---|---|
| `renderAuditPdf` cold (first call) | 27–30 ms | includes code-path warm-up |
| `renderAuditPdf` warm (calls 2–3) | 11–12 ms | median 11 ms |
| `renderAuditHtml` | 2 ms | rendered on demand per view, not retained |
| Fresh-process peak with PDF work | 70.8 MiB median | +14.0 MiB over import floor |

PDF cost is negligible against any cap in section 5. The retained per-job
PDF buffer (0.28 MiB) matters only in aggregate (20 jobs ≈ 5.6 MiB of PDF
buffers; see section 4 retention bound).

## 3. Lab full-mode cost — nuclei (lightest OSS runner, loopback)

Nuclei v3.11.1 (`/opt/homebrew/bin/nuclei`) against the loopback fixture
server, lab-equivalent arguments: repo http template tree
(`tools/nuclei-templates/http`), `-tags tech`, the lab deny-list via
`-etags` (mirrors `poc/src/modes.mjs:726`-`729`), `-ni -duc -rl 20
-timeout 10`. Two surfaces: the gated lab runner
(`poc/tools/lab/nuclei-runner.mjs`, `runNuclei`, loopback allowlist enforced)
and the bare binary timed directly so RSS is the scanner process itself.

| Surface | Wall (median of 3) | Peak RSS (median, range) | Outcome |
|---|---|---|---|
| Direct `nuclei` binary, lab-equivalent args (`-timeout 10` as in `labToolArgs`) | 39.2 s (40.2 / 39.19 / 39.19) | 430.1 MiB (362.2–439.9) | exit 0, 0 findings on the fixture |
| Gated runner `runNuclei` with 120 s outer timeout | 120.0 s timeout ×3 | parent self 51.7 MiB (83.5 MiB by `time -l` incl. child accounting); scanner RSS not captured on this surface | `status: timeout`, 0 records ×3 |

Why two surfaces differ: `buildNucleiArgs` derives nuclei's per-request
`-timeout` from the same `timeoutMs` as the outer exec timeout
(`poc/tools/lab/nuclei-runner.mjs:318`, `:529`), so a 120 s outer cap also
means 120 s per-request waits and the scan never finishes inside it. The
lab path in `poc/src/modes.mjs:765`-`769` separates the knobs (`-timeout 10`
per request, 1,800,000 ms outer via `runTool`), which is what the direct
binary run reproduces. Quote the direct row (430 MiB median) as the scanner
cost; quote the runner row only as a timeout-behaviour observation.

Even the lightest tag subset against one tiny loopback page peaks at
362–440 MiB, dominated by template catalog load, not target size. Full lab
tags (`misconfig,tech,cve,xss,sqli`, `poc/src/modes.mjs:725`) and the other
tools (Wapiti/ZAP) will cost more and take far longer; none of it measured
here beyond this floor.

Lab timeouts in code (for scale): nuclei/zap 1,800,000 ms, wapiti/nikto
1,200,000 ms, retire 300,000 ms per tool (`poc/src/modes.mjs:842`, `:859`,
`:906`, `:926`, `:135`), executed serially by `runDetailLab`
(`poc/src/modes.mjs:794`) through `runTool` subprocesses
(`poc/src/exec.mjs`). Full lab mode (nuclei+wapiti+zap) was not run: each
tool needs its own runtime (Go/Python/Java) and Juice-shaped targets.
Nuclei-tech is the lightest runnable proxy; ZAP/Wapiti costs will exceed it.

## 4. Queue, single-flight, timeouts and input caps (code limits)

Job admission and execution (`poc/src/web-audit-routes.mjs`):

| Limit | Value | Source |
|---|---|---|
| Concurrent audits | 1 (`running` boolean; second `/run` fails the job) | `:187`-`:188`, `:222`-`:227`, `:228` |
| Start interval | 10 s between audit starts (`auditIntervalMs`, `nextStart`) | `:13`, `:229`, `:428`-`:432` (429 + `Retry-After: 10`) |
| Retained jobs | 20 max (`maxJobs`), in-memory `Map` | `:14`, `:159`, `:436`-`:441` |
| Retention | 30 min per job (`retentionMs`) | `:15`, `:288`, `:443` |
| Form body cap | 2,048 B | `:107` |
| Auth hashing concurrency | 4 scrypt derivations (`AUTH_BUSY` past that in `poc/bin/portfolio.mjs`) | `poc/bin/portfolio.mjs:145` |
| HTTP server timeouts | headers 5,000 ms, request 10,000 ms, headers 16,384 B | `poc/bin/portfolio.mjs:195` |

Per-mode work budgets (`poc/src/web-audit.mjs`, `poc/src/web-crawl.mjs`,
`poc/src/web-passive.mjs`):

| Budget | Tier-1 public-detailed | Tier-2 own-host detailed |
|---|---|---|
| Assets (`assetBudgetForMode`, `web-audit.mjs:71`-`79`) | 4 scripts + 4 stylesheets, 128 KiB each, 1 MiB total, 3,000 ms | 8 + 8, 128 KiB each, 2 MiB total, 8,000 ms |
| Web-Check (`webCheckBudgetForMode`, `:87`-`91`) | 7 handlers, 3,000 ms each, 15,000 ms deadline | full handler set, 8,000 ms each, 30,000 ms deadline (default-off in prod) |
| Crawl (`crawlBudgetForMode`, `web-crawl.mjs:2`-`10`) | 6 pages, depth 2 | 10 pages, depth 2 |
| Root page | DNS 2,500 ms; HTTPS 5,000 ms; redirect 3,000 ms; HTML cap 512 KiB (`web-passive.mjs:14`-`:17`) || |
| Page reader (crawl) | 90,000 ms total, 40 requests, 3,000 ms each (`web-passive.mjs:577`-`579`) || |
| Own-script inspection | 250 ms per file, 3,000 ms budget, 4 files (`web-audit.mjs:547`) || |

Replay lease (only when broker enabled): lease lifetime 120,000 ms,
docker exec timeout 11,500 ms, flock worker timeout 15,900 ms, fixture input
2 MiB, output 64 KiB (`poc/deploy/sakura/replay-broker.mjs:24`-`26`, `:207`,
`:295`; client side `poc/src/web-passive.mjs:1024`-`1032`: lease 2,500 ms,
replay 20,000 ms, release 18,000 ms).

Retention bound (analytic): per retained job the server keeps the report
object plus the PDF buffer (`web-audit-routes.mjs:264`-`266`). The bench
detailed report serialises to 65,344 B (107,646 chars JSON) and its PDF is
293,675 B. Twenty jobs therefore retain roughly 6–16 MiB (PDF buffers 5.6 MiB
plus report objects with generous overhead). This is an estimate from
serialised sizes, not a long-lived-server measurement.

## 5. Worker separation — what runs where

| Work | Location | Evidence |
|---|---|---|
| Passive audit (headers/TLS/DNS/mail/signals/assets/crawl) | In-process, same Node heap as the HTTP server | `createWebAudit` composition in `poc/src/web-audit.mjs:263` onward; no spawn in the staged closure |
| HTML/PDF rendering | In-process, synchronous in the request | `web-audit-routes.mjs:264`, `:309` |
| Chromium replay | Subprocess-isolated: Unix-socket broker → separate Docker container (`--network none`, 512m cap) | `poc/src/web-passive.mjs:988`-`1032`; `replay-broker.mjs:193`-`:194` |
| Web-Check (optional, default-off) | Separate loopback HTTP service via bridge fetch | `poc/src/web-check-bridge.mjs`; `PORTFOLIO_WEB_CHECK=0` in `Dockerfile.basic` |
| Lab scanners (nuclei/wapiti/zap/nikto/testssl/trivy) | Subprocesses via `runTool` (`poc/src/exec.mjs`), lab CLI only | **Excluded from the production image**: `poc/bin/stage-engine.mjs:19`-`:22` forbids `src/modes.mjs`, `src/exec.mjs`, `node:child_process`, playwright/puppeteer; `Dockerfile.basic` COPY list contains no lab runner |

Verdict: the only heavyweight browser work is already container-isolated.
Everything else in the production path is bounded string/header processing
plus capped fetches (section 4). Lab scanners cannot run inside the
production container at all — they need a separate host/container with
their own cap.

## 6. Caps and headroom verdict

Production container caps in tree: app `--memory 512m --memory-swap 512m
--cpus 1 --pids-limit 128` (`poc/deploy/sakura/install-public-egress.sh:51`,
`install-public-replay.sh:85`); replay worker identical cap
(`replay-broker.mjs:194`); systemd `MemoryMax=512M` on the three units
(note: for `securi-public` this bounds only the `docker start` client, not
the daemon-owned container — `poc/deploy/sakura/securi-public.service:28`-`:32`).

| Surface | 512 MiB | 1 GiB | 2 GiB |
|---|---|---|---|
| App container, passive audit incl. crawl+PDF | **PASS** — bench worst 70.8 MiB (14%); VPS-recorded long-lived peaks 132–205 MiB (≤42%); retention adds ~6–16 MiB; all ≤70% rule (358 MiB) | PASS, unjustified (no measured benefit; peaks barely move with cap in local ladder) | PASS, unjustified |
| Replay worker container (separate) | **PASS** — worst recorded 314 MiB (61%), VPS live 106 MiB; fixture caps 512 KiB HTML / 48×128 KiB assets | PASS (330 MiB = 32%) | PASS, unjustified for this worker |
| Nuclei lab subprocess (must run in its own container/host; excluded from prod image) | **CONDITIONAL FAIL** — median 430 MiB = 84% of cap (max 440 MiB), violating the 70% (358 MiB) rule; lightest subset on one tiny page, alone | **PASS for this subset** (42% of cap); full lab tag set unmeasured, expect higher | **PASS** for this subset |
| Whole VPS 512 MiB total | **FAIL** — app cap alone equals host RAM; OS/Docker/Caddy/broker cannot coexist. Reject without testing | — | — |
| Whole VPS 1 GiB total | **FAIL / not approvable** — app (≤205 MiB recorded) + replay (≤314 MiB) simultaneous ≈535 MiB before OS/Docker/Caddy/broker idle (unmeasured) | — | — |
| Whole VPS 2 GiB total (current) | **PASS** for the passive stack, conditional on summed-peak confirmation in `VPS-RESOURCES.md` section 4 | — | — |

## 7. Method and exclusions (read before quoting)

- Path: production `createWebAudit` (`poc/src/web-audit.mjs`) with real
  `runPassiveAudit` transport. Only network seams were translated to
  loopback, following the existing bench pattern
  (`poc/tools/bench-synth/run-loopback.mjs`): injected resolver returns a
  synthetic public IPv4 (never dialled), injected `httpsRequest` translator
  performs real GETs to the loopback fixture server, HTTP redirect probe
  returns a synthetic 301.
- Stubbed to stay loopback-only (cost excluded, stated honestly): `dns()`
  and `mail()` return `[]` (no public DNS); TLS rows read unverified (no
  real handshake); second modern-TLS handshake off; Chromium replay off
  (broker container cost is section 5/6 recorded evidence, not re-measured);
  Web-Check off (production default).
- Each run is a fresh Node process under `/usr/bin/time -l`, serial, 1 s
  settle between runs. Bench scripts: `/tmp/securi-bench/` (`server.mjs`,
  `worker.mjs`, `driver.py`, `big.py`; raw JSON alongside). They are
  throwaway harnesses, not repo deliverables; this file is the record.
- Fixture caveat: bench HTML/assets are far below code caps except the
  big-page variant. Real pages at the 512 KiB / 2 MiB caps are bounded by
  the big-page run (66 MiB) plus recorded VPS peaks; a pathological page
  cannot exceed the section-4 budgets without being truncated or refused.
- Unmeasured here: long-lived server heap under mixed load, Node 22 vs 26
  delta, real TLS/DNS latency, administrator one-shot jobs (Trivy SBOM 930.7 MiB
  peak — fails 512m, conditional at 1g; see `VPS-RESOURCES.md` section 2.3).
