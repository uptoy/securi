# VPS Limits Audit — in-tree systemd / Compose / Dockerfile caps vs 2GB + 4GiB swap

> **【履歴】** 本書は `securi-oss-audit-v2/` の時点記録（履歴コーパス）です。現行の主張は [docs/INDEX.md](../docs/INDEX.md) の正本で確認してください。承認状態は [APPROVAL-REGISTRY](../docs/operations/APPROVAL-REGISTRY.md)、インフラの数値は [INFRASTRUCTURE](../docs/operations/INFRASTRUCTURE.md) が正本です。本文の数値や主張は、記録された時点のものとして読んでください。

- Role: read-only VPS limits auditor. No VPS access was used, and no file
  other than this audit was edited. Every value below is in-tree evidence
  with a file:line citation, or is marked `UNKNOWN`.
- Scope inspected: `poc/deploy/` (all of `sakura/`, `cloud-run/`, `m1/`,
  and the launchd example), root-level deploy files that a reader could
  mistake for production (`http-observatory/docker-compose.yml`,
  `http-observatory/Dockerfile`, `web-check/docker-compose.yml`,
  `web-check/Dockerfile`, `web-check/fly.toml`), and the prior sizing doc
  `securi-oss-audit-v2/VPS-RESOURCES.md`.
- Contract: production VPS diagnosis is serial; host is 2GB RAM with
  4 GiB swap (`securi-oss-audit-v2/00-GOAL.md:9`). This audit interprets
  "2GB" as 2048 MiB and Docker `512m` / systemd `512M` as 512 MiB.
  Host vCPU count remains `UNKNOWN` in tree (only per-container `--cpus 1`
  is recorded; see `VPS-RESOURCES.md` section 3 item 1).
- Live-host values are `UNKNOWN` throughout: nothing here was read from
  the VPS, and in-tree units may differ from live units. Cap sums below
  are therefore sums of in-tree ceilings, not measured live usage.

## 1. Per-service limits in tree (Sakura VPS production path)

| # | Service / workload | Layer | Memory cap | Swap cap | CPU cap | PIDs / tmpfs | Source |
|---|---|---|---|---|---|---|---|---|
| 1 | `securi-egress.service` (iptables oneshot) | systemd unit | `MemoryMax=512M` | none set (no `MemorySwapMax`) | `CPUQuota=100%` | — | `securi-egress.service:9-14` |
| 2 | `securi-public.service` (wrapper: `docker start --attach`) | systemd unit | `MemoryMax=512M` | none set | `CPUQuota=100%` | — | `securi-public.service:9-19` |
| 3 | Production app container `securi-works-candidate` | Docker container | `--memory 512m` | `--memory-swap 512m` (in-container swap off) | `--cpus 1` | `--pids-limit 128`, tmpfs `/tmp` 32m | `install-public-replay.sh:67-68` (`make_app`); identical flags at `install-public-egress.sh:38` |
| 4 | `securi-replay.service` (broker, host Node process) | systemd unit | `MemoryMax=512M` | none set | `CPUQuota=100%` | — | `securi-replay.service:15,31-32` |
| 5 | Replay worker container (ephemeral, per detailed diagnosis) | Docker container | `--memory 512m` | `--memory-swap 512m` (swap off) | `--cpus 1` | `--pids-limit 128`, tmpfs `/tmp` 96m | `replay-broker.mjs:193-194`; broker asserts `limitBytes == 512 MiB` at `replay-broker.mjs:24,105-107` |
| 6 | Caddy (`caddy.service`, public entry) | systemd unit | **none in tree** | none in tree | none in tree | — | Unit and Caddyfile are not in tree; referenced at `securi-public.service:5`, `install-guarded-startup.sh:15-19`. Live cap `UNKNOWN` |
| 7 | Docker daemon | host daemon | **none in tree** (no `daemon.json`) | — | — | default log driver, see section 5 | No daemon config in `poc/deploy/` (absence search, section 6) |
| 8 | Admin TLS probe container (testssl `--protocols`) | Docker one-shot | `--memory 512m` | `--memory-swap 512m` (swap off) | `--cpus 1` | `--pids-limit 128`, tmpfs 32m | `inspect-approved-tls.sh:20-23` |
| 9 | Admin Trivy SBOM advisories container | Docker one-shot | `--memory 1g` (1024 MiB) | `--memory-swap 2g` (1024 MiB in-container swap room) | `--cpus 1` | `--pids-limit 128`, host bind cache as `/tmp` | `run-trivy-advisories.sh:13-16` |
| 10 | Install-time preview app (`securi-replay-preview`, port 18790) | Docker container | `--memory 512m` | `--memory-swap 512m` | `--cpus 1` | `--pids-limit 128`, tmpfs 32m | Same `make_app` flags, `install-public-replay.sh:57-68,74` |
| 11 | Node-source helper container (install time, `/bin/true`) | Docker container | **none** | none | none | none | `install-public-replay.sh:32` — the only Sakura `docker create` with no limit flags |

Notes on layering (read before summing):

- Rows 2 and 3 are two enforcement layers for one workload, in separate
  cgroups. The systemd `MemoryMax` on `securi-public.service` caps the
  `docker start --attach` client process; the container's own cgroup
  (under Docker's scope, not the service cgroup) carries the `--memory`
  cap that governs the Node app. Both ceilings exist simultaneously, so
  both count in a worst-case cap sum, but one workload cannot fill both
  with the same bytes. The same applies to execution via default
  client behaviour: the wrapper is normally a few MiB.
- Row 4 is a real, direct cap: the broker Node process is the service's
  main process (`securi-replay.service:15`), so its 512M governs broker
  memory including its spawned `docker`/`flock` children in the cgroup.
- Row 1 exits after applying iptables rules (`Type=oneshot`,
  `RemainAfterExit=yes`, `securi-egress.service:9-12`): its 512M cap is a
  boot-time transient, resident ~0 afterwards. Its cap is also wildly
  oversized for running `iptables` (see finding F7).
- Rows 8-9 run under the shared `diagnostic.lock` (`flock -w 90` at
  `inspect-approved-tls.sh:7`; `flock -w 180` at
  `run-trivy-advisories.sh:8`), as does the broker's worker path
  (`replay-broker.mjs:285-296`). The lock serialises one-shot jobs
  against replay workers and each other. It does **not** stop the
  production app container (row 3), broker (row 4), Caddy (row 6), or OS
  from being resident while a one-shot runs — see section 2.
- No systemd unit in tree sets `MemoryHigh`, `MemoryMin`,
  `MemorySwapMax`, or `TasksMax` (absence search, section 6). Only
  `MemoryMax` + `CPUQuota` appear, plus `TimeoutStopSec=20s` on the
  broker unit (`securi-replay.service:19`).
- Measured peaks (from `VPS-RESOURCES.md` section 2) stay well under
  caps: app 143.9-204.5 MiB, replay worker 106.0 MiB (VPS live) to
  314.0 MiB (local worst), Trivy advisories 930.7 MiB at the 1g cap
  (90.9%). The findings below are about ceiling oversubscription and
  unbounded neighbours, not observed exceedance.

## 2. Cap sums vs the 2048 MiB contract

Sums count distinct concurrent cgroups. OS, Docker daemon, and Caddy
have no in-tree caps (rows 6-7), so every scenario already exceeds its
printed sum by whatever they actually use (`UNKNOWN`).

| Scenario | Concurrent caps summed | Total | vs 2048 MiB |
|---|---|---:|---|
| A. Steady state (no diagnosis, no worker, egress exited) | wrapper 512 + app 512 + broker 512 | 1536 MiB | 75% in caps alone; 512 MiB left for OS + Docker + Caddy |
| B. Detailed diagnosis (adds replay worker) | A + worker 512 | **2048 MiB** | **100% in caps alone — FLAG F1** |
| C. Install-time preview validation (preview runs while production still up; production stopped only after preview passes) | preview 512 + app 512 + broker 512 + wrapper 512 | **2048 MiB** | **100% — FLAG F1** |
| D. Trivy advisories admin job (lock-held; worker excluded, app + broker still resident) | Trivy 1024 + app 512 + broker 512 + wrapper 512 | **2560 MiB** | **125% — FLAG F1** |
| E. TLS probe admin job (`docker exec` into row 3 plus its own container) | probe 512 + app 512 + broker 512 + wrapper 512 | **2048 MiB** | **100% — FLAG F1** |
| F. Boot transient (egress still running while public + broker start; before any diagnosis) | egress 512 + wrapper 512 + app 512 + broker 512 | 2048 MiB | 100% transient; +512 MiB (2560 MiB) if a diagnosis starts immediately |
| Naive all-caps sum (3 units + app + worker) | 512 x 5 | 2560 MiB | Misleading: double-counts rows 2/3 layers and counts exited egress. Distinct-concurrent scenario B (2048 MiB) is the correct headline |

CPU sums follow the same shape. Rows 1, 2, 4 each allow 100% and rows
3, 5, 8, 9, 10 each allow `--cpus 1`, so scenario B carries 4.0 cores of
quota (wrapper + app + broker + worker) and scenarios D/E carry 3-4.0,
plus unbounded Caddy and Docker. If the host has 1 vCPU (`UNKNOWN`,
section 1 preamble), quotas oversubscribe the host 3-4x; the serial
lease prevents worker-versus-Trivy contention but app, broker, and
Caddy still share one core. `CPUQuota` on rows 1-2 throttles the
`docker`/`iptables` clients, not the containerised work, so it gives
little real protection there.

Swap sums: host swap is 4 GiB. Container caps disable in-container swap
everywhere except Trivy (`--memory-swap 2g` at
`run-trivy-advisories.sh:14` allows 1 GiB of swap inside that job).
Systemd units set no `MemorySwapMax`, so the broker (row 4) may swap
against the host 4 GiB with no unit-level ceiling; `MemoryMax` caps
resident memory, it does not cap how much the cgroup can push into swap.

## 3. Findings: no limit, or limits summing over contract

- **F1 (sum over contract).** Distinct concurrent caps reach 2048 MiB
  (100% of host RAM) in the normal detailed-diagnosis path (scenario B)
  and in install-time preview (C), and 2560 MiB (125%) during the Trivy
  admin job (D) — in every case before OS, Docker daemon, and Caddy,
  which are uncapped in tree. The host survives today because measured
  peaks are far below caps (section 1 notes), but the ceilings do not
  enforce the 2GB contract; they only bound each cgroup individually.
  A single pathological page that legitimately filled both app and
  worker caps during one detailed diagnosis would put the host into
  swap/OOM territory with Caddy and the OS competing for the remainder.
- **F2 (no limit — Caddy).** `caddy.service` is required, ordered
  before/after the Securi units, and started by every install script,
  but neither its unit nor a Caddyfile is in tree, so no `MemoryMax`,
  `CPUQuota`, log, or timeout setting can be evidenced. It is the one
  always-on, Internet-facing process with no in-tree ceiling. Live
  value `UNKNOWN`; needs `systemctl show caddy.service` on the VPS.
- **F3 (no limit — Docker daemon and host).** No `daemon.json` is in
  tree: no default memory/CPU/log-driver ceilings for containers
  created outside the Sakura scripts, and no host-level guard. Any
  future `docker run` that forgets limit flags (as row 11 already does)
  inherits no protection.
- **F4 (no limit — helper container).** `install-public-replay.sh:32`
  creates the node-source container with no `--memory`, `--cpus`, or
  `--pids-limit`. It runs `/bin/true` and is removed immediately, so
  practical risk is negligible, but it is formally unbounded and is the
  pattern a copy-paste would propagate.
- **F5 (no swap ceiling on systemd units).** No `MemorySwapMax` on any
  unit (section 1). The broker can consume host swap freely; combined
  with Trivy's 1 GiB in-container swap allowance, two different swap
  regimes share the one 4 GiB host swap with no per-service budget.
- **F6 (no task/PID ceiling on host processes).** Containers get
  `--pids-limit 128` (64 in smoke harnesses), but no unit sets
  `TasksMax`. Broker thread/process growth is bounded only indirectly
  by `MemoryMax=512M`.
- **F7 (oversized transient caps).** `securi-egress.service` grants an
  `iptables` oneshot 512M and 100% CPU (`securi-egress.service:13-14`).
  Harmless after exit, but at boot it inflates scenario F and shows the
  caps were applied uniformly rather than sized per workload.
- **F8 (stale prior doc).** `VPS-RESOURCES.md:31` states host systemd
  units "carry no `MemoryMax`, `MemorySwapMax`, or `CPUQuota` directive"
  and cites line ranges that no longer match. The current in-tree units
  (mtime 2026-12-13 20:47) do carry `MemoryMax` + `CPUQuota`. That doc's
  live-enforcement question is still open — it now needs re-checking
  against the live VPS (`systemctl show`, its own section 4 step 2),
  not against this tree alone.

## 4. Findings: missing timeouts

Explicit timeouts present in tree are concentrated in application code
and admin one-shots. The systemd layer is almost bare:

| Unit / script | Start timeout | Stop timeout | Runtime bound | Restart guard | Evidence |
|---|---|---|---|---|---|
| `securi-public.service` | none explicit | none explicit (`docker stop --time 10` inside `ExecStop`) | none (`RuntimeMaxSec` absent) | `Restart=always`, `RestartSec=5`; no `StartLimitBurst/Interval` explicit | `securi-public.service:13-19` |
| `securi-replay.service` | none explicit | `TimeoutStopSec=20s` | none | `Restart=on-failure`, `RestartSec=2s`; no start-limit explicit | `securi-replay.service:16-19` |
| `securi-egress.service` | none | none (oneshot) | none | none (`oneshot` + `RemainAfterExit=`) | `securi-egress.service:9-12` |
| `securi-public-replay.conf` drop-in | none explicit; readiness loop bounded 30 x 1s | — | — | — | `securi-public-replay.conf:6` |
| Broker (`replay-broker.mjs`) | n/a (daemon) | n/a | Lease 120s; socket headers 2s, request 3s, keep-alive 0.5s | n/a | `replay-broker.mjs:21,411-412` |
| Broker Docker calls | inspect 800ms, create 1100ms, start 11.5s, rm 1500ms, flock-worker 15.9s | — | worker watchdog 15s (standalone backstop; broker's 11.5s fires first) | — | `replay-broker.mjs:185,194-195,199,213,285-287`; `worker.mjs:205-208` |
| TLS probe one-shot | `flock -w 90`; inner `timeout -k 3s 45s` on testssl | container removed on EXIT trap | elapsed validated <= 48s | — | `inspect-approved-tls.sh:7,27` |
| Trivy advisories one-shot | `flock -w 180`; fetch `AbortSignal.timeout(125000)` + 40 x 250ms poll | container removed on EXIT trap | no outer `timeout` wrapper on the `docker exec` fetch | — | `run-trivy-advisories.sh:8,24-35` |

Consequences:

- **T1.** A hung `docker start --attach` (row 2) or hung broker start
  waits on distro `DefaultTimeoutStartSec/StopSec` values that are not
  in tree (`UNKNOWN`). Only the broker's stop path (20s) and the
  container grace inside `ExecStop` (10s) are evidenced.
- **T2.** No `RuntimeMaxSec` anywhere: a wedged long-lived app or broker
  is never recycled by systemd; recovery depends on `Restart=` after a
  crash, not on a hung-but-alive process. No `WatchdogSec` either.
- **T3.** No explicit `StartLimitBurst`/`StartLimitIntervalSec`:
  crash-looping units restart every 2-5s indefinitely (subject to
  distro defaults, `UNKNOWN` in tree), logging and churning Docker
  state while they fail.
- **T4.** `ExecStartPost=/usr/local/sbin/securi-public-ready` on the
  public unit (`securi-public.service:14`) probes 20 times with
  `curl --max-time 2` + `sleep 1` (installed by
  `install-guarded-startup.sh:10`; script at
  `poc/deploy/sakura/securi-public-ready`). Worst case ~60s inside
  service start with no unit-level start timeout to bound it (T1).
- **T5.** The egress oneshot runs many `iptables -w` invocations with
  no timeout in unit or script (`securi-egress.service:11-12`;
  `poc/deploy/m1/guest-egress.sh`). A stuck xtables lock stalls boot
  ordering (`Before=caddy.service`) until distro defaults fire.
- **T6.** No `HEALTHCHECK` in any `poc/deploy` Dockerfile (absence
  search, section 6). Container health is inferred only from the
  ready-probe at install/start (`securi-public-ready`) and the broker's
  result validation. The one healthcheck in scope is the vendored
  `web-check/Dockerfile:76` (30s interval, 10s timeout), not production.
- **T7.** Admin one-shots are better bounded than the daemons (table
  above), except Trivy has no outer wall-clock `timeout` around its
  `docker exec` client; its bound is the in-flight AbortSignal plus
  the poll loop.

## 5. Findings: log rotation absence

No log bounding exists anywhere in the inspected production scope.
Searched `poc/deploy/` plus both root Compose files for `logging:`,
`max-size`, `max-file`, `logrotate`, `SystemMaxUse`, `LogRateLimit`,
`daemon.json`: **no matches** (section 6). Per surface:

- **L1. Containers (default json-file driver).** With no
  `daemon.json` log options and no `--log-opt` on any `docker run` /
  `create` in `poc/deploy/sakura/`, container logs grow unbounded on
  the VPS disk. The production app container is long-lived
  (`Restart=always`, `docker start --attach`), so its log is the
  accumulation point. Short-lived worker/probe/Trivy containers are
  removed promptly (bounded by lifetime, not by rotation), but the
  install scripts deliberately retain renamed rollback containers
  ("previous" / "failed" names in `install-public-egress.sh` and
  `install-public-replay.sh`), which also retain their logs; no prune
  step exists in tree.
- **L2. systemd journal.** No unit sets `StandardOutput`,
  `StandardError`, `LogRateLimitIntervalSec`, or `LogRateLimitBurst`,
  and no `journald.conf` is in tree. Journal growth is therefore at
  distro defaults (`UNKNOWN` here), shared across all units including
  Caddy and Docker.
  - Draft pointer (2026-12-13, not installed): `poc/deploy/sakura/journald-securi-limits.conf`
    proposes `SystemMaxUse=500M`, `SystemKeepFree=1G`,
    `LogRateLimitIntervalSec=30s`, `LogRateLimitBurst=1000` as a
    journald drop-in. It is approval-gated (G3), requires root plus
    `journalctl --rotate` and `systemctl restart systemd-journald`
    to install, and is verified read-only with `journalctl --disk-usage`.
    No host change has been made; live journal limits remain `UNKNOWN`
    until read on the VPS (section 9).
- **L3. Broker-mediated output is capped (the one bright spot).**
  `replay-broker.mjs` caps child stdout (`OUTPUT_LIMIT` 64 KiB default,
  512 bytes for inspect/create/rm calls: `replay-broker.mjs:20,110-124,
  185,195,213`) and discards child stderr (`stdio ... 'ignore'`,
  `replay-broker.mjs:112`). Broker-originated journal output itself is
  still unbounded by any in-tree setting (L2).
- **L4. Admin measurement residue.** `run-trivy-advisories.sh` creates
  a fresh `measurements/trivy-advisories.*` state directory (plus a
  1777 cache bind-mounted as `/tmp`) on every run and never deletes it
  (only the container is trapped for removal,
  `run-trivy-advisories.sh:9-17`). Repeat runs accumulate disk
  (`UNKNOWN` growth rate; cache holds the Trivy DB).
  The TLS probe is cleaner: its log lives on container tmpfs and dies
  with the container (`inspect-approved-tls.sh:21,27`, EXIT trap).
- **L5. tmpfs bounds (good, in-memory).** App `/tmp` 32m, worker 96m,
  TLS probe 32m, Retire smoke 64m — these count against each cgroup's
  memory cap and cannot grow disk. The Trivy cache bind mount is the
  exception: host disk, no size stated.
- **L6. Caddy logs.** No Caddyfile or unit in tree, so access/error log
  destinations and any rotation are `UNKNOWN` (see F2).
- **L7. Unbound (DNSSEC sidecar, inside the app container).**
  `use-syslog: no`, `log-queries/replies: no`, `verbosity: 0`
  (`unbound-portfolio.conf:10-12`) — quiet by config, and its caches
  are explicitly sized (msg 1m, rrset 2m, key 1m, neg 256k:
  `unbound-portfolio.conf:26-29`) inside the app's 512m cap. No action.

## 6. Non-production references (must not be sized as the VPS stack)

Dockerfiles cannot carry runtime memory/CPU limits; the caps above live
in `docker run/create` flags and Cloud Run deploy flags. For
completeness, the runtime limits documented for each image family:

| Image family | Dockerfile(s) | Documented runtime limits | Source |
|---|---|---|---|
| Main app (basic/engine/dnssec variants) | `cloud-run/Dockerfile`, `Dockerfile.basic`, `Dockerfile.engine`, `Dockerfile.dnssec` | Cloud Run `--cpu=1 --memory=512Mi --min=0 --max=1` (service later deleted; historical) | `cloud-run/README.md:15` |
| Browser replay worker | `cloud-run/browser-replay/Dockerfile` | Local `--memory 512m --memory-swap 512m --cpus 1 --pids-limit 128`; standalone run has no `docker run` timeout flag (worker watchdog 15s applies) | `browser-replay/README.md:27-31`; `worker.mjs:205-208` |
| Crypto tools | `cloud-run/crypto-tools/Dockerfile*` | Smoke `--memory 512m --memory-swap 512m --cpus 1 --pids-limit 64`, asserted against cgroup `memory.max = 536870912` | `crypto-tools/smoke.sh:116,123`; `crypto-tools/README.md:41-42` |
| Retire tools | `cloud-run/retire-tools/Dockerfile*` | Smoke `--memory 512m --memory-swap 512m --pids-limit 64` (no `--cpus` flag in the smoke script) | `retire-tools/smoke.sh:8-9` |
| Trivy advisories (Cloud Run revision) | `cloud-run/Dockerfile.trivy-config` (`trivy-advisories` target) | 1 vCPU / 4 GiB on Cloud Run — a different, larger allocation than the VPS admin job in row 9; do not conflate | `cloud-run/README.md:71` |
| Trivy SBOM (Cloud Run revision) | `Dockerfile.trivy-config` (`trivy-sbom` target) | 1 vCPU / 1 GiB on Cloud Run | `cloud-run/README.md:79` |
| TLS protocol fixture | `cloud-run/Dockerfile.tls-fixture` | Local Cloud Run comparison at 512 MiB / network none | `cloud-run/README.md:65` |
| Pre-deploy candidate check | (any app image) | `--network none --cpus=1 --memory=512m` prescribed before Cloud Run deploys | `cloud-run/README.md:140` |

Root-level vendored deploy files (upstream OSS trees, **not** the
deployed Securi stack; recorded here so they are never mistaken for
production limits — cf. `VPS-RESOURCES.md` section 1.5):

| File | Services | Limits in file |
|---|---|---|
| `http-observatory/docker-compose.yml:1-23` | `website` (uwsgi), `postgres` | **None.** No `mem_limit`, `cpus`, `deploy.resources`, `logging`, or `healthcheck` on either service |
| `http-observatory/Dockerfile` | app image | Unpinned `python:3.11` base; no healthcheck. Limits are a runtime concern, but the Compose file above supplies none |
| `web-check/docker-compose.yml:1-10` | `web-check` | **None.** No memory/CPU limits, logging, or healthcheck |
| `web-check/Dockerfile:76` | final image | `HEALTHCHECK --interval=30s --timeout=10s --start-period=15s --retries=3` — the only healthcheck in inspected scope; no resource limits (runtime concern) |
| `web-check/fly.toml:18-20` | Fly.io VM | `memory = '1gb'`, `cpus = 1`, shared CPU — upstream vendor config for Fly, not evidence for this VPS; if ever deployed to the 2048 MiB host it would consume half of RAM in one VM-sized container alongside the Securi stack |

M1-local references (not VPS):

- `poc/deploy/m1/deploy-image.sh` builds the linux/arm64 candidate on
  M1/Colima with plain `docker build` — no `--memory`/`--cpus` build
  limits in the script. Fine on M1; must not be copied to the VPS (see
  `VPS-RESOURCES.md` unknown item 9 on build footprint).
- `poc/deploy/m1/keep-preview-running.sh` only `docker start`s the
  existing `securi-m1-preview` container; its creation limits are not
  in tree (`UNKNOWN`).
- `poc/deploy/com.aigentace.portfolio.plist.example` (launchd, M1
  preview viewer): no memory/CPU keys exist in the example; only
  `ThrottleInterval=15` bounds restart rate. Localhost-only, not the
  VPS path.

## 7. Evidence for absences

Absence claims above rest on scoped searches over `poc/deploy/`,
`poc/deploy/sakura/`, and the two root Compose files (not a whole-tree
scan): `MemorySwapMax|MemoryHigh|MemoryMin|TasksMax|RuntimeMaxSec|
TimeoutStartSec|WatchdogSec|StartLimit|ManagedOOM` matched only
`TimeoutStopSec=20s` in `securi-replay.service:19`; `logging:|max-size|
max-file|logrotate|SystemMaxUse|LogRateLimit|daemon\.json` matched
nothing; `HEALTHCHECK` matched only `web-check/Dockerfile:76`. Every
`docker run`/`docker create` under `poc/deploy/` was enumerated
(10 sites: rows 3, 5, 8, 9, 10, 11, plus smoke/README variants in
section 6); row 11 is the only Sakura site without limit flags.

## 8. Recommendations (proposals only — nothing applied)

Each item needs its own approval gate per `DEPLOY-GATES.md` / the G3
production-change gate in `VPS-RESOURCES.md` section 6. Suggested
budget: keep distinct concurrent caps at or below ~1536 MiB so OS +
Docker + Caddy always retain ~512 MiB.

1. Give Caddy a ceiling via the existing drop-in precedent
   (`/etc/systemd/system/caddy.service.d/*.conf`, used by
   `install-guarded-startup.sh:15-17`): e.g. `MemoryMax=256M`,
   `CPUQuota=100%`, plus its log config committed to tree (closes F2, L6).
2. Rebalance scenario B/D sums: broker `MemoryMax` 512M -> 256M (broker
   idle/peak is `UNKNOWN`, measure first per `VPS-RESOURCES.md` step 2
   before lowering); egress 512M -> 64M (F7); keep app and worker at
   512m (measured peaks justify headroom). With Caddy at 256M the
   detailed-diagnosis ceiling stack becomes 512+512+256+256 = 1536 MiB
   plus OS/Docker. For scenario D, either accept Trivy exclusivity
   (stop app container during the admin job) or cap Trivy swap and
   document the 125% overlap as a timed, supervised exception.
3. Add `MemorySwapMax=0` (or a small explicit budget) to
   `securi-replay.service`, and `TasksMax=` to all three units (F5, F6).
4. Add explicit `TimeoutStartSec`, `TimeoutStopSec`, and `RuntimeMaxSec`
   to `securi-public.service` and `securi-replay.service`; add
   `StartLimitIntervalSec`/`StartLimitBurst` in `[Unit]` so crash loops
   back off (T1-T3). Bound the egress oneshot with a unit timeout (T5).
5. Bound logs: commit a `daemon.json` (or per-container `--log-opt`)
   with e.g. `max-size=10m`, `max-file=3` for the long-lived app
   container (L1); set journald `SystemMaxUse`/`RuntimeMaxUse` and
   per-unit `LogRateLimitBurst` (L2); clean or expire
   `measurements/trivy-advisories.*` state dirs (L4); prune retained
   rollback containers/logs on a schedule (L1).
6. Add the missing limit flags to the row-11 helper `docker create`
   for pattern hygiene (F4), and add `HEALTHCHECK` to production
   Dockerfiles or document why the ready-probe suffices (T6).
7. Correct `VPS-RESOURCES.md:31` (stale no-`MemoryMax` claim) once the
   live VPS values are read with `systemctl show` (F8).

## 9. Remaining `UNKNOWN`s (live-host verification needed)

Host RAM bytes and vCPU count; live `MemoryMax`/`CPUQuota`/`TasksMax`
on `securi-public`, `securi-replay`, `securi-egress`, and `caddy`;
live container caps on the running app; Docker daemon log config;
journald limits; Caddyfile log settings; broker idle/peak memory;
distro default timeout/start-limit values. All closable read-only via
`VPS-RESOURCES.md` section 4 steps 1-3 under gate G0 — no new scans or
changes are required to close them.

## 10. Dated note 2026-12-13 — Trivy advisories `--memory 1g --memory-swap 2g` exception (row 9)

Read-only analysis only: no config edited, no VPS contacted, no new run
executed. Sources are the in-tree script/service, the recorded VPS
measurement files, `RESUME.md`, `VPS-RESOURCES.md` section 2.3/5, and a
local `du` of the M1 Trivy cache (2026-12-13).

**Verdict: KEEP `1g`/`2g` — the exception is justified. Do not reduce to
`768m` on current evidence; a `768m` trial is needed before any reduction
(predicted to fail as a RAM-only cap).** Per-job justification does not
cure the host-level cap sum in scenario D (section 2, F1): that remains
a serial, supervised admin exception, not concurrent-safe headroom.

### Why this job is not like the 512m jobs

- The flag site is `poc/deploy/sakura/run-trivy-advisories.sh:13-16`
  (`--memory 1g --memory-swap 2g --cpus 1 --pids-limit 128`). Every other
  Sakura container is `512m`/`512m` swap-off (rows 3, 5, 8, 10, section 1).
- Inside the container, `trivy-advisories-service.mjs` downloads the
  vulnerability DB (`image --download-db-only`, :74-75), streams a SHA-256
  of the DB file (:83-84), then runs `trivy sbom --offline-scan
  --scanners vuln` (:85-86). Both Trivy phases run sequentially via
  `spawnSync` (:55-58) under a Node wrapper, with `TRIVY_CACHE_DIR`
  under `/tmp` (:57,111), bind-mounted from host state
  (`run-trivy-advisories.sh:10,15`). The input that must be pinned is
  small — the approved SBOM is 527 KiB on disk and capped `<4 MiB`
  (`trivy-advisories-service.mjs:15`) — so the DB, not the SBOM, drives
  memory. The compressed DB layer is itself allowed up to 512 MiB
  (:49) and decompresses to a ~1.9 GiB file (below).
- By contrast the jobs that fit 512m never load that DB at scale:
  Trivy *config* check 213.7 MiB, app 143.9-204.5 MiB, replay worker
  106.0 MiB (VPS) to 314.0 MiB (local worst), Retire.js 143.3 MiB,
  testssl probe 53.7 MiB (`VPS-RESOURCES.md` sections 2.2-2.3). Advisories
  is the measured outlier, not a uniform oversizing like F7.

### DB/cache size on disk (`du`, local M1, 2026-12-13)

- `~/.cache/trivy` = **1.9G** (`du`: 1,966,788 KiB), essentially all
  `db/trivy.db` = **1,909.4 MiB** (2,002,141,184 bytes, `du -k`:
  1,966,784 KiB) plus a 153-byte `db/metadata.json`
  (`UpdatedAt 2026-12-13T07:11:10Z`, `NextUpdate 2026-12-14T07:11:10Z`).
- Caveat: this is the host `trivy 0.77.0` cache on arm64, not the VPS
  run's cache. On the VPS each run creates a fresh
  `measurements/trivy-advisories.XXXXXX` state dir and cache bind
  (`run-trivy-advisories.sh:9-10`, never deleted; see L4), and downloads
  a pinned DB (`ghcr.io/aquasecurity/trivy-db@sha256:1104f4ad...`,
  `dbSha256 79cb75ef...`, `dbUpdatedAt 2026-12-13T01:11:50Z` in the
  evidence). Exact VPS `du` is `UNKNOWN`; the local figure corroborates
  the size class only. The recorded peak (930.7 MiB) is ~49% of the
  on-disk DB file — consistent with a mmap/page-cache-backed BoltDB
  working set, not with loading the whole file as anonymous RSS.

### Peak recorded for the advisories job (n = 1, VPS)

Three in-tree records agree byte-for-byte:

- `poc/out/sakura-trivy-advisories.e3UEJn/evidence.jsonl` line 2:
  `memoryPeakBytes 975859712`, `swapPeakBytes 0`, `wallMs 40551`,
  `cpuUsageUs 10991627`, container `b3df623e...`, image
  `sha256:917aae2e...`; line 1: 564 findings, 304 unique CVEs,
  `elapsedMs 40328`.
- `poc/out/sakura-trivy-advisories.e3UEJn/profile.json`:
  `peakMemoryBytes 975859712` against `memoryLimitBytes 1073741824`.
- `RESUME.md:191` (cited as `:189` in `VPS-RESOURCES.md`, stale line
  number): peak 930.7 MiB, swap peak 0, 40.551 s, at 1 vCPU / 1 GiB;
  repeated at `VPS-RESOURCES.md:193-195`.

Terminology note: the script reads cgroup v2 `memory.peak`
(`run-trivy-advisories.sh:43-44`), so 930.7 MiB is a whole-cgroup peak
(Node wrapper + Trivy phases + charged page cache), not a sampled
process RSS. No per-phase (download vs hash vs scan) peak and no
anon-vs-file split exists in tree (`UNKNOWN`) — which matters below,
because reclaimable file cache can shrink under a tighter cap while
anonymous memory cannot.

### Arithmetic against the candidate caps

| Cap | 930.7 MiB peak as % of cap | Headroom |
|---|---:|---:|
| 512m (everywhere else) | 181.8% | -418.7 MiB — impossible |
| 768m (proposed trial) | 121.2% | -162.7 MiB — over cap as measured |
| 1g (current) | 90.9% | +93.3 MiB |
| 2g | 45.4% | +1,117.3 MiB |

- The `--memory-swap 2g` half allows 1 GiB of in-container swap (vs
  swap-off elsewhere). The one recorded run used none
  (`swapPeakBytes 0`), so swap is unused headroom in that sample, not
  proven necessity — and not proven useless either, since there is no
  swap-off (1g/1g) run to compare.
- By the project's own 70% rule (`VPS-RESOURCES.md:473,501`), 930.7 MiB
  already fails at 1g (91%; threshold 716.8 MiB, exceeded by 213.9 MiB)
  and `VPS-RESOURCES.md:509-513` says any retest peak above 717 MiB is
  grounds to move *up* toward 2g or shrink the input. Cutting to 768m
  goes the opposite direction from that rule. With only 93.3 MiB
  (9.1%) headroom and a DB refreshed daily (next-update +24 h in the
  evidence), DB growth alone could push a future run over 1g; the
  trend is `UNKNOWN` from a single sample.

### What a 768m trial would have to prove (proposal only, not run)

A reduction is only credible if a tighter cap forces page-cache
reclaim / GC pressure that the 1g run never needed. That is a testable
hypothesis, not an assumption: run ≥3 fresh containers on the *same*
pinned DB digest and SBOM SHA (`f8bbc43d...`) at 768m (with 2g swap and
with swap-off), plus a 1g/1g swap-off control, recording
`memory.peak`, `memory.swap.peak`, anon/file split if available,
`OOMKilled`, wall/CPU, and identical 564/304 findings. Until such a
trial passes the section 5.1 criteria, keep `1g`/`2g` under the
diagnostic lock (`run-trivy-advisories.sh:7-8`) as a short admin job.



