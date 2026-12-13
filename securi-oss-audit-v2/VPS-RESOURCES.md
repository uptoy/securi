# VPS Resources — Sakura 2GB-class host (read-only plan)

Author role: analyst only. No SSH was run, no production host was probed, and no
file outside this document was edited. Every value below is either cited to a
file and line in this tree or marked `UNKNOWN`. Anything marked `UNKNOWN` must
be measured by the parent session using the serial procedure in section 4
before it is used for a sizing decision.

Scope note on terminology: `512MB / 1GB / 2GB` is assessed in two senses.
Section 5.1 covers the per-container `--memory` cap ladder that can be tested
on the current host. Section 5.2 covers whole-VPS sizes. Do not conflate them:
a workload that fits a 512 MiB container cap still does not fit a 512 MiB VPS,
because the OS, Docker, Caddy, the broker, and the application container must
all coexist on the host.

## 1. Current limits found in tree

### 1.1 Host (Sakura VPS, `securi.aigent-works.com`)

| Item | Value in tree | Source |
|---|---|---|
| Host RAM class | 2GB class (policy); exact bytes `UNKNOWN` | `securi-oss-audit-v2/00-GOAL.md:9`; `RESUME.md:218` |
| Host swap | 4 GiB, present after every recorded reboot; 0 used at samples | `RESUME.md:187`, `RESUME.md:193`, `RESUME.md:198`, `RESUME.md:243`, `RESUME.md:267`, `RESUME.md:282` |
| Host vCPU count | `UNKNOWN` (only per-container `--cpus 1` is recorded) | absence in tree; see section 3 |
| Host disk total | `UNKNOWN`; 84 GiB free at one sample | `RESUME.md:243` |
| Diagnostic concurrency | Serial, one job at a time, shared `diagnostic.lock` | `securi-oss-audit-v2/00-GOAL.md:9`; `RESUME.md:202`-`RESUME.md:204` |
| Startup order | egress → replay broker / public app → Caddy | `poc/deploy/sakura/securi-egress.service:1`-`15`; `poc/deploy/sakura/securi-public.service:1`-`17`; `RESUME.md:218` |
| Public entry | Caddy only; app on `127.0.0.1:18789` | `RESUME.md:218`; `poc/README.md:241` |
| Live compose / Caddyfile | Exists on VPS per docs, content `UNKNOWN` (not in tree) | `poc/README.md:241`; absence noted in `securi-oss-audit-v2/WAVE1-DELTA.md:38` |

Host systemd units in tree carry no `MemoryMax`, `MemorySwapMax`, or
`CPUQuota` directive (`poc/deploy/sakura/securi-public.service:8`-`17`,
`poc/deploy/sakura/securi-replay.service:6`-`30`,
`poc/deploy/sakura/securi-egress.service:8`-`12`). The "2GB class" memory
figure in `RESUME.md:218` therefore cannot be tied to an in-tree unit limit.
It is either the host RAM class or a live-unit setting that differs from the
in-tree copy. Treat the live value as `UNKNOWN` until the parent runs
`systemctl show` (section 4, step 2). Do not assume the in-tree units are
byte-identical to the live units.

### 1.2 Production public application container (`securi-works-candidate`)

- Memory cap 512m, memory+swap cap 512m (swap inside the container is
  therefore disabled), 1 CPU, 128 PIDs:
  `poc/deploy/sakura/install-public-egress.sh:38`-`40` and
  `poc/deploy/sakura/install-public-replay.sh:67`-`72` (`make_app`).
- Read-only root filesystem, `/tmp` tmpfs 32m, all capabilities dropped,
  `no-new-privileges`, IPv6 disabled in container:
  `poc/deploy/sakura/install-public-egress.sh:39`-`40`.
- Published only on loopback `127.0.0.1:18789:8080`:
  `poc/deploy/sakura/install-public-egress.sh:38`.
- Latest recorded production image:
  `securi-portfolio:sakura-display-crawl4`,
  `sha256:fd6fae77c2ea10c8fcb0841d39589c87304d07298314d3f3611d5c944499569b`
  (`RESUME.md:354`, `:356`; switched in 2026-12-13). The previous
  production image `securi-portfolio:sakura-display-crawl3`,
  `sha256:220c20199662adaf707c83a0dd5b369b0a5c80789de0a3273514d006897b526f`
  (`RESUME.md:330`), is now the rollback image, preserved stopped as
  `securi-crawl3-rollback-20261213` (`RESUME.md:356`). Earlier recorded
  digests include
  `sha256:30a8273b8c462f87e42880b06b67663cf6118a184c4d503fa1f04fba186fd822`
  (`RESUME.md:312`) and
  `sha256:81d6ef007f8ce12bcec6554ac7ad6d3ec61b1cd7978ca7baf4872dd988258d86`
  (`RESUME.md:279`). Image size on the VPS: `UNKNOWN`.
- Base image for the application stages: `node:22-slim` pinned by digest
  `sha256:bb1bfa8eeb0ecbb463fc52f1b689d147b73f53cc57ab6cf0d22eb27504e27070`
  (`poc/deploy/cloud-run/Dockerfile.basic:1`,
  `poc/deploy/cloud-run/Dockerfile.engine:1`,
  `poc/deploy/cloud-run/Dockerfile:1`). The Sakura candidate images are
  described as thin layered images over a prior production image
  (`RESUME.md:319`), so their size cannot be derived from the base alone.
- One recorded local measurement of the shared-engine image: about 93.4 MB,
  linux/amd64, digest
  `sha256:a172728d7d1dac65c6a412b4d1288da0478c94324630637b301124210c413c27`
  (`poc/research/COMMON-ENGINE-VERIFICATION.md:6`). This is an M1-built
  candidate size, not a measured size of the current VPS production image.

### 1.3 Browser replay worker container (via `securi-replay` broker)

- Memory cap 512m, memory+swap 512m, 1 CPU, 128 PIDs, network `none`,
  read-only, `/tmp` tmpfs 96m, user `1001:1001`:
  `poc/deploy/sakura/replay-broker.mjs:193`-`194`.
- Broker hard-codes `MEMORY = 512 * 1024 * 1024` and rejects any worker result
  whose `limitBytes` differs or whose peak exceeds it:
  `poc/deploy/sakura/replay-broker.mjs:24`, `RESUME.md` evidence at
  `poc/deploy/sakura/replay-broker.mjs:105`-`107`.
- Pinned worker image:
  `sha256:99280d18b71e0b4aa1badc39599007b1d5aeffb17308ab59c5231f63c63f5c40`,
  expected user `1001:1001`, entrypoint `["node","/replay/worker.mjs"]`:
  `poc/deploy/sakura/replay-broker.mjs:16`, `poc/deploy/sakura/replay-broker.mjs:183`-`188`.
- Input ceilings that bound memory growth: fixture 2 MiB total, HTML
  512 KiB, at most 48 assets of 128 KiB each
  (`poc/deploy/sakura/replay-broker.mjs:62`-`68`,
  `poc/deploy/cloud-run/browser-replay/worker.mjs:8`-`14`).
- The broker itself runs on the host under `securi-replay.service` with a
  0600 Unix socket, UID 1000 (`poc/deploy/sakura/securi-replay.service:7`-`15`,
  `poc/deploy/sakura/install-public-replay.sh:48`). It holds the shared
  diagnostic lease for up to 120 s (`poc/deploy/sakura/replay-broker.mjs:21`,
  `poc/deploy/sakura/replay-broker.mjs:233`-`264`). Broker idle memory:
  `UNKNOWN` (no in-tree measurement).

### 1.4 Administrator one-shot containers on the VPS

| Job | Cap | Source |
|---|---|---|
| Fixed-host TLS protocol probe (`--protocols`, testssl.sh) | 512m / swap 512m, 1 CPU, 128 PIDs, tmpfs 32m | `poc/deploy/sakura/inspect-approved-tls.sh:20`-`23`; image `sha256:d0de6dd33eead81d06b3fb946032d6c9d0a7583e2c7193bb5ec150bd48f028c9` at line 19; peak validated ≤ 512 MiB at line 44 |
| Trivy SBOM advisories vs approved SBOM | 1g RAM, 2g memory+swap (1 GiB swap room), 1 CPU, 128 PIDs | `poc/deploy/sakura/run-trivy-advisories.sh:13`-`16`; image `sha256:917aae2eeaf5ad682e00d4e9a01c6d69ab18d69764a680bd53950f107e6a765e` at line 11; peaks read at lines 43-47 |
| Retire.js / OCSP / CRL / Trivy-config offline checks | Caps vary by harness; VPS peaks recorded, caps `UNKNOWN` in those records | `RESUME.md:188` |

Both administrator scripts take the shared lock before running
(`poc/deploy/sakura/run-trivy-advisories.sh:7`-`8` with `flock -w 180`;
`poc/deploy/sakura/inspect-approved-tls.sh:6`-`7` with `flock -w 90`), which
is what makes them serial-safe to schedule. Do not run them concurrently with
a public diagnosis.

### 1.5 Non-production references (do not size the VPS from these)

- Cloud Run service config `--cpu=1 --memory=512Mi --min=0 --max=1`
  (`poc/deploy/cloud-run/README.md:15`). The old Cloud Run service was later
  deleted (`RESUME.md:251`, `RESUME.md:259`). Historical only.
- Cloud Run Trivy variants ran at 1 vCPU / 4 GiB (advisories) and
  1 vCPU / 1 GiB (SBOM) (`poc/deploy/cloud-run/README.md:71`,
  `poc/deploy/cloud-run/README.md:79`). Cloud allocation, not VPS evidence.
- Local M1 smoke harnesses at 512m: crypto tools
  (`poc/deploy/cloud-run/crypto-tools/smoke.sh:115`-`117`, limit asserted as
  536870912 bytes at line 123), Retire tools
  (`poc/deploy/cloud-run/retire-tools/README.md:22`), browser replay
  (`poc/deploy/cloud-run/browser-replay/README.md:30`). Useful as synthetic
  fixtures only.
- OSS trees vendored in this workspace carry no production resource limits
  and must not be mistaken for the deployed stack:
  `http-observatory/docker-compose.yml:1`-`23` (no limits),
  `web-check/docker-compose.yml:1`-`8` (no limits),
  `http-observatory/Dockerfile:3` (unpinned `python:3.11`).
  Web-Check was explicitly not adopted (`poc/README.md:95`).

### 1.6 Application-level memory behavior relevant to sizing

- Diagnostic results are held in memory for 30 minutes and vanish on
  container restart (`RESUME.md:245`, `poc/README.md:241`). Resident result
  memory therefore grows with retained jobs; the 20-result / 30-minute bound
  is documented for Cloud Run
  (`poc/deploy/cloud-run/README.md:43`) but the VPS bound is `UNKNOWN` and
  must be confirmed in code before relying on it.
- Replacing the production container discards in-memory jobs; the recorded
  operating rule is to check the last 10 minutes of logs for activity before
  switching (`RESUME.md:321`). Any measurement that recreates the production
  container must respect this rule and gate G3 in section 6.
- The crawl extension (up to 6 pages, 10 in registered mode, depth 2) adds
  resident work in detailed mode (`RESUME.md:318`). No peak was recorded for
  the crawl-enabled build; treat its memory as `UNKNOWN` until measured.

## 2. What is measured

All values below were recorded in tree. "Peak" means cgroup v2
`memory.peak` unless the source says RSS. Local M1 Docker measurements are
labelled as such and must not be quoted as VPS measurements.

### 2.1 Production application on the VPS

- cgroup peak 204.5 MiB, swap peak 0, sampled after a reboot; host swap
  4 GiB with 0 used at sample time; SSD free 84 GiB
  (`RESUME.md:243`). The sampling window (idle vs during diagnosis) is not
  defined in the record.
- Container peak 143.9 MiB, swap peak 0 (`RESUME.md:267`).
- Application cgroup peak 145.1 MiB, swap peak 0 (`RESUME.md:282`).
- Interpretation: three single-point samples, all below 42% of the 512m cap,
  all with zero swap. They prove the sampled diagnoses fit. They do not
  establish a distribution, a worst case, or a per-mode split.

### 2.2 Replay worker peaks

- VPS live replay of captured `aigent-ace.com` HTML plus 4 same-origin JS
  assets: max 106.0 MiB (`RESUME.md:194`).
- VPS synthetic-page replay after reboot: peak 229.8 MiB (`RESUME.md:188`).
- Local isolated container, synthetic input: peak about 256 MiB
  (`poc/research/COMMON-ENGINE-VERIFICATION.md:20`).
- Local synthetic ladder (separate containers, not Cloud Run):
  browser peak 314.0 MiB at a 512 MiB cap, 330.1 MiB at 1 GiB, 323.7 MiB at
  2 GiB; application peak 140.9 / 151.7 / 149.0 MiB at the same caps
  (`poc/research/R4-SHARED-ENGINE-VERIFICATION.md:14`-`20`).
- Explicit gap: in the `RESUME.md:243` run the replay container standalone
  peak was not sampled. No record gives the summed peak of application plus
  replay while a detailed diagnosis holds the lease.
- Wall-time anchors (local): shared-engine diagnosis 1,970 ms at peak about
  132.8 MiB (`poc/research/COMMON-ENGINE-VERIFICATION.md:7`); r4 candidate
  1,495 ms at about 134.4 MiB (`poc/research/R4-SHARED-ENGINE-VERIFICATION.md:6`);
  single-route local container 363 ms wall, 159 ms CPU, max RSS 94,984 KiB
  (`RESUME.md:72`).

### 2.3 Administrator one-shot jobs on the VPS

Network-disabled, shared-lock runs (`RESUME.md:188`): Playwright synthetic
229.8 MiB (section 2.2), testssl.sh fixed-loopback protocols 53.7 MiB,
Retire.js over 16 saved JS files 143.3 MiB, Trivy config check on an approved
Dockerfile 213.7 MiB, OCSP/CRL synthetic verifications at most 5.71 MiB.

Trivy SBOM advisories on the VPS under a 1 vCPU / 1 GiB container limit:
564 findings, 304 unique public CVEs, 40.551 s wall, peak 930.7 MiB, swap
peak 0 (`RESUME.md:189`). Arithmetic: 930.7 MiB is 90.9% of a 1024 MiB cap.
This job does not fit a 512m cap and has thin headroom at 1g. It is the most
memory-bound measured job in tree.

### 2.4 Host-level observations on the VPS

- 4 GiB swap present and automatic recovery of Docker, Caddy, and the public
  container after reboot confirmed repeatedly
  (`RESUME.md:187`, `RESUME.md:193`, `RESUME.md:198`, `RESUME.md:240`).
- Four services enabled and active in the order egress, replay, public,
  Caddy; broker socket UID 1000 mode 0600; app on `127.0.0.1:18789`
  (`RESUME.md:218`). No recollection of a failed recovery in tree.
- No host OOM kill, swap-in storm, or CPU saturation incident is recorded in
  tree. Absence of a record is not proof none occurred; see section 3.

## 3. What is unmeasured or unknown

Each item below is `UNKNOWN` from tree alone. The parent procedure in
section 4 is designed to close items 1-9 without active scanning. Items
10-12 require separate approval (gate G6).

1. Host totals: RAM bytes, vCPU count and model, disk capacity, kernel and
   Docker versions, steal time. Only "2GB class" and one 84 GiB free sample
   exist (`RESUME.md:218`, `RESUME.md:243`).
2. Live enforcement: whether live systemd units or live containers carry
   caps beyond the in-tree scripts (section 1.1 discrepancy), and the live
   Docker `memory`, `memorySwap`, `cpus`, and `pidsLimit` values.
3. Idle footprint: OS plus Docker daemon plus Caddy plus egress plus broker
   plus idle application, with no diagnosis running.
4. Per-mode application peaks: simple vs detailed, registered host
   (`aigent-ace.com`) vs unregistered public domain, with and without crawl,
   including HTML/PDF generation. Existing samples do not label the mode
   precisely enough to reuse.
5. Worst-case serial stack: application peak while holding the lease plus a
   simultaneous replay worker at its own peak, plus broker and Caddy.
6. Repeatability: n=1 samples only. No p50/p95/max, no variance across
   targets the parent is allowed to touch.
7. Retention growth: memory held by up to 30 minutes of retained results
   under repeated public diagnoses (`RESUME.md:245`).
8. Disk footprint on the VPS: production and rollback image sizes, stopped
   containers retained as rollback (`RESUME.md:319`, `RESUME.md:328`),
   builder cache, container logs, `/var/log`, measurement directories under
   `~/.local/share/securi`, and tmpfs `/tmp` behaviour. Growth rate over
   time is entirely unmeasured.
9. Build footprint: peak memory and disk if a linux/amd64 candidate is built
   on the VPS, and whether candidates are built on M1 or on the VPS at all.
   The completion spec requires an amd64 candidate build and serial
   verification on the 2GB / 4GiB-swap VPS
   (`securi-oss-audit-v2/25-DEPLOYMENT-COMPLETION.md:16`), but no build peak
   is recorded.
10. Active-tool fit on the VPS: ZAP, Nuclei, Wapiti, Nikto, WPScan.
    Only archived records were converted to admin reports; no scanner was
    started on the VPS (`RESUME.md:206`, `RESUME.md:215`). Their VPS memory,
    CPU, disk, and duration are `UNKNOWN` and must not be extrapolated from
    M1 detail runs (about 334 s for four tools locally, `RESUME.md:84`).
11. Full testssl.sh behaviour on the VPS: only a fixed-host `--protocols`
    probe at 512m was measured (53.7 MiB, `RESUME.md:188`). The full scan
    path with a 30-minute timeout (`poc/README.md:164`) is unmeasured.
12. Failure behaviour: OOMKill counters, `dmesg` pressure events, journal
    size, container restart counts, and behaviour when the 512m cap is
    exceeded by a hostile or pathological page. Input ceilings bound the
    replay worker, but the application fetches arbitrary public pages within
    its own existing limits, which are `UNKNOWN` from this inventory alone.
13. Time-series pressure: hourly load, swap usage trend, and disk trend.
    All host figures in tree are point samples.

## 4. Serial measurement procedure for the 2GB VPS

Run these steps in order, one command at a time, from the parent session.
Do not parallelise diagnoses. After each timed run, wait for full
completion and confirm the shared lock is free before starting the next
one. Stop and report at any gate in section 6. Never print secret values:
do not `cat` any `*.env` file, do not dump container `Env`, and do not copy
credentials into logs or chat.

Recording rule for every step: note UTC time, `boot_id`, image digest, and
container ID alongside the numbers. A peak without its image digest and
sampling window is not reusable evidence. Note that `memory.peak` on the
long-lived production container is a lifetime maximum since container
start; it does not reset between diagnoses. For the production container,
therefore record `memory.current` and `cpu.stat` deltas bracketing a single
diagnosis, and reserve clean `memory.peak` readings for fresh throwaway
containers that exist for exactly one job.

### Step 0 — Confirm the host identity (gate G0)

Verify the pinned host key before any session. The fingerprint recorded in
tree is `SHA256:nzfmwxw9r38vMDWkYphYuqmoyVwsWnLYRhpBVwZ312E`
(`REMAINING-2026-12-13.md:23`). Confirm the stored key matches this value
with strict host-key checking enabled; if it does not match, stop.
Do not disable host-key verification to make a session succeed.

### Step 1 — Host totals (read-only)

Run each command separately and save the full output:

```sh
free -b
swapon --show
nproc
lscpu | head -n 20
df -h /
cat /proc/sys/vm/swappiness
cat /sys/fs/cgroup/memory.max
cat /sys/fs/cgroup/memory.current
cat /sys/fs/cgroup/memory.swap.max
uptime
cat /proc/loadavg
vmstat 1 3
```

Expected: total RAM confirms or corrects the "2GB class" claim; swap total
is 4 GiB; `vmstat` shows no sustained swapping (`si`/`so` zero) while idle.
Stop if swap is already heavily used before any test: record it as the
baseline and report before proceeding.

### Step 2 — Live enforcement and idle footprint (read-only)

```sh
systemctl show securi-public.service securi-replay.service securi-egress.service caddy.service -p Id,MemoryMax,MemorySwapMax,CPUQuotaPerSecUSec,TasksMax,ActiveState,SubState
docker version --format '{{.Server.Version}}'
docker ps --no-trunc
docker stats --no-stream
docker system df
docker images --digests
docker network inspect securi-public --format '{{.Driver}} {{.EnableIPv6}}'
ss -tlnp | grep -E ':(80|443|18789|18790) '
curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:18789/report.pdf
```

For the production and any replay containers, inspect limits only (never
environment values):

```sh
docker inspect securi-works-candidate --format 'image={{.Image}} started={{.State.StartedAt}} oom={{.State.OOMKilled}} restarts={{.RestartCount}} mem={{.HostConfig.Memory}} memswap={{.HostConfig.MemorySwap}} cpus={{.HostConfig.NanoCpus}} pids={{.HostConfig.PidsLimit}} net={{.HostConfig.NetworkMode}}'
cat /sys/fs/cgroup/system.slice/docker-$(docker inspect -f '{{.Id}}' securi-works-candidate).scope/memory.current
cat /sys/fs/cgroup/system.slice/docker-$(docker inspect -f '{{.Id}}' securi-works-candidate).scope/memory.peak
cat /sys/fs/cgroup/system.slice/docker-$(docker inspect -f '{{.Id}}' securi-works-candidate).scope/memory.swap.peak
cat /sys/fs/cgroup/system.slice/docker-$(docker inspect -f '{{.Id}}' securi-works-candidate).scope/cpu.stat
```

Wait 60 seconds with no diagnosis running and repeat `docker stats
--no-stream` plus the three cgroup reads. The pair of samples defines the
idle footprint (closes unknown items 1-3). Stop if anonymous
`report.pdf` is not 401, if the app listens beyond loopback, or if live
caps contradict section 1 without explanation.

### Step 3 — Disk and log footprint (read-only)

```sh
du -sh /var/lib/docker 2>/dev/null
docker system df -v
journalctl --disk-usage
du -sh ~/.local/share/securi/* 2>/dev/null | sort -h
stat -c '%n %s' ~/.local/share/securi/diagnostic.lock
flock -n ~/.local/share/securi/diagnostic.lock -c 'echo LOCK_FREE' || echo LOCK_HELD
```

`LOCK_FREE` is required before every timed step below. If the lock is held,
wait and re-check; never break or delete another job's lock.

### Step 4 — Offline synthetic jobs in fresh containers (gate G1)

Each job below is network-disabled, single-instance, and uses an image
already pinned in tree. Run them strictly one after another. For each,
capture cgroup peaks from inside or immediately after the run using the
pattern already in tree (`memory.peak`, `memory.swap.peak`, `cpu.stat`
usage delta; see `poc/deploy/sakura/run-trivy-advisories.sh:22`-`47` and
`poc/deploy/cloud-run/crypto-tools/smoke.sh:123`-`151`).

1. Crypto/OCSP/CRL smoke at 512m (existing harness):
   `sh poc/deploy/cloud-run/crypto-tools/smoke.sh --json <pinned-image>`
   run on the VPS only if that pinned image is already present; do not
   pull a new image without gate G4. Expect limit 536870912 asserted and
   six verdicts with peaks in single-digit MiB (section 2.3).
2. Retire.js smoke at 512m (existing harness,
   `poc/deploy/cloud-run/retire-tools/README.md:22`): synthetic old/new
   libraries, expect CVE hits only on the old fixture.
3. Browser replay synthetic at 512m via the broker path with a synthetic
   fixture only (worker caps in section 1.3). Expect `observed` status and
   a `memory.peakBytes` well under 536870912.
4. Trivy config check on an already-approved Dockerfile at its recorded
   cap class. Expect a peak near the recorded 213.7 MiB
   (`RESUME.md:188`); a materially higher peak is a stop-and-report event.

After each job: `docker ps -a` must show no leftover `securi-replay-*`
containers, and `flock -n` must again print `LOCK_FREE`.

### Step 5 — Cap ladder on throwaway containers (gate G1, still offline)

To test 1 GiB and 2 GiB caps without touching production, rerun the Step 4
synthetic jobs in fresh containers with `--memory 1g --memory-swap 1g`,
then `--memory 2g --memory-swap 2g`, changing nothing else. Record peak,
swap peak, CPU microseconds, and wall time per run. The local ladder in
`poc/research/R4-SHARED-ENGINE-VERIFICATION.md:16`-`20` predicts peaks will
barely move with the cap; confirm or refute that on the VPS. Never resize
the production container as part of this step (that is gate G3).

Also rerun the Trivy SBOM advisories job (in-tree script,
`poc/deploy/sakura/run-trivy-advisories.sh:13`-`47`) exactly as recorded —
1g / 2g — and confirm peak, swap peak, wall time, and finding counts
against `RESUME.md:189`. Do not lower its cap to 512m on the VPS: tree
arithmetic already proves it cannot fit (930.7 MiB peak). If a smaller cap
must be tested, do it only on M1 with the same pinned image and label the
result as local evidence.

### Step 6 — Single approved-target live diagnoses (gate G2)

Only after Steps 1-5 pass. Use only the already-approved registered host
`aigent-ace.com` through the normal authenticated production form (simple
mode first, then detailed mode, never together). Before each run record
`memory.current`, `memory.swap.current`, and `cpu.stat` for the production
cgroup; after completion (Web, HTML, and PDF all consistent) record them
again and compute deltas. Repeat each mode at least three times
sequentially, confirming `LOCK_FREE` between runs, to obtain a minimal
distribution instead of another single point. Include one detailed run
with crawl enabled and, only if it can be done without changing
production configuration, one with crawl disabled; otherwise record crawl
state from the deployed image label as `UNKNOWN` and do not improvise a
configuration change.

For the detailed mode, also capture the replay worker peak for that same
diagnosis from the broker result (`memory.peakBytes`,
`poc/deploy/sakura/replay-broker.mjs:105`-`107`) so the summed serial stack
(application delta + worker peak + broker/Caddy idle from Step 2) can be
computed. This closes unknown item 5.

An unregistered public domain may be used only if it is already covered by
the standing approval that covers the recorded `example.com` runs
(`RESUME.md:273`-`275`, `RESUME.md:281`). If that standing approval is in
any doubt, stay with `aigent-ace.com` and mark general-domain peaks
`UNKNOWN`.

### Step 7 — Retention and repeat-baseline check (read-only plus Step 6 repeats)

With diagnoses completing normally, sample `memory.current` immediately
after a diagnosis and again at 5, 15, and 30 minutes without new diagnoses.
This measures retained-result memory decay (unknown item 7). Do not flood
the host with artificial diagnoses to force retention growth; three
sequential Step 6 runs are sufficient for this plan. Record host
`free -b` and `df -h /` after the sequence (unknown items 8 and 13,
short-window portion).

### Step 8 — Failure-observation sweep (read-only)

```sh
docker inspect securi-works-candidate --format 'oom={{.State.OOMKilled}} restarts={{.RestartCount}} exit={{.State.ExitCode}}'
journalctl -u securi-public.service -u securi-replay.service --since '7 days ago' -p warning --no-pager | tail -n 100
dmesg 2>/dev/null | grep -i -E 'oom|out of memory|killed process' | tail -n 20
systemctl show securi-public.service securi-replay.service -p NRestarts,MemoryCurrent,MemoryPeak
```

Report empty results as "none observed in window", never as proof that no
event occurred outside the window. A reboot or startup-order retest is
gate G5 and is not part of this read-only sequence.

### Evidence bundle per run

For every timed run save one record containing: UTC time, `boot_id`, mode
and target class (registered vs unregistered, no credentials), image
digest, container ID, cap values, wall ms, CPU microseconds delta,
`memory.peak` and `memory.swap.peak` (fresh containers) or
`memory.current` deltas (production container), host `MemAvailable` before
and after, swap used before and after, and exit/OOM status. Keep the
arithmetic (percentages in section 5) in the report, with raw bytes
preserved so thresholds can be recomputed.

## 5. Fit assessment criteria: 512 MiB, 1 GiB, 2 GiB

Apply the criteria below to Step 4-6 evidence. A job "fits" a cap only if
all container criteria and all host criteria pass on at least three
sequential runs (for the production application) or three fresh-container
runs (for one-shot jobs). Single-run passes are provisional.

### 5.1 Per-container cap ladder (testable on the current 2GB host)

Container criteria, per run:

- `memory.peak <= 70%` of the cap. The 30% reserve absorbs target variance,
  which tree data cannot yet quantify (unknown item 6).
- `memory.swap.peak == 0` for caps with swap disabled
  (`--memory-swap` equal to `--memory`); for the Trivy SBOM job
  (`--memory 1g --memory-swap 2g`), swap peak must stay below 5% of the RAM
  cap and host swap must not grow.
- `OOMKilled == false`, exit code as expected, no new restart.
- Wall time within 2x of the recorded baseline for the same job, and CPU
  microseconds consistent with a single vCPU (no throttling storm; check
  `cpu.stat` `nr_throttled` does not grow materially).

Host criteria, per run (2GB host):

- `MemAvailable` after the run stays at or above 25% of total RAM.
- Host swap used does not increase during the run and returns to baseline.
- Load average (1 min) does not exceed the vCPU count.
- Disk free stays at or above both 10 GiB and 20% of the filesystem.

Verdicts from existing tree evidence (to be confirmed by section 4):

| Job | 512 MiB cap | 1 GiB cap | 2 GiB cap |
|---|---|---|---|
| Production app (simple/detailed) | PASS provisionally: peaks 132-205 MiB, below 42% of cap (`RESUME.md:243`, `RESUME.md:267`, `RESUME.md:282`) | PASS with headroom; local peak barely moves (151.7 MiB, `poc/research/R4-SHARED-ENGINE-VERIFICATION.md:19`) | PASS but unjustified: no measured benefit over 1 GiB |
| Replay worker | PASS provisionally: worst recorded peak 314.0 MiB = 61% of cap (`poc/research/R4-SHARED-ENGINE-VERIFICATION.md:18`); VPS live 106.0 MiB (`RESUME.md:194`) | PASS: 330.1 MiB = 32% of cap | PASS but unjustified for this worker |
| Fixed TLS probe | PASS: 53.7 MiB (`RESUME.md:188`) | PASS | PASS, unnecessary |
| Retire.js offline | PASS: 143.3 MiB (`RESUME.md:188`) | PASS | PASS, unnecessary |
| Trivy config | PASS: 213.7 MiB = 42% of cap (`RESUME.md:188`) | PASS | PASS, unnecessary |
| OCSP/CRL verify | PASS: at most 5.71 MiB (`RESUME.md:188`) | PASS | PASS, unnecessary |
| Trivy SBOM advisories | FAIL by arithmetic: 930.7 MiB peak exceeds any 512 MiB cap (`RESUME.md:189`) | CONDITIONAL FAIL: 930.7 MiB = 91% of cap, violating the 70% rule (`RESUME.md:189`) | PASS candidate: must be re-measured at 2g before approval; expect about 46% of cap |

Consequences:

- Keep the production application and replay worker at 512m unless Step 6
  shows a run above 358 MiB (70% of 512 MiB). Raising their caps without
  such evidence only reduces the protection the cap provides against a
  pathological page (unknown item 12).
- Keep Trivy SBOM advisories at 1g/2g only as a short administrator job
  under the lock, and treat any peak above 717 MiB (70% of 1 GiB) on retest
  as grounds to move it to a 2g cap or to reduce its input/SBOM size. Never
  schedule it concurrently with a public diagnosis; the lock already
  enforces this (`poc/deploy/sakura/run-trivy-advisories.sh:7`-`8`).
- A larger cap does not make this design concurrent. Serial execution is a
  correctness and safety property (shared lock, `RESUME.md:202`-`RESUME.md:204`),
  not a memory shortage to be bought away.

### 5.2 Whole-VPS sizes

| VPS RAM | Verdict | Reason |
|---|---|---|
| 512 MiB total | FAIL | The application container cap alone (512m) equals total host RAM, leaving nothing for OS, Docker, Caddy, egress, or broker. Reject without testing. |
| 1 GiB total | FAIL unless Step 2 idle evidence proves otherwise | Application (512m cap, about 150-205 MiB observed) plus replay worker (up to about 314 MiB observed) plus OS/Docker/Caddy/broker idle must fit simultaneously during a detailed diagnosis. Tree idle data does not exist (unknown item 3), so this size cannot be approved from tree. Reassess only with measured idle plus summed-peak data. |
| 2 GiB total (current) | PASS for the passive stack, pending Step 6 summed-peak confirmation | All recorded peaks fit with zero swap and repeated clean recoveries (`RESUME.md:187`, `RESUME.md:243`). Approval remains conditional on the summed serial stack and retention checks. |

Disk criterion for any VPS size: free space after a candidate build and
retained rollback containers must remain at or above 10 GiB and 20% of the
filesystem (section 5.1 host criteria). Current free space was 84 GiB at
one sample (`RESUME.md:243`); total disk size is `UNKNOWN`, so the
percentage leg cannot be evaluated until Step 1.

CPU criterion: all production and worker containers are capped at 1 CPU
(section 1.2, 1.3). On a 1-vCPU VPS, build and diagnosis must remain
strictly serial; on a multi-vCPU VPS, do not raise container CPU caps as
part of a memory exercise. Host vCPU count is `UNKNOWN` until Step 1.

## 6. Approval gates

Follow the recorded deployment order: preserve the current image, verify
the candidate, obtain approval, switch production, confirm the canonical
URL, confirm rollback (`securi-oss-audit-v2/25-DEPLOYMENT-COMPLETION.md:16`).
No unauthorised capacity increase, secret change, or external transmission
(`securi-oss-audit-v2/25-DEPLOYMENT-COMPLETION.md:16`;
`securi-oss-audit-v2/00-GOAL.md:9`).

- G0 — Identity and read-only inventory (Steps 0-3). Requires: pinned host
  key match. Allows: read-only commands only. Stop on: key mismatch,
  non-401 anonymous response, unexpected listeners, unexplained live caps.
- G1 — Offline synthetic measurement (Steps 4-5). Requires: G0 pass,
  `LOCK_FREE` before each job, images already present. Allows: fresh
  network-disabled containers, including cap-ladder variants on throwaway
  containers. Forbids: pulling new images (see G4), touching the production
  container, any external target.
- G2 — Approved-target live measurement (Steps 6-7). Requires: G1 pass.
  Allows: sequential diagnoses of `aigent-ace.com` in simple then detailed
  mode (at least three runs each), plus an unregistered domain only under
  the standing approval noted in Step 6. Forbids: parallel diagnoses,
  non-approved targets, active scanning, configuration changes to force
  extra load.
- G3 — Production change. Requires: G2 evidence meeting section 5, explicit
  approval of the exact change (cap resize, image switch, or unit change),
  a recorded rollback image/container, and confirmation of no activity in
  the last 10 minutes of logs (`RESUME.md:321`). After the switch, confirm
  anonymous 401, authenticated diagnosis, and Web/HTML/PDF consistency,
  then confirm rollback containers exist. Container replacement discards
  in-memory results (`RESUME.md:245`); schedule accordingly.
- G4 — Image acquisition or build. Requires: explicit approval naming the
  digest or build inputs. Pulling the Trivy DB from the official registry
  for the already-approved SBOM job is recorded precedent
  (`RESUME.md:189`); any new pull, any VPS-side build, and any build-cache
  growth beyond the section 5 disk criteria need fresh approval. Record
  image size and build peak if a build is approved (unknown item 9).
- G5 — Reboot / startup-order test. Requires: explicit approval, since it
  interrupts service. Verify boot-ID change, 4 GiB swap, service order,
  anonymous 401, and an authenticated diagnosis with consistent reports,
  as in prior recorded reboots (`RESUME.md:187`, `RESUME.md:198`). Egress
  and broker ordering must precede the public app and Caddy
  (`poc/deploy/sakura/install-guarded-startup.sh:5`-`21`).
- G6 — Active or expanded inspection. Requires: separate explicit approval
  per tool and target class. Covers ZAP, Nuclei, Wapiti, Nikto, WPScan,
  full testssl.sh scans, intermediate-certificate CRL fetching, and any
  Trivy integration into the public form. Current state: not approved;
  VPS auto-execution does not exist and archived records only were kept
  (`RESUME.md:206`, `RESUME.md:215`, `RESUME.md:191`, `RESUME.md:247`).
  Lab-only evidence from M1 (`RESUME.md:84`) must not be presented as VPS
  fit evidence.

Any step that needs a secret value, a production recreation, a reboot, a
resize, or a new external fetch stops at its gate. Measurement never
justifies bypassing a gate.

## 7. Reporting template

Report results in this order, with raw bytes preserved:

1. Host: RAM bytes, swap bytes, vCPU count, disk total/free, kernel/Docker
   versions, `boot_id`, UTC window.
2. Live caps found vs section 1 (flag every discrepancy explicitly).
3. Idle footprint (Step 2 pair of samples).
4. Per-job table: job, mode, target class, image digest, cap, runs (n),
   peak min/median/max, swap peak max, CPU microseconds, wall ms range,
   OOM/exit status.
5. Summed serial stack for detailed mode, with host `MemAvailable`
   minimum observed.
6. Retention decay (Step 7) and disk deltas (Steps 3 and 7).
7. Verdict per section 5 criteria, each labelled PASS, CONDITIONAL, or
   FAIL, with the exact threshold arithmetic.
8. Remaining `UNKNOWN`s and the gate required to close each one.

Values transferred between sessions must carry their image digest, cap,
sampling window, and run count. A number without those four attributes is
an anecdote, not evidence.

## 8. Correction — host systemd unit limits (2026-12-13)

This section corrects section 1.1, lines 31-39, without rewriting it. The
original text is retained as the record of what was found at the time of
writing. It stated that host systemd units in tree carry no `MemoryMax`,
`MemorySwapMax`, or `CPUQuota` directive. That claim is now stale for
`MemoryMax` and `CPUQuota` (finding F8 in
`securi-oss-audit-v2/VPS-LIMITS-AUDIT.md:144`-`150`).

Corrected in-tree position (verified 2026-12-13): each of the three units
now carries `MemoryMax=512M` and `CPUQuota=100%` —
`poc/deploy/sakura/securi-public.service:18`-`19`,
`poc/deploy/sakura/securi-replay.service:31`-`32`, and
`poc/deploy/sakura/securi-egress.service:13`-`14`. No unit sets
`MemorySwapMax`, `MemoryHigh`, `MemoryMin`, or `TasksMax` in tree, so that
part of the original claim still holds
(`securi-oss-audit-v2/VPS-LIMITS-AUDIT.md:61`-`64`). The line ranges cited
in the original paragraph no longer match the current files and must not
be used.

Live VPS values remain `UNKNOWN`. Nothing in this correction was read from
the VPS, and in-tree units may differ from live units. Whether the live
`securi-public`, `securi-replay`, `securi-egress`, and `caddy` units carry
these values must still be confirmed with `systemctl show` under section 4,
step 2 (gate G0), as section 1.1 originally required and
`securi-oss-audit-v2/VPS-LIMITS-AUDIT.md:145`-`150` and
`securi-oss-audit-v2/VPS-LIMITS-AUDIT.md:343`-`351` restate. Do not assume
the live units match the in-tree copies.

Consequences recorded in `securi-oss-audit-v2/VPS-LIMITS-AUDIT.md` that
supersede or qualify sections 1, 3, and 5 above:

- **Ceiling oversubscription (F1).** Distinct concurrent in-tree caps reach
  2048 MiB (100% of the 2048 MiB host contract) in the normal
  detailed-diagnosis path and 2560 MiB (125%) during the Trivy advisories
  admin job, before OS, Docker daemon, and Caddy, which have no in-tree
  caps (`securi-oss-audit-v2/VPS-LIMITS-AUDIT.md:77`-`85`,
  `securi-oss-audit-v2/VPS-LIMITS-AUDIT.md:106`-`115`). The ceilings bound
  each cgroup individually; they do not enforce the 2GB contract in sum.
  Measured peaks in section 2 remain far below caps, so this is a ceiling
  finding, not an observed exceedance.
- **No Caddy or Docker daemon limits (F2, F3).** `caddy.service` and its
  Caddyfile are not in tree, so no Caddy `MemoryMax`, `CPUQuota`, log, or
  timeout setting can be evidenced; the live value is `UNKNOWN`
  (`securi-oss-audit-v2/VPS-LIMITS-AUDIT.md:116`-`121`). No `daemon.json`
  is in tree, so containers created outside the Sakura scripts inherit no
  default ceilings (`securi-oss-audit-v2/VPS-LIMITS-AUDIT.md:122`-`126`,
  `securi-oss-audit-v2/VPS-LIMITS-AUDIT.md:30`-`31`). Section 3 item 2 and
  section 5.2 must be read with this unbounded-neighbour caveat.
- **No log rotation (L1-L6).** No `logging:` options, `max-size`/`max-file`,
  `logrotate`, `SystemMaxUse`, `LogRateLimit`, or `daemon.json` exists in
  the inspected production scope; container and journal growth are
  unbounded in tree (`securi-oss-audit-v2/VPS-LIMITS-AUDIT.md:201`-`243`).
  Section 3 items 8 and 13 (disk and log footprint) therefore remain open
  until live `journalctl --disk-usage` and Docker log inspection are done.
- **Missing timeouts (T1-T7).** No `RuntimeMaxSec`, `WatchdogSec`, or
  explicit `StartLimitBurst`/`StartLimitIntervalSec` exists on the units,
  and only the broker stop timeout (20s) is explicit; hung starts fall back
  to distro defaults that are `UNKNOWN` in tree
  (`securi-oss-audit-v2/VPS-LIMITS-AUDIT.md:152`-`199`). Failure behaviour
  in section 3 item 12 must be read with this qualification.

No other value in sections 1-7 is changed by this correction. In
particular, container caps in sections 1.2-1.4, measured peaks in section
2, and the measurement procedure and gates in sections 4 and 6 stand as
written. File-citation drift elsewhere should be re-verified against the
current tree before reuse.

## 9. G0 prep — read-only fingerprint command list (2026-12-13, prepared, not run)

Status: `PREPARED — NOT RUN`. No SSH session was opened and no VPS command
was executed to write this section. This is the exact command list for gate
G0 (section 6) only, to be run later by the parent session after explicit
G0 approval. It narrows section 4, steps 0-3 into copy-pasteable, serial,
read-only commands and adds the expected-image digest check. It grants no
approval by itself and authorises no write, restart, pull, build, exec, or
diagnosis. G1-G6 remain closed until G0 passes.

Execution rules for the parent session:

1. Confirm the host key first (section 4, step 0): stored key must match
   `SHA256:nzfmwxw9r38vMDWkYphYuqmoyVwsWnLYRhpBVwZ312E`
   (`REMAINING-2026-12-13.md:23`). Use strict host-key checking. On any
   mismatch, stop and report; never disable verification to proceed.
2. Run strictly serially: one command at a time in one SSH session, wait
   for full completion before the next command, never parallelise and
   never open a second session. Confirm `LOCK_FREE` (block G) before
   treating the host as idle; the lock probe itself changes nothing.
3. Prepend every saved output block with the recording header from block A
   (UTC time and `boot_id`). A value without UTC time, `boot_id`, and —
   for container/image values — the digest is not reusable evidence
   (section 7).
4. Never print secrets: do not `cat` any `*.env` file, do not dump
   container `Env` (`.Config.Env`, `docker inspect` without a `--format`
   allow-list), do not `docker exec`, and do not copy credentials into
   logs or chat. Every `docker inspect` below uses an explicit format
   allow-list for exactly this reason.
5. Forbidden in G0: `systemctl start|stop|restart|enable|disable|mask`,
   `docker start|stop|restart|rm|pull|build|tag|cp|exec`, `journalctl
   --vacuum*` / `--rotate`, writing or deleting any file, and any
   diagnosis request. `systemctl cat` and `systemctl show` are read-only
   and allowed; if a unit fragment references an env file path, record
   the path only — do not open that file.
6. Stop-and-report conditions: host-key mismatch; any of the four units
   not `active`/`exited` as expected; anonymous `report.pdf` not 401
   (block E); app listening beyond loopback; live caps contradicting
   section 1 / section 8 without explanation; production image ID not
   matching the expected digest in block D. Record the actual value,
   do not "fix" it under G0.

### Block A — Session header (run first, then before each block if the session spans a reboot boundary)

```sh
date -u -Is
cat /proc/sys/kernel/random/boot_id
hostname
whoami; id
uname -a
cat /etc/os-release
```

Expected: one UTC timestamp and one `boot_id` per output file. If
`boot_id` changes mid-run, the host rebooted; discard the pairing and
restart G0 from block A under a fresh approval note.

### Block B — Host totals: free / df (read-only)

```sh
free -b
free -h
swapon --show
nproc
lscpu | head -n 20
cat /proc/sys/vm/swappiness
cat /proc/loadavg
uptime
df -hT /
df -h /
df -i /
cat /sys/fs/cgroup/memory.max
cat /sys/fs/cgroup/memory.current
cat /sys/fs/cgroup/memory.swap.max
vmstat 1 3
```

Expected (tree baseline, to confirm or correct): total RAM confirms the
"2GB class" (`RESUME.md:218`); swap present at 4 GiB including after
reboots (`RESUME.md:187`); one sample showed 84 GiB free
(`RESUME.md:243`) with total disk still `UNKNOWN` (section 3 item 1).
Record `si`/`so` from `vmstat`: sustained non-zero swapping while idle is
a stop-and-report baseline finding, not a reason to proceed blindly.

### Block C — Live systemd enforcement: show + cat (read-only)

Run the `show` batch for all four units, then `cat` each unit separately.
`caddy.service` has no in-tree copy (section 8, F2), so its live fragment
is the only evidence; capture it, do not assume it.

```sh
systemctl show securi-egress.service securi-replay.service securi-public.service caddy.service -p Id,Description,LoadState,ActiveState,SubState,UnitFileState,FragmentPath,MemoryMax,MemorySwapMax,MemoryCurrent,MemoryPeak,CPUQuotaPerSecUSec,TasksCurrent,TasksMax,NRestarts,ExecMainPID,ActiveEnterTimestamp
systemctl show docker.service -p Id,ActiveState,SubState,MemoryMax,MemoryCurrent,CPUQuotaPerSecUSec
systemctl is-enabled securi-egress.service securi-replay.service securi-public.service caddy.service docker.service
systemctl is-active securi-egress.service securi-replay.service securi-public.service caddy.service docker.service
systemctl cat securi-egress.service
systemctl cat securi-replay.service
systemctl cat securi-public.service
systemctl cat caddy.service
systemctl cat docker.service
```

Expected (in-tree, section 8): `securi-egress`, `securi-replay`, and
`securi-public` each carry `MemoryMax=512M` and `CPUQuota=100%` with no
`MemorySwapMax` (`poc/deploy/sakura/securi-egress.service:13`-`14`,
`securi-replay.service:31`-`32`, `securi-public.service:18`-`19` in the
corrected numbering of section 8); no unit sets `MemoryHigh`,
`MemoryMin`, or `TasksMax` in tree. Note the M8 semantics: on
`securi-public`/`securi-egress`, `MemoryMax` bounds only the
`docker start --attach` client, not the daemon-owned container
(`securi-public.service` unit comment; `VPS-LIMITS-AUDIT.md` M8) — the
real production bound is the create-time `--memory 512m` checked in
block D. Any live `MemoryMax`/`CPUQuota` differing from in-tree, and any
value at all for `caddy.service`/`docker.service`, must be reported as
the live finding (closes section 3 item 2; corrects the stale claim
retained in section 1.1 per section 8).

### Block D — Docker fingerprint and expected-image digest (read-only)

Production container is `securi-works-candidate`
(`install-public-replay.sh:5`; `securi-public.service` `ExecStart`).
Expected current image: `securi-portfolio:sakura-display-crawl4` with
image ID `sha256:fd6fae77c2ea10c8fcb0841d39589c87304d07298314d3f3611d5c944499569b`
(`RESUME.md:354`, `:356`; section 1.2). Expected rollback image:
`securi-portfolio:sakura-display-crawl3` with image ID
`sha256:220c20199662adaf707c83a0dd5b369b0a5c80789de0a3273514d006897b526f`,
preserved stopped as container `securi-crawl3-rollback-20261213`
(`RESUME.md:356`). Capture method — three independent routes
must agree; the container's `.Image` (the image ID) is authoritative
because a locally built tag may have an empty `RepoDigests` list:

```sh
docker version --format '{{.Server.Version}} {{.Server.Os}}/{{.Server.Arch}}'
docker ps --no-trunc --format 'name={{.Names}} id={{.ID}} image={{.Image}} status={{.Status}} ports={{.Ports}}'
docker ps -a --no-trunc --format 'name={{.Names}} id={{.ID}} image={{.Image}} status={{.Status}}'
docker inspect securi-works-candidate --format 'image_id={{.Image}} image_ref={{.Config.Image}} started={{.State.StartedAt}} oom={{.State.OOMKilled}} restarts={{.RestartCount}} exit={{.State.ExitCode}} mem={{.HostConfig.Memory}} memswap={{.HostConfig.MemorySwap}} cpus={{.HostConfig.NanoCpus}} pids={{.HostConfig.PidsLimit}} net={{.HostConfig.NetworkMode}} readonly={{.HostConfig.ReadonlyRootfs}}'
docker image inspect securi-portfolio:sakura-display-crawl4 --format 'id={{.Id}} tags={{.RepoTags}} digests={{.RepoDigests}} size={{.Size}} arch={{.Architecture}} created={{.Created}}'
docker inspect securi-crawl3-rollback-20261213 --format 'image_id={{.Image}} image_ref={{.Config.Image}} status={{.State.Status}}'
docker images --digests --format 'repo={{.Repository}} tag={{.Tag}} digest={{.Digest}} id={{.ID}} size={{.Size}} created={{.CreatedSince}}'
docker system df
```

Digest verdict rule: pass only if `image_id` from the container inspect
equals `id` from `docker image inspect securi-portfolio:sakura-display-crawl4`
and both equal `sha256:fd6fae77c2ea10c8fcb0841d39589c87304d07298314d3f3611d5c944499569b`.
The rollback expectation is separate: the stopped container
`securi-crawl3-rollback-20261213` must report `image_id`
`sha256:220c20199662adaf707c83a0dd5b369b0a5c80789de0a3273514d006897b526f`
(the `sakura-display-crawl3` image). Corroborate with the
`docker images --digests` row for
`securi-portfolio:sakura-display-crawl4` (its `digest`/`id` columns) and
with `image_ref` naming the same tag. If the tag exists but IDs differ,
or the running container uses a different image, stop: record all three
routes verbatim, do not pull, retag, or switch (G3/G4). Also record any
stopped rollback containers from `docker ps -a` by name and image ID
only (e.g. the recorded `securi-crawl3-rollback-20261213` with the
crawl3 image ID above, `RESUME.md:356`, and the older
`securi-crawl2-rollback`, `RESUME.md:330`); do
not start them. Live caps `mem`/`memswap`/`cpus`/`pids` must be compared
against section 1.2 (512m / 512m / 1 CPU / 128 PIDs,
`install-public-egress.sh:38`-`40`); flag every discrepancy explicitly.

Optional cgroup corroboration for the running container (still
read-only; skip if the scope path differs and report the `ls` error
rather than guessing a path):

```sh
docker inspect securi-works-candidate --format '{{.Id}}'
cat /sys/fs/cgroup/system.slice/docker-$(docker inspect -f '{{.Id}}' securi-works-candidate).scope/memory.current
cat /sys/fs/cgroup/system.slice/docker-$(docker inspect -f '{{.Id}}' securi-works-candidate).scope/memory.peak
cat /sys/fs/cgroup/system.slice/docker-$(docker inspect -f '{{.Id}}' securi-works-candidate).scope/memory.swap.peak
cat /sys/fs/cgroup/system.slice/docker-$(docker inspect -f '{{.Id}}' securi-works-candidate).scope/cpu.stat
```

Remember: `memory.peak` here is a lifetime maximum since container
start, not a per-diagnosis peak (section 4 recording rule).

### Block E — Listening ports and loopback check (read-only)

```sh
ss -tlnp
ss -tulnp
ss -xlnp | grep -E 'securi|docker' || true
ss -tlnp | grep -E ':(80|443|18789|18790) '
curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:18789/report.pdf
docker network inspect securi-public --format '{{.Driver}} {{.EnableIPv6}} {{.Name}}'
```

Expected: Caddy only on public 80/443; application only on
`127.0.0.1:18789` (section 1.1); broker Unix socket under
`/run/securi-replay` with no extra public listener; anonymous
`report.pdf` returns `401`. Any non-loopback app listener, unexpected
public port, or non-401 response is a G0 stop condition. Save the full
`ss -tlnp` output even though the `grep` view is the quick check; the
filtered line alone cannot prove no other listener exists.

### Block F — Disk and journal footprint (read-only)

```sh
journalctl --disk-usage
du -sh /var/log/journal 2>/dev/null
du -sh /var/lib/docker 2>/dev/null
docker system df -v
du -sh ~/.local/share/securi/* 2>/dev/null | sort -h
```

Expected: record archived journal bytes, Docker disk usage split
(images/containers/volumes/build cache), and `~/.local/share/securi`
subdirectory sizes verbatim. No tree value exists for journal size or
Docker total on the VPS (section 3 item 8; section 8 L1-L6: no log
rotation in tree, so growth is unbounded until proven otherwise).
`docker system df -v` can be long; save full output to the evidence
file, do not truncate with `head`. Never add `--vacuum-*` or `--rotate`
under G0.

### Block G — Serial-lock probe and idle pair (read-only)

```sh
stat -c '%n %s' ~/.local/share/securi/diagnostic.lock
flock -n ~/.local/share/securi/diagnostic.lock -c 'echo LOCK_FREE' || echo LOCK_HELD
docker stats --no-stream
```

`LOCK_FREE` is required before any later timed step; `LOCK_HELD` means
wait and re-probe later — never break or delete another job's lock
(section 4, step 3). Then wait 60 seconds with no diagnosis running,
repeat `docker stats --no-stream` plus the block B `free -b` line, and
save both samples with their UTC times: the pair defines the idle
footprint (closes section 3 item 3 only when no diagnosis ran between
them; state that explicitly in the report).

### G0 evidence checklist (all blocks, before reporting G0 pass)

1. UTC time + `boot_id` header(s); host-key match recorded.
2. Block B totals in raw bytes (`free -b`, `df` total/free) — percentages
   computed in the report, raw values preserved (section 7).
3. Block C `show` batch + four `cat` fragments (+ `docker.service`),
   each live-vs-in-tree discrepancy flagged line by line.
4. Block D three-route digest verdict against the current production
   image `sha256:fd6fae77c2ea10c8fcb0841d39589c87304d07298314d3f3611d5c944499569b`,
   plus live container caps and rollback inventory by name/ID against
   the rollback expectation `securi-crawl3-rollback-20261213` /
   `sha256:220c20199662adaf707c83a0dd5b369b0a5c80789de0a3273514d006897b526f`.
5. Block E full listener list + `401` check + network driver/IPv6 line.
6. Block F `journalctl --disk-usage`, `docker system df`, and `du`
   figures with no truncation.
7. Block G `LOCK_FREE`/`LOCK_HELD` result and the two idle samples.

On any stop condition, report the actual observed value and the block
that produced it, and leave the remaining `UNKNOWN`s open with the gate
required to close each (section 7 item 8). Passing G0 authorises only
the G1 proposal in section 4, step 4 — it does not authorise synthetic
jobs, diagnoses, pulls, or any production change.

## 10. Post-deploy live check — securi-works-candidate crawl4 (2026-12-13)

Status: `MEASURED — READ-ONLY, SINGLE SSH SESSION`. One serial SSH
session to `ubuntu@153.127.26.83:22` (key `~/.ssh/id_ed25519`,
`StrictHostKeyChecking=yes`, `BatchMode=yes`) at
`2026-12-13T13:35:37Z` (22:35 JST), hostname `ik1-411-37579`.
No mutation, no diagnosis request, no `docker exec`, no restart.
Commands, in order: `docker stats --no-stream
securi-works-candidate`, `docker stats --no-stream` (all),
`free -b`, `free -h`, `df -h /`, `docker ps`, `docker ps -a`,
`journalctl --disk-usage`. Mtime of this file was polled stable
(51,279 bytes, 2026-12-13 21:42:20 local) before appending.

### Live values (verbatim)

```text
CONTAINER ID   NAME                     CPU %     MEM USAGE / LIMIT   MEM %     NET I/O          BLOCK I/O   PIDS
a0a6b2d73fee   securi-works-candidate   0.00%     29.83MiB / 512MiB   5.83%     4.1kB / 4.92kB   0B / 0B     23

Mem:      2062004224   531042304   375820288     1171456  1327443968  1530961920
Swap:     4294963200      262144  4294701056

Filesystem      Size  Used Avail Use% Mounted on
/dev/vda2        99G   11G   83G  12% /

NAMES                    IMAGE                                    STATUS         PORTS
securi-works-candidate   securi-portfolio:sakura-display-crawl4   Up 7 minutes   127.0.0.1:18789->8080/tcp

Archived and active journals take up 76.6M in the file system.
```

`docker stats --no-stream` for all containers returned the same
single row: `securi-works-candidate` is the only running container.
Its status string is `Up 7 minutes` with no `(healthy)` suffix, so
no Docker healthcheck verdict is evidenced by `docker ps` here;
do not report it as healthy on this evidence alone.

### Comparison with section 1 baseline

| Item | §1 baseline | Live 2026-12-13T13:35:37Z | Verdict |
|---|---|---|---|
| Host RAM | 2GB class, exact bytes `UNKNOWN` (§1.1) | 2,062,004,224 B total (1.9 GiB); used 531,042,304 B (25.8%); available 1,530,961,920 B (74.2%) | Confirms 2GB class; closes exact-bytes `UNKNOWN` for RAM |
| Host swap | 4 GiB, 0 used at samples (§1.1) | 4,294,963,200 B total; 262,144 B used (0.0061%, 256 KiB) | Matches baseline; swap effectively unused |
| Root disk | Total `UNKNOWN`; 84 GiB free at one sample (§1.1, §2.1) | `/dev/vda2` 99G total, 11G used, 83G avail, 12% | Consistent with sample (83G vs 84G, rounding); total now measured |
| App container cap | 512m mem / 512m mem+swap, 1 CPU, 128 PIDs (§1.2) | Limit shown 512MiB; current PIDs 23; CPU 0.00% spot | Memory limit matches; PIDs/CPU are spot usage, not limits |
| App image | `securi-portfolio:sakura-display-crawl3`, `sha256:220c2019…` (§1.2) | `securi-portfolio:sakura-display-crawl4`, container `a0a6b2d73fee`, Up 7 min | Post-deploy change: crawl4 replaces crawl3; digest not captured in this check |
| App port | `127.0.0.1:18789:8080` (§1.2) | `127.0.0.1:18789->8080/tcp` | Matches baseline, loopback only |
| App memory | Peaks 204.5 / 143.9 / 145.1 MiB (§2.1, lifetime cgroup peaks) | Spot usage 29.83 MiB / 512 MiB (5.83%) at 0.00% CPU, 7 min after start | Not comparable to peaks; spot sample only, no peak claim |
| Journal | `UNKNOWN`, no rotation in tree (§8, L1-L6) | 76.6M archived+active | First live journal figure; rotation still `UNKNOWN` live |

Rollback corroboration from `docker ps -a` (same session):
`securi-crawl3-rollback-20261213` (`securi-portfolio:sakura-display-crawl3`)
is `Exited (0) 8 minutes ago`, consistent with the crawl4 switch
7 minutes before the sample. All other listed containers are
`Exited (0)` check/rollback containers (two `Exited (1)` quality
check containers from 7 hours ago) or `Created`; none is running.

Caveats: this is one spot sample (`docker stats --no-stream`),
not a cgroup `memory.peak` and not a per-diagnosis peak (§2.1
values remain the peak evidence). No lock probe, log window, or
image-digest inspect was run in this check, so in-memory job
state (§1.6) and the crawl4 digest remain `UNKNOWN` here and
require the §4/§9 procedure to close.



