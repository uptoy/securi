# VPS Caps Plan — N10 remediation draft (2048 MiB RAM + 4 GiB swap host)

- Status: **drafts only**. Nothing in this plan has been applied to the
  VPS. No host was contacted. Installing the daemon file or the Caddy
  drop-in below requires its own approval (G3 production-change gate;
  `VPS-RESOURCES.md` section 6, `DEPLOY-GATES.md`).
- Input: `securi-oss-audit-v2/VPS-LIMITS-AUDIT.md` findings F1–F7
  (section 3), cap-sum scenarios A–F (section 2), and recommendations
  (section 8). Every cap below was re-read from the current tree;
  line numbers cite the current files, not the audit's older snapshot.
- Contract: host RAM is 2048 MiB (`512m`/`512M` = 512 MiB, `1g` =
  1024 MiB) and host swap is 4 GiB. Sums are sums of in-tree ceilings
  over distinct concurrent cgroups, not measured usage. Live-host
  values remain `UNKNOWN` (audit section 9) until read on the VPS.

## 1. F4 closed in tree: the one unbounded container

Grep of every `docker run`/`docker create` under `poc/deploy/sakura/`
and `poc/deploy/cloud-run/` finds exactly one site without a memory
limit: the Node-source helper in `install-public-replay.sh`. It creates
a container from the active app image only to `docker cp` the Node
binary out, then removes it (the `/bin/true` entrypoint never starts).

Before (audit row 11, formerly `:32`, currently `:47` before this fix):

```sh
node_source=$(docker create --log-driver json-file --log-opt max-size=10m --log-opt max-file=3 --network none --entrypoint /bin/true "$(docker inspect --format '{{.Image}}' "$active")")
```

After (this change, `poc/deploy/sakura/install-public-replay.sh:47`),
matching the sibling `make_app` pattern verbatim
(`--memory 512m --memory-swap 512m --cpus 1 --pids-limit 128`,
`:88`):

```sh
node_source=$(docker create --log-driver json-file --log-opt max-size=10m --log-opt max-file=3 --network none --memory 512m --memory-swap 512m --cpus 1 --pids-limit 128 --entrypoint /bin/true "$(docker inspect --format '{{.Image}}' "$active")")
```

All other Sakura sites already carry limits: app/preview
(`install-public-replay.sh:88`), replay worker
(`replay-broker.mjs:199`, asserted against the 512 MiB constant),
TLS probe (`inspect-approved-tls.sh:31`), Trivy advisories
(`run-trivy-advisories.sh:26`, the F1 exception in section 4).
Cloud Run smoke/readme sites also carry `--memory` (one exception in
form only: `retire-tools/smoke.sh` has `--memory 512m
--memory-swap 512m --pids-limit 64` but no `--cpus`; it is a local
harness, not the VPS path, and is left unchanged).

## 2. Docker daemon draft: `poc/deploy/sakura/docker-daemon-limits.json`

New draft file (F3, L1). Its installable content is exactly:

```json
{
  "log-driver": "json-file",
  "log-opts": {
    "max-size": "10m",
    "max-file": "3"
  },
  "default-shm-size": "64m"
}
```

- `log-driver`/`log-opts` replicate the `--log-driver json-file
  --log-opt max-size=10m --log-opt max-file=3` already repeated on
  every Sakura `docker create`/`run`, so any future container that
  forgets the flags still gets 10 MiB × 3-file rotation instead of
  unbounded growth. Per-container flags, when present, still win.
- `default-shm-size: 64m` makes Docker's existing 64 MiB default
  explicit, so shared-memory sizing cannot silently grow on a daemon
  upgrade. It sits inside each container's own `--memory` cap.

**Memory/swap defaults deliberately do not appear in the JSON.**
Docker offers no daemon-wide `--memory`/`--memory-swap` default (only
`default-shm-size`, `default-ulimit`, `default-stop-timeout`, and log
options), and `dockerd` refuses to start on an unrecognised
`daemon.json` key ("the following directives don't match any
configuration option"). Inventing keys such as `default-memory` or
`memswap_limit` would make the draft uninstallable. The swap/memory
guardrail therefore lives where Docker enforces it — explicit flags
on every create/run (now complete, section 1) — plus the systemd
`MemorySwapMax` follow-up in section 5. The enforceable per-container
guardrail values, within the 2048 MiB total, are: default
`512m` RAM with `512m` memory-swap (in-container swap off); sole
exception Trivy advisories `1g`/`2g` under the flock interlock
(section 4). A single-container default cannot by itself bound the
concurrent sum; section 4 is the sum control.

Install (approval-gated, VPS only): back up any existing
`/etc/docker/daemon.json`, `dockerd --validate` the merged file,
install as `/etc/docker/daemon.json`, restart Docker. Log options
apply to containers created afterwards; the long-lived app container
already carries identical per-container opts. Rollback: restore the
backup and restart Docker.

## 3. Caddy draft: `poc/deploy/sakura/caddy-securi-limits.conf`

There is no Caddy config to annotate in tree: no `caddy.service` unit
and no Caddyfile exists under `poc/deploy/` (F2/L6; the unit is only
referenced and ordered by `securi-public.service:5`,
`securi-egress.service:5`, and the install scripts). The cap note
therefore takes the form of a new draft drop-in for the on-host
precedent directory `/etc/systemd/system/caddy.service.d/` that
`install-guarded-startup.sh:15-17` and `install-public-egress.sh:66-68`
already create. It is not wired into any install script. Its
effective content is audit recommendation 1 verbatim:

```ini
[Service]
MemoryMax=256M
CPUQuota=100%
```

Install (approval-gated): confirm the live Caddy peak first
(`systemctl show caddy.service`, audit section 9) so 256M exceeds it,
then install as `caddy.service.d/securi-limits.conf`,
`systemd-analyze verify caddy.service`, `daemon-reload`, restart
Caddy. `MemorySwapMax`/`TasksMax` stay out deliberately — they are
the separate all-units follow-up (F5/F6, section 5).

## 4. Worst-case concurrent cap sums vs 2048 MiB

Current in-tree ceilings (re-verified): wrapper client
`MemoryMax=512M` (`securi-public.service:32`, caps only the
`docker start --attach` client cgroup — audit section 1 notes),
app/preview container `512m` (`install-public-replay.sh:88`), broker
`MemoryMax=512M` (`securi-replay.service:39`), replay worker
(Chromium) `512m` (`replay-broker.mjs:199`), TLS probe `512m`
(`inspect-approved-tls.sh:31`), Trivy advisories `1g` RAM +
`2g` memory-swap (`run-trivy-advisories.sh:26`), egress oneshot
`MemoryMax=512M` (`securi-egress.service:18`, resident ~0 after exit).
OS, Docker daemon, and Caddy add on top (Caddy `UNKNOWN` live;
256M once section 3 is installed).

| Scenario | Distinct concurrent caps | RAM-cap sum | vs 2048 MiB |
|---|---|---:|---|
| A. Steady state | wrapper 512 + app 512 + broker 512 | 1536 MiB (75%) | Within caps; only 512 MiB left for OS + Docker + Caddy |
| B. Detailed diagnosis (app + broker + Chromium worker) | A + worker 512 | **2048 MiB (100%)** | **At limit before OS/Docker/Caddy — exceeds once counted** |
| C. Install-time preview (preview + production up) | preview 512 + app 512 + broker 512 + wrapper 512 | **2048 MiB (100%)** | **At limit before OS/Docker/Caddy** |
| D. Trivy advisories job (app + broker resident) | Trivy 1024 + app 512 + broker 512 + wrapper 512 | **2560 MiB (125%)** | **Exceeds by 512 MiB outright** |
| E. TLS probe job (probe + app resident) | probe 512 + app 512 + broker 512 + wrapper 512 | **2048 MiB (100%)** | **At limit before OS/Docker/Caddy** |
| F. Boot transient (egress still running) | egress 512 + wrapper 512 + app 512 + broker 512 | 2048 MiB (100%) | Transient at-limit; 2560 MiB if diagnosis starts at once |

Reading the shorthand in the task: "detailed: app 512 + broker 512 +
chromium 512" sums to 1536 MiB, but the distinct-cgroup sum (B) is
2048 MiB once the wrapper client's own 512M cgroup is counted. The
wrapper normally uses a few MiB, so measured usage stays far below
these ceilings (audit section 1); the table is a ceiling argument:
no in-tree setting stops app + worker from legitimately filling
their caps simultaneously.

Combos that exceed 2GB:

- **Outright overage:** D (2560 MiB), and F-plus-immediate-diagnosis.
- **At 2048 MiB in caps alone, therefore over once OS + Docker +
  Caddy (256M drafted) are counted:** B, C, E, F. With the section 3
  Caddy cap, B/C/E become 2304 MiB against a 2048 MiB host.
- A (1536 MiB) is the only always-on combination within budget,
  and only if Caddy stays at 256M (1792 MiB with OS/Docker still
  to fit in the remaining 256 MiB — tight; audit section 8 target
  is ≤1536 MiB total caps).

Swap (host 4096 MiB): every container sets `--memory-swap` equal to
`--memory` (swap off in-container) except Trivy, whose `2g` allows
1024 MiB of in-container swap (D's virtual ceiling is thus
2560 MiB RAM caps + 1024 MiB swap room). No unit sets
`MemorySwapMax` (F5), so the broker can swap against the host 4 GiB
with no per-service budget.

### Interlock: flock serialisation (verified), and its limits

All one-shot/diagnostic work shares one lock file,
`~/.local/share/securi/diagnostic.lock`:

- Trivy advisories: `flock -w 180` on fd 9
  (`run-trivy-advisories.sh:7-8`);
- TLS probe: `flock -w 90` (`inspect-approved-tls.sh:15-16`);
- Replay worker: broker `flock --nonblock` on the same `LOCK`
  (`replay-broker.mjs:15,293-305`), via both the one-shot and the
  lease-holder paths.

Verified: Trivy, TLS probe, and Chromium worker are mutually
exclusive — D and B/E can never stack their one-shot caps. The lock
does **not** cover the always-resident app container, broker daemon,
Caddy, or the install-time preview (which starts while production is
still up, `install-public-replay.sh:99`, production stopped only at
`:110`). Recommended interlock, in priority order:

1. Keep the flock as the serialisation interlock for all three
   one-shot paths (no change needed; verified above).
2. For D, either stop the app container during the supervised Trivy
   job or keep it as the documented timed exception the audit
   already records (measured peak 930.7 MiB at the 1g cap, swap peak
   0; audit section 10). Do not reduce Trivy to `768m` without the
   trial in audit section 10.
3. For C, accept the install-time 2048 MiB transient as a supervised
   exception, or in a follow-up change stop `securi-public.service`
   before starting the preview. Not changed here.
4. Adopt the section 3 Caddy cap (256M) and, after measuring broker
   live peak (audit `VPS-RESOURCES.md` step 2), consider audit
   recommendation 2 (broker 512M → 256M; egress 512M → 64M, F7).
   With broker at 256M the detailed-diagnosis stack
   (app 512 + worker 512 + broker 256 + Caddy 256 = 1536 MiB,
   excluding the wrapper client's rarely-used cap) meets the
   ≤1536 MiB budget.

## 5. Follow-ups not changed here (separate approvals)

- F5/F6: `MemorySwapMax=` (0 or a small explicit budget) and
  `TasksMax=` on `securi-replay.service` (and the other units) —
  recommended `MemorySwapMax=0` for the broker, whose containers
  already run swap-off.
- F7: `securi-egress.service` 512M → 64M for an `iptables` oneshot.
- F8: correct the stale no-`MemoryMax` claim in
  `VPS-RESOURCES.md:31` after live `systemctl show` values are read.
- Live verification (read-only, gate G0): host RAM/vCPU, live
  `MemoryMax`/`CPUQuota`/`TasksMax` on all four units, live
  container caps, Docker version + `dockerd --validate` of section 2,
  `journalctl --disk-usage` for the companion journald draft.

## 6. Files in this draft and validation

| File | Change |
|---|---|
| `poc/deploy/sakura/install-public-replay.sh` | Helper `docker create` gains `--memory 512m --memory-swap 512m --cpus 1 --pids-limit 128` (F4) |
| `poc/deploy/sakura/docker-daemon-limits.json` | New draft: log rotation defaults + explicit 64m shm default (F3/L1) |
| `poc/deploy/sakura/caddy-securi-limits.conf` | New draft drop-in: `MemoryMax=256M`, `CPUQuota=100%` (F2/L6) |
| `securi-oss-audit-v2/VPS-CAPS-PLAN.md` | This plan |

Validation run locally (results in the task report): `bash -n` on
the edited shell script, JSON parse of the daemon draft. No file was
copied to any host and no service was restarted.
