# STRAY-PROCS — read-only process/container inventory

> **【履歴】** 本書は `securi-oss-audit-v2/` の時点記録（履歴コーパス）です。現行の主張は [docs/INDEX.md](../docs/INDEX.md) の正本で確認してください。承認状態は [APPROVAL-REGISTRY](../docs/operations/APPROVAL-REGISTRY.md)、インフラの数値は [INFRASTRUCTURE](../docs/operations/INFRASTRUCTURE.md) が正本です。本文の数値や主張は、記録された時点のものとして読んでください。

Audit time: 2026-12-13 21:01–21:03 JST (host `date` Sun Dec 13 21:03:09 JST 2026).
Mode: read-only only (`docker ps/inspect/logs/events/top/stats`, `lsof`, `ps`, `pgrep`, passive `curl GET /`).
No process or container was stopped, killed, removed, or signalled by this audit.

Environment: Docker context `colima-securi` (`unix://<home>/.colima/securi/docker.sock`).
Colima profile `securi` is Running (aarch64, 4 CPU, 8 GiB, 60 GiB, runtime docker, virtiofs).
Note: bare `colima status` prints "colima is not running" because the default profile does not exist; the live profile is `securi` (`colima status -p securi`).

## Verdict summary

| Item | State at audit | Verdict |
| --- | --- | --- |
| `securi-juice-lab` (port 3000) | Running, created 21:01:49 JST, Up ~1–2 min | ACTIVE parallel-run dependency — do not kill now |
| `securi-m1-preview` | Exited (0) ~19:30 JST, ~3 s run | Session leftover (exited, holds no port) — owner may `docker rm` when safe |
| `securi-basic-smoke*` containers | None exist (`docker ps -a` shows only the two above) | Nothing to clean; smoke containers are ephemeral by design (see events) |
| Ports 18787, 18080, 18099, 59054 | No listener, connection refused | Clean / free |
| ZAP / Java processes | None (`ps`/`pgrep` empty, checked twice) | No leftover; nothing to clean |
| Colima/securi VM host procs (limactl, ssh mux) | Running since 19:57:58–19:58:05 JST | ACTIVE infrastructure — killing them kills the VM and `securi-juice-lab` |
| `node /tmp/securi-bridge-e2e/driver.mjs` + child `server.js` | Running since 20:57:44 JST (~5 min) | ACTIVE parallel-run processes — do not kill |

## Containers (Colima `securi`, `docker ps -a`)

| Name | Image | Status | Ports | Created (JST) |
| --- | --- | --- | --- | --- |
| `securi-juice-lab` | `bkimminich/juice-shop:latest` (v20.5.0) | Up About a minute (at 21:03 recheck) | `127.0.0.1:3000->3000/tcp` | 2026-12-13 21:01:49 |
| `securi-m1-preview` | `securi-portfolio:fb9b9eb8…` | Exited (0) 2 hours ago | — | 2026-12-13 12:32:02 |

No container matching `securi-basic-smoke*` exists. Smoke-style containers seen in events are short-lived and self-destroying (below).

### `securi-juice-lab` — detail

- Container ID `09c78323ebe2…`, inner PID 13773: `/nodejs/bin/node /juice-shop/build/app.js`, user 65532, restart policy `no`, no binds.
- `docker top`: single node process only. No Java/ZAP inside.
- Stats at 21:02 JST: CPU 1.01%, MEM 104.2 MiB / 7.738 GiB, NET I/O 77 kB / 30.4 kB.
- Logs (27 lines total, timestamps UTC): startup checks 12:01:50Z, `Server listening on port 3000` 12:01:53Z (= 21:01:53 JST), then `Solved 2-star securityPolicyChallenge` 12:02:01Z (= 21:02:01 JST). No further log lines at 21:03 recheck — idle since 21:02:01, but only ~1 minute idle at audit time.
- History (from `BENCHMARK.md` §10 and `docker events`):
  - An earlier `securi-juice-lab` was started 20:54:20 JST by a parallel detailed run and reused by the passive runs; at 20:58 JST a parallel detailed diagnosis + ZAP baseline were actively using it.
  - 21:00:11 JST: that instance was killed/stopped/destroyed by its owner run (`container kill/stop/die/destroy securi-juice-lab`).
  - 21:01:49 JST: the current instance was created/started (`create`/`start securi-juice-lab`, epoch 1797163309) — i.e. a fresh recreate seconds before this audit, during ongoing parallel-run churn (image builds `securi-engine:staged2-20261213-amd64`, `securi-poc-basic:rebuild2/3-20261213-amd64`; transient containers `securi-staged2-smoke`, `verify-audit`, and several auto-named one-shot containers created+destroyed 21:00–21:01 JST).
- Classification: ACTIVE parallel-run dependency, not a stray. The idle-since-21:02:01 observation cuts both ways: it may simply be between probes of the run that just recreated it. Owner cleanup only after confirming the owning parallel run has finished (documented command: `docker rm -f securi-juice-lab`). This audit did not run it.

### `securi-m1-preview` — detail

- State: `exited`, exit code 0, no `OOMKilled`, Pid 0. Started 2026-12-13T10:30:17Z (19:30:17 JST), finished 10:30:20Z — a ~3-second run of `node /app/dnssec/start-dnssec.mjs`.
- Logs: three start cycles (12:32 JST, 19:29 JST, 19:30 JST), each `Portfolio origin listening on 0.0.0.0:8080` then clean `service stopped`. Last activity 19:30:20 JST, ~1.5 hours before this audit.
- Classification: session leftover. It is stopped, holds no port, and consumes no CPU/MEM. Safe for the owner to remove at leisure with `docker rm securi-m1-preview`. Not removed by this audit.

## Listening ports (host, `lsof -iTCP -sTCP:LISTEN` + `netstat` + curl)

| Port | Listener | Evidence |
| --- | --- | --- |
| 3000 | `ssh` PID 9659 (`127.0.0.1:3000`) | Colima/Lima SSH mux forwarder (`<home>/.colima/_lima/colima-securi/ssh.sock [mux]`, started 19:58:05 JST, PPID 1) → VM → `securi-juice-lab:3000`. `curl http://127.0.0.1:3000/` → HTTP 200 in ~3 ms. |
| 18787 | — none — | `lsof` empty; curl: connection refused. No reference in `securi-oss-audit-v2/` docs. |
| 18080 | — none — | `lsof` empty; curl: connection refused. No reference in `securi-oss-audit-v2/` docs. |
| 18099 | — none — | `lsof` empty; curl: connection refused. No reference in `securi-oss-audit-v2/` docs. |
| 59054 | — none — | `lsof` empty; curl: connection refused. No reference in `securi-oss-audit-v2/` docs. |

The four non-3000 target ports are free. If a parallel run expects one of them, it must start its own listener; nothing is squatting on them.

Other host listeners at audit time (all unrelated/system): `rapportd` 49152, `ARDAgent` 3283, `ControlCe` 5000/7000, `limactl` 49372 + :53, Raycast node PID 962 on 7265, and the bridge-e2e `server.js` on ephemeral 63969 (below).

## ZAP / Java processes (`ps -axo pid,ppid,lstart,etime,command`)

None. `ps … | grep -iE 'zap|java'` returned no lines and `pgrep -fl 'zap|java|ZAP'` exited 1 (no match) — checked at 21:02 and again at 21:03 JST (positive control: the same `ps` pipeline did surface limactl/node processes, so the filter works). `docker top securi-juice-lab` likewise shows node only.

Implication: the ZAP baseline reported in `BENCHMARK.md` §10 (active at 20:58 JST against `securi-juice-lab`) has already exited/cleaned up. There is no stray ZAP daemon, no orphaned JVM, and nothing holding a ZAP API port.

Post-report correction (21:03:51 JST): a parallel run started `node --test …` (PID 15223, PPID 15197) whose command line contains the substrings `test/lab-zap-runner.test.mjs` and `test/normalize-zap-nikto.test.mjs`, so a naive `pgrep zap` matches it. It is a Node test suite, not ZAP: a strict search for a `java` binary / `zaproxy` / `zap.sh` (excluding `node --test` lines) is empty. Do not kill PID 15223 — it is an active parallel-run test process. Judge future "zap" hits by binary identity, not substring.

## Other relevant host processes

| PID | Started (JST) | Elapsed at audit | Command | Verdict |
| --- | --- | --- | --- | --- |
| 9282 | 19:57:58 | ~1:04 | `limactl usernet … colima-securi …` | Colima VM infrastructure — ACTIVE, do not kill |
| 9284 | 19:57:58 | ~1:04 | `limactl hostagent … colima-securi` | Colima VM infrastructure — ACTIVE, do not kill |
| 9659 | 19:58:05 | ~1:04 | `ssh: <home>/.colima/_lima/colima-securi/ssh.sock [mux]` | Forwards host :3000 into the VM — ACTIVE, do not kill (killing it drops :3000) |
| 66348 | 20:57:44 | ~0:05 | `node /tmp/securi-bridge-e2e/driver.mjs` (parent PID 5415, the `muse … --yolo` session started 19:50:28) | ACTIVE parallel-run process — do not kill |
| 66352 | 20:57:45 | ~0:05 | `/opt/homebrew/Cellar/node/26.11.1/bin/node server.js`, cwd `<home>/Desktop/securi/web-check`, LISTEN `127.0.0.1:63969` (curl → 302) | Child of 66348 — ACTIVE parallel-run process — do not kill |

PID 962 (`node`, Raycast Backend, :7265) is a system application, unrelated to Securi.

## Leftover vs active — bottom line

- Likely session leftovers: only `securi-m1-preview` (exited 19:30 JST, clean exit 0, no port held). Removal is optional and owner-only: `docker rm securi-m1-preview`.
- Active parallel-run dependencies (leave alone): `securi-juice-lab` on :3000 (recreated 21:01:49 JST by an owner run; earlier instance ran 20:54:20→21:00:11 JST serving parallel detailed/ZAP/passive runs), the Colima `securi` VM processes (9282/9284/9659), and the bridge-e2e node pair (66348/66352 on ephemeral :63969).
- Not present at all (no action possible or needed): any `securi-basic-smoke*` container, any ZAP/Java process, and listeners on 18787/18080/18099/59054.
- Transient smoke containers (`securi-staged2-smoke`, `verify-audit`, auto-named one-shots) appear and destroy themselves within seconds during parallel runs (21:00–21:01 JST events); a `docker ps -a` snapshot taken mid-churn may catch one, but none persists.

Owner cleanup commands (documented here only — NOT executed by this audit):

```sh
docker rm securi-m1-preview          # exited leftover, safe any time
docker rm -f securi-juice-lab        # only after its owning parallel run finishes
```

## Sweep 2 — 2026-12-13 21:41–21:42 JST (sweeper2, read-only)

Mode: read-only only (`ps`, `pgrep`, `lsof`, passive `curl GET /`, `docker ps/inspect/top/stats/logs/events` on context `colima-securi`).
No process or container was stopped, killed, removed, or signalled by this sweep.
Note: parallel agents (316/301/320 class) may legitimately run builds right now; items parented to them are classified agent-owned ephemeral below, not strays.

### Verdict summary

| Item | State at sweep | Verdict |
| --- | --- | --- |
| `securi-juice-lab` (:3000) | Running since 21:05:12 JST, Up 36 min, HTTP 200 | Expected lab (objective) — ACTIVE, do not kill |
| `eager_kapitsa` (`securi-poc-basic:rebuild7…`) | Running 5 min, CPU ~107%, unhealthy, no logs | LIKELY STRAY / hung spin candidate — report only; kill needs pid+cmdline proof + parent decision |
| `affectionate_blackwell` (export staging) | Created 21:40:57, gone by 21:41:42 | Agent-owned ephemeral — self-cleaned during sweep, not a stray |
| Host `node --test` / lab / zap / java / portfolio procs | None (checked 21:41 and 21:41:37) | Clean |
| Ports 18787, 18788, 18080, 18081, 18099, 59054 (host) | No listener, connection refused | Clean / free |
| `securi-m1-preview` | Absent from `docker ps -a` (was Exited at 21:03 audit) | Owner removed it between audits; nothing to do |

### Host processes (`ps -axo pid,ppid,lstart,etime,%cpu,%mem,command` + `pgrep -fl`)

- `pgrep -fl 'node --test'` → no match at 21:41:05 and again at 21:41:37 JST. No spinning test runner on the host.
- `pgrep -fl 'lab-|runner|zap|java|portfolio'` → no match. No ZAP/Java leftover, no lab runner, no portfolio server process. (First broad grep hits were false positives: macOS `securityd`/`authd` matched substring `securi`.)
- Previous audit's bridge-e2e pair (host PIDs 66348/66352, ephemeral :63969) is gone. Remaining node-flavoured procs are unrelated system apps (Codex/Brave helpers; Raycast node PID 962 on :7265).
- Top CPU at sweep: VM process 9464 (~210%), parent session `muse … --yolo` PID 5415 (~92–102%, started 19:50:28, PPID 1273), `limactl usernet` 9282, ssh mux 9659. No unparented spinner on host.
- Agent-owned ephemeral children of PID 5415 seen and left alone: two `/bin/sh` pollers watching `APPROVAL-DECISION-SHEET.md` stability (PIDs 74426, 74835), and the webcheck export script (PID 75430 → `docker export` 75438, 21:40:57; finished and self-removed its container before 21:41:42).

### Listening ports (`lsof -nP -iTCP -sTCP:LISTEN` + curl)

| Port | Listener / probe |
| --- | --- |
| 3000 | `ssh` PID 9659 mux → `securi-juice-lab:3000`; `curl /` → HTTP 200 in ~7 ms |
| 18787 | none; curl connection refused (code 000) |
| 18788 | none; curl connection refused |
| 18080, 18081, 18099 | none; curl connection refused |
| 8080 (host) | none; curl connection refused (`eager_kapitsa` 8080/tcp is unpublished, VM-internal only) |
| 59054 | none; curl connection refused |

All other host listeners are the same unrelated system set as the 21:03 audit (49152, 3283, 5000/7000, 49372, :53, 7265).

### Containers (Colima `securi` running: aarch64, 4 CPU, 8 GiB, docker, virtiofs)

Snapshot at 21:41:05 had three containers; snapshot at 21:41:42 has two (`affectionate_blackwell` self-cleaned, below).

- `securi-juice-lab` — `bkimminich/juice-shop:latest`, Created/Started 2026-12-13T12:05:12Z (21:05:12 JST; a recreate after the 21:01 instance in the prior audit), Up 36 min, `127.0.0.1:3000->3000/tcp`, inner PID 14088 `node /juice-shop/build/app.js`, CPU 0.56–1.55%, MEM ~171 MiB. Log tail shows live probe traffic (SQLi-style app errors), i.e. actively used as the lab. Expected per objective — not a stray.
- `eager_kapitsa` — **only spin candidate.** Image `securi-poc-basic:rebuild7-20261213-amd64`, Created/Started 21:36:15 JST, container PID 29852 under `qemu-x86_64`, Cmd: `node -e let s=0; for(let i=0;i<2e7;i++){s+=Math.sqrt(i%97)}; const re=/^(a+)+$/; console.log("JIT-OK", …, re.test("aaaaaaaaaaaaaaaaaaaaaaaaaaaaab"))`. Observed TIME 00:05:01 at 21:41:05 → 00:05:13 at 21:41:29 (advancing in real time), CPU 106.5–107.5%, MEM 61 MiB, zero log lines, healthcheck `fetch 127.0.0.1:8080/healthz` exit 1 every ~31 s (last five 21:39:02–21:41:06). A one-shot JIT/ReDoS probe that has not exited in 5+ min. Context cuts toward orphaned: `docker events` show `rebuild8` already built and its `securi-rebuild8-basic-smoke` reached healthy then was killed/destroyed at 21:40:43–44 JST, i.e. the rebuild line moved past rebuild7 while this container kept spinning. Counterpoint: amd64-under-qemu makes a 2e7 loop genuinely slow, so the parent should first confirm the owning run is finished. Classification: LIKELY STRAY (hung one-shot), but report-only in this sweep. Candidate owner action (NOT executed here; requires pid+cmdline proof + parent decision): `docker rm -f eager_kapitsa`.
- `affectionate_blackwell` — transient: Created (never started) 21:40:57 JST, image `42ca3c7b56fa`, Cmd `[true]`, created by host script PID 75430 (`docker create … true; docker export …; docker rm …`) for a web-check image-vs-tree hash check. Present at 21:41:29, absent at 21:41:42 with its `docker export` host proc also gone. Agent-owned ephemeral, self-cleaned — not a stray. (A sibling export `docker export … -o /tmp/securi-drift-img8.tar` PID 76052 was likewise seen finishing during the sweep.)

### Bottom line (sweep 2)

- Kill/blocker candidate needing parent decision: `eager_kapitsa` only (container PID 29852, qemu node JIT loop, ~107% CPU for 5+ min, superseded by rebuild8). This sweep killed nothing.
- Expected/active, leave alone: `securi-juice-lab` on :3000, Colima infra PIDs 9282/9284/9659 (unchanged since 19:57 JST), parent session PID 5415 and its ephemeral `sh`/`docker export` children.
- Clean: host `node --test`/lab/zap/java/portfolio processes (none), and ports 18787/18788/180xx/59054 on the host (no listeners).
- Changes since 21:03 audit: `securi-m1-preview` removed by owner; `securi-juice-lab` recreated 21:05:12 JST; bridge-e2e host pair exited.
