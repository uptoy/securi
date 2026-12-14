# Securi — Host total-loss restore drill (N16 prep, docs only)

> **Status: PREP ONLY. This drill has never been executed. No host was
> contacted to write it.** Every step below is derived from the Sakura
> deploy scripts in `poc/deploy/sakura/` and the crawl4 switch record in
> `RESUME.md` (末尾「本番反映」節). Steps are tagged:
>
> - **VERIFIED-FROM-SCRIPTS** — the exact command/behaviour appears in a
>   Sakura install script or unit file, or in the RESUME crawl4 record
>   with observed results. "Verified" here means *the procedure was run
>   on the old host in that form*; it does **not** mean it was run as
>   part of a total-loss restore.
> - **UNTESTED** — inferred, assumed, or never run in this form. A
>   fresh-host restore hits several of these; they are listed again in
>   §7 so none can be missed.
>
> Secrets handling: this document lists file **names and variable
> names only**, never values. Do not paste real values into it.

## 0. What "total loss" means here

The old Sakura VPS is gone: disk, Docker state, `/etc/securi/*`, the
Caddy configuration, and every container on it. The public service
`https://securi.aigent-works.com/` (Caddy + Basic auth → loopback app
container) must be rebuilt on a **new** VPS and DNS repointed to it.

Current production reference (RESUME.md 現行状態 + 本番反映節):

- Image: `securi-portfolio:sakura-display-crawl4`
  (`sha256:fd6fae77c2ea10c8fcb0841d39589c87304d07298314d3f3611d5c944499569b`),
  a thin-layer image on base `sakura-display-crawl3` with staged v6
  engine files (snapshot 2026-12-13 22:03).
- App container: `securi-works-candidate`, published
  `127.0.0.1:18789:8080`, network `securi-public` (bridge `securi-br0`). secretscan:allow
- Previous container kept stopped as `securi-crawl3-rollback-20261213`.
- Startup order: `{securi-egress, securi-replay}` → `securi-public` →
  `caddy` (egress and replay unordered relative to each other;
  public base Requires egress, replay drop-in adds replay)
  (4 GiB swap file; ~2 GiB RAM class; 3 vCPU per the G0 read).

**Key honesty point:** the Sakura install scripts are *switch*
scripts, not *fresh-host installers*. They assume the host already
has Docker, Caddy with a working Caddyfile, the staging directory
populated, an existing app container/image to derive state from, and
both env files present. A total-loss restore therefore contains a
bootstrap phase (§2) that **no script in the tree performs**. That
phase is entirely UNTESTED and must be written/run by the operator.

## 1. Prerequisites

### 1.1 Access and accounts

| # | Prerequisite | Tag |
|---|---|---|
| P1 | Sakura VPS control panel + billing account able to provision a replacement instance of the same class (~2 GiB RAM, 3 vCPU, ≥80 GiB disk free was observed on the old host). | UNTESTED (no provisioning script/record in tree) |
| P2 | SSH key pair for the `ubuntu` user; new host hardened to key-only auth with password and root login disabled (acceptance record in RESUME.md: SSH は鍵認証有効、パスワード・rootログイン無効). | VERIFIED-FROM-SCRIPTS (end state observed; hardening steps not scripted → bootstrap commands UNTESTED) |
| P3 | DNS control for `securi.aigent-works.com` (registrar/DNS panel) to repoint the A record to the new host and later roll back. Current TTL value is **unknown** from the tree. | UNTESTED |
| P4 | G3 production-change approval for every host-modifying step (DEPLOY-GATES). Silence is not approval (pattern repeated in the draft-limit headers). | VERIFIED-FROM-SCRIPTS (gate exists; obtaining it is procedural) |

### 1.2 Secrets that must exist off-host *before* the drill

These live only on the VPS today (see §3). A total-loss restore is
impossible without off-host copies. Confirm each exists in the
password manager / offline backup **before** needing it:

- Basic-auth credential hashes for `works-auth.env`
  (`PORTFOLIO_BASIC_CREDENTIALS`) — recoverable only if backed up;
  otherwise all invitee passwords must be re-issued (§2, step 4).
- `SECURI_OWN_HOST` (bare approved hostname) and
  `SECURI_TLS_TARGET_IP` values for `/etc/securi/egress.env`.
- `PORTFOLIO_AUDIT_HOSTS` value (must contain the own host, or the
  own-host detailed path stays closed — install-public-replay.sh header).
- The Caddyfile contents (§3, item C1) — **no copy exists in the
  repo**; without an off-host copy it must be rewritten from scratch.

All items above: UNTESTED as a recovery set (no restore of secrets
has ever been drilled).

### 1.3 Image: the amd64 blocker (read before anything else)

- The VPS is **linux/amd64**. `run-trivy-advisories.sh` asserts
  `Architecture == amd64`; RESUME measurements are amd64 containers.
- The M1 scripts (`deploy/m1/deploy-image.sh`) build
  `--platform linux/arm64` for the local Colima preview — those
  images **cannot run** on the VPS (exec format error). Do not ship
  an arm64 image to the new host.
- Restore options, in order of fidelity:
  1. **Transfer the exact image** (`docker save`/`load` tarball) if
     an off-host copy of `sakura-display-crawl4` exists. Tag: UNTESTED
     (no such tarball procedure exists in the tree; no registry push
     of the sakura images is documented).
  2. **Rebuild natively on the new amd64 host** from
     `poc/deploy/cloud-run/Dockerfile.engine` (or `Dockerfile.basic`)
     plus a staged engine (`poc/bin/stage-engine.mjs`,
     `poc/deploy/m1/stage-release.sh` pattern). Builds on a 2 GiB host
     are resource-tight; untested. Tag: UNTESTED.
  3. **Cross-build linux/amd64** on the operator Mac with buildx and
     load the tarball. Tag: UNTESTED.
- **Digest fidelity warning:** crawl4 is a thin layer over crawl3
  plus staged v6 files. A clean rebuild will **not** reproduce
  `sha256:fd6fae77…`. The exact overlay file list lived only in the
  old host's staging dir (§3, item S1). After any rebuild, treat the
  result as a *new candidate image*: it needs the full preview
  validation (§3 step 9) and acceptance checks (§5) before DNS
  cutover, exactly like a normal release switch. Tag: UNTESTED for
  crawl4-equivalent reconstruction.

### 1.4 Software the new host must provide

Docker Engine, Caddy (`caddy.service`), systemd, iptables, curl,
openssl, python3, flock/util-linux — all assumed present on the old
host (every Sakura script calls them; none installs them).
Tag: VERIFIED-FROM-SCRIPTS (dependencies), UNTESTED (installation).

## 2. Data inventory — what lives only on the VPS

Names only. "In repo?" = a source copy exists in `securi/poc` that
can restage the file. Loss impact assumes total host loss with **no**
off-host backups beyond the repo (§1.2 lists what must be backed up
to change that).

| ID | Item (path / name) | In repo? | Loss impact | Recovery source |
|---|---|---|---|---|
| E1 | `/etc/securi/egress.env` — vars `SECURI_OWN_HOST`, `SECURI_PROD_IP`, `SECURI_TLS_TARGET_IP` (template: `poc/deploy/sakura/egress.env.example`) | Template only | `securi-egress` and `securi-replay` fail loud at start; egress REJECT for prod IP missing | Password manager (§1.2). `SECURI_PROD_IP` must be updated to the **new** host IP |
| E2 | `/home/ubuntu/.local/share/securi/public-candidate/works-auth.env` — vars incl. `PORTFOLIO_BASIC_CREDENTIALS`, `PORTFOLIO_AUDIT_HOSTS` (passed via `--env-file` at container create) | No | No valid Basic credentials; own-host detailed path closed | Password manager, or re-issue all credentials (§3 step 4) |
| S1 | Staging dir `/home/ubuntu/.local/share/securi/public-candidate/` (staged copies of `guest-egress.sh`, `securi-*.service`, `securi-public-ready`, `replay-broker.mjs`, `check-replay-candidate.py`, `securi-public-replay.conf`) and `/home/ubuntu/.local/share/securi/releases/<id>/` (e.g. `displaycrawl.*`, `crawlfix.*`, `fix2.*`) | Yes — sources in `poc/deploy/sakura/` | None for scripts (recopy); **total** for the crawl4 layer's staged-engine file list | Recopy from repo; crawl4 delta unrecoverable (§1.3) |
| S2 | Installed copies: `/usr/local/sbin/securi-guest-egress`, `/usr/local/sbin/securi-public-ready`, `/usr/local/libexec/securi/node`, `/usr/local/libexec/securi/replay-broker.mjs` | Yes (sources) except `node`, which install-public-replay.sh extracts via `docker cp` from the app image | Replay broker cannot start until restaged | Re-run install scripts (§4) |
| U1 | `/etc/systemd/system/securi-egress.service`, `securi-replay.service`, `securi-public.service` | Yes (`poc/deploy/sakura/*.service`) | No ordered startup; app would be unreachable/unisolated | `install` from repo copies (§4) |
| U2 | Drop-ins: `/etc/systemd/system/caddy.service.d/securi-egress.conf`, `…/securi-public.conf` (Caddy ordering); merge fragment `poc/deploy/sakura/securi-public-replay.conf` → `/etc/systemd/system/securi-public.service.d/securi-public-replay.conf` (replay must precede public app; socket wait `1000:600`, 30×1 s) | Caddy drop-ins: generated by install scripts. Fragment: in repo, installed by `install-public-replay.sh` (`install_replay_dropin`, both branches) + in-script `daemon-reload`; manual install only as repair (§3 step 10) | Without the fragment, `securi-public` has no ordering against `securi-replay` (base unit orders only against egress) and can start before the replay socket exists; without the Caddy drop-ins, Caddy can start before its backends | Caddy drop-ins regenerated by install scripts; fragment reinstalled by `install-public-replay.sh` (or manual `install` + `daemon-reload` as repair) (§3 step 10) |
| C1 | **Caddyfile** (standard path `/etc/caddy/Caddyfile` assumed — no Caddyfile exists in the tree; `caddy-securi-limits.conf` header confirms "No caddy.service unit or Caddyfile exists in tree") | **No** | No TLS termination, no reverse proxy to `127.0.0.1:18789`, unknown whether Basic auth was enforced in Caddy or app (RESUME records 401s at both layers; preview checks hit the app directly) | Off-host copy (§1.2) or rewrite proven by §5 checks. Tag: UNTESTED | secretscan:allow
| C2 | Caddy data dir (`/var/lib/caddy` assumed: ACME account + issued certificates) | No | Cold start: new ACME issuance needed; rate limits apply | Re-issued automatically by Caddy once DNS points at the new host. Tag: UNTESTED |
| D1 | Docker network `securi-public` (bridge `securi-br0`, `--ipv6=false`, `enable_icc=false`) | Recreatable | App isolated-egress rules cannot attach | `install-public-egress.sh` creates it if absent |
| D2 | Containers: `securi-works-candidate` (live), rollback containers (`securi-crawl3-rollback-20261213`, older `securi-*-rollback`) | No | Live app + in-place rollback targets gone | Recreate from image (§3 step 10); rollbacks unrecoverable |
| D3 | Images: `securi-portfolio:sakura-display-crawl4` + crawl3 base chain (+ earlier `sakura-*` tags) | No (build inputs yes) | Must rebuild/transfer per §1.3 | §1.3 options |
| D4 | Docker daemon config from `poc/deploy/sakura/docker-daemon-limits.json` (json-file 10m×3, shm 64m) — **draft status unknown; no install script references it** | File yes, install path no | Daemon `shm` default (64m) lost until restored; container logs stay bounded regardless by inline `--log-opt` on every Sakura create/run (§3 step 5) | Manual install + daemon restart. Tag: UNTESTED |
| H1 | Host tuning: 4 GiB swap file; journald limits (`/etc/systemd/journald.conf.d/securi-limits.conf`, DRAFT — `install-journald-limits.sh --apply`, approval-gated, never confirmed installed); Caddy limits drop-in `caddy-securi-limits.conf` (DRAFT, explicitly not installed anywhere) | Partially (drafts) | OOM/journal/disk pressure on 2 GiB host | Recreate swap; drafts only with approval. Tag: UNTESTED |
| H2 | `/home/ubuntu/.local/share/securi/diagnostic.lock`; admin measurement archives under `~/.local/share/securi/measurements/` | No (lock recreatable; archives are historical evidence) | Broker `prepareSocket()` `lstat`s the lock and fails loud if it is missing/not a regular ubuntu-owned file, so the shared public/admin lock must exist **before** `securi-replay` first starts; `install-public-replay.sh` preflight creates it when absent (§3 step 8); archives lost permanently (non-public, not needed for service) | `install-public-replay.sh` preflight creates the ubuntu-owned lock before enabling the broker (§3 step 8); accept archive loss |
| M1 | **In-memory only:** diagnostic results (30-min retention, lost on any container restart — documented in poc/README.md), in-flight jobs | No (by design) | RPO for results = 0; users must re-run | Nothing to restore |

**Explicitly not a calendar:** no calendar service, feed, or DNS
record for one exists anywhere in the tree. §5 therefore verifies
DNS/TLS for `securi.aigent-works.com` only, and records the
"calendar" item as not-applicable rather than inventing a check.

## 3. Rebuild and switch procedure

Run on the **new** host as `ubuntu` (sudo where a script installs to
`/etc` or `/usr/local`). `base` below =
`/home/ubuntu/.local/share/securi/public-candidate` (the path every
Sakura install script hard-codes). Do not cut DNS over until §5
passes on the new host (step 12).

### Phase A — bootstrap the bare host (no script in tree)

1. **Provision the replacement VPS** (same class as §1.1 P1), create
   the 4 GiB swap file, install Docker, Caddy, iptables, curl,
   openssl, python3. — **UNTESTED** (assumed host state; RESUME G0
   read confirms the old host had 2,062,004,224 B RAM, 4 GiB swap
   file, 3 cores, 83 GB free).
2. **Harden SSH**: key-only login for `ubuntu`, password + root
   login disabled, operator public key in `authorized_keys`. —
   **UNTESTED** (end state VERIFIED-FROM-SCRIPTS via RESUME
   acceptance; commands not in tree). Verify the host-key fingerprint
   over a trusted channel before first trust — the crawl4 record
   shows a wrong-host mistake was caught exactly this way
   (RESUME 本番反映節, SSHホスト鍵の照合). — **VERIFIED-FROM-SCRIPTS**
   (practice), UNTESTED (fresh-host execution).
3. **Stage the deploy tree**: copy `poc/deploy/sakura/*` into
   `$base`, plus `poc/deploy/m1/guest-egress.sh` as
   `$base/guest-egress.sh` (install-public-egress.sh installs it to
   `/usr/local/sbin/securi-guest-egress`). — **VERIFIED-FROM-SCRIPTS**
   (scripts read from `$base`; how the files originally got there is
   undocumented → transfer commands UNTESTED).
4. **Restore env files** (names only in this doc):
   - `/etc/securi/egress.env` from backup with
     `SECURI_OWN_HOST`, `SECURI_TLS_TARGET_IP`, and
     `SECURI_PROD_IP` **set to the new host's IP**. Guard split:
     both installers guard `SECURI_OWN_HOST` (unset `:?`, blank
     explicit exit 2); `SECURI_PROD_IP` is guarded only in
     `install-public-egress.sh` (`:?`, :5) and consumed in the
     egress unit — replay guards only `SECURI_OWN_HOST`.
     `SECURI_TLS_TARGET_IP` is restored anyway, but no Sakura
     script/unit/broker consumes it (template only,
     `egress.env.example:5`; consumer is build-time
     `render-engine-profile.mjs:35`), so Sakura installers do
     not fail loud without it. — **VERIFIED-FROM-SCRIPTS** (guards in
     install-public-egress.sh, install-public-replay.sh,
     securi-egress.service `EnvironmentFile=` without `-` prefix).
   - `$base/works-auth.env` from backup (`--env-file` at create).
     If credentials are unrecoverable: generate a fresh password per
     invitee on a protected terminal, build scrypt hashes (poc/README
     運用節 prescription), and validate new-auth-OK / old-auth-401 on
     a candidate before switching — never paste credentials into
     chat/repo/logs. — **VERIFIED-FROM-SCRIPTS** (env-file wiring +
     poc/README procedure); credential re-issue UNTESTED.
5. **Docker daemon limits (optional, decide explicitly)**: install
   `docker-daemon-limits.json` as `/etc/docker/daemon.json`
   (json-file 10m×3, shm 64m) and restart Docker. No install script
   does this; every `docker create/run` in the scripts also passes
   `--log-driver json-file --log-opt max-size=10m --log-opt
   max-file=3` inline, which bounds container logs regardless. —
   **UNTESTED** (draft file; inline opts VERIFIED-FROM-SCRIPTS).

### Phase B — image (see §1.3 blocker first)

6. **Get a linux/amd64 app image onto the host**, tagged/retagged
   exactly `securi-portfolio:sakura-replay` (no-arg
   `install-public-replay.sh`) or `securi-portfolio:sakura-modes`
   (`--modes <sha>`): the replay installer hard-codes those
   `image=` values (`install-public-replay.sh:19`, `:49`) for both
   preview and production `docker create` and ignores the active
   container's / crawl4 tag, so a host carrying only a restore or
   crawl4 tag fails at preview create. (`install-public-egress.sh`
   is tag-agnostic by contrast: it derives the image ID by
   inspecting the placeholder container, egress:33.)
   - Preferred: `docker load` a transferred amd64 tarball of
     `sakura-display-crawl4`, or
   - Build on-host: stage engine (`node poc/bin/stage-engine.mjs`),
     then `docker build -f poc/deploy/cloud-run/Dockerfile.engine`
     (the `stage-release.sh` → `deploy-image.sh` flow, but
     `--platform linux/amd64` and on the VPS, **not** the arm64 M1
     flow). Confirm `docker image inspect … Architecture == amd64`
     (assertion pattern in `run-trivy-advisories.sh`).
   — **UNTESTED** (all three routes; Dockerfiles and staging code
   VERIFIED-FROM-SCRIPTS as build inputs).

### Phase C — egress isolation, replay broker, app, Caddy

Order matters: {egress rules, replay socket} → public app
container → Caddy, with systemd enforcing it (units + drop-ins;
egress and replay are unordered relative to each other — replay
unit Requires/After docker only, public base Requires egress and
the replay drop-in adds replay). On a fresh host,
`install-guarded-startup.sh` also runs in this phase, between
steps 7 and 8, before the replay script presupposes
`securi-public.service` (see step 10). The install
scripts also *create* the app container, so steps 7–10 are partly
one script run; they are separated here because on a fresh host
there is no pre-existing container to derive the image from
(`install-public-egress.sh` reads `docker inspect securi-works-candidate`
for the image — on a fresh host step 6's image must be created
first, or the script's image lookup fails). **Precondition:**
that placeholder container must **already be on the
`securi-public` network** (named `securi-works-candidate`, created
from step 6's image with `--network securi-public`; create the
network first with the same opts step 7 uses — bridge
`securi-br0`, `--ipv6=false`, `enable_icc=false` — if absent), so
`install-public-egress.sh` takes its no-recreate branch
(`NetworkMode == securi-public`) instead of the stop/rename/recreate
branch. Tag: **UNTESTED** (fresh-host precondition; no script
creates the placeholder). Partial side-effects before a
fresh-host lookup failure: egress installs network/unit/enable/
iptables before its placeholder `docker inspect` (:33) and
replay creates lock/libexec before its node-source inspect
(:71), so a mid-script abort does not mean nothing applied —
rerun after creating the placeholder converges (scripts are
idempotent-ish).

7. **Egress network + firewall**: run
   `install-public-egress.sh` (with `/etc/securi/egress.env`
   loaded). It creates network `securi-public` if absent
   (bridge `securi-br0`, IPv6 off, ICC off); on the prescribed
   fresh-host path above the network was already created
   manually, so that branch is skipped and the script's
   exact-opts test validates the manual opts. It installs
   `securi-guest-egress` + `securi-egress.service`, enables it,
   and asserts iptables: `DOCKER-USER … -i securi-br0 → SECURI-EGRESS`,
   `INPUT … REJECT`, REJECT `169.254.0.0/16` and `$SECURI_PROD_IP/32`. secretscan:allow
   The guest-egress script additionally REJECTs all private/reserved
   ranges in `guest-egress.sh:9-11` (full list: 0.0.0.0/8, 10/8,
   100.64/10, 127/8, 169.254/16 metadata, 172.16/12, 192.0.0.0/24, secretscan:allow
   192.0.2.0/24, 192.88.99.0/24, 192.168/16, 198.18/15, secretscan:allow
   198.51.100/24, 203.0.113/24, 224.0.0.0/3). secretscan:allow
   Prints `SECURI_EGRESS_READY`.
   — **VERIFIED-FROM-SCRIPTS**, except the fresh-host precondition
   above (placeholder container already on `securi-public`) which
   is **UNTESTED**.
8. **Replay broker**: run `install-public-replay.sh`. Its
   preflight first creates the state dir
   (`install -d -m 0700 -o ubuntu -g ubuntu /home/ubuntu/.local/share/securi`)
   and, only when absent, an empty ubuntu-owned
   `/home/ubuntu/.local/share/securi/diagnostic.lock` — no manual
   lock creation is needed, because the broker `lstat`s it at
   startup and fails loud if missing (admin tools such as
   `inspect-approved-tls.sh` also create it incidentally via a
   shell redirect; see §7 item 20). A pre-existing lock with the
   wrong owner or type is intentionally not repaired by the
   installer: `chown ubuntu:ubuntu`, or remove it while no holder
   has it locked, then rerun the installer. On a fresh
   host (no `--modes` args) it: creates `/usr/local/libexec/securi/`,
   extracts `node` from the app container image via a throwaway
   `docker create … --entrypoint /bin/true` + `docker cp`, installs
   `replay-broker.mjs` + `securi-replay.service` (User=ubuntu,
   `SupplementaryGroups=docker`, socket dir
   `/run/securi-replay` mode 0700 preserved across restarts),
   enables it, and asserts the socket is `1000:600`. The broker
   fails loud without `SECURI_OWN_HOST` from `/etc/securi/egress.env`.
   — **VERIFIED-FROM-SCRIPTS** (script body), with the same
   fresh-image precondition as step 7 → **UNTESTED** end-to-end on a
   bare host.
9. **Preview validation (mandatory before switch)**: the same
   script creates preview container `securi-replay-preview` on
   `127.0.0.1:18790` with a throwaway `preview` credential (random secretscan:allow
   password, sha256 hash in a temp env file), runs
   `check-replay-candidate.py` against it (401 anon loop with 15 s
   deadline; authenticated diagnosis; replay/TLS-reference presence
   by mode; PDF starts `%PDF-`), then deletes the preview. This is
   exactly how crawl4 was validated (RESUME: `check-replay-candidate.py`
   終了コード0で合格). **Flags — do not confuse the two layers.**
   Installer flags (to `install-public-replay.sh`): no args (default
   above), or `--modes <64-hex-sha256>` (TLS-reference path), or
   `--modes <64-hex-sha256> --lease` (shared-lock path; `--lease`
   alone is invalid — the script exits 2). **Fresh-host
   precondition for `--modes`:** that branch is not a first
   install — it requires `securi-replay` already active
   (`systemctl is-active` gate, replay:50, before drop-in :51)
   and, for `--lease`, the pre-existing
   `/usr/local/libexec/securi/node` (`node --check`, :54) and
   installed broker to back up (:55-56) from a prior no-arg
   install. On a fresh host run the no-arg install first.
   Checker flags (to
   `check-replay-candidate.py`, chosen by the installer, not typed
   separately in this flow): default (no flag) for the no-arg
   install, `--both-modes` for `--modes`, `--shared-lock` for
   `--modes … --lease` (10.1 s spacing; admin-lock rejection).
   **TLS-reference prerequisite for `--modes`:** the app image
   must contain `/app/data/tls-reference.json`; the installer then
   sets `PORTFOLIO_AUDIT_TLS_REFERENCE=/app/data/tls-reference.json`
   and `PORTFOLIO_AUDIT_TLS_REFERENCE_SHA256=<sha>` on both the
   preview and production containers. Without that file/sha pair
   the detailed-mode TLS-reference evidence is absent and the
   checker fails. — **VERIFIED-FROM-SCRIPTS**.
   Note: `check-replay-candidate.py` hard-codes origin/host header
   `securi.aigent-works.com` and port 18790 — correct for this
   restore; keep it that way. It also exits at startup if
   `SECURI_OWN_HOST` is unset in its environment (checker:13-15)
   — in this flow it inherits the installer shell's env (loaded
   from `egress.env`); export it explicitly if running the
   checker standalone.
10. **Guarded startup first on a fresh host, then create the
    production app container + ordered startup**:
    `install-guarded-startup.sh` runs first on a fresh host
    (after step 7 egress + placeholder, before the
    `install-public-replay.sh` run in steps 8–10): it installs
    `securi-public-ready` + `securi-public.service` (base unit:
    `Requires=docker+egress` only, `Before=caddy`,
    `ExecStartPost` health poll via `securi-public-ready`,
    128M wrapper cap — `MemoryMax=128M`, `securi-public.service:35`,
    bounding only the `docker start --attach` client; the
    container's separate 512m cap below is not the wrapper cap —
    wrapper cap ≠ container cap), `daemon-reload`s, stops caddy +
    placeholder container, enables `securi-public`, installs the
    Caddy `Requires=securi-public` drop-in, `daemon-reload`s
    again and starts caddy. The replay finish below presupposes
    that unit (`systemctl stop/start securi-public.service`
    under `set -eu`; replay header calls guarded the one-time
    bootstrap and replay the rerun path where guarded never
    reruns), so guarded must not be run after replay on a
    fresh host. Guarded's last line is `systemctl reboot`
    (install-guarded-startup.sh:22), so a verbatim run reboots
    mid-restore — after placeholder public + caddy are up,
    before steps 8–10 replay/preview/prod swap and before §5.
    That reboot is not step 13: resume steps 8–10 after it,
    and step 13's reboot after the replay swap remains the
    final reboot-persistence proof for the production
    container. Deferring guarded's reboot until after §5
    requires splitting/editing the script (omitting its last
    line), which is not a verbatim guarded run.
    `install-public-replay.sh` finishes by stopping
    `securi-public`, renaming the old container aside, creating
    `securi-works-candidate` on `127.0.0.1:18789:8080` with secretscan:allow
    `--memory 512m --memory-swap 512m --cpus 1 --pids-limit 128
    --cap-drop ALL --security-opt no-new-privileges --read-only
    --tmpfs /tmp:…,size=32m`, socket bind-mount
    `/run/securi-replay` (readonly), `-e PORTFOLIO_REPLAY_SOCKET=1
    -e PORTFOLIO_WEB_CHECK=0 -e SECURI_OWN_HOST=… --env-file
    $base/works-auth.env`, then starts `securi-public` + `caddy`
    and asserts all three services active (prints
    `SECURI_PUBLIC_REPLAY_READY`).
    (Guarded-startup install details: see prerequisite
    paragraph above — it runs before this replay finish on a
    fresh host.)
    The replay ordering fragment is installed by
    `install-public-replay.sh` itself (`install_replay_dropin` in
    both the fresh and `--modes` branches: `install -d -m 0755
    /etc/systemd/system/securi-public.service.d`, then
    `install -m 0644 $base/securi-public-replay.conf
    /etc/systemd/system/securi-public.service.d/securi-public-replay.conf`,
    then `systemctl daemon-reload` — in script order this
    precedes broker enable (no-arg branch:79-82) / lease
    restart (`--modes --lease` branch:51-58; modes-only branch
    has neither restart nor enable) and precedes preview
    (step 9), not the prod swap above; fragment adds
    `Requires/After=securi-replay`
    plus a 30×1 s `ExecStartPre` wait for socket `1000:600`),
    otherwise `securi-public` is never ordered after
    `securi-replay`. Manual install (same commands) is a repair
    fallback only. Tag: **UNTESTED** end-to-end on a fresh host
    (fragment file and in-script install path
    VERIFIED-FROM-SCRIPTS; `install-guarded-startup.sh` installs
    only the base unit and stays replay-free).
    **Reboot timing:** guarded's final `systemctl reboot` is
    its last line — on fresh-host order it lands mid-restore
    (see prerequisite above), not at step 13; a verbatim run
    must reboot then resume steps 8–10, and step 13 remains
    the final reboot-persistence proof after the replay swap.
    Omitting that line to defer the reboot is a split/edit,
    not the verbatim script.
    — **VERIFIED-FROM-SCRIPTS** (scripts + RESUME reboot records on
    the old host); fresh-host rename choreography (no old container
    exists to rename) is **UNTESTED** — expect benign failures in
    the rename/`docker stop` calls and adapt by creating the
    container directly.
11. **Caddy**: install the recovered/rewritten Caddyfile (item C1):
    site `securi.aigent-works.com`, automatic HTTPS (ACME),
    reverse proxy to `127.0.0.1:18789`. Validate with secretscan:allow
    `caddy validate`, then `systemctl enable --now caddy` (or
    restart). Confirm the two generated drop-ins exist
    (`securi-egress.conf`, `securi-public.conf`) so Caddy starts
    after its backends; `daemon-reload` after any drop-in
    change there, before any enable/start that must see it
    (script pattern: reload before start).
    The draft limits drop-in (`caddy-securi-limits.conf`,
    MemoryMax=256M/CPUQuota=100%) is **not** part of the verified
    procedure — install only under separate approval. Tags,
    split: `caddy validate` and `systemctl enable --now caddy`
    are **UNTESTED** (no script in the tree runs either; the
    scripts use `systemctl start caddy` + `is-active`); drop-in
    generation is **VERIFIED-FROM-SCRIPTS**; the Caddyfile itself
    and ACME cold issuance are **UNTESTED**.
12. **DNS cutover**: repoint `securi.aigent-works.com` A record to
    the new host IP; wait out TTL (unknown, §1.1 P3); confirm
    resolvers return the new IP (§5). Keep the old host (if it
    still exists) untouched until §5 passes and TTL has elapsed —
    it is the rollback target (§4). — **UNTESTED** (no DNS procedure
    in tree).

### Phase D — prove it, then reboot-proof it

13. **Reboot persistence**: `systemctl reboot` (second/final
    reboot if guarded's verbatim mid-restore reboot already
    ran, step 10), then confirm the
    guarded order returns unaided (egress → replay socket
    `1000:600` → public app `/healthz` ok → Caddy), 4 GiB swap
    present, anon 401s hold. Old-host reboots were verified
    repeatedly (RESUME: egress/guarded/replay reboot records) — the
    sequence is sound, but on the **new** host this is the first
    real test. — **VERIFIED-FROM-SCRIPTS** (old host) /
    **UNTESTED** (new host until run).
14. **Optional drafts (separate approvals, not required for service)**:
    journald limits via `install-journald-limits.sh --apply`
    (default is `--dry-run`; backs up differing drop-ins, restores
    on journald-restart failure) — **UNTESTED** (never confirmed
    installed). Caddy `securi-limits.conf` drop-in — **UNTESTED**
    (DRAFT, "has not been installed on any host").

## 4. Rollback

Two distinct rollbacks. Do not confuse them.

### 4.1 In-place switch rollback (same host) — VERIFIED-FROM-SCRIPTS

Used when a *healthy* host switches to a bad candidate image. This
is the well-drilled path (every RESUME switch record uses it):

1. Stop `securi-public` (scripts stop public only; stopping
   Caddy too is an operator addition, not script-verbatim),
   rename the bad container aside
   (`securi-works-replay-failed-<epoch>` pattern in
   install-public-replay.sh `recover()`; `…-failed-…` in
   install-public-egress.sh `rollback()`), rename the kept-stopped
   previous container back to `securi-works-candidate`, then
   `systemctl start securi-public.service` and
   `systemctl start caddy.service`. RESUME crawl4 record states it
   in one line: 「旧コンテナ名を戻して `securi-public` と `caddy`
   を起動」. — **VERIFIED-FROM-SCRIPTS**.
2. Broker-only variant — applicable **only if** the bad switch
   was installed via `install-public-replay.sh --modes <64-hex-sha256> --lease`
   (the `--lease` broker-swap path; `--lease` without `--modes <sha>`
   is invalid and exits 2, and a `--modes`-only or no-arg switch
   has no broker backup to restore this way): restore the
   backed-up broker (`$base/replay-broker.previous.XXXXXX`
   from installer `mktemp` — glob newest), restart
   `securi-replay`, start
   `securi-public` + `caddy`. — **VERIFIED-FROM-SCRIPTS**
   (conditional on that install path).
3. Re-run the §5 checks (healthz, anon 401, one authenticated
   diagnosis) after any rollback. — **UNTESTED** (procedural
   advice only; no script performs post-rollback §5 re-checks —
   switch records show checks run, but not as a scripted
   rollback step).

Precondition that total loss destroys: a kept-stopped previous
container must exist. On the new host there is none until the
*second* switch — first-restore rollback is §4.2 only. Also note
from RESUME: check the last 10 min of logs for activity before any
container replacement, because replacement discards in-memory jobs.
— **VERIFIED-FROM-SCRIPTS** (crawl1/crawl2 records).

### 4.2 Total-loss rollback (new host fails verification)

1. **Before DNS cutover (service still down, nothing to lose):**
   fix forward on the new host. Do not point DNS at an unverified
   host. — **UNTESTED** (procedural; no script).
2. **After DNS cutover, old host still alive:** revert the DNS A
   record to the old host IP, wait out TTL, re-run §5 against the
   old host. The old host was never modified by the restore.
   — **UNTESTED** (no DNS procedure in tree; TTL value unknown).
3. **Old host truly gone:** there is no rollback target. Options
   are fix-forward on the new host, or a second fresh host. The
   previous container/image (item D2/D3) cannot be recreated —
   only rebuilt per §1.3, with a different digest.
   — **UNTESTED**.
4. **Draft-config rollbacks** (if §3 step 14 was applied):
   journald — remove `/etc/systemd/journald.conf.d/securi-limits.conf`,
   `journalctl --rotate`, restart journald (script restores its own
   backup automatically on failure). Caddy limits — remove
   `securi-limits.conf`, `daemon-reload`, restart Caddy.
   — **VERIFIED-FROM-SCRIPTS** (headers prescribe exactly this);
   never executed → UNTESTED in practice.

## 5. Verification checklist

Run in order. Items 1–3 must pass **before** DNS cutover (against
loopback/preview); items 4–8 after. "Calendar DNS/TLS": no calendar
service exists (§2 note) — DNS/TLS below covers
`securi.aigent-works.com` only.

| # | Check | Expected | Tag |
|---|---|---|---|
| V1 | Loopback health: repeated `curl http://127.0.0.1:18789/healthz` | Body exactly `ok` (200). Polled two ways, do not conflate: (a) only `install-public-egress.sh` loops `/healthz` directly (20×1 s) after its recreate branch; (b) the replay path never loops `/healthz` in the installer — health there is via the unit `ExecStartPost=/usr/local/sbin/securi-public-ready` on `securi-public.service` (same 20×1 s poll, exit 1 on timeout). Docker `HEALTHCHECK` exists only in the Cloud Run Dockerfiles, **not** on the Sakura path (RESUME 追記 item 5). | VERIFIED-FROM-SCRIPTS | secretscan:allow
| V2 | Anon loopback: `GET /` and `GET /report.pdf` on `127.0.0.1:18789` without credentials | 401 both. Attribution split: `GET /` 401 is script-asserted (`install-public-egress.sh` `auth_status` on 18789 (recreate branch only); `check-replay-candidate.py` anon loop on preview 18790); `GET /report.pdf` 401 is **not** asserted by any script — it rests only on the RESUME crawl4 record (ループバックの `/` と `/report.pdf` は401) | `/` VERIFIED-FROM-SCRIPTS; `/report.pdf` VERIFIED-FROM-SCRIPTS (RESUME record only, no script assertion) | secretscan:allow
| V3 | Preview suite on `127.0.0.1:18790`: `check-replay-candidate.py` (default / `--both-modes` / `--shared-lock` — **checker** flags; installer equivalents are no-arg / `--modes <sha256>` / `--modes <sha256> --lease`, see §3 step 9) | Exit 0; anon 401 within 15 s; authenticated simple+detailed diagnoses complete; replay evidence present iff mode ≠ simple; TLS-reference present iff detailed (requires image file `/app/data/tls-reference.json` + `PORTFOLIO_AUDIT_TLS_REFERENCE_SHA256` env from `--modes`, §3 step 9); PDF starts `%PDF-`; shared-lock variant: diagnosis fails while admin lock held, succeeds after release +10.1 s spacing | VERIFIED-FROM-SCRIPTS | secretscan:allow
| V4 | Service state: `systemctl is-active securi-egress securi-replay securi-public caddy`; socket `stat /run/securi-replay/worker.sock` | All `active`; socket `1000:600`. Attribution split: socket `1000:600` is asserted **only** by `install-public-replay.sh` (`stat` test) — the egress script asserts network/iptables, never the socket; no single script asserts all four units together (egress: egress+caddy; replay: replay+public+caddy; guarded: egress+public+caddy) — the four-unit check is the operator combining them | VERIFIED-FROM-SCRIPTS (per-script assertions as split) |
| V5 | Canonical URL anon: `GET https://securi.aigent-works.com/` and `/report.pdf` without credentials (from off-host) | 401 (crawl4 record: 正規URLの匿名応答も401). Requires DNS cutover + valid TLS first (V7) | VERIFIED-FROM-SCRIPTS (old host) / UNTESTED (new host) |
| V6 | Authenticated smoke via canonical URL: simple + detailed diagnosis of the own host; summary counts identical across Web / HTML / PDF; public lookup of `example.com` completes | Pattern from every RESUME switch record (e.g. crawl3: A・90点, 19-page PDF). **Caveat:** crawl4 itself did *not* run an authenticated prod diagnosis (credentials kept out of chat; preview validation stood in) — do not skip this on a fresh host just because crawl4 did | VERIFIED-FROM-SCRIPTS (pattern) / UNTESTED for crawl4 specifically |
| V7 | DNS + TLS for `securi.aigent-works.com`: resolver returns new IP; `openssl s_client` (or browser) shows valid chain, hostname match, sane expiry; HTTPS 200 with auth / 401 anon end-to-end | Caddy automatic management was observed in old-host logs (RESUME acceptance: 更新実行は未観測 — renewal never observed). Cold ACME issuance on the new host, incl. any rate-limit behaviour, has never been run | VERIFIED-FROM-SCRIPTS (mechanics) / UNTESTED (cold issuance) |
| V8 | Egress isolation spot-check: from inside the app container, connection attempts to the new host's own public IP, `169.254.169.254`, and a private-range address | All rejected (rules VERIFIED in §3 step 7; RESUME egress evidence: VPS公開IP・ブリッジゲートウェイ・メタデータ予約IPへの指定接続が拒否され、非ループバック IPv6 は0). Repeat the probes on the new host; do not assume | VERIFIED-FROM-SCRIPTS (rules) / UNTESTED (new-host probes) | secretscan:allow
| V9 | Rejection surface: wrong `Origin` on POST `/diagnosis` → 403; unregistered detailed/extension mode → 400; direct external connect to `:18789` → refused (loopback only) | Acceptance pattern recorded repeatedly in RESUME (e.g. sakura-acceptance, quality-production) | VERIFIED-FROM-SCRIPTS (old host) / UNTESTED (new host) |
| V10 | Reboot persistence (§3 step 13), then V1+V5 again | All four services return in order unaided; swap 4 GiB; anon 401 holds | VERIFIED-FROM-SCRIPTS (old host) / UNTESTED (new host) |

Failure handling: any V1–V4 failure → do not cut DNS; §4.2(1).
Any V5–V10 failure after cutover → §4.2(2) if old host lives.

## 6. RPO / RTO — honest unknowns

**Nothing in this section is measured. This drill has never run.**

### RPO (data-loss window)

- **Code and deploy scripts:** RPO ≈ 0 *iff* the repo is intact —
  they live in `securi/poc`, not on the VPS. (The repo itself is
  git-excluded locally per RESUME; its own backup state is out of
  scope here and unknown to this document.)
- **Built image `sakura-display-crawl4`:** RPO = **unbounded**
  unless an off-host tarball exists (§1.3). The crawl3→crawl4
  thin-layer delta existed only in the lost host's staging dir.
  Rebuild ≠ restore (§1.3 digest warning).
- **Secrets/config (E1, E2, C1):** RPO = **unbounded** unless
  off-host copies are made *now* (§1.2). Today, per the tree, no
  backup/copy of `works-auth.env`, `egress.env` values, or the
  Caddyfile is documented anywhere. Total loss today ⇒ Caddyfile
  rewrite + full credential re-issue.
- **Diagnostic results:** RPO = 0 by design. Results are in-memory
  with 30-min retention and vanish on any restart (documented
  behaviour, not a gap). Users re-run; nothing to restore.
- **Admin measurement archives (H2):** RPO = unbounded; permanent
  loss accepted unless copied off-host. Not on the critical path
  for service restoration.

### RTO (time to service restored)

**Unknown — never drilled, no timings in the tree for any phase.**
Honest decomposition of the unknowns, longest-pole first:

1. VPS provisioning time at Sakura (panel-dependent): unknown.
2. DNS TTL propagation after cutover: TTL value unknown (§1.1 P3);
   could dominate everything else.
3. Cold ACME issuance by Caddy (V7): unknown; first-issue latency
   and any rate limit unobserved.
4. Image build on a 2 GiB host (§3 step 6, on-host route): unknown;
   amd64 build under memory pressure may need swap headroom —
   untested.
5. Operator bootstrap phase (§3 Phase A): no script, no timing.

Planning assumption until a drill measures otherwise: **hours,
DNS-bound** — not minutes. Do not quote a tighter RTO externally.
The correct next action is a *non-destructive* drill: build the
new-host procedure on a throwaway VPS (or nested VM) without
touching production DNS, and record actuals for steps 1–14.

## 7. Untested steps — summary (complete list)

Every UNTESTED item above, collected so the drill cannot be
mistaken for verified end-to-end:

1. §1.1 P1/P3 — VPS provisioning; DNS control + unknown TTL.
2. §1.1 P2 / §3 step 2 — SSH hardening commands on a fresh host.
3. §1.2 — existence/recoverability of off-host secret backups
   (E1, E2, C1 Caddyfile).
4. §1.3 / §3 step 6 — obtaining an amd64 image (tarball transfer,
   on-host build, or cross-build); crawl4-equivalent reconstruction
   (digest will differ).
5. §3 step 1 — bare-host bootstrap (packages, swap) — no script.
6. §3 step 3 — transfer mechanics for staging (how files reached
   `$base` originally is undocumented).
7. §3 step 4 — credential re-issue path if `works-auth.env` is lost.
8. §3 step 5 — Docker daemon-limits install.
9. §3 steps 7–8 — fresh-host preconditions of the egress/replay
   installers (placeholder container; scripts assume an existing
   `securi-works-candidate`).
10. §3 step 10 — fresh-host container-create choreography (rename
    dance with no predecessor container).
11. §3 step 11 — Caddyfile restoration/rewrite; ACME cold issuance.
12. §3 step 12 / §4.2(2) — DNS cutover and DNS rollback.
13. §3 step 13 / §5 V10 — reboot persistence on the new host.
14. §3 step 14 / §4.2(4) — journald-limits apply; Caddy-limits
    drop-in (both DRAFT).
15. §4.2(1)(3) — fix-forward / second-host recovery with no rollback
    target.
16. §5 V5–V9 on the new host (old-host patterns only); V6 for
    crawl4 was preview-only even originally.
17. §6 — all RPO/RTO figures (unbounded/unknown until drilled).
18. §2 U2 / §3 step 10 — `securi-public-replay.conf` install to
    `/etc/systemd/system/securi-public.service.d/` + `daemon-reload`
    (now done by `install-public-replay.sh` in both branches;
    without it `securi-public` is unordered against
    `securi-replay`). Fresh-host effect UNTESTED.
19. §3 step 8 / §2 H2 — `/home/ubuntu/.local/share/securi/diagnostic.lock`
    before first `securi-replay` start (broker `lstat`s it and
    fails loud if absent; created when absent by the
    `install-public-replay.sh` preflight). Fresh-host effect
    UNTESTED.
20. Admin-tool provenance — `inspect-approved-tls.sh` and
    `capture-browser-fixture.mjs` (both in
    `poc/deploy/sakura/`) are operator-run tools, **not**
    installers: no install script invokes them.
    `inspect-approved-tls.sh` runs fixed testssl probes via
    `docker exec`/`docker create` against the approved host
    (and creates `diagnostic.lock` incidentally via
    `exec 9>`); `capture-browser-fixture.mjs` is piped on stdin
    **inside** the deployed diagnostic container
    (`docker exec … node --input-type=module`) to capture the
    approved-host fixture. Running either on the new host
    (image digests, container presence, lock) is UNTESTED.
21. §1.1 P4 — obtaining G3 production-change approval for every
    host-modifying step above (gate VERIFIED-FROM-SCRIPTS to
    exist; obtaining it and its scope/timing for a fresh-host
    restore are procedural and UNTESTED here).

## Sources

- `RESUME.md` — 現行状態 (crawl4 digest), さくらのVPSでの再起動・
  独立診断検証, 本番受け入れ照合, 追記 (healthz scope), 本番反映
  (crawl4 switch + rollback one-liner).
- `poc/deploy/sakura/install-public-egress.sh`,
  `install-public-replay.sh`, `install-guarded-startup.sh`,
  `securi-egress.service`, `securi-replay.service`,
  `securi-public.service`, `securi-public-replay.conf`,
  `securi-public-ready`, `check-replay-candidate.py`,
  `inspect-approved-tls.sh`, `capture-browser-fixture.mjs`
  (operator admin tools, not installers — §7 item 20),
  `egress.env.example`, `caddy-securi-limits.conf`,
  `docker-daemon-limits.json`, `install-journald-limits.sh`,
  `journald-securi-limits.conf`, `run-trivy-advisories.sh`.
- `poc/deploy/m1/guest-egress.sh`, `stage-release.sh`,
  `deploy-image.sh` (arm64 flow — the §1.3 blocker).
- `poc/deploy/cloud-run/Dockerfile.engine` / `Dockerfile.basic`,
  `poc/bin/stage-engine.mjs`, `poc/README.md` (さくらのVPS公開版の
  運用; /healthz contract; 30-min in-memory retention).


