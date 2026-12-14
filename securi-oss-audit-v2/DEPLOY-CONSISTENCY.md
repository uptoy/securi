# Deploy Consistency Audit — Securi (poc + web-check)

> **【履歴】** 本書は `securi-oss-audit-v2/` の時点記録（履歴コーパス）です。現行の主張は [docs/INDEX.md](../docs/INDEX.md) の正本で確認してください。承認状態は [APPROVAL-REGISTRY](../docs/operations/APPROVAL-REGISTRY.md)、インフラの数値は [INFRASTRUCTURE](../docs/operations/INFRASTRUCTURE.md) が正本です。本文の数値や主張は、記録された時点のものとして読んでください。

Read-only audit. No files edited, no builds run. All line references are to the
working tree at audit time.

## Scope and inventory

| File | Role |
| --- | --- |
| `poc/deploy/cloud-run/Dockerfile.basic` | Basic-auth Cloud Run image (`base`/`feeds`/`full`/`default`) |
| `poc/deploy/cloud-run/Dockerfile.engine` | Shared web+CLI engine image with Unbound DNSSEC sidecar |
| `poc/deploy/cloud-run/Dockerfile` | Sibling IAP variant (checked for contrast) |
| `poc/deploy/cloud-run/Dockerfile.dnssec` | DNSSEC add-on over a prebuilt base |
| `poc/deploy/cloud-run/Dockerfile.tls-fixture`, `Dockerfile.trivy-config` | One-shot/mini services |
| `poc/deploy/cloud-run/browser-replay/Dockerfile`, `crypto-tools/Dockerfile*`, `retire-tools/Dockerfile*` | Isolated job images |
| `poc/deploy/sakura/securi-public.service`, `securi-egress.service`, `securi-replay.service` | systemd units (VPS) |
| `poc/deploy/sakura/install-public-egress.sh`, `install-public-replay.sh`, `securi-public-ready` | Container creation + readiness probe (VPS) |
| `poc/deploy/com.aigentace.portfolio.plist.example` | launchd template (M1 Mac) |
| `poc/deploy/m1/*.sh` | Image build/deploy helpers (M1) |
| `web-check/Dockerfile`, `web-check/docker-compose.yml` | Upstream Web-Check server image + compose |

No compose file exists under `poc/deploy/`. No compose/systemd file exists at
the repo root. `http-observatory/docker-compose.yml` and third-party images
under `tools/` are separate subsystems and are excluded except where noted.

## App listen contract (source of truth)

Portfolio app (`poc/bin/portfolio.mjs`):

- `poc/bin/portfolio.mjs:322` — host is `0.0.0.0` when `PORTFOLIO_RUNTIME=cloud-run`, else `127.0.0.1`.
- `poc/bin/portfolio.mjs:323` — port is `env.PORT` in cloud-run mode, else `env.PORTFOLIO_PORT ?? '8787'`.
- `poc/bin/portfolio.mjs:324-326` — port must be an integer in 1..65535 or startup throws.
- `poc/bin/portfolio.mjs:345` — `server.listen(port, host, ...)`.

Web-Check server (`web-check/server.js`):

- `web-check/server.js:36` — `const port = process.env.PORT || 3000`.
- `web-check/server.js:265` — `const host = process.env.WEB_CHECK_BIND || '127.0.0.1'`.
- `web-check/server.js:57` — `GET /healthz` route exists and reports `ready`.

Web-Check bridge client (`poc/src/web-check-bridge.mjs`, used by portfolio):

- `poc/src/web-check-bridge.mjs:22` — default base URL `http://127.0.0.1:3001` (loopback port **3001**).
- `poc/src/web-check-bridge.mjs:110-113` — non-loopback base URLs are rejected with `TypeError`.
- `poc/bin/portfolio.mjs:280-282` — bridge enabled only by `PORTFOLIO_WEB_CHECK === '1'`; URL override is `PORTFOLIO_WEB_CHECK_BASE_URL`.

Unbound sidecar (engine/dnssec images):

- `poc/deploy/cloud-run/unbound-portfolio.conf:2-3` — `interface: 127.0.0.1`, `port: 15353`.
- `poc/deploy/cloud-run/start-dnssec.mjs:9-10` — probe targets `127.0.0.1:15353`; `start-dnssec.mjs:102` then spawns `portfolio.mjs` with inherited env (so `PORT` passes through).

## Mismatch register

| # | Severity | Mismatch | Evidence |
| --- | --- | --- | --- |
| M1 | High | Sakura publish targets container port 8080, but no in-repo file sets `PORT=8080`; startup depends on out-of-repo `works-auth.env` | `poc/deploy/sakura/install-public-egress.sh:38`, `poc/deploy/sakura/install-public-replay.sh:67` publish `:8080`; neither image sets `PORT` (`Dockerfile.basic:3-6`, `Dockerfile.engine:36-42`); cloud-run mode requires `env.PORT` (`portfolio.mjs:323`) |
| M2 | Medium | Web-Check port drift: bridge defaults to 3001, server defaults to 3000 | `poc/src/web-check-bridge.mjs:22` vs `web-check/server.js:36`; server image exposes 3000 (`web-check/Dockerfile:59`) |
| M3 | Medium | `PORTFOLIO_WEB_CHECK` is never set by any deploy file, and no Web-Check sidecar exists in poc deploy; enabling it by env alone always fails soft to "unverified" | App gate `poc/bin/portfolio.mjs:280-282`; no occurrence in `poc/deploy/**`; bridge code is shipped (`Dockerfile.basic:9`) but no server process is deployed with it |
| M4 | Medium | Web-Check image runs as root (no `USER`), unlike every poc image; compose adds no `user:` override | `web-check/Dockerfile` has no `USER` directive; compose `web-check/docker-compose.yml:3-10` has no user; contrast `Dockerfile.basic:14`, `Dockerfile.engine:43` |
| M5 | Medium | Web-Check compose has no memory limit, unlike the uniform 512m discipline elsewhere | `web-check/docker-compose.yml:8-10` (env+restart only); contrast `install-public-egress.sh:38`, `securi-replay.service:31` |
| M6 | Low–Medium | Portfolio images have no `HEALTHCHECK` and the app has no `/healthz`; Sakura readiness instead probes the auth-gated `/report.pdf` for HTTP 401 | No `HEALTHCHECK` in `Dockerfile.basic`/`Dockerfile.engine`; no health route in `portfolio.mjs` (routes at `:191-192`); probe at `poc/deploy/sakura/securi-public-ready:4` |
| M7 | Low | Portfolio images have no `EXPOSE`; container port 8080 exists only by convention (Cloud Run injects `PORT`, Sakura hardcodes 8080) | Absent in `Dockerfile.basic`, `Dockerfile.engine`, `Dockerfile`; contrast `web-check/Dockerfile:59` (`EXPOSE 3000`) |
| M8 | Low | `securi-public.service` `MemoryMax=512M` does not bound the container it starts; the real bound is `--memory 512m` at `docker create` time | `poc/deploy/sakura/securi-public.service:13` runs `docker start --attach` (container stays in the docker daemon cgroup); `:18` sets `MemoryMax`; create-time limit at `install-public-egress.sh:38` |
| M9 | Low | Startup error always says `PORTFOLIO_PORT` even when the failing value is cloud-run `PORT` | `poc/bin/portfolio.mjs:323-325` |
| M10 | Low | Web-Check compose hardcodes `3000:3000` with no `PORT` env; overriding `PORT` on the server silently breaks the mapping (image `EXPOSE` is documented metadata-only) | `web-check/docker-compose.yml:7`; `web-check/Dockerfile:58-59`; server reads `PORT` at `web-check/server.js:36` |

## 1. Exposed ports vs app listen env (`PORT`)

- `Dockerfile.basic`: no `EXPOSE`. Sets `PORTFOLIO_RUNTIME=cloud-run`
  (`Dockerfile.basic:3`), so the app listens on `0.0.0.0:$PORT`
  (`portfolio.mjs:322-323`). On Cloud Run this is correct — the platform
  injects `PORT` (default 8080) and ignores `EXPOSE`. The gap is only for
  local Docker use, where the operator must know to pass `PORT=8080`
  manually (`poc/deploy/cloud-run/README.md:116` documents exactly this).
- `Dockerfile.engine`: same posture. No `EXPOSE`; `PORTFOLIO_RUNTIME=cloud-run`
  at `Dockerfile.engine:36`; entry is `start-dnssec.mjs` (`:44`) which spawns
  the app with inherited env (`start-dnssec.mjs:102`). Unbound's 15353 is
  loopback-only inside the container and correctly neither exposed nor
  published.
- `Dockerfile` (IAP sibling): same, no `EXPOSE`, `USER node` at `:10`.
- Web-Check: `EXPOSE 3000` (`web-check/Dockerfile:59`) with the comment
  "Metadata only, so it can't follow PORT" (`:58`). Correct as documentation
  of the default; stale the moment `PORT` is overridden (see M10).
- Sakura (M1): both install scripts publish container port 8080
  (`install-public-egress.sh:38` → `127.0.0.1:18789:8080`;
  `install-public-replay.sh:67` → `127.0.0.1:$port:8080`, called with 18789
  and preview 18790 at `:74`,`:100`). No in-repo env sets `PORT=8080`: the
  `--env-file "$base/works-auth.env"` (`install-public-egress.sh:40`,
  `install-public-replay.sh:72`) lives on the VPS, not in the repo. If that
  file lacks `PORT=8080`, `Number(undefined)` is `NaN` and startup throws
  (`portfolio.mjs:323-325`) — the container exits before serving. This
  dependency is unverifiable from the repo.
- M1 plist: consistent. `PORTFOLIO_PORT=8787` (`plist.example:16-17`) matches
  the non-cloud-run default and loopback bind (`portfolio.mjs:322-323`);
  `poc/deploy/README.md:3,16` documents `127.0.0.1:8787`.
- M1 preview (`poc/deploy/m1/keep-preview-running.sh`): only `docker start`s
  a pre-existing `securi-m1-preview` container; its publish/config is created
  outside the repo and cannot be audited here.

## 2. `WEB_CHECK_BIND` usage

- Server default is loopback: `process.env.WEB_CHECK_BIND || '127.0.0.1'`
  (`web-check/server.js:265`, rationale comment at `:264`).
- Docker image defaults to all interfaces: `ENV WEB_CHECK_BIND=0.0.0.0`
  (`web-check/Dockerfile:67`). Intentional: required for port publishing to
  work inside a container.
- Compose repeats it: `WEB_CHECK_BIND=0.0.0.0` (`web-check/docker-compose.yml:9`).
  Redundant with the image ENV but harmless and explicit.
- Poc images never set `WEB_CHECK_BIND` — correctly, since they contain no
  Web-Check server. No other deploy file sets it. Verdict: consistent.

## 3. `PORTFOLIO_WEB_CHECK` env wiring

- App side (opt-in, fail-soft): `inspectWebCheck`, `webCheckFetchJson` and
  `webCheckBaseUrl` are wired only when `PORTFOLIO_WEB_CHECK === '1'`
  (`poc/bin/portfolio.mjs:280-282`). Default URL is the bridge default
  `http://127.0.0.1:3001` (`web-check-bridge.mjs:22`); override via
  `PORTFOLIO_WEB_CHECK_BASE_URL`; non-loopback values fail startup through
  bridge validation (`web-check-bridge.mjs:110-113`).
- Deploy side: **no file under `poc/deploy/` sets `PORTFOLIO_WEB_CHECK` or
  `PORTFOLIO_WEB_CHECK_BASE_URL`**, and no compose/systemd unit defines a
  Web-Check sidecar for the portfolio container. `Dockerfile.basic:9` copies
  `web-check-bridge.mjs` + `web-check-adapter.mjs` into the image, and the
  engine image gets the same closure via staging, but nothing runs the server.
- Port drift (M2): even if an operator enables `PORTFOLIO_WEB_CHECK=1` and
  runs the Web-Check image with defaults, the server listens on 3000
  (`web-check/server.js:36`, `web-check/Dockerfile:59`,
  `web-check/docker-compose.yml:7`) while the bridge dials 3001. The operator
  must additionally set `PORT=3001` on the server or
  `PORTFOLIO_WEB_CHECK_BASE_URL=http://127.0.0.1:3000` on the app — neither is
  documented in any deploy file.
- Note the asymmetry: `WEB_CHECK_BIND=0.0.0.0` in the server image does not
  help the bridge, which only accepts loopback URLs. In a single-container
  Cloud Run deployment (`Dockerfile.basic`/`Dockerfile.engine`) there is no
  second process at all, so every bridge check returns "unverified" by
  design (bridge header, `web-check-bridge.mjs:8-9`). If the feature is
  intended as local-only, the deploy absence is intentional — but then
  shipping the bridge code into Cloud Run images is dead weight, and the
  3000/3001 default drift remains a trap for the local case.

## 4. Healthcheck paths

- Web-Check: consistent. `HEALTHCHECK ... CMD ["node", "healthcheck.js"]`
  (`web-check/Dockerfile:76-77`); `web-check/healthcheck.js:5` fetches
  `http://127.0.0.1:${PORT || 3000}/healthz` and requires `ready` — correctly
  following `PORT` (unlike `EXPOSE`). The route exists at
  `web-check/server.js:57`. Compose inherits the image healthcheck.
- Portfolio images: no `HEALTHCHECK` in `Dockerfile.basic`,
  `Dockerfile.engine`, `Dockerfile`, or `Dockerfile.dnssec`, and the app
  exposes no health route (only `/`, `/report.html`, `/report.pdf` and the
  audit API; `poc/bin/portfolio.mjs:191-192,222`). On Cloud Run the platform
  HTTP-probes `$PORT`, so this is acceptable there; for local Docker the only
  signal is manual curl (README `poc/deploy/cloud-run/README.md:116`).
- Sakura readiness (M6): `securi-public-ready:4` polls
  `http://127.0.0.1:18789/report.pdf` and passes only on HTTP 401
  (unauthenticated ⇒ app up, auth active). Same pattern in
  `install-public-egress.sh:42-46`. It works, but couples liveness to auth
  configuration: a broken-auth 401 passes, and a healthy 200 (auth disabled)
  never becomes ready. It is wired as `ExecStartPost`
  (`securi-public.service:14`).
- systemd/launchd otherwise have no HTTP health probe (launchd relies on
  `KeepAlive`, `plist.example:29-30`; replay broker readiness is checked once
  at install time via socket stat, `install-public-replay.sh:45-48`).

## 5. Memory limits

Dockerfiles cannot set limits; limits live at run/deploy time.

- Cloud Run sizing is documented as 1 vCPU / 512Mi for the portfolio service
  (`poc/deploy/cloud-run/README.md:15`) and the engine image explicitly
  shares that envelope between Node and Unbound (`README.md:128`); local
  pre-flight uses `--memory=512m --cpus=1` (`README.md:140`). Consistent.
- Sakura containers: `--memory 512m --memory-swap 512m --cpus 1`
  (`install-public-egress.sh:38`, `install-public-replay.sh:67-68`); replay
  worker containers likewise (`replay-broker.mjs:194`, constant at `:24`).
  Uniform 512m.
- systemd: `MemoryMax=512M` + `CPUQuota=100%` on all three units
  (`securi-egress.service:13-14`, `securi-public.service:18-19`,
  `securi-replay.service:31-32`). Only `securi-replay.service` runs the
  broker directly, so only there is `MemoryMax` an effective bound on the
  workload. On `securi-public.service` the unit merely attaches to a
  daemon-owned container (M8); on `securi-egress.service` it bounds an
  iptables oneshot. Values match, semantics mislead.
- Web-Check compose: no `mem_limit`/`deploy.resources` at all
  (`web-check/docker-compose.yml:8-10`) — a Chromium-backed server is the one
  workload with no ceiling (M5).
- Plist: no memory limit (launchd has none); nothing to reconcile.

## 6. `USER` directive

- Poc images all drop privileges: `Dockerfile.basic:14` (`USER node`, final
  `default` stage inherits it), `Dockerfile.engine:43`, `Dockerfile:10`,
  `Dockerfile.dnssec:15` (after build-time `USER root` at `:4`),
  `Dockerfile.tls-fixture:8`, `crypto-tools/Dockerfile:20`,
  `retire-tools/Dockerfile:24` — all `node`. Trivy targets use numeric
  `65532:65532` (`Dockerfile.trivy-config:17,27,37`); browser-replay uses
  `1001:1001` (`browser-replay/Dockerfile:9,25`). Consistent discipline.
- Web-Check image: **no `USER` directive anywhere** in
  `web-check/Dockerfile` — the server (which binds the unprivileged port
  3000, so root is unnecessary) runs as root (M4). Compose does not override.
- systemd: `securi-replay.service:8-9` sets `User=ubuntu`/`Group=ubuntu`
  (effective). `securi-public.service` and `securi-egress.service` set no
  `User=` and run as root — required for `docker start` and iptables
  `ExecStartPre` rules (`securi-public.service:10-12`); acceptable but worth
  recording.
- Plist: `UserName` is a dedicated non-admin placeholder
  (`plist.example:7-8`), matching `poc/deploy/README.md:7`. Good.
- Engine note: build stage runs as root for `apt-get` (`Dockerfile.engine:4-12`)
  and only the final `USER node` (`:43`) applies at runtime; Unbound then runs
  as the `node` user with `username: ""` and `chroot: ""`
  (`unbound-portfolio.conf:6-7`) on loopback port 15353 — no privilege needed.

## Verified consistent (no action)

- Cloud-run vs local port split in the app (`PORT` vs `PORTFOLIO_PORT`,
  `0.0.0.0` vs `127.0.0.1`) matches every entry point that sets it:
  Cloud Run images set only `PORTFOLIO_RUNTIME=cloud-run` and inherit
  platform `PORT`; the plist sets `PORTFOLIO_PORT=8787` for the loopback
  mode; README local test passes `PORT=8080` (`README.md:116`).
- `WEB_CHECK_BIND=0.0.0.0` in image + compose vs loopback default in code —
  intentional and documented in both places.
- `healthcheck.js` follows `PORT` and the `/healthz` route exists with a
  `ready` flag; probe and route agree.
- Unbound `127.0.0.1:15353` agrees between config
  (`unbound-portfolio.conf:2-3`), launcher probe (`start-dnssec.mjs:9-10,74-85`)
  and is never published.
- 512m memory values agree across Sakura create flags, systemd units, replay
  broker constant, and Cloud Run docs — modulo M8's semantics caveat.
- Every poc Dockerfile ends with a non-root `USER`; only the upstream
  Web-Check image does not.

## Unverifiable from the repo

- Contents of `$base/works-auth.env` on the Sakura VPS (must contain
  `PORT=8080` and `PORTFOLIO_BASIC_CREDENTIALS` for M1's publish to work).
- Creation config of the M1 `securi-m1-preview` container and the Caddy
  upstreams pointing at `127.0.0.1:18789`.
- Whether any operator-run Web-Check instance actually listens on 3001
  (bridge default) vs 3000 (server default) — no deploy file in this repo
  creates one for the portfolio app.

## Status update — 2026-12-13

Re-checked against the working tree on 2026-12-13. `FIXED-IN-TREE` means the
fix is present in repo files; `PENDING` means a ticketed rebuild,
verification, or adoption step remains. Line references below are current.

| Item | Status | Evidence / pointer |
| --- | --- | --- |
| M1 — Sakura `PORT=8080` | FIXED-IN-TREE (basic/engine); IAP verification PENDING | `ENV PORT=8080` at `Dockerfile.basic:7`, `Dockerfile.engine:40` (Cloud Run still overrides via its injected `PORT`); the IAP sibling carries the same `ENV PORT=8080` in-tree (`Dockerfile:6`), with ticket W3-215 still open |
| M2 — Web-Check port drift | FIXED-IN-TREE | Bridge default is now `http://127.0.0.1:3000` (`poc/src/web-check-bridge.mjs:22`), matching the server default (`web-check/server.js:36`); was 3001 |
| M3 — `PORTFOLIO_WEB_CHECK` unwired | FIXED-IN-TREE (explicit default-off, 8 deploy files) | `PORTFOLIO_WEB_CHECK=0` with empty `PORTFOLIO_WEB_CHECK_BASE_URL` in `Dockerfile.basic:12-13`, `Dockerfile.engine:48-49`, `Dockerfile:11-12`, `Dockerfile.dnssec:19-20`, `install-public-egress.sh` (`poc/deploy/sakura/install-public-egress.sh:43-44`), `install-public-replay.sh:75-76`, `com.aigentace.portfolio.plist.example:29-32`, and documented at `securi-public.service:12` (`poc/deploy/sakura/securi-public.service`). The feature stays opt-in only (`PORTFOLIO_WEB_CHECK=1` plus a loopback base URL); no Web-Check sidecar is deployed |
| M4/M5 — Web-Check runs as root, no memory limit | FIXED-IN-TREE; image rebuild PENDING (W3-208) | `USER node` added (`web-check/Dockerfile:82`); compose is now loopback-bound by default (`web-check/docker-compose.yml:9`) with `mem_limit: 512m` (`:10`). Compose still pulls the upstream `lissy93/web-check` image (`:5`), so the `USER` change takes effect only after the rebuild/fork tracked as W3-208 |
| M6 — no `/healthz`, no `HEALTHCHECK` | FIXED-IN-TREE (app + basic/engine) | Unauthenticated `GET`/`HEAD /healthz` answering `ok`, handled before the authenticator (`poc/bin/portfolio.mjs:202`); `HEALTHCHECK` present on both portfolio images (`Dockerfile.basic:24-25`, `Dockerfile.engine:53-54`). Not yet adopted everywhere: Sakura `securi-public-ready` still polls `/report.pdf` for 401, and the IAP/dnssec images have no `HEALTHCHECK` |
| M9 — startup error always names `PORTFOLIO_PORT` | FIXED-IN-TREE | The error is now mode-aware: it names `PORT` in cloud-run mode and `PORTFOLIO_PORT` otherwise (`poc/bin/portfolio.mjs:339`) |
| Log rotation | FIXED-IN-TREE (W3-211 / W3-222) | Compose `logging` json-file at `10m` x `3` (`web-check/docker-compose.yml:14-18`); Sakura `--log-driver json-file --log-opt max-size=10m --log-opt max-file=3` (`install-public-egress.sh:40`, `install-public-replay.sh:70`, `replay-broker.mjs:195` in `poc/deploy/sakura/`) |
| systemd stop timeouts | FIXED-IN-TREE, verified (W3-212 / W3-224) | `TimeoutStopSec=30s` in `securi-egress.service:15`, `securi-public.service:23`, and `securi-replay.service:21` (all under `poc/deploy/sakura/`) |

M7 (`EXPOSE` on the portfolio images), M8 (unit-vs-container `MemoryMax`
semantics), and M10 (compose container-port mapping vs a `PORT` override)
are unchanged by this batch and remain as audited above.

## Status update — 2026-12-13 (appended verification)

Appended 2026-12-13; earlier sections above are unchanged. This section
records verification results only and does not claim deploy-ready.

- HEALTHCHECK verified healthy on staged7 engine + rebuild7 basic:
  containers transitioned starting → healthy in ~10-11s under Colima
  (`securi` profile, loopback smokes). Unauthenticated `GET /healthz`
  returned 200 `ok`; authenticated `/report.html` returned 200.
  Smoke containers were removed after verification.
- Quiet test suite: PASS 1571/1572 pre-regexfix. Rerun2 tracked as
  W3-292 (pending).
- Regex DoS fixed (W3-269).
- Revocation integration passes with env verifier (W3-273).
- Pending: staged7 staleness check (W3-295). Do not claim deploy-ready
  while W3-292 and W3-295 remain pending.

## Status update — 2026-12-13 (W3-297)

Appended 2026-12-13; earlier sections above are unchanged.

- W3-297 `/healthz` security review: PASS.
- Unauthenticated `GET`/`HEAD /healthz` returns 200 with body `ok`
  exactly; other methods return 405 with an `Allow` header.
- A lowercase method returns 400.
- 16 path variants fail closed with 401/404; no variant reaches the
  health handler by alias, suffix, or normalization.
- No `Server`, version, or environment information leaks in responses.
- Matching is exact on the raw request target
  (`poc/bin/portfolio.mjs:202`); no prefix, case folding, or path
  normalization is applied before the match.
- Identical fixed-loopback probes are present in the IAP, basic, and
  engine Dockerfiles; the probe target does not follow a variable port.
- Live probe verified: exit 0 against the correct port and exit 1
  against a wrong port.
- Info-only: `PORT` is validated to 1-65535 at startup.
- Info-only: basic-mode gated routes return 401 with a Basic challenge,
  disclosing that mode by design; `/healthz` is unaffected.
