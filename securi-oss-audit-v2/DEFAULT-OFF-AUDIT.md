# Default-Off Audit — PORTFOLIO_WEB_CHECK, offline CRL, crawl, TLS reference, replay socket

Read-only audit, 2026-12-13. No environment was changed and no source file was
edited. Local facts below were verified on this host during the audit
(`docker images`, image-content inspection of the staged basic/engine images,
file listings, and a SHA-256 read of the staged verifier binary). Production
VPS state is **not** in this tree; anything about the live host is marked
`UNKNOWN` and must be confirmed on the host before acting.

Scope: five default-off features —
(1) `PORTFOLIO_WEB_CHECK` bridge (`web-check-bridge` / `web-check-adapter`),
(2) offline CRL revocation (`modes.mjs` `offlineRevocation` + pinned verifier),
(3) `PORTFOLIO_AUDIT_CRAWL`,
(4) TLS reference env (`PORTFOLIO_AUDIT_TLS_REFERENCE` + `..._SHA256`),
(5) replay socket (`PORTFOLIO_REPLAY_SOCKET`).
For each: current default, safety (SSRF / loopback / permission), license,
2GB-VPS resource cost, what blocks enabling, and a concrete enable path.

## 0. Summary table

| # | Feature | Default today | Code in staged images? | Runtime cost on 2GB VPS | Hard blocker |
|---|---|---|---|---|---|
| 1 | Web-Check bridge | OFF (`=0` in every image/installer) | Yes — bridge+adapter in basic allowlist | Sidecar: 512m cap, 2.14GB virtual disk | **No amd64 sidecar image** (SIGILL under QEMU on this M1); no sidecar wired in any deploy |
| 2 | Offline CRL (`modes.mjs`) | OFF and unreachable (no caller passes a manifest) | **No** — `modes.mjs`, `web-revocation.mjs`, `revocation-process.mjs` all excluded | Trivial (≤8MiB evidence, one ≤15s subprocess) | **Verifier binary absent** (`/usr/local/bin/verify-crl-offline` missing); approval (m) pending; production wiring is a separate project |
| 3 | Audit crawl | OFF (env unset everywhere) | Yes — `web-crawl.mjs` in basic allowlist | In-app only; ≤10 pages, ≤90s budget | None technical; VPS production switch needs approval (b) |
| 4 | TLS reference | OFF in base images (env unset, no data file) | Yes — `tls-reference.mjs`; **no** `tls-reference.json` in staged `/app/data` | Negligible CPU/RAM; weekly evidence-regeneration toil (7-day validity) | Fresh pinned evidence file + SHA-256 pair; host hard-coded to `aigent-ace.com` |
| 5 | Replay socket | OFF in code/base images; **ON by design** in the Sakura replay installer | Client code yes (`web-passive.mjs`); broker+worker are host-side, not in app image | Worker cap 512m (observed peak ≤ ~314MiB); image 3.35GB virtual disk | Needs broker service + pinned worker image + socket mount; impossible on Cloud Run (no Docker socket) |

Recommendation order (value ÷ risk ÷ cost): **crawl → TLS reference →
replay (already on in the Sakura path) → Web-Check (blocked on amd64 image) →
offline CRL in the web audit (a project, not a flag)**. Offline CRL in the
local `diagnose` CLI is cheap once approval (m) installs the verifier, but it
does not reach the production web-audit path (see §2).

Cross-cutting host arithmetic: diagnostics are serial (shared diagnostic
lock / lease), so per-container peaks do not overlap in time. Tree caps are
app 512m, replay worker 512m, Web-Check sidecar 512m — enabling everything at
once puts 1.5GiB of container caps under a 2GB-class host plus OS, Docker,
Caddy, egress and the replay broker. That fits only because observed peaks
sit well below caps; it is not a sum-of-caps guarantee. See
[VPS-RESOURCES.md](/Users/m1/Desktop/securi/securi-oss-audit-v2/VPS-RESOURCES.md)
§1.3/§5.

## 1. PORTFOLIO_WEB_CHECK bridge (`web-check-bridge` / `web-check-adapter`)

### 1.1 Current default: OFF, explicitly, everywhere

- Code: `inspectWebCheck` is true only for the exact string `1`;
  `webCheckFetchJson` and `webCheckBaseUrl` are passed to the audit only in
  that case — the base-URL env var alone enables nothing
  ([portfolio.mjs](/Users/m1/Desktop/securi/poc/bin/portfolio.mjs:289)).
  Pinned by test: "Web-Check stays off unless `PORTFOLIO_WEB_CHECK=1` and the
  base URL env alone enables nothing"
  ([portfolio.test.mjs](/Users/m1/Desktop/securi/poc/test/portfolio.test.mjs:521)).
- Images: `PORTFOLIO_WEB_CHECK=0` and empty `PORTFOLIO_WEB_CHECK_BASE_URL`
  are baked into `Dockerfile`, `Dockerfile.basic`, `Dockerfile.engine` and
  `Dockerfile.dnssec` (DEPLOY-CONSISTENCY item M3), and both Sakura installers
  pass `-e PORTFOLIO_WEB_CHECK=0` explicitly
  ([install-public-replay.sh](/Users/m1/Desktop/securi/poc/deploy/sakura/install-public-replay.sh:75),
  [install-public-egress.sh](/Users/m1/Desktop/securi/poc/deploy/sakura/install-public-egress.sh:43)).
- The bridge and adapter **are** in the basic/engine allowlists
  (`web-check-bridge.mjs`, `web-check-adapter.mjs` in the
  [Dockerfile.basic](/Users/m1/Desktop/securi/poc/deploy/cloud-run/Dockerfile.basic:16)
  COPY list; verified present in `securi-engine:staged9-20261213-amd64` and
  `securi-poc-basic:rebuild10-20261213-amd64`). Enabling therefore needs **no
  app-image rebuild** — it needs a running sidecar plus the env flip.
- Audit-side gating: `createWebAudit` defaults `inspectWebCheck = false`
  ([web-audit.mjs](/Users/m1/Desktop/securi/poc/src/web-audit.mjs:221));
  `webCheckBudgetForMode` returns zero handlers outside the detailed tier —
  public detailed = 7 handlers (3s/check, 15s deadline), own-host detailed =
  all 13 handlers (8s/check, 30s deadline)
  ([web-audit.mjs](/Users/m1/Desktop/securi/poc/src/web-audit.mjs:86)).
  Adapter rows are `scoreable: false`, so Web-Check results can never move
  the score ([web-check-adapter.mts](/Users/m1/Desktop/securi/poc/src/web-check-adapter.mts:157));
  stage failures synthesize per-handler `unconfirmed` rows instead of
  shrinking the denominator ([web-audit.mjs](/Users/m1/Desktop/securi/poc/src/web-audit.mjs:408)).

### 1.2 Safety (SSRF / loopback / permission)

- Loopback is enforced in code, not by convention: `normalizeBaseUrl`
  accepts only `http:`/`https:`, rejects credentials in the URL, and requires
  the host to be exactly `127.0.0.1`, `localhost` or `::1`
  ([web-check-bridge.mts](/Users/m1/Desktop/securi/poc/src/web-check-bridge.mts:143)).
  A non-loopback base URL fails startup (bridge construction is validated
  once in `createWebAudit`, [web-audit.mjs](/Users/m1/Desktop/securi/poc/src/web-audit.mjs:246)),
  never silently degrades.
- Only the 13 allowlisted A-grade passive handlers exist in the bridge
  ([web-check-bridge.mts](/Users/m1/Desktop/securi/poc/src/web-check-bridge.mts:31));
  the aggregate `GET /api` endpoint is never called; each check is one
  sequential request with the bridge's own timeout/abort race. Unknown
  handlers and empty targets are `TypeError` before any fetch.
- The production fetch is credential-free:
  `fetch(url, { credentials: 'omit', Accept: application/json })`, non-2xx
  throws and becomes an `unverified` row
  ([portfolio.mjs](/Users/m1/Desktop/securi/poc/bin/portfolio.mjs:254)).
- The target string sent to the sidecar is the audit target, which has
  already passed `validatePassiveTarget` against the host allowlist, and
  detailed mode for non-own hosts is rejected before the bridge stage
  ([web-audit.mjs](/Users/m1/Desktop/securi/poc/src/web-audit.mjs:260)).
  Residual SSRF surface sits in the **sidecar**, not the bridge: Web-Check
  itself fetches the target URL and resolves DNS. If the sidecar is ever
  bound beyond loopback on the host, it becomes an open fetching proxy. The
  in-tree compose binds `127.0.0.1:3000` by default and only widens via an
  explicit `WEB_CHECK_PORT_BIND` override
  ([web-check/docker-compose.yml](/Users/m1/Desktop/securi/web-check/docker-compose.yml:10));
  inside the container `WEB_CHECK_BIND=0.0.0.0` with the comment "container
  netns is the boundary" ([web-check/Dockerfile](/Users/m1/Desktop/securi/web-check/Dockerfile)).
  Keep the host bind loopback-only; that bind is the whole control.
- Failure mode is fail-closed for findings: `skipped` / `error` /
  bot-check-shaped / timed-out / malformed payloads map to `unverified`,
  never to pass (bridge header, [web-check-bridge.mts](/Users/m1/Desktop/securi/poc/src/web-check-bridge.mts:8)).
  One nuance: with the sidecar absent but the env on, every detailed run
  still pays the stage (connection-refused is fast, but a hung sidecar costs
  up to the 15s/30s deadline race) and emits `unconfirmed` rows.

### 1.3 License

Web-Check 2.4.7 is MIT (`web-check/LICENSE`, Copyright (c) 2023 Alicia Sykes;
`web-check/package.json` version 2.4.7) — record in
[LICENSE-AUDIT.md](/Users/m1/Desktop/securi/securi-oss-audit-v2/LICENSE-AUDIT.md)
row 12. The MIT grant covers the code; it does not settle third-party data
terms. Several upstream features need API keys (PageSpeed, Safe Browsing,
Shodan, Cloudmersive, Tranco, CertSpotter) — none of those handlers are in
the bridge allowlist. The one allowed handler to scrutinize before Tier-2
enablement is `breaches-local-filter`: the bridge calls `/api/breaches` and
re-filters the returned corpus to the target domain locally
([web-check-bridge.mts](/Users/m1/Desktop/securi/poc/src/web-check-bridge.mts:12)),
so the sidecar's breach-data source and its terms must be confirmed in
`web-check/api/breaches.js` as part of enablement. The Tier-1 public handler
set excludes breaches, so Tier-1 enablement does not carry that question.

### 1.4 Resource cost on a 2GB VPS

- Disk: the only Web-Check image on this host is
  `securi-web-check:bindfix2-20261213` — **arm64**, 2.14GB virtual size
  (538,457,840 bytes content size). The image is large because the final
  stage installs system Chromium (which the 13 allowed handlers do not
  need, but the Stock image carries anyway). On the recorded host sample
  (84 GiB free) disk is not the constraint.
- Memory: compose sets `mem_limit: 512m`
  ([web-check/docker-compose.yml](/Users/m1/Desktop/securi/web-check/docker-compose.yml:11)).
  Idle/active RSS of the sidecar on the VPS is `UNKNOWN` (never measured
  there). The app container already runs a 512m cap; adding a 512m sidecar
  (plus the 512m replay worker when replay is on) leaves host headroom
  dependent on serial execution, per §0.
- CPU/latency: checks run one at a time per audit (bridge `fetchChecks`
  loop), each capped at 3s/8s with a 15s/30s stage deadline. No parallel
  fan-out. The Astro build cost is a build-time problem only (below), not
  runtime.

### 1.5 What blocks enabling

1. **No amd64 image exists.** `bindfix2` is arm64-only (verified by image
   inspection); the Sakura VPS is amd64, so this image cannot run there.
   The amd64 build is blocked on this M1 host: `web-check/Dockerfile`
   executes amd64 code during build (`yarn install`, `astro check/build`,
   a node import smoke), and under the guest's QEMU 7.0 user-mode binfmt
   (`qemu64` CPU model, no AVX2/BMI/FMA) the native prebuilt binaries in
   the toolchain (esbuild, Rollup, sharp) raise **SIGILL** — the basic/
   engine amd64 images build fine only because they are pure `COPY`
   assemblies that never execute amd64 code. Rosetta translation files are
   present on this host but Rosetta is **not functional** (`arch -x86_64`
   fails; `rosetta: false` in the Colima profile). Full analysis:
   [WEBCHECK-WIRING.md §12](/Users/m1/Desktop/securi/securi-oss-audit-v2/WEBCHECK-WIRING.md:857).
   The exact faulting binary is inferred, not captured in a log artifact.
2. **No deploy path runs the sidecar.** Basic/engine images are
   single-container ("No Web-Check sidecar runs in this single-container
   image" — [Dockerfile.basic](/Users/m1/Desktop/securi/poc/deploy/cloud-run/Dockerfile.basic:8));
   Cloud Run cannot add a loopback sidecar to the current single-container
   service shape, and pointing the base URL at the app itself only yields
   `unconfirmed` rows.
3. **Approvals:** a production reflection needs approval (b) (G0→G3) per
   [APPROVALS-PENDING.md](/Users/m1/Desktop/securi/securi-oss-audit-v2/APPROVALS-PENDING.md);
   §12.4 path 1 (build on a native amd64 host/CI) needs its own approval.
   Rebuilding on the production VPS itself is explicitly not recommended
   (heavy yarn/Astro steps on a 512m/1-CPU box).

### 1.6 Concrete enable path (when unblocked)

1. Build `securi-web-check` for `linux/amd64` on a **native amd64 host or
   CI** (`--platform linux/amd64`; upstream `.github/workflows/docker.yml`
   already builds both arches on native runners, "no QEMU"). Securi has no
   root workflows today — a new workflow or a one-off native build each
   need approval. Verify arch + `/healthz` on amd64, then load the image
   onto the VPS. (Fallback: install Rosetta + recreate the Colima VM with
   a preservation plan, gate on esbuild/Rollup native-binary probes — path
   2 in WEBCHECK-WIRING §12.4, unverified end-to-end.)
2. Run the sidecar loopback-only with limits mirroring the house style,
   e.g. compose as in-tree but pinned to the loaded image, host bind
   `127.0.0.1:3000`, `--memory 512m --cpus 1 --pids-limit 128 --cap-drop
   ALL --read-only` (+ tmpfs), log rotation 10m×3. Confirm the breaches
   data source/terms if Tier-2 (own-host detailed) is intended.
3. Flip the app env: `PORTFOLIO_WEB_CHECK=1` (base URL may stay empty —
   the bridge default is `http://127.0.0.1:3000`; set
   `PORTFOLIO_WEB_CHECK_BASE_URL` explicitly if the sidecar port differs).
   Recreate the app container; startup fails loudly if the base URL is
   non-loopback, which is the desired guardrail.
4. Verify: a detailed diagnosis shows `web-check-*` rows moving from
   `unconfirmed` to `observed`, and the score is unchanged (rows are
   `scoreable: false`). Rollback is env-only: back to `PORTFOLIO_WEB_CHECK=0`.

## 2. Offline CRL revocation — `modes.mjs` `offlineRevocation`

Two different mechanisms must not be conflated (see also §4):

- **This section:** operator-supplied local CRL files checked by a pinned
  C verifier, wired into the `diagnose` CLI's testssl path
  (`runTls({ offlineRevocation })`).
- **§4:** the saved-evidence TLS reference inside the production web audit.

### 2.1 Current default: OFF and unreachable from production

- `runTls` accepts `offlineRevocation` optionally; when `undefined` the
  manifest is `null` and the offline stage never runs
  ([modes.mjs](/Users/m1/Desktop/securi/poc/src/modes.mjs:636)). Malformed
  manifests throw `TypeError` **before** testssl runs; missing/mismatched
  evidence files degrade to an `unknown` result and never fail the TLS
  diagnosis ([modes.mjs](/Users/m1/Desktop/securi/poc/src/modes.mjs:639)).
- **No caller passes it.** The only `runTls` call site is
  `diagnose.mjs` tls mode with `{ target, runDir }` only
  ([diagnose.mjs](/Users/m1/Desktop/securi/poc/bin/diagnose.mjs:221)). The
  portfolio web audit (`web-audit.mjs` / `web-passive.mjs`) never imports
  `modes.mjs`, and `loadPortfolioAuditSettings` has no revocation setting
  at all ([portfolio.mjs](/Users/m1/Desktop/securi/poc/bin/portfolio.mjs:277)).
- **The staged images exclude the whole chain deliberately.**
  `Dockerfile.basic`'s COPY allowlist contains `web-check-bridge.mjs` but
  **not** `web-revocation.mjs`, `modes.mjs`, or `revocation-process.mjs`.
  The engine stager goes further and *forbids* `src/modes.mjs`,
  `src/exec.mjs`, `src/probe.mjs` in staged images
  ([stage-engine.mjs](/Users/m1/Desktop/securi/poc/bin/stage-engine.mjs:21)).
  Verified by inspecting image contents: `securi-poc-basic:rebuild6-20261213-amd64`,
  `securi-engine:staged6-20261213-amd64`, and the current newest
  `rebuild10`/`staged9` all lack `/app/src/web-revocation.mjs` and
  `/app/src/modes.mjs` (only `portfolio.mjs` + `diagnose-shared.mjs` in
  `/app/bin`), and all report `PORTFOLIO_WEB_CHECK=0`. The gap is an
  allowlist decision, not an oversight in one tag.
- **The verifier binary is absent.** `revocation-process.mjs` pins the
  fixed paths `/usr/local/bin/verify-crl-offline` and
  `/usr/local/bin/verify-ocsp-offline`
  ([revocation-process.mjs](/Users/m1/Desktop/securi/poc/bin/revocation-process.mjs:5));
  `modes.mjs` labels the default verifier with the CRL path
  ([modes.mjs](/Users/m1/Desktop/securi/poc/src/modes.mjs:614)). Verified on
  this host: `/usr/local/bin/verify-*` does not exist. The
  `portfolio-crypto-tools` image that builds both binaries from
  `poc/bin/verify-*-offline.c`
  ([crypto-tools/Dockerfile](/Users/m1/Desktop/securi/poc/deploy/cloud-run/crypto-tools/Dockerfile:19))
  is **not present locally** (`docker images` shows no crypto-tools image)
  and is not layered into basic/engine. Consequence today: even a local
  caller supplying a perfect manifest gets `signatureVerified: false` →
  `unknown` for every certificate, because the verifier subprocess cannot
  start ([modes.mjs](/Users/m1/Desktop/securi/poc/src/modes.mjs:565)).

### 2.2 Safety (SSRF / loopback / permission)

- **No network at all.** The manifest names local files only (leaf, issuer,
  roots, CRL DER, optional chain); "CA への照会は一切しない" (no CA queries
  ever) ([modes.mjs](/Users/m1/Desktop/securi/poc/src/modes.mjs:204)).
  `web-revocation.mjs` itself performs no DER parsing, signature checking,
  chain building, or network I/O — it consumes already-parsed evidence and
  requires the caller-side verifier to attest `signatureVerified` /
  `completeScope` ([web-revocation.mjs](/Users/m1/Desktop/securi/poc/src/web-revocation.mts:5)).
  The optional fetcher interface (`fetchCrl`/`fetchOcsp`) is unwired in the
  modes path; there is no SSRF surface to audit until someone wires a
  fetcher, at which point URL allowlisting becomes a new requirement.
- File discipline mirrors `tls-archive.mjs`: `O_NOFOLLOW | O_NONBLOCK`
  bounded reads with size caps (leaf 64KiB, roots 512KiB/≤256 certs, chain
  128KiB/≤8 certs, CRL 8MiB), change-during-read detection
  ([modes.mjs](/Users/m1/Desktop/securi/poc/src/modes.mjs:211)). Every file
  is SHA-256-pinned in the manifest (leaf/issuer = DER hash, roots/chain =
  normalized PEM hash, CRL = DER hash); any mismatch is `unknown`, never a
  pass. Leaf must match the target host (`checkHost`, no partial
  wildcards), issuer must verify the leaf cryptographically, CA certs are
  rejected as leaves, self-signed/duplicate certs are rejected from chains.
- Signature/scope attestation comes **only** from the pinned verifier's
  exit word (0/1/2 → `verified-not-listed`/`verified-revoked`/`unverified`),
  parsed strictly against an 8KiB stdout bound; anything else throws and is
  treated as unverified ([revocation-process.mjs](/Users/m1/Desktop/securi/poc/bin/revocation-process.mjs:27),
  [modes.mjs](/Users/m1/Desktop/securi/poc/src/modes.mjs:551)). The verifier
  runs with fixed argv (no shell), a 15s `SIGKILL` timeout, in a `mkdtemp`
  directory with `0400`/`wx` evidence files, removed afterwards. CRL text
  for the JS-side parse comes from `openssl crl -text` with stdin input and
  a strict line parser (malformed → `crl-parse-failed`).
- Freshness is fail-closed in `web-revocation.mjs`: `thisUpdate <= now <
  nextUpdate` and age ≤ 7 days (default `DEFAULT_REVOCATION_MAX_AGE_MS`),
  `nextUpdate` mandatory, issuer/serial exact match — every failure is
  `unknown`, never `good`
  ([web-revocation.mts](/Users/m1/Desktop/securi/poc/src/web-revocation.mts:33)).
- Permission/supply-chain note: the risk concentrates in the verifier
  binary itself because its fixed path is trusted unconditionally. That is
  why install requires a hash-pinned approval (below) rather than a plain
  build-and-copy.
- Provenance is preserved end-to-end: results carry leaf/issuer/CRL/roots
  SHA-256s, verifier label, and `verifiedAt`, and the diagnose-offline
  binder refuses to drop a revocation section silently
  ([diagnose-offline.mjs](/Users/m1/Desktop/securi/poc/bin/diagnose-offline.mjs:98)).

### 2.3 License

Verifier sources are first-party (`poc/bin/verify-crl-offline.c`,
`verify-ocsp-offline.c`) built against OpenSSL 3.0.22 (crypto-tools
Dockerfile pins `libssl-dev=3.0.22-1~deb12u2`); OpenSSL is Apache-2.0. The
`runTls` path also runs testssl.sh (GPL-2.0-only), which per
[LICENSE-AUDIT.md](/Users/m1/Desktop/securi/securi-oss-audit-v2/LICENSE-AUDIT.md)
row 6 must stay out of distributed images — consistent with `modes.mjs`
being a local-CLI-only module. CRL/cert evidence files are public CA
documents; no license blocker is recorded in-tree (per-CA redistribution
terms are `UNCONFIRMED` in-tree — do not assert either way).

### 2.4 Resource cost on a 2GB VPS

Negligible runtime: one ≤8MiB file read + one `openssl` text parse + one
verifier subprocess per certificate, each ≤15s, no container required when
the binary is host-installed. The crypto-tools container variant is
exercised at a 512m cap in its smoke harness, but actual peak is small and
`UNKNOWN` precisely. The real cost is **operator toil**: someone must
obtain fresh leaf/issuer/roots/CRL files per host and pin their hashes;
with a 7-day freshness bound that is a weekly cadence per host. There is
no fetcher, so there is no automation story today.

### 2.5 What blocks enabling

1. **Approval (m) — verifier install.** `/tmp/verify-crl-offline`
   (39,840 bytes) exists on this host and this audit re-verified its
   SHA-256: `49d181ebbb9c402a2ff62b063c9706095d6813e3ce5a47efcfd4fa06f2be737a`,
   matching APPROVALS-PENDING §13 / DECISION-SHEET row (m). It is **not**
   installed at the pinned path, and `/tmp` does not survive reboot.
   Install command (hash-gated, in the approval text):
   `sudo install -m 0555 /tmp/verify-crl-offline /usr/local/bin/verify-crl-offline`.
2. **No production caller.** Approval (m) installs a binary only; the
   approvals doc states wiring item (k)(ii) and production reflection (b)
   are separate approvals, and "placement alone connects nothing to the
   production path" ([APPROVALS-PENDING.md §13](/Users/m1/Desktop/securi/securi-oss-audit-v2/APPROVALS-PENDING.md:393)).
   Note: that doc's §2-era text saying `web-revocation.mjs` has no importer
   is now stale — `modes.mjs:20` imports `verifyCrlRevocation`; it remains
   true that no *production web-audit* path reaches it.
3. **Image boundary.** Shipping this to VPS/Cloud Run means reversing the
   `stage-engine.mjs` FORBIDDEN rule for `modes.mjs` (which also drags in
   testssl/GPL-2.0-only considerations) or, preferably, extracting the
   offline-CRL loader from `modes.mjs` into a web-audit-shaped module plus
   `web-revocation.mjs` + `revocation-process.mjs` allowlist entries, a
   rebuild, and re-staging — all under approval (b).

### 2.6 Concrete enable paths

- **Local diagnose CLI (smallest):** approve (m) → install the pinned
  binary on the operator host → add a manifest option to `diagnose.mjs`
  tls mode (code change; today there is no flag) → collect evidence files,
  pin hashes in the manifest JSON → `runTls` returns `offlineCrl`, already
  consumed by `evaluateTestsslTls`. Verify with
  `test/modes-offline-revocation.test.mjs` fixtures (good/revoked/stale/
  host-mismatch) before trusting live evidence.
- **Production web audit (project, not a flag):** extract/wire an
  evidence-file setting analogous to the TLS reference (§4) into
  `loadPortfolioAuditSettings`; allowlist `web-revocation.mjs` +
  `revocation-process.mjs` and install/build the verifier into the image
  (adapt the crypto-tools build stage); rebuild + stage; approval (b);
  operate a weekly evidence-refresh cadence. Decide explicitly whether
  this replaces or complements the §4 TLS-reference CRL evidence for
  `aigent-ace.com` before building both.

## 3. PORTFOLIO_AUDIT_CRAWL

### 3.1 Current default: OFF (env unset in every deploy)

- `inspectCrawl` is true only for `PORTFOLIO_AUDIT_CRAWL=1`
  ([portfolio.mjs](/Users/m1/Desktop/securi/poc/bin/portfolio.mjs:288));
  `createWebAudit` defaults `inspectCrawl = false`
  ([web-audit.mjs](/Users/m1/Desktop/securi/poc/src/web-audit.mjs:220)).
  No Dockerfile and no Sakura installer sets the variable (grep over
  `poc/deploy/` finds no other reference).
- The crawler **is shipped**: `web-crawl.mjs` is in the basic allowlist and
  present in staged9/rebuild10. The stage runs only when a pinned address
  and markup exist, and only with a non-zero mode budget
  ([web-audit.mjs](/Users/m1/Desktop/securi/poc/src/web-audit.mjs:524)).
  Budgets (`crawlBudgetForMode`): detailed+public 6 pages/depth 2;
  detailed own-host (and legacy no-mode own-host) 10 pages/depth 2;
  everything else 0 ([web-crawl.mts](/Users/m1/Desktop/securi/poc/src/web-crawl.mts:47)).
  On failure the three crawl rows are still emitted as `unconfirmed` — the
  denominator does not shrink ([web-audit.mjs](/Users/m1/Desktop/securi/poc/src/web-audit.mjs:536)).

### 3.2 Safety (SSRF / loopback / permission) — strongest of the five

- **Same-origin only, structurally:** link extraction accepts a URL only if
  `url.origin` equals the target origin exactly, with no credentials, path
  length ≤2048, and asset extensions skipped
  ([web-crawl.mts](/Users/m1/Desktop/securi/poc/src/web-crawl.mts:54)). A
  hostile `<base href>` cannot escape the origin (it is re-validated through
  the same normalizer).
- **Robots honored, fail-closed:** `User-agent: *` Disallow rules are parsed
  and enforced per path; if `robots.txt` returns 200 but its body cannot be
  read, the crawl aborts instead of guessing ([web-crawl.mts](/Users/m1/Desktop/securi/poc/src/web-crawl.mts:164)).
- **Pinned-IP transport (the SSRF control):** all page/text fetches go
  through `createPinnedPageReader`, which requires the caller-supplied
  public IPv4 from the root pass (`NONPUBLIC` rejected), connects to that
  IP on 443 with `servername` = host, `rejectUnauthorized: true` plus an
  explicit `checkServerIdentity`, IPv4-only, no redirects followed (a
  redirect is returned as its status, not chased), Host header = host
  ([web-passive.mjs](/Users/m1/Desktop/securi/poc/src/web-passive.mjs:472)).
  DNS-rebinding/TOCTOU between the root pass and the crawl is closed by the
  pin. Hard caps: 40 requests total, 90s total deadline, 3s per request,
  HTML ≤512KiB, text ≤1MiB (`PAGE_*`/`TEXT_BYTES`,
  [web-passive.mjs](/Users/m1/Desktop/securi/poc/src/web-passive.mjs:445)).
- The target itself is allowlist-bound upstream (`validatePassiveTarget`,
  detailed mode restricted to `aigent-ace.com` for non-public calls).
- Residual, accepted-by-design costs: up to 10 extra sequential GETs against
  the target server per detailed diagnosis (robots-respecting, no
  parallelism), and crawl rows are `scoreable: false`
  ([web-crawl.mts](/Users/m1/Desktop/securi/poc/src/web-crawl.mts:210)), so
  the feature can only add `observed`/`missing`/`unconfirmed` evidence
  rows, never inflate the score.

### 3.3 License

First-party code; no third-party component, no external API, no data terms.
Nothing to record.

### 3.4 Resource cost on a 2GB VPS

In-app-container only — no sidecar, no image growth. Worst case per
diagnosis: robots.txt + sitemap.xml (≤1MiB each as text) + ≤10 pages
(≤512KiB HTML each), fetched sequentially inside the existing 512m app cap,
bounded by the 90s/40-request reader caps. Memory impact is small and
transient; the observable cost is **latency**: a slow target can add tens of
seconds to a detailed diagnosis (3s/request × 10 pages + text fetches).
No disk writes.

### 3.5 What blocks enabling

Nothing technical. The gate is procedural: on the VPS this is a production
env change on the live app container (approval (b) reflection if it rides
along with an image switch). One unknown: whether the live production image
(`securi-portfolio:sakura-display-crawl3`) already contains `web-crawl.mjs`
and whether the live env sets the flag — `UNKNOWN` from this tree; check on
the host (`docker inspect` env + `ls /app/src/web-crawl.mjs`) before
assuming env-only enablement there.

### 3.6 Concrete enable path

1. Local/Cloud Run-shape images: set `PORTFOLIO_AUDIT_CRAWL=1` in the app
   env, recreate the container, run a detailed diagnosis, confirm the
   `robots-txt` / `sitemap-xml` / `subpage-headers` rows report `observed`
   (or their honest `not-applicable`/`missing` states).
2. VPS: confirm the live image ships `web-crawl.mjs` (above); add the env
   var to the service env file, recreate the app container under the
   existing serial/lease discipline, verify one detailed run end-to-end
   (watch latency on a slow target), then leave it. Rollback: unset/`0`;
   the rows disappear and nothing else changes.

## 4. TLS reference env (`PORTFOLIO_AUDIT_TLS_REFERENCE` + `..._SHA256`)

### 4.1 Current default: OFF in base images; optional in the Sakura replay path

- `loadPortfolioAuditSettings` builds `tlsReference` only when
  `PORTFOLIO_AUDIT_TLS_REFERENCE` is set, reading at most 8KiB via the
  bounded `O_NOFOLLOW` reader and requiring the `_SHA256` companion
  ([portfolio.mjs](/Users/m1/Desktop/securi/poc/bin/portfolio.mjs:297)).
  Neither variable is set in `Dockerfile*`. The Sakura replay installer sets
  the pair only on its `--modes <reference_sha>` path, pointing at
  `/app/data/tls-reference.json` baked into the `sakura-modes` image
  ([install-public-replay.sh](/Users/m1/Desktop/securi/poc/deploy/sakura/install-public-replay.sh:63)).
- Code is shipped (`tls-reference.mjs` in the basic allowlist, present in
  staged images); the **data file is not**: verified `/app/data` in
  staged9/rebuild10 has no `tls-reference.json`. The engine stager supports
  it as optional data ≤8KiB ([stage-engine.mjs](/Users/m1/Desktop/securi/poc/bin/stage-engine.mjs:18)),
  so absence in current stagings means no file was supplied, not that the
  mechanism is excluded.

### 4.2 Mechanism and safety

- `prepareTlsReference` requires the file's SHA-256 to equal the env pin
  exactly (mismatch = startup throw), then validates shape: host must be
  exactly `aigent-ace.com`, leaf fingerprint is a SHA-256 hex, all six
  protocol states present from the closed vocabulary, CRL evidence status
  in {`verified-not-listed`, `verified-revoked`} with verified<expiry
  ([tls-reference.mts](/Users/m1/Desktop/securi/poc/src/tls-reference.mts:79)).
  Output is frozen. An optional intermediate-CRL entry must carry its own
  certificate fingerprint distinct from the leaf.
- At audit time, `matchingTlsReference` additionally requires the reference
  host to equal the diagnosed host, `observed.authorized === true`, the
  reference leaf fingerprint to equal the **observed** certificate
  fingerprint, and both `observedAt` and CRL `verifiedAt` to be ≤7 days old
  with `now < expiresAt`; any failure silently drops the reference (no row,
  no error) ([web-audit.mjs](/Users/m1/Desktop/securi/poc/src/web-audit.mjs:130)).
  It is attached only in the detailed tier ([web-audit.mjs](/Users/m1/Desktop/securi/poc/src/web-audit.mjs:591)).
- **No network, no fetch, no SSRF surface.** The only input is an
  operator-pinned local file read once at startup. Failure modes split
  cleanly: bad digest/shape = loud startup failure (generic message,
  [portfolio.mjs](/Users/m1/Desktop/securi/poc/bin/portfolio.mjs:388));
  stale/mismatched evidence = silent drop at audit time. The loud-at-startup
  half means a botched stage blocks the app — stage carefully.
- **Single-host hard-coding is the sharp edge:** `host !== 'aigent-ace.com'`
  is a validation failure in `tls-reference.mts:85`. Enabling this for any
  other host is a code change (plus the audit-side matcher already compares
  generically). Treat "TLS reference" as an `aigent-ace.com`-only feature
  until that line is deliberately generalized.

### 4.3 License

The JSON is operator-generated measurement output (protocol states, leaf
fingerprint, CRL SHA-256/status/expiry) over public CA documents. The
generation tooling on the VPS is the admin one-shot TLS probe
(`inspect-approved-tls.sh`, testssl-based, run outside the app image under
the shared lock); testssl.sh is GPL-2.0-only but is not bundled into the
app image for this feature — the shipped artifact is data, not the tool.
No third-party data terms are recorded in-tree.

### 4.4 Resource cost on a 2GB VPS

Negligible compute/memory (8KiB file, in-memory object). The real cost is
**operational cadence**: evidence is valid for at most 7 days (both
`currentCrlEvidence` and the audit matcher enforce it), so staying enabled
means regenerating the reference, re-pinning its SHA-256, and restaging/
redeploying roughly weekly. Between refreshes the feature silently turns
itself off (reference dropped) — safe, but easy to lose track of.

### 4.5 What blocks enabling

1. No `tls-reference.json` in current staged images (supply one via the
   stager's optional-data path or a read-only bind mount).
2. A correctly generated, fresh evidence file for the **current** leaf
   certificate (fingerprint must match what the audit observes, or the
   reference is dropped).
3. The env pair must be set together; SHA-256 missing/mismatched fails
   startup. Production reflection needs approval (b).

### 4.6 Concrete enable path

1. Generate the reference with the approved TLS probe: six protocol states
   for `aigent-ace.com:443`, observed leaf SHA-256, CRL evidence (status,
   CRL SHA-256, verifiedAt, expiresAt; intermediate entry optional).
2. `sha256sum` the JSON; stage it at `/app/data/tls-reference.json`
   (≤8KiB) in a rebuilt image **or** bind-mount it read-only.
3. Set `PORTFOLIO_AUDIT_TLS_REFERENCE=/app/data/tls-reference.json` and
   `PORTFOLIO_AUDIT_TLS_REFERENCE_SHA256=<digest>`; recreate; confirm
   startup passes and a detailed diagnosis carries the `tlsReference`
   evidence. Rollback: unset both vars (startup then skips the feature).
4. Put the ≤7-day regeneration + restage on a schedule, or accept that the
   feature lapses silently.

## 5. Replay socket (`PORTFOLIO_REPLAY_SOCKET`)

### 5.1 Current default: OFF in code/images, ON in the Sakura replay deployment

- Code default off: `replayOwnPage` is wired only for the exact string `1`;
  otherwise `undefined` and the audit's replay stage is inert
  ([portfolio.mjs](/Users/m1/Desktop/securi/poc/bin/portfolio.mjs:283)).
  No `Dockerfile*` sets the variable, and Cloud Run cannot satisfy it (no
  Docker socket, no broker).
- **Deliberate exception:** the Sakura replay installer sets
  `PORTFOLIO_REPLAY_SOCKET=1` unconditionally in `make_app`, bind-mounts
  `/run/securi-replay` read-only into the app container, and asserts the
  broker socket is `1000:600` before proceeding
  ([install-public-replay.sh](/Users/m1/Desktop/securi/poc/deploy/sakura/install-public-replay.sh:48)).
  The egress-only installer does not set it. So "default-off" is true for
  the tree and base images; on the VPS replay deployment this feature is
  the intended-on path. Whether the *live* host currently runs that
  installer generation is `UNKNOWN` from this tree.

### 5.2 Mechanism and safety

- Client: `requestOfflineReplay` POSTs `{origin, html, assets}` as JSON to
  the fixed Unix socket `/run/securi-replay/worker.sock` (`/replay`, or
  `/lease`+`/release` when `PORTFOLIO_DIAGNOSTIC_LEASE=1`); input ≤2MiB,
  output ≤64KiB, lease IDs are 64-hex, timeouts 2.5s/18s/20s
  ([web-passive.mjs](/Users/m1/Desktop/securi/poc/src/web-passive.mjs:826)).
- Audit gating: replay runs only when `detailed` is true, the callback
  exists, the root response is 2xx and markup is present and within the
  HTML cap ([web-audit.mjs](/Users/m1/Desktop/securi/poc/src/web-audit.mjs:458));
  a result is accepted only with `schemaVersion 1`,
  `mode offline-fixture-replay`, `status observed`, **and** both capability
  attestations (`networkGuard: loopback-only-at-start`,
  `processGuard: non-root-capabilities-empty-no-new-privileges-seccomp-filter`)
  ([web-passive.mjs](/Users/m1/Desktop/securi/poc/src/web-passive.mjs:868),
  [web-audit.mjs](/Users/m1/Desktop/securi/poc/src/web-audit.mjs:581)).
  Any failure degrades to a non-scoreable `unverified` row; the passive
  assessment is never failed by replay ([web-audit.mjs](/Users/m1/Desktop/securi/poc/src/web-audit.mjs:583)).
- Worker isolation (the actual security boundary): the broker spawns the
  pinned worker image per job with network `none`, read-only rootfs,
  `--cap-drop ALL`, `no-new-privileges`, seccomp, tmpfs, user 1001
  (caps in [VPS-RESOURCES.md §1.3](/Users/m1/Desktop/securi/securi-oss-audit-v2/VPS-RESOURCES.md:73));
  the worker itself refuses to run unless `/proc/self/status` shows
  NoNewPrivs=1, Seccomp=2, all capabilities zero, non-root, and the network
  namespace is loopback-only by sysfs/interface audit
  ([browser-replay/worker.mjs](/Users/m1/Desktop/securi/poc/deploy/cloud-run/browser-replay/worker.mjs:20)).
  Inside Chromium, only the supplied fixture (`replay.invalid` mapping) is
  served; external requests are blocked and counted, WebSocket closed,
  service workers blocked. SSRF surface is therefore nil by construction —
  there is no egress path for a hostile captured page to abuse.
- **Privilege concentration is the risk to name:** the host-side broker
  effectively holds Docker-daemon-equivalent power (it creates containers).
  Controls in tree: socket `0600`/UID 1000 asserted by the installer,
  pinned worker image digest + expected user/entrypoint checked by the
  broker, app container receives only a **read-only** mount of the socket
  directory, worker result `limitBytes`/peak enforced against 512MiB.
  Compromise of the broker host process is host compromise; the app
  container alone cannot widen this (it can only ask for replays of
  already-fetched own-site markup). Keep the broker unit's limits
  (`MemoryMax`/`CPUQuota` additions noted in VPS-RESOURCES F8) and the
  socket-mode assertion under review at every installer change.

### 5.3 License

Worker code is first-party. The runtime is Playwright 1.57.0 / Chromium
(pinned by digest in [browser-replay/Dockerfile](/Users/m1/Desktop/securi/poc/deploy/cloud-run/browser-replay/Dockerfile:1)):
per [LICENSE-AUDIT.md](/Users/m1/Desktop/securi/securi-oss-audit-v2/LICENSE-AUDIT.md)
row 16, the Playwright/Chromium LICENSE texts were **not found in this
workspace** and the license is recorded as unconfirmed there. The worker
already runs as a separate pinned image in the Sakura path (pre-existing),
but any new bundling decision should first record the exact license texts.
Do not assert a license from memory.

### 5.4 Resource cost on a 2GB VPS

- Worker container: cap 512m RAM / 512m mem+swap, 1 CPU, 128 PIDs, tmpfs
  96m, network none. Observed peaks: ≤~314MiB (captured-page replays),
  229.8MiB (synthetic post-reboot) — VPS-RESOURCES §1.3/§3. Broker host
  process idle memory `UNKNOWN`.
- Disk: `securi-browser-replay:local` on this host is 3.35GB virtual
  (896,855,069 bytes content). The VPS-side worker image size is `UNKNOWN`
  from tree (pinned by digest in the broker).
- Serial by design: the shared diagnostic lease (up to 120s) means at most
  one worker at a time; app (512m cap) + worker (512m cap) peaks are
  measured well below caps. Adding the Web-Check sidecar (§1) on top is
  where the 2GB arithmetic gets tight.

### 5.5 What blocks enabling

- A **broker must exist**: `securi-replay.service` + `/run/securi-replay`
  socket + pinned worker image on the host. The app flag alone does
  nothing (requests fail → `unverified` row).
- The app container needs the read-only socket-dir mount; in
  `install-public-replay.sh` that is part of `make_app`.
- Lease mode additionally needs `PORTFOLIO_DIAGNOSTIC_LEASE=1` (paired in
  the installer's `--lease` path).
- Cloud Run: structurally blocked (no Docker socket/broker); enabling
  there is a rearchitecture, out of scope for a flag.
- Local (M1) variant exists via `engine-profile.mjs`/`diagnose-offline.mjs`
  against a Docker Unix socket (`unix://…sock` enforced), but that is the
  offline-diagnose path, not the portfolio server path.

### 5.6 Concrete enable path

1. VPS (already scripted): run the replay installer generation —
   `securi-replay.service` active, socket `/run/securi-replay/worker.sock`
  fs 1000:600, worker image digest pinned in `replay-broker.mjs` loaded.
2. App container: `PORTFOLIO_REPLAY_SOCKET=1` (+ `PORTFOLIO_DIAGNOSTIC_LEASE=1`
   for shared-lock mode) and `--mount …/run/securi-replay:…:ro`; recreate
   under the serial discipline. (This is exactly `make_app`.)
3. Verify: a detailed own-host diagnosis shows `offline-isolated-browser`
   `observed` with the worker peak within the 512m cap recorded by the
   broker; a second concurrent diagnosis waits on the lease rather than
   spawning a parallel worker. Rollback: `PORTFOLIO_REPLAY_SOCKET=0` (or
   unset) — replay rows become `unverified`, the audit otherwise unchanged.

## 6. Cross-feature notes

- **Env-only vs project:** crawl (§3) and TLS reference (§4, modulo the data
  file) are env/data enablements. Web-Check (§1) is env + an externally
  built amd64 sidecar. Replay (§5) is env + host broker (pre-scripted for
  Sakura). Offline CRL (§2) is env-*less* today: no setting exists in the
  production path at any layer.
- **Interaction on the 2GB host:** enabling crawl + TLS reference adds no
  new long-lived process. Replay adds a per-job 512m-capped worker. Web-Check
  adds the only always-on extra container. Serial execution (shared lock /
  lease) is what makes the sum survivable; do not run admin one-shots
  (TLS probe, Trivy, crypto smoke) concurrently with a detailed diagnosis
  when several are on.
- **Stale-doc corrections found during this audit** (for the parent to
  fold into the owning docs): (a) VPS-RESOURCES §1.5 says the Web-Check
  compose carries no limits — it now sets `mem_limit: 512m`; (b)
  APPROVALS-PENDING §2-era text says `web-revocation.mjs` has no importer —
  `modes.mjs` imports it now (still no production-path caller);
  (c) IMAGE-INVENTORY's newest tags have moved past `rebuild6`/`staged6` to
  `rebuild10`/`staged9` — the §2 allowlist findings were re-verified on
  both generations and are identical.
- Nothing in this audit changes a default. Every enable path above ends at
  an approval gate already recorded in
  [APPROVALS-PENDING.md](/Users/m1/Desktop/securi/securi-oss-audit-v2/APPROVALS-PENDING.md)
  ((b) production reflection, (m) verifier install, WEBCHECK-WIRING §12.4
  amd64 build) — no new approval items are introduced here.

Key files: [portfolio.mjs](/Users/m1/Desktop/securi/poc/bin/portfolio.mjs:283),
[web-check-bridge.mts](/Users/m1/Desktop/securi/poc/src/web-check-bridge.mts:31),
[web-check-adapter.mts](/Users/m1/Desktop/securi/poc/src/web-check-adapter.mts:150),
[web-audit.mjs](/Users/m1/Desktop/securi/poc/src/web-audit.mjs:86),
[modes.mjs](/Users/m1/Desktop/securi/poc/src/modes.mjs:636),
[revocation-process.mjs](/Users/m1/Desktop/securi/poc/bin/revocation-process.mjs:5),
[web-crawl.mts](/Users/m1/Desktop/securi/poc/src/web-crawl.mts:47),
[web-passive.mjs](/Users/m1/Desktop/securi/poc/src/web-passive.mjs:472),
[tls-reference.mts](/Users/m1/Desktop/securi/poc/src/tls-reference.mts:79),
[Dockerfile.basic](/Users/m1/Desktop/securi/poc/deploy/cloud-run/Dockerfile.basic:16),
[crypto-tools/Dockerfile](/Users/m1/Desktop/securi/poc/deploy/cloud-run/crypto-tools/Dockerfile:19),
[install-public-replay.sh](/Users/m1/Desktop/securi/poc/deploy/sakura/install-public-replay.sh:63).


