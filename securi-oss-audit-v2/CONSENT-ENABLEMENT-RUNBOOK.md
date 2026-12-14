# Consent-ledger enablement runbook (operator document)

> **【履歴】** 本書は `securi-oss-audit-v2/` の時点記録（履歴コーパス）です。現行の主張は [docs/INDEX.md](../docs/INDEX.md) の正本で確認してください。承認状態は [APPROVAL-REGISTRY](../docs/operations/APPROVAL-REGISTRY.md)、インフラの数値は [INFRASTRUCTURE](../docs/operations/INFRASTRUCTURE.md) が正本です。本文の数値や主張は、記録された時点のものとして読んでください。

Status: **documentation only. Nothing is enabled by this file.** This runbook
describes how the consent ledger would be enabled, provisioned, smoke-checked,
operated, and rolled back. It does not enable consent anywhere and it does not
touch production.

Source audit: `/tmp/securi-wave/AK314-consent-verify.md` (§5 enablement
checklist), verdict CONDITIONAL PASS with items 1 and 4 as operational gaps
(no fsync; no pruning/rotation and no wired execution-audit trail).

**Revision AL38 (measured 2026-12-14, shared uncommitted working tree).**
The AK314-era basis above is superseded where AL05/AL22/AL31/AL33 landed
after it. Two corrections matter most: (1) there is no longer a separate
portfolio file adapter — `poc/bin/portfolio.mjs:407-423` builds the store
over the store module's `createFileConsentLedgerIO` /
`createFileConsentAppendSinkIO`, so the production path now fsyncs exactly
as the store adapter does (the old "no fsync anywhere" statement described
the removed pre-AL31 portfolio adapter); (2) the Sakura installer can now
bind-mount a consent directory (`SECURI_CONSENT_DIR`, preparation only).
All line numbers below were re-measured on 2026-12-14 against the tree as
found; they will drift again as the tree changes. §7 records the
AL11 F1–F5 and AL15 B1–B8 correspondence as measured, and §6 replaces the
old checklist with a measured fulfilment table. Nothing in this revision
enables consent or rewrites the §4 smoke checks into a claim they passed.

**Gate correction (readiness audit).** The gate rule in §1 and every
statement derived from it (rollback in §5, smoke check 5 in §4, the §6
fulfilment table, §7 F4, and the appendices) is corrected to the current
code: `isConsentGateEnabled` (`poc/bin/portfolio.mjs:427-431`) enables
enforcement when `PORTFOLIO_CONSENT=1` (file required) **or** when
`PORTFOLIO_CONSENT_FILE` is set and `PORTFOLIO_CONSENT` is not `'0'`; only
the exact value `'0'` opts out. Removing `PORTFOLIO_CONSENT` therefore no
longer disables consent while the file variable remains set. The interval
range is now `10..60000`, the integrity key and head-file variables are
documented in §1, and F4 (§7) is restated as Tier A+B implemented with the
Tier C joint-rollback residual. Appendix A/B rows that restated the old
exact-`1` rule are updated to match.

Code basis (read read-only for this runbook, runtime `.mjs` files):
`poc/bin/portfolio.mjs`, `poc/src/web-audit-routes.mjs`,
`poc/src/web-audit.mjs`, `poc/src/web-consent.mjs`,
`poc/src/web-consent-store.mjs`, `poc/src/web-consent-watch.mjs`,
`poc/bin/diagnose-shared.mjs`, `poc/deploy/sakura/install-public-replay.sh`,
`poc/deploy/cloud-run/Dockerfile.basic`.
Every environment-variable name, default, and range below was re-checked
against that code. Appendix A gives the file and line for each value.
Appendix B lists the code-versus-AK314 discrepancies and clarifications found.

## 1. Prerequisites: environment variables

The gate is enabled (`poc/bin/portfolio.mjs:427-431`, shared by the web
settings at `:510` and the CLI at `poc/bin/diagnose.mjs:202-204`) when
either (a) `PORTFOLIO_CONSENT` is exactly `1` — then
`PORTFOLIO_CONSENT_FILE` is required — or (b) `PORTFOLIO_CONSENT_FILE` is
set (non-empty) and `PORTFOLIO_CONSENT` is not exactly `0`. The exact
string `0` is the **only** opt-out: it disables consent even when the file
variable remains set. Every other value — unset, empty, `true`, `1 ` with
a trailing space, `01` — enables the gate whenever the file variable is
set, and leaves it off only when no file is configured. **Warning: setting
`PORTFOLIO_CONSENT_FILE` alone starts enforcing consent.** A leftover file
variable in a recreated container (from provisioning or a smoke check)
therefore gates admissions even with no `PORTFOLIO_CONSENT` at all; to run
without consent either set `PORTFOLIO_CONSENT=0` or remove the file
variable (§5 rollback). When the gate is off (explicit `0`, or nothing
configured), the routes behave exactly as before (allowlist and mode rules
only) and no store is built.

| Variable | Required when | Exact value, default, and range | Effect |
|---|---|---|---|
| `PORTFOLIO_CONSENT` | Optional; `0` to opt out | `1` requires the file variable. Exact `0` is the only opt-out. Any other value (unset, empty, `true`, `1 `, `01`) enables the gate if the file variable is set, and leaves it off if it is not. No default. | Builds the consent store and wires it into the audit routes when the gate rule above is met (`portfolio.mjs:427-431`). Only `0`, or no file configured: no store is built and no store module is imported. |
| `PORTFOLIO_CONSENT_FILE` | Required when `PORTFOLIO_CONSENT=1`; setting it alone enables the gate unless `=0` | No default. Must be non-empty when the gate is on. Use an absolute path on a writable persistent mount (see §2); the code accepts any non-empty string and does not enforce absoluteness. | Ledger file path. Startup fails loud when `=1` and this is missing or empty (`portfolio.mjs:434-437`). **Warning: a set file variable enforces consent by itself (§1 preamble).** |
| `PORTFOLIO_CONSENT_INTERVAL_MS` | Optional | Integer `10..60000` (milliseconds). No portfolio-level default; effective default is `5000` from the consent watch when unset (`web-consent-watch.mjs:46`, applied at `:160`; bounds at `:42-44`). | How often a running diagnosis re-checks consent. A malformed or out-of-range value fails startup when consent is on. |
| `SECURI_CONSENT_INTEGRITY_KEY` | Required whenever the gate is on | Decoded length at least 32 bytes (`web-consent.mjs:361`, resolution at `:396-414`; `.mts` twin at `web-consent.mts:556`, `:596-628`). Prescribe a 64-hex-character value (32 bytes). No default. | HMAC key for record integrity and the ledger/head MACs. The portfolio builds the store with no explicit key (`portfolio.mjs:444-448`), so the store resolves this variable per operation (`web-consent-store.mts:140-145`); unset, blank, or too short fails closed (`integrity-key-missing`, `web-consent.mjs:396-414`). Rotation is a rebuild, not a variable change (§5). |
| `PORTFOLIO_CONSENT_HEAD_FILE` | Optional | No default. Unset or empty falls back to `<PORTFOLIO_CONSENT_FILE>.head.json` (`portfolio.mjs:443`). Same directory/file premise as the ledger (`0700`/`0600`, §2). | Tier B head file holding the latest generation MAC. A ledger-only rollback, a missing head file, or a head/ledger mismatch fails startup `invalid-ledger` (`web-consent-store.mts:1453-1466`; rationale at `portfolio.mjs:395-403`). |
| `PORTFOLIO_CONSENT_TTL_HOURS` | Optional | Integer `1..8760` (hours). Default `24` hours, applied in the routes when unset. | Lifetime of checkbox-created records only. It does not cap operator-provisioned records (see §3). A malformed or out-of-range value fails startup when consent is on. |
| `PORTFOLIO_CONSENT_DENIAL_FILE` | Optional | No default. Unset or empty falls back to `<PORTFOLIO_CONSENT_FILE>.denials.jsonl`. Use an absolute path if set; the code does not enforce absoluteness. | Append-only denial log (JSONL), created at mode `0600` when absent. |

Notes that operators get wrong:

- The companion variables are parsed only inside the consent-on path. With
  consent off, a malformed interval or TTL value is ignored; with consent on,
  it fails startup. Parsing uses `Number(value)`, so spellings such as `0x10`
  can parse — they are still range-checked. Do not rely on exotic spellings.
- The ledger read refuses files larger than 1 MiB (`1024 * 1024` bytes,
  `poc/src/web-consent-store.mjs:282`, check at `:444-445`).
  Exactly 1 MiB is accepted; larger fails startup closed (see §5).
- An existing ledger file or ledger directory with any group/other bits
  set is refused at startup with `invalid-permissions` since AL31
  (`poc/src/web-consent-store.mjs:447-450`); a loose denial file is
  likewise refused at append time (`:508-510`), and that refusal is
  swallowed at the routes layer (`poc/src/web-audit-routes.mjs:373-380`),
  so the job still fails but no denial row is written. Pre-create at
  `0600`/`0700` (§2); do not rely on the old accepted-until-first-write
  behaviour.
- Preconditions from existing gates still apply: audit settings require Basic
  authentication, and `PORTFOLIO_AUDIT_HOSTS` / `PORTFOLIO_AUDIT_ORIGIN` stay
  as configured today. `PORTFOLIO_AUDIT_ROLES` is **not** a consent input —
  roles are resolved per request but no consent gate consumes them. Do not
  provision consent by role.
- Nuance: if the gate is enabled (by `=1`, or by the file variable alone)
  but `PORTFOLIO_AUDIT_HOSTS` is unset, the store is still built and the
  ledger is still validated at startup (a corrupt or oversize ledger still
  fails startup; `portfolio.mjs:510-511`), but the returned audit settings
  are absent, so no route ever consults the store. Consent needs audit
  hosts configured to gate anything.
- All consent variables live in the env file baked in at `docker create`
  (AK284 pattern). A container restart does not apply env changes or
  revocations pinned at creation; recreation does. The env file stays `0600`
  on the VPS console only. Treat it as code-equivalent: whoever controls
  `PORTFOLIO_CONSENT_FILE` controls which writable file the first consent
  write replaces via rename.
- Basic credentials stay per-user (`PORTFOLIO_BASIC_CREDENTIALS`, hashes
  only). Consent keys on the authenticated username, not on the role.

Example env block (values from the table above; paths per §2):

```text
PORTFOLIO_CONSENT=1
PORTFOLIO_CONSENT_FILE=/run/securi-consent/consent.json
# SECURI_CONSENT_INTEGRITY_KEY=<64 hex characters, generated offline; never commit>
PORTFOLIO_CONSENT_INTERVAL_MS=30000
PORTFOLIO_CONSENT_TTL_HOURS=24
# PORTFOLIO_CONSENT_HEAD_FILE=/run/securi-consent/consent.json.head.json
# PORTFOLIO_CONSENT_DENIAL_FILE=/run/securi-consent/consent.json.denials.jsonl
```

## 2. Infrastructure requirements

Consent needs a writable, persistent home for the ledger. Today that home
does not exist in the Sakura deployment, so this section is a prerequisite
deployment change, not a switch to flip.

1. **Persistent writable bind mount (required).** The Sakura installer runs
   the container `--read-only` with tmpfs `/tmp` (32m)
   (`poc/deploy/sakura/install-public-replay.sh:145-150`), plus one read-only
   bind (`/run/securi-replay`). The basic image stages the consent store
   modules (`Dockerfile.basic:16`, `USER node` at `:22`) but defines no
   consent volume. The installer now has preparation-only support: when
   `SECURI_CONSENT_DIR` names an existing host directory, the *active*
   container additionally gets it bind-mounted read-write at the fixed
   container path `/run/securi-consent` (`install-public-replay.sh:15-42`
   guard, `:135-140` mount; the preview container never gets the mount, so
   preview must never share the production ledger). The directory must
   pre-exist (absolute path, no comma, not `/`); the installer checks
   existence only — mode and ownership are enforced by the ledger adapter
   at read/write time (§2 item 2). The mount alone enables nothing:
   the installer sets no `PORTFOLIO_CONSENT*` variable, so consent stays
   off until `works-auth.env` enables the gate under `/run/securi-consent`
   as defined in §1 — `PORTFOLIO_CONSENT=1` with `PORTFOLIO_CONSENT_FILE`,
   or the file variable set with `PORTFOLIO_CONSENT` not `'0'` (separate
   approval). Unset
   `SECURI_CONSENT_DIR` keeps startup conditions exactly as before. Never
   put the ledger on tmpfs (tmpfs loses all consent on recreate) and never
   in the image layer. Provisioning the directory and setting the env
   remain separate, approved deployment changes; this runbook does not
   make them.
2. **Pre-created directory and files.** The adapters do no `mkdir`. The
   directory must already exist before first use, owned by the container uid
   with mode `0700` (group/other-inaccessible; the directory also needs
   write and execute for that uid, because writes are a same-directory temp
   file plus rename). Pre-create the ledger file empty or absent at `0600`,
   owned by the container uid (for example `install -m 0600 /dev/null
   consent.json`). Absent means an empty ledger, so starting absent is safe;
   note a missing ledger file is reported empty before the directory-mode
   check runs on read (`web-consent-store.mjs:437-450`), so a loose
   directory with no ledger yet passes the startup validation read and
   only fails at the first write (`:469`). A pre-placed `0644` ledger or a
   `0755`-style directory is now refused at startup with
   `invalid-permissions` (`:447-450`, `:348-357`) — since AL31 it does
   *not* stay world-readable until first write. Do the same for the denial
   file: absent, or pre-created at `0600`. A pre-existing loose denial file
   is refused at append time and left unchanged (`:505-510`); because the
   routes layer swallows append errors (`web-audit-routes.mjs:379`), that
   refusal silently loses the denial row rather than failing startup.
3. **Regular file, not a symlink.** Reads open the ledger with
   `O_NOFOLLOW`, require a regular file, and cap size at 1 MiB. A symlink,
   non-regular file, unreadable file, or oversize file fails startup loud.
4. **Single writer process per ledger file.** Mutations are serialized
   within one process — including across distinct store instances sharing
   one ledger path or one injected ledger object (AL22,
   `web-consent-store.mjs:380-421`, `:586-592`) — but there is still no
   cross-process lock or conflict detection. Two processes sharing one
   ledger race read-modify-write and the later rename silently loses the
   other's record (AL11 F3, §7). This cross-process constraint (D6) stands:
   in-process serialization (AL22) does not extend across processes, and
   the store's own policy marks cross-process sharing "unsupported"
   (`web-consent-store.mts:909-918`). Run exactly one writer process per
   file, and record the single-writer sign-off in §4 check 9.
   In particular, do not share the production file with the AK284 preview
   container or with concurrent `diagnose-shared` runs; preview must use a
   different `PORTFOLIO_CONSENT_FILE` (the installer deliberately mounts
   the consent directory into the active container only), and the previous
   container must not run against the new ledger at the same time.
5. **Recreate, do not restart, to apply changes.** Env is pinned at
   `docker create`, and the ledger is validated at startup, so enabling,
   changing TTL/interval, and rollback all need container recreation (§4, §5).

### 2.1 Real provisioning procedure (Sakura VPS; documented, not executed)

This subsection turns §2 items 1–2 into the exact VPS commands. It
provisions the mount only: consent stays off until `works-auth.env`
separately sets `PORTFOLIO_CONSENT=1` (§1). Nothing here enables consent
and no step below was executed for this revision.

1. **Resolve the container uid/gid from the deployed image; do not
   assume.** The image runs as `USER node`
   (`poc/deploy/cloud-run/Dockerfile.basic:23`), whose numeric ids are a
   property of the built image, not of the host `ubuntu` user. Read the
   deployed image tag from the active container, then query that image:

   ```bash
   docker inspect --format '{{.Config.Image}}' securi-works-candidate
   docker run --rm --entrypoint id <image> -u node   # -> <uid>
   docker run --rm --entrypoint id <image> -g node   # -> <gid>
   ```

   `<image>` is the tag just printed (today
   `securi-portfolio:sakura-replay`, `install-public-replay.sh:74`; a
   `--modes` run uses `securi-portfolio:sakura-modes`, `:104`). Record
   both numbers as `<uid>`/`<gid>` below. Numeric coincidence with the
   host user proves nothing; re-resolve after every image change.
2. **Pre-create the directory `0700`, owned by `<uid>:<gid>`.** The
   adapters never `mkdir` (`web-consent-store.mjs:354-355`) and the
   installer refuses a missing directory outright
   (`install-public-replay.sh:62-64`), so create it before rerunning
   the installer. Example persistent path under the installer's state
   directory (`:77`):

   ```bash
   sudo install -d -m 0700 -o <uid> -g <gid> /home/ubuntu/.local/share/securi/consent
   ```

   Any absolute persistent path works provided it contains no comma
   and, after canonicalization, is not `/`, `/run`, or
   `/run/securi-replay` (guard at `:30-69`). Never put it on tmpfs or
   under `/run`: the ledger must survive reboot and recreation (§2).
   The ledger file itself may stay absent (absent means empty, §2
   item 2) or be pre-created empty at `0600`:

   ```bash
   sudo install -m 0600 -o <uid> -g <gid> /dev/null /home/ubuntu/.local/share/securi/consent/consent.json
   ```

   Do not pre-create at looser modes: since AL31 a loose directory or
   ledger is refused (`web-consent-store.mjs:360-362`, `:474`).
3. **Set `SECURI_CONSENT_DIR` in `/etc/securi/egress.env` and pass it
   to the installer shell.** In the host-local file only (template:
   `poc/deploy/sakura/egress.env.example`), set

   ```text
   SECURI_CONSENT_DIR=/home/ubuntu/.local/share/securi/consent
   ```

   Empty or unset keeps the previous behaviour exactly (no mount).
   The installer reads the variable from its own shell environment
   only — it never sources the file itself, and the systemd units'
   `EnvironmentFile=/etc/securi/egress.env`
   (`securi-replay.service:14`, `securi-egress.service:12`) does not
   reach a manual installer run. So, in the same privileged shell that
   runs the installer, source the file first (the `SECURI_OWN_HOST`
   precedent), then rerun the replay installer:

   ```bash
   set -a; . /etc/securi/egress.env; set +a
   ./install-public-replay.sh   # staged copy, as operated on the VPS
   ```

   Two failure modes to avoid: forgetting the `source` step installs
   a container with no mount and no error; and rerunning
   `install-public-egress.sh` instead does nothing for consent — it
   never reads `SECURI_CONSENT_DIR` and adds no consent mount. Only
   `install-public-replay.sh` consumes it (`make_app`, `:165-167`),
   binding it read-write at `/run/securi-consent` into the active
   container only. To remove the mount later, empty the variable and
   rerun the same installer. Point exactly one writer process at the
   directory (§2 item 4); never share it with a preview or manual
   container.
4. **Confirm the mount and permissions after install.**

   ```bash
   docker inspect --format '{{range .Mounts}}{{println .Source "->" .Destination "RW=" .RW}}{{end}}' securi-works-candidate
   stat -c '%u:%a %n' /home/ubuntu/.local/share/securi/consent
   curl -fsS http://127.0.0.1:18789/healthz
   ```

   Expect one mount line `<host dir> -> /run/securi-consent RW=true`
   on `securi-works-candidate` (the read-only `/run/securi-replay`
   bind is separate), `stat` showing `<uid>:700` for the directory
   (`600` for the ledger/denial files when present), and `ok` from
   `/healthz`. That proves the container recreated with the mount; it
   does not prove consent is enabled — that proof is the §4 smoke
   checks after the separate `works-auth.env` change.

## 3. Provisioning detailed coverage (offline, per invitee)

A self-ticked checkbox can never admit detailed or no-mode diagnosis. The
web path records it honestly as `authorized-agent` + `manual-review` +
`passive-check` only, with `consenterId` set server-side to the authenticated
username. Detailed admission instead requires a pre-provisioned, governing
record for that same username and host that (a) allows `passive-check` and
(b) is proof-verified (`dns-txt` and its peers) or allows a non-passive kind.
There is no HTTP provisioning or revoke endpoint; provisioning and revocation
are operator actions on the ledger file.

Provision per invitee who needs detailed diagnosis on the own host:

1. **Confirm the exact Basic username** from `PORTFOLIO_BASIC_CREDENTIALS`
   (AK284 invite flow). Admission filters records by
   `record.consenterId === owner`, so spelling and case must match the Basic
   username exactly. That username becomes `consenterId`.
2. **Verify ownership first, then record how.** Use
   `ownershipVerificationMethod: "dns-txt"` only after actually verifying the
   TXT record. The other methods that count as proof-verified at admission
   are `well-known-file`, `html-meta-tag`, and `email-confirmation`.
   `manual-review` (the checkbox method) never qualifies for detailed.
3. **Quiesce writers and back up.** Stop the service using the ledger (or
   otherwise ensure the single writer is idle), then keep a `0600` backup of
   the last-good ledger file. Do not edit the live file while a diagnosis
   writer may be mid-write.
4. **Add one record offline on the VPS** (direct ledger edit while stopped;
   the store API is the alternative offline path). The template below is
   the v1 record shape (`{"schemaVersion": 1, "records": [...]}` with
   per-record integrity added by the store path). A hand-edited v1 file is
   not read at startup until migrated to v2 (§5, `migrateLedger()`), and a
   hand-edited v2 file validates only if its record integrity and head MAC
   verify under `SECURI_CONSENT_INTEGRITY_KEY` (§5/§7 F4) — when in doubt,
   provision through the store API offline rather than editing JSON by
   hand. Unknown fields anywhere, duplicate record `id`s, or an
   `expiresAt` not after `consentedAt` make the whole ledger
   `invalid-ledger` at the next startup.
   Template for one invitee (expand `records` per invitee):

   ```json
   {
     "schemaVersion": 1,
     "records": [
       {
         "schemaVersion": 1,
         "id": "<unique-uuid>",
         "targetHosts": [{"host": "<own-host>", "includeSubdomains": false}],
         "excludedHosts": [],
         "consentedAt": "<ISO-8601-start>",
         "expiresAt": "<ISO-8601-expiry>",
         "consenterKind": "site-owner",
         "consenterId": "<exact-Basic-username>",
         "ownershipVerificationMethod": "dns-txt",
         "allowedDiagnosisKinds": ["passive-check", "link-check"],
         "status": "active"
       }
     ]
   }
   ```

   Field rules for that record:

   - `consenterId`: the invitee's exact Basic username (step 1). The parser
     trims surrounding whitespace and caps length at 200; everything else
     must match exactly.
   - `targetHosts`: the invitee's own host (lowercase FQDN or IPv4; no
     scheme, port, path, wildcard, or IPv6) with
     `"includeSubdomains": false`. Set `true` only by explicit operator
     decision; it is never allowed for IPv4 hosts.
   - `excludedHosts`: include the key; use `[]` unless an exclusion is
     intended. Excluded hosts win over target hosts.
   - `allowedDiagnosisKinds`: must include `"passive-check"` — the runtime
     watch requires it, so a record without it fails closed mid-run. Add
     `"link-check"` only when subpage crawl is wanted; without it, subpage
     fetches are skipped closed and the top page alone is checked. Full
     vocabulary: `passive-check`, `header-check`, `content-check`,
     `link-check`, `performance-check`, `active-check`. Do not grant
     `active-check` on the web path (active scanners stay Lab-only).
   - `consenterKind`: truthful value — `site-owner` only for the site owner,
     otherwise `authorized-agent` (or `platform-operator` where that is the
     truth). Invitees cannot mint these values via the web checkbox path.
   - `consentedAt` / `expiresAt`: strict ISO 8601 timestamps with
     `expiresAt` after `consentedAt`. Validity is the half-open window
     `consentedAt <= now < expiresAt`, re-checked at admission and on every
     watch tick. Operator records have **no code maximum duration** — set a
     sane expiry deliberately and record why. `PORTFOLIO_CONSENT_TTL_HOURS`
     does not apply to or cap these records; it only sets the checkbox
     record lifetime.
   - `status`: `"active"`, with no `revokedAt` or `revocationReason` keys
     (a revoked record must carry `revokedAt`; an active one must not).
     Keep any future `revocationReason` free of personal data.
5. **Validate by recreating before announcing.** Recreate the container so
   startup re-validates the ledger (`listAll()` at startup). If startup
   fails, the edit was corrupt — restore the last-good backup and fix
   offline; do not announce availability. Keep the previous container
   available until the §4 smoke checks pass (without running both writers
   against one file at once).
6. **Revocation is offline too.** To revoke, edit the record to
   `status: "revoked"` with `revokedAt` (and an optional reason) while the
   service is stopped, or use the store `revoke` operation offline. Because
   the ledger is re-read per call, a revocation takes effect at the next
   admission and at the next watch tick (within one interval) for running
   jobs. Deleting the record has the same mid-run effect (watch loss).
   Cross-process caveat: a revoke written by a different process passes
   through a ledger-then-head write sequence (§4 check 4); a reader that
   observes the intermediate state fails closed as `check-error` rather
   than a clean `revoked` verdict. The
   record, expired or revoked, stays in the file until pruned (§5): the
   store now exposes `pruneExpired(now, options)` for that offline step
   (AL33; default retention 30 days, `web-consent-store.mjs:533`,
   `:626-660`), but no production caller, scheduler, or CLI in `poc/bin`
   invokes it — invoking it remains an explicit operator action, and the
   offline-edit-plus-recreate path above still works.

## 4. Smoke checks (preview container first)

Run these against a preview container on its own port with its own ledger
file and mount, using real invitee Basic credentials (AK284 pattern), before
production is recreated. **Preview mount note:** the Sakura installer mounts
the consent directory into the active container only — the preview container
never receives it (`install-public-replay.sh:165-167` in `make_app`; preview
is created separately at `:183`). A preview used for these checks must
therefore be given its own separate consent directory by manual mount (for
example an explicit `--mount` on a manually created preview container); the
production directory must never be mounted into preview (§2 item 4).
[OWNER (D1): preview consent host directory path and container uid/gid —
undecided; do not reuse the production path.] Record the observed status, message, and ledger
effect for each check. Admission denials return HTTP 400 with the
detailed-consent (domain-authentication) message or the consent-required
message unless a check states otherwise; successful admission returns
`303` to the job result.

1. **Consent absent, detailed denied.** With no provisioned coverage for the
   invitee, POST explicit `mode=detailed` for the own host — and separately
   POST with no `mode` at all (no-mode is admitted as detailed, the strict
   reading). Expect: detailed denied (400, domain-authentication message),
   no ledger record created, no job created. A checkbox alone must not
   change this; a passive-only checkbox record also must not admit no-mode.
   Explicit `mode=simple` without coverage and without the checkbox is
   likewise denied (400, consent-required message).
2. **Checkbox simple admitted.** POST explicit `mode=simple` with
   `consent=1`. Expect: `303`; the ledger gains exactly one record with
   `consenterKind: "authorized-agent"`, `ownershipVerificationMethod:
   "manual-review"`, `allowedDiagnosisKinds: ["passive-check"]`,
   `consenterId` equal to the invitee's username, the exact host with
   `includeSubdomains: false`, and expiry `now + TTL` (env TTL or the 24 h
   default). The file stays `0600` with no `.tmp-*` residue.
3. **Valid provisioned record, detailed runs.** Provision a `dns-txt`
   record per §3 (including `passive-check`; plus `link-check` if subpage
   crawl is wanted). POST explicit `mode=detailed` (and confirm no-mode is
   now admitted). Expect: `303` and the diagnosis completes, including
   subpages only if `link-check` was granted; the ledger is unchanged (no
   new record minted).
4. **Expired or revoked, denied and aborted.** (a) Expired: let the
   provisioned window pass (or provision a short-lived test record on
   preview). Expect the next detailed POST denied at admission (400); a job
   still running when expiry hits is aborted by the watch at its next tick
   with the consent-lost failure message. (b) Revoked: revoke the §3 record
   offline. Expect the next detailed POST denied at admission, and a
   queued or running job to fail with the consent message at the next
   watch tick, appending exactly one denial row with fields
   `{schemaVersion, id, deniedAt, targetHost, reason, operator}` where
   `operator` is the invitee username and `reason` is the consent verdict
   reason (for example `revoked` or `expired`). **Skew window:** a revoke
   written by a different process is applied as two writes — ledger first,
   then the Tier B head file (`web-consent-store.mts:1498-1509`). A reader
   that observes the ledger at the new generation against the old head
   fails the cross-check (`invalid-ledger`, `:1458-1466`); the running
   watch turns that read failure into a `check-error` abort
   (`CONSENT_CHECK_FAILED`, `web-consent-watch.mts:8-9`, `:128-130`)
   instead of a clean `revoked` verdict, and `check-error` earns no denial
   row (§5). Observe and record which of the two outcomes occurs; either
   way the job must fail closed. A same-process revoke (the web server
   itself revoking) does not pass through this window.
5. **Unauthenticated and gate spelling (corrected rule).** With no or
   wrong Basic credentials, every route except `GET|HEAD /healthz` returns
   `401`; `GET|HEAD /healthz` returns `200` with body `ok` and touches no
   ledger. Then, on preview only, recreate three times and record each
   outcome (`portfolio.mjs:427-431`; gate test cases at
   `poc/test/r09-consent-gate.test.mjs:76-95`):
   (a) **File set, wrong spelling:** `PORTFOLIO_CONSENT=true` (and
   separately unset) **with** `PORTFOLIO_CONSENT_FILE` still set. Expect
   consent **still enforced** — the store is built, and check 1's detailed
   denial repeats without provisioned coverage. A wrong spelling does
   *not* restore pre-consent behavior while the file variable remains set;
   this is the file-alone-enforces warning of §1, and it must be observed,
   not assumed.
   (b) **Explicit opt-out:** `PORTFOLIO_CONSENT=0` **with**
   `PORTFOLIO_CONSENT_FILE` still set. Expect pre-consent behavior
   (consent keys absent — admission exactly as before this feature),
   confirming `0` is the only opt-out.
   (c) **`1` without a file:** `PORTFOLIO_CONSENT=1` with
   `PORTFOLIO_CONSENT_FILE` unset or empty. Expect startup to fail loud
   (`portfolio.mjs:434-437`).
   Restore the correct preview env afterwards.
6. **Corrupt ledger fails closed (observed, not assumed).** On preview,
   write garbage into the preview ledger and recreate. Expect startup to
   fail loud (container down, `invalid-ledger`) with the previous container
   still present as the rollback target — do not delete it first. Also
   observe, if reachable on preview, corruption introduced while running:
   the next admission returns `503` with the fixed ledger-unavailable
   message and no diagnosis runs; a running job's watch aborts closed.
   Record whichever behavior was actually observed. Repeat the startup
   expectation with a ledger padded past 1 MiB: refused at startup.
7. **Permissions.** `stat` shows the ledger, the head file, and the denial
   file at `0600`, the consent directory not world-listable (mode `0700`,
   owned by the container uid), and no `.tmp-*` residue in the directory.
8. **CLI pre-check only (no mid-run watch).** The local `diagnose.mjs`
   entrance passes only the store to the mode runners
   (`poc/bin/diagnose.mjs:202-205`, `:221`, `:244`, `:265`) and never a
   `consentRecord`; a store-only call performs a pre-run record check but
   opens no mid-run watch (`poc/src/modes.mts:472-475`: `consentRecord ===
   undefined` is a no-op gate). On preview, start a `diagnose.mjs` run,
   revoke its record mid-run from another process, and record the outcome:
   expect the run to **continue** (this limitation is the expected result,
   not a pass for revocation). By contrast `diagnose-shared.mjs` supplies a
   per-call `consentRecord` getter (`poc/bin/diagnose-shared.mjs:19-31`),
   so its runs are watched and must abort at the next tick or skew window
   (check 4). Do not cite a `diagnose.mjs` run as mid-run revocation proof.
9. **Single-writer sign-off.** Before production recreation, record a
   sign-off that exactly one writer process will point at the production
   ledger file (§2 item 4; cross-process constraint D6 standing): the
   active container is the only writer, preview and manual containers use
   separate files or are stopped, and the previous container will not run
   against the new ledger concurrently. [OWNER: sign-off name and date —
   undecided.]

## 5. Operational duties

- **Pruning has a store API now; rotation does not, and neither runs
  automatically.** Since AL33 the store exposes
  `pruneExpired(now, options)` (`web-consent-store.mjs:626-660`): it removes
  only records expired (active) or revoked at least `retentionDays`
  (default 30 days, `:533`) before the given `now`, never valid or
  not-yet-valid records, and writes nothing when nothing is prunable.
  Nothing in `poc/bin` or `poc/src` outside the store calls it — there is
  no scheduler, CLI wrapper, or automatic-on-add/mutation pruning — so
  expired and revoked records still accumulate until an operator invokes
  it (offline via the store API) or prunes by offline edit. The denial
  JSONL is still append-only with no rotation and no size cap. The
  practical bound matters: the ledger read refuses files over 1 MiB, so an
  unpruned ledger eventually fails startup closed. That is an availability
  incident, not a security hole, but it is a certain one if nobody prunes.
  Duty: on a daily or weekly cadence, check ledger size (keep it well
  under 1 MiB), prune by calling `pruneExpired` offline or by offline edit
  while stopped plus recreation, keep a `0600` backup of the last-good
  ledger before every edit, and confirm startup succeeds after the edit
  (a corrupt edit means the service stays down, by design). Alert at
  roughly 512 KiB of ledger size — half the 1 MiB startup-refusal bound —
  so pruning is scheduled before the bound is reached, not after a failed
  start. [OWNER (D2): who invokes `pruneExpired` offline, and on what
  cadence (daily/weekly) — undecided; there is no scheduler or CLI wrapper
  in `poc/bin` today (grep: no caller outside the store module and tests),
  so the invocation procedure itself must be recorded before enablement.]
  Rotate the denial JSONL by the same offline-while-stopped procedure: the
  append sink has no rotation and no size cap
  (`createFileConsentAppendSinkIO`, `web-consent-store.mts:1139-1193` —
  append plus fsync only, recreating an absent file at `0600` at
  `:1157-1167`), so while stopped, rename the log aside for archive and
  let the sink recreate it at `0600` on the next denial; never truncate or
  edit it in place under a running writer.
- **Review the denial log.** A consent-loss job failure appends one JSONL
  denial row (`schemaVersion`, `id`, `deniedAt`, `targetHost`, `reason`,
  `operator` — username only, never credentials or IPs), but only for the
  enumerated denial reasons; stale-check and check-error failures earn no
  row. Append failure is swallowed by design so it never masks the job
  failure, which means denial-log loss is silent: monitor the file for
  growth, for unexpected silence, and for reasons that indicate provisioned
  coverage lapsing (`expired`, `revoked`). Treat a growing denial log as an
  operations signal, not noise.
- **Know what is not logged.** No execution-audit trail is wired in
  production: the store can append audit entries (`appendAuditEntry` /
  `appendAuditStart` / `appendAuditEnd`, `web-consent-store.mjs:708-710`,
  backed by `:676-684`), but the portfolio builds the store with only a
  denial log (`poc/bin/portfolio.mjs:417-420`) and no production caller
  invokes the audit appenders (measured 2026-12-14: no caller outside the
  store module and tests). There is therefore no persisted record of which
  consent record authorized which executed diagnosis — only denials. Do
  not promise an execution trail this deployment does not keep. Consent
  paths store no passwords, hashes, tokens, or source IPs; the ledger
  holds usernames and diagnosed hostnames, and denial rows hold usernames
  and target hosts.
- **Ledger authenticity: Tier A+B implemented; Tier C residual (AL11 F4,
  partially fixed).** Each record now carries an HMAC-SHA256 integrity
  value verified on every read, and the ledger is format v2: a
  generation-chained head MACs the whole record set, and (as wired in
  `portfolio.mjs:443-448`) a separate head file holds the latest
  generation (`web-consent-store.mts:21-34`). Format-valid tampering
  without the key — extend `expiresAt`, add a target host, delete or
  reorder a record, roll back the ledger file alone — fails closed as
  `invalid-ledger`. The residual is Tier C: a **simultaneous** rollback of
  ledger and head file together is not detectable locally, because no
  external anchor exists (`web-consent-store.mts:33-34`;
  `portfolio.mjs:400-401`). Two duties follow. First, write access **plus
  the integrity key** still equals grant authority (anyone holding both
  can mint perfectly valid records), so key custody below is load-bearing
  alongside the `0600`/`0700` premise (§2). Second, generation/head
  backups must be taken and restored as a matched pair while stopped —
  restoring one file without the other (or a pair from different
  generations) fails startup by design, and restoring a matched older
  pair silently rewinds consent state (Tier C residual); treat any
  unexplained generation decrease as an incident.
- **Integrity key custody and rotation (= rebuild).** The key
  (`SECURI_CONSENT_INTEGRITY_KEY`, §1) lives only in the `0600` env file on
  the VPS console, like the other consent variables; whoever holds it can
  forge consent records that verify (§7 F4). There is no in-place
  rotation: changing the key invalidates every existing record HMAC and
  head MAC, and all reads fail closed. To rotate (or recover from a lost
  key), stop the service, provision a fresh ledger under the new key
  offline (re-provision the still-valid records per §3, or start from an
  empty ledger), replace ledger and head file **together**, and recreate;
  the old pair cannot be carried over. [OWNER: key custodian and backup
  location for the rebuild material — undecided; do not store the key in
  git or in this document.]
- **v1 ledgers must be migrated before first v2 startup.** A pre-existing
  non-empty v1 (`schemaVersion: 1`) ledger is rejected at startup until
  migrated (`portfolio.mjs:402-403`; read path refuses v1 for non-write
  operations at `web-consent-store.mts:1418-1421`). Procedure: while
  stopped, invoke the store's `migrateLedger()` offline
  (`web-consent-store.mts:1535-1552`; no CLI wrapper exists in `poc/bin`),
  which rewrites a verified v1 ledger as generation 1 of v2, then recreate
  and confirm startup. An empty v1 ledger needs no migration (it reads as
  the empty state, `:1410-1417`). Hand-editing a v1 file into v2 shape is
  not a substitute: the head MAC and per-record integrity must validate
  under the configured key.
- **fsync: present in the current adapter, on both paths (AK314 item 1
  mitigated in code).** The two adapters this runbook previously described
  are now one: the pre-AL31 portfolio adapter (same-directory `0600` temp
  file + rename, no fsync — the AK314-era production path) was removed,
  and `buildConsentStore` wires the store module's
  `createFileConsentLedgerIO` into production (`poc/bin/portfolio.mjs:414-420`).
  That adapter writes the `0600` temp file, calls `handle.sync()` (fsync)
  before replacing the handle, renames, then fsyncs the directory
  (`web-consent-store.mjs:468-479`, `syncDirectory` at `:358-366`); the
  denial sink fsyncs per appended row (`:511-512`). There is still no
  separate `fdatasync` call — `handle.sync()` is the fsync used. Residual
  caveats, stated plainly: durability then depends on the host filesystem
  and mount honouring fsync (an operator choice, §2); if the directory
  sync after a successful rename fails, the write reports an error even
  though the rename already replaced the ledger (`:478-486` — the
  temp-file cleanup unlink then misses silently), so re-read the ledger
  instead of assuming the write did not land. After any host crash, still
  verify the ledger parses and check coverage before announcing
  availability; a torn file fails closed (`invalid-ledger` startup
  refusal or `503`).
- **Invitee removal.** When a Basic user is revoked (AK284 flow), that
  username stops admitting anything immediately at the next admission
  (owner filter), but their records — detailed and checkbox alike — remain
  in the ledger. Prune them at the same time as the credential revocation,
  with the backup-and-recreate procedure above.
- **Operator CLI caution.** The local `diagnose-shared` entrance, when a
  store is configured, accepts the first record allowing `passive-check`
  for any `consenterId`, with no detailed-kind check. Do not treat a CLI
  run as proof that detailed coverage exists for a named invitee; only the
  routes admission gate proves that.
- **Rollback.** Disable the gate by setting `PORTFOLIO_CONSENT=0` — the
  only opt-out, effective even while `PORTFOLIO_CONSENT_FILE` remains set —
  **or** by removing `PORTFOLIO_CONSENT_FILE` (and any `=1`) from the env
  file / creation arguments; then recreate the container — a restart alone
  does not pick up the env change. **Removing or unsetting
  `PORTFOLIO_CONSENT` alone no longer disables consent:** with the file
  variable still set, every value other than `0` (including unset and
  `true`) keeps the gate on (§1, `portfolio.mjs:427-431`), so a rollback
  that only deletes `PORTFOLIO_CONSENT` silently leaves enforcement in
  place. The ledger and head files remain untouched on their mount for
  later re-enablement or inspection; rollback does not delete them.
  After rollback, confirm pre-consent behavior (admission by allowlist and
  mode rules only) and `GET /healthz` — the confirmation is what proves
  the gate actually went off. To roll back a bad ledger edit instead,
  restore the last-good `0600` backup ledger **and its matched head file**
  while stopped and recreate (§5 authenticity bullet: a mismatched pair
  fails startup); a corrupt ledger left in place keeps the service down by
  design.

## 6. Gate: separate approval required, and measured fulfilment

Enablement requires **separate user approval**. AK314 item 1 (fsync) is
now mitigated in code on the production path (§5), so it no longer needs
to be carried as an accepted risk on fsync-absence grounds; the remaining
risks to record in the approval are: no wired execution-audit trail (§5),
pruning available only as an uninvoked store API and no denial-log
rotation, with a 1 MiB startup-refusal bound (§5), no cross-process lock
(single-writer operational constraint D6 standing, §2/§7 F3), ledger
authenticity Tier A+B only with the Tier C joint-rollback residual
(§5/§7 F4), the gate enabling on `PORTFOLIO_CONSENT_FILE` alone so a
leftover file variable enforces unexpectedly (§1), the operator CLI's
any-consenter passive
acceptance (§5), and no code maximum duration for operator-provisioned
records (§3).

**This runbook alone does not authorize enabling consent anywhere.** Writing
and revising it changed no code, set no environment variable, added no
mount, and touched no production system. The old checklist is replaced by
the measured fulfilment table below — read it as "what the code and
installer support today", not as enablement steps. "Not evidenced" means
not evidenced in the code/installer as measured on 2026-12-14; an operator
may still discharge such a row by a recorded operational act (approval
record, provisioned directory, smoke-check log), but that act is outside
what this document can attest.

| Prerequisite | Code / installer support today (measured 2026-12-14) | Fulfilled? |
|---|---|---|
| Separate user approval, accepted risks recorded | No code artefact can evidence this | Not evidenced — record required |
| Persistent writable bind mount (§2) | Installer prep exists: `SECURI_CONSENT_DIR` → read-write bind at `/run/securi-consent`, active container only (`install-public-replay.sh:135-140`); unset = no mount, consent still off | Partially — mechanism ready, directory/env provisioning not evidenced, preview gets no mount |
| Directory `0700`, ledger/denial `0600`, loose modes refused | Enforced by adapter (AL31): `web-consent-store.mjs:348-357`, `:447-450`, `:508-510`; portfolio startup fails closed (`portfolio.mjs:421-423`) | Yes, in code (directory itself must be pre-created; no `mkdir`) |
| fsync durability (AK314 item 1) | Temp-file fsync + rename + directory fsync; denial append fsync per row (`web-consent-store.mjs:475`, `:479`, `:358-366`, `:512`) | Yes, in code (subject to host filesystem honouring fsync, §5) |
| Detailed coverage provisioned offline (§3) | Ledger format + store API support it; checkbox path correctly cannot mint detailed coverage (`web-audit-routes.mjs:547-562`) | Not evidenced — per-invitee provisioning required |
| §4 smoke checks on preview, results recorded | Unit coverage exists for parts (permissions, watch, prune); the seven preview checks themselves were not run for this revision | Not evidenced — must be run and recorded before enablement |
| Prune duty operable (§5) | `pruneExpired` API exists, default 30-day retention (`web-consent-store.mjs:533`, `:626-660`); no production caller/scheduler/CLI | Partially — manual offline invocation operable, automation absent |
| Denial-log rotation / review duty | Append-only JSONL, fsync per row, no rotation or size cap (`web-consent-store.mjs:502-519`) | No — operator procedure required |
| Execution-audit trail (§5) | Appenders exist in store (`:708-710`); portfolio wires only `denialLog`, no production caller | No — unwired |
| Single writer per ledger (§2) | In-process serialization incl. cross-store (AL22, `:380-421`); no cross-process lock | Partially — operational constraint remains |
| Ledger authenticity (F4) | Tier A+B in code: per-record HMAC + v2 generation-chained head + separate head file wired in portfolio (`web-consent-store.mts:21-34`; `portfolio.mjs:443-448`); no Tier C external anchor | Partially — Tier A+B implemented, Tier C joint ledger+head rollback residual must be accepted in the approval (§5/§7) |
| Integrity key provisioned (§1/§5) | Store resolves `SECURI_CONSENT_INTEGRITY_KEY` per operation, fail-closed when missing/short (`web-consent.mjs:396-414`); portfolio passes no explicit key | Not evidenced — custodian/backup and rebuild procedure are owner decisions (§5) |
| Rollback rehearsed (§5) | Corrected rule: `PORTFOLIO_CONSENT=0`, or remove `PORTFOLIO_CONSENT_FILE`, plus recreate (`portfolio.mjs:427-431`); removing `PORTFOLIO_CONSENT` alone does not disable while the file remains set | Not evidenced — rehearse the corrected rollback on preview (§4 check 5) |

## 7. Correspondence: AL11 F1–F5 and AL15 B1–B8

Measured 2026-12-14 against the working tree (unit suites run read-only
with temp files only; see the evidence column). "Fixed" means the
behaviour is in the current code and its test passes; "partial" and
"unfixed" are stated as such rather than rounded up.

| Item | Finding | Status today | Evidence |
|---|---|---|---|
| AL11 F1 | Loose ledger permissions accepted on the portfolio path | **Fixed (AL31).** Portfolio's own adapter abolished; `createFileConsentLedgerIO` rejects loose file/directory on the production path too | `portfolio.mjs:414-423`; anomaly suite "権限 (portfolio 経路) [AL11-F1]" pass; `portfolio.test.mjs` loose-permissions test pass (run with `SECURI_OWN_HOST` set) |
| AL11 F2 | Watch called with unspecified `diagnosisKind` skipped the kind check entirely | **Fixed.** Unspecified kind is forwarded and denied as `diagnosis-kind-not-allowed` (consent-validity reasons still take precedence) | `web-consent-watch.mjs:11-13`, `:120-130`; `web-consent.mjs:533-535`; watch + anomaly F2 tests pass |
| AL11 F3 | Cross-store concurrent writes: revocation resurrects / added record silently lost | **Partially fixed (AL22); cross-process constraint (D6) standing.** Same-process stores sharing a ledger path or ledger object are serialized. Cross-process writes still have no lock or conflict detection and can still lose updates silently; the store policy marks cross-process sharing "unsupported" (`web-consent-store.mts:909-918`) | `web-consent-store.mjs:367-421`, `:586-592`; anomaly F3 tests now fail at their harness wait (`both writers must reach write`, 1 !== 2) because the shared-object model is serialized — they no longer reproduce the race, and no cross-process test replaces them |
| AL11 F4 | Format-valid tampering (extend `expiresAt`, add host) accepted | **Partially fixed — Tier A+B implemented, Tier C residual.** Per-record HMAC-SHA256 integrity (key from `SECURI_CONSENT_INTEGRITY_KEY`, at least 32 decoded bytes) plus a v2 generation-chained ledger head and a separate MAC'd head file (wired in portfolio) reject tampering, deletion, reordering, and ledger-only rollback as `invalid-ledger`. Residual: simultaneous ledger+head rollback is undetectable locally (no Tier C anchor), and ledger write access **plus the key** still equals grant authority | `web-consent.mts:556-629` (key decode/resolution); `web-consent-store.mts:21-37` (Tier A+B, Tier C unimplemented), `:1453-1466` (head cross-check), `:1498-1509` (ledger-then-head write); `portfolio.mjs:395-403`, `:443-448` (head file wired, joint-rollback caveat); anomaly suite header records F4 as fixed by HMAC verification (`poc/test/web-consent-anomaly.test.mjs:24-25`) |
| AL11 F5 | No pruning: expired/revoked records accumulate to the 1 MiB bound | **Fixed as an API, not automated (AL33).** `pruneExpired` removes only records expired/revoked ≥ retention (default 30 days); nothing calls it in production | `web-consent-store.mjs:520-565`, `:626-660`; anomaly + store prune tests pass; grep: no caller in `poc/bin`/`poc/src` outside the store |
| AL15 B1–B7 | Individual items of the AL15 review | **Not verified here.** The AL15 report text was not present in the workspace or `/tmp/securi-wave` when this revision was measured (searched 2026-12-14), so titles and per-item status cannot be stated from code alone | Open: supply the AL15 source and re-measure item by item; do not infer B-status from F-status above |
| AL15 B8 | This runbook contained AK314-era claims (fsync absence undistinguished, stale Appendix lines) | **Addressed by this AL38 revision** (pending review): single-adapter fsync reality, installer mount prep, AL31/AL33 behaviour, and re-measured line numbers are now stated | This file; Appendix A re-measured 2026-12-14 |

Measured test state on 2026-12-14 (read-only execution, temp files only):
`web-consent-anomaly` + `web-consent-store` + `web-consent-watch` suites:
105 pass / 3 fail — the 3 failures are exactly F4 (tamper accepted) and
the two F3 harness cases described above. The single portfolio
loose-permissions test passes when `SECURI_OWN_HOST` is set in the
environment. These results describe the suites, not a preview or
production smoke run (§4 remains unevidenced, §6). *(Historical AL38
measurement: its F4 failure is superseded by the Tier A+B implementation
in the F4 row above; the suites were not re-run for the gate correction,
so no new pass/fail count is claimed here.)*

## Appendix A. Code verification (env vars, defaults, ranges)

Runtime `.mjs` files as read for this runbook (re-measured 2026-12-14,
AL38). `.mts` twins exist beside them; AK314 spot-checked the routes
gate identical in both. Line numbers describe the shared uncommitted
tree as measured and will drift.

| Claim in this runbook | Code cite |
|---|---|
| Gate enabled iff `PORTFOLIO_CONSENT==='1'` (file required) OR file set with var `!=='0'`; only `'0'` opts out; otherwise no store | `poc/bin/portfolio.mjs:427-431` (`isConsentGateEnabled`), used at `:510`; CLI likewise at `poc/bin/diagnose.mjs:202-204` |
| `PORTFOLIO_CONSENT_FILE` required and non-empty when `=1`; setting it alone enables the gate | `poc/bin/portfolio.mjs:430`, `:434-437` |
| `PORTFOLIO_CONSENT_INTERVAL_MS` integer `10..60000`, parsed with `Number()` | `poc/bin/portfolio.mjs:405-412` |
| Watch interval bounds `10..60000` and effective default `5000` ms when unset | `poc/src/web-consent-watch.mjs:42-46` (min `:42`, max `:44`, default `:46`), applied at `:160` |
| `SECURI_CONSENT_INTEGRITY_KEY`: decoded at least 32 bytes; prescribe 64 hex; missing/short fails closed | `poc/src/web-consent.mjs:98` (env name), `:361` (minimum), `:396-414` (resolution); store reads it per operation (`poc/src/web-consent-store.mts:140-145`); portfolio passes no explicit key (`poc/bin/portfolio.mjs:444-448`) |
| `PORTFOLIO_CONSENT_HEAD_FILE` default `<consent file>.head.json`; Tier B head cross-check and ledger-then-head write | Default `poc/bin/portfolio.mjs:443`; cross-check `poc/src/web-consent-store.mts:1453-1466`; write order `:1498-1509`; Tier C residual `:33-34` |
| CLI `diagnose.mjs` is pre-check only (store, no `consentRecord`); `diagnose-shared.mjs` watches via per-call getter | `poc/bin/diagnose.mjs:202-205`, `:221/:244/:265`; no-op gate `poc/src/modes.mts:472-475`; watched getter `poc/bin/diagnose-shared.mjs:19-31` |
| `PORTFOLIO_CONSENT_TTL_HOURS` integer `1..8760`, converted to ms | `poc/bin/portfolio.mjs:398-405` |
| Checkbox TTL default 24 h when unset | `poc/src/web-audit-routes.mjs:115`, applied at `:557` |
| Denial file: env or `<consent file>.denials.jsonl` (empty falls back) | `poc/bin/portfolio.mjs:416` |
| Ledger max `1024 * 1024` bytes; regular-file check | `poc/src/web-consent-store.mjs:282`, check at `:444-445` |
| Hardened read: `O_NOFOLLOW`, `O_NONBLOCK`, `ENOENT` = empty ledger; loose file/dir refused | `poc/src/web-consent-store.mjs:326-327` (flags), `:435-450` (open/checks), `:348-357` (directory `0700`) |
| Write: `<file>.tmp-<uuid>`, `wx`, mode `0600`, fsync, rename, directory fsync, unlink on error | `poc/src/web-consent-store.mjs:468-487` (temp `:470`, `wx` `0600` `:473`, `handle.sync()` `:475`, rename `:478`, `syncDirectory` `:479`, cleanup `:484`); `syncDirectory` at `:358-366` |
| Denial append: `0600` on creation, loose existing file refused, fsync per row | `poc/src/web-consent-store.mjs:502-519` (open `:505`, mode check `:508-510`, `handle.sync()` `:512`) |
| Startup validation read (`listAll()`), corrupt or loose ledger fails startup | `poc/bin/portfolio.mjs:421-423` |
| Unset interval/TTL keys omitted from settings | `poc/bin/portfolio.mjs:426-427`, spread at `:513-517` |
| fsync present: `handle.sync()` in ledger write, directory sync, denial append; no separate `fdatasync` | `poc/src/web-consent-store.mjs:361`, `:475`, `:512`; the pre-AL31 portfolio adapter (no fsync) no longer exists — production wires the store adapters at `poc/bin/portfolio.mjs:414-420` |
| Audit settings require Basic auth | `poc/bin/portfolio.mjs:219` |
| Unauthenticated `401` before routes; only `GET\|HEAD /healthz` exempt | `poc/bin/portfolio.mjs:233-253` (healthz `:233-242`, `401` `:250-253`) |
| Consent coverage filtered to `record.consenterId === owner` | `poc/src/web-audit-routes.mjs:494-496` |
| Ledger-load failure at admission returns `503` | `poc/src/web-audit-routes.mjs:498-500` (second `503` for checkbox-record failure at `:565-568`) |
| `detailedMode` = undefined, `detailed`, or `public-detailed` | `poc/src/web-audit-routes.mjs:520` |
| Proof-verified methods set (`dns-txt` and peers) | `poc/src/web-audit-routes.mjs:521` |
| Detailed governing record needs `passive-check` plus proof-verified or non-passive kind | `poc/src/web-audit-routes.mjs:522-526`, governing selection at `:530-545` |
| Checkbox record: `authorized-agent`, `manual-review`, `passive-check`, exact host, TTL expiry | `poc/src/web-audit-routes.mjs:553-562` |
| Admission denial status default `400` (dashboard helper) | `poc/src/web-audit-routes.mjs:284` |
| Successful admission redirect `303` | `poc/src/web-audit-routes.mjs:179-182` |
| Denial row on consent-loss job failure; append errors swallowed | `poc/src/web-audit-routes.mjs:367-380` |
| Runtime watch requires `passive-check` | `poc/src/web-audit.mjs:388-395` (`diagnosisKind: 'passive-check'` at `:390`) |
| Subpage crawl additionally requires `link-check`, else skip closed | `poc/src/web-audit.mjs:665-678` (verdict at `:670`) |
| Absent mode on own host runs detailed stages | `poc/src/web-audit.mjs:340` |
| Unspecified watch `diagnosisKind` fails closed (AL11 F2) | `poc/src/web-consent-watch.mjs:11-13`, `:111-130`; kind denial in `poc/src/web-consent.mjs:533-535` |
| Diagnosis-kind and actor-kind vocabularies | `poc/src/web-consent.mjs:22-31` (`DIAGNOSIS_KINDS`), `:33-37` (`CONSENT_ACTOR_KINDS`) |
| Ownership-verification methods enum | `poc/src/web-consent.mjs:39-45` |
| Record keys (unknown-field rejection); `expiresAt > consentedAt` | `poc/src/web-consent.mjs:311-325`, `:346-348` |
| Half-open validity window and deny-reason order | `poc/src/web-consent.mjs:10`, `:485-517` (check logic), kind check `:522-537` |
| Ledger format `{schemaVersion: 1, records: [...]}`; duplicate ids and bad records are `invalid-ledger` | `poc/src/web-consent-store.mjs:190-242` (keys `:191`, parse `:198-242`) |
| Store validates whole text, writes once, serializes in-process (incl. cross-store same-process, AL22); cross-process locking is caller's duty | `poc/src/web-consent-store.mjs:249-266` (serialize/validate), `:380-421` (queue), `:586-592` (store wiring + cross-process note), mutations `:596-660` |
| Prune API exists, no production caller (AL11 F5 / AL33) | `poc/src/web-consent-store.mjs:520-565` (header, default retention `:533`), `:626-660`, exposed at `:697`; no caller in `poc/bin`/`poc/src` outside the store (grep, 2026-12-14) |
| Execution-audit appenders exist but need a configured sink; portfolio wires only `denialLog` | `poc/src/web-consent-store.mjs:676-692`, exposed at `:708-711`; `poc/bin/portfolio.mjs:417-420` |
| Operator CLI accepts first `passive-check` record for any consenter | `poc/bin/diagnose-shared.mjs:19-27` |
| Sakura container `--read-only`, tmpfs `/tmp`, read-only replay bind; optional consent bind (active only) | `poc/deploy/sakura/install-public-replay.sh:145-150` (create flags), consent guard `:15-42`, mount `:135-140` |
| Basic image stages consent modules; runs as `USER node`; no consent volume | `poc/deploy/cloud-run/Dockerfile.basic:16` (COPY incl. `web-consent-store.mjs`), `:22` |

## Appendix B. Code-versus-AK314 discrepancies and clarifications

Core names in AK314 §5 still match the code. Two AK314-era values no
longer do and are corrected throughout this revision: the gate is no
longer exact-`1` only (file-alone also enables; only `0` opts out,
`portfolio.mjs:427-431`), and the interval range is `10..60000` with watch
default `5000`, not `10..600000`/`30000`. The remaining AK314 values still
match (file required when `=1`, TTL `1..8760` with 24 h routes default,
denial-file fallback, 1 MiB cap, 0600 writes). The differences below are
precision items where the runbook states the code behavior more exactly
than AK314 §5; item 7 records the gate change itself. The gate change is
fail-closed (it enables enforcement in more configurations), but the old
rollback instruction built on it was unsafe and is corrected in §5.

1. **Absoluteness is guidance, not enforcement.** AK314 §5.1 writes the file
   and denial-file values as absolute paths. The code checks only non-empty
   (`PORTFOLIO_CONSENT_FILE`, `portfolio.mjs:409`) and `env || fallback`
   (`PORTFOLIO_CONSENT_DENIAL_FILE`, `portfolio.mjs:416`); a relative path
   would be accepted and resolved against the process working directory.
   This runbook requires absolute paths operationally (§1, §2) and records
   that the code does not enforce them.
2. **Interval default lives in the watch, not the portfolio.** AK314 §5.1
   annotated the interval env as optional with "default in watch = 30000";
   the current watch default is `5000` and the accepted range is
   `10..60000` (`portfolio.mjs:405-412`). The chain is unchanged:
   portfolio omits the key when the env is unset (`portfolio.mjs:454-455`),
   routes forward `undefined`, and the watch applies
   `DEFAULT_RECHECK_INTERVAL_MS = 5_000`
   (`poc/src/web-consent-watch.mjs:46`, used at `:160`). Cited exactly in
   Appendix A.
3. **Consent-on without audit hosts validates but gates nothing.** AK314 §3
   correctly notes the file is required when `=1` "even without audit
   hosts". Additionally, with `PORTFOLIO_AUDIT_HOSTS` unset the built store
   is discarded (`loadPortfolioAuditSettings` returns no settings,
   `portfolio.mjs:510-511`, store built at `:510`), so startup still fails
   on a corrupt/oversize ledger while no route is ever consent-gated.
   Recorded in §1 so an operator does not mistake a running container for
   a gated one.
4. **Companion vars are inert while consent is off.** AK314 §3 lists the
   companion ranges; they are parsed only inside `buildConsentStore`,
   reached only when the gate is enabled (`portfolio.mjs:427-431`, `:510`;
   parse calls at `:438-439`). A malformed interval/TTL therefore fails
   startup only when consent is on, and is ignored otherwise. Recorded in
   §1. Note the gate-on condition now includes the file variable alone:
   with `PORTFOLIO_CONSENT_FILE` set and `PORTFOLIO_CONSENT` unset, a
   malformed interval fails startup even though no consent variable was
   deliberately enabled.
5. **`Number()` parsing accepts non-decimal spellings.** As AK314 §3 notes
   (`0x10` parses, still range-checked; `portfolio.mjs:407`, `:416`). The
   runbook warns against relying on exotic spellings rather than changing
   the AK314 statement.
6. **Superseded by AL31/AL33/AL38 (not an AK314 precision item).** Three
   AK314-era statements no longer hold and were corrected in this
   revision: the portfolio file adapter described by AK314 §1 (no fsync,
   loose ledger accepted until first write) was replaced by the store
   adapters, which fsync and refuse loose modes (§1, §2, §5); "no
   pruning" (AK314 item 4) is now "pruning API exists, uninvoked in
   production" (§5, §7 F5); and "no consent mount in the Sakura
   deployment" is now "optional preparation-only bind via
   `SECURI_CONSENT_DIR`, active container only, consent still off by
   default" (§2, §6).
7. **Gate semantics changed (readiness-audit correction).** The AK314-era
   and AL38-era statement "off unless exact `PORTFOLIO_CONSENT=1`" no
   longer holds. `isConsentGateEnabled` (`portfolio.mjs:427-431`, shared by
   web settings and `diagnose.mjs`) enables enforcement when `=1` (file
   required) **or** when `PORTFOLIO_CONSENT_FILE` is set with the variable
   not `'0'`; only `'0'` opts out. Consequences corrected in this revision:
   the §4.5 wrong-spelling expectation (a wrong spelling with the file set
   still enforces), the §5 rollback (`=0` or remove the file variable,
   plus recreate — removing `PORTFOLIO_CONSENT` alone no longer disables),
   and every exact-`1` restatement in §1/§6/Appendix A. The interval range
   (`10..60000`, watch default `5000`) and the `SECURI_CONSENT_INTEGRITY_KEY`
   / `PORTFOLIO_CONSENT_HEAD_FILE` rows are likewise current-code values,
   not AK314 values.


