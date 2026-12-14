# Restart semantics (T15)

Verdict: **diagnosis jobs are not persisted. A server restart loses every
queued, running, and completed job.** There is no resume, no replay, and
no recovery path. After a restart, a pre-restart job id answers exactly
like an id that never existed. Nothing crashes.

Evidence: `poc/test/restart-semantics.test.mjs` (4 tests, all passing;
run from `poc/` with `SECURI_OWN_HOST=example.test node --test
test/restart-semantics.test.mjs`). A restart is simulated with two
sequential `createPortfolioServer()` instances that share nothing except
the on-disk report directory and the configured credentials.

## Where job state lives

[src/web-audit-routes.mjs](../poc/src/web-audit-routes.mjs) creates all
job state inside `createAuditRoutes()`, per instance:

| State | Location | Survives restart? |
|---|---|---|
| Job records (target, mode, state, report, PDF bytes, expiry) | `jobs` Map, line 158 | **No** |
| Single-runner flag and 10 s inter-audit throttle | `running` / `nextStart`, lines 186–187, 13 | **No** (reset; a fresh instance may start an audit immediately) |
| 20-job storage slots | `maxJobs`, line 14; counted from `jobs.size` | **No** (all slots freed) |
| 30-minute retention expiry | `retentionMs`, line 15 | Moot — records are gone before expiry matters |
| Public DNS proof key | `proofKey`, line 159: `proofSecret ?? randomBytes(32)` | **No**, unless `proofSecret` is configured (see below) |
| Basic credential hashes | `hashes` Map built from config at startup, [bin/portfolio.mjs](../poc/bin/portfolio.mjs) lines 127–130 | Re-derived from configuration each startup |
| Static portfolio report (`report.html` / `report.pdf`) | `reports` Map re-read from disk at startup, lines 190–193 | **Yes** (file-backed) |
| Consent ledger (only when `PORTFOLIO_CONSENT=1`) | File adapter re-reads the ledger file on every store call ([bin/portfolio.mjs](../poc/bin/portfolio.mjs) lines 396–430; `poc/src/web-consent-store.mjs` line 278) | **Yes** (file-backed), but jobs referencing consent records do not survive |

The run path performs no filesystem writes for jobs: admission is
`jobs.set(...)` (line 455) and completion assigns `record.report` /
`record.pdf` / `record.state` on the in-memory record (lines 262–265).
There is nothing to recover from because nothing was ever written down.

## Post-restart behavior per job state

For every pre-restart id — queued, running, or completed — the fresh
instance has no record, so the single guard at lines 207–211
(`!record || record.owner !== owner || expired`) fires identically:

| Request on the fresh instance | Result |
|---|---|
| `GET /results/<id>` | 404, HTML audit page with `診断結果が見つかりません。` |
| `GET /results/<id>/status` | 404 with the same HTML page (not JSON) |
| `GET /results/<id>/report.html` | 404, same page |
| `GET /results/<id>/report.pdf` | 404, same HTML page (not PDF bytes) |
| `GET /results/<id>/run` | 404, same page |
| `POST /results/<id>/run` (any Origin) | 404, same page, no redirect, **audit never starts** |

All of these bodies are byte-identical to one another, to the
wrong-owner 404 on a live instance, and to a random never-existing id
(all asserted in the tests). Restart loss creates no existence oracle:
an observer cannot distinguish "lost in a restart", "never existed",
"belongs to another user", or "expired" (all four take the same branch).

One pre-restart nuance disappears with the restart: on a live instance,
`GET /results/<known-id>/run` falls through the audit routes to the
portfolio shell's plain-text 404 (`Not found.\n`,
[bin/portfolio.mjs](../poc/bin/portfolio.mjs) lines 236–240), which
differs from the HTML page an unknown id gets. After a restart every id
is unknown, so every id gets the HTML page.

Unauthenticated requests still get 401 before any of this: the
authenticator runs ahead of the audit routes, so a restart does not
leak whether an id existed. `/healthz` keeps answering `ok` without
auth on the fresh instance (lines 202–211).

## Running jobs: orphan semantics

A running job exists only as an in-flight `await runAudit(...)` inside
its `POST /run` request handler (web-audit-routes.mjs lines 212–291).
There is no checkpoint, queue file, or resumable token. On a real
process restart the promise and its HTTP response die with the process;
the client sees a dropped connection for `/run` and, on its next
`/status` poll, the HTML 404 above. The bundled progress script treats
a 404 status poll as terminal — it stops polling and shows
`診断情報を取得できませんでした。トップページから再試行してください。`
(lines 49–53) — so a browser left open across a restart ends in a
"retry from the top page" message, not an infinite spinner and not a
crash. The scan's partial work is discarded; resubmission starts a
brand-new job under a brand-new id.

Test boundary (honest limit): the running-job test keeps the old
instance alive with its audit stub held, then probes a replacement
instance. It proves the replacement cannot see, resume, or start the
orphaned id, and that a late completion in the old instance never
becomes visible on the replacement. The dropped-response behavior of an
actual OS-level process kill is inferred from the code (awaited in the
handler, nothing persisted), not observed in a subprocess.

## Cookie-less Basic-auth implications

There is no session to lose. `createBasicAuthenticator`
([bin/portfolio.mjs](../poc/bin/portfolio.mjs) lines 116–161) verifies
the `Authorization: Basic` header independently on every request
against hashes parsed from configuration at startup; a search of
`poc/src` and `poc/bin` finds no `Set-Cookie` anywhere, and the tests
assert `set-cookie` is absent on dashboard and 404 responses. The same
holds for the other modes: Cloudflare Access and IAP verify a fresh
JWT's signature per request (lines 72–106, 163–179) and also set no
cookie.

Consequences of a restart for auth:

- **Transparent.** The same credentials work immediately on the fresh
  instance; nobody is logged out, because there is no server-side
  session. Browsers cache Basic credentials per realm/origin outside
  the server's control, so a restart is invisible until a job URL 404s:
  a bookmarked `/results/<id>` link then shows the not-found page, not
  a login loop.
- **Not a revocation mechanism.** Restarting does not invalidate a
  leaked password — the new instance re-derives the same hashes from
  the same configuration. Revoking a user means changing
  `basicCredentials` (and restarting so the new hashes load).
- **Ownership survives, jobs do not.** The verified username is the
  `owner` key on each record. That check works normally for jobs
  created after the restart (tested: another user still gets the 404
  page for a post-restart job); it simply has no pre-restart records
  left to guard.
- The scrypt concurrency counter (`deriving`, line 131) also resets,
  which is inconsequential: it is a per-instance load shedder, not
  state worth keeping.

## Other per-instance resets worth knowing

- **Public verification proofs rotate.** With `allowPublicChecks` and
  no configured `proofSecret`, `proofKey` is `randomBytes(32)` per
  instance (line 159). A DNS-TXT challenge issued before a restart
  therefore fails verification after it: the fresh instance recomputes
  a different expected value, the verified job goes to `failed`, and
  the audit is never called (tested). Configure `proofSecret` if
  pending challenges must survive restarts.
- **Throttle and capacity reset.** The 10 s gap after an audit start
  and the 20-job cap both restart from zero; a fresh instance admits a
  new job immediately even if the old one ran an audit seconds earlier
  (tested implicitly by completing a job right after restart).

## Operational consequences

- **Redeploys and restarts lose all diagnosis results**, including
  completed reports users have not downloaded yet. The result PDF/HTML
  exist only in the instance's memory (30-minute retention within one
  lifetime). Users must download before a restart; support should
  expect "the link says not found" after any deploy.
- **Replicas do not share jobs.** Because the Map is per-instance, two
  concurrently running instances are two disjoint job universes: a job
  admitted on one instance 404s on the other even with no restart. Any
  multi-instance deployment needs sticky routing per job or a shared
  store; the current code provides neither.
- **No migration is possible from the outside.** There is no export,
  replay, or rehydration endpoint; recovery from a restart is
  resubmission by the user.

## What a restart does not affect

- `/healthz` liveness (unauthenticated, stateless).
- The static portfolio report files, re-read and re-validated
  (size/symlink checks) from the report directory at every startup.
- Basic/JWT authentication, for the reasons above.
- The consent ledger file, when the opt-in consent store is enabled.
  New jobs re-check coverage against it as usual; only the jobs
  themselves are gone.

No source changes were needed: no crash, hang, or incorrect status was
found in any restart probe. The only fix-worthy item this surfaces is
documentation-level — operators must not promise result persistence
across restarts or replicas.
