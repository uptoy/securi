# Consent supply audit: does production supply `consentRecord` to `createWebAudit`?

Scope: read-only trace of the current tree (`poc/`), following the W4-14
snapshot finding (settings omitted `consentRecord`, `diagnose-shared` passed
none, watch dormant there). No source files were edited for this audit.

## Verdict: GAP (engine dormant by design, production supply absent)

The consent-watch seam inside `createWebAudit` is intentionally opt-in and
works when a caller supplies a record. No production caller supplies one:
there is no env gate, no ledger store instantiation, no routes forwarding,
and no `ConsentRecord` construction anywhere outside tests and the lab
tools. The UI checkbox that a user ticks is never submitted to the server.
Mid-diagnosis revocation therefore cannot happen in production today,
because there is nothing to revoke and nothing watching.

This is a gap, not dormant-by-design, for the production path, because:

1. The product surface promises a consent gate (required checkbox,
   "診断対象の許可" terms) that is client-side only and unenforced.
2. Every sibling opt-in feature in `loadPortfolioAuditSettings` (offline
   revocation, Web-Check, crawl, modern TLS, replay socket) got an env
   gate and a settings key. Consent got neither.
3. A designed-but-unbuilt wiring exists on paper
   (`poc/out/phase2/a5-admin-mode-integration-design.md` §7.2 proposes
   `PORTFOLIO_CONSENT_FILE` + `consentStore`), which reads as planned
   supply, not as a decision to stay dormant.

The engine half is dormant by design (see §2). If the product decides
passive public checks need no owner consent, the honest alternative is
to reframe the checkbox and terms; that decision is listed in §8.

## 1. Production chain trace (current lines)

Production entry is the portfolio server. The chain has three hops, and
`consentRecord` is dropped at every one of them.

### Hop 1: `poc/bin/portfolio.mjs` — settings never contain consent

- `loadPortfolioAuditSettings(env)` ([portfolio.mjs](/Users/m1/Desktop/securi/poc/bin/portfolio.mjs:330))
  returns the settings object at lines 349–403. Keys present (each
  env-gated or absent-when-unset): `reportAudience`, `allowedHosts`,
  `origin`, `verificationOrigin`, `inspectOwnScripts`, `replayOwnPage`,
  `beginDiagnosticLease`, `inspectModernTls`, `inspectCrawl`,
  `inspectWebCheck`/`webCheckFetchJson`/`webCheckBaseUrl`,
  `tlsReference`, `offlineRevocation`, `validateDnssec`,
  `allowPublicChecks`, `allowPublicLookup`, `proofSecret`,
  `dkimByHost`, `advisories`, `productAdvisories`, `kevCatalog`,
  `lifecycle`, `feodo`, `carpathian`, `refreshCarpathian`, `localPsbl`.
- No `consentRecord`, `consentIntervalMs`, consent store, or
  `PORTFOLIO_CONSENT_*` env is read anywhere in the file. A search for
  `consent` over `poc/bin` returns zero hits.
- W4-14 cited line 260 for the settings return; the offline-revocation
  loader has since pushed it to line 349. The omission is unchanged.
- `startPortfolio` passes these settings into `createPortfolioServer`
  ([portfolio.mjs](/Users/m1/Desktop/securi/poc/bin/portfolio.mjs:427)),
  which hands them to `createAuditRoutes(auditSettings)`
  ([portfolio.mjs](/Users/m1/Desktop/securi/poc/bin/portfolio.mjs:190)).

### Hop 2: `poc/src/web-audit-routes.mjs` — explicit allowlist drops it again

- `createAuditRoutes` destructures a fixed parameter list
  ([web-audit-routes.mjs](/Users/m1/Desktop/securi/poc/src/web-audit-routes.mjs:110)).
  Consent parameters are not in the list, so even if hop 1 supplied
  them, they would be discarded here.
- The audit factory call forwards an explicit key list
  ([web-audit-routes.mjs](/Users/m1/Desktop/securi/poc/src/web-audit-routes.mjs:138)):
  `createWebAudit({ allowedHosts, dkimByHost, advisories, ...,
  inspectWebCheck, webCheck, webCheckFetchJson, webCheckBaseUrl,
  webCheckTimeoutMs, webCheckDeadlineMs })`. No consent keys. The
  adjacent comment (line 137) notes an injected `audit` bypasses every
  forwarded flag; there is no injected audit in production.
- The per-job call at `/run` passes only `allowedHosts`, `targetHosts`,
  `publicOnly`, `auditMode`, optional `leaseId`, and `onProgress`
  ([web-audit-routes.mjs](/Users/m1/Desktop/securi/poc/src/web-audit-routes.mjs:228)).
  No per-call consent source, signal, or consent id.
- Form parsing (`readTarget`,
  [web-audit-routes.mjs](/Users/m1/Desktop/securi/poc/src/web-audit-routes.mjs:87))
  reads exactly one `url` and at most one `mode`. Any other field is
  ignored, so no consent value could arrive even if the form sent one.
- Job records created at admission hold only `id`, `owner`, `target`,
  `mode`, `state`, `expires`
  ([web-audit-routes.mjs](/Users/m1/Desktop/securi/poc/src/web-audit-routes.mjs:337)).
  No consent id or attestation timestamp is stored.

### Hop 3: `poc/bin/diagnose-shared.mjs` — passes settings through, still none

- The local CLI loads the same settings and calls
  `createWebAudit(settings)`
  ([diagnose-shared.mjs](/Users/m1/Desktop/securi/poc/bin/diagnose-shared.mjs:15)).
  Because hop 1 omits consent, the shared CLI is also dormant.
  (If hop 1 ever adds a factory key, this CLI would inherit it
  automatically by spread; routes would still need its own change
  because of the destructuring allowlist at hop 2.)
- The Sakura capture fixture
  ([capture-browser-fixture.mjs](/Users/m1/Desktop/securi/poc/deploy/sakura/capture-browser-fixture.mjs:13))
  spreads settings the same way and likewise gets no consent.

Result: in production, `createWebAudit` is always constructed with
`consentRecord === undefined`.

## 2. The engine seam: opt-in, factory-scoped, works when supplied

`poc/src/web-audit.mjs` accepts factory parameters `consentRecord`,
`consentIntervalMs`, `consentNowFn`, `consentSetTimeoutFn`,
`consentClearTimeoutFn`
([web-audit.mjs](/Users/m1/Desktop/securi/poc/src/web-audit.mjs:262)).
Per call, if `consentRecord !== undefined`, it creates a watch before
transport, starts it fail-closed, asserts validity, and replaces the
effective signal with the watch's combined signal
([web-audit.mjs](/Users/m1/Desktop/securi/poc/src/web-audit.mjs:349)).
The comment states the contract plainly: "active only when a record
source was supplied; without one the behavior below is unchanged"
([web-audit.mjs](/Users/m1/Desktop/securi/poc/src/web-audit.mjs:338)).
`assertConsent()` gates sit at every stage boundary (after transport,
DNS, mail, Web-Check, HTML signals, scripts, assets, crawl, offline
revocation, and before return), and the `finally` stops the watch on
every exit ([web-audit.mjs](/Users/m1/Desktop/securi/poc/src/web-audit.mjs:675)).
A pure external abort still returns the partial `aborted: true` report;
consent loss instead throws `ConsentWatchError` (lines 398, 402).

Two structural facts constrain any supply fix:

1. **Factory-scoped, not per-call.** The returned function accepts
   `onProgress`, `targetHosts`, `publicOnly`, `auditMode`, `leaseId`,
   `signal` per call ([web-audit.mjs](/Users/m1/Desktop/securi/poc/src/web-audit.mjs:304)).
   Consent is factory-only. There is one factory per server, but the
   host is per-target, and the watch checks the record against the
   per-call host (line 351). A single static record therefore only
   works for a single-host factory.
2. **Host-only judgement.** The watch is created with `record` + `host`
   and no `diagnosisKind` (lines 350–354), so it runs `checkConsent`
   (revoked / expired / host scope), never `checkConsentForDiagnosis`.
   `allowedDiagnosisKinds` is not enforced on this path.

The watch API itself ([web-consent-watch.mts](/Users/m1/Desktop/securi/poc/src/web-consent-watch.mts:316),
built to [web-consent-watch.mjs](/Users/m1/Desktop/securi/poc/src/web-consent-watch.mjs:1)):
`createConsentWatch({ record, host, diagnosisKind?, checkConsentFn?,
intervalMs?, nowFn?, setTimeoutFn?, clearTimeoutFn?, controller?,
signal?, onConsentLost? })`. `record` may be a value, a sync getter, or
an async getter (`ConsentRecordSource`, line 197); getters are called
with no arguments and re-read on every check (line 230), which is the
mechanism that makes mid-run revocation detectable. Default recheck
interval is 30 s, allowed range 10 ms–600 s (lines 48–52).
`assertValid()` also fails stale when the last good check is older
than `intervalMs` (line 601), so a boundary reached after a long stage
fails closed even if no recheck has fired yet.

The seam is exercised only by tests:
[web-audit-consent.test.mjs](/Users/m1/Desktop/securi/poc/test/web-audit-consent.test.mjs:83)
supplies `consentRecord` (value and getter forms) with fake clocks,
proves mid-run revoke rejects before the assets stage (line 122),
initial denial fails before transport (line 148), and explicitly pins
"without a consent source the audit behavior is unchanged" (line 224).

## 3. Where user consent enters: nowhere on the server

The only user-facing consent act in production is the landing-page
checkbox in [web-ui.mjs](/Users/m1/Desktop/securi/poc/src/web-ui.mjs:266):

```html
<label class="lp-consent"><input type="checkbox" required
  aria-describedby="consent-reason"><span>必須　自分で管理するか、点検の許可を得たサイトです。</span></label>
```

- The input has **no `name` attribute**, so browsers do not submit it
  at all. `required` blocks submission client-side only; the submit
  button is merely dimmed by CSS while unchecked (line 123).
- The form posts to `/diagnosis` (line 257); `readTarget` on the server
  reads only `url` and `mode` (see §1, hop 2). A direct `curl` POST
  without any checkbox is indistinguishable from a ticked one.
- The two other forms that post to `/diagnosis` — the DNS challenge
  form ([web-ui.mjs](/Users/m1/Desktop/securi/poc/src/web-ui.mjs:359))
  and the retry form (line 375) — have no checkbox at all, and the
  progress page's `/run` POST carries no body. Any server-side consent
  requirement must therefore key off stored job/record state, not off
  a field present on every POST (see fix spec).

Authorization that does exist at admission (none of it is a
`ConsentRecord`): the caller must be authenticated (portfolio Basic /
Cloudflare / IAP, routes receive `owner`); the target must be on the
operator allowlist, or `allowPublicChecks`/`allowPublicLookup` must be
enabled; `detailed` for non-own hosts is rejected; mode `verified`
requires a DNS TXT proof (`proofFor`/`hasProof`,
[web-audit-routes.mjs](/Users/m1/Desktop/securi/poc/src/web-audit-routes.mjs:142))
checked at `/run` time. The TXT proof is the only cryptographic
ownership gate, and it covers only the `verified` mode.

## 4. Is a `ConsentRecord` constructed anywhere?

The constructors exist and are unused in production:

- Record type, `createConsentRecord(input)`, `revokeConsent(record,
  input)`, `parseConsentRecord`, `checkConsent`,
  `checkConsentForDiagnosis`:
  [web-consent.mts](/Users/m1/Desktop/securi/poc/src/web-consent.mts:74),
  ([web-consent.mts](/Users/m1/Desktop/securi/poc/src/web-consent.mts:567)),
  ([web-consent.mts](/Users/m1/Desktop/securi/poc/src/web-consent.mts:588)),
  ([web-consent.mts](/Users/m1/Desktop/securi/poc/src/web-consent.mts:655)).
  The header frames the record as the gate for full-scale diagnosis
  ("本格診断モードで診断対象ホストへ検査を実施する前に", line 5).
- Ledger store `createConsentStore(deps)` with `add`/`addInput`,
  `revoke`, `getById`, `loadByHost`, audit-history and denial-log sinks:
  [web-consent-store.mts](/Users/m1/Desktop/securi/poc/src/web-consent-store.mts:457).
  The store re-reads and re-validates the whole ledger on every
  operation and requires injected file I/O, so nothing persists unless
  a caller wires `ledger.read/write`.

Search result over `poc/src`, `poc/bin`, `poc/tools`: no production
import of `createConsentRecord`, `parseConsentRecord`,
`createConsentStore`, or the store module. The only constructors are
in tests (`web-audit-consent.test.mjs`, `web-consent.test.mjs`,
`web-consent-store.test.mjs`, `lab-run-cli.test.mjs`) and the lab
watch's record-check builder. The one designed production wiring is
the unbuilt proposal in
[a5-admin-mode-integration-design.md](/Users/m1/Desktop/securi/poc/out/phase2/a5-admin-mode-integration-design.md:500)
(`PORTFOLIO_CONSENT_FILE` + `loadConsentStore`, a `web-active-audit.mjs`
that does not exist, and an `/admin` surface with an abort route).
None of it is in the tree as code.

The lab path is wired but still caller-fed:
[run-lab.mjs](/Users/m1/Desktop/securi/poc/tools/lab/run-lab.mjs:464)
resolves `consentRecord`/`consentCheck` from options/deps, starts its
own (separate lab) `createConsentWatch` at line 532, asserts at stage
boundaries (line 596), and stops it at line 692. Whoever invokes the
lab supplies the record; the portfolio path never does.

## 5. Revoke mid-diagnosis in production today: nothing happens

- **Production path:** no watch is created (`consentRecord` is
  `undefined`), no ledger exists to revoke in, and routes expose no
  revoke or abort endpoint (routes are `/`, `/diagnosis`,
  `/results/:id/run|status|report.html|report.pdf`). A diagnosis runs
  to completion regardless of any consent change, because no consent
  state was ever recorded. The 30-minute job retention is the only
  lifecycle on consent-adjacent data.
- **Engine path (when a caller supplies a getter):** the watch
  re-reads the record every `intervalMs` (default 30 s). First failure
  (revoked, expired, out of scope, getter throws, clock unreadable)
  aborts the combined signal and fires `onConsentLost` once; the next
  stage boundary's `assertConsent()` throws `ConsentWatchError`
  (`CONSENT_LOST`/`revoked`, or `CONSENT_STALE` if the interval lapsed
  without a completed recheck). Stages after the loss do not run —
  the tests prove assets never start after a mid-run revoke. The
  `finally` stops the watch. Note the granularity: loss is detected at
  the next recheck tick or stage boundary, not instantly.
- **Routes handling of that throw (once wired):** today the `/run`
  catch is generic ([web-audit-routes.mjs](/Users/m1/Desktop/securi/poc/src/web-audit-routes.mjs:244))
  and would label a consent rejection with the then-current
  `failureMessage` ("HTTPS 応答を確認できませんでした…", line 220) —
  misleading. The fix spec adds a specific branch.

## 6. Host-side works-auth / replay broker (in-tree check)

The replay path is the only host-side companion service, and it has no
consent handling in-tree:

- When `PORTFOLIO_REPLAY_SOCKET=1`, portfolio supplies
  `replayOwnPage` from `requestOfflineReplay` and, under
  `PORTFOLIO_DIAGNOSTIC_LEASE=1`, `beginDiagnosticLease`
  ([portfolio.mjs](/Users/m1/Desktop/securi/poc/bin/portfolio.mjs:355)).
  Routes forward `replayOwnPage` into the factory (routes line 138),
  acquire a lease at `/run` (line 214), and pass `leaseId` per call
  (line 235). The engine invokes replay only in detailed own-page mode
  with a 2xx response and bounded HTML
  ([web-audit.mjs](/Users/m1/Desktop/securi/poc/src/web-audit.mjs:645)).
- The client side talks HTTP over the fixed unix socket
  `/run/securi-replay/worker.sock` (`brokerRequest`,
  [web-passive.mjs](/Users/m1/Desktop/securi/poc/src/web-passive.mjs:831);
  lease ids are 64-hex, line 829). `beginDiagnosticLease` and
  `requestOfflineReplay({ html, assets }, leaseId)` (lines 862–878)
  send only the lease id and the isolated page/assets — no owner, host
  attestation, or consent record.
- The broker server itself is **not in this tree** (a search for broker
  code over `poc/src`, `poc/bin`, `poc/tools` finds only this client).
  Its consent behaviour therefore cannot be audited from in-tree code;
  the trust boundary is the local socket plus lease possession. Once
  consent is wired in-process, enforcement happens before the replay
  request is ever sent; the broker cannot re-verify consent. No other
  host-side auth companion (`works-auth` or similar) exists in-tree,
  and `web-passive.mjs` contains no consent reference.

## 7. Exact fix spec (if the gap is closed)

Design principle: presence of the ledger file turns enforcement on;
absence leaves today's behaviour byte-identical (same pattern as
`PORTFOLIO_OFFLINE_REVOCATION`, lines 261–273, 347–348). Do not supply
a static record to the shared factory — per §2 it breaks multi-host
factories fail-closed. Supply a per-call getter instead.

### 7.1 `poc/bin/portfolio.mjs` — env-gated store construction

In `loadPortfolioAuditSettings` (after line 348), mirror
`buildOfflineRevocationLoader`:

- `PORTFOLIO_CONSENT=1` opt-in; when `1`, `PORTFOLIO_CONSENT_FILE` is
  required (throw at startup otherwise, same style as lines 282–284).
- Build the store with `createConsentStore` from
  `web-consent-store.mjs`, with a file adapter: `read()` re-reads the
  file on every call (size-capped, e.g. 1 MiB, via the existing
  `readLocalFile` discipline) so external revocations are seen;
  `write(text)` writes a same-directory temp file (mode `0600`) and
  renames over the ledger (the store already validates the full text
  and calls `write` exactly once).
- Validate at startup: parse the existing ledger (missing file = empty
  ledger); an `invalid-ledger` file fails startup loudly rather than
  silently denying every job.
- Optional `PORTFOLIO_CONSENT_INTERVAL_MS` (integer, watch range
  10–600000) → `consentIntervalMs`. Optional
  `PORTFOLIO_CONSENT_TTL_HOURS` for record lifetime (decision in §8).
- Return new keys only when enabled: `consentStore`,
  `consentIntervalMs`. Unset ⇒ keys absent, settings shape unchanged.

### 7.2 `poc/src/web-audit.mjs` — per-call consent source (small seam)

- Factory: accept `consentIntervalMs` as today (interval already
  forwards). No change needed for the interval.
- Returned function options (line 304): add `consentRecord` (value or
  sync/async getter). Effective source = per-call value if provided,
  else factory `consentRecord`. Pass that source, unchanged, into
  `createConsentWatch` at lines 350–354. The watch already supports
  async getters, so no watch change is needed.
- Keep the factory parameter for single-host callers
  (`diagnose-shared`, capture fixture) where a host-pinned getter such
  as `() => store.loadByHost('aigent-ace.com', Date.now())` is correct.
- Optional, decide explicitly (§8): pass
  `diagnosisKind: 'passive-check'` at line 350–354 so
  `allowedDiagnosisKinds` is enforced. Today it is not.

### 7.3 `poc/src/web-audit-routes.mjs` — attestation → record → job

- `createAuditRoutes` parameters (line 110): add `consentStore`,
  `consentIntervalMs`. Forward `consentIntervalMs` at line 138 (the
  factory call) — do not forward a record there.
- `readTarget` (line 87): also return `consent` values
  (`form.getAll('consent')`).
- Admission (`/diagnosis`, after target/mode validation ~line 313):
  when a store is configured, require coverage for `(owner, host)`:
  a valid record for this owner+host (`store.loadByHost(host, now)`
  filtered to `consenterId === owner`), **or** `consent` exactly
  `['1']`, in which case construct one record:
  `createConsentRecord({ id: randomUUID(), targetHosts:
  [{ host, includeSubdomains: false }], consentedAt: nowISO,
  expiresAt: nowISO + TTL, consenterKind: 'authorized-agent',
  consenterId: owner, ownershipVerificationMethod: 'manual-review',
  allowedDiagnosisKinds: ['passive-check'] })`, then `store.add(...)`
  (decision points in §8 for kind/method/TTL). Store `consentId` on
  the job record (line 337). If neither coverage nor attestation,
  reject with the existing dashboard error style — before any job is
  created. Keying coverage off stored records keeps the challenge and
  retry forms (no checkbox) working for already-covered hosts.
- `/run` call (line 228): when the job has `consentId`, pass
  `consentRecord: () => store.getById(record.consentId)` per call.
  The watch start then re-validates fail-closed before transport, so
  a revoke between admission and run needs no extra gate.
- `/run` catch (line 244): import `ConsentWatchError` from
  `web-consent-watch.mjs`; on match, fail the job with a specific
  message (e.g. 「同意の確認が取れなくなったため中止しました」) and,
  when `err.reason` is one of `CONSENT_DENIAL_REASONS`, append a denial
  log via `store.appendDenial` (operator = owner username only, per
  store contract). Other reasons (stale, check-error) fail the job
  without a denial row.
- No change to `/status`, progress script, or report rendering.

### 7.4 `poc/src/web-ui.mjs` — named checkbox

- Line 266: add `name="consent" value="1"` to the checkbox input.
  Keep `required` and the label text. Deploy order: server accepts
  a missing field whenever stored coverage exists (§7.3), so old
  cached pages degrade to the coverage requirement, not to breakage.

### 7.5 `poc/bin/diagnose-shared.mjs` — operator-provisioned record

- Settings flow-through (line 15) picks up the store automatically.
  For the shared CLI, portfolio (or the CLI) supplies the factory
  getter for the fixed own host (§7.2). The ledger must contain a
  valid own-host record provisioned by the operator; otherwise the
  audit now rejects with `ConsentWatchError` and hits the generic
  catch (lines 29–32). Optionally print a consent-specific message.
  Document that `PORTFOLIO_CONSENT` unset keeps CLI behaviour as today.

### 7.6 Revocation surface (minimum vs full)

- Minimum viable: operator revokes by editing the ledger through the
  store (`store.revoke(id, { revokedAt, revocationReason })`, offline
  tool or one-off script). Because the file adapter re-reads per check
  and the getter closes over `getById`, a mid-run revoke lands within
  `consentIntervalMs` (default 30 s) at the next recheck/boundary.
- Full (follow-up, not required for the gate): the `/admin` +
  `/results/:id/abort` surface sketched in the a5 design §7.2. Without
  it, state plainly in ops docs that revocation is a file operation.

### 7.7 Tests to add/extend

- `web-audit-routes.test.mjs`: no attestation + no coverage ⇒ rejected,
  no job; `consent=1` ⇒ record constructed and `job.consentId` set;
  second admission for same owner+host needs no checkbox; `/run`
  passes a getter (revoke between admission and run ⇒ job fails with
  the consent message, transport never called).
- `portfolio.test.mjs`: env unset ⇒ no consent keys; `PORTFOLIO_CONSENT=1`
  without file ⇒ startup throw; invalid ledger file ⇒ startup throw.
- `web-audit-consent.test.mjs` unchanged (engine contract pinned).

## 8. Decisions needed before implementing

1. **Applies to which modes?** All modes, or only `detailed`/`verified`
   beyond passive? (Recommendation: all — the checkbox is on the single
   form for every mode; exempting passive re-creates the claim gap.)
2. **`consenterKind` / `ownershipVerificationMethod` for a self-ticked
   box.** Honest values: `authorized-agent` + `manual-review` for a
   checkbox attestation; reserve `site-owner` + `dns-txt` for the
   `verified` mode after `hasProof` passes — but the proof is checked
   at `/run`, after admission-time record creation. Options: create
   the record at `/run` for verified mode, or accept `manual-review`
   for all self-attested records. Do not label a checkbox `dns-txt`.
3. **Record TTL.** `expiresAt` needs a lifetime (suggest 24 h–30 d,
   env-tunable). Jobs live 30 min; records are the durable artefact.
4. **Enforce `allowedDiagnosisKinds`?** Pass
   `diagnosisKind: 'passive-check'` (§7.2) or explicitly document
   host-only enforcement on the web path.
5. **Retention.** Ledger + denial log persist owner ids/hosts beyond
   the 30-minute job retention. A delete/retention policy is a
   product/legal decision, not an engineering default.

## 9. Risk assessment

- **Today (gap open): low technical, medium trust/compliance.**
  Exposure is bounded: the portfolio path performs passive public
  GET/DNS/mail checks only (scope statement,
  [web-ui.mjs](/Users/m1/Desktop/securi/poc/src/web-ui.mjs:347));
  detailed own-host adds same-origin asset fetch, crawl, a second TLS
  hello, and offline replay of already-fetched HTML — still GET-only,
  and detailed for arbitrary hosts is rejected
  ([web-audit.mjs](/Users/m1/Desktop/securi/poc/src/web-audit.mjs:309)).
  Callers are authenticated invitees; targets are allowlisted, public,
  or TXT-verified. So the missing gate does not enable intrusive
  scanning. The risk is false assurance: UI/terms imply "only sites
  you may check", yet any authenticated caller can check any
  allowlisted/public host with consent neither recorded nor
  re-verifiable, and a purported owner revocation has no effect.
- **If wired carelessly:** a static factory record on the shared
  routes factory fails every non-matching host closed (total audit
  outage — §7 avoids this with per-call getters); a too-long interval
  widens the revoke-to-stop window beyond 30 s; a too-short TTL or a
  corrupted ledger turns into mass job failures (mitigated by startup
  validation, §7.1); requiring the checkbox on every POST breaks the
  challenge/retry forms (mitigated by coverage-keyed admission, §7.3).
- **Replay broker:** consent enforcement (once added) lives in the
  portfolio process; the out-of-tree broker at
  `/run/securi-replay/worker.sock` trusts lease possession only.
  Replay is therefore only as consent-gated as its in-process caller —
  acceptable while the socket stays local, a bypass if it is ever
  network-exposed (§6).

Bottom line: the consent watch is real, tested, and unreachable in
production. Closing the gap is a two-file wiring job (portfolio env +
store, routes attestation/record/per-call getter) plus a one-line UI
fix and one small engine seam — no watch or store rewrite needed.


