# Web-Check wiring plan (read-only plan, no code changed)

> **【履歴】** 本書は `securi-oss-audit-v2/` の時点記録（履歴コーパス）です。現行の主張は [docs/INDEX.md](../docs/INDEX.md) の正本で確認してください。承認状態は [APPROVAL-REGISTRY](../docs/operations/APPROVAL-REGISTRY.md)、インフラの数値は [INFRASTRUCTURE](../docs/operations/INFRASTRUCTURE.md) が正本です。本文の数値や主張は、記録された時点のものとして読んでください。

Status: plan only. This file changes no code.
Scope: wire the existing local Web-Check bridge into the passive web audit.
Sources read in full: `poc/src/web-check-bridge.mts` (730 lines),
`poc/src/web-audit.mjs`, `poc/src/web-audit-routes.mjs`, `poc/src/web-types.mts`.
Supporting reads: `poc/src/web-check-bridge.mjs`, `poc/src/web-abort.mjs`,
`poc/src/web-score.mjs`, `poc/src/web-mode-policy.mts`, `poc/src/normalize/common.mts`,
`poc/test/web-check-bridge.test.mjs`, `poc/bin/portfolio.mjs`, `poc/bin/diagnose-shared.mjs`.

## 1. Current state in one paragraph

The bridge exists and is tested, but nothing in production imports it.
`web-check-bridge.mts:1-2` says so in its own header.
A search for `createWebCheckBridge`, `fetchChecks`, and `mapWebCheckPayload`
in `poc/src` finds only the bridge files themselves (`web-check-bridge.mts`,
`web-check-bridge.mjs`).
The only caller is `poc/test/web-check-bridge.test.mjs:13`.
`web-audit.mjs` and `web-audit-routes.mjs` never mention Web-Check.
So wiring means: build a bridge, call it from `createWebAudit`, translate
its output into audit checks, and pass the settings through routes and bootstrap.
No bridge logic needs to change for the basic wiring, except the abort seam in section 8.

## 2. The shape mismatch that decides the design

The bridge and the audit speak different result shapes.
This is the central wiring problem. Everything else is plumbing.

| Aspect | Bridge output (`Finding`) | Audit output (`WebCheck` check) |
|---|---|---|
| Type home | `poc/src/web-types.mts:72-90` (`Finding`), built by `makeFinding` | `poc/src/web-types.mts:9-15` (`WebCheck`) |
| Identity | `dedupe_key` such as `web-check:dns:observed` | `id` string, merged by id in scoring |
| Verdict field | `confidence`: `確認済み` / `推定` / `未確認` (`web-types.mts:36`) | `status`: `observed` / `missing` / `review` / `unconfirmed` / `not-applicable` (`web-types.mts:4`) |
| Severity | lowercase `info`..`critical` (`web-types.mts:30`) | none; status carries the verdict |
| Advice field | `remediation` | `recommendation` |
| Producer | `unverifiedFinding` / `observedFinding` (`web-check-bridge.mts:230-270`) | many `inspect*` functions returning check literals |

A third shape also exists and must stay out of this wiring.
`poc/src/web-finding-types.mts` defines `WebFinding` with uppercase severity
and a required `severityBasis`.
`web-types.mts:21-27` warns that the three shapes are different things.
Do not feed bridge `Finding` objects straight into `checks[]`.
Scoring would silently damage them: `mergeDuplicates` at `poc/src/web-score.mjs:131-136`
drops any entry without a string `id`, and `normalizeWebStatus` at
`poc/src/web-score.mjs:103-107` maps every unknown status to `unconfirmed`.
A raw `Finding` has no `id` and no `status`, so every row would degrade.

### Required adapter

Add one adapter that converts bridge `Finding[]` into audit checks.
Recommended home: a new function next to `auxiliaryDns` and
`expandUnavailableModeChecks` in `poc/src/web-audit.mjs:95-132`, or a new
paired module `poc/src/web-check-checks.mts` plus its compiled `.mjs`.
Keep all translation in that one place, because section 8 (schema work)
may rename fields later.
Adapter input per row: handler name, `Finding.confidence`, `Finding.severity`,
`Finding.title`, `Finding.evidence`, `Finding.remediation`, `Finding.source`.
Adapter output per row: one `WebCheck`-compatible check object.

Mapping rules for the adapter:

1. `confidence === '未確認'` → `status: 'unconfirmed'`.
   Emit `unconfirmed`, not `unverified`, even though scoring accepts
   `unverified` as an alias (`web-score.mjs:68`).
   `unconfirmed` is the canonical value in `web-types.mts:4` and shows 未確認.
2. Any other confidence (`確認済み`, `推定`) → `status: 'observed'`.
   Keep the original confidence label in an extra field (for example
   `webCheckConfidence`) so `推定` for breaches is not lost.
3. Keep `severity` in an extra field (for example `webCheckSeverity`).
   Do not invent a `missing` or `review` status from severity in v1.
   Section 5 explains why: native checks already score these topics.
4. `id`: namespaced, for example `web-check-hsts`, `web-check-dns`.
   Never reuse native ids such as `hsts`, `mixed-content`, or `dns-caa`.
5. `category`: pick a valid scoring group from `web-score.mjs:71-88`
   (`tls`, `https`, `headers`, `mail`, `mixed`, `dns`, `other`, and so on).
   Bridge categories `header:hsts`, `header:other`, `redirects`, and
   `web-other` (`web-check-bridge.mts:100-114`) are not valid groups.
   `resolveCategory` (`web-score.mjs:114-120`) would demote them to `other`
   unless the id matches `CATEGORY_BY_ID` (`web-score.mjs:91-100`).
6. `scoreable: false` on every web-check row. See section 5.
7. `evidence`: carry `Finding.evidence` over unchanged.
   It already contains the reason, for example `not confirmed: ...`.
8. `recommendation`: carry `Finding.remediation` over unchanged.
9. `title`: bridge titles are English.
   Existing audit check titles are Japanese (see `web-audit.mjs:106-122`).
   The adapter needs a small handler-to-Japanese-title table, or an explicit
   decision to show English titles. Do not leave this to chance.
10. `source`: carry `Finding.source` (`web-check 2.4.7 local (<endpoint>)`)
    so the report can tell web-check rows from native rows.

Handler recovery problem: `fetchChecks` returns `Finding[]` with no handler field.
The handler is recoverable only from `dedupe_key` (`web-check:<handler>:observed`
or `:unverified`, `web-check-bridge.mts:247,268`) or from array order.
Order is reliable today: `fetchChecks` walks the deduped handler list in order
(`web-check-bridge.mts:704-708`) and pushes one finding per handler.
But zipping by order is fragile if the bridge changes.
Safer adapter rule: parse the handler from `dedupe_key`, assert it is in the
requested handler list, and fail loudly (throw, fail the job) on mismatch.
Silent misalignment would attach one check's evidence to another check's title.

Mode stamping problem: bridge `mode` is fixed when the bridge is created
(`web-check-bridge.mts:56-64,659`) and `fetchCheck(handler, target)` takes no
per-call mode (`web-check-bridge.mts:71-73`).
The audit mode is known only per run (`web-audit.mjs:188,198`).
Options, in order of preference:

- (a) Create the bridge per run inside the audit function, with
  `mode` set from the run's `auditMode`. Cost: one small object per run.
- (b) Keep one factory bridge and rewrite `mode` in the adapter by spreading
  (`{ ...finding, mode }`). `Finding` objects are frozen by `makeFinding`,
  so mutation is not available; spreading works.
Do not stamp the factory-time mode and forget it.
Report code groups by mode, so a wrong stamp mislabels public-simple rows
as detailed, or the reverse.

## 3. Exact insertion points

Line numbers below are against the files as read for this plan.
They will drift as in-flight work lands. Re-check before editing.

### 3.1 `poc/src/web-audit.mjs` — the main wiring

1. **Import.** Add to the import block at `poc/src/web-audit.mjs:1-17`:
   import the bridge factory and handler list from `./web-check-bridge.mjs`.
   Import the `.mjs` file, not the `.mts` file.
   `web-audit.mjs` is runtime code and loads `.mjs` siblings only.
   The bridge header explains the pairing at `web-check-bridge.mts:16-18`:
   runtime imports use `.mjs`, types come from `.mts`.
   See conflict C2 in section 8 before editing either file.

2. **Factory options.** Extend `createWebAudit` options at
   `poc/src/web-audit.mjs:171-173`.
   Follow the existing flag pattern (`inspectOwnScripts`, `inspectModernTls`,
   `inspectCrawl`, `replayOwnPage`, `tlsReference` on the same lines).
   Proposed options:
   - `inspectWebCheck = false` — master switch, default off.
   - `webCheck` — a prebuilt bridge, or
   - `webCheckFetchJson` plus `webCheckBaseUrl` plus `webCheckTimeoutMs`
     to build one.
   Validate at factory time, next to `validateDkimSelectors` (`web-audit.mjs:184-187`).
   Bridge construction already throws `TypeError` for a missing `fetchJson`,
   a non-loopback `baseUrl`, or a bad timeout (`web-check-bridge.mts:143-170,653-655`).
   Let those throw at startup. A bad Web-Check config should stop the server,
   not produce a failed diagnosis per request.
   Note: if the caller injects a whole `audit` function into routes,
   `createWebAudit` options are bypassed (see section 3.2, item 2).

3. **Budget helper.** Add `webCheckBudgetForMode(auditMode, publicOnly)`
   next to `assetBudgetForMode` at `poc/src/web-audit.mjs:66-74`.
   It returns the handler subset, per-check timeout, and overall deadline
   for the tier. Mirror the two-tier shape of `assetBudgetForMode`:
   public tier smaller, own-host tier larger, everything else off.
   See section 6 for proposed numbers.

4. **Run block.** Insert the web-check run after the mail checks and before
   `onProgress?.('assets')` at `poc/src/web-audit.mjs:244-247`.
   Reason: DNS and mail run at `web-audit.mjs:241-246`, and web-check DNS/mail
   rows belong to the same phase. Reuse the `dns` progress phase.
   Do not add a new phase: phase order drives the progress UI step index
   (`poc/src/web-audit-routes.mjs:256-261` maps phase to step by position
   in `WEB_DIAGNOSTIC_PHASES`, `web-audit.mjs:19-27`).
   Pseudocode shape (plan only, not code to paste blindly):

   ```text
   let webCheckChecks = [];
   if (web-check gate passes) {
     try {
       const findings = await bridge.fetchChecks(canonical, budget.handlers);
       webCheckChecks = adaptFindings(findings);   // section 2 adapter
     } catch {
       webCheckChecks = budget.handlers.map(unconfirmedCheck);  // keep rows
     }
   }
   ```

   The `catch` must never rethrow into the audit.
   Precedents: `auxiliaryDns` (`web-audit.mjs:95-101`) converts DNS failure
   into an `unverified` row, and the crawl block (`web-audit.mjs:339-344`)
   converts crawl failure into unconfirmed rows so the denominator does not shrink.
   Web-check must follow the same rule: failure becomes 未確認 rows, not a failed audit.
   One exception: bridge pre-flight `TypeError` (bad handler, empty target,
   at `web-check-bridge.mts:129-141,703-704`) signals a wiring bug.
   That case should fail loudly in tests and, in production, fail the job
   rather than print invented rows. The gate must only pass valid handlers,
   so this should be unreachable if the budget helper is correct.

5. **Placement relative to early returns — critical.**
   The run block must sit after the limited-scope early return at
   `web-audit.mjs:234-240` if web-check is detailed-tier only.
   That return handles `publicOnly && !publicHtml` (legacy `public` mode)
   and never reaches DNS-adjacent code below it.
   Placing the block at item 4 automatically excludes that tier.
   If a future decision wants web-check in legacy public mode, the block
   must move above `web-audit.mjs:234` and the gate must say so explicitly.
   Default plan: below the early return, detailed tier only.

6. **Checks assembly.** Add `...webCheckChecks` to the `checks` array at
   `web-audit.mjs:362-378`, near `...mailChecks, ...dnsChecks` (`web-audit.mjs:364`).
   It must be inside the array before `selectModeChecks` runs at
   `web-audit.mjs:395-398`, so mode filtering sees the rows.
   It must not be pushed after `inspectDetailedPublicResponse` at
   `web-audit.mjs:379` unless the plan intends to bypass mode filtering.
   Bypass would leak web-check rows into simple reports. Do not bypass.

7. **Unavailable-mode expansion.** `expandUnavailableModeChecks`
   (`web-audit.mjs:103-132`) only expands three placeholder ids
   (`head-response`, `mail-dns-unavailable`, `public-dns-unavailable`).
   Web-check rows with namespaced ids pass through untouched.
   No change needed there, provided ids are namespaced (section 2, rule 4).
   If ids reused native names, expansion and dedup would corrupt rows.

### 3.2 `poc/src/web-audit-routes.mjs` — pass-through only

Routes should gain no web-check logic and no new mode.
All gating lives in `web-audit.mjs` (section 6).
Routes only need to forward settings.

1. **Signature.** Extend `createAuditRoutes` options at
   `poc/src/web-audit-routes.mjs:110-111` with the same web-check options
   (`inspectWebCheck`, bridge or fetchJson/baseUrl/timeout).
   Forward them into `createWebAudit({ ... })` at
   `poc/src/web-audit-routes.mjs:136`, next to `inspectOwnScripts`,
   `inspectModernTls`, `inspectCrawl`, `replayOwnPage`, `tlsReference`.

2. **Injected-audit caveat.** Line 136 is `audit ?? createWebAudit({...})`.
   If a caller injects `audit`, forwarded options are ignored silently.
   That is existing behaviour for every flag on that line.
   The wiring change inherits the caveat. Note it in the bootstrap entry
   point so nobody debugs it later: `poc/bin/portfolio.mjs:189` calls
   `createAuditRoutes(auditSettings)`.

3. **No change to mode handling.** Form modes are validated at
   `web-audit-routes.mjs:14,284`, normalised at `web-audit-routes.mjs:298-311`,
   stored on the job at `web-audit-routes.mjs:335`, and translated to
   `auditMode`/`publicOnly`/`targetHosts` at `web-audit-routes.mjs:226-237`.
   Key lines: `public-detailed` → `auditMode: 'detailed'` (`:230`),
   `public-simple` → `auditMode: 'simple'` (`:231`),
   registered `simple`/`detailed` pass through (`:232`).
   Web-check gating inside `web-audit.mjs` keys off the translated values,
   so routes need no new branch.
   Do not add a `webcheck` form mode. Form parsing (`readTarget`,
   `web-audit-routes.mjs:87-108`) accepts only `url` and `mode`;
   a request-supplied bridge address must never become possible (section 9).

4. **Job envelope awareness.** The run handler holds a single-flight lock
   (`running`, `nextStart = Date.now() + auditIntervalMs` with
   `auditIntervalMs = 10_000` at `web-audit-routes.mjs:10,200-207`) and an
   optional diagnostic lease (`web-audit-routes.mjs:212-217,245-251`).
   A slow web-check stage blocks every other diagnosis.
   Budget numbers in section 6 must respect this lock and the lease lifetime.
   The lease is injected (`beginDiagnosticLease`), so its duration is not
   visible in these files. Confirm it before setting the overall deadline.

### 3.3 Bootstrap — `poc/bin/portfolio.mjs`

1. `loadPortfolioAuditSettings` builds the settings object.
   Env-gated flags live at `poc/bin/portfolio.mjs:258-265`
   (`PORTFOLIO_AUDIT_OWN_SCRIPTS`, `PORTFOLIO_AUDIT_CRAWL`, and so on).
   Add the web-check settings there following the same pattern:
   a `= '1'` env switch for `inspectWebCheck`, plus the production
   `fetchJson` implementation (section 4).
2. `poc/bin/diagnose-shared.mjs:15` calls `createWebAudit(settings)` directly.
   It reuses the same settings object, so no change is needed there
   beyond whatever `loadPortfolioAuditSettings` returns.
   This path always targets `https://[自社ドメイン]/` (`diagnose-shared.mjs:8`),
   which is the own-host detailed tier.

## 4. Data flow

```text
form (routes:87-108) -> job mode (routes:298-311,335)
  -> runAudit translation (routes:226-237)
  -> createWebAudit run (web-audit.mjs:188)
  -> gate + budget (web-audit.mjs:193-199, section 6)
  -> bridge.fetchChecks(canonical, handlers)   [sequential, one at a time]
  -> GET {base}/api/<endpoint>?url=<target>    [per check, never aggregate]
  -> mapWebCheckPayload -> Finding (observed or unverified)
  -> adapter Finding -> check (section 2)
  -> checks[] (web-audit.mjs:362-378) -> selectModeChecks (395-398)
  -> report { checks, auditMode, durationMs } (394-404)
  -> renderAuditHtml / renderAuditPdf (routes:239,270)
```

### Endpoints (passive A-grade only, prior decision)

The bridge allowlist is `ALLOWED_WEB_CHECK_HANDLERS` at
`web-check-bridge.mts:31-45`. Thirteen logical handlers.
Endpoint names come from `HANDLER_ENDPOINT` at `web-check-bridge.mts:83-97`.
URL shape is `{base}/api/<endpoint>?url=<encoded target>`
(`web-check-bridge.mts:181,684`). Default base is `http://127.0.0.1:3001`
(`web-check-bridge.mts:25`). Loopback is enforced at `web-check-bridge.mts:157-160`.

| Logical handler | Endpoint | Extractor | Notes for wiring |
|---|---|---|---|
| `dns` | `/api/dns` | `web-check-bridge.mts:279-293` | Counts A/AAAA/MX/NS/TXT/CNAME. Overlaps native DNS checks. |
| `caa-records` | `/api/caa-records` | `web-check-bridge.mts:295-314` | Zero records is an observed `low`, not 未確認. |
| `mail-config` | `/api/mail-config` | `web-check-bridge.mts:316-343` | SPF/DMARC presence from TXT. Overlaps native mail checks. |
| `hsts` | `/api/hsts` | `web-check-bridge.mts:345-366` | Missing header is observed `medium`. Overlaps native `hsts`. |
| `headers` | `/api/headers` | `web-check-bridge.mts:368-382` | Header name list only. |
| `http-security` | `/api/http-security` | `web-check-bridge.mts:398-426` | `false` values count as missing headers. Overlaps native header checks. |
| `redirects` | `/api/redirects` | `web-check-bridge.mts:428-438` | Empty array becomes 未確認 (extractor returns null). |
| `mixed-content` | `/api/mixed-content` | `web-check-bridge.mts:440-486` | Active/forms → `high`. Overlaps native `mixed-content`. |
| `ssl` | `/api/ssl` | `web-check-bridge.mts:488-505` | Invalid cert is observed `high`. Overlaps native TLS checks. |
| `robots-txt` | `/api/robots-txt` | `web-check-bridge.mts:507-521` | Overlaps crawl `robots-txt` row (`web-score.mjs:197`). |
| `security-txt` | `/api/security-txt` | `web-check-bridge.mts:523-542` | `isPresent=false` is observed `low`. New coverage, no native twin. |
| `sitemap` | `/api/sitemap` | `web-check-bridge.mts:544-556` | `skipped` envelope tested at `web-check-bridge.test.mjs:81-89`. Overlaps crawl sitemap row. |
| `breaches-local-filter` | `/api/breaches` | `web-check-bridge.mts:558-590` | Logical name differs from endpoint. Re-filtered locally by domain. Confidence is `推定`. |

Rules that wiring must preserve:

- Never call the aggregate `GET /api` endpoint.
  The bridge cannot build it: `webCheckEndpointFor` always requires an
  allowed handler (`web-check-bridge.mts:173-182`), and a test pins the
  per-check sequential order (`web-check-bridge.test.mjs:126-157`).
- Call checks one at a time, in order.
  `fetchChecks` awaits each `fetchCheck` in a loop (`web-check-bridge.mts:706-708`).
  A test asserts max in-flight of one (`web-check-bridge.test.mjs:127-143`).
  Wiring must not parallelise around the bridge.
- Target value: pass `canonical` (the validated `https://host/` URL from
  `web-audit.mjs:190`).
  DNS-family handlers accept a URL or domain; the bridge tests use
  `https://example.com/` (`web-check-bridge.test.mjs:15`).
  `ssl`, `mixed-content`, and `redirects` need the full URL.
  Breaches re-filter uses `payload.domain`, not the target
  (`web-check-bridge.mts:559-567`), so canonical is safe there too.
- Production `fetchJson` does not exist yet. Wiring must supply it.
  Contract: `WebCheckFetchJson` at `web-check-bridge.mts:51-54`,
  called as `fetchJson(url, { signal })`, resolves with parsed JSON (`unknown`).
  Implementation duties: pass `signal` through to `fetch`; send no credentials;
  treat non-2xx as a throw (bridge converts throws to 未確認, section 5);
  return parsed JSON without trusting its shape (bridge validates).
  Do not add a second timeout inside `fetchJson` as the primary mechanism:
  the bridge already races a timer (`web-check-bridge.mts:661-679`).
  Two timers make timeout reasons ambiguous. See conflict C3.
  Suggested home for the production `fetchJson`: next to the other settings
  in `poc/bin/portfolio.mjs`, injected through `loadPortfolioAuditSettings`,
  so tests can substitute a fake without touching the bridge.

## 5. How skipped, error, and failure become 未確認

There are two layers. The bridge layer is already implemented and tested.
The adapter layer is new wiring work. Both must hold.

### Bridge layer (existing, do not reimplement)

All roads lead to `unverifiedFinding` (`web-check-bridge.mts:230-249`):
`severity: 'info'`, `confidence: CONFIDENCE.unverified` (label `未確認`,
`poc/src/normalize/common.mts:28-32`), title
`Web-Check <handler> check not confirmed`, evidence
`not confirmed: <reason>`, remediation
`Re-run the local Web-Check check or verify manually; do not treat as pass.`,
`dedupe_key: web-check:<handler>:unverified`.

| Case | Detection point | Reason text in evidence |
|---|---|---|
| `{ skipped: "..." }` payload | `web-check-bridge.mts:628-631` (`Object.hasOwn(payload, 'skipped')`) | The skipped string, or `<handler> check skipped (empty reason)` |
| `{ error: "..." }` payload | `web-check-bridge.mts:632-635` | The error string, or `<handler> check failed (empty reason)` |
| Bot-check page | Only via the `error` envelope. `BOT_CHECK_PATTERN` (`web-check-bridge.mts:117`, exported `:726`) is never used in mapping. | The error string, for example `Site returned a bot check...` (test `web-check-bridge.test.mjs:101-109`) |
| Request throws (connection refused, DNS, non-2xx throw from `fetchJson`) | `web-check-bridge.mts:688-694` | `request failed: <message>` |
| Timeout | Timer rejects at `web-check-bridge.mts:664-668`; message matched by `TIMED_OUT_PATTERN` (`:118`) at `:690-693` | `request timed out after <timeoutMs> ms` |
| Payload is not a JSON object (array, null, string) | `web-check-bridge.mts:624-627` | `invalid payload: expected JSON object, got <kind>` |
| Payload shape does not fit the handler | Extractor returns null → `web-check-bridge.mts:636-639` | `invalid payload shape for <handler> check` |

Explicit absence is not failure. A successful payload that says a control is
absent stays `確認済み` with a real severity. Examples: no CAA records →
`low` (`web-check-bridge.mts:304-310`); HSTS header missing → `medium`
(`:352-358`); `security-txt isPresent=false` → `low` (`:526-532`);
`false` security headers listed as missing (`:398-425`);
DMARC absent inside mail-config (`:337-342`); invalid certificate → `high`
(`:494-501`); active mixed content → `high` (`:461-467`).
Tests pin this at `web-check-bridge.test.mjs:60-79,214-225`.
The adapter must preserve the distinction (section 2, rules 1-2):
`未確認` confidence → `unconfirmed` status; every other confidence → `observed`.

What throws instead of becoming 未確認: configuration and usage errors.
Disallowed handler (`web-check-bridge.mts:129-134`), empty target (`:136-141`),
non-loopback or credentialed `baseUrl` (`:151-160`), non-positive timeout
(`:164-170`), missing `fetchJson` (`:653-655`).
`fetchChecks` validates all handlers before the first request
(`web-check-bridge.mts:703-704`), so a bad list fetches nothing.
Wiring rule: these raise at factory construction (startup) or expose a
wiring bug. They must not be caught and printed as 未確認 rows.

### Adapter and scoring layer (new)

- `confidence === '未確認'` → `status: 'unconfirmed'`, label 未確認
  (`web-score.mjs:65-67`).
- With `scoreable: false`, `scoreNote` (`web-score.mjs:210-213`) classifies
  the row as `unscored` (`採点外（参考）`) before the unconfirmed branch is reached,
  in scored and unscored categories alike.
  It contributes no points and never becomes 0 points.
  Status counts still record it as unconfirmed in coverage totals
  (`web-score.mjs:257-301` counts by `status`, separately from `scoreKind`).
- Evidence and recommendation carry over, so the report shows why the check
  is unconfirmed and what to do. The bridge remediation already says
  "do not treat as pass" (`web-check-bridge.mts:246`).
- Whole-stage failure (adapter catch in section 3.1, item 4): synthesise one
  `unconfirmed` check per budgeted handler, with evidence naming the stage
  failure. This mirrors crawl failure handling (`web-audit.mjs:339-344`).
  Rows must appear even when the stage fails.
  A missing stage must never shrink the row count silently.

### Why `scoreable: false` for every web-check row

Native checks already score TLS, HTTPS, headers, mail, and mixed content
(`web-score.mjs:10-16`, groups at `:71-76`).
Web-check repeats the same topics through a second tool.
If web-check rows were scoreable:

- The denominator grows (`summarizeCategory`, `web-score.mjs:163-194`):
  `planned` counts scoreable rows, so grades move for a non-Securi reason.
- Duplicate-id merging (`web-score.mjs:128-151`) either merges rows or,
  on disagreement, forces `unconfirmed` with conflicts preserved.
  Reused native ids would trigger this constantly.
- Optional categories (`mail`, `mixed`) that are incomplete cap the grade
  at A (`web-score.mjs:16,229-235`).
  A flaky local Web-Check would cap otherwise complete audits.

Precedents for reference-only rows: `isolatedReplayCheck` sets
`scoreable: false` (`web-audit.mjs:134-143`), and crawl rows carry no
priority by design (`web-score.mjs:196-205`).
New coverage with no native twin (`security-txt`, `breaches-local-filter`)
also starts as `scoreable: false`.
Promoting any row later is a scoring-method change (new version in
`WEB_SCORE_METHOD`, `web-score.mjs:5-24`), not a wiring detail.

## 6. Mode gating, budgets, and timeouts

### Recommendation: detailed tier only, behind the factory flag

Prior decision says passive A-grade only. The bridge header states the same
constraint (`web-check-bridge.mts:5-7`): local, passive, per-check calls,
target URL never leaves the machine except to the loopback Web-Check.
Within that constraint, gate as follows.

On (all conditions required):

- `inspectWebCheck` factory flag is true (section 3.1, item 2).
- The run is in the detailed tier:
  - Registered detailed: `auditMode === 'detailed'`, own host
    (`web-audit.mjs:193-197` throws for detailed on unregistered hosts).
  - Public detailed: `auditMode === 'detailed'` with `publicOnly`
    (`web-audit-routes.mjs:299,230` maps form `detailed` on any host to
    `public-detailed`, then to `auditMode: 'detailed'`, `publicOnly: true`).
    Inside `web-audit.mjs` this is the `publicHtml` path (`web-audit.mjs:199`).
- The run passed transport. Web-check block sits below the limited-scope
  early return (`web-audit.mjs:234-240`), so failed transports never trigger it.

Off (no bridge calls at all; a spy `fetchJson` must record zero calls):

- `auditMode === 'simple'` and `public-simple` (routes `:231`).
- Legacy `public` mode (`publicOnly && !publicHtml`, early return at
  `web-audit.mjs:234-240`).
- `verified` mode (arrives with no `auditMode`, routes `:232`).
- No-mode legacy calls (`auditMode === undefined`, `web-audit.mjs:198`).
  Note `assetBudgetForMode` and `crawlBudgetForMode` differ here:
  assets are off without explicit detailed (`web-audit.mjs:67-69`), while
  crawl treats `undefined` own-host as on (`poc/src/web-crawl.mjs:2-9`).
  For web-check, follow the asset precedent: explicit detailed only.
  Reason: the stage adds network calls to a local service and up to thirteen
  sequential waits. Legacy callers did not ask for it.
- `inspectWebCheck` false or no bridge configured. Absence must be silent:
  no rows, no throw, no evidence text. This matches how `inspectCrawl`
  and `inspectModernTls` default off (`web-audit.mjs:171-173`).

Why not simple tier: simple reports filter rows through `SIMPLE_IDS` and
scoring categories (`poc/src/web-mode-policy.mts:4-24`).
Namespaced `web-check-*` ids are not in `SIMPLE_IDS`, so rows would vanish
from simple reports anyway — unless a row lands in a scoring category with
`scoreable !== false` (`web-mode-policy.mts:23`), which leaks it back in.
Gating at the run block is cleaner than filtering at the report.
It also keeps simple-mode duration unchanged.

### Budgets and timeouts

Bridge defaults: per-check `timeoutMs = 20000` (`web-check-bridge.mts:28`),
thirteen handlers sequential → worst case about 260 seconds for one audit.
That collides with the routes single-flight lock and 10-second start
interval (`web-audit-routes.mjs:10,200-207`) and probably with the lease.
Per-check timeouts must come from the budget helper, not the bridge default.

Proposed budget helper (`webCheckBudgetForMode`, section 3.1 item 3):

| Tier | Handlers | Per-check timeout | Overall deadline |
|---|---|---|---|
| Public detailed (`detailed` + `publicOnly`) | Subset: `dns`, `caa-records`, `mail-config`, `hsts`, `http-security`, `ssl`, `security-txt` (7) | 3000 ms (mirrors asset Tier 1, `web-audit.mjs:71`) | 15000 ms |
| Own-host detailed (`detailed`, not `publicOnly`) | All 13, or the 7 above plus `headers`, `redirects`, `mixed-content`, `robots-txt`, `sitemap`, `breaches-local-filter` | 8000 ms (mirrors asset Tier 2, `web-audit.mjs:73`) | 30000 ms |
| Everything else | none | 0 (off) | 0 |

These numbers are a starting proposal, not measured values.
Measure against the local Web-Check 2.4.7 before fixing them.
Hard requirements regardless of numbers:

- Per-check timeout must be well under the bridge default of 20000 ms.
- An overall deadline must bound the stage even though the bridge cannot
  be interrupted mid-loop (see C3 in section 8).
  Implementation at the wiring layer: race `fetchChecks` against a deadline;
  on expiry, synthesise `unconfirmed` rows for handlers that have not
  returned. The bridge loop keeps running in the background until its own
  per-check timeouts fire; its late result is discarded.
  This is a known wart. Prefer the abort-seam fix in C3 when it lands.
- `durationMs` in the result (`web-audit.mjs:403`) will include web-check time.
  Accept that, or record stage duration separately. Do not hide it.
- Parallelising handlers to save time is out of scope.
  Sequential calls are a stated bridge property (`web-check-bridge.mts:7-9`)
  and a tested one (`web-check-bridge.test.mjs:126-157`).

Progress and phases: no new phase. Web-check runs inside the `dns` phase
window (after `web-audit.mjs:233`, before `web-audit.mjs:247`).
The progress UI counts steps by phase order (`web-audit-routes.mjs:256-261`);
adding a phase renumbers every step and needs UI/test updates.
Reuse `dns`, or fold into `evaluating` if DNS wording becomes misleading.
Decide once, then leave it.

## 7. Tests to add

Existing coverage that must stay green untouched:

- `poc/test/web-check-bridge.test.mjs` — bridge behaviour end to end with a
  fake `fetchJson`: success (`:31-58`), explicit absence (`:60-79`),
  skipped (`:81-89`), error (`:91-99`), bot-check (`:101-109`),
  disallowed handlers fetch nothing (`:111-124`), sequential per-check calls
  (`:126-157`), timeout (`:159-166`), fetch failure (`:168-175`),
  malformed payloads (`:177-187`), breaches re-filter (`:189-212`),
  loopback and injection validation (`:227-244`), pure mapping (`:246-276`).
- `poc/test/web-audit.test.mjs` — the `createWebAudit` harness
  (import at `:6`, fake transports from `:28` onward, budget test at `:258-266`).
- `poc/test/web-score.test.mjs` — scoring and status normalisation.
- `poc/test/web-abort.test.mjs` — abort helpers (only relevant if C3 lands).

New tests to add during wiring (none exist yet):

1. **Audit-stage tests in `poc/test/web-audit.test.mjs`.**
   Use a fake bridge or fake `fetchJson` that records URLs.
   - Detailed + flag on: one request per budgeted handler, all to
     `/api/<endpoint>?url=...`, never `/api?url=...`; checks present with
     namespaced ids (`web-check-*`), `scoreable: false`.
   - Simple, public-simple, legacy public, verified, no-mode, flag off:
     zero bridge calls, zero `web-check-*` rows, audit still succeeds.
   - Limited-scope early return tier (`publicOnly && !publicHtml`):
     zero bridge calls (pins section 3.1 item 5).
   - Handler subset per tier: public detailed calls only the public subset;
     own-host detailed calls the own-host set.
   - Stage failure: `fetchJson` always throws → audit succeeds, one
     `unconfirmed` web-check row per budgeted handler, other checks intact.
   - Skipped envelope end to end: fake returns `{ skipped: "..." }` →
     row status is `unconfirmed`, evidence contains `not confirmed:`.
   - Explicit absence end to end: fake HSTS-missing payload → row status
     `observed`, severity `medium` preserved, not `unconfirmed`.
   - Id collision regression: native `hsts` check and web-check HSTS row
     coexist; scoring does not merge them or force either to `unconfirmed`.
   - Deadline: hanging `fetchJson` (never resolves, ignores signal) →
     audit finishes near the overall deadline, unfinished handlers appear
     as `unconfirmed`, and total time stays far below 13 × per-check timeout.
     Modelled on the bridge timeout test (`web-check-bridge.test.mjs:159-166`).

2. **Adapter tests** (new file `poc/test/web-check-checks.test.mjs`, or a
   section in `web-score.test.mjs` if the adapter lives in scoring code).
   - `確認済み` + severity `info` → `observed`.
   - `確認済み` + severity `medium`/`high` (explicit absence) → `observed`,
     severity carried in the extra field.
   - `推定` (breaches) → `observed`, confidence label preserved.
   - `未確認` → `unconfirmed`; evidence and remediation carried unchanged.
   - Handler parsed from `dedupe_key`; mismatched handler throws.
   - Mode rewritten per run (simple vs detailed stamp), frozen input not mutated.

3. **Scoring tests in `poc/test/web-score.test.mjs`.**
   - Web-check rows (observed and unconfirmed) do not change any category
     score, grade, cap, or `planned` denominator.
   - Web-check unconfirmed rows count in coverage totals but add no points
     and never count as 0 points.

4. **Routes/bootstrap tests.**
   There is no dedicated routes test file today (`poc/test` has
   `web-audit.test.mjs` and `web-score.test.mjs`, no `web-audit-routes` test).
   Add coverage where the harness fits, or pin via the audit-stage tests:
   settings pass through `createAuditRoutes` → `createWebAudit`
   (routes `:110-111,136`); form input cannot set a bridge URL or handler list;
   `public-detailed` form mode reaches the public budget tier.

5. **Abort-seam tests (only if C3 fix lands with wiring).**
   External abort before the stage → no web-check calls, stage stops between
   handlers. External abort mid-request → rows become `unconfirmed` with the
   external reason, distinct from timeout rows. Timeout → `timedOut` reason.
   Reuse patterns from `poc/test/web-abort.test.mjs`.

Verification commands for the wiring change (from `poc/package.json` scripts):
`npm test` (`node --test test/*.test.mjs`) and `npm run typecheck`
(`tsc --noEmit -p tsconfig.json`), plus `npm run build:ts` if section 8 C2
requires regenerating `.mjs` siblings.

## 8. Conflicts with in-flight schema and abort work

### C1. Three result schemas (schema work)

- `Finding` (bridge output): `poc/src/web-types.mts:72-90`, lowercase severity,
  Japanese confidence labels, `dedupe_key`.
- `WebCheck` check (audit output): `poc/src/web-types.mts:9-15`, status vocabulary,
  `scoreable` opt-out, no severity.
- `WebFinding` (Goal 3 common finding): `poc/src/web-finding-types.mts`,
  uppercase severity, mandatory `severityBasis`, English confidence keys.
  `web-types.mts:21-27` documents the separation on purpose.

Risk: schema work may consolidate or rename these shapes.
If `Finding.confidence` labels or `WebCheck.status` values change,
the adapter (section 2) is the only breakage point — by design.
Keep the adapter small and in one place.
Do not scatter `confidence === '未確認'` string checks through `web-audit.mjs`.
Do not feed bridge findings into the Goal 3 normaliser (`web-finding-normalize`)
as part of this wiring; that is a separate decision.
Also note `WebCheck` has an open index signature (`web-types.mts:14`),
so adapter extra fields (`webCheckSeverity`, `webCheckConfidence`) type-check
today. If schema work closes that signature, the adapter must grow real fields.

Related trap: `web-types.mts:4` spells the status `unconfirmed`, while bridge
confidence key is `unverified` (`common.mts` `CONFIDENCE.unverified`) and
several audit-internal producers still emit status `'unverified'`
(for example `web-audit.mjs:41-46,99,128`), relying on the scoring alias at
`web-score.mjs:68`.
The adapter must emit `unconfirmed`. Emitting `unverified` works today but
depends on an alias that schema cleanup may remove.

### C2. Dual `.mts` / `.mjs` files (schema/build work)

Every TypeScript source has a compiled sibling generated into `poc/src`:
`poc/tsconfig.build.json` sets `outDir: "src"`, `rootDir: "src"`.
`poc/src/web-check-bridge.mjs` (514 lines) already exists beside its source.
The bridge header (`web-check-bridge.mts:16-18`) says tests import the `.mts`
directly via Node type stripping and the generated `.mjs` is "unnecessary".
That held while nothing runtime imports the bridge. Wiring breaks the assumption:

- `web-audit.mjs` must import `web-check-bridge.mjs` (runtime `.mjs`).
- Editing only `web-check-bridge.mts` then wiring against a stale `.mjs`
  ships old behaviour silently.
- Editing only the `.mjs` breaks `npm run typecheck` parity and the next
  `npm run build:ts` overwrites the fix.
- Same trap for any new adapter module and for `web-mode-policy` style pairs
  (`.mts` source, `.mjs` sibling, logic duplicated by generation).

Wiring rule: edit `.mts` sources, run `npm run build:ts`, commit both files.
Verify with `npm run typecheck` plus the bridge test (which reads `.mts`)
and an audit test (which reads `.mjs` through `web-audit.mjs`).
If schema work changes the build layout, this plan's import paths change with it.
Re-check `poc/tsconfig.json` / `poc/tsconfig.build.json` at wiring time.

### C3. Abort and timeout seams (abort work, a13 C1/C2)

`poc/src/web-abort.mjs` already provides the target primitives:
`throwIfAborted` (`:33-37`), `isAbortError` (`:40-43`),
`combineSignals` (`:48-74`), and `withTimeoutSignal` (`:81-133`), which keeps
external abort (`AbortError`, reason preserved, `timedOut() === false`)
distinct from local timeout (`TimeoutError`, `timedOut() === true`).
Its header (`web-abort.mjs:1-4`) states the a13 C1/C2 goals:
check at phase boundaries, preserve the abort reason, distinguish the two cases.
Today `web-abort.mjs` has no production importer; only
`poc/test/web-abort.test.mjs` uses it.

The bridge does none of this. `fetchPayload` (`web-check-bridge.mts:661-679`)
builds a private `AbortController`, races `fetchJson` against a `setTimeout`
promise, and rejects with a generic `Error('timed out after ...')`.
Timeout detection downstream is a regex on the message
(`TIMED_OUT_PATTERN`, `web-check-bridge.mts:118,690-693`).
Consequences for wiring:

1. No external signal exists. `WebCheckFetchJson` receives only the bridge's
   own signal (`web-check-bridge.mts:51-54`).
   `fetchCheck`/`fetchChecks` accept no caller signal (`:71-73`).
   Job cancellation, lease loss, or client disconnect cannot stop a
   web-check stage today. At best, each request ends within `timeoutMs`.
2. No phase-boundary check. The sequential loop (`web-check-bridge.mts:706-708`)
   never calls `throwIfAborted` between handlers.
   An aborted run keeps firing the remaining handlers.
3. Reason collapse. An external `AbortError`, a real timeout, and a socket
   error all flatten to `request failed: ...` unless the message happens to
   match the timeout regex. Reports cannot tell "cancelled" from "timed out".
4. Late-result handling is already correct and must be preserved:
   `request.catch(() => undefined)` (`web-check-bridge.mts:673`) prevents an
   unhandled rejection after the race is lost. Any `withTimeoutSignal`
   rewrite must keep an equivalent guard and call `clear()` (see
   `web-abort.mjs:79-80`: after `clear()`, external aborts no longer propagate).

Wiring options:

- (a) Wire as-is, accept the seam. Overall deadline via `Promise.race` at the
  audit layer (section 6). Background bridge calls finish discarded.
  Ship fast, revisit when abort work lands in `web-audit.mjs` generally.
  Note `web-audit.mjs` itself currently threads no external `AbortSignal`
  into `transport`, DNS, mail, assets, or crawl either (checked call sites at
  `web-audit.mjs:206-246,303-351`). Web-check would not be the odd one out.
- (b) Fix the seam as part of wiring. Add an optional external `signal` to
  `WebCheckBridgeOptions` or per-call options, replace the private race with
  `withTimeoutSignal(combineSignals([external, timeout]), timeoutMs)`,
  add `throwIfAborted` between handlers, and map reasons:
  external abort → stop stage (rows for remaining handlers `unconfirmed`
  with abort reason, or no rows if the whole audit is aborting — decide
  with the abort-work owner); timeout → `unconfirmed` with timeout reason
  via `timedOut()`, not regex.
  This touches bridge API (`web-check-bridge.mts:56-76`) and both bridge files (C2).
  Coordinate with whoever owns `web-abort.mjs` adoption; do not fork the logic.

Recommendation: (a) for first wiring, with the adapter already structured so
(b) only changes how findings are produced, not how they are translated.
Record the decision in the wiring change description.
If abort work lands in `web-audit.mjs` first, take (b).

### C4. Overlap with native and crawl checks (dedup work)

Web-check repeats topics that native stages already produce:
`hsts` (signals), `mixed-content` (resource loading), `dns-caa`/`dns-mx`
(DNS), `spf`/`dmarc` (mail), `tls-certificate` (passive TLS),
`robots-txt`/`sitemap-xml` (crawl, `web-score.mjs:197`).
Bridge categories also clash with scoring groups (section 2, rule 5).
Mitigations already in the plan: namespaced ids, valid groups, `scoreable: false`.
Remaining risk: report readers see two rows about HSTS with different verdicts
(native `observed`, web-check `unconfirmed` because the local service was down).
That is honest — two tools disagreed in coverage — but the report must make
provenance obvious (`source` field, section 2 rule 10) and web-check
`unconfirmed` must never override a native determined row.
Scoring dedup (`web-score.mjs:128-151`) only merges equal ids, so namespacing
prevents silent merging. Do not "fix" disagreement by dropping web-check rows;
drop nothing, label everything.

### C5. Mode vocabulary (schema/mode work)

`AuditMode` (`web-types.mts:6`) lists six modes, but `web-audit.mjs` collapses
them: only `simple`/`detailed`/`undefined` plus `publicOnly`/`publicHtml`/
`ownPage` are distinguished (`web-audit.mjs:193-199,234`).
Routes translate form modes into that smaller vocabulary
(`web-audit-routes.mjs:226-237`).
Gate web-check on the collapsed vocabulary inside `web-audit.mjs` (section 6),
never on raw form mode strings in routes.
If mode work renames modes, the gate follows `auditMode`/`publicOnly` semantics,
not the literal strings `'public-detailed'` etc.
Also respect the detailed host restriction: detailed on a non-registered host
throws (`web-audit.mjs:193-195`) and routes reject it earlier
(`web-audit-routes.mjs:306-310`), except via `public-detailed`.
Web-check must not open a side door around that restriction:
public-detailed tier only means the public subset and public budget,
never own-host tiers for arbitrary hosts.

### C6. Bridge dead code and title language (small, fix opportunistically)

- `WEB_CHECK_BOT_CHECK_PATTERN` is exported (`web-check-bridge.mts:117,726`)
  but unused in mapping. Bot-check handling relies on the `error` envelope.
  Wiring does not need it. Leave it, or remove in the bridge file with tests.
  Do not build adapter logic on it.
- Bridge titles/evidence/remediation are English; audit UI is Japanese.
  Adapter title table (section 2, rule 9) contains the problem.
  Translating inside the bridge would churn its tests
  (`web-check-bridge.test.mjs` asserts English strings throughout).

## 9. Security and privacy notes for wiring

- Loopback only, enforced twice: bridge rejects non-loopback `baseUrl`
  (`web-check-bridge.mts:157-160`) and credentials in the URL (`:154-156`).
  Wiring must not add an env var or form field that bypasses this.
  Default base stays `http://127.0.0.1:3001` (`:25`).
- The target URL is sent to the local Web-Check process.
  In public-detailed tier that target is a user-supplied public host
  (routes `:287-293`). This is acceptable only while Web-Check binds to
  loopback on the same machine (bridge header, `web-check-bridge.mts:5`).
  Code cannot prove the bind address of the external process.
  Deployment must guarantee it. Flag it in the wiring change notes.
- Breaches: the local service returns breach data filtered by domain
  server-side; the bridge re-filters client-side
  (`web-check-bridge.mts:558-567`) and marks confidence `推定`.
  Wiring must not log full breach payloads beyond the finding evidence,
  and must not widen the filter to parent or unrelated domains.
- No credentials, cookies, or request headers are forwarded by the bridge
  contract (`fetchJson(url, { signal })`, `web-check-bridge.mts:51-54`).
  Keep the production `fetchJson` minimal: plain GET, no cookie jar.
- Findings carry `target` only. Do not add target-derived data (paths beyond
  `/`, query strings) — `canonical` is already normalised to `https://host/`
  by `validatePassiveTarget` (`web-audit.mjs:190`).

## 10. Wiring checklist (for the implementer)

1. Confirm lease lifetime and single-flight budget headroom
   (`web-audit-routes.mjs:10,200-217`). Confirm local Web-Check bind address
   and typical per-handler latency. Fix budget numbers from measurements.
2. Decide C3 option (a) or (b) with the abort-work owner. Record the choice.
3. Add `inspectWebCheck` + bridge options to `createWebAudit`
   (`web-audit.mjs:171-173`), validated at factory time.
4. Add `webCheckBudgetForMode` beside `assetBudgetForMode`
   (`web-audit.mjs:66-74`).
5. Add the adapter (section 2) in one place. Titles, ids, groups,
   `scoreable: false`, evidence/recommendation carry-over, mode stamp.
6. Insert the gated run block after mail checks (`web-audit.mjs:244-247`),
   below the limited-scope return (`:234-240`). Catch → synthesised
   `unconfirmed` rows. Spread rows into `checks[]` (`:362-378`).
7. Forward options in routes (`web-audit-routes.mjs:110-111,136`).
   Add env/settings plumbing in `poc/bin/portfolio.mjs` (flags near `:258-265`)
   plus the production `fetchJson`. Keep base URL loopback-default.
8. Edit `.mts` sources, run `npm run build:ts`, confirm `.mjs` siblings updated.
9. Add tests from section 7 (audit stage, adapter, scoring, routes pass-through).
   Run `npm test` and `npm run typecheck` from `poc/`.
10. Manual smoke (separate from unit tests): local Web-Check up →
   detailed own-host run shows web-check rows; Web-Check down →
   rows show 未確認 and the audit still completes; simple run shows no
   web-check rows and no outbound calls to port 3001.

## 11. Bridge e2e — 2026-12-13 (W3-217 rerun)

Result: driver exit 0, `errors: []`.
Artifact: `/tmp/securi-bridge-e2e/result.json`.

Setup ran against the real servers, not stubs, for the Web-Check leg:

- Real web-check server v2.4.7: `GET /healthz` → 200,
  `{"status":"ok","ready":true,"version":"2.4.7",...}`.
- Loopback target (tiny `python http.server` page): `GET /` → 200.
- Ephemeral loopback ports in this run: Web-Check 58333, target 58334.

All 7 Tier1 handlers went through the real server in both parts
(`dns`, `caa-records`, `mail-config`, `hsts`, `http-security`, `ssl`,
`security-txt`; budget `timeoutMs=3000`, `deadlineMs=15000`):

- Part A: `bridge.fetchChecks(loopback target, Tier1)` →
  `adaptWebCheckFindings`, exercised directly. 7 rows.
- Part B: real `createWebAudit` composition with portfolio settings
  (`PORTFOLIO_WEB_CHECK=1` → `inspectWebCheck: true`,
  `webCheckBaseUrl: http://127.0.0.1:58333`), stub transport/dns/mail,
  and the url param rewritten to the loopback target at the fetch edge
  (disclosed in the artifact: `validatePassiveTarget` only accepts
  `https://<hostname>/`, so a plain-HTTP loopback IP cannot be the
  audit canonical target). `httpStatus=200`, `auditMode=detailed`,
  `totalChecks=45`, `bridgeCallCount=7` — all seven `/api/...`
  endpoints called with the rewritten loopback target.

Handler outcomes were identical in Part A and Part B:

| Handler | Status | Evidence (short) |
|---|---|---|
| `dns` | observed | `A=1 AAAA=0 MX=0 NS=0 TXT=0 CNAME=0` |
| `security-txt` | observed | `isPresent=false`, both paths checked |
| `caa-records` | unconfirmed | CAA applies to domains, not IPs |
| `mail-config` | unconfirmed | No mail server in use on this domain |
| `hsts` | unconfirmed | SSL wrong version vs plain HTTP |
| `http-security` | unconfirmed | Invalid payload shape |
| `ssl` | unconfirmed | Web-Check request failed with status 500 |

The five `unconfirmed` results are expected against a plain-HTTP
loopback IP target: no domain for CAA/mail, no TLS for HSTS/SSL, and
no HTTPS payload for `http-security`. They confirm the adapter's
`unconfirmed` path end-to-end; they are not evidence the handlers fail
against real HTTPS domains.

Driver fix in this rerun: the `stopChild` race was fixed by memoizing
the child `exitPromise`, so concurrent cleanup awaiters share one exit
wait. Cleanup completed; both children terminated (`SIGTERM`).

Gating unchanged: this rerun does not touch the default-off env
gating. Web-check stayed opt-in (`PORTFOLIO_WEB_CHECK=1` for the run);
with the variable unset, `inspectWebCheck` remains off and no
Web-Check calls are made.

## 12. amd64 SIGILL under QEMU and Rosetta availability — 2026-12-13

Read-only check on this host. No amd64 rebuild was attempted.
A full rebuild stays out of scope until the path in the
recommendation below is approved. Labels: **verified** means
observed on this machine on 2026-12-13. **Inferred** means the
mechanism fits the verified facts plus the parent report, but
the exact faulting binary was not reproduced here.
**Unverified** means not tested and must not be treated as known.

### 12.1 Why the amd64 leg SIGILLs under QEMU

Verified host and VM facts:

- Host: `arm64`, Apple M1, macOS 27.0.1 (26A434).
- Builder: `colima-securi` (Colima 0.10.3, Lima 2.3.0), guest
  `aarch64`, `vmType: vz`, `mountType: virtiofs`,
  `rosetta: false`, `binfmt: true` (profile
  `~/.colima/securi/colima.yaml`).
- Guest binfmt for x86_64 is QEMU user-mode emulation:
  `interpreter /usr/bin/qemu-x86_64`, flags `POCF`, no `-cpu`
  argument, so the QEMU default CPU model (`qemu64`) is used.
  The binary in the VM is QEMU 7.0.0 (2022). The `default`
  and `desktop-linux` Docker contexts have no running daemon,
  so they are not alternative builders today.

Verified difference between web-check and the amd64 images
that succeeded:

- `securi-poc-basic:*-amd64` and `securi-engine:*-amd64` only
  copy files at build time (`poc/deploy/cloud-run/Dockerfile.basic`
  is `COPY` instructions over a Node base image). BuildKit
  assembles those amd64 images without executing amd64 code,
  so QEMU never has to run their payload.
- `web-check/Dockerfile` executes amd64 code during the build
  in three places: `yarn install` in the deps stage (lines
  17-19), `yarn install` plus `yarn build --production` in the
  build stage (lines 33-38), and a final `node` import smoke
  test (line 56). The build script is `astro check && astro build`
  (`web-check/package.json:11`).

Bounded probe, verified: the existing amd64 image runs
`node --version` under the same QEMU and prints `v22.24.0`.
So emulation startup works. The failure is specific to a
heavier code path that runs later in the build.

Inferred mechanism: the `astro check` and `astro build` steps
execute Node 22 plus native prebuilt binaries from the
lockfile (esbuild 0.28.1 with `@esbuild/linux-x64`, Rollup's
native Linux x64 binary, `sharp` 0.35.5 with
`@img/sharp-libvips-linux-x64`, and `@emnapi/runtime`).
Those binaries and V8's heavy JIT paths use instruction
families (AVX2, BMI, FMA class) that the QEMU 7.0 default
`qemu64` CPU model does not implement. The first executed
instruction from that set raises SIGILL (signal 4, illegal
instruction) and kills the step. The parent report places
the stop at the `astro check` leg. No failure log artifact
exists in the tree yet (see `REMAINING-ROUND5-DRAFT.md`
items 15 and its closing checklist), so the exact faulting
binary is **inferred, not proven**. Attaching that log is
still required before anyone quotes a single binary as the
cause.

### 12.2 Is Rosetta available on this M1?

Verdict: the translator files are present, but Rosetta
translation is **not currently functional** on this host.
Installing it is possible in principle. Guest Rosetta after
installation is **unverified** until a recreated VM is probed.

Verified:

- `/usr/libexec/rosetta` exists and holds `runtime`, `oahd`,
  `oahd-helper`, `oahd-root-helper`, `translate_tool`, and
  `debugserver` (dated Sep 24 16:10, the OS build date).
- `/Library/Apple/usr/libexec/oah/RosettaLinux/rosetta` and
  `rosettad` exist. Both are statically linked ELF aarch64
  executables. This directory is the Linux translator payload
  that Lima shares into a `vz` guest when Rosetta is enabled.
- `softwareupdate --history` has no Rosetta row. It lists only
  Command Line Tools and macOS entries. `pkgutil --pkgs` also
  has no Rosetta package.
- Functional test fails: `arch -x86_64 /usr/bin/python3`
  (a universal binary with an x86_64 slice) returns
  `Bad CPU type in executable`. If the Rosetta 2 component
  were installed, this command would run and print `x86_64`
  machine output. File presence in the base OS is therefore
  not the same as an installed, working Rosetta.
- `softwareupdate --list --no-scan` was refused with
  `SUMacControllerError Code=7507` (another process was
  operating software update), so a fresh scan state is
  unverified. Retry it before any install attempt.
- Install command, not run here (read-only check):
  `softwareupdate --install-rosetta`. It needs administrator
  rights and license agreement, so it belongs in an approval
  item, not in this note's execution.

### 12.3 Docker and buildx implications

- Today the `colima-securi` builder (BuildKit v0.30.0)
  advertises `linux/amd64`, `linux/amd64/v2`, `linux/arm64`,
  and `linux/386`. The amd64 platform resolves through the
  QEMU binfmt handler above.
- With Rosetta enabled, the same builder and driver stay in
  place. Only the x86_64 binfmt interpreter changes from
  `/usr/bin/qemu-x86_64` to Apple's `rosetta`. Colima's own
  help states that `--binfmt` is a no-op when Rosetta is
  enabled.
- Config prerequisites are already met: M1 host, `vmType: vz`,
  `mountType: virtiofs`. The profile comment requires exactly
  those for Rosetta. What is missing is `rosetta: false`
  (must become true) and the host Rosetta install from
  section 12.2.
- `rosetta: false` is not a runtime toggle. The Lima instance
  file (`~/.colima/_lima/colima-securi/lima.yaml`, generated
  at VM creation) has no Rosetta mount today. Enabling it
  means recreating the `colima-securi` VM. That VM currently
  holds the local image store (28 images, 23.02GB at
  2026-12-13 21:20 JST per `IMAGE-INVENTORY.md`) and about
  17.12GB of build cache. A delete-and-recreate path puts
  those at risk and must be planned and approved as VM work,
  not treated as a flag flip.
- Rosetta translates the mainstream x86_64 Node toolchain
  (Node, esbuild, Rollup, sharp) far faster than QEMU
  user-mode emulation, and it implements the AVX2-class
  instructions in section 12.1. That makes it a plausible
  local fix. Instructions outside Rosetta's supported set
  can still fail, so the guest path stays **unverified**
  until the small probes in section 12.4 pass on a recreated
  VM. Do not approve a full web-check rebuild on the M1
  before those probes pass.
- Upgrading the guest QEMU is not a Colima setting. The VM
  image ships QEMU 7.0.0. Staying on the current binfmt path
  therefore keeps the SIGILL risk unchanged.

### 12.4 Recommendation for APPROVALS-PENDING

Exact path to the amd64 web-check image, in preference order:

1. **Native amd64 host or CI (recommended).** Build
   `--platform linux/amd64` on a native amd64 Linux machine,
   verify architecture and `/healthz` on amd64, then pull the
   finished image to the sakura VPS. No emulation is involved,
   so SIGILL cannot occur, and the build is reproducible.
   Precedent in-tree: upstream `web-check/.github/workflows/docker.yml`
   builds amd64 and arm64 on parallel native runners and
   states "no QEMU" (line 10, matrix lines 128-134).
   Securi has no root `.github/workflows` today (verified),
   so either a new workflow or a one-off native-host build
   needs its own approval. Building on the production VPS
   itself is not recommended: the yarn and Astro steps are
   heavy for a 512m-1 CPU production box.
2. **Local Rosetta (only if a local build is required).**
   Approve and run `softwareupdate --install-rosetta`, then
   recreate `colima-securi` with `--vz-rosetta` under a VM
   preservation plan. Gate the full rebuild on two small
   probes in the recreated VM: an amd64 `node --version`
   run and a smoke run that executes the esbuild and Rollup
   native binaries (`--platform linux/amd64`). Only then run
   the full web-check amd64 build. This path is unverified
   end to end today.
3. **Not viable:** retrying the same QEMU 7.0 binfmt leg, or
   treating the existing arm64 `bindfix2` image as the amd64
   deliverable. The arm64 image cannot run on the amd64
   sakura VPS (see `APPROVALS-PENDING.md` Refresh (b)).

Status after this check: `bindfix2` remains arm64-only in
stock. The amd64 blocker is an emulation limit on this host,
not a web-check code defect. Path 1 removes the blocker
without VM surgery and is the route to record in
`APPROVALS-PENDING.md` when the amd64 image is approved.

## 13. amd64 build execution prep — 2026-12-13 (doc only, no build run)

Status: execution prep only. No image was built for this section.
No workflow file was created. No git or `gh` command was run.
No VM was stopped, deleted, or recreated. The commands below are
exact drafts to run only after the approval each option names.
Sources: section 12 above, `web-check/Dockerfile` (86 lines),
`web-check/package.json`, upstream
`web-check/.github/workflows/docker.yml` (read-only), and host
measurements taken 2026-12-13 about 22:36 JST
(`docker system df`, `colima list`, `df -h`).
Labels: **verified** means observed on this machine on
2026-12-13. **Draft** means written here, not yet executed.

### 13.0 Build anatomy shared by all three options

Every option builds the same `web-check/Dockerfile` with
`--platform linux/amd64`. Only the machine executing the build
differs. The steps that execute amd64 code (the section 12.1
SIGILL surface) are:

| Stage | Lines | Executed work |
|---|---|---|
| `deps` | `Dockerfile:17-19` | `yarn install --pure-lockfile` after `npm pkg delete devDependencies` |
| `build` | `Dockerfile:33-38` | `yarn install --frozen-lockfile`, `COPY . .`, `yarn build --production` |
| `final` smoke | `Dockerfile:51-56` | `apt-get install chromium traceroute tini`, then `node` import of `/app/dist/server/entry.mjs` |

`yarn build` runs `astro check && astro build`
(`web-check/package.json:11`). Base images are
`node:22-bookworm` (deps/build) and `node:22-bookworm-slim`
(final) from `ARG NODE_VERSION=22`, `ARG DEBIAN_VERSION=bookworm`
(`Dockerfile:3-6,22,41`). `PUPPETEER_SKIP_DOWNLOAD=true` is set in
deps/build/final, so Chromium comes from apt in the final stage,
not from a puppeteer download (`Dockerfile:11-12,29,51-53,62-64`).
Runtime contract of the finished image: `EXPOSE 3000`,
`WEB_CHECK_BIND=0.0.0.0`, `USER node`, entrypoint `tini`,
command `node server.js`, healthcheck `node healthcheck.js`
every 30s (`Dockerfile:59,67,76-86`).
Tag rule for all options: the new amd64 image gets its own tag
and must never overwrite the arm64 stock. Verified arm64 stock:
`securi-web-check:bindfix2-20261213` and
`securi-web-check:bindfix2-20261213-arm64` are the same image
(`42ca3c7b56fa`, `arm64/linux`, 2.14GB); `bindfix-20261213` is
the earlier identical-size arm64 image. Proposed amd64 tag:
`securi-web-check:bindfix2-20261213-amd64`. Architecture must be
proven by `docker image inspect` before transfer (section 13.1
step 3). A tag alone proves nothing.

### 13.1 Option A — native amd64 host build (recommended)

Build on a machine whose CPU is x86_64, so no QEMU and no
Rosetta translation is involved and SIGILL cannot occur.
"Native host" means an amd64 workstation or a CI runner.
It does **not** mean the sakura VPS: section 12.4 records that
the VPS is a 512m-1 CPU production box and the yarn/Astro steps
are too heavy for it. Building on the VPS stays rejected.

Prerequisites (check first; stop if any fails):

1. `uname -m` prints `x86_64`.
2. Docker with buildx is running (`docker version`,
   `docker buildx version` succeed without emulation errors).
3. Outbound network reaches the npm/yarn registry and Debian
   apt mirrors (the Dockerfile runs two `yarn install` legs with
   `--network-timeout 100000` and one `apt-get install`).
4. Free disk for the build plus one ~2.1GB image. The arm64
   image is 2.14GB verified; expect the amd64 image in the same
   size class. Confirm with `df -h` before building.

Exact steps (run from the securi root; `<securi>` is the
checkout containing `web-check/`):

```bash
# 1. Confirm native amd64 and record the source revision.
uname -m                              # must print: x86_64
git -C <securi>/web-check rev-parse HEAD 2>/dev/null || echo "web-check git state: record from checkout"
docker buildx version

# 2. Build the amd64 image (single arch, loaded locally).
cd <securi>/web-check
docker buildx build --platform linux/amd64 \
  -t securi-web-check:bindfix2-20261213-amd64 \
  --load .

# 3. Prove architecture. Must print amd64; anything else = stop.
docker image inspect securi-web-check:bindfix2-20261213-amd64 \
  --format '{{.Architecture}} {{.Os}} {{.Id}}'

# 4. Runtime probe on loopback only (image binds 0.0.0.0 inside
#    the container; the host port stays on 127.0.0.1).
docker run -d --rm --platform linux/amd64 \
  --name webcheck-amd64-probe \
  -p 127.0.0.1:3001:3000 \
  securi-web-check:bindfix2-20261213-amd64
curl -fsS http://127.0.0.1:3001/healthz
docker rm -f webcheck-amd64-probe

# 5. Export for transfer to the sakura VPS, with checksum.
docker save securi-web-check:bindfix2-20261213-amd64 \
  | gzip > /tmp/securi-web-check-bindfix2-20261213-amd64.tar.gz
shasum -a 256 /tmp/securi-web-check-bindfix2-20261213-amd64.tar.gz
docker images securi-web-check:bindfix2-20261213-amd64
```

Step 4 pass condition: `/healthz` returns HTTP 200 with
`"status":"ok"` and version `2.4.7` (the `package.json` version).
Record the image ID from step 3 and the checksum from step 5 in
the change note. On the VPS (separate approval, not part of this
prep): verify the checksum, `gunzip -c <tar> | docker load`,
re-run the inspect check for `amd64`, then start through the
existing compose/binding path. Never substitute the arm64
`bindfix2` image at this step; it cannot run on the VPS.

Failure meaning on a native host: a failure in step 2 is a real
build defect (network, lockfile, or code), not emulation.
Keep the full build log; section 12 notes that no failure-log
artifact exists yet for the QEMU leg, and the native leg must
not repeat that gap.

### 13.2 Option B — GitHub Actions on a native runner (sketch only)

This is the same native build as Option A, executed by GitHub
instead of a local amd64 machine. It removes SIGILL the same
way and adds a repeatable, logged build. It is **approval-gated**
and blocked on a precondition that does not hold today:

- Verified 2026-12-13: the securi root
  (`<home>/Desktop/securi`) is not a git repository and has
  no `.github/workflows/` directory. The only workflow in the
  tree is upstream's (`web-check/.github/workflows/docker.yml`),
  and `web-check`'s origin is `github.com/Lissy93/web-check`.
  There is no securi GitHub repository to run this sketch on yet.
- Creating the workflow file, pushing it, and publishing to GHCR
  are outward-facing repo actions. They need their own explicit
  approval. This section creates nothing and runs no `gh` command.

Precedent (read-only): upstream builds amd64 on `ubuntu-latest`
and arm64 on `ubuntu-24.04-arm` in parallel with "no QEMU"
(`docker.yml:10,126-134`), then merges a multi-arch manifest,
runs advisory Trivy, and attests SBOM/provenance
(`docker.yml:113-500`). The securi sketch below deliberately
takes only the native-amd64 leg. Securi needs one amd64 image
for one VPS; it does not need the Docker Hub publish, the weekly
schedule, the latest-guard, or multi-arch merge unless a future
decision asks for them. Copying the upstream file verbatim would
also be wrong: upstream uses build context `.` inside the
web-check repo, while a securi-root workflow must use context
`./web-check`. Paths below assume the future securi repo root
contains `web-check/Dockerfile` (true in today's layout).

Sketch — future file `.github/workflows/web-check-amd64.yml`,
**do not create until approved**. Draft, not executed:

```yaml
name: web-check-amd64
# Manual only: a human with write access dispatches one build.
# No push/schedule trigger publishes anything automatically.
on:
  workflow_dispatch:
    inputs:
      image_tag:
        description: 'Image tag suffix, e.g. bindfix2-20261213-amd64'
        required: true
        default: 'bindfix2-20261213-amd64'

permissions:
  contents: read
  packages: write   # push the single-arch image to GHCR

concurrency:
  group: web-check-amd64-${{ inputs.image_tag }}
  cancel-in-progress: false

jobs:
  build-amd64:
    name: Build linux/amd64 (native, no QEMU)
    runs-on: ubuntu-latest   # native x86_64 runner
    timeout-minutes: 60
    steps:
      - uses: actions/checkout@v7
      - uses: docker/setup-buildx-action@v4
      - uses: docker/login-action@v4
        with:
          registry: ghcr.io
          username: ${{ github.repository_owner }}
          password: ${{ secrets.GITHUB_TOKEN }}
      - id: build
        uses: docker/build-push-action@v7
        with:
          context: ./web-check
          file: ./web-check/Dockerfile
          platforms: linux/amd64
          provenance: mode=max
          sbom: true
          tags: ghcr.io/${{ github.repository_owner }}/securi-web-check:${{ inputs.image_tag }}
          push: true
      - name: Summary
        run: |
          echo "image: ghcr.io/${{ github.repository_owner }}/securi-web-check:${{ inputs.image_tag }}"
          echo "digest: ${{ steps.build.outputs.digest }}"
```

Rules that must survive any edit of the sketch:

1. `runs-on: ubuntu-latest` (amd64) with `platforms: linux/amd64`.
   Never add `docker/setup-qemu-action`: on an amd64 runner QEMU
   is unnecessary, and registering it would silently route
   runnable native binaries through emulation again.
2. `workflow_dispatch` only. No `push`, tag, or `schedule`
   publish trigger without a separate decision; an automatic
   publish can move `:latest` (or a release tag) from an
   unreviewed commit. Upstream's latest-guard exists for exactly
   this hazard (`docker.yml:274-293`); the sketch avoids the
   hazard by not triggering automatically.
3. Least-privilege permissions as above (`contents: read`,
   `packages: write`). No Docker Hub secrets, no VPS deploy key
   in this workflow. The VPS pull is a separate step under
   separate approval: pull by the recorded digest, re-run the
   `Architecture = amd64` inspect check, then the same
   `/healthz` probe as section 13.1 step 4.
4. Optional hardening, only if approved with the workflow:
   advisory Trivy scan of the loaded image (upstream pattern,
   `continue-on-error: true`, never blocking) and per-arch SBOM
   attestation. Neither is required to fix SIGILL; do not block
   the amd64 deliverable on them.
5. Image name uses the repository owner
   (`ghcr.io/<owner>/securi-web-check`). Package visibility
   (private vs public) is a repo setting to decide at approval
   time; do not assume public.

### 13.3 Option C — local Rosetta on this M1 (only if a local build is required)

Install host Rosetta, recreate the `colima-securi` VM with
Rosetta enabled, prove the translator with small probes, and
only then run the full build. This is the highest-risk option:
it touches the host OS (admin install) and destroys/recreates
the VM that holds the entire local image store. It stays
**unverified end to end** until the probes in step 6 pass
(section 12.3). Do not approve the full rebuild before them.

Quantified store risk (verified 2026-12-13 about 22:36 JST,
`docker system df` on `colima-securi`):

| Store | Total | Size | Reclaimable |
|---|---|---|---|
| Images | 35 entries, 1 in use | 28.59GB | 2.592GB (9%) |
| Build cache | 373 entries | 23.52GB | 16.41GB |
| Local volumes | 3 | 2.002GB | 2.002GB (all of it) |
| Containers | 1 running | 7.25MB | 0B |

Largest image entries: two dangling Playwright images
(6.93GB + 3.34GB), `securi-m1-browser:local` (3.6GB),
`securi-browser-replay:local` (3.35GB), each
`securi-web-check:bindfix*` arm64 image (2.14GB, of which
1.022GB unique). The one running container is
`securi-juice-lab` (`bkimminich/juice-shop:latest`, 533MB);
recreating the VM stops it and its state must be recreated
manually. Guest disk `/mnt/lima-colima-securi` is 59G with
30G used and 27G available (53%); the host disk file
`~/.colima/_lima/colima-securi/disk` shows 20G apparent size
(sparse; allocated use is far smaller). Host free space is
verified sufficient for a preservation save: 184GiB available
on the Data volume (`df -h`). A full save tar is on the order
of the 28.59GB logical image size before compression; check
`df -h /tmp` again immediately before saving.

Exact steps (draft; each numbered step needs the approval in
section 13.4; run in an interactive terminal where noted):

```bash
# 1. Host Rosetta install (ADMIN + license prompt; interactive).
#    Section 12.2 verified it is currently NOT functional:
#    arch -x86_64 fails with "Bad CPU type in executable".
sudo softwareupdate --install-rosetta
arch -x86_64 /usr/bin/true && echo HOST_ROSETTA_OK
arch -x86_64 /usr/bin/python3 -c 'import platform; print(platform.machine())'
#    Pass condition: both succeed; second prints x86_64.

# 2. Preserve the image store BEFORE any delete. Verify free
#    space first; save the named images explicitly (shared
#    layers are stored once per tar). Record checksums.
df -h /tmp
docker ps -a   # record securi-juice-lab config for recreation
docker save -o /tmp/pre-rosetta-webcheck.tar \
  securi-web-check:bindfix2-20261213 securi-web-check:bindfix-20261213
docker save -o /tmp/pre-rosetta-browsers.tar \
  securi-browser-replay:local securi-m1-browser:local
docker save -o /tmp/pre-rosetta-rest.tar \
  securi-portfolio:fb9b9eb89d41678a2696657f140d04b97f49c1fcba516c227a003e162597f7be \
  bkimminich/juice-shop:latest node:22-bookworm-slim alpine:latest
shasum -a 256 /tmp/pre-rosetta-*.tar
#    Volumes (trivy-cache-w218, 2.002GB) live in the VM disk
#    too. The trivy cache is rebuildable; export the volume
#    tar only if losing it needs approval. Build cache
#    (23.52GB) is not preserved by save/load; budget a cold
#    rebuild after recreation.

# 3. Recreate the VM with Rosetta. Profile params preserved
#    from colima.yaml (aarch64, vz, virtiofs, 4 cpu, 8GiB,
#    60GiB disk, docker). Do NOT add --data to delete unless
#    an empty-store rebuild is explicitly approved: verified
#    help says --data deletes container runtime data. Treat
#    the store as lost either way until step 5 proves it.
colima stop -p securi
colima delete -p securi
colima start -p securi --arch aarch64 --vm-type vz \
  --mount-type virtiofs --hostname colima-securi \
  --cpus 4 --memory 8 --disk 60 --runtime docker \
  --vz-rosetta
#    --save-config defaults to true, so rosetta:true persists
#    to ~/.colima/securi/colima.yaml. --binfmt becomes a no-op.

# 4. Confirm the translator switched from QEMU to Rosetta.
docker buildx inspect colima-securi
colima ssh -p securi -- ls /proc/sys/fs/binfmt_misc/
#    Record the x86_64 interpreter line verbatim. QEMU binary
#    still present = Rosetta did not take effect; stop here.

# 5. Restore images and verify against the table above.
docker load -i /tmp/pre-rosetta-webcheck.tar
docker load -i /tmp/pre-rosetta-browsers.tar
docker load -i /tmp/pre-rosetta-rest.tar
docker system df
docker images securi-web-check

# 6. PROBE GATE (small amd64 executions; SIGILL = stop, no
#    full build). Needs network for the npx downloads.
docker run --rm --platform linux/amd64 \
  node:22-bookworm-slim node --version
docker run --rm --platform linux/amd64 \
  node:22-bookworm-slim sh -c \
  'node --version && npx -y esbuild@0.28.1 --version && npx -y rollup --version'

# 7. Full build: identical to section 13.1 steps 2-5
#    (--platform linux/amd64, distinct amd64 tag, inspect,
#    /healthz probe, save + checksum). Keep the full log.
```

Rollback: recreate without `--vz-rosetta` (same params,
`colima delete -p securi` + `colima start ...` without the
flag) restores QEMU binfmt. The host Rosetta install itself
is an OS component; no uninstall step is drafted here. If
step 6 SIGILLs, the Rosetta path has failed its gate: fall
back to Option A or B rather than retrying variations on the
same translator. Downtime note: from `colima stop` until
step 5 completes, no local Docker work is possible on this
host, and the cold build cache makes the first rebuild slow.

### 13.4 Choice summary and approvals needed

| Option | Machine | SIGILL gone? | Main cost or blocker | Approval needed |
|---|---|---|---|---|
| A. Native host | amd64 workstation | Yes, by construction | Needs access to an amd64 machine | Run build there; transfer image to VPS |
| B. GitHub Actions | `ubuntu-latest` runner | Yes, by construction | No securi GitHub repo exists yet | Create repo/workflow, GHCR publish, VPS pull |
| C. Rosetta local | This M1 + recreated VM | Only if step-6 probes pass (**unverified**) | Admin install + VM delete/recreate; 28.59GB store at risk; downtime | Host install, VM surgery, preservation saves |

Recommendation unchanged from section 12.4: Option A first;
Option B when a securi GitHub repo exists and automation is
wanted; Option C only if a local M1 build is specifically
required. This prep authorizes none of them. In particular:
no `softwareupdate --install-rosetta`, no `colima delete`,
no buildx build, no workflow creation, and no git/`gh`
push or dispatch is approved by this section.




