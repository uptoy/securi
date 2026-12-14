# PROBE-EVAL-TS — owner sign-off assessment for deferred `probe` / `evaluate` TypeScript migration

> **【履歴】** 本書は `securi-oss-audit-v2/` の時点記録（履歴コーパス）です。現行の主張は [docs/INDEX.md](../docs/INDEX.md) の正本で確認してください。承認状態は [APPROVAL-REGISTRY](../docs/operations/APPROVAL-REGISTRY.md)、インフラの数値は [INFRASTRUCTURE](../docs/operations/INFRASTRUCTURE.md) が正本です。本文の数値や主張は、記録された時点のものとして読んでください。

Snapshot: 13 Dec 2026, evening JST. Read-only assessment; no source code was changed.
**Purpose:** a decision-ready basis for lifting the deferral on exactly two files —
[`poc/src/probe.mjs`](../poc/src/probe.mjs) (356 lines) and
[`poc/src/evaluate.mjs`](../poc/src/evaluate.mjs) (475 lines) — under
`securi-oss-audit-v2/APPROVALS-PENDING.md` §10 (item j)（未追跡の参照先: `securi-oss-audit-v2/APPROVALS-PENDING.md`）
and [`securi-oss-audit-v2/TS-NEXT.md`](TS-NEXT.md) (ranks 1 and 5).
House rules are in [`poc/TYPESCRIPT.md`](../poc/TYPESCRIPT.md): strict,
no `any` / `@ts-ignore` / `@ts-expect-error` / `@ts-nocheck`, no `@types/node`
(`node:` modules loaded by string-specifier dynamic import and narrowed from
`unknown`), shared types only in `src/web-types.mts`, and `.mts` + generated
`.mjs` shipped together in `src/` (`build:ts`) because the VPS image copies
only generated `.mjs`.

## Recommendation in one paragraph

Approve a **freeze-then-migrate** for both files, in this order:
**freeze both interfaces on paper first (this document, §4–§5), then migrate
`probe` first, then `evaluate`, never in parallel and never bundled with
`modes` migration.** `probe` goes first because it is the TS-NEXT rank-1
substantive item, its sole production importer is `modes.mjs`, its only
dependency (`policy`) is already migrated, and its dedicated test suite
exercises the DNS-pinning safety path end-to-end with injected fakes.
`evaluate` goes second because it is technically easier (pure, zero
dependencies, no `node:` modules) but has the widest blast radius
(6 production importers, 22 exports) and needs new shared types in
`web-types.mts`, so it benefits from the probe migration proving the
freeze-and-gate process first. Estimated combined effort: **1.5–3 working
days** sequential including gates (see §7). The alternative — keep deferring
both — is item (j) option "neither" in APPROVALS-PENDING and leaves the two
named deferral groups (comms and judgement) untyped; fallbacks named in
TS-NEXT (`tls-reference`, `carpathian-projection`) have since migrated, so
the next fallback would need re-ranking.

## Verification state at snapshot

- Neither twin exists: `poc/src/probe.mts` and `poc/src/evaluate.mts` are
  absent (checked at assessment time); `probe.mjs` is still 356 lines and
  `evaluate.mjs` still 475 lines, matching TS-NEXT.
- `probe`'s only local dependency is migrated: `policy.mts` (202 lines)
  exists with generated `policy.mjs`; it exports `classifyTarget`,
  `redactUrl`, and the `TargetKind` / `ClassifiedTarget` types `probe` needs.
- `evaluate` has zero imports (local or `node:`) — a pure leaf.
- Counts elsewhere have drifted since both TS-NEXT (39 `.mts` / 34 `.mjs`-only
  at 21:09 JST) and TYPESCRIPT.md (42 / 31): `normalize`, `web-mode-comparison`,
  `html`, `tls-reference`, and `carpathian-projection` twins landed after the
  TS-NEXT snapshot. **Re-measure line counts and twin absence immediately
  before starting either migration** (TS-NEXT risk note 6; `modes.mjs` itself
  grew from 520 to ~969 lines during the same window, which is the churn this
  deferral exists to avoid colliding with).

## Decision table (for owner approval)

Tick one row. Rows are cumulative in the recommended sequence; "freeze" means
agreeing §5 (evaluate) and/or §4 (probe) as the unchanging contract for the
migration commit.

| Option | Freeze agreed | Migrate | Production blast radius if behaviour slipped | Gate |
|---|---|---|---|---|
| A. Both, probe first (**recommended**) | probe §4 + evaluate §5 | `probe`, then `evaluate` | probe: CLI `simple` only; evaluate: CLI + web TTL/mail/passive paths | probe suite (25) + evaluate suites (see §5) + full suite + `tsc` exit 0 |
| B. Probe only | probe §4 | `probe` | CLI `simple` only (`modes.runSimple`) | `probe.test.mjs` + full suite |
| C. Evaluate only | evaluate §5 (all 22 exports) | `evaluate` | 6 src modules incl. shipped web image (`web-tls*`, `web-passive`, `web-mail`) | 5 evaluate-related test files + web-tls/passive/mail suites + full suite |
| D. Neither (keep deferral) | — | — | none now; type debt remains on both safety and judgement paths | fall back to re-ranked next tier (`target-lock.mjs` is the verified still-unmigrated TS-NEXT fallback) |

Explicitly **not** approved by any row: behaviour changes, dropping
"unused" exports (`probe.USER_AGENT`, `evaluate.GRADE_RANK`, `evaluate.parseCsp`
— see inventories), adding `@types/node`, editing importers, or migrating
`modes.mjs`/`render.mjs`/`web-score.mjs` in the same change.

---

## 1. `probe.mjs` — inventory

### 1.1 Runtime role (safety path, CLI-only)

`probe` is the read-only communications layer for the CLI simple diagnosis.
Its only production caller is `runSimple` in
[`poc/src/modes.mjs`](../poc/src/modes.mjs) (lines 61–75), which chains:
`fetchPage` (top page) → `probeHttpRedirect` (http→https) →
`probeCert` (TLS certificate) → `probeDns` (SPF/DMARC/MX/CAA/DKIM) →
`fetchScripts` (same-origin JS, capped, for Retire.js) → `evaluateSite`.
It is **not** shipped in the web/VPS image: `poc/bin/stage-engine.mjs` lists
`src/probe.mjs` in its `FORBIDDEN` set, and neither deploy Dockerfile copies
it. A migration error here therefore cannot reach the web engine; it can
reach a CLI simple run against the own-domain target.

Safety behaviour that must not change (all currently implemented, all tested):

- **Pre-request guard.** Every entry point calls `guard()` →
  `policy.classifyTarget`/`redactUrl` before any network or DNS action;
  off-scope targets throw with the redacted URL and policy reason. Default
  `allowKinds` is `['own']` everywhere.
- **DNS pinning (TOCTOU close).** `resolvePinnedAddress` resolves A records
  once (2,500 ms deadline, resolver `cancel()` on expiry), then requires
  **all** addresses to be public IPv4 for `own` (14-range `NONPUBLIC`
  BlockList, deliberately identical to `web-passive.mjs`) or **all** loopback
  for `lab`; a single non-public/mixed address rejects the whole target
  (DNS-rebinding defence). IP literals skip resolution (already guarded).
- **Pinned connect.** `pinnedRequestOnce` connects only to `addresses[0]`;
  the original hostname survives only in the `Host` header and, for HTTPS,
  TLS `servername` + `checkServerIdentity`, with `rejectUnauthorized: true`
  always (also forced per-call in `probeCert`, R3-17). No SNI for IP literals.
- **Redirect discipline.** `fetchPage` follows ≤2 redirects, same host
  (host including port) only; cross-host throws without requesting.
  `probeHttpRedirect` and `fetchScriptOnce` never follow.
- **Bounded reads.** `readLimited` caps bytes (`truncated` flag, destroys
  the response); `maxHeaderSize` 16,384; `AbortSignal.timeout` per request.
- **Communication log.** `logEntry` returns frozen entries; HTTP targets are
  `redactUrl`-ed (credentials/query/fragment stripped); DNS failures are
  logged, and the `lookup` null-vs-`[]` distinction
  (unconfirmed vs no-record, D-08/A7) is preserved for `evaluate`.
- **DKIM discipline.** Only a human-supplied selector matching
  `/^[A-Za-z0-9_-]{1,63}$/` is queried; nothing is guessed.

### 1.2 Exports (7) and who uses them

| Export | Kind | Production user | Test user |
|---|---|---|---|
| `USER_AGENT` (`'site-check-poc/0.1 (self-check)'`) | const | imported by `modes.mjs` but **unused there** (modes uses its own `USER_AGENT_LAB` for lab tools; it is a dead import) | none directly |
| `logEntry(kind, method, target, status, bytes, started)` | fn → frozen entry | internal only | `probe.test.mjs` (redaction test) + all log assertions |
| `fetchPage(url, opts)` | async fn | `modes.runSimple` | 12 tests |
| `probeHttpRedirect(url, opts)` | async fn | `modes.runSimple` | 2 tests |
| `probeCert(host, opts)` | async fn | `modes.runSimple` | 4 tests (1 openssl-gated) |
| `probeDns(domain, opts)` | async fn | `modes.runSimple` | 2 tests (+1 DNS-timeout/unconfirmed test) |
| `fetchScripts(urls, opts)` | async fn | `modes.runSimple` | 3 tests |

Internal (non-exported): `guard`, `resolvePinnedAddress`, `readLimited`,
`pinnedRequestOnce`, `lookup`, `fetchScriptOnce`, the two BlockLists,
`DKIM_SELECTOR`, `DNS_PIN_TIMEOUT_MS`.

Importers: **2 files** — `poc/src/modes.mjs` (src) and
`poc/test/probe.test.mjs` (test). Mentions in `stage-engine.mjs` (forbidden
list) and `S7-active-scope.test.mjs` (forbidden-source scan) are string
checks, not imports; same-named local `fetchPage` parameters in
`web-crawl`/`web-passive`/`web-audit` are unrelated. This matches TS-NEXT
rank 1: "2 (1/0/0/1), Out(unmig) 0".

### 1.3 Dependencies and typing pressure

Outgoing: 7 `node:` modules (`tls`, `dns/promises`, `http`, `https`, `net`,
`fs/promises`, `path`) + migrated `./policy.mjs`. Under the no-`@types/node`
house rule none may be statically imported in `.mts`. Cost concentrates in
three structural points, not in line count:

1. **Top-level `BlockList` construction** (`NONPUBLIC`/`LOOPBACK` at module
   load) plus sync `isIP`/`isIPv4`/`checkServerIdentity` — these need a
   top-level-await dynamic load before the consts initialise (precedent:
   `normalize/common.mts` top-level-awaits `node:crypto` for a sync API),
   or lazy initialisation. Either is a restructuring of initialisation,
   the highest-risk edit in the migration.
2. **Injectable seams with sync defaults** — `httpRequest`/`httpsRequest`
   default to the real `node:http(s)` `request`, `tlsConnect` to
   `tls.connect`, `resolver` optional-or-`new Resolver()`. Tests inject
   fakes (`fakeResolver`, fake `../httpsRequest` wrappers, `fakeTlsConnect`,
   a hanging `{cancel, resolve4}` resolver, a pending `{resolveTxt,…}`
   resolver). The `.mts` option types must be minimal structural types
   accepting those fakes, not the real Node types, or the suite breaks.
3. **Response/request stream shapes** — `readLimited` async-iterates the
   response (`Buffer.isBuffer`/`Buffer.from`/`Buffer.concat`/`subarray`),
   reads `headers.location`/`set-cookie`, calls `destroy?.()`;
   `probeCert` uses a promise-style `tlsConnect` returning a socket with
   `getPeerCertificate`/`authorized`/`authorizationError`/`on`. All need
   local minimal types narrowed from `unknown` (precedents:
   `web-asset-reader.mts` lazy `node:https`/`node:tls`,
   `carpathian-projection.mts` `BufferLike`). `policy` types
   (`ClassifiedTarget`, `TargetKind`) should be imported type-only from
   the generated `./policy.mjs` specifier, per house pattern.

### 1.4 Test coverage

[`poc/test/probe.test.mjs`](../poc/test/probe.test.mjs): 455 lines, **25 tests**,
real loopback servers on `127.0.0.1:0` plus injected fakes; nothing touches
the real target or third parties (`.invalid` names only). Coverage includes
the whole pinning matrix (non-public-only reject, mixed public+private
reject, single-resolve pinning across redirects, DNS deadline, lab-loopback
pinning and lab-public reject), redirect host discipline, truncation and
slow-body timeout, off-scope rejection for every entry point, DKIM selector
validation, DNS-timeout-preserves-unconfirmed, log redaction
(query/fragment stripped), and untrusted-certificate reason surfacing
(openssl-gated, skipped when openssl is absent — the one environment
dependency to note in the gate log). Correction to TS-NEXT: the `modes`
tests (`modes-run-internal`, `modes-offline-revocation`) exercise
`runInternal`, **not** `runSimple`, so they do not gate `probe`; the real
gate is `probe.test.mjs` plus the full suite.

---

## 2. `evaluate.mjs` — inventory

### 2.1 Runtime role (pure judgement; CLI **and** shipped web leaf)

`evaluate` performs **no I/O and has no imports**. It turns already-fetched
values into grades (S/A/B/C/D plus `未確認` unconfirmed, `対象外`
not-applicable, `判定不能` withheld, `参考` reference) per
[`REPORT_DESIGN.md`](../REPORT_DESIGN.md) §3–§4, including the provisional
rules noted at the top of the file. It runs in two places:

1. **CLI simple:** `modes.runSimple` passes probe/html/retire outputs to
   `evaluateSite`, which builds 13 items (SPF, DMARC, DKIM, HTTPS redirect,
   certificate, mixed content, HSTS, CSP, frame, nosniff, referrer,
   JS libraries, cookie), aggregates areas → overall via `aggregate`, and
   attaches ungraded reference items. `render.mjs` prints
   `EVALUATION_METHOD` (version `簡易診断の評価規則 v2（2026-12-12）` + rule
   texts) into the report — that text is user-visible output, not internal.
2. **Web/VPS (shipped):** the same leaf functions are reused by unmigrated
   web modules so thresholds cannot drift: `evaluateCert` in
   `web-tls.mjs`, `web-tls-checks.mjs`, `web-passive.mjs` (60/30-day rules);
   `evaluateHttpsRedirect` in `web-passive.mjs`; `evaluateSpf` +
   `UNCONFIRMED` in `web-mail.mjs`. `evaluate.mjs` is copied into both
   `poc/deploy/cloud-run/Dockerfile.basic` and the crypto-tools Dockerfile.
   Unlike `probe`, a behaviour slip here reaches the shipped web engine.

### 2.2 Exports (22) and who uses them

Constants (5): `GRADE_RANK` (frozen S=5…D=1), `UNCONFIRMED`, `NOT_APPLICABLE`,
`WITHHELD`, `EVALUATION_METHOD` (frozen version + rules).
Functions (17): `evaluateHsts`, `parseCsp`, `evaluateCsp`, `evaluateFrame`,
`evaluateNosniff`, `evaluateReferrer`, `evaluateCookies`, `evaluateDmarc`,
`evaluateSpf`, `evaluateDkim`, `evaluateHttpsRedirect`, `evaluateCert`,
`evaluateMixed`, `scrubPaths`, `evaluateJsLibraries`, `aggregate`,
`evaluateSite`.

Importers: **11 files — 6 src, 5 test** (matches TS-NEXT "11 (6/0/0/5)"):

| Importer | Imports |
|---|---|
| `src/modes.mjs` | `evaluateSite` |
| `src/render.mjs` | `EVALUATION_METHOD` (`.version`, `.rules`) |
| `src/web-mail.mjs` | `evaluateSpf`, `UNCONFIRMED` |
| `src/web-passive.mjs` | `evaluateCert`, `evaluateHttpsRedirect` |
| `src/web-tls-checks.mjs` | `evaluateCert` |
| `src/web-tls.mjs` | `evaluateCert` |
| `test/evaluate.test.mjs` | all except `GRADE_RANK`, `parseCsp`, `scrubPaths` directly |
| `test/evaluate-retire.test.mjs` | `evaluateJsLibraries`, `evaluateSite`, `scrubPaths`, `UNCONFIRMED`, `NOT_APPLICABLE` |
| `test/review-fixes.test.mjs` | `evaluateDmarc/Spf/Dkim/Hsts/Cookies/Csp/Cert/HttpsRedirect`, `UNCONFIRMED`, … |
| `test/safety-fixes.test.mjs` | `evaluateDmarc`, `evaluateSpf`, `evaluateDkim`, `evaluateSite`, `UNCONFIRMED` |
| `test/render.test.mjs` | `evaluateSite` (fixture) |

Export-use notes for the freeze: `GRADE_RANK` and `parseCsp` have **no
external importer** (internal use only: `aggregate`/`capGrade`, and
`evaluateCsp` respectively) but are still exported surface — freezing must
keep them or explicitly approve removal as a separate change. Most header
evaluators (`evaluateHsts/Csp/Frame/Nosniff/Referrer/Cookies/Mixed`) are
reached in production only through `evaluateSite`; their direct importers
are tests. `evaluateCert` is the most-shared export (3 src + 2 test files).

### 2.3 Typing pressure (no `node:` cost; semantic cost instead)

The hard part is not modules but **loose, distinguishable input shapes** that
must be typed without tightening behaviour:

- **null vs `[]` vs `undefined` is load-bearing.** DNS records: `null` =
  unconfirmed (transient failure), `[]`/absent = no record (grade C);
  cookies: `null` = unconfirmed, `[]` = not-applicable; headers:
  `null` = not fetched (all header items become unconfirmed, overall
  withheld), absent key = missing header (grade C); `evaluateMixed`:
  non-array = unconfirmed. Typing any of these as plain `string[]` breaks
  the D-08/A7 semantics the tests pin.
- **Callers pass partial shapes.** `web-tls.mjs` calls
  `evaluateCert({ validTo }, now)` (no `authorized`/`error`);
  `evaluateCert` itself accepts falsy cert, non-`Date` `validTo`, and
  `NaN` dates as grade D, and a fixed connection-failure code list as
  unconfirmed. The cert input type needs optionals throughout.
- **Retire report is external data.** `evaluateJsLibraries(retire, scan)`
  reads `retire.data[].results[]` (`component`, `version`, `detection`,
  `vulnerabilities[]`) and `retire.errors[]`, plus `scan` counters that may
  be `undefined` idiomatically ("not checked" ≠ 0). Input should be
  `unknown`-narrowed or a minimal optional-field interface, per house rule.
- **Aggregate/item records are the display contract.** `item()` freezes
  `{id, area, label, grade, status, basis, scope, notChecked, source,
  radar}`; `aggregate` returns `{areas, overall, overallStatus
  (final|capped|withheld), overallReasons, unconfirmedCount, coverage,
  method}`; `evaluateSite` adds `references`. `modes` reads `items`
  (grade C/D → findings) and `render`/sales paths read the rest, so field
  names and the grade-string union (incl. Japanese sentinels) are frozen.
- **Shared types must land in `web-types.mts`** (house rule: shared types
  only there, never per-file copies). New evaluation types therefore touch
  the shared file — coordinate as its own reviewed hunk, ideally in the
  evaluate commit only, before `.mts` conversion.

### 2.4 Test coverage

Dedicated: [`poc/test/evaluate.test.mjs`](../poc/test/evaluate.test.mjs)
248 lines / 22 tests (every header/DNS/cert/JS evaluator, aggregation caps,
withheld rules, the 2026-12-12 observed-values fixture, `EVALUATION_METHOD`
content) and
[`poc/test/evaluate-retire.test.mjs`](../poc/test/evaluate-retire.test.mjs)
225 lines / 21 tests (`evaluateJsLibraries` state machine,
`evaluateSite` JS wiring, `scrubPaths`). Cross-cutting:
`test/review-fixes.test.mjs` and `test/safety-fixes.test.mjs` re-pin the
regex/delimiter fixes (R5-12/13/15/19/20) and DNS-unconfirmed behaviour;
`test/render.test.mjs` consumes `evaluateSite` output end-to-end.
Indirect production coverage: `web-tls`, `web-tls-checks`,
`web-passive`, and `web-mail` suites exercise the shared leaf functions.
Gaps to state plainly: `parseCsp` and `GRADE_RANK` are covered only
indirectly; no snapshot/golden test freezes the 22-export surface itself,
which is why §5 proposes recording the freeze before conversion.

---

## 3. Side-by-side risk summary

| Dimension | `probe.mjs` (356 lines) | `evaluate.mjs` (475 lines) |
|---|---|---|
| Runtime reach | CLI `simple` only; forbidden in web engine/stage | CLI simple **and** shipped web image (basic + crypto-tools) |
| Production importers | 1 (`modes`) + 1 test | 6 src + 5 test |
| Outgoing deps | 7 `node:` + migrated `policy` (0 unmigrated) | 0 |
| Main migration hazard | Re-initialising `node:` defaults/BlockLists under dynamic import; weakening DNS pinning or injectable fakes by over-typing | Tightening `null`/`[]`/`undefined` distinctions; shared-type churn in `web-types.mts`; 22-export surface drift |
| Dedicated gate | `probe.test.mjs` (25 tests, pinning matrix) | `evaluate` (22) + `evaluate-retire` (21) + review/safety/render suites |
| Behaviour-change tolerance | **Zero** (safety path) | **Zero** (judgement path; threshold drift = wrong grades in shipped web checks) |
| Deferral group (TYPESCRIPT.md) | comms group (crawl expansion) | judgement/display group (display rework) |

Shared risks: concurrent edits by parallel slots (re-check twins/lines at
start; roll back `.mts` + generated `.mjs` as a pair); generated-`.mjs` diff
review is mandatory because the shipped artifact is generated code; a twin
without its generated `.mjs` is undeployable and must never be committed alone.

## 4. Freeze contract — `probe` (agree before migration)

Policy boundary unchanged. The migration commit must preserve, verbatim:

- All 7 exports with current names, option names, defaults
  (`allowKinds ['own']`, `timeoutMs` 15000/10000/10000/2500, `maxRedirects 2`,
  `maxBytes` 2,000,000 / 1,000,000, `maxFiles 20`, `port 443`) and
  `USER_AGENT` value — including the currently test-unused `logEntry`
  export and the `modes`-imported-but-unused `USER_AGENT` binding
  (removal, if ever wanted, is a separate approved change).
- Guard-before-anything ordering, `redactUrl` in every log/error path,
  and thrown-error conditions (off-scope, cross-host redirect, redirect
  limit, DNS failure/rejection, DKIM selector format).
- Pinning semantics: single `resolve4` per host, deadline + `cancel()`,
  all-public-IPv4 (`own`) / all-loopback (`lab`) requirement, IP-literal
  passthrough, connect only to the pinned address, Host/SNI/checkServerIdentity
  on the original hostname, `rejectUnauthorized: true` unconditional.
- Return shapes: `fetchPage → {finalUrl, status, headers, setCookies,
  body, truncated}`; `probeHttpRedirect → {status, location|null}`;
  `probeCert → {validTo: Date|null, authorized, error}` (never resolves
  rejected on cert failure; failure is data);
  `probeDns → {spf, dmarc, mx, caa, dkim}` with `null` = unconfirmed vs
  `[]` = no record; `fetchScripts → [{url (redacted), file, bytes}]`;
  frozen `logEntry` shape `{at, kind, method, target, status, bytes,
  durationMs}`.
- Injectable seams (`resolver`, `httpRequest`, `httpsRequest`,
  `tlsConnect`, `dnsTimeoutMs`) keep accepting the minimal fake shapes
  the current tests inject; tightening them to real Node types is a
  contract break.

## 5. Freeze contract — `evaluate` (agree before migration; TS-NEXT precondition)

All 22 exports frozen — names, signatures, return fields, grade strings,
and judgement thresholds. In particular:

- Constants: `GRADE_RANK` values {S:5,A:4,B:3,C:2,D:1}; `UNCONFIRMED` /
  `NOT_APPLICABLE` / `WITHHELD` literal strings; `EVALUATION_METHOD.version`
  (`簡易診断の評価規則 v2（2026-12-12）`) and its rule texts (**any text
  change is a version bump and a renegotiation**, since `render` prints it).
- Per-function extras that callers/tests read: `evaluateCsp →
  {grade, status, unsafeScript, wildcards, hasFrameAncestors}`;
  `evaluateDmarc → {grade, status, policy}`; `evaluateJsLibraries →
  {grade, status, basis, radar?}`; all others `{grade, status}` at minimum.
- `aggregate(items) → {areas[{name, grade, unconfirmed, counts}],
  overall, overallStatus ('final'|'capped'|'withheld'), overallReasons,
  unconfirmedCount, coverage{graded, unconfirmed, notApplicable,
  reference, total}, method}` with area = lowest graded item, unconfirmed
  caps at A, required areas (`通信の暗号化`, `安全なブラウザ設定`) with
  unconfirmed ⇒ withheld, reference items excluded from overall.
- `evaluateSite(input) → {items (13, frozen, fields per §2.3), areas,
  overall…, references (8 frozen entries)}` including the
  headers-not-fetched ⇒ unconfirmed/withheld rule and the
  cookie-item-always-present rule.
- Input distinctions in §2.3 (`null` vs `[]` vs absent, partial cert
  objects, `undefined` scan counters) are part of the contract.
- No export removed or renamed — explicitly including externally-unused
  `GRADE_RANK` and `parseCsp`.

## 6. Recommended freeze-then-migrate sequence

1. **Re-verify (15 min).** Confirm no `probe.mts`/`evaluate.mts` twin has
   landed, re-count lines (356/475 at snapshot), and confirm no parallel
   slot is editing `probe.mjs`, `evaluate.mjs`, `modes.mjs`, `render.mjs`,
   or `web-types.mts`. If churn is active on either file, stop.
2. **Freeze (owner sign-off).** Approve §4 and/or §5 via the line in §8.
   Optionally land the freeze as a doc-only commit referencing this file;
   no code change in this step.
3. **Migrate `probe` (if approved).** Write `probe.mts` preserving §4;
   runtime specifier stays `./policy.mjs`; `node:` loads follow the
   `web-asset-reader`/`common` pattern with minimal local types; shared
   types only via `web-types.mts` if genuinely shared (probe-local seam
   types stay local). Run `npm run build:ts`, review the generated
   `probe.mjs` diff line-by-line, `npm run typecheck` exit 0, then
   `probe.test.mjs` + full `npm test`. Importer edits: none expected
   (`modes.mjs` specifier unchanged; its dead `USER_AGENT` import stays).
4. **Migrate `evaluate` (if approved).** First add evaluation types to
   `web-types.mts` as a separate reviewed hunk; then convert to
   `evaluate.mts` preserving §5 exactly. Same gates, plus
   `evaluate-retire`, `review-fixes`, `safety-fixes`, `render`, and the
   `web-tls`/`web-tls-checks`/`web-passive`/`web-mail` suites. Confirm
   both Dockerfiles still copy the regenerated `evaluate.mjs` unchanged
   in path and permissions.
5. **Close-out.** Update `poc/TYPESCRIPT.md` counts/deferral lists in the
   same landing; note the new twins in TS-NEXT follow-ups. Rollback for
   either step is reverting the `.mts` + generated `.mjs` pair together —
   never one without the other.

Do not parallelise steps 3–4: they share the `web-types.mts` risk surface
and the `modes.mjs` importer, and sequential landing lets the probe gate
prove the freeze process before the wider-blast evaluate conversion.

## 7. Effort estimate

Estimates are for one engineer, sequential, including build/typecheck/test
gates and generated-diff review; confidence is low-medium (±50%) because
the `node:`-loading restructuring in `probe` has no exact precedent
(top-level BlockList + four injectable defaults in one module).

| Step | Estimate | Driver |
|---|---|---|
| Freeze sign-off (steps 1–2) | 0.5–1 h | doc review only |
| `probe` migration (step 3) | 6–12 h (1–2 days) | 7 `node:` modules, initialisation restructure, seam typing; test suite is strong, which speeds verification but not typing |
| `evaluate` migration (step 4) | 4–8 h (0.5–1 day) | 22 exports, input-shape types into `web-types.mts`, no `node:` cost |
| **Total (option A)** | **1.5–3 working days elapsed** | sequential by design |

## 8. Approval line (reply-ready)

```text
Approve (j): lift deferral for both (probe first, then evaluate), interface freeze = probe: policy boundary unchanged (PROBE-EVAL-TS §4) | evaluate: 22 exports frozen (§5) agreed. Fallback re-rank if churn blocks start.
```

Substitute `probe only` / `evaluate only` / `neither` per the decision
table. Approving this line authorises the freeze contracts in §4–§5 **for
these two files only**; the judgement/display and comms deferral groups in
`poc/TYPESCRIPT.md` remain in force for every other file until separately
approved.

## 9. Update — 13 Dec 2026: TS-REMAINING25 triage confirmation

[TS-REMAINING25-TRIAGE.md](TS-REMAINING25-TRIAGE.md) (triage of the 25
unmigrated `src/*.mjs` modules, 12,829 lines) confirms the premise of
Option A without changing it: **freeze → `probe` → `evaluate`**, sequential,
never parallel and never bundled with `modes`.

- **`probe` (356 lines, HIGH):** DNS-pinning implementation (resolve once,
  connect to the pinned IP with `Host` / `servername` / `checkServerIdentity`,
  reject mixed public/private answers), 1 production importer (`modes`),
  CLI-only / FORBIDDEN from the web image. Goes first under Option A.
- **`evaluate` (475 lines):** 0 dependencies and no `node:` modules, but
  22 exports consumed by 6 production importers, so its shared types must
  be frozen in `web-types.mts` first (§5) before conversion. Its in-set
  dependents (`web-tls-checks`, `web-mail`, `web-passive`, `render`,
  `web-tls`, `modes`) should not migrate before it; Batch 1 placement
  satisfies this.

The triage's remaining **HIGH** batch, for sequencing after Batch 1 and
never bundled into it, is: `probe`, `exec`, `target-lock`, `web-passive`,
`modes` — `probe` and `web-passive` are the two pinning implementations
(CLI-only vs shipped; `web-passive` needs its own pinning freeze, placed
last-tier), `exec` owns process-group spawn/kill, `target-lock` is the
tiny 87-line lock primitive, and `modes` migrates last among CLI files
after its dependencies are typed.

**Orphans added to the owner approvals (Batch 0 freeze):** `kev.mjs`
(121 lines) and `sales.mjs` (612 lines) each have **0 production
importers** (test importers only). The owner must decide
**migrate vs retire** (triage adds wire-up as a third option for `sales`)
before Batch 4 spends effort on `sales`; if both are retired, the
remaining set drops from 25 to 23 modules. This decision is recorded
here as an addition to the approvals pending for item (j) and does not
alter the §8 approval line for `probe` / `evaluate`.
