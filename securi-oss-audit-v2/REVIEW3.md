# REVIEW3 critical review (round 3, read-only)

> **【履歴】** 本書は `securi-oss-audit-v2/` の時点記録（履歴コーパス）です。現行の主張は [docs/INDEX.md](../docs/INDEX.md) の正本で確認してください。承認状態は [APPROVAL-REGISTRY](../docs/operations/APPROVAL-REGISTRY.md)、インフラの数値は [INFRASTRUCTURE](../docs/operations/INFRASTRUCTURE.md) が正本です。本文の数値や主張は、記録された時点のものとして読んでください。

Date: 2026-12-13 21:18 JST. Reviewer: independent critical review, round 3
(no code edits; this file is the only tree write). Scope: today's fix batch
items 1-8 as tasked. Sources are the current tree under `poc/src/` (the
`.mts` files are the source of truth; the sibling `.mjs` files are `tsc`
build output per `poc/tsconfig.build.json`).

Method: full reads of `web-audit.mjs`, `web-consent-watch.mjs`,
`web-abort.mts/.mjs`, `web-mode-projection.mts/.mjs`, `web-types.mts`,
`web-finding-lifecycle.mts`, `web-check-bridge.mts`, `web-check-adapter.mts/.mjs`,
`normalize/retire.mts/.mjs`, plus the projection consumers in
`web-report.mjs`, `web-score.mjs`, `web-ui.mjs`. Every `.mts` -> `.mjs`
pair in scope was rebuilt with `tsc -p tsconfig.build.json --outDir
/tmp/review3-build` and diffed: 0 diff lines for all eight modules
(`web-abort`, `web-check-bridge`, `web-check-adapter`, `web-types`,
`web-finding-lifecycle`, `normalize/retire`, `web-consent-watch`,
`web-mode-projection`); `tsc --noEmit -p tsconfig.json` exit 0. Targeted
probes were run from `/tmp/review3-probe.mjs` (outside the tree; 24 probes,
results quoted per item). Snapshot stable since the 21:13 JST build
(hashes at the end).

## Verdict table

| # | Item | Verdict | Tests (this run) |
|---|------|---------|------------------|
| 1 | Consent wiring in `web-audit.mjs` | PASS (3 low findings) | consent 5/5, audit 34/34, consent-watch 23/23 |
| 2 | `abortedReport` projection | PASS (1 low finding) | audit 34/34 |
| 3 | `web-report` modeProjection alias removal | PASS | report 19/19, projection 14/14 |
| 4 | Bridge N3a/N3b + adapter validation | PASS (1 low finding) | bridge 17/17, adapter 12/12 |
| 5 | `web-types` N4 hasOwn | PASS | types-schema 32/32, convert 21/21 |
| 6 | Lifecycle hardening | PASS (2 low findings) | lifecycle 21/21 |
| 7 | Retire softening fail-soft shapes | PASS (1 low finding) | evaluate-retire 21/21 |
| 8 | `web-abort` TS migration semantics | PASS (1 low finding) | abort 18/18 |

No high or medium defect was found in this batch. All findings below are
low severity (promptness gaps, degenerate-config edges, cosmetic shape
loss). No regression against REVIEW2 verdicts was observed.

## 1. Consent wiring in web-audit.mjs — PASS

Correct core behaviour, verified by tests and probes:

- Fail-closed start: the watch is created and `start()` + `assertValid()`
  run before transport (`web-audit.mjs:300-308`); an initially denied
  consent rejects with `ConsentWatchError` and transport never runs
  (`web-audit-consent.test.mjs:148-161`).
- `combinedSignal`: the per-call consent signal replaces `effectiveSignal`
  (`web-audit.mjs:308`, `web-consent-watch.mjs:437-439`), so consent loss
  aborts/races every stage like an external abort. Probe P1b (external
  abort only, 300 ms hanging transport) returned `aborted=true` in ~30 ms.
- `ConsentWatchError` rethrow: the transport catch rethrows consent loss
  as itself instead of returning a partial report (`web-audit.mjs:346-352`);
  everywhere else the `assertConsent()` call placed immediately before each
  `abortedNow()` return (`:353,362,382,424,449,474,516,537,585`) converts a
  consent-caused abort into the thrown `ConsentWatchError` while a pure
  external abort still returns the partial `abortedReport`. The Web-Check
  catch (`:409-418`) leaves rows empty on abort (no spurious unconfirmed
  rows) and lets the following `assertConsent()` throw. `finally` stops
  the watch on every exit (`:603-605`; tests assert `pendingCount() === 0`).
- Inactive by default: without `consentRecord` no watch is created and
  behaviour is unchanged (`web-audit-consent.test.mjs:202-208`).

Low findings:

- L1a (low, boundary promptness) — no `assertConsent()` between the DNS
  and mail stages (`web-audit.mjs:365-370`; next gate at `:382`). Probe
  P1a (revoke + clock advance inside the DNS stub): the audit correctly
  rejected with `ConsentWatchError/CONSENT_LOST`, but the mail stage had
  already run (`dns=1 mail=1`) because `auxiliaryDns` swallows the race
  rejection and execution continues to the mail call. Outcome is still
  fail-closed; one extra DNS-family stage executes after revocation.
  Same pattern, bounded: `observeSecondModernTls` (`:540-543`, internally
  timer-bounded at 1250 ms in `web-passive.mjs`), the Carpathian feed
  await (`:553`), and `replayOwnPage` (`:573-581`) are awaited without
  `raceWithAbort`, so abort/consent promptness there relies on the final
  `assertConsent()` at `:585` plus each stage's own bounds.
- L1b (low, latent) — `inspected` may be undefined when the script-evidence
  catch swallows an abort-named error (`web-audit.mjs:460-477`): if the
  error satisfies `abortError()` only via `isAbortError` while the combined
  signal is not aborted, flow falls through to `inspected.summary` and
  throws a raw `TypeError`. Currently unreachable in practice:
  `collectScriptEvidence` catches per-script fetch failures itself
  (`web-advisories.mjs:588ff`) and never throws `AbortError`. Latent only.
- L1c (low, precedence note) — a pre-aborted external signal returns
  `abortedReport([])` before the watch is even created
  (`web-audit.mjs:288`), so bad consent is never checked in that case.
  Probe P1c confirmed `aborted=true, transport=0, pending=0`. Defensible
  (nothing was collected), but untested as a precedence rule.

Info: `assertValid()` staleness (`web-consent-watch.mjs:419-424`) fails
closed as `CONSENT_STALE` when the injected clock jumps without timers
firing (covered by `web-audit-consent.test.mjs:163-200`); with the real
clock the 30 s default interval refreshes during every awaited stage.

## 2. abortedReport projection — PASS

`abortedReport` (`web-audit.mjs:275-287`) now runs the partial checks
through `projectForMode` and, in simple mode only, emits the same
`modeProjection {total, displayedCount, withheldCounts}` shape as the
normal return (`:592-596`). The `projectForMode` invariant
(displayed + withheld = total) holds for partial lists, including the
empty pre-abort case (`total 0`), and `web-score.mjs:854-863`
(`modeProjectionView`) accepts it. Abort tests pass
(`web-audit.test.mjs:680-790`), and probe P1b confirmed a prompt partial
report under a hanging transport.

Low finding:

- L2 (low, shape loss) — `abortedReport` never sets `auditMode` or
  `publicLookup`, unlike the normal return (`web-audit.mjs:597-598`).
  Probe P2 fed an aborted-style report to `buildAuditReportModel`:
  `mode=null, publicLookup=false, hasProjection=true`. Consequences are
  presentational only: the score model falls back to a `total` denominator
  (`web-score.mjs:897`) and an aborted public-lookup report renders with
  the own-host heading/intro instead of the public one. No counts are
  wrong (the projection line itself is correct). Also note the aborted
  simple-mode `total` counts only checks collected before the abort
  (pre-`expandUnavailableModeChecks`), which is inherent to a partial
  report and consistent with `aborted: true`.

## 3. web-report modeProjection alias removal — PASS

No aliasing remains anywhere in the chain. `web-audit` emits a fresh
`modeProjection` object; `modeProjectionView` (`web-score.mjs:854-863`)
validates shape and sums, then returns a snapshot copy
(`Object.fromEntries` at `:862`), so later caller mutation cannot leak
into HTML/PDF. `modeProjectionLine` (`web-report.mjs:156-167`) reads only
`model.modeProjection`, used at `:170,377,688`; a search for other
projection field names across `src/*.mjs` finds no fallback alias.
`web-ui.mjs:428-430` suppresses the line off-simple by setting
`modeProjection: undefined`, which all consumers guard (`typeof` checks /
`modeProjectionView` null) — harmless.

Evidence: `web-report.test.mjs:547-573` (snapshot + getter-trap tests for
both HTML and PDF) passes; probe P3 confirmed a `__proto__` withheld
category survives the snapshot (`protoCount=2`, prototype unpolluted,
caller mutation to 99 does not leak).

## 4. Bridge N3a/N3b + adapter validation — PASS

- N3a fixed: breach re-filter normalizes both sides
  (`web-check-bridge.mts:559-561` trim + lowercase + strip one trailing
  dot; filter at `:567-577`). Probe P4a: payload domain `Example.COM`
  kept breaches on `example.com`, `EXAMPLE.COM`, `sub.Example.com`, and
  `example.com.` (4 of 6), excluding `evil-example.com` and
  `example.com.evil.com`. REVIEW2's false negative is gone.
- N3b fixed: `resolveTimeoutMs` (`web-check-bridge.mts:164-170`) now
  requires a positive integer before any flooring. Probe P4b:
  `0.5/1.5/0/-1/NaN` all throw `TypeError`; `1` accepted. The audit-side
  factory validation (`web-audit.mjs:246-250`) surfaces a bad timeout at
  startup, verified by probe (`webCheckTimeoutMs: 0.5` throws at
  `createWebAudit`).
- Adapter validation is thorough (`web-check-adapter.mts`): string-field
  checks (`:77-83`), confidence/severity allowlists built from
  `CONFIDENCE`/`SEVERITIES` (`:50-51`, enforced `:142-149`), strict
  `dedupe_key` recovery (`:110-127`), requested-handler match (`:93-104,139-141`),
  duplicate-handler rejection (`:183-185`), and validated synthetic
  unconfirmed rows (`:196-233`). Probe P4c: null finding, bogus
  confidence, bogus severity, handler mismatch, and duplicates each throw
  `TypeError`; a valid bridge finding round-trips. (Passing `null` options
  also throws `TypeError`, via the `.mode` read — acceptable.)

Low finding:

- L4 (low, sibling of N3b) — the Web-Check *deadline* path still accepts
  fractions: factory validation allows any finite `> 0`
  (`web-audit.mjs:251-254`; probe: `webCheckDeadlineMs: 0.5` accepted),
  then `Math.floor` at `:394-396` can produce `0`, making
  `withWebCheckDeadline` time out immediately and degrade to unconfirmed
  rows (`:413-417`) instead of failing loudly at startup. Degenerate
  config only; mirror the bridge's integer check.

## 5. web-types N4 hasOwn — PASS

Fixed exactly as REVIEW2 suggested: `parseDiagnosticFinding` now requires
`Object.hasOwn(CONFIDENCE_KEY_BY_LABEL, trimmed)` before lookup
(`web-types.mts:401-404`; built `web-types.mjs:170-171`, parity verified).
Probe P5: confidences `toString`, `constructor`, `__proto__`,
`hasOwnProperty`, and `bogus` all parse to `null`;
`isDiagnosticFinding` agrees; padded `' confirmed '` still validates.
No other plain-object bracket lookup in `web-types.mts` accepts
user-controlled keys (`AUDIT_MODE_VALUES`/`SCAN_JOB_STATES` use
`Array.includes`). No finding.

## 6. Lifecycle hardening — PASS

The REVIEW2 vacuous-coverage gate remains, hardened further in
`web-finding-lifecycle.mts`: garbage coverage shapes are never comparable
(`:194`, via `parseCoverage`), the gate requires
`eligible > 0 && evaluated > 0 && unknown === 0 && evaluated >= eligible`
(`:196-201`), records validate `lastConfirmedState` vocabulary (`:130-133`),
complete false-positive marks (`:134-140` + `requireMark` `:370-378`), and
integer non-negative `recurrenceCount` (`:141-148`); `isEvaluatedInSnapshot`
rejects unknown `jobState` (`:206-208`). Probe P6 confirmed: partial/`{}`
suppressed marks, string marks, `__proto__` confirmed state, and fractional
recurrence counts all throw `TypeError`; empty-string coverage reasons make
coverage incomparable (fail-closed to `unverified`). Tests 21/21 pass,
including the REVIEW2 vacuous cases (`test:256-267`).

Low findings:

- L6a (low, fail-open edge) — `isCoverageComparable` ignores `attempted`
  and `excluded` entirely (`:196-201`). Probe P6: coverage
  `{eligible:5, evaluated:5, attempted:0, excluded:99, unknown:0}` returns
  comparable `true` despite the contradictory counts. The gate comment
  already warns counts cannot prove per-check evaluation; a caller
  supplying inconsistent coverage can still promote absent findings to
  `fixed`. Trusted-caller input, hence low.
- L6b (low, validation completeness) — state/mark consistency is not
  enforced: a record with `state: 'false-positive'` and `suppressed: null`
  passes `validateRecords` (`:121-153`) and is silently rewritten to
  `fixed` by the next evaluated absent scan (probe P6 `fpPassthroughState=fixed`),
  while a no-op scan preserves it. Relatedly, `validateRecords` discards
  `requireMark`'s normalized return (`:139`) and `requireId` returns IDs
  untrimmed (`:100-103`), so marks with padded fields or extra keys are
  stored verbatim by `freezeRecord` (`:105-113`). No security effect;
  counts stay consistent via `summarizeLifecycle`'s state-based bucketing.

## 7. Retire softening fail-soft shapes — PASS

`normalize/retire.mts` now degrades instead of throwing on malformed
Retire.js JSON: non-array `data`/`results`/`vulnerabilities` yield zero
items (`childRecords` `:83-86`), non-record entries become `{}`,
non-string `target`/CVE values are filtered (`:88-93,130`), and scalar
fields coerce via `String(...)` (`stringField` `:77-80`). Probe P7:
`null` report, string `data`, and junk entries (`[null, 's', {file:123,
results:'no'}]`) all return `[]` without throwing; a numeric version drops
to `''` (title `lib`, dedupe `dep|lib||s`); nested CVE
`[['CVE-2021-1234']]` and lowercase `cve-2021-1234` both filter to `[]`
with summary-based dedupe; an object severity normalizes to `info` via
`makeFinding`. Callers (`modes.mjs:95`) treat `[]` as "no findings",
matching the documented intent (shape failures are indistinguishable from
a clean scan by design — recorded here as an accepted trade-off, not a
defect).

Low finding:

- L7 (low, type leak) — non-string `meta.target` / `urlByFile` values pass
  through unvalidated into `Finding.target`, which is typed `string`:
  probe P7 with `{target: 123}` produced `"target":123` (a number) in the
  frozen finding (`retire.mts:116-130`; `makeFinding` also passes
  `input.target ?? ''` through, `normalize/common.mjs:252`). Downstream
  template-string use tolerates it, but the runtime shape violates the
  declared type. Coerce with `String(...)` at the retire boundary.

## 8. web-abort TS migration semantics — PASS

The migration is faithful. Fresh `tsc` build output is byte-identical to
the committed `web-abort.mjs` (0 diff lines, method above), typecheck is
clean, and `web-abort.test.mjs` passes 18/18 including the manual-fallback
test that deletes `AbortSignal.any` (`test:122-145`). Semantics re-read in
`web-abort.mts` and probed (P8): `throwIfAborted` falls back to
`signal.reason`/default `AbortError` for fakes without the method;
`isAbortError` is false for `TimeoutError`/null and true for
`AbortError`/`code 20`; `combineSignals([])` never aborts;
`withTimeoutSignal(_, 0)` aborts asynchronously with `timedOut() === true`
(never synchronously during construction); `Infinity` installs no timer;
`clear()` is idempotent. The `Date.now()`-deadline re-arm (`:121-137`)
correctly handles ms above the `setTimeout` ceiling.

Low finding (pre-existing contract caveat, not a migration regression):

- L8 (low) — `combineSignals` accepts duck-typed signal-likes in its own
  validation (`assertSignalLike`, `web-abort.mts:19-29`) but then delegates
  to `AbortSignal.any` (`:54`), which brand-checks and throws a raw WebIDL
  `TypeError` for fakes/cross-realm signals. Probe P1f: a conforming fake
  `{aborted, addEventListener, removeEventListener}` passed validation and
  then threw `signals[0] is not of type AbortSignal` at
  `createWebAudit` startup (`web-audit.mjs:225`); adding listeners was
  never reached. Same-realm real `AbortSignal`s (all production callers)
  are unaffected, and the manual fallback path handles fakes correctly
  when `AbortSignal.any` is absent — but the two paths now disagree on
  accepted inputs. Suggested fix: try `AbortSignal.any`, fall back to the
  manual combiner on `TypeError`. Related info: the manual fallback never
  removes its listeners on normal completion (`:64-72` removes only on
  abort); unreachable where `AbortSignal.any` exists (probe P1f2: zero
  JS-visible listener adds on a real factory signal over 3 audits).

## Regression sweep

Neighbour suites in the touched areas all pass individually this run:
`web-audit` 34/34, `web-audit-consent` 5/5, `web-consent-watch` 23/23,
`web-report` 19/19, `web-mode-projection` 14/14, `web-check-bridge` 17/17,
`web-check-adapter` 12/12, `web-types-schema` 32/32,
`web-diagnostic-convert` 21/21, `web-finding-lifecycle` 21/21,
`web-abort` 18/18, `evaluate-retire` 21/21 (237 tests, 0 failures).
Full-suite execution was not repeated; REVIEW2's neighbour sweep plus the
above targeted runs cover every item in this batch.

## Final snapshot (SHA-256, 2026-12-13 21:18 JST)

```
2b6c8fe6e5e199b2cdbc800351dc44268104e3bad6453e3947bf8d5a1b7f3b32  poc/src/web-audit.mjs
79868ed9584bc8cb3050db3963862786e98aac8c99dfe3e4302fa8fc6866a183  poc/src/web-report.mjs
8265b011a69802ed525b3bab991f187b9f3342956a878a70eef3828a665147d1  poc/src/web-check-bridge.mts
2e96dba056c099d26eaeabca7c2b66b5c87f3febbdb2918baba354d4839413d3  poc/src/web-check-adapter.mts
481a7b6d85a080e4c1685df67ce5e745edd18d98818000074b3ea313f7868113  poc/src/web-types.mts
529234bcc433c10d0a38a8695d08f7d6c4444f5ba63fc52b03e5cf6fcaab23ef  poc/src/web-finding-lifecycle.mts
ebc7ac5b3b94c0a8efd3f67b7614e4152358ede1b5dca0cc9f2996646da5ac93  poc/src/normalize/retire.mts
0b1c42d2d2642daf933317678adff18498791f2bba522d41a26262019e0bb784  poc/src/web-abort.mts
79f40f3f35f077efdb49a2ba88a2b8096bd792a886bc9fb86df9f0dbd296d24a  poc/src/web-abort.mjs
```

Test command (from `poc/`): `node --test test/<file>.test.mjs` per file
above. Review probe script kept outside the tree at
`/tmp/review3-probe.mjs`. No repository files were modified by this review
other than creating this file.


