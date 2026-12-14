# REVIEW3 LOW triage (doc only)

> **【履歴】** 本書は `securi-oss-audit-v2/` の時点記録（履歴コーパス）です。現行の主張は [docs/INDEX.md](../docs/INDEX.md) の正本で確認してください。承認状態は [APPROVAL-REGISTRY](../docs/operations/APPROVAL-REGISTRY.md)、インフラの数値は [INFRASTRUCTURE](../docs/operations/INFRASTRUCTURE.md) が正本です。本文の数値や主張は、記録された時点のものとして読んでください。

Date: 2026-12-13. Scope: the LOW findings in `REVIEW3.md` only. No code
was edited for this triage.

Method: current-tree reads under `poc/src/` (line numbers below are
current; W3-249 edits shifted some lines from REVIEW3), plus behavioral
probes from `/tmp/review3-triage-probe.mjs` (outside the tree; results
quoted per item), plus `node --test test/web-audit-consent.test.mjs
test/web-audit.test.mjs` from `poc/`: 41 pass, 0 fail this run.

Count note: REVIEW3 labels nine LOWs (L1a, L1b, L1c, L2, L4, L6a, L6b,
L7, L8) across six items. The tasking said eight; all nine are triaged
here so none is dropped.

W3-249 attribution note: the string `W3-249` does not occur in the tree
or in these audit docs (searched). Attribution follows the tasking; the
two fixes were verified by content in the current code and by regression
tests literally named `(L1a)` and `(L4, sibling of N3b)`.

## Summary

| ID | Severity | Status | Backlog priority |
|----|----------|--------|------------------|
| L1a | LOW | Partially fixed by W3-249 (DNS-to-mail boundary); remainder open | P3 (remainder) |
| L1b | LOW | Open (latent) | P4 |
| L1c | LOW | Open (precedence, by design) | P4 / accept |
| L2 | LOW | Open | P4 |
| L4 | LOW | Fixed by W3-249 | Closed |
| L6a | LOW | Open | P3 |
| L6b | LOW | Open | P4 |
| L7 | LOW | Open | P4 |
| L8 | LOW | Open | P3 |

No P0-P2: REVIEW3 found no high or medium defect, and this triage
confirms every item remains LOW. P3 means next batch; P4 means
opportunistic.

## L1a — consent promptness at stage boundaries

- Severity: LOW. Status: partially fixed by W3-249; remainder open.
- Fixed part (DNS-to-mail boundary): `poc/src/web-audit.mjs:366-375`.
  `assertConsent()` at `:367` plus the `abortedNow()` return at
  `:368-371` now sit between `readDns()` (`:366`) and the mail stage
  (`:373`). This closes REVIEW3 probe P1a's mechanism: `auxiliaryDns`
  (`:143`) still swallows the race rejection, but the gate throws
  `ConsentWatchError` on consent loss before mail runs. Regression test:
  `poc/test/web-audit-consent.test.mjs:202` (`(L1a)`, asserts
  `mailCalls === 0`); suite passed this run.
- Remainder (`poc/src/web-audit.mjs:547,558,580`): `observeSecondModernTls`,
  the Carpathian feed await, and `replayOwnPage` are still awaited
  without `raceWithAbort`; promptness relies on each stage's own bound
  (TLS re-drill is timer-bounded at 1250 ms, `poc/src/web-passive.mjs:231`)
  plus the final `assertConsent()` at `:590`. Priority: P3.
- Fix sketch: wrap the three awaits (`:547`, `:558`, `:580`) in
  `raceWithAbort(..., effectiveSignal)` like the other stages; replay
  (`:580`) is the long pole.

## L1b — `inspected` undefined after swallowed abort-named error

- Severity: LOW (latent). Status: open, unchanged.
- Location: `poc/src/web-audit.mjs:465-482` (`let inspected` at `:465`;
  catch at `:476-478`; `inspected.summary` at `:481`). If the error
  satisfies `abortError()` only via `isAbortError` while the combined
  signal is not aborted, flow still falls through to a raw `TypeError`.
  Not probed behaviorally (no injection point for `collectScriptEvidence`);
  structure read in current code. Still unreachable in practice per
  REVIEW3: `collectScriptEvidence` catches per-script fetch failures
  itself (`poc/src/web-advisories.mjs:588`). Priority: P4.
- Fix sketch: in the catch (`:477`), swallow only when `abortedNow()`
  and rethrow otherwise; consent loss still throws at `assertConsent()`
  (`:479`) and external abort still returns at `:480`.

## L1c — pre-aborted signal skips consent check

- Severity: LOW (precedence note). Status: open, by design.
- Location: `poc/src/web-audit.mjs:288` (pre-abort return) precedes
  watch creation and `assertValid()` (`:300-308`). Probe this run:
  pre-aborted signal with a revoked record returned
  `{aborted: true, transportCalls: 0, pending: 0}`; the same revoked
  record without pre-abort rejected with `ConsentWatchError/CONSENT_LOST`.
  Nothing is collected either way, so fail-closed outcome is preserved;
  only the error/precedence contract is untested. Priority: P4 / accept.
- Fix sketch: either move the `:288` return below watch start plus
  `assertValid()` (`:306-307`), or pin the precedence with a named test
  and a comment at `:288`.

## L2 — `abortedReport` lacks `auditMode` / `publicLookup`

- Severity: LOW (shape loss, presentational only). Status: open.
- Location: `poc/src/web-audit.mjs:275-287` (`abortedReport`) vs the
  normal return at `:602-603`. Probe this run: pre-aborted reports have
  neither key in default or simple mode (simple mode does carry
  `modeProjection`, `total: 0`). Consumers fall back as REVIEW3 noted:
  `poc/src/web-score.mjs:869` (`publicLookup` defaults false), `:871`
  (`mode` null), `:931` (own-host intro). No counts are wrong.
  Priority: P4.
- Fix sketch: add the same two optional fields to `abortedReport`
  (`:275-287`) as the normal return (`:602-603`): `auditMode` when
  `explicitMode`, `publicLookup: true` when `publicHtml`.

## L4 — fractional Web-Check deadline accepted

- Severity: LOW (degenerate config). Status: fixed by W3-249. Closed.
- Location: `poc/src/web-audit.mjs:251-254`. Factory validation now
  requires a positive integer (`Number.isInteger` and `>= 1`), mirroring
  the bridge timeout check (REVIEW3 N3b). Probe this run:
  `webCheckDeadlineMs: 0.5` throws `TypeError: Invalid Web-Check
  deadline configuration.` at `createWebAudit`; `1` is accepted.
  Regression test: `poc/test/web-audit.test.mjs:678` (`(L4, sibling of
  N3b)`); suite passed this run. The `Math.floor` at
  `poc/src/web-audit.mjs:400` is now the identity on validated input.
- Fix sketch: none needed.

## L6a — coverage gate ignores `attempted` / `excluded`

- Severity: LOW (fail-open edge, trusted-caller input). Status: open.
- Location: `poc/src/web-finding-lifecycle.mts:191-202` (gate at
  `:196-201` reads only `eligible`, `evaluated`, `unknown`). The
  `Coverage` type carries all counts (`poc/src/web-types.mts:165-171`)
  and `parseCoverage` validates them (`:431-457`), but comparability
  ignores `attempted` and `excluded`. Probe this run:
  `{eligible:5, evaluated:5, attempted:0, excluded:99, unknown:0}` still
  returns comparable `true`, so inconsistent coverage can promote absent
  findings to `fixed`. Priority: P3 (first in backlog; only fail-open
  correctness edge in this set).
- Fix sketch: in `isCoverageComparable` (`:196-201`) also fail on
  contradictory counts, e.g. require `attempted > 0 && excluded <= eligible`
  alongside `unknown === 0`.

## L6b — lifecycle state/mark consistency not enforced

- Severity: LOW (validation completeness, no security effect). Status: open.
- Location: `poc/src/web-finding-lifecycle.mts:121-153`. Current code
  still (a) accepts `state: 'false-positive'` with `suppressed: null`,
  (b) discards `requireMark`'s normalized return (`:139`) while
  `freezeRecord` spreads the raw mark verbatim (`:105-113`), and
  (c) `requireId` returns untrimmed IDs (`:100-103`). Probe this run:
  FP-plus-null passes `summarizeLifecycle` and an evaluated absent scan
  rewrites it to `fixed` (`applyScan` `:316`); a padded mark with an
  extra key is stored verbatim. Priority: P4.
- Fix sketch: in `validateRecords` require
  `(state === 'false-positive') === (suppressed != null)`, and store
  `requireMark`'s frozen return instead of spreading the raw mark in
  `freezeRecord` (`:111`).

## L7 — non-string Retire target leaks into `Finding.target`

- Severity: LOW (type leak, runtime shape vs declared `string`). Status: open.
- Location: `poc/src/normalize/retire.mts:116-130` (`urlLookup` map at
  `:118`, target fallback at `:130`, passed to `makeFinding` at `:148`);
  `makeFinding` passes `input.target ?? ''` through unchanged
  (`poc/src/normalize/common.mts:285`, typed `string` at `:251`). Probe
  this run: `meta.target: 123` and `urlByFile` value `456` both land in
  `Finding.target` as numbers. Downstream template-string use tolerates
  it. Priority: P4.
- Fix sketch: coerce at the retire boundary — `String(metaRecord.target ?? '')`
  (`retire.mts:130`) and `String(url)` in `urlLookup` (`:118`); or harden
  `makeFinding` (`common.mts:285`) with `String(input.target ?? '')` to
  fix all callers at once.

## L8 — `combineSignals` validation vs `AbortSignal.any` mismatch

- Severity: LOW (pre-existing contract caveat, not a migration
  regression). Status: open.
- Location: `poc/src/web-abort.mts:19-29` (`assertSignalLike` accepts
  duck-typed signal-likes) vs `:54` (`AbortSignal.any(list)` brand-checks
  natively). Probe this run: a conforming fake
  `{aborted, addEventListener, removeEventListener}` passes validation
  then throws `TypeError: signals[0] is not of type AbortSignal.`; a real
  signal is accepted. Production callers use same-realm real signals
  (startup validation at `poc/src/web-audit.mjs:225`), so impact is
  fakes, tests, and cross-realm signals. Related info from REVIEW3,
  still true: the manual fallback removes listeners only on abort
  (`web-abort.mts:64-72`), unreachable where `AbortSignal.any` exists.
  Priority: P3.
- Fix sketch: wrap `AbortSignal.any(list)` (`:54`) in try/catch and fall
  through to the manual combiner (`:56-73`) on `TypeError`, so validation
  and combining accept the same inputs.

## Backlog order (open items only)

1. L6a (P3) — only fail-open edge: false `fixed` promotion.
2. L1a remainder (P3) — abort/consent promptness for replay, Carpathian
   feed, and second-TLS awaits.
3. L8 (P3) — signal contract inconsistency; cheap try/catch fallback.
4. L2 (P4), L7 (P4), L6b (P4) — cosmetic/shape/validation completeness.
5. L1b (P4, latent), L1c (P4, accept-or-pin) — no reachable impact today.

Closed by W3-249 (verified in current code, not just attributed): L4
(fractional deadline) and the DNS-to-mail boundary part of L1a.
