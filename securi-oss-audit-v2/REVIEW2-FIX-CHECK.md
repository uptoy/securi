# REVIEW2 fix check (round-3 re-review, read-only)

> **【履歴】** 本書は `securi-oss-audit-v2/` の時点記録（履歴コーパス）です。現行の主張は [docs/INDEX.md](../docs/INDEX.md) の正本で確認してください。承認状態は [APPROVAL-REGISTRY](../docs/operations/APPROVAL-REGISTRY.md)、インフラの数値は [INFRASTRUCTURE](../docs/operations/INFRASTRUCTURE.md) が正本です。本文の数値や主張は、記録された時点のものとして読んでください。

Date: 2026-12-13 21:07 JST. Reviewer: independent re-review (no code edits).
Scope: the four round-3 findings named in the task — lifecycle HIGH vacuous
coverage, projection prototype-category, bridge completeness/timeout/severity,
converter reverse validation. Test files as named in the task map to
`poc/test/web-finding-lifecycle.test.mjs`, `web-mode-projection.test.mjs`,
`web-check-bridge.test.mjs`, `web-diagnostic-convert.test.mjs`.

Note on sources: `REMAINING-2026-12-13.md` at this tree contains no detailed
round-3 finding text (it is the round-1..3 status integration), so each
finding was reconstructed from its theme, the fix tests, and the code.

Process note: the tree was in flux during the first minutes of this review
(parallel fixers; `.mjs` builds landed at 21:04:43 JST). One transient state
(convert tests 16/21 against a stale `.mjs`) was observed and discarded.
All verdicts below are at the final snapshot (mtimes <= 21:04:43, hashes
below), re-verified after a 20 s stability wait. `.mts` -> `.mjs` parity for
all four modules was verified by compiling with
`tsc -p tsconfig.build.json --outDir /tmp/review2-build` (outside the tree):
0 diff lines for every module.

## Verdict table

| # | Finding | Verdict | Tests (final run) |
|---|---------|---------|-------------------|
| 1 | Lifecycle HIGH: vacuous coverage | FIXED | `web-finding-lifecycle` 19/19 |
| 2 | Projection prototype-category | FIXED | `web-mode-projection` 10/10 |
| 3 | Bridge completeness / timeout / severity | FIXED (2 minor new edges) | `web-check-bridge` 15/15, `web-check-adapter` 9/9 |
| 4 | Converter reverse validation | FIXED in converter; NEW ISSUE in `web-types` parser | `web-diagnostic-convert` 21/21, `web-lab-result` 39/39, `web-types-schema` 31/31 |

Neighbour regression sweep: `web-audit` 29/29 pass. No REGRESSION found.

## 1. Lifecycle vacuous coverage — FIXED

- Gate: `poc/src/web-finding-lifecycle.mts:180-189` — `isCoverageComparable`
  now requires `eligible > 0 && evaluated > 0 && unknown === 0 &&
  evaluated >= eligible`. All-zero coverage is no longer comparable.
- Effect path: `isEvaluatedInSnapshot` (`web-finding-lifecycle.mts:192-205`)
  falls back to that gate, so an absent finding under vacuous coverage goes
  to `unverified`, never `fixed`.
- Tests: `poc/test/web-finding-lifecycle.test.mjs:256-267` (all-zero,
  eligible 0 with evaluated 3, evaluated 0; absent stays unverified with
  `fixedScanId === null`). Plus pre-existing gate tests at lines 60-89.
- Independent probe (this review): allZero / zero-eligible / zero-evaluated /
  NaN-eligible / negative-unknown all return `false`; `applyScan` with
  all-zero coverage leaves the record `unverified`, `fixedScanId: null`.
- Same-round hardening verified in passing (not separately tasked):
  suppressed-mark completeness + `lastConfirmedState` vocabulary
  (`web-finding-lifecycle.mts:130-140,357-365`, tests :269-302), unknown
  `jobState` rejection (:150-152, test :304-311), never-confirmed
  evaluated-absent fixed-without-`fixedScanId` consistency (:222-229,
  test :313-339).

## 2. Projection prototype-category — FIXED

- Fix: `poc/src/web-mode-projection.mts:48-54` — withheld counts accumulate
  in a `Map`, then `Object.fromEntries` materializes own data properties,
  including `__proto__`, on a normal frozen object. Non-simple modes return
  `[...findings]` (a copy), same line 39.
- Tests: `poc/test/web-mode-projection.test.mjs:72-98` — `__proto__` x2,
  `constructor`, `toString`, `hasOwnProperty` each counted correctly,
  displayed+withheld=total invariant, prototype unpolluted
  (`Object.getPrototypeOf(withheldCounts) === Object.prototype`,
  `{}.polluted === undefined`). Identity contract: lines 56-70
  (displayed is never the input array; mutating it cannot corrupt input).
- Integration: simple/detailed `web-audit` projection tests lines 133-153
  pass (also covered by `web-audit` 29/29 sweep).

## 3. Bridge completeness / timeout / severity — FIXED

- Completeness: all 13 allowlisted handlers have a payload extractor
  (`poc/src/web-check-bridge.mts:592-606` `PAYLOAD_EXTRACTORS`), each
  returning `null` on shape mismatch -> unverified
  (`web-check-bridge.mts:636-639`); non-object / `skipped` / `error`
  envelopes handled before extraction (:624-635). Independent sweep probe:
  minimal valid payload for each of the 13 handlers produced an observed
  finding (none fell through to unverified).
- Timeout: `web-check-bridge.mts:661-679` — `AbortController` + timer +
  `Promise.race`; the losing request gets `request.catch(() => undefined)`
  (:673) so late rejections cannot go unhandled; timer cleared in
  `finally`. Probes (this review): never-settling fetch -> unverified in
  ~33 ms at `timeoutMs: 30`; late-resolve and late-reject both ->
  unverified `request timed out after 30 ms`; synchronous throw ->
  unverified `request failed: ...`; 0 `unhandledRejection` events after
  late settles. Existing test: `web-check-bridge.test.mjs:159-166`.
- Severity: differentiated per outcome, e.g. CAA absent `low`
  (`web-check-bridge.mts:304-311`), mail without DMARC `low` (:337-342),
  HSTS missing `medium` / incomplete `low` (:352-365), http-security
  CSP/HSTS missing `medium` else `low` (:418-425), mixed-content
  active `high` / passive `medium` / missing-SRI `low` (:461-484), SSL
  invalid `high` (:494-501), breaches `medium` at `推定` confidence
  (:574-581), redirect chain > 6 `low` (:434). Probed values match.
- Tests: `web-check-bridge.test.mjs` 15/15 (imports `.mts` directly,
  line 13); consumer `web-check-adapter.test.mjs` 9/9.

Minor new edges (not blocking the finding):

- N3a (low): breaches re-filter is case-sensitive
  (`web-check-bridge.mts:563-567`, raw `===` / `endsWith`). Probe: payload
  domain `Example.COM` with breaches on `example.com` and `EXAMPLE.COM`
  filtered 2 -> 0 and reported info "No known breaches" — a false negative
  if Web-Check ever returns mixed-case domains. Fix: lowercase both sides.
- N3b (low): `resolveTimeoutMs` floors after validation
  (`web-check-bridge.mts:164-170`); `timeoutMs: 0.5` passes validation
  (> 0) then becomes `0`. Degenerate config only.

## 4. Converter reverse validation — FIXED (converter); NEW ISSUE in web-types

- Reverse direction now validates: `diagnosticToFinding` runs
  `parseDiagnosticFinding` and throws `TypeError` on invalid input
  (`poc/src/web-diagnostic-convert.mts:164-167`); `confidenceKeyToLabel`
  throws on unknown/prototype keys via `Object.hasOwn` guard (:76-81);
  `confidenceLabelToKey` throws instead of returning `null` (:88-94);
  `cve` is copied and frozen (:172).
- Tests: `poc/test/web-diagnostic-convert.test.mjs:56-63` (key->label
  throws incl. `toString`), `:75-85` (label->key throws incl.
  `toString`/`constructor`), `:199-209` (arrays copied+frozen),
  `:211-224` (null/garbage/bogus-confidence/empty-id/empty-classification/
  missing-assetId all throw `/valid DiagnosticFinding/`).
- Probes (this review, `.mjs` runtime): null, bogus confidence, blank
  classification -> `TypeError: ... must be a valid DiagnosticFinding`;
  valid input -> frozen finding with frozen `cve`.
- Forward direction unchanged and fail-closed by `null`
  (`web-diagnostic-convert.mts:111-127`); round-trip tests pass.

NEW ISSUE N4 (medium, adjacent, pre-existing in `web-types`): the schema
parser the converter now relies on accepts prototype-named confidence keys.
`poc/src/web-types.mts:384-391` defines `CONFIDENCE_KEY_BY_LABEL` as a plain
object literal and :401 reads it by bracket lookup, which walks the
prototype chain; :409 rejects only `undefined`. Probe (this review):
`isDiagnosticFinding` returns `true` for confidence `toString`,
`constructor`, `hasOwnProperty` (parsed value = inherited function) and
`__proto__` (parsed value = `Object.prototype`); `bogus` correctly false.
`diagnosticToFinding` still fails closed downstream because
`confidenceKeyToLabel` is hasOwn-guarded, but any other consumer trusting
`parseDiagnosticFinding` / `isDiagnosticFinding` receives a poisoned
`confidence`. Suggested fix: hasOwn-guard or Map/null-prototype table at
`web-types.mts:401`, mirroring `web-diagnostic-convert.mts:69`. No existing
test covers prototype-named confidence in `web-types-schema.test.mjs`
(31/31 pass without it).

## Final snapshot (SHA-256, 2026-12-13 21:07 JST)

```
db4869f21cded3fcf96f4ac5293897b295531b222dbccb142a7b29aa55793db4  poc/src/web-finding-lifecycle.mts
6a4d81e25ab1ab615e36c4569f4f82497f6d305c268fa367d9a671e824cb2dba  poc/src/web-mode-projection.mts
55c306fe70f68718b947b20178340daa25eaccc676e8c9566c68c2086e59c57e  poc/src/web-check-bridge.mts
4dc2875feab4dc251f6e87186ff23f71cc12a223ffd30b4fe232b0bad6a4ca10  poc/src/web-diagnostic-convert.mts
cf48b27c17f950546903ce33b2c5193cd48071a58a5d5c4353b3a9f8fbfedcd7  poc/src/web-types.mts
9654913ed5fbfda2edce0e49af4f74102454a2cfa53419d8d3d0ee8790657c85  poc/test/web-finding-lifecycle.test.mjs
27bf93a2bbe3a46777ca7547b024b79846c9588c8343595bba6efa70ab856553  poc/test/web-mode-projection.test.mjs
d19f553dff855f3e26eff0e5ad31c13024900cafefa19d0954d5835b1d09c620  poc/test/web-check-bridge.test.mjs
438aaaae89653afcb2b9f9c49bc7ade3983b5d49b5fbd75f360e74308d48e54f  poc/test/web-diagnostic-convert.test.mjs
```

Test command (from `poc/`): `node --test test/web-finding-lifecycle.test.mjs
test/web-mode-projection.test.mjs test/web-check-bridge.test.mjs
test/web-diagnostic-convert.test.mjs` -> 65/65 pass; neighbours
`web-check-adapter`, `web-lab-result`, `web-types-schema`, `web-audit`
all pass individually. Review probe script kept outside the tree at
`/tmp/review2-probe.mjs`. No repository files were modified by this review
other than creating this file.
