# Offline CRL wiring for the dormant revocation verifier

Scope: design only. No source was edited for this document. The only
revocation mechanism designed here is **offline CRL**: certificate and CRL
files already on disk, verified locally. Live CRL downloads, live OCSP
queries, `--phone-out`, and any JS fetcher that touches a CA remain
approval-gated and out of scope.

Inputs read: [TLS-GAP.md](/Users/m1/Desktop/securi/securi-oss-audit-v2/TLS-GAP.md),
[poc/src/web-revocation.mjs](/Users/m1/Desktop/securi/poc/src/web-revocation.mjs:331),
[poc/src/tls-reference.mjs](/Users/m1/Desktop/securi/poc/src/tls-reference.mjs:15),
[poc/src/modes.mjs](/Users/m1/Desktop/securi/poc/src/modes.mjs:201),
[poc/src/web-tls.mjs](/Users/m1/Desktop/securi/poc/src/web-tls.mjs:481),
[poc/src/web-tls-checks.mjs](/Users/m1/Desktop/securi/poc/src/web-tls-checks.mjs:55),
[poc/src/web-audit.mjs](/Users/m1/Desktop/securi/poc/src/web-audit.mjs:550),
and the offline C verifiers under `poc/bin/`.

## Dormant-code health (tests run for this design)

| Command (in `poc/`) | Result |
|---|---|
| `node --test test/web-revocation.test.mjs` | 19 pass, 0 fail |
| `node --test test/web-tls.test.mjs` | 24 pass, 0 fail (context: the verdict layer this design extends) |

The dormant module is healthy and fail-closed under test. Nothing below
requires fixing `web-revocation.mjs` itself.

## Current callers: none in production

`poc/src/web-revocation.mjs` (built from `web-revocation.mts`) exports
`verifyCrlRevocation` ([web-revocation.mjs](/Users/m1/Desktop/securi/poc/src/web-revocation.mjs:331)),
`verifyOcspRevocation` ([web-revocation.mjs](/Users/m1/Desktop/securi/poc/src/web-revocation.mjs:550)),
`verifyRevocationEvidence`, `combineRevocationResults`, the
`fetchAndVerify*` family, `normalizeSerialNumber`, and
`DEFAULT_REVOCATION_MAX_AGE_MS` (7 days).

A caller search over `poc/src`, `poc/tools`, and `poc/bin` finds **no
production import**. The only importer is
[poc/test/web-revocation.test.mjs](/Users/m1/Desktop/securi/poc/test/web-revocation.test.mjs:13).
`verifyCrlRevocation` and `verifyOcspRevocation` are referenced only inside
their own module (and the `.mts` source). This confirms TLS-GAP.md §3.

Three facts about the module constrain any wiring (header,
[web-revocation.mjs](/Users/m1/Desktop/securi/poc/src/web-revocation.mjs:5)):

1. It is pure. It does no DER parsing, no signature verification, no chain
   building, and no network I/O. Callers supply *parsed* evidence plus
   boolean attestations (`signatureVerified`, `completeScope` for CRL;
   `signatureVerified`, `signerAuthorized` for OCSP) that a real verifier
   must have established.
2. Its CRL input shape is
   `{ issuerName, thisUpdate, nextUpdate, revokedEntries[], signatureVerified, completeScope }`
   matched against a certificate reference
   `{ serialNumber, issuerName, issuerNameHash?, issuerKeyHash? }`.
   `nextUpdate` is mandatory; issuer match is exact string equality.
3. Output vocabulary already matches the TLS verdict layer:
   `status` (`revoked` / `good` / `unknown` for CRL), `checkStatus`
   (`review` / `observed` / `unverified`), stable `reasons[]` codes, and
   Japanese `evidence[]` strings. Failures are never `good`.

So wiring is not "add an import". A producer must create the parsed input
shape, and a crypto verifier must earn the two booleans. Both already exist
offline in `poc/bin` (next section) but are not connected to this module.

## The three revocation mechanisms today

| Mechanism | Reachable in production? | Crypto verification by | Can yield "not revoked"? |
|---|---|---|---|
| testssl stapled OCSP (TLS mode) | Yes | testssl itself | Yes, stapled only |
| Pinned saved CRL (detailed web mode) | Yes, one host only | Offline C verifier, earlier | Yes, pinned host only |
| JS evidence verifier (`web-revocation.mjs`) | **No caller** | Caller attestation (none) | Never in production |

### 1. testssl path (TLS mode, existing)

`revocationVerdict` ([web-tls.mjs](/Users/m1/Desktop/securi/poc/src/web-tls.mjs:481))
reads only `cert_ocspRevoked` / `cert_crlRevoked` entries. Because
`runTls` never passes `--phone-out`
([modes.mjs](/Users/m1/Desktop/securi/poc/src/modes.mjs:211)), the only
production-reachable "not-revoked" evidence is a stapled OCSP response
verified by testssl. The `testsslArgs()` helper that could add
`--phone-out` ([web-tls.mjs](/Users/m1/Desktop/securi/poc/src/web-tls.mjs:637))
has no callers. This path stays unchanged by the design below; offline CRL
is an additional evidence source merged into the same verdict.

### 2. Pinned-reference offline CRL path (existing, to be generalised)

This is the only wired offline CRL today, and the model to follow:

- [tls-reference.mjs](/Users/m1/Desktop/securi/poc/src/tls-reference.mjs:15)
  `prepareTlsReference(bytes, expectedDigest)` verifies a SHA-256 digest
  pin, then requires host `aigent-ace.com` (hard-coded), a leaf SHA-256,
  six protocol states, and CRL evidence
  `{ status, sha256, verifiedAt, expiresAt }` for the leaf and optionally
  one intermediate (distinct from the leaf). `status` is only
  `verified-not-listed` or `verified-revoked`.
- `currentCrlEvidence(crl, now)`
  ([tls-reference.mjs](/Users/m1/Desktop/securi/poc/src/tls-reference.mjs:46))
  returns the evidence only when `verifiedAt <= now`, age at verification
  is at most 7 days, and `now < expiresAt`; otherwise `null`.
- `detailedTlsRevocationChecks(observation, reference, now)`
  ([web-tls-checks.mjs](/Users/m1/Desktop/securi/poc/src/web-tls-checks.mjs:300))
  matches a verified connection (`authorized`, same host, leaf SHA-256
  equal, intermediate fingerprint observed) and emits checks
  `tls-revocation-leaf-crl` and `tls-revocation-intermediate-crl`
  (`observed` / `review` P1 / `unverified`, all `scoreable: false`). Any
  other host, fingerprint, or stale evidence yields `unverified`.
- Wiring point: detailed web mode only,
  [web-audit.mjs](/Users/m1/Desktop/securi/poc/src/web-audit.mjs:550).
  `matchingTlsReference()` ([web-audit.mjs](/Users/m1/Desktop/securi/poc/src/web-audit.mjs:130))
  separately gates the report reference section.

Limitations to carry into the new wiring: single hard-coded host;
pre-verified summary JSON instead of a parsed CRL (no serial list is
carried); evidence is trusted because it was produced earlier by the C
verifier, not re-checked at report time beyond dates and hashes.

### 3. Offline C verifiers and their JS wrapper (existing producer)

- `poc/bin/verify-crl-offline.c` — usage
  `leaf.pem issuer.pem trusted-roots.pem crl.der [untrusted-chain.pem]`;
  exit 0 = verified not listed, 1 = verified revoked, 2 = unverified.
  Enforces a 7-day maximum CRL age, an 8 MiB CRL cap, direct-issuer CRL
  signing with CRL-signing key usage, complete-scope handling, and chain
  building to the operator-supplied roots. `poc/bin/verify-ocsp-offline.c`
  is the OCSP counterpart (out of scope here except as precedent).
- [poc/bin/revocation-process.mjs](/Users/m1/Desktop/securi/poc/bin/revocation-process.mjs:5)
  pins the binary paths (`/usr/local/bin/verify-crl-offline`), builds the
  fixed argument list, and strictly parses the one-word result.
- [poc/bin/verify-archived-revocation.mjs](/Users/m1/Desktop/securi/poc/bin/verify-archived-revocation.mjs:209)
  stages `leaf.pem`, `issuer.pem`, `roots.pem`, `response.der` (plus
  optional `chain.pem`) into a temporary directory, runs the verifier in a
  pinned Docker image (`--network=none`, read-only, dropped capabilities),
  binds the leaf to a TLS archive or a verified-peer capture receipt, and
  returns `{ status, responseSha256, rootsSha256, verifiedAt, verifierImage }`.
  Its only caller is the offline diagnostic CLI,
  `poc/bin/diagnose-offline.mjs` (`--revocation-kind crl|ocsp`, all file
  options required together). The capture producer is
  `poc/bin/capture-revocation-peer.mjs`, built on the passive probe's
  `onCertificateEvidence` callback
  ([web-passive.mjs](/Users/m1/Desktop/securi/poc/src/web-passive.mjs:557)).

Crucially, this wrapper never imports `web-revocation.mjs`. The C binary
does all cryptography and emits only a status word; the JS module's richer
input shape (dates, serial list, reason codes) is produced nowhere. The
minimal wiring therefore needs a small adapter between the C verifier's
verdict and `verifyCrlRevocation`, or an extended C-verifier output. The
adapter option is specified below because it needs no C change.

## Design: offline CRL in TLS mode (minimal wiring)

### Principles

1. **Offline only.** Inputs are local files supplied by the operator.
   No CRL URL is fetched, no OCSP request is sent, `--phone-out` is never
   added, and the `fetchAndVerify*` network fetchers stay unused. If a
   fetcher-shaped API is reused at all, its fetcher must read local files.
2. **Respect the existing I/O split.** `web-tls.mjs` is pure verdicts
   ("communication is the caller's job", file header); `runTls` in
   `modes.mjs` owns execution and file access. Reading PEM/DER files and
   invoking the offline verifier belong in `modes.mjs`; merging evidence
   into verdicts belongs in `web-tls.mjs`.
3. **Attestations are earned, not asserted.** `signatureVerified: true`
   and `completeScope: true` may be set only from the C verifier's exit
   0/1 on the exact files hashed for the run. File presence, a matching
   filename, or a `.crl` extension earn nothing.
4. **Fail closed, degrade in place.** Missing, unreadable, mismatched, or
   stale offline evidence leaves the existing testssl-based verdict in
   charge (usually `unverified`). It must never turn a `review` into
   `observed`, never fail the whole TLS run, and never be silently
   dropped without an evidence reason.

### Exact insertion points

**I/O side — `runTls`, [modes.mjs](/Users/m1/Desktop/securi/poc/src/modes.mjs:201).**
Add one optional option, e.g. `offlineRevocation`, carrying the evidence
manifest described under "Required inputs". Inside `runTls`, after testssl
finishes and before `evaluateTestsslTls()` is called
([modes.mjs](/Users/m1/Desktop/securi/poc/src/modes.mjs:229)), load and
verify the offline files (bounded reads, the same discipline as
`poc/bin/tls-archive.mjs` `readBounded`), run the pinned CRL verifier,
parse the CRL fields, and build one `verifyCrlRevocation` result per
certificate reference. Pass the results through the existing options
object: `evaluateTestsslTls(entries, { host, scannedAt, inputError, version, offlineCrl })`.
When the option is absent, behaviour is byte-for-byte today's behaviour.
Load/verify failures are captured as `unknown` results with reason codes,
not thrown (see fail-closed rules); only a structurally invalid option
(missing required file fields) throws, matching `assessTestssl`'s
`TypeError` style for invalid `now`/`scannedAt`.

**Verdict side — [web-tls.mjs](/Users/m1/Desktop/securi/poc/src/web-tls.mjs:582).**
Thread `offlineCrl` through `assessTestssl()` →
`endpointVerdicts()` ([web-tls.mjs](/Users/m1/Desktop/securi/poc/src/web-tls.mjs:558))
→ the `tls-revocation` entry ([web-tls.mjs](/Users/m1/Desktop/securi/poc/src/web-tls.mjs:570)),
into `revocationVerdict()` ([web-tls.mjs](/Users/m1/Desktop/securi/poc/src/web-tls.mjs:481))
as one additional parameter (the per-certificate offline result, or
`null`). `revocationVerdict` then merges offline CRL with the testssl
outcomes it already collects (`cert_ocspRevoked`, `cert_crlRevoked`,
stapling, must-staple, no-info). No new check id is introduced: the
existing `tls-revocation` check (one of the six `TLS_DETAIL_IDS`,
`scoreable: false`) gains a second evidence source, and its
`observedValue`/`evidence` gain a `保存CRL（オフライン）: …` segment naming
the CRL hash and dates. The detailed-web-mode checks
(`tls-revocation-leaf-crl`, `…-intermediate-crl`) are untouched in this
step; generalising them is a follow-up that can reuse the same adapter.

**Text side — [web-tls-checks.mjs](/Users/m1/Desktop/securi/poc/src/web-tls-checks.mjs:55).**
Update the `tls-revocation` criterion/recommendation text to state the new
source: a saved CRL whose signature, scope, and window were verified
offline can confirm not-revoked; anything else stays unverified. Keep
`scoreable: false` and the `REVOCATION_RESULTS` vocabulary unchanged.

No change to `testsslArgs()`, no `--phone-out`, and no change to the lab
runner in this step.

### Required inputs

Operator-supplied, local files only. All sizes bounded as in the existing
offline tooling (CRL ≤ 8 MiB; leaf/issuer ≤ 64 KiB each; roots bundle and
chain within their existing caps; at most 8 untrusted chain certs).

| Input | Purpose | Binding / checks before use |
|---|---|---|
| Leaf PEM (`leaf.pem`) | Certificate reference: serial + issuer | `X509Certificate` parse; must be non-CA; `checkHost(host)` for the run target (mirrors `capture-revocation-peer.mjs`); SHA-256 of DER recorded in the manifest and compared to the expected digest when the manifest carries one |
| Issuer PEM (`issuer.pem`) | Direct issuer of the leaf | CA cert; `leaf.checkIssued(issuer)` and `leaf.verify(issuer.publicKey)`; serial/issuer extracted from the leaf cert object, not from operator-typed strings |
| Roots PEM (`roots.pem`) | Trust input to the C verifier only | Operator-supplied bundle; its SHA-256 recorded in evidence; JS never builds trust from it directly |
| CRL DER (`crl.der`) | Parsed evidence + serial list | SHA-256 recorded; signature/scope/window established by the C verifier exit code; fields parsed by the adapter (below) |
| Chain PEM (`chain.pem`, optional) | Intermediates for path building | Distinct intermediate CAs only, excluding leaf/issuer/self-signed roots (same rule as `pemUntrustedChain` in `verify-archived-revocation.mjs`) |
| Manifest (JSON, digest-pinned like `tls-reference`) | Expected hashes + host | `host`, `leafSha256`, `issuerSha256`, `crlSha256`, `rootsSha256`, optional `chainSha256`; verified with the same strict shape discipline as `prepareTlsReference` |

For multiple server certificates (`<hostCert#N>` in testssl output) or
intermediate CRLs, repeat the leaf/issuer/CRL triple per certificate and
merge with the existing worst-status `combine()` logic
([web-tls.mjs](/Users/m1/Desktop/securi/poc/src/web-tls.mjs:537)). The
testssl JSON carries no serial numbers or fingerprints, so the run must
either (a) capture the verified peer chain during `runTls` (generalising
the `capture-revocation-peer.mjs` pattern beyond its single hard-coded
host, by explicit operator choice), or (b) accept the operator PEMs bound
by the manifest hashes plus `checkHost`/`checkIssued`/`verify` above.
Option (b) is the narrower v1; option (a) is the safer follow-up. Either
way, a PEM whose fingerprint does not match the manifest is `unknown`,
never matched by name or eyeball.

### Adapter: from C-verifier verdict to `verifyCrlRevocation` input

`verify-crl-offline` emits only `verified-not-listed` / `verified-revoked`
/ `unverified` (via `revocation-process.mjs`). It does not emit
`thisUpdate`, `nextUpdate`, `issuerName`, or the serial list that
`verifyCrlRevocation` needs. Minimal adapter (in `modes.mjs`, I/O side):

1. Stage the exact input files (bounded reads; reject NUL bytes and
   trailing garbage as the existing readers do).
2. Run the pinned verifier the same way `verify-archived-revocation.mjs`
   does (pinned binaries via `revocation-process.mjs`, or the pinned
   Docker image). Exit 0/1 sets `signatureVerified: true` and
   `completeScope: true`; exit 2 or any runner failure sets both false.
3. Parse CRL fields from the same DER bytes with OpenSSL's text output
   (`openssl crl -inform DER -noout -text`, parsed strictly in the I/O
   layer) or, preferably long-term, extend the C verifier to emit a JSON
   field object. Strict parsing means: any unrecognised line, missing
   `nextUpdate`, or unparsable date becomes an adapter failure → `unknown`
   with `invalid-revoked-entry`-style reasons, never a guessed value.
4. Build the certificate reference from `X509Certificate` objects:
   `serialNumber` from the leaf, `issuerName` from the leaf's issuer
   field rendered in one canonical form, and render the CRL issuer in the
   **same** canonical form. `verifyCrlRevocation` compares issuer names by
   exact string equality, so the adapter must use one rendering function
   for both sides (Node's `X509Certificate.issuer` string for both is the
   v1 choice; a DER-hash comparison would be stronger and is listed as an
   open question — do not loosen the equality to substring/trigram
   matching).
5. Call `verifyCrlRevocation(certRef, crlEvidence, now, { maxAgeMs })`
   with the module default 7-day `maxAgeMs` and the assessment `now`.
   Convert `good`/`revoked`/`unknown` into the verdict merge below.

The adapter's output also carries provenance for the evidence string:
CRL SHA-256, roots SHA-256, `verifiedAt`, and verifier identity (binary
path or image digest), mirroring the archived path's return object.

### Fail-closed merge semantics

Precedence inside `revocationVerdict` (highest first), consistent with
`combineRevocationResults` (revoked wins over good,
[web-revocation.mjs](/Users/m1/Desktop/securi/poc/src/web-revocation.mjs:563))
and the existing must-staple/no-info handling
([web-tls.mjs](/Users/m1/Desktop/securi/poc/src/web-tls.mjs:509)):

| Offline CRL result | testssl result | Merged verdict |
|---|---|---|
| `revoked` | any | `review` P1, `result: revoked`, method "saved CRL (offline)" |
| any | `revoked` | `review` P1, `result: revoked` (offline `good` never cancels it) |
| `good` | `not-revoked` / `not-checked` / `check-failed` | `observed`, `result: not-revoked`, unless must-staple is broken → `review` P2 (existing rule) |
| `good` | `no-revocation-info` | `observed` only if a CRL distribution point was actually used; a cert with no CRL DP and no OCSP URL stays `review` P2 — offline files for such a cert are operator error, surfaced in evidence |
| `unknown` (any reason) | `not-revoked` (stapled) | `observed` from stapling; offline reasons appended to evidence, status unchanged |
| `unknown` | anything else | existing verdict unchanged (`unverified`, or P2 for must-staple/no-info); offline reasons appended |

Hard rules, each already enforced by `verifyCrlRevocation` and preserved
by the merge:

- `good` requires **all** of: signature verified, complete scope,
  issuer match, `thisUpdate <= now < nextUpdate` (at `now == nextUpdate`
  the CRL is expired), `now - thisUpdate <= maxAgeMs` (default 7 days),
  every entry parsable, no duplicate target serial, no entry dated after
  `thisUpdate`. Any failure is `unknown` with machine-readable reasons.
- Missing files, unreadable files, hash mismatch against the manifest,
  C-verifier exit 2, runner/Docker failure, and strict-parse failure all
  produce `unknown` results with explicit reasons in the check evidence.
  The TLS run itself still completes; `run.failed`/`run.failure` are
  unaffected.
- The existing scan-level fail-closed downgrade still applies on top:
  incomplete scan, invalid entries, or results older than 7 days turn
  `observed` into `unverified` ([web-tls.mjs](/Users/m1/Desktop/securi/poc/src/web-tls.mjs:552)).
  Offline CRL can therefore never make a stale scan look fresh; its own
  7-day `maxAgeMs` is a second, independent freshness gate.
- Expired leaf or all-stores-failed chain: testssl skips its own query,
  but offline verification may still run. A CRL `revoked` still surfaces
  as `review` P1; a CRL `good` for an expired leaf does **not** produce
  `observed` (expiry is judged by `tls-cert-expiry`, and the revocation
  evidence must say the leaf is expired). Simplest safe v1 rule: if the
  leaf is expired at `now`, offline `good` degrades to `unverified` with
  reason `expired` in evidence.
- `scoreable` stays `false` for `tls-revocation` in all merged outcomes.

Time source: judge CRL windows against the assessment `now` (the same
clock `assessTestssl` uses for expiry), with `verifiedAt` recorded at
adapter run time. Tests inject fixed dates; production passes the run's
`now`. Do not use the CRL's `thisUpdate` as "now".

### Generalising the pinned-reference path

Step 1 (this design) wires TLS mode for any host *that has operator
evidence files*; hosts without files behave exactly as today. The
hard-coded `aigent-ace.com` restriction in `tls-reference.mjs` and
`web-audit.mjs` is **not** lifted by this step — lifting it changes the
detailed-web-mode trust story and needs its own approval. A later step
can replace the pinned summary JSON
(`{status, sha256, verifiedAt, expiresAt}`) with the adapter's parsed
evidence while keeping the digest pin and `currentCrlEvidence` 7-day
gate, at which point `detailedTlsRevocationChecks` and TLS mode share one
producer. Until then both paths coexist and must agree on vocabulary.

### Explicitly out of scope

- `verifyOcspRevocation`, stapled-response parsing in JS, and
  `fetchAndVerifyOcspRevocation` remain dormant.
- `fetchAndVerifyCrlRevocation` with any network fetcher; live CRL
  download from certificate distribution points.
- `--phone-out` in any caller; pwnedkeys and HSTS-preload phone-outs.
- Intermediate-certificate revocation verdicts beyond what `combine()`
  already merges per certificate (the criterion text must keep stating
  intermediates are handled per-certificate only where evidence exists).
- Any change to scoring (`scoreable` stays `false`).

## Test plan with fixtures

All tests are offline. Existing suites must stay green:
`node --test test/web-revocation.test.mjs` (19 tests) and
`node --test test/web-tls.test.mjs` (24 tests), run in `poc/`.

### Fixtures (new, generated offline with OpenSSL, committed small)

Generate once with a throwaway CA (script committed under
`poc/test/fixtures/revocation/generate.sh`, outputs committed so CI needs
no OpenSSL CA ceremony):

- `ca.pem` / `ca-key.pem` (test root/intermediate), `leaf-good.pem`,
  `leaf-revoked.pem` (serial listed in the CRL), `issuer.pem`, `roots.pem`,
  `chain.pem` (one intermediate), `crl-good.der`, `crl-revoked.der`,
  `crl-expired.der` (nextUpdate in the past relative to fixture `now`),
  `crl-stale.der` (thisUpdate more than 7 days before fixture `now`),
  `crl-tampered.der` (one byte flipped), `crl-delta.der` or partitioned
  CRL if generatable (otherwise simulate `completeScope: false` in unit
  tests), and `manifest.json` with the SHA-256 of each file. Fixture
  `now` is fixed (e.g. `2026-01-15T12:00:00.000Z`, matching the existing
  revocation tests) by generating CRL windows around it.

### Unit tests (adapter + merge, no testssl binary)

1. Adapter happy path: `verifyCrlRevocation` returns `good` for
   `leaf-good` + `crl-good`; `revoked` for `leaf-revoked` +
   `crl-revoked`; serial format variants (`00AB12`, `AB:12`) match.
2. Adapter negative matrix, each yielding `unknown` with the named
   reason and never `good`: tampered CRL (`signature-not-verified`),
   wrong issuer PEM (`issuer-mismatch` / `checkIssued` failure),
   expired (`expired` at `now == nextUpdate`), not-yet-valid, stale
   (>7 days), missing nextUpdate, duplicate entry, entry after
   thisUpdate, malformed entry, missing file (`evidence-missing`),
   manifest hash mismatch, wrong-host leaf (`checkHost` failure).
3. Merge tests through `evaluateTestsslTls` with synthetic testssl
   entries (the style already used in `web-tls.test.mjs`): offline
   `good` + stapling absent → `observed`/`not-revoked` with saved-CRL
   evidence; offline `revoked` → `review` P1 even when testssl says
   not-revoked; offline `unknown` + stapled not-revoked → `observed`
   unchanged with reasons appended; offline `good` + stale scan
   (>7 days) → downgraded `unverified` by `failClosed`; offline `good`
   + broken must-staple → `review` P2; no `offlineCrl` option → output
   identical to today (golden comparison against current behaviour).
4. Multi-certificate (`<hostCert#1>`, `<hostCert#2>`) and multi-endpoint
   cases: one revoked cert makes the merged check `review` P1; per-cert
   evidence labels preserved.

### Integration tests (real files, fake runner)

5. `runTls` with a stubbed testssl output (or by calling the adapter
   directly with the fixture directory): full path manifest → bounded
   reads → pinned-verifier double (a fake `revocationCommand` runner
   returning exit 0/1/2, following the `WithRunner` injection pattern in
   `verify-archived-revocation.mjs`) → `verifyCrlRevocation` → merged
   check. Runner exit 2 and runner throw both degrade to `unverified`
   with reasons; the TLS result object is still returned.
6. Regression: `diagnose-offline.mjs` CRL flow and
   `detailedTlsRevocationChecks` pinned-host tests unchanged and green.

### Acceptance checks for the implementer

- `grep -rn "web-revocation" poc/src` shows exactly the new production
  importer (`modes.mjs` or its adapter module) plus tests.
- `grep -rn "phone-out" poc/src/modes.mjs` still shows no added flag;
  no network call is introduced (diff review; no new `fetch`/socket use).
- Evidence strings in merged `observed` results name the CRL SHA-256,
  `thisUpdate`/`nextUpdate`, and verifier identity, so a reader can
  re-verify from the manifest alone.

## Open questions

1. **Issuer identity.** Exact string equality on issuer names is brittle
   across renderings (escaping, ordering, encoding). Comparing DER
   issuer hashes would be stronger but changes `web-revocation.mjs`'s
   contract. Decide before implementation; do not paper over with fuzzy
   matching.
2. **C verifier output.** Extend `verify-crl-offline.c` to emit JSON
   fields (dates, serials, issuer) vs. strict OpenSSL-text parsing in JS.
   The former is more robust long-term and keeps one parser; the latter
   is the smaller v1 diff. Either must be fixture-tested against tampered
   and delta CRLs.
3. **Peer binding.** Operator PEMs + manifest hashes (v1) vs. capturing
   the verified peer chain inside `runTls` (safer, more code, needs host
   policy generalised beyond `aigent-ace.com` by approval).
4. **Roots provenance.** Which bundle, pinned how? The archived path
   records `rootsSha256`; TLS mode should require the digest in the
   manifest rather than the system default store, so results are
   reproducible.
5. **Docker dependency.** The pinned-image runner needs Docker; the
   local-binary runner needs the pinned `/usr/local/bin` binaries.
   Pick one primary for `modes.mjs` (the other stays in `poc/bin`), with
   runner absence degrading to `unverified`, never to `observed`.

## Implementation checklist (for the follow-up change, not done here)

1. `poc/src/modes.mjs`: `offlineRevocation` option on `runTls`; bounded
   file loading; manifest check; pinned CRL verifier invocation; strict
   CRL field parsing; `X509Certificate` binding; build per-cert
   `verifyCrlRevocation` results; pass `offlineCrl` to
   `evaluateTestsslTls`. No network calls.
2. `poc/src/web-tls.mjs`: thread `offlineCrl` through `assessTestssl` →
   `endpointVerdicts` → `revocationVerdict`; implement the merge table;
   keep `failClosed`, `combine()`, and `REVOCATION_RESULTS` intact.
3. `poc/src/web-tls-checks.mjs`: criterion/field text for the saved-CRL
   source only.
4. Fixtures + tests per the test plan; re-run both existing suites.
5. Report rendering needs no change (same check id and shape); verify
   HTML/PDF parity tests still pass if the evidence text grows a segment.

Key files: [web-revocation.mjs](/Users/m1/Desktop/securi/poc/src/web-revocation.mjs:331),
[web-tls.mjs](/Users/m1/Desktop/securi/poc/src/web-tls.mjs:481),
[modes.mjs](/Users/m1/Desktop/securi/poc/src/modes.mjs:201),
[tls-reference.mjs](/Users/m1/Desktop/securi/poc/src/tls-reference.mjs:15),
[web-tls-checks.mjs](/Users/m1/Desktop/securi/poc/src/web-tls-checks.mjs:300),
[verify-archived-revocation.mjs](/Users/m1/Desktop/securi/poc/bin/verify-archived-revocation.mjs:209),
[verify-crl-offline.c](/Users/m1/Desktop/securi/poc/bin/verify-crl-offline.c:337),
[web-revocation.test.mjs](/Users/m1/Desktop/securi/poc/test/web-revocation.test.mjs:60).

## Verifier build check (W3-271): Dockerfile vs local `/tmp` build

Read-only comparison of
[poc/deploy/cloud-run/crypto-tools/Dockerfile](/Users/m1/Desktop/securi/poc/deploy/cloud-run/crypto-tools/Dockerfile:9)
against the local build at `/tmp/verify-crl-offline` (39,840 bytes,
2026-12-13 21:27). No source or binary was rebuilt for this check.

**Dockerfile build (the pinned artifact).**

- Flags, both verifiers, lines 9–12: `-O2 -Wall -Wextra -Werror
  -fstack-protector-strong -fPIE -pie -Wl,-z,relro,-z,now`, linked
  `-lcrypto`. This matches the requested hardening set exactly.
- OpenSSL source: Debian packages only, no source build.
  `libssl-dev=${OPENSSL_DEBIAN_VERSION}` in the build stage (line 5)
  and `libssl3=${OPENSSL_DEBIAN_VERSION}` in the runtime stage
  (line 17), both pinned to `3.0.22-1~deb12u2` (lines 3 and 15), on
  `node:22-slim@sha256:bb1bfa8e…27070` (line 1). The compiler stays in
  the build stage; the runtime installs no compiler.
- Install path and mode: line 19 copies both binaries to
  `/usr/local/bin/` with `--chmod=0555`. That is the path pinned in
  [poc/bin/revocation-process.mjs](/Users/m1/Desktop/securi/poc/bin/revocation-process.mjs:7),
  so the container binary and the JS runner agree.

**Local `/tmp` build (diverges; logic evidence only).**

- Format: Mach-O 64-bit arm64 (adhoc linker-signed), mode `0755` at
  `/tmp/verify-crl-offline`. It is not installed: `/usr/local/bin/verify-*`
  does not exist on this host, so host runs must name the `/tmp` path
  explicitly and must not be read as the pinned-path artifact.
- OpenSSL: linked to Homebrew `openssl@3`
  (`/opt/homebrew/opt/openssl@3/lib/libcrypto.3.dylib`, OpenSSL
  3.5.9), while fixture generation used the `openssl` on `PATH`
  (OpenSSL 4.1.0). Three OpenSSL builds are therefore in play:
  Debian 3.0.22 (container), Homebrew 3.5.9 (local verifier), and
  4.1.0 (local fixture generation). Inferred (no build log found):
  `pkg-config` is absent on this host, so the header build line in
  [poc/bin/verify-crl-offline.c](/Users/m1/Desktop/securi/poc/bin/verify-crl-offline.c:1)
  (`$(pkg-config --cflags --libs openssl)`) could not have run
  verbatim; explicit Homebrew include/library paths were likely used.
- Hardening observed on macOS terms: Mach-O `MH_PIE` set (header flags
  `0x00200085`) and `___stack_chk_guard` / `___stack_chk_fail` present
  (`nm`), consistent with `-fPIE` and stack protection under clang.
  Linux `RELRO`/`NOW` has no Mach-O equivalent to confirm here, so the
  local binary cannot evidence `-Wl,-z,relro,-z,now`; only the
  `linux/amd64` container binary can.

**AKI fixture blocker (confirmed live).**

`complete_scope()` requires a non-critical Authority Key Identifier
and a CRL Number ([verify-crl-offline.c](/Users/m1/Desktop/securi/poc/bin/verify-crl-offline.c:198)),
and `valid_authority()` requires the AKI key identifier to equal the
issuer Subject Key Identifier with `X509_check_akid` passing
([verify-crl-offline.c](/Users/m1/Desktop/securi/poc/bin/verify-crl-offline.c:232)).
The probe CRL `/tmp/securi-crl-probe/crl-good.der` is fresh
(2026-12-13 to 2027-01-12, CRL Number 4096, issuer SKI present) but
carries no AKI extension, and the `/tmp` verifier returns
`unverified` (exit 2) for it, for `crl-revoked.der`, and for the
revoked leaf against the revoked CRL. Fixture generation must add
`crl_extensions` with `authorityKeyIdentifier = keyid:always` — the
`aki` variant in `/tmp/probe-crl.mjs:48` and the `[crl]` section in
[poc/deploy/cloud-run/crypto-tools/smoke.sh](/Users/m1/Desktop/securi/poc/deploy/cloud-run/crypto-tools/smoke.sh:76)
both do this; a plain `openssl ca -gencrl` without it produces CRLs
the verifier must reject.

**Freshness fixture blocker.**

`verify_crl()` judges against `time(NULL)` with no clock injection:
`thisUpdate` must be at most 7 days old, not in the future, and
`now < nextUpdate` ([verify-crl-offline.c](/Users/m1/Desktop/securi/poc/bin/verify-crl-offline.c:294)).
Committed fixed-window fixtures therefore expire against the real
clock: the probe's `janWindow` (2026-01-10 to 2026-01-31) and the
fixed fixture `now` in the test plan above both fail freshness in
December 2026 even with AKI present. Integration fixtures must be
generated relative to run time (the probe's `recentWindow` pattern:
`thisUpdate` about 2 days ago, `nextUpdate` about 30 days ahead), or
the verifier needs a test-only clock seam. `stretchWindow` in the
probe isolates the two halves (old `thisUpdate`, future
`nextUpdate`) for exactly this distinction.

**Verdict for the integration test.** Test the Dockerfile artifact
(`linux/amd64`, Debian OpenSSL 3.0.22, `/usr/local/bin/verify-crl-offline`
at `0555`), not the `/tmp` Mach-O build. Generate CRLs at test time
with AKI + CRL Number and fresh windows; a pre-generated CRL file
committed today is stale within 7 days and unverified thereafter.

