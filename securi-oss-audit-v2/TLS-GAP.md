# TLS coverage gap audit — Securi production vs testssl.sh

> **【履歴】** 本書は `securi-oss-audit-v2/` の時点記録（履歴コーパス）です。現行の主張は [docs/INDEX.md](../docs/INDEX.md) の正本で確認してください。承認状態は [APPROVAL-REGISTRY](../docs/operations/APPROVAL-REGISTRY.md)、インフラの数値は [INFRASTRUCTURE](../docs/operations/INFRASTRUCTURE.md) が正本です。本文の数値や主張は、記録された時点のものとして読んでください。

Scope: read-only inventory of production TLS/certificate checks in
`poc/src/web-tls*.mjs`, the passive probe (`poc/src/web-passive.mjs`),
revocation modules (`poc/src/web-revocation.mjs`, `poc/src/tls-reference.mjs`),
and the TLS mode runner (`poc/src/modes.mjs`), against the finding categories
of the bundled testssl.sh 3.3dev (`tools/testssl.sh/testssl.sh`) as consumed
through the lab runner (`poc/tools/lab/testssl-runner.mjs`) and the lab
normalize bridge (`poc/tools/lab/lab-normalize-bridge.mjs`).
No code was edited and no network probe was run for this audit.

## How "production" is wired today (two disjoint paths)

1. **TLS mode (CLI, active scan)** — `poc/src/modes.mjs:201` `runTls()` runs
   testssl.sh once as `--quiet --color 0 --warnings batch --openssl … --jsonfile … host:443`
   (`poc/src/modes.mjs:211`; **no `--phone-out`**). Its output feeds two consumers:
   - `normalizeTestssl()` (`poc/src/normalize/testssl.mjs:99`) — generic
     passthrough findings (`poc/src/modes.mjs:220`).
   - `evaluateTestsslTls()` (`poc/src/web-tls.mjs:631`) — exactly six dedicated
     Securi verdicts `tls-protocols`, `tls-cipher-suites`, `tls-cert-chain`,
     `tls-cert-expiry`, `tls-cert-hostname`, `tls-revocation`
     (`poc/src/web-tls-checks.mjs:5`), all `scoreable: false`
     (`poc/src/web-tls-checks.mjs:77`).
2. **Web mode (passive, no testssl)** — `passiveTlsChecks()` derives partial
   verdicts from one or two ordinary verified HTTPS connections
   (`poc/src/web-tls-checks.mjs:117`; probe in `poc/src/web-passive.mjs:149`).
   Detailed mode adds a negotiated-cipher check, a certificate
   signature-algorithm check, and pinned-CRL revocation checks
   (`poc/src/web-audit.mjs:547`).

The lab runner (`poc/tools/lab/testssl-runner.mjs:95`) builds only
`--jsonfile … --quiet host:port` behind an allow-list gate, and the lab bridge
feeds its `records` **only** to `normalizeTestssl()`
(`poc/tools/lab/lab-normalize-bridge.mjs`, `normalizeTestsslResult`).
The lab therefore never exercises the six dedicated verdicts.

Status labels used below:

- **covered-by-production** — a dedicated Securi verdict exists in web-tls/passive code.
- **generic-only** — covered only as a passthrough `normalizeTestssl` finding in
  TLS mode (and equivalently in lab). No Securi criterion, priority, or
  fail-closed handling. Note `normalizeTestssl` drops `OK`/`DEBUG` severities
  (`poc/src/normalize/testssl.mjs:109`) and drops `WARN` except two setting
  warnings (`poc/src/normalize/testssl.mjs:44`, `:111`), so a "not vulnerable"
  OK result produces **no finding at all** — absence of a finding is not a
  verified-safe verdict.
- **lab-only** — reachable only via `poc/tools/lab/testssl-runner.mjs`.
- **missing** — produced by testssl.sh but consumed nowhere in production.

## Category-by-category result

| testssl.sh category (function) | Status | Production evidence | Gap note |
|---|---|---|---|
| Protocols SSLv2/SSLv3/TLS1/TLS1_1/TLS1_2/TLS1_3 (`run_protocols`, `tools/testssl.sh/testssl.sh:5813`) | covered-by-production | `poc/src/web-tls.mjs:112` (id table), `:140` `protocolStates`, `:281` `protocolsVerdict`; passive TLS 1.2+1.3-only partial at `poc/src/web-tls-checks.mjs:141` | Passive web mode cannot see deprecated versions; verdict exists only in TLS mode |
| Cipher categories NULL/aNULL/EXPORT/LOW/3DES_IDEA/OBSOLETED (`run_cipherlists`, `:6757`) | covered-by-production | `poc/src/web-tls.mjs:153` `CIPHER_CATEGORIES`, `:197` `cipherSummary`, `:320` `ciphersVerdict` | — |
| Individual ciphers `cipher-<proto>_<hex>` (`run_allciphers`/`run_cipher_*`) | covered-by-production (counts only) | `poc/src/web-tls.mjs:163` `CIPHER_ID`, `:169` `parseCipherLine`, buckets at `:162`, verdict counts at `:335` | Per-cipher identity is counted/bucketed, never listed in the verdict |
| Forward secrecy `FS` (`run_fs`, `:11270`) | covered-by-production | `poc/src/web-tls.mjs:218`, verdict use at `:340` | — |
| Cipher preference/order `cipher_order` (`run_server_preference`, `:7430`) | generic-only | Setting-warning exception only: `poc/src/normalize/testssl.mjs:44`; no reader in `web-tls.mjs` | No Securi verdict on server preference (incl. TLS 1.3 order) |
| Certificate chain of trust `cert_chain_of_trust` (`certificate_info`, `:9561`) | covered-by-production | `poc/src/web-tls.mjs:358` `chainVerdict` (all-store fail = P1, partial = P2) | Multi-store detail collapsed to pass/partial/fail |
| Self-signed detection (`cert_caIssuers`) | covered-by-production | `poc/src/web-tls.mjs:366` | — |
| Intermediate chain + ordering (`intermediate_cert_chain`, `certs_list_ordering_problem`) | covered-by-production | `poc/src/web-tls.mjs:366`–`:379` (ordering = P3) | Ordering is P3 only; chain text shown, not validated beyond trust result |
| Intermediate OCSP EKU problem (`intermediate_cert_badOCSP`) | covered-by-production | `poc/src/web-tls.mjs:367` (MEDIUM → P3) | — |
| Expiry leaf + intermediates (`cert_notBefore/After`, `intermediate_cert_*`) | covered-by-production | `poc/src/web-tls.mjs:401` `expiryVerdict`, thresholds via `evaluateCert` (`poc/src/evaluate.mjs:237`); passive equivalent `poc/src/web-tls-checks.mjs:179` | OK stands only if scan completed and ≤7 days old (`poc/src/web-tls.mjs:17`, `:598`) |
| Hostname match (`cert_trust`, `cert_subjectAltName`) | covered-by-production | `poc/src/web-tls.mjs:434` `hostnameVerdict`; passive `poc/src/web-tls-checks.mjs:197` | Judges the SNI result head only (`:444`); no-SNI divergence noted in evidence, not judged |
| CN-only match | covered-by-production | `poc/src/web-tls.mjs:448` (review P2) | — |
| Wildcard trust, commonName, serial, fingerprints, key size, key/extended usage, EV policy, eTLS, lifespan (various `cert_*` in `certificate_info`) | generic-only (effectively missing) | Matched by the broad `CERT_FIELD` regex (`poc/src/web-tls.mjs:227`) but no verdict reads them; OK/INFO mostly dropped by `poc/src/normalize/testssl.mjs:109` | No Securi criterion for weak keys (e.g. RSA <2048, MD5/SHA1 **signatures** via testssl) |
| Certificate signature algorithm (`cert_signatureAlgorithm`) | covered-by-production (passive only) | `poc/src/web-tls-checks.mjs:252` `passiveCertificateSignatureCheck` (detailed web mode, `poc/src/web-audit.mjs:548`); probe reads `signatureAlgorithm` at `poc/src/web-passive.mjs:193` | The **testssl** field itself is never judged; TLS mode has no signature-algorithm verdict |
| Revocation distribution points (`cert_crlDistributionPoints`, `cert_ocspURL`, `cert_revocation`) | covered-by-production (display only) | `poc/src/web-tls.mjs:486`; no-info cert → review P2 at `:519` | Presence/absence shown; fetching is not done (see §Revocation) |
| OCSP stapling offered/error (`OCSP_stapling`) | covered-by-production | `poc/src/web-tls.mjs:488`; offered/not-offered/error in observed value `:505` | Stapling **presence** only in the testssl path; response signature/target/expiry are testssl's, not re-verified |
| Must-staple (`cert_mustStapleExtension`) | covered-by-production | `poc/src/web-tls.mjs:491`, broken must-staple → review (`:509`, `:517`) | — |
| Revoked status via testssl (`cert_crlRevoked`, `cert_ocspRevoked`) | covered-by-production (conditional) | `poc/src/web-tls.mjs:462` `revocationOutcome`, `:481` `revocationVerdict` | Reachable only through a stapled response in production — `--phone-out` is never passed (see §Revocation) |
| Pwned keys (`check_pwnedkeys`, `:2074`) | missing | Presence of a `pwnedkeys` id is used only to infer phone-out (`poc/src/web-tls.mjs:605`); neither `modes.mjs:211` nor the lab runner (`poc/tools/lab/testssl-runner.mjs:103`) passes `--phone-out` | Compromised-key check never runs anywhere in Securi today |
| Vulnerability probes: Heartbleed `heartbleed` (`:17822`), CCS (`:17936`), Ticketbleed (`:18123`), OpenSSL CC `opossum` (`:18416`), renegotiation `secure_renego`/`secure_client_renego` (`:18472`), CRIME `CRIME_TLS` (`:18680`), BREACH (`:18821`), SWEET32 (`:18938`), POODLE SSL/TLS (`:19067`, `:19135`), fallback SCSV (`:19154`), FREAK (`:19407`), LOGJAM (`:19610`), DROWN (`:19795`), BEAST (`:19880`), WinShock (`:20203`), Lucky13 (`:20393`), RC4 (`:20462`), STARTTLS injection (`:20728`), GREASE (`:20812`), ROBOT (`:21169`), TLS truncation (`:20719`) | generic-only | Passthrough only: `poc/src/normalize/testssl.mjs:113` (TLS mode `poc/src/modes.mjs:220`; lab bridge `normalizeTestsslResult`) | No dedicated verdict, no "not tested" fail-closed per probe; OK (=not vulnerable) is discarded (`normalize/testssl.mjs:109`) and WARN results are discarded except STARTTLS-plaintext downgrade on protocol ids (`:45`), so a silent probe looks identical to a passed probe |
| RC4 / weak-query overlap (`run_rc4` vs cipher buckets) | covered-by-production (cipher path) | RC4 ciphers counted insecure via `poc/src/web-tls.mjs:161`–`:162`, `:335` | The dedicated `RC4` probe conclusion itself remains generic-only |
| Server defaults: extensions, session tickets/IDs, resumption, early data, compression, client-auth (`run_server_defaults`, `:10709`) | generic-only | No reader in `web-tls.mjs` (ids `TLS_extensions`, `TLS_session_ticket`, `early_data`, `cert_compression`/`certificate_compression`, `clientAuth`, … unused) | E.g. TLS compression (CRIME-adjacent) and 0-RTT have no Securi criterion |
| ALPN / NPN (+ HTTP/2 via ALPN) (`run_alpn` `:12138`, `run_npn` `:12082`) | generic-only (effectively missing) | No reader in `web-tls.mjs`; offered results are usually OK severity → dropped by `normalize/testssl.mjs:109` | HTTP/2 support is observable in web mode elsewhere, not from TLS mode |
| Client simulation (`run_client_simulation`, `:5386`; QUIC/prototest adjacent) | generic-only | No reader in `web-tls.mjs` | No per-client compatibility criterion |
| HSTS + preload (`run_hsts` `:3029`, `check_hsts_preloadlist_match/value` `:2313`, `:2346`) | generic-only in TLS mode | Passthrough via `normalize/testssl.mjs` if non-OK; preload list needs `--phone-out` (`poc/src/web-tls.mjs:478`) | Securi's real HSTS verdict lives in the web/header checks, not in the TLS modules audited here |
| HPKP (`run_hpkp`, `:3193`), HTTP headers/cookies/banners/clock skew (`run_http_header` `:2740`, `run_security_headers` `:3744`, `run_cookie_flags` `:3676`) | generic-only in TLS mode | Passthrough only; TLS verdict layer ignores them | Duplicate surface: same signals judged by web checks in web mode |
| Rating/grading (`run_rating`, `:25232`: `overall_grade`, `final_score`, cipher/protocol/key-exchange scores) | missing (dedicated) | No reader in `web-tls.mjs`; INFO scores pass through `normalize/testssl.mjs:99` as info findings at most | Securi deliberately does not consume testssl's grade; its own 6 checks are `scoreable: false` |
| DNS CAA record, certificate transparency (in `certificate_info`) | generic-only | No reader in `web-tls.mjs` | No Securi criterion |
| Scan integrity (`scanTime`, `scanProblem`, local warnings) | covered-by-production | `testsslScanStatus` (`poc/src/normalize/testssl.mjs:81`) drives fail-closed downgrading in `poc/src/web-tls.mjs:598` and TLS-mode failure in `poc/src/modes.mjs:219` | Per-endpoint completeness is judged globally, not per probe |

## Revocation / OCSP stapling — production handling status

Three separate mechanisms exist; only the first two are wired into production,
and none of them performs a live CA query by default.

1. **testssl path (TLS mode)** — `revocationVerdict`
   (`poc/src/web-tls.mjs:481`) accepts only `cert_ocspRevoked` /
   `cert_crlRevoked` outcomes (`:462`): `revoked` → review P1 (`:512`),
   `not-revoked` → observed (`:515`), otherwise `check-failed` /
   `no-revocation-info` / `not-checked` → unverified (or review P2 for
   must-staple/no-info, `:519`). In production the CA-query branch is
   unreachable: `runTls` never passes `--phone-out`
   (`poc/src/modes.mjs:211`), and `testsslArgs()` — the helper that could
   (`poc/src/web-tls.mjs:637`, `:647`) — has **no callers** anywhere in
   `poc/src` or `poc/tools`. Consequently the only production-reachable
   "not-revoked" evidence is a **stapled OCSP response verified by testssl
   itself** (no third-party contact, `:477`); testssl also skips revocation
   entirely for all-stores-failed chains and expired certs (`:525`).
   Intermediate-certificate revocation is explicitly not checked (`:508`).
   Results older than 7 days cannot yield "observed" (`:17`, `:603`).
2. **Passive probe (web mode)** — requests a staple (`requestOCSP: true`,
   `poc/src/web-passive.mjs:542`), records sheer receipt + SHA-256
   (`:580`), and reports leaf/intermediate OCSP responder advertisement
   (`poc/src/web-passive.mjs:164`, `:178`). The check is hard-wired to
   unverified: "signature, target binding and validity are not verified"
   (`poc/src/web-tls-checks.mjs:234`) and its criterion states receipt alone
   never counts as a revocation verdict (`:244`).
3. **Offline saved-evidence path (detailed web mode)** —
   `detailedTlsRevocationChecks` (`poc/src/web-tls-checks.mjs:300`) matches
   the observed leaf/intermediate fingerprints against a **pinned,
   single-host** reference (`[自社ドメイン]` hard-coded,
   `poc/src/tls-reference.mjs:20`) whose CRL evidence must be
   signature-verified, in-window, and ≤7 days from verification
   (`poc/src/tls-reference.mjs:46`); wired at `poc/src/web-audit.mjs:549`.
   For any other host this always yields unverified CRL checks.
   The general OCSP/CRL evidence verifier `verifyOcspRevocation` /
   `verifyCrlRevocation` (`poc/src/web-revocation.mjs:331`) and
   `verifyOcspRevocation` (`poc/src/web-revocation.mjs:550`) are fail-closed
   and complete (signature/scope/serial/
   issuer-hash/freshness), and C counterparts exist
   (`poc/bin/verify-crl-offline.c`, `poc/bin/verify-ocsp-offline.c`), but
   **nothing in `poc/src` imports `web-revocation.mjs`** — it is a dormant
   library with no production caller.

Bottom line: production never queries a CA for OCSP/CRL, never verifies a
stapled response itself in web mode, and can only assert "not revoked" from
(a) testssl's own staple verification in TLS mode or (b) a pinned CRL for one
hard-coded host. Everywhere else revocation correctly degrades to unverified.

## Summary of gaps

- **Dedicated-verdict coverage is exactly 6 checks** (protocols, cipher
  suites, chain, expiry, hostname, revocation) plus, in detailed web mode,
  negotiated-cipher policy, leaf signature algorithm, and pinned CRL. All
  testssl *vulnerability* probes (Heartbleed, ROBOT, DROWN, FREAK, LOGJAM,
  POODLE, BEAST, Lucky13, SWEET32, CRIME, BREACH, CCS, Ticketbleed, OPOSSUM,
  renegotiation, WinShock, STARTTLS injection, GREASE, truncation) are
  passthrough findings in TLS/lab mode only, never verdicts — and their
  negative (OK/WARN) results are discarded by the normalizer, so "no finding"
  is indistinguishable from "not tested".
- **Missing entirely in production:** pwnedkeys (needs `--phone-out`, which no
  caller passes), testssl rating consumption, and any live OCSP/CRL CA query.
- **Effectively missing (generic-only, OK results dropped):** ALPN/NPN,
  server defaults (compression, early data, session tickets, client auth),
  client simulation, CAA/CT, and most deep `cert_*` fields (key size/usage,
  serial, fingerprints, EV, wildcard-trust detail).
- **Lab-only surface:** the allow-listed runner adds gating/serial execution
  but its normalize bridge reaches only the generic findings; lab runs never
  produce the six production verdicts, so lab coverage ≠ production coverage.

Key files: [web-tls.mjs](../poc/src/web-tls.mjs),
[web-tls-checks.mjs](../poc/src/web-tls-checks.mjs),
[modes.mjs](../poc/src/modes.mjs),
[normalize/testssl.mjs](../poc/src/normalize/testssl.mjs),
[web-passive.mjs](../poc/src/web-passive.mjs),
[web-revocation.mjs](../poc/src/web-revocation.mjs),
[tls-reference.mjs](../poc/src/tls-reference.mjs),
[testssl-runner.mjs](../poc/tools/lab/testssl-runner.mjs).

## Wording audit — "not revoked" / safe claims vs verified evidence

Read-only audit of user-visible revocation strings in
`poc/src/web-tls-checks.mjs` (passive path, hard-wired `unverified` per
§Revocation above) and `poc/src/web-tls.mjs` (`revocationVerdict`), plus
their HTML/PDF surfacing. No code was edited.

Calibration: in production no path emits "not revoked" with literally no
verification behind it — testssl `not-revoked` is reachable only via a
staple testssl itself verified (no `--phone-out` caller), and offline
`good` requires the caller's CRL verifier. Findings F1–F2 are the
exceptions: the printed verdict text survives after the code itself
downgrades or declines to apply that evidence. F3–F6 are
verified-by-proxy claims whose wording omits the proxy, scope, or
partial failure. F7–F9 are surfacing/prospective-wording risks.

### Flagged strings

| # | Sev | Exact string (file:line) | Problem | Suggested honest wording |
|---|---|---|---|---|
| F1 | HIGH | `失効なし（確認済み）` — `poc/src/web-tls-checks.mjs:14`, embedded at `poc/src/web-tls.mjs:576`; `${method} で失効していないことを確認しました。` — `poc/src/web-tls.mjs:613` (offline variant `:604`–`:605`) | `failClosed` (`:653`–`:657`) downgrades `observed`→`unverified` for stale (>7 d, `:17`/`:706`), incomplete, or invalid scans by only prepending a reason (`:703`–`:707`); `observedValue` and the affirming evidence sentence are retained verbatim, so a downgraded row still headlines "not revoked (verified)" | On downgrade rewrite the headline: `結果: 未確認（鮮度・完全性の条件未達のため失効状態は判定しません）` and the evidence claim to conditional form, e.g. `走査時点の結果は失効なしでしたが、鮮度の条件未達のため現在の状態としては確認済みとしません。` |
| F2 | HIGH | `失効なし` — `poc/src/web-tls.mjs:517` (`OFFLINE_STATUS_LABEL.good`), printed by `offlineSegment` `:520`, included unconditionally at `:580` | Segment prints even when the code refuses to apply `good`: expired cert (`:570`–`:574`, `:596`), no-revocation-info without a CRL DP (`:571`), and testssl-revoked conflicts (`:572`) — the same `observedValue` then claims both `結果: 失効あり` and `保存CRL（オフライン）: 失効なし` | Label by content, not conclusion: `掲載なし（検証済みCRL）`, mirroring `poc/src/web-tls-checks.mjs:287`. When not applied print `保存CRL（オフライン）: 証跡あり（この判定では未使用）` or omit the segment |
| F3 | MED | `${methods} で失効していないことを確認しました。` — `poc/src/web-tls.mjs:613`; headline `結果: 失効なし（確認済み）（${method}）` — `:576` | Condition is testssl `OK`/`not revoked` (`:465`): Securi does not re-verify the staple (signature/target/expiry), yet wording reads as Securi's own confirmation and names no verifier, scan time, or leaf-only scope. The leaf-only caveat `中間証明書の失効は確認していません。` (`:583`) sits only in evidence, absent from the `observedValue` summary | `testssl.sh が OCSP stapling 応答の署名・対象・有効期間を確認し、リーフ証明書は失効していないと判定しました（走査時点）。中間証明書は未確認です。` (CRL/phone-out variant: name the CRL check instead) |
| F4 | MED | Same strings as F3; priority `:564`–`:567`, `observed` return `:614` | Any `not-revoked` beats `error`: mixed success+failure (pinned `poc/test/web-tls.test.mjs:385`) stays `observed`, headline omits the failed method, and summary-only channels show no caveat (the error sentence follows in evidence, `:613`) | Append `（一部照会失敗あり）` to the headline whenever `errors` is non-empty, or downgrade to `unverified`; list failures before the confirmation sentence |
| F5 | MED | Same headline (`:576`) with `review`/P2 returns at `:609`, `:614` | Broken must-staple keeps `result: not-revoked` + `失効なし（確認済み）` headline while status is `review` P2; summary channels read as safe (evidence does disclose, `:584`) | Append to `observedValue`: `／ 要確認: OCSP stapling 必須だが応答なし` |
| F6 | MED | `保存CRL（オフライン）で失効していないことを確認しました。` — `poc/src/web-tls.mjs:604` | `good` is trusted from the caller after shape-only normalization (`:506`); wording omits that the claim is "serial not listed in a signature-verified CRL within `thisUpdate`–`nextUpdate`" (window shown only in segment `:522`–`:523`) | `署名検証済みで有効期間内の保存CRL（thisUpdate〜nextUpdate）に対象サーバー証明書の掲載がなく、失効していないと判定しました。中間証明書は対象外です。` (same scoped pattern as `poc/src/web-tls-checks.mjs:287`) |
| F7 | LOW | `失効なし（確認済み）` as `resultLabel` — attached `poc/src/web-tls-checks.mjs:88`, defined `:14` | **Surfaced nowhere**: CLI table `poc/src/render.mjs:240`–`:252` has no `resultLabel` cell; web `findingView` details `poc/src/web-score.mjs:677`–`:689` have no result row. HTML/PDF readers must parse the F3 prose headline; any future verbatim `resultLabel` column would headline a bare safe claim | Render a dedicated 結果 cell/row carrying scope (`失効なし（確認済み・リーフのみ・<method>）`), or embed scope in the `:14` label itself |
| F8 | LOW | `OCSP に対応した証明書では、サーバーで OCSP stapling を有効にすると、外部へ照会せずに確認できます。` — `poc/src/web-tls-checks.mjs:60` (passive recommendation, inherited `:125`) | Prospective "can confirm" without the verification qualifier; skimming readers may credit the current (unverified) staple with a confirmation capability this diagnostic did not exercise | `…有効にした応答の署名・対象・有効期間を検証した場合に限ります。今回の診断では検証していません。` |
| F9 | LOW | `受信した OCSP 応答 SHA-256 …。` — `poc/src/web-tls-checks.mjs:223` (+ leaf/intermediate fingerprints `:215`, `:230`) next to `OCSP stapling：応答を受信（検証未実施）` `:217` | Hashes beside staple receipt can imply pinning/verification. Mitigated by `:234`–`:235` (`は未検証です`), criterion `:244`, title `:239`, `unverified` status (below) | Extend `:217` to `OCSP stapling：応答を受信（検証未実施・失効状態の根拠ではありません）` |

### Passive path (`passiveTlsChecks`, `poc/src/web-tls-checks.mjs:212`–`:247`) — PASS

Hard-wire to `unverified`/`not-checked` holds on every string: observation
`リーフ証明書：OCSPによる失効状態は未確認` (`:213`, intermediates `:227`,
`:232`), receipt explicitly `(検証未実施)` (`:217`), evidence
`受信した応答の署名・対象証明書との対応・有効期限は未検証です。` (`:235`),
criterion `応答の受信や照会先の記載だけでは未確認です。` (`:244`), title
`OCSPの応答と照会先` (`:239`) replacing the verdict-implying base title
(`:56`). Only F8/F9 wording risks above.

### Honest strings — no change needed

- Gate criterion `…確認できた場合だけ確認済みとします。` —
  `poc/src/web-tls-checks.mjs:59`; other labels suffixed `（未確認）` `:12`–`:13`.
- Negations `…失効なしとは判定しません。` `poc/src/web-tls.mjs:599`, `:619`;
  downgrade reasons `問題なしとは判定しません。` `:703`, `:705`–`:707`.
- Scoped CRL phrasing `有効期間内の署名済みCRLに掲載なし` /
  `一致する有効なCRL証跡がないため未確認` — `poc/src/web-tls-checks.mjs:287`–`:288`
  (model wording for F2/F6).
- Worst-wins combination `REVOCATION_ORDER` — `poc/src/web-tls.mjs:460`/`:642`–`:648`;
  `scoreable: false` everywhere — `poc/src/web-tls-checks.mjs:77`, so no grade impact.
- Status label `observed` renders as `設定を確認`, not 安全 —
  `poc/src/web-score.mjs:66`; unverified group states
  `安全とも設定なしとも判定していません` — `:331`.

### HTML / PDF surfacing of the `tls-revocation` row

- **CLI TLS mode (HTML; PDF drawn from the same table,** `poc/src/web-tls.mjs:6`**)**
  — `tlsChecksTable` (`poc/src/render.mjs:240`–`:252`) prints title, status
  label, priority, `observedValue`, `evidence`, `criterion`,
  `recommendation` side by side. No `resultLabel` column (F7). Adjacency
  mitigates F3–F5 (caveats visible in 根拠), but F1/F2 contradictions are
  printed in the same row's 観測値 cell.
- **Web mode screen/HTML/PDF (one model)** — `buildAuditReportModel`
  (`poc/src/web-score.mjs:866`, findings `:882`) → `findingView` (`:662`):
  `summary` = `observedValue` (`:695`), details carry 観測値/判定の根拠/判定基準
  (`:683`–`:685`). `renderAuditHtml`/`renderAuditPdf`
  (`poc/src/web-report.mjs:437`/`:923`) and `pdfFindings` (`:815`ff) render
  title+status, summary if not already in details, then details — so
  expanded views retain caveats, while summary-only lists (e.g. action
  lists `poc/src/web-score.mjs:884`–`:891`) expose F1/F4/F5 headlines alone.
  Passive `unverified` rows land in the honest 未確認 group (`:331`).

## Fix status — wording audit F1–F9 (applied 2026-12-13)

`web-tls*.mjs` mtimes were polled stable for 60 s before editing. Wording-only
fixes in `poc/src/web-tls.mjs` and `poc/src/web-tls-checks.mjs`; expectations
updated and downgrade cases added in `poc/test/web-tls.test.mjs`. No
status/priority/result/scoreable logic changed. REPORT_DESIGN grade wording
untouched.

- **F1 FIXED (HIGH):** `failClosed` now rewrites a downgraded `not-revoked`
  row — headline `失効なし（確認済み…）` →
  `未確認（鮮度・完全性の条件未達のため失効状態は判定しません）`, and the
  affirming evidence sentences → conditional form (`…という走査時点の結果
  でしたが、鮮度・完全性の条件未達のため現在の状態としては確認済みとし
  ません。`). `toTlsCheck` attaches `resultLabel: 失効なし（未確認）` when
  status is `unverified` and result is `not-revoked`, instead of
  `REVOCATION_RESULTS['not-revoked']`. Covered by new stale-scan tests on
  both the testssl and offline paths.
- **F2 FIXED (HIGH):** `offlineSegment(offline, applied)` labels by content,
  not conclusion: applied `good` → `掲載なし（検証済みCRL）`; `good` not
  applied (expired cert, no-revocation-info without a CRL DP, testssl-revoked
  conflict) → `証跡あり（この判定では未使用）`. Applied is
  `offlineGoodApplies && result !== 'revoked'`, so a refused `good` no longer
  prints `失効なし` beside `結果: 失効あり` / `未確認`.
- **F3 FIXED (MED — verifier, scope, window):** testssl affirmations now
  attribute the judgement to testssl.sh (`testsslNotRevokedLines`): stapling
  → `testssl.sh が OCSP stapling 応答の署名・対象・有効期間を確認し、
  リーフ証明書は失効していないと判定しました（走査時点）。`; CRL/OCSP
  phone-out → `testssl.sh が <method> で照会し、…（走査時点）。` The
  headline also carries scope: `失効なし（確認済み・リーフのみ）`.
- **F4 FIXED (MED):** the headline appends `（一部照会失敗あり）` whenever
  `errors` is non-empty alongside `not-revoked`. Suffix option only; status
  stays `observed`.
- **F5 FIXED (MED):** `not-revoked` rows with broken must-staple append the
  segment `要確認: OCSP stapling 必須だが応答なし` to `observedValue`.
- **F6 FIXED (MED — window, scope):** the offline affirmation now reads
  `署名検証済みで有効期間内の保存CRLに対象サーバー証明書の掲載がなく、
  失効していないと判定しました。中間証明書は対象外です。` (literal
  `thisUpdate`/`nextUpdate` values remain in the segment and provenance).
- **F7–F9 LOW: report only, no change.** `resultLabel` is still surfaced
  nowhere (no render/findingView change); passive recommendation (`:60`) and
  staple-receipt/hash strings (`:217`, `:223`) unchanged. Residual note:
  `review`-status `not-revoked` rows (broken must-staple) keep
  `resultLabel: 失効なし（確認済み）` because the revocation itself is
  verified there; the review reason is now carried by `observedValue` (F5).

Verification: `node --test poc/test/web-tls.test.mjs` (30 pass);
`modes-offline-revocation` + `normalize-deps-tls` + `web-revocation`
(51 pass, 1 skipped fixture); `npm run typecheck` and `npm run build:ts`
in `poc/` both pass.

## Fix status — W3-348 residuals R1–R2 (applied 2026-12-13)

Recheck of the F1/F2 fixes above. `web-tls*.mjs` mtimes were polled for
120 s before editing: `web-tls.mjs`, `web-tls-checks.mjs` and
`web-tls.test.mjs` stayed stable throughout, while `web-revocation.mjs`
was regenerated twice at identical size by concurrent `build:ts` runs
(W3-349/350). That race is noted here and candidates were rechecked
afterwards; Residual 2 is therefore fixed at the consumption site in
`web-tls.mjs`, leaving `web-revocation.mts`/`.mjs` verifier text
unchanged (its `good` evidence sentence is correct standalone).

- **R1 FIXED (main):** `failClosed` no longer early-returns untouched
  for non-`observed` rows. When downgrade reasons are present (stale,
  incomplete scan, invalid entries), a `review`/`unverified`
  `not-revoked` row keeps its status and priority but gets the same F1
  rewrite: headline `失効なし（確認済み・リーフのみ）` →
  `未確認（鮮度・完全性の条件未達のため失効状態は判定しません）`
  (all per-certificate segments, including under a combined `revoked`
  result), affirming evidence sentences → conditional form, and an
  internal `revocationDowngraded` flag makes `toTlsCheck` attach
  `resultLabel: 失効なし（未確認）` instead of
  `REVOCATION_RESULTS['not-revoked']`. A fresh must-staple `review`
  row (no downgrade reasons) is unchanged by design (F5): headline and
  label keep `確認済み`, with the `要確認: OCSP stapling 必須だが応答なし`
  segment carrying the review reason.
- **R2 FIXED:** `offlineEvidenceLines(offline, applied)` scopes a
  `good` that this verdict did not apply (expired cert,
  no-revocation-info without a CRL DP, testssl-revoked conflict) as
  `保存CRL証跡（この判定では未使用）: …には掲載されていませんでした。`
  — the verifier's `…掲載されていないため失効なしと判定しました。`
  affirmation clause (OCSP variant likewise) is dropped instead of
  passing through verbatim. An applied `good` whose row is later
  downgraded by `failClosed` gets the same conditional demotion via
  new `demote` patterns.

Regression tests (+2 in `poc/test/web-tls.test.mjs`): stale review row
and incomplete-scan review row (headline/affirmation/label rewritten,
review P2 and must-staple segment retained), multi-cert mixed stale
row (both certificate segments rewritten), fresh must-staple control
(unchanged, by design), and R2 cases (stale applied-good demotion;
unused-good scoping for expired-leaf and no-revocation-info rows;
revoked-conflict guard).

Verification: `node --test poc/test/web-tls.test.mjs` (32 pass);
`modes-offline-revocation` + `normalize-deps-tls` + `web-revocation`
(51 pass, 1 skipped fixture); `npm run typecheck` and `npm run
build:ts` in `poc/` both pass; `web-tls` re-run after `build:ts`
still 32 pass.

