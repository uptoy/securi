# TLS passive deep audit — testssl.sh fields vs one-handshake obtainability

> **【履歴】** 本書は `securi-oss-audit-v2/` の時点記録（履歴コーパス）です。現行の主張は [docs/INDEX.md](../docs/INDEX.md) の正本で確認してください。承認状態は [APPROVAL-REGISTRY](../docs/operations/APPROVAL-REGISTRY.md)、インフラの数値は [INFRASTRUCTURE](../docs/operations/INFRASTRUCTURE.md) が正本です。本文の数値や主張は、記録された時点のものとして読んでください。

Date: 2026-12-13. Read-only audit plus loopback-only probes. No external
target was contacted for this audit.

## Scope and method

- Compared the testssl.sh 3.3dev JSON field set against what Securi's
  passive (web) path can obtain from **one normal verified TLS handshake
  plus the presented certificate chain**, as consumed by
  `poc/src/web-tls.mjs` (TLS mode, active testssl JSON),
  `poc/src/web-tls-checks.mjs` (`passiveTlsChecks`, detailed-mode helpers),
  `poc/src/tls-reference.mjs` (pinned stored evidence), and the probe that
  feeds them, `poc/src/web-passive.mjs` `tlsObservation()`.
- Prior testssl artifact: exactly **one** `testssl.json` exists under
  `poc/out` —
  `poc/out/tls-[自社ドメイン]_-20261212-184814/tool-outputs/testssl.json`
  (211 flat entries, `scanTime` present, run 2026-12-12, host
  `[自社ドメイン]:443`). Correction to the task premise: this artifact is
  **not loopback**; no loopback `testssl.json` exists in `poc/out` per
  `LAB-BINARIES.md` §testssl (vendored `tools/testssl.sh/testssl.sh`
  3.3dev, Homebrew Bash 5.3.20 present). The artifact is complete, so no
  testssl rerun was made, per the loopback-only constraint.
- Empirical grounding: loopback Node TLS server/client probes on
  127.0.0.1 (ephemeral port, throwaway CA → EC intermediate → RSA-3072
  leaf with SAN/KU/EKU/CRLDP/AIA extensions; scripts in `/tmp/tlsprobe/`
  this session, Node v26.11.1). API-availability claims below were
  observed there, not assumed. Key probe results are flagged `▸probe`.

## The passive bound used for every verdict

One ordinary handshake as Securi's root request already makes it
(`web-passive.mjs:528` `requestRoot`, `:536`): DNS-pinned public IPv4,
SNI = target host, `rejectUnauthorized: true`, custom
`checkServerIdentity`, `requestOCSP: true`, Node/OpenSSL-default
ClientHello (no version/cipher/curve restriction, **no ALPN offer**).
Allowed derivations from that one connection only:

1. negotiated values the server selected for that ClientHello;
2. the DER of every certificate in the presented chain, parsed
   in-process (Securi already hand-parses the leaf signature OID from
   DER, `web-passive.mjs:122` `derPart` / `:138`);
3. the OCSP staple bytes the server chose to send in that handshake;
4. local bundle data already in the runtime trust store.

Excluded by definition: any second or manipulated ClientHello (weak
versions, single-cipher, reversed cipher order, no-SNI, second IP),
any third-party query (live OCSP/CRL, pwnedkeys, CT log upload),
any DNS query beyond the resolution needed to connect (CAA/HTTPS-RR
are flagged separately where noted), and raw handshake-transcript
capture (Node's `TLSSocket` does not expose ServerHello extensions,
the selected key-share group, or the Certificate message wire order).

Verdict codes: **EMITTED** (passive path emits it today) ·
**PARTIAL** (emitted in narrower form/scope) · **GAP-API** (a field the
Node legacy/X509 API already returns, currently dropped) ·
**GAP-DER** (present in presented DER, needs extension parsing) ·
**GAP-HELLO** (obtainable in the same single handshake only if the
ClientHello offers ALPN) · **GAP-STAPLE** (bytes already captured,
verifier not wired in-process) · **NOT-PASSIVE** (needs ≥2 handshakes,
an active probe, a third party, or a transcript parser).
FP risk is stated for emitting the fact as Securi wording would imply.

## What the passive path emits today (inventory)

From the single root handshake, `tlsObservation()` (`web-passive.mjs:149`)
keeps exactly: negotiated `version`, negotiated `cipherSuite`
(standard/OpenSSL name), `authorized`, leaf `validTo`, leaf issuer
CN/O (display only, in `tls-certificate`), leaf `signatureAlgorithm`
(OID→name allowlist), SAN-match result + matched name
(`checkHost(host,{subject:'never'})`), leaf-SHA256 fingerprint,
intermediate `notAfter` list + intermediate SHA256 fingerprints +
per-intermediate OCSP-responder-advertised booleans, leaf
OCSP-responder-advertised boolean, and staple receipt + staple SHA-256.
Consumers:

| Check | Source | Scope limit |
|---|---|---|
| `tls-negotiated` (`web-passive.mjs:663`) | one handshake | version ∈{1.2,1.3} → observed, cipher name displayed only |
| `tls-certificate` (`web-passive.mjs:650`) | one handshake | verdicts on verification failure class + leaf expiry; issuer string shown |
| `tls-protocols` (`web-tls-checks.mjs:147`) | handshake 1 + `observeSecondModernTls` | **only** when both TLS 1.2 and 1.3 connect; second handshake is host-locked to `[自社ドメイン]`, detailed mode only (`web-passive.mjs:204`, `web-audit.mjs:545`) |
| `tls-cipher-suites` (`web-tls-checks.mjs:164`) | same pair | lists the two negotiated names; offered-set explicitly unverified |
| `tls-negotiated-cipher-policy` (`web-tls-checks.mjs:324`) | same pair, detailed, non-publicHtml | flags a negotiated name outside ECDHE+AEAD (1.2) / AEAD (1.3) |
| `tls-cert-signature-algorithm` (`web-tls-checks.mjs:258`) | leaf DER OID | **publicHtml detailed only** (`web-audit.mjs:565`); MD5/SHA-1 → review |
| `tls-cert-chain` (`web-tls-checks.mjs:172`) | `authorized` | single runtime store only, correctly worded |
| `tls-cert-expiry` (`web-tls-checks.mjs:185`) | leaf + intermediate `notAfter` | earliest intermediate only |
| `tls-cert-hostname` (`web-tls-checks.mjs:203`) | SAN check | CN-only matches degrade to unverified, not review |
| `tls-revocation` (`web-tls-checks.mjs:218`) | staple receipt/hash, AIA booleans, fingerprints | hard-wired unverified; staple signature/target/expiry never checked |

`tls-reference.mjs` consumes nothing from a live handshake: it validates
a digest-pinned stored JSON for the single hard-coded host
(`tls-reference.mjs:28`, `[自社ドメイン]`) holding leaf SHA-256, six
protocol states (rendered as reference info by `web-score.mjs`
`tlsReferenceView`, never as checks), and CRL evidence ≤7 days old.
Its only live binding is leaf-SHA256 equality + freshness
(`web-audit.mjs:130`).

By contrast the TLS-mode consumer (`web-tls.mjs`) reads testssl ids:
`SSLv2…TLS1_3`, `cipherlist_*` (6 + `AVERAGE` alias), `FS`,
`cipher-<proto>_<hex>` (counted/bucketed only), `cert_chain_of_trust`,
`cert_caIssuers`, `intermediate_cert_badOCSP`,
`certs_list_ordering_problem`, `cert_notBefore/After`,
`intermediate_cert_notAfter/expiration/chain`, `cert_trust`,
`cert_subjectAltName`, `cert_crlDistributionPoints`, `cert_ocspURL`,
`OCSP_stapling`, `cert_mustStapleExtension`, `cert_crlRevoked`,
`cert_ocspRevoked`, `cert_revocation` (`web-tls.mjs:112,153,359,402,435,564`).
Everything else in the 211-field artifact is generic passthrough or
dropped (see `TLS-GAP.md`).

Correction to `TLS-GAP.md`: `web-revocation.mjs` is no longer entirely
dormant — `modes.mjs:20` imports `verifyCrlRevocation` for the offline
CRL path. But `verifyOcspRevocation` (`web-revocation.mjs:550`) still
has **no caller anywhere in `poc/src`**, and it does not verify
signatures itself: its header (`web-revocation.mjs:7`) requires the
caller-side verifier (`poc/bin/verify-ocsp-offline.c`) to supply
`signatureVerified` / `completeScope` / `signerAuthorized` evidence.

## Per-field verdicts

Artifact example values are from the 2026-12-12 `[自社ドメイン]` run
(e.g. `TLS1_3: offered`, `cert_keySize: RSA 2048 bits`,
`certificate_transparency: yes (certificate extension)`).

### A. Session negotiation (ServerHello selection)

| testssl field | Verdict | FP risk | Precision note |
|---|---|---|---|
| `TLS1_2`, `TLS1_3` offered | PARTIAL | LOW for the positive claim | Negotiated 1.2 (or 1.3) proves that version offered by this endpoint+SNI. `tls-protocols` observed needs the pair (host-locked today). Picking 1.2 when the client offered 1.3 also strongly implies this endpoint does not offer 1.3 — except cert-type/sigalgs-dependent configs and middlebox downgrade, so word it as this-connection selection, not server-wide absence. |
| `SSLv2`, `SSLv3`, `TLS1`, `TLS1_1` offered/not-offered | NOT-PASSIVE | HIGH if inferred | Absence is unprovable from a modern ClientHello. `likely not offered` in TLS mode already comes from failed-downgrade probes. TLS intolerance and fallback SCSV behaviour likewise need downgrade probes — never emittable passively. |
| `cipher-<proto>_x####` offered set; `cipherlist_NULL/aNULL/EXPORT/LOW/3DES_IDEA/OBSOLETED/STRONG_*` | NOT-PASSIVE (offered set); PARTIAL (chosen cipher) | HIGH for set claims; LOW for negotiated | One handshake reveals only argmax over client∩server ciphers. The negotiated name is emitted (`tls-negotiated`); bucketing that one name (NULL/RC4/CBC/static-RSA) is derivable today but only the pair-based detailed check does any of it. Node's default ClientHello will not offer RC4/NULL/DES, so their absence from negotiation proves nothing. |
| `cipher_order`, `cipher_order-tls1_2/3` (server vs client preference); `cipherorder_TLSv1_2/3` full order; `prioritize_chacha_*` | NOT-PASSIVE | HIGH | Separating server order from client order needs a second handshake with reversed cipher order. Version selection is the exception: highest mutually supported version is protocol logic, so selection is preference-revealing for versions only. |
| `FS` offered; `FS_ciphers` | NOT-PASSIVE as offered-set; PARTIAL as negotiated-FS | LOW if worded "this connection" | ECDHE/DHE in the negotiated 1.2 name, or any TLS 1.3 cipher, proves FS for this connection only. Detailed policy check already approximates this for the pair. |
| `DH_groups`, `FS_ECDHE_curves`, `FS_KEMs`, `FS_TLS12_sig_algs`, `FS_TLS13_sig_algs` | NOT-PASSIVE | HIGH | Offered-set enumeration. The *negotiated* group/sigalg are not exposed by `TLSSocket.getCipher()`/`getProtocol()` at all ▸probe — would need raw transcript parsing. |
| `ALPN`, `ALPN_HTTP2` | GAP-HELLO | LOW as observation; HIGH as absence claim | `socket.alpnProtocol` returns the selected value (`h2` ▸probe) **only if offered**. Current root request offers no ALPN, so it is always `false` today. Offering `h2,http/1.1` in the same handshake is still one ordinary handshake. Absence after offering ≠ server lacks h2 for other clients/SNI; the full `ALPN` list in testssl is an offered-set probe. |
| `NPN`; `QUIC` | NOT-PASSIVE | — | NPN is legacy and not offered by Node; QUIC is a separate UDP handshake. |
| `TLS_extensions`; `TLS_misses_extension_23` (EMS) | NOT-PASSIVE via API | HIGH if inferred | Server extension list / EMS presence are not exposed by Node APIs ▸probe. Inferring EMS from TLS 1.3 (implicit) is sound but already covered by the version claim. |
| `TLS_session_ticket` lifetime (artifact: 3600 s); `ticketbleed` | NOT-PASSIVE (lifetime); GAP-API (TLS 1.2 presence) | HIGH for lifetime | `getTLSTicket()` returned a 192-byte ticket on TLS 1.2 and nothing at `secureConnect` on TLS 1.3 ▸probe. The ticket is opaque/encrypted — lifetime is not in one transcript. Testssl's lifetime figure comes from its active session handling. |
| `SSL_sessionID_support`, `sessionresumption_ID/ticket`; `early_data`; `certificate_compression`; `clientAuth` | NOT-PASSIVE | HIGH | Resumption/0-RTT need a second (resumption) handshake; Node offers neither 0-RTT nor cert compression, and does not expose a CertificateRequest. First-handshake absence proves nothing. |
| `fallback_SCSV`; `pre_128cipher`; `secure_renego`, `secure_client_renego`; `GREASE`, `TLS intolerance` relatives | NOT-PASSIVE | HIGH | Each is defined by a manipulated/downgrade/renegotiation probe. |

### B. Leaf certificate DER facts

All rows below are in the presented leaf DER (`peer.raw`) or the legacy
object. The legacy object ▸probe carries `subject, issuer,
subjectaltname, infoAccess, ca, modulus, exponent, pubkey, bits,
valid_from/to, fingerprint{,256,512}, ext_key_usage, serialNumber,
asn1Curve, nistCurve` — and notably **no `keyUsage` and no CRLDP
field**, so those two are DER-only even though the API surface is rich.

| testssl field | Verdict | FP risk | Precision note |
|---|---|---|---|
| `cert` PEM; `cert_fingerprintSHA256` | EMITTED | LOW | Leaf SHA-256 emitted as revocation/reference evidence. |
| `cert_fingerprintSHA1` | GAP-API | LOW as identifier | `fingerprint` is SHA-1 ▸probe. Emit only as an identifier (correlate with testssl output), never as a trust signal. |
| `cert_subjectAltName` (full list) | PARTIAL → GAP-API | LOW | Only the matched name is emitted. The full string (`DNS:localhost, DNS:*.example.com, IP…` ▸probe) is in the legacy object. List/count observation is factual; judging SAN count as a defect is not. |
| `cert_trust` (SAN match) | EMITTED | LOW | `checkHost(...,{subject:'never'})` ▸probe returns the matched SAN incl. wildcard pattern. |
| `cert_trust_wildcard` (`trust is via wildcard`, LOW) | GAP-API | LOW as observation; MED as review | Derivable from the matched name starting `*.`. Wildcard SANs are legitimate; testssl LOW is informational. Do not raise review on wildcard alone. |
| `cert_commonName`; CN-only match (TLS-mode `via cn` → P2) | GAP-API | MEDIUM | CN is in `subject.CN` ▸probe but never read passively. CN==host with SAN-miss currently yields unverified, losing the review signal. Emitting "CN-only match" as review is factual; emitting CN match as PASS would contradict RFC 9525. `cert_commonName_wo_SNI` is NOT-PASSIVE (needs no-SNI handshake). |
| `cert_notBefore` | GAP-API | LOW | `valid_from` / `validFrom` available ▸probe, never emitted (authorized implies already valid). Value display only. |
| `cert_notAfter`, `cert_expirationStatus` | EMITTED | LOW | 60/30-day thresholds shared with `evaluateCert`. |
| `cert_extlifeSpan` (lifespan days; >398/>825 d caps) | GAP-DER (arithmetic on emitted dates) | MEDIUM as days; HIGH as verdict | `notAfter−notBefore` is trivially derivable. The Browser Forum caps depend on issuance date, cert class and rule vintage, and exempt non-public hierarchies — a pass/fail from days alone false-flags legitimately long-lived private/grandfathered certs. Emit days as observation at most. Neither passive nor TLS-mode verdicts consume this field today. |
| `cert_serialNumber`, `cert_serialNumberLen` (>20 octets RFC 5280 violation; <8 octets entropy) | GAP-API | LOW as length observation; MEDIUM as verdict | `serialNumber` hex is in the legacy object ▸probe. Byte length must count DER INTEGER octets incl. the leading `00` sign pad exactly as testssl does (`testssl.sh:9995`), or the >20 test misfires on 20-octet serials with high bit set. <8-octet serials are now rare (CA/B requires ≥64-bit entropy); flagging length as observation is safe. |
| `cert_keySize` (RSA bits+exponent; EC curve) | GAP-API | MEDIUM | Fully available and dropped: legacy `bits`/`exponent`/`asn1Curve`/`nistCurve`, and `publicKey.asymmetricKeyDetails` (`rsa 3072, publicExponent` / `ec prime256v1` ▸probe). RSA <2048 → review is clear-cut. Do not flag small exponent alone (e=3 is safe with correct padding checks by clients). EC: P-192 rejectable, P-224 borderline — needs an explicit curve policy, not a bits heuristic. |
| `cert_signatureAlgorithm` | PARTIAL | LOW (leaf MD5/SHA-1) | Leaf OID parse exists but is wired only for publicHtml detailed (`web-audit.mjs:565`), and the allowlist drops RSA-PSS-with-params names. Note the `authorized` gate means an MD5/SHA-1-signed leaf usually never reaches passive checks (rejected upstream) — the check matters mainly where verification is reported as failure class. |
| `cert_keyUsage` | GAP-DER | MEDIUM | Extension 2.5.29.15 BIT STRING in DER; absent KU = unrestricted (never flag absence). A present KU lacking `digitalSignature` on a TLS 1.3 server cert contradicts CertificateVerify usage yet the handshake succeeded (clients ignore it) — "inconsistent configuration" review is defensible, "broken" is not. |
| `cert_extKeyUsage` | GAP-API | MEDIUM | Legacy `ext_key_usage` OID list ▸probe (`["1.3.6.1.5.5.7.3.1"]` = serverAuth; `undefined` when absent). Absent = valid for all purposes. Present-without-serverAuth/anyEKU is an inconsistency observation; OpenSSL purpose checking means `authorized` connections rarely exhibit it. |
| `cert_certificatePolicies_EV` (`no`); `cert_eTLS` | GAP-DER | HIGH as trust signal; LOW as raw observation | Policy OIDs incl. EV (2.16.840.1.114412.1.1) are DER-parseable. Browsers removed EV UI (2019); emitting "EV present" as a positive trust verdict would mislead. Low value either way — recommend not emitting as a verdict. |
| `cert_crlDistributionPoints` | GAP-DER | LOW (presence) | Legacy API has no CRLDP field ▸probe; DER extension 2.5.29.31 has the URIs. Presence/count per cert is factual. Fetching a CRL is third-party and remains NOT-PASSIVE. |
| `cert_ocspURL` | PARTIAL | LOW | Only the boolean is emitted; the URI string is in `infoAccess['OCSP - URI']` ▸probe and dropped. The URL names only the CA responder — emitting it leaks nothing about the user. |
| `cert_mustStapleExtension` | GAP-DER | LOW | OID 1.3.6.1.5.5.7.1.24 in leaf DER. must-staple present + no staple in this handshake → review is a this-connection fact (TLS mode already verdicts it via testssl HIGH, `web-tls.mjs:575`). Word per endpoint/SNI; a single backend can transiently mis-staple. |
| `certificate_transparency` (`yes (certificate extension)`) | GAP-DER (embedded) / GAP-STAPLE (OCSP-embedded) / NOT-PASSIVE (TLS-extension, policy) | LOW as source observation; HIGH as compliance verdict | Testssl checks three sources (`testssl.sh:9389`): embedded SCT extension 1.3.6.1.4.1.11129.2.4.2 in leaf DER — passively derivable, currently not emitted; OCSP-extension SCTs 1.3.6.1.4.1.11129.2.4.5 — only with a staple; TLS-extension SCTs — testssl re-probes per cipher and Node's API does not expose them. Browser CT *policy* (log count/operators by cert lifetime, SCT timestamp freshness, precert TBS signature checks) needs an external log list and rule vintage — emitting pass/fail passively is unsafe. Emit embedded-SCT count + source as observation only. |

### C. Chain and intermediates

Presented-chain facts carry a loopback-verified trap: the **legacy
detailed** chain (`getPeerCertificate(true).issuerCertificate`) appends
the trust-store root even when the server did not send it, looping
self-referentially on the root ▸probe. The **X509** chain
(`getPeerX509Certificate().issuerCertificate`) instead enumerates
exactly the presented certs (2 presented → 2 entries; 3 presented incl.
root → 3) ▸probe. Any presented-count implementation must use the X509
chain and dedupe by fingerprint; the legacy chain overcounts.

| testssl field | Verdict | FP risk | Precision note |
|---|---|---|---|
| `cert_chain_of_trust` (Mozilla/Apple/Linux/Microsoft/Java stores) | PARTIAL | HIGH if generalized | Passive emits only "this runtime store verified" — correctly scoped. The other four stores are local bundle data testssl ships; obtaining them passively would mean bundling/loading five stores, not handshake facts. |
| `cert_caIssuers` / self-signed leaf | PARTIAL | LOW | Issuer CN/O displayed in `tls-certificate`; self-signed leaf surfaces as verification-failure class → review P1 (`web-passive.mjs:29`), never as an authorized observation. Intermediate issuer/subject DNs are GAP-API (legacy `subject`/`issuer` per cert) — display value only. |
| `cert_numbers` (1); `certs_countServer` (3) | GAP-API (X509 chain length) | MEDIUM if built on legacy chain; LOW as count | See trap above. "Includes root: yes/no" is derivable from the last presented cert being self-issued, but sending the root is benign and common — never verdict it. Cross-signed/alternate presented paths also break naive issuer-linkage counting. |
| `certs_list_ordering_problem` | NOT-PASSIVE via API | HIGH | Wire order is lost by OpenSSL path building. ▸probe: a reversed leaf/intermediate presentation made the handshake fail outright (`ERR_SSL_TLS_ALERT_HANDSHAKE_FAILURE`) — indistinguishable from any other failure. Reliable detection needs raw Certificate-message parsing. TLS mode consumes testssl's result; passive must not infer it. |
| `intermediate_cert <#n>` PEM + `intermediate_cert_fingerprintSHA256` | PARTIAL | LOW | Fingerprints emitted in revocation evidence; PEMs rightly never displayed. SHA-1 fingerprints GAP-API, identifier use only. |
| `intermediate_cert_chain <#n>` (subject ← issuer text) | GAP-API | LOW | X509 chain subjects/issuers are available ▸probe; today only the earliest intermediate expiry surfaces. Factual chain display, no judgement beyond trust result. |
| `intermediate_cert_notBefore/notAfter/expiration` | PARTIAL | LOW | `notAfter` emitted as earliest-only; per-intermediate values and all `notBefore`s are GAP-API. Note the current loop stops at self-issued certs and caps at <8 (`web-passive.mjs:170`) — a presented root is excluded by design. |
| `intermediate_cert_badOCSP` (intermediate EKU contains ocspSigning) | GAP-API/DER | MEDIUM | Per-intermediate `ext_key_usage` is API-available. Factual when present, but rare and easily misread as "intermediate broken" — if emitted, word it as the exact EKU finding testssl makes. TLS mode already verdicts MEDIUM→P3. |
| Intermediate `cert_signatureAlgorithm`, key size/curve | GAP-DER / GAP-API | HIGH for SHA-1 intermediates | Same DER/API sources as leaf. Flagging SHA-1-signed intermediates false-flags widespread legitimate legacy/cross-signed hierarchies, and root self-signature alg is meaningless. Leaf-only sigalg verdict (current partial) is the safe scope; intermediate key-size (e.g. RSA-1024 intermediate) is the only defensible intermediate key verdict. |
| SNI-mandatory / default-cert divergence (`cert_trust` bracket text, `cert_commonName_wo_SNI`) | NOT-PASSIVE | HIGH | Requires a no-SNI (or wrong-SNI) second handshake. Passive wording already avoids judging it. |

### D. Revocation, stapling, and DNS-adjacent fields

| testssl field | Verdict | FP risk | Precision note |
|---|---|---|---|
| `OCSP_stapling` offered/not/error | EMITTED (receipt) | LOW | Receipt boolean + SHA-256 from the `OCSPResponse` event (`web-passive.mjs:580`). Correctly never worded as proof of non-revocation. |
| Staple *verified* good/revoked (`cert_ocspRevoked` via staple) | GAP-STAPLE — headline gap | LOW–MEDIUM if verifier is sound | The root request already sets `requestOCSP: true`; staple bytes + leaf/issuer DER are already captured into the `onCertificateEvidence` callback (`web-passive.mjs:556,584`) — but `web-audit.mjs` never passes that callback, so the bytes never leave the probe, and `verifyOcspRevocation` has no caller. Wiring requires the caller-side cryptographic verifier (module header, `web-revocation.mjs:7`; C verifier `poc/bin/verify-ocsp-offline.c` exists for the CRL path): OCSP signature by issuer/delegated responder (EKU id-kp-OCSPSigning), certID binding (serial + issuerNameHash + issuerKeyHash), `thisUpdate ≤ producedAt ≤ now < nextUpdate`. With that evidence supplied, a `good` verdict is a genuine passive fact — the only passive path to "not revoked" without third-party contact. Without the signature step, emitting good from receipt alone would be a HIGH-FP fabrication; current unverified wording is correct. |
| `cert_crlRevoked`, live `cert_ocspRevoked` (CA query) | NOT-PASSIVE | — | Requires `--phone-out` third-party queries (privacy leak, consent). Correctly degraded to unverified in web mode; TLS mode has no phone-out caller either. |
| `cert_revocation` (neither CRLDP nor OCSP URL) | PARTIAL | LOW | Passive emits leaf OCSP-advertised boolean; CRLDP presence is GAP-DER (above). The combined "no revocation info" review needs both — currently only reachable in TLS mode. |
| `pwnedkeys` | NOT-PASSIVE | — | Third-party compromised-key query; presence is used only to infer phone-out in TLS mode (`web-tls.mjs:755`). |
| `DNS_CAArecord` | NOT-PASSIVE as TLS; obtainable as DNS | MEDIUM as verdict | From hostname only (artifact: `not checked IP address scan`). Securi's web mode already emits a separate `dns-caa` DNS check — out of TLS-passive scope. Absence of CAA is not a defect (any CA may issue); observation only. `DNS_HTTPS_rrecord`/SVCB likewise DNS, not handshake. |

### E. Everything else in the artifact

| testssl field group | Verdict | Note |
|---|---|---|
| Vulnerability probes: `heartbleed, CCS, ticketbleed, opossum, secure_renego, secure_client_renego, CRIME_TLS, BREACH, SWEET32, POODLE_SSL/TLS, fallback_SCSV, FREAK, LOGJAM, DROWN(_hint), BEAST, winshock, LUCKY13, RC4 (dedicated probe), ROBOT` + STARTTLS injection in other modes | NOT-PASSIVE | Each is defined by a crafted second interaction. The negotiating-to-RC4 corner is doubly unreachable: Node never offers RC4. No passive wording may claim their absence. |
| `clientsimulation-*` (24 profiles), rating `overall_grade/final_score/*_score/rating_*` | NOT-PASSIVE (client sim); NOT a fact (rating) | Client sim needs per-profile ClientHellos. Rating is a derived grade over active results; Securi deliberately does not consume it. |
| `HSTS_*`, `HTTP_*`, banners, `Cache-Control`/security headers, `cookie_count` | HTTP-layer, not TLS-passive | Obtainable from the same connection's HTTP response and already emitted by web header checks. `HTTP_clock_skew` (Date header) is the only "time" fact available without a transcript. Not TLS-handshake facts; excluded from TLS verdicts correctly. |
| `service`, `scanTime`, `engine_problem` | meta | Scan bookkeeping only. |

## Recommendations (passive-obtainable, currently not emitted), ranked

1. **Wire staple verification (GAP-STAPLE).** Pass `onCertificateEvidence`
   from `web-audit.mjs`, run the existing OCSP verifier machinery over
   the captured staple+leaf+issuer bytes, and only then let
   `tls-revocation` leave unverified. Highest value: the only
   no-third-party path to a real revocation fact. FP LOW–MEDIUM,
   gated entirely on the signature/binding/freshness evidence the
   verifier contract already names.
2. **Must-staple from leaf DER (GAP-DER).** One extension-OID presence
   check reusing the existing DER walker; present+no-staple → review.
   FP LOW.
3. **ALPN offer + selection observation (GAP-HELLO).** Offer
   `h2,http/1.1` on the root request and emit `alpnProtocol` as
   "selected when offered". FP LOW as observation; never claim
   absence of h2. (Serving HTTP/2 content would be a further change —
   observation of selection alone is not.)
4. **Generalize the second modern handshake.** `observeSecondModernTls`
   is two ordinary verified handshakes with no weak offers; lifting
   the `[自社ドメイン]` lock (`web-passive.mjs:204`) makes
   `tls-protocols`/`tls-cipher-suites` meaningful for any URL. This
   exceeds the strict one-handshake bound — adopt explicitly as a
   two-handshake passive bound, or not at all. FP LOW.
5. **Leaf public-key parameters (GAP-API).** Emit `bits`/curve from
   legacy fields or `asymmetricKeyDetails`; RSA <2048 (and explicitly
   P-192) → review. FP MEDIUM — needs a written curve policy.
6. **CN-only upgrade (GAP-API).** CN==host ∧ SAN-miss → review P2,
   mirroring TLS mode, instead of unverified. FP LOW–MEDIUM.
7. **Validity completeness (GAP-API).** Leaf+intermediate `notBefore`,
   per-intermediate `notAfter` (not just earliest), lifespan days as
   observation. FP LOW.
8. **Revocation-info completeness (GAP-DER/API).** CRLDP presence
   (DER), OCSP URL string, caIssuers presence — observation only,
   enables the passive "no revocation info" review. FP LOW.
9. **Presented-chain display (GAP-API, X509 chain only).** Presented
   count, per-cert subject/issuer/fingerprint, includes-root flag as
   observation. FP LOW if built on the X509 chain; do not attempt
   ordering judgements from the API. FP HIGH otherwise.
10. **Embedded SCT source/count (GAP-DER).** Observation only
    ("embedded SCT extension present"), never CT-policy pass/fail.
    FP LOW as observation, HIGH as verdict.
11. **Consistency: leaf signature algorithm for all detailed modes**
    (currently publicHtml-only), incl. RSA-PSS parameter handling.
    FP LOW.

Explicitly **do not emit passively**: deprecated-protocol absence or
TLS intolerance; cipher offered sets, server-preference order, DH/
curve/sigalg offered sets; session-ticket lifetime, resumption,
early-data, client-auth, compression; QUIC/NPN; chain ordering;
multi-store trust generalization; CT-policy or EV pass/fail; lifespan
cap verdicts; root-included judgements; live revocation without a
verified staple; pwnedkeys; and every active vulnerability probe.
Each such claim from one handshake is a HIGH-FP fabrication risk —
the current code's unverified/observation wording for these is correct
and should be preserved.

## Key files

[web-passive.mjs](../poc/src/web-passive.mjs),
[web-tls-checks.mjs](../poc/src/web-tls-checks.mjs),
[web-tls.mjs](../poc/src/web-tls.mjs),
[tls-reference.mjs](../poc/src/tls-reference.mjs),
[web-revocation.mjs](../poc/src/web-revocation.mjs),
[web-audit.mjs](../poc/src/web-audit.mjs),
[TLS-GAP.md](./TLS-GAP.md),
testssl.json artifact（未追跡の参照先: `poc/out/tls-[自社ドメイン]_-20261212-184814/tool-outputs/testssl.json`）


