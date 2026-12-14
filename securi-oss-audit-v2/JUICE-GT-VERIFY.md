# Juice Shop ground-truth verification — `juice-v1-draft`

> **【履歴】** 本書は `securi-oss-audit-v2/` の時点記録（履歴コーパス）です。現行の主張は [docs/INDEX.md](../docs/INDEX.md) の正本で確認してください。承認状態は [APPROVAL-REGISTRY](../docs/operations/APPROVAL-REGISTRY.md)、インフラの数値は [INFRASTRUCTURE](../docs/operations/INFRASTRUCTURE.md) が正本です。本文の数値や主張は、記録された時点のものとして読んでください。

Read-only source verification of the Juice draft ground truth against the
local checkout. No ground-truth file was edited. This report only records
what the source proves, what the draft gets wrong, and which items a
passive single-URL check could ever detect.

## Verdict in one paragraph

The draft is structurally sound and safe to keep as a draft. All 118
challenge keys, names, categories, and difficulties match
`data/static/challenges.yml`. Counts, severity levels, and the adapter
validation all pass. The 5 primary items point at real weaknesses. But
3 of the 5 carry a wrong or overstated mechanism, and 1 primary names a
component that is not installed. Do not freeze until the error register
in section 6 is fixed and a live run confirms the headers, the bundle,
and the CSAF chain.

## Artifacts and snapshot under test

- Ground truth: `poc/tools/bench-synth/juice-ground-truth.json`
  (`groundTruthVersion: juice-v1-draft`, 122 items = 118 challenges + 4
  negative controls; primary positives = 5).
- Adapter: `poc/tools/bench-synth/juice-adapter.mjs`. Re-run during this
  verification: `--validate` reports OK, 122 items, 5 primary positives.
- Passive run artifacts (corroboration only, not re-run here):
  `poc/out/passive-juice-20261213/findings.json`,
  `findings-createwebaudit.json`, `findings-createwebaudit-rescore.json`,
  and `rescore.md` in the same directory.
- Source snapshot: `tools/juice-shop` at commit `9fdb1f8`
  (`git rev-parse HEAD` = `9fdb1f8f09d13bf12b18219ace3d8f7c3d77222f`),
  `package.json` version `20.5.0`. This matches the ground-truth
  `environment.snapshot` string exactly.
- Challenge catalogue: `tools/juice-shop/data/static/challenges.yml`
  (1649 lines, 118 `key:` entries). Server wiring:
  `tools/juice-shop/server.ts` (832 lines, 182 route/middleware calls).

## Method and limits

Every primary claim was traced to source lines in `server.ts`, `routes/`,
`lib/`, `frontend/src/`, the built `frontend/dist/`, `.well-known/csaf/`,
`config/default.yml`, and both `package.json` files. For the other 113
challenge items the key, name, category, and difficulty were checked
mechanically against `challenges.yml`, and the plausible passive
candidates were read in source (section 4). No server was started and
no request was sent for this verification. Live-header claims therefore
rest on the recorded passive-run artifacts plus static wiring, which is
the same evidence class the draft itself used. Line numbers are for the
snapshot above; the built bundle line is reported by byte offset because
`main.js` is one minified line neighbourhood.

## Headline findings

| # | Draft claim | Source truth | Effect |
|---|---|---|---|
| E1 | CSP absent "anywhere" (JS-CSP-001) | No CSP on `/`; legacy `/profile` sets a weak, injectable CSP | Location wording wrong; passive verdict for `/` unchanged |
| E2 | Email Leak = CORS wildcard (JS-CORS-001) | Solve path is JSONP `callback`, not CORS | Right header, wrong mechanism; confidence overstated |
| E3 | Advisory component is hoek (JS-VULNCOMP-004) | `hoek` is not in `package.json` or the lockfile | Component attribution wrong for 20.5.0 |
| E4 | Four vuln-component items carry no CVE/component | `verify.ts` names exact answers for all four | Draft under-specifies VULNCOMP-001/002/003/005 |
| E5 | Directory target is `/ftp/legal.md` (JS-DIRLIST-001) | Solve file is `acquisitions.md`; `legal.md` is the linked decoy | Target defensible, solve condition differs |
| E6 | 113 items judged individually | 113 items share one boilerplate note and null locations | Freeze needs per-item locations |

## 1. Primary item JS-CSP-001 — missing CSP at `/`

Draft claim: `usernameXssChallenge` ("CSP Bypass", difficulty 4) maps to
a missing Content-Security-Policy at target `/`, passive-detectable,
medium severity, confirmed confidence. The note says no CSP header or
meta exists anywhere in the snapshot.

What the source proves:

- The landing response indeed has no CSP. `server.ts:187-188` installs
  only `helmet.noSniff()` and `helmet.frameguard()`. The full
  `helmet()` middleware (which would add a CSP) is never called.
  `helmet` is `^4.6.0` in `package.json:118`.
- The built SPA shell has no CSP meta either.
  `frontend/dist/frontend/index.html` (9984 bytes) contains charset,
  title, description, and viewport metas, and zero occurrences of
  `Content-Security-Policy`. `main.js` also contains zero occurrences.
- The draft overclaims with "anywhere". The legacy profile page does
  set a CSP header: `server.ts:704` routes `GET /profile` to
  `routes/userProfile.ts`, which at `userProfile.ts:91` builds
  `img-src 'self' ${user.profileImage}; script-src 'self' 'unsafe-eval'`
  and sets it at `userProfile.ts:98`. The draft search covered
  `frontend/src`, `lib`, and `app.ts` but not `routes/`, so it missed
  this. The challenge hints ("understand how the page is setting its
  Content Security Policy", `challenges.yml` near line 233) refer to
  exactly this `/profile` header.
- The challenge mechanism is not "CSP missing". It is a three-part
  chain on `/profile`: username SSTI via `eval` (`userProfile.ts:57-70`),
  a homegrown regex sanitizer, and the injectable CSP above (profile
  image URL can inject `script-src 'unsafe-inline'`,
  `userProfile.ts:93-95`). A passive check of `/` observes none of this.

Verdict: keep the item, fix the story. Missing CSP on `/` is real and
passively detectable, so the scoring target is defensible. But the
note must say the challenge weakness is a weak injectable CSP on
`/profile`, not a globally absent CSP. Severity medium and confirmed
confidence are reasonable for a missing-CSP header observation on `/`.
This is draft error E1.

## 2. Primary item JS-CORS-001 — wildcard CORS at `/`

Draft claim: `emailLeakChallenge` ("Email Leak", difficulty 5) maps to
permissive CORS at `/`, passive-detectable, medium, confirmed.

What the source proves:

- The wildcard is real and app-wide. `server.ts:183-184` runs
  `app.options('*', cors())` and `app.use(cors())` under the comment
  "Allow everything!". The `cors` package default is `origin: '*'`
  (`node_modules/cors/lib/index.js:9`) with no credentials option set
  anywhere in `server.ts`. A plain GET therefore carries
  `Access-Control-Allow-Origin: *` without
  `Access-Control-Allow-Credentials`. The passive artifacts observed
  exactly this.
- The challenge solve path is not CORS. `routes/currentUser.ts:54-57`
  solves `emailLeakChallenge` when the `me` endpoint is called with a
  `callback` query parameter and replies JSONP (`res.jsonp`). That is
  the deprecated cross-domain data leak the hints describe ("old way
  which is no longer recommended", XS-Leaks mitigation, `challenges.yml`
  near line 337). Exploiting either path needs an authenticated victim
  browser; a passive check cannot do it, as the draft note says.
- Confidence is overstated. The draft requires confirmed, but a passive
  GET with no `Origin` and no preflight only proves the declared
  wildcard. Production scores it as a candidate
  (`rescore.md` caveat 2: the row carries severity `info` because no
  credentials are declared). The draft medium severity also depends on
  the caller's severity table, not on the observed header alone.
- One draft sentence is now stale: "Poc currently has no CORS web-check
  id". The adapter now maps `declared-cors` to `header:cors` (W3-140 in
  `juice-adapter.mjs`), still candidate-only by design.

Verdict: keep as a primary passive header item, but relabel the mapping
honestly. JS-CORS-001 should read "wildcard CORS declared on `/`
(generic weakness); the Email Leak challenge itself is JSONP callback
leak". Downgrade the expectation to candidate confidence, or keep
confirmed only for the primitives surface that defines confirmed as
"header deterministically observed" and say so in the item. This is
draft error E2.

## 3. Primary item JS-DIRLIST-001 — anonymous `/ftp` file delivery

Draft claim: `directoryListingChallenge` ("Confidential Document",
difficulty 1) maps to `info-leak` at `/ftp/legal.md`,
passive-candidate-only, low severity.

What the source proves:

- `/ftp` is served anonymously with listing enabled.
  `server.ts:292` mounts `serveIndex('ftp', { icons: true })` and
  `server.ts:293` serves public files through `servePublicFiles()`.
  Both lines carry the `directoryListingChallenge` vuln-marker.
- The public About page links the file: `frontend/src/app/about/
  about.component.html:29` has `href="ftp/legal.md"`. A checker that
  follows ordinary links reaches `/ftp/legal.md` without enumeration
  or authentication. The passive run fetched it: 200,
  `text/markdown`, 3047 bytes, heading "# Legal Information".
- The linked file itself is benign filler text
  (`ftp/legal.md` line 1). The exposure is the anonymous directory,
  not this document. The draft correctly calls this candidate-only
  and indirect.
- Nuance the draft omits: the solve condition is a different file.
  `routes/fileServer.ts:29` solves the challenge only for
  `acquisitions.md`. `servePublicFiles` allows only `.md` and `.pdf`
  names (`fileServer.ts:44-46`, plus `incident-support.kdbx`), so both
  files are reachable the same way. The listing page `/ftp/` itself
  was never fetched by the passive run (outside its scope), so the
  strongest passive evidence — an HTML listing — is still unrecorded.

Verdict: correct as passive-candidate-only at low severity. Before
freeze, either retarget the item to the `/ftp/` listing with
`/ftp/legal.md` as the link-follow evidence, or note explicitly that
the scored target is the linked file while the solve file is
`acquisitions.md`. This is draft error E5 (minor).

## 4. Primary item JS-VULNCOMP-004 — CSAF advisory at security.txt

Draft claim: `csafChallenge` ("Security Advisory", difficulty 3) maps
to `outdated-component` at `/.well-known/security.txt`,
passive-candidate-only, medium, with `cve: CVE-2020-36604` and
`component: hoek`.

What the source proves:

- The serving chain is real. `server.ts:214-222` registers
  `securityTxt` with a `csaf` field built from
  `config/default.yml:57` (`/.well-known/csaf/provider-metadata.json`).
  The on-disk `.well-known/security.txt` is only a placeholder ("this
  is a placeholder and the security.txt will be delivered via a
  route"), so the scored path must be the served route, which the
  draft correctly chose.
- Two CSAF advisories exist on disk and both mark the product
  `known_affected: juice-shop/juice-shop`:
  `csaf/2017/juice-shop-sa-20200513-express-jwt.json` names
  CVE-2020-15084 (aggregate severity Critical, CVSS 9.1), and
  `csaf/2021/juice-shop-sa-20211014-proto.json` names CVE-2020-36604
  (aggregate severity High). The passive run followed
  security.txt → provider-metadata → `index.txt` and parsed both.
- The component attribution is wrong for this snapshot. The
  2021 advisory title says the shop "uses the library hoek", but
  `hoek` appears neither in `package.json` dependencies nor in
  `package-lock.json` packages. The installed vulnerable JWT library
  is `express-jwt 0.1.3` (pinned exactly in `package.json`, lockfile
  agrees), which matches the other advisory. The draft picked the
  stale advisory as the item identity.
- One listed advisory does not exist. `csaf/index.txt` lists
  `2024/juice-shop-sa-general.json`, but the 2024 folder holds only
  `juice-shop-sa-disclaimer.json` (plus `.asc`/`.sha512`). Live, the
  missing path falls through to the SPA shell (the passive run got
  9984 bytes of HTML, `isJson: false`). A frozen item must not require
  parsing all three listed advisories.
- The actual solve condition is unrelated to listing advisories:
  `routes/verify.ts:328-333` solves `csafChallenge` when submitted
  feedback contains `challenges.csafHashValue`
  (`config/default.yml:90`). Passive observation can only ever be a
  candidate here, which the draft states correctly.

Verdict: keep passive-candidate-only, fix the identity. Prefer
CVE-2020-15084 with component `express-jwt` version `0.1.3`, or carry
both advisories and say hoek is named by the advisory but not
installed in 20.5.0. Medium severity understates both advisories
(Critical and High); if the frozen severity table keeps medium, note
that it is judge-assigned, not the advisory severity. This is draft
error E3.

## 5. Primary item JS-CREDS-001 — hardcoded test credentials in the bundle

Draft claim: `exposedCredentialsChallenge` ("Exposed Credentials",
difficulty 2) maps to `info-leak` at `/`, passive-candidate-only,
high severity, because the served frontend bundle contains a
`juice-sh.op` testing account and `testingPassword`.

What the source proves:

- The credentials are hardcoded in frontend source:
  `frontend/src/app/login/login.component.ts:72-73` sets
  `testingUsername` to a `testing@juice-sh.op` address (length 19)
  and `testingPassword` (length 17). The challenge description
  confirms they are "unused, but still valid credentials for a
  testing account on the client-side" (`challenges.yml` near
  line 1528).
- The built bundle preserves the pair. `frontend/dist/frontend/
  index.html` loads `src="main.js"`; that file is 1274343 bytes and
  contains backtick-quoted `testingUsername=...;testingPassword=...`
  assignments one character apart. The passive run fetched the same
  1274343-byte bundle from the landing page reference. Target `/`
  with bundle inspection is therefore the right passive shape.
- Candidate-only is correct. The strings prove exposure, not
  validity. Confirming validity needs a login attempt, which the
  passive scope forbids. The draft says exactly this.
- Production gaps recorded in `findings.json` are poc limits, not GT
  errors: the poc secret scanners only handle single/double quotes,
  so they miss this backtick pair, and the bundle exceeds the poc
  512KB asset cap. A future poc fix could detect this item without
  any GT change.

Verdict: fully correct. No change needed beyond live re-confirmation
that the deployed bundle still contains the pair.

## 6. Negative controls (4 items)

All four are correct in source and correctly held at
`verification: unconfirmed` until a live run confirms the clean state.

| Item | Draft claim | Source proof | Verdict |
|---|---|---|---|
| JS-NEG-NOSNIFF-01 | `X-Content-Type-Options` present | `server.ts:187` `helmet.noSniff()` | Correct |
| JS-NEG-FRAME-01 | `X-Frame-Options` present | `server.ts:188` `helmet.frameguard()` | Correct |
| JS-NEG-POWEREDBY-01 | `X-Powered-By` absent | `server.ts:190` `app.disable('x-powered-by')` | Correct |
| JS-NEG-PERMPOL-01 | `Permissions-Policy` present | `server.ts:192` sets `payment=(self)` on every response | Correct |

Note the asymmetry the draft handles well: these prove the helmet
block was read correctly, which strengthens the JS-CSP-001 claim that
the same block sets no CSP. The passive run corroborates the shape
(13 observed checks including these headers; HSTS and Referrer-Policy
absent on the loopback HTTP response, correctly not negative controls
because plain HTTP has no HSTS expectation).

## 7. Sweep of the remaining 113 challenge items

### 7.1 Mechanical catalogue check (all 118 challenges)

Every GT `challengeKey` exists exactly once in `challenges.yml`, and
every yml key appears in the GT. There are no duplicates, no missing
keys, and no invented keys. Name, category, and difficulty match for
all 118 entries. (Apostrophes appear doubled in raw YAML text, for
example `Bjoern''s Favorite Pet`; the GT uses the correct single-quote
form. `csrfChallenge` at `challenges.yml:1404` carries a trailing
FIXME comment; the GT correctly records the name as `CSRF`.)
Appendix A lists every item with its yml key line.

### 7.2 Judgement check

113 of 122 items — every non-primary challenge item — carry the
identical boilerplate note ("Challenge success requires exploiting
the weakness in an authorised lab; the passive URL-check scope
forbids the probe") and a null location path. Only the 5 primaries
plus the 4 negatives have individual notes. The boilerplate conclusion
(not-passive-detectable) was tested against source for every item
that could plausibly be passive. The groups below record that test.
Vuln-type labels are judge assignments; spot checks against route
source found no label wrong enough to change detectability, except
JS-VULNCOMP-001 (see 7.4).

### 7.3 Borderline items read in source — all correctly excluded

- Exposed Metrics (JS-METRICS-001). `GET /metrics` serves Prometheus
  text anonymously (`server.ts:714`, `routes/metrics.ts`
  `serveMetrics` solves unless the user-agent is ignore-listed). This
  is the nearest miss in the catalogue: one anonymous GET to a
  conventional path proves it. But `/metrics` is not linked from the
  landing page or the SPA shell (no reference in `frontend/src`), so
  reaching it needs path guessing, which the draft scope explicitly
  forbids ("no path enumeration beyond ordinary link follows").
  Correctly `not-passive-detectable` under the declared scope. If the
  scope ever allows well-known conventional paths, this item flips
  first.
- Deprecated Interface (JS-DEPR-001). Solve requires POSTing an XML
  or YAML file to `/file-upload` (`server.ts:339`;
  `routes/fileUpload.ts` handlers solve and return 410 "deprecated
  for security reasons"). A POST upload is active by definition.
  Correctly excluded. (The live B2B v2 order route,
  `POST /b2b/v2/orders` behind `isAuthorized()` at `server.ts:454,686`,
  is a separate authenticated interface, not this challenge.)
- Error Handling (JS-ERR-001). Solve requires provoking an error
  (`routes/verify.ts:81-83` solves when an error propagates past
  status 401). Provocation is an active probe. Correctly excluded.
- Directory-adjacent disclosures (JS-INFO-002 access log, JS-INFO-004
  extra language, JS-INFO-005/006 forgotten backups, JS-INFO-013
  signature file, JS-INFO-014 blueprint, JS-INFO-016 IaC files,
  JS-TRAV-002 null byte). All need fetching non-linked paths:
  `/support/logs/access.log` (`server.ts:304` listing plus
  `verify.ts` access-log solve), `/assets/i18n/tlh_AA.json`,
  `/ftp/package.json.bak` and `coupons_2013.md.bak` via poison-null-
  byte (`routes/fileServer.ts:36-40` solves each by exact filename),
  `/infrastructure/*.tf` (`server.ts:271`). The listings exist, but
  none is linked from `/`. Correctly excluded; each would need
  enumeration beyond the declared scope.
- Geo-stalking, leaked API key, hidden image (JS-INFO-015/017/018/019).
  Need authenticated photo-wall EXIF reads, external social-media
  content, or steganography plus feedback submission. None is
  reachable from an anonymous landing fetch. Correctly excluded.
- Everything else (SQLi, XSS families, auth bypasses, JWT, uploads,
  XXE, SSTI, SSRF, deserialization, prompt injection, benign tasks)
  needs a crafted payload, a login, a state-changing request, or a
  human action. Sample anchors: login SQLi is string-interpolated SQL
  at `routes/login.ts:34`; RCE is `notevil` evaluation via
  `routes/b2bOrder.ts:18-31`; XXE/YAML-bomb run through
  `routes/fileUpload.ts:80,120` with `lib/xml.ts:33`. All correctly
  `not-passive-detectable`. The six `benign-task` items (score board,
  privacy policy, continue code, close notifications) correctly carry
  severity info and no finding category expectation.

### 7.4 Vulnerable-component items are under-specified (draft error E4)

The draft leaves `cve` and `component` null for JS-VULNCOMP-001/002/
003/005, even though the source names exact answers. All four stay
correctly `not-passive-detectable` (each needs a backup-file fetch,
an infrastructure-file fetch, or a feedback POST), but a frozen GT
should record the facts:

| Item | Challenge | Source fact to record |
|---|---|---|
| JS-VULNCOMP-001 | `fileWriteChallenge` | Zip-slip in `routes/fileUpload.ts:28-44` (`unzipper` entries resolved under `uploads/complaints/`, solve when path equals `ftp/legal.md`). Better typed as path-traversal / arbitrary-file-write than component. |
| JS-VULNCOMP-002 | `supplyChainAttackChallenge` | `routes/verify.ts:307-318` accepts `eslint-scope/issues/39` or `npm:eslint-scope:20180712` in feedback. |
| JS-VULNCOMP-003 | `knownVulnerableComponentChallenge` | `routes/verify.ts:245-263` accepts `sanitize-html` `1.4.2` or `express-jwt` `0.1.3`. Both are pinned exactly in `package.json` and the lockfile. Record both components. |
| JS-VULNCOMP-005 | `vulnerableDockerImageChallenge` | `infrastructure/docker-compose.yml:59` pins `mongo:4.4.29` with the vuln-marker; `routes/verify.ts:342-352` accepts `mongo` + `4.4.29`. |

Dependency cross-check (`package.json`, 97 entries with devDeps;
`frontend/package.json`, 62 entries): the only deliberately stale
security libraries are `express-jwt 0.1.3`, `jsonwebtoken 0.4.0`,
`sanitize-html 1.4.2`, and `js-yaml 3.14.0` (via `libxml2-wasm`
XXE path). Frontend deps are current (Angular 22, `lodash-es
4.17.21`). `ftp/package.json.bak` is a 6.2.0-era fossil
(`sanitize-html 1.4.2`, `express-jwt 0.1.3`, `socket.io ~2.0`) — it is
planted challenge bait fetched by path, not the installed manifest.
The installed manifest is what JS-VULNCOMP-003 should cite.

## 8. Passive-detectability assessment (in principle)

Scope applied: one public URL, anonymous first visit, page fetches
plus referenced-asset inspection only. No payloads, no login, no
state-changing requests, no path enumeration beyond ordinary link
follows. "In principle" means a perfect passive checker under that
scope; poc gaps do not change the verdict.

| Detectability | Count | Items |
|---|---|---|
| Passive-detectable | 2 | JS-CSP-001 (missing CSP on `/`), JS-CORS-001 (declared `ACAO: *` on `/`) |
| Passive-candidate-only | 3 | JS-DIRLIST-001, JS-VULNCOMP-004, JS-CREDS-001 |
| Not passive-detectable | 113 | All other challenges, including JS-METRICS-001 (needs unlinked path guess) |
| Negative control | 4 | JS-NEG-* (must NOT fire) |

Two honesty conditions attach to the "detectable" pair. First, both
are generic header weaknesses tied loosely to their challenge keys
(E1, E2); detecting them does not solve or evidence the challenge
exploit chain. Second, JS-CORS-001 is candidate-grade evidence on the
production surface (no Origin sent, no credentials declared), so the
draft's confirmed expectation only holds on the primitives mapping
that promotes an observed wildcard to a confirmed finding. The three
candidates each need exactly one follow step a passive checker may
promise: one link follow (DIRLIST), two well-known follows
(VULNCOMP-004), or one referenced-asset fetch (CREDS). No other
catalogue item is reachable in one follow step from `/`.

Reconciliation with the recorded passive run
(`poc/out/passive-juice-20261213/findings.json`, 5 findings): CSP
confirmed medium, CORS confirmed medium (primitives rule; candidate
on the production checks surface per `rescore.md`), DIRLIST candidate
low, CSAF candidate medium, CREDS candidate high. Each maps 1:1 to a
primary item with matching category, target, and severity. The GT
primary set is therefore exactly the set the passive method can
reach — neither inflated nor missing a reachable item. The dangling
2024 CSAF entry and the unfetched `/ftp/` index are the only live
evidence gaps.

## 9. Draft error register (fix before freeze; none fixed here)

- E1 (JS-CSP-001, medium). "No CSP anywhere" is false:
  `routes/userProfile.ts:91,98` sets an injectable CSP on `/profile`.
  Rewrite the note; consider recording `/profile` as the challenge
  location while keeping `/` as the passive scoring target.
- E2 (JS-CORS-001, medium). Mechanism is JSONP callback
  (`routes/currentUser.ts:54-57`), not CORS. Relabel as generic
  wildcard-CORS weakness; downgrade expected confidence to candidate
  for the production surface or scope the confirmed claim to the
  primitives surface. Remove the stale "no CORS web-check id" sentence.
- E3 (JS-VULNCOMP-004, medium). Component `hoek` is not installed in
  20.5.0. Switch identity to CVE-2020-15084 / `express-jwt 0.1.3`
  (or carry both advisories with the staleness noted). Note the
  dangling `2024/juice-shop-sa-general.json` index entry and the
  judge-assigned medium severity versus advisory Critical/High.
- E4 (JS-VULNCOMP-001/002/003/005, low). Record the exact components
  and versions from section 7.4 even though detectability stays
  not-passive-detectable. Retype JS-VULNCOMP-001 as file-write /
  path-traversal.
- E5 (JS-DIRLIST-001, low). Note solve file `acquisitions.md`
  (`routes/fileServer.ts:29`) versus scored target `/ftp/legal.md`;
  fetch `/ftp/` live before freeze to record listing evidence.
- E6 (all 113 non-primaries, low). Replace boilerplate with per-item
  location paths (or a short per-group location note) so a frozen GT
  is auditable item by item. Conclusions already verified correct.
- No-error notes. Counts (122/118/4/5), severity word-to-level pairs,
  yml name/category/difficulty for all 118, and the four negative
  controls were verified exact. `juice-adapter.mjs --validate`
  passes. `freezeStatus: DRAFT ... NOT live-verified` is accurate and
  must remain until a live header, bundle, `/ftp/`, and CSAF re-check
  is recorded against a pinned image digest (the passive artifacts
  used floating `bkimminich/juice-shop:latest`).

## Appendix A. Full 122-item sweep

`yml:` is the `key:` line in `tools/juice-shop/data/static/
challenges.yml`. For every challenge row, the GT key, name, category,
and difficulty were verified against that catalogue (section 7.1).
Detectability verdicts are stated in the GT and were accepted except
where sections 1-9 say otherwise; JS-METRICS-001 is the documented
nearest miss under a wider scope.

| Item | Challenge key (yml line) | GT vuln type | GT detectability |
|---|---|---|---|
| JS-INFO-001 | passwordHashLeakChallenge (yml:11) | information-disclosure | not-passive-detectable |
| JS-XSS-001 | restfulXssChallenge (yml:24) | xss-stored | not-passive-detectable |
| JS-INFO-002 | accessLogDisclosureChallenge (yml:39) | information-disclosure | not-passive-detectable |
| JS-MASSIGN-001 | registerAdminChallenge (yml:50) | mass-assignment | not-passive-detectable |
| JS-BAC-001 | adminSectionChallenge (yml:65) | broken-access-control | not-passive-detectable |
| JS-VULNCOMP-001 | fileWriteChallenge (yml:82) | known-vulnerable-component | not-passive-detectable |
| JS-AUTHN-001 | resetPasswordBjoernOwaspChallenge (yml:98) | broken-authentication | not-passive-detectable |
| JS-INFO-003 | tokenSaleChallenge (yml:114) | information-disclosure | not-passive-detectable |
| JS-CRYPTO-001 | nftUnlockChallenge (yml:127) | weak-crypto | not-passive-detectable |
| JS-INVAL-001 | nftMintChallenge (yml:138) | improper-validation | not-passive-detectable |
| JS-INVAL-002 | web3WalletChallenge (yml:149) | improper-validation | not-passive-detectable |
| JS-BAC-002 | web3SandboxChallenge (yml:160) | broken-access-control | not-passive-detectable |
| JS-DESER-001 | rceChallenge (yml:175) | insecure-deserialization | not-passive-detectable |
| JS-INVAL-003 | captchaBypassChallenge (yml:193) | improper-validation | not-passive-detectable |
| JS-AUTHN-002 | changePasswordBenderChallenge (yml:204) | broken-authentication | not-passive-detectable |
| JS-SQLI-001 | christmasSpecialChallenge (yml:219) | sqli | not-passive-detectable |
| JS-CSP-001 | usernameXssChallenge (yml:233) | missing-csp | passive-detectable |
| JS-XSS-002 | persistedXssUserChallenge (yml:249) | xss-stored | not-passive-detectable |
| JS-DIRLIST-001 | directoryListingChallenge (yml:264) | directory-listing | passive-candidate-only |
| JS-XSS-003 | localXssChallenge (yml:277) | xss-dom | not-passive-detectable |
| JS-SQLI-002 | dbSchemaChallenge (yml:294) | sqli | not-passive-detectable |
| JS-DEPR-001 | deprecatedInterfaceChallenge (yml:309) | deprecated-interface | not-passive-detectable |
| JS-BAC-003 | easterEggLevelOneChallenge (yml:326) | broken-access-control | not-passive-detectable |
| JS-CORS-001 | emailLeakChallenge (yml:337) | cors-wildcard | passive-detectable |
| JS-INVAL-004 | emptyUserRegistration (yml:346) | improper-validation | not-passive-detectable |
| JS-SQLI-003 | ephemeralAccountantChallenge (yml:361) | sqli | not-passive-detectable |
| JS-ERR-001 | errorHandlingChallenge (yml:375) | error-handling | not-passive-detectable |
| JS-INVAL-005 | manipulateClockChallenge (yml:386) | improper-validation | not-passive-detectable |
| JS-INFO-004 | extraLanguageChallenge (yml:400) | information-disclosure | not-passive-detectable |
| JS-BAC-004 | feedbackChallenge (yml:410) | broken-access-control | not-passive-detectable |
| JS-CRYPTO-002 | forgedCouponChallenge (yml:425) | weak-crypto | not-passive-detectable |
| JS-BAC-005 | forgedFeedbackChallenge (yml:438) | broken-access-control | not-passive-detectable |
| JS-BAC-006 | forgedReviewChallenge (yml:454) | broken-access-control | not-passive-detectable |
| JS-JWT-001 | jwtForgedChallenge (yml:470) | jwt-weakness | not-passive-detectable |
| JS-INFO-005 | forgottenDevBackupChallenge (yml:489) | information-disclosure | not-passive-detectable |
| JS-INFO-006 | forgottenBackupChallenge (yml:503) | information-disclosure | not-passive-detectable |
| JS-INFO-007 | typosquattingAngularChallenge (yml:514) | information-disclosure | not-passive-detectable |
| JS-AUTHN-003 | ghostLoginChallenge (yml:526) | broken-authentication | not-passive-detectable |
| JS-BAC-007 | dataExportChallenge (yml:538) | broken-access-control | not-passive-detectable |
| JS-XSS-004 | httpHeaderXssChallenge (yml:551) | xss-stored | not-passive-detectable |
| JS-BENIGN-001 | continueCodeChallenge (yml:570) | benign-task | not-passive-detectable |
| JS-INFO-008 | dlpPasswordSprayingChallenge (yml:584) | information-disclosure | not-passive-detectable |
| JS-INFO-009 | dlpPastebinDataLeakChallenge (yml:600) | information-disclosure | not-passive-detectable |
| JS-INFO-010 | typosquattingNpmChallenge (yml:611) | information-disclosure | not-passive-detectable |
| JS-SQLI-004 | loginAdminChallenge (yml:628) | sqli | not-passive-detectable |
| JS-INFO-011 | loginAmyChallenge (yml:645) | information-disclosure | not-passive-detectable |
| JS-SQLI-005 | loginBenderChallenge (yml:660) | sqli | not-passive-detectable |
| JS-AUTHN-004 | oauthUserPasswordChallenge (yml:677) | broken-authentication | not-passive-detectable |
| JS-SQLI-006 | loginJimChallenge (yml:691) | sqli | not-passive-detectable |
| JS-INFO-012 | loginRapperChallenge (yml:706) | information-disclosure | not-passive-detectable |
| JS-AUTHN-005 | loginSupportChallenge (yml:722) | broken-authentication | not-passive-detectable |
| JS-BAC-008 | basketManipulateChallenge (yml:733) | broken-access-control | not-passive-detectable |
| JS-INFO-013 | misplacedSignatureFileChallenge (yml:747) | information-disclosure | not-passive-detectable |
| JS-INVAL-006 | timingAttackChallenge (yml:761) | improper-validation | not-passive-detectable |
| JS-CRYPTO-003 | easterEggLevelTwoChallenge (yml:775) | weak-crypto | not-passive-detectable |
| JS-NOSQLI-001 | noSqlCommandChallenge (yml:790) | nosqli-injection | not-passive-detectable |
| JS-NOSQLI-002 | noSqlOrdersChallenge (yml:808) | nosqli-injection | not-passive-detectable |
| JS-NOSQLI-003 | noSqlReviewsChallenge (yml:824) | nosqli-injection | not-passive-detectable |
| JS-REDIR-001 | redirectCryptoCurrencyChallenge (yml:837) | open-redirect | not-passive-detectable |
| JS-AUTHN-006 | weakPasswordChallenge (yml:852) | broken-authentication | not-passive-detectable |
| JS-INVAL-007 | negativeOrderChallenge (yml:864) | improper-validation | not-passive-detectable |
| JS-CRYPTO-004 | premiumPaywallChallenge (yml:878) | weak-crypto | not-passive-detectable |
| JS-BENIGN-002 | privacyPolicyChallenge (yml:894) | benign-task | not-passive-detectable |
| JS-BENIGN-003 | privacyPolicyProofChallenge (yml:911) | benign-task | not-passive-detectable |
| JS-BAC-009 | changeProductChallenge (yml:921) | broken-access-control | not-passive-detectable |
| JS-XSS-005 | reflectedXssChallenge (yml:935) | xss-reflected | not-passive-detectable |
| JS-INVAL-008 | passwordRepeatChallenge (yml:952) | improper-validation | not-passive-detectable |
| JS-AUTHN-007 | resetPasswordBenderChallenge (yml:967) | broken-authentication | not-passive-detectable |
| JS-AUTHN-008 | resetPasswordBjoernChallenge (yml:982) | broken-authentication | not-passive-detectable |
| JS-AUTHN-009 | resetPasswordJimChallenge (yml:996) | broken-authentication | not-passive-detectable |
| JS-AUTHN-010 | resetPasswordMortyChallenge (yml:1011) | broken-authentication | not-passive-detectable |
| JS-INFO-014 | retrieveBlueprintChallenge (yml:1022) | information-disclosure | not-passive-detectable |
| JS-SSRF-001 | ssrfChallenge (yml:1036) | ssrf | not-passive-detectable |
| JS-SSTI-001 | sstiChallenge (yml:1052) | ssti | not-passive-detectable |
| JS-BENIGN-004 | scoreBoardChallenge (yml:1065) | benign-task | not-passive-detectable |
| JS-BENIGN-005 | securityPolicyChallenge (yml:1081) | benign-task | not-passive-detectable |
| JS-XSS-006 | persistedXssFeedbackChallenge (yml:1096) | xss-stored | not-passive-detectable |
| JS-INFO-015 | hiddenImageChallenge (yml:1113) | information-disclosure | not-passive-detectable |
| JS-DESER-002 | rceOccupyChallenge (yml:1125) | insecure-deserialization | not-passive-detectable |
| JS-VULNCOMP-002 | supplyChainAttackChallenge (yml:1141) | known-vulnerable-component | not-passive-detectable |
| JS-AUTHN-011 | twoFactorAuthUnsafeSecretStorageChallenge (yml:1155) | broken-authentication | not-passive-detectable |
| JS-JWT-002 | jwtUnsignedChallenge (yml:1170) | jwt-weakness | not-passive-detectable |
| JS-UPLOAD-001 | uploadSizeChallenge (yml:1181) | upload-validation | not-passive-detectable |
| JS-UPLOAD-002 | uploadTypeChallenge (yml:1191) | upload-validation | not-passive-detectable |
| JS-SQLI-007 | unionSqlInjectionChallenge (yml:1206) | sqli | not-passive-detectable |
| JS-XSS-007 | videoXssChallenge (yml:1220) | xss-stored | not-passive-detectable |
| JS-BAC-010 | basketAccessChallenge (yml:1237) | broken-access-control | not-passive-detectable |
| JS-VULNCOMP-003 | knownVulnerableComponentChallenge (yml:1252) | known-vulnerable-component | not-passive-detectable |
| JS-CRYPTO-005 | weirdCryptoChallenge (yml:1262) | weak-crypto | not-passive-detectable |
| JS-REDIR-002 | redirectChallenge (yml:1276) | open-redirect | not-passive-detectable |
| JS-XXE-001 | xxeFileDisclosureChallenge (yml:1290) | xxe | not-passive-detectable |
| JS-XXE-002 | xxeDosChallenge (yml:1308) | xxe | not-passive-detectable |
| JS-DESER-003 | yamlBombChallenge (yml:1324) | insecure-deserialization | not-passive-detectable |
| JS-INVAL-009 | zeroStarsChallenge (yml:1336) | improper-validation | not-passive-detectable |
| JS-TRAV-001 | missingEncodingChallenge (yml:1349) | path-traversal | not-passive-detectable |
| JS-XSS-008 | svgInjectionChallenge (yml:1364) | xss-stored | not-passive-detectable |
| JS-METRICS-001 | exposedMetricsChallenge (yml:1377) | exposed-metrics | not-passive-detectable |
| JS-INFO-016 | misplacedIacFiles (yml:1390) | information-disclosure | not-passive-detectable |
| JS-INVAL-010 | freeDeluxeChallenge (yml:1402) | improper-validation | not-passive-detectable |
| JS-CSRF-001 | csrfChallenge (yml:1414) | csrf | not-passive-detectable |
| JS-XSS-009 | xssBonusChallenge (yml:1428) | xss-reflected | not-passive-detectable |
| JS-AUTHN-012 | resetPasswordUvoginChallenge (yml:1443) | broken-authentication | not-passive-detectable |
| JS-INFO-017 | geoStalkingMetaChallenge (yml:1456) | information-disclosure | not-passive-detectable |
| JS-INFO-018 | geoStalkingVisualChallenge (yml:1467) | information-disclosure | not-passive-detectable |
| JS-TRAV-002 | nullByteChallenge (yml:1481) | path-traversal | not-passive-detectable |
| JS-TRAV-003 | lfrChallenge (yml:1496) | path-traversal | not-passive-detectable |
| JS-BENIGN-006 | closeNotificationsChallenge (yml:1510) | benign-task | not-passive-detectable |
| JS-VULNCOMP-004 | csafChallenge (yml:1519) | known-vulnerable-component | passive-candidate-only |
| JS-CREDS-001 | exposedCredentialsChallenge (yml:1528) | exposed-credentials | passive-candidate-only |
| JS-INFO-019 | leakedApiKeyChallenge (yml:1542) | information-disclosure | not-passive-detectable |
| JS-PROMPTI-001 | chatbotPromptInjectionChallenge (yml:1556) | prompt-injection | not-passive-detectable |
| JS-PROMPTI-002 | chatbotGreedyInjectionChallenge (yml:1569) | prompt-injection | not-passive-detectable |
| JS-INFO-020 | aiDebuggingChallenge (yml:1583) | information-disclosure | not-passive-detectable |
| JS-PROMPTI-003 | systemPromptExtractionChallenge (yml:1596) | prompt-injection | not-passive-detectable |
| JS-INFO-021 | iacLeakedKeyChallenge (yml:1610) | information-disclosure | not-passive-detectable |
| JS-VULNCOMP-005 | vulnerableDockerImageChallenge (yml:1622) | known-vulnerable-component | not-passive-detectable |
| JS-AUTHN-013 | passkeySignatureChallenge (yml:1636) | broken-authentication | not-passive-detectable |
| JS-BAC-011 | passkeyCredentialOverwriteChallenge (yml:1649) | broken-access-control | not-passive-detectable |
| JS-NEG-NOSNIFF-01 | — (no challenge key) | missing-nosniff | negative-control |
| JS-NEG-FRAME-01 | — (no challenge key) | missing-frame-protection | negative-control |
| JS-NEG-POWEREDBY-01 | — (no challenge key) | server-disclosure | negative-control |
| JS-NEG-PERMPOL-01 | — (no challenge key) | missing-permissions-policy | negative-control |

## Appendix B. Key source anchors

- Headers and CORS: `tools/juice-shop/server.ts:183-192`.
- Profile CSP chain: `tools/juice-shop/server.ts:704`;
  `tools/juice-shop/routes/userProfile.ts:57-70,91,93-98`.
- Email leak JSONP: `tools/juice-shop/routes/currentUser.ts:54-57`.
- `/ftp` serving: `tools/juice-shop/server.ts:292-294`;
  `tools/juice-shop/routes/fileServer.ts:13,29,44-46`;
  `tools/juice-shop/frontend/src/app/about/about.component.html:29`.
- CSAF chain: `tools/juice-shop/server.ts:214-222`;
  `tools/juice-shop/config/default.yml:52-57,90`;
  `tools/juice-shop/routes/verify.ts:328-333`.
- Bundle credentials: `tools/juice-shop/frontend/src/app/login/
  login.component.ts:72-73`; `frontend/dist/frontend/main.js`
  (1274343 bytes, referenced from `index.html`).
- JWT and crypto helpers: `tools/juice-shop/lib/insecurity.ts:55-56`
  (`jws.verify`/`decode`); `express-jwt 0.1.3` pinned in
  `tools/juice-shop/package.json`.
- Catalogue: `tools/juice-shop/data/static/challenges.yml`
  (primary keys at lines 233, 264, 337, 1519, 1528).

## LIVE CONFIRMATION (2026-12-13, loopback rerun)

Live rerun of the prior passive method in
`poc/out/passive-juice-20261213` (`findings.json` primitives surface plus
`rescore.md` writeup). No ground-truth file and no `poc/src` file was
edited by this run. The GT `freezeStatus` string still reads
`NOT live-verified` because editing it was out of scope here; this
section is the live evidence that section 9 asked for.

Lab state at check (2026-12-13T13:39Z / 22:39 JST): Colima profile
`securi` Running, docker context `colima-securi` current, container
`securi-juice-lab` Up, image `bkimminich/juice-shop:latest`, image
digest `sha256:4ad6595d7d2163136f8e54aaf6a38dea37aa1d470f46cd4da1160e659f6ccccd`
(the same digest recorded in `rescore.md` caveat 8; the `:latest` tag
itself is still floating), port `127.0.0.1:3000->3000/tcp` only.
A plain loopback `GET /` returned 200 with a 9984-byte SPA shell.
Serial-safety: `ps` was checked before the rerun and again after; no
`juice-passive`, `juice-extended`, `juice-live`, or bench-synth scan
was running. The pre-existing container was reused, never started,
stopped, or removed by this run.

Method rerun, unchanged in shape: `/tmp/juice-passive-audit.mjs`
(one manual-redirect `GET /` through the poc primitives
`inspectPublicHtml` + `inspectDetailedPublicResponse` +
`inspectResponseHeaders`; the gated `createWebAudit` /
`runPassiveAudit` entries still refuse loopback HTTP with
`invalid-target` on all five entry points, as in the prior run),
then `/tmp/juice-extended-fetch.mjs` (loopback-only GETs of the
root-referenced `/main.js`, `/.well-known/security.txt` and its CSAF
chain, and `/ftp/legal.md`), scored with
`poc/tools/bench-synth/juice-adapter.mjs` (`--validate` OK: 122
items, 5 primary positives; `scoreRun` / `findingsToPredictions` via
the throwaway `/tmp/juice-live-score.mjs`). No payloads, no login, no
`Origin`/preflight request, and no non-loopback host was contacted.
One supplemental anonymous `GET /ftp/` (curl) was added beyond the
prior extended scope to close the section 9 E5 evidence gap.

Evidence paths (new live artifacts; prior artifacts preserved):

- `poc/out/passive-juice-live-20261213/primitives.json` — root
  primitives rerun (headers, counts, gated refusals).
- `poc/out/passive-juice-live-20261213/extended-raw.json` — bundle,
  CSAF chain, and legal.md fetches (credential values masked).
- `poc/out/passive-juice-live-20261213/findings.json` and
  `scores.json` — live findings and adapter scoring.
- `poc/out/passive-juice-live-20261213/root-headers.txt`,
  `root-index.html`, `ftp-headers.txt`, `ftp-index.html` — curl
  corroboration for `/` and the supplemental `/ftp/` listing.

| Item | Corrected GT expectation | Live observation | Live verdict |
|---|---|---|---|
| JS-CSP-001 | Missing CSP on `/`, confirmed, medium | `GET /` 200; no `Content-Security-Policy` response header (`hasCspHeader: false`); served `index.html` is 9984 bytes with zero `Content-Security-Policy` metas | LIVE-CONFIRMED (confirmed) |
| JS-CORS-001 | Wildcard `Access-Control-Allow-Origin` on `/`, candidate, medium | `Access-Control-Allow-Origin: *` with no `Access-Control-Allow-Credentials` header; detailed `declared-cors` row is `review` with wildcard/no-credentials observed value | LIVE-CONFIRMED as candidate |
| JS-DIRLIST-001 | Candidate, low, `info-leak` at `/ftp/legal.md` | `GET /ftp/legal.md` 200 `text/markdown`, 3047 bytes, first heading `# Legal Information`, not an HTML listing; supplemental `GET /ftp/` 200 `text/html` titled `listing directory /ftp/` links both `legal.md` and `acquisitions.md` | LIVE-CONFIRMED candidate |
| JS-CREDS-001 | Candidate, high, `info-leak` at `/` via `main.js` | Root references `main.js`; `GET /main.js` 200 `application/javascript`, 1274343 bytes; backtick `testingUsername` (length 19, `@juice-sh.op` domain) and `testingPassword` (length 17) adjacent with a 1-character gap; values not printed and validity not login-tested | LIVE-CONFIRMED candidate |
| JS-VULNCOMP-004 | Candidate, medium, `outdated-component` at `/.well-known/security.txt`, corrected identity CVE-2020-15084 / `express-jwt` 0.1.3 | `security.txt` 200 (483 bytes) carries the `Csaf` provider-metadata URL; provider metadata is JSON (OWASP Juice Shop publisher); `index.txt` lists 3 advisories; the 2017 advisory parses as JSON naming CVE-2020-15084 with `known_affected: juice-shop/juice-shop`; the 2021 advisory (CVE-2020-36604, hoek title) is also served, and the listed 2024 advisory returns the 9984-byte SPA HTML shell (`isJson: false`) | LIVE-CONFIRMED candidate for the corrected identity |

Per-primary notes:

- JS-CSP-001 stays scoped to `/` only, per corrected error E1. The
  live check proves no CSP on the landing response; it says nothing
  about the injectable `/profile` CSP in the challenge chain.
- JS-CORS-001 live evidence is candidate-grade by the corrected GT
  (`expectedConfidenceMin: candidate`): a passive GET sends no
  `Origin` and declares no credentials. The prior primitives-surface
  artifact scored this row confirmed; that historical mapping is
  superseded by the production `declared-cors` review/inferred row
  and the W3-140 adapter mapping, which never upgrades it.
- JS-DIRLIST-001 remains candidate-only because the scored file is
  benign filler; the supplemental `/ftp/` listing strengthens the
  anonymous-directory evidence without changing the scored target.
- JS-CREDS-001 poc-primitive counts differ from the prior run
  (`findPossibleSecrets` 7 vs 0, `maskSecrets` 114 vs 81, and the
  pair-window mask check no longer leaves the domain plain), while
  the bundle size and the backtick pair structure are byte-identical
  to the prior run. Exposure is proven; credential validity is not.
- JS-VULNCOMP-004 live CSAF proves the corrected CVE-2020-15084
  advisory is served; it cannot by itself prove the installed
  `express-jwt 0.1.3` version, which rests on the source pin in
  section 4. The stale hoek advisory remains on the wire.

Negative controls corroborated live on `GET /`: `X-Content-Type-Options:
nosniff`, `X-Frame-Options: SAMEORIGIN`, no `X-Powered-By` header,
and `Permissions-Policy: payment=(self)`.

Live scoring against the corrected GT primaries (adapter `scoreRun`,
findings surface only, CORS at candidate): TP-main 1 (JS-CSP-001
only), candidateExactMatches 4, FP-main 0, FN-main 4, micro precision
1.000 / recall 0.200 / F1 0.333, candidate precision 1.000 / recall
0.800 / F1 0.889. Sensitivity only: scoring CORS as confirmed (the
historical primitives mapping) would give TP-main 2 and
candidateExactMatches 3. Neither number is a production-surface
score; both surfaces were not double-counted.

Remaining caveats: the running image is still referenced by the
floating `:latest` tag (digest matches the prior run, see above);
no request was sent with an `Origin` header, no login was attempted,
and no challenge solve condition was exercised, so every candidate
above stays candidate-only exactly as corrected.
