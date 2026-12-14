# Vuln-data freshness audit — local catalogs

- Date: 2026-12-13 23:34 JST (audit instant; ages below are computed at this instant).
- Scope: read-only. No external queries or downloads were made. File mtimes are
  local checkout/write times and are reported separately from internal dates,
  because the two differ for staged projections.
- Method: for each source, compare (a) file mtime, (b) the internal
  generated/published/catalog date it carries, (c) the freshness constant and
  branch in code, (d) the stale/missing branch and its existing test, and
  (e) the refresh path.

## Verdict summary

At the audit instant every dated production catalog is 1–3 days old
internally, well inside both the 30-day audit threshold and the code's
45-day limit. **No source is stale-more-than-30-days today, so no immediate
refresh approval item is triggered.** The 45-day code expiries cluster on
2027-01-25/26, so refresh approval will be needed before then (see
"Refresh approval items" at the end). Two structural gaps are not about age:
the generic freshness module is unused, and the curated product-advisory
snapshot has no copy under `poc/data/` (it exists only as an ephemeral
`poc/out/` file), so the product check is absent unless an operator sets
its env vars.

| Source | Internal date | Age at audit | Code limit | Verdict |
|---|---|---|---|---|
| CISA KEV raw | `dateReleased` 2026-12-11T20:18:40Z | 1.8 d | 45 d from `catalogVersion` | FRESH |
| CISA KEV projection | `catalogVersion` 2026.12.11 | 2.6 d | 45 d, 1 d skew | FRESH |
| endoflife.date projection | `generatedAt` 2026-12-12T11:55:18Z | 1.1 d | 45 d per product | FRESH |
| Retire.js projection (v6) | `publishedAt` 2026-12-11T13:17:20Z | 2.1 d | 45 d (`age >= 0`) | FRESH |
| Retire.js offline engine (v5) | none in file; SHA pin only | unverifiable by date | none (SHA pin) | INTEGRITY-ONLY |
| Retire cache `poc/cache/retire/` | epoch ms in `index.json` = 2026-12-12 | 1.2 d | upstream retire.js default cache (not Securi code) | FRESH (lab cache only) |
| Product advisories (curated) | `reviewedAt` 2026-12-12T16:04:17Z (`poc/out/` copy only) | 0.9 d | 45 d | FRESH but NOT IN `poc/data/` |
| OSV offline matcher (lab) | no local catalog file | n/a | none; caller supplies records | NO LOCAL CATALOG |
| testssl.sh tool + `etc/` data | `VERSION="3.3dev"`, no release date in tree | mtime only (2026-12-12) | none for binary/data; 7 d for scan results | UNVERIFIABLE DATE |
| Trivy DB (lab, `~/.cache/trivy/db`) | `metadata.json` `UpdatedAt` 2026-12-13T07:11Z | 0.7 d (file mtime); `NextUpdate` 2026-12-14 | 7 d by file mtime | FRESH |
| Generic `web-data-freshness` | n/a (library, no catalog) | n/a | caller-supplied thresholds | UNUSED |

## 1. CISA KEV

Files:

- `poc/data/kev/known_exploited_vulnerabilities.json` (1,937,523 bytes,
  1826 entries). mtime 2026-12-12 19:10 JST. Internal: `catalogVersion`
  `2026.12.11`, `dateReleased` `2026-12-11T20:18:40.5654Z`, `count` 1826.
  Matching provenance in `poc/data/kev/SOURCE.json` (`retrievedOn`
  2026-12-12, SHA-256 `efe803f6…c22`, byte count and count all agree with
  the file; verified live by recomputation in this audit's predecessor
  `KEV-EOL.md`).
- `poc/data/kev-projection.json` (30,515 bytes): `{catalogVersion,
  sha256, ids[1826]}` only. mtime 2026-12-13 20:49 JST (staging copy time,
  not a generation date — this file carries no date field of its own, so
  freshness is judged from `catalogVersion`, never from mtime).

Freshness logic:

- Single source of the limit: `MAX_DATA_AGE_DAYS = 45` at
  `poc/src/web-advisories.mts:380` (mirrored in the runtime `.mjs`).
- `isKevCatalogFresh()` at `poc/src/web-advisories.mts:1447-1453`: parses
  `YYYY.MM.DD`, rejects non-existent dates (e.g. `2026.02.31`), allows
  `-1 day` of future clock skew, requires `age <= maxAgeDays`.
- `poc/src/kev.mts:97` re-exports it as `KEV_MAX_AGE_DAYS`;
  `kevCatalogStatus()` at `poc/src/kev.mts:201-212` returns
  `{fresh:false, reason}` when stale/missing.

Behaviour when stale or missing (never "not listed"):

- Stale: `inspectKev` at `poc/src/web-advisories.mts:1473-1475` returns
  `status:'unconfirmed'`, `observedValue:'未照合'`.
- Missing catalog (`undefined`): same file `:1464-1466`,
  `'unconfirmed'` / `'未照合'` ("catalog not configured").
- Invalid shape: `:1467-1470`, also `'unconfirmed'` / `'未照合'`;
  `prepareKevCatalog` itself stays fail-closed (throws) but inspection
  fails soft to unconfirmed.
- UNKNOWN conversion: internal `unconfirmed` maps to spec status
  `UNKNOWN` via the default branch of `specStatusOf()` at
  `poc/src/web-score.mjs:690-700`.
- Tests: `poc/test/web-kev.test.mjs:103-112` (boundary: `2026.10.28`
  fresh, `2026.10.27` stale, future+1d fresh, future+2d stale, impossible
  date rejected); `:76-86` (absent catalog / no candidates / zero listed
  all `unconfirmed`); `:142-156` (`kevCatalogStatus` stale `fresh:false`);
  `poc/test/web-advisories-correlation.test.mjs:155-164` (stale, future
  and impossible versions all `unconfirmed`/`未照合`, edge date `review`).

Expiry from the current snapshot: 2027-01-25 (catalog date + 45 d;
`SOURCE.json:19` states the same date, counting 45 days from
`catalogVersion` with 1 day skew tolerance).

## 2. endoflife.date (EOL / lifecycle)

Files:

- `poc/data/eol/projection.json` (3,737 bytes, mtime 2026-12-12 21:23 JST)
  and `poc/data/eol-projection.json` (2,388 bytes, mtime 2026-12-13
  20:49 JST). The two parse to **identical** data in this audit (raw bytes
  differ only by formatting): three products — jquery, vue, bootstrap —
  each `{product, generatedAt: "2026-12-12T11:55:18.000Z", digest,
  releases[]}`. Raw API responses were **not kept**
  (`poc/data/eol/SOURCE.json:10-11`), so the recorded digests cannot be
  recomputed from originals; `retrievedOn` there is inferred from mtime
  and `generatedAt`, with no retrieval record.

Freshness logic:

- Reuses the same `MAX_DATA_AGE_DAYS` (45) imported at
  `poc/src/web-eol.mts:31-35`.
- Age gate at `poc/src/web-eol.mts:238-243`: `age = now - generatedAt`;
  requires `0 <= age <= 45 * DAY`, otherwise the component is pushed to
  `missing` as "no support info within 45 days (unconfirmed)".
- `prepareLifecycle()` at `poc/src/web-eol.mts:131-157` validates shape
  (product allow-list, parseable `generatedAt`, SHA-256 digest, unique
  cycles) but does not itself enforce age — age is enforced per-component
  in `inspectLifecycle()`, and at release-staging time by `stage-engine`
  (below). A snapshot that is parseable but stale therefore starts up
  fine and degrades per-component to unverified.

Behaviour when stale or missing:

- Stale/missing per product: component counted as missing; overall
  status `unverified` unless every entry matched
  (`poc/src/web-eol.mts:263-264`). Evidence text names the 45-day limit.
- No snapshot at all (`snapshots` undefined/empty): every lifecycle
  entry is missing → `unverified`, observed value
  "no version or no data within 45 days" (`poc/src/web-eol.mts:264`),
  which `specStatusOf` maps to `UNKNOWN`.
- Test: `poc/test/web-eol.test.mjs:22-25` ("missing, stale, unmatched
  and prerelease versions stay unverified"; stale case uses
  2027-02-12 against a 2026-12-12 snapshot).

Expiry: 2027-01-26T11:55:18Z (`SOURCE.json:32` agrees).

## 3. Retire.js

Three distinct things use the Retire name; only the first is freshness-gated.

### 3a. CVE-only projection (production web audit) — freshness-gated

File: `poc/data/retire-projection.json` (89,464 bytes, mtime
2026-12-13 20:49 JST). Internal: `format:"retire-v2"`,
`publishedAt:"2026-12-11T13:17:20.000Z"`, `source` = upstream
`jsrepository-v6.json` at commit `432538543ac16b1ab3c1d22f89a103d50624a130`,
`digest` `e7a2a7d0…119a` (matches the vendored
`retire.js/repository/jsrepository-v6.json` SHA-256 recomputed in this
audit), 78 components, CVE identifiers only (GHSA/unidentified dropped:
`dropped:{unidentified:84, ghsaOnly:87, invalidRange:0}`). There is no
Retire `SOURCE.json`; provenance lives only inside this projection.

Freshness logic: `isFresh()` at `poc/src/web-advisories.mts:1297-1302`
requires `0 <= age <= MAX_AGE_MS` (45 d); `evaluateAdvisories()` at
`:1327-1331` returns `status:'unverified'`, observed `未照合`, with source
and `publishedAt` still shown for provenance.

Behaviour when stale/missing/invalid:

- Stale or future-dated: `unverified` / `未照合` (→ `UNKNOWN`).
- Missing (`advisories` undefined): `retireIndex` yields null →
  `unverified` / `未照合` (`poc/src/web-advisories.mts:1332-1340`).
- Structurally invalid: same `unverified`/`未照合` downstream, while
  `prepareRetireCatalog` throws at startup (fail-closed config).
- Tests: `poc/test/web-advisories-correlation.test.mjs:110-114`
  (46-days-after-published → `unverified` with freshness evidence;
  1-day-before-published → `unverified`); invalid-shape sweep at
  `:174-218` (all → CVE `unverified`, KEV `unconfirmed`).
- **Legacy exception (gap):** a projection without `publishedAt` keeps
  pre-freshness behaviour forever (`isFresh` returns `legacy=true` when
  `publishedAt === undefined`, `:1298-1299`). The test at
  `web-advisories-correlation.test.mjs` asserts a legacy projection
  evaluated at 2030-01-01 still returns `review`. The current
  `retire-projection.json` is dated, so this does not affect it, but any
  future undated projection would silently never expire.
  `stage-engine` closes this at release time (see §7): it requires a
  dated projection.

Expiry: 2027-01-25T13:17:20Z.

### 3b. Offline engine repository (v5) — integrity-pinned, no date gate

`poc/bin/engine-retire.mjs:18-23` pins `jsrepository-v5.json` by commit
`432538543ac16b1ab3c1d22f89a103d50624a130` and SHA-256
`d715ddfe…cd2` (recomputed match in this audit), plus retire CLI 6.1.2
pins. The v5 file carries no date, and `runRetireOffline()` (`:103-114`)
checks only digests — there is **no freshness branch**. Staleness is
therefore impossible to detect from the file; an upstream update is
detected only because the SHA-256 diverges and startup throws. The same
commit currently backs both the v5 engine file and the v6 projection,
but the two files diverge in format (v5 `vulnerabilities[].below` vs
v6 projected `rules[]`), so an upstream refresh must update both pins
and re-project. `poc/cache/retire/{index.json,1797065500906.json}`
(index date epoch-ms 1797065500906 = 2026-12-12T08:51:40Z) is the
upstream retire.js CLI download cache for `jsrepository-v5.json`; it is
a lab/tool cache, not a Securi catalog, contains no Securi freshness
check, and `engine-retire` passes `--nocache` with its own staged copy.
Fixtures under `poc/test/fixtures/retire/` are synthetic detection
samples (no catalog dates) and are not freshness-bearing data.

## 4. Curated product advisories (WP / WooCommerce / Elementor / Site Kit / nginx / httpd)

Freshness logic: `poc/src/web-product-advisories.mts` imports the same
45-day `MAX_DATA_AGE_DAYS` (`:41-45`), `MAX_AGE_MS` at `:166`, requires
strict-UTC `reviewedAt` at prepare time (`:243-263`), and
`inspectProductAdvisories()` at `:339-341` returns `unverified` /
`未照合` ("review date outside the 45-day window") when
`now - reviewedAt` is negative or over 45 days. If no verified snapshot
was configured it returns `unverified` / `未照合` (`:334-336`); in the
web audit the whole check is omitted when unconfigured
(`poc/src/web-audit.mjs:650-651`), unlike KEV/EOL/Retire which always
emit an unconfirmed/unverified row.

Data location problem: **there is no product-advisory snapshot under
`poc/data/`**. The only copy found is
`poc/out/r4-shared-live-OVbHpb/product-advisories.json` (mtime
2026-12-13 01:07 JST; `reviewedAt` 2026-12-12T16:04:17.695Z, 1 record:
nginx CVE-2024-35200). `poc/out/` is ephemeral run output, so this data
can be lost with a cleanup and is not staged by `stage-engine`
(`REQUIRED` list has no product-advisory file) nor referenced by the
Cloud Run Dockerfiles (only `PORTFOLIO_AUDIT_ADVISORIES/KEV/EOL` are
set, `poc/deploy/cloud-run/Dockerfile.basic:11,30-31`,
`Dockerfile.engine:44-46`). As shipped, production runs without this
check; enabling it requires operator-set
`PORTFOLIO_AUDIT_PRODUCT_ADVISORIES` + `_SHA256`
(`poc/bin/portfolio.mjs:495-498`). Expiry of the `poc/out/` copy:
2027-01-26T16:04:17Z.

## 5. OSV (lab only) — no local catalog, no freshness check

`poc/tools/lab/osv-offline-matcher.mjs` is a pure offline matcher with
no imports, no I/O and no network (header `:1-12`;
`poc/tools/lab/README-osv.md`). Production explicitly does not adopt
OSV-Scanner/OSV online queries (`poc/src/render.mts:326`, reference-
only). There is **no OSV export file anywhere in the workspace**: the
caller supplies already-parsed records, and "export freshness and
completeness are the caller's responsibility" (README-osv.md, limits
section). Undecidable ranges return `undetermined`, never safe
(`poc/test/lab-osv-matcher.test.mjs:61-63,178-195`). There is no
stale/missing branch to test because there is no snapshot; an absent
export simply means no records are matched. Refresh = operator places
a new local OSV export; obtaining one needs network approval (it is an
external download), but the matcher itself never fetches.

## 6. testssl.sh tool data (`tools/testssl.sh/etc/`)

Files: `tools/testssl.sh/testssl.sh` (1,339,728 bytes) plus `etc/`
(`tls_data.txt`, `cipher-mapping.txt`, `client-simulation.txt`, CA
bundles `Mozilla.pem`/`Microsoft.pem`/etc.), all mtime
2026-12-12 17:28 JST — that is checkout time, not a data date. The
script declares `VERSION="3.3dev"` (`tools/testssl.sh/testssl.sh:125`)
and derives its display `REL_DATE` from `git log -1` (`:132-135`);
because `tools/testssl.sh` has no `.git` of its own, that resolves to
the parent securi repo HEAD (`ad52c90b`, 2026-12-13), so the displayed
date would describe this repo, not upstream testssl. The `etc/` data
files carry no generated-at dates. **There is therefore no local
evidence of the upstream release date of the binary or its `etc/`
data, and no code checks their age** (`poc/tools/lab/testssl-runner.mjs`
has no version/age logic; `poc/src/normalize/testssl.mts` only labels
output with the version string). Fixtures in
`poc/test/fixtures/testssl/` are synthetic output samples.

What *is* freshness-gated is each scan result, not the tool:
`TLS_DETAIL_MAX_AGE_MS = 7 days` at `poc/src/web-tls.mts:79`, enforced
in `assessTestssl()` (`poc/src/web-tls.mts`, age check: stale or future
`scannedAt` adds a reason and the detail checks become `unverified`
via `tlsDetailChecks`). Test:
`poc/test/web-tls.test.mjs:797-800` (8-days-old scan →
`tls-cert-chain` `unverified` with freshness evidence; future →
`unverified`). A stale *binary* would still produce fresh-looking
results until upstream cipher/protocol knowledge drifts — this is an
unmonitored gap, mitigated only by the pinned checkout in the image
builds.

## 7. Cross-cutting wiring

- **Runtime defaults are env-only, no built-in path.** `poc/bin/portfolio.mjs:493-502`
  loads advisories/KEV/EOL/product snapshots only when
  `PORTFOLIO_AUDIT_ADVISORIES`, `PORTFOLIO_AUDIT_KEV`,
  `PORTFOLIO_AUDIT_EOL`, `PORTFOLIO_AUDIT_PRODUCT_ADVISORIES` (+ SHA) are
  set; otherwise they are `undefined`. `poc/src/web-audit.mjs:277-279`
  then skips `prepare*` and passes `undefined` onward:
  KEV → `unconfirmed`/`未照合`, Retire CVE → `unverified`/`未照合`,
  EOL → `unverified`, product check omitted entirely
  (`poc/src/web-audit.mjs:650-651,673`). All of `unconfirmed` and
  `unverified` map to spec `UNKNOWN` in `specStatusOf()`
  (`poc/src/web-score.mjs:690-700`, default branch) and are excluded
  from scoring denominators. The default Cloud Run target goes further
  and ships without KEV/EOL projections, so both checks start as
  未照合 (`poc/deploy/cloud-run/README.md:110`); the `basic`/`engine`
  images set the env vars to the staged `/app/data/*-projection.json`
  files.
- **Release staging is the hard gate.** `poc/bin/stage-engine.mjs:9`
  reuses `MAX_DATA_AGE_DAYS` as `FEED_MAX_AGE_MS`; `validateReleaseFeeds`
  (`:94-134`) requires all three projections fresh, dated, and parseable
  (Retire `publishedAt` must equal the validated value, `:117-122`;
  KEV via `isKevCatalogFresh`, `:124-125`; every EOL `generatedAt`
  fresh, `:131-133`), else staging throws and no engine directory is
  written. `poc/bin/verify-release-feeds.mjs` additionally deep-compares
  KEV/EOL projections against archived raw originals and re-checks the
  same 45-day windows (`:32,50-51`; Retire is not covered there — it is
  covered by `stage-engine` instead).
- **Generic freshness library is unused.** `poc/src/web-data-freshness.mts`
  implements a complete `fresh/stale/expired/unknown` evaluator
  (`evaluateFreshness` `:178-306`, merge/weakest-wins `:308-367`) with
  caller-supplied `staleAfterMs`/`expiredAfterMs` (no built-in
  `MAX_DATA_AGE_DAYS`), boundary-exact semantics (age == stale threshold
  stays `fresh`; age == expiry is `expired`), and `unknown` for every
  missing/invalid/fetch-failed case. A search of `poc/src` and `poc/bin`
  finds **no importer** — production catalogs use the bespoke 45-day
  checks above instead. Its tests
  (`poc/test/web-data-freshness.test.mjs:95-113,191-204,239-306`) prove
  the library's stale/expired/unknown behaviour, but that behaviour is
  not currently exercised by any catalog path. Adopting it would be a
  refactor decision, not a freshness fix.
- **Trivy DB (adjacent lab vuln DB).** Not under `poc/data`, but present
  at `~/.cache/trivy/db/trivy.db` (2,002,141,184 bytes, mtime
  2026-12-13 16:35 JST) with `metadata.json` `UpdatedAt`
  2026-12-13T07:11Z / `NextUpdate` 2026-12-14T07:11Z.
  `poc/tools/lab/trivy-runner.mjs:49` sets `DEFAULT_MAX_DB_AGE_MS = 7 d`;
  `classifyDbFreshness` (`:394-406`) classifies by file mtime
  (missing → `missing`; age == max → `fresh`; future mtime → `fresh`
  with `clockSkew:true`). With `--require-fresh-db` a non-fresh DB
  blocks the run as `db-not-fresh` (`:665-671`); by default it only
  reports. Tests: `poc/test/lab-trivy-runner.test.mjs:407-449,566-575`.
  The runner always passes `--skip-db-update`, so the DB is only ever
  refreshed by a manual operator download (see §8). No Trivy DB exists
  under the workspace tree itself.

## 8. Refresh paths and network approval

There is **no scheduled refresh for any catalog**: no cron, systemd
timer, Cloud Scheduler job, or `poc/package.json` script touches vuln
data (the only scheduler found, `poc/deploy/cloud-run/README.md:33`,
stops/starts the service). Every refresh is a manual, human-instructed
operation. Whether it needs network approval depends on the source:

| Source | Refresh command / path | Network? | Approval needed |
|---|---|---|---|
| KEV raw | `refreshKev({fetchImpl, path})` library, `poc/src/kev.mts:250-285` — `fetchImpl` mandatory (throws without it, `:251-253`), exact CISA URL only (`:96,257`), atomic temp-file replace, never called from diagnosis (`:2`). No CLI bin exists; driver must be supplied by the operator. Then `node poc/bin/project-web-kev.mjs <raw> <sha256> poc/data/kev-projection.json`, update `poc/data/kev/SOURCE.json`, verify + stage. | Yes — `https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json` | **Yes.** Header: human-instructed only; `SOURCE.json:20` leaves scheduling to a human decision; Cloud Run README:132 requires an approved environment. Tests use fake fetch only (`poc/test/normalize-common.test.mjs:524-553`). |
| EOL | No fetcher in code. Operator downloads `https://endoflife.date/api/v1/products/{jquery,vue,bootstrap}/`, runs `projectLifecycle()` + `prepareLifecycle()` (`poc/src/web-eol.mts:105-157`), writes `eol-projection.json`, records digests in `poc/data/eol/SOURCE.json`, then `verify-release-feeds` + `stage-engine`. Keep the raw responses this time (current snapshot did not). | Yes — endoflife.date API | **Yes** (external download; license terms already recorded in `SOURCE.json`, but obtaining data is still a network act). |
| Retire projection | Update vendored checkout (`git -C retire.js pull`), then `node poc/bin/project-web-kev.mjs` analogue: `node poc/bin/project-web-advisories.mjs retire.js/repository/jsrepository-v6.json <commit> <output> <commit-ISO-timestamp>` (`poc/bin/project-web-advisories.mjs:5-16`); copy LICENSE/NOTICE; stage. Fully offline if the checkout is already current. | Only for the `git pull` | **Yes for the pull**; the projection step itself is offline. |
| Retire engine (v5) | Same pull, plus update the pins in `poc/bin/engine-retire.mjs:19-23` (`REPO_COMMIT`, `REPO_SHA256`) by hand — nothing updates them automatically. | Only for the `git pull` | **Yes for the pull.** |
| Product advisories | No script. Operator hand-curates records from vendor advisories, computes SHA-256, sets `reviewedAt`, writes the snapshot, and (currently missing) archives it under `poc/data/` before enabling `PORTFOLIO_AUDIT_PRODUCT_ADVISORIES`. | Yes — vendor advisory pages | **Yes** (download + curation review). |
| OSV (lab) | Operator places a local OSV export; matcher never fetches. | Yes — to obtain the export | **Yes** for obtaining it; matcher run is offline. |
| testssl.sh | `git clone`/pull upstream into `tools/testssl.sh` (runner README: install yourself; missing binary → `not-installed`, no fallback). No auto-update. | Yes — git clone/pull | **Yes.** |
| Trivy DB (lab) | Manual `trivy` DB download into the cache; runner always uses `--skip-db-update` and refuses to auto-download (`poc/tools/lab/trivy-runner.mjs:665-671`, README-trivy). Hundreds of MB–GB. | Yes — GHCR/DB registry | **Yes**, plus disk-space check. |

Offline-only verification (no approval, no network): re-running
`verify-release-feeds`, `stage-engine`, and the freshness unit tests
against the already-vendored files.

## Refresh approval items (stale > 30 days)

None triggered at 2026-12-13. For planning, the 45-day code expiries
(the point at which staging fails and runtime checks flip to
`UNKNOWN`) are: KEV 2027-01-25, Retire projection 2027-01-25,
EOL 2027-01-26, product advisories (`poc/out/` copy) 2027-01-26.
The 30-day audit threshold for these snapshots falls on
2027-01-10/11. Recommended approval items, to be requested **before**
2027-01-25:

1. Approve one network refresh session covering KEV (CISA feed), EOL
   (endoflife.date API ×3 products) and the retire.js git pull, then
   re-project, re-verify (`verify-release-feeds`), and re-stage
   (`stage-engine`); update `poc/data/kev/SOURCE.json` and
   `poc/data/eol/SOURCE.json`, and this file's dates.
2. Decide the product-advisory snapshot's permanent home under
   `poc/data/` (with its SHA-256 recorded) or formally drop the check;
   today its only copy is ephemeral `poc/out/` output.
3. (Non-network) Decide whether to close the two no-date gaps —
   undated legacy Retire projections never expiring
   (`web-advisories.mts:1298-1299`, mitigated only at staging), and
   testssl binary/`etc/` data having no verifiable age — e.g. by
   recording the testssl upstream commit/date at vendoring time, or
   adopting the unused `web-data-freshness.mts` evaluator for catalogs.


