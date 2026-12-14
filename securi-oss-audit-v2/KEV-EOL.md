# KEV / EOL / vulnerability-intel inventory — Securi (`poc/` pipeline)

> **【履歴】** 本書は `securi-oss-audit-v2/` の時点記録（履歴コーパス）です。現行の主張は [docs/INDEX.md](../docs/INDEX.md) の正本で確認してください。承認状態は [APPROVAL-REGISTRY](../docs/operations/APPROVAL-REGISTRY.md)、インフラの数値は [INFRASTRUCTURE](../docs/operations/INFRASTRUCTURE.md) が正本です。本文の数値や主張は、記録された時点のものとして読んでください。

- Date: 2026-12-13 JST. Read-only inventory: no downloads, no edits except this file. All paths under `<home>/Desktop/securi/` unless noted.
- Verdict: the projection/verification/staging code is complete, and the raw KEV cache plus the repo EOL projection are fresh today (age about 2 days). But **no runtime-named projection exists anywhere in the workspace** (`retire-projection.json`, `kev-projection.json`, `eol-projection.json`), `LICENSE-CISA-KEV.txt` is absent everywhere, and the S2 staging directory was in `/private/tmp` and is gone. `stage-engine` and the `feeds`/`engine` images cannot be built from the repo as-is. The root has no LICENSE.

## 1. What exists — scripts and libraries

| File | Role (verified by reading) |
|---|---|
| `poc/src/kev.mjs:12,86` | `KEV_FEED_URL` (exact CISA URL only), `parseKev`/`loadKev` (SHA-256 checked)/`loadKevIds`/`kevCatalogStatus`, and `refreshKev({fetchImpl,path,url,timeoutMs,now})`. `fetchImpl` is mandatory (never default `fetch`); header (:2) says human-instructed only, never called from diagnosis. No CLI/bin wrapper and no other caller in `poc/bin`/`poc/src` (library only; tests use fake fetch). |
| `poc/src/web-advisories.mjs:20,26,821-860` | `MAX_DATA_AGE_DAYS = 45`, `RETIRE_FORMAT='retire-v2'`, `prepareKevCatalog`, `projectKevCatalog(content,expectedSha256)` (digest-checked, IDs-only), `isKevCatalogFresh` (catalogVersion date, +1 day skew), `projectRetireRepository`/`prepareRetireCatalog`. |
| `poc/src/web-eol.mjs:17,33,78` | `projectLifecycle(raw,digest)` (expects API-v1 `{result:{name,releases},generated_at}`; hard-coded products jquery/vue/bootstrap), `prepareLifecycle`, `inspectLifecycle` (45-day freshness; distributor/prerelease = unconfirmed). **No projector bin exists for EOL.** |
| `poc/src/web-data-freshness.mjs` / `.mts` | Generic snapshot freshness (fresh/stale/unknown/expired); boundary `now >= expiresAt` = expired. Pure, no `Date.now()`. |
| `poc/bin/project-web-kev.mjs` | `node bin/project-web-kev.mjs <local-KEV-JSON> <verified-SHA256> <output>`; `flag:'wx'` (fails if output exists). |
| `poc/bin/project-web-advisories.mjs` | `node bin/project-web-advisories.mjs <jsrepository-v6.json> <40-hex-commit> <output> <commit-ISO>`; hard-codes `includeGhsa:false` (CVE-only); `flag:'wx'`. |
| `poc/bin/verify-release-feeds.mjs` | `node bin/verify-release-feeds.mjs <staging-dir> <recorded-KEV-origin-SHA256>`. Expects in staging: `kev-upstream.raw.json` (≤16MiB) with deep-equal `kev-projection.json` (≤512KiB) and fresh catalog; plus `eol-{jquery,vue,bootstrap}.raw.json` (≤512KiB each) re-projected deep-equal to `eol-projection.json` (≤64KiB), each `generatedAt` within 45d. **Does not check Retire.** |
| `poc/bin/stage-engine.mjs:10-16,65-105,107-137` | `node bin/stage-engine.mjs <new-dir> <assets-dir>`. Requires flat in assets: `report.html`/`report.pdf` (demo), `retire-projection.json`, `LICENSE-Retire.md`, `NOTICE-Retire.md`, `kev-projection.json`, `LICENSE-CISA-KEV.txt`, `eol-projection.json`, `LICENSE-endoflife.date.txt` (optional: `carpathian-ipv4.json`, `tls-reference.json`). Validates: Retire CVE-only + dated + `publishedAt` ≤45d, KEV fresh, EOL fresh — otherwise hard-fails. Writes `engine-manifest.json`. |
| `poc/bin/engine-profile.mjs:163-168` | `release-feeds` engine entry wraps `verify-release-feeds.mjs <directory> <sha256>` (10s timeout) for profiled verification runs. |
| `poc/deploy/m1/stage-release.sh` | `sh stage-release.sh <verified-assets> <new-output>`: runs `stage-engine`, copies `Dockerfile.engine`+DNSSEC files, tars `release.tgz` + `SHA256SUMS`. |
| `poc/deploy/cloud-run/Dockerfile.basic` | `base` ships only Retire projection; `feeds` stage (:16-19) adds `kev-projection.json`+`LICENSE-CISA-KEV.txt`+`eol-projection.json`+MIT text, sets `PORTFOLIO_AUDIT_KEV/_EOL`; `default` = base (KEV/EOL unconfirmed at runtime). |
| `poc/deploy/cloud-run/Dockerfile.engine:26-32,39-41` | Single-stage engine image: `test -s` on all three projections + all license files, env points at `/app/data/*-projection.json`. |
| `poc/bin/portfolio.mjs:275-284` | Runtime wiring: `PORTFOLIO_AUDIT_ADVISORIES` (≤512KiB), `PORTFOLIO_AUDIT_KEV` (≤512KiB), `PORTFOLIO_AUDIT_EOL` (≤64KiB). Unset = unconfirmed (not an error); stale >45d = unconfirmed in `inspectKev`/`inspectLifecycle`, never "not listed". KEV is internal-audience only (stripped for external/sales in `web-score.mjs`/`policy.mjs`). |

Related but **not** this pipeline: `web-check/src/data/checks/vulnerabilities.ts` (upstream Web-Check, reference-only) and `tools/nuclei-templates` KEV/EOL templates (Lab-only) mention KEV/EOL independently.

## 2. Data caches present (verified 2026-12-13 by `shasum`/`wc`, no network)

| Cache | Present? | Evidence |
|---|---|---|
| `poc/data/kev/known_exploited_vulnerabilities.json` | Yes, 1,937,523 B | SHA-256 `efe803f6…232c22` matches `poc/data/kev/SOURCE.json:7` exactly; head: `catalogVersion 2026.12.11`, `dateReleased 2026-12-11T20:18:40.5654Z`, `count 1826`. |
| `poc/data/kev/SOURCE.json` | Yes | See §4. Only 2 files in `poc/data/kev/` — **no KEV LICENSE file beside the data**. |
| `poc/data/eol/projection.json` | Yes, 3,737 B (array: jquery 4, vue 15, bootstrap 4 = 23 series) | `generatedAt 2026-12-12T11:55:18.000Z` for all; digests `363ed64d…`/`961809ac…`/`f05f22cc…` match `poc/data/eol/SOURCE.json:17,23,29`. Note name is `projection.json`, not runtime `eol-projection.json`. |
| `poc/data/eol/LICENSE-endoflife.date.txt` | Yes, 1,067 B | MIT text, "Copyright 2020 endoflife.date contributors". |
| `poc/data/eol/SOURCE.json` | Yes | `rawFilesKept:false` — original API responses not kept, digests transcribed from projection (unverifiable from repo). |
| `retire.js/repository/jsrepository-v6.json` | Yes, 1,968,988 B | Upstream checkout HEAD `432538543ac16b1ab3c1d22f89a103d50624a130` dated `2026-12-11T15:17:20+02:00`; SHA-256 computed today `e7a2a7d05d35…119a` (recorded nowhere in repo — there is **no Retire `SOURCE.json`**; provenance lives only inside a generated projection). Upstream `retire.js/LICENSE.md` + `NOTICE.md` exist. |
| Runtime projections `retire-projection.json` / `kev-projection.json` / `eol-projection.json` | **Absent everywhere** (bounded find, excl. `node_modules`) | S2 created KEV+EOL projections only in `/private/tmp/securi-release-feeds.lGhKCGw5/` (`poc/research/S2-data-provenance-20261213.md:26`) — that directory no longer exists. |
| Staging set for `verify-release-feeds` (`kev-upstream.raw.json`, `eol-*.raw.json`, `*-projection.json`) | **Absent** | No `*.raw.json` under `poc/`; repo layout (`poc/data/kev/…`, `poc/data/eol/projection.json`) does not match the flat staging layout the verifier/stage-engine expect. |
| `LICENSE-CISA-KEV.txt`, staged `LICENSE-Retire.md`/`NOTICE-Retire.md` | **Absent** | Required by `stage-engine.mjs:13-14`, `Dockerfile.basic:11,19`, `Dockerfile.engine:27-32`. |
| Demo `report.html`/`report.pdf` in a `poc/demo/` | Absent (`poc/demo/` does not exist) | `poc/bin/build-portfolio-demo.mjs:124-127` writes them (`flag:'wx'`); parent must generate/copy them into the assets dir. |

Freshness math (age limit 45d, `web-advisories.mjs:20`): KEV catalog `2026.12.11` (UTC midnight) fresh until **2027-01-25T00:00Z**; EOL `generatedAt 2026-12-12T11:55:18Z` until **2027-01-26T11:55:18Z**; Retire on commit-time basis until about **2027-01-25T13:17Z**. So today is fresh, but all three expire within days of each other in late January 2027 — after that `stage-engine` hard-fails and runtime KEV/EOL returns unconfirmed. Note spec gap: `securi-oss-audit-v2/20-VULNERABILITY-DATABASE.md` targets updates within 24h; the implemented bound is 45d with no scheduled refresh (manual-only by design, `kev.mjs:2`; no cron/CI refresh found in `poc/bin` or `poc/deploy`).

EOL digest conflict to know before regenerating: `S2-data-provenance-20261213.md:18-20` records **newer** API digests (`1dc4d0be…`, `a89e3e5d…`, `ee8382bc…`, generated `2026-12-12T13:05:48Z`, series values equal, projection 2,388 B SHA `a9bf4226…`) — these do **not** match the repo `projection.json`/`SOURCE.json` digests above. The S2 projection is lost with the tmp dir; the repo projection is the earlier 11:55 fetch. `verify-release-feeds` deep-compares re-projection from raw, so it will fail against the repo EOL projection unless EOL is re-fetched (KEV half can be verified offline today from the repo raw + recorded SHA).

## 3. Exact regeneration commands (parent-run; this audit ran none of them)

Assemble one flat staging/assets directory first (both tools expect flat names). `STAGE` must be new/empty — projectors use `flag:'wx'`.

```sh
cd <home>/Desktop/securi/poc
STAGE=$(mktemp -d /tmp/securi-feeds.XXXXXX)   # keep path printed by mktemp; do not reuse /private/tmp blindly (purged)
echo "$STAGE"
```

KEV — refresh raw (choose one), record SHA-256, project the IDs-only projection:

```sh
# Option A (auditable download):
curl -fsSL https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json -o "$STAGE/kev-upstream.raw.json"
# Option B (official mirror used by S2; byte-compare against A):
# curl -fsSL https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json -o "$STAGE/kev-upstream.raw.json"
# Option C (library only, no bin exists — parent-supplied driver; refreshKev requires explicit fetchImpl + exact CISA URL):
# node --input-type=module -e "import {refreshKev} from './src/kev.mjs'; console.log(await refreshKev({fetchImpl: fetch, path: process.argv[1]}))" "$STAGE/kev-upstream.raw.json"
shasum -a 256 "$STAGE/kev-upstream.raw.json"   # record this; update poc/data/kev/SOURCE.json values from it
KEV_SHA=<recorded-sha256-from-previous-line>
node bin/project-web-kev.mjs "$STAGE/kev-upstream.raw.json" "$KEV_SHA" "$STAGE/kev-projection.json"
# Offline shortcut valid today only: reuse repo cache instead of downloading —
# node bin/project-web-kev.mjs data/kev/known_exploited_vulnerabilities.json efe803f6ad8c0da7e5989c87c658b3ebc656f59d9b9bbc47e84506ddfc232c22 "$STAGE/kev-projection.json"
# (expires 2027-01-25; stage-engine will then reject it)
```

EOL — no projector bin; re-fetch the three API products and project via the library (same calls `verify-release-feeds.mjs:44-53` makes):

```sh
for p in jquery vue bootstrap; do
  curl -fsSL "https://endoflife.date/api/v1/products/$p/" -o "$STAGE/eol-$p.raw.json"
  shasum -a 256 "$STAGE/eol-$p.raw.json"
done
node --input-type=module -e "
import {readFile,writeFile} from 'node:fs/promises'; import {createHash} from 'node:crypto';
import {projectLifecycle,prepareLifecycle} from './src/web-eol.mjs';
const d=process.argv[1], snaps=[];
for (const p of ['jquery','vue','bootstrap']) { const raw=await readFile(d+'/eol-'+p+'.raw.json'); snaps.push(projectLifecycle(JSON.parse(raw), createHash('sha256').update(raw).digest('hex'))); }
await writeFile(d+'/eol-projection.json', JSON.stringify(prepareLifecycle(snaps)), {flag:'wx'});
" "$STAGE"
cp data/eol/LICENSE-endoflife.date.txt "$STAGE/"
```

Retire — project CVE-only from the vendored upstream (commit must be the checkout's HEAD):

```sh
git -C ../retire.js rev-parse HEAD            # expect 432538543ac16b1ab3c1d22f89a103d50624a130 today; use actual output
git -C ../retire.js log -1 --format=%cI       # ISO timestamp for publishedAt (45d freshness clock in stage-engine)
RETIRE_COMMIT=$(git -C ../retire.js rev-parse HEAD); RETIRE_AT=$(git -C ../retire.js log -1 --format=%cI)
node bin/project-web-advisories.mjs ../retire.js/repository/jsrepository-v6.json "$RETIRE_COMMIT" "$STAGE/retire-projection.json" "$RETIRE_AT"
cp ../retire.js/LICENSE.md "$STAGE/LICENSE-Retire.md"
cp ../retire.js/NOTICE.md  "$STAGE/NOTICE-Retire.md"
```

KEV license text (missing today — parent must fetch and archive the actual CC0 text, then):

```sh
cp <archived-CC0-text> "$STAGE/LICENSE-CISA-KEV.txt"   # source: https://github.com/cisagov/kev-data/blob/develop/LICENSE (see §4)
```

Demo reports + verify + stage:

```sh
node bin/build-portfolio-demo.mjs <new-demo-dir>   # usage: <new-output-dir> [--html-only]; PDF path shells to macOS Chrome (hard-coded), stage-engine needs BOTH files so do not use --html-only
cp <new-demo-dir>/report.html <new-demo-dir>/report.pdf "$STAGE/"
node bin/verify-release-feeds.mjs "$STAGE" "$KEV_SHA"   # KEV+EOL deep-equal + freshness; Retire NOT covered here
node bin/stage-engine.mjs <new-engine-dir-must-not-exist> "$STAGE"   # all-three freshness gate + manifest
# Release wrapper instead: sh deploy/m1/stage-release.sh "$STAGE" <new-output-dir>
```

After staging succeeds, parent must also update provenance records: `poc/data/kev/SOURCE.json` (sha256/bytes/count/catalogVersion/dateReleased/retrievedOn) and `poc/data/eol/SOURCE.json` (per-product generatedAt + raw SHA-256; ideally keep the `eol-*.raw.json` this time so digests stay verifiable), and record the Retire commit/digest (no Retire SOURCE file exists yet). Runtime then needs `PORTFOLIO_AUDIT_KEV=$STAGE/kev-projection.json` and `PORTFOLIO_AUDIT_EOL=$STAGE/eol-projection.json` (or the `feeds`/`engine` image build, which COPYs the same flat names).

Shortcut that passes `stage-engine` only (not `verify-release-feeds`): copy repo `poc/data/eol/projection.json` to `$STAGE/eol-projection.json`. It satisfies `prepareLifecycle` + freshness until 2027-01-26, but fails the verifier's raw deep-compare because the original raw responses were not kept.

## 4. License claims (`SOURCE.json`) and gaps

KEV — `poc/data/kev/SOURCE.json:13-16` claims **CC0 1.0** (checked 2026-12-13 JST against the official `cisagov/kev-data` mirror LICENSE), mirror JSON byte-identical to the vendored file, no CISA logo/DHS seal, no implied endorsement, third-party links under their own sites' terms. Corroborated secondarily by `poc/research/A4-licenses.md:54,99` (quotes CISA license.txt) and `poc/research/S2-data-provenance-20261213.md:7-9`. **Gap: no `LICENSE-CISA-KEV.txt` exists in `poc/data/kev/` or anywhere in the workspace** — the claim travels by URL only, while `stage-engine.mjs:14`, `Dockerfile.basic:19`, and `Dockerfile.engine:30` all require the file. CC0 imposes no attribution duty, so this is a packaging blocker, not a CC0 breach; internal-only display is a Securi policy choice, not a CC0 requirement (A4 Table 2). Same gap recorded as D1 in `securi-oss-audit-v2/LICENSE-AUDIT.md`. Also `retrievedOn` is date-only, basis RESUME.md, no seconds (`SOURCE.json:5-6`).

EOL — `poc/data/eol/SOURCE.json:4-6` claims **MIT** with the full text vendored beside the data (`LICENSE-endoflife.date.txt`, verified present), plus API-use confirmation with attribution via upstream Discussion #5254 (2026-12-13). **Record conflict:** `poc/research/A4-licenses.md:240,275` (r2) still marks API-data MIT applicability unconfirmed because r2 did not re-fetch; S2 (`S2-…md:13`) is that re-fetch, so SOURCE/S2 supersede A4 on this point — parent should reconcile A4 wording. Duties: keep MIT copyright+permission text with every copy (already done in `poc/data/eol/`; must repeat in staging) and show endoflife.date attribution in reports (`web-eol.mjs:130-131` does). `retrievedOn` is inferred from mtime/`generatedAt`, no retrieval record (`SOURCE.json:8-11`).

Retire — Apache-2.0 upstream (`retire.js/LICENSE.md`, NOTICE Copyright 2018 Erlend Oftedal). Distribution ships the CVE-only projection with `LICENSE-Retire.md`+`NOTICE-Retire.md` copies — those staged copies do not exist yet (§3 creates them). No standing Retire SOURCE/provenance file in repo.

Root license — **missing**: no `LICENSE`/`COPYING`/`NOTICE` at `<home>/Desktop/securi/` and none in `poc/`; `poc/package.json` is `"private": true` with no `license` field. Nested vendored checkouts carry their own licenses (`retire.js/LICENSE.md`, `web-check/LICENSE`, `WhatWeb/LICENSE`, `http-observatory/LICENSE`, `tools/*/LICENSE|COPYING`) but none covers Securi's own `poc/src`/`poc/bin` code, so redistribution rights for the pipeline code itself are unstated (all-rights-reserved by default). `securi-oss-audit-v2/LICENSE-AUDIT.md` is a draft audit, not a license grant.

Stale docs (superseded 2026-12-13 by SOURCE.json/S2/A4, not yet updated): root `README.md:102-103` ("endoflife LICENSE unconfirmed; KEV terms not found"), `poc/DESIGN.md:83,112,162` and `poc/README.md:222` ("KEV terms unconfirmed"). Parent should update these when regenerating, or readers will treat cleared CC0/MIT data as unconfirmed.

## 5. Bottom line for parent

1. Code: ready (`refreshKev` library + `project-web-kev` + `project-web-advisories` + `projectLifecycle` + `verify-release-feeds` + `stage-engine`). Missing pieces are one EOL projector bin (library call above suffices) and one `refreshKev` CLI driver if downloads should go through the guarded library path instead of `curl`.
2. Data: KEV raw + repo EOL projection present and fresh until 2027-01-25/26; all runtime projections, the verify staging set, `LICENSE-CISA-KEV.txt`, staged Retire license copies, and demo reports must be (re)generated into a flat staging dir per §3. The S2 tmp staging is lost.
3. Licenses: vendor `LICENSE-CISA-KEV.txt` (CC0 text) before any `feeds`/`engine` build; keep EOL MIT text + attribution; ship Retire LICENSE/NOTICE with its projection; add a root LICENSE covering Securi's own code; fix the stale README/DESIGN/README.md unconfirmed claims listed in §4.

