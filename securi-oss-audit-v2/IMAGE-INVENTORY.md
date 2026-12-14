# Securi Docker Image Inventory (Colima `securi` profile)

> **【履歴】** 本書は `securi-oss-audit-v2/` の時点記録（履歴コーパス）です。現行の主張は [docs/INDEX.md](../docs/INDEX.md) の正本で確認してください。承認状態は [APPROVAL-REGISTRY](../docs/operations/APPROVAL-REGISTRY.md)、インフラの数値は [INFRASTRUCTURE](../docs/operations/INFRASTRUCTURE.md) が正本です。本文の数値や主張は、記録された時点のものとして読んでください。

Read-only inventory. No image, container, volume, or build-cache deletion
was performed. No `docker rmi`, `docker prune`, `docker system prune`, or
`docker builder prune` was run.

## Snapshot

- Snapshot time (final): 2026-12-13 21:10:29 JST (+0900), 2026-12-13T12:10:29Z
- Docker host: `DOCKER_HOST=unix://<home>/.colima/securi/docker.sock`
- Server / client: 29.5.2 / 29.10.1
- Scope: `docker images 'securi-*'`, `docker system df`, `docker system df -v`,
  `docker ps -a`, `docker volume ls`

Volatility note: builds were active during the inventory. The first pass
(about 21:09 JST) showed `securi-poc-basic:rebuild5-20261213-amd64`
(17 seconds old) and a transient container `smoke-rebuild5-audit`; the
final pass at 21:10:29 JST shows that container gone and image totals
drifted slightly (18.91 GB to 18.93 GB, build-cache entries 210 to 220).
All tables below use the final snapshot unless marked transient.

Commands used (read-only):

```bash
export DOCKER_HOST=unix://<home>/.colima/securi/docker.sock
docker images 'securi-*' --format '{{.Repository}}:{{.Tag}}|{{.ID}}|{{.Size}}|{{.CreatedAt}}'
docker system df
docker system df -v
docker ps -a
docker volume ls
docker images -f dangling=true
```

## Securi images (`securi-*`)

15 tags on 14 distinct image IDs. `securi-poc-basic:rebuild2-20261213-amd64`
and `securi-poc-basic:rebuild3-20261213-amd64` are two tags on the same
image ID `00abf73b6b75`.

`Size` is the `docker images` size. `Unique` is the `docker system df -v`
unique size. Nominal size overstates reclaimable space because most layers
are shared with the current images; see the deletion-candidate notes.

| Repository:tag | Image ID | Size | Unique (df -v) | Created (JST) | Disposition |
|---|---|---|---|---|---|
| `securi-poc-basic:rebuild5-20261213-amd64` | `4e153a5e618f` | 328MB | 1.756MB | 2026-12-13 21:09:42 | Current (newest poc-basic) — keep |
| `securi-poc-basic:rebuild4-20261213-amd64` | `98c720f8d594` | 328MB | 1.756MB | 2026-12-13 21:08:52 | Current (prior) — keep |
| `securi-engine:staged4-20261213-amd64` | `9cc8220cf52b` | 381MB | 55.2MB | 2026-12-13 21:08:46 | Current (newest engine) — keep |
| `securi-engine:staged3-20261213-amd64` | `29b7ae81a571` | 381MB | 2.376kB | 2026-12-13 21:00:17 | **Stale — deletion candidate (approval-gated)** |
| `securi-engine:staged2-20261213-amd64` | `e416f171ac37` | 381MB | 2.378kB | 2026-12-13 21:00:17 | **Stale — deletion candidate (approval-gated)** |
| `securi-poc-basic:rebuild3-20261213-amd64` | `00abf73b6b75` | 328MB | 1.728MB (shared ID) | 2026-12-13 21:00:06 | Coupled tag — see note below |
| `securi-poc-basic:rebuild2-20261213-amd64` | `00abf73b6b75` | 328MB | 1.728MB (shared ID) | 2026-12-13 21:00:06 | **Stale — deletion candidate (approval-gated)** |
| `securi-engine:staged-20261213-amd64` | `61b0e226b66a` | 381MB | 1.503MB | 2026-12-13 20:56:27 | **Stale — deletion candidate (approval-gated)** |
| `securi-web-check:bindfix-20261213` | `c7cde446f1f0` | 2.14GB | 1.797GB | 2026-12-13 20:51:24 | Keep (only web-check image) |
| `securi-poc-basic:rebuild-20261213-amd64` | `e32d2a4acdfc` | 328MB | 1.615MB | 2026-12-13 20:46:10 | **Stale — deletion candidate (approval-gated)** |
| `securi-poc-basic:w231-amd64-smoke` | `9ae7eca38578` | 328MB | 1.548MB | 2026-12-13 20:30:10 | Keep for now (not in stale set) |
| `securi-poc-basic:amd64-smoke` | `930f3a0c2c15` | 328MB | 1.374MB | 2026-12-13 20:06:38 | Keep for now (not in stale set) |
| `securi-browser-replay:local` | `43ae7159d922` | 3.35GB | 11.21MB | 2026-12-13 20:04:51 | Keep (only browser-replay image) |
| `securi-m1-browser:local` | `9b025a5fa22b` | 3.6GB | 11.21MB | 2026-12-13 12:37:11 | Keep (only m1-browser image) |
| `securi-portfolio:fb9b9eb89d41678a2696657f140d04b97f49c1fcba516c227a003e162597f7be` | `598bf1b0ca8a` | 404MB | 58.16MB | 2026-12-13 12:31:28 | Keep (only portfolio image) |

Naming map for the stale set: there are no tags literally named
`rebuild1` or `staged1`. The first builds carry no number
(`rebuild-20261213-amd64`, `staged-20261213-amd64`) and are treated here
as rebuild1 / staged1 respectively.

## Deletion candidates — approval-gated, NOT deleted

Flagged per instruction (`rebuild1/2`, `staged1/2/3`). No deletion was
performed. Deletion requires explicit approval.

| Tag | Image ID | Nominal size | Unique reclaimable if image removed | Containers using it (final) |
|---|---|---|---|---|
| `securi-poc-basic:rebuild-20261213-amd64` (rebuild1) | `e32d2a4acdfc` | 328MB | 1.615MB | 0 |
| `securi-poc-basic:rebuild2-20261213-amd64` | `00abf73b6b75` | 328MB | 1.728MB (only if both tags on this ID are removed) | 0 |
| `securi-engine:staged-20261213-amd64` (staged1) | `61b0e226b66a` | 381MB | 1.503MB | 0 |
| `securi-engine:staged2-20261213-amd64` | `e416f171ac37` | 381MB | 2.378kB | 0 |
| `securi-engine:staged3-20261213-amd64` | `29b7ae81a571` | 381MB | 2.376kB | 0 |

Caveats:

- Total unique reclaim from this stale set is about 5MB, not the nominal
  328MB / 381MB per tag. Shared layers are retained by the current
  `rebuild5` / `rebuild4` and `staged4` images.
- `rebuild3-20261213-amd64` shares image ID `00abf73b6b75` with `rebuild2`.
  Removing only the `rebuild2` tag leaves the image in place under
  `rebuild3`. Decide both tags together; this inventory flags `rebuild2`
  per instruction and lists `rebuild3` as coupled, not as a sixth
  candidate.
- `staged2` and `staged3` have identical inspect sizes (93,409,966 bytes)
  and identical created timestamps, with unique sizes of only about
  2.4kB each. They appear to be near-duplicate tags.
- Proposed commands for a future approved cleanup (NOT run):

  ```bash
  export DOCKER_HOST=unix://<home>/.colima/securi/docker.sock
  docker rmi securi-poc-basic:rebuild-20261213-amd64
  docker rmi securi-poc-basic:rebuild2-20261213-amd64 securi-poc-basic:rebuild3-20261213-amd64
  docker rmi securi-engine:staged-20261213-amd64 securi-engine:staged2-20261213-amd64 securi-engine:staged3-20261213-amd64
  ```

## `docker system df` (final snapshot, 21:10:29 JST)

```text
TYPE            TOTAL     ACTIVE    SIZE      RECLAIMABLE
Images          24        1         18.93GB   2.222GB (11%)
Containers      1         1         6.64MB    0B (0%)
Local Volumes   3         0         2.002GB   2.002GB (100%)
Build Cache     220       16        14.31GB   7.387GB
```

Reading: 24 image IDs in total (14 securi IDs above plus 3 tagged
non-securi images — `node:22-slim`, `bkimminich/juice-shop:latest`,
`alpine:latest` — plus 7 dangling `<none>` IDs, 4 created today and
3 older including two Playwright images of 6.93GB and 3.34GB).
Only 1 image was active (in use by a container) at the final snapshot.
Build cache (14.31GB, 7.387GB reclaimable) and the dangling images are
the large reclaimable pools; neither was pruned.

## Containers (`docker ps -a`, final snapshot)

| Container ID | Name | Image | Status | Size | Created (JST) | Ports |
|---|---|---|---|---|---|---|
| `ee6ec2197072` | `securi-juice-lab` | `bkimminich/juice-shop:latest` | Up 5 minutes | 6.64MB (virtual 421MB) | 2026-12-13 21:05:12 | `127.0.0.1:3000->3000/tcp` |

Transient observation: an earlier pass at about 21:10:01 JST also showed
`0c90b935ce24` (`smoke-rebuild5-audit`, image
`securi-poc-basic:rebuild5-20261213-amd64`, Up a few seconds, 20.5kB).
It had exited and been removed by the final snapshot, which is why the
first `docker system df` showed 2 active images / 2 containers and the
final one shows 1. No stopped containers remained at the final snapshot.

## Volumes

```text
DRIVER    VOLUME NAME
local     trivy-cache-w218    2.002GB, 0 links
local     trivy-target-w218   43.97kB, 0 links
local     trivy-out-w218      854B, 0 links
```

All 3 local volumes show 0 active links and are reported as 100%
reclaimable by `docker system df`. They were not removed.

## Dangling images (context, not securi-tagged)

```text
<none>:<none>  3659abb8383e  346MB  2026-12-13 20:59:48 JST
<none>:<none>  405c7f5e3fae  328MB  2026-12-13 20:52:43 JST
<none>:<none>  6721532c7614  346MB  2026-12-13 20:45:42 JST
<none>:<none>  fddb6b6db715  346MB  2026-12-13 20:02:49 JST
```

Three further dangling IDs appear only in `docker system df -v`
(`aquasec/trivy` `6c905f47039c` 259MB and two Playwright
`3bed4b1a12f2` 6.93GB / `8fb7af3bb488` 3.34GB, both from 2025-11-25).
No dangling image was removed.

## Summary

- Securi tags: 15 tags / 14 image IDs, newest are
  `securi-poc-basic:rebuild5-20261213-amd64` and
  `securi-engine:staged4-20261213-amd64`.
- Stale deletion candidates (approval-gated, none deleted):
  `rebuild-20261213-amd64`, `rebuild2-20261213-amd64`,
  `staged-20261213-amd64`, `staged2-20261213-amd64`,
  `staged3-20261213-amd64` — about 5MB unique reclaimable in total.
- Running containers at final snapshot: 1 (`securi-juice-lab`).
- Disk: 18.93GB images, 14.31GB build cache, 2.002GB volumes.

## Update — 2026-12-13 21:20 JST (since the 21:10 snapshot)

Read-only update. No image, container, volume, or build-cache deletion
was performed. No `docker rmi`, `docker prune`, `docker system prune`, or
`docker builder prune` was run. Stale-deletion candidates below remain
approval-gated, exactly as in the snapshot above.

- Snapshot time: 2026-12-13 21:20:11 JST (+0900)
- Docker host: `DOCKER_HOST=unix://<home>/.colima/securi/docker.sock`
  (Colima `securi` profile)
- Scope: `docker images 'securi-*'`, `docker system df`,
  `docker system df -v`, `docker ps -a`, `docker image inspect` (read-only)

### New tags since the 21:10:29 JST snapshot

| Tag | Image ID | Size (`docker images`) | Created (JST) | Note |
|---|---|---|---|---|
| `securi-poc-basic:rebuild6-20261213-amd64` | `48877f926f6f` (`sha256:48877f926f6fbac7a5e52606d93672dc7d89bb1bb6c8d3301fefbe02e307d6b0`) | 328MB | 2026-12-13 21:18:43 | Newest poc-basic; supersedes `rebuild5` |
| `securi-engine:staged6-20261213-amd64` | `11772846d244` (`sha256:11772846d244b0b664ee8869a37f16687ca9048e1ea8b7e45868f0583d03a0c4`) | 381MB | 2026-12-13 21:16:28 | Newest engine; supersedes `staged5` |
| `securi-web-check:bindfix2-20261213` and `securi-web-check:bindfix2-20261213-arm64` | `42ca3c7b56fa` (one ID, two tags) | 2.14GB | 2026-12-13 21:17:11 | Newest web-check; also new since 21:10, recorded from the fresh list |
| `securi-engine:staged5-20261213-amd64` | `b8a671247d0d` | 381MB | 2026-12-13 21:11:01 | Created about 30s after the 21:10:29 final snapshot, so it is not in the table above; prior to `staged6` |

Naming correction: there are no literal tags `securi-poc-basic:rebuild6`
or `securi-engine:staged6`. The actual tags carry the dated suffixes
shown above (`rebuild6-20261213-amd64`, `staged6-20261213-amd64`).

Already noted in the 21:10 snapshot above (no change): `securi-poc-basic:rebuild5-20261213-amd64`
(`4e153a5e618f`, 21:09:42), `securi-poc-basic:rebuild4-20261213-amd64`
(`98c720f8d594`, 21:08:52), and `securi-engine:staged4-20261213-amd64`
(`9cc8220cf52b`, 21:08:46). `rebuild5` and `staged4` were the newest
poc-basic/engine images at 21:10; both are now prior builds, superseded
by `rebuild6` / `staged6`. Neither is added to the stale set by this
update.

### Fresh Securi images (`securi-*`, 21:20 JST)

20 tags on 18 distinct image IDs (was 15 tags / 14 IDs at 21:10).
`securi-web-check:bindfix2-20261213` and
`securi-web-check:bindfix2-20261213-arm64` share ID `42ca3c7b56fa`, and
`securi-poc-basic:rebuild2-20261213-amd64` and
`securi-poc-basic:rebuild3-20261213-amd64` share ID `00abf73b6b75`.
`Unique` is from `docker system df -v` at about 21:20 JST; multi-tag IDs
show one row there, so the shared unique size is listed on both tags.

| Repository:tag | Image ID | Size | Unique (df -v) | Created (JST) | Disposition |
|---|---|---|---|---|---|
| `securi-poc-basic:rebuild6-20261213-amd64` | `48877f926f6f` | 328MB | 1.609MB | 2026-12-13 21:18:43 | Current (newest poc-basic) — keep |
| `securi-web-check:bindfix2-20261213` | `42ca3c7b56fa` | 2.14GB | 1.022GB (shared ID) | 2026-12-13 21:17:11 | Current (newest web-check) — keep |
| `securi-web-check:bindfix2-20261213-arm64` | `42ca3c7b56fa` | 2.14GB | 1.022GB (shared ID) | 2026-12-13 21:17:11 | Current (newest web-check) — keep |
| `securi-engine:staged6-20261213-amd64` | `11772846d244` | 381MB | 55.21MB | 2026-12-13 21:16:28 | Current (newest engine) — keep |
| `securi-engine:staged5-20261213-amd64` | `b8a671247d0d` | 381MB | 55.2MB | 2026-12-13 21:11:01 | Prior — keep for now (not in stale set) |
| `securi-poc-basic:rebuild5-20261213-amd64` | `4e153a5e618f` | 328MB | 1.756MB | 2026-12-13 21:09:42 | Prior — keep for now (not in stale set) |
| `securi-poc-basic:rebuild4-20261213-amd64` | `98c720f8d594` | 328MB | 1.756MB | 2026-12-13 21:08:52 | Prior — keep for now (not in stale set) |
| `securi-engine:staged4-20261213-amd64` | `9cc8220cf52b` | 381MB | 55.2MB | 2026-12-13 21:08:46 | Prior — keep for now (not in stale set) |
| `securi-engine:staged3-20261213-amd64` | `29b7ae81a571` | 381MB | 2.376kB | 2026-12-13 21:00:17 | **Stale — deletion candidate (approval-gated)** |
| `securi-engine:staged2-20261213-amd64` | `e416f171ac37` | 381MB | 2.378kB | 2026-12-13 21:00:17 | **Stale — deletion candidate (approval-gated)** |
| `securi-poc-basic:rebuild3-20261213-amd64` | `00abf73b6b75` | 328MB | 1.728MB (shared ID) | 2026-12-13 21:00:06 | Coupled tag — see note below |
| `securi-poc-basic:rebuild2-20261213-amd64` | `00abf73b6b75` | 328MB | 1.728MB (shared ID) | 2026-12-13 21:00:06 | **Stale — deletion candidate (approval-gated)** |
| `securi-engine:staged-20261213-amd64` | `61b0e226b66a` | 381MB | 1.503MB | 2026-12-13 20:56:27 | **Stale — deletion candidate (approval-gated)** |
| `securi-web-check:bindfix-20261213` | `c7cde446f1f0` | 2.14GB | 1.022GB | 2026-12-13 20:51:24 | Prior web-check — keep for now (not in stale set) |
| `securi-poc-basic:rebuild-20261213-amd64` | `e32d2a4acdfc` | 328MB | 1.615MB | 2026-12-13 20:46:10 | **Stale — deletion candidate (approval-gated)** |
| `securi-poc-basic:w231-amd64-smoke` | `9ae7eca38578` | 328MB | 1.548MB | 2026-12-13 20:30:10 | Keep for now (not in stale set) |
| `securi-poc-basic:amd64-smoke` | `930f3a0c2c15` | 328MB | 1.374MB | 2026-12-13 20:06:38 | Keep for now (not in stale set) |
| `securi-browser-replay:local` | `43ae7159d922` | 3.35GB | 11.21MB | 2026-12-13 20:04:51 | Keep (only browser-replay image) |
| `securi-m1-browser:local` | `9b025a5fa22b` | 3.6GB | 11.21MB | 2026-12-13 12:37:11 | Keep (only m1-browser image) |
| `securi-portfolio:fb9b9eb89d41678a2696657f140d04b97f49c1fcba516c227a003e162597f7be` | `598bf1b0ca8a` | 404MB | 58.16MB | 2026-12-13 12:31:28 | Keep (only portfolio image) |

Note on `bindfix` unique size: `docker system df -v` at 21:10 listed
`securi-web-check:bindfix-20261213` (`c7cde446f1f0`) at 1.797GB unique.
At about 21:20 it lists both `bindfix` and `bindfix2` at 1.022GB unique
each (shared-size accounting shifted when `bindfix2` appeared). The
nominal `docker images` sizes (2.14GB each) are unchanged.

### `docker system df` (21:20:11 JST)

```text
TYPE            TOTAL     ACTIVE    SIZE      RECLAIMABLE
Images          28        1         23.02GB   2.581GB (11%)
Containers      1         1         6.64MB    0B (0%)
Local Volumes   3         0         2.002GB   2.002GB (100%)
Build Cache     284       21        17.12GB   8.457GB
```

Reading: total image IDs rose from 24 (21:10) to 28, consistent with the
4 new securi IDs (`rebuild6`, `staged6`, `staged5`, `bindfix2`). Image
size drifted between passes in this update (22.83GB at 21:19:47 to
23.02GB at 21:20:11) while the image count stayed at 28, so totals are
still moving under active builds. Only 1 image was active. Nothing was
pruned.

### Containers (`docker ps -a`, 21:20 JST)

Unchanged from the 21:10 snapshot: 1 container,
`ee6ec2197072` (`securi-juice-lab`, `bkimminich/juice-shop:latest`,
Up 15 minutes, 6.64MB, `127.0.0.1:3000->3000/tcp`). No container was
using any securi image.

### Deletion candidates — unchanged, approval-gated, NOT deleted

No deletion was performed and no new candidate is designated here. The
stale set from the 21:10 snapshot stands as-is:

- `securi-poc-basic:rebuild-20261213-amd64` (`e32d2a4acdfc`, 328MB nominal, 1.615MB unique)
- `securi-poc-basic:rebuild2-20261213-amd64` (`00abf73b6b75`, 328MB nominal, 1.728MB unique if both tags on this ID are removed; coupled with `rebuild3` on the same ID)
- `securi-engine:staged-20261213-amd64` (`61b0e226b66a`, 381MB nominal, 1.503MB unique)
- `securi-engine:staged2-20261213-amd64` (`e416f171ac37`, 381MB nominal, 2.378kB unique)
- `securi-engine:staged3-20261213-amd64` (`29b7ae81a571`, 381MB nominal, 2.376kB unique)

Total unique reclaimable from this set is still about 5MB (shared layers
are retained by the current `rebuild6` / `staged6` images). Deletion
requires explicit approval. The proposed commands in the snapshot above
were NOT run and are not re-issued by this update.

### Summary (21:20 JST update)

- Securi tags: 20 tags / 18 image IDs. Newest are
  `securi-poc-basic:rebuild6-20261213-amd64` (`48877f926f6f`, 21:18:43),
  `securi-engine:staged6-20261213-amd64` (`11772846d244`, 21:16:28), and
  `securi-web-check:bindfix2-20261213` / `:bindfix2-20261213-arm64`
  (`42ca3c7b56fa`, 21:17:11).
- Also new since 21:10: `securi-engine:staged5-20261213-amd64`
  (`b8a671247d0d`, 21:11:01). Already noted at 21:10: `rebuild5`,
  `rebuild4`, `staged4`.
- Stale deletion candidates (approval-gated, none deleted, unchanged):
  `rebuild-20261213-amd64`, `rebuild2-20261213-amd64`,
  `staged-20261213-amd64`, `staged2-20261213-amd64`,
  `staged3-20261213-amd64` — about 5MB unique reclaimable in total.
- Running containers: 1 (`securi-juice-lab`), unchanged.
- Disk at 21:20:11 JST: 23.02GB images (28 total), 17.12GB build cache
  (284 entries, 8.457GB reclaimable), 2.002GB volumes.

## Addendum — 2026-12-13 21:36 JST (after the 21:20 JST update)

Append-only note. The sections above are unchanged. No image,
container, volume, or build-cache deletion was performed by this
addendum. The stale-deletion candidates above remain approval-gated.

### `staged7` provenance confirmed, but stale (W3-295)

- `securi-engine:staged7-20261213-amd64`: image ID `7b333973999e`
  (`sha256:7b333973999e3f47b7784f30b8af578a195f8163aa61cbfaa3078e0861891430`),
  381MB, amd64.
- Provenance CONFIRMED against staged v4. The in-image manifest
  `ab9d4fd2` matches v4 with a 50/50 hash match.
- But `staged7` is STALE against current `poc/src` (W3-295). Seven
  modules differ:
  - `carpathian-projection`
  - `web-assets`
  - `web-audit`
  - `web-detailed-response`
  - `web-dnssec-unbound`
  - `web-feodo-cache`
  - `web-js-analysis`
- The v4 match does not make `staged7` current, because v4 itself does
  not match current `poc/src`. Do not cite `staged7` as the current
  candidate.

### `rebuild7` basic staleness — pending (W3-302)

- The staleness check for `rebuild7` (basic) is pending (W3-302).
- No staleness verdict for `rebuild7` is recorded in this addendum.

### Restage v5 to `staged8` — in flight (W3-301)

- The v5 restage and the `staged8` rebuild are in flight (W3-301).
- The deployment candidate stays undetermined until W3-301 completes.
- `staged8` digest: TBD. No digest is recorded here yet.

### Web-check `bindfix2` — arm64 only

- `securi-web-check:bindfix2-20261213` and
  `securi-web-check:bindfix2-20261213-arm64` share image ID
  `42ca3c7b56fa`, as listed in the 21:20 JST update above.
- `bindfix2` is arm64-only. There is no amd64 `bindfix2` image.


## Addendum — 2026-12-13 21:41 JST (staged8)

Append-only note. The sections above are unchanged. No image,
container, volume, or build-cache deletion was performed by this
addendum.

### `securi-engine:staged8-20261213-amd64`

- Image ID: `sha256:7dce51eb7f303e175a21a2d0b280abafdde6926200c68128e8d4e3c72a68503a`
- Size: 381MB, amd64.
- Provenance: staged v5 manifest
  `ea51f88ad225bbf21e210fb396ca79a1184b65ef139d29fb6929002b66ae1c69`.
- Verification: 50 files / 41 modules, 0 mismatches.
- Snapshot time: 21:34:44.
- Smoke test: PASS (healthz 200, 401 unauthenticated, healthy in
  about 6s, container removed).
- Drift closed: 8 modules vs v4.
- Caveat: W3-316 regex-residual edits after the snapshot may re-stale
  `web-assets` / `web-js-analysis` — recheck pending.

## Addendum — 2026-12-13 21:40 JST (rebuild8)

Append-only note. The sections above are unchanged. No image,
container, volume, or build-cache deletion was performed by this
addendum.

### `securi-poc-basic:rebuild8-20261213-amd64`

- Image ID: `sha256:2c38a5615ecf85cc70659fe9457c4346de133d0b23e6fa08d5a968adf17f32c6`
- Snapshot: 2026-12-13 21:40:15 JST. Includes W3-316 regex fixes
  (`web-assets` `9cf76a91…`, `web-js-analysis` `6664ec8d…`).
- Drift closed: 8 drifted modules closed vs `rebuild7`.
- Smoke test: PASS (`/healthz` 200, HEALTHCHECK healthy in 6s,
  container removed).
- Caveat: W3-333 mask-failclosed edits will re-stale `web-assets` /
  `web-js-analysis`; `rebuild9` planned after W3-333.

## Addendum — 2026-12-13 21:55 JST (web-check bindfix2)

Append-only note. The sections above are unchanged. No image,
container, volume, or build-cache deletion was performed by this
addendum.

### `securi-web-check:bindfix2-20261213` (42ca3c7b56fa, arm64)

- Verdict: CLEAN vs tree (W3-339).
- Hash-match: `server.js`, `package.json`, `healthcheck.js`,
  `yarn.lock`, plus `api/` and `public/` — 90 files.
- `dist` differs only in build-path and session-key embedding.
  Host `dist` is excluded by `.dockerignore`.
- `Dockerfile` is not in the image by design. Image history
  directive-match: PASS.
- Caveat: `docker-compose.yml` modified 21:19 JST postdates the
  image. It targets `securi-web-check:local` with `build: .`,
  not the `bindfix2` tag.
- Caveat: amd64 still blocked. QEMU SIGILL; Rosetta broken
  (W3-294). Native amd64 or CI recommended.

## Addendum — 2026-12-13 21:59 JST (rebuild9)

Append-only note. The sections above are unchanged. No image,
container, volume, or build-cache deletion was performed by this
addendum.

### `securi-poc-basic:rebuild9-20261213-amd64`

- Image ID: `sha256:7b523e15a3a5dc76cfa615b8b311169c8fbf385512ffca9eb89a4cda87612ebd`
- Size: 328MB, amd64. Created: 2026-12-13 21:54:59 JST.
- Snapshot: 2026-12-13 21:54:26 JST (stability gate).
- Verification: 46-file allowlist, 0 mismatches (`web-assets`
  `adaccaa2…`, `web-js-analysis` `aa97eeae…`, `web-tls-checks`
  `da4765be…`, `web-eol` `72a52a3d…`).
- Markers W3-333 / W3-344 / W3-324 present in image.
- Smoke test: PASS (`/healthz` 200, HEALTHCHECK healthy in 6s,
  container removed).
- Requires synthetic `PORTFOLIO_BASIC_CREDENTIALS` (`rebuild8`
  control identical).
- Caveat: W3-355 R1 backtick fix may postdate the snapshot —
  drift recheck pending.
- Engine `securi-engine:staged9-20261213-amd64` not yet built
  (W3-352 waiting R1).
