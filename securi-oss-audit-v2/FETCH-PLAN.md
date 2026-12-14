# Fetch plan — vendored trees (N21 prep, draft only)

- Date: 2026-12-13
- Status: **draft only — no fetch was executed, `tools/fetch-vendored.sh`
  was not edited, and no placement was changed by this task.**
- Decision gate: [APPROVAL-DECISION-SHEET.md](APPROVAL-DECISION-SHEET.md)
  item (a2) — vendor vs submodule vs exclude+fetch. This file prepares
  the exclude+fetch option. It decides nothing.
- Inputs read: `tools/fetch-vendored.sh`,
  [GIT-NESTED-INVENTORY.md](GIT-NESTED-INVENTORY.md),
  [APPROVAL-DECISION-SHEET.md](APPROVAL-DECISION-SHEET.md) (a2),
  [APPROVALS-PENDING.md](APPROVALS-PENDING.md) §1, the eight trees
  themselves (read-only: `du`, `git ls-files`, `git check-ignore`,
  README greps). No `git fetch`, `clone`, `checkout`, or script run
  (including `DRY_RUN=1`) was performed for this plan.

## State-change warning (read first)

The inventory baseline no longer matches the disk. The inventory
recorded a workspace with **no root `.git`** and **8 nested `.git`
directories**. At drafting time the workspace root **is** a git
repository (`origin` `https://github.com/uptoy/securi.git`, branch
`feature/own-host-env`, HEAD `ad52c90b`), and `find . -name .git`
returns only the root `.git`. No nested `.git` remains.

Current placement, measured read-only at drafting time:

| Tree (rel. root) | Tracked now? | Ignored? | Tracked files now |
|---|---|---|---:|
| `http-observatory/` | yes (vendored) | no | 82 |
| `retire.js/` | yes (vendored) | no | 198 |
| `web-check/` | yes (vendored) | no | 354 |
| `WhatWeb/` | yes (vendored) | no | 1,942 |
| `tools/juice-shop/` | no | yes (`.gitignore:65`) | 0 |
| `tools/nikto/` | no | yes (`.gitignore:66`) | 0 |
| `tools/nuclei-templates/` | no | yes (`.gitignore:67`) | 0 |
| `tools/testssl.sh/` | no | yes (`.gitignore:69`) | 0 |

So a placement change has already happened outside this task: the
four root trees are now ordinary tracked files, and the four
`tools/` trees remain excluded. Every "proposed fetch entry" below
for a root tree therefore means a **future flip** (untrack/remove
first, then fetch) and needs the owner's (a2) line. It does not
describe the current state. Resolving why/when the nested `.git`
directories were removed is **UNCONFIRMED** in this plan.

## Master table (all 8 trees)

Sizes: "Tracked / worktree / `.git`" are the inventory's 2026-12-13
pre-init measurements. "Worktree now" is a fresh `du -sh` at drafting
time (nested `.git` gone, so smaller). "Tracked now" is the root
repo's tracked bytes for root trees.

| Tree | Tracked (inv.) | Worktree (inv. → now) | `.git` (inv.) | Fetch URL / source in tree | Proposed entry (pin) | Exclude+fetch default? |
|---|---|---|---|---|---|---|
| `tools/nuclei-templates/` | 46.1 MiB, 15,107 files | 101M → 83M | 18M, shallow | Script `URLS[0]`; README links confirm org | **exists**: `b26700f` | yes — status quo |
| `tools/juice-shop/` | 31.6 MiB, 1,500 files | 886M → 867M | 19M, shallow | Script `URLS[1]`; README clone line confirms | **exists**: `9fdb1f8` | yes — status quo |
| `tools/testssl.sh/` | 15.5 MiB, 99 files | 22M → 16M | 6.6M, shallow | Script `URLS[2]` (`drwetter`); README points to `testssl` org — see §testssl | **exists**: `f14f661` | yes — status quo |
| `tools/nikto/` | 2.1 MiB, 80 files | 2.9M → 2.3M | 560K, shallow | Script `URLS[3]`; README clone line confirms | **exists**: `312645d` | yes — status quo |
| `http-observatory/` | 25.2 MiB, 81 files | 101M → 96M (25M tracked now) | 5.5M, full | Inventory remote `origin`; README clone line confirms | proposed: `8b59e6e` (full pin §below) | yes, after script extension + `.dockerignore` preservation |
| `retire.js/` | 19.9 MiB, 235 files | 116M → 101M (18M tracked now) | 14M, full | Inventory remote `origin`; README links only, no clone line | proposed: `4325385` | yes only with owner bundle policy (discard vs regenerate) |
| `web-check/` | 20.4 MiB, 397 files | 1.2G → 1.2G (21M tracked now) | 29M, full | Inventory remote `origin` only; no README in tree, `package.json` has no `repository` field | proposed: `d7b2ea8`, tag `2.4.7` | **explicit opt-in only** — see Web-Check note |
| `WhatWeb/` | 18.0 MiB, 1,942 files | 35M → 23M (23M tracked now) | 12M, full | Inventory remote `origin`; README has wiki/links, no clone line | proposed: `d279d930`, tag `v0.6.4` | yes, after script extension |

No `.gitmodules` exists anywhere in the workspace (searched
read-only). There is no submodule source to reuse. Every URL above
comes from exactly one of: the fetch script, the inventory's
recorded `origin` remote, or an in-tree README/`package.json`
pointer. The per-tree sections say which.

## Per-tree detail

Existing script shape (for reference, unchanged): parallel arrays
`NAMES`/`URLS`/`HEADS`, `dir="$ROOT/tools/$name"`, fresh path
`git clone <url> <dir>` then `checkout <pin>`, reuse path refuses a
dirty checkout, then `git fetch origin` and `checkout <pin>`. Pins
in the script are short (7 chars). Full pins from the inventory are
given below for any future 8-entry implementation.

### 1. `tools/nuclei-templates/` — already covered

- Size: 46.1 MiB tracked (15,107 files); worktree 101M at inventory,
  83M now; `.git` 18M (shallow) at inventory. Largest file count.
- Source: script `https://github.com/projectdiscovery/nuclei-templates.git`,
  pin `b26700f` (full `b26700ffefd642a4934a70c309169b2db02bcd49`, branch
  `main`). README badges/links confirm the `projectdiscovery` org.
  Upstream ships no `.gitignore` (inventory-confirmed; still absent).
- Proposed entry: none needed. Keep the existing entry byte-identical
  if the script is ever extended.
- Default: **exclude+fetch (status quo)** per (a2) sheet and inventory.
- Risks: upstream re-signs templates constantly ("chore: sign
  templates"), so any vendor copy churns. Fetch needs network; a
  15k-file tree is the slowest fresh clone. Version pinning matters:
  templates and engine versions must stay paired — pin drift breaks
  scans silently. Fresh-clone path in the current script is a full
  clone, not shallow; aligning it to shallow is a separate decision.

### 2. `tools/juice-shop/` — already covered

- Size: 31.6 MiB tracked (1,500 files); worktree 886M → 867M now
  (dominated by `node_modules/`, `build/`, `logs/`); `.git` 19M
  (shallow) at inventory.
- Source: script `https://github.com/juice-shop/juice-shop.git`, pin
  `9fdb1f8` (full `9fdb1f8f09d13bf12b18219ace3d8f7c3d77222f`, branch
  `master`). README setup confirms both clone spellings
  (`--depth 1` and full).
- Proposed entry: none needed.
- Default: **exclude+fetch (status quo)**. Lab/benchmark target only;
  no `poc/src` runtime reference (inventory).
- Risks: worktree bulk lives outside git (`node_modules`); a fetch
  restores source only, not installed dependencies — the lab still
  needs its install step (**UNCONFIRMED** whether any securi script
  automates that). Network + disk needed for a fresh clone.

### 3. `tools/testssl.sh/` — already covered, URL discrepancy noted

- Size: 15.5 MiB tracked (99 files); worktree 22M → 16M now;
  `.git` 6.6M (shallow) at inventory. License GPL-2.0.
- Source: script `https://github.com/drwetter/testssl.sh.git`, pin
  `f14f661` (full `f14f6610b86fa76735ec935a9b9d165e1eec51ee`, branch
  `3.3dev`). The in-tree `Readme.md` instead points at the `testssl`
  org (`https://github.com/testssl/testssl.sh`, clone example
  `git clone --depth 1 https://github.com/testssl/testssl.sh.git
  --branch 3.3dev`). Whether `drwetter/testssl.sh` redirects to the
  org repo, and whether pin `f14f661` resolves identically under
  both names, is **UNCONFIRMED** (no network check in this task).
  The script's URL + pin pair is the recorded authority; do not
  silently rewrite it to the org URL.
- Proposed entry: none needed. Keep byte-identical.
- Default: **exclude+fetch (status quo)**.
- Risks: `3.3dev` is a development branch — output formats may change
  between pins. GPL-2.0 copy must not enter securi history under
  vendor. Network needed for fresh clone.

### 4. `tools/nikto/` — already covered

- Size: 2.1 MiB tracked (80 files); worktree 2.9M → 2.3M now;
  `.git` 560K (shallow) at inventory. Smallest tree.
- Source: script `https://github.com/sullo/nikto.git`, pin `312645d`
  (full `312645d873478a77986627ab1fc8cffe595e85d4`, branch `main`).
  README clone/docker lines confirm `sullo/nikto`.
- Proposed entry: none needed.
- Default: **exclude+fetch (status quo)**.
- Risks: upstream timestamp commits churn any vendored copy.
  Runtime needs `program/nikto.pl` present, so scans fail until
  fetch runs on a fresh clone (`poc/src/modes.mjs` path). Network
  needed for fresh clone.

### 5. `http-observatory/` — proposed (root tree, currently vendored)

- Size: 25.2 MiB tracked (81 files) at inventory, 82 files / 25M
  tracked now; worktree 101M → 96M now; `.git` 5.5M (full) at
  inventory. License MPL-2.0. HEAD `8b59e6e` dates to 2024-10-22.
- Source: inventory `origin`
  `https://github.com/mozilla/http-observatory.git` (branch `main`).
  README confirms with an explicit clone line
  (`git clone https://github.com/mozilla/http-observatory.git`) and
  a deprecation banner (archived, no further updates; replacement is
  MDN's `mdn-http-observatory`).
- Proposed entry (future flip only): name `http-observatory`, URL
  above, full pin `8b59e6e1cef14221b6ba75a59a5005dd4bd930b4`
  (short `8b59e6e` in script style), root-relative path
  `http-observatory` (needs the `PATHS` array, §Proposed shape).
  Fresh-clone form proposed in the inventory: depth-1 clone +
  depth-1 fetch of the full SHA + checkout.
- Default: **exclude+fetch after extending the script** (inventory
  and (a2) sheet agree), but only after the untracked
  `.dockerignore` (92 bytes, build context for
  `tools/httpobs/Dockerfile.local`) is preserved in securi-owned
  `tools/httpobs/`. At drafting time that file **is tracked now**
  (`git ls-files` lists it; a flip to exclude must not delete the
  securi copy without a replacement plan). Exact destination name
  (`http-observatory.dockerignore` was proposed) is **UNCONFIRMED**.
- Risks: upstream is deprecated/archived — the pin may become
  unfetchable from the canonical remote if GitHub archives or
  renames it (**UNCONFIRMED**). A clean re-fetch without the
  `.dockerignore` step silently breaks the local Docker build.
  `poc` otherwise reads stored results JSON, not a live checkout,
  so runtime impact is mainly the build.

### 6. `retire.js/` — proposed, bundle policy required (root tree, currently vendored)

- Size: 19.9 MiB tracked (235 files) at inventory, 198 files / 18M
  tracked now; worktree 116M → 101M now; `.git` 14M (full) at
  inventory. License Apache-2.0. Describe at inventory HEAD:
  `6.1.1-17-g4325385` (branch `master`).
- Source: inventory `origin`
  `https://github.com/RetireJS/retire.js.git`. README links to
  `RetireJS/retire.js` trees but contains no clone line, so the
  `.git` URL itself rests on the inventory remote record.
- Proposed entry (future flip only): name `retire.js`, URL above,
  full pin `432538543ac16b1ab3c1d22f89a103d50624a130`
  (short `4325385`), root-relative path `retire.js`.
- Default: **exclude+fetch only with an owner bundle policy**
  (inventory: "submodule, or exclude+regenerate — owner picks").
  The (a2) sheet's exclude+fetch default does not settle this tree
  alone. At inventory time three generated bundles
  (`chrome/extension/js/service_worker.js`,
  `chrome/extension-no-func/js/service_worker.js`,
  `dist/firefox/js/service_worker.js`, +337 lines each) were dirty
  with new DOMPurify advisories from a local rebuild. At drafting
  time the tree is clean in the root repo with no diff on those
  paths, and the runtime file `repository/jsrepository-v5.json`
  (663,257 bytes) is present and tracked. Whether the refreshed
  bundles were kept, discarded, or regenerated during the placement
  change is **UNCONFIRMED** — verify bundle content against pin
  `4325385` before approving any flip (no network check here).
- Risks: upstream auto-updates `jsrepository` data frequently, so
  pins go stale fast and advisory coverage silently regresses.
  Regenerate (`./build_chrome.sh` → `npm install` + builds) needs
  network and dirties the tree by design; discard loses the local
  advisory refresh. The script's dirty guard blocks both until the
  policy is recorded.

### 7. `web-check/` — proposed, explicit opt-in only (root tree, currently vendored)

> **Web-Check explicit-opt-in note.** Do not add `web-check/` to any
> fetch script, and do not clean or re-fetch it, on the strength of
> the general exclude+fetch default. The (a2) sheet requires a
> separate explicit owner choice for this tree: vendor,
> submodule-on-fork, or exclude+patchset. Silence is not consent,
> and a bare pin checkout destroys securi hardening (below).

- Size: 20.4 MiB tracked (397 files) at inventory, 354 files / 21M
  tracked now; worktree 1.2G → 1.2G now (dominated by
  `node_modules/`, `dist/`, `.astro/`); `.git` 29M (full) at
  inventory. Largest worktree. License MIT. Version `2.4.7`
  (`package.json`), tag `2.4.7` at inventory HEAD.
- Source: inventory `origin`
  `https://github.com/Lissy93/web-check.git` (branch `master`) —
  **inventory-only; UNCONFIRMED in-tree**. The tree contains no
  README, and `package.json` carries only `homepage`
  `https://web-check.xyz` with no `repository` field. Treat the URL
  as recorded-but-uncorroborated until a network check confirms it.
- Proposed entry (future flip only, patchset mandatory): name
  `web-check`, URL above, full pin
  `d7b2ea8b04de30d533373bcc213e5a21f9562c2b` (short `d7b2ea8`, tag
  `2.4.7`), root-relative path `web-check`, **plus** a securi-owned
  patchset applied after every checkout (inventory proposed
  `tools/web-check/securi-hardening-2.4.7.patch`; exact path
  **UNCONFIRMED**) and a guard design that whitelists exactly the
  patched files on re-runs.
- Hardening at stake (verified present at drafting time): five
  files modified at inventory (`.dockerignore`, `Dockerfile`,
  `docker-compose.yml`, `fly.toml`, `server.js`; +30/−3) — loopback
  default bind (`WEB_CHECK_BIND`, default `127.0.0.1`, still at secretscan:allow
  `server.js`), `USER node` in the Dockerfile (still present),
  `.env` in `.dockerignore`, loopback-only compose port with
  memory/log limits. Because the tree is now tracked clean, whether
  the tracked copies still equal the hardened versions in all five
  files is **UNCONFIRMED** beyond the two greps above — diff against
  pristine `d7b2ea8` before any flip.
- Default: **no default — explicit opt-in required** (see box above).
- Risks: highest of the eight. A silent clean re-fetch re-exposes
  the service on all interfaces (the exact SSRF/bind risk the patch
  removes). `node_modules` (1.2G worktree) is not restored by fetch;
  install/build steps are separate. The script's dirty-tree abort
  would block the patched tree on every re-run without a whitelist
  redesign.

### 8. `WhatWeb/` — proposed (root tree, currently vendored)

- Size: 18.0 MiB tracked (1,942 files) at inventory, 1,942 files /
  23M tracked now; worktree 35M → 23M now; `.git` 12M (full) at
  inventory. License GPL-2.0. Tag `v0.6.4` at inventory HEAD;
  README confirms "Latest Release: v0.6.4".
- Source: inventory `origin`
  `https://github.com/urbanadventurer/WhatWeb.git` (branch
  `master`). README/INSTALL point to the `urbanadventurer` org and
  wiki but contain no clone line, so the URL rests on the inventory
  remote record.
- Proposed entry (future flip only): name `WhatWeb`, URL above,
  full pin `d279d93042d034f3fd29d5a893d44ccc0595d3f8`
  (short `d279d930`, tag `v0.6.4`), root-relative path `WhatWeb`.
  Tree was clean at inventory; cleanest of the four proposed flips.
- Default: **exclude+fetch after extending the script**
  (reference-only at runtime — `render.mjs` marks it
  「参考のみ・reference-only」, not executed).
- Risks: GPL-2.0 reference-only code in securi history serves no
  runtime need (inventory). Ruby plugin set (1,800+ plugins) makes
  fresh clones slow relative to value. Network needed for fetch.

## Proposed script shape (4 → 8) — not implemented

No script edit is proposed for execution in this task. If the owner
approves exclude+fetch for the four root trees at (a2), the inventory
extension plan is the baseline: add a parallel `PATHS` array of
root-relative paths (`tools/nuclei-templates`, `tools/juice-shop`,
`tools/testssl.sh`, `tools/nikto`, `WhatWeb`, `http-observatory`,
`web-check`, `retire.js`), append the four URLs/full pins above,
keep the existing four entries byte-identical, use shallow fresh
clones (depth-1 clone + depth-1 fetch of the full SHA + checkout),
and add the post-checkout hooks (`.dockerignore` restore,
`web-check/` patchset apply, `retire.js/` bundle policy). The
current script cannot place root trees correctly because it
hard-codes `tools/$name`. Review any implementation with
`DRY_RUN=1` before a real run. Two open design points stay with the
owner: whether the existing four fresh paths also become shallow,
and the `web-check/` dirty-guard whitelist design.

Because the root trees are tracked today, any flip additionally
needs untrack/remove steps plus `.gitignore` entries for the root
paths (none exist today — `git check-ignore` confirms all four root
trees are not ignored). That flip is a placement change and is out
of scope here.

## Risks (all trees)

- **Network (required, not optional).** Exclude+fetch means a fresh
  clone has no working scans until fetch succeeds (runtime paths in
  `poc/src/modes.mjs`: nuclei `http/`, `nikto/program/nikto.pl`,
  `testssl.sh/testssl.sh`, `retire.js/repository/jsrepository-v5.json`).
  Offline work, GitHub outage/rate-limit, or a renamed/archived
  upstream (http-observatory deprecation; testssl `drwetter` vs
  `testssl` org) breaks reproduction. Shallow-fetching an arbitrary
  SHA also depends on server support for fetching reachable commits
  by SHA — **UNCONFIRMED** for each remote; no network probe was run.
- **Version pinning.** The script pins short SHAs; full SHAs (given
  above) should be authoritative in any 8-entry version. Pins freeze
  advisory/template data: nuclei templates, retire.js
  `jsrepository`, and nikto content all go stale silently, while
  testssl `3.3dev` output may drift between pins. Juice Shop fetch
  restores source only, not `node_modules`. Never float a pin to
  `latest`/branch head without a deliberate bump + smoke checks.
- **Dirty-tree guard.** The script aborts on any uncommitted change
  and on an existing non-git directory. That protects local patches
  but blocks `web-check/` (by design) and `retire.js/` regeneration.
  Never bypass it with `checkout --`/`clean` before preserving state.
- **License exposure.** Vendoring GPL-2.0 ×3 (testssl, WhatWeb,
  nikto), MPL-2.0 (http-observatory), and Apache-2.0 (retire.js)
  into securi history exposes full copies if the repo ever becomes
  public. Exclude+fetch avoids those copies; the four root trees
  tracked today already carry that exposure — flag for (a2)/(e).

## UNCONFIRMED list

1. Why/when nested `.git` directories were removed and root trees
   tracked (outside this task; no evidence read).
2. `testssl.sh` canonical remote (`drwetter` script URL vs `testssl`
   org README URL) and pin equivalence.
3. `web-check/` clone URL in-tree (inventory-only; no README, no
   `repository` field).
4. `web-check/` tracked copies equal hardened versions in all five
   files (only `server.js` bind + Dockerfile `USER node` grepped).
5. `retire.js/` bundle state vs pin `4325385` (kept/discarded/
   regenerated unknown).
6. `http-observatory/` `.dockerignore` securi-owned destination name.
7. `web-check/` patchset path and guard whitelist design.
8. Shallow-by-SHA server support per remote; archived-upstream
   fetchability (http-observatory).
9. Whether any securi script automates post-fetch installs
   (juice-shop / web-check `node_modules`).

## Approval gate and next steps

Implementing any proposed entry needs the owner's explicit (a2)
line in [APPROVAL-DECISION-SHEET.md](APPROVAL-DECISION-SHEET.md):
exclude+fetch per directory (mixed dispositions allowed), the
`web-check/` explicit choice (vendor / submodule-fork /
exclude+patchset), the `retire.js/` bundle policy, and the
`http-observatory/` `.dockerignore` placement. Until that line
exists: do not edit `tools/fetch-vendored.sh`, do not run it, and
do not untrack or clean any tree.

Read-only reproduction for reviewers:

```bash
du -sh http-observatory retire.js web-check WhatWeb \
  tools/juice-shop tools/nikto tools/nuclei-templates tools/testssl.sh
git ls-files -- http-observatory retire.js web-check WhatWeb | wc -l
git check-ignore -v tools/juice-shop tools/nikto \
  tools/nuclei-templates tools/testssl.sh
find . -name .gitmodules   # expect: no output
grep -n "NAMES\|URLS\|HEADS" tools/fetch-vendored.sh   # expect: 4 entries
```



