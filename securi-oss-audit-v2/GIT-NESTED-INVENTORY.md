# Nested git inventory — securi workspace (read-only)

> **【履歴】** 本書は `securi-oss-audit-v2/` の時点記録（履歴コーパス）です。現行の主張は [docs/INDEX.md](../docs/INDEX.md) の正本で確認してください。承認状態は [APPROVAL-REGISTRY](../docs/operations/APPROVAL-REGISTRY.md)、インフラの数値は [INFRASTRUCTURE](../docs/operations/INFRASTRUCTURE.md) が正本です。本文の数値や主張は、記録された時点のものとして読んでください。

- Date: 2026-12-13
- Scope: `<home>/Desktop/securi` (the whole workspace tree).
- Method: read-only only — `find -name .git`, `git -C <dir> remote -v`,
  `branch --show-current`, `rev-parse HEAD`, `log -1`, `status --porcelain`,
  `ls-files`, `config --get remote.origin.url`, `du -sh`, file reads.
  No `git init`, no fetch/pull/checkout, no edits to any nested repo.
- Purpose: decision input for owner approval (a) in
  APPROVALS-PENDING.md（未追跡の参照先: `securi-oss-audit-v2/APPROVALS-PENDING.md`）
  §1 (vendor vs submodule vs exclude+fetch). This file decides nothing;
  the disposition still needs the owner's explicit approval line.

## Verdict in one line

The workspace root is **not** a git repository. It contains exactly
**8 nested `.git` directories** (all ordinary directories, none are
`.git` files / worktree pointers, none have submodules of their own).
Three of the eight working trees are dirty, which blocks every
disposition until resolved. `tools/nuclei-templates/.gitignore`
absence is **confirmed** (upstream ships none). Four shallow tools are
already pinned by `tools/fetch-vendored.sh`; the other four nested
repos are not covered by that script.

## Counts (noise separated)

| Scope | `.git` count |
|---|---:|
| Whole tree, `find -name .git` | 8 |
| Under any `node_modules/` | 0 |
| `.git` files (worktrees/submodule pointers) | 0 |
| Root `<home>/Desktop/securi/.git` | absent (no repo) |
| `poc/` subtree | 0 |
| `securi-oss-audit-v2/` subtree | 0 |
| Python venvs (`tools/httpobs-venv/`, `tools/wapiti-venv/`) | 0 |

All 8 hits are first-class upstream checkouts listed below. Nothing
under `node_modules/` is a git repo, so there is no hidden-repo noise:
a future `git add` would only meet the 8 embedded repos in this file.

## The 8 nested repositories

Remote fetch and push URLs are identical (`origin`) in every case.

| Path (rel. to workspace root) | Remote (`origin`) | Branch | HEAD (short) | Describe / tag at HEAD | Shallow | Tree dirty? | Tracked files | Tracked size* | Worktree size | `.git` size | Own `.gitignore` |
|---|---|---|---|---|---|---|---:|---:|---:|---:|---|
| `http-observatory/` | `https://github.com/mozilla/http-observatory.git` | `main` | `8b59e6e` | — | no | yes: 1 untracked | 81 | 25.2 MiB | 101M | 5.5M | yes (9 lines) |
| `retire.js/` | `https://github.com/RetireJS/retire.js.git` | `master` | `4325385` | `6.1.1-17-g4325385` | no | yes: 3 modified | 235 | 19.9 MiB | 116M | 14M | yes (16 lines) |
| `tools/juice-shop/` | `https://github.com/juice-shop/juice-shop.git` | `master` | `9fdb1f8` | — | yes | no (clean) | 1,500 | 31.6 MiB | 886M | 19M | yes (72 lines) |
| `tools/nikto/` | `https://github.com/sullo/nikto.git` | `main` | `312645d` | — | yes | no (clean) | 80 | 2.1 MiB | 2.9M | 560K | yes (5 lines) |
| `tools/nuclei-templates/` | `https://github.com/projectdiscovery/nuclei-templates.git` | `main` | `b26700f` | — | yes | no (clean) | 15,107 | 46.1 MiB | 101M | 18M | **no — absent** |
| `tools/testssl.sh/` | `https://github.com/drwetter/testssl.sh.git` | `3.3dev` | `f14f661` | — | yes | no (clean) | 99 | 15.5 MiB | 22M | 6.6M | yes (32 lines) |
| `web-check/` | `https://github.com/Lissy93/web-check.git` | `master` | `d7b2ea8` | tag `2.4.7` | no | yes: 5 modified | 397 | 20.4 MiB | 1.2G | 29M | yes (63 lines) |
| `WhatWeb/` | `https://github.com/urbanadventurer/WhatWeb.git` | `master` | `d279d930` | tag `v0.6.4` | no | no (clean) | 1,942 | 18.0 MiB | 35M | 12M | yes (182 lines) |

\* Tracked size = sum of on-disk sizes of `git ls-files` entries
(dirty modifications included). It is what `vendor` would add, before
git compression. Totals: **19,441 tracked files, ~178.8 MiB tracked**
(sum of the eight rows), versus **~2.46 GB** of working trees once
`node_modules/`, `dist/`, `build/` and venv noise are counted, and
**~104 MiB** of `.git` directories. Every nested repo tracks its
branch upstream (`branch -vv` shows `[origin/<branch>]` for all 8);
no nested repo has submodule config or `160000` gitlink entries.

### Full HEAD pins (for submodule or fetch-script pinning)

| Path | Full HEAD | HEAD commit date | HEAD subject |
|---|---|---|---|
| `http-observatory/` | `8b59e6e1cef14221b6ba75a59a5005dd4bd930b4` | 2024-10-22 | deploy force-deprecation (#545) |
| `retire.js/` | `432538543ac16b1ab3c1d22f89a103d50624a130` | 2026-12-11 | Auto-update jsrepository: protobufjs … (#680) |
| `tools/juice-shop/` | `9fdb1f8f09d13bf12b18219ace3d8f7c3d77222f` | 2026-12-08 | Truncate super long PR bodies to avoid crashes |
| `tools/nikto/` | `312645d873478a77986627ab1fc8cffe595e85d4` | 2026-08-15 | chore: update program/.timestamp [skip ci] |
| `tools/nuclei-templates/` | `b26700ffefd642a4934a70c309169b2db02bcd49` | 2026-12-12 | chore: sign templates 🤖 |
| `tools/testssl.sh/` | `f14f6610b86fa76735ec935a9b9d165e1eec51ee` | 2026-11-25 | Merge pull request #3234 from testssl/nsc_cookie |
| `web-check/` | `d7b2ea8b04de30d533373bcc213e5a21f9562c2b` | 2026-12-02 | Bump version to 2.4.7 (tag `2.4.7`) |
| `WhatWeb/` | `d279d93042d034f3fd29d5a893d44ccc0595d3f8` | 2026-04-03 | Update version.rb (tag `v0.6.4`) |

## Confirmed: `tools/nuclei-templates/.gitignore` is absent

All of these were checked read-only on 2026-12-13:

- `ls tools/nuclei-templates/.gitignore` → `No such file or directory`.
- `git -C tools/nuclei-templates ls-files | grep gitignore` → only
  `http/exposures/configs/exposed-gitignore.yaml` (a template payload,
  not an ignore file). Upstream ships no `.gitignore` at this commit.
- `.git/info/exclude` exists but is only the stock commented template
  (no active patterns). `git check-ignore` therefore has nothing to
  apply; the checkout is clean simply because it has no generated junk.
- The root [.gitignore](../.gitignore) comment
  already records this ("except tools/nuclei-templates, which has no
  .gitignore"). That comment is accurate; one adjacent claim is not —
  see `tools/httpobs/` below.

Implication by disposition: under **submodule** or **exclude+fetch**
the absence is irrelevant (the nested repo governs itself, and
`tools/fetch-vendored.sh` checks it out clean). Under **vendor** the
root `.gitignore` patterns (`node_modules/`, `dist/`, `build/`, …,
which apply at any depth) become the only ignore rules for its 15,107
files, so the first-commit file-list review matters most there.

## Dirty trees — the blocker shared by all three dispositions

`git status --porcelain` (unstaged only; nothing is staged anywhere):

- `http-observatory/` — `?? .dockerignore` (untracked, 92 bytes:
  `venv/`, `.git/`, `__pycache__/`, `*.py[cod]`, caches). A local
  addition for the `tools/httpobs/Dockerfile.local` build, whose
  context is this checkout. A clean re-fetch would silently drop it.
- `retire.js/` — ` M chrome/extension-no-func/js/service_worker.js`,
  ` M chrome/extension/js/service_worker.js`,
  ` M dist/firefox/js/service_worker.js` (+337 lines each, +1,011
  total, insertions only). The diff adds new DOMPurify advisory
  entries (e.g. GHSA-qm7q-q8h9-jg8q) to three generated bundles — a
  data refresh from a local rebuild, not a hand-written patch.
  Discard-vs-regenerate must be decided before any pinning.
- `web-check/` — ` M .dockerignore`, ` M Dockerfile`,
  ` M docker-compose.yml`, ` M fly.toml`, ` M server.js`
  (+30/−3). These are deliberate securi hardening deltas: loopback
  default bind (`WEB_CHECK_BIND`, default `127.0.0.1` in `server.js`),
  `USER node` in the Dockerfile, `.env` added to `.dockerignore`,
  loopback-only compose port with memory/log limits. Plain
  exclude+fetch or a clean submodule checkout **loses them**;
  `tools/fetch-vendored.sh` would also abort on this dirty tree.

The other five trees are clean. `tools/fetch-vendored.sh` already
refuses to touch a dirty checkout (`error: … has uncommitted
changes; aborting`), so this behaviour is safe by construction.

## Existing re-fetch coverage (`tools/fetch-vendored.sh`)

The script covers **4 of the 8** nested repos, cloning if absent and
checking out a pinned commit otherwise. Every pin matches the
current HEAD exactly (verified 2026-12-13):

| Covered? | Path | Script pin | Current HEAD |
|---|---|---|---|
| yes | `tools/nuclei-templates/` | `b26700f` | `b26700f` |
| yes | `tools/juice-shop/` | `9fdb1f8` | `9fdb1f8` |
| yes | `tools/testssl.sh/` | `f14f661` | `f14f661` |
| yes | `tools/nikto/` | `312645d` | `312645d` |
| no | `http-observatory/` | — | `8b59e6e` |
| no | `retire.js/` | — | `4325385` |
| no | `web-check/` | — | `d7b2ea8` (2.4.7) |
| no | `WhatWeb/` | — | `d279d930` (v0.6.4) |

All four covered tools are shallow single-commit clones
(`--is-shallow-repository` = `true`; `.git/shallow` = HEAD). The four
uncovered repos are full clones. Choosing exclude+fetch therefore
requires extending the script from 4 to 8 entries (plus handling the
`web-check/` patches and the `retire.js/` bundles above).

## Neighbours that are not git repos (do not confuse with the 8)

- `tools/httpobs/` — no `.git`; contains only `Dockerfile.local`, a
  securi-owned wrapper whose Docker build context is
  `http-observatory/`. (The root `.gitignore` comment lumps
  `tools/httpobs` in with the nested checkouts; measured reality is
  that only `http-observatory/` itself is a repo.)
- `tools/retire/` — no `.git`; a small npm wrapper (`package.json`,
  `package-lock.json`, `node_modules/`), distinct from `retire.js/`.
- `poc/`, `securi-oss-audit-v2/`, `results/`, `tools/lab/` — no `.git`
  anywhere inside (full-tree `find` confirms the count of 8). These
  are securi's own sources/evidence and are what a first commit would
  track under every disposition.
- `tools/httpobs-venv/`, `tools/wapiti-venv/` — no `.git`; already
  named in the root `.gitignore`.

## How securi uses each nested repo (runtime weight)

From `poc/src/modes.mjs` and siblings (read-only grep):

- Runtime-required at scan time:
  `tools/nuclei-templates/http`, `tools/nikto/program/nikto.pl`,
  `tools/testssl.sh/testssl.sh`, `retire.js/repository/jsrepository-v5.json`
  (all resolved from the securi root). Under exclude+fetch a fresh
  clone has no working scans until the fetch step runs.
- `web-check/` — consumed as a local service ("web-check 2.4.7 local"
  in `web-check-bridge.*` / `web-check-adapter.*`); its dirty
  hardening patches are part of that local behaviour.
- `http-observatory/` — build context for `tools/httpobs/Dockerfile.local`;
  `poc` otherwise reads a stored results JSON, not a live checkout.
  Its HEAD is from 2024-10-22 ("deploy force-deprecation").
- `WhatWeb/` — reference-only (`render.mjs`: 「参考のみ・reference-only」),
  not executed.
- `tools/juice-shop/` — lab/benchmark target only (see `tools/lab/`
  logs); no reference from `poc/src`.

Licenses of the nested copies: `tools/testssl.sh/` GPL-2.0,
`WhatWeb/` GPL-2.0, `tools/nikto/` GPL (`COPYING`),
`http-observatory/` MPL-2.0, `retire.js/` Apache-2.0,
`tools/juice-shop/` MIT-style, `tools/nuclei-templates/` MIT,
`web-check/` MIT. See APPROVALS-PENDING §1/§5: anything vendored into
the securi repo is exposed in full if the repo is ever made public.

## Decision input: vendor vs submodule vs exclude+fetch, per repo

This is input for the owner's `(a)` approval, not the decision.
"Exclude" below means exclude + re-fetch via an extended
`tools/fetch-vendored.sh`.

| Path | Vendor cost / risk | Submodule fit | Exclude+fetch fit | Suggested default* |
|---|---|---|---|---|
| `tools/nuclei-templates/` | 46.1 MiB / 15,107 files; upstream re-signs templates constantly ("chore: sign templates"), so vendored history churns; no own `.gitignore` | Good, but shallow clone must be unshallowed first | **Already implemented** (pin `b26700f`, clean tree) | exclude (status quo) |
| `tools/testssl.sh/` | 15.5 MiB GPL-2.0 copied into securi history | Good (unshallow needed) | **Already implemented** (`f14f661`, clean) | exclude (status quo) |
| `tools/nikto/` | Only 2.1 MiB, but GPL + upstream timestamp commits churn history | Good (unshallow needed) | **Already implemented** (`312645d`, clean) | exclude (status quo) |
| `tools/juice-shop/` | 31.6 MiB tracked, 886M worktree; lab app + `node_modules` one mistake from the first commit | Unnecessary for a lab target | **Already implemented** (`9fdb1f8`, clean) | exclude (status quo) |
| `retire.js/` | 19.9 MiB Apache-2.0; captures dirty bundles as-is but embeds all upstream | Pins `4325385` cleanly **after** dirty bundles are resolved (discard or regenerate) | Needs new script entry + bundle policy (regenerate after fetch?) | submodule, or exclude+regenerate — owner picks bundle policy |
| `web-check/` | 20.4 MiB MIT; **only disposition that preserves the 5-file hardening patches for free**, but mixes 397 upstream files into securi history | Needs a fork carrying the patches, or post-checkout patch files | Loses patches as-is; needs script entry **plus** a securi-owned patchset applied after checkout | Explicit owner choice: vendor, submodule-on-fork, or exclude+patchset. Never silently clean. |
| `http-observatory/` | 25.2 MiB MPL-2.0 stale (2024) copy | Pins stale `8b59e6e` fine | Needs script entry; move `.dockerignore` into securi-owned `tools/httpobs/` first | exclude (after extending script) |
| `WhatWeb/` | 18.0 MiB GPL-2.0 reference-only code in history for zero runtime need | Overkill | Needs script entry (pin tag `v0.6.4`); tree is clean | exclude (after extending script) |

\* Suggested defaults are this inventory's recommendation only; the
binding choice is the owner's `(a)` line (mixed per-directory
dispositions are explicitly allowed there).

Aggregate trade-offs, for the approval discussion:

- **Vendor all 8:** +19,441 files / ~178.8 MiB tracked (GPL-2.0 ×3,
  MPL-2.0, Apache-2.0 included), simplest clone story, captures all
  dirty state — but upstream churn (template signing, timestamp
  commits, jsrepository auto-updates) becomes securi history forever,
  and a later flip to public exposes every vendored copy.
- **Submodule all 8:** smallest securi repo, exact pins, upstream
  history stays upstream — but the 4 shallow clones need unshallowing,
  the 3 dirty trees block registration, and a plain clone yields
  empty tool paths until `git submodule update --init` runs (which
  breaks the `poc/src/modes.mjs` runtime paths by default).
- **Exclude+fetch all 8:** smallest repo and no license copies; 4/8
  already done (status quo in `tools/fetch-vendored.sh`) — but the
  script must grow 4→8 pins, `web-check/` needs its patches extracted
  as a securi-owned patchset (the script aborts on dirty trees), and
  offline/no-fetch clones cannot run the affected scans.

### Pre-conditions before any `git init` (whichever disposition)

1. Resolve or preserve the three dirty trees: `web-check/` 5-file
   patchset, `retire.js/` 3 generated bundles, `http-observatory/`
   untracked `.dockerignore`. Do not `checkout --`/`clean` silently.
2. If exclude is chosen for any of the uncovered four, extend
   `tools/fetch-vendored.sh` to 8 pins first (pins in the table above).
3. Keep the root `.gitignore` untracked-secret posture and stage the
   first commit from an explicit path list, then inspect the staged
   list for embedded `.git` dirs — per APPROVALS-PENDING §1. The
   nuclei-templates `.gitignore` absence needs no fix under
   submodule/exclude; under vendor, rely on root patterns plus the
   staged-list review.

## Reproduction (read-only)

```bash
find <home>/Desktop/securi -name .git | sort   # 8 lines, listed above
git -C <home>/Desktop/securi/tools/nuclei-templates remote -v
git -C <home>/Desktop/securi/tools/nuclei-templates branch --show-current  # main
ls <home>/Desktop/securi/tools/nuclei-templates/.gitignore  # No such file
git -C <home>/Desktop/securi rev-parse --is-inside-work-tree  # fatal: not a git repository
```

## Fetch-extension plan: `tools/fetch-vendored.sh` 4→8 (plan only)

Status: **plan only — not implemented.** This section changes no
script. [tools/fetch-vendored.sh](../tools/fetch-vendored.sh)
is untouched (4 pins). Implementing any of this requires the owner's
explicit `(a)` approval line (exclude+fetch for the four below, plus
the per-repo hooks) before the script is edited.

### Target pins for the four uncovered repos

Re-verified 2026-12-13 (`rev-parse HEAD` matches §Full HEAD pins):

| New entry | Remote (`origin`) | Branch / tag | Full pin | Short pin (script style) | Clone today | Tree today |
|---|---|---|---|---|---|---|
| `WhatWeb/` | `https://github.com/urbanadventurer/WhatWeb.git` | `master`, tag `v0.6.4` | `d279d93042d034f3fd29d5a893d44ccc0595d3f8` | `d279d930` | full | clean |
| `http-observatory/` | `https://github.com/mozilla/http-observatory.git` | `main` | `8b59e6e1cef14221b6ba75a59a5005dd4bd930b4` | `8b59e6e` | full | dirty: untracked `.dockerignore` |
| `web-check/` | `https://github.com/Lissy93/web-check.git` | `master`, tag `2.4.7` | `d7b2ea8b04de30d533373bcc213e5a21f9562c2b` | `d7b2ea8` | full | dirty: 5-file patchset |
| `retire.js/` | `https://github.com/RetireJS/retire.js.git` | `master` (`6.1.1-17-g4325385`) | `432538543ac16b1ab3c1d22f89a103d50624a130` | `4325385` | full | dirty: 3 generated bundles |

The existing four entries and pins stay byte-identical:
`tools/nuclei-templates/` `b26700f`, `tools/juice-shop/` `9fdb1f8`,
`tools/testssl.sh/` `f14f661`, `tools/nikto/` `312645d`.

### Structural change the extension needs (when approved)

The current script hard-codes `dir="$ROOT/tools/$name"` over parallel
`NAMES`/`URLS`/`HEADS` arrays — correct for the existing four, all
under `tools/`. The four new repos sit at the workspace **root**, so
appending names alone would clone them into the wrong place. The
approved implementation should add a parallel `PATHS` array of
root-relative paths and use `dir="$ROOT/${PATHS[$i]}"`, with
`PATHS=(tools/nuclei-templates tools/juice-shop tools/testssl.sh
tools/nikto WhatWeb http-observatory web-check retire.js)` in the
existing order. Existing reuse behaviour (dirty-tree abort, then
`fetch origin`, then `checkout <pin>`) carries over unchanged; the
fresh-clone path for the new four uses the shallow form below
instead of the current full `git clone` (aligning the existing
four's fresh path to shallow is a separate owner decision, not
assumed here). Post-checkout hooks (§Preconditions) must be part of
the approved implementation, not manual afterthoughts: `web-check/`
patchset apply, `http-observatory/` `.dockerignore` restore, and
the owner's chosen `retire.js/` bundle policy.

### Shallow clone commands per repo (fresh clone, dir absent)

Depth-1 clone, then depth-1 fetch of the exact inventory SHA, then
checkout that SHA:

```bash
# WhatWeb/ — pin d279d930 (tag v0.6.4; --branch v0.6.4 is equivalent)
git clone --depth 1 --no-checkout https://github.com/urbanadventurer/WhatWeb.git WhatWeb
git -C WhatWeb fetch --depth 1 origin d279d93042d034f3fd29d5a893d44ccc0595d3f8
git -C WhatWeb checkout d279d93042d034f3fd29d5a893d44ccc0595d3f8

# http-observatory/ — pin 8b59e6e
git clone --depth 1 --no-checkout https://github.com/mozilla/http-observatory.git http-observatory
git -C http-observatory fetch --depth 1 origin 8b59e6e1cef14221b6ba75a59a5005dd4bd930b4
git -C http-observatory checkout 8b59e6e1cef14221b6ba75a59a5005dd4bd930b4

# web-check/ — pin d7b2ea8 (tag 2.4.7; --branch 2.4.7 is equivalent)
# Apply the securi patchset only after this checkout (§Preconditions).
git clone --depth 1 --no-checkout https://github.com/Lissy93/web-check.git web-check
git -C web-check fetch --depth 1 origin d7b2ea8b04de30d533373bcc213e5a21f9562c2b
git -C web-check checkout d7b2ea8b04de30d533373bcc213e5a21f9562c2b

# retire.js/ — pin 4325385
git clone --depth 1 --no-checkout https://github.com/RetireJS/retire.js.git retire.js
git -C retire.js fetch --depth 1 origin 432538543ac16b1ab3c1d22f89a103d50624a130
git -C retire.js checkout 432538543ac16b1ab3c1d22f89a103d50624a130
```

Reuse of an existing checkout mirrors the current script (run from
the securi root; the dirty check must pass first — see below):

```bash
git -C WhatWeb status --porcelain          # must print nothing
git -C WhatWeb fetch origin
git -C WhatWeb checkout d279d93042d034f3fd29d5a893d44ccc0595d3f8
git -C WhatWeb rev-parse HEAD              # must print the full pin
# …same four lines per repo, with its dir and full pin from the table…
```

Existing full clones stay full on this reuse path; replacing them
with shallow clones (delete + fresh clone above) is optional and
needs the dirty-tree preconditions resolved first either way.

### Dirty-tree preconditions (all must pass before any 8-pin run)

The script's existing guard — abort if `git -C <dir> status
--porcelain` prints anything — is retained for all 8 entries. That
blocks three of the four new repos today. Resolve in this order;
never `checkout --` or `clean` a dirty tree before its content is
preserved:

1. `WhatWeb/` — clean today; only re-verify `status --porcelain`
   is empty and `rev-parse HEAD` prints
   `d279d93042d034f3fd29d5a893d44ccc0595d3f8` immediately before the
   run. No other precondition.
2. `http-observatory/` — untracked `.dockerignore` (92 bytes;
   `venv/`, `.git/`, `__pycache__/`, `*.py[cod]`, caches,
   `Dockerfile.local`), load-bearing for the
   `tools/httpobs/Dockerfile.local` build whose context is this
   checkout. Precondition: copy it byte-identical into securi-owned
   `tools/httpobs/` (proposed name `http-observatory.dockerignore`;
   owner confirms placement), verify with `cmp`, and only then may
   the extended script restore it into the checkout after checkout.
   A clean re-fetch without this step silently drops it.
3. `web-check/` — **patchset caveat:** 5 modified files
   (`.dockerignore`, `Dockerfile`, `docker-compose.yml`, `fly.toml`,
   `server.js`; +30/−3) are deliberate securi hardening (loopback
   bind default, `USER node`, limits). A bare pin checkout loses
   them and the dirty guard aborts anyway. Preconditions: first
   extract the patchset to a securi-owned file
   (`git -C web-check diff > <patch>`, proposed
   `tools/web-check/securi-hardening-2.4.7.patch`, owner confirms
   path), verify it applies clean on a pristine `d7b2ea8` checkout
   (`git -C web-check apply --check <patch>`), then the tree may be
   cleaned for the fetch run. The approved script must re-apply the
   patchset after checkout on every run; re-runs therefore need
   the guard to whitelist exactly those 5 modified files (or reset
   them and re-apply) — that guard design is part of the approval,
   not an implementation detail to improvise. Post-run check:
   `status --porcelain` shows exactly those 5 ` M` lines, no more.
4. `retire.js/` — **generated-bundles caveat:** 3 modified files
   (`chrome/extension/js/service_worker.js`,
   `chrome/extension-no-func/js/service_worker.js`,
   `dist/firefox/js/service_worker.js`; +337 lines each,
   insertions only) are a local-rebuild data refresh (new DOMPurify
   advisories), not a hand-written patch — do not extract them as
   a patchset. The runtime file `repository/jsrepository-v5.json`
   is clean and unaffected either way. Owner picks one policy
   before the run: (a) **discard** — clean checkout of `4325385`,
   bundles revert to upstream-at-pin, tree clean afterwards; or
   (b) **regenerate after fetch** — `./build_chrome.sh` in the
   checkout (runs `npm install` + `npm run build` in `node/` and
   `chrome/build/`, rebuilding exactly `chrome/extension`,
   `chrome/extension-no-func`, and `dist/firefox`), accepting the
   regenerated bundles as the expected post-run state and
   re-checking their diff against pin `4325385`. Until the choice
   is recorded, this entry stays blocked.
5. Global gate, every run: for each of the 8 dirs,
   `status --porcelain` is empty (sole exception: the whitelisted
   `web-check/` patchset lines after application) and
   `rev-parse HEAD` equals the pin. Nothing is staged in any tree
   today; keep it that way.

### Sequence when approved (checklist)

1. Owner approval line for exclude+fetch on the four new repos,
   including the `web-check/` patchset path and guard design, the
   `http-observatory/` `.dockerignore` placement, and the
   `retire.js/` discard-vs-regenerate choice (§APPROVALS-PENDING
   §1). No script edit before this line exists.
2. Preserve state: securi-owned copy of the `http-observatory/`
   `.dockerignore`; extracted `web-check/` patchset (verified with
   `apply --check`); `retire.js/` policy recorded.
3. Implement the extension (`PATHS` array, 4 new entries, shallow
   fresh clones, post-checkout hooks); review with
   `DRY_RUN=1 tools/fetch-vendored.sh` and confirm the existing
   four entries print exactly the commands they print today.
4. Run it; verify all 8 `rev-parse HEAD` values equal their pins
   (`b26700f`, `9fdb1f8`, `f14f661`, `312645d`, `d279d930`,
   `8b59e6e`, `d7b2ea8`, `4325385`) and statuses match §Preconditions.
5. Smoke-check runtime paths: `retire.js/repository/jsrepository-v5.json`
   present, `web-check/` loopback-only bind intact,
   `tools/httpobs/Dockerfile.local` build context intact,
   `WhatWeb/` present (reference-only).
