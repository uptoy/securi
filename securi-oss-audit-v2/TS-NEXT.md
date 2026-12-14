# TS-NEXT — next TypeScript migration candidates (poc/src)

> **【使用禁止・履歴】** 本書は置換済みの草案で、時点記録です。現行の主張として引用しないでください。現行の正本は [docs/INDEX.md](../docs/INDEX.md) から辿ります。承認状態は [APPROVAL-REGISTRY](../docs/operations/APPROVAL-REGISTRY.md)、インフラの数値は [INFRASTRUCTURE](../docs/operations/INFRASTRUCTURE.md)、TypeScript の現行値は [TYPE-SAFETY](../docs/development/TYPE-SAFETY.md) と `docs/generated/` の実測JSONが正本です。本文は履歴として残しています（削除していません）。

Snapshot: 13 Dec 2026, 21:09 JST. Read-only audit; no code was changed.
Source of truth for house rules: [`poc/TYPESCRIPT.md`](../poc/TYPESCRIPT.md)
(strict, no `any` / `@ts-ignore` / `@ts-expect-error`; `.mts` checked by
`tsc --noEmit`, generated `.mjs` shipped alongside; no `@types/node`, so
`node:` modules are loaded by string-specifier dynamic import and narrowed
from `unknown`; shared types live only in `src/web-types.mts`).

## Headline findings

- Live count differs from `TYPESCRIPT.md` by one module. The document says
  38 `.mts` / 35 `.mjs`-only (52% migrated). At snapshot: 39 `.mts` /
  34 `.mjs`-only out of 73 `.mjs` in `poc/src/`.
- Cause: `web-abort` is now done (see verdicts). The document's 35-file list
  is therefore shown in full below with `web-abort.mjs` flagged DONE, so the
  doc basis and the live basis reconcile (38 + 35 = 39 + 34 = 73).
- Of the named high-value files, only `web-abort` is migrated. `probe`,
  `modes`, `web-score`, `web-ui`, and `render` are all still `.mjs`-only.
- Migration is actively landing in parallel (twin landed mid-audit; paired
  `.mjs` regenerated 21:08). Re-check for a sibling `.mts` immediately
  before starting any item below.

## Ranked next 5

Ranking = recommended order. Composite of size (lines, smaller first),
leaf-ness (outgoing local deps, especially deps still unmigrated), and
value (named files, prerequisites for unmigrated importers, family
closure). Importers = distinct importing files in `poc/{src,bin,tools,test}`
(see Method). "Out(unmig)" = outgoing local imports whose own `.mts` twin
does not yet exist.

| Rank | File | Lines | Importers (src/bin/tools/test) | Out (unmig) | Why here |
|---|---|---|---|---|---|
| 1 | `probe.mjs` | 356 | 2 (1/0/0/1) | 1 (0) | Named high-value; only named file with zero unmigrated deps (`policy.mjs` twin exists), fewest importers (sole src importer `modes.mjs`), mid size. Main cost is typing, not graph: 7 `node:` modules under the no-`@types/node` rule. |
| 2 | `normalize.mjs` | 11 | 8 (2/1/0/5) | 9 (0) | Smallest file; all 9 deps already migrated (`normalize/*.mts`), so it is a pure re-export barrel. Closes the normalize family — `TYPESCRIPT.md` calls it the sole remaining aggregator. Near-zero risk; do it as a quick win. |
| 3 | `web-mode-comparison.mjs` | 35 | 3 (2/0/0/1) | 0 (0) | Tiny pure-data leaf (4 exported constants, no functions, no `node:`). Prerequisite for both `web-ui.mjs` and `web-report.mjs`, two of its three importers. |
| 4 | `html.mjs` | 124 | 4 (2/0/0/2) | 0 (0) | Pure leaf (`scanHtml`, no `node:` imports, no local deps). Prerequisite for `modes.mjs` and `web-signals.mjs`. Dedicated tests exist (`html.test.mjs`). |
| 5 | `evaluate.mjs` | 475 | 11 (6/0/0/5) | 0 (0) | Highest-leverage leaf: zero deps, no `node:`, pure judgement functions feeding 6 src modules (`modes`, `render`, `web-tls-checks`, `web-mail`, `web-passive`, `web-tls`). Precondition below — freeze its 22 exports first. Alternate if refused: `exec.mjs` (386 lines, 3 importers, 0 deps, `modes` prerequisite; cost is 5 `node:` modules). |

Suggested order of attack is 2 → 3 → 1 → 4 → 5 by effort, but the rank
above is by value; 1 (`probe`) is the first substantive migration.

## Named-file verdicts

- `probe.mjs` — NOT migrated. Rank 1 above. Safety path (target restriction
  via `policy`, communication logging); migrate with zero behaviour change,
  gated by `probe.test.mjs` plus `modes` tests.
- `modes.mjs` — NOT migrated (520 lines, 5 importers: 0 src / 1 bin / 4 test;
  9 outgoing, 7 still unmigrated: `evaluate`, `exec`, `html`, `normalize`,
  `probe`, `web-advisories`, `web-tls`). A hub, not a leaf. Sequence it
  after ranks 1, 2, 4, 5 and `exec`, treating `web-advisories` / `web-tls`
  as `unknown` boundaries until they migrate. Not in the next 5.
- `web-abort.mjs` — DONE. `web-abort.mts` (140 lines) landed 13 Dec 21:08
  during this audit; generated `web-abort.mjs` (131 lines) is in place and
  `npx tsc --noEmit -p tsconfig.json` re-run at snapshot exits 0. This
  supersedes `TYPESCRIPT.md` (38/35 counts and its "no twin" note).
  Importers: 11 (3 src incl. `web-consent-watch.mts`, 7 `tools/lab` runners, 1 test).
- `web-score.mjs` — NOT migrated (997 lines, 13 importers: 5 src / 2 bin /
  6 test; 1 outgoing, already migrated `web-mode-policy`). Dependency-leaf
  but the largest file with the second-widest blast radius, and explicitly
  deferred by `TYPESCRIPT.md` pending display-rework settling (edited
  21:00 today). Revisit when that deferral lifts; inputs from its 5
  unmigrated src importers then need `unknown` + guard typing.
- `web-ui.mjs` — NOT migrated (444 lines, 3 importers; 4 outgoing, all
  unmigrated: `web-audit`, `web-mode-comparison`, `web-report`, `web-score`).
  Last among the named files: needs rank 3 plus score/report/audit
  boundaries first.
- `render.mjs` — NOT migrated (347 lines, 6 importers: 1 src (`sales`) /
  2 bin / 3 test; 4 outgoing, 3 unmigrated: `evaluate`, `normalize`,
  `web-score`). Smallest named file, but blocked on ranks 2 and 5 plus a
  `web-score` boundary. Sequence after `modes` planning, before `web-ui`.

## Full inventory — the 35 `.mjs`-only files per TYPESCRIPT.md

Sorted by lines ascending. "Imp" = distinct importing files;
breakdown is src/bin/tools/test. "Out(unmig)" = outgoing local imports
still unmigrated. Live `.mjs`-only count is 34: `web-abort.mjs` (marked
DONE) has gained its twin since `TYPESCRIPT.md` was written. Total for
the live 34: 12,966 lines. Probe script: `/tmp/ts_rank.py` (not committed).

| File (`poc/src/`) | Lines | Imp (src/bin/tools/test) | Out (unmig) | Status |
|---|---:|---|---|---|
| `normalize.mjs` | 11 | 8 (2/1/0/5) | 9 (0) | Rank 2 |
| `web-mode-comparison.mjs` | 35 | 3 (2/0/0/1) | 0 (0) | Rank 3 |
| `tls-reference.mjs` | 53 | 3 (1/1/0/1) | 0 (0) | Next tier |
| `web-feodo-cache.mjs` | 53 | 2 (1/1/0/0) | 1 (1) | |
| `web-carpathian-feed.mjs` | 58 | 1 (1/0/0/0) | 2 (2) | |
| `carpathian-projection.mjs` | 86 | 2 (1/1/0/0) | 0 (0) | Next tier |
| `target-lock.mjs` | 87 | 3 (0/2/0/1) | 0 (0) | Next tier |
| `kev.mjs` | 121 | 2 (0/0/0/2) | 1 (1) | |
| `html.mjs` | 124 | 4 (2/0/0/2) | 0 (0) | Rank 4 |
| `web-abort.mjs` | 131 | 11 (3/0/7/1) | 0 (0) | DONE (twin landed 21:08) |
| `web-eol.mjs` | 133 | 4 (1/2/0/1) | 1 (1) | |
| `web-detailed-response.mjs` | 141 | 4 (2/0/1/1) | 0 (0) | Next tier |
| `web-dnssec-unbound.mjs` | 143 | 1 (0/1/0/0) | 0 (0) | |
| `web-product-advisories.mjs` | 186 | 3 (1/1/0/1) | 1 (1) | |
| `web-reputation-feodo.mjs` | 199 | 1 (0/0/0/1) | 2 (2) | |
| `web-reputation.mjs` | 227 | 7 (4/1/0/2) | 0 (0) | |
| `web-dns.mjs` | 243 | 3 (2/0/0/1) | 0 (0) | Next tier |
| `web-audit-routes.mjs` | 341 | 3 (0/1/0/2) | 4 (4) | |
| `web-tls-checks.mjs` | 342 | 3 (2/0/0/1) | 2 (2) | |
| `render.mjs` | 347 | 6 (1/2/0/3) | 4 (3) | Named; after ranks 2, 5 |
| `probe.mjs` | 356 | 2 (1/0/0/1) | 1 (0) | Rank 1 |
| `exec.mjs` | 386 | 3 (1/1/0/1) | 0 (0) | Alternate rank 5; `modes` prereq |
| `web-mail.mjs` | 439 | 2 (1/0/0/1) | 2 (2) | |
| `web-ui.mjs` | 444 | 3 (1/1/0/1) | 4 (4) | Named; last |
| `evaluate.mjs` | 475 | 11 (6/0/0/5) | 0 (0) | Rank 5 (freeze first) |
| `modes.mjs` | 520 | 5 (0/1/0/4) | 9 (7) | Named; after ranks 1, 2, 4, 5 + `exec` |
| `web-audit.mjs` | 595 | 11 (2/1/0/8) | 22 (13) | Hub; last tier |
| `sales.mjs` | 612 | 2 (0/0/0/2) | 2 (1) | After `render` |
| `web-tls.mjs` | 650 | 4 (1/2/0/1) | 3 (2) | |
| `web-dynamic.mjs` | 806 | 3 (1/0/1/1) | 1 (1) | |
| `web-signals.mjs` | 822 | 10 (1/0/2/7) | 2 (1) | After `html` |
| `web-passive.mjs` | 878 | 10 (3/2/1/4) | 4 (3) | |
| `web-score.mjs` | 997 | 13 (5/2/0/6) | 1 (0) | Named; after deferral lifts |
| `web-advisories.mjs` | 1,014 | 15 (5/5/0/5) | 0 (0) | Widest blast; later tier |
| `web-report.mjs` | 1,042 | 8 (2/3/0/3) | 2 (2) | Largest; after `web-score` |

## Method (importer counts)

- Universe: 237 files under `poc/src` (`.mjs` + `.mts`), `poc/bin`,
  `poc/tools`, `poc/test`. An edge exists when a literal static or dynamic
  import specifier (e.g. `from './probe.mjs'`, `import('./x.mjs')`)
  resolves to a `poc/src` module. Counts are distinct importing files.
- `.mts` sources import via generated `.mjs` specifiers, so they are
  counted as importers of the `.mjs`; type-only imports from `.mts` are
  included when present. Variable-specifier dynamic imports and plain
  string mentions are missed — treat small counts as lower bounds.
- Line counts are physical lines (`wc -l` equivalent) at snapshot.

## Risk notes

1. Deferral conflict (main risk). `TYPESCRIPT.md` explicitly defers the
   judgement/display group (`web-score`, `web-report`, `web-ui`, `render`,
   `evaluate`, `modes`, `web-signals`, `web-audit`, `web-tls`) and the
   comms group (`web-passive`, `web-audit-routes`, `web-dynamic`, `exec`,
   `probe`) until display rework and crawl expansion settle, to avoid
   simultaneous change. Ranks 1 and 5 come from those groups, so their
   precondition is owner sign-off plus an interface freeze. If refused,
   fall back in order to `tls-reference.mjs` (53 lines; needs the
   `node:crypto` dynamic pattern), `carpathian-projection.mjs` (86 lines;
   `node:crypto` + `node:net`), and `target-lock.mjs` (87 lines; 5 `node:`
   modules, no src importers — value is hardening the lock path itself).
2. No `@types/node`. Static `node:` imports are barred in `.mts`
   (`TYPESCRIPT.md` house rule). Use the established pattern: string
   variable specifier + dynamic import + `isRecord` / `typeof` narrowing
   to a minimal local type (precedents: `normalize/common.mts`,
   `normalize/retire.mts`, `web-asset-reader.mts`). Cost concentrates in
   `probe` (dns/fs/http/https/net/path/tls), `exec`
   (child_process/fs/stream/util), `target-lock`. Ranks 2–5 pay none.
3. No escapes. `any`, `@ts-ignore`, `@ts-expect-error`, `@ts-nocheck` are
   banned; external data enters as `unknown` with runtime guards; shared
   types go in `web-types.mts` only, never per-file copies.
4. Ship both layers. Migration = new `.mts` + regenerated `.mjs` in the
   same `src/` layer (`build:ts`) + `typecheck` exit 0 + targeted tests.
   The VPS image copies generated `.mjs` only, so an `.mts` without its
   generated twin is undeployable.
5. Safety paths. `probe` (policy enforcement, comms log), `exec`
   (process-group kill, egress capture), and `target-lock` (filesystem
   lock) must migrate with zero behaviour change; gate on their dedicated
   tests (`probe.test.mjs`, `exec.test.mjs`, `target-lock.test.mjs`) plus
   dependent suites (`modes` tests for `probe`/`exec`).
6. Concurrent churn. During this audit `web-advisories.mjs` changed
   1,017 → 1,014 lines, `web-audit.mjs` was edited at 21:09, and the
   `web-abort` twin landed. Numbers above are a 21:09 JST snapshot —
   re-measure before acting, and check whether a ranked file has already
   been taken by a parallel slot.
7. Blast radius is importers, not deps, for breakage. Rank 5
   (`evaluate`, 11 importers) and `web-advisories` (15) need signature
   freezes even though their own deps are done; the generated `.mjs`
   keeps runtime specifiers stable, so importer edits should be zero.

## Recommended sequence beyond the top 5

`exec.mjs` → `tls-reference.mjs` → `web-dns.mjs` (243 lines, 0 deps;
unblocks `web-audit` / `web-mail`) → `web-detailed-response.mjs` →
`modes.mjs` → `render.mjs` → `web-score.mjs` (once its deferral lifts) →
`web-report.mjs` → `web-ui.mjs`. `web-advisories.mjs` (0 deps but
1,014 lines / 15 importers) slots in before `modes` only if a freeze of
its exports is agreed; otherwise leave it to the late tier with
`web-audit.mjs` (22 outgoing) and `web-passive.mjs`.
