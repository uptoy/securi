# TS-REMAINING25-TRIAGE — triage of the 25 unmigrated `src/*.mjs` modules

> **【使用禁止・履歴】** 本書は置換済みの草案で、時点記録です。現行の主張として引用しないでください。現行の正本は [docs/INDEX.md](../docs/INDEX.md) から辿ります。承認状態は [APPROVAL-REGISTRY](../docs/operations/APPROVAL-REGISTRY.md)、インフラの数値は [INFRASTRUCTURE](../docs/operations/INFRASTRUCTURE.md)、TypeScript の現行値は [TYPE-SAFETY](../docs/development/TYPE-SAFETY.md) と `docs/generated/` の実測JSONが正本です。本文は履歴として残しています（削除していません）。

Snapshot: 13 Dec 2026. Read-only triage ( `wc -l` + `grep` only; no source changed).
Input list: W3-305 / `poc/TYPESCRIPT.md` unmigrated set (48 `.mts` migrated of 73 logical
`src/` modules; 25 remain at 12,829 lines total). Companion decision doc:
[PROBE-EVAL-TS.md](PROBE-EVAL-TS.md) (owner approval pending, APPROVALS-PENDING §10 item j).

## Method and definitions

- **Lines:** `wc -l src/<name>.mjs` (includes comments/blanks).
- **Prod importers:** files under `src/`, `bin/`, or `tools/` with a static
  `from '…/<name>.mjs'` or dynamic `import('…/<name>.mjs')`, excluding the module itself.
  Dynamic imports matter: `bin/portfolio.mjs` loads `web-audit-routes`, `web-passive`,
  and `web-reputation` dynamically. Test importers are counted separately (`test/*.test.mjs`).
- **Exports:** `^export` declarations in the module.
- **Shipped:** reachable from the web/VPS staging roots (`bin/portfolio.mjs`,
  `bin/diagnose-shared.mjs` per `bin/stage-engine.mjs` `COMPONENTS`), minus its
  `FORBIDDEN` set (`src/modes.mjs`, `src/exec.mjs`, `src/probe.mjs`, `src/target-lock.mjs`,
  `bin/diagnose.mjs` — the CLI-only executables, also enforced by S7 tests).
  16 of the 25 ship in the web image (8,999 lines); 9 do not (3,830 lines).
- **Risk:** `HIGH` = implements a safety-critical primitive — filesystem locking,
  subprocess execution/kill, or DNS-pinned connecting (resolve once, connect to the
  pinned IP with `Host`/`servername`/`checkServerIdentity`, reject mixed public/private
  answers). `MEDIUM-HIGH` = gates that primitive or a public boundary without owning it.
  `MEDIUM` = DNS queries, shipped judgement, or large hub. `LOW` = pure/small render,
  projection, or validation with no network, process, or lock primitive.

## Full classification (sorted by recommended batch, then size)

| # | Module | Lines | Prod imp. | Tests | Exports | Shipped | Risk | Why (one line) |
|---|---|---|---|---|---|---|---|---|
| B1 | `probe` | 356 | 1 (`modes`) | 1 | 7 | No (FORBIDDEN) | **HIGH** | DNS pinning, TLS SNI/identity, redirect caps |
| B1 | `evaluate` | 475 | 6 | 5 | 22 | Yes | MEDIUM (blast) | Pure leaf, 0 deps; widest export surface |
| B2 | `target-lock` | 87 | 2 (`bin/`) | 1 | 1 | No (FORBIDDEN) | **HIGH** | `mkdir` lock claim + stale-PID reaping |
| B2 | `exec` | 386 | 2 | 1 | 7 | No (FORBIDDEN) | **HIGH** | Process-group spawn/kill, `lsof` egress sampling |
| B2 | `modes` | 969 | 1 (`bin/diagnose`) | 5 | 18 | No (FORBIDDEN) | **HIGH** | CLI hub: `spawnSync`, temp PEM/CRL writes, chains probe+exec |
| B3 | `web-eol` | 133 | 3 | 1 | 3 | Yes | LOW | Pure lifecycle projection over `web-advisories` |
| B3 | `web-product-advisories` | 186 | 2 | 1 | 2 | Yes | LOW | Pure-ish catalog projection + hash |
| B3 | `web-reputation` | 227 | 3 | 2 | 13 | Yes | LOW | Pure snapshot validation (licence/staleness) |
| B3 | `web-dns` | 243 | 2 | 1 | 3 | Yes | MEDIUM | `Resolver` record queries only; no connect/pin |
| B3 | `web-tls-checks` | 342 | 2 | 1 | 8 | Yes | LOW | Pure TLS display model over `evaluate` |
| B3 | `web-reputation-feodo` | 199 | 0 (entry-point CLI) | 1 | 6 | No | LOW | Operator `update`/`status` command; import runs nothing |
| B4 | `web-mail` | 439 | 1 | 1 | 3 | Yes | MEDIUM | `Resolver` SPF/DMARC/MX + DKIM key parse |
| B4 | `web-ui` | 444 | 2 | 1 | 1 | Yes | LOW | Pure page render (1 export) |
| B4 | `web-tls` | 753 | 3 | 1 | 8 | No | MEDIUM | Pure testssl-JSON judgement; CLI/archive tools only |
| B4 | `web-signals` | 822 | 3 | 7 | 3 | Yes | MEDIUM | Pure HTML/header inspection; size + 7 test files |
| B4 | `web-dynamic` | 806 | 2 | 1 | 7 | Yes | MEDIUM | Isolation contract + browser args; launches no browser itself |
| B4 | `render` | 347 | 3 | 3 | 6 | No | LOW | Pure report/prospect render + text lint |
| B4 | `sales` | 612 | **0** | 2 | 13 | No | LOW | Pure sales render + banned-phrase lint; **no prod caller** |
| B5 | `web-audit` | 612 | 3 | 8 | 4 | Yes | MEDIUM-HIGH | Web-engine hub (20 deps); owns no primitive, wires all |
| B5 | `web-passive` | 878 | 6 | 4 | 11 | Yes | **HIGH** | Shipped pinning twin of `probe` (pinned readers, 2nd TLS observe) |
| B5 | `web-score` | 997 | 7 | 6 | 17 | Yes | MEDIUM | Pure scoring/versioned method; 2nd-widest blast |
| B5 | `web-advisories` | 1,014 | **10** | 5 | 20 | Yes | MEDIUM-HIGH | `vm.Script` matcher + freshness gates; widest blast |
| B5 | `web-report` | 1,040 | 5 | 3 | 8 | Yes | MEDIUM | Pure HTML/PDF render; largest file |
| B5 | `web-audit-routes` | 341 | 1 (dynamic) | 2 | 1 | Yes | MEDIUM-HIGH | Public HTTP boundary: HMAC proofs, proof `Resolver` |

Also unbatched pending an owner decision: `kev` (121 lines, 0 prod importers, 2 test
files, 7 exports, LOW) — see "Orphans" below. Total check: 25 modules, 12,829 lines.

## Risk read-out

**HIGH (5): `probe`, `exec`, `target-lock`, `web-passive`, `modes`.**
`probe` and `web-passive` are the two pinning implementations (CLI-only vs shipped);
migrating one proves the pattern for the other, but `web-passive` (878 lines, 11 exports,
6 prod importers) must go last-tier with its own pinning freeze, never bundled with `probe`.
`exec` owns child lifecycle (own process group, group kill including orphaned grandchildren,
bounded output) — CLI-only, so a slip cannot reach the web image. `target-lock` is the
inverse shape: HIGH consequence, tiny surface (87 lines, 1 export, dedicated tests for
wait/timeout/stale-PID). `modes` is HIGH by centrality, not by primitive: it is the sole
production caller of `probe` + `exec`, runs `spawnSync` (OpenSSL CRL parsing), and writes
temp key material; it migrates last among CLI files, after its dependencies are typed.

**MEDIUM-HIGH (3): `web-audit-routes`, `web-advisories`, `web-audit`.**
`web-audit-routes` is the only module taking untrusted browser input directly (HMAC
proofs, short-lived leases, proof TXT `Resolver` with deadline + `cancel()`).
`web-advisories` runs its scanner pattern-set in `node:vm` (`codeGeneration` disabled for
strings and wasm) and its freshness predicates (`isKevCatalogFresh`) gate shipped verdicts;
at 10 prod importers it has the widest blast radius of the 25. `web-audit` owns no
primitive but composes 20 modules (including both pinning readers and `web-dynamic`);
any signature drift surfaces here, and it has the most test importers (8).

**MEDIUM (7): `web-dns`, `web-mail`, `web-dynamic`, `web-tls`, `web-signals`,
`web-score`, `web-report`.** `web-dns`/`web-mail` query records but never connect to
resolved addresses (no pinning) — the `ENODATA`/`ENOTFOUND`-only "no record" discipline
is the behaviour to freeze. `web-dynamic` defines the browser-isolation contract
(approved loopback origin, `--headless` isolation args, request-policy `decide` hook)
but contains no `child_process`/browser launch — execution stays with the injected
observer, which caps migration risk. The rest are pure judgement/render whose risk is
size (753–1,040 lines) and shipped blast, not primitives.

**LOW (9 + `kev`): `evaluate` (primitive-wise), `web-eol`, `web-product-advisories`,
`web-reputation`, `web-tls-checks`, `web-reputation-feodo`, `web-ui`, `render`, `sales`.**
All pure or operator-only. `evaluate` is the easiest migration technically (zero imports,
zero `node:` modules) yet rated MEDIUM above for blast: 22 exports consumed by 6 prod
modules across both CLI and shipped paths, so its shared types must land in
`web-types.mts` first (see PROBE-EVAL-TS §5).

## Orphans: decide before migrating (`kev`, `sales`)

- **`kev.mjs` (121 lines) — 0 production importers.** Only `test/normalize-common.test.mjs`
  and `test/web-kev.test.mjs` import it. Production KEV matching runs through
  `web-advisories.prepareKevCatalog` (used by `web-audit`, `bin/stage-engine.mjs`); `modes`
  never loads `kev.mjs`. Header says CLI-internal use, `refreshKev` operator-only.
- **`sales.mjs` (612 lines) — 0 production importers.** Only tests (`render.test.mjs`,
  `review-fixes.test.mjs`) import `salesInputFromSimpleRun`/`renderSalesReport`; no `bin/`
  entry point renders it. It depends on `render.mjs` (also unmigrated).

Recommendation: owner confirms **migrate vs retire vs wire-up** for both before Batch 4
spends effort on `sales`. If retired, the remaining set drops to 23 (12,096 lines) and
`render` loses its `sales` importer. `web-reputation-feodo.mjs` is *not* an orphan
despite 0 importers: it is a main-guard operator command (`update`/`status`), and its
shipped reading twin `web-feodo-cache.mts` is already migrated.

## Recommended order (batches)

House rules for every batch: strict TS, no `any`/`@ts-ignore`, no `@types/node`
(dynamically load `node:` specifiers and narrow from `unknown`), shared types only in
`web-types.mts`, ship `.mts` + generated `.mjs` together, gate = `npm run typecheck`
exit 0 + dedicated tests + full suite. One module per change for HIGH/MEDIUM-HIGH;
small LOW leaves in Batch 3 may run in parallel across owners (disjoint files).

- **Batch 0 — Freeze (no code).** Owner agrees the `probe` contract (PROBE-EVAL-TS §4)
  and `evaluate` contract (§5: all 22 exports, new `web-types.mts` additions). Also
  decides the `kev`/`sales` orphan question above. Nothing migrates before this.
- **Batch 1 — Owner-gated pair, sequential (per PROBE-EVAL-TS Option A).**
  `probe` first (356 lines; sole prod importer `modes`; only dep `policy` already migrated;
  CLI-only so web-image blast = none), then `evaluate` (475 lines; pure leaf, but freeze
  all 22 exports and land shared types first). Never in parallel, never bundled with
  `modes`. This is the decision PROBE-EVAL-TS asks the owner to tick (A/B/C/D).
- **Batch 2 — CLI-only safety remainder, sequential.** `target-lock` (87 lines; smallest
  HIGH, TS-NEXT fallback) → `exec` (386 lines) → `modes` (969 lines, last: after
  `probe`/`exec`/`evaluate`/`web-tls` types settle). All FORBIDDEN from the web image.
- **Batch 3 — Small shipped leaves.** `web-eol` (133) → `web-product-advisories` (186) →
  `web-reputation-feodo` (199, operator CLI) → `web-reputation` (227) → `web-dns` (243) →
  `web-tls-checks` (342, after `evaluate`). Dependents keep runtime-importing generated
  `.mjs` per house pattern, so `web-advisories` (Batch 5) does not block this batch.
- **Batch 4 — Mid-size judgement and render.** `web-mail` (439, after `web-dns`) →
  `web-ui` (444) → `web-tls` (753, CLI-only) → `web-dynamic` (806) → `web-signals` (822) →
  `render` (347) + `sales` (612) only if the orphan decision is "migrate"; `kev` (121)
  likewise only if "migrate" (cheap either way once decided).
- **Batch 5 — Large hubs last, one at a time, each with its own freeze.**
  `web-audit-routes` (341; boundary freeze: HMAC/lease/proof-resolver contract) →
  `web-audit` (612; hub wiring freeze) → `web-passive` (878; pinning freeze mirroring
  `probe`, shipped so full web suites gate) → `web-score` (997; `WEB_SCORE_METHOD`
  version freeze) → `web-advisories` (1,014; `vm` scanner + freshness freeze) →
  `web-report` (1,040; render-output freeze). Order within Batch 5 is by blast containment:
  leaves-of-hubs first, widest-blast `web-advisories`/`web-score` after their consumers'
  expectations are pinned by tests.

## What this means for the probe/evaluate owner decision

The triage does not change PROBE-EVAL-TS Option A; it confirms its premises with fresh
counts: `probe` = 1 prod importer, 1 migrated dependency, CLI-only (FORBIDDEN), dedicated
pinning test file; `evaluate` = 0 deps, 6 prod importers, 22 exports, 5 test files.
Two additions for the owner: (1) `evaluate`'s dependents in this set (`web-tls-checks`,
`web-mail`, `web-passive`, `render`, `web-tls`, `modes`) should not migrate before it —
Batch 1 placement satisfies this; (2) if the owner picks Option D (neither), the verified
next fallback is no longer only `target-lock`: Batch 3 leaves (`web-eol`,
`web-product-advisories`, `web-reputation-feodo`) are smaller and lower-risk, at the cost
of leaving both named deferral groups (comms + judgement) untyped.

## Evidence

- Lines: `wc -l` on all 25 under `poc/src/`; sum 12,829 (re-counted).
- Importers: `grep` for static `from '…/<name>.mjs'` and dynamic `import('…/<name>.mjs')`
  over `poc/src`, `poc/bin`, `poc/tools` (prod) and `poc/test` (tests).
- Risk greps: `spawn|execFile|spawnSync`, `Resolver`, `BlockList|checkServerIdentity|servername`,
  `node:vm`, lock identifiers. `web-dynamic` verified: no `child_process`/browser launch.
- Shipped set: `poc/bin/stage-engine.mjs` `COMPONENTS`/`FORBIDDEN`; dynamic imports in
  `poc/bin/portfolio.mjs`.
- Migrated baseline: `find poc/src -name '*.mts'` = 48; `poc/TYPESCRIPT.md` progress section.
