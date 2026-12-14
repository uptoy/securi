# REMAINING delta — against REMAINING-2026-12-13.md

> **【使用禁止・履歴】** 本書は置換済みの草案で、時点記録です。現行の主張として引用しないでください。現行の正本は [docs/INDEX.md](../docs/INDEX.md) から辿ります。承認状態は [APPROVAL-REGISTRY](../docs/operations/APPROVAL-REGISTRY.md)、インフラの数値は [INFRASTRUCTURE](../docs/operations/INFRASTRUCTURE.md)、TypeScript の現行値は [TYPE-SAFETY](../docs/development/TYPE-SAFETY.md) と `docs/generated/` の実測JSONが正本です。本文は履歴として残しています（削除していません）。

Base file (not edited): `<home>/Desktop/securi/REMAINING-2026-12-13.md`
Method: read base file, then spot-checked the current tree (`poc/src`, `poc/test`, `poc/TYPESCRIPT.md`, `web-check/`, `.gitignore`, `tools/fetch-vendored.sh`, `poc/deploy/cloud-run/Dockerfile.basic`). Test results below are only what the tree itself records; no test suite was re-run for this delta.
Date: 2026-12-13 (tree state at writing).

## Classification set (8 classes used in this delta)

1. `DONE-VERIFIED` — code present and a passing result recorded in tree.
2. `DONE-CODE` — code present; no passing result recorded in tree.
3. `DOC-UPDATED` — documentation corrected to match tree at time of writing.
4. `CONFIG-FIXED` — config, ignore rule, or helper script present in tree.
5. `PARTIAL` — present but incomplete, or already drifted again.
6. `OPEN` — tree evidence still shows unresolved.
7. `BLOCKED-APPROVAL` — needs human approval or production reflection.
8. `UNVERIFIED` — cannot confirm from tree alone.

Item count: 8 changed items (sections 1–8). Unchanged remainders are listed at the end.

## 1. Phase2 asset wiring (I42, with I41 budget and I44 truncation check)

- Task: connect asset acquisition to the diagnostic body (`web-audit.mjs` had 0 asset calls).
- Old classification: `OPEN` (base B: "資産取得の診断配線（I42）。実装はありますが診断本体へ未接続です").
- New classification: `DONE-VERIFIED` (local tree only; production reflection stays `BLOCKED-APPROVAL`, see unchanged list).
- Evidence:
  - Imports: `poc/src/web-audit.mjs:15` (`fetchSameOriginAssets`), `:16` (`createPinnedAssetReader`), `:17` (`buildWebAssetChecksFromFetch`).
  - Budget gate (I41): `poc/src/web-audit.mjs:66` `assetBudgetForMode`; detailed-only, public tier 4 scripts / 1 MiB / 3000 ms, own-host tier 8 / 2 MiB / 8000 ms (`:66`-`:75` approx.).
  - Wiring (I42): `poc/src/web-audit.mjs:303`-`:325` — builds pinned reader only when `assetBudget.maxScripts > 0`, fetches same-origin assets, then `buildWebAssetChecksFromFetch(fetchResult)`; results merged into checks at `:364`.
  - Truncation check (I44): `poc/src/web-assets.mts:364` (`const truncated = raw["truncated"] === true`), with truncated/contentType handling around `:347`-`:377`.
  - Guard test: `poc/test/S7-active-scope.test.mjs:153` asserts the graph, the detailed-only gate, and pinned-reader properties.
- Test result recorded in tree: `poc/TYPESCRIPT.md:18` records target tests 230/230 passed; full suite 1155/1156 (see item 2 for the remaining failure).

## 2. S7 test failure (full suite 1155/1156)

- Task: resolve the one failing S7 test isolated in the full-suite count.
- Old classification: `OPEN` (implied by base "最終取り込み後の全体テスト再実行" not yet done).
- New classification: `OPEN` — not confirmed resolved by tree evidence.
- Evidence:
  - `poc/TYPESCRIPT.md:18`: "全スイートは1155 / 1156で、S7系の1件の失敗は別途対応中として切り分けている。"
  - S7 suites present: `poc/test/S7-active-scope.test.mjs` (216 lines, 10 tests incl. Trivy-cache `:98`, Dockerfile `:207`), `poc/test/S7-web-security.test.mjs` (481 lines).
- Test result recorded in tree: 1155/1156 with 1 S7 failure still open at last recorded update. Which specific test fails is not recorded in tree. Do not treat as resolved until a fresh full run records 1156/1156.

## 3. TYPESCRIPT.md counts

- Task: update stale counts (base said notation "3/89" while tree had reached 21 `.mts`).
- Old classification: `OPEN` (base B: "現行表記は3/89と古く").
- New classification: `PARTIAL` — updated once, already drifted again against live tree.
- Evidence:
  - Recorded in doc: `poc/TYPESCRIPT.md:13` — `.mts` 31, `.mjs` 65, migration 31/66 (47%); `:14` same ratio; tests `test/*.test.mjs` 70.
  - Live tree at delta time: `find poc/src -name "*.mts"` = 33, `*.mjs` = 68; `poc/test/*.test.mjs` = 73; `poc/bin/*.mjs` = 22 (matches doc).
  - Extra modules beyond doc list: `poc/src/normalize/nuclei.mts`, `poc/src/normalize/semgrep.mts` (doc `:24` still lists nuclei as unmigrated `.mjs`).
  - Opposite drift: doc `:13` says `web-check-bridge.mts` has no generated `.mjs` yet; live tree has both `poc/src/web-check-bridge.mts` and `.mjs`.
- Test result recorded in tree: `poc/TYPESCRIPT.md:18` — `tsc --noEmit` exit 0, target tests 230/230. Counts themselves need a refresh to 33/68/73 before being cited.

## 4. Trivy cache single-resolution

- Task: give Trivy one cache resolution (env override, else `~/.cache/trivy`), offline-fixed; stop using repo-local `tools/trivy-cache`.
- Old classification: `OPEN` (base A regeneration item covered Trivy DB ~1.9 GB with no single-resolution rule stated).
- New classification: `DONE-VERIFIED`.
- Evidence:
  - Internal path: `poc/src/modes.mjs:478` comment, `:479`-`:484` `resolveTrivyCacheDir` (`TRIVY_CACHE_DIR` first, else `join(homedir, '.cache', 'trivy')`), used at `:491` and passed as `--cache-dir` with `--skip-db-update --skip-policy-update` at `:498`.
  - Lab path: `poc/tools/lab/trivy-runner.mjs:217`-`:239` mirrors the same rule and gate.
  - Tests: `poc/test/lab-trivy-runner.test.mjs:229` (cache-resolution describe), `:239`, `:259`, `:272`; `poc/test/S7-active-scope.test.mjs:98` and `:108` (old `tools/trivy-cache` no longer used).
- Test result recorded in tree: covered by `poc/TYPESCRIPT.md:18` target-test pass (230/230); no separate pass line for this file alone.

## 5. Semgrep adapter (normalize + lab runner)

- Task: Semgrep JSON-to-finding adapter plus local-lab runner.
- Old classification: `OPEN` / absent from base detail (base C visits lab auto paths only as deferred decisions).
- New classification: `DONE-CODE`.
- Evidence:
  - Adapter: `poc/src/normalize/semgrep.mts` (+ generated `.mjs`); severity map ERROR→high, WARNING→medium, INFO→low with unknown→info; exported at `poc/src/normalize.mjs:11` (`normalizeSemgrep`).
  - Lab runner: `poc/tools/lab/semgrep-runner.mjs:1`-`:6` — local rules and allowed-root targets only, no external rulesets, no production scan (licensing not yet approved, per header).
  - Tests present: `poc/test/normalize-semgrep.test.mjs` (15 tests), `poc/test/lab-semgrep-runner.test.mjs` (25 tests).
- Test result recorded in tree: none specific to Semgrep; only the aggregate in `poc/TYPESCRIPT.md:18`.

## 6. web-check bind (loopback default)

- Task: web-check must not default to all-interfaces bind.
- Old classification: `OPEN` (safety exposure; base C/D treat vendored web-check as unintegrated).
- New classification: `CONFIG-FIXED`.
- Evidence:
  - `web-check/server.js:264`-`:266`: comment states loopback default; `const host = process.env.WEB_CHECK_BIND || '127.0.0.1'`, then `app.listen(port, host, ...)`.
  - Bridge side agrees: `poc/src/web-check-bridge.mts` default base URL `http://127.0.0.1:3001`; header states local-only, no `/api` aggregate call.
  - Caveat: `web-check/docker-compose.yml` publishes `3000:3000` without setting `WEB_CHECK_BIND`. Loopback bind is safe by default, but container port publishing will need an explicit `WEB_CHECK_BIND=0.0.0.0` decision if Docker use is intended. Bridge is also not yet imported by `web-audit` (header: integration is a later step), so this does not change the production diagnostic path.
- Test result recorded in tree: none recorded for bind specifically.

## 7. .gitignore policy + fetch-vendored script

- Task: define what is generated/secret/cache vs tracked source, and how vendored checkouts are repopulated.
- Old classification: `OPEN` (base A: regenerate on M1 for excluded `node_modules`, Trivy DB, venv; no repo policy file cited).
- New classification: `CONFIG-FIXED`.
- Evidence:
  - `.gitignore:1` states generated/secrets/caches only, source stays tracked.
  - Trivy/cache rules: `.gitignore:48` `.cache/`, `:49` `.trivy-cache/`, `:50` `.trivy/`, `:51` `poc/cache/`; Python venvs `:32`-`:36` area; secrets (`*.pem`, `*.key`, `.env*`) with explicit tracked-fixture exceptions (`!tools/testssl.sh/etc/*.pem` etc.).
  - `tools/fetch-vendored.sh:1`-`:15`: pins four tools — nuclei-templates `b26700f`, juice-shop `9fdb1f8`, testssl.sh `f14f661`, nikto `312645d`; reuses checkout if present, aborts on dirty tree, supports `DRY_RUN=1`.
- Test result recorded in tree: none (config/script presence only; script not recorded as executed).

## 8. Dockerfile COPY fix (explicit file list, no directory COPY)

- Task: `Dockerfile.basic` must ship only the web-diagnostic module graph, by explicit filename, with no diagnostic tools.
- Old classification: `OPEN` (base B production reflection blocked; S7 graph/COPY guard exists but suite still records 1 failure, item 2).
- New classification: `DONE-CODE` (statically consistent; final pass depends on item 2 fresh run).
- Evidence:
  - `poc/deploy/cloud-run/Dockerfile.basic:8`-`:12`: explicit `COPY --chmod=0444` file lists; `:9` includes the asset trio `web-asset-checks.mjs web-asset-reader.mjs web-assets.mjs`; no bare directory COPY; no apt/npm/pip/curl install steps.
  - Correctly omits `web-check-bridge.mjs` / `web-types.mjs`: bridge is not yet reachable from `bin/portfolio.mjs` (no import in `portfolio.mjs`, `web-audit-routes.mjs`, or `web-audit.mjs`); `web-types.mjs` runtime export (`isRecord`) is only imported by the bridge.
  - Guard test: `poc/test/S7-active-scope.test.mjs:207`-`:215` — asserts zero directory COPYs, shipped `.mjs` ⊆ reachable graph, and no tool/browser strings or installs in the Dockerfile; helper `imageContents` at `:137`.
- Test result recorded in tree: aggregate only (`poc/TYPESCRIPT.md:18`, 230/230 target, 1155/1156 full). Cannot confirm from tree alone that the `:207` test is the passing one vs the failing one in item 2.

## Unchanged remainders (no delta; old classification stands)

- Production reflection of Phase2 assets: `BLOCKED-APPROVAL`. RESUME still records `securi-portfolio:sakura-display-crawl3` as production (`RESUME.md:328`); wiring in item 1 is local-tree only until approved deploy.
- Base A blockers (preservation-commit lint errors, push, SSH host-key pinning), base C items (testssl auto-run, OCSP, freshness rule, VPS auto paths, Safari/reader checks, accuracy proof), base D approvals/licenses, base E parent-theme integration, base F doc alignment, base G Cloud Run/GCP cleanup: no tree evidence found that changes their classification. Re-verify each before acting.
- Base B design docs A16/A19–A26 and Lab items I36/I37/I38/I39/I40/I43/I45: not in the 8-item focus set; no delta claimed here.

## Summary counts

- Changed items covered: 8.
- New classes: DONE-VERIFIED 2 (items 1, 4); DONE-CODE 2 (items 5, 8); CONFIG-FIXED 2 (items 6, 7); PARTIAL 1 (item 3); OPEN 1 (item 2); DOC-UPDATED 0; BLOCKED-APPROVAL 0 in focus set (applies to production reflection remainder); UNVERIFIED 0.
- Next evidence needed: one fresh full-suite run recorded in tree (closes item 2, confirms items 1/4/8), and a TYPESCRIPT.md count refresh to 33 `.mts` / 68 `.mjs` / 73 tests (closes item 3 drift).
