# Securi 3-tier audit — 簡易 / 詳細 / 本格 implementation status (code evidence)

Read-only code audit in `~/Desktop/securi`. Only this file was written.
Docs were used only to name the target spec; every status below is from code,
routes, deploy definitions, or runner gates. Live VPS flag values stored only
on the host (`/etc/securi/egress.env`, works-auth env) are **unverified** here.

## 0. Verdict in one page

| Tier (target spec) | Verdict | One-line reason |
|---|---|---|
| 簡易診断 `simple` | **implemented** (data-dependent rows partial) | UI radio → route mode → `auditMode='simple'` → passive checks + projection; PDF/HTML from same model |
| 詳細診断 `detailed` | **partial** (implemented in code, default-off stages in shipped images) | Same passive engine plus gated extras (assets, 2nd TLS, OCSP/CRL, crawl, Web-Check, replay); several extras require `PORTFOLIO_*=1` and are `0`/unset in every shipped Dockerfile/install script |
| 本格診断 (explicitly-permitted active diagnosis) | **unimplemented for production targets; disabled-by-design + hidden** | No UI/API mode, no production target policy, no staged worker; active scanners exist only behind loopback-exact gates in CLI/Lab (`http://127.0.0.1:3000/`, Juice Shop) | secretscan:allow

Answers to the two classification questions:

- Active scanners (ZAP/Nuclei/Wapiti/Nikto/WPScan) reachable only via Lab
  loopback? **Yes for ZAP/Nuclei/Wapiti/Nikto; WPScan not even there.**
  CLI `detail` and `poc/tools/lab/*-runner.mjs` both fail closed on
  non-loopback targets (evidence §6).
- Production general-user active scan impossible by design? **Yes.**
  Five independent locks must all change (§6.2). No single env flag enables it:
  there is no `PORTFOLIO_*` active-scan flag in `poc/bin/portfolio.mjs` at all.

Naming collision (important for reading diffs): three vocabularies coexist.

- Web/UI: `simple` / `detailed` (+ derived `public`, `public-simple`,
  `public-detailed`, `verified`, `challenge`) — `poc/src/web-audit-routes.mjs:16-17`.
- CLI/policy: `simple` / `tls` / `detail` / `internal` — `poc/bin/diagnose.mjs:27-32`,
  `poc/src/policy.mjs:85-107`. Web `detailed` ≠ CLI `detail`:
  `poc/src/policy.mts:76-92` maps `detailed -> detail` only as a caller
  conversion and marks `public*`/`verified` as `never` in PolicyMode.
- Consent: `passive-check` / `header-check` / `content-check` / `link-check` /
  `performance-check` — `poc/src/web-consent.mjs:22-28`. **No active kind exists.**

## 1. Frontend form modes (`poc/src/web-ui.mjs`)

Only two selectable diagnosis radios exist. There is no 本格 radio, button,
hidden field value, or query mode for active diagnosis.

- `MODE_LABELS` has exactly `simple: '簡易診断'`, `detailed: '詳細診断'`
  — `poc/src/web-ui.mjs:211`.
- `modeChoice()` renders `value="simple"` (checked) and `value="detailed"`
  (disabled unless `detailedAllowed`) — `poc/src/web-ui.mjs:213-227`,
  inputs at `:218` and `:222`. The comparison table has only 簡易/詳細 columns
  — `poc/src/web-ui.mjs:237-239`; rows authored in
  `poc/src/web-mode-comparison.mjs:1-31`.
- `targetForm()` shows the radio group only when public-checks is off;
  with `allowPublicChecks` it instead shows a `challenge` submit button
  (`value="challenge"`) — `poc/src/web-ui.mjs:266-271`.
- Ownership challenge flow posts `value="verified"` — `poc/src/web-ui.mjs:360-364`.
- Retry form strips `public-` prefix back to `simple`/`detailed`
  — `poc/src/web-ui.mjs:376-381`.
- Scope text shown to users excludes active work by design:
  "ログイン後の画面や下層ページ、外部スクリプトの実体、攻撃を用いた動作確認は診断範囲外です"
  — `poc/src/web-ui.mjs:343-352` (`:349`); public-checks FAQ:
  "侵入や悪用の再現を行う詳細診断は含みません" — `poc/src/web-ui.mjs:302-303`.
  (詳細の crawl of same-origin subpage headers is implemented behind a flag —
  see §5 — but the landing scope copy still says 下層ページ is out of scope.
  Code status ≠ copy; flagged as gap G9.)

UI mode values actually submittable: `simple`, `detailed`, `challenge`,
`verified`. `public` is never a form value; it is derived server-side (§2).

## 2. API / routes (`poc/src/web-audit-routes.mjs`)

Single HTTP surface, no REST versioning, no worker API:

- Routes: `GET /`, `GET /assets/audit-progress.js`,
  `GET|HEAD /results/:id[/report.html|report.pdf|status]`,
  `POST /results/:id/run`, `POST /diagnosis` — `poc/src/web-audit-routes.mjs:11`,
  `:193-205`, `:206-312`, `:313`.
- Accepted form modes:
  `FORM_MODES = {simple, detailed, public, verified, challenge}`,
  `REGISTERED_MODES = {simple, detailed}` — `:16-17`; rejected otherwise `:325`.
- Mode derivation at admission (`:326-352`):
  - `detailed` + `allowPublicLookup` + non-own target → internal `public-detailed` (`:340`);
  - `public` or non-allowlisted host → `public` (or `public-simple` if lookup+simple) (`:341-343`);
  - `verified` → `verified` (`:339`);
  - `challenge` → returns DNS TXT challenge page, creates no job (`:335-338`);
  - registered `detailed` on non-own target without public-detailed path → rejected (`:347-351`).
- Dispatch to engine (`:248-262`): `public-detailed→auditMode:'detailed'`,
  `public-simple→auditMode:'simple'`, registered modes pass through,
  `public`/`verified`/`challenge`-derived jobs pass **no auditMode** (undefined).
  `publicOnly=true` only for `public|public-simple|public-detailed` (`:251`);
  `verified` gets `targetHosts:[host]`, `publicOnly:false` (`:250`).
- `verified` additionally requires DNS TXT proof at run time:
  `hasProof(proofFor(host, owner))` else job fails — `:242-247`, `:162-186`.
- Consent admission gate (only if a store is configured) (`:368-427`):
  self-ticked checkbox records `authorized-agent` + `manual-review` +
  `allowedDiagnosisKinds:['passive-check']` (`:408-418`); detailed admission
  requires prior records with proof-verified method or a non-passive kind
  (`:385-398`); error copy at `:390`.
- PDF is rendered at job completion into memory:
  `record.pdf = renderAuditPdf(report, …)` — `:263-266`; served at
  `report.pdf` (`:305-307`), HTML via `renderAuditHtml` (`:309`).

There is no route, mode string, or query that reaches `runDetailLab`,
`runTls`, `runInternal`, or any `poc/tools/lab/*` runner. `createAuditRoutes`
imports only `createWebAudit` (passive engine) — `:6`, `:158`.

## 3. Backend modes — web engine (`poc/src/web-audit.mjs`)

`createWebAudit(...)` returns one async `(target, opts)` function; `opts` are
`{publicOnly, auditMode, leaseId, signal, consentRecord, targetHosts}`
— `poc/src/web-audit.mjs:263-266`, `:305`. All web tiers run the **same
passive pipeline** (pinned-address transport, DNS/mail, HTML signals, asset
GETs, optional crawl); tiers differ only by budgets/gates/projection:

| Internal combination | auditMode | publicOnly | Path in code |
|---|---|---|---|
| 登録 簡易 | `simple` | false | full pipeline, then `projectForMode` withholds non-SIMPLE rows (`:693-703`) |
| 登録 詳細 (explicit) | `detailed` | false | own-host only (`:310-312`); full pipeline + detailed extras |
| 登録 legacy (no mode sent) | undefined | false | `detailed = !publicOnly && auditMode!=='simple' && ownPage` (`:314`) — own-host legacy clients get detailed extras without explicit mode |
| 公開 limited | undefined | true | early return: HEAD-only checks + DNS + `limited-scope` row; no HTML, no assets, no Web-Check (`:423-432`) |
| 公開 簡易 | `simple` | true | `publicHtml=true` (`:316`); HTML signals, no https-category rows, projection applied |
| 公開 詳細 | `detailed` | true | `publicHtml=true`; smaller budgets (below); no replay, no own-script content inspection |
| verified (TXT-proved third party) | undefined | false | full includeHtml path (`:383`), `explicitMode=false`, `detailed=false` unless own host; no `auditMode` stamped on report (`:702`) |

Budget gates (all require explicit `auditMode==='detailed'`):

- Assets: `assetBudgetForMode` — 0 unless detailed; public 4 scripts/4 styles,
  own-host 8/8 — `poc/src/web-audit.mjs:69-79`; applied `:570-593`.
- Web-Check: `webCheckBudgetForMode` — empty unless detailed; public subset
  `dns, caa-records, mail-config, hsts, http-security, ssl, security-txt`
  (`:83-85`), own-host full `ALLOWED_WEB_CHECK_HANDLERS` (`:87-91`);
  executed only if `inspectWebCheck` (`:462-500`). Runs after the
  limited-scope return, so limited/public-simple never reach it (`:449-454`).
- Second TLS handshake (`observeSecondModernTls`): only if
  `inspectModernTls && (detailed || public-detailed)` — `:637-646`.
- Offline CRL: only if loader supplied **and** `auditMode==='detailed'`
  — `:617-631`.
- Detailed TLS rows (negotiated cipher, cert signature, revocation,
  OCSP staple): only `auditMode==='detailed'` — `:661-667`;
  cert evidence retained only in detailed — `:397-402`.
- Own-script content inspection (Retire body matching): only
  `inspectOwnScripts && detailed` — `:535-568`.
- Isolated replay: `replayAllowed = detailed && replayOwnPage is function`
  — `:531-533`, `:678-689` (offline fixture replay of saved material, not
  live browsing; row text says so — `:226-235`).
- Crawl: `inspectCrawl` + `crawlBudgetForMode` (detailed public 6 pages,
  own/legacy 10 pages depth 2, else 0) — `:596-614`,
  `poc/src/web-crawl.mjs:2-10`.
- Simple projection: `SIMPLE_IDS` allowlist in
  `poc/src/web-mode-policy.mjs:1-17`, applied by
  `poc/src/web-mode-projection.mjs:13-34`; simple reports carry
  `modeProjection` counts — `poc/src/web-audit.mjs:697-701`.
- Consent watch: started only when a record source is supplied; judgement is
  **host-scoped only — `allowedDiagnosisKinds` is explicitly not enforced on
  the web path** — `poc/src/web-audit.mjs:339-367` (`:353-355` comment + code).

Saved-CRL/offline mapping and TLS-reference gating: `:131-185`, `:623-665`.

## 4. Backend modes — CLI engine (`poc/src/modes.mjs`, `poc/src/policy.mjs`, `poc/bin/diagnose.mjs`)

Separate CLI universe, not imported by the web server closure (§7):

- `runSimple` (own-host only): fetch top page, redirect, cert, DNS, same-origin
  scripts → Retire CLI subprocess — `poc/src/modes.mjs:58-123`, Retire at
  `:125-155` (binary `TOOLS.retire` `:39`).
- `runTls` (own-host only): runs vendored testssl.sh once (30 min timeout),
  optional offline CRL — `poc/src/modes.mjs:653-699` (spawn `:665-674`).
  **Web detailed does not run testssl**; it uses in-process
  `passiveTlsChecks`/`detailed*Checks` (`poc/src/web-audit.mjs:660-667`).
  testssl wording in web recommendations is text only:
  `poc/src/web-tls-checks.mjs:18-19`, `:23-58`.
- `runDetailLab` (loopback-exact only): Nuclei/Wapiti/ZAP (+opt-in Nikto)
  via `labToolArgs` — `poc/src/modes.mjs:718-792`, `:794-818`.
  Defaults `DEFAULT_LAB_TOOLS=['nuclei','wapiti','zap']`, Nikto opt-in:
  `:721-723`. Nuclei tags allow `xss,sqli` but exclude dos/fuzz/intrusive/
  brute-force/oast/rce/…: `:724-729`. Wapiti modules fixed: `:731-733`.
  ZAP callbacks pinned loopback: `:737-741`, `:781-784`.
- `runInternal`: Trivy fs vuln scan, offline DB — `poc/src/modes.mjs:944-987`.
- Policy (`poc/src/policy.mjs`): `classifyTarget` yields own/lab/refused
  (`:48-81`); `assertModeAllowed` — simple/tls own-only (`:90-95`),
  detail only `http://127.0.0.1:3000` exact (`:96-103`, constants `:11-12`). secretscan:allow
  Error text states production active diagnosis needs separate approval
  (`:98`).
- CLI entry enforces the same plus live Juice Shop checks (lsof loopback-only
  listeners + version endpoint `20.5.0`) before detail runs —
  `poc/bin/diagnose.mjs:81-103`, `:167-183`. Only caller of the four
  `run*` functions is `poc/bin/diagnose.mjs:198-260` (grep-verified).
- `poc/bin/diagnose-shared.mjs` (the shared-engine CLI) calls only
  `createWebAudit` on the own target — `:12-26`; it is the CLI twin of the
  web 簡易/詳細 path, not of `detail`/`tls`.

## 5. Worker / job queue

There is no queue library, worker process, or persistence. Jobs are an
in-process `Map` in the routes factory:

- `jobs = new Map()`, `maxJobs = 20`, `retentionMs = 30min`,
  `auditIntervalMs = 10s` throttle — `poc/src/web-audit-routes.mjs:13-15`, `:159`.
- Admission rejects with 429 when `running || now < nextStart` or when
  `jobs.size >= maxJobs` (after purging expired) — `:428-441`.
- Execution is single-flight: `POST /results/:id/run` sets `running=true`,
  runs `runAudit` inline in the request handler, then `running=false` —
  `:222-292`. A second `/run` while busy fails that job (`:222-227`) rather
  than queueing it. Optional `beginDiagnosticLease` (replay-broker lease)
  wraps the run (`:234-239`, `:284-287`).
- Progress is polled: `GET …/status` returns `{state, step, message}` from an
  in-memory `phase` (`:295-300`); browser script polls every 1s→5s, gives up
  after 30 min (`:27-86`).
- Server shell is `poc/bin/portfolio.mjs` `createPortfolioServer`: one
  `node:http` server, Basic-auth (or Cloudflare/IAP) gate before routes
  (`:181-247`; web diagnosis requires `auth==='basic'` at `:188`).
  `/healthz` is the only unauthenticated route and runs no scan (`:199-211`).
- CLI heavies use a filesystem target lock instead
  (`poc/bin/diagnose.mjs:300-324`, `poc/src/target-lock.mjs`) — unrelated to
  the web job map.

Consequence for 本格: Lab scanner timeouts are 20–30 min per tool
(`poc/src/modes.mjs:835`, `:852`, `:899`, `:919`) — incompatible with the
single-flight inline run + 30-min retention/polling model without redesign (G4).

## 6. 本格診断 classification: unimplemented / hidden / disabled

### 6.1 What exists

Active-scan capability exists **only** as Lab/CLI code against a deliberately
vulnerable local app:

- `poc/src/modes.mjs` `labToolArgs`/`runDetailLab` (Nuclei/Wapiti/ZAP/Nikto)
  — `:758-934`; binaries/paths pinned at `:38-54`.
- `poc/tools/lab/run-lab.mjs` orchestrates runners
  `testssl, trivy, nuclei, wapiti, zap, playwright, semgrep`
  (`SUPPORTED_TOOLS` `poc/tools/lab/run-lab.mjs:61-63`),
  serially, loopback+allowlist per runner.
- Runner gates (each refuses non-loopback even if allowlisted):
  Nuclei `poc/tools/lab/nuclei-runner.mjs:164-179` ("non-loopback-host" `:178`);
  Wapiti `poc/tools/lab/wapiti-runner.mjs:363-367`;
  ZAP `poc/tools/lab/zap-runner.mjs:392-400`.
- Normalizer bridge for lab results exists but is not called by web routes:
  `poc/src/web-lab-result.mjs:1-60` (header states runners are Lab-side and
  integration is a parent/follow-up step, `:4-8`).

### 6.2 Five locks (all must change; none is a single flag)

1. **No surface.** No form value (`poc/src/web-ui.mjs:211-227`), no route mode
   (`poc/src/web-audit-routes.mjs:16-17`), no `auditMode` value
   (`poc/src/web-audit.mjs:305-316`) names active diagnosis. → hidden.
2. **No target policy.** `assertModeAllowed('detail')` accepts only exact
   `http://127.0.0.1:3000` (`poc/src/policy.mjs:11-12`, `:96-103`); secretscan:allow
   `assertLabTarget` re-checks before building any tool args
   (`poc/src/modes.mjs:743-748`, `:758-759`). No consent record, allowlist
   entry, or env var widens this. → disabled by design.
3. **No consent kind.** `DIAGNOSIS_KINDS` has no active kind
   (`poc/src/web-consent.mjs:22-28`); checkbox admission mints
   `passive-check` only (`poc/src/web-audit-routes.mjs:408-418`); the web
   watch does not enforce kinds at all (`poc/src/web-audit.mjs:353-355`).
   The word 本格 appears in consent module docs as motivation
   (`poc/src/web-consent.mjs:1-8`) with no corresponding mode. → unimplemented.
4. **No staged execution.** `poc/bin/stage-engine.mjs` FORBIDDEN set excludes
   `bin/diagnose.mjs`, `src/modes.mjs`, `src/exec.mjs`, `node:child_process`,
   playwright/puppeteer from the staged web closure (`:19-22`, enforced
   `:67`, `:83`). Shipped `Dockerfile.basic` COPY list contains only passive
   web modules — no `modes.mjs`, no lab runners, no scanner binaries
   (`poc/deploy/cloud-run/Dockerfile.basic:15-19`). Web modules contain no
   `spawn`/`exec` scanner calls (grep: only RegExp `.exec`). → unimplemented
   in production image.
5. **No time/queue budget.** Single-flight inline jobs + 30-min retention
   (§5) vs 20–30 min/tool Lab timeouts. → needs worker redesign.

Classification: **unimplemented (production) + hidden (no surface) + disabled
(loopback-exact policy)**. It is not "implemented but flag-off." The honest
label for sales/report copy already in code: active inspection "was only done
in the verification environment" — `poc/src/sales.mjs:78-79`;
`poc/src/render.mjs:205`. WPScan is weaker still: no runner, no DB/API,
explicitly "not adopted / 未導入" — `poc/src/render.mjs:183`.

## 7. Env vars / feature flags (`PORTFOLIO_*` gates in `poc/bin/portfolio.mjs`)

`loadPortfolioAuditSettings(env)` (`poc/bin/portfolio.mjs:431-512`) is the
only production settings source. Defaults below are code defaults; shipped
images/installers pin some of them explicitly. Live host values unverified.

| Gate (env `=== '1'`) | Code default | Shipped default | Effect |
|---|---|---|---|
| Web-Check `PORTFOLIO_WEB_CHECK` | off (`:468-470`) | `=0`, base URL empty in Dockerfile + Sakura installs | detailed-only bridge; off ⇒ all handlers `unverified` rows (`poc/src/web-audit.mjs:497-500`) |
| Offline revocation `PORTFOLIO_OFFLINE_REVOCATION` (+ manifest envs) | off (`:448-449`) | unset in Dockerfiles | detailed CRL rows fall back to TLS-reference only; loader needs `modes.mjs` staged — comment `:260-282` says staged images exclude it, enabling there fails startup |
| Consent `PORTFOLIO_CONSENT` (+ file/TTL/interval) | off (`:450`) | unset in Dockerfiles | no store/watch; routes checkbox gate inactive; dynamic import only when enabled (`:332-347`, `:395-429`) |
| TLS modern `PORTFOLIO_AUDIT_TLS_MODERN` | off (`:461`) | unset | no 2nd handshake ⇒ negotiated/missing-protocol rows unverified (`poc/src/web-audit.mjs:637-646`) |
| Crawl `PORTFOLIO_AUDIT_CRAWL` | off (`:462`) | unset | no robots/sitemap/subpage rows (`poc/src/web-audit.mjs:596-614`) |
| Own scripts `PORTFOLIO_AUDIT_OWN_SCRIPTS` | off (`:456`) | unset | no Retire body matching; reference-based detection only (`:535`) |
| Replay `PORTFOLIO_REPLAY_SOCKET` | off (`:457-458`) | Sakura replay install sets `=1` (`install-public-replay.sh:90`); Cloud Run images off | offline-fixture replay row only when broker present |
| Lease `PORTFOLIO_DIAGNOSTIC_LEASE` | off (`:459-460`) | conditional in Sakura install (`:78`) | replay lease id only |
| Public checks `PORTFOLIO_AUDIT_PUBLIC_CHECKS` | off (`:488`) | off unless operator sets (proof secret ≥32 chars on Cloud Run `:529-531`) | enables `public`/`challenge`/`verified` admission (`poc/src/web-audit-routes.mjs:326`) |
| Public lookup `PORTFOLIO_AUDIT_PUBLIC_LOOKUP` | off (`:489`) | off unless operator sets | enables `public-simple`/`public-detailed` + bare-domain input (`poc/src/web-audit-routes.mjs:329`, `:340-343`) |
| DNSSEC `PORTFOLIO_AUDIT_DNSSEC=unbound` | off (`:486-487`) | `Dockerfile.engine:47` sets unbound | DNSSEC validation only for own-host non-public path (`poc/src/web-audit.mjs:376-379`) |
| Data files (advisories/KEV/EOL/product/Carpathian/Feodo/PSBL/TLS-reference/DKIM) | absent ⇒ stages degrade to unverified/absent rows | basic image ships advisories; feeds/full add KEV/EOL/Carpathian (`Dockerfile.basic:11`, `:30-39`) | CVE/KEV/EOL/blacklist rows are data-dependent (§9) |

No `PORTFOLIO_*` variable gates active scanning, ZAP/Nuclei/Wapiti/Nikto/
WPScan, testssl execution, or Trivy in the web path — grep of
`PORTFOLIO_` across `poc/src|poc/bin|poc/deploy` finds only the rows above
(plus runtime/auth/report-dir). This is the flag-level proof for §6.

## 8. OSS reachability: production vs Lab-only vs installed-not-wired

Legend: **PROD** = reachable in default web path; **PROD-OPTIN** = coded,
flag-gated, off in shipped defaults; **CLI** = `diagnose.mjs` only;
**LAB** = `poc/tools/lab/*` loopback runners only; **NOT-WIRED** = tree/
module present, no production caller; **NOT-ADOPTED** = explicitly not used.

- **Retire.js — PROD (in-process port) + CLI.** Web path uses catalog port
  `prepareRetireCatalog`/`detectReferenceComponents`
  (`poc/src/web-audit.mjs:277`, `:237-246`) and advisory checks (`:649-650`),
  fed by `PORTFOLIO_AUDIT_ADVISORIES` file (`poc/bin/portfolio.mjs:492-493`).
  The Retire **CLI binary** runs only in CLI `runSimple`
  (`poc/src/modes.mjs:39`, `:130-155`). Shipped basic image includes the
  projection JSON (`Dockerfile.basic:19`). CVE correlation is Retire-catalog
  driven (`poc/src/web-advisories.mjs:767`, `:968`), not a live CVE API call.
- **Web-Check — PROD-OPTIN (bridge coded, sidecar absent).** Bridge allowlist
  (13 passive handlers) `poc/src/web-check-bridge.mjs:26-40`; loopback base
  URL enforced `:22`, `:73`. Default-off everywhere (`Dockerfile.basic:12-13`
  comment: "No Web-Check sidecar runs in this single-container image, so
  checks stay unverified while off" `:6`). Local tree `web-check/` exists
  but is not in the image. Detailed-tier only (§3).
- **testssl.sh — CLI + LAB; web path uses own TLS checks, not testssl.**
  Execution only in `runTls` (`poc/src/modes.mjs:665-674`) and lab runner
  (`poc/tools/lab/testssl-runner.mjs`, via run-lab). Web detailed TLS =
  `passiveTlsChecks` + negotiated/revocation/OCSP rows
  (`poc/src/web-audit.mjs:660-667`) + optional 2nd handshake. Any claim
  "detailed tier runs testssl" is false for the web path.
- **HTTP Observatory — NOT-WIRED (reference file only).** CLI simple reads a
  saved result JSON for the own host (`poc/src/modes.mjs:52-53`, `:94`,
  `:190-204`). No live Observatory scan in web path; no importer in
  `poc/src/web-*.mjs`. Tree `http-observatory/` + `tools/httpobs-venv` are
  local verification assets.
- **WhatWeb — NOT-WIRED / reference-only.** Vendored tree `WhatWeb/`;
  no importer/caller in `poc/src` web path; render inventory labels it
  "reference-only" (`poc/src/render.mjs` tool table, WhatWeb row).
  CMS fingerprinting in production is Securi's own logic
  (`poc/src/web-signals.mjs:484-579`, `:991-1134`), not WhatWeb.
- **WebAppAnalyzer — NOT-ADOPTED.** "未導入" (`poc/src/render.mjs` tool table).
- **CMS detect modules — NOT-WIRED (orphans).** `poc/src/web-cms-detect.mjs`,
  `poc/src/web-wp-detect.mjs`, `poc/src/web-cms-bridge.mjs`:
  grep shows the bridge is the only file referencing them; neither
  `web-audit.mjs` nor `web-signals.mjs` imports them. Production CMS =
  `web-signals.mjs` inspectWordPress/platforms (above). Orphan modules are
  tested in isolation but unreachable from routes (gap G8).
- **ZAP / Nuclei / Wapiti / Nikto — LAB + CLI-detail only.** §6.1 gates.
  No web importer (grep `tools/lab` in `poc/src/web-*.mjs` hits only comments
  in `web-consent-watch.mjs:4`, `web-lab-result.mjs:5`).
- **WPScan — NOT-ADOPTED.** No runner in `poc/tools/lab/` listing, no
  `wpscan` code in `poc/src|poc/bin`, inventory "not adopted" (`render.mjs:183`).
- **Trivy — CLI-internal + LAB + separate Cloud Run services; not web-audit.**
  `runInternal` (`poc/src/modes.mjs:958-987`), `poc/tools/lab/trivy-runner.mjs`,
  `poc/deploy/cloud-run/trivy-*-service.mjs` are separate surfaces; web
  `createWebAudit` has no Trivy stage.
- **Semgrep / OSV — LAB / reference.** `poc/tools/lab/semgrep-runner.mjs`,
  `osv-offline-matcher.mjs` via run-lab only; inventory held/reference-only.
- **Playwright — PROD-OPTIN via broker replay (not live browsing) + LAB.**
  Production replay is saved-fixture offline replay
  (`poc/src/web-audit.mjs:678-689`, mode string `offline-fixture-replay`
  `:681`); staged closure forbids playwright (`stage-engine.mjs:21`).
  Lab `playwright-replay-runner.mjs` is separate.
- **KEV / EOL / product advisories / reputation snapshots — PROD data-gated.**
  In-process checks (`poc/src/web-audit.mjs:648-674`); each needs its
  `PORTFOLIO_AUDIT_*` file or rows degrade (`poc/bin/portfolio.mjs:492-511`).
  Engines staged in basic→feeds→full chain (`Dockerfile.basic:29-41`).

## 9. Diff table vs target-spec rows

Target spec (parent definition): 簡易 = passive public checks; 詳細 = passive
plus extra passive connections/assets/deep-TLS; 本格 = active diagnosis only
with explicit permission. Status per cell: ✅ implemented · ◐ partial ·
⬜ unimplemented · ＊ unverified-in-default-deployment (code exists, flag/data off).

| Row | 簡易 (target → actual) | 詳細 (target → actual) | 本格 (target → actual) |
|---|---|---|---|
| HTTP headers / redirect | ✅ HEAD/GET headers, HSTS/CSP等, redirect probe in passive (`web-passive.mjs:747-909`; simple keeps them `web-mode-policy.mjs:1-8`) | ✅ same + detailed response rows (`web-audit.mjs:676`) + Web-Check headers/hsts/http-security when opt-in＊ | ⬜ active header/version probing via scanners not wired (§8) |
| TLS / cert | ✅ cert verify/expiry/SAN + negotiated (`web-passive.mjs:790-803`) | ◐＊ + cipher/revocation/OCSP rows (`web-audit.mjs:661-667`) but 2nd handshake (`:637-646`), offline CRL (`:624`), TLS-ref freshness all gated; testssl binary NOT run in web (§4) | ⬜ testssl full cipher/protocol sweep exists only CLI/Lab (§8) |
| DNS / mail | ✅ public DNS SPF/DMARC/DKIM/MX/CAA/DNSSEC rows (`web-audit.mjs:376-448`; expand `:195-224`) | ✅ same + Web-Check dns/caa/mail-config handlers when opt-in＊ (`web-audit.mjs:83-90`) | ⬜ no active DNS brute/zone methods anywhere (not in Lab either) |
| CMS detection | ✅ signals-based WP/platform hints (`web-signals.mjs:484-579`, `:1123-1134`); basic per comparison rows | ◐ detailed = same signals + separate infra row (`web-audit.mjs:512`); orphan `web-cms-*` bridge NOT-WIRED (§8) | ⬜ WPScan enumeration not adopted (§8) |
| CVE / KEV / EOL 照合 | ◐ version hints → Retire-catalog CVE + KEV/EOL rows if data files present (`web-audit.mjs:648-671`); no version ⇒ unverified by design | ◐ same engine, more components via assets/own-scripts when opt-in＊ (`:535-568`); still catalog-only, no live NVD/OSV call in web path | ⬜ scanner-template CVE checks (Nuclei `cve` tag) Lab-only (`modes.mjs:725`) |
| 下層ページ | ⬜ by design (top page only; copy `web-ui.mjs:349`) | ◐＊ crawl robots/sitemap/subpage headers coded (`web-crawl.mjs:2-10`, `web-audit.mjs:596-614`) but `PORTFOLIO_AUDIT_CRAWL` off in shipped defaults (§7) | ⬜ spidering active scan (ZAP/Wapiti scope) Lab-only |
| OSS in path | ✅ in-process Retire port + snapshots (data-gated) | ◐ + Web-Check bridge＊, replay broker＊; no testssl/WhatWeb/Observatory live run (§8) | ⬜ all active OSS Lab/CLI-only (§6) |
| 権限 / consent | ✅ allowlist or checkbox→passive record; TXT proof for verified (`web-audit-routes.mjs:242-247`, `:368-427`) | ◐ detailed needs proof-verified/non-passive record (`:385-398`) but ledger itself opt-in＊ (`PORTFOLIO_CONSENT` §7); watch ignores kinds (`web-audit.mjs:353-355`) | ⬜ no active kind, no production-target grant object (§6.2-3) |
| PDF / report | ✅ HTML+PDF same model, 簡易版 (`web-audit-routes.mjs:263-266`, `:305-309`; rows `web-mode-comparison.mjs:15`, `:30`) | ✅ 詳細版 PDF (`web-mode-comparison.mjs:15`, `:30`); active findings have no report-model path (Lab uses separate `render.mjs`) | ⬜ no active-findings section in `web-report.mjs` model |

Per-tier rollup:

- **簡易: implemented.** Every target row is coded and reachable with default
  flags except CVE/KEV/EOL depth, which is honestly `unverified` without data
  files/version hints — partial only in that data-dependent sense.
- **詳細: partial.** Core extras (detailed TLS rows, asset budgets, detailed
  response) are coded; Web-Check, crawl, own-scripts, modern-TLS 2nd
  handshake, offline CRL, replay, and consent ledger are all default-off in
  shipped definitions, so a default deployment's 詳細 is materially thinner
  than an all-flags-on deployment. Which flags the live host sets is
  **unverified** from this repo.
- **本格: unimplemented (production) / implemented-only-in-Lab.**
  Lab `detail` against Juice Shop is real code with tests
  (`poc/test/lab-*.test.mjs`, `S7-active-scope.test.mjs` present in tree),
  but zero production reachability (§6.2).

## 10. Exact gaps for the implementation wave (no code changed by this audit)

- **G1 Mode surface.** Add an explicit 本格 value through all four layers or
  it does not exist: UI radio (`poc/src/web-ui.mjs:211-227`), `FORM_MODES`/
  admission mapping (`poc/src/web-audit-routes.mjs:16-17`, `:325-352`),
  `auditMode` dispatch (`:248-255`), engine branch (`poc/src/web-audit.mjs:305-316`),
  labels/comparison rows (`poc/src/web-score.mjs:330`, `web-mode-comparison.mjs`).
  Decide naming (`honkaku` vs `active`) once; docs + code must match.
- **G2 Consent kind + enforcement.** Add an active diagnosis kind to
  `DIAGNOSIS_KINDS` (`poc/src/web-consent.mjs:22-28`), mint it only via
  proof-verified records (never checkbox), and enforce kinds in the web watch
  (today host-only, `poc/src/web-audit.mjs:353-355`). Ledger must be
  stageable (`PORTFOLIO_CONSENT` currently fails startup in staged images,
  `poc/bin/portfolio.mjs:344-347`).
- **G3 Production target policy.** Replace/augment loopback-exact
  `assertModeAllowed('detail')` (`poc/src/policy.mjs:96-103`) with an
  explicit-permission grant: exact origin (scheme/host/port), approver,
  validity window, rate limits — evaluated at admission **and** at scanner
  launch. Keep Lab exact-match as its own case. This is a security decision,
  not a flag flip.
- **G4 Worker/queue.** Replace single-flight inline `Map` jobs
  (`poc/src/web-audit-routes.mjs:159`, `:222-292`) with a persistent worker
  supporting 20–30 min/tool scans, per-tool timeouts, abort, and retention
  beyond 30 min — or explicitly scope 本格 to tools fitting the current model.
- **G5 Scanner execution isolation.** Staged closure forbids
  `child_process`/`modes.mjs` (`poc/bin/stage-engine.mjs:19-22`). 本格 needs a
  separately staged worker image/closure with pinned binaries, fixed arg
  arrays (reuse `labToolArgs` shape, `poc/src/modes.mjs:758-792`, generalized
  target validation), egress allowlist, and result normalization via
  `poc/src/web-lab-result.mjs` (+ `normalize/*`). Do not relax the web closure.
- **G6 Scanner-by-scanner adoption decisions.** ZAP/Nuclei/Wapiti: promote
  Lab runners (`poc/tools/lab/*-runner.mjs`) behind G3+G5 or keep Lab-only and
  say so. Nikto: DB commercial terms still unconfirmed, keep opt-in/excluded
  (`poc/src/modes.mjs:722-723`). WPScan: license/DB/API terms unverified —
  adopt or explicitly descope (`poc/src/render.mjs:183`).
- **G7 詳細 default-parity decision.** For each opt-in stage (Web-Check §7,
  crawl, TLS-modern, own-scripts, offline revocation, replay), either ship
  sidecar/data/verifier in the image and set the flag, or downgrade 詳細
  claims/copy to match defaults. Web-Check additionally needs a sidecar in
  the single-container image (`Dockerfile.basic:6`).
- **G8 Orphan CMS modules.** Wire `web-cms-detect`/`web-wp-detect`/
  `web-cms-bridge` into `web-audit.mjs`/`web-signals.mjs` with tests proving
  reachability, or delete/quarantine them so coverage claims match (§8).
- **G9 Copy/code mismatches.** Landing scope says subpages out of scope
  (`web-ui.mjs:349`) while crawl is coded; comparison tables must be
  regenerated from actual default-flag behavior, not all-flags-on behavior.
- **G10 Report model for active findings.** `web-report.mjs`/`web-score.mjs`
  model consumes passive `checks`; active scanner findings (Lab shape via
  `render.mjs`) need a mapping into that model (severity, evidence,
  dedup vs passive rows) before any 本格 PDF claim.
- **G11 testssl positioning.** Decide whether 詳細 TLS means (a) current
  in-process checks or (b) CLI `runTls` testssl sweep; today both exist under
  overlapping names (§4, §8). Rename/copy accordingly.
- **G12 Verification.** Add route-level tests that 本格 is rejected without
  grant and accepted with grant (production-shaped fixture, not Juice Shop),
  plus closure tests proving scanner code stays out of the passive web image.
  Existing Lab tests (`poc/test/lab-*.test.mjs`) cover only loopback path.

## 11. Method / limits

- Read: `web-ui.mjs`, `web-audit-routes.mjs`, `web-audit.mjs`, `modes.mjs`,
  `policy.mjs/.mts`, `web-mode-{policy,projection,comparison}.mjs`,
  `web-crawl.mjs`, `web-check-bridge.mjs`, `web-consent.mjs`,
  `poc/bin/{portfolio,diagnose,diagnose-shared,stage-engine}.mjs`,
  `poc/tools/lab/run-lab.mjs` + runner gate greps, deploy Dockerfiles/service/
  installers. Grep-verified absence of scanner spawns/imports in web path.
- Not verified: live Sakura/Cloud Run env values, installed binary presence
  on hosts, test pass/fail (no tests run — read-only audit), WPScan/WhatWeb
  upstream terms. Statuses describe **code + shipped deploy definitions**.
- Line numbers refer to the working tree at audit time (branch
  `feature/own-host-env`, dirty tree). Re-check after unrelated edits land.




