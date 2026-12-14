# Securi benchmark inventory — what exists locally today

> **Current-state header note — 2026-12-13 (supersedes earlier denominators for current use; history below is preserved).**
> Canonical synthetic HTML ground truth (`poc/tools/bench-synth/ground-truth.json`) is now **n=42: 18 present / 24 absent**. Healthy is 0 present / **20 absent** (index 16 + about 4); vulnerable is 18 present / 4 absent (index 14 present / 2 absent, about 3 present / 1 absent, plus `charset.html` 1 present and `bom.html` 1 absent). This follows the W4-50 charset reconciliation (`CHARSET_MISSING` = no declaration by BOM, meta, or `Content-Type` header, per the WHATWG order in the GT definition) and the W4-87 BOM bench coverage (production BOM handling cited as W4-70 in the sources below).
>
> Current runners on n=42: **loopback** (`run-loopback.mjs`, real loopback headers) **TP=18 FP=0 FN=0** (TN=24, precision/recall/F1 = 1.000; re-verified in this annotation pass with `OVERALL(n=42): TP=18 FP=0 FN=0 (positives=18 negatives=24 predictions=18)`, exit 0); **static** built-in (`run.mjs`) **TP=18 FP=0 FN=0** (TN=24, n=42); **production runner** (`run-production.mjs`, `inspectPublicHtml`-only static dump) **full TP=12 FP=1 FN=6** (TN=23, positives=18, negatives=24, predictions=13) / **mappable subset TP=12 FP=1 FN=0** (26 entries: 12 positives / 14 negatives, precision 0.923, recall 1.000).
>
> Production-runner explanations: the sole **FP=1 is the headerless-dump divergence** — `CHARSET_MISSING` on `vulnerable/about.html` (expected absent because `serve.mjs` sends `Content-Type: text/html; charset=utf-8`, but the static dump passes no headers, so `document-charset` reads meta-only `missing`; `charset.html` stays TP and `bom.html` stays TN because the BOM is visible in the file dump). The **FN=6 are the `NOT_APPLICABLE` header/resource IDs** on `vulnerable/index.html` — `CSP_MISSING`, `XCTO_MISSING`, `FRAME_PROTECTION_MISSING`, `REFERRER_MISSING`, `SRI_MISSING`, and `FORM_HTTP_ACTION` — which have no counterpart in the `inspectPublicHtml`-only dump and are emitted as `NOT_APPLICABLE` and counted as FN there; the loopback runner covers all six over real headers. (`TITLE_MISSING` / `DEPRECATED_TAG` remain `NOT_APPLICABLE` absent controls on both sites and are not FN.)
>
> Earlier **n=40 and n=41 sections below are historical snapshots** (e.g. sections 2.1, 4.1, 8, 9, 17, and 19 at their recorded dates) and are **superseded by this note for current denominators**; they are retained unchanged as history and must not be quoted as the current GT size or current loopback/static/production scores.
>
> Sources: [`securi-oss-audit-v2/BENCH-MISS-CLASSIFICATION.md`](./BENCH-MISS-CLASSIFICATION.md) addenda “Addendum 2026-12-13 — CHARSET_MISSING GT reconciliation (item 10 closed)” (n=40 → 41) and “Addendum 2026-12-13 — BOM bench coverage (W4-70 residual closed)” (n=41 → 42; loopback/static TP=18 FP=0 FN=0 and production TP=12 FP=1 FN=6 / subset TP=12 FP=1 FN=0); [`poc/tools/bench-synth/README.md`](../poc/tools/bench-synth/README.md) (all-42-entries layout, production-runner measured values and headerless-dump / `NOT_APPLICABLE` explanations, and the amended `CHARSET_MISSING` definition); count rechecked against `poc/tools/bench-synth/ground-truth.json` (18 present / 24 absent, healthy absent 20).

- Inventory date: 2026-12-13 (local workspace `<home>/Desktop/securi`).
- Method: read-only file inspection only. No downloads, no installs, no scans of any target.
- Two local, no-network synthetic bench runs and two local unit-test files were executed to confirm the numbers below. Both are pure local file reads.
- This file invents no numbers. Every measured number cites the exact command that produced it.
- Benchmark precision, recall, and F1 measure detection against planted problems in a test environment. They do not measure the safety of a real site. They are not diagnostic coverage. See section 5.

## 1. Verdict in one paragraph

Local ground truth exists today for two synthetic static-site benchmarks only. Both give complete precision, recall, and F1 scores today. No live-target benchmark exists today because no converted ground-truth file for OWASP Juice Shop exists, the Juice Shop server is not running, and several scanner binaries are absent. The general metric function `computeBenchmarkMetrics` exists and its unit tests pass, but no runner wires it to a live target today.

## 2. Available targets and fixtures, with paths

### 2.1 Synthetic static sites (ground truth exists)

Root: `<home>/Desktop/securi/poc/tools/bench-synth/`

| Path | Content |
|---|---|
| `poc/tools/bench-synth/vulnerable/` | Vulnerable synthetic site. Pages: `index.html`, `about.html`, plus `assets/`. |
| `poc/tools/bench-synth/healthy/` | Fixed version of the same site. Same page set. |
| `poc/tools/bench-synth/ground-truth.json` | 40 entries. Site × page × finding ID, expect `present` or `absent`. Vulnerable: 18 present, 2 absent. Healthy: 0 present, 20 absent. |
| `poc/tools/bench-synth/run.mjs` | HTML runner. Prints TP, FP, FN, TN and precision, recall, F1 per site and overall. Exit 0 means all entries match. No network access. |
| `poc/tools/bench-synth/vuln-assets/` | Vulnerable asset site. Files: `index.html`, `assets/app.js`, `assets/utils.js`, `assets/jquery-1.12.4.min.js`, `assets/bootstrap-3.3.7.min.css`, `assets/style.css`. |
| `poc/tools/bench-synth/healthy-assets/` | Fixed asset site. Same file set with `jquery-3.7.1.min.js` and `bootstrap-5.3.3.min.css`. |
| `poc/tools/bench-synth/ground-truth-assets.json` | 70 entries. Site-relative path × label ID × expect `present` or `absent`. Vuln-assets: 22 present, 18 absent. Healthy-assets: 3 present, 27 absent. |
| `poc/tools/bench-synth/run-assets.mjs` | Asset runner. Same scoring shape as `run.mjs`. No network access. Fixture JS and CSS are read as text, never executed. |
| `poc/tools/bench-synth/README.md` | Explains both benches, the limits, and the fallback analyzer. |

Total synthetic ground-truth entries today: 110 (40 HTML + 70 assets).

Known limits, stated in `poc/tools/bench-synth/README.md`:

- Header checks are simulated with meta tags. Real HTTP header checks are a different thing.
- Analysis is static only. No JavaScript execution and no crawl.
- Planted patterns are deliberately separable. A score of 1.000 here is normal and is not a real-site performance estimate.
- Library-version judgement uses a fixed bench list. It does no CVE database matching.

### 2.2 OWASP Juice Shop (target source exists, ground truth does not)

| Path | Content |
|---|---|
| `<home>/Desktop/securi/tools/juice-shop/` | Full Juice Shop source checkout. Git HEAD `9fdb1f8`. Package version `20.5.0` in `tools/juice-shop/package.json`. |
| `tools/juice-shop/build/app.js`, `tools/juice-shop/build/server.js` | Built server files are present. `node_modules/` is present. |
| `tools/juice-shop/data/static/challenges.yml` | 118 challenge entries (`key:` count). This is an exploit-challenge list. It is not converted into benchmark ground truth. |
| `tools/juice-shop/Dockerfile` | Multi-stage build. Installer stage `node:24`, final stage distroless nodejs24. Exposes port 3000. Command: `/juice-shop/build/app.js`. |
| `tools/juice-shop/docker-compose.test.yml` | References image `bkimminich/juice-shop:latest`. That image is not present in local Docker images today. |
| `tools/fetch-vendored.sh` | Pins Juice Shop at commit `9fdb1f8` and nuclei-templates at `b26700f`. Both checkouts match those commits today. |

Juice Shop was not running at inventory time. A local probe of `http://127.0.0.1:3000/` returned no connection on that port. Starting it was not attempted, under the no-scan rule for this inventory. secretscan:allow

### 2.3 Tool-output fixtures (samples, not ground truth)

These files are recorded tool outputs or trimmed excerpts. They test conversion code. They carry no expected present or absent labels, so precision and recall cannot be computed from them alone.

| Path | Content |
|---|---|
| `poc/test/fixtures/a1-wapiti-juiceshop.json` | Trimmed Wapiti 3.2.3 output against `http://127.0.0.1:3000/`, dated 2026-12-12. Contains 2 vulnerabilities: CSP not set on `/` (level 1), and SQL injection on `/rest/products/search`, parameter `q` (level 4). Test comment says only fields used for conversion were kept. | secretscan:allow
| `poc/test/fixtures/a1-nuclei-juiceshop.jsonl` | 11 Nuclei JSONL records against Juice Shop. All severity `info`. Includes `owasp-juice-shop-detect` and 7 × `http-missing-security-headers` matcher records. |
| `poc/test/fixtures/a1-nuclei-cve-synthetic.jsonl` | 3 synthetic records. The file itself notes these are not execution results. For CVE casing and CVSS parsing tests only. |
| `poc/test/fixtures/retire/` | 9 files: 3 JS samples (`control-banner.js`, `control-banner-clean.js`, `first-party.js`) and 6 JSON outputs (detected jquery 1.6.1, clean jquery 3.7.1, no-detection, 3 error cases). |
| `poc/test/fixtures/testssl/` | 2 JSON files: target-writer format sample and closed-port failure sample. |
| `poc/test/fixtures/trivy/` | `package-lock.json` plus 2 JSON outputs (default runtime-only, include-dev-deps). |
| `poc/out/_a2-zap/zap-report/zap-report.json` | Historical ZAP 2.17.1 JSON report, 1 site, 6 alerts. Run metadata in `poc/out/_a2-zap/run-meta.json`. This is past tool output, not ground truth, and ZAP is not on PATH today. |
| `poc/out/_a2-nikto/nikto-2349b.json` | Historical Nikto 2.6.1 JSON output against `127.0.0.1:3000`. Run metadata in `poc/out/_a2-nikto/run-meta.json`. Past tool output, not ground truth. | secretscan:allow
| `poc/out/_samples/` | Historical sample outputs for wapiti, nuclei, nikto, and zap. Past tool output, not ground truth. |

### 2.4 Metric code and design documents

| Path | Content |
|---|---|
| `poc/src/web-bench-metrics.mjs` | Pure function `computeBenchmarkMetrics(groundTruth, predictions)`. Returns micro and macro precision, recall, F1; per-category scores; candidate secondary series; negative-item false-positive rate; unconfirmed counts. Zero denominators return `null`, not 0 or 1. |
| `poc/src/web-bench-metrics.mts` | TypeScript source of the same module. |
| `poc/test/web-bench-metrics.test.mjs` | 12 unit tests for the function above. All 12 pass today. |
| `poc/out/phase2/a4-benchmark-metrics-design.md` | Design spec only. Defines ground-truth format (section 2), matching rules (section 3), the healthy-environment false-positive procedure (section 5), and separation from diagnostic coverage (section 6). It is not a runnable bench. |
| `poc/tools/lab/` | Gated lab runners: `wapiti-runner.mjs`, `nuclei-runner.mjs`, `zap-runner.mjs`, `semgrep-runner.mjs`, `trivy-runner.mjs`, `testssl-runner.mjs`, `playwright-replay-runner.mjs`, `osv-offline-matcher.mjs`, plus a `README-<tool>.md` per runner. Each refuses hosts outside an explicit allowlist and returns `not-installed` when its binary is absent. |
| `securi-oss-audit-v2/21-COMPETITOR-BENCHMARK.md` | Competitor comparison plan only. No competitor measurement exists today. |

### 2.5 Targets that do not exist locally

- WebGoat: no directory, no Docker image. Not present.
- DVWA: no application directory and no Docker image. Only two fingerprint references exist: `WhatWeb/plugins/dvwa.rb` and a nuclei headless template in `tools/nuclei-templates/`. Neither is the DVWA application.
- Mutillidae and bWAPP: no directory and no Docker image found.
- Juice Shop Docker image: not in local Docker images today. `docker images` shows no juice, zap, webgoat, or dvwa image. It does show a local `aquasec/trivy` image by digest, plus unrelated Securi and Playwright images.

## 3. Scanner binaries today (PATH check, no scans run)

Checked with `command -v` for each name. "On PATH" means the bare command name resolves.

| Tool | On PATH today | Local copy today | Usable through lab runner today |
|---|---|---|---|
| wapiti | No | No vendored checkout found | No. Runner returns `not-installed`. |
| nuclei | No | Templates only: `tools/nuclei-templates/` at `b26700f` | No. Binary missing, templates alone cannot run. |
| zap / `zap-baseline.py` | No | No script found. Only `poc/zap/plan-lab.template.yaml` and past reports | Ingest mode only, for a pre-made JSON report. Launch mode blocked. |
| nikto | No | Yes: `tools/nikto/program/nikto.pl`, executable, perl present | No lab runner file exists for nikto. Direct script use only, and no run was made today. |
| semgrep | No | No | No. Runner returns `not-installed`. |
| trivy | No (host binary) | Docker image `aquasec/trivy` by digest is present locally | No. The lab runner needs host `trivy` on PATH plus a manually placed vulnerability DB. It never downloads the DB itself. |
| testssl.sh | No | Yes: `tools/testssl.sh/testssl.sh`, executable | Script exists, but no run was made today. Runner needs the script on PATH, or `--binary`, or `TESTSSL_BIN`. |
| whatweb | No | Yes: `WhatWeb/whatweb`, executable, ruby present | No run was made today. |
| retire | No | Yes: `tools/retire/node_modules/.bin/retire`, version 6.1.2 | Binary exists locally. No benchmark run was made today. |
| docker | Yes (`/opt/homebrew/bin/docker`) | Daemon answers local image list | Image pulls and builds were not attempted today. |
| node, python3 | Yes | Present | Used for the local bench runs in section 4. |

## 4. Metrics computable now, with measured results

### 4.1 Synthetic HTML bench — measured today

Command run:

```sh
node poc/tools/bench-synth/run.mjs
```

Observed output, exit code 0:

- Analyzer line: `poc/src/web-signals.mjs found but exports no analyze/diagnose; using built-in analyzer.` So this run measured the runner's built-in static fallback analyzer. It did not measure the production `web-signals.mjs` path, because that module exports no `analyze`, `diagnose`, or `analyzeHtml` function today.
- Vulnerable site: TP=18, FP=0, FN=0, TN=2. Precision=1.000, recall=1.000, F1=1.000.
- Healthy site: TP=0, FP=0, FN=0, TN=20. Precision=1.000, recall=1.000, F1=1.000 by the runner's zero-denominator convention. With no positive items, the healthy recall figure carries no detection evidence. The meaningful healthy result is FP=0 on 20 negative entries.
- Overall: TP=18, FP=0, FN=0, TN=22, n=40. Precision=1.000, recall=1.000, F1=1.000.

Computable now: per-site and overall TP, FP, FN, TN, precision, recall, F1. Already measured above. Not a real-site estimate, because the planted patterns are deliberately separable (see section 2.1).

### 4.2 Synthetic asset bench — measured today

Command run:

```sh
node poc/tools/bench-synth/run-assets.mjs
```

Observed output, exit code 0:

- Analyzer line: `scoring analyzer: poc/src/web-js-analysis.mjs`. This run did use the real production module `poc/src/web-js-analysis.mjs`, plus `web-assets.mjs` and `web-asset-checks.mjs` for the unscored informational pipeline.
- Vuln-assets: TP=22, FP=0, FN=0, TN=18. Precision=1.000, recall=1.000, F1=1.000.
- Healthy-assets: TP=3, FP=0, FN=0, TN=27. Precision=1.000, recall=1.000, F1=1.000.
- Overall: TP=25, FP=0, FN=0, TN=45, n=70. Precision=1.000, recall=1.000, F1=1.000.
- Unscored informational pipeline (printed only, does not affect score or exit code): vuln-assets fetched=5/5, external=1, masked=1, with 4 check lines. Healthy-assets fetched=5/5, external=0, masked=0, with 3 check lines.

Computable now: per-site and overall TP, FP, FN, TN, precision, recall, F1, plus per-label file counts. Already measured above. Same separability caveat as section 4.1 applies. `VULN_LIB_VERSION` here means version below a bench-defined bound. It is not a CVE match.

Fallback variant, present in code but not run for the numbers above:

```sh
BENCH_ASSETS_FORCE_FALLBACK=1 node poc/tools/bench-synth/run-assets.mjs
```

### 4.3 General metric function — unit-tested today, not wired to a target

Command run:

```sh
node --test poc/test/web-bench-metrics.test.mjs
```

Observed output: 12 tests, 12 pass, 0 fail.

What this proves: `computeBenchmarkMetrics` in `poc/src/web-bench-metrics.mjs` computes micro and macro precision, recall, and F1; per-category scores; candidate secondary precision, recall, and F1; recall including confirmed partial matches; negative-item false-positive rate; and unconfirmed handling. Denominator zero returns `null`.

What this does not prove: detection performance on any target. Today only the test file imports `computeBenchmarkMetrics`. No file in `poc/src/`, `poc/tools/`, or `poc/bin/` calls it against a live or recorded target. There is also no adapter today that converts a normalized scan report into its `groundTruth[]` and `predictions[]` input shape. Writing that adapter, and a Juice Shop ground-truth file in that shape, is required future work. Until then, Juice Shop precision, recall, and F1 cannot be produced by this module.

### 4.4 Conversion fixtures — tested today, not detection scores

Command run:

```sh
node --test poc/test/normalize-nuclei-wapiti.test.mjs
```

Observed output: 18 tests, 18 pass, 0 fail. This confirms the `a1-wapiti-juiceshop.json` and `a1-nuclei-juiceshop.jsonl` fixtures convert correctly (for example, Wapiti SQLi level 4 and CSP level 1 mapping). Conversion correctness is not detection accuracy. No expected labels exist for these fixtures, so no precision or recall follows from them.

## 5. Coverage: a different metric, not measured today

Two different percentages are easy to confuse. They must stay separate, by name and by denominator.

1. Benchmark detection recall (this file, sections 4.1 and 4.2): detected planted problems divided by planted problems. Denominator comes from ground-truth entries. The `computeBenchmarkMetrics` result carries `metricFamily: "benchmark-detection"` to mark this.
2. Diagnostic coverage: judged items divided by applicable items in one diagnostic run. It is computed by `summarizeWebAudit` and `buildAuditReportModel` in `poc/src/web-score.mjs` (`coveragePercent`, `coverageLine`). A wrong judgement still counts as judged. Coverage says nothing about correctness.

Diagnostic coverage is computable only from the output of an actual diagnostic run. No diagnostic run was made for this inventory, under the no-scan rule. Therefore diagnostic coverage is not measured today for Juice Shop, for either synthetic site over HTTP, or for any other target. No coverage percentage from a past run is republished here as a benchmark result, because past outputs in `poc/out/` are tool reports, not labelled ground truth.

The healthy-environment procedure in the design spec (`poc/out/phase2/a4-benchmark-metrics-design.md`, section 5: three repeats, zero confirmed false positives required) is also not measured today. Only its single-run synthetic analogue exists in section 4: FP=0 on the healthy synthetic entries.

## 6. Blocked metrics and explicit "not measured" statements

Each statement below is deliberate. "Not measured" means no valid number exists locally today. It does not mean zero, and it does not mean full marks.

1. Juice Shop precision, recall, F1, macro scores, per-category scores, candidate secondary scores, and false-positive rate: not measured. Missing pieces are a ground-truth file in `computeBenchmarkMetrics` input shape, a prediction adapter, a running server, and most scanner binaries. The 118 entries in `tools/juice-shop/data/static/challenges.yml` are exploit challenges. Per design spec section 2.4, challenge success criteria themselves must not be used as ground truth. Each item still needs a judged expected category, location, and severity.
2. Juice Shop diagnostic coverage: not measured. No diagnostic run output from today exists.
3. Wapiti detection on Juice Shop: not measured. The `wapiti` binary is absent and no vendored copy exists. A further blocker stands even after install: the lab runner in `poc/tools/lab/wapiti-runner.mjs` refuses aggressive modules, including `sql` and `xss`, by design. The SQL injection recorded in fixture `a1-wapiti-juiceshop.json` therefore cannot be reproduced through that runner as written. The fixture proves conversion only.
4. Nuclei detection on Juice Shop: not measured. Templates exist at `tools/nuclei-templates/`, but the `nuclei` binary is absent. Template presence alone cannot produce detections.
5. ZAP detection on Juice Shop: not measured today. No `zap` or `zap-baseline.py` binary is available today. The past report at `poc/out/_a2-zap/zap-report/zap-report.json` (ZAP 2.17.1, 6 alerts, against `127.0.0.1:3000`) is historical tool output with no matching ground truth. It must not be scored after the fact without a frozen ground-truth file. secretscan:allow
6. Nikto detection: not measured today. The script `tools/nikto/program/nikto.pl` exists and perl is present, but no scan was run for this inventory. The past output in `poc/out/_a2-nikto/` is historical tool output, not ground truth.
7. Semgrep, Trivy (host), and Playwright replay scores: not measured. `semgrep` is absent. Host `trivy` is absent, and the lab runner also needs a manually obtained vulnerability DB. A local Trivy Docker image exists, but no benchmark path uses it today.
8. testssl.sh, WhatWeb, and Retire.js scores: not measured today. Local copies exist (see section 3), but no run was made and no ground truth in metric-module shape exists for them.
9. WebGoat, DVWA, Mutillidae, and bWAPP benchmarks: not measured, and not possible locally today. No application, image, or ground truth exists for any of them. The two DVWA fingerprint references in section 2.5 are detection templates, not targets.
10. Competitor benchmark (Mediowl, coremeo-check, and others in `21-COMPETITOR-BENCHMARK.md`): not measured. No external service was contacted. Only a feature-comparison plan exists.
11. Production `web-signals.mjs` detection quality on the synthetic HTML site: not measured. Section 4.1 measured the built-in fallback analyzer only, because `web-signals.mjs` exports no analyzer function today.
12. HTTP-level header, TLS, cookie, and crawl behaviour on the synthetic sites: not measured. Both synthetic benches read files statically. Section 2.1 lists the limits.
13. Pass thresholds from design spec section 4.6 (for example, precision or recall targets per category): not measured and not judged. The design spec itself leaves numeric pass marks to be fixed after a first live run.

## 7. Exact commands to run when binaries exist

All commands below assume the workspace root `<home>/Desktop/securi` unless stated otherwise. Scan commands target the loopback Juice Shop instance only. Every lab runner fails closed: a host must appear in `--allow-host` or `--allow`, and an empty allowlist rejects everything. Run each runner's `--dry-run` or check mode first where one exists. Do not point any of these tools at hosts without permission.

### 7.1 Synthetic benches (work today, no binaries needed)

```sh
node poc/tools/bench-synth/run.mjs
node poc/tools/bench-synth/run-assets.mjs
BENCH_ASSETS_FORCE_FALLBACK=1 node poc/tools/bench-synth/run-assets.mjs
node --test poc/test/web-bench-metrics.test.mjs
node --test poc/test/normalize-nuclei-wapiti.test.mjs
```

### 7.2 Start Juice Shop locally (server source and build exist today; startup unverified today)

```sh
cd tools/juice-shop
npm start
```

`npm start` runs `node build/app` per `package.json`. The app listens on port 3000, so the target becomes `http://127.0.0.1:3000/`. Confirm the port answers before any scan. Do not scan before that check. secretscan:allow

Docker alternative, only when downloads are allowed (the image is not present locally today, and building pulls base images):

```sh
docker build -t juice-shop-bench:20.5.0 tools/juice-shop
docker run --rm -p 3000:3000 juice-shop-bench:20.5.0
```

### 7.3 Nuclei (needs the `nuclei` binary; templates already at `tools/nuclei-templates/`)

Install the binary yourself, then either put it on PATH, set `NUCLEI_BIN`, or pass `--binary`. Confirm with `nuclei -version` and check flag names against that version's `nuclei -h` help.

```sh
node poc/tools/lab/nuclei-runner.mjs --dry-run \
  --target http://127.0.0.1:3000/ --allow-host 127.0.0.1 \ secretscan:allow
  --id owasp-juice-shop-detect --id http-missing-security-headers \
  --templates-dir tools/nuclei-templates

node poc/tools/lab/nuclei-runner.mjs \
  --target http://127.0.0.1:3000/ --allow-host 127.0.0.1 \ secretscan:allow
  --id owasp-juice-shop-detect --id http-missing-security-headers \
  --templates-dir tools/nuclei-templates \
  --out poc/out/bench/nuclei-juiceshop.jsonl
```

Template IDs above are the ones recorded in fixture `a1-nuclei-juiceshop.jsonl`. A gate refusal exits with code 2 and starts no process. `not-installed` exits 0 and means the binary was missing.

### 7.4 Wapiti (needs the `wapiti` binary; read-only modules only through this runner)

```sh
node poc/tools/lab/wapiti-runner.mjs \
  --url http://127.0.0.1:3000/ \ secretscan:allow
  --allow-host 127.0.0.1 \ secretscan:allow
  --dry-run

node poc/tools/lab/wapiti-runner.mjs \
  --url http://127.0.0.1:3000/ \ secretscan:allow
  --allow-host 127.0.0.1 \ secretscan:allow
  --output poc/out/bench/wapiti-report.json \
  --timeout-ms 180000
```

Default modules are `cookieflags, csp, ssl, wapp`. The runner refuses `xss`, `sql`, `exec`, `file`, `upload`, `ssrf`, `csrf`, `brute_login_form`, and `all`, even when passed explicitly. Any SQL injection recall claim therefore needs a separately authorised active test path, not this runner.

### 7.5 ZAP (ingest a report made elsewhere, or launch with explicit flag)

```sh
node poc/tools/lab/zap-runner.mjs --input report.json --allow-host 127.0.0.1 secretscan:allow

node poc/tools/lab/zap-runner.mjs --launch-zap \
  --target http://127.0.0.1:3000/ \ secretscan:allow
  --allow-host 127.0.0.1 \ secretscan:allow
  --output poc/out/bench/zap-report.json \
  --zap-script zap-baseline.py
```

Without `--launch-zap`, the runner only validates and ingests an existing report. It refuses hosts outside the allowlist.

### 7.6 Nikto (no lab runner; direct script in the vendored checkout)

```sh
perl tools/nikto/program/nikto.pl \
  -host http://127.0.0.1:3000/ \ secretscan:allow
  -output poc/out/bench/nikto-juiceshop.json -Format json
```

Verify flags with the script's own help output for the installed version before relying on them. The historical run used tuning `2349b` (see `poc/out/_a2-nikto/run-meta.json`). Add `-Tuning 2349b` only if that tuning set is still intended.

### 7.7 testssl.sh (runner needs binary on PATH, `--binary`, or `TESTSSL_BIN`)

```sh
node poc/tools/lab/testssl-runner.mjs \
  --host 127.0.0.1 --allow 127.0.0.1 \ secretscan:allow
  --binary tools/testssl.sh/testssl.sh \
  --json-out poc/out/bench/testssl-local.json
```

testssl.sh also needs `openssl` at runtime. Localhost TLS results do not transfer to public sites.

### 7.8 Trivy (needs host `trivy` on PATH and a manually placed DB; runner never downloads)

Run from `poc/`:

```sh
cd poc
node tools/lab/trivy-runner.mjs --check-db

node tools/lab/trivy-runner.mjs \
  --target package-lock.json \
  --output tools/lab/output/trivy-package-lock.json
```

The runner passes `--skip-db-update` always. If `--check-db` reports a missing or stale DB, obtaining the DB is a manual operator step outside this bench. The local Docker image does not satisfy this runner.

### 7.9 Semgrep (needs `semgrep` on PATH)

```sh
node poc/tools/lab/semgrep-runner.mjs \
  --target poc/tools/lab/samples/sample.php \
  --config poc/tools/lab/rules/local.yaml \
  --output poc/out/bench/semgrep-result.json
```

Note: the example target and rule paths above are taken from `poc/tools/lab/README-semgrep.md`. Both paths are absent in this checkout today, so real files must be supplied. The runner returns `not-installed` with exit 0 when `semgrep` is absent.

### 7.10 After a scan: the missing step that blocks live scores

No existing command today turns scan output into `computeBenchmarkMetrics` input. The required sequence, once a runner was written, is:

1. Freeze a Juice Shop ground-truth JSON file in the metric-module shape: items with `itemId`, `target`, `expectedCategory`, `expectedSeverity`, optional `verification`, and negative items with `expectedCategory: null`. Derive items from observed environment behaviour, not from challenge success criteria alone. See design spec sections 2.2 to 2.4.
2. Run one gated lab runner above against `http://127.0.0.1:3000/` only. secretscan:allow
3. Normalize the raw output with the matching module under `poc/src/normalize/` (for example `poc/src/normalize/wapiti.mjs`, `poc/src/normalize/nuclei.mjs`, `poc/src/normalize/zap.mjs` when present).
4. Convert normalized findings to predictions with `target`, `category`, `confidence` (`confirmed` or `candidate`), and numeric `severity`, using the confirmed and candidate rules in design spec section 3.2.
5. Call `computeBenchmarkMetrics(groundTruth, predictions)` from `poc/src/web-bench-metrics.mjs`. Report micro precision, recall, and F1 first, then macro, per-category, candidate secondary, and negative false-positive rate, each with its counts. Keep synthetic and Juice Shop results in separate tables. Never merge them.
6. For the healthy-environment claim, repeat the same fixed conditions three times on the healthy synthetic site and require zero confirmed false positives in all three runs.

Until steps 1 and 4 exist as code, any Juice Shop precision, recall, F1, or coverage number would be invented. None is stated in this file.

## 8. Production-path synthetic HTML bench — measured 2026-12-13

This dated section closes the gap stated in sections 4.1 and 6.11. The earlier text is kept as history. Section 6 item 11 ("production `web-signals.mjs` detection quality on the synthetic HTML site: not measured") is superseded by the measurement below, for the synthetic HTML bench only. No Juice Shop number follows from it.

Command run (no network access, local fixture files only):

```sh
node poc/tools/bench-synth/run-production.mjs
```

Observed output, exit code 0. Exit 0 means the bench ran to completion. Misses are results, not runner failures.

Production path measured:

- Analyzer: `inspectPublicHtml(html, { target })` from `poc/src/web-signals.mjs`, called as in `poc/src/web-audit.mjs` for the default simple path (no response headers in a static bench, `separateInfrastructure` false), followed by `projectForMode(checks, 'simple')` from `poc/src/web-mode-projection.mjs`. Simple-mode projection displayed 8 of 8 checks on every page (withheld none).
- Target: `https://bench.example/<page>`. HTTPS is required because the production mixed-content check only flags HTTP asset references on HTTPS pages. `inspectPublicHtml` is a pure string inspection. No fixture URL was fetched.
- Adapter: new bench-only script `poc/tools/bench-synth/run-production.mjs`. No file under `poc/src/` was changed. The adapter is the frozen bridge from production check rows to ground-truth finding IDs, and it calls `computeBenchmarkMetrics` from `poc/src/web-bench-metrics.mjs` for scoring.
- Frozen mapping (only two ground-truth IDs have a production counterpart in `inspectPublicHtml`): `mixed-content` status `review` → `MIXED_CONTENT`; `js-inventory` components below bench version bounds (jQuery <3.0.0, Bootstrap 3.x, Lodash <4.17.16, AngularJS <1.6.0, mirroring `run.mjs` fallback patterns) → `VULN_LIB_VERSION`. Both are emitted as confirmed predictions at the fixed bench severity level 3. Ground truth records presence only, so severity is a bench convention on both sides and the main series measures location plus category only.
- Production evidence on the fixtures: vulnerable `index.html` gave `mixed-content` = `review` (3 static HTTP references) and `js-inventory` component jQuery 1.12.4. Healthy `index.html` gave `mixed-content` = `observed` (0 HTTP references) and jQuery 3.7.1. Both `about.html` pages gave no findings. Note `js-inventory` status was `unverified` on both index pages (one unidentified `assets/app.js` reference) while the jQuery component was still present. The adapter scores components, not that status string.

Measured results (ground truth `poc/tools/bench-synth/ground-truth.json`, n=40 entries: 18 present, 22 absent):

| Series | TP | FP | FN | Precision | Recall | F1 |
|---|---|---|---|---|---|---|
| Overall micro (all 18 positive IDs) | 2 | 0 | 16 | 1.000 | 0.111 | 0.200 |
| `MIXED_CONTENT` category | 1 | 0 | 0 | 1.000 | 1.000 | 1.000 |
| `VULN_LIB_VERSION` category | 1 | 0 | 0 | 1.000 | 1.000 | 1.000 |
| Each of the other 16 categories | 0 | 0 | (see note) | null | 0.000 | null |
| Mappable-only subset (2 IDs, 4 entries) | 2 | 0 | 0 | 1.000 | 1.000 | 1.000 |

- Entry-level counts in the `run.mjs` shape: TP=2, FP=0, FN=16, TN=22, n=40.
- Negative items: 0 false alarms on 22 items. False-positive rate 0.000.
- Macro precision 1.000 and macro recall 0.111 over 18 categories. Macro F1 printed as 1.000 by the scorer. That macro F1 is the mean over only the two categories where F1 is defined. It must not be quoted as the overall F1. The overall F1 is the micro value 0.200.

Why recall is 0.111: 16 of the 18 positive ground-truth IDs have no check in `inspectPublicHtml`, so production never predicts them and every one is a false negative here. The 16 IDs are: `CSP_MISSING`, `XCTO_MISSING`, `FRAME_PROTECTION_MISSING`, `REFERRER_MISSING`, `SRI_MISSING`, `INLINE_EVENT_HANDLER`, `INLINE_SCRIPT`, `TARGET_BLANK_NOOPENER`, `IMG_ALT_MISSING`, `IMG_SIZE_MISSING`, `FORM_HTTP_ACTION`, `PASSWORD_AUTOCOMPLETE_MISSING`, `META_DESCRIPTION_MISSING`, `VIEWPORT_MISSING`, `LANG_MISSING`, `CHARSET_MISSING`. (Two further IDs, `TITLE_MISSING` and `DEPRECATED_TAG`, are absent controls on both sites and were correctly not predicted.)

Caveats, each load-bearing:

1. Synthetic fixtures only. This is not a Juice Shop result, not a live-target result, and not a real-site performance estimate. The planted patterns remain deliberately separable where a production check exists (mappable subset = 1.000).
2. Header-category IDs were not exercised over HTTP. Production CSP, nosniff, referrer, and framing judgements read real response headers in `poc/src/web-passive.mjs`. The fixtures simulate headers with meta tags, which production does not read as headers. No meta-to-header translation was invented for this run.
3. `SRI_MISSING` and `FORM_HTTP_ACTION` have related production checks in `poc/src/web-dynamic.mjs`, outside this run's scoped `inspectPublicHtml` path. They are counted as misses here, not scored through that module.
4. The vulnerable-library judgement is the adapter's version threshold over production-extracted name and version pairs. Production `js-inventory` inventories libraries. It does not by itself judge a version vulnerable in this offline path. Retire.js and KEV advisory catalogues, used in `web-audit`, were not wired into this bench.
5. The Bootstrap 3.3.7 reference in the vulnerable fixture is a stylesheet. It never enters `js-inventory`, which reads script references. The scored `VULN_LIB_VERSION` evidence is the jQuery 1.12.4 script reference.
6. The fallback numbers in section 4.1 are unchanged and measure a different analyzer. Re-run today: `node poc/tools/bench-synth/run.mjs` still exits 0 with overall precision, recall, and F1 of 1.000 on the built-in analyzer. Never merge the fallback table with this production table.
7. Diagnostic coverage (`web-score.mjs`) is a different metric and is still not measured by this run. See section 5.

## 9. Loopback-HTTP production bench — measured 2026-12-13

This dated section extends section 8. Section 8 caveat 2 ("header-category IDs were not exercised over HTTP") is superseded for the synthetic HTML bench only. The same fixtures are now served over real loopback HTTP with real response headers, so the production header checks in `poc/src/web-passive.mjs` run over live headers. No Juice Shop number follows from this run.

Command run (loopback only, no external network):

```sh
node poc/tools/bench-synth/run-loopback.mjs
```

Observed output, exit code 0. Exit 0 means the bench ran to completion. Misses are results, not runner failures. A standalone server is also available as `node poc/tools/bench-synth/serve.mjs` (prints the loopback origin and serves until interrupted).

Transport and production path:

- New bench-only files: `poc/tools/bench-synth/serve.mjs` (loopback server) and `poc/tools/bench-synth/run-loopback.mjs` (runner). No file under `poc/src/` was changed.
- Server: Node `http` on `127.0.0.1` with an ephemeral port (OS-assigned, port 0). Routes are an allowlist (`/<site>/<path>`, site in `vulnerable` or `healthy`, extension allowlist, traversal refused with 404). It binds loopback only and refuses any other bind host in code. secretscan:allow
- Headers per site. `vulnerable/` sends no security headers (only `Content-Type` and framing). `healthy/` sends `Content-Security-Policy` (including `frame-ancestors 'none'` and `upgrade-insecure-requests`), `Strict-Transport-Security: max-age=31536000; includeSubDomains`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: strict-origin-when-cross-origin`, `Permissions-Policy`, and `Cross-Origin-Opener-Policy`. These mirror the protections the healthy fixture simulates with meta tags.
- Fidelity check on every page: a direct loopback GET must return status 200 and bytes identical to the fixture file. The runner aborts (exit 2) if that fails. All four pages passed.
- Why a translator is needed. A probe on 2026-12-13 (throwaway script in `/tmp`, not part of the deliverable) showed the production entry points refuse loopback targets before any connection: `parsePublicAuditTarget('http://127.0.0.1:45678/')` and `createWebAudit(...)` on the same URL throw `PassiveAuditError` with code `invalid-target`; `parsePublicAuditTarget('https://127.0.0.1/')` also throws `invalid-target`; and `runPassiveAudit('https://bench.example/', ...)` with an injected resolver returning `127.0.0.1` throws code `address-not-allowed`. So a literal `createWebAudit` run against `http://127.0.0.1:<port>/` is impossible without editing `poc/src/`, which this bench does not do. secretscan:allow
- The runner therefore uses only the public injection seams of `runPassiveAudit` (the transport `createWebAudit` delegates to): an injected resolver double returns one synthetic pinned address string (`93.184.216.34`) and makes no DNS query; an injected `httpsRequest` double ignores that address and port 443 and performs a real GET to the loopback bench server instead, returning the live loopback status, headers, and body to production code. Every socket opened goes to `127.0.0.1`. Fixture URLs pointing at `cdn.example.com` and similar hosts are never fetched. secretscan:allow
- Passive pipeline chosen. Full `createWebAudit` would additionally need DNS, mail, and pinned-asset-reader doubles for stages that fetch public HTTPS assets. Those stages carry no scored ground-truth ID here. The runner instead runs `runPassiveAudit` (`includeHtml`, `detailedHeaders: true`, `observeHttpRedirect: false`) and then composes the same pure stages `web-audit.mjs` composes for explicit detailed mode: `inspectPublicHtml` from `web-signals.mjs` (with the live signal headers), `inspectResourceLoading` from `web-dynamic.mjs` (`includeDynamic: false`, upgrade flag taken from the live CSP header), `inspectDetailedPublicResponse` from `web-detailed-response.mjs`, and `projectForMode(checks, 'detailed')`. Detailed projection displayed 30 of 30 checks on every page.
- Logical target: `https://bench.example/<page>` (same logical host as section 8). Only the scheme and host label differ from the transport URL. This matters for the mixed-content checks, which only fire on HTTPS pages — the deployment the healthy fixture assumes. With a literal `http://127.0.0.1` page URL both mixed checks would be not-applicable and `MIXED_CONTENT` could not be scored. secretscan:allow

Frozen adapter mapping (production check to ground-truth ID). Predictions are emitted only for ID × page pairs that have a ground-truth entry (the `run.mjs` scoring scope). Extra production predictions elsewhere are printed as unscored, never hidden.

| Production evidence (live loopback response) | Ground-truth ID |
|---|---|
| `csp` check `missing` or `review` | `CSP_MISSING` |
| `nosniff` check `missing` or `review` | `XCTO_MISSING` |
| `referrer` check `missing` or `review` | `REFERRER_MISSING` |
| `frame-options` reports no declaration AND live CSP header has no `frame-ancestors` (via `cspDirectiveNames`) | `FRAME_PROTECTION_MISSING` |
| `mixed-content` is `review` OR `mixed-content-extra` `metrics.extraHttp > 0` | `MIXED_CONTENT` |
| `sri-coverage` is `review` AND `metrics.missing > 0` | `SRI_MISSING` |
| `mixed-content-extra` `metrics.form > 0` | `FORM_HTTP_ACTION` |
| `js-inventory` component below bench version bound | `VULN_LIB_VERSION` |

Scoring uses `computeBenchmarkMetrics` from `poc/src/web-bench-metrics.mjs` with the same projection as section 8 (severity 3 on both sides; absent entries are negative items). Ground truth is `poc/tools/bench-synth/ground-truth.json`, n=40 entries (18 present, 22 absent).

Measured results:

| Series | TP | FP | FN | Precision (denominator) | Recall (denominator) | F1 |
|---|---|---|---|---|---|---|
| Overall micro (all 18 positive IDs) | 8 | 0 | 10 | 1.000 (8 predictions) | 0.444 (18 positives) | 0.615 |
| Each of the 8 mappable categories | 1 | 0 | 0 | 1.000 (1 prediction) | 1.000 (1 positive) | 1.000 |
| Mappable-only subset (8 IDs, 16 entries) | 8 | 0 | 0 | 1.000 (8 predictions) | 1.000 (8 positives) | 1.000 |

- Entry-level counts in the `run.mjs` shape: TP=8, FP=0, FN=10, TN=22, n=40.
- Negative items: 0 false alarms on 22 items. False-positive rate 0.000.
- Macro precision 1.000, macro recall 0.444, macro F1 1.000 over 18 categories. As in section 8, that macro F1 averages only categories where F1 is defined. Quote the micro F1 (0.615) as the overall figure.
- Delta against section 8 (static files, no HTTP): TP 2 → 8, FN 16 → 10, recall 0.111 → 0.444, F1 0.200 → 0.615. Six categories are newly covered over live headers and static resource loading: `CSP_MISSING`, `XCTO_MISSING`, `REFERRER_MISSING`, `FRAME_PROTECTION_MISSING`, `SRI_MISSING`, `FORM_HTTP_ACTION`. Evidence on the run: vulnerable `index.html` gave `hsts`/`csp`/`nosniff`/`referrer` all `missing`, `mixed-content` `review` (3 HTTP references), `sri-coverage` `review` with `missing=2`, `mixed-content-extra` `form=1`, and jQuery 1.12.4. Healthy `index.html` gave all four header checks `observed` (HSTS `max-age=31536000`) and jQuery 3.7.1. Each `about.html` was also fetched and audited; its header predictions are unscored (see caveat 4).

Categories that remain uncovered, and why (10 present IDs, all counted as FN):

| Ground-truth IDs | Present on | Why uncovered |
|---|---|---|
| `INLINE_EVENT_HANDLER`, `INLINE_SCRIPT`, `TARGET_BLANK_NOOPENER`, `IMG_ALT_MISSING`, `IMG_SIZE_MISSING`, `PASSWORD_AUTOCOMPLETE_MISSING` | vulnerable `index.html` (6) | No standalone check in the inspected production modules. `web-dynamic.mjs` only surfaces inline-script and handler counts as hints inside the browser-dynamic `dynamic-loads` check, which needs an approved lab browser origin and was not run. |
| `META_DESCRIPTION_MISSING`, `VIEWPORT_MISSING`, `LANG_MISSING`, `CHARSET_MISSING` | vulnerable `about.html` (4) | No production check in any inspected module. Production never judges these meta and attribute properties. |
| `TITLE_MISSING`, `DEPRECATED_TAG` | controls, absent on both sites | Correctly never predicted (TN). No production check; absence is the expected result either way. |

Exercised over live headers but unscored (no ground-truth ID exists for them): `hsts` (`missing` on vulnerable, `observed` on healthy), `cookie-flags` (`not-applicable`, 0 `Set-Cookie` on every page), `frame-options` on healthy (`deny`), plus `Permissions-Policy` and `Cross-Origin-Opener-Policy` detailed checks. `tls-certificate`, `tls-negotiated`, and `https-redirect` were `unverified` on every page: loopback HTTP has no TLS handshake and the redirect observation was disabled, so no TLS or redirect claim is measured here.

Caveats, each load-bearing:

1. Synthetic fixtures only. This is not a Juice Shop result, not a live-target result, and not a real-site performance estimate. Where a production check exists the planted defects remain deliberately separable (mappable subset = 1.000).
2. Transport translator, stated plainly. Production code never dials the pinned address string and never performs DNS. The only network traffic is real HTTP GETs to `127.0.0.1:<ephemeral>` from the translator and from the runner fidelity probe. The audit target label is `https://bench.example/<page>` because the production validator rejects loopback, IP-literal, and `http://` targets (probe codes above). secretscan:allow
3. Healthy SRI still flags in production. `sri-coverage` on healthy `index.html` is `review` with `unmatchable=2`, because the fixture integrity values are placeholder strings with invalid hash lengths. The adapter rule requires `metrics.missing > 0`, so no `SRI_MISSING` false positive is emitted. A looser "any review predicts" rule would produce FP=1 here. The gate is load-bearing, not cosmetic.
4. Ground-truth scoping hides nothing, but must be read. On vulnerable `about.html` production correctly finds all four security headers missing. Ground truth has no header entries for `about.html`, so those 4 predictions are printed as unscored extras and excluded from the scorer (the `run.mjs` convention). Without scoping they would count as FP=4 against labels that were never asserted. The ground-truth file was not extended, because changing it would change the section 4.1 and section 8 denominators.
5. `FRAME_PROTECTION_MISSING` uses two production signals together. The detailed `frame-options` check records a missing `X-Frame-Options` as a presence observation (scoreable false), and by itself ignores CSP `frame-ancestors`. The adapter additionally requires the live CSP header (read with `web-passive.mjs` `cspDirectiveNames`) to lack `frame-ancestors`, which matches the ground-truth definition. The older `evaluate.mjs` frame grading is not part of the `web-audit` check set and was not used.
6. The vulnerable-library judgement is unchanged from section 8: the adapter threshold over production-extracted name and version pairs. Retire.js and KEV catalogues were not wired in. The Bootstrap stylesheet reference never enters `js-inventory`; the scored evidence is the jQuery script reference.
7. The asset bench (n=70, `ground-truth-assets.json`) is unchanged and still file-based. Re-run today: `node poc/tools/bench-synth/run-assets.mjs` exits 0 with all entries matched. Loopback transport was not added there because its production module (`web-js-analysis.mjs`) is pure body analysis, and same-origin asset fetching in production is pinned to public HTTPS hosts.
8. Neighbour results re-confirmed today, unchanged: `node poc/tools/bench-synth/run.mjs` exit 0, overall 1.000 on the built-in analyzer (section 4.1); `node poc/tools/bench-synth/run-production.mjs` exit 0, TP=2, FP=0, FN=16, F1=0.200 (section 8); `node --test poc/test/web-bench-metrics.test.mjs` 12 pass. Never merge these series: each measures a different analyzer path.
9. Diagnostic coverage (`web-score.mjs`) is a different metric and is still not measured by this run. See section 5.

## 9. Juice Shop detail-run scoring — recorded 2026-12-13

This dated section records the W3-88 prep scoring of two historical detail-mode runs against the draft Juice Shop ground truth. It is a scoring of past detail-mode output. It is not a passive measurement. It is not a competitor parity measurement, and no competitor was run for it.

Ground truth: `poc/tools/bench-synth/juice-ground-truth.json` (`groundTruthVersion` `juice-v1-draft`, `summary.primaryPositiveItems` = 5). Its `freezeStatus` is still `DRAFT ... NOT live-verified`. The 5 primary passive items (`excludeFromPrimary` = false) are `JS-CSP-001` (`header:csp`, target `/`), `JS-CORS-001` (`header:cors`, target `/`), `JS-DIRLIST-001` (`info-leak`, target `/ftp/legal.md`), `JS-CREDS-001` (`info-leak`, target `/`), and `JS-VULNCOMP-004` (`outdated-component`, target `/.well-known/security.txt`). The other 117 items are excluded from this primary denominator by the adapter and are not scored here.

Scoring method (no network access, existing files only): predictions were projected with `findingsToPredictions` from `poc/tools/bench-synth/juice-adapter.mjs` and scored with `computeBenchmarkMetrics` from `poc/src/web-bench-metrics.mjs` against `toScorerGroundTruth` from the same adapter. The adapter drops `info`-severity findings from the finding surface, so candidate prediction counts below are post-drop counts, not raw finding counts.

Runs scored, each with `mode` = `detail` in its file:

- `poc/out/detail-127.0.0.1_3000_-20261212-185054/findings.json` — 23 findings, all confidence `推定` (candidate). After the adapter info-drop: 5 candidate predictions.
- `poc/out/detail-127.0.0.1_3000_-20261212-190415-77ad/findings.json` — 15 findings, all confidence `推定` (candidate). After the adapter info-drop: 11 candidate predictions.

| Run | Confirmed TP/FP/FN | Candidate TP/FP | Candidate precision | Candidate recall | Candidate F1 |
|---|---|---|---|---|---|
| 185054 | 0/0/5 | 2/3 | 0.400 | 0.400 | 0.400 |
| 190415 | 0/0/5 | 2/9 | 0.182 | 0.400 | 0.250 |

- Confirmed series (primary): TP=0, FP=0, FN=5 in each run. Precision is `null` (zero confirmed predictions), recall is 0.000. This follows from the evidence shape, not from a judgement that the findings are wrong: every finding in both files is confidence `推定` (candidate), none is `確認済み` (confirmed).
- Candidate secondary series: TP=2 in each run. The 2 candidate exact matches are `JS-CSP-001` and `JS-CORS-001` in both runs (root-target `header:csp` and `header:cors` findings at severity medium). Candidate recall is therefore 2/5 = 0.400 in each run. Candidate precision differs because the post-drop candidate prediction totals differ (2/5 = 0.400 in run 185054; 2/11 = 0.182 in run 190415).
- Misses in both runs (candidate FN = 3 of 5): `JS-DIRLIST-001`, `JS-VULNCOMP-004`, and `JS-CREDS-001` have no matching candidate prediction in either run.

Caveats, each load-bearing:

1. Detail mode, not passive. Both scored files are `mode` = `detail` runs. Their findings aggregate multiple tool outputs. This scoring therefore says nothing about what a passive (simple-mode) URL check would detect, and it must not be quoted as a passive-mode precision, recall, or F1.
2. Not competitor parity. No competitor service or tool was run for this section. `securi-oss-audit-v2/21-COMPETITOR-BENCHMARK.md` remains a plan only (see section 6 item 10). Nothing here establishes parity or non-parity with any competitor.
3. Draft ground truth. `juice-ground-truth.json` is `juice-v1-draft` and `NOT live-verified`. These numbers are scoring against that draft primary set of 5 items. They become a benchmark measurement only after the freeze and live-confirmation steps in the ground-truth header and `PARITY-PROTOCOL` sections 4.1–4.2 are completed.
4. Candidate precision depends on the adapter projection. The `info`-severity drop (18 findings in run 185054, 4 in run 190415) is part of the stated method above. Re-scoring raw findings without that projection would give different candidate denominators and is a different measurement.
5. Diagnostic coverage (`web-score.mjs`) is a different metric and is not measured by this scoring. See section 5.
6. Earlier text retained as history. Section 6 item 1 ("Juice Shop precision, recall, F1 ... not measured") described the state before this scoring existed. This section supersedes it only for the two named detail-mode runs scored above. A passive-mode Juice Shop measurement is still not measured.

## 10. Juice Shop passive-primitives run — measured 2026-12-13

This section supersedes the last sentence of section 9 item 6 for the one run named below only. It measures the passive primitives directly, because the gated audit path refuses the loopback HTTP target by design (evidence below). It is not a `web-audit` simple-mode measurement and it is not diagnostic coverage (section 5).

Commands run (loopback only, one passive `GET /` for primitives):

```sh
node /tmp/juice-passive-audit.mjs   # gated-entry refusal probe + primitives over one GET /
node /tmp/juice-passive-map-score.mjs  # primitive output -> findings.json -> juice-adapter scoreRun
node /tmp/score-juice.mjs poc/out/passive-juice-20261213/findings.json  # independent re-score from disk
```

Observed facts:

- Gated path refused loopback HTTP on all five entry points (`validatePassiveTarget`, `parsePublicAuditTarget`, `createWebAudit` simple, `createWebAudit` detailed, `runPassiveAudit`): each raised `PassiveAuditError` code `invalid-target` (public HTTPS root URL required). No gated fetch occurred.
- Container: image `bkimminich/juice-shop:latest` present. Container `securi-juice-lab` was already running at `127.0.0.1:3000->3000/tcp` when this run started (started 2026-12-13 20:54:20 JST by a parallel detailed run, section 9), serving version 20.5.0. The planning premise "container was removed" was therefore already overtaken. This run used the running loopback instance for its single passive `GET /`. secretscan:allow
- The container was **not** removed by this run. At 20:58 JST a parallel detailed diagnosis and a ZAP baseline against the same container were actively running (log lines and growing tool outputs observed). Removing another run's live target would corrupt that measurement. Owner cleanup, once those runs finish: `docker rm -f securi-juice-lab`.
- Primitives over the one `GET /` (HTTP 200): `Access-Control-Allow-Origin: *` present; no `Content-Security-Policy` header (and no CSP meta tag in the 9,984-byte shell); `X-Content-Type-Options: nosniff`, `X-Frame-Options: SAMEORIGIN`, and `Permissions-Policy` present; no `Server` or `X-Powered-By`. Probe totals: 20 checks (11 detailed-response + 8 public-HTML + 1 response-header server check), by status `observed` 13, `unverified` 7. `cve-correlation` and `js-inventory` were `unverified`; the shell contains no password strings.
- Findings file: `poc/out/passive-juice-20261213/findings.json` (new file; no pre-existing passive-juice artifact existed at write time, and the writer aborts rather than overwriting if the path appears). No W3-104 passive artifact was found to merge; the section 9 detail runs are the separate scored artifacts. Mapping rule: a header value or absence deterministically observed in the 200 response becomes a finding (severity `medium` for `header:csp` and `header:cors`, matching the poc detail-run convention; confidence `確認済み` per the deterministic-header rule in `poc/src/normalize/common.mjs`). Presence-only detailed observations (`scoreable: false`) and unverified inventory checks emitted no finding. Result: 2 findings, both target `/` — `header:csp` and `header:cors`.

Measured results (ground truth `poc/tools/bench-synth/juice-ground-truth.json`, primary 5 only, via `juice-adapter` `scoreRun`; 117 excluded items reported, never scored):

| Series | TP | FP | FN | Precision | Recall | F1 |
|---|---|---|---|---|---|---|
| Confirmed (main) | 2 | 0 | 3 | 1.000 | 0.400 | 0.571 |
| Candidate (secondary) | 0 | 0 | 5 main-series FN; 0 candidate exact | null | 0.000 | null |

- Detected: `JS-CSP-001` (`header:csp`, `/`) and `JS-CORS-001` (`header:cors`, `/`), both confirmed exact matches. Per-category recall is 1.000 for those two categories and 0.000 for `info-leak` (0/2) and `outdated-component` (0/1).
- Missed: `JS-DIRLIST-001` (`info-leak`, `/ftp/legal.md`), `JS-CREDS-001` (`info-leak`, `/`), and `JS-VULNCOMP-004` (`outdated-component`, `/.well-known/security.txt`). All three need a fetch outside the one-`GET /` scope (linked file, frontend bundle secret scan, and `security.txt`/CSAF document respectively), so this scope cannot detect them. The misses are scope limits, not evidence of absence.
- Macro F1 printed by the scorer (1.000) averages only the two categories where F1 is defined. It must not be quoted as the overall F1. The overall F1 is the micro value 0.571.
- Sensitivity (scored in memory only, not written): downgrading both findings to candidate `推定` gives confirmed TP=0 and candidate exact TP=2, matching the section 9 detail-run pattern (same two items detected, same three missed). FP and total detected items are unchanged; only the confidence surface moves.

Caveats, each load-bearing:

1. Primitives, not the gated audit. The gated `web-audit` path refused this target by design, so no simple-mode or detailed-mode production report was measured. The mapping from primitive checks to findings is this run's documented rule, not a production code path.
2. One-`GET /` scope. Recall 0.400 is against all 5 primary items, including 3 that the declared scope cannot reach. A scope-matched denominator (2 header items reachable from `GET /` alone) would give recall 1.000 on those 2, but that is a different measurement and is not the headline number above.
3. Draft ground truth. `juice-ground-truth.json` is `juice-v1-draft` and `NOT live-verified`. Live header observations above confirm the two header items against a running instance; the three missed items remain pending live confirmation per their ground-truth notes.
4. Single run, single response. No repeat runs, no healthy-environment false-positive procedure (section 5), and no diagnostic-coverage measurement follow from this section.

## 11. Juice Shop true passive `web-audit` run (simple + public-detailed) — measured 2026-12-13

This section is distinct from section 10 and must never be merged with it. Section 10 measured passive primitives with a run-specific header-to-finding mapping rule. This section measures the production `createWebAudit` pipeline itself (simple mode plus public-detailed mode) against the same loopback Juice Shop and the same draft primary-5 ground truth. No lab or active tool was used. No external target was contacted.

Commands run (loopback server `securi-juice-lab`, `127.0.0.1:3000->3000/tcp`, was already running and was reused; this run neither started nor stopped it): secretscan:allow

```sh
node /tmp/juice-passive-run.mjs    # createWebAudit simple + public-detailed -> artifact (see path note)
node /tmp/juice-score-run.mjs      # juice-adapter scoreRun, findings surface and checks surface
```

Method and load-bearing deviations:

- The gated entry rejects the loopback target by design (`parsePublicAuditTarget` requires a dotted public HTTPS hostname; `resolvePublicAddress` rejects non-public IPv4). The driver therefore audits the alias `https://juice.example/` with `allowedHosts: ['juice.example']` and injects a loopback-only transport into `createWebAudit` that performs one manual-redirect `GET http://127.0.0.1:3000/` per mode and feeds `onHtml`/`onSignalHeaders`/`onAddress` exactly like `runPassiveAudit`. All downstream analysis (public-HTML signals, detailed-response checks, mode projection) is unmodified production code. secretscan:allow
- Transport-returned base checks replicate the unexported `evaluateHeaders`/`cookieCheck` rules of `poc/src/web-passive.mjs` (HSTS/CSP/nosniff/referrer plus cookie flags) for this target. No redirect or TLS rows exist on plain-HTTP loopback. DNS and mail inspectors were stubbed to unavailable (loopback has no public DNS; this guarantees zero external queries and yields unverified rows). No advisory catalogs were wired, and Web-Check, crawl, modern-TLS, script-inspection, and replay stages were all off. The pinned same-origin asset stage is inert for a non-public address (caught failure, no asset checks).
- Artifact: `poc/out/passive-juice-20261213/findings-createwebaudit.json` with top-level `findings[]` (3) and `checks[]` (48 combined, deduped across modes). Path note: the requested path `findings.json` in that directory already holds the section 10 primitives artifact, whose writer deliberately aborts rather than overwriting. This run briefly overwrote that path before the collision was noticed; the section 10 file was immediately regenerated with its own mapper (`/tmp/juice-passive-map-score.mjs`) and re-verified (TP=2, FP=0, FN=3, exactly as section 10 records), and this run's artifact was preserved under the distinct filename above. Nothing was lost. Scoring must use ONE surface: `findings[]` mirrors `checks[]` through the frozen `CHECK_TO_CATEGORY` table, so passing both to `scoreRun` double-counts duplicates as false positives. Both single-surface scorings were run and gave identical counts.

Measured results (primary 5 only, 117 excluded items reported, never scored):

| Series | TP | FP | FN | Precision | Recall | F1 |
|---|---|---|---|---|---|---|
| Confirmed (main, micro) | 1 | 2 | 4 | 0.333 | 0.200 | 0.250 |
| Candidate (secondary) | 0 | 0 | 5 main-series FN; 0 candidate exact | null | 0.000 | null |

- Detected: `JS-CSP-001` (`header:csp`, `/`, medium) confirmed exact. Root response carries no `Content-Security-Policy`. Per-category `header:csp` precision/recall/F1 all 1.000.
- Confirmed false positives against primary 5: `header:hsts` and `header:referrer` (both `missing`, medium, target `/`). Both are true observations of the loopback response (no HSTS — expected on plain HTTP — and no `Referrer-Policy`), but neither has a primary-5 ground-truth item, so both count as FP here.
- Missed: `JS-CORS-001` — production detailed check `declared-cors` reports `Access-Control-Allow-Origin: *` as `observed` (presence only, `scoreable: false`); it never emits `missing`/`review`, and `declared-cors` has no entry in `CHECK_TO_CATEGORY`, so no prediction exists. This is the exact point where section 10 differs: its mapping rule promotes the same observed `*` to a confirmed `header:cors` finding (TP there, FN here). `JS-DIRLIST-001` (`/ftp/legal.md`) and `JS-VULNCOMP-004` (`/.well-known/security.txt`) were never fetched (no crawl; `cve-correlation` unverified with no advisory catalog wired). `JS-CREDS-001` and `JS-DIRLIST-001` (`info-leak` FN=2): `server-software` was `unverified` (no `Server` header), so no `info-leak` prediction exists in either series.
- Macro F1 printed by the scorer (1.000) averages only `header:csp`, the sole category where F1 is defined. It must not be quoted as the overall F1. The overall F1 is the micro value 0.250.
- Simple run: HTTP 200, 21 displayed checks of 32 total (projection withheld tls/external/mixed/blacklist rows). Public-detailed run: HTTP 200, 48 checks. Combined issue checks: only `hsts`, `csp`, `referrer` (`missing`); `nosniff` observed; `cookie-flags` not-applicable (0 `Set-Cookie`); `js-inventory` unverified.

Caveats, each load-bearing:

1. Alias-plus-loopback-transport driver. Production analysis stages ran unmodified, but target validation, address resolution, base header checks, and DNS/mail were necessarily shimmed or stubbed as stated above. This measures production `createWebAudit` analysis behavior on a loopback-shaped input, not the unshimmed public-HTTPS entry path.
2. Draft ground truth. `juice-ground-truth.json` is `juice-v1-draft` and `NOT live-verified`. Live response headers confirm the CSP/CORS/HSTS/referrer observations against a running instance; the three non-header items remain pending live confirmation.
3. Single run. No repeat runs, no healthy-environment false-positive procedure (section 5), and no diagnostic-coverage measurement follow from this section. Section 10 numbers (TP=2/FP=0/FN=3) measure a different method and must not be averaged with, or substituted for, the numbers above.

## 12. Juice Shop detail run W3-56 scoring — recorded 2026-12-13

This dated section scores one detail-mode run against the Juice Shop primary 5 only. It is a scoring of past detail-mode output. It is not a passive measurement. No scan was run for this scoring, and no competitor was run for it.

Run scored: `poc/out/detail-127.0.0.1_3000_-20261213-205431-7c7c/findings.json` (`runId` `detail-127.0.0.1_3000_-20261213-205431-7c7c`, `mode` = `detail`). It holds 12 deduped findings: 10 nuclei-sourced and 2 wapiti-sourced by the `tool` field (the CSP finding is deduped with sources `nuclei` and `wapiti`). By severity: `info` 10, `low` 1, `critical` 1. By confidence: `推定` (candidate) 12, `確認済み` (confirmed) 0, `未確認` 0. The two non-`info` findings are SQL Injection (`sqli`, `critical`, target `/rest/products/search`, parameter `q`, DBMS SQLite) and Content Security Policy Configuration (`header:csp`, `low`, target `/`, evidence "CSP is not set").

Scoring method (no network access, existing files only): `loadGroundTruth` and `scoreRun(doc, { findings })` from `poc/tools/bench-synth/juice-adapter.mjs`, which projects ground truth with `toScorerGroundTruth`, converts findings with `findingsToPredictions`, and calls `computeBenchmarkMetrics` from `poc/src/web-bench-metrics.mjs`. The adapter drops `info`-severity findings from the finding surface, so 10 of 12 findings were dropped and 2 candidate predictions remained: `sqli` at `/rest/products/search` (severity level 5) and `header:csp` at `/` (severity level 2). No checks surface was passed. The adapter reported 117 excluded items, which were never scored.

Ground truth: `poc/tools/bench-synth/juice-ground-truth.json` (`groundTruthVersion` `juice-v1-draft`, `summary.primaryPositiveItems` = 5). The 5 primary items are `JS-CSP-001` (`header:csp`, target `/`, expected severity medium/level 3), `JS-CORS-001` (`header:cors`, target `/`, medium/3), `JS-DIRLIST-001` (`info-leak`, target `/ftp/legal.md`, low/2), `JS-CREDS-001` (`info-leak`, target `/`, high/4), and `JS-VULNCOMP-004` (`outdated-component`, target `/.well-known/security.txt`, medium/3).

Measured results (primary 5 only, via `scoreRun`):

| Series | TP | FP | FN | Precision | Recall | F1 |
|---|---|---|---|---|---|---|
| Confirmed (main, micro) | 0 | 0 | 5 | null | 0.000 | null |
| Candidate (secondary, exact) | 0 | 2 | 5 main-series FN; 0 candidate exact | 0.000 | 0.000 | null |

- Confirmed series: TP=0, FP=0, FN=5. Precision is `null` because there are 0 confirmed predictions. Recall is 0/5 = 0.000. This follows from the evidence shape: all 12 findings are candidate (`推定`), none is confirmed (`確認済み`).
- Candidate secondary series: candidate exact TP=0, candidate FP=2 (both post-drop predictions are unmatched at exact severity), candidate partial matches=1. Candidate precision is 0/2 = 0.000 and candidate recall is 0/5 = 0.000, so F1 is `null`. Macro precision is `null` (no category has a defined precision), macro recall is 0.000, and macro F1 is `null`. The micro values above are the headline numbers; no macro F1 is defined here to quote.
- Detected at candidate-partial level only: `JS-CSP-001`. The `header:csp` finding at `/` matches the ground-truth target and category exactly, but it is candidate confidence and severity `low` (level 2) against expected medium (level 3), a 1-step difference. It therefore counts as 1 candidate partial match, not as a confirmed TP and not as a candidate exact TP. This differs from section 9, where the CSP findings were severity medium and counted as candidate exact matches.
- Missed (main-series FN = 5, which is all 5 primary items): `JS-CORS-001` has no `header:cors` finding in this run at all. `JS-DIRLIST-001` (`/ftp/legal.md`), `JS-CREDS-001` (`/`, `info-leak`), and `JS-VULNCOMP-004` (`outdated-component`) likewise have no matching prediction. The 10 dropped `info` findings include 4 `info-leak` fingerprints at `/` and 6 missing-header rows (`header:coep`, `header:coop`, `header:corp`, `header:hsts`, `header:referrer`, `header:xpcdp`), all at `/`; none matches DIRLIST, CREDS, CORS, or VULNCOMP at a scored severity and target.

SQLi note (load-bearing): the scorer counts the `sqli` candidate prediction at `/rest/products/search` as a candidate FP against the primary 5, because no primary item has that target and category. That FP is an artifact of the passive primary denominator, not a claim that the finding is false in the lab. All 7 `sqli` items in the ground-truth file have `excludeFromPrimary` = true, a null target, and passive detectability `not-passive-detectable` (an active crafted-payload probe, Track L). The Wapiti SQLi critical finding is therefore a lab-detected item outside the passive primary set: it earns no primary TP credit here, and its primary-series FP must not be read as a lab false alarm. No lab precision or recall is stated here, because no frozen lab ground truth with per-target locations was scored.

Caveats, each load-bearing:

1. Detail mode, not passive. This file is a `detail` run aggregating nuclei and wapiti output. These numbers must not be quoted as passive-mode (simple-mode) precision, recall, or F1. Sections 10 and 11 measure the passive surfaces separately and must not be merged or averaged with this section.
2. Draft ground truth. `juice-ground-truth.json` is `juice-v1-draft` and `NOT live-verified`. The primary 5 keep their draft status here; live header observations in sections 10 and 11 do not freeze this file.
3. Candidate precision depends on the adapter projection. The `info`-severity drop (10 findings) and the 1-step severity tolerance are part of the stated method. Scoring raw findings without that projection would give different candidate denominators and is a different measurement.
4. Single run. No repeat runs, no healthy-environment false-positive procedure (section 5), and no diagnostic-coverage measurement (`web-score.mjs`, section 5) follow from this section.

## 13. Juice Shop passive extended fetch (the 3 section-10 misses) — measured 2026-12-13

This section was commissioned as "section 11"; sections 11 and 12 were appended by parallel runs during this run, so it is appended as the next section (13) without renumbering them. It extends the section 10 artifact in place: the same `poc/out/passive-juice-20261213/findings.json` keeps its two confirmed CSP/CORS findings and gains three candidate findings from passive loopback fetches aimed only at the three section-10 misses. It is still not a production `web-audit` measurement (section 11 measures that pipeline separately; never merge or average these series).

Commands run (loopback only, passive GETs, manual redirect, 15s timeout, no payloads and no login):

```sh
node /tmp/juice-extended-fetch.mjs    # GET / + /main.js + security.txt/CSAF cascade + /ftp/legal.md -> /tmp/juice-extended-raw.json
node /tmp/juice-extended-merge.mjs    # raw -> append findings (CSP/CORS asserted unchanged) -> juice-adapter scoreRun
node /tmp/score-juice.mjs poc/out/passive-juice-20261213/findings.json  # independent re-score from disk
```

Container: `securi-juice-lab` (`bkimminich/juice-shop:latest`, `127.0.0.1:3000->3000/tcp`) was running when this run started (the section 10 instance), then was found removed (connection refused; image still present) before the fetches. This run restarted it loopback-only at 2026-12-13T12:01:49Z (instance `09c78323ebe2`), fetched, and removed that instance. A different parallel instance (`ee6ec2197072`, started 12:05:12Z) appeared afterwards and was left running untouched, because this run did not start it. Owner cleanup for that instance, once parallel runs finish: `docker rm -f securi-juice-lab`. secretscan:allow

Observed fetches (all HTTP 200): `GET /` (9,984B shell; poc `scanHtml` same-origin scripts include `/main.js`; `inspectPublicHtml` `js-inventory` = `unverified`), `GET /main.js` (1,274,343B), `GET /.well-known/security.txt` (483B, `text/plain`, carries a `Csaf:` provider-metadata field), `GET /.well-known/csaf/provider-metadata.json` (1,023B JSON, publisher OWASP Juice Shop, distribution directory `/.well-known/csaf/`), `GET /.well-known/csaf/index.txt` (116B, lists 3 advisories), the 3 listed advisories, and `GET /ftp/legal.md` (3,047B).

Per-item evidence and mapping (all three are candidate `推定`, low/medium/high exactly as frozen in the ground truth; candidate because the ground truth sets `expectedConfidenceMin: candidate` for these three, poc treats CVE/DB matching as `推定` (`normalize/common.mjs`), poc secret hits are candidates (`web-js-analysis.mjs`), and the `/ftp` chain is indirect):

- `JS-DIRLIST-001` → candidate `info-leak`, low, target `/ftp/legal.md`. The file itself is benign markdown ("# Legal Information" lorem-ipsum legal text, no HTML listing markers and no anchors); it is not a directory-listing page. The candidate rests on anonymous HTTP-200 delivery of the linked `/ftp` file per the ground-truth chain. The `/ftp/` index itself was not fetched (outside this run's scope), so no listing page was observed.
- `JS-VULNCOMP-004` → candidate `outdated-component`, medium, target `/.well-known/security.txt`. Two listed advisories parse as CSAF JSON and name CVE-2020-15084 and CVE-2020-36604, both with `product_status.known_affected: ["juice-shop/juice-shop"]`; the 2021 document title names hoek prototype pollution via the clone function. The third listed file (`2024/juice-shop-sa-general.json`) returned the SPA shell as `text/html` (9,984B, non-JSON) and contributed no CVE; a status-only check would have miscounted it.
- `JS-CREDS-001` → candidate `info-leak`, high, target `/`. `/main.js` contains adjacent backtick-quoted `testingUsername` (value length 19, ending at the juice-sh.op testing domain) and `testingPassword` (value length 17) assignments separated by one character. Values are recorded masked (lengths only) in the artifact and are not reproduced here. Load-bearing primitive gaps: poc `findPossibleSecrets` returned 0 candidates and poc `maskSecrets` (81 hits elsewhere) did not mask this pair, because both poc patterns accept only single/double quotes while this pair uses backticks behind identifier-prefixed keys; the 1,274,343B bundle also exceeds the poc asset cap `MAX_ASSET_BYTES` (512KB, `web-assets.mjs`), so the production asset stage would not fetch it as-is. Detection here used a driver pattern with the poc key shape extended to backticks. No login was attempted, so validity remains unconfirmed — hence candidate, not confirmed.

Measured results (primary 5 only, via `juice-adapter` `scoreRun`; 117 excluded items reported, never scored; before = section 10 findings only, after = merged file):

| Series | Before TP/FP/FN | After TP/FP/FN | After precision | After recall | After F1 |
|---|---|---|---|---|---|
| Confirmed (main, micro) | 2/0/3 | 2/0/3 | 1.000 | 0.400 | 0.571 |
| Candidate (secondary, exact) | 0/0 | 3/0 | 1.000 | 0.600 | 0.750 |

- The main (confirmed) series is unchanged: the scorer's main FN includes candidate-matched items, so TP=2/FP=0/FN=3 and micro F1 0.571 carry over from section 10. Quoting main recall 0.400 as "still missing three" without the candidate series would be wrong in the other direction.
- Combined exact detections (confirmed + candidate) go from 2 of 5 to 5 of 5, still with 0 FP in either series and 0 partial matches. All three new findings are exact at target, category, and severity.
- The scorer's per-category table is main-series only, so `info-leak` there still reads TP=0/FN=2 and `outdated-component` TP=0/FN=1 after the merge. Those rows do not mean the items are undetected; they mean no confirmed prediction exists for them.
- Sensitivity (not the headline, scored by construction): upgrading the three candidates to confirmed would give main TP=5/FP=0/FN=0 (P/R/F1 = 1.000). That upgrade was not made, because it contradicts the frozen candidate surface for these items and the poc confidence conventions above. It is stated only so the ceiling of the confidence choice is explicit.

Caveats, each load-bearing:

1. Driver mapping, still not the gated audit. Section 10 established that the gated production path refuses loopback HTTP by design. The CSAF cascade and the backtick-aware credential pattern are this run's `/tmp` driver logic over simple fetches plus poc primitives where they apply. Sections 11 and 13 therefore measure different surfaces of the same target and must not be merged or averaged.
2. Poc gaps are findings, not footnotes. On today's poc code the production asset path would still miss `JS-CREDS-001` (quote class plus 512KB cap) and the production `cve-correlation` check still needs an advisory catalog wired to the CSAF documents fetched here. A headline "5 of 5 detected" for this driver must not be quoted as production-path recall.
3. Draft ground truth, live evidence. `juice-ground-truth.json` remains `juice-v1-draft` / `NOT live-verified` as a file, and this section does not freeze it. The fetches above do live-confirm the passive evidence chain for the three items against the running `latest` image (no version string was re-checked in this run; section 10 recorded 20.5.0 for the same image).
4. Single run. No repeat runs, no healthy-environment false-positive procedure (section 5), and no diagnostic-coverage measurement (`web-score.mjs`, section 5) follow from this section. Credential values were never written to any artifact (masked lengths only), and no login or payload was sent at any point.

## 14. Juice Shop ZAP live baseline run W3-153 — measured 2026-12-13

This section is appended as section 14 without renumbering earlier sections. It records the first live ZAP baseline run in this inventory. Section 7.5 described the runner modes before any live run was measured. This run launched ZAP against the loopback Juice Shop target through the lab runner. It measured the normalize bridge from raw ZAP output to findings. It is not a passive production-path measurement, and its findings must not be merged or averaged with sections 10, 11, or 13.

Run facts:

- Wrapper path resolve succeeded. `resolveZapScript` in `poc/tools/lab/zap-runner.mjs` resolved the bundled wrapper `poc/tools/lab/zap-baseline-wrapper.py` (`WRAPPER_SCRIPT_PATH`). That wrapper maps `-t` and `-J` to `zap.sh -cmd -quickurl <target> -quickout <output>`, refuses any non-loopback target with exit code 2, and defaults to `/Applications/ZAP.app/Contents/Java/zap.sh`.
- The run exited 0 in about 50 seconds. Target was Juice Shop on loopback only: `http://127.0.0.1:3000`. secretscan:allow
- Artifact: `poc/out/zap-live-20261213T210608/zap-report.json`. The report records `@programName` ZAP, `@version` 2.17.1, and `@generated` 2026-12-13 21:06:50 local time (`created` 2026-12-13T12:06:50Z).
- Quickout result: 1 site, 3 alert types, 12 instances in total.

| ZAP alert type | Instances | Normalized category | Severity |
|---|---|---|---|
| Content Security Policy header missing | 4 | `header:csp` | medium |
| Cross-domain misconfiguration | 3 | `web-other` | medium |
| Modern Web application | 5 | `web-other` | info |

Normalize bridge (`normalizeZap` in `poc/src/normalize/zap.mjs`, driven from `poc/src/modes.mjs`): 12 instances became 12 findings, all with `tool` `zap` and candidate confidence `推定`. By severity the bridge emitted 7 `medium` and 5 `info` findings. Rejected count was 0: every instance in the report produced a finding, and no instance was dropped. The 4 CSP instances normalize to `header:csp` at medium. The 3 cross-domain instances and the 5 modern-web-application instances both normalize to the generic `web-other` category, at medium and info respectively. This counts check was re-run from the artifact on disk for this section and matched the run record.

Overlap note (load-bearing): the ZAP CSP-missing and cross-domain alerts cover the same candidate territory as the passive path in section 10. Section 10 found no CSP header and `Access-Control-Allow-Origin: *` on `GET /`, and mapped them to confirmed `header:csp` and `header:cors` findings at `/`. ZAP found CSP missing on 4 URLs and cross-domain misconfiguration on 3 URLs, including `/`. These are two tools observing the same missing-header facts on the same target, not two independent confirmations of two separate defects. Any combined tally must count each underlying header fact once. In particular, the 3 ZAP cross-domain instances must not be added to section 10 as three more CORS findings, and the 4 CSP instances must not be read as four separate CSP defects.

Caveats, each load-bearing:

1. Competitor baseline, not a production-path score. ZAP quickout is an active-mode competitor scan run through a lab wrapper. Its 12 findings say nothing about what the gated `web-audit` path detects, and no precision, recall, or F1 against the primary 5 is stated or implied here.
2. Candidate confidence only. All 12 normalized findings carry candidate confidence (`推定`). None is a confirmed (`確認済み`) finding, so this run cannot be quoted as ZAP-confirmed evidence for any primary item.
3. Generic category loss. Two of the three alert types collapse into `web-other` during normalization. Category-level comparisons against ground truth (`header:cors` in particular) cannot use the cross-domain rows as `header:cors` predictions without a separate, stated mapping rule.
4. Single run. No repeat runs, no healthy-environment false-positive procedure (section 5), and no diagnostic-coverage measurement (`web-score.mjs`, section 5) follow from this section.

## 15. Juice Shop createWebAudit rescore after declared-cors adapter mapping W3-164 — recorded 2026-12-13

This dated section records the landing of the CORS candidate mapping in the frozen bench adapter and the resulting rescore of the existing W3-121 re-run artifact. It is a rescore of that recorded artifact (checks surface only, primary 5 only). No new scan was run for this section, and no competitor was run for it. It inherits the section 11 alias-plus-loopback-transport deviations and must not be merged or averaged with sections 10, 13, or 14.

Adapter change (`poc/tools/bench-synth/juice-adapter.mjs`): `CHECK_TO_CATEGORY` now carries `'declared-cors': 'header:cors'`, and `DEFAULT_SEVERITY_BY_CATEGORY` now carries `'header:cors': 3`. The mapping does not upgrade confidence: the production `declared-cors` row is `review` / `inferred` / candidate-only, so it scores only in the candidate secondary series, never in the confirmed main series.

Artifact rescored: `poc/out/passive-juice-20261213/findings-createwebaudit-rescore.json` (48 checks; see `rescore.md` in the same directory for the re-run record). Ground truth: `poc/tools/bench-synth/juice-ground-truth.json`, primary 5 only (117 excluded items reported, never scored).

| Series / count | Before (frozen pre-mapping adapter) | After (landed W3-164 mapping) |
|---|---|---|
| TP-main | 1 | 1 (unchanged) |
| Candidate exact | 0 | 1 |
| FP-main | 2 | 2 |
| FN-main | 4 | 4 |
| `droppedUnmapped` | 1 | 0 |

- Candidate P/R/F1 after the mapping: 1.000 / 0.200 / 0.333 (1 candidate exact match, `JS-CORS-001`, out of 1 candidate prediction and 5 primary positives).
- Main micro P/R/F1 is unchanged at 0.333 / 0.200 / 0.250. A candidate exact match never enters the main series, so TP-main stays 1 (`JS-CSP-001` only), FP-main stays 2 (`header:hsts`, `header:referrer`), and FN-main stays 4, including `JS-CORS-001` as a main-series FN despite its candidate exact match.
- `droppedUnmapped` 1 → 0: the `declared-cors` row is no longer dropped as unmapped. It now reaches the scorer as one candidate `header:cors` prediction at target `/`.

Caveats, each load-bearing:

1. Exact match depends on adapter-supplied severity. The production `declared-cors` row itself carries severity `info` (level 1; wildcard `Access-Control-Allow-Origin: *` without credentials). The checks adapter does not read that row severity word; it substitutes `DEFAULT_SEVERITY_BY_CATEGORY['header:cors']` = 3 (medium), which matches ground-truth `JS-CORS-001` expected severity medium exactly. With the production row's own `info` level 1 instead, the candidate exact match would be 0. The candidate TP therefore rests on the documented adapter default, not on production severity.
2. Candidate only, by design. No Origin or preflight request was sent. The row rests on the declared wildcard in a plain GET response (`candidateOnly: true`, `confirmedVulnerability: false`), so no confirmed CORS claim follows.
3. Ground-truth version bump not made. `juice-ground-truth.json` remains `groundTruthVersion` `juice-v1-draft`, `freezeStatus` `DRAFT ... NOT live-verified`. The adapter tables changed; the ground-truth file did not. These numbers are scoring against that draft primary set of 5.
4. Single recorded artifact, checks surface only. No repeat runs, no healthy-environment false-positive procedure (section 5), and no diagnostic-coverage measurement (`web-score.mjs`, section 5) follow from this section. The `findings[]` surface still mirrors the pre-mapping frozen map and must not be scored together with `checks[]` (double-counting; see section 11).

## 16. Backtick secret gap from section 13 fixed in production (W3-166) — recorded 2026-12-13

The backtick secret gap recorded in section 13 is now fixed in production. In W3-166, `findPossibleSecrets`, `maskSecretValues`, and `maskSecrets` accept backticks in addition to single and double quotes. `SECRET_KEY_SOURCE` now includes `user[_-]?name`, so the `testingUsername` key shape from section 13 is covered. Masking behaviour is unchanged, so existing masked output does not change. A word-boundary anchor avoids quadratic backtracking on long minified bundles.

Verification for W3-166: `web-assets.test` passes 19/19 in 337ms, and the web suite passes 788/788 when run chunked.

Residual gaps, each load-bearing:

1. Asset cap unchanged. The 512KB asset cap was not changed. Juice Shop `main.js` (1.27MB) still exceeds the production cap, so candidate detection for that bundle remains bench-only. The fix removes the quote-class miss, but the production asset stage still does not fetch that bundle as-is.
2. Template values can still be missed. Backtick values that are quoted, spaced, or interpolated can still be missed by the patterns. Only plain adjacent backtick-quoted values are covered.

## 17. Night rerun confirmation — 2026-12-13

This dated section records night reruns on 2026-12-13 of the synthetic benches already described in sections 4.1 and 9. The results are unchanged. This section adds no new measurement method and no new target. Earlier sections are retained as history.

- `node poc/tools/bench-synth/run.mjs` run twice: both runs identical. OVERALL TP=18, FP=0, FN=0, TN=22, n=40. Precision 1.000, recall 1.000, F1 1.000 in both runs.
- `node poc/tools/bench-synth/run-loopback.mjs`: TP=8, FP=0, FN=10. Precision 1.000, recall 0.444, F1 0.615. Mappable subset 1.000. 4 unscored production predictions were reported outside the scored ground-truth scope (for example `CSP_MISSING` on vulnerable `about.html`), consistent with section 9 caveat 4.

These are synthetic and loopback numbers only. They measure planted defects in local fixtures served over loopback. They are not Juice Shop results, not real-site performance estimates, and not diagnostic coverage (section 5). Competitor parity is still UNPROVEN: no competitor was run for these reruns, and `securi-oss-audit-v2/21-COMPETITOR-BENCHMARK.md` remains a plan only (section 6 item 10).



## 18. Juice detail Lab rerun W3-281 — recorded 2026-12-13

This section records a Lab detail rerun through the diagnose path (`--mode detail --tools nuclei,wapiti`) against Juice Shop on loopback only (`127.0.0.1:3000`). Run directory: `poc/out/detail-127.0.0.1_3000_-20261213-213344-8a22`. Total wall time 266s (265,891ms; nuclei 260,668ms, wapiti 2,485ms). Egress was loopback-only: every sampled remote was `127.0.0.1:3000` (nuclei 1,538 samples, wapiti 1 sample; `egress.json`). secretscan:allow

Result: 12 deduped findings, delta 0 versus the prior run of the same detail command. By severity: 1 critical, 1 low, 10 info. All 12 carry candidate confidence (`推定`); none is confirmed. The 1 critical is the Wapiti SQL injection finding at `/rest/products/search?q`. The 1 low is the Wapiti CSP configuration finding at `/`. The 10 info findings are nuclei header and fingerprint detections. Raw nuclei output held 11 findings from the same templates; dedupe brought that surface to the 10 info findings above, so the rerun adds no new template and no new finding.

Caveats, each load-bearing:

1. Lab-only subset. This is a loopback Lab rerun of the detail mode with two tools (`nuclei,wapiti`). It is not a production `web-audit` measurement and must not be merged or averaged with sections 10, 11, 13, or 14.
2. Competitor parity still UNPROVEN. No competitor parity claim follows from this rerun. `securi-oss-audit-v2/21-COMPETITOR-BENCHMARK.md` remains a plan only (section 6 item 10).
3. Single run. No repeat runs, no healthy-environment false-positive procedure (section 5), and no diagnostic-coverage measurement (`web-score.mjs`, section 5) follow from this section. Delta 0 is a statement against the prior run of this same command only.

## 19. W4-25 static page-attribute postfix rerun — 2026-12-13

This dated section records the bench rerun after W4-25 landed standalone static page-attribute checks in `poc/src/web-signals.mjs`. The new ground-truth IDs (`TARGET_BLANK_NOOPENER`, `IMG_ALT_MISSING`, `META_DESCRIPTION_MISSING`, with the other seven miss IDs) appeared in that file at 22:41 JST on 2026-12-13; this rerun waited for those markers and then ran the section 17 / section 9 commands as-is. No `poc/src` edits and no runner-adapter edits were made in this rerun. The loopback adapter mapping for the new checks landed with W4-25 in `poc/tools/bench-synth/run-loopback.mjs`; the `run-production.mjs` adapter was not updated and still maps only its frozen two IDs.

New production checks (all `scoreable: false`, displayed in detailed projection): `inline-event-handlers`, `inline-scripts`, `target-blank-noopener`, `img-alt`, `img-size`, `password-autocomplete`, `meta-description`, `meta-viewport`, `html-lang`, `document-charset`.

| Runner | Baseline (sections 9/17) | Postfix rerun |
|---|---|---|
| `run.mjs` (static, run twice) | TP=18 FP=0 FN=0 TN=22, P/R/F1 = 1.000/1.000/1.000 | Both runs exit 0 and are byte-identical: TP=18 FP=0 FN=0 TN=22, P/R/F1 = 1.000/1.000/1.000. Analyzer is still the built-in fallback (`web-signals.mjs` exports no `analyze`/`diagnose`), so this series is unchanged by construction. |
| `run-loopback.mjs` (production path) | TP=8 FP=0 FN=10, P=1.000 R=0.444 F1=0.615 | TP=17 FP=0 FN=1 TN=22, P=1.000 R=0.944 F1=0.971 (positives=18, predictions=17). |
| `run-production.mjs` (`inspectPublicHtml` only) | TP=2 FP=0 FN=16, P=1.000 R=0.111 F1=0.200 | Unchanged, TP=2 FP=0 FN=16, P=1.000 R=0.111 F1=0.200. See caveat 3. |

Loopback per-item outcome for the ten former misses (`securi-oss-audit-v2/BENCH-MISS-CLASSIFICATION.md` items 1–10): nine are now detected on loopback with no false positives on the healthy fixtures — `INLINE_EVENT_HANDLER`, `INLINE_SCRIPT`, `TARGET_BLANK_NOOPENER` (1 of 1 blank links), `IMG_ALT_MISSING` (1 missing-alt + 1 empty-alt of 2 images), `IMG_SIZE_MISSING` (2 of 2), `PASSWORD_AUTOCOMPLETE_MISSING` (1 of 1), `META_DESCRIPTION_MISSING`, `VIEWPORT_MISSING`, and `LANG_MISSING` each move from FN to TP. The sole remaining FN is `CHARSET_MISSING` on `vulnerable/about.html`: production `document-charset` reads `observed` there because the loopback server sends `Content-Type: text/html; charset=utf-8` on every page, and the production criterion accepts a header charset while the ground truth is meta-only. That deviation is documented in the `web-signals.mjs` `document-charset` criterion itself; in the headerless `run-production.mjs` dump the same check reads `missing` on that page, so the residual is a criterion-versus-ground-truth choice, not missing detection code. `NOT_APPLICABLE` on loopback drops from 12 IDs to 2 (`TITLE_MISSING`, `DEPRECATED_TAG`, both absent-expected controls). The 7 unscored predictions remain scope artifacts (header-4 per-site artifact on `about.html`, plus meta/lang predictions on `index.html` pages that carry no ground-truth entries there), in kind unchanged from section 17.

Caveats, each load-bearing:

1. Synthetic and loopback only. These numbers measure planted defects in local fixtures. They are not Juice Shop results, not real-site performance estimates, and not diagnostic coverage (section 5). Competitor parity is still UNPROVEN: no competitor was run for this rerun.
2. Detailed-surface gain, not a score gain. The ten new checks are `scoreable: false` and withheld from the simple projection (the `run-production.mjs` dump shows 8/18 displayed per page). Quoting loopback recall 0.944 as a production score improvement would be wrong; it is detailed-mode detection coverage on synthetic fixtures.
3. `run-production.mjs` adapter still frozen. Its unchanged TP=2/FP=0/FN=16 must not be quoted as production coverage of the new checks. The same dump shows all ten new checks emitting the loopback-evidenced statuses on vulnerable pages and clean statuses on healthy pages; scoring them there needs a separate, stated adapter update.
4. Criterion choices now visible in scores. `CHARSET_MISSING` (header-or-meta production criterion vs meta-only ground truth) and `IMG_ALT_MISSING` (empty `alt=""` counted, matching the ground-truth rule) are documented divergences/fidelity choices in the check criteria, not silent fits. FP=0 here is on two healthy fixtures only; real-world FP risk (decorative empty alt, CSS-sized images) is stated in the check criteria and is unmeasured by this bench.
