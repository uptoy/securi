# Lab binaries — availability on this M1 (read-only check, 2026-12-13)

> **【履歴】** 本書は `securi-oss-audit-v2/` の時点記録（履歴コーパス）です。現行の主張は [docs/INDEX.md](../docs/INDEX.md) の正本で確認してください。承認状態は [APPROVAL-REGISTRY](../docs/operations/APPROVAL-REGISTRY.md)、インフラの数値は [INFRASTRUCTURE](../docs/operations/INFRASTRUCTURE.md) が正本です。本文の数値や主張は、記録された時点のものとして読んでください。

Nothing was installed and no scan was run. Checks used: `command -v`, `brew info` / `brew list` (read-only), `docker images`, `ls`/`du` on vendored dirs, and one version probe (`docker run --rm <pinned trivy image> --version`, no scan). All install commands below are proposals that **would** restore each tool; none were executed in the original check. Post-check corrections (§1, §3): ZAP 2.17.1 (cask) with keg-only OpenJDK 17 was installed 2026-12-13 (§1), and the Wapiti venv now exists and is verified working at 3.2.3 (§3); their restore commands are kept for recreation if lost.

Host: Apple M1 (`arm64`), macOS 27.0.1, 16 GiB RAM, 8 cores, 211 GiB disk free. Runtimes present: Homebrew 7.0.21, Docker CLI 29.10.1 (daemon up; Colima installed but not running — Docker Desktop serves the daemon), Perl 5.34.1 (`/usr/bin/perl`), Ruby 4.0.7, Python 3.14.7 (+ Homebrew `python@3.12`), Go 1.27.1, `pipx`, `uv`, OpenJDK 27 (unversioned `openjdk`) plus keg-only OpenJDK 17 (`openjdk@17`; installed 2026-12-13, selected by the poc via per-launch `JAVA_HOME`, §1).

## Summary

| Binary | On PATH? | Version available | Needed by | Restore size class |
|---|---|---|---|---|
| zap | No (.app yes; not on PATH) | 2.17.1 (cask, installed 2026-12-13, verified) | modes.mjs + lab (launch only) | Large (JVM app), installed |
| nuclei | No | brew 3.11.1 | modes.mjs + lab | Small (Go binary) |
| wapiti | No (venv yes) | PyPI wapiti3 3.2.3 (venv, verified) | modes.mjs + lab | Medium (Python venv) |
| nikto | Script vendored | 2.6.1 vendored | modes.mjs only (opt-in) | Negligible (2.9 MB) |
| wpscan | No | gem (latest) | Neither poc path | Medium + API token |
| osv-scanner | No | brew 2.7.1 | Neither poc path | Small — do not install |
| semgrep | No | brew 1.189.0 | lab only | Medium-heavy (12 deps) |
| trivy | No (Docker image yes) | 0.77.0 | modes.mjs + lab | Small binary; 1.9 GB cache already paid |

Headline: **every PATH binary is currently missing**, so both poc paths still degrade to `not-installed` / launch-failure today for PATH-looked-up tools — with two path-based exceptions: Wapiti's venv (`tools/wapiti-venv`, §3) is present and verified, so `modes.mjs` Detail Lab Wapiti runs no longer degrade for a missing binary (the lab PATH lookup still needs the venv on PATH, a symlink, or `--wapiti-bin`); and ZAP (§1: cask 2.17.1 at `/Applications/ZAP.app/Contents/Java/zap.sh` plus keg-only JDK 17 selected via per-launch `JAVA_HOME`, installed 2026-12-13), so `modes.mjs` Detail Lab ZAP runs no longer degrade for a missing binary/JDK (the lab `--zap-launch` path still needs `zap-baseline.py` on PATH or `--zap-script`, §1). Two other assets survived: Nikto's vendored script (with system Perl) and Trivy's Docker image + populated cache. WPScan and osv-scanner have no poc consumer at all (see sections 5–6).

---

## 1. zap (OWASP ZAP)

- **Present? Yes (cask `.app`; not on PATH).** Installed 2026-12-13. `command -v zap`, `zap.sh`, `zaproxy`, `ZAP` remain missing on PATH (expected — neither poc path uses a PATH lookup for the ZAP binary itself), but the cask launcher is present at `/Applications/ZAP.app/Contents/Java/zap.sh`, the exact absolute path `modes.mjs` (`TOOLS.zap`) execs. Keg-only OpenJDK 17 is also installed at `/opt/homebrew/opt/openjdk@17/...` (full `JAVA_HOME` in the restore note below); it is not on PATH and does not replace the unversioned OpenJDK 27, because the poc sets `JAVA_HOME` per launch.
- **Version if present:** **2.17.1** (cask, installed 2026-12-13), verified via `/Applications/ZAP.app/Contents/Java/zap.sh -cmd -version`. Note: `--version` launches the GUI in 2.17.1 — do **not** use it to probe the version. `modes.mjs` hardcodes the provenance string `zap 2.17.1`, which matches the installed cask version exactly.
- **Restore command (would recreate if lost):**
  ```sh
  brew install --cask zap
  brew install openjdk@17   # also required, see below
  ```
  The cask install creates `/Applications/ZAP.app/Contents/Java/zap.sh`, the exact path `modes.mjs` (`TOOLS.zap`) execs. The JDK is separately required because `modes.mjs` sets `JAVA_HOME=/opt/homebrew/opt/openjdk@17/libexec/openjdk.jdk/Contents/Home` per launch; keg-only `openjdk@17` is now installed at `/opt/homebrew/opt/openjdk@17/...` alongside the unversioned OpenJDK 27, so both halves of the `modes.mjs` ZAP launch are satisfied with no PATH change (the keg-only JDK 17 stays off PATH by design). Installing the cask alone would still have left the launch broken, which is why both commands are listed. (Alternative, now unnecessary: edit `TOOLS.javaHome` in `modes.mjs` to the OpenJDK 27 path and verify ZAP 2.17.1 runs on JDK 27; do not assume it.)
- **Size / resource note:** Heaviest tool in the set by far — a JVM desktop app (installed footprint in the hundreds-of-MB class; precise installed size not measured in this check), 1–2 GiB-class heap at runtime, slow cold start. Fits easily in 211 GiB free disk and 16 GiB RAM, but must stay serial (both poc paths already enforce serial execution). The Docker alternative (`zaproxy/zap-stable`) is similarly large.
- **Poc path:** **Both.**
  - `poc/src/modes.mjs` — `runDetailLab` / `runLabTool('zap')`, default tool set (`DEFAULT_LAB_TOOLS`). Both halves of its launch requirement — the `.app` launcher at `/Applications/ZAP.app/Contents/Java/zap.sh` and keg-only JDK 17 via per-launch `JAVA_HOME` — are now installed (2026-12-13, above), so this path is unblocked for the ZAP binary/JDK.
  - `poc/tools/lab/zap-runner.mjs` (via `run-lab.mjs`) — default mode only **ingests** a pre-made ZAP JSON report and needs no binary; the binary is needed only for explicit launch (`--zap-launch`), which execs `zap-baseline.py` (`DEFAULT_ZAP_SCRIPT`, resolved on PATH, overridable with `--zap-script`). The Homebrew cask does not put `zap-baseline.py` on PATH, so a lab launch additionally needs `--zap-script <path>` pointing at the script inside the ZAP installation (or the ZAP Docker image). Ingest-only lab use works with zero installs.

## 2. nuclei

- **Present? No.** `command -v nuclei` missing; `brew info nuclei` shows stable **3.11.1** (bottled, arm64), **Not installed**. Templates survive: `tools/nuclei-templates/` (101 MB on disk), including the `http/` subdir `modes.mjs` passes via `-t`.
- **Version if present:** n/a. `modes.mjs` hardcodes `nuclei 3.11.1`, matching brew's current stable.
- **Restore command (would):**
  ```sh
  brew install nuclei
  ```
  Bottled single Go binary; no template download needed because both poc paths use the vendored templates dir. Documented alternative in `poc/tools/lab/README-nuclei.md` (`go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest`) also works (Go 1.27.1 present) but compiles slowly and tracks `@latest` instead of the pinned 3.11.1 — brew is the exact restore.
- **Size / resource note:** Small — one static Go binary (tens-of-MB class). Light RAM; poc caps rate (20 req/s in modes.mjs, `--rate-limit` in lab) and timeouts. No concern on this host.
- **Poc path:** **Both.** `modes.mjs` (`TOOLS.nuclei = 'nuclei'`, PATH lookup, `-ni -duc` offline flags) and `poc/tools/lab/nuclei-runner.mjs` (`resolveBinary`, PATH lookup; returns `not-installed` cleanly when absent).

## 3. wapiti

- **Present? Yes (venv; not on PATH).** `command -v wapiti` missing and no Homebrew formula exists (`brew info wapiti` errors) — both expected, because `modes.mjs` execs the venv binary directly. The venv it expects — `tools/wapiti-venv/bin/wapiti` — **exists and is verified working**: `wapiti --version` reports `Wapiti 3.2.3`, with distribution `wapiti3` 3.2.3 installed in the venv (Python 3.12).
- **Version if present:** 3.2.3 (venv, Python 3.12). `modes.mjs` hardcodes `wapiti 3.2.3` as the provenance label for normalized findings, matching the verified venv.
- **Restore command (would recreate if lost):** recreate the venv at the exact expected path, pinned to Python 3.12 (already installed via Homebrew; Wapiti's dependency set is not guaranteed on this host's Python 3.14). The PyPI distribution is **`wapiti3`** (it provides the `wapiti` binary); PyPI `wapiti` is an unrelated Wikipedia client and has no 3.2.3 release:
  ```sh
  /opt/homebrew/bin/python3.12 -m venv <home>/Desktop/securi/tools/wapiti-venv
  <home>/Desktop/securi/tools/wapiti-venv/bin/pip install 'wapiti3==3.2.3'
  <home>/Desktop/securi/tools/wapiti-venv/bin/pip install greenlet
  ```
  The separate `greenlet` install is required: without it SQLAlchemy async init crashes at startup (verified 2026-12-13 detail run). This venv satisfies `modes.mjs` directly (already present and verified; the commands above recreate it if lost). For the lab runner (PATH lookup for `wapiti`), either put the venv on PATH, symlink `wapiti` into `~/.local/bin`, or pass `--wapiti-bin <home>/Desktop/securi/tools/wapiti-venv/bin/wapiti` (`run-lab.mjs` option `wapiti.bin`). `pipx install wapiti3` (provides the `wapiti` binary) is an equivalent PATH-only alternative but does not satisfy the modes.mjs venv path.
- **Size / resource note:** Medium — Python venv with dependencies, roughly 100–200 MB class (estimate until installed). RAM light-to-moderate; cost is wall-clock (poc timeouts 20 min modes / bounded lab), already capped. Disk ample.
- **Poc path:** **Both.** `modes.mjs` (venv path, active modules `WAPITI_MODULES`) and `poc/tools/lab/wapiti-runner.mjs` (`DEFAULT_BIN = 'wapiti'`, read-only module subsets only). Note the two paths intentionally allow different module sets; restoring the binary does not unify them.

## 4. nikto (Perl check: present)

- **Present? Yes (vendored script + Perl).** `command -v nikto` is missing and brew `nikto` 2.6.1 is not installed, but neither is needed: the vendored script exists at `tools/nikto/program/nikto.pl` (dir 2.9 MB, `$VARIABLES{'version'} = "2.6.1"`, matching the hardcoded label in modes.mjs), system Perl is present (**Perl 5.34.1**, `/usr/bin/perl`), and `perl -c nikto.pl` reports **syntax OK**. No scan was run, so runtime module behaviour is verified only to syntax level.
- **Version if present:** Nikto **2.6.1** (vendored), Perl **5.34.1**.
- **Restore command (would, only if the vendored dir were lost):**
  ```sh
  <home>/Desktop/securi/tools/fetch-vendored.sh
  ```
  This re-clones `sullo/nikto` at the pinned commit `312645d` into `tools/nikto/`. Do **not** use `brew install nikto` as the restore for poc purposes: it installs a `nikto` binary on PATH (same version 2.6.1) that `modes.mjs` never calls — modes.mjs execs `perl` with the vendored `nikto.pl` path as argv[0]. Perl needs no install (system Perl suffices for the syntax check; if a future scan hits a missing-module error, `brew install perl` is the fallback).
- **Size / resource note:** Negligible disk (2.9 MB). Cost is scan duration only (modes timeout 20 min, tuning `49b`, `-nocheck` so no update-check egress).
- **Poc path:** **`modes.mjs` only, opt-in.** `runDetailLab` accepts `nikto` only when explicitly requested (`--tools nikto`); it is deliberately excluded from `DEFAULT_LAB_TOOLS` pending DB commercial-use confirmation. There is **no** lab runner: `run-lab.mjs` `SUPPORTED_TOOLS` has no nikto entry, and the Wapiti lab runner explicitly forbids Wapiti's own `nikto` module. Nothing to install for Nikto today.

## 5. wpscan

- **Present? No.** `command -v wpscan` missing; `gem list wpscan` empty (Ruby 4.0.7 and `gem` are present). Homebrew has no `wpscan` formula (`brew info wpscan` errors).
- **Version if present:** n/a.
- **Restore command (would):**
  ```sh
  gem install wpscan
  ```
  Caveat: full vulnerability data needs a WPScan API token (`wpscan --api-token <token>`); without one, enumeration still works but vuln matching is sharply limited. Ruby is already present, so no runtime install is needed.
- **Size / resource note:** Medium — Ruby gem plus native-extension dependencies (hundreds-of-MB class all-in, estimate). RAM/disk fine; the real cost is the token/licensing decision, not resources.
- **Poc path:** **Neither — no consumer exists.** No `wpscan-runner.mjs` in `poc/tools/lab/`, no reference in `modes.mjs`. Current WordPress handling is passive detection from already-fetched public data (`poc/src/web-wp-detect.mjs`, `web-cms-bridge.mjs`, `web-signals.mjs`). WPScan appears only as an audit candidate (`securi-oss-audit-v2/13-OSS-WPSCAN.md`, unadopted). Installing the gem today enables nothing in the poc; it needs a runner, allow-list gate, and token decision first. **Do not install as a "restore" — there is nothing to restore.**

## 6. osv-scanner

- **Present? No.** `command -v osv-scanner` missing; `brew info osv-scanner` shows stable **2.7.1** (bottled), **Not installed**.
- **Version if present:** n/a.
- **Restore command (would, if adoption were reversed):**
  ```sh
  brew install osv-scanner
  ```
- **Size / resource note:** Small — single Go binary (tens-of-MB class). Irrelevant in practice, see below.
- **Poc path:** **Neither — deliberately not adopted.** `modes.mjs` has no osv-scanner call; internal SCA is Trivy (`runInternal`). The lab's `poc/tools/lab/osv-offline-matcher.mjs` is a pure-JS offline matcher over caller-supplied OSV records (no imports, no network, no binary). `poc/README.md` records the decision: OSV-Scanner rejected because it duplicates Trivy and its online mode would transmit dependency information externally. **Do not install** unless that decision is explicitly reversed; the offline matcher needs no binary.

## 7. semgrep

- **Present? No.** `command -v semgrep` missing; `brew info semgrep` shows stable **1.189.0** (bottled), **Not installed**, with 12 dependencies (incl. `python@3.15`, `cryptography`, `pydantic`, `tree-sitter`).
- **Version if present:** n/a.
- **Restore command (would):**
  ```sh
  pipx install semgrep
  ```
  Preferred over `brew install semgrep` on this host: pipx (already present, currently has no tools installed) confines the Python stack to its own venv instead of pulling Homebrew `python@3.15` alongside the existing `python@3.12`/`3.14`. `uv tool install semgrep` is equivalent. (`brew install semgrep` remains a valid fallback and gives the same 1.189.0.)
- **Size / resource note:** Medium-heavy — Python application with native deps, a few hundred MB class installed (estimate); moderate RAM during scans. Disk (211 GiB free) is ample; the cost driver is dependency duplication, hence the pipx recommendation.
- **Poc path:** **Lab only.** `poc/tools/lab/semgrep-runner.mjs` via `run-lab.mjs` (`SUPPORTED_TOOLS` includes `semgrep`; PATH lookup, `not-installed` clean exit when absent). `modes.mjs` never spawns Semgrep — it only re-exports `normalizeSemgrep` from `poc/src/normalize.mjs`. Lab gating restricts Semgrep to local user-supplied rules inside allowed roots (no external rulesets, no `--config auto`); licensing/ruleset approval is still open per `README-semgrep.md`, so installing the binary does not by itself approve production SAST use.

## 8. trivy

- **Present? Binary no; Docker image and cache yes.** `command -v trivy` missing and brew `trivy` **0.77.0** is Not installed — but Docker image `aquasec/trivy@sha256:6c905f47…` **is present** (259 MB disk usage / 63.3 MB content size) and a version probe reported **`Version: 0.77.0`**. The vuln DB cache `~/.cache/trivy` exists and is populated (**1.9 GB**).
- **Version if present:** Trivy **0.77.0** (Docker image; matches the hardcoded `trivy 0.77.0` labels in `modes.mjs` and brew's stable).
- **Restore command (would):**
  ```sh
  brew install trivy
  ```
  This is the exact restore, because both poc paths exec the **PATH binary** `trivy` (`modes.mjs` `TOOLS.trivy = 'trivy'`; `trivy-runner.mjs` default `binary = 'trivy'`). The already-pulled Docker image does **not** satisfy either path today — no PATH shim exists — so "image present" must not be misread as "trivy available to the poc". The Docker pull itself needs no action:
  ```sh
  docker pull aquasec/trivy@sha256:6c905f47039ccead7e05e9c452b9a880e02d5a410d7eb6b70fa71fd9f7f54a36
  ```
  (already satisfied; useful only if a future shim wraps `docker run` as `trivy`, which would be new work, not a restore). The 1.9 GB cache at `~/.cache/trivy` is reused as-is by the brew binary; both poc paths run offline (`--skip-db-update`), so no DB download is needed after install.
- **Size / resource note:** Binary small (Go, tens-of-MB class). The dominant cost — the 1.9 GB DB cache — is **already on disk**, so restoring Trivy is nearly free. RAM moderate during `fs` scans; disk ample.
- **Poc path:** **Both.** `modes.mjs` `runInternal` (internal mode, `--scanners vuln`, cache via `resolveTrivyCacheDir()`) and `poc/tools/lab/trivy-runner.mjs` via `run-lab.mjs` (lockfile/manifest-gated `fs` scans only, no image/server modes).

---

## Adjacent blockers found during the check (not in the requested list)

- `modes.mjs` `runTls` execs **Homebrew Bash 5** at `/opt/homebrew/bin/bash` to run vendored `testssl.sh` — **missing** (`brew install bash` would restore). `testssl.sh` itself is vendored and present; `openssl@3` at the hardcoded path is present. TLS mode is therefore broken today for a bash reason, not a testssl reason.
- `modes.mjs` ZAP OpenJDK 17 blocker **resolved 2026-12-13**: keg-only `openjdk@17` is installed at `/opt/homebrew/opt/openjdk@17/...` and `modes.mjs` sets `JAVA_HOME` per launch (see §1). The lab `--zap-launch` path still needs `zap-baseline.py` resolved on PATH or via `--zap-script` (§1).
- `run-lab.mjs` (lab umbrella) currently degrades gracefully: missing binaries surface as `not-installed`/`skipped` per tool without failing the whole run — so partial lab use (e.g. ZAP-report ingest, Playwright replay) works today with zero installs.

## Recommended restore order (when installs are approved)

1. `brew install nuclei trivy` — small, exact version matches, unblocks both poc paths; trivy reuses the existing 1.9 GB cache.
2. ~~Wapiti venv recreation (§3)~~ — already present and verified at 3.2.3 (`wapiti3` venv, §3); nothing to do unless lost.
3. ~~`brew install --cask zap` + `brew install openjdk@17` (§1)~~ — already installed 2026-12-13 (ZAP 2.17.1 cask at `/Applications/ZAP.app/Contents/Java/zap.sh` + keg-only JDK 17, §1); nothing to do unless lost. Heaviest tool; lab launch still needs `zap-baseline.py` resolution (§1), and ingest needs nothing.
4. Semgrep via pipx (§7) — only if lab SAST with local rules is wanted.
5. **Skip:** osv-scanner and wpscan (§5–§6) — no poc consumer; nikto (§4) — already restored via vendored script + system Perl.

---

## Verified update — 2026-12-13 (M1 lab state, appended)

Live re-check on Apple M1 (`arm64`). Cheap probes only: `command -v`, `--version`/`-version`, `brew list --versions`, `pip show`, `defaults read` on `ZAP.app`. No scan was run. This section supersedes the "not installed" rows above where they conflict.

| Tool | Verified state (2026-12-13) | Probe observed |
|---|---|---|
| trivy | **0.77.0 on PATH** (`/opt/homebrew/bin/trivy`) | `trivy --version` → `Version: 0.77.0`; `brew list` → `trivy 0.77.0` |
| nuclei | **3.11.1 on PATH** (`/opt/homebrew/bin/nuclei`) | `nuclei -version` → `Nuclei Engine Version: v3.11.1`; `brew list` → `nuclei 3.11.1` |
| wapiti | **3.2.3 in venv**, not on PATH (`tools/wapiti-venv/bin/wapiti`) | `--version` → `Wapiti 3.2.3`; `pip show wapiti3` → `3.2.3` |
| greenlet (wapiti dep) | **3.5.6** in `wapiti-venv` | `pip show greenlet` → `3.5.6`; `python -c "import greenlet; print(greenlet.__version__)"` → `3.5.6` |
| zap (ZAP) | **2.17.1 cask**; `.app` present, binary not on PATH | `defaults read .../Info CFBundleShortVersionString` → `2.17.1`; `brew list --cask` → `zap 2.17.1` |
| OpenJDK 17 | **17.0.21.1**, keg-only, off PATH | `openjdk@17 .../java -version` → `openjdk version "17.0.21.1"` |
| Homebrew bash | **5.3.20** at `/opt/homebrew/bin/bash` | `bash --version` → `GNU bash, 5.3.20(1)-release`; `brew list` → `bash 5.3.20` |
| semgrep | **Absent** (no binary on PATH) | `command -v semgrep` → empty |
| wpscan | **Absent — HOLD** (do not install) | `command -v wpscan` → empty |
| osv-scanner | **Absent** (deliberately not adopted) | `command -v osv-scanner` → empty |

### Corrections to the sections above

- **§2 / §8 superseded:** `nuclei` and `trivy` are now installed on PATH at exactly the pinned versions (3.11.1 / 0.77.0), so both poc paths resolve them directly. The SHA-pinned Docker image and 1.9 GB cache are no longer the only Trivy asset.
- **§3 extended:** the `wapiti-venv` tree now pins `greenlet 3.5.6` explicitly (see table); without it SQLAlchemy async init crashes at startup. `wapiti` itself is still **not on PATH** — `modes.mjs` execs the venv path directly, while the lab runner still needs the venv on PATH, a symlink, or `--wapiti-bin`.
- **Adjacent blocker (§"Adjacent blockers") superseded in part:** Homebrew Bash 5.3.20 is now installed at the hardcoded `TOOLS.bash5` path, so the testssl/TLS bash blocker is resolved (see testssl note below).

### Nuclei `-t` fix

Both runners now select templates with **`-t`** (never `-templates-directory`): `nuclei-runner.mjs` `buildNucleiArgs()` pushes `-t <templatesDir|DEFAULT_TEMPLATES_DIR>` and documents that Nuclei v3.11.1 selects template directories with `-t`/`-templates` and has no `-templates-directory` flag; `modes.mjs` `labToolArgs('nuclei', ...)` passes `-t TOOLS.nucleiTemplates` (`tools/nuclei-templates/http`). Verified binary is v3.11.1, matching the hardcoded `nuclei 3.11.1` provenance label.

### ZAP 2.17.1 + OpenJDK 17 + `zap-baseline-wrapper.py` shim

- Cask launcher `/Applications/ZAP.app/Contents/Java/zap.sh` present (app version 2.17.1 verified via `Info.plist`); keg-only JDK **17.0.21.1** at `/opt/homebrew/opt/openjdk@17/...` selected per-launch via `JAVA_HOME` by `modes.mjs` and defaulted by the wrapper. Do not probe the version with `zap.sh --version` (launches the GUI in 2.17.1); `-cmd -version` is the safe form used originally.
- The cask install does **not** ship `zap-baseline.py` next to `zap.sh` (verified absent) and neither `zap` nor `zap-baseline.py` is on PATH. Lab launch (`--zap-launch`) therefore resolves through `poc/tools/lab/zap-runner.mjs` `resolveZapScript()`, whose order is: (1) explicit `--zap-script`/`zapScript`, (2) a real `zap-baseline.py` beside `zap.sh`, (3) the bundled shim `poc/tools/lab/zap-baseline-wrapper.py` (executable, `#!/usr/bin/env python3`). With no candidate present it is **fail-closed**: throws `zap_script_not_found` (exitCode 1) and launches nothing. On this host resolution lands on (3), the wrapper.
- Wrapper contract (`zap-baseline-wrapper.py`): maps `zap-baseline.py` options `-t <target>` / `-J <json>` / `-dir <home>` onto `zap.sh [-dir <home>] -cmd -quickurl <target> -quickout <output>`. `-dir` is forwarded **before** `-cmd` only when given, so the runner's per-launch temporary ZAP home is honoured instead of the default home (whose lock collides across parallel launches). It is **loopback-only**: `is_loopback_target()` accepts only `127.0.0.1` / `localhost` / `::1` and refuses any other target with exit 2 before spawning. `JAVA_HOME` defaults to the OpenJDK 17 home and `ZAP_SH` to the cask `zap.sh` path (both overridable via env). Ingest-only lab use (pre-made ZAP JSON) still needs no binary at all.

### testssl needs Bash ≥5 (poc wiring) — `--jsonfile` stale caveat

- Vendored `tools/testssl.sh/testssl.sh` is `VERSION="3.3dev"`, matching the hardcoded `testssl.sh 3.3dev` label in `modes.mjs` `runTls()`. Upstream testssl.sh itself only requires Bash 3.2, but the poc hardcodes `TOOLS.bash5 = /opt/homebrew/bin/bash` — so on this host the requirement is effectively **Bash ≥5 via Homebrew**. Verified: `/opt/homebrew/bin/bash` is **5.3.20** (`brew list` → `bash 5.3.20`, installed). The lab `testssl-runner.mjs` spawns the located `testssl.sh` directly (shebang `#!/usr/bin/env bash`), so it inherits whatever `bash` the shebang resolves to — put Homebrew Bash first on PATH or invoke via `modes.mjs` when Bash ≥5 behaviour is relied on.
- **Stale `--jsonfile` caveat:** neither `modes.mjs` `runTls()` (`--jsonfile <runDir>/tool-outputs/testssl.json`) nor the lab runner (optional `--json-out`) deletes/truncates the JSON target before spawning, and both read the file back after the run. If testssl.sh dies before overwriting it (bad bash, early exit), a stale JSON file from a previous run in the same `runDir`/`--json-out` path can be misread as the current result. Use a fresh `runDir` (and a fresh `--json-out` path) per run, and treat a missing/aged `mtime` as failure, not evidence of a completed scan.

### Semgrep via run-lab — how the runner resolves (no binary today)

There is **no `semgrep` binary on PATH** (verified above); nothing is installed via brew/pipx/uv. Resolution in `poc/tools/lab/semgrep-runner.mjs`: explicit `semgrepPath` (CLI `--semgrep-path`, threaded through `run-lab.mjs` `o.semgrepPath`) wins; otherwise `findSemgrepExecutable()` scans `PATH` for an executable file named `semgrep` and returns the first hit. When neither yields a path, `runSemgrep()` returns `status: 'not-installed'` (plain outcome, exit 0 through `run-lab.mjs`, no fallback scan) — so lab Semgrep currently degrades cleanly to `not-installed` until a binary is deliberately installed (preferred: `pipx install semgrep`, §7). The lab gate remains local-rules-only, targets/configs inside allowed roots, no `--config auto` or registry shorthand, metrics off, `SEMGREP_APP_TOKEN` stripped from the child env.

### WPScan — absent / HOLD; OSV-Scanner — absent

- **WPScan: absent, HOLD.** `command -v wpscan` empty; still no poc consumer (no `wpscan-runner.mjs`, no `modes.mjs` reference) and still needs an API-token decision. Do not install speculatively (§5 stands).
- **OSV-Scanner: absent by decision.** `command -v osv-scanner` empty; internal SCA remains Trivy 0.77.0 and the lab offline matcher (`osv-offline-matcher.mjs`) needs no binary (§6 stands). Installed Trivy/Nuclei above do not change either decision.

### Semgrep installed in venv — 2026-12-13 (appended)

Semgrep is now installed on this host, superseding §7 and the "Semgrep via run-lab (no binary today)" note above where they conflict. The earlier sections are kept as the pre-install record.

- **Install:** Semgrep **1.189.0** pinned in a dedicated venv at `poc/tools/semgrep-venv/` (Python **3.11.14**, uv-managed CPython via `~/.local/bin/python3.11`; ~330 MB on disk). The venv is **gitignored** (`.gitignore:32`: `poc/tools/semgrep-venv/`), so nothing is committed or bundled. It is not on PATH by default, and neither the brew nor pipx routes in §7 were used.
- **Runner resolution (no code change):** prepend the venv bin dir to PATH before invoking the lab, e.g. `PATH="<home>/Desktop/securi/poc/tools/semgrep-venv/bin:$PATH" node poc/tools/lab/run-lab.mjs …`. `semgrep-runner.mjs` `findSemgrepExecutable()` PATH scan then resolves `poc/tools/semgrep-venv/bin/semgrep` directly (confirmed in the scan result's `semgrepPath` field); an explicit `--semgrep-path` still wins when given. Without the prepend the runner still degrades cleanly to `status: 'not-installed'`.
- **Verified:** `poc/tools/semgrep-venv/bin/semgrep --version` → `1.189.0`. A real lab scan of the eval fixture (`eval($_GET[…])` against a local no-eval rule) returned `status: 'ok'` with **1 finding**, 0 scan errors. `poc/test/lab-semgrep-runner.test.mjs` passes **25/25**.
- **Recreate if lost:**
  ```sh
  ~/.local/bin/python3.11 -m venv <home>/Desktop/securi/poc/tools/semgrep-venv
  <home>/Desktop/securi/poc/tools/semgrep-venv/bin/pip install 'semgrep==1.189.0'
  ```
- **Unchanged caveats:** lab-only, local user-supplied rules inside allowed roots (no external rulesets, no `--config auto`); engine/Registry licensing and production-use approval remain open per `poc/tools/lab/README-semgrep.md` §2 — installing the binary does not approve production SAST use.
