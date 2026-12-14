# Securi OSS unused-feature re-audit (read-only)

> **【履歴】** 本書は `securi-oss-audit-v2/` の時点記録（履歴コーパス）です。現行の主張は [docs/INDEX.md](../docs/INDEX.md) の正本で確認してください。承認状態は [APPROVAL-REGISTRY](../docs/operations/APPROVAL-REGISTRY.md)、インフラの数値は [INFRASTRUCTURE](../docs/operations/INFRASTRUCTURE.md) が正本です。本文の数値や主張は、記録された時点のものとして読んでください。

Date: 2026-12-13. Workspace: `<home>/Desktop/securi/` (M1).
Method: read `securi-oss-audit-v2/OSS-INVENTORY.md` (327 lines) and
`securi-oss-audit-v2/LAB-BINARIES.md`; read the current argv construction in
every `poc/tools/lab/*-runner.mjs` plus the second Lab call path in
`poc/src/modes.mjs` (`labToolArgs`, `runTls`, `runInternal`, `runRetireOn`);
read the Web-Check bridge allow-list in `poc/src/web-check-bridge.mjs`; and
captured live `--help` / `--list-modules` / template-tree output from the
installed or vendored tool itself. No runner was edited and no scan was run.

Classification vocabulary (one primary class per unused capability):

- **passive-URL-only usable** — needs only a public URL plus normal fetches;
  no attack traffic, no extra artifact, no external API key.
- **needs active permission (Lab only)** — sends attack/fuzz/brute-force
  traffic, or connects beyond a normal page view; isolated Lab only.
- **needs input artifact (source/container)** — cannot run from a URL at all;
  caller must supply source tree, lockfile, image, HTML file, or config.
- **license-blocked** — terms unconfirmed or restrictive for product use;
  do not adopt until cleared (see `OSS-INVENTORY.md` rows 3, 8, 15).
- **resource-heavy for 2GB VPS** — fits the 2048 MiB / serial contract in
  `securi-oss-audit-v2/VPS-LIMITS-AUDIT.md:12-14` only serially and capped,
  or not at all; tagged additionally where it co-occurs.

Host contract used below: 2048 MiB RAM, 4 GiB swap, serial execution
(`VPS-LIMITS-AUDIT.md:12-14`); concurrent caps already reach 2048 MiB in the
detailed-diagnosis scenario B (`VPS-LIMITS-AUDIT.md:80`), so any extra
concurrent heavy tool breaks the contract even if it fits alone.

## Summary — used vs unused per OSS

| OSS | Version in tree | Used by runners today | Headline unused surface |
|---|---|---|---|
| ZAP | 2.17.1 | Ingest-only JSON validation; `--launch-zap` → `zap-baseline.py -t/-J` (quick scan); `modes.mjs` plan: spider + passive-wait + 10 active rules | Full/API/AJAX scans, ~all other active rules, auth, addons, other formats |
| Nuclei | v3.11.1 | `-u -t http/ -id/-tags -jsonl -o -c 1 -rate-limit -timeout -duc` (runner); modes adds 5 tags / 13 excluded tags / `-ni` | 11 non-http template trees, `-passive`, `-as`, `-dast`, OAST, headless/code, exports |
| Wapiti | 3.2.3 | Lab: 4 read-only modules, `--level 1 --scope url`; modes: 9 modules incl. active `xss,sql,…`, `--scope folder` | ~20 modules, auth, swagger/headless/Tor/MITM, CMS enum, OOB endpoints |
| testssl.sh | 3.3dev | Default full run `--quiet --jsonfile` only (both paths) | `-E/-g` subsets, pretty JSON/CSV/HTML, `--phone-out`, STARTTLS/MX, mass testing |
| Trivy | 0.77.0 | `fs --scanners vuln --format json --skip-db-update` on lockfiles only | misconfig/secret/license scanners, image/sbom/config/server, SARIF/SBOM formats |
| Semgrep | 1.189.0 | `scan --json --quiet --metrics=off` + local `--config` files only | Registry/`auto`, taint-pro/interfile, secrets, autofix, SARIF/GitLab outputs |
| Retire.js | CLI 6.1.2 | `--path --jsrepo <local v5> -v --outputformat json --exitwith 0` | SBOM/OSV/deep outputs, noderepo, other repo versions, severity/ext filters |
| WhatWeb | 0.6.4 | Nothing (no caller, no normalizer) | All 1832 plugins at aggression 1 (passive) and 3/4 (active) |
| WebAppAnalyzer | wappalyzer 6.10.66 via web-check | Only inside web-check `tech-stack` handler (bridge does not allow it) | Standalone/direct analysis of saved HTML; full category DB |
| Web-Check | 2.4.7 | 13 of 40 handlers via bridge (`web-check-bridge.mjs:26-40`) | 27 handlers: DNS/HTTP locals, external-API checks, browser checks, port scan |
| Playwright-replay | 1.57.0 (Docker pin) | Runner validates replay JSON only; worker does offline route-aborted replay | Live browsing, console/DOM traces, screenshot/PDF/trace/HAR, form/auth flows |

## 1. OWASP ZAP 2.17.1 — keep-lab

Used: ingest validation of `site[].alerts[]` (`poc/tools/lab/zap-runner.mjs`,
`validateAlert` identity = `alert`/`pluginId` + `riskcode` 0–3 check);
optional launch builds exactly `[-dir] -t <target> -J <output>`
(`zap-runner.mjs:394-395`) behind `--launch-zap` + allow-list
(`zap-runner.mjs:372-390`); the bundled wrapper maps that to
`zap.sh -cmd -quickurl <target> -quickout <output>`, loopback hosts only
(`poc/tools/lab/zap-baseline-wrapper.py`, `is_loopback_target`).
`modes.mjs` runs the Automation plan in `poc/zap/plan-lab.template.yaml`:
3 spider jobs (`parseRobotsTxt/parseSitemapXml/parseGit: false`),
`passiveScan-wait`, then `activeScan` with `defaultThreshold: "off"` and
exactly 10 rule IDs (`grep -c "id: 4"` = 10; 40003, 40012, 40014, 40016–40022),
`strength: low`, report template `traditional-json`. Normalizer consumes
`name/alert, riskcode, confidence, cweid, solution, instances[].param/evidence`
(`poc/src/normalize/zap.mjs:95-117`).

Unused capabilities:

| Capability | Tool evidence | Runner evidence | Class |
|---|---|---|---|
| Passive-only scan of a browsed/proxied session (passive rules without spider/active) | ZAP passive scan is the default alert source for `traditional-json` (`plan-lab.template.yaml` `passiveScan-wait`) | Launch path always fires `-quickurl` quick scan (`zap-baseline-wrapper.py`); no passive-only flag exists in `zap-runner.mjs` CLI (`--input/--target/--launch-zap/--zap-script/--allow-host`, :544-554) | passive-URL-only usable — via manual proxy/API capture then `--input` ingest; needs a session artifact, so borderline artifact-fed |
| Full scan (`zap-full-scan.py`: spider+AJAX+active) and API scan (`zap-api-scan.py` from OpenAPI) | Only baseline/quick path is wired (`zap-runner.mjs:36` `DEFAULT_ZAP_SCRIPT='zap-baseline.py'`; wrapper supports only `-t/-J/-dir`) | modes plan has no API/AJAX job (`plan-lab.template.yaml` jobs list) | needs active permission (Lab only) |
| AJAX spider / browser-driven crawl | ZAP add-on job type absent from plan | No browser job in plan or runner | needs active permission (Lab only); also resource-heavy for 2GB VPS (browser + JVM) |
| Remaining active-scan rules (all IDs except the 10 pinned; `defaultThreshold: "off"`) | Plan comment: active rules limited to XSS/SQLi/CRLF minority (`plan-lab.template.yaml` header) | `defaultThreshold: "off"` + 10 IDs only | needs active permission (Lab only) |
| Passive rule config (thresholds, rules to ignore, max alerts per rule) | ZAP passiveScan config absent from plan (only `passiveScan-wait maxDuration: 2`) | No knob in runner or plan | passive-URL-only usable (config-only change; still needs captured traffic) |
| Authentication / context users / login flows | No `users`/`auth` block in plan contexts | Runner rejects nothing explicitly, but launch is loopback quickurl only (wrapper) | needs active permission (Lab only); also needs credential artifact |
| Report formats other than traditional-json (HTML/Markdown/XML/TBWA) and API/daemon mode | Plan pins `template: traditional-json` | Runner ingest validator accepts only `site[].alerts[]` shape (`zap-runner.mjs:186-189`); modes normalize reads the same shape | passive-URL-only usable for alternate *parsing*, but new normalizers needed; daemon mode is resource-heavy for 2GB VPS |
| Add-ons / marketplaces, `-config` rule tweaks via CLI | zap.sh present; no add-on flag in either path | `labToolArgs('zap')` passes only `-silent -dir -config <loopback> -cmd -autorun <plan>` (`modes.mjs` zap case) | needs active permission (Lab only) when rules attack; resource-heavy for 2GB VPS (JVM app, 1–2 GiB-class heap per `LAB-BINARIES.md §1`) |

Note: ZAP itself is the heaviest tool in the set (`LAB-BINARIES.md:34`);
every launch-mode row above is also resource-heavy for 2GB VPS. Ingest-only
use costs nothing and needs no binary (`zap-runner.mjs` header :2-8).

## 2. Nuclei v3.11.1 — keep-lab

Used (lab runner): argv is exactly
`-u <url> [-id …] [-tags …] -jsonl [-o file] -t <dir> -c 1 -rate-limit <n> -timeout <s> -disable-update-check`
(`poc/tools/lab/nuclei-runner.mjs:234-243`); template dir defaults to the
vendored `tools/nuclei-templates/http` subset (:29-31) and selection with no
tag/id is refused (:171-183, :195-198). Used (modes): `-tags misconfig,tech,cve,xss,sqli`,
`-etags dos,fuzz,intrusive,brute-force,default-login,token-spray,oast,exposure,panel,ssrf,lfi,rce,file-upload`,
`-ni -duc -rl 20 -silent -no-color -H "User-Agent: …"` (`modes.mjs` `NUCLEI_TAGS` /
`NUCLEI_EXCLUDED_TAGS` / `labToolArgs('nuclei')` :739-754). Important asymmetry:
the lab runner has **no** exclude-tag list, so excluded-in-modes tags are
reachable there if the caller selects them; modes is the stricter path.

Vendored template tree actually present (`tools/nuclei-templates/`):
`http/` 12288 yaml, `cloud/` 663, `file/` 447, `network/` 329, `code/` 306,
`dast/` 252, `workflows/` 207, `javascript/` 138, `dns/` 31, `ssl/` 41,
`headless/` 26, `websocket/` 1. Only `http/` is ever passed via `-t`.

Unused capabilities (tool evidence = `nuclei -h` v3.11.1, captured live):

| Capability | Tool evidence | Runner evidence | Class |
|---|---|---|---|
| `-passive` passive HTTP-response processing | `-passive  enable passive HTTP response processing mode` | Never emitted (`buildNucleiArgs` :234-243 has no `-passive`) | passive-URL-only usable — strongest unused candidate; still sends template requests, so rate-limit/serial caps must stay |
| Non-http template trees (dns, network, ssl, javascript, websocket, cloud, file, code, headless, dast, workflows) | Directory counts above; `-pt` lists protocols `dns,file,http,headless,tcp,workflow,ssl,websocket,whois,code,javascript` | `-t` always `…/http` (runner :29-31,239; modes `TOOLS.nucleiTemplates` http only) | dns/ssl/javascript: passive-URL-only usable (single-request templates); network/cloud/file/code/headless/dast: needs active permission (Lab only), several also resource-heavy for 2GB VPS (headless browser, code exec) |
| `-as` automatic-scan (wappalyzer tech → tags mapping) | `-as,-automatic-scan  automatic web scan using wappalyzer technology detection to tags mapping` | No `-as` in either argv | passive-URL-only usable for the detection step; mapped vuln tags then behave like `-tags` (active permission for intrusive tags) |
| `-dast` fuzzing templates + `-fuzz`, dast server/report | `-dast enable/run dast (fuzz) nuclei templates`; `dast/` tree = 252 | `-fuzz` is in modes excluded tags; runner never enables `-dast` | needs active permission (Lab only); resource-heavy for 2GB VPS at scale |
| OAST / interactsh (`-iserver/-itoken`, poll/cooldown timers) | INTERACTSH section of `-h` | modes passes `-ni` (no-interactsh) and excludes `oast` tag; lab runner passes neither `-ni` nor interactsh flags, so OAST templates *would* phone `oast.pro` etc. if a caller selects them — gate gap to note, not a used feature | needs active permission (Lab only) + external egress; license/privacy review before any VPS use |
| Tags outside modes' 5 (and the 13 excluded) | `-tags`/`-etags`/`-itags` filtering section | modes pins 5/13; runner is caller-chosen with no deny-list (:171-183 validates token shape only) | Mixed: `tech,misconfig,exposure`-adjacent single-request tags = passive-URL-only usable; `cve` exploit-adjacent, `fuzz,intrusive,brute-force,default-login,token-spray,ssrf,lfi,rce,file-upload,dos,panel` = needs active permission (Lab only) |
| `-id`/`-eid`, `-it`/`-et`, `-s`/`-es` severity, `-pt`/`-ept` type, `-a` author, `-tc` condition | FILTERING section of `-h` | Runner emits only `-id/-tags`; modes only `-tags/-etags`; no severity/type/author filter anywhere | passive-URL-only usable (selection filters only; effect follows the templates they select) |
| `-w` workflows, `-tp` profiles, `-resume`, `-l`/`-im` input modes (burp/jsonl/yaml/openapi/swagger) | TEMPLATES / TARGET-FORMAT sections | No workflow/profile/resume/list flag; target is always single `-u` URL | workflows/profiles: follows selected templates (mixed); input-mode files: needs input artifact (captured traffic / API spec) |
| `-fr` follow-redirects, `-H` headers, `-V` vars, `-cc/-ck/-ca` client certs, `-r` resolvers | CONFIGURATIONS section | modes sends only `-H User-Agent`; runner sends none of these | `-fr/-H/-r`: passive-URL-only usable; client certs/auth vars: needs input artifact (credentials) + active permission |
| `-code` protocol, `-file`, `-esc` self-contained, `-dut/-sign` | TEMPLATES section (`-code enable loading code protocol-based templates`) | Never emitted; `-t http/` only | needs active permission (Lab only) — code/file templates execute payloads/local reads; license-blocked-adjacent: unsigned/custom templates need signing review |
| Output: `-sresp` store-resp, `-se` SARIF, `-je/-jle` exports, `-pe` PDF, `-me` Markdown, `-rdb` report-db, `-ms` matcher-status, `-or/-ot/-irr` raw controls | OUTPUT section | Runner emits `-jsonl [-o]` only (:237-238); modes `-jsonl -o -silent` only | passive-URL-only usable (output shape only, no extra traffic); `-sresp` storing bodies is resource-heavy for 2GB VPS disk/RAM if unbounded |
| `-uc` uncover (shodan/censys/fofa/… engines), `-ai` prompt, `-turl/-wurl` remote templates | UNCOVER section; `-ai,-prompt generate and run template using ai prompt` | No uncover/AI/remote-template flag; `-duc` disables update checks | license-blocked / external-send: uncover engines need API keys and send queries out; remote templates break the vendored-subset pin. Do not enable without terms review |
| `-tl/-tgl` listing, `-nt/-ntv` new-template selection, `-validate` | TEMPLATES section | Not used (inventory-time only) | passive-URL-only usable (no target traffic for listing/validate) |

## 3. Wapiti 3.2.3 — keep-lab

Two postures exist and must not be conflated (`OSS-INVENTORY.md` row 7):

- Lab runner (`poc/tools/lab/wapiti-runner.mjs`): read-only modules only —
  `READ_ONLY_MODULES = [cookieflags, csp, ssl, wapp]` (:26-31, default :34);
  20 offensive modules explicitly forbidden (:40-61: `all, backup,
  brute_login, brute_login_form, crlf, csrf, exec, file, http_basic_auth,
  ldap, log4shell, perl, php, redirect, shellshock, sql, ssrf, upload,
  wp_login, xss`); argv = `-u <url> -m <mods> --format json -o <file>
  --level 1 --scope url` (:386-397); `--level >1` and owned-flag override
  refused (:269-297). Unknown modules also refused (:230-232).
- modes Detail Lab: `WAPITI_MODULES = [xss, sql, crlf, csrf, cookieflags,
  csp, http_headers, permanentxss, redirect]` (`modes.mjs:712-715`), argv
  adds `--scope folder`, `-s` seeds, `--max-scan-time 300`, `--max-attack-time
  240`, `--tasks 3`, session store, `-A` UA (`labToolArgs('wapiti')`).

Full module list from `wapiti --list-modules` (3.2.3, captured live):
`backup, brute_login_form, buster, cms(base), cookieflags*, crlf, csp*,
csrf, exec*, file*, htaccess, htp, http_headers*, https_redirect, ldap,
log4shell, methods, network_device(base), nikto, permanentxss*, redirect*,
shellshock, spring4shell, sql*, ssl*, ssrf*, takeover, timesql, upload*,
wapp, wp_enum, xss*, xxe` (* = used by default upstream; modes uses 9 of
these, lab runner 4). Union used anywhere = 11 modules
(`cookieflags, csp, ssl, wapp, xss, sql, crlf, csrf, http_headers,
permanentxss, redirect`). Everything below is
unused in **both** paths unless noted.

| Capability | Tool evidence | Runner evidence | Class |
|---|---|---|---|
| `backup, buster` (hidden-file/path brute force) | `--list-modules` descriptions | Lab: in `FORBIDDEN_MODULES` (:42-43); modes: absent from `WAPITI_MODULES` (comment explicitly excludes `buster`) | needs active permission (Lab only) |
| `exec, file, ldap, php, perl, shellshock, log4shell, spring4shell, xxe, timesql` (injection/RCE probes) | `--list-modules` | Lab forbidden (:47-58 subset); modes absent | needs active permission (Lab only); OOB variants (`log4shell/spring4shell/ssrf`) also need interactsh-style endpoints |
| `ssrf, takeover` | `--list-modules` (`ssrf*`, `takeover`) | Lab: `ssrf` forbidden (:57); modes absent; `takeover` in neither | needs active permission (Lab only) — SSRF needs OOB endpoint flags (below); takeover is passive DNS + HTTP probe, borderline passive-URL-only usable |
| `upload` | `--list-modules` (`upload*`) | Lab forbidden (:58); modes absent | needs active permission (Lab only) — sends file uploads |
| `brute_login_form, http_basic_auth, wp_login` (also `brute_login` alias) | `--list-modules`; auth flags `-a/--auth-user/--auth-password/--form-*` in `--help` | Lab forbidden (:43-44,49,59); modes absent; no auth flag in either argv | needs active permission (Lab only); also needs input artifact (credentials) |
| `nikto` module | `--list-modules` (`nikto`); modes comment: excluded because it uses Nikto DB | Neither path enables it; lab runner forbids Wapiti's `nikto` per `LAB-BINARIES.md §4` | license-blocked (Nikto DB commercial terms, `OSS-INVENTORY.md` row 8) + needs active permission (Lab only) |
| `htaccess, methods, https_redirect, htp` | `--list-modules` | In neither module list (not in lab forbidden list either — refused as unknown :230-232) | `https_redirect, methods`: passive-URL-only usable (header/method observation); `htaccess` (custom-method bypass attempts): needs active permission (Lab only); `htp` (HashThePlanet tech ID): passive-URL-only usable |
| `cms` base + `--cms {drupal,joomla,prestashop,spip,wp}` version enum, `wp_enum` | `--help --cms`; `--list-modules` (`cms` base, `wp_enum`) | No `--cms`, no `wp_enum` in either path | needs active permission (Lab only) for enumeration probes; see also WPScan hold (`OSS-INVENTORY.md` row 9) |
| `--scope {page,subdomain,domain,punk}` beyond `url`/`folder` | `--help --scope` choices | Lab pins `--scope url` (:395); modes pins `--scope folder` | `page`: passive-URL-only usable (single-page crawl); `subdomain/domain/punk`: needs active permission (Lab only) — scope explosion, resource-heavy for 2GB VPS |
| `--level 2` (attack level raise) | `--help -l LEVEL` | Lab refuses any `--level` ≠ 1 (:269-277); modes sets no `--level` (upstream default 1) | needs active permission (Lab only) |
| Auth/session inputs: `-c cookie file, -C cookie-value, --drop-set-cookie, --form-script, -sf .side file`, `--auth-method` | `--help` auth group | None forwarded; lab `validateExtraArgs` would pass unknown tokens but CLI exposes no auth option (`USAGE` :666-679) | needs input artifact (cookies/credentials/Selenium script) + active permission (Lab only) for the scan itself |
| `--swagger <URI>`, `--data <POST body>`, `-x exclude, -r/--skip param` tuning | `--help` | Lab CLI has no swagger/data option; modes uses `-s` seeds only | swagger spec file/URL: needs input artifact; exclude/skip tuning: passive-URL-only usable (scan-shaping only) |
| `--headless {hidden,visible}`, `--wait`, `--tor`, `--mitm-port`, `-p proxy` | `--help` | None in either argv | needs active permission (Lab only); headless/Tor/MITM also resource-heavy for 2GB VPS (Firefox crawler) |
| OOB endpoints: `--external-endpoint, --internal-endpoint, --endpoint, --dns-endpoint` | `--help` | Never set (required by `ssrf/log4shell/spring4shell` modules, themselves unused) | needs active permission (Lab only) + external listener artifact |
| Output formats `csv,html,txt,xml` (only `json` used); `-dr/--detailed-report {1,2}` (request/response bodies); `--log` | `--help -f FORMAT: csv, html, json, txt, xml`; `-dr level 1/2` | Both paths pin `--format json` (lab :392; modes `-f json`) | passive-URL-only usable (output shape only); `-dr 2` bodies: resource-heavy for 2GB VPS if unbounded |
| `--update`, `--wapp-url/--wapp-dir` (Wappalyzer DB refresh), `--cms` DB refresh | `--help --update`, `--wapp-url`, `--wapp-dir` | Never run; `wapp` module uses bundled DB as-is | license-blocked-adjacent: refreshed Wappalyzer DB terms unconfirmed (row 3); update also needs egress |
| Crawl shaping already present in modes but not lab: `-d depth, --max-*, -S scan-force {paranoid…insane}, --tasks` | `--help` | modes sets `--max-scan-time/attack-time/links/files/parameters/--tasks 3`; lab sets none (relies on runner timeout :67) | passive-URL-only usable (shaping only); `-S aggressive/insane` would become needs active permission (Lab only) |

## 4. testssl.sh 3.3dev — keep-lab

Used: both paths run the **default full check set** (help: "`testssl.sh URI`
does everything except `-E` and `-g`") with only output flags added —
lab: `[--jsonfile <f>] --quiet <host>:<port>` (`buildTestsslArgs`,
`poc/tools/lab/testssl-runner.mjs:95-105`, port default 443 :48);
modes: `--quiet --color 0 --warnings batch --openssl <bash5-resolved
openssl> --jsonfile <f> <host>:443` (`modes.mjs:649`). The runner returns
records verbatim (`{id, ip, port, severity, finding, …}`, header :18-21);
normalizer keys on `id/finding/severity` plus `scanTime`/`scanProblem`
sentinels (`poc/src/normalize/testssl.mjs:83-97`). No check-subset flag is
ever passed, so subsets below are unused *as subsets* — the underlying
default checks already run.

Unused capabilities (tool evidence = `testssl.sh --help`, vendored 3.3dev):

| Capability | Tool evidence | Runner evidence | Class |
|---|---|---|---|
| `-E/--cipher-per-proto`, `-g/--grease` (the two checks the default run excludes) | Help: "does everything except `-E` and `-g`"; `-E` per-protocol cipher check, `-g` GREASE/bug checks | Never passed (both argvs above) | needs active permission (Lab only) — same host-probing class as the default run; `-E` is the long pole (resource-heavy for 2GB VPS in wall-clock, serial-only) |
| Single-check invocations (`-p,-s,-f,-P,-x,-c,-h` and vuln singles `-H,-I,-T,--OP,--BB,-R,-C,-B,-O,-Z,-W,-A,-L,-WS,-F,-J,-D,--rc4`) | Help "single check as <options>" list | Never used; always full default | needs active permission (Lab only) — identical permission to today's run; value is speed/targeting, not new permission |
| `-e/--each-cipher` (every local cipher probed remotely) | Help `-e` | Not passed; default `-s` categories run instead | needs active permission (Lab only); resource-heavy for 2GB VPS (longest scan mode) |
| `-9/--full` (adds `-E` + `-g` + bug checks) | Help `-9,--full` | Not passed | needs active permission (Lab only); resource-heavy for 2GB VPS |
| `--jsonfile-pretty/-oJ`, `--csvfile/-oC`, `--htmlfile/-oH`, `--logfile/-oL`, `--json/--csv/--html`, `-oa/-oA` bundled output | Help file-output group | Only flat `--jsonfile` used (lab :103; modes :649) | passive-URL-only usable (output shape only; pretty JSON is the same records, structured) |
| `--severity <LOW\|MEDIUM\|HIGH\|CRITICAL>` output filter, `--hints`, `--append/--overwrite/--outprefix` | Help output group | Not passed; filtering happens in normalizer instead | passive-URL-only usable |
| `--rating-only`, `--disable-rating`, `--wide`, `--show-each`, `--mapping`, `--colorblind`, `--debug <0-6>` | Help rating/output group | Lab passes `--quiet` only; modes adds `--color 0` | passive-URL-only usable (presentation/rating only) |
| `--phone-out` (CRL download, OCSP responder, HSTS preload API) | Help: "allow to contact external servers for CRL download, querying OCSP responder and the HSTS preload API" | Never passed — modes does offline CRL from saved manifest instead (`loadOfflineCrlRevocation`, `modes.mjs:607ff`) | license-blocked-adjacent external-send: sends host to third parties; needs active permission (Lab only) if egress approved. Closest unused item to Q6 revocation (see `OSS-INVENTORY.md` row 11) |
| `-t/--starttls <proto>`, `--mx <domain>` (SMTP/FTP/POP3/… over STARTTLS) | Help STARTTLS group | Runner targets are plain `host:port` HTTPS only (:101); modes `:443` only | needs active permission (Lab only) + non-443 service scope; `--mx` fans out to all MX hosts |
| `--file/-iL` mass testing with `--mode serial\|parallel`, `--socket-timeout/--openssl-timeout` | Help mass-testing group | Runner is serial by design (header :8) but single-host per call; no `--file` support | needs active permission (Lab only); `--parallel` is resource-heavy for 2GB VPS — keep serial |
| `--ip <ip\|one\|proxy>`, `-4/-6`, `-n/--nodns` | Help connect group | DNS always resolved normally; host gate rejects option-like hosts (:71) | passive-URL-only usable (resolution shaping) within an already-permitted run |
| `--basicauth, --reqheader, --mtls <cert>, --add-ca <CA>` | Help tuning group | No auth/header/cert flag in either argv | needs input artifact (credentials/cert/CA) + active permission (Lab only) |
| `--proxy, --sneaky, --user-agent, --ids-friendly, --bugs, --assume-http, --ssl-native` | Help tuning group | `--ssl-native` never used (help itself warns false results); others absent | `--user-agent/--ids-friendly/--sneaky`: passive-URL-only usable shaping; `--proxy/--ssl-native`: changes trust path — Lab only |
| `-V/--local [pattern]` local cipher listing (no connection) | Help standalone group | Never invoked | passive-URL-only usable (no target traffic at all; local openssl only) |
| `--openssl <PATH>` pinning (present in modes, absent in lab) | Help tuning group | modes :649 passes it; lab runner relies on shebang/PATH (`LAB-BINARIES.md` testssl note) | passive-URL-only usable (binary selection only) |

## 5. Trivy 0.77.0 — adopt (internal only)

Used: `fs --scanners vuln --format json --no-progress --skip-db-update
--skip-policy-update --cache-dir <c> --timeout <s> [--severity …]
[--ignore-unfixed] <lockfile>` (`buildTrivyArgs`,
`poc/tools/lab/trivy-runner.mjs:309-335`); target gate allows only 14
lockfile + 8 manifest basenames under an allowed root (:53-89), refuses
URLs/images/`--server`/`--download-db-only` by construction (header :14-16).
modes internal path is the same shape on a whole repo dir with
`--disable-telemetry --skip-version-check --skip-dirs securi,node_modules,.git,out`
(`modes.mjs:948-959`, timeout 1800 s). Normalizer consumes only
`Results[].Vulnerabilities[]` (`poc/src/normalize/trivy.mjs:1,68`).
Every Trivy capability is artifact-fed by definition — a bare URL can never
trigger any row below without first obtaining source/container material.

Unused capabilities (tool evidence = `trivy --help` / `trivy fs --help` 0.77.0):

| Capability | Tool evidence | Runner evidence | Class |
|---|---|---|---|
| `--scanners misconfig` (Dockerfile/Terraform/Helm/K8s/Ansible checks, `--misconfig-scanners`, Rego `--config-check`) | fs help: `--scanners … (allowed values: vuln,misconfig,secret,license) (default [vuln,secret])` | Pinned `--scanners vuln` (runner :323; modes :953) | needs input artifact (source/IaC files); license: checks-bundle terms per-source — review before sales use |
| `--scanners secret` (hardcoded secrets; default upstream, explicitly disabled here) | Same fs-help line; `--secret-config` flag | Pinned `vuln` only — secrets off in both paths | needs input artifact (source tree); passive-URL-only usable *only* after artifact obtained. Note: enabling leaks secret *values* into reports unless redacted — findings hygiene required |
| `--scanners license` + `--license-full/--ignored-licenses` | fs help License Flags | Not enabled | needs input artifact (source tree); license-blocked-adjacent: output is license inventory, use is fine, redistribution judgement per package |
| `image`, `rootfs`, `repository` (git), `sbom` scan commands; `config` command | Top-level help command list | `fs` on lockfiles only; header :8-9 refuses image/server modes | needs input artifact (container image/tar, repo, SBOM file); image/OS scans pull NC/SA DB sources (Wolfi/Chainguard) — license-blocked for commercial/sales use per `OSS-INVENTORY.md` row 13 |
| `kubernetes`, `vm` (experimental), `server` mode, `--server/--token` client mode | Top-level help; `server` utility command | Runner never emits `--server` (header :14-15); no k8s/vm command anywhere | needs active permission (Lab only) for cluster/VM; server mode: license-blocked-adjacent external-send + resource-heavy for 2GB VPS (long-lived server + 1.9 GB DB cache, `LAB-BINARIES.md §8`) |
| DB/java-db download (`--download-db-only`, `--download-java-db-only`, `--db-repository`, checks bundle fetch) | fs help DB Flags | `--skip-db-update --skip-policy-update` pinned (:326-327); freshness reported only (`classifyDbFreshness` :394) | license-blocked-adjacent: egress + per-source DB terms; resource-heavy for 2GB VPS (1.9 GB cache already paid on M1, would refill disk/RAM budget) |
| Output formats `sarif, cyclonedx, spdx, spdx-json, template, github, cosign-vuln, table` (only `json` used) | fs help Report Flags format list | `--format json` pinned (runner :324; modes :953) | needs input artifact (same scan); format itself passive-URL-only usable. SBOM formats are the notable gap: runner cannot emit SBOM today |
| `--include-dev-deps`, `--pkg-types`, `--pkg-relationships`, `--list-all-pkgs`, `--dependency-tree`, `--detection-priority` | fs help Package/Scan Flags | None set (only `--severity/--ignore-unfixed` optional, runner :332-333) | needs input artifact; `--include-dev-deps` changes counts materially (historical fixture used it, `OSS-INVENTORY.md` row 13) |
| `--exit-code, --compliance, --ignore-policy/--ignorefile, --show-suppressed, --ignore-status` | fs help Report/Vuln Flags | None set | needs input artifact; shaping only |
| `--offline-scan`, `--parallel`, `--file-patterns`, `--distro`, `--sbom-sources` | fs help Scan Flags | None set; serial queue in runner (header :17) | needs input artifact; `--parallel` default 5 goroutines is resource-heavy for 2GB VPS — pin to 1 if ever enabled |
| `convert` (report format conversion), `vex` (experimental), `module/plugin` management | Top-level help Utility/Management lists | No post-processing step; normalizer reads raw JSON directly | needs input artifact (existing Trivy JSON); passive-URL-only usable as pure transform |

Corrections/notes: the lab runner's optional `--severity`/`--ignore-unfixed`
(:332-333) are *used* (caller-settable), so they are not listed as unused.
`--skip-dirs` is modes-only shaping (:956), absent from the lab runner.

## 6. Semgrep 1.189.0 — hold (license)

Used: `scan --json --quiet --metrics=off --disable-version-check
--config <local>… [--output <f>] -- <targets>`
(`poc/tools/lab/semgrep-runner.mjs:100-112`); targets/configs/output must
sit inside allowed roots and registry shorthands (`p/`, `r/`, `a/`, URLs,
`auto`) are refused (`isExternalConfigRef` :53-61, gate :72-94);
`SEMGREP_APP_TOKEN` stripped, not-installed = clean no-op (header :2-6;
`LAB-BINARIES.md` Semgrep venv note: binary 1.189.0 in `poc/tools/semgrep-venv/`).
Normalizer consumes `results[].check_id/path/start/end/extra.message/
extra.severity/extra.metadata{cwe,owasp}` (`poc/src/normalize/semgrep.mjs:179-207`).
Important: the gate restricts *where configs live*, not rule content — a
local rule file may itself declare `mode: taint`; taint execution is
therefore reachable today through caller-supplied local rules, while
interfile/deep features below are not.

Unused capabilities (tool evidence = `semgrep scan --help` 1.189.0; note the
manpage render emits a cmdliner escape warning on this host, content intact):

| Capability | Tool evidence | Runner evidence | Class |
|---|---|---|---|
| Registry configs `--config p/<pkg>`, `--config auto`, `--config <URL>` | `--help -f/--config`: "Use --config auto to automatically obtain rules… your project URL will be used to log in" | Refused by `isExternalConfigRef` (:53-61) and build (:104-106) | license-blocked — Registry ruleset terms + Pro terms unconfirmed (`README-semgrep.md §2`, `OSS-INVENTORY.md` row 15); also external-send (project URL login) |
| Semgrep Pro / interfile-taint depth: `--interfile-timeout`, `--dataflow-traces`, `--optimizations` family, deep/taint-dataflow flags | `--help --interfile-timeout`, `--dataflow-traces` | Never emitted; only local `--config` passthrough allows OSS taint *syntax* | license-blocked (Pro engine terms unconfirmed); resource-heavy for 2GB VPS (interfile analysis is the expensive mode; CLI default budget 0s→3h for CI per help) |
| Secrets scanning: `--secrets`, `--history-secrets` (git history), secret_hash computation | `--help --history-secrets`, `--compute-secret-hash` | Not enabled; generic local rules only | needs input artifact (source/git repo); secret values in output need redaction before reporting |
| `--autofix / --dryrun` (apply patches) | `--help --autofix` with data-loss warning | Never emitted; runner is read-only by construction (JSON out only) | needs input artifact (writable source) — destructive; Lab only even there |
| `--allow-local-builds`, untrusted-origin validators (`--allow-untrusted-validators` family) | `--help --allow-local-builds`: "building code may… require execution of code contained in the scanned project… a security risk" | Never emitted | needs active permission (Lab only) — executes target code; never on VPS |
| Ad-hoc pattern search `-e/--pattern -l/--language`, `--pattern-either/…` | `--help -e`, `-l` | Runner exposes no pattern/language option (CLI :304-327) | needs input artifact (source path still required by gate) |
| `--exclude/--include` path filters, `--exclude-rule`, `--exclude-minified-files-off` tuning, `nosem` toggles (`--enable-nosem/--disable-nosem`, version-check toggles) | `--help` filter group | Not emitted (only `--metrics=off --disable-version-check` fixed :108) | needs input artifact; shaping only |
| `--baseline-commit` (diff vs commit) | `--help --baseline-branch-commit` | Not emitted | needs input artifact (git repo at another commit) |
| Output formats: SARIF (via `--sarif`), GitLab SAST/Secrets, JUnit XML, Emacs, `--error` exit-code mode | `--help` output group | `--json` only (:108); exit codes 0/1 both treated ok (:23) | needs input artifact; format itself passive-URL-only usable once a scan exists |
| `--experimental` family (`--files-with-matches`, incremental output), `--dump-ast` | `--help` | Not emitted | needs input artifact; `--dump-ast` is local-only passive-URL-only usable debug aid |
| Metrics/version-check/login ecosystem (`--metrics`, `--enable-version-check`, registry login, `SEMGREP_APP_TOKEN`) | `--help` metrics note | Explicitly disabled/stripped (:108, header) | license-blocked-adjacent external-send — correctly off; do not enable |

## 7. Retire.js CLI 6.1.2 — adopt

Used (strongest integration of the set): modes simple mode runs
`retire --path <jsDir> --jsrepo <local jsrepository-v5.json> -v
--outputformat json --outputpath <f> --cachedir <cache> --exitwith 0`
(`modes.mjs:131`); public engine additionally matches saved scripts against
a Retire-rules projection (`web-audit.mjs` `prepareRetireCatalog`, per
`OSS-INVENTORY.md` row 10) — that projection path never invokes the CLI.
Repo in tree: `retire.js/repository/jsrepository-v5.json` = 80 components,
72 with vulnerabilities (counted this pass); normalizer keeps only
vuln-bearing detections (`poc/src/normalize/retire.mjs:88-104`).
There is no `poc/tools/lab/*retire*` runner; `modes.mjs` is the only caller.

Unused capabilities (tool evidence = `retire --help` 6.1.2, captured live):

| Capability | Tool evidence | Runner evidence | Class |
|---|---|---|---|
| `--outputformat depcheck / cyclonedx / cyclonedxJSON* / *_VEX`, `jsonsimple` (only `json` used) | `--help --outputformat` list | Pinned `json` (`modes.mjs:131`); normalizer reads one shape | needs input artifact (same JS dir); SBOM/VEX output is the notable gap — passive-URL-only usable once JS is saved |
| `--deep` (deep scan, slower/experimental) | `--help --deep` | Not passed | needs input artifact (JS files); resource-heavy for 2GB VPS on large JS dirs (serial + cache caps exist) |
| `--includeOsv` (include OSV advisories in output) | `--help --includeOsv` | Not passed; OSV is deliberately offline-matcher-only in lab (`OSS-INVENTORY.md` row 14) | needs input artifact; license-blocked-adjacent per-source OSV terms for output redistribution — review before enabling |
| Other jsrepo versions/files: `jsrepository-ast.js, -master, -v2/-v3/-v4, -v5-combined, jsrepository-backdoored.json` (all present in `retire.js/repository/`) | Directory listing this pass | Only v5 pinned (`modes.mjs:39` TOOLS.retireRepository) | needs input artifact; version choice is a data-freshness decision, passive-URL-only usable. (`-backdoored` is a test fixture — never a production repo) |
| Remote jsrepo/noderepo fetch (`--jsrepo <url>`, default `central`), `--proxy/--cacert/--insecure` fetch tuning, `-c/--nocache` | `--help` fetch group | Local file pinned; cache dir pinned under `poc/cache/retire` | license-blocked-adjacent external-send: remote fetch sends nothing target-specific but pulls third-party data at runtime; keep pinned-local. Node-module (`noderepo`) scanning: needs input artifact (node_modules) — distinct surface, never enabled |
| `--severity <level>` fail threshold, `--ignore/--ignorefile (.retireignore)`, `--ext <extensions>` | `--help` | None set (`--exitwith 0` forces continue :131) | needs input artifact; shaping only, passive-URL-only usable |
| Identification-only output (`-v` verbose is used, but non-vuln *identifications* are dropped downstream) | `-v Show identified files (by default only vulnerable files are shown)` | CLI runs `-v`, normalizer discards zero-vuln results (`retire.mjs:88-104` loop over `vulnerabilities` only) | passive-URL-only usable — component/version inventory without vulns is available in existing output today, currently unused by the normalizer |
| `--jspath` (deprecated alias), `--colors` | `--help` | Superseded by `--path`; colors irrelevant in JSON mode | passive-URL-only usable (no capability difference) |

## 8. WhatWeb 0.6.4 — reference-only (no caller)

Used: nothing. Zero references in `poc/src`, `poc/bin`, `poc/tools` except a
display string in `poc/src/select.mjs:177` (`OSS-FEATURES.json` whatweb row);
no normalizer. The engine's own `web-cms-detect.mjs` is original code over
already-fetched HTML, not WhatWeb output (`OSS-INVENTORY.md` row 2).
Vendored tree carries 1832 plugin files (`WhatWeb/plugins/*.rb` counted
this pass); binary is not runnable on this M1 (missing `addressable` gem —
`./WhatWeb/whatweb --help` fails with install instructions), so tool
evidence below is the in-tree help text (`WhatWeb/whatweb:86-98,245`).

| Capability | Tool evidence | Runner evidence | Class |
|---|---|---|---|
| All 1832 plugins at aggression 1 (one HTTP request per target + redirects) | Help: "1. Stealthy — Makes one HTTP request per target and also follows redirects"; default `--aggression 1` | No caller at any aggression | passive-URL-only usable as an external comparator process; license-blocked for bundling — GPLv2-or-later source headers; do not copy plugins/fingerprint DB into product (`OSS-FEATURES.json` boundary) |
| Aggression 3 (extra requests on level-1 plugin match) | Help: "3. Aggressive — If a level 1 plugin is matched, additional requests will be made" | Absent | needs active permission (Lab only) |
| Aggression 4 (all plugin URLs attempted) | Help: "4. Heavy — Makes a lot of HTTP requests per target" | Absent | needs active permission (Lab only); resource-heavy for 2GB VPS (1832-plugin URL fan-out) |
| Target shaping: `--url-prefix/-suffix/-pattern`, `--follow-redirect`, `--max-redirects`, `-U/-H`, `--proxy`, auth (`-u`, `-c`, `--cookie-jar`) | Help TARGET MODIFICATION / HTTP OPTIONS / AUTHENTICATION / PROXY groups | Absent | shaping rows: passive-URL-only usable; proxy/auth rows: needs input artifact (credentials) + active permission (Lab only) |
| Plugin selection (`--list-plugins -l`, enable/disable lists in help PLUGINS group) and output formats (`--format`/log options in help) | Help PLUGINS group | Absent; inventory use only | passive-URL-only usable for listing/selection; formats follow whichever aggression runs |

## 9. WebAppAnalyzer / Wappalyzer 6.10.66 — hold (license)

Used: only as a web-check dependency. `web-check/package.json` pins
`"wappalyzer": "^6.10.66"`; installed `package.json` reports version
6.10.66, `license: GPL-3.0` (verified this pass). Sole in-tree consumer is
`web-check/api/tech-stack.js`: dynamic-imports `wappalyzer`, resolves
Chromium via `CHROMIUM_BIN`/Puppeteer/`@sparticuz/chromium`, then
`wappalyzer.open(url) → site.analyze()` (lines 22-45). The Securi bridge
does **not** allow the `tech-stack` handler (see §10), so through Securi's
own code Wappalyzer is entirely unused; there is no standalone runner or
normalizer (`OSS-INVENTORY.md` row 3).

| Capability | Tool evidence | Runner evidence | Class |
|---|---|---|---|
| Full technology/category DB via live Chromium `open(url).analyze()` | `tech-stack.js:26-38` (handler exists upstream) | Bridge allow-list excludes `tech-stack` (`web-check-bridge.mjs:26-40`); no other caller | license-blocked — GPL-3.0 library + DB terms for direct product use unconfirmed (row 3 hold); also resource-heavy for 2GB VPS (Chromium per analysis) |
| Saved-HTML/header/JS analysis without live browsing (library `analyze` on supplied document) | Handler only exercises the live-URL form (`open(url)`), but the DB matching itself is document-driven | No saved-material path exists in tree | license-blocked (same); if cleared: needs input artifact (saved HTML/headers/JS), then passive-URL-only usable |
| Version inference depth (exact versions vs family/category roll-up in `analyze()` results) | `results.technologies` consumed wholesale by handler (:33-36) | No Securi consumer parses fields at any depth | license-blocked (same gate); field-level audit still owed if hold lifts |
| Wapiti `wapp` module / Nuclei `-as` as alternate consumers of the same DB idea | Wapiti `--list-modules` (`wapp`); Nuclei `-as` help line | Both used-without-Wappalyzer-license: Wapiti bundles its own DB copy; Nuclei `-as` unused (§2) | license-blocked-adjacent: bundled-DB provenance differs per tool; do not treat Wapiti/Nuclei DBs as cleared Wappalyzer data |

## 10. Web-Check 2.4.7 — reference-only (bridge draft)

Used: `poc/src/web-check-bridge.mjs` calls 13 logical handlers one-by-one
over loopback only and forbids aggregate `GET /api` (header :6-7;
`ALLOWED_WEB_CHECK_HANDLERS` :26-40): `dns, caa-records, mail-config, hsts,
headers, http-security, redirects, mixed-content, ssl, robots-txt,
security-txt, sitemap, breaches-local-filter` (→ real route `breaches`,
:55). Upstream tree has 40 handlers (`web-check/api/*.js` counted this
pass). Bridge is not imported by `web-audit.mjs`/`modes.mjs`
(`OSS-INVENTORY.md` row 1) — "used" here means allow-listed in the bridge,
not wired into the engine. `breaches` is a special case: the bridge allows
it, but upstream fetches the full HIBP list from
`https://haveibeenpwned.com/api/v3/breaches` (`web-check/api/breaches.js`)
and the bridge re-filters locally (:387-394) — external fetch, local filter.

Unused handlers (27) with per-handler evidence from `web-check/api/*.js`
imports/URLs (all take only `?url=<target>`; none needs a source artifact):

| Handler | Tool evidence | Class |
|---|---|---|
| `get-ip`, `dns-server`, `txt-records` | Local `dns`/`dns/promises` only | passive-URL-only usable |
| `status`, `linked-pages`, `social-tags`, `firewall` | `httpGet` (+cheerio) against target only; `firewall` classifies CDN/WAF from headers | passive-URL-only usable |
| `tls-connection` | Local `tls` module (direct TLS handshake facts) | passive-URL-only usable — overlaps bridge `ssl`; handshake-level fields unused |
| `block-lists` | Local DNSBL queries (`dns`) vs Cloudflare/Google lists | passive-URL-only usable (DNS queries out, no target data sent beyond the name) |
| `whois` | `whoiser` library (port-43 whois network calls) | passive-URL-only usable; note bulk whois rate-limits upstream |
| `carbon` | `httpGet` target + weight/Carbon.js estimate | passive-URL-only usable |
| `cookies` | `puppeteer` import — headless Chromium visit | resource-heavy for 2GB VPS (browser); behavior is a normal page view, so passive-URL-only usable in substance once a browser slot exists |
| `screenshot` | `execFile` (Chromium CLI) + fs writes | resource-heavy for 2GB VPS; same page-view note as `cookies` |
| `tech-stack` | Chromium + Wappalyzer `open(url).analyze()` (§9) | license-blocked (GPL-3.0) + resource-heavy for 2GB VPS |
| `trackers` | `@ghostery/trackerdb` + adblocker engine; list fetch from easylist.to in code paths | passive-URL-only usable on saved/live HTML; list-update fetch is external-send — pin bundled DB |
| `ports` | `net` socket connect sweep (`web-check/api/ports.js`) | needs active permission (Lab only) — port probing, not a page view |
| `trace-route` | `execFile` traceroute | needs active permission (Lab only) — active network probing; also needs traceroute binary on VPS |
| `archives` | `https://web.archive.org/cdx/search/cdx?url=…` | license-blocked-adjacent external-send: sends target URL to Wayback; passive in substance, blocked by egress policy, not by traffic type |
| `location` | `ipwho.is` / `ip-api.com` / `get.geojs.io` by IP | license-blocked-adjacent external-send (sends target IP to third parties) |
| `dnssec` | `https://dns.google/resolve` (Google DoH) | license-blocked-adjacent external-send (sends name to Google); substance passive |
| `subdomains` | `api.certspotter.com`, `crt.sh`, `api.hackertarget.com` by domain | passive-URL-only usable in substance; external-send — sends domain to three third parties (privacy/terms review) |
| `quality` | Google PageSpeed API (`requireEnv` key) | license-blocked (API key + terms); sends URL to Google |
| `rank` | `tranco-list.eu/api/ranks/domain/…` | license-blocked-adjacent external-send (domain sent out; Tranco terms) |
| `shodan` | Shodan API (`requireEnv` key) | license-blocked (API key + terms); Lab only in substance (host intel lookup) |
| `threats` | Google Safe Browsing `threatMatches:find?key=…` | license-blocked (API key + terms); sends URL hash/prefix to Google per API design |
| `tls-labs` | SSL Labs `api.ssllabs.com/api/v3/analyze` | needs active permission (Lab only) — SSL Labs itself actively probes the target; also external-send + slow (minutes) |
| `social-presence` | DNS + cheerio + `httpGet` of `https://${value}` candidates | passive-URL-only usable with egress caution: probes candidate social URLs derived from the domain (extra hosts beyond target) |
| Aggregate `GET /api` (all-checks endpoint) | Bridge header: "集約エンドポイント GET /api は絶対に呼ばない" (:7) | license-blocked-adjacent by policy: would fan out to every external API above in one call; keep forbidden |

## 11. Playwright 1.57.0 (replay) — keep-lab

Used, with a split that matters: the lab runner never launches a browser.
`poc/tools/lab/playwright-replay-runner.mjs` is a gate + JSON validator:
policy frozen offline/no-form/no-auth (:24-30), target must be a local
`.html/.htm` file (:18, :119-159), `--url/--allow-network/--online/
--submit-forms/--auth/--login` all refused (:176-178, :213-220), and it
normalizes replay JSON fields `requests[].{url,method,resourceType,status}`,
`dynamicAssets[].{url,kind,initiator}`, `cookies[].{name,value,domain,path,
httpOnly,secure,sameSite}`, `cspWarnings[].{directive,blockedUri,message,
severity}` (:275-360), discarding unknown fields (:347-349). The actual
Chromium launch lives in the deploy worker
(`poc/deploy/cloud-run/browser-replay/worker.mjs`, image pinned in its
Dockerfile per `OSS-INVENTORY.md` row 4): loopback-only network guard (:25-32),
Chromium flags incl. `--disable-background-networking` (:96), CDP
`Network.requestWillBeSent` counting (:111), `context.route('**/*')`
interception fulfilling only the fixture document and aborting the rest
(:125-162), `page.goto(fixture.origin + '/')` (:165), cookie attribute
capture capped at `COOKIE_LIMIT` (:167-175). License unverified in tree
(no LICENSE under `browser-replay/`, row 4).

Unused capabilities (Playwright API surface vs the two consumers above):

| Capability | Tool/worker evidence | Runner evidence | Class |
|---|---|---|---|
| Live navigation to a real URL (`page.goto(<public URL>)`) | Worker goto is fixture-origin only (`worker.mjs:165`); runner refuses external URLs (:127-132) | No live-browse path in Securi code | needs active permission (Lab only) — live browsing fetches third-party subresources; offline replay of saved HTML is the passive-URL-only usable form (already used) |
| Form interaction, clicks/fills, auth flows (`locator.click/fill`, `storageState`) | Runner policy `allowFormSubmission:false, allowAuthentication:false` (:27-28); flags refused (:177) | Absent by design | needs active permission (Lab only) + needs input artifact (credentials/session state) |
| Console / pageerror / dialog / WebSocket-frame listeners beyond CDP Network counting | Worker listens only to `Network.requestWillBeSent` (:111) and aborts WebSockets via route (:117); runner schema has no console field (:74-79 typedef) | Absent | passive-URL-only usable in offline replay (events occur during replay; needs schema extension, no new traffic) |
| DOM/script evaluation (`page.evaluate`), locators/assertions, accessibility/perf snapshots | No `evaluate` in worker or runner (grep this pass) | Replay JSON schema carries requests/assets/cookies/CSP only | passive-URL-only usable in offline replay for read-only evaluation; still needs input artifact (saved HTML) |
| Screenshot / PDF / video / tracing / HAR export | No capture call in worker (:96-228 range) or runner | Absent | passive-URL-only usable in offline replay (output only); screenshot/PDF storage is resource-heavy for 2GB VPS if unbounded (worker tmpfs 96m, `VPS-LIMITS-AUDIT.md:29`) |
| Multiple viewports/devices, geolocation/locale/timezone emulation, request interception *modification* (fulfill with synthetic bodies beyond fixture) | Worker route fulfills exactly one fixture document (`worker.mjs:143-146`), aborts all else | Runner admits one local file, one target (:225-229) | needs input artifact (per-case fixtures); shaping only |
| Browser contexts beyond single ephemeral context, persistent profiles | Worker: one context per run, cookies read then discarded (:157-175) | Runner: stateless JSON in/out | needs input artifact (profile/state files); Lab only if auth-bearing |
| Network *enabling* (real egress during replay, `--allow-network` style) | Worker aborts non-fixture routes and asserts loopback-only (:25-32,155-162) | Flag refused (:177) | needs active permission (Lab only); resource-heavy for 2GB VPS (unbounded subresource fetch defeats the 512m worker cap assumptions) |

## Cross-cutting findings

1. **Passive-URL-only headroom is real but narrow.** The clean wins needing
   no new permission class: Nuclei `-passive` + dns/ssl/javascript template
   trees (§2), Wapiti `https_redirect/methods/htp/takeover` + `page` scope
   (§3), testssl pretty-JSON/selective subsets (§4, same permission as
   today), Web-Check local handlers `get-ip/dns-server/txt-records/status/
   linked-pages/social-tags/tls-connection/block-lists/whois/carbon/firewall`
   (§10), Playwright offline-replay console/evaluate/capture fields (§11),
   and Retire.js identification-only output already produced today (§7).
   Each still needs the existing serial/rate caps; none needs source,
   credentials, or egress.
2. **Artifact-fed surface dominates SCA/SAST.** All Trivy (§5), Semgrep
   (§6), Retire SBOM/deep (§7), and Nuclei input-mode rows cannot run from
   a URL. Trivy `secret` and Semgrep secrets rows additionally need value
   redaction before any report use.
3. **License-blocked rows cluster in three places:** Semgrep Registry/Pro
   (§6), Wappalyzer GPL-3.0 incl. web-check `tech-stack` (§9-§10), and
   external-API/data terms (Web-Check quality/shodan/threats/rank/archives/
   location/dnssec §10; Trivy image/OS DB sources §5; Nuclei uncover §2;
   Wapiti `nikto` module §3). `OSS-INVENTORY.md` holds already cover
   Semgrep/Wappalyzer/Nikto-DB; this pass adds the Web-Check external-API
   handlers and Trivy SARIF/SBOM *output* (blocked only by artifact, not
   license) as distinct rows.
4. **Resource-heavy on 2GB VPS:** ZAP launch in any form (§1), Nuclei
   headless/code/dast and `-sresp` (§2), Wapiti headless/Tor/domain-scope
   (§3), testssl `-E/-e/-9` wall-clock (§4), Trivy server/DB-download (§5),
   Semgrep interfile (§6), Retire `--deep` (§7), WhatWeb aggression 4 (§8),
   every Chromium-backed handler (§10: `cookies/screenshot/tech-stack`),
   and unbounded Playwright capture (§11). The detailed-diagnosis cap sum
   is already at 2048 MiB (`VPS-LIMITS-AUDIT.md:80`); anything heavy must
   run serially *instead of*, never alongside, another heavy step.
5. **Gate asymmetry worth a follow-up (not edited here):** modes Nuclei
   excludes 13 tags and disables interactsh, but the lab runner has no
   deny-list and no `-ni` — a caller-supplied `--tag oast` or `--tag fuzz`
   passes token validation (`nuclei-runner.mjs:171-183`). Similarly the
   runner permits caller `--templates-dir` (:239-240) outside the vendored
   subset. Both are Lab-gated by allow-list, so exposure is operator-only,
   but the two Nuclei paths enforce different tag policies.
6. **WhatWeb is the only zero-use OSS** (§8): 1832 plugins present, binary
   not runnable on this M1 (missing gem), GPL terms bar bundling. Its
   passive aggression-1 mode is the only row in this file that is
   simultaneously passive-URL-only usable and license-blocked for product
   embedding — usable as an external reference process, not shippable.

Evidence index: runners `poc/tools/lab/{zap,nuclei,wapiti,testssl,trivy,
semgrep,playwright-replay}-runner.mjs`; second paths `poc/src/modes.mjs`
(`labToolArgs` :739-771, `runTls` :636-649, `runRetireOn` :123-131,
`runInternal` :939-959); bridge `poc/src/web-check-bridge.mjs:26-56`;
worker `poc/deploy/cloud-run/browser-replay/worker.mjs`; tool helps captured
live 2026-12-13 (`nuclei -h`, `wapiti --help/--list-modules`, `trivy fs
--help`, `semgrep scan --help`, `retire --help`, `testssl.sh --help`,
`WhatWeb/whatweb:86-98`); inventories `OSS-INVENTORY.md`, `LAB-BINARIES.md`,
`VPS-LIMITS-AUDIT.md`. No scans were run and no runner was modified.


