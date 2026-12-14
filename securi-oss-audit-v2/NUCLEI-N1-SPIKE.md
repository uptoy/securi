# Nuclei N1 spike — modes-side completion (2026-12-13)

Spike for `LAB-PASSIVE-EXPANSION.md` §9 item 1, scoped to profile **N1**
(§4.1: `technologies/` + `misconfiguration/` manifest-filtered completion)
plus the lab runner's passive trees (`dns`/`ssl`/`javascript`, already
opt-in in `poc/tools/lab/nuclei-runner.mjs` but absent from `modes.mjs`).

Constraints honoured: loopback Juice Shop only (`http://127.0.0.1:3000`), secretscan:allow
serial runs, GET-passive templates only, no payloads/fuzzing/OAST/
javascript-code execution in any run, no edits to `modes.mjs` or any
production path, no non-loopback target. One bounded passive-tree scan
was executed (§6); all other counts come from offline YAML parsing and
nuclei `-tl` listings, which send no requests.

## Verdict

- **N1 http completion: GO (conditional).** The §4.1 GET-only manifest
  filter is feasible and engine-verified: 1,086 survivors (669 root-only
  P0 + 417 specific-path P1). Ship it as a dedicated id-only profile (§7),
  not as an additive flag on today's tag-selected run, because nuclei
  intersects `-tags` and `-id` (§5). Modes adoption needs the §4.1 step-1
  (N0) manifest for `cve`/`xss`/`sqli` first, or a second nuclei step.
- **dns/ssl/javascript as modes passive trees: NO-GO.** `javascript/` is
  138/138 code-execution or excluded-tag templates. `dns/` (31) has no
  HTTP signal for `127.0.0.1`. `ssl/` (41) measured 0 findings against secretscan:allow
  plain-HTTP Juice Shop, and the runner's `-passive` flag makes the tree
  execute zero templates at runtime (§6).

## 1. Method — the §4.1 manifest filter as implemented

Offline YAML parse of every vendored template (nuclei v3.11.1 binary;
vendored corpus under `tools/nuclei-templates/`, per-file sha1 list in
`templates-checksum.txt`; measured 2026-12-13). A template **survives**
iff all of §4.1 hold:

- exactly one `http:` request block; method GET or HEAD (from `method:`
  or the `raw:` first line; nuclei default GET when only `path:` given);
- no `payloads:`, `fuzzing:`, `attack:`, or `interactsh` key anywhere in
  the template; no top-level `code:`/`javascript:` block; no request
  body; no `stop-at-first-match` (doc or request level);
- `info.tags` disjoint from the modes exclusion set
  (`dos,fuzz,intrusive,brute-force,default-login,token-spray,oast,
  exposure,panel,ssrf,lfi,rce,file-upload` — `modes.mjs:725`).

Exclusion reasons are recorded first-match in the order above, so
`payloads` counts include templates that also use POST. Survivors are
then split by request path: **P0** = every path is the bare base URL/root;
**P1** = any specific path (known-path GET probe on the lab app).

Cross-checks against the nuclei engine itself (`nuclei -tl`, no requests,
no `-u` target): tag-selected count over both N1 dirs = **1,524** (parser:
1,524); `-id` survivor file over `misconfiguration/` = **321** (parser:
321); `-id` P0 file over both dirs = **669**; `-eid` hardening form =
**1,044** = 1,524 − 480. Parser and engine agree exactly. One file,
`technologies/wappalyzer-mapping.yml`, has no `id`/protocol (data file,
not a template); it is counted in the 1,183 total and survives nothing.

## 2. Counts per tree/dir

| Tree/dir | Total | Survivors (GET-only) | P0 root-only | P1 specific-path | Non-http protocol | Excluded |
|---|---:|---:|---:|---:|---:|---:|
| `http/technologies/` | 1,183 | 765 | 593 | 172 | 0 | 418 |
| `http/misconfiguration/` | 1,018 | 321 | 76 | 245 | 0 | 697 |
| `dns/` | 31 | 0 | — | — | 30 dns, 1 excluded-tag | 1 |
| `ssl/` | 41 | 0 | — | — | 40 ssl, 1 excluded-tag | 1 |
| `javascript/` | 138 | 0 | — | — | 0 surviving | 138 |

Top exclusion reasons — technologies: `payloads` 241,
`stop-at-first-match` 100, POST 32, `panel` tag 20, `exposure` tag 7,
multi-request-block 9. Misconfiguration: `exposure` tag 494 (already
excluded by today's `-etags`), `stop-at-first-match` 87, `intrusive` 27,
POST 20, `panel` 14, payloads 11, multi-request-block 8, plus 2
`javascript:`-block templates (§3). Of the survivors, 34 use more than
one path inside their single request block (16 + 18); tier split above
already classifies them by path.

Sensitivity: the `stop-at-first-match` clause alone removes 187
otherwise-GET templates (100 + 87). Keeping §4.1's clause is the
recommendation (multi-step flows are exactly what the tiering forbids);
relaxing it would raise survivors to 1,273 and mix tiers.

### 2.1 What changes vs today's tag-selected run

Today (`-tags misconfig,tech,cve,xss,sqli` + `-etags`, `modes.mjs:724`)
the two N1 dirs contribute 1,524 selected templates. Of those:

- **480 fail the GET-only filter** and would drop under a manifest
  regime (full id list: `nuclei-n1-tagged-fails-eid.txt`). This includes
  the 241 payloads-bearing and 32 POST technologies templates, which
  run today under the `tech` tag.
- **42 survivors are not selected today** — the true N1 completion delta
  (§3). The other 1,044 survivors are already tag-selected.

So N1-as-replacement trades −480/+42 in these dirs. N1-as-addition
(second id-only step) adds only the 42. §4.1's "coverage delta must be
reported, not hidden" applies in full.

## 3. Completion delta (42 ids) and a today's-run finding

The 42 survivor ids that today's `tech`/`misconfig` tags miss (full file
`nuclei-n1-completion42.txt`): 8 technologies ids
(`akamai-bot-manager-detect`, `apache-livy-detect`, `apache-sling-detect`,
`chromecast-detect`, `mitel-version-detect`, `sap-message-server-detect`,
`webswing-api-version-detect`, `wp-bricks-builder-theme`) and 34
misconfiguration ids (`expect-ct-misconfigured`, `chromadb-installer`,
`servicenow-title-injection`, and 31 WordPress-theme
full-path-disclosure checks tagged `fpd`/`vuln` without `misconfig`).
All 42 are single-request GET/HEAD with no payloads/OAST/code blocks.

Finding for the N0 hardening step: `cookies-without-httponly` and
`cookies-without-secure` (`http/misconfiguration/`, tagged `misconfig`)
carry `javascript:` execution blocks. They are inside today's
tag-selected set, so the current modes nuclei run executes template
JavaScript for these two. Both are in the 480-id `-eid` file. Any
manifest regime drops them; until then, today's run is not
"no-code-execution" despite the §4.1 intent.

## 4. Passive trees (dns/ssl/javascript) — per-tree verdict

- **`javascript/` (138): reject.** 95 templates are pure
  javascript-code-execution (no excluded tag — they fail only on the
  code block), 41 more carry excluded tags (`rce` 11, `default-login` 8,
  `intrusive`/`dos`/`oast`/`lfi`/`ssrf`/`fuzz`/`file-upload`/`exposure`),
  2 are http+`code:` hybrids. Zero templates satisfy "no javascript-code
  execution". The lab runner's comment calling this tree
  "http-passive-safe" (`nuclei-runner.mjs:45-48`) is wrong for this
  corpus snapshot and should be corrected by the implementing session.
- **`dns/` (31): reject for loopback modes.** 30 are dns-protocol
  templates (no HTTP GET exists to filter); 0 use custom resolvers, so
  egress risk is low, but DNS analysis of `127.0.0.1` has no signal. secretscan:allow
  1 (`dns-internal-ip-disclosure`) is exposure-tagged.
- **`ssl/` (41): reject for the http Juice Shop modes target.** 40 are
  ssl-protocol templates; they need a TLS endpoint. Measured run (§6):
  39 selected, 0 findings against `http://127.0.0.1:3000`. 1 template secretscan:allow
  (`cobalt-strike-c2`, `panel` tag) is already excluded. Revisit only
  if a loopback HTTPS target ever exists.

## 5. `-tags` × `-id` semantics (measured, shapes the spec)

Engine listings (`-tl`) over `misconfiguration/` prove selection
filters **intersect**, they do not union:

- `-tags misconfig -id <321-survivor-file>` → **286** listed
  (= survivors ∩ tag-selected), not 387 ∪ 321 = 421.
- `-t <explicit completion file> -tags misconfig` → **0** (tag filter
  applies even to explicitly named files).
- `-id <bare-file-path>` works (321/669/1,086 exact); `-id @<file>`
  matches nothing (literal id pattern). Bare path only.
- Lab runner `validateTemplateSelection` rejects a file path as an id
  token (`invalid-template-token`, `TOKEN_RE` at
  `nuclei-runner.mjs:50`); inline comma-ids pass validation
  (1,086 ids = 20,832 chars; P0 669 ids = 12,357 chars — both within
  argv limits, but a file is the auditable form §4.1 requires).

Consequence: completion cannot be added to today's single modes argv.
Either a dedicated id-only invocation, or one invocation whose `-id`
manifest covers everything the run intends to execute (needs the N0
manifest for `cve`/`xss`/`sqli` dirs, not measured here).

## 6. Measured run — one passive tree (ssl), loopback only

Serial, single execution path, target `http://127.0.0.1:3000` only secretscan:allow
(pre/post `GET /` → 200; no nuclei process running before/after besides
this run). Argv: lab-runner `buildNucleiArgs` output verbatim
(`-tags ssl -etags <modes set> -ni -passive -jsonl -o <file>
-t ssl -t ssl -c 1 -rate-limit 10 -timeout 10
-disable-update-check`, templatesDir = ssl tree), bounded at 180 s,
child peak RSS from `getrusage(RUSAGE_CHILDREN)` (macOS bytes).

- **With `-passive` (runner form): exit 1, wall 0.83 s, peak RSS
  104.6 MiB, `Scan completed … No results found` then
  `FTL: no templates provided for scan`.** `-tl` with `-passive` still
  lists 39, but at runtime passive filtering drops every ssl-protocol
  template. **The runner's `-passive` addition neutralizes non-http
  passive trees** — a defect the implementing session must fix or
  scope to http trees only. (dns templates are expected to behave the
  same; not executed, to honour one-tree/serial minimality.)
- **Without `-passive` (only change): exit 0, wall 1.10 s, peak RSS
  113.4 MiB** (118,947,840 bytes; identical repeat execution's internal
  scan time 0.72–0.77 s). `Templates loaded: 39`, clustered to 34
  requests, `No results found`, JSONL empty. As expected: TLS probes
  against a plain-HTTP port fail fast with no signal.

These peaks cover a 39-template tree. N1-load RSS for 669–1,086 http
templates was **not** measured (listing runs are not scans) and must
not be extrapolated from the ssl numbers; §8 of the design doc remains
`UNKNOWN` for N1 until a bounded N1 profile run is approved.

## 7. Argv dry-runs and exact proposed spec (no code changed)

Current modes argv (dry-run via `labToolArgs`, `SECURI_OWN_HOST` set to
the test value `example.test`; nothing executed):

```text
nuclei -u http://127.0.0.1:3000 -t tools/nuclei-templates/http -tags misconfig,tech,cve,xss,sqli -etags dos,fuzz,intrusive,brute-force,default-login,token-spray,oast,exposure,panel,ssrf,lfi,rce,file-upload -ni -duc -rl 20 -timeout 10 -jsonl -o <out> -silent -no-color -H User-Agent: site-check-poc/0.1 (lab) secretscan:allow
```

(Measured dry-run detail: 21 argv elements. Lab-runner dry-runs confirm
the manifest-file rejection and the 20,832-char inline form in §5, and
the duplicate `-t ssl -t ssl` produced by passing the ssl tree as both
`templatesDir` and `passiveTrees`.)

### 7.1 Recommended first ship — dedicated N1 profile in the lab runner

Runner changes required (spec only): (a) accept a manifest file —
validate that `manifestFile` resolves to an existing `*.txt` under the
repo `tools/` tree, every line matching the existing `TOKEN_RE`, then
emit `-id <absolute path>`; (b) accept `templatesDirs` (list) in
addition to the single `templatesDir`, emitting one `-t` per dir.
No other runner behaviour changes; the existing loopback
`evaluateGate` (§3.3) already gates launch.

Exact profile argv (P0-path set; P1-path set swaps the manifest):

```text
nuclei -u http://127.0.0.1:3000 -id <repo>/tools/nuclei-n1-p0-manifest.txt -etags dos,fuzz,intrusive,brute-force,default-login,token-spray,oast,exposure,panel,ssrf,lfi,rce,file-upload -ni -jsonl -o <out.jsonl> -t <repo>/tools/nuclei-templates/http/technologies -t <repo>/tools/nuclei-templates/http/misconfiguration -c 1 -rate-limit 20 -timeout 10 -disable-update-check -silent -no-color -H User-Agent: site-check-poc/0.1 (lab) secretscan:allow
```

No `-tags`, no `-passive` (see §6). Tier honesty: P0 here means
root-path templates only. A standalone nuclei run still sends its own
GETs (669 templates, root-clustered in practice — actual request count
unmeasured), so by §4.1's strict P0 definition ("no extra target
requests") this is P0-path/P1-volume. The approver should label it so;
on disposable loopback Juice Shop the volume is acceptable, and it
must never be described as zero-request passive. The 417-id P1-path
manifest (`nuclei-n1-p1paths-manifest.txt`) is lab-profile-only.

### 7.2 Modes adoption — staged, exact diffs for the implementing session

Stage M1 (hardening inside today's single argv; listing-verified
1,524 → 1,044 in the two N1 dirs; `cve`/`xss`/`sqli` dirs untouched):

```diff
 export const NUCLEI_EXCLUDED_TAGS = Object.freeze([...]);   // modes.mjs:725, unchanged
+// N1 spike 2026-12-13: tag-selected tech/misconfig ids failing the
+// GET-only manifest filter (payloads/POST/multi-step/javascript-block).
+export const NUCLEI_N1_EID = join(SECURI_ROOT, 'tools', 'nuclei-n1-tagged-fails-eid.txt');
 ...
     case 'nuclei':
       return [
         '-u', target, '-t', TOOLS.nucleiTemplates,
         '-tags', NUCLEI_TAGS.join(','),
         '-etags', NUCLEI_EXCLUDED_TAGS.join(','),
+        '-eid', NUCLEI_N1_EID,
         '-ni', '-duc', '-rl', '20', '-timeout', '10', '-jsonl', '-o', file, '-silent', '-no-color',
         '-H', `User-Agent: ${USER_AGENT_LAB}`,
       ];
```

Stage M2 (only after the N0 manifest exists for `cve`/`xss`/`sqli`,
with an explicit grandfather-or-drop decision for payloads-bearing
active `xss`/`sqli` ids — §5 requires active coverage unchanged):

```diff
+export const NUCLEI_MANIFEST = join(SECURI_ROOT, 'tools', 'nuclei-manifest.txt');
 ...
-        '-tags', NUCLEI_TAGS.join(','),
+        '-id', NUCLEI_MANIFEST,
```

Completion-only alternative if M1/M2 are both rejected: a second lab
step (`nuclei-n1`) with `-id <repo>/tools/nuclei-n1-completion42.txt`
and no `-tags` (listing-verified: exactly 42). This is a structural
`runDetailLab` change, larger than M1; M1 is the smaller honest step.

Passive trees: **no modes diff recommended** (§4). Separately, the
implementing session should fix the lab runner defects found here:
scope `-passive` so it cannot neutralize dns/ssl trees (§6), and
remove or explicitly warn-and-gate `javascript` in
`PASSIVE_TEMPLATE_TREES` (§4). Specs only in this spike.

### 7.3 Manifest artefacts (exact lists, this corpus snapshot)

| File (in `securi-oss-audit-v2/`) | Ids | sha256 |
|---|---:|---|
| `nuclei-n1-manifest.txt` | 1,086 | `2241dc9381f0c1deca1144a5a78257f9209c8cd96ad0acda396e59d7dba0fff0` |
| `nuclei-n1-p0-manifest.txt` | 669 | `6aadc7bc803bcc7eacc10f14b51653aa536513ce4335b23002c90019bb469583` |
| `nuclei-n1-p1paths-manifest.txt` | 417 | `86756e966c67fb441f166418f12beba26543a12ea46f8c897a92e09ff3950054` |
| `nuclei-n1-completion42.txt` | 42 | `216b194efb527565e611dd3bd36eadd7056649fd27087e72576b807b8b74b8fc` |
| `nuclei-n1-tagged-fails-eid.txt` | 480 | `c2181db18d6d4a2071b046b449716986836900374381b56621e50b45d1857d2b` |

Corpus snapshot: nuclei v3.11.1 (`nuclei -version`), vendored tree as
of 2026-12-13 (`tools/nuclei-templates/templates-checksum.txt` carries
per-file sha1s; the tree itself has no version stamp — `-duc` reports
templates version `unknown`). Regenerate-and-diff on every corpus
update (§4.1): reapply §1's rules, recompute the sha256s, and diff the
id lists before any approval carries over. The filter script used here
was a throwaway under `/tmp`; the implementing session should commit
the filter beside the manifests so regeneration is reproducible.

## 8. Risks and next steps

- Coverage delta is real and must be reported at implementation:
  M1 drops 480 currently-running ids in the N1 dirs (payloads/POST/
  multi-step/JS-block); M2's delta depends on the unmeasured N0/N2
  manifests. Finding counts on Juice Shop will move; that is the
  hardening working, not a regression to hide.
- Request volume: 1,086 templates at modes rate 20/s is ≥54 s of pure
  send time unclustered (clustering reduces it; ssl run clustered
  39→34). Well inside the existing 30 min modes cap. RSS for the full
  N1 load remains unmeasured (§6) — measure on the first bounded
  profile run before any default is considered.
- WP-theme `fpd` completion ids (31 of the 42) will mostly miss on
  Juice Shop (SPA fallback returns index; path checks need body
  confirmation per §7 of the design doc). Expect low yield; the value
  is explicitness, not new Juice findings.
- Do not ship M2, N3, or any passive-tree modes addition from this
  spike. Next owned steps: commit filter + manifests under `tools/`,
  land runner manifest/`templatesDirs` support with fake-exec tests,
  run one bounded P0 profile scan on loopback Juice Shop measuring
  RSS/requests/findings delta, then decide M1.

*Spike artefacts (throwaway, under `/tmp/n1-spike/`): argv dry-run
transcript, ssl run logs/JSONL (empty), per-dir classification JSON.
Durable outputs are the five manifest files in §7.3 and this report.
No production file was modified; `modes.mjs` diffs above are spec.*




