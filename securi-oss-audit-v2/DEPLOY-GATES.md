# DEPLOY-GATES — approval procedures for every blocked item (docs only)

- Status: procedure document only. Writing this file approves nothing and
  changes nothing. Each gate below needs its own explicit user decision
  before the parent session acts.
- Evidence basis: this tree only (`RESUME.md`, `REMAINING-2026-12-13.md`,
  `REPORT_DESIGN.md`, `.gitignore`, `tools/fetch-vendored.sh`, `poc/README.md`,
  and audit docs in this directory). Anything the tree does not establish is
  marked `UNKNOWN` and must be confirmed before that gate is exercised.
- Standing rules that apply to every gate (do not restate per gate):
  no unauthorised capacity increase, secret change, or external transmission
  (`25-DEPLOYMENT-COMPLETION.md:16`; `00-GOAL.md:9`); VPS work is serial under
  the shared diagnostic lock; approval of one gate never implies approval of
  another (each gate names its own scope).
- How to approve: reply with the exact approval line given in the gate
  (copy-paste is fine), filling every `〈…〉` choice first. Silence, or
  approving a neighbouring gate, is not approval.

---

## (a) `git init` + private GitHub repo + first push — vendor-vs-submodule decision

**Status today (verified):** there is no root `.git` (`git -C /Users/m1/Desktop/securi status` fails with "not a git repository"). Eight nested checkouts carry their own `.git` with public origins: `http-observatory/` (mozilla/http-observatory), `retire.js/` (RetireJS/retire.js), `web-check/` (Lissy93/web-check), `WhatWeb/` (urbanadventurer/WhatWeb), `tools/nikto/` (sullo/nikto), `tools/testssl.sh/` (drwetter/testssl.sh), `tools/juice-shop/` (juice-shop/juice-shop), `tools/nuclei-templates/` (projectdiscovery/nuclei-templates). `tools/httpobs/` has no `.git`. `.gitignore` already exists at the root and states the open question verbatim: "decide submodule-vs-vendor before the first commit" (`.gitignore:5`), and its `dist/`, `build/`, `*.key` rules "rely on nested-repo/submodule assumption (git does not descend into embedded .git dirs)" (`.gitignore:6`). `tools/fetch-vendored.sh` already implements repopulation for four pinned tools (nuclei-templates `b26700f`, juice-shop `9fdb1f8`, testssl.sh `f14f661`, nikto `312645d`); the other nested checkouts are not covered by that script. `WAVE1-DELTA.md:22` records this gate as undecided; `REMAINING-2026-12-13.md` (approval queue) records root `git init`, first commit and push as not yet done.

**Exact user action needed (in order):**

1. Choose the disposition for the eight nested checkouts, one of:
   - `vendor`: delete each nested `.git`, track the files as ordinary source in the new root repo (simplest history; repo carries full upstream copies; updates are manual diffs).
   - `submodule`: keep each nested `.git` and register Git submodules at the currently checked-out commits (small root repo; clones need `git submodule update --init`; pins stay explicit).
   - `exclude + fetch`: keep checkouts untracked (git-ignored), extend `tools/fetch-vendored.sh` to clone and pin all eight at known commits (smallest repo; a fresh clone has no tool bodies until the script runs; offline rebuild impossible until fetched).
   A mixed choice per checkout is allowed; name it per directory if mixed.
2. Confirm the GitHub destination: account/org `〈UNKNOWN — not in tree〉`, repository name `〈UNKNOWN〉`, visibility must be **private**, default branch name `〈UNKNOWN — suggest main〉`.
3. Either create the empty private repo yourself and give the parent its SSH/HTTPS URL, or explicitly authorise the parent to create it with `gh repo create --private` under your signed-in account. `UNKNOWN`: whether `gh` is authenticated on this host — confirm before choosing the second option.
4. Reply: `Approve (a): disposition = 〈vendor|submodule|exclude+fetch, per-dir if mixed〉, repo = 〈URL or "parent creates private"〉, first push of 〈branch〉 approved.`

**Risk:** pushing before the disposition is settled bakes embedded-repo errors into the first commit (git silently records nested checkouts as gitlinks or drops them, depending on flags) and is painful to rewrite. Pushing secrets is the second risk: `.gitignore` already excludes `.env*`, `*.pem`/`*.key`, `results/`, `poc/out/`, venvs and caches, but a first `git add -A` must still be reviewed by file list before commit — the test key in gate (c) sits under the ignored `poc/out/`, so it would not be committed, but verify, do not assume. A private repo that later turns public would expose all tracked source including vendored GPL copies (see gate (e) for what that implies).

**Reversibility:** `git init` alone is trivially reversible (delete `.git/`). Once pushed to a private remote, history rewrite is possible but every clone must re-fetch; once any clone is shared, treat history as permanent. Changing vendor↔submodule later requires a history-rewriting migration — decide now.

**What the parent will do after approval:** (1) apply the chosen disposition (remove nested `.git` dirs for vendor, `git submodule add` at pinned commits for submodule, extend `.gitignore` + `fetch-vendored.sh` for exclude+fetch); (2) `git init`, stage by explicit path list, print the staged file list for a secrets/embedded-repo check (`git status`, scan for `*.key`, `*.pem`, `.env` outside the `.gitignore` exceptions); (3) first commit with a preservation message; (4) add `origin`, push the approved branch only; (5) verify with a fresh-clone test in a temp dir (submodule/fetch path must repopulate the pinned tools) and report the commit hash and remote URL. The parent will not push any other branch (11 unmerged local branches of the parent theme are out of scope here).

**Unknowns:** GitHub account/org and repo name; `gh` auth state; whether `tools/httpobs/` (no `.git`, no origin) should be vendored, excluded, or deleted — it needs an explicit line in the disposition; whether `.gitignore`'s current exceptions (fixture `.pem` files in vendored checkouts) are still wanted verbatim.

---

## (b) Production deploy of the current tree to the Sakura VPS

**Status today (verified):** canonical production is the Sakura VPS at `https://securi.aigent-works.com/` behind Caddy + Basic auth; the app listens on loopback only (`127.0.0.1:18789`) inside container `securi-works-candidate` (512m memory + 512m memory-swap, 1 CPU, 128 PIDs; `VPS-RESOURCES.md` §1.2). Latest recorded production image is `securi-portfolio:sakura-display-crawl4`, `sha256:fd6fae77c2ea10c8fcb0841d39589c87304d07298314d3f3611d5c944499569b` (`RESUME.md:354`, `:356`; switched in 2026-12-13). The previous production image `securi-portfolio:sakura-display-crawl3`, `sha256:220c20199662adaf707c83a0dd5b369b0a5c80789de0a3273514d006897b526f` (`RESUME.md:330`), is now the rollback image, preserved stopped as `securi-crawl3-rollback-20261213` (`RESUME.md:356`). The local Phase 2 wiring (asset fetch into diagnosis) is connected in the tree; the crawl4 contents listed in `RESUME.md:354` are reflected in production, the remainder is **not** reflected in production — recorded `BLOCKED-APPROVAL` (`REMAINING-2026-12-13.md` §B; `REMAINING-DELTA.md` tail). The retired Cloud Run `portfolio` service was deleted 2026-12-13; do not deploy there (see gate (h)). Recorded deploy order for every past switch: preserve current image → verify candidate → obtain approval → switch production → confirm canonical URL → confirm rollback (`25-DEPLOYMENT-COMPLETION.md:16`; `VPS-RESOURCES.md` §6). Gate mapping (`VPS-RESOURCES.md` §6): G0 identity/read-only → G1 offline synthetic → G2 approved-target live → **G3 production change** → G4 image build/pull → G5 reboot test → G6 active/expanded inspection (not approved; ZAP/Nuclei/Wapiti/nikto/WPScan/trivy-on-public-form stay out).

**Exact user action needed:**

1. Approve the exact change as one of: image switch to a named candidate digest, container cap resize, or unit change — G3 requires "explicit approval of the exact change" plus a recorded rollback image/container and no activity in the last 10 minutes of logs (`VPS-RESOURCES.md` G3; `RESUME.md:321`).
2. If the candidate does not exist yet, separately approve its build (G4): building locally on M1 as linux/amd64 (`25-DEPLOYMENT-COMPLETION.md:16`) vs building on the VPS. `UNKNOWN`: build peak memory/disk and whether VPS-side builds are acceptable at all (`VPS-RESOURCES.md` §3 item 9) — the parent must measure/report before you approve a VPS-side build. Any new image pull beyond the recorded Trivy-DB precedent also needs G4 approval naming digest or build inputs.
3. Reply: `Approve (b): deploy 〈candidate digest or "build from current tree on M1, then deploy"〉 to securi.aigent-works.com, rollback = 〈current image/container name〉, window 〈date/time〉 approved.` scheduling matters because container replacement discards in-memory results (30-minute retention; `RESUME.md:245`): pick a quiet window.

**Risk:** a bad candidate breaks the only public entry point (anonymous 401 is the healthy state; anything else means exposure or outage — G0 stop conditions). Rollback containers retained stopped are the safety net, but they consume disk: free space after build + retained rollbacks must stay ≥10 GiB and ≥20% (`VPS-RESOURCES.md` §5). Thin-layer candidates over a prior production image (`RESUME.md:319`) mean a candidate cannot be judged by base-image size alone.

**Reversibility:** high if the rollback container/image is preserved stopped before the switch (the recorded pattern: `securi-*-rollback` containers kept alongside). Rollback = rename/restore the old container and restart `securi-public` + Caddy, then re-confirm anonymous 401 + an authenticated diagnosis with consistent Web/HTML/PDF (recorded procedure, `poc/README.md` operations section). In-memory results of in-flight diagnoses are lost on any switch, rollback included — that part is not reversible.

**What the parent will do after approval, in order:** (0) G0: pinned SSH host-key match (`SHA256:nzfmwxw9r38vMDWkYphYuqmoyVwsWnLYRhpBVwZ312E` per `REMAINING-2026-12-13.md` §A — confirm this fingerprint is the one you pinned; `UNKNOWN` until you confirm), read-only inventory, confirm anonymous 401 and loopback-only listener; stop on any mismatch. (1) Preserve: record current image digest, keep current container as stopped rollback. (2) Build/verify candidate: linux/amd64 build on M1 (or approved VPS build), offline synthetic runs in fresh network-disabled containers under the shared lock (G1), cap-ladder only on throwaway containers. (3) G2 live evidence: sequential simple then detailed diagnoses of `aigent-ace.com` (≥3 runs each) meeting §5 criteria before any cap change; an image-only switch at unchanged caps still needs the authenticated Web/HTML/PDF consistency check. (4) G3 switch in the approved window after 10 quiet minutes: replace container, confirm anonymous 401, authenticated diagnosis, HTML/PDF agreement, different-Origin 403, unregistered-domain handling unchanged. (5) Confirm rollback container exists stopped; record digests, peaks, and evidence paths in `RESUME.md` style. Reboot/startup-order proof (G5) is a separate approval — not bundled into (b).

**Unknowns:** exact candidate digest/build inputs until built; VPS build peak (G4); live compose/Caddyfile and live systemd unit values vs in-tree copies (`VPS-RESOURCES.md` §1.1 — live `MemoryMax` etc. are `UNKNOWN` until G0 `systemctl show`); host vCPU count and total disk/RAM bytes.

---

## (c) Test-key deletion: `poc/out/_a7/osslcheck/`

**Status today (verified):** the directory still exists on disk containing `key.pem` (570 B), `cert.pem` (806 B) and `err.txt` (98 B), created 2026-12-12. Tree records describe it identically: an unreferenced leftover of manual A7 OpenSSL checking; tests create keys in temp dirs and delete them, so nothing depends on this copy (`RESUME.md:155`, `RESUME.md:176`; `REMAINING-2026-12-13.md` §D; `WAVE1-DELTA.md` item 6). A previous automated deletion was refused by the permission judgement, so recorded procedure is that a human runs the removal. The path is under `poc/out/`, which root `.gitignore` excludes (`poc/out/`), so gate (a) would not commit it — but it remains a private key on disk until deleted.

**Exact user action needed:** run it yourself in Terminal (the parent will not re-attempt automated deletion of a key path):

```sh
rm -r /Users/m1/Desktop/securi/poc/out/_a7/osslcheck
```

Then reply: `Done (c): poc/out/_a7/osslcheck removed.` (Or, if you want the parent to do it: `Approve (c): parent may rm -r poc/out/_a7/osslcheck only.` — expect the permission judgement may refuse again; the manual command is the reliable path.)

**Risk:** negligible functional risk (unreferenced test material). Residual risk is only "delete the wrong thing" — the exact path above is three small files; do not widen the command to `_a7/` (it holds bench scripts and run logs) or to `poc/out/` generally.

**Reversibility:** contents are regenerable test material (a throwaway key/cert pair), so loss is acceptable; the exact bytes are not backed up anywhere — if you want them kept, copy them elsewhere first and say so. Deletion itself cannot be undone without regeneration.

**What the parent will do after your confirmation:** verify the path is absent, grep the tree for any reference to `osslcheck` to confirm nothing broke, run the related test subset that previously used temp-dir keys, and record the deletion in the remaining-tasks list. No other file under `_a7/` will be touched.

**Unknowns:** whether any external note/runbook references these exact files (tree grep says unreferenced; unrecorded personal notes are `UNKNOWN`).

---

## (d) Basic-auth strengthening (current password is guessable)

**Status today (verified):** production entry is Caddy + HTTP Basic auth (`poc/README.md:241` operations section; `RESUME.md:246`: "現行のBasic認証パスワードは推測されやすい。今回変更していない" — current password is easily guessed and was deliberately left unchanged). Recorded change procedure (`poc/README.md:243`): generate a unique long random value in a password manager; create per-invitee scrypt hashes on a protected operation terminal; verify on a candidate that the new credentials succeed and the old are rejected; only then switch production. Credentials must never be pasted into chat, repo, or work logs. SSH on the host is already key-only with password/root login disabled (`RESUME.md` production acceptance record) — this gate is only about the web Basic auth.

**Exact user action needed:**

1. Decide scope: (i) rotate the single shared password to a long random value, or (ii) move to per-invitee credentials (per-invitee scrypt hashes are the recorded end state). Per-invitee is more work but lets you revoke one person without rotating everyone.
2. Generate the new secret(s) yourself in your password manager. Never send the parent the password or its hash through chat.
3. Approve the switch window and the invitee list `〈names/count — UNKNOWN in tree〉`: `Approve (d): scope = 〈rotate|per-invitee〉, invitees = 〈count/names〉, window = 〈…〉. I will provision secrets via 〈method you choose〉; parent performs hash install + candidate verification + production switch.`

**Risk:** locking out legitimate invitees if hashes/account list are wrong; a failed switch leaves production either unreachable (availability loss) or still on the weak password (no worse than today). Rollback needs the old hash kept available-but-unused until verification passes — handle it so the old secret is not still circulating after cutover.

**Reversibility:** fully reversible before cutover (candidate-only change). After cutover, reverting means reinstalling the old hash — possible only while you retain it; recommended practice is to destroy the old secret once the new one is verified, making reversal a deliberate re-issue, not a fallback.

**What the parent will do after approval:** (1) prepare candidate config with the new scrypt hashes you provision (parent never sees plaintext); (2) on the candidate, confirm new credentials succeed on `/`, `/results/:id`, HTML and PDF, and old credentials and anonymous requests get 401; (3) switch production in the approved window using the gate-(b) G3 discipline (rollback container preserved, 10 quiet minutes); (4) re-confirm anonymous 401 + authenticated diagnosis + Web/HTML/PDF consistency on `https://securi.aigent-works.com/`; (5) confirm with you that every invitee has the new secret stored, then retire the old hash. Secret values will not be printed in logs or chat at any step.

**Unknowns:** current invitee list and how the existing hash is stored on the VPS (live Caddy config is `UNKNOWN`, `VPS-RESOURCES.md` §1.1); whether per-invitee accounts already exist in some form; your provisioning method (file upload vs interactive terminal) — pick one in the approval line.

---

## (e) `LICENSE-CISA-KEV.txt` adoption + root LICENSE decision

**Status today (verified):** `LICENSE-CISA-KEV.txt` exists nowhere in the workspace (`KEV-EOL.md:4`, `:38`; `LICENSE-AUDIT.md` row D1). It is nonetheless a required build input: `poc/bin/stage-engine.mjs:13-14`, `poc/deploy/cloud-run/Dockerfile.basic:19` (`feeds` stage), and `Dockerfile.engine:30` all require the file beside `kev-projection.json` (`KEV-EOL.md` §1). The KEV data claim is CC0 1.0 per `poc/data/kev/SOURCE.json:13-16`, checked 2026-12-13 against the official `cisagov/kev-data` mirror LICENSE, mirror JSON byte-identical, no CISA logo/DHS seal, no implied endorsement (`KEV-EOL.md` §4). CC0 imposes no attribution duty, so this is a packaging blocker, not a licence breach — but `feeds`/`engine` images cannot be built until the text is vendored. The root also has **no LICENSE** at all: no `LICENSE`/`COPYING`/`NOTICE` at `/Users/m1/Desktop/securi/` or in `poc/`; `poc/package.json` is `"private": true` with no `license` field, so rights in Securi's own code are unstated (all-rights-reserved by default) (`KEV-EOL.md` §4). Related staging gaps ride along: staged `LICENSE-Retire.md`/`NOTICE-Retire.md` copies do not exist yet, and no runtime projections (`retire-`/`kev-`/`eol-projection.json`) exist anywhere (`KEV-EOL.md` §2).

**Exact user action needed — two decisions:**

1. KEV text: approve vendoring the actual CC0 LICENSE text from `https://github.com/cisagov/kev-data/blob/develop/LICENSE` as `poc/data/kev/LICENSE-CISA-KEV.txt`, copied into every staging dir as `LICENSE-CISA-KEV.txt` (the exact source URL is recorded in `KEV-EOL.md` §3/§4). Alternative: keep KEV projection out of all images (runtime shows KEV unconfirmed) and skip vendoring. `Approve (e1): vendor CC0 text | keep KEV unconfirmed.`
2. Root LICENSE: choose the licence for Securi's own code — `〈e.g. MIT / Apache-2.0 / proprietary-keep-private / other — UNKNOWN, your decision〉` — noting the tree already bundles/distributes-adjacent components under GPL-2.0-only (testssl.sh), GPL-3.0-only code + restricted DBs (Nikto), MPL-2.0 (HTTP Observatory), Apache-2.0 (Retire.js, Trivy, ZAP), MIT (several), each keeping its own terms (`LICENSE-AUDIT.md` ledger). A permissive root licence does not change those components' terms, but publishing the repo (gate (a) public, if ever) with `private:true` and no LICENSE grants nothing. `Approve (e2): root LICENSE = 〈choice〉, copyright holder = 〈name — UNKNOWN〉.`

**Risk:** vendoring the wrong text (e.g. a summary instead of the actual CC0 legal text) fails the build's `test -s` inputs no worse than today, but misleads readers; fetching from an unofficial mirror risks a subtly altered licence file — use only the recorded official URL and archive retrieval date/hash. Root-LICENSE risk is legal, not technical: choosing a permissive licence is irrevocable for copies already distributed, and copyleft components (if ever bundled into an image) impose source duties a private repo alone does not settle. This gate is not legal advice; for a commercial launch, counsel review is `UNKNOWN`/recommended but not recorded as done.

**Reversibility:** vendoring `LICENSE-CISA-KEV.txt` is trivially reversible (delete the file) until images ship with it. Root LICENSE choice is reversible only before any external distribution; after distribution, prior terms survive for recipients.

**What the parent will do after approval:** (1) fetch/archive the CC0 text to `poc/data/kev/LICENSE-CISA-KEV.txt` and record provenance (URL, date, SHA-256) in `SOURCE.json` style; (2) regenerate the flat staging set per `KEV-EOL.md` §3 (projections, Retire LICENSE/NOTICE copies, demo reports), run `verify-release-feeds.mjs` + `stage-engine.mjs` so `feeds`/`engine` builds become possible; (3) add the chosen root `LICENSE` (+ `license` field in `poc/package.json` if you approve dropping `private`) covering only Securi's own code, leaving component licences untouched; (4) fix the stale "KEV/EOL terms unconfirmed" claims in root `README.md`, `poc/DESIGN.md`, `poc/README.md` (`KEV-EOL.md` §4). No image build/deploy is authorised by this gate alone — that remains gate (b)/G4.

**Unknowns:** copyright holder name for the root licence; whether KEV-derived display stays internal-only (current PoC policy choice, not a CC0 requirement — `LICENSE-AUDIT.md` D1) or becomes customer-facing; EOL API-applicability record conflict (A4 vs S2/SOURCE) still to reconcile (`LICENSE-AUDIT.md` D10); freshness: all three feeds expire late Jan 2027 under the 45-day rule (`KEV-EOL.md` §2) — renewal cadence is manual-only today.

---

## (f) `REPORT_DESIGN.md` approval — grades, thresholds, wording

**Status today (verified):** `/Users/m1/Desktop/securi/REPORT_DESIGN.md` is a draft whose header forbids implementation before approval ("承認前の実装はしない"; "このメモはコードではない"). Decided by your earlier instruction and already fixed in the draft: overall grade S–D, per-item grades where S = meets recommended level, A = no sign of problem but below recommended, B = minor caution, C = needs review, D = "possible match, human confirmation needed" (explicitly *not* an assertion of vulnerability), 未確認 = obtainable-in-principle but not obtained (no grade), 参考 = reference-only, excluded from overall grade (`REPORT_DESIGN.md` §§1–2). Three-level rule: item grade by rule → field grade = lowest item grade → overall grade = lowest field grade, with an A-grade ceiling if any item is 未確認 and S only when every field is S with no 未確認 (§4). Per-item display is a radar chart (max 12 axes, S outside / D inside, 未確認 drawn as missing, never 0 points) backed by an item table; numeric 0–100 scores are prohibited (§5). Mandatory disclaimer next to the grade ("今回確認した範囲の設定評価であり、安全性を保証するものではない"), restricted wording (only 注意/要確認/未確認; never "脆弱性がある/危険/攻撃されやすい"), per-item source + fetch time, grades by program rules (AI only for explanatory prose) (§6). Recorded as `BLOCKED-APPROVAL` in `REMAINING-2026-12-13.md` §D and `WAVE1-DELTA.md` item 1: display enablement is gated on this decision.

**Exact user action needed — approve or amend each open row (`REPORT_DESIGN.md` §7):**

1. Prospect-facing use: grades give a false sense of safety. Approve grades in materials shown to prospects (`見込み先に出す資料にも等級を使う` — currently 未確定・要別途承認), or restrict grades to internal/client reports only.
2. Thresholds: the per-item thresholds (SPF/DMARC/DKIM, cert expiry 60/30 days, HSTS 1yr/6mo, CSP rules, Cookie rules, software-version grades — §3) are your proprietary draft. Approve as-is, or direct changes (external-standard adoption requires checking that standard's usage terms first — §7 note; NVD/endoflife.date/CISA-KEV terms caveats are listed in §8 and partly superseded by gate (e), still to reconcile).
3. Provisional cross-check decisions (§9, adopted under a blanket "all承認", explicitly reviewable): CSP with only `style-src unsafe-inline` = A (script/default unsafe = B); SRI = reference-only, ungraded (dynamic third-party scripts usually cannot carry SRI). Confirm, amend, or revert each.
4. Wording of "確認できなかったこと" (what could not be confirmed) — §8 leaves the exact phrasing until real results are reviewed. Approve the §6 restricted-wording set as the ceiling, or add approved phrases.
5. Reply per row, e.g.: `Approve (f): prospect-facing grades = 〈yes|no〉, thresholds §3 = 〈as-is|amendments: …〉, §9 CSP-A = 〈confirm|revert〉, §9 SRI-reference = 〈confirm|revert〉, wording ceiling §6 = 〈accept|additions: …〉. Implementation of REPORT_DESIGN approved.`

**Risk:** approving thresholds as-is freezes a proprietary grading scheme into client-facing reports; grades that read as safety guarantees create liability and mislead prospects (the draft's own warning, §7). Reverting §9 items changes current CSP/SRI presentation. Delaying approval blocks only the new grade/radar display — the running production scoring (current A/90-point style in `RESUME.md` records) is unaffected until you switch it.

**Reversibility:** display rules are software-configurable and reversible (revert to prior scoring/display) as long as previously issued reports are not retroactively regraded — treat issued reports as fixed records. Threshold changes after client exposure need a communicated correction, not a silent rewrite.

**What the parent will do after approval:** (1) record the decision by updating `REPORT_DESIGN.md` status from draft to approved with date and any amendments (threshold table edits applied verbatim, no silent additions); (2) implement grades + radar + mandatory disclaimer + restricted wording behind the display path, keeping the item table as the precise record; (3) verify against the recorded cross-check fixtures (`securi/results/2026-12-12/http-observatory-aigent-ace.json`, `retire-aigent-ace.json` per §9) and Web/HTML/PDF agreement on `aigent-ace.com`; (4) deploy only via gate (b) (G1→G2→G3) — approval of (f) alone deploys nothing. If you approve only some rows, the parent implements only those rows and leaves the rest explicitly unimplemented.

**Unknowns:** whether an external grading standard must be licence-checked before reuse (§3 thresholds are proprietary today); NVD full-text terms and CISA-KEV-as-government-work status (§8, partially resolved by gate (e)); ARM64 behaviour of each OSS beyond the few confirmed (§8) — affects where grading evidence can be produced, not the grade rules themselves.

---

## (g) Competitor submission for parity (Mediowl / coremeo-check) — only if pursued

**Status today (verified):** parity is **not measured and no competitor submission has been performed or approved** (`PARITY-PROTOCOL.md:3-4`, `:19-22`; `BENCHMARK.md` §6 item 10: "not measured. No external service was contacted"). Competitors: Mediowl `https://diagnosis.mediowl.co.jp/`, coremeo-check `https://mintspark.co.jp/security-check/` (operator mintspark) (`PARITY-PROTOCOL.md:37-38`; `21-COMPETITOR-BENCHMARK.md`). Only spec-reading is allowed today. The sole parity-proving track is Track P (public passive parity): competitor services diagnose public Internet URLs from their own networks, so loopback bench targets (Juice Shop etc.) can never be submitted to them (`PARITY-PROTOCOL.md` §§2–4) — Track P needs approved public bench sites that **do not exist yet**. Track L (lab active capability) is Securi-only and must never be presented as competitor parity. Targets in `21-COMPETITOR-BENCHMARK.md`: Precision 95%, Recall ≥90% on applicable categories, 100% evidence attachment on major findings (pre-registered, not to be lowered silently — `PARITY-PROTOCOL.md` §7.6/§9).

**Exact user action needed (PARITY-PROTOCOL Gate G0 — three separate approvals, none implied by another):**

1. Per-service submission approval naming the exact bench URL(s) and data classes sent (URL, fetching IPs/timing, any UI-required fields such as email): Mediowl and coremeo-check **separately** — approving one does not approve the other (`PARITY-PROTOCOL.md` §8 G0; `21-COMPETITOR-BENCHMARK.md`: external submission requires approval first; `00-GOAL.md` prohibits unapproved external sending).
2. Terms/privacy check outcome for benchmark submissions on each service (automated queries against operator-owned bench sites; URL/report retention), recorded like the OSS licence ledger.
3. Public bench hosting approval (domains, certificates, DNS for the Track P sites) as its own item, separate from submission approval.
4. Reply per service, e.g.: `Approve (g): Mediowl submission of 〈URL(s)〉 approved, terms check = 〈done|parent to record〉, bench hosting = 〈domain/approved|deferred〉. coremeo-check = 〈same fields|not approved〉.`

**Risk:** submitting without approval breaches your own recorded rule and possibly the competitor's terms; automated benchmarking may violate terms or trigger rate limits/account action (`UNKNOWN` per service until the G0 terms check is done). A parity claim published from anything less than the frozen protocol (same URL/window/ground truth/scorer) would be unscoped marketing — the protocol explicitly bans unscoped words like "equivalent" without track/scope (§9). Conversely, merely reading published specs (today's allowed work) carries no submission risk.

**Reversibility:** a submission cannot be unsent (the competitor retains URL/report per its terms — retention period `UNKNOWN` until checked). Approvals themselves are revocable before any submission occurs; after runs, published parity verdicts can only be corrected, not erased.

**What the parent will do after G0 approval:** (1) re-confirm each competitor's published specification and record terms findings; (2) freeze the run sheet before seeing competitor reports: ground truth, `vulnType`↔competitor-category mappings, scope sheet, thresholds + parity margin, tool/version/DB pins, all hashed (Step 1); (3) Securi runs on the identical public URL in the same window, retaining raw + normalised outputs (Step 2); (4) competitor runs — identical URL string, once per repeat, no steering input, failures retained as results, never retried into success (Step 3); (5) blind scoring with one scorer version on frozen ground truth, verdicts per dimension (Track P passive only) with the §9 evidence standard. Lab/Track L work proceeds only under its own separate gates and is never reported as parity.

**Unknowns:** competitor terms on automated/benchmark submissions, account-or-email requirements, retention of submitted URLs, unpublished check lists/categories/severity scales (protocol blocker B9); public bench hosting is unapproved and unbuilt (blocker: no Track P sites exist); DB freshness for advisory-surface dimensions (B11).

---

## (h) Cloud Run Artifact Registry deletion (legacy `portfolio` repo, ~664 MB)

**Status today (verified):** legacy cleanup is mostly done and must not be conflated with current production (Sakura VPS, gate (b)). Deleted 2026-12-13 after approval: the asia-northeast1 `portfolio` Cloud Run service, and subsequently all 8 auxiliary `portfolio-*` services (`portfolio-browser-runtime`, `portfolio-crypto-fixture`, `portfolio-retire-archive`, `portfolio-sandbox-canary`, `portfolio-tls-protocol-fixture`, `portfolio-trivy-advisories`, `portfolio-trivy-config`, `portfolio-trivy-sbom`) — disappearance confirmed in the service list, canonical VPS URL still 401 after deletion (`RESUME.md` "旧Cloud Runの停止" section). Remaining: Artifact Registry repository `portfolio` still holds ~664 MB across 8 packages / 74 image versions; scheduler jobs `portfolio-morning-resume` + `portfolio-midnight-stop` are PAUSED; project billing was configured at last check; **actual billed amount is unconfirmed** (no standard billing export found in the readable BigQuery dataset; other-project export `UNKNOWN`) (`RESUME.md:252-254` tail section; `REMAINING-2026-12-13.md` §G).

**Exact user action needed:** judge the registry's fate explicitly — keep (archival) or delete — and separately judge the paused jobs/budget settings:

`Approve (h): delete Artifact Registry portfolio repo (8 packages/74 versions, ~664 MB) = 〈yes|no, keep as archive〉; paused scheduler jobs = 〈delete|keep paused〉; budget/spend-cap settings = 〈delete|keep〉. Actual-charge check = 〈parent to attempt via billing export you identify|skip〉.`

Do not approve by "clean up leftovers" generally — name the registry repository deletion itself.

**Risk:** deleting the registry destroys the last copies of 74 already-deployed images (including rollback candidates of the retired Cloud Run era). If any undiscovered service/job/project still references those digests, it breaks on next run — mitigated by the recorded post-deletion inventory showing Cloud Run Jobs = 0 and all 8 auxiliary services gone, but run status of paused jobs is `UNKNOWN` beyond PAUSED. Keeping the registry risks continued storage billing (amount `UNKNOWN`). Deleting paused jobs/budget settings removes the spend guardrails — harmless if nothing runs, regrettable if something is redeployed later.

**Reversibility:** registry deletion is **irreversible** (images cannot be recovered except by rebuilding the same digests from source — and gate (e) notes `feeds`/`engine` images currently cannot even be rebuilt from the repo as-is). Keeping/pausing is reversible any time. This asymmetry argues for deciding only after the keep-vs-delete judgement above, not by default.

**What the parent will do after approval:** (1) pre-delete read-only inventory: list packages/versions/digests, re-confirm no Cloud Run service/job references the repo, confirm canonical VPS URL still 401; (2) export/record the inventory (names, digests, sizes) before deletion so the loss is documented; (3) delete the approved items only (registry repo and/or paused jobs/budget entries as named); (4) verify absence via API reads and re-confirm `https://securi.aigent-works.com/` anonymous 401 from the VPS IP; (5) report what was deleted, and state plainly that actual billed amount remains unconfirmed unless your identified billing export resolves it. No Sakura VPS resource is touched by this gate.

**Unknowns:** actual charges to date and whether storage billing is ongoing (`UNKNOWN` — see above); whether any other GCP project/service references this registry (only same-project inventory was read); retention/legal need for the 74 historical images.

---

## Approval checklist (summary — reply per line)

| Gate | Your reply must name | Parent acts only within |
|---|---|---|
| (a) git/GitHub | disposition per nested checkout, private repo URL or "parent creates", branch | init + first commit + first push of that branch |
| (b) production deploy | exact candidate digest or build instruction, rollback, window | G0→G3 sequence on `securi.aigent-works.com` |
| (c) test-key deletion | manual `rm -r` done, or "parent may rm … only" | verify absence + reference grep + test subset |
| (d) Basic-auth | scope, invitees, window, provisioning method (never the secret) | candidate verify → production switch → retire old hash |
| (e) licences | (e1) vendor CC0 text or keep KEV unconfirmed; (e2) root licence + holder | vendor text, regenerate staging, add root LICENSE, fix stale docs |
| (f) REPORT_DESIGN | prospect-facing grades, thresholds, §9 items, wording ceiling | implement approved rows only; deploy via (b) |
| (g) competitor parity | per-service submission OK, terms check, bench hosting | frozen run sheet → Track P runs → blind scoring |
| (h) Artifact Registry | delete/keep registry, jobs, budget settings; billing check yes/no | inventory → delete named items → verify VPS 401 |

`UNKNOWN`s flagged in each gate must be resolved inside that gate's approval
(or by a read-only parent measurement the gate allows) before the parent
exercises it. Approving a gate never waives another gate's `UNKNOWN`s.

---

## Refresh — 2026-12-13 (evidence update only; approves nothing)

This section rechecks each gate's factual claims against the current local
tree and local Docker images. It changes no approval line above, exercises
no gate, and deploys nothing. The VPS was not contacted for this refresh,
so production-side values still rest on the records cited in gate (b).

**Local candidate images (verified present):**

- `securi-poc-basic:rebuild2-20261213-amd64` — `sha256:00abf73b6b755e077c77f2e30871be7927365ea416ad5c0513b7e7ee5e7430b7`.
- `securi-engine:staged2-20261213-amd64` — `sha256:e416f171ac37fab7864fa69ca621a5d4fb3e62b61a691be41afa6338ed9a6c41`.
- `securi-web-check:bindfix-20261213` — `sha256:c7cde446f1f016916adb430b7a922f4758df93313f8a430814be9483db428630`.
- Two newer local builds also exist at check time: `securi-poc-basic:rebuild4-20261213-amd64`
  (`sha256:b79c4102b18bd3401f9571cf8d8093133606769a9f6f2ef33c416afbcacdc197`) and
  `securi-engine:staged3-20261213-amd64` (`sha256:29b7ae81a5716608798c12b6b78e0489f1e22a27f1c8edd4c7a388a41c14c4b5`).
  The handover note described rebuild4/staged3 as in flight; both were
  already built locally when checked. Presence locally is not deployment:
  none of these images is recorded as the production image, which remains
  `securi-portfolio:sakura-display-crawl3` per gate (b) at check time.
  Correction (2026-12-13 switch): production is now
  `securi-portfolio:sakura-display-crawl4`
  (`sha256:fd6fae77c2ea10c8fcb0841d39589c87304d07298314d3f3611d5c944499569b`,
  `RESUME.md:354`, `:356`); crawl3
  (`sha256:220c20199662adaf707c83a0dd5b369b0a5c80789de0a3273514d006897b526f`)
  is preserved as rollback `securi-crawl3-rollback-20261213`. The only running
  container seen locally is the Juice Shop lab (`securi-juice-lab`), which
  is not production.

**Staged engine module count (verified):** the staged engine carries 39
modules — 2 under `bin/` (`portfolio.mjs`, `diagnose-shared.mjs`) plus 37
`.mjs` files under `src/` (35 top-level plus `detect/fingerprints.mjs` and
`normalize/common.mjs`); 48 files in total in `engine-manifest.json`
including `data/` and `demo/`. This holds for both staged2 and staged3. A
40th module, `web-consent-watch.mjs`, exists in `poc/src/` but is absent
from both staged images and both manifests, and the `COPY` list in
`poc/deploy/cloud-run/Dockerfile.basic:9` does not name it. Adding it waits
on the W3-155 COPY fix (handover label; the tree evidence for the gap is
the absence just stated). Until then consent-watch is source-only and must
not be described as staged or shipped.

**Full-suite snapshot (reported, rerun pending):** the last reported
snapshot is 1494 pass / 6 fail, with most failures since addressed by the
consent and ZAP fixes and a quiescent rerun still pending. The older run
logs kept in `poc/out/_a7/` (208–227 tests) predate that snapshot, so the
1494/6 figures are recorded here as the current reported snapshot, not as
tree-verified logs. Treat the suite as not yet clean evidence for any gate
until the quiescent rerun lands.

**Parity:** still UNPROVEN. `PARITY-PROTOCOL.md` remains design-only: no
competitor submission has been performed or approved, and no Track P runs
exist. Gate (g) is unchanged.

**Font embedding:** still licence-blocked. `poc/src/web-report.mjs` still
contains no `FontFile` embedding (0 hits); Japanese F1 remains a
predefined CID font with viewer substitution, per `PDF-CHECK.md` §3/§5.
The embeddable-font, licence, and subsetting decision remains human-owned
and open. The `/ToUnicode` work does not close it.

**Per-gate recheck:**

| Gate | Original claim | Refresh verdict |
|---|---|---|
| (a) git/GitHub | No root `.git`; disposition undecided | Unchanged — still not a git repository |
| (b) production deploy | Prod is `sakura-display-crawl3`; local wiring not deployed | Superseded 2026-12-13: prod is now `sakura-display-crawl4` (`sha256:fd6fae77c2ea10c8fcb0841d39589c87304d07298314d3f3611d5c944499569b`, `RESUME.md:354`, `:356`), with crawl3 (`sha256:220c20199662adaf707c83a0dd5b369b0a5c80789de0a3273514d006897b526f`) preserved as rollback `securi-crawl3-rollback-20261213`. Local candidates above exist but are not deployed and still need gate (b) approval; crawl4 contents (`RESUME.md:354`) are the reflected subset |
| (c) test-key deletion | `poc/out/_a7/osslcheck/` present (570/806/98 B) | Unchanged — all three files still present |
| (d) Basic-auth | Password guessable, deliberately unchanged | Unchanged (`RESUME.md:248`) |
| (e) licences | KEV text missing; no root LICENSE; feeds unbuildable | Partly overtaken: `poc/data/kev/LICENSE-CISA-KEV.txt` (7592 B) now exists and is inside the staged images with the Retire/KEV/EOL projections, so the feeds-stage blocker is lifted locally. Root LICENSE still absent and `poc/package.json` still `"private": true` with no licence field, so (e2) remains open |
| (f) REPORT_DESIGN | Draft; implementation blocked pending approval | Unchanged — header still forbids pre-approval implementation |
| (g) parity | Not measured; no submission approved | Unchanged — UNPROVEN |
| (h) Artifact Registry | `portfolio` repo ~664 MB / 74 versions remains; charges unconfirmed | Unchanged (`RESUME.md:254-255`) |

Net effect: gate (e1)'s factual premise is resolved locally, and gate (b)
now has named local candidate digests to approve or reject. Every other
gate's premise stands as written. No approval line in this file has been
edited, satisfied, or waived by this refresh.


