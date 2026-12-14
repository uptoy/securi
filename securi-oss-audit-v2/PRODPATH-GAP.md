# Production-path vs static bench gap — per-check wiring trace

> **【履歴】** 本書は `securi-oss-audit-v2/` の時点記録（履歴コーパス）です。現行の主張は [docs/INDEX.md](../docs/INDEX.md) の正本で確認してください。承認状態は [APPROVAL-REGISTRY](../docs/operations/APPROVAL-REGISTRY.md)、インフラの数値は [INFRASTRUCTURE](../docs/operations/INFRASTRUCTURE.md) が正本です。本文の数値や主張は、記録された時点のものとして読んでください。

Date: 2026-12-13. Scope: read-only trace. No `poc/src` edits.
Question: why does the static bench score TP18 while the loopback
production-path bench scores TP8 (mappable subset TP8/FP0), and which of
the static detections does the production path not emit, or emit under a
different ID or different semantics?

## Verdict

1. The 10-point recall gap is exactly 10 ground-truth (GT) IDs that have
   **no production check row at all** on the benched path
   (`NOT_APPLICABLE`, 12 IDs incl. 2 absent-controls). This matches
   `BENCH-MISS-CLASSIFICATION.md` (B=10 implementation gaps, A=0, C=0 primary).
2. The 8 "mappable" IDs are wired only under **different IDs, different
   statuses, or bench-adapter synthesis** — never as a production verdict
   named like the GT ID. Two of the 8 (FRAME_PROTECTION_MISSING,
   FORM_HTTP_ACTION) have no production check that asserts the GT predicate;
   the loopback adapter synthesizes them from a status, a metrics bucket,
   or an exact Japanese sentence. One (VULN_LIB_VERSION) is a threshold
   the bench adapter applies over a production *inventory* row.
3. The 4 header IDs (CSP/XCTO/REFERRER/FRAME) score TP in loopback only
   because `serve.mjs` replays the fixtures' `<meta>` protections as real
   response headers. Production never reads those metas as headers
   (except CSP `upgrade-insecure-requests`). On the static fixtures as
   authored, production would miss the healthy site's protections
   (false `missing`/`review`) — the meta-vs-header semantic swap is the
   single largest hidden assumption in the TP8 number.
4. The "unscored 4" (`CSP_MISSING, XCTO_MISSING, REFERRER_MISSING,
   FRAME_PROTECTION_MISSING`) are not production misses: `serve.mjs`
   applies headers per *site*, so loopback also predicts all 4 on
   `vulnerable/about.html`, but GT has no entries for those ID×page pairs
   (`ground-truth.json:24-29`), so the scorer scopes them out
   (`run-loopback.mjs:342-345`). Verified live: `unscored production
   predictions ...: 4 (CSP_MISSING, XCTO_MISSING, REFERRER_MISSING,
   FRAME_PROTECTION_MISSING)`.

## Denominators and observed scores (re-run, this session)

| Runner | Path | Result |
|---|---|---|
| `run.mjs` | built-in analyzer fallback (`run.mjs:54-110`); `web-signals.mjs` exports no `analyze`/`diagnose` (`run.mjs:112-132`) | TP=18 FP=0 FN=0 TN=22 (n=40), P/R/F1=1.000 |
| `run-loopback.mjs` | composition mirror of production (below) over real loopback HTTP | TP=8 FP=0 FN=10 TN=22 (n=40), P=1.000 R=0.444 F1=0.615 |
| `run-loopback.mjs` subset | mappable-only series (`run-loopback.mjs:379-382,437-440`) | TP=8 FP=0 FN=0 (positives=8), P/R/F1=1.000 |

GT shape (`ground-truth.json`): 40 entries, **18 positives** (all on
`vulnerable/`), 22 negatives. **20 distinct IDs**: 18 appear as positives
on `vulnerable/`; `TITLE_MISSING` and `DEPRECATED_TAG` are absent-controls
on every page (`ground-truth.json:21-22,47-48`). "TP18" counts positive
entries detected, not distinct IDs.

Correction to the delegating premise: `run-loopback.mjs` does **not** call
`createWebAudit`. It mirrors its composition minus DNS/mail/advisory/
asset/crawl stages (`run-loopback.mjs:8-20,283-318`). The mirror is close
for the 8 mappable IDs (same four inspectors, `projectForMode(detailed)`),
but it diverges where noted in §4 (mode gating, catalogs, dynamics).

## 1. Path anatomy: `run.mjs` built-in vs production composition

| Aspect | Static bench (`run.mjs`) | Production mirror (`run-loopback.mjs`) / real `createWebAudit` |
|---|---|---|
| Entry | `analyzeHtmlBuiltIn(html)` string rules (`run.mjs:54-110`) | `runPassiveAudit` + `inspectPublicHtml` + `inspectResourceLoading` + `inspectDetailedPublicResponse` (`run-loopback.mjs:283-311`); real: `web-audit.mjs:323-345` transport, `:436-452` signals, `:568-570` resources, `:576` detailed, `:593` projection |
| Transport | none; fixture bytes as-is | loopback HTTP via `serve.mjs`, injected `httpsRequest` translator + synthetic resolver (`run-loopback.mjs:152-184`); real path refuses loopback targets (`run-loopback.mjs:22-36`) |
| Headers | simulated by `<meta http-equiv>` in fixtures | real response headers only; `serve.mjs:54-68` synthesizes healthy headers / none for vulnerable |
| Mode | n/a (ID presence) | loopback forces `projectForMode(..., 'detailed')` = all displayed (`run-loopback.mjs:311`; `web-mode-projection.mjs` non-simple passthrough). Real simple mode withholds scoreable:false rows (§4) |
| Vuln judgment | regex bounds (`run.mjs:31-38,75`) | bench adapter bounds over `js-inventory` components (`run-loopback.mjs:108-113,246-253`); real path delegates to Retire/KEV catalogs only if supplied (`web-audit.mjs:550-552`) — loopback supplies none |
| Dynamics | n/a | `includeDynamic:false` (`run-loopback.mjs:306-308`); real explicit modes identical (`web-audit.mjs:569`), legacy no-mode path emits dynamic rows (`includeDynamic: !explicitMode`) |

## 2. Per-check wiring table (all 20 GT IDs)

Statuses: **WIRED** = production check asserts the GT predicate under a
mappable ID. **WIRED-ADAPTER** = no production verdict; bench adapter
synthesizes the GT ID from a row/metrics/threshold. **MISNAMED** = emitted
under a different ID/category/status semantics. **BURIED** = signal
collected but no check row on the benched path. **MISSING** = no code path
reads the signal. Loopback verdicts re-run this session.

| GT ID | Bench rule (`run.mjs`) | Production counterpart (file:line) | Status | Loopback |
|---|---|---|---|---|
| CSP_MISSING | meta CSP absent (`:58`) | `csp` header check, `web-passive.mjs:721-734,769-776` (`missing`/`review`) | MISNAMED (header-only; meta ignored) | TP (via `serve.mjs` headers); unscored extra on vuln/about |
| XCTO_MISSING | meta XCTO absent (`:59`) | `nosniff` header check, `web-passive.mjs:736-744` (value must be exactly `nosniff`) | MISNAMED (header-only; meta is inert in browsers and unread) | TP; unscored extra on vuln/about |
| REFERRER_MISSING | meta referrer absent (`:61`) | `referrer` header check, `web-passive.mjs:746-754` (strict-policy allowlist, criterion `:750`) | MISNAMED (header-only; weake policies → `review` → adapter maps to MISSING) | TP; unscored extra on vuln/about |
| FRAME_PROTECTION_MISSING | no XFO and no frame-ancestors anywhere (`:60`) | **none**. `frame-options` detailed row is `observed` even when absent (`web-detailed-response.mjs:136-138`), `scoreable:false` (`:131`), scope excludes CSP combination (`:76`) | MISNAMED + WIRED-ADAPTER (adapter conjoins exact sentence + CSP header lacks `frame-ancestors`, `run-loopback.mjs:221-227`) | TP (detailed only); unscored extra on vuln/about |
| MIXED_CONTENT | any `src`/`href`/`action` http:// (`:70`) | `mixed-content` review (`web-signals.mjs:747-749,771`; criterion `:641-642`: script/img/iframe/media src, srcset, stylesheet href; HTTPS pages only) **or** `mixed-content-extra` `metrics.extraHttp>0` (`run-loopback.mjs:230-233`) | WIRED-ADAPTER (two-headed; anchor `href` excluded by both heads — live count 3 on vuln/index excludes old-info anchor and form) | TP |
| FORM_HTTP_ACTION | form action http:// (`:71`) | **no check ID**. `mixed-content-extra` metrics bucket `form` (`web-dynamic.mjs:40,49,526,548`) | WIRED-ADAPTER (metrics bucket of a scoreable:false row; withheld in simple mode) | TP |
| SRI_MISSING | external script/stylesheet without `integrity` attr (`:84`) | `sri-coverage` review for missing **or** invalid/unmatchable/no-cors (`web-dynamic.mjs:470,481,488-490`; states `:363-375`); adapter additionally requires `metrics.missing>0` (`run-loopback.mjs:236`) | MISNAMED (production broader, adapter narrower than bench) | TP on vuln (missing=2); healthy TN by narrowing (live: `review, unmatchable=2, missing=0`) |
| VULN_LIB_VERSION | filename regexes incl. moment, Bootstrap CSS (`:31-38,75`) | `js-inventory` inventory only (`web-signals.mjs:751-764`, `evidenceLevel:'inferred'`, never `review`); library regex script-basename/CDN only (`:31-38`, names `:46-49` — no moment) | WIRED-ADAPTER (bench bounds `run-loopback.mjs:108-113`; real verdict only via Retire/KEV `cve-correlation` when catalogs wired, `web-audit.mjs:551-552`; stub `web-signals.mjs:589-597`) | TP via jQuery 1.12.4 script; Bootstrap-3 CSS invisible to production |
| INLINE_EVENT_HANDLER | `on(click\|load\|…)=` (`:86-88`) | counter `found.handlers` (`web-dynamic.mjs:256-258` in `countScriptSignals`) surfaced only as hint text in `dynamic-loads` (`:584,639-655`); dropped when `includeDynamic:false` | BURIED (no check row on benched path) | FN |
| INLINE_SCRIPT | inline `<script>` without src (`:89`) | `found.inline` (`web-dynamic.mjs:181`) + `inlineHints` (`:407`); same burial in `dynamic-loads` hint text (`:584`) | BURIED | FN |
| TARGET_BLANK_NOOPENER | `a[target=_blank]` w/o noopener (`:91-96`) | none; no `<a target/rel>` parsing anywhere (`ASSET_TAGS` excludes `a`, `web-signals.mjs:18`) | MISSING | FN |
| IMG_ALT_MISSING | img alt empty/absent (`:99`) | img `src` retained (`web-signals.mjs:18,208-210`) but `alt` never read | MISSING | FN |
| IMG_SIZE_MISSING | img without width/height (`:100`) | width/height never read | MISSING | FN |
| PASSWORD_AUTOCOMPLETE_MISSING | password input w/o autocomplete (`:103-107`) | input read only for `__VIEWSTATE` marker (`web-signals.mjs:158`) and formaction URL (`web-dynamic.mjs:40`); `autocomplete` never read | MISSING | FN |
| META_DESCRIPTION_MISSING | meta description absent (`:62`) | meta recorded only for `generator`/markers (`web-signals.mjs:137-141`) | MISSING | FN |
| VIEWPORT_MISSING | meta viewport absent (`:63`) | never recorded | MISSING | FN |
| LANG_MISSING | `<html lang>` absent (`:65`) | `html` read only for `data-wf-site` (`web-signals.mjs:156`) | MISSING | FN |
| CHARSET_MISSING | meta charset absent (`:64`) | meta charset never recorded; transport `Content-Type` charset exists (`serve.mjs:71` sends it even on vuln/about) but no check reads it | MISSING (+ criterion caveat) | FN |
| TITLE_MISSING | empty/absent `<title>` (`:66`) | `title` is RAW_TEXT-skipped (`web-signals.mjs:17,232-238`); text never read | MISSING (absent-control; TN-by-absence on both benches) | TN (by absence) |
| DEPRECATED_TAG | marquee/blink/font (`:67`) | tokenizer would see tags; no check | MISSING (absent-control) | TN (by absence) |

## 3. The 8 TPs dissected — wired, but under different names and semantics

### 3.1 Header four: meta in the bench, header in production

Bench rules test `<meta http-equiv>` presence (`run.mjs:58-61`). Production
tests response headers (`web-passive.mjs:721-754`), with stricter value
semantics than presence:

- `csp`: `observed` only if an enforcement directive name is known
  (`:723`); a present-but-unrecognized CSP is `review`, which the adapter
  maps to `CSP_MISSING`.
- `nosniff`: `observed` only for exact value `nosniff` (`:738`).
- `referrer`: `observed` only for the strict allowlist (`:748,750`);
  e.g. `unsafe-url` becomes `review` → `REFERRER_MISSING` in the adapter,
  though the bench (any referrer meta) would call it present.
- Only successful (2xx) responses are evaluated; otherwise a single
  `head-response` unverified row replaces all four (`:758-768`).

Loopback passes because `serve.mjs:56-67` sends the healthy protections as
headers. Production `inspectPublicHtml` does receive `signalHeaders`
(`web-audit.mjs:334,438`), but the header *checks* come from
`runPassiveAudit` (`web-audit.mjs:560`), and `detailedHeaders` (which adds
the detailed-response header set to `signalHeaders`,
`web-passive.mjs:809-810`) is enabled only in explicit detailed mode
(`web-audit.mjs:324`). A real meta-only-protected site (exactly the
healthy fixture as authored) would be scored `missing`/`review` on all
four in production. The bench TPs therefore measure `serve.mjs` mirroring
fidelity for these four, not meta handling.

### 3.2 FRAME_PROTECTION_MISSING: a synthesized conjunction, not a check

No production row asserts "no framing protection". `frame-options`
(`web-detailed-response.mjs:73-76,126-145`) reports `status:'observed'`
with value 「この応答に宣言はありません。」 when XFO is absent, is
`scoreable:false`, and its own scope text excludes the CSP
`frame-ancestors` combination. The loopback adapter reconstructs the GT
predicate by string-matching that sentence **and** checking the live CSP
header for `frame-ancestors` (`run-loopback.mjs:189,221-227`). Fragilities:
exact-sentence coupling to a Japanese UI string; CSP *meta*
`frame-ancestors` (healthy fixture) ignored — and per CSP spec,
`frame-ancestors` in a meta-delivered policy is ignored by browsers
anyway, so bench and production disagree on what counts as protection in
opposite directions depending on delivery. Juice surface: status
`observed` rows are dropped as negatives (`juice-adapter.mjs:232-236`),
so this ID can never be predicted through `checksToPredictions` even if
mapped (see §5).

### 3.3 MIXED_CONTENT and FORM_HTTP_ACTION: two heads, one bucket

Bench counts any http `src`/`href`/`action` (`run.mjs:70-71`).
Production splits it: `mixed-content` (signals; asset tags only,
HTTPS-page gated) at `web-signals.mjs:747-749,771`, and
`mixed-content-extra` (dynamic; form/embed/CSS/navigation extras)
metrics buckets at `web-dynamic.mjs:518-549` (`extraHttp`, `form`).
Anchor `<a href=http://…>` is in neither head — live loopback count is 3
(bootstrap CSS, hero img, jQuery script), excluding the old-info anchor.
That exclusion matches the Mixed Content spec (top-level navigation is
not mixed content), so the bench rule is the over-broad one here.
`FORM_HTTP_ACTION` exists only as `metrics.form` on a `scoreable:false`
row (`web-dynamic.mjs:49,548`); the adapter reads the bucket, not the
status (`run-loopback.mjs:241-244`). Both rows are withheld in simple
mode (§4) except `mixed-content` itself, which is in `SIMPLE_IDS`.

### 3.4 SRI_MISSING: three different definitions of "missing"

Bench: `integrity` attribute absent (`run.mjs:84`).
Production `sriCheck`: `review` for missing, invalid, unmatchable-length,
or no-crossorigin tallies (`web-dynamic.mjs:363-375,470-491`), with
module scripts exempt from the crossorigin requirement.
Adapter: `review && metrics.missing>0` (`run-loopback.mjs:235-239`).
Live proof of divergence both ways: vulnerable/index `missing=2` → TP;
healthy/index has correctly-shaped-but-fake hashes → production `review`
(`unmatchable=2`) yet adapter predicts nothing (`missing=0`) → TN.
So the healthy TN is an artifact of adapter narrowing, and a real site
with invalid SRI would be `review` in production but unpredicted in this
bench. Any future bench mapping must pick one definition explicitly.

### 3.5 VULN_LIB_VERSION: inventory ≠ vulnerability

Production `js-inventory` lists name+version candidates from script
basenames/CDN paths (`web-signals.mjs:31-38,751-764`), status
`observed`/`unverified`, `evidenceLevel:'inferred'` — it never asserts
vulnerability. The vulnerable judgment in both production-adjacent
runners is a bench-side bound table (`run-loopback.mjs:108-113`).
Blind spots vs the bench regex (`run.mjs:31-38`): Bootstrap **CSS**
never enters inventory (stylesheet, not script — noted
`run-production.mjs:48-50`); Moment.js has no production name at all
(`NAMES`, `web-signals.mjs:46-49`); conflicting/ambiguous versions yield
no component (`:580-583`). In real `createWebAudit`, the verdict path is
`inspectAdvisoryChecks` over Retire/KEV catalogs (`web-audit.mjs:550-552`,
component IDs `:54-57`) — powerful but catalog-gated; with no catalogs,
`cve-correlation` stays the unverified stub (`web-signals.mjs:589-597`).
Loopback wires no catalogs, so its TP proves only that jQuery 1.12.4 is
*inventoried*, not that production would flag it.

## 4. Mode and composition gates (loopback is the flattering path)

- `projectForMode(checks,'detailed')` displays everything
  (`web-mode-projection.mjs` passthrough; `run-loopback.mjs:311`).
  Real simple mode keeps only `SIMPLE_IDS` plus scoreable rows in scoring
  categories (`web-mode-policy.mjs:1-16`). Consequences for the 8:
  `csp`/`nosniff`/`referrer`/`mixed-content`/`js-inventory` survive;
  `sri-coverage` (scoreable:false, category `external`),
  `mixed-content-extra` (scoreable:false), and all detailed-response rows
  incl. `frame-options` are **withheld**. So in the default simple
  presentation, 3 of the 8 TP mechanisms (SRI, FORM, FRAME) are not
  displayed even when computed.
- Detailed-response rows are computed only in detailed mode in real
  `createWebAudit` (`web-audit.mjs:576`); loopback calls
  `inspectDetailedPublicResponse` unconditionally (`run-loopback.mjs:309`).
- `inspectResourceLoading` dynamics: loopback `includeDynamic:false`
  matches explicit modes (`web-audit.mjs:569`); the legacy path keeps
  dynamic rows, which is where INLINE_* hints hide (§2 BURIED) — still
  not standalone checks.
- Scoring gate: `HEADER_IDS` are exactly
  `hsts,csp,nosniff,referrer` (`web-score.mjs:70`) — frame-options
  is unscored reference info by design, reinforcing that
  FRAME_PROTECTION_MISSING-as-scored-finding would be a product decision,
  not just wiring.

## 5. Misnamed surfaces beyond the loopback adapter

The same production rows surface under three different vocabularies.
Only the first is wired for the synth bench:

| Surface | Mapping | Consequence |
|---|---|---|
| Loopback adapter (`run-loopback.mjs:199-255`) | frozen production→GT predicates for 8 IDs | TP8 as reported; 4 unscored extras scoped out (`:342-345`) |
| Juice check surface (`juice-adapter.mjs:77-87`) `CHECK_TO_CATEGORY` | `csp→header:csp`, `nosniff→header:nosniff`, `referrer→header:referrer`, `js-inventory→js-lib`, + hsts/cors/cookie/server/cve. **No entry** for `mixed-content`, `sri-coverage`, `mixed-content-extra`, `frame-options` → `droppedUnmapped` (`:239-240`) | Even wired-in-loopback SRI/FORM/FRAME/MIXED-head-2 cannot score on Juice GT via checks; `frame-options` additionally blocked because `observed` rows drop (`:232-236`) |
| Findings/normalize surface (`normalize/common.mjs:83-87`) | text-classified `header:csp`, `header:frame`, `header:nosniff`, `header:referrer` from external scanner prose | `header:frame` exists only there (and CWE 1021, `:164`); production web-check rows never emit it — a naming island with no producer in the passive path |

Net: of the 8 TP mechanisms, 3 (`csp/nosniff/referrer` as
`header:*`, plus `js-inventory→js-lib` without the vuln threshold) port
to the Juice surface under different names; 5 do not port at all.

## 6. Fix candidates ranked by precision risk (ascending)

Risk = chance the fix makes production assert a security finding on a
compliant site (FP) or certify a protection browsers ignore (dangerous
FN). Bench-only fixes first (zero production FP risk), then production
checks cheapest-first. No candidate below was implemented (read-only task).

### Bench/scoring hygiene (zero production risk — do regardless)

| # | Fix | Closes | Risk note |
|---|---|---|---|
| B1 | Per-page headers in `serve.mjs` (or GT entries for header-4 on about.html) | unscored-4 ambiguity | Removes scope artifact; may raise positives 18→22 if GT grows — restate denominators |
| B2 | Freeze one SRI definition for the bench (recommend adapter = production `review` incl. invalid/unmatchable, or rename GT ID to `SRI_ATTR_MISSING`) | healthy TN-by-narrowing (§3.4) | Current TN hides a real production `review` on fake hashes |
| B3 | Wire Retire catalog + `createWebAudit` (or its advisory stage) into a loopback variant | VULN_LIB_VERSION "inventoried≠flagged" (§3.5) | Measures the real verdict path instead of bench bounds; moment/CSS blind spots become visible as FN properly |
| B4 | Add `mixed-content`, `sri-coverage`, `mixed-content-extra` to `CHECK_TO_CATEGORY` (frozen-table version bump, `juice-adapter.mjs:68-87`); keep `frame-options` out until it can emit `missing`/`review` | Juice drops (§5) | Mapping-only; candidate-tier for inferred rows per existing rule (`:245`) |

### Production checks, lowest precision risk first

| Rank | Fix (new standalone static check unless noted) | Evidence it is decidable | FP risk & mitigations |
|---|---|---|---|
| P1 | `INLINE_EVENT_HANDLER` + `INLINE_SCRIPT`: promote `found.handlers` / `found.inline` counts (`web-dynamic.mjs:181,256-258`) to status-bearing rows in `inspectResourceLoading`; emit regardless of `includeDynamic` | Signal already collected every parse; bench rules `run.mjs:86-89` | **Low FP, framing risk**: inline handlers/scripts are facts, but ubiquitous on legit sites (analytics, frameworks). Emit as `review`/info with counts, never as vulnerability; exclude inert types (already tracked, `:177-178`) |
| P2 | `TARGET_BLANK_NOOPENER`: parse `a[target=_blank][rel]` in signals/dynamic scanner; `review` when `noopener` token absent | Fixture `run.mjs:91-96` | **Low FP**: token test is exact. Severity caveat: modern browsers imply noopener for `_blank`, so frame as hygiene (`info`/`review`), not exploitable-by-default |
| P3 | `IMG_ALT_MISSING`: absent `alt` attribute only (not `alt=""` decorative) | img tags already retained (`web-signals.mjs:208-210`); bench over-counts empty alt (`run.mjs:99`) | **Low–medium**: decorative-empty-alt and CSS-background swaps are the FP source; absent-attr-only rule avoids most. A11y, not security — keep out of security score (§4 gate) |
| P4 | `PASSWORD_AUTOCOMPLETE_MISSING`: password inputs in forms lacking `autocomplete` | bench `run.mjs:103-107`; form parsing exists (`web-dynamic.mjs:40`) | **Low–medium**: SSO/JS-managed login flows may omit legitimately; `review` not `missing`. Minor security relevance (password-manager UX) |
| P5 | `FRAME_PROTECTION_MISSING` as a real verdict: absent XFO **and** no `frame-ancestors` in CSP header → `missing`/`review` (replace sentence-matching); keep meta `frame-ancestors` non-counting per spec | conjunction already computed adapter-side (`run-loopback.mjs:221-227`) | **Medium**: needs header+meta-CSP-source discipline; embedding-iframe product sites FP if framed as vuln — `review` framing + explicit scope note (as `:76` already attempts). Also unblocks Juice (`observed`→`missing`) |
| P6 | HTML-hygiene set (`LANG`, `VIEWPORT`, `META_DESCRIPTION`, `TITLE`, `DEPRECATED_TAG`): factual presence rows, unscored/info tier | all decidable from fetched HTML (`run.mjs:62-67`) | **Medium (scope, not accuracy)**: facts are exact, but these are SEO/a11y/legacy signals; putting them in a security score dilutes precision claims. Ship only as explicitly non-security inventory if at all |
| P7 | `CHARSET_MISSING`: accept **either** meta charset **or** Content-Type charset | transport already sends header charset (`serve.mjs:71`); bench meta-only (`run.mjs:64`) | **Medium–high if meta-only**: header-only sites (the common compliant case) would FP. Must union both sources; legacy-encoding sniffing caveat keeps it `review`-tier |
| P8 | `IMG_SIZE_MISSING`: img without width+height | bench `run.mjs:100` | **High FP**: responsive/CSS/`srcset` sizing legitimately omits attributes; CLS risk is layout-dependent, not decidable from attributes alone. Recommend against a finding; at most an inventory hint |
| P9 | Meta-as-header acceptance for CSP/XCTO/REFERRER/FRAME (count metas as protections) | would "fix" healthy-fixture FP (§3.1) | **Highest risk — recommend split/reject**: XCTO meta is never honored by browsers; `frame-ancestors` in meta CSP is ignored per spec; meta CSP cannot restrict framing/reporting and dies with headerless redirects. Counting metas certifies protections browsers ignore (dangerous FN). Only meta-CSP *enforcement directives* are partially honored — if anything, a separate informational row, never `observed` for header checks |
| P10 | Widen mixed-content to anchor `href=http` (to match bench `run.mjs:70` literally) | bench rule only | **High FP, spec-wrong**: top-level http navigation is not mixed content and is not blocked/upgraded; production exclusion (`web-signals.mjs:641-642`) is correct. Fix the bench GT note instead (B-series) |

### Ordering rationale in one line each

P1–P2 reuse collected/exact signals (lowest FP). P3–P4 need one
carve-out each. P5 converts an existing unscored row into a verdict —
real product decision. P6–P8 are accurate facts with scope/FP problems.
P9–P10 "fix" production toward the bench's looser semantics and would
*reduce* real-world precision — the gap there is the bench's, not
production's.

## Appendix: verification (this session, read-only)

```sh
node poc/tools/bench-synth/run.mjs            # TP=18 FP=0 FN=0 TN=22 (n=40)
node poc/tools/bench-synth/run-loopback.mjs   # TP=8 FP=0 FN=10 TN=22; subset TP8/FP0;
                                              # unscored=4 header IDs; NOT_APPLICABLE=12
```

Live loopback excerpts relied on above: vuln/index
`sri-coverage review missing=2`, `mixed-content review 3 件`,
`frame-options observed この応答に宣言はありません。`; healthy/index
`sri-coverage review unmatchable=2 missing=0`, `frame-options observed deny`;
vuln/about carries the 4 unscored header predictions.
Prior classification cross-check: `BENCH-MISS-CLASSIFICATION.md`
(B=10 FN, denominators in its header) — consistent with §2; this note
adds the 8-TP semantics (§3–§5) that file scoped out.


