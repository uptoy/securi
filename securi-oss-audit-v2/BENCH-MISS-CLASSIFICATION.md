# Bench-synth production-path miss classification (loopback bench)

> **【履歴】** 本書は `securi-oss-audit-v2/` の時点記録（履歴コーパス）です。現行の主張は [docs/INDEX.md](../docs/INDEX.md) の正本で確認してください。承認状態は [APPROVAL-REGISTRY](../docs/operations/APPROVAL-REGISTRY.md)、インフラの数値は [INFRASTRUCTURE](../docs/operations/INFRASTRUCTURE.md) が正本です。本文の数値や主張は、記録された時点のものとして読んでください。

Date: 2026-12-13. Scope: the 10 false negatives of the loopback production-path
bench over `poc/tools/bench-synth/ground-truth.json` (40 entries). No `poc/src`
edits were made for this classification.

## Verdict

All 10 misses are **(B) implementation gaps**: each ground-truth (GT) criterion is
decidable from the single public HTML response that URL-only passive fetching
already retrieves, but production emits no check for it. Counts:

| Category | Meaning | Count |
|---|---|---|
| A | Principled-impossible from URL-only passive (needs auth, interaction, exploitation, source, or server-side state) | **0** |
| B | Implementation gap (achievable URL-only passive, code missing or weak) | **10** |
| C | Mapping/label gap (detected under a different check ID) | **0 primary** (2 B items are C-adjacent, see below) |

Two B items (`INLINE_EVENT_HANDLER`, `INLINE_SCRIPT`) already collect the raw
signal but bury or discard it (Section per-item). If those two were re-labelled
C, the split would read B=8 / C=2; no denominator below changes, because C items
remain in the achievable set either way.

## Denominators (both reported, nothing hidden)

- **Full GT set:** positives = 18, TP = 8, FP = 0, FN = 10.
  Precision = 8/8 = **1.000**; recall = 8/18 = **0.444**; F1 = **0.615**.
- **A-excluded achievable subset:** A = 0, so achievable positives = 18 (unchanged).
  Precision = **1.000**; recall = 8/18 = **0.444**; F1 = **0.615**.
  Excluding A removes nothing, so the achievable recall does not improve. There is
  no principled-impossible item to exclude.
- For reference only, the runner's own frozen *mappable-only* subset
  (`run-loopback.mjs:379-382`, 8 IDs that already have a production counterpart):
  positives = 8, TP = 8, recall = 1.000. That is a different denominator
  definition (adapter coverage), **not** the achievable subset, and is not used
  as the headline recall here.

Note on negatives: loopback TN = 22 includes healthy-page entries for IDs with no
production check (12 IDs). Those are TN-by-absence, not evidence of detection.

## How this was verified

Commands run from the workspace root `<home>/Desktop/securi`:

```sh
node poc/tools/bench-synth/run-loopback.mjs   # production path, real loopback HTTP
node poc/tools/bench-synth/run.mjs            # built-in analyzer path (control)
```

Observed loopback summary (verbatim):

```
OVERALL(n=40): TP=8 FP=0 FN=10 (positives=18 negatives=22 predictions=8)
OVERALL(n=40) micro: precision=1.000 recall=0.444 F1=0.615
SUBSET(mappable-only) micro: precision=1.000 recall=1.000 F1=1.000
NOT_APPLICABLE IDs (12): CHARSET_MISSING, DEPRECATED_TAG, IMG_ALT_MISSING,
  IMG_SIZE_MISSING, INLINE_EVENT_HANDLER, INLINE_SCRIPT, LANG_MISSING,
  META_DESCRIPTION_MISSING, PASSWORD_AUTOCOMPLETE_MISSING,
  TARGET_BLANK_NOOPENER, TITLE_MISSING, VIEWPORT_MISSING
```

Observed `run.mjs` summary: `OVERALL TP=18 FP=0 FN=0 TN=22 precision=1.000
recall=1.000 F1=1.000`, via the built-in analyzer that reports
`poc/src/web-signals.mjs found but exports no analyze/diagnose; using built-in
analyzer` (`run.mjs:112-132`). That result is an existence proof for
achievability: every GT positive, including all 10 misses, is decidable by pure
string rules over the one fetched HTML page (`run.mjs:54-110`). No GT criterion
needs credentials, interaction, exploitation, site source, or server-side state.

Production trace method per item: read the benched pipeline
(`runPassiveAudit` detailedHeaders + `inspectPublicHtml` +
`inspectResourceLoading(includeDynamic:false)` +
`inspectDetailedPublicResponse` + `projectForMode(detailed)`, mirroring
`poc/src/web-audit.mjs:436-452,559-576`), enumerated every check ID those
modules emit, grep-searched `poc/src/*.mjs` for each missing concept
(`alt`, `noopener`, `target=_blank`, `autocomplete`, `viewport`, `description`,
`lang`, `width`/`height` on img, meta charset), and ran a throwaway probe
(`/tmp/bench-miss-probe.mjs`, outside the deliverable) calling
`inspectPublicHtml` / `inspectResourceLoading` / `scanHtml` on the fixtures.
The probe output is quoted where it matters.

## Summary table (the 10 misses)

| # | GT ID (page) | Category | One-line reason |
|---|---|---|---|
| 1 | INLINE_EVENT_HANDLER (vulnerable/index.html) | B (weak/buried) | Handler count collected in web-dynamic but only surfaced as hint text in dynamic-loads, and dropped on the benched path |
| 2 | INLINE_SCRIPT (vulnerable/index.html) | B (weak/buried) | Inline-script count and document.write hint collected, then discarded or buried the same way |
| 3 | TARGET_BLANK_NOOPENER (vulnerable/index.html) | B | No production code parses `<a target>` / `rel` at all |
| 4 | IMG_ALT_MISSING (vulnerable/index.html) | B | img src is retained, alt is never read |
| 5 | IMG_SIZE_MISSING (vulnerable/index.html) | B | width/height attributes are never read |
| 6 | PASSWORD_AUTOCOMPLETE_MISSING (vulnerable/index.html) | B | input attributes beyond markers are never inspected |
| 7 | META_DESCRIPTION_MISSING (vulnerable/about.html) | B | Only generator/platform meta names are recorded |
| 8 | VIEWPORT_MISSING (vulnerable/about.html) | B | Viewport meta is never recorded |
| 9 | LANG_MISSING (vulnerable/about.html) | B | html@lang is never read |
| 10 | CHARSET_MISSING (vulnerable/about.html) | B (+ criterion caveat) | No meta-charset check; GT is meta-only while transport sends header charset |

## Per-item evidence

### 1. INLINE_EVENT_HANDLER — vulnerable/index.html — B (weak/buried, C-adjacent)

- Fixture: `poc/tools/bench-synth/vulnerable/index.html:23`
  `<button type="button" onclick="trackClick()">`. GT note
  (`ground-truth.json:14`); built-in rule `run.mjs:86-88` (`on(click|load|…)=`).
- Production trace: `poc/src/web-dynamic.mjs:256-258` (`countScriptSignals`)
  increments `found.handlers` for every `/^on[a-z]+$/` attribute — the signal is
  collected. It is surfaced only inside `staticHintText`
  (`web-dynamic.mjs:584`, text `イベント属性 N 件`) within the `dynamic-loads`
  check (`web-dynamic.mjs:639-655`), whose status stays `unverified`
  ("dynamic analysis not run"). Probe with `includeDynamic:true` shows
  `イベント属性 1 件` in that text; with `includeDynamic:false` the check is
  not emitted at all. The benched path uses `includeDynamic:false`
  (`poc/tools/bench-synth/run-loopback.mjs:303-308`), and production explicit
  modes do the same (`poc/src/web-audit.mjs:568-570`,
  `includeDynamic: !explicitMode`). No standalone check ID exists.
- Why not A: attribute presence in the fetched HTML. Why not pure C: on the
  benched path nothing is emitted under any ID; even where emitted, the count
  is free text in an `unverified` row, so no status/metrics adapter can map it.
- Fix sketch: promote the existing count to a standalone static check in
  `inspectResourceLoading` (reuse `countScriptSignals` / `found.handlers` from
  `analyzeStatic`, `web-dynamic.mjs:425-438`): status `review` when handlers
  > 0, `metrics.handlers`, `scoreable:false` initially. Bench adapter then maps
  review → `INLINE_EVENT_HANDLER`. Template/foreign-content guards already
  exist in `recordElement` (`web-dynamic.mjs:279-294`).

### 2. INLINE_SCRIPT — vulnerable/index.html — B (weak/buried, C-adjacent)

- Fixture: `vulnerable/index.html:36-38`, inline `<script>` calling
  `document.write(...)` with no `src`/`type`. GT `ground-truth.json:15`;
  built-in rule `run.mjs:89` (executable `<script>` without `src`).
- Production trace: signal collected twice, used nowhere as a finding.
  (a) `web-dynamic.mjs:172-184` (`recordScript`) pushes executable inline
  bodies to `found.inline` (inert types counted separately at lines 176-180);
  `inlineHints` (`web-dynamic.mjs:407-423`) plus the `markup` loader pattern
  (`web-dynamic.mjs:55`, `document.write`) count dynamic-insertion hints.
  Surfaced only in `dynamic-loads` hint text (`web-dynamic.mjs:584,586`) under
  the same `includeDynamic` gating as item 1. Probe (`includeDynamic:true`):
  `インラインスクリプト 1 件 … document.write・innerHTML などによる挿入 1`.
  (b) `poc/src/html.mjs:81,92-95,131` (`scanHtml`) counts `inlineScripts`, but
  both callers discard it: `poc/src/web-signals.mjs:743-746` destructures only
  `externalScripts` (from a synthetic origin-only markup), and
  `poc/src/modes.mjs:73` feeds the result to `evaluateSite`, which never reads
  `inlineScripts` (`poc/src/evaluate.mjs` has no such use). The
  `document-write` candidate in `poc/src/web-js-analysis.mjs:662` applies to
  fetched same-origin JS bodies via `web-asset-checks.mjs` dangerous-API
  candidates — a different input (asset bodies, detailed own-host path), not
  inline HTML scripts.
- Why not A: tag presence measurable in the fetched HTML; inert types already
  distinguished. Why not pure C: same gating/burial as item 1.
- Fix sketch: standalone static check (e.g. `inline-scripts`) from
  `found.inline.length` in `analyzeStatic`, optionally with the existing
  `markup` hint count as a sub-metric for `document.write`. Adapter maps
  review (count > 0) → `INLINE_SCRIPT`. Healthy fixture has 0 inline scripts,
  so no FP there.

### 3. TARGET_BLANK_NOOPENER — vulnerable/index.html — B

- Fixture: `vulnerable/index.html:21`
  `<a href="https://example.org/partner" target="_blank">` (no `rel`).
  GT `ground-truth.json:16`; built-in rule `run.mjs:91-96`.
- Production trace: no code parses anchor `target`/`rel`. Evidence:
  `poc/src/web-signals.mjs:18` `ASSET_TAGS` excludes `a`; retained `<link>`
  rels serve platform markers only (`web-signals.mjs:142-146` against
  `LINK_RELS` = api.w.org/edituri/pingback, `poc/src/detect/fingerprints.mjs:32`).
  `poc/src/web-dynamic.mjs:39-42` (`EXTRA_REFERENCES`) covers
  form/object/embed/track, not anchors. `poc/src/html.mjs:8` (`TAG`) excludes
  `a`. Grep for `noopener` across `poc/src/*.mjs` hits only the tool's own
  report/UI templates (`web-report.mjs:97`, `web-ui.mjs:411-414`) and the COOP
  enum value in `web-detailed-response.mjs:78` — never target-page anchors.
- Why not A: `target="_blank"` plus `rel` tokens are static attributes.
  Caveat for severity, not detectability: current browsers imply `noopener`
  for `target=_blank`, so impact is low; GT still defines the finding by
  attribute absence.
- Fix sketch: in the existing tag walkers (`selectMarkup` in web-signals or
  `scanMarkup`/`recordElement` in web-dynamic, both already skip
  template/foreign content), collect `<a>` elements with
  `target` trimmed/lowercased == `_blank` and flag those whose `rel` token set
  lacks `noopener` (and non-`noreferrer` equivalents per chosen criterion).
  Emit one static check (candidate/info severity) with count metrics; adapter
  maps review → `TARGET_BLANK_NOOPENER`.

### 4. IMG_ALT_MISSING — vulnerable/index.html — B

- Fixture: `vulnerable/index.html:12` logo `<img … alt="">` (empty) and
  `vulnerable/index.html:19` hero `<img src="http://cdn.example.com/hero.jpg">`
  (no `alt`). GT `ground-truth.json:17` ("alt=\"\" and hero img without alt");
  built-in rule `run.mjs:98-101` treats missing **or** empty as the finding.
- Production trace: images are retained for URL resolution
  (`web-signals.mjs:18,224-231`; `web-dynamic.mjs:265-277`
  `recordCoveredSource` for src/srcset), but parsed attribute maps are then
  used for `src`/`srcset` only. Grep for `alt` across `poc/src/*.mjs` returns
  zero hits. No check reads `alt`.
- Why not A: presence/emptiness of `alt` is syntactic in the fetched HTML.
  Judging alt-text *quality* would need semantics, but GT does not ask for
  that; it asks presence/non-empty. Caveat: empty `alt=""` is valid HTML for
  decorative images, so a production criterion stricter than GT fidelity
  should distinguish missing-attribute (always flag) from empty-alt
  (flag as candidate) to limit real-world FPs.
- Fix sketch: count `<img>` elements (outside template/foreign content) with
  no `alt` attribute, plus a separate empty-alt count; status `review` when
  missing > 0 (metrics carry both). Adapter maps review →
  `IMG_ALT_MISSING`. Decide the empty-alt policy explicitly and document any
  divergence from the GT built-in rule.

### 5. IMG_SIZE_MISSING — vulnerable/index.html — B

- Fixture: `vulnerable/index.html:12,19`, both `<img>` without `width`/`height`.
  GT `ground-truth.json:18`; built-in rule `run.mjs:100` (missing either
  attribute counts).
- Production trace: `width`/`height` are never read for images in
  `web-signals.mjs`, `web-dynamic.mjs`, or `web-crawl.mjs` (grep: zero hits in
  those scanners). No check exists.
- Why not A: attribute absence is observable in the one fetched response.
  Caveats: CSS sizing, `srcset`/`sizes`, or `aspect-ratio` can reserve layout
  space without attributes (FP risk on real sites), and intrinsic dimensions
  would need extra image fetches — neither is required by the GT criterion,
  which is attribute presence only.
- Fix sketch: count `<img>` elements lacking `width` or `height` (match GT:
  either missing), optionally recording CSS-class presence as unmeasured.
  Status `review` when count > 0, `scoreable:false` until the CSS exception is
  handled. Adapter maps review → `IMG_SIZE_MISSING`.

### 6. PASSWORD_AUTOCOMPLETE_MISSING — vulnerable/index.html — B

- Fixture: `vulnerable/index.html:29`
  `<input type="password" name="password" required>` (no `autocomplete`).
  GT `ground-truth.json:20`; built-in rule `run.mjs:103-107`.
- Production trace: form `action` URLs are counted for mixed content
  (`web-dynamic.mjs:39-42` `EXTRA_REFERENCES`), but input attributes are not
  inspected for findings. In `web-signals.mjs`, `<input>` is special-cased
  only for the ASP.NET `__VIEWSTATE` marker (`web-signals.mjs:158`). Grep for
  `autocomplete` across `poc/src/*.mjs` hits only the tool's own UI form
  (`web-ui.mjs:261`), never target pages.
- Why not A: `type=password` plus missing `autocomplete` is static markup in
  the fetched page. (Password fields injected after interaction would be out
  of reach, but the GT fixture — and the criterion — is the static page.)
  GT asks presence only, not the `current-password`/`new-password` value
  semantics.
- Fix sketch: during the existing element walk (`recordElement` in
  web-dynamic already receives every start tag with parsed attrs), count
  `input[type=password]` (case-insensitive, default type handling per HTML)
  lacking an `autocomplete` attribute; emit review + metrics. Adapter maps
  review → `PASSWORD_AUTOCOMPLETE_MISSING`.

### 7. META_DESCRIPTION_MISSING — vulnerable/about.html — B

- Fixture: `poc/tools/bench-synth/vulnerable/about.html:1-11` — head contains
  CSP/XCTO/referrer metas but no `<meta name="description">`.
  GT `ground-truth.json:25`; built-in rule `run.mjs:62`.
- Production trace: `collectDeclarations` (`web-signals.mjs:137-141`) records
  `<meta>` only for `generator` and for `META_MARKERS` (Shopify tokens only,
  `poc/src/detect/fingerprints.mjs:33`). `name=description` is never read.
  No other module checks it (grep `description` in scanners: only own-output
  templates and the srcset "descriptor" comment at `web-signals.mjs:93`).
- Why not A: meta presence in the fetched head. Scope note: this is
  SEO/completeness, outside the current scored groups
  (`poc/src/web-score.mjs:72-87`: tls/https/headers/mail/mixed/cms/js/cve/dns/
  cookies/server/external/kev/eol/blacklist/other — no seo group). Out of
  current product scope, but still B against GT, not A.
- Fix sketch: add head-meta recording to `collectDeclarations`/`selectMarkup`
  (names of metas seen in head scope), emit a `meta-description` check
  (missing → review/missing status, `scoreable:false`, category `other` or a
  new group). Adapter maps missing → `META_DESCRIPTION_MISSING`.

### 8. VIEWPORT_MISSING — vulnerable/about.html — B

- Fixture: `vulnerable/about.html:4-8` head has no
  `<meta name="viewport">`. GT `ground-truth.json:26`; built-in rule
  `run.mjs:63`.
- Production trace: `viewport` appears only in the tool's own generated pages
  (`web-report.mjs:443`, `web-ui.mjs:194`, `render.mjs:130`, `sales.mjs:597`).
  Scanners never record the target's viewport meta (same `collectDeclarations`
  limitation as item 7).
- Why not A: static head markup. Same scope note as item 7 (responsive/SEO
  completeness, not a scored security group today); classification vs GT is B.
- Fix sketch: same head-meta inventory as item 7; emit `viewport` check.
  Adapter maps missing → `VIEWPORT_MISSING`. One shared head-meta inventory
  can serve items 7, 8, and 10 (plus title, the TN control).

### 9. LANG_MISSING — vulnerable/about.html — B

- Fixture: `vulnerable/about.html:3` is `<html>` with no `lang` attribute.
  GT `ground-truth.json:27`; built-in rule `run.mjs:65`.
- Production trace: the `<html>` tag is handled only for the Webflow
  `data-wf-site` platform marker (`web-signals.mjs:156`). Grep for a `lang`
  attribute read across `poc/src/*.mjs` returns zero hits in audit code.
- Why not A: `<html lang>` presence is a single attribute in the fetched
  document. Caveat: on real sites a `Content-Language` header can also declare
  language; GT criterion is `html@lang` presence (healthy fixture uses
  `lang="ja"`).
- Fix sketch: record `lang` presence/value-shape in `collectDeclarations`
  when `tag === 'html'` (value itself need not be emitted); emit missing →
  review. Adapter maps → `LANG_MISSING`. Decide explicitly whether a
  `Content-Language` header satisfies the production criterion, and document
  any GT divergence (same pattern as item 10).

### 10. CHARSET_MISSING — vulnerable/about.html — B (with criterion caveat)

- Fixture: `vulnerable/about.html` declares no `<meta charset>` and no
  `<meta http-equiv="Content-Type">`. GT `ground-truth.json:28`
  ("No `<meta charset>` declaration"); built-in rule `run.mjs:64` tests meta
  only.
- Production trace: `recordMeta` (`web-dynamic.mjs:243-254`) handles only
  `http-equiv=Content-Security-Policy` (upgrade-insecure-requests) and
  `refresh`; meta charset is never recorded. Charset parsing exists for
  response *decoding validation* (e.g. `poc/src/web-passive.mjs:361-365`
  rejects non-UTF-8 charsets) but emits no charset-declaration finding.
- Criterion caveat (important): the loopback server sends
  `content-type: text/html; charset=utf-8` on **every** page, including this
  one (`poc/tools/bench-synth/serve.mjs:70-71,116`). So under a
  production-sensible "declared by header **or** meta" criterion this page is
  correctly *not* missing, yet GT (meta-only) scores it present. The miss is
  therefore B (no check exists) layered with a GT-vs-criterion mapping
  question: a header-or-meta production check would still FN against GT as
  written, and that residual must be reported, not silently "fixed" by
  weakening the production criterion.
- Why not A: declaration presence is observable in the single response
  (headers plus the HTML prescan window). Fix sketch: implement a charset
  check over (a) `Content-Type` charset parameter and (b) meta charset /
  http-equiv in the first 1024 bytes (HTML prescan rule), then choose and
  document the bench criterion: meta-only for GT fidelity, or header-or-meta
  with the GT entry/adapter updated to match. Either way, record which
  criterion produced the bench number.

## Cross-cutting notes

- **Why the loopback pipeline cannot see these:** the benched composition
  (`run-loopback.mjs:283-311`, mirroring `web-audit.mjs:436-576`) runs
  header checks (web-passive), platform/library/mixed-content signals
  (web-signals `inspectPublicHtml`), resource-loading statics (web-dynamic
  `inspectResourceLoading` with `includeDynamic:false`, hence no
  `dynamic-loads` row), and detailed response headers
  (`inspectDetailedPublicResponse`). None of these stages records anchors,
  img alt/size attributes, password autocomplete, description/viewport/lang/
  charset metas. Stages the loopback runner omits (DNS/mail/advisory/asset/
  crawl/Web-Check) were also checked: crawl emits only
  robots/sitemap/subpage-headers (`poc/src/web-crawl.mjs:177-239`); asset
  checks emit library/external/dangerous-API/masking rows from fetched JS/CSS
  bodies (`poc/src/web-asset-checks.mjs:354-377`); Web-Check handlers are
  DNS/TLS/header/redirect/robots/security-txt class
  (`poc/src/web-check-bridge.mjs:26-40`) adapted as `web-check-<handler>` rows
  (`poc/src/web-check-adapter.mjs:11-40`) — none covers the 10 IDs. The legacy
  `modes.mjs`/`evaluate.mjs` path likewise has no such items (its inventory is
  headers/mixed/JS-library/Cookie/DNS, `poc/src/evaluate.mjs:423-473`).
- **Mode projection is not the cause:** the loopback runner projects with
  `projectForMode(checks, 'detailed')`, which displays all rows
  (`poc/src/web-mode-projection.mjs:13-17`; 30/30 displayed per page in the
  run output). The misses are absent upstream, not withheld by simple-mode
  filtering (`poc/src/web-mode-policy.mjs:1-17`).
- **Resulting recall accounting:** full-set recall 8/18 = 0.444 and
  A-excluded recall 8/18 = 0.444 (A = 0). Closing all 10 B gaps at the GT
  syntactic criteria would give recall 18/18 = 1.000 on this synthetic set;
  that is a statement about these fixtures, not field performance (see
  `poc/tools/bench-synth/README.md` known limitations).
- **Cheapest first fixes:** items 1-2 need only promotion of already-counted
  signals in web-dynamic; items 7-10 share one head/html inventory in
  web-signals `collectDeclarations`; items 3-6 need one additional
  attribute pass in the existing tag walkers. All can start as
  `scoreable:false` static checks with count metrics, matching the existing
  sri-coverage/mixed-content-extra pattern (`web-dynamic.mjs:446-469`).

## Reproduction

```sh
node poc/tools/bench-synth/run-loopback.mjs   # TP8 FP0 FN10 P1.000 R0.444 F1 0.615
node poc/tools/bench-synth/run.mjs            # built-in analyzer TP18 FP0 FN0 (control)
```

## Postfix status after W4-25 — rerun 2026-12-13

History above is retained as classified. This section records per-item status
after W4-25 landed standalone static page-attribute checks in
`poc/src/web-signals.mjs` (`pageSignalChecks`, all `scoreable: false`) and the
loopback adapter mapping in `poc/tools/bench-synth/run-loopback.mjs`.
Rerun evidence: `node poc/tools/bench-synth/run-loopback.mjs` →
`OVERALL(n=40): TP=17 FP=0 FN=1 (positives=18 negatives=22 predictions=17)`,
precision 1.000, recall 0.944, F1 0.971 (baseline TP=8 FP=0 FN=10, recall
0.444, F1 0.615). `NOT_APPLICABLE` drops from 12 IDs to 2 (`TITLE_MISSING`,
`DEPRECATED_TAG`). Full record: `BENCHMARK.md` section 19.

| # | GT ID (page) | Status | Why (rerun evidence) |
|---|---|---|---|
| 1 | INLINE_EVENT_HANDLER (vulnerable/index.html) | fixed | New `inline-event-handlers` check: `review`, 1 handler; adapter maps review → GT ID. TP. |
| 2 | INLINE_SCRIPT (vulnerable/index.html) | fixed | New `inline-scripts` check: `review`, 1 inline script. TP. |
| 3 | TARGET_BLANK_NOOPENER (vulnerable/index.html) | fixed | New `target-blank-noopener` check: `review`, 1 of 1 blank links lacks noopener/noreferrer. TP. |
| 4 | IMG_ALT_MISSING (vulnerable/index.html) | fixed | New `img-alt` check: `review`, missing-alt 1 + empty-alt 1 of 2 images (empty counted, matching GT rule). TP. |
| 5 | IMG_SIZE_MISSING (vulnerable/index.html) | fixed | New `img-size` check: `review`, 2 of 2 images lack width/height. TP. |
| 6 | PASSWORD_AUTOCOMPLETE_MISSING (vulnerable/index.html) | fixed | New `password-autocomplete` check: `review`, 1 of 1 password inputs lacks autocomplete. TP. |
| 7 | META_DESCRIPTION_MISSING (vulnerable/about.html) | fixed | New `meta-description` check: `missing` on about.html. TP. |
| 8 | VIEWPORT_MISSING (vulnerable/about.html) | fixed | New `meta-viewport` check: `missing` on about.html. TP. |
| 9 | LANG_MISSING (vulnerable/about.html) | fixed | New `html-lang` check: `missing` on about.html. TP. |
| 10 | CHARSET_MISSING (vulnerable/about.html) | still-missed (sole FN) | Detection code now exists (`document-charset`), but production criterion accepts a `Content-Type` header charset while GT is meta-only; `serve.mjs` sends `charset=utf-8` header on every page, so the check reads `observed` and no prediction fires. Documented deviation in the check criterion; headerless `run-production.mjs` dump reads `missing` for the same page. Residual is criterion-vs-GT, closed only by aligning one side deliberately. |

Notes: healthy fixtures stay clean on all ten checks (FP=0 overall), so the
recall gain is not bought with false positives on this set. The nine fixed
items are detailed-projection, `scoreable: false` checks; `run-production.mjs`
still scores only its frozen two IDs (TP=2 FP=0 FN=16 unchanged) because its
adapter was not updated — see `BENCHMARK.md` section 19 caveat 3.

## Addendum 2026-12-13 — CHARSET_MISSING GT reconciliation (item 10 closed)

Item 10 is closed by amending the ground truth, not production. The
production `document-charset` criterion (accept meta **or** Content-Type
header charset) is correct; the synthetic GT definition was
under-specified (meta-only). Item 10 therefore reclassifies from
"B + criterion caveat" to a GT-definition defect. No `poc/src` change.
`juice-ground-truth.json` and `ground-truth-assets.json` are untouched.

Spec basis: the WHATWG HTML standard's encoding-determination algorithm
("determining the character encoding") treats every declaration source as
authoritative, in order: byte-order mark, transport layer (the
`Content-Type` charset parameter), then the meta prescan of the first
1024 bytes, then user override/default
(<https://html.spec.whatwg.org/multipage/parsing.html#determining-the-character-encoding>).
A header-declared page is decoded from that declaration before prescan
runs, so calling it "missing" misstates the served response. Equally, a
page with neither source has no declaration at all. The amended
definition is exactly that: **CHARSET_MISSING = no charset declaration by
meta or Content-Type header**.

Changes made:

1. `poc/tools/bench-synth/ground-truth.json` — definition sentence added;
   `vulnerable/about.html` CHARSET_MISSING `present` → `absent` (no meta,
   but `serve.mjs` sends `text/html; charset=utf-8`); healthy/about note
   updated; new `vulnerable/charset.html` entry `present`.
2. `poc/tools/bench-synth/vulnerable/charset.html` (new) — no meta
   charset, ASCII-only, otherwise compliant, so charset is its only
   planted defect.
3. `poc/tools/bench-synth/serve.mjs` — previously per-site headers only,
   with one global `.html` Content-Type for every page and no per-page
   override. Added `PAGE_CONTENT_TYPE_OVERRIDES`
   (`vulnerable/charset.html` → `text/html`, no charset parameter) and
   exported `benchContentType` / `headerDeclaresCharset`;
   `handleRequest` now uses `benchContentType`.
4. `poc/tools/bench-synth/run.mjs` — built-in analyzer takes the
   `headerCharset` flag from `serve.mjs` policy (a file alone cannot show
   its header), so static and loopback score the same transport contract.
5. `poc/tools/bench-synth/run-loopback.mjs` — adapter comment updated
   (residual-FN text removed); hardcoded `OVERALL(n=40)` label made
   dynamic. Bench `README.md` counts/notes updated to match.

Observed before/after (this reconciliation session, workspace root):

- Before: loopback `OVERALL(n=40): TP=17 FP=0 FN=1 (positives=18
  negatives=22 predictions=17)`, sole FN = CHARSET_MISSING
  (vulnerable/about.html, detected absent via header); static
  `TP=18 FP=0 FN=0 TN=22 (n=40)`, exit 0.
- After: loopback `OVERALL(n=41): TP=18 FP=0 FN=0 (positives=18
  negatives=23 predictions=18)`, precision/recall/F1 all 1.000;
  per-category `CHARSET_MISSING TP=1 FP=0 FN=0`. Static
  `TP=18 FP=0 FN=0 TN=23 (n=41)`, exit 0.
- Evidence lines (loopback): `vulnerable/charset.html`
  `signals/document-charset missing` → scored prediction
  `CHARSET_MISSING`; `vulnerable/about.html`
  `signals/document-charset observed` (header declaration, meta absent);
  `healthy/about.html` observed via meta.

Denominator honesty: positives stay 18 (the about flip and the new
charset positive cancel); n goes 40 → 41. Recall 1.000 remains a
statement about separable synthetic fixtures, not field performance
(bench README limitation stands). `NOT_APPLICABLE` remains 2 IDs
(`TITLE_MISSING`, `DEPRECATED_TAG`). Unscored production predictions go
7 → 11: the new vulnerable page adds the same four per-site header IDs
(CSP/XCTO/REFERRER/FRAME) already labeled artifact on about.html.

Residual divergences, recorded rather than hidden:

- `run-production.mjs` passes no response headers (static files), so the
  header arm is invisible there and its charset verdict on
  header-declared pages will differ from the amended definition. The
  definition is implemented by `run-loopback.mjs` (real headers) and
  `run.mjs` (serve policy import).
- BOM: the spec lists a byte-order mark as an encoding source;
  production `document-charset` does not treat BOM as a declaration and
  no BOM fixture exists. A BOM-only page would read `missing` in
  production. Known residual, out of scope for this GT fix.
- The production meta arm enforces the 1024-byte prescan window; the
  static built-in regex does not (pre-existing). Fixtures place meta
  early, so no fixture is affected.

## Addendum 2026-12-13 — BOM bench coverage (W4-70 residual closed)

The BOM residual bullet above is closed. Production now treats a
leading BOM as a charset declaration on both transports: `web-passive.mjs`
`captureHtml` keeps a UTF-8 BOM visible as U+FEFF (`ignoreBOM: true`,
with explicit UTF-16 BOM arms), and `web-signals.mjs` `selectMarkup`
credits position 0 (`charCodeAt(0) === 0xfeff`) in `document-charset`
(W4-70; previously unit-tested only). This addendum adds bench-level
coverage for that handling and amends the GT definition to match the
full WHATWG order it cites: **CHARSET_MISSING = no declaration by BOM,
meta, or Content-Type header** (any one source satisfies).

Changes made:

1. `poc/tools/bench-synth/vulnerable/bom.html` (new) — first bytes are
   a UTF-8 BOM (EF BB BF); no meta charset; otherwise compliant
   (lang/title/viewport/description), so charset is its only scored
   item.
2. `poc/tools/bench-synth/serve.mjs` — `PAGE_CONTENT_TYPE_OVERRIDES`
   gains `vulnerable/bom.html` → `text/html` (same no-charset serving
   as `charset.html`), so the BOM is the page's only declaration.
3. `poc/tools/bench-synth/ground-truth.json` — definition sentence now
   includes the BOM source; new `vulnerable/bom.html` entry
   `CHARSET_MISSING` `absent` with BOM-basis note (BOM ranks first in
   the WHATWG encoding determination, ahead of transport and prescan).
4. `poc/tools/bench-synth/run.mjs` — built-in analyzer credits a
   leading U+FEFF (index 0 after the utf8 file read) as a declaration,
   mirroring production; without this the static runner would FP the
   new entry.
5. Denominators synced: `poc/test/precision-guard.test.mjs` PG-01
   (42 entries / 24 absent / 18 present; vulnerable absent controls
   now 4), bench `README.md` counts, `run-production.mjs` /
   `run-loopback.mjs` header comments.

BOM-survival evidence (checked per path, not assumed): loopback GET
returns `bytes=1306 bodyMatchesFixture=yes` (1303-byte body + 3 BOM
bytes) and the production row reads
`signals/document-charset observed` with observedValue
"本文先頭の BOM で文字コードの宣言を確認しました（meta・ヘッダーより優先される宣言です）。";
the headerless dump path reads the file with `readFileSync(..., 'utf8')`,
which preserves the leading U+FEFF, so `run-production.mjs` also reads
observed — the BOM is visible in the fetched-file dump too, and bom.html
is TN there (no dump divergence on this page; the existing
about.html FP and charset.html TP are unchanged).

Observed after (this session, workspace root):

- Static `run.mjs`: `OVERALL TP=18 FP=0 FN=0 TN=24 (n=42)`, exit 0
  (vulnerable TN 3 → 4).
- Loopback `run-loopback.mjs`: `OVERALL(n=42): TP=18 FP=0 FN=0
  (positives=18 negatives=24 predictions=18)`, precision/recall/F1
  1.000; per-category `CHARSET_MISSING TP=1 FP=0 FN=0`.
- Production `run-production.mjs`: entry-level `TP=12 FP=1 FN=6 TN=23
  (n=42)`; overall `TP=12 FP=1 FN=6 (positives=18 negatives=24
  predictions=13)`; mappable subset `entries=26 positives=12
  negatives=14 TP=12 FP=1 FN=0`. FP=1 remains the headerless-dump
  about.html charset divergence; FN=6 remains the six
  NOT_APPLICABLE header/resource IDs on index.html.

Denominator honesty: positives stay 18 (the BOM entry is absent), n
goes 41 → 42, negatives 23 → 24. Unscored production predictions on
the new page are the same four per-site header IDs (B1 artifact), so
the loopback artifact list grows by one page. A provisional
`expect=present` pass was run before settling the entry: static TP
(built-in initially unaware of BOM), loopback `TP=18 FP=0 FN=1`,
production FN on bom.html — i.e. `present` would pin the bench against
the landed W4-70 production behavior and keep the flagship runner
permanently red, so the entry records the production/WHATWG verdict
(absent, BOM basis) instead.



