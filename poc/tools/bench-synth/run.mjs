#!/usr/bin/env node
/**
 * bench-synth runner (static, n=63): score the synthetic fixtures in
 * ground-truth.json against the REAL production static analyzers.
 *
 * History (harness gap, AK252 fix): until this rewrite, run.mjs fell
 * back to a built-in regex analyzer because poc/src/web-signals.mjs
 * exports no `analyze`/`diagnose`/`analyzeHtml`. The AK222 measurement
 * of that fallback on n=63 was TP=18 FP=5 FN=0 TN=40,
 * precision/recall/F1 0.783/1.000/0.878 (FP on fixed-csp /
 * fixed-nosniff / fixed-referrer / fixed-inline-script /
 * fixed-img-alt-decorative). Those numbers measure the retired
 * fallback, never production. They are retained here and in
 * BENCHMARK.md / README.md as dated harness-gap history only; do not
 * quote them as a production-analyzer score. The fallback code is
 * deleted, not kept behind a flag: there is exactly one static
 * analyzer in this runner now, the production one.
 *
 * Real static entry points (no poc/src change needed):
 *   poc/src/web-signals.mjs      inspectPublicHtml(html, {target, headers})
 *   poc/src/web-dynamic.mjs      inspectResourceLoading(html, {target,
 *                                includeStaticHostNames:false,
 *                                includeDynamic:false})  // static pass only
 *   poc/src/web-mode-projection.mjs projectForMode(checks, 'simple')
 * `createWebAudit` (web-audit.mjs) is deliberately NOT used: it is a
 * transport-driven audit (runPassiveAudit, pinned readers, public-host
 * validation) with no file-static mode; loopback documents that its
 * validators refuse loopback targets before any connection. The two
 * inspect* leaves above are the same pure string inspections
 * web-audit.mjs composes (web-audit.mjs:788 wires
 * inspectResourceLoading identically), so this runner exercises real
 * production code on fixture files with no network.
 *
 * Production calls per page (mirror run-production.mjs exactly):
 *   inspectPublicHtml(html, { target: `https://bench.example/${page}`,
 *     headers: { 'content-type': benchContentType(site, page) } })
 *   inspectResourceLoading(html, { target, includeStaticHostNames: false,
 *     includeDynamic: false })
 *   projectForMode(checks, 'simple')
 * Target is https because production mixed-content only fires on
 * HTTPS pages. Headers carry ONLY the serve.mjs Content-Type for
 * that page (AK93 pass): the header-declared charset pages
 * (vulnerable/about.html) read observed exactly as on loopback,
 * while charset-override pages (charset.html / bom.html) exercise
 * meta-only / BOM-only declaration. No security headers are passed:
 * production never reads fixture meta tags as response headers, so
 * the four live-header IDs stay honest FN here (below).
 *
 * Frozen check -> ground-truth mapping (copied from
 * run-production.mjs predictIds, which copied run-loopback.mjs;
 * this file documents every choice because the bridge IS the
 * measurement boundary):
 *   mixed-content status==='review' in the SIMPLE displayed checks
 *     -> MIXED_CONTENT. Displayed-only, as in run-production.mjs.
 *     DIVERGENCE from loopback, deliberate: loopback ORs in
 *     mixed-content-extra metrics.extraHttp>0; this static path
 *     does not, so MIXED_CONTENT keeps one stated surface here.
 *   js-inventory components below bench bounds in the SIMPLE
 *     displayed checks -> VULN_LIB_VERSION. Bounds: jQuery <3.0.0,
 *     Bootstrap <4.0.0, Lodash <4.17.16, AngularJS <1.6.0. Production
 *     inventories name+version only; the vulnerable judgment is
 *     this adapter threshold (web-audit delegates it to Retire.js/
 *     KEV catalogs, unwired offline). The Bootstrap fixture ref is
 *     a stylesheet, never in js-inventory; jQuery script scores.
 *   Ten page-attribute checks from the FULL inspectPublicHtml rows
 *     (scoreable:false, withheld in simple mode; same raw surface
 *     loopback predicts from — detailed-surface coverage, NOT
 *     simple-displayed scores; evidenceLevel 'unknown' never
 *     predicts; observed/not-applicable/unverified never predict):
 *       inline-event-handlers review       -> INLINE_EVENT_HANDLER
 *       inline-scripts review              -> INLINE_SCRIPT
 *       target-blank-noopener review       -> TARGET_BLANK_NOOPENER
 *       img-alt review                     -> IMG_ALT_MISSING
 *         (production excludes role=presentation decorative empty
 *         alt; the built-in flagged fixed-img-alt-decorative, FP)
 *       img-size review                    -> IMG_SIZE_MISSING
 *       password-autocomplete review       -> PASSWORD_AUTOCOMPLETE_MISSING
 *       meta-description missing           -> META_DESCRIPTION_MISSING
 *       meta-viewport missing              -> VIEWPORT_MISSING
 *       html-lang missing                  -> LANG_MISSING
 *       document-charset missing           -> CHARSET_MISSING
 *         (meta-or-header-or-BOM per amended GT; header here is the
 *         Content-Type-only pass above; BOM rides in the file read)
 *   sri-coverage review AND metrics.missing>0 -> SRI_MISSING
 *     (frozen GT = integrity attribute absent. Production review is
 *     broader: invalid/unmatchable/no-cors also review. A review
 *     with missing=0 is suppressed AND labelled adapter-note, never
 *     silently TN — live case: healthy/index.html unmatchable=2.)
 *   mixed-content-extra metrics.form>0 (no status condition)
 *     -> FORM_HTTP_ACTION.
 * Both resource checks are detailed-surface too (withheld in
 * simple), predicted from full inspectResourceLoading static rows.
 *
 * Never predicted (6 NOT_APPLICABLE IDs; rows still scored):
 *   CSP_MISSING / XCTO_MISSING / FRAME_PROTECTION_MISSING /
 *   REFERRER_MISSING — live response-header checks (web-passive /
 *   web-detailed-response over loopback headers in
 *   run-loopback.mjs). No static-file counterpart exists; their
 *   vulnerable/index.html present entries are honest FN=4, and
 *   their absent entries (healthy + fixed-* header pages) read TN
 *   by absence, NOT by any header being seen — the fixed-* header
 *   fixes live only in serve.mjs PAGE_HEADER_OVERRIDES response
 *   headers, invisible to a file-static runner. Loopback scores
 *   them for real.
 *   TITLE_MISSING / DEPRECATED_TAG — no production check exists;
 *   absent controls on both sites, TN by absence.
 *
 * Ground-truth scoping (run-loopback/run-production convention):
 * a prediction scores only for ID x page pairs WITH a ground-truth
 * entry. Other production predictions print as unscored (sorted,
 * counted), excluded from every score below, never hidden.
 *
 * Scores printed every run (never quote the subsets without the
 * overall): OVERALL n=63 (all entries, this runner's native
 * per-entry TP/FP/FN/TN shape), per-site, SUBSET-ORIGINAL
 * (pre-AK220 12-ID mappable: entries/positives counted at runtime,
 * currently 40/12) and SUBSET-EXTENDED (AK220 14-ID = original +
 * SRI_MISSING + FORM_HTTP_ACTION, currently 46/14). Subset counts
 * use the identical bucket logic restricted to subset IDs and
 * cross-checked against run-production.mjs computeBenchmarkMetrics
 * entry counts. Unmappable-ID FNs live only in OVERALL.
 *
 * Usage:
 *   node poc/tools/bench-synth/run.mjs
 * Exit code: 0 when the bench ran to completion (misses are
 * coverage results, as in run-production/run-loopback; this
 * replaces the fallback runner's exit-1-on-mismatch, which would
 * be permanently red on the four principled FN), 2 on fatal error.
 * No network: fixture URLs (cdn.example.com etc.) are never fetched.
 */
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { inspectPublicHtml } from '../../src/web-signals.mjs';
import { inspectResourceLoading } from '../../src/web-dynamic.mjs';
import { projectForMode } from '../../src/web-mode-projection.mjs';
import { benchContentType } from './serve.mjs';

const HERE = dirname(fileURLToPath(import.meta.url));

// Production component name -> vulnerable-below bound [major, minor, patch].
// Only names the production JS inventory can emit appear here.
const VULN_BOUNDS = new Map([
  ['jQuery', [3, 0, 0]],
  ['Bootstrap', [4, 0, 0]],
  ['Lodash', [4, 17, 16]],
  ['AngularJS', [1, 6, 0]],
]);

function parseVersion(text) {
  const parts = String(text).split('.').map((p) => Number.parseInt(p, 10));
  return parts.length === 3 && parts.every((n) => Number.isInteger(n) && n >= 0) ? parts : null;
}

function isBelow(version, bound) {
  for (let i = 0; i < 3; i += 1) {
    if (version[i] !== bound[i]) return version[i] < bound[i];
  }
  return false;
}

// Frozen page-attribute mapping: [production check id, ground-truth
// ID, predicting status]. Copied from run-production.mjs.
const PAGE_ATTRIBUTE_CHECKS = Object.freeze([
  ['inline-event-handlers', 'INLINE_EVENT_HANDLER', 'review'],
  ['inline-scripts', 'INLINE_SCRIPT', 'review'],
  ['target-blank-noopener', 'TARGET_BLANK_NOOPENER', 'review'],
  ['img-alt', 'IMG_ALT_MISSING', 'review'],
  ['img-size', 'IMG_SIZE_MISSING', 'review'],
  ['password-autocomplete', 'PASSWORD_AUTOCOMPLETE_MISSING', 'review'],
  ['meta-description', 'META_DESCRIPTION_MISSING', 'missing'],
  ['meta-viewport', 'VIEWPORT_MISSING', 'missing'],
  ['html-lang', 'LANG_MISSING', 'missing'],
  ['document-charset', 'CHARSET_MISSING', 'missing'],
]);

// Mappable IDs. ORIGINAL is the pre-AK220 12-ID subset (denominator
// retained verbatim every run); EXTENDED adds SRI_MISSING and
// FORM_HTTP_ACTION. Everything else is NOT_APPLICABLE.
const ORIGINAL_MAPPABLE_IDS = Object.freeze(new Set([
  'MIXED_CONTENT', 'VULN_LIB_VERSION',
  ...PAGE_ATTRIBUTE_CHECKS.map(([, gtId]) => gtId),
]));
const EXTENDED_MAPPABLE_IDS = Object.freeze(new Set([
  ...ORIGINAL_MAPPABLE_IDS, 'SRI_MISSING', 'FORM_HTTP_ACTION',
]));

function firstById(checks) {
  const byId = new Map();
  for (const check of checks) {
    if (!byId.has(check.id)) byId.set(check.id, check);
  }
  return byId;
}

/**
 * Predicted ground-truth IDs for one page — logic copied from
 * run-production.mjs predictIds: mixed-content and js-inventory read
 * the simple-mode displayed checks only; the ten page-attribute
 * checks read the full production signal rows; the two resource
 * checks read the full inspectResourceLoading static rows.
 */
function predictIds(displayedChecks, allChecks = displayedChecks, resourceChecks = []) {
  const predicted = new Set();
  const evidence = [];
  const notes = [];
  for (const check of displayedChecks) {
    if (check.id === 'mixed-content' && check.status === 'review') {
      predicted.add('MIXED_CONTENT');
      evidence.push(`mixed-content review: ${check.observedValue}`);
    }
    if (check.id === 'js-inventory') {
      for (const component of check.components ?? []) {
        const bound = VULN_BOUNDS.get(component.name);
        const version = parseVersion(component.version);
        if (bound && version && isBelow(version, bound)) {
          predicted.add('VULN_LIB_VERSION');
          evidence.push(`js-inventory: ${component.name} ${component.version} below bench bound ${bound.join('.')}`);
        }
      }
    }
  }
  const byId = firstById(allChecks);
  for (const [checkId, gtId, status] of PAGE_ATTRIBUTE_CHECKS) {
    const check = byId.get(checkId);
    if (check?.status === status && check.evidenceLevel !== 'unknown') {
      predicted.add(gtId);
      evidence.push(`${checkId} ${status}: ${check.observedValue}`);
    }
  }
  const resource = firstById(resourceChecks);
  const sri = resource.get('sri-coverage');
  let sriSuppressedReviews = 0;
  if (sri?.status === 'review' && (sri.metrics?.missing ?? 0) > 0) {
    predicted.add('SRI_MISSING');
    evidence.push(`sri-coverage review, missing=${sri.metrics.missing}: ${sri.observedValue}`);
  } else if (sri?.status === 'review' && (sri.metrics?.missing ?? 0) === 0) {
    // Frozen-definition narrowing made visible: production review
    // also fires on invalid/unmatchable/no-cors tallies, which the
    // GT definition (integrity attribute absent) does not count.
    const invalid = sri.metrics?.invalid ?? 0;
    const unmatchable = sri.metrics?.unmatchable ?? 0;
    const noCors = sri.metrics?.noCors ?? 0;
    if (invalid + unmatchable + noCors > 0) {
      sriSuppressedReviews += 1;
      notes.push(`SRI_MISSING not predicted: production sri-coverage review rests on non-missing tallies (invalid=${invalid}, unmatchable=${unmatchable}, noCors=${noCors}) suppressed by the frozen adapter rule metrics.missing>0 (GT definition = integrity attribute absent; production review is broader)`);
    }
  }
  const mixedExtra = resource.get('mixed-content-extra');
  if ((mixedExtra?.metrics?.form ?? 0) > 0) {
    predicted.add('FORM_HTTP_ACTION');
    evidence.push(`mixed-content-extra form bucket=${mixedExtra.metrics.form}`);
  }
  return { predicted, evidence, notes, sriSuppressedReviews };
}

function metricsFor({ tp, fp, fn }) {
  const precision = tp + fp === 0 ? 1 : tp / (tp + fp);
  const recall = tp + fn === 0 ? 1 : tp / (tp + fn);
  const f1 = precision + recall === 0 ? 0 : (2 * precision * recall) / (precision + recall);
  return { precision, recall, f1 };
}

function bucketFor(expectedPresent, actualPresent) {
  if (expectedPresent && actualPresent) return 'tp';
  if (!expectedPresent && actualPresent) return 'fp';
  if (expectedPresent && !actualPresent) return 'fn';
  return 'tn';
}

function subsetCounts(entries, pageResults, mappableIds) {
  const counts = { tp: 0, fp: 0, fn: 0, tn: 0, total: 0, positives: 0, negatives: 0 };
  for (const entry of entries) {
    if (!mappableIds.has(entry.id)) continue;
    const detected = pageResults.get(`${entry.site}/${entry.page}`).scored.has(entry.id);
    const bucket = bucketFor(entry.expect === 'present', detected);
    counts[bucket]++;
    counts.total++;
    if (entry.expect === 'present') counts.positives++;
    else counts.negatives++;
  }
  return counts;
}

function main() {
  const gt = JSON.parse(readFileSync(join(HERE, 'ground-truth.json'), 'utf8'));

  console.log('[bench-synth] analyzer: poc/src/web-signals.mjs inspectPublicHtml + poc/src/web-dynamic.mjs inspectResourceLoading(static, includeDynamic:false) + projectForMode(simple)');
  console.log('[bench-synth] target: https://bench.example/<page> (https required for production mixed-content classification); headers: Content-Type only via benchContentType (AK93 pass, no security headers)');
  console.log('[bench-synth] history: pre-AK252 this runner measured a built-in fallback analyzer (n=63 TP=18 FP=5 FN=0 TN=40, P/R/F1 0.783/1.000/0.878, AK222 rerun) because web-signals.mjs exports no analyze/diagnose; that series is harness-gap history, not production. The fallback is deleted.');

  const entries = []; // {site, page, id, expect}
  const pageResults = new Map(); // `${site}/${page}` -> result
  for (const [site, pages] of Object.entries(gt.sites)) {
    for (const [page, pageEntries] of Object.entries(pages)) {
      const html = readFileSync(join(HERE, site, page), 'utf8');
      const target = `https://bench.example/${page}`;
      const checks = inspectPublicHtml(html, { target, headers: { 'content-type': benchContentType(site, page) } });
      const resourceChecks = inspectResourceLoading(html, {
        target, includeStaticHostNames: false, includeDynamic: false,
      });
      const projection = projectForMode(checks, 'simple');
      const { predicted, evidence, notes, sriSuppressedReviews } = predictIds(projection.displayed, checks, resourceChecks);
      // Ground-truth scoping: only ID x page pairs with an entry are
      // scored; the rest print as unscored extras, never hidden.
      const gtIds = new Set(pageEntries.map((e) => e.id));
      const scored = new Set([...predicted].filter((id) => gtIds.has(id)));
      const unscored = [...predicted].filter((id) => !gtIds.has(id)).sort();
      pageResults.set(`${site}/${page}`, {
        predicted, scored, unscored, evidence, notes, sriSuppressedReviews,
        checks, resourceChecks, projection,
      });
      for (const entry of pageEntries) entries.push({ site, page, id: entry.id, expect: entry.expect });
    }
  }

  console.log('\n[bench-synth] production checks per page (displayed/total after simple-mode projection)');
  for (const [key, r] of pageResults) {
    console.log(`  ${key} displayed=${r.projection.displayed.length}/${r.projection.total} withheld=${JSON.stringify(r.projection.withheldCounts)}`);
    for (const check of r.checks) {
      const extra = check.components?.length ? ` components=${JSON.stringify(check.components)}` : '';
      console.log(`    ${check.id.padEnd(18)} ${String(check.status).padEnd(12)} ${(check.observedValue ?? '').slice(0, 90)}${extra}`);
    }
    for (const id of ['sri-coverage', 'mixed-content-extra']) {
      const check = r.resourceChecks.find((c) => c.id === id);
      console.log(`    resource/${id.padEnd(15)} ${String(check?.status).padEnd(12)} metrics=${JSON.stringify(check?.metrics ?? {})}`);
    }
    console.log(`    -> scored predictions: ${[...r.scored].sort().join(', ') || '(none)'} (simple-mode displayed=${r.projection.displayed.length}/${r.projection.total}; page-attribute + sri-coverage/mixed-content-extra checks are detailed-surface, withheld in simple)`);
    if (r.unscored.length) {
      console.log(`    -> unscored predictions (no ground-truth entry on this page; excluded from scorer): ${r.unscored.join(', ')}`);
    }
    for (const line of r.evidence) console.log(`       evidence: ${line}`);
    for (const line of r.notes ?? []) console.log(`       adapter-note: ${line}`);
  }

  let tp = 0; let fp = 0; let fn = 0; let tn = 0;
  const perSite = {};
  const notApplicableIds = new Set();
  const rows = [];
  for (const entry of entries) {
    const detected = pageResults.get(`${entry.site}/${entry.page}`).scored.has(entry.id);
    const bucket = bucketFor(entry.expect === 'present', detected);
    if (!perSite[entry.site]) perSite[entry.site] = { tp: 0, fp: 0, fn: 0, tn: 0 };
    perSite[entry.site][bucket]++;
    if (bucket === 'tp') tp += 1;
    else if (bucket === 'fp') fp += 1;
    else if (bucket === 'fn') fn += 1;
    else tn += 1;
    if (!EXTENDED_MAPPABLE_IDS.has(entry.id)) notApplicableIds.add(entry.id);
    rows.push({ ...entry, detected, bucket });
  }

  console.log('\n[bench-synth] per-entry results (production predictions vs ground-truth.json)');
  for (const r of rows) {
    const mark = r.bucket === 'tp' || r.bucket === 'tn' ? 'PASS' : 'FAIL';
    const na = EXTENDED_MAPPABLE_IDS.has(r.id) ? '' : ' NOT_APPLICABLE(no production check)';
    console.log(`  [${mark}] ${r.site}/${r.page} ${r.id.padEnd(32)} expect=${r.expect.padEnd(6)} detected=${r.detected ? 'present' : 'absent'}${na}`);
  }

  console.log('\n[bench-synth] scores');
  for (const [site, s] of Object.entries(perSite)) {
    const m = metricsFor(s);
    console.log(`  ${site.padEnd(12)} TP=${s.tp} FP=${s.fp} FN=${s.fn} TN=${s.tn}  precision=${m.precision.toFixed(3)} recall=${m.recall.toFixed(3)} F1=${m.f1.toFixed(3)}`);
  }
  const overall = metricsFor({ tp, fp, fn });
  console.log(`  ${'OVERALL'.padEnd(12)} TP=${tp} FP=${fp} FN=${fn} TN=${tn} (n=${entries.length})  precision=${overall.precision.toFixed(3)} recall=${overall.recall.toFixed(3)} F1=${overall.f1.toFixed(3)}`);
  for (const [label, subset] of [
    [`SUBSET-ORIGINAL(pre-AK220 12-ID)`, subsetCounts(entries, pageResults, ORIGINAL_MAPPABLE_IDS)],
    [`SUBSET-EXTENDED(AK220 14-ID +SRI_MISSING+FORM_HTTP_ACTION)`, subsetCounts(entries, pageResults, EXTENDED_MAPPABLE_IDS)],
  ]) {
    const m = metricsFor(subset);
    console.log(`  ${label.padEnd(12)} TP=${subset.tp} FP=${subset.fp} FN=${subset.fn} TN=${subset.tn} (entries=${subset.total} positives=${subset.positives} negatives=${subset.negatives})  precision=${m.precision.toFixed(3)} recall=${m.recall.toFixed(3)} F1=${m.f1.toFixed(3)}`);
  }
  const sriSuppressedTotal = [...pageResults.values()].reduce((sum, r) => sum + (r.sriSuppressedReviews ?? 0), 0);
  console.log(`  SRI adapter narrowing: production sri-coverage reviews suppressed by the frozen missing>0 rule on ${sriSuppressedTotal} page(s) (see adapter-note lines; healthy SRI TN-by-narrowing, PRODPATH-GAP §3.4)`);
  const unscoredAll = [...pageResults.values()].flatMap((r) => r.unscored);
  console.log(`  unscored production predictions (no ground-truth entry for that ID x page; excluded from scorer): ${unscoredAll.length} (${unscoredAll.join(', ') || 'none'})`);
  console.log(`  NOT_APPLICABLE IDs (${notApplicableIds.size}): ${[...notApplicableIds].sort().join(', ')} (CSP_MISSING/XCTO_MISSING/FRAME_PROTECTION_MISSING/REFERRER_MISSING need live response headers — loopback only; absent entries for these IDs here are TN by absence, never by a header seen. TITLE_MISSING/DEPRECATED_TAG have no production check.)`);
  console.log('[bench-synth] done. Misses above are production-coverage results, not runner failures (exit 0; differs from the retired fallback runner).');
}

main();
