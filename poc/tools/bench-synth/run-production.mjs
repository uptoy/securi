#!/usr/bin/env node
/**
 * bench-synth production-path runner: score the synthetic HTML fixtures
 * (ground-truth.json, n=40 entries) through the PRODUCTION analyzer
 * poc/src/web-signals.mjs `inspectPublicHtml`, plus the simple-mode
 * projection poc/src/web-mode-projection.mjs `projectForMode` exactly as
 * poc/src/web-audit.mjs applies it (`projectForMode(checks, auditMode)`),
 * and compute precision/recall/F1 with poc/src/web-bench-metrics.mjs.
 *
 * This closes the gap recorded in securi-oss-audit-v2/BENCHMARK.md
 * section 4.1/6.11: run.mjs measured its built-in fallback analyzer
 * because web-signals.mjs exported no analyze/diagnose function. The
 * production entry point is inspectPublicHtml, which returns check rows
 * ({id, status, components, ...}), not finding IDs. This bench-only
 * adapter is the frozen bridge between that check space and the
 * ground-truth finding-ID space. It lives under poc/tools/bench-synth/
 * and changes no production code. No network access: inspectPublicHtml
 * is a pure string inspection; fixture URLs are never fetched.
 *
 * Production call (mirrors web-audit.mjs lines 324-340 for the default
 * simple path: no response headers in a static bench, no reference
 * callbacks needed because components ride on the check rows,
 * separateInfrastructure=false):
 *
 *   inspectPublicHtml(html, { target: `https://bench.example/${page}` })
 *   projectForMode(checks, 'simple')
 *
 * The target is https because the production mixed-content check only
 * flags HTTP asset references on HTTPS pages (web-signals.mjs
 * markupChecks: mixed stays 0 when page.protocol !== 'https:'). The
 * healthy fixture itself assumes HTTPS deployment
 * (upgrade-insecure-requests). Predictions are made from the
 * mode-projected (displayed) checks only.
 *
 * Frozen check -> ground-truth mapping (only these two IDs have a
 * production counterpart in inspectPublicHtml):
 *
 *   mixed-content status === 'review'
 *     -> MIXED_CONTENT (confirmed)
 *   js-inventory components with a version below the bench bound
 *     -> VULN_LIB_VERSION (confirmed)
 *     Bounds mirror run.mjs VULN_LIB_PATTERNS: jQuery <3.0.0,
 *     Bootstrap 3.x, Lodash <4.17.16, AngularJS <1.6.0. Production
 *     only inventories name+version; the vulnerable/healthy judgment
 *     is this adapter's threshold over the production-extracted
 *     versions (in web-audit the judgment delegates to Retire.js/KEV
 *     advisory catalogs, which this offline bench does not wire).
 *     The Bootstrap CSS reference in the fixtures is a stylesheet,
 *     not a script, so it never enters js-inventory; the jQuery
 *     script reference is what gets scored.
 *
 * Every other ground-truth ID has NO check in inspectPublicHtml and
 * is therefore never predicted (listed as NOT_APPLICABLE in the
 * output). In particular:
 *   - CSP_MISSING / XCTO_MISSING / FRAME_PROTECTION_MISSING /
 *     REFERRER_MISSING correspond to real HTTP response-header
 *     checks in poc/src/web-passive.mjs over live headers. The
 *     fixtures simulate headers with meta tags, which production
 *     never reads as headers. A static file bench cannot exercise
 *     that path; scoring them here yields honest FN, not TP.
 *   - SRI_MISSING / FORM_HTTP_ACTION have related production checks
 *     in poc/src/web-dynamic.mjs (inspectResourceLoading, also fed
 *     into web-audit checks), outside this run's scoped
 *     inspectPublicHtml path.
 *   - The remaining IDs (meta description, viewport, lang, charset,
 *     title, deprecated tags, inline handler/script, target=_blank,
 *     img alt/size, password autocomplete) have no production check.
 *
 * Scorer projection for computeBenchmarkMetrics:
 *   target           = `${site}/${page}`
 *   expectedCategory = ground-truth finding ID (present entries)
 *   expectedSeverity = 3 and prediction severity = 3 for every ID.
 *     ground-truth.json records presence only, no severity, so the
 *     main series here measures location+category detection only;
 *     severity is a fixed bench convention, not a measurement.
 *   absent entries   -> { expectedCategory: null, expectedSeverity: null }
 *     (negative items, same page target, per web-bench-metrics tests)
 *
 * Usage:
 *   node poc/tools/bench-synth/run-production.mjs
 * Exit code: 0 when the production bench ran to completion (misses
 * are expected and are results, not runner failures; this differs
 * from run.mjs), 2 on fatal error.
 */
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { inspectPublicHtml } from '../../src/web-signals.mjs';
import { projectForMode } from '../../src/web-mode-projection.mjs';
import { computeBenchmarkMetrics } from '../../src/web-bench-metrics.mjs';

const HERE = dirname(fileURLToPath(import.meta.url));

const BENCH_SEVERITY = 3;

// Production component name -> vulnerable-below bound [major, minor, patch].
// Only names inspectLibraries can emit (web-signals.mjs NAMES) appear here.
const VULN_BOUNDS = new Map([
  ['jQuery', [3, 0, 0]],
  ['Bootstrap', [4, 0, 0]], // 3.x only in practice: no 1.x/2.x Bootstrap JS exists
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

/** Predicted ground-truth IDs for one page, from displayed production checks. */
function predictIds(displayedChecks) {
  const predicted = new Set();
  const evidence = [];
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
  return { predicted, evidence };
}

function fmt(value) {
  return value === null ? 'null' : value.toFixed(3);
}

function printMetrics(label, metrics) {
  const c = metrics.counts;
  console.log(`  ${label}: TP=${c.tpMain} FP=${c.fpMain} FN=${c.fnMain} ` +
    `(positives=${c.positiveTotal} negatives=${c.negativeTotal} predictions=${c.predictionsTotal})`);
  console.log(`  ${label} micro: precision=${fmt(metrics.micro.precision)} recall=${fmt(metrics.micro.recall)} F1=${fmt(metrics.micro.f1)}`);
  console.log(`  ${label} macro: precision=${fmt(metrics.macro.precision)} recall=${fmt(metrics.macro.recall)} F1=${fmt(metrics.macro.f1)} (categories=${metrics.macro.categoryCount})`);
  console.log(`  ${label} negative: falseAlarmItems=${metrics.negative.falseAlarmItems}/${metrics.negative.totalItems} falsePositiveRate=${fmt(metrics.negative.falsePositiveRate)}`);
}

async function main() {
  const gt = JSON.parse(readFileSync(join(HERE, 'ground-truth.json'), 'utf8'));

  console.log('[bench-production] analyzer: poc/src/web-signals.mjs inspectPublicHtml + projectForMode(simple)');
  console.log('[bench-production] target: https://bench.example/<page> (https required for production mixed-content classification)');

  const entries = []; // {site, page, id, expect}
  const pageResults = new Map(); // `${site}/${page}` -> {predicted:Set, evidence, checks}
  for (const [site, pages] of Object.entries(gt.sites)) {
    for (const [page, pageEntries] of Object.entries(pages)) {
      const html = readFileSync(join(HERE, site, page), 'utf8');
      const target = `https://bench.example/${page}`;
      const checks = inspectPublicHtml(html, { target });
      const projection = projectForMode(checks, 'simple');
      const { predicted, evidence } = predictIds(projection.displayed);
      pageResults.set(`${site}/${page}`, { predicted, evidence, checks, projection });
      for (const entry of pageEntries) entries.push({ site, page, id: entry.id, expect: entry.expect });
    }
  }

  console.log('\n[bench-production] production checks per page (displayed/total after simple-mode projection)');
  for (const [key, r] of pageResults) {
    console.log(`  ${key} displayed=${r.projection.displayed.length}/${r.projection.total} withheld=${JSON.stringify(r.projection.withheldCounts)}`);
    for (const check of r.checks) {
      const extra = check.components?.length ? ` components=${JSON.stringify(check.components)}` : '';
      console.log(`    ${check.id.padEnd(18)} ${String(check.status).padEnd(12)} ${(check.observedValue ?? '').slice(0, 90)}${extra}`);
    }
    console.log(`    -> predicted: ${[...r.predicted].join(', ') || '(none)'}`);
    for (const line of r.evidence) console.log(`       evidence: ${line}`);
  }

  // Entry-level scoring in the same shape as run.mjs (n=40).
  let tp = 0; let fp = 0; let fn = 0; let tn = 0;
  const mappableIds = new Set(['MIXED_CONTENT', 'VULN_LIB_VERSION']);
  const notApplicableIds = new Set();
  const rows = [];
  for (const entry of entries) {
    const detected = pageResults.get(`${entry.site}/${entry.page}`).predicted.has(entry.id);
    const expectedPresent = entry.expect === 'present';
    let bucket;
    if (expectedPresent && detected) bucket = 'tp';
    else if (!expectedPresent && detected) bucket = 'fp';
    else if (expectedPresent && !detected) bucket = 'fn';
    else bucket = 'tn';
    if (bucket === 'tp') tp += 1;
    else if (bucket === 'fp') fp += 1;
    else if (bucket === 'fn') fn += 1;
    else tn += 1;
    if (!mappableIds.has(entry.id)) notApplicableIds.add(entry.id);
    rows.push({ ...entry, detected, bucket });
  }

  console.log('\n[bench-production] per-entry results (production predictions vs ground-truth.json)');
  for (const r of rows) {
    const mark = r.bucket === 'tp' || r.bucket === 'tn' ? 'PASS' : 'FAIL';
    const na = mappableIds.has(r.id) ? '' : ' NOT_APPLICABLE(no production check)';
    console.log(`  [${mark}] ${r.site}/${r.page} ${r.id.padEnd(32)} expect=${r.expect.padEnd(6)} detected=${r.detected ? 'present' : 'absent'}${na}`);
  }

  // Scorer projection.
  const groundTruth = entries.map((e) => (e.expect === 'present'
    ? {
      itemId: `${e.site}/${e.page}#${e.id}`,
      target: `${e.site}/${e.page}`,
      expectedCategory: e.id,
      expectedSeverity: BENCH_SEVERITY,
    }
    : {
      itemId: `${e.site}/${e.page}#${e.id}`,
      target: `${e.site}/${e.page}`,
      expectedCategory: null,
      expectedSeverity: null,
    }));
  const predictions = [];
  for (const [key, r] of pageResults) {
    for (const id of r.predicted) {
      predictions.push({
        itemId: `pred:${key}#${id}`,
        target: key,
        category: id,
        confidence: 'confirmed',
        severity: BENCH_SEVERITY,
      });
    }
  }
  const metrics = computeBenchmarkMetrics(groundTruth, predictions);

  // Mappable-subset series: only the two IDs inspectPublicHtml can express.
  const subsetGt = groundTruth.filter((g) => mappableIds.has(g.itemId.split('#')[1]));
  const subsetPred = predictions.filter((p) => mappableIds.has(p.category));
  const subsetMetrics = computeBenchmarkMetrics(subsetGt, subsetPred);

  console.log('\n[bench-production] scores (web-bench-metrics, main series)');
  printMetrics('OVERALL(n=40)', metrics);
  console.log('  per-category (mappable IDs):');
  for (const id of [...mappableIds].sort()) {
    const c = metrics.byCategory[id];
    console.log(`    ${id.padEnd(20)} TP=${c.tp} FP=${c.fp} FN=${c.fn} precision=${fmt(c.precision)} recall=${fmt(c.recall)} F1=${fmt(c.f1)}`);
  }
  console.log(`  categories with no production check: precision=null recall=0.000 (never predicted; counted in FN)`);
  printMetrics('SUBSET(mappable-only)', subsetMetrics);
  console.log(`  entry-level (run.mjs shape): TP=${tp} FP=${fp} FN=${fn} TN=${tn} (n=${entries.length})`);
  console.log(`  NOT_APPLICABLE IDs (${notApplicableIds.size}): ${[...notApplicableIds].sort().join(', ')}`);
  console.log('[bench-production] done. Misses above are production-coverage results, not runner failures.');
}

main().catch((err) => {
  console.error('[bench-production] fatal:', err);
  process.exit(2);
});
