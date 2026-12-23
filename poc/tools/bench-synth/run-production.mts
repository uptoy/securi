#!/usr/bin/env node
/**
 * bench-synth production-path runner: score the synthetic HTML fixtures
 * (ground-truth.json entries; count is computed at runtime, currently
 * 42 entries = 18 present + 24 absent) through the PRODUCTION analyzer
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
 * (upgrade-insecure-requests). Prediction surface (stated, changed
 * deliberately by this adapter update): MIXED_CONTENT and
 * VULN_LIB_VERSION are predicted from the simple-mode displayed
 * checks only, exactly as before. The ten W4-25 page-attribute checks
 * below are scoreable:false and withheld from the simple projection
 * (web-mode-policy SIMPLE_IDS), so predicting them from displayed
 * checks only would make the mapping dead code. They are therefore
 * predicted from the full production check rows returned by
 * inspectPublicHtml — the same raw signal-check surface
 * run-loopback.mjs predictIds consumes (its detailed projection
 * displays every row, so raw and displayed coincide there). Scores
 * for those ten IDs are detailed-surface detection coverage, NOT
 * simple-mode displayed scores; do not quote them as the latter.
 *
 * Frozen check -> ground-truth mapping (12 IDs have a production
 * counterpart in inspectPublicHtml). Discipline follows
 * juice-adapter.mjs v2 (CHECK_TO_CATEGORY): an explicit frozen
 * table is the only bridge from check IDs to ground-truth IDs,
 * a check predicts only on its stated status (never on
 * observed / not-applicable / unverified, and never when
 * evidenceLevel is "unknown"), confidence is never upgraded, and
 * unmapped checks never predict. This table lives in bench
 * ground-truth ID space, not juice category space: the juice
 * CHECK_TO_CATEGORY table itself does not contain these ten IDs.
 * Per-check statuses are copied from run-loopback.mjs:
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
 *   inline-event-handlers review             -> INLINE_EVENT_HANDLER
 *   inline-scripts review                    -> INLINE_SCRIPT
 *   target-blank-noopener review             -> TARGET_BLANK_NOOPENER
 *   img-alt review                           -> IMG_ALT_MISSING
 *   img-size review                          -> IMG_SIZE_MISSING
 *   password-autocomplete review             -> PASSWORD_AUTOCOMPLETE_MISSING
 *   meta-description missing                 -> META_DESCRIPTION_MISSING
 *   meta-viewport missing                    -> VIEWPORT_MISSING
 *   html-lang missing                        -> LANG_MISSING
 *   document-charset missing                 -> CHARSET_MISSING
 *     Headerless-dump divergence (documented, not fitted): this
 *     static path passes NO response headers to inspectPublicHtml,
 *     so document-charset reads missing wherever no meta charset is
 *     present. run-loopback.mjs passes the live serve.mjs headers,
 *     where `Content-Type: text/html; charset=utf-8` satisfies the
 *     check (and the amended ground-truth definition). Consequences
 *     scored honestly below: TP on vulnerable/charset.html (no meta,
 *     header override also lacks charset), FP on vulnerable/about.html
 *     (ground truth absent via the serve.mjs header declaration),
 *     and an unscored prediction on vulnerable/index.html (no
 *     ground-truth entry there). vulnerable/bom.html is the exception
 *     that agrees across paths: readFileSync(..., 'utf8') preserves its
 *     leading U+FEFF, so this dump reads observed via BOM exactly like
 *     loopback, and ground truth is absent on the same BOM basis
 *     (TN here). Injecting serve.mjs headers here
 *     would turn this dump path into the loopback transport, so the
 *     divergence is reported, not papered over.
 *
 * Ground-truth scoping (run-loopback.mjs / run.mjs convention, adopted
 * by this update): a prediction is scored only for ID x page pairs
 * that have a ground-truth entry. Other production predictions are
 * printed as unscored and excluded from the scorer; they are never
 * silently counted as FP, and never hidden.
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
 *   - TITLE_MISSING / DEPRECATED_TAG still have no production check.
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
import type { ModeProjection } from '../../src/web-mode-projection.mjs';
import { computeBenchmarkMetrics } from '../../src/web-bench-metrics.mjs';
import type { BenchmarkGroundTruthItem, BenchmarkMetricsResult, BenchmarkPrediction, SeverityLevel } from '../../src/web-bench-metrics.mjs';

// web-signals.mts の PublicCheck は非公開のため、戻り値の行型から得る。
type PublicCheck = ReturnType<typeof inspectPublicHtml>[number];

const HERE = dirname(fileURLToPath(import.meta.url));

const BENCH_SEVERITY: SeverityLevel = 3;

type VersionTuple = readonly [number, number, number];

// Production component name -> vulnerable-below bound [major, minor, patch].
// Only names inspectLibraries can emit (web-signals.mjs NAMES) appear here.
const VULN_BOUNDS = new Map<string, VersionTuple>([
  ['jQuery', [3, 0, 0]],
  ['Bootstrap', [4, 0, 0]], // 3.x only in practice: no 1.x/2.x Bootstrap JS exists
  ['Lodash', [4, 17, 16]],
  ['AngularJS', [1, 6, 0]],
]);

function parseVersion(text: unknown): VersionTuple | null {
  const parts = String(text).split('.').map((p) => Number.parseInt(p, 10));
  if (parts.length !== 3) return null;
  const major: number | undefined = parts[0];
  const minor: number | undefined = parts[1];
  const patch: number | undefined = parts[2];
  if (major === undefined || minor === undefined || patch === undefined) return null;
  return Number.isInteger(major) && major >= 0 && Number.isInteger(minor) && minor >= 0 && Number.isInteger(patch) && patch >= 0
    ? [major, minor, patch]
    : null;
}

function isBelow(version: VersionTuple, bound: VersionTuple): boolean {
  for (let i = 0; i < 3; i += 1) {
    const versionPart: number | undefined = version[i];
    const boundPart: number | undefined = bound[i];
    if (versionPart === undefined || boundPart === undefined) return false;
    if (versionPart !== boundPart) return versionPart < boundPart;
  }
  return false;
}

// Frozen page-attribute mapping, copied from run-loopback.mjs
// predictIds: [production check id, ground-truth ID, predicting status].
// The status is per-check (review for presence-count checks, missing
// for declaration checks); observed / not-applicable / unverified
// never predict, per the juice-adapter v2 discipline in the header.
const PAGE_ATTRIBUTE_CHECKS = Object.freeze<readonly (readonly [string, string, string])[]>([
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

function firstById(checks: readonly PublicCheck[]): Map<string, PublicCheck> {
  const byId = new Map<string, PublicCheck>();
  for (const check of checks) {
    if (!byId.has(check.id)) byId.set(check.id, check);
  }
  return byId;
}

/**
 * Predicted ground-truth IDs for one page. mixed-content and
 * js-inventory read the simple-mode displayed checks (unchanged);
 * the ten page-attribute checks read the full production check rows
 * (see header: withheld in simple mode, same raw surface loopback
 * predicts from).
 */
function predictIds(displayedChecks: readonly PublicCheck[], allChecks: readonly PublicCheck[] = displayedChecks): { predicted: Set<string>; evidence: string[] } {
  const predicted = new Set<string>();
  const evidence: string[] = [];
  for (const check of displayedChecks) {
    if (check.id === 'mixed-content' && check.status === 'review') {
      predicted.add('MIXED_CONTENT');
      evidence.push(`mixed-content review: ${String(check.observedValue)}`);
    }
    if (check.id === 'js-inventory') {
      for (const component of check.components ?? []) {
        const bound = VULN_BOUNDS.get(component.name);
        const version = parseVersion(component.version);
        if (bound !== undefined && version !== null && isBelow(version, bound)) {
          predicted.add('VULN_LIB_VERSION');
          evidence.push(`js-inventory: ${component.name} ${component.version} below bench bound ${bound.join('.')}`);
        }
      }
    }
  }
  const byId = firstById(allChecks);
  for (const [checkId, gtId, status] of PAGE_ATTRIBUTE_CHECKS) {
    const check = byId.get(checkId);
    if (check !== undefined && check.status === status && check.evidenceLevel !== 'unknown') {
      predicted.add(gtId);
      evidence.push(`${checkId} ${status}: ${String(check.observedValue)}`);
    }
  }
  return { predicted, evidence };
}

function fmt(value: number | null): string {
  return value === null ? 'null' : value.toFixed(3);
}

function printMetrics(label: string, metrics: BenchmarkMetricsResult): void {
  const c = metrics.counts;
  console.log(`  ${label}: TP=${String(c.tpMain)} FP=${String(c.fpMain)} FN=${String(c.fnMain)} ` +
    `(positives=${String(c.positiveTotal)} negatives=${String(c.negativeTotal)} predictions=${String(c.predictionsTotal)})`);
  console.log(`  ${label} micro: precision=${fmt(metrics.micro.precision)} recall=${fmt(metrics.micro.recall)} F1=${fmt(metrics.micro.f1)}`);
  console.log(`  ${label} macro: precision=${fmt(metrics.macro.precision)} recall=${fmt(metrics.macro.recall)} F1=${fmt(metrics.macro.f1)} (categories=${String(metrics.macro.categoryCount)})`);
  console.log(`  ${label} negative: falseAlarmItems=${String(metrics.negative.falseAlarmItems)}/${String(metrics.negative.totalItems)} falsePositiveRate=${fmt(metrics.negative.falsePositiveRate)}`);
}

interface GtEntry {
  readonly id: string;
  readonly expect: string;
}

interface BenchEntry {
  readonly site: string;
  readonly page: string;
  readonly id: string;
  readonly expect: string;
}

interface PageResult {
  readonly predicted: Set<string>;
  readonly scored: Set<string>;
  readonly unscored: string[];
  readonly evidence: string[];
  readonly checks: readonly PublicCheck[];
  readonly projection: ModeProjection<PublicCheck>;
}

type Bucket = 'tp' | 'fp' | 'fn' | 'tn';

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function parseGroundTruth(value: unknown): Readonly<Record<string, Readonly<Record<string, readonly GtEntry[]>>>> {
  if (!isRecord(value)) throw new Error('ground-truth.json: top-level object missing');
  const sitesValue: unknown = value['sites'];
  if (!isRecord(sitesValue)) throw new Error('ground-truth.json: sites object missing');
  const sites: Record<string, Record<string, GtEntry[]>> = {};
  for (const [site, pages] of Object.entries(sitesValue)) {
    if (!isRecord(pages)) throw new Error(`ground-truth.json: site ${site} is not an object`);
    const sitePages: Record<string, GtEntry[]> = {};
    for (const [page, pageEntries] of Object.entries(pages)) {
      if (!Array.isArray(pageEntries)) throw new Error(`ground-truth.json: ${site}/${page} is not an array`);
      const parsed: GtEntry[] = [];
      for (const entry of pageEntries) {
        if (!isRecord(entry)) throw new Error(`ground-truth.json: ${site}/${page} entry is not an object`);
        const id: unknown = entry['id'];
        const expect: unknown = entry['expect'];
        if (typeof id !== 'string' || typeof expect !== 'string') {
          throw new Error(`ground-truth.json: ${site}/${page} entry lacks string id/expect`);
        }
        parsed.push({ id, expect });
      }
      sitePages[page] = parsed;
    }
    sites[site] = sitePages;
  }
  return sites;
}

function main(): void {
  const gtRaw: unknown = JSON.parse(readFileSync(join(HERE, 'ground-truth.json'), 'utf8'));
  const gt = parseGroundTruth(gtRaw);

  console.log('[bench-production] analyzer: poc/src/web-signals.mjs inspectPublicHtml + projectForMode(simple)');
  console.log('[bench-production] target: https://bench.example/<page> (https required for production mixed-content classification)');

  const entries: BenchEntry[] = [];
  const pageResults = new Map<string, PageResult>();
  for (const [site, pages] of Object.entries(gt)) {
    for (const [page, pageEntries] of Object.entries(pages)) {
      const html = readFileSync(join(HERE, site, page), 'utf8');
      const target = `https://bench.example/${page}`;
      const checks = inspectPublicHtml(html, { target });
      const projection = projectForMode(checks, 'simple');
      const { predicted, evidence } = predictIds(projection.displayed, checks);
      // Ground-truth scoping (loopback convention): only ID x page
      // pairs with an entry are scored; the rest are unscored extras.
      const gtIds = new Set(pageEntries.map((e) => e.id));
      const scored = new Set([...predicted].filter((id) => gtIds.has(id)));
      const unscored = [...predicted].filter((id) => !gtIds.has(id));
      pageResults.set(`${site}/${page}`, { predicted, scored, unscored, evidence, checks, projection });
      for (const entry of pageEntries) entries.push({ site, page, id: entry.id, expect: entry.expect });
    }
  }

  console.log('\n[bench-production] production checks per page (displayed/total after simple-mode projection)');
  for (const [key, r] of pageResults) {
    console.log(`  ${key} displayed=${String(r.projection.displayed.length)}/${String(r.projection.total)} withheld=${JSON.stringify(r.projection.withheldCounts)}`);
    for (const check of r.checks) {
      const extra = check.components !== undefined && check.components.length > 0 ? ` components=${JSON.stringify(check.components)}` : '';
      console.log(`    ${check.id.padEnd(18)} ${String(check.status).padEnd(12)} ${(check.observedValue ?? '').slice(0, 90)}${extra}`);
    }
    console.log(`    -> scored predictions: ${[...r.scored].join(', ') || '(none)'} (simple-mode displayed=${String(r.projection.displayed.length)}/${String(r.projection.total)}; page-attribute checks are detailed-surface, withheld in simple)`);
    if (r.unscored.length > 0) {
      console.log(`    -> unscored predictions (no ground-truth entry on this page; excluded from scorer): ${r.unscored.join(', ')}`);
    }
    for (const line of r.evidence) console.log(`       evidence: ${line}`);
  }

  // Entry-level scoring in the same shape as run.mjs.
  let tp = 0; let fp = 0; let fn = 0; let tn = 0;
  const mappableIds = new Set<string>([
    'MIXED_CONTENT', 'VULN_LIB_VERSION',
    ...PAGE_ATTRIBUTE_CHECKS.map(([, gtId]) => gtId),
  ]);
  const notApplicableIds = new Set<string>();
  const rows: Array<BenchEntry & { readonly detected: boolean; readonly bucket: Bucket }> = [];
  for (const entry of entries) {
    const pageResult: PageResult | undefined = pageResults.get(`${entry.site}/${entry.page}`);
    if (pageResult === undefined) throw new Error(`page result missing for ${entry.site}/${entry.page}`);
    const detected = pageResult.scored.has(entry.id);
    const expectedPresent = entry.expect === 'present';
    let bucket: Bucket;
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
  const groundTruth: BenchmarkGroundTruthItem[] = entries.map((e) => (e.expect === 'present'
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
  const predictions: BenchmarkPrediction[] = [];
  for (const [key, r] of pageResults) {
    for (const id of r.scored) {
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

  // Mappable-subset series: only the IDs inspectPublicHtml can express.
  const subsetGt = groundTruth.filter((g) => {
    const gtId: string | undefined = g.itemId.split('#')[1];
    return gtId !== undefined && mappableIds.has(gtId);
  });
  const subsetPred = predictions.filter((p) => mappableIds.has(p.category));
  const subsetMetrics = computeBenchmarkMetrics(subsetGt, subsetPred);

  console.log('\n[bench-production] scores (web-bench-metrics, main series)');
  console.log(`  denominators: entries=${String(entries.length)} positives=${String(metrics.counts.positiveTotal)} negatives=${String(metrics.counts.negativeTotal)} predictions(scored)=${String(metrics.counts.predictionsTotal)}`);
  printMetrics(`OVERALL(n=${String(entries.length)})`, metrics);
  console.log('  precision denominator: confirmed scored predictions judged; recall denominator: positive ground-truth items');
  console.log('  per-category (mappable IDs):');
  for (const id of [...mappableIds].sort()) {
    const c = metrics.byCategory[id] ?? { tp: 0, fp: 0, fn: 0, precision: null, recall: null, f1: null };
    console.log(`    ${id.padEnd(32)} TP=${String(c.tp)} FP=${String(c.fp)} FN=${String(c.fn)} precision=${fmt(c.precision)} recall=${fmt(c.recall)} F1=${fmt(c.f1)}`);
  }
  console.log(`  categories with no production check: precision=null recall=0.000 (never predicted; counted in FN when present)`);
  printMetrics(`SUBSET(mappable-only, entries=${String(subsetGt.length)} positives=${String(subsetMetrics.counts.positiveTotal)} negatives=${String(subsetMetrics.counts.negativeTotal)})`, subsetMetrics);
  console.log(`  entry-level (run.mjs shape): TP=${String(tp)} FP=${String(fp)} FN=${String(fn)} TN=${String(tn)} (n=${String(entries.length)})`);
  const unscoredAll = [...pageResults.values()].flatMap((r) => r.unscored);
  console.log(`  unscored production predictions (no ground-truth entry for that ID x page; excluded from scorer): ${String(unscoredAll.length)} (${unscoredAll.join(', ') || 'none'})`);
  const charsetPages = [...pageResults.entries()]
    .filter(([, r]) => r.predicted.has('CHARSET_MISSING'))
    .map(([key]) => key);
  if (charsetPages.length > 0) {
    console.log(`  charset headerless-dump divergence: CHARSET_MISSING predicted on ${charsetPages.join(', ')} (this static path passes no Content-Type header; loopback passes live headers, so vulnerable/about.html reads observed there and ground truth is absent here via the serve.mjs header — TP/FP outcome per page is in the per-entry results above)`);
  }
  console.log(`  NOT_APPLICABLE IDs (${String(notApplicableIds.size)}): ${[...notApplicableIds].sort().join(', ')}`);
  console.log('[bench-production] done. Misses above are production-coverage results, not runner failures.');
}

try {
  main();
} catch (err: unknown) {
  console.error('[bench-production] fatal:', err);
  process.exit(2);
}
