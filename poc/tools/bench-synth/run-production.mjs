#!/usr/bin/env node
/**
 * bench-synth production-path runner (AK304 successor): score the
 * synthetic HTML fixtures (ground-truth.json entries; count computed
 * at runtime, currently 63 entries = 18 present + 45 absent) through
 * the PRODUCTION factory poc/src/web-audit.mjs `createWebAudit` in
 * explicit detailed + public mode over real loopback HTTP, and
 * compute precision/recall/F1 with poc/src/web-bench-metrics.mjs.
 *
 * This file replaces the pre-AK304 static-file runner. That runner
 * inspected fixture strings only (inspectPublicHtml +
 * inspectResourceLoading static rows), so the four header IDs
 * (CSP_MISSING, XCTO_MISSING, FRAME_PROTECTION_MISSING,
 * REFERRER_MISSING) had no live response headers to read and stayed
 * honest FN (TP14 FP0 FN4 TN45 overall). The AK295 prototype
 * (/tmp/securi-wave/AK295-prod-http/run-prod-http.mjs + REPORT.md)
 * proved the HTTP design below reaches TP18 FP0 FN0 TN45 at identical
 * GT/scorer/subsets; AK304 adopts it as the run-production successor
 * under the AK295 adoption conditions. run-loopback.mjs remains as
 * the HTTP witness through the next bench revision.
 *
 * Design (AK295, ported verbatim in mechanics):
 *   serve.mjs on 127.0.0.1 (ephemeral port) -> per page: direct
 *   loopback GET (fidelity probe + live headers/body) -> production
 *   factory in full mode:
 *
 *   createWebAudit({ allowedHosts: ['bench.example'],
 *     transport, mail/dns stubs, disabled asset/page readers })
 *   audit('https://bench.example/', { auditMode: 'detailed',
 *     publicOnly: true })
 *
 * Detailed+publicOnly is required: detailed without publicOnly
 * throws host-not-allowed for non-own hosts (web-audit.mjs gating).
 *
 * Transport seam (only injection): createWebAudit calls
 * transport(canonical, opts); the wrapper forwards every callback
 * untouched to runPassiveAudit and adds loopback's resolver /
 * httpsRequest doubles (same semantics as run-loopback.mjs):
 * resolver returns a synthetic pinned address and never queries DNS;
 * httpsRequest ignores the pinned address/port 443 and GETs
 * 127.0.0.1:<ephemeral>/<site>/<page>. One factory per page binds
 * the translator to that page's mapped path. mail/dns return [];
 * pinned asset/page readers throw before any dial, so asset stages
 * degrade to unverified rows. Every socket: 127.0.0.1.
 *
 * Root-only logical target: parsePublicAuditTarget (web-passive.mjs)
 * accepts only https://host/, so per-page /<page> targets fail
 * invalid-target. The logical target is https://bench.example/ for
 * every page; per-page factories carry the page binding. Scored
 * checks key on protocol/origin and every fixture sits in the root
 * directory, so resolution is unchanged (run-loopback.mjs audits
 * the root URL for the same reason).
 *
 * SECURI_OWN_HOST: createWebAudit calls getOwnTarget() per audit
 * (ownPage determination) and throws when the variable is unset.
 * This runner defaults it to own.example (never bench.example)
 * before any audit call, so ownPage stays false and the bench
 * target takes the public path. Documented default per AK295
 * adoption conditions; a pre-set SECURI_OWN_HOST is left untouched.
 *
 * Scoring = pre-AK304 predictIds rules verbatim over the detailed
 * report rows (MIXED from mixed-content review only; VULN bench
 * bounds; 10 page-attribute checks with the evidenceLevel gate;
 * SRI missing>0 narrowing; FORM from the form bucket), EXTENDED
 * with header-4 over the live response:
 *   csp check missing|review      -> CSP_MISSING
 *   nosniff check missing|review  -> XCTO_MISSING
 *   referrer check missing|review -> REFERRER_MISSING
 *   no X-Frame-Options header AND live CSP lacks frame-ancestors
 *                                 -> FRAME_PROTECTION_MISSING
 *     (loopback header-presence predicate over live probe headers;
 *      the passive frame row / detailed frame-options row are drift
 *      diagnostics, never predicted from).
 * Two diagnostics are computed but never scored: the loopback
 * OR-rule for MIXED_CONTENT (extraHttp>0) and the passive frame-row
 * rule for FRAME_PROTECTION_MISSING. GT scoping + severity-3 scorer
 * projection are identical to the static runner and run-loopback.mjs
 * (target `${site}/${page}`, expected/prediction severity 3, absent
 * entries as null-category negatives).
 *
 * Subsets printed every run (denominators unchanged): OVERALL
 * (all entries, currently n=63), SUBSET-ORIGINAL (pre-AK220 12-ID,
 * 40 entries / 12 positives), SUBSET-EXTENDED (AK220 14-ID, 46 / 14),
 * SUBSET-FULL (18-ID incl. header-4, 59 / 18). TITLE_MISSING and
 * DEPRECATED_TAG still have no production check (NOT_APPLICABLE).
 * VULN bounds mirror run.mjs: jQuery <3.0.0, Bootstrap <4.0.0,
 * Lodash <4.17.16, AngularJS <1.6.0 (adapter thresholds over
 * production-extracted versions; no advisory catalog is wired).
 * Per-site-header artifact (B1): serve.mjs sends security headers
 * per site, so header-4 predicts on every vulnerable/* page while
 * ground-truth.json carries header-4 entries only on index.html;
 * those predictions print as unscored and are labeled, never FP.
 *
 * Determinism: the ephemeral port and all durations are omitted
 * from output, so repeat runs are byte-identical (the AK295
 * prototype differed only in port + durationMs/wallMs lines).
 *
 * Precondition (scripted, AK295 condition): before auditing, this
 * runner refuses to start while another node bench process
 * (bench-synth run/serve) is running, excluding itself and its
 * ancestors; exit 3 then. Operators should still confirm with
 * `ps aux | grep -E 'bench-synth/(run|serve)' | grep -v grep`
 * before each run. All traffic stays on 127.0.0.1; fixture URLs
 * (cdn.example.com etc.) are never fetched.
 *
 * Usage:
 *   node poc/tools/bench-synth/run-production.mjs
 * Exit codes: 0 = ran to completion (misses are results, not
 * runner failures), 2 = fatal error, 3 = precondition failed
 * (another bench running).
 */
import { execFileSync } from 'node:child_process';
import { EventEmitter } from 'node:events';
import { readFileSync } from 'node:fs';
import { get as httpGet } from 'node:http';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createWebAudit } from '../../src/web-audit.mjs';
import { cspDirectiveNames, runPassiveAudit } from '../../src/web-passive.mjs';
import { computeBenchmarkMetrics } from '../../src/web-bench-metrics.mjs';
import { startBenchServer } from './serve.mjs';

const HERE = dirname(fileURLToPath(import.meta.url));

const BENCH_SEVERITY = 3;
const LOGICAL_HOST = 'bench.example';
const PINNED_ADDRESS = '93.184.216.34';
const NO_FRAME_DECLARATION = 'この応答に宣言はありません。';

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

/** One real loopback GET. Headers keep Node's lowercase/incoming shape. */
function loopbackGet(url) {
  return new Promise((resolvePromise, rejectPromise) => {
    const req = httpGet(url, { agent: false }, (res) => {
      const chunks = [];
      res.on('data', (chunk) => chunks.push(chunk));
      res.on('end', () => resolvePromise({
        status: res.statusCode,
        headers: res.headers,
        bodyText: Buffer.concat(chunks).toString('utf8'),
      }));
      res.on('error', rejectPromise);
    });
    req.on('error', rejectPromise);
  });
}

/** Same translator double as run-loopback.mjs (copied semantics). */
function createLoopbackTranslator(origin, mappedPath) {
  return (_options, callback) => {
    const req = new EventEmitter();
    req.end = () => {
      loopbackGet(origin + mappedPath).then(({ status, headers, bodyText }) => {
        const body = Buffer.from(bodyText, 'utf8');
        callback({
          statusCode: status,
          headers,
          complete: true,
          socket: {
            authorized: false,
            getProtocol: () => undefined,
            getCipher: () => null,
            getPeerCertificate: () => undefined,
            getPeerX509Certificate: () => undefined,
          },
          destroy() {},
          async *[Symbol.asyncIterator]() {
            yield body;
          },
        });
      }).catch((err) => req.emit('error', err));
    };
    req.destroy = () => req;
    return req;
  };
}

const makeResolverDouble = () => ({
  cancel() {},
  resolve4: async () => [PINNED_ADDRESS],
});

// Frozen page-attribute mapping, copied from run-loopback.mjs
// predictIds: [production check id, ground-truth ID, predicting status].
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
const ORIGINAL_MAPPABLE_IDS = Object.freeze(new Set([
  'MIXED_CONTENT', 'VULN_LIB_VERSION',
  ...PAGE_ATTRIBUTE_CHECKS.map(([, gtId]) => gtId),
]));
const EXTENDED_MAPPABLE_IDS = Object.freeze(new Set([
  ...ORIGINAL_MAPPABLE_IDS, 'SRI_MISSING', 'FORM_HTTP_ACTION',
]));
const HEADER4_IDS = Object.freeze([
  'CSP_MISSING', 'XCTO_MISSING', 'FRAME_PROTECTION_MISSING', 'REFERRER_MISSING',
]);
const FULL_MAPPABLE_IDS = Object.freeze(new Set([
  ...EXTENDED_MAPPABLE_IDS, ...HEADER4_IDS,
]));
const PER_SITE_HEADER_IDS = HEADER4_IDS;

function firstById(checks) {
  const byId = new Map();
  for (const check of checks ?? []) {
    if (!byId.has(check.id)) byId.set(check.id, check);
  }
  return byId;
}

/**
 * Production predictIds (pre-AK304 rules verbatim over the detailed
 * report rows) extended with header-4 over the live probe headers.
 * Returns scored predictions plus diagnostics (loopback OR-rule
 * MIXED, passive-frame-row rule) that never enter the scorer.
 */
function predictIds(reportChecks, liveHeaders) {
  const predicted = new Set();
  const evidence = [];
  const notes = [];
  const diagnostics = [];
  let sriSuppressedReviews = 0;
  const byId = firstById(reportChecks);

  // --- header-4 extension (live HTTP response) ---
  if (['missing', 'review'].includes(byId.get('csp')?.status)) {
    predicted.add('CSP_MISSING');
    evidence.push(`csp ${byId.get('csp').status}: ${byId.get('csp').observedValue}`);
  }
  if (['missing', 'review'].includes(byId.get('nosniff')?.status)) {
    predicted.add('XCTO_MISSING');
    evidence.push(`nosniff ${byId.get('nosniff').status}: ${byId.get('nosniff').observedValue}`);
  }
  if (['missing', 'review'].includes(byId.get('referrer')?.status)) {
    predicted.add('REFERRER_MISSING');
    evidence.push(`referrer ${byId.get('referrer').status}: ${byId.get('referrer').observedValue}`);
  }
  const cspNames = cspDirectiveNames(liveHeaders?.['content-security-policy']);
  const xfoPresent = Object.hasOwn(liveHeaders, 'x-frame-options');
  if (!xfoPresent && !cspNames.has('frame-ancestors')) {
    predicted.add('FRAME_PROTECTION_MISSING');
    evidence.push('frame: no X-Frame-Options header and live CSP header has no frame-ancestors');
  }
  const frameRow = byId.get('frame');
  const frameOptionsRow = byId.get('frame-options');
  if (frameRow) {
    const rowPredicts = frameRow.status === 'review';
    const headerPredicts = predicted.has('FRAME_PROTECTION_MISSING');
    diagnostics.push(`frame-row diagnostic: passive frame status=${frameRow.status} rowPredicts=${rowPredicts} headerPredicate=${headerPredicts} agree=${rowPredicts === headerPredicts}`);
    if (rowPredicts !== headerPredicts) {
      notes.push(`frame row/header divergence: passive frame row status=${frameRow.status} observedValue=${JSON.stringify(frameRow.observedValue)} (scored prediction follows the live-header predicate, as on loopback)`);
    }
  }
  if (frameOptionsRow) {
    const rowSaysNoDeclaration = frameOptionsRow.observedValue === NO_FRAME_DECLARATION;
    if (rowSaysNoDeclaration === xfoPresent) {
      notes.push(`frame-options row/header mismatch: X-Frame-Options header present=${xfoPresent} but detailed row observedValue=${JSON.stringify(frameOptionsRow.observedValue)} (prediction follows the header, not the row wording)`);
    }
  }

  // --- production rules (pre-AK304 predictIds verbatim) ---
  const mixed = byId.get('mixed-content');
  if (mixed?.status === 'review') {
    predicted.add('MIXED_CONTENT');
    evidence.push(`mixed-content review: ${mixed.observedValue}`);
  }
  const mixedExtra = byId.get('mixed-content-extra');
  const loopbackOrPredicts = mixed?.status === 'review' || (mixedExtra?.metrics?.extraHttp ?? 0) > 0;
  diagnostics.push(`mixed-content diagnostic: productionRule=${predicted.has('MIXED_CONTENT')} loopbackOrRule=${loopbackOrPredicts} extraHttp=${mixedExtra?.metrics?.extraHttp ?? '?'} agree=${predicted.has('MIXED_CONTENT') === loopbackOrPredicts}`);

  for (const component of byId.get('js-inventory')?.components ?? []) {
    const bound = VULN_BOUNDS.get(component.name);
    const version = parseVersion(component.version);
    if (bound && version && isBelow(version, bound)) {
      predicted.add('VULN_LIB_VERSION');
      evidence.push(`js-inventory: ${component.name} ${component.version} below bench bound ${bound.join('.')}`);
    }
  }
  for (const [checkId, gtId, status] of PAGE_ATTRIBUTE_CHECKS) {
    const check = byId.get(checkId);
    if (check?.status === status && check.evidenceLevel !== 'unknown') {
      predicted.add(gtId);
      evidence.push(`${checkId} ${status}: ${check.observedValue}`);
    }
  }
  const sri = byId.get('sri-coverage');
  if (sri?.status === 'review' && (sri.metrics?.missing ?? 0) > 0) {
    predicted.add('SRI_MISSING');
    evidence.push(`sri-coverage review, missing=${sri.metrics.missing}: ${sri.observedValue}`);
  } else if (sri?.status === 'review' && (sri.metrics?.missing ?? 0) === 0) {
    const invalid = sri.metrics?.invalid ?? 0;
    const unmatchable = sri.metrics?.unmatchable ?? 0;
    const noCors = sri.metrics?.noCors ?? 0;
    if (invalid + unmatchable + noCors > 0) {
      sriSuppressedReviews += 1;
      notes.push(`SRI_MISSING not predicted: production sri-coverage review rests on non-missing tallies (invalid=${invalid}, unmatchable=${unmatchable}, noCors=${noCors}) suppressed by the frozen adapter rule metrics.missing>0 (GT definition = integrity attribute absent; production review is broader)`);
    }
  }
  if ((mixedExtra?.metrics?.form ?? 0) > 0) {
    predicted.add('FORM_HTTP_ACTION');
    evidence.push(`mixed-content-extra form bucket=${mixedExtra.metrics.form}`);
  }
  return { predicted, evidence, notes, diagnostics, sriSuppressedReviews };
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

/**
 * Scripted no-bench precondition: pids of other node bench processes
 * (bench-synth run/serve), excluding this process and its ancestors
 * (the launching shell/sequence cannot false-positive). Returns null
 * when ps is unavailable.
 */
function findOtherBenchPids() {
  let out;
  try {
    out = execFileSync('ps', ['-ax', '-o', 'pid=,ppid=,command='], {
      encoding: 'utf8', maxBuffer: 16 * 1024 * 1024,
    });
  } catch {
    return null;
  }
  const rows = [];
  const ppidOf = new Map();
  for (const line of out.split('\n')) {
    const m = line.trim().match(/^(\d+)\s+(\d+)\s+(.*)$/);
    if (!m) continue;
    const pid = Number(m[1]);
    ppidOf.set(pid, Number(m[2]));
    rows.push({ pid, command: m[3] });
  }
  const excluded = new Set();
  let cur = process.pid;
  while (cur && cur > 0 && !excluded.has(cur)) {
    excluded.add(cur);
    cur = ppidOf.get(cur);
  }
  const benchPattern = /bench-synth[/\\](run|serve)[^ ]*\.mjs/;
  return rows
    .filter((r) => !excluded.has(r.pid) && /\bnode\b/.test(r.command) && benchPattern.test(r.command))
    .map((r) => r.pid);
}

/** Transport wrapper: forwards createWebAudit callbacks to runPassiveAudit. */
function makeLoopbackTransport(origin, mappedPath) {
  return (target, opts) => runPassiveAudit(target, {
    ...opts,
    makeResolver: () => makeResolverDouble(),
    httpsRequest: createLoopbackTranslator(origin, mappedPath),
    observeHttpRedirect: false,
  });
}

/** Pinned asset reader that never dials: every read fails -> unverified rows. */
function disabledPinnedAssetReader() {
  return async () => {
    throw new Error('bench-production: asset fetch disabled (loopback bench, no network)');
  };
}
function disabledPinnedPageReader() {
  return {
    fetchPage: async () => { throw new Error('bench-production: page fetch disabled'); },
    fetchText: async () => { throw new Error('bench-production: page fetch disabled'); },
  };
}

/** Fetch one fixture over loopback and run createWebAudit detailed on it. */
async function runPage(origin, site, page) {
  const fixtureText = readFileSync(join(HERE, site, page), 'utf8');
  const probe = await loopbackGet(`${origin}/${site}/${page}`);
  if (probe.status !== 200 || probe.bodyText !== fixtureText) {
    throw new Error(`loopback fidelity check failed for ${site}/${page} (status=${probe.status})`);
  }
  const logicalTarget = `https://${LOGICAL_HOST}/`;
  const audit = createWebAudit({
    allowedHosts: [LOGICAL_HOST],
    transport: makeLoopbackTransport(origin, `/${site}/${page}`),
    mail: async () => [],
    dns: async () => [],
    pinnedAssetReader: disabledPinnedAssetReader,
    pinnedPageReader: disabledPinnedPageReader,
  });
  const report = await audit(logicalTarget, { auditMode: 'detailed', publicOnly: true });
  const { predicted, evidence, notes, diagnostics, sriSuppressedReviews } =
    predictIds(report.checks, probe.headers);
  return {
    site, page, probe, report, predicted, evidence, notes, diagnostics, sriSuppressedReviews,
  };
}

async function main() {
  // Scripted precondition: refuse to run concurrently with another
  // bench (exit 3). Self + ancestors excluded inside the finder.
  const otherBenchPids = findOtherBenchPids();
  if (otherBenchPids === null) {
    console.log('[bench-production] WARN precondition check unavailable (ps failed); continuing — operator must ensure no other bench is running');
  } else if (otherBenchPids.length > 0) {
    console.error(`[bench-production] precondition failed: another bench is running (pid ${otherBenchPids.join(', ')}); refusing to run concurrently (exit 3)`);
    process.exit(3);
  }
  // createWebAudit requires SECURI_OWN_HOST (ownPage determination);
  // a dummy non-bench host keeps ownPage=false (public path).
  process.env.SECURI_OWN_HOST ??= 'own.example';
  const gt = JSON.parse(readFileSync(join(HERE, 'ground-truth.json'), 'utf8'));
  console.log('[bench-production] analyzer: poc/src/web-audit.mjs createWebAudit(auditMode=detailed, publicOnly:true) over loopback HTTP (serve.mjs, AK304 successor to the static-file runner)');
  console.log('[bench-production] transport: createWebAudit transport seam -> runPassiveAudit with loopback translator (127.0.0.1 ephemeral; resolver/httpsRequest doubles as in run-loopback.mjs)');
  console.log(`[bench-production] logical target: https://${LOGICAL_HOST}/ (root only: parsePublicAuditTarget rejects /<page>, loopback/IP/http targets)`);
  console.log('[bench-production] scoring: production predictIds rules verbatim over detailed rows + header-4 extension over live probe headers');

  const bench = await startBenchServer();
  const pageResults = new Map();
  const entries = [];
  try {
    console.log('[bench-production] server: 127.0.0.1 ephemeral port (loopback only; port omitted for byte-identical output)');
    for (const [site, pages] of Object.entries(gt.sites)) {
      for (const [page, pageEntries] of Object.entries(pages)) {
        const result = await runPage(bench.origin, site, page);
        const gtIds = new Set(pageEntries.map((e) => e.id));
        const scored = new Set([...result.predicted].filter((id) => gtIds.has(id)));
        const unscored = [...result.predicted].filter((id) => !gtIds.has(id));
        pageResults.set(`${site}/${page}`, { ...result, scored, unscored });
        for (const entry of pageEntries) entries.push({ site, page, id: entry.id, expect: entry.expect });
      }
    }
  } finally {
    await bench.close();
  }

  console.log('\n[bench-production] per-page evidence (live loopback response -> createWebAudit detailed report)');
  for (const [key, r] of pageResults) {
    const headerNames = Object.keys(r.probe.headers).sort().join(', ');
    console.log(`  ${key} loopback GET ${r.probe.status} bytes=${Buffer.byteLength(r.probe.bodyText, 'utf8')} bodyMatchesFixture=yes reportHttpStatus=${r.report.httpStatus} reportChecks=${r.report.checks.length}`);
    console.log(`    response headers: ${headerNames}`);
    console.log(`    -> scored predictions: ${[...r.scored].join(', ') || '(none)'}`);
    if (r.unscored.length) {
      const artifact = r.unscored.every((id) => PER_SITE_HEADER_IDS.includes(id));
      const label = artifact
        ? ' [per-site-header artifact (B1): serve.mjs sends security headers per site, so every vulnerable/* page predicts header-4; ground-truth.json has no header-4 entries there — unscored scope artifact, not production misses]'
        : '';
      console.log(`    -> unscored predictions (no ground-truth entry on this page; excluded from scorer): ${r.unscored.join(', ')}${label}`);
    }
    for (const line of r.evidence) console.log(`       evidence: ${line}`);
    for (const line of r.diagnostics ?? []) console.log(`       diagnostic: ${line}`);
    for (const line of r.notes ?? []) console.log(`       adapter-note: ${line}`);
  }

  let tp = 0; let fp = 0; let fn = 0; let tn = 0;
  const notApplicableIds = new Set();
  const rows = [];
  for (const entry of entries) {
    const detected = pageResults.get(`${entry.site}/${entry.page}`).scored.has(entry.id);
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
    if (!FULL_MAPPABLE_IDS.has(entry.id)) notApplicableIds.add(entry.id);
    rows.push({ ...entry, detected, bucket });
  }

  console.log('\n[bench-production] per-entry results (production predictions vs ground-truth.json)');
  for (const r of rows) {
    const mark = r.bucket === 'tp' || r.bucket === 'tn' ? 'PASS' : 'FAIL';
    const na = FULL_MAPPABLE_IDS.has(r.id) ? '' : ' NOT_APPLICABLE(no production check)';
    console.log(`  [${mark}] ${r.site}/${r.page} ${r.id.padEnd(32)} expect=${r.expect.padEnd(6)} detected=${r.detected ? 'present' : 'absent'}${na}`);
  }

  // Scorer projection (identical shape to the static runner).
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

  // Mappable-subset series — denominators identical to the static
  // runner (ORIGINAL/EXTENDED retained verbatim); FULL adds header-4.
  const subsetFor = (set) => computeBenchmarkMetrics(
    groundTruth.filter((g) => set.has(g.itemId.split('#')[1])),
    predictions.filter((p) => set.has(p.category)),
  );
  const originalGt = groundTruth.filter((g) => ORIGINAL_MAPPABLE_IDS.has(g.itemId.split('#')[1]));
  const extendedGt = groundTruth.filter((g) => EXTENDED_MAPPABLE_IDS.has(g.itemId.split('#')[1]));
  const fullGt = groundTruth.filter((g) => FULL_MAPPABLE_IDS.has(g.itemId.split('#')[1]));
  const originalMetrics = subsetFor(ORIGINAL_MAPPABLE_IDS);
  const extendedMetrics = subsetFor(EXTENDED_MAPPABLE_IDS);
  const fullMetrics = subsetFor(FULL_MAPPABLE_IDS);

  console.log('\n[bench-production] scores (web-bench-metrics, main series)');
  console.log(`  denominators: entries=${entries.length} positives=${metrics.counts.positiveTotal} negatives=${metrics.counts.negativeTotal} predictions(scored)=${metrics.counts.predictionsTotal}`);
  printMetrics(`OVERALL(n=${entries.length})`, metrics);
  console.log('  precision denominator: confirmed scored predictions judged; recall denominator: positive ground-truth items');
  console.log('  per-category (full 18 mappable IDs):');
  for (const id of [...FULL_MAPPABLE_IDS].sort()) {
    const c = metrics.byCategory[id] ?? { tp: 0, fp: 0, fn: 0, precision: null, recall: null, f1: null };
    console.log(`    ${id.padEnd(32)} TP=${c.tp} FP=${c.fp} FN=${c.fn} precision=${fmt(c.precision)} recall=${fmt(c.recall)} F1=${fmt(c.f1)}`);
  }
  console.log('  categories with no production check: precision=null recall=0.000 (never predicted; counted in FN when present)');
  printMetrics(`SUBSET-ORIGINAL(pre-AK220 12-ID, entries=${originalGt.length} positives=${originalMetrics.counts.positiveTotal} negatives=${originalMetrics.counts.negativeTotal})`, originalMetrics);
  printMetrics(`SUBSET-EXTENDED(AK220 14-ID +SRI_MISSING+FORM_HTTP_ACTION, entries=${extendedGt.length} positives=${extendedMetrics.counts.positiveTotal} negatives=${extendedMetrics.counts.negativeTotal})`, extendedMetrics);
  printMetrics(`SUBSET-FULL(AK304 18-ID +header-4 CSP_MISSING/XCTO_MISSING/FRAME_PROTECTION_MISSING/REFERRER_MISSING, entries=${fullGt.length} positives=${fullMetrics.counts.positiveTotal} negatives=${fullMetrics.counts.negativeTotal})`, fullMetrics);
  const sriSuppressedTotal = [...pageResults.values()].reduce((sum, r) => sum + (r.sriSuppressedReviews ?? 0), 0);
  console.log(`  SRI adapter narrowing: production sri-coverage reviews suppressed by the frozen missing>0 rule on ${sriSuppressedTotal} page(s) (see adapter-note lines; healthy SRI TN-by-narrowing, PRODPATH-GAP §3.4)`);
  console.log(`  entry-level (run.mjs shape): TP=${tp} FP=${fp} FN=${fn} TN=${tn} (n=${entries.length})`);
  const unscoredAll = [...pageResults.values()].flatMap((r) => r.unscored);
  console.log(`  unscored production predictions (no ground-truth entry for that ID x page; excluded from scorer): ${unscoredAll.length} (${unscoredAll.join(', ') || 'none'})`);
  const artifactPages = [...pageResults.entries()]
    .filter(([, r]) => r.unscored.length > 0 && r.unscored.every((id) => PER_SITE_HEADER_IDS.includes(id)))
    .map(([key]) => key);
  if (artifactPages.length > 0) {
    console.log(`  unscored artifact: all on ${artifactPages.join(', ')} — per-site-header artifact (B1), scope artifact not production misses`);
  }
  const charsetPages = [...pageResults.entries()]
    .filter(([, r]) => r.predicted.has('CHARSET_MISSING'))
    .map(([key]) => key);
  if (charsetPages.length > 0) {
    console.log(`  charset live-header pass: CHARSET_MISSING predicted on ${charsetPages.join(', ')} (live Content-Type from serve.mjs over loopback HTTP carries the same per-page overrides as the static path; header-declared pages such as vulnerable/about.html read observed as on loopback — TP/FP outcome per page is in the per-entry results above)`);
  }
  const diagDisagree = [...pageResults.entries()]
    .flatMap(([key, r]) => (r.diagnostics ?? [])
      .filter((d) => d.includes('agree=false'))
      .map((d) => `${key}: ${d}`));
  console.log(`  rule diagnostics disagreeing with scored rule: ${diagDisagree.length}`);
  for (const line of diagDisagree) console.log(`    diagnostic-divergence: ${line}`);
  console.log(`  NOT_APPLICABLE IDs (${notApplicableIds.size}): ${[...notApplicableIds].sort().join(', ')}`);
  console.log('[bench-production] done. Misses above are production-coverage results, not runner failures.');
}

main().catch((err) => {
  console.error('[bench-production] fatal:', err);
  process.exit(2);
});
