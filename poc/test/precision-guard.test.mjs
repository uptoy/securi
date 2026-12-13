// Precision guard (PG-01..PG-21): durable pins from
// securi-oss-audit-v2/PRECISION-GUARD.md S6-S7. Gate rule (S6): no recall
// change ships if it creates a false positive on the frozen negatives, and
// no scored series may drop below precision 0.95 with counts shown.
//
// Conventions used here:
// - A running test pins behavior that is BOTH current AND the desired
//   invariant (healthy fixtures stay FP=0, strictness bars stay deliberate,
//   candidates stay candidate-only). If a future change alters a pin, the
//   change must be deliberate and scored (PRECISION-GUARD S6).
// - test.skip marks [red today] items: the body asserts the DESIRED
//   behavior from S7 and does not run until the matcher is fixed. Skipped
//   bodies are written in full so unskipping is mechanical. Never assert
//   current wrong behavior as correct to make a red item pass.
// - Bench runners run-loopback.mjs / run-assets.mjs / run.mjs are the
//   series-level evidence (run separately, FP=0 at time of writing);
//   PG-01 pins their frozen denominators here so edits cannot pass silently.

import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { EventEmitter } from 'node:events';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';

import { computeBenchmarkMetrics } from '../src/web-bench-metrics.mjs';
import { inspectDetailedPublicResponse } from '../src/web-detailed-response.mjs';
import { inspectResourceLoading } from '../src/web-dynamic.mjs';
import { evaluateCert } from '../src/evaluate.mjs';
import { inspectPublicHtml } from '../src/web-signals.mjs';
import { cspDirectiveNames, runPassiveAudit, summarizeCookieAttributes } from '../src/web-passive.mjs';
import { analyzeCssBody, analyzeJsBody, findPossibleSecrets, maskSecretValues } from '../src/web-js-analysis.mjs';
import { buildWebAssetChecks, buildWebAssetChecksFromFetch } from '../src/web-asset-checks.mjs';
import { fetchSameOriginAssets } from '../src/web-assets.mjs';
import { inspectPublicDns } from '../src/web-dns.mjs';
import { inspectMailDns } from '../src/web-mail.mjs';
import { crawlChecksOf } from '../src/web-crawl.mjs';
import { inspectLocalPsbl, prepareLocalPsbl } from '../src/web-reputation.mjs';
import { inspectLifecycle, projectLifecycle } from '../src/web-eol.mjs';
import { inspectAdvisoryChecks, projectRetireAdvisories, projectRetireRepository } from '../src/web-advisories.mjs';
import { inspectProductAdvisories, prepareProductAdvisories } from '../src/web-product-advisories.mjs';
import { mapWebCheckPayload } from '../src/web-check-bridge.mjs';
import { adaptWebCheckFinding } from '../src/web-check-adapter.mjs';
import { createWebAudit } from '../src/web-audit.mjs';
import { SITE_HEADERS } from '../tools/bench-synth/serve.mjs';

const BENCH_DIR = join(dirname(fileURLToPath(import.meta.url)), '..', 'tools', 'bench-synth');
const readBench = (rel) => readFileSync(join(BENCH_DIR, rel), 'utf8');
const byId = (checks) => Object.fromEntries(checks.map((c) => [c.id, c]));
const flagged = (checks) => checks.filter((c) => ['review', 'missing'].includes(c.status)).map((c) => [c.id, c.status]);

// Transport double in the shape of web-header-standards.test.mjs (no network).
async function headersReport(headers, socket) {
  return runPassiveAudit('https://owner.example/', {
    allowedHosts: ['owner.example'],
    observeHttpRedirect: false,
    makeResolver: () => ({ async resolve4() { return ['8.8.8.8']; }, cancel() {} }),
    httpsRequest(_options, respond) {
      const request = new EventEmitter();
      request.end = () => respond({ statusCode: 200, headers, socket, destroy() {} });
      return request;
    },
  });
}
const headerStatus = async (headers, id) =>
  (await headersReport(headers)).checks.find((c) => c.id === id)?.status;

const sig = (html, headers = {}) => byId(inspectPublicHtml(html, { target: 'https://owner.example/', headers }));
const rl = (html, options = {}) =>
  byId(inspectResourceLoading(html, { target: 'https://owner.example/', includeDynamic: false, ...options }));
const dyn = (html) => byId(inspectResourceLoading(html, { target: 'https://owner.example/', includeDynamic: true }));
const SHA384 = `sha384-${'B'.repeat(64)}`;

// ---- PG-17 Scorer pins (web-bench-metrics semantics the guard relies on) ----

test('PG-17 duplicate confirmed prediction on one key counts as FP', () => {
  const result = computeBenchmarkMetrics(
    [{ itemId: 'g1', target: '/a', expectedCategory: 'missing-alt', expectedSeverity: 3 }],
    [
      { itemId: 'p1', target: '/a', category: 'missing-alt', confidence: 'confirmed', severity: 3 },
      { itemId: 'p2', target: '/a', category: 'missing-alt', confidence: 'confirmed', severity: 3 },
    ],
  );
  assert.equal(result.counts.tpMain, 1);
  assert.equal(result.counts.fpMain, 1);
  assert.equal(result.counts.duplicateConfirmedPredictions, 1);
});

test('PG-17 candidate-only prediction on a negative item is not a main-series FP', () => {
  // This is the rule that makes candidate-contained matchers (PG-13/PG-14) safe.
  const result = computeBenchmarkMetrics(
    [{ itemId: 'n1', target: '/ok', expectedCategory: null, expectedSeverity: null }],
    [{ itemId: 'p1', target: '/ok', category: 'missing-alt', confidence: 'candidate', severity: 3 }],
  );
  assert.equal(result.counts.fpMain, 0);
  assert.equal(result.negative.falseAlarmItems, 0);
  assert.equal(result.negative.falsePositiveRate, 0);
  assert.equal(result.negative.candidateFalsePredictions, 1);
});

test('PG-17 unverified-confidence prediction on a negative item is not a main-series FP', () => {
  const result = computeBenchmarkMetrics(
    [{ itemId: 'n1', target: '/ok', expectedCategory: null, expectedSeverity: null }],
    [{ itemId: 'p1', target: '/ok', category: 'missing-alt', confidence: 'unverified', severity: 3 }],
  );
  assert.equal(result.counts.fpMain, 0);
  assert.equal(result.negative.falseAlarmItems, 0);
  assert.equal(result.negative.confirmedFalsePredictions, 0);
});

test('PG-17 candidate prediction on a positive item is secondary-series only, never main TP', () => {
  const result = computeBenchmarkMetrics(
    [{ itemId: 'g1', target: '/a', expectedCategory: 'missing-alt', expectedSeverity: 3 }],
    [{ itemId: 'p1', target: '/a', category: 'missing-alt', confidence: 'candidate', severity: 3 }],
  );
  assert.equal(result.counts.tpMain, 0);
  assert.equal(result.counts.fnMain, 1);
  assert.equal(result.counts.candidateExactMatches, 1);
  assert.equal(result.secondary.candidate.tp, 1);
});

test('PG-17 healthy-only run reports precision/recall null with counts, never 1.000', () => {
  const result = computeBenchmarkMetrics(
    [{ itemId: 'n1', target: '/ok', expectedCategory: null, expectedSeverity: null }],
    [],
  );
  assert.equal(result.micro.precision, null);
  assert.equal(result.micro.recall, null);
  assert.equal(result.negative.falsePositiveRate, 0);
  assert.equal(result.counts.negativeTotal, 1);
});

// ---- PG-01 Frozen benches: denominators and healthy SRI pin ----

function flattenGroundTruth(file) {
  const gt = JSON.parse(readBench(file));
  const entries = [];
  for (const [site, pages] of Object.entries(gt.sites)) {
    for (const [page, items] of Object.entries(pages)) {
      for (const item of items) entries.push({ site, page, ...item });
    }
  }
  return entries;
}

test('PG-01 frozen denominators: HTML bench 40 entries / 22 absent, healthy absent 20', () => {
  const entries = flattenGroundTruth('ground-truth.json');
  assert.equal(entries.length, 40);
  assert.equal(entries.filter((e) => e.expect === 'absent').length, 22);
  assert.equal(entries.filter((e) => e.expect === 'present').length, 18);
  const healthy = entries.filter((e) => e.site === 'healthy');
  assert.equal(healthy.length, 20);
  assert.ok(healthy.every((e) => e.expect === 'absent'));
  // Loopback negatives (22) = healthy 20 + 2 absent controls on vulnerable/index.
  const vulnAbsent = entries.filter((e) => e.site === 'vulnerable' && e.expect === 'absent');
  assert.deepEqual(vulnAbsent.map((e) => e.id).sort(), ['DEPRECATED_TAG', 'TITLE_MISSING']);
});

test('PG-01 frozen denominators: asset bench 70 entries / 45 absent, healthy-assets absent 27', () => {
  const entries = flattenGroundTruth('ground-truth-assets.json');
  assert.equal(entries.length, 70);
  assert.equal(entries.filter((e) => e.expect === 'absent').length, 45);
  assert.equal(entries.filter((e) => e.expect === 'present').length, 25);
  const healthyAssets = entries.filter((e) => e.site === 'healthy-assets');
  assert.equal(healthyAssets.filter((e) => e.expect === 'absent').length, 27);
});

test('PG-01 healthy SRI fixture pin: review with missing=0, unmatchable=2 (adapter stays absent)', () => {
  // S2.4 fixture defect: placeholder digests are length-invalid. The loopback
  // adapter requires metrics.missing > 0 for SRI_MISSING (run-loopback.mjs
  // predictIds); pinning missing=0 here guards that load-bearing rule. If the
  // fixture hashes are fixed (S8 decision 6), this pin must change with them.
  const sri = rl(readBench('healthy/index.html'))['sri-coverage'];
  assert.equal(sri.status, 'review');
  assert.equal(sri.metrics.missing, 0);
  assert.equal(sri.metrics.unmatchable, 2);
  assert.equal(sri.metrics.protected, 0);
  assert.ok(!((sri.metrics.missing ?? 0) > 0), 'adapter predicate must stay false on healthy');
});

// ---- PG-02 Frame adapter predicates ----

const NO_FRAME = 'この応答に宣言はありません。';
function framePredicts(headers) {
  const frame = inspectDetailedPublicResponse(headers).find((c) => c.id === 'frame-options');
  const cspNames = cspDirectiveNames(headers['content-security-policy']);
  return frame?.status === 'observed' && frame.observedValue === NO_FRAME && !cspNames.has('frame-ancestors');
}

test('PG-02 CSP frame-ancestors present + XFO absent predicts no FRAME_PROTECTION_MISSING', () => {
  assert.equal(framePredicts({ 'content-security-policy': "default-src 'self'; frame-ancestors 'none'" }), false);
});

test('PG-02 XFO DENY present predicts no FRAME_PROTECTION_MISSING', () => {
  assert.equal(framePredicts({ 'x-frame-options': 'DENY' }), false);
  const frame = inspectDetailedPublicResponse({ 'x-frame-options': 'DENY' }).find((c) => c.id === 'frame-options');
  assert.equal(frame.status, 'observed');
  assert.equal(frame.observedValue, 'deny');
});

test('PG-02 control: XFO absent and no frame-ancestors does predict (adapter path is live)', () => {
  assert.equal(framePredicts({}), true);
});

// ---- PG-03 Header near-misses (pinned strictness bars, S4.1/S5.2) ----

test('PG-03 HSTS: short max-age is review (strict bar), duplicate directive is review, preload extra is observed', async () => {
  assert.equal(await headerStatus({ 'strict-transport-security': 'max-age=100' }, 'hsts'), 'review');
  assert.equal(await headerStatus({ 'strict-transport-security': 'max-age=31536000; max-age=31536000' }, 'hsts'), 'review');
  assert.equal(await headerStatus({ 'strict-transport-security': 'max-age=31536000; includeSubDomains; preload' }, 'hsts'), 'observed');
});

test('PG-03 CSP: directive-name presence passes today (script-src * pinned current); Report-Only-only and empty are missing', async () => {
  // Pinned current behavior per PG-03: a stricter CSP assessor is a recall
  // change that must land with its own TP fixtures first. Do not loosen the
  // Report-Only/empty pins below when tightening the *-directive case.
  assert.equal(await headerStatus({ 'content-security-policy': "default-src 'self'; script-src *" }, 'csp'), 'observed');
  assert.equal(await headerStatus({ 'content-security-policy-report-only': "default-src 'self'" }, 'csp'), 'missing');
  assert.equal(await headerStatus({ 'content-security-policy': '' }, 'csp'), 'missing');
});

test('PG-03 Referrer: non-strict origin is review; last recognized token wins', async () => {
  assert.equal(await headerStatus({ 'referrer-policy': 'origin' }, 'referrer'), 'review');
  assert.equal(await headerStatus({ 'referrer-policy': 'unsafe-url, strict-origin-when-cross-origin' }, 'referrer'), 'observed');
});

test('PG-03 nosniff: duplicated token is review (exact-match bar pinned)', async () => {
  assert.equal(await headerStatus({ 'x-content-type-options': 'nosniff, nosniff' }, 'nosniff'), 'review');
  assert.equal(await headerStatus({ 'x-content-type-options': 'nosniff' }, 'nosniff'), 'observed');
});

// ---- PG-04 Cookies: aggregate review must stay non-scoreable inventory ----

test('PG-04 session cookie with Secure/HttpOnly/SameSite=Lax is observed', () => {
  const summary = summarizeCookieAttributes([{ secure: true, httpOnly: true, sameSite: 'lax' }]);
  assert.equal(summary.status, 'observed');
  assert.equal(summary.parsed, 1);
});

test('PG-04 SameSite=None without Secure is review with insecureNone counted', () => {
  const summary = summarizeCookieAttributes([{ secure: false, httpOnly: true, sameSite: 'none' }]);
  assert.equal(summary.status, 'review');
  assert.ok(summary.observations.some((line) => /SameSite=None かつ Secure なし 1\/1 件/.test(line)), summary.observations.join(' / '));
});

test('PG-04 invalid SameSite value leaves no valid SameSite and is review (transport path)', async () => {
  const report = await headersReport({ 'set-cookie': 'sid=abc12345; Secure; HttpOnly; SameSite=Bogus' });
  const check = report.checks.find((c) => c.id === 'cookie-flags');
  assert.equal(check.status, 'review');
});

test('PG-04 unparseable Set-Cookie is unverified, never clean (transport path)', async () => {
  const report = await headersReport({ 'set-cookie': 'not-a-cookie-header' });
  const check = report.checks.find((c) => c.id === 'cookie-flags');
  assert.equal(check.status, 'unverified');
  const pure = summarizeCookieAttributes([null]);
  assert.equal(pure.status, 'unverified');
  assert.equal(pure.parsed, 0);
});

test('PG-04 flagless non-session cookie aggregates to review but stays scoreable:false inventory', async () => {
  // Pinned aggregate bar (S4.1/S8 decision 1): one flagless cookie flags the
  // check. The guard invariant is containment — review here must never be
  // promoted to a confirmed/scoreable finding by recall work.
  const report = await headersReport({ 'set-cookie': 'theme=dark; Path=/' });
  const check = report.checks.find((c) => c.id === 'cookie-flags');
  assert.equal(check.status, 'review');
  assert.equal(check.scoreable, false);
});

// ---- PG-05 Mixed-content buckets: signals vs extra must stay separated ----

test('PG-05 http img with upgrade-insecure-requests: signals review, extra upgradable-only (divergence pinned)', () => {
  const html = '<meta http-equiv="Content-Security-Policy" content="upgrade-insecure-requests"><img src="http://img.example/a.png">';
  assert.equal(sig(html)['mixed-content'].status, 'review');
  const extra = rl(html)['mixed-content-extra'];
  assert.equal(extra.status, 'observed');
  assert.equal(extra.metrics.extraHttp, 0);
  assert.equal(extra.metrics.upgradable, 1);
});

test('PG-05 http form with upgrade-insecure-requests: form bucket pinned', () => {
  const html = '<meta http-equiv="Content-Security-Policy" content="upgrade-insecure-requests"><form action="http://forms.example/x"></form>';
  const extra = rl(html)['mixed-content-extra'];
  assert.equal(extra.status, 'review');
  assert.equal(extra.metrics.form, 1);
  assert.equal(extra.metrics.extraHttp, 1);
});

test('PG-05 anchor-only http navigation is clean in both mixed-content checks', () => {
  const html = '<a href="http://example.com/page">x</a>';
  assert.equal(sig(html)['mixed-content'].status, 'observed');
  const extra = rl(html)['mixed-content-extra'];
  assert.equal(extra.status, 'observed');
  assert.equal(extra.metrics.extraHttp, 0);
});

// ---- PG-06 Version-source pins ----

test('PG-06 generic-path ?ver= does not override filename version (pinned VER behavior)', () => {
  const inv = sig('<script src="https://cdn.example/jquery-1.12.4.min.js?ver=3.7.1"></script>')['js-inventory'];
  assert.deepEqual(inv.components, [{ name: 'jQuery', version: '1.12.4' }]);
});

test('PG-06 notjquery basename and name-only jquery yield no component', () => {
  const notJ = sig('<script src="https://cdn.example/notjquery-1.12.4.min.js"></script>')['js-inventory'];
  assert.deepEqual(notJ.components, []);
  const nameOnly = sig('<script src="https://cdn.example/jquery.min.js"></script>')['js-inventory'];
  assert.deepEqual(nameOnly.components, []);
});

test('PG-06 WP stock path ?ver= single valid version yields an inferred component', () => {
  const inv = sig('<script src="/wp-includes/js/jquery/jquery.min.js?ver=3.7.1"></script>')['js-inventory'];
  assert.deepEqual(inv.components, [{ name: 'jQuery', version: '3.7.1' }]);
  assert.equal(inv.evidenceLevel, 'inferred');
});

// ---- PG-07 Platform/server hints ----

test('PG-07 Shopify CDN host alone: low confidence, no version, host basis only', () => {
  const det = sig('<script src="https://cdn.shopify.com/s/files/1.js"></script>')['cms'].detections;
  assert.equal(det.length, 1);
  assert.equal(det[0].product, 'shopify');
  assert.equal(det[0].confidence, 'low');
  assert.equal(det[0].version, null);
  assert.equal(det[0].versionBasis, 'none');
});

test('PG-07 low-confidence host hint does not flip WordPress exclusivity', () => {
  const det = sig('<meta name="generator" content="WordPress 6.5"><script src="https://cdn.shopify.com/x.js"></script>')['cms'].detections;
  const wp = det.find((d) => d.product === 'wordpress');
  assert.ok(wp, JSON.stringify(det));
  assert.equal(wp.confidence, 'high');
  assert.equal(wp.version, '6.5');
});

test('PG-07 cross-origin wp-content plugin path yields no plugin slug', () => {
  const check = sig('<script src="https://other.example/wp-content/plugins/akismet/akismet.js?ver=1.0"></script>')['wp-plugins'];
  assert.deepEqual(check.detections, []);
});

test('PG-07 prose generator text is unverified with no detection', () => {
  const check = sig('<meta name="generator" content="Powered by WordPress facts">')['cms'];
  assert.equal(check.status, 'unverified');
  assert.deepEqual(check.detections, []);
});

test('PG-07 spoofable Server header version stays declaration-labelled', () => {
  const det = sig('<p>x</p>', { server: 'nginx/1.25.3' })['server-software'].detections;
  assert.equal(det.length, 1);
  assert.equal(det[0].product, 'nginx');
  assert.equal(det[0].version, '1.25.3');
  assert.equal(det[0].versionBasis, 'declared');
});

// ---- PG-08 SRI states ----

test('PG-08 SRI states are pinned separately (none/protected/missing/invalid/unmatchable/noCors/module)', () => {
  const cases = [
    ['<script src="/local.js"></script>', 'not-applicable', {}],
    [`<script src="https://cdn.example/a.js" integrity="${SHA384}" crossorigin="anonymous"></script>`, 'observed', { protected: 1 }],
    ['<script src="https://cdn.example/a.js"></script>', 'review', { missing: 1 }],
    ['<script src="https://cdn.example/a.js" integrity="sha1-abc" crossorigin></script>', 'review', { invalid: 1 }],
    ['<script src="https://cdn.example/a.js" integrity="sha384-short" crossorigin></script>', 'review', { unmatchable: 1 }],
    [`<script src="https://cdn.example/a.js" integrity="${SHA384}"></script>`, 'review', { noCors: 1 }],
    [`<script type="module" src="https://cdn.example/a.js" integrity="${SHA384}"></script>`, 'observed', { protected: 1 }],
  ];
  for (const [html, status, metrics] of cases) {
    const sri = rl(html)['sri-coverage'];
    assert.equal(sri.status, status, html.slice(0, 60));
    assert.equal(sri.scoreable, false);
    for (const [key, value] of Object.entries(metrics)) assert.equal(sri.metrics[key], value, `${key} for ${html.slice(0, 60)}`);
  }
});

test('PG-08 GTM-style tag without integrity is review/missing inventory (allowlist decision S8-2 pending)', () => {
  const sri = rl('<script src="https://www.googletagmanager.com/gtm.js"></script>')['sri-coverage'];
  assert.equal(sri.status, 'review');
  assert.equal(sri.metrics.missing, 1);
  assert.equal(sri.scoreable, false);
});

// ---- PG-09 Dynamic hints stay unverified and out of external-domains ----

test('PG-09 same-host fetch literal produces no candidate host; other-host stays candidate inside unverified dynamic-loads', () => {
  const same = dyn('<script>fetch("https://owner.example/api/x");</script>')['dynamic-loads'];
  assert.equal(same.status, 'unverified');
  assert.doesNotMatch(same.observedValue, /候補・未確認/u);

  const checks = dyn('<script>fetch("https://api.example.com/x");</script>');
  assert.equal(checks['dynamic-loads'].status, 'unverified');
  assert.match(checks['dynamic-loads'].observedValue, /api\.example\.com/);
  assert.equal(checks['external-domains'].metrics.hosts, 0);
  assert.doesNotMatch(checks['external-domains'].observedValue, /api\.example\.com/);
});

test('PG-09 document.cookie assignment hint stays inside unverified dynamic-cookies', () => {
  const cookies = dyn(`<script>document.cookie = 'a=b';</script>`)['dynamic-cookies'];
  assert.equal(cookies.status, 'unverified');
  assert.match(cookies.observedValue, /document\.cookie/);
});

// ---- PG-10 Detailed-response absence semantics ----

test('PG-10 absent headers: every row observed with exact no-declaration wording, scoreable false', () => {
  const checks = inspectDetailedPublicResponse({});
  assert.ok(checks.length >= 10);
  for (const check of checks) {
    assert.equal(check.status, 'observed', check.id);
    assert.equal(check.observedValue, NO_FRAME, check.id);
    assert.equal(check.scoreable, false, check.id);
  }
});

test('PG-10 garbage values are unverified, never review or clean', () => {
  const checks = byId(inspectDetailedPublicResponse({
    'x-frame-options': 'garbage!!',
    'origin-agent-cluster': 'maybe',
    'permissions-policy': 'camera===',
  }));
  assert.equal(checks['frame-options'].status, 'unverified');
  assert.equal(checks['origin-agent-cluster'].status, 'unverified');
  assert.equal(checks['permissions-policy'].status, 'unverified');
});

test('PG-10 no successful response (headers undefined): every row unverified', () => {
  for (const check of inspectDetailedPublicResponse(undefined)) {
    assert.equal(check.status, 'unverified', check.id);
  }
});

test('PG-10 wildcard CORS is candidate-only (info, high with credentials); specific origin is plain observed', () => {
  const plain = inspectDetailedPublicResponse({ 'access-control-allow-origin': '*' })
    .find((c) => c.id === 'declared-cors');
  assert.equal(plain.status, 'review');
  assert.equal(plain.severity, 'info');
  assert.equal(plain.candidateOnly, true);
  assert.equal(plain.confirmedVulnerability, false);

  const cred = inspectDetailedPublicResponse({
    'access-control-allow-origin': '*',
    'access-control-allow-credentials': 'true',
  }).find((c) => c.id === 'declared-cors');
  assert.equal(cred.severity, 'high');
  assert.equal(cred.candidateOnly, true);
  assert.equal(cred.confirmedVulnerability, false);

  const specific = inspectDetailedPublicResponse({ 'access-control-allow-origin': 'https://friend.example' })
    .find((c) => c.id === 'declared-cors');
  assert.equal(specific.status, 'observed');
  assert.equal(specific.candidateOnly, undefined);
  assert.equal(specific.confirmedVulnerability, undefined);
});

// ---- PG-11 Library identification + asset-body containment harness ----

const PAGE = 'https://example.test';
const fetchedAsset = (over = {}) => ({
  url: `${PAGE}/assets/app.js`, kind: 'script', ok: true, attempted: true, status: 200,
  sizeBytes: 10, maskedText: 'console.log(1);', maskedCount: 0, error: null, skipReason: null, ...over,
});
const fetchResult = (over = {}) => ({
  pageOrigin: PAGE, fetched: [fetchedAsset()], external: [], totalBytes: 10, totalMaskedCount: 0, ...over,
});
const jsAnalysis = (over = {}) => ({
  libraries: [], externalReferences: [], externalOrigins: [], securityCandidates: [], secretCandidates: [], ...over,
});
const assetChecksFor = (analyses, fetched = [fetchedAsset()]) =>
  byId(buildWebAssetChecks({ fetchResult: fetchResult({ fetched }), analyses }));

test('PG-11a versionless known filename yields version null and no library detection', () => {
  const analyzed = analyzeJsBody({ content: '', filename: 'lodash.min.js' });
  const lib = analyzed.libraries.find((l) => l.name === 'lodash');
  assert.ok(lib);
  assert.equal(lib.version, null);
  const url = `${PAGE}/assets/lodash.min.js`;
  const checks = assetChecksFor(
    [{ url, kind: 'script', js: jsAnalysis({ libraries: analyzed.libraries }), css: null }],
    [fetchedAsset({ url })],
  );
  assert.deepEqual(checks['js-library-versions'].detections, []);
});

test('PG-11d window.$ global yields jquery version null at low confidence, never a version detection', () => {
  const analyzed = analyzeJsBody({ content: 'window.$ = myLib;' });
  const lib = analyzed.libraries.find((l) => l.name === 'jquery');
  assert.ok(lib);
  assert.equal(lib.version, null);
  assert.equal(lib.confidence, 'low');
});

// [red today] PG-11b (PRECISION-GUARD S7): generic versioned filenames and
// first-party banners currently become high-confidence detections
// (my-widget-1.2.3.js, "Acme Widget v1.2.3"). Desired: inventory-only or
// restrict identification to known names (S8 decision 4). Unskip after fix.
test.skip('PG-11b generic filename/banner must not be high-confidence detections (red today)', () => {
  const byName = analyzeJsBody({ content: 'var x = 1;', filename: 'my-widget-1.2.3.js' });
  assert.ok(!byName.libraries.some((l) => l.confidence === 'high'), JSON.stringify(byName.libraries));
  const byBanner = analyzeJsBody({ content: '/* Acme Widget v1.2.3 */\nvar x = 1;' });
  assert.ok(!byBanner.libraries.some((l) => l.name === 'acme widget' && l.confidence === 'high'), JSON.stringify(byBanner.libraries));
});

// [red today] PG-11c (PRECISION-GUARD S7): filename-vs-banner version
// conflict currently keeps the filename silently. Desired: suppress to
// ambiguous like web-signals does. Unskip after the decision lands.
test.skip('PG-11c filename/banner conflict must suppress to ambiguous (red today)', () => {
  const analyzed = analyzeJsBody({ content: '/*! jQuery v1.12.4 */\nvar x = 1;', filename: 'jquery-3.7.1.min.js' });
  const lib = analyzed.libraries.find((l) => l.name === 'jquery');
  assert.ok(!lib || lib.version === null, JSON.stringify(analyzed.libraries));
});

test('PG-11e comment/bare-host URL mentions stay inventory references; CSS relative external:false rows are excluded from detections', () => {
  const commentRef = analyzeJsBody({ content: '// see https://example.com/docs\nvar x = 1;' }).externalReferences;
  assert.ok(commentRef.some((r) => r.url === 'https://example.com/docs'));
  const bareHost = analyzeJsBody({ content: 'const h = "mail.example.com";' }).externalReferences;
  assert.ok(bareHost.some((r) => r.kind === 'bare-host'));

  const cssUrl = `${PAGE}/assets/style.css`;
  const css = analyzeCssBody({ content: '.a{background:url(bg.svg)}', filename: 'style.css' });
  assert.ok(css.externalReferences.some((r) => r.url === 'bg.svg' && r.external === false));
  const checks = assetChecksFor(
    [{ url: cssUrl, kind: 'stylesheet', js: null, css }],
    [fetchedAsset({ url: cssUrl, kind: 'stylesheet' })],
  );
  const origins = checks['asset-external-references'].detections.map((d) => d.origin);
  assert.ok(!origins.includes('bg.svg'));
  assert.equal(checks['asset-external-references'].scoreable, false);
});

test('PG-11f healthy-assets cross-file isolation: dangerous-api observed/0, masking absent, libraries versioned-current only', async () => {
  const bodies = {};
  for (const rel of ['assets/app.js', 'assets/utils.js', 'assets/jquery-3.7.1.min.js', 'assets/style.css', 'assets/bootstrap-5.3.3.min.css']) {
    bodies[rel] = readBench(`healthy-assets/${rel}`);
  }
  const reader = async (arg) => {
    const url = typeof arg === 'string' ? arg : arg.url;
    const rel = new URL(url).pathname.replace(/^\//, '');
    return rel in bodies ? { status: 200, bodyText: bodies[rel] } : { status: 404, bodyText: '' };
  };
  const fetched = await fetchSameOriginAssets({
    pageUrl: 'https://example.test/index.html',
    assets: Object.keys(bodies).map((rel) => ({ url: `/${rel}`, kind: rel.endsWith('.css') ? 'stylesheet' : 'script' })),
    reader,
  });
  const checks = byId(buildWebAssetChecksFromFetch(fetched));
  assert.equal(checks['js-dangerous-api-candidates'].status, 'observed');
  assert.deepEqual(checks['js-dangerous-api-candidates'].detections, []);
  assert.equal(checks['asset-secret-masking'], undefined);
  assert.deepEqual(
    checks['js-library-versions'].detections.map((d) => `${d.name}@${d.version}`),
    ['jquery@3.7.1'],
  );
  for (const check of Object.values(checks)) assert.equal(check.scoreable, false, check.id);
});

// ---- PG-13 Dangerous-API mentions: candidate containment + silent controls ----

test('PG-13 real eval() and sanitized innerHTML stay candidate-only with confirmedVulnerability false', () => {
  for (const content of ['eval(userInput);', 'el.innerHTML = escapeHtml(userText);']) {
    const candidates = analyzeJsBody({ content }).securityCandidates;
    assert.ok(candidates.length >= 1, content);
    for (const candidate of candidates) {
      assert.equal(candidate.status, 'candidate', content);
      assert.equal(candidate.confirmedVulnerability, false, content);
    }
  }
});

test('PG-13 line comments, star-continuation lines and == guard stay silent', () => {
  assert.deepEqual(analyzeJsBody({ content: '// eval(x)\nvar y = 1;' }).securityCandidates, []);
  assert.deepEqual(analyzeJsBody({ content: '/*\n * eval(x)\n */\nvar y = 1;' }).securityCandidates, []);
  assert.deepEqual(analyzeJsBody({ content: 'if (el.innerHTML == "") {}' }).securityCandidates, []);
});

test('PG-13 asset dangerous-api check wraps candidates as candidateOnly, never confirmed', () => {
  const url = `${PAGE}/assets/app.js`;
  const analyzed = analyzeJsBody({ content: 'eval(userInput);' });
  const checks = assetChecksFor([{ url, kind: 'script', js: jsAnalysis({ securityCandidates: analyzed.securityCandidates }), css: null }]);
  const danger = checks['js-dangerous-api-candidates'];
  assert.equal(danger.status, 'review');
  assert.equal(danger.candidateOnly, true);
  assert.equal(danger.confirmedVulnerability, false);
  assert.equal(danger.severity, undefined);
});

// [red today] PG-13 (PRECISION-GUARD S7): string-literal, same-line block
// comment and template-literal mentions currently fire as candidates.
// Desired: a parser-aware matcher stays silent on all three (containment
// above already guarantees they can never enter the main series).
test.skip('PG-13 string/comment/template API mentions must be silent (red today)', () => {
  assert.deepEqual(analyzeJsBody({ content: 'const s = "use eval() only in docs";' }).securityCandidates, []);
  assert.deepEqual(analyzeJsBody({ content: '/* eval(x) */ var y = 1;' }).securityCandidates, []);
  assert.deepEqual(analyzeJsBody({ content: 'const t = `el.innerHTML = x`;' }).securityCandidates, []);
});

// ---- PG-14 Secret keywords: controls + known patterns + masking direction ----

test('PG-14 silent controls: placeholder prefix, sub-8-char values, ordinary templates', () => {
  assert.deepEqual(findPossibleSecrets('const apiKey = "your-api-key-here-1234";'), []);
  assert.deepEqual(findPossibleSecrets('const password = "abc123";'), []);
  assert.deepEqual(analyzeJsBody({ content: 'const m = `Your session token expires soon`;' }).secretCandidates, []);
});

test('PG-14 known-pattern secrets keep firing and never emit plaintext', () => {
  const cases = [
    ['const k = "AKIAIOSFODNN7EXAMPLE";', 'aws-access-key-id'],
    ['const k = "ghp_1234567890abcdefghij1234567890abcd";', 'github-token'],
    ['const k = "sk-1234567890abcdefghijklmnopqrst";', 'api-key-sk'],
    ['const t = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3AAAA";', 'jwt'],
  ];
  for (const [content, kind] of cases) {
    const found = findPossibleSecrets(content);
    assert.ok(found.some((c) => c.kind === kind), `${kind}: ${JSON.stringify(found)}`);
    assert.ok(found.every((c) => c.maskedValue.includes('********')), kind);
  }
});

test('PG-14 secret-assignment candidates carry masked values only', () => {
  const candidates = findPossibleSecrets('const apiKey = "canarySecretValue99";');
  assert.ok(candidates.length >= 1);
  assert.ok(!JSON.stringify(candidates).includes('canarySecretValue99'));
  assert.ok(candidates.every((c) => c.maskedValue.includes('********')));
});

test('PG-14 masking direction: maskSecretValues still masks keyword assignments (safe direction)', () => {
  // Masking (hiding text) and candidate reporting may legitimately differ
  // (S8 decision 3); this pin covers the masking side only.
  const masked = maskSecretValues('const username = "clinic-admin-01";');
  assert.ok(!masked.includes('clinic-admin-01'));
  assert.ok(masked.includes('********'));
});

// [red today] PG-14 (PRECISION-GUARD S7): substring keyword matching fires
// on username/passwordHint/tokenCount/secretQuestion assignments. Desired:
// segment-anchored keywords for reporting (drop bare username or keep it
// for masking only). Unskip after the anchoring decision lands.
test.skip('PG-14 substring secret keywords must not be reported as secrets (red today)', () => {
  const cases = [
    'const username = "clinic-admin-01";',
    'const passwordHint = "first-pet-name-2024";',
    'const tokenCount = "123456789012";',
    'const secretQuestion = "mother-maiden-name";',
  ];
  for (const content of cases) {
    const kinds = findPossibleSecrets(content).map((c) => c.kind);
    assert.ok(!kinds.includes('secret-assignment'), `${content} -> ${kinds}`);
  }
});

// ---- PG-12 Advisory basis separation (CVE / KEV / EOL / product) ----

const RETIRE_SOURCE = 'https://github.com/RetireJS/retire.js/blob/' + 'a'.repeat(40) + '/repository/jsrepository-v6.json';
const retireSnap = projectRetireRepository({
  jquery: {
    vulnerabilities: [{ atOrAbove: '1.1.4', below: '3.4.0', excludes: ['2.0.0'], identifiers: { CVE: ['CVE-2019-11358'] } }],
    extractors: { filecontent: ['/\\*!? jQuery v(§§version§§)'], filename: ['jquery-(§§version§§)(\\.min)?\\.js'] },
  },
}, RETIRE_SOURCE, 'b'.repeat(64), '2026-12-11T00:00:00Z');
const KEV_NOW = new Date('2026-12-12T00:00:00Z');
const kevTestCatalog = { catalogVersion: '2026.12.11', sha256: 'c'.repeat(64), ids: ['CVE-2019-11358'] };
const advisoryPair = (components) => inspectAdvisoryChecks(components, retireSnap, kevTestCatalog, { now: KEV_NOW });

test('PG-12 filename/URL-inferred version yields candidate rows only; KEV labels them candidate-derived', () => {
  const [cve, kev] = advisoryPair([{ name: 'jquery', version: '2.9.0', method: 'uri' }]);
  assert.equal(cve.counts.confirmed, 0);
  assert.equal(cve.counts.candidate, 1);
  assert.ok(cve.candidates.every((r) => r.basis === 'candidate'));
  assert.equal(kev.status, 'review');
  assert.deepEqual(kev.listed, ['CVE-2019-11358']);
  assert.match(kev.observedValue, /CVE 候補 1件/);
});

test('PG-12 served-file version yields confirmed rows', () => {
  const [cve, kev] = advisoryPair([{ name: 'jquery', version: '2.9.0', method: 'filecontent' }]);
  assert.equal(cve.counts.confirmed, 1);
  assert.equal(cve.counts.candidate, 0);
  assert.ok(cve.candidates.every((r) => r.basis === 'confirmed'));
  assert.match(kev.observedValue, /確認済みの版 1件/);
});

test('PG-12 excluded-range version is excluded, never review', () => {
  const [cve, kev] = advisoryPair([{ name: 'jquery', version: '2.0.0', method: 'filecontent' }]);
  assert.equal(cve.status, 'unverified');
  assert.deepEqual(cve.excluded.map((r) => r.version), ['2.0.0']);
  assert.deepEqual(cve.candidates, []);
  assert.equal(kev.status, 'unconfirmed');
});

test('PG-12 distributor build stays indeterminate: CVE unverified and KEV unmatched', () => {
  const [cve, kev] = advisoryPair([{ name: 'jquery', version: '1.12.4-wp', method: 'filecontent' }]);
  assert.equal(cve.status, 'unverified');
  assert.equal(cve.counts.indeterminate, 1);
  assert.deepEqual(cve.candidates, []);
  assert.equal(kev.status, 'unconfirmed');
  assert.equal(kev.observedValue, '未照合');
});

test('PG-12 EOL: inferred ended cycle is review at reference grade; distributor/prerelease stay unverified', () => {
  const eolSnap = projectLifecycle({
    generated_at: '2026-12-01T00:00:00Z',
    result: { name: 'vue', releases: [
      { name: '2.7', isEol: true, isEoas: true, eolFrom: '2023-12-31' },
      { name: '3.5', isEol: false, isEoas: true },
    ] },
  }, 'a'.repeat(64));
  const at = new Date('2026-12-12');

  const inferred = inspectLifecycle([{ name: 'vue', version: '2.7.16' }], [eolSnap], at);
  assert.equal(inferred.status, 'review');
  assert.equal(inferred.matches[0].versionEvidence, 'reference');

  const served = inspectLifecycle([{ name: 'vue', version: '2.7.16', method: 'filecontent' }], [eolSnap], at);
  assert.equal(served.matches[0].versionEvidence, 'file-content');

  const distributor = inspectLifecycle([{ name: 'vue', version: '2.7.16-patched', method: 'filecontent' }], [eolSnap], at);
  assert.equal(distributor.status, 'unverified');

  const prerelease = inspectLifecycle([{ name: 'vue', version: '2.7.16-rc.1' }], [eolSnap], at);
  assert.equal(prerelease.status, 'unverified');
});

test('PG-12 product advisories: declared version produces candidates only', () => {
  const record = {
    kind: 'cms', vendor: 'wordpress', product: 'wordpress',
    sourceUrl: 'https://wordpress.org/news/2099/01/synthetic-fixture/',
    sourceSha256: 'b'.repeat(64),
  };
  const content = Buffer.from(JSON.stringify({
    format: 'product-advisories-v1', reviewedAt: '2026-12-11T00:00:00Z',
    records: [{ ...record, cve: 'CVE-2099-9001', ranges: [{ from: '6.1', fixed: '6.2.3' }] }],
  }));
  const snap = prepareProductAdvisories(content, createHash('sha256').update(content).digest('hex'));
  const detection = {
    kind: 'cms', product: 'wordpress', version: '6.2.2', versionBasis: 'declared',
    confidence: 'high', basis: [{ code: 'generator' }],
  };
  const result = inspectProductAdvisories([{ id: 'cms', detections: [detection] }], snap, { now: KEV_NOW });
  assert.equal(result.status, 'review');
  assert.equal(result.candidates.length, 1);
  assert.deepEqual(result.candidates.map((r) => r.fixedVersions), [['6.2.3']]);
});

// [red today] PG-12 (PRECISION-GUARD S7): low-confidence detections must not
// supply versions to product advisories. Currently a low-confidence
// declared version still produces a candidate. Unskip after eligibility fix.
test.skip('PG-12 low-confidence detection must supply no product version (red today)', () => {
  const record = {
    kind: 'cms', vendor: 'wordpress', product: 'wordpress',
    sourceUrl: 'https://wordpress.org/news/2099/01/synthetic-fixture/',
    sourceSha256: 'b'.repeat(64),
  };
  const content = Buffer.from(JSON.stringify({
    format: 'product-advisories-v1', reviewedAt: '2026-12-11T00:00:00Z',
    records: [{ ...record, cve: 'CVE-2099-9001', ranges: [{ from: '6.1', fixed: '6.2.3' }] }],
  }));
  const snap = prepareProductAdvisories(content, createHash('sha256').update(content).digest('hex'));
  const detection = {
    kind: 'cms', product: 'wordpress', version: '6.2.2', versionBasis: 'declared',
    confidence: 'low', basis: [{ code: 'generator' }],
  };
  const result = inspectProductAdvisories([{ id: 'cms', detections: [detection] }], snap, { now: KEV_NOW });
  assert.deepEqual(result.candidates, []);
});

// ---- PG-15 DNS/mail/TLS negatives ----

const dnsErr = (code) => Object.assign(new Error('DNS error'), { code });
function dnsResolver(values) {
  return () => ({
    cancel() {},
    async resolveMx(name) { const v = values.MX?.[name]; if (v instanceof Error) throw v; if (v === undefined) throw dnsErr('ENOTFOUND'); return v; },
    async resolveCaa(name) { const v = values.CAA?.[name]; if (v instanceof Error) throw v; if (v === undefined) throw dnsErr('ENOTFOUND'); return v; },
  });
}

test('PG-15 DNS: valid MX/CAA observed; absent MX observed-0 and CAA missing pinned; failure unverified only', async () => {
  const host = 'www.shop.example';
  const name = `${host}.`;

  const valid = byId(await inspectPublicDns(host, { makeResolver: dnsResolver({
    MX: { [name]: [{ priority: 10, exchange: 'mx1.example' }] },
    CAA: { [name]: [{ critical: 0, issue: 'ca.example' }] },
  }) }));
  assert.equal(valid['dns-mx'].status, 'observed');
  assert.equal(valid['dns-caa'].status, 'observed');

  const absent = byId(await inspectPublicDns(host, { makeResolver: dnsResolver({}) }));
  assert.equal(absent['dns-mx'].status, 'observed');
  assert.equal(absent['dns-mx'].observedValue, 'MX 0 件');
  assert.equal(absent['dns-caa'].status, 'missing');

  const failed = byId(await inspectPublicDns(host, { makeResolver: dnsResolver({
    MX: { [name]: dnsErr('ETIMEOUT') },
    CAA: { [name]: dnsErr('ESERVFAIL') },
  }) }));
  assert.equal(failed['dns-mx'].status, 'unverified');
  assert.equal(failed['dns-caa'].status, 'unverified');
});

function mailResolver(values) {
  return () => ({
    cancel() {},
    async resolveTxt(name) {
      const v = values[name];
      if (v instanceof Error) throw v;
      if (v === undefined) throw dnsErr('ENODATA');
      return v;
    },
  });
}

test('PG-15 mail: v=spf1 -all (non-sender) observed; DMARC absent missing pinned; DKIM unconfigured unverified; failure unverified', async () => {
  const host = 'shop.example';
  const dnsName = `${host}.`;
  const dmarcName = `_dmarc.${dnsName}`;

  const nonSender = byId(await inspectMailDns(host, { makeResolver: mailResolver({ [dnsName]: [['v=spf1 -all']] }) }));
  assert.equal(nonSender.spf.status, 'observed');
  assert.equal(nonSender.dmarc.status, 'missing');
  assert.equal(nonSender.dkim.status, 'unverified');

  const valid = byId(await inspectMailDns(host, { makeResolver: mailResolver({
    [dnsName]: [['v=spf1 -all']],
    [dmarcName]: [['v=DMARC1; p=reject']],
  }) }));
  assert.equal(valid.spf.status, 'observed');
  assert.equal(valid.dmarc.status, 'observed');

  const failed = byId(await inspectMailDns(host, { makeResolver: mailResolver({
    [dnsName]: dnsErr('ETIMEOUT'),
    [dmarcName]: dnsErr('ESERVFAIL'),
  }) }));
  assert.equal(failed.spf.status, 'unverified');
  assert.equal(failed.dmarc.status, 'unverified');
  assert.equal(failed.dkim.status, 'unverified');
});

test('PG-15 TLS certificate boundary: 61 days left is grade S, 59 days is not (tls-certificate observed iff S)', () => {
  const now = new Date('2026-12-13T00:00:00Z');
  const mk = (days) => ({ validTo: new Date(now.getTime() + days * 86_400_000), authorized: true });
  assert.equal(evaluateCert(mk(61), now).grade, 'S');
  assert.notEqual(evaluateCert(mk(59), now).grade, 'S');
});

test('PG-15 TLS negotiated: TLSv1.3 handshake observed; absent handshake info unverified', async () => {
  const socket = {
    authorized: true,
    getProtocol: () => 'TLSv1.3',
    getCipher: () => ({ standardName: 'TLS_AES_256_GCM_SHA384', name: 'TLS_AES_256_GCM_SHA384' }),
    getPeerCertificate: () => undefined,
    getPeerX509Certificate: () => undefined,
  };
  const report = await headersReport({}, socket);
  assert.equal(report.checks.find((c) => c.id === 'tls-negotiated').status, 'observed');
  const bare = await headersReport({});
  assert.equal(bare.checks.find((c) => c.id === 'tls-negotiated').status, 'unverified');
});

// ---- PG-16 Crawl / reputation / Web-Check / replay negatives ----

test('PG-16 crawl: absent robots/sitemap are not-applicable/unconfirmed; failure stays unconfirmed, all scoreable false', () => {
  const absent = byId(crawlChecksOf({
    robotsStatus: 404, robotsRuleCount: 0, sitemapStatus: null, sitemapCount: 0, pages: [], failedCount: 0,
  }));
  assert.equal(absent['robots-txt'].status, 'not-applicable');
  assert.equal(absent['sitemap-xml'].status, 'unconfirmed');
  assert.equal(absent['subpage-headers'].status, 'unconfirmed');

  const failed = byId(crawlChecksOf({
    robotsStatus: null, robotsRuleCount: 0, sitemapStatus: null, sitemapCount: 0, pages: [], failedCount: 2,
  }));
  assert.equal(failed['subpage-headers'].status, 'unconfirmed');
  for (const check of [...Object.values(absent), ...Object.values(failed)]) {
    assert.equal(check.scoreable, false, check.id);
  }
});

test('PG-16 reputation: bad snapshot provenance throws at startup; stale snapshot is unverified, never clean-or-listed', () => {
  const data = Buffer.from('192.0.2.1\n');
  const collectedAt = '2026-12-12T00:00:00Z';
  const digest = createHash('sha256').update(data).digest('hex');
  assert.throws(() => prepareLocalPsbl(data, collectedAt, 'a'.repeat(64)), /provenance/);
  const snap = prepareLocalPsbl(data, collectedAt, digest);
  assert.equal(inspectLocalPsbl('192.0.2.1', snap, Date.parse(collectedAt) + 172_800_000).status, 'unverified');
  assert.equal(inspectLocalPsbl('192.0.2.2', snap, Date.parse(collectedAt)).status, 'observed');
});

test('PG-16 Web-Check: handler failure adapts to unconfirmed unscored row; malformed findings throw TypeError loudly', () => {
  const finding = mapWebCheckPayload('dns', 'https://owner.example/', { error: 'stage down' });
  const row = adaptWebCheckFinding(finding);
  assert.equal(row.id, 'web-check-dns');
  assert.equal(row.status, 'unconfirmed');
  assert.equal(row.scoreable, false);
  assert.throws(() => adaptWebCheckFinding(null), TypeError);
});

test('PG-16 replay: schema/mode/status mismatch never yields an observed offline-isolated-browser row', async () => {
  const audit = createWebAudit({
    allowedHosts: ['aigent-ace.com'],
    async dns() { return []; },
    async mail() { return []; },
    async transport(url, options) {
      options.onHtml('<p>x</p>');
      return { target: url, httpStatus: 200, checks: [] };
    },
    replayOwnPage: async () => ({
      schemaVersion: 1, mode: 'wrong-mode', status: 'observed',
      requests: { asset: 0 }, cookies: { attributes: [] },
    }),
  });
  const report = await audit('https://aigent-ace.com/', { auditMode: 'detailed' });
  const row = report.checks.find((c) => c.id === 'offline-isolated-browser');
  assert.notEqual(row?.status, 'observed');
});




