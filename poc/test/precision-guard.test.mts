import { getOwnHost, getOwnTarget } from '../src/own-host.mjs';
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

import { computeBenchmarkMetrics, type BenchmarkPrediction } from '../src/web-bench-metrics.mjs';
import { inspectDetailedPublicResponse } from '../src/web-detailed-response.mjs';
import { inspectResourceLoading, type InspectResourceLoadingOptions } from '../src/web-dynamic.mjs';
import { evaluateCert } from '../src/evaluate.mjs';
import { inspectPublicHtml } from '../src/web-signals.mjs';
import { cspDirectiveNames, runPassiveAudit, summarizeCookieAttributes, type PassiveAuditResult } from '../src/web-passive.mjs';
import { analyzeCssBody, analyzeJsBody, findPossibleSecrets, maskSecretValues } from '../src/web-js-analysis.mjs';
import { buildWebAssetChecks, buildWebAssetChecksFromFetch } from '../src/web-asset-checks.mjs';
import { fetchSameOriginAssets, type AssetFetchResult, type FetchSameOriginAssetsResult } from '../src/web-assets.mjs';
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
import { isRecord, type Finding } from '../src/web-types.mjs';

// ---- Test-local typed helpers (unknown -> guard) ----
function must<T>(value: T | undefined): T {
  if (value === undefined) throw new Error('missing expected value');
  return value;
}

const at = <C,>(checks: Record<string, C>, id: string): C => must(checks[id]);

function metric(check: Record<string, unknown>, key: string): number | undefined {
  const metrics: unknown = check['metrics'];
  if (!isRecord(metrics)) return undefined;
  const value: unknown = metrics[key];
  return typeof value === 'number' ? value : undefined;
}

function detectionsOf(check: Record<string, unknown>): readonly Record<string, unknown>[] {
  const detections: unknown = check['detections'];
  if (!Array.isArray(detections)) throw new Error('detections missing');
  const out: Record<string, unknown>[] = [];
  for (const detection of detections) {
    if (!isRecord(detection)) throw new Error('detection is not an object');
    out.push(detection);
  }
  return out;
}

interface PeerCertDouble {
  readonly issuer?: unknown;
  readonly valid_from?: unknown;
  readonly valid_to?: unknown;
  readonly subjectaltname?: unknown;
  readonly raw?: unknown;
  readonly infoAccess?: unknown;
  readonly issuerCertificate?: PeerCertDouble;
}

interface X509Double {
  readonly fingerprint256?: string;
  readonly raw?: unknown;
  readonly subjectAltName?: unknown;
  readonly validFrom?: unknown;
  readonly validTo?: string;
  readonly issuerCertificate?: X509Double;
  checkHost(host: string, options: { readonly subject: string }): unknown;
  checkIssued(other: X509Double): unknown;
  toLegacyObject?: () => unknown;
}

/** Shape-mirror of the passive-audit TLS socket the doubles hand back. */
interface SocketDouble {
  readonly authorized?: unknown;
  getProtocol?: () => unknown;
  getCipher?: () => { readonly standardName?: unknown; readonly name?: unknown } | undefined;
  getPeerCertificate?: (detailed?: boolean) => PeerCertDouble | undefined;
  getPeerX509Certificate?: () => X509Double | undefined;
  once?: (event: string, listener: (value: unknown) => void) => void;
}

class FakeRequest extends EventEmitter {
  readonly #respond: () => void;
  constructor(respond: () => void) {
    super();
    this.#respond = respond;
  }
  end(): void {
    this.#respond();
  }
  destroy(): this {
    return this;
  }
}

function detectionRecord(detection: unknown): Record<string, unknown> {
  if (!isRecord(detection)) throw new Error('detection is not an object');
  return detection;
}

const BENCH_DIR = join(dirname(fileURLToPath(import.meta.url)), '..', 'tools', 'bench-synth');
const readBench = (rel: string): string => readFileSync(join(BENCH_DIR, rel), 'utf8');
const byId = <C extends { readonly id: string }>(checks: readonly C[]): Record<string, C> =>
  Object.fromEntries(checks.map((c): [string, C] => [c.id, c]));
const flagged = (checks: readonly { readonly id: string; readonly status?: string | undefined }[]): [string, string | undefined][] =>
  checks.filter((c) => c.status === 'review' || c.status === 'missing').map((c): [string, string | undefined] => [c.id, c.status]);

// Transport double in the shape of web-header-standards.test.mjs (no network).
async function headersReport(headers: Record<string, unknown>, socket?: SocketDouble): Promise<PassiveAuditResult> {
  return runPassiveAudit('https://owner.example/', {
    allowedHosts: ['owner.example'],
    observeHttpRedirect: false,
    makeResolver: () => ({ resolve4(): Promise<string[]> { return Promise.resolve(['8.8.8.8']); }, cancel(): void {} }),
    httpsRequest: (_options, respond) => new FakeRequest(() => {
      respond({
        statusCode: 200,
        headers,
        ...(socket === undefined ? {} : { socket }),
        destroy(): void {},
        async *[Symbol.asyncIterator](): AsyncIterator<Buffer> {},
      });
    }),
  });
}
const headerStatus = async (headers: Record<string, unknown>, id: string): Promise<string | undefined> =>
  (await headersReport(headers)).checks.find((c) => c.id === id)?.status;

const sig = (html: unknown, headers: Record<string, unknown> = {}) =>
  byId(inspectPublicHtml(html, { target: 'https://owner.example/', headers }));
const rl = (html: unknown, options: Omit<InspectResourceLoadingOptions, 'target'> = {}) =>
  byId(inspectResourceLoading(html, { target: 'https://owner.example/', includeDynamic: false, ...options }));
const dyn = (html: unknown) => byId(inspectResourceLoading(html, { target: 'https://owner.example/', includeDynamic: true }));
const SHA384 = `sha384-${'B'.repeat(64)}`;

function isBenchmarkPrediction(value: unknown): value is BenchmarkPrediction {
  return isRecord(value)
    && typeof value['itemId'] === 'string'
    && typeof value['target'] === 'string'
    && typeof value['category'] === 'string'
    && typeof value['confidence'] === 'string'
    && typeof value['severity'] === 'number';
}

function benchmarkPredictions(value: unknown): BenchmarkPrediction[] {
  if (!Array.isArray(value)) throw new Error('predictions must be an array');
  const out: BenchmarkPrediction[] = [];
  for (const item of value) {
    if (!isBenchmarkPrediction(item)) throw new Error('prediction is malformed');
    out.push(item);
  }
  return out;
}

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
  const predictions: unknown = [{ itemId: 'p1', target: '/ok', category: 'missing-alt', confidence: 'unverified', severity: 3 }];
  const result = computeBenchmarkMetrics(
    [{ itemId: 'n1', target: '/ok', expectedCategory: null, expectedSeverity: null }],
    benchmarkPredictions(predictions),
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

interface GroundTruthEntry extends Record<string, unknown> {
  readonly site: string;
  readonly page: string;
  readonly expect?: unknown;
}

function flattenGroundTruth(file: string): GroundTruthEntry[] {
  const gt: unknown = JSON.parse(readBench(file));
  if (!isRecord(gt) || !isRecord(gt['sites'])) throw new Error('ground-truth sites missing');
  const entries: GroundTruthEntry[] = [];
  for (const [site, pages] of Object.entries(gt['sites'])) {
    if (!isRecord(pages)) throw new Error('ground-truth pages malformed');
    for (const [page, items] of Object.entries(pages)) {
      if (!Array.isArray(items)) throw new Error('ground-truth items malformed');
      for (const item of items) {
        if (!isRecord(item)) throw new Error('ground-truth item malformed');
        entries.push({ site, page, ...item });
      }
    }
  }
  return entries;
}

test('PG-01 frozen denominators: HTML bench positives pinned, negatives/healthy derived from GT', () => {
  // Z5 GT expansion (2026-12-13): ground-truth.json grew 42 -> 63 entries
  // with positives unchanged at 18 (absent 24 -> 45; all 21 new entries are
  // absent controls on vulnerable pages, healthy still 20/20 absent).
  // Prior pins (40->41 charset reconciliation, 41->42 BOM coverage) kept
  // present at 18 throughout. Denominators are now derived from the GT
  // file itself so a future deliberate GT expansion does not break this
  // pin spuriously; the only hardcoded count left is the scored-positive
  // denominator (18), which run-loopback recall/TP semantics depend on
  // (positiveTotal) and which must still change deliberately.
  const entries = flattenGroundTruth('ground-truth.json');
  const present = entries.filter((e) => e['expect'] === 'present');
  const absent = entries.filter((e) => e['expect'] === 'absent');
  assert.equal(present.length, 18);
  assert.ok(entries.every((e) => e['expect'] === 'present' || e['expect'] === 'absent'));
  assert.equal(absent.length, entries.length - present.length);
  const healthy = entries.filter((e) => e.site === 'healthy');
  assert.ok(healthy.length > 0);
  assert.ok(healthy.every((e) => e['expect'] === 'absent'));
  // Loopback negatives partition by site: healthy (pure negative set,
  // FP=0 guard) + absent controls declared on vulnerable pages (derived
  // count, no frozen ID list — Z5 expanded this set from 4 to 25).
  const vulnAbsent = entries.filter((e) => e.site === 'vulnerable' && e['expect'] === 'absent');
  assert.equal(absent.length, healthy.length + vulnAbsent.length);
});

test('PG-01 frozen denominators: asset bench 70 entries / 45 absent, healthy-assets absent 27', () => {
  const entries = flattenGroundTruth('ground-truth-assets.json');
  assert.equal(entries.length, 70);
  assert.equal(entries.filter((e) => e['expect'] === 'absent').length, 45);
  assert.equal(entries.filter((e) => e['expect'] === 'present').length, 25);
  const healthyAssets = entries.filter((e) => e.site === 'healthy-assets');
  assert.equal(healthyAssets.filter((e) => e['expect'] === 'absent').length, 27);
});

test('PG-01 healthy SRI fixture pin: review with missing=0, unmatchable=2 (adapter stays absent)', () => {
  // S2.4 fixture defect: placeholder digests are length-invalid. The loopback
  // adapter requires metrics.missing > 0 for SRI_MISSING (run-loopback.mjs
  // predictIds); pinning missing=0 here guards that load-bearing rule. If the
  // fixture hashes are fixed (S8 decision 6), this pin must change with them.
  const sri = at(rl(readBench('healthy/index.html')), 'sri-coverage');
  assert.equal(sri['status'], 'review');
  assert.equal(metric(sri, 'missing'), 0);
  assert.equal(metric(sri, 'unmatchable'), 2);
  assert.equal(metric(sri, 'protected'), 0);
  assert.ok(!((metric(sri, 'missing') ?? 0) > 0), 'adapter predicate must stay false on healthy');
});

// ---- PG-02 Frame adapter predicates ----

const NO_FRAME = 'この応答に宣言はありません。';
function framePredicts(headers: Record<string, unknown>): boolean {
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
  assert.ok(frame);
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

test('PG-03 CSP: weak script wildcard is review; Report-Only-only and empty are missing', async () => {
  // Tightened per X7: a wildcard in the effective script directive is a
  // weakness candidate and must not pass as plain observed. Do not loosen
  // the Report-Only/empty pins below.
  assert.equal(await headerStatus({ 'content-security-policy': "default-src 'self'; script-src *" }, 'csp'), 'review');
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

// AK305 deliberate change (AK296 FN-1/FP-1/FN-2): a permissive
// frame-ancestors supersedes X-Frame-Options, enforcement-less CSP never
// passes, and array header values read as present (comma-joined).
// AK317 (AK316 R1): scheme sources and host wildcards supersede XFO too.
test('PG-03 header-4 AK305: frame-ancestors * is review even with XFO DENY; array headers read as present', async () => {
  assert.equal(await headerStatus({ 'x-frame-options': 'DENY', 'content-security-policy': 'frame-ancestors *' }, 'frame'), 'review');
  assert.equal(await headerStatus({ 'x-frame-options': 'DENY', 'content-security-policy': 'frame-ancestors https:' }, 'frame'), 'review');
  assert.equal(await headerStatus({ 'x-frame-options': 'DENY', 'content-security-policy': 'frame-ancestors https://*' }, 'frame'), 'review');
  assert.equal(await headerStatus({ 'content-security-policy': 'frame-ancestors https://example.com' }, 'frame'), 'observed');
  assert.equal(await headerStatus({ 'x-frame-options': 'DENY', 'content-security-policy': "frame-ancestors 'none'" }, 'frame'), 'observed');
  assert.equal(await headerStatus({ 'x-frame-options': 'DENY' }, 'frame'), 'observed');
  assert.equal(await headerStatus({ 'content-security-policy': "foo-src 'self'" }, 'csp'), 'review');
  assert.equal(await headerStatus({ 'content-security-policy': 'report-uri https://example.com/r' }, 'csp'), 'review');
  assert.equal(await headerStatus({ 'content-security-policy': '   ' }, 'csp'), 'missing');
  assert.equal(await headerStatus({ 'content-security-policy': ["default-src 'self'", "script-src 'self'"] }, 'csp'), 'observed');
  assert.equal(await headerStatus({ 'x-content-type-options': ['nosniff'] }, 'nosniff'), 'observed');
  assert.equal(await headerStatus({ 'x-frame-options': ['DENY'] }, 'frame'), 'observed');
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
  assert.ok(check);
  assert.equal(check.status, 'review');
});

test('PG-04 unparseable Set-Cookie is unverified, never clean (transport path)', async () => {
  const report = await headersReport({ 'set-cookie': 'not-a-cookie-header' });
  const check = report.checks.find((c) => c.id === 'cookie-flags');
  assert.ok(check);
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
  assert.ok(check);
  assert.equal(check.status, 'review');
  assert.equal(check.scoreable, false);
});

// ---- PG-05 Mixed-content buckets: signals vs extra must stay separated ----

test('PG-05 http img with upgrade-insecure-requests: signals review, extra upgradable-only (divergence pinned)', () => {
  const html = '<meta http-equiv="Content-Security-Policy" content="upgrade-insecure-requests"><img src="http://img.example/a.png">';
  assert.equal(at(sig(html), 'mixed-content').status, 'review');
  const extra = at(rl(html), 'mixed-content-extra');
  assert.equal(extra['status'], 'observed');
  assert.equal(metric(extra, 'extraHttp'), 0);
  assert.equal(metric(extra, 'upgradable'), 1);
});

test('PG-05 http form with upgrade-insecure-requests: form bucket pinned', () => {
  const html = '<meta http-equiv="Content-Security-Policy" content="upgrade-insecure-requests"><form action="http://forms.example/x"></form>';
  const extra = at(rl(html), 'mixed-content-extra');
  assert.equal(extra['status'], 'review');
  assert.equal(metric(extra, 'form'), 1);
  assert.equal(metric(extra, 'extraHttp'), 1);
});

test('PG-05 anchor-only http navigation is clean in both mixed-content checks', () => {
  const html = '<a href="http://example.com/page">x</a>';
  assert.equal(at(sig(html), 'mixed-content').status, 'observed');
  const extra = at(rl(html), 'mixed-content-extra');
  assert.equal(extra['status'], 'observed');
  assert.equal(metric(extra, 'extraHttp'), 0);
});

// ---- PG-06 Version-source pins ----

test('PG-06 generic-path ?ver= does not override filename version (pinned VER behavior)', () => {
  const inv = at(sig('<script src="https://cdn.example/jquery-1.12.4.min.js?ver=3.7.1"></script>'), 'js-inventory');
  assert.deepEqual(inv.components, [{ name: 'jQuery', version: '1.12.4' }]);
});

test('PG-06 notjquery basename and name-only jquery yield no component', () => {
  const notJ = at(sig('<script src="https://cdn.example/notjquery-1.12.4.min.js"></script>'), 'js-inventory');
  assert.deepEqual(notJ.components, []);
  const nameOnly = at(sig('<script src="https://cdn.example/jquery.min.js"></script>'), 'js-inventory');
  assert.deepEqual(nameOnly.components, []);
});

test('PG-06 WP stock path ?ver= single valid version yields an inferred component', () => {
  const inv = at(sig('<script src="/wp-includes/js/jquery/jquery.min.js?ver=3.7.1"></script>'), 'js-inventory');
  assert.deepEqual(inv.components, [{ name: 'jQuery', version: '3.7.1' }]);
  assert.equal(inv.evidenceLevel, 'inferred');
});

// ---- PG-07 Platform/server hints ----

test('PG-07 Shopify CDN host alone: low confidence, no version, host basis only', () => {
  const det = at(sig('<script src="https://cdn.shopify.com/s/files/1.js"></script>'), 'cms').detections;
  assert.ok(det);
  assert.equal(det.length, 1);
  assert.equal(detectionRecord(must(det[0]))['product'], 'shopify');
  assert.equal(detectionRecord(must(det[0]))['confidence'], 'low');
  assert.equal(detectionRecord(must(det[0]))['version'], null);
  assert.equal(detectionRecord(must(det[0]))['versionBasis'], 'none');
});

test('PG-07 low-confidence host hint does not flip WordPress exclusivity', () => {
  const det = at(sig('<meta name="generator" content="WordPress 6.5"><script src="https://cdn.shopify.com/x.js"></script>'), 'cms').detections;
  assert.ok(det);
  const wp = det.find((d) => detectionRecord(d)['product'] === 'wordpress');
  assert.ok(wp, JSON.stringify(det));
  assert.equal(detectionRecord(wp)['confidence'], 'high');
  assert.equal(detectionRecord(wp)['version'], '6.5');
});

test('PG-07 cross-origin wp-content plugin path yields no plugin slug', () => {
  const check = at(sig('<script src="https://other.example/wp-content/plugins/akismet/akismet.js?ver=1.0"></script>'), 'wp-plugins');
  assert.deepEqual(check.detections, []);
});

test('PG-07 prose generator text is unverified with no detection', () => {
  const check = at(sig('<meta name="generator" content="Powered by WordPress facts">'), 'cms');
  assert.equal(check.status, 'unverified');
  assert.deepEqual(check.detections, []);
});

test('PG-07 spoofable Server header version stays declaration-labelled', () => {
  const det = at(sig('<p>x</p>', { server: 'nginx/1.25.3' }), 'server-software').detections;
  assert.ok(det);
  assert.equal(det.length, 1);
  assert.equal(detectionRecord(must(det[0]))['product'], 'nginx');
  assert.equal(detectionRecord(must(det[0]))['version'], '1.25.3');
  assert.equal(detectionRecord(must(det[0]))['versionBasis'], 'declared');
});

// ---- PG-08 SRI states ----

test('PG-08 SRI states are pinned separately (none/protected/missing/invalid/unmatchable/noCors/module)', () => {
  const cases: [string, string, Record<string, number>][] = [
    ['<script src="/local.js"></script>', 'not-applicable', {}],
    [`<script src="https://cdn.example/a.js" integrity="${SHA384}" crossorigin="anonymous"></script>`, 'observed', { protected: 1 }],
    ['<script src="https://cdn.example/a.js"></script>', 'review', { missing: 1 }],
    ['<script src="https://cdn.example/a.js" integrity="sha1-abc" crossorigin></script>', 'review', { invalid: 1 }],
    ['<script src="https://cdn.example/a.js" integrity="sha384-short" crossorigin></script>', 'review', { unmatchable: 1 }],
    [`<script src="https://cdn.example/a.js" integrity="${SHA384}"></script>`, 'review', { noCors: 1 }],
    [`<script type="module" src="https://cdn.example/a.js" integrity="${SHA384}"></script>`, 'observed', { protected: 1 }],
  ];
  for (const [html, status, metrics] of cases) {
    const sri = at(rl(html), 'sri-coverage');
    assert.equal(sri['status'], status, html.slice(0, 60));
    assert.equal(sri['scoreable'], false);
    for (const [key, value] of Object.entries(metrics)) assert.equal(metric(sri, key), value, `${key} for ${html.slice(0, 60)}`);
  }
});

test('PG-08 GTM-style tag without integrity is review/missing inventory (allowlist decision S8-2 pending)', () => {
  const sri = at(rl('<script src="https://www.googletagmanager.com/gtm.js"></script>'), 'sri-coverage');
  assert.equal(sri['status'], 'review');
  assert.equal(metric(sri, 'missing'), 1);
  assert.equal(sri['scoreable'], false);
});

// ---- PG-09 Dynamic hints stay unverified and out of external-domains ----

test('PG-09 same-host fetch literal produces no candidate host; other-host stays candidate inside unverified dynamic-loads', () => {
  const same = at(dyn('<script>fetch("https://owner.example/api/x");</script>'), 'dynamic-loads');
  assert.equal(same['status'], 'unverified');
  assert.doesNotMatch(String(same['observedValue']), /候補・未確認/u);

  const checks = dyn('<script>fetch("https://api.example.com/x");</script>');
  assert.equal(at(checks, 'dynamic-loads')['status'], 'unverified');
  assert.match(String(at(checks, 'dynamic-loads')['observedValue']), /api\.example\.com/);
  assert.equal(metric(at(checks, 'external-domains'), 'hosts'), 0);
  assert.doesNotMatch(String(at(checks, 'external-domains')['observedValue']), /api\.example\.com/);
});

test('PG-09 document.cookie assignment hint stays inside unverified dynamic-cookies', () => {
  const cookies = at(dyn(`<script>document.cookie = 'a=b';</script>`), 'dynamic-cookies');
  assert.equal(cookies['status'], 'unverified');
  assert.match(String(cookies['observedValue']), /document\.cookie/);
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
  assert.equal(at(checks, 'frame-options').status, 'unverified');
  assert.equal(at(checks, 'origin-agent-cluster').status, 'unverified');
  assert.equal(at(checks, 'permissions-policy').status, 'unverified');
});

test('PG-10 no successful response (headers undefined): every row unverified', () => {
  for (const check of inspectDetailedPublicResponse(undefined)) {
    assert.equal(check.status, 'unverified', check.id);
  }
});

test('PG-10 wildcard CORS is candidate-only (info, high with credentials); specific origin is plain observed', () => {
  const plain = inspectDetailedPublicResponse({ 'access-control-allow-origin': '*' })
    .find((c) => c.id === 'declared-cors');
  assert.ok(plain);
  assert.equal(plain.status, 'review');
  assert.equal(plain.severity, 'info');
  assert.equal(plain.candidateOnly, true);
  assert.equal(plain.confirmedVulnerability, false);

  const cred = inspectDetailedPublicResponse({
    'access-control-allow-origin': '*',
    'access-control-allow-credentials': 'true',
  }).find((c) => c.id === 'declared-cors');
  assert.ok(cred);
  assert.equal(cred.severity, 'high');
  assert.equal(cred.candidateOnly, true);
  assert.equal(cred.confirmedVulnerability, false);

  const specific = inspectDetailedPublicResponse({ 'access-control-allow-origin': 'https://friend.example' })
    .find((c) => c.id === 'declared-cors');
  assert.ok(specific);
  assert.equal(specific.status, 'observed');
  assert.equal(specific.candidateOnly, undefined);
  assert.equal(specific.confirmedVulnerability, undefined);
});

// ---- PG-11 Library identification + asset-body containment harness ----

const PAGE = 'https://example.test';
const fetchedAsset = (over: Partial<AssetFetchResult> = {}): AssetFetchResult => ({
  url: `${PAGE}/assets/app.js`, kind: 'script', ok: true, attempted: true, status: 200,
  sizeBytes: 10, maskedText: 'console.log(1);', maskedCount: 0, error: null, skipReason: null,
  truncated: false, contentType: null, ...over,
});
const fetchResult = (over: Partial<FetchSameOriginAssetsResult> = {}): FetchSameOriginAssetsResult => ({
  pageOrigin: PAGE, fetched: [fetchedAsset()], external: [], totalBytes: 10, totalMaskedCount: 0, ...over,
});
const jsAnalysis = (over: Partial<ReturnType<typeof analyzeJsBody>> = {}): ReturnType<typeof analyzeJsBody> => ({
  libraries: [], externalReferences: [], externalOrigins: [], securityCandidates: [], secretCandidates: [], ...over,
});
const assetChecksFor = (analyses: Parameters<typeof buildWebAssetChecks>[0]['analyses'], fetched: readonly AssetFetchResult[] = [fetchedAsset()]) =>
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
  assert.deepEqual(detectionsOf(at(checks, 'js-library-versions')), []);
});

test('PG-11d window.$ global yields jquery version null at low confidence, never a version detection', () => {
  const analyzed = analyzeJsBody({ content: 'window.$ = myLib;' });
  const lib = analyzed.libraries.find((l) => l.name === 'jquery');
  assert.ok(lib);
  assert.equal(lib.version, null);
  assert.equal(lib.confidence, 'low');
});

// PG-11b (PRECISION-GUARD S7): generic versioned filenames and first-party
// banners stay inventory-grade (low confidence); only known names are high.
test('PG-11b generic filename/banner must not be high-confidence detections', () => {
  const byName = analyzeJsBody({ content: 'var x = 1;', filename: 'my-widget-1.2.3.js' });
  assert.ok(!byName.libraries.some((l) => l.confidence === 'high'), JSON.stringify(byName.libraries));
  const byBanner = analyzeJsBody({ content: '/* Acme Widget v1.2.3 */\nvar x = 1;' });
  assert.ok(!byBanner.libraries.some((l) => l.name === 'acme widget' && l.confidence === 'high'), JSON.stringify(byBanner.libraries));
});

// PG-11c (PRECISION-GUARD S7): filename-vs-banner version conflict
// suppresses to ambiguous (version null), matching web-signals behavior.
test('PG-11c filename/banner conflict must suppress to ambiguous', () => {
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
  assert.ok(css.externalReferences.some((r) => r.url === 'bg.svg' && !r.external));
  const checks = assetChecksFor(
    [{ url: cssUrl, kind: 'stylesheet', js: null, css }],
    [fetchedAsset({ url: cssUrl, kind: 'stylesheet' })],
  );
  const origins = detectionsOf(at(checks, 'asset-external-references')).map((d) => d['origin']);
  assert.ok(!origins.includes('bg.svg'));
  assert.equal(at(checks, 'asset-external-references').scoreable, false);
});

test('PG-11f healthy-assets cross-file isolation: dangerous-api observed/0, masking absent, libraries versioned-current only', async () => {
  const bodies: Record<string, string> = {};
  for (const rel of ['assets/app.js', 'assets/utils.js', 'assets/jquery-3.7.1.min.js', 'assets/style.css', 'assets/bootstrap-5.3.3.min.css']) {
    bodies[rel] = readBench(`healthy-assets/${rel}`);
  }
  const reader = (arg: string | { readonly url: string }): Promise<{ status: number; bodyText: string }> =>
    Promise.resolve().then(() => {
      const url = typeof arg === 'string' ? arg : arg.url;
      const rel = new URL(url).pathname.replace(/^\//, '');
      const body: string | undefined = bodies[rel];
      return body === undefined ? { status: 404, bodyText: '' } : { status: 200, bodyText: body };
    });
  const fetched = await fetchSameOriginAssets({
    pageUrl: 'https://example.test/index.html',
    assets: Object.keys(bodies).map((rel) => ({ url: `/${rel}`, kind: rel.endsWith('.css') ? 'stylesheet' : 'script' })),
    reader,
  });
  const checks = byId(buildWebAssetChecksFromFetch(fetched));
  assert.equal(at(checks, 'js-dangerous-api-candidates').status, 'observed');
  assert.deepEqual(detectionsOf(at(checks, 'js-dangerous-api-candidates')), []);
  assert.equal(checks['asset-secret-masking'], undefined);
  assert.deepEqual(
    detectionsOf(at(checks, 'js-library-versions')).map((d) => `${String(d['name'])}@${String(d['version'])}`),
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
  const danger = at(checks, 'js-dangerous-api-candidates');
  assert.equal(danger.status, 'review');
  assert.equal(danger['candidateOnly'], true);
  assert.equal(danger['confirmedVulnerability'], false);
  assert.equal(danger['severity'], undefined);
});

// PG-13 (PRECISION-GUARD S7): string-literal, same-line block comment and
// template-literal mentions stay silent (code-position masking in
// findSecurityCandidates; real code mentions still fire as candidates).
test('PG-13 string/comment/template API mentions must be silent', () => {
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
  const cases: [string, string][] = [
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

// PG-14 (W4-90): snippet window must mask the full line before slicing, or a
// keyword truncated at the window edge leaks the value into detections.
test('PG-14 truncated-window secrets stay out of dangerous-api detections', () => {
  const url = `${PAGE}/assets/app.js`;
  const cases: [string, string][] = [
    ['const apiKey="canarySecret99"; eval(userInput);', 'canarySecret99'],
    ['const password="canaryPass99xx"; eval(userInput);', 'canaryPass99xx'],
  ];
  for (const [content, canary] of cases) {
    const analyzed = analyzeJsBody({ content });
    const checks = assetChecksFor([{ url, kind: 'script', js: jsAnalysis({ securityCandidates: analyzed.securityCandidates }), css: null }]);
    const danger = at(checks, 'js-dangerous-api-candidates');
    assert.equal(danger.status, 'review', content);
    assert.ok(detectionsOf(danger).length >= 1, content);
    for (const d of detectionsOf(danger)) assert.ok(!String(d['snippet']).includes(canary), `${content} -> ${String(d['snippet'])}`);
    assert.ok(!JSON.stringify(detectionsOf(danger)).includes(canary), content);
  }
});

// PG-14 (PRECISION-GUARD S7): secret reporting is segment-anchored
// (metadata-final segments and bare username are not reported); masking
// stays broad substring matching in the safe direction.
test('PG-14 substring secret keywords must not be reported as secrets', () => {
  const cases = [
    'const username = "clinic-admin-01";',
    'const passwordHint = "first-pet-name-2024";',
    'const tokenCount = "123456789012";',
    'const secretQuestion = "mother-maiden-name";',
  ];
  for (const content of cases) {
    const kinds = findPossibleSecrets(content).map((c) => c.kind);
    assert.ok(!kinds.includes('secret-assignment'), `${content} -> ${String(kinds)}`);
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
const advisoryPair = (components: unknown) => inspectAdvisoryChecks(components, retireSnap, kevTestCatalog, { now: KEV_NOW });

test('PG-12 filename/URL-inferred version yields candidate rows only; KEV labels them candidate-derived', () => {
  const [cve, kev] = advisoryPair([{ name: 'jquery', version: '2.9.0', method: 'uri' }]);
  assert.equal(must(cve.counts).confirmed, 0);
  assert.equal(must(cve.counts).candidate, 1);
  assert.ok(must(cve.candidates).every((r) => r.basis === 'candidate'));
  assert.equal(kev.status, 'review');
  assert.deepEqual(kev.listed, ['CVE-2019-11358']);
  assert.match(kev.observedValue, /CVE 候補 1件/);
});

test('PG-12 served-file version yields confirmed rows', () => {
  const [cve, kev] = advisoryPair([{ name: 'jquery', version: '2.9.0', method: 'filecontent' }]);
  assert.equal(must(cve.counts).confirmed, 1);
  assert.equal(must(cve.counts).candidate, 0);
  assert.ok(must(cve.candidates).every((r) => r.basis === 'confirmed'));
  assert.match(kev.observedValue, /確認済みの版 1件/);
});

test('PG-12 excluded-range version is excluded, never review', () => {
  const [cve, kev] = advisoryPair([{ name: 'jquery', version: '2.0.0', method: 'filecontent' }]);
  assert.equal(cve.status, 'unverified');
  assert.deepEqual(must(cve.excluded).map((r) => r.version), ['2.0.0']);
  assert.deepEqual(must(cve.candidates), []);
  assert.equal(kev.status, 'unconfirmed');
});

test('PG-12 distributor build stays indeterminate: CVE unverified and KEV unmatched', () => {
  const [cve, kev] = advisoryPair([{ name: 'jquery', version: '1.12.4-wp', method: 'filecontent' }]);
  assert.equal(cve.status, 'unverified');
  assert.equal(must(cve.counts).indeterminate, 1);
  assert.deepEqual(must(cve.candidates), []);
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
  assert.equal(must(inferred.matches[0]).versionEvidence, 'reference');

  const served = inspectLifecycle([{ name: 'vue', version: '2.7.16', method: 'filecontent' }], [eolSnap], at);
  assert.equal(must(served.matches[0]).versionEvidence, 'file-content');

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

// PG-12 (PRECISION-GUARD S7): low-confidence detections must not supply
// versions to product advisories (eligibleVersions skips confidence 'low').
test('PG-12 low-confidence detection must supply no product version', () => {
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

// PG-12 allow-list: only 'medium'/'high' supply a version. Missing, unknown,
// or non-string confidence values are skipped fail-closed (no fail-open).
test('PG-12 only medium/high confidence detections supply a product version', () => {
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
  const base = {
    kind: 'cms', product: 'wordpress', version: '6.2.2', versionBasis: 'declared',
    basis: [{ code: 'generator' }],
  };
  for (const confidence of [undefined, null, 'candidate', 'unverified', '', 'LOW', 123, true]) {
    const detection = confidence === undefined ? { ...base } : { ...base, confidence };
    const result = inspectProductAdvisories([{ id: 'cms', detections: [detection] }], snap, { now: KEV_NOW });
    assert.deepEqual(result.candidates, [], `confidence=${String(confidence)}`);
  }
  for (const confidence of ['medium', 'high']) {
    const result = inspectProductAdvisories(
      [{ id: 'cms', detections: [{ ...base, confidence }] }], snap, { now: KEV_NOW });
    assert.equal(result.candidates.length, 1, `confidence=${confidence}`);
  }
});

// ---- PG-15 DNS/mail/TLS negatives ----

const dnsErr = (code: string): Error & { readonly code: string } => Object.assign(new Error('DNS error'), { code });

interface DnsResolverDouble {
  resolveMx(name: string): Promise<unknown>;
  resolveCaa(name: string): Promise<unknown>;
  resolve4(name: string): Promise<unknown>;
  resolve6(name: string): Promise<unknown>;
  resolveCname(name: string): Promise<unknown>;
  resolveNs(name: string): Promise<unknown>;
  cancel(): void;
}

function isDnsResolverDouble(value: unknown): value is DnsResolverDouble {
  return isRecord(value)
    && typeof value['resolveMx'] === 'function'
    && typeof value['resolveCaa'] === 'function'
    && typeof value['cancel'] === 'function';
}

interface DnsDoubleValues {
  readonly MX?: Readonly<Record<string, unknown>>;
  readonly CAA?: Readonly<Record<string, unknown>>;
}

function dnsResolver(values: DnsDoubleValues): () => DnsResolverDouble {
  const lookup = (table: Readonly<Record<string, unknown>> | undefined, name: string): unknown => {
    const v: unknown = table?.[name];
    if (v instanceof Error) throw v;
    if (v === undefined) throw dnsErr('ENOTFOUND');
    return v;
  };
  return () => {
    const resolver: unknown = {
      cancel(): void {},
      resolveMx(name: string): Promise<unknown> { return Promise.resolve().then(() => lookup(values.MX, name)); },
      resolveCaa(name: string): Promise<unknown> { return Promise.resolve().then(() => lookup(values.CAA, name)); },
    };
    if (!isDnsResolverDouble(resolver)) throw new Error('dns double malformed');
    return resolver;
  };
}

test('PG-15 DNS: valid MX/CAA observed; absent MX observed-0 and CAA missing pinned; failure unverified only', async () => {
  const host = 'www.shop.example';
  const name = `${host}.`;

  const valid = byId(await inspectPublicDns(host, { makeResolver: dnsResolver({
    MX: { [name]: [{ priority: 10, exchange: 'mx1.example' }] },
    CAA: { [name]: [{ critical: 0, issue: 'ca.example' }] },
  }) }));
  assert.equal(at(valid, 'dns-mx').status, 'observed');
  assert.equal(at(valid, 'dns-caa').status, 'observed');

  const absent = byId(await inspectPublicDns(host, { makeResolver: dnsResolver({}) }));
  assert.equal(at(absent, 'dns-mx').status, 'observed');
  assert.equal(at(absent, 'dns-mx').observedValue, 'MX 0 件');
  assert.equal(at(absent, 'dns-caa').status, 'missing');

  const failed = byId(await inspectPublicDns(host, { makeResolver: dnsResolver({
    MX: { [name]: dnsErr('ETIMEOUT') },
    CAA: { [name]: dnsErr('ESERVFAIL') },
  }) }));
  assert.equal(at(failed, 'dns-mx').status, 'unverified');
  assert.equal(at(failed, 'dns-caa').status, 'unverified');
});

interface MailResolverDouble {
  resolveTxt(name: string): Promise<readonly (readonly string[] | string)[]>;
  cancel(): void;
}

function mailResolver(values: Record<string, readonly (readonly string[] | string)[] | Error>): () => MailResolverDouble {
  return () => ({
    cancel(): void {},
    resolveTxt(name: string): Promise<readonly (readonly string[] | string)[]> {
      return Promise.resolve().then(() => {
        const v = values[name];
        if (v instanceof Error) throw v;
        if (v === undefined) throw dnsErr('ENODATA');
        return v;
      });
    },
  });
}

test('PG-15 mail: v=spf1 -all (non-sender) observed; DMARC absent missing pinned; DKIM unconfigured unverified; failure unverified', async () => {
  const host = 'shop.example';
  const dnsName = `${host}.`;
  const dmarcName = `_dmarc.${dnsName}`;

  const nonSender = byId(await inspectMailDns(host, { makeResolver: mailResolver({ [dnsName]: [['v=spf1 -all']] }) }));
  assert.equal(at(nonSender, 'spf').status, 'observed');
  assert.equal(at(nonSender, 'dmarc').status, 'missing');
  assert.equal(at(nonSender, 'dkim').status, 'unverified');

  const valid = byId(await inspectMailDns(host, { makeResolver: mailResolver({
    [dnsName]: [['v=spf1 -all']],
    [dmarcName]: [['v=DMARC1; p=reject']],
  }) }));
  assert.equal(at(valid, 'spf').status, 'observed');
  assert.equal(at(valid, 'dmarc').status, 'observed');

  const failed = byId(await inspectMailDns(host, { makeResolver: mailResolver({
    [dnsName]: dnsErr('ETIMEOUT'),
    [dmarcName]: dnsErr('ESERVFAIL'),
  }) }));
  assert.equal(at(failed, 'spf').status, 'unverified');
  assert.equal(at(failed, 'dmarc').status, 'unverified');
  assert.equal(at(failed, 'dkim').status, 'unverified');
});

test('PG-15 TLS certificate boundary: 61 days left is grade S, 59 days is not (tls-certificate observed iff S)', () => {
  const now = new Date('2026-12-13T00:00:00Z');
  const mk = (days: number) => ({ validTo: new Date(now.getTime() + days * 86_400_000), authorized: true });
  assert.equal(evaluateCert(mk(61), now).grade, 'S');
  assert.notEqual(evaluateCert(mk(59), now).grade, 'S');
});

test('PG-15 TLS negotiated: TLSv1.3 handshake observed; absent handshake info unverified', async () => {
  const socket: SocketDouble = {
    authorized: true,
    getProtocol: () => 'TLSv1.3',
    getCipher: () => ({ standardName: 'TLS_AES_256_GCM_SHA384', name: 'TLS_AES_256_GCM_SHA384' }),
    getPeerCertificate: () => undefined,
    getPeerX509Certificate: () => undefined,
  };
  const report = await headersReport({}, socket);
  assert.equal(must(report.checks.find((c) => c.id === 'tls-negotiated')).status, 'observed');
  const bare = await headersReport({});
  assert.equal(must(bare.checks.find((c) => c.id === 'tls-negotiated')).status, 'unverified');
});

// ---- PG-16 Crawl / reputation / Web-Check / replay negatives ----

test('PG-16 crawl: absent robots/sitemap are not-applicable/unconfirmed; failure stays unconfirmed, all scoreable false', () => {
  const absent = byId(crawlChecksOf({
    robotsStatus: 404, robotsRuleCount: 0, sitemapStatus: null, sitemapCount: 0, pages: [], failedCount: 0,
  }));
  assert.equal(at(absent, 'robots-txt').status, 'not-applicable');
  assert.equal(at(absent, 'sitemap-xml').status, 'unconfirmed');
  assert.equal(at(absent, 'subpage-headers').status, 'unconfirmed');

  const failed = byId(crawlChecksOf({
    robotsStatus: null, robotsRuleCount: 0, sitemapStatus: null, sitemapCount: 0, pages: [], failedCount: 2,
  }));
  assert.equal(at(failed, 'subpage-headers').status, 'unconfirmed');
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
  assert.equal(inspectLocalPsbl('192.0.2.1', snap, Date.parse(collectedAt) + 259_200_000).status, 'unverified');
  assert.equal(inspectLocalPsbl('192.0.2.2', snap, Date.parse(collectedAt)).status, 'observed');
});

function isFinding(value: unknown): value is Finding {
  return isRecord(value);
}

function mustFinding(value: unknown): Finding {
  if (!isFinding(value)) throw new TypeError('Malformed Web-Check finding: expected an object');
  return value;
}

test('PG-16 Web-Check: handler failure adapts to unconfirmed unscored row; malformed findings throw TypeError loudly', () => {
  const finding = mapWebCheckPayload('dns', 'https://owner.example/', { error: 'stage down' });
  const row = adaptWebCheckFinding(finding);
  assert.equal(row.id, 'web-check-dns');
  assert.equal(row.status, 'unconfirmed');
  assert.equal(row.scoreable, false);
  const nullFinding: unknown = null;
  assert.throws(() => adaptWebCheckFinding(mustFinding(nullFinding)), TypeError);
});

test('PG-16 replay: schema/mode/status mismatch never yields an observed offline-isolated-browser row', async () => {
  const audit = createWebAudit({
    allowedHosts: [getOwnHost()],
    dns() { return Promise.resolve([]); },
    mail() { return Promise.resolve([]); },
    transport(url, options) {
      const onHtml = options?.onHtml;
      if (onHtml) onHtml('<p>x</p>', { upgradeInsecureRequests: null });
      return Promise.resolve({ target: String(url), observedAt: new Date().toISOString(), httpStatus: 200, checks: [] });
    },
    replayOwnPage: () => Promise.resolve({
      schemaVersion: 1, mode: 'wrong-mode', status: 'observed',
      requests: { asset: 0 }, cookies: { attributes: [] },
    }),
  });
  const report = await audit(getOwnTarget(), { auditMode: 'detailed' });
  const row = report.checks.find((c) => c.id === 'offline-isolated-browser');
  assert.notEqual(row?.status, 'observed');
});

// ---- PG-18 createWebAudit composition over bench fixture bodies ----
// Harness follows PRECISION-GUARD S5.1: logical target https://bench.example/,
// transport = runPassiveAudit with synthetic resolver + in-memory response
// double carrying the live SITE_HEADERS and fixture body (complete:true is
// required by captureHtml). No network, no loopback server.

const auditSnap = projectRetireAdvisories({
  jquery: { vulnerabilities: [{ below: '3.0.0', identifiers: { CVE: ['CVE-2020-12345'] } }] },
}, RETIRE_SOURCE, 'b'.repeat(64), new Date().toISOString());

async function runComposed(body: string, headers: Record<string, unknown>, mode: string) {
  let factoryCalls = 0;
  const reads: string[] = [];
  const audit = createWebAudit({
    allowedHosts: ['bench.example'],
    advisories: auditSnap,
    dns() { return Promise.resolve([]); },
    mail() { return Promise.resolve([]); },
    pinnedAssetReader: () => {
      factoryCalls += 1;
      return (request) => {
        reads.push(request.url);
        return Promise.resolve({ status: 200, contentType: 'application/javascript', bodyText: 'console.log(1);' });
      };
    },
    transport: (url, options) => runPassiveAudit(url, {
      ...options,
      includeHtml: true,
      observeHttpRedirect: false,
      makeResolver: () => ({ cancel() {}, resolve4: () => Promise.resolve(['93.184.216.34']) }),
      httpsRequest: (_opts, cb) => new FakeRequest(() => {
        cb({
          statusCode: 200,
          complete: true,
          headers: { ...headers, 'content-type': 'text/html; charset=utf-8' },
          socket: {
            authorized: false,
            getProtocol: () => undefined,
            getCipher: () => undefined,
            getPeerCertificate: () => undefined,
            getPeerX509Certificate: () => undefined,
          },
          destroy(): void {},
          async *[Symbol.asyncIterator](): AsyncIterator<Buffer> { await Promise.resolve(); yield Buffer.from(body, 'utf8'); },
        });
      }),
    }),
  });
  const report = await audit('https://bench.example/', { publicOnly: true, auditMode: mode });
  return { report, factoryCalls, reads };
}

const ASSET_CHECK_IDS = ['js-library-versions', 'asset-external-references', 'js-dangerous-api-candidates', 'asset-secret-masking'];

test('PG-18 healthy simple mode: zero review/missing, asset reader never invoked, no asset checks', async () => {
  const { report, factoryCalls, reads } = await runComposed(readBench('healthy/index.html'), SITE_HEADERS.healthy, 'simple');
  assert.deepEqual(flagged(report.checks), []);
  assert.equal(factoryCalls, 0);
  assert.deepEqual(reads, []);
  for (const id of ASSET_CHECK_IDS) assert.ok(!report.checks.some((c) => c.id === id), id);
});

test('PG-18 healthy detailed mode: exactly the PG-01 SRI pin flags; revocation stays unverified', async () => {
  const { report } = await runComposed(readBench('healthy/index.html'), SITE_HEADERS.healthy, 'detailed');
  assert.deepEqual(flagged(report.checks), [['sri-coverage', 'review']]);
  const sri = must(report.checks.find((c) => c.id === 'sri-coverage'));
  assert.equal(metric(sri, 'missing'), 0);
  assert.equal(metric(sri, 'unmatchable'), 2);
  assert.equal(report.checks.find((c) => c.id === 'tls-revocation')?.status, 'unverified');
  // Asset bodies here carry no versioned library, so no CVE row may appear
  // (Path B candidate feed needs an explicit version; see web-audit.test.mjs).
  assert.notEqual(report.checks.find((c) => c.id === 'cve-correlation')?.status, 'review');
});

test('PG-18 vulnerable simple mode keeps its flagged set (headers missing, mixed-content, CVE candidate)', async () => {
  const { report } = await runComposed(readBench('vulnerable/index.html'), SITE_HEADERS.vulnerable, 'simple');
  const got = flagged(report.checks);
  for (const expected of [
    ['hsts', 'missing'], ['csp', 'missing'], ['nosniff', 'missing'], ['referrer', 'missing'],
    ['mixed-content', 'review'], ['cve-correlation', 'review'],
  ]) {
    assert.ok(got.some(([id, status]) => id === expected[0] && status === expected[1]), JSON.stringify(got));
  }
});

// ---- PG-19 Inline-script secrets: candidate-only, masked, inert/template excluded ----
// inlineSecretScan (web-signals.mjs) reuses findPossibleSecrets over inline
// bodies, so PG-14's reporting bar applies here too: substring keywords,
// placeholders and short values stay silent; hits never emit plaintext and
// never become confirmed or scoreable.

test('PG-19 inline secret assignment stays candidate-only and masked, never plaintext', () => {
  const canary = 'inlineCanarySecret99';
  const flagged = at(sig(`<script>const apiKey = "${canary}";</script>`), 'inline-script-secrets');
  assert.equal(flagged.status, 'review');
  assert.equal(flagged.candidateOnly, true);
  assert.equal(flagged.confirmedVulnerability, false);
  assert.equal(flagged.scoreable, false);
  assert.equal(must(flagged.detections).length, 1);
  assert.equal(detectionRecord(must(must(flagged.detections)[0]))['kind'], 'secret-assignment');
  assert.match(String(detectionRecord(must(must(flagged.detections)[0]))['maskedValue']), /^\*+\[len=\d+\]$/);
  assert.doesNotMatch(JSON.stringify(flagged), new RegExp(canary));
  const known = at(sig('<script>const k = "AKIAIOSFODNN7EXAMPLE";</script>'), 'inline-script-secrets');
  assert.equal(known.status, 'review');
  assert.equal(detectionRecord(must(must(known.detections)[0]))['kind'], 'aws-access-key-id');
  assert.equal(known.confirmedVulnerability, false);
  assert.doesNotMatch(JSON.stringify(known), /AKIAIOSFODNN7EXAMPLE/);
});

test('PG-19 silent controls: substring keywords, placeholder, short value, clean and inert scripts', () => {
  for (const html of [
    '<script>const username = "clinic-admin-01";</script>',
    '<script>const passwordHint = "first-pet-name-2024";</script>',
    '<script>const tokenCount = "123456789012";</script>',
    '<script>const apiKey = "your-api-key-here-1234";</script>',
    '<script>const apiKey = "short12";</script>',
    '<script>console.log("hello");</script>',
  ]) {
    const check = at(sig(html), 'inline-script-secrets');
    assert.equal(check.status, 'observed', html);
    assert.deepEqual(check.detections, [], html);
  }
  for (const html of [
    '<script type="application/json">{"apiKey":"inlineCanarySecret99"}</script>',
    '<script src="/app.js">const apiKey = "inlineCanarySecret99";</script>',
    '<template><script>const apiKey = "inlineCanarySecret99";</script></template>',
    '<p>no scripts</p>',
  ]) {
    const check = at(sig(html), 'inline-script-secrets');
    assert.equal(check.status, 'not-applicable', html);
    assert.deepEqual(check.detections, [], html);
    assert.doesNotMatch(JSON.stringify(check), /inlineCanarySecret99/, html);
  }
  assert.equal(at(sig(null), 'inline-script-secrets').status, 'unverified');
});

test('PG-19 bench fixtures: healthy not-applicable, vulnerable observed with zero candidates', () => {
  const healthy = at(sig(readBench('healthy/index.html')), 'inline-script-secrets');
  assert.equal(healthy.status, 'not-applicable');
  assert.equal(metric(healthy, 'candidates'), 0);
  const vulnerable = at(sig(readBench('vulnerable/index.html')), 'inline-script-secrets');
  assert.equal(vulnerable.status, 'observed');
  assert.equal(metric(vulnerable, 'candidates'), 0);
  assert.deepEqual(vulnerable.detections, []);
});

// ---- PG-20 Inline/script/link/img/password checks (signals now fire; bench adapter mapping is separate) ----

const PG20_IDS = ['inline-event-handlers', 'inline-scripts', 'target-blank-noopener', 'img-alt', 'img-size', 'password-autocomplete'];

test('PG-20 vulnerable fixture flags all six checks; healthy fixture flags none', () => {
  for (const id of PG20_IDS) {
    assert.equal(at(sig(readBench('vulnerable/index.html')), id).status, 'review', `vulnerable ${id}`);
    assert.equal(at(sig(readBench('healthy/index.html')), id).status, 'observed', `healthy ${id}`);
  }
});

test('PG-20 near-misses: inert/JSON-LD scripts, noopener-only rel, plain links, autocomplete present', () => {
  assert.equal(at(sig('<script type="text/plain">var x = 1;</script>'), 'inline-scripts').status, 'observed');
  assert.equal(at(sig('<script type="application/ld+json">{"a":1}</script>'), 'inline-scripts').status, 'observed');
  assert.equal(at(sig('<a href="https://e.example/" target="_blank" rel="noopener">x</a>'), 'target-blank-noopener').status, 'observed');
  assert.equal(at(sig('<a href="https://e.example/">x</a>'), 'target-blank-noopener').status, 'not-applicable');
  assert.equal(at(sig('<input type="password" autocomplete="current-password">'), 'password-autocomplete').status, 'observed');
  // Attribute present (even off) currently satisfies the check; see S7 product note.
  assert.equal(at(sig('<input type="password" autocomplete="off">'), 'password-autocomplete').status, 'observed');
  // Positive controls stay loud.
  assert.equal(at(sig('<button onclick="go()">x</button>'), 'inline-event-handlers').status, 'review');
  assert.equal(at(sig('<script>var x = 1;</script>'), 'inline-scripts').status, 'review');
  assert.equal(at(sig('<a href="https://e.example/" target="_blank">x</a>'), 'target-blank-noopener').status, 'review');
});

// PG-20 (PRECISION-GUARD S7): alt="" on an explicitly decorative image
// (role="presentation" / role="none" / aria-hidden="true") is exempt;
// missing alt and bare alt="" stay review (GT-faithful, scoreable:false).
test('PG-20 decorative alt="" (role=presentation) must not flag img-alt', () => {
  const check = at(sig('<img src="/x.png" alt="" role="presentation" width="10" height="10">'), 'img-alt');
  assert.equal(check.status, 'observed');
  assert.equal(check.scoreable, false);
  assert.equal(at(sig('<img src="/x.png" alt="" role="none" width="10" height="10">'), 'img-alt').status, 'observed');
  assert.equal(at(sig('<img src="/x.png" alt="" aria-hidden="true" width="10" height="10">'), 'img-alt').status, 'observed');
  assert.equal(at(sig('<img src="/x.png" alt="" width="10" height="10">'), 'img-alt').status, 'review');
  assert.equal(at(sig('<img src="/x.png" width="10" height="10">'), 'img-alt').status, 'review');
});

// ---- PG-21 Meta checks ----

const PG21_IDS = ['meta-description', 'meta-viewport', 'html-lang', 'document-charset'];

test('PG-21 vulnerable about flags all four metas missing; healthy about flags none', () => {
  for (const id of PG21_IDS) {
    assert.equal(at(sig(readBench('vulnerable/about.html')), id).status, 'missing', `vulnerable ${id}`);
    assert.equal(at(sig(readBench('healthy/about.html')), id).status, 'observed', `healthy ${id}`);
  }
});

test('PG-21 charset via HTTP header satisfies document-charset (header precedence pinned)', () => {
  const check = at(sig('<html lang="en"><head><title>t</title></head>', { 'content-type': 'text/html; charset=utf-8' }), 'document-charset');
  assert.equal(check.status, 'observed');
});

// PG-21 (PRECISION-GUARD S7): a description meta present but empty
// counts as missing; a non-empty content is required.
test('PG-21 empty meta description must count as missing', () => {
  const html = '<html lang="en"><head><meta name="description" content=""><meta name="viewport" content="width=device-width"><meta charset="utf-8"><title>t</title>';
  assert.equal(at(sig(html), 'meta-description').status, 'missing');
});





