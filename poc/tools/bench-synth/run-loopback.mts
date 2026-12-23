#!/usr/bin/env node
/**
 * run-loopback.mjs — loopback-HTTP production-path bench (companion to
 * run-production.mjs). Serves the synthetic fixtures from serve.mjs over
 * real loopback HTTP (127.0.0.1, ephemeral port), then runs the
 * production passive pipeline over those live responses:
 *
 *   runPassiveAudit (poc/src/web-passive.mjs, detailedHeaders: true)
 *     -> evaluateHeaders (hsts/csp/nosniff/referrer over live headers),
 *        cookie-flags, https-redirect, tls checks
 *   inspectPublicHtml (poc/src/web-signals.mjs, headers: signalHeaders)
 *     -> mixed-content, js-inventory, ...
 *   inspectResourceLoading (poc/src/web-dynamic.mjs, includeDynamic:false)
 *     -> sri-coverage, mixed-content-extra (form bucket), ...
 *   inspectDetailedPublicResponse (poc/src/web-detailed-response.mjs)
 *     -> frame-options (X-Frame-Options) and other detailed headers
 *   projectForMode(checks, 'detailed')
 *     (mirrors the composition in poc/src/web-audit.mjs for explicit
 *     detailed mode, lines 369-496, minus DNS/mail/advisory/asset/crawl
 *     stages that need public hosts and are unscored here)
 *
 * Why a transport translator is needed (evidence, 2026-12-13 probe):
 *   The production entry points refuse loopback targets before any
 *   connection: parsePublicAuditTarget('http://127.0.0.1:45678/') and
 *   createWebAudit(...) on the same URL throw PassiveAuditError
 *   code=invalid-target; runPassiveAudit pinned to 127.0.0.1 by an
 *   injected resolver throws code=address-not-allowed. No poc/src edits
 *   are made for this bench. So this runner uses only the public
 *   injection seams runPassiveAudit already exposes:
 *     makeResolver  -> returns one synthetic pinned address string
 *                      (93.184.216.34). No DNS query is ever made.
 *     httpsRequest  -> a translator that IGNORES the pinned address and
 *                      port 443 and performs a real GET to the loopback
 *                      bench server (127.0.0.1:<ephemeral>/<site>/<page>)
 *                      instead, returning that live loopback response
 *                      (status, headers, body) to production code.
 *   Every socket this runner opens goes to 127.0.0.1. Fixture URLs that
 *   point at cdn.example.com etc. are never fetched: all production
 *   functions used here are pure string/header inspections.
 *
 * Logical target: production validators require an HTTPS hostname, so
 * the audit target is https://bench.example/<page> (the same logical
 * host run-production.mjs uses). The HTML body and headers are the live
 * loopback response bytes; only the scheme/host label differs from the
 * transport URL. This matters for exactly one check family:
 * mixed-content only fires on HTTPS pages, which is the deployment the
 * healthy fixture assumes (upgrade-insecure-requests). With a literal
 * http://127.0.0.1 target both mixed checks would report not-applicable
 * and MIXED_CONTENT could not be scored at all.
 *
 * Frozen adapter mapping (production check -> ground-truth ID; a
 * prediction is emitted only for ID x page pairs that have a
 * ground-truth entry, exactly like run.mjs scoring scope — extra
 * production predictions elsewhere are printed as unscored):
 *   csp check missing|review                 -> CSP_MISSING
 *   nosniff check missing|review             -> XCTO_MISSING
 *   referrer check missing|review            -> REFERRER_MISSING
 *   no X-Frame-Options response header AND
 *     the live CSP header (web-passive
 *     cspDirectiveNames) lacks
 *     frame-ancestors                        -> FRAME_PROTECTION_MISSING
 *     (header-presence predicate over the live
 *     signalHeaders, not a match on the
 *     detailed row's Japanese wording; see
 *     predictIds adapter-note on row drift)
 *   mixed-content review OR
 *     mixed-content-extra metrics.extraHttp>0 -> MIXED_CONTENT
 *   sri-coverage review AND metrics.missing>0 -> SRI_MISSING
 *     (frozen GT definition: integrity
 *     attribute absent. Production review is
 *     broader — invalid/unmatchable/no-cors
 *     tallies also review — so a review with
 *     missing=0 is suppressed here and
 *     reported as an adapter-note, never
 *     silently TN; see PRODPATH-GAP §3.4)
 *   mixed-content-extra metrics.form>0       -> FORM_HTTP_ACTION
 *   js-inventory component below bench bound -> VULN_LIB_VERSION
 *     (bounds copied from run-production.mjs: jQuery <3.0.0,
 *      Bootstrap <4.0.0, Lodash <4.17.16, AngularJS <1.6.0)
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
 *     Amended 2026-12-13: ground-truth CHARSET_MISSING now means "no
 *     charset declaration by meta or Content-Type header" (was meta-only;
 *     see BENCH-MISS-CLASSIFICATION.md addendum). Production
 *     document-charset (web-signals.mjs) accepts either source, per the
 *     WHATWG HTML encoding-determination order. serve.mjs sends
 *     `text/html; charset=utf-8` on every page except
 *     vulnerable/charset.html (per-page override: no charset parameter,
 *     and the file has no meta charset), so vulnerable/about.html is now
 *     expect=absent (header satisfies) and charset.html is the scored
 *     true positive. vulnerable/bom.html reuses the same override (no
 *     charset parameter, no meta charset) but its leading UTF-8 BOM —
 *     preserved as U+FEFF by web-passive captureHtml — is the
 *     highest-priority WHATWG declaration, so bom.html is expect=absent
 *     on BOM basis and document-charset reads observed via BOM (W4-70).
 *     No residual charset FN remains.
 * HSTS, cookie-flags, TLS, redirect, server-software and the other
 * detailed-response checks are exercised over the live headers and
 * printed, but have no ground-truth ID in ground-truth.json, so they
 * are unscored. TITLE_MISSING and DEPRECATED_TAG still have no
 * production check and are listed as NOT_APPLICABLE.
 *
 * Bench hygiene labeling (PRODPATH-GAP §6 B1/B2, bench-only; no
 * production verdict or ground-truth change):
 *   - The 4 header IDs predicted on vulnerable/about.html with no
 *     ground-truth entry there are a per-site-header artifact:
 *     serve.mjs applies security headers per site (all vulnerable/*
 *     pages get none), while ground-truth.json carries header-4
 *     entries only on index.html. The output labels them as such;
 *     the B1 fix (per-page serve headers or GT entries) lives in
 *     serve.mjs / ground-truth.json, outside this runner.
 *   - SRI narrowing (missing>0) is labeled per page and in the
 *     summary whenever production sri-coverage reviews on
 *     non-missing tallies only, so the healthy TN-by-narrowing
 *     (unmatchable=2 on healthy/index.html) is visible as an
 *     adapter artifact instead of reading as production-clean.
 *
 * Scorer projection is identical to run-production.mjs (severity 3 on
 * both sides; absent entries are negative items) and scores with
 * computeBenchmarkMetrics from poc/src/web-bench-metrics.mjs.
 *
 * Usage:
 *   node poc/tools/bench-synth/run-loopback.mjs
 * Exit code: 0 when the bench ran to completion (misses are results),
 * 2 on fatal error.
 */
import { EventEmitter } from 'node:events';
import { readFileSync } from 'node:fs';
import { get as httpGet } from 'node:http';
import type { IncomingHttpHeaders } from 'node:http';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { inspectPublicHtml } from '../../src/web-signals.mjs';
import { inspectResourceLoading } from '../../src/web-dynamic.mjs';
import type { DynamicCheck } from '../../src/web-dynamic.mjs';
import { inspectDetailedPublicResponse } from '../../src/web-detailed-response.mjs';
import { cspDirectiveNames, runPassiveAudit } from '../../src/web-passive.mjs';
import type { HttpRequestFn } from '../../src/web-passive.mjs';
import { projectForMode } from '../../src/web-mode-projection.mjs';
import type { ModeProjection } from '../../src/web-mode-projection.mjs';
import { computeBenchmarkMetrics } from '../../src/web-bench-metrics.mjs';
import type { BenchmarkGroundTruthItem, BenchmarkMetricsResult, BenchmarkPrediction, CategoryMetrics, SeverityLevel } from '../../src/web-bench-metrics.mjs';
import { isRecord } from '../../src/web-types.mjs';
import type { WebCheck } from '../../src/web-types.mjs';
import { startBenchServer } from './serve.mjs';

const HERE = dirname(fileURLToPath(import.meta.url));
const BENCH_SEVERITY: SeverityLevel = 3;
const LOGICAL_HOST = 'bench.example';
// Synthetic pinned address returned by the injected resolver double.
// runPassiveAudit only checks it is a public IPv4 string; the injected
// httpsRequest translator never dials it (it dials 127.0.0.1 instead),
// and the resolver double never performs a DNS query.
const PINNED_ADDRESS = '93.184.216.34';

// Production component name -> vulnerable-below bound [major, minor, patch].
// Copied from run-production.mjs VULN_BOUNDS (same bench convention).
const VULN_BOUNDS: ReadonlyMap<string, readonly [number, number, number]> = new Map([
  ['jQuery', [3, 0, 0]],
  ['Bootstrap', [4, 0, 0]],
  ['Lodash', [4, 17, 16]],
  ['AngularJS', [1, 6, 0]],
]);

function parseVersion(text: string): [number, number, number] | null {
  const parts: number[] = text.split('.').map((p) => Number.parseInt(p, 10));
  if (parts.length !== 3 || !parts.every((n) => Number.isInteger(n) && n >= 0)) return null;
  const major: number | undefined = parts[0];
  const minor: number | undefined = parts[1];
  const patch: number | undefined = parts[2];
  if (major === undefined || minor === undefined || patch === undefined) return null;
  return [major, minor, patch];
}

function isBelow(version: readonly [number, number, number], bound: readonly [number, number, number]): boolean {
  const [versionMajor, versionMinor, versionPatch] = version;
  const [boundMajor, boundMinor, boundPatch] = bound;
  if (versionMajor !== boundMajor) return versionMajor < boundMajor;
  if (versionMinor !== boundMinor) return versionMinor < boundMinor;
  return versionPatch < boundPatch;
}

/** One real loopback GET の戻り値。 */
interface LoopbackResponse {
  readonly status: number | undefined;
  readonly headers: IncomingHttpHeaders;
  readonly bodyText: string;
}

/** One real loopback GET. Headers keep Node's lowercase/incoming shape. */
function loopbackGet(url: string): Promise<LoopbackResponse> {
  return new Promise<LoopbackResponse>((resolvePromise, rejectPromise) => {
    const req = httpGet(url, { agent: false }, (res) => {
      const chunks: Buffer[] = [];
      res.on('data', (chunk: Buffer) => chunks.push(chunk));
      res.on('end', () => {
        resolvePromise({
          status: res.statusCode,
          headers: res.headers,
          bodyText: Buffer.concat(chunks).toString('utf8'),
        });
      });
      res.on('error', rejectPromise);
    });
    req.on('error', rejectPromise);
  });
}

/** 注入先 (HttpRequestLike) が実際に使う送信リクエストの最小形。 */
interface TranslatorRequest extends EventEmitter {
  end(data?: Uint8Array): void;
  destroy(): EventEmitter;
}

/**
 * Injected httpsRequest double: the production passive transport calls
 * this with a pinned public address and port 443. The double ignores
 * both and performs a real GET against the loopback bench server,
 * translating `mappedPath` (e.g. /vulnerable/index.html) onto it. The
 * response handed back to production code is the live loopback
 * response: status, headers, and body bytes.
 */
function createLoopbackTranslator(origin: string, mappedPath: string): HttpRequestFn {
  return (_options, callback) => {
    const req = new EventEmitter();
    const translatorReq: TranslatorRequest = Object.assign(req, {
      end: (): void => {
        loopbackGet(origin + mappedPath).then(({ status, headers, bodyText }) => {
          const body = Buffer.from(bodyText, 'utf8');
          callback({
            statusCode: status,
            headers,
            complete: true,
            socket: {
              authorized: false,
              getProtocol: () => undefined,
              // authorized: false のため本番側は getCipher を呼ばない。
              // 型上 null は不可のため undefined を返す。
              getCipher: () => undefined,
              getPeerCertificate: () => undefined,
              getPeerX509Certificate: () => undefined,
            },
            destroy() {},
            async *[Symbol.asyncIterator]() {
              await Promise.resolve();
              yield body;
            },
          });
        }).catch((err: unknown) => req.emit('error', err));
      },
      destroy: (): EventEmitter => req,
    });
    return translatorReq;
  };
}

const makeResolverDouble = () => ({
  cancel() {},
  resolve4: () => Promise.resolve([PINNED_ADDRESS]),
});

// Header-4 IDs that serve.mjs applies per site rather than per page
// (see header comment: the vulnerable/about.html unscored artifact).
const PER_SITE_HEADER_IDS = Object.freeze([
  'CSP_MISSING', 'XCTO_MISSING', 'REFERRER_MISSING', 'FRAME_PROTECTION_MISSING',
]);

// Diagnostic probe only — NOT a prediction predicate. Exact production
// wording for an absent X-Frame-Options declaration
// (web-detailed-response.mjs inspectDetailedPublicResponse). The
// FRAME_PROTECTION_MISSING predicate below tests header presence in
// signalHeaders directly; this string is kept solely so a future
// production wording/logic drift surfaces as an adapter-note mismatch
// instead of silently changing predictions (PRODPATH-GAP §3.2).
const NO_FRAME_DECLARATION = 'この応答に宣言はありません。';

function firstById<T extends { readonly id: string }>(checks: readonly T[]): Map<string, T> {
  const byId = new Map<string, T>();
  for (const check of checks) {
    if (!byId.has(check.id)) byId.set(check.id, check);
  }
  return byId;
}

/** 境界の unknown 値を表示文字列にする (文字列以外は String 化する)。 */
function displayValue(value: unknown): string {
  return typeof value === 'string' ? value : String(value);
}

/** 観測値の先頭切り捨て用。本番の観測値は文字列のみのため、それ以外は空にする。 */
function observedText(value: unknown): string {
  return typeof value === 'string' ? value : '';
}

/** DynamicCheck の metrics (unknown) から数値1件を取り出す。 */
function metricNumber(check: DynamicCheck | undefined, key: string): number | undefined {
  const metrics: unknown = check?.['metrics'];
  if (!isRecord(metrics)) return undefined;
  const value: unknown = metrics[key];
  return typeof value === 'number' ? value : undefined;
}

/** predictIds の入力1ページ分。 */
interface PredictIdsInput {
  readonly passiveChecks: readonly WebCheck[];
  readonly signalChecks: ReturnType<typeof inspectPublicHtml>;
  readonly resourceChecks: ReturnType<typeof inspectResourceLoading>;
  readonly detailedChecks: ReturnType<typeof inspectDetailedPublicResponse>;
  readonly signalHeaders: Record<string, unknown> | undefined;
}

/** predictIds の戻り値。 */
interface PredictIdsResult {
  readonly predicted: Set<string>;
  readonly evidence: string[];
  readonly notes: string[];
  readonly sriSuppressedReviews: number;
}

/** Predicted ground-truth IDs for one page (before ground-truth scoping). */
function predictIds({ passiveChecks, signalChecks, resourceChecks, detailedChecks, signalHeaders }: PredictIdsInput): PredictIdsResult {
  const predicted = new Set<string>();
  const evidence: string[] = [];
  const notes: string[] = [];
  let sriSuppressedReviews = 0;
  const passive = firstById(passiveChecks);
  const signals = firstById(signalChecks);
  const resource = firstById(resourceChecks);
  const detailed = firstById(detailedChecks);

  const cspCheck = passive.get('csp');
  if (cspCheck !== undefined && (cspCheck.status === 'missing' || cspCheck.status === 'review')) {
    predicted.add('CSP_MISSING');
    evidence.push(`csp ${displayValue(cspCheck.status)}: ${displayValue(cspCheck['observedValue'])}`);
  }
  const nosniffCheck = passive.get('nosniff');
  if (nosniffCheck !== undefined && (nosniffCheck.status === 'missing' || nosniffCheck.status === 'review')) {
    predicted.add('XCTO_MISSING');
    evidence.push(`nosniff ${displayValue(nosniffCheck.status)}: ${displayValue(nosniffCheck['observedValue'])}`);
  }
  const referrerCheck = passive.get('referrer');
  if (referrerCheck !== undefined && (referrerCheck.status === 'missing' || referrerCheck.status === 'review')) {
    predicted.add('REFERRER_MISSING');
    evidence.push(`referrer ${displayValue(referrerCheck.status)}: ${displayValue(referrerCheck['observedValue'])}`);
  }

  const frame = detailed.get('frame-options');
  const cspNames = cspDirectiveNames(signalHeaders?.['content-security-policy']);
  // Header-presence predicate: the GT predicate is "no X-Frame-Options
  // and no CSP frame-ancestors", so test the live response headers
  // (the same signalHeaders inspectDetailedPublicResponse consumes)
  // instead of string-matching the detailed row's Japanese wording.
  // Predictions therefore survive a production wording change; the
  // row is kept only as a drift probe below.
  const hasSignalHeaders = signalHeaders != null;
  const xfoPresent = signalHeaders != null && Object.hasOwn(signalHeaders, 'x-frame-options');
  if (hasSignalHeaders && !xfoPresent && !cspNames.has('frame-ancestors')) {
    predicted.add('FRAME_PROTECTION_MISSING');
    evidence.push('frame-options: no X-Frame-Options header and CSP header has no frame-ancestors');
  }
  if (hasSignalHeaders && frame) {
    const rowSaysNoDeclaration = frame.observedValue === NO_FRAME_DECLARATION;
    if (rowSaysNoDeclaration === xfoPresent) {
      notes.push(`frame-options row/header mismatch: X-Frame-Options header present=${String(xfoPresent)} but detailed row observedValue=${JSON.stringify(frame.observedValue)} (prediction follows the header, not the row wording)`);
    }
  }

  const mixedExtra = resource.get('mixed-content-extra');
  const mixedSignal = signals.get('mixed-content');
  const extraHttp = metricNumber(mixedExtra, 'extraHttp');
  if (mixedSignal?.status === 'review' || (extraHttp ?? 0) > 0) {
    predicted.add('MIXED_CONTENT');
    evidence.push(`mixed-content=${displayValue(mixedSignal?.status)} mixed-extra extraHttp=${displayValue(extraHttp ?? '?')}`);
  }

  const sri = resource.get('sri-coverage');
  const sriMissing = metricNumber(sri, 'missing');
  if (sri?.['status'] === 'review' && (sriMissing ?? 0) > 0) {
    predicted.add('SRI_MISSING');
    evidence.push(`sri-coverage review, missing=${displayValue(sriMissing)}: ${displayValue(sri['observedValue'])}`);
  } else if (sri?.['status'] === 'review' && (sriMissing ?? 0) === 0) {
    // Frozen-definition narrowing made visible (PRODPATH-GAP §3.4):
    // production review also fires on invalid/unmatchable/no-cors
    // tallies, which the GT definition (integrity attribute absent)
    // does not count as SRI_MISSING. Suppress here, label always.
    const invalid = metricNumber(sri, 'invalid') ?? 0;
    const unmatchable = metricNumber(sri, 'unmatchable') ?? 0;
    const noCors = metricNumber(sri, 'noCors') ?? 0;
    if (invalid + unmatchable + noCors > 0) {
      sriSuppressedReviews += 1;
      notes.push(`SRI_MISSING not predicted: production sri-coverage review rests on non-missing tallies (invalid=${String(invalid)}, unmatchable=${String(unmatchable)}, noCors=${String(noCors)}) suppressed by the frozen adapter rule metrics.missing>0 (GT definition = integrity attribute absent; production review is broader)`);
    }
  }

  const formCount = metricNumber(mixedExtra, 'form');
  if ((formCount ?? 0) > 0) {
    predicted.add('FORM_HTTP_ACTION');
    evidence.push(`mixed-content-extra form bucket=${displayValue(formCount)}`);
  }

  // Static page-attribute checks (web-signals.mjs pageSignalChecks).
  // Production ids are kebab-case; the GT ids below are the explicit map.
  const reviewPairs: readonly (readonly [string, string])[] = [
    ['inline-event-handlers', 'INLINE_EVENT_HANDLER'],
    ['inline-scripts', 'INLINE_SCRIPT'],
    ['target-blank-noopener', 'TARGET_BLANK_NOOPENER'],
    ['img-alt', 'IMG_ALT_MISSING'],
    ['img-size', 'IMG_SIZE_MISSING'],
    ['password-autocomplete', 'PASSWORD_AUTOCOMPLETE_MISSING'],
  ];
  for (const [checkId, gtId] of reviewPairs) {
    const signalCheck = signals.get(checkId);
    if (signalCheck?.status === 'review') {
      predicted.add(gtId);
      evidence.push(`${checkId} review: ${displayValue(signalCheck.observedValue)}`);
    }
  }
  const missingPairs: readonly (readonly [string, string])[] = [
    ['meta-description', 'META_DESCRIPTION_MISSING'],
    ['meta-viewport', 'VIEWPORT_MISSING'],
    ['html-lang', 'LANG_MISSING'],
    ['document-charset', 'CHARSET_MISSING'],
  ];
  for (const [checkId, gtId] of missingPairs) {
    const signalCheck = signals.get(checkId);
    if (signalCheck?.status === 'missing') {
      predicted.add(gtId);
      evidence.push(`${checkId} missing: ${displayValue(signalCheck.observedValue)}`);
    }
  }

  for (const component of signals.get('js-inventory')?.components ?? []) {
    const bound = VULN_BOUNDS.get(component.name);
    const version = parseVersion(component.version);
    if (bound && version && isBelow(version, bound)) {
      predicted.add('VULN_LIB_VERSION');
      evidence.push(`js-inventory: ${component.name} ${component.version} below bench bound ${bound.join('.')}`);
    }
  }
  return { predicted, evidence, notes, sriSuppressedReviews };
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

/** runPage の戻り値1ページ分。 */
interface PageRunResult {
  readonly site: string;
  readonly page: string;
  readonly probe: LoopbackResponse;
  readonly html: string;
  readonly signalHeaders: Record<string, unknown> | undefined;
  readonly passiveChecks: WebCheck[];
  readonly signalChecks: ReturnType<typeof inspectPublicHtml>;
  readonly resourceChecks: ReturnType<typeof inspectResourceLoading>;
  readonly detailedChecks: ReturnType<typeof inspectDetailedPublicResponse>;
  readonly projection: ModeProjection<WebCheck>;
  readonly predicted: Set<string>;
  readonly evidence: string[];
  readonly notes: string[];
  readonly sriSuppressedReviews: number;
}

/** Ground-truth で採点範囲に絞った後の1ページ分。 */
interface ScoredPageResult extends PageRunResult {
  readonly scored: Set<string>;
  readonly unscored: string[];
}

/** Fetch one fixture over loopback and run the production pipeline on it. */
async function runPage(origin: string, site: string, page: string): Promise<PageRunResult> {
  const fixtureText = readFileSync(join(HERE, site, page), 'utf8');
  // Fidelity probe: a direct loopback GET must return the fixture bytes.
  const probe = await loopbackGet(`${origin}/${site}/${page}`);
  if (probe.status !== 200 || probe.bodyText !== fixtureText) {
    throw new Error(`loopback fidelity check failed for ${site}/${page} (status=${String(probe.status)})`);
  }

  const logicalTarget = `https://${LOGICAL_HOST}/${page}`;
  const htmlRef: { value: string | null } = { value: null };
  let upgradeInsecureRequests: boolean | null = null;
  let signalHeaders: Record<string, unknown> | undefined = undefined;
  const passive = await runPassiveAudit(`https://${LOGICAL_HOST}/`, {
    allowedHosts: [LOGICAL_HOST],
    includeHtml: true,
    detailedHeaders: true,
    observeHttpRedirect: false,
    makeResolver: () => makeResolverDouble(),
    httpsRequest: createLoopbackTranslator(origin, `/${site}/${page}`),
    onHtml: (value, meta) => {
      htmlRef.value = value;
      upgradeInsecureRequests = meta.upgradeInsecureRequests ?? null;
    },
    onSignalHeaders: (value) => { signalHeaders = value; },
    onProgress: () => {},
    onAddress: () => {},
    onTls: () => {},
  });
  const capturedHtml: string | null = htmlRef.value;
  if (typeof capturedHtml !== 'string' || !capturedHtml.trim()) {
    throw new Error(`production captureHtml returned no HTML for ${site}/${page}`);
  }
  const signalChecks = inspectPublicHtml(capturedHtml, { target: logicalTarget, headers: signalHeaders });
  const resourceChecks = inspectResourceLoading(capturedHtml, {
    target: logicalTarget,
    upgradeInsecureRequests,
    includeStaticHostNames: false,
    includeDynamic: false,
  });
  const detailedChecks = inspectDetailedPublicResponse(signalHeaders);
  const allChecks: WebCheck[] = [...passive.checks, ...signalChecks, ...resourceChecks, ...detailedChecks.map((check) => ({ ...check }))];
  const projection = projectForMode(allChecks, 'detailed');
  const { predicted, evidence, notes, sriSuppressedReviews } = predictIds({
    passiveChecks: passive.checks,
    signalChecks,
    resourceChecks,
    detailedChecks,
    signalHeaders,
  });
  return {
    site, page, probe, html: capturedHtml, signalHeaders, passiveChecks: passive.checks, signalChecks,
    resourceChecks, detailedChecks, projection, predicted, evidence, notes, sriSuppressedReviews,
  };
}

/** ground-truth.json の1エントリ (本ランナーが使う欄だけ)。 */
interface GroundTruthEntry {
  readonly id: string;
  readonly expect: string;
}

/** ground-truth.json の sites 形 (site -> page -> entries)。 */
type GroundTruthSites = ReadonlyMap<string, ReadonlyMap<string, readonly GroundTruthEntry[]>>;

/** JSON の境界 (unknown) を GroundTruthSites へ絞る。固定フィクスチャ専用の検証。 */
function parseGroundTruth(raw: unknown): GroundTruthSites {
  if (!isRecord(raw)) throw new Error('ground-truth.json: 形式が不正です');
  const sitesValue: unknown = raw['sites'];
  if (!isRecord(sitesValue)) throw new Error('ground-truth.json: sites が不正です');
  const sites = new Map<string, ReadonlyMap<string, readonly GroundTruthEntry[]>>();
  for (const [site, pagesValue] of Object.entries(sitesValue)) {
    if (!isRecord(pagesValue)) throw new Error(`ground-truth.json: site ${site} が不正です`);
    const pages = new Map<string, readonly GroundTruthEntry[]>();
    for (const [page, entriesValue] of Object.entries(pagesValue)) {
      if (!Array.isArray(entriesValue)) throw new Error(`ground-truth.json: ${site}/${page} が不正です`);
      const parsedEntries: GroundTruthEntry[] = [];
      for (const entryValue of entriesValue) {
        if (!isRecord(entryValue)) throw new Error(`ground-truth.json: ${site}/${page} のエントリが不正です`);
        const id: unknown = entryValue['id'];
        const expect: unknown = entryValue['expect'];
        if (typeof id !== 'string' || typeof expect !== 'string') {
          throw new Error(`ground-truth.json: ${site}/${page} のエントリが不正です`);
        }
        parsedEntries.push({ id, expect });
      }
      pages.set(page, parsedEntries);
    }
    sites.set(site, pages);
  }
  return sites;
}

/** 採点用に広げた1エントリ。 */
interface ScoringEntry {
  readonly site: string;
  readonly page: string;
  readonly id: string;
  readonly expect: string;
}

/** 採点結果1行。 */
interface ScoredEntry extends ScoringEntry {
  readonly detected: boolean;
  readonly bucket: string;
}

async function main(): Promise<void> {
  const gtRaw: unknown = JSON.parse(readFileSync(join(HERE, 'ground-truth.json'), 'utf8'));
  const gt = parseGroundTruth(gtRaw);
  console.log('[bench-loopback] production pipeline: web-passive runPassiveAudit (detailedHeaders) + web-signals inspectPublicHtml + web-dynamic inspectResourceLoading + web-detailed-response inspectDetailedPublicResponse + projectForMode(detailed)');
  console.log('[bench-loopback] transport: real loopback HTTP via serve.mjs; production httpsRequest seam translated to 127.0.0.1 (see header comment)');
  console.log(`[bench-loopback] logical target: https://${LOGICAL_HOST}/<page> (production validator rejects loopback/IP/http targets)`);

  const bench = await startBenchServer();
  const pageResults = new Map<string, ScoredPageResult>();
  const entries: ScoringEntry[] = [];
  try {
    console.log(`[bench-loopback] server: ${bench.origin} (127.0.0.1 ephemeral, loopback only)`);
    for (const [site, pages] of gt) {
      for (const [page, pageEntries] of pages) {
        const result = await runPage(bench.origin, site, page);
        // Ground-truth scoping (run.mjs convention): only ID x page pairs
        // with a ground-truth entry are scored; other production
        // predictions are reported as unscored extras, never hidden.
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

  console.log('\n[bench-loopback] per-page production evidence (live loopback response -> production checks)');
  for (const [key, r] of pageResults) {
    const headerNames = Object.keys(r.probe.headers).sort().join(', ');
    console.log(`  ${key} loopback GET ${String(r.probe.status)} bytes=${String(Buffer.byteLength(r.probe.bodyText, 'utf8'))} bodyMatchesFixture=yes`);
    console.log(`    response headers: ${headerNames}`);
    console.log(`    displayed=${String(r.projection.displayed.length)}/${String(r.projection.total)} (detailed projection)`);
    for (const check of r.passiveChecks) {
      console.log(`    passive/${check.id.padEnd(16)} ${String(check.status).padEnd(12)} ${observedText(check['observedValue']).slice(0, 80)}`);
    }
    for (const id of ['mixed-content', 'js-inventory', 'inline-event-handlers', 'inline-scripts',
      'target-blank-noopener', 'img-alt', 'img-size', 'password-autocomplete',
      'meta-description', 'meta-viewport', 'html-lang', 'document-charset']) {
      const check = r.signalChecks.find((c) => c.id === id);
      const components = check?.components;
      const extra = components !== undefined && components.length > 0 ? ` components=${JSON.stringify(components)}` : '';
      console.log(`    signals/${id.padEnd(16)} ${String(check?.status).padEnd(12)} ${(check?.observedValue ?? '').slice(0, 80)}${extra}`);
    }
    for (const id of ['sri-coverage', 'mixed-content-extra']) {
      const check = r.resourceChecks.find((c) => c.id === id);
      console.log(`    resource/${id.padEnd(15)} ${String(check?.['status']).padEnd(12)} metrics=${JSON.stringify(check?.['metrics'] ?? {})}`);
    }
    const frame = r.detailedChecks.find((c) => c.id === 'frame-options');
    console.log(`    detailed/frame-options  ${String(frame?.status).padEnd(12)} ${(frame?.observedValue ?? '').slice(0, 80)}`);
    console.log(`    -> scored predictions: ${[...r.scored].join(', ') || '(none)'}`);
    if (r.unscored.length > 0) {
      const artifact = r.unscored.every((id) => PER_SITE_HEADER_IDS.includes(id));
      const label = artifact
        ? ' [per-site-header artifact (B1): serve.mjs sends security headers per site, so every vulnerable/* page predicts header-4; ground-truth.json has no header-4 entries on about.html — unscored scope artifact, not production misses]'
        : '';
      console.log(`    -> unscored predictions (no ground-truth entry on this page): ${r.unscored.join(', ')}${label}`);
    }
    for (const line of r.evidence) console.log(`       evidence: ${line}`);
    for (const line of r.notes) console.log(`       adapter-note: ${line}`);
  }

  // Entry-level scoring in the same shape as run.mjs.
  const mappableIds = new Set([
    'CSP_MISSING', 'XCTO_MISSING', 'FRAME_PROTECTION_MISSING', 'REFERRER_MISSING',
    'MIXED_CONTENT', 'VULN_LIB_VERSION', 'SRI_MISSING', 'FORM_HTTP_ACTION',
    'INLINE_EVENT_HANDLER', 'INLINE_SCRIPT', 'TARGET_BLANK_NOOPENER',
    'IMG_ALT_MISSING', 'IMG_SIZE_MISSING', 'PASSWORD_AUTOCOMPLETE_MISSING',
    'META_DESCRIPTION_MISSING', 'VIEWPORT_MISSING', 'LANG_MISSING', 'CHARSET_MISSING',
  ]);
  let tp = 0; let fp = 0; let fn = 0; let tn = 0;
  const notApplicableIds = new Set<string>();
  const rows: ScoredEntry[] = [];
  for (const entry of entries) {
    const pageResult = pageResults.get(`${entry.site}/${entry.page}`);
    if (pageResult === undefined) throw new Error(`missing page result: ${entry.site}/${entry.page}`);
    const detected = pageResult.scored.has(entry.id);
    const expectedPresent = entry.expect === 'present';
    let bucket: string;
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

  console.log('\n[bench-loopback] per-entry results (production predictions vs ground-truth.json)');
  for (const r of rows) {
    const mark = r.bucket === 'tp' || r.bucket === 'tn' ? 'PASS' : 'FAIL';
    const na = mappableIds.has(r.id) ? '' : ' NOT_APPLICABLE(no production check)';
    console.log(`  [${mark}] ${r.site}/${r.page} ${r.id.padEnd(32)} expect=${r.expect.padEnd(6)} detected=${r.detected ? 'present' : 'absent'}${na}`);
  }

  // Scorer projection (identical convention to run-production.mjs).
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

  // Mappable-subset series: only the IDs with a production counterpart.
  const subsetGt = groundTruth.filter((g) => {
    const category: string | undefined = g.itemId.split('#')[1];
    return category !== undefined && mappableIds.has(category);
  });
  const subsetPred = predictions.filter((p) => mappableIds.has(p.category));
  const subsetMetrics = computeBenchmarkMetrics(subsetGt, subsetPred);

  console.log('\n[bench-loopback] scores (web-bench-metrics, main series)');
  printMetrics(`OVERALL(n=${String(entries.length)})`, metrics);
  console.log('  precision denominator: confirmed predictions judged (predictions - matched-to-unconfirmed)');
  console.log('  recall denominator: positive ground-truth items (expectedCategory != null)');
  console.log('  per-category (mappable IDs):');
  for (const id of [...mappableIds].sort()) {
    const c: CategoryMetrics | undefined = metrics.byCategory[id];
    if (c === undefined) continue;
    console.log(`    ${id.padEnd(24)} TP=${String(c.tp)} FP=${String(c.fp)} FN=${String(c.fn)} precision=${fmt(c.precision)} recall=${fmt(c.recall)} F1=${fmt(c.f1)}`);
  }
  console.log('  categories with no production check: precision=null recall=0.000 (never predicted; counted in FN)');
  printMetrics('SUBSET(mappable-only)', subsetMetrics);
  console.log(`  entry-level (run.mjs shape): TP=${String(tp)} FP=${String(fp)} FN=${String(fn)} TN=${String(tn)} (n=${String(entries.length)})`);
  const unscoredAll = [...pageResults.values()].flatMap((r) => r.unscored);
  console.log(`  unscored production predictions (no ground-truth entry for that ID x page): ${String(unscoredAll.length)} (${unscoredAll.join(', ') || 'none'})`);
  const artifactPages = [...pageResults.entries()]
    .filter(([, r]) => r.unscored.length > 0 && r.unscored.every((id) => PER_SITE_HEADER_IDS.includes(id)))
    .map(([key]) => key);
  if (artifactPages.length > 0) {
    console.log(`  unscored artifact: all on ${artifactPages.join(', ')} — per-site-header artifact (B1): serve.mjs applies headers per site while ground-truth.json has no header-4 entries on about.html; these are scope artifacts, not production misses (fix: per-page headers in serve.mjs or GT entries)`);
  }
  const sriSuppressedTotal = [...pageResults.values()].reduce((sum, r) => sum + r.sriSuppressedReviews, 0);
  console.log(`  SRI adapter narrowing: production sri-coverage reviews suppressed by the frozen missing>0 rule on ${String(sriSuppressedTotal)} page(s) (see adapter-note lines; healthy SRI TN-by-narrowing, PRODPATH-GAP §3.4)`);
  console.log(`  NOT_APPLICABLE IDs (${String(notApplicableIds.size)}): ${[...notApplicableIds].sort().join(', ')}`);
  console.log('[bench-loopback] done. Misses above are production-coverage results, not runner failures.');
}

main().catch((err: unknown) => {
  console.error('[bench-loopback] fatal:', err);
  process.exit(2);
});


