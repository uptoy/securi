// e2e-flow.test.mjs — loopback E2E over real HTTP.
//
// Run: SECURI_OWN_HOST=example.test node --test test/e2e-flow.test.mjs
// (npm test sets the same default; the ??= below only fills an unset env.)
//
// Flow under test, all over 127.0.0.1, no external network:
//   POST /diagnosis (simple|detailed) -> 303 /results/<id>
//   POST /results/<id>/run, concurrently poll GET /results/<id>/status
//     until completed -> GET /results/<id> shows the executed mode label
//   detailed job -> GET /results/<id>/report.pdf returns %PDF- bytes
//   invalid form mode -> 400, no job created
//
// Servers: createPortfolioServer (bin/portfolio.mjs) on an ephemeral
// loopback port, per the harness patterns in portfolio.test.mjs, plus the
// bench fixture server (tools/bench-synth/serve.mjs) on 127.0.0.1.
//
// The audit function injected into auditSettings composes the same
// production subset as tools/bench-synth/run-loopback.mjs runPage():
// runPassiveAudit (web-passive) + inspectPublicHtml (web-signals) +
// inspectResourceLoading (web-dynamic, includeDynamic:false) +
// inspectDetailedPublicResponse (detailed tier only, as in web-audit.mjs)
// + projectForMode (web-mode-projection), with auditMode/modeProjection
// recorded the way createWebAudit records them for explicit modes.
// DNS/mail/asset/crawl stages are excluded exactly as in run-loopback.mjs:
// they need public hosts and are unscored here.
//
// Transport seam (same deviation run-loopback.mjs documents): production
// validators reject loopback/IP/http targets, so the logical target stays
// https://<SECURI_OWN_HOST>/ while the injected httpsRequest ignores the
// pinned address/port and performs a real GET to the loopback bench
// server; the injected resolver returns one synthetic address string and
// makes no DNS query. Every socket opened goes to 127.0.0.1. Fixture URLs
// pointing outside (cdn.example.com etc.) are never fetched: the signal
// and resource inspections are pure string/header inspections.
import { getOwnHost, getOwnTarget } from '../src/own-host.mjs';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { EventEmitter } from 'node:events';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { get as httpGet, type IncomingHttpHeaders } from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, before, test, type TestContext } from 'node:test';
import { fileURLToPath } from 'node:url';
import { createPortfolioServer } from '../bin/portfolio.mjs';
import { inspectDetailedPublicResponse } from '../src/web-detailed-response.mjs';
import { inspectResourceLoading } from '../src/web-dynamic.mjs';
import { projectForMode } from '../src/web-mode-projection.mjs';
import { runPassiveAudit, type HttpRequestFn, type HttpRequestLike, type PassiveResponseLike, type PinnedRequestOptions, type RunPassiveAuditOptions } from '../src/web-passive.mjs';
import type { WebCheck } from '../src/web-types.mjs';
import { inspectPublicHtml } from '../src/web-signals.mjs';
import { startBenchServer } from '../tools/bench-synth/serve.mjs';

process.env['SECURI_OWN_HOST'] ??= 'example.test';

const BENCH_DIR = fileURLToPath(new URL('../tools/bench-synth/', import.meta.url));
const FIXTURE_SITE_PATH = '/healthy/index.html';
// Returned by the resolver double only; never dialed, no DNS query made.
const PINNED_ADDRESS = '93.184.216.34';
const OWNER_CREDENTIAL = 'owner:' + 'a'.repeat(43);
const AUTHORIZATION = 'Basic ' + Buffer.from(OWNER_CREDENTIAL).toString('base64');
const FORM_ORIGIN = 'https://portfolio.example';

type BenchServerHandle = Awaited<ReturnType<typeof startBenchServer>>;

let bench: BenchServerHandle | undefined;

function currentBench(): BenchServerHandle {
  if (bench === undefined) throw new Error('bench server is not started');
  return bench;
}

function must<T>(value: T | undefined | null, message: string): T {
  if (value === undefined || value === null) throw new Error(message);
  return value;
}

function isRecordValue(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

async function jsonRecord(response: Response): Promise<Record<string, unknown>> {
  const parsed: unknown = await response.json();
  if (!isRecordValue(parsed)) throw new Error('expected a JSON object response');
  return parsed;
}

interface LoopbackGetResult {
  readonly status: number | undefined;
  readonly headers: IncomingHttpHeaders;
  readonly bodyText: string;
}

interface BenchReportModeProjection {
  readonly total: number;
  readonly displayedCount: number;
  readonly withheldCounts: Readonly<Record<string, number>>;
}

interface BenchReport {
  readonly target: string;
  readonly observedAt: string;
  readonly httpStatus: number | null | undefined;
  readonly auditMode: string;
  readonly checks: readonly WebCheck[];
  readonly modeProjection?: BenchReportModeProjection;
}

interface CapturedReport {
  report?: BenchReport;
}

interface BenchAuditOptions {
  readonly onProgress?: (phase: string) => void;
  readonly auditMode?: string;
}

type BenchAuditFn = (target: string, options: BenchAuditOptions) => Promise<BenchReport>;

// Fidelity probe (run-loopback.mjs convention): the loopback GET must
// return the fixture bytes before any production check consumes them.
before(async () => {
  const started = await startBenchServer();
  bench = started;
  const fixtureText = await readFile(join(BENCH_DIR, 'healthy', 'index.html'), 'utf8');
  const probe = await loopbackGet(started.origin + FIXTURE_SITE_PATH);
  assert.equal(probe.status, 200);
  assert.equal(probe.bodyText, fixtureText);
});

after(async () => {
  await currentBench().close();
});

/** One real loopback GET. Headers keep Node's lowercase/incoming shape. */
function loopbackGet(url: string): Promise<LoopbackGetResult> {
  return new Promise<LoopbackGetResult>((resolvePromise, rejectPromise) => {
    const req = httpGet(url, { agent: false }, (res) => {
      const chunks: Buffer[] = [];
      res.on('data', (chunk: Buffer) => { chunks.push(chunk); });
      res.on('end', () => { resolvePromise({
        status: res.statusCode,
        headers: res.headers,
        bodyText: Buffer.concat(chunks).toString('utf8'),
      }); });
      res.on('error', rejectPromise);
    });
    req.on('error', rejectPromise);
  });
}

/**
 * Injected httpsRequest double (bench transport translator): ignores the
 * pinned address and port 443, performs a real GET to the loopback bench
 * server, and hands the live response to production code.
 */
function createLoopbackTranslator(origin: string, mappedPath: string): HttpRequestFn {
  return (_options: PinnedRequestOptions, callback: (response: PassiveResponseLike) => void): HttpRequestLike => {
    const emitter = new EventEmitter();
    const req = Object.assign(emitter, {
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
              getCipher: () => undefined,
              getPeerCertificate: () => undefined,
              getPeerX509Certificate: () => undefined,
            },
            destroy: (): void => {},
            async *[Symbol.asyncIterator](): AsyncIterator<Buffer> {
              await Promise.resolve();
              yield body;
            },
          });
        }).catch((err: unknown) => { emitter.emit('error', err); });
      },
      destroy: (): EventEmitter => emitter,
    });
    return req;
  };
}

type ResolverDouble = ReturnType<NonNullable<RunPassiveAuditOptions['makeResolver']>>;

const makeResolverDouble: () => ResolverDouble = () => ({
  cancel: (): void => {},
  resolve4: (): Promise<string[]> => Promise.resolve([PINNED_ADDRESS]),
});

// Same production subset as run-loopback.mjs runPage(), with the mode
// handling createWebAudit applies for explicit simple/detailed modes:
// detailedHeaders only in detailed, detailed-response checks only in
// detailed, modeProjection recorded only in simple, auditMode echoed.
function createBenchAudit(captured: CapturedReport): BenchAuditFn {
  return async (target: string, { onProgress, auditMode }: BenchAuditOptions): Promise<BenchReport> => {
    const effectiveMode = auditMode === 'simple' ? 'simple' : 'detailed';
    onProgress?.('requesting');
    const htmlRef: { value: string | null } = { value: null };
    const upgradeRef: { value: boolean | null } = { value: null };
    let signalHeaders: Record<string, unknown> | undefined;
    const passive = await runPassiveAudit(target, {
      allowedHosts: [getOwnHost()],
      includeHtml: true,
      detailedHeaders: effectiveMode === 'detailed',
      observeHttpRedirect: false,
      makeResolver: makeResolverDouble,
      httpsRequest: createLoopbackTranslator(currentBench().origin, FIXTURE_SITE_PATH),
      onHtml: (value, meta) => {
        htmlRef.value = value;
        upgradeRef.value = meta.upgradeInsecureRequests ?? null;
      },
      onSignalHeaders: (value) => { signalHeaders = value; },
      onProgress: () => {},
      onAddress: () => {},
      onTls: () => {},
    });
    const capturedHtml: string | null = htmlRef.value;
    if (typeof capturedHtml !== 'string' || !capturedHtml.trim()) {
      throw new Error(`production captureHtml returned no HTML for ${FIXTURE_SITE_PATH}`);
    }
    onProgress?.('evaluating');
    const signalChecks = inspectPublicHtml(capturedHtml, { target, headers: signalHeaders });
    const resourceChecks = inspectResourceLoading(capturedHtml, {
      target,
      upgradeInsecureRequests: upgradeRef.value,
      includeStaticHostNames: false,
      includeDynamic: false,
    });
    const detailedChecks = effectiveMode === 'detailed'
      ? inspectDetailedPublicResponse(signalHeaders) : [];
    const allChecks: WebCheck[] = [...passive.checks, ...signalChecks, ...resourceChecks, ...detailedChecks.map((check) => ({ ...check }))];
    const projection = projectForMode(allChecks, effectiveMode);
    onProgress?.('reporting');
    const report: BenchReport = {
      target,
      observedAt: new Date().toISOString(),
      httpStatus: passive.httpStatus,
      auditMode: effectiveMode,
      checks: projection.displayed,
      ...(effectiveMode === 'simple' ? { modeProjection: {
        total: projection.total,
        displayedCount: projection.displayed.length,
        withheldCounts: projection.withheldCounts,
      } } : {}),
    };
    captured.report = report;
    return report;
  };
}

// Portfolio harness (portfolio.test.mjs localFiles/localServer pattern):
// fresh directory + server per test, so each job gets its own routes
// state (one running job + 10s start interval) without cross-test waits.
async function localServer(t: TestContext, captured: CapturedReport): Promise<string> {
  const directory = await mkdtemp(join(tmpdir(), 'e2e-flow-test-'));
  t.after(() => rm(directory, { recursive: true, force: true }));
  await Promise.all([
    writeFile(join(directory, 'report.html'), '<!doctype html><title>E2E fixture</title>'),
    writeFile(join(directory, 'report.pdf'), '%PDF-1.7\n%%EOF\n'),
  ]);
  const server = await createPortfolioServer({
    directory,
    auth: 'basic',
    basicCredentials: JSON.stringify({
      owner: createHash('sha256').update(OWNER_CREDENTIAL).digest('hex'),
    }),
    auditSettings: {
      origin: FORM_ORIGIN,
      allowedHosts: [getOwnHost()],
      audit: createBenchAudit(captured),
    },
  });
  await new Promise<void>((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', () => { resolve(); });
  });
  t.after(() => new Promise<void>((resolve, reject) => {
    server.close((error) => { if (error) { reject(error); } else { resolve(); } });
  }));
  const address = server.address();
  if (address === null || typeof address === 'string') assert.fail('expected a listening address');
  return `http://127.0.0.1:${String(address.port)}`;
}

async function pollStatus(base: string, route: string): Promise<Record<string, unknown>> {
  const deadline = Date.now() + 15_000;
  let last: Record<string, unknown> | undefined;
  while (Date.now() < deadline) {
    const response = await fetch(base + route + '/status', {
      headers: { authorization: AUTHORIZATION },
    });
    assert.equal(response.status, 200);
    last = await jsonRecord(response);
    if (last['state'] === 'completed' || last['state'] === 'failed') return last;
    await new Promise((resolve) => setTimeout(resolve, 150));
  }
  assert.fail(`polling ${route}/status timed out; last status=${JSON.stringify(last)}`);
}

// Submit -> run (concurrently poll /status) -> completed result page.
// Returns { route, html, report } for mode-specific assertions.
async function runDiagnosisFlow(t: TestContext, mode: string): Promise<{ base: string; route: string; html: string; report: BenchReport }> {
  const captured: CapturedReport = {};
  const base = await localServer(t, captured);
  const created = await fetch(base + '/diagnosis', {
    method: 'POST',
    redirect: 'manual',
    headers: { origin: FORM_ORIGIN, authorization: AUTHORIZATION },
    body: new URLSearchParams({ url: getOwnTarget(), mode }),
  });
  assert.equal(created.status, 303);
  const route = must(created.headers.get('location'), 'missing redirect location');
  assert.match(route, /^\/results\/[0-9a-f-]+$/);

  const queued = await fetch(base + route + '/status', {
    headers: { authorization: AUTHORIZATION },
  });
  const queuedStatus = await jsonRecord(queued);
  const queuedState: unknown = queuedStatus['state'];
  assert.ok(typeof queuedState === 'string' && ['queued', 'running'].includes(queuedState), 'server auto-start may already have begun');

  const runPromise = fetch(base + route + '/run', {
    method: 'POST',
    redirect: 'manual',
    headers: { origin: FORM_ORIGIN, authorization: AUTHORIZATION },
  });
  const status = await pollStatus(base, route);
  assert.equal((await runPromise).status, 303);
  assert.equal(status['state'], 'completed', `job failed: ${JSON.stringify(status)}`);

  const result = await fetch(base + route, { headers: { authorization: AUTHORIZATION } });
  assert.equal(result.status, 200);
  return { base, route, html: await result.text(), report: must(captured.report, 'missing captured report') };
}

function headerModeLabel(html: string): string | null {
  return html.match(/<p class="diagnosis-mode">([^<]+)<\/p>/)?.[1] ?? null;
}

test('simple diagnosis over loopback completes with checks and the simple mode label', async (t) => {
  const { html, report } = await runDiagnosisFlow(t, 'simple');
  assert.equal(report.auditMode, 'simple');
  assert.equal(report.httpStatus, 200);
  assert.ok(report.checks.length > 0, `expected checks > 0, got ${String(report.checks.length)}`);
  // Simple projection is recorded and consistent with the displayed checks.
  const modeProjection = report.modeProjection;
  if (modeProjection === undefined) assert.fail('expected a recorded mode projection');
  assert.equal(modeProjection.displayedCount, report.checks.length);
  assert.ok(modeProjection.total >= modeProjection.displayedCount);
  assert.equal(headerModeLabel(html), '簡易診断');
});

test('detailed diagnosis over loopback completes with checks, the detailed mode label, and a PDF', async (t) => {
  const { base, route, html, report } = await runDiagnosisFlow(t, 'detailed');
  assert.equal(report.auditMode, 'detailed');
  assert.equal(report.httpStatus, 200);
  assert.ok(report.checks.length > 0, `expected checks > 0, got ${String(report.checks.length)}`);
  assert.equal(headerModeLabel(html), '詳細診断');

  const pdf = await fetch(base + route + '/report.pdf', {
    headers: { authorization: AUTHORIZATION },
  });
  assert.equal(pdf.status, 200);
  assert.equal(pdf.headers.get('content-type'), 'application/pdf');
  const bytes = Buffer.from(await pdf.arrayBuffer());
  assert.equal(bytes.subarray(0, 5).toString(), '%PDF-');
});

test('invalid diagnosis mode is rejected with 400 and creates no job', async (t) => {
  const captured: CapturedReport = {};
  const base = await localServer(t, captured);
  const rejected = await fetch(base + '/diagnosis', {
    method: 'POST',
    redirect: 'manual',
    headers: { origin: FORM_ORIGIN, authorization: AUTHORIZATION },
    body: new URLSearchParams({ url: getOwnTarget(), mode: 'bogus' }),
  });
  assert.equal(rejected.status, 400);
  assert.equal(rejected.headers.get('location'), null);
  assert.equal(captured.report, undefined);
});
