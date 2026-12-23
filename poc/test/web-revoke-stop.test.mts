// R09-04 / R09-05 / R16-02 regression tests:
// - consent revocation must not stay blind for a whole recheck interval
//   (fresh boundary checks, invalidate(), bounded interval defaults)
// - after abort/deadline the bridge, DNS and mail stages must not start
//   new communication (no zombie stages behind a discarded race)
// No real network: fetchJson / resolvers / transport are counting fakes.

import assert from 'node:assert/strict';
import { test } from 'node:test';

import { createWebAudit, type WebAuditCallOptions, type WebAuditFn } from '../src/web-audit.mjs';
import {
  ConsentWatchError,
  DEFAULT_RECHECK_INTERVAL_MS,
  MAX_RECHECK_INTERVAL_MS,
  createConsentWatch,
  type ConsentWatch,
  type ConsentWatchResult,
} from '../src/web-consent-watch.mjs';
import { createConsentRecord, revokeConsent, type ConsentRecord } from '../src/web-consent.mjs';
import { createWebCheckBridge, type WebCheckBridge, type WebCheckFetchJson } from '../src/web-check-bridge.mjs';
import { inspectPublicDns } from '../src/web-dns.mjs';
import { inspectMailDns } from '../src/web-mail.mjs';
import type { RunPassiveAuditOptions } from '../src/web-passive.mjs';

const sleep = (ms: number): Promise<void> => new Promise<void>((resolve) => { setTimeout(resolve, ms); });
const iso = (ms: number): string => new Date(ms).toISOString();

function thrownName(err: unknown): string {
  if (typeof err !== 'object' || err === null) return '';
  return 'name' in err && typeof err.name === 'string' ? err.name : '';
}

function thrownMessage(err: unknown): string {
  if (typeof err !== 'object' || err === null) return '';
  return 'message' in err && typeof err.message === 'string' ? err.message : '';
}

function lastResultOf(watch: ConsentWatch): ConsentWatchResult {
  const result = watch.lastResult;
  if (result === null) assert.fail('lastResult must not be null');
  return result;
}

function urlString(url: unknown): string {
  if (typeof url !== 'string') throw new Error('transport url must be a string');
  return url;
}

function makeRecord(): ConsentRecord {
  const now = Date.now();
  return createConsentRecord({
    id: 'revoke-stop-001',
    targetHosts: [{ host: 'example.com', includeSubdomains: false }],
    excludedHosts: [],
    consentedAt: iso(now - 10 * 86_400_000),
    expiresAt: iso(now + 180 * 86_400_000),
    consenterKind: 'site-owner',
    consenterId: 'owner-1',
    ownershipVerificationMethod: 'dns-txt',
    allowedDiagnosisKinds: ['passive-check'],
  });
}

function revokedRecord(): ConsentRecord {
  return revokeConsent(makeRecord(), { revokedAt: iso(Date.now() - 86_400_000) });
}

/* ---------------- R09-04: consent watch ---------------- */

test('recheck interval bounds shrink the blind period (default 5s, max 60s)', () => {
  assert.equal(DEFAULT_RECHECK_INTERVAL_MS, 5_000);
  assert.equal(MAX_RECHECK_INTERVAL_MS, 60_000);
  assert.throws(
    () => createConsentWatch({ record: makeRecord(), host: 'example.com', intervalMs: 60_001 }),
    (err) => err instanceof ConsentWatchError && err.code === 'INVALID_INTERVAL',
  );
});

test('invalidate() drops trust immediately and rechecks without waiting the interval', async () => {
  let current = makeRecord();
  const watch = createConsentWatch({
    record: () => current, host: 'example.com', diagnosisKind: 'passive-check', intervalMs: MAX_RECHECK_INTERVAL_MS,
  });
  await watch.start();
  assert.equal(watch.assertValid().ok, true);
  current = revokedRecord();
  watch.invalidate();
  // Trust is gone synchronously, long before the 60s scheduled recheck.
  assert.throws(
    () => watch.assertValid(),
    (err) => err instanceof ConsentWatchError && err.code === 'CONSENT_STALE',
  );
  const finished = await watch.finished;
  assert.equal(watch.signal.aborted, true);
  assert.equal(finished.reason, 'revoked');
  assert.equal(lastResultOf(watch).reason, 'revoked');
});

test('assertValidAsync() detects revocation at the boundary with no interval wait', async () => {
  let current = makeRecord();
  const watch = createConsentWatch({
    record: () => current, host: 'example.com', diagnosisKind: 'passive-check', intervalMs: MAX_RECHECK_INTERVAL_MS,
  });
  await watch.start();
  current = revokedRecord();
  await assert.rejects(
    watch.assertValidAsync(),
    (err) => err instanceof ConsentWatchError && err.code === 'CONSENT_LOST' && err.reason === 'revoked',
  );
  assert.equal(watch.signal.aborted, true);
});

/* ---------------- R09-05: Web-Check bridge ---------------- */

interface BridgeCall {
  readonly url: string;
  readonly t: number;
}

function countingBridge(latencyMs = 60): { bridge: WebCheckBridge; calls: BridgeCall[] } {
  const calls: BridgeCall[] = [];
  const fetchJson: WebCheckFetchJson = async (url: string): Promise<unknown> => {
    calls.push({ url, t: Date.now() });
    await sleep(latencyMs);
    return {};
  };
  const bridge = createWebCheckBridge({ fetchJson, timeoutMs: 5_000 });
  return { bridge, calls };
}

test('bridge rejects before any fetch when the signal is already aborted', async () => {
  const { bridge, calls } = countingBridge();
  const ctl = new AbortController();
  ctl.abort(new DOMException('aborted', 'AbortError'));
  await assert.rejects(
    bridge.fetchChecks('https://example.com/', undefined, ctl.signal),
    (err) => thrownName(err) === 'AbortError',
  );
  assert.equal(calls.length, 0);
});

test('bridge starts no new handler fetch after abort (no zombie loop)', async () => {
  const { bridge, calls } = countingBridge(60);
  const ctl = new AbortController();
  const promise = bridge.fetchChecks('https://example.com/', undefined, ctl.signal);
  promise.catch(() => undefined);
  await sleep(90); // first fetch done (~60ms), second in flight
  ctl.abort(new DOMException('aborted', 'AbortError'));
  const abortedAt = Date.now();
  await assert.rejects(promise, (err) => thrownName(err) === 'AbortError');
  await sleep(300);
  assert.equal(
    calls.filter((c) => c.t > abortedAt + 5).length, 0,
    'no fetchJson call may start after the abort',
  );
  assert.ok(calls.length >= 2 && calls.length <= 3, `expected 2-3 started calls, got ${String(calls.length)}`);
});

test('bridge fetchCheck propagates the abort reason instead of an unconfirmed row', async () => {
  const { bridge } = countingBridge(60);
  const ctl = new AbortController();
  const promise = bridge.fetchCheck('dns', 'https://example.com/', ctl.signal);
  promise.catch(() => undefined);
  await sleep(10);
  ctl.abort(new DOMException('stop now', 'AbortError'));
  await assert.rejects(promise, (err) => thrownName(err) === 'AbortError' && thrownMessage(err) === 'stop now');
});

/* ---------------- R09-05: DNS and mail stages ---------------- */

interface DnsCall {
  readonly m: string;
  readonly name: string;
  readonly t: number;
}

test('inspectPublicDns starts no new query after abort and cancels the resolver', async () => {
  const calls: DnsCall[] = [];
  let cancels = 0;
  const resolver = {
    cancel(): void { cancels += 1; },
    async resolveMx(name: string): Promise<unknown> { calls.push({ m: 'Mx', name, t: Date.now() }); await sleep(60); return []; },
    async resolveCaa(name: string): Promise<unknown> { calls.push({ m: 'Caa', name, t: Date.now() }); await sleep(60); return []; },
    resolve4(): Promise<unknown> { return Promise.resolve([]); },
    resolve6(): Promise<unknown> { return Promise.resolve([]); },
    resolveCname(): Promise<unknown> { return Promise.resolve([]); },
    resolveNs(): Promise<unknown> { return Promise.resolve([]); },
  };
  const ctl = new AbortController();
  const promise = inspectPublicDns('a.b.example.com', {
    makeResolver: () => resolver, timeoutMs: 4_500, signal: ctl.signal,
  });
  await sleep(90); // MX + first CAA level done, second CAA level in flight
  ctl.abort(new DOMException('aborted', 'AbortError'));
  const abortedAt = Date.now();
  const rows = await promise;
  await sleep(200);
  assert.equal(rows.length, 7); // MX/CAA/A/AAAA/CNAME/NS/DNSSEC (evolved row set)
  assert.ok(cancels >= 1, 'resolver.cancel must be called on abort');
  assert.equal(
    calls.filter((c) => c.t > abortedAt + 5).length, 0,
    'no resolver query may start after the abort (CAA climb must stop)',
  );
});

test('inspectPublicDns with a pre-aborted signal issues zero queries', async () => {
  const calls: string[] = [];
  const resolver = {
    cancel(): void { return undefined; },
    resolveMx(): Promise<unknown> { calls.push('Mx'); return Promise.resolve([]); },
    resolveCaa(): Promise<unknown> { calls.push('Caa'); return Promise.resolve([]); },
    resolve4(): Promise<unknown> { return Promise.resolve([]); },
    resolve6(): Promise<unknown> { return Promise.resolve([]); },
    resolveCname(): Promise<unknown> { return Promise.resolve([]); },
    resolveNs(): Promise<unknown> { return Promise.resolve([]); },
  };
  const ctl = new AbortController();
  ctl.abort(new DOMException('aborted', 'AbortError'));
  const rows = await inspectPublicDns('a.b.example.com', {
    makeResolver: () => resolver, timeoutMs: 4_500, signal: ctl.signal,
  });
  assert.equal(rows.length, 7); // MX/CAA/A/AAAA/CNAME/NS/DNSSEC (evolved row set)
  assert.equal(calls.length, 0);
});

interface MailCall {
  readonly name: string;
  readonly t: number;
}

test('inspectMailDns starts no new query after abort and cancels the resolver', async () => {
  const calls: MailCall[] = [];
  let cancels = 0;
  const resolver = {
    cancel(): void { cancels += 1; },
    async resolveTxt(name: string): Promise<readonly (readonly string[] | string)[]> {
      calls.push({ name, t: Date.now() });
      await sleep(60);
      return [['v=spf1 -all']];
    },
  };
  const ctl = new AbortController();
  const promise = inspectMailDns('a.b.example.com', {
    selectors: ['s1'], makeResolver: () => resolver, timeoutMs: 4_500, signal: ctl.signal,
  });
  await sleep(30); // initial parallel queries in flight, walk not yet advanced
  ctl.abort(new DOMException('aborted', 'AbortError'));
  const abortedAt = Date.now();
  const rows = await promise;
  await sleep(200);
  assert.ok(rows.length >= 2);
  assert.ok(cancels >= 1, 'resolver.cancel must be called on abort');
  assert.equal(
    calls.filter((c) => c.t > abortedAt + 5).length, 0,
    'no resolveTxt may start after the abort (DMARC walk must stop)',
  );
});

test('inspectMailDns with a pre-aborted signal issues zero queries', async () => {
  const calls: string[] = [];
  const resolver = {
    cancel(): void { return undefined; },
    resolveTxt(name: string): Promise<readonly (readonly string[] | string)[]> { calls.push(name); return Promise.resolve([['v=spf1 -all']]); },
  };
  const ctl = new AbortController();
  ctl.abort(new DOMException('aborted', 'AbortError'));
  const rows = await inspectMailDns('a.b.example.com', {
    selectors: ['s1'], makeResolver: () => resolver, timeoutMs: 4_500, signal: ctl.signal,
  });
  assert.ok(rows.length >= 2);
  assert.equal(calls.length, 0);
});

/* ---------------- audit integration: cutoff stops the bridge ---------------- */

interface MakeBridgeAuditOptions {
  readonly fetchJson: WebCheckFetchJson;
  readonly webCheckDeadlineMs?: number | undefined;
}

function makeBridgeAudit(options: MakeBridgeAuditOptions): WebAuditFn {
  const { fetchJson, webCheckDeadlineMs } = options;
  return createWebAudit({
    allowedHosts: ['public.example'],
    inspectWebCheck: true,
    webCheckFetchJson: fetchJson,
    ...(webCheckDeadlineMs !== undefined ? { webCheckDeadlineMs } : {}),
    pinnedAssetReader: () => (): Promise<{ status: number; contentType: string; bodyText: string }> => Promise.resolve({
      status: 200, contentType: 'application/javascript', bodyText: 'console.log(1);',
    }),
    dns() { return Promise.resolve([]); },
    mail() { return Promise.resolve([]); },
    transport(url, transportOptions: RunPassiveAuditOptions = {}) {
      transportOptions.onProgress?.('requesting');
      transportOptions.onHtml?.('<html></html>', { upgradeInsecureRequests: null });
      transportOptions.onAddress?.('93.184.216.34');
      return Promise.resolve({ target: urlString(url), observedAt: '2026-12-12T00:00:00Z', httpStatus: 200, checks: [] });
    },
  });
}

const publicDetailedCall: WebAuditCallOptions = { targetHosts: ['public.example'], publicOnly: true, auditMode: 'detailed' };

test('audit abort during the Web-Check stage starts no further handler fetches', async () => {
  const calls: BridgeCall[] = [];
  const audit = makeBridgeAudit({
    async fetchJson(url) {
      calls.push({ url, t: Date.now() });
      await sleep(60);
      return {};
    },
  });
  const ctl = new AbortController();
  const promise = audit('https://public.example/', { ...publicDetailedCall, signal: ctl.signal });
  await sleep(90);
  ctl.abort(new DOMException('aborted', 'AbortError'));
  const abortedAt = Date.now();
  const report = await promise;
  await sleep(300);
  assert.equal(report.aborted, true);
  assert.equal(
    calls.filter((c) => c.t > abortedAt + 5).length, 0,
    'no Web-Check fetch may start after the audit abort',
  );
});

test('audit Web-Check deadline aborts the bridge loop instead of leaving it running', async () => {
  const calls: BridgeCall[] = [];
  const audit = makeBridgeAudit({
    webCheckDeadlineMs: 100,
    async fetchJson(url) {
      calls.push({ url, t: Date.now() });
      await sleep(60);
      return {};
    },
  });
  const startedAt = Date.now();
  const report = await audit('https://public.example/', publicDetailedCall);
  assert.notEqual(report.aborted, true);
  await sleep(300);
  assert.equal(
    calls.filter((c) => c.t > startedAt + 115).length, 0,
    'no Web-Check fetch may start after the deadline',
  );
  assert.ok(calls.length >= 1 && calls.length <= 3, `expected <=3 started calls, got ${String(calls.length)}`);
});

/* ---------------- R09-04: audit boundary with fake clock ---------------- */

interface FakeTimerEntry {
  readonly fn: () => unknown;
  readonly at: number;
}

interface FakeTime {
  readonly nowFn: () => number;
  readonly setTimeoutFn: (handler: () => unknown, ms: number) => number;
  readonly clearTimeoutFn: (handle: unknown) => void;
  readonly pendingCount: () => number;
}

function createFakeTime(startMs: number): FakeTime {
  const now = startMs;
  let seq = 0;
  const timers = new Map<number, FakeTimerEntry>();
  return {
    nowFn: (): number => now,
    setTimeoutFn: (fn: () => unknown, ms: number): number => { seq += 1; timers.set(seq, { fn, at: now + ms }); return seq; },
    clearTimeoutFn: (handle: unknown): void => { if (typeof handle === 'number') timers.delete(handle); },
    pendingCount: (): number => timers.size,
  };
}

test('consent revoked during DNS is caught at the next boundary without advancing the clock', async () => {
  const validMs = Date.parse('2026-03-01T12:00:00.000Z');
  const time = createFakeTime(validMs);
  const valid = createConsentRecord({
    id: 'revoke-stop-audit-001',
    targetHosts: [{ host: 'owner.example', includeSubdomains: false }],
    excludedHosts: [],
    consentedAt: '2026-01-01T00:00:00.000Z',
    expiresAt: '2026-07-01T00:00:00.000Z',
    consenterKind: 'site-owner',
    consenterId: 'owner-1',
    ownershipVerificationMethod: 'dns-txt',
    allowedDiagnosisKinds: ['passive-check'],
  });
  let current = valid;
  let mailCalls = 0;
  const audit = createWebAudit({
    allowedHosts: ['owner.example'],
    consentRecord: () => current,
    consentIntervalMs: 60_000,
    consentNowFn: time.nowFn,
    consentSetTimeoutFn: time.setTimeoutFn,
    consentClearTimeoutFn: time.clearTimeoutFn,
    dns() {
      // Revoke mid-stage but do NOT advance the fake clock: the old gate
      // trusted the recent successful check for up to intervalMs (60s).
      current = revokeConsent(valid, { revokedAt: '2026-03-02T00:00:00.000Z' });
      return Promise.resolve([]);
    },
    mail() { mailCalls += 1; return Promise.resolve([]); },
    transport(url, transportOptions: RunPassiveAuditOptions = {}) {
      transportOptions.onAddress?.('93.184.216.34');
      transportOptions.onHtml?.('<html></html>', { upgradeInsecureRequests: null });
      return Promise.resolve({ target: urlString(url), observedAt: '2026-12-12T00:00:00Z', httpStatus: 200, checks: [] });
    },
  });
  await assert.rejects(
    audit('https://owner.example/'),
    (err) => err instanceof ConsentWatchError && err.code === 'CONSENT_LOST' && err.reason === 'revoked',
  );
  assert.equal(mailCalls, 0, 'mail stage must not run on revoked consent');
  assert.equal(time.pendingCount(), 0);
});
