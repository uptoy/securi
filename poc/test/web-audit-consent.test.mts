// Tests for consent-watch wiring in createWebAudit (poc/src/web-audit.mjs).
// Transport, DNS, mail, and asset reads are stubs; the consent watch clock
// and timers are injected fakes. No real timers, scans, or I/O.

import assert from 'node:assert/strict';
import { test } from 'node:test';

import {
  createWebAudit,
  type CreateWebAuditOptions,
  type WebAuditCallOptions,
  type WebAuditFn,
} from '../src/web-audit.mjs';
import {
  ConsentWatchError,
  type ConsentRecordSource,
} from '../src/web-consent-watch.mjs';
import {
  createConsentRecord,
  revokeConsent,
  type ConsentRecord,
} from '../src/web-consent.mjs';
import type {
  AssetReader,
  AssetReaderRequest,
  AssetReaderResult,
} from '../src/web-assets.mjs';
import type { CreatePinnedAssetReaderOptions } from '../src/web-asset-reader.mjs';
import type { DnsCheck } from '../src/web-dns.mjs';
import type { MailCheck } from '../src/web-mail.mjs';
import type {
  PassiveAuditResult,
  PinnedPageReader,
  PinnedReaderOptions,
  RunPassiveAuditOptions,
} from '../src/web-passive.mjs';

type PinnedAssetReaderFactory = (
  host: string,
  address: string,
  options?: CreatePinnedAssetReaderOptions,
) => AssetReader;

type PinnedPageReaderFactory = (
  host: string,
  address: string,
  options?: PinnedReaderOptions,
) => PinnedPageReader;

type TransportStub = (
  url: string,
  transportOptions: RunPassiveAuditOptions,
) => Promise<PassiveAuditResult>;

interface FakeTimer {
  readonly fn: () => unknown;
  readonly at: number;
}

interface FakeTime {
  readonly nowFn: () => number;
  readonly setTimeoutFn: (handler: () => unknown, ms: number) => number;
  readonly clearTimeoutFn: (handle: unknown) => void;
  readonly jump: (ms: number) => void;
  readonly pendingCount: () => number;
  readonly advance: (ms: number) => Promise<void>;
}

function isPromiseLike(value: unknown): value is Promise<unknown> {
  return value !== null
    && typeof value === 'object'
    && 'then' in value
    && typeof value.then === 'function';
}

function createFakeTime(startMs: number): FakeTime {
  let now = startMs;
  let seq = 0;
  const timers = new Map<number, FakeTimer>();
  return {
    nowFn: () => now,
    setTimeoutFn: (fn: () => unknown, ms: number) => {
      seq += 1;
      timers.set(seq, { fn, at: now + ms });
      return seq;
    },
    clearTimeoutFn: (handle: unknown) => {
      if (typeof handle === 'number') timers.delete(handle);
    },
    jump: (ms: number) => {
      now += ms;
    },
    pendingCount: () => timers.size,
    advance: async (ms: number) => {
      const target = now + ms;
      for (;;) {
        let next: { handle: number; timer: FakeTimer } | null = null;
        for (const [handle, timer] of timers) {
          if (timer.at <= target && (next === null || timer.at < next.timer.at)) {
            next = { handle, timer };
          }
        }
        if (next === null) break;
        timers.delete(next.handle);
        now = next.timer.at;
        const returned: unknown = next.timer.fn();
        if (isPromiseLike(returned)) await returned;
      }
      now = target;
    },
  };
}

const VALID_MS = Date.parse('2026-03-01T12:00:00.000Z');

function abortedOf(signal: AbortSignal | undefined): boolean | undefined {
  return signal?.aborted;
}

function makeRecord(host: string): ConsentRecord {
  return createConsentRecord({
    id: 'consent-audit-001',
    targetHosts: [{ host, includeSubdomains: false }],
    excludedHosts: [],
    consentedAt: '2026-01-01T00:00:00.000Z',
    expiresAt: '2026-07-01T00:00:00.000Z',
    consenterKind: 'site-owner',
    consenterId: 'owner-1',
    ownershipVerificationMethod: 'dns-txt',
    allowedDiagnosisKinds: ['passive-check'],
  });
}

interface CountingAssetReader {
  readonly pinnedAssetReader: PinnedAssetReaderFactory;
  readonly readerCalls: { host: string; address: string; request: AssetReaderRequest }[];
  readonly factoryCalls: () => number;
}

function countingAssetReader(): CountingAssetReader {
  const readerCalls: CountingAssetReader['readerCalls'] = [];
  let factoryCalls = 0;
  const pinnedAssetReader: PinnedAssetReaderFactory = (host, address) => {
    factoryCalls += 1;
    return (request: AssetReaderRequest): Promise<AssetReaderResult> => {
      readerCalls.push({ host, address, request });
      return Promise.resolve({
        status: 200,
        contentType: request.kind === 'script' ? 'application/javascript' : 'text/css',
        bodyText: request.kind === 'script' ? 'console.log(1);' : 'body{color:red}',
      });
    };
  };
  return { pinnedAssetReader, readerCalls, factoryCalls: () => factoryCalls };
}

interface MakeConsentAuditOptions extends Omit<CreateWebAuditOptions, 'allowedHosts' | 'consentRecord' | 'consentIntervalMs' | 'consentNowFn' | 'consentSetTimeoutFn' | 'consentClearTimeoutFn' | 'transport' | 'dns' | 'mail'> {
  readonly record?: ConsentRecordSource | null;
  readonly onTransport?: TransportStub;
  readonly onDns?: () => Promise<DnsCheck[]>;
  readonly onMail?: () => Promise<MailCheck[]>;
  readonly time?: FakeTime;
}

interface ConsentAuditFixture {
  readonly audit: WebAuditFn;
  readonly asset: CountingAssetReader;
  readonly counters: { transportCalls: number; dnsCalls: number; mailCalls: number };
}

function makeConsentAudit({ record, onTransport, onDns, onMail, time, ...options }: MakeConsentAuditOptions = {}): ConsentAuditFixture {
  const clock: FakeTime = time ?? createFakeTime(VALID_MS);
  const asset = countingAssetReader();
  const counters = { transportCalls: 0, dnsCalls: 0, mailCalls: 0 };
  const audit = createWebAudit({
    allowedHosts: ['owner.example'],
    ...(record !== undefined ? { consentRecord: record } : {}),
    consentIntervalMs: 1_000,
    consentNowFn: clock.nowFn,
    consentSetTimeoutFn: clock.setTimeoutFn,
    consentClearTimeoutFn: clock.clearTimeoutFn,
    pinnedAssetReader: asset.pinnedAssetReader,
    ...options,
    dns(): Promise<DnsCheck[]> {
      counters.dnsCalls += 1;
      if (onDns !== undefined) return onDns();
      return Promise.resolve([]);
    },
    mail(): Promise<MailCheck[]> {
      counters.mailCalls += 1;
      if (onMail !== undefined) return onMail();
      return Promise.resolve([]);
    },
    transport(raw: unknown, transportOptions: RunPassiveAuditOptions = {}): Promise<PassiveAuditResult> {
      counters.transportCalls += 1;
      const url: string = typeof raw === 'string' ? raw : String(raw);
      if (onTransport !== undefined) return onTransport(url, transportOptions);
      transportOptions.onAddress?.('93.184.216.34');
      transportOptions.onHtml?.('<script src="/app.js"></script>', { upgradeInsecureRequests: null });
      return Promise.resolve({
        target: url,
        observedAt: '2026-03-01T12:00:00.000Z',
        httpStatus: 200,
        checks: [],
      });
    },
  });
  return { audit, asset, counters };
}

const publicDetailed: WebAuditCallOptions = {
  targetHosts: ['public.example'], publicOnly: true, auditMode: 'detailed',
};

test('valid consent passes every stage gate and the watch is stopped afterwards', async () => {
  const time = createFakeTime(VALID_MS);
  const { audit, asset } = makeConsentAudit({
    record: makeRecord('public.example'),
    time,
  });
  const report = await audit('https://public.example/', publicDetailed);
  assert.equal(report.httpStatus, 200);
  assert.equal(report.aborted, undefined);
  assert.ok(asset.readerCalls.length >= 1, 'assets stage should run under valid consent');
  assert.equal(time.pendingCount(), 0, 'watch timer must be stopped in finally');
});

test('consent revoked mid-run rejects before the assets stage', async () => {
  const time = createFakeTime(VALID_MS);
  const valid = makeRecord('public.example');
  let current = valid;
  const { audit, asset, counters } = makeConsentAudit({
    record: () => current,
    time,
    async onTransport(url, transportOptions) {
      transportOptions.onAddress?.('93.184.216.34');
      transportOptions.onHtml?.('<script src="/app.js"></script>', { upgradeInsecureRequests: null });
      current = revokeConsent(valid, { revokedAt: '2026-03-02T00:00:00.000Z' });
      await time.advance(1_000);
      return {
        target: url,
        observedAt: '2026-03-01T12:00:00.000Z',
        httpStatus: 200,
        checks: [],
      };
    },
  });
  await assert.rejects(
    audit('https://public.example/', publicDetailed),
    (err: unknown) => err instanceof ConsentWatchError
      && err.code === 'CONSENT_LOST'
      && err.reason === 'revoked',
  );
  assert.equal(counters.transportCalls, 1);
  assert.equal(asset.factoryCalls(), 0, 'assets stage must not run after consent loss');
  assert.equal(time.pendingCount(), 0);
});

test('initial consent denial fails closed before transport', async () => {
  const time = createFakeTime(VALID_MS);
  const revoked = revokeConsent(makeRecord('public.example'), {
    revokedAt: '2026-02-01T00:00:00.000Z',
  });
  const { audit, asset, counters } = makeConsentAudit({ record: revoked, time });
  await assert.rejects(
    audit('https://public.example/', publicDetailed),
    (err: unknown) => err instanceof ConsentWatchError && err.code === 'CONSENT_LOST',
  );
  assert.equal(counters.transportCalls, 0);
  assert.equal(asset.factoryCalls(), 0);
  assert.equal(time.pendingCount(), 0);
});

test('consent revoked during HTML inspection is detected fresh at the boundary (R09-04)', async () => {
  const time = createFakeTime(VALID_MS);
  const valid = makeRecord('public.example');
  let current = valid;
  let tripped = false;
  // signalHeaders is first read inside inspectPublicHtml (normalizeHeaders ->
  // Object.entries), so the ownKeys trap fires synchronously mid-inspection:
  // revoke the record and move the clock past the recheck interval without
  // firing timers. The boundary gate now re-checks fresh (R09-04) instead
  // of trusting the stale successful check, so the loss surfaces with its
  // real reason (revoked) rather than CONSENT_STALE.
  const headers: Record<string, unknown> = new Proxy<Record<string, unknown>>({}, {
    ownKeys(target) {
      if (!tripped) {
        tripped = true;
        current = revokeConsent(valid, { revokedAt: '2026-03-02T00:00:00.000Z' });
        time.jump(2_000);
      }
      return Reflect.ownKeys(target);
    },
  });
  const { audit, asset, counters } = makeConsentAudit({
    record: () => current,
    time,
    onTransport(url, transportOptions) {
      transportOptions.onAddress?.('93.184.216.34');
      transportOptions.onHtml?.('<script src="/app.js"></script>', { upgradeInsecureRequests: null });
      transportOptions.onSignalHeaders?.(headers);
      return Promise.resolve({
        target: url,
        observedAt: '2026-03-01T12:00:00.000Z',
        httpStatus: 200,
        checks: [],
      });
    },
  });
  await assert.rejects(
    audit('https://public.example/', publicDetailed),
    (err: unknown) => err instanceof ConsentWatchError && err.code === 'CONSENT_LOST' && err.reason === 'revoked',
  );
  assert.equal(tripped, true, 'headers trap must fire during HTML inspection');
  assert.equal(counters.transportCalls, 1);
  assert.equal(asset.factoryCalls(), 0, 'assets stage must not run after consent loss during inspection');
  assert.equal(time.pendingCount(), 0);
});

test('consent revoked during the DNS stage rejects before the mail stage (L1a)', async () => {
  const time = createFakeTime(VALID_MS);
  const valid = makeRecord('owner.example');
  let current = valid;
  const { audit, counters } = makeConsentAudit({
    record: () => current,
    time,
    async onDns() {
      current = revokeConsent(valid, { revokedAt: '2026-03-02T00:00:00.000Z' });
      await time.advance(1_000);
      return [];
    },
  });
  await assert.rejects(
    audit('https://owner.example/'),
    (err: unknown) => err instanceof ConsentWatchError && err.code === 'CONSENT_LOST',
  );
  assert.equal(counters.dnsCalls, 1);
  assert.equal(counters.mailCalls, 0, 'mail stage must not run after consent loss during DNS');
  assert.equal(time.pendingCount(), 0);
});

test('consent revoked during the Carpathian feed refresh rejects promptly (L1a remainder)', { timeout: 10000 }, async () => {
  const time = createFakeTime(VALID_MS);
  const valid = makeRecord('owner.example');
  let current = valid;
  let fetchCalls = 0;
  const originalFetch = globalThis.fetch;
  // The feed fetch never settles on its own (ignores its timeout signal):
  // without the raceWithAbort wrap the audit would hang here until the
  // test timeout instead of failing closed on consent loss.
  globalThis.fetch = async (): Promise<Response> => {
    fetchCalls += 1;
    current = revokeConsent(valid, { revokedAt: '2026-03-02T00:00:00.000Z' });
    await time.advance(1_000);
    return new Promise<Response>(() => undefined);
  };
  try {
    const { audit, counters } = makeConsentAudit({
      record: () => current,
      time,
      refreshCarpathian: true,
    });
    await assert.rejects(
      audit('https://owner.example/'),
      (err: unknown) => err instanceof ConsentWatchError && err.code === 'CONSENT_LOST' && err.reason === 'revoked',
    );
    assert.equal(counters.transportCalls, 1);
    assert.ok(fetchCalls >= 1, 'Carpathian feed refresh must have started');
    assert.equal(time.pendingCount(), 0);
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test('without a consent source the audit behavior is unchanged', async () => {
  const { audit, counters } = makeConsentAudit({});
  const report = await audit('https://owner.example/');
  assert.equal(report.httpStatus, 200);
  assert.equal(report.aborted, undefined);
  assert.equal(counters.transportCalls, 1);
});

test('per-call async consent getter gates the audit when the factory has none', async () => {
  const time = createFakeTime(VALID_MS);
  const valid = makeRecord('public.example');
  const { audit, counters } = makeConsentAudit({ time });
  const report = await audit('https://public.example/', {
    ...publicDetailed,
    consentRecord: () => Promise.resolve(valid),
  });
  assert.equal(report.httpStatus, 200);
  assert.equal(counters.transportCalls, 1);
  assert.equal(time.pendingCount(), 0);
});

test('per-call consent denial fails closed before transport', async () => {
  const time = createFakeTime(VALID_MS);
  const revoked = revokeConsent(makeRecord('public.example'), {
    revokedAt: '2026-02-01T00:00:00.000Z',
  });
  const { audit, counters } = makeConsentAudit({ time });
  await assert.rejects(
    audit('https://public.example/', { ...publicDetailed, consentRecord: () => Promise.resolve(revoked) }),
    (err: unknown) => err instanceof ConsentWatchError && err.code === 'CONSENT_LOST' && err.reason === 'revoked',
  );
  assert.equal(counters.transportCalls, 0);
  // A store miss (null) is an explicit source, not "no watch": fail closed.
  await assert.rejects(
    audit('https://public.example/', { ...publicDetailed, consentRecord: () => null }),
    (err: unknown) => err instanceof ConsentWatchError && err.reason === 'invalid-record',
  );
  assert.equal(counters.transportCalls, 0);
  assert.equal(time.pendingCount(), 0);
});

test('per-call consent source takes precedence over the factory source', async () => {
  const time = createFakeTime(VALID_MS);
  const valid = makeRecord('public.example');
  const revoked = revokeConsent(valid, { revokedAt: '2026-02-01T00:00:00.000Z' });
  // Factory denied, per-call valid: the audit runs.
  const allowed = makeConsentAudit({ record: revoked, time });
  const report = await allowed.audit('https://public.example/', {
    ...publicDetailed,
    consentRecord: () => valid,
  });
  assert.equal(report.httpStatus, 200);
  assert.equal(allowed.counters.transportCalls, 1);
  // Factory valid, per-call denied: fail closed before transport.
  const denied = makeConsentAudit({ record: valid, time });
  await assert.rejects(
    denied.audit('https://public.example/', { ...publicDetailed, consentRecord: () => revoked }),
    (err: unknown) => err instanceof ConsentWatchError && err.reason === 'revoked',
  );
  assert.equal(denied.counters.transportCalls, 0);
  assert.equal(time.pendingCount(), 0);
});

test('consent revoked mid-fetch aborts the transport signal handed to the fetch', async () => {
  const time = createFakeTime(VALID_MS);
  const valid = makeRecord('public.example');
  let current = valid;
  let transportSignal: AbortSignal | undefined = undefined;
  const { audit } = makeConsentAudit({
    record: () => current,
    time,
    async onTransport(_url, transportOptions) {
      transportSignal = transportOptions.signal;
      transportOptions.onAddress?.('93.184.216.34');
      transportOptions.onHtml?.('<script src="/app.js"></script>', { upgradeInsecureRequests: null });
      current = revokeConsent(valid, { revokedAt: '2026-03-02T00:00:00.000Z' });
      await time.advance(1_000);
      // The signal given to the transport (and from there into the pinned
      // fetch options) is already aborted: revocation cancels the socket
      // instead of just discarding the late result via the race.
      assert.equal(abortedOf(transportSignal), true);
      return new Promise<PassiveAuditResult>(() => undefined); // underlying fetch never settles on its own
    },
  });
  await assert.rejects(
    audit('https://public.example/', publicDetailed),
    (err: unknown) => err instanceof ConsentWatchError && err.reason === 'revoked',
  );
  assert.equal(abortedOf(transportSignal), true);
  assert.equal(time.pendingCount(), 0);
});

test('consent revoked during asset fetches stops the asset loop before the next request', async () => {
  const time = createFakeTime(VALID_MS);
  const valid = makeRecord('public.example');
  let current = valid;
  const calls: string[] = [];
  const pinnedAssetReader: PinnedAssetReaderFactory = () => async (request) => {
    calls.push(request.url);
    current = revokeConsent(valid, { revokedAt: '2026-03-02T00:00:00.000Z' });
    await time.advance(1_000);
    return {
      status: 200,
      contentType: 'application/javascript',
      bodyText: 'console.log(1);',
    };
  };
  const { audit } = makeConsentAudit({
    record: () => current,
    time,
    pinnedAssetReader,
    onTransport(url, transportOptions) {
      transportOptions.onAddress?.('93.184.216.34');
      transportOptions.onHtml?.('<script src="/a.js"></script><script src="/b.js"></script>', { upgradeInsecureRequests: null });
      return Promise.resolve({
        target: url,
        observedAt: '2026-03-01T12:00:00.000Z',
        httpStatus: 200,
        checks: [],
      });
    },
  });
  await assert.rejects(
    audit('https://public.example/', publicDetailed),
    (err: unknown) => err instanceof ConsentWatchError && err.reason === 'revoked',
  );
  assert.deepEqual(calls, ['https://public.example/a.js'],
    'no asset request may be issued after consent is lost');
  assert.equal(time.pendingCount(), 0);
});

test('consent revoked during crawl stops page fetches before the next request', async () => {
  const time = createFakeTime(VALID_MS);
  const valid = createConsentRecord({
    id: 'consent-audit-crawl',
    targetHosts: [{ host: 'public.example', includeSubdomains: false }],
    excludedHosts: [],
    consentedAt: '2026-01-01T00:00:00.000Z',
    expiresAt: '2026-07-01T00:00:00.000Z',
    consenterKind: 'site-owner',
    consenterId: 'owner-1',
    ownershipVerificationMethod: 'dns-txt',
    allowedDiagnosisKinds: ['passive-check', 'link-check'],
  });
  let current = valid;
  const fetched: string[] = [];
  const pinnedPageReader: PinnedPageReaderFactory = () => ({
    fetchText: (url) => {
      fetched.push(url);
      return Promise.resolve(url.endsWith('/robots.txt')
        ? { status: 200, headers: {}, text: 'User-agent: *\n' }
        : { status: 404, headers: {}, text: null });
    },
    fetchPage: async (url) => {
      fetched.push(url);
      current = revokeConsent(valid, { revokedAt: '2026-03-02T00:00:00.000Z' });
      await time.advance(1_000);
      return { status: 200, headers: {}, html: '' };
    },
  });
  const { audit } = makeConsentAudit({
    record: () => current,
    time,
    pinnedPageReader,
    inspectCrawl: true,
    onTransport(url, transportOptions) {
      transportOptions.onAddress?.('93.184.216.34');
      transportOptions.onHtml?.('<a href="/a">a</a><a href="/b">b</a>', { upgradeInsecureRequests: null });
      return Promise.resolve({
        target: url,
        observedAt: '2026-03-01T12:00:00.000Z',
        httpStatus: 200,
        checks: [],
      });
    },
  });
  await assert.rejects(
    audit('https://public.example/', publicDetailed),
    (err: unknown) => err instanceof ConsentWatchError && err.reason === 'revoked',
  );
  assert.ok(fetched.includes('https://public.example/a'));
  assert.ok(!fetched.includes('https://public.example/b'),
    'no page request may be issued after consent is lost');
  assert.equal(time.pendingCount(), 0);
});
