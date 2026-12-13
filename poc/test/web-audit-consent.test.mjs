// Tests for consent-watch wiring in createWebAudit (poc/src/web-audit.mjs).
// Transport, DNS, mail, and asset reads are stubs; the consent watch clock
// and timers are injected fakes. No real timers, scans, or I/O.

import assert from 'node:assert/strict';
import { test } from 'node:test';

import { createWebAudit } from '../src/web-audit.mjs';
import { ConsentWatchError } from '../src/web-consent-watch.mjs';
import { createConsentRecord, revokeConsent } from '../src/web-consent.mjs';

function createFakeTime(startMs) {
  let now = startMs;
  let seq = 0;
  const timers = new Map();
  return {
    nowFn: () => now,
    setTimeoutFn(fn, ms) {
      seq += 1;
      timers.set(seq, { fn, at: now + ms });
      return seq;
    },
    clearTimeoutFn(handle) { timers.delete(handle); },
    jump(ms) { now += ms; },
    pendingCount: () => timers.size,
    async advance(ms) {
      const target = now + ms;
      for (;;) {
        let next = null;
        for (const [handle, timer] of timers) {
          if (timer.at <= target && (next === null || timer.at < next.timer.at)) {
            next = { handle, timer };
          }
        }
        if (next === null) break;
        timers.delete(next.handle);
        now = next.timer.at;
        const returned = next.timer.fn();
        if (returned && typeof returned.then === 'function') await returned;
      }
      now = target;
    },
  };
}

const VALID_MS = Date.parse('2026-03-01T12:00:00.000Z');

function makeRecord(host) {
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

function countingAssetReader() {
  const readerCalls = [];
  let factoryCalls = 0;
  const pinnedAssetReader = (host, address) => {
    factoryCalls += 1;
    return async (request) => {
      readerCalls.push({ host, address, request });
      return {
        status: 200,
        contentType: request.kind === 'script' ? 'application/javascript' : 'text/css',
        bodyText: request.kind === 'script' ? 'console.log(1);' : 'body{color:red}',
      };
    };
  };
  return { pinnedAssetReader, readerCalls, factoryCalls: () => factoryCalls };
}

function makeConsentAudit({ record, onTransport, onDns, onMail, time, ...options } = {}) {
  const clock = time ?? createFakeTime(VALID_MS);
  const asset = countingAssetReader();
  const counters = { transportCalls: 0, dnsCalls: 0, mailCalls: 0 };
  const audit = createWebAudit({
    allowedHosts: ['owner.example'],
    consentRecord: record,
    consentIntervalMs: 1_000,
    consentNowFn: clock.nowFn,
    consentSetTimeoutFn: clock.setTimeoutFn,
    consentClearTimeoutFn: clock.clearTimeoutFn,
    pinnedAssetReader: asset.pinnedAssetReader,
    ...options,
    async dns() { counters.dnsCalls += 1; if (onDns) return onDns(); return []; },
    async mail() { counters.mailCalls += 1; if (onMail) return onMail(); return []; },
    async transport(url, transportOptions) {
      counters.transportCalls += 1;
      if (onTransport) return onTransport(url, transportOptions);
      transportOptions.onAddress?.('93.184.216.34');
      transportOptions.onHtml?.('<script src="/app.js"></script>');
      return { target: url, httpStatus: 200, checks: [] };
    },
  });
  return { audit, asset, counters };
}

const publicDetailed = {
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
      transportOptions.onHtml?.('<script src="/app.js"></script>');
      current = revokeConsent(valid, { revokedAt: '2026-03-02T00:00:00.000Z' });
      await time.advance(1_000);
      return { target: url, httpStatus: 200, checks: [] };
    },
  });
  await assert.rejects(
    audit('https://public.example/', publicDetailed),
    (err) => err instanceof ConsentWatchError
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
    (err) => err instanceof ConsentWatchError && err.code === 'CONSENT_LOST',
  );
  assert.equal(counters.transportCalls, 0);
  assert.equal(asset.factoryCalls(), 0);
  assert.equal(time.pendingCount(), 0);
});

test('consent lost during HTML inspection rejects before the assets stage', async () => {
  const time = createFakeTime(VALID_MS);
  const valid = makeRecord('public.example');
  let current = valid;
  let tripped = false;
  // signalHeaders is first read inside inspectPublicHtml (normalizeHeaders ->
  // Object.entries), so the ownKeys trap fires synchronously mid-inspection:
  // revoke the record and move the clock past the recheck interval without
  // firing timers, leaving the watch with a stale successful check.
  const headers = new Proxy({}, {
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
    async onTransport(url, transportOptions) {
      transportOptions.onAddress?.('93.184.216.34');
      transportOptions.onHtml?.('<script src="/app.js"></script>');
      transportOptions.onSignalHeaders?.(headers);
      return { target: url, httpStatus: 200, checks: [] };
    },
  });
  await assert.rejects(
    audit('https://public.example/', publicDetailed),
    (err) => err instanceof ConsentWatchError && err.code === 'CONSENT_STALE',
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
    (err) => err instanceof ConsentWatchError && err.code === 'CONSENT_LOST',
  );
  assert.equal(counters.dnsCalls, 1);
  assert.equal(counters.mailCalls, 0, 'mail stage must not run after consent loss during DNS');
  assert.equal(time.pendingCount(), 0);
});

test('without a consent source the audit behavior is unchanged', async () => {
  const { audit, counters } = makeConsentAudit({});
  const report = await audit('https://owner.example/');
  assert.equal(report.httpStatus, 200);
  assert.equal(report.aborted, undefined);
  assert.equal(counters.transportCalls, 1);
});
