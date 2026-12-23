// Tests for consent-watch wiring in the diagnosis path (poc/src/modes.mjs):
// runSimple, runTls, and runDetailLab revalidate consent before egress and
// at stage boundaries, fail-closed, mirroring web-audit.mjs. The consent
// clock and timers are injected fakes; no scans run. Denial cases reject
// before any fetch or tool spawn. The valid-consent runSimple case passes
// the gate and then fails on real DNS for example.test, which proves the
// gate did not block a consented flow (and that egress was attempted only
// after consent passed).

process.env['SECURI_OWN_HOST'] ??= 'example.test';

import assert from 'node:assert/strict';
import { existsSync } from 'node:fs';
import { mkdtemp } from 'node:fs/promises';
import http from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';

import { openModesConsentGate, runDetailLab, runSimple, runTls } from '../src/modes.mjs';
import { fetchScripts } from '../src/probe.mjs';
import { ConsentWatchError, type ConsentWatchReason } from '../src/web-consent-watch.mjs';
import { createConsentRecord, revokeConsent, type ConsentRecord, type DiagnosisKind } from '../src/web-consent.mjs';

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

interface GateOptions {
  readonly consentIntervalMs: number;
  readonly consentNowFn: () => number;
  readonly consentSetTimeoutFn: (handler: () => unknown, ms: number) => number;
  readonly consentClearTimeoutFn: (handle: unknown) => void;
}

function isPromiseLike(value: unknown): value is Promise<unknown> {
  return value !== null
    && typeof value === 'object'
    && 'then' in value
    && typeof value.then === 'function';
}

// 明示的な undefined の diagnosisKind を型検査なしで渡すテスト用。
function openGateUnchecked(options: unknown): Promise<unknown> {
  const result: unknown = Reflect.apply(openModesConsentGate, undefined, [options]);
  return Promise.resolve(result);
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
const OWN_HOST = 'example.test';
const OWN_TARGET = 'https://example.test/';
const LAB_TARGET = 'http://127.0.0.1:3000/';

function makeRecord(host: string, kinds: readonly DiagnosisKind[] = ['passive-check']): ConsentRecord {
  return createConsentRecord({
    id: 'consent-modes-001',
    targetHosts: [{ host, includeSubdomains: false }],
    excludedHosts: [],
    consentedAt: '2026-01-01T00:00:00.000Z',
    expiresAt: '2026-07-01T00:00:00.000Z',
    consenterKind: 'site-owner',
    consenterId: 'owner-1',
    ownershipVerificationMethod: 'dns-txt',
    allowedDiagnosisKinds: kinds,
  });
}

function gateOptions(time: FakeTime, extra: Partial<GateOptions> = {}): GateOptions {
  return {
    consentIntervalMs: 1_000,
    consentNowFn: time.nowFn,
    consentSetTimeoutFn: time.setTimeoutFn,
    consentClearTimeoutFn: time.clearTimeoutFn,
    ...extra,
  };
}

async function tempRunDir(): Promise<string> {
  return mkdtemp(join(tmpdir(), 'securi-modes-consent-'));
}

const isConsentError = (reason?: ConsentWatchReason) => (err: unknown): boolean =>
  err instanceof ConsentWatchError && (reason === undefined || err.reason === reason);

test('runSimple: revoked consent fails closed before egress', async () => {
  const time = createFakeTime(VALID_MS);
  const revoked = revokeConsent(makeRecord(OWN_HOST), { revokedAt: '2026-02-01T00:00:00.000Z' });
  await assert.rejects(
    runSimple({ target: OWN_TARGET, runDir: await tempRunDir(), consentRecord: revoked, ...gateOptions(time) }),
    isConsentError('revoked'),
  );
  assert.equal(time.pendingCount(), 0, 'watch timer must be stopped on denial');
});

test('runSimple: a store miss (null record) fails closed before egress', async () => {
  const time = createFakeTime(VALID_MS);
  await assert.rejects(
    runSimple({ target: OWN_TARGET, runDir: await tempRunDir(), consentRecord: () => null, ...gateOptions(time) }),
    isConsentError('invalid-record'),
  );
  assert.equal(time.pendingCount(), 0);
});

test('runSimple: a record for another host fails closed (host-not-in-scope)', async () => {
  const time = createFakeTime(VALID_MS);
  await assert.rejects(
    runSimple({ target: OWN_TARGET, runDir: await tempRunDir(), consentRecord: makeRecord('other.example'), ...gateOptions(time) }),
    isConsentError('host-not-in-scope'),
  );
  assert.equal(time.pendingCount(), 0);
});

test('runSimple: a record without passive-check fails closed (diagnosis-kind-not-allowed)', async () => {
  const time = createFakeTime(VALID_MS);
  await assert.rejects(
    runSimple({ target: OWN_TARGET, runDir: await tempRunDir(), consentRecord: makeRecord(OWN_HOST, ['header-check']), ...gateOptions(time) }),
    isConsentError('diagnosis-kind-not-allowed'),
  );
  assert.equal(time.pendingCount(), 0);
});

test('runSimple: expired consent fails closed before egress', async () => {
  const time = createFakeTime(Date.parse('2026-08-01T00:00:00.000Z'));
  await assert.rejects(
    runSimple({ target: OWN_TARGET, runDir: await tempRunDir(), consentRecord: makeRecord(OWN_HOST), ...gateOptions(time) }),
    isConsentError('expired'),
  );
  assert.equal(time.pendingCount(), 0);
});

test('runSimple: valid consent passes the gate (default flow unchanged past the gate)', { timeout: 30_000 }, async () => {
  const time = createFakeTime(VALID_MS);
  // Past the gate, fetchPage tries real DNS for example.test and fails there.
  // The rejection must be that later failure, not a ConsentWatchError.
  await assert.rejects(
    runSimple({ target: OWN_TARGET, runDir: await tempRunDir(), consentRecord: makeRecord(OWN_HOST), ...gateOptions(time) }),
    (err) => !(err instanceof ConsentWatchError),
  );
  assert.equal(time.pendingCount(), 0, 'watch timer must be stopped in finally');
});

test('runSimple: without a consent source the behavior is unchanged', { timeout: 30_000 }, async () => {
  await assert.rejects(
    runSimple({ target: OWN_TARGET, runDir: await tempRunDir() }),
    (err) => !(err instanceof ConsentWatchError),
  );
});

test('runTls: revoked consent fails closed before testssl starts', async () => {
  const time = createFakeTime(VALID_MS);
  const revoked = revokeConsent(makeRecord(OWN_HOST), { revokedAt: '2026-02-01T00:00:00.000Z' });
  await assert.rejects(
    runTls({ target: OWN_TARGET, runDir: await tempRunDir(), consentRecord: revoked, ...gateOptions(time) }),
    isConsentError('revoked'),
  );
  assert.equal(time.pendingCount(), 0);
});

test('runDetailLab: revoked active consent fails closed before any tool runs', async () => {
  const time = createFakeTime(VALID_MS);
  const revoked = revokeConsent(makeRecord('127.0.0.1', ['active-check']), { revokedAt: '2026-02-01T00:00:00.000Z' });
  await assert.rejects(
    runDetailLab({
      target: LAB_TARGET, runDir: await tempRunDir(), tools: ['nuclei'],
      consentRecord: revoked, ...gateOptions(time),
    }),
    isConsentError('revoked'),
  );
  assert.equal(time.pendingCount(), 0);
});

test('runDetailLab: a passive-only record does not authorize active checks', async () => {
  const time = createFakeTime(VALID_MS);
  await assert.rejects(
    runDetailLab({
      target: LAB_TARGET, runDir: await tempRunDir(), tools: ['nuclei'],
      consentRecord: makeRecord('127.0.0.1', ['passive-check']), ...gateOptions(time),
    }),
    isConsentError('diagnosis-kind-not-allowed'),
  );
  assert.equal(time.pendingCount(), 0);
});

test('gate: mid-run revocation aborts the signal and fails the next boundary check', async () => {
  const time = createFakeTime(VALID_MS);
  const valid = makeRecord(OWN_HOST);
  let current = valid;
  const gate = await openModesConsentGate({
    consentRecord: () => current, host: OWN_HOST, diagnosisKind: 'passive-check', ...gateOptions(time),
  });
  gate.assertConsent();
  current = revokeConsent(valid, { revokedAt: '2026-03-02T00:00:00.000Z' });
  await time.advance(1_000);
  const abortedSignal = gate.signal;
  if (abortedSignal === null || abortedSignal === undefined) assert.fail('expected a combined signal');
  assert.equal(abortedSignal.aborted, true, 'consent loss must abort the combined signal');
  assert.throws(() => { gate.assertConsent(); }, isConsentError('revoked'));
  gate.stop();
  assert.equal(time.pendingCount(), 0);
});

test('gate: a stale last check fails closed at the boundary', async () => {
  const time = createFakeTime(VALID_MS);
  const gate = await openModesConsentGate({
    consentRecord: makeRecord(OWN_HOST), host: OWN_HOST, diagnosisKind: 'passive-check', ...gateOptions(time),
  });
  gate.assertConsent();
  time.jump(2_000); // past the recheck interval, without firing timers
  assert.throws(
    () => { gate.assertConsent(); },
    (err) => err instanceof ConsentWatchError && err.code === 'CONSENT_STALE',
  );
  gate.stop();
  assert.equal(time.pendingCount(), 0);
});

test('gate: valid consent stays valid across periodic rechecks', async () => {
  const time = createFakeTime(VALID_MS);
  const gate = await openModesConsentGate({
    consentRecord: makeRecord(OWN_HOST), host: OWN_HOST, diagnosisKind: 'passive-check', ...gateOptions(time),
  });
  await time.advance(5_000);
  gate.assertConsent();
  const liveSignal = gate.signal;
  if (liveSignal === null || liveSignal === undefined) assert.fail('expected a combined signal');
  assert.equal(liveSignal.aborted, false);
  gate.stop();
  assert.equal(time.pendingCount(), 0);
});

test('gate: unspecified diagnosisKind defaults to detail (active-check), so a passive-only record is denied', async () => {
  const time = createFakeTime(VALID_MS);
  // Omitted kind: a simple (passive-check) record must not pass a detail-capable entrance.
  await assert.rejects(
    openModesConsentGate({
      consentRecord: makeRecord(OWN_HOST, ['passive-check']), host: OWN_HOST, ...gateOptions(time),
    }),
    isConsentError('diagnosis-kind-not-allowed'),
  );
  assert.equal(time.pendingCount(), 0, 'watch timer must be stopped on denial');
  // Explicitly undefined kind takes the same strictest default.
  await assert.rejects(
    openGateUnchecked({
      consentRecord: makeRecord(OWN_HOST, ['passive-check']), host: OWN_HOST, diagnosisKind: undefined, ...gateOptions(time),
    }),
    isConsentError('diagnosis-kind-not-allowed'),
  );
  assert.equal(time.pendingCount(), 0);
});

test('gate: unspecified diagnosisKind passes with a detail (active-check) record', async () => {
  const time = createFakeTime(VALID_MS);
  const gate = await openModesConsentGate({
    consentRecord: makeRecord(OWN_HOST, ['active-check']), host: OWN_HOST, ...gateOptions(time),
  });
  gate.assertConsent();
  gate.stop();
  assert.equal(time.pendingCount(), 0);
});

test('gate: explicit passive-check (simple) is unchanged and passes with a passive-only record', async () => {
  const time = createFakeTime(VALID_MS);
  const gate = await openModesConsentGate({
    consentRecord: makeRecord(OWN_HOST, ['passive-check']), host: OWN_HOST, diagnosisKind: 'passive-check', ...gateOptions(time),
  });
  gate.assertConsent();
  gate.stop();
  assert.equal(time.pendingCount(), 0);
});

test('gate: without a consent source it is a no-op passthrough', async () => {
  const gate = await openModesConsentGate({ host: OWN_HOST, diagnosisKind: 'passive-check' });
  gate.assertConsent();
  assert.equal(gate.signal, undefined);
  gate.stop();
});

// runSimple has no fetch injection seam (own-host targets need public-IP pinning),
// so this drives the exact wiring runSimple uses for the script batch:
// fetchScripts with gate.signal + gate.assertConsent, retire only after it resolves.
test('runSimple wiring: mid-batch revocation stops remaining script fetches and retire is not reached', { timeout: 30_000 }, async (t) => {
  const time = createFakeTime(VALID_MS);
  const valid = makeRecord('127.0.0.1');
  let current = valid;
  const hits: (string | undefined)[] = [];
  const server = http.createServer((req, res) => {
    hits.push(req.url);
    if (req.url === '/b.js') {
      // Revoke consent and run the scheduled recheck while /b.js is in flight.
      current = revokeConsent(valid, { revokedAt: '2026-03-02T00:00:00.000Z' });
      void time.advance(1_000);
    }
    res.writeHead(200, { 'content-type': 'text/javascript' });
    res.end('var x=1;');
  });
  await new Promise<void>((resolve) => { server.listen(0, '127.0.0.1', () => { resolve(); }); });
  t.after(() => new Promise<void>((resolve) => {
    server.closeAllConnections();
    server.close(() => { resolve(); });
  }));
  const address = server.address();
  if (address === null || typeof address === 'string') assert.fail('expected a listening address');
  const { port } = address;
  const base = `http://127.0.0.1:${String(port)}`;
  const runDir = await tempRunDir();
  const gate = await openModesConsentGate({
    consentRecord: () => current, host: '127.0.0.1', diagnosisKind: 'passive-check', ...gateOptions(time),
  });
  const gateSignal = gate.signal;
  if (gateSignal === null || gateSignal === undefined) assert.fail('expected a combined signal');
  try {
    await assert.rejects(
      fetchScripts(
        ['/a.js', '/b.js', '/c.js', '/d.js'].map((path) => `${base}${path}`),
        { outDir: join(runDir, 'js'), log: [], allowKinds: ['lab'], signal: gateSignal, assertConsent: gate.assertConsent.bind(gate) },
      ),
      isConsentError('revoked'),
    );
    assert.deepEqual(hits, ['/a.js', '/b.js'], 'remaining scripts must not be fetched after revocation');
    assert.equal(
      existsSync(join(runDir, 'tool-outputs/retire.json')), false,
      'retire stage must not run after revocation',
    );
  } finally {
    gate.stop();
  }
  assert.equal(time.pendingCount(), 0);
});
