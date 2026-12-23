// Regression: bin/diagnose.mjs must wire the mid-run consent watch on the
// CLI path, not only the pre-check. The CLI passes a store-backed re-reading
// getter (createCliConsentRecordGetter, diagnose-shared pattern) plus the
// recheck interval to runSimple/runTls/runDetailLab, so a revocation or a
// ledger failure mid-run stops the diagnosis fail-closed. No live scans:
// the only tool step is the detail-lab nuclei spawn, which is recorded as a
// failed run when nuclei is absent (see r09-consent-gate.test.mjs).

process.env['SECURI_OWN_HOST'] ??= 'example.test';

import assert from 'node:assert/strict';
import { readFile, mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import process from 'node:process';
import { setImmediate } from 'node:timers';
import { URL } from 'node:url';
import { test } from 'node:test';

import { createCliConsentRecordGetter, openModesConsentGate, runDetailLab, runSimple } from '../src/modes.mjs';
import type { ModesConsentGate } from '../src/modes.mjs';
import { ConsentWatchError } from '../src/web-consent-watch.mjs';
import type { ConsentRecordSource } from '../src/web-consent-watch.mjs';
import { createConsentStore } from '../src/web-consent-store.mjs';
import type { ConsentStore } from '../src/web-consent-store.mjs';
import type { ConsentRecord, ConsentTimeInput, CreateConsentRecordInput, DiagnosisKind } from '../src/web-consent.mjs';

const POC_ROOT = new URL('..', import.meta.url);

interface FakeTimer {
  readonly fn: () => unknown;
  readonly at: number;
}

interface FakeTime {
  readonly nowFn: () => number;
  readonly setTimeoutFn: (handler: () => unknown, ms: number) => number;
  readonly clearTimeoutFn: (handle: unknown) => void;
  readonly pendingCount: () => number;
  readonly advance: (ms: number) => Promise<void>;
}

function isPromiseLike(value: unknown): value is Promise<unknown> {
  return value !== null
    && typeof value === 'object'
    && 'then' in value
    && typeof value.then === 'function';
}

type ConsentRecordGetter = () => ConsentRecord | null | undefined | Promise<ConsentRecord | null | undefined>;

function mustGetter(source: ConsentRecordSource | undefined): ConsentRecordGetter {
  if (typeof source !== 'function') assert.fail('consent record getter must be a function');
  return source;
}

function mustRecord(value: ConsentRecord | null | undefined): ConsentRecord {
  if (value === null || value === undefined) assert.fail('consent record must not be missing');
  return value;
}

function mustSignal(gate: ModesConsentGate): AbortSignal {
  const signal = gate.signal;
  if (signal === null || signal === undefined) assert.fail('gate signal must not be missing');
  return signal;
}

function createFakeTime(startMs: number): FakeTime {
  let now = startMs;
  let seq = 0;
  const timers = new Map<number, FakeTimer>();
  return {
    nowFn: () => now,
    setTimeoutFn: (fn: () => unknown, ms: number): number => {
      seq += 1;
      timers.set(seq, { fn, at: now + ms });
      return seq;
    },
    clearTimeoutFn: (handle: unknown): void => { if (typeof handle === 'number') timers.delete(handle); },
    pendingCount: () => timers.size,
    advance: async (ms: number): Promise<void> => {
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

function memoryStore(): ConsentStore {
  let text: string | null = null;
  const store = createConsentStore({
    ledger: {
      read: (): Promise<string | null> => Promise.resolve(text),
      write: (next: string): Promise<void> => { text = next; return Promise.resolve(); },
    },
    denialLog: { appendLine: async (): Promise<void> => {} },
  });
  return store;
}

const RECORD_WINDOW: Pick<CreateConsentRecordInput, 'consentedAt' | 'expiresAt' | 'consenterKind' | 'consenterId' | 'ownershipVerificationMethod'> = {
  consentedAt: '2020-01-01T00:00:00.000Z',
  expiresAt: '2099-01-01T00:00:00.000Z',
  consenterKind: 'site-owner',
  consenterId: 'owner-1',
  ownershipVerificationMethod: 'dns-txt',
};

async function addRecord(store: ConsentStore, input: { id: string; host: string; kinds: readonly DiagnosisKind[] }): Promise<ConsentRecord> {
  const { id, host, kinds } = input;
  return store.addInput({
    id, targetHosts: [{ host, includeSubdomains: false }], ...RECORD_WINDOW,
    allowedDiagnosisKinds: kinds,
  });
}

interface CountingStore {
  readonly counts: { loadByHost: number };
  loadByHost(host: string, now: ConsentTimeInput): Promise<readonly ConsentRecord[]>;
}

function countingStore(store: ConsentStore): CountingStore {
  const counts = { loadByHost: 0 };
  return {
    counts,
    loadByHost: async (host: string, now: ConsentTimeInput): Promise<readonly ConsentRecord[]> => { counts.loadByHost += 1; return store.loadByHost(host, now); },
  };
}

interface FakeGateOptions {
  readonly consentIntervalMs: number;
  readonly consentNowFn: () => number;
  readonly consentSetTimeoutFn: (handler: () => unknown, ms: number) => number;
  readonly consentClearTimeoutFn: (handle: unknown) => void;
}

function fakeGateOptions(time: FakeTime): FakeGateOptions {
  return {
    consentIntervalMs: 1_000,
    consentNowFn: time.nowFn,
    consentSetTimeoutFn: time.setTimeoutFn,
    consentClearTimeoutFn: time.clearTimeoutFn,
  };
}

// ---- getter factory (the store-backed equivalent diagnose-shared wires) ----

test('cli getter: no store means no watch (undefined), unknown mode is rejected', () => {
  assert.equal(createCliConsentRecordGetter({ mode: 'simple', host: 'example.test' }), undefined);
  const store = memoryStore();
  assert.throws(
    () => createCliConsentRecordGetter({ consentStore: store, mode: 'bogus', host: 'example.test' }),
    /同意ゲートが未対応のモード/,
  );
});

test('cli getter: re-reads the store on every call and sees revocation', async () => {
  const store = memoryStore();
  const record = await addRecord(store, { id: 'cli-getter-1', host: 'example.test', kinds: ['passive-check'] });
  const counting = countingStore(store);
  const getter = mustGetter(createCliConsentRecordGetter({ consentStore: counting, mode: 'simple', host: 'example.test' }));
  assert.equal(typeof getter, 'function');
  assert.equal(mustRecord(await getter()).id, record.id);
  assert.equal(mustRecord(await getter()).id, record.id);
  assert.equal(counting.counts.loadByHost, 2, 'each call re-reads the ledger');

  await store.revoke(record.id, { revokedAt: '2026-01-01T00:00:00.000Z' });
  assert.equal(await getter(), null, 'a revoked record is no longer returned (fail-closed in the watch)');
  assert.equal(counting.counts.loadByHost, 3);
});

test('cli getter: a record of the wrong kind or host does not satisfy the getter', async () => {
  const store = memoryStore();
  await addRecord(store, { id: 'cli-getter-kind', host: 'example.test', kinds: ['header-check'] });
  const simpleGetter = mustGetter(createCliConsentRecordGetter({ consentStore: store, mode: 'simple', host: 'example.test' }));
  assert.equal(await simpleGetter(), null, 'simple watch requires passive-check');
  const otherHostGetter = mustGetter(createCliConsentRecordGetter({ consentStore: store, mode: 'simple', host: 'other.example' }));
  assert.equal(await otherHostGetter(), null);
});

// ---- mid-run watch over the store-backed getter (gate level) ----

test('cli watch: mid-run revocation in the store aborts the gate signal', async () => {
  const time = createFakeTime(Date.parse('2026-03-01T12:00:00.000Z'));
  const store = memoryStore();
  const record = await addRecord(store, { id: 'cli-watch-1', host: 'example.test', kinds: ['passive-check'] });
  const getter = createCliConsentRecordGetter({ consentStore: store, mode: 'simple', host: 'example.test' });
  const gate = await openModesConsentGate({
    consentRecord: getter, host: 'example.test', diagnosisKind: 'passive-check', ...fakeGateOptions(time),
  });
  gate.assertConsent();
  await store.revoke(record.id, { revokedAt: '2026-03-02T00:00:00.000Z' });
  await time.advance(1_000);
  assert.equal(mustSignal(gate).aborted, true, 'consent loss must abort the combined signal');
  assert.throws(
    () => { gate.assertConsent(); },
    (err) => err instanceof ConsentWatchError && err.code === 'CONSENT_LOST',
  );
  gate.stop();
  assert.equal(time.pendingCount(), 0);
});

test('cli watch: a ledger failure on recheck fails closed (check-error)', async () => {
  const time = createFakeTime(Date.parse('2026-03-01T12:00:00.000Z'));
  const store = memoryStore();
  await addRecord(store, { id: 'cli-watch-err', host: 'example.test', kinds: ['passive-check'] });
  let calls = 0;
  const flakyStore = {
    loadByHost: async (host: string, now: ConsentTimeInput): Promise<readonly ConsentRecord[]> => {
      calls += 1;
      if (calls > 1) throw new Error('ledger unavailable');
      return store.loadByHost(host, now);
    },
  };
  const getter = createCliConsentRecordGetter({ consentStore: flakyStore, mode: 'simple', host: 'example.test' });
  const gate = await openModesConsentGate({
    consentRecord: getter, host: 'example.test', diagnosisKind: 'passive-check', ...fakeGateOptions(time),
  });
  gate.assertConsent();
  await time.advance(1_000);
  assert.equal(mustSignal(gate).aborted, true, 'a getter error must abort the signal');
  assert.throws(
    () => { gate.assertConsent(); },
    (err) => err instanceof ConsentWatchError && err.reason === 'check-error',
  );
  gate.stop();
  assert.equal(time.pendingCount(), 0);
});

// ---- runDetailLab with the exact wiring bin/diagnose.mjs now passes ----

test('cli detail lab: mid-run revocation stops the diagnosis (ConsentWatch)', { timeout: 30_000 }, async (t) => {
  const time = createFakeTime(Date.parse('2026-03-01T12:00:00.000Z'));
  const store = memoryStore();
  const record = await addRecord(store, {
    id: 'cli-lab-watch', host: '127.0.0.1', kinds: ['content-check', 'active-check'],
  });
  const counting = countingStore(store);
  const runDir = await mkdtemp(join(tmpdir(), 'cli-watch-lab-'));
  t.after(() => rm(runDir, { recursive: true, force: true }));

  const pending = runDetailLab({
    target: 'http://127.0.0.1:3000/', runDir, tools: ['nuclei'],
    consentStore: counting,
    consentRecord: mustGetter(createCliConsentRecordGetter({ consentStore: counting, mode: 'detail', host: '127.0.0.1' })),
    ...fakeGateOptions(time),
  });
  pending.catch(() => {});
  // Wait until the pre-check (1) and the watch start check (2) are done and
  // the recheck timer is scheduled, i.e. the tool step is in flight.
  for (let i = 0; i < 1_000 && (counting.counts.loadByHost < 2 || time.pendingCount() === 0); i += 1) {
    await new Promise((resolve) => setImmediate(resolve));
  }
  assert.ok(counting.counts.loadByHost >= 2 && time.pendingCount() > 0, 'watch must be running');
  await store.revoke(record.id, { revokedAt: '2026-03-02T00:00:00.000Z' });
  await time.advance(1_000);
  await assert.rejects(
    pending,
    (err) => err instanceof ConsentWatchError && err.code === 'CONSENT_LOST',
  );
  assert.ok(counting.counts.loadByHost >= 3, 'the watch re-read the ledger mid-run');
  assert.equal(time.pendingCount(), 0, 'watch timer must be stopped in finally');
});

test('cli modes: no consent record is still denied pre-traffic with the watch wired', async (t) => {
  const store = memoryStore();
  const counting = countingStore(store);
  const runDir = await mkdtemp(join(tmpdir(), 'cli-watch-deny-'));
  t.after(() => rm(runDir, { recursive: true, force: true }));

  await assert.rejects(
    runDetailLab({
      target: 'http://127.0.0.1:3000/', runDir, tools: ['nuclei'],
      consentStore: counting,
      consentRecord: mustGetter(createCliConsentRecordGetter({ consentStore: counting, mode: 'detail', host: '127.0.0.1' })),
    }),
    /同意記録/,
  );
  await assert.rejects(
    runSimple({
      target: 'https://example.test/', runDir,
      consentStore: counting,
      consentRecord: mustGetter(createCliConsentRecordGetter({ consentStore: counting, mode: 'simple', host: 'example.test' })),
    }),
    /同意記録/,
  );
  assert.equal(counting.counts.loadByHost, 2, 'only the pre-checks ran; no watch start, no traffic');
});

// ---- bin wiring regression (the gap location) ----

test('bin/diagnose.mjs passes the re-reading getter and interval to every gated mode', async () => {
  const source = await readFile(new URL('bin/diagnose.mjs', POC_ROOT), 'utf8');
  assert.match(source, /createCliConsentRecordGetter\(/, 'bin must build the store-backed getter');
  for (const fn of ['runSimple', 'runTls', 'runDetailLab']) {
    assert.match(
      source,
      new RegExp(`${fn}\\(\\{[^}]*consentRecord[^}]*consentIntervalMs`),
      `${fn} must receive consentRecord and consentIntervalMs`,
    );
  }
});
