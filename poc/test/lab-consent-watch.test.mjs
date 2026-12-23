// Tests for poc/tools/lab/consent-watch.mjs (I37 consent re-verification).
// Clock and timers are injected fakes; no real timers, scans, or I/O.
import assert from 'node:assert/strict';
import { describe, test } from 'node:test';
import { ConsentWatchError, createConsentWatch, createRecordConsentCheck, normalizeConsentCheckResult, } from '../tools/lab/consent-watch.mjs';
import { BoundedIntError } from '../tools/lab/lib/validate-bounded-int.mjs';
import { createConsentRecord, revokeConsent } from '../src/web-consent.mjs';
function isPromiseLike(value) {
    return value !== null
        && typeof value === 'object'
        && 'then' in value
        && typeof value.then === 'function';
}
function createFakeTime(startMs = 1_000_000) {
    let now = startMs;
    let seq = 0;
    const timers = new Map();
    return {
        nowFn: () => now,
        setNow: (ms) => { now = ms; },
        setTimeoutFn: (fn, ms) => {
            seq += 1;
            timers.set(seq, { fn, at: now + ms });
            return seq;
        },
        clearTimeoutFn: (handle) => {
            if (typeof handle === 'number')
                timers.delete(handle);
        },
        pendingCount: () => timers.size,
        advance: async (ms) => {
            const target = now + ms;
            for (;;) {
                let next = null;
                for (const [handle, timer] of timers) {
                    if (timer.at <= target && (next === null || timer.at < next.timer.at)) {
                        next = { handle, timer };
                    }
                }
                if (next === null)
                    break;
                timers.delete(next.handle);
                now = next.timer.at;
                const returned = next.timer.fn();
                if (isPromiseLike(returned))
                    await returned;
            }
            now = target;
        },
    };
}
function lastResultOf(watch) {
    const result = watch.lastResult;
    if (result === null)
        assert.fail('lastResult must not be null');
    return result;
}
function startedResult(result) {
    if (result === null)
        assert.fail('start() must return a result');
    return result;
}
function signalReasonOf(signal) {
    const reason = signal.reason;
    if (!(reason instanceof ConsentWatchError)) {
        assert.fail('signal.reason must be a ConsentWatchError');
    }
    return reason;
}
function isConsentWatch(value) {
    return value !== null
        && typeof value === 'object'
        && 'start' in value
        && typeof value.start === 'function'
        && 'stop' in value
        && typeof value.stop === 'function'
        && 'signal' in value;
}
/**
 * 型に合わない options で createConsentWatch を呼ぶ境界。
 * 実行時検証 (TypeError / check-error 等) を固定するテスト専用。
 */
function createConsentWatchUnchecked(options) {
    const result = Reflect.apply(createConsentWatch, undefined, [options]);
    if (!isConsentWatch(result)) {
        assert.fail('createConsentWatch must return a ConsentWatch');
    }
    return result;
}
function makeWatch(overrides = {}) {
    const time = createFakeTime();
    const watch = createConsentWatch({
        checkConsent: () => ({ ok: true, reason: 'valid' }),
        intervalMs: 1_000,
        nowFn: time.nowFn,
        setTimeoutFn: time.setTimeoutFn,
        clearTimeoutFn: time.clearTimeoutFn,
        ...overrides,
    });
    return { time, watch };
}
describe('normalizeConsentCheckResult', () => {
    test('booleans and {ok, reason} pass through; garbage is check-error', () => {
        assert.deepEqual(normalizeConsentCheckResult(true), { ok: true, reason: 'valid' });
        assert.deepEqual(normalizeConsentCheckResult(false), { ok: false, reason: 'denied' });
        assert.deepEqual(normalizeConsentCheckResult({ ok: false, reason: 'revoked' }), { ok: false, reason: 'revoked' });
        assert.deepEqual(normalizeConsentCheckResult({ ok: true }), { ok: true, reason: 'valid' });
        for (const garbage of [undefined, null, 'yes', 1, {}, { ok: 'yes' }, []]) {
            assert.deepEqual(normalizeConsentCheckResult(garbage), { ok: false, reason: 'check-error' });
        }
    });
});
describe('createConsentWatch validation', () => {
    test('missing/invalid checkConsent and bad deps are rejected', () => {
        assert.throws(() => createConsentWatch(), TypeError);
        assert.throws(() => { createConsentWatchUnchecked({ checkConsent: 'yes' }); }, TypeError);
        assert.throws(() => { createConsentWatchUnchecked({ checkConsent: () => true, nowFn: 1 }); }, TypeError);
        assert.throws(() => { createConsentWatchUnchecked({ checkConsent: () => true, signal: {} }); }, TypeError);
    });
    test('intervalMs must be a bounded integer', () => {
        for (const bad of [0, -5, 9, 1.5, Number.NaN, 600_001]) {
            assert.throws(() => createConsentWatch({ checkConsent: () => true, intervalMs: bad }), BoundedIntError);
        }
        const { watch } = makeWatch();
        assert.equal(watch.intervalMs, 1_000);
    });
});
describe('start and periodic recheck', () => {
    test('initial check passes, gate passes, ticks recheck at the interval', async () => {
        const seen = [];
        const { time, watch } = makeWatch({
            checkConsent: (ctx) => {
                seen.push(ctx);
                return { ok: true, reason: 'valid' };
            },
        });
        assert.equal(watch.state, 'idle');
        assert.equal(watch.isValid(), false);
        const first = startedResult(await watch.start());
        assert.equal(first.ok, true);
        assert.equal(first.attempt, 1);
        assert.equal(watch.state, 'running');
        assert.equal(watch.isValid(), true);
        assert.equal(watch.assertValid(), first);
        assert.equal(time.pendingCount(), 1);
        await time.advance(1_000);
        assert.equal(seen.length, 2);
        const second = seen[1];
        assert.ok(second !== undefined);
        assert.equal(second.attempt, 2);
        await time.advance(2_000);
        assert.equal(seen.length, 4);
        assert.equal(lastResultOf(watch).attempt, 4);
        watch.stop();
    });
    test('double start is a no-op (no extra initial check)', async () => {
        let calls = 0;
        const { watch } = makeWatch({
            checkConsent: () => { calls += 1; return true; },
        });
        await watch.start();
        await watch.start();
        assert.equal(calls, 1);
        watch.stop();
    });
    test('initial denial aborts own + supplied controller, fires callback once, schedules nothing', async () => {
        const controller = new AbortController();
        const losses = [];
        const { time, watch } = makeWatch({
            checkConsent: () => ({ ok: false, reason: 'revoked' }),
            controller,
            onConsentLost: (result) => { losses.push(result); },
        });
        const first = startedResult(await watch.start());
        assert.equal(first.ok, false);
        assert.equal(first.reason, 'revoked');
        assert.equal(watch.state, 'stopped');
        assert.equal(watch.signal.aborted, true);
        assert.equal(controller.signal.aborted, true);
        assert.ok(signalReasonOf(watch.signal) instanceof ConsentWatchError);
        assert.equal(signalReasonOf(watch.signal).code, 'CONSENT_LOST');
        assert.equal(signalReasonOf(watch.signal).reason, 'revoked');
        assert.equal(signalReasonOf(controller.signal), signalReasonOf(watch.signal));
        assert.equal(losses.length, 1);
        assert.equal(losses[0], first);
        assert.equal(time.pendingCount(), 0);
        assert.throws(() => watch.assertValid(), (err) => err instanceof ConsentWatchError && err.code === 'WATCH_STOPPED');
        const finished = await watch.finished;
        assert.equal(finished.reason, 'revoked');
    });
});
describe('mid-run revocation and fail-closed errors', () => {
    test('a later denial stops scheduling and loses consent exactly once', async () => {
        let calls = 0;
        const losses = [];
        const { time, watch } = makeWatch({
            checkConsent: () => {
                calls += 1;
                return calls < 3 ? { ok: true, reason: 'valid' } : { ok: false, reason: 'expired' };
            },
            onConsentLost: (result) => { losses.push(result); },
        });
        await watch.start();
        await time.advance(1_000);
        assert.equal(watch.state, 'running');
        await time.advance(1_000);
        assert.equal(watch.state, 'stopped');
        assert.equal(watch.signal.aborted, true);
        assert.equal(signalReasonOf(watch.signal).reason, 'expired');
        assert.equal(losses.length, 1);
        assert.equal(time.pendingCount(), 0);
        await time.advance(5_000);
        assert.equal(calls, 3);
        assert.equal(losses.length, 1);
    });
    test('a throwing check fails closed as check-error with cause preserved', async () => {
        const boom = new Error('store unavailable');
        const { watch } = makeWatch({
            checkConsent: () => { throw boom; },
        });
        const first = startedResult(await watch.start());
        assert.equal(first.ok, false);
        assert.equal(first.reason, 'check-error');
        assert.equal(first.cause, boom);
        assert.equal(signalReasonOf(watch.signal).code, 'CONSENT_CHECK_FAILED');
        assert.equal(signalReasonOf(watch.signal).cause, boom);
    });
    test('an async rejection fails closed the same way', async () => {
        const { watch } = makeWatch({
            checkConsent: () => Promise.reject(new Error('nope')),
        });
        const first = startedResult(await watch.start());
        assert.equal(first.reason, 'check-error');
        assert.equal(watch.signal.aborted, true);
    });
    test('garbage results fail closed (undefined, string, ok-less object)', async () => {
        for (const garbage of [undefined, 'yes', {}]) {
            const watch = createConsentWatchUnchecked({ checkConsent: () => garbage });
            const first = startedResult(await watch.start());
            assert.equal(first.ok, false);
            assert.equal(first.reason, 'check-error');
            assert.ok(first.cause instanceof TypeError);
            assert.equal(signalReasonOf(watch.signal).code, 'CONSENT_CHECK_FAILED');
        }
    });
    test('boolean false denies with reason "denied"', async () => {
        const { watch } = makeWatch({ checkConsent: () => false });
        const first = startedResult(await watch.start());
        assert.equal(first.reason, 'denied');
        assert.equal(signalReasonOf(watch.signal).code, 'CONSENT_LOST');
    });
    test('unreadable clock on recheck fails closed as check-error', async () => {
        let now = 1_000_000;
        let seq = 0;
        const timers = new Map();
        const watch = createConsentWatch({
            checkConsent: () => ({ ok: true, reason: 'valid' }),
            intervalMs: 1_000,
            nowFn: () => now,
            setTimeoutFn: (fn, _ms) => {
                seq += 1;
                timers.set(seq, fn);
                return seq;
            },
            clearTimeoutFn: (handle) => {
                if (typeof handle === 'number')
                    timers.delete(handle);
            },
        });
        await watch.start();
        now = Number.NaN;
        const tick = timers.get(1);
        assert.ok(tick !== undefined);
        timers.delete(1);
        await tick();
        assert.equal(watch.state, 'stopped');
        assert.equal(lastResultOf(watch).reason, 'check-error');
        assert.equal(signalReasonOf(watch.signal).code, 'CONSENT_CHECK_FAILED');
    });
    test('onConsentLost throwing does not prevent abort or cleanup', async () => {
        const { time, watch } = makeWatch({
            checkConsent: () => ({ ok: false, reason: 'revoked' }),
            onConsentLost: () => { throw new Error('callback boom'); },
        });
        await watch.start();
        assert.equal(watch.signal.aborted, true);
        assert.equal(watch.state, 'stopped');
        assert.equal(time.pendingCount(), 0);
    });
});
describe('stop, external signal, and checkNow', () => {
    test('stop() prevents further checks, does not abort, is idempotent, blocks restart', async () => {
        let calls = 0;
        const losses = [];
        const { time, watch } = makeWatch({
            checkConsent: () => { calls += 1; return true; },
            onConsentLost: (result) => { losses.push(result); },
        });
        await watch.start();
        watch.stop();
        watch.stop();
        assert.equal(watch.state, 'stopped');
        assert.equal(watch.signal.aborted, false);
        assert.equal(losses.length, 0);
        assert.equal(time.pendingCount(), 0);
        await time.advance(3_000);
        assert.equal(calls, 1);
        await assert.rejects(() => watch.start(), (err) => err instanceof ConsentWatchError && err.code === 'INVALID_STATE');
        assert.equal((await watch.finished).reason, 'watch-stopped');
        assert.throws(() => watch.assertValid(), (err) => err instanceof ConsentWatchError && err.code === 'WATCH_STOPPED');
    });
    test('external abort stops the watch without consent-loss semantics', async () => {
        const external = new AbortController();
        const losses = [];
        let calls = 0;
        const { time, watch } = makeWatch({
            checkConsent: () => { calls += 1; return true; },
            signal: external.signal,
            onConsentLost: (result) => { losses.push(result); },
        });
        await watch.start();
        external.abort();
        assert.equal(watch.state, 'stopped');
        assert.equal(watch.signal.aborted, false);
        assert.equal(losses.length, 0);
        assert.equal(time.pendingCount(), 0);
        await time.advance(3_000);
        assert.equal(calls, 1);
        assert.equal((await watch.finished).reason, 'external-abort');
    });
    test('pre-aborted external signal: start performs no check', async () => {
        const external = new AbortController();
        external.abort();
        let calls = 0;
        const { watch } = makeWatch({
            checkConsent: () => { calls += 1; return true; },
            signal: external.signal,
        });
        const first = await watch.start();
        assert.equal(first, null);
        assert.equal(calls, 0);
        assert.equal(watch.state, 'stopped');
    });
    test('checkNow rechecks immediately and keeps exactly one timer scheduled', async () => {
        let calls = 0;
        const { time, watch } = makeWatch({
            checkConsent: () => { calls += 1; return true; },
        });
        await watch.start();
        const again = startedResult(await watch.checkNow());
        assert.equal(again.attempt, 2);
        assert.equal(calls, 2);
        assert.equal(time.pendingCount(), 1);
        await time.advance(1_000);
        assert.equal(calls, 3);
        watch.stop();
        const afterStop = startedResult(await watch.checkNow());
        assert.equal(afterStop.ok, false);
        assert.equal(afterStop.reason, 'watch-stopped');
        assert.equal(calls, 3);
    });
});
describe('assertValid staleness gate', () => {
    test('fresh passes; older than interval (clock moved, tick not fired) is stale', async () => {
        const { time, watch } = makeWatch();
        await watch.start();
        assert.equal(watch.assertValid().ok, true);
        time.setNow(1_000_000 + 1_001);
        assert.throws(() => watch.assertValid(), (err) => err instanceof ConsentWatchError && err.code === 'CONSENT_STALE');
        assert.equal(watch.isValid(), false);
        watch.stop();
    });
    test('backwards clock jump is stale (fail-closed)', async () => {
        const { time, watch } = makeWatch();
        await watch.start();
        time.setNow(999_999);
        assert.throws(() => watch.assertValid(), (err) => err instanceof ConsentWatchError && err.code === 'CONSENT_STALE');
        watch.stop();
    });
    test('before start, the gate fails closed as not-checked', () => {
        const { watch } = makeWatch();
        assert.throws(() => watch.assertValid(), (err) => err instanceof ConsentWatchError && err.code === 'CONSENT_NOT_CHECKED');
    });
});
describe('createRecordConsentCheck (web-consent adapter)', () => {
    const record = createConsentRecord({
        id: 'consent-001',
        targetHosts: [{ host: 'example.com', includeSubdomains: false }],
        excludedHosts: [],
        consentedAt: '2026-01-01T00:00:00.000Z',
        expiresAt: '2026-07-01T00:00:00.000Z',
        consenterKind: 'site-owner',
        consenterId: 'owner-1',
        ownershipVerificationMethod: 'dns-txt',
        allowedDiagnosisKinds: ['passive-check'],
    });
    const validMs = Date.parse('2026-03-01T12:00:00.000Z');
    test('valid record passes; after expiry the recheck loses consent', async () => {
        const time = createFakeTime(validMs);
        const watch = createConsentWatch({
            checkConsent: createRecordConsentCheck({ record, host: 'example.com' }),
            intervalMs: 1_000,
            nowFn: time.nowFn,
            setTimeoutFn: time.setTimeoutFn,
            clearTimeoutFn: time.clearTimeoutFn,
        });
        const first = startedResult(await watch.start());
        assert.equal(first.ok, true);
        time.setNow(Date.parse('2026-07-01T00:00:00.000Z'));
        const losing = startedResult(await watch.checkNow());
        assert.equal(losing.ok, false);
        assert.equal(losing.reason, 'expired');
        assert.equal(watch.signal.aborted, true);
    });
    test('record getter is re-read each recheck: mid-run revocation is seen', async () => {
        let current = record;
        const time = createFakeTime(validMs);
        const watch = createConsentWatch({
            checkConsent: createRecordConsentCheck({ record: () => current, host: 'example.com' }),
            intervalMs: 1_000,
            nowFn: time.nowFn,
            setTimeoutFn: time.setTimeoutFn,
            clearTimeoutFn: time.clearTimeoutFn,
        });
        await watch.start();
        assert.equal(watch.state, 'running');
        current = revokeConsent(record, { revokedAt: '2026-03-02T00:00:00.000Z' });
        await time.advance(1_000);
        assert.equal(watch.state, 'stopped');
        assert.equal(lastResultOf(watch).reason, 'revoked');
    });
    test('diagnosisKind uses the diagnosis-aware consent check', async () => {
        const check = createRecordConsentCheck({
            record,
            host: 'example.com',
            diagnosisKind: 'header-check',
        });
        assert.deepEqual(await check({ nowMs: validMs, attempt: 1, host: 'example.com' }), {
            ok: false,
            reason: 'diagnosis-kind-not-allowed',
        });
        assert.throws(() => createRecordConsentCheck({ record, host: '' }), TypeError);
    });
});
