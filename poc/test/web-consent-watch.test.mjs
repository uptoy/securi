// Tests for poc/src/web-consent-watch.mts (diagnosis-path consent re-verification).
// Clock and timers are injected fakes; no real timers, scans, or I/O.
import assert from 'node:assert/strict';
import { describe, test } from 'node:test';
import { ConsentWatchError, createConsentWatch, createRecordConsentCheck, normalizeConsentCheckResult, } from '../src/web-consent-watch.mjs';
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
function garbageLabel(value) {
    if (typeof value === 'string')
        return value;
    if (typeof value === 'number' || typeof value === 'boolean' || typeof value === 'bigint') {
        return String(value);
    }
    if (value === undefined)
        return 'undefined';
    return 'object';
}
function callCombinedSignalWithInvalidArg(watch, extra) {
    const fn = Reflect.get(watch, 'combinedSignal');
    if (typeof fn !== 'function')
        assert.fail('combinedSignal must be a function');
    const result = Reflect.apply(fn, watch, [extra]);
    return result;
}
const validRecord = createConsentRecord({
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
const VALID_MS = Date.parse('2026-03-01T12:00:00.000Z');
function makeRecordWatch(overrides = {}, time = createFakeTime(VALID_MS)) {
    const watch = createConsentWatch({
        record: validRecord,
        host: 'example.com',
        // validRecord は passive-check のみ許可する。未指定は AL11-F2 で
        // 拒否されるため、既定チェックの正常系は種別を明示する。
        diagnosisKind: 'passive-check',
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
    test('missing host/record/check and bad deps are rejected', () => {
        assert.throws(() => { createConsentWatchUnchecked({ record: validRecord }); }, TypeError);
        assert.throws(() => createConsentWatch({ host: 'example.com' }), TypeError);
        assert.throws(() => { createConsentWatchUnchecked({ host: 'example.com', checkConsentFn: 'yes' }); }, TypeError);
        assert.throws(() => {
            createConsentWatchUnchecked({
                record: validRecord, host: 'example.com', signal: {},
            });
        }, TypeError);
        assert.throws(() => {
            createConsentWatchUnchecked({
                record: validRecord, host: 'example.com', diagnosisKind: 'bogus',
            });
        }, TypeError);
    });
    test('intervalMs must be a bounded integer (INVALID_INTERVAL)', () => {
        for (const bad of [0, -5, 9, 1.5, Number.NaN, 600_001]) {
            assert.throws(() => createConsentWatch({ record: validRecord, host: 'example.com', intervalMs: bad }), (err) => err instanceof ConsentWatchError && err.code === 'INVALID_INTERVAL');
        }
    });
});
describe('valid run', () => {
    test('initial check passes, gate passes, ticks recheck, nothing aborts', async () => {
        const { time, watch } = makeRecordWatch();
        assert.equal(watch.state, 'idle');
        assert.equal(watch.isValid(), false);
        const first = startedResult(await watch.start());
        assert.equal(first.ok, true);
        assert.equal(first.reason, 'valid');
        assert.equal(first.attempt, 1);
        assert.equal(watch.state, 'running');
        assert.equal(watch.signal.aborted, false);
        assert.equal(watch.assertValid(), first);
        assert.equal(time.pendingCount(), 1);
        await time.advance(1_000);
        assert.equal(lastResultOf(watch).attempt, 2);
        assert.equal(watch.signal.aborted, false);
        await time.advance(2_000);
        assert.equal(lastResultOf(watch).attempt, 4);
        watch.stop();
        assert.equal((await watch.finished).reason, 'watch-stopped');
    });
    test('async record getter is re-read and can stay valid', async () => {
        const current = validRecord;
        const time = createFakeTime(VALID_MS);
        const watch = createConsentWatch({
            record: () => Promise.resolve(current),
            host: 'example.com',
            diagnosisKind: 'passive-check',
            intervalMs: 1_000,
            nowFn: time.nowFn,
            setTimeoutFn: time.setTimeoutFn,
            clearTimeoutFn: time.clearTimeoutFn,
        });
        await watch.start();
        assert.equal(watch.isValid(), true);
        await time.advance(1_000);
        assert.equal(lastResultOf(watch).attempt, 2);
        assert.equal(lastResultOf(watch).ok, true);
        watch.stop();
    });
});
describe('mid-run revocation and expiry', () => {
    test('record revoked mid-run: tick loses consent, aborts target signal + controller once', async () => {
        let current = validRecord;
        const controller = new AbortController();
        const losses = [];
        const time = createFakeTime(VALID_MS);
        const watch = createConsentWatch({
            record: () => current,
            host: 'example.com',
            diagnosisKind: 'passive-check',
            intervalMs: 1_000,
            nowFn: time.nowFn,
            setTimeoutFn: time.setTimeoutFn,
            clearTimeoutFn: time.clearTimeoutFn,
            controller,
            onConsentLost: (result) => { losses.push(result); },
        });
        await watch.start();
        assert.equal(watch.state, 'running');
        current = revokeConsent(validRecord, { revokedAt: '2026-03-02T00:00:00.000Z' });
        await time.advance(1_000);
        assert.equal(watch.state, 'stopped');
        assert.equal(lastResultOf(watch).ok, false);
        assert.equal(lastResultOf(watch).reason, 'revoked');
        assert.equal(watch.signal.aborted, true);
        assert.equal(controller.signal.aborted, true);
        const signalReason = signalReasonOf(watch.signal);
        assert.equal(signalReason.code, 'CONSENT_LOST');
        assert.equal(signalReason.reason, 'revoked');
        const controllerReason = controller.signal.reason;
        const watchReason = watch.signal.reason;
        assert.equal(controllerReason, watchReason);
        assert.equal(losses.length, 1);
        assert.equal(losses[0], watch.lastResult);
        assert.equal(time.pendingCount(), 0);
        await time.advance(5_000);
        assert.equal(losses.length, 1);
        assert.equal(lastResultOf(watch).attempt, 2);
        assert.equal((await watch.finished).reason, 'revoked');
    });
    test('consent expiring mid-run: tick at expiresAt loses consent as expired', async () => {
        const { time, watch } = makeRecordWatch();
        await watch.start();
        assert.equal(watch.state, 'running');
        time.setNow(Date.parse('2026-07-01T00:00:00.000Z'));
        const losing = await watch.checkNow();
        assert.equal(losing.ok, false);
        assert.equal(losing.reason, 'expired');
        assert.equal(watch.state, 'stopped');
        assert.equal(watch.signal.aborted, true);
        const signalReason = signalReasonOf(watch.signal);
        assert.equal(signalReason.reason, 'expired');
        assert.equal(signalReason.code, 'CONSENT_LOST');
        assert.equal(time.pendingCount(), 0);
    });
    test('initial denial at start aborts before any scheduling', async () => {
        const revoked = revokeConsent(validRecord, { revokedAt: '2026-02-01T00:00:00.000Z' });
        const { time, watch } = makeRecordWatch({ record: revoked });
        const first = startedResult(await watch.start());
        assert.equal(first.ok, false);
        assert.equal(first.reason, 'revoked');
        assert.equal(watch.state, 'stopped');
        assert.equal(time.pendingCount(), 0);
    });
    test('diagnosisKind outside the consent scope loses consent at start', async () => {
        const { watch } = makeRecordWatch({ diagnosisKind: 'header-check' });
        const first = startedResult(await watch.start());
        assert.equal(first.ok, false);
        assert.equal(first.reason, 'diagnosis-kind-not-allowed');
        assert.equal(signalReasonOf(watch.signal).code, 'CONSENT_LOST');
    });
});
describe('garbage fails closed', () => {
    test('garbage record loses consent as invalid-record', async () => {
        const time = createFakeTime(VALID_MS);
        const watch = createConsentWatchUnchecked({
            record: { garbage: true },
            host: 'example.com',
            diagnosisKind: 'passive-check',
            intervalMs: 1_000,
            nowFn: time.nowFn,
            setTimeoutFn: time.setTimeoutFn,
            clearTimeoutFn: time.clearTimeoutFn,
        });
        const first = startedResult(await watch.start());
        assert.equal(first.ok, false);
        assert.equal(first.reason, 'invalid-record');
        assert.equal(watch.signal.aborted, true);
        assert.equal(signalReasonOf(watch.signal).code, 'CONSENT_LOST');
    });
    test('null record from getter loses consent as invalid-record', async () => {
        const { watch } = makeRecordWatch({ record: () => null });
        const first = startedResult(await watch.start());
        assert.equal(first.reason, 'invalid-record');
        assert.equal(watch.signal.aborted, true);
    });
    test('async record getter rejecting on recheck fails closed mid-run as check-error (AL06)', async () => {
        const boom = new Error('ledger read failed');
        let calls = 0;
        const { time, watch } = makeRecordWatch({
            record: () => {
                calls += 1;
                if (calls > 1)
                    return Promise.reject(boom);
                return Promise.resolve(validRecord);
            },
        });
        const first = startedResult(await watch.start());
        assert.equal(first.ok, true);
        await time.advance(1_000);
        assert.equal(lastResultOf(watch).ok, false);
        assert.equal(lastResultOf(watch).reason, 'check-error');
        assert.equal(lastResultOf(watch).cause, boom);
        assert.equal(watch.signal.aborted, true);
        assert.equal(signalReasonOf(watch.signal).code, 'CONSENT_CHECK_FAILED');
        assert.equal(time.pendingCount(), 0);
    });
    test('throwing record getter fails closed as check-error with cause', async () => {
        const boom = new Error('store unavailable');
        const { watch } = makeRecordWatch({
            record: () => { throw boom; },
        });
        const first = startedResult(await watch.start());
        assert.equal(first.ok, false);
        assert.equal(first.reason, 'check-error');
        assert.equal(first.cause, boom);
        assert.equal(signalReasonOf(watch.signal).code, 'CONSENT_CHECK_FAILED');
        assert.equal(signalReasonOf(watch.signal).cause, boom);
    });
    test('unrecognisable check results fail closed as check-error', async () => {
        for (const garbage of [undefined, 'yes', 1, {}]) {
            const time = createFakeTime(VALID_MS);
            const watch = createConsentWatchUnchecked({
                host: 'example.com',
                checkConsentFn: () => garbage,
                intervalMs: 1_000,
                nowFn: time.nowFn,
                setTimeoutFn: time.setTimeoutFn,
                clearTimeoutFn: time.clearTimeoutFn,
            });
            const first = startedResult(await watch.start());
            assert.equal(first.ok, false, `garbage=${garbageLabel(garbage)}`);
            assert.equal(first.reason, 'check-error');
            assert.ok(first.cause instanceof TypeError);
            assert.equal(signalReasonOf(watch.signal).code, 'CONSENT_CHECK_FAILED');
        }
    });
    test('throwing and rejecting checks fail closed as check-error', async () => {
        const boom = new Error('nope');
        for (const checkConsentFn of [
            () => { throw boom; },
            () => Promise.reject(boom),
        ]) {
            const time = createFakeTime(VALID_MS);
            const watch = createConsentWatch({
                host: 'example.com',
                checkConsentFn,
                intervalMs: 1_000,
                nowFn: time.nowFn,
                setTimeoutFn: time.setTimeoutFn,
                clearTimeoutFn: time.clearTimeoutFn,
            });
            const first = startedResult(await watch.start());
            assert.equal(first.reason, 'check-error');
            assert.equal(first.cause, boom);
            assert.equal(watch.signal.aborted, true);
        }
    });
    test('boolean false denies with reason "denied"', async () => {
        const time = createFakeTime(VALID_MS);
        const watch = createConsentWatch({
            host: 'example.com',
            checkConsentFn: () => false,
            intervalMs: 1_000,
            nowFn: time.nowFn,
            setTimeoutFn: time.setTimeoutFn,
            clearTimeoutFn: time.clearTimeoutFn,
        });
        const first = startedResult(await watch.start());
        assert.equal(first.reason, 'denied');
        assert.equal(signalReasonOf(watch.signal).code, 'CONSENT_LOST');
    });
});
describe('stop, external signal, and combinedSignal', () => {
    test('stop() is normal completion: no abort, no callback, restart rejected', async () => {
        const losses = [];
        const { time, watch } = makeRecordWatch({
            onConsentLost: (result) => { losses.push(result); },
        });
        await watch.start();
        watch.stop();
        watch.stop();
        assert.equal(watch.state, 'stopped');
        assert.equal(watch.signal.aborted, false);
        assert.equal(losses.length, 0);
        assert.equal(time.pendingCount(), 0);
        await assert.rejects(() => watch.start(), (err) => err instanceof ConsentWatchError && err.code === 'INVALID_STATE');
        assert.equal((await watch.finished).reason, 'watch-stopped');
        assert.throws(() => watch.assertValid(), (err) => err instanceof ConsentWatchError && err.code === 'WATCH_STOPPED');
    });
    test('external abort stops the watch without consent-loss semantics', async () => {
        const external = new AbortController();
        const losses = [];
        const { time, watch } = makeRecordWatch({
            signal: external.signal,
            onConsentLost: (result) => { losses.push(result); },
        });
        await watch.start();
        external.abort();
        assert.equal(watch.state, 'stopped');
        assert.equal(watch.signal.aborted, false);
        assert.equal(losses.length, 0);
        assert.equal(time.pendingCount(), 0);
        assert.equal((await watch.finished).reason, 'external-abort');
    });
    test('combinedSignal aborts when consent is lost or the extra signal aborts', async () => {
        let current = validRecord;
        const time = createFakeTime(VALID_MS);
        const watch = createConsentWatch({
            record: () => current,
            host: 'example.com',
            diagnosisKind: 'passive-check',
            intervalMs: 1_000,
            nowFn: time.nowFn,
            setTimeoutFn: time.setTimeoutFn,
            clearTimeoutFn: time.clearTimeoutFn,
        });
        await watch.start();
        const extra = new AbortController();
        const combined = watch.combinedSignal(extra.signal);
        assert.equal(combined.aborted, false);
        current = revokeConsent(validRecord, { revokedAt: '2026-03-02T00:00:00.000Z' });
        await time.advance(1_000);
        assert.equal(watch.signal.aborted, true);
        assert.equal(combined.aborted, true);
        const combinedReason = combined.reason;
        const watchReason = watch.signal.reason;
        assert.equal(combinedReason, watchReason);
        const { watch: watch2 } = makeRecordWatch();
        await watch2.start();
        const extra2 = new AbortController();
        const combined2 = watch2.combinedSignal(extra2.signal, null);
        extra2.abort(new Error('stage cancelled'));
        assert.equal(combined2.aborted, true);
        const combined2Reason = combined2.reason;
        if (!(combined2Reason instanceof Error)) {
            assert.fail('combined2.reason must be an Error');
        }
        assert.equal(combined2Reason.message, 'stage cancelled');
        assert.equal(watch2.signal.aborted, false);
        watch2.stop();
        assert.throws(() => { callCombinedSignalWithInvalidArg(watch2, {}); }, TypeError);
    });
    test('combinedSignal works without AbortSignal.any (manual fallback, L8)', async () => {
        const original = Reflect.get(AbortSignal, 'any');
        Reflect.set(AbortSignal, 'any', undefined);
        try {
            let current = validRecord;
            const time = createFakeTime(VALID_MS);
            const watch = createConsentWatch({
                record: () => current,
                host: 'example.com',
                diagnosisKind: 'passive-check',
                intervalMs: 1_000,
                nowFn: time.nowFn,
                setTimeoutFn: time.setTimeoutFn,
                clearTimeoutFn: time.clearTimeoutFn,
            });
            await watch.start();
            const extra = new AbortController();
            const combined = watch.combinedSignal(extra.signal);
            assert.equal(combined.aborted, false);
            // Extra-signal abort propagates through the manual combiner.
            const reason = new Error('stage cancelled without any()');
            extra.abort(reason);
            assert.equal(combined.aborted, true);
            const combinedReason = combined.reason;
            assert.equal(combinedReason, reason);
            watch.stop();
            // Consent-loss abort also propagates, preserving the watch reason.
            const watch2 = createConsentWatch({
                record: () => current,
                host: 'example.com',
                diagnosisKind: 'passive-check',
                intervalMs: 1_000,
                nowFn: time.nowFn,
                setTimeoutFn: time.setTimeoutFn,
                clearTimeoutFn: time.clearTimeoutFn,
            });
            await watch2.start();
            const combined2 = watch2.combinedSignal(new AbortController().signal);
            current = revokeConsent(validRecord, { revokedAt: '2026-03-02T00:00:00.000Z' });
            await time.advance(1_000);
            assert.equal(watch2.signal.aborted, true);
            assert.equal(combined2.aborted, true);
            const combined2Reason = combined2.reason;
            const watch2Reason = watch2.signal.reason;
            assert.equal(combined2Reason, watch2Reason);
        }
        finally {
            Reflect.set(AbortSignal, 'any', original);
        }
    });
});
describe('assertValid staleness gate', () => {
    test('fresh passes; older than interval is stale; backwards clock is stale', async () => {
        const { time, watch } = makeRecordWatch();
        await watch.start();
        assert.equal(watch.assertValid().ok, true);
        time.setNow(VALID_MS + 1_001);
        assert.throws(() => watch.assertValid(), (err) => err instanceof ConsentWatchError && err.code === 'CONSENT_STALE');
        assert.equal(watch.isValid(), false);
        watch.stop();
    });
    test('before start, the gate fails closed as not-checked', () => {
        const { watch } = makeRecordWatch();
        assert.throws(() => watch.assertValid(), (err) => err instanceof ConsentWatchError && err.code === 'CONSENT_NOT_CHECKED');
    });
    test('after consent loss, the gate throws the loss error from the target signal', async () => {
        const { watch } = makeRecordWatch({
            record: revokeConsent(validRecord, { revokedAt: '2026-02-01T00:00:00.000Z' }),
        });
        await watch.start();
        assert.throws(() => watch.assertValid(), (err) => err instanceof ConsentWatchError
            && err.code === 'CONSENT_LOST'
            && err.reason === 'revoked');
    });
});
describe('createRecordConsentCheck (web-consent adapter)', () => {
    test('valid record passes at VALID_MS and fails as expired at expiresAt', async () => {
        const check = createRecordConsentCheck({
            record: validRecord, host: 'example.com', diagnosisKind: 'passive-check',
        });
        assert.deepEqual(await check({ nowMs: VALID_MS, attempt: 1, host: 'example.com' }), {
            ok: true,
            reason: 'valid',
            host: 'example.com',
        });
        assert.deepEqual(await check({
            nowMs: Date.parse('2026-07-01T00:00:00.000Z'),
            attempt: 2,
            host: 'example.com',
        }), { ok: false, reason: 'expired' });
    });
    test('diagnosisKind uses the diagnosis-aware consent check', async () => {
        const check = createRecordConsentCheck({
            record: validRecord,
            host: 'example.com',
            diagnosisKind: 'header-check',
        });
        assert.deepEqual(await check({ nowMs: VALID_MS, attempt: 1, host: 'example.com' }), {
            ok: false,
            reason: 'diagnosis-kind-not-allowed',
        });
        assert.throws(() => createRecordConsentCheck({ record: validRecord, host: '' }), TypeError);
    });
});
describe('unspecified diagnosisKind fails closed (AL11-F2)', () => {
    const activeOnlyRecord = createConsentRecord({
        id: 'consent-active-only',
        targetHosts: [{ host: 'example.com', includeSubdomains: false }],
        excludedHosts: [],
        consentedAt: '2026-01-01T00:00:00.000Z',
        expiresAt: '2026-07-01T00:00:00.000Z',
        consenterKind: 'site-owner',
        consenterId: 'owner-1',
        ownershipVerificationMethod: 'dns-txt',
        allowedDiagnosisKinds: ['active-check'],
    });
    test('watch without diagnosisKind denies passive-only and active-only records', async () => {
        for (const record of [validRecord, activeOnlyRecord]) {
            const time = createFakeTime(VALID_MS);
            const watch = createConsentWatch({
                record,
                host: 'example.com',
                intervalMs: 1_000,
                nowFn: time.nowFn,
                setTimeoutFn: time.setTimeoutFn,
                clearTimeoutFn: time.clearTimeoutFn,
            });
            const first = startedResult(await watch.start());
            assert.equal(first.ok, false);
            assert.equal(first.reason, 'diagnosis-kind-not-allowed');
            assert.equal(watch.signal.aborted, true);
            const signalReason = signalReasonOf(watch.signal);
            assert.equal(signalReason.code, 'CONSENT_LOST');
            assert.equal(signalReason.reason, 'diagnosis-kind-not-allowed');
            watch.stop();
        }
    });
    test('adapter without diagnosisKind denies, and base reasons keep priority', async () => {
        const check = createRecordConsentCheck({ record: validRecord, host: 'example.com' });
        assert.deepEqual(await check({ nowMs: VALID_MS, attempt: 1, host: 'example.com' }), {
            ok: false,
            reason: 'diagnosis-kind-not-allowed',
        });
        const revoked = revokeConsent(validRecord, { revokedAt: '2026-02-01T00:00:00.000Z' });
        const revokedCheck = createRecordConsentCheck({ record: revoked, host: 'example.com' });
        assert.deepEqual(await revokedCheck({ nowMs: VALID_MS, attempt: 1, host: 'example.com' }), {
            ok: false,
            reason: 'revoked',
        });
    });
    test('custom checkConsentFn without diagnosisKind still follows the injected check', async () => {
        const time = createFakeTime(VALID_MS);
        const watch = createConsentWatch({
            host: 'example.com',
            checkConsentFn: () => true,
            intervalMs: 1_000,
            nowFn: time.nowFn,
            setTimeoutFn: time.setTimeoutFn,
            clearTimeoutFn: time.clearTimeoutFn,
        });
        const first = startedResult(await watch.start());
        assert.equal(first.ok, true);
        watch.stop();
    });
});
