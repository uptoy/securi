import { test } from 'node:test';
import assert from 'node:assert/strict';
import { getEventListeners } from 'node:events';
import { combineSignals, isAbortError, throwIfAborted, withTimeoutSignal } from '../src/web-abort.mjs';
function waitAbort(signal) {
    if (signal.aborted)
        return Promise.resolve();
    return new Promise((resolve) => {
        // AbortSignal.timeout の内部タイマーは unref のため、参照付きの保険タイマーでイベントループを保つ。
        // これがないと Node 22 では中断前にループが空になり、テストが cancelled 扱いになる。
        const keepAlive = setTimeout(resolve, 5000);
        signal.addEventListener('abort', () => { clearTimeout(keepAlive); resolve(); }, { once: true });
    });
}
function sleep(ms) {
    return new Promise((resolve) => setTimeout(resolve, ms));
}
function nameOf(value) {
    if ((typeof value !== 'object' || value === null) && typeof value !== 'function')
        return undefined;
    return 'name' in value ? value.name : undefined;
}
function reasonOf(signal) {
    const reason = signal.reason;
    return reason;
}
function asAbortSignal(value) {
    if (!(value instanceof AbortSignal)) {
        assert.fail('combined value must be an AbortSignal');
    }
    return value;
}
/**
 * 型に合わない引数で呼ぶための境界。実行時の検証 (TypeError 等) を固定する
 * テスト専用で、不正な値の組み立てだけを unknown に閉じ込める。
 */
function combineSignalsUnchecked(...args) {
    return Reflect.apply(combineSignals, undefined, args);
}
function withTimeoutSignalUnchecked(...args) {
    return Reflect.apply(withTimeoutSignal, undefined, args);
}
// AbortSignal と同じ受け口を持つフェイク。実物の AbortSignal ではないため
// combineSignals へは combineSignalsUnchecked 経由で渡す (手動合成の経路)。
class FakeSignal {
    aborted = false;
    reason = undefined;
    listeners = new Set();
    addCalls = 0;
    onAdd = undefined;
    selfAbortReasonOnAdd = undefined;
    addEventListener(type, handler) {
        if (type !== 'abort')
            return;
        this.addCalls += 1;
        if (this.selfAbortReasonOnAdd !== undefined) {
            this.aborted = true;
            this.reason = this.selfAbortReasonOnAdd;
            for (const existing of [...this.listeners])
                existing();
            this.listeners.add(handler);
            return;
        }
        this.listeners.add(handler);
        if (this.onAdd !== undefined)
            this.onAdd();
    }
    removeEventListener(type, handler) {
        if (type === 'abort')
            this.listeners.delete(handler);
    }
    abort(reason) {
        this.aborted = true;
        this.reason = reason;
        for (const handler of [...this.listeners])
            handler();
    }
}
// ---- throwIfAborted ----
test('throwIfAborted: 信号が無い・中断されていない場合は投げない', () => {
    assert.doesNotThrow(() => { throwIfAborted(undefined); });
    assert.doesNotThrow(() => { throwIfAborted(null); });
    const controller = new AbortController();
    assert.doesNotThrow(() => { throwIfAborted(controller.signal); });
});
test('throwIfAborted: 中断された信号は理由をそのまま投げる', () => {
    const plain = new AbortController();
    plain.abort();
    assert.throws(() => { throwIfAborted(plain.signal); }, (error) => {
        assert.equal(nameOf(error), 'AbortError');
        assert.equal(isAbortError(error), true);
        return true;
    });
    const reason = new Error('外部からの中断');
    const custom = new AbortController();
    custom.abort(reason);
    assert.throws(() => { throwIfAborted(custom.signal); }, (error) => error === reason);
});
test('throwIfAborted: タイムアウト信号は TimeoutError を投げ、中断とは区別できる', { timeout: 10000 }, async () => {
    const signal = AbortSignal.timeout(20);
    await waitAbort(signal);
    assert.throws(() => { throwIfAborted(signal); }, (error) => {
        assert.equal(nameOf(error), 'TimeoutError');
        assert.equal(isAbortError(error), false);
        return true;
    });
});
// ---- isAbortError ----
test('isAbortError: AbortError だけを true にし、TimeoutError や通常のエラーは false にする', () => {
    assert.equal(isAbortError(new DOMException('aborted', 'AbortError')), true);
    const named = new Error('aborted');
    named.name = 'AbortError';
    assert.equal(isAbortError(named), true);
    const controller = new AbortController();
    controller.abort();
    assert.equal(isAbortError(reasonOf(controller.signal)), true);
    assert.equal(isAbortError(new DOMException('timed out', 'TimeoutError')), false);
    assert.equal(isAbortError(new TypeError('bad')), false);
    assert.equal(isAbortError(new Error('AbortError')), false);
    assert.equal(isAbortError(null), false);
    assert.equal(isAbortError(undefined), false);
    assert.equal(isAbortError('AbortError'), false);
    assert.equal(isAbortError({}), false);
});
// ---- combineSignals ----
test('combineSignals: 空配列では中断しない信号を返す', () => {
    const combined = combineSignals([]);
    assert.ok(combined instanceof AbortSignal);
    assert.equal(combined.aborted, false);
});
test('combineSignals: 既に中断している要素があれば理由を保持して即座に中断する', () => {
    const reason = new Error('先に中断済み');
    const aborted = new AbortController();
    aborted.abort(reason);
    const combined = combineSignals([new AbortController().signal, aborted.signal]);
    assert.equal(combined.aborted, true);
    assert.equal(reasonOf(combined), reason);
});
test('combineSignals: いずれか1つが中断すると合成信号もその理由で中断する', () => {
    const a = new AbortController();
    const b = new AbortController();
    const combined = combineSignals([a.signal, b.signal]);
    assert.equal(combined.aborted, false);
    const reason = new Error('b からの中断');
    b.abort(reason);
    assert.equal(combined.aborted, true);
    assert.equal(reasonOf(combined), reason);
    assert.equal(a.signal.aborted, false);
    assert.throws(() => { throwIfAborted(combined); }, (error) => error === reason);
});
test('combineSignals: null と undefined の要素は信号なしとして無視する', () => {
    const controller = new AbortController();
    const combined = combineSignals([null, undefined, controller.signal]);
    assert.equal(combined.aborted, false);
    controller.abort();
    assert.equal(combined.aborted, true);
    assert.equal(isAbortError(reasonOf(combined)), true);
});
test('combineSignals: AbortSignal.timeout の要素は TimeoutError の理由で波及する', { timeout: 10000 }, async () => {
    const combined = combineSignals([AbortSignal.timeout(20), new AbortController().signal]);
    await waitAbort(combined);
    assert.equal(nameOf(reasonOf(combined)), 'TimeoutError');
    assert.equal(isAbortError(reasonOf(combined)), false);
});
test('combineSignals: 配列以外・不正な要素は TypeError にする', () => {
    assert.throws(() => { combineSignalsUnchecked(); }, TypeError);
    assert.throws(() => { combineSignalsUnchecked('signal'); }, TypeError);
    assert.throws(() => { combineSignalsUnchecked([{}]); }, TypeError);
    assert.throws(() => { combineSignalsUnchecked([{ aborted: false }]); }, TypeError);
});
test('combineSignals: AbortSignal.any が無い環境でも手動合成で理由を保持する', () => {
    const original = Reflect.get(AbortSignal, 'any');
    Reflect.set(AbortSignal, 'any', undefined);
    try {
        const a = new AbortController();
        const b = new AbortController();
        const combined = combineSignals([a.signal, b.signal]);
        assert.equal(combined.aborted, false);
        const reason = new Error('手動合成での中断');
        b.abort(reason);
        assert.equal(combined.aborted, true);
        assert.equal(reasonOf(combined), reason);
        assert.equal(a.signal.aborted, false);
        const preAborted = new AbortController();
        preAborted.abort(reason);
        const combined2 = combineSignals([a.signal, preAborted.signal]);
        assert.equal(combined2.aborted, true);
        assert.equal(reasonOf(combined2), reason);
        assert.equal(combineSignals([]).aborted, false);
        assert.equal(combineSignals([null, a.signal]).aborted, false);
    }
    finally {
        Reflect.set(AbortSignal, 'any', original);
    }
});
test('combineSignals: 信号様フェイクは AbortSignal.any のブランド検査に落ちても手動合成で扱える (L8)', () => {
    const fake = new FakeSignal();
    const combined = asAbortSignal(combineSignalsUnchecked([fake]));
    assert.equal(combined.aborted, false);
    const reason = new Error('フェイクからの中断');
    fake.abort(reason);
    assert.equal(combined.aborted, true);
    assert.equal(reasonOf(combined), reason);
    const preAborted = new FakeSignal();
    preAborted.abort(reason);
    const combined2 = asAbortSignal(combineSignalsUnchecked([preAborted]));
    assert.equal(combined2.aborted, true);
    assert.equal(reasonOf(combined2), reason);
});
test('combineSignals: 手動合成では合成が中断すると全ソースのリスナーが外れる (AH3)', () => {
    const original = Reflect.get(AbortSignal, 'any');
    Reflect.set(AbortSignal, 'any', undefined);
    try {
        const a = new AbortController();
        const b = new AbortController();
        const combined = combineSignals([a.signal, b.signal]);
        // 中断するまではリスナーが保持されるのが手動合成の契約。
        assert.equal(getEventListeners(a.signal, 'abort').length, 1);
        assert.equal(getEventListeners(b.signal, 'abort').length, 1);
        const reason = new Error('手動合成での中断');
        b.abort(reason);
        assert.equal(combined.aborted, true);
        assert.equal(reasonOf(combined), reason);
        assert.equal(getEventListeners(a.signal, 'abort').length, 0);
        assert.equal(getEventListeners(b.signal, 'abort').length, 0);
        // 既中断の要素がある合成では、他の信号にリスナーを付けない。
        const c = new AbortController();
        const preAborted = new AbortController();
        preAborted.abort(reason);
        const combined2 = combineSignals([c.signal, preAborted.signal]);
        assert.equal(combined2.aborted, true);
        assert.equal(reasonOf(combined2), reason);
        assert.equal(getEventListeners(c.signal, 'abort').length, 0);
    }
    finally {
        Reflect.set(AbortSignal, 'any', original);
    }
});
test('combineSignals: 手動合成では登録途中に中断しても残りの信号にリスナーを付けない (AH3)', () => {
    const reason = new Error('登録途中の中断');
    const first = new FakeSignal();
    const second = new FakeSignal();
    second.onAdd = () => { first.abort(reason); };
    const third = new FakeSignal();
    const combined = asAbortSignal(combineSignalsUnchecked([first, second, third]));
    assert.equal(combined.aborted, true);
    assert.equal(reasonOf(combined), reason);
    assert.equal(first.listeners.size, 0);
    assert.equal(second.listeners.size, 0);
    assert.equal(third.listeners.size, 0);
    // 信号様フェイク同士でも、どれか1つが中断すれば他のリスナーが外れる。
    const fakeA = new FakeSignal();
    const fakeB = new FakeSignal();
    const combined2 = asAbortSignal(combineSignalsUnchecked([fakeA, fakeB]));
    assert.equal(fakeA.listeners.size, 1);
    assert.equal(fakeB.listeners.size, 1);
    fakeB.abort(reason);
    assert.equal(combined2.aborted, true);
    assert.equal(reasonOf(combined2), reason);
    assert.equal(fakeA.listeners.size, 0);
    assert.equal(fakeB.listeners.size, 0);
});
test('combineSignals: 手動合成では登録中に自身が中断した信号も登録後に再確認して確定する (AK98)', () => {
    const original = Reflect.get(AbortSignal, 'any');
    Reflect.set(AbortSignal, 'any', undefined);
    try {
        // selfAbortReasonOnAdd を渡したフェイクは、addEventListener の中で
        // ハンドラを保存する前に自身を中断する。保存済みリスナーへの通知では
        // 新規ハンドラに届かず、そのままでは合成が確定しない。
        const reason = new Error('登録中に自己中断');
        const normal = new FakeSignal();
        const selfAborting = new FakeSignal();
        selfAborting.selfAbortReasonOnAdd = reason;
        const third = new FakeSignal();
        const combined = asAbortSignal(combineSignalsUnchecked([normal, selfAborting, third]));
        assert.equal(combined.aborted, true);
        assert.equal(reasonOf(combined), reason);
        assert.equal(normal.listeners.size, 0);
        assert.equal(selfAborting.listeners.size, 0);
        assert.equal(third.listeners.size, 0);
        assert.equal(third.addCalls, 0);
        const solo = new FakeSignal();
        solo.selfAbortReasonOnAdd = reason;
        const combined2 = asAbortSignal(combineSignalsUnchecked([solo]));
        assert.equal(combined2.aborted, true);
        assert.equal(reasonOf(combined2), reason);
        assert.equal(solo.listeners.size, 0);
    }
    finally {
        Reflect.set(AbortSignal, 'any', original);
    }
});
// ---- withTimeoutSignal ----
test('withTimeoutSignal: タイムアウトが先に来れば TimeoutError で中断し timedOut() は true', { timeout: 10000 }, async () => {
    const handle = withTimeoutSignal(undefined, 30);
    assert.equal(handle.signal.aborted, false);
    assert.equal(handle.timedOut(), false);
    await waitAbort(handle.signal);
    assert.equal(handle.signal.aborted, true);
    assert.equal(handle.timedOut(), true);
    assert.equal(nameOf(reasonOf(handle.signal)), 'TimeoutError');
    assert.equal(isAbortError(reasonOf(handle.signal)), false);
    handle.clear();
    assert.equal(handle.timedOut(), true);
});
test('withTimeoutSignal: 外部中断が先に来ればその理由を保持し timedOut() は false', () => {
    const controller = new AbortController();
    const reason = new Error('管理者による中断');
    const handle = withTimeoutSignal(controller.signal, 60000);
    controller.abort(reason);
    assert.equal(handle.signal.aborted, true);
    assert.equal(reasonOf(handle.signal), reason);
    assert.equal(handle.timedOut(), false);
    handle.clear();
    // 理由を渡さない外部中断は AbortError になり、timedOut() と合わせて区別できる。
    const plain = new AbortController();
    const plainCombined = withTimeoutSignal(plain.signal, 60000);
    plain.abort();
    assert.equal(nameOf(reasonOf(plainCombined.signal)), 'AbortError');
    assert.equal(isAbortError(reasonOf(plainCombined.signal)), true);
    assert.equal(plainCombined.timedOut(), false);
    plainCombined.clear();
});
test('withTimeoutSignal: 既に中断された外部信号は理由を保持して即座に中断し、タイムアウトにはしない', () => {
    const controller = new AbortController();
    const reason = new Error('投入前に中断済み');
    controller.abort(reason);
    const handle = withTimeoutSignal(controller.signal, 60000);
    assert.equal(handle.signal.aborted, true);
    assert.equal(reasonOf(handle.signal), reason);
    assert.equal(handle.timedOut(), false);
    handle.clear();
});
test('withTimeoutSignal: clear() すればタイムアウトも外部中断も波及せず、冪等に呼べる', { timeout: 10000 }, async () => {
    const controller = new AbortController();
    const handle = withTimeoutSignal(controller.signal, 30);
    assert.equal(getEventListeners(controller.signal, 'abort').length, 1);
    handle.clear();
    handle.clear();
    assert.equal(getEventListeners(controller.signal, 'abort').length, 0);
    controller.abort(new Error('clear の後の外部中断'));
    await sleep(80);
    assert.equal(handle.signal.aborted, false);
    assert.equal(handle.timedOut(), false);
});
test('withTimeoutSignal: ms が 0 でも非同期にタイムアウトし、Infinity ではタイムアウトしない', { timeout: 10000 }, async () => {
    const zero = withTimeoutSignal(undefined, 0);
    assert.equal(zero.signal.aborted, false);
    await waitAbort(zero.signal);
    assert.equal(zero.timedOut(), true);
    zero.clear();
    const controller = new AbortController();
    const reason = new Error('Infinity でも外部中断は効く');
    const never = withTimeoutSignal(controller.signal, Infinity);
    await sleep(50);
    assert.equal(never.signal.aborted, false);
    assert.equal(never.timedOut(), false);
    controller.abort(reason);
    assert.equal(never.signal.aborted, true);
    assert.equal(reasonOf(never.signal), reason);
    assert.equal(never.timedOut(), false);
    never.clear();
});
test('withTimeoutSignal: 不正な ms と不正な信号は TypeError にする', () => {
    const badMsValues = [-1, Number.NaN, '100', undefined];
    for (const ms of badMsValues) {
        assert.throws(() => { withTimeoutSignalUnchecked(undefined, ms); }, TypeError);
    }
    assert.throws(() => { withTimeoutSignalUnchecked({}, 100); }, TypeError);
    assert.throws(() => { withTimeoutSignalUnchecked('signal', 100); }, TypeError);
});
test('withTimeoutSignal と combineSignals の合成でも、タイムアウトと外部中断を区別できる', { timeout: 10000 }, async () => {
    const timed = withTimeoutSignal(undefined, 30);
    const combined = combineSignals([timed.signal, new AbortController().signal]);
    await waitAbort(combined);
    assert.equal(timed.timedOut(), true);
    assert.equal(nameOf(reasonOf(combined)), 'TimeoutError');
    timed.clear();
    const controller = new AbortController();
    const reason = new Error('合成越しの外部中断');
    const externallyAborted = withTimeoutSignal(controller.signal, 60000);
    const combined2 = combineSignals([externallyAborted.signal]);
    controller.abort(reason);
    assert.equal(combined2.aborted, true);
    assert.equal(reasonOf(combined2), reason);
    assert.equal(externallyAborted.timedOut(), false);
    externallyAborted.clear();
});
