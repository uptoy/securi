import { test } from 'node:test';
import assert from 'node:assert/strict';
import { getEventListeners } from 'node:events';
import { combineSignals, isAbortError, throwIfAborted, withTimeoutSignal } from '../src/web-abort.mjs';

function waitAbort(signal) {
  if (signal.aborted) return Promise.resolve();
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

// ---- throwIfAborted ----

test('throwIfAborted: 信号が無い・中断されていない場合は投げない', () => {
  assert.doesNotThrow(() => throwIfAborted(undefined));
  assert.doesNotThrow(() => throwIfAborted(null));
  const controller = new AbortController();
  assert.doesNotThrow(() => throwIfAborted(controller.signal));
});

test('throwIfAborted: 中断された信号は理由をそのまま投げる', () => {
  const plain = new AbortController();
  plain.abort();
  assert.throws(() => throwIfAborted(plain.signal), (error) => {
    assert.equal(error.name, 'AbortError');
    assert.equal(isAbortError(error), true);
    return true;
  });

  const reason = new Error('外部からの中断');
  const custom = new AbortController();
  custom.abort(reason);
  assert.throws(() => throwIfAborted(custom.signal), (error) => error === reason);
});

test('throwIfAborted: タイムアウト信号は TimeoutError を投げ、中断とは区別できる', { timeout: 10000 }, async () => {
  const signal = AbortSignal.timeout(20);
  await waitAbort(signal);
  assert.throws(() => throwIfAborted(signal), (error) => {
    assert.equal(error.name, 'TimeoutError');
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
  assert.equal(isAbortError(controller.signal.reason), true);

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
  assert.equal(combined.reason, reason);
});

test('combineSignals: いずれか1つが中断すると合成信号もその理由で中断する', () => {
  const a = new AbortController();
  const b = new AbortController();
  const combined = combineSignals([a.signal, b.signal]);
  assert.equal(combined.aborted, false);
  const reason = new Error('b からの中断');
  b.abort(reason);
  assert.equal(combined.aborted, true);
  assert.equal(combined.reason, reason);
  assert.equal(a.signal.aborted, false);
  assert.throws(() => throwIfAborted(combined), (error) => error === reason);
});

test('combineSignals: null と undefined の要素は信号なしとして無視する', () => {
  const controller = new AbortController();
  const combined = combineSignals([null, undefined, controller.signal]);
  assert.equal(combined.aborted, false);
  controller.abort();
  assert.equal(combined.aborted, true);
  assert.equal(isAbortError(combined.reason), true);
});

test('combineSignals: AbortSignal.timeout の要素は TimeoutError の理由で波及する', { timeout: 10000 }, async () => {
  const combined = combineSignals([AbortSignal.timeout(20), new AbortController().signal]);
  await waitAbort(combined);
  assert.equal(combined.reason.name, 'TimeoutError');
  assert.equal(isAbortError(combined.reason), false);
});

test('combineSignals: 配列以外・不正な要素は TypeError にする', () => {
  assert.throws(() => combineSignals(), TypeError);
  assert.throws(() => combineSignals('signal'), TypeError);
  assert.throws(() => combineSignals([{}]), TypeError);
  assert.throws(() => combineSignals([{ aborted: false }]), TypeError);
});

test('combineSignals: AbortSignal.any が無い環境でも手動合成で理由を保持する', () => {
  const original = AbortSignal.any;
  AbortSignal.any = undefined;
  try {
    const a = new AbortController();
    const b = new AbortController();
    const combined = combineSignals([a.signal, b.signal]);
    assert.equal(combined.aborted, false);
    const reason = new Error('手動合成での中断');
    b.abort(reason);
    assert.equal(combined.aborted, true);
    assert.equal(combined.reason, reason);
    assert.equal(a.signal.aborted, false);

    const preAborted = new AbortController();
    preAborted.abort(reason);
    const combined2 = combineSignals([a.signal, preAborted.signal]);
    assert.equal(combined2.aborted, true);
    assert.equal(combined2.reason, reason);

    assert.equal(combineSignals([]).aborted, false);
    assert.equal(combineSignals([null, a.signal]).aborted, false);
  } finally {
    AbortSignal.any = original;
  }
});

test('combineSignals: 信号様フェイクは AbortSignal.any のブランド検査に落ちても手動合成で扱える (L8)', () => {
  function fakeSignal() {
    const listeners = new Set();
    return {
      aborted: false,
      reason: undefined,
      addEventListener(type, handler) {
        if (type === 'abort')
          listeners.add(handler);
      },
      removeEventListener(type, handler) {
        listeners.delete(handler);
      },
      abort(reason) {
        this.aborted = true;
        this.reason = reason;
        for (const handler of [...listeners])
          handler();
      },
    };
  }

  const fake = fakeSignal();
  const combined = combineSignals([fake]);
  assert.equal(combined.aborted, false);
  const reason = new Error('フェイクからの中断');
  fake.abort(reason);
  assert.equal(combined.aborted, true);
  assert.equal(combined.reason, reason);

  const preAborted = fakeSignal();
  preAborted.abort(reason);
  const combined2 = combineSignals([preAborted]);
  assert.equal(combined2.aborted, true);
  assert.equal(combined2.reason, reason);
});

test('combineSignals: 手動合成では合成が中断すると全ソースのリスナーが外れる (AH3)', () => {
  const original = AbortSignal.any;
  AbortSignal.any = undefined;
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
    assert.equal(combined.reason, reason);
    assert.equal(getEventListeners(a.signal, 'abort').length, 0);
    assert.equal(getEventListeners(b.signal, 'abort').length, 0);

    // 既中断の要素がある合成では、他の信号にリスナーを付けない。
    const c = new AbortController();
    const preAborted = new AbortController();
    preAborted.abort(reason);
    const combined2 = combineSignals([c.signal, preAborted.signal]);
    assert.equal(combined2.aborted, true);
    assert.equal(combined2.reason, reason);
    assert.equal(getEventListeners(c.signal, 'abort').length, 0);
  } finally {
    AbortSignal.any = original;
  }
});

test('combineSignals: 手動合成では登録途中に中断しても残りの信号にリスナーを付けない (AH3)', () => {
  function fakeSignal(onAdd) {
    const listeners = new Set();
    return {
      aborted: false,
      reason: undefined,
      listeners,
      addEventListener(type, handler) {
        if (type !== 'abort') return;
        listeners.add(handler);
        if (onAdd) onAdd();
      },
      removeEventListener(type, handler) {
        listeners.delete(handler);
      },
      abort(reason) {
        this.aborted = true;
        this.reason = reason;
        for (const handler of [...listeners]) handler();
      },
    };
  }

  const reason = new Error('登録途中の中断');
  const first = fakeSignal();
  const second = fakeSignal(() => first.abort(reason));
  const third = fakeSignal();
  const combined = combineSignals([first, second, third]);
  assert.equal(combined.aborted, true);
  assert.equal(combined.reason, reason);
  assert.equal(first.listeners.size, 0);
  assert.equal(second.listeners.size, 0);
  assert.equal(third.listeners.size, 0);

  // 信号様フェイク同士でも、どれか1つが中断すれば他のリスナーが外れる。
  const fakeA = fakeSignal();
  const fakeB = fakeSignal();
  const combined2 = combineSignals([fakeA, fakeB]);
  assert.equal(fakeA.listeners.size, 1);
  assert.equal(fakeB.listeners.size, 1);
  fakeB.abort(reason);
  assert.equal(combined2.aborted, true);
  assert.equal(combined2.reason, reason);
  assert.equal(fakeA.listeners.size, 0);
  assert.equal(fakeB.listeners.size, 0);
});

test('combineSignals: 手動合成では登録中に自身が中断した信号も登録後に再確認して確定する (AK98)', () => {
  const original = AbortSignal.any;
  AbortSignal.any = undefined;
  try {
    // selfAbortReasonOnAdd を渡したフェイクは、addEventListener の中で
    // ハンドラを保存する前に自身を中断する。保存済みリスナーへの通知では
    // 新規ハンドラに届かず、そのままでは合成が確定しない。
    function fakeSignal(selfAbortReasonOnAdd) {
      const listeners = new Set();
      return {
        aborted: false,
        reason: undefined,
        listeners,
        addCalls: 0,
        addEventListener(type, handler) {
          if (type !== 'abort') return;
          this.addCalls += 1;
          if (selfAbortReasonOnAdd !== undefined) {
            this.aborted = true;
            this.reason = selfAbortReasonOnAdd;
            for (const handler of [...listeners]) handler();
          }
          listeners.add(handler);
        },
        removeEventListener(type, handler) {
          listeners.delete(handler);
        },
        abort(reason) {
          this.aborted = true;
          this.reason = reason;
          for (const handler of [...listeners]) handler();
        },
      };
    }

    const reason = new Error('登録中に自己中断');
    const normal = fakeSignal();
    const selfAborting = fakeSignal(reason);
    const third = fakeSignal();
    const combined = combineSignals([normal, selfAborting, third]);
    assert.equal(combined.aborted, true);
    assert.equal(combined.reason, reason);
    assert.equal(normal.listeners.size, 0);
    assert.equal(selfAborting.listeners.size, 0);
    assert.equal(third.listeners.size, 0);
    assert.equal(third.addCalls, 0);

    const solo = fakeSignal(reason);
    const combined2 = combineSignals([solo]);
    assert.equal(combined2.aborted, true);
    assert.equal(combined2.reason, reason);
    assert.equal(solo.listeners.size, 0);
  } finally {
    AbortSignal.any = original;
  }
});

// ---- withTimeoutSignal ----

test('withTimeoutSignal: タイムアウトが先に来れば TimeoutError で中断し timedOut() は true', { timeout: 10000 }, async () => {
  const { signal, clear, timedOut } = withTimeoutSignal(undefined, 30);
  assert.equal(signal.aborted, false);
  assert.equal(timedOut(), false);
  await waitAbort(signal);
  assert.equal(signal.aborted, true);
  assert.equal(timedOut(), true);
  assert.equal(signal.reason.name, 'TimeoutError');
  assert.equal(isAbortError(signal.reason), false);
  clear();
  assert.equal(timedOut(), true);
});

test('withTimeoutSignal: 外部中断が先に来ればその理由を保持し timedOut() は false', () => {
  const controller = new AbortController();
  const reason = new Error('管理者による中断');
  const { signal, clear, timedOut } = withTimeoutSignal(controller.signal, 60000);
  controller.abort(reason);
  assert.equal(signal.aborted, true);
  assert.equal(signal.reason, reason);
  assert.equal(timedOut(), false);
  clear();

  // 理由を渡さない外部中断は AbortError になり、timedOut() と合わせて区別できる。
  const plain = new AbortController();
  const plainCombined = withTimeoutSignal(plain.signal, 60000);
  plain.abort();
  assert.equal(plainCombined.signal.reason.name, 'AbortError');
  assert.equal(isAbortError(plainCombined.signal.reason), true);
  assert.equal(plainCombined.timedOut(), false);
  plainCombined.clear();
});

test('withTimeoutSignal: 既に中断された外部信号は理由を保持して即座に中断し、タイムアウトにはしない', () => {
  const controller = new AbortController();
  const reason = new Error('投入前に中断済み');
  controller.abort(reason);
  const { signal, clear, timedOut } = withTimeoutSignal(controller.signal, 60000);
  assert.equal(signal.aborted, true);
  assert.equal(signal.reason, reason);
  assert.equal(timedOut(), false);
  clear();
});

test('withTimeoutSignal: clear() すればタイムアウトも外部中断も波及せず、冪等に呼べる', { timeout: 10000 }, async () => {
  const controller = new AbortController();
  const { signal, clear, timedOut } = withTimeoutSignal(controller.signal, 30);
  assert.equal(getEventListeners(controller.signal, 'abort').length, 1);
  clear();
  clear();
  assert.equal(getEventListeners(controller.signal, 'abort').length, 0);
  controller.abort(new Error('clear の後の外部中断'));
  await sleep(80);
  assert.equal(signal.aborted, false);
  assert.equal(timedOut(), false);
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
  assert.equal(never.signal.reason, reason);
  assert.equal(never.timedOut(), false);
  never.clear();
});

test('withTimeoutSignal: 不正な ms と不正な信号は TypeError にする', () => {
  for (const ms of [-1, Number.NaN, '100', undefined]) {
    assert.throws(() => withTimeoutSignal(undefined, ms), TypeError);
  }
  assert.throws(() => withTimeoutSignal({}, 100), TypeError);
  assert.throws(() => withTimeoutSignal('signal', 100), TypeError);
});

test('withTimeoutSignal と combineSignals の合成でも、タイムアウトと外部中断を区別できる', { timeout: 10000 }, async () => {
  const timed = withTimeoutSignal(undefined, 30);
  const combined = combineSignals([timed.signal, new AbortController().signal]);
  await waitAbort(combined);
  assert.equal(timed.timedOut(), true);
  assert.equal(combined.reason.name, 'TimeoutError');
  timed.clear();

  const controller = new AbortController();
  const reason = new Error('合成越しの外部中断');
  const externallyAborted = withTimeoutSignal(controller.signal, 60000);
  const combined2 = combineSignals([externallyAborted.signal]);
  controller.abort(reason);
  assert.equal(combined2.aborted, true);
  assert.equal(combined2.reason, reason);
  assert.equal(externallyAborted.timedOut(), false);
  externallyAborted.clear();
});
