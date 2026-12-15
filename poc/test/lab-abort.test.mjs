// Lab abort plumbing (I36): every lab runner and runLab accept an optional
// AbortSignal. (a) A pre-aborted signal must not spawn anything.
// (b) Aborting during a fake long run must stop the run quickly with an
//     'aborted' outcome (never timeout / ok).
// All execution is faked except spawnTestssl against real `sleep`/`touch`.

import assert from 'node:assert/strict';
import { mkdtempSync, rmSync, writeFileSync, existsSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { after, describe, test } from 'node:test';

import { runTestssl, spawnTestssl } from '../tools/lab/testssl-runner.mjs';
import { runNuclei } from '../tools/lab/nuclei-runner.mjs';
import { runWapiti } from '../tools/lab/wapiti-runner.mjs';
import { ZapRunnerError, checkZapAvailability, launchZapBaseline } from '../tools/lab/zap-runner.mjs';
import { runTrivyScan } from '../tools/lab/trivy-runner.mjs';
import { runSemgrep } from '../tools/lab/semgrep-runner.mjs';
import { runLab } from '../tools/lab/run-lab.mjs';

// runTestssl consults policy.mjs classifyTarget, which resolves the own
// host lazily; default it (only when unset).
process.env.SECURI_OWN_HOST ??= 'example.test';

const tmpDirs = [];
function makeTmp() {
  const dir = mkdtempSync(path.join(tmpdir(), 'lab-abort-test-'));
  tmpDirs.push(dir);
  return dir;
}
after(() => {
  for (const dir of tmpDirs) rmSync(dir, { recursive: true, force: true });
});

function abortError() {
  const err = new Error('The operation was aborted');
  err.name = 'AbortError';
  err.code = 20;
  return err;
}

function preAborted() {
  const controller = new AbortController();
  controller.abort(new Error('stop before start'));
  return controller;
}

/** Resolves/rejects through onAbort when signal fires; otherwise hangs (unref'd). */
function waitForAbort(signal, onAbort) {
  return new Promise((resolve, reject) => {
    if (signal?.aborted) { onAbort(resolve, reject); return; }
    const timer = setTimeout(() => resolve('long-elapsed'), 30_000);
    timer.unref?.();
    signal?.addEventListener('abort', () => {
      clearTimeout(timer);
      onAbort(resolve, reject);
    }, { once: true });
  });
}

const rejectAborted = (_resolve, reject) => reject(abortError());

function scheduleAbort(controller, ms = 60) {
  // unref しない: 中断を発火させる唯一のタイマーなので、これがイベントループを維持する。
  // unref すると Node 22 では中断前にループが空になり、テストが cancelled 扱いになる。
  return setTimeout(() => controller.abort(new Error('stop now')), ms);
}

describe('(a) pre-aborted signal spawns nothing', () => {
  test('testssl runTestssl: execImpl is never called', async () => {
    let execCalls = 0;
    let locateCalls = 0;
    const result = await runTestssl({
      host: '127.0.0.1', allowedHosts: ['127.0.0.1'], signal: preAborted().signal,
      locateImpl: () => { locateCalls += 1; return '/fake/testssl.sh'; },
      execImpl: async () => { execCalls += 1; return { exitCode: 0, stdout: '[]', stderr: '', timedOut: false, overflow: false }; },
    });
    assert.equal(result.status, 'aborted');
    assert.equal(execCalls, 0);
    assert.equal(locateCalls, 0);
  });

  test('testssl spawnTestssl: pre-aborted resolves aborted without spawning (no marker file)', async () => {
    const dir = makeTmp();
    const marker = path.join(dir, 'spawned.txt');
    const run = await spawnTestssl({
      command: 'touch', args: [marker], timeoutMs: 5000, maxBufferBytes: 1024,
      signal: preAborted().signal,
    });
    assert.equal(run.aborted, true);
    assert.equal(run.timedOut, false);
    assert.equal(existsSync(marker), false);
  });

  test('nuclei: execFileFn and binary resolution are never reached', async () => {
    let execCalls = 0;
    let resolveCalls = 0;
    const result = await runNuclei({
      targets: ['http://127.0.0.1:8080/'], allowedHosts: ['127.0.0.1'], tags: ['cve'],
      signal: preAborted().signal,
    }, {
      execFileFn: async () => { execCalls += 1; return { stdout: '' }; },
      resolveBinary: () => { resolveCalls += 1; return '/fake/nuclei'; },
    });
    assert.equal(result.status, 'aborted');
    assert.equal(execCalls, 0);
    assert.equal(resolveCalls, 0);
  });

  test('wapiti: execFileFn is never called', async () => {
    let execCalls = 0;
    const result = await runWapiti({
      targetUrl: 'http://127.0.0.1:8080/', allowlist: ['127.0.0.1'], signal: preAborted().signal,
    }, { execFileFn: async () => { execCalls += 1; return { stdout: '', stderr: '' }; } });
    assert.equal(result.status, 'aborted');
    assert.equal(result.aborted, true);
    assert.equal(execCalls, 0);
  });

  test('zap launchZapBaseline: rejects with code aborted and never calls execFileFn', async () => {
    let execCalls = 0;
    await assert.rejects(
      launchZapBaseline({
        targetUrl: 'https://example.com/', outputPath: '/tmp/zap-out.json',
        allowlist: ['example.com'], allowLaunch: true, signal: preAborted().signal,
        execFileFn: async () => { execCalls += 1; },
      }),
      (err) => err instanceof ZapRunnerError && err.code === 'aborted',
    );
    assert.equal(execCalls, 0);
  });

  test('zap checkZapAvailability: pre-aborted returns unavailable/aborted without spawning', async () => {
    let execCalls = 0;
    const result = await checkZapAvailability({
      zapScript: 'zap-baseline.py', signal: preAborted().signal,
      execFileFn: async () => { execCalls += 1; return { stdout: '', stderr: '' }; },
    });
    assert.deepEqual(result, { available: false, command: 'zap-baseline.py', reason: 'aborted' });
    assert.equal(execCalls, 0);
  });

  test('trivy: execFileImpl is never called (no probe, no scan)', async () => {
    const root = makeTmp();
    writeFileSync(path.join(root, 'package-lock.json'), '{}', 'utf8');
    let execCalls = 0;
    const result = await runTrivyScan({
      targetPath: 'package-lock.json', allowedRoot: root, cacheDir: path.join(root, 'cache'),
      signal: preAborted().signal,
      execFileImpl: async () => { execCalls += 1; return { stdout: '{}', stderr: '' }; },
    });
    assert.equal(result.status, 'aborted');
    assert.equal(execCalls, 0);
  });

  test('semgrep: execFileImpl is never called', async () => {
    const root = makeTmp();
    writeFileSync(path.join(root, 'a.js'), 'const x = 1;\n', 'utf8');
    writeFileSync(path.join(root, 'rules.yaml'), 'rules: []\n', 'utf8');
    let execCalls = 0;
    const result = await runSemgrep({
      targets: [path.join(root, 'a.js')], configs: [path.join(root, 'rules.yaml')],
      allowedRoots: [root], semgrepPath: '/fake/semgrep', signal: preAborted().signal,
      execFileImpl: async () => { execCalls += 1; return { code: 0, stdout: '{"results":[],"errors":[]}', stderr: '' }; },
    });
    assert.equal(result.status, 'aborted');
    assert.equal(execCalls, 0);
  });

  test('runLab: pre-aborted signal calls no runner and marks every tool aborted', async () => {
    let calls = 0;
    const counting = async () => { calls += 1; return { status: 'ok' }; };
    const summary = await runLab({
      host: '127.0.0.1', allowedHosts: ['127.0.0.1'], tools: ['testssl', 'nuclei'],
      signal: preAborted().signal,
    }, { runners: { testssl: counting, nuclei: counting } });
    assert.equal(calls, 0);
    assert.deepEqual(summary.tools.map((e) => e.status), ['aborted', 'aborted']);
    assert.equal(summary.status, 'aborted');
    assert.equal(summary.counts.aborted, 2);
  });
});

describe('(b) abort during a fake long run stops promptly', () => {
  test('testssl: signal reaches execImpl; abort resolves aborted', { timeout: 10000 }, async () => {
    const controller = new AbortController();
    let seenSignal = null;
    const pending = runTestssl({
      host: '127.0.0.1', allowedHosts: ['127.0.0.1'], signal: controller.signal,
      locateImpl: () => '/fake/testssl.sh',
      execImpl: (req) => {
        seenSignal = req.signal ?? null;
        return waitForAbort(req.signal, (resolve) => resolve({
          exitCode: null, stdout: '', stderr: '', timedOut: false, overflow: false, aborted: true,
        }));
      },
    });
    scheduleAbort(controller);
    const started = Date.now();
    const result = await pending;
    assert.equal(result.status, 'aborted');
    assert.equal(seenSignal, controller.signal);
    assert.ok(Date.now() - started < 3000, `elapsed ${Date.now() - started} ms`);
  });

  test('testssl spawnTestssl: abort kills a real long-lived child', { timeout: 10000 }, async () => {
    const controller = new AbortController();
    const pending = spawnTestssl({
      command: 'sleep', args: ['30'], timeoutMs: 60_000, maxBufferBytes: 1024,
      signal: controller.signal,
    });
    scheduleAbort(controller, 80);
    const started = Date.now();
    const run = await pending;
    assert.equal(run.aborted, true);
    assert.equal(run.timedOut, false);
    assert.ok(Date.now() - started < 3000, `elapsed ${Date.now() - started} ms`);
  });

  test('nuclei (signal via deps): exec opts carry the signal; abort stops the run', { timeout: 10000 }, async () => {
    const controller = new AbortController();
    let seenSignal = null;
    let execCalls = 0;
    const pending = runNuclei({
      targets: ['http://127.0.0.1:8080/'], allowedHosts: ['127.0.0.1'], tags: ['cve'],
    }, {
      signal: controller.signal,
      resolveBinary: () => '/fake/nuclei',
      execFileFn: (_file, _args, opts) => {
        execCalls += 1;
        seenSignal = opts?.signal ?? null;
        return waitForAbort(opts?.signal, rejectAborted);
      },
    });
    scheduleAbort(controller);
    const started = Date.now();
    const result = await pending;
    assert.equal(result.status, 'aborted');
    assert.equal(result.results[0].status, 'aborted');
    assert.equal(execCalls, 1);
    assert.equal(seenSignal, controller.signal);
    assert.ok(Date.now() - started < 3000, `elapsed ${Date.now() - started} ms`);
  });

  test('wapiti: abort during exec returns aborted, not timeout', { timeout: 10000 }, async () => {
    const controller = new AbortController();
    let seenSignal = null;
    const pending = runWapiti({
      targetUrl: 'http://127.0.0.1:8080/', allowlist: ['127.0.0.1'], signal: controller.signal,
    }, {
      execFileFn: (_file, _args, opts) => {
        seenSignal = opts?.signal ?? null;
        return waitForAbort(opts?.signal, rejectAborted);
      },
      readReport: async () => ({}),
    });
    scheduleAbort(controller);
    const started = Date.now();
    const result = await pending;
    assert.equal(result.status, 'aborted');
    assert.equal(result.timedOut, false);
    assert.equal(seenSignal, controller.signal);
    assert.ok(Date.now() - started < 3000, `elapsed ${Date.now() - started} ms`);
  });

  test('zap launch: abort during exec rejects with code aborted', { timeout: 10000 }, async () => {
    const controller = new AbortController();
    let seenSignal = null;
    const pending = launchZapBaseline({
      targetUrl: 'http://127.0.0.1:18080/', outputPath: '/tmp/zap-out.json',
      allowlist: ['127.0.0.1'], allowLaunch: true, signal: controller.signal,
      execFileFn: (_command, _args, opts) => {
        seenSignal = opts?.signal ?? null;
        return waitForAbort(opts?.signal, rejectAborted);
      },
    });
    scheduleAbort(controller);
    const started = Date.now();
    await assert.rejects(pending, (err) => err instanceof ZapRunnerError && err.code === 'aborted');
    assert.equal(seenSignal, controller.signal);
    assert.ok(Date.now() - started < 3000, `elapsed ${Date.now() - started} ms`);
  });

  test('trivy: abort during the probe stops before any scan call', { timeout: 10000 }, async () => {
    const root = makeTmp();
    writeFileSync(path.join(root, 'package-lock.json'), '{}', 'utf8');
    const controller = new AbortController();
    let execCalls = 0;
    let seenSignal = null;
    const pending = runTrivyScan({
      targetPath: 'package-lock.json', allowedRoot: root, cacheDir: path.join(root, 'cache'),
      signal: controller.signal,
      execFileImpl: (_file, _args, opts) => {
        execCalls += 1;
        seenSignal = opts?.signal ?? null;
        return waitForAbort(opts?.signal, rejectAborted);
      },
    });
    scheduleAbort(controller);
    const started = Date.now();
    const result = await pending;
    assert.equal(result.status, 'aborted');
    assert.equal(execCalls, 1);
    assert.equal(seenSignal, controller.signal);
    assert.ok(Date.now() - started < 3000, `elapsed ${Date.now() - started} ms`);
  });

  test('semgrep: abort during exec returns aborted', { timeout: 10000 }, async () => {
    const root = makeTmp();
    writeFileSync(path.join(root, 'a.js'), 'const x = 1;\n', 'utf8');
    writeFileSync(path.join(root, 'rules.yaml'), 'rules: []\n', 'utf8');
    const controller = new AbortController();
    let seenSignal = null;
    const pending = runSemgrep({
      targets: [path.join(root, 'a.js')], configs: [path.join(root, 'rules.yaml')],
      allowedRoots: [root], semgrepPath: '/fake/semgrep', signal: controller.signal,
      execFileImpl: (_file, _args, opts) => {
        seenSignal = opts?.signal ?? null;
        return waitForAbort(opts?.signal, rejectAborted);
      },
    });
    scheduleAbort(controller);
    const started = Date.now();
    const result = await pending;
    assert.equal(result.status, 'aborted');
    assert.equal(seenSignal, controller.signal);
    assert.ok(Date.now() - started < 3000, `elapsed ${Date.now() - started} ms`);
  });

  test('runLab: abort during a signal-ignoring runner still returns promptly; later tools never start', { timeout: 10000 }, async () => {
    const controller = new AbortController();
    const calls = [];
    let seenCtxSignal = null;
    const pending = runLab({
      host: '127.0.0.1', allowedHosts: ['127.0.0.1'], tools: ['testssl', 'nuclei'],
      signal: controller.signal,
    }, {
      runners: {
        testssl: async (ctx) => {
          calls.push('testssl');
          seenCtxSignal = ctx.signal ?? null;
          await new Promise((resolve) => { const t = setTimeout(resolve, 30_000); t.unref?.(); });
          return { status: 'ok' };
        },
        nuclei: async () => { calls.push('nuclei'); return { status: 'ok' }; },
      },
    });
    scheduleAbort(controller);
    const started = Date.now();
    const summary = await pending;
    assert.ok(Date.now() - started < 3000, `elapsed ${Date.now() - started} ms`);
    assert.deepEqual(calls, ['testssl']);
    assert.ok(seenCtxSignal && typeof seenCtxSignal.addEventListener === 'function');
    assert.equal(seenCtxSignal.aborted, true);
    assert.equal(summary.tools[0].status, 'aborted');
    assert.equal(summary.tools[1].status, 'aborted');
    assert.equal(summary.status, 'aborted');
  });

  test('runLab: a runner rejecting with AbortError on ctx.signal is classified aborted', { timeout: 10000 }, async () => {
    const controller = new AbortController();
    const pending = runLab({
      host: '127.0.0.1', allowedHosts: ['127.0.0.1'], tools: ['testssl'],
      signal: controller.signal,
    }, {
      runners: {
        testssl: (ctx) => waitForAbort(ctx.signal, rejectAborted),
      },
    });
    scheduleAbort(controller);
    const summary = await pending;
    assert.equal(summary.tools[0].status, 'aborted');
    assert.equal(summary.status, 'aborted');
  });

  test('invalid signal values are rejected before spawning', { timeout: 10000 }, async () => {
    await assert.rejects(
      runLab({ host: 'example.com', allowedHosts: ['example.com'], tools: ['testssl'], signal: {} }, { runners: {} }),
      TypeError,
    );
    let execCalls = 0;
    const semgrep = await runSemgrep({
      targets: ['.'], configs: ['rules.yaml'], signal: {},
      execFileImpl: async () => { execCalls += 1; return { code: 0, stdout: '{}', stderr: '' }; },
    });
    assert.equal(semgrep.status, 'rejected');
    assert.equal(execCalls, 0);
  });
});
