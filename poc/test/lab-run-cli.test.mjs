// Tests for poc/tools/lab/run-lab.mjs（Lab 統括CLI）。
// 実行関数はすべてフェイクに差し替え、実スキャン・実バイナリ実行は行わない。

import assert from 'node:assert/strict';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { after, describe, test } from 'node:test';

import {
  SUPPORTED_TOOLS,
  classifyRunnerError,
  classifyRunnerResult,
  evaluateCommonGate,
  extractHost,
  main,
  parseArgs,
  runLab,
  summarizeForOutput,
} from '../tools/lab/run-lab.mjs';
import { TrivyGateError } from '../tools/lab/trivy-runner.mjs';
import { WapitiRunnerError } from '../tools/lab/wapiti-runner.mjs';
import { ZapRunnerError } from '../tools/lab/zap-runner.mjs';
import { GateError } from '../tools/lab/playwright-replay-runner.mjs';
import { createConsentRecord, revokeConsent } from '../src/web-consent.mjs';

// Real-runner testssl cases consult policy.mjs classifyTarget, which
// resolves the own host lazily; default it (only when unset).
process.env.SECURI_OWN_HOST ??= 'example.test';

const tmpDirs = [];
function makeTmp() {
  const dir = mkdtempSync(path.join(tmpdir(), 'run-lab-test-'));
  tmpDirs.push(dir);
  return dir;
}
after(() => {
  for (const dir of tmpDirs) rmSync(dir, { recursive: true, force: true });
});

const delay = (ms) => new Promise((resolve) => { setTimeout(resolve, ms); });
const SAMPLE_NUCLEI = {
  'template-id': 'example-template',
  host: 'http://example.com/',
  'matched-at': 'http://example.com/login',
};
const nucleiJsonl = `${JSON.stringify(SAMPLE_NUCLEI)}\n`;
const ZAP_REPORT = {
  site: [{
    '@name': 'http://example.com/',
    '@host': 'example.com',
    alerts: [{ alert: 'Example XSS', pluginId: '40012', riskcode: '2' }],
  }],
};

describe('extractHost / evaluateCommonGate（共通検証）', () => {
  test('extracts host from url, host:port, and bracketed IPv6', () => {
    assert.equal(extractHost('https://Example.COM:8443/a?b=1'), 'example.com');
    assert.equal(extractHost('example.com:8080'), 'example.com');
    assert.equal(extractHost('[::1]:8080'), '::1');
    assert.equal(extractHost(''), null);
    assert.equal(extractHost(null), null);
  });
  test('exact allow-list match passes; others are denied fail-closed', () => {
    assert.equal(evaluateCommonGate('example.com', ['example.com']).allowed, true);
    assert.equal(evaluateCommonGate('evil.example', ['example.com']).allowed, false);
    assert.equal(evaluateCommonGate('example.com', []).allowed, false);
    assert.equal(evaluateCommonGate('example.com', undefined).allowed, false);
    assert.equal(evaluateCommonGate(null, ['example.com']).allowed, false);
  });
  test('wildcard passes the common check only for subdomains (runners still re-check)', () => {
    assert.equal(evaluateCommonGate('sub.example.com', ['*.example.com']).allowed, true);
    assert.equal(evaluateCommonGate('example.com', ['*.example.com']).allowed, false);
  });
  test('requireLoopback denies non-loopback even when allow-listed (testssl path)', () => {
    const denied = evaluateCommonGate('example.com', ['example.com'], { requireLoopback: true });
    assert.equal(denied.allowed, false);
    assert.match(denied.reason, /non-loopback/);
    assert.equal(evaluateCommonGate('127.0.0.1', ['127.0.0.1'], { requireLoopback: true }).allowed, true);
    assert.equal(evaluateCommonGate('localhost', ['localhost'], { requireLoopback: true }).allowed, true);
    assert.equal(evaluateCommonGate('::1', ['::1'], { requireLoopback: true }).allowed, true);
    assert.equal(evaluateCommonGate('127.0.0.1', ['localhost'], { requireLoopback: true }).allowed, false);
    // Default (no requireLoopback) keeps the plain allow-list semantics.
    assert.equal(evaluateCommonGate('example.com', ['example.com']).allowed, true);
  });
});

describe('classifyRunnerResult / classifyRunnerError（集約分類）', () => {
  test('maps each runner raw status to ok / not-installed / rejected / failed / timeout / skipped', () => {
    const cases = [
      ['testssl', { status: 'ok' }, 'ok'],
      ['testssl', { status: 'not-installed' }, 'not-installed'],
      ['testssl', { status: 'rejected' }, 'rejected'],
      ['testssl', { status: 'failed', reason: 'timed out after 5 ms' }, 'timeout'],
      ['testssl', { status: 'failed', reason: 'boom' }, 'failed'],
      ['trivy', { status: 'scanned' }, 'ok'],
      ['trivy', { status: 'db-not-fresh' }, 'failed'],
      ['trivy', { status: 'timeout' }, 'timeout'],
      ['trivy', { status: 'error' }, 'failed'],
      ['nuclei', { status: 'ok' }, 'ok'],
      ['nuclei', { status: 'denied' }, 'rejected'],
      ['nuclei', { status: 'invalid' }, 'rejected'],
      ['nuclei', { status: 'invalid-output' }, 'failed'],
      ['wapiti', { status: 'ok' }, 'ok'],
      ['wapiti', { status: 'dry-run' }, 'ok'],
      ['wapiti', { status: 'timeout' }, 'timeout'],
      ['zap', { status: 'ok' }, 'ok'],
      ['zap', { status: 'available' }, 'skipped'],
      ['playwright', { status: 'not-configured' }, 'skipped'],
      ['playwright', { status: 'not-installed' }, 'not-installed'],
      ['semgrep', { status: 'ok' }, 'ok'],
      ['semgrep', { status: 'rejected' }, 'rejected'],
      ['semgrep', { status: 'error' }, 'failed'],
      ['testssl', null, 'failed'],
    ];
    for (const [tool, raw, expected] of cases) {
      assert.equal(classifyRunnerResult(tool, raw).status, expected, `${tool} ${JSON.stringify(raw)}`);
    }
  });
  test('maps runner gate errors to rejected and zap_not_found to not-installed', () => {
    assert.equal(classifyRunnerError('trivy', new TrivyGateError('X', 'no')).status, 'rejected');
    assert.equal(classifyRunnerError('wapiti', new WapitiRunnerError('HOST_NOT_ALLOWED', 'no')).status, 'rejected');
    assert.equal(classifyRunnerError('playwright', new GateError('EXTERNAL_URL_FORBIDDEN', 'no')).status, 'rejected');
    assert.equal(classifyRunnerError('zap', new ZapRunnerError('launch_disabled', 'no')).status, 'rejected');
    assert.equal(classifyRunnerError('zap', new ZapRunnerError('zap_not_found', 'no', { exitCode: 1 })).status, 'not-installed');
    assert.equal(classifyRunnerError('zap', new ZapRunnerError('io_error', 'no', { exitCode: 1 })).status, 'failed');
    assert.equal(classifyRunnerError('testssl', new Error('boom')).status, 'failed');
  });
});

describe('parseArgs', () => {
  test('parses common, repeatable, inline-value, numeric, and per-tool flags', () => {
    const opts = parseArgs([
      '--host', 'example.com', '--allow-host', 'example.com,other.example',
      '--allow-host=example.org', '--tool', 'testssl,nuclei', '--tool=wapiti',
      '--timeout-ms=5000', '--nuclei-tag', 'cve', '--nuclei-tag', 'xss',
      '--nuclei-passive-tree', 'dns,ssl',
      '--trivy-target', 'package-lock.json', '--ignore-unfixed',
      '--zap-input', 'zap.json', '--playwright-file', 'page.html',
      '--semgrep-target', 'src/a.js', '--out', 'summary.json',
    ]);
    assert.equal(opts.host, 'example.com');
    assert.deepEqual(opts.allowedHosts, ['example.com', 'other.example', 'example.org']);
    assert.deepEqual(opts.tools, ['testssl', 'nuclei', 'wapiti']);
    assert.equal(opts.timeoutMs, 5000);
    assert.deepEqual(opts.nuclei.tags, ['cve', 'xss']);
    assert.deepEqual(opts.nuclei.passiveTrees, ['dns', 'ssl']);
    assert.equal(opts.trivy.targetPath, 'package-lock.json');
    assert.equal(opts.trivy.ignoreUnfixed, true);
    assert.equal(opts.zap.inputPath, 'zap.json');
    assert.equal(opts.playwright.file, 'page.html');
    assert.deepEqual(opts.semgrep.targets, ['src/a.js']);
    assert.equal(opts.summaryPath, 'summary.json');
  });
  test('rejects unknown flags, missing values, unknown tools, and empty invocation', () => {
    assert.throws(() => parseArgs(['--bogus', 'x']), /unknown argument/);
    assert.throws(() => parseArgs(['--host']), /missing value/);
    assert.throws(() => parseArgs(['--tool', 'bogus']), /unknown tool/);
    assert.throws(() => parseArgs([]), /required/);
    assert.equal(parseArgs(['--help']).help, true);
  });
});

describe('runLab 直列実行と集約（フェイク実行関数）', () => {
  test('executes tools serially in canonical order with at most one active', async () => {
    let active = 0;
    let maxActive = 0;
    const order = [];
    const contexts = [];
    const runners = {};
    for (const tool of SUPPORTED_TOOLS) {
      runners[tool] = async (ctx) => {
        contexts.push(ctx);
        order.push(tool);
        active += 1;
        maxActive = Math.max(maxActive, active);
        await delay(10);
        active -= 1;
        return { status: tool === 'trivy' ? 'scanned' : 'ok' };
      };
    }
    const summary = await runLab({
      host: '127.0.0.1',
      allowedHosts: ['127.0.0.1'],
      tools: [...SUPPORTED_TOOLS].reverse(),
      nuclei: { tags: ['cve'] },
    }, { runners });
    assert.equal(maxActive, 1);
    assert.deepEqual(order, [...SUPPORTED_TOOLS]);
    assert.deepEqual(summary.tools.map((e) => e.tool), [...SUPPORTED_TOOLS]);
    assert.equal(summary.status, 'ok');
    assert.equal(summary.counts.ok, SUPPORTED_TOOLS.length);
    // allowedHosts は各ランナーへそのまま渡される（統括側で書き換えない）。
    for (const ctx of contexts) assert.deepEqual(ctx.allowedHosts, ['127.0.0.1']);
  });

  test('serializes concurrent runLab calls as well', async () => {
    let active = 0;
    let maxActive = 0;
    const runner = async () => {
      active += 1;
      maxActive = Math.max(maxActive, active);
      await delay(15);
      active -= 1;
      return { status: 'ok' };
    };
    const options = { host: '127.0.0.1', allowedHosts: ['127.0.0.1'], tools: ['testssl'] };
    const [a, b] = await Promise.all([
      runLab(options, { runners: { testssl: runner } }),
      runLab(options, { runners: { testssl: runner } }),
    ]);
    assert.equal(maxActive, 1);
    assert.equal(a.status, 'ok');
    assert.equal(b.status, 'ok');
  });

  test('aggregates mixed ok / not-installed / rejected / failed / skipped per tool', async () => {
    const runners = {
      testssl: async () => ({ status: 'ok' }),
      trivy: async () => ({ status: 'scanned' }),
      nuclei: async () => ({ status: 'not-installed' }),
      wapiti: async () => { throw new WapitiRunnerError('HOST_NOT_ALLOWED', 'denied by runner'); },
      zap: async () => ({ status: 'available' }),
      playwright: async () => ({ status: 'not-configured' }),
      semgrep: async () => ({ status: 'rejected', reason: 'outside allowed roots' }),
    };
    const summary = await runLab({
      host: '127.0.0.1', allowedHosts: ['127.0.0.1'], tools: [...SUPPORTED_TOOLS],
      nuclei: { tags: ['cve'] },
    }, { runners });
    assert.deepEqual(summary.tools.map((e) => [e.tool, e.status]), [
      ['testssl', 'ok'], ['trivy', 'ok'], ['nuclei', 'not-installed'],
      ['wapiti', 'rejected'], ['zap', 'skipped'], ['playwright', 'skipped'],
      ['semgrep', 'rejected'],
    ]);
    assert.deepEqual(summary.counts, {
      ok: 2, 'not-installed': 1, rejected: 2, failed: 0, timeout: 0, skipped: 2, total: 7,
    });
    assert.equal(summary.status, 'rejected');
    assert.equal(summary.tools[3].rejectedBy, 'runner');
    assert.equal(summary.tools[3].rawStatus, null);
  });

  test('not-installed mixed with ok does not fail the overall result', async () => {
    const summary = await runLab({
      host: '127.0.0.1', allowedHosts: ['127.0.0.1'], tools: ['testssl', 'nuclei'],
      nuclei: { tags: ['cve'] },
    }, {
      runners: {
        testssl: async () => ({ status: 'ok' }),
        nuclei: async () => ({ status: 'not-installed' }),
      },
    });
    assert.equal(summary.status, 'ok');
    assert.equal(summary.ok, true);
  });

  test('auto-selects tools from provided inputs and builds the wapiti URL from host', async () => {
    const seen = [];
    const capture = (tool) => async (ctx) => { seen.push([tool, ctx.targetUrl]); return { status: 'ok' }; };
    const summary = await runLab({
      host: '127.0.0.1', allowedHosts: ['127.0.0.1'],
      nuclei: { tags: ['cve'] },
    }, {
      runners: {
        testssl: capture('testssl'), nuclei: capture('nuclei'), wapiti: capture('wapiti'),
      },
    });
    assert.deepEqual(summary.tools.map((e) => e.tool), ['testssl', 'nuclei', 'wapiti']);
    assert.deepEqual(seen.find(([t]) => t === 'wapiti'), ['wapiti', 'https://127.0.0.1/']);
  });

  test('empty plan is skipped and unknown tools / bad timeout reject', async () => {
    const empty = await runLab({}, { runners: {} });
    assert.equal(empty.status, 'skipped');
    assert.equal(empty.counts.total, 0);
    await assert.rejects(
      () => runLab({ tools: ['bogus'] }, { runners: {} }),
      (err) => err.code === 'UNKNOWN_TOOL',
    );
    await assert.rejects(
      () => runLab({ host: 'example.com', timeoutMs: 0 }, { runners: {} }),
      RangeError,
    );
  });

  test('overall timeout marks the running tool timeout and later tools skipped', async () => {
    let capturedTimeoutMs = null;
    const summary = await runLab({
      host: '127.0.0.1', allowedHosts: ['127.0.0.1'], tools: ['testssl', 'trivy'],
      timeoutMs: 40,
    }, {
      runners: {
        testssl: async (ctx) => { capturedTimeoutMs = ctx.timeoutMs; await delay(200); return { status: 'ok' }; },
        trivy: async () => ({ status: 'scanned' }),
      },
    });
    assert.equal(summary.tools[0].status, 'timeout');
    assert.equal(summary.tools[1].status, 'skipped');
    assert.equal(summary.status, 'timeout');
    assert.ok(capturedTimeoutMs !== null && capturedTimeoutMs <= 40, `ctx.timeoutMs=${capturedTimeoutMs}`);
  });

  test('caps ctx.timeoutMs at the per-tool timeout when it is smaller', async () => {
    let capturedTimeoutMs = null;
    await runLab({
      host: '127.0.0.1', allowedHosts: ['127.0.0.1'], tools: ['testssl'],
      timeoutMs: 5000, testssl: { timeoutMs: 120 },
    }, {
      runners: { testssl: async (ctx) => { capturedTimeoutMs = ctx.timeoutMs; return { status: 'ok' }; } },
    });
    assert.equal(capturedTimeoutMs, 120);
  });
});

describe('ゲート透過（共通検証と各ランナーゲートの両立）', () => {
  test('common gate denial never calls host-tool runners and aggregates rejected', async () => {
    let calls = 0;
    const counting = async () => { calls += 1; return { status: 'ok' }; };
    const summary = await runLab({
      host: 'evil.example', allowedHosts: ['example.com'],
      tools: ['testssl', 'nuclei', 'wapiti'],
    }, { runners: { testssl: counting, nuclei: counting, wapiti: counting } });
    assert.equal(calls, 0);
    assert.deepEqual(summary.tools.map((e) => e.status), ['rejected', 'rejected', 'rejected']);
    assert.ok(summary.tools.every((e) => e.rejectedBy === 'common-gate'));
    assert.equal(summary.status, 'rejected');
  });

  test('empty allow-list and missing host deny before any runner call', async () => {
    let calls = 0;
    const counting = async () => { calls += 1; return { status: 'ok' }; };
    const empty = await runLab(
      { host: '127.0.0.1', allowedHosts: [], tools: ['testssl'] },
      { runners: { testssl: counting } },
    );
    assert.equal(empty.tools[0].status, 'rejected');
    const missing = await runLab(
      { allowedHosts: ['example.com'], tools: ['testssl'] },
      { runners: { testssl: counting } },
    );
    assert.equal(missing.tools[0].status, 'rejected');
    assert.match(missing.tools[0].reason, /missing target host/);
    assert.equal(calls, 0);
  });

  test('wildcard subdomain is rejected by the testssl loopback pin at the common gate', async () => {
    let execCalled = false;
    const summary = await runLab({
      host: 'sub.example.com', allowedHosts: ['*.example.com'], tools: ['testssl'],
      testssl: {
        locateImpl: () => '/fake/testssl.sh',
        execImpl: async () => { execCalled = true; return { exitCode: 0, stdout: '[]', stderr: '', timedOut: false, overflow: false }; },
      },
    });
    assert.equal(execCalled, false);
    assert.equal(summary.tools[0].status, 'rejected');
    assert.equal(summary.tools[0].rawStatus, null);
    assert.equal(summary.tools[0].rejectedBy, 'common-gate');
    assert.match(summary.tools[0].reason, /common gate: non-loopback/);
    assert.equal(summary.status, 'rejected');
  });

  test('non-loopback allow-listed testssl is rejected by the common gate before any runner call', async () => {
    let calls = 0;
    const summary = await runLab({
      host: 'example.com', allowedHosts: ['example.com'], tools: ['testssl'],
    }, { runners: { testssl: async () => { calls += 1; return { status: 'ok' }; } } });
    assert.equal(calls, 0);
    assert.equal(summary.tools[0].status, 'rejected');
    assert.equal(summary.tools[0].rejectedBy, 'common-gate');
    assert.match(summary.tools[0].reason, /non-loopback/);
    assert.equal(summary.status, 'rejected');
  });

  test('no template selection is rejected by the orchestrator despite common pass', async () => {
    // AK57: the orchestrator gate now pre-empts the real runner for an
    // empty selection, so rawStatus stays null (no runner ran) instead
    // of the runner's former 'invalid'.
    const summary = await runLab({
      host: '127.0.0.1', allowedHosts: ['127.0.0.1'], tools: ['nuclei'],
    });
    assert.equal(summary.tools[0].status, 'rejected');
    assert.equal(summary.tools[0].rawStatus, null);
    assert.equal(summary.tools[0].rejectedBy, 'dangerous-tag');
    assert.match(summary.tools[0].reason, /dangerous-tag gate: no template selected/);
  });

  test('dangerous nuclei tags are refused by the orchestrator before any runner call', async () => {
    for (const tags of [['OAST'], ['cve', 'dos'], 'fuzz,tech']) {
      let calls = 0;
      const summary = await runLab({
        host: '127.0.0.1', allowedHosts: ['127.0.0.1'], tools: ['nuclei'],
        nuclei: { tags },
      }, { runners: { nuclei: async () => { calls += 1; return { status: 'ok' }; } } });
      assert.equal(summary.tools[0].status, 'rejected', JSON.stringify(tags));
      assert.equal(summary.tools[0].rejectedBy, 'dangerous-tag', JSON.stringify(tags));
      assert.match(summary.tools[0].reason, /dangerous-tag gate: excluded tag:/, JSON.stringify(tags));
      assert.equal(calls, 0, JSON.stringify(tags));
      assert.equal(summary.status, 'rejected', JSON.stringify(tags));
    }
  });

  test('safe nuclei tags still reach the runner through the orchestrator', async () => {
    let calls = 0;
    const summary = await runLab({
      host: '127.0.0.1', allowedHosts: ['127.0.0.1'], tools: ['nuclei'],
      nuclei: { tags: ['cve', 'tech'] },
    }, { runners: { nuclei: async () => { calls += 1; return { status: 'ok' }; } } });
    assert.equal(calls, 1);
    assert.equal(summary.tools[0].status, 'ok');
  });

  test('AK57: malformed nuclei tag tokens are refused before any runner call', async () => {
    const cases = [
      ['o ast'], ['-oast'], ['*'], ['a/b'], ['cve', 'o ast'], 'o ast', '-oast', 'cve,-oast',
    ];
    for (const tags of cases) {
      let calls = 0;
      const summary = await runLab({
        host: '127.0.0.1', allowedHosts: ['127.0.0.1'], tools: ['nuclei'],
        nuclei: { tags },
      }, { runners: { nuclei: async () => { calls += 1; return { status: 'ok' }; } } });
      assert.equal(calls, 0, JSON.stringify(tags));
      assert.equal(summary.tools[0].status, 'rejected', JSON.stringify(tags));
      assert.equal(summary.tools[0].rejectedBy, 'dangerous-tag', JSON.stringify(tags));
      assert.match(summary.tools[0].reason, /dangerous-tag gate:/, JSON.stringify(tags));
      assert.equal(summary.status, 'rejected', JSON.stringify(tags));
    }
  });

  test('AK57: empty or whitespace-only nuclei selections are refused before any runner call', async () => {
    const cases = [
      {}, { tags: [] }, { tags: ['   '] }, { tags: '' }, { tags: '  ,  ' },
      { tags: [], ids: [] }, { tags: [' '], ids: [' '] },
    ];
    for (const nuclei of cases) {
      let calls = 0;
      const summary = await runLab({
        host: '127.0.0.1', allowedHosts: ['127.0.0.1'], tools: ['nuclei'],
        nuclei,
      }, { runners: { nuclei: async () => { calls += 1; return { status: 'ok' }; } } });
      assert.equal(calls, 0, JSON.stringify(nuclei));
      assert.equal(summary.tools[0].status, 'rejected', JSON.stringify(nuclei));
      assert.equal(summary.tools[0].rejectedBy, 'dangerous-tag', JSON.stringify(nuclei));
      assert.match(summary.tools[0].reason, /dangerous-tag gate: no template selected/, JSON.stringify(nuclei));
      assert.equal(summary.status, 'rejected', JSON.stringify(nuclei));
    }
  });

  test('AK57: normal cve/xss tags and ids-only selections still reach the runner', async () => {
    const cases = [
      { tags: ['cve'] }, { tags: ['xss'] }, { tags: ['cve', 'xss'] },
      { tags: 'cve,xss' }, { tags: ['CVE', 'XSS'] }, { ids: ['example-id'] },
    ];
    for (const nuclei of cases) {
      let calls = 0;
      const summary = await runLab({
        host: '127.0.0.1', allowedHosts: ['127.0.0.1'], tools: ['nuclei'],
        nuclei,
      }, { runners: { nuclei: async () => { calls += 1; return { status: 'ok' }; } } });
      assert.equal(calls, 1, JSON.stringify(nuclei));
      assert.equal(summary.tools[0].status, 'ok', JSON.stringify(nuclei));
    }
  });
});

describe('実ランナー経由（実行部のみフェイク注入、実スキャンなし）', () => {
  test('testssl ok via real runTestssl with fake locate/exec', async () => {
    const records = [{ id: 'protocol_TLSv1_2', ip: '127.0.0.1', port: '443', severity: 'INFO', finding: 'TLS 1.2 offered' }];
    let seenArgs = null;
    const summary = await runLab({
      host: '127.0.0.1', allowedHosts: ['127.0.0.1'], tools: ['testssl'],
      testssl: {
        locateImpl: () => '/fake/testssl.sh',
        execImpl: async (req) => { seenArgs = req.args; return { exitCode: 0, stdout: JSON.stringify(records), stderr: '', timedOut: false, overflow: false }; },
      },
    });
    assert.equal(summary.tools[0].status, 'ok');
    assert.equal(summary.tools[0].result.records.length, 1);
    assert.ok(seenArgs.includes('127.0.0.1:443'));
  });

  test('testssl not-installed mixed with real nuclei ok keeps overall ok', async () => {
    const summary = await runLab({
      host: '127.0.0.1', allowedHosts: ['127.0.0.1'], tools: ['testssl', 'nuclei'],
      testssl: { locateImpl: () => null },
      nuclei: {
        tags: ['cve'],
        resolveBinary: () => '/fake/nuclei',
        execFileFn: async () => ({ stdout: nucleiJsonl, stderr: '' }),
      },
    });
    assert.deepEqual(summary.tools.map((e) => e.status), ['not-installed', 'ok']);
    assert.equal(summary.status, 'ok');
  });

  test('real nuclei timeouts are separated through run-lab dispatch (W5-02)', async () => {
    const calls = [];
    const summary = await runLab({
      host: '127.0.0.1', allowedHosts: ['127.0.0.1'], tools: ['nuclei'],
      nuclei: {
        tags: ['tech'],
        execTimeoutMs: 240_000,
        perRequestTimeoutMs: 5000,
        resolveBinary: () => '/fake/nuclei',
        execFileFn: async (_file, args, opts) => {
          calls.push({ args, opts });
          return { stdout: nucleiJsonl, stderr: '' };
        },
      },
    });
    assert.equal(summary.tools[0].status, 'ok');
    assert.equal(calls.length, 1);
    // Outer exec kill: per-tool execTimeoutMs capped by the overall
    // deadline (default 1800s), so 240s stands; argv stays per-request.
    assert.equal(calls[0].opts.timeout, 240_000);
    assert.equal(calls[0].opts.shell, false);
    assert.equal(calls[0].args[calls[0].args.indexOf('-timeout') + 1], '5');
  });

  test('real nuclei passiveTrees are forwarded through run-lab dispatch', async () => {
    const calls = [];
    const summary = await runLab({
      host: '127.0.0.1', allowedHosts: ['127.0.0.1'], tools: ['nuclei'],
      nuclei: {
        tags: ['tech'],
        passiveTrees: ['dns'],
        resolveBinary: () => '/fake/nuclei',
        execFileFn: async (_file, args) => {
          calls.push(args);
          return { stdout: nucleiJsonl, stderr: '' };
        },
      },
    });
    assert.equal(summary.tools[0].status, 'ok');
    assert.equal(calls.length, 1);
    assert.ok(calls[0].includes('-passive'));
  });

  test('trivy not-installed via ENOENT probe and gate rejection via traversal target', async () => {
    const root = makeTmp();
    writeFileSync(path.join(root, 'package-lock.json'), '{}', 'utf8');
    const enoent = () => { const err = new Error('spawn trivy ENOENT'); err.code = 'ENOENT'; throw err; };
    const notInstalled = await runLab({
      tools: ['trivy'],
      trivy: {
        targetPath: 'package-lock.json', allowedRoot: root, cacheDir: path.join(root, 'cache'),
        execFileImpl: async () => enoent(),
      },
    });
    assert.equal(notInstalled.tools[0].status, 'not-installed');
    assert.equal(notInstalled.tools[0].rawStatus, 'not-installed');
    assert.equal(notInstalled.status, 'ok');

    const rejected = await runLab({
      tools: ['trivy'],
      trivy: { targetPath: '../outside/package-lock.json', allowedRoot: root, execFileImpl: async () => enoent() },
    });
    assert.equal(rejected.tools[0].status, 'rejected');
    assert.equal(rejected.tools[0].rejectedBy, 'runner');
  });

  test('wapiti not-installed and ok via fake exec/readReport through real runWapiti', async () => {
    const enoentErr = new Error('spawn wapiti ENOENT');
    enoentErr.code = 'ENOENT';
    const base = {
      host: '127.0.0.1', allowedHosts: ['127.0.0.1'], tools: ['wapiti'],
      targetUrl: 'http://127.0.0.1:8080/',
    };
    const notInstalled = await runLab({
      ...base,
      wapiti: { execFileFn: async () => { throw enoentErr; }, readReport: async () => ({}) },
    });
    assert.equal(notInstalled.tools[0].status, 'not-installed');

    const ok = await runLab({
      ...base,
      wapiti: {
        execFileFn: async () => ({ stdout: '', stderr: '' }),
        readReport: async () => ({ generatedWith: 'fake' }),
      },
    });
    assert.equal(ok.tools[0].status, 'ok');
    assert.equal(ok.tools[0].rawStatus, 'ok');
  });

  test('zap ingest ok and runner-side host rejection through real ingest', async () => {
    const ok = await runLab({
      allowedHosts: ['example.com'],
      tools: ['zap'],
      zap: { inputPath: '/fake/zap.json', readFileFn: async () => JSON.stringify(ZAP_REPORT) },
    });
    assert.equal(ok.tools[0].status, 'ok');
    assert.equal(ok.tools[0].result.summary.alertCount, 1);

    const foreign = {
      site: [{ '@name': 'http://other.example/', '@host': 'other.example', alerts: [{ alert: 'X', pluginId: '1', riskcode: '1' }] }],
    };
    const rejected = await runLab({
      allowedHosts: ['example.com'],
      tools: ['zap'],
      zap: { inputPath: '/fake/zap.json', readFileFn: async () => JSON.stringify(foreign) },
    });
    assert.equal(rejected.tools[0].status, 'rejected');
    assert.equal(rejected.tools[0].rejectedBy, 'runner');
  });

  test('playwright not-installed and external-url rejection through real runReplay', async () => {
    const root = makeTmp();
    const html = path.join(root, 'page.html');
    writeFileSync(html, '<html></html>', 'utf8');
    const notInstalled = await runLab({
      tools: ['playwright'],
      playwright: {
        file: html,
        playwrightLoader: async () => { throw new Error('Cannot find package playwright'); },
      },
    });
    assert.equal(notInstalled.tools[0].status, 'not-installed');

    const rejected = await runLab({
      tools: ['playwright'],
      playwright: { file: 'https://evil.example/page.html' },
    });
    assert.equal(rejected.tools[0].status, 'rejected');
    assert.equal(rejected.tools[0].rejectedBy, 'runner');
  });

  test('semgrep not-installed through real runSemgrep with fake finder', async () => {
    const root = makeTmp();
    const summary = await runLab({
      tools: ['semgrep'],
      semgrep: {
        targets: [path.join(root, 'a.js')],
        configs: [path.join(root, 'rules.yaml')],
        allowedRoots: [root],
        findExecutable: () => null,
      },
    });
    assert.equal(summary.tools[0].status, 'not-installed');
    assert.equal(summary.tools[0].rawStatus, 'not-installed');
  });

  test('semgrep ok via real runSemgrep attaches common findings; summary strips scan', async () => {
    const scan = {
      results: [{
        check_id: 'lab/no-eval',
        path: 'a.js',
        start: { line: 1, column: 1 },
        end: { line: 1, column: 6 },
        extra: { message: 'avoid eval', severity: 'ERROR', metadata: {} },
      }],
      errors: [{ message: 'target parse failed' }],
      paths: { scanned: ['a.js'] },
    };
    let seenExecOpts = null;
    const summary = await runLab({
      tools: ['semgrep'],
      semgrep: {
        // Relative names: the gate is lexical here (fake exec) and an
        // absolute tmp path would be redacted in the fallback finding.
        targets: ['a.js', 'b.js'],
        configs: ['rules.yaml'],
        allowedRoots: [process.cwd()],
        mode: 'lab',
        version: '1.100.0',
        findExecutable: () => '/fake/semgrep',
        execFileImpl: async (_file, _args, opts) => {
          seenExecOpts = opts;
          return { code: 1, stdout: JSON.stringify(scan), stderr: '' };
        },
      },
    });
    assert.equal(summary.tools[0].status, 'ok');
    assert.equal(summary.tools[0].rawStatus, 'ok');
    assert.equal(summary.status, 'ok');
    const result = summary.tools[0].result;
    // Raw runner findings (scan.results) are replaced by common findings.
    assert.equal(result.findings.length, 2);
    assert.equal(result.findings[0].tool, 'semgrep');
    assert.equal(result.findings[0].title, 'lab/no-eval');
    assert.equal(result.findings[0].check_id, undefined);
    assert.equal(result.findings[0].severity, 'high');
    assert.equal(result.findings[0].mode, 'lab');
    assert.equal(result.findings[0].source, 'semgrep 1.100.0');
    assert.equal(result.rejected, 0);
    assert.equal(result.normalizeError, null);
    // Scan-errors finding falls back to the meta target: first target only.
    assert.equal(result.findings[1].dedupe_key, 'semgrep|scan-errors');
    assert.equal(result.findings[1].target, 'a.js');
    assert.deepEqual(result.scan, scan);
    // No I36/I37 signal supplied: runner exec receives no signal option.
    assert.equal(seenExecOpts !== null && 'signal' in seenExecOpts, false);
    const output = summarizeForOutput(summary);
    assert.equal(output.tools[0].result.scan, undefined);
    assert.equal(output.tools[0].result.scanPresent, true);
    assert.equal(output.tools[0].result.findings.length, 2);
    assert.equal(output.tools[0].result.findings[0].tool, 'semgrep');
  });
});

describe('consent watch 統合（I37: consentRecord / consentCheck）', () => {
  function makeConsentRecord() {
    return createConsentRecord({
      id: 'consent-lab-1',
      targetHosts: [{ host: '127.0.0.1', includeSubdomains: false }],
      excludedHosts: [],
      consentedAt: '2020-01-01T00:00:00.000Z',
      expiresAt: '2099-01-01T00:00:00.000Z',
      consenterKind: 'site-owner',
      consenterId: 'owner-1',
      ownershipVerificationMethod: 'dns-txt',
      allowedDiagnosisKinds: ['passive-check'],
    });
  }

  test('valid consent record passes through; runners see a non-aborted combined signal', async () => {
    const seenSignals = [];
    const capture = async (ctx) => { seenSignals.push(ctx.signal); return { status: 'ok' }; };
    const summary = await runLab({
      host: '127.0.0.1', allowedHosts: ['127.0.0.1'], tools: ['testssl', 'nuclei'],
      nuclei: { tags: ['cve'] },
      consentRecord: makeConsentRecord(), consentIntervalMs: 10_000,
    }, { runners: { testssl: capture, nuclei: capture } });
    assert.equal(summary.status, 'ok');
    assert.equal(summary.counts.ok, 2);
    assert.equal(seenSignals.length, 2);
    for (const signal of seenSignals) {
      assert.ok(signal, 'ctx.signal should be the combined watch signal');
      assert.equal(signal.aborted, false);
    }
  });

  test('revocation mid-run aborts before the next tool (next runner is not called)', async () => {
    let current = makeConsentRecord();
    const calls = [];
    const summary = await runLab({
      host: '127.0.0.1', allowedHosts: ['127.0.0.1'], tools: ['testssl', 'nuclei'],
      nuclei: { tags: ['cve'] },
      consentRecord: () => current, consentIntervalMs: 10,
    }, {
      runners: {
        testssl: async () => {
          calls.push('testssl');
          current = revokeConsent(current, { revokedAt: new Date().toISOString() });
          await delay(75);
          return { status: 'ok' };
        },
        nuclei: async () => { calls.push('nuclei'); return { status: 'ok' }; },
      },
    });
    assert.deepEqual(calls, ['testssl']);
    assert.equal(summary.tools[0].status, 'ok');
    assert.equal(summary.tools[1].status, 'rejected');
    assert.equal(summary.tools[1].rejectedBy, 'consent-watch');
    assert.match(summary.tools[1].reason, /revoked/);
    assert.equal(summary.status, 'rejected');
  });

  test('consentCheck denied at start rejects every tool without calling runners', async () => {
    let calls = 0;
    const counting = async () => { calls += 1; return { status: 'ok' }; };
    const summary = await runLab({
      host: '127.0.0.1', allowedHosts: ['127.0.0.1'], tools: ['testssl', 'nuclei'],
      nuclei: { tags: ['cve'] },
      consentCheck: () => ({ ok: false, reason: 'revoked' }),
    }, { runners: { testssl: counting, nuclei: counting } });
    assert.equal(calls, 0);
    assert.deepEqual(summary.tools.map((e) => e.status), ['rejected', 'rejected']);
    assert.ok(summary.tools.every((e) => e.rejectedBy === 'consent-watch'));
    assert.equal(summary.status, 'rejected');
  });

  test('consent record without a resolvable host fails closed (no runner call)', async () => {
    let calls = 0;
    const summary = await runLab({
      tools: ['trivy'],
      trivy: { targetPath: 'package-lock.json' },
      consentRecord: makeConsentRecord(),
    }, { runners: { trivy: async () => { calls += 1; return { status: 'scanned' }; } } });
    assert.equal(calls, 0);
    assert.equal(summary.tools[0].status, 'rejected');
    assert.equal(summary.tools[0].rejectedBy, 'consent-watch');
    assert.equal(summary.status, 'rejected');
  });

  test('no consent options keeps existing behavior and leaves ctx.signal undefined', async () => {
    let seenSignal = 'unset';
    const summary = await runLab({
      host: '127.0.0.1', allowedHosts: ['127.0.0.1'], tools: ['testssl'],
    }, {
      runners: {
        testssl: async (ctx) => { seenSignal = ctx.signal; return { status: 'ok' }; },
      },
    });
    assert.equal(summary.status, 'ok');
    assert.equal(seenSignal, undefined);
  });
});

describe('main（CLI入口と終了コード）', () => {
  function captureIo() {
    const out = [];
    const err = [];
    return {
      out, err,
      deps: { writeStdout: (s) => out.push(s), writeStderr: (s) => err.push(s) },
    };
  }

  test('--help exits 0 and unknown flags exit 2', async () => {
    const help = captureIo();
    assert.equal(await main(['--help'], help.deps), 0);
    assert.match(help.out.join(''), /Usage:/);
    const bad = captureIo();
    assert.equal(await main(['--bogus'], bad.deps), 2);
    assert.match(bad.err.join(''), /unknown argument/);
  });

  test('prints summary JSON and exits 0 when ok is mixed with not-installed', async () => {
    const io = captureIo();
    const code = await main([
      '--host', '127.0.0.1', '--allow-host', '127.0.0.1',
      '--tool', 'testssl', '--tool', 'nuclei', '--nuclei-tag', 'cve',
    ], {
      ...io.deps,
      runners: {
        testssl: async () => ({ status: 'ok' }),
        nuclei: async () => ({ status: 'not-installed' }),
      },
    });
    assert.equal(code, 0);
    const summary = JSON.parse(io.out.join(''));
    assert.equal(summary.status, 'ok');
    assert.equal(summary.counts['not-installed'], 1);
  });

  test('exits 2 on common-gate rejection without calling runners', async () => {
    let calls = 0;
    const io = captureIo();
    const code = await main([
      '--host', 'evil.example', '--allow-host', 'example.com', '--tool', 'testssl',
    ], {
      ...io.deps,
      runners: { testssl: async () => { calls += 1; return { status: 'ok' }; } },
    });
    assert.equal(code, 2);
    assert.equal(calls, 0);
    assert.equal(JSON.parse(io.out.join('')).status, 'rejected');
  });

  test('exits 1 on tool failure', async () => {
    const io = captureIo();
    const code = await main([
      '--host', '127.0.0.1', '--allow-host', '127.0.0.1', '--tool', 'testssl',
    ], {
      ...io.deps,
      runners: { testssl: async () => ({ status: 'failed', reason: 'boom' }) },
    });
    assert.equal(code, 1);
    assert.equal(JSON.parse(io.out.join('')).status, 'failed');
  });

  test('writes the summary file and surfaces write failures as exit 1', async () => {
    const written = [];
    const io = captureIo();
    const code = await main([
      '--host', '127.0.0.1', '--allow-host', '127.0.0.1', '--tool', 'testssl',
      '--out', 'summary.json',
    ], {
      ...io.deps,
      runners: { testssl: async () => ({ status: 'ok' }) },
      writeSummaryFile: async (p, text) => { written.push([p, text]); },
    });
    assert.equal(code, 0);
    assert.equal(written.length, 1);
    assert.equal(written[0][0], 'summary.json');
    assert.equal(JSON.parse(written[0][1]).status, 'ok');

    const failing = captureIo();
    const failCode = await main([
      '--host', '127.0.0.1', '--allow-host', '127.0.0.1', '--tool', 'testssl',
      '--out', 'summary.json',
    ], {
      ...failing.deps,
      runners: { testssl: async () => ({ status: 'ok' }) },
      writeSummaryFile: async () => { throw new Error('disk full'); },
    });
    assert.equal(failCode, 1);
    assert.match(failing.err.join(''), /failed to write summary file/);
  });

  test('summarizeForOutput strips heavy payloads to counts', () => {
    const output = summarizeForOutput({
      status: 'ok',
      tools: [{
        tool: 'testssl', status: 'ok', rawStatus: 'ok', reason: null,
        target: 'example.com', durationMs: 1, rejectedBy: null,
        result: { status: 'ok', records: [{ id: 'a' }, { id: 'b' }], raw: 'x'.repeat(3000) },
      }],
    });
    assert.equal(output.tools[0].result.recordCount, 2);
    assert.equal(output.tools[0].result.records, undefined);
    assert.equal(output.tools[0].result.raw, undefined);
    assert.equal(output.tools[0].result.rawPresent, true);
  });
});


