// Tests for poc/tools/lab/testssl-runner.mjs using a fake executor.
// No real testssl.sh binary is executed.

import assert from 'node:assert/strict';
import { describe, test } from 'node:test';
import {
  MAX_MAX_BUFFER_BYTES,
  MAX_TIMEOUT_MS,
  buildTestsslArgs,
  evaluateGate,
  isValidHost,
  parseArgs,
  runSerial,
  runTestssl,
  validateTestsslOutput,
} from '../tools/lab/testssl-runner.mjs';

// runTestssl now consults policy.mjs classifyTarget, which resolves the
// own host lazily; default it (only when unset) like the other suites.
process.env.SECURI_OWN_HOST ??= 'example.test';

const FIXTURE = [
  { id: 'protocol_TLSv1_2', ip: '127.0.0.1', port: '443', severity: 'INFO', finding: 'TLS 1.2 offered' },
];

function fakeExec({ records = FIXTURE, exitCode = 0 } = {}) {
  const calls = [];
  const execImpl = async (req) => {
    calls.push(req);
    return { exitCode, stdout: JSON.stringify(records), stderr: '', timedOut: false, overflow: false };
  };
  return { calls, execImpl };
}

describe('evaluateGate (pure loopback + allow-list gate)', () => {
  test('allows an exactly listed loopback host', () => {
    assert.equal(evaluateGate('127.0.0.1', ['127.0.0.1']).allowed, true);
    assert.equal(evaluateGate('localhost', ['localhost']).allowed, true);
  });
  test('is case-insensitive and ignores a trailing dot', () => {
    assert.equal(evaluateGate('LOCALHOST.', ['localhost']).allowed, true);
    assert.equal(evaluateGate('localhost', ['LOCALHOST']).allowed, true);
  });
  test('rejects a loopback host that is not listed', () => {
    const r = evaluateGate('127.0.0.1', ['localhost']);
    assert.equal(r.allowed, false);
    assert.match(r.reason, /not in allow-list/);
  });
  test('rejects everything when the allow-list is empty', () => {
    assert.equal(evaluateGate('127.0.0.1', []).allowed, false);
    assert.equal(evaluateGate('127.0.0.1', undefined).allowed, false);
  });
  test('denies non-loopback hosts even when exactly allow-listed (loopback pin)', () => {
    for (const host of ['example.com', '192.0.2.10', '10.0.0.1', 'sub.localhost', 'localhost.evil.example']) {
      const r = evaluateGate(host, [host]);
      assert.equal(r.allowed, false, host);
      assert.match(r.reason, /non-loopback/, host);
    }
  });
  test('wildcard entries never match', () => {
    assert.equal(evaluateGate('example.com', ['*.example.com']).allowed, false);
    assert.equal(evaluateGate('example.com', ['*']).allowed, false);
    assert.equal(evaluateGate('localhost', ['*.localhost']).allowed, false);
  });
  test('rejects injection-shaped and option-like hosts', () => {
    for (const bad of ['example.com;id', 'example.com$(id)', '--foo', 'a b', 'https://example.com/', '']) {
      assert.equal(evaluateGate(bad, [bad]).allowed, false, bad);
    }
  });
  test('IP literals can be allow-listed', () => {
    assert.equal(evaluateGate('127.0.0.1', ['127.0.0.1']).allowed, true);
    assert.equal(evaluateGate('::1', ['[::1]']).allowed, true);
  });
});

describe('isValidHost', () => {
  test('accepts hostnames and IPs, rejects junk', () => {
    assert.equal(isValidHost('sub.example.co.jp'), true);
    assert.equal(isValidHost('192.0.2.10'), true);
    assert.equal(isValidHost('-oProxyCommand=id'), false);
    assert.equal(isValidHost('exa mple.com'), false);
  });
});

describe('buildTestsslArgs (pure argv construction)', () => {
  test('builds an argv array targeting host:port with a JSON file', () => {
    assert.deepEqual(
      buildTestsslArgs({ host: '127.0.0.1', port: 443, jsonOut: '/tmp/out.json' }),
      ['--jsonfile', '/tmp/out.json', '--quiet', '127.0.0.1:443'],
    );
  });
  test('defaults port 443 and brackets IPv6 literals', () => {
    assert.deepEqual(buildTestsslArgs({ host: '::1' }), ['--quiet', '[::1]:443']);
  });
  test('every element is a standalone string (no shell joining)', () => {
    for (const a of buildTestsslArgs({ host: '127.0.0.1', jsonOut: '/tmp/o.json' })) {
      assert.equal(typeof a, 'string');
    }
  });
  test('invalid ports throw instead of reaching argv', () => {
    for (const port of [NaN, Infinity, 0, -1, 65536, 1.5, '443']) {
      assert.throws(() => buildTestsslArgs({ host: '127.0.0.1', port }), /port must be an integer in 1\.\.65535/, String(port));
    }
  });
});

describe('validateTestsslOutput (pure output check)', () => {
  test('accepts the fixture array verbatim', () => {
    const r = validateTestsslOutput(FIXTURE);
    assert.equal(r.ok, true);
    assert.deepEqual(r.records, FIXTURE);
  });
  test('accepts an empty array', () => {
    assert.equal(validateTestsslOutput([]).ok, true);
  });
  test('rejects non-arrays and malformed records', () => {
    assert.equal(validateTestsslOutput({ id: 'x' }).ok, false);
    assert.equal(validateTestsslOutput([{ finding: 'no id' }]).ok, false);
    assert.equal(validateTestsslOutput([{ id: 'x' }]).ok, false);
    assert.equal(validateTestsslOutput(['nope']).ok, false);
  });
});

describe('parseArgs', () => {
  test('parses repeated and comma-separated --allow values', () => {
    const o = parseArgs(['--host', 'a.example', '--allow', 'a.example,b.example', '--allow', 'c.example', '--port', '8443']);
    assert.equal(o.host, 'a.example');
    assert.deepEqual(o.allowedHosts, ['a.example', 'b.example', 'c.example']);
    assert.equal(o.port, 8443);
  });
  test('requires --host and a sane port', () => {
    assert.throws(() => parseArgs(['--allow', 'a.example']), /--host is required/);
    assert.throws(() => parseArgs(['--host', 'a.example', '--port', '0']), /1\.\.65535/);
  });
  test('NaN/Infinity/huge timeouts are rejected at CLI parse', () => {
    for (const v of ['abc', 'NaN', 'Infinity', '-Infinity', '0', '-1', '1.5', String(MAX_TIMEOUT_MS + 1), '999999999999']) {
      assert.throws(
        () => parseArgs(['--host', 'a.example', '--timeout-ms', v]),
        /--timeout-ms must be an integer in 1\.\.1800000/,
        v,
      );
    }
  });
  test('NaN/Infinity/huge max-buffer values are rejected at CLI parse', () => {
    for (const v of ['abc', 'NaN', 'Infinity', '0', '-1', '1.5', String(MAX_MAX_BUFFER_BYTES + 1), '999999999999']) {
      assert.throws(
        () => parseArgs(['--host', 'a.example', '--max-buffer-bytes', v]),
        /--max-buffer-bytes must be an integer in 1\.\.67108864/,
        v,
      );
    }
  });
  test('NaN/Infinity/out-of-range ports are rejected at CLI parse', () => {
    for (const v of ['abc', 'NaN', 'Infinity', '0', '-1', '65536', '1.5']) {
      assert.throws(
        () => parseArgs(['--host', 'a.example', '--port', v]),
        /--port must be an integer in 1\.\.65535/,
        v,
      );
    }
  });
  test('boundary timeout, buffer, and port values parse', () => {
    const o = parseArgs([
      '--host', 'a.example',
      '--timeout-ms', String(MAX_TIMEOUT_MS),
      '--max-buffer-bytes', String(MAX_MAX_BUFFER_BYTES),
      '--port', '65535',
    ]);
    assert.equal(o.timeoutMs, MAX_TIMEOUT_MS);
    assert.equal(o.maxBufferBytes, MAX_MAX_BUFFER_BYTES);
    assert.equal(o.port, 65535);
  });
});

describe('runTestssl (fake executor)', () => {
  test('allowed loopback host: executes once with array argv and returns records', async () => {
    const { calls, execImpl } = fakeExec();
    const r = await runTestssl({
      host: '127.0.0.1', allowedHosts: ['127.0.0.1'],
      execImpl, locateImpl: () => '/fake/testssl.sh',
    });
    assert.equal(r.status, 'ok');
    assert.deepEqual(r.records, FIXTURE);
    assert.equal(calls.length, 1);
    assert.equal(calls[0].command, '/fake/testssl.sh');
    assert.ok(Array.isArray(calls[0].args));
    assert.ok(calls[0].args.includes('127.0.0.1:443'));
    assert.ok(calls[0].timeoutMs > 0);
    assert.ok(calls[0].maxBufferBytes > 0);
  });

  test('denied host: rejected before any execution', async () => {
    const { calls, execImpl } = fakeExec();
    const r = await runTestssl({
      host: 'evil.example', allowedHosts: ['example.com'],
      execImpl, locateImpl: () => '/fake/testssl.sh',
    });
    assert.equal(r.status, 'rejected');
    assert.equal(calls.length, 0);
  });

  test('non-loopback allow-listed host: rejected before binary lookup and execution', async () => {
    const { calls, execImpl } = fakeExec();
    let locateCalls = 0;
    const r = await runTestssl({
      host: 'example.com', allowedHosts: ['example.com'],
      execImpl, locateImpl: () => { locateCalls += 1; return '/fake/testssl.sh'; },
    });
    assert.equal(r.status, 'rejected');
    assert.match(r.reason, /non-loopback/);
    assert.equal(locateCalls, 0);
    assert.equal(calls.length, 0);
  });

  test('missing binary: not-installed, no execution, no fallback', async () => {
    const { calls, execImpl } = fakeExec();
    const r = await runTestssl({
      host: '127.0.0.1', allowedHosts: ['127.0.0.1'],
      execImpl, locateImpl: () => null,
    });
    assert.equal(r.status, 'not-installed');
    assert.equal(calls.length, 0);
  });

  test('gate is checked before binary lookup (denied + missing = rejected)', async () => {
    const { execImpl } = fakeExec();
    const r = await runTestssl({
      host: 'evil.example', allowedHosts: ['example.com'],
      execImpl, locateImpl: () => null,
    });
    assert.equal(r.status, 'rejected');
  });

  test('NaN/Infinity/huge timeoutMs is rejected before any execution', async () => {
    for (const timeoutMs of [NaN, Infinity, -Infinity, 0, -1, 1.5, MAX_TIMEOUT_MS + 1, Number.MAX_SAFE_INTEGER]) {
      const { calls, execImpl } = fakeExec();
      const r = await runTestssl({
        host: '127.0.0.1', allowedHosts: ['127.0.0.1'], timeoutMs,
        execImpl, locateImpl: () => '/fake/testssl.sh',
      });
      assert.equal(r.status, 'rejected', String(timeoutMs));
      assert.match(r.reason, /timeoutMs must be an integer in 1\.\.1800000/, String(timeoutMs));
      assert.equal(calls.length, 0, String(timeoutMs));
    }
  });

  test('NaN/Infinity/huge maxBufferBytes is rejected before any execution', async () => {
    for (const maxBufferBytes of [NaN, Infinity, -Infinity, 0, -1, 1.5, MAX_MAX_BUFFER_BYTES + 1, Number.MAX_SAFE_INTEGER]) {
      const { calls, execImpl } = fakeExec();
      const r = await runTestssl({
        host: '127.0.0.1', allowedHosts: ['127.0.0.1'], maxBufferBytes,
        execImpl, locateImpl: () => '/fake/testssl.sh',
      });
      assert.equal(r.status, 'rejected', String(maxBufferBytes));
      assert.match(r.reason, /maxBufferBytes must be an integer/, String(maxBufferBytes));
      assert.equal(calls.length, 0, String(maxBufferBytes));
    }
  });

  test('NaN/Infinity/out-of-range port is rejected before any execution', async () => {
    for (const port of [NaN, Infinity, 0, -1, 65536, 1.5]) {
      const { calls, execImpl } = fakeExec();
      const r = await runTestssl({
        host: '127.0.0.1', allowedHosts: ['127.0.0.1'], port,
        execImpl, locateImpl: () => '/fake/testssl.sh',
      });
      assert.equal(r.status, 'rejected', String(port));
      assert.match(r.reason, /port must be an integer in 1\.\.65535/, String(port));
      assert.equal(calls.length, 0, String(port));
    }
  });

  test('boundary timeoutMs/maxBufferBytes values run', async () => {
    const { calls, execImpl } = fakeExec();
    const r = await runTestssl({
      host: '127.0.0.1', allowedHosts: ['127.0.0.1'],
      timeoutMs: MAX_TIMEOUT_MS, maxBufferBytes: MAX_MAX_BUFFER_BYTES, port: 65535,
      execImpl, locateImpl: () => '/fake/testssl.sh',
    });
    assert.equal(r.status, 'ok');
    assert.equal(calls[0].timeoutMs, MAX_TIMEOUT_MS);
    assert.equal(calls[0].maxBufferBytes, MAX_MAX_BUFFER_BYTES);
    assert.ok(calls[0].args.includes('127.0.0.1:65535'));
  });

  test('timeout and malformed output surface as failed', async () => {
    const timeoutExec = async () => ({ exitCode: null, stdout: '', stderr: '', timedOut: true, overflow: false });
    const r1 = await runTestssl({
      host: '127.0.0.1', allowedHosts: ['127.0.0.1'],
      execImpl: timeoutExec, locateImpl: () => '/fake/testssl.sh',
    });
    assert.equal(r1.status, 'failed');
    assert.match(r1.reason, /timed out/);

    const badExec = async () => ({ exitCode: 0, stdout: 'not json', stderr: '', timedOut: false, overflow: false });
    const r2 = await runTestssl({
      host: '127.0.0.1', allowedHosts: ['127.0.0.1'],
      execImpl: badExec, locateImpl: () => '/fake/testssl.sh',
    });
    assert.equal(r2.status, 'failed');
    assert.match(r2.reason, /not valid JSON/);
  });
});

describe('runSerial', () => {
  test('processes targets strictly one at a time, in order', async () => {
    const order = [];
    let active = 0;
    let maxActive = 0;
    const execImpl = async ({ args }) => {
      active += 1;
      maxActive = Math.max(maxActive, active);
      order.push(args.at(-1));
      await new Promise((res) => setTimeout(res, 5));
      active -= 1;
      return { exitCode: 0, stdout: JSON.stringify(FIXTURE), stderr: '', timedOut: false, overflow: false };
    };
    const results = await runSerial(['127.0.0.1', 'localhost'], {
      allowedHosts: ['127.0.0.1', 'localhost'],
      execImpl, locateImpl: () => '/fake/testssl.sh',
    });
    assert.deepEqual(results.map((r) => r.status), ['ok', 'ok']);
    assert.deepEqual(order, ['127.0.0.1:443', 'localhost:443']);
    assert.equal(maxActive, 1);
  });
});

describe('runTestssl shared policy (classifyTarget, fail-closed)', () => {
  const base = { host: '127.0.0.1', allowedHosts: ['127.0.0.1'], locateImpl: () => '/fake/testssl.sh' };

  test('throwing classifier rejects fail-closed before any execution', async () => {
    const { calls, execImpl } = fakeExec();
    const r = await runTestssl({
      ...base, execImpl,
      classifyImpl: () => { throw new Error('SECURI_OWN_HOST is not set'); },
    });
    assert.equal(r.status, 'rejected');
    assert.match(r.reason, /shared policy check failed/);
    assert.equal(calls.length, 0);
  });

  test('refused classification rejects even when the local allow-list passes', async () => {
    const { calls, execImpl } = fakeExec();
    const r = await runTestssl({
      ...base, execImpl,
      classifyImpl: () => ({ kind: 'refused' }),
    });
    assert.equal(r.status, 'rejected');
    assert.match(r.reason, /shared policy denied host: refused/);
    assert.equal(calls.length, 0);
  });

  test('malformed classifier results reject fail-closed', async () => {
    for (const classifyImpl of [() => null, () => ({}), () => 'lab']) {
      const { calls, execImpl } = fakeExec();
      const r = await runTestssl({ ...base, execImpl, classifyImpl });
      assert.equal(r.status, 'rejected', String(classifyImpl));
      assert.match(r.reason, /shared policy/, String(classifyImpl));
      assert.equal(calls.length, 0, String(classifyImpl));
    }
  });

  test('lab classification runs; real classifyTarget allows loopback and refuses other hosts', async () => {
    const okExec = fakeExec();
    const ok = await runTestssl({
      ...base, execImpl: okExec.execImpl,
      classifyImpl: () => ({ kind: 'lab' }),
    });
    assert.equal(ok.status, 'ok');

    const realExec = fakeExec();
    const loopback = await runTestssl({ ...base, execImpl: realExec.execImpl });
    assert.equal(loopback.status, 'ok');
    assert.equal(realExec.calls.length, 1);

    const refusedExec = fakeExec();
    const refused = await runTestssl({
      host: 'example.com', allowedHosts: ['example.com'],
      execImpl: refusedExec.execImpl, locateImpl: () => '/fake/testssl.sh',
    });
    assert.equal(refused.status, 'rejected');
    // The local loopback pin fires before the shared-policy consult.
    assert.match(refused.reason, /non-loopback/);
    assert.equal(refusedExec.calls.length, 0);
  });
});
