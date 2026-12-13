import assert from 'node:assert/strict';
import { EventEmitter } from 'node:events';
import { test } from 'node:test';
import { cspDirectiveNames, runPassiveAudit, summarizeCookieAttributes, validatePassiveTarget } from '../src/web-passive.mjs';

const allowedHosts = ['owner.example'];
const target = 'https://owner.example/';
const dnsWith = (...addresses) => () => ({ resolve4: async () => addresses, cancel() {} });

function mockRequest({ httpStatus, headers, socket }, inspect) {
  return (options, callback) => {
    inspect?.(options);
    const req = new EventEmitter();
    req.end = () => callback({ statusCode: httpStatus, headers, socket, destroy() {} });
    return req;
  };
}

test('canonicalizes only explicitly registered HTTPS root hostnames', () => {
  assert.equal(validatePassiveTarget('HTTPS://OWNER.EXAMPLE:443', allowedHosts), target);
  for (const raw of [
    'https://owner.example/./', 'https://owner.example/?', 'https://owner.example/#',
    'https://owner.example\\', 'https://owner.example/\n', 'https://owner.example:8443',
    'https://name:pass@owner.example', 'https://owner.example./', 'https://127.0.0.1/',
    'https://127.0.0.0x1/', 'https://[::1]/', 'http://owner.example/',
  ]) {
    assert.throws(() => validatePassiveTarget(raw, allowedHosts), { code: 'invalid-target' });
  }
  for (const raw of ['https://sub.owner.example/', 'https://owner.example.other/']) {
    assert.throws(() => validatePassiveTarget(raw, allowedHosts), { code: 'host-not-allowed' });
  }
  assert.throws(() => validatePassiveTarget(target), { code: 'host-not-allowed' });
});

test('blocks nonpublic or missing records before making any HTTPS request', async () => {
  for (const addresses of [
    [], ['127.0.0.1'], ['0.0.0.0'], ['169.254.169.254'], ['172.16.0.1'],
    ['100.100.100.200'], ['::ffff:8.8.8.8'], ['192.0.2.1'], ['255.255.255.255'],
    ['8.8.8.8', '10.0.0.1'], ['8.8.8.8', '192.168.1.1'], ['198.18.0.1'],
  ]) {
    await assert.rejects(runPassiveAudit(target, {
      allowedHosts,
      makeResolver: dnsWith(...addresses),
      httpsRequest() { assert.fail('HTTPS request must not be made'); },
    }), { code: 'address-not-allowed' });
  }
});

test('one HEAD connects to the pinned public IPv4 with the approved TLS and HTTP hostname', async () => {
  const phases = [];
  let requests = 0;
  let destroyed = false;
  let observedTls;
  const result = await runPassiveAudit(target, {
    allowedHosts, observeHttpRedirect: false,
    onProgress: (phase) => phases.push(phase),
    onTls: (value) => { observedTls = value; },
    makeResolver: () => ({ cancel() {}, async resolve4(host) {
      assert.equal(host, 'owner.example');
      return ['8.8.8.8'];
    } }),
    httpsRequest(options, callback) {
      requests += 1;
      assert.equal(options.hostname, '8.8.8.8');
      assert.equal(options.servername, 'owner.example');
      assert.deepEqual(options.headers, { host: 'owner.example', connection: 'close' });
      assert.equal(options.agent, false);
      assert.equal(options.rejectUnauthorized, true);
      assert.equal(options.checkServerIdentity('8.8.8.8', { subjectaltname: 'DNS:owner.example' }), undefined);
      assert.equal(options.checkServerIdentity('8.8.8.8', { subjectaltname: 'IP Address:8.8.8.8' })?.code, 'ERR_TLS_CERT_ALTNAME_INVALID');
      assert.equal(options.path, '/');
      assert.equal(options.port, 443);
      assert.equal(options.method, 'HEAD');
      const req = new EventEmitter();
      req.end = () => callback({
        statusCode: 200,
        socket: {
          authorized: true,
          getProtocol: () => 'TLSv1.3',
          getCipher: () => ({ standardName: 'TLS_AES_128_GCM_SHA256', name: 'TLS_AES_128_GCM_SHA256' }),
          getPeerX509Certificate: () => ({
            checkHost: (_host, options) => options.subject === 'never' ? '*.owner.example' : undefined,
            raw: Buffer.from('30123000300b06092a864886f70d01010b030100', 'hex'),
          }),
          getPeerCertificate: () => ({
            issuer: { CN: '\u202eTest CA' },
            valid_to: new Date(Date.now() + 92.5 * 86400_000).toUTCString(),
          }),
        },
        headers: {
          'content-security-policy': "default-src self; script-src 'nonce-hide-this-value'; frame-ancestors 'none'",
          'strict-transport-security': 'max-age=31536000',
          'referrer-policy': 'unrecognized-value',
          'set-cookie': ['private-cookie-key=never-render-this'],
        },
        destroy() { destroyed = true; },
      });
      return req;
    },
  });
  assert.equal(requests, 1);
  assert.equal(observedTls.matchedDnsSan, '*.owner.example');
  assert.equal(observedTls.signatureAlgorithm, 'RSA-SHA256');
  assert.equal(destroyed, true);
  assert.deepEqual(phases, ['resolving', 'requesting', 'evaluating']);
  assert.equal(result.target, target);
  assert.ok(Number.isFinite(Date.parse(result.observedAt)));
  assert.equal(result.httpStatus, 200);
  assert.deepEqual(result.checks.map(({ id, status }) => [id, status]), [
    ['hsts', 'observed'], ['csp', 'observed'], ['nosniff', 'missing'], ['referrer', 'review'],
    ['cookie-flags', 'review'], ['https-redirect', 'unverified'],
    ['tls-certificate', 'observed'], ['tls-negotiated', 'observed'],
  ]);
  assert.match(result.checks[0].observedValue, /max-age=31536000/);
  assert.match(result.checks[1].observedValue, /script-src/);
  assert.match(result.checks.find(check => check.id === 'tls-certificate').observedValue, /発行元: Test CA.*残り 92 日/);
  assert.equal(result.checks.find(check => check.id === 'tls-negotiated').observedValue, 'TLSv1.3 / 暗号スイート TLS_AES_128_GCM_SHA256');
  assert.ok(result.checks.every(check => check.criterion && check.verify));
  assert.doesNotMatch(JSON.stringify(result), /private-cookie-key|never-render-this|unrecognized-value|hide-this-value/);
});

test('reports aggregate cookie flags from the original response without inferring HttpOnly requirements', async () => {
  const headerValues = [
    'hidden-cookie-a=opaque-fixture-a; Secure; HttpOnly; SameSite = LaX; Expires=Wed, 09 Jun 2027 10:18:14 GMT; Path=/private-fixture-path; Domain=private-fixture-domain.example',
    'hidden-cookie-b=opaque-fixture-b; Secure; SameSite=Strict; Max-Age=987654321',
    'hidden-cookie-c=opaque-fixture-c; Secure-extra; HttpOnly-extra; SameSite=None',
    'hidden-cookie-d=opaque-fixture-d; Secure; HttpOnly; SameSite=Lax; SameSite=unrecognized-value',
  ];
  for (const [headers, expected] of [
    [headerValues, 'review'],
    [headerValues[1], 'observed'],
  ]) {
    let httpsCalls = 0;
    const result = await runPassiveAudit(target, {
      allowedHosts, observeHttpRedirect: false, makeResolver: dnsWith('8.8.8.8'),
      httpsRequest: mockRequest({ httpStatus: 200, headers: { 'set-cookie': headers } }, () => { httpsCalls += 1; }),
    });
    const cookie = result.checks.find(check => check.id === 'cookie-flags');
    assert.equal(httpsCalls, 1);
    assert.equal(cookie.category, 'cookies');
    assert.equal(cookie.scoreable, false);
    assert.equal(cookie.status, expected);
    assert.match(cookie.criterion, /HttpOnly.*用途/);
    if (expected === 'review') {
      assert.match(cookie.observedValue, /Set-Cookie 4 件/);
      assert.match(cookie.observedValue, /Secure なし 1\/4 件/);
      assert.match(cookie.observedValue, /HttpOnly なし 2\/4 件/);
      assert.match(cookie.observedValue, /SameSite の有効値なし 1\/4 件/);
      assert.match(cookie.observedValue, /SameSite=None かつ Secure なし 1\/4 件/);
      for (const label of ['Domain', 'Path', 'Expires', 'Max-Age']) {
        assert.ok(cookie.observedValue.includes(label + ' の値を記載 1/4 件'));
      }
    } else {
      assert.match(cookie.observedValue, /HttpOnly なし 1\/1 件/);
    }
    assert.doesNotMatch(JSON.stringify(result), /hidden-cookie-|opaque-fixture-|unrecognized-value|private-fixture-|10:18:14|987654321/);
  }
});

test('distinguishes no Set-Cookie from an unverified response and observes headers actually received on a redirect', async () => {
  for (const [httpStatus, headers, expected, observedValue] of [
    [200, {}, 'not-applicable', /^Set-Cookie 0 件$/],
    [302, {}, 'unverified', /^HTTP 302$/],
    [302, { 'set-cookie': ['private-cookie-key=never-render-this'] }, 'review', /^HTTP 302 \/ Set-Cookie 1 件/],
    [200, { 'set-cookie': ['private-malformed-header; Secure; SameSite=Lax'] }, 'unverified', /^Set-Cookie 1 件 \/ 判読不能 1 件$/],
  ]) {
    const result = await runPassiveAudit(target, {
      allowedHosts, observeHttpRedirect: false, makeResolver: dnsWith('8.8.8.8'),
      httpsRequest: mockRequest({ httpStatus, headers }),
    });
    const cookie = result.checks.find(check => check.id === 'cookie-flags');
    assert.equal(cookie.status, expected);
    assert.match(cookie.observedValue, observedValue);
    assert.doesNotMatch(JSON.stringify(result), /private-cookie-key|never-render-this|private-malformed-header/);
  }
});

test('redirect is reported without requesting or displaying its destination', async () => {
  let requests = 0;
  const result = await runPassiveAudit(target, {
    allowedHosts, observeHttpRedirect: false,
    makeResolver: dnsWith('8.8.8.8'),
    httpsRequest: mockRequest(
      { httpStatus: 302, headers: { location: 'https://unregistered.example/secret' } },
      () => { requests += 1; },
    ),
  });
  assert.equal(requests, 1);
  assert.equal(result.checks[0].status, 'unverified');
  assert.doesNotMatch(JSON.stringify(result), /unregistered\.example|secret/);
});

test('DNS and transport failures surface bounded messages instead of propagating raw errors', async () => {
  await assert.rejects(runPassiveAudit(target, {
    allowedHosts,
    makeResolver: () => ({ cancel() {}, async resolve4() { throw new Error('local DNS details'); } }),
  }), { code: 'dns-unavailable' });
  await assert.rejects(runPassiveAudit(target, {
    allowedHosts, observeHttpRedirect: false,
    makeResolver: dnsWith('8.8.8.8'),
    httpsRequest() {
      const req = new EventEmitter();
      req.end = () => req.emit('error', new Error('sensitive transport details'));
      return req;
    },
  }), { code: 'https-unavailable' });
});


test('HTTP redirect observation uses only the original host and public IPv4 and never follows Location', async () => {
  for (const [location, expected] of [
    ['https://owner.example/somewhere?private-marker=1', 'observed'],
    ['https://owner.example:8443/somewhere?private-marker=1', 'review'],
    ['https://unregistered.example/somewhere?private-marker=1', 'review'],
    ['https://user:password@owner.example/', 'review'],
  ]) {
    let httpCalls = 0;
    let httpsCalls = 0;
    const report = await runPassiveAudit(target, {
      allowedHosts,
      makeResolver: dnsWith('8.8.8.8'),
      httpsRequest: mockRequest({ httpStatus: 200, headers: {} }, () => { httpsCalls += 1; }),
      httpRequest: mockRequest({ httpStatus: 308, headers: { location } }, (options) => {
        httpCalls += 1;
        assert.equal(options.hostname, '8.8.8.8');
        assert.equal(options.port, 80);
        assert.equal(options.path, '/');
        assert.equal(options.method, 'HEAD');
        assert.deepEqual(options.headers, { host: 'owner.example', connection: 'close' });
      }),
    });
    assert.equal(httpCalls, 1);
    assert.equal(httpsCalls, 1);
    const redirect = report.checks.find(check => check.id === 'https-redirect');
    assert.equal(redirect.status, expected);
    assert.equal(redirect.priority, undefined);
    assert.doesNotMatch(JSON.stringify(report), /private-marker|unregistered\.example|password/);
  }
});

test('identifies a plain HTTP success as P1 even if the HTTPS transport failed generically', async () => {
  const result = await runPassiveAudit(target, {
    allowedHosts, makeResolver: dnsWith('8.8.8.8'),
    httpsRequest() {
      const req = new EventEmitter();
      req.end = () => req.emit('error', Object.assign(new Error('private transport detail'), { code: 'ECONNREFUSED' }));
      return req;
    },
    httpRequest: mockRequest({
      httpStatus: 200, headers: { 'set-cookie': ['private-cookie-key=never-render-this'] },
    }),
  });
  const redirect = result.checks.find(check => check.id === 'https-redirect');
  assert.equal(redirect.status, 'review');
  assert.equal(redirect.priority, 'P1');
  assert.match(redirect.evidence, /平文 HTTP/);
  for (const id of ['tls-certificate', 'tls-negotiated', 'cookie-flags']) {
    const check = result.checks.find(candidate => candidate.id === id);
    assert.equal(check.status, 'unverified');
    assert.equal(check.priority, undefined);
  }
  assert.doesNotMatch(JSON.stringify(result), /private transport detail|private-cookie-key|never-render-this/);
});

test('optional HTML observation uses one pinned GET and only returns a complete bounded UTF-8 HTML document', async () => {
  const document = '<html><title>Demo</title></html>';
  for (const [httpStatus, headers, body, expected] of [
    [200, { 'content-type': 'text/html; charset=utf-8' }, document, document],
    [200, { 'content-type': 'text/html; charset=shift_jis' }, document, null],
    [200, { 'content-type': 'text/html', 'content-encoding': 'gzip' }, document, null],
    [200, { 'content-type': 'text/html', 'content-length': '524289' }, document, null],
    [200, { 'content-type': 'text/html' }, 'x'.repeat(524289), null],
    [302, { 'content-type': 'text/html', location: 'https://unregistered.example/' }, document, null],
  ]) {
    let captured;
    let requests = 0;
    const result = await runPassiveAudit(target, {
      allowedHosts,
      makeResolver: dnsWith('8.8.8.8'),
      observeHttpRedirect: false,
      includeHtml: true,
      onHtml(value) { captured = value; },
      httpsRequest(options, callback) {
        requests += 1;
        assert.equal(options.method, 'GET');
        assert.equal(options.hostname, '8.8.8.8');
        assert.equal(options.headers['accept-encoding'], 'identity');
        const req = new EventEmitter();
        req.end = () => callback({
          statusCode: httpStatus, complete: true, destroy() {},
          headers: { ...headers, 'set-cookie': ['private-get-cookie=opaque-GET; Secure; SameSite=Lax'] },
          async *[Symbol.asyncIterator]() { yield Buffer.from(body); },
        });
        return req;
      },
    });
    assert.equal(requests, 1);
    assert.equal(captured, expected);
    assert.equal(result.httpStatus, httpStatus);
    assert.equal(result.html, undefined);
    const cookie = result.checks.find(check => check.id === 'cookie-flags');
    assert.equal(cookie.status, 'observed');
    assert.match(cookie.source, /GET/);
    assert.doesNotMatch(JSON.stringify(result), /<html>|unregistered\.example|private-get-cookie|opaque-GET/);
  }
});

test('uses only a safe cipher suite name from the already verified TLS connection', async () => {
  const standardName = 'TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256';
  const name = 'ECDHE-RSA-AES128-GCM-SHA256';
  for (const [authorized, cipher, expected, calls] of [
    [true, { standardName, name }, standardName, 1],
    [true, { standardName: 'TLS_<PRIVATE>', name }, name, 1],
    [true, { standardName: 'TLS_PRIVATE\nNAME', name: 'P'.repeat(97) }, '未確認', 1],
    [false, { standardName, name }, '未確認', 0],
  ]) {
    let reads = 0;
    const result = await runPassiveAudit(target, {
      allowedHosts, observeHttpRedirect: false, makeResolver: dnsWith('8.8.8.8'),
      httpsRequest: mockRequest({
        httpStatus: 200, headers: {}, socket: {
          authorized, getProtocol: () => 'TLSv1.2', getCipher() { reads += 1; return cipher; },
        },
      }),
    });
    assert.equal(reads, calls);
    const negotiation = result.checks.find(check => check.id === 'tls-negotiated');
    assert.equal(negotiation.observedValue, `TLSv1.2 / 暗号スイート ${expected}`);
    assert.match(negotiation.evidence, /1 回の接続/);
    assert.doesNotMatch(JSON.stringify(result), /PRIVATE|P{97}/);
  }
});


test('certificate validation failures are reported without accepting invalid HTTPS or retaining raw errors', async () => {
  const result = await runPassiveAudit(target, {
    allowedHosts, observeHttpRedirect: false, makeResolver: dnsWith('8.8.8.8'),
    httpsRequest(options) {
      assert.equal(options.rejectUnauthorized, true);
      const req = new EventEmitter();
      req.end = () => req.emit('error', Object.assign(new Error('raw error'), { code: 'CERT_HAS_EXPIRED' }));
      return req;
    },
  });
  assert.equal(result.httpStatus, null);
  assert.equal(result.checks[0].status, 'unverified');
  assert.match(result.checks[0].observedValue, /HTTPS 応答なし/);
  const certificate = result.checks.find(check => check.id === 'tls-certificate');
  assert.equal(certificate.status, 'review');
  assert.equal(certificate.priority, 'P1');
  assert.match(certificate.observedValue, /期限切れ/);
  assert.match(certificate.evidence, /検証で接続を拒否/);
  assert.equal(result.checks.find(check => check.id === 'cookie-flags').status, 'unverified');
  assert.doesNotMatch(JSON.stringify(result), /raw error/);
});

test('every passive check is tagged as static analysis and the HTML callback receives only a derived upgrade flag', async () => {
  for (const [httpStatus, csp, expected] of [
    [200, "default-src 'self'; upgrade-insecure-requests; script-src 'nonce-private-nonce'", true],
    [200, "default-src 'self', UPGRADE-INSECURE-REQUESTS", true],
    [200, "default-src 'self'; script-src 'nonce-private-upgrade-insecure-requests'", false],
    [200, undefined, false],
    [302, 'upgrade-insecure-requests', null],
  ]) {
    const received = [];
    const result = await runPassiveAudit(target, {
      allowedHosts, makeResolver: dnsWith('8.8.8.8'), includeHtml: true,
      onHtml: (...args) => { received.push(args); },
      httpsRequest: mockRequest({ httpStatus, headers: { 'content-type': 'text/html', ...(csp && { 'content-security-policy': csp }) } }),
      httpRequest: mockRequest({ httpStatus: 301, headers: { location: target } }),
    });
    assert.deepEqual(received, [[null, { upgradeInsecureRequests: expected }]]);
    assert.ok(result.checks.length > 0);
    assert.ok(result.checks.every((check) => check.analysis === 'static'), JSON.stringify(result.checks.map(({ id, analysis }) => [id, analysis])));
    assert.doesNotMatch(JSON.stringify(result), /private-nonce|private-upgrade/);
  }
});

test('CSP directive names are read without their values', () => {
  assert.deepEqual([...cspDirectiveNames("Default-Src 'self' https://hidden.example; upgrade-insecure-requests, script-src 'nonce-x'")],
    ['default-src', 'upgrade-insecure-requests', 'script-src']);
  assert.deepEqual([...cspDirectiveNames(undefined)], []);
  assert.deepEqual([...cspDirectiveNames("script-src 'upgrade-insecure-requests'")], ['script-src']);
});

test('the cookie attribute summary is shared with dynamic results and the Set-Cookie check states its static scope', async () => {
  const summary = summarizeCookieAttributes([
    { secure: true, httpOnly: false, sameSite: 'none' }, null, { secure: false, httpOnly: true, sameSite: null },
  ], { label: 'Cookie' });
  assert.deepEqual(summary, {
    status: 'review', parsed: 2,
    observations: ['Cookie 3 件', '判読不能 1 件', 'Secure なし 1/2 件', 'HttpOnly なし 1/2 件', 'SameSite の有効値なし 1/2 件', 'SameSite=None かつ Secure なし 0/2 件'],
  });
  assert.equal(summarizeCookieAttributes([null]).status, 'unverified');
  assert.equal(summarizeCookieAttributes([{ secure: true, httpOnly: true, sameSite: 'lax' }]).status, 'observed');
  for (const headers of [{}, { 'set-cookie': ['opaque-name=opaque-value; Secure; HttpOnly; SameSite=Lax'] }]) {
    const result = await runPassiveAudit(target, {
      allowedHosts, observeHttpRedirect: false, makeResolver: dnsWith('8.8.8.8'), httpsRequest: mockRequest({ httpStatus: 200, headers }),
    });
    const cookie = result.checks.find((check) => check.id === 'cookie-flags');
    assert.equal(cookie.analysis, 'static');
    assert.match(cookie.source, /^静的解析（.+Set-Cookie。スクリプトは実行していません）$/);
    assert.match(cookie.evidence, /document\.cookie.+未確認/);
    assert.doesNotMatch(JSON.stringify(result), /opaque-/);
  }
});

test('an unresponsive resolver cannot stall the passive diagnosis even when cancel fails', async () => {
  await assert.rejects(runPassiveAudit('https://owner.example/', {
    allowedHosts: ['owner.example'],
    dnsTimeoutMs: 10,
    makeResolver: () => ({ resolve4: () => new Promise(() => {}), cancel() { throw new Error('fixture'); } }),
    httpsRequest: () => assert.fail('HTTPS must not run without a validated address'),
  }), { code: 'dns-unavailable' });
});
