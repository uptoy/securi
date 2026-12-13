import { test } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import tls from 'node:tls';
import { spawnSync } from 'node:child_process';
import { EventEmitter } from 'node:events';
import { Readable } from 'node:stream';
import { mkdir, mkdtemp, readFile, rm } from 'node:fs/promises';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { fetchPage, probeCert, probeDns, probeHttpRedirect, fetchScripts, logEntry } from '../src/probe.mjs';

// 通信はすべて 127.0.0.1 のポート 0（自動割当）のテスト用サーバーに対して行う。
// 第三者の名前は .invalid（予約済みで解決されない）だけを使い、対象（Juice Shop・自社）には接続しない。
// 一時ファイルは out/_a7/test-tmp/ の下に作り、終了時に消す（system の /tmp は使わない）。
const TMP_ROOT = fileURLToPath(new URL('../out/_a7/test-tmp/', import.meta.url));
const LAB = ['lab'];
const OPENSSL = '/usr/bin/openssl';

async function makeTmp(prefix) {
  await mkdir(TMP_ROOT, { recursive: true });
  return mkdtemp(join(TMP_ROOT, prefix));
}

async function startServer(handler) {
  const hits = [];
  const server = http.createServer((req, res) => {
    hits.push(req.url);
    handler(req, res);
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();
  return {
    base: `http://127.0.0.1:${port}`,
    port,
    hits,
    close: () =>
      new Promise((resolve) => {
        server.closeAllConnections();
        server.close(() => resolve());
      }),
  };
}

// ---- fetchPage ----

test('fetchPage: 同じホストの通常の応答を取得し、通信ログに 1 件残す', { timeout: 10000 }, async (t) => {
  const srv = await startServer((req, res) => {
    res.writeHead(200, { 'content-type': 'text/html; charset=utf-8', 'x-test': 'yes' });
    res.end('<p>hi</p>');
  });
  t.after(() => srv.close());
  const log = [];
  const page = await fetchPage(`${srv.base}/`, { log, allowKinds: LAB });
  assert.equal(page.status, 200);
  assert.equal(page.body, '<p>hi</p>');
  assert.equal(page.finalUrl, `${srv.base}/`);
  assert.equal(page.headers['x-test'], 'yes');
  assert.equal(log.length, 1);
  assert.equal(log[0].status, 200);
  assert.equal(log[0].bytes, 9);
});

test('fetchPage: 同じホスト内の転送は 2 回まで追い、最終の応答を返す', { timeout: 10000 }, async (t) => {
  const srv = await startServer((req, res) => {
    if (req.url === '/a') {
      res.writeHead(302, { location: '/b' });
      return res.end();
    }
    if (req.url === '/b') {
      res.writeHead(301, { location: '/c' });
      return res.end();
    }
    res.writeHead(200, { 'content-type': 'text/plain' });
    res.end('final');
  });
  t.after(() => srv.close());
  const log = [];
  const page = await fetchPage(`${srv.base}/a`, { log, allowKinds: LAB });
  assert.equal(page.body, 'final');
  assert.equal(page.finalUrl, `${srv.base}/c`);
  assert.equal(log.length, 3);
});

test('fetchPage: 転送は 2 回までで、3 回目の転送は上限として拒否し、要求は 3 回で止める', { timeout: 10000 }, async (t) => {
  const next = { '/a': '/b', '/b': '/c', '/c': '/d' };
  const srv = await startServer((req, res) => {
    if (next[req.url]) {
      res.writeHead(302, { location: next[req.url] });
      return res.end();
    }
    res.writeHead(200);
    res.end('never');
  });
  t.after(() => srv.close());
  await assert.rejects(fetchPage(`${srv.base}/a`, { log: [], allowKinds: LAB }), /上限/);
  assert.deepEqual(srv.hits, ['/a', '/b', '/c']);
});

test('fetchPage: 別のホスト名への転送（同じ 127.0.0.1 でも localhost 名）は要求せず拒否する', { timeout: 10000 }, async (t) => {
  const srv = await startServer((req, res) => {
    const port = req.headers.host.split(':')[1];
    res.writeHead(302, { location: `http://localhost:${port}/other` });
    res.end();
  });
  t.after(() => srv.close());
  await assert.rejects(fetchPage(`${srv.base}/a`, { log: [], allowKinds: LAB }), /別のホスト/);
  assert.deepEqual(srv.hits, ['/a'], 'localhost 名への要求が出ている');
});

test('fetchPage: 検証範囲の外（.invalid の名前）への転送は、要求する前に拒否する', { timeout: 10000 }, async (t) => {
  const srv = await startServer((req, res) => {
    res.writeHead(302, { location: 'https://example.invalid/x' });
    res.end();
  });
  t.after(() => srv.close());
  await assert.rejects(fetchPage(`${srv.base}/a`, { log: [], allowKinds: LAB }), /拒否/);
  assert.deepEqual(srv.hits, ['/a']);
});

test('fetchPage: 本文は maxBytes で打ち切り、打ち切ったことを返す（無限に続く応答を読み切らない）', { timeout: 10000 }, async (t) => {
  const chunk = 'a'.repeat(65536);
  const srv = await startServer((req, res) => {
    res.writeHead(200, { 'content-type': 'text/plain' });
    let closed = false;
    res.on('close', () => {
      closed = true;
    });
    const pump = () => {
      while (!closed) {
        if (!res.write(chunk)) {
          res.once('drain', pump);
          return;
        }
      }
    };
    pump();
  });
  t.after(() => srv.close());
  const started = Date.now();
  const log = [];
  const page = await fetchPage(`${srv.base}/big`, { log, allowKinds: LAB, maxBytes: 100_000 });
  assert.equal(page.body.length, 100_000);
  assert.equal(page.truncated, true);
  assert.equal(log[0].bytes, 100_000);
  assert.ok(Date.now() - started < 5000, `経過 ${Date.now() - started} ms`);
});

test('fetchPage: 本文を読んでいる途中でも timeoutMs を超えたら打ち切る（ゆっくり流す応答）', { timeout: 15000 }, async (t) => {
  const srv = await startServer((req, res) => {
    res.writeHead(200, { 'content-type': 'text/plain' });
    res.write('x');
    const timer = setInterval(() => {
      if (!res.destroyed) res.write('x');
    }, 100);
    res.on('close', () => clearInterval(timer));
  });
  t.after(() => srv.close());
  const started = Date.now();
  await assert.rejects(fetchPage(`${srv.base}/slow`, { log: [], allowKinds: LAB, timeoutMs: 300, maxBytes: 2_000_000 }));
  assert.ok(Date.now() - started < 5000, `経過 ${Date.now() - started} ms`);
});

// ---- probeHttpRedirect ----

test('probeHttpRedirect: 転送先を絶対 URL にして返し、転送先へは追わない', { timeout: 10000 }, async (t) => {
  const srv = await startServer((req, res) => {
    res.writeHead(301, { location: '/next' });
    res.end();
  });
  t.after(() => srv.close());
  const log = [];
  const result = await probeHttpRedirect(`${srv.base}/`, { log, allowKinds: LAB });
  assert.equal(result.status, 301);
  assert.equal(result.location, `${srv.base}/next`);
  assert.deepEqual(srv.hits, ['/']);
  assert.equal(log.length, 1);
});

// ---- fetchScripts ----

test('fetchScripts: 転送・404 の URL は保存せず、次の URL の取得を続ける', { timeout: 10000 }, async (t) => {
  const dir = await makeTmp('scripts-');
  t.after(() => rm(dir, { recursive: true, force: true }));
  const srv = await startServer((req, res) => {
    if (req.url === '/a.js') {
      res.writeHead(200, { 'content-type': 'text/javascript' });
      return res.end('var a=1;');
    }
    if (req.url === '/b.js') {
      res.writeHead(302, { location: '/elsewhere.js' });
      return res.end();
    }
    if (req.url === '/c.js') {
      res.writeHead(404);
      return res.end('nope');
    }
    if (req.url === '/d.js') {
      res.writeHead(200, { 'content-type': 'text/javascript' });
      return res.end('var d=4;');
    }
    res.writeHead(500);
    res.end();
  });
  t.after(() => srv.close());
  const log = [];
  const saved = await fetchScripts(
    [`${srv.base}/a.js`, `${srv.base}/b.js`, `${srv.base}/c.js`, `${srv.base}/d.js`],
    { outDir: join(dir, 'js'), log, allowKinds: LAB },
  );
  assert.deepEqual(saved.map((s) => s.url), [`${srv.base}/a.js`, `${srv.base}/d.js`]);
  assert.equal(log.length, 4);
  assert.deepEqual(srv.hits, ['/a.js', '/b.js', '/c.js', '/d.js'], '転送先を追っている');
  assert.equal(await readFile(saved[1].file, 'utf8'), 'var d=4;');
});

test('fetchScripts: 検証範囲の外の URL は、取得せずに拒否する', { timeout: 10000 }, async (t) => {
  const dir = await makeTmp('scripts-guard-');
  t.after(() => rm(dir, { recursive: true, force: true }));
  const log = [];
  await assert.rejects(
    fetchScripts(['https://example.invalid/x.js'], { outDir: join(dir, 'js'), log, allowKinds: LAB }),
    /拒否/,
  );
  assert.equal(log.length, 0);
});

// ---- probeCert ----

test('probeCert: 検証範囲の外のホストは、接続せずに拒否する', { timeout: 10000 }, async () => {
  await assert.rejects(probeCert('127.0.0.1', { log: [], allowKinds: ['own'] }), /拒否/);
});

// probeDns は、問い合わせの前に（範囲・セレクタの形式を）検査する。ここでは問い合わせが出ない入力だけを使う。
test('probeDns: 検証範囲の外のドメインは、問い合わせる前に拒否する', { timeout: 10000 }, async () => {
  const log = [];
  await assert.rejects(probeDns('example.invalid', { log }), /拒否/);
  assert.equal(log.length, 0);
});

test('probeDns: DKIM のセレクタは、問い合わせの前に形式を検査する', { timeout: 10000 }, async () => {
  const log = [];
  await assert.rejects(
    probeDns('127.0.0.1', { log, allowKinds: ['lab'], dkimSelector: 'bad selector!' }),
    /DKIM/,
  );
  assert.equal(log.length, 0);
});

const hasOpenssl = spawnSync(OPENSSL, ['version']).status === 0;

test('probeCert: 検証に失敗した（信頼されない）証明書は、期限日ではなく失敗の理由を返す。検証は外さない', { timeout: 20000, skip: !hasOpenssl }, async (t) => {
  const dir = await makeTmp('tls-');
  t.after(() => rm(dir, { recursive: true, force: true }));
  const gen = spawnSync(
    OPENSSL,
    ['req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1', '-nodes',
      '-keyout', join(dir, 'key.pem'), '-out', join(dir, 'cert.pem'), '-days', '2',
      '-subj', '/CN=127.0.0.1', '-addext', 'subjectAltName=IP:127.0.0.1'],
    { encoding: 'utf8' },
  );
  assert.equal(gen.status, 0, gen.stderr);
  const server = tls.createServer(
    { key: await readFile(join(dir, 'key.pem')), cert: await readFile(join(dir, 'cert.pem')) },
    (socket) => socket.end(),
  );
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  t.after(() => new Promise((resolve) => server.close(() => resolve())));
  const { port } = server.address();
  const log = [];
  const cert = await probeCert('127.0.0.1', { log, allowKinds: LAB, port, timeoutMs: 5000 });
  assert.equal(cert.authorized, false);
  assert.equal(cert.validTo, null, '検証に失敗した証明書の期限日を、確認済みとして返している');
  assert.match(String(cert.error), /SELF_SIGNED/, '失敗の理由が残っていない');
  assert.equal(log.length, 1);
});

test('legacy DNS timeout preserves unconfirmed results when cancellation does not settle a lookup', async () => {
  const pending = () => new Promise(() => {});
  const result = await probeDns('aigent-ace.com', {
    log: [], timeoutMs: 5,
    resolver: { resolveTxt: pending, resolveMx: pending, resolveCaa: pending, cancel() {} },
  });
  assert.deepEqual(result, { spf: null, dmarc: null, mx: null, caa: null, dkim: [] });
});

test('HTTP log output keeps the route but never includes the query or fragment', () => {
  const recorded = logEntry('http', 'GET', 'https://aigent-ace.com/check?fixture=value#fragment', 200, 0, performance.now());
  assert.equal(recorded.target, 'https://aigent-ace.com/check');
});

// ---- DNS ピンニング ----
// 自社ホストは注入した resolver の A 記録で検証し、固定アドレスへだけ接続する。
// 送信関数も注入して接続先の形を確かめる（実ネットワークへは出ない）。

function fakeResolver(addresses) {
  const calls = [];
  return {
    calls,
    cancel() {},
    resolve4: async (name) => {
      calls.push(name);
      return addresses;
    },
  };
}

function fakeTransport(responses) {
  const calls = [];
  const request = (options, callback) => {
    calls.push(options);
    const spec = responses[calls.length - 1] ?? responses.at(-1);
    const response = Readable.from(spec.body ? [spec.body] : []);
    response.statusCode = spec.status ?? 200;
    response.headers = spec.headers ?? { 'content-type': 'text/html; charset=utf-8' };
    const req = new EventEmitter();
    req.end = () => queueMicrotask(() => callback(response));
    return req;
  };
  return { calls, request };
}

function fakeTlsConnect(captured) {
  return (options, callback) => {
    captured.push(options);
    const socket = new EventEmitter();
    socket.authorized = true;
    socket.authorizationError = null;
    socket.getPeerCertificate = () => ({ valid_to: '2030-01-01T00:00:00Z' });
    socket.end = () => {};
    queueMicrotask(() => callback());
    return socket;
  };
}

test('fetchPage: A 記録が非公開アドレスだけなら接続せず拒否する', { timeout: 10000 }, async () => {
  const { calls, request } = fakeTransport([{ status: 200, body: '<p>x</p>' }]);
  await assert.rejects(
    fetchPage('https://aigent-ace.com/', { log: [], resolver: fakeResolver(['10.0.0.1']), httpsRequest: request }),
    /公開 IPv4/,
  );
  assert.equal(calls.length, 0, '非公開アドレスへ要求が出ている');
});

test('fetchPage: A 記録に公開と非公開が混ざれば接続せず拒否する', { timeout: 10000 }, async () => {
  const { calls, request } = fakeTransport([{ status: 200, body: '<p>x</p>' }]);
  await assert.rejects(
    fetchPage('https://aigent-ace.com/', { log: [], resolver: fakeResolver(['93.184.216.34', '192.168.0.1']), httpsRequest: request }),
    /公開 IPv4/,
  );
  assert.equal(calls.length, 0, '混在アドレスで要求が出ている');
});

test('fetchPage: 検証したアドレスへ固定して接続し、転送でも解決は 1 回だけにする', { timeout: 10000 }, async () => {
  const { calls, request } = fakeTransport([
    { status: 302, headers: { location: '/next' } },
    { status: 200, body: '<p>pinned</p>' },
  ]);
  const resolver = fakeResolver(['93.184.216.34']);
  const page = await fetchPage('https://aigent-ace.com/a', { log: [], resolver, httpsRequest: request });
  assert.equal(page.body, '<p>pinned</p>');
  assert.equal(page.finalUrl, 'https://aigent-ace.com/next');
  assert.deepEqual(resolver.calls, ['aigent-ace.com']);
  assert.equal(calls.length, 2);
  assert.equal(calls[0].path, '/a');
  assert.equal(calls[1].path, '/next');
  for (const options of calls) {
    assert.equal(options.hostname, '93.184.216.34');
    assert.equal(options.servername, 'aigent-ace.com');
    assert.equal(options.headers.host, 'aigent-ace.com');
    assert.equal(options.rejectUnauthorized, true);
    assert.equal(typeof options.checkServerIdentity, 'function');
  }
});

test('fetchPage: 名前解決が期限内に終わらなければ接続せず拒否する', { timeout: 10000 }, async () => {
  const { calls, request } = fakeTransport([{ status: 200, body: '<p>x</p>' }]);
  const resolver = { cancel() {}, resolve4: () => new Promise(() => {}) };
  await assert.rejects(
    fetchPage('https://aigent-ace.com/', { log: [], resolver, dnsTimeoutMs: 20, httpsRequest: request }),
    /名前解決/,
  );
  assert.equal(calls.length, 0, '解決前に要求が出ている');
});

test('fetchPage: 検証環境の localhost は loopback へ固定し、公開アドレスなら接続せず拒否する', { timeout: 10000 }, async (t) => {
  const srv = await startServer((req, res) => {
    res.writeHead(200, { 'content-type': 'text/plain' });
    res.end('lab-ok');
  });
  t.after(() => srv.close());
  const page = await fetchPage(`http://localhost:${srv.port}/`, {
    log: [], allowKinds: LAB, resolver: fakeResolver(['127.0.0.1']),
  });
  assert.equal(page.body, 'lab-ok');
  assert.deepEqual(srv.hits, ['/']);
  await assert.rejects(
    fetchPage(`http://localhost:${srv.port}/`, { log: [], allowKinds: LAB, resolver: fakeResolver(['93.184.216.34']) }),
    /loopback/,
  );
  assert.deepEqual(srv.hits, ['/'], 'loopback でないアドレスへ要求が出ている');
});

test('probeHttpRedirect: 非公開アドレスなら接続せず拒否し、公開アドレスなら固定して転送先を返す', { timeout: 10000 }, async () => {
  const rejected = fakeTransport([{ status: 301, headers: { location: '/next' } }]);
  await assert.rejects(
    probeHttpRedirect('http://aigent-ace.com/', { log: [], resolver: fakeResolver(['169.254.169.254']), httpRequest: rejected.request }),
    /公開 IPv4/,
  );
  assert.equal(rejected.calls.length, 0, '非公開アドレスへ要求が出ている');
  const ok = fakeTransport([{ status: 301, headers: { location: '/next' } }]);
  const result = await probeHttpRedirect('http://aigent-ace.com/', {
    log: [], resolver: fakeResolver(['93.184.216.34']), httpRequest: ok.request,
  });
  assert.equal(result.status, 301);
  assert.equal(result.location, 'http://aigent-ace.com/next');
  assert.equal(ok.calls[0].hostname, '93.184.216.34');
  assert.equal(ok.calls[0].headers.host, 'aigent-ace.com');
});

test('probeCert: 非公開アドレスなら接続せず拒否する', { timeout: 10000 }, async () => {
  const captured = [];
  await assert.rejects(
    probeCert('aigent-ace.com', { log: [], resolver: fakeResolver(['127.0.0.1']), tlsConnect: fakeTlsConnect(captured) }),
    /公開 IPv4/,
  );
  assert.equal(captured.length, 0, '非公開アドレスへ接続している');
});

test('probeCert: 検証したアドレスへ固定し、元のホスト名で証明書を確かめる', { timeout: 10000 }, async () => {
  const captured = [];
  const cert = await probeCert('aigent-ace.com', {
    log: [], resolver: fakeResolver(['93.184.216.34']), tlsConnect: fakeTlsConnect(captured),
  });
  assert.equal(cert.authorized, true);
  assert.equal(cert.error, null);
  assert.equal(captured.length, 1);
  assert.equal(captured[0].host, '93.184.216.34');
  assert.equal(captured[0].servername, 'aigent-ace.com');
  assert.equal(captured[0].rejectUnauthorized, true);
  assert.equal(typeof captured[0].checkServerIdentity, 'function');
});

test('fetchScripts: 非公開アドレスなら取得せず拒否する', { timeout: 10000 }, async (t) => {
  const dir = await makeTmp('scripts-pin-');
  t.after(() => rm(dir, { recursive: true, force: true }));
  const { calls, request } = fakeTransport([{ status: 200, body: 'var x=1;' }]);
  await assert.rejects(
    fetchScripts(['https://aigent-ace.com/x.js'], {
      outDir: join(dir, 'js'), log: [], resolver: fakeResolver(['10.1.2.3']), httpsRequest: request,
    }),
    /公開 IPv4/,
  );
  assert.equal(calls.length, 0, '非公開アドレスへ要求が出ている');
});
