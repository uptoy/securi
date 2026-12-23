import { getOwnHost, getOwnTarget } from '../src/own-host.mjs';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import http, { type IncomingMessage, type ServerResponse } from 'node:http';
import type { AddressInfo } from 'node:net';
import tls from 'node:tls';
import { spawnSync } from 'node:child_process';
import { EventEmitter, getEventListeners } from 'node:events';
import { mkdir, mkdtemp, readFile, rm } from 'node:fs/promises';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { fetchPage, probeCert, probeDns, probeHttpRedirect, fetchScripts, logEntry, type DnsResolverLike, type FetchPageOptions, type LogEntry, type ProbeCertOptions } from '../src/probe.mjs';

/** probe が差し替えを受け付ける送信関数（オプション型から取り出す）。 */
type HttpRequestFn = NonNullable<FetchPageOptions['httpRequest']>;
type CapturedHttpOptions = Parameters<HttpRequestFn>[0];
type HttpResponseLike = Parameters<Parameters<HttpRequestFn>[1]>[0];
type HttpRequestLike = ReturnType<HttpRequestFn>;
type TlsConnectFn = NonNullable<ProbeCertOptions['tlsConnect']>;
type CapturedTlsOptions = Parameters<TlsConnectFn>[0];

/** 番号で要素を取り出す（無ければテストを落とす）。 */
function capturedAt<T>(items: readonly T[], index: number, label: string): T {
  const item: T | undefined = items[index];
  if (item === undefined) assert.fail(label);
  return item;
}

/** 文字列であることを確かめて返す（無ければテストを落とす）。 */
function requireString(value: string | string[] | undefined, label: string): string {
  if (typeof value !== 'string') assert.fail(label);
  return value;
}

/** TCP ポートで listen したサーバーのポートを取り出す（無ければテストを落とす）。 */
function serverPort(server: { address(): AddressInfo | string | null }): number {
  const address: AddressInfo | string | null = server.address();
  if (address === null || typeof address === 'string') assert.fail('test server must listen on a TCP port');
  return address.port;
}

/** 名前を持つオブジェクト（Error・DOMException など）か。 */
interface NamedLike {
  readonly name: unknown;
}

function hasName(value: unknown): value is NamedLike {
  return (typeof value === 'object' && value !== null) || typeof value === 'function';
}

/** 中断エラー（AbortError）かを名前で判定する。 */
function isAbortError(error: unknown): boolean {
  return hasName(error) && error.name === 'AbortError';
}

// 通信はすべて 127.0.0.1 のポート 0（自動割当）のテスト用サーバーに対して行う。
// 第三者の名前は .invalid（予約済みで解決されない）だけを使い、対象（Juice Shop・自社）には接続しない。
// 一時ファイルは out/_a7/test-tmp/ の下に作り、終了時に消す（system の /tmp は使わない）。
const TMP_ROOT: string = fileURLToPath(new URL('../out/_a7/test-tmp/', import.meta.url));
const LAB: readonly string[] = ['lab'];
const OPENSSL: string = '/usr/bin/openssl';

async function makeTmp(prefix: string): Promise<string> {
  await mkdir(TMP_ROOT, { recursive: true });
  return mkdtemp(join(TMP_ROOT, prefix));
}

interface StartedServer {
  readonly base: string;
  readonly port: number;
  readonly hits: string[];
  readonly close: () => Promise<void>;
}

async function startServer(handler: (req: IncomingMessage, res: ServerResponse) => void): Promise<StartedServer> {
  const hits: string[] = [];
  const server: http.Server = http.createServer((req: IncomingMessage, res: ServerResponse): void => {
    if (req.url !== undefined) hits.push(req.url);
    handler(req, res);
  });
  await new Promise<void>((resolve) => {
    server.listen(0, '127.0.0.1', () => {
      resolve();
    });
  });
  const port: number = serverPort(server);
  return {
    base: `http://127.0.0.1:${String(port)}`,
    port,
    hits,
    close: (): Promise<void> =>
      new Promise<void>((resolve) => {
        server.closeAllConnections();
        server.close(() => {
          resolve();
        });
      }),
  };
}

// ---- fetchPage ----

test('fetchPage: 同じホストの通常の応答を取得し、通信ログに 1 件残す', { timeout: 10000 }, async (t) => {
  const srv = await startServer((_req, res) => {
    res.writeHead(200, { 'content-type': 'text/html; charset=utf-8', 'x-test': 'yes' });
    res.end('<p>hi</p>');
  });
  t.after(() => srv.close());
  const log: LogEntry[] = [];
  const page = await fetchPage(`${srv.base}/`, { log, allowKinds: LAB });
  assert.equal(page.status, 200);
  assert.equal(page.body, '<p>hi</p>');
  assert.equal(page.finalUrl, `${srv.base}/`);
  assert.equal(page.headers['x-test'], 'yes');
  assert.equal(log.length, 1);
  assert.equal(capturedAt(log, 0, 'log entry must exist').status, 200);
  assert.equal(capturedAt(log, 0, 'log entry must exist').bytes, 9);
});

test('fetchPage: 同じホスト内の転送は 2 回まで追い、最終の応答を返す', { timeout: 10000 }, async (t) => {
  const srv = await startServer((req, res) => {
    if (req.url === '/a') {
      res.writeHead(302, { location: '/b' });
      res.end();
      return;
    }
    if (req.url === '/b') {
      res.writeHead(301, { location: '/c' });
      res.end();
      return;
    }
    res.writeHead(200, { 'content-type': 'text/plain' });
    res.end('final');
  });
  t.after(() => srv.close());
  const log: LogEntry[] = [];
  const page = await fetchPage(`${srv.base}/a`, { log, allowKinds: LAB });
  assert.equal(page.body, 'final');
  assert.equal(page.finalUrl, `${srv.base}/c`);
  assert.equal(log.length, 3);
});

test('fetchPage: 転送は 2 回までで、3 回目の転送は上限として拒否し、要求は 3 回で止める', { timeout: 10000 }, async (t) => {
  const next: Record<string, string> = { '/a': '/b', '/b': '/c', '/c': '/d' };
  const srv = await startServer((req, res) => {
    const dest: string | undefined = req.url === undefined ? undefined : next[req.url];
    if (dest !== undefined) {
      res.writeHead(302, { location: dest });
      res.end();
      return;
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
    const port: string | undefined = requireString(req.headers.host, 'host header must exist').split(':')[1];
    if (port === undefined) assert.fail('host header must include a port');
    res.writeHead(302, { location: `http://localhost:${port}/other` });
    res.end();
  });
  t.after(() => srv.close());
  await assert.rejects(fetchPage(`${srv.base}/a`, { log: [], allowKinds: LAB }), /別のホスト/);
  assert.deepEqual(srv.hits, ['/a'], 'localhost 名への要求が出ている');
});

test('fetchPage: 検証範囲の外（.invalid の名前）への転送は、要求する前に拒否する', { timeout: 10000 }, async (t) => {
  const srv = await startServer((_req, res) => {
    res.writeHead(302, { location: 'https://example.invalid/x' });
    res.end();
  });
  t.after(() => srv.close());
  await assert.rejects(fetchPage(`${srv.base}/a`, { log: [], allowKinds: LAB }), /拒否/);
  assert.deepEqual(srv.hits, ['/a']);
});

test('fetchPage: 本文は maxBytes で打ち切り、打ち切ったことを返す（無限に続く応答を読み切らない）', { timeout: 10000 }, async (t) => {
  const chunk = 'a'.repeat(65536);
  const srv = await startServer((_req, res) => {
    res.writeHead(200, { 'content-type': 'text/plain' });
    let closed = false;
    res.on('close', () => {
      closed = true;
    });
    const pump = (): void => {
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
  const started: number = Date.now();
  const log: LogEntry[] = [];
  const page = await fetchPage(`${srv.base}/big`, { log, allowKinds: LAB, maxBytes: 100_000 });
  assert.equal(page.body.length, 100_000);
  assert.equal(page.truncated, true);
  assert.equal(capturedAt(log, 0, 'log entry must exist').bytes, 100_000);
  assert.ok(Date.now() - started < 5000, `経過 ${String(Date.now() - started)} ms`);
});

test('fetchPage: 本文を読んでいる途中でも timeoutMs を超えたら打ち切る（ゆっくり流す応答）', { timeout: 15000 }, async (t) => {
  const srv = await startServer((_req, res) => {
    res.writeHead(200, { 'content-type': 'text/plain' });
    res.write('x');
    const timer: ReturnType<typeof setInterval> = setInterval(() => {
      if (!res.destroyed) {
        res.write('x');
      }
    }, 100);
    res.on('close', () => {
      clearInterval(timer);
    });
  });
  t.after(() => srv.close());
  const started: number = Date.now();
  await assert.rejects(fetchPage(`${srv.base}/slow`, { log: [], allowKinds: LAB, timeoutMs: 300, maxBytes: 2_000_000 }));
  assert.ok(Date.now() - started < 5000, `経過 ${String(Date.now() - started)} ms`);
});

// ---- probeHttpRedirect ----

test('probeHttpRedirect: 転送先を絶対 URL にして返し、転送先へは追わない', { timeout: 10000 }, async (t) => {
  const srv = await startServer((_req, res) => {
    res.writeHead(301, { location: '/next' });
    res.end();
  });
  t.after(() => srv.close());
  const log: LogEntry[] = [];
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
      res.end('var a=1;');
      return;
    }
    if (req.url === '/b.js') {
      res.writeHead(302, { location: '/elsewhere.js' });
      res.end();
      return;
    }
    if (req.url === '/c.js') {
      res.writeHead(404);
      res.end('nope');
      return;
    }
    if (req.url === '/d.js') {
      res.writeHead(200, { 'content-type': 'text/javascript' });
      res.end('var d=4;');
      return;
    }
    res.writeHead(500);
    res.end();
  });
  t.after(() => srv.close());
  const log: LogEntry[] = [];
  const saved = await fetchScripts(
    [`${srv.base}/a.js`, `${srv.base}/b.js`, `${srv.base}/c.js`, `${srv.base}/d.js`],
    { outDir: join(dir, 'js'), log, allowKinds: LAB },
  );
  assert.deepEqual(saved.map((s) => s.url), [`${srv.base}/a.js`, `${srv.base}/d.js`]);
  assert.equal(log.length, 4);
  assert.deepEqual(srv.hits, ['/a.js', '/b.js', '/c.js', '/d.js'], '転送先を追っている');
  assert.equal(await readFile(capturedAt(saved, 1, 'saved script must exist').file, 'utf8'), 'var d=4;');
});

test('fetchScripts: 検証範囲の外の URL は、取得せずに拒否する', { timeout: 10000 }, async (t) => {
  const dir = await makeTmp('scripts-guard-');
  t.after(() => rm(dir, { recursive: true, force: true }));
  const log: LogEntry[] = [];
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
  const log: LogEntry[] = [];
  await assert.rejects(probeDns('example.invalid', { log }), /拒否/);
  assert.equal(log.length, 0);
});

test('probeDns: DKIM のセレクタは、問い合わせの前に形式を検査する', { timeout: 10000 }, async () => {
  const log: LogEntry[] = [];
  await assert.rejects(
    probeDns('127.0.0.1', { log, allowKinds: ['lab'], dkimSelector: 'bad selector!' }),
    /DKIM/,
  );
  assert.equal(log.length, 0);
});

const hasOpenssl: boolean = spawnSync(OPENSSL, ['version']).status === 0;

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
  const server: tls.Server = tls.createServer(
    { key: await readFile(join(dir, 'key.pem')), cert: await readFile(join(dir, 'cert.pem')) },
    (socket) => {
      socket.end();
    },
  );
  await new Promise<void>((resolve) => {
    server.listen(0, '127.0.0.1', () => {
      resolve();
    });
  });
  t.after(() => new Promise<void>((resolve) => {
    server.close(() => {
      resolve();
    });
  }));
  const port: number = serverPort(server);
  const log: LogEntry[] = [];
  const cert = await probeCert('127.0.0.1', { log, allowKinds: LAB, port, timeoutMs: 5000 });
  assert.equal(cert.authorized, false);
  assert.equal(cert.validTo, null, '検証に失敗した証明書の期限日を、確認済みとして返している');
  assert.match(String(cert.error), /SELF_SIGNED/, '失敗の理由が残っていない');
  assert.equal(log.length, 1);
});

test('legacy DNS timeout preserves unconfirmed results when cancellation does not settle a lookup', async () => {
  const pending = (): Promise<unknown> => new Promise<unknown>(() => {});
  const result = await probeDns(getOwnHost(), {
    log: [], timeoutMs: 5,
    resolver: { resolveTxt: pending, resolveMx: pending, resolveCaa: pending, resolve4: pending, cancel(): void {} },
  });
  assert.deepEqual(result, { spf: null, dmarc: null, mx: null, caa: null, dkim: [] });
});

// 応答が無い（undefined・null）照会は、例外にせず未確認（null）として error で記録する（従来どおり）。
test('probeDns: 応答が無い記録照会は未確認として null を返し、error として記録する', async () => {
  const missing = (): Promise<unknown> => Promise.resolve(undefined);
  const log: LogEntry[] = [];
  const result = await probeDns(getOwnHost(), {
    log,
    resolver: { resolveTxt: missing, resolveMx: missing, resolveCaa: missing, resolve4: missing, cancel(): void {} },
  });
  assert.deepEqual(result, { spf: null, dmarc: null, mx: null, caa: null, dkim: [] });
  assert.deepEqual(
    log.map((entry) => [entry.method, entry.status, entry.bytes]),
    [
      ['resolveTxt', 'error', 0],
      ['resolveTxt', 'error', 0],
      ['resolveMx', 'error', 0],
      ['resolveCaa', 'error', 0],
    ],
  );

  const nullLog: LogEntry[] = [];
  const nullResult = await probeDns(getOwnHost(), {
    log: nullLog,
    resolver: {
      resolveTxt: (): Promise<unknown> => Promise.resolve(null),
      resolveMx: (): Promise<unknown> => Promise.resolve([]),
      resolveCaa: (): Promise<unknown> => Promise.resolve([]),
      resolve4: (): Promise<unknown> => Promise.resolve([]),
      cancel(): void {},
    },
  });
  assert.deepEqual(nullResult, { spf: null, dmarc: null, mx: [], caa: [], dkim: [] });
  assert.deepEqual(
    nullLog.map((entry) => [entry.method, entry.status, entry.bytes]),
    [
      ['resolveTxt', 'error', 0],
      ['resolveTxt', 'error', 0],
      ['resolveMx', 'ok', 0],
      ['resolveCaa', 'ok', 0],
    ],
  );
});

test('HTTP log output keeps the route but never includes the query or fragment', () => {
  const recorded = logEntry('http', 'GET', 'https://example.test/check?fixture=value#fragment', 200, 0, performance.now());
  assert.equal(recorded.target, 'https://example.test/check');
});

// ---- DNS ピンニング ----
// 自社ホストは注入した resolver の A 記録で検証し、固定アドレスへだけ接続する。
// 送信関数も注入して接続先の形を確かめる（実ネットワークへは出ない）。

/** TLS ソケットフェイク（EventEmitter に証明書観測口だけ足した形）。 */
class FakeTlsSocket extends EventEmitter {
  authorized: boolean = true;
  authorizationError: string | null = null;
  end: () => void = (): void => {};
  destroy: (error?: unknown) => void = (): void => {};
  getPeerCertificate(): { readonly valid_to: string } {
    return { valid_to: '2030-01-01T00:00:00Z' };
  }
}

interface FakeResolver extends DnsResolverLike {
  readonly calls: string[];
}

function fakeResolver(addresses: string[]): FakeResolver {
  const calls: string[] = [];
  return {
    calls,
    cancel(): void {},
    resolve4: (name: string): Promise<unknown> => {
      calls.push(name);
      return Promise.resolve(addresses);
    },
    resolveTxt: (): Promise<unknown> => Promise.resolve([]),
    resolveMx: (): Promise<unknown> => Promise.resolve([]),
    resolveCaa: (): Promise<unknown> => Promise.resolve([]),
  };
}

/** fakeTransport の応答指定。 */
interface FakeResponseSpec {
  readonly status?: number | undefined;
  readonly body?: string | undefined;
  readonly headers?: Record<string, string> | undefined;
}

function fakeTransport(responses: FakeResponseSpec[]): { calls: CapturedHttpOptions[]; request: HttpRequestFn } {
  const calls: CapturedHttpOptions[] = [];
  const request: HttpRequestFn = (options, callback) => {
    calls.push(options);
    const spec: FakeResponseSpec | undefined = responses[calls.length - 1] ?? responses.at(-1);
    if (spec === undefined) assert.fail('fake transport spec must exist');
    const response: HttpResponseLike = {
      statusCode: spec.status ?? 200,
      headers: spec.headers ?? { 'content-type': 'text/html; charset=utf-8' },
      destroy(): void {},
      async *[Symbol.asyncIterator]() {
        await Promise.resolve();
        if (spec.body !== undefined && spec.body !== '') yield spec.body;
      },
    };
    const req: HttpRequestLike = {
      on(_event: 'error', _listener: (error: Error) => void): void {},
      end(): void {
        queueMicrotask(() => {
          callback(response);
        });
      },
    };
    return req;
  };
  return { calls, request };
}

function fakeTlsConnect(captured: CapturedTlsOptions[]): TlsConnectFn {
  return (options, callback) => {
    captured.push(options);
    const socket = new FakeTlsSocket();
    queueMicrotask(() => {
      callback();
    });
    return socket;
  };
}

test('fetchPage: A 記録が非公開アドレスだけなら接続せず拒否する', { timeout: 10000 }, async () => {
  const { calls, request } = fakeTransport([{ status: 200, body: '<p>x</p>' }]);
  await assert.rejects(
    fetchPage(getOwnTarget(), { log: [], resolver: fakeResolver(['10.0.0.1']), httpsRequest: request }),
    /公開 IPv4/,
  );
  assert.equal(calls.length, 0, '非公開アドレスへ要求が出ている');
});

test('fetchPage: A 記録に公開と非公開が混ざれば接続せず拒否する', { timeout: 10000 }, async () => {
  const { calls, request } = fakeTransport([{ status: 200, body: '<p>x</p>' }]);
  await assert.rejects(
    fetchPage(getOwnTarget(), { log: [], resolver: fakeResolver(['93.184.216.34', '192.168.0.1']), httpsRequest: request }),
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
  const page = await fetchPage('https://example.test/a', { log: [], resolver, httpsRequest: request });
  assert.equal(page.body, '<p>pinned</p>');
  assert.equal(page.finalUrl, 'https://example.test/next');
  assert.deepEqual(resolver.calls, [getOwnHost()]);
  assert.equal(calls.length, 2);
  assert.equal(capturedAt(calls, 0, 'request must be captured').path, '/a');
  assert.equal(capturedAt(calls, 1, 'request must be captured').path, '/next');
  for (const options of calls) {
    assert.equal(options.hostname, '93.184.216.34');
    assert.equal(options.servername, getOwnHost());
    assert.equal(options.headers['host'], getOwnHost());
    assert.equal(options.rejectUnauthorized, true);
    assert.equal(typeof options.checkServerIdentity, 'function');
  }
});

test('fetchPage: 名前解決が期限内に終わらなければ接続せず拒否する', { timeout: 10000 }, async () => {
  const { calls, request } = fakeTransport([{ status: 200, body: '<p>x</p>' }]);
  const resolver: DnsResolverLike = {
    cancel(): void {},
    resolve4: (): Promise<unknown> => new Promise<unknown>(() => {}),
    resolveTxt: (): Promise<unknown> => Promise.resolve([]),
    resolveMx: (): Promise<unknown> => Promise.resolve([]),
    resolveCaa: (): Promise<unknown> => Promise.resolve([]),
  };
  await assert.rejects(
    fetchPage(getOwnTarget(), { log: [], resolver, dnsTimeoutMs: 20, httpsRequest: request }),
    /名前解決/,
  );
  assert.equal(calls.length, 0, '解決前に要求が出ている');
});

test('fetchPage: 検証環境の localhost は loopback へ固定し、公開アドレスなら接続せず拒否する', { timeout: 10000 }, async (t) => {
  const srv = await startServer((_req, res) => {
    res.writeHead(200, { 'content-type': 'text/plain' });
    res.end('lab-ok');
  });
  t.after(() => srv.close());
  const page = await fetchPage(`http://localhost:${String(srv.port)}/`, {
    log: [], allowKinds: LAB, resolver: fakeResolver(['127.0.0.1']),
  });
  assert.equal(page.body, 'lab-ok');
  assert.deepEqual(srv.hits, ['/']);
  await assert.rejects(
    fetchPage(`http://localhost:${String(srv.port)}/`, { log: [], allowKinds: LAB, resolver: fakeResolver(['93.184.216.34']) }),
    /loopback/,
  );
  assert.deepEqual(srv.hits, ['/'], 'loopback でないアドレスへ要求が出ている');
});

test('probeHttpRedirect: 非公開アドレスなら接続せず拒否し、公開アドレスなら固定して転送先を返す', { timeout: 10000 }, async () => {
  const rejected = fakeTransport([{ status: 301, headers: { location: '/next' } }]);
  await assert.rejects(
    probeHttpRedirect('http://example.test/', { log: [], resolver: fakeResolver(['169.254.169.254']), httpRequest: rejected.request }),
    /公開 IPv4/,
  );
  assert.equal(rejected.calls.length, 0, '非公開アドレスへ要求が出ている');
  const ok = fakeTransport([{ status: 301, headers: { location: '/next' } }]);
  const result = await probeHttpRedirect('http://example.test/', {
    log: [], resolver: fakeResolver(['93.184.216.34']), httpRequest: ok.request,
  });
  assert.equal(result.status, 301);
  assert.equal(result.location, 'http://example.test/next');
  assert.equal(capturedAt(ok.calls, 0, 'request must be captured').hostname, '93.184.216.34');
  assert.equal(capturedAt(ok.calls, 0, 'request must be captured').headers['host'], getOwnHost());
});

test('probeCert: 非公開アドレスなら接続せず拒否する', { timeout: 10000 }, async () => {
  const captured: CapturedTlsOptions[] = [];
  await assert.rejects(
    probeCert(getOwnHost(), { log: [], resolver: fakeResolver(['127.0.0.1']), tlsConnect: fakeTlsConnect(captured) }),
    /公開 IPv4/,
  );
  assert.equal(captured.length, 0, '非公開アドレスへ接続している');
});

test('probeCert: 検証したアドレスへ固定し、元のホスト名で証明書を確かめる', { timeout: 10000 }, async () => {
  const captured: CapturedTlsOptions[] = [];
  const cert = await probeCert(getOwnHost(), {
    log: [], resolver: fakeResolver(['93.184.216.34']), tlsConnect: fakeTlsConnect(captured),
  });
  assert.equal(cert.authorized, true);
  assert.equal(cert.error, null);
  assert.equal(captured.length, 1);
  assert.equal(capturedAt(captured, 0, 'tls connection must be captured').host, '93.184.216.34');
  assert.equal(capturedAt(captured, 0, 'tls connection must be captured').servername, getOwnHost());
  assert.equal(capturedAt(captured, 0, 'tls connection must be captured').rejectUnauthorized, true);
  assert.equal(typeof capturedAt(captured, 0, 'tls connection must be captured').checkServerIdentity, 'function');
});

test('fetchScripts: 非公開アドレスなら取得せず拒否する', { timeout: 10000 }, async (t) => {
  const dir = await makeTmp('scripts-pin-');
  t.after(() => rm(dir, { recursive: true, force: true }));
  const { calls, request } = fakeTransport([{ status: 200, body: 'var x=1;' }]);
  await assert.rejects(
    fetchScripts(['https://example.test/x.js'], {
      outDir: join(dir, 'js'), log: [], resolver: fakeResolver(['10.1.2.3']), httpsRequest: request,
    }),
    /公開 IPv4/,
  );
  assert.equal(calls.length, 0, '非公開アドレスへ要求が出ている');
});

// ---- 外部信号（同意喪失など）による途中中断 ----

test('fetchScripts: signal が途中で中断すると残りの URL を取得しない', { timeout: 10000 }, async (t) => {
  const dir = await makeTmp('scripts-abort-');
  t.after(() => rm(dir, { recursive: true, force: true }));
  const controller = new AbortController();
  const srv = await startServer((req, res) => {
    if (req.url === '/b.js') controller.abort();
    res.writeHead(200, { 'content-type': 'text/javascript' });
    res.end('var x=1;');
  });
  t.after(() => srv.close());
  const urls = ['/a.js', '/b.js', '/c.js', '/d.js'].map((path) => `${srv.base}${path}`);
  await assert.rejects(
    fetchScripts(urls, { outDir: join(dir, 'js'), log: [], allowKinds: LAB, signal: controller.signal }),
    isAbortError,
  );
  assert.deepEqual(srv.hits, ['/a.js', '/b.js'], '中断後に残りの URL を取得している');
});

test('fetchScripts: assertConsent が途中で投げると残りの URL を取得しない', { timeout: 10000 }, async (t) => {
  const dir = await makeTmp('scripts-consent-');
  t.after(() => rm(dir, { recursive: true, force: true }));
  const srv = await startServer((_req, res) => {
    res.writeHead(200, { 'content-type': 'text/javascript' });
    res.end('var x=1;');
  });
  t.after(() => srv.close());
  let checks = 0;
  const assertConsent = (): void => {
    checks += 1;
    if (checks === 3) throw new Error('revoked-marker');
  };
  const urls = ['/a.js', '/b.js', '/c.js', '/d.js'].map((path) => `${srv.base}${path}`);
  await assert.rejects(
    fetchScripts(urls, { outDir: join(dir, 'js'), log: [], allowKinds: LAB, assertConsent }),
    /revoked-marker/,
  );
  assert.deepEqual(srv.hits, ['/a.js', '/b.js'], '再検証の失敗後に残りの URL を取得している');
});

test('fetchPage: 中断済みの signal では要求せずに拒否する', { timeout: 10000 }, async (t) => {
  const srv = await startServer((_req, res) => {
    res.writeHead(200, { 'content-type': 'text/html' });
    res.end('<p>never</p>');
  });
  t.after(() => srv.close());
  const controller = new AbortController();
  controller.abort();
  await assert.rejects(
    fetchPage(`${srv.base}/`, { log: [], allowKinds: LAB, signal: controller.signal }),
    isAbortError,
  );
  assert.deepEqual(srv.hits, [], '中断済みなのに要求が出ている');
});

test('probeDns: 中断済みの signal では問い合わせずに拒否する', { timeout: 10000 }, async () => {
  const calls: string[] = [];
  const resolver: DnsResolverLike = {
    cancel(): void {},
    resolveTxt: (name: string): Promise<unknown> => { calls.push(name); return Promise.resolve([]); },
    resolveMx: (name: string): Promise<unknown> => { calls.push(name); return Promise.resolve([]); },
    resolveCaa: (name: string): Promise<unknown> => { calls.push(name); return Promise.resolve([]); },
    resolve4: (): Promise<unknown> => Promise.resolve([]),
  };
  const controller = new AbortController();
  controller.abort();
  await assert.rejects(
    probeDns(getOwnHost(), { log: [], resolver, signal: controller.signal }),
    isAbortError,
  );
  assert.deepEqual(calls, [], '中断済みなのに問い合わせが出ている');
});

// ---- DNS 中断時の cancel と probeCert の接続前の再確認（AG2）----

test('probeCert: DNS の途中で中断したら resolver.cancel() を呼び、TLS には接続しない', { timeout: 10000 }, async () => {
  const controller = new AbortController();
  let cancelCalls = 0;
  const resolver: DnsResolverLike = {
    cancel(): void { cancelCalls += 1; },
    resolve4: (): Promise<unknown> => new Promise<unknown>(() => {}),
    resolveTxt: (): Promise<unknown> => Promise.resolve([]),
    resolveMx: (): Promise<unknown> => Promise.resolve([]),
    resolveCaa: (): Promise<unknown> => Promise.resolve([]),
  };
  const captured: CapturedTlsOptions[] = [];
  const promise = probeCert(getOwnHost(), { log: [], resolver, tlsConnect: fakeTlsConnect(captured), signal: controller.signal });
  controller.abort();
  await assert.rejects(promise, isAbortError);
  assert.equal(cancelCalls, 1, '中断時に cancel が 1 回呼ばれていない');
  assert.equal(captured.length, 0, '中断後に TLS 接続をしている');
});

test('probeDns: DNS の途中で中断したら resolver.cancel() を呼ぶ', { timeout: 10000 }, async () => {
  const controller = new AbortController();
  let cancelCalls = 0;
  const pending = (): Promise<unknown> => new Promise<unknown>(() => {});
  const resolver: DnsResolverLike = {
    cancel(): void { cancelCalls += 1; },
    resolveTxt: pending,
    resolveMx: pending,
    resolveCaa: pending,
    resolve4: pending,
  };
  const promise = probeDns(getOwnHost(), { log: [], resolver, signal: controller.signal });
  controller.abort();
  await assert.rejects(promise, isAbortError);
  assert.equal(cancelCalls, 1, '中断時に cancel が 1 回呼ばれていない');
});

test('probeCert: resolver の中で中断されても（アドレスが返っても）tlsConnect は呼ばれない', { timeout: 10000 }, async () => {
  const controller = new AbortController();
  const resolver: DnsResolverLike = {
    cancel(): void {},
    resolve4: (): Promise<unknown> => {
      controller.abort();
      return Promise.resolve(['93.184.216.34']);
    },
    resolveTxt: (): Promise<unknown> => Promise.resolve([]),
    resolveMx: (): Promise<unknown> => Promise.resolve([]),
    resolveCaa: (): Promise<unknown> => Promise.resolve([]),
  };
  const captured: CapturedTlsOptions[] = [];
  await assert.rejects(
    probeCert(getOwnHost(), { log: [], resolver, tlsConnect: fakeTlsConnect(captured), signal: controller.signal }),
    isAbortError,
  );
  assert.equal(captured.length, 0, '中断後に TLS 接続をしている');
});

test('probeCert: 中断済みの signal では DNS も TLS も出ない', { timeout: 10000 }, async () => {
  const controller = new AbortController();
  controller.abort();
  let resolveCalls = 0;
  const resolver: DnsResolverLike = {
    cancel(): void {},
    resolve4: (): Promise<unknown> => { resolveCalls += 1; return Promise.resolve(['93.184.216.34']); },
    resolveTxt: (): Promise<unknown> => Promise.resolve([]),
    resolveMx: (): Promise<unknown> => Promise.resolve([]),
    resolveCaa: (): Promise<unknown> => Promise.resolve([]),
  };
  const captured: CapturedTlsOptions[] = [];
  await assert.rejects(
    probeCert(getOwnHost(), { log: [], resolver, tlsConnect: fakeTlsConnect(captured), signal: controller.signal }),
    isAbortError,
  );
  assert.equal(resolveCalls, 0, '中断済みなのに名前解決をしている');
  assert.equal(captured.length, 0, '中断済みなのに TLS 接続をしている');
});

test('probeCert: tlsConnect のあいだに中断されたら、登録直後にソケットを破棄する', { timeout: 10000 }, async () => {
  const controller = new AbortController();
  let destroyCalls = 0;
  const captured: CapturedTlsOptions[] = [];
  const tlsConnect: TlsConnectFn = (options, _callback) => {
    controller.abort();
    captured.push(options);
    const socket = new FakeTlsSocket();
    socket.destroy = (err: unknown): void => {
      destroyCalls += 1;
      queueMicrotask(() => {
        socket.emit('error', err ?? new Error('aborted'));
      });
    };
    return socket;
  };
  const cert = await probeCert(getOwnHost(), {
    log: [], resolver: fakeResolver(['93.184.216.34']), tlsConnect, signal: controller.signal,
  });
  assert.equal(captured.length, 1);
  assert.ok(destroyCalls >= 1, '中断済みのソケットが破棄されていない');
  assert.equal(cert.authorized, false);
});

// ---- probeCert の中断した滞留対策（AK31）----
// abort(null) では理由が無く、無言の破棄では close しか来ない。どちらでも settle すること。

// 無言で close だけを出すソケット（error は出さない）。
function silentSocket(destroyCalls: { count: number }): FakeTlsSocket {
  const socket = new FakeTlsSocket();
  socket.destroy = (): void => {
    destroyCalls.count += 1;
    socket.emit('close');
  };
  return socket;
}

test('probeCert: tlsConnect のあいだに abort(null) されても AbortError として settle し、リスナーが残らない', { timeout: 10000 }, async () => {
  const controller = new AbortController();
  const destroyCalls = { count: 0 };
  const tlsConnect: TlsConnectFn = (_options, _callback) => {
    controller.abort(null);
    return silentSocket(destroyCalls);
  };
  const log: LogEntry[] = [];
  const cert = await probeCert(getOwnHost(), {
    log, resolver: fakeResolver(['93.184.216.34']), tlsConnect, signal: controller.signal,
  });
  assert.equal(cert.authorized, false);
  assert.equal(cert.validTo, null);
  assert.equal(cert.error, 'AbortError');
  assert.ok(destroyCalls.count >= 1, '中断済みのソケットが破棄されていない');
  assert.equal(getEventListeners(controller.signal, 'abort').length, 0, 'abort リスナーが残っている');
  assert.equal(capturedAt(log, log.length - 1, 'log entry must exist').kind, 'tls');
  assert.equal(capturedAt(log, log.length - 1, 'log entry must exist').status, 'AbortError');
});

test('probeCert: 接続中に abort(null) されても AbortError として settle し、リスナーが残らない', { timeout: 10000 }, async () => {
  const controller = new AbortController();
  const destroyCalls = { count: 0 };
  let notifyConnected: () => void = (): void => {};
  const connected = new Promise<void>((resolve) => {
    notifyConnected = (): void => {
      resolve();
    };
  });
  const tlsConnect: TlsConnectFn = (_options, _callback) => {
    notifyConnected();
    return silentSocket(destroyCalls);
  };
  const log: LogEntry[] = [];
  const promise = probeCert(getOwnHost(), {
    log, resolver: fakeResolver(['93.184.216.34']), tlsConnect, signal: controller.signal,
  });
  await connected;
  assert.equal(getEventListeners(controller.signal, 'abort').length, 1, '接続中はリスナーが 1 件ある');
  controller.abort(null);
  const cert = await promise;
  assert.equal(cert.authorized, false);
  assert.equal(cert.validTo, null);
  assert.equal(cert.error, 'AbortError');
  assert.ok(destroyCalls.count >= 1, '中断したソケットが破棄されていない');
  assert.equal(getEventListeners(controller.signal, 'abort').length, 0, 'abort リスナーが残っている');
  assert.equal(capturedAt(log, log.length - 1, 'log entry must exist').status, 'AbortError');
});

test('probeCert: ソケットが error なしに close したら settle する', { timeout: 10000 }, async () => {
  let socketRef: FakeTlsSocket | undefined;
  let notifyConnected: () => void = (): void => {};
  const connected = new Promise<void>((resolve) => {
    notifyConnected = (): void => {
      resolve();
    };
  });
  const tlsConnect: TlsConnectFn = (_options, _callback) => {
    socketRef = silentSocket({ count: 0 });
    notifyConnected();
    return socketRef;
  };
  const log: LogEntry[] = [];
  const promise = probeCert(getOwnHost(), {
    log, resolver: fakeResolver(['93.184.216.34']), tlsConnect,
  });
  await connected;
  const ref: FakeTlsSocket | undefined = socketRef;
  if (ref === undefined) assert.fail('socket must be captured');
  ref.emit('close');
  const cert = await promise;
  assert.equal(cert.authorized, false);
  assert.equal(cert.validTo, null);
  assert.equal(cert.error, 'closed');
  assert.equal(capturedAt(log, log.length - 1, 'log entry must exist').status, 'closed');
});

test('probeCert: resolver の中で abort(null) されても DNS ログは ok ではなく aborted になり、TLS には接続しない', { timeout: 10000 }, async () => {
  const controller = new AbortController();
  const resolver: DnsResolverLike = {
    cancel(): void {},
    resolve4: (): Promise<unknown> => {
      controller.abort(null);
      return Promise.resolve(['93.184.216.34']);
    },
    resolveTxt: (): Promise<unknown> => Promise.resolve([]),
    resolveMx: (): Promise<unknown> => Promise.resolve([]),
    resolveCaa: (): Promise<unknown> => Promise.resolve([]),
  };
  const captured: CapturedTlsOptions[] = [];
  const log: LogEntry[] = [];
  await assert.rejects(
    probeCert(getOwnHost(), { log, resolver, tlsConnect: fakeTlsConnect(captured), signal: controller.signal }),
    isAbortError,
  );
  assert.equal(captured.length, 0, '中断後に TLS 接続をしている');
  const dnsLog: LogEntry | undefined = log.find((entry) => entry.kind === 'dns');
  if (dnsLog === undefined) assert.fail('dns log must exist');
  assert.equal(dnsLog.status, 'aborted', 'DNS ログが中断として記録されていない');
  assert.equal(getEventListeners(controller.signal, 'abort').length, 0, 'abort リスナーが残っている');
});
