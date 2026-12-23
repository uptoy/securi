// 担当 S7（r2）：Web 診断（Cloud Run 版）のセキュリティ境界。
// 通信は 127.0.0.1 の一時ポートのテスト用サーバーとだけ行う。DNS と対象への接続はスタブに置き換え、外部へ出さない。
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { createHash, createHmac, generateKeyPairSync, randomUUID } from 'node:crypto';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { createServer, request } from 'node:http';
import type { IncomingHttpHeaders, Server } from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { test, type TestContext } from 'node:test';
import { createPortfolioServer } from '../bin/portfolio.mjs';
import { createAuditRoutes } from '../src/web-audit-routes.mjs';
import { createWebAudit } from '../src/web-audit.mjs';
import type { WebAuditFn } from '../src/web-audit.mjs';
import { runPassiveAudit } from '../src/web-passive.mjs';
import type { HttpRequestFn, HttpRequestLike, PinnedRequestOptions } from '../src/web-passive.mjs';
import { isRecord } from '../src/web-types.mjs';

type UserName = 'owner' | 'other';

const POC = fileURLToPath(new URL('..', import.meta.url));
const ORIGIN = 'https://portfolio.example';
const CREDENTIALS = Object.freeze({ owner: 'owner:' + 'a'.repeat(43), other: 'other:' + 'b'.repeat(43) });
const PROOF_SECRET = 'S7-PROOF-SECRET-MARKER-' + 'c'.repeat(24);
const ROBOTS_META = '<meta name="robots" content="noindex,nofollow">';
const basic = (credential: string): string => 'Basic ' + Buffer.from(credential).toString('base64');
const sha256 = (value: string): string => createHash('sha256').update(value).digest('hex');
const as = (user: UserName): { authorization: string } => ({ authorization: basic(CREDENTIALS[user]) });
const proofFor = (host: string, owner: string): string => 'securi=' + createHmac('sha256', PROOF_SECRET).update(JSON.stringify([host, owner])).digest('hex');

interface FixtureCheck {
  readonly id: string;
  readonly title: string;
  readonly status: string;
  readonly evidence: string;
  readonly recommendation: string;
}

interface FixtureReport {
  readonly target: string;
  readonly observedAt: string;
  readonly httpStatus: number;
  readonly checks: FixtureCheck[];
}

const fixtureReport = (target: string): FixtureReport => ({ target, observedAt: '2026-12-12T00:00:00Z', httpStatus: 200, checks: [
  { id: 'hsts', title: 'HSTS', status: 'missing', evidence: 'なし', recommendation: '設定する' },
] });
const quickAudit = (target: string): Promise<FixtureReport> => Promise.resolve(fixtureReport(target));

/** 診断モックが受け取るオプションのうち本テストが読む形。 */
interface TestAuditCallOptions {
  onProgress(phase: string): void;
  readonly allowedHosts: readonly string[];
  readonly targetHosts: readonly string[];
  readonly publicOnly: boolean;
  readonly auditMode?: string;
  readonly leaseId?: string;
}

type TestAuditFn = (target: string, options: TestAuditCallOptions) => Promise<unknown>;

/** DNS TXT 確認コード用リゾルバの最小形。 */
interface TestProofResolver {
  resolveTxt(name: string): Promise<readonly (readonly string[])[]>;
  cancel(): void;
}

/** startPortfolio に渡す設定のうち本テストが使う形。 */
interface StartPortfolioOverrides {
  readonly audit?: TestAuditFn | undefined;
  readonly allowPublicChecks?: boolean | undefined;
  readonly proofSecret?: string | undefined;
  readonly makeProofResolver?: (() => TestProofResolver) | undefined;
}

async function reportDirectory(t: TestContext): Promise<string> {
  const directory = await mkdtemp(join(tmpdir(), 's7-portfolio-'));
  t.after(() => rm(directory, { recursive: true, force: true }));
  await writeFile(join(directory, 'report.html'), '<!doctype html><title>fixture</title>');
  await writeFile(join(directory, 'report.pdf'), '%PDF-1.7\n%%EOF\n');
  return directory;
}

async function startPortfolio(t: TestContext, auditSettings: StartPortfolioOverrides): Promise<string> {
  const server: Server = await createPortfolioServer({
    directory: await reportDirectory(t), auth: 'basic',
    basicCredentials: JSON.stringify({ owner: sha256(CREDENTIALS.owner), other: sha256(CREDENTIALS.other) }),
    auditSettings: { origin: ORIGIN, allowedHosts: ['site.example'], ...auditSettings },
  });
  await new Promise<void>((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', () => { resolve(); });
  });
  t.after(() => new Promise<void>((resolve) => {
    server.closeAllConnections();
    server.close(() => { resolve(); });
  }));
  const address = server.address();
  if (address === null || typeof address === 'string') throw new Error('portfolio server address unavailable');
  return 'http://127.0.0.1:' + String(address.port);
}

interface SendResult {
  readonly status: number | undefined;
  readonly headers: IncomingHttpHeaders;
  readonly body: string;
}

interface SendOptions {
  readonly method?: string | undefined;
  readonly headers?: Readonly<Record<string, string | string[]>> | undefined;
  readonly body?: string | undefined;
}

function send(base: string, path: string, { method = 'GET', headers = {}, body }: SendOptions = {}): Promise<SendResult> {
  return new Promise<SendResult>((resolve, reject) => {
    const outgoing = request(base + path, { method, headers, agent: false }, (response) => {
      const chunks: Buffer[] = [];
      response.on('data', (chunk: Buffer) => { chunks.push(chunk); });
      response.on('error', reject);
      response.on('end', () => { resolve({ status: response.statusCode, headers: response.headers, body: Buffer.concat(chunks).toString() }); });
    });
    outgoing.on('error', reject);
    outgoing.end(body);
  });
}

/** 文字列として期待する応答ヘッダを取り出す。 */
function headerString(headers: IncomingHttpHeaders, name: string): string {
  const value: unknown = headers[name];
  if (typeof value !== 'string') throw new Error(`missing string header: ${name}`);
  return value;
}

/** 診断の結果画面への経路（location ヘッダ）を取り出す。 */
function locationOf(result: SendResult): string {
  const location: unknown = result.headers['location'];
  if (typeof location !== 'string') throw new Error('missing location header');
  return location;
}

/** 拒否された要求のエラーから code を取り出す（無ければ undefined）。 */
function errorCodeOf(error: unknown): unknown {
  if (!isRecord(error)) return undefined;
  return error['code'];
}

interface PostFormOptions {
  readonly user?: UserName | null | undefined;
  readonly origin?: string | null | undefined;
  readonly headers?: Readonly<Record<string, string | string[]>> | undefined;
}

function postForm(base: string, path: string, values: Record<string, string> | undefined, { user = 'owner', origin = ORIGIN, headers = {} }: PostFormOptions = {}): Promise<SendResult> {
  return send(base, path, {
    method: 'POST',
    headers: {
      ...(user !== null ? as(user) : {}), ...(origin !== null ? { origin } : {}),
      'content-type': 'application/x-www-form-urlencoded', ...headers,
    },
    body: values === undefined ? undefined : new URLSearchParams(values).toString(),
  });
}

const stateOf = async (base: string, route: string, user: UserName = 'owner'): Promise<string> => {
  const parsed: unknown = JSON.parse((await send(base, route + '/status', { headers: as(user) })).body);
  if (!isRecord(parsed)) throw new Error('status response must be a JSON object');
  const state: unknown = parsed['state'];
  if (typeof state !== 'string') throw new Error('status response must carry a string state');
  return state;
};

async function runJob(base: string, values: Record<string, string> | undefined, user: UserName = 'owner'): Promise<{ route: string; id: string; state: string }> {
  const created = await postForm(base, '/diagnosis', values, { user });
  assert.equal(created.status, 303, `診断の作成: HTTP ${String(created.status)}`);
  const route: string = locationOf(created);
  assert.equal((await postForm(base, route + '/run', undefined, { user })).status, 303);
  const id: string | undefined = route.split('/').at(-1);
  if (id === undefined) throw new Error('route must end with a job id');
  return { route, id, state: await stateOf(base, route, user) };
}

// 実際の createWebAudit と runPassiveAudit を使い、DNS と接続だけをスタブにする（呼び出し回数を数える）。
function stubbedAudit(args: {
  readonly addressesFor: (host: string, call: number) => string[];
  readonly https: HttpRequestFn;
  readonly http: HttpRequestFn;
}): { audit: WebAuditFn; counts: { resolve4: number; https: number; http: number; mail: number; dns: number } } {
  const { addressesFor, https, http } = args;
  const counts = { resolve4: 0, https: 0, http: 0, mail: 0, dns: 0 };
  const audit = createWebAudit({
    allowedHosts: ['site.example'],
    transport: (target, options) => runPassiveAudit(target, {
      ...(options ?? {}),
      makeResolver: () => ({ cancel() {}, resolve4(host: string) {
        counts.resolve4 += 1;
        return Promise.resolve(addressesFor(host, counts.resolve4));
      } }),
      httpsRequest: (requestOptions, callback) => { counts.https += 1; return https(requestOptions, callback); },
      httpRequest: (requestOptions, callback) => { counts.http += 1; return http(requestOptions, callback); },
    }),
    mail: () => { counts.mail += 1; return Promise.resolve([]); },
    dns: () => { counts.dns += 1; return Promise.resolve([]); },
  });
  return { audit, counts };
}

const refuse = (): never => { throw new Error('must not connect'); };

/** runPassiveAudit に渡される接続オプションのうち本テストが読む形。 */
interface RecordedRequest extends PinnedRequestOptions {
  readonly lookup?: unknown;
}

/** 固定応答を返す HttpRequestFn のフェイク（end() でコールバックを呼ぶ）。 */
function respond(record: RecordedRequest[], { statusCode, headers = {}, body = '' }: {
  readonly statusCode: number;
  readonly headers?: Readonly<Record<string, string>> | undefined;
  readonly body?: string | undefined;
}): HttpRequestFn {
  return (options, callback) => {
    record.push(options);
    const outgoing: HttpRequestLike = {
      on() {},
      once() {},
      end() {
        callback({
          statusCode, headers, complete: true, destroy() {},
          async *[Symbol.asyncIterator]() { await Promise.resolve(); yield Buffer.from(body); },
        });
      },
    };
    return outgoing;
  };
}

const verifiedProof = (host = 'new.example', owner = 'owner'): (() => TestProofResolver) => () => ({
  cancel() {},
  resolveTxt: () => Promise.resolve([[proofFor(host, owner)]]),
});

// ---- Basic 認証（全ページ・API・PDF）と検索エンジンへの登録防止 ----

test('未認証・誤った資格情報では、全ページ・API・PDF・進捗・実行・未知のパスが 401（noindex・no-store 付き）', async (t) => {
  const base = await startPortfolio(t, { audit: quickAudit });
  const { id } = await runJob(base, { url: 'https://site.example/' });
  const paths = ['/', '/report.html', '/report.pdf', '/assets/audit-progress.js', '/robots.txt', '/nonexistent', '/diagnosis',
    `/results/${id}`, `/results/${id}/status`, `/results/${id}/report.html`, `/results/${id}/report.pdf`, `/results/${id}/run`];
  const requests: readonly (readonly [string, string])[] = [
    ...paths.flatMap((path: string): (readonly [string, string])[] => ['GET', 'HEAD'].map((method: string): readonly [string, string] => [method, path])),
    ['POST', '/diagnosis'], ['POST', `/results/${id}/run`], ['PUT', '/report.pdf'], ['DELETE', `/results/${id}`], ['OPTIONS', '/'],
  ];
  const invalid: readonly (string | string[] | undefined)[] = [
    undefined,
    basic('owner:' + 'x'.repeat(43)),
    basic('nobody:' + 'a'.repeat(43)),
    basic(CREDENTIALS.owner).slice(0, -2),
    'Basic ' + Buffer.from('owner' + 'a'.repeat(43)).toString('base64'),
    'Bearer ' + 'a'.repeat(43),
    [basic(CREDENTIALS.owner), basic(CREDENTIALS.owner)],
  ];
  for (const [index, authorization] of invalid.entries()) {
    for (const [method, path] of requests) {
      const response = await send(base, path, { method, headers: { origin: ORIGIN, ...(authorization === undefined ? {} : { authorization }) } });
      const label = `${method} ${path}（無効な資格情報 ${String(index)}）`;
      assert.equal(response.status, 401, label);
      assert.match(headerString(response.headers, 'www-authenticate'), /^Basic realm=/, label);
      assert.equal(response.headers['x-robots-tag'], 'noindex, nofollow', label);
      assert.equal(response.headers['cache-control'], 'private, no-store', label);
      if (method !== 'HEAD') assert.equal(response.body, 'Authentication required.\n', label);
    }
  }
  assert.equal(await stateOf(base, `/results/${id}`), 'completed', '拒否した要求で持ち主の結果を変えない');
});

test('有効な資格情報では各ページ・PDF・進捗を取得でき、すべての応答に noindex と no-store が付く', async (t) => {
  const base = await startPortfolio(t, { audit: quickAudit });
  const { id } = await runJob(base, { url: 'https://site.example/' });
  const expected: readonly (readonly [string, number, string])[] = [
    ['/', 200, 'text/html'], ['/report.html', 200, 'text/html'], ['/report.pdf', 200, 'application/pdf'],
    ['/assets/audit-progress.js', 200, 'text/javascript'], [`/results/${id}`, 200, 'text/html'],
    [`/results/${id}/status`, 200, 'application/json'], [`/results/${id}/report.html`, 200, 'text/html'],
    [`/results/${id}/report.pdf`, 200, 'application/pdf'], ['/robots.txt', 404, 'text/plain'], [`/results/${id}/run`, 404, 'text/plain'],
  ];
  for (const [path, status, type] of expected) {
    for (const method of ['GET', 'HEAD']) {
      const response = await send(base, path, { method, headers: as('owner') });
      const label = `${method} ${path}`;
      assert.equal(response.status, status, label);
      const contentType: string = headerString(response.headers, 'content-type');
      assert.ok(contentType.startsWith(type), `${label} ${contentType}`);
      assert.equal(response.headers['x-robots-tag'], 'noindex, nofollow', label);
      assert.equal(response.headers['cache-control'], 'private, no-store', label);
    }
  }
  for (const path of ['/', `/results/${id}`, `/results/${id}/report.html`]) {
    assert.ok((await send(base, path, { headers: as('owner') })).body.includes(ROBOTS_META), path);
  }
  const denied = await send(base, '/report.pdf', { method: 'PUT', headers: as('owner') });
  assert.equal(denied.status, 405);
  assert.equal(denied.headers['x-robots-tag'], 'noindex, nofollow');
});

test('Web 診断の経路は Basic 認証の構成でだけ有効になる（Access・IAP の JWT 構成とは組み合わせない）', async (t) => {
  const directory = await reportDirectory(t);
  const { publicKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
  const jwksPath = join(directory, 'jwks.json');
  await writeFile(jwksPath, JSON.stringify({ keys: [{ ...publicKey.export({ format: 'jwk' }), kid: 's7', alg: 'RS256', use: 'sig' }] }));
  await assert.rejects(createPortfolioServer({
    directory, auth: 'cloudflare', issuer: 'https://example.cloudflareaccess.com', audience: 'portfolio-example', jwksPath,
    auditSettings: { origin: ORIGIN, allowedHosts: ['site.example'], audit: quickAudit },
  }), /Basic authentication/);
});

// ---- 利用者間の漏洩防止 ----

test('他の利用者は結果・進捗・HTML・PDF を読めず、実行もできない（存在しない ID と区別できない 404）', async (t) => {
  const base = await startPortfolio(t, { audit: quickAudit });
  const { id } = await runJob(base, { url: 'https://site.example/' });
  const missing = await send(base, `/results/${randomUUID()}`, { headers: as('other') });
  assert.equal(missing.status, 404);
  for (const suffix of ['', '/status', '/report.html', '/report.pdf']) {
    for (const method of ['GET', 'HEAD']) {
      const response = await send(base, `/results/${id}${suffix}`, { method, headers: as('other') });
      assert.equal(response.status, 404, `${method} ${suffix}`);
      assert.equal(response.headers['content-type'], missing.headers['content-type'], `${method} ${suffix}`);
      if (method === 'GET') assert.equal(response.body, missing.body, suffix);
    }
  }
  assert.equal((await postForm(base, `/results/${id}/run`, undefined, { user: 'other' })).status, 404);
  const own = await send(base, `/results/${id}/report.pdf`, { headers: as('owner') });
  assert.equal(own.status, 200);
  assert.ok(own.body.startsWith('%PDF-'));
});

// ---- SSRF・プライベート IP・クラウドのメタデータ ----

test('メタデータ・内部向け・特殊用途のアドレスに解決される名前へは、HTTP も HTTPS も接続しない', async () => {
  const addressSets: readonly (readonly string[])[] = [
    ['169.254.169.254'], ['169.254.170.2'], ['100.100.100.200'], ['10.0.0.1'], ['172.31.255.254'], ['192.168.0.1'],
    ['127.0.0.53'], ['0.0.0.0'], ['100.64.0.1'], ['198.51.100.7'], ['240.0.0.1'],
    ['8.8.8.8', '169.254.169.254'], ['::ffff:169.254.169.254'], ['fd00:ec2::254'],
  ];
  for (const addresses of addressSets) {
    let connections = 0;
    const connect = (): never => { connections += 1; throw new Error('must not connect'); };
    await assert.rejects(runPassiveAudit('https://metadata.google.internal/', {
      allowedHosts: ['metadata.google.internal'],
      makeResolver: () => ({ cancel() {}, resolve4: () => Promise.resolve(addresses) }),
      httpsRequest: connect, httpRequest: connect,
    }), { code: 'address-not-allowed' }, addresses.join(','));
    assert.equal(connections, 0, addresses.join(','));
  }
});

test('公開チェックでも、IP の直接指定（10進・8進・16進・短縮・IPv6）・非標準ポート・認証情報・http(s) 以外は受け付けない', async (t) => {
  const calls: string[] = [];
  const base = await startPortfolio(t, { allowPublicChecks: true, proofSecret: PROOF_SECRET,
    audit: (target) => { calls.push(target); return Promise.resolve(fixtureReport(target)); } });
  for (const url of [
    'http://169.254.169.254/latest/meta-data/', 'http://2852039166/', 'http://0xa9fea9fe/', 'http://0251.0376.0251.0376/',
    'http://169.254.43518/', 'http://127.1/', 'http://[::ffff:169.254.169.254]/', 'http://[fd00:ec2::254]/', 'http://[::1]/',
    'http://localhost/', 'http://metadata/', 'https://metadata.google.internal:8443/', 'http://new.example:443/',
    'http://user:pass@metadata.google.internal/', 'file:///etc/passwd', 'gopher://127.0.0.1:6379/_', 'javascript:alert(1)', '',
  ]) {
    for (const mode of ['public', 'verified', 'challenge']) {
      const response = await postForm(base, '/diagnosis', { url, mode });
      assert.equal(response.status, 400, `${mode} ${url}`);
      assert.doesNotMatch(response.body, /user:pass|_securi-verify/, `${mode} ${url}`);
    }
  }
  assert.deepEqual(calls, []);
});

test('公開チェックで受け付けた名前がメタデータや内部 IP に解決されたら、接続せずに失敗し、その IP を表示しない', async (t) => {
  const renamedHosts: readonly (readonly [string, string])[] = [['metadata.google.internal', '169.254.169.254'], ['internal-name.example', '10.0.0.1']];
  for (const [host, address] of renamedHosts) {
    const { audit, counts } = stubbedAudit({ addressesFor: () => [address], https: refuse, http: refuse });
    const base = await startPortfolio(t, { allowPublicChecks: true, proofSecret: PROOF_SECRET, audit });
    const job = await runJob(base, { url: `http://${host}/`, mode: 'public' });
    assert.equal(job.state, 'failed', host);
    assert.deepEqual({ resolve4: counts.resolve4, https: counts.https, http: counts.http }, { resolve4: 1, https: 0, http: 0 }, host);
    const page = await send(base, job.route, { headers: as('owner') });
    assert.ok(!page.body.includes(address), host);
  }
});

test('DNS は 1 回だけ引き、HTTPS・HTTP とも最初に検証した公開 IPv4 へ接続する（DNS rebinding で内部へ向け直せない）', async (t) => {
  const requests: RecordedRequest[] = [];
  const { audit, counts } = stubbedAudit({
    addressesFor: (_host, call) => (call === 1 ? ['8.8.8.8'] : ['169.254.169.254']),
    https: respond(requests, { statusCode: 200, headers: { 'content-type': 'text/html; charset=utf-8' }, body: '<!doctype html><title>t</title>' }),
    http: respond(requests, { statusCode: 301, headers: { location: 'https://new.example/' } }),
  });
  const base = await startPortfolio(t, { allowPublicChecks: true, proofSecret: PROOF_SECRET, audit, makeProofResolver: verifiedProof() });
  const job = await runJob(base, { url: 'https://new.example/', mode: 'verified' });
  assert.equal(job.state, 'completed');
  assert.equal(counts.resolve4, 1);
  assert.deepEqual([counts.https, counts.http], [1, 1]);
  for (const options of requests) {
    assert.equal(options.hostname, '8.8.8.8');
    const pinnedHeaders = options.headers;
    if (pinnedHeaders === undefined) throw new Error('pinned request must carry headers');
    assert.equal(pinnedHeaders['host'], 'new.example');
    assert.equal(options.family, 4);
    assert.equal(options.agent, false);
    assert.equal(options.lookup, undefined);
    assert.equal(options.path, '/');
    // 時間と応答ヘッダーの大きさに上限を付ける。
    assert.ok(options.signal instanceof AbortSignal);
    assert.equal(options.maxHeaderSize, 16_384);
  }
  const secure = requests.find((options) => options.port === 443);
  if (secure === undefined) throw new Error('https request must be recorded');
  assert.equal(secure.servername, 'new.example');
  assert.equal(secure.rejectUnauthorized, true);
});

test('公開 HTML の外部資産・メタ転送・HTTP の転送先へは接続せず、fetch も使わない', async (t) => {
  const realFetch = globalThis.fetch;
  let fetchCalls = 0;
  globalThis.fetch = () => {
    fetchCalls += 1;
    return Promise.reject(new Error('fetch must not be used'));
  };
  t.after(() => { globalThis.fetch = realFetch; });
  const markup = [
    '<!doctype html><html><head><title>t</title>',
    '<meta http-equiv="refresh" content="0;url=http://192.168.0.1/">',
    '<link rel="stylesheet" href="//10.0.0.1/a.css"><link rel="preload" href="http://metadata.google.internal/x" as="fetch">',
    '<script src="https://evil.example/x.js"></script><script src="http://169.254.169.254/latest/meta-data/"></script>',
    '</head><body><img src="http://169.254.169.254/latest/meta-data/iam/"><iframe src="http://127.0.0.1:3000/"></iframe>',
    '<form action="http://10.0.0.1/"></form></body></html>',
  ].join('');
  const requests: RecordedRequest[] = [];
  const { audit, counts } = stubbedAudit({
    addressesFor: () => ['8.8.8.8'],
    https: respond(requests, { statusCode: 200, headers: { 'content-type': 'text/html; charset=utf-8' }, body: markup }),
    http: respond(requests, { statusCode: 301, headers: { location: 'http://169.254.169.254/latest/meta-data/' } }),
  });
  const base = await startPortfolio(t, { allowPublicChecks: true, proofSecret: PROOF_SECRET, audit, makeProofResolver: verifiedProof() });
  const job = await runJob(base, { url: 'https://new.example/', mode: 'verified' });
  assert.equal(job.state, 'completed');
  assert.deepEqual({ ...counts, fetch: fetchCalls }, { resolve4: 1, https: 1, http: 1, mail: 1, dns: 1, fetch: 0 });
  assert.ok(requests.every((options) => options.hostname === '8.8.8.8' && options.path === '/'));
  const report = await send(base, `${job.route}/report.html`, { headers: as('owner') });
  assert.equal(report.status, 200);
  assert.doesNotMatch(report.body, /meta-data|192\.168\.0\.1|evil\.example/);
});

// ---- 同時診断数・入力量・処理の間隔 ----

test('入力は 2 KiB までの 1 件のフォームだけ。超過・別形式・重複項目では診断を作らない', async (t) => {
  const calls: string[] = [];
  const base = await startPortfolio(t, { audit: (target) => { calls.push(target); return Promise.resolve(fixtureReport(target)); } });
  const oversized = await postForm(base, '/diagnosis', { url: 'https://site.example/' + 'a'.repeat(4096) })
    .catch((error: unknown) => ({ status: errorCodeOf(error) }));
  assert.notEqual(oversized.status, 303);
  const rejectedBodies: readonly (readonly [string, string])[] = [
    ['url=https%3A%2F%2Fsite.example%2F&url=https%3A%2F%2Fsite.example%2F', 'application/x-www-form-urlencoded'],
    ['url=https%3A%2F%2Fsite.example%2F&mode=public&mode=verified', 'application/x-www-form-urlencoded'],
    [JSON.stringify({ url: 'https://site.example/' }), 'application/json'],
    ['url=https%3A%2F%2Fsite.example%2F', 'text/plain'],
  ];
  for (const [body, type] of rejectedBodies) {
    const response = await send(base, '/diagnosis', { method: 'POST', headers: { ...as('owner'), origin: ORIGIN, 'content-type': type }, body });
    assert.equal(response.status, 400, `${type} ${body.slice(0, 40)}`);
  }
  assert.equal((await postForm(base, '/diagnosis', { url: 'https://site.example/' })).status, 303, '拒否した入力で保存枠や間隔を消費しない');
  // Server-side auto-start (UX-F2) executes the admitted job without /run:
  // poll until exactly the valid target ran once (rejected inputs never call).
  const deadline = Date.now() + 25_000;
  while (calls.length === 0 && Date.now() < deadline) {
    await new Promise<void>((resolve) => { setTimeout(() => { resolve(); }, 100); });
  }
  assert.deepEqual(calls, ['https://site.example/']);
});

/** 外部から解決できる1回限りの完了ハンドル。 */
function deferredVoid(): { promise: Promise<void>; resolve: () => void } {
  let settleFn: (() => void) | undefined;
  const promise = new Promise<void>((resolve) => { settleFn = () => { resolve(); }; });
  if (settleFn === undefined) throw new Error('promise executor must run synchronously');
  const resolveFn: () => void = settleFn;
  return { promise, resolve: () => { resolveFn(); } };
}

test('同時に動く診断は 1 件。実行中の新規受付はキューに入り、待機中の他人の診断も失敗させず、開始間隔は保たれる', async (t) => {
  const started = deferredVoid();
  const hold = deferredVoid();
  const base = await startPortfolio(t, { audit: async (target) => {
    started.resolve();
    await hold.promise;
    return fixtureReport(target);
  } });
  const first: string = locationOf(await postForm(base, '/diagnosis', { url: 'https://site.example/' }));
  const second: string = locationOf(await postForm(base, '/diagnosis', { url: 'https://site.example/' }, { user: 'other' }));
  const running = postForm(base, first + '/run', undefined);
  const settle = async (route: string, user: UserName): Promise<string | undefined> => {
    const deadline = Date.now() + 25_000;
    let state: string | undefined;
    while (Date.now() < deadline) {
      state = await stateOf(base, route, user);
      if (state === 'completed' || state === 'failed') return state;
      await new Promise<void>((resolve) => { setTimeout(() => { resolve(); }, 100); });
    }
    return state;
  };
  try {
    await started.promise;
    const busy = await postForm(base, '/diagnosis', { url: 'https://site.example/' }, { user: 'other' });
    assert.equal(busy.status, 303);
    assert.equal((await postForm(base, second + '/run', undefined, { user: 'other' })).status, 303);
    assert.equal(await stateOf(base, second, 'other'), 'queued');
  } finally {
    hold.resolve();
  }
  assert.equal((await running).status, 303);
  assert.equal(await stateOf(base, first), 'completed');
  assert.equal(await settle(second, 'other'), 'completed');
  const tooSoon = await postForm(base, '/diagnosis', { url: 'https://site.example/' });
  assert.equal(tooSoon.status, 303);
  assert.equal(await stateOf(base, locationOf(tooSoon)), 'queued');
});

// ---- 認証情報・秘密情報をログと応答に出さない ----

test('認証の失敗・診断の例外・確認用の秘密を、console の出力にも応答にも出さない', async (t) => {
  const captured: string[] = [];
  type ConsoleMethodName = 'log' | 'info' | 'warn' | 'error' | 'debug' | 'trace';
  const methods: readonly ConsoleMethodName[] = ['log', 'info', 'warn', 'error', 'debug', 'trace'];
  const originals: Record<ConsoleMethodName, (...args: unknown[]) => void> = {
    log: console.log, info: console.info, warn: console.warn, error: console.error, debug: console.debug, trace: console.trace,
  };
  for (const name of methods) {
    console[name] = (...args: unknown[]): void => { captured.push(args.map((arg: unknown): string => String(arg)).join(' ')); };
  }
  t.after(() => { for (const name of methods) console[name] = originals[name]; });
  const exceptionMarker = 'S7-AUDIT-EXCEPTION-MARKER';
  const wrongPassword = 'S7PASSWORDMARKER'.padEnd(43, 'x');
  const base = await startPortfolio(t, { allowPublicChecks: true, proofSecret: PROOF_SECRET,
    audit: () => Promise.reject(new Error(`${exceptionMarker} ${PROOF_SECRET} internal detail`)) });
  const bodies: string[] = [];
  bodies.push((await send(base, '/', { headers: { authorization: basic('owner:' + wrongPassword) } })).body);
  bodies.push((await postForm(base, '/diagnosis', { url: 'https://new.example/', mode: 'challenge' })).body);
  const job = await runJob(base, { url: 'https://new.example/', mode: 'public' });
  // Auto-start/queue (UX-F2): the terminal state may land after runJob's
  // snapshot, so poll to terminal before asserting.
  let terminalState = job.state;
  const failDeadline = Date.now() + 25_000;
  while (terminalState !== 'failed' && terminalState !== 'completed' && Date.now() < failDeadline) {
    await new Promise<void>((resolve) => { setTimeout(() => { resolve(); }, 100); });
    terminalState = await stateOf(base, job.route);
  }
  assert.equal(terminalState, 'failed');
  bodies.push((await send(base, job.route, { headers: as('owner') })).body);
  bodies.push((await send(base, job.route + '/status', { headers: as('owner') })).body);
  const challengeBody: string | undefined = bodies[1];
  const failureBody: string | undefined = bodies[2];
  if (challengeBody === undefined || failureBody === undefined) throw new Error('expected response bodies');
  assert.match(challengeBody, /_securi-verify\.new\.example/, '前提：確認コードの画面を取得している');
  assert.match(failureBody, /診断を完了できませんでした/);
  for (const secret of [exceptionMarker, PROOF_SECRET, wrongPassword, 'a'.repeat(43), basic(CREDENTIALS.owner)]) {
    assert.ok(!bodies.some((body) => body.includes(secret)), `応答に秘密の値（${secret.slice(0, 8)}…）`);
    assert.ok(!captured.some((line) => line.includes(secret)), `console に秘密の値（${secret.slice(0, 8)}…）`);
  }
});

async function freePort(): Promise<number> {
  const probe = createServer();
  await new Promise<void>((resolve) => { probe.listen(0, '127.0.0.1', () => { resolve(); }); });
  const address = probe.address();
  if (address === null || typeof address === 'string') throw new Error('probe address unavailable');
  const port: number = address.port;
  await new Promise<void>((resolve) => { probe.close(() => { resolve(); }); });
  return port;
}

test('起動設定の誤りでは、資格情報の内容を含まない固定の文言だけを標準エラーに出して終了する', async (t) => {
  const directory = await reportDirectory(t);
  const marker = 'S7-CREDENTIAL-MARKER-not-json';
  const result = spawnSync(process.execPath, [join(POC, 'bin/portfolio.mjs')], {
    env: { PATH: process.env['PATH'], PORTFOLIO_AUTH: 'basic', PORTFOLIO_REPORT_DIR: directory,
      PORTFOLIO_PORT: String(await freePort()), PORTFOLIO_BASIC_CREDENTIALS: marker },
    encoding: 'utf8', timeout: 15_000,
  });
  assert.equal(result.status, 1);
  assert.equal(result.stderr.trim(), 'Portfolio startup failed. Check authentication configuration, report files and port.');
  assert.ok(!(result.stdout + result.stderr).includes('MARKER'));
});

// ---- 診断対象の許可範囲 ----

/** 型に合わない設定で createAuditRoutes を呼ぶための境界（不正型の引数テスト用）。 */
function createRoutesWithUnknownOptions(options: unknown): unknown {
  const result: unknown = Reflect.apply(createAuditRoutes, undefined, [options]);
  return result;
}

test('診断の許可リストと正規オリジンは完全一致の形式だけを受け付ける（起動時に拒否）', () => {
  for (const origin of ['https://portfolio.example/', 'http://portfolio.example', 'https://PORTFOLIO.example', 'https://portfolio.example:443']) {
    assert.throws(() => createRoutesWithUnknownOptions({ origin, allowedHosts: ['site.example'], audit: quickAudit }), /origin/, origin);
  }
  const invalidAllowedHosts: readonly unknown[] = [[], ['*.example'], ['site.example.'], ['127.0.0.1'], ['site.example:443'], ['SITE.EXAMPLE'],
    ['https://site.example'], Array.from({ length: 21 }, (_, index) => `h${String(index)}.example`), 'site.example'];
  for (const allowedHosts of invalidAllowedHosts) {
    assert.throws(() => createRoutesWithUnknownOptions({ origin: ORIGIN, allowedHosts, audit: quickAudit }), String(allowedHosts));
  }
});

test('公開チェックを無効にした構成では、登録外のホストを受け付けず、mode の指定でも範囲を広げられない', async (t) => {
  const calls: ({ target: string } & TestAuditCallOptions)[] = [];
  const base = await startPortfolio(t, { audit: (target, options) => { calls.push({ target, ...options }); return Promise.resolve(fixtureReport(target)); } });
  for (const mode of [undefined, 'public', 'verified', 'challenge']) {
    assert.equal((await postForm(base, '/diagnosis', { url: 'https://other.example/', ...(mode !== undefined ? { mode } : {}) })).status, 400, String(mode));
  }
  for (const url of ['https://site.example:8443/', 'https://sub.site.example/']) {
    assert.equal((await postForm(base, '/diagnosis', { url })).status, 400, url);
  }
  // Entry normalization (UX-F1): http:// and path/query forms normalize to
  // the canonical https origin before the registered-host check, so the
  // allowlist still matches the exact hostname. With server-side queueing
  // these admitted jobs execute in order behind the start interval.
  for (const url of ['http://site.example/', 'https://site.example/path?x=1']) {
    assert.equal((await postForm(base, '/diagnosis', { url })).status, 303, url);
  }
  const job = await runJob(base, { url: 'site.example', mode: 'public' });
  const deadline = Date.now() + 30_000;
  let state: string = job.state;
  while (state !== 'completed' && state !== 'failed' && Date.now() < deadline) {
    await new Promise<void>((resolve) => { setTimeout(() => { resolve(); }, 100); });
    state = await stateOf(base, job.route);
  }
  assert.equal(state, 'completed');
  assert.equal(calls.length, 3);
  for (const call of calls) {
    assert.deepEqual(call.targetHosts, ['site.example']);
    assert.equal(call.publicOnly, false);
  }
});

test('DNS TXT の確認コードは利用者ごとに異なり、他人のコードでは通常診断に進めない', async (t) => {
  assert.notEqual(proofFor('new.example', 'owner'), proofFor('new.example', 'other'));
  const proofCases: readonly (readonly [UserName, string])[] = [['other', 'failed'], ['owner', 'completed']];
  for (const [user, expected] of proofCases) {
    const calls: ({ target: string } & TestAuditCallOptions)[] = [];
    const base = await startPortfolio(t, { allowPublicChecks: true, proofSecret: PROOF_SECRET, makeProofResolver: verifiedProof('new.example', 'owner'),
      audit: (target, options) => { calls.push({ target, ...options }); return Promise.resolve(fixtureReport(target)); } });
    const job = await runJob(base, { url: 'https://new.example/', mode: 'verified' }, user);
    assert.equal(job.state, expected, user);
    assert.deepEqual(calls.map(({ targetHosts, publicOnly }) => ({ targetHosts, publicOnly })),
      expected === 'completed' ? [{ targetHosts: ['new.example'], publicOnly: false }] : [], user);
  }
});

test('Origin が無い・異なる・null・重複する POST は 403 で、診断を作らず実行もしない', async (t) => {
  const calls: string[] = [];
  const base = await startPortfolio(t, { audit: (target) => { calls.push(target); return Promise.resolve(fixtureReport(target)); } });
  const route: string = locationOf(await postForm(base, '/diagnosis', { url: 'https://site.example/' }));
  for (const origin of [undefined, 'https://evil.example', 'null', 'http://portfolio.example', [ORIGIN, ORIGIN]]) {
    const headers = origin === undefined ? {} : { origin };
    assert.equal((await postForm(base, '/diagnosis', { url: 'https://site.example/' }, { origin: null, headers })).status, 403, String(origin));
    assert.equal((await postForm(base, route + '/run', undefined, { origin: null, headers })).status, 403, String(origin));
  }
  assert.deepEqual(calls, ['https://site.example/'], 'auto-start runs the admitted job exactly once; rejected origins never execute');
  assert.equal(await stateOf(base, route), 'completed');
});
