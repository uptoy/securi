import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { createHash, generateKeyPairSync, scryptSync, sign } from 'node:crypto';
import { mkdtemp, rm, symlink, writeFile } from 'node:fs/promises';
import { createServer, request } from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { createPortfolioServer, loadPortfolioAuditSettings, startPortfolio, webCheckFetchJson } from '../bin/portfolio.mjs';
import { createWebAudit } from '../src/web-audit.mjs';

const { privateKey, publicKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
const issuer = 'https://example.cloudflareaccess.com';
const audience = 'portfolio-example';
const keyId = 'example-key';
const jwtHeader = { alg: 'RS256', kid: keyId };
const htmlFixture = '<!doctype html><title>Portfolio fixture</title>';
const pdfFixture = '%PDF-1.7\n%%EOF\n';

function token(claimOverrides = {}, headerOverrides = {}) {
  const now = Math.floor(Date.now() / 1000);
  const claims = {
    iss: issuer, aud: [audience], type: 'app', sub: 'demo-user',
    email: 'guest@example.invalid', nbf: now - 10, iat: now - 10, exp: now + 600,
    ...claimOverrides,
  };
  const encoded = [{ ...jwtHeader, ...headerOverrides }, claims]
    .map((part) => Buffer.from(JSON.stringify(part)).toString('base64url')).join('.');
  return encoded + '.' + sign('RSA-SHA256', Buffer.from(encoded), privateKey).toString('base64url');
}

async function localFiles(t) {
  const directory = await mkdtemp(join(tmpdir(), 'portfolio-test-'));
  t.after(() => rm(directory, { recursive: true, force: true }));
  const jwksPath = join(directory, 'access.json');
  const jwk = { ...publicKey.export({ format: 'jwk' }), kid: keyId, alg: 'RS256', use: 'sig' };
  await Promise.all([
    writeFile(join(directory, 'report.html'), htmlFixture),
    writeFile(join(directory, 'report.pdf'), pdfFixture),
    writeFile(join(directory, 'private.json'), 'local-synthetic-private-data'),
    writeFile(jwksPath, JSON.stringify({ keys: [jwk] })),
  ]);
  return { directory, issuer, audience, jwksPath };
}

async function localServer(t, config) {
  const server = await createPortfolioServer(config);
  await new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', resolve);
  });
  t.after(() => new Promise((resolve, reject) => {
    server.close((error) => error ? reject(error) : resolve());
  }));
  return server.address().port;
}

function get(port, path, { jwt, method = 'GET', headers = {} } = {}) {
  return new Promise((resolve, reject) => {
    const outgoing = request({ host: '127.0.0.1', port, path, method, agent: false,
      headers: jwt ? { ...headers, 'Cf-Access-Jwt-Assertion': jwt } : headers }, (response) => {
      const chunks = [];
      response.on('data', (chunk) => chunks.push(chunk));
      response.on('error', reject);
      response.on('end', () => resolve({
        status: response.statusCode, headers: response.headers, body: Buffer.concat(chunks).toString(),
      }));
    });
    outgoing.on('error', reject);
    outgoing.end();
  });
}

test('verified Access identity can get HTML and download PDF, with private caching and indexing headers', async (t) => {
  const port = await localServer(t, await localFiles(t));
  const jwt = token();
  const html = await get(port, '/', { jwt });
  assert.equal(html.status, 200);
  assert.equal(html.body, htmlFixture);
  assert.match(html.headers['content-type'], /^text\/html/);
  assert.match(html.headers['content-security-policy'], /default-src 'none'/);
  assert.equal(html.headers['x-robots-tag'], 'noindex, nofollow');
  assert.equal(html.headers['cache-control'], 'private, no-store');
  const pdf = await get(port, '/report.pdf', { jwt });
  assert.equal(pdf.status, 200);
  assert.equal(pdf.body, pdfFixture);
  assert.equal(pdf.headers['content-type'], 'application/pdf');
  assert.equal(pdf.headers['content-disposition'], 'attachment; filename="report.pdf"');
  const pdfHead = await get(port, '/report.pdf', { jwt, method: 'HEAD' });
  assert.equal(pdfHead.status, 200);
  assert.equal(pdfHead.body, '');
  assert.equal(Number(pdfHead.headers['content-length']), Buffer.byteLength(pdfFixture));
});

test('missing, malformed, invalidly signed, expired or incorrectly scoped claims deny all report paths', async (t) => {
  const port = await localServer(t, await localFiles(t));
  const valid = token();
  const [header, payload, signature] = valid.split('.');
  const tampered = [header, payload, (signature.startsWith('A') ? 'B' : 'A') + signature.slice(1)].join('.');
  const invalidTokens = [
    undefined, 'malformed', tampered, token({ exp: 10 }), token({ nbf: 9999999999 }),
    token({ aud: ['other-application'] }), token({ iss: 'https://other.cloudflareaccess.com' }),
    token({ type: 'org' }), token({ email: undefined }), token({ sub: '' }),
    token({}, { kid: 'unknown-key' }), token({}, { alg: 'none' }), [valid, valid],
  ];
  for (const jwt of invalidTokens) {
    for (const path of ['/', '/report.html', '/report.pdf']) {
      const response = await get(port, path, { jwt });
      assert.equal(response.status, 401);
      assert.equal(response.body, 'Authentication required.\n');
      assert.equal(response.headers['x-robots-tag'], 'noindex, nofollow');
    }
  }
  assert.equal((await get(port, '/report.pdf', { method: 'HEAD' })).status, 401);
  assert.equal((await get(port, '/report.pdf', {
    headers: { 'CF-Access-Authenticated-User-Email': 'guest@example.invalid' },
  })).status, 401);
});

test('verified identities cannot invoke actions or read files outside exact artifact routes', async (t) => {
  const port = await localServer(t, await localFiles(t));
  const jwt = token();
  for (const path of ['/private.json', '/diagnose', '/%72eport.pdf', '/report.pdf?cache=1']) {
    assert.equal((await get(port, path, { jwt })).status, 404);
  }
  const denied = await get(port, '/report.pdf', { jwt, method: 'POST' });
  assert.equal(denied.status, 405);
  assert.equal(denied.headers.allow, 'GET, HEAD');
});

test('missing or invalid settings and symlinked assets fail closed at startup', async (t) => {
  const config = await localFiles(t);
  await assert.rejects(createPortfolioServer({ ...config, issuer: 'https://example.invalid' }));
  await assert.rejects(createPortfolioServer({ ...config, jwksPath: undefined }));

  const pdf = join(config.directory, 'report.pdf');
  await rm(pdf);
  await symlink(join(config.directory, 'private.json'), pdf);
  await assert.rejects(createPortfolioServer(config), { code: 'ELOOP' });
});

test('Cloud Run IAP accepts signed service-specific claims only', async (t) => {
  const config = await localFiles(t);
  const auth = 'iap';
  const iapAudience = '/projects/123456789/locations/asia-northeast1/services/portfolio';
  const iapIssuer = 'https://cloud.google.com/iap';
  const iapKeys = generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const jwk = { ...iapKeys.publicKey.export({ format: 'jwk' }), kid: keyId, alg: 'ES256', use: 'sig' };
  const iapConfig = { ...config, auth, audience: iapAudience };
  await assert.rejects(createPortfolioServer(iapConfig), /invalid signing key/);
  await writeFile(config.jwksPath, JSON.stringify({ keys: [jwk] }));
  await assert.rejects(createPortfolioServer({ ...iapConfig, audience: 'https://example.run.app' }), /audience/);
  await assert.rejects(createPortfolioServer({ ...iapConfig, auth: 'unknown' }), /authentication mode/);
  const port = await localServer(t, iapConfig);

  const now = Math.floor(Date.now() / 1000);
  function iapToken(overrides = {}, headerOverrides = {}, dsaEncoding = 'ieee-p1363') {
    const parts = [
      { alg: 'ES256', kid: keyId, ...headerOverrides },
      { iss: iapIssuer, aud: iapAudience, sub: 'acct:example', email: 'guest@example.invalid',
        iat: now - 10, exp: now + 590, ...overrides },
    ].map((part) => Buffer.from(JSON.stringify(part)).toString('base64url')).join('.');
    const signature = sign('sha256', Buffer.from(parts), { key: iapKeys.privateKey, dsaEncoding });
    return parts + '.' + signature.toString('base64url');
  }

  const header = 'X-Goog-IAP-JWT-Assertion';
  const valid = iapToken();
  const headers = { [header]: valid };
  assert.equal((await get(port, '/report.html', { headers })).status, 200);
  assert.equal((await get(port, '/report.pdf', { headers })).body, pdfFixture);
  assert.equal((await get(port, '/report.pdf', { headers, method: 'HEAD' })).status, 200);
  for (const candidate of [undefined, [valid, valid], token(), iapToken({ aud: [iapAudience] }),
    iapToken({ aud: iapAudience + '-other' }), iapToken({ iss: 'https://example.invalid' }),
    iapToken({ exp: now - 31 }), iapToken({ exp: now + 900 }), iapToken({ iat: now + 60 }),
    iapToken({ email: undefined }), iapToken({}, { alg: 'RS256' }), iapToken({}, {}, 'der')]) {
    const badHeaders = candidate === undefined ? {} : { [header]: candidate };
    assert.equal((await get(port, '/report.pdf', { headers: badHeaders })).status, 401);
  }
  assert.equal((await get(port, '/report.pdf', { jwt: valid })).status, 401);
  assert.equal((await get(port, '/report.pdf', { headers: {
    'X-Goog-Authenticated-User-Email': 'accounts.google.com:guest@example.invalid',
  } })).status, 401);
});

test('Basic is sufficient for every report route and cannot be bypassed with invalid or duplicate credentials', async (t) => {
  const config = await localFiles(t);
  const credential = 'guest:' + 'a'.repeat(43);
  const salt = Buffer.alloc(16, 1);
  const basicCredentials = JSON.stringify({
    guest: createHash('sha256').update(credential).digest('hex'),
    guest2: 'scrypt:' + salt.toString('hex') + ':' + scryptSync('guest2:sample-pass', salt, 32).toString('hex'),
  });
  const port = await localServer(t, { ...config, auth: 'basic', basicCredentials });
  const authorization = 'Basic ' + Buffer.from(credential).toString('base64');
  for (const route of ['/', '/report.html', '/report.pdf']) {
    for (const method of ['GET', 'HEAD']) {
      const unauthorized = await get(port, route, { method });
      assert.equal(unauthorized.status, 401);
      assert.match(unauthorized.headers['www-authenticate'], /^Basic /);
      assert.equal((await get(port, route, { method, headers: { authorization } })).status, 200);
    }
  }
  for (const rejected of [authorization.slice(0, -4), [authorization, authorization], 'Bearer ' + token()]) {
    assert.equal((await get(port, '/report.pdf', { headers: { authorization: rejected } })).status, 401);
  }
  const second = 'Basic ' + Buffer.from('guest2:sample-pass').toString('base64');
  assert.equal((await get(port, '/report.pdf', { headers: { authorization: second } })).status, 200);
  assert.equal((await get(port, '/diagnose', { method: 'POST', headers: { authorization } })).status, 405);
  await assert.rejects(createPortfolioServer({ ...config, auth: 'basic' }), /requires a JSON object/);
});

test('GET /healthz is unauthenticated liveness returning plain ok, while every other route stays gated', async (t) => {
  const config = await localFiles(t);
  const credential = 'guest:' + 'a'.repeat(43);
  const basicCredentials = JSON.stringify({ guest: createHash('sha256').update(credential).digest('hex') });
  const authorization = 'Basic ' + Buffer.from(credential).toString('base64');
  const port = await localServer(t, { ...config, auth: 'basic', basicCredentials });

  const health = await get(port, '/healthz');
  assert.equal(health.status, 200);
  assert.equal(health.body, 'ok');
  assert.equal(health.headers['content-type'], 'text/plain; charset=utf-8');
  assert.equal(health.headers['www-authenticate'], undefined);

  const head = await get(port, '/healthz', { method: 'HEAD' });
  assert.equal(head.status, 200);
  assert.equal(head.body, '');
  assert.equal(Number(head.headers['content-length']), 2);

  // Credentials are neither required nor consulted: valid and invalid both get liveness.
  assert.equal((await get(port, '/healthz', { headers: { authorization } })).body, 'ok');
  assert.equal((await get(port, '/healthz', { headers: { authorization: 'Basic bogus' } })).body, 'ok');

  const post = await get(port, '/healthz', { method: 'POST' });
  assert.equal(post.status, 405);
  assert.equal(post.headers.allow, 'GET, HEAD');

  // Exact raw target only: variants never bypass authentication.
  for (const path of ['/healthz/', '/healthz?probe=1']) {
    assert.equal((await get(port, path)).status, 401, path);
  }
  for (const path of ['/', '/report.html', '/report.pdf']) {
    assert.equal((await get(port, path)).status, 401, path);
  }
});

test('GET /healthz works under Access auth and never invokes the audit scan', async (t) => {
  const port = await localServer(t, await localFiles(t));
  const health = await get(port, '/healthz');
  assert.equal(health.status, 200);
  assert.equal(health.body, 'ok');
  assert.equal((await get(port, '/healthz', { jwt: 'not-a-token' })).status, 200);
  assert.equal((await get(port, '/')).status, 401);

  const config = await localFiles(t);
  const credential = 'owner:' + 'a'.repeat(43);
  let scans = 0;
  const auditPort = await localServer(t, {
    ...config, auth: 'basic',
    basicCredentials: JSON.stringify({ owner: createHash('sha256').update(credential).digest('hex') }),
    auditSettings: {
      origin: 'https://portfolio.example', allowedHosts: ['site.example'],
      async audit() {
        scans += 1;
        return { target: 'https://site.example/', observedAt: '2026-12-12T00:00:00Z', httpStatus: 200, checks: [] };
      },
    },
  });
  assert.equal((await get(auditPort, '/healthz')).status, 200);
  const authorization = 'Basic ' + Buffer.from(credential).toString('base64');
  assert.equal((await get(auditPort, '/healthz', { headers: { authorization } })).status, 200);
  assert.equal(scans, 0);
});

test('audit routes protect consent, one running job and per-user reports', async (t) => {
  const config = await localFiles(t);
  const ownerToken = 'owner:' + 'a'.repeat(43);
  const otherToken = 'other:' + 'b'.repeat(43);
  const hashed = (value) => createHash('sha256').update(value).digest('hex');
  const basicCredentials = JSON.stringify({ owner: hashed(ownerToken), other: hashed(otherToken) });
  const origin = 'https://portfolio.example';
  let entered;
  let release;
  const started = new Promise((resolve) => { entered = resolve; });
  const hold = new Promise((resolve) => { release = resolve; });
  const port = await localServer(t, {
    ...config, auth: 'basic', basicCredentials,
    auditSettings: {
      origin, allowedHosts: ['site.example'],
      async audit(target, { onProgress }) {
        onProgress('resolving');
        entered();
        await hold;
        return { target, observedAt: '2026-12-12T00:00:00Z', httpStatus: 200, checks: [
          { id: 'hsts', title: 'HSTS', status: 'missing', evidence: 'なし', recommendation: '設定する' },
        ] };
      },
    },
  });
  const authHeader = (credential) => 'Basic ' + Buffer.from(credential).toString('base64');
  const base = 'http://127.0.0.1:' + port;
  const post = (target, { from = origin, credential = ownerToken } = {}) => fetch(base + '/diagnosis', {
    method: 'POST', redirect: 'manual', headers: { origin: from, authorization: authHeader(credential) }, body: new URLSearchParams({ url: target }),
  });
  const read = (route, credential) => fetch(base + route, { headers: { authorization: authHeader(credential) } });
  const dashboard = await read('/', ownerToken);
  assert.match(await dashboard.text(), /<form/);
  assert.match(dashboard.headers.get('content-security-policy'), /form-action 'self'/);
  assert.equal(dashboard.headers.get('referrer-policy'), 'same-origin');
  assert.equal((await post('https://site.example/', { from: 'https://foreign.example' })).status, 403);
  assert.equal((await post('https://foreign.example/')).status, 400);
  const created = await post('https://site.example/');
  assert.equal(created.status, 303);
  const route = created.headers.get('location');
  assert.match(route, /^\/results\/[0-9a-f-]+$/);
  assert.match(await (await read(route, ownerToken)).text(), /診断状況/);
  assert.equal((await read(route + '/run', ownerToken)).status, 404);
  const run = (from) => fetch(base + route + '/run', {
    method: 'POST', redirect: 'manual', headers: { origin: from, authorization: authHeader(ownerToken) },
  });
  assert.equal((await run('https://foreign.example')).status, 403);
  const pending = run(origin);
  try {
    await started;
    const status = await (await read(route + '/status', ownerToken)).json();
    assert.equal(status.state, 'running');
    assert.match(status.message, /接続先を確認/);
    assert.equal((await post('https://site.example/', { credential: otherToken })).status, 429);
  } finally {
    release();
  }
  assert.equal((await pending).status, 303);
  assert.equal((await read(route + '/report.pdf', otherToken)).status, 404);
  assert.equal((await fetch(base + route + '/report.pdf')).status, 401);
  const result = await read(route, ownerToken);
  const resultMarkup = await result.text();
  assert.match(resultMarkup, /HSTS/);
  assert.match(resultMarkup, /総合評価：判定不能/);
  assert.match(resultMarkup, /項目別スコア/);
  assert.match(resultMarkup, /0 点（設定なし）/);
  const htmlReport = await read(route + '/report.html', ownerToken);
  const reportMarkup = await htmlReport.text();
  assert.match(reportMarkup, /HSTS/);
  for (const shared of ['総合評価：判定不能', '採点対象 8 項目（採点 1・未確認 0・所見なし 7）', '改善優先度 P1 0件 ／ P2 1件 ／ P3 0件']) {
    assert.ok(resultMarkup.includes(shared) && reportMarkup.includes(shared), shared);
  }
  const pdf = await read(route + '/report.pdf', ownerToken);
  assert.equal(pdf.headers.get('content-type'), 'application/pdf');
  assert.equal(Buffer.from(await pdf.arrayBuffer()).subarray(0, 5).toString(), '%PDF-');
});

test('result page shows the shared category radar and item bars, and omits the radar when fewer than three categories are scored', async () => {
  const { renderAuditPage } = await import('../src/web-ui.mjs');
  const { renderAuditHtml } = await import('../src/web-report.mjs');
  const job = { id: 'demo', target: 'https://site.example/', state: 'completed' };
  const checks = [
    ...['hsts', 'csp', 'nosniff', 'referrer'].map((id, i) => ({ id, title: id, status: ['review', 'observed', 'observed', 'missing'][i] })),
    { id: 'tls-certificate', title: 'TLS', category: 'tls', status: 'observed' },
    { id: 'https-redirect', title: '転送', category: 'https', status: 'observed' },
  ];
  const report = { target: job.target, checks, httpStatus: 200 };
  const results = renderAuditPage({ job: { ...job, report } });
  assert.match(results, /分野別スコアのレーダーチャート。1 SSL・TLS 100点、2 HTTPS・リダイレクト 100点、3 HTTPヘッダー 63点/);
  assert.match(results, /<meter min="0" max="100" value="50" aria-label="hsts 50点">/);
  assert.match(results, /<meter min="0" max="100" value="0" aria-label="referrer 0点">/);
  assert.match(results, /メール認証<\/strong> 未評価/);
  assert.match(results, /href="\/results\/demo\/report\.pdf" download/);
  assert.match(results, /この URL を再診断/);
  assert.doesNotMatch(results, /<script(?![^>]*src="\/assets\/audit-progress\.js")/);
  // 結果画面とダウンロード用 HTML は、同じ表示モデルから同じ本文を作る。
  const body = (markup) => markup.slice(markup.indexOf('<section'), markup.lastIndexOf('</section>'));
  const normalizeBody = (markup) => body(markup)
    .replace(/<details class="fold-section"><summary[^>]*>([^<]*)<\/summary>/g, '<h2>$1</h2>')
    .replace(/<details[^>]*>\s*<summary>[\s\S]*?<\/summary>/g, '')
    .replace(/<\/details>/g, '')
    .replace(/<h2 id="[^"]*"/g, '<h2');
  assert.equal(normalizeBody(results), normalizeBody(renderAuditHtml(report)));
  const redirected = renderAuditPage({ job: { ...job, report: { checks: [{ id: 'head-response', status: 'review' }], httpStatus: 302 } } });
  assert.doesNotMatch(redirected, /レーダーチャート/);
  assert.match(redirected, /総合評価：判定不能/);
  // 既定は内部用（CISA KEV を含む）。外部提示用を指定すると、結果画面も HTML・PDF と同じく KEV を含まない。
  const kevReport = { ...report, checks: [...checks, { id: 'kev-correlation', category: 'kev', title: 'CISA KEV 収載状況', status: 'unconfirmed', scoreable: false }] };
  assert.match(renderAuditPage({ job: { ...job, report: kevReport } }), /CISA KEV 収載状況/);
  const external = renderAuditPage({ job: { ...job, report: kevReport }, audience: 'external' });
  assert.doesNotMatch(external.replace(/<style>[\s\S]*?<\/style>/, ''), /KEV/);
  assert.equal(normalizeBody(external), normalizeBody(renderAuditHtml(kevReport, { audience: 'external' })));
});

test('result page shows the internal-inspection counts only in simple mode', async () => {
  const { renderAuditPage } = await import('../src/web-ui.mjs');
  const checks = [{ id: 'hsts', title: 'HSTS', category: 'headers', status: 'observed' }];
  const modeProjection = { total: 8, displayedCount: 6, withheldCounts: { other: 2 } };
  const line = '内部検査 8 項目中 6 項目を表示 ／ 非表示 2 項目（other 2 件）';
  const base = { id: 'demo', target: 'https://site.example/', state: 'completed' };

  const simple = renderAuditPage({
    job: { ...base, mode: 'simple', report: { target: base.target, checks, auditMode: 'simple', modeProjection } },
  });
  assert.equal(simple.split(line).length - 1, 1);
  const simpleByReport = renderAuditPage({
    job: { ...base, report: { target: base.target, checks, auditMode: 'simple', modeProjection } },
  });
  assert.ok(simpleByReport.includes(line));

  const detailed = renderAuditPage({
    job: { ...base, mode: 'detailed', report: { target: base.target, checks, auditMode: 'detailed', modeProjection } },
  });
  assert.doesNotMatch(detailed, /内部検査 \d+ 項目中/);
  const detailedByJob = renderAuditPage({
    job: { ...base, mode: 'detailed', report: { target: base.target, checks, modeProjection } },
  });
  assert.doesNotMatch(detailedByJob, /内部検査 \d+ 項目中/);

  const invalid = renderAuditPage({
    job: {
      ...base, mode: 'simple',
      report: { target: base.target, checks, auditMode: 'simple', modeProjection: { total: 8, displayedCount: 6, withheldCounts: { other: 1 } } },
    },
  });
  assert.doesNotMatch(invalid, /内部検査 \d+ 項目中/);
});

test('full result storage rejects a new request without evicting existing jobs', async (t) => {
  const config = await localFiles(t);
  const credentials = 'guest:' + 'a'.repeat(43);
  const port = await localServer(t, {
    ...config, auth: 'basic',
    basicCredentials: JSON.stringify({ guest: createHash('sha256').update(credentials).digest('hex') }),
    auditSettings: { allowedHosts: ['site.example'], origin: 'https://portfolio.example' },
  });
  const origin = 'http://127.0.0.1:' + port;
  const authorization = 'Basic ' + Buffer.from(credentials).toString('base64');
  const start = () => fetch(origin + '/diagnosis', {
    method: 'POST', redirect: 'manual',
    headers: { authorization, origin: 'https://portfolio.example' },
    body: new URLSearchParams({ url: 'https://site.example/' }),
  });
  const first = await start();
  assert.equal(first.status, 303);
  for (let index = 1; index < 20; index += 1) assert.equal((await start()).status, 303);
  assert.equal((await start()).status, 429);
  assert.equal((await fetch(origin + first.headers.get('location'), { headers: { authorization } })).status, 200);
});

test('public checks and DNS ownership use separate audit scopes', async (t) => {
  for (const scenario of ['public', 'public-lookup', 'public-lookup-detailed', 'verified', 'wrong-proof']) {
    await t.test(scenario, async (t) => {
      const lookup = scenario.startsWith('public-lookup');
      const config = await localFiles(t);
      const credential = 'owner:' + 'a'.repeat(43);
      const authorization = 'Basic ' + Buffer.from(credential).toString('base64');
      const origin = 'https://portfolio.example';
      let proof;
      const calls = [];
      const port = await localServer(t, {
        ...config, auth: 'basic',
        basicCredentials: JSON.stringify({ owner: createHash('sha256').update(credential).digest('hex') }),
        auditSettings: {
          origin, allowedHosts: ['site.example'], allowPublicChecks: !lookup, allowPublicLookup: lookup,
          makeProofResolver: () => ({
            async resolveTxt(name) {
              assert.equal(name, '_securi-verify.new.example.');
              return [[proof.slice(0, 12), proof.slice(12)]];
            },
            cancel() {},
          }),
          async audit(target, { targetHosts, publicOnly, auditMode }) {
            calls.push({ target, targetHosts, publicOnly, ...(auditMode ? { auditMode } : {}) });
            return { target, observedAt: '2026-12-12T00:00:00Z', httpStatus: 200, checks: [] };
          },
        },
      });
      const base = 'http://127.0.0.1:' + port;
      const post = (path, values) => fetch(base + path, {
        method: 'POST', redirect: 'manual', headers: { authorization, origin },
        body: values ? new URLSearchParams(values) : undefined,
      });
      const url = 'http://new.example/page?ignored=yes#ignored';
      assert.equal((await post('/diagnosis', { url: 'https://127.0.0.1/' })).status, 400);
      assert.equal((await post('/diagnosis', { url: 'https://new.example:8443/' })).status, 400);
      if (lookup) {
        for (const mode of ['challenge', 'verified']) {
          assert.equal((await post('/diagnosis', { url: 'new.example', mode })).status, 400);
        }
        const detailed = scenario.endsWith('-detailed');
        const created = await post('/diagnosis', { url: 'new.example', mode: detailed ? 'detailed' : 'simple' });
        assert.equal(created.status, 303);
        assert.equal((await post(created.headers.get('location') + '/run')).status, 303);
        assert.deepEqual(calls, [{ target: 'https://new.example/', targetHosts: ['new.example'], publicOnly: true,
          auditMode: detailed ? 'detailed' : 'simple' }]);
        return;
      }
      const challenge = await post('/diagnosis', { url, mode: 'challenge' });
      assert.equal(challenge.status, 200);
      const markup = await challenge.text();
      assert.match(markup, /_securi-verify\.new\.example/);
      assert.doesNotMatch(markup, /ignored/);
      proof = scenario === 'wrong-proof' ? 'securi=wrong' : markup.match(/securi=[a-f0-9]{64}/)[0];
      const created = await post('/diagnosis', { url, mode: scenario === 'public' ? 'public' : 'verified' });
      assert.equal(created.status, 303);
      const route = created.headers.get('location');
      assert.equal((await post(route + '/run')).status, 303);
      const status = await fetch(base + route + '/status', { headers: { authorization } });
      assert.equal((await status.json()).state, scenario === 'wrong-proof' ? 'failed' : 'completed');
      assert.deepEqual(calls, scenario === 'wrong-proof' ? [] : [{
        target: 'https://new.example/', targetHosts: ['new.example'], publicOnly: scenario === 'public',
      }]);
    });
  }
});

// ---- Web-Check bridge production composition (default off) ----

const webCheckHostsEnv = {
  PORTFOLIO_AUDIT_HOSTS: 'aigent-ace.com',
  PORTFOLIO_AUDIT_ORIGIN: 'https://portfolio.example',
};

test('Web-Check stays off unless PORTFOLIO_WEB_CHECK=1 and the base URL env alone enables nothing', async () => {
  for (const value of [undefined, '0', 'true', '']) {
    const settings = await loadPortfolioAuditSettings({
      ...webCheckHostsEnv, ...(value === undefined ? {} : { PORTFOLIO_WEB_CHECK: value }),
    });
    assert.equal(settings.inspectWebCheck, false, String(value));
    assert.equal(settings.webCheckFetchJson, undefined, String(value));
    assert.equal(settings.webCheckBaseUrl, undefined, String(value));
  }
  const on = await loadPortfolioAuditSettings({ ...webCheckHostsEnv, PORTFOLIO_WEB_CHECK: '1' });
  assert.equal(on.inspectWebCheck, true);
  assert.equal(on.webCheckFetchJson, webCheckFetchJson);
  // Unset base URL means the bridge default http://127.0.0.1:3000 applies.
  assert.equal(on.webCheckBaseUrl, undefined);
  const custom = await loadPortfolioAuditSettings({
    ...webCheckHostsEnv, PORTFOLIO_WEB_CHECK: '1', PORTFOLIO_WEB_CHECK_BASE_URL: 'http://127.0.0.1:3101',
  });
  assert.equal(custom.webCheckBaseUrl, 'http://127.0.0.1:3101');
  const baseOnly = await loadPortfolioAuditSettings({
    ...webCheckHostsEnv, PORTFOLIO_WEB_CHECK_BASE_URL: 'http://127.0.0.1:3101',
  });
  assert.equal(baseOnly.inspectWebCheck, false);
  assert.equal(baseOnly.webCheckFetchJson, undefined);
  assert.equal(baseOnly.webCheckBaseUrl, undefined);
});

const webCheckStubPayloads = {
  dns: { A: [], AAAA: [], MX: [], TXT: [['v=spf1 -all']], NS: ['a.example.com'], CNAME: [] },
  'caa-records': { records: [] },
  'mail-config': { mxRecords: [], txtRecords: [['v=spf1 -all']], dkim: [], dane: [] },
  hsts: { message: 'Site does not serve any HSTS headers.', compatible: false, hstsHeader: null },
  headers: { server: 'nginx' },
  'http-security': { contentSecurityPolicy: "default-src 'self'", strictTransportPolicy: false },
  redirects: { redirects: ['https://aigent-ace.com/'] },
  'mixed-content': { active: [], passive: [], forms: [], thirdPartyScripts: 0 },
  ssl: { subject: { CN: 'aigent-ace.com' }, isValid: true, valid_to: 'Jan  1 00:00:00 2027 GMT' },
  'robots-txt': { robots: [{ lbl: 'User-agent', val: '*' }] },
  'security-txt': { isPresent: false },
  sitemap: { urlset: { url: [] } },
  breaches: { domain: 'aigent-ace.com', breaches: [] },
};

function auditFromPortfolioSettings(settings, fetchJson) {
  return createWebAudit({
    ...settings,
    webCheckFetchJson: fetchJson,
    async dns() { return []; },
    async mail() { return []; },
    async transport(url, options) {
      options.onProgress?.('requesting');
      options.onHtml?.('<html></html>');
      options.onAddress?.('93.184.216.34');
      return { target: url, httpStatus: 200, checks: [] };
    },
  });
}

function webCheckSpy() {
  const calls = [];
  const fetchJson = async (url) => {
    calls.push(url);
    return webCheckStubPayloads[new URL(url).pathname.split('/').pop()] ?? {};
  };
  return { calls, fetchJson };
}

test('portfolio Web-Check composition makes zero bridge calls while off', async () => {
  const settings = await loadPortfolioAuditSettings(webCheckHostsEnv);
  const spy = webCheckSpy();
  const report = await auditFromPortfolioSettings(settings, spy.fetchJson)(
    'https://aigent-ace.com/', { auditMode: 'detailed' });
  assert.equal(spy.calls.length, 0);
  assert.equal(report.checks.some(check => check.id.startsWith('web-check-')), false);
  assert.equal(report.httpStatus, 200);
});

test('PORTFOLIO_WEB_CHECK=1 reaches the bridge in the detailed tier only, at the documented base URL', async () => {
  const onSettings = await loadPortfolioAuditSettings({ ...webCheckHostsEnv, PORTFOLIO_WEB_CHECK: '1' });
  const detailedSpy = webCheckSpy();
  const detailed = await auditFromPortfolioSettings(onSettings, detailedSpy.fetchJson)(
    'https://aigent-ace.com/', { auditMode: 'detailed' });
  assert.equal(detailedSpy.calls.length, 13);
  assert.ok(detailedSpy.calls.every(url => url.startsWith('http://127.0.0.1:3000/api/')));
  assert.ok(detailed.checks.some(check => check.id === 'web-check-hsts'));

  const simpleSpy = webCheckSpy();
  await auditFromPortfolioSettings(onSettings, simpleSpy.fetchJson)(
    'https://aigent-ace.com/', { auditMode: 'simple' });
  assert.equal(simpleSpy.calls.length, 0);

  const customSettings = await loadPortfolioAuditSettings({
    ...webCheckHostsEnv, PORTFOLIO_WEB_CHECK: '1', PORTFOLIO_WEB_CHECK_BASE_URL: 'http://127.0.0.1:3101',
  });
  const customSpy = webCheckSpy();
  await auditFromPortfolioSettings(customSettings, customSpy.fetchJson)(
    'https://aigent-ace.com/', { auditMode: 'detailed' });
  assert.equal(customSpy.calls.length, 13);
  assert.ok(customSpy.calls.every(url => url.startsWith('http://127.0.0.1:3101/api/')));
});

test('production webCheckFetchJson parses JSON, sends no credentials and throws on non-2xx', async (t) => {
  const seen = [];
  const server = createServer((req, res) => {
    seen.push({ url: req.url, cookie: req.headers.cookie, authorization: req.headers.authorization });
    if (req.url.startsWith('/api/dns')) {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ A: ['192.0.2.1'] }));
    } else {
      res.writeHead(500);
      res.end('failed');
    }
  });
  await new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', resolve);
  });
  t.after(() => new Promise((resolve) => server.close(resolve)));
  const base = `http://127.0.0.1:${server.address().port}`;
  assert.deepEqual(
    await webCheckFetchJson(base + '/api/dns?url=https%3A%2F%2Fexample.com%2F'), { A: ['192.0.2.1'] });
  await assert.rejects(webCheckFetchJson(base + '/api/hsts'), /status 500/);
  assert.equal(seen[0].cookie, undefined);
  assert.equal(seen[0].authorization, undefined);
  const controller = new AbortController();
  controller.abort();
  await assert.rejects(webCheckFetchJson(base + '/api/dns', { signal: controller.signal }));
});

test('invalid port error names the env var required for the runtime (PORT on Cloud Run, PORTFOLIO_PORT locally)', async () => {
  await assert.rejects(
    startPortfolio({ PORTFOLIO_RUNTIME: 'cloud-run', PORT: 'not-a-port' }),
    /^Error: PORT must be a valid TCP port\.$/,
  );
  await assert.rejects(
    startPortfolio({ PORTFOLIO_RUNTIME: 'cloud-run' }),
    /^Error: PORT must be a valid TCP port\.$/,
  );
  await assert.rejects(
    startPortfolio({ PORTFOLIO_PORT: 'not-a-port' }),
    /^Error: PORTFOLIO_PORT must be a valid TCP port\.$/,
  );
  await assert.rejects(
    startPortfolio({ PORTFOLIO_PORT: '70000' }),
    /^Error: PORTFOLIO_PORT must be a valid TCP port\.$/,
  );
});

test('portfolio starts when invoked through a symlinked path', async (t) => {
  const config = await localFiles(t);
  const credential = 'guest:' + 'a'.repeat(43);
  const basicCredentials = JSON.stringify({ guest: createHash('sha256').update(credential).digest('hex') });

  const port = await new Promise((resolvePort, rejectPort) => {
    const probe = createServer();
    probe.once('error', rejectPort);
    probe.listen(0, '127.0.0.1', () => {
      const freePort = probe.address().port;
      probe.close(() => resolvePort(freePort));
    });
  });

  const entry = fileURLToPath(new URL('../bin/portfolio.mjs', import.meta.url));
  const linkPath = join(config.directory, 'portfolio-link.mjs');
  await symlink(entry, linkPath);

  const env = { ...process.env };
  for (const key of Object.keys(env)) if (key.startsWith('PORTFOLIO_')) delete env[key];
  Object.assign(env, {
    PORTFOLIO_PORT: String(port),
    PORTFOLIO_AUTH: 'basic',
    PORTFOLIO_BASIC_CREDENTIALS: basicCredentials,
    PORTFOLIO_REPORT_DIR: config.directory,
  });

  const child = spawn(process.execPath, [linkPath], { env, stdio: ['ignore', 'pipe', 'pipe'] });
  const exitPromise = new Promise((resolveExit) => {
    child.once('exit', (code, signal) => resolveExit({ code, signal }));
  });
  t.after(async () => {
    if (child.exitCode === null && child.signalCode === null) {
      child.kill('SIGKILL');
      await exitPromise;
    }
  });

  let output = '';
  const listening = new Promise((resolveListening, rejectListening) => {
    const timer = setTimeout(() => {
      rejectListening(new Error('Timed out waiting for portfolio startup: ' + output));
    }, 10000);
    child.stdout.on('data', (chunk) => {
      output += chunk;
      if (output.includes('Portfolio origin listening on')) {
        clearTimeout(timer);
        resolveListening();
      }
    });
    child.stderr.on('data', (chunk) => { output += chunk; });
    exitPromise.then(({ code, signal }) => {
      clearTimeout(timer);
      rejectListening(new Error(`Portfolio exited before listening (code=${code}, signal=${signal}): ${output}`));
    });
  });
  await listening;

  const response = await get(port, '/');
  assert.equal(response.status, 401);
});
