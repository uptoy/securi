import { getOwnHost, getOwnTarget } from '../src/own-host.mjs';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { createHash, generateKeyPairSync, scryptSync, sign } from 'node:crypto';
import { chmod, mkdtemp, readFile, rm, stat, symlink, writeFile } from 'node:fs/promises';
import { createServer, request } from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { createPortfolioServer, loadPortfolioAuditSettings, startPortfolio, webCheckFetchJson } from '../bin/portfolio.mjs';
import { createWebAudit } from '../src/web-audit.mjs';
import { MAX_CRAWL_PAGES } from '../src/web-crawl.mjs';
function asString(value) {
    if (typeof value !== 'string')
        throw new TypeError('Expected a string value.');
    return value;
}
function isRecordValue(value) {
    return typeof value === 'object' && value !== null && !Array.isArray(value);
}
function hasErrorCode(error, code) {
    return typeof error === 'object' && error !== null && 'code' in error && error.code === code;
}
function messageOf(value) {
    if (value instanceof Error)
        return value.message;
    if (typeof value === 'object' && value !== null && 'message' in value && typeof value.message === 'string')
        return value.message;
    return '';
}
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
        server.close((error) => {
            if (error !== undefined) {
                reject(error);
            }
            else {
                resolve();
            }
        });
    }));
    const address = server.address();
    if (address === null || typeof address === 'string')
        throw new Error('Portfolio test server did not bind a TCP port.');
    return address.port;
}
function get(port, path, { jwt, method = 'GET', headers = {} } = {}) {
    return new Promise((resolve, reject) => {
        const outgoing = request({ host: '127.0.0.1', port, path, method, agent: false,
            headers: jwt !== undefined && jwt !== '' ? { ...headers, 'Cf-Access-Jwt-Assertion': jwt } : headers }, (response) => {
            const chunks = [];
            response.on('data', (chunk) => chunks.push(chunk));
            response.on('error', reject);
            response.on('end', () => {
                resolve({
                    status: response.statusCode, headers: response.headers, body: Buffer.concat(chunks).toString(),
                });
            });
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
    assert.match(asString(html.headers['content-type']), /^text\/html/);
    assert.match(asString(html.headers['content-security-policy']), /default-src 'none'/);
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
    assert.ok(signature !== undefined && signature !== '');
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
            assert.match(asString(unauthorized.headers['www-authenticate']), /^Basic /);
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
const basicAuthorization = (credential) => 'Basic ' + Buffer.from(credential).toString('base64');
const basicSha256Hash = (credential) => createHash('sha256').update(credential).digest('hex');
test('Basic per-user list entries accept each invitee own credential and deny cross-user, wrong and unknown users', async (t) => {
    const config = await localFiles(t);
    const alicePassword = 'a'.repeat(43);
    const bobSalt = Buffer.alloc(16, 7);
    const carolPassword = 'c'.repeat(43);
    const basicCredentials = [
        'alice:' + basicSha256Hash('alice:' + alicePassword),
        'bob:scrypt:' + bobSalt.toString('hex') + ':' + scryptSync('bob:sample-pass', bobSalt, 32).toString('hex'),
        'carol:' + basicSha256Hash('carol:' + carolPassword),
    ].join(',');
    const port = await localServer(t, { ...config, auth: 'basic', basicCredentials });
    for (const credential of ['alice:' + alicePassword, 'bob:sample-pass', 'carol:' + carolPassword]) {
        for (const route of ['/', '/report.html', '/report.pdf']) {
            assert.equal((await get(port, route, { headers: { authorization: basicAuthorization(credential) } })).status, 200);
        }
    }
    const denied = [
        'alice:' + carolPassword,
        'bob:' + alicePassword,
        'carol:' + 'bob:sample-pass',
        'alice:' + 'x'.repeat(43),
        'bob:wrong-pass',
        'mallory:' + alicePassword,
        'mallory:' + 'x'.repeat(43),
    ];
    for (const credential of denied) {
        const response = await get(port, '/report.pdf', { headers: { authorization: basicAuthorization(credential) } });
        assert.equal(response.status, 401, credential.slice(0, 24));
        assert.equal(response.body, 'Authentication required.\n');
    }
    assert.equal((await get(port, '/report.pdf', { headers: { authorization: 'Basic !!!not-base64!!!' } })).status, 401);
    assert.equal((await get(port, '/report.pdf')).status, 401);
});
test('Basic denials are indistinguishable: unknown user, wrong password, cross-user and missing credentials share one generic 401', async (t) => {
    const config = await localFiles(t);
    const alicePassword = 'a'.repeat(43);
    const bobSalt = Buffer.alloc(16, 9);
    const basicCredentials = [
        'alice:' + basicSha256Hash('alice:' + alicePassword),
        'bob:scrypt:' + bobSalt.toString('hex') + ':' + scryptSync('bob:sample-pass', bobSalt, 32).toString('hex'),
    ].join(',');
    const port = await localServer(t, { ...config, auth: 'basic', basicCredentials });
    const pick = (response) => ({
        status: response.status,
        body: response.body,
        challenge: response.headers['www-authenticate'],
        contentType: response.headers['content-type'],
        cacheControl: response.headers['cache-control'],
        csp: response.headers['content-security-policy'],
        referrerPolicy: response.headers['referrer-policy'],
        nosniff: response.headers['x-content-type-options'],
        robots: response.headers['x-robots-tag'],
    });
    const responses = [];
    for (const headers of [
        {},
        { authorization: 'Basic !!!not-base64!!!' },
        { authorization: basicAuthorization('mallory:' + 'x'.repeat(43)) },
        { authorization: basicAuthorization('mallory:' + alicePassword) },
        { authorization: basicAuthorization('alice:' + 'x'.repeat(43)) },
        { authorization: basicAuthorization('alice:sample-pass') },
        { authorization: basicAuthorization('bob:' + alicePassword) },
        { authorization: basicAuthorization('bob:wrong-pass') },
    ]) {
        responses.push(pick(await get(port, '/report.pdf', { headers })));
    }
    for (const response of responses)
        assert.deepEqual(response, responses[0]);
    assert.equal(responses[0]?.status, 401);
    assert.equal(responses[0].body, 'Authentication required.\n');
    assert.equal(responses[0].challenge, 'Basic realm="Portfolio", charset="UTF-8"');
});
test('Basic back-compat: legacy single-entry JSON shared credential keeps working and admits no second user', async (t) => {
    const config = await localFiles(t);
    const guestPassword = 'a'.repeat(43);
    const basicCredentials = JSON.stringify({ guest: basicSha256Hash('guest:' + guestPassword) });
    const port = await localServer(t, { ...config, auth: 'basic', basicCredentials });
    for (const route of ['/', '/report.html', '/report.pdf']) {
        assert.equal((await get(port, route, { headers: { authorization: basicAuthorization('guest:' + guestPassword) } })).status, 200);
    }
    for (const credential of ['other:' + guestPassword, 'guest:' + 'b'.repeat(43), 'guest:sample-pass']) {
        assert.equal((await get(port, '/report.pdf', { headers: { authorization: basicAuthorization(credential) } })).status, 401);
    }
    // Multi-entry JSON (the pre-AK284 invite form) also keeps working.
    const multiPort = await localServer(t, {
        ...config, auth: 'basic',
        basicCredentials: JSON.stringify({
            guest: basicSha256Hash('guest:' + guestPassword),
            second: basicSha256Hash('second:' + 'b'.repeat(43)),
        }),
    });
    assert.equal((await get(multiPort, '/report.pdf', { headers: { authorization: basicAuthorization('guest:' + guestPassword) } })).status, 200);
    assert.equal((await get(multiPort, '/report.pdf', { headers: { authorization: basicAuthorization('second:' + 'b'.repeat(43)) } })).status, 200);
    assert.equal((await get(multiPort, '/report.pdf', { headers: { authorization: basicAuthorization('second:' + guestPassword) } })).status, 401);
});
test('Basic credential list rejects duplicates, malformed hashes and oversized lists at startup', async (t) => {
    const config = await localFiles(t);
    const aliceHash = basicSha256Hash('alice:' + 'a'.repeat(43));
    const invalid = [
        'alice:' + aliceHash + ',alice:' + aliceHash,
        'alice:not-a-hash',
        'alice:' + aliceHash.slice(0, 63),
        aliceHash,
        'alice:' + aliceHash + ',',
        'alice:' + aliceHash + ',,bob:' + aliceHash,
        'al ice:' + aliceHash,
        ':scrypt:' + '0'.repeat(32) + ':' + '0'.repeat(64),
        'alice:scrypt:xyz:' + '0'.repeat(64),
    ];
    for (const basicCredentials of invalid) {
        await assert.rejects(createPortfolioServer({ ...config, auth: 'basic', basicCredentials }), /Invalid Basic authentication credential hashes\./, basicCredentials.slice(0, 40));
    }
    const oversized = Array.from({ length: 51 }, (_, i) => 'user' + String(i) + ':' + basicSha256Hash('user' + String(i) + ':' + 'a'.repeat(43))).join(',');
    await assert.rejects(createPortfolioServer({ ...config, auth: 'basic', basicCredentials: oversized }), /Invalid Basic authentication credential hashes\./);
    await assert.rejects(createPortfolioServer({ ...config, auth: 'basic', basicCredentials: '   ' }), /requires a JSON object/);
    const spacedPort = await localServer(t, {
        ...config, auth: 'basic', basicCredentials: ' alice : ' + aliceHash + ' ',
    });
    assert.equal((await get(spacedPort, '/', { headers: { authorization: basicAuthorization('alice:' + 'a'.repeat(43)) } })).status, 200);
});
test('Basic invitees gain no audit role: roles come only from PORTFOLIO_AUDIT_ROLES', async () => {
    const hostsEnv = { PORTFOLIO_AUDIT_HOSTS: 'site.example' };
    const basicOnly = await loadPortfolioAuditSettings({
        ...hostsEnv,
        PORTFOLIO_BASIC_CREDENTIALS: 'alice:' + basicSha256Hash('alice:' + 'a'.repeat(43))
            + ',boss:' + basicSha256Hash('boss:' + 'b'.repeat(43)),
    });
    assert.ok(basicOnly);
    assert.equal('roleByOwner' in basicOnly, false);
    const withRoles = await loadPortfolioAuditSettings({
        ...hostsEnv,
        PORTFOLIO_BASIC_CREDENTIALS: 'alice:' + basicSha256Hash('alice:' + 'a'.repeat(43)),
        PORTFOLIO_AUDIT_ROLES: 'boss=admin',
    });
    assert.ok(withRoles);
    assert.deepEqual(withRoles.roleByOwner, { boss: 'admin' });
    assert.notEqual(withRoles.roleByOwner, undefined);
    assert.equal(Object.hasOwn(withRoles.roleByOwner, 'alice'), false);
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
            audit() {
                scans += 1;
                return Promise.resolve({ target: 'https://site.example/', observedAt: '2026-12-12T00:00:00Z', httpStatus: 200, checks: [] });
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
            audit: async (target, options) => {
                options.onProgress('resolving');
                entered?.();
                await hold;
                return { target, observedAt: '2026-12-12T00:00:00Z', httpStatus: 200, checks: [
                        { id: 'hsts', title: 'HSTS', status: 'missing', evidence: 'なし', recommendation: '設定する' },
                    ] };
            },
        },
    });
    const authHeader = (credential) => 'Basic ' + Buffer.from(credential).toString('base64');
    const base = 'http://127.0.0.1:' + String(port);
    const post = (target, { from = origin, credential = ownerToken } = {}) => fetch(base + '/diagnosis', {
        method: 'POST', redirect: 'manual', headers: { origin: from, authorization: authHeader(credential) }, body: new URLSearchParams({ url: target }),
    });
    const read = (route, credential) => fetch(base + route, { headers: { authorization: authHeader(credential) } });
    const dashboard = await read('/', ownerToken);
    assert.match(await dashboard.text(), /<form/);
    assert.match(asString(dashboard.headers.get('content-security-policy')), /form-action 'self'/);
    assert.equal(dashboard.headers.get('referrer-policy'), 'same-origin');
    assert.equal((await post('https://site.example/', { from: 'https://foreign.example' })).status, 403);
    assert.equal((await post('https://foreign.example/')).status, 400);
    const created = await post('https://site.example/');
    assert.equal(created.status, 303);
    const route = asString(created.headers.get('location'));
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
        const statusRaw = await (await read(route + '/status', ownerToken)).json();
        assert.ok(isRecordValue(statusRaw));
        assert.equal(statusRaw['state'], 'running');
        assert.match(asString(statusRaw['message']), /接続先を確認/);
        assert.equal((await post('https://site.example/', { credential: otherToken })).status, 303);
    }
    finally {
        assert.ok(release);
        release();
    }
    assert.equal((await pending).status, 303);
    assert.equal((await read(route + '/report.pdf', otherToken)).status, 404);
    assert.equal((await fetch(base + route + '/report.pdf')).status, 401);
    const result = await read(route, ownerToken);
    const resultMarkup = await result.text();
    assert.match(resultMarkup, /HSTS/);
    assert.match(resultMarkup, /総合評価：判定不能/);
    assert.match(resultMarkup, /項目別判定/);
    assert.doesNotMatch(resultMarkup, /\d+ 点（設定なし）/, 'numeric item points are not shown');
    const htmlReport = await read(route + '/report.html', ownerToken);
    const reportMarkup = await htmlReport.text();
    assert.match(reportMarkup, /HSTS/);
    for (const shared of ['総合評価：判定不能', '採点対象 9 項目（採点 1・未確認 0・所見なし 8）', '改善優先度 P1 0件 ／ P2 1件 ／ P3 0件']) {
        assert.ok(resultMarkup.includes(shared) && reportMarkup.includes(shared), shared);
    }
    const pdf = await read(route + '/report.pdf', ownerToken);
    assert.equal(pdf.headers.get('content-type'), 'application/pdf');
    assert.equal(Buffer.from(await pdf.arrayBuffer()).subarray(0, 5).toString(), '%PDF-');
});
test('result page shows category grades without numeric points instead of the category radar and item bars', async () => {
    const { renderAuditPage } = await import('../src/web-ui.mjs');
    const { renderAuditHtml } = await import('../src/web-report.mjs');
    const job = { id: 'demo', target: 'https://site.example/', state: 'completed' };
    const checks = [
        ...['hsts', 'csp', 'nosniff', 'referrer', 'frame'].map((id, i) => ({ id, title: ['HTTPS の強制（HSTS）', 'コンテンツ読み込みの制限（CSP）', 'コンテンツ種別の推測を抑止', '参照元情報の送信制限', 'フレーム埋め込みの制限'][i], status: ['review', 'observed', 'observed', 'missing', 'observed'][i] })),
        { id: 'tls-certificate', title: 'TLS', category: 'tls', status: 'observed' },
        { id: 'https-redirect', title: '転送', category: 'https', status: 'observed' },
    ];
    const report = { target: job.target, checks, httpStatus: 200 };
    const results = renderAuditPage({ job: { ...job, report } });
    assert.doesNotMatch(results, /レーダーチャート/, 'numeric radar is not shown (letter radar rendering is follow-up work)');
    assert.doesNotMatch(results, /<meter/, 'numeric meters are not shown');
    assert.match(results, /SSL・TLS<\/strong> S｜ 1 \/ 1 項目/);
    assert.match(results, /HTTPヘッダー<\/strong> B｜ 5 \/ 5 項目/);
    assert.match(results, /メール認証<\/strong> 未評価/);
    assert.match(results, /href="\/results\/demo\/report\.pdf" download/);
    assert.match(results, /この URL を再診断/);
    assert.doesNotMatch(results, /<script(?![^>]*src="\/assets\/(audit-progress|audit-focus)\.js")/);
    // 画面の要約・折りたたみと保存用 HTML の構成は異なるが、所見と章は両方で利用できる。
    const contentIds = (markup) => [...markup.matchAll(/<(?:article|section) (?:id|aria-labelledby)="([^"]+)"/g)]
        .map(([, id]) => id)
        .filter((id) => id !== 'rpt-summary')
        .sort();
    const download = renderAuditHtml(report, { audience: 'internal' });
    assert.deepEqual(contentIds(results), contentIds(download));
    assert.match(results, /<dl class="rpt-summary-cards">/);
    assert.doesNotMatch(download, /<dl class="rpt-summary-cards">/);
    const redirected = renderAuditPage({ job: { ...job, report: { checks: [{ id: 'head-response', status: 'review' }], httpStatus: 302 } } });
    assert.doesNotMatch(redirected, /レーダーチャート/);
    assert.match(redirected, /総合評価：判定不能/);
    // 既定は内部用（CISA KEV を含む）。外部提示用を指定すると、結果画面も HTML・PDF と同じく KEV を含まない。
    const kevReport = { ...report, checks: [...checks, { id: 'kev-correlation', category: 'kev', title: 'CISA KEV 収載状況', status: 'unconfirmed', scoreable: false }] };
    assert.match(renderAuditPage({ job: { ...job, report: kevReport } }), /CISA KEV 収載状況/);
    const external = renderAuditPage({ job: { ...job, report: kevReport }, audience: 'external' });
    assert.doesNotMatch(external.replace(/<style>[\s\S]*?<\/style>/, ''), /KEV/);
    assert.deepEqual(contentIds(external), contentIds(renderAuditHtml(kevReport, { audience: 'external' })));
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
test('landing page states conditional subpage scope, duration estimate and detailed consent requirement', async () => {
    const { renderAuditPage } = await import('../src/web-ui.mjs');
    const landing = renderAuditPage({ allowedHosts: ['site.example'] });
    assert.match(landing, /簡易診断はトップページのみを確認します/);
    assert.match(landing, /詳細診断では、許可範囲と上限の範囲内で同一オリジンの下層ページを確認する場合があります/);
    assert.match(landing, /最大6〜10ページ・robots遵守/);
    assert.match(landing, /初期設定ではトップページ中心で、確認しない場合もあります/);
    assert.doesNotMatch(landing, /ログイン後の画面や下層ページ/);
    assert.match(landing, /所要時間の目安は数秒〜1分程度です/);
    assert.doesNotMatch(landing, /数秒〜十数秒/);
    // Default (no consent flag): the consent explanation is collapsed into
    // details, states only the passive-check declaration, and never claims
    // ownership confirmation is performed in this environment (UX249 row 6).
    assert.match(landing, /<summary>同意と診断範囲について<\/summary>/);
    assert.match(landing, /診断は公開情報の確認のみです。このチェックは、対象サイトを管理しているか点検の許可を得ていることの申告です。/);
    assert.doesNotMatch(landing, /同意台帳/);
    assert.doesNotMatch(landing, /詳細診断にはDNS TXTなどによるドメイン所有権の確認が必要です/);
    assert.doesNotMatch(landing, /許可を確かめるため、チェックが必要です/);
    // With consent records enabled, the DNS-record requirement is qualified
    // to the own host; foreign detailed runs public checks only (UX-F1).
    const consentEnabledLanding = renderAuditPage({ allowedHosts: ['site.example'], consentEnabled: true });
    assert.match(consentEnabledLanding, /簡易診断・詳細診断・本格診断は、このチェックで開始できます/);
    assert.match(consentEnabledLanding, /自社ドメインの深い詳細確認には、DNS TXTなどによる所有権の確認記録が必要です/);
    assert.doesNotMatch(consentEnabledLanding, /このチェックは、対象サイトを管理しているか点検の許可を得ていることの申告です/);
    assert.doesNotMatch(consentEnabledLanding, /詳細診断にはDNS TXTなどによるドメイン所有権の確認が必要です/);
    const publicLanding = renderAuditPage({ allowedHosts: ['site.example'], allowPublicLookup: true });
    assert.match(publicLanding, /同一サイト内のファイルは詳細診断で上限の範囲で取得します|同一サイト内のスクリプト等は上限の範囲で取得します（詳細診断のみ）/);
    assert.doesNotMatch(publicLanding, /参照先のファイルは追加取得しません/);
    assert.doesNotMatch(publicLanding, /画像や外部ファイルの本体は取得しません/);
    assert.ok(publicLanding.includes('HTMLの参照・同一サイト内資産の本体取得'));
});
test('result header labels the executed tier, never the submitted form mode', async () => {
    const { renderAuditPage } = await import('../src/web-ui.mjs');
    const checks = [{ id: 'hsts', title: 'HSTS', category: 'headers', status: 'observed' }];
    const base = { id: 'demo', target: 'https://site.example/', state: 'completed' };
    const headerLabel = (html) => html.match(/<p class="diagnosis-mode">([^<]+)<\/p>/)?.[1] ?? null;
    const render = (job) => renderAuditPage({ job });
    // 実行済みレポートのティアが、ジョブ（フォーム由来）の値より優先される。
    assert.equal(headerLabel(render({
        ...base, mode: 'detailed', report: { target: base.target, checks, auditMode: 'simple' },
    })), '簡易診断');
    assert.equal(headerLabel(render({
        ...base, mode: 'simple', report: { target: base.target, checks, auditMode: 'detailed' },
    })), '詳細診断');
    // verified 等の旧形式（auditMode なし）は詳細ティアとして表示され、フォーム値には寄らない。
    assert.equal(headerLabel(render({
        ...base, mode: 'verified', report: { target: base.target, checks },
    })), '詳細診断');
    assert.equal(headerLabel(render({
        ...base, mode: 'simple', report: { target: base.target, checks },
    })), '詳細診断');
    assert.equal(headerLabel(render({
        ...base, mode: 'public-simple', report: { target: base.target, checks, auditMode: 'simple', publicLookup: true },
    })), '簡易診断');
    assert.equal(headerLabel(render({
        ...base, mode: 'public-detailed', report: { target: base.target, checks, auditMode: 'detailed', publicLookup: true },
    })), '詳細診断');
    for (const html of [
        render({ ...base, mode: 'verified', report: { target: base.target, checks } }),
    ])
        assert.doesNotMatch(html, /本格診断/, '未実装ティアの名称は出さない');
    // 実行前（結果なし）にはフォーム値をラベルとして出さない。
    assert.equal(headerLabel(render({ ...base, state: 'running', mode: 'simple' })), null);
});
test('full result storage rejects a new request without evicting existing jobs', async (t) => {
    const config = await localFiles(t);
    // T-019の所有者枠（同時4件）を避けるため、充填は利用者を分ける。
    const credentialFor = (index) => `filler${String(index)}:` + 'a'.repeat(43);
    const basicCredentials = {};
    for (let index = 0; index < 20; index += 1) {
        basicCredentials[`filler${String(index)}`] = createHash('sha256').update(credentialFor(index)).digest('hex');
    }
    const port = await localServer(t, {
        ...config, auth: 'basic',
        basicCredentials: JSON.stringify(basicCredentials),
        auditSettings: { allowedHosts: ['site.example'], origin: 'https://portfolio.example' },
    });
    const origin = 'http://127.0.0.1:' + String(port);
    const authorizationFor = (index) => 'Basic ' + Buffer.from(credentialFor(index)).toString('base64');
    const start = (index) => fetch(origin + '/diagnosis', {
        method: 'POST', redirect: 'manual',
        headers: { authorization: authorizationFor(index), origin: 'https://portfolio.example' },
        body: new URLSearchParams({ url: 'https://site.example/' }),
    });
    const first = await start(0);
    assert.equal(first.status, 303);
    for (let index = 1; index < 20; index += 1)
        assert.equal((await start(index)).status, 303);
    assert.equal((await start(0)).status, 429);
    assert.equal((await fetch(origin + asString(first.headers.get('location')), { headers: { authorization: authorizationFor(0) } })).status, 200);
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
                        resolveTxt(name) {
                            assert.equal(name, '_securi-verify.new.example.');
                            assert.ok(proof !== undefined && proof !== '');
                            return Promise.resolve([[proof.slice(0, 12), proof.slice(12)]]);
                        },
                        cancel() { },
                    }),
                    audit(target, { targetHosts, publicOnly, auditMode }) {
                        calls.push({ target, targetHosts, publicOnly, ...(auditMode !== undefined && auditMode !== '' ? { auditMode } : {}) });
                        return Promise.resolve({ target, observedAt: '2026-12-12T00:00:00Z', httpStatus: 200, checks: [] });
                    },
                },
            });
            const base = 'http://127.0.0.1:' + String(port);
            const post = (path, values) => fetch(base + path, {
                method: 'POST', redirect: 'manual', headers: { authorization, origin },
                ...(values !== undefined ? { body: new URLSearchParams(values) } : {}),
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
                assert.equal((await post(asString(created.headers.get('location')) + '/run')).status, 303);
                assert.deepEqual(calls, [{ target: 'https://new.example/', targetHosts: ['new.example'], publicOnly: true,
                        auditMode: detailed ? 'detailed' : 'simple' }]);
                return;
            }
            const challenge = await post('/diagnosis', { url, mode: 'challenge' });
            assert.equal(challenge.status, 200);
            const markup = await challenge.text();
            assert.match(markup, /_securi-verify\.new\.example/);
            assert.doesNotMatch(markup, /ignored/);
            if (scenario === 'wrong-proof') {
                proof = 'securi=wrong';
            }
            else {
                const proofMatch = markup.match(/securi=[a-f0-9]{64}/);
                assert.ok(proofMatch);
                proof = proofMatch[0];
            }
            const created = await post('/diagnosis', { url, mode: scenario === 'public' ? 'public' : 'verified' });
            assert.equal(created.status, 303);
            const route = asString(created.headers.get('location'));
            assert.equal((await post(route + '/run')).status, 303);
            const status = await fetch(base + route + '/status', { headers: { authorization } });
            const statusRaw = await status.json();
            assert.ok(isRecordValue(statusRaw));
            assert.equal(statusRaw['state'], scenario === 'wrong-proof' ? 'failed' : 'completed');
            assert.deepEqual(calls, scenario === 'wrong-proof' ? [] : [{
                    target: 'https://new.example/', targetHosts: ['new.example'], publicOnly: scenario === 'public',
                }]);
        });
    }
});
// ---- Web-Check bridge production composition (default off) ----
const webCheckHostsEnv = {
    PORTFOLIO_AUDIT_HOSTS: getOwnHost(),
    PORTFOLIO_AUDIT_ORIGIN: 'https://portfolio.example',
};
test('Web-Check stays off unless PORTFOLIO_WEB_CHECK=1 and the base URL env alone enables nothing', async () => {
    for (const value of [undefined, '0', 'true', '']) {
        const settings = await loadPortfolioAuditSettings({
            ...webCheckHostsEnv, ...(value === undefined ? {} : { PORTFOLIO_WEB_CHECK: value }),
        });
        assert.ok(settings);
        assert.equal(settings.inspectWebCheck, false, String(value));
        assert.equal(settings.webCheckFetchJson, undefined, String(value));
        assert.equal(settings.webCheckBaseUrl, undefined, String(value));
    }
    const on = await loadPortfolioAuditSettings({ ...webCheckHostsEnv, PORTFOLIO_WEB_CHECK: '1' });
    assert.ok(on);
    assert.equal(on.inspectWebCheck, true);
    assert.equal(on.webCheckFetchJson, webCheckFetchJson);
    // Unset base URL means the bridge default http://127.0.0.1:3000 applies.
    assert.equal(on.webCheckBaseUrl, undefined);
    const custom = await loadPortfolioAuditSettings({
        ...webCheckHostsEnv, PORTFOLIO_WEB_CHECK: '1', PORTFOLIO_WEB_CHECK_BASE_URL: 'http://127.0.0.1:3101',
    });
    assert.ok(custom);
    assert.equal(custom.webCheckBaseUrl, 'http://127.0.0.1:3101');
    const baseOnly = await loadPortfolioAuditSettings({
        ...webCheckHostsEnv, PORTFOLIO_WEB_CHECK_BASE_URL: 'http://127.0.0.1:3101',
    });
    assert.ok(baseOnly);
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
    redirects: { redirects: [getOwnTarget()] },
    'mixed-content': { active: [], passive: [], forms: [], thirdPartyScripts: 0 },
    ssl: { subject: { CN: getOwnHost() }, isValid: true, valid_to: 'Jan  1 00:00:00 2027 GMT' },
    'robots-txt': { robots: [{ lbl: 'User-agent', val: '*' }] },
    'security-txt': { isPresent: false },
    sitemap: { urlset: { url: [] } },
    breaches: { domain: getOwnHost(), breaches: [] },
};
function auditFromPortfolioSettings(settings, fetchJson) {
    assert.ok(settings);
    return createWebAudit({
        allowedHosts: settings.allowedHosts ?? [],
        inspectWebCheck: settings.inspectWebCheck ?? false,
        ...(settings.webCheckBaseUrl !== undefined ? { webCheckBaseUrl: settings.webCheckBaseUrl } : {}),
        webCheckFetchJson: fetchJson,
        dns() { return Promise.resolve([]); },
        mail() { return Promise.resolve([]); },
        transport(url, options) {
            options?.onProgress?.('requesting');
            options?.onHtml?.('<html></html>', { upgradeInsecureRequests: null });
            options?.onAddress?.('93.184.216.34');
            return Promise.resolve({ target: typeof url === 'string' ? url : String(url), observedAt: '2026-12-12T00:00:00Z', httpStatus: 200, checks: [] });
        },
    });
}
function webCheckSpy() {
    const calls = [];
    const fetchJson = (url) => {
        calls.push(url);
        const key = new URL(url).pathname.split('/').pop();
        return Promise.resolve((key !== undefined ? webCheckStubPayloads[key] : undefined) ?? {});
    };
    return { calls, fetchJson };
}
test('portfolio Web-Check composition makes zero bridge calls while off', async () => {
    const settings = await loadPortfolioAuditSettings(webCheckHostsEnv);
    const spy = webCheckSpy();
    const report = await auditFromPortfolioSettings(settings, spy.fetchJson)(getOwnTarget(), { auditMode: 'detailed' });
    assert.equal(spy.calls.length, 0);
    assert.equal(report.checks.some(check => check.id.startsWith('web-check-')), false);
    assert.equal(report.httpStatus, 200);
});
test('PORTFOLIO_WEB_CHECK=1 reaches the bridge in the detailed tier only, at the documented base URL', async () => {
    const onSettings = await loadPortfolioAuditSettings({ ...webCheckHostsEnv, PORTFOLIO_WEB_CHECK: '1' });
    const detailedSpy = webCheckSpy();
    const detailed = await auditFromPortfolioSettings(onSettings, detailedSpy.fetchJson)(getOwnTarget(), { auditMode: 'detailed' });
    assert.equal(detailedSpy.calls.length, 13);
    assert.ok(detailedSpy.calls.every(url => url.startsWith('http://127.0.0.1:3000/api/')));
    assert.ok(detailed.checks.some(check => check.id === 'web-check-hsts'));
    const simpleSpy = webCheckSpy();
    await auditFromPortfolioSettings(onSettings, simpleSpy.fetchJson)(getOwnTarget(), { auditMode: 'simple' });
    assert.equal(simpleSpy.calls.length, 0);
    const customSettings = await loadPortfolioAuditSettings({
        ...webCheckHostsEnv, PORTFOLIO_WEB_CHECK: '1', PORTFOLIO_WEB_CHECK_BASE_URL: 'http://127.0.0.1:3101',
    });
    const customSpy = webCheckSpy();
    await auditFromPortfolioSettings(customSettings, customSpy.fetchJson)(getOwnTarget(), { auditMode: 'detailed' });
    assert.equal(customSpy.calls.length, 13);
    assert.ok(customSpy.calls.every(url => url.startsWith('http://127.0.0.1:3101/api/')));
});
test('production webCheckFetchJson parses JSON, sends no credentials and throws on non-2xx', async (t) => {
    const seen = [];
    const server = createServer((req, res) => {
        const requestUrl = req.url ?? '';
        seen.push({ url: req.url, cookie: req.headers.cookie, authorization: req.headers.authorization });
        if (requestUrl.startsWith('/api/dns')) {
            res.writeHead(200, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({ A: ['192.0.2.1'] }));
        }
        else if (requestUrl.startsWith('/redir')) {
            res.writeHead(302, { Location: '/api/dns?url=https%3A%2F%2Fexample.com%2F' });
            res.end('redirect');
        }
        else {
            res.writeHead(500);
            res.end('failed');
        }
    });
    await new Promise((resolve, reject) => {
        server.once('error', reject);
        server.listen(0, '127.0.0.1', resolve);
    });
    t.after(() => new Promise((resolve) => {
        server.close(() => { resolve(); });
    }));
    const serverAddress = server.address();
    assert.ok(serverAddress !== null && typeof serverAddress !== 'string');
    const base = `http://127.0.0.1:${String(serverAddress.port)}`;
    assert.deepEqual(await webCheckFetchJson(base + '/api/dns?url=https%3A%2F%2Fexample.com%2F'), { A: ['192.0.2.1'] });
    await assert.rejects(webCheckFetchJson(base + '/api/hsts'), /status 500/);
    await assert.rejects(webCheckFetchJson(base + '/redir'), (error) => error instanceof Error && error.name === 'TypeError' && /redirect/.test(messageOf(error.cause)));
    assert.equal(seen[0]?.cookie, undefined);
    assert.equal(seen[0]?.authorization, undefined);
    const controller = new AbortController();
    controller.abort();
    await assert.rejects(webCheckFetchJson(base + '/api/dns', { signal: controller.signal }));
});
test('invalid port error names the env var required for the runtime (PORT on Cloud Run, PORTFOLIO_PORT locally)', async () => {
    await assert.rejects(startPortfolio({ PORTFOLIO_RUNTIME: 'cloud-run', PORT: 'not-a-port' }), /^Error: PORT must be a valid TCP port\.$/);
    await assert.rejects(startPortfolio({ PORTFOLIO_RUNTIME: 'cloud-run' }), /^Error: PORT must be a valid TCP port\.$/);
    await assert.rejects(startPortfolio({ PORTFOLIO_PORT: 'not-a-port' }), /^Error: PORTFOLIO_PORT must be a valid TCP port\.$/);
    await assert.rejects(startPortfolio({ PORTFOLIO_PORT: '70000' }), /^Error: PORTFOLIO_PORT must be a valid TCP port\.$/);
});
test('portfolio starts when invoked through a symlinked path', async (t) => {
    const config = await localFiles(t);
    const credential = 'guest:' + 'a'.repeat(43);
    const basicCredentials = JSON.stringify({ guest: createHash('sha256').update(credential).digest('hex') });
    const port = await new Promise((resolvePort, rejectPort) => {
        const probe = createServer();
        probe.once('error', rejectPort);
        probe.listen(0, '127.0.0.1', () => {
            const probeAddress = probe.address();
            if (probeAddress === null || typeof probeAddress === 'string') {
                rejectPort(new Error('Probe server did not bind a TCP port.'));
                return;
            }
            probe.close(() => { resolvePort(probeAddress.port); });
        });
    });
    const entry = fileURLToPath(new URL('../bin/portfolio.mjs', import.meta.url));
    const linkPath = join(config.directory, 'portfolio-link.mjs');
    await symlink(entry, linkPath);
    const env = {};
    for (const [key, value] of Object.entries(process.env)) {
        if (!key.startsWith('PORTFOLIO_'))
            env[key] = value;
    }
    Object.assign(env, {
        PORTFOLIO_PORT: String(port),
        PORTFOLIO_AUTH: 'basic',
        PORTFOLIO_BASIC_CREDENTIALS: basicCredentials,
        PORTFOLIO_REPORT_DIR: config.directory,
    });
    const child = spawn(process.execPath, [linkPath], { env, stdio: ['ignore', 'pipe', 'pipe'] });
    const exitPromise = new Promise((resolveExit) => {
        child.once('exit', (code, signal) => { resolveExit({ code, signal }); });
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
            output += String(chunk);
            if (output.includes('Portfolio origin listening on')) {
                clearTimeout(timer);
                resolveListening();
            }
        });
        child.stderr.on('data', (chunk) => { output += String(chunk); });
        exitPromise.then(({ code, signal }) => {
            clearTimeout(timer);
            rejectListening(new Error(`Portfolio exited before listening (code=${String(code)}, signal=${String(signal)}): ${output}`));
        });
    });
    await listening;
    const response = await get(port, '/');
    assert.equal(response.status, 401);
});
// ---- Consent ledger composition (default off) ----
const consentHostsEnv = {
    PORTFOLIO_AUDIT_HOSTS: getOwnHost(),
    PORTFOLIO_AUDIT_ORIGIN: 'https://portfolio.example',
};
test('consent settings keys stay absent unless PORTFOLIO_CONSENT=1', async () => {
    for (const value of [undefined, '0', 'true', '']) {
        const settings = await loadPortfolioAuditSettings({
            ...consentHostsEnv, ...(value === undefined ? {} : { PORTFOLIO_CONSENT: value }),
        });
        assert.ok(settings);
        assert.equal('consentStore' in settings, false, String(value));
        assert.equal('consentIntervalMs' in settings, false, String(value));
        assert.equal('consentTtlMs' in settings, false, String(value));
    }
});
test('PORTFOLIO_CONSENT=1 requires the ledger file and validates interval and TTL env', async (t) => {
    const directory = await mkdtemp(join(tmpdir(), 'portfolio-consent-test-'));
    t.after(() => rm(directory, { recursive: true, force: true }));
    const file = join(directory, 'consent.json');
    await assert.rejects(loadPortfolioAuditSettings({ ...consentHostsEnv, PORTFOLIO_CONSENT: '1' }), /PORTFOLIO_CONSENT_FILE is required/);
    // The gate fails loud even without audit hosts (explicit opt-in misconfig).
    await assert.rejects(loadPortfolioAuditSettings({ PORTFOLIO_CONSENT: '1' }), /PORTFOLIO_CONSENT_FILE is required/);
    await assert.rejects(loadPortfolioAuditSettings({ ...consentHostsEnv, PORTFOLIO_CONSENT: '1', PORTFOLIO_CONSENT_FILE: file, PORTFOLIO_CONSENT_INTERVAL_MS: '5' }), /PORTFOLIO_CONSENT_INTERVAL_MS/);
    await assert.rejects(loadPortfolioAuditSettings({ ...consentHostsEnv, PORTFOLIO_CONSENT: '1', PORTFOLIO_CONSENT_FILE: file, PORTFOLIO_CONSENT_TTL_HOURS: '0' }), /PORTFOLIO_CONSENT_TTL_HOURS/);
    // Missing file is an empty ledger; optional env keys stay absent when unset.
    const settings = await loadPortfolioAuditSettings({
        ...consentHostsEnv, PORTFOLIO_CONSENT: '1', PORTFOLIO_CONSENT_FILE: file,
    });
    assert.ok(settings);
    const consentStore = settings.consentStore;
    assert.ok(consentStore);
    assert.equal(typeof consentStore.listAll, 'function');
    assert.equal('consentIntervalMs' in settings, false);
    assert.equal('consentTtlMs' in settings, false);
    assert.deepEqual(await consentStore.listAll(), []);
    const tuned = await loadPortfolioAuditSettings({
        ...consentHostsEnv, PORTFOLIO_CONSENT: '1', PORTFOLIO_CONSENT_FILE: file,
        PORTFOLIO_CONSENT_INTERVAL_MS: '5000', PORTFOLIO_CONSENT_TTL_HOURS: '48',
    });
    assert.ok(tuned);
    assert.equal(tuned.consentIntervalMs, 5000);
    assert.equal(tuned.consentTtlMs, 48 * 3600_000);
});
test('consent ledger persists 0600 via rename, re-reads external revocations, and rejects corrupt ledgers at startup', async (t) => {
    const directory = await mkdtemp(join(tmpdir(), 'portfolio-consent-test-'));
    t.after(() => rm(directory, { recursive: true, force: true }));
    const file = join(directory, 'consent.json');
    const settings = await loadPortfolioAuditSettings({
        ...consentHostsEnv, PORTFOLIO_CONSENT: '1', PORTFOLIO_CONSENT_FILE: file,
    });
    const now = Date.now();
    assert.ok(settings);
    const consentStore = settings.consentStore;
    assert.ok(consentStore);
    const record = await consentStore.addInput({
        id: 'operator-own-host',
        targetHosts: [{ host: getOwnHost(), includeSubdomains: false }],
        consentedAt: new Date(now - 1000).toISOString(),
        expiresAt: new Date(now + 3600_000).toISOString(),
        consenterKind: 'site-owner',
        consenterId: 'operator',
        ownershipVerificationMethod: 'dns-txt',
        allowedDiagnosisKinds: ['passive-check'],
    });
    assert.equal((await stat(file)).mode & 0o777, 0o600);
    assert.equal((await consentStore.getById(record.id))?.id, record.id);
    // Revocation goes through the store so integrity is restamped (AL11-F4);
    // a direct file edit would now fail integrity as invalid-ledger.
    await consentStore.revoke(record.id, { revokedAt: new Date().toISOString() });
    assert.equal((await consentStore.getById(record.id))?.status, 'revoked');
    // Corrupt ledger fails startup loudly instead of denying every job.
    await writeFile(file, '{not json');
    await assert.rejects(loadPortfolioAuditSettings({ ...consentHostsEnv, PORTFOLIO_CONSENT: '1', PORTFOLIO_CONSENT_FILE: file }), (error) => hasErrorCode(error, 'invalid-ledger'));
});
test('consent ledger rejects loose permissions on the portfolio path (AL11-F1 / AL31)', async (t) => {
    const directory = await mkdtemp(join(tmpdir(), 'portfolio-consent-test-'));
    await chmod(directory, 0o700);
    t.after(async () => {
        await chmod(directory, 0o700).catch(() => { });
        await rm(directory, { recursive: true, force: true });
    });
    const file = join(directory, 'consent.json');
    await writeFile(file, '{"schemaVersion":1,"records":[]}', { mode: 0o600 });
    const env = { ...consentHostsEnv, PORTFOLIO_CONSENT: '1', PORTFOLIO_CONSENT_FILE: file };
    const invalidPermissions = (error) => hasErrorCode(error, 'invalid-permissions');
    // AL05 robust IO wired into buildConsentStore: a loose ledger file and a
    // loose ledger directory both fail startup (fail-closed), never proceed.
    await chmod(file, 0o644);
    await assert.rejects(loadPortfolioAuditSettings(env), invalidPermissions);
    await chmod(file, 0o600);
    await chmod(directory, 0o755);
    try {
        await assert.rejects(loadPortfolioAuditSettings(env), invalidPermissions);
    }
    finally {
        await chmod(directory, 0o700);
    }
    const settings = await loadPortfolioAuditSettings(env);
    assert.ok(settings);
    const settingsConsentStore = settings.consentStore;
    assert.ok(settingsConsentStore);
    assert.deepEqual(await settingsConsentStore.listAll(), []);
    // Denial sink on the same path: a loose existing denial file is refused
    // and left unchanged; at 0600 the append succeeds and stays 0600.
    const denialFile = join(directory, 'denials.jsonl');
    await writeFile(denialFile, 'sentinel\n', { mode: 0o600 });
    await chmod(denialFile, 0o644);
    const denialSettings = await loadPortfolioAuditSettings({
        ...env, PORTFOLIO_CONSENT_DENIAL_FILE: denialFile,
    });
    assert.ok(denialSettings);
    const denialStore = denialSettings.consentStore;
    assert.ok(denialStore);
    const denial = {
        schemaVersion: 1, id: 'denial-1', deniedAt: new Date().toISOString(),
        targetHost: getOwnHost(), reason: 'expired', operator: 'operator',
    };
    await assert.rejects(denialStore.appendDenial(denial), invalidPermissions);
    assert.equal(await readFile(denialFile, 'utf8'), 'sentinel\n');
    await chmod(denialFile, 0o600);
    await denialStore.appendDenial(denial);
    assert.equal((await stat(denialFile)).mode & 0o777, 0o600);
    assert.match(await readFile(denialFile, 'utf8'), /^sentinel\n\{.*denial-1.*\}\n$/s);
});
// ---- Actor role env plumbing (default off) ----
const roleHostsEnv = {
    PORTFOLIO_AUDIT_HOSTS: getOwnHost(),
    PORTFOLIO_AUDIT_ORIGIN: 'https://portfolio.example',
};
test('PORTFOLIO_AUDIT_ROLES parses owner=role entries; absent env omits roleByOwner', async () => {
    const absent = await loadPortfolioAuditSettings(roleHostsEnv);
    assert.ok(absent);
    assert.equal('roleByOwner' in absent, false);
    assert.equal(absent.roleByOwner, undefined);
    const settings = await loadPortfolioAuditSettings({
        ...roleHostsEnv, PORTFOLIO_AUDIT_ROLES: 'boss=admin,diag=operator,plain=user',
    });
    assert.ok(settings);
    assert.deepEqual(settings.roleByOwner, { boss: 'admin', diag: 'operator', plain: 'user' });
    const spaced = await loadPortfolioAuditSettings({
        ...roleHostsEnv, PORTFOLIO_AUDIT_ROLES: ' boss = admin , diag = operator ',
    });
    assert.ok(spaced);
    assert.deepEqual(spaced.roleByOwner, { boss: 'admin', diag: 'operator' });
    const proto = await loadPortfolioAuditSettings({
        ...roleHostsEnv, PORTFOLIO_AUDIT_ROLES: '__proto__=admin',
    });
    assert.ok(proto);
    assert.ok(proto.roleByOwner);
    assert.equal(Object.hasOwn(proto.roleByOwner, '__proto__'), true);
    assert.equal(proto.roleByOwner['__proto__'], 'admin');
    assert.equal(Object.getPrototypeOf(proto.roleByOwner), Object.prototype);
});
test('malformed PORTFOLIO_AUDIT_ROLES entries fail loud at startup', async () => {
    for (const value of [
        '', ' ', 'boss', 'boss=', '=admin', 'boss=superuser', 'boss=Admin',
        'boss=admin,boss=user', 'boss=admin,,diag=user', 'boss=admin,', ',boss=admin',
        'boss smith=admin', 'boss=admin=extra', 'boss==admin',
    ]) {
        await assert.rejects(loadPortfolioAuditSettings({ ...roleHostsEnv, PORTFOLIO_AUDIT_ROLES: value }), (error) => error instanceof TypeError && /PORTFOLIO_AUDIT_ROLES/.test(error.message), JSON.stringify(value));
    }
    // Invalid roles fail even without audit hosts; valid roles alone add no settings.
    await assert.rejects(loadPortfolioAuditSettings({ PORTFOLIO_AUDIT_ROLES: 'boss=nope' }), TypeError);
    assert.equal(await loadPortfolioAuditSettings({ PORTFOLIO_AUDIT_ROLES: 'boss=admin' }), undefined);
});
// Crawl budget kill switch (PORTFOLIO_AUDIT_CRAWL_MAX_PAGES): parsed
// fail-fast at startup like the consent numeric env; unset omits the
// settings key (mode budgets unchanged); 0 disables the crawl; values
// above the web-crawl cap clamp to it (the env can only lower budgets).
test('PORTFOLIO_AUDIT_CRAWL_MAX_PAGES parses, clamps, and omits when unset', async () => {
    const absent = await loadPortfolioAuditSettings(roleHostsEnv);
    assert.ok(absent);
    assert.equal('crawlMaxPages' in absent, false);
    assert.equal(absent.crawlMaxPages, undefined);
    const killed = await loadPortfolioAuditSettings({
        ...roleHostsEnv, PORTFOLIO_AUDIT_CRAWL: '1', PORTFOLIO_AUDIT_CRAWL_MAX_PAGES: '0',
    });
    assert.ok(killed);
    assert.equal(killed.crawlMaxPages, 0);
    assert.equal(killed.inspectCrawl, true);
    const lowered = await loadPortfolioAuditSettings({
        ...roleHostsEnv, PORTFOLIO_AUDIT_CRAWL_MAX_PAGES: '3',
    });
    assert.ok(lowered);
    assert.equal(lowered.crawlMaxPages, 3);
    const spaced = await loadPortfolioAuditSettings({
        ...roleHostsEnv, PORTFOLIO_AUDIT_CRAWL_MAX_PAGES: ' 4 ',
    });
    assert.ok(spaced);
    assert.equal(spaced.crawlMaxPages, 4);
    const clamped = await loadPortfolioAuditSettings({
        ...roleHostsEnv, PORTFOLIO_AUDIT_CRAWL_MAX_PAGES: '999',
    });
    assert.ok(clamped);
    assert.equal(clamped.crawlMaxPages, MAX_CRAWL_PAGES);
    // The cap alone enables nothing: without PORTFOLIO_AUDIT_CRAWL=1 the
    // crawl stays off (same rule as the Web-Check base URL env).
    assert.equal(lowered.inspectCrawl, false);
});
test('malformed PORTFOLIO_AUDIT_CRAWL_MAX_PAGES fails loud at startup', async () => {
    for (const value of ['', ' ', '-1', '1.5', 'abc', '1e2', '0x10', '3 pages']) {
        await assert.rejects(loadPortfolioAuditSettings({ ...roleHostsEnv, PORTFOLIO_AUDIT_CRAWL_MAX_PAGES: value }), (error) => error instanceof Error && /PORTFOLIO_AUDIT_CRAWL_MAX_PAGES/.test(error.message), JSON.stringify(value));
    }
    // Invalid values fail even without audit hosts; valid ones alone add
    // no settings (the parse still runs, like PORTFOLIO_AUDIT_ROLES).
    await assert.rejects(loadPortfolioAuditSettings({ PORTFOLIO_AUDIT_CRAWL_MAX_PAGES: '-1' }), /PORTFOLIO_AUDIT_CRAWL_MAX_PAGES/);
    assert.equal(await loadPortfolioAuditSettings({ PORTFOLIO_AUDIT_CRAWL_MAX_PAGES: '2' }), undefined);
});
// Composition (portfolio settings -> createWebAudit, the same spread
// createPortfolioServer feeds createAuditRoutes): MAX_PAGES=0 yields
// zero crawl fetches with honest not-run rows; unset crawls as before.
test('PORTFOLIO_AUDIT_CRAWL_MAX_PAGES=0 composition fetches zero crawl pages', async () => {
    const calls = { fetchPage: [], fetchText: [] };
    const countingReader = () => ({
        fetchPage: (url) => { calls.fetchPage.push(url); return Promise.resolve({ status: 200, headers: {}, html: '' }); },
        fetchText: (url) => {
            calls.fetchText.push(url);
            return Promise.resolve(url.endsWith('/robots.txt') ? { status: 200, headers: {}, text: 'User-agent: *\n' } : { status: 404, headers: {}, text: null });
        },
    });
    const auditFromEnv = async (env) => {
        const settings = await loadPortfolioAuditSettings(env);
        assert.ok(settings);
        return createWebAudit({
            allowedHosts: settings.allowedHosts ?? [],
            inspectCrawl: settings.inspectCrawl ?? false,
            ...(settings.crawlMaxPages !== undefined ? { crawlMaxPages: settings.crawlMaxPages } : {}),
            transport(url, options) {
                options?.onAddress?.('93.184.216.34');
                options?.onHtml?.('<a href="/about">a</a>', { upgradeInsecureRequests: null });
                return Promise.resolve({ target: typeof url === 'string' ? url : String(url), observedAt: '2026-12-12T00:00:00Z', httpStatus: 200, checks: [] });
            },
            dns() { return Promise.resolve([]); },
            mail() { return Promise.resolve([]); },
            pinnedPageReader: countingReader,
        });
    };
    const crawlEnv = { ...roleHostsEnv, PORTFOLIO_AUDIT_CRAWL: '1' };
    const killed = await (await auditFromEnv({ ...crawlEnv, PORTFOLIO_AUDIT_CRAWL_MAX_PAGES: '0' }))(getOwnTarget(), { auditMode: 'detailed' });
    assert.deepEqual(calls.fetchPage, []);
    assert.deepEqual(calls.fetchText, []);
    for (const id of ['robots-txt', 'sitemap-xml', 'subpage-headers']) {
        const check = killed.checks.find((c) => c.id === id);
        assert.equal(check?.status, 'unconfirmed', id);
        assert.match(asString(check['evidence'] ?? ''), /無効化/, id);
    }
    const live = await (await auditFromEnv(crawlEnv))(getOwnTarget(), { auditMode: 'detailed' });
    assert.ok(calls.fetchPage.length > 0, 'unset MAX_PAGES keeps current crawl behavior');
    assert.equal(live.checks.find((c) => c.id === 'robots-txt')?.status, 'observed');
});
