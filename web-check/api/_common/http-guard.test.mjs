// F-11 SSRFガードの回帰テスト（node --test api/_common/http-guard.test.mjs）
import { test } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import zlib from 'node:zlib';
import { isPrivateHost, assertPublicTarget, resolvePublicTarget, httpGet } from './http.js';

test('private literal hosts are detected', () => {
  for (const h of [
    '127.0.0.1', '10.0.0.5', '172.16.0.1', '172.31.255.255', '192.168.1.1',
    '169.254.169.254', '0.0.0.0', '100.64.0.1', '198.18.0.1', '224.0.0.1',
    'localhost', 'app.localhost', 'router.local',
    '::1', 'fe80::1', 'fd00::1',
  ]) {
    assert.equal(isPrivateHost(h), true, h);
  }
});

test('public hosts are not detected as private', () => {
  for (const h of ['93.184.216.34', '8.8.8.8', '172.15.0.1', '172.32.0.1', 'example.com']) {
    assert.equal(isPrivateHost(h), false, h);
  }
});

test('assertPublicTarget blocks private and localhost URLs', async () => {
  await assert.rejects(assertPublicTarget('http://127.0.0.1:3000/admin'), /Blocked/);
  await assert.rejects(assertPublicTarget('http://169.254.169.254/latest/meta-data/'), /Blocked/);
  await assert.rejects(assertPublicTarget('https://localhost/'), /Blocked/);
  await assert.rejects(assertPublicTarget('http://[::1]/'), /Blocked/);
});

test('assertPublicTarget blocks non-http schemes', async () => {
  await assert.rejects(assertPublicTarget('file:///etc/passwd'), /Unsupported scheme/);
  await assert.rejects(assertPublicTarget('gopher://example.com/'), /Unsupported scheme/);
});

test('assertPublicTarget allows public literal IP without network', async () => {
  await assertPublicTarget('https://93.184.216.34/path');
});

test('resolvePublicTarget pins the literal public IP for connection', async () => {
  const { addresses } = await resolvePublicTarget('https://93.184.216.34/path?q=1');
  assert.deepEqual(addresses, [{ address: '93.184.216.34', family: 4 }]);
});

test('transport follows redirects per-hop and decompresses gzip (local dev mode)', async () => {
  const server = http.createServer((req, res) => {
    if (req.url === '/redir') {
      res.writeHead(302, { location: '/final' });
      res.end();
      return;
    }
    const body = zlib.gzipSync('hello pinned world');
    res.writeHead(200, { 'content-type': 'text/plain', 'content-encoding': 'gzip' });
    res.end(body);
  });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  process.env.WEB_CHECK_ALLOW_PRIVATE = '1';
  try {
    const out = await httpGet(`http://127.0.0.1:${server.address().port}/redir`);
    assert.equal(out.status, 200);
    assert.equal(out.data, 'hello pinned world');
    assert.match(out.url, /\/final$/);
  } finally {
    delete process.env.WEB_CHECK_ALLOW_PRIVATE;
    server.close();
  }
});

test('WEB_CHECK_ALLOW_PRIVATE=1 relaxes the guard for local dev', async () => {
  process.env.WEB_CHECK_ALLOW_PRIVATE = '1';
  try {
    await assertPublicTarget('http://127.0.0.1:3000/');
  } finally {
    delete process.env.WEB_CHECK_ALLOW_PRIVATE;
  }
});
