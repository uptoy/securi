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

// 独立レビュー（v6.0 Phase 12）で確認されたIPv6埋め込みIPv4迂回の回帰テスト
test('IPv6-embedded IPv4 private targets are detected', () => {
  for (const h of [
    '::ffff:127.0.0.1', '::ffff:7f00:1', '::ffff:0:7f00:1',
    '::ffff:169.254.169.254', '::ffff:a9fe:a9fe',
    '64:ff9b::169.254.169.254', '64:ff9b::a9fe:a9fe', '64:ff9b::7f00:1',
    '2002:7f00:1::', '2002:a9fe:a9fe::',
  ]) {
    assert.equal(isPrivateHost(h), true, h);
  }
});

test('IPv6-embedded public IPv4 targets are allowed', () => {
  for (const h of ['::ffff:8.8.8.8', '::ffff:808:808', '64:ff9b::808:808', '2002:808:808::']) {
    assert.equal(isPrivateHost(h), false, h);
  }
});

test('assertPublicTarget blocks IPv6-mapped loopback/metadata URLs', async () => {
  await assert.rejects(assertPublicTarget('http://[::ffff:127.0.0.1]/'), /Blocked/);
  await assert.rejects(assertPublicTarget('http://[64:ff9b::a9fe:a9fe]/latest/meta-data/'), /Blocked/);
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

// クロスオリジンリダイレクトで Authorization が転送されないこと（独立レビュー指摘）
test('cross-origin redirect strips Authorization header (local dev mode)', async () => {
  let seenAuth = 'unset';
  const target = http.createServer((req, res) => {
    seenAuth = req.headers.authorization ?? null;
    res.writeHead(200, { 'content-type': 'text/plain' });
    res.end('ok');
  });
  await new Promise((r) => target.listen(0, '127.0.0.1', r));
  const targetUrl = `http://127.0.0.1:${target.address().port}/final`;
  const origin = http.createServer((req, res) => {
    res.writeHead(302, { location: targetUrl });
    res.end();
  });
  await new Promise((r) => origin.listen(0, '127.0.0.1', r));
  process.env.WEB_CHECK_ALLOW_PRIVATE = '1';
  try {
    const out = await httpGet(`http://127.0.0.1:${origin.address().port}/redir`, {
      auth: { username: 'u', password: 'p' },
    });
    assert.equal(out.status, 200);
    assert.equal(seenAuth, null);
  } finally {
    delete process.env.WEB_CHECK_ALLOW_PRIVATE;
    origin.close();
    target.close();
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
