import assert from 'node:assert/strict';
import { test } from 'node:test';
import { inspectPublicHtml, inspectResponseHeaders, RESPONSE_HEADER_NAMES } from '../src/web-signals.mjs';

type PublicCheck = ReturnType<typeof inspectPublicHtml>[number];

const target = 'https://site.example/';

function requiredCheck(check: PublicCheck | undefined): PublicCheck {
  assert.ok(check);
  return check;
}

/** WebCheck の未知欄を文字列として取り出す。 */
function stringField(check: PublicCheck, key: string): string {
  const value: unknown = check[key];
  if (typeof value !== 'string') throw new Error(`check ${check.id} is missing string field ${key}`);
  return value;
}

const serverFor = (headers: unknown, html: unknown = '<p>page</p>'): PublicCheck =>
  requiredCheck(inspectPublicHtml(html, { target, headers }).find(check => check.id === 'server-software'));

function rows(check: PublicCheck): (string | null)[][] {
  const detections = check.detections;
  if (detections === undefined) throw new Error('check is missing detections');
  return detections.map((item): (string | null)[] => {
    if (!('product' in item)) throw new Error('detection is missing product');
    return [item.product, item.kind, item.version, item.versionBasis, item.confidence];
  });
}

test('Server tokens map to an allowlist of products with strictly validated versions', () => {
  const cases: readonly (readonly [string, readonly (readonly (string | null)[])[]])[] = [
    ['nginx/1.24.0', [['nginx', 'server', '1.24.0', 'declared', 'high']]],
    ['nginx', [['nginx', 'server', null, 'none', 'high']]],
    ['Apache/2.4.58 (Ubuntu)', [['apache-httpd', 'server', '2.4.58', 'declared', 'high']]],
    ['Apache', [['apache-httpd', 'server', null, 'none', 'high']]],
    ['Apache-Coyote/1.1', [['tomcat', 'server', null, 'none', 'high']]],
    ['LiteSpeed', [['litespeed', 'server', null, 'none', 'high']]],
    ['Microsoft-IIS/10.0', [['iis', 'server', '10.0', 'declared', 'high']]],
    ['Microsoft-HTTPAPI/2.0', [['http-sys', 'server', '2.0', 'declared', 'high']]],
    ['openresty/1.25.3.1', [['openresty', 'server', '1.25.3.1', 'declared', 'high']]],
    ['Caddy', [['caddy', 'server', null, 'none', 'high']]],
    ['gunicorn/20.1.0', [['gunicorn', 'server', '20.1.0', 'declared', 'high']]],
    ['cloudflare', [['cloudflare', 'cdn', null, 'none', 'high']]],
    ['AkamaiGHost', [['akamai', 'cdn', null, 'none', 'high']]],
    ['AmazonS3', [['amazon-s3', 'hosting', null, 'none', 'high']]],
    ['Vercel', [['vercel', 'hosting', null, 'none', 'high']]],
    ['Netlify', [['netlify', 'hosting', null, 'none', 'high']]],
    ['GitHub.com', [['github-pages', 'hosting', null, 'none', 'high']]],
    ['Werkzeug/2.3.7 Python/3.11.4', [['werkzeug', 'server', '2.3.7', 'declared', 'high'], ['python', 'runtime', '3.11.4', 'declared', 'high']]],
  ];
  for (const [server, expected] of cases) {
    const check = serverFor({ server });
    assert.deepEqual(rows(check), expected, server);
    assert.equal(check.status, 'observed');
    assert.equal(check.evidenceLevel, 'inferred');
    assert.equal(check.scoreable, false);
  }
});

test('unlisted tokens are counted but never shown, and unreadable versions stay unconfirmed', () => {
  const check = serverFor({ server: 'Apache/2.4.41 (Ubuntu) OpenSSL/1.1.1f PHP/7.4.3 mod_secret/9.9' });
  assert.deepEqual(rows(check), [
    ['apache-httpd', 'server', '2.4.41', 'declared', 'high'], ['php', 'runtime', '7.4.3', 'declared', 'high'],
  ]);
  assert.match(stringField(check, 'observedValue'), /識別できない製品表記 2 件$/);
  assert.doesNotMatch(JSON.stringify(check), /OpenSSL|1\.1\.1f|mod_secret|9\.9|Ubuntu/);
  const custom = serverFor({ server: 'nginx/1.24.0-custom' });
  assert.deepEqual(rows(custom), [['nginx', 'server', null, 'unparsed', 'high']]);
  assert.doesNotMatch(JSON.stringify(custom), /custom|1\.24\.0/);
  const unknownOnly = serverFor({ server: 'Pepyaka <script>alert(1)</script>' });
  assert.equal(unknownOnly.status, 'unverified');
  assert.match(stringField(unknownOnly, 'observedValue'), /既知の製品表記を確認できませんでした。識別できない製品表記 \d+ 件/);
  assert.doesNotMatch(JSON.stringify(unknownOnly), /Pepyaka|<script|alert/);
});

test('X-Powered-By and version headers add runtimes; platform tokens are left to the CMS check', () => {
  const check = serverFor({
    'x-powered-by': 'PHP/8.1.29, PleskLin, Next.js, Express, WP Engine, ASP.NET',
    'x-aspnet-version': '4.0.30319', 'x-aspnetmvc-version': '5.2',
  });
  assert.deepEqual(rows(check), [
    ['php', 'runtime', '8.1.29', 'declared', 'high'], ['plesk', 'panel', null, 'none', 'high'],
    ['express', 'runtime', null, 'none', 'high'], ['wp-engine', 'hosting', null, 'none', 'high'],
    ['aspnet', 'runtime', '4.0.30319', 'declared', 'high'], ['aspnet-mvc', 'runtime', '5.2', 'declared', 'medium'],
  ]);
  assert.doesNotMatch(stringField(check, 'observedValue'), /識別できない/);
  assert.doesNotMatch(JSON.stringify(check), /Next\.js/);
});

test('a product declared with two releases keeps no version and drops confidence one level', () => {
  const check = serverFor({ server: 'PHP/8.1.2', 'x-powered-by': 'PHP/8.1.3' });
  assert.deepEqual(rows(check), [['php', 'runtime', null, 'conflict', 'medium']]);
  assert.doesNotMatch(JSON.stringify(check), /8\.1\.[23]/);
});

test('product-specific headers identify the delivery path without reading their values', () => {
  const cases: readonly (readonly [Readonly<Record<string, string>>, string, string])[] = [
    [{ 'cf-ray': 'opaque-ray' }, 'cloudflare', 'cdn'], [{ 'x-amz-cf-id': 'opaque' }, 'cloudfront', 'cdn'],
    [{ 'x-akamai-transformed': 'opaque' }, 'akamai', 'cdn'], [{ 'x-varnish': '123 456' }, 'varnish', 'cdn'],
    [{ 'x-vercel-id': 'opaque' }, 'vercel', 'hosting'], [{ 'x-nf-request-id': 'opaque' }, 'netlify', 'hosting'],
    [{ 'x-litespeed-cache': 'hit' }, 'litespeed', 'server'], [{ 'x-turbo-charged-by': 'LiteSpeed' }, 'litespeed', 'server'],
  ];
  for (const [headers, product, kind] of cases) {
    const check = serverFor(headers);
    assert.deepEqual(rows(check), [[product, kind, null, 'none', 'medium']], JSON.stringify(headers));
    assert.doesNotMatch(JSON.stringify(check), /opaque|123 456/);
  }
  const cdn = serverFor({ server: 'cloudflare', 'cf-ray': 'x' });
  const detected = cdn.detections;
  if (detected === undefined) throw new Error('cdn check is missing detections');
  const firstDetection = detected[0];
  if (firstDetection === undefined || !('basis' in firstDetection)) {
    throw new Error('cdn detection is missing basis');
  }
  assert.deepEqual(firstDetection.basis.map(({ code }) => code), ['serverToken', 'productHeader']);
  // Corroborated by the declared Server token, confidence stays high.
  assert.equal(firstDetection.confidence, 'high');
  assert.match(stringField(cdn, 'observedValue'), /^Cloudflare（配信経路の CDN・プロキシ・/);
  assert.match(stringField(cdn, 'evidence'), /配信経路の手がかりで、配信元サーバーの製品ではありません/);
  assert.match(stringField(cdn, 'criterion'), /配信元サーバーの製品とはみなしません/);
});

test('missing, empty, oversized and differently cased headers are handled without raw values', () => {
  const absent = serverFor(undefined);
  assert.equal(absent.status, 'unverified');
  assert.match(stringField(absent, 'observedValue'), /今回の入力に含まれていません/);
  const empty = serverFor({});
  assert.equal(empty.status, 'unverified');
  assert.match(stringField(empty, 'observedValue'), /^既知の製品表記を確認できませんでした$/);
  const oversized = serverFor({ server: 'nginx/' + '1'.repeat(3000), 'x-powered-by': 'PHP' });
  assert.deepEqual(rows(oversized), [['php', 'runtime', null, 'none', 'high']]);
  assert.match(stringField(oversized, 'observedValue'), /識別できない製品表記 1 件/);
  assert.doesNotMatch(JSON.stringify(oversized), /1111/);
  assert.deepEqual(rows(serverFor({ Server: 'nginx', 'X-Powered-By': ['PHP/8.3.1'] })), [
    ['nginx', 'server', null, 'none', 'high'], ['php', 'runtime', '8.3.1', 'declared', 'high'],
  ]);
  for (const invalid of [null, 'nginx', ['nginx']]) assert.match(stringField(serverFor(invalid), 'observedValue'), /今回の入力に含まれていません/);
});

test('version disclosure is stated, and the HEAD-only helper returns the same judgment', () => {
  const headers = { server: 'nginx/1.24.0' };
  const check = serverFor(headers);
  assert.match(stringField(check, 'evidence'), /応答ヘッダーで版の表記を公開しています/);
  assert.match(stringField(check, 'recommendation'), /不要な表示は Web サーバーや CDN の設定で抑止/);
  assert.doesNotMatch(stringField(serverFor({ server: 'nginx' }), 'evidence'), /版の表記を公開/);
  assert.deepEqual(inspectResponseHeaders(headers), check);
  assert.deepEqual(serverFor(headers, null), check);
});

test('passing only the allowlisted header names gives the same result as passing every header', () => {
  const headers = {
    server: 'nginx/1.24.0', 'x-powered-by': 'PHP/8.2.12, Next.js', 'x-generator': 'Drupal 10 (https://www.drupal.org)',
    link: '<https://site.example/wp-json/>; rel="https://api.w.org/"', 'x-pingback': 'https://site.example/xmlrpc.php',
    'cf-ray': 'opaque', 'x-shopify-stage': 'production', 'content-security-policy': "default-src 'self'", etag: '"abc"',
  };
  const allowed: Record<string, string> = Object.fromEntries(Object.entries(headers).filter(([name]) => RESPONSE_HEADER_NAMES.includes(name)));
  assert.ok(!('etag' in allowed) && !('content-security-policy' in allowed));
  assert.ok(RESPONSE_HEADER_NAMES.every(name => name === name.toLowerCase()) && !RESPONSE_HEADER_NAMES.includes('set-cookie'));
  const html = '<p>page</p>';
  assert.deepEqual(inspectPublicHtml(html, { target, headers: allowed }), inspectPublicHtml(html, { target, headers }));
});
