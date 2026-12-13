import assert from 'node:assert/strict';
import { test } from 'node:test';
import { inspectPublicHtml } from '../src/web-signals.mjs';

const target = 'https://site.example/';
const checksFor = (html) => Object.fromEntries(inspectPublicHtml(html, { target }).map(check => [check.id, check]));

test('identifies bounded static hints and counts mixed references without reflecting raw assets', () => {
  const checks = checksFor(`
    <meta name="generator" content="WordPress 6.7.2 secret=value">
    <script src="/wp-includes/js/jquery-3.7.1.min.js?token=sensitive"></script>
    <img src="http://user:password@bad.example/photo">
    <img src="http://outside.example/asset?token=abc">
    <img src="http://outside.example/asset?token=def">
  `);
  assert.equal(checks.cms.status, 'observed');
  assert.match(checks.cms.observedValue, /generator.+wp-includes/);
  assert.match(checks.cms.observedValue, /版未確認（解釈できない表記）/);
  assert.equal(checks.cms.detections[0].version, null);
  assert.equal(checks['js-inventory'].status, 'observed');
  assert.deepEqual(checks['js-inventory'].components, [{ name: 'jQuery', version: '3.7.1' }]);
  assert.equal(checks['mixed-content'].status, 'review');
  assert.match(checks['mixed-content'].observedValue, /1 件/);
  assert.equal(checks['cve-correlation'].status, 'unverified');
  assert.doesNotMatch(JSON.stringify(checks), /token=|secret=value|user:password|outside\.example|6\.7\.2/);
});

test('ignores apparent assets in script strings, comments, attributes and templates', () => {
  const checks = checksFor(`
    <div title="<script src='/jquery-3.7.1.js'>"></div>
    <script>const text = '<img src="http://hidden.example/x"><meta name="generator" content="WordPress">';</script>
    <!-- <img src="http://hidden.example/y"> -->
    <template><img src="http://hidden.example/z"></template>
    <textarea><img src="http://hidden.example/a"></textarea>
    <img data-src="http://hidden.example/b" src="/real">
    <link rel="canonical" href="http://hidden.example">
  `);
  assert.equal(checks.cms.status, 'unverified');
  assert.equal(checks['wp-plugins'].status, 'unverified');
  assert.equal(checks['js-inventory'].status, 'unverified');
  assert.match(checks['mixed-content'].observedValue, /0 件/);
  assert.match(checks['external-scripts'].observedValue, /0 件（0 オリジン）/);
});

test('follows no assets and does not claim a version when references conflict or are unknown', () => {
  const checks = checksFor(`
    <base href="http://assets.example/">
    <script src="jquery.js?version=3.7.1"></script>
    <script src="jquery-2.0.0.js"></script>
    <script src="secret-file.js"></script>
    <script src="lodash-4.17.21.min.js"></script>
  `);
  assert.equal(checks['js-inventory'].status, 'unverified');
  assert.deepEqual(checks['js-inventory'].components, [{ name: 'Lodash', version: '4.17.21' }]);
  assert.match(checks['js-inventory'].observedValue, /jQuery 版不明/);
  assert.match(checks['mixed-content'].observedValue, /4 件/);
  assert.doesNotMatch(JSON.stringify(checks), /secret-file|assets\.example|3\.7\.1/);
});

test('deduplicates same-origin WordPress slugs and only reports sanitized asset version hints', () => {
  const checks = checksFor(`
    <meta name="generator" content="WordPress 6.8.1">
    <script src="/blog/wp-content/plugins/example-form/dist/form.js?tracking=never-copy&amp;ver=2.11.4"></script>
    <link rel="alternate stylesheet" href="https://site.example:443/blog/wp-content/plugins/example-form/style.css?ver=2.11.4">
    <img src="/wp-content/plugins/media_kit/assets/icon.svg?ver=3.8.1">
    <script src="http://site.example/wp-content/plugins/http-origin/app.js?ver=5.5.5"></script>
    <script src="https://assets.example/wp-content/plugins/cdn-only/app.js?ver=7.7.7"></script>
    <script src="https://private-login:private-password@site.example/wp-content/plugins/private-plugin/app.js"></script>
    <script src="/wp-content/plugins/invalid%3cname/assets/app.js"></script>
    <script src="/router.js?fake=/wp-content/plugins/query-only/app.js"></script>
    <script src="/wp-content/plugins/directory-only/"></script>
  `);
  assert.equal(checks.cms.evidenceLevel, 'inferred');
  assert.match(checks.cms.observedValue, /WordPress（CMS・宣言された版 6\.8\.1・確度 高/);
  const plugins = checks['wp-plugins'];
  assert.equal(plugins.status, 'observed');
  assert.equal(plugins.evidenceLevel, 'inferred');
  assert.match(plugins.observedValue,
    /2 件の候補。example-form（資産の版候補 2\.11\.4・確度 中・根拠: 資産参照）、media_kit（版未確認・確度 低・根拠: 画像等の参照）/);
  assert.match(plugins.evidence, /有効化の有無.+未確認/);
  assert.doesNotMatch(JSON.stringify(checks), /https?:\/\/|never-copy|private-|http-origin|cdn-only|invalid%|query-only|directory-only|3\.8\.1|5\.5\.5|7\.7\.7/);
});

test('keeps conflicting, duplicated, non-version and core-default hints unverified', () => {
  const checks = checksFor(`
    <meta name="generator" content="WordPress 6.8.1">
    <meta name="generator" content="WordPress 6.8.2">
    <script src="/wp-content/plugins/conflict/a.js?ver=1.2.3"></script>
    <script src="/wp-content/plugins/conflict/b.js?ver=2.3.4"></script>
    <script src="/wp-content/plugins/duplicate/app.js?ver=3.4.5&amp;ver=3.4.5"></script>
    <script src="/wp-content/plugins/core-default/app.js?ver=6.8.1"></script>
    <script src="/wp-content/plugins/cache-key/app.js?ver=contextual-secret"></script>
    <script src="/wp-content/plugins/unrelated-version/app.js?version=7.8.9"></script>
  `);
  assert.match(checks.cms.observedValue, /WordPress（CMS・版未確認（複数の値）/);
  const bases = { conflict: 'conflict', duplicate: 'unparsed', 'core-default': 'core-default', 'cache-key': 'unparsed', 'unrelated-version': 'none' };
  for (const [slug, versionBasis] of Object.entries(bases)) {
    assert.ok(checks['wp-plugins'].observedValue.includes(`${slug}（版未確認`));
    assert.deepEqual(checks['wp-plugins'].detections.filter(item => item.product === slug)
      .map(({ version, versionBasis: basis }) => [version, basis]), [[null, versionBasis]]);
  }
  assert.doesNotMatch(JSON.stringify(checks), /1\.2\.3|2\.3\.4|3\.4\.5|6\.8\.[12]|7\.8\.9|contextual-secret/);
});

test('counts static cross-origin tags and distinct origins against the page origin', () => {
  const checks = checksFor(`
    <base href="https://base.example/subdir/">
    <script src="relative-file.js?access_token=private-value"></script>
    <script src="/wp-content/plugins/base-origin/app.js"></script>
    <script src="https://site.example/local.js"></script>
    <script src="https://site.example:8443/port.js"></script>
    <script src="http://base.example/plain.js"></script>
    <script src="&#x2f;&#47;encoded.example/encoded-path.js"></script>
    <script src="//user:password@credentials.example/authorization.js"></script>
    <script src="data:text/javascript,ignore-this"></script>
    <script src=" "></script>
    <template><script src="https://ignored.example/hidden.js"></script></template>
  `);
  const external = checks['external-scripts'];
  assert.equal(external.status, 'unverified');
  assert.match(external.observedValue, /5 件（4 オリジン）.+未解析 1 件/);
  assert.match(external.evidence, /動的に追加されたスクリプトは未確認/);
  assert.equal(checks.cms.status, 'unverified');
  assert.equal(checks['wp-plugins'].status, 'unverified');
  assert.doesNotMatch(JSON.stringify(checks), /\.js|\.example|base-origin|8443|access_token|private-value|authorization|password|ignore-this/);
});

test('uses same-origin base paths and bounds displayed plugin candidates', () => {
  const plugins = Array.from({ length: 26 }, (_, index) =>
    `<script src="plugin-${String(index + 1).padStart(2, '0')}/app.js"></script>`).join('\n');
  const checks = checksFor(`<base href="/site/wp-content/plugins/">${plugins}`);
  assert.match(checks['wp-plugins'].observedValue, /26 件の候補/);
  assert.match(checks['wp-plugins'].observedValue, /plugin-24（版未確認・確度 中・根拠: 資産参照）（先頭 24 件を表示）/);
  assert.doesNotMatch(checks['wp-plugins'].observedValue, /plugin-25|plugin-26/);
  assert.equal(checks['wp-plugins'].detections.length, 24);
  assert.match(checks['external-scripts'].observedValue, /0 件（0 オリジン）/);
});

test('reports missing and oversized HTML as unverified', () => {
  for (const html of [null, '', ' '.repeat(64), 'x'.repeat(524_289), 'あ'.repeat(174_763)]) {
    assert.ok(Object.values(checksFor(html)).every(check => check.status === 'unverified'));
  }
});

test('the same check ids come out whether or not HTML and headers are available', () => {
  const ids = ['cms', 'wp-themes', 'wp-plugins', 'js-inventory', 'external-scripts', 'mixed-content', 'server-software', 'cve-correlation'];
  for (const [html, headers] of [[null, undefined], ['<p>x</p>', undefined], [null, { server: 'nginx' }], ['<p>x</p>', {}]]) {
    assert.deepEqual(inspectPublicHtml(html, { target, headers }).map(check => check.id), ids);
  }
});

test('WordPress stock jQuery URLs produce inferred version candidates without copying arbitrary query data', () => {
  const results = checksFor(`
    <script src="/wp-includes/js/jquery/jquery.min.js?ver=3.7.1&amp;track=private-token"></script>
    <script src="/wp-includes/js/jquery/jquery-migrate.js?ver=3.6.0"></script>
    <script src="/assets/vue.min.js?ver=9.9.9"></script>
    <script src="https://cdn.example/wp-includes/js/jquery/jquery.js?ver=8.8.8"></script>
  `)['js-inventory'];
  assert.deepEqual(results.components, [{ name: 'jQuery Migrate', version: '3.6.0' }]);
  assert.match(results.observedValue, /jQuery 3\.7\.1/);
  assert.equal(results.evidenceLevel, 'inferred');
  assert.doesNotMatch(JSON.stringify(results), /private-token|9\.9\.9|8\.8\.8|cdn\.example/);
});
test('the same stock path with two possible releases is never resolved by document order', () => {
  const results = checksFor(`
    <script src="/wp-includes/js/jquery/jquery.min.js?ver=3.7.1"></script>
    <script src="/wp-includes/js/jquery/jquery.min.js?ver=3.6.4"></script>
  `)['js-inventory'];
  assert.equal(results.status, 'unverified');
  assert.deepEqual(results.components, []);
});

test('Vue CDN distribution identifies only a fixed release on an exact provider origin', () => {
  const matches = source => checksFor(`<script type="module" src="${source}"></script>`)['js-inventory'];
  assert.deepEqual(matches('https://cdn.jsdelivr.net/npm/vue@3.5.13/dist/vue.esm-browser.prod.js').components,
    [{ name: 'Vue', version: '3.5.13' }]);
  assert.deepEqual(matches('https://unpkg.com/vue@3/dist/vue.global.js').components, []);
  assert.deepEqual(matches('https://unpkg.com.example/vue@3.5.13/dist/vue.global.js').components, []);
  assert.deepEqual(matches('https://unpkg.com/vue@3.5.13/dist/vue-3.4.0.global.js').components, []);
});

test('fixed CDN paths supply inferred versions only when the provider and package match', () => {
  const js = checksFor(`
    <script src="https://ajax.googleapis.com/ajax/libs/jquery/3.7.1/jquery.min.js?private=secret"></script>
    <script src="https://cdn.jsdelivr.net/npm/bootstrap@5.3.3/dist/js/bootstrap.bundle.min.js"></script>
    <script src="https://cdnjs.cloudflare.com/ajax/libs/angular.js/1.8.3/angular.min.js"></script>
  `)['js-inventory'];
  assert.deepEqual(js.components, [
    { name: 'jQuery', version: '3.7.1' }, { name: 'Bootstrap', version: '5.3.3' }, { name: 'AngularJS', version: '1.8.3' },
  ]);
  assert.equal(js.evidenceLevel, 'inferred');
  assert.match(js.evidence, /固定 CDN 配布パスからの推定/);
  assert.doesNotMatch(JSON.stringify(js), /ajax\.googleapis\.com|private|secret/);

  for (const url of [
    'https://ajax.googleapis.com.example/ajax/libs/jquery/3.7.1/jquery.min.js',
    'https://unpkg.com/jquery@latest/dist/jquery.min.js',
  ]) {
    const check = checksFor(`<script src="${url}"></script>`)['js-inventory'];
    assert.equal(check.status, 'unverified', url);
    assert.deepEqual(check.components, [], url);
  }
  for (const [url, name] of [
    ['https://unpkg.com/react@18.2.0/dist/jquery-3.7.1.min.js', 'jQuery'],
    ['https://unpkg.com/notjquery@1.2.3/jquery-3.7.1.js', 'jQuery'],
    ['https://cdn.jsdelivr.net/npm/my-bootstrap-wrapper@1.2.3/dist/bootstrap-4.2.0.js', 'Bootstrap'],
    ['https://cdn.jsdelivr.net/npm/jquery@3.7.1/dist/jquery-2.2.4.min.js', 'jQuery'],
  ]) {
    let conflicts;
    const check = inspectPublicHtml(`<script src="${url}"></script>`, {
      target, onScriptReferences: (_urls, _hints, value) => { conflicts = value; },
    }).find(({ id }) => id === 'js-inventory');
    assert.equal(check.status, 'unverified', url);
    assert.deepEqual(check.components, [], url);
    assert.deepEqual(conflicts, [{ url, name }]);
  }
});

test('WordPress generator disagreement between markup and response headers leaves the version unresolved', () => {
  const audit = inspectPublicHtml('<meta name="generator" content="WordPress 6.7.2">', {
    target, headers: { 'x-generator': 'WordPress 6.8.1' },
  });
  const [wordpress] = audit.find(({ id }) => id === 'cms').detections;
  assert.equal(wordpress.version, null);
  assert.equal(wordpress.versionBasis, 'conflict');
  assert.deepEqual(wordpress.basis.map(({ code }) => code), ['generator', 'xGenerator']);
});

test('the expanded profile separates framework and delivery evidence without duplicating products', () => {
  const checks = inspectPublicHtml('<meta name="generator" content="WordPress 6.7.2">', {
    target, separateInfrastructure: true,
    headers: { server: 'nginx/1.26.3', 'x-powered-by': 'Next.js 15.0.4', 'cf-ray': 'private-request-id' },
  });
  const detected = id => checks.find(check => check.id === id).detections.map(({ name, version }) => [name, version]);
  assert.deepEqual(detected('cms'), [['WordPress', '6.7.2']]);
  assert.deepEqual(detected('web-framework'), [['Next.js', '15.0.4']]);
  assert.deepEqual(detected('server-software'), [['nginx', '1.26.3']]);
  assert.deepEqual(detected('delivery-infrastructure'), [['Cloudflare', null]]);
  assert.doesNotMatch(JSON.stringify(checks), /private-request-id/);
  const missing = inspectPublicHtml(undefined, { target, separateInfrastructure: true });
  assert.equal(missing.find(({ id }) => id === 'web-framework').status, 'unverified');
  assert.equal(missing.find(({ id }) => id === 'delivery-infrastructure').status, 'unverified');
});

test('HTML character references are decoded for known schemes and an unresolved asset never earns a clean verdict', () => {
  const decoded = checksFor('<script src="http&colon;&sol;&sol;cdn.example/jquery-3.7.1.js"></script>');
  assert.equal(decoded['mixed-content'].status, 'review');
  assert.match(decoded['external-scripts'].observedValue, /1 件/);
  const unresolved = checksFor('<base href="https://site.example/&unknown;"><script src="relative.js"></script>');
  assert.equal(unresolved['mixed-content'].status, 'unverified');
  assert.equal(unresolved['external-scripts'].status, 'unverified');
  assert.match(unresolved['mixed-content'].observedValue, /未解析 1 件/);
});

test('non-executed script data blocks do not contribute a library or external reference', () => {
  const result = checksFor('<script type="application/json" src="http://cdn.example/jquery-3.7.1.js"></script>');
  assert.deepEqual(result['js-inventory'].components, []);
  assert.match(result['external-scripts'].observedValue, /0 件/);
  assert.match(result['mixed-content'].observedValue, /0 件/);
});

test('foreign self-closing style and entity-encoded stylesheet relations do not hide later HTTP references', () => {
  const result = checksFor('<svg><style /></svg><img src="http://cdn.example/a"><link rel="style&#x73;heet" href="http://cdn.example/b.css">');
  assert.equal(result['mixed-content'].status, 'review');
  assert.match(result['mixed-content'].observedValue, /2 件/);
});

test('script MIME and HTML namespace prevent incorrect asset attribution', () => {
  const result = checksFor(`
    <svg><base href="http://foreign.example/" /></svg>
    <script src="jquery-3.7.1.js"></script>
    <script type="text/java&#x73;cript" src="http://assets.example/custom.js"></script>
    <script type="application/x-javascript" src="http://assets.example/legacy.js"></script>
    <script type="module; variant=demo" src="http://assets.example/vue-2.7.1.js"></script>
  `);
  assert.match(result['external-scripts'].observedValue, /2 件（1 オリジン）/);
  assert.match(result['mixed-content'].observedValue, /2 件/);
  assert.deepEqual(result['js-inventory'].components, [{ name: 'jQuery', version: '3.7.1' }]);
});
test('a stock jQuery reference using the CMS release as cache key remains unknown', () => {
  const result = checksFor('<meta name="generator" content="WordPress 6.8.1"><script src="/wp-includes/js/jquery/jquery.min.js?ver=6.8.1"></script>');
  assert.equal(result['js-inventory'].status, 'unverified');
  assert.deepEqual(result['js-inventory'].components, []);
});

test('inspects picture and img srcset candidates without fetching them or splitting data URLs', () => {
  const result = checksFor(`
    <picture><source media="(min-width: 900px)" srcset="http://a.example/large.png 1200w, /small.png 600w">
    <img srcset="data:image/png;base64,iVBORw0KGgo= 1x, http&colon;&sol;&sol;b.example/asset,a.png 2x" src="/fallback.png"></picture>
    <video><source src="/video.mp4" srcset="http://inert.example/file.png 1x"></video>
  `);
  assert.equal(result['mixed-content'].status, 'review');
  assert.match(result['mixed-content'].observedValue, /2 件/);
  assert.doesNotMatch(JSON.stringify(result), /a\.example|b\.example|iVBORw0KGgo|inert\.example/);
});

test('responsive URLs are deduplicated across src and srcset, while an invalid candidate keeps zero unverified', () => {
  const result = checksFor('<img src="http://asset.example/p.png?one" srcset="http://asset.example/p.png?two 2x, /img.png 1x">');
  assert.match(result['mixed-content'].observedValue, /1 件/);
  const malformed = checksFor('<img srcset="http://asset.example/p.png invalid(1,2), /img.png 1x">');
  assert.equal(malformed['mixed-content'].status, 'unverified');
  assert.match(malformed['mixed-content'].observedValue, /未解析 1 件/);
});

test('credentialed-only asset references are not reported as clean', () => {
  const result = checksFor('<script src="http://fixture:password@hidden.example/app.js"></script>');
  assert.equal(result['mixed-content'].status, 'unverified');
  assert.equal(result['external-scripts'].status, 'unverified');
  assert.doesNotMatch(JSON.stringify(result), /password|hidden\.example/);
});

test('overflowing the static asset observation limit withholds a clean judgment', () => {
  const html = '<img src="/image.png">'.repeat(2049);
  assert.equal(checksFor(html)['mixed-content'].status, 'unverified');
});

test('onStyleReferences receives resolved stylesheet hrefs honoring base and external origins', () => {
  let styles;
  const html = `
    <base href="https://assets.example/subdir/">
    <script src="main.js"></script>
    <link rel="stylesheet" href="main.css">
    <link rel="alternate stylesheet" href="/alt.css?v=1">
    <link rel="StyleSheet" href="https://cdn.example/ext.css">
    <link rel="stylesheet" href="//cdn2.example/proto.css">
    <link rel="style&#x73;heet" href="encoded.css">
    <link rel="icon" href="https://assets.example/icon.ico">
    <link rel="preload" as="style" href="https://assets.example/pre.css">
    <link rel="stylesheet" href="https://user:password@assets.example/secret.css">
    <link rel="stylesheet" href="data:text/css,ignored">
    <template><link rel="stylesheet" href="https://assets.example/hidden.css"></template>
    <!-- <link rel="stylesheet" href="https://assets.example/comment.css"> -->
    <script>const t = '<link rel="stylesheet" href="https://assets.example/in-script.css">';</script>
  `;
  const withCallback = inspectPublicHtml(html, { target, onStyleReferences: (value) => { styles = value; } });
  assert.deepEqual(styles, [
    'https://assets.example/subdir/main.css',
    'https://assets.example/alt.css?v=1',
    'https://cdn.example/ext.css',
    'https://cdn2.example/proto.css',
    'https://assets.example/subdir/encoded.css',
  ]);
  assert.deepEqual(withCallback, inspectPublicHtml(html, { target }));
  assert.doesNotMatch(JSON.stringify(withCallback), /main\.css|cdn\.example|secret\.css|hidden\.css/);
});

test('onStyleReferences resolves against the target and is not called without markup', () => {
  let styles = 'unset';
  inspectPublicHtml('<link href="css/a.css" rel="stylesheet"><link rel="stylesheet" href="../b.css">', {
    target: 'https://site.example/blog/page/', onStyleReferences: (value) => { styles = value; },
  });
  assert.deepEqual(styles, ['https://site.example/blog/page/css/a.css', 'https://site.example/blog/b.css']);
  styles = 'unset';
  inspectPublicHtml('<p>no styles</p>', { target, onStyleReferences: (value) => { styles = value; } });
  assert.deepEqual(styles, []);
  styles = 'unset';
  inspectPublicHtml(null, { target, onStyleReferences: (value) => { styles = value; } });
  assert.equal(styles, 'unset');
});
