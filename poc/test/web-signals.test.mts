import assert from 'node:assert/strict';
import { test } from 'node:test';
import { inspectErrorResponse, inspectPublicHtml } from '../src/web-signals.mjs';
import { inspectResourceLoading } from '../src/web-dynamic.mjs';

type PublicCheck = ReturnType<typeof inspectPublicHtml>[number];
type AnyDetection = NonNullable<PublicCheck['detections']>[number];
type CmsDetection = Extract<AnyDetection, { readonly product: string }>;
type SecretDetection = Extract<AnyDetection, { readonly maskedValue: string }>;
type DynamicCheck = ReturnType<typeof inspectResourceLoading>[number];
type CheckMap = {
  cms: PublicCheck;
  'wp-themes': PublicCheck;
  'wp-plugins': PublicCheck;
  'js-inventory': PublicCheck;
  'external-scripts': PublicCheck;
  'mixed-content': PublicCheck;
  'inline-event-handlers': PublicCheck;
  'inline-scripts': PublicCheck;
  'target-blank-noopener': PublicCheck;
  'img-alt': PublicCheck;
  'img-size': PublicCheck;
  'password-autocomplete': PublicCheck;
  'meta-description': PublicCheck;
  'meta-viewport': PublicCheck;
  'html-lang': PublicCheck;
  'document-charset': PublicCheck;
  'inline-script-secrets': PublicCheck;
  'server-software': PublicCheck;
  'cve-correlation': PublicCheck;
} & Readonly<Record<string, PublicCheck>>;

const CHECK_IDS: readonly string[] = [
  'cms', 'wp-themes', 'wp-plugins', 'js-inventory', 'external-scripts', 'mixed-content',
  'inline-event-handlers', 'inline-scripts', 'target-blank-noopener', 'img-alt', 'img-size',
  'password-autocomplete', 'meta-description', 'meta-viewport', 'html-lang', 'document-charset',
  'inline-script-secrets', 'server-software', 'cve-correlation',
];

function must<T>(value: T | undefined, message: string): T {
  if (value === undefined) throw new Error(message);
  return value;
}

function isCmsDetection(value: AnyDetection): value is CmsDetection {
  return 'product' in value;
}

function isSecretDetection(value: AnyDetection): value is SecretDetection {
  return 'maskedValue' in value;
}

function isCheckMap(value: Record<string, PublicCheck>): value is CheckMap {
  return CHECK_IDS.every(id => value[id] !== undefined);
}

function cmsDetections(check: PublicCheck): CmsDetection[] {
  return must(check.detections, `missing detections: ${check.id}`).filter(isCmsDetection);
}

function secretDetections(check: PublicCheck): SecretDetection[] {
  return must(check.detections, `missing detections: ${check.id}`).filter(isSecretDetection);
}

function mustFind(checks: readonly PublicCheck[], id: string): PublicCheck {
  return must(checks.find(check => check.id === id), `missing check: ${id}`);
}

function observedValueOf(check: PublicCheck): string {
  return must(check.observedValue, `missing observedValue: ${check.id}`);
}

function evidenceOf(check: PublicCheck): string {
  return must(check.evidence, `missing evidence: ${check.id}`);
}

function dynamicObservedValue(check: DynamicCheck): string {
  const value: unknown = check['observedValue'];
  assert.ok(typeof value === 'string', 'missing dynamic observedValue');
  return value;
}

const target = 'https://site.example/';
const checksFor = (html: unknown): CheckMap => {
  const checks = Object.fromEntries(inspectPublicHtml(html, { target }).map(check => [check.id, check]));
  if (!isCheckMap(checks)) throw new Error('missing expected checks');
  return checks;
};

test('identifies bounded static hints and counts mixed references without reflecting raw assets', () => {
  const checks = checksFor(`
    <meta name="generator" content="WordPress 6.7.2 secret=value">
    <script src="/wp-includes/js/jquery-3.7.1.min.js?token=sensitive"></script>
    <img src="http://user:password@bad.example/photo">
    <img src="http://outside.example/asset?token=abc">
    <img src="http://outside.example/asset?token=def">
  `);
  assert.equal(checks.cms.status, 'observed');
  assert.match(observedValueOf(checks.cms), /generator.+wp-includes/);
  assert.match(observedValueOf(checks.cms), /版未確認（解釈できない表記）/);
  assert.equal(must(cmsDetections(checks.cms)[0], 'cms detection').version, null);
  assert.equal(checks['js-inventory'].status, 'observed');
  assert.deepEqual(checks['js-inventory'].components, [{ name: 'jQuery', version: '3.7.1' }]);
  assert.equal(checks['mixed-content'].status, 'review');
  assert.match(observedValueOf(checks['mixed-content']), /1 件/);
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
  assert.match(observedValueOf(checks['mixed-content']), /0 件/);
  assert.match(observedValueOf(checks['external-scripts']), /0 件（0 オリジン）/);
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
  assert.match(observedValueOf(checks['js-inventory']), /jQuery 版不明/);
  assert.match(observedValueOf(checks['mixed-content']), /4 件/);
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
  assert.match(observedValueOf(checks.cms), /WordPress（CMS・宣言された版 6\.8\.1・確度 高/);
  const plugins = checks['wp-plugins'];
  assert.equal(plugins.status, 'observed');
  assert.equal(plugins.evidenceLevel, 'inferred');
  assert.match(observedValueOf(plugins),
    /2 件の候補。example-form（資産の版候補 2\.11\.4・確度 中・根拠: 資産参照）、media_kit（版未確認・確度 低・根拠: 画像等の参照）/);
  assert.match(evidenceOf(plugins), /有効化の有無.+未確認/);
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
  assert.match(observedValueOf(checks.cms), /WordPress（CMS・版未確認（複数の値）/);
  const bases = { conflict: 'conflict', duplicate: 'unparsed', 'core-default': 'core-default', 'cache-key': 'unparsed', 'unrelated-version': 'none' };
  for (const [slug, versionBasis] of Object.entries(bases)) {
    assert.ok(observedValueOf(checks['wp-plugins']).includes(`${slug}（版未確認`));
    assert.deepEqual(cmsDetections(checks['wp-plugins']).filter(item => item.product === slug)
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
  assert.match(observedValueOf(external), /5 件（4 オリジン）.+未解析 1 件/);
  assert.match(evidenceOf(external), /動的に追加されたスクリプトは未確認/);
  assert.equal(checks.cms.status, 'unverified');
  assert.equal(checks['wp-plugins'].status, 'unverified');
  // 'password' の語自体ではなく、対象ページの資格情報の漏れを検出する（password-autocomplete 項目名は対象外）。
  assert.doesNotMatch(JSON.stringify(checks), /\.js|\.example|base-origin|8443|access_token|private-value|authorization|user:password|ignore-this/);
});

test('uses same-origin base paths and bounds displayed plugin candidates', () => {
  const plugins = Array.from({ length: 26 }, (_, index) =>
    `<script src="plugin-${String(index + 1).padStart(2, '0')}/app.js"></script>`).join('\n');
  const checks = checksFor(`<base href="/site/wp-content/plugins/">${plugins}`);
  assert.match(observedValueOf(checks['wp-plugins']), /26 件の候補/);
  assert.match(observedValueOf(checks['wp-plugins']), /plugin-24（版未確認・確度 中・根拠: 資産参照）（先頭 24 件を表示）/);
  assert.doesNotMatch(observedValueOf(checks['wp-plugins']), /plugin-25|plugin-26/);
  assert.equal(cmsDetections(checks['wp-plugins']).length, 24);
  assert.match(observedValueOf(checks['external-scripts']), /0 件（0 オリジン）/);
});

test('reports missing and oversized HTML as unverified', () => {
  for (const html of [null, '', ' '.repeat(64), 'x'.repeat(524_289), 'あ'.repeat(174_763)]) {
    assert.ok(Object.values(checksFor(html)).every(check => check.status === 'unverified'));
  }
});

test('the same check ids come out whether or not HTML and headers are available', () => {
  // Production PAGE_SIGNAL_SPECS (web-signals.mjs) is the source of truth.
  // 'inline-script-secrets' was added by W4-53; the W4-57 error-response row
  // ('debug-error-disclosure', inspectErrorResponse) is conditional and is
  // appended by web-audit, so it intentionally stays out of this list.
  const ids = ['cms', 'wp-themes', 'wp-plugins', 'js-inventory', 'external-scripts', 'mixed-content',
    'inline-event-handlers', 'inline-scripts', 'target-blank-noopener', 'img-alt', 'img-size',
    'password-autocomplete', 'meta-description', 'meta-viewport', 'html-lang', 'document-charset',
    'inline-script-secrets', 'server-software', 'cve-correlation'];
  for (const [html, headers] of [[null, undefined], ['<p>x</p>', undefined], [null, { server: 'nginx' }], ['<p>x</p>', {}]]) {
    assert.deepEqual(inspectPublicHtml(html, { target, headers }).map(check => check.id), ids);
  }
});

test('inline script secret candidates are masked and candidate-only', () => {
  const canary = 'inlineCanarySecret99';
  const flagged = checksFor(`<script>const apiKey = "${canary}";</script>`)['inline-script-secrets'];
  assert.equal(flagged.status, 'review');
  assert.equal(flagged.candidateOnly, true);
  assert.equal(flagged.confirmedVulnerability, false);
  assert.equal(flagged.scoreable, false);
  const flaggedDetections = secretDetections(flagged);
  assert.equal(flaggedDetections.length, 1);
  assert.equal(must(flaggedDetections[0], 'secret detection').kind, 'secret-assignment');
  assert.equal(must(flaggedDetections[0], 'secret detection').scriptIndex, 1);
  assert.match(must(flaggedDetections[0], 'secret detection').maskedValue, /^\*+\[len=\d+\]$/);
  assert.doesNotMatch(JSON.stringify(flagged), new RegExp(canary));
  const clean = checksFor('<script>console.log("hello");</script>')['inline-script-secrets'];
  assert.equal(clean.status, 'observed');
  assert.deepEqual(clean.detections, []);
  assert.equal(must(clean.metrics, 'missing metrics')['candidates'], 0);
});

test('inline secret scan skips inert, src-bearing, and template scripts', () => {
  const canary = 'inlineCanarySecret99';
  for (const html of [
    `<script type="application/json">{"apiKey":"${canary}"}</script>`,
    `<script src="/app.js">const apiKey = "${canary}";</script>`,
    `<template><script>const apiKey = "${canary}";</script></template>`,
    '<p>no scripts</p>',
  ]) {
    const check = checksFor(html)['inline-script-secrets'];
    assert.equal(check.status, 'not-applicable', html);
    assert.deepEqual(check.detections, []);
    assert.doesNotMatch(JSON.stringify(check), new RegExp(canary));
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
  assert.match(observedValueOf(results), /jQuery 3\.7\.1/);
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
  const matches = (source: string) => checksFor(`<script type="module" src="${source}"></script>`)['js-inventory'];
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
  assert.match(evidenceOf(js), /固定 CDN 配布パスからの推定/);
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
    let conflicts: readonly { readonly url: string; readonly name: string }[] | undefined;
    const check = mustFind(inspectPublicHtml(`<script src="${String(url)}"></script>`, {
      target, onScriptReferences: (_urls, _hints, value) => { conflicts = value; },
    }), 'js-inventory');
    assert.equal(check.status, 'unverified', url);
    assert.deepEqual(check.components, [], url);
    assert.deepEqual(conflicts, [{ url, name }]);
  }
});

test('WordPress generator disagreement between markup and response headers leaves the version unresolved', () => {
  const audit = inspectPublicHtml('<meta name="generator" content="WordPress 6.7.2">', {
    target, headers: { 'x-generator': 'WordPress 6.8.1' },
  });
  const wordpress = must(cmsDetections(mustFind(audit, 'cms'))[0], 'wordpress detection');
  assert.equal(wordpress.version, null);
  assert.equal(wordpress.versionBasis, 'conflict');
  assert.deepEqual(wordpress.basis.map(({ code }) => code), ['generator', 'xGenerator']);
});

test('competing CMS declarations downgrade both platforms and keep a competing-cms record', () => {
  const cms = checksFor(`
    <meta name="generator" content="WordPress 6.8.1">
    <meta name="generator" content="Drupal 10.2.0">
    <script src="/wp-content/plugins/shared/app.js"></script>
    <script src="/sites/default/files/app.js"></script>
  `).cms;
  assert.equal(cms.status, 'unverified');
  const byProduct = Object.fromEntries(cmsDetections(cms).map(item => [item.product, item]));
  for (const product of ['wordpress', 'drupal']) {
    const detection = must(byProduct[product], product);
    assert.equal(detection.confidence, 'medium', product);
    assert.equal(detection.version, null, product);
    assert.equal(detection.versionBasis, 'conflict', product);
    assert.equal(detection.conflictReason, 'competing-cms', product);
  }
  assert.deepEqual(cms.conflicts, [{
    productIds: ['drupal', 'wordpress'], reason: 'competing-cms',
    detail: '複数のCMS製品を示す手がかりがあるため、該当製品は未確認です: Drupal、WordPress',
  }]);
  assert.match(observedValueOf(cms), /版未確認（複数のCMS候補のため未確認）/);
  assert.match(evidenceOf(cms), /矛盾（複数のCMS候補の競合）.+未確認として残します/);
  assert.doesNotMatch(JSON.stringify(cms), /6\.8\.1|10\.2\.0/);
});

test('spoofed double-header claims (meta WordPress, X-Generator Drupal) compete like synthetic HTML', () => {
  const cms = mustFind(inspectPublicHtml('<meta name="generator" content="WordPress 6.7.2">', {
    target, headers: { 'x-generator': 'Drupal 10.2.0' },
  }), 'cms');
  assert.equal(cms.status, 'unverified');
  assert.deepEqual(cmsDetections(cms).map(item => [item.product, item.confidence, item.version, item.versionBasis]),
    [['wordpress', 'medium', null, 'conflict'], ['drupal', 'medium', null, 'conflict']]);
  assert.deepEqual(must(cms.conflicts, 'missing conflicts').map(({ productIds, reason }) => ({ productIds, reason })),
    [{ productIds: ['drupal', 'wordpress'], reason: 'competing-cms' }]);
  assert.doesNotMatch(JSON.stringify(cms), /6\.7\.2|10\.2\.0/);
});

test('version conflicts drop confidence one level (double-header and declared-vs-asset)', () => {
  // Same CMS claimed twice with different versions via meta + X-Generator.
  const cms = mustFind(inspectPublicHtml('<meta name="generator" content="WordPress 6.7.2">', {
    target, headers: { 'x-generator': 'WordPress 6.8.1' },
  }), 'cms');
  const wordpress = must(cmsDetections(cms)[0], 'wordpress detection');
  assert.equal(wordpress.confidence, 'medium');
  assert.equal(wordpress.version, null);
  assert.equal(wordpress.versionBasis, 'conflict');
  assert.equal(cms.status, 'unverified');
  assert.deepEqual(cms.conflicts, [{
    productIds: ['wordpress'], reason: 'version-conflict',
    detail: 'WordPress の宣言版が複数あるため、版は未確認です。',
  }]);
  // Declared plugin version disagreeing with the asset ver also drops one level.
  const plugin = must(cmsDetections(checksFor(`
    <meta name="generator" content="Elementor 3.25.10">
    <script src="/wp-content/plugins/elementor/assets/js/frontend.min.js?ver=3.24.0"></script>
  `)['wp-plugins']).find(item => item.product === 'elementor'), 'elementor detection');
  assert.deepEqual([plugin.version, plugin.versionBasis, plugin.confidence], [null, 'conflict', 'medium']);
  // An unparsed single declaration keeps its confidence (detector parity).
  const unparsed = must(cmsDetections(checksFor('<meta name="generator" content="WordPress 6.x">').cms)[0], 'unparsed detection');
  assert.deepEqual([unparsed.version, unparsed.versionBasis, unparsed.confidence], [null, 'unparsed', 'high']);
});

test('single-CMS normal cases stay byte-identical in status, version and confidence', () => {
  const cms = checksFor(`
    <meta name="generator" content="WordPress 6.8.1">
    <script src="/wp-includes/js/jquery/jquery.min.js"></script>
  `).cms;
  assert.equal(cms.status, 'observed');
  assert.equal(cms.conflicts, undefined);
  assert.deepEqual(cmsDetections(cms).map(item => [item.product, item.version, item.versionBasis, item.confidence]),
    [['wordpress', '6.8.1', 'declared', 'high']]);
  assert.match(observedValueOf(cms), /WordPress（CMS・宣言された版 6\.8\.1・確度 高/);
  // A framework beside a CMS is not a competing platform.
  const mixed = checksFor(`
    <meta name="generator" content="WordPress 6.8.1">
    <div id="__next"></div><script src="/_next/static/chunks/main.js"></script>
  `).cms;
  assert.equal(mixed.status, 'observed');
  assert.equal(mixed.conflicts, undefined);
  const byProduct = Object.fromEntries(cmsDetections(mixed).map(item => [item.product, item]));
  assert.deepEqual([must(byProduct['wordpress'], 'wordpress').version, must(byProduct['wordpress'], 'wordpress').confidence], ['6.8.1', 'high']);
  assert.equal(must(byProduct['nextjs'], 'nextjs').confidence, 'high');
});

test('a single spoofable product header is not high, a generic path alone is a low hint, corroborated cases stay high', () => {
  const headerOnly = mustFind(inspectPublicHtml('<p>page</p>', {
    target, headers: { 'x-drupal-cache': 'HIT' },
  }), 'cms');
  assert.deepEqual(cmsDetections(headerOnly).map(item => [item.product, item.confidence, item.basis.map(({ code }) => code)]),
    [['drupal', 'medium', ['productHeader']]]);
  assert.notEqual(must(cmsDetections(headerOnly)[0], 'drupal detection').confidence, 'high');

  const genericOnly = checksFor('<img src="/sites/default/files/logo.png">').cms;
  assert.deepEqual(cmsDetections(genericOnly).map(item => [item.product, item.confidence, item.basis.map(({ code }) => code)]),
    [['drupal', 'low', ['genericPath']]]);
  const joomlaGeneric = checksFor('<script src="/media/system/js/core.min.js"></script>').cms;
  assert.deepEqual(cmsDetections(joomlaGeneric).map(item => [item.product, item.confidence]),
    [['joomla', 'low']]);

  const corroborated = checksFor(`
    <meta name="generator" content="Drupal 10">
    <img src="/sites/default/files/logo.png">
  `).cms;
  assert.deepEqual(cmsDetections(corroborated).map(item => [item.product, item.version, item.confidence]),
    [['drupal', '10', 'high']]);
  const headerCorroborated = mustFind(inspectPublicHtml('<img src="/sites/default/files/logo.png">', {
    target, headers: { 'x-drupal-cache': 'HIT' },
  }), 'cms');
  assert.deepEqual(cmsDetections(headerCorroborated).map(item => [item.product, item.confidence]),
    [['drupal', 'high']]);
});

test('the expanded profile separates framework and delivery evidence without duplicating products', () => {
  const checks = inspectPublicHtml('<meta name="generator" content="WordPress 6.7.2">', {
    target, separateInfrastructure: true,
    headers: { server: 'nginx/1.26.3', 'x-powered-by': 'Next.js 15.0.4', 'cf-ray': 'private-request-id' },
  });
  const detected = (id: string) => cmsDetections(mustFind(checks, id)).map(({ name, version }) => [name, version]);
  assert.deepEqual(detected('cms'), [['WordPress', '6.7.2']]);
  assert.deepEqual(detected('web-framework'), [['Next.js', '15.0.4']]);
  assert.deepEqual(detected('server-software'), [['nginx', '1.26.3']]);
  assert.deepEqual(detected('delivery-infrastructure'), [['Cloudflare', null]]);
  assert.doesNotMatch(JSON.stringify(checks), /private-request-id/);
  const missing = inspectPublicHtml(undefined, { target, separateInfrastructure: true });
  assert.equal(mustFind(missing, 'web-framework').status, 'unverified');
  assert.equal(mustFind(missing, 'delivery-infrastructure').status, 'unverified');
});

test('HTML character references are decoded for known schemes and an unresolved asset never earns a clean verdict', () => {
  const decoded = checksFor('<script src="http&colon;&sol;&sol;cdn.example/jquery-3.7.1.js"></script>');
  assert.equal(decoded['mixed-content'].status, 'review');
  assert.match(observedValueOf(decoded['external-scripts']), /1 件/);
  const unresolved = checksFor('<base href="https://site.example/&unknown;"><script src="relative.js"></script>');
  assert.equal(unresolved['mixed-content'].status, 'unverified');
  assert.equal(unresolved['external-scripts'].status, 'unverified');
  assert.match(observedValueOf(unresolved['mixed-content']), /未解析 1 件/);
});

test('non-executed script data blocks do not contribute a library or external reference', () => {
  const result = checksFor('<script type="application/json" src="http://cdn.example/jquery-3.7.1.js"></script>');
  assert.deepEqual(result['js-inventory'].components, []);
  assert.match(observedValueOf(result['external-scripts']), /0 件/);
  assert.match(observedValueOf(result['mixed-content']), /0 件/);
});

test('foreign self-closing style and entity-encoded stylesheet relations do not hide later HTTP references', () => {
  const result = checksFor('<svg><style /></svg><img src="http://cdn.example/a"><link rel="style&#x73;heet" href="http://cdn.example/b.css">');
  assert.equal(result['mixed-content'].status, 'review');
  assert.match(observedValueOf(result['mixed-content']), /2 件/);
});

test('script MIME and HTML namespace prevent incorrect asset attribution', () => {
  const result = checksFor(`
    <svg><base href="http://foreign.example/" /></svg>
    <script src="jquery-3.7.1.js"></script>
    <script type="text/java&#x73;cript" src="http://assets.example/custom.js"></script>
    <script type="application/x-javascript" src="http://assets.example/legacy.js"></script>
    <script type="module; variant=demo" src="http://assets.example/vue-2.7.1.js"></script>
  `);
  assert.match(observedValueOf(result['external-scripts']), /2 件（1 オリジン）/);
  assert.match(observedValueOf(result['mixed-content']), /2 件/);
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
  assert.match(observedValueOf(result['mixed-content']), /2 件/);
  assert.doesNotMatch(JSON.stringify(result), /a\.example|b\.example|iVBORw0KGgo|inert\.example/);
});

test('responsive URLs are deduplicated across src and srcset, while an invalid candidate keeps zero unverified', () => {
  const result = checksFor('<img src="http://asset.example/p.png?one" srcset="http://asset.example/p.png?two 2x, /img.png 1x">');
  assert.match(observedValueOf(result['mixed-content']), /1 件/);
  const malformed = checksFor('<img srcset="http://asset.example/p.png invalid(1,2), /img.png 1x">');
  assert.equal(malformed['mixed-content'].status, 'unverified');
  assert.match(observedValueOf(malformed['mixed-content']), /未解析 1 件/);
});

test('credentialed-only asset references are not reported as clean', () => {
  const result = checksFor('<script src="http://fixture:password@hidden.example/app.js"></script>');
  assert.equal(result['mixed-content'].status, 'unverified');
  assert.equal(result['external-scripts'].status, 'unverified');
  assert.doesNotMatch(JSON.stringify(result), /fixture:password|hidden\.example/);
});

test('overflowing the static asset observation limit withholds a clean judgment', () => {
  const html = '<img src="/image.png">'.repeat(2049);
  assert.equal(checksFor(html)['mixed-content'].status, 'unverified');
});

test('onStyleReferences receives resolved stylesheet hrefs honoring base and external origins', () => {
  let styles: string[] | undefined;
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
  let styles: string[] | 'unset' = 'unset';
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

// ---- 静的なページ属性の項目（B-class recall）の回帰テスト ----

test('inline handlers and inline scripts are standalone review checks; inert and template content is excluded', () => {
  const flagged = checksFor(`
    <button type="button" onclick="trackClick()">x</button>
    <div onload="boot()"></div>
    <script>document.write('<p>hidden-handler-like</p>');</script>
    <script type="module">import x from './x.js';</script>
    <script type="application/json">{"handler":"onload=1"}</script>
    <template><button onclick="ignored()"></button><script>ignored()</script></template>
    <script src="/external.js"></script>
  `);
  assert.equal(flagged['inline-event-handlers'].status, 'review');
  assert.deepEqual(flagged['inline-event-handlers'].metrics, { handlers: 2 });
  assert.equal(flagged['inline-event-handlers'].scoreable, false);
  assert.equal(flagged['inline-scripts'].status, 'review');
  assert.deepEqual(flagged['inline-scripts'].metrics, { inlineScripts: 2, inertScripts: 1 });
  assert.doesNotMatch(JSON.stringify(flagged['inline-scripts']), /trackClick|document\.write|hidden-handler/);

  const clean = checksFor('<button type="button" id="b">x</button><script src="/a.js"></script>');
  assert.equal(clean['inline-event-handlers'].status, 'observed');
  assert.equal(clean['inline-scripts'].status, 'observed');
});

test('inline handler and script counts match the web-dynamic static hints on the same HTML', () => {
  const html = `
    <button onclick="track('hidden-handler')">x</button>
    <script>fetch('/api/hidden-endpoint');</script>
    <script type="application/ld+json">{"@context":"https://schema.org"}</script>
    <script src="/app.js"></script>`;
  const signals = checksFor(html);
  const dynamic = Object.fromEntries(inspectResourceLoading(html, { target }).map(check => [check.id, check]));
  assert.equal(must(dynamic['dynamic-loads'], 'dynamic-loads')['status'], 'unverified');
  assert.match(dynamicObservedValue(must(dynamic['dynamic-loads'], 'dynamic-loads')), /インラインスクリプト 1 件、実行されない script 1 件、イベント属性 1 件/);
  assert.deepEqual(signals['inline-event-handlers'].metrics, { handlers: 1 });
  assert.deepEqual(signals['inline-scripts'].metrics, { inlineScripts: 1, inertScripts: 1 });
});

test('only known HTML event-handler attributes count; once/online, custom on* and framework attributes do not', () => {
  const negatives = '<div once="1" online="1" onfoo="x" x-on:click="go()" @click="go()" :src="url"></div>';
  const negSignals = checksFor(negatives);
  assert.equal(negSignals['inline-event-handlers'].status, 'observed');
  assert.deepEqual(negSignals['inline-event-handlers'].metrics, { handlers: 0 });
  const negDynamic = Object.fromEntries(inspectResourceLoading(negatives, { target }).map(check => [check.id, check]));
  assert.match(dynamicObservedValue(must(negDynamic['dynamic-loads'], 'dynamic-loads')), /イベント属性 0 件/);

  const positives = '<button onclick="go()">x</button><svg onload="boot()"></svg>'
    + '<div onbeforeinput="check()" oncontentvisibilityautofocus="show()"></div>';
  const posSignals = checksFor(positives);
  assert.equal(posSignals['inline-event-handlers'].status, 'review');
  assert.deepEqual(posSignals['inline-event-handlers'].metrics, { handlers: 4 });
  const posDynamic = Object.fromEntries(inspectResourceLoading(positives, { target }).map(check => [check.id, check]));
  assert.match(dynamicObservedValue(must(posDynamic['dynamic-loads'], 'dynamic-loads')), /イベント属性 4 件/);
});

test('target _blank without noopener or noreferrer is review; either token clears it', () => {
  const flagged = checksFor(`
    <a href="https://partner.example/" target="_blank">a</a>
    <a href="https://partner.example/" target="_BLANK" rel="nofollow">b</a>
    <a href="https://partner.example/" target="_blank" rel="noopener">ok</a>
    <a href="https://partner.example/" target="_blank" rel="noreferrer">ok</a>
    <a href="https://partner.example/" target="_self">self</a>
    <template><a href="https://partner.example/" target="_blank">hidden</a></template>
    <svg><a target="_blank"><text>x</text></a></svg>`);
  assert.equal(flagged['target-blank-noopener'].status, 'review');
  assert.deepEqual(flagged['target-blank-noopener'].metrics, { targetBlank: 4, missing: 2 });

  const clean = checksFor('<a href="/x" target="_blank" rel="noopener noreferrer">ok</a>');
  assert.equal(clean['target-blank-noopener'].status, 'observed');
  assert.equal(checksFor('<p>no links</p>')['target-blank-noopener'].status, 'not-applicable');
});

test('img alt and size checks separate missing from empty and require both dimensions', () => {
  const flagged = checksFor(`
    <img src="/a.png">
    <img src="/b.png" alt="">
    <img src="/c.png" alt="説明" width="10" height="20">
    <img src="/d.png" alt="説明" width="10">
    <template><img src="/hidden.png"></template>`);
  assert.equal(flagged['img-alt'].status, 'review');
  assert.deepEqual(flagged['img-alt'].metrics, { images: 4, missing: 1, empty: 1 });
  assert.equal(flagged['img-size'].status, 'review');
  assert.deepEqual(flagged['img-size'].metrics, { images: 4, missing: 3 });

  const emptyOnly = checksFor('<img src="/a.png" alt="" width="1" height="1">');
  assert.equal(emptyOnly['img-alt'].status, 'review');
  assert.deepEqual(emptyOnly['img-alt'].metrics, { images: 1, missing: 0, empty: 1 });

  const clean = checksFor('<img src="/a.png" alt="説明" width="1" height="1">');
  assert.equal(clean['img-alt'].status, 'observed');
  assert.equal(clean['img-size'].status, 'observed');
  assert.equal(checksFor('<p>no images</p>')['img-alt'].status, 'not-applicable');
  assert.equal(checksFor('<p>no images</p>')['img-size'].status, 'not-applicable');
});

test('password inputs without autocomplete are review; text inputs and absent fields are not', () => {
  const flagged = checksFor(`
    <input type="password" name="password" required>
    <input type="PASSWORD" name="again" autocomplete="">
    <input type="password" name="ok" autocomplete="current-password">
    <input type="text" name="other">
    <template><input type="password" name="hidden"></template>`);
  assert.equal(flagged['password-autocomplete'].status, 'review');
  assert.deepEqual(flagged['password-autocomplete'].metrics, { passwordInputs: 3, missing: 2 });

  assert.equal(checksFor('<input type="password" autocomplete="new-password">')['password-autocomplete'].status, 'observed');
  assert.equal(checksFor('<input type="text" name="q">')['password-autocomplete'].status, 'not-applicable');
});

test('meta description, viewport and lang declarations are missing only when absent', () => {
  const missing = checksFor('<html><head><title>t</title></head><body>x</body></html>');
  assert.equal(missing['meta-description'].status, 'missing');
  assert.equal(missing['meta-viewport'].status, 'missing');
  assert.equal(missing['html-lang'].status, 'missing');

  const present = checksFor(`<html lang="ja"><head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <meta name="description" content="説明">
    <title>t</title></head><body>x</body></html>`);
  assert.equal(present['meta-description'].status, 'observed');
  assert.equal(present['meta-viewport'].status, 'observed');
  assert.equal(present['html-lang'].status, 'observed');
  assert.equal(checksFor('<html lang=""><head></head></html>')['html-lang'].status, 'missing');
});

test('charset is missing only when neither an early meta nor the Content-Type header declares it', () => {
  const byIdWithHeaders = (html: string | null, headers: unknown): Record<string, PublicCheck> =>
    Object.fromEntries(inspectPublicHtml(html, { target, headers }).map(check => [check.id, check]));
  // meta charset（先頭）あり
  assert.equal(checksFor('<meta charset="utf-8"><p>x</p>')['document-charset'].status, 'observed');
  // http-equiv 形式あり
  assert.equal(checksFor('<meta http-equiv="Content-Type" content="text/html; charset=utf-8"><p>x</p>')['document-charset'].status, 'observed');
  // ヘッダーのみ（GT の meta 条件とは異なる意図的な相違）
  const headerOnly = byIdWithHeaders('<p>x</p>', { 'content-type': 'text/html; charset=utf-8' });
  assert.equal(must(headerOnly['document-charset'], 'document-charset').status, 'observed');
  assert.match(observedValueOf(must(headerOnly['document-charset'], 'document-charset')), /Content-Type/);
  // どちらもなし
  assert.equal(checksFor('<p>x</p>')['document-charset'].status, 'missing');
  assert.equal(must(byIdWithHeaders('<p>x</p>', { 'content-type': 'text/html' })['document-charset'], 'document-charset').status, 'missing');
  // 1024 バイトを超えた meta charset は prescan の対象外として数えない
  const late = `<!--${'x'.repeat(1100)}--><meta charset="utf-8"><p>x</p>`;
  assert.equal(checksFor(late)['document-charset'].status, 'missing');
});

test('charset prescan window is 1024 bytes, not UTF-16 code units', () => {
  // 'あ' は UTF-8 で 3 バイト。コメントの後ろの meta は文字数では 1024 未満でも
  // バイト位置が 1024 以上なら prescan の対象外になる。
  const early = `<!--${'あ'.repeat(300)}--><meta charset="utf-8"><p>x</p>`;
  // meta の開始バイト位置は 4 + 900 + 3 = 907 < 1024
  assert.equal(checksFor(early)['document-charset'].status, 'observed');
  const late = `<!--${'あ'.repeat(400)}--><meta charset="utf-8"><p>x</p>`;
  // meta の開始バイト位置は 4 + 1200 + 3 = 1207 >= 1024（文字数 407 では対象内に見える）
  assert.equal(checksFor(late)['document-charset'].status, 'missing');
});

test('a leading BOM alone satisfies document-charset; a non-leading U+FEFF does not', () => {
  // W4-50 residual: WHATWG encoding determination treats a leading BOM as the
  // authoritative charset declaration, ahead of transport header and prescan.
  const bomOnly = checksFor('\uFEFF<html><head><title>t</title></head><body>x</body></html>')['document-charset'];
  assert.equal(bomOnly.status, 'observed');
  assert.match(observedValueOf(bomOnly), /BOM/);
  assert.equal(checksFor('<!--c-->\uFEFF<p>x</p>')['document-charset'].status, 'missing');
  assert.equal(checksFor('<p>x</p>')['document-charset'].status, 'missing');
});

test('a healthy-style page keeps every new static check observed or not-applicable', () => {
  const healthy = `<!doctype html>
    <html lang="ja"><head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <meta name="description" content="説明">
    <title>t</title></head><body>
    <img src="/logo.svg" alt="ロゴ" width="120" height="120">
    <a href="https://partner.example/" target="_blank" rel="noopener noreferrer">partner</a>
    <form action="https://example.com/login" method="post">
      <input type="password" name="password" autocomplete="current-password" required>
    </form>
    <script src="/app.js"></script>
    </body></html>`;
  const checks = checksFor(healthy);
  for (const id of ['inline-event-handlers', 'inline-scripts', 'target-blank-noopener', 'img-alt',
    'img-size', 'password-autocomplete', 'meta-description', 'meta-viewport', 'html-lang', 'document-charset']) {
    const check = must(checks[id], id);
    const { status } = check;
    assert.ok(status !== undefined && ['observed', 'not-applicable'].includes(status), `${id}: ${String(status)}`);
    assert.equal(check.scoreable, false, id);
  }
});

const JS_STACK_BODY = 'Error: SECRET_MESSAGE_BOOM\n'
  + '    at foo (/srv/SECRET_FIXTURE/app.js:12:3)\n'
  + '    at bar (/srv/SECRET_FIXTURE/app.js:20:5)\n'
  + '    at main (/srv/SECRET_FIXTURE/server.js:1:1)';

test('error response with a JS stack yields one candidate-only disclosure row without body text', () => {
  const rows = inspectErrorResponse({ status: 500, headers: {}, body: JS_STACK_BODY });
  assert.equal(rows.length, 1);
  const row = must(rows[0], 'missing error row');
  assert.equal(row.id, 'debug-error-disclosure');
  assert.equal(row.status, 'review');
  assert.equal(row.severity, 'high');
  assert.equal(row.confidence, 'candidate');
  assert.equal(row.candidateOnly, true);
  assert.equal(row.confirmedVulnerability, false);
  assert.equal(row.scoreable, false);
  assert.match(observedValueOf(row), /HTTP 500/);
  assert.match(observedValueOf(row), /js-stack/);
  assert.doesNotMatch(JSON.stringify(rows), /SECRET_FIXTURE|SECRET_MESSAGE_BOOM|app\.js/);
});

test('error response with a Python traceback yields a python-traceback row without body text', () => {
  const body = 'Traceback (most recent call last):\n'
    + '  File "/srv/SECRET_FIXTURE/views.py", line 42, in get_user\n'
    + '    user = load()\nValueError: SECRET_MESSAGE';
  const rows = inspectErrorResponse({ status: 500, headers: {}, body });
  assert.equal(rows.length, 1);
  assert.match(observedValueOf(must(rows[0], 'missing error row')), /python-traceback/);
  assert.doesNotMatch(JSON.stringify(rows), /SECRET_FIXTURE|SECRET_MESSAGE|views\.py/);
});

test('plain 500 and plain 404 error bodies yield no disclosure row', () => {
  assert.deepEqual(inspectErrorResponse({ status: 500, headers: {}, body: 'Internal Server Error' }), []);
  assert.deepEqual(inspectErrorResponse({ status: 404, headers: {}, body: 'Not Found' }), []);
});

test('Django technical 404 debug banner yields a disclosure row on 4xx', () => {
  const body = '<title>Page not found at /</title>\n'
    + "You're seeing this error because you have DEBUG = True in your Django settings file.\n"
    + 'Django Version: 4.2.7\nPython Version: 3.12.1';
  const rows = inspectErrorResponse({ status: 404, headers: {}, body });
  assert.equal(rows.length, 1);
  assert.equal(must(rows[0], 'missing error row').severity, 'high');
  assert.match(observedValueOf(must(rows[0], 'missing error row')), /debug-banner/);
});

test('error response detection gates on status and never fires on headers alone', () => {
  assert.deepEqual(inspectErrorResponse({ status: 200, headers: {}, body: JS_STACK_BODY }), []);
  assert.deepEqual(inspectErrorResponse({ status: 500, headers: { server: 'nginx/1.24.0' }, body: null }), []);
  assert.deepEqual(inspectErrorResponse({ status: 302, headers: {}, body: JS_STACK_BODY }), []);
  assert.deepEqual(inspectErrorResponse(), []);
});

test('benign prose mentioning errors and stacks yields no row', () => {
  const body = 'A friendly guide to error handling. Stack your cards neatly, then debug the flow: '
    + 'at noon we review traceback basics, step by step. A stack of cards is not a stack trace.';
  assert.deepEqual(inspectErrorResponse({ status: 500, headers: {}, body }), []);
});

test('weak framework footer yields an info row on 5xx and nothing on 4xx', () => {
  const body = 'Whitelabel Error Page\n'
    + 'This application has no explicit mapping for /error, so you are seeing this as a fallback.\n'
    + 'There was an unexpected error (type=None, status=500).';
  const rows = inspectErrorResponse({ status: 500, headers: {}, body });
  assert.equal(rows.length, 1);
  assert.equal(must(rows[0], 'missing error row').severity, 'info');
  assert.equal(must(rows[0], 'missing error row').scoreable, false);
  assert.match(observedValueOf(must(rows[0], 'missing error row')), /framework-footer/);
  assert.deepEqual(inspectErrorResponse({ status: 404, headers: {}, body }), []);
});

test('versioned product headers only annotate the row as a boolean observation', () => {
  const rows = inspectErrorResponse({ status: 500, headers: { server: 'nginx/1.24.0' }, body: JS_STACK_BODY });
  assert.equal(rows.length, 1);
  assert.match(observedValueOf(must(rows[0], 'missing error row')), /版表記のある製品ヘッダーあり/);
  assert.doesNotMatch(observedValueOf(must(rows[0], 'missing error row')), /1\.24\.0|nginx/);
});

test('a single JS frame does not fire js-stack (paren and bare patterns count one frame once)', () => {
  assert.deepEqual(inspectErrorResponse({ status: 500, headers: {}, body: 'Error: boom\n    at foo(/srv/app.js:12:3)' }), []);
  assert.deepEqual(inspectErrorResponse({ status: 500, headers: {}, body: 'Error: boom\n    at /srv/app.js:12:3' }), []);
});

test('two distinct JS frames across pattern forms still fire js-stack', () => {
  const body = 'Error: boom\n    at foo(/srv/SECRET_FIXTURE/a.js:1:1)\n    at /srv/SECRET_FIXTURE/b.js:2:2';
  const rows = inspectErrorResponse({ status: 500, headers: {}, body });
  assert.equal(rows.length, 1);
  assert.match(observedValueOf(must(rows[0], 'missing error row')), /js-stack/);
  assert.doesNotMatch(JSON.stringify(rows), /SECRET_FIXTURE|a\.js|b\.js/);
});

test('bare debug-banner tokens in prose or docs yield no disclosure row', () => {
  const bodies = [
    '<h1>Whoops!</h1><p>Something went wrong. Read our guide to error handling and recovery.</p>',
    '<p>When the Werkzeug debugger is enabled it shows a Debugger PIN prompt. See the Flask debugger documentation for details.</p>',
    '<code>import werkzeug.debugger</code><p>Module reference for the Flask debugger internals.</p>',
    '<pre>Rails.application.routes.draw do |map|\n  map.root to: "home#index"\nend</pre><p>How routing works in Rails.</p>',
    '<p>The Symfony\\Exception namespace contains the exception types. A Symfony\\Exception\\RuntimeException is thrown when a route is missing.</p>',
    '<p>Twig\\Error\\RuntimeError is thrown for template syntax problems. See the Twig error documentation.</p>',
  ];
  for (const body of bodies) {
    assert.deepEqual(inspectErrorResponse({ status: 500, headers: {}, body }), [], body.slice(0, 40));
  }
});

test('real debug pages with chrome still fire debug-banner', () => {
  const bodies = [
    '<title>Werkzeug Debugger</title>\nTraceback (most recent call last):\n  File "/srv/SECRET_FIXTURE/views.py", line 42, in index\nValueError: SECRET_MESSAGE\n<form>Debugger PIN: <input name="pin"></form>',
    '<title>Whoops!</title>\nInvalidArgumentException: SECRET_MESSAGE in /srv/SECRET_FIXTURE/app.php:12\nStack trace:\n#0 /srv/SECRET_FIXTURE/vendor/laravel/framework/src/Illuminate/Foundation/Application.php(123): handle()',
    '<title>NotFoundHttpException</title>\nSymfony\\Component\\HttpKernel\\Exception\\NotFoundHttpException: No route found\nin /srv/SECRET_FIXTURE/src/Controller.php line 42\nStack trace:\n#0 /srv/SECRET_FIXTURE/vendor/symfony/http-kernel/Kernel.php(99): handle()',
    'NameError in HomeController#index\nundefined local variable SECRET_MESSAGE\n/srv/SECRET_FIXTURE/app/controllers/home_controller.rb:12:in `index\'\nApplication Trace | Framework Trace\nRails.application.routes',
  ];
  for (const body of bodies) {
    const rows = inspectErrorResponse({ status: 500, headers: {}, body });
    assert.equal(rows.length, 1, body.slice(0, 40));
    assert.equal(must(rows[0], 'missing error row').severity, 'high');
    assert.match(observedValueOf(must(rows[0], 'missing error row')), /debug-banner/);
    assert.doesNotMatch(JSON.stringify(rows), /SECRET_FIXTURE|SECRET_MESSAGE/);
  }
});

test('W5-13 FP: a banner token beside one weak chrome signal yields no row', () => {
  const cases = [
    [500, '<p>When enabled, the Debugger PIN is shown in the console as a 9 digit code. The Werkzeug debugger requires it to unlock.</p>'],
    [404, '<p>When enabled, the Debugger PIN is shown in the console as a 9 digit code. The Werkzeug debugger requires it.</p>'],
    [500, '<p>Rails.application.routes is loaded before a RuntimeError: is raised during boot. See the routing guide.</p>'],
    [500, '<p>Symfony\\Exception\\RuntimeException: this exception is thrown when a route is missing. See the Symfony exception docs.</p>'],
    [500, '<p>Twig\\Error\\RuntimeError: thrown for template syntax problems. See the Twig error documentation.</p>'],
    [500, '<code>from werkzeug.debugger import DebuggedApplication</code><p>Example: ValueError: invalid literal. The Flask debugger catches it.</p>'],
    [500, '<h1>Whoops!</h1><p>Tip: check app.php:12 in your handler config. A guide to error handling.</p>'],
    [500, '<h1>Whoops!</h1><p>What is a Stack trace: ? A guide to reading stack traces and frames.</p>'],
    [500, '<p>Symfony\\Component\\Debug\\Exception\\FatalThrowableError docs. Frames look like foo.php line 42 in a trace.</p>'],
    [500, "<p>ASP.NET shows 'An unhandled exception occurred during the execution of the current web request' when customErrors is off. Configure it in web.config.</p>"],
    [500, '<p>In development you might set DEBUG = True in Django settings. Django Version: is shown by django-admin. Python Version: likewise.</p>'],
    [500, 'NameError in HomeController#index\nundefined local variable\n/srv/app/controllers/home_controller.rb:12:in `index\'\nRails.application.routes'],
  ];
  for (const [status, body] of cases) {
    assert.ok(typeof body === 'string');
    assert.deepEqual(inspectErrorResponse({ status, headers: {}, body }), [], body.slice(0, 40));
  }
});

test('W5-13 FN: spaces in a paren-frame path still count as a distinct JS frame', () => {
  const body = 'Error: boom SECRET_MESSAGE\n    at foo (/my dir/SECRET_FIXTURE/app.js:12:3)\n    at /srv/SECRET_FIXTURE/b.js:2:2';
  const rows = inspectErrorResponse({ status: 500, headers: {}, body });
  assert.equal(rows.length, 1);
  assert.match(observedValueOf(must(rows[0], 'missing error row')), /js-stack/);
  assert.doesNotMatch(JSON.stringify(rows), /SECRET_FIXTURE|SECRET_MESSAGE|my dir/);
});

test('W5-13 FN: frame patterns also run on a literal-newline-unescaped copy (JSON stack bodies)', () => {
  const body = '{"error":"boom SECRET_MESSAGE","stack":"Error: boom\\n    at foo (/srv/SECRET_FIXTURE/app.js:12:3)\\n    at bar (/srv/SECRET_FIXTURE/app.js:20:5)"}';
  const rows = inspectErrorResponse({ status: 500, headers: {}, body });
  assert.equal(rows.length, 1);
  assert.match(observedValueOf(must(rows[0], 'missing error row')), /js-stack/);
  assert.doesNotMatch(JSON.stringify(rows), /SECRET_FIXTURE|SECRET_MESSAGE/);
  const single = '{"stack":"Error: boom\\n    at foo (/srv/app.js:12:3)"}';
  assert.deepEqual(inspectErrorResponse({ status: 500, headers: {}, body: single }), []);
});

test('W5-13 real-page controls still fire debug-banner (PIN lock, 404s, Django 500, Rails, ASP.NET)', () => {
  const cases = [
    [500, '<title>Werkzeug Debugger</title><h1>Werkzeug Debugger</h1><p>The debugger is protected by a PIN. Enter the PIN to activate the debugger.</p><form method="post"><input type="text" name="pin"></form>'],
    [404, '<title>Werkzeug Debugger</title>\nTraceback (most recent call last):\n  File "/srv/views.py", line 9, in dispatch\nwerkzeug.exceptions.NotFound: 404 Not Found'],
    [500, '<title>ValueError at /boom</title>\nYou\'re seeing this error because you have DEBUG = True in your Django settings file.\nTraceback (most recent call last):\n  File "/srv/views.py", line 42, in boom\nValueError: boom\nDjango Version: 4.2.7\nPython Version: 3.12.1'],
    [404, 'Routing Error\nActionController::RoutingError: No route matches [GET] "/missing"\nApplication Trace\nRails.application.routes'],
    [500, '<title>Value cannot be null.</title>\nAn unhandled exception occurred during the execution of the current web request. Please check the stack trace for more information about the error. [ArgumentNullException]: Value cannot be null.'],
    [500, 'An unhandled exception occurred during the execution of the current web request.\nVersion Information: Microsoft .NET Framework Version:4.0.30319; ASP.NET Version:4.8.4110.0'],
  ];
  for (const [status, body] of cases) {
    assert.ok(typeof body === 'string');
    const rows = inspectErrorResponse({ status, headers: {}, body });
    assert.equal(rows.length, 1, body.slice(0, 40));
    assert.equal(must(rows[0], 'missing error row').severity, 'high');
    assert.match(observedValueOf(must(rows[0], 'missing error row')), /debug-banner/);
  }
});
