import assert from 'node:assert/strict';
import { test } from 'node:test';
import { inspectPublicHtml } from '../src/web-signals.mjs';

type PublicCheck = ReturnType<typeof inspectPublicHtml>[number];
type AnyDetection = NonNullable<PublicCheck['detections']>[number];
type CmsDetection = Extract<AnyDetection, { readonly product: string }>;
type CheckMap = {
  cms: PublicCheck;
  'wp-themes': PublicCheck;
  'wp-plugins': PublicCheck;
  'js-inventory': PublicCheck;
} & Readonly<Record<string, PublicCheck>>;

const CHECK_IDS: readonly string[] = ['cms', 'wp-themes', 'wp-plugins', 'js-inventory'];

function must<T>(value: T | undefined, message: string): T {
  if (value === undefined) throw new Error(message);
  return value;
}

function isCmsDetection(value: AnyDetection): value is CmsDetection {
  return 'product' in value;
}

function isCheckMap(value: Record<string, PublicCheck>): value is CheckMap {
  return CHECK_IDS.every(id => value[id] !== undefined);
}

function cmsDetections(check: PublicCheck): CmsDetection[] {
  return must(check.detections, `missing detections: ${check.id}`).filter(isCmsDetection);
}

function observedValueOf(check: PublicCheck): string {
  return must(check.observedValue, `missing observedValue: ${check.id}`);
}

function evidenceOf(check: PublicCheck): string {
  return must(check.evidence, `missing evidence: ${check.id}`);
}

function criterionOf(check: PublicCheck): string {
  return must(check.criterion, `missing criterion: ${check.id}`);
}

function checkOf(checks: CheckMap, id: string): PublicCheck {
  return must(checks[id], `missing check: ${id}`);
}

const target: string = 'https://site.example/';
const checksFor = (html: string | null, headers?: unknown): CheckMap => {
  const checks = Object.fromEntries(inspectPublicHtml(html, { target, headers }).map(check => [check.id, check]));
  if (!isCheckMap(checks)) throw new Error('missing expected checks');
  return checks;
};
const wordpress = (checks: CheckMap): CmsDetection =>
  must(cmsDetections(checks.cms).find(item => item.product === 'wordpress'), 'wordpress detection');
const codes = (item: CmsDetection): string[] => item.basis.map(({ code }) => code);
const byProduct = (check: PublicCheck): Record<string, CmsDetection> =>
  Object.fromEntries(cmsDetections(check).map(item => [item.product, item]));

test('the WordPress version comes only from an exact generator; core asset ver values never set it', () => {
  const checks: CheckMap = checksFor(`
    <meta name="generator" content="WordPress 6.8.1">
    <link rel="https://api.w.org/" href="https://site.example/wp-json/">
    <link rel="EditURI" type="application/rsd+xml" href="https://site.example/xmlrpc.php?rsd">
    <link rel="stylesheet" href="/wp-includes/css/dist/block-library/style.min.css?ver=6.7.0">
  `);
  const core: CmsDetection = wordpress(checks);
  assert.equal(core.version, '6.8.1');
  assert.equal(core.versionBasis, 'declared');
  assert.equal(core.confidence, 'high');
  assert.deepEqual(codes(core), ['generator', 'wpIncludes', 'restLink', 'rsdLink']);
  assert.match(observedValueOf(checks.cms), /^WordPress（CMS・宣言された版 6\.8\.1・確度 高・根拠: generator メタタグの宣言、/);
  assert.equal(checks.cms.evidenceLevel, 'inferred');
  assert.doesNotMatch(JSON.stringify(checks.cms), /6\.7\.0/);
});

test('hidden generators leave the core version unconfirmed and path evidence alone is medium', () => {
  const pathsOnly: CmsDetection = wordpress(checksFor(`
    <link rel="stylesheet" href="/wp-includes/css/dist/block-library/style.min.css?ver=6.8.1">
    <img src="/wp-content/uploads/2026/12/photo.jpg">
  `));
  assert.deepEqual([pathsOnly.version, pathsOnly.versionBasis, pathsOnly.confidence], [null, 'none', 'medium']);
  // Independent markup evidence raises one level.
  const withLink: CmsDetection = wordpress(checksFor(`
    <img src="/wp-content/uploads/photo.jpg"><link rel="https://api.w.org/" href="/wp-json/">
  `));
  assert.equal(withLink.confidence, 'high');
  // A bare generator declares the product but no version.
  const bare: CmsDetection = wordpress(checksFor('<meta name="generator" content="WordPress">'));
  assert.deepEqual([bare.version, bare.versionBasis, bare.confidence], [null, 'none', 'high']);
});

test('discovery links count only for the same origin and the expected endpoints', () => {
  const crossOrigin: CheckMap = checksFor(`
    <link rel="https://api.w.org/" href="https://other.example/wp-json/">
    <link rel="EditURI" href="https://other.example/xmlrpc.php?rsd">
    <link rel="EditURI" href="/xmlrpc.php">
    <link rel="pingback" href="https://other.example/xmlrpc.php">
    <svg><link rel="https://api.w.org/" href="/wp-json/"></svg>
  `);
  assert.equal(crossOrigin.cms.status, 'unverified');
  assert.deepEqual(crossOrigin.cms.detections, []);
  const pingbackOnly: CmsDetection = wordpress(checksFor('<link rel="pingback" href="https://site.example/xmlrpc.php">'));
  assert.deepEqual([codes(pingbackOnly), pingbackOnly.confidence], [['pingbackLink'], 'low']);
});

test('WordPress response headers contribute only when they point at the same origin', () => {
  const headers: Record<string, string> = {
    link: '<https://site.example/wp-json/>; rel="https://api.w.org/", <https://site.example/?p=1>; rel=shortlink',
    'x-pingback': 'https://site.example/xmlrpc.php',
  };
  const core: CmsDetection = wordpress(checksFor('<p>plain</p>', headers));
  assert.deepEqual(codes(core), ['restHeader', 'pingbackHeader']);
  assert.equal(core.confidence, 'medium');
  const foreign: CheckMap = checksFor('<p>plain</p>', {
    link: '<https://other.example/wp-json/>; rel="https://api.w.org/"', 'x-pingback': 'https://other.example/xmlrpc.php',
  });
  assert.equal(foreign.cms.status, 'unverified');
  // Without HTML, header evidence is still reported but component checks stay unverified.
  const headerOnly: CheckMap = checksFor(null, headers);
  assert.equal(headerOnly.cms.status, 'observed');
  assert.match(evidenceOf(headerOnly.cms), /HTML 本文は確認できていません/);
  assert.equal(headerOnly['wp-plugins'].status, 'unverified');
});

test('theme slugs list parent and child without choosing the active theme, and guard their versions', () => {
  const checks: CheckMap = checksFor(`
    <meta name="generator" content="WordPress 6.8.1">
    <link rel="stylesheet" href="/wp-content/themes/parent-theme/style.css?ver=2.4">
    <link rel="stylesheet" href="/wp-content/themes/parent-theme-child/style.css?ver=6.8.1">
    <script src="/wp-content/themes/stamped/app.js?ver=1712345678"></script>
    <img src="/wp-content/themes/image-only/logo.png?ver=9.9.9">
    <link rel="stylesheet" href="https://cdn.example/wp-content/themes/remote-theme/style.css?ver=1.0">
    <link rel="stylesheet" href="/wp-content/themes/Upper/style.css">
  `);
  const themes: Record<string, CmsDetection> = byProduct(checks['wp-themes']);
  assert.deepEqual(Object.keys(themes), ['image-only', 'parent-theme', 'parent-theme-child', 'stamped']);
  assert.deepEqual([must(themes['parent-theme'], 'parent-theme').version, must(themes['parent-theme'], 'parent-theme').versionBasis], ['2.4', 'asset']);
  assert.deepEqual([must(themes['parent-theme-child'], 'parent-theme-child').version, must(themes['parent-theme-child'], 'parent-theme-child').versionBasis], [null, 'core-default']);
  assert.equal(must(themes['stamped'], 'stamped').versionBasis, 'unparsed');
  assert.deepEqual([must(themes['image-only'], 'image-only').version, must(themes['image-only'], 'image-only').confidence], [null, 'low']);
  assert.equal(must(themes['parent-theme'], 'parent-theme').kind, 'wordpress-theme');
  assert.match(observedValueOf(checks['wp-themes']), /^4 件の候補。image-only（版未確認・確度 低・根拠: 画像等の参照）/);
  assert.match(criterionOf(checks['wp-themes']), /有効なテーマは判定しません/);
  assert.doesNotMatch(JSON.stringify(checks['wp-themes']), /remote-theme|Upper|9\.9\.9|1712345678|cdn\.example/);
});

test('plugin generator declarations name the plugin and supply a stronger version than ver', () => {
  const checks: CheckMap = checksFor(`
    <meta name="generator" content="Elementor 3.25.10; features: additional_custom_breakpoints; settings: css_print_method-external">
    <meta name="generator" content="WooCommerce 9.4.2">
    <meta name="generator" content="Site Kit by Google 1.141.0">
    <meta name="generator" content="WPML ver:4.6.15 stt:1,28;">
    <meta name="generator" content="Powered by Slider Revolution 6.7.23 - responsive, Mobile-Friendly Slider Plugin for WordPress with comfortable drag and drop interface.">
    <meta name="generator" content="Powered by WPBakery Page Builder - drag and drop page builder for WordPress.">
    <meta name="generator" content="All in One SEO (AIOSEO) 4.7.7.1">
    <meta name="generator" content="All in One SEO Pro (AIOSEO) 4.7.7">
    <link rel="stylesheet" href="/wp-content/plugins/elementor/assets/css/frontend.min.css?ver=3.25.10">
  `);
  const plugins: Record<string, CmsDetection> = byProduct(checks['wp-plugins']);
  const summary: Record<string, readonly (string | null)[]> = Object.fromEntries(Object.entries(plugins).map(([slug, item]) =>
    [slug, [item.name, item.version, item.versionBasis, item.confidence]]));
  assert.deepEqual(summary, {
    'all-in-one-seo-pack': ['All in One SEO', '4.7.7.1', 'declared', 'high'],
    'all-in-one-seo-pack-pro': ['All in One SEO Pro', '4.7.7', 'declared', 'high'],
    elementor: ['Elementor', '3.25.10', 'declared-and-asset', 'high'],
    'google-site-kit': ['Site Kit by Google', '1.141.0', 'declared', 'high'],
    js_composer: ['WPBakery Page Builder', null, 'none', 'high'],
    revslider: ['Slider Revolution', '6.7.23', 'declared', 'high'],
    'sitepress-multilingual-cms': ['WPML', '4.6.15', 'declared', 'high'],
    woocommerce: ['WooCommerce', '9.4.2', 'declared', 'high'],
  });
  assert.match(observedValueOf(checks['wp-plugins']),
    /elementor［Elementor］（宣言された版 3\.25\.10（資産の ver と一致）・確度 高・根拠: generator／資産参照）/);
  // Plugin generators are not WordPress core declarations; only the plugin asset path counts for the core.
  assert.deepEqual([codes(wordpress(checks)), wordpress(checks).confidence], [['wpContent'], 'medium']);
  assert.doesNotMatch(JSON.stringify(checks), /features|settings|stt:|responsive|drag and drop/);
  const declarationsOnly: CheckMap = checksFor('<meta name="generator" content="WooCommerce 9.4.2">');
  assert.equal(declarationsOnly.cms.status, 'unverified');
  assert.equal(declarationsOnly['wp-plugins'].status, 'observed');
});

test('a declared plugin version that disagrees with ver, or cannot be read, is left unconfirmed', () => {
  const plugins: Record<string, CmsDetection> = byProduct(checksFor(`
    <meta name="generator" content="WordPress 6.8.1">
    <meta name="generator" content="Elementor 3.25.10">
    <script src="/wp-content/plugins/elementor/assets/js/frontend.min.js?ver=3.24.0"></script>
    <meta name="generator" content="WooCommerce 9.4.2-beta.1">
    <script src="/wp-content/plugins/woocommerce/assets/js/frontend.js?ver=9.4.2"></script>
    <meta name="generator" content="Site Kit by Google">
    <script src="/wp-content/plugins/google-site-kit/dist/app.js?ver=6.8.1"></script>
  `)['wp-plugins']);
  assert.deepEqual([must(plugins['elementor'], 'elementor').version, must(plugins['elementor'], 'elementor').versionBasis], [null, 'conflict']);
  assert.deepEqual([must(plugins['woocommerce'], 'woocommerce').version, must(plugins['woocommerce'], 'woocommerce').versionBasis], [null, 'unparsed']);
  // ver equal to the WordPress release is the core default and never a plugin version.
  assert.deepEqual([must(plugins['google-site-kit'], 'google-site-kit').version, must(plugins['google-site-kit'], 'google-site-kit').versionBasis], [null, 'core-default']);
});

test('core wp-includes ver values suppress plugin and theme versions only outside bundled library paths', () => {
  const checks: CheckMap = checksFor(`
    <link rel="stylesheet" href="/wp-includes/css/dashicons.min.css?ver=6.7.1">
    <script src="/wp-includes/js/jquery/jquery.min.js?ver=3.7.1"></script>
    <script src="/wp-includes/js/dist/vendor/react.min.js?ver=18.3.1"></script>
    <script src="/wp-content/plugins/default-ver/app.js?ver=6.7.1"></script>
    <script src="/wp-content/plugins/same-as-jquery/app.js?ver=3.7.1"></script>
    <script src="/wp-content/plugins/same-as-react/app.js?ver=18.3.1"></script>
    <link rel="stylesheet" href="/wp-content/themes/plain/style.css?ver=6.7.1">
  `);
  const plugins: Record<string, CmsDetection> = byProduct(checks['wp-plugins']);
  assert.equal(must(plugins['default-ver'], 'default-ver').versionBasis, 'core-default');
  assert.equal(must(plugins['same-as-jquery'], 'same-as-jquery').version, '3.7.1');
  assert.equal(must(plugins['same-as-react'], 'same-as-react').version, '18.3.1');
  assert.equal(must(byProduct(checks['wp-themes'])['plain'], 'plain').versionBasis, 'core-default');
  // The stock jQuery guard still compares only with generator-declared WordPress releases.
  assert.deepEqual(checks['js-inventory'].components, [{ name: 'jQuery', version: '3.7.1' }]);
  assert.equal(wordpress(checks).version, null);
});

test('plugin asset versions accept up to four numeric parts and reject other shapes', () => {
  const plugins: Record<string, CmsDetection> = byProduct(checksFor(`
    <script src="/wp-content/plugins/four-part/app.js?ver=4.5.3.1"></script>
    <script src="/wp-content/plugins/five-part/app.js?ver=1.2.3.4.5"></script>
    <script src="/wp-content/plugins/wide-part/app.js?ver=1.2345.0"></script>
    <script src="/wp-content/plugins/single/app.js?ver=7"></script>
  `)['wp-plugins']);
  assert.equal(must(plugins['four-part'], 'four-part').version, '4.5.3.1');
  for (const slug of ['five-part', 'wide-part', 'single']) assert.equal(must(plugins[slug], slug).versionBasis, 'unparsed');
});

test('schema script classes identify Yoast SEO and Rank Math without reading script text', () => {
  const checks: CheckMap = checksFor(`
    <script type="application/ld+json" class="yoast-schema-graph">{"x":"<meta name=generator content='WooCommerce 9.9.9'>"}</script>
    <script type="application/ld+json" class="rank-math-schema-pro">{}</script>
  `);
  const plugins: Record<string, CmsDetection> = byProduct(checks['wp-plugins']);
  assert.deepEqual(Object.keys(plugins), ['seo-by-rank-math', 'wordpress-seo']);
  assert.deepEqual([must(plugins['wordpress-seo'], 'wordpress-seo').name, must(plugins['wordpress-seo'], 'wordpress-seo').confidence, codes(must(plugins['wordpress-seo'], 'wordpress-seo'))],
    ['Yoast SEO', 'medium', ['schemaClass']]);
  assert.doesNotMatch(JSON.stringify(checks), /9\.9\.9|woocommerce/i);
});

test('declarations inside templates, comments and script text are ignored', () => {
  const checks: CheckMap = checksFor(`
    <template><meta name="generator" content="WordPress 6.8.1"><link rel="https://api.w.org/" href="/wp-json/"></template>
    <!-- <meta name="generator" content="Elementor 3.0.0"> <script src="/wp-content/plugins/commented/app.js"></script> -->
    <script>document.write('<link rel="https://api.w.org/" href="/wp-json/"><meta name="generator" content="WordPress 6.8.1">');</script>
    <textarea><script src="/wp-content/themes/in-textarea/app.js"></script></textarea>
  `);
  for (const id of ['cms', 'wp-themes', 'wp-plugins']) {
    assert.equal(checkOf(checks, id).status, 'unverified');
    assert.deepEqual(checkOf(checks, id).detections, []);
  }
});

test('WordPress-only checks are not applicable for another high-confidence platform, but not for frameworks', () => {
  const wix: CheckMap = checksFor('<meta name="generator" content="Wix.com Website Builder">');
  for (const id of ['wp-themes', 'wp-plugins']) {
    assert.equal(checkOf(wix, id).status, 'not-applicable');
    assert.match(observedValueOf(checkOf(wix, id)), /WordPress 以外の基盤（Wix）/);
  }
  const headless: CheckMap = checksFor('<div id="__next"></div><script src="/_next/static/chunks/main.js"></script>');
  assert.equal(headless['wp-plugins'].status, 'unverified');
  const weakHint: CheckMap = checksFor('<script src="https://static.parastorage.com/services/app.js"></script>');
  assert.equal(weakHint['wp-plugins'].status, 'unverified');
  const mixed: CheckMap = checksFor('<meta name="generator" content="Wix.com Website Builder"><script src="/wp-content/plugins/left-over/app.js"></script>');
  assert.equal(mixed['wp-plugins'].status, 'observed');
});

test('structured detections carry fixed labels and no page content', () => {
  const checks: CheckMap = checksFor(`
    <meta name="generator" content="WordPress 6.8.1">
    <script src="/wp-content/plugins/form-kit/app.js?ver=2.0.0&amp;nonce=never-copy-this"></script>
    <meta name="generator" content="Unlisted Builder 9.1 secret=value">
  `);
  const plugin: CmsDetection = must(cmsDetections(checks['wp-plugins'])[0], 'plugin detection');
  assert.deepEqual(Object.keys(plugin), ['kind', 'product', 'name', 'version', 'versionBasis', 'confidence', 'basis']);
  assert.deepEqual(plugin.basis, [{ code: 'componentAsset', label: '同一オリジンのスクリプト・スタイルシート参照' }]);
  assert.doesNotMatch(JSON.stringify(checks), /never-copy-this|nonce|Unlisted|secret=value|9\.1/);
});
