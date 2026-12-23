import assert from 'node:assert/strict';
import { test } from 'node:test';
import { inspectPublicHtml } from '../src/web-signals.mjs';

type PublicCheck = ReturnType<typeof inspectPublicHtml>[number];
type AnyDetection = NonNullable<PublicCheck['detections']>[number];
type CmsDetection = Extract<AnyDetection, { readonly product: string }>;

function must<T>(value: T | undefined, message: string): T {
  if (value === undefined) throw new Error(message);
  return value;
}

function isCmsDetection(value: AnyDetection): value is CmsDetection {
  return 'product' in value;
}

function cmsDetections(check: PublicCheck): CmsDetection[] {
  return must(check.detections, `missing detections: ${check.id}`).filter(isCmsDetection);
}

const target = 'https://site.example/';
const cmsFor = (html: string, headers?: unknown): PublicCheck => must(
  inspectPublicHtml(html, { target, headers }).find(check => check.id === 'cms'),
  'missing cms check',
);
const products = (check: PublicCheck): Record<string, CmsDetection> => {
  const byProduct: Record<string, CmsDetection> = {};
  for (const item of cmsDetections(check)) byProduct[item.product] = item;
  return byProduct;
};
const codes = (item: CmsDetection): string[] => item.basis.map(({ code }) => code);

test('generator declarations identify the platform and take only a validated version token', () => {
  const cases: readonly (readonly [string, string, string | null])[] = [
    ['Drupal 10 (https://www.drupal.org)', 'drupal', '10'],
    ['Drupal 7 (http://drupal.org)', 'drupal', '7'],
    ['Joomla! - Open Source Content Management', 'joomla', null],
    ['Joomla! 1.5 - Open Source Content Management', 'joomla', '1.5'],
    ['Movable Type Pro 7.9.1', 'movable-type', '7.9.1'],
    ['Movable Type 6.3.2', 'movable-type', '6.3.2'],
    ['a-blog cms', 'a-blog-cms', null],
    ['concrete5 - 8.5.4', 'concrete', '8.5.4'],
    ['TYPO3 CMS', 'typo3', null],
    ['Ghost 5.75', 'ghost', '5.75'],
    ['HubSpot', 'hubspot-cms', null],
    ['Wix.com Website Builder', 'wix', null],
    ['STUDIO', 'studio', null],
    ['Webflow', 'webflow', null],
    ['Gatsby 5.12.4', 'gatsby', '5.12.4'],
    ['Astro v4.0.3', 'astro', '4.0.3'],
    ['Hugo 0.121.1', 'hugo', '0.121.1'],
    ['Jekyll v4.3.2', 'jekyll', '4.3.2'],
    ['Hexo 7.0.0', 'hexo', '7.0.0'],
    ['Docusaurus v3.0.1', 'docusaurus', '3.0.1'],
    ['Eleventy v2.0.1', 'eleventy', '2.0.1'],
  ];
  for (const [content, product, version] of cases) {
    const check = cmsFor(`<meta name="generator" content="${content}">`);
    assert.deepEqual(cmsDetections(check).map(item => [item.product, item.version, item.versionBasis, item.confidence, codes(item)]),
      [[product, version, typeof version === 'string' && version !== '' ? 'declared' : 'none', 'high', ['generator']]], content);
    assert.equal(check.status, 'observed');
    assert.equal(check.evidenceLevel, 'inferred');
  }
});

test('near-miss and unreadable generators are not identified or not versioned', () => {
  for (const content of ['Drupalish 10', 'Microsoft Word 15', 'WordPress.com', 'STUDIO 2', 'MyWix.com Website Builder', 'generator']) {
    assert.deepEqual(cmsDetections(cmsFor(`<meta name="generator" content="${content}">`)), [], content);
  }
  const extended = must(products(cmsFor('<meta name="generator" content="Hugo 0.121.1+extended">'))['hugo'], 'missing hugo detection');
  assert.deepEqual([extended.version, extended.versionBasis], [null, 'unparsed']);
  const twoReleases = must(products(cmsFor('<meta name="generator" content="Hugo 0.120.0"><meta name="generator" content="Hugo 0.121.1">'))['hugo'], 'missing hugo detection');
  assert.deepEqual([twoReleases.version, twoReleases.versionBasis], [null, 'conflict']);
  assert.doesNotMatch(JSON.stringify(cmsFor('<meta name="generator" content="Hugo 0.121.1+extended">')), /extended|0\.121/);
});

test('a single product header is structural, not a high-confidence declaration; X-Generator versions follow the declaration rule', () => {
  const cases: readonly (readonly [Record<string, string>, string, readonly string[], string | null, string])[] = [
    [{ 'x-generator': 'Drupal 10 (https://www.drupal.org)' }, 'drupal', ['xGenerator'], '10', 'high'],
    [{ 'x-drupal-cache': 'HIT' }, 'drupal', ['productHeader'], null, 'medium'],
    [{ 'x-shopify-stage': 'production' }, 'shopify', ['productHeader'], null, 'medium'],
    [{ 'x-wix-request-id': 'value' }, 'wix', ['productHeader'], null, 'medium'],
    [{ 'x-jimdo-instance': 'value' }, 'jimdo', ['productHeader'], null, 'medium'],
    [{ 'x-ghost-cache-status': 'HIT' }, 'ghost', ['productHeader'], null, 'medium'],
    [{ server: 'Squarespace' }, 'squarespace', ['serverToken'], null, 'high'],
    [{ 'x-powered-by': 'Next.js' }, 'nextjs', ['poweredBy'], null, 'high'],
    [{ 'x-nextjs-cache': 'HIT' }, 'nextjs', ['productHeader'], null, 'medium'],
    [{ 'x-powered-by': 'HubSpot' }, 'hubspot-cms', ['poweredBy'], null, 'high'],
  ];
  for (const [headers, product, basis, version, confidence] of cases) {
    const check = cmsFor('<p>page</p>', headers);
    assert.deepEqual(cmsDetections(check).map(item => [item.product, codes(item), item.version, item.confidence]),
      [[product, basis, version, confidence]], JSON.stringify(headers));
  }
  // A single spoofable product header must not yield high confidence alone.
  for (const headers of [{ 'x-drupal-cache': 'HIT' }, { 'x-shopify-stage': 'production' }]) {
    assert.notEqual(must(cmsDetections(cmsFor('<p>page</p>', headers))[0], 'missing detection').confidence, 'high', JSON.stringify(headers));
  }
  assert.doesNotMatch(JSON.stringify(cmsFor('<p>page</p>', { 'x-generator': 'Drupal 10 (https://www.drupal.org)' })), /drupal\.org/);
});

test('product paths count only on the same origin; markers and paths together raise confidence', () => {
  const cases: readonly (readonly [string, string, string])[] = [
    ['<script src="/_next/static/chunks/main.js"></script>', 'nextjs', 'medium'],
    ['<div id="__next"></div><script src="/_next/static/chunks/main.js"></script>', 'nextjs', 'high'],
    ['<script id="__NEXT_DATA__" type="application/json">{}</script>', 'nextjs', 'medium'],
    ['<div id="__nuxt"></div><script type="module" src="/_nuxt/entry.js"></script>', 'nuxt', 'high'],
    ['<div id="___gatsby"></div>', 'gatsby', 'medium'],
    ['<div id="__docusaurus"></div>', 'docusaurus', 'medium'],
    ['<link rel="stylesheet" href="/_astro/index.css">', 'astro', 'medium'],
    ['<body data-sveltekit-preload-data="hover"><script type="module" src="/_app/immutable/entry/start.js"></script>', 'sveltekit', 'high'],
    ['<script type="application/json" data-drupal-selector="drupal-settings-json">{}</script>', 'drupal', 'medium'],
    ['<img src="/sites/default/files/logo.png"><script src="/core/misc/drupal.js"></script>', 'drupal', 'medium'],
    ['<script src="/media/jui/js/jquery.min.js"></script><link rel="stylesheet" href="/components/com_content/x.css">', 'joomla', 'medium'],
    ['<link rel="stylesheet" href="/mt-static/themes/style.css">', 'movable-type', 'medium'],
    ['<img src="/typo3conf/ext/site/logo.png">', 'typo3', 'medium'],
    ['<script src="/concrete/js/jquery.js"></script>', 'concrete', 'medium'],
    ['<html data-wf-site="1a2b"><body></body></html>', 'webflow', 'medium'],
    ['<form><input type="hidden" name="__VIEWSTATE" value="opaque"></form>', 'aspnet-webforms', 'medium'],
    ['<meta name="shopify-digital-wallet" content="/1/digital_wallets/dialog">', 'shopify', 'medium'],
    ['<link rel="stylesheet" href="/cdn/shop/t/5/assets/base.css"><script src="https://cdn.shopify.com/s/files/1/x.js"></script>', 'shopify', 'high'],
  ];
  for (const [html, product, confidence] of cases) {
    assert.deepEqual(cmsDetections(cmsFor(html)).map(item => [item.product, item.confidence]), [[product, confidence]], html);
  }
  const crossOrigin = cmsFor(`
    <script src="https://widget.example/_next/static/chunks/main.js"></script>
    <img src="https://other.example/sites/default/files/a.png">
    <script src="https://other.example/_nuxt/entry.js"></script>
    <div data-next="__next"></div><span class="__nuxt"></span>
  `);
  assert.deepEqual(cmsDetections(crossOrigin), []);
});

test('generic-only paths are low hints alone; corroborated cases keep their confidence', () => {
  const genericOnly: readonly (readonly [string, string])[] = [
    ['<script src="/media/system/js/core.min.js"></script>', 'joomla'],
    ['<link rel="stylesheet" href="/components/com_content/x.css">', 'joomla'],
    ['<img src="/sites/default/files/logo.png">', 'drupal'],
    ['<script src="/sites/all/files/app.js"></script>', 'drupal'],
  ];
  for (const [html, product] of genericOnly) {
    assert.deepEqual(cmsDetections(cmsFor(html)).map(item => [item.product, item.confidence, codes(item)]),
      [[product, 'low', ['genericPath']]], html);
  }
  // Generic path corroborated by a declaration, a specific path, or a product header.
  const corroborated: readonly (readonly [string, Record<string, string> | undefined, string, string])[] = [
    ['<meta name="generator" content="Drupal 10"><img src="/sites/default/files/logo.png">', undefined, 'drupal', 'high'],
    ['<meta name="generator" content="Joomla! - Open Source Content Management"><script src="/media/system/js/core.min.js"></script>', undefined, 'joomla', 'high'],
    ['<img src="/sites/default/files/logo.png"><script src="/core/misc/drupal.js"></script>', undefined, 'drupal', 'medium'],
    ['<script src="/media/jui/js/jquery.min.js"></script><link rel="stylesheet" href="/components/com_content/x.css">', undefined, 'joomla', 'medium'],
    ['<img src="/sites/default/files/logo.png">', { 'x-drupal-cache': 'HIT' }, 'drupal', 'high'],
  ];
  for (const [html, headers, product, confidence] of corroborated) {
    assert.deepEqual(cmsDetections(cmsFor(html, headers)).map(item => [item.product, item.confidence]),
      [[product, confidence]], html);
  }
  // Generic path + specific path share the path group: no independence bonus beyond structural.
  assert.deepEqual(codes(must(cmsDetections(cmsFor(must(must(genericOnly[2], 'missing genericOnly case')[0], 'missing genericOnly html') + '<script src="/core/misc/drupal.js"></script>'))[0], 'missing detection')),
    ['path', 'genericPath']);
});

test('Angular declares its version in ng-version; unreadable values are not versioned', () => {
  const angular = must(products(cmsFor('<app-root ng-version="17.3.12"></app-root>'))['angular'], 'missing angular detection');
  assert.deepEqual([angular.version, angular.versionBasis, angular.confidence, codes(angular)],
    ['17.3.12', 'declared', 'high', ['versionAttribute']]);
  const placeholder = must(products(cmsFor('<app-root ng-version="0.0.0-PLACEHOLDER"></app-root>'))['angular'], 'missing angular detection');
  assert.deepEqual([placeholder.version, placeholder.versionBasis], [null, 'unparsed']);
  assert.deepEqual(cmsDetections(cmsFor('<template><app-root ng-version="17.3.12"></app-root></template>')), []);
});

test('a product delivery host alone is a low-confidence hint and only counts for loaded assets', () => {
  const cases: readonly (readonly [string, string])[] = [
    ['<script src="https://static.parastorage.com/services/app.js"></script>', 'wix'],
    ['<img src="https://static.wixstatic.com/media/photo.jpg">', 'wix'],
    ['<script src="https://cdn.shopify.com/s/files/1/0000/t/1/assets/theme.js"></script>', 'shopify'],
    ['<link rel="stylesheet" href="https://static1.squarespace.com/static/site.css">', 'squarespace'],
    ['<script src="https://assets.jimstatic.com/web.js"></script>', 'jimdo'],
    ['<link rel="stylesheet" href="https://cdn.prod.website-files.com/site/css/site.css">', 'webflow'],
  ];
  for (const [html, product] of cases) {
    assert.deepEqual(cmsDetections(cmsFor(html)).map(item => [item.product, item.confidence, codes(item)]), [[product, 'low', ['host']]], html);
  }
  assert.deepEqual(cmsDetections(cmsFor('<a href="https://cdn.shopify.com/s/files/x.pdf">PDF</a>')), []);
  assert.deepEqual(cmsDetections(cmsFor('<script src="https://evil-cdn.shopify.com.example/x.js"></script>')), []);
});

test('several platforms are listed with the strongest first and product text appears only when detected', () => {
  const check = cmsFor(`
    <script src="https://static.parastorage.com/services/app.js"></script>
    <meta name="generator" content="Hugo 0.121.1">
  `);
  assert.deepEqual(cmsDetections(check).map(item => [item.product, item.confidence]), [['hugo', 'high'], ['wix', 'low']]);
  assert.match(must(check.observedValue, 'missing observedValue'), /^Hugo（静的サイト生成ツール・宣言された版 0\.121\.1・確度 高・根拠: generator メタタグの宣言） ／ Wix（サイト作成サービス・版未確認・確度 低・根拠: 製品の配信元ホストからの資産参照）$/);
  const nothing = cmsFor('<p>plain page</p>');
  assert.equal(nothing.status, 'unverified');
  assert.doesNotMatch(JSON.stringify(nothing), /Next\.js|Hugo|Wix|https?:\/\//);
});
