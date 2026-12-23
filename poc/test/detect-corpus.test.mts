import assert from 'node:assert/strict';
import { test } from 'node:test';
import { inspectPublicHtml } from '../src/web-signals.mjs';
import { isRecord } from '../src/web-types.mjs';

interface ExpectedSets {
  readonly cms: readonly string[];
  readonly themes: readonly string[];
  readonly plugins: readonly string[];
  readonly server: readonly string[];
}

interface CorpusPage {
  readonly name: string;
  readonly headers?: Readonly<Record<string, string>>;
  readonly html: string;
  readonly expected: ExpectedSets;
}

function isProductDetection(value: unknown): value is { readonly product: string } {
  return isRecord(value) && typeof value['product'] === 'string';
}

function required<T>(value: T | undefined, message: string): T {
  if (value === undefined) throw new Error(message);
  return value;
}

function isUnknownArray(value: unknown): value is readonly unknown[] {
  return Array.isArray(value);
}

// Synthetic pages modelled on the products' public markup, including false-positive traps.
// The expected sets are the products the public response itself shows; nothing is implied.
const CORPUS: readonly CorpusPage[] = [
  {
    name: 'WordPress with child theme, plugins and default discovery links',
    headers: { server: 'nginx/1.24.0', 'x-powered-by': 'PHP/8.2.12', link: '<https://site.example/wp-json/>; rel="https://api.w.org/"' },
    html: `<!doctype html><html lang="ja"><head>
      <meta name="generator" content="WordPress 6.8.1">
      <meta name="generator" content="Elementor 3.25.10; features: additional_custom_breakpoints; settings: css_print_method-external">
      <link rel="https://api.w.org/" href="https://site.example/wp-json/">
      <link rel="EditURI" type="application/rsd+xml" title="RSD" href="https://site.example/xmlrpc.php?rsd">
      <link rel="stylesheet" href="https://site.example/wp-includes/css/dist/block-library/style.min.css?ver=6.8.1">
      <link rel="stylesheet" href="https://site.example/wp-content/themes/astra/assets/css/minified/main.min.css?ver=4.8.3">
      <link rel="stylesheet" href="https://site.example/wp-content/themes/astra-child/style.css?ver=1.0.0">
      <link rel="stylesheet" href="https://site.example/wp-content/plugins/contact-form-7/includes/css/styles.css?ver=6.0.1">
      <link rel="stylesheet" href="https://site.example/wp-content/plugins/elementor/assets/css/frontend.min.css?ver=3.25.10">
      <script src="https://site.example/wp-includes/js/jquery/jquery.min.js?ver=3.7.1"></script>
      <script type="application/ld+json" class="yoast-schema-graph">{}</script>
      </head><body class="home"><img src="https://site.example/wp-content/uploads/2026/12/top.jpg"></body></html>`,
    expected: { cms: ['wordpress'], themes: ['astra', 'astra-child'], plugins: ['contact-form-7', 'elementor', 'wordpress-seo'], server: ['nginx', 'php'] },
  },
  {
    name: 'hardened WordPress without generator or discovery links',
    html: `<link rel="stylesheet" href="/wp-content/themes/corporate/style.css?ver=6c1f2a">
      <script src="/wp-content/plugins/wpforms-lite/assets/js/frontend.min.js?ver=1.9.2.1"></script>
      <script src="/wp-includes/js/comment-reply.min.js?ver=6.7.1"></script>`,
    expected: { cms: ['wordpress'], themes: ['corporate'], plugins: ['wpforms-lite'], server: [] },
  },
  {
    name: 'static copy of a WordPress site on a static host',
    headers: { server: 'Netlify', 'x-nf-request-id': 'opaque' },
    html: '<meta name="generator" content="WordPress 6.4.3"><link rel="stylesheet" href="/wp-content/themes/twentytwentyone/style.css?ver=2.1">',
    expected: { cms: ['wordpress'], themes: ['twentytwentyone'], plugins: [], server: ['netlify'] },
  },
  {
    name: 'custom site embedding assets from a third-party WordPress blog',
    headers: { server: 'Apache' },
    html: `<img src="https://blog.partner.example/wp-content/uploads/banner.png">
      <script src="https://blog.partner.example/wp-content/plugins/share-widget/embed.js?ver=2.0.0"></script>
      <link rel="stylesheet" href="https://blog.partner.example/wp-includes/css/dashicons.min.css">
      <a href="https://blog.partner.example/wp-json/">feed</a><a href="/wp-content/">not an asset</a>`,
    expected: { cms: [], themes: [], plugins: [], server: ['apache-httpd'] },
  },
  {
    name: 'Hugo technical blog quoting WordPress markup as text',
    html: `<meta name="generator" content="Hugo 0.121.1">
      <pre><code>&lt;meta name="generator" content="WordPress 6.0"&gt;
      &lt;script src="/wp-content/plugins/demo/app.js"&gt;&lt;/script&gt;</code></pre>
      <p>Use /wp-content/plugins/demo/ and /_next/static/ paths carefully.</p>`,
    expected: { cms: ['hugo'], themes: [], plugins: [], server: [] },
  },
  {
    name: 'Drupal 10 with dynamic cache headers',
    headers: { server: 'Apache/2.4.58 (Ubuntu)', 'x-generator': 'Drupal 10 (https://www.drupal.org)', 'x-drupal-dynamic-cache': 'MISS' },
    html: `<meta name="Generator" content="Drupal 10 (https://www.drupal.org)">
      <link rel="stylesheet" href="/sites/default/files/css/css_abc.css">
      <script type="application/json" data-drupal-selector="drupal-settings-json">{"path":{}}</script>`,
    expected: { cms: ['drupal'], themes: [], plugins: [], server: ['apache-httpd'] },
  },
  {
    name: 'Joomla 4 site',
    html: `<meta name="generator" content="Joomla! - Open Source Content Management">
      <link rel="stylesheet" href="/media/templates/site/cassiopeia/css/template.min.css">
      <script src="/media/system/js/core.min.js"></script>`,
    expected: { cms: ['joomla'], themes: [], plugins: [], server: [] },
  },
  {
    name: 'Movable Type site',
    html: '<meta name="generator" content="Movable Type Pro 7.9.1"><script src="/mt-static/jquery/jquery.min.js"></script>',
    expected: { cms: ['movable-type'], themes: [], plugins: [], server: [] },
  },
  {
    name: 'Wix site behind its own server name',
    headers: { server: 'Pepyaka', 'x-wix-request-id': 'opaque' },
    html: '<meta name="generator" content="Wix.com Website Builder"><script src="https://static.parastorage.com/services/wix-thunderbolt/dist/main.js"></script>',
    expected: { cms: ['wix'], themes: [], plugins: [], server: [] },
  },
  {
    name: 'Shopify storefront behind Cloudflare',
    headers: { server: 'cloudflare', 'cf-ray': 'opaque', 'x-shopify-stage': 'production' },
    html: `<meta name="shopify-digital-wallet" content="/1/digital_wallets/dialog">
      <link rel="stylesheet" href="/cdn/shop/t/5/assets/base.css?v=1">
      <script src="https://cdn.shopify.com/s/files/1/0000/t/5/assets/global.js"></script>`,
    expected: { cms: ['shopify'], themes: [], plugins: [], server: ['cloudflare'] },
  },
  {
    name: 'Next.js application on Vercel',
    headers: { server: 'Vercel', 'x-vercel-id': 'opaque', 'x-powered-by': 'Next.js' },
    html: `<div id="__next"></div><script src="/_next/static/chunks/main-abc.js"></script>
      <script id="__NEXT_DATA__" type="application/json">{"props":{}}</script>`,
    expected: { cms: ['nextjs'], themes: [], plugins: [], server: ['vercel'] },
  },
  {
    name: 'static page with a third-party widget built on Next.js',
    html: '<script src="https://widget.vendor.example/_next/static/chunks/widget.js"></script><div id="app"></div>',
    expected: { cms: [], themes: [], plugins: [], server: [] },
  },
  {
    name: 'Nuxt application',
    html: '<div id="__nuxt"></div><script type="module" src="/_nuxt/entry.abc.js"></script>',
    expected: { cms: ['nuxt'], themes: [], plugins: [], server: [] },
  },
  {
    name: 'Gatsby site',
    html: '<meta name="generator" content="Gatsby 5.12.4"><div id="___gatsby"></div>',
    expected: { cms: ['gatsby'], themes: [], plugins: [], server: [] },
  },
  {
    name: 'STUDIO site',
    html: '<meta name="generator" content="STUDIO"><div class="StudioCanvas"></div>',
    expected: { cms: ['studio'], themes: [], plugins: [], server: [] },
  },
  {
    name: 'Angular single-page application',
    headers: { server: 'AmazonS3', 'x-amz-cf-id': 'opaque' },
    html: '<app-root ng-version="17.3.12"></app-root><script src="/main.abc.js" type="module"></script>',
    expected: { cms: ['angular'], themes: [], plugins: [], server: ['amazon-s3', 'cloudfront'] },
  },
  {
    name: 'Jimdo site',
    headers: { 'x-jimdo-instance': 'opaque' },
    html: '<script src="https://assets.jimstatic.com/web.js"></script>',
    expected: { cms: ['jimdo'], themes: [], plugins: [], server: [] },
  },
  {
    name: 'plain hand-written page',
    headers: { server: 'Apache' },
    html: '<!doctype html><title>Company</title><link rel="stylesheet" href="/css/site.css"><script src="/js/site.js"></script>',
    expected: { cms: [], themes: [], plugins: [], server: ['apache-httpd'] },
  },
];

const CHECKS = { cms: 'cms', themes: 'wp-themes', plugins: 'wp-plugins', server: 'server-software' } as const;
type SetKey = keyof typeof CHECKS;
const SET_KEYS: readonly SetKey[] = ['cms', 'themes', 'plugins', 'server'];

function detectedSets({ html, headers }: CorpusPage): Record<string, string[]> {
  const checks: Record<string, unknown> = Object.fromEntries(
    inspectPublicHtml(html, { target: 'https://site.example/', headers }).map((check): readonly [string, unknown] => [check.id, check]),
  );
  const sets: Record<string, string[]> = {};
  for (const key of SET_KEYS) {
    const id: string = CHECKS[key];
    const check: unknown = checks[id];
    if (!isRecord(check)) assert.fail(`${id}: check must be an object`);
    const detections: unknown = check['detections'];
    const items: readonly unknown[] = isUnknownArray(detections) ? detections : [];
    sets[key] = items.filter((item): item is { readonly product: string } => isProductDetection(item))
      .map((item) => item.product).sort();
  }
  return sets;
}

test('every corpus page yields exactly the products its public response shows', () => {
  for (const page of CORPUS) {
    const detected = detectedSets(page);
    for (const key of SET_KEYS) {
      assert.deepEqual(required(detected[key], `${page.name}: ${key}`), [...page.expected[key]].sort(), `${page.name}: ${key}`);
    }
  }
});

test('corpus totals: the denominators used in the S1 report', () => {
  const totals: Record<string, number> = Object.fromEntries(SET_KEYS.map((key): readonly [string, number] => [key, 0]));
  for (const page of CORPUS) {
    for (const key of SET_KEYS) totals[key] = required(totals[key], `totals ${key} must exist`) + page.expected[key].length;
  }
  assert.equal(CORPUS.length, 18);
  assert.deepEqual(totals, { cms: 15, themes: 4, plugins: 4, server: 10 });
  assert.equal(CORPUS.filter((page) => !page.expected.cms.length).length, 3);
});
