// Public product markers used by web-signals.mjs. Data only; every pattern is anchored.
// Written for this tool from the products' own public output. No third-party fingerprint data is copied here.

// [label, strength, group]. Evidence of the same group is not independent and never raises confidence.
export const EVIDENCE = Object.freeze({
  generator: ['generator メタタグの宣言', 'declared', 'declaration'],
  xGenerator: ['X-Generator ヘッダーの宣言', 'declared', 'declaration'],
  poweredBy: ['X-Powered-By ヘッダーの製品表記', 'declared', 'header'],
  serverToken: ['Server ヘッダーの製品表記', 'declared', 'header'],
  productHeader: ['製品固有の応答ヘッダー', 'structural', 'header'],
  versionAttribute: ['ng-version 属性の宣言', 'declared', 'markup'],
  metaMarker: ['製品固有の meta 要素', 'structural', 'markup'],
  marker: ['製品固有の要素属性', 'structural', 'markup'],
  path: ['同一オリジンの製品固有パス', 'structural', 'path'],
  genericPath: ['同一オリジンの汎用的な製品パス', 'hint', 'path'],
  host: ['製品の配信元ホストからの資産参照', 'hint', 'host'],
  wpContent: ['同一オリジンの wp-content 参照', 'structural', 'path'],
  wpIncludes: ['同一オリジンの wp-includes 参照', 'structural', 'path'],
  restLink: ['REST API の link 要素（api.w.org）', 'structural', 'markup'],
  rsdLink: ['EditURI の link 要素（xmlrpc.php?rsd）', 'structural', 'markup'],
  pingbackLink: ['pingback の link 要素', 'hint', 'markup'],
  restHeader: ['Link ヘッダーの REST API（api.w.org）', 'structural', 'header'],
  pingbackHeader: ['X-Pingback ヘッダー', 'hint', 'header'],
  schemaClass: ['プラグイン固有の構造化データ class', 'structural', 'markup'],
  componentAsset: ['同一オリジンのスクリプト・スタイルシート参照', 'structural', 'path'],
  componentImage: ['同一オリジンの画像などの参照', 'hint', 'path'],
} as const);

/** 根拠コード（EVIDENCE のキー）。 */
export type EvidenceCode = keyof typeof EVIDENCE;
/** 根拠の強さ。宣言は最も強く、間接的な手がかり（hint）は最も弱い。 */
export type EvidenceStrength = (typeof EVIDENCE)[EvidenceCode][1];
/** 独立性の単位。同じ group の根拠は独立でない。 */
export type EvidenceGroup = (typeof EVIDENCE)[EvidenceCode][2];
/** EVIDENCE の1件: [表示ラベル, 強さ, group]。 */
export type EvidenceEntry = (typeof EVIDENCE)[EvidenceCode];

export const KIND_LABEL = Object.freeze({
  cms: 'CMS', 'site-builder': 'サイト作成サービス', ec: 'EC プラットフォーム', framework: 'フレームワーク',
  ssg: '静的サイト生成ツール', 'wordpress-theme': 'WordPress テーマ', 'wordpress-plugin': 'WordPress プラグイン',
  server: 'Web サーバー', cdn: '配信経路の CDN・プロキシ', hosting: 'ホスティング', runtime: '実行環境', panel: 'サーバー管理ツール',
} as const);

/** KIND_LABEL のキー。製品種別の全体集合。 */
export type FingerprintKind = keyof typeof KIND_LABEL;
/** PLATFORMS の製品種別。 */
export type PlatformKind = 'cms' | 'site-builder' | 'ec' | 'framework' | 'ssg';
/** SERVER_CATALOG の製品種別。CDN・プロキシは配信経路のみを表す。 */
export type ServerCatalogKind = 'server' | 'cdn' | 'hosting' | 'runtime' | 'panel';

// Start-tag markers. Comment and script text are never interpreted.
export const LINK_RELS: ReadonlySet<string> = new Set(['https://api.w.org/', 'edituri', 'pingback']);
export const META_MARKERS: ReadonlyMap<string, string> = new Map([['shopify-checkout-api-token', 'shopify-meta'], ['shopify-digital-wallet', 'shopify-meta']]);
export const ROOT_IDS: ReadonlyMap<string, string> = new Map([['__next', 'next-root'], ['__nuxt', 'nuxt-root'], ['___gatsby', 'gatsby-root'], ['__docusaurus', 'docusaurus-root']]);

/** PLATFORMS の1製品分の照合規則。任意項目は、その手がかりを宣言していない製品では省略される。 */
export interface PlatformRule {
  readonly id: string;
  readonly name: string;
  readonly kind: PlatformKind;
  /** Group 1 of a generator pattern, when present, is a version attempt validated separately. */
  readonly generator?: RegExp;
  readonly poweredBy?: RegExp;
  readonly server?: RegExp;
  readonly versionAttribute?: boolean;
  readonly headers?: readonly string[];
  readonly markers?: readonly string[];
  readonly meta?: readonly string[];
  /** paths apply to same-origin assets only. */
  readonly paths?: readonly RegExp[];
  /** genericPaths are weak same-origin hints: hint strength alone, corroboration only from other groups. */
  readonly genericPaths?: readonly RegExp[];
  /** hosts apply to cross-origin assets only and are weak hints. */
  readonly hosts?: readonly string[];
}

// Group 1 of a generator or X-Powered-By pattern, when present, is a version attempt validated separately.
// paths apply to same-origin assets only; hosts apply to cross-origin assets only and are weak hints.
export const PLATFORMS: readonly PlatformRule[] = Object.freeze([
  { id: 'drupal', name: 'Drupal', kind: 'cms', generator: /^Drupal(?=\s|$)(?:\s+(\d\S*))?/i,
    headers: ['x-drupal-cache', 'x-drupal-dynamic-cache'], markers: ['drupal-settings'],
    paths: [/\/sites\/(?:default|all)\/(?:themes|modules)\//, /\/(?:core\/)?misc\/drupal(?:\.init)?(?:\.min)?\.js$/],
    genericPaths: [/\/sites\/(?:default|all)\/files\//] },
  { id: 'joomla', name: 'Joomla!', kind: 'cms', generator: /^Joomla!(?=\s|$)(?:\s+(\d\S*))?/i,
    paths: [/\/media\/(?:jui|templates\/site)\//],
    genericPaths: [/\/media\/system\/js\//, /\/components\/com_[a-z0-9_]+\//] },
  { id: 'movable-type', name: 'Movable Type', kind: 'cms',
    generator: /^Movable Type(?: Pro| Advanced)?(?=\s|$)(?:\s+(\d\S*))?/i, paths: [/\/mt-static\//] },
  { id: 'a-blog-cms', name: 'a-blog cms', kind: 'cms', generator: /^a-blog cms(?=\s|$)/i },
  { id: 'concrete', name: 'Concrete CMS（concrete5）', kind: 'cms', generator: /^concrete5(?=\s|$)(?:\s+-\s+(\d\S*))?/i,
    paths: [/\/concrete\/(?:js|css|images)\//] },
  { id: 'typo3', name: 'TYPO3', kind: 'cms', generator: /^TYPO3(?=\s|$)(?:\s+(\d\S*))?/i, paths: [/\/typo3(?:conf|temp)\//] },
  { id: 'ghost', name: 'Ghost', kind: 'cms', generator: /^Ghost(?=\s|$)(?:\s+(\d\S*))?/i, headers: ['x-ghost-cache-status'] },
  { id: 'hubspot-cms', name: 'HubSpot CMS', kind: 'site-builder', generator: /^HubSpot$/i, poweredBy: /^HubSpot$/i },
  { id: 'wix', name: 'Wix', kind: 'site-builder', generator: /^Wix\.com Website Builder$/i, headers: ['x-wix-request-id'],
    hosts: ['static.parastorage.com', 'static.wixstatic.com'] },
  { id: 'squarespace', name: 'Squarespace', kind: 'site-builder', server: /^Squarespace$/i,
    hosts: ['static1.squarespace.com', 'assets.squarespace.com'] },
  { id: 'jimdo', name: 'Jimdo', kind: 'site-builder', headers: ['x-jimdo-instance', 'x-jimdo-wid'], hosts: ['assets.jimstatic.com'] },
  { id: 'studio', name: 'STUDIO', kind: 'site-builder', generator: /^STUDIO$/i },
  { id: 'webflow', name: 'Webflow', kind: 'site-builder', generator: /^Webflow$/i, markers: ['webflow-site'],
    hosts: ['assets.website-files.com', 'cdn.prod.website-files.com', 'uploads-ssl.webflow.com'] },
  { id: 'shopify', name: 'Shopify', kind: 'ec', headers: ['x-shopify-stage', 'x-shopid'], meta: ['shopify-meta'],
    paths: [/^\/cdn\/shop\//], hosts: ['cdn.shopify.com'] },
  { id: 'nextjs', name: 'Next.js', kind: 'framework', headers: ['x-nextjs-cache'], poweredBy: /^Next\.js(?:\s+(\d\S*))?$/i,
    paths: [/\/_next\/static\//], markers: ['next-data', 'next-root'] },
  { id: 'nuxt', name: 'Nuxt', kind: 'framework', paths: [/\/_nuxt\//], markers: ['nuxt-root'] },
  { id: 'angular', name: 'Angular', kind: 'framework', versionAttribute: true },
  { id: 'sveltekit', name: 'SvelteKit', kind: 'framework', paths: [/\/_app\/immutable\//], markers: ['sveltekit-body'] },
  { id: 'aspnet-webforms', name: 'ASP.NET Web Forms', kind: 'framework', markers: ['aspnet-viewstate'] },
  { id: 'gatsby', name: 'Gatsby', kind: 'ssg', generator: /^Gatsby(?=\s|$)(?:\s+(\d\S*))?/i, markers: ['gatsby-root'] },
  { id: 'astro', name: 'Astro', kind: 'ssg', generator: /^Astro(?=\s|$)(?:\s+v(\d\S*))?/i, paths: [/\/_astro\//] },
  { id: 'hugo', name: 'Hugo', kind: 'ssg', generator: /^Hugo(?=\s|$)(?:\s+(\d\S*))?/i },
  { id: 'jekyll', name: 'Jekyll', kind: 'ssg', generator: /^Jekyll(?=\s|$)(?:\s+v(\d\S*))?/i },
  { id: 'hexo', name: 'Hexo', kind: 'ssg', generator: /^Hexo(?=\s|$)(?:\s+(\d\S*))?/i },
  { id: 'docusaurus', name: 'Docusaurus', kind: 'ssg', generator: /^Docusaurus(?=\s|$)(?:\s+v(\d\S*))?/i, markers: ['docusaurus-root'] },
  { id: 'eleventy', name: 'Eleventy', kind: 'ssg', generator: /^Eleventy(?=\s|$)(?:\s+v(\d\S*))?/i },
] as const satisfies readonly PlatformRule[]);

// WordPress plugins that declare themselves in a generator meta tag or a schema script class: [slug, name, pattern].
export const PLUGIN_GENERATORS = Object.freeze([
  ['elementor', 'Elementor', /^Elementor(?=\s|$)(?:\s+(\d[^\s;]*))?/i],
  ['woocommerce', 'WooCommerce', /^WooCommerce(?=\s|$)(?:\s+(\d\S*))?/i],
  ['google-site-kit', 'Site Kit by Google', /^Site Kit by Google(?=\s|$)(?:\s+(\d\S*))?/i],
  ['sitepress-multilingual-cms', 'WPML', /^WPML(?=\s|$)(?:\s+ver:(\d\S*))?/i],
  ['revslider', 'Slider Revolution', /^Powered by Slider Revolution(?=\s|$)(?:\s+(\d\S*))?/i],
  ['js_composer', 'WPBakery Page Builder', /^Powered by WPBakery Page Builder(?=\s|$)/i],
  ['all-in-one-seo-pack', 'All in One SEO', /^All in One SEO \(AIOSEO\)(?=\s|$)(?:\s+(\d\S*))?/i],
  ['all-in-one-seo-pack-pro', 'All in One SEO Pro', /^All in One SEO Pro \(AIOSEO\)(?=\s|$)(?:\s+(\d\S*))?/i],
] as const);
/** PLUGIN_GENERATORS の1件: [slug, name, pattern]。 */
export type PluginGeneratorEntry = (typeof PLUGIN_GENERATORS)[number];

export const PLUGIN_MARKERS = Object.freeze([['yoast-schema', 'wordpress-seo', 'Yoast SEO'], ['rank-math-schema', 'seo-by-rank-math', 'Rank Math SEO']] as const);
/** PLUGIN_MARKERS の1件: [marker, slug, name]。 */
export type PluginMarkerEntry = (typeof PLUGIN_MARKERS)[number];

/**
 * SERVER_CATALOG の1件: [id, display name, kind, lower-case Server token]。
 * token の無い製品は3要素だけのタプルになる。
 */
export type ServerCatalogEntry =
  | readonly [id: string, name: string, kind: ServerCatalogKind]
  | readonly [id: string, name: string, kind: ServerCatalogKind, token: string];

// [id, display name, kind, lower-case Server token]. CDN and proxy tokens describe the delivery path only.
const SERVER_CATALOG = [
  ['nginx', 'nginx', 'server', 'nginx'], ['apache-httpd', 'Apache HTTP Server', 'server', 'apache'],
  ['tomcat', 'Apache Tomcat', 'server', 'apache-coyote'], ['litespeed', 'LiteSpeed Web Server', 'server', 'litespeed'],
  ['iis', 'Microsoft IIS', 'server', 'microsoft-iis'], ['http-sys', 'Microsoft HTTP Server API', 'server', 'microsoft-httpapi'],
  ['openresty', 'OpenResty', 'server', 'openresty'], ['caddy', 'Caddy', 'server', 'caddy'], ['tengine', 'Tengine', 'server', 'tengine'],
  ['kestrel', 'Kestrel', 'server', 'kestrel'], ['gunicorn', 'Gunicorn', 'server', 'gunicorn'], ['werkzeug', 'Werkzeug', 'server', 'werkzeug'],
  ['cloudflare', 'Cloudflare', 'cdn', 'cloudflare'], ['cloudfront', 'Amazon CloudFront', 'cdn', 'cloudfront'],
  ['akamai', 'Akamai', 'cdn', 'akamaighost'], ['varnish', 'Varnish', 'cdn'], ['amazon-s3', 'Amazon S3', 'hosting', 'amazons3'],
  ['vercel', 'Vercel', 'hosting', 'vercel'], ['netlify', 'Netlify', 'hosting', 'netlify'],
  ['github-pages', 'GitHub Pages', 'hosting', 'github.com'], ['wp-engine', 'WP Engine', 'hosting'],
  ['php', 'PHP', 'runtime', 'php'], ['python', 'Python', 'runtime', 'python'], ['aspnet', 'ASP.NET', 'runtime'],
  ['aspnet-mvc', 'ASP.NET MVC', 'runtime'], ['express', 'Express', 'runtime'], ['plesk', 'Plesk', 'panel'],
] as const satisfies readonly ServerCatalogEntry[];

/** SERVER_CATALOG の製品ID。 */
export type ServerProductId = (typeof SERVER_CATALOG)[number][0];
/** SERVER_CATALOG の製品種別（token 付きの4要素タプル）。 */
export type ServerCatalogEntryWithToken = Extract<
  (typeof SERVER_CATALOG)[number],
  readonly [string, string, ServerCatalogKind, string]
>;
/** SERVER_PRODUCTS の1件。 */
export interface ServerProductInfo {
  readonly name: string;
  readonly kind: ServerCatalogKind;
}

export const SERVER_PRODUCTS: ReadonlyMap<ServerProductId, ServerProductInfo> =
  new Map(SERVER_CATALOG.map(([id, name, kind]) => [id, { name, kind }] as const));
export const SERVER_TOKENS: ReadonlyMap<string, ServerProductId> = new Map(
  SERVER_CATALOG.filter(
    (entry): entry is ServerCatalogEntryWithToken => entry[3] !== undefined,
  ).map(([id, , , token]) => [token, id] as const),
);
// Apache-Coyote reports the connector release, not the Tomcat release.
export const VERSIONLESS_PRODUCTS: ReadonlySet<ServerProductId> = new Set(['tomcat']);

export const POWERED_BY = Object.freeze([
  [/^PHP(?:\/(\S+))?$/i, 'php'], [/^ASP\.NET$/i, 'aspnet'], [/^Express$/i, 'express'],
  [/^Plesk(?:Lin|Win)$/i, 'plesk'], [/^WP Engine$/i, 'wp-engine'],
] as const);
/** POWERED_BY の1件: [pattern, product id]。 */
export type PoweredByEntry = (typeof POWERED_BY)[number];
export type PoweredByProductId = (typeof POWERED_BY)[number][1];

// [header name, product id]: presence of the header is the product's own declaration.
export const SERVER_HEADERS = Object.freeze([
  ['cf-ray', 'cloudflare'], ['x-amz-cf-id', 'cloudfront'], ['x-akamai-transformed', 'akamai'], ['x-varnish', 'varnish'],
  ['x-vercel-id', 'vercel'], ['x-nf-request-id', 'netlify'], ['x-litespeed-cache', 'litespeed'],
] as const);
/** SERVER_HEADERS の1件: [header name, product id]。 */
export type ServerHeaderEntry = (typeof SERVER_HEADERS)[number];

// [header name, product id]: the header value is the product's version.
export const VERSION_HEADERS = Object.freeze([['x-aspnet-version', 'aspnet'], ['x-aspnetmvc-version', 'aspnet-mvc']] as const);
/** VERSION_HEADERS の1件: [header name, product id]。 */
export type VersionHeaderEntry = (typeof VERSION_HEADERS)[number];

// Every response header name the detector reads. A caller can pass only these (set-cookie is never needed).
export const RESPONSE_HEADER_NAMES: readonly string[] = Object.freeze([...new Set([
  'server', 'x-powered-by', 'x-generator', 'link', 'x-pingback', 'x-turbo-charged-by',
  ...PLATFORMS.flatMap(rule => rule.headers ?? []),
  ...SERVER_HEADERS.map(([name]) => name), ...VERSION_HEADERS.map(([name]) => name),
])]);

/** Confidence levels shared by web-signals and web-cms-detect: 0 low, 1 medium, 2 high. */
export type DetectionConfidenceLevel = 0 | 1 | 2;

/**
 * Combined confidence level for one detection (shared by web-signals
 * detection() and web-cms-detect finalize()): the strongest evidence rank,
 * plus one when independent evidence groups/sources corroborate, capped at
 * high (2), minus one on a version conflict, floored at low (0). Callers
 * keep their own conflict detection, competing-platform rules, and detail
 * strings; only this arithmetic is shared.
 */
export function detectionConfidenceLevel(
  strongestRank: number,
  independent: boolean,
  versionConflict: boolean,
): DetectionConfidenceLevel {
  const raised = Math.min(2, strongestRank + (independent ? 1 : 0));
  const lowered = Math.max(0, raised - (versionConflict ? 1 : 0));
  if (lowered >= 2) return 2;
  if (lowered === 1) return 1;
  return 0;
}

/** One-step confidence downgrade on the shared 0..2 scale (competing platforms). */
export function downgradeDetectionLevel(level: number): DetectionConfidenceLevel {
  const lowered = Math.max(0, level - 1);
  if (lowered >= 2) return 2;
  if (lowered === 1) return 1;
  return 0;
}
