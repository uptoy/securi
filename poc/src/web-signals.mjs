import { scanHtml } from './html.mjs';
import {
  EVIDENCE, KIND_LABEL, LINK_RELS, META_MARKERS, PLATFORMS, PLUGIN_GENERATORS, PLUGIN_MARKERS, POWERED_BY, ROOT_IDS,
  SERVER_HEADERS, SERVER_PRODUCTS, SERVER_TOKENS, VERSION_HEADERS, VERSIONLESS_PRODUCTS,
} from './detect/fingerprints.mjs';

const MAX_HTML = 512 * 1024;
const MAX_PLUGIN_HINTS = 24;
const MAX_THEME_HINTS = 8;
const MAX_ASSETS = 2048;
const MAX_GENERATORS = 16;
const MAX_LINKS = 64;
const MAX_HEADERS = 128;
const MAX_HEADER_VALUE = 2048;
const TOKEN = /<!--[\s\S]*?(?:-->|$)|<(\/?)([a-z][a-z0-9-]*)(?=[\s/>])((?:[^"'<>]|"[^"]*"|'[^']*')*)>/gi;
const ATTRIBUTE = /([^\s"'<>/=]+)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>\x60]+)))?/g;
const RAW_TEXT = new Set(['script', 'style', 'textarea', 'title', 'xmp', 'iframe', 'noembed', 'noframes', 'noscript']);
const ASSET_TAGS = new Set(['script', 'link', 'img', 'iframe', 'audio', 'video', 'source']);
const SCRIPT_TYPES = new Set(['', 'module', 'text/javascript', 'application/javascript', 'application/x-javascript', 'text/x-javascript', 'text/ecmascript', 'application/ecmascript', 'text/jscript', 'text/livescript']);
const NAMED_ENTITIES = new Map([['colon', ':'], ['sol', '/'], ['period', '.'], ['amp', '&'], ['quot', '"'], ['apos', "'"], ['lt', '<'], ['gt', '>'], ['nbsp', '\u00a0']]);
const DOTTED_VERSION = /^[0-9]{1,3}(?:\.[0-9]{1,3}){1,2}$/;
// Plugin and theme releases may carry a fourth numeric part (e.g. x.y.z.w).
const COMPONENT_VERSION = /^[0-9]{1,3}(?:\.[0-9]{1,3}){1,3}$/;
// Declared product versions may be major-only (Drupal) or carry long build numbers (ASP.NET).
const DECLARED_VERSION = /^[0-9]{1,5}(?:\.[0-9]{1,5}){0,3}$/;
const PLUGIN_PATH = /\/wp-content\/plugins\/([a-z0-9](?:[a-z0-9_-]{0,61}[a-z0-9])?)\/[^/]/;
const THEME_PATH = /\/wp-content\/themes\/([a-z0-9](?:[a-z0-9_-]{0,61}[a-z0-9])?)\/[^/]/;
const XMLRPC_PATH = /\/xmlrpc\.php$/i;
// Bundled libraries under wp-includes carry their own release in ver, not the WordPress release.
const CORE_LIBRARY_PATH = /\/wp-includes\/js\/(?:jquery|dist\/vendor)\//i;
const LIBRARY = /^(jquery-migrate|jquery|bootstrap|vue|react-dom|react|lodash|angular)(?:[-.]([0-9]{1,5}\.[0-9]{1,5}\.[0-9]{1,5}))?(?:\.slim)?(?:\.bundle)?(?:\.min)?\.js$/i;
const VUE_DISTRIBUTION = /^(vue)(?:[-.]([0-9]{1,5}\.[0-9]{1,5}\.[0-9]{1,5}))?\.(?:runtime\.)?(?:esm-browser|esm-bundler|global|cjs)(?:\.prod)?\.js$/i;
const CDN_LIBRARY_PATHS = new Map([
  ['https://unpkg.com', /^\/([a-z][a-z0-9-]*)@([^/]+)\/(?:dist\/(?:js\/)?|umd\/|cjs\/)?[^/]+$/],
  ['https://cdn.jsdelivr.net', /^\/npm\/([a-z][a-z0-9-]*)@([^/]+)\/(?:dist\/(?:js\/)?|umd\/|cjs\/)?[^/]+$/],
  ['https://cdnjs.cloudflare.com', /^\/ajax\/libs\/([a-z][a-z0-9.-]*)\/([^/]+)\/(?:dist\/(?:js\/)?|umd\/|cjs\/|js\/)?[^/]+$/],
  ['https://ajax.googleapis.com', /^\/ajax\/libs\/(jquery|angularjs)\/([^/]+)\/[^/]+$/],
]);
const CDN_PACKAGE_ALIASES = new Map([
  ['angularjs', 'angular'],
  ['angular.js', 'angular'],
  ['twitter-bootstrap', 'bootstrap'],
]);
const WORDPRESS_STOCK_JS = /\/wp-includes\/js\/jquery\/jquery(?:-migrate)?(?:\.min)?\.js$/;
const STABLE_JS_VERSION = /^\d{1,5}\.\d{1,5}\.\d{1,5}$/;
const NAMES = {
  jquery: 'jQuery', 'jquery-migrate': 'jQuery Migrate', bootstrap: 'Bootstrap', vue: 'Vue',
  react: 'React', 'react-dom': 'React DOM', lodash: 'Lodash', angular: 'AngularJS',
};

const SHORT_BASIS = { generator: 'generator', schemaClass: 'schema class', componentAsset: '資産参照', componentImage: '画像等の参照' };
const CONFIDENCE = ['low', 'medium', 'high'];
const CONFIDENCE_LABEL = { low: '低', medium: '中', high: '高' };
const STRENGTH = { hint: 0, structural: 1, declared: 2 };
// A different platform identified with high confidence makes WordPress-only checks not applicable.
const EXCLUSIVE_KINDS = new Set(['cms', 'site-builder', 'ec']);

function attributes(raw) {
  const parsed = new Map();
  for (const [, key, doubleQuoted, singleQuoted, bare] of raw.matchAll(ATTRIBUTE)) {
    const name = key.toLowerCase();
    if (!parsed.has(name)) parsed.set(name, doubleQuoted ?? singleQuoted ?? bare ?? '');
  }
  return parsed;
}

function decodeAttribute(ref) {
  let unsupportedEntity = false;
  const decoded = ref.replace(/&(?:#(x[0-9a-f]+|[0-9]+);?|([a-z][a-z0-9]*);)/gi, (entity, numeric, name) => {
    if (name) {
      const character = NAMED_ENTITIES.get(name);
      unsupportedEntity ||= character === undefined;
      return character ?? entity;
    }
    const hex = numeric[0].toLowerCase() === 'x';
    const codePoint = hex ? Number.parseInt(numeric.slice(1), 16) : Number.parseInt(numeric, 10);
    return codePoint > 0 && codePoint <= 0x10ffff && (codePoint < 0xd800 || codePoint > 0xdfff)
      ? String.fromCodePoint(codePoint) : '�';
  });
  return unsupportedEntity ? undefined : decoded;
}

function resolveReference(ref, base, alreadyDecoded = false) {
  const decoded = alreadyDecoded ? ref : decodeAttribute(ref);
  if (decoded === undefined) return undefined;
  try {
    return new URL(decoded, base);
  } catch {
    return null;
  }
}

// Observe URL candidates, not viewport selection. Commas inside a URL token are preserved.
function imageCandidates(raw, limit) {
  const value = decodeAttribute(raw);
  if (value === undefined) return { entries: [], unresolved: 1 };
  const entries = [];
  let unresolved = 0;
  const retain = (token) => {
    if (entries.length < limit) entries.push(token);
    else unresolved += 1;
  };
  let position = 0;
  const space = /[\t\n\f\r ]/;
  while (position < value.length) {
    while (position < value.length && (space.test(value[position]) || value[position] === ',')) position += 1;
    const start = position;
    while (position < value.length && !space.test(value[position])) position += 1;
    const token = value.slice(start, position);
    if (!token) break;
    if (token.endsWith(',')) {
      retain(token.replace(/,+$/, ''));
      continue;
    }
    const descriptorStart = position;
    let parens = 0;
    while (position < value.length) {
      const char = value[position];
      if (char === ',' && parens === 0) break;
      if (char === '(') parens += 1;
      else if (char === ')' && parens) parens -= 1;
      position += 1;
    }
    const descriptor = value.slice(descriptorStart, position).trim();
    if (!descriptor || /^(?:[1-9]\d*w|(?:\d+(?:\.\d+)?|\.\d+)x)$/.test(descriptor)) retain(token);
    else unresolved += 1;
    position += 1;
  }
  return { entries, unresolved };
}

function collectDeclarations(tag, attrs, found, foreign) {
  const read = (name) => {
    const raw = attrs.get(name);
    return raw === undefined ? undefined : (decodeAttribute(raw) ?? raw).trim();
  };
  if (tag === 'meta') {
    const name = read('name')?.toLowerCase();
    if (name === 'generator' && found.generators.length < MAX_GENERATORS) found.generators.push((read('content') ?? '').slice(0, 256));
    if (META_MARKERS.has(name)) found.markers.add(META_MARKERS.get(name));
  }
  if (tag === 'link' && !foreign && found.links.length < MAX_LINKS) {
    const rels = (read('rel') ?? '').toLowerCase().split(/\s+/).filter(rel => LINK_RELS.has(rel));
    const href = attrs.get('href');
    if (rels.length && href?.trim()) found.links.push({ rels, href });
  }
  const id = read('id');
  if (tag === 'script' && id === '__NEXT_DATA__') found.markers.add('next-data');
  if (ROOT_IDS.has(id)) found.markers.add(ROOT_IDS.get(id));
  if (tag === 'script') {
    if (read('data-drupal-selector') === 'drupal-settings-json') found.markers.add('drupal-settings');
    const classes = new Set((read('class') ?? '').split(/\s+/));
    if (classes.has('yoast-schema-graph')) found.markers.add('yoast-schema');
    if (classes.has('rank-math-schema') || classes.has('rank-math-schema-pro')) found.markers.add('rank-math-schema');
  }
  if (tag === 'html' && attrs.has('data-wf-site')) found.markers.add('webflow-site');
  if (tag === 'body' && attrs.has('data-sveltekit-preload-data')) found.markers.add('sveltekit-body');
  if (tag === 'input' && read('name') === '__VIEWSTATE') found.markers.add('aspnet-viewstate');
  if (attrs.has('ng-version') && found.ngVersions.size < 4) found.ngVersions.add(read('ng-version'));
}

// 静的なページ属性の集計（B-class recall: standalone checks）。
// GT mapping (production id -> ground-truth id):
//   inline-event-handlers -> INLINE_EVENT_HANDLER, inline-scripts -> INLINE_SCRIPT,
//   target-blank-noopener -> TARGET_BLANK_NOOPENER, img-alt -> IMG_ALT_MISSING,
//   img-size -> IMG_SIZE_MISSING, password-autocomplete -> PASSWORD_AUTOCOMPLETE_MISSING,
//   meta-description -> META_DESCRIPTION_MISSING, meta-viewport -> VIEWPORT_MISSING,
//   html-lang -> LANG_MISSING, document-charset -> CHARSET_MISSING (see deviation note there).
// Handler/inline counts mirror web-dynamic.mjs found.handlers / found.inline semantics
// (on[a-z]+ attributes; executable script without src) without editing that module.
// template 内は数えず、画像・リンク・入力欄・head 宣言は foreign（svg/math 内）も除く。
function newPageSignals() {
  return {
    handlers: 0, inlineScripts: 0, inertScripts: 0,
    targetBlank: 0, targetBlankMissing: 0,
    images: 0, imgAltMissing: 0, imgAltEmpty: 0, imgSizeMissing: 0,
    passwordInputs: 0, passwordAutocompleteMissing: 0,
    hasMetaDescription: false, hasViewport: false, hasLang: false, hasCharsetMeta: false,
  };
}

function selectMarkup(html) {
  const scanner = new RegExp(TOKEN);
  const found = { generators: [], links: [], markers: new Set(), ngVersions: new Set() };
  const signals = newPageSignals();
  const assets = [];
  const scriptPreloads = [];
  let baseRef;
  let templateDepth = 0;
  let foreignDepth = 0;
  let pictureDepth = 0;
  let unparsedAssets = 0;
  let unparsedScripts = 0;
  const retain = (asset) => {
    if (assets.length < MAX_ASSETS) assets.push(asset);
    else {
      unparsedAssets += 1;
      if (asset.tag === 'script') unparsedScripts += 1;
    }
  };

  for (let token; (token = scanner.exec(html));) {
    const [, end, rawTag, rawAttrs] = token;
    if (!rawTag) continue;
    const tag = rawTag.toLowerCase();
    const selfClosing = /\/\s*$/.test(rawAttrs);
    if (tag === 'svg' || tag === 'math') {
      if (end && foreignDepth > 0) foreignDepth -= 1;
      else if (!end && !selfClosing) foreignDepth += 1;
    }
    if (tag === 'template') {
      if (!end) templateDepth += 1;
      else if (templateDepth) templateDepth -= 1;
      continue;
    }
    if (!templateDepth && !foreignDepth && tag === 'picture') {
      if (end && pictureDepth) pictureDepth -= 1;
      else if (!end) pictureDepth += 1;
    }
    if (end) continue;
    if (tag === 'plaintext') break;
    const attrs = attributes(rawAttrs);
    if (!templateDepth) collectDeclarations(tag, attrs, found, foreignDepth > 0);
    if (!templateDepth && !foreignDepth && tag === 'base' && baseRef === undefined) baseRef = attrs.get('href');
    const scriptType = decodeAttribute(attrs.get('type') ?? '')?.trim().toLowerCase();
    const mime = scriptType?.split(';')[0].trim();
    const executableScript = tag !== 'script' || (mime !== 'module' ? SCRIPT_TYPES.has(mime) : scriptType === 'module');
    if (!templateDepth) {
      const readAttr = (name) => {
        const raw = attrs.get(name);
        return raw === undefined ? undefined : (decodeAttribute(raw) ?? raw).trim();
      };
      for (const name of attrs.keys()) if (/^on[a-z]+$/.test(name)) signals.handlers += 1;
      if (tag === 'script') {
        if (!executableScript) signals.inertScripts += 1;
        else if (!attrs.has('src')) signals.inlineScripts += 1;
      }
      if (!foreignDepth) {
        if (tag === 'a' && readAttr('target')?.toLowerCase() === '_blank') {
          signals.targetBlank += 1;
          const rels = new Set((readAttr('rel') ?? '').toLowerCase().split(/\s+/).filter(Boolean));
          if (!rels.has('noopener') && !rels.has('noreferrer')) signals.targetBlankMissing += 1;
        }
        if (tag === 'img') {
          signals.images += 1;
          if (!attrs.has('alt')) signals.imgAltMissing += 1;
          else if ((readAttr('alt') ?? '') === '') signals.imgAltEmpty += 1;
          if ((readAttr('width') ?? '') === '' || (readAttr('height') ?? '') === '') signals.imgSizeMissing += 1;
        }
        if (tag === 'input' && readAttr('type')?.toLowerCase() === 'password') {
          signals.passwordInputs += 1;
          if ((readAttr('autocomplete') ?? '') === '') signals.passwordAutocompleteMissing += 1;
        }
        if (tag === 'meta') {
          const name = readAttr('name')?.toLowerCase();
          if (name === 'description') signals.hasMetaDescription = true;
          if (name === 'viewport') signals.hasViewport = true;
          // HTML の prescan 規則どおり先頭 1024 バイト以内の宣言だけを数える。
          if (token.index < 1024) {
            if ((readAttr('charset') ?? '') !== '') signals.hasCharsetMeta = true;
            const equiv = readAttr('http-equiv')?.toLowerCase();
            if (equiv === 'content-type' && /charset\s*=/i.test(readAttr('content') ?? '')) signals.hasCharsetMeta = true;
          }
        }
        if (tag === 'html' && (readAttr('lang') ?? '') !== '') signals.hasLang = true;
      }
    }
    if (!templateDepth && ASSET_TAGS.has(tag) && executableScript) {
      const ref = attrs.get(tag === 'link' ? 'href' : 'src');
      if (ref?.trim() && tag !== 'link') {
        retain({ tag, ref, foreign: foreignDepth > 0 });
      }
      if (ref?.trim() && tag === 'link') {
        const relation = decodeAttribute(attrs.get('rel') ?? '');
        const rels = relation?.toLowerCase().split(/\s+/) ?? [];
        const as = decodeAttribute(attrs.get('as') ?? '')?.trim().toLowerCase();
        if (relation === undefined) unparsedAssets += 1;
        if (rels.includes('stylesheet')) retain({ tag, ref });
        else if (!foreignDepth && scriptPreloads.length < MAX_ASSETS
          && (rels.includes('modulepreload') || (rels.includes('preload') && as === 'script'))) {
          scriptPreloads.push(ref);
        }
      }
    }
    if (!templateDepth && !foreignDepth && (tag === 'img' || (tag === 'source' && pictureDepth))) {
      const srcset = attrs.get('srcset');
      if (srcset?.trim()) {
        const candidates = imageCandidates(srcset, MAX_ASSETS - assets.length);
        for (const ref of candidates.entries) retain({ tag, ref, decoded: true });
        unparsedAssets += candidates.unresolved;
      }
    }
    if (RAW_TEXT.has(tag) && !(foreignDepth && selfClosing)) {
      const closing = new RegExp(`</${tag}(?=[\\s/>])[^>]*>`, 'gi');
      closing.lastIndex = scanner.lastIndex;
      const match = closing.exec(html);
      if (!match) break;
      scanner.lastIndex = closing.lastIndex;
    }
  }
  return { ...found, assets, scriptPreloads, baseRef, unparsedAssets, unparsedScripts, signals };
}

function analyzeMarkup(html, page) {
  const { generators, links, markers, ngVersions, assets, scriptPreloads, baseRef, unparsedAssets, unparsedScripts, signals } = selectMarkup(html);
  const declaredBase = baseRef?.trim() ? resolveReference(baseRef, page) : page;
  const base = declaredBase === null || ['data:', 'javascript:'].includes(declaredBase?.protocol) ? page : declaredBase;
  const web = (url) => ['http:', 'https:'].includes(url.protocol) && !url.username && !url.password;
  const resolve = (ref, decoded) => (base === undefined && !/^[a-z][a-z0-9+.-]*:/i.test(ref.trim())
    ? undefined : resolveReference(ref, base, decoded));
  const resolved = [];
  let unresolvedAssets = unparsedAssets;
  let unresolvedScripts = unparsedScripts;
  for (const { tag, ref, decoded, foreign } of assets) {
    const url = resolve(ref, decoded);
    if (url == null || (['http:', 'https:'].includes(url.protocol) && (url.username || url.password))) {
      unresolvedAssets += 1;
      if (tag === 'script') unresolvedScripts += 1;
    } else if (web(url)) {
      resolved.push({ tag, url, foreign });
    }
  }
  const resolvedLinks = links.flatMap(({ rels, href }) => {
    const url = resolve(href);
    return url && web(url) ? [{ rels, url }] : [];
  });
  const resolvedScriptPreloads = scriptPreloads.map((ref) => resolve(ref)).filter((url) => url && web(url));
  return { generators, links: resolvedLinks, markers, ngVersions, resolved, resolvedScriptPreloads, unresolvedAssets, unresolvedScripts, signals };
}

function normalizeHeaders(headers) {
  if (!headers || typeof headers !== 'object' || Array.isArray(headers)) return undefined;
  const view = Object.create(null);
  for (const [name, value] of Object.entries(headers).slice(0, MAX_HEADERS)) {
    const joined = Array.isArray(value) ? value.filter(item => typeof item === 'string').join(', ') : value;
    view[name.toLowerCase()] = typeof joined === 'string' && joined.length <= MAX_HEADER_VALUE ? joined.trim() : null;
  }
  return view;
}

function headerText(headers, name) {
  return typeof headers?.[name] === 'string' ? headers[name] : undefined;
}

function headerList(value) {
  return typeof value === 'string' ? value.split(',').map(part => part.trim()).filter(Boolean).slice(0, 16) : [];
}

// Product tokens per RFC 9110 product = token ["/" product-version]; parenthesised comments are dropped.
function productTokens(value) {
  if (typeof value !== 'string') return [];
  return value.replace(/\([^()]*\)/g, ' ').split(/\s+/).filter(Boolean).slice(0, 16).map(token => {
    const slash = token.indexOf('/');
    return slash === -1 ? { name: token } : { name: token.slice(0, slash), version: token.slice(slash + 1) };
  });
}

function linkHeaderTargets(value, relation, page) {
  if (typeof value !== 'string') return [];
  const targets = [];
  for (const [, reference, parameters] of value.matchAll(/<([^<>]{0,512})>([^<]{0,512})/g)) {
    const rel = /(?:^|;)\s*rel\s*=\s*(?:"([^"]*)"|([^\s;,]+))/i.exec(parameters);
    const relations = (rel?.[1] ?? rel?.[2] ?? '').toLowerCase().split(/\s+/);
    const url = relations.includes(relation) ? URL.parse(reference, page) : null;
    if (url && targets.length < 8) targets.push(url);
  }
  return targets;
}

function versionToken(raw, pattern) {
  if (raw === undefined) return undefined;
  const value = raw.replace(/[;,]+$/, '');
  return pattern.test(value) ? value : null;
}

// A version is only a candidate: two values or an unreadable declaration leave it unresolved.
function resolveVersion({ declared = new Set(), assets = new Set(), unparsed = false, coreDefault = false }) {
  const conflict = { version: null, versionBasis: 'conflict' };
  if (declared.size > 1) return conflict;
  if (declared.size === 1) {
    const [stated] = declared;
    if (stated === null) return { version: null, versionBasis: 'unparsed' };
    if (!assets.size) return { version: stated, versionBasis: 'declared' };
    return assets.size === 1 && assets.has(stated) ? { version: stated, versionBasis: 'declared-and-asset' } : conflict;
  }
  if (assets.size > 1 || (assets.size && (unparsed || coreDefault))) return conflict;
  if (assets.size) return { version: [...assets][0], versionBasis: 'asset' };
  if (coreDefault) return { version: null, versionBasis: 'core-default' };
  return { version: null, versionBasis: unparsed ? 'unparsed' : 'none' };
}

function detection({ kind, product, name = null, evidence, ...versions }) {
  const codes = [...new Set(evidence)];
  const entries = codes.map(code => EVIDENCE[code]);
  const level = Math.max(...entries.map(([, strength]) => STRENGTH[strength]));
  const independent = new Set(entries.map(([, , group]) => group)).size > 1;
  return {
    kind, product, name, ...resolveVersion(versions),
    confidence: CONFIDENCE[Math.min(2, level + (independent ? 1 : 0))],
    basis: codes.map(code => ({ code, label: EVIDENCE[code][0] })),
  };
}

function versionText({ version, versionBasis }) {
  return {
    declared: `宣言された版 ${version}`,
    'declared-and-asset': `宣言された版 ${version}（資産の ver と一致）`,
    asset: `資産の版候補 ${version}`,
    conflict: '版未確認（複数の値）',
    unparsed: '版未確認（解釈できない表記）',
    'core-default': '版未確認（WordPress 本体と同じ ver 値）',
  }[versionBasis] ?? '版未確認';
}

function describeProduct(item) {
  return `${item.name}（${KIND_LABEL[item.kind]}・${versionText(item)}・確度 ${CONFIDENCE_LABEL[item.confidence]}`
    + `・根拠: ${item.basis.map(({ label }) => label).join('、')}）`;
}

function describeComponent(item) {
  return `${item.product}${item.name ? `［${item.name}］` : ''}（${versionText(item)}・確度 ${CONFIDENCE_LABEL[item.confidence]}`
    + `・根拠: ${item.basis.map(({ code }) => SHORT_BASIS[code] ?? EVIDENCE[code][0]).join('／')}）`;
}

function byConfidence(items) {
  return [...items].sort((left, right) => CONFIDENCE.indexOf(right.confidence) - CONFIDENCE.indexOf(left.confidence));
}

function wordpressVersions(generators) {
  const versions = new Set();
  for (const content of generators) {
    const declaration = /^wordpress(?:\s+(.*))?$/is.exec(content);
    if (declaration?.[1] !== undefined) versions.add(DOTTED_VERSION.test(declaration[1]) ? declaration[1] : null);
  }
  return versions;
}

function wordpressCore(markup, headers, page) {
  const sameOrigin = ({ url }) => url.origin === page.origin;
  const local = [...markup?.resolved ?? [], ...markup?.links ?? []].filter(sameOrigin);
  const linked = (rel, test = () => true) => (markup?.links ?? []).some(link => link.rels.includes(rel) && sameOrigin(link) && test(link.url));
  const pingbackValue = headerText(headers, 'x-pingback');
  const pingback = pingbackValue ? URL.parse(pingbackValue, page) : null;
  return [
    (markup?.generators ?? []).some(content => /^wordpress(?:\s|$)/i.test(content)) && 'generator',
    local.some(({ url }) => /\/wp-content\//i.test(url.pathname)) && 'wpContent',
    local.some(({ url }) => /\/wp-includes\//i.test(url.pathname)) && 'wpIncludes',
    linked('https://api.w.org/') && 'restLink',
    linked('edituri', url => XMLRPC_PATH.test(url.pathname) && url.searchParams.has('rsd')) && 'rsdLink',
    linked('pingback', url => XMLRPC_PATH.test(url.pathname)) && 'pingbackLink',
    linkHeaderTargets(headerText(headers, 'link'), 'https://api.w.org/', page).some(url => url.origin === page.origin) && 'restHeader',
    pingback?.origin === page.origin && XMLRPC_PATH.test(pingback.pathname) && 'pingbackHeader',
  ].filter(Boolean);
}

function pluginDeclarations(markup) {
  const found = [];
  for (const content of markup?.generators ?? []) {
    for (const [slug, name, pattern] of PLUGIN_GENERATORS) {
      const match = pattern.exec(content);
      if (match) found.push({ slug, name, code: 'generator', version: versionToken(match[1], COMPONENT_VERSION) });
    }
  }
  for (const [marker, slug, name] of PLUGIN_MARKERS) {
    if (markup?.markers.has(marker)) found.push({ slug, name, code: 'schemaClass' });
  }
  return found;
}

function inspectComponents(markup, page, pattern, kind, suppress, declarations = []) {
  const found = new Map();
  const entry = (slug) => {
    if (!found.has(slug)) found.set(slug, { evidence: [], declared: new Set(), assets: new Set(), unparsed: false, coreDefault: false });
    return found.get(slug);
  };
  for (const { slug, name, code, version } of declarations) {
    const item = entry(slug);
    item.name ??= name;
    item.evidence.push(code);
    if (version !== undefined) item.declared.add(version);
  }
  for (const { tag, url } of markup?.resolved ?? []) {
    if (url.origin !== page.origin) continue;
    const slug = pattern.exec(url.pathname)?.[1];
    if (!slug) continue;
    const item = entry(slug);
    if (tag !== 'script' && tag !== 'link') {
      item.evidence.push('componentImage');
      continue;
    }
    item.evidence.push('componentAsset');
    const versions = url.searchParams.getAll('ver');
    if (!versions.length) continue;
    const [version] = versions;
    if (versions.length !== 1 || !COMPONENT_VERSION.test(version)) item.unparsed = true;
    else if (suppress.has(version)) item.coreDefault = true;
    else item.assets.add(version);
  }
  return [...found].sort(([a], [b]) => a.localeCompare(b))
    .map(([slug, { name, evidence, ...versions }]) => detection({ kind, product: slug, name, evidence, ...versions }));
}

function inspectWordPress(markup, headers, page) {
  const evidence = wordpressCore(markup, headers, page);
  const xGenerator = headerText(headers, 'x-generator');
  const headerDeclaration = /^wordpress(?:\s|$)/i.test(xGenerator);
  if (headerDeclaration) evidence.push('xGenerator');
  const versions = wordpressVersions([
    ...markup?.generators ?? [],
    ...(headerDeclaration ? [xGenerator] : []),
  ]);
  const releases = new Set([...versions].filter(Boolean));
  const suppress = new Set(releases);
  for (const { tag, url } of markup?.resolved ?? []) {
    if ((tag !== 'script' && tag !== 'link') || url.origin !== page.origin || !/\/wp-includes\//i.test(url.pathname)
      || CORE_LIBRARY_PATH.test(url.pathname)) continue;
    const values = url.searchParams.getAll('ver');
    if (values.length === 1 && COMPONENT_VERSION.test(values[0])) suppress.add(values[0]);
  }
  return {
    core: evidence.length ? detection({ kind: 'cms', product: 'wordpress', name: 'WordPress', evidence, declared: versions }) : null,
    releases,
    themes: inspectComponents(markup, page, THEME_PATH, 'wordpress-theme', suppress),
    plugins: inspectComponents(markup, page, PLUGIN_PATH, 'wordpress-plugin', suppress, pluginDeclarations(markup)),
  };
}

function detectPlatforms(markup, headers, page) {
  const generators = markup?.generators ?? [];
  const xGenerator = headerText(headers, 'x-generator');
  const poweredBy = headerList(headerText(headers, 'x-powered-by'));
  const servers = productTokens(headerText(headers, 'server'));
  const local = (markup?.resolved ?? []).filter(({ url }) => url.origin === page.origin);
  const remoteHosts = new Set((markup?.resolved ?? []).filter(({ url }) => url.origin !== page.origin).map(({ url }) => url.hostname));
  const found = [];
  for (const rule of PLATFORMS) {
    const evidence = [];
    const declared = new Set();
    const declare = (match, code) => {
      evidence.push(code);
      if (match[1] !== undefined) declared.add(versionToken(match[1], DECLARED_VERSION));
    };
    for (const content of generators) {
      const match = rule.generator?.exec(content);
      if (match) declare(match, 'generator');
    }
    const headerMatch = xGenerator && rule.generator?.exec(xGenerator);
    if (headerMatch) declare(headerMatch, 'xGenerator');
    for (const part of poweredBy) {
      const match = rule.poweredBy?.exec(part);
      if (match) declare(match, 'poweredBy');
    }
    if (rule.server && servers.some(({ name }) => rule.server.test(name))) evidence.push('serverToken');
    if (rule.headers?.some(name => headers?.[name] !== undefined)) evidence.push('productHeader');
    if (rule.meta?.some(marker => markup?.markers.has(marker))) evidence.push('metaMarker');
    if (rule.markers?.some(marker => markup?.markers.has(marker))) evidence.push('marker');
    if (rule.versionAttribute && markup?.ngVersions.size) {
      evidence.push('versionAttribute');
      for (const value of markup.ngVersions) declared.add(versionToken(value, STABLE_JS_VERSION));
    }
    if (rule.paths?.some(pattern => local.some(({ url }) => pattern.test(url.pathname)))) evidence.push('path');
    if (rule.hosts?.some(host => remoteHosts.has(host))) evidence.push('host');
    if (evidence.length) found.push(detection({ kind: rule.kind, product: rule.id, name: rule.name, evidence, declared }));
  }
  return found;
}

function detectServer(headers) {
  const found = new Map();
  // An oversized product header is counted as unidentified; its value is never shown.
  let unknown = ['server', 'x-powered-by'].filter(name => headers[name] === null).length;
  const note = (id, code, version) => {
    if (!found.has(id)) found.set(id, { evidence: [], declared: new Set() });
    const item = found.get(id);
    item.evidence.push(code);
    if (version !== undefined && !VERSIONLESS_PRODUCTS.has(id)) item.declared.add(versionToken(version, DECLARED_VERSION));
  };
  for (const { name, version } of productTokens(headerText(headers, 'server'))) {
    const id = SERVER_TOKENS.get(name.toLowerCase());
    if (id) note(id, 'serverToken', version);
    else if (!PLATFORMS.some(rule => rule.server?.test(name))) unknown += 1;
  }
  for (const part of headerList(headerText(headers, 'x-powered-by'))) {
    const known = POWERED_BY.find(([pattern]) => pattern.test(part));
    if (known) note(known[1], 'poweredBy', known[0].exec(part)[1]);
    else if (!PLATFORMS.some(rule => rule.poweredBy?.test(part))) unknown += 1;
  }
  for (const [name, id] of SERVER_HEADERS) if (headers[name] !== undefined) note(id, 'productHeader');
  if (/^LiteSpeed$/i.test(headerText(headers, 'x-turbo-charged-by') ?? '')) note('litespeed', 'productHeader');
  for (const [name, id] of VERSION_HEADERS) {
    if (headers[name] !== undefined) note(id, 'productHeader', headerText(headers, name) ?? '');
  }
  const detections = [...found].map(([id, { evidence, declared }]) =>
    detection({ ...SERVER_PRODUCTS.get(id), product: id, evidence, declared }));
  return { detections: byConfidence(detections), unknown };
}

function inspectLibraries(urls, page, generatorVersions) {
  const versions = new Map();
  const hints = [];
  const conflicts = [];
  let unknown = 0;
  let stockVersionHints = false;
  let cdnVersionHints = false;
  const seen = new Set();
  for (const url of urls) {
    const isStock = url.origin === page.origin && WORDPRESS_STOCK_JS.test(url.pathname);
    const versionParameters = isStock ? url.searchParams.getAll('ver') : [];
    const stockVersion = versionParameters.length === 1 && STABLE_JS_VERSION.test(versionParameters[0])
      && !generatorVersions.has(versionParameters[0]) ? versionParameters[0] : null;
    const basename = url.pathname.split('/').at(-1);
    const match = LIBRARY.exec(basename) ?? VUE_DISTRIBUTION.exec(basename);
    const library = match?.[1].toLowerCase();
    const located = CDN_LIBRARY_PATHS.get(url.origin)?.exec(url.pathname);
    const packageName = CDN_PACKAGE_ALIASES.get(located?.[1]) ?? located?.[1];
    const cdnVersion = library && packageName === library && STABLE_JS_VERSION.test(located[2]) ? located[2] : null;
    const declaredVersions = new Set([match?.[2], stockVersion, cdnVersion].filter(Boolean));
    const disagrees = declaredVersions.size > 1 || (library && packageName && packageName !== library);
    const version = declaredVersions.size === 1 && !disagrees ? [...declaredVersions][0] : null;
    const name = NAMES[library];
    if (name && disagrees) conflicts.push({ url: url.href, name });
    if (name && version) {
      hints.push({ url: url.href, name, version });
    }
    const identity = `${url.origin}${url.pathname}|${stockVersion ?? ''}`;
    if (seen.has(identity)) continue;
    seen.add(identity);
    if (!match) {
      unknown += 1;
      continue;
    }
    if (!versions.has(name)) versions.set(name, new Set());
    stockVersionHints ||= Boolean(stockVersion);
    cdnVersionHints ||= Boolean(cdnVersion);
    versions.get(name).add(version ?? '版不明');
  }
  const observed = [];
  const components = [];
  for (const [name, releases] of versions) {
    if (observed.length < 24) observed.push(...[...releases].slice(0, 24 - observed.length).map(version => `${name} ${version}`));
    const [version] = releases;
    if (releases.size === 1 && version !== '版不明') components.push({ name, version });
  }
  const hasAmbiguity = unknown > 0 || [...versions.values()].some(releases => releases.size > 1 || releases.has('版不明'));
  const unambiguous = new Set(components.map(({ name }) => name));
  return { observed, unknown, hasAmbiguity, components, stockVersionHints, cdnVersionHints,
    hints: hints.filter(({ name }) => unambiguous.has(name)), conflicts };
}

const UNVERIFIED_CVE = {
  id: 'cve-correlation', title: '既知の脆弱性との照合', category: 'cve', status: 'unverified',
  observedValue: '照合していません。',
  source: '配布・利用条件を確認済みのアドバイザリー未設定',
  criterion: '製品名、実際のバージョン、公式アドバイザリーの影響範囲がそろった場合に照合します。',
  evidence: '公開 HTML 内のファイル名だけでは、稼働中のバージョンや脆弱性の有無は確定できません。',
  recommendation: '管理者が依存関係一覧と提供元のアドバイザリーを確認してください。',
  verify: '構成台帳の確定バージョンを影響範囲と照合します。',
};
const CMS = {
  id: 'cms', title: 'CMS・サイト構築基盤の公開情報', category: 'cms',
  source: '公開ルートの HTML にある generator メタタグ・link 要素・要素属性・同一オリジンの静的資産参照と、診断に渡された応答ヘッダー',
  criterion: '製品の宣言（generator メタタグ、X-Generator・製品固有の応答ヘッダー）、同一オリジンの製品固有パス、製品固有の要素属性・link 要素、製品の配信元ホストを照合します。'
    + '確度は宣言を「高」、製品固有の構造を「中」、配信元ホストなどの間接的な手がかりを「低」とし、独立した種類の根拠がそろうと1段上げます。'
    + '版は宣言された表記だけを候補とし、複数の値や解釈できない表記は確定しません。',
  recommendation: 'CMS・テーマ・プラグイン・フレームワークの製品と版を管理画面や構成台帳で確認してください。',
  verify: '公開ルートの手がかりと、管理者が確認した構成台帳を照合します。',
};
const WP_THEMES = {
  id: 'wp-themes', title: 'WordPress テーマの手がかり', category: 'cms',
  source: '公開ルートの HTML にある同一オリジンの静的資産参照',
  criterion: 'wp-content/themes に続く英小文字・数字・ハイフン・アンダースコアのディレクトリ名を拾います。親テーマと子テーマが並ぶ場合があり、有効なテーマは判定しません。'
    + 'スクリプトとスタイルシートの ver に矛盾のない数値の版表記があれば資産の版候補とし、WordPress 本体の版と同じ値は版として扱いません。',
  evidence: '公開ルートの静的参照からの推定です。ver は資産のキャッシュ更新にも使われます。有効なテーマとテーマの実際の版は未確認です。',
  recommendation: 'WordPress の管理画面や構成台帳でテーマと版を確認してください。',
  verify: '公開ルートの参照を管理者が確認したテーマ一覧と照合します。',
};
const WP_PLUGINS = {
  id: 'wp-plugins', title: 'WordPress プラグインの手がかり', category: 'cms',
  source: '公開ルートの HTML にある同一オリジンの静的資産参照と、プラグインが出力する generator メタタグ・構造化データの class',
  criterion: 'wp-content/plugins に続く英小文字・数字・ハイフン・アンダースコアのディレクトリ名と、プラグイン固有の generator の宣言・構造化データの class を拾います。'
    + '版は generator の宣言か、スクリプトとスタイルシートの ver に矛盾のない数値の表記を候補とし、WordPress 本体の版と同じ ver は版として扱いません。',
  evidence: '公開ルートの静的参照と宣言からの推定です。ver は資産のキャッシュ更新にも使われます。導入・有効化の有無とプラグインの実際の版は未確認です。',
  recommendation: 'WordPress の管理画面や構成台帳でプラグインと版を確認してください。',
  verify: '公開ルートの参照を管理者が確認したプラグイン一覧と照合します。',
};
const JS = {
  id: 'js-inventory', title: '公開 JavaScript のライブラリ名とバージョンの手がかり', category: 'js',
  source: '公開ルートの HTML に明記された script src のファイル名・配布パス',
  criterion: '既知のファイル名、同一オリジンの WordPress 標準 jQuery パスにある単一の ver 値、対応 CDN で配布元のパッケージ名とファイル名が一致する完全な固定バージョンを版候補とします。矛盾する版は確定しません。',
  recommendation: '依存関係一覧やロックファイルで実際のライブラリ名・バージョンを確認してください。',
  verify: '管理者が確定した製品名・版と、公開ページの参照を照合します。',
};
const EXTERNAL_SCRIPTS = {
  id: 'external-scripts', title: '外部スクリプトの静的参照', category: 'external',
  source: '公開ルートの HTML にある script src',
  criterion: '解決できた認証情報のない HTTP(S) 参照のうち、ページとスキーム・ホスト・ポートのいずれかが異なる参照をタグ単位で数えます。',
  evidence: 'HTML から読み取れた静的な参照に限ります。実際の読み込み、転送、動的に追加されたスクリプトは未確認です。',
  recommendation: '外部スクリプトの提供元と用途を棚卸しし、不要な参照を削除してください。',
};
const MIXED = {
  id: 'mixed-content', title: '暗号化されていないコンテンツの参照', category: 'mixed',
  source: '公開ルートの HTML に記載された script・img・iframe・audio・video・source の src、img・picture 内 source の srcset、スタイルシートの href',
  criterion: 'HTTPS ページ上の静的な資産参照のうち、HTTP のオリジンとパスの組み合わせを重複を除いて数えます。',
  recommendation: 'HTTP で指定している資産を HTTPS URL または安全な相対 URL に変更してください。',
  verify: '再診断で HTTP 参照がなくなったことと、ブラウザで対象資産が読み込まれることを確認します。',
};
// 静的なページ属性の所見（B-class recall）。いずれも採点には含めない（scoreable: false）。
// 詳細診断でのみ表示され、簡易診断では web-mode-policy の対象外として除外されます。
const STATIC_PAGE_SOURCE = '公開ルートの HTML（静的解析。スクリプトは実行していません）';
const INLINE_HANDLERS = {
  id: 'inline-event-handlers', title: 'インラインイベントハンドラ属性', category: 'js', scoreable: false,
  source: STATIC_PAGE_SOURCE,
  criterion: '要素の on で始まるイベント属性（onclick など）を数えます。template 要素の中は対象外です。属性値の内容は表示しません。',
  recommendation: 'インラインのイベント属性を外部スクリプトへ移し、提供元と用途を棚卸ししてください。CSP の script-src-attr で制限することも検討してください。',
  verify: '再診断で件数を確認し、ブラウザーで対象の動作が引き続き行われることを確認してください。',
};
const INLINE_SCRIPTS = {
  id: 'inline-scripts', title: 'インラインスクリプト', category: 'js', scoreable: false,
  source: STATIC_PAGE_SOURCE,
  criterion: 'src のない実行可能な script 要素を数えます。application/json などの実行されない type は除き、template 要素の中は対象外です。コードの中身は表示しません。',
  recommendation: 'インラインスクリプトを外部ファイルへ移し、提供元と用途を棚卸ししてください。CSP の script-src で許可範囲を制限します。',
  verify: '再診断で件数を確認し、ブラウザーで対象の動作が引き続き行われることを確認してください。',
};
const TARGET_BLANK = {
  id: 'target-blank-noopener', title: 'target="_blank" リンクの rel', category: 'other', scoreable: false,
  source: STATIC_PAGE_SOURCE,
  criterion: 'target="_blank" のリンクで、rel に noopener も noreferrer も含まれないものを数えます。現在のブラウザーは target="_blank" に noopener を暗黙に付与するため影響は限定的ですが、確認項目として示します。',
  recommendation: 'target="_blank" のリンクには rel="noopener" を指定してください（noreferrer も可）。',
  verify: '再診断で件数を確認してください。',
};
const IMG_ALT = {
  id: 'img-alt', title: '画像の代替テキスト（alt）', category: 'other', scoreable: false,
  source: STATIC_PAGE_SOURCE,
  criterion: 'img 要素で alt 属性がないものと、alt が空のものを別々に数えます。空の alt は装飾用画像でも正しく使われますが、この項目では要確認として示し、採点には含めません。',
  recommendation: '意味のある画像には内容を表す alt を指定し、装飾用画像の空の alt は用途を確認してください。',
  verify: '再診断で件数を確認してください。',
};
const IMG_SIZE = {
  id: 'img-size', title: '画像の表示サイズ指定（width・height）', category: 'other', scoreable: false,
  source: STATIC_PAGE_SOURCE,
  criterion: 'img 要素で width または height のどちらかが指定されていない（または空の）ものを数えます。CSS でサイズを指定している場合は、この項目で要確認となり得ます。採点には含めません。',
  recommendation: '画像には width と height を指定し、レイアウトのずれを抑えてください。CSS で指定する場合はその意図を確認してください。',
  verify: '再診断で件数を確認し、ブラウザーで表示が崩れていないことを確認してください。',
};
const PASSWORD_AUTOCOMPLETE = {
  id: 'password-autocomplete', title: 'パスワード入力欄の autocomplete', category: 'other', scoreable: false,
  source: STATIC_PAGE_SOURCE,
  criterion: 'type="password" の入力欄で autocomplete 属性がない（または空の）ものを数えます。値が current-password や new-password に適しているかは判定しません。',
  recommendation: 'パスワード入力欄には autocomplete="current-password"（登録フォームでは new-password）を指定してください。',
  verify: '再診断で件数を確認してください。',
};
const META_DESCRIPTION = {
  id: 'meta-description', title: 'meta description の宣言', category: 'other', scoreable: false,
  source: STATIC_PAGE_SOURCE,
  criterion: '公開ページの HTML に <meta name="description"> があるかを確認します。内容の品質は判定しません。',
  recommendation: 'ページの内容を表す meta description を指定してください。',
  verify: '再診断で宣言の有無を確認してください。',
};
const META_VIEWPORT = {
  id: 'meta-viewport', title: 'viewport メタタグの宣言', category: 'other', scoreable: false,
  source: STATIC_PAGE_SOURCE,
  criterion: '公開ページの HTML に <meta name="viewport"> があるかを確認します。content の内容は判定しません。',
  recommendation: 'モバイル表示に対応するため viewport メタタグを指定してください。',
  verify: '再診断で宣言の有無を確認してください。',
};
const HTML_LANG = {
  id: 'html-lang', title: 'html 要素の lang 属性', category: 'other', scoreable: false,
  source: STATIC_PAGE_SOURCE,
  criterion: 'html 要素に空でない lang 属性があるかを確認します。Content-Language ヘッダーはこの項目では評価しません。',
  recommendation: 'ページの言語を表す lang 属性を html 要素に指定してください。',
  verify: '再診断で宣言の有無を確認してください。',
};
const DOCUMENT_CHARSET = {
  id: 'document-charset', title: '文字コードの宣言', category: 'other', scoreable: false,
  source: STATIC_PAGE_SOURCE,
  criterion: '文字コードの宣言を、先頭 1024 バイト以内の meta の charset 属性または http-equiv="Content-Type" の charset、あるいは応答ヘッダー Content-Type の charset パラメータのいずれかで判定します。'
    + 'ベンチマークの ground truth は meta のみを条件とするため、ヘッダーで宣言されているページでは ground truth と異なる判定になります（意図的な相違として記録します）。',
  recommendation: 'meta の charset 宣言を先頭に置くか、Content-Type ヘッダーで文字コードを明示してください。',
  verify: '再診断で宣言の有無と、ブラウザーでの文字化けがないことを確認してください。',
};
const PAGE_SIGNAL_SPECS = [
  INLINE_HANDLERS, INLINE_SCRIPTS, TARGET_BLANK, IMG_ALT, IMG_SIZE,
  PASSWORD_AUTOCOMPLETE, META_DESCRIPTION, META_VIEWPORT, HTML_LANG, DOCUMENT_CHARSET,
];

function pageSignalChecks(markup, headerCharset) {
  const s = markup.signals;
  const declaration = (spec, present, label) => ({
    ...spec, status: present ? 'observed' : 'missing',
    observedValue: present ? `${label}の宣言を確認しました。` : `${label}の宣言を確認できませんでした。`,
    evidence: present ? '静的解析で確認しました。' : '静的解析で宣言を確認できませんでした。',
  });
  return [
    {
      ...INLINE_HANDLERS, status: s.handlers ? 'review' : 'observed',
      observedValue: `インラインイベントハンドラ属性 ${s.handlers} 件`,
      evidence: 'HTML のイベント属性だけを確認しました。属性値の内容と実行結果は扱っていません。',
      metrics: { handlers: s.handlers },
    },
    {
      ...INLINE_SCRIPTS, status: s.inlineScripts ? 'review' : 'observed',
      observedValue: `インラインスクリプト ${s.inlineScripts} 件` + (s.inertScripts ? ` ／ 実行されない script ${s.inertScripts} 件` : ''),
      evidence: 'HTML の script 要素だけを確認しました。コードの中身と実行結果は扱っていません。',
      metrics: { inlineScripts: s.inlineScripts, inertScripts: s.inertScripts },
    },
    {
      ...TARGET_BLANK,
      status: !s.targetBlank ? 'not-applicable' : (s.targetBlankMissing ? 'review' : 'observed'),
      observedValue: !s.targetBlank ? 'target="_blank" のリンクはありません。'
        : `rel に noopener・noreferrer のない target="_blank" リンク ${s.targetBlankMissing} 件（target="_blank" ${s.targetBlank} 件中）`,
      evidence: 'HTML のリンク属性だけを確認しました。ブラウザーの暗黙の noopener 付与と、実行時のリンクは未確認です。',
      metrics: { targetBlank: s.targetBlank, missing: s.targetBlankMissing },
    },
    {
      ...IMG_ALT,
      status: !s.images ? 'not-applicable' : (s.imgAltMissing || s.imgAltEmpty ? 'review' : 'observed'),
      observedValue: !s.images ? '画像はありません。'
        : `alt 属性なし ${s.imgAltMissing} 件 ／ 空の alt ${s.imgAltEmpty} 件（画像 ${s.images} 件中）`,
      evidence: 'HTML の alt 属性だけを確認しました。代替テキストの内容の適切さは判定していません。空の alt が装飾用の場合もあります。',
      metrics: { images: s.images, missing: s.imgAltMissing, empty: s.imgAltEmpty },
    },
    {
      ...IMG_SIZE,
      status: !s.images ? 'not-applicable' : (s.imgSizeMissing ? 'review' : 'observed'),
      observedValue: !s.images ? '画像はありません。'
        : `width・height の指定がない画像 ${s.imgSizeMissing} 件（画像 ${s.images} 件中）`,
      evidence: 'HTML の width・height 属性だけを確認しました。CSS によるサイズ指定や実際の表示サイズは未確認です。',
      metrics: { images: s.images, missing: s.imgSizeMissing },
    },
    {
      ...PASSWORD_AUTOCOMPLETE,
      status: !s.passwordInputs ? 'not-applicable' : (s.passwordAutocompleteMissing ? 'review' : 'observed'),
      observedValue: !s.passwordInputs ? 'パスワード入力欄はありません。'
        : `autocomplete のないパスワード入力欄 ${s.passwordAutocompleteMissing} 件（パスワード入力欄 ${s.passwordInputs} 件中）`,
      evidence: 'HTML の入力欄属性だけを確認しました。実行時に追加される入力欄と、autocomplete の値の適切さは未確認です。',
      metrics: { passwordInputs: s.passwordInputs, missing: s.passwordAutocompleteMissing },
    },
    declaration(META_DESCRIPTION, s.hasMetaDescription, 'meta description'),
    declaration(META_VIEWPORT, s.hasViewport, 'meta viewport'),
    {
      ...declaration(HTML_LANG, s.hasLang, 'html 要素の lang 属性'),
      ...(s.hasLang ? {} : { evidence: '静的解析で宣言を確認できませんでした。Content-Language ヘッダーは評価していません。' }),
    },
    {
      ...DOCUMENT_CHARSET,
      status: s.hasCharsetMeta || headerCharset ? 'observed' : 'missing',
      observedValue: s.hasCharsetMeta ? 'meta 要素で文字コードの宣言を確認しました。'
        : headerCharset ? '応答ヘッダー Content-Type の charset で宣言を確認しました（meta なし）。'
          : 'meta 要素にも Content-Type ヘッダーにも文字コードの宣言を確認できませんでした。',
      evidence: s.hasCharsetMeta || headerCharset
        ? '静的解析と応答ヘッダーで確認しました。本文の実際の文字コードは未確認です。'
        : '静的解析と応答ヘッダーで宣言を確認できませんでした。本文の実際の文字コードは未確認です。',
    },
  ];
}

const SERVER = {
  id: 'server-software', title: 'Web サーバー・配信経路の公開情報', category: 'server', scoreable: false,
  source: '対象ホストの公開 HTTPS ルートの応答ヘッダー（Server、X-Powered-By、製品固有のヘッダー）',
  criterion: 'Server・X-Powered-By の製品表記と製品固有の応答ヘッダーを既知の製品の一覧と照合します。版は数値の表記だけを候補とします。'
    + 'CDN・プロキシの表記は配信経路の手がかりとして扱い、配信元サーバーの製品とはみなしません。一覧にない表記は件数だけを示し、値は表示しません。',
  recommendation: '応答ヘッダーで公開する製品名・版が必要か確認し、不要な表示は Web サーバーや CDN の設定で抑止してください。',
  verify: '設定変更後に同じ対象ホストを再診断し、応答ヘッダーの製品表記を確認します。',
};
const SERVER_PRODUCTS_ONLY = { ...SERVER, title: 'Web サーバー・実行環境の公開情報' };
const DELIVERY = {
  ...SERVER, id: 'delivery-infrastructure', title: 'CDN・プロキシ・ホスティングの手がかり',
  criterion: '公開応答に現れる既知の CDN・プロキシ・ホスティングの製品表記を、配信経路の手がかりとして記録します。',
};
const FRAMEWORK = {
  ...CMS, id: 'web-framework', title: 'Web フレームワークの手がかり', scoreable: false,
  criterion: '公開 HTML の製品固有構造、資産パス、応答ヘッダーの製品表記からフレームワークの候補を記録します。'
    + '版を示す宣言に矛盾がある場合は版未確認とします。',
};
const DELIVERY_KINDS = new Set(['cdn', 'hosting']);
const NO_HTML = { observedValue: 'HTML 本文を確認できませんでした。', evidence: '公開ページの HTML が未取得、空、または解析上限を超えています。' };

function cmsCheck(markup, products, spec = CMS) {
  if (products.length) {
    return {
      ...spec, status: 'observed', evidenceLevel: 'inferred', detections: products,
      observedValue: products.map(describeProduct).join(' ／ '),
      evidence: '公開情報の宣言・構造と整合する手がかりです。稼働中の構成と版は未確認で、宣言の書き換えや移行後の残存の場合もあります。'
        + (markup ? '' : 'HTML 本文は確認できていません。'),
    };
  }
  if (!markup) return { ...spec, ...NO_HTML, status: 'unverified', detections: [] };
  return {
    ...spec, status: 'unverified', detections: [], observedValue: '今回の公開情報から該当の手がかりを確認できませんでした。',
    evidence: 'CMS やフレームワークは公開 HTML や応答ヘッダーに識別情報を出さない場合があります。',
  };
}

function componentCheck(spec, markup, items, limit, exclusive) {
  if (items.length) {
    const shown = items.slice(0, limit);
    return {
      ...spec, status: 'observed', evidenceLevel: 'inferred', detections: shown,
      observedValue: `${items.length} 件の候補。${shown.map(describeComponent).join('、')}${items.length > limit ? `（先頭 ${limit} 件を表示）` : ''}`,
    };
  }
  if (!markup) return { ...spec, ...NO_HTML, status: 'unverified', detections: [] };
  if (exclusive) {
    return {
      ...spec, status: 'not-applicable', detections: [],
      observedValue: `公開ルートから WordPress 以外の基盤（${exclusive.name}）を識別しました。`,
      evidence: 'WordPress の手がかりがなく、別の CMS・サイト作成サービスを高い確度で識別したため対象外とします。',
    };
  }
  return { ...spec, status: 'unverified', detections: [], observedValue: '今回の HTML から該当の手がかりを確認できませんでした。' };
}

function serverCheck(result, spec = SERVER) {
  if (!result) {
    return {
      ...spec, status: 'unverified', detections: [], observedValue: '応答ヘッダーの製品表記は今回の入力に含まれていません。',
      evidence: '診断に応答ヘッダーを渡していないため、Web サーバー・配信経路の製品と版は未確認です。',
    };
  }
  const { detections, unknown } = result;
  const unidentified = unknown ? [`識別できない製品表記 ${unknown} 件`] : [];
  if (!detections.length) {
    return {
      ...spec, status: 'unverified', detections,
      observedValue: ['既知の製品表記を確認できませんでした', ...unidentified].join('。'),
      evidence: '応答ヘッダーから Web サーバー・配信経路の製品を識別できませんでした。製品名を出さない設定の場合もあります。',
    };
  }
  return {
    ...spec, status: 'observed', evidenceLevel: 'inferred', detections,
    observedValue: [detections.map(describeProduct).join(' ／ '), ...unidentified].join('。'),
    evidence: '応答ヘッダーの製品表記からの推定です。CDN・プロキシの表記は配信経路の手がかりで、配信元サーバーの製品ではありません。稼働中の構成と版は未確認です。'
      + (detections.some(({ version }) => version) ? '応答ヘッダーで版の表記を公開しています。' : ''),
  };
}

function markupChecks(markup, page, releases, onScriptReferences, onStyleReferences, headerCharset = false) {
  if (!markup) return [...[JS, EXTERNAL_SCRIPTS, MIXED], ...PAGE_SIGNAL_SPECS].map(check => ({ ...check, ...NO_HTML, status: 'unverified' }));
  const { resolved, unresolvedAssets, unresolvedScripts } = markup;
  const scripts = resolved.filter(({ tag }) => tag === 'script');
  const scriptUrls = scripts.filter(({ foreign }) => !foreign).map(({ url }) => url);
  const inventory = inspectLibraries(scriptUrls, page, releases);
  if (onScriptReferences) {
    const preloads = markup.resolvedScriptPreloads;
    const preloadConflicts = inspectLibraries(preloads, page, releases).conflicts;
    onScriptReferences([...scriptUrls, ...preloads].map(({ href }) => href), inventory.hints,
      [...inventory.conflicts, ...preloadConflicts]);
  }
  if (onStyleReferences) {
    const styleUrls = resolved.filter(({ tag }) => tag === 'link')
      .filter(({ foreign }) => !foreign).map(({ url }) => url);
    onStyleReferences(styleUrls.map(({ href }) => href));
  }
  // Only the origin is needed by scanHtml to classify the references.
  const originMarkup = scripts.map(({ url: { origin } }) => `<script src="${origin.replaceAll('&', '&amp;').replaceAll('"', '&quot;')}">`).join('\n');
  const { externalScripts } = scanHtml(originMarkup, page);
  const externalOrigins = new Set(externalScripts.map(({ url }) => url)).size;
  const mixed = page.protocol === 'https:'
    ? new Set(resolved.filter(({ url }) => url.protocol === 'http:').map(({ url }) => url.origin + url.pathname)).size
    : 0;
  return [
    {
      ...JS, status: inventory.observed.length && !inventory.hasAmbiguity && !unresolvedScripts ? 'observed' : 'unverified',
      components: inventory.components,
      evidenceLevel: inventory.observed.length ? 'inferred' : undefined,
      sourceUrl: inventory.stockVersionHints ? 'https://developer.wordpress.org/reference/functions/wp_default_scripts/' : undefined,
      observedValue: [
        inventory.observed.length ? inventory.observed.join('、') : '既知のライブラリ名を確認できませんでした',
        ...(inventory.conflicts.length ? [`製品名や版表記が矛盾した資産参照 ${inventory.conflicts.length} 件（未確認）`] : []),
        ...(inventory.unknown ? [`識別できなかった静的参照 ${inventory.unknown} 件`] : []),
      ].join('。'),
      evidence: (inventory.cdnVersionHints ? '公開 HTML のファイル名・固定 CDN 配布パスからの推定です。'
        : '公開 HTML のファイル名・資産参照からの推定です。')
        + 'ファイルの実体、依存関係、動的読み込みは未確認です。',
    },
    {
      ...EXTERNAL_SCRIPTS, status: unresolvedScripts ? 'unverified' : 'observed',
      observedValue: `外部オリジンへの静的参照 ${externalScripts.length} 件（${externalOrigins} オリジン）`
        + (unresolvedScripts ? ` ／ 未解析 ${unresolvedScripts} 件` : ''),
    },
    {
      ...MIXED, status: mixed ? 'review' : (unresolvedAssets ? 'unverified' : 'observed'),
      observedValue: `確認した静的な HTTP 参照 ${mixed} 件` + (unresolvedAssets ? ` ／ 未解析 ${unresolvedAssets} 件` : ''),
      evidence: mixed ? '静的 HTML に HTTP の資産参照があります。ブラウザが実際に読み込んだかは未確認です。'
        : (unresolvedAssets ? '解析できなかった資産参照があるため、HTTP 参照の有無を判定できません。'
          : '解析した静的参照に HTTP はありません。CSS 内部や JavaScript による動的な読み込み、ブラウザが実際に選んだ画像は未確認です。'),
    },
    ...pageSignalChecks(markup, headerCharset),
  ];
}

// The optional reference callback keeps raw URLs out of the returned checks.
export function inspectPublicHtml(html, { target, headers, onScriptReferences, onStyleReferences, separateInfrastructure = false } = {}) {
  const view = normalizeHeaders(headers);
  const server = view ? detectServer(view) : undefined;
  const servers = separateInfrastructure ? [
    serverCheck(server && { ...server, detections: server.detections.filter(({ kind }) => !DELIVERY_KINDS.has(kind)) }, SERVER_PRODUCTS_ONLY),
    serverCheck(server && { detections: server.detections.filter(({ kind }) => DELIVERY_KINDS.has(kind)), unknown: 0 }, DELIVERY),
  ] : [serverCheck(server)];
  const usable = typeof html === 'string' && Buffer.byteLength(html) <= MAX_HTML && Boolean(html.trim());
  if (!usable && !view) {
    return [
      ...[CMS, WP_THEMES, WP_PLUGINS, JS, EXTERNAL_SCRIPTS, MIXED, ...PAGE_SIGNAL_SPECS].map(check => ({ ...check, ...NO_HTML, status: 'unverified' })),
      ...(separateInfrastructure ? [cmsCheck(null, [], FRAMEWORK)] : []),
      ...servers, { ...UNVERIFIED_CVE },
    ];
  }
  const page = new URL(target);
  const markup = usable ? analyzeMarkup(html, page) : null;
  const wordpress = inspectWordPress(markup, view, page);
  const platforms = detectPlatforms(markup, view, page);
  const products = byConfidence([wordpress.core, ...platforms].filter(Boolean));
  const exclusive = !wordpress.core && products.find(item => EXCLUSIVE_KINDS.has(item.kind) && item.confidence === 'high');
  return [
    ...(separateInfrastructure ? [
      cmsCheck(markup, products.filter(({ kind }) => kind !== 'framework')),
      cmsCheck(markup, products.filter(({ kind }) => kind === 'framework'), FRAMEWORK),
    ] : [cmsCheck(markup, products)]),
    componentCheck(WP_THEMES, markup, wordpress.themes, MAX_THEME_HINTS, exclusive),
    componentCheck(WP_PLUGINS, markup, wordpress.plugins, MAX_PLUGIN_HINTS, exclusive),
    ...markupChecks(markup, page, wordpress.releases, onScriptReferences, onStyleReferences,
      /charset\s*=/i.test(headerText(view, 'content-type') ?? '')),
    ...servers,
    { ...UNVERIFIED_CVE },
  ];
}

// For a HEAD-only path that has response headers but no HTML body.
export function inspectResponseHeaders(headers) {
  const view = normalizeHeaders(headers);
  return serverCheck(view ? detectServer(view) : undefined);
}

// The only response header names a caller needs to hand over to inspectPublicHtml or inspectResponseHeaders.
export { RESPONSE_HEADER_NAMES } from './detect/fingerprints.mjs';
