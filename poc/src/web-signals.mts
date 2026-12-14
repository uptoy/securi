// 公開 HTML と応答ヘッダーから CMS・フレームワーク・サーバー製品の手がかりと版候補を集め、
// 静的なページ属性（インラインスクリプト・画像の代替テキスト等）の項目を出す。
// 実行時動作は従来の web-signals.mjs と同一に保つ。
// @types/node が無いため、node:buffer（Buffer.byteLength）は文字列指定子の動的読込で
// 最小型に絞る（同期 API のため top-level await で初期化時に読む。web-dynamic.mts と同じ作法）。
import { scanHtml } from './html.mjs';
import { findPossibleSecrets } from './web-js-analysis.mjs';
import { isRecord } from './web-types.mjs';
import {
  EVIDENCE, KIND_LABEL, LINK_RELS, META_MARKERS, PLATFORMS, PLUGIN_GENERATORS, PLUGIN_MARKERS, POWERED_BY, ROOT_IDS,
  SERVER_HEADERS, SERVER_PRODUCTS, SERVER_TOKENS, VERSION_HEADERS, VERSIONLESS_PRODUCTS,
} from './detect/fingerprints.mjs';
import type { EvidenceCode, EvidenceStrength, FingerprintKind, ServerProductId } from './detect/fingerprints.mjs';

type BufferByteLengthFn = (data: string, encoding?: string) => number;

interface FunctionRecord {
  readonly [key: string]: unknown;
}

function isFunctionRecord(value: unknown): value is FunctionRecord {
  return typeof value === 'function';
}

function isBufferByteLengthFn(value: unknown): value is BufferByteLengthFn {
  return typeof value === 'function';
}

const bufferSpecifier: string = 'node:buffer';
const bufferModule: unknown = await import(bufferSpecifier);
const bufferValue: unknown = isRecord(bufferModule) ? bufferModule['Buffer'] : undefined;
if (!isFunctionRecord(bufferValue)) {
  throw new TypeError('node:buffer の Buffer を取得できませんでした');
}
const bufferByteLengthValue: unknown = bufferValue['byteLength'];
if (!isBufferByteLengthFn(bufferByteLengthValue)) {
  throw new TypeError('node:buffer の Buffer.byteLength を取得できませんでした');
}
const bufferByteLength: BufferByteLengthFn = bufferByteLengthValue;

const MAX_HTML = 512 * 1024;
const MAX_PLUGIN_HINTS = 24;
const MAX_THEME_HINTS = 8;
const MAX_ASSETS = 2048;
const MAX_GENERATORS = 16;
const MAX_LINKS = 64;
const MAX_HEADERS = 128;
const MAX_HEADER_VALUE = 2048;
const MAX_INLINE_BODIES = 64;
const MAX_INLINE_SECRET_DETECTIONS = 100;
const TOKEN = /<!--[\s\S]*?(?:-->|$)|<(\/?)([a-z][a-z0-9-]*)(?=[\s/>])((?:[^"'<>]|"[^"]*"|'[^']*')*)>/gi;
const ATTRIBUTE = /([^\s"'<>/=]+)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>\x60]+)))?/g;
const RAW_TEXT = new Set(['script', 'style', 'textarea', 'title', 'xmp', 'iframe', 'noembed', 'noframes', 'noscript']);
const ASSET_TAGS = new Set(['script', 'link', 'img', 'iframe', 'audio', 'video', 'source']);
const SCRIPT_TYPES = new Set(['', 'module', 'text/javascript', 'application/javascript', 'application/x-javascript', 'text/x-javascript', 'text/ecmascript', 'application/ecmascript', 'text/jscript', 'text/livescript']);
// イベントハンドラ属性の既知集合（WHATWG HTML の GlobalEventHandlers と body 用ハンドラ、
// SVG の onbegin/onend/onrepeat/onactivate/onzoom）。
// web-dynamic.mjs（web-dynamic.mts）の EVENT_HANDLER_ATTRIBUTES と同期させること（テストで照合）。
// 従来の /^on[a-z]+$/ では once/online のような通常属性や独自 on* 属性も数えてしまったため、
// 既知集合のみを数える。独自 on* 属性は数えない（誤検出より見逃しを優先する割り切り）。
// フレームワーク属性（x-on:click、@click、:src）は名前が一致しないため対象外。
const EVENT_HANDLER_ATTRIBUTES = new Set([
  'onabort', 'onactivate', 'onafterprint', 'onanimationcancel', 'onanimationend', 'onanimationiteration',
  'onanimationstart', 'onauxclick', 'onbeforeinput', 'onbeforematch', 'onbeforeprint', 'onbeforetoggle',
  'onbeforeunload', 'onbegin', 'onblur', 'oncancel', 'oncanplay', 'oncanplaythrough', 'onchange', 'onclick',
  'onclose', 'oncontentvisibilityautofocus', 'oncontextmenu', 'oncopy', 'oncuechange', 'oncut', 'ondblclick',
  'ondrag', 'ondragend', 'ondragenter', 'ondragleave', 'ondragover', 'ondragstart', 'ondrop', 'ondurationchange',
  'onemptied', 'onend', 'onended', 'onerror', 'onfocus', 'onfocusin', 'onfocusout', 'onformdata',
  'ongotpointercapture', 'onhashchange', 'oninput', 'oninvalid', 'onkeydown', 'onkeypress', 'onkeyup',
  'onlanguagechange', 'onload', 'onloadeddata', 'onloadedmetadata', 'onloadstart', 'onlostpointercapture',
  'onmessage', 'onmessageerror', 'onmousedown', 'onmouseenter', 'onmouseleave', 'onmousemove', 'onmouseout',
  'onmouseover', 'onmouseup', 'onmousewheel', 'onoffline', 'ononline', 'onpagehide', 'onpagereveal',
  'onpageshow', 'onpaste', 'onpause', 'onplay', 'onplaying', 'onpointercancel', 'onpointerdown',
  'onpointerenter', 'onpointerleave', 'onpointermove', 'onpointerout', 'onpointerover', 'onpointerup',
  'onpopstate', 'onprogress', 'onratechange', 'onrejectionhandled', 'onrepeat', 'onreset', 'onresize',
  'onscroll', 'onscrollend', 'onsecuritypolicyviolation', 'onseeked', 'onseeking', 'onselect',
  'onselectionchange', 'onselectstart', 'onshow', 'onstalled', 'onstorage', 'onsubmit', 'onsuspend',
  'ontimeupdate', 'ontoggle', 'ontouchcancel', 'ontouchend', 'ontouchmove', 'ontouchstart',
  'ontransitioncancel', 'ontransitionend', 'ontransitionrun', 'ontransitionstart', 'onunhandledrejection',
  'onunload', 'onvolumechange', 'onwaiting', 'onwheel', 'onzoom',
]);
const NAMED_ENTITIES: ReadonlyMap<string, string> = new Map([['colon', ':'], ['sol', '/'], ['period', '.'], ['amp', '&'], ['quot', '"'], ['apos', "'"], ['lt', '<'], ['gt', '>'], ['nbsp', '\u00a0']]);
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
const CDN_LIBRARY_PATHS: ReadonlyMap<string, RegExp> = new Map([
  ['https://unpkg.com', /^\/([a-z][a-z0-9-]*)@([^/]+)\/(?:dist\/(?:js\/)?|umd\/|cjs\/)?[^/]+$/],
  ['https://cdn.jsdelivr.net', /^\/npm\/([a-z][a-z0-9-]*)@([^/]+)\/(?:dist\/(?:js\/)?|umd\/|cjs\/)?[^/]+$/],
  ['https://cdnjs.cloudflare.com', /^\/ajax\/libs\/([a-z][a-z0-9.-]*)\/([^/]+)\/(?:dist\/(?:js\/)?|umd\/|cjs\/|js\/)?[^/]+$/],
  ['https://ajax.googleapis.com', /^\/ajax\/libs\/(jquery|angularjs)\/([^/]+)\/[^/]+$/],
]);
const CDN_PACKAGE_ALIASES: ReadonlyMap<string, string> = new Map([
  ['angularjs', 'angular'],
  ['angular.js', 'angular'],
  ['twitter-bootstrap', 'bootstrap'],
]);
const WORDPRESS_STOCK_JS = /\/wp-includes\/js\/jquery\/jquery(?:-migrate)?(?:\.min)?\.js$/;
const STABLE_JS_VERSION = /^\d{1,5}\.\d{1,5}\.\d{1,5}$/;
const NAMES: Readonly<Record<string, string>> = {
  jquery: 'jQuery', 'jquery-migrate': 'jQuery Migrate', bootstrap: 'Bootstrap', vue: 'Vue',
  react: 'React', 'react-dom': 'React DOM', lodash: 'Lodash', angular: 'AngularJS',
};

const SHORT_BASIS: Readonly<Record<string, string>> = { generator: 'generator', schemaClass: 'schema class', componentAsset: '資産参照', componentImage: '画像等の参照' };
type ConfidenceLevel = 'low' | 'medium' | 'high';
const CONFIDENCE: readonly ConfidenceLevel[] = ['low', 'medium', 'high'];
const CONFIDENCE_LABEL: Readonly<Record<ConfidenceLevel, string>> = { low: '低', medium: '中', high: '高' };
const STRENGTH: Readonly<Record<EvidenceStrength, number>> = { hint: 0, structural: 1, declared: 2 };
// A different platform identified with high confidence makes WordPress-only checks not applicable.
const EXCLUSIVE_KINDS: ReadonlySet<string> = new Set(['cms', 'site-builder', 'ec']);

type VersionBasis = 'declared' | 'declared-and-asset' | 'asset' | 'conflict' | 'unparsed' | 'core-default' | 'none';
type ConflictReason = 'version-conflict' | 'competing-cms';

/** detection() の出力1件。competingPlatforms() がその場で書き換えるため可変にする。 */
interface Detection {
  kind: FingerprintKind;
  product: string;
  name: string | null;
  version: string | null;
  versionBasis: VersionBasis;
  confidence: ConfidenceLevel;
  basis: { readonly code: EvidenceCode; readonly label: string }[];
  conflictReason?: ConflictReason;
}

interface ConflictRecord {
  productIds: string[];
  reason: ConflictReason;
  detail: string;
}

/** 応答ヘッダーの正規化形。大文字小文字を小文字化し、大きすぎる値は null にする。 */
type HeaderView = Record<string, string | null>;

function attributes(raw: string): Map<string, string> {
  const parsed = new Map<string, string>();
  for (const [, key, doubleQuoted, singleQuoted, bare] of raw.matchAll(ATTRIBUTE)) {
    if (key === undefined) continue;
    const name = key.toLowerCase();
    if (!parsed.has(name)) parsed.set(name, doubleQuoted ?? singleQuoted ?? bare ?? '');
  }
  return parsed;
}

function decodeAttribute(ref: string): string | undefined {
  const unsupportedEntity: { unsupported: boolean } = { unsupported: false };
  const decoded = ref.replace(/&(?:#(x[0-9a-f]+|[0-9]+);?|([a-z][a-z0-9]*);)/gi, (entity: string, numeric: string, name: string) => {
    if (name) {
      const character = NAMED_ENTITIES.get(name);
      unsupportedEntity.unsupported ||= character === undefined;
      return character ?? entity;
    }
    const hex = (numeric.at(0) ?? '').toLowerCase() === 'x';
    const codePoint = hex ? Number.parseInt(numeric.slice(1), 16) : Number.parseInt(numeric, 10);
    return codePoint > 0 && codePoint <= 0x10ffff && (codePoint < 0xd800 || codePoint > 0xdfff)
      ? String.fromCodePoint(codePoint) : '�';
  });
  return unsupportedEntity.unsupported ? undefined : decoded;
}

function resolveReference(ref: string, base: URL | string | undefined, alreadyDecoded = false): URL | null | undefined {
  const decoded = alreadyDecoded ? ref : decodeAttribute(ref);
  if (decoded === undefined) return undefined;
  try {
    return new URL(decoded, base);
  } catch {
    return null;
  }
}

/** srcset の候補 URL。区切りは空白かカンマ終端のトークンで、記述子は除く。 */
interface ImageCandidatesResult {
  readonly entries: string[];
  readonly unresolved: number;
}

// Observe URL candidates, not viewport selection. Commas inside a URL token are preserved.
function imageCandidates(raw: string, limit: number): ImageCandidatesResult {
  const value = decodeAttribute(raw);
  if (value === undefined) return { entries: [], unresolved: 1 };
  const entries: string[] = [];
  let unresolved = 0;
  const retain = (token: string): void => {
    if (entries.length < limit) entries.push(token);
    else unresolved += 1;
  };
  let position = 0;
  const space = /[\t\n\f\r ]/;
  while (position < value.length) {
    while (position < value.length && (space.test(value.charAt(position)) || value.charAt(position) === ',')) position += 1;
    const start = position;
    while (position < value.length && !space.test(value.charAt(position))) position += 1;
    const token = value.slice(start, position);
    if (!token) break;
    if (token.endsWith(',')) {
      retain(token.replace(/,+$/, ''));
      continue;
    }
    const descriptorStart = position;
    let parens = 0;
    while (position < value.length) {
      const char: string = value.charAt(position);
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

/** selectMarkup() が集める宣言。 */
interface FoundDeclarations {
  readonly generators: string[];
  readonly links: { readonly rels: string[]; readonly href: string }[];
  readonly markers: Set<string>;
  readonly ngVersions: Set<string>;
}

/** selectMarkup() の未解決の資産参照1件。 */
interface RawAsset {
  readonly tag: string;
  readonly ref: string;
  readonly decoded?: boolean;
  readonly foreign?: boolean;
}

/** 静的なページ属性の集計（B-class recall: standalone checks）。 */
interface PageSignals {
  handlers: number;
  inlineScripts: number;
  inertScripts: number;
  inlineBodies: string[];
  inlineUnscanned: number;
  targetBlank: number;
  targetBlankMissing: number;
  images: number;
  imgAltMissing: number;
  imgAltEmpty: number;
  imgAltDecorative: number;
  imgSizeMissing: number;
  passwordInputs: number;
  passwordAutocompleteMissing: number;
  hasMetaDescription: boolean;
  hasViewport: boolean;
  hasLang: boolean;
  hasCharsetMeta: boolean;
  hasBom: boolean;
}

function collectDeclarations(tag: string, attrs: ReadonlyMap<string, string>, found: FoundDeclarations, foreign: boolean): void {
  const read = (name: string): string | undefined => {
    const raw = attrs.get(name);
    return raw === undefined ? undefined : (decodeAttribute(raw) ?? raw).trim();
  };
  if (tag === 'meta') {
    const name = read('name')?.toLowerCase();
    if (name === 'generator' && found.generators.length < MAX_GENERATORS) found.generators.push((read('content') ?? '').slice(0, 256));
    if (name !== undefined && META_MARKERS.has(name)) {
      const marker = META_MARKERS.get(name);
      if (marker !== undefined) found.markers.add(marker);
    }
  }
  if (tag === 'link' && !foreign && found.links.length < MAX_LINKS) {
    const rels = (read('rel') ?? '').toLowerCase().split(/\s+/).filter(rel => LINK_RELS.has(rel));
    const href = attrs.get('href');
    if (rels.length && href !== undefined && href.trim()) found.links.push({ rels, href });
  }
  const id = read('id');
  if (tag === 'script' && id === '__NEXT_DATA__') found.markers.add('next-data');
  if (id !== undefined && ROOT_IDS.has(id)) {
    const marker = ROOT_IDS.get(id);
    if (marker !== undefined) found.markers.add(marker);
  }
  if (tag === 'script') {
    if (read('data-drupal-selector') === 'drupal-settings-json') found.markers.add('drupal-settings');
    const classes = new Set((read('class') ?? '').split(/\s+/));
    if (classes.has('yoast-schema-graph')) found.markers.add('yoast-schema');
    if (classes.has('rank-math-schema') || classes.has('rank-math-schema-pro')) found.markers.add('rank-math-schema');
  }
  if (tag === 'html' && attrs.has('data-wf-site')) found.markers.add('webflow-site');
  if (tag === 'body' && attrs.has('data-sveltekit-preload-data')) found.markers.add('sveltekit-body');
  if (tag === 'input' && read('name') === '__VIEWSTATE') found.markers.add('aspnet-viewstate');
  if (attrs.has('ng-version') && found.ngVersions.size < 4) {
    const ngVersion = read('ng-version');
    if (ngVersion !== undefined) found.ngVersions.add(ngVersion);
  }
}

// 静的なページ属性の集計（B-class recall: standalone checks）。
// GT mapping (production id -> ground-truth id):
//   inline-event-handlers -> INLINE_EVENT_HANDLER, inline-scripts -> INLINE_SCRIPT,
//   target-blank-noopener -> TARGET_BLANK_NOOPENER, img-alt -> IMG_ALT_MISSING,
//   img-size -> IMG_SIZE_MISSING, password-autocomplete -> PASSWORD_AUTOCOMPLETE_MISSING,
//   meta-description -> META_DESCRIPTION_MISSING, meta-viewport -> VIEWPORT_MISSING,
//   html-lang -> LANG_MISSING, document-charset -> CHARSET_MISSING (see deviation note there).
// Handler/inline counts mirror web-dynamic.mjs found.handlers / found.inline semantics
// (EVENT_HANDLER_ATTRIBUTES 既知集合の属性; executable script without src) without editing that module.
// template 内は数えず、画像・リンク・入力欄・head 宣言は foreign（svg/math 内）も除く。
function newPageSignals(): PageSignals {
  return {
    handlers: 0, inlineScripts: 0, inertScripts: 0, inlineBodies: [], inlineUnscanned: 0,
    targetBlank: 0, targetBlankMissing: 0,
    images: 0, imgAltMissing: 0, imgAltEmpty: 0, imgAltDecorative: 0, imgSizeMissing: 0,
    passwordInputs: 0, passwordAutocompleteMissing: 0,
    hasMetaDescription: false, hasViewport: false, hasLang: false, hasCharsetMeta: false, hasBom: false,
  };
}

/** selectMarkup() の戻り値（URL 解決前）。 */
interface SelectMarkupResult extends FoundDeclarations {
  readonly assets: RawAsset[];
  readonly scriptPreloads: string[];
  readonly baseRef: string | undefined;
  readonly unparsedAssets: number;
  readonly unparsedScripts: number;
  readonly signals: PageSignals;
}

function selectMarkup(html: string): SelectMarkupResult {
  const scanner = new RegExp(TOKEN);
  const found: FoundDeclarations = { generators: [], links: [], markers: new Set(), ngVersions: new Set() };
  const signals = newPageSignals();
  // 先頭の U+FEFF は保持された BOM。WHATWG の encoding determination では
  // BOM が最優先の宣言になるため、位置 0 のときだけ文字コード宣言として数える。
  signals.hasBom = html.charCodeAt(0) === 0xfeff;
  const assets: RawAsset[] = [];
  const scriptPreloads: string[] = [];
  let baseRef: string | undefined;
  let templateDepth = 0;
  let foreignDepth = 0;
  let pictureDepth = 0;
  let unparsedAssets = 0;
  let unparsedScripts = 0;
  const retain = (asset: RawAsset): void => {
    if (assets.length < MAX_ASSETS) assets.push(asset);
    else {
      unparsedAssets += 1;
      if (asset.tag === 'script') unparsedScripts += 1;
    }
  };

  for (let token: RegExpExecArray | null; (token = scanner.exec(html));) { // secretscan:allow type annotation, not a credential
    const [, end, rawTag, rawAttrs] = token;
    if (rawTag === undefined || rawTag === '') continue;
    const isEnd: boolean = end !== undefined && end !== '';
    const attrsText: string = rawAttrs ?? '';
    const tag = rawTag.toLowerCase();
    const selfClosing = /\/\s*$/.test(attrsText);
    if (tag === 'svg' || tag === 'math') {
      if (isEnd && foreignDepth > 0) foreignDepth -= 1;
      else if (!isEnd && !selfClosing) foreignDepth += 1;
    }
    if (tag === 'template') {
      if (!isEnd) templateDepth += 1;
      else if (templateDepth) templateDepth -= 1;
      continue;
    }
    if (!templateDepth && !foreignDepth && tag === 'picture') {
      if (isEnd && pictureDepth) pictureDepth -= 1;
      else if (!isEnd) pictureDepth += 1;
    }
    if (isEnd) continue;
    if (tag === 'plaintext') break;
    const attrs = attributes(attrsText);
    if (!templateDepth) collectDeclarations(tag, attrs, found, foreignDepth > 0);
    if (!templateDepth && !foreignDepth && tag === 'base' && baseRef === undefined) baseRef = attrs.get('href');
    const scriptType = decodeAttribute(attrs.get('type') ?? '')?.trim().toLowerCase();
    const mime = scriptType?.split(';').at(0)?.trim();
    const executableScript = tag !== 'script' || (mime !== 'module' ? mime !== undefined && SCRIPT_TYPES.has(mime) : scriptType === 'module');
    if (!templateDepth) {
      const readAttr = (name: string): string | undefined => {
        const raw = attrs.get(name);
        return raw === undefined ? undefined : (decodeAttribute(raw) ?? raw).trim();
      };
      for (const name of attrs.keys()) if (EVENT_HANDLER_ATTRIBUTES.has(name)) signals.handlers += 1;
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
          else if ((readAttr('alt') ?? '') === '') {
            // 明示的に装飾用と宣言された空 alt は要確認に数えない（PG-20）。
            const roles = new Set((readAttr('role') ?? '').toLowerCase().split(/\s+/).filter(Boolean));
            const decorative = roles.has('presentation') || roles.has('none')
              || (readAttr('aria-hidden') ?? '').toLowerCase() === 'true';
            if (decorative) signals.imgAltDecorative += 1;
            else signals.imgAltEmpty += 1;
          }
          if ((readAttr('width') ?? '') === '' || (readAttr('height') ?? '') === '') signals.imgSizeMissing += 1;
        }
        if (tag === 'input' && readAttr('type')?.toLowerCase() === 'password') {
          signals.passwordInputs += 1;
          if ((readAttr('autocomplete') ?? '') === '') signals.passwordAutocompleteMissing += 1;
        }
        if (tag === 'meta') {
          const name = readAttr('name')?.toLowerCase();
          // 空の content は宣言なしとして扱う（PG-21）。
          if (name === 'description' && (readAttr('content') ?? '') !== '') signals.hasMetaDescription = true;
          if (name === 'viewport') signals.hasViewport = true;
          // HTML の prescan 規則どおり先頭 1024 バイト以内の宣言だけを数える。
          // token.index は UTF-16 コード単位の位置なのでバイト位置に換算する。
          // コード単位の位置が 1024 以上ならバイト位置も 1024 以上になるため、まず文字数で絞る。
          if (token.index < 1024 && bufferByteLength(html.slice(0, token.index), 'utf8') < 1024) {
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
      if (ref !== undefined && ref.trim() && tag !== 'link') {
        retain({ tag, ref, foreign: foreignDepth > 0 });
      }
      if (ref !== undefined && ref.trim() && tag === 'link') {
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
      if (srcset !== undefined && srcset.trim()) {
        const candidates = imageCandidates(srcset, MAX_ASSETS - assets.length);
        for (const ref of candidates.entries) retain({ tag, ref, decoded: true });
        unparsedAssets += candidates.unresolved;
      }
    }
    if (RAW_TEXT.has(tag) && !(foreignDepth && selfClosing)) {
      const closing = new RegExp(`</${tag}(?=[\\s/>])[^>]*>`, 'gi');
      closing.lastIndex = scanner.lastIndex;
      const match = closing.exec(html);
      // Mirror the inlineScripts counting predicate (no template, executable, no src).
      const capturable = tag === 'script' && !templateDepth && executableScript && !attrs.has('src');
      if (!match) {
        if (capturable) signals.inlineUnscanned += 1;
        break;
      }
      if (capturable) {
        if (signals.inlineBodies.length < MAX_INLINE_BODIES) {
          signals.inlineBodies.push(html.slice(scanner.lastIndex, match.index));
        } else {
          signals.inlineUnscanned += 1;
        }
      }
      scanner.lastIndex = closing.lastIndex;
    }
  }
  return { ...found, assets, scriptPreloads, baseRef, unparsedAssets, unparsedScripts, signals };
}

/** URL 解決済みの資産参照1件。 */
interface ResolvedAsset {
  readonly tag: string;
  readonly url: URL;
  readonly foreign?: boolean | undefined;
}

/** URL 解決済みの link 宣言1件。 */
interface ResolvedLink {
  readonly rels: string[];
  readonly url: URL;
}

/** analyzeMarkup() の戻り値。 */
interface MarkupAnalysis {
  readonly generators: string[];
  readonly links: ResolvedLink[];
  readonly markers: ReadonlySet<string>;
  readonly ngVersions: ReadonlySet<string>;
  readonly resolved: ResolvedAsset[];
  readonly resolvedScriptPreloads: URL[];
  readonly unresolvedAssets: number;
  readonly unresolvedScripts: number;
  readonly signals: PageSignals;
}

function analyzeMarkup(html: string, page: URL): MarkupAnalysis {
  const { generators, links, markers, ngVersions, assets, scriptPreloads, baseRef, unparsedAssets, unparsedScripts, signals } = selectMarkup(html);
  const declaredBase: URL | null | undefined = baseRef !== undefined && baseRef.trim() !== '' ? resolveReference(baseRef, page) : page;
  const base: URL | undefined = declaredBase === null
    || (declaredBase !== undefined && (declaredBase.protocol === 'data:' || declaredBase.protocol === 'javascript:'))
    ? page : declaredBase;
  const web = (url: URL): boolean => (url.protocol === 'http:' || url.protocol === 'https:') && !url.username && !url.password;
  const resolve = (ref: string, decoded?: boolean): URL | null | undefined => (base === undefined && !/^[a-z][a-z0-9+.-]*:/i.test(ref.trim())
    ? undefined : resolveReference(ref, base, decoded));
  const resolved: ResolvedAsset[] = [];
  let unresolvedAssets = unparsedAssets;
  let unresolvedScripts = unparsedScripts;
  for (const { tag, ref, decoded, foreign } of assets) {
    const url = resolve(ref, decoded);
    if (url == null || ((url.protocol === 'http:' || url.protocol === 'https:') && (url.username || url.password))) {
      unresolvedAssets += 1;
      if (tag === 'script') unresolvedScripts += 1;
    } else if (web(url)) {
      resolved.push({ tag, url, foreign });
    }
  }
  const resolvedLinks: ResolvedLink[] = links.flatMap(({ rels, href }) => {
    const url = resolve(href);
    return url && web(url) ? [{ rels, url }] : [];
  });
  const resolvedScriptPreloads: URL[] = scriptPreloads.map((ref) => resolve(ref)).filter((url): url is URL => url !== null && url !== undefined && web(url));
  return { generators, links: resolvedLinks, markers, ngVersions, resolved, resolvedScriptPreloads, unresolvedAssets, unresolvedScripts, signals };
}

function isUnknownArray(value: unknown): value is readonly unknown[] {
  return Array.isArray(value);
}

function normalizeHeaders(headers: unknown): HeaderView | undefined {
  if (!isRecord(headers)) return undefined;
  const view: HeaderView = {};
  Object.setPrototypeOf(view, null);
  for (const [name, value] of Object.entries(headers).slice(0, MAX_HEADERS)) {
    const joined: unknown = isUnknownArray(value) ? value.filter((item: unknown): item is string => typeof item === 'string').join(', ') : value;
    view[name.toLowerCase()] = typeof joined === 'string' && joined.length <= MAX_HEADER_VALUE ? joined.trim() : null;
  }
  return view;
}

function headerText(headers: HeaderView | undefined, name: string): string | undefined {
  const value: string | null | undefined = headers?.[name];
  return typeof value === 'string' ? value : undefined;
}

function headerList(value: string | undefined): string[] {
  return typeof value === 'string' ? value.split(',').map(part => part.trim()).filter(Boolean).slice(0, 16) : [];
}

interface ProductToken {
  readonly name: string;
  readonly version?: string;
}

// Product tokens per RFC 9110 product = token ["/" product-version]; parenthesised comments are dropped.
function productTokens(value: string | undefined): ProductToken[] {
  if (typeof value !== 'string') return [];
  return value.replace(/\([^()]*\)/g, ' ').split(/\s+/).filter(Boolean).slice(0, 16).map(token => {
    const slash = token.indexOf('/');
    return slash === -1 ? { name: token } : { name: token.slice(0, slash), version: token.slice(slash + 1) };
  });
}

function linkHeaderTargets(value: string | undefined, relation: string, page: URL): URL[] {
  if (typeof value !== 'string') return [];
  const targets: URL[] = [];
  for (const [, reference, parameters] of value.matchAll(/<([^<>]{0,512})>([^<]{0,512})/g)) {
    if (reference === undefined || parameters === undefined) continue;
    const rel = /(?:^|;)\s*rel\s*=\s*(?:"([^"]*)"|([^\s;,]+))/i.exec(parameters);
    const relations = (rel?.[1] ?? rel?.[2] ?? '').toLowerCase().split(/\s+/);
    const url = relations.includes(relation) ? URL.parse(reference, page) : null;
    if (url && targets.length < 8) targets.push(url);
  }
  return targets;
}

function versionToken(raw: string, pattern: RegExp): string | null;
function versionToken(raw: string | undefined, pattern: RegExp): string | null | undefined;
function versionToken(raw: string | undefined, pattern: RegExp): string | null | undefined {
  if (raw === undefined) return undefined;
  const value = raw.replace(/[;,]+$/, '');
  return pattern.test(value) ? value : null;
}

/** 版候補の束ね。宣言・資産・未解析・本体既定のいずれかから版を決める。 */
interface VersionInputs {
  readonly declared?: ReadonlySet<string | null>;
  readonly assets?: ReadonlySet<string>;
  readonly unparsed?: boolean;
  readonly coreDefault?: boolean;
}

interface ResolvedVersion {
  readonly version: string | null;
  readonly versionBasis: VersionBasis;
}

// A version is only a candidate: two values or an unreadable declaration leave it unresolved.
function resolveVersion({ declared = new Set<string | null>(), assets = new Set<string>(), unparsed = false, coreDefault = false }: VersionInputs): ResolvedVersion {
  const conflict: ResolvedVersion = { version: null, versionBasis: 'conflict' };
  if (declared.size > 1) return conflict;
  if (declared.size === 1) {
    const [stated] = declared;
    if (stated === undefined) return conflict;
    if (stated === null) return { version: null, versionBasis: 'unparsed' };
    if (!assets.size) return { version: stated, versionBasis: 'declared' };
    return assets.size === 1 && assets.has(stated) ? { version: stated, versionBasis: 'declared-and-asset' } : conflict;
  }
  if (assets.size > 1 || (assets.size && (unparsed || coreDefault))) return conflict;
  if (assets.size) {
    const assetVersion: string | undefined = [...assets].at(0);
    return assetVersion === undefined ? conflict : { version: assetVersion, versionBasis: 'asset' };
  }
  if (coreDefault) return { version: null, versionBasis: 'core-default' };
  return { version: null, versionBasis: unparsed ? 'unparsed' : 'none' };
}

/** detection() の入力。 */
interface DetectionInput extends VersionInputs {
  readonly kind: FingerprintKind;
  readonly product: string;
  readonly name?: string | null | undefined;
  readonly evidence: readonly EvidenceCode[];
}

function detection({ kind, product, name = null, evidence, ...versions }: DetectionInput): Detection {
  const codes: EvidenceCode[] = [...new Set(evidence)];
  const entries = codes.map(code => EVIDENCE[code]);
  const level = Math.max(...entries.map(([, strength]) => STRENGTH[strength]));
  const independent = new Set(entries.map(([, , group]) => group)).size > 1;
  const resolved = resolveVersion(versions);
  // Mirror web-cms-detect finalize(): a version conflict (declared != asset or
  // >1 distinct value, already nulled by resolveVersion) drops confidence one
  // level. Single unparsed/core-default values keep their confidence.
  const confidenceLevel = Math.max(0,
    Math.min(2, level + (independent ? 1 : 0)) - (resolved.versionBasis === 'conflict' ? 1 : 0));
  return {
    kind, product, name, ...resolved,
    confidence: CONFIDENCE[confidenceLevel] ?? 'low',
    basis: codes.map(code => ({ code, label: EVIDENCE[code][0] })),
  };
}

function versionText(item: Detection): string {
  if (item.versionBasis === 'conflict' && item.conflictReason === 'competing-cms') {
    return '版未確認（複数のCMS候補のため未確認）';
  }
  const texts: Readonly<Partial<Record<VersionBasis, string>>> = {
    declared: `宣言された版 ${item.version ?? ''}`,
    'declared-and-asset': `宣言された版 ${item.version ?? ''}（資産の ver と一致）`,
    asset: `資産の版候補 ${item.version ?? ''}`,
    conflict: '版未確認（複数の値）',
    unparsed: '版未確認（解釈できない表記）',
    'core-default': '版未確認（WordPress 本体と同じ ver 値）',
  };
  return texts[item.versionBasis] ?? '版未確認';
}

function describeProduct(item: Detection): string {
  return `${item.name ?? ''}（${KIND_LABEL[item.kind]}・${versionText(item)}・確度 ${CONFIDENCE_LABEL[item.confidence]}`
    + `・根拠: ${item.basis.map(({ label }) => label).join('、')}）`;
}

function describeComponent(item: Detection): string {
  return `${item.product}${item.name !== null && item.name !== '' ? `［${item.name}］` : ''}（${versionText(item)}・確度 ${CONFIDENCE_LABEL[item.confidence]}`
    + `・根拠: ${item.basis.map(({ code }) => SHORT_BASIS[code] ?? EVIDENCE[code][0]).join('／')}）`;
}

function byConfidence(items: readonly Detection[]): Detection[] {
  return [...items].sort((left, right) => CONFIDENCE.indexOf(right.confidence) - CONFIDENCE.indexOf(left.confidence));
}

function downgradeConfidence(confidence: ConfidenceLevel): ConfidenceLevel {
  return CONFIDENCE[Math.max(0, CONFIDENCE.indexOf(confidence) - 1)] ?? 'low';
}

// Mirror web-cms-detect competing-CMS handling on the live path: when >=2
// distinct exclusive platforms (cms/site-builder/ec, cf. EXCLUSIVE_KINDS) are
// each at medium+ confidence, neither is confirmed — confidence drops one
// level, the version is nulled (basis conflict), and a competing-cms record
// is returned. Framework/ssg detections can coexist with a CMS and never
// compete here. Mutates the fresh detection objects in place.
function competingPlatforms(products: Detection[]): ConflictRecord[] {
  const competing = products.filter(item => EXCLUSIVE_KINDS.has(item.kind)
    && CONFIDENCE.indexOf(item.confidence) >= 1);
  if (new Set(competing.map(item => item.product)).size < 2) return [];
  for (const item of competing) {
    item.confidence = downgradeConfidence(item.confidence);
    item.version = null;
    item.versionBasis = 'conflict';
    item.conflictReason = 'competing-cms';
  }
  const ids = competing.map(item => item.product).sort();
  const nameByProduct = new Map(competing.map(item => [item.product, item.name ?? item.product] as const));
  return [{
    productIds: ids, reason: 'competing-cms',
    detail: `複数のCMS製品を示す手がかりがあるため、該当製品は未確認です: ${ids.map(id => nameByProduct.get(id)).join('、')}`,
  }];
}

// Must be captured before competingPlatforms rewrites versionBasis, mirroring
// the detector emitting version-conflict records independently of competing.
function versionConflictRecords(products: readonly Detection[]): ConflictRecord[] {
  return products.filter(item => item.versionBasis === 'conflict')
    .map((item): ConflictRecord => ({
      productIds: [item.product], reason: 'version-conflict',
      detail: `${item.name ?? item.product} の宣言版が複数あるため、版は未確認です。`,
    }));
}

function wordpressVersions(generators: readonly string[]): Set<string | null> {
  const versions = new Set<string | null>();
  for (const content of generators) {
    const declaration = /^wordpress(?:\s+(.*))?$/is.exec(content);
    const attempt: string | undefined = declaration?.[1];
    if (attempt !== undefined) versions.add(DOTTED_VERSION.test(attempt) ? attempt : null);
  }
  return versions;
}

function wordpressCore(markup: MarkupAnalysis | null, headers: HeaderView | undefined, page: URL): EvidenceCode[] {
  const sameOrigin = ({ url }: { readonly url: URL }): boolean => url.origin === page.origin;
  const local = [...markup?.resolved ?? [], ...markup?.links ?? []].filter(sameOrigin);
  const linked = (rel: string, test: (url: URL) => boolean = () => true): boolean => (markup?.links ?? []).some(link => link.rels.includes(rel) && sameOrigin(link) && test(link.url));
  const pingbackValue = headerText(headers, 'x-pingback');
  const pingback = pingbackValue !== undefined && pingbackValue !== '' ? URL.parse(pingbackValue, page) : null;
  const evidence: EvidenceCode[] = [];
  if ((markup?.generators ?? []).some(content => /^wordpress(?:\s|$)/i.test(content))) evidence.push('generator');
  if (local.some(({ url }) => /\/wp-content\//i.test(url.pathname))) evidence.push('wpContent');
  if (local.some(({ url }) => /\/wp-includes\//i.test(url.pathname))) evidence.push('wpIncludes');
  if (linked('https://api.w.org/')) evidence.push('restLink');
  if (linked('edituri', url => XMLRPC_PATH.test(url.pathname) && url.searchParams.has('rsd'))) evidence.push('rsdLink');
  if (linked('pingback', url => XMLRPC_PATH.test(url.pathname))) evidence.push('pingbackLink');
  if (linkHeaderTargets(headerText(headers, 'link'), 'https://api.w.org/', page).some(url => url.origin === page.origin)) evidence.push('restHeader');
  if (pingback?.origin === page.origin && XMLRPC_PATH.test(pingback.pathname)) evidence.push('pingbackHeader');
  return evidence;
}

/** プラグイン宣言1件（generator メタタグ・構造化データ class から）。 */
interface PluginDeclaration {
  readonly slug: string;
  readonly name: string;
  readonly code: EvidenceCode;
  readonly version?: string | null | undefined;
}

function pluginDeclarations(markup: MarkupAnalysis | null): PluginDeclaration[] {
  const found: PluginDeclaration[] = [];
  for (const content of markup?.generators ?? []) {
    for (const [slug, name, pattern] of PLUGIN_GENERATORS) {
      const match = pattern.exec(content);
      if (match) found.push({ slug, name, code: 'generator', version: versionToken(match[1], COMPONENT_VERSION) });
    }
  }
  for (const [marker, slug, name] of PLUGIN_MARKERS) {
    if (markup !== null && markup.markers.has(marker)) found.push({ slug, name, code: 'schemaClass' });
  }
  return found;
}

/** inspectComponents() の蓄積1件。 */
interface ComponentAccumulator {
  name?: string;
  readonly evidence: EvidenceCode[];
  readonly declared: Set<string | null>;
  readonly assets: Set<string>;
  unparsed: boolean;
  coreDefault: boolean;
}

function inspectComponents(markup: MarkupAnalysis | null, page: URL, pattern: RegExp, kind: FingerprintKind, suppress: ReadonlySet<string>, declarations: readonly PluginDeclaration[] = []): Detection[] {
  const found = new Map<string, ComponentAccumulator>();
  const entry = (slug: string): ComponentAccumulator => {
    let item = found.get(slug);
    if (item === undefined) {
      item = { evidence: [], declared: new Set(), assets: new Set(), unparsed: false, coreDefault: false };
      found.set(slug, item);
    }
    return item;
  };
  for (const { slug, name, code, version } of declarations) {
    const item = entry(slug);
    item.name ??= name;
    item.evidence.push(code);
    if (version !== undefined) item.declared.add(version);
  }
  for (const { tag, url } of markup?.resolved ?? []) {
    if (url.origin !== page.origin) continue;
    const slug: string | undefined = pattern.exec(url.pathname)?.[1];
    if (slug === undefined || slug === '') continue;
    const item = entry(slug);
    if (tag !== 'script' && tag !== 'link') {
      item.evidence.push('componentImage');
      continue;
    }
    item.evidence.push('componentAsset');
    const versions = url.searchParams.getAll('ver');
    if (!versions.length) continue;
    const version: string | undefined = versions.at(0);
    if (version === undefined || versions.length !== 1 || !COMPONENT_VERSION.test(version)) item.unparsed = true;
    else if (suppress.has(version)) item.coreDefault = true;
    else item.assets.add(version);
  }
  return [...found].sort(([a], [b]) => a.localeCompare(b))
    .map(([slug, { name, evidence, ...versions }]) => detection({ kind, product: slug, name, evidence, ...versions }));
}

function inspectWordPress(markup: MarkupAnalysis | null, headers: HeaderView | undefined, page: URL): {
  readonly core: Detection | null;
  readonly releases: Set<string>;
  readonly themes: Detection[];
  readonly plugins: Detection[];
} {
  const evidence = wordpressCore(markup, headers, page);
  const xGenerator = headerText(headers, 'x-generator');
  const headerDeclaration = xGenerator !== undefined && /^wordpress(?:\s|$)/i.test(xGenerator);
  const generatorInputs: string[] = [...markup?.generators ?? []];
  if (headerDeclaration) {
    evidence.push('xGenerator');
    generatorInputs.push(xGenerator);
  }
  const versions = wordpressVersions(generatorInputs);
  const releases = new Set([...versions].filter((value): value is string => Boolean(value)));
  const suppress = new Set(releases);
  for (const { tag, url } of markup?.resolved ?? []) {
    if ((tag !== 'script' && tag !== 'link') || url.origin !== page.origin || !/\/wp-includes\//i.test(url.pathname)
      || CORE_LIBRARY_PATH.test(url.pathname)) continue;
    const values = url.searchParams.getAll('ver');
    const onlyValue: string | undefined = values.at(0);
    if (values.length === 1 && onlyValue !== undefined && COMPONENT_VERSION.test(onlyValue)) suppress.add(onlyValue);
  }
  return {
    core: evidence.length ? detection({ kind: 'cms', product: 'wordpress', name: 'WordPress', evidence, declared: versions }) : null,
    releases,
    themes: inspectComponents(markup, page, THEME_PATH, 'wordpress-theme', suppress),
    plugins: inspectComponents(markup, page, PLUGIN_PATH, 'wordpress-plugin', suppress, pluginDeclarations(markup)),
  };
}

function detectPlatforms(markup: MarkupAnalysis | null, headers: HeaderView | undefined, page: URL): Detection[] {
  const generators = markup?.generators ?? [];
  const xGenerator = headerText(headers, 'x-generator');
  const poweredBy = headerList(headerText(headers, 'x-powered-by'));
  const servers = productTokens(headerText(headers, 'server'));
  const local = (markup?.resolved ?? []).filter(({ url }) => url.origin === page.origin);
  const remoteHosts = new Set((markup?.resolved ?? []).filter(({ url }) => url.origin !== page.origin).map(({ url }) => url.hostname));
  const found: Detection[] = [];
  for (const rule of PLATFORMS) {
    const evidence: EvidenceCode[] = [];
    const declared = new Set<string | null>();
    const declare = (match: RegExpExecArray, code: EvidenceCode): void => {
      evidence.push(code);
      if (match[1] !== undefined) declared.add(versionToken(match[1], DECLARED_VERSION));
    };
    for (const content of generators) {
      const match = rule.generator?.exec(content);
      if (match) declare(match, 'generator');
    }
    if (xGenerator !== undefined && xGenerator !== '') {
      const headerMatch = rule.generator?.exec(xGenerator);
      if (headerMatch) declare(headerMatch, 'xGenerator');
    }
    for (const part of poweredBy) {
      const match = rule.poweredBy?.exec(part);
      if (match) declare(match, 'poweredBy');
    }
    const serverPattern = rule.server;
    if (serverPattern && servers.some(({ name }) => serverPattern.test(name))) evidence.push('serverToken');
    if (rule.headers !== undefined && rule.headers.some(name => headers?.[name] !== undefined)) evidence.push('productHeader');
    if (rule.meta !== undefined && rule.meta.some(marker => markup !== null && markup.markers.has(marker))) evidence.push('metaMarker');
    if (rule.markers !== undefined && rule.markers.some(marker => markup !== null && markup.markers.has(marker))) evidence.push('marker');
    if (rule.versionAttribute === true && markup !== null && markup.ngVersions.size > 0) {
      evidence.push('versionAttribute');
      for (const value of markup.ngVersions) declared.add(versionToken(value, STABLE_JS_VERSION));
    }
    if (rule.paths !== undefined && rule.paths.some(pattern => local.some(({ url }) => pattern.test(url.pathname)))) evidence.push('path');
    if (rule.genericPaths !== undefined && rule.genericPaths.some(pattern => local.some(({ url }) => pattern.test(url.pathname)))) evidence.push('genericPath');
    if (rule.hosts !== undefined && rule.hosts.some(host => remoteHosts.has(host))) evidence.push('host');
    if (evidence.length) found.push(detection({ kind: rule.kind, product: rule.id, name: rule.name, evidence, declared }));
  }
  return found;
}

/** detectServer() の戻り値。 */
interface ServerDetectionResult {
  readonly detections: Detection[];
  readonly unknown: number;
}

function detectServer(headers: HeaderView): ServerDetectionResult {
  const found = new Map<ServerProductId, { evidence: EvidenceCode[]; declared: Set<string | null> }>();
  // An oversized product header is counted as unidentified; its value is never shown.
  let unknown = ['server', 'x-powered-by'].filter(name => headers[name] === null).length;
  const note = (id: ServerProductId, code: EvidenceCode, version?: string): void => {
    let item = found.get(id);
    if (item === undefined) {
      item = { evidence: [], declared: new Set() };
      found.set(id, item);
    }
    item.evidence.push(code);
    if (version !== undefined && !VERSIONLESS_PRODUCTS.has(id)) item.declared.add(versionToken(version, DECLARED_VERSION));
  };
  for (const { name, version } of productTokens(headerText(headers, 'server'))) {
    const id = SERVER_TOKENS.get(name.toLowerCase());
    if (id !== undefined) note(id, 'serverToken', version);
    else if (!PLATFORMS.some(rule => rule.server !== undefined && rule.server.test(name))) unknown += 1;
  }
  for (const part of headerList(headerText(headers, 'x-powered-by'))) {
    const known = POWERED_BY.find(([pattern]) => pattern.test(part));
    if (known !== undefined) {
      const match = known[0].exec(part);
      note(known[1], 'poweredBy', match !== null ? match[1] : undefined);
    }
    else if (!PLATFORMS.some(rule => rule.poweredBy !== undefined && rule.poweredBy.test(part))) unknown += 1;
  }
  for (const [name, id] of SERVER_HEADERS) if (headers[name] !== undefined) note(id, 'productHeader');
  if (/^LiteSpeed$/i.test(headerText(headers, 'x-turbo-charged-by') ?? '')) note('litespeed', 'productHeader');
  for (const [name, id] of VERSION_HEADERS) {
    if (headers[name] !== undefined) note(id, 'productHeader', headerText(headers, name) ?? '');
  }
  const detections: Detection[] = [];
  for (const [id, { evidence, declared }] of found) {
    const info = SERVER_PRODUCTS.get(id);
    if (info === undefined) continue;
    detections.push(detection({ kind: info.kind, product: id, name: info.name, evidence, declared }));
  }
  return { detections: byConfidence(detections), unknown };
}

/** 確定できたライブラリ候補1件。 */
interface LibraryComponent {
  readonly name: string;
  readonly version: string;
}

/** ライブラリの手がかり1件（確定候補とは限らない）。 */
interface LibraryHint {
  readonly url: string;
  readonly name: string;
  readonly version: string;
}

/** 版や製品名が矛盾した資産参照1件。 */
interface LibraryConflict {
  readonly url: string;
  readonly name: string;
}

/** inspectLibraries() の戻り値。 */
interface LibraryInventory {
  readonly observed: string[];
  readonly unknown: number;
  readonly hasAmbiguity: boolean;
  readonly components: LibraryComponent[];
  readonly stockVersionHints: boolean;
  readonly cdnVersionHints: boolean;
  readonly hints: LibraryHint[];
  readonly conflicts: LibraryConflict[];
}

function inspectLibraries(urls: readonly URL[], page: URL, generatorVersions: ReadonlySet<string>): LibraryInventory {
  const versions = new Map<string, Set<string>>();
  const hints: LibraryHint[] = [];
  const conflicts: LibraryConflict[] = [];
  let unknown = 0;
  let stockVersionHints = false;
  let cdnVersionHints = false;
  const seen = new Set<string>();
  for (const url of urls) {
    const isStock = url.origin === page.origin && WORDPRESS_STOCK_JS.test(url.pathname);
    const versionParameters = isStock ? url.searchParams.getAll('ver') : [];
    const soleVersionParameter: string | undefined = versionParameters.length === 1 ? versionParameters.at(0) : undefined;
    const stockVersion: string | null = soleVersionParameter !== undefined && STABLE_JS_VERSION.test(soleVersionParameter)
      && !generatorVersions.has(soleVersionParameter) ? soleVersionParameter : null;
    const basename: string = url.pathname.split('/').at(-1) ?? '';
    const match = LIBRARY.exec(basename) ?? VUE_DISTRIBUTION.exec(basename);
    const library: string | undefined = match?.at(1)?.toLowerCase();
    const located = CDN_LIBRARY_PATHS.get(url.origin)?.exec(url.pathname);
    const locatedPackage: string | undefined = located?.[1];
    const packageName: string | undefined = locatedPackage !== undefined
      ? CDN_PACKAGE_ALIASES.get(locatedPackage) ?? locatedPackage : undefined;
    const locatedVersion: string | undefined = located?.at(2);
    const cdnVersion: string | null = library !== undefined && packageName === library
      && locatedVersion !== undefined && STABLE_JS_VERSION.test(locatedVersion) ? locatedVersion : null;
    const declaredVersions = new Set([match?.[2], stockVersion, cdnVersion].filter((value): value is string => Boolean(value)));
    const disagrees: boolean = declaredVersions.size > 1
      || (library !== undefined && packageName !== undefined && packageName !== library);
    const soleDeclaredVersion: string | undefined = [...declaredVersions].at(0);
    const version: string | null = declaredVersions.size === 1 && !disagrees && soleDeclaredVersion !== undefined ? soleDeclaredVersion : null;
    const name: string | undefined = library !== undefined ? NAMES[library] : undefined;
    if (name !== undefined && name !== '' && disagrees) conflicts.push({ url: url.href, name });
    if (name !== undefined && name !== '' && version !== null && version !== '') {
      hints.push({ url: url.href, name, version });
    }
    const identity = `${url.origin}${url.pathname}|${stockVersion ?? ''}`;
    if (seen.has(identity)) continue;
    seen.add(identity);
    if (!match) {
      unknown += 1;
      continue;
    }
    if (name === undefined) continue;
    let releases = versions.get(name);
    if (releases === undefined) {
      releases = new Set<string>();
      versions.set(name, releases);
    }
    stockVersionHints ||= Boolean(stockVersion);
    cdnVersionHints ||= Boolean(cdnVersion);
    releases.add(version ?? '版不明');
  }
  const observed: string[] = [];
  const components: LibraryComponent[] = [];
  for (const [name, releases] of versions) {
    if (observed.length < 24) observed.push(...[...releases].slice(0, 24 - observed.length).map(version => `${name} ${version}`));
    const soleRelease: string | undefined = [...releases].at(0);
    if (releases.size === 1 && soleRelease !== undefined && soleRelease !== '版不明') components.push({ name, version: soleRelease });
  }
  const hasAmbiguity = unknown > 0 || [...versions.values()].some(releases => releases.size > 1 || releases.has('版不明'));
  const unambiguous = new Set(components.map(({ name }) => name));
  return { observed, unknown, hasAmbiguity, components, stockVersionHints, cdnVersionHints,
    hints: hints.filter(({ name }) => unambiguous.has(name)), conflicts };
}

/** 診断項目の共通仕様（ID・分類・出典・基準・推奨）。 */
interface CheckSpec {
  readonly id: string;
  readonly title: string;
  readonly category: string;
  readonly scoreable?: boolean;
  readonly status?: string;
  readonly source?: string;
  readonly criterion?: string;
  readonly evidence?: string;
  readonly recommendation?: string;
  readonly verify?: string;
  readonly observedValue?: string;
}

/** このモジュールが出す診断項目。仕様に判定結果と詳細を足した形。 */
interface PublicCheck extends CheckSpec {
  readonly status?: string;
  readonly evidenceLevel?: string | undefined;
  readonly sourceUrl?: string | undefined;
  readonly detections?: readonly Detection[] | readonly InlineSecretDetection[];
  readonly components?: readonly LibraryComponent[];
  readonly conflicts?: readonly ConflictRecord[];
  readonly metrics?: Readonly<Record<string, number>>;
  readonly candidateOnly?: boolean;
  readonly confirmedVulnerability?: boolean;
  readonly severity?: string;
  readonly confidence?: string;
  readonly analysis?: string;
  readonly [key: string]: unknown;
}

const UNVERIFIED_CVE: CheckSpec = {
  id: 'cve-correlation', title: '既知の脆弱性との照合', category: 'cve', status: 'unverified',
  observedValue: '照合していません。',
  source: '配布・利用条件を確認済みのアドバイザリー未設定',
  criterion: '製品名、実際のバージョン、公式アドバイザリーの影響範囲がそろった場合に照合します。',
  evidence: '公開 HTML 内のファイル名だけでは、稼働中のバージョンや脆弱性の有無は確定できません。',
  recommendation: '管理者が依存関係一覧と提供元のアドバイザリーを確認してください。',
  verify: '構成台帳の確定バージョンを影響範囲と照合します。',
};
const CMS: CheckSpec = {
  id: 'cms', title: 'CMS・サイト構築基盤の公開情報', category: 'cms',
  source: '公開ルートの HTML にある generator メタタグ・link 要素・要素属性・同一オリジンの静的資産参照と、診断に渡された応答ヘッダー',
  criterion: '製品の宣言（generator メタタグ、X-Generator）、製品固有の応答ヘッダー・同一オリジンの製品固有パス、製品固有の要素属性・link 要素、汎用的な製品パス・製品の配信元ホストを照合します。'
    + '確度は宣言を「高」、製品固有の構造を「中」、配信元ホストなどの間接的な手がかりを「低」とし、独立した種類の根拠がそろうと1段上げます。'
    + '版は宣言された表記だけを候補とし、複数の値や解釈できない表記は確定しません。',
  recommendation: 'CMS・テーマ・プラグイン・フレームワークの製品と版を管理画面や構成台帳で確認してください。',
  verify: '公開ルートの手がかりと、管理者が確認した構成台帳を照合します。',
};
const WP_THEMES: CheckSpec = {
  id: 'wp-themes', title: 'WordPress テーマの手がかり', category: 'cms',
  source: '公開ルートの HTML にある同一オリジンの静的資産参照',
  criterion: 'wp-content/themes に続く英小文字・数字・ハイフン・アンダースコアのディレクトリ名を拾います。親テーマと子テーマが並ぶ場合があり、有効なテーマは判定しません。'
    + 'スクリプトとスタイルシートの ver に矛盾のない数値の版表記があれば資産の版候補とし、WordPress 本体の版と同じ値は版として扱いません。',
  evidence: '公開ルートの静的参照からの推定です。ver は資産のキャッシュ更新にも使われます。有効なテーマとテーマの実際の版は未確認です。',
  recommendation: 'WordPress の管理画面や構成台帳でテーマと版を確認してください。',
  verify: '公開ルートの参照を管理者が確認したテーマ一覧と照合します。',
};
const WP_PLUGINS: CheckSpec = {
  id: 'wp-plugins', title: 'WordPress プラグインの手がかり', category: 'cms',
  source: '公開ルートの HTML にある同一オリジンの静的資産参照と、プラグインが出力する generator メタタグ・構造化データの class',
  criterion: 'wp-content/plugins に続く英小文字・数字・ハイフン・アンダースコアのディレクトリ名と、プラグイン固有の generator の宣言・構造化データの class を拾います。'
    + '版は generator の宣言か、スクリプトとスタイルシートの ver に矛盾のない数値の表記を候補とし、WordPress 本体の版と同じ ver は版として扱いません。',
  evidence: '公開ルートの静的参照と宣言からの推定です。ver は資産のキャッシュ更新にも使われます。導入・有効化の有無とプラグインの実際の版は未確認です。',
  recommendation: 'WordPress の管理画面や構成台帳でプラグインと版を確認してください。',
  verify: '公開ルートの参照を管理者が確認したプラグイン一覧と照合します。',
};
const JS: CheckSpec = {
  id: 'js-inventory', title: '公開 JavaScript のライブラリ名とバージョンの手がかり', category: 'js',
  source: '公開ルートの HTML に明記された script src のファイル名・配布パス',
  criterion: '既知のファイル名、同一オリジンの WordPress 標準 jQuery パスにある単一の ver 値、対応 CDN で配布元のパッケージ名とファイル名が一致する完全な固定バージョンを版候補とします。矛盾する版は確定しません。',
  recommendation: '依存関係一覧やロックファイルで実際のライブラリ名・バージョンを確認してください。',
  verify: '管理者が確定した製品名・版と、公開ページの参照を照合します。',
};
const EXTERNAL_SCRIPTS: CheckSpec = {
  id: 'external-scripts', title: '外部スクリプトの静的参照', category: 'external',
  source: '公開ルートの HTML にある script src',
  criterion: '解決できた認証情報のない HTTP(S) 参照のうち、ページとスキーム・ホスト・ポートのいずれかが異なる参照をタグ単位で数えます。',
  evidence: 'HTML から読み取れた静的な参照に限ります。実際の読み込み、転送、動的に追加されたスクリプトは未確認です。',
  recommendation: '外部スクリプトの提供元と用途を棚卸しし、不要な参照を削除してください。',
};
const MIXED: CheckSpec = {
  id: 'mixed-content', title: '暗号化されていないコンテンツの参照', category: 'mixed',
  source: '公開ルートの HTML に記載された script・img・iframe・audio・video・source の src、img・picture 内 source の srcset、スタイルシートの href',
  criterion: 'HTTPS ページ上の静的な資産参照のうち、HTTP のオリジンとパスの組み合わせを重複を除いて数えます。',
  recommendation: 'HTTP で指定している資産を HTTPS URL または安全な相対 URL に変更してください。',
  verify: '再診断で HTTP 参照がなくなったことと、ブラウザで対象資産が読み込まれることを確認します。',
};
// 静的なページ属性の所見（B-class recall）。いずれも採点には含めない（scoreable: false）。
// 詳細診断でのみ表示され、簡易診断では web-mode-policy の対象外として除外されます。
const STATIC_PAGE_SOURCE = '公開ルートの HTML（静的解析。スクリプトは実行していません）';
const INLINE_HANDLERS: CheckSpec = {
  id: 'inline-event-handlers', title: 'インラインイベントハンドラ属性', category: 'js', scoreable: false,
  source: STATIC_PAGE_SOURCE,
  criterion: '要素の on で始まるイベント属性（onclick など）を数えます。template 要素の中は対象外です。属性値の内容は表示しません。',
  recommendation: 'インラインのイベント属性を外部スクリプトへ移し、提供元と用途を棚卸ししてください。CSP の script-src-attr で制限することも検討してください。',
  verify: '再診断で件数を確認し、ブラウザーで対象の動作が引き続き行われることを確認してください。',
};
const INLINE_SCRIPTS: CheckSpec = {
  id: 'inline-scripts', title: 'インラインスクリプト', category: 'js', scoreable: false,
  source: STATIC_PAGE_SOURCE,
  criterion: 'src のない実行可能な script 要素を数えます。application/json などの実行されない type は除き、template 要素の中は対象外です。コードの中身は表示しません。',
  recommendation: 'インラインスクリプトを外部ファイルへ移し、提供元と用途を棚卸ししてください。CSP の script-src で許可範囲を制限します。',
  verify: '再診断で件数を確認し、ブラウザーで対象の動作が引き続き行われることを確認してください。',
};
const TARGET_BLANK: CheckSpec = {
  id: 'target-blank-noopener', title: 'target="_blank" リンクの rel', category: 'other', scoreable: false,
  source: STATIC_PAGE_SOURCE,
  criterion: 'target="_blank" のリンクで、rel に noopener も noreferrer も含まれないものを数えます。現在のブラウザーは target="_blank" に noopener を暗黙に付与するため影響は限定的ですが、確認項目として示します。',
  recommendation: 'target="_blank" のリンクには rel="noopener" を指定してください（noreferrer も可）。',
  verify: '再診断で件数を確認してください。',
};
const IMG_ALT: CheckSpec = {
  id: 'img-alt', title: '画像の代替テキスト（alt）', category: 'other', scoreable: false,
  source: STATIC_PAGE_SOURCE,
  criterion: 'img 要素で alt 属性がないものと、alt が空のものを別々に数えます。空の alt の画像が role="presentation"・role="none"・aria-hidden="true" のいずれかで装飾用と明示されている場合は要確認に数えません。明示のない空の alt は要確認として示し、採点には含めません。',
  recommendation: '意味のある画像には内容を表す alt を指定し、装飾用画像の空の alt は用途を確認してください。',
  verify: '再診断で件数を確認してください。',
};
const IMG_SIZE: CheckSpec = {
  id: 'img-size', title: '画像の表示サイズ指定（width・height）', category: 'other', scoreable: false,
  source: STATIC_PAGE_SOURCE,
  criterion: 'img 要素で width または height のどちらかが指定されていない（または空の）ものを数えます。CSS でサイズを指定している場合は、この項目で要確認となり得ます。採点には含めません。',
  recommendation: '画像には width と height を指定し、レイアウトのずれを抑えてください。CSS で指定する場合はその意図を確認してください。',
  verify: '再診断で件数を確認し、ブラウザーで表示が崩れていないことを確認してください。',
};
const PASSWORD_AUTOCOMPLETE: CheckSpec = {
  id: 'password-autocomplete', title: 'パスワード入力欄の autocomplete', category: 'other', scoreable: false,
  source: STATIC_PAGE_SOURCE,
  criterion: 'type="password" の入力欄で autocomplete 属性がない（または空の）ものを数えます。値が current-password や new-password に適しているかは判定しません。',
  recommendation: 'パスワード入力欄には autocomplete="current-password"（登録フォームでは new-password）を指定してください。',
  verify: '再診断で件数を確認してください。',
};
const META_DESCRIPTION: CheckSpec = {
  id: 'meta-description', title: 'meta description の宣言', category: 'other', scoreable: false,
  source: STATIC_PAGE_SOURCE,
  criterion: '公開ページの HTML に、空でない content を持つ <meta name="description"> があるかを確認します。content が空（または属性がない）場合は宣言なしとして扱います。内容の品質は判定しません。',
  recommendation: 'ページの内容を表す meta description を指定してください。',
  verify: '再診断で宣言の有無を確認してください。',
};
const META_VIEWPORT: CheckSpec = {
  id: 'meta-viewport', title: 'viewport メタタグの宣言', category: 'other', scoreable: false,
  source: STATIC_PAGE_SOURCE,
  criterion: '公開ページの HTML に <meta name="viewport"> があるかを確認します。content の内容は判定しません。',
  recommendation: 'モバイル表示に対応するため viewport メタタグを指定してください。',
  verify: '再診断で宣言の有無を確認してください。',
};
const HTML_LANG: CheckSpec = {
  id: 'html-lang', title: 'html 要素の lang 属性', category: 'other', scoreable: false,
  source: STATIC_PAGE_SOURCE,
  criterion: 'html 要素に空でない lang 属性があるかを確認します。Content-Language ヘッダーはこの項目では評価しません。',
  recommendation: 'ページの言語を表す lang 属性を html 要素に指定してください。',
  verify: '再診断で宣言の有無を確認してください。',
};
const DOCUMENT_CHARSET: CheckSpec = {
  id: 'document-charset', title: '文字コードの宣言', category: 'other', scoreable: false,
  source: STATIC_PAGE_SOURCE,
  criterion: '文字コードの宣言を、本文先頭の BOM（WHATWG の encoding determination で最優先とされる宣言）、先頭 1024 バイト以内の meta の charset 属性または http-equiv="Content-Type" の charset、あるいは応答ヘッダー Content-Type の charset パラメータのいずれかで判定します。'
    + 'ベンチマークの ground truth は meta のみを条件とするため、ヘッダーで宣言されているページでは ground truth と異なる判定になります（意図的な相違として記録します）。',
  recommendation: 'meta の charset 宣言を先頭に置くか、Content-Type ヘッダーで文字コードを明示してください。',
  verify: '再診断で宣言の有無と、ブラウザーでの文字化けがないことを確認してください。',
};
const INLINE_SECRETS: CheckSpec = {
  id: 'inline-script-secrets', title: 'インラインスクリプト中の機密候補', category: 'js', scoreable: false,
  source: '公開ルートの HTML（静的解析。スクリプトは実行していません）のインラインスクリプト本文に対する静的解析',
  criterion: 'src のない実行可能なインラインスクリプト本文を、外部資産と同じ機密候補パターンで静的解析し、候補をマスク済みで記録します。候補は確定した漏洩ではなく、公開鍵・テスト値・コメント中の文字列も含み得ます。実行されない script（application/json など）と template 内は対象外です。平文は表示しません。',
  recommendation: '候補箇所の文脈を確認し、実際の機密が含まれていれば提供元で差し替え・削除してください。',
  verify: '提供元の管理台帳で該当箇所を確認し、再診断で候補が消えたことを確認してください。',
};
const PAGE_SIGNAL_SPECS: readonly CheckSpec[] = [
  INLINE_HANDLERS, INLINE_SCRIPTS, TARGET_BLANK, IMG_ALT, IMG_SIZE,
  PASSWORD_AUTOCOMPLETE, META_DESCRIPTION, META_VIEWPORT, HTML_LANG, DOCUMENT_CHARSET,
  INLINE_SECRETS,
];

/** インラインスクリプト中の機密候補1件（マスク済み）。 */
interface InlineSecretDetection {
  readonly kind: string;
  readonly scriptIndex: number;
  readonly line: number;
  readonly maskedValue: string;
}

/** inlineSecretScan() の戻り値。 */
interface InlineSecretScanResult {
  readonly scanned: number;
  readonly unscanned: number;
  readonly detections: InlineSecretDetection[];
}

// Inline bodies reuse the fetched-asset secret scan. Only masked candidates leave
// this function; variable names (key) are dropped, mirroring asset-secret-masking.
function inlineSecretScan(signals: PageSignals): InlineSecretScanResult {
  const bodies: readonly string[] = signals.inlineBodies;
  const detections: InlineSecretDetection[] = [];
  bodies.forEach((body, index) => {
    for (const candidate of findPossibleSecrets(body)) {
      detections.push({
        kind: candidate.kind, scriptIndex: index + 1, line: candidate.line,
        maskedValue: candidate.maskedValue,
      });
    }
  });
  return {
    scanned: bodies.length,
    unscanned: Number.isInteger(signals.inlineUnscanned) ? signals.inlineUnscanned : 0,
    detections,
  };
}

function pageSignalChecks(markup: MarkupAnalysis, headerCharset: boolean): PublicCheck[] {
  const s = markup.signals;
  const declaration = (spec: CheckSpec, present: boolean, label: string): PublicCheck => ({
    ...spec, status: present ? 'observed' : 'missing',
    observedValue: present ? `${label}の宣言を確認しました。` : `${label}の宣言を確認できませんでした。`,
    evidence: present ? '静的解析で確認しました。' : '静的解析で宣言を確認できませんでした。',
  });
  return [
    {
      ...INLINE_HANDLERS, status: s.handlers ? 'review' : 'observed',
      observedValue: `インラインイベントハンドラ属性 ${String(s.handlers)} 件`,
      evidence: 'HTML のイベント属性だけを確認しました。属性値の内容と実行結果は扱っていません。',
      metrics: { handlers: s.handlers },
    },
    {
      ...INLINE_SCRIPTS, status: s.inlineScripts ? 'review' : 'observed',
      observedValue: `インラインスクリプト ${String(s.inlineScripts)} 件` + (s.inertScripts ? ` ／ 実行されない script ${String(s.inertScripts)} 件` : ''),
      evidence: 'HTML の script 要素だけを確認しました。コードの中身と実行結果は扱っていません。',
      metrics: { inlineScripts: s.inlineScripts, inertScripts: s.inertScripts },
    },
    {
      ...TARGET_BLANK,
      status: !s.targetBlank ? 'not-applicable' : (s.targetBlankMissing ? 'review' : 'observed'),
      observedValue: !s.targetBlank ? 'target="_blank" のリンクはありません。'
        : `rel に noopener・noreferrer のない target="_blank" リンク ${String(s.targetBlankMissing)} 件（target="_blank" ${String(s.targetBlank)} 件中）`,
      evidence: 'HTML のリンク属性だけを確認しました。ブラウザーの暗黙の noopener 付与と、実行時のリンクは未確認です。',
      metrics: { targetBlank: s.targetBlank, missing: s.targetBlankMissing },
    },
    {
      ...IMG_ALT,
      status: !s.images ? 'not-applicable' : (s.imgAltMissing || s.imgAltEmpty ? 'review' : 'observed'),
      observedValue: !s.images ? '画像はありません。'
        : `alt 属性なし ${String(s.imgAltMissing)} 件 ／ 空の alt ${String(s.imgAltEmpty)} 件${s.imgAltDecorative ? ` ／ 装飾用宣言のある空 alt ${String(s.imgAltDecorative)} 件（要確認対象外）` : ''}（画像 ${String(s.images)} 件中）`,
      evidence: 'HTML の alt 属性だけを確認しました。代替テキストの内容の適切さは判定していません。明示的に装飾用と宣言された画像は要確認に数えていません。',
      metrics: { images: s.images, missing: s.imgAltMissing, empty: s.imgAltEmpty },
    },
    {
      ...IMG_SIZE,
      status: !s.images ? 'not-applicable' : (s.imgSizeMissing ? 'review' : 'observed'),
      observedValue: !s.images ? '画像はありません。'
        : `width・height の指定がない画像 ${String(s.imgSizeMissing)} 件（画像 ${String(s.images)} 件中）`,
      evidence: 'HTML の width・height 属性だけを確認しました。CSS によるサイズ指定や実際の表示サイズは未確認です。',
      metrics: { images: s.images, missing: s.imgSizeMissing },
    },
    {
      ...PASSWORD_AUTOCOMPLETE,
      status: !s.passwordInputs ? 'not-applicable' : (s.passwordAutocompleteMissing ? 'review' : 'observed'),
      observedValue: !s.passwordInputs ? 'パスワード入力欄はありません。'
        : `autocomplete のないパスワード入力欄 ${String(s.passwordAutocompleteMissing)} 件（パスワード入力欄 ${String(s.passwordInputs)} 件中）`,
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
      status: s.hasBom || s.hasCharsetMeta || headerCharset ? 'observed' : 'missing',
      observedValue: s.hasBom ? '本文先頭の BOM で文字コードの宣言を確認しました（meta・ヘッダーより優先される宣言です）。'
        : s.hasCharsetMeta ? 'meta 要素で文字コードの宣言を確認しました。'
        : headerCharset ? '応答ヘッダー Content-Type の charset で宣言を確認しました（meta なし）。'
          : 'meta 要素にも Content-Type ヘッダーにも文字コードの宣言を確認できませんでした。',
      evidence: s.hasBom || s.hasCharsetMeta || headerCharset
        ? '静的解析と応答ヘッダーで確認しました。本文の実際の文字コードは未確認です。'
        : '静的解析と応答ヘッダーで宣言を確認できませんでした。本文の実際の文字コードは未確認です。',
    },
    inlineSecretsCheck(s),
  ];
}

function inlineSecretsCheck(s: PageSignals): PublicCheck {
  const { scanned, unscanned, detections } = inlineSecretScan(s);
  const shown = detections.slice(0, MAX_INLINE_SECRET_DETECTIONS);
  const metrics: Record<string, number> = { inlineScripts: s.inlineScripts, scanned, unscanned, candidates: detections.length };
  if (!scanned && !unscanned) {
    return {
      ...INLINE_SECRETS, status: 'not-applicable', candidateOnly: true, confirmedVulnerability: false,
      detections: [], metrics,
      observedValue: 'インラインスクリプトはありません。機密候補の解析対象はありません。',
      evidence: '実行可能なインラインスクリプトがなかったため、機密候補の解析は対象外です。外部資産は別項目で確認します。',
    };
  }
  return {
    ...INLINE_SECRETS,
    status: detections.length ? 'review' : (unscanned ? 'unverified' : 'observed'),
    candidateOnly: true, confirmedVulnerability: false,
    detections: shown, metrics,
    observedValue: [
      `インラインスクリプト ${String(scanned)} 件を解析`,
      `機密候補 ${String(detections.length)} 件（平文は含めません）${detections.length > shown.length ? `（先頭 ${String(shown.length)} 件を表示）` : ''}`,
      ...(unscanned ? [`未解析 ${String(unscanned)} 件（上限超過または閉じタグなし）`] : []),
    ].join(' ／ '),
    evidence: detections.length
      ? 'マスクは保守的な文字列置換であり、実際の秘密かどうかは未確認です。出現は候補にすぎず、脆弱性と断定できません。平文は含めません。'
      : 'インラインスクリプト本文の静的解析です。外部資産や動的に追加されたスクリプトは未確認です。',
  };
}

const SERVER: CheckSpec = {
  id: 'server-software', title: 'Web サーバー・配信経路の公開情報', category: 'server', scoreable: false,
  source: '対象ホストの公開 HTTPS ルートの応答ヘッダー（Server、X-Powered-By、製品固有のヘッダー）',
  criterion: 'Server・X-Powered-By の製品表記と製品固有の応答ヘッダーを既知の製品の一覧と照合します。版は数値の表記だけを候補とします。'
    + 'CDN・プロキシの表記は配信経路の手がかりとして扱い、配信元サーバーの製品とはみなしません。一覧にない表記は件数だけを示し、値は表示しません。',
  recommendation: '応答ヘッダーで公開する製品名・版が必要か確認し、不要な表示は Web サーバーや CDN の設定で抑止してください。',
  verify: '設定変更後に同じ対象ホストを再診断し、応答ヘッダーの製品表記を確認します。',
};
const SERVER_PRODUCTS_ONLY: CheckSpec = { ...SERVER, title: 'Web サーバー・実行環境の公開情報' };
const DELIVERY: CheckSpec = {
  ...SERVER, id: 'delivery-infrastructure', title: 'CDN・プロキシ・ホスティングの手がかり',
  criterion: '公開応答に現れる既知の CDN・プロキシ・ホスティングの製品表記を、配信経路の手がかりとして記録します。',
};
const FRAMEWORK: CheckSpec = {
  ...CMS, id: 'web-framework', title: 'Web フレームワークの手がかり', scoreable: false,
  criterion: '公開 HTML の製品固有構造、資産パス、応答ヘッダーの製品表記からフレームワークの候補を記録します。'
    + '版を示す宣言に矛盾がある場合は版未確認とします。',
};
const DELIVERY_KINDS: ReadonlySet<string> = new Set(['cdn', 'hosting']);
const NO_HTML: Readonly<{ observedValue: string; evidence: string }> = { observedValue: 'HTML 本文を確認できませんでした。', evidence: '公開ページの HTML が未取得、空、または解析上限を超えています。' };

function cmsCheck(markup: MarkupAnalysis | null, products: readonly Detection[], spec: CheckSpec = CMS, conflicts: readonly ConflictRecord[] = []): PublicCheck {
  if (products.length) {
    // Mirror web-cms-bridge convertCmsResultToWebCheck: a conflict record
    // leaves the check unverified (detections remain listed as candidates).
    const labels = [...new Set(conflicts.map(item => item.reason === 'competing-cms'
      ? '複数のCMS候補の競合' : '宣言版の矛盾'))];
    return {
      ...spec, status: conflicts.length ? 'unverified' : 'observed', evidenceLevel: 'inferred',
      detections: products, ...(conflicts.length ? { conflicts } : {}),
      observedValue: products.map(describeProduct).join(' ／ '),
      evidence: '公開情報の宣言・構造と整合する手がかりです。稼働中の構成と版は未確認で、宣言の書き換えや移行後の残存の場合もあります。'
        + (markup ? '' : 'HTML 本文は確認できていません。')
        + (conflicts.length ? ` 矛盾（${labels.join('、')}）があるため、該当する製品の版と確度は未確認として残します。` : ''),
    };
  }
  if (!markup) return { ...spec, ...NO_HTML, status: 'unverified', detections: [] };
  return {
    ...spec, status: 'unverified', detections: [], observedValue: '今回の公開情報から該当の手がかりを確認できませんでした。',
    evidence: 'CMS やフレームワークは公開 HTML や応答ヘッダーに識別情報を出さない場合があります。',
  };
}

function componentCheck(spec: CheckSpec, markup: MarkupAnalysis | null, items: readonly Detection[], limit: number, exclusive: Detection | undefined): PublicCheck {
  if (items.length) {
    const shown = items.slice(0, limit);
    return {
      ...spec, status: 'observed', evidenceLevel: 'inferred', detections: shown,
      observedValue: `${String(items.length)} 件の候補。${shown.map(describeComponent).join('、')}${items.length > limit ? `（先頭 ${String(limit)} 件を表示）` : ''}`,
    };
  }
  if (!markup) return { ...spec, ...NO_HTML, status: 'unverified', detections: [] };
  if (exclusive) {
    return {
      ...spec, status: 'not-applicable', detections: [],
      observedValue: `公開ルートから WordPress 以外の基盤（${exclusive.name ?? ''}）を識別しました。`,
      evidence: 'WordPress の手がかりがなく、別の CMS・サイト作成サービスを高い確度で識別したため対象外とします。',
    };
  }
  return { ...spec, status: 'unverified', detections: [], observedValue: '今回の HTML から該当の手がかりを確認できませんでした。' };
}

function serverCheck(result: ServerDetectionResult | undefined, spec: CheckSpec = SERVER): PublicCheck {
  if (!result) {
    return {
      ...spec, status: 'unverified', detections: [], observedValue: '応答ヘッダーの製品表記は今回の入力に含まれていません。',
      evidence: '診断に応答ヘッダーを渡していないため、Web サーバー・配信経路の製品と版は未確認です。',
    };
  }
  const { detections, unknown } = result;
  const unidentified = unknown ? [`識別できない製品表記 ${String(unknown)} 件`] : [];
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
      + (detections.some(({ version }) => version !== null && version !== '') ? '応答ヘッダーで版の表記を公開しています。' : ''),
  };
}

type ScriptReferencesFn = (urls: string[], hints: readonly LibraryHint[], conflicts: readonly LibraryConflict[]) => void;
type StyleReferencesFn = (urls: string[]) => void;

function markupChecks(markup: MarkupAnalysis | null, page: URL, releases: ReadonlySet<string>, onScriptReferences?: ScriptReferencesFn, onStyleReferences?: StyleReferencesFn, headerCharset = false): PublicCheck[] {
  if (!markup) return [...[JS, EXTERNAL_SCRIPTS, MIXED], ...PAGE_SIGNAL_SPECS].map(check => ({ ...check, ...NO_HTML, status: 'unverified' }));
  const { resolved, unresolvedAssets, unresolvedScripts } = markup;
  const scripts = resolved.filter(({ tag }) => tag === 'script');
  const scriptUrls = scripts.filter(({ foreign }) => foreign !== true).map(({ url }) => url);
  const inventory = inspectLibraries(scriptUrls, page, releases);
  if (onScriptReferences) {
    const preloads = markup.resolvedScriptPreloads;
    const preloadConflicts = inspectLibraries(preloads, page, releases).conflicts;
    onScriptReferences([...scriptUrls, ...preloads].map(({ href }) => href), inventory.hints,
      [...inventory.conflicts, ...preloadConflicts]);
  }
  if (onStyleReferences) {
    const styleUrls = resolved.filter(({ tag }) => tag === 'link')
      .filter(({ foreign }) => foreign !== true).map(({ url }) => url);
    onStyleReferences(styleUrls.map(({ href }) => href));
  }
  // Only the origin is needed by scanHtml to classify the references.
  const originMarkup = scripts.map(({ url: { origin } }) => `<script src="${origin.replaceAll('&', '&amp;').replaceAll('"', '&quot;')}">`).join('\n');
  const { externalScripts } = scanHtml(originMarkup, page.href);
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
        ...(inventory.conflicts.length ? [`製品名や版表記が矛盾した資産参照 ${String(inventory.conflicts.length)} 件（未確認）`] : []),
        ...(inventory.unknown ? [`識別できなかった静的参照 ${String(inventory.unknown)} 件`] : []),
      ].join('。'),
      evidence: (inventory.cdnVersionHints ? '公開 HTML のファイル名・固定 CDN 配布パスからの推定です。'
        : '公開 HTML のファイル名・資産参照からの推定です。')
        + 'ファイルの実体、依存関係、動的読み込みは未確認です。',
    },
    {
      ...EXTERNAL_SCRIPTS, status: unresolvedScripts ? 'unverified' : 'observed',
      observedValue: `外部オリジンへの静的参照 ${String(externalScripts.length)} 件（${String(externalOrigins)} オリジン）`
        + (unresolvedScripts ? ` ／ 未解析 ${String(unresolvedScripts)} 件` : ''),
    },
    {
      ...MIXED, status: mixed ? 'review' : (unresolvedAssets ? 'unverified' : 'observed'),
      observedValue: `確認した静的な HTTP 参照 ${String(mixed)} 件` + (unresolvedAssets ? ` ／ 未解析 ${String(unresolvedAssets)} 件` : ''),
      evidence: mixed ? '静的 HTML に HTTP の資産参照があります。ブラウザが実際に読み込んだかは未確認です。'
        : (unresolvedAssets ? '解析できなかった資産参照があるため、HTTP 参照の有無を判定できません。'
          : '解析した静的参照に HTTP はありません。CSS 内部や JavaScript による動的な読み込み、ブラウザが実際に選んだ画像は未確認です。'),
    },
    ...pageSignalChecks(markup, headerCharset),
  ];
}

/** inspectPublicHtml() のオプション。 */
export interface InspectPublicHtmlOptions {
  readonly target?: string;
  readonly headers?: unknown;
  readonly onScriptReferences?: ScriptReferencesFn;
  readonly onStyleReferences?: StyleReferencesFn;
  readonly separateInfrastructure?: boolean;
}

// The optional reference callback keeps raw URLs out of the returned checks.
export function inspectPublicHtml(html: unknown, { target, headers, onScriptReferences, onStyleReferences, separateInfrastructure = false }: InspectPublicHtmlOptions = {}): PublicCheck[] {
  const view = normalizeHeaders(headers);
  const server: ServerDetectionResult | undefined = view ? detectServer(view) : undefined;
  const servers: PublicCheck[] = separateInfrastructure ? [
    serverCheck(server && { ...server, detections: server.detections.filter(({ kind }) => !DELIVERY_KINDS.has(kind)) }, SERVER_PRODUCTS_ONLY),
    serverCheck(server && { detections: server.detections.filter(({ kind }) => DELIVERY_KINDS.has(kind)), unknown: 0 }, DELIVERY),
  ] : [serverCheck(server)];
  const usable = typeof html === 'string' && bufferByteLength(html, 'utf8') <= MAX_HTML && Boolean(html.trim());
  if (!usable && !view) {
    return [
      ...[CMS, WP_THEMES, WP_PLUGINS, JS, EXTERNAL_SCRIPTS, MIXED, ...PAGE_SIGNAL_SPECS].map(check => ({ ...check, ...NO_HTML, status: 'unverified' })),
      ...(separateInfrastructure ? [cmsCheck(null, [], FRAMEWORK)] : []),
      ...servers, { ...UNVERIFIED_CVE },
    ];
  }
  const page = new URL(target ?? '');
  const markup: MarkupAnalysis | null = usable && typeof html === 'string' ? analyzeMarkup(html, page) : null;
  const wordpress = inspectWordPress(markup, view, page);
  const platforms = detectPlatforms(markup, view, page);
  const found = byConfidence([wordpress.core, ...platforms].filter((item): item is Detection => Boolean(item)));
  const versionRecords = versionConflictRecords(found);
  const records: ConflictRecord[] = [...competingPlatforms(found), ...versionRecords]
    .sort((left, right) => left.reason.localeCompare(right.reason)
      || left.productIds.join(',').localeCompare(right.productIds.join(',')));
  const products = byConfidence(found);
  const conflictsFor = (subset: readonly Detection[]): ConflictRecord[] => {
    const ids = new Set(subset.map(item => item.product));
    return records.filter(record => record.productIds.some(id => ids.has(id)));
  };
  const exclusive = !wordpress.core ? products.find(item => EXCLUSIVE_KINDS.has(item.kind) && item.confidence === 'high') : undefined;
  const cmsProducts = separateInfrastructure ? products.filter(({ kind }) => kind !== 'framework') : products;
  const frameworkProducts = separateInfrastructure ? products.filter(({ kind }) => kind === 'framework') : [];
  return [
    ...(separateInfrastructure ? [
      cmsCheck(markup, cmsProducts, CMS, conflictsFor(cmsProducts)),
      cmsCheck(markup, frameworkProducts, FRAMEWORK, conflictsFor(frameworkProducts)),
    ] : [cmsCheck(markup, products, CMS, conflictsFor(products))]),
    componentCheck(WP_THEMES, markup, wordpress.themes, MAX_THEME_HINTS, exclusive),
    componentCheck(WP_PLUGINS, markup, wordpress.plugins, MAX_PLUGIN_HINTS, exclusive),
    ...markupChecks(markup, page, wordpress.releases, onScriptReferences, onStyleReferences,
      /charset\s*=/i.test(headerText(view, 'content-type') ?? '')),
    ...servers,
    { ...UNVERIFIED_CVE },
  ];
}

// For a HEAD-only path that has response headers but no HTML body.
export function inspectResponseHeaders(headers: unknown): PublicCheck {
  const view = normalizeHeaders(headers);
  return serverCheck(view ? detectServer(view) : undefined);
}

// Error-response disclosure (candidate-only, never scoreable). Pure over the
// already-received root 4xx/5xx snippet: structural marker classes only, so
// prose about errors cannot fire. No path probing, no subpage/asset bodies,
// no body excerpts in the row — status, class names and counts only.
// One combined JS frame pattern counts each frame once: a paren frame also
// satisfies the bare shape, so summing two counts double-counts it, while
// taking the max undercounts a paren frame whose path contains a space
// (the bare shape cannot cross it) beside a bare frame. The paren shape
// allows spaces in the path and before the parenthesis.
const JS_FRAME = /(?:^|\n)[ \t]*at\s+(?:[\w$.<> ]*\([^()\n]*:\d+:\d+\)|\S*?[^\d\s:]\S*:\d+:\d+)/g;
const JAVA_FRAME = /(?:^|\n)[ \t]*at\s+[\w.$]+\([\w.$]+\.java:\d+\)/g;
const JAVA_CAUSED_BY = /Caused by:\s*[\w.$]+(?:Exception|Error)\b/;
const RUBY_FRAME = /:\d+:in\s+['"`]/g;
const PYTHON_HEADER = /Traceback \(most recent call last\)/;
const PYTHON_FRAME = /File "[^"]+", line \d+/;
const PYTHON_FRAME_ALL = /File "[^"]+", line \d+/g;
const PHP_FATAL = /Fatal error:/;
const PHP_TRACE = /Stack trace:/;
const PHP_FRAME = /#\d+\s+\S+\s+.*\(\) called at/;
const PHP_FRAME_ALL = /#\d+\s+\S+(?:\([^()\n]*\):|\s+.*\(\) called at)/g;
// A banner token beside a single weak signal (one exception-class line, one
// .php file:line mention, or one generic "Stack trace:" mention) is a docs
// or prose shape, not a debug page. A banner therefore needs >= 2 distinct
// real frames OR >= 2 independent chrome signals (exception class line,
// trace heading, file:line frame header, PIN prompt form). The PIN prompt
// needs prompt-form context: an enter instruction, a pin input element, or
// a "PIN:" label form. Digit or "code" prose beside "Debugger PIN" is not
// a prompt form and must not fire.
const EXCEPTION_LINE = /[\w.\\]+(?:Exception|Error)\s*:/;
const PIN_INPUT = /<input[^>\n]*\bpin\b/i;
const PIN_ENTER = /\b(?:enter|input|provide|submit)\b[^\n]{0,40}\bPIN\b/i;
const PIN_LABEL = /\bPIN\s*:/i;
const PHP_CHROME = /\.php(?::\d+|\s+line\s+\d+|\s*\(\d+\))/i;
const RUBY_FRAME_ONCE = /:\d+:in\s+['"`]/;
const TRACE_HEADING = /Stack trace\s*:|Traceback \(most recent call last\)|Application Trace|Framework Trace/;
const DJANGO_TECH_SENTENCE = /You're seeing this error because you have DEBUG\s*=\s*True/;
const DJANGO_VERSION_LINE = /Django Version\s*:\s*\d+(?:\.\d+)+/;
const PYTHON_VERSION_LINE = /Python Version\s*:\s*\d+(?:\.\d+)+/;
const DJANGO_TECH_TITLE = /(?:[\w.]+(?:Exception|Error)\s+at\s+\/|Page not found at\s+\/)/;
const ASPNET_SENTENCE = /An unhandled exception occurred during the execution of the current web request/;
const ASPNET_YELLOW = /yellow\s*screen|background(?:-color)?\s*:\s*#ffff|bgcolor\s*=\s*"?#?ffff/i;
const ASPNET_VERSION = /Version Information\s*:|ASP\.NET Version\s*:|Microsoft \.NET Framework Version\s*:/i;
const ASPNET_EXCEPTION = /\[[^\]\n]*(?:Exception|Error)\]\s*:/;

function countMatches(body: string, pattern: RegExp): number {
  return (body.match(pattern) ?? []).length;
}

/** frameCounts() の戻り値。 */
interface FrameCounts {
  readonly js: number;
  readonly java: number;
  readonly ruby: number;
  readonly php: number;
  readonly python: number;
  readonly total: number;
  readonly pythonPair: boolean;
  readonly phpPair: boolean;
}

// Frame matching only: JSON error bodies escape newlines as literal \n
// sequences, so frame patterns also run on a bounded copy with those
// sequences turned back into newlines. Counts take the max of the two
// spellings, never the sum, so a frame present in both is counted once.
// Banners and footers stay on the original body.
function frameCounts(body: string): FrameCounts {
  const unescaped = body.includes('\\n')
    ? body.slice(0, 65536).replace(/\\r\\n|\\n/g, '\n').replace(/\\t/g, '\t')
    : body;
  const count = (pattern: RegExp): number => Math.max(countMatches(body, pattern), countMatches(unescaped, pattern));
  const pairText = (pattern: RegExp): boolean => pattern.test(body) || pattern.test(unescaped);
  const js = count(JS_FRAME);
  const java = count(JAVA_FRAME);
  const ruby = count(RUBY_FRAME);
  const php = count(PHP_FRAME_ALL);
  const python = count(PYTHON_FRAME_ALL);
  return {
    js, java, ruby, php, python, total: js + java + ruby + php + python,
    pythonPair: pairText(PYTHON_HEADER) && pairText(PYTHON_FRAME),
    phpPair: pairText(PHP_FATAL) && (pairText(PHP_TRACE) || pairText(PHP_FRAME)),
  };
}

function debugBanner(body: string, frames: FrameCounts): boolean {
  if (/DEBUG\s*=\s*True/.test(body)) {
    const djangoSignals = [
      DJANGO_TECH_SENTENCE.test(body),
      DJANGO_VERSION_LINE.test(body),
      PYTHON_VERSION_LINE.test(body),
      PYTHON_HEADER.test(body) && PYTHON_FRAME.test(body),
      DJANGO_TECH_TITLE.test(body),
    ].filter(Boolean).length;
    if (djangoSignals >= 2) return true;
  }
  if (ASPNET_SENTENCE.test(body)
    && (ASPNET_YELLOW.test(body) || ASPNET_VERSION.test(body) || /stack trace/i.test(body)
      || ASPNET_EXCEPTION.test(body) || frames.total >= 1)) return true;
  const pinSignals = [PIN_INPUT.test(body), PIN_ENTER.test(body), PIN_LABEL.test(body)].filter(Boolean).length;
  const chromeSignals = [
    EXCEPTION_LINE.test(body),
    TRACE_HEADING.test(body),
    PHP_CHROME.test(body) || PYTHON_FRAME.test(body) || RUBY_FRAME_ONCE.test(body) || frames.php >= 1,
    pinSignals > 0,
  ].filter(Boolean).length;
  const strong = frames.total >= 2 || chromeSignals >= 2;
  if (/(?:Werkzeug|Flask)[^\n]{0,80}[Dd]ebugger|Debugger PIN|werkzeug\.debugger/.test(body)
    && (strong || pinSignals >= 2)) return true;
  if (/Rails\.application\.routes/.test(body) && strong) return true;
  if (/\bWhoops\b/.test(body) && strong) return true;
  if (/(?:Symfony\\[\w\\]*?(?:Exception|Error)|Twig\\Error)/.test(body) && strong) return true;
  return false;
}

function frameworkFooter(body: string): boolean {
  const spring = /no explicit mapping for \/error/.test(body)
    && /type=[^,\n]*,\s*status=\d+/.test(body);
  const djangoVersion = DJANGO_VERSION_LINE.test(body) && PYTHON_VERSION_LINE.test(body);
  return spring || djangoVersion;
}

/** inspectErrorResponse() の入力。 */
export interface ErrorResponseInput {
  readonly status?: unknown;
  readonly headers?: unknown;
  readonly body?: unknown;
  readonly truncated?: boolean;
}

export function inspectErrorResponse({ status, headers, body, truncated = false }: ErrorResponseInput = {}): PublicCheck[] {
  if (typeof status !== 'number' || !Number.isInteger(status) || status < 400 || status > 599) return [];
  if (typeof body !== 'string' || !body) return [];
  const is5xx = status >= 500;
  const classes: string[] = [];
  let strong = false;
  const frames = frameCounts(body);
  if (is5xx) {
    const { js: jsFrames, java: javaFrames, ruby: rubyFrames } = frames;
    const stackFrames = jsFrames + javaFrames + rubyFrames;
    if (jsFrames >= 2 || (jsFrames >= 1 && stackFrames >= 2)) { classes.push('js-stack'); strong = true; }
    if (frames.pythonPair) { classes.push('python-traceback'); strong = true; }
    if (javaFrames >= 2 || JAVA_CAUSED_BY.test(body) || (javaFrames >= 1 && stackFrames >= 2)) { classes.push('java-stack'); strong = true; }
    if (frames.phpPair) { classes.push('php-stack'); strong = true; }
    if (rubyFrames >= 2 || (rubyFrames >= 1 && stackFrames >= 2)) { classes.push('ruby-backtrace'); strong = true; }
  }
  if (debugBanner(body, frames)) { classes.push('debug-banner'); strong = true; }
  const weak = frameworkFooter(body);
  if (weak) classes.push('framework-footer');
  if (!classes.length || (!strong && status < 500)) return [];
  // Headers only annotate the row (spec 4.3): a versioned product header is
  // noted as a boolean observation. Header-only hits never emit a row.
  const view = normalizeHeaders(headers);
  const versionedHeader = view ? detectServer(view).detections.some(({ version }) => version !== null && version !== '') : false;
  return [{
    id: 'debug-error-disclosure', category: 'server', analysis: 'static',
    title: 'エラーページ・デバッグ情報の公開', scoreable: false,
    status: 'review', severity: strong ? 'high' : 'info', confidence: 'candidate',
    evidenceLevel: 'inferred', candidateOnly: true, confirmedVulnerability: false,
    observedValue: `HTTP ${String(status)} / ${classes.join('、')}`
      + (versionedHeader ? ' / 版表記のある製品ヘッダーあり' : ''),
    evidence: '既に受信したエラーページ本文に、スタックトレース様式またはデバッグ表示の構造を確認しました。本文そのものは表示しません。'
      + (truncated ? '本文は先頭部分のみ確認しています。' : ''),
    criterion: '公開ルートの1回の4xx・5xx応答で既に受信した本文だけを対象に、スタックトレース様式またはデバッグ表示の構造がある場合に候補として記録します。パスを変えた探索は行いません。サブページや資産の本文は対象外です。',
    recommendation: 'エラーページにスタックトレースやデバッグ表示が出ない設定か確認し、本番環境では詳細な例外情報を表示しないでください。',
    verify: '同じ対象ホストを再診断し、エラーページの表示内容を確認してください。',
    source: '対象ホストの公開 HTTPS ルートのエラーページ本文（上限 8 KiB、本文は表示しません）',
  }];
}

// The only response header names a caller needs to hand over to inspectPublicHtml or inspectResponseHeaders.
export { RESPONSE_HEADER_NAMES } from './detect/fingerprints.mjs';
