// 公開ページの読み込み資産を静的に解析し、ブラウザーで実行する動的解析の結果を差し込む口を定義する。
// - 通信せず、ブラウザーも起動しない。取得済みの HTML 文字列を読むだけ。返すのはホスト名と件数だけ
//   （パス・クエリ・Cookie の名前と値・スクリプトのコードは返さない）。
// - 静的解析（analysis: 'static'）と動的解析（analysis: 'dynamic'）は別の項目 ID で返す。
//   JavaScript の実行時に決まる読み込み先は、動的解析の結果がない限り「未確認」とする。
// - 動的解析の口：observer.observe({ target, decide, signal }) → { engine, observedAt, truncated,
//   requests: [{ url, method, resourceType, blocked }], cookies: [{ secure, httpOnly, sameSite }] }。
//   実装（Playwright の context.route、CDP の Fetch.requestPaused など）は全要求で decide を呼び、
//   allow が false の要求を中断する。遮断した要求も返す。許可外なのに遮断していない要求があれば結果を捨てる。
// 実行時動作は従来の web-dynamic.mjs と同一に保つ。
// node:buffer（Buffer.byteLength）と web-passive.mjs の
// cspDirectiveNames / summarizeCookieAttributes は静的 import で型を受ける
// （web-passive.mts は移行済み。web-audit.mts と同じ作法）。
import { Buffer } from 'node:buffer';

import { cspDirectiveNames, summarizeCookieAttributes } from './web-passive.mjs';
import { isRecord } from './web-types.mjs';

/** 診断項目の共通形。 */
export interface DynamicCheck {
  readonly id: string;
  readonly category: string;
  readonly [key: string]: unknown;
}

/** 資産の種類（KIND_LABELS の鍵と一致させる）。 */
type ResourceKind =
  | 'script' | 'stylesheet' | 'image' | 'media' | 'frame' | 'embed'
  | 'form' | 'preload' | 'hint' | 'icon' | 'css' | 'navigation';

/** 混在コンテンツの種類（MIXED_LABELS の鍵と一致させる）。 */
type MixedKey = 'blockable' | 'upgradable' | 'form' | 'other';

/** 静的解析で集めた参照1件。url は解決後に付く。 */
interface ResourceRef {
  readonly kind: ResourceKind;
  readonly ref: string;
  readonly mixed: MixedKey | null;
  readonly module?: boolean;
  readonly sri?: SriAttributes;
  readonly decoded?: boolean;
}

interface ResolvedResource extends ResourceRef {
  readonly url: URL;
}

interface SriAttributes {
  readonly integrity: string | undefined | null;
  readonly crossorigin: boolean;
}

interface ResolveResult {
  readonly resolved: ResolvedResource[];
  readonly unresolved: { total: number; scripts: number; sri: number };
}

/** scanMarkup の集計。 */
interface StaticInventory {
  covered: ResourceRef[];
  extra: ResourceRef[];
  inline: string[];
  baseRef: string | undefined;
  metaUpgrade: boolean;
  unparsed: { covered: number; scripts: number; sri: number; extra: number };
  inertScripts: number;
  runtimeRules: number;
  handlers: number;
  javascriptUrls: number;
  srcdocFrames: number;
}

interface DepthState {
  template: number;
  foreign: number;
  picture: number;
}

type SriState = 'protected' | 'missing' | 'invalid' | 'unmatchable' | 'no-cors' | 'unparsed';
type SriIssueKey = 'missing' | 'invalid' | 'unmatchable' | 'no-cors';

interface HostGroup {
  readonly host: string;
  readonly labels: Map<string, number>;
  readonly total: number;
}

interface InlineHints {
  readonly counts: Map<string, number>;
  readonly candidates: string[];
  readonly candidateTotal: number;
}

interface StaticAnalysis {
  readonly found: StaticInventory;
  readonly covered: ResolveResult;
  readonly extra: ResolveResult;
  readonly resolved: ResolvedResource[];
  readonly hosts: HostGroup[];
  readonly scripts: ResolvedResource[];
  readonly hints: InlineHints;
}

/** normalizeDynamicObservation が絞り込んだ要求1件（検証で落ちたものは invalid / breach だけを持つ）。 */
export interface NormalizedRequest {
  readonly host?: string | null;
  readonly scheme?: string | null;
  readonly resourceType?: string;
  readonly blocked?: boolean;
  readonly invalid?: boolean;
  readonly breach?: boolean;
}

/** normalizeDynamicObservation が絞り込んだ Cookie の属性だけの形。 */
export interface NormalizedCookie {
  readonly secure: boolean;
  readonly httpOnly: boolean;
  readonly sameSite: string | null;
}

/** 動的解析の結果（normalizeDynamicObservation / runDynamicAnalysis の戻り値）。 */
export interface DynamicResult {
  readonly analysis: 'dynamic';
  readonly state: string;
  readonly target?: string;
  readonly engine?: string;
  readonly observedAt?: string | null;
  readonly truncated?: boolean;
  readonly requests: readonly NormalizedRequest[];
  readonly cookies: readonly NormalizedCookie[];
}

interface DynamicResultFields {
  readonly target?: string;
  readonly engine?: string;
  readonly observedAt?: string | null;
  readonly truncated?: boolean;
  readonly requests?: readonly NormalizedRequest[];
  readonly cookies?: readonly NormalizedCookie[];
}

type RequestVerdict = { readonly allow: boolean; readonly reason: string };
type RequestPermitsFn = (url: unknown, method?: unknown) => RequestVerdict;
type RequestDecideFn = (url: unknown, options?: { readonly method?: unknown }) => RequestVerdict;

/** createRequestPolicy の戻り値（凍結される）。 */
export interface RequestPolicy {
  readonly target: string;
  readonly origin: string;
  readonly maxRequests: number;
  readonly permits: RequestPermitsFn;
  readonly decide: RequestDecideFn;
}

export interface CreateRequestPolicyOptions {
  readonly target?: unknown;
  readonly maxRequests?: number;
}

export interface InspectResourceLoadingOptions {
  readonly target: string;
  readonly upgradeInsecureRequests?: boolean | null;
  readonly dynamic?: DynamicResult | null;
  readonly includeStaticHostNames?: boolean;
  readonly includeDynamic?: boolean;
}

/** ブラウザー側の観測口。未移行の呼び出し側と同じ形で受ける。 */
export interface DynamicObserver {
  observe(input: { readonly target: string; readonly decide: RequestDecideFn; readonly signal: AbortSignal }): Promise<unknown>;
}

export interface RunDynamicAnalysisOptions {
  readonly observer?: DynamicObserver | null;
  readonly timeoutMs?: number;
  readonly maxRequests?: number;
}

export const LAB_ORIGIN = 'http://127.0.0.1:3000';
// 動的解析を許可する対象。承認範囲（検証環境だけ）をコードで固定する。変更は人の承認を経る。
const APPROVED_DYNAMIC_ORIGINS = Object.freeze([LAB_ORIGIN]);

const MAX_HTML_BYTES = 512 * 1024;
const MAX_RESOURCES = 2048;
const MAX_LISTED_HOSTS = 20;
const MAX_CANDIDATE_HOSTS = 10;
const MAX_HINT_COUNT = 99;
const MAX_DYNAMIC_REQUESTS = 1000;
const MAX_DYNAMIC_COOKIES = 200;
const MAX_URL_LENGTH = 8192;
const DEFAULT_DYNAMIC_TIMEOUT_MS = 20_000;
const DEFAULT_REQUEST_BUDGET = 300;
const HTTP_SCHEMES = new Set(['http:', 'https:']);

// 次の字句規則は web-signals.mjs と同じ。外部スクリプトの件数と未解析の判定を一致させるため（テストで照合）。
const TOKEN = /<!--[\s\S]*?(?:-->|$)|<(\/?)([a-z][a-z0-9-]*)(?=[\s/>])((?:[^"'<>]|"[^"]*"|'[^']*')*)>/gi;
const ATTRIBUTE = /([^\s"'<>/=]+)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>\x60]+)))?/g;
const RAW_TEXT = new Set(['script', 'style', 'textarea', 'title', 'xmp', 'iframe', 'noembed', 'noframes', 'noscript']);
const SCRIPT_TYPES = new Set(['', 'module', 'text/javascript', 'application/javascript', 'application/x-javascript', 'text/x-javascript', 'text/ecmascript', 'application/ecmascript', 'text/jscript', 'text/livescript']);
const NAMED_ENTITIES = new Map([['colon', ':'], ['sol', '/'], ['period', '.'], ['amp', '&'], ['quot', '"'], ['apos', "'"], ['lt', '<'], ['gt', '>'], ['nbsp', ' ']]);
const COVERED_SRC_TAGS = new Set(['img', 'iframe', 'audio', 'video', 'source']);
// イベントハンドラ属性の既知集合（WHATWG HTML の GlobalEventHandlers と body 用ハンドラ、
// SVG の onbegin/onend/onrepeat/onactivate/onzoom）。
// web-signals.mjs の EVENT_HANDLER_ATTRIBUTES と同期させること（テストで照合）。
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

const SRI_TOKEN = /^(sha256|sha384|sha512)-([A-Za-z0-9+/_-]+={0,2})(?:\?[\x21-\x7e]*)?$/;
const ALGORITHM_RANK: Record<string, number> = { sha256: 1, sha384: 2, sha512: 3 };
const DIGEST_CHARS: Record<string, number> = { sha256: 43, sha384: 64, sha512: 86 };
const EXTRA_REFERENCES: readonly (readonly [string, string, ResourceKind, MixedKey])[] = [
  ['form', 'action', 'form', 'form'], ['button', 'formaction', 'form', 'form'], ['input', 'formaction', 'form', 'form'],
  ['object', 'data', 'embed', 'blockable'], ['embed', 'src', 'embed', 'blockable'], ['track', 'src', 'media', 'blockable'],
];
const ICON_RELATIONS = ['icon', 'apple-touch-icon', 'apple-touch-icon-precomposed', 'mask-icon', 'manifest'];
const KIND_LABELS: Record<ResourceKind, string> = {
  script: 'スクリプト', stylesheet: 'スタイルシート', image: '画像', media: '音声・動画', frame: 'iframe',
  embed: 'object・embed', form: 'フォーム送信先', preload: '先読み', hint: '接続ヒント', icon: 'アイコン・マニフェスト',
  css: 'CSS 内の参照', navigation: '転送（meta refresh）',
};
const MIXED_LABELS: readonly (readonly [MixedKey, string])[] = [['blockable', 'ブラウザーが遮断する種類'], ['upgradable', '自動で HTTPS 化を試みる種類（img・audio・video の src）'], ['form', 'フォーム送信先'], ['other', '種類により扱いが異なるもの（CSS・アイコン・転送など）']];
const LOADER_HINTS: readonly (readonly [string, string, RegExp])[] = [
  ['element', 'script などの要素の生成', /\bcreateElement\s*\(\s*(['"`])(?:script|iframe|img|link|embed|object|audio|video|source)\1/gi],
  ['import', '動的 import()', /\bimport\s*\(/g],
  ['worker', 'Worker・Service Worker', /\bnew\s+(?:Shared)?Worker\s*\(|\bimportScripts\s*\(|\bserviceWorker\s*\.\s*register\s*\(/g],
  ['network', 'fetch・XMLHttpRequest・sendBeacon・WebSocket', /\bfetch\s*\(|\bXMLHttpRequest\b|\bsendBeacon\s*\(|\bnew\s+(?:WebSocket|EventSource)\s*\(/g],
  ['markup', 'document.write・innerHTML などによる挿入', /\bdocument\s*\.\s*write(?:ln)?\s*\(|\binsertAdjacentHTML\s*\(|\.\s*(?:inner|outer)HTML\s*=(?!=)/g],
  ['jquery', 'jQuery の読み込み関数', /(?:\$|\bjQuery)\s*\.\s*(?:getScript|getJSON|ajax|get|post)\s*\(/g],
  ['src', 'src への代入・Image の生成', /\.\s*src\s*=(?!=)|\bnew\s+Image\s*\(/g],
  ['eval', 'eval・Function による実行', /\beval\s*\(|\bnew\s+Function\s*\(/g],
  ['cookie', 'document.cookie への代入', /\bdocument\s*\.\s*cookie\s*=(?!=)/g],
];
const URL_LITERAL = /\bhttps?:(?:\\?\/){2}([a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?)|(['"`])(?:\\?\/){2}([a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?)/gi;
const IGNORED_CANDIDATE_HOSTS = new Set(['www.w3.org']);
const CSS_URL = /url\(\s*(?:"([^"\n]*)"|'([^'\n]*)'|([^\s"'()]*))\s*\)|@import\s+(?:"([^"\n]*)"|'([^'\n]*)')/gi;
const CSS_URL_START = /url\(|@import\s+["']/gi;
const RESOURCE_TYPES = new Set(['document', 'stylesheet', 'image', 'media', 'font', 'script', 'texttrack', 'xhr', 'fetch', 'prefetch', 'eventsource', 'websocket', 'manifest', 'ping', 'preflight', 'signedexchange', 'cspviolationreport', 'other']);

export class DynamicAnalysisError extends Error {
  readonly code: string;

  constructor(code: string, message: string) {
    super(message);
    this.name = 'DynamicAnalysisError';
    this.code = code;
  }
}

// ---- HTML の字句（web-signals.mjs と同じ規則） ----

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
  const unsupportedEntities: string[] = [];
  const decoded = ref.replace(/&(?:#(x[0-9a-f]+|[0-9]+);?|([a-z][a-z0-9]*);)/gi, (entity: string, numeric: string, name: string) => {
    if (name) {
      const character = NAMED_ENTITIES.get(name);
      if (character === undefined) unsupportedEntities.push(entity);
      return character ?? entity;
    }
    const hex = numeric[0]?.toLowerCase() === 'x';
    const codePoint = hex ? Number.parseInt(numeric.slice(1), 16) : Number.parseInt(numeric, 10);
    return codePoint > 0 && codePoint <= 0x10ffff && (codePoint < 0xd800 || codePoint > 0xdfff)
      ? String.fromCodePoint(codePoint) : '�';
  });
  return unsupportedEntities.length === 0 ? decoded : undefined;
}

function resolveReference(ref: string, base: string | URL | undefined, alreadyDecoded = false): URL | null | undefined {
  const decoded = alreadyDecoded ? ref : decodeAttribute(ref);
  return decoded === undefined ? undefined : URL.parse(decoded, base);
}

interface ImageCandidatesResult {
  readonly entries: string[];
  readonly unresolved: number;
}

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
    while (position < value.length) {
      const skipped: string | undefined = value[position];
      if (skipped === undefined || (!space.test(skipped) && skipped !== ',')) break;
      position += 1;
    }
    const start = position;
    while (position < value.length) {
      const current: string | undefined = value[position];
      if (current === undefined || space.test(current)) break;
      position += 1;
    }
    const token = value.slice(start, position);
    if (!token) break;
    if (token.endsWith(',')) {
      retain(token.replace(/,+$/, ''));
      continue;
    }
    const descriptorStart = position;
    let parens = 0;
    while (position < value.length) {
      const char: string | undefined = value[position];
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

// ---- 静的な収集 ----

function newInventory(): StaticInventory {
  return {
    covered: [], extra: [], inline: [], baseRef: undefined, metaUpgrade: false,
    unparsed: { covered: 0, scripts: 0, sri: 0, extra: 0 },
    inertScripts: 0, runtimeRules: 0, handlers: 0, javascriptUrls: 0, srcdocFrames: 0,
  };
}

// covered は既存の混在・外部スクリプト項目（web-signals.mjs）も数える資産。上限も同じにする。
function retain(found: StaticInventory, resource: ResourceRef): void {
  if (found.covered.length < MAX_RESOURCES) {
    found.covered.push(resource);
    return;
  }
  found.unparsed.covered += 1;
  if (resource.kind === 'script') found.unparsed.scripts += 1;
  if (resource.sri) found.unparsed.sri += 1;
}

function retainExtra(found: StaticInventory, resource: ResourceRef): void {
  if (found.extra.length < MAX_RESOURCES) found.extra.push(resource);
  else found.unparsed.extra += 1;
}

function sriAttributes(attrs: Map<string, string>): SriAttributes {
  const integrity: string | undefined = attrs.get('integrity');
  return { integrity: integrity === undefined ? null : decodeAttribute(integrity), crossorigin: attrs.has('crossorigin') };
}

function recordScript(found: StaticInventory, attrs: Map<string, string>, content: string | null): void {
  const scriptType = decodeAttribute(attrs.get('type') ?? '')?.trim().toLowerCase();
  const mime = scriptType?.split(';')[0]?.trim();
  const module = scriptType === 'module';
  if (mime !== 'module' ? mime === undefined || !SCRIPT_TYPES.has(mime) : !module) {
    found.inertScripts += 1;
    if (mime === 'importmap' || mime === 'speculationrules') found.runtimeRules += 1;
    return;
  }
  if (!attrs.has('src')) {
    found.inline.push(content ?? '');
    return;
  }
  const ref = attrs.get('src');
  if (ref !== undefined && ref.trim() !== '') retain(found, { kind: 'script', ref, mixed: 'blockable', module, sri: sriAttributes(attrs) });
}

function linkKind(relation: string, attrs: Map<string, string>): { readonly kind: ResourceKind; readonly mixed: MixedKey | null } | null {
  const tokens = new Set(relation.toLowerCase().split(/\s+/).filter(Boolean));
  if (tokens.has('preload')) {
    const as = decodeAttribute(attrs.get('as') ?? '')?.trim().toLowerCase();
    return { kind: 'preload', mixed: as !== undefined && ['image', 'audio', 'video'].includes(as) ? 'other' : 'blockable' };
  }
  if (tokens.has('modulepreload') || tokens.has('prefetch')) return { kind: 'preload', mixed: 'blockable' };
  if (tokens.has('preconnect') || tokens.has('dns-prefetch')) return { kind: 'hint', mixed: null };
  return ICON_RELATIONS.some((name) => tokens.has(name)) ? { kind: 'icon', mixed: 'other' } : null;
}

function recordLink(found: StaticInventory, attrs: Map<string, string>): void {
  const ref = attrs.get('href');
  if (ref === undefined || ref.trim() === '') return;
  const relation = decodeAttribute(attrs.get('rel') ?? '');
  if (relation === undefined) {
    // web-signals.mjs と同じく未解析。スタイルシートの可能性があるため SRI も判定しない。
    found.unparsed.covered += 1;
    found.unparsed.sri += 1;
  } else if (/(?:^|\s)stylesheet(?:\s|$)/i.test(relation)) {
    retain(found, { kind: 'stylesheet', ref, mixed: 'blockable', module: false, sri: sriAttributes(attrs) });
  } else {
    const kind = linkKind(relation, attrs);
    if (kind) retainExtra(found, { ...kind, ref });
  }
}

// CSS のコメントを除く（正規表現の後戻りを避け、線形に走査する）。
function stripCssComments(css: string): string {
  let output = '';
  let position = 0;
  while (position < css.length) {
    const start = css.indexOf('/*', position);
    if (start === -1) return output + css.slice(position);
    output += css.slice(position, start);
    const end = css.indexOf('*/', start + 2);
    if (end === -1) return output;
    position = end + 2;
  }
  return output;
}

function recordStyle(found: StaticInventory, css: string, rawText: boolean): void {
  const text = rawText ? css : decodeAttribute(css);
  if (text === undefined) {
    found.unparsed.extra += 1;
    return;
  }
  const cssText = stripCssComments(text);
  let matched = 0;
  for (const match of cssText.matchAll(CSS_URL)) {
    matched += 1;
    const ref = (match[1] ?? match[2] ?? match[3] ?? match[4] ?? match[5] ?? '').trim();
    if (ref.includes('\\')) found.unparsed.extra += 1;
    else if (ref) retainExtra(found, { kind: 'css', ref, decoded: true, mixed: 'other' });
  }
  // 読み取れなかった url()・@import（エスケープや空白を含むものなど）は未解析として数え、問題なしと扱わない。
  found.unparsed.extra += Math.max(0, (cssText.match(CSS_URL_START)?.length ?? 0) - matched);
}

function recordMeta(found: StaticInventory, attrs: Map<string, string>): void {
  const equiv = decodeAttribute(attrs.get('http-equiv') ?? '')?.trim().toLowerCase();
  if (equiv !== 'content-security-policy' && equiv !== 'refresh') return;
  const content = decodeAttribute(attrs.get('content') ?? '');
  if (content === undefined) {
    found.unparsed.extra += 1;
    return;
  }
  if (equiv === 'content-security-policy') {
    found.metaUpgrade ||= cspDirectiveNames(content).has('upgrade-insecure-requests');
    return;
  }
  const refreshMatch = /^[\s\d.]*[;,]\s*(?:url\s*=\s*)?([\s\S]*)$/i.exec(content);
  const captured: string | undefined = refreshMatch?.[1];
  const target = captured === undefined ? undefined : captured.trim().replace(/^(['"])(.*)\1$/s, '$2');
  if (target !== undefined && target !== '') retainExtra(found, { kind: 'navigation', ref: target, decoded: true, mixed: 'other' });
}

function countScriptSignals(found: StaticInventory, tag: string, attrs: Map<string, string>): void {
  for (const [name, value] of attrs) {
    if (EVENT_HANDLER_ATTRIBUTES.has(name)) found.handlers += 1;
    const url = ['href', 'src', 'action', 'formaction', 'data'].includes(name) ? resolveReference(value, 'https://placeholder.invalid/') : null;
    if (url?.protocol === 'javascript:') found.javascriptUrls += 1;
  }
  if (tag === 'iframe' && attrs.has('srcdoc')) found.srcdocFrames += 1;
}

function recordCoveredSource(found: StaticInventory, tag: string, attrs: Map<string, string>, depth: DepthState): void {
  const ref = attrs.get('src');
  if (ref !== undefined && ref.trim() !== '') {
    const kind = tag === 'iframe' ? 'frame' : (tag === 'img' ? 'image' : 'media');
    retain(found, { kind, ref, mixed: tag === 'iframe' ? 'blockable' : 'upgradable' });
  }
  const srcset = !depth.foreign && (tag === 'img' || (tag === 'source' && depth.picture)) ? attrs.get('srcset') : undefined;
  if (srcset === undefined || srcset.trim() === '') return;
  const candidates = imageCandidates(srcset, MAX_RESOURCES - found.covered.length);
  // srcset・picture の候補は自動 HTTPS 化の対象外（遮断される種類）として扱う。
  for (const candidate of candidates.entries) retain(found, { kind: 'image', ref: candidate, decoded: true, mixed: 'blockable' });
  found.unparsed.covered += candidates.unresolved;
}

function recordElement(found: StaticInventory, tag: string, attrs: Map<string, string>, depth: DepthState, content: string | null): void {
  if (depth.template) return;
  if (!depth.foreign && tag === 'base' && found.baseRef === undefined) found.baseRef = attrs.get('href');
  countScriptSignals(found, tag, attrs);
  const style: string | undefined = attrs.get('style');
  if (style !== undefined) recordStyle(found, style, false);
  if (tag === 'script') {
    recordScript(found, attrs, content);
    return;
  }
  if (tag === 'link') {
    recordLink(found, attrs);
    return;
  }
  if (tag === 'style') {
    recordStyle(found, content ?? '', true);
    return;
  }
  if (tag === 'meta') {
    recordMeta(found, attrs);
    return;
  }
  if (COVERED_SRC_TAGS.has(tag)) recordCoveredSource(found, tag, attrs, depth);
  if (depth.foreign) return;
  for (const [element, name, kind, mixed] of EXTRA_REFERENCES) {
    const ref = tag === element ? attrs.get(name) : undefined;
    if (ref !== undefined && ref.trim() !== '') retainExtra(found, { kind, ref, mixed });
  }
}

// template の中は不活性。svg・math の中は一部の資産を数えない（web-signals.mjs と同じ）。
function trackDepth(depth: DepthState, tag: string, end: boolean, selfClosing: boolean): boolean {
  if (tag === 'svg' || tag === 'math') {
    if (end && depth.foreign > 0) depth.foreign -= 1;
    else if (!end && !selfClosing) depth.foreign += 1;
  }
  if (tag === 'template') {
    if (!end) depth.template += 1;
    else if (depth.template) depth.template -= 1;
    return false;
  }
  if (!depth.template && !depth.foreign && tag === 'picture') {
    if (end && depth.picture) depth.picture -= 1;
    else if (!end) depth.picture += 1;
  }
  return true;
}

function closingTag(html: string, tag: string, from: number): { readonly index: number; readonly end: number } | null {
  const closing = new RegExp(`</${tag}(?=[\\s/>])[^>]*>`, 'gi');
  closing.lastIndex = from;
  const match = closing.exec(html);
  return match ? { index: match.index, end: closing.lastIndex } : null;
}

function scanMarkup(html: string): StaticInventory {
  const scanner = new RegExp(TOKEN);
  const found = newInventory();
  const depth: DepthState = { template: 0, foreign: 0, picture: 0 };
  let token: RegExpExecArray | null; // secretscan:allow type annotation, not a credential
  while ((token = scanner.exec(html)) !== null) {
    const [, end, rawTag, rawAttrs] = token;
    if (rawTag === undefined || rawTag === '' || rawAttrs === undefined) continue;
    const tag = rawTag.toLowerCase();
    const selfClosing = /\/\s*$/.test(rawAttrs);
    if (!trackDepth(depth, tag, Boolean(end), selfClosing) || (end !== undefined && end !== '')) continue;
    if (tag === 'plaintext') break;
    const rawText = RAW_TEXT.has(tag) && !(depth.foreign && selfClosing);
    const closing = rawText ? closingTag(html, tag, scanner.lastIndex) : null;
    const content = rawText ? html.slice(scanner.lastIndex, closing?.index ?? html.length) : null;
    recordElement(found, tag, attributes(rawAttrs), depth, content);
    if (!rawText) continue;
    if (!closing) break;
    scanner.lastIndex = closing.end;
  }
  return found;
}

// ---- 参照の解決と集計 ----

function resolveResources(list: readonly ResourceRef[], base: URL | undefined): ResolveResult {
  const resolved: ResolvedResource[] = [];
  const unresolved = { total: 0, scripts: 0, sri: 0 };
  for (const resource of list) {
    const absolute = /^[a-z][a-z0-9+.-]*:/i.test(resource.ref.trim());
    const url = base === undefined && !absolute ? undefined : resolveReference(resource.ref, base, resource.decoded);
    const web = url != null && HTTP_SCHEMES.has(url.protocol);
    if (url == null || (web && (url.username || url.password))) {
      unresolved.total += 1;
      if (resource.kind === 'script') unresolved.scripts += 1;
      if (resource.sri) unresolved.sri += 1;
    } else if (web) {
      resolved.push({ ...resource, url });
    }
  }
  return { resolved, unresolved };
}

function sriState({ integrity, crossorigin }: SriAttributes, module: boolean | undefined): SriState {
  if (integrity === undefined) return 'unparsed';
  const tokens = (integrity ?? '').split(/[\t\n\f\r ]+/).filter(Boolean);
  if (!tokens.length) return 'missing';
  const parsed: { readonly rank: number; readonly digestLength: number; readonly expectedLength: number }[] = [];
  for (const token of tokens) {
    const match = SRI_TOKEN.exec(token);
    if (match === null) continue;
    const algorithm: string | undefined = match[1];
    const digest: string | undefined = match[2];
    if (algorithm === undefined || digest === undefined) continue;
    const rank: number | undefined = ALGORITHM_RANK[algorithm];
    const expectedLength: number | undefined = DIGEST_CHARS[algorithm];
    if (rank === undefined || expectedLength === undefined) continue;
    parsed.push({ rank, digestLength: digest.replace(/=+$/, '').length, expectedLength });
  }
  if (!parsed.length) return 'invalid';
  const strongest = Math.max(...parsed.map((entry) => entry.rank));
  const matchable = parsed.some((entry) => entry.rank === strongest && entry.digestLength === entry.expectedLength);
  if (!matchable) return 'unmatchable';
  // 通常のスクリプト・スタイルシートは crossorigin がないと CORS で取得されず、整合性を検証できない。
  return module === true || crossorigin ? 'protected' : 'no-cors';
}

function displayHost(url: URL): string {
  const host = url.hostname;
  return host.length <= 253 && /^(?:[a-z0-9._-]+|\[[0-9a-f:.]+\])$/.test(host) ? host : '（表示できないホスト名）';
}

// ホストごとに種類別の件数をまとめる（静的な参照と動的な要求で共通）。件数の多い順。
function groupByHost(entries: readonly { readonly host: string; readonly label: string }[]): HostGroup[] {
  const hosts = new Map<string, Map<string, number>>();
  for (const { host, label } of entries) {
    const labels = hosts.get(host) ?? new Map<string, number>();
    hosts.set(host, labels.set(label, (labels.get(label) ?? 0) + 1));
  }
  return [...hosts].map(([host, labels]) => ({ host, labels, total: [...labels.values()].reduce((a, b) => a + b, 0) }))
    .sort((a, b) => b.total - a.total || a.host.localeCompare(b.host));
}

function formatHosts(groups: readonly HostGroup[]): string {
  if (!groups.length) return 'なし';
  const listed = groups.slice(0, MAX_LISTED_HOSTS)
    .map(({ host, labels }) => `${host}（${[...labels].map(([label, count]) => `${label} ${String(count)}`).join('、')}）`);
  return listed.join('、') + (groups.length > listed.length ? `、ほか ${String(groups.length - listed.length)} 件` : '');
}

function candidateHost(raw: string, page: URL): string | null {
  const host = URL.parse(`https://${raw}/`)?.hostname;
  const labels = host?.split('.') ?? [];
  const lastLabel: string | undefined = labels.at(-1);
  if (host === undefined || host === '' || labels.length < 2 || lastLabel === undefined || !/[a-z]/.test(lastLabel) || host === page.hostname || IGNORED_CANDIDATE_HOSTS.has(host)) return null;
  return /^[a-z0-9.-]{1,253}$/.test(host) ? host : null;
}

function inlineHints(scripts: readonly string[], page: URL): InlineHints {
  const counts = new Map<string, number>(LOADER_HINTS.map(([id]) => [id, 0]));
  const candidates = new Set<string>();
  let candidateTotal = 0;
  for (const code of scripts) {
    for (const [id, , pattern] of LOADER_HINTS) {
      counts.set(id, Math.min(MAX_HINT_COUNT, (counts.get(id) ?? 0) + (code.match(pattern)?.length ?? 0)));
    }
    for (const match of code.matchAll(URL_LITERAL)) {
      const host = candidateHost(match[1] ?? match[3] ?? '', page);
      if (host === null || candidates.has(host)) continue;
      candidateTotal += 1;
      if (candidates.size < MAX_CANDIDATE_HOSTS) candidates.add(host);
    }
  }
  return { counts, candidates: [...candidates].sort(), candidateTotal };
}

function analyzeStatic(html: string, page: URL): StaticAnalysis {
  const found = scanMarkup(html);
  const baseRef: string | undefined = found.baseRef;
  const declared: URL | null | undefined = baseRef !== undefined && baseRef.trim() !== '' ? resolveReference(baseRef, page) : page;
  const base: URL | undefined = declared === null || (declared !== undefined && ['data:', 'javascript:'].includes(declared.protocol)) ? page : declared;
  const covered = resolveResources(found.covered, base);
  const extra = resolveResources(found.extra, base);
  const resolved = [...covered.resolved, ...extra.resolved];
  const hostEntries = resolved.filter(({ url }) => url.hostname !== page.hostname)
    .map(({ kind, url }) => ({ host: displayHost(url), label: KIND_LABELS[kind] }));
  return {
    found, covered, extra, resolved, hosts: groupByHost(hostEntries),
    scripts: covered.resolved.filter(({ kind }) => kind === 'script'), hints: inlineHints(found.inline, page),
  };
}

// ---- 所見（静的解析） ----

const STATIC_SOURCE = '静的解析（公開ルートの HTML。スクリプトは実行していません）';
const DYNAMIC_SCOPE = '実行時の通信先: 未確認';
const NO_HTML = { observedValue: 'HTML 本文を確認できませんでした。', evidence: '公開ページの HTML が未取得、空、または解析上限を超えています。' };

const SRI = {
  id: 'sri-coverage', category: 'external', scoreable: false, analysis: 'static', field: 'integrity / crossorigin',
  title: '外部スクリプト・スタイルシートの改ざん検知（SRI）', source: STATIC_SOURCE,
  sourceUrl: 'https://developer.mozilla.org/en-US/docs/Web/Security/Subresource_Integrity',
  criterion: '別オリジンから読み込む script（src）と link rel=stylesheet で、integrity に sha256・sha384・sha512 の有効なハッシュがあるかを数えます。integrity があっても crossorigin のない通常のスクリプト・スタイルシートは整合性を検証できず読み込みが止まるため要確認とします（type=module は CORS で取得されるため除外）。',
  recommendation: '版を固定して配信される外部ファイルには integrity と crossorigin="anonymous" を指定します。内容が随時変わる配信（タグマネージャー・広告・解析タグなど）は SRI を付けられないため、提供元を棚卸しし CSP の script-src で許可範囲を制限します。',
  verify: '設定後に再診断し、ブラウザーの開発者ツールで integrity のエラーがなく読み込まれることを確認してください。',
};
const EXTERNAL_DOMAINS = {
  id: 'external-domains', category: 'external', scoreable: false, analysis: 'static',
  title: '外部ドメインからの読み込み（静的な参照）', source: `${STATIC_SOURCE}の src・href・srcset・action・data 属性と style の url()`,
  criterion: 'ページと異なるホスト名への静的な参照を、ホストごと・種類別に数えます。パスとクエリは表示しません。サブドメインなど同じ組織のホストを含む場合があり、第三者かどうかは判定していません。',
  recommendation: '外部ドメインごとに提供元・用途・必要性を棚卸しし、不要な参照を削除します。必要な提供元は CSP で許可範囲を明示します。',
  verify: '再診断で一覧を確認し、ブラウザーの開発者ツールのネットワーク表示で実際の通信先と照合してください。',
};
const MIXED_EXTRA = {
  id: 'mixed-content-extra', category: 'mixed', scoreable: false, analysis: 'static',
  sourceUrl: 'https://developer.mozilla.org/en-US/docs/Web/Security/Mixed_content',
  title: 'フォーム・埋め込み・先読み・CSS の HTTP 参照と種類別の内訳',
  source: `${STATIC_SOURCE}の form の action・formaction、object・embed・track、script・stylesheet 以外の link、meta refresh、style の url()`,
  criterion: '既存の混在コンテンツ項目（mixed-content）が対象にしない箇所の HTTP 参照を数えます。全ての HTTP 参照は、ブラウザーが遮断する種類と、自動で HTTPS 化を試みる種類（img・audio・video の src）などに分けて示します。採点には含めません。',
  recommendation: 'HTTP の送信先・参照先を HTTPS に変更します。移行中は CSP の upgrade-insecure-requests も検討します。',
  verify: '再診断で HTTP 参照がなくなったこと、フォーム送信と表示が正常なことを確認してください。',
};
const SRI_ISSUES: readonly (readonly [SriIssueKey, string])[] = [['missing', 'integrity なし'], ['invalid', '書式が無効（検証されない）'], ['unmatchable', 'ハッシュ長が不正（読み込みが止まる）'], ['no-cors', 'crossorigin なし（読み込みが止まる）']];

function sriCheck(analysis: StaticAnalysis, page: URL): DynamicCheck {
  const candidates = analysis.covered.resolved.filter(
    (resource): resource is ResolvedResource & { readonly sri: SriAttributes } =>
      resource.sri !== undefined && resource.url.origin !== page.origin);
  const tally: Record<SriState, number> = { protected: 0, missing: 0, invalid: 0, unmatchable: 0, 'no-cors': 0, unparsed: 0 };
  for (const { sri, module } of candidates) tally[sriState(sri, module)] += 1;
  const scripts = candidates.filter(({ kind }) => kind === 'script').length;
  const unresolved = tally.unparsed + analysis.covered.unresolved.sri + analysis.found.unparsed.sri;
  const issues = SRI_ISSUES.filter(([key]) => tally[key]);
  return {
    ...SRI,
    status: issues.length ? 'review' : (unresolved ? 'unverified' : (candidates.length ? 'observed' : 'not-applicable')),
    observedValue: [
      `静的解析: 別オリジンのスクリプト ${String(scripts)} 件・スタイルシート ${String(candidates.length - scripts)} 件のうち有効な integrity ${String(tally.protected)} 件`,
      ...issues.map(([key, label]) => `${label} ${String(tally[key])} 件`), ...(unresolved ? [`未解析 ${String(unresolved)} 件`] : []),
      '動的に追加されるスクリプト: 未確認',
    ].join(' ／ '),
    evidence: 'HTML の integrity・crossorigin 属性だけを確認しました。配信中のファイルとハッシュの一致、動的に追加されるスクリプトは未確認です。',
    metrics: { externalScripts: scripts, externalStylesheets: candidates.length - scripts, protected: tally.protected,
      missing: tally.missing, invalid: tally.invalid, unmatchable: tally.unmatchable, noCors: tally['no-cors'], unresolved,
      unresolvedScripts: analysis.covered.unresolved.scripts + analysis.found.unparsed.scripts },
  };
}

function externalDomainsCheck(analysis: StaticAnalysis, includeHostNames: boolean, runtimeScope: string): DynamicCheck {
  const { hosts } = analysis;
  const unresolved = analysis.covered.unresolved.total + analysis.extra.unresolved.total
    + analysis.found.unparsed.covered + analysis.found.unparsed.extra;
  return {
    ...EXTERNAL_DOMAINS,
    ...(!includeHostNames && {
      criterion: 'ページと異なるホスト名への静的な参照を数えます。ホスト名・パス・クエリは表示しません。同じ組織の別ホストも含む場合があります。',
      verify: 'ブラウザーのネットワーク表示で実際の通信先を確認し、再診断で件数を確認してください。',
    }),
    status: unresolved ? 'unverified' : 'observed',
    observedValue: [`静的解析: 外部ホスト ${String(hosts.length)} 件${includeHostNames && hosts.length ? ' — ' + formatHosts(hosts) : ''}`,
      ...(unresolved ? [`未解析 ${String(unresolved)} 件`] : []), runtimeScope].join(' ／ '),
    evidence: (unresolved ? '解析できなかった参照があるため、すべての参照を把握できていない可能性があります。' : 'HTML に書かれた参照を数えました。')
      + 'スクリプトが実行時に読み込む通信先と、外部 CSS・iframe の中の参照は含みません。',
    metrics: { hosts: hosts.length, references: hosts.reduce((total, group) => total + group.total, 0), unresolved },
  };
}

// 既存の混在コンテンツ項目と同じく、オリジンとパスの組み合わせで重複を除いて数える。
function uniqueCount(list: readonly ResolvedResource[]): number {
  return new Set(list.map(({ url }) => url.origin + url.pathname)).size;
}

function mixedExtraCheck(analysis: StaticAnalysis, page: URL, upgradeHeader: boolean | null, runtimeScope: string): DynamicCheck {
  if (page.protocol !== 'https:') {
    return { ...MIXED_EXTRA, status: 'not-applicable', observedValue: 'HTTPS 以外のページのため対象外です。', evidence: '混在コンテンツは HTTPS ページだけが対象です。' };
  }
  const insecure = analysis.resolved.filter(({ url, mixed }) => url.protocol === 'http:' && mixed !== null);
  const extraHttp = analysis.extra.resolved.filter(({ url, mixed }) => url.protocol === 'http:' && mixed !== null);
  const extraKinds: [string, number][] = Object.entries(KIND_LABELS)
    .map(([kind, label]): [string, number] => [label, uniqueCount(extraHttp.filter((item) => item.kind === kind))])
    .filter(([, count]) => count !== 0);
  const buckets: [MixedKey, string, number][] = MIXED_LABELS.map(([bucket, label]): [MixedKey, string, number] => [bucket, label, uniqueCount(insecure.filter(({ mixed }) => mixed === bucket))]);
  const resourceTypes: readonly ResourceKind[] = ['image', 'script', 'stylesheet', 'frame'];
  const resourceCounts: [string, number][] = resourceTypes.map((kind) => [KIND_LABELS[kind], uniqueCount(insecure.filter((item) => item.kind === kind))]);
  resourceCounts.push(['その他', uniqueCount(insecure.filter(({ kind }) => !resourceTypes.includes(kind)))]);
  const unresolved = analysis.extra.unresolved.total + analysis.found.unparsed.extra
    + analysis.covered.unresolved.total + analysis.found.unparsed.covered;
  const extraCount = uniqueCount(extraHttp);
  const upgrade = upgradeHeader === true || analysis.found.metaUpgrade;
  const headerLabels: Record<string, string> = { true: 'あり', false: 'なし' };
  return {
    ...MIXED_EXTRA,
    status: extraCount ? 'review' : (unresolved ? 'unverified' : 'observed'),
    observedValue: [
      `静的解析: フォーム・埋め込み・先読み・CSS などの HTTP 参照 ${String(extraCount)} 件${extraKinds.length ? `（${extraKinds.map(([label, count]) => `${label} ${String(count)}`).join('、')}）` : ''}`,
      `HTTP 参照の種類別（既存項目の対象を含む）: ${buckets.map(([, label, count]) => `${label} ${String(count)} 件`).join('、')}`,
      `HTML 上の HTTP 参照: ${resourceCounts.map(([label, count]) => `${label} ${String(count)} 件`).join('、')}`,
      `upgrade-insecure-requests: 応答ヘッダー ${headerLabels[String(upgradeHeader)] ?? '未確認'}、meta ${analysis.found.metaUpgrade ? 'あり' : 'なし'}`,
      ...(unresolved ? [`未解析 ${String(unresolved)} 件`] : []), runtimeScope,
    ].join(' ／ '),
    evidence: (extraCount ? '静的 HTML に HTTP の送信先・参照先があります。ブラウザーの実際の動作は未確認です。'
      : (unresolved ? '解析できなかった参照があるため、HTTP 参照の有無を判定できません。'
        : 'この追加項目の対象箇所に HTTP 参照はありません。基本項目で確認した参照は、上の種類別内訳に含みます。外部 CSS の中身と、スクリプトが実行時に読み込む先は未確認です。'))
      + (upgrade ? 'upgrade-insecure-requests の記載を確認しました。ブラウザーによる書き換え、実際の読み込み、別オリジンへの画面遷移やフォーム送信への適用は未確認です。' : ''),
    metrics: { extraHttp: extraCount, ...Object.fromEntries(buckets.map(([bucket, , count]) => [bucket, count])), unresolved },
  };
}

// ---- 所見（動的解析。結果がなければ未確認） ----

type DynamicReason = 'not-run' | 'not-approved' | 'failed' | 'timeout' | 'invalid' | 'isolation-breach' | 'target-mismatch';

const DYNAMIC_REASONS: Readonly<Record<DynamicReason, string>> = {
  'not-run': 'ブラウザーでのスクリプト実行（動的解析）は今回実施していません。',
  'not-approved': '動的解析は承認済みの検証環境（http://127.0.0.1:3000）だけで実行します。この対象では実行していません。',
  'failed': '動的解析を完了できませんでした。',
  'timeout': '動的解析が制限時間に達しました。',
  'invalid': '動的解析の結果の形式を検証できなかったため使用していません。',
  'isolation-breach': '許可していない通信先への要求が遮断されずに記録されたため、結果を使用していません。隔離の設定を確認してください。',
  'target-mismatch': '動的解析の対象がこの診断の対象と一致しないため使用していません。',
};

function isDynamicReason(value: string): value is DynamicReason {
  return Object.hasOwn(DYNAMIC_REASONS, value);
}
const DYNAMIC_LOADS = {
  id: 'dynamic-loads', category: 'external', scoreable: false, analysis: 'dynamic',
  title: 'スクリプトが実行時に決める読み込み先',
  criterion: '読み込み先が JavaScript の実行時に決まるもの（要素の生成・動的 import・fetch・タグマネージャー経由の追加読み込み）は、ブラウザーで実行した結果（動的解析）がある場合だけ通信先を表示します。動的解析は検証環境（127.0.0.1:3000）に限り、許可外の通信先への要求は遮断して宛先のホスト名だけを記録します。',
  recommendation: 'タグマネージャーやスクリプトが読み込む提供元を管理画面で棚卸しし、CSP の script-src・connect-src で許可範囲を制限します。',
  verify: 'ブラウザーの開発者ツールのネットワーク表示で、ページ表示時の通信先を確認してください。',
};
const DYNAMIC_COOKIES = {
  id: 'dynamic-cookies', category: 'cookies', scoreable: false, analysis: 'dynamic', field: 'document.cookie / Cookie ストア',
  title: 'スクリプトが設定する Cookie の属性',
  criterion: 'ブラウザーで実行した後の Cookie の Secure・HttpOnly・SameSite を、Set-Cookie の項目（cookie-flags）と同じ規則で数えます。名前と値は扱いません。',
  recommendation: 'スクリプトが発行する Cookie の提供元と用途を確認し、Secure と用途に合う SameSite を指定します。',
  verify: 'ブラウザーの開発者ツールの Cookie 一覧で、ページ表示後の Cookie の属性を確認してください。',
};

function staticHintText(analysis: StaticAnalysis, page: URL, includeHostNames: boolean): string[] {
  const { found, scripts, hints: { counts, candidates, candidateTotal } } = analysis;
  const external = scripts.filter(({ url }) => url.origin !== page.origin).length;
  const frames = analysis.covered.resolved.filter(({ kind }) => kind === 'frame').length + found.srcdocFrames;
  const loaders = LOADER_HINTS.filter(([id]) => id !== 'cookie' && (counts.get(id) ?? 0) !== 0).map(([id, label]) => `${label} ${String(counts.get(id))}`);
  return [
    `静的解析の手がかり: 外部スクリプト ${String(external)} 件、同一オリジンのスクリプト ${String(scripts.length - external)} 件、インラインスクリプト ${String(found.inline.length)} 件、実行されない script ${String(found.inertScripts)} 件、イベント属性 ${String(found.handlers)} 件、javascript: URL ${String(found.javascriptUrls)} 件、iframe ${String(frames)} 件`
      + (found.runtimeRules ? `、importmap・speculationrules ${String(found.runtimeRules)} 件` : ''),
    `インラインスクリプトの動的読み込みの記述: ${loaders.length ? loaders.join('、') : 'なし'}`,
    ...(candidateTotal ? [includeHostNames
      ? `インラインスクリプト内の URL 文字列のホスト（候補・未確認）: ${candidates.join('、')}${candidateTotal > candidates.length ? `、ほか ${String(candidateTotal - candidates.length)} 件` : ''}`
      : `インラインスクリプト内の URL 文字列のホスト（候補・未確認）: ${String(candidateTotal)} 件`] : []),
  ];
}

function dynamicReason(dynamic: DynamicResult | undefined | null, page: URL): DynamicReason | null {
  if (dynamic === undefined || dynamic === null) return 'not-run';
  if (dynamic.state !== 'observed') return isDynamicReason(dynamic.state) ? dynamic.state : 'invalid';
  return dynamic.target === page.origin ? null : 'target-mismatch';
}

function observedLoads(dynamic: DynamicResult, page: URL): DynamicCheck {
  const network = dynamic.requests.filter(
    (request): request is NormalizedRequest & { readonly host: string } =>
      request.host !== undefined && request.host !== null && request.host !== '');
  const blockedRequests = network.filter((request) => request.blocked === true);
  const fetched = network.filter((request) => request.blocked !== true);
  const insecure = page.protocol === 'https:' ? network.filter(({ scheme }) => scheme === 'http:' || scheme === 'ws:').length : 0;
  const listOf = (requests: readonly (NormalizedRequest & { readonly host: string })[]): string =>
    formatHosts(groupByHost(requests.map(({ host, resourceType }) => ({ host, label: String(resourceType) }))));
  return {
    ...DYNAMIC_LOADS, dynamicState: 'observed',
    status: insecure ? 'review' : (dynamic.truncated === true || blockedRequests.length !== 0 ? 'unverified' : 'observed'),
    source: `動的解析（${String(dynamic.engine)}、${dynamic.observedAt ?? '観測時刻不明'}。許可外の通信先は遮断）`,
    observedValue: [`動的解析: 要求 ${String(network.length)} 件（取得 ${String(fetched.length)} 件、遮断 ${String(blockedRequests.length)} 件）`,
      `取得した通信先: ${listOf(fetched)}`, `遮断した要求の宛先（未取得）: ${listOf(blockedRequests)}`,
      ...(insecure ? [`HTTP の要求 ${String(insecure)} 件`] : []), ...(dynamic.truncated === true ? ['上限で打ち切り'] : [])].join(' ／ '),
    evidence: blockedRequests.length !== 0 || dynamic.truncated === true
      ? '遮断した通信先や、打ち切りの後に読み込まれるはずだった先は未確認です。宛先はホスト名だけを記録しています。'
      : '検証環境で 1 回表示した間の要求です。操作や時間経過で発生する読み込みは未確認です。',
    metrics: { requests: network.length, fetched: fetched.length, blocked: blockedRequests.length, insecure },
  };
}

function observedCookies(dynamic: DynamicResult): DynamicCheck {
  const base = { ...DYNAMIC_COOKIES, dynamicState: 'observed',
    source: `動的解析（${String(dynamic.engine)}、${dynamic.observedAt ?? '観測時刻不明'}）` };
  if (!dynamic.cookies.length) {
    return { ...base, status: dynamic.truncated === true ? 'unverified' : 'not-applicable', observedValue: '動的解析: Cookie 0 件',
      evidence: dynamic.truncated === true
        ? '打ち切りまでに記録した Cookie は 0 件です。表示完了時と操作後の Cookie は未確認です。'
        : '観測終了時の Cookie ストアは空でした。操作後の Cookie は未確認です。' };
  }
  const { status, observations } = summarizeCookieAttributes(dynamic.cookies, { label: 'Cookie' });
  return {
    ...base, status: status === 'observed' && dynamic.truncated === true ? 'unverified' : status,
    observedValue: `動的解析: ${observations.join(' / ')}`,
    evidence: (dynamic.truncated === true
      ? '記録できた Cookie の属性を集計しました。上限や打ち切りのため、全体の属性は未確認です。'
      : '観測終了時の Cookie ストアにあった Cookie の属性を集計しました。')
      + '名前・値・用途は扱っていません。',
  };
}

function dynamicChecks(analysis: StaticAnalysis | null, page: URL, dynamic: DynamicResult | undefined | null, includeHostNames: boolean): DynamicCheck[] {
  if (dynamic !== undefined && dynamic !== null && dynamicReason(dynamic, page) === null) {
    return [observedLoads(dynamic, page), observedCookies(dynamic)];
  }
  const reason: DynamicReason = dynamicReason(dynamic, page) ?? 'invalid';
  const why: string = DYNAMIC_REASONS[reason];
  const cookieHints = analysis?.hints.counts.get('cookie');
  const common = { status: 'unverified', dynamicState: reason, source: `動的解析: 未実施。手がかりは${STATIC_SOURCE}` };
  return [{
    ...DYNAMIC_LOADS, ...common,
    observedValue: ['動的解析: 未実施（実行時に決まる読み込み先は未確認）', ...(analysis ? staticHintText(analysis, page, includeHostNames) : [NO_HTML.observedValue])].join(' ／ '),
    evidence: `${why}要素の生成・動的 import・fetch・タグマネージャー経由の追加読み込みは、ブラウザーでの実行が必要なため未確認です。外部・同一オリジンの JS ファイルの中身と iframe の中の読み込みは解析していません。`,
  }, {
    ...DYNAMIC_COOKIES, ...common,
    observedValue: ['動的解析: 未実施（スクリプトが設定する Cookie は未確認）',
      analysis ? `インラインスクリプトの document.cookie への代入の記述 ${String(cookieHints)} 件` : NO_HTML.observedValue].join(' ／ '),
    evidence: `${why}Set-Cookie で発行される Cookie は cookie-flags で確認しています。`,
  }];
}

/**
 * 公開ページの読み込み資産を静的に解析し、動的解析の結果（あれば）と合わせた所見を返す。通信しない。
 * @param {string|null} html 取得済みの HTML（512 KiB 以下）。null は未取得。
 * @param {{ target: string, upgradeInsecureRequests?: boolean|null, dynamic?: object, includeStaticHostNames?: boolean, includeDynamic?: boolean }} options
 *   upgradeInsecureRequests は応答ヘッダーの CSP にその指令があるか（null は未確認）。dynamic は runDynamicAnalysis の結果。
 */
export function inspectResourceLoading(html: unknown, {
  target, upgradeInsecureRequests = null, dynamic, includeStaticHostNames = true, includeDynamic = true,
}: InspectResourceLoadingOptions): DynamicCheck[] {
  const page = new URL(target);
  if (typeof html !== 'string' || Buffer.byteLength(html) > MAX_HTML_BYTES || !html.trim()) {
    return [...[SRI, EXTERNAL_DOMAINS, MIXED_EXTRA].map((check) => ({ ...check, status: 'unverified', ...NO_HTML })),
      ...(includeDynamic ? dynamicChecks(null, page, dynamic, includeStaticHostNames) : [])];
  }
  const analysis = analyzeStatic(html, page);
  const runtimeScope = includeDynamic ? DYNAMIC_SCOPE + '（dynamic-loads を参照）' : DYNAMIC_SCOPE;
  return [
    sriCheck(analysis, page), externalDomainsCheck(analysis, includeStaticHostNames, runtimeScope),
    mixedExtraCheck(analysis, page, upgradeInsecureRequests, runtimeScope),
    ...(includeDynamic ? dynamicChecks(analysis, page, dynamic, includeStaticHostNames) : []),
  ];
}

// ---- 動的解析の口と通信先の制限 ----

const blockedVerdict = (reason: string): RequestVerdict => ({ allow: false, reason });

/**
 * 動的解析で許可する要求の規則。承認済みの検証環境のオリジンへの GET・HEAD だけを許し、それ以外は遮断する。
 * permits は件数を数えない判定、decide は件数の上限（予算）も適用する判定。
 */
export function createRequestPolicy({ target, maxRequests = DEFAULT_REQUEST_BUDGET }: CreateRequestPolicyOptions = {}): RequestPolicy {
  const page = typeof target === 'string' ? URL.parse(target) : null;
  if (!page || !APPROVED_DYNAMIC_ORIGINS.includes(page.origin) || page.username || page.password) {
    throw new DynamicAnalysisError('not-approved', '動的解析は承認済みの検証環境だけで実行します。');
  }
  if (!Number.isInteger(maxRequests) || maxRequests < 1 || maxRequests > MAX_DYNAMIC_REQUESTS) {
    throw new DynamicAnalysisError('invalid-limit', '要求数の上限が不正です。');
  }
  const permits: RequestPermitsFn = (url: unknown, method: unknown = 'GET') => {
    const parsed = typeof url === 'string' ? URL.parse(url) : null;
    if (!parsed) return blockedVerdict('invalid-url');
    if (['data:', 'blob:', 'about:'].includes(parsed.protocol)) return { allow: true, reason: 'no-network' };
    const schemeAliases: Record<string, string> = { 'ws:': 'http:', 'wss:': 'https:' };
    const scheme = schemeAliases[parsed.protocol] ?? parsed.protocol;
    if (!HTTP_SCHEMES.has(scheme)) return blockedVerdict('scheme-not-allowed');
    if (parsed.username || parsed.password) return blockedVerdict('credentials');
    if (`${scheme}//${parsed.host}` !== page.origin) return blockedVerdict('origin-not-allowed');
    return ['GET', 'HEAD'].includes(String(method).toUpperCase()) ? { allow: true, reason: 'approved-origin' } : blockedVerdict('method-not-allowed');
  };
  let allowed = 0;
  const decide: RequestDecideFn = (url: unknown, { method }: { readonly method?: unknown } = {}) => {
    const verdict = permits(url, method);
    if (!verdict.allow || verdict.reason === 'no-network') return verdict;
    if (allowed >= maxRequests) return blockedVerdict('budget-exceeded');
    allowed += 1;
    return verdict;
  };
  return Object.freeze({ target: page.href, origin: page.origin, maxRequests, permits, decide });
}

/**
 * ネットワーク層の隔離に使う Chrome の起動引数（未検証の設計値。このモジュールは起動しない）。
 * 承認外の HTTP(S) は到達しないプロキシへ送り（ループバックは Chrome の既定で直結）、名前解決は対象以外を失敗させる。
 */
export function browserIsolationArgs(target: string): readonly string[] {
  const { hostname } = new URL(createRequestPolicy({ target }).target);
  return Object.freeze([
    '--headless=new', '--no-first-run', '--no-default-browser-check', '--disable-background-networking',
    '--disable-component-update', '--disable-sync', '--disable-domain-reliability', '--no-pings',
    '--proxy-server=http://127.0.0.1:9', `--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE ${hostname}`,
    '--force-webrtc-ip-handling-policy=disable_non_proxied_udp',
  ]);
}

function normalizeRequest(entry: unknown, policy: RequestPolicy): NormalizedRequest {
  if (!isRecord(entry) || typeof entry['url'] !== 'string' || entry['url'].length > MAX_URL_LENGTH
      || typeof entry['blocked'] !== 'boolean') return { invalid: true };
  const urlText: string = entry['url'];
  if (!entry['blocked'] && !policy.permits(urlText, entry['method'] ?? 'GET').allow) return { breach: true };
  const url = URL.parse(urlText);
  const web = url !== null && (HTTP_SCHEMES.has(url.protocol) || url.protocol === 'ws:' || url.protocol === 'wss:');
  const type = typeof entry['resourceType'] === 'string' ? entry['resourceType'].toLowerCase() : 'other';
  return {
    host: web ? displayHost(url) : null, scheme: web ? url.protocol : null,
    resourceType: RESOURCE_TYPES.has(type) ? type : 'other', blocked: entry['blocked'],
  };
}

function normalizeCookie(entry: unknown): NormalizedCookie | null {
  if (!isRecord(entry) || typeof entry['secure'] !== 'boolean' || typeof entry['httpOnly'] !== 'boolean') return null;
  const sameSiteValue: unknown = entry['sameSite'];
  const sameSite: string | null = typeof sameSiteValue === 'string' ? sameSiteValue.toLowerCase() : null;
  return {
    secure: entry['secure'], httpOnly: entry['httpOnly'],
    sameSite: sameSite !== null && ['strict', 'lax', 'none'].includes(sameSite) ? sameSite : null,
  };
}

function dynamicResult(state: string, fields: DynamicResultFields = {}): DynamicResult {
  return Object.freeze({
    analysis: 'dynamic',
    state,
    ...(fields.target !== undefined ? { target: fields.target } : {}),
    ...(fields.engine !== undefined ? { engine: fields.engine } : {}),
    ...(fields.observedAt !== undefined ? { observedAt: fields.observedAt } : {}),
    ...(fields.truncated !== undefined ? { truncated: fields.truncated } : {}),
    requests: fields.requests ?? Object.freeze([]),
    cookies: fields.cookies ?? Object.freeze([]),
  });
}

/** 観測結果は信用せずに検証し、ホスト名・種類・属性だけに絞る（URL のパス・クエリ、Cookie の名前と値は捨てる）。 */
export function normalizeDynamicObservation(raw: unknown, policy: RequestPolicy): DynamicResult {
  if (!isRecord(raw)) return dynamicResult('invalid');
  const requestsValue: unknown = raw['requests'];
  const cookiesValue: unknown = raw['cookies'];
  if (!Array.isArray(requestsValue) || (cookiesValue !== undefined && !Array.isArray(cookiesValue))) return dynamicResult('invalid');
  const rawRequests: readonly unknown[] = requestsValue;
  const rawCookies: readonly unknown[] = cookiesValue === undefined ? [] : cookiesValue;
  const requests: NormalizedRequest[] = [];
  for (const entry of rawRequests.slice(0, MAX_DYNAMIC_REQUESTS)) {
    const request = normalizeRequest(entry, policy);
    if (request.breach === true) return dynamicResult('isolation-breach');
    if (request.invalid === true) return dynamicResult('invalid');
    requests.push(Object.freeze(request));
  }
  const cookies: NormalizedCookie[] = [];
  for (const entry of rawCookies.slice(0, MAX_DYNAMIC_COOKIES)) {
    const cookie = normalizeCookie(entry);
    if (cookie === null) return dynamicResult('invalid');
    cookies.push(cookie);
  }
  const engineValue: unknown = raw['engine'];
  const engine = typeof engineValue === 'string' && /^[\w .()+-]{1,60}$/.test(engineValue) ? engineValue : 'ブラウザー（名称不明）';
  const observedAtValue: unknown = raw['observedAt'];
  const observedAt = typeof observedAtValue === 'string' && Number.isFinite(Date.parse(observedAtValue))
    ? new Date(observedAtValue).toISOString() : null;
  return dynamicResult('observed', {
    target: policy.origin, engine, observedAt, requests: Object.freeze(requests), cookies: Object.freeze(cookies),
    truncated: raw['truncated'] === true || rawRequests.length > MAX_DYNAMIC_REQUESTS || rawCookies.length > MAX_DYNAMIC_COOKIES,
  });
}

/**
 * 動的解析を実行する。observer がない、対象が承認外、失敗・時間超過・不正な結果のときは、理由つきの未実施を返す。
 * 例外や生のエラー文は返さない。このモジュールはブラウザーを起動しない（observer 側の責任）。
 */
export async function runDynamicAnalysis(target: string, { observer, timeoutMs = DEFAULT_DYNAMIC_TIMEOUT_MS, maxRequests }: RunDynamicAnalysisOptions = {}): Promise<DynamicResult> {
  if (observer === undefined || observer === null) return dynamicResult('not-run');
  if (typeof observer.observe !== 'function') return dynamicResult('invalid');
  let policy: RequestPolicy;
  try {
    policy = createRequestPolicy({ target, ...(maxRequests === undefined ? {} : { maxRequests }) });
  } catch (error) {
    const code: unknown = isRecord(error) ? error['code'] : error instanceof DynamicAnalysisError ? error.code : undefined;
    return dynamicResult(code === 'invalid-limit' ? 'invalid' : 'not-approved');
  }
  const controller = new AbortController();
  let timer: ReturnType<typeof setTimeout> | undefined;
  const deadline: Promise<never> = new Promise((_resolve, reject) => {
    timer = setTimeout(() => {
      controller.abort();
      reject(new DynamicAnalysisError('timeout', 'deadline'));
    }, timeoutMs);
  });
  try {
    // Promise.race が observation の拒否も受け取るため、期限の後に失敗しても未処理の拒否にならない（テストで確認）。
    const observation = Promise.resolve().then(() => observer.observe({ target: policy.target, decide: policy.decide, signal: controller.signal }));
    return normalizeDynamicObservation(await Promise.race([observation, deadline]), policy);
  } catch (error) {
    return dynamicResult(error instanceof DynamicAnalysisError && error.code === 'timeout' ? 'timeout' : 'failed');
  } finally {
    clearTimeout(timer);
  }
}