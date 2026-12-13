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
// @types/node が無いため、node:buffer（Buffer.byteLength）は文字列指定子の動的読込で最小型に絞り、
// 未移行の web-passive.mjs（cspDirectiveNames / summarizeCookieAttributes）は実行時 import のまま
// 最小の局所型へ絞る（web-eol.mts と同じ作法。inspectResourceLoading / runDynamicAnalysis は
// 同期的に Buffer.byteLength と各関数を使うため top-level await で初期化時に読む）。
import { isRecord } from './web-types.mjs';

/** 診断項目の共通形。 */
export interface DynamicCheck {
  readonly id: string;
  readonly category: string;
  readonly [key: string]: unknown;
}

/** 静的解析で集めた参照1件。url は解決後に付く。 */
interface ResourceRef {
  readonly kind: string;
  readonly ref: string;
  readonly mixed: string | null;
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

type BufferByteLengthFn = (data: string) => number;
type CspDirectiveNamesFn = (value: string) => ReadonlySet<string>;
type SummarizeCookieAttributesFn = (list: readonly NormalizedCookie[], options: { readonly label: string }) => { readonly status: string; readonly observations: string[] };

const bufferSpecifier: string = 'node:buffer';
const bufferModule: unknown = await import(bufferSpecifier);
const bufferValue: unknown = isRecord(bufferModule) ? bufferModule['Buffer'] : undefined;
if (typeof bufferValue !== 'function') {
  throw new TypeError('node:buffer の Buffer を取得できませんでした');
}
const bufferByteLengthValue: unknown = (bufferValue as unknown as { byteLength: unknown })['byteLength'];
if (typeof bufferByteLengthValue !== 'function') {
  throw new TypeError('node:buffer の Buffer.byteLength を取得できませんでした');
}
const bufferByteLength: BufferByteLengthFn = bufferByteLengthValue as BufferByteLengthFn;

const passiveSpecifier: string = './web-passive.mjs';
const passiveModule: unknown = await import(passiveSpecifier);
const cspDirectiveNamesValue: unknown = isRecord(passiveModule) ? passiveModule['cspDirectiveNames'] : undefined;
if (typeof cspDirectiveNamesValue !== 'function') {
  throw new TypeError('./web-passive.mjs の cspDirectiveNames を取得できませんでした');
}
const cspDirectiveNames: CspDirectiveNamesFn = cspDirectiveNamesValue as CspDirectiveNamesFn;
const summarizeCookieAttributesValue: unknown = isRecord(passiveModule) ? passiveModule['summarizeCookieAttributes'] : undefined;
if (typeof summarizeCookieAttributesValue !== 'function') {
  throw new TypeError('./web-passive.mjs の summarizeCookieAttributes を取得できませんでした');
}
const summarizeCookieAttributes: SummarizeCookieAttributesFn = summarizeCookieAttributesValue as SummarizeCookieAttributesFn;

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

const SRI_TOKEN = /^(sha256|sha384|sha512)-([A-Za-z0-9+/_-]+={0,2})(?:\?[\x21-\x7e]*)?$/;
const ALGORITHM_RANK: Record<string, number> = { sha256: 1, sha384: 2, sha512: 3 };
const DIGEST_CHARS: Record<string, number> = { sha256: 43, sha384: 64, sha512: 86 };
const EXTRA_REFERENCES = [
  ['form', 'action', 'form', 'form'], ['button', 'formaction', 'form', 'form'], ['input', 'formaction', 'form', 'form'],
  ['object', 'data', 'embed', 'blockable'], ['embed', 'src', 'embed', 'blockable'], ['track', 'src', 'media', 'blockable'],
];
const ICON_RELATIONS = ['icon', 'apple-touch-icon', 'apple-touch-icon-precomposed', 'mask-icon', 'manifest'];
const KIND_LABELS: Record<string, string> = {
  script: 'スクリプト', stylesheet: 'スタイルシート', image: '画像', media: '音声・動画', frame: 'iframe',
  embed: 'object・embed', form: 'フォーム送信先', preload: '先読み', hint: '接続ヒント', icon: 'アイコン・マニフェスト',
  css: 'CSS 内の参照', navigation: '転送（meta refresh）',
};
const MIXED_LABELS = [['blockable', 'ブラウザーが遮断する種類'], ['upgradable', '自動で HTTPS 化を試みる種類（img・audio・video の src）'], ['form', 'フォーム送信先'], ['other', '種類により扱いが異なるもの（CSS・アイコン・転送など）']];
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
    const name = (key as string).toLowerCase();
    if (!parsed.has(name)) parsed.set(name, doubleQuoted ?? singleQuoted ?? bare ?? '');
  }
  return parsed;
}

function decodeAttribute(ref: string): string | undefined {
  let unsupportedEntity = false;
  const decoded = ref.replace(/&(?:#(x[0-9a-f]+|[0-9]+);?|([a-z][a-z0-9]*);)/gi, (entity: string, numeric: string, name: string) => {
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
    while (position < value.length && (space.test(value[position] as string) || value[position] === ',')) position += 1;
    const start = position;
    while (position < value.length && !space.test(value[position] as string)) position += 1;
    const token = value.slice(start, position);
    if (!token) break;
    if (token.endsWith(',')) {
      retain(token.replace(/,+$/, ''));
      continue;
    }
    const descriptorStart = position;
    let parens = 0;
    while (position < value.length) {
      const char = value[position] as string;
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
  return { integrity: attrs.has('integrity') ? decodeAttribute(attrs.get('integrity') as string) : null, crossorigin: attrs.has('crossorigin') };
}

function recordScript(found: StaticInventory, attrs: Map<string, string>, content: string | null): void {
  const scriptType = decodeAttribute(attrs.get('type') ?? '')?.trim().toLowerCase();
  const mime = scriptType?.split(';')[0].trim();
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
  if (ref?.trim()) retain(found, { kind: 'script', ref, mixed: 'blockable', module, sri: sriAttributes(attrs) });
}

function linkKind(relation: string, attrs: Map<string, string>): { readonly kind: string; readonly mixed: string | null } | null {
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
  if (!ref?.trim()) return;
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