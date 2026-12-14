// トップページの HTML を走査する（通信はしない）。
// 外部スクリプトの読み込み元、SRI の有無、同一オリジンの JS、混在コンテンツ（http の読み込み）を調べる。
// 正規表現による簡易の走査。引用符の中の '>'、コメント、data-* の属性、<base href>、実体参照（&amp; など）を扱う（R7-37、R7-38、R7-39）。
// スクリプトとして数えるもの：実行される type の script、link rel=modulepreload、link rel=preload as=script。
// 混在コンテンツとして数えるもの：script・img・iframe・audio・video・source の src、img・source の srcset、object の data、embed の src、
// スタイルシートとスクリプトの link の href。
// 完全な HTML の解析ではない（動的に作られる読み込みは対象外。評価側で未確認と明記する）。
const TAG = /<(script|link|img|iframe|audio|video|source|object|embed)\b((?:[^>"']|"[^"]*"|'[^']*')*)>/gi;
const COMMENT = /<!--[\s\S]*?-->/g;
const BASE_TAG = /<base\b((?:[^>"']|"[^"]*"|'[^']*')*)>/i;
// 実行されない type（application/ld+json、text/template など）の script は、スクリプトとして数えない。
const SCRIPT_TYPES = new Set(['', 'module', 'text/javascript', 'application/javascript', 'application/x-javascript',
  'text/x-javascript', 'text/ecmascript', 'application/ecmascript', 'text/jscript', 'text/livescript']);

// 属性の値を名前で取り出す。名前は区切りの後にあるものだけ（data-src や xsrc を含めない）。
function attribute(attrs: string, name: string): string | null {
  const m = new RegExp(`(?:^|\\s)${name}\\s*=\\s*(?:"([^"]*)"|'([^']*)'|([^\\s"'>]+))`, 'i').exec(attrs);
  if (!m) return null;
  const matched = m[1] ?? m[2] ?? m[3];
  return matched === undefined ? null : decodeEntities(matched);
}

// 属性の値に出る基本の実体参照だけを戻す（URL の &amp; を含め、解決前に読む）。
function decodeEntities(value: string): string {
  return value.replace(/&amp;/g, '&').replace(/&quot;/g, '"').replace(/&#39;|&apos;/g, "'").replace(/&lt;/g, '<').replace(/&gt;/g, '>');
}

// 属性が「値のある形で」存在するか（integrity="" や属性名だけは、値があるとみなさない）。
function hasValue(attrs: string, name: string): boolean {
  return (attribute(attrs, name) ?? '').trim() !== '';
}

function hasFlag(attrs: string, name: string): boolean {
  return new RegExp(`(?:^|\\s)${name}(?=\\s|=|$)`, 'i').test(attrs);
}

// link の種類：stylesheet、script（modulepreload と preload as=script）、それ以外は null（数えない）。
function linkKind(attrs: string): 'stylesheet' | 'script' | null {
  const relations = (attribute(attrs, 'rel') ?? '').toLowerCase().split(/\s+/);
  if (relations.includes('stylesheet')) return 'stylesheet';
  if (relations.includes('modulepreload')) return 'script';
  if (relations.includes('preload') && (attribute(attrs, 'as') ?? '').trim().toLowerCase() === 'script') return 'script';
  return null;
}

function isExecutableScript(attrs: string): boolean {
  const type = (attribute(attrs, 'type') ?? '').trim().toLowerCase();
  return SCRIPT_TYPES.has(type === 'module' ? type : (type.split(';')[0] ?? '').trim());
}

// srcset の候補 URL（記述子は除く）。カンマの後に空白がある区切りだけを候補の区切りとみなす（data: URL を割らない）。
function srcsetCandidates(value: string | null): string[] {
  return (value ?? '').split(/,\s+/).map((candidate) => candidate.trim().split(/\s+/)[0] ?? '').filter(Boolean);
}

function references(tag: string, attrs: string): (string | null)[] {
  if (tag === 'link') return [attribute(attrs, 'href')];
  if (tag === 'object') return [attribute(attrs, 'data')];
  const refs: (string | null)[] = [attribute(attrs, 'src')];
  if (tag === 'img' || tag === 'source') refs.push(...srcsetCandidates(attribute(attrs, 'srcset')));
  return refs;
}

/** 外部オリジンのスクリプト参照（SRI・CORS 属性の有無つき）。配列の凍結とは別に、個々の項目は凍結されない。 */
export interface ExternalScript {
  readonly url: string;
  readonly host: string;
  readonly external: true;
  readonly integrity: boolean;
  readonly crossorigin: boolean;
}

/** scanHtml の戻り値。3 つの配列は凍結される。 */
export interface HtmlScanResult {
  readonly externalScripts: readonly ExternalScript[];
  readonly sameOriginScripts: readonly string[];
  readonly mixedContent: readonly string[];
  readonly inlineScripts: number;
}

export function scanHtml(html: unknown, baseUrl: string): HtmlScanResult {
  const pageBase = new URL(baseUrl);
  // 文字列と原始値（数値・真理値・bigint）だけを走査する。それ以外（null・undefined・オブジェクトなど）は空として扱う。
  const text = typeof html === 'string'
    ? html
    : typeof html === 'number' || typeof html === 'boolean' || typeof html === 'bigint'
      ? String(html)
      : '';
  const clean = text.replace(COMMENT, '');
  // <base href> があれば、相対 URL の解決にはそれを使う（ブラウザと同じ）。
  const baseHref = BASE_TAG.exec(clean);
  const baseHrefValue = baseHref ? attribute(baseHref[1] ?? '', 'href') : null;
  const docBase = baseHrefValue !== null
    ? (() => {
        try {
          return new URL(baseHrefValue, pageBase);
        } catch {
          return pageBase;
        }
      })()
    : pageBase;
  const externalScripts: ExternalScript[] = [];
  const sameOriginScripts: string[] = [];
  const mixedContent: string[] = [];
  let inlineScripts = 0;
  for (const match of clean.matchAll(TAG)) {
    const tagName = match[1];
    const attrs = match[2];
    if (tagName === undefined || attrs === undefined) continue;
    const tag = tagName.toLowerCase();
    const kind = tag === 'link' ? linkKind(attrs) : null;
    if (tag === 'link' && kind === null) continue;
    if (tag === 'script' && !isExecutableScript(attrs)) continue;
    const isScript = tag === 'script' || kind === 'script';
    const refs = references(tag, attrs);
    if (tag === 'script' && refs[0] === null) {
      inlineScripts += 1;
      continue;
    }
    for (const [index, ref] of refs.entries()) {
      if (ref === null || ref === '') continue;
      let url: URL;
      try {
        url = new URL(ref, docBase);
      } catch {
        continue;
      }
      if (url.username || url.password) continue;
      if (url.protocol === 'http:' && pageBase.protocol === 'https:') mixedContent.push(url.href);
      // スクリプトとして数えるのは、script の src と link の href（1 番目の参照）だけ。
      if (!isScript || index > 0) continue;
      if (url.origin === pageBase.origin) {
        sameOriginScripts.push(url.href);
      } else {
        externalScripts.push({
          url: url.href,
          host: url.hostname,
          external: true,
          integrity: hasValue(attrs, 'integrity'),
          crossorigin: hasFlag(attrs, 'crossorigin'),
        });
      }
    }
  }
  return {
    externalScripts: Object.freeze(externalScripts),
    sameOriginScripts: Object.freeze([...new Set(sameOriginScripts)]),
    mixedContent: Object.freeze([...new Set(mixedContent)]),
    inlineScripts,
  };
}
