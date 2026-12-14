// NOT-WIRED (quarantine, 監査 G8): web-audit.mjs / web-signals.mjs /
// ルートからは参照されていない隔離資産。本番 CMS 検出は web-signals.mjs が担う。
// 公開HTML・応答ヘッダー・資産URL参照から CMS／フレームワーク／サーバー製品を複数証拠で識別する純粋関数。
// 入力は呼び出し側が集めた素データのみ受け取り、ネットワーク取得はしない。
// 版は明示宣言（meta generator・製品ヘッダー等）だけを候補とし、資産URLのクエリ（例: ?ver=）は版として扱わない。
// HTML走査は軽量なタグ単位スキャンである（コメントと script/style 等の本文は対象外）。完全なDOM解析ではない。
import { detectionConfidenceLevel, downgradeDetectionLevel } from './detect/fingerprints.mjs';
const MAX_GENERATORS = 16;
const MAX_ASSETS = 2048;
const MAX_HEADERS = 128;
const MAX_HEADER_VALUE = 2048;
const MAX_DETAIL = 160;
const LEVELS = ['low', 'medium', 'high'];
const STRENGTH_RANK = { hint: 0, structural: 1, declared: 2 };
const VERSION_RE = /^[0-9]{1,5}(?:\.[0-9]{1,5}){0,3}$/;
// 製品の公開出力に基づく自前の手がかり集。第三者の指紋データベースは転載していない。
const PRODUCTS = [
    {
        id: 'wordpress', name: 'WordPress', kind: 'cms',
        generator: [/^WordPress(?=\s|$)(?:\s+(\d\S*))?/i],
        assetPaths: [/\/wp-content\//i, /\/wp-includes\//i, /\/wp-admin\//i, /\/wp-json\//i],
        cookieNames: [/^wordpress_/i, /^wp-settings-/i],
    },
    {
        id: 'drupal', name: 'Drupal', kind: 'cms',
        generator: [/^Drupal(?=\s|$)(?:\s+(\d\S*))?/i],
        headerPresent: ['x-drupal-cache', 'x-drupal-dynamic-cache'],
        assetPaths: [
            /\/sites\/(?:default|all)\/(?:themes|modules)\//i,
            /\/(?:core\/misc|misc)\/drupal(?:\.init)?(?:\.min)?\.js$/i,
        ],
        genericAssetPaths: [/\/sites\/(?:default|all)\/files\//i],
        cookieNames: [/^S?SESS[a-z0-9_-]{8,}$/i],
    },
    {
        id: 'joomla', name: 'Joomla!', kind: 'cms',
        generator: [/^Joomla!(?=\s|$)(?:\s+-\s+(\d\S*))?/i, /^Joomla!\s+(\d\S*)/i],
        assetPaths: [/\/media\/jui\//i],
        genericAssetPaths: [/\/media\/system\/js\//i, /\/components\/com_[a-z0-9_]+\//i],
    },
    {
        id: 'movable-type', name: 'Movable Type', kind: 'cms',
        generator: [/^Movable Type(?: Pro| Advanced)?(?=\s|$)(?:\s+(\d\S*))?/i],
        assetPaths: [/\/mt-static\//i],
    },
    {
        id: 'nextjs', name: 'Next.js', kind: 'framework',
        poweredBy: [/^Next\.js(?:\s+(\d\S*))?$/i],
        headerPresent: ['x-nextjs-cache'],
        assetPaths: [/\/_next\/static\//i],
    },
    { id: 'nuxt', name: 'Nuxt', kind: 'framework', assetPaths: [/\/_nuxt\//i] },
    { id: 'sveltekit', name: 'SvelteKit', kind: 'framework', assetPaths: [/\/_app\/immutable\//i] },
    {
        id: 'astro', name: 'Astro', kind: 'ssg',
        generator: [/^Astro(?=\s|$)(?:\s+v(\d\S*))?/i],
        assetPaths: [/\/_astro\//i],
    },
    { id: 'angular', name: 'Angular', kind: 'framework' },
];
const SERVER_PRODUCTS = [
    { id: 'nginx', name: 'nginx', kind: 'server', serverToken: 'nginx' },
    { id: 'apache-httpd', name: 'Apache HTTP Server', kind: 'server', serverToken: 'apache' },
    { id: 'apache-tomcat', name: 'Apache Tomcat', kind: 'server', serverToken: 'apache-coyote', versionless: true },
    { id: 'microsoft-iis', name: 'Microsoft IIS', kind: 'server', serverToken: 'microsoft-iis' },
    { id: 'litespeed', name: 'LiteSpeed Web Server', kind: 'server', serverToken: 'litespeed' },
    { id: 'openresty', name: 'OpenResty', kind: 'server', serverToken: 'openresty' },
    { id: 'caddy', name: 'Caddy', kind: 'server', serverToken: 'caddy' },
    { id: 'tengine', name: 'Tengine', kind: 'server', serverToken: 'tengine' },
    { id: 'kestrel', name: 'Kestrel', kind: 'server', serverToken: 'kestrel' },
    { id: 'cloudflare', name: 'Cloudflare', kind: 'cdn', serverToken: 'cloudflare' },
    { id: 'cloudfront', name: 'Amazon CloudFront', kind: 'cdn', serverToken: 'cloudfront' },
    { id: 'akamai', name: 'Akamai', kind: 'cdn', serverToken: 'akamaighost' },
    {
        id: 'php', name: 'PHP', kind: 'runtime',
        poweredBy: [/^PHP(?:\/(\S+))?$/i],
    },
    {
        id: 'aspnet', name: 'ASP.NET', kind: 'runtime',
        poweredBy: [/^ASP\.NET$/i],
    },
    {
        id: 'express', name: 'Express', kind: 'runtime',
        poweredBy: [/^Express$/i],
    },
];
const ALL_PRODUCTS = [...PRODUCTS, ...SERVER_PRODUCTS];
const RULE_BY_ID = new Map(ALL_PRODUCTS.map(rule => [rule.id, rule]));
const RULE_BY_SERVER_TOKEN = new Map(SERVER_PRODUCTS
    .filter((rule) => rule.serverToken !== undefined)
    .map(rule => [rule.serverToken, rule]));
const MARKERS = [
    {
        productId: 'drupal', code: 'drupal-settings', label: 'data-drupal-selector 属性',
        pattern: /\bdata-drupal-selector\s*=\s*(?:"drupal-settings-json"|'drupal-settings-json'|drupal-settings-json(?=[\s/>]))/i,
        strength: 'structural',
    },
    {
        productId: 'nextjs', code: 'next-data', label: '__NEXT_DATA__ 要素',
        pattern: /\bid\s*=\s*(?:"__NEXT_DATA__"|'__NEXT_DATA__'|__NEXT_DATA__(?=[\s/>]))/i,
        strength: 'structural',
    },
    {
        productId: 'nuxt', code: 'nuxt-root', label: '__nuxt 要素',
        pattern: /\bid\s*=\s*(?:"__nuxt"|'__nuxt'|__nuxt(?=[\s/>]))/i,
        strength: 'structural',
    },
    {
        productId: 'sveltekit', code: 'sveltekit-marker', label: 'data-sveltekit-preload-data 属性',
        pattern: /\bdata-sveltekit-preload-data\b/i,
        strength: 'structural',
    },
    {
        productId: 'angular', code: 'ng-version', label: 'ng-version 属性の宣言',
        pattern: /\bng-version\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>`]+))/i,
        strength: 'declared', versionGroup: 1,
    },
];
function capDetail(value) {
    const flattened = value.replace(/[\u0000-\u001f\u007f]+/g, ' ').trim().slice(0, MAX_DETAIL);
    return flattened;
}
function addEvidence(acc, item) {
    if (acc.codes.has(item.code))
        return;
    acc.codes.add(item.code);
    acc.evidence.push({ ...item, detail: capDetail(item.detail) });
}
/** raw が undefined のときは版の言及なし。文字列なら検証し、不正な表記は null（解釈不能）として記録する。 */
function addDeclaredVersion(acc, raw) {
    if (raw === undefined)
        return;
    const token = raw.trim().replace(/[;,]+$/, '');
    acc.declaredVersions.add(VERSION_RE.test(token) ? token : null);
}
function decodeAttr(value) {
    const named = {
        amp: '&', quot: '"', apos: "'", lt: '<', gt: '>', colon: ':', sol: '/', period: '.', nbsp: '\u00a0',
    };
    return value.replace(/&(#x[0-9a-f]+|#[0-9]+|[a-z][a-z0-9]*);/gi, (whole, body) => {
        if (body.startsWith('#')) {
            const hex = body[1] === 'x' || body[1] === 'X';
            const codePoint = Number.parseInt(hex ? body.slice(2) : body.slice(1), hex ? 16 : 10);
            return Number.isInteger(codePoint) && codePoint > 0 && codePoint <= 0x10ffff
                && (codePoint < 0xd800 || codePoint > 0xdfff) ? String.fromCodePoint(codePoint) : whole;
        }
        return named[body.toLowerCase()] ?? whole;
    });
}
function parseAttrs(raw) {
    const attrs = new Map();
    const attrRe = /([^\s"'<>/=]+)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>\x60]+)))?/g;
    for (const match of raw.matchAll(attrRe)) {
        const name = (match[1] ?? '').toLowerCase();
        if (!name || attrs.has(name))
            continue;
        attrs.set(name, decodeAttr(match[2] ?? match[3] ?? match[4] ?? ''));
    }
    return attrs;
}
/** コメントと本文要素の中身を取り除く。本文内の文字列をタグとして誤認しないための軽量な前処理。 */
function blankRawTextBodies(html) {
    const noComments = html.replace(/<!--[\s\S]*?(?:-->|$)/g, '');
    const rawTag = '(script|style|textarea|title|xmp|iframe|noembed|noframes|noscript)';
    const re = new RegExp(`(<${rawTag}\\b(?:[^>"']|"[^"]*"|'[^']*')*>)[\\s\\S]*?(?=<\\/\\2\\s*>|$)`, 'gi');
    return noComments.replace(re, '$1');
}
function scanHtml(html) {
    const stripped = blankRawTextBodies(html);
    const generators = [];
    const metaRe = /<meta\b((?:[^>"']|"[^"]*"|'[^']*')*)>/gi;
    for (const match of stripped.matchAll(metaRe)) {
        if (generators.length >= MAX_GENERATORS)
            break;
        const attrs = parseAttrs(match[1] ?? '');
        if ((attrs.get('name') ?? '').trim().toLowerCase() === 'generator') {
            generators.push((attrs.get('content') ?? '').trim().slice(0, 256));
        }
    }
    return { generators, stripped };
}
function normalizeHeaders(headers) {
    const map = new Map();
    if (!headers || typeof headers !== 'object' || Array.isArray(headers))
        return map;
    for (const [name, value] of Object.entries(headers).slice(0, MAX_HEADERS)) {
        const key = name.trim().toLowerCase();
        if (!key)
            continue;
        const values = (Array.isArray(value) ? value : [value])
            .filter((item) => typeof item === 'string')
            .map(item => item.trim())
            .filter(item => item.length > 0 && item.length <= MAX_HEADER_VALUE);
        if (values.length)
            map.set(key, [...(map.get(key) ?? []), ...values]);
    }
    return map;
}
function headerValues(headers, name) {
    return headers.get(name) ?? [];
}
function headerJoined(headers, name) {
    const values = headerValues(headers, name);
    return values.length ? values.join(', ') : undefined;
}
function parsePageUrl(raw) {
    if (typeof raw !== 'string' || !raw.trim())
        return undefined;
    try {
        const url = new URL(raw.trim());
        return url.protocol === 'http:' || url.protocol === 'https:' ? url : undefined;
    }
    catch {
        return undefined;
    }
}
/** true: ページと同一オリジン、false: 他オリジン、undefined: 判定できない。 */
function sameOriginAsPage(value, page) {
    if (!page)
        return undefined;
    try {
        return new URL(value, page).origin === page.origin;
    }
    catch {
        return undefined;
    }
}
function assetPathname(raw, page) {
    const text = raw.trim();
    if (page) {
        try {
            const url = new URL(text, page);
            return { pathname: url.pathname, sameOrigin: url.origin === page.origin };
        }
        catch {
            return { pathname: text.split(/[?#]/, 1)[0] ?? text, sameOrigin: undefined };
        }
    }
    try {
        const url = new URL(text);
        return { pathname: url.pathname, sameOrigin: undefined };
    }
    catch {
        return { pathname: text.split(/[?#]/, 1)[0] ?? text, sameOrigin: undefined };
    }
}
function cookieNames(headers) {
    const names = [];
    for (const value of headerValues(headers, 'set-cookie')) {
        const name = value.split('=', 1)[0]?.trim() ?? '';
        if (name && name.length <= 128 && !/\s/.test(name))
            names.push(name);
    }
    return names;
}
/** RFC 9110 の product トークン。括弧内のコメントは捨てる。 */
function productTokens(value) {
    if (value === undefined || value === '')
        return [];
    return value.replace(/\([^()]*\)/g, ' ').split(/\s+/).filter(Boolean).slice(0, 16).map(token => {
        const slash = token.indexOf('/');
        return slash === -1
            ? { name: token, raw: token }
            : { name: token.slice(0, slash), version: token.slice(slash + 1) || undefined, raw: token };
    });
}
function accFor(accs, rule) {
    let acc = accs.get(rule.id);
    if (!acc) {
        acc = { rule, evidence: [], codes: new Set(), declaredVersions: new Set() };
        accs.set(rule.id, acc);
    }
    return acc;
}
function matchAny(patterns, value) {
    for (const pattern of patterns) {
        const match = pattern.exec(value);
        if (match)
            return match;
    }
    return null;
}
function applyGenerators(accs, values, code, label, source) {
    for (const rule of ALL_PRODUCTS) {
        if (!rule.generator)
            continue;
        for (const value of values) {
            const match = matchAny(rule.generator, value);
            if (!match)
                continue;
            const acc = accFor(accs, rule);
            addEvidence(acc, { code, label, source, strength: 'declared', detail: value });
            addDeclaredVersion(acc, match[1]);
        }
    }
}
function applyPoweredBy(accs, values) {
    for (const rule of ALL_PRODUCTS) {
        if (!rule.poweredBy)
            continue;
        for (const value of values) {
            const match = matchAny(rule.poweredBy, value);
            if (!match)
                continue;
            const acc = accFor(accs, rule);
            addEvidence(acc, {
                code: 'x-powered-by', label: 'X-Powered-By の製品表記', source: 'header', strength: 'declared', detail: value,
            });
            addDeclaredVersion(acc, match[1]);
        }
    }
}
function applyMarkers(accs, stripped) {
    for (const marker of MARKERS) {
        const match = marker.pattern.exec(stripped);
        if (!match)
            continue;
        const rule = RULE_BY_ID.get(marker.productId);
        if (!rule)
            continue;
        const acc = accFor(accs, rule);
        addEvidence(acc, {
            code: marker.code, label: marker.label, source: 'html', strength: marker.strength, detail: match[0],
        });
        if (marker.versionGroup !== undefined) {
            const groups = match.slice(marker.versionGroup);
            const raw = groups.find((group) => group !== undefined);
            addDeclaredVersion(acc, raw);
        }
    }
}
function applyHeaderEvidence(accs, headers, page) {
    for (const token of productTokens(headerJoined(headers, 'server'))) {
        const rule = RULE_BY_SERVER_TOKEN.get(token.name.toLowerCase());
        if (!rule)
            continue;
        const acc = accFor(accs, rule);
        addEvidence(acc, {
            code: 'server-token', label: 'Server ヘッダーの製品表記', source: 'header', strength: 'declared', detail: token.raw,
        });
        if (rule.versionless !== true)
            addDeclaredVersion(acc, token.version);
    }
    for (const rule of ALL_PRODUCTS) {
        for (const name of rule.headerPresent ?? []) {
            if (!headerValues(headers, name).length)
                continue;
            addEvidence(accFor(accs, rule), {
                code: 'product-header', label: '製品固有の応答ヘッダー', source: 'header', strength: 'structural', detail: name,
            });
        }
    }
    const wordpress = RULE_BY_ID.get('wordpress');
    if (!wordpress)
        return;
    for (const value of headerValues(headers, 'x-pingback')) {
        if (!/xmlrpc\.php/i.test(value))
            continue;
        const remote = sameOriginAsPage(value, page) === false;
        addEvidence(accFor(accs, wordpress), {
            code: 'wp-pingback', label: 'X-Pingback ヘッダー', source: 'header',
            strength: remote ? 'hint' : 'structural', detail: `x-pingback: ${value}`,
        });
    }
    for (const value of headerValues(headers, 'link')) {
        const target = /<([^<>]*api\.w\.org[^<>]*)>/i.exec(value)?.[1];
        if (target === undefined)
            continue;
        const remote = sameOriginAsPage(target, page) === false;
        addEvidence(accFor(accs, wordpress), {
            code: 'wp-rest-link', label: 'Link ヘッダーの REST API 参照', source: 'header',
            strength: remote ? 'hint' : 'structural', detail: `link: ${target}`,
        });
    }
}
function applyCookies(accs, headers) {
    const names = cookieNames(headers);
    if (!names.length)
        return;
    for (const rule of ALL_PRODUCTS) {
        if (!rule.cookieNames)
            continue;
        for (const name of names) {
            if (!rule.cookieNames.some(pattern => pattern.test(name)))
                continue;
            addEvidence(accFor(accs, rule), {
                code: 'cookie-name', label: '製品固有のクッキー名', source: 'cookie', strength: 'hint', detail: name,
            });
            break;
        }
    }
}
function applyAssets(accs, assetUrls, page) {
    let processed = 0;
    for (const raw of assetUrls) {
        if (processed >= MAX_ASSETS)
            break;
        if (typeof raw !== 'string' || !raw.trim())
            continue;
        processed += 1;
        const { pathname, sameOrigin } = assetPathname(raw, page);
        if (!pathname)
            continue;
        for (const rule of ALL_PRODUCTS) {
            const structural = rule.assetPaths?.some(pattern => pattern.test(pathname)) ?? false;
            const generic = rule.genericAssetPaths?.some(pattern => pattern.test(pathname)) ?? false;
            if (!structural && !generic)
                continue;
            const remote = sameOrigin === false;
            if (structural) {
                addEvidence(accFor(accs, rule), {
                    code: remote ? 'asset-path-remote' : 'asset-path',
                    label: remote ? '他オリジンの製品パス参照（間接的）' : '製品固有の資産パス参照',
                    source: 'asset', strength: remote ? 'hint' : 'structural', detail: pathname,
                });
            }
            // 汎用パスは同一オリジンでも hint とし、単独では低確度に留める（fingerprints の genericPath 相当）。
            if (generic) {
                addEvidence(accFor(accs, rule), {
                    code: remote ? 'asset-path-remote' : 'generic-asset-path',
                    label: remote ? '他オリジンの製品パス参照（間接的）' : '同一オリジンの汎用的な製品パス参照',
                    source: 'asset', strength: 'hint', detail: pathname,
                });
            }
        }
    }
}
const SOURCE_RANK = { html: 0, header: 1, asset: 2, cookie: 3 };
function finalize(acc) {
    const evidence = [...acc.evidence].sort((a, b) => (SOURCE_RANK[a.source] - SOURCE_RANK[b.source])
        || a.code.localeCompare(b.code) || a.detail.localeCompare(b.detail));
    const strongest = Math.max(0, ...evidence.map(item => STRENGTH_RANK[item.strength]));
    const sources = new Set(evidence.map(item => item.source));
    const declared = acc.declaredVersions;
    const candidates = [...declared].filter((v) => v !== null).sort();
    const hasUnparsed = declared.has(null);
    let version = null;
    let versionStatus = 'none';
    let withinConflict = false;
    if (declared.size > 1) {
        versionStatus = 'conflict';
        withinConflict = true;
    }
    else if (declared.size === 1) {
        if (hasUnparsed) {
            versionStatus = 'unparsed';
        }
        else {
            version = candidates[0] ?? null;
            versionStatus = version === null ? 'none' : 'declared';
        }
    }
    // Shared arithmetic with web-signals detection() (detect/fingerprints):
    // strongest rank + independent-source bonus (capped), minus one on conflict.
    const level = detectionConfidenceLevel(strongest, sources.size > 1, withinConflict);
    return {
        rule: acc.rule, evidence, level, version, versionCandidates: candidates,
        versionStatus, withinConflict, hasUnparsed, levelBeforeCross: level,
    };
}
/** 実行時境界の防御: JS呼び出し側から null やプリミティブが渡っても空入力に倒す。個別フィールドの検証は利用箇所の防御チェックが行う。 */
function isCmsDetectInput(value) {
    return typeof value === 'object' && value !== null;
}
/**
 * 公開HTML・応答ヘッダー・資産URL参照から製品候補を識別する純粋関数。
 * 確度は最強の証拠で決まり、独立した入手元が複数あると1段上がる（上限: 高）。
 * 同一製品で宣言版が矛盾する場合は版を確定せず確度を1段下げる。
 * 異なるCMSが中以上の確度で競合する場合は両方の確度と版を確定しない。
 */
export function detectCmsComponents(input) {
    const rawInput = input;
    const source = isCmsDetectInput(rawInput) ? rawInput : {};
    const page = parsePageUrl(source.pageUrl);
    const headers = normalizeHeaders(source.headers);
    const accs = new Map();
    if (typeof source.html === 'string' && source.html.trim()) {
        const { generators, stripped } = scanHtml(source.html);
        applyGenerators(accs, generators, 'generator', 'meta generator の宣言', 'html');
        applyMarkers(accs, stripped);
    }
    applyGenerators(accs, headerValues(headers, 'x-generator'), 'x-generator', 'X-Generator ヘッダーの宣言', 'header');
    const poweredByParts = (headerJoined(headers, 'x-powered-by') ?? '').split(',').map(part => part.trim()).filter(Boolean);
    applyPoweredBy(accs, poweredByParts);
    applyHeaderEvidence(accs, headers, page);
    applyCookies(accs, headers);
    if (Array.isArray(source.assetUrls))
        applyAssets(accs, source.assetUrls, page);
    const finals = [...accs.values()].map(finalize);
    const conflicts = [];
    for (const item of finals) {
        if (!item.withinConflict)
            continue;
        const suffix = item.hasUnparsed ? '（解釈できない表記を含む）' : '';
        conflicts.push({
            productIds: [item.rule.id], reason: 'version-conflict',
            detail: `${item.rule.name} の宣言版が複数あります: ${item.versionCandidates.join(', ') || '版候補なし'}${suffix}`,
        });
    }
    const competing = finals.filter(item => item.rule.kind === 'cms' && item.levelBeforeCross >= 1);
    if (competing.length > 1) {
        const ids = competing.map(item => item.rule.id).sort();
        conflicts.push({
            productIds: ids, reason: 'competing-cms',
            detail: `複数のCMS製品を示す手がかりがあります: ${competing.map(item => item.rule.name).join('、')}`,
        });
        for (const item of competing) {
            item.level = downgradeDetectionLevel(item.level);
            item.version = null;
            item.versionStatus = 'conflict';
        }
    }
    const components = finals.map(item => ({
        productId: item.rule.id,
        name: item.rule.name,
        kind: item.rule.kind,
        confidence: LEVELS[item.level] ?? 'low',
        version: item.version,
        versionCandidates: item.versionCandidates,
        versionStatus: item.versionStatus,
        evidence: item.evidence,
    })).sort((a, b) => (LEVELS.indexOf(b.confidence) - LEVELS.indexOf(a.confidence)) || a.productId.localeCompare(b.productId));
    conflicts.sort((a, b) => a.reason.localeCompare(b.reason) || a.productIds.join(',').localeCompare(b.productIds.join(',')));
    return { components, conflicts };
}
