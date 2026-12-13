// 提供元を特定した製品（CMS・プラグイン・Web サーバー）の CVE 照合データの検証と照合。
// 実行時動作は従来の web-product-advisories.mjs と同一に保つ。
// @types/node が無いため、node:crypto（createHash）と node:buffer（Buffer.isBuffer）は
// 文字列指定子の動的読込で最小型に絞り、未移行の web-advisories.mjs（MAX_DATA_AGE_DAYS）も
// 同じ作法で読む（いずれも同期 API のため top-level await で初期化時に読む。
// tls-reference.mts / web-eol.mts と同じ作法）。
import { isRecord } from './web-types.mjs';
import { isFreshSnapshot } from './web-data-freshness.mjs';
const cryptoSpecifier = 'node:crypto';
const cryptoModule = await import(cryptoSpecifier);
const createHashValue = isRecord(cryptoModule) ? cryptoModule['createHash'] : undefined;
if (typeof createHashValue !== 'function') {
    throw new TypeError('node:crypto の createHash を取得できませんでした');
}
const createHash = createHashValue;
const bufferSpecifier = 'node:buffer';
const bufferModule = await import(bufferSpecifier);
const bufferValue = isRecord(bufferModule) ? bufferModule['Buffer'] : undefined;
if (typeof bufferValue !== 'function') {
    throw new TypeError('node:buffer の Buffer を取得できませんでした');
}
const bufferIsBufferValue = bufferValue['isBuffer'];
if (typeof bufferIsBufferValue !== 'function') {
    throw new TypeError('node:buffer の Buffer.isBuffer を取得できませんでした');
}
const bufferIsBuffer = bufferIsBufferValue;
const advisoriesSpecifier = './web-advisories.mjs';
const advisoriesModule = await import(advisoriesSpecifier);
const maxDataAgeDaysValue = isRecord(advisoriesModule) ? advisoriesModule['MAX_DATA_AGE_DAYS'] : undefined;
if (typeof maxDataAgeDaysValue !== 'number') {
    throw new TypeError('./web-advisories.mjs の MAX_DATA_AGE_DAYS を取得できませんでした');
}
const MAX_DATA_AGE_DAYS = maxDataAgeDaysValue;
const MAX_BYTES = 256 * 1024;
const MAX_RECORDS = 500;
const MAX_RANGES = 20;
const MAX_AGE_MS = MAX_DATA_AGE_DAYS * 86_400_000;
const SHA256 = /^[a-f0-9]{64}$/;
const CVE = /^CVE-\d{4}-\d{4,10}$/;
const VERSION = /^(?:0|[1-9]\d{0,4})(?:\.(?:0|[1-9]\d{0,4})){1,3}$/;
const FORMAT = 'product-advisories-v1';
// These are exact detection IDs and upstream publishers, never display-name or partial-name matches.
const PRODUCTS = new Map([
    ['cms:wordpress', {
            vendor: 'wordpress', name: 'WordPress', signal: 'cms', declaration: ['generator'],
            upstream: { 'wordpress.org': ['/news/'] },
        }],
    ['wordpress-plugin:woocommerce', {
            vendor: 'woocommerce', name: 'WooCommerce', signal: 'wp-plugins', declaration: ['generator'],
            upstream: { 'woocommerce.com': ['/posts/', '/document/'], 'github.com': ['/woocommerce/woocommerce/security/advisories/'] },
        }],
    ['wordpress-plugin:elementor', {
            vendor: 'elementor', name: 'Elementor', signal: 'wp-plugins', declaration: ['generator'],
            upstream: { 'elementor.com': ['/blog/', '/help/'], 'github.com': ['/elementor/elementor/security/advisories/'] },
        }],
    ['wordpress-plugin:google-site-kit', {
            vendor: 'google', name: 'Site Kit by Google', signal: 'wp-plugins', declaration: ['generator'],
            upstream: { 'sitekit.withgoogle.com': ['/'], 'github.com': ['/google/site-kit-wp/security/advisories/'] },
        }],
    ['server:nginx', {
            vendor: 'nginx', name: 'nginx', signal: 'server-software', declaration: ['serverToken'],
            upstream: { 'nginx.org': ['/en/security_advisories.html'], 'www.nginx.org': ['/en/security_advisories.html'] },
        }],
    ['server:apache-httpd', {
            vendor: 'apache', name: 'Apache HTTP Server', signal: 'server-software', declaration: ['serverToken'],
            upstream: { 'httpd.apache.org': ['/security/'] },
        }],
]);
const verified = new WeakMap();
const BASE = Object.freeze({
    id: 'product-cve-correlation', category: 'cve', title: 'CMS・プラグイン・Web サーバーの CVE 照合',
    scoreable: false, evidenceLevel: 'inferred',
    criterion: '提供元を特定した製品の公開宣言の版を、提供元情報から確認した対象バージョン範囲に照合します。版の競合、資産ファイルだけの版表記、配布元固有の版表記は照合しません。',
    recommendation: '構成台帳や管理画面で製品、導入版、修正の適用状況を確認し、提供元の案内に従って対応してください。',
    verify: '実際に導入されている製品の提供元と版を確認し、案内の適用条件と照合してください。',
});
function compareVersion(left, right) {
    const a = left.split('.').map(Number);
    const b = right.split('.').map(Number);
    for (let index = 0; index < Math.max(a.length, b.length); index += 1) {
        const difference = (a[index] ?? 0) - (b[index] ?? 0);
        if (difference !== 0)
            return difference;
    }
    return 0;
}
function validVersion(value) {
    return typeof value === 'string' && VERSION.test(value);
}
function trustedSource(value, upstream) {
    const url = typeof value === 'string' && value.length <= 256 ? URL.parse(value) : null;
    if (!url || url.protocol !== 'https:' || url.username || url.password || url.port || url.search
        || /[\s%\\]/.test(value) || !Object.hasOwn(upstream, url.hostname))
        return false;
    const paths = upstream[url.hostname];
    return paths !== undefined
        && paths.some((path) => path.endsWith('/') ? url.pathname.startsWith(path) : url.pathname === path);
}
function prepareRange(range) {
    const { from, through, fixed } = (range ?? {});
    const inclusive = through !== undefined;
    const upper = inclusive ? through : fixed;
    if (!validVersion(from) || !validVersion(upper) || (inclusive && fixed !== undefined)
        || compareVersion(from, upper) > (inclusive ? 0 : -1)) {
        throw new Error('Invalid product advisory range.');
    }
    return { from, upper, inclusive };
}
function utcTime(value) {
    if (typeof value !== 'string' || !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{3})?Z$/.test(value))
        return NaN;
    const time = Date.parse(value);
    if (!Number.isFinite(time))
        return NaN;
    return new Date(time).toISOString() === value.replace(/(\d{2}:\d{2}:\d{2})Z$/, '$1.000Z') ? time : NaN;
}
// The independently recorded digest validates the curated bytes. Each source digest is provenance
// from the curator's archived vendor advisory, not something inferred from the target's response.
export function prepareProductAdvisories(content, expectedSha256) {
    if (!bufferIsBuffer(content) || !content.length || content.length > MAX_BYTES
        || typeof expectedSha256 !== 'string' || !SHA256.test(expectedSha256)
        || createHash('sha256').update(content).digest('hex') !== expectedSha256) {
        throw new Error('Curated product advisory SHA-256 or size is invalid.');
    }
    const bytes = content;
    const { format, reviewedAt, records } = (JSON.parse(bytes.toString('utf8')) ?? {});
    if (format !== FORMAT || !Number.isFinite(utcTime(reviewedAt)) || !Array.isArray(records)
        || !records.length || records.length > MAX_RECORDS) {
        throw new Error('Invalid curated product advisory snapshot.');
    }
    const entries = new Map();
    const seen = new Set();
    for (const record of records) {
        const { kind, vendor, product, cve, sourceUrl, sourceSha256, ranges } = (record ?? {});
        if (typeof kind !== 'string' || typeof product !== 'string')
            throw new Error('Invalid product advisory identity.');
        const key = `${kind}:${product}`;
        const identity = PRODUCTS.get(key);
        if (!identity || vendor !== identity.vendor || typeof cve !== 'string' || !CVE.test(cve)
            || typeof sourceSha256 !== 'string' || !SHA256.test(sourceSha256) || !trustedSource(sourceUrl, identity.upstream)
            || !Array.isArray(ranges) || !ranges.length || ranges.length > MAX_RANGES || seen.has(`${key}:${cve}`)) {
            throw new Error('Invalid curated product advisory record.');
        }
        seen.add(`${key}:${cve}`);
        let list = entries.get(key);
        if (!list) {
            list = [];
            entries.set(key, list);
        }
        list.push({
            kind, vendor: vendor, product, cve, sourceUrl: sourceUrl,
            sourceSha256: sourceSha256, ranges: ranges.map(prepareRange),
        });
    }
    const snapshot = Object.freeze({ format: format, reviewedAt: reviewedAt, sha256: expectedSha256, records: records.length });
    verified.set(snapshot, entries);
    return snapshot;
}
function eligibleVersions(signals) {
    const values = new Map();
    const contested = new Set();
    for (const check of (Array.isArray(signals) ? signals : [])) {
        const checkView = (check ?? {});
        if (!Array.isArray(checkView.detections))
            continue;
        for (const item of checkView.detections) {
            const detection = (item ?? {});
            if (typeof detection.kind !== 'string' || typeof detection.product !== 'string')
                continue;
            const key = `${detection.kind}:${detection.product}`;
            const identity = PRODUCTS.get(key);
            if (!identity || checkView.id !== identity.signal)
                continue;
            // Allow-list (PG-12): only medium/high-confidence detections supply a
            // version. Low, missing, or any other confidence value is skipped
            // fail-closed; producers must stamp an explicit confidence.
            if (detection.confidence !== 'medium' && detection.confidence !== 'high')
                continue;
            if (detection.versionBasis === 'conflict' || detection.versionBasis === 'unparsed')
                contested.add(key);
            if (!['declared', 'declared-and-asset'].includes(detection.versionBasis)
                || !Array.isArray(detection.basis)
                || !detection.basis.some((basis) => identity.declaration.includes((basis ?? {}).code)))
                continue;
            if (!validVersion(detection.version)
                || (values.has(key) && compareVersion(values.get(key), detection.version) !== 0)) {
                contested.add(key);
                continue;
            }
            values.set(key, detection.version);
        }
    }
    for (const key of contested)
        values.delete(key);
    return values;
}
// Every known product seen in the signals, whether or not its version was eligible for matching.
// Lets the report tell a detected product without data apart from a checked-clean product (R14-06).
function detectedProducts(signals) {
    const names = new Map();
    for (const check of (Array.isArray(signals) ? signals : [])) {
        const checkView = (check ?? {});
        if (!Array.isArray(checkView.detections))
            continue;
        for (const item of checkView.detections) {
            const detection = (item ?? {});
            if (typeof detection.kind !== 'string' || typeof detection.product !== 'string')
                continue;
            const key = `${detection.kind}:${detection.product}`;
            const identity = PRODUCTS.get(key);
            if (!identity || checkView.id !== identity.signal)
                continue;
            names.set(key, identity.name);
        }
    }
    return names;
}
function matchesRange(version, range) {
    const { from, upper, inclusive } = range;
    return compareVersion(version, from) >= 0 && compareVersion(version, upper) <= (inclusive ? 0 : -1);
}
/**
 * 製品アドバイザリーの照合元が構成されていない場合の明示的な未照合行。
 * 行を省略すると「照合したうえで候補0件」と区別できないため、構成の有無にかかわらず
 * 常に行を出し、scoreable:false のまま未照合として集計に残す（近傍の CVE 行と同じ扱い）。
 */
export function buildUnverifiedProductAdvisoryCheck() {
    return { ...BASE, status: 'unverified', candidates: [],
        evidence: '検証済みの製品アドバイザリーが構成されていません。', observedValue: '未照合' };
}
export function inspectProductAdvisories(signals, snapshot, { now = new Date() } = {}) {
    const entries = snapshot !== null && typeof snapshot === 'object'
        ? verified.get(snapshot) : undefined;
    if (!entries)
        return buildUnverifiedProductAdvisoryCheck();
    const verifiedSnapshot = snapshot;
    const source = `提供元の案内に基づくローカル照合データ ／ 確認日時 ${verifiedSnapshot.reviewedAt} ／ SHA-256 ${verifiedSnapshot.sha256}`;
    // Freshness goes through the shared web-data-freshness module (R14-04).
    const nowValue = now instanceof Date ? now : NaN;
    if (!isFreshSnapshot('product-advisories', verifiedSnapshot.sha256, verifiedSnapshot.reviewedAt, nowValue, MAX_AGE_MS)) {
        return { ...BASE, source, status: 'unverified', candidates: [],
            evidence: `照合データの確認日は ${MAX_DATA_AGE_DAYS} 日以内の範囲外です。`, observedValue: '未照合' };
    }
    const candidates = [];
    let covered = 0;
    const eligible = eligibleVersions(signals);
    const eligibleCovered = new Set();
    for (const [key, version] of eligible) {
        const recordsForKey = entries.get(key);
        if (!recordsForKey)
            continue;
        covered += 1;
        eligibleCovered.add(key);
        for (const { ranges, ...record } of recordsForKey) {
            const matchedRanges = ranges.filter((range) => matchesRange(version, range));
            if (!matchedRanges.length)
                continue;
            const fixedVersions = [...new Set(matchedRanges.filter(({ inclusive }) => !inclusive).map(({ upper }) => upper))];
            candidates.push({ ...record, component: PRODUCTS.get(key).name, version,
                basis: 'candidate', basisLabel: '公開宣言の版から推定', fixedVersions });
        }
    }
    const fixes = candidates.filter(({ fixedVersions }) => fixedVersions.length)
        .map(({ cve, fixedVersions }) => `${cve}：${fixedVersions.join('、')}`);
    const observedFixes = fixes.length ? ` ／ 提供元が明記した修正版 ${fixes.slice(0, 5).join('、')}`
        + (fixes.length > 5 ? `（全${fixes.length}件中5件表示）` : '') : '';
    // Detected products that could not be matched stay visible instead of collapsing into the same unverified (R14-06).
    const detected = detectedProducts(signals);
    const noData = [...eligible.keys()].filter((key) => !eligibleCovered.has(key)).map((key) => PRODUCTS.get(key).name);
    const ineligible = [...detected.entries()].filter(([key]) => !eligible.has(key)).map(([, name]) => name);
    const gapNotes = [
        ...(noData.length ? [`データなしの検出製品 ${noData.length}件：${noData.join('、')}`] : []),
        ...(ineligible.length ? [`照合対象外の検出製品 ${ineligible.length}件：${ineligible.join('、')}（未確認）`] : []),
    ].join(' ／ ');
    return {
        ...BASE, source, status: candidates.length ? 'review' : 'unverified', candidates,
        sourceUrl: candidates.length ? [...new Set(candidates.map(({ sourceUrl }) => sourceUrl))].slice(0, 10) : undefined,
        observedValue: (candidates.length ? `公開宣言の版に一致する CVE 候補 ${candidates.length} 件${observedFixes}`
            : `公開宣言の版を照合した製品 ${covered} 件、該当する候補 0 件`) + (gapNotes ? ` ／ ${gapNotes}` : ''),
        evidence: '公開宣言は実際の導入版を証明しません。設定、修正のバックポート、配信経路と配信元の差異、対象への影響、悪用の有無は未確認です。'
            + '修正版は提供元の情報に明記された場合に表示します。CVSS 深刻度はこの照合データの対象外です。',
    };
}
