const MULTI_LABEL_SUFFIXES = new Set([
    'co.jp', 'or.jp', 'ne.jp', 'ac.jp', 'ad.jp', 'ed.jp', 'go.jp', 'lg.jp',
    'com.au', 'net.au', 'org.au', 'co.uk', 'org.uk', 'com.br', 'co.nz', 'com.tw',
]);
const DOMAIN_LABEL = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/u;
/** 入力 (URL/ホスト混在可) を検索キー用の小文字ドメインへ寄せる。 */
export function normalizeCompanyDomain(input) {
    let text = input.trim().toLowerCase();
    try {
        text = new URL(text.includes('://') ? text : `https://${text}`).hostname;
    }
    catch {
        throw new TypeError('Company domain is not a valid host.');
    }
    if (text.startsWith('www.'))
        text = text.slice('www.'.length);
    const labels = text.split('.').filter((label) => label !== '');
    if (labels.length < 2 || labels.some((label) => !DOMAIN_LABEL.test(label))) {
        throw new TypeError('Company domain is not a valid host.');
    }
    return labels.join('.');
}
/** 登録可能ドメイン (例: shop.example.co.jp → example.co.jp)。 */
export function registrableDomainOf(domain) {
    const labels = domain.split('.');
    if (labels.length <= 2)
        return domain;
    const lastTwo = labels.slice(-2).join('.');
    if (MULTI_LABEL_SUFFIXES.has(lastTwo) && labels.length >= 3) {
        return labels.slice(-3).join('.');
    }
    return lastTwo;
}
/** 名寄せキー: 法人番号があればそれを、無ければドメインを使う。 */
export function companyDedupeKey(company) {
    const number = (company.corporateNumber ?? '').replace(/\D/gu, '');
    return number !== '' ? `corp:${number}` : `domain:${company.domain}`;
}
function cleanText(value, maxLength) {
    if (typeof value !== 'string')
        return undefined;
    const text = value.replace(/\s+/gu, ' ').trim().slice(0, maxLength);
    return text !== '' ? text : undefined;
}
/**
 * 提供済みの出典データ (運用者が取得した公開情報) を保存形へ正規化する。
 * 未確認項目は undefined のまま保持し、「なし・合格」へ変換しない。
 * 法人番号だけあって会社名が無い等、不整合が疑われる場合は要確認とする。
 */
export function normalizeCompanyRecord(input) {
    const domain = normalizeCompanyDomain(input.domain);
    const confidence = cleanText(input.confidence, 16);
    const name = cleanText(input.name, 200);
    const corporateNumber = cleanText(input.corporateNumber, 64);
    const needsReview = confidence === 'low'
        || (corporateNumber !== undefined && name === undefined);
    const record = {
        domain,
        registrableDomain: registrableDomainOf(domain),
        needsReview,
    };
    const setText = (key, value) => {
        if (value !== undefined)
            Object.assign(record, { [key]: value });
    };
    setText('name', name);
    setText('corporateNumber', corporateNumber);
    setText('industry', cleanText(input.industry, 200));
    setText('location', cleanText(input.location, 200));
    setText('businessSummary', cleanText(input.businessSummary, 1000));
    setText('publicWindow', cleanText(input.publicWindow, 300));
    setText('sourceLabel', cleanText(input.sourceLabel, 100));
    setText('sourceUrl', cleanText(input.sourceUrl, 500));
    setText('confidence', confidence);
    return input.fetchedAt !== undefined ? { ...record, fetchedAt: input.fetchedAt } : record;
}
function isRecord(value) {
    return typeof value === 'object' && value !== null && !Array.isArray(value);
}
function jsonLdCandidates(parsed) {
    if (Array.isArray(parsed)) {
        return parsed.filter(isRecord);
    }
    if (!isRecord(parsed))
        return [];
    const graph = parsed['@graph'];
    const pool = [parsed];
    if (Array.isArray(graph)) {
        for (const entry of graph) {
            if (isRecord(entry))
                pool.push(entry);
        }
    }
    return pool;
}
function typeIncludesOrg(value) {
    const types = typeof value === 'string'
        ? [value]
        : Array.isArray(value)
            ? value.filter((entry) => typeof entry === 'string')
            : [];
    return types.some((type) => type === 'Organization' || type === 'Corporation');
}
/**
 * ページHTML内のJSON-LDからOrganization情報を抽出する (通信はしない)。
 * 取得済みHTMLを運用者が渡す前提。見つからなければ null。
 */
export function extractOrganizationFromJsonLd(html) {
    const match = /<script[^>]*type=["']application\/ld\+json["'][^>]*>([\s\S]*?)<\/script>/iu.exec(html);
    if (match === null || match[1] === undefined)
        return null;
    let parsed;
    try {
        parsed = JSON.parse(match[1]);
    }
    catch {
        return null;
    }
    const org = jsonLdCandidates(parsed)
        .find((candidate) => typeIncludesOrg(candidate['@type']));
    if (org === undefined)
        return null;
    const addressValue = org['address'];
    let location;
    if (typeof addressValue === 'string') {
        location = cleanText(addressValue, 200);
    }
    else if (isRecord(addressValue)) {
        const parts = [
            cleanText(addressValue['addressRegion'], 50),
            cleanText(addressValue['addressLocality'], 50),
        ].filter((part) => part !== undefined);
        location = parts.length > 0 ? parts.join(' ') : undefined;
    }
    const contactValue = org['email'] ?? org['contactPoint'];
    let publicWindow;
    if (typeof contactValue === 'string') {
        publicWindow = cleanText(contactValue, 300);
    }
    else if (isRecord(contactValue) && typeof contactValue['email'] === 'string') {
        publicWindow = cleanText(contactValue['email'], 300);
    }
    const urlValue = org['url'];
    const domainText = typeof urlValue === 'string'
        ? cleanText(urlValue, 300)
        : undefined;
    if (domainText === undefined)
        return null;
    let domain;
    try {
        domain = normalizeCompanyDomain(domainText);
    }
    catch {
        return null;
    }
    const employeesValue = org['numberOfEmployees'];
    const employeesText = typeof employeesValue === 'string'
        ? cleanText(employeesValue, 100)
        : isRecord(employeesValue)
            ? cleanText(employeesValue['value'], 100)
            : undefined;
    const input = { domain };
    const setField = (key, value) => {
        if (value !== undefined)
            Object.assign(input, { [key]: value });
    };
    setField('name', cleanText(org['name'], 200));
    setField('location', location);
    setField('publicWindow', publicWindow);
    setField('businessSummary', employeesText !== undefined ? `従業員数: ${employeesText}` : undefined);
    return { ...input, sourceLabel: 'json-ld', confidence: 'medium' };
}
/**
 * 外部取得アダプターの入口。外部送信先の承認が無い間は常に無効を返し、
 * ネットワーク通信を行わない (承認後に情報源ごとの実装を足す)。
 */
export function fetchCompanyEnrichment(domain, options) {
    const checkedDomain = domain.trim();
    if (checkedDomain === '') {
        return Promise.resolve({ status: 'disabled', reason: 'Company domain is required.' });
    }
    if (!options.enabled) {
        return Promise.resolve({
            status: 'disabled',
            reason: 'External company-data fetch is not approved; provide source data explicitly instead.',
        });
    }
    return Promise.resolve({
        status: 'not-implemented',
        reason: 'External company-data fetch has no approved source implementation yet.',
    });
}
