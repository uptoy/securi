// 公開企業情報の補完基盤 (設計資料09)。
//
// 外部取得は未承認のためネットワーク通信は行わない。本モジュールは
// (1) ドメイン正規化と名寄せキー、(2) 提供済みデータ(JSON-LD等)の正規化、
// (3) 無効化された取得アダプターの入口、だけを担う。営業用公開情報は
// 診断履歴 (scan_jobs) とは別テーブル (companies) に分離して保存する設計。
import type { CompanyRecord } from './web-db.mjs';

export type EnrichmentConfidence = 'high' | 'medium' | 'low';

export interface CompanySourceInput {
  readonly domain: string;
  readonly name?: string | undefined;
  readonly corporateNumber?: string | undefined;
  readonly industry?: string | undefined;
  readonly location?: string | undefined;
  readonly businessSummary?: string | undefined;
  readonly publicWindow?: string | undefined;
  readonly sourceLabel?: string | undefined;
  readonly sourceUrl?: string | undefined;
  readonly confidence?: string | undefined;
  readonly fetchedAt?: number | undefined;
}

const MULTI_LABEL_SUFFIXES: ReadonlySet<string> = new Set([
  'co.jp', 'or.jp', 'ne.jp', 'ac.jp', 'ad.jp', 'ed.jp', 'go.jp', 'lg.jp',
  'com.au', 'net.au', 'org.au', 'co.uk', 'org.uk', 'com.br', 'co.nz', 'com.tw',
]);

const DOMAIN_LABEL = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/u;

/** 入力 (URL/ホスト混在可) を検索キー用の小文字ドメインへ寄せる。 */
export function normalizeCompanyDomain(input: string): string {
  let text: string = input.trim().toLowerCase();
  try {
    text = new URL(text.includes('://') ? text : `https://${text}`).hostname;
  } catch {
    throw new TypeError('Company domain is not a valid host.');
  }
  if (text.startsWith('www.')) text = text.slice('www.'.length);
  const labels: string[] = text.split('.').filter((label) => label !== '');
  if (labels.length < 2 || labels.some((label) => !DOMAIN_LABEL.test(label))) {
    throw new TypeError('Company domain is not a valid host.');
  }
  return labels.join('.');
}

/** 登録可能ドメイン (例: shop.example.co.jp → example.co.jp)。 */
export function registrableDomainOf(domain: string): string {
  const labels: string[] = domain.split('.');
  if (labels.length <= 2) return domain;
  const lastTwo: string = labels.slice(-2).join('.');
  if (MULTI_LABEL_SUFFIXES.has(lastTwo) && labels.length >= 3) {
    return labels.slice(-3).join('.');
  }
  return lastTwo;
}

/** 名寄せキー: 法人番号があればそれを、無ければドメインを使う。 */
export function companyDedupeKey(company: {
  readonly corporateNumber?: string;
  readonly domain: string;
}): string {
  const number: string = (company.corporateNumber ?? '').replace(/\D/gu, '');
  return number !== '' ? `corp:${number}` : `domain:${company.domain}`;
}

function cleanText(value: unknown, maxLength: number): string | undefined {
  if (typeof value !== 'string') return undefined;
  const text: string = value.replace(/\s+/gu, ' ').trim().slice(0, maxLength);
  return text !== '' ? text : undefined;
}

/**
 * 提供済みの出典データ (運用者が取得した公開情報) を保存形へ正規化する。
 * 未確認項目は undefined のまま保持し、「なし・合格」へ変換しない。
 * 法人番号だけあって会社名が無い等、不整合が疑われる場合は要確認とする。
 */
export function normalizeCompanyRecord(
  input: CompanySourceInput,
): Omit<CompanyRecord, 'id' | 'createdAt' | 'updatedAt'> {
  const domain: string = normalizeCompanyDomain(input.domain);
  const confidence: string | undefined = cleanText(input.confidence, 16);
  const name: string | undefined = cleanText(input.name, 200);
  const corporateNumber: string | undefined = cleanText(input.corporateNumber, 64);
  const needsReview: boolean = confidence === 'low'
    || (corporateNumber !== undefined && name === undefined);
  const record: Omit<CompanyRecord, 'id' | 'createdAt' | 'updatedAt'> = {
    domain,
    registrableDomain: registrableDomainOf(domain),
    needsReview,
  };
  const setText = (key: string, value: string | undefined): void => {
    if (value !== undefined) Object.assign(record, { [key]: value });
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

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function jsonLdCandidates(parsed: unknown): Record<string, unknown>[] {
  if (Array.isArray(parsed)) {
    return parsed.filter(isRecord);
  }
  if (!isRecord(parsed)) return [];
  const graph: unknown = parsed['@graph'];
  const pool: Record<string, unknown>[] = [parsed];
  if (Array.isArray(graph)) {
    for (const entry of graph) {
      if (isRecord(entry)) pool.push(entry);
    }
  }
  return pool;
}

function typeIncludesOrg(value: unknown): boolean {
  const types: string[] = typeof value === 'string'
    ? [value]
    : Array.isArray(value)
      ? value.filter((entry): entry is string => typeof entry === 'string')
      : [];
  return types.some((type) => type === 'Organization' || type === 'Corporation');
}

/**
 * ページHTML内のJSON-LDからOrganization情報を抽出する (通信はしない)。
 * 取得済みHTMLを運用者が渡す前提。見つからなければ null。
 */
export function extractOrganizationFromJsonLd(html: string): CompanySourceInput | null {
  const match: RegExpExecArray | null = /<script[^>]*type=["']application\/ld\+json["'][^>]*>([\s\S]*?)<\/script>/iu.exec(html);
  if (match === null || match[1] === undefined) return null;
  let parsed: unknown;
  try {
    parsed = JSON.parse(match[1]);
  } catch {
    return null;
  }
  const org: Record<string, unknown> | undefined = jsonLdCandidates(parsed)
    .find((candidate) => typeIncludesOrg(candidate['@type']));
  if (org === undefined) return null;
  const addressValue: unknown = org['address'];
  let location: string | undefined;
  if (typeof addressValue === 'string') {
    location = cleanText(addressValue, 200);
  } else if (isRecord(addressValue)) {
    const parts: string[] = [
      cleanText(addressValue['addressRegion'], 50),
      cleanText(addressValue['addressLocality'], 50),
    ].filter((part): part is string => part !== undefined);
    location = parts.length > 0 ? parts.join(' ') : undefined;
  }
  const contactValue: unknown = org['email'] ?? org['contactPoint'];
  let publicWindow: string | undefined;
  if (typeof contactValue === 'string') {
    publicWindow = cleanText(contactValue, 300);
  } else if (isRecord(contactValue) && typeof contactValue['email'] === 'string') {
    publicWindow = cleanText(contactValue['email'], 300);
  }
  const urlValue: unknown = org['url'];
  const domainText: string | undefined = typeof urlValue === 'string'
    ? cleanText(urlValue, 300)
    : undefined;
  if (domainText === undefined) return null;
  let domain: string;
  try {
    domain = normalizeCompanyDomain(domainText);
  } catch {
    return null;
  }
  const employeesValue: unknown = org['numberOfEmployees'];
  const employeesText: string | undefined = typeof employeesValue === 'string'
    ? cleanText(employeesValue, 100)
    : isRecord(employeesValue)
      ? cleanText(employeesValue['value'], 100)
      : undefined;
  const input: CompanySourceInput = { domain };
  const setField = (key: string, value: string | undefined): void => {
    if (value !== undefined) Object.assign(input, { [key]: value });
  };
  setField('name', cleanText(org['name'], 200));
  setField('location', location);
  setField('publicWindow', publicWindow);
  setField('businessSummary', employeesText !== undefined ? `従業員数: ${employeesText}` : undefined);
  return { ...input, sourceLabel: 'json-ld', confidence: 'medium' };
}

export interface EnrichmentFetchResult {
  readonly status: 'disabled' | 'not-implemented';
  readonly reason: string;
}

/**
 * 外部取得アダプターの入口。外部送信先の承認が無い間は常に無効を返し、
 * ネットワーク通信を行わない (承認後に情報源ごとの実装を足す)。
 */
export function fetchCompanyEnrichment(
  domain: string,
  options: { readonly enabled: boolean },
): Promise<EnrichmentFetchResult> {
  const checkedDomain: string = domain.trim();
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