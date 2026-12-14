// サイト種別の自動判定 (設計資料 06-site-classification)。
//
// 診断レポートに既に含まれる受動情報 (検出製品・確認ページの URL) だけを根拠に、
// 複数ラベル + 確度 + 根拠文字列を返す。共通検査を省略する用途には使わない
// (情報表示のみ)。根拠が弱い場合は unknown とし、断定しない。
// レポート形状への依存を避けるため、走査は検出(product/name/kind)と
// URL 文字列の収集に限定し、深度・件数に上限を設ける。

export type SiteKindLabel = 'ec' | 'saas-webapp' | 'corporate' | 'media' | 'recruiting-lp' | 'unknown';
export type SiteKindConfidence = 'high' | 'medium' | 'low';

export interface SiteKindAssessment {
  readonly label: Exclude<SiteKindLabel, 'unknown'>;
  readonly labelJa: string;
  readonly confidence: SiteKindConfidence;
  readonly evidence: readonly string[];
}

export interface SiteClassification {
  readonly primary: SiteKindLabel;
  readonly primaryLabelJa: string;
  readonly assessments: readonly SiteKindAssessment[];
}

const LABEL_JA: Readonly<Record<Exclude<SiteKindLabel, 'unknown'>, string>> = {
  ec: 'ECサイト',
  'saas-webapp': 'SaaS / Webアプリ',
  corporate: '企業サイト',
  media: 'ブログ・メディア',
  'recruiting-lp': '採用・ランディングページ',
};

const COMMERCE_PRODUCTS: ReadonlySet<string> = new Set([
  'woocommerce', 'shopify', 'ec-cube', 'eccube', 'magento', 'prestashop',
  'bigcommerce', 'salesforce-commerce', 'magento-open-source',
]);
const COMMERCE_NAME_HINTS: readonly string[] = ['woocommerce', 'shopify', 'ec-cube', 'magento'];
const FRAMEWORK_PRODUCTS: ReadonlySet<string> = new Set([
  'next.js', 'nextjs', 'nuxt', 'nuxt.js', 'react', 'vue.js', 'vue', 'angular',
  'svelte', 'sveltekit', 'remix', 'gatsby', 'gatsby.js',
]);
const COMMERCE_PATH = /(^|\/)(cart|checkout|shop|store|order|buy|product|products)(\/|$)/iu;
const MEDIA_PATH = /(^|\/)(blog|news|articles?|media|column|magazine)(\/|$)/iu;
const RECRUIT_PATH = /(^|\/)(recruit(ing)?|careers?|jobs?|entry|lp|landing)(\/|$)/iu;

const MAX_DEPTH = 6;
const MAX_NODES = 5000;
const MAX_EVIDENCE_PER_LABEL = 5;

interface CollectedSignals {
  readonly detectionKeys: string[];
  readonly detectionDisplayNames: string[];
  readonly urls: string[];
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function pushBounded(list: string[], value: string, seen: Set<string>): void {
  const key: string = value.toLowerCase();
  if (seen.has(key)) return;
  seen.add(key);
  list.push(value);
}

function collectSignals(report: unknown): CollectedSignals {
  const detectionKeys: string[] = [];
  const detectionDisplayNames: string[] = [];
  const urls: string[] = [];
  const seenKeys: Set<string> = new Set();
  const seenNames: Set<string> = new Set();
  const seenUrls: Set<string> = new Set();
  let nodes = 0;
  const visit = (value: unknown, depth: number): void => {
    if (nodes >= MAX_NODES || depth > MAX_DEPTH) return;
    nodes += 1;
    if (typeof value === 'string') {
      if (/^https?:\/\//iu.test(value)) pushBounded(urls, value, seenUrls);
      return;
    }
    if (Array.isArray(value)) {
      for (const entry of value) visit(entry, depth + 1);
      return;
    }
    if (!isRecord(value)) return;
    const kindValue: unknown = value['kind'];
    const productValue: unknown = value['product'];
    const nameValue: unknown = value['name'];
    if (typeof kindValue === 'string' && (typeof productValue === 'string' || typeof nameValue === 'string')) {
      if (typeof productValue === 'string') {
        pushBounded(detectionKeys, `${kindValue} ${productValue}`, seenKeys);
        pushBounded(detectionKeys, productValue, seenKeys);
      }
      if (typeof nameValue === 'string') pushBounded(detectionDisplayNames, nameValue, seenNames);
    }
    for (const entry of Object.values(value)) visit(entry, depth + 1);
  };
  visit(report, 0);
  return { detectionKeys, detectionDisplayNames, urls };
}

function safeUrlText(raw: string): string | null {
  try {
    const url = new URL(raw);
    const path: string = `${url.origin}${url.pathname}`.slice(0, 120);
    return path;
  } catch {
    return null;
  }
}

function urlPathname(raw: string): string | null {
  try {
    return new URL(raw).pathname;
  } catch {
    return null;
  }
}

const CONFIDENCE_RANK: Readonly<Record<SiteKindConfidence, number>> = { high: 3, medium: 2, low: 1 };
const LABEL_ORDER: readonly Exclude<SiteKindLabel, 'unknown'>[] = [
  'ec', 'saas-webapp', 'corporate', 'media', 'recruiting-lp',
];

/**
 * 診断レポートからサイト種別を推定する。
 * 根拠は検出製品と確認ページ URL のみ。該当がなければ primary='unknown'。
 */
export function classifySiteFromReport(report: unknown): SiteClassification {
  const signals: CollectedSignals = collectSignals(report);
  const lowerKeys: readonly string[] = signals.detectionKeys.map((key) => key.toLowerCase());
  const lowerNames: readonly string[] = signals.detectionDisplayNames.map((name) => name.toLowerCase());
  const evidenceByLabel = new Map<Exclude<SiteKindLabel, 'unknown'>, string[]>();
  const addEvidence = (label: Exclude<SiteKindLabel, 'unknown'>, evidence: string): void => {
    const list: string[] = evidenceByLabel.get(label) ?? [];
    if (!list.includes(evidence) && list.length < MAX_EVIDENCE_PER_LABEL) list.push(evidence);
    evidenceByLabel.set(label, list);
  };

  let commerceProductHit = false;
  for (const [index, key] of lowerKeys.entries()) {
    for (const product of COMMERCE_PRODUCTS) {
      if (key === product || key.endsWith(` ${product}`)) {
        commerceProductHit = true;
        addEvidence('ec', `検出製品: ${signals.detectionKeys[index] ?? product}`);
      }
    }
  }
  for (const [index, name] of lowerNames.entries()) {
    if (COMMERCE_NAME_HINTS.some((hint) => name.includes(hint))) {
      commerceProductHit = true;
      addEvidence('ec', `検出製品名: ${signals.detectionDisplayNames[index] ?? name}`);
    }
  }

  const frameworkHits = new Set<string>();
  for (const key of lowerKeys) {
    const tokens: string[] = key.split(/\s+/u).filter((token) => token !== '');
    for (const token of tokens) {
      if (FRAMEWORK_PRODUCTS.has(token)) frameworkHits.add(token);
    }
  }
  for (const framework of frameworkHits) addEvidence('saas-webapp', `検出製品: ${framework}`);

  const hasCmsKind: boolean = signals.detectionKeys.some((key) => key.toLowerCase().startsWith('cms '));
  for (const [index, key] of lowerKeys.entries()) {
    if (key.startsWith('cms ')) {
      addEvidence('corporate', `検出製品: ${signals.detectionKeys[index] ?? key}`);
    }
  }

  for (const rawUrl of signals.urls) {
    const pathname: string | null = urlPathname(rawUrl);
    if (pathname === null) continue;
    const text: string | null = safeUrlText(rawUrl);
    if (text === null) continue;
    if (COMMERCE_PATH.test(pathname)) addEvidence('ec', `確認ページ: ${text}`);
    if (MEDIA_PATH.test(pathname)) addEvidence('media', `確認ページ: ${text}`);
    if (RECRUIT_PATH.test(pathname)) addEvidence('recruiting-lp', `確認ページ: ${text}`);
  }

  const assessments: SiteKindAssessment[] = [];
  const pushAssessment = (
    label: Exclude<SiteKindLabel, 'unknown'>,
    confidence: SiteKindConfidence,
  ): void => {
    const evidence: readonly string[] = evidenceByLabel.get(label) ?? [];
    if (evidence.length === 0) return;
    assessments.push({ label, labelJa: LABEL_JA[label], confidence, evidence });
  };
  if (commerceProductHit) pushAssessment('ec', 'high');
  else if ((evidenceByLabel.get('ec') ?? []).length > 0) pushAssessment('ec', 'medium');
  if (frameworkHits.size >= 2) pushAssessment('saas-webapp', 'medium');
  else if (frameworkHits.size === 1) pushAssessment('saas-webapp', 'low');
  if (hasCmsKind) pushAssessment('corporate', 'medium');
  if ((evidenceByLabel.get('media') ?? []).length > 0) pushAssessment('media', 'low');
  if ((evidenceByLabel.get('recruiting-lp') ?? []).length > 0) pushAssessment('recruiting-lp', 'low');

  assessments.sort((a, b) => {
    const byConfidence: number = CONFIDENCE_RANK[b.confidence] - CONFIDENCE_RANK[a.confidence];
    if (byConfidence !== 0) return byConfidence;
    return LABEL_ORDER.indexOf(a.label) - LABEL_ORDER.indexOf(b.label);
  });
  const primary: SiteKindAssessment | undefined = assessments[0];
  return {
    primary: primary?.label ?? 'unknown',
    primaryLabelJa: primary?.labelJa ?? '不明',
    assessments,
  };
}
