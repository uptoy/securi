// 営業スコアリング (設計資料10)。スコアは仮説であり受注確率ではない。
// 未知の項目は加点せず、全部そろったときだけ合計を出す。情報充足率を併記する。

export const LEAD_SCORE_RUBRIC_VERSION = '2026-12-14-v1';

export type LeadScoreComponentKey =
  | 'improvementNeed'
  | 'eol'
  | 'refreshNeed'
  | 'scaleFit'
  | 'specialtyFit'
  | 'explicitInterest';

export interface LeadScoreComponentDef {
  readonly key: LeadScoreComponentKey;
  readonly labelJa: string;
  readonly max: number;
}

export const LEAD_SCORE_COMPONENTS: readonly LeadScoreComponentDef[] = [
  { key: 'improvementNeed', labelJa: '改善必要性', max: 20 },
  { key: 'eol', labelJa: 'EOL技術の使用', max: 15 },
  { key: 'refreshNeed', labelJa: 'システム刷新需要', max: 15 },
  { key: 'scaleFit', labelJa: '企業規模との適合性', max: 15 },
  { key: 'specialtyFit', labelJa: '自社の得意領域との一致', max: 15 },
  { key: 'explicitInterest', labelJa: '明示的な相談・関心', max: 20 },
];

export type LeadScoreInput = Readonly<Partial<Record<LeadScoreComponentKey, number | null>>>;

export interface LeadScoreResult {
  /** 全項目が既知のときだけ合計。1つでも未知なら null (部分合計で優劣を付けない)。 */
  readonly total: number | null;
  /** 配点ベースの情報充足率 (0..1)。 */
  readonly completeness: number;
  readonly knownCount: number;
  readonly componentCount: number;
}

export function validateLeadScoreInput(input: LeadScoreInput): void {
  for (const def of LEAD_SCORE_COMPONENTS) {
    const value: number | null | undefined = input[def.key];
    if (value === undefined || value === null) continue;
    if (!Number.isInteger(value) || value < 0 || value > def.max) {
      throw new RangeError(`Lead score component ${def.key} must be an integer in 0..${String(def.max)}.`);
    }
  }
}

export function computeLeadScore(input: LeadScoreInput): LeadScoreResult {
  validateLeadScoreInput(input);
  let knownMax = 0;
  let knownCount = 0;
  let total = 0;
  for (const def of LEAD_SCORE_COMPONENTS) {
    const value: number | null | undefined = input[def.key];
    if (value !== undefined && value !== null) {
      knownMax += def.max;
      knownCount += 1;
      total += value;
    }
  }
  return {
    total: knownCount === LEAD_SCORE_COMPONENTS.length ? total : null,
    completeness: knownMax / 100,
    knownCount,
    componentCount: LEAD_SCORE_COMPONENTS.length,
  };
}

export const PROPOSAL_CATEGORIES = [
  'web-improvement',
  'ec-improvement',
  'cms-refresh',
  'security-improvement',
  'system-refresh',
  'business-system',
  'dx-ai',
  'it-advisory',
  'maintenance',
] as const;
export type ProposalCategory = (typeof PROPOSAL_CATEGORIES)[number];

export const PROPOSAL_CATEGORY_LABELS_JA: Readonly<Record<ProposalCategory, string>> = {
  'web-improvement': 'Webサイト改善',
  'ec-improvement': 'ECサイト改善',
  'cms-refresh': 'CMS刷新',
  'security-improvement': 'セキュリティ改善',
  'system-refresh': 'システム刷新',
  'business-system': '業務システム開発',
  'dx-ai': 'DX・AI導入支援',
  'it-advisory': 'IT顧問',
  maintenance: '保守・運用',
};

const PROPOSAL_CATEGORY_SET: ReadonlySet<string> = new Set(PROPOSAL_CATEGORIES);

export function isProposalCategory(value: unknown): value is ProposalCategory {
  return typeof value === 'string' && PROPOSAL_CATEGORY_SET.has(value);
}

/**
 * 診断結果の手がかりから提案分類の候補を出す (人間の確認前提の候補提示であり、
 * 送信や確定判断ではない)。根拠のない分類は返さない。
 */
export function suggestProposalCategories(input: {
  readonly siteKind?: string;
  readonly cmsProduct?: string;
  readonly hasEolTechnology?: boolean;
  readonly hasSecurityIssue?: boolean;
}): ProposalCategory[] {
  const categories: ProposalCategory[] = [];
  const add = (category: ProposalCategory): void => {
    if (!categories.includes(category)) categories.push(category);
  };
  if (input.siteKind === 'ec') add('ec-improvement');
  if (input.cmsProduct !== undefined && input.cmsProduct !== '') add('cms-refresh');
  if (input.hasEolTechnology === true) add('system-refresh');
  if (input.hasSecurityIssue === true) add('security-improvement');
  if (input.siteKind === 'corporate' || input.siteKind === 'recruiting' || input.siteKind === 'lp') {
    add('web-improvement');
  }
  return categories;
}
