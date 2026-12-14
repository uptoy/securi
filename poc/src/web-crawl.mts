// 同一オリジン内の公開ページを予算の範囲でたどり、下層ページのヘッダー有無と
// robots.txt / sitemap.xml の公開状態を判定材料にする。通信は注入された取得器だけを使い、
// ここでは対象判定・予算・重複排除だけを担う。
import type { WebCheck } from './web-types.mts';

export interface CrawlBudget {
  maxPages: number;
  maxDepth: number;
}

export interface PageFetchResult {
  status: number | null;
  headers: Record<string, unknown>;
  html: string | null;
}

export interface TextFetchResult {
  status: number | null;
  text: string | null;
}

export interface CrawledPage {
  path: string;
  status: number | null;
  hasHsts: boolean;
  hasCsp: boolean;
  hasNosniff: boolean;
}

// 生成物 web-crawl.mjs は npm run build:ts が生成する。編集はこの .mts に対して行う。
export interface CrawlResult {
  robotsStatus: number | null;
  robotsRuleCount: number;
  robotsTextRead?: boolean;
  sitemapStatus: number | null;
  sitemapCount: number;
  sitemapTextRead?: boolean;
  pages: CrawledPage[];
  failedCount: number;
  skippedReason?: string;
  // Operator kill switch (crawl budget cap 0): the crawl was disabled by
  // configuration, so the three rows report not-run instead of failures.
  disabledByConfig?: boolean;
}

type FetchPage = (url: string) => Promise<PageFetchResult>;
type FetchText = (url: string) => Promise<TextFetchResult>;

const SKIP_EXTENSIONS = ['.js', '.mjs', '.css', '.png', '.jpg', '.jpeg', '.gif', '.svg', '.webp', '.ico', '.woff', '.woff2', '.ttf', '.mp3', '.mp4', '.pdf', '.zip', '.gz', '.xml', '.json', '.txt', '.map'];

// Largest built-in crawl budget (detailed, non-public). The operator cap
// (PORTFOLIO_AUDIT_CRAWL_MAX_PAGES, threaded as crawlMaxPages) clamps to
// this bound so configuration can only lower the budget, never raise it
// past what the mode budgets already allow.
export const MAX_CRAWL_PAGES = 10;

export function crawlBudgetForMode(mode: string | undefined, publicOnly: boolean, crawlMaxPages?: number): CrawlBudget {
  const base: CrawlBudget = mode === 'detailed' && publicOnly
    ? { maxPages: 6, maxDepth: 2 }
    : mode === 'detailed' || (mode === undefined && !publicOnly)
      ? { maxPages: MAX_CRAWL_PAGES, maxDepth: 2 }
      : { maxPages: 0, maxDepth: 0 };
  if (crawlMaxPages === undefined) return base;
  if (!Number.isInteger(crawlMaxPages) || crawlMaxPages < 0) {
    throw new TypeError('Invalid crawl page budget.');
  }
  const cap = Math.min(crawlMaxPages, MAX_CRAWL_PAGES);
  // 0 is the kill switch; a zero built-in budget (simple / public legacy)
  // stays zero, so the cap can never enable a crawl the mode forbids.
  if (cap === 0 || base.maxPages === 0) return { maxPages: 0, maxDepth: 0 };
  return { maxPages: Math.min(base.maxPages, cap), maxDepth: base.maxDepth };
}

function normalizePageUrl(raw: string, origin: string): string | null {
  let url: URL;
  try {
    url = new URL(raw);
  } catch {
    return null;
  }
  if (url.origin !== origin || url.username || url.password) return null;
  url.hash = '';
  const pathname = url.pathname.toLowerCase();
  if (url.pathname.length > 2048 || SKIP_EXTENSIONS.some((ext) => pathname.endsWith(ext))) return null;
  return url.href;
}

export function extractSameOriginLinks(html: string, origin: string): string[] {
  const baseMatch = /<base[^>]+href\s*=\s*["']([^"']+)["']/i.exec(html);
  let base = `${origin}/`;
  const baseHref = baseMatch?.[1];
  if (baseHref !== undefined) {
    const resolved = normalizePageUrl(new URL(baseHref, base).href, origin);
    if (resolved !== null) base = resolved;
  }
  const found: string[] = [];
  const seen = new Set<string>();
  for (const match of html.matchAll(/<a\b[^>]*\bhref\s*=\s*["']([^"']+)["']/gi)) {
    const href = match[1];
    if (href === undefined) continue;
    let resolved: string;
    try {
      resolved = new URL(href, base).href;
    } catch {
      continue;
    }
    const normalized = normalizePageUrl(resolved, origin);
    if (normalized !== null && !seen.has(normalized)) {
      seen.add(normalized);
      found.push(normalized);
    }
  }
  return found;
}

export function parseRobotsPathRules(text: string): string[] {
  const rules: string[] = [];
  let applies = false;
  for (const rawLine of text.split(/\r?\n/)) {
    const line = (rawLine.split('#', 1)[0] ?? '').trim();
    const field = /^([a-z-]+)\s*:\s*(.*)$/i.exec(line);
    if (!field) continue;
    const nameRaw = field[1];
    const valueRaw = field[2];
    if (nameRaw === undefined || valueRaw === undefined) continue;
    const name = nameRaw.toLowerCase();
    const value = valueRaw.trim();
    if (name === 'user-agent') {
      applies = value === '*';
    } else if (name === 'disallow' && applies && value) {
      rules.push(value);
    }
  }
  return rules;
}

function isDisallowed(pathname: string, rules: string[]): boolean {
  return rules.some((rule) => pathname.startsWith(rule));
}

export function parseSitemapUrls(text: string, limit: number): string[] {
  const urls: string[] = [];
  for (const match of text.matchAll(/<loc>\s*([^<\s]+)\s*<\/loc>/gi)) {
    const loc = match[1];
    if (loc === undefined) continue;
    urls.push(loc);
    if (urls.length >= limit) break;
  }
  return urls;
}

function headerPresent(headers: Record<string, unknown>, name: string): boolean {
  const value = headers[name];
  if (Array.isArray(value)) return value.some((entry) => typeof entry === 'string' && entry.trim().length > 0);
  return typeof value === 'string' && value.trim().length > 0;
}

export async function crawlSite(args: {
  origin: string;
  rootHtml: string | null;
  fetchPage: FetchPage;
  fetchText: FetchText;
  budget: CrawlBudget;
}): Promise<CrawlResult> {
  const { origin, rootHtml, fetchPage, fetchText, budget } = args;
  let robotsStatus: number | null = null;
  let robotsRuleCount = 0;
  let robotsTextRead = false;
  let rules: string[] = [];
  try {
    const robots = await fetchText(`${origin}/robots.txt`);
    robotsStatus = robots.status;
    robotsTextRead = robots.text !== null;
    if (robots.text !== null && robots.text !== '') {
      rules = parseRobotsPathRules(robots.text);
      robotsRuleCount = rules.length;
    }
  } catch {
    robotsStatus = null;
  }
  let sitemapStatus: number | null = null;
  let sitemapTextRead = false;
  let sitemapUrls: string[] = [];
  try {
    const sitemap = await fetchText(`${origin}/sitemap.xml`);
    sitemapStatus = sitemap.status;
    sitemapTextRead = sitemap.text !== null;
    if (sitemap.text !== null && sitemap.text !== '') sitemapUrls = parseSitemapUrls(sitemap.text, 5000);
  } catch {
    sitemapStatus = null;
  }
  // robots.txt を取得したが本文を読めなかった場合は、規則不明のまま進めずクロールを中止する。
  const robotsUnreadable = robotsStatus === 200 && !robotsTextRead;
  const visited = new Set<string>([`${origin}/`]);
  const queue: { url: string; depth: number }[] = [];
  const enqueue = (raw: string, depth: number): void => {
    const normalized = normalizePageUrl(raw, origin);
    if (normalized === null || visited.has(normalized)) return;
    visited.add(normalized);
    queue.push({ url: normalized, depth });
  };
  for (const url of sitemapUrls) enqueue(url, 1);
  if (rootHtml !== null && rootHtml !== '') {
    for (const url of extractSameOriginLinks(rootHtml, origin)) enqueue(url, 1);
  }
  const pages: CrawledPage[] = [];
  let failedCount = 0;
  while (!robotsUnreadable && queue.length > 0 && pages.length + failedCount < budget.maxPages) {
    const item = queue.shift();
    if (!item) break;
    const { pathname } = new URL(item.url);
    if (isDisallowed(pathname, rules)) continue;
    let result: PageFetchResult;
    try {
      result = await fetchPage(item.url);
    } catch {
      failedCount += 1;
      continue;
    }
    if (result.status === null) failedCount += 1;
    pages.push({
      path: pathname,
      status: result.status,
      hasHsts: headerPresent(result.headers, 'strict-transport-security'),
      hasCsp: headerPresent(result.headers, 'content-security-policy'),
      hasNosniff: headerPresent(result.headers, 'x-content-type-options'),
    });
    if (result.html !== null && result.html !== '' && item.depth < budget.maxDepth) {
      for (const url of extractSameOriginLinks(result.html, origin)) enqueue(url, item.depth + 1);
    }
  }
  return {
    robotsStatus, robotsRuleCount, robotsTextRead, sitemapStatus,
    sitemapCount: sitemapUrls.length, sitemapTextRead, pages, failedCount,
  };
}

export function crawlChecksOf(result: CrawlResult): WebCheck[] {
  // Kill switch: the operator disabled the crawl by configuration
  // (budget cap 0). No fetch happened; keep the three rows (denominator
  // unchanged) as explicit not-run rows blaming configuration, not a
  // fetch failure or missing consent.
  if (result.disabledByConfig === true) {
    const disabled = '運用設定によりクロールが無効化されているため';
    return [
      {
        id: 'robots-txt', category: 'other', title: 'robots.txt の公開', status: 'unconfirmed', scoreable: false,
        source: 'クロール確認', observedValue: 'クロールを取得しませんでした',
        evidence: `${disabled}、robots.txt は取得していません。`,
      },
      {
        id: 'sitemap-xml', category: 'other', title: 'sitemap.xml の公開', status: 'unconfirmed', scoreable: false,
        source: 'クロール確認', observedValue: 'クロールを取得しませんでした',
        evidence: `${disabled}、sitemap.xml は取得していません。`,
      },
      {
        id: 'subpage-headers', category: 'other', title: '下層ページのセキュリティヘッダー', status: 'unconfirmed', scoreable: false,
        source: 'クロール確認', observedValue: '下層ページを取得していません',
        evidence: `${disabled}、下層ページは取得していません。`,
        recommendation: 'クロールが無効化されている場合は、運用設定を確認してください。',
      },
    ];
  }
  // Crawl consent gate (C2): when link-check consent is missing the caller
  // passes skippedReason instead of a crawl result. No robots/sitemap/
  // subpage fetch happened; keep the three rows (denominator unchanged)
  // and state the reason instead of a generic fetch failure.
  if (typeof result.skippedReason === 'string' && result.skippedReason) {
    const reason = result.skippedReason;
    return [
      {
        id: 'robots-txt', category: 'other', title: 'robots.txt の公開', status: 'unconfirmed', scoreable: false,
        source: 'クロール確認', observedValue: 'クロールを取得しませんでした',
        evidence: `${reason} robots.txt は取得していません。`,
      },
      {
        id: 'sitemap-xml', category: 'other', title: 'sitemap.xml の公開', status: 'unconfirmed', scoreable: false,
        source: 'クロール確認', observedValue: 'クロールを取得しませんでした',
        evidence: `${reason} sitemap.xml は取得していません。`,
      },
      {
        id: 'subpage-headers', category: 'other', title: '下層ページのセキュリティヘッダー', status: 'unconfirmed', scoreable: false,
        source: 'クロール確認', observedValue: '下層ページを取得していません',
        evidence: reason,
        recommendation: 'リンク確認（link-check）を含む同意記録がある状態で再診断してください。同意記録がない場合は下層ページの取得を行いません。',
      },
    ];
  }
  const robots: WebCheck = result.robotsStatus === 200 && result.robotsTextRead !== false
    ? {
      id: 'robots-txt', category: 'other', title: 'robots.txt の公開', status: 'observed', scoreable: false,
      source: 'クロール確認',
      observedValue: `robots.txt を取得しました（User-agent: * の Disallow ${String(result.robotsRuleCount)}件）`,
      evidence: 'クロール時に robots.txt を取得し、対象範囲の確認に使いました。検索エンジンへの指示が適切かは別途確認が必要です。',
    }
    : result.robotsStatus === 404
      ? {
        id: 'robots-txt', category: 'other', title: 'robots.txt の公開', status: 'not-applicable', scoreable: false,
        source: 'クロール確認', observedValue: 'robots.txt はありませんでした（404）',
        evidence: 'クロール時に robots.txt を取得しようとしましたが、404 でした。公開は必須ではない任意ファイルのため、判定対象外として集計します。',
        recommendation: 'robots.txt の公開は必須ではありません。クローラーや検索エンジンの訪問範囲を制御したい場合に、設置を検討してください。',
      }
      : {
        id: 'robots-txt', category: 'other', title: 'robots.txt の公開', status: 'unconfirmed', scoreable: false,
        source: 'クロール確認',
        observedValue: result.robotsStatus === 200 ? 'robots.txt を取得しましたが本文を読めませんでした' : 'robots.txt を取得できませんでした',
        evidence: 'クロールを進めるために robots.txt を確認しようとしましたが、規則を読み取れませんでした。規則が不明なため下層ページの取得は中止しました。',
        recommendation: 'robots.txt の応答状態（大きさ・文字コード・転送）を管理者に確認し、取得できる状態で再診断してください。',
      };
  const sitemap: WebCheck = result.sitemapStatus === 200 && result.sitemapCount > 0 && result.sitemapTextRead !== false
    ? {
      id: 'sitemap-xml', category: 'other', title: 'sitemap.xml の公開', status: 'observed', scoreable: false,
      source: 'クロール確認',
      observedValue: `サイトマップに記載されたURL ${String(result.sitemapCount)}件を確認しました`,
      evidence: 'クロール時に sitemap.xml を取得し、記載URLを下層ページ探索の材料にしました。記載URLの網羅性は未確認です。',
    }
    : result.sitemapStatus === 404
      ? {
        id: 'sitemap-xml', category: 'other', title: 'sitemap.xml の公開', status: 'not-applicable', scoreable: false,
        source: 'クロール確認', observedValue: 'sitemap.xml はありませんでした（404）',
        evidence: 'クロール時に sitemap.xml を取得しようとしましたが、404 でした。公開は必須ではない任意ファイルのため、判定対象外として集計します。',
        recommendation: 'sitemap.xml の公開は必須ではありません。公開ページの一覧を検索エンジンに伝えたい場合に、設置を検討してください。',
      }
      : {
        id: 'sitemap-xml', category: 'other', title: 'sitemap.xml の公開', status: 'unconfirmed', scoreable: false,
        source: 'クロール確認',
        // 理由を分ける（robots.txt の未確認と同じ分け方）。取得できなかった場合に取得したとは書かない。
        observedValue: result.sitemapStatus === 200
          ? (result.sitemapTextRead === false
            ? 'sitemap.xml を取得しましたが本文を読めませんでした'
            : 'sitemap.xml を取得しましたがURLを読み取れませんでした')
          : 'sitemap.xml を取得できませんでした',
        evidence: result.sitemapStatus === 200
          ? (result.sitemapTextRead === false
            ? 'クロール時に sitemap.xml を取得しましたが、本文を読めませんでした。'
            : 'クロール時に sitemap.xml を取得しましたが、URL を読み取れませんでした。')
          : 'クロール時に sitemap.xml を確認しようとしましたが、応答を得られませんでした。',
        recommendation: 'sitemap.xml の応答状態を管理者に確認し、取得できる状態で再診断してください。',
      };
  const okPages = result.pages.filter((page) => page.status === 200);
  const lacking = okPages.filter((page) => !(page.hasHsts && page.hasCsp && page.hasNosniff));
  const lackingDetail = lacking.slice(0, 5).map((page) => {
    const missing = [
      page.hasHsts ? null : 'HSTS', page.hasCsp ? null : 'CSP', page.hasNosniff ? null : 'X-Content-Type-Options',
    ].filter(Boolean).join('・');
    return `${page.path}（不足: ${missing}）`;
  }).join('、') + (lacking.length > 5 ? `、ほか${String(lacking.length - 5)}件` : '');
  const subpages: WebCheck = okPages.length === 0
    ? {
      id: 'subpage-headers', category: 'other', title: '下層ページのセキュリティヘッダー', status: 'unconfirmed', scoreable: false,
      source: 'クロール確認', observedValue: '下層ページを取得できませんでした',
      evidence: '同一サイト内の下層ページを取得してヘッダーを確認しようとしましたが、取得できたページがありませんでした。',
      recommendation: '下層ページを取得できる状態で再診断するか、公開範囲と robots.txt の規則を管理者に確認してください。',
    }
    : lacking.length === 0
      ? {
        id: 'subpage-headers', category: 'other', title: '下層ページのセキュリティヘッダー', status: 'observed', scoreable: false,
        source: 'クロール確認',
        observedValue: `取得した下層ページ ${String(okPages.length)}件すべてに HSTS・CSP・nosniff がありました`,
        evidence: '取得した下層ページの応答ヘッダーを確認しました。取得範囲外のページは未確認です。ヘッダーの値の妥当性は未確認です。',
      }
      : {
        id: 'subpage-headers', category: 'other', title: '下層ページのセキュリティヘッダー', status: 'missing', scoreable: false,
        source: 'クロール確認',
        observedValue: `取得した下層ページ ${String(okPages.length)}件中 ${String(lacking.length)}件に必要なヘッダーがありませんでした`,
        evidence: `不足しているページ: ${lackingDetail}。ヘッダーの設定はサーバー全体で共通化されていることが多く、影響範囲は管理側の確認が必要です。`,
        recommendation: '不足しているヘッダーを下層ページの応答にも設定してください。サーバー全体の設定で共通化できるか管理者に確認してください。',
      };
  return [robots, sitemap, subpages];
}
