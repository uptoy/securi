import assert from 'node:assert/strict';
import test from 'node:test';
import {
  crawlBudgetForMode, crawlChecksOf, crawlSite, extractSameOriginLinks, MAX_CRAWL_PAGES, parseRobotsPathRules,
} from '../src/web-crawl.mjs';
import type { PageFetchResult, TextFetchResult } from '../src/web-crawl.mjs';
import { createWebAudit } from '../src/web-audit.mjs';
import { runPassiveAudit } from '../src/web-passive.mjs';
import type { RunPassiveAuditOptions } from '../src/web-passive.mjs';
import { createConsentRecord } from '../src/web-consent.mjs';
import type { ConsentRecord, DiagnosisKind } from '../src/web-consent.mjs';
import type { ConsentRecordSource } from '../src/web-consent-watch.mjs';
import { buildAuditReportModel, summarizeWebAudit } from '../src/web-score.mjs';
import type { WebCheck } from '../src/web-types.mjs';

/** transport モックの url（実行時は文字列）を文字列として取り出す。 */
function urlString(url: unknown): string {
  if (typeof url !== 'string') throw new Error('transport url must be a string');
  return url;
}

/** checks から id の行を取り出す（無ければ表明で落とす）。 */
function findCheck(checks: readonly WebCheck[], id: string): WebCheck {
  const found: WebCheck | undefined = checks.find((check) => check.id === id);
  assert.ok(found, `missing check: ${id}`);
  return found;
}

/** WebCheck の未知欄を文字列として取り出す。 */
function checkField(check: WebCheck, key: string): string {
  const value: unknown = check[key];
  if (typeof value !== 'string') throw new Error(`check ${check.id} is missing string field ${key}`);
  return value;
}

/** WebCheck の未知欄を行・値が無ければ空文字で取り出す（従来の `?? ''` の写し）。 */
function checkFieldOrEmpty(check: WebCheck | undefined, key: string): string {
  if (check === undefined) return '';
  const value: unknown = check[key];
  return typeof value === 'string' ? value : '';
}

const origin = 'https://example.com';

test('crawl budget depends on mode and public scope', () => {
  assert.deepEqual(crawlBudgetForMode('detailed', true), { maxPages: 6, maxDepth: 2 });
  assert.deepEqual(crawlBudgetForMode('detailed', false), { maxPages: 10, maxDepth: 2 });
  assert.deepEqual(crawlBudgetForMode(undefined, false), { maxPages: 10, maxDepth: 2 });
  assert.deepEqual(crawlBudgetForMode('simple', true), { maxPages: 0, maxDepth: 0 });
  assert.deepEqual(crawlBudgetForMode('simple', false), { maxPages: 0, maxDepth: 0 });
  assert.deepEqual(crawlBudgetForMode(undefined, true), { maxPages: 0, maxDepth: 0 });
});

// Kill-switch cap (PORTFOLIO_AUDIT_CRAWL_MAX_PAGES threaded as
// crawlMaxPages): 0 disables every mode; a positive cap only lowers the
// built-in budget and clamps to MAX_CRAWL_PAGES; it can never enable a
// mode whose built-in budget is zero (simple stays crawl-less).
test('crawl budget cap: 0 kills, positive lowers, above clamps and never raises', () => {
  assert.equal(MAX_CRAWL_PAGES, 10, 'clamp bound is the largest built-in budget');
  const budgetCases: readonly (readonly [string | undefined, boolean])[] = [['detailed', true], ['detailed', false], [undefined, false]];
  for (const [mode, publicOnly] of budgetCases) {
    assert.deepEqual(crawlBudgetForMode(mode, publicOnly, 0), { maxPages: 0, maxDepth: 0 }, String(mode));
  }
  assert.deepEqual(crawlBudgetForMode('detailed', true, 3), { maxPages: 3, maxDepth: 2 });
  assert.deepEqual(crawlBudgetForMode('detailed', false, 3), { maxPages: 3, maxDepth: 2 });
  assert.deepEqual(crawlBudgetForMode('detailed', true, 6), { maxPages: 6, maxDepth: 2 });
  // Above the built-in budget (and above the clamp) never raises it.
  assert.deepEqual(crawlBudgetForMode('detailed', true, 8), { maxPages: 6, maxDepth: 2 });
  assert.deepEqual(crawlBudgetForMode('detailed', true, 999), { maxPages: 6, maxDepth: 2 });
  assert.deepEqual(crawlBudgetForMode('detailed', false, 999), { maxPages: MAX_CRAWL_PAGES, maxDepth: 2 });
  assert.deepEqual(crawlBudgetForMode(undefined, false, 999), { maxPages: MAX_CRAWL_PAGES, maxDepth: 2 });
  // Zero built-in budgets stay zero under any cap.
  assert.deepEqual(crawlBudgetForMode('simple', true, 5), { maxPages: 0, maxDepth: 0 });
  assert.deepEqual(crawlBudgetForMode('simple', false, 5), { maxPages: 0, maxDepth: 0 });
  assert.deepEqual(crawlBudgetForMode(undefined, true, 5), { maxPages: 0, maxDepth: 0 });
  // Unset is bit-identical to the two-argument budgets above.
  assert.deepEqual(crawlBudgetForMode('detailed', true, undefined), crawlBudgetForMode('detailed', true));
  assert.deepEqual(crawlBudgetForMode('detailed', false, undefined), crawlBudgetForMode('detailed', false));
  for (const bad of [-1, 1.5, Number.NaN]) {
    assert.throws(() => crawlBudgetForMode('detailed', false, bad), TypeError, String(bad));
  }
});

test('link extraction keeps same-origin pages only and strips fragments', () => {
  const html = `<a href="/about">a</a><a href="https://example.com/team#x">b</a>
    <a href="https://other.example/x">c</a><a href="/app.js">d</a><a href="mailto:a@b.c">e</a>
    <a href="/about">dup</a><a href="../up">f</a>`;
  assert.deepEqual(extractSameOriginLinks(html, origin), [
    'https://example.com/about', 'https://example.com/team', 'https://example.com/up',
  ]);
});

test('robots rules apply to the wildcard group only', () => {
  const rules = parseRobotsPathRules('User-agent: googlebot\nDisallow: /no\n\nUser-agent: *\nDisallow: /admin\nAllow: /\n');
  assert.deepEqual(rules, ['/admin']);
});

function fakeFetchers(pages: Readonly<Record<string, PageFetchResult>>): {
  fetchPage: (url: string) => Promise<PageFetchResult>;
  fetchText: (url: string) => Promise<TextFetchResult>;
  fetched: string[];
} {
  const fetched: string[] = [];
  const fetchText = (url: string): Promise<TextFetchResult> => {
    if (url.endsWith('/robots.txt')) return Promise.resolve({ status: 200, text: 'User-agent: *\nDisallow: /admin\n' });
    if (url.endsWith('/sitemap.xml')) {
      return Promise.resolve({ status: 200, text: '<urlset><url><loc>https://example.com/from-map</loc></url></urlset>' });
    }
    return Promise.resolve({ status: 404, text: null });
  };
  const fetchPage = (url: string): Promise<PageFetchResult> => {
    fetched.push(url);
    return Promise.resolve(pages[url] ?? { status: 404, headers: {}, html: null });
  };
  return { fetchPage, fetchText, fetched };
}

test('crawl respects robots, sitemap seeds, depth and budget', async () => {
  const pages: Readonly<Record<string, PageFetchResult>> = {
    'https://example.com/from-map': {
      status: 200,
      headers: { 'strict-transport-security': 'max-age=1', 'content-security-policy': 'x', 'x-content-type-options': 'nosniff' },
      html: '<a href="/deep">d</a>',
    },
    'https://example.com/about': {
      status: 200,
      headers: { 'strict-transport-security': 'max-age=1' },
      html: '<a href="/admin/panel">p</a><a href="/deep">d</a>',
    },
    'https://example.com/deep': { status: 200, headers: {}, html: '<a href="/too-deep">t</a>' },
  };
  const { fetchPage, fetchText, fetched } = fakeFetchers(pages);
  const result = await crawlSite({
    origin, rootHtml: '<a href="/about">a</a><a href="/admin/x">x</a>',
    fetchPage, fetchText, budget: { maxPages: 6, maxDepth: 2 },
  });
  assert.equal(result.robotsStatus, 200);
  assert.equal(result.sitemapCount, 1);
  assert.deepEqual(fetched, [
    'https://example.com/from-map', 'https://example.com/about', 'https://example.com/deep',
  ]);
  assert.equal(result.pages[0]?.hasHsts, true);
  assert.equal(result.pages[1]?.hasCsp, false);
  const checks = crawlChecksOf(result);
  assert.equal(findCheck(checks, 'robots-txt').status, 'observed');
  assert.equal(findCheck(checks, 'sitemap-xml').status, 'observed');
  assert.equal(findCheck(checks, 'subpage-headers').status, 'missing');
});

test('crawl checks fall back to missing and unconfirmed without guesses', () => {
  const checks = crawlChecksOf({
    robotsStatus: 404, robotsRuleCount: 0, sitemapStatus: null, sitemapCount: 0, pages: [], failedCount: 2,
  });
  assert.equal(findCheck(checks, 'robots-txt').status, 'not-applicable');
  assert.equal(findCheck(checks, 'sitemap-xml').status, 'unconfirmed');
  assert.equal(findCheck(checks, 'subpage-headers').status, 'unconfirmed');
  for (const check of checks) assert.equal(check.scoreable, false);
});

test('web audit appends crawl checks only when crawl inspection is enabled', async () => {
  const calls: string[] = [];
  const make = (inspectCrawl: boolean) => createWebAudit({
    allowedHosts: ['owner.example'], inspectCrawl,
    transport(url, options: RunPassiveAuditOptions = {}) {
      options.onAddress?.('93.184.216.34');
      options.onHtml?.('<a href="/about">a</a>', { upgradeInsecureRequests: null });
      return Promise.resolve({ target: urlString(url), observedAt: '2026-12-12T00:00:00Z', httpStatus: 200, checks: [] });
    },
    dns() { return Promise.resolve([]); },
    mail() { return Promise.resolve([]); },
    pinnedPageReader: () => ({
      fetchPage: (url: string) => { calls.push(url); return Promise.resolve({ status: 200, headers: {}, html: '' }); },
      fetchText: (url: string) => Promise.resolve(url.endsWith('/robots.txt')
        ? { status: 200, headers: {}, text: 'User-agent: *\n' } : { status: 404, headers: {}, text: null }),
    }),
  });
  const detailed = await make(true)('https://owner.example/', { auditMode: 'detailed', publicOnly: true });
  assert.equal(detailed.checks.find((c) => c.id === 'robots-txt')?.status, 'observed');
  assert.ok(detailed.checks.some((c) => c.id === 'subpage-headers'));
  const before = calls.length;
  const off = await make(false)('https://owner.example/', { auditMode: 'detailed', publicOnly: true });
  assert.equal(calls.length, before);
  assert.equal(off.checks.some((c) => c.id === 'robots-txt'), false);
});

test('unreadable robots.txt aborts the crawl instead of crawling without rules', async () => {
  const fetched: string[] = [];
  const result = await crawlSite({
    origin, rootHtml: '<a href="/about">a</a>',
    fetchPage: (url: string) => { fetched.push(url); return Promise.resolve({ status: 200, headers: {}, html: '' }); },
    fetchText: (url: string) => Promise.resolve(url.endsWith('/robots.txt') ? { status: 200, text: null } : { status: 404, text: null }),
    budget: { maxPages: 6, maxDepth: 2 },
  });
  assert.deepEqual(fetched, []);
  const checks = crawlChecksOf(result);
  assert.equal(findCheck(checks, 'robots-txt').status, 'unconfirmed');
  assert.equal(findCheck(checks, 'subpage-headers').status, 'unconfirmed');
});

test('crawl failure keeps three unconfirmed checks instead of dropping them', async () => {
  const audit = createWebAudit({
    allowedHosts: ['owner.example'], inspectCrawl: true,
    transport(url, options: RunPassiveAuditOptions = {}) {
      options.onAddress?.('93.184.216.34');
      options.onHtml?.('<a href="/about">a</a>', { upgradeInsecureRequests: null });
      return Promise.resolve({ target: urlString(url), observedAt: '2026-12-12T00:00:00Z', httpStatus: 200, checks: [] });
    },
    dns() { return Promise.resolve([]); },
    mail() { return Promise.resolve([]); },
    pinnedPageReader: () => { throw new Error('reader unavailable'); },
  });
  const report = await audit('https://owner.example/', { auditMode: 'detailed', publicOnly: true });
  for (const id of ['robots-txt', 'sitemap-xml', 'subpage-headers']) {
    assert.equal(report.checks.find((c) => c.id === id)?.status, 'unconfirmed', id);
  }
});

test('crawl without transport address or markup keeps three unconfirmed checks and fetches nothing', async () => {
  const calls: string[] = [];
  const make = (transport: typeof runPassiveAudit) => createWebAudit({
    allowedHosts: ['owner.example'], inspectCrawl: true,
    transport,
    dns() { return Promise.resolve([]); },
    mail() { return Promise.resolve([]); },
    pinnedPageReader: () => ({
      fetchPage: (url: string) => { calls.push(url); return Promise.resolve({ status: 200, headers: {}, html: '' }); },
      fetchText: (url: string) => { calls.push(url); return Promise.resolve({ status: 404, headers: {}, text: null }); },
    }),
  });
  // a9-6a: inspectCrawl is on and the detailed budget is positive, but the
  // transport never supplied the pinned address (or the page markup), so the
  // crawl cannot run. The three checks must stay as explicit unconfirmed
  // rows (denominator preserved) instead of vanishing, and nothing fetches.
  const noAddress = await make((url) => Promise.resolve({ target: urlString(url), observedAt: '2026-12-12T00:00:00Z', httpStatus: 200, checks: [] }))('https://owner.example/', { auditMode: 'detailed', publicOnly: true });
  for (const id of ['robots-txt', 'sitemap-xml', 'subpage-headers']) {
    const check = findCheck(noAddress.checks, id);
    assert.equal(check.status, 'unconfirmed', id);
    assert.equal(check.scoreable, false, id);
  }
  const noMarkup = await make((url, options) => {
    options?.onAddress?.('93.184.216.34');
    return Promise.resolve({ target: urlString(url), observedAt: '2026-12-12T00:00:00Z', httpStatus: 200, checks: [] });
  })('https://owner.example/', { auditMode: 'detailed', publicOnly: true });
  for (const id of ['robots-txt', 'sitemap-xml', 'subpage-headers']) {
    assert.equal(noMarkup.checks.find((c) => c.id === id)?.status, 'unconfirmed', id);
  }
  assert.deepEqual(calls, []);
  // Simple mode has a zero crawl budget: still no crawl rows at all.
  const simple = await make((url) => Promise.resolve({ target: urlString(url), observedAt: '2026-12-12T00:00:00Z', httpStatus: 200, checks: [] }))('https://owner.example/', { auditMode: 'simple', publicOnly: true });
  for (const id of ['robots-txt', 'sitemap-xml', 'subpage-headers']) {
    assert.equal(simple.checks.some((c) => c.id === id), false, id);
  }
  assert.deepEqual(calls, []);
});

test('crawl reference checks never receive an improvement priority', () => {
  const crawlChecks = crawlChecksOf({
    robotsStatus: 404, robotsRuleCount: 0, robotsTextRead: true,
    sitemapStatus: 404, sitemapCount: 0, sitemapTextRead: true,
    pages: [{ path: '/a', status: 200, hasHsts: false, hasCsp: false, hasNosniff: false }], failedCount: 0,
  });
  assert.equal(findCheck(crawlChecks, 'subpage-headers').status, 'missing');
  const summary = summarizeWebAudit({
    target: 'https://owner.example/',
    checks: [...crawlChecks, { id: 'hsts', category: 'headers', title: 'HSTS', status: 'missing' }],
  });
  for (const id of ['robots-txt', 'sitemap-xml', 'subpage-headers']) {
    assert.equal(summary.checks.find((c) => c.id === id)?.priority, undefined, id);
  }
  assert.equal(summary.checks.find((c) => c.id === 'hsts')?.priority, 'P2');
  assert.equal(summary.priorityCounts.P2, 1);
  // 任意ファイルの不在（robots/sitemap の404）は設定なし・判定済みに混ぜない。
  assert.equal(summary.counts.missing, 2);
  assert.equal(summary.counts.notApplicable, 2);
});

// a9-6b defence-in-depth: real simple reports never carry crawl rows (zero
// crawl budget + mode projection withholds them), but a hand-fed simple
// report must still not leak them into the summary, the coverage counts, or
// the report model. Detailed and mode-less (legacy) reports keep them.
test('a9-6b: simple mode drops crawl reference rows before summarizing', () => {
  const crawlChecks = crawlChecksOf({
    robotsStatus: 200, robotsRuleCount: 1, robotsTextRead: true,
    sitemapStatus: 200, sitemapCount: 1, sitemapTextRead: true,
    pages: [{ path: '/a', status: 200, hasHsts: true, hasCsp: true, hasNosniff: true }], failedCount: 0,
  });
  const crawlIds = ['robots-txt', 'sitemap-xml', 'subpage-headers'];
  const core: WebCheck[] = [{ id: 'hsts', category: 'headers', title: 'HSTS', status: 'observed' }];
  const simple = summarizeWebAudit({ auditMode: 'simple', checks: [...core, ...crawlChecks] });
  for (const id of crawlIds) assert.equal(simple.checks.some((c) => c.id === id), false, id);
  assert.equal(simple.coverage.total, 1);
  assert.equal(simple.coverage.denominator, 1, 'dropped crawl rows stay out of coverage');
  for (const auditMode of ['detailed', undefined]) {
    const kept = summarizeWebAudit({
      ...(auditMode !== undefined ? { auditMode } : {}), checks: [...core, ...crawlChecks],
    });
    assert.equal(kept.checks.filter((c) => crawlIds.includes(c.id)).length, 3, String(auditMode));
  }
  const model = buildAuditReportModel({ auditMode: 'simple', checks: [...core, ...crawlChecks] });
  assert.equal(model.findings.some((f) => crawlIds.includes(f.id)), false);
  assert.equal(model.coverage.total, 1);
});

// a9-7 wording: the sitemap unconfirmed row must say why (mirroring the
// robots.txt split) and must not claim a fetch that never returned a body;
// the Disallow count is scoped to the User-agent: * group it was counted
// from; the subpage observed row keeps the value-validity disclaimer.
// AK156: the sitemap 200 evidence mirrors the observedValue split —
// body-unreadable says the body could not be read, empty-after-200 says
// no URL could be read — instead of one generic URL sentence for both.
test('a9-7: crawl wording splits sitemap causes, scopes Disallow, disclaims header values', () => {
  const base = { robotsRuleCount: 0, robotsTextRead: true, sitemapCount: 0, sitemapTextRead: true, pages: [], failedCount: 0 };
  const robots = findCheck(crawlChecksOf({ ...base, robotsStatus: 200, robotsRuleCount: 2, sitemapStatus: 404 }), 'robots-txt');
  assert.match(checkField(robots, 'observedValue'), /User-agent: \* の Disallow 2件/);
  for (const sitemapStatus of [null, 500]) {
    const sitemap = findCheck(crawlChecksOf({ ...base, robotsStatus: 404, sitemapStatus }), 'sitemap-xml');
    assert.equal(sitemap.status, 'unconfirmed', String(sitemapStatus));
    assert.match(checkField(sitemap, 'observedValue'), /取得できませんでした/, String(sitemapStatus));
    assert.doesNotMatch(checkField(sitemap, 'evidence'), /取得しました/, String(sitemapStatus));
  }
  const unreadable = findCheck(crawlChecksOf({ ...base, robotsStatus: 404, sitemapStatus: 200, sitemapTextRead: false }), 'sitemap-xml');
  assert.match(checkField(unreadable, 'observedValue'), /取得しましたが本文を読めませんでした/);
  assert.match(checkField(unreadable, 'evidence'), /本文を読めませんでした/, 'AK156 body-unreadable evidence');
  assert.doesNotMatch(checkField(unreadable, 'evidence'), /URL を読み取れませんでした/, 'AK156 body-unreadable evidence must not use the URL sentence');
  const empty = findCheck(crawlChecksOf({ ...base, robotsStatus: 404, sitemapStatus: 200 }), 'sitemap-xml');
  assert.match(checkField(empty, 'observedValue'), /取得しましたがURLを読み取れませんでした/);
  assert.match(checkField(empty, 'evidence'), /URL を読み取れませんでした/, 'AK156 empty-after-200 evidence');
  assert.doesNotMatch(checkField(empty, 'evidence'), /本文を読めませんでした/, 'AK156 empty-after-200 evidence must not use the body sentence');
  const subpage = findCheck(crawlChecksOf({
    ...base, robotsStatus: 404, sitemapStatus: 404,
    pages: [{ path: '/a', status: 200, hasHsts: true, hasCsp: true, hasNosniff: true }],
  }), 'subpage-headers');
  assert.equal(subpage.status, 'observed');
  assert.match(checkField(subpage, 'evidence'), /値の妥当性は未確認/);
});

// Crawl consent gate (C2): with a consent source configured, subpage
// fetches need a link-check record. The watch clock is fixed inside the
// record window and timers never fire (checks stay fresh), so no real
// timers or I/O are involved.
const CRAWL_CONSENT_NOW_MS = Date.parse('2026-06-01T00:00:00.000Z');

function consentRecordForCrawl(kinds: readonly DiagnosisKind[]): ConsentRecord {
  return createConsentRecord({
    id: 'crawl-consent-001',
    targetHosts: [{ host: 'owner.example', includeSubdomains: false }],
    consentedAt: '2026-01-01T00:00:00.000Z',
    expiresAt: '2027-01-01T00:00:00.000Z',
    consenterKind: 'site-owner',
    consenterId: 'owner-1',
    ownershipVerificationMethod: 'dns-txt',
    allowedDiagnosisKinds: kinds,
  });
}

function makeCrawlConsentAudit(consentRecord: ConsentRecordSource): {
  audit: ReturnType<typeof createWebAudit>;
  calls: { fetchPage: string[]; fetchText: string[] };
} {
  const calls: { fetchPage: string[]; fetchText: string[] } = { fetchPage: [], fetchText: [] };
  const audit = createWebAudit({
    allowedHosts: ['owner.example'], inspectCrawl: true,
    consentRecord,
    consentIntervalMs: 1000,
    consentNowFn: () => CRAWL_CONSENT_NOW_MS,
    consentSetTimeoutFn: () => 0,
    consentClearTimeoutFn: () => {},
    transport(url, options: RunPassiveAuditOptions = {}) {
      options.onAddress?.('93.184.216.34');
      options.onHtml?.('<a href="/about">a</a>', { upgradeInsecureRequests: null });
      return Promise.resolve({ target: urlString(url), observedAt: '2026-12-12T00:00:00Z', httpStatus: 200, checks: [] });
    },
    dns() { return Promise.resolve([]); },
    mail() { return Promise.resolve([]); },
    pinnedPageReader: () => ({
      fetchPage: (url: string) => {
        calls.fetchPage.push(url);
        return Promise.resolve({
          status: 200,
          headers: { 'strict-transport-security': 'max-age=1', 'content-security-policy': 'x', 'x-content-type-options': 'nosniff' },
          html: '',
        });
      },
      fetchText: (url: string) => {
        calls.fetchText.push(url);
        return Promise.resolve(url.endsWith('/robots.txt')
          ? { status: 200, headers: {}, text: 'User-agent: *\n' } : { status: 404, headers: {}, text: null });
      },
    }),
  });
  return { audit, calls };
}

test('crawl with consent but no link-check consent is top-only and records the reason', async () => {
  const { audit, calls } = makeCrawlConsentAudit(consentRecordForCrawl(['passive-check']));
  const report = await audit('https://owner.example/', { auditMode: 'detailed', publicOnly: true });
  assert.equal(report.httpStatus, 200);
  assert.equal(report.aborted, undefined);
  assert.deepEqual(calls.fetchPage, []);
  assert.deepEqual(calls.fetchText, []);
  for (const id of ['robots-txt', 'sitemap-xml', 'subpage-headers']) {
    const check = findCheck(report.checks, id);
    assert.equal(check.status, 'unconfirmed', id);
    assert.equal(check.scoreable, false, id);
    assert.match(checkFieldOrEmpty(check, 'evidence'), /link-check/, id);
  }
  const subpage = findCheck(report.checks, 'subpage-headers');
  assert.match(checkField(subpage, 'evidence'), /スキップ/);
  assert.match(checkFieldOrEmpty(subpage, 'recommendation'), /link-check/);
});

test('crawl with link-check consent proceeds to subpage fetches', async () => {
  // Getter form (routes-style per-call source) must resolve the same way.
  const { audit, calls } = makeCrawlConsentAudit(
    () => consentRecordForCrawl(['passive-check', 'link-check']));
  const report = await audit('https://owner.example/', { auditMode: 'detailed', publicOnly: true });
  assert.equal(report.httpStatus, 200);
  assert.deepEqual(calls.fetchPage, ['https://owner.example/about']);
  assert.equal(report.checks.find((c) => c.id === 'robots-txt')?.status, 'observed');
  assert.equal(report.checks.find((c) => c.id === 'subpage-headers')?.status, 'observed');
});

// Kill switch at the audit level: crawlMaxPages 0 fetches nothing (the
// counting reader sees zero page and text fetches) and the report keeps
// the three crawl rows as not-run configuration rows. Unset crawls as
// before (covered above); a positive cap lowers the fetch count.
test('crawl kill switch (crawlMaxPages 0) fetches nothing and marks rows not-run', async () => {
  const calls: { fetchPage: string[]; fetchText: string[] } = { fetchPage: [], fetchText: [] };
  const make = (crawlMaxPages: number | undefined) => createWebAudit({
    allowedHosts: ['owner.example'], inspectCrawl: true,
    ...(crawlMaxPages !== undefined ? { crawlMaxPages } : {}),
    transport(url, options: RunPassiveAuditOptions = {}) {
      options.onAddress?.('93.184.216.34');
      options.onHtml?.('<a href="/about">a</a><a href="/team">t</a>', { upgradeInsecureRequests: null });
      return Promise.resolve({ target: urlString(url), observedAt: '2026-12-12T00:00:00Z', httpStatus: 200, checks: [] });
    },
    dns() { return Promise.resolve([]); },
    mail() { return Promise.resolve([]); },
    pinnedPageReader: () => ({
      fetchPage: (url: string) => {
        calls.fetchPage.push(url);
        return Promise.resolve({ status: 200, headers: {}, html: '' });
      },
      fetchText: (url: string) => {
        calls.fetchText.push(url);
        return Promise.resolve(url.endsWith('/robots.txt')
          ? { status: 200, headers: {}, text: 'User-agent: *\n' } : { status: 404, headers: {}, text: null });
      },
    }),
  });
  const killed = await make(0)('https://owner.example/', { auditMode: 'detailed', publicOnly: true });
  assert.deepEqual(calls.fetchPage, []);
  assert.deepEqual(calls.fetchText, []);
  for (const id of ['robots-txt', 'sitemap-xml', 'subpage-headers']) {
    const check = findCheck(killed.checks, id);
    assert.equal(check.status, 'unconfirmed', id);
    assert.equal(check.scoreable, false, id);
    assert.match(checkFieldOrEmpty(check, 'evidence'), /無効化/, id);
    assert.doesNotMatch(checkFieldOrEmpty(check, 'evidence'), /link-check/, id);
  }
  const subpage = killed.checks.find((c) => c.id === 'subpage-headers');
  assert.doesNotMatch(checkFieldOrEmpty(subpage, 'recommendation'), /link-check/);
  // Unset: the same audit crawls (current behavior preserved).
  const live = await make(undefined)('https://owner.example/', { auditMode: 'detailed', publicOnly: true });
  assert.ok(calls.fetchPage.length > 0, 'unset cap still crawls');
  assert.equal(live.checks.find((c) => c.id === 'robots-txt')?.status, 'observed');
  // Simple mode under the kill switch stays row-less (zero built-in budget).
  const before = calls.fetchPage.length;
  const simpleKilled = await make(0)('https://owner.example/', { auditMode: 'simple', publicOnly: true });
  assert.equal(calls.fetchPage.length, before);
  for (const id of ['robots-txt', 'sitemap-xml', 'subpage-headers']) {
    assert.equal(simpleKilled.checks.some((c) => c.id === id), false, id);
  }
});

test('kill-switch crawl rows are not-run rows, not consent or failure wording', () => {
  const checks = crawlChecksOf({
    robotsStatus: null, robotsRuleCount: 0, sitemapStatus: null, sitemapCount: 0,
    pages: [], failedCount: 0, disabledByConfig: true,
  });
  assert.deepEqual(checks.map((c) => c.id), ['robots-txt', 'sitemap-xml', 'subpage-headers']);
  for (const check of checks) {
    assert.equal(check.status, 'unconfirmed', check.id);
    assert.equal(check.scoreable, false, check.id);
    assert.match(checkField(check, 'evidence'), /取得していません/, check.id);
  }
});

test('external vulnerability line keeps the incomplete-correlation segment when KEV is unconfirmed', () => {
  const model = buildAuditReportModel({
    target: 'https://owner.example/', observedAt: '2026-12-13T00:00:00Z', httpStatus: 200,
    checks: [
      {
        id: 'cve-correlation', category: 'cve', title: '既知の CVE 照合', status: 'review', scoreable: false,
        observedValue: 'jquery 2.9.0 → CVE-2020-12345',
      },
      { id: 'kev-correlation', category: 'kev', title: 'CISA KEV 収載状況', status: 'unconfirmed', scoreable: false },
      { id: 'eol', category: 'eol', title: 'サポート終了', status: 'observed', scoreable: false, observedValue: '' },
    ],
  }, { audience: 'external' });
  assert.match(model.vulnerabilityLine, /既知の脆弱性候補 1件/);
  assert.match(model.vulnerabilityLine, /照合が未完了の項目があり/);
});
