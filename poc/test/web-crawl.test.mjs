import assert from 'node:assert/strict';
import test from 'node:test';
import {
  crawlBudgetForMode, crawlChecksOf, crawlSite, extractSameOriginLinks, parseRobotsPathRules,
} from '../src/web-crawl.mjs';
import { createWebAudit } from '../src/web-audit.mjs';
import { buildAuditReportModel, summarizeWebAudit } from '../src/web-score.mjs';

const origin = 'https://example.com';

test('crawl budget depends on mode and public scope', () => {
  assert.deepEqual(crawlBudgetForMode('detailed', true), { maxPages: 6, maxDepth: 2 });
  assert.deepEqual(crawlBudgetForMode('detailed', false), { maxPages: 10, maxDepth: 2 });
  assert.deepEqual(crawlBudgetForMode(undefined, false), { maxPages: 10, maxDepth: 2 });
  assert.deepEqual(crawlBudgetForMode('simple', true), { maxPages: 0, maxDepth: 0 });
  assert.deepEqual(crawlBudgetForMode('simple', false), { maxPages: 0, maxDepth: 0 });
  assert.deepEqual(crawlBudgetForMode(undefined, true), { maxPages: 0, maxDepth: 0 });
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

function fakeFetchers(pages) {
  const fetched = [];
  const fetchText = async (url) => {
    if (url.endsWith('/robots.txt')) return { status: 200, text: 'User-agent: *\nDisallow: /admin\n' };
    if (url.endsWith('/sitemap.xml')) {
      return { status: 200, text: '<urlset><url><loc>https://example.com/from-map</loc></url></urlset>' };
    }
    return { status: 404, text: null };
  };
  const fetchPage = async (url) => {
    fetched.push(url);
    return pages[url] ?? { status: 404, headers: {}, html: null };
  };
  return { fetchPage, fetchText, fetched };
}

test('crawl respects robots, sitemap seeds, depth and budget', async () => {
  const pages = {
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
  assert.equal(result.pages[0].hasHsts, true);
  assert.equal(result.pages[1].hasCsp, false);
  const checks = crawlChecksOf(result);
  assert.equal(checks.find((c) => c.id === 'robots-txt').status, 'observed');
  assert.equal(checks.find((c) => c.id === 'sitemap-xml').status, 'observed');
  assert.equal(checks.find((c) => c.id === 'subpage-headers').status, 'missing');
});

test('crawl checks fall back to missing and unconfirmed without guesses', () => {
  const checks = crawlChecksOf({
    robotsStatus: 404, robotsRuleCount: 0, sitemapStatus: null, sitemapCount: 0, pages: [], failedCount: 2,
  });
  assert.equal(checks.find((c) => c.id === 'robots-txt').status, 'not-applicable');
  assert.equal(checks.find((c) => c.id === 'sitemap-xml').status, 'unconfirmed');
  assert.equal(checks.find((c) => c.id === 'subpage-headers').status, 'unconfirmed');
  for (const check of checks) assert.equal(check.scoreable, false);
});

test('web audit appends crawl checks only when crawl inspection is enabled', async () => {
  const calls = [];
  const make = (inspectCrawl) => createWebAudit({
    allowedHosts: ['owner.example'], inspectCrawl,
    async transport(url, options) {
      options.onAddress('93.184.216.34');
      options.onHtml('<a href="/about">a</a>');
      return { target: url, httpStatus: 200, checks: [] };
    },
    async dns() { return []; },
    async mail() { return []; },
    pinnedPageReader: () => ({
      fetchPage: async (url) => { calls.push(url); return { status: 200, headers: {}, html: '' }; },
      fetchText: async (url) => (url.endsWith('/robots.txt')
        ? { status: 200, text: 'User-agent: *\n' } : { status: 404, text: null }),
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
  const fetched = [];
  const result = await crawlSite({
    origin, rootHtml: '<a href="/about">a</a>',
    fetchPage: async (url) => { fetched.push(url); return { status: 200, headers: {}, html: '' }; },
    fetchText: async (url) => (url.endsWith('/robots.txt') ? { status: 200, text: null } : { status: 404, text: null }),
    budget: { maxPages: 6, maxDepth: 2 },
  });
  assert.deepEqual(fetched, []);
  const checks = crawlChecksOf(result);
  assert.equal(checks.find((c) => c.id === 'robots-txt').status, 'unconfirmed');
  assert.equal(checks.find((c) => c.id === 'subpage-headers').status, 'unconfirmed');
});

test('crawl failure keeps three unconfirmed checks instead of dropping them', async () => {
  const audit = createWebAudit({
    allowedHosts: ['owner.example'], inspectCrawl: true,
    async transport(url, options) {
      options.onAddress('93.184.216.34');
      options.onHtml('<a href="/about">a</a>');
      return { target: url, httpStatus: 200, checks: [] };
    },
    async dns() { return []; },
    async mail() { return []; },
    pinnedPageReader: () => { throw new Error('reader unavailable'); },
  });
  const report = await audit('https://owner.example/', { auditMode: 'detailed', publicOnly: true });
  for (const id of ['robots-txt', 'sitemap-xml', 'subpage-headers']) {
    assert.equal(report.checks.find((c) => c.id === id)?.status, 'unconfirmed', id);
  }
});

test('crawl reference checks never receive an improvement priority', () => {
  const crawlChecks = crawlChecksOf({
    robotsStatus: 404, robotsRuleCount: 0, robotsTextRead: true,
    sitemapStatus: 404, sitemapCount: 0, sitemapTextRead: true,
    pages: [{ path: '/a', status: 200, hasHsts: false, hasCsp: false, hasNosniff: false }], failedCount: 0,
  });
  assert.equal(crawlChecks.find((c) => c.id === 'subpage-headers').status, 'missing');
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
