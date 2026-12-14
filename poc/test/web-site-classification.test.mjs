// サイト種別判定 (web-site-classification) と管理者集計のテスト。
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { getOwnHost } from '../src/own-host.mjs';
import { classifySiteFromReport } from '../src/web-site-classification.mjs';
import { buildDailyJobStatistics, createAuditRoutes } from '../src/web-audit-routes.mjs';
import { openAuditDatabaseIfAvailable } from '../src/web-db.mjs';

function reportWithDetections(detections, extra = {}) {
  return {
    checks: [{
      id: 'cms', category: 'cms', title: 'CMS', status: 'observed',
      evidenceLevel: 'inferred', detections,
    }],
    ...extra,
  };
}

test('classification: commerce product detection is a high-confidence EC', () => {
  const result = classifySiteFromReport(reportWithDetections([
    { kind: 'cms', product: 'woocommerce', name: 'WooCommerce', version: '9.0.0' },
  ]));
  assert.equal(result.primary, 'ec');
  assert.equal(result.primaryLabelJa, 'ECサイト');
  assert.equal(result.assessments[0].confidence, 'high');
  assert.ok(result.assessments[0].evidence.some((e) => e.includes('woocommerce')));
});

test('classification: CMS alone is a medium-confidence corporate site', () => {
  const result = classifySiteFromReport(reportWithDetections([
    { kind: 'cms', product: 'wordpress', name: 'WordPress', version: '6.8.1' },
  ]));
  assert.equal(result.primary, 'corporate');
  assert.equal(result.assessments[0].confidence, 'medium');
});

test('classification: multiple frameworks suggest a web app at medium confidence', () => {
  const result = classifySiteFromReport(reportWithDetections([
    { kind: 'framework', product: 'next.js', name: 'Next.js' },
    { kind: 'framework', product: 'react', name: 'React' },
  ]));
  assert.equal(result.primary, 'saas-webapp');
  assert.equal(result.assessments[0].confidence, 'medium');
});

test('classification: commerce-like page paths give medium EC evidence', () => {
  const result = classifySiteFromReport({
    checks: [],
    pages: ['https://shop.example/cart?x=secret'],
  });
  const ec = result.assessments.find((a) => a.label === 'ec');
  assert.ok(ec);
  assert.equal(ec.confidence, 'medium');
  assert.ok(ec.evidence.every((e) => !e.includes('secret')), 'query strings are stripped from evidence');
});

test('classification: split labels for blog/news/recruiting/lp/reservation/membership/portal', () => {
  const byPages = (pages) => classifySiteFromReport({ checks: [], pages });
  assert.equal(byPages(['https://x.example/blog/post']).primary, 'blog');
  assert.equal(byPages(['https://x.example/news/story']).primary, 'news-media');
  assert.equal(byPages(['https://x.example/recruit/entry']).primary, 'recruiting');
  assert.equal(byPages(['https://x.example/lp/spring']).primary, 'lp');
  assert.equal(byPages(['https://x.example/booking/room']).primary, 'reservation');
  assert.equal(byPages(['https://x.example/mypage/home']).primary, 'membership');
  const portal = byPages([
    'https://x.example/blog/a', 'https://x.example/cart/', 'https://x.example/recruit/jobs',
  ]);
  assert.ok(portal.assessments.some((a) => a.label === 'portal'), 'multi-domain pages suggest portal');
  assert.deepEqual(
    (portal.assessments.find((a) => a.label === 'portal')?.evidence ?? []).length > 0,
    true,
  );
});

test('classification: no signals stays unknown', () => {
  assert.equal(classifySiteFromReport({ checks: [] }).primary, 'unknown');
  assert.equal(classifySiteFromReport(null).primary, 'unknown');
  assert.equal(classifySiteFromReport(undefined).primary, 'unknown');
  assert.deepEqual(classifySiteFromReport({}).assessments, []);
});

const DAY_MS = 86_400_000;
function statsRow(createdAt, state, finishedAt) {
  return {
    createdAt, state,
    ...(finishedAt !== undefined ? { finishedAt } : {}),
  };
}

test('daily statistics: small days are suppressed, larger days aggregate with a median', () => {
  const base = Date.UTC(2026, 0, 5, 12, 0, 0);
  const rows = [
    statsRow(base, 'completed', base + 1000),
    statsRow(base + 10, 'failed'),
    statsRow(base + 20, 'completed', base + 3020),
    statsRow(base + 30, 'completed', base + 2030),
    statsRow(base + 40, 'queued'),
    statsRow(base + DAY_MS - 1000, 'completed'), // 翌日12時直前は翌日の行になる
  ];
  const days = buildDailyJobStatistics(rows);
  assert.equal(days.length, 2);
  const [day, nextDay] = days;
  assert.equal(day.day, '2026-01-05');
  assert.equal(day.suppressed, false);
  assert.equal(day.started, 5);
  assert.equal(day.completed, 3);
  assert.equal(day.failed, 1);
  assert.equal(day.medianDurationMs, 2000);
  assert.equal(nextDay.day, '2026-01-06');
  assert.equal(nextDay.suppressed, true);

  const small = buildDailyJobStatistics([statsRow(base, 'completed', base + 5)]);
  assert.deepEqual(small, [{
    day: '2026-01-05', started: null, completed: null, failed: null,
    medianDurationMs: null, p95DurationMs: null, byMode: null, suppressed: true,
  }]);
});

test('admin statistics endpoint: admin only, database required', async (t) => {
  const dir = mkdtempSync(join(tmpdir(), 'securi-stats-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const db = await openAuditDatabaseIfAvailable(join(dir, 'stats.db'));
  assert.ok(db);
  t.after(() => db.close());
  const now = Date.now();
  for (let i = 0; i < 5; i += 1) {
    db.saveJob({
      id: `33333333-3333-4333-8333-33333333333${i}`,
      owner: 'someone', target: 'https://example.test/', state: 'completed',
      createdAt: now, expires: now + 60_000, finishedAt: now + 1000,
    });
  }
  const settings = {
    origin: 'https://portfolio.example',
    allowedHosts: [getOwnHost()],
    audit: async () => ({ checks: [] }),
    database: db,
    roleByOwner: { 'the-admin': 'admin' },
  };
  const handler = createAuditRoutes(settings);
  const get = async (owner) => {
    const response = {
      status: null, body: '',
      writeHead(status) { this.status = status; },
      setHeader() {},
      end(body) { this.body = body === undefined ? '' : body.toString(); },
    };
    const handled = await handler(
      { url: '/admin/statistics', method: 'GET', headers: {}, headersDistinct: {} },
      response, owner);
    assert.equal(handled, true);
    return response;
  };
  const asAdmin = await get('the-admin');
  assert.equal(asAdmin.status, 200);
  const parsed = JSON.parse(asAdmin.body);
  assert.equal(parsed.days.length, 1);
  assert.equal(parsed.days[0].started, 5);
  assert.equal(parsed.days[0].completed, 5);
  assert.equal(parsed.days[0].medianDurationMs, 1000);

  const asUser = await get('regular-user');
  assert.equal(asUser.status, 404);

  const noDb = createAuditRoutes({
    origin: settings.origin, allowedHosts: settings.allowedHosts,
    audit: settings.audit, roleByOwner: settings.roleByOwner,
  });
  const response = {
    status: null,
    writeHead(status) { this.status = status; },
    setHeader() {},
    end() {},
  };
  await noDb(
    { url: '/admin/statistics', method: 'GET', headers: {}, headersDistinct: {} },
    response, 'the-admin');
  assert.equal(response.status, 404);
});
