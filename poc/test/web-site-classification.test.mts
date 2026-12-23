// サイト種別判定 (web-site-classification) と管理者集計のテスト。
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { getOwnHost } from '../src/own-host.mjs';
import { classifySiteFromReport } from '../src/web-site-classification.mjs';
import { buildDailyJobStatistics, createAuditRoutes } from '../src/web-audit-routes.mjs';
import type { AuditRequestLike, AuditResponseLike, CreateAuditRoutesOptions } from '../src/web-audit-routes.mjs';
import { openAuditDatabaseIfAvailable } from '../src/web-db.mjs';
import type { JobStatisticsRow } from '../src/web-db.mjs';
import { isRecord } from '../src/web-types.mjs';

/** 未定義のはずのない値を表明付きで取り出す。 */
function requireDefined<T>(value: T | undefined, label: string): T {
  if (value === undefined) assert.fail(`${label} must be defined`);
  return value;
}

function isUnknownArray(value: unknown): value is readonly unknown[] {
  return Array.isArray(value);
}

/** テスト用レスポンス。書込みヘッダと本文を保持する。 */
class MockResponse implements AuditResponseLike {
  status: number | null = null;
  body = '';
  writeHead(status: number): void {
    this.status = status;
  }
  setHeader(_name: string, _value: string): void {
    // 本テストでは setHeader 経由のヘッダは読まない。
  }
  end(body?: string | Uint8Array): void {
    this.body = body === undefined ? '' : body.toString();
  }
}

/** テスト用リクエストを作る（本文は流さない）。 */
function makeRequest(url: string, method: string): AuditRequestLike {
  return {
    url,
    method,
    headers: {},
    headersDistinct: {},
    async *[Symbol.asyncIterator](): AsyncGenerator<Uint8Array> {
      await Promise.resolve();
    },
  };
}

function reportWithDetections(detections: unknown, extra: Readonly<Record<string, unknown>> = {}): Record<string, unknown> {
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
  assert.equal(requireDefined(result.assessments[0], 'primary assessment').confidence, 'high');
  assert.ok(requireDefined(result.assessments[0], 'primary assessment').evidence.some((e) => e.includes('woocommerce')));
});

test('classification: CMS alone is a medium-confidence corporate site', () => {
  const result = classifySiteFromReport(reportWithDetections([
    { kind: 'cms', product: 'wordpress', name: 'WordPress', version: '6.8.1' },
  ]));
  assert.equal(result.primary, 'corporate');
  assert.equal(requireDefined(result.assessments[0], 'primary assessment').confidence, 'medium');
});

test('classification: multiple frameworks suggest a web app at medium confidence', () => {
  const result = classifySiteFromReport(reportWithDetections([
    { kind: 'framework', product: 'next.js', name: 'Next.js' },
    { kind: 'framework', product: 'react', name: 'React' },
  ]));
  assert.equal(result.primary, 'saas-webapp');
  assert.equal(requireDefined(result.assessments[0], 'primary assessment').confidence, 'medium');
});

test('classification: commerce-like page paths give medium EC evidence', () => {
  const result = classifySiteFromReport({
    checks: [],
    pages: ['https://shop.example/cart?x=secret'],
  });
  const ec = requireDefined(result.assessments.find((a) => a.label === 'ec'), 'ec assessment');
  assert.equal(ec.confidence, 'medium');
  assert.ok(ec.evidence.every((e) => !e.includes('secret')), 'query strings are stripped from evidence');
});

test('classification: split labels for blog/news/recruiting/lp/reservation/membership/portal', () => {
  const byPages = (pages: readonly string[]): ReturnType<typeof classifySiteFromReport> => classifySiteFromReport({ checks: [], pages });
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
function statsRow(createdAt: number, state: string, finishedAt?: number): JobStatisticsRow {
  return {
    createdAt, state,
    ...(finishedAt !== undefined ? { finishedAt } : {}),
  };
}

test('daily statistics: small days are suppressed, larger days aggregate with a median', () => {
  const base = Date.UTC(2026, 0, 5, 12, 0, 0);
  const rows: JobStatisticsRow[] = [
    statsRow(base, 'completed', base + 1000),
    statsRow(base + 10, 'failed'),
    statsRow(base + 20, 'completed', base + 3020),
    statsRow(base + 30, 'completed', base + 2030),
    statsRow(base + 40, 'queued'),
    statsRow(base + DAY_MS - 1000, 'completed'), // 翌日12時直前は翌日の行になる
  ];
  const days = buildDailyJobStatistics(rows);
  assert.equal(days.length, 2);
  const [dayFound, nextDayFound] = days;
  const day = requireDefined(dayFound, 'first statistics day');
  const nextDay = requireDefined(nextDayFound, 'second statistics day');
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
  t.after(() => {
    rmSync(dir, { recursive: true, force: true });
  });
  const db = await openAuditDatabaseIfAvailable(join(dir, 'stats.db'));
  if (db === null) assert.fail('audit database must be available');
  t.after(() => {
    db.close();
  });
  const now = Date.now();
  for (let i = 0; i < 5; i += 1) {
    db.saveJob({
      id: `33333333-3333-4333-8333-33333333333${String(i)}`,
      owner: 'someone', target: 'https://example.test/', state: 'completed',
      createdAt: now, expires: now + 60_000, finishedAt: now + 1000,
    });
  }
  const settings: CreateAuditRoutesOptions = {
    origin: 'https://portfolio.example',
    allowedHosts: [getOwnHost()],
    audit: (): Promise<unknown> => Promise.resolve({ checks: [] }),
    database: db,
    roleByOwner: { 'the-admin': 'admin' },
  };
  const handler = createAuditRoutes(settings);
  const get = async (owner: string): Promise<MockResponse> => {
    const response = new MockResponse();
    const handled = await handler(makeRequest('/admin/statistics', 'GET'), response, owner);
    assert.equal(handled, true);
    return response;
  };
  const asAdmin = await get('the-admin');
  assert.equal(asAdmin.status, 200);
  const parsedValue: unknown = JSON.parse(asAdmin.body);
  if (!isRecord(parsedValue)) assert.fail('statistics response must be an object');
  const parsedDays: unknown = parsedValue['days'];
  if (!isUnknownArray(parsedDays)) assert.fail('statistics days must be an array');
  assert.equal(parsedDays.length, 1);
  const dayValue: unknown = parsedDays[0];
  if (!isRecord(dayValue)) assert.fail('statistics day must be an object');
  assert.equal(dayValue['started'], 5);
  assert.equal(dayValue['completed'], 5);
  assert.equal(dayValue['medianDurationMs'], 1000);

  const asUser = await get('regular-user');
  assert.equal(asUser.status, 404);

  const noDb = createAuditRoutes({
    origin: 'https://portfolio.example',
    allowedHosts: [getOwnHost()],
    audit: (): Promise<unknown> => Promise.resolve({ checks: [] }),
    roleByOwner: { 'the-admin': 'admin' },
  });
  const response = new MockResponse();
  await noDb(makeRequest('/admin/statistics', 'GET'), response, 'the-admin');
  assert.equal(response.status, 404);
});
