// SQLite 永続化 (web-db / web-consent-db / routes 復旧) のテスト。
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import type { TestContext } from 'node:test';
import { getOwnHost, getOwnTarget } from '../src/own-host.mjs';
import { createConsentRecord } from '../src/web-consent.mjs';
import { createConsentStore } from '../src/web-consent-store.mjs';
import type { ConsentStore } from '../src/web-consent-store.mjs';
import { hashAuditOwner, openAuditDatabaseIfAvailable } from '../src/web-db.mjs';
import type { AuditDatabase } from '../src/web-db.mjs';
import { createDbConsentAppendSinkIO, createDbConsentLedgerIO } from '../src/web-consent-db.mjs';
import { createAuditRoutes, formatJobRetentionLabel } from '../src/web-audit-routes.mjs';
import type {
  AuditRequestLike,
  AuditResponseLike,
  AuditRouteHandler,
  CreateAuditRoutesOptions,
} from '../src/web-audit-routes.mjs';
import { renderAuditPage } from '../src/web-ui.mjs';
import { isRecord } from '../src/web-types.mjs';

process.env['SECURI_CONSENT_INTEGRITY_KEY'] ??= 'securi-test-only-consent-integrity-key-not-for-production';

const JOB_ID = '11111111-1111-4111-8111-111111111111';

/** 未定義のはずのない値を表明付きで取り出す。 */
function requireDefined<T>(value: T | undefined, label: string): T {
  if (value === undefined) assert.fail(`${label} must be defined`);
  return value;
}

/** null でないはずの値を表明付きで取り出す。 */
function requireNonNull<T>(value: T | null, label: string): T {
  if (value === null) assert.fail(`${label} must not be null`);
  return value;
}

/** JSON 本文をレコードとして取り出す。 */
function parseJsonRecord(body: string): Record<string, unknown> {
  const value: unknown = JSON.parse(body);
  if (!isRecord(value)) assert.fail('JSON response must be an object');
  return value;
}

/** レコードの項目をレコードとして取り出す。 */
function recordField(record: Record<string, unknown>, key: string): Record<string, unknown> {
  const value: unknown = record[key];
  if (!isRecord(value)) assert.fail(`field ${key} must be an object`);
  return value;
}

/** レコードの項目を配列として取り出す。 */
function listField(record: Record<string, unknown>, key: string): readonly unknown[] {
  const value: unknown = record[key];
  if (!Array.isArray(value)) assert.fail(`expected an array field: ${key}`);
  const entries: readonly unknown[] = value;
  return entries;
}

/**
 * 型に合わない設定で createAuditRoutes を呼ぶための境界。
 * 実行時の起動時検証を固定するテスト専用で、不正な引数は unknown のまま渡す。
 */
function createRoutesWithUnknownOptions(options: unknown): unknown {
  const result: unknown = Reflect.apply(createAuditRoutes, undefined, [options]);
  return result;
}

function sleep(ms: number): Promise<void> {
  return new Promise<void>((resolve) => { setTimeout(resolve, ms); });
}

function tmpDbPath(t: TestContext): string {
  const dir = mkdtempSync(join(tmpdir(), 'securi-db-'));
  t.after(() => { rmSync(dir, { recursive: true, force: true }); });
  return join(dir, 'audit.db');
}

test('audit DB: ledger roundtrip, denials, job upsert/purge, owner hashing', async (t) => {
  const db = await openAuditDatabaseIfAvailable(':memory:');
  assert.ok(db, 'node:sqlite is available in this runtime');
  t.after(() => { db.close(); });
  assert.equal(db.readConsentLedgerText(), null);

  const ledgerText = JSON.stringify([{
    id: 'c1', host: 'example.test', owner: 'o1',
    createdAt: '2026-01-01T00:00:00.000Z', expiresAt: '2026-01-02T00:00:00.000Z',
  }]);
  db.replaceConsentLedgerText(ledgerText);
  assert.equal(db.readConsentLedgerText(), ledgerText);
  assert.throws(() => { db.replaceConsentLedgerText('{"not":"array"}'); }, /envelope or a JSON array/);
  // 封筒形式 (ストアの正規保存形式) は verbatim に往復する。
  const envelopeText = JSON.stringify({ schemaVersion: 2, records: [{ id: 'c2' }], generation: 1 });
  db.replaceConsentLedgerText(envelopeText);
  assert.equal(db.readConsentLedgerText(), envelopeText);

  db.appendConsentDenialText(`${JSON.stringify({ id: 'd1', reason: 'revoked', operator: 'o1' })}\n`);
  db.appendConsentDenialText(JSON.stringify({ id: 'd2', reason: 'expired', operator: 'o2' }));
  assert.equal(db.readConsentDenialTexts().length, 2);

  const now = Date.now();
  db.saveJob({
    id: JOB_ID, owner: 'owner-a', target: 'https://example.test/', mode: 'simple',
    state: 'completed', createdAt: now, expires: now + 60_000,
    reportJson: '{"ok":1}', pdf: new Uint8Array([37, 80, 68, 70]),
  });
  const stored = requireDefined(db.loadJobs()[0], 'stored job');
  assert.equal(stored.state, 'completed');
  assert.equal(stored.ownerHash, hashAuditOwner('owner-a'));
  assert.notEqual(stored.ownerHash, 'owner-a');
  assert.equal(requireDefined(stored.pdf, 'stored pdf').length, 4);

  db.saveJob({
    id: JOB_ID, owner: 'owner-a', target: 'https://example.test/',
    state: 'failed', error: 'boom', createdAt: now, expires: now + 60_000,
  });
  assert.equal(db.loadJobs().length, 1);
  assert.equal(requireDefined(db.loadJobs()[0], 'stored job').state, 'failed');

  assert.equal(db.purgeExpiredJobs(now + 120_000), 1);
  assert.equal(db.loadJobs().length, 0);
  db.checkpoint();
});

test('audit DB: data survives close and reopen on the same file', async (t) => {
  const path = tmpDbPath(t);
  const now = Date.now();
  const first = await openAuditDatabaseIfAvailable(path);
  assert.ok(first);
  first.replaceConsentLedgerText('[{"id":"c9"}]');
  first.saveJob({
    id: JOB_ID, owner: 'owner-b', target: 'https://example.test/',
    state: 'completed', createdAt: now, expires: now + 60_000,
  });
  first.close();

  const second = await openAuditDatabaseIfAvailable(path);
  assert.ok(second);
  t.after(() => { second.close(); });
  assert.equal(second.readConsentLedgerText(), '[{"id":"c9"}]');
  assert.equal(second.loadJobs().length, 1);
  assert.equal(requireDefined(second.loadJobs()[0], 'stored job').ownerHash, hashAuditOwner('owner-b'));
});

test('consent store over the DB ledger survives a restart', async (t) => {
  const path = tmpDbPath(t);
  const makeStore = (db: AuditDatabase): ConsentStore => createConsentStore({
    ledger: createDbConsentLedgerIO(db),
    denialLog: createDbConsentAppendSinkIO(db),
  });
  const first = await openAuditDatabaseIfAvailable(path);
  assert.ok(first);
  const store1 = makeStore(first);
  assert.deepEqual(await store1.listAll(), []);
  await store1.add(createConsentRecord({
    id: 'db-record-1',
    targetHosts: [{ host: 'db.example', includeSubdomains: false }],
    excludedHosts: [],
    consentedAt: '2026-01-01T00:00:00.000Z',
    expiresAt: '2030-01-01T00:00:00.000Z',
    consenterKind: 'site-owner',
    consenterId: 'owner',
    ownershipVerificationMethod: 'dns-txt',
    allowedDiagnosisKinds: ['passive-check'],
  }));
  assert.equal((await store1.listAll()).length, 1);
  first.close();

  const second = await openAuditDatabaseIfAvailable(path);
  assert.ok(second);
  t.after(() => { second.close(); });
  const store2 = makeStore(second);
  const records = await store2.listAll();
  assert.equal(records.length, 1);
  const record = requireDefined(records[0], 'consent record');
  const targetHost = requireDefined(record.targetHosts[0], 'target host');
  assert.equal(targetHost.host, 'db.example');
});

/** テスト用レスポンス。書込みヘッダと本文を保持する。 */
class FakeResponse implements AuditResponseLike {
  status: number | null = null;
  headers: Readonly<Record<string, string>> | null = null;
  body = '';
  writeHead(status: number, headers?: Readonly<Record<string, string>>): void {
    this.status = status;
    this.headers = headers ?? null;
  }
  setHeader(_name: string, _value: string): void {
    // 本テストでは setHeader 経由のヘッダは読まない。
  }
  end(body?: string | Uint8Array): void {
    this.body = body === undefined ? '' : body.toString();
  }
}

function fakeResponse(): FakeResponse {
  return new FakeResponse();
}

/** テスト用リクエストを作る（本文バイト列を async iterator で流す）。 */
function makeRequest(
  url: string,
  method: string,
  headers: Readonly<Record<string, string | undefined>>,
  headersDistinct: Readonly<Record<string, readonly string[] | undefined>>,
  body?: Uint8Array,
): AuditRequestLike {
  return {
    url,
    method,
    headers,
    headersDistinct,
    async *[Symbol.asyncIterator](): AsyncGenerator<Uint8Array> {
      await Promise.resolve();
      if (body !== undefined) yield body;
    },
  };
}

async function postDiagnosis(handler: AuditRouteHandler, owner: string): Promise<string> {
  const form = new URLSearchParams({ url: getOwnTarget(), mode: 'simple' });
  const request = makeRequest(
    '/diagnosis',
    'POST',
    { 'content-type': 'application/x-www-form-urlencoded', origin: 'https://portfolio.example' },
    {
      'content-type': ['application/x-www-form-urlencoded'],
      origin: ['https://portfolio.example'],
    },
    Buffer.from(form.toString()),
  );
  const response = fakeResponse();
  const handled = await handler(request, response, owner);
  assert.equal(handled, true);
  assert.equal(response.status, 303);
  const headers = requireNonNull(response.headers, 'response headers');
  const location = requireDefined(headers['Location'], 'Location header');
  return requireDefined(location.split('/').pop(), 'job id');
}

async function getPage(handler: AuditRouteHandler, path: string, owner: string): Promise<FakeResponse> {
  const response = fakeResponse();
  const handled = await handler(makeRequest(path, 'GET', {}, {}), response, owner);
  assert.equal(handled, true);
  return response;
}

test('routes: completed jobs are restored after restart, strangers get 404', async (t) => {
  const path = tmpDbPath(t);
  const settings: CreateAuditRoutesOptions = {
    origin: 'https://portfolio.example',
    allowedHosts: [getOwnHost()],
    audit: async () => { await Promise.resolve(); return { checks: [] }; },
  };
  const first = await openAuditDatabaseIfAvailable(path);
  assert.ok(first);
  const handler1 = createAuditRoutes({ ...settings, database: first });
  const id = await postDiagnosis(handler1, 'owner-a');
  // 完了が DB に永続化されるまで待つ (ポーリング上限あり)。
  const deadline = Date.now() + 10_000;
  while (Date.now() < deadline) {
    const [job] = first.loadJobs();
    if (job !== undefined && job.state === 'completed') break;
    await sleep(50);
  }
  assert.equal(first.loadJobs()[0]?.state, 'completed');
  first.close();

  const second = await openAuditDatabaseIfAvailable(path);
  assert.ok(second);
  t.after(() => { second.close(); });
  // 再起動時に実行中だったジョブも混ぜて、中断として復旧されることを見る。
  second.saveJob({
    id: '22222222-2222-4222-8222-222222222222', owner: 'owner-a',
    target: getOwnTarget(), state: 'running',
    createdAt: Date.now(), expires: Date.now() + 60_000,
  });
  const handler2 = createAuditRoutes({ ...settings, database: second });

  const mine = await getPage(handler2, `/results/${id}`, 'owner-a');
  assert.equal(mine.status, 200);
  const stranger = await getPage(handler2, `/results/${id}`, 'someone-else');
  assert.equal(stranger.status, 404);
  const interrupted = await getPage(handler2, '/results/22222222-2222-4222-8222-222222222222', 'owner-a');
  assert.equal(interrupted.status, 200);
  assert.match(interrupted.body, /再起動により診断が中断/);
});

test('retention label formatting', () => {
  assert.equal(formatJobRetentionLabel(30 * 60 * 1000), '30分');
  assert.equal(formatJobRetentionLabel(2 * 3600_000), '2時間');
  assert.equal(formatJobRetentionLabel(720 * 3600_000), '30日');
  const landing = renderAuditPage({ retentionLabel: '30日' });
  assert.match(landing, /診断終了後30日間/);
  const fallback = renderAuditPage({});
  assert.match(fallback, /診断終了後30分間/);
});

test('routes: job retention validation and DB-backed expiry', async (t) => {
  const base: CreateAuditRoutesOptions = {
    origin: 'https://portfolio.example',
    allowedHosts: [getOwnHost()],
    audit: async () => { await Promise.resolve(); return { checks: [] }; },
  };
  assert.throws(() => { createAuditRoutes({ ...base, jobRetentionMs: 0 }); }, TypeError);
  assert.throws(() => { createAuditRoutes({ ...base, jobRetentionMs: 30 * 24 * 3600_000 + 1 }); }, TypeError);
  assert.throws(
    () => { createAuditRoutes({ ...base, jobRetentionMs: 2 * 3600_000 }); },
    /requires the audit database/,
  );

  const path = tmpDbPath(t);
  const db = await openAuditDatabaseIfAvailable(path);
  assert.ok(db);
  t.after(() => { db.close(); });
  const handler = createAuditRoutes({ ...base, database: db, jobRetentionMs: 2 * 3600_000 });
  await postDiagnosis(handler, 'owner-a');
  const job = requireDefined(db.loadJobs()[0], 'stored job');
  assert.equal(job.expires - job.createdAt, 2 * 3600_000);
});

test('routes: invalid database configuration is rejected', () => {
  assert.throws(() => {
    createRoutesWithUnknownOptions({
      origin: 'https://portfolio.example',
      allowedHosts: [getOwnHost()],
      database: {},
    });
  }, TypeError);
});

async function jsonCall(
  handler: AuditRouteHandler,
  owner: string,
  method: string,
  path: string,
  body: unknown,
): Promise<FakeResponse> {
  const response = fakeResponse();
  const bodyBytes: Uint8Array | undefined = body === undefined
    ? undefined
    : Buffer.from(JSON.stringify(body));
  const request = makeRequest(
    path,
    method,
    { 'content-type': 'application/json', origin: 'https://portfolio.example' },
    { 'content-type': ['application/json'], origin: ['https://portfolio.example'] },
    bodyBytes,
  );
  const handled = await handler(request, response, owner);
  assert.equal(handled, true);
  return response;
}

test('crm endpoints: admin-only CRUD, suppression, scoring, CSV', async (t) => {
  const path = tmpDbPath(t);
  const db = await openAuditDatabaseIfAvailable(path);
  assert.ok(db);
  t.after(() => { db.close(); });
  const handler = createAuditRoutes({
    origin: 'https://portfolio.example',
    allowedHosts: [getOwnHost()],
    audit: async () => { await Promise.resolve(); return { checks: [] }; },
    database: db,
    roleByOwner: { 'the-admin': 'admin' },
  });

  const denied = await jsonCall(handler, 'regular-user', 'GET', '/admin/crm/companies', undefined);
  assert.equal(denied.status, 404);

  const created = await jsonCall(handler, 'the-admin', 'POST', '/admin/crm/companies', {
    domain: 'https://www.acme.example/about', name: 'Acme KK', corporateNumber: '1234567890123',
  });
  assert.equal(created.status, 201);
  const company = recordField(parseJsonRecord(created.body), 'company');
  assert.equal(company['domain'], 'acme.example');
  assert.equal(company['registrableDomain'], 'acme.example');
  const companyId: unknown = company['id'];

  // 再登録しても行は増えない (domain で名寄せ)。
  await jsonCall(handler, 'the-admin', 'POST', '/admin/crm/companies', { domain: 'acme.example', name: 'Acme KK 2' });
  assert.equal(db.listCompanies().length, 1);

  // 拒否リスト登録後は連絡不可になる。
  await jsonCall(handler, 'the-admin', 'POST', '/admin/crm/suppressions', {
    keyValue: 'blocked@example.invalid', kind: 'email', reason: 'no thanks',
  });
  const check = await jsonCall(handler, 'the-admin', 'GET', '/admin/crm/suppressions/check?key=blocked@example.invalid', undefined);
  assert.equal(parseJsonRecord(check.body)['suppressed'], true);

  const contact = await jsonCall(handler, 'the-admin', 'POST', `/admin/crm/companies/${String(companyId)}/contacts`, {
    label: 'public window', channel: 'email', value: 'blocked@example.invalid', basis: 'public',
  });
  assert.equal(contact.status, 201);
  assert.equal(recordField(parseJsonRecord(contact.body), 'contact')['contactable'], false, 'suppressed contacts are never contactable');

  const partial = await jsonCall(handler, 'the-admin', 'POST', `/admin/crm/companies/${String(companyId)}/scores`, {
    improvementNeed: 20, eol: 15,
  });
  assert.equal(recordField(parseJsonRecord(partial.body), 'computed')['total'], null, 'partial knowledge is not scored');
  const full = await jsonCall(handler, 'the-admin', 'POST', `/admin/crm/companies/${String(companyId)}/scores`, {
    improvementNeed: 20, eol: 15, refreshNeed: 15, scaleFit: 15, specialtyFit: 15, explicitInterest: 20,
  });
  assert.equal(recordField(parseJsonRecord(full.body), 'computed')['total'], 100);

  const listed = await jsonCall(handler, 'the-admin', 'GET', '/admin/crm/companies?minScore=80', undefined);
  assert.equal(listField(parseJsonRecord(listed.body), 'companies').length, 1);
  const filtered = await jsonCall(handler, 'the-admin', 'GET', '/admin/crm/companies?minScore=101', undefined);
  assert.equal(listField(parseJsonRecord(filtered.body), 'companies').length, 0);

  const csvResponse = fakeResponse();
  await handler(
    makeRequest('/admin/crm/companies.csv', 'GET', {}, {}),
    csvResponse, 'the-admin');
  assert.equal(csvResponse.status, 200);
  assert.match(csvResponse.body, /acme\.example,Acme KK 2,1234567890123/);

  const proposal = await jsonCall(handler, 'the-admin', 'POST', '/admin/crm/proposals', {
    companyId: companyId, category: 'cms-refresh',
  });
  assert.equal(proposal.status, 201);
  const proposalId: unknown = recordField(parseJsonRecord(proposal.body), 'proposal')['id'];
  const review = await jsonCall(handler, 'the-admin', 'POST', `/admin/crm/proposals/${String(proposalId)}/review`, {
    status: 'approved', reviewer: 'sales-lead',
  });
  assert.equal(parseJsonRecord(review.body)['updated'], true);

  const deal = await jsonCall(handler, 'the-admin', 'POST', '/admin/crm/deals', {
    companyId: companyId, stage: 'proposal',
  });
  assert.equal(deal.status, 201);
  const activity = await jsonCall(handler, 'the-admin', 'POST', `/admin/crm/companies/${String(companyId)}/activities`, {
    note: 'called', channel: 'phone', outcome: 'interested',
  });
  assert.equal(activity.status, 201);
});

test('visitor events: recorded only when explicitly enabled', async (t) => {
  const path = tmpDbPath(t);
  const db = await openAuditDatabaseIfAvailable(path);
  assert.ok(db);
  t.after(() => { db.close(); });
  const base: CreateAuditRoutesOptions = {
    origin: 'https://portfolio.example',
    allowedHosts: [getOwnHost()],
    audit: async () => { await Promise.resolve(); return { checks: [] }; },
    database: db,
  };
  const disabled = createAuditRoutes(base);
  await postDiagnosis(disabled, 'owner-a');
  const deadline = Date.now() + 10_000;
  while (Date.now() < deadline && db.loadJobs()[0]?.state !== 'completed') {
    await sleep(50);
  }
  assert.equal(db.loadJobs()[0]?.state, 'completed');
  assert.equal(db.loadUsageEventsSince(0).length, 0, 'disabled by default');

  const enabled = createAuditRoutes({ ...base, visitorEventsEnabled: true });
  await postDiagnosis(enabled, 'owner-b');
  const deadline2 = Date.now() + 10_000;
  while (Date.now() < deadline2) {
    const events = db.loadUsageEventsSince(0);
    if (events.some((e) => e.event === 'diagnosis-completed')) break;
    await sleep(50);
  }
  const kinds = db.loadUsageEventsSince(0).map((e) => e.event);
  assert.ok(kinds.includes('diagnosis-started'));
  assert.ok(kinds.includes('diagnosis-completed'));
  assert.ok(db.loadUsageEventsSince(0).every((e) => e.sessionHash !== 'owner-b'));
});

test('before/after: second diagnosis shows changes from the prior run', async (t) => {
  const path = tmpDbPath(t);
  const db = await openAuditDatabaseIfAvailable(path);
  assert.ok(db);
  t.after(() => { db.close(); });
  let currentReport: unknown = {
    summary: { methodVersion: 'test-v1' },
    checks: [{ id: 'a', status: 'missing', severity: 'high' }],
  };
  const handler = createAuditRoutes({
    origin: 'https://portfolio.example',
    allowedHosts: [getOwnHost()],
    audit: async (): Promise<unknown> => { await Promise.resolve(); return currentReport; },
    database: db,
  });
  const waitCompleted = async (count: number): Promise<void> => {
    const deadline = Date.now() + 15_000;
    while (Date.now() < deadline) {
      if (db.loadJobs().filter((j) => j.state === 'completed').length >= count) return;
      await sleep(50);
    }
    throw new Error('diagnosis did not complete');
  };
  const firstId = await postDiagnosis(handler, 'owner-a');
  await waitCompleted(1);
  currentReport = {
    summary: { methodVersion: 'test-v1' },
    checks: [
      { id: 'a', status: 'observed' },
      { id: 'b', status: 'missing', severity: 'low' },
    ],
  };
  // a: 状態変化 (missing→observed)、b: 新たな問題として検出される。
  const secondId = await postDiagnosis(handler, 'owner-a');
  assert.notEqual(secondId, firstId);
  await waitCompleted(2);
  const page = await getPage(handler, `/results/${secondId}`, 'owner-a');
  assert.equal(page.status, 200);
  assert.match(page.body, /前回診断からの変化/);
  assert.match(page.body, /状態が変化/);
  assert.match(page.body, /新たな問題/);
  const strangerPage = await getPage(handler, `/results/${secondId}`, 'someone-else');
  assert.equal(strangerPage.status, 404);
});
