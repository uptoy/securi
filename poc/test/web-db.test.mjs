// SQLite 永続化 (web-db / web-consent-db / routes 復旧) のテスト。
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { getOwnHost, getOwnTarget } from '../src/own-host.mjs';
import { createConsentRecord } from '../src/web-consent.mjs';
import { createConsentStore } from '../src/web-consent-store.mjs';
import { hashAuditOwner, openAuditDatabaseIfAvailable } from '../src/web-db.mjs';
import { createDbConsentAppendSinkIO, createDbConsentLedgerIO } from '../src/web-consent-db.mjs';
import { createAuditRoutes, formatJobRetentionLabel } from '../src/web-audit-routes.mjs';
import { renderAuditPage } from '../src/web-ui.mjs';

process.env.SECURI_CONSENT_INTEGRITY_KEY ??= 'securi-test-only-consent-integrity-key-not-for-production';

const JOB_ID = '11111111-1111-4111-8111-111111111111';

function tmpDbPath(t) {
  const dir = mkdtempSync(join(tmpdir(), 'securi-db-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  return join(dir, 'audit.db');
}

test('audit DB: ledger roundtrip, denials, job upsert/purge, owner hashing', async (t) => {
  const db = await openAuditDatabaseIfAvailable(':memory:');
  assert.ok(db, 'node:sqlite is available in this runtime');
  t.after(() => db.close());
  assert.equal(db.readConsentLedgerText(), null);

  const ledgerText = JSON.stringify([{
    id: 'c1', host: 'example.test', owner: 'o1',
    createdAt: '2026-01-01T00:00:00.000Z', expiresAt: '2026-01-02T00:00:00.000Z',
  }]);
  db.replaceConsentLedgerText(ledgerText);
  assert.equal(db.readConsentLedgerText(), ledgerText);
  assert.throws(() => db.replaceConsentLedgerText('{"not":"array"}'), /envelope or a JSON array/);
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
  const [stored] = db.loadJobs();
  assert.equal(stored.state, 'completed');
  assert.equal(stored.ownerHash, hashAuditOwner('owner-a'));
  assert.notEqual(stored.ownerHash, 'owner-a');
  assert.equal(stored.pdf.length, 4);

  db.saveJob({
    id: JOB_ID, owner: 'owner-a', target: 'https://example.test/',
    state: 'failed', error: 'boom', createdAt: now, expires: now + 60_000,
  });
  assert.equal(db.loadJobs().length, 1);
  assert.equal(db.loadJobs()[0].state, 'failed');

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
  t.after(() => second.close());
  assert.equal(second.readConsentLedgerText(), '[{"id":"c9"}]');
  assert.equal(second.loadJobs().length, 1);
  assert.equal(second.loadJobs()[0].ownerHash, hashAuditOwner('owner-b'));
});

test('consent store over the DB ledger survives a restart', async (t) => {
  const path = tmpDbPath(t);
  const makeStore = (db) => createConsentStore({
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
  t.after(() => second.close());
  const store2 = makeStore(second);
  const records = await store2.listAll();
  assert.equal(records.length, 1);
  assert.equal(records[0].targetHosts[0].host, 'db.example');
});

function fakeResponse() {
  return {
    status: null,
    headers: null,
    body: '',
    writeHead(status, headers) { this.status = status; this.headers = headers ?? null; },
    setHeader() {},
    end(body) { this.body = body === undefined ? '' : body.toString(); },
  };
}

async function postDiagnosis(handler, owner) {
  const form = new URLSearchParams({ url: getOwnTarget(), mode: 'simple' });
  const request = {
    url: '/diagnosis',
    method: 'POST',
    headers: { 'content-type': 'application/x-www-form-urlencoded', origin: 'https://portfolio.example' },
    headersDistinct: {
      'content-type': ['application/x-www-form-urlencoded'],
      origin: ['https://portfolio.example'],
    },
    async *[Symbol.asyncIterator]() { yield Buffer.from(form.toString()); },
  };
  const response = fakeResponse();
  const handled = await handler(request, response, owner);
  assert.equal(handled, true);
  assert.equal(response.status, 303);
  return response.headers.Location.split('/').pop();
}

async function getPage(handler, path, owner) {
  const response = fakeResponse();
  const handled = await handler(
    { url: path, method: 'GET', headers: {}, headersDistinct: {} }, response, owner);
  assert.equal(handled, true);
  return response;
}

test('routes: completed jobs are restored after restart, strangers get 404', async (t) => {
  const path = tmpDbPath(t);
  const settings = {
    origin: 'https://portfolio.example',
    allowedHosts: [getOwnHost()],
    audit: async () => ({ checks: [] }),
  };
  const first = await openAuditDatabaseIfAvailable(path);
  assert.ok(first);
  const handler1 = createAuditRoutes({ ...settings, database: first });
  const id = await postDiagnosis(handler1, 'owner-a');
  // 完了が DB に永続化されるまで待つ (ポーリング上限あり)。
  const deadline = Date.now() + 10_000;
  while (Date.now() < deadline) {
    const [job] = first.loadJobs();
    if (job && job.state === 'completed') break;
    await new Promise((resolve) => { setTimeout(resolve, 50); });
  }
  assert.equal(first.loadJobs()[0]?.state, 'completed');
  first.close();

  const second = await openAuditDatabaseIfAvailable(path);
  assert.ok(second);
  t.after(() => second.close());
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
  const base = {
    origin: 'https://portfolio.example',
    allowedHosts: [getOwnHost()],
    audit: async () => ({ checks: [] }),
  };
  assert.throws(() => createAuditRoutes({ ...base, jobRetentionMs: 0 }), TypeError);
  assert.throws(() => createAuditRoutes({ ...base, jobRetentionMs: 30 * 24 * 3600_000 + 1 }), TypeError);
  assert.throws(
    () => createAuditRoutes({ ...base, jobRetentionMs: 2 * 3600_000 }),
    /requires the audit database/,
  );

  const path = tmpDbPath(t);
  const db = await openAuditDatabaseIfAvailable(path);
  assert.ok(db);
  t.after(() => db.close());
  const handler = createAuditRoutes({ ...base, database: db, jobRetentionMs: 2 * 3600_000 });
  await postDiagnosis(handler, 'owner-a');
  const [job] = db.loadJobs();
  assert.equal(job.expires - job.createdAt, 2 * 3600_000);
});

test('routes: invalid database configuration is rejected', () => {
  assert.throws(() => createAuditRoutes({
    origin: 'https://portfolio.example',
    allowedHosts: [getOwnHost()],
    database: {},
  }), TypeError);
});

async function jsonCall(handler, owner, method, path, body) {
  const response = fakeResponse();
  const request = {
    url: path,
    method,
    headers: { 'content-type': 'application/json' },
    headersDistinct: { 'content-type': ['application/json'] },
    async *[Symbol.asyncIterator]() {
      yield Buffer.from(JSON.stringify(body));
    },
  };
  const handled = await handler(request, response, owner);
  assert.equal(handled, true);
  return response;
}

test('crm endpoints: admin-only CRUD, suppression, scoring, CSV', async (t) => {
  const path = tmpDbPath(t);
  const db = await openAuditDatabaseIfAvailable(path);
  assert.ok(db);
  t.after(() => db.close());
  const handler = createAuditRoutes({
    origin: 'https://portfolio.example',
    allowedHosts: [getOwnHost()],
    audit: async () => ({ checks: [] }),
    database: db,
    roleByOwner: { 'the-admin': 'admin' },
  });

  const denied = await jsonCall(handler, 'regular-user', 'GET', '/admin/crm/companies', undefined);
  assert.equal(denied.status, 404);

  const created = await jsonCall(handler, 'the-admin', 'POST', '/admin/crm/companies', {
    domain: 'https://www.acme.example/about', name: 'Acme KK', corporateNumber: '1234567890123',
  });
  assert.equal(created.status, 201);
  const company = JSON.parse(created.body).company;
  assert.equal(company.domain, 'acme.example');
  assert.equal(company.registrableDomain, 'acme.example');

  // 再登録しても行は増えない (domain で名寄せ)。
  await jsonCall(handler, 'the-admin', 'POST', '/admin/crm/companies', { domain: 'acme.example', name: 'Acme KK 2' });
  assert.equal(db.listCompanies().length, 1);

  // 拒否リスト登録後は連絡不可になる。
  await jsonCall(handler, 'the-admin', 'POST', '/admin/crm/suppressions', {
    keyValue: 'blocked@example.invalid', kind: 'email', reason: 'no thanks',
  });
  const check = await jsonCall(handler, 'the-admin', 'GET', '/admin/crm/suppressions/check?key=blocked@example.invalid', undefined);
  assert.equal(JSON.parse(check.body).suppressed, true);

  const contact = await jsonCall(handler, 'the-admin', 'POST', `/admin/crm/companies/${company.id}/contacts`, {
    label: 'public window', channel: 'email', value: 'blocked@example.invalid', basis: 'public',
  });
  assert.equal(contact.status, 201);
  assert.equal(JSON.parse(contact.body).contact.contactable, false, 'suppressed contacts are never contactable');

  const partial = await jsonCall(handler, 'the-admin', 'POST', `/admin/crm/companies/${company.id}/scores`, {
    improvementNeed: 20, eol: 15,
  });
  assert.equal(JSON.parse(partial.body).computed.total, null, 'partial knowledge is not scored');
  const full = await jsonCall(handler, 'the-admin', 'POST', `/admin/crm/companies/${company.id}/scores`, {
    improvementNeed: 20, eol: 15, refreshNeed: 15, scaleFit: 15, specialtyFit: 15, explicitInterest: 20,
  });
  assert.equal(JSON.parse(full.body).computed.total, 100);

  const listed = await jsonCall(handler, 'the-admin', 'GET', '/admin/crm/companies?minScore=80', undefined);
  assert.equal(JSON.parse(listed.body).companies.length, 1);
  const filtered = await jsonCall(handler, 'the-admin', 'GET', '/admin/crm/companies?minScore=101', undefined);
  assert.equal(JSON.parse(filtered.body).companies.length, 0);

  const csvResponse = fakeResponse();
  await handler(
    { url: '/admin/crm/companies.csv', method: 'GET', headers: {}, headersDistinct: {} },
    csvResponse, 'the-admin');
  assert.equal(csvResponse.status, 200);
  assert.match(csvResponse.body, /acme\.example,Acme KK 2,1234567890123/);

  const proposal = await jsonCall(handler, 'the-admin', 'POST', '/admin/crm/proposals', {
    companyId: company.id, category: 'cms-refresh',
  });
  assert.equal(proposal.status, 201);
  const proposalId = JSON.parse(proposal.body).proposal.id;
  const review = await jsonCall(handler, 'the-admin', 'POST', `/admin/crm/proposals/${proposalId}/review`, {
    status: 'approved', reviewer: 'sales-lead',
  });
  assert.equal(JSON.parse(review.body).updated, true);

  const deal = await jsonCall(handler, 'the-admin', 'POST', '/admin/crm/deals', {
    companyId: company.id, stage: 'proposal',
  });
  assert.equal(deal.status, 201);
  const activity = await jsonCall(handler, 'the-admin', 'POST', `/admin/crm/companies/${company.id}/activities`, {
    note: 'called', channel: 'phone', outcome: 'interested',
  });
  assert.equal(activity.status, 201);
});

test('visitor events: recorded only when explicitly enabled', async (t) => {
  const path = tmpDbPath(t);
  const db = await openAuditDatabaseIfAvailable(path);
  assert.ok(db);
  t.after(() => db.close());
  const base = {
    origin: 'https://portfolio.example',
    allowedHosts: [getOwnHost()],
    audit: async () => ({ checks: [] }),
    database: db,
  };
  const disabled = createAuditRoutes(base);
  await postDiagnosis(disabled, 'owner-a');
  const deadline = Date.now() + 10_000;
  while (Date.now() < deadline && db.loadJobs()[0]?.state !== 'completed') {
    await new Promise((resolve) => { setTimeout(resolve, 50); });
  }
  assert.equal(db.loadJobs()[0]?.state, 'completed');
  assert.equal(db.loadUsageEventsSince(0).length, 0, 'disabled by default');

  const enabled = createAuditRoutes({ ...base, visitorEventsEnabled: true });
  await postDiagnosis(enabled, 'owner-b');
  const deadline2 = Date.now() + 10_000;
  while (Date.now() < deadline2) {
    const events = db.loadUsageEventsSince(0);
    if (events.some((e) => e.event === 'diagnosis-completed')) break;
    await new Promise((resolve) => { setTimeout(resolve, 50); });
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
  t.after(() => db.close());
  let currentReport = {
    summary: { methodVersion: 'test-v1' },
    checks: [{ id: 'a', status: 'missing', severity: 'high' }],
  };
  const handler = createAuditRoutes({
    origin: 'https://portfolio.example',
    allowedHosts: [getOwnHost()],
    audit: async () => currentReport,
    database: db,
  });
  const waitCompleted = async (count) => {
    const deadline = Date.now() + 15_000;
    while (Date.now() < deadline) {
      if (db.loadJobs().filter((j) => j.state === 'completed').length >= count) return;
      await new Promise((resolve) => { setTimeout(resolve, 50); });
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
