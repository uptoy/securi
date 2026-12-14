import { getOwnHost, getOwnTarget } from '../src/own-host.mjs';
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { ACTOR_ROLES, createAuditRoutes, resolveActorRole } from '../src/web-audit-routes.mjs';
import { createConsentStore } from '../src/web-consent-store.mjs';
import { createConsentRecord, revokeConsent } from '../src/web-consent.mjs';
import { ConsentWatchError, createRecordConsentCheck } from '../src/web-consent-watch.mjs';

const baseSettings = { origin: 'https://portfolio.example', allowedHosts: [getOwnHost()] };
const fetchOk = async () => ({});

test('Web-Check options pass through createAuditRoutes into createWebAudit validation', () => {
  // fetchJson + baseUrl forwarded: a non-loopback base fails at startup.
  assert.throws(() => createAuditRoutes({
    ...baseSettings, inspectWebCheck: true, webCheckFetchJson: fetchOk, webCheckBaseUrl: 'https://example.com',
  }), TypeError);
  // timeoutMs and deadlineMs forwarded: invalid values fail at startup.
  assert.throws(() => createAuditRoutes({
    ...baseSettings, inspectWebCheck: true, webCheckFetchJson: fetchOk, webCheckTimeoutMs: 0,
  }), TypeError);
  assert.throws(() => createAuditRoutes({
    ...baseSettings, inspectWebCheck: true, webCheckFetchJson: fetchOk, webCheckDeadlineMs: 0,
  }), TypeError);
  // A prebuilt bridge is forwarded and shape-checked at startup.
  assert.throws(() => createAuditRoutes({ ...baseSettings, inspectWebCheck: true, webCheck: {} }), TypeError);
  // Valid configurations construct the routes without touching the network.
  assert.doesNotThrow(() => createAuditRoutes(baseSettings));
  assert.doesNotThrow(() => createAuditRoutes({ ...baseSettings, inspectWebCheck: true, webCheckFetchJson: fetchOk }));
  assert.doesNotThrow(() => createAuditRoutes({
    ...baseSettings, inspectWebCheck: true, webCheck: { fetchChecks: async () => [] },
  }));
});

// Crawl budget cap pass-through (PORTFOLIO_AUDIT_CRAWL_MAX_PAGES ->
// routes crawlMaxPages -> createWebAudit): invalid values fail at
// startup through createWebAudit validation, like the Web-Check options
// above; 0 (kill switch) and clamp-sized values construct fine.
test('crawlMaxPages passes through createAuditRoutes into createWebAudit validation', () => {
  for (const value of [-1, 1.5, Number.NaN, '3', null]) {
    assert.throws(() => createAuditRoutes({
      ...baseSettings, inspectCrawl: true, crawlMaxPages: value,
    }), TypeError, String(value));
  }
  assert.doesNotThrow(() => createAuditRoutes({ ...baseSettings, inspectCrawl: true, crawlMaxPages: 0 }));
  assert.doesNotThrow(() => createAuditRoutes({ ...baseSettings, inspectCrawl: true, crawlMaxPages: 3 }));
  // Above the crawl cap is accepted here and clamps in the budget fn.
  assert.doesNotThrow(() => createAuditRoutes({ ...baseSettings, inspectCrawl: true, crawlMaxPages: 999 }));
  assert.doesNotThrow(() => createAuditRoutes(baseSettings));
});

// Injected audit bypass parity: the factory flag is ignored once a
// caller supplies its own audit (same as every forwarded flag).
test('an injected audit bypasses forwarded crawlMaxPages, like every other flag', () => {
  assert.doesNotThrow(() => createAuditRoutes({
    ...baseSettings,
    audit: async () => ({ checks: [] }),
    inspectCrawl: true, crawlMaxPages: -1,
  }));
});

test('an injected audit bypasses forwarded Web-Check options, like every other flag', () => {
  assert.doesNotThrow(() => createAuditRoutes({
    ...baseSettings,
    audit: async () => ({ checks: [] }),
    inspectWebCheck: true, webCheckFetchJson: fetchOk, webCheckBaseUrl: 'https://example.com',
  }));
});

test('routes without Web-Check options still serve the dashboard', async () => {
  const handler = createAuditRoutes(baseSettings);
  const response = {
    status: null,
    body: null,
    writeHead(status) { this.status = status; },
    end(body) { this.body = body; },
  };
  const handled = await handler(
    { url: '/', method: 'GET', headers: {}, headersDistinct: {} }, response, 'owner');
  assert.equal(handled, true);
  assert.equal(response.status, 200);
  assert.match(response.body, /<form/);
});

test('form input cannot set a Web-Check bridge address or enable the bridge', async () => {
  const handler = createAuditRoutes(baseSettings);
  const form = new URLSearchParams({
    url: getOwnTarget(), mode: 'detailed',
    inspectWebCheck: '1', webCheckBaseUrl: 'https://evil.example', webCheckFetchJson: 'x',
  });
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
  const response = {
    status: null,
    headers: null,
    writeHead(status, headers) { this.status = status; this.headers = headers; },
    setHeader() {},
    end() {},
  };
  const handled = await handler(request, response, 'owner');
  assert.equal(handled, true);
  assert.equal(response.status, 303);
  assert.match(response.headers.Location, /^\/results\/[0-9a-f-]{36}$/);
});

// ---- Consent supply (store configured; unset store keeps legacy admission) ----

function consentRig(settings = {}, audit) {
  let text = null;
  const denials = [];
  const store = createConsentStore({
    ledger: {
      async read() { return text; },
      async write(value) { text = value; },
    },
    denialLog: {
      async appendLine(line) { denials.push(JSON.parse(line)); },
    },
  });
  const handler = createAuditRoutes({ ...baseSettings, consentStore: store, ...settings, ...(audit ? { audit } : {}) });
  return { handler, store, denials };
}

function mockResponse() {
  return {
    status: null, headers: null, body: null,
    writeHead(status, headers) { this.status = status; this.headers = headers; },
    setHeader() {},
    end(body) { this.body = body ?? ''; },
  };
}

async function postDiagnosis(handler, fields, owner = 'owner') {
  const form = new URLSearchParams(fields);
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
  const response = mockResponse();
  await handler(request, response, owner);
  return response;
}

async function postRun(handler, id, owner = 'owner') {
  const request = {
    url: '/results/' + id + '/run',
    method: 'POST',
    headers: { origin: 'https://portfolio.example' },
    headersDistinct: { origin: ['https://portfolio.example'] },
    async *[Symbol.asyncIterator]() {},
  };
  const response = mockResponse();
  await handler(request, response, owner);
  return response;
}

async function getJob(handler, id, owner = 'owner') {
  const response = mockResponse();
  await handler({ url: '/results/' + id, method: 'GET', headers: {}, headersDistinct: {} }, response, owner);
  return response;
}

const okReport = (target) => ({
  target, observedAt: '2026-12-12T00:00:00Z', httpStatus: 200,
  checks: [{ id: 'hsts', title: 'HSTS', status: 'missing', evidence: 'なし', recommendation: '設定する' }],
});

test('invalid consent store or TTL configuration fails at startup', () => {
  assert.throws(() => createAuditRoutes({ ...baseSettings, consentStore: {} }), TypeError);
  assert.throws(() => createAuditRoutes({ ...baseSettings, consentTtlMs: 0 }), TypeError);
  assert.doesNotThrow(() => consentRig());
});

// ---- Actor roles (AK167 §4/§5): server-config resolution, no gate widening ----

test('actor roles resolve from server config; unmapped owners are plain users', () => {
  assert.deepEqual([...ACTOR_ROLES], ['user', 'operator', 'admin']);
  const config = { plain: 'user', diag: 'operator', boss: 'admin' };
  assert.equal(resolveActorRole('plain', config), 'user');
  assert.equal(resolveActorRole('diag', config), 'operator');
  assert.equal(resolveActorRole('boss', config), 'admin');
  assert.equal(resolveActorRole('missing', config), 'user');
  assert.equal(resolveActorRole('missing'), 'user');
  assert.equal(resolveActorRole('missing', {}), 'user');
  // Prototype names are unmapped, not inherited roles.
  assert.equal(resolveActorRole('toString', config), 'user');
  assert.equal(resolveActorRole('constructor', config), 'user');
  assert.equal(resolveActorRole(undefined, config), 'user');
});

test('invalid actor role configuration fails at route construction', () => {
  assert.throws(() => createAuditRoutes({ ...baseSettings, roleByOwner: { owner: 'superuser' } }), TypeError);
  assert.throws(() => createAuditRoutes({ ...baseSettings, roleByOwner: { owner: 42 } }), TypeError);
  assert.throws(() => createAuditRoutes({ ...baseSettings, roleByOwner: { owner: 'admin', other: '' } }), TypeError);
  assert.throws(() => createAuditRoutes({ ...baseSettings, roleByOwner: null }), TypeError);
  assert.throws(() => createAuditRoutes({ ...baseSettings, roleByOwner: ['admin'] }), TypeError);
  assert.throws(() => resolveActorRole('owner', { owner: 'superuser' }), TypeError);
  assert.doesNotThrow(() => createAuditRoutes({ ...baseSettings }));
  assert.doesNotThrow(() => createAuditRoutes({ ...baseSettings, roleByOwner: {} }));
  assert.doesNotThrow(() => createAuditRoutes({ ...baseSettings, roleByOwner: { owner: 'admin' } }));
});

test('dashboard checkbox carries name="consent" value="1" so browsers submit it', async () => {
  const handler = createAuditRoutes(baseSettings);
  const response = mockResponse();
  await handler({ url: '/', method: 'GET', headers: {}, headersDistinct: {} }, response, 'owner');
  assert.equal(response.status, 200);
  assert.match(response.body, /<input type="checkbox" name="consent" value="1" required/);
});

test('no attestation and no coverage is rejected without creating a job or record', async () => {
  const { handler, store } = consentRig();
  const missing = await postDiagnosis(handler, { url: getOwnTarget() });
  assert.equal(missing.status, 400);
  assert.match(missing.body, /点検の許可を得ていることを確認してください/);
  const wrongValue = await postDiagnosis(handler, [['url', getOwnTarget()], ['consent', 'yes']]);
  assert.equal(wrongValue.status, 400);
  const duplicated = await postDiagnosis(handler, [
    ['url', getOwnTarget()], ['consent', '1'], ['consent', '1'],
  ]);
  assert.equal(duplicated.status, 400);
  assert.deepEqual(await store.listAll(), []);
});

test('consent=1 constructs a manual-review record; later admissions reuse coverage per owner', async () => {
  const { handler, store } = consentRig();
  const created = await postDiagnosis(handler, { url: getOwnTarget(), mode: 'simple', consent: '1' });
  assert.equal(created.status, 303);
  const records = await store.listAll();
  assert.equal(records.length, 1);
  const [record] = records;
  assert.equal(record.consenterKind, 'authorized-agent');
  assert.equal(record.ownershipVerificationMethod, 'manual-review');
  assert.equal(record.consenterId, 'owner');
  assert.deepEqual(record.targetHosts, [{ host: getOwnHost(), includeSubdomains: false }]);
  assert.deepEqual(record.allowedDiagnosisKinds, ['passive-check']);
  assert.equal(Date.parse(record.expiresAt) - Date.parse(record.consentedAt), 24 * 3600_000);
  // Same owner + host needs no checkbox (challenge/retry forms post none).
  const second = await postDiagnosis(handler, { url: getOwnTarget(), mode: 'simple' });
  assert.equal(second.status, 303);
  assert.equal((await store.listAll()).length, 1);
  // Coverage is owner-scoped: another owner still needs an attestation.
  const other = await postDiagnosis(handler, { url: getOwnTarget() }, 'other');
  assert.equal(other.status, 400);
  assert.equal((await store.listAll()).length, 1);
});

test('custom consent TTL bounds the constructed record lifetime', async () => {
  const { handler, store } = consentRig({ consentTtlMs: 3600_000 });
  assert.equal((await postDiagnosis(handler, { url: getOwnTarget(), mode: 'simple', consent: '1' })).status, 303);
  const [record] = await store.listAll();
  assert.equal(Date.parse(record.expiresAt) - Date.parse(record.consentedAt), 3600_000);
});

test('/run passes a per-call getter bound to the job consent record', async () => {
  let captured;
  const { handler, store } = consentRig({}, async (target, options) => {
    captured = options;
    return okReport(target);
  });
  await postDiagnosis(handler, { url: getOwnTarget(), mode: 'simple', consent: '1' });
  const id = (await postDiagnosis(handler, { url: getOwnTarget(), mode: 'simple' })).headers.Location.split('/').pop();
  assert.equal((await postRun(handler, id)).status, 303);
  assert.equal(typeof captured.consentRecord, 'function');
  const [record] = await store.listAll();
  assert.equal((await captured.consentRecord()).id, record.id);
});

test('revoke between admission and run fails the job with the consent message and a denial row', async () => {
  const audit = async (target, options) => {
    const record = await options.consentRecord();
    if (!record || record.status !== 'active') {
      throw new ConsentWatchError('consent lost', { code: 'CONSENT_LOST', reason: 'revoked' });
    }
    return okReport(target);
  };
  const { handler, store, denials } = consentRig({}, audit);
  const created = await postDiagnosis(handler, { url: getOwnTarget(), mode: 'simple', consent: '1' });
  const id = created.headers.Location.split('/').pop();
  const [record] = await store.listAll();
  await store.revoke(record.id, { revokedAt: new Date().toISOString() });
  assert.equal((await postRun(handler, id)).status, 303);
  const job = await getJob(handler, id);
  assert.match(job.body, /同意の確認が取れなくなったため中止しました/);
  assert.equal(denials.length, 1);
  assert.equal(denials[0].reason, 'revoked');
  assert.equal(denials[0].operator, 'owner');
  assert.equal(denials[0].targetHost, getOwnHost());
});

test('stale consent failure uses the consent message without a denial row', async () => {
  const audit = async () => {
    throw new ConsentWatchError('stale', { code: 'CONSENT_STALE', reason: 'stale' });
  };
  const { handler, denials } = consentRig({}, audit);
  const created = await postDiagnosis(handler, { url: getOwnTarget(), mode: 'simple', consent: '1' });
  const id = created.headers.Location.split('/').pop();
  assert.equal((await postRun(handler, id)).status, 303);
  const job = await getJob(handler, id);
  assert.match(job.body, /同意の確認が取れなくなったため中止しました/);
  assert.deepEqual(denials, []);
});

// ---- Diagnosis-kind gate (W4-67): checkbox attestation is passive-only ----

function seedCoverage(store, overrides = {}) {
  return store.add(createConsentRecord({
    id: 'coverage-seed-1',
    targetHosts: [{ host: getOwnHost(), includeSubdomains: false }],
    consentedAt: '2020-01-01T00:00:00.000Z',
    expiresAt: '2030-01-01T00:00:00.000Z',
    consenterKind: 'site-owner',
    consenterId: 'owner',
    ownershipVerificationMethod: 'dns-txt',
    allowedDiagnosisKinds: ['passive-check'],
    ...overrides,
  }));
}

test('checkbox + simple is admitted and records a passive-only attestation', async () => {
  const { handler, store } = consentRig();
  const created = await postDiagnosis(handler, { url: getOwnTarget(), mode: 'simple', consent: '1' });
  assert.equal(created.status, 303);
  assert.match(created.headers.Location, /^\/results\/[0-9a-f-]{36}$/);
  const records = await store.listAll();
  assert.equal(records.length, 1);
  assert.deepEqual(records[0].allowedDiagnosisKinds, ['passive-check']);
});

test('checkbox + detailed downgrades to the passive tier; without checkbox it is rejected with guidance', async () => {
  // 条件付き承認 (2026-12-14): チェックのみの詳細は受動ティアで受理し内部記録を作る。
  // チェックが無く所有権確認記録も無い場合は従来どおり案内付きで拒否する。
  const { handler, store } = consentRig();
  const admitted = await postDiagnosis(handler, { url: getOwnTarget(), mode: 'detailed', consent: '1' });
  assert.equal(admitted.status, 303);
  assert.ok(admitted.headers?.Location?.startsWith('/results/'));
  assert.equal((await store.listAll()).length, 1);
  // A passive-only checkbox record created by a simple admission does not
  // widen scope later: detailed under that coverage is still rejected.
  assert.equal((await postDiagnosis(handler, { url: getOwnTarget(), mode: 'simple', consent: '1' })).status, 303);
  const detailed = await postDiagnosis(handler, { url: getOwnTarget(), mode: 'detailed' });
  assert.equal(detailed.status, 400);
  assert.match(detailed.body, /ドメイン認証/);
  assert.equal((await store.listAll()).length, 1);
});

test('prior verified coverage admits detailed; broad manual-review coverage admits detailed too', async () => {
  const verified = consentRig();
  await seedCoverage(verified.store);
  const admitted = await postDiagnosis(verified.handler, { url: getOwnTarget(), mode: 'detailed' });
  assert.equal(admitted.status, 303);
  assert.match(admitted.headers.Location, /^\/results\/[0-9a-f-]{36}$/);

  const broad = consentRig();
  await seedCoverage(broad.store, {
    id: 'coverage-seed-2',
    ownershipVerificationMethod: 'manual-review',
    allowedDiagnosisKinds: ['passive-check', 'content-check'],
  });
  assert.equal((await postDiagnosis(broad.handler, { url: getOwnTarget(), mode: 'detailed' })).status, 303);
});

test('no-mode admission requires detailed coverage; explicit simple is unchanged', async () => {
  // Unspecified mode forwards no auditMode at /run, and web-audit.mjs
  // treats an absent mode on the own host as detailed, so admission
  // must apply the detailed consent-kind requirement to it.
  const passiveOnly = consentRig();
  await seedCoverage(passiveOnly.store, {
    id: 'no-mode-passive-only',
    ownershipVerificationMethod: 'manual-review',
  });
  const denied = await postDiagnosis(passiveOnly.handler, { url: getOwnTarget() });
  assert.equal(denied.status, 400);
  assert.match(denied.body, /ドメイン認証/);
  assert.equal(denied.headers?.Location, undefined);
  assert.equal((await passiveOnly.store.listAll()).length, 1);
  // Explicit simple under the same passive-only record still passes.
  assert.equal((await postDiagnosis(passiveOnly.handler, { url: getOwnTarget(), mode: 'simple' })).status, 303);

  // A checkbox alone creates only a passive record, so it cannot admit
  // an unspecified-mode request either, and creates nothing.
  const checkboxOnly = consentRig();
  const noModeBox = await postDiagnosis(checkboxOnly.handler, { url: getOwnTarget(), consent: '1' });
  assert.equal(noModeBox.status, 400);
  assert.match(noModeBox.body, /ドメイン認証/);
  assert.deepEqual(await checkboxOnly.store.listAll(), []);
  // Explicit simple with the same checkbox is unchanged.
  assert.equal((await postDiagnosis(checkboxOnly.handler, { url: getOwnTarget(), mode: 'simple', consent: '1' })).status, 303);

  // Proof-verified (detailed) coverage admits the unspecified mode.
  const detailed = consentRig();
  await seedCoverage(detailed.store);
  const admitted = await postDiagnosis(detailed.handler, { url: getOwnTarget() });
  assert.equal(admitted.status, 303);
  assert.match(admitted.headers.Location, /^\/results\/[0-9a-f-]{36}$/);
});

test('revoked coverage does not admit: detailed and no-mode rejected, simple re-attests by checkbox (AL06)', async () => {
  const { handler, store } = consentRig();
  await store.add(revokeConsent(createConsentRecord({
    id: 'revoked-seed-1',
    targetHosts: [{ host: getOwnHost(), includeSubdomains: false }],
    consentedAt: '2020-01-01T00:00:00.000Z',
    expiresAt: '2030-01-01T00:00:00.000Z',
    consenterKind: 'site-owner',
    consenterId: 'owner',
    ownershipVerificationMethod: 'dns-txt',
    allowedDiagnosisKinds: ['passive-check', 'content-check'],
  }), { revokedAt: '2026-01-01T00:00:00.000Z' }));
  const detailed = await postDiagnosis(handler, { url: getOwnTarget(), mode: 'detailed' });
  assert.equal(detailed.status, 400);
  // Revoked coverage is filtered out at admission, so the generic
  // consent-required copy applies (not the detailed-guidance copy).
  assert.match(detailed.body, /点検の許可を得ていることを確認してください/);
  assert.equal(detailed.headers?.Location, undefined);
  const noMode = await postDiagnosis(handler, { url: getOwnTarget() });
  assert.equal(noMode.status, 400);
  const simpleNoBox = await postDiagnosis(handler, { url: getOwnTarget(), mode: 'simple' });
  assert.equal(simpleNoBox.status, 400);
  assert.equal(simpleNoBox.headers?.Location, undefined);
  // Explicit simple may re-attest with a fresh checkbox record; the revoked
  // record stays revoked and does not govern.
  assert.equal((await postDiagnosis(handler, { url: getOwnTarget(), mode: 'simple', consent: '1' })).status, 303);
  const records = await store.listAll();
  assert.equal(records.length, 2);
  assert.ok(records.some(record => record.id === 'revoked-seed-1' && record.status === 'revoked'));
  assert.ok(records.some(record => record.id !== 'revoked-seed-1' && record.status === 'active'));
});

test('expiry boundary: coverage holds before expiresAt and is gone at expiresAt', async () => {
  const { handler, store } = consentRig();
  const expiryMs = Date.parse('2027-06-01T00:00:00.000Z');
  await seedCoverage(store, {
    consentedAt: new Date(expiryMs - 3600_000).toISOString(),
    expiresAt: new Date(expiryMs).toISOString(),
  });
  const realNow = Date.now;
  try {
    Date.now = () => expiryMs - 1;
    assert.equal((await postDiagnosis(handler, { url: getOwnTarget(), mode: 'detailed' })).status, 303);
    Date.now = () => expiryMs;
    // At expiresAt the half-open window has closed: no coverage remains,
    // so checkbox-only detailed downgrades to the passive tier (2026-12-14
    // approval) and simple re-attests under the fresh passive record.
    const detailed = await postDiagnosis(handler, { url: getOwnTarget(), mode: 'detailed', consent: '1' });
    assert.equal(detailed.status, 303);
    assert.equal((await postDiagnosis(handler, { url: getOwnTarget(), mode: 'simple', consent: '1' })).status, 303);
    const records = await store.listAll();
    assert.equal(records.length, 2);
    assert.ok(records.some(record => record.id !== 'coverage-seed-1'));
  } finally {
    Date.now = realNow;
  }
});

// ---- Passive-check admission alignment (W6-14 G2) ----
// Admission must mirror the runtime watch (web-audit.mjs passes
// diagnosisKind 'passive-check'): a governing record has to allow
// passive-check, on top of the detailed proof/non-passive requirement.

function watchEnforcingAudit(captured) {
  return async (target, options) => {
    const record = await options.consentRecord();
    captured.recordId = record?.id ?? null;
    const check = createRecordConsentCheck({
      record, host: getOwnHost(), diagnosisKind: 'passive-check',
    });
    const verdict = await check({ nowMs: Date.now() });
    if (!verdict.ok) {
      throw new ConsentWatchError('consent lost', { code: 'CONSENT_LOST', reason: verdict.reason });
    }
    return okReport(target);
  };
}

test('header-only coverage is rejected at admission: no job, no record, no denial row', async () => {
  const { handler, store, denials } = consentRig();
  await seedCoverage(store, {
    id: 'header-only-simple',
    allowedDiagnosisKinds: ['header-check'],
  });
  const rejected = await postDiagnosis(handler, { url: getOwnTarget(), mode: 'simple' });
  assert.equal(rejected.status, 400);
  assert.match(rejected.body, /点検の許可を得ていることを確認してください/);
  assert.equal(rejected.headers?.Location, undefined);
  // A ticked box does not bypass the existing non-passive coverage either.
  const withBox = await postDiagnosis(handler, { url: getOwnTarget(), mode: 'simple', consent: '1' });
  assert.equal(withBox.status, 400);
  assert.equal((await store.listAll()).length, 1);
  assert.deepEqual(denials, []);
});

test('mixed ledger: newest header-only record does not shadow the passive record; the job runs', async () => {
  const captured = {};
  const { handler, store, denials } = consentRig({}, watchEnforcingAudit(captured));
  await seedCoverage(store, {
    id: 'passive-older',
    consentedAt: '2026-01-01T00:00:00.000Z',
    allowedDiagnosisKinds: ['passive-check'],
  });
  await seedCoverage(store, {
    id: 'header-newer',
    consentedAt: '2026-06-01T00:00:00.000Z',
    ownershipVerificationMethod: 'manual-review',
    allowedDiagnosisKinds: ['header-check'],
  });
  const admitted = await postDiagnosis(handler, { url: getOwnTarget(), mode: 'simple' });
  assert.equal(admitted.status, 303);
  const id = admitted.headers.Location.split('/').pop();
  assert.equal((await postRun(handler, id)).status, 303);
  assert.equal(captured.recordId, 'passive-older');
  const job = await getJob(handler, id);
  assert.doesNotMatch(job.body, /同意の確認が取れなくなったため中止しました/);
  assert.deepEqual(denials, []);
});

test('verified detailed needs passive-check too: proof+passive admitted, proof+header-only rejected', async () => {
  const captured = {};
  const admittedRig = consentRig({}, watchEnforcingAudit(captured));
  await seedCoverage(admittedRig.store, {
    id: 'proof-passive',
    ownershipVerificationMethod: 'dns-txt',
    allowedDiagnosisKinds: ['passive-check', 'header-check'],
  });
  const admitted = await postDiagnosis(admittedRig.handler, { url: getOwnTarget(), mode: 'detailed' });
  assert.equal(admitted.status, 303);
  const id = admitted.headers.Location.split('/').pop();
  assert.equal((await postRun(admittedRig.handler, id)).status, 303);
  assert.equal(captured.recordId, 'proof-passive');
  assert.deepEqual(admittedRig.denials, []);

  const deniedRig = consentRig();
  await seedCoverage(deniedRig.store, {
    id: 'proof-header-only',
    ownershipVerificationMethod: 'dns-txt',
    allowedDiagnosisKinds: ['header-check'],
  });
  const rejected = await postDiagnosis(deniedRig.handler, { url: getOwnTarget(), mode: 'detailed' });
  assert.equal(rejected.status, 400);
  assert.match(rejected.body, /ドメイン認証/);
  assert.equal(rejected.headers?.Location, undefined);
  assert.deepEqual(deniedRig.denials, []);
});

// ---- Error-state UX: failure copy stays truthful and leak-free ----

test('consent ledger failures are 503 with the retry message and no internal detail', async () => {
  const sentinel = 'LEDGER-SECRET-DETAIL';
  const loadFail = createAuditRoutes({
    ...baseSettings,
    consentStore: {
      async loadByHost() { throw new Error(sentinel); },
      async getById() { return null; },
      async add() { return { id: 'never' }; },
    },
  });
  const loadResponse = await postDiagnosis(loadFail, { url: getOwnTarget(), consent: '1' });
  assert.equal(loadResponse.status, 503);
  assert.match(loadResponse.body, /同意台帳を確認できませんでした。少し時間をおいてお試しください。/);
  assert.ok(!loadResponse.body.includes(sentinel));

  const addFail = createAuditRoutes({
    ...baseSettings,
    consentStore: {
      async loadByHost() { return []; },
      async getById() { return null; },
      async add() { throw new Error(sentinel); },
    },
  });
  const addResponse = await postDiagnosis(addFail, { url: getOwnTarget(), mode: 'simple', consent: '1' });
  assert.equal(addResponse.status, 503);
  assert.match(addResponse.body, /同意台帳を確認できませんでした。少し時間をおいてお試しください。/);
  assert.ok(!addResponse.body.includes(sentinel));
});

test('generic run failure shows the generic message and checklist without the raw error', async () => {
  const sentinel = 'RAW-RUN-FAILURE-DETAIL';
  const handler = createAuditRoutes({
    ...baseSettings,
    audit: async () => { throw new Error(`${sentinel} at /srv/internal/secret.js:42`); },
  });
  const created = await postDiagnosis(handler, { url: getOwnTarget() });
  const id = created.headers.Location.split('/').pop();
  assert.equal((await postRun(handler, id)).status, 303);
  const job = await getJob(handler, id);
  assert.match(job.body, /HTTPS 応答を確認できませんでした。時間をおいて再試行してください。/);
  assert.match(job.body, /点検し直す前に確認すること/);
  assert.ok(!job.body.includes(sentinel));
  assert.ok(!job.body.includes('/srv/internal/secret.js'));
  const status = await getJob(handler, `${id}/status`);
  assert.equal(JSON.parse(status.body).state, 'failed');
  assert.ok(!status.body.includes(sentinel));
});

test('consent-watch failure shows the consent message without the watch detail or reason code', async () => {
  const sentinel = 'WATCH-SECRET-DETAIL';
  const handler = createAuditRoutes({
    ...baseSettings,
    audit: async () => {
      throw new ConsentWatchError(sentinel, { code: 'CONSENT_LOST', reason: 'revoked' });
    },
  });
  const created = await postDiagnosis(handler, { url: getOwnTarget() });
  const id = created.headers.Location.split('/').pop();
  assert.equal((await postRun(handler, id)).status, 303);
  const job = await getJob(handler, id);
  assert.match(job.body, /同意の確認が取れなくなったため中止しました。管理者に許可を取り直してからお試しください。/);
  assert.ok(!job.body.includes(sentinel));
  assert.ok(!job.body.includes('CONSENT_LOST'));
});

test('busy admission queues server-side and runs after the interval (no 429)', async () => {
  let release;
  const gate = new Promise((resolve) => { release = resolve; });
  const handler = createAuditRoutes({
    ...baseSettings,
    audit: async (target) => { await gate; return okReport(target); },
  });
  const created = await postDiagnosis(handler, { url: getOwnTarget() });
  const id = created.headers.Location.split('/').pop();
  const running = postRun(handler, id);
  try {
    await new Promise((resolve) => setTimeout(resolve, 30));
    const queued = await postDiagnosis(handler, { url: getOwnTarget() });
    assert.equal(queued.status, 303);
    const queuedId = queued.headers.Location.split('/').pop();
    assert.equal(JSON.parse((await getJob(handler, `${queuedId}/status`)).body).state, 'queued');
    release();
    await running;
    // The queued job starts server-side once the start interval elapses.
    const deadline = Date.now() + 15_000;
    let state;
    while (Date.now() < deadline) {
      state = JSON.parse((await getJob(handler, `${queuedId}/status`)).body).state;
      if (state === 'completed' || state === 'failed') break;
      await new Promise((resolve) => setTimeout(resolve, 100));
    }
    assert.equal(state, 'completed');
  } finally {
    release();
    await running;
  }
});

// ---- Aborted reports must not end completed (R17-02) ----

test('an aborted (partial) report ends failed, shows the aborted message, and serves no PDF or HTML', async () => {
  const handler = createAuditRoutes({
    ...baseSettings,
    audit: async (target) => ({ ...okReport(target), aborted: true }),
  });
  const created = await postDiagnosis(handler, { url: getOwnTarget() });
  const id = created.headers.Location.split('/').pop();
  assert.equal((await postRun(handler, id)).status, 303);

  const status = await getJob(handler, `${id}/status`);
  assert.equal(JSON.parse(status.body).state, 'failed');

  const job = await getJob(handler, id);
  assert.match(job.body, /診断が中断されたため、結果を完了できませんでした。時間をおいて最初からお試しください。/);
  assert.doesNotMatch(job.body, /PDF をダウンロード/u);

  for (const artifact of ['report.pdf', 'report.html']) {
    const res = mockResponse();
    await handler(
      { url: `/results/${id}/${artifact}`, method: 'GET', headers: {}, headersDistinct: {} }, res, 'owner');
    assert.equal(res.status, 404, artifact);
  }
});

test('a non-aborted report still ends completed and serves its PDF (R17-02 control)', async () => {
  const handler = createAuditRoutes({
    ...baseSettings,
    audit: async (target) => okReport(target),
  });
  const created = await postDiagnosis(handler, { url: getOwnTarget() });
  const id = created.headers.Location.split('/').pop();
  assert.equal((await postRun(handler, id)).status, 303);
  assert.equal(JSON.parse((await getJob(handler, `${id}/status`)).body).state, 'completed');
  const pdf = mockResponse();
  await handler(
    { url: `/results/${id}/report.pdf`, method: 'GET', headers: {}, headersDistinct: {} }, pdf, 'owner');
  assert.equal(pdf.status, 200);
  assert.equal(pdf.headers['Content-Type'], 'application/pdf');
});

// ---- Entry URL normalizer (UX-F1, UX249 row 5): one grammar for every mode ----
// Accepted forms normalize to the https root before mode dispatch: trim,
// scheme-less input gains https://, IDN becomes punycode, host case folds,
// path/query/fragment drop. Ports (other than the URL-default), credentials,
// IP literals, single-label and trailing-dot hosts stay refused, and the
// registered allowlist still applies when no public flag is configured.

function normalizeRig(settings = {}) {
  const calls = [];
  const handler = createAuditRoutes({
    ...baseSettings,
    ...settings,
    audit: async (target, options) => {
      calls.push({ target, options });
      return okReport(target);
    },
  });
  return { handler, calls };
}

async function admittedCall(rig, fields) {
  const created = await postDiagnosis(rig.handler, fields);
  assert.equal(created.status, 303, JSON.stringify(fields));
  const id = created.headers.Location.split('/').pop();
  assert.equal((await postRun(rig.handler, id)).status, 303, JSON.stringify(fields));
  assert.equal(rig.calls.length, 1, JSON.stringify(fields));
  return rig.calls[0];
}

async function refusedAdmission(rig, fields) {
  const refused = await postDiagnosis(rig.handler, fields);
  assert.equal(refused.status, 400, JSON.stringify(fields));
  assert.equal(refused.headers?.Location, undefined, JSON.stringify(fields));
  assert.equal(rig.calls.length, 0, JSON.stringify(fields));
  return refused;
}

test('normalizer: registered mode accepts scheme-less, uppercase, spaced, path and default-port forms', async () => {
  const own = getOwnHost();
  const forms = [
    own,
    `https://${own}`,
    `https://${own}/`,
    `HTTPS://${own.toUpperCase()}/`,
    `  https://${own}/  `,
    `${own}:443`,
    `https://${own}/some/path?x=1#frag`,
    `http://${own}/`,
  ];
  for (const url of forms) {
    const call = await admittedCall(normalizeRig(), { url, mode: 'simple' });
    assert.equal(call.target, getOwnTarget(), url);
  }
});

test('normalizer: registered mode rejects non-default ports, credentials, IP literals and foreign hosts', async () => {
  const own = getOwnHost();
  const forms = [
    `https://${own}:8443/`,
    `${own}:8443`,
    `https://user:pass@${own}/`,
    `user:pass@${own}`,
    `https://${own}./`,
    'localhost',
    'https://127.0.0.1/',
    `ftp://${own}/`,
    '',
    'https://other.example/',
  ];
  for (const url of forms) {
    await refusedAdmission(normalizeRig(), { url, mode: 'simple' });
  }
});

test('normalizer: own-target detailed matches in every accepted form', async () => {
  const own = getOwnHost();
  for (const url of [own, `https://${own}`, `HTTPS://${own.toUpperCase()}/`]) {
    const call = await admittedCall(normalizeRig(), { url, mode: 'detailed' });
    assert.equal(call.target, getOwnTarget(), url);
    assert.equal(call.options.auditMode, 'detailed', url);
    assert.equal(call.options.publicOnly, false, url);
  }
});

test('normalizer: public lookup accepts scheme-less paths, spaces and unicode IDN (punycode)', async () => {
  const cases = [
    ['new.example/path?x=1', 'https://new.example/'],
    ['  NEW.example  ', 'https://new.example/'],
    ['https://bücher.example/', 'https://xn--bcher-kva.example/'],
  ];
  for (const [url, expected] of cases) {
    const call = await admittedCall(normalizeRig({ allowPublicLookup: true }), { url, mode: 'simple' });
    assert.equal(call.target, expected, url);
  }
});

test('normalizer: public lookup still rejects IP literals, ports, credentials and single labels', async () => {
  const forms = [
    'https://93.184.216.34/',
    'https://[::1]/',
    'new.example:8443',
    'https://user:pass@new.example/',
    'localhost',
    'new.example.',
  ];
  for (const url of forms) {
    await refusedAdmission(normalizeRig({ allowPublicLookup: true }), { url, mode: 'simple' });
  }
});

test('normalizer: challenge without the proof flow is refused explicitly in lookup-only mode', async () => {
  const refused = await refusedAdmission(
    normalizeRig({ allowPublicLookup: true }), { url: 'new.example', mode: 'challenge' });
  assert.match(refused.body, /DNSによる所有権の確認はこの環境では利用できません/);
});
