// E2E: consent ledger enabled vs disabled (R09-01/R09-02 conditional approval
// 2026-12-14). Routes layer with a real file-backed consent store and a fake
// audit core capturing forwarded options. Proves: passive tiers
// (simple/detailed/honkaku) admit with URL + checkbox only in both modes;
// ledger-enabled admission manages records internally (auto-created
// passive-check records, no user burden); tamper fails closed; revocation
// stops coverage; concurrent admissions stay consistent (locking); expired
// records no longer govern and are prunable (retention).
//
// Run: SECURI_OWN_HOST=example.test SECURI_CONSENT_INTEGRITY_KEY=<test-only>
//   node --test test/consent-ledger-e2e.test.mjs
import { getOwnHost } from '../src/own-host.mjs';
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { createAuditRoutes } from '../src/web-audit-routes.mjs';
import { createConsentStore } from '../src/web-consent-store.mjs';
import { createConsentRecord } from '../src/web-consent.mjs';

const ORIGIN = 'https://portfolio.example';

function mockResponse() {
  return {
    status: null, headers: null, body: null, sentHeaders: {},
    writeHead(status, headers) { this.status = status; this.headers = headers; },
    setHeader(name, value) { this.sentHeaders[name] = value; },
    end(body) { this.body = body ?? ''; },
  };
}

function snapshot(target, options) {
  return {
    target,
    targetHosts: options.targetHosts,
    publicOnly: options.publicOnly,
    auditMode: options.auditMode,
    hasConsentRecord: typeof options.consentRecord === 'function',
    keys: Object.keys(options).sort(),
  };
}

function rig({ consentStore, ...settings } = {}) {
  const calls = [];
  const audit = async (target, options) => {
    calls.push(snapshot(target, options));
    return {
      target, observedAt: '2026-12-14T00:00:00Z', httpStatus: 200,
      checks: [{ id: 'hsts', title: 'HSTS', status: 'missing', evidence: 'なし', recommendation: '設定する' }],
    };
  };
  const handler = createAuditRoutes({
    origin: ORIGIN,
    allowedHosts: [getOwnHost()],
    allowPublicLookup: true,
    ...(consentStore ? { consentStore } : {}),
    ...settings,
    audit,
  });
  return { handler, calls };
}

async function postDiagnosis(handler, fields, owner = 'owner') {
  const form = new URLSearchParams(fields);
  const request = {
    url: '/diagnosis',
    method: 'POST',
    headers: { 'content-type': 'application/x-www-form-urlencoded', origin: ORIGIN },
    headersDistinct: {
      'content-type': ['application/x-www-form-urlencoded'],
      origin: [ORIGIN],
    },
    async *[Symbol.asyncIterator]() { yield Buffer.from(form.toString()); },
  };
  const response = mockResponse();
  await handler(request, response, owner);
  return response;
}

async function postRun(handler, id, owner = 'owner') {
  const request = {
    url: '/results/' + id + '/run', method: 'POST',
    headers: { origin: ORIGIN }, headersDistinct: { origin: [ORIGIN] },
    async *[Symbol.asyncIterator]() {},
  };
  const response = mockResponse();
  await handler(request, response, owner);
  return response;
}

const jobIdOf = (response) => response.headers.Location.split('/').pop();

// Real store over an in-memory text ledger (same adapter shape as
// three-tier-gating consentRig) with denial lines captured for assertions.
function storeRig() {
  let text = null;
  const denialLines = [];
  const store = createConsentStore({
    ledger: {
      async read() { return text; },
      async write(value) { text = value; },
    },
    denialLog: { async appendLine(line) { denialLines.push(line); } },
  });
  return {
    store, denialLines,
    getText: () => text,
    setText: (value) => { text = value; },
  };
}

function seed(store, { id, host, kind = 'dns-txt', kinds = ['passive-check'], expiresAt = '2030-01-01T00:00:00.000Z', consentedAt = '2026-01-01T00:00:00.000Z' } = {}) {
  return store.add(createConsentRecord({
    id, targetHosts: [{ host, includeSubdomains: false }], excludedHosts: [],
    consentedAt, expiresAt,
    consenterKind: 'site-owner', consenterId: 'owner',
    ownershipVerificationMethod: kind, allowedDiagnosisKinds: kinds,
  }));
}

const MODES = [
  { mode: 'simple', host: 'e2e-simple.example', auditMode: 'simple' },
  { mode: 'detailed', host: 'e2e-detailed.example', auditMode: 'detailed' },
  { mode: 'honkaku', host: 'e2e-honkaku.example', auditMode: 'honkaku' },
];

test('e2e: ledger enabled vs disabled — passive tiers admit with checkbox only', async () => {
  for (const enabled of [true, false]) {
    for (const { mode, host, auditMode } of MODES) {
      const s = enabled ? storeRig() : null;
      const { handler, calls } = rig(s ? { consentStore: s.store } : {});
      const created = await postDiagnosis(handler, { url: host, mode, consent: '1' });
      assert.equal(created.status, 303, `${enabled ? 'enabled' : 'disabled'} ${mode}`);
      assert.ok(created.headers?.Location?.startsWith('/results/'), `${mode} job created`);
      assert.equal((await postRun(handler, jobIdOf(created))).status, 303, `${mode} run`);
      assert.equal(calls.length, 1, `${mode} audit called once`);
      assert.equal(calls[0].publicOnly, true, `${mode} must stay passive-only`);
      assert.equal(calls[0].auditMode, auditMode, `${mode} forwarded tier`);
      assert.deepEqual(calls[0].targetHosts, [host]);
      assert.doesNotMatch(JSON.stringify(calls[0].keys), /lab|active|webcheck/i);
      if (enabled) {
        // Internal management: a passive-check record now governs this host,
        // created from the checkbox alone (no registration, no DNS proof).
        const records = await s.store.loadByHost(host, Date.now());
        assert.equal(records.length, 1, `${mode} internal record created`);
        assert.equal(records[0].ownershipVerificationMethod, 'manual-review');
        assert.equal(records[0].consenterKind, 'authorized-agent');
        assert.equal(records[0].consenterId, 'owner');
        assert.deepEqual(records[0].allowedDiagnosisKinds, ['passive-check']);
        assert.equal(calls[0].hasConsentRecord, true, `${mode} run binds consent getter`);
      } else {
        assert.equal(calls[0].hasConsentRecord, false, `${mode} legacy no-ledger run`);
      }
    }
  }
});

test('e2e: ledger enabled denies without checkbox and logs the denial', async () => {
  const s = storeRig();
  const { handler, calls } = rig({ consentStore: s.store });
  for (const { mode, host } of MODES) {
    const denied = await postDiagnosis(handler, { url: host, mode });
    assert.equal(denied.status, 400, `${mode} without checkbox must be denied`);
    assert.equal(denied.headers?.Location, undefined);
  }
  assert.equal(calls.length, 0);
  assert.deepEqual(await s.store.listAll(), []);
  assert.ok(s.denialLines.length >= 1, 'denial lines recorded internally');
});

test('e2e: ledger disabled keeps legacy admission without checkbox (compare)', async () => {
  const { handler, calls } = rig();
  const created = await postDiagnosis(handler, { url: 'e2e-simple.example', mode: 'simple' });
  assert.equal(created.status, 303, 'legacy disabled path admits (UI checkbox remains required client-side)');
  assert.equal((await postRun(handler, jobIdOf(created))).status, 303);
  assert.equal(calls.length, 1);
});

test('e2e: tampered ledger fails closed (no admission, no audit call)', async () => {
  const s = storeRig();
  const { handler, calls } = rig({ consentStore: s.store });
  // Expired seed: without tamper protection, extending expiresAt in the
  // stored text would resurrect coverage. The integrity/head chain must
  // reject the rewrite before any owner filtering happens (503 fail-closed).
  const seeded = await seed(s.store, {
    id: 'e2e-tamper-1', host: 'tamper.example',
    consentedAt: '2020-01-01T00:00:00.000Z', expiresAt: '2020-01-02T00:00:00.000Z',
  });
  const envelope = JSON.parse(s.getText());
  const visit = (value) => {
    if (Array.isArray(value)) return value.map(visit);
    if (value && typeof value === 'object') {
      const out = {};
      for (const [k, v] of Object.entries(value)) {
        out[k] = k === 'expiresAt' && value.id === seeded.id ? '2030-01-01T00:00:00.000Z' : visit(v);
      }
      return out;
    }
    return value;
  };
  s.setText(JSON.stringify(visit(envelope)));

  const denied = await postDiagnosis(handler, { url: 'tamper.example', mode: 'simple' });
  assert.equal(denied.status, 503, 'tampered ledger must fail closed with 503, never admit on the rewritten expiry');
  assert.equal(denied.headers?.Location, undefined, 'no job created from tampered coverage');
  assert.equal(calls.length, 0, 'audit not called for tampered admission');
});

test('e2e: honkaku core budgets stay on the public tier even without publicOnly', async () => {
  const { assetBudgetForMode, webCheckBudgetForMode } = await import('../src/web-audit.mjs');
  const tier1Assets = assetBudgetForMode('detailed', true);
  const tier1WebCheck = webCheckBudgetForMode('detailed', true);
  assert.deepEqual(assetBudgetForMode('honkaku', true), tier1Assets);
  assert.deepEqual(assetBudgetForMode('honkaku', false), tier1Assets, 'honkaku never receives own-host Tier2 asset budget');
  assert.deepEqual(webCheckBudgetForMode('honkaku', true), tier1WebCheck);
  assert.deepEqual(webCheckBudgetForMode('honkaku', false), tier1WebCheck, 'honkaku never receives the full handler set');
  assert.ok(webCheckBudgetForMode('detailed', false).handlers.length > tier1WebCheck.handlers.length, 'contrast: own detailed Tier2 is larger');
});

test('e2e: revoked coverage stops governing; checkbox creates a fresh record', async () => {
  const s = storeRig();
  const { handler } = rig({ consentStore: s.store });
  const seeded = await seed(s.store, { id: 'e2e-revoke-1', host: 'revoke.example' });
  assert.equal((await postDiagnosis(handler, { url: 'revoke.example', mode: 'simple' })).status, 303);

  await s.store.revoke(seeded.id, { revokedAt: new Date().toISOString() });
  assert.deepEqual(await s.store.loadByHost('revoke.example', Date.now()), [], 'revoked record no longer loads as coverage');

  const denied = await postDiagnosis(handler, { url: 'revoke.example', mode: 'simple' });
  assert.equal(denied.status, 400, 'revoked coverage must not admit without checkbox');

  const recreated = await postDiagnosis(handler, { url: 'revoke.example', mode: 'simple', consent: '1' });
  assert.equal(recreated.status, 303, 'checkbox creates a fresh internal record');
  const fresh = (await s.store.loadByHost('revoke.example', Date.now())).filter((r) => r.id !== seeded.id);
  assert.equal(fresh.length, 1, 'exactly one fresh governing record');
});

test('e2e: concurrent admissions stay consistent under the ledger lock', async () => {
  const s = storeRig();
  const { handler } = rig({ consentStore: s.store });
  const hosts = ['c1.example', 'c2.example', 'c3.example', 'c4.example', 'c5.example'];
  const responses = await Promise.all(hosts.map((host) =>
    postDiagnosis(handler, { url: host, mode: 'honkaku', consent: '1' })));
  for (const [index, response] of responses.entries()) {
    assert.equal(response.status, 303, `parallel admission ${hosts[index]}`);
  }
  const all = await s.store.listAll();
  assert.equal(all.length, 5, 'one record per host, none lost or duplicated');
  for (const host of hosts) {
    assert.equal((await s.store.loadByHost(host, Date.now())).length, 1, `${host} governs after parallel writes`);
  }
});

test('e2e: expired records no longer govern and are prunable (retention)', async () => {
  const s = storeRig();
  const { handler } = rig({ consentStore: s.store });
  await seed(s.store, {
    id: 'e2e-expired-1', host: 'expired.example',
    consentedAt: '2020-01-01T00:00:00.000Z', expiresAt: '2020-01-02T00:00:00.000Z',
  });
  assert.deepEqual(await s.store.loadByHost('expired.example', Date.now()), [], 'expired record is not coverage');

  const denied = await postDiagnosis(handler, { url: 'expired.example', mode: 'simple' });
  assert.equal(denied.status, 400, 'expired coverage must not admit without checkbox');

  const created = await postDiagnosis(handler, { url: 'expired.example', mode: 'simple', consent: '1' });
  assert.equal(created.status, 303, 'checkbox creates a fresh record after expiry');
  const fresh = await s.store.loadByHost('expired.example', Date.now());
  assert.equal(fresh.length, 1);
  assert.ok(Date.parse(fresh[0].expiresAt) > Date.now(), 'fresh record carries a future expiry');

  const pruned = await s.store.pruneExpired(new Date());
  assert.ok(pruned.prunedIds.includes('e2e-expired-1'), 'expired record pruned under retention');
  assert.equal((await s.store.loadByHost('expired.example', Date.now())).length, 1, 'fresh record survives pruning');
});
