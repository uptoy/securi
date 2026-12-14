// Spec v3 §10 test matrix (T01–T16) — gap coverage for the routes layer.
//
// Existing suites already cover most of the matrix at the unit/HTTP layers
// (see the per-ID evidence in the task report). This file adds only the
// missing handler-layer cases, all against injected fakes/stubs and the
// loopback-free direct handler (mock req/res), so nothing leaves the host:
//   T09 duplicate /run is idempotent; consent revoked mid-run stops fetches
//   T11 owner isolation at the handler layer (other/anonymous owner -> 404)
//   T03 revoked / not-yet-valid / expired / other-owner coverage at admission
//   T12 credential URLs and audit exceptions are never echoed to the owner
//
// Run: SECURI_OWN_HOST=example.test node --test test/spec-v3-matrix.test.mjs
import { getOwnHost, getOwnTarget } from '../src/own-host.mjs';
import assert from 'node:assert/strict';
import { createHmac, randomUUID } from 'node:crypto';
import { test } from 'node:test';
import { createAuditRoutes } from '../src/web-audit-routes.mjs';
import { createWebAudit } from '../src/web-audit.mjs';
import { createConsentStore } from '../src/web-consent-store.mjs';
import { createConsentRecord } from '../src/web-consent.mjs';

const ORIGIN = 'https://portfolio.example';
const baseSettings = { origin: ORIGIN, allowedHosts: [getOwnHost()] };

function mockResponse() {
  return {
    status: null, headers: null, sentHeaders: {}, body: null,
    writeHead(status, headers) { this.status = status; this.headers = headers; },
    setHeader(name, value) { this.sentHeaders[name] = value; },
    end(body) { this.body = body ?? ''; },
  };
}

function rig(settings = {}, audit) {
  const calls = [];
  const handler = createAuditRoutes({
    ...baseSettings, ...settings,
    ...(audit ? { audit } : {
      audit: async (target, options) => { calls.push({ target, options }); return okReport(target); },
    }),
  });
  return { handler, calls };
}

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

const okReport = (target) => ({
  target, observedAt: '2026-12-12T00:00:00Z', httpStatus: 200,
  checks: [{ id: 'hsts', title: 'HSTS', status: 'missing', evidence: 'なし', recommendation: '設定する' }],
});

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
    url: '/results/' + id + '/run',
    method: 'POST',
    headers: { origin: ORIGIN },
    headersDistinct: { origin: [ORIGIN] },
    async *[Symbol.asyncIterator]() {},
  };
  const response = mockResponse();
  await handler(request, response, owner);
  return response;
}

async function getPath(handler, path, owner = 'owner', method = 'GET') {
  const response = mockResponse();
  await handler({ url: path, method, headers: {}, headersDistinct: {} }, response, owner);
  return response;
}

const jobIdOf = (response) => response.headers.Location.split('/').pop();
const bodyText = (response) => (Buffer.isBuffer(response.body) ? response.body.toString('utf8') : String(response.body ?? ''));
const sleep = (ms) => new Promise((resolve) => { setTimeout(resolve, ms); });

function seedRecord(store, overrides = {}) {
  const now = Date.now();
  return store.add(createConsentRecord({
    id: 'matrix-seed-1',
    targetHosts: [{ host: getOwnHost(), includeSubdomains: false }],
    consentedAt: new Date(now - 3600_000).toISOString(),
    expiresAt: new Date(now + 3600_000).toISOString(),
    consenterKind: 'site-owner',
    consenterId: 'owner',
    ownershipVerificationMethod: 'dns-txt',
    allowedDiagnosisKinds: ['passive-check'],
    ...overrides,
  }));
}

// ---- T09 重複・中断: duplicate /run on the same job never re-executes ----

test('T09: duplicate /run after completion redirects without re-running the audit (PDF stable)', async () => {
  const { handler, calls } = rig();
  const created = await postDiagnosis(handler, { url: getOwnTarget(), mode: 'simple' });
  assert.equal(created.status, 303);
  const id = jobIdOf(created);
  assert.equal((await postRun(handler, id)).status, 303);
  assert.equal(calls.length, 1);
  const pdfBefore = (await getPath(handler, `/results/${id}/report.pdf`)).body;
  assert.ok(Buffer.isBuffer(pdfBefore) && pdfBefore.subarray(0, 5).toString() === '%PDF-');
  // Progress-script retries / double submits hit /run again on the same job.
  for (let attempt = 0; attempt < 2; attempt += 1) {
    const retry = await postRun(handler, id);
    assert.equal(retry.status, 303);
    assert.equal(retry.headers.Location, '/results/' + id);
  }
  assert.equal(calls.length, 1, 'audit must run exactly once per job');
  const status = JSON.parse((await getPath(handler, `/results/${id}/status`)).body);
  assert.equal(status.state, 'completed');
  const pdfAfter = (await getPath(handler, `/results/${id}/report.pdf`)).body;
  assert.ok(Buffer.isBuffer(pdfAfter) && pdfBefore.equals(pdfAfter), 'same snapshot PDF after duplicate /run');
});

test('T09: duplicate /run while running does not re-enter the audit', async () => {
  let release;
  let entered;
  const gate = new Promise((resolve) => { release = resolve; });
  const enteredPromise = new Promise((resolve) => { entered = resolve; });
  const calls = [];
  const { handler } = rig({}, async (target, options) => {
    calls.push({ target, options });
    entered();
    await gate;
    return okReport(target);
  });
  const created = await postDiagnosis(handler, { url: getOwnTarget(), mode: 'simple' });
  const id = jobIdOf(created);
  const firstRun = postRun(handler, id);
  await enteredPromise; // audit in flight; job state is running
  const duplicate = await postRun(handler, id);
  assert.equal(duplicate.status, 303);
  assert.equal(duplicate.headers.Location, '/results/' + id);
  assert.equal(calls.length, 1);
  release();
  assert.equal((await firstRun).status, 303);
  assert.equal(calls.length, 1);
  const status = JSON.parse((await getPath(handler, `/results/${id}/status`)).body);
  assert.equal(status.state, 'completed');
});

test('T09: a failed job is terminal for /run (retry does not re-execute)', async () => {
  let calls = 0;
  const { handler } = rig({}, async () => { calls += 1; throw new Error('boom'); });
  const created = await postDiagnosis(handler, { url: getOwnTarget(), mode: 'simple' });
  const id = jobIdOf(created);
  assert.equal((await postRun(handler, id)).status, 303);
  assert.equal(JSON.parse((await getPath(handler, `/results/${id}/status`)).body).state, 'failed');
  const retry = await postRun(handler, id);
  assert.equal(retry.status, 303);
  assert.equal(retry.headers.Location, '/results/' + id);
  assert.equal(calls, 3, 'transient failures get bounded retries (1+2), then failed jobs must not silently re-run; a new diagnosis is required');
  assert.equal(JSON.parse((await getPath(handler, `/results/${id}/status`)).body).state, 'failed');
});

// ---- T09/T03: consent revoked mid-run (real audit, stub transport) ----

test('T09/T03: consent revoked mid-run stops all further fetches and fails the job', async () => {
  const counts = { transport: 0, dns: 0, mail: 0 };
  let revokeRecord = async () => {};
  const audit = createWebAudit({
    allowedHosts: [getOwnHost()],
    consentIntervalMs: 10,
    async transport(url, options) {
      counts.transport += 1;
      await revokeRecord();
      await sleep(250); // let watch ticks observe the revocation mid-flight
      options.onAddress?.('93.184.216.34');
      options.onHtml?.('<script src="/app.js"></script>');
      return { target: url, httpStatus: 200, checks: [] };
    },
    async dns() { counts.dns += 1; return []; },
    async mail() { counts.mail += 1; return []; },
  });
  const { handler, store, denials } = consentRig({}, audit);
  const created = await postDiagnosis(handler, { url: getOwnTarget(), mode: 'simple', consent: '1' });
  assert.equal(created.status, 303);
  const id = jobIdOf(created);
  const [record] = await store.listAll();
  revokeRecord = () => store.revoke(record.id, { revokedAt: new Date().toISOString() });
  assert.equal((await postRun(handler, id)).status, 303);
  const status = JSON.parse((await getPath(handler, `/results/${id}/status`)).body);
  assert.equal(status.state, 'failed');
  assert.match((await getPath(handler, `/results/${id}`)).body, /同意の確認が取れなくなったため中止しました/);
  assert.equal(counts.transport, 1);
  assert.equal(counts.dns, 0, 'no DNS fetch after consent loss');
  assert.equal(counts.mail, 0, 'no mail fetch after consent loss');
  assert.equal(denials.length, 1);
  assert.equal(denials[0].reason, 'revoked');
  assert.equal(denials[0].operator, 'owner');
  // No additional communication after cancellation settles.
  const settled = { ...counts };
  await sleep(150);
  assert.deepEqual(counts, settled);
});

// ---- T11 アクセス制御 at the handler layer ----

test('T11: other and anonymous owners get an indistinguishable 404 for job/result/PDF/run', async () => {
  const { handler, calls } = rig();
  const created = await postDiagnosis(handler, { url: getOwnTarget(), mode: 'simple' });
  assert.equal(created.status, 303);
  const id = jobIdOf(created);
  assert.equal((await postRun(handler, id)).status, 303);
  assert.equal(calls.length, 1);
  const pdfBefore = (await getPath(handler, `/results/${id}/report.pdf`)).body;

  const missing = await getPath(handler, `/results/${randomUUID()}`, 'other');
  assert.equal(missing.status, 404);
  // A missing session identity must not fall through to the owner view.
  // (getPath defaults undefined -> 'owner', so pass it to the handler directly.)
  const anonymous = mockResponse();
  await handler(
    { url: `/results/${id}`, method: 'GET', headers: {}, headersDistinct: {} },
    anonymous, undefined);
  assert.equal(anonymous.status, 404);
  for (const intruder of ['other', null]) {
    for (const suffix of ['', '/status', '/report.html', '/report.pdf']) {
      for (const method of ['GET', 'HEAD']) {
        const response = await getPath(handler, `/results/${id}${suffix}`, intruder, method);
        assert.equal(response.status, 404, `${method} ${suffix} owner=${String(intruder)}`);
        if (method === 'GET') {
          assert.equal(bodyText(response), bodyText(missing), `${suffix} must match a missing id`);
        }
      }
    }
    assert.equal((await postRun(handler, id, intruder)).status, 404, `POST /run owner=${String(intruder)}`);
  }
  assert.equal(calls.length, 1, 'intruder requests never execute the audit');
  // The owner's own artifacts are untouched by the denied attempts.
  const pdfAfter = (await getPath(handler, `/results/${id}/report.pdf`)).body;
  assert.ok(Buffer.isBuffer(pdfAfter) && pdfBefore.equals(pdfAfter));
  assert.equal(JSON.parse((await getPath(handler, `/results/${id}/status`)).body).state, 'completed');
});

test('T11 roles: mapped admin/operator non-owners still get an indistinguishable 404 (no gate widening)', async () => {
  const { handler, calls } = rig({ roleByOwner: { boss: 'admin', diag: 'operator' } });
  const created = await postDiagnosis(handler, { url: getOwnTarget(), mode: 'simple' });
  assert.equal(created.status, 303);
  const id = jobIdOf(created);
  assert.equal((await postRun(handler, id)).status, 303);
  assert.equal(calls.length, 1);
  const missing = await getPath(handler, `/results/${randomUUID()}`, 'boss');
  assert.equal(missing.status, 404);
  for (const intruder of ['boss', 'diag']) {
    for (const suffix of ['', '/status', '/report.html', '/report.pdf']) {
      const response = await getPath(handler, `/results/${id}${suffix}`, intruder);
      assert.equal(response.status, 404, `${suffix} owner=${intruder}`);
      assert.equal(bodyText(response), bodyText(missing), `${suffix} must match a missing id`);
    }
    assert.equal((await postRun(handler, id, intruder)).status, 404, `POST /run owner=${intruder}`);
  }
  assert.equal(calls.length, 1, 'role-mapped intruders never execute the audit');
  // The owner's own view is untouched by the denied attempts.
  assert.equal(JSON.parse((await getPath(handler, `/results/${id}/status`)).body).state, 'completed');
});

test('roles do not widen consent gates: admin detailed downgrades to passive tier without proof coverage', async () => {
  // 条件付き承認 (2026-12-14): ロールでは範囲を広げない。所有権確認記録が無いため
  // 詳細は受動ティアに降格し (303)、深い確認は実行しない。
  const { handler, store } = consentRig({ roleByOwner: { boss: 'admin' } });
  const detailed = await postDiagnosis(handler, { url: getOwnTarget(), mode: 'detailed', consent: '1' }, 'boss');
  assert.equal(detailed.status, 303);
  // A checkbox record for the admin is still an authorized-agent attestation.
  assert.equal((await postDiagnosis(handler, { url: getOwnTarget(), mode: 'simple', consent: '1' }, 'boss')).status, 303);
  const [record] = await store.listAll();
  assert.equal(record.consenterKind, 'authorized-agent');
  assert.equal(record.consenterId, 'boss');
  assert.equal(record.ownershipVerificationMethod, 'manual-review');
  assert.deepEqual(record.allowedDiagnosisKinds, ['passive-check']);
});

test('roles never alter proof outcomes: verified /run still needs the owner-bound TXT proof under a role map', async () => {
  const proofSecret = 'spec-v3-role-proof-secret';
  const proofValueFor = (owner) => 'securi='
    + createHmac('sha256', proofSecret).update(JSON.stringify([getOwnHost(), owner])).digest('hex');
  const roleByOwner = { boss: 'admin', diag: 'operator' };

  async function verifiedJob({ settings, owner, txtRecords }) {
    const { handler, calls } = rig({
      allowPublicChecks: true,
      proofSecret,
      makeProofResolver: () => ({ cancel() {}, async resolveTxt() { return txtRecords; } }),
      ...settings,
    });
    const created = await postDiagnosis(handler, { url: getOwnTarget(), mode: 'verified' }, owner);
    assert.equal(created.status, 303);
    const id = jobIdOf(created);
    assert.equal((await postRun(handler, id, owner)).status, 303);
    const status = JSON.parse((await getPath(handler, `/results/${id}/status`, owner)).body);
    return { handler, calls, id, status };
  }

  // Admin/operator owners without TXT proof are still denied at /run.
  for (const owner of ['boss', 'diag']) {
    const denied = await verifiedJob({ settings: { roleByOwner }, owner, txtRecords: [] });
    assert.equal(denied.status.state, 'failed', owner);
    assert.equal(denied.calls.length, 0, owner);
    assert.match((await getPath(denied.handler, `/results/${denied.id}`, owner)).body, /DNS TXT/);
  }
  // A proof bound to another owner does not satisfy this owner's /run.
  const foreign = await verifiedJob({
    settings: { roleByOwner }, owner: 'boss', txtRecords: [[proofValueFor('diag')]],
  });
  assert.equal(foreign.status.state, 'failed');
  assert.equal(foreign.calls.length, 0);
  // The owner's own valid proof still completes under a role map...
  const admitted = await verifiedJob({
    settings: { roleByOwner }, owner: 'boss', txtRecords: [[proofValueFor('boss')]],
  });
  assert.equal(admitted.status.state, 'completed');
  assert.equal(admitted.calls.length, 1);
  // ...exactly as without any role map.
  const plain = await verifiedJob({ settings: {}, owner: 'owner', txtRecords: [[proofValueFor('owner')]] });
  assert.equal(plain.status.state, 'completed');
  assert.equal(plain.calls.length, 1);
});

// ---- T03 本格診断の権限: store-fixture admission states ----

test('T11/T03: another owner\'s verified coverage admits neither detailed nor checkbox-free simple', async () => {
  const { handler, store } = consentRig();
  await seedRecord(store, { consenterId: 'other' });
  const detailed = await postDiagnosis(handler, { url: getOwnTarget(), mode: 'detailed' }, 'owner');
  assert.equal(detailed.status, 400);
  assert.equal(detailed.headers?.Location, undefined);
  const simple = await postDiagnosis(handler, { url: getOwnTarget(), mode: 'simple' }, 'owner');
  assert.equal(simple.status, 400);
  // Owner-scoped rejection only: with its own attestation the owner is admitted.
  assert.equal((await postDiagnosis(handler, { url: getOwnTarget(), mode: 'simple', consent: '1' }, 'owner')).status, 303);
  const records = await store.listAll();
  assert.equal(records.length, 2);
  assert.ok(records.some((record) => record.consenterId === 'other'));
  assert.ok(records.some((record) => record.consenterId === 'owner' && record.status === 'active'));
});

test('T03: revoked-only coverage admits nothing without checkbox; detailed checkbox downgrades and creates a fresh record', async () => {
  const { handler, store } = consentRig();
  const seeded = await seedRecord(store);
  await store.revoke(seeded.id, { revokedAt: new Date().toISOString() });
  // 失効済み記録だけではチェックなしの簡易も通らない。
  assert.equal((await postDiagnosis(handler, { url: getOwnTarget(), mode: 'simple' })).status, 400);
  assert.equal((await store.listAll()).length, 1, 'rejected admissions create no record');
  // 詳細 + チェックは受動ティアに降格して受理し、内部で新しい記録を作る (2026-12-14 承認)。
  const detailed = await postDiagnosis(handler, { url: getOwnTarget(), mode: 'detailed', consent: '1' });
  assert.equal(detailed.status, 303);
  assert.ok(detailed.headers?.Location?.startsWith('/results/'));
  const records = await store.listAll();
  assert.equal(records.length, 2);
  const fresh = records.find((record) => record.id !== seeded.id);
  assert.equal(fresh.status, 'active');
  assert.equal(fresh.ownershipVerificationMethod, 'manual-review');
  assert.deepEqual(fresh.allowedDiagnosisKinds, ['passive-check']);
});

test('T03: not-yet-valid coverage (consentedAt in the future) admits nothing by itself', async () => {
  const { handler, store } = consentRig();
  const now = Date.now();
  await seedRecord(store, {
    consentedAt: new Date(now + 3600_000).toISOString(),
    expiresAt: new Date(now + 7200_000).toISOString(),
  });
  // 未来の記録だけではチェックなしは通らない。詳細 + チェックは受動ティアに降格する。
  assert.equal((await postDiagnosis(handler, { url: getOwnTarget(), mode: 'simple' })).status, 400);
  assert.equal((await store.listAll()).length, 1);
  const detailed = await postDiagnosis(handler, { url: getOwnTarget(), mode: 'detailed', consent: '1' });
  assert.equal(detailed.status, 303);
  assert.equal((await store.listAll()).length, 2);
});

test('T03: expired coverage seeded in the past does not admit full detailed; checkbox downgrades to passive', async () => {
  const { handler, store } = consentRig();
  const now = Date.now();
  await seedRecord(store, {
    consentedAt: new Date(now - 7200_000).toISOString(),
    expiresAt: new Date(now - 3600_000).toISOString(),
  });
  const detailed = await postDiagnosis(handler, { url: getOwnTarget(), mode: 'detailed', consent: '1' });
  assert.equal(detailed.status, 303);
  assert.ok(detailed.headers?.Location?.startsWith('/results/'));
  const records = await store.listAll();
  assert.equal(records.length, 2, 'checkbox on detailed creates a fresh passive record for the passive tier');
  const fresh = records.find((record) => record.id !== 'consent-seed-1') ?? records[1];
  assert.deepEqual(fresh.allowedDiagnosisKinds, ['passive-check']);
});

// ---- T12 マスキング at the handler layer ----

test('T12: credential-bearing target URLs are rejected without echoing the secret', async () => {
  const { handler, store } = consentRig();
  const marker = 'SPEC3-CREDENTIAL-MARKER';
  const created = await postDiagnosis(handler, {
    url: `https://user:${marker}@${getOwnHost()}/`, mode: 'simple', consent: '1',
  });
  assert.equal(created.status, 400);
  assert.equal(created.headers?.Location, undefined);
  assert.ok(!bodyText(created).includes(marker));
  assert.ok(!bodyText(created).includes('user:'));
  assert.deepEqual(await store.listAll(), [], 'no consent record is created for a rejected target');
});

test('T12: a failed job page and status never leak the audit exception text', async () => {
  const marker = 'SPEC3-AUDIT-EXCEPTION-MARKER';
  const { handler } = rig({}, async () => { throw new Error(`internal failure ${marker}`); });
  const created = await postDiagnosis(handler, { url: getOwnTarget(), mode: 'simple' });
  const id = jobIdOf(created);
  assert.equal((await postRun(handler, id)).status, 303);
  assert.equal(JSON.parse((await getPath(handler, `/results/${id}/status`)).body).state, 'failed');
  assert.ok(!(await getPath(handler, `/results/${id}`)).body.includes(marker));
  assert.ok(!(await getPath(handler, `/results/${id}/status`)).body.includes(marker));
});
