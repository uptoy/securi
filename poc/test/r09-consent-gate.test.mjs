// R09-01 / R09-02 regression tests: consent gate default-on for the web
// route and the CLI diagnose path, over the shared consent store.
// No live scans: audits, transports and tools are stubs; the only
// subprocess is bin/diagnose.mjs, denied before any output is created.

import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { existsSync, mkdirSync, readdirSync, rmSync } from 'node:fs';
import { chmod, mkdtemp as mkdtempAsync, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { test } from 'node:test';

import { loadPortfolioAuditSettings } from '../bin/portfolio.mjs';
import { runDetailLab, runSimple, runTls, resolveCliConsentRecord } from '../src/modes.mjs';
import { createAuditRoutes } from '../src/web-audit-routes.mjs';
import { createWebAudit } from '../src/web-audit.mjs';
import { createConsentRecord, revokeConsent } from '../src/web-consent.mjs';
import { ConsentWatchError } from '../src/web-consent-watch.mjs';
import { createConsentStore } from '../src/web-consent-store.mjs';

// This suite treats aigent-ace.com as the own host; force it before any
// own-host resolution (own-host resolves lazily on first use).
process.env.SECURI_OWN_HOST = 'aigent-ace.com';

const POC_ROOT = fileURLToPath(new URL('..', import.meta.url));
const ORIGIN = 'https://portfolio.example';

function memoryStore() {
  let text = null;
  const denials = [];
  const store = createConsentStore({
    ledger: {
      read: async () => text,
      write: async (next) => { text = next; },
    },
    denialLog: { appendLine: async (line) => { denials.push(line); } },
  });
  return { store, denials };
}

const RECORD_WINDOW = {
  consentedAt: '2020-01-01T00:00:00.000Z',
  expiresAt: '2099-01-01T00:00:00.000Z',
  consenterKind: 'site-owner',
  consenterId: 'owner-1',
  ownershipVerificationMethod: 'dns-txt',
};

async function addRecord(store, { id, host, kinds, consenterId = RECORD_WINDOW.consenterId, ownershipVerificationMethod = RECORD_WINDOW.ownershipVerificationMethod }) {
  return store.addInput({
    id, targetHosts: [{ host, includeSubdomains: false }], ...RECORD_WINDOW, consenterId, ownershipVerificationMethod,
    allowedDiagnosisKinds: kinds,
  });
}

function countingStore(store) {
  const counts = { loadByHost: 0 };
  return {
    counts,
    loadByHost: async (host, now) => { counts.loadByHost += 1; return store.loadByHost(host, now); },
    listAll: () => store.listAll(),
    getById: (id) => store.getById(id),
    appendDenial: (log) => store.appendDenial(log),
  };
}

// ---- portfolio settings: ledger file configured => gate on by default ----

const settingsHostsEnv = {
  PORTFOLIO_AUDIT_HOSTS: 'aigent-ace.com',
  PORTFOLIO_AUDIT_ORIGIN: ORIGIN,
};

test('settings enable the consent gate when only PORTFOLIO_CONSENT_FILE is set (R09-01)', async (t) => {
  const directory = await mkdtempAsync(join(tmpdir(), 'r09-settings-'));
  await chmod(directory, 0o700);
  t.after(() => rm(directory, { recursive: true, force: true }));
  const file = join(directory, 'consent.json');

  const byFileOnly = await loadPortfolioAuditSettings({ ...settingsHostsEnv, PORTFOLIO_CONSENT_FILE: file });
  assert.equal(typeof byFileOnly.consentStore.listAll, 'function');
  assert.deepEqual(await byFileOnly.consentStore.listAll(), []);

  const byLegacyTrue = await loadPortfolioAuditSettings({
    ...settingsHostsEnv, PORTFOLIO_CONSENT_FILE: file, PORTFOLIO_CONSENT: 'true',
  });
  assert.equal(typeof byLegacyTrue.consentStore.listAll, 'function');

  const optedOut = await loadPortfolioAuditSettings({
    ...settingsHostsEnv, PORTFOLIO_CONSENT_FILE: file, PORTFOLIO_CONSENT: '0',
  });
  assert.equal('consentStore' in optedOut, false);

  const unconfigured = await loadPortfolioAuditSettings({ ...settingsHostsEnv });
  assert.equal('consentStore' in unconfigured, false);
});

// ---- web routes: admission + run-time gate over the injected store ----

function routesHandler(store, auditCalls) {
  return createAuditRoutes({
    origin: ORIGIN,
    allowedHosts: ['aigent-ace.com'],
    consentStore: store,
    async audit(target, options) {
      auditCalls.push({ target, options });
      return {
        target, observedAt: '2026-12-12T00:00:00Z', httpStatus: 200,
        checks: [{ id: 'hsts', category: 'headers', title: 'HSTS', status: 'missing', evidence: 'なし', recommendation: '設定する' }],
      };
    },
  });
}

function mockResponse() {
  return {
    status: null, headers: {}, body: null,
    writeHead(status, headers) { this.status = status; this.headers = headers ?? {}; },
    setHeader() {},
    end(body) { this.body = body ?? null; },
  };
}

async function postDiagnosis(handler, { url, mode }) {
  const form = new URLSearchParams(mode ? { url, mode } : { url });
  const request = {
    url: '/diagnosis', method: 'POST',
    headers: { 'content-type': 'application/x-www-form-urlencoded', origin: ORIGIN },
    headersDistinct: {
      'content-type': ['application/x-www-form-urlencoded'],
      origin: [ORIGIN],
    },
    async *[Symbol.asyncIterator]() { yield Buffer.from(form.toString()); },
  };
  const response = mockResponse();
  await handler(request, response, 'owner');
  return response;
}

test('routes deny a detailed diagnosis without consent and never call the audit (R09-01)', async () => {
  const { store, denials } = memoryStore();
  const auditCalls = [];
  const handler = routesHandler(countingStore(store), auditCalls);
  const response = await postDiagnosis(handler, { url: 'https://aigent-ace.com/', mode: 'detailed' });
  assert.equal(response.status, 400);
  assert.match(String(response.body), /同意記録/);
  assert.equal(auditCalls.length, 0);
  assert.equal(response.headers.Location, undefined);
  assert.equal(denials.length, 1, 'denial is logged');
  assert.match(denials[0], /aigent-ace\.com/);
});

test('routes admit a detailed diagnosis with an owner-scoped passive+content-check record and pass a consent getter (R09-01)', async () => {
  const { store } = memoryStore();
  // Owner-scoped (T11/T03) and both kinds: runtime watch requires passive-check (G2), detailed stages require content-check scope.
  const record = await addRecord(store, { id: 'own-content', host: 'aigent-ace.com', kinds: ['passive-check', 'content-check'], consenterId: 'owner' });
  const auditCalls = [];
  const handler = routesHandler(countingStore(store), auditCalls);

  const admitted = await postDiagnosis(handler, { url: 'https://aigent-ace.com/', mode: 'detailed' });
  assert.equal(admitted.status, 303);
  const location = admitted.headers.Location;
  assert.match(location, /^\/results\/[0-9a-f-]{36}$/);

  const runResponse = mockResponse();
  await handler({
    url: location + '/run', method: 'POST',
    headers: { origin: ORIGIN }, headersDistinct: { origin: [ORIGIN] },
  }, runResponse, 'owner');
  assert.equal(runResponse.status, 303);
  assert.equal(auditCalls.length, 1);
  assert.equal(typeof auditCalls[0].options.consentRecord, 'function');
  const current = await auditCalls[0].options.consentRecord();
  assert.equal(current.id, record.id);
});

test('routes deny detailed when the record only allows passive-check (kind mismatch)', async () => {
  const { store } = memoryStore();
  // Passive-only + non-proof method: detailed scope not reached (spec03 W4-67); simple tier still admitted below.
  await addRecord(store, { id: 'own-passive', host: 'aigent-ace.com', kinds: ['passive-check'], consenterId: 'owner', ownershipVerificationMethod: 'manual-review' });
  const auditCalls = [];
  const handler = routesHandler(countingStore(store), auditCalls);
  const denied = await postDiagnosis(handler, { url: 'https://aigent-ace.com/', mode: 'detailed' });
  assert.equal(denied.status, 400);
  assert.equal(auditCalls.length, 0);
  // The same record admits the passive simple tier.
  const admitted = await postDiagnosis(handler, { url: 'https://aigent-ace.com/', mode: 'simple' });
  assert.equal(admitted.status, 303);
});

test('routes reject a malformed consent store at startup', () => {
  assert.throws(() => createAuditRoutes({
    origin: ORIGIN, allowedHosts: ['aigent-ace.com'], consentStore: {},
  }), TypeError);
});

// ---- web-audit per-call consent override ----

function stubAudit() {
  const counters = { transport: 0 };
  const audit = createWebAudit({
    allowedHosts: ['owner.example'],
    async dns() { return []; },
    async mail() { return []; },
    pinnedAssetReader: () => async () => ({ status: 200, contentType: 'application/javascript', bodyText: '' }),
    async transport(url, transportOptions) {
      counters.transport += 1;
      transportOptions.onAddress?.('93.184.216.34');
      return { target: url, httpStatus: 200, checks: [] };
    },
  });
  return { audit, counters };
}

function makeRecord(host) {
  return createConsentRecord({
    id: 'per-call-1', targetHosts: [{ host, includeSubdomains: false }], ...RECORD_WINDOW,
    allowedDiagnosisKinds: ['passive-check'],
  });
}

test('web-audit honors a per-call consentRecord and denies before transport', async () => {
  const { audit, counters } = stubAudit();
  const revoked = revokeConsent(makeRecord('owner.example'), { revokedAt: '2021-01-01T00:00:00.000Z' });
  await assert.rejects(
    audit('https://owner.example/', { consentRecord: revoked }),
    (err) => err instanceof ConsentWatchError && err.code === 'CONSENT_LOST',
  );
  assert.equal(counters.transport, 0);

  const valid = makeRecord('owner.example');
  const report = await audit('https://owner.example/', { consentRecord: valid });
  assert.equal(report.httpStatus, 200);
  assert.equal(counters.transport, 1);
});

// ---- CLI modes: same store gate before network/tools (R09-02) ----

test('CLI modes consult the consent store and deny without a valid record (R09-02)', async (t) => {
  const { store } = memoryStore();
  const counting = countingStore(store);
  const runDir = await mkdtempAsync(join(tmpdir(), 'r09-modes-'));
  t.after(() => rm(runDir, { recursive: true, force: true }));

  await assert.rejects(
    runDetailLab({ target: 'http://127.0.0.1:3000/', runDir, tools: ['nuclei'], consentStore: counting }),
    /同意記録/,
  );
  await assert.rejects(
    runSimple({ target: 'https://aigent-ace.com/', runDir, consentStore: counting }),
    /同意記録/,
  );
  await assert.rejects(
    runTls({ target: 'https://aigent-ace.com/', runDir, consentStore: counting }),
    /同意記録/,
  );
  assert.ok(counting.counts.loadByHost >= 3, 'every CLI mode read the ledger');
});

test('CLI detail lab proceeds past the gate with a valid lab record (R09-02)', async (t) => {
  const { store } = memoryStore();
  await addRecord(store, { id: 'lab-content', host: '127.0.0.1', kinds: ['content-check'] });
  const runDir = await mkdtempAsync(join(tmpdir(), 'r09-modes-lab-'));
  t.after(() => rm(runDir, { recursive: true, force: true }));
  // runDetailLab starts `nuclei` through PATH. If a real nuclei is installed
  // (with templates), this would run a full scan and wait on it, so the
  // result would depend on the host. PATH is limited to a test-owned
  // directory holding a deterministic stub that records its launch and
  // exits non-zero: the tool stage is reached and recorded as a failed run,
  // whether or not nuclei is installed.
  const binDir = await mkdtempAsync(join(tmpdir(), 'r09-nuclei-stub-'));
  const invokedFile = join(binDir, 'nuclei.invoked');
  await writeFile(join(binDir, 'nuclei'), `#!/bin/sh\n: > '${invokedFile}'\nexit 2\n`, { mode: 0o755 });
  const originalPath = process.env.PATH;
  process.env.PATH = binDir;
  t.after(async () => {
    if (originalPath === undefined) delete process.env.PATH;
    else process.env.PATH = originalPath;
    await rm(binDir, { recursive: true, force: true });
  });
  const result = await runDetailLab({
    target: 'http://127.0.0.1:3000/', runDir, tools: ['nuclei'], consentStore: store,
  });
  assert.equal(result.runs.length, 1);
  assert.equal(result.runs[0].label, 'nuclei');
  assert.equal(result.runs[0].failed, true);
  assert.equal(existsSync(invokedFile), true, 'the nuclei stub was launched (tool stage reached)');
});

test('CLI consent helper is a no-op without a store (unchanged legacy behavior)', async () => {
  assert.equal(await resolveCliConsentRecord({ mode: 'simple', host: 'aigent-ace.com' }), null);
});

// ---- diagnose.mjs subprocess: ledger configured => denied before output ----

test('diagnose.mjs denies simple mode when the ledger has no record (R09-02)', async (t) => {
  const directory = await mkdtempAsync(join(tmpdir(), 'r09-cli-'));
  await chmod(directory, 0o700);
  const ledgerFile = join(directory, 'consent.json');
  const outDir = join(POC_ROOT, 'out');
  const outExisted = existsSync(outDir);
  if (!outExisted) mkdirSync(outDir, { mode: 0o700, recursive: true });
  const before = new Set(readdirSync(outDir));
  t.after(() => {
    for (const entry of readdirSync(outDir)) {
      if (!before.has(entry)) rmSync(join(outDir, entry), { recursive: true, force: true });
    }
    if (!outExisted) rmSync(outDir, { recursive: true, force: true });
    rm(directory, { recursive: true, force: true });
  });

  const env = { ...process.env, PORTFOLIO_CONSENT_FILE: ledgerFile };
  delete env.PORTFOLIO_CONSENT;
  const run = spawnSync(
    process.execPath,
    ['bin/diagnose.mjs', '--mode', 'simple', '--target', 'https://aigent-ace.com/'],
    { cwd: POC_ROOT, env, encoding: 'utf8', timeout: 60_000 },
  );
  assert.equal(run.status, 1, run.stderr);
  assert.match(run.stderr, /同意記録/);
  const created = readdirSync(outDir).filter((entry) => !before.has(entry));
  assert.deepEqual(created, [], 'no run directory is created when consent is denied');
});
