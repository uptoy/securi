// Three-tier gating proof at the HTTP/routes layer.
//
// Scope: poc/src/web-audit-routes.mjs (POST /diagnosis + POST /results/:id/run)
// and the poc/bin/portfolio.mjs env wiring (loadPortfolioAuditSettings).
// A fake audit factory captures every argument the routes layer forwards, so
// each test proves what tier value (if any) reaches the audit core — and that
// attacker-supplied trace values (full/active/lab) never do. The lab runners
// in poc/src/modes.mjs (labToolArgs) are not imported by the routes layer at
// all; the capture-key allowlist below is the routes-level evidence.
//
// Run: SECURI_OWN_HOST=example.test node --test test/three-tier-gating.test.mts
import { getOwnHost, getOwnTarget } from '../src/own-host.mjs';
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { createAuditRoutes } from '../src/web-audit-routes.mjs';
import type { AuditResponseLike, AuditRouteHandler, CreateAuditRoutesOptions } from '../src/web-audit-routes.mjs';
import { assetBudgetForMode, createWebAudit, webCheckBudgetForMode } from '../src/web-audit.mjs';
import type { WebAuditFn } from '../src/web-audit.mjs';
import { createConsentStore } from '../src/web-consent-store.mjs';
import type { ConsentStore } from '../src/web-consent-store.mjs';
import { createConsentRecord } from '../src/web-consent.mjs';
import type { CreateConsentRecordInput } from '../src/web-consent.mjs';
import { loadPortfolioAuditSettings } from '../bin/portfolio.mjs';
import { buildAuditReportModel } from '../src/web-score.mjs';
import type { WebCheck } from '../src/web-types.mjs';
import { isRecord } from '../src/web-types.mjs';
import type { WebCheckFetchJson } from '../src/web-check-bridge.mjs';

const ORIGIN = 'https://portfolio.example';
const FOREIGN = 'https://new.example/';
const FOREIGN_HOST = 'new.example';

interface OkReport {
  readonly target: string;
  readonly observedAt: string;
  readonly httpStatus: number;
  readonly checks: WebCheck[];
}

const okReport = (target: string): OkReport => ({
  target, observedAt: '2026-12-12T00:00:00Z', httpStatus: 200,
  checks: [{ id: 'hsts', title: 'HSTS', status: 'missing', evidence: 'なし', recommendation: '設定する' }],
});

interface AuditCallSnapshot {
  readonly target: string;
  readonly targetHosts: readonly string[];
  readonly publicOnly: boolean;
  readonly hasAuditModeKey: boolean;
  readonly auditMode: string | undefined;
  readonly keys: string[];
}

function snapshot(target: string, options: {
  readonly targetHosts: readonly string[];
  readonly publicOnly: boolean;
  readonly auditMode?: string | undefined;
}): AuditCallSnapshot {
  return {
    target,
    targetHosts: options.targetHosts,
    publicOnly: options.publicOnly,
    hasAuditModeKey: Object.hasOwn(options, 'auditMode'),
    auditMode: options.auditMode,
    keys: Object.keys(options).sort(),
  };
}

type RigSettings = Omit<CreateAuditRoutesOptions, 'origin' | 'audit' | 'allowedHosts'> & { readonly allowedHosts?: readonly string[] };
type AuditImpl = NonNullable<CreateAuditRoutesOptions['audit']>;

// Routes rig with a capturing fake audit (injected audit bypasses the real
// factory entirely, incl. Web-Check forwarding — see web-audit-routes.mjs:157).
function rig(settings: RigSettings = {}, auditImpl?: AuditImpl): { handler: AuditRouteHandler; calls: AuditCallSnapshot[] } {
  const calls: AuditCallSnapshot[] = [];
  const audit: AuditImpl = auditImpl ?? ((target, options) => {
    calls.push(snapshot(target, options));
    return Promise.resolve(okReport(target));
  });
  const { allowedHosts, ...rest } = settings;
  // T-001: 公開アクセスでは同意ストア必須。rig は未指定時にメモリストアを補い、
  // ファクトリの起動時例外を踏まないようにする（store の中身は各テストで観察しない）。
  let text: string | null = null;
  const injectedConsentsStore: ConsentStore = createConsentStore({
    ledger: {
      read() { return Promise.resolve(text); },
      write(value: string) { text = value; return Promise.resolve(); },
    },
    denialLog: { appendLine() { return Promise.resolve(); } },
  });
  const handler: AuditRouteHandler = createAuditRoutes({
    origin: ORIGIN, allowedHosts: allowedHosts ?? [getOwnHost()],
    ...(rest.publicAccess === true && rest.consentStore === undefined ? { consentStore: injectedConsentsStore } : {}),
    ...rest, audit,
  });
  return { handler, calls };
}

interface MockResponse extends AuditResponseLike {
  status: number | null;
  headers: Readonly<Record<string, string>> | null;
  body: string | Uint8Array | null;
  readonly sentHeaders: Record<string, string>;
}

function mockResponse(): MockResponse {
  const response: MockResponse = {
    status: null,
    headers: null,
    body: null,
    sentHeaders: {},
    writeHead(status: number, headers?: Readonly<Record<string, string>>): void {
      response.status = status;
      response.headers = headers ?? null;
    },
    setHeader(name: string, value: string): void {
      response.sentHeaders[name] = value;
    },
    end(body?: string | Uint8Array): void {
      response.body = body ?? '';
    },
  };
  return response;
}

function bodyText(response: MockResponse): string {
  const body: string | Uint8Array | null = response.body;
  if (typeof body !== 'string') throw new Error('mock response body must be a string');
  return body;
}

type FormFields = Record<string, string> | string[][];

async function postDiagnosis(handler: AuditRouteHandler, fields: FormFields, owner: string = 'owner'): Promise<MockResponse> {
  const form = new URLSearchParams(fields);
  const request = {
    url: '/diagnosis',
    method: 'POST',
    headers: { 'content-type': 'application/x-www-form-urlencoded', origin: ORIGIN },
    headersDistinct: {
      'content-type': ['application/x-www-form-urlencoded'],
      origin: [ORIGIN],
    },
    async *[Symbol.asyncIterator]() { await Promise.resolve(); yield Buffer.from(form.toString()); },
  };
  const response = mockResponse();
  await handler(request, response, owner);
  return response;
}

async function postRun(handler: AuditRouteHandler, id: string, owner: string = 'owner'): Promise<MockResponse> {
  const request = {
    url: '/results/' + id + '/run',
    method: 'POST',
    headers: { origin: ORIGIN },
    headersDistinct: { origin: [ORIGIN] },
    async *[Symbol.asyncIterator]() { await Promise.resolve(); },
  };
  const response = mockResponse();
  await handler(request, response, owner);
  return response;
}

async function getStatus(handler: AuditRouteHandler, id: string, owner: string = 'owner'): Promise<{ readonly state: string }> {
  const response = mockResponse();
  await handler(
    { url: '/results/' + id + '/status', method: 'GET', headers: {}, headersDistinct: {}, async *[Symbol.asyncIterator]() { await Promise.resolve(); } },
    response, owner);
  const parsed: unknown = JSON.parse(bodyText(response));
  if (!isRecord(parsed)) throw new Error('status response must be an object');
  const state: unknown = parsed['state'];
  if (typeof state !== 'string') throw new Error('status response must carry a string state');
  return { state };
}

function jobIdOf(response: MockResponse): string {
  const headers: Readonly<Record<string, string>> | null = response.headers;
  if (headers === null) throw new Error('mock response has no headers');
  const location: string | undefined = headers['Location'];
  if (location === undefined) throw new Error('mock response has no Location header');
  const id: string | undefined = location.split('/').pop();
  if (id === undefined || id === '') throw new Error('Location header has no job id');
  return id;
}

function onlyCall(calls: readonly AuditCallSnapshot[]): AuditCallSnapshot {
  const call: AuditCallSnapshot | undefined = calls[0];
  assert.ok(call);
  return call;
}

// The only option keys the /run path may ever forward to the audit core.
const FORWARD_ALLOWLIST = new Set([
  'allowedHosts', 'auditMode', 'consentRecord', 'leaseId', 'onProgress', 'publicOnly', 'signal', 'targetHosts',
]);
function assertSanitizedCapture(call: AuditCallSnapshot): void {
  assert.ok(call.auditMode === undefined || call.auditMode === 'simple' || call.auditMode === 'detailed' || call.auditMode === 'honkaku',
    `unexpected auditMode forwarded: ${String(call.auditMode)}`);
  for (const key of call.keys) assert.ok(FORWARD_ALLOWLIST.has(key), `unexpected forwarded key: ${key}`);
  assert.doesNotMatch(JSON.stringify(call), /full|active|lab/i);
  assert.doesNotMatch(JSON.stringify(call.keys), /webcheck|lab/i);
}

function proofFromBody(body: string): string {
  const matched: RegExpMatchArray | null = body.match(/securi=[a-f0-9]{64}/);
  assert.ok(matched !== null);
  const proof: string | undefined = matched[0];
  assert.ok(proof);
  return proof;
}

// ---- Gate 1: mode values at POST /diagnosis + /run forwarding ----

test('gate1: attacker tier values are rejected at POST and never reach the audit', async () => {
  const { handler, calls } = rig();
  // Internal record modes (public-simple/-detailed) are not form values either.
  const rejected = ['full', 'active', 'lab', 'FULL', 'Detailed', 'SIMPLE', 'simple ',
    'detailed ', '', 'public-simple', 'public-detailed', 'simple,detailed', '0', 'true'];
  for (const mode of rejected) {
    const response = await postDiagnosis(handler, { url: getOwnTarget(), mode });
    assert.equal(response.status, 400, `mode=${JSON.stringify(mode)}`);
    assert.equal(response.headers?.['Location'], undefined, `mode=${JSON.stringify(mode)}`);
  }
  // Duplicated mode parameters are rejected before any job exists.
  const duplicated = await postDiagnosis(handler, [
    ['url', getOwnTarget()], ['mode', 'simple'], ['mode', 'detailed'],
  ]);
  assert.equal(duplicated.status, 400);
  assert.equal(calls.length, 0);
});

test('gate1: own-host simple and detailed forward exactly that auditMode', async () => {
  for (const mode of ['simple', 'detailed']) {
    const { handler, calls } = rig();
    const created = await postDiagnosis(handler, { url: getOwnTarget(), mode });
    assert.equal(created.status, 303, mode);
    assert.equal((await postRun(handler, jobIdOf(created))).status, 303, mode);
    assert.equal(calls.length, 1, mode);
    assertSanitizedCapture(onlyCall(calls));
    assert.equal(onlyCall(calls).auditMode, mode);
    assert.equal(onlyCall(calls).publicOnly, false);
    assert.deepEqual(onlyCall(calls).targetHosts, [getOwnHost()]);
    assert.equal((await getStatus(handler, jobIdOf(created))).state, 'completed');
  }
});

test('gate1: missing mode is sanitized to a legacy no-auditMode job, never elevated', async () => {
  const { handler, calls } = rig();
  const created = await postDiagnosis(handler, { url: getOwnTarget() });
  assert.equal(created.status, 303);
  assert.equal((await postRun(handler, jobIdOf(created))).status, 303);
  assert.equal(calls.length, 1);
  assertSanitizedCapture(onlyCall(calls));
  // No tier key is forwarded at all — the routes layer does not invent one.
  assert.equal(onlyCall(calls).hasAuditModeKey, false);
  assert.equal(onlyCall(calls).publicOnly, false);
  // And the audit core keeps every elevated stage off for an absent mode:
  // no Web-Check handlers and zero asset budget (web-audit.mjs:71,87).
  assert.deepEqual(webCheckBudgetForMode(undefined, false).handlers, []);
  assert.equal(assetBudgetForMode(undefined, false).timeoutMs, 0);
  assert.equal(assetBudgetForMode(undefined, false).maxTotalBytes, 0);
});

test('gate1: legacy public value sanitizes down, never elevates (no public flags)', async () => {
  const { handler, calls } = rig();
  const created = await postDiagnosis(handler, { url: getOwnTarget(), mode: 'public' });
  assert.equal(created.status, 303);
  assert.equal((await postRun(handler, jobIdOf(created))).status, 303);
  assert.equal(calls.length, 1);
  assertSanitizedCapture(onlyCall(calls));
  assert.equal(onlyCall(calls).hasAuditModeKey, false);
  assert.equal(onlyCall(calls).publicOnly, false);
});

test('gate1: challenge/verified without the proof flow are refused explicitly, never dropped (UX-F1)', async () => {
  // proofKey exists only under allowPublicChecks; without it a submitted
  // challenge/verified must not silently become a plain registered job.
  for (const mode of ['challenge', 'verified']) {
    const { handler, calls } = rig();
    const refused = await postDiagnosis(handler, { url: getOwnTarget(), mode });
    assert.equal(refused.status, 400, mode);
    assert.match(bodyText(refused), /DNSによる所有権の確認はこの環境では利用できません/, mode);
    assert.equal(refused.headers?.['Location'], undefined, mode);
    assert.equal(calls.length, 0, mode);
  }
});

test('gate1: public lookup maps simple/detailed to public tiers only', async () => {
  const publicCases: ReadonlyArray<readonly [string, string]> = [['simple', 'simple'], ['detailed', 'detailed']];
  for (const [mode, auditMode] of publicCases) {
    const { handler, calls } = rig({ allowPublicLookup: true });
    const created = await postDiagnosis(handler, { url: FOREIGN_HOST, mode });
    assert.equal(created.status, 303, mode);
    assert.equal((await postRun(handler, jobIdOf(created))).status, 303, mode);
    assert.equal(calls.length, 1, mode);
    assertSanitizedCapture(onlyCall(calls));
    assert.equal(onlyCall(calls).target, FOREIGN);
    assert.deepEqual(onlyCall(calls).targetHosts, [FOREIGN_HOST]);
    assert.equal(onlyCall(calls).publicOnly, true);
    assert.equal(onlyCall(calls).auditMode, auditMode);
  }
  // Own-host detailed under lookup stays the registered detailed job.
  const own = rig({ allowPublicLookup: true });
  const created = await postDiagnosis(own.handler, { url: getOwnTarget(), mode: 'detailed' });
  assert.equal(created.status, 303);
  assert.equal((await postRun(own.handler, jobIdOf(created))).status, 303);
  assert.equal(onlyCall(own.calls).auditMode, 'detailed');
  assert.equal(onlyCall(own.calls).publicOnly, false);
});

test('gate1: detailed for a foreign host under allowPublicChecks resolves to public-detailed', async () => {
  // 条件付き承認 (2026-12-14): 公開設定では詳細の受動検査を URL + チェックのみで
  // 利用可能にする。allowPublicChecks のみの構成でも public-detailed に解決する。
  const { handler, calls } = rig({ allowPublicChecks: true });
  const created = await postDiagnosis(handler, { url: FOREIGN, mode: 'detailed' });
  assert.equal(created.status, 303);
  assert.equal(created.headers?.['Location']?.startsWith('/results/'), true);
  assert.equal((await postRun(handler, jobIdOf(created))).status, 303);
  assert.equal(calls.length, 1);
  assertSanitizedCapture(onlyCall(calls));
  assert.equal(onlyCall(calls).publicOnly, true);
  assert.equal(onlyCall(calls).auditMode, 'detailed');
  assert.deepEqual(onlyCall(calls).targetHosts, [FOREIGN_HOST]);
});

test('gate1: detailed for a foreign host with no public flags is rejected', async () => {
  const { handler, calls } = rig();
  const response = await postDiagnosis(handler, { url: FOREIGN, mode: 'detailed' });
  assert.equal(response.status, 400);
  assert.equal(response.headers?.['Location'], undefined);
  assert.equal(calls.length, 0);
});

test('gate1: verified flow needs allowPublicChecks + DNS proof; checkbox-free audit stays gated', async () => {
  // Lookup-only deployments refuse verified outright with the plain
  // unavailable message (no proof flow is configured there).
  const lookupOnly = rig({ allowPublicLookup: true });
  const refused = await postDiagnosis(lookupOnly.handler, { url: FOREIGN_HOST, mode: 'verified' });
  assert.equal(refused.status, 400);
  assert.match(bodyText(refused), /DNSによる所有権の確認はこの環境では利用できません/);
  assert.equal(lookupOnly.calls.length, 0);

  let proof: string | null = null;
  const settings = {
    allowPublicChecks: true,
    proofSecret: 'three-tier-gating-proof-secret',
    makeProofResolver: () => ({
      resolveTxt() {
        return proof !== null
          ? Promise.resolve([[proof.slice(0, 12), proof.slice(12)]])
          : Promise.resolve([['securi=wrong']]);
      },
      cancel() {},
    }),
  };
  // Challenge issues proof material and creates no job / audit call.
  const challengeRig = rig(settings);
  const challenge = await postDiagnosis(challengeRig.handler, { url: FOREIGN, mode: 'challenge' });
  assert.equal(challenge.status, 200);
  assert.match(bodyText(challenge), /_securi-verify\.new\.example/);
  proof = proofFromBody(bodyText(challenge));
  assert.equal(challengeRig.calls.length, 0);

  // Wrong/absent proof: /run fails the job, audit is never invoked.
  proof = null;
  const wrong = rig(settings);
  const wrongCreated = await postDiagnosis(wrong.handler, { url: FOREIGN, mode: 'verified' });
  assert.equal(wrongCreated.status, 303);
  assert.equal((await postRun(wrong.handler, jobIdOf(wrongCreated))).status, 303);
  assert.equal((await getStatus(wrong.handler, jobIdOf(wrongCreated))).state, 'failed');
  assert.equal(wrong.calls.length, 0);

  // Correct proof: audit runs as verified (publicOnly false, no auditMode tier).
  const right = rig({ ...settings, makeProofResolver: settings.makeProofResolver });
  // Re-issue a challenge on this instance to recover the same proof value.
  const reChallenge = await postDiagnosis(right.handler, { url: FOREIGN, mode: 'challenge' });
  proof = proofFromBody(bodyText(reChallenge));
  const created = await postDiagnosis(right.handler, { url: FOREIGN, mode: 'verified' });
  assert.equal(created.status, 303);
  assert.equal((await postRun(right.handler, jobIdOf(created))).status, 303);
  assert.equal(right.calls.length, 1);
  assertSanitizedCapture(onlyCall(right.calls));
  assert.equal(onlyCall(right.calls).publicOnly, false);
  assert.equal(onlyCall(right.calls).hasAuditModeKey, false);
  assert.deepEqual(onlyCall(right.calls).targetHosts, [FOREIGN_HOST]);
});

// ---- Gate 2: Web-Check bridge default-off + loopback-only ----

const webCheckEnv = {
  PORTFOLIO_AUDIT_HOSTS: getOwnHost(),
  PORTFOLIO_AUDIT_ORIGIN: ORIGIN,
};

type PortfolioSettings = Awaited<ReturnType<typeof loadPortfolioAuditSettings>>;

function webCheckRoutesOptions(settings: NonNullable<PortfolioSettings>): CreateAuditRoutesOptions {
  return {
    origin: ORIGIN,
    allowedHosts: [getOwnHost()],
    ...(settings.inspectWebCheck !== undefined ? { inspectWebCheck: settings.inspectWebCheck } : {}),
    ...(settings.webCheckFetchJson !== undefined ? { webCheckFetchJson: settings.webCheckFetchJson } : {}),
    ...(settings.webCheckBaseUrl !== undefined ? { webCheckBaseUrl: settings.webCheckBaseUrl } : {}),
  };
}

function webCheckAuditOptions(settings: NonNullable<PortfolioSettings>): Parameters<typeof createWebAudit>[0] {
  return {
    allowedHosts: settings.allowedHosts ?? [],
    inspectWebCheck: settings.inspectWebCheck ?? false,
    ...(settings.webCheckFetchJson !== undefined ? { webCheckFetchJson: settings.webCheckFetchJson } : {}),
    ...(settings.webCheckBaseUrl !== undefined ? { webCheckBaseUrl: settings.webCheckBaseUrl } : {}),
  };
}

test('gate2: PORTFOLIO_WEB_CHECK unset/0/other values keep the bridge fully off', async () => {
  for (const value of [undefined, '0', 'true', '', 'yes', '2']) {
    for (const base of [undefined, 'http://127.0.0.1:3000', 'https://example.com']) {
      const settings = await loadPortfolioAuditSettings({
        ...webCheckEnv,
        ...(value === undefined ? {} : { PORTFOLIO_WEB_CHECK: value }),
        ...(base === undefined ? {} : { PORTFOLIO_WEB_CHECK_BASE_URL: base }),
      });
      assert.ok(settings);
      assert.equal(settings.inspectWebCheck, false, `WEB_CHECK=${String(value)} base=${String(base)}`);
      assert.equal(settings.webCheckFetchJson, undefined);
      assert.equal(settings.webCheckBaseUrl, undefined);
    }
  }
  const on = await loadPortfolioAuditSettings({ ...webCheckEnv, PORTFOLIO_WEB_CHECK: '1' });
  assert.ok(on);
  assert.equal(on.inspectWebCheck, true);
  assert.equal(on.webCheckBaseUrl, undefined); // bridge default 127.0.0.1:3000 applies
});

test('gate2: PORTFOLIO_WEB_CHECK=1 with a public base URL fails startup (loopback-only)', async () => {
  for (const base of ['https://example.com', 'http://127.0.0.1.evil.example',
    'http://127.0.0.1@evil.example/', 'ftp://127.0.0.1:3000']) {
    const settings = await loadPortfolioAuditSettings({
      ...webCheckEnv, PORTFOLIO_WEB_CHECK: '1', PORTFOLIO_WEB_CHECK_BASE_URL: base,
    });
    assert.ok(settings);
    assert.equal(settings.inspectWebCheck, true);
    // Routes construction forwards into createWebAudit bridge validation,
    // which throws TypeError for any non-loopback destination.
    assert.throws(() => { createAuditRoutes(webCheckRoutesOptions(settings)); }, TypeError, base);
    assert.throws(() => { createWebAudit(webCheckAuditOptions(settings)); }, TypeError, base);
  }
  const loopback = await loadPortfolioAuditSettings({
    ...webCheckEnv, PORTFOLIO_WEB_CHECK: '1', PORTFOLIO_WEB_CHECK_BASE_URL: 'http://127.0.0.1:3101',
  });
  assert.ok(loopback);
  assert.doesNotThrow(() => { createAuditRoutes(webCheckRoutesOptions(loopback)); });
  const onDefault = await loadPortfolioAuditSettings({ ...webCheckEnv, PORTFOLIO_WEB_CHECK: '1' });
  assert.ok(onDefault);
  assert.doesNotThrow(() => { createAuditRoutes(webCheckRoutesOptions(onDefault)); });
});

function auditFromSettings(settings: PortfolioSettings, fetchJson: WebCheckFetchJson): WebAuditFn {
  assert.ok(settings);
  return createWebAudit({
    allowedHosts: settings.allowedHosts ?? [],
    inspectWebCheck: settings.inspectWebCheck ?? false,
    ...(settings.webCheckBaseUrl !== undefined ? { webCheckBaseUrl: settings.webCheckBaseUrl } : {}),
    webCheckFetchJson: fetchJson,
    dns() { return Promise.resolve([]); },
    mail() { return Promise.resolve([]); },
    transport(url, options) {
      options?.onProgress?.('requesting');
      options?.onHtml?.('<html></html>', { upgradeInsecureRequests: null });
      options?.onAddress?.('93.184.216.34');
      return Promise.resolve({
        target: typeof url === 'string' ? url : String(url),
        observedAt: '2026-12-12T00:00:00Z', httpStatus: 200, checks: [],
      });
    },
  });
}

test('gate2: no bridge launch while off (even detailed); loopback launches only when on+detailed', async () => {
  const spy = (): { calls: string[]; fetchJson: WebCheckFetchJson } => {
    const calls: string[] = [];
    const fetchJson = (url: string): Promise<unknown> => {
      calls.push(url);
      return Promise.resolve({});
    };
    return { calls, fetchJson };
  };
  for (const env of [{}, { PORTFOLIO_WEB_CHECK: '0' },
    { PORTFOLIO_WEB_CHECK: '0', PORTFOLIO_WEB_CHECK_BASE_URL: 'https://example.com' }]) {
    const settings = await loadPortfolioAuditSettings({ ...webCheckEnv, ...env });
    const { calls, fetchJson } = spy();
    const report = await auditFromSettings(settings, fetchJson)(getOwnTarget(), { auditMode: 'detailed' });
    assert.equal(calls.length, 0, JSON.stringify(env));
    assert.equal(report.checks.some((check) => check.id.startsWith('web-check-')), false);
  }
  const on = await loadPortfolioAuditSettings({ ...webCheckEnv, PORTFOLIO_WEB_CHECK: '1' });
  const detailed = spy();
  await auditFromSettings(on, detailed.fetchJson)(getOwnTarget(), { auditMode: 'detailed' });
  assert.ok(detailed.calls.length > 0);
  assert.ok(detailed.calls.every((url) => url.startsWith('http://127.0.0.1:3000/api/')));
  const simple = spy();
  await auditFromSettings(on, simple.fetchJson)(getOwnTarget(), { auditMode: 'simple' });
  assert.equal(simple.calls.length, 0);
});

test('gate2: form fields cannot enable the bridge or set its address', async () => {
  const { handler, calls } = rig();
  const created = await postDiagnosis(handler, {
    url: getOwnTarget(), mode: 'detailed',
    inspectWebCheck: '1', webCheckBaseUrl: 'https://evil.example', webCheckFetchJson: 'x',
  });
  assert.equal(created.status, 303);
  assert.equal((await postRun(handler, jobIdOf(created))).status, 303);
  assert.equal(calls.length, 1);
  assertSanitizedCapture(onlyCall(calls));
  assert.equal(onlyCall(calls).auditMode, 'detailed'); // posted mode only; no bridge keys forwarded
});

// ---- Gate 3: consent checkbox alone cannot admit detailed (W4-71) ----

function consentRig(settings: RigSettings = {}, auditImpl?: AuditImpl): { handler: AuditRouteHandler; calls: AuditCallSnapshot[]; store: ConsentStore } {
  let text: string | null = null;
  const store: ConsentStore = createConsentStore({
    ledger: {
      read() { return Promise.resolve(text); },
      write(value: string) { text = value; return Promise.resolve(); },
    },
    denialLog: { appendLine() { return Promise.resolve(); } },
  });
  const base = rig({ consentStore: store, ...settings }, auditImpl);
  return { ...base, store };
}

function seedCoverage(store: ConsentStore, overrides: Partial<CreateConsentRecordInput> = {}, host: string = getOwnHost()): Promise<Awaited<ReturnType<ConsentStore['add']>>> {
  return store.add(createConsentRecord({
    id: overrides.id ?? 'gate3-seed-1',
    targetHosts: overrides.targetHosts ?? [{ host, includeSubdomains: false }],
    consentedAt: overrides.consentedAt ?? '2020-01-01T00:00:00.000Z',
    expiresAt: overrides.expiresAt ?? '2030-01-01T00:00:00.000Z',
    consenterKind: overrides.consenterKind ?? 'site-owner',
    consenterId: overrides.consenterId ?? 'owner',
    ownershipVerificationMethod: overrides.ownershipVerificationMethod ?? 'dns-txt',
    allowedDiagnosisKinds: overrides.allowedDiagnosisKinds ?? ['passive-check'],
    ...(overrides.excludedHosts !== undefined ? { excludedHosts: overrides.excludedHosts } : {}),
  }));
}

test('gate3: checkbox alone admits simple and downgrades own detailed to the passive tier', async () => {
  // 条件付き承認 (2026-12-14): 自社ドメインの詳細も、所有権の確認記録が無ければ
  // チェックのみで受動ティア (public-detailed) として開始できる。深い確認は
  // 記録がある場合のみ (下の proof-verified テスト) で、ここでは実行しない。
  const { handler, calls, store } = consentRig();
  const detailed = await postDiagnosis(handler, { url: getOwnTarget(), mode: 'detailed', consent: '1' });
  assert.equal(detailed.status, 303);
  assert.equal((await postRun(handler, jobIdOf(detailed))).status, 303);
  assert.equal(calls.length, 1);
  assert.equal(onlyCall(calls).publicOnly, true);
  assert.equal(onlyCall(calls).auditMode, 'detailed');
  const [record] = await store.listAll();
  assert.ok(record);
  assert.equal(record.ownershipVerificationMethod, 'manual-review');
  assert.deepEqual(record.allowedDiagnosisKinds, ['passive-check']);

  // Without the checkbox the passive-only record still does not admit detailed.
  const widened = await postDiagnosis(handler, { url: getOwnTarget(), mode: 'detailed' });
  assert.equal(widened.status, 400);
  assert.match(bodyText(widened), /ドメイン認証/);
  assert.equal((await store.listAll()).length, 1);

  // No checkbox + no coverage is rejected even for simple.
  const other = consentRig();
  assert.equal((await postDiagnosis(other.handler, { url: getOwnTarget(), mode: 'simple' })).status, 400);
});

// Owner PoC policy (2026-12-14) supersedes the R09-07 expectation that a
// self-ticked box cannot create coverage for a third-party host: at PoC
// stage, URL + consent checkbox alone admits every tier resolved to
// public/passive inspection (no membership, DNS or file authentication).
// Foreign 'detailed' resolves to the public-detailed tier (publicOnly at
// /run); own-target detailed and the verified DNS-proof flow are unchanged.
test('gate3: checkbox alone admits foreign public tiers under the PoC policy (2026-12-14)', async () => {
  // Foreign simple + checkbox -> admitted on a passive-only manual-review record.
  const simpleRig = consentRig({ allowPublicLookup: true });
  const simple = await postDiagnosis(simpleRig.handler, { url: FOREIGN_HOST, mode: 'simple', consent: '1' });
  assert.equal(simple.status, 303);
  const [simpleRecord] = await simpleRig.store.listAll();
  assert.ok(simpleRecord);
  assert.equal(simpleRecord.ownershipVerificationMethod, 'manual-review');
  assert.deepEqual(simpleRecord.allowedDiagnosisKinds, ['passive-check']);
  assert.deepEqual(simpleRecord.targetHosts, [{ host: FOREIGN_HOST, includeSubdomains: false }]);
  assert.equal((await postRun(simpleRig.handler, jobIdOf(simple))).status, 303);
  assert.equal(onlyCall(simpleRig.calls).publicOnly, true);
  assert.equal(onlyCall(simpleRig.calls).auditMode, 'simple');

  // Foreign detailed + checkbox -> public-detailed tier, never active stages.
  const detailedRig = consentRig({ allowPublicLookup: true });
  const detailed = await postDiagnosis(detailedRig.handler, { url: FOREIGN_HOST, mode: 'detailed', consent: '1' });
  assert.equal(detailed.status, 303);
  const [detailedRecord] = await detailedRig.store.listAll();
  assert.ok(detailedRecord);
  assert.equal(detailedRecord.ownershipVerificationMethod, 'manual-review');
  assert.deepEqual(detailedRecord.allowedDiagnosisKinds, ['passive-check']);
  assert.deepEqual(detailedRecord.targetHosts, [{ host: FOREIGN_HOST, includeSubdomains: false }]);
  assert.equal((await postRun(detailedRig.handler, jobIdOf(detailed))).status, 303);
  assertSanitizedCapture(onlyCall(detailedRig.calls));
  assert.equal(onlyCall(detailedRig.calls).publicOnly, true);
  assert.equal(onlyCall(detailedRig.calls).auditMode, 'detailed');
  assert.deepEqual(onlyCall(detailedRig.calls).targetHosts, [FOREIGN_HOST]);
  // The public tier runs a reduced Web-Check handler subset, not the full set.
  assert.ok(
    webCheckBudgetForMode('detailed', true).handlers.length
      < webCheckBudgetForMode('detailed', false).handlers.length);

  // A pre-provisioned passive record for this owner still admits simple
  // without the checkbox (unchanged coverage path).
  const coveredRig = consentRig({ allowPublicLookup: true });
  await seedCoverage(coveredRig.store, { id: 'gate3-foreign-seed' }, FOREIGN_HOST);
  const covered = await postDiagnosis(coveredRig.handler, { url: `https://${FOREIGN_HOST}/`, mode: 'simple' });
  assert.equal(covered.status, 303);

  // Own-target detailed + checkbox downgrades to the passive tier too
  // (2026-12-14 conditional approval): admitted as public-detailed on a
  // passive-only record, never the deep own-host stages.
  const ownRig = consentRig({ allowPublicLookup: true });
  const ownDetailed = await postDiagnosis(ownRig.handler, { url: getOwnTarget(), mode: 'detailed', consent: '1' });
  assert.equal(ownDetailed.status, 303);
  const [ownRecord] = await ownRig.store.listAll();
  assert.ok(ownRecord);
  assert.equal(ownRecord.ownershipVerificationMethod, 'manual-review');
  assert.deepEqual(ownRecord.allowedDiagnosisKinds, ['passive-check']);
  assert.equal((await postRun(ownRig.handler, jobIdOf(ownDetailed))).status, 303);
  assert.equal(onlyCall(ownRig.calls).publicOnly, true);
  assert.equal(onlyCall(ownRig.calls).auditMode, 'detailed');
});

test('gate3: public-detailed core report flags the public scope explicitly', async () => {
  // Real audit core under the exact options /run forwards for a foreign
  // detailed job admitted by checkbox: unperformed items surface through
  // the existing publicLookup scope surfaces, not a new schema.
  const settings = await loadPortfolioAuditSettings({ ...webCheckEnv });
  const report = await auditFromSettings(settings, () => Promise.resolve({}))(FOREIGN, {
    targetHosts: [FOREIGN_HOST], publicOnly: true, auditMode: 'detailed',
  });
  assert.equal(report.publicLookup, true);
  const model = buildAuditReportModel({ ...report });
  assert.equal(model.publicLookup, true);
  assert.match(model.intro, /範囲外/);
  assert.ok(model.outOfScope.length > 0);
  assert.ok(model.outOfScope.some((line) => line.includes('暗号方式')));
});

test('gate3: syntax guards survive; checks-only detailed resolves to the passive tier', async () => {
  const { handler, store } = consentRig({ allowPublicLookup: true });
  // IP literals and explicit ports stay refused even with the checkbox.
  for (const url of ['https://93.184.216.34/', `${FOREIGN_HOST}:8443`]) {
    const refused = await postDiagnosis(handler, { url, mode: 'simple', consent: '1' });
    assert.equal(refused.status, 400, url);
  }
  assert.deepEqual(await store.listAll(), []);
  // allowPublicChecks のみの構成でも外部ドメインの詳細は受動ティアに解決する
  // (2026-12-14 条件付き承認)。IP/ポートの構文ガードは上に残る。
  const checksOnly = consentRig({ allowPublicChecks: true });
  const admitted = await postDiagnosis(checksOnly.handler, { url: FOREIGN, mode: 'detailed', consent: '1' });
  assert.equal(admitted.status, 303);
  const [checksRecord] = await checksOnly.store.listAll();
  assert.ok(checksRecord);
  assert.equal(checksRecord.ownershipVerificationMethod, 'manual-review');
  assert.deepEqual(checksRecord.allowedDiagnosisKinds, ['passive-check']);
});

test('gate3: proof-verified coverage admits full detailed; passive-only coverage downgrades to passive', async () => {
  const verified = consentRig();
  await seedCoverage(verified.store);
  assert.equal((await postDiagnosis(verified.handler, { url: getOwnTarget(), mode: 'detailed' })).status, 303);

  const passiveOnly = consentRig();
  await seedCoverage(passiveOnly.store, {
    id: 'gate3-seed-2', ownershipVerificationMethod: 'manual-review',
  });
  const downgraded = await postDiagnosis(passiveOnly.handler, { url: getOwnTarget(), mode: 'detailed', consent: '1' });
  assert.equal(downgraded.status, 303);
  assert.equal((await postRun(passiveOnly.handler, jobIdOf(downgraded))).status, 303);
  assert.equal(passiveOnly.calls.length, 1);
  assert.equal(onlyCall(passiveOnly.calls).publicOnly, true);
  assert.equal(onlyCall(passiveOnly.calls).auditMode, 'detailed');
  // 既存の受動記録を再利用し、新規発行はしない。
  assert.equal((await passiveOnly.store.listAll()).length, 1);
});

test('gate3: checkbox does not substitute for DNS proof in the verified flow', async () => {
  const { handler, calls } = consentRig({
    allowPublicChecks: true,
    proofSecret: 'gate3-proof-secret',
    makeProofResolver: () => ({ resolveTxt() { return Promise.resolve([]); }, cancel() {} }),
  });
  // Checkbox admits the (passive-kind) job queue entry...
  const created = await postDiagnosis(handler, { url: FOREIGN, mode: 'verified', consent: '1' });
  assert.equal(created.status, 303);
  // ...but /run still demands the DNS TXT proof and never invokes the audit.
  assert.equal((await postRun(handler, jobIdOf(created))).status, 303);
  assert.equal((await getStatus(handler, jobIdOf(created))).state, 'failed');
  assert.equal(calls.length, 0);
});

// ---- Gate 4: single-flight + timeouts on the submission path ----

test('gate4: single-flight serializes queued submissions and runs server-side', async () => {
  let release: (() => void) | undefined;
  let entered: (() => void) | undefined;
  const gate = new Promise<void>((resolve) => { release = resolve; });
  const enteredPromise = new Promise<void>((resolve) => { entered = resolve; });
  const calls: AuditCallSnapshot[] = [];
  const { handler } = rig({}, async (target, options) => {
    calls.push(snapshot(target, options));
    entered?.();
    await gate;
    return okReport(target);
  });
  const first = await postDiagnosis(handler, { url: getOwnTarget(), mode: 'simple' });
  const second = await postDiagnosis(handler, { url: getOwnTarget(), mode: 'simple' });
  assert.equal(first.status, 303);
  assert.equal(second.status, 303);
  const runFirst = postRun(handler, jobIdOf(first));
  await enteredPromise; // first audit is now in flight; `running` is held

  // A second /run while one audit is in flight requeues (never fails),
  // and the audit is not re-entered concurrently.
  assert.equal((await postRun(handler, jobIdOf(second))).status, 303);
  assert.equal((await getStatus(handler, jobIdOf(second))).state, 'queued');
  assert.equal(calls.length, 1);

  // A fresh submission while running joins the queue instead of a 429.
  const third = await postDiagnosis(handler, { url: getOwnTarget(), mode: 'simple' });
  assert.equal(third.status, 303);
  assert.equal((await getStatus(handler, jobIdOf(third))).state, 'queued');

  release?.();
  assert.equal((await runFirst).status, 303);
  assert.equal((await getStatus(handler, jobIdOf(first))).state, 'completed');

  // Queued jobs start server-side in order once the start interval elapses.
  const settle = async (id: string): Promise<string | undefined> => {
    const deadline: number = Date.now() + 25_000;
    let state: string | undefined;
    while (Date.now() < deadline) {
      state = (await getStatus(handler, id)).state;
      if (state === 'completed' || state === 'failed') return state;
      await new Promise<void>((resolve) => { setTimeout(resolve, 100); });
    }
    return state;
  };
  assert.equal(await settle(jobIdOf(second)), 'completed');
  assert.equal(calls.length, 2);

  // A submission right after a start still queues behind the interval.
  const tooSoon = await postDiagnosis(handler, { url: getOwnTarget(), mode: 'simple' });
  assert.equal(tooSoon.status, 303);
  assert.equal((await getStatus(handler, jobIdOf(tooSoon))).state, 'queued');
  assert.equal(calls.length, 2);
});

test('gate4: oversized form bodies are cut off at the submission cap', async () => {
  const { handler, calls } = rig();
  const response = await postDiagnosis(handler, {
    url: getOwnTarget() + 'a'.repeat(4096), mode: 'simple',
  });
  assert.equal(response.status, 400);
  assert.equal(response.headers?.['Location'], undefined);
  assert.equal(calls.length, 0);
});

test('gate4: DNS proof lookup is deadline-bounded and fails closed', { timeout: 15000 }, async () => {
  const { handler, calls } = rig({
    allowPublicChecks: true,
    proofSecret: 'gate4-proof-secret',
    // Resolver that never answers; the 2500ms routes deadline must cut it off.
    makeProofResolver: () => ({ resolveTxt: () => new Promise<never>(() => {}), cancel() {} }),
  });
  const created = await postDiagnosis(handler, { url: FOREIGN, mode: 'verified' });
  assert.equal(created.status, 303);
  const started: number = Date.now();
  assert.equal((await postRun(handler, jobIdOf(created))).status, 303);
  const elapsed: number = Date.now() - started;
  assert.ok(elapsed >= 2000 && elapsed < 10000, `proof deadline elapsed=${String(elapsed)}ms`);
  assert.equal((await getStatus(handler, jobIdOf(created))).state, 'failed');
  assert.equal(calls.length, 0);
});

test('gate4: Web-Check and asset budgets carry per-tier timeouts (zero when off)', () => {
  assert.deepEqual(webCheckBudgetForMode('simple', false), { handlers: [], timeoutMs: 0, deadlineMs: 0 });
  assert.deepEqual(webCheckBudgetForMode(undefined, false), { handlers: [], timeoutMs: 0, deadlineMs: 0 });
  const pub = webCheckBudgetForMode('detailed', true);
  assert.equal(pub.timeoutMs, 3000);
  assert.equal(pub.deadlineMs, 15000);
  assert.ok(pub.handlers.length > 0 && pub.handlers.length < 13); // public subset only
  const own = webCheckBudgetForMode('detailed', false);
  assert.equal(own.timeoutMs, 8000);
  assert.equal(own.deadlineMs, 30000);
  assert.equal(own.handlers.length, 13);
});

test('gate1: detailed on a registered non-own host downgrades to passive tier with checkbox', async () => {
  // 登録済みだが自社ドメインではないホストで、公開検索が無い構成でも、チェックのみで
  // 受動ティア (public-detailed) として開始できる (2026-12-14 承認の一般公開方針)。
  // チェックが無ければ従来どおり拒否する。
  const { handler, calls, store } = consentRig({ allowedHosts: [getOwnHost(), 'registered.example'] });
  const denied = await postDiagnosis(handler, { url: 'registered.example', mode: 'detailed' });
  assert.equal(denied.status, 400);
  const created = await postDiagnosis(handler, { url: 'registered.example', mode: 'detailed', consent: '1' });
  assert.equal(created.status, 303);
  assert.equal((await postRun(handler, jobIdOf(created))).status, 303);
  assert.equal(calls.length, 1);
  assert.equal(onlyCall(calls).publicOnly, true);
  assert.equal(onlyCall(calls).auditMode, 'detailed');
  assert.deepEqual(onlyCall(calls).targetHosts, ['registered.example']);
  const [record] = await store.listAll();
  assert.ok(record);
  assert.equal(record.ownershipVerificationMethod, 'manual-review');
  assert.deepEqual(record.allowedDiagnosisKinds, ['passive-check']);
});







