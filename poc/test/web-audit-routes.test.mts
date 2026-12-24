import { getOwnHost, getOwnTarget } from '../src/own-host.mjs';
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { ACTOR_ROLES, createAuditRoutes, resolveActorRole } from '../src/web-audit-routes.mjs';
import type {
  AuditRequestLike,
  AuditResponseLike,
  AuditRouteHandler,
  CreateAuditRoutesOptions,
} from '../src/web-audit-routes.mjs';
import { createConsentStore } from '../src/web-consent-store.mjs';
import type { ConsentStore } from '../src/web-consent-store.mjs';
import { createConsentRecord, revokeConsent } from '../src/web-consent.mjs';
import type { ConsentRecord, DiagnosisKind, OwnershipVerificationMethod } from '../src/web-consent.mjs';
import { ConsentWatchError, createRecordConsentCheck, normalizeConsentCheckResult } from '../src/web-consent-watch.mjs';
import { isRecord } from '../src/web-types.mjs';

/** 診断実行モックが受け取るオプションのうち本テストが読む形。 */
interface AuditCallOptions {
  readonly consentRecord?: (() => Promise<ConsentRecord | null>) | undefined;
  readonly auditMode?: string | undefined;
  readonly publicOnly?: boolean | undefined;
}

type AuditFn = (target: string, options: AuditCallOptions) => Promise<unknown>;

type FormFields = Readonly<Record<string, string>> | [string, string][];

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

/**
 * 型に合わない設定で createAuditRoutes を呼ぶための境界。
 * 実行時の起動時検証を固定するテスト専用で、不正な引数は unknown のまま渡す。
 */
function createRoutesWithUnknownOptions(options: unknown): unknown {
  const result: unknown = Reflect.apply(createAuditRoutes, undefined, [options]);
  return result;
}

/** 型に合わない設定で resolveActorRole を呼ぶための境界。 */
function resolveRoleWithUnknown(owner: unknown, config?: unknown): unknown {
  const result: unknown = Reflect.apply(resolveActorRole, undefined, [owner, config]);
  return result;
}

/** テスト用レスポンスの1つ。書込みヘッダと本文を保持する。 */
class MockResponse implements AuditResponseLike {
  status: number | null = null;
  headers: Readonly<Record<string, string>> | null = null;
  body = '';
  writeHead(status: number, headers?: Readonly<Record<string, string>>): void {
    this.status = status;
    this.headers = headers ?? null;
  }
  /** setHeader 経由で付けられたヘッダ (Retry-After 等の検証用)。 */
  readonly setHeaders: Record<string, string> = {};
  setHeader(name: string, value: string): void {
    this.setHeaders[name] = value;
  }
  end(body?: string | Uint8Array): void {
    this.body = typeof body === 'string' ? body : '';
  }
}

function mockResponse(): MockResponse {
  return new MockResponse();
}

/** 保持しているヘッダを文字列として取り出す。 */
function headerValue(response: MockResponse, name: string): string {
  const value: string | undefined = response.headers?.[name];
  if (value === undefined) assert.fail(`header ${name} must be present`);
  return value;
}

/** Location ヘッダを文字列として取り出す。 */
function locationHeader(response: MockResponse): string {
  return headerValue(response, 'Location');
}

/** Location ヘッダを、無ければ undefined として取り出す。 */
function locationHeaderOrUndefined(response: MockResponse): string | undefined {
  return response.headers?.['Location'];
}

/** ジョブIDを取り出す（Location の末尾要素）。 */
function jobIdFrom(response: MockResponse): string {
  return requireDefined(locationHeader(response).split('/').pop(), 'job id');
}

/** JSON 本文をレコードとして取り出す。 */
function parseJsonRecord(body: string): Record<string, unknown> {
  const value: unknown = JSON.parse(body);
  if (!isRecord(value)) assert.fail('JSON response must be an object');
  return value;
}

/** ジョブ状態APIの state 欄を取り出す。 */
function jobState(body: string): unknown {
  return parseJsonRecord(body)['state'];
}

function sleep(ms: number): Promise<void> {
  return new Promise<void>((resolve) => { setTimeout(resolve, ms); });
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

const baseSettings: CreateAuditRoutesOptions = {
  origin: 'https://portfolio.example',
  allowedHosts: [getOwnHost()],
};
const fetchOk = (): Promise<Record<string, unknown>> => Promise.resolve({});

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
    ...baseSettings, inspectWebCheck: true, webCheck: { fetchChecks: (): Promise<unknown[]> => Promise.resolve([]) },
  }));
});

// Crawl budget cap pass-through (PORTFOLIO_AUDIT_CRAWL_MAX_PAGES ->
// routes crawlMaxPages -> createWebAudit): invalid values fail at
// startup through createWebAudit validation, like the Web-Check options
// above; 0 (kill switch) and clamp-sized values construct fine.
test('crawlMaxPages passes through createAuditRoutes into createWebAudit validation', () => {
  const invalidValues: readonly unknown[] = [-1, 1.5, Number.NaN, '3', null];
  for (const value of invalidValues) {
    assert.throws(() => { createRoutesWithUnknownOptions({
      ...baseSettings, inspectCrawl: true, crawlMaxPages: value,
    }); }, TypeError, String(value));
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
    audit: (): Promise<unknown> => Promise.resolve({ checks: [] }),
    inspectCrawl: true, crawlMaxPages: -1,
  }));
});

test('an injected audit bypasses forwarded Web-Check options, like every other flag', () => {
  assert.doesNotThrow(() => createAuditRoutes({
    ...baseSettings,
    audit: (): Promise<unknown> => Promise.resolve({ checks: [] }),
    inspectWebCheck: true, webCheckFetchJson: fetchOk, webCheckBaseUrl: 'https://example.com',
  }));
});

test('routes without Web-Check options still serve the dashboard', async () => {
  const handler = createAuditRoutes(baseSettings);
  const response = mockResponse();
  const handled = await handler(makeRequest('/', 'GET', {}, {}), response, 'owner');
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
  const response = mockResponse();
  const handled = await handler(request, response, 'owner');
  assert.equal(handled, true);
  assert.equal(response.status, 303);
  assert.match(locationHeader(response), /^\/results\/[0-9a-f-]{36}$/);
});

// ---- Consent supply (store configured; unset store keeps legacy admission) ----

/** 拒否ログで本テストが読む行の形。 */
interface DenialRow {
  readonly reason: string;
  readonly operator: string;
  readonly targetHost: string;
}

/** 拒否ログ1行を検証して取り出す。 */
function parseDenialRow(line: string): DenialRow {
  const value = parseJsonRecord(line);
  const reason: unknown = value['reason'];
  const operator: unknown = value['operator'];
  const targetHost: unknown = value['targetHost'];
  if (typeof reason !== 'string') assert.fail('denial reason must be a string');
  if (typeof operator !== 'string') assert.fail('denial operator must be a string');
  if (typeof targetHost !== 'string') assert.fail('denial targetHost must be a string');
  return { reason, operator, targetHost };
}

function consentRig(
  settings: Partial<CreateAuditRoutesOptions> = {},
  audit?: AuditFn,
): { handler: AuditRouteHandler; store: ConsentStore; denials: DenialRow[] } {
  let text: string | null = null;
  const denials: DenialRow[] = [];
  const store = createConsentStore({
    ledger: {
      read(): Promise<string | null> { return Promise.resolve(text); },
      write(value: string): Promise<void> {
        text = value;
        return Promise.resolve();
      },
    },
    denialLog: {
      appendLine(line: string): Promise<void> {
        denials.push(parseDenialRow(line));
        return Promise.resolve();
      },
    },
  });
  const handler = createAuditRoutes({
    ...baseSettings,
    consentStore: store,
    ...settings,
    ...(audit !== undefined ? { audit } : {}),
  });
  return { handler, store, denials };
}

async function postDiagnosis(
  handler: AuditRouteHandler,
  fields: FormFields,
  owner = 'owner',
  extraHeaders: Readonly<Record<string, string>> = {},
): Promise<MockResponse> {
  const form = new URLSearchParams(fields);
  const multiHeaders: Record<string, string[]> = {
    'content-type': ['application/x-www-form-urlencoded'],
    origin: ['https://portfolio.example'],
  };
  for (const [key, value] of Object.entries(extraHeaders)) multiHeaders[key] = [value];
  const request = makeRequest(
    '/diagnosis',
    'POST',
    { 'content-type': 'application/x-www-form-urlencoded', origin: 'https://portfolio.example', ...extraHeaders },
    multiHeaders,
    Buffer.from(form.toString()),
  );
  const response = mockResponse();
  await handler(request, response, owner);
  return response;
}

async function postRun(handler: AuditRouteHandler, id: string, owner = 'owner'): Promise<MockResponse> {
  const request = makeRequest(
    '/results/' + id + '/run',
    'POST',
    { origin: 'https://portfolio.example' },
    { origin: ['https://portfolio.example'] },
  );
  const response = mockResponse();
  await handler(request, response, owner);
  return response;
}

async function getJob(handler: AuditRouteHandler, id: string, owner = 'owner'): Promise<MockResponse> {
  const response = mockResponse();
  await handler(makeRequest('/results/' + id, 'GET', {}, {}), response, owner);
  return response;
}

interface OkCheck {
  readonly id: string;
  readonly title: string;
  readonly status: string;
  readonly evidence: string;
  readonly recommendation: string;
}

interface OkReport {
  readonly target: string;
  readonly observedAt: string;
  readonly httpStatus: number;
  readonly checks: readonly OkCheck[];
}

const okReport = (target: string): OkReport => ({
  target, observedAt: '2026-12-12T00:00:00Z', httpStatus: 200,
  checks: [{ id: 'hsts', title: 'HSTS', status: 'missing', evidence: 'なし', recommendation: '設定する' }],
});

test('invalid consent store or TTL configuration fails at startup', () => {
  assert.throws(() => { createRoutesWithUnknownOptions({ ...baseSettings, consentStore: {} }); }, TypeError);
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
  assert.equal(resolveRoleWithUnknown(undefined, config), 'user');
});

test('invalid actor role configuration fails at route construction', () => {
  assert.throws(() => { createRoutesWithUnknownOptions({ ...baseSettings, roleByOwner: { owner: 'superuser' } }); }, TypeError);
  assert.throws(() => { createRoutesWithUnknownOptions({ ...baseSettings, roleByOwner: { owner: 42 } }); }, TypeError);
  assert.throws(() => { createRoutesWithUnknownOptions({ ...baseSettings, roleByOwner: { owner: 'admin', other: '' } }); }, TypeError);
  assert.throws(() => { createRoutesWithUnknownOptions({ ...baseSettings, roleByOwner: null }); }, TypeError);
  assert.throws(() => { createRoutesWithUnknownOptions({ ...baseSettings, roleByOwner: ['admin'] }); }, TypeError);
  assert.throws(() => { resolveRoleWithUnknown('owner', { owner: 'superuser' }); }, TypeError);
  assert.doesNotThrow(() => createAuditRoutes({ ...baseSettings }));
  assert.doesNotThrow(() => createAuditRoutes({ ...baseSettings, roleByOwner: {} }));
  assert.doesNotThrow(() => createAuditRoutes({ ...baseSettings, roleByOwner: { owner: 'admin' } }));
});

test('dashboard checkbox carries name="consent" value="1" so browsers submit it', async () => {
  const handler = createAuditRoutes(baseSettings);
  const response = mockResponse();
  await handler(makeRequest('/', 'GET', {}, {}), response, 'owner');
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
  const record = requireDefined(records[0], 'consent record');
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
  const record = requireDefined((await store.listAll())[0], 'consent record');
  assert.equal(Date.parse(record.expiresAt) - Date.parse(record.consentedAt), 3600_000);
});

test('/run passes a per-call getter bound to the job consent record', async () => {
  let captured: AuditCallOptions | undefined;
  const { handler, store } = consentRig({}, (target, options) => {
    captured = options;
    return Promise.resolve(okReport(target));
  });
  await postDiagnosis(handler, { url: getOwnTarget(), mode: 'simple', consent: '1' });
  const id = jobIdFrom(await postDiagnosis(handler, { url: getOwnTarget(), mode: 'simple' }));
  assert.equal((await postRun(handler, id)).status, 303);
  const capturedOptions = requireDefined(captured, 'captured audit options');
  assert.equal(typeof capturedOptions.consentRecord, 'function');
  const getter = requireDefined(capturedOptions.consentRecord, 'consentRecord getter');
  const record = requireDefined((await store.listAll())[0], 'consent record');
  const fetched = requireNonNull(await getter(), 'fetched consent record');
  assert.equal(fetched.id, record.id);
});

test('revoke between admission and run fails the job with the consent message and a denial row', async () => {
  const audit = async (target: string, options: AuditCallOptions): Promise<unknown> => {
    const record = await requireDefined(options.consentRecord, 'consentRecord getter')();
    if (record === null || record.status !== 'active') {
      throw new ConsentWatchError('consent lost', { code: 'CONSENT_LOST', reason: 'revoked' });
    }
    return okReport(target);
  };
  const { handler, store, denials } = consentRig({}, audit);
  const created = await postDiagnosis(handler, { url: getOwnTarget(), mode: 'simple', consent: '1' });
  const id = jobIdFrom(created);
  const record = requireDefined((await store.listAll())[0], 'consent record');
  await store.revoke(record.id, { revokedAt: new Date().toISOString() });
  assert.equal((await postRun(handler, id)).status, 303);
  const job = await getJob(handler, id);
  assert.match(job.body, /同意の確認が取れなくなったため中止しました/);
  assert.equal(denials.length, 1);
  const denial = requireDefined(denials[0], 'denial row');
  assert.equal(denial.reason, 'revoked');
  assert.equal(denial.operator, 'owner');
  assert.equal(denial.targetHost, getOwnHost());
});

test('stale consent failure uses the consent message without a denial row', async () => {
  const audit = (): Promise<unknown> => Promise.reject(new ConsentWatchError('stale', { code: 'CONSENT_STALE', reason: 'stale' }));
  const { handler, denials } = consentRig({}, audit);
  const created = await postDiagnosis(handler, { url: getOwnTarget(), mode: 'simple', consent: '1' });
  const id = jobIdFrom(created);
  assert.equal((await postRun(handler, id)).status, 303);
  const job = await getJob(handler, id);
  assert.match(job.body, /同意の確認が取れなくなったため中止しました/);
  assert.deepEqual(denials, []);
});

// ---- Diagnosis-kind gate (W4-67): checkbox attestation is passive-only ----

/** seedCoverage で差し替え可能な欄（本テストの呼び出し側が使う範囲）。 */
interface SeedOverrides {
  readonly id?: string | undefined;
  readonly consentedAt?: string | undefined;
  readonly expiresAt?: string | undefined;
  readonly ownershipVerificationMethod?: OwnershipVerificationMethod | undefined;
  readonly allowedDiagnosisKinds?: readonly DiagnosisKind[] | undefined;
}

function seedCoverage(store: ConsentStore, overrides: SeedOverrides = {}): Promise<ConsentRecord> {
  return store.add(createConsentRecord({
    id: overrides.id ?? 'coverage-seed-1',
    targetHosts: [{ host: getOwnHost(), includeSubdomains: false }],
    consentedAt: overrides.consentedAt ?? '2020-01-01T00:00:00.000Z',
    expiresAt: overrides.expiresAt ?? '2030-01-01T00:00:00.000Z',
    consenterKind: 'site-owner',
    consenterId: 'owner',
    ownershipVerificationMethod: overrides.ownershipVerificationMethod ?? 'dns-txt',
    allowedDiagnosisKinds: overrides.allowedDiagnosisKinds ?? ['passive-check'],
  }));
}

test('checkbox + simple is admitted and records a passive-only attestation', async () => {
  const { handler, store } = consentRig();
  const created = await postDiagnosis(handler, { url: getOwnTarget(), mode: 'simple', consent: '1' });
  assert.equal(created.status, 303);
  assert.match(locationHeader(created), /^\/results\/[0-9a-f-]{36}$/);
  const records = await store.listAll();
  assert.equal(records.length, 1);
  assert.deepEqual(requireDefined(records[0], 'consent record').allowedDiagnosisKinds, ['passive-check']);
});

test('checkbox + detailed downgrades to the passive tier; without checkbox it is rejected with guidance', async () => {
  // 条件付き承認 (2026-12-14): チェックのみの詳細は受動ティアで受理し内部記録を作る。
  // チェックが無く所有権確認記録も無い場合は従来どおり案内付きで拒否する。
  const { handler, store } = consentRig();
  const admitted = await postDiagnosis(handler, { url: getOwnTarget(), mode: 'detailed', consent: '1' });
  assert.equal(admitted.status, 303);
  assert.ok(locationHeaderOrUndefined(admitted)?.startsWith('/results/') === true);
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
  assert.match(locationHeader(admitted), /^\/results\/[0-9a-f-]{36}$/);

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
  assert.equal(locationHeaderOrUndefined(denied), undefined);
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
  assert.match(locationHeader(admitted), /^\/results\/[0-9a-f-]{36}$/);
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
  assert.equal(locationHeaderOrUndefined(detailed), undefined);
  const noMode = await postDiagnosis(handler, { url: getOwnTarget() });
  assert.equal(noMode.status, 400);
  const simpleNoBox = await postDiagnosis(handler, { url: getOwnTarget(), mode: 'simple' });
  assert.equal(simpleNoBox.status, 400);
  assert.equal(locationHeaderOrUndefined(simpleNoBox), undefined);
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

interface CapturedRecordId {
  recordId: string | null;
}

function watchEnforcingAudit(captured: CapturedRecordId): AuditFn {
  return async (target, options) => {
    const record = await requireDefined(options.consentRecord, 'consentRecord getter')();
    captured.recordId = record?.id ?? null;
    const check = createRecordConsentCheck({
      record: () => record, host: getOwnHost(), diagnosisKind: 'passive-check',
    });
    const verdict = normalizeConsentCheckResult(await check({ nowMs: Date.now(), attempt: 0, host: getOwnHost() }));
    if (!verdict.ok) {
      throw new ConsentWatchError('consent lost', { code: 'CONSENT_LOST', reason: verdict.reason });
    }
    return okReport(target);
  };
}

test('header-only coverage is rejected at admission: no job, no new record, denial rows recorded (T-022)', async () => {
  const { handler, store, denials } = consentRig();
  await seedCoverage(store, {
    id: 'header-only-simple',
    allowedDiagnosisKinds: ['header-check'],
  });
  const rejected = await postDiagnosis(handler, { url: getOwnTarget(), mode: 'simple' });
  assert.equal(rejected.status, 400);
  assert.match(rejected.body, /点検の許可を得ていることを確認してください/);
  assert.equal(locationHeaderOrUndefined(rejected), undefined);
  // A ticked box does not bypass the existing non-passive coverage either.
  const withBox = await postDiagnosis(handler, { url: getOwnTarget(), mode: 'simple', consent: '1' });
  assert.equal(withBox.status, 400);
  assert.equal((await store.listAll()).length, 1);
  assert.equal(denials.length, 2, 'T-022: 同意拒否は理由付きで監査ログに残る');
});

test('mixed ledger: newest header-only record does not shadow the passive record; the job runs', async () => {
  const captured: CapturedRecordId = { recordId: null };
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
  const id = jobIdFrom(admitted);
  assert.equal((await postRun(handler, id)).status, 303);
  assert.equal(captured.recordId, 'passive-older');
  const job = await getJob(handler, id);
  assert.doesNotMatch(job.body, /同意の確認が取れなくなったため中止しました/);
  assert.deepEqual(denials, []);
});

test('verified detailed needs passive-check too: proof+passive admitted, proof+header-only rejected', async () => {
  const captured: CapturedRecordId = { recordId: null };
  const admittedRig = consentRig({}, watchEnforcingAudit(captured));
  await seedCoverage(admittedRig.store, {
    id: 'proof-passive',
    ownershipVerificationMethod: 'dns-txt',
    allowedDiagnosisKinds: ['passive-check', 'header-check'],
  });
  const admitted = await postDiagnosis(admittedRig.handler, { url: getOwnTarget(), mode: 'detailed' });
  assert.equal(admitted.status, 303);
  const id = jobIdFrom(admitted);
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
  assert.equal(locationHeaderOrUndefined(rejected), undefined);
  assert.equal(deniedRig.denials.length, 1, 'T-022: 詳細の同意拒否も監査ログに残る');
});

// ---- Error-state UX: failure copy stays truthful and leak-free ----

test('consent ledger failures are 503 with the retry message and no internal detail', async () => {
  const sentinel = 'LEDGER-SECRET-DETAIL';
  const loadFail = createAuditRoutes({
    ...baseSettings,
    consentStore: {
      loadByHost: (): Promise<readonly ConsentRecord[]> => Promise.reject(new Error(sentinel)),
      getById: (): Promise<ConsentRecord | null> => Promise.resolve(null),
      add: (): Promise<ConsentRecord> => Promise.reject(new Error(sentinel)),
    },
  });
  const loadResponse = await postDiagnosis(loadFail, { url: getOwnTarget(), consent: '1' });
  assert.equal(loadResponse.status, 503);
  assert.match(loadResponse.body, /同意台帳を確認できませんでした。少し時間をおいてお試しください。/);
  assert.ok(!loadResponse.body.includes(sentinel));

  const addFail = createAuditRoutes({
    ...baseSettings,
    consentStore: {
      loadByHost: (): Promise<readonly ConsentRecord[]> => Promise.resolve([]),
      getById: (): Promise<ConsentRecord | null> => Promise.resolve(null),
      add: (): Promise<ConsentRecord> => Promise.reject(new Error(sentinel)),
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
    audit: (): Promise<unknown> => Promise.reject(new Error(`${sentinel} at /srv/internal/secret.js:42`)),
  });
  const created = await postDiagnosis(handler, { url: getOwnTarget() });
  const id = jobIdFrom(created);
  assert.equal((await postRun(handler, id)).status, 303);
  const job = await getJob(handler, id);
  assert.match(job.body, /HTTPS 応答を確認できませんでした。時間をおいて再試行してください。/);
  assert.match(job.body, /点検し直す前に確認すること/);
  assert.ok(!job.body.includes(sentinel));
  assert.ok(!job.body.includes('/srv/internal/secret.js'));
  const status = await getJob(handler, `${id}/status`);
  assert.equal(jobState(status.body), 'failed');
  assert.ok(!status.body.includes(sentinel));
});

test('consent-watch failure shows the consent message without the watch detail or reason code', async () => {
  const sentinel = 'WATCH-SECRET-DETAIL';
  const handler = createAuditRoutes({
    ...baseSettings,
    audit: (): Promise<unknown> => Promise.reject(new ConsentWatchError(sentinel, { code: 'CONSENT_LOST', reason: 'revoked' })),
  });
  const created = await postDiagnosis(handler, { url: getOwnTarget() });
  const id = jobIdFrom(created);
  assert.equal((await postRun(handler, id)).status, 303);
  const job = await getJob(handler, id);
  assert.match(job.body, /同意の確認が取れなくなったため中止しました。管理者に許可を取り直してからお試しください。/);
  assert.ok(!job.body.includes(sentinel));
  assert.ok(!job.body.includes('CONSENT_LOST'));
});

test('busy admission queues server-side and runs after the interval (no 429)', async () => {
  let release: (() => void) | undefined;
  const gate = new Promise<void>((resolve) => {
    release = (): void => { resolve(undefined); };
  });
  const doRelease = (): void => { requireDefined(release, 'gate release')(); };
  const handler = createAuditRoutes({
    ...baseSettings,
    audit: async (target) => { await gate; return okReport(target); },
  });
  const created = await postDiagnosis(handler, { url: getOwnTarget() });
  const id = jobIdFrom(created);
  const running = postRun(handler, id);
  try {
    await sleep(30);
    const queued = await postDiagnosis(handler, { url: getOwnTarget() });
    assert.equal(queued.status, 303);
    const queuedId = jobIdFrom(queued);
    assert.equal(jobState((await getJob(handler, `${queuedId}/status`)).body), 'queued');
    doRelease();
    await running;
    // The queued job starts server-side once the start interval elapses.
    const deadline = Date.now() + 15_000;
    let state: unknown;
    while (Date.now() < deadline) {
      state = jobState((await getJob(handler, `${queuedId}/status`)).body);
      if (state === 'completed' || state === 'failed') break;
      await sleep(100);
    }
    assert.equal(state, 'completed');
  } finally {
    doRelease();
    await running;
  }
});

// ---- Aborted reports must not end completed (R17-02) ----

test('an aborted (partial) report ends failed, shows the aborted message, and serves no PDF or HTML', async () => {
  const handler = createAuditRoutes({
    ...baseSettings,
    audit: (target) => Promise.resolve({ ...okReport(target), aborted: true }),
  });
  const created = await postDiagnosis(handler, { url: getOwnTarget() });
  const id = jobIdFrom(created);
  assert.equal((await postRun(handler, id)).status, 303);

  const status = await getJob(handler, `${id}/status`);
  assert.equal(jobState(status.body), 'failed');

  const job = await getJob(handler, id);
  assert.match(job.body, /診断が中断されたため、結果を完了できませんでした。時間をおいて最初からお試しください。/);
  assert.doesNotMatch(job.body, /PDF をダウンロード/u);

  for (const artifact of ['report.pdf', 'report.html']) {
    const res = mockResponse();
    await handler(makeRequest(`/results/${id}/${artifact}`, 'GET', {}, {}), res, 'owner');
    assert.equal(res.status, 404, artifact);
  }
});

test('a non-aborted report still ends completed and serves its PDF (R17-02 control)', async () => {
  const handler = createAuditRoutes({
    ...baseSettings,
    audit: (target) => Promise.resolve(okReport(target)),
  });
  const created = await postDiagnosis(handler, { url: getOwnTarget() });
  const id = jobIdFrom(created);
  assert.equal((await postRun(handler, id)).status, 303);
  assert.equal(jobState((await getJob(handler, `${id}/status`)).body), 'completed');
  const pdf = mockResponse();
  await handler(makeRequest(`/results/${id}/report.pdf`, 'GET', {}, {}), pdf, 'owner');
  assert.equal(pdf.status, 200);
  assert.equal(headerValue(pdf, 'Content-Type'), 'application/pdf');
});

// ---- Entry URL normalizer (UX-F1, UX249 row 5): one grammar for every mode ----
// Accepted forms normalize to the https root before mode dispatch: trim,
// scheme-less input gains https://, IDN becomes punycode, host case folds,
// path/query/fragment drop. Ports (other than the URL-default), credentials,
// IP literals, single-label and trailing-dot hosts stay refused, and the
// registered allowlist still applies when no public flag is configured.

interface AuditCall {
  readonly target: string;
  readonly options: AuditCallOptions;
}

interface NormalizeRig {
  readonly handler: AuditRouteHandler;
  readonly calls: AuditCall[];
}

function normalizeRig(settings: Partial<CreateAuditRoutesOptions> = {}): NormalizeRig {
  const calls: AuditCall[] = [];
  const handler = createAuditRoutes({
    ...baseSettings,
    ...settings,
    audit: (target, options) => {
      calls.push({ target, options });
      return Promise.resolve(okReport(target));
    },
  });
  return { handler, calls };
}

async function admittedCall(rig: NormalizeRig, fields: FormFields): Promise<AuditCall> {
  const created = await postDiagnosis(rig.handler, fields);
  assert.equal(created.status, 303, JSON.stringify(fields));
  const id = jobIdFrom(created);
  assert.equal((await postRun(rig.handler, id)).status, 303, JSON.stringify(fields));
  assert.equal(rig.calls.length, 1, JSON.stringify(fields));
  return requireDefined(rig.calls[0], 'audit call');
}

async function refusedAdmission(rig: NormalizeRig, fields: FormFields): Promise<MockResponse> {
  const refused = await postDiagnosis(rig.handler, fields);
  assert.equal(refused.status, 400, JSON.stringify(fields));
  assert.equal(locationHeaderOrUndefined(refused), undefined, JSON.stringify(fields));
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
  const cases: readonly (readonly [string, string])[] = [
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

// ---- T-001/T-019〜T-026 (routes resilience fix) ----

async function postCancel(handler: AuditRouteHandler, id: string, owner = 'owner'): Promise<MockResponse> {
  const request = makeRequest(
    '/results/' + id + '/cancel',
    'POST',
    { origin: 'https://portfolio.example' },
    { origin: ['https://portfolio.example'] },
  );
  const response = mockResponse();
  await handler(request, response, owner);
  return response;
}

async function getStatus(handler: AuditRouteHandler, id: string, owner = 'owner'): Promise<MockResponse> {
  const response = mockResponse();
  await handler(makeRequest('/results/' + id + '/status', 'GET', {}, {}), response, owner);
  return response;
}

const neverSettles = (): Promise<unknown> => new Promise<unknown>(() => { /* signal を無視する部品の模倣 */ });

test('T-001: publicAccess without a consent store fails at startup', () => {
  assert.throws(() => createAuditRoutes({ ...baseSettings, publicAccess: true }), /consent store/);
  const { store } = consentRig();
  assert.doesNotThrow(() => createAuditRoutes({ ...baseSettings, publicAccess: true, consentStore: store }));
  assert.doesNotThrow(() => createAuditRoutes(baseSettings));
});

test('T-021: kill switch refuses admission with 503 while suspended', async () => {
  const { handler } = consentRig({ diagnosticSuspended: () => true }, neverSettles);
  const created = await postDiagnosis(handler, { url: getOwnTarget(), mode: 'simple', consent: '1' });
  assert.equal(created.status, 503);
  assert.match(created.body, /停止中です/);
  assert.equal(created.setHeaders['Retry-After'], '60');
});

test('T-021: cancel of a queued job fails it immediately', async () => {
  const { handler } = consentRig({ auditIntervalMs: 60_000 }, neverSettles);
  const created = await postDiagnosis(handler, { url: getOwnTarget(), mode: 'simple', consent: '1' });
  assert.equal(created.status, 303);
  const id = jobIdFrom(created);
  const cancelled = await postCancel(handler, id);
  assert.equal(cancelled.status, 303);
  const status = await getStatus(handler, id);
  assert.equal(jobState(status.body), 'failed');
  const job = await getJob(handler, id);
  assert.match(job.body, /キャンセルされました/);
});

test('T-021: cancel of a running job aborts a signal-ignoring audit via the race', async () => {
  const { handler } = consentRig({ auditIntervalMs: 0 }, neverSettles);
  const created = await postDiagnosis(handler, { url: getOwnTarget(), mode: 'simple', consent: '1' });
  const id = jobIdFrom(created);
  const running2 = postRun(handler, id);
  await sleep(50);
  await postCancel(handler, id);
  await running2;
  const status = await getStatus(handler, id);
  assert.equal(jobState(status.body), 'failed');
  const job = await getJob(handler, id);
  assert.match(job.body, /キャンセルされました/);
});

test('T-023: job deadline fails a signal-ignoring audit and frees the slot', async () => {
  const { handler } = consentRig({ auditIntervalMs: 0, jobDeadlineMs: 1000 }, neverSettles);
  const created = await postDiagnosis(handler, { url: getOwnTarget(), mode: 'simple', consent: '1' });
  const id = jobIdFrom(created);
  await postRun(handler, id);
  const status = await getStatus(handler, id);
  assert.equal(jobState(status.body), 'failed');
  const job = await getJob(handler, id);
  assert.match(job.body, /上限に達したため失敗しました/);
});

test('T-020: retries honour the start interval before the next attempt', async () => {
  let calls = 0;
  const audit: AuditFn = (target: string) => {
    calls += 1;
    return calls === 1 ? Promise.reject(new Error('transient boom')) : Promise.resolve(okReport(target));
  };
  const { handler } = consentRig({ auditIntervalMs: 300 }, audit);
  const created = await postDiagnosis(handler, { url: getOwnTarget(), mode: 'simple', consent: '1' });
  const id = jobIdFrom(created);
  const startedAt = Date.now();
  await postRun(handler, id);
  const elapsed = Date.now() - startedAt;
  assert.equal(calls, 2, 'one transient failure then success');
  assert.ok(elapsed >= 250, `retry waited out the start interval (elapsed ${String(elapsed)}ms)`);
  const status = await getStatus(handler, id);
  assert.equal(jobState(status.body), 'completed');
});

test('T-026: duplicate submission while queued reuses the same job', async () => {
  const { handler } = consentRig({ auditIntervalMs: 60_000 }, neverSettles);
  const fields = { url: getOwnTarget(), mode: 'simple', consent: '1' };
  const first = await postDiagnosis(handler, fields, 'owner', { 'idempotency-key': 'dup-submission-1' });
  const second = await postDiagnosis(handler, fields, 'owner', { 'idempotency-key': 'dup-submission-1' });
  assert.equal(first.status, 303);
  assert.equal(second.status, 303);
  assert.equal(jobIdFrom(second), jobIdFrom(first), 'second submission redirects to the existing job');
});

// 再監査是正: 同じ冪等性キーを別対象に使い回すと 409（静かに初回へ寄せない）。
test('T-026: idempotency key reused for a different target returns 409', async () => {
  const { handler } = consentRig({ auditIntervalMs: 60_000, allowedHosts: [getOwnHost(), 'other.example'] }, neverSettles);
  const first = await postDiagnosis(handler, { url: getOwnTarget(), mode: 'simple', consent: '1' }, 'owner', { 'idempotency-key': 'dup-submission-2' });
  assert.equal(first.status, 303);
  const conflict = await postDiagnosis(handler, { url: 'https://other.example/', mode: 'simple', consent: '1' }, 'owner', { 'idempotency-key': 'dup-submission-2' });
  assert.equal(conflict.status, 409);
});

test('T-019: authenticated owner active-job quota returns 429 with Retry-After', async () => {
  const { handler } = consentRig({ auditIntervalMs: 0 }, neverSettles);
  const ownBase = getOwnTarget().replace(/\/$/, '');
  for (const path of ['/a', '/b', '/c', '/d']) {
    const created = await postDiagnosis(handler, { url: ownBase + path, mode: 'simple', consent: '1' });
    assert.equal(created.status, 303, `admission for ${path} within quota`);
  }
  const fifth = await postDiagnosis(handler, { url: ownBase + '/e', mode: 'simple', consent: '1' });
  assert.equal(fifth.status, 429);
  assert.equal(fifth.setHeaders['Retry-After'], '60');
});

test('T-002: status exposes verificationLevel (attestation vs none)', async () => {
  const { handler } = consentRig();
  const created = await postDiagnosis(handler, { url: getOwnTarget(), mode: 'simple', consent: '1' });
  const id = jobIdFrom(created);
  const status = await getStatus(handler, id);
  assert.equal(parseJsonRecord(status.body)['verificationLevel'], 'attestation');

  const bare = createAuditRoutes({ ...baseSettings, audit: (): Promise<unknown> => Promise.resolve({ checks: [] }) });
  const bareCreated = await postDiagnosis(bare, { url: getOwnTarget() });
  const bareStatus = await getStatus(bare, jobIdFrom(bareCreated));
  assert.equal(parseJsonRecord(bareStatus.body)['verificationLevel'], 'none');
});

test('T-022: successful diagnosis appends an audit-history entry when the sink exists', async () => {
  let text: string | null = null;
  const auditLines: string[] = [];
  const store = createConsentStore({
    ledger: {
      read(): Promise<string | null> { return Promise.resolve(text); },
      write(value: string): Promise<void> { text = value; return Promise.resolve(); },
    },
    denialLog: { appendLine(): Promise<void> { return Promise.resolve(); } },
    auditHistory: {
      appendLine(line: string): Promise<void> { auditLines.push(line); return Promise.resolve(); },
    },
  });
  const handler = createAuditRoutes({
    ...baseSettings,
    consentStore: store,
    auditIntervalMs: 0,
    audit: (target: string) => Promise.resolve(okReport(target)),
  });
  const created = await postDiagnosis(handler, { url: getOwnTarget(), mode: 'simple', consent: '1' });
  const id = jobIdFrom(created);
  await postRun(handler, id);
  const status = await getStatus(handler, id);
  assert.equal(jobState(status.body), 'completed');
  assert.equal(auditLines.length, 1, 'one audit-history row for the completed diagnosis');
  const row = parseJsonRecord(requireDefined(auditLines[0], 'audit line'));
  assert.equal(row['targetHost'], getOwnHost());
  assert.equal(row['resultSummaryRef'], 'job:' + id);
});

test('T-022: kind-mismatch consent refusal leaves a diagnosis-kind-not-allowed denial row', async () => {
  const { handler, store, denials } = consentRig();
  await seedCoverage(store, { ownershipVerificationMethod: 'manual-review', allowedDiagnosisKinds: ['passive-check'] });
  const refused = await postDiagnosis(handler, { url: getOwnTarget(), mode: 'detailed' });
  assert.equal(refused.status, 400);
  assert.equal(denials.length, 1);
  assert.equal(requireDefined(denials[0], 'denial row').reason, 'diagnosis-kind-not-allowed');
});
