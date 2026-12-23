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
// Run: SECURI_OWN_HOST=example.test node --test test/spec-v3-matrix.test.mts
import { getOwnHost, getOwnTarget } from '../src/own-host.mjs';
import assert from 'node:assert/strict';
import { createHmac, randomUUID } from 'node:crypto';
import { test } from 'node:test';
import { createAuditRoutes } from '../src/web-audit-routes.mjs';
import type {
  ActorRole,
  AuditRequestLike,
  AuditResponseLike,
  AuditRouteHandler,
  CreateAuditRoutesOptions,
} from '../src/web-audit-routes.mjs';
import { createWebAudit } from '../src/web-audit.mjs';
import type { WebAuditFn } from '../src/web-audit.mjs';
import { createConsentStore } from '../src/web-consent-store.mjs';
import type { ConsentStore } from '../src/web-consent-store.mjs';
import { createConsentRecord } from '../src/web-consent.mjs';
import type { ConsentRecord } from '../src/web-consent.mjs';
import { isRecord } from '../src/web-types.mjs';
import type { RunPassiveAuditOptions } from '../src/web-passive.mjs';

const ORIGIN = 'https://portfolio.example';
const baseSettings: CreateAuditRoutesOptions = { origin: ORIGIN, allowedHosts: [getOwnHost()] };

/** 診断実行モックが受け取るオプションのうち本テストが読む形。 */
interface AuditCallOptions {
  readonly consentRecord?: (() => Promise<ConsentRecord | null>) | undefined;
  readonly auditMode?: string | undefined;
  readonly publicOnly?: boolean | undefined;
}

type AuditFn = (target: string, options: AuditCallOptions) => Promise<unknown>;

interface AuditCall {
  readonly target: string;
  readonly options: AuditCallOptions;
}

/** 拒否ログで本テストが読む行の形。 */
interface DenialRow {
  readonly reason: string;
  readonly operator: string;
  readonly targetHost: string;
}

type FormFields = Readonly<Record<string, string>>;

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

/** Buffer のはずの値を表明付きで取り出す。 */
function requireBuffer(value: unknown, label: string): Buffer {
  if (!Buffer.isBuffer(value)) assert.fail(`${label} must be a Buffer`);
  return value;
}

/** JSON 本文をレコードとして取り出す。 */
function parseJsonRecord(body: string): Record<string, unknown> {
  const value: unknown = JSON.parse(body);
  if (!isRecord(value)) assert.fail('JSON response must be an object');
  return value;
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

class MockResponse implements AuditResponseLike {
  status: number | null = null;
  headers: Readonly<Record<string, string>> | null = null;
  readonly sentHeaders: Record<string, string> = {};
  body: string | Uint8Array | null = null;
  writeHead(status: number, headers?: Readonly<Record<string, string>>): void {
    this.status = status;
    this.headers = headers ?? null;
  }
  setHeader(name: string, value: string): void {
    this.sentHeaders[name] = value;
  }
  end(body?: string | Uint8Array): void {
    this.body = body ?? '';
  }
}

function mockResponse(): MockResponse {
  return new MockResponse();
}

/** 保持しているヘッダを文字列として取り出す。 */
function headerValue(response: MockResponse, name: string): string {
  const headers = requireNonNull(response.headers, 'response headers');
  const value: string | undefined = headers[name];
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

/** 本文が文字列のはずのレスポンスから文字列を取り出す。 */
function bodyString(response: MockResponse): string {
  const body: string | Uint8Array | null = response.body;
  if (typeof body !== 'string') assert.fail('response body must be a string');
  return body;
}

/** 状態APIの state 欄を取り出す。 */
function statusState(response: MockResponse): unknown {
  return parseJsonRecord(bodyString(response))['state'];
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

/**
 * 型に合わない owner (null / undefined) で handler を呼ぶ境界。
 * 匿名・他人所有者の 404 を固定するテスト専用で、owner は unknown のまま渡す。
 */
async function invokeHandlerWithUnknownOwner(
  handler: AuditRouteHandler,
  request: AuditRequestLike,
  response: AuditResponseLike,
  owner: unknown,
): Promise<boolean> {
  const result: unknown = Reflect.apply(handler, undefined, [request, response, owner]);
  if (!(result instanceof Promise)) assert.fail('handler must return a Promise');
  const value: unknown = await result;
  if (typeof value !== 'boolean') assert.fail('handler must return a boolean');
  return value;
}

async function dispatch(
  handler: AuditRouteHandler,
  request: AuditRequestLike,
  response: MockResponse,
  owner: string | null,
): Promise<void> {
  if (owner === null) {
    await invokeHandlerWithUnknownOwner(handler, request, response, null);
    return;
  }
  await handler(request, response, owner);
}

function rig(
  settings: Partial<CreateAuditRoutesOptions> = {},
  audit?: AuditFn,
): { handler: AuditRouteHandler; calls: AuditCall[] } {
  const calls: AuditCall[] = [];
  const handler = createAuditRoutes({
    ...baseSettings, ...settings,
    ...(audit !== undefined ? { audit } : {
      audit: (target: string, options: AuditCallOptions): Promise<unknown> => {
        calls.push({ target, options });
        return Promise.resolve(okReport(target));
      },
    }),
  });
  return { handler, calls };
}

function consentRig(
  settings: Partial<CreateAuditRoutesOptions> = {},
  audit?: WebAuditFn,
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
  const handler = createAuditRoutes({ ...baseSettings, consentStore: store, ...settings, ...(audit !== undefined ? { audit } : {}) });
  return { handler, store, denials };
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

async function postDiagnosis(
  handler: AuditRouteHandler,
  fields: FormFields,
  owner: string | null = 'owner',
): Promise<MockResponse> {
  const form = new URLSearchParams(fields);
  const request = makeRequest(
    '/diagnosis',
    'POST',
    { 'content-type': 'application/x-www-form-urlencoded', origin: ORIGIN },
    {
      'content-type': ['application/x-www-form-urlencoded'],
      origin: [ORIGIN],
    },
    Buffer.from(form.toString()),
  );
  const response = mockResponse();
  await dispatch(handler, request, response, owner);
  return response;
}

async function postRun(
  handler: AuditRouteHandler,
  id: string,
  owner: string | null = 'owner',
): Promise<MockResponse> {
  const request = makeRequest(
    '/results/' + id + '/run',
    'POST',
    { origin: ORIGIN },
    { origin: [ORIGIN] },
  );
  const response = mockResponse();
  await dispatch(handler, request, response, owner);
  return response;
}

async function getPath(
  handler: AuditRouteHandler,
  path: string,
  owner: string | null = 'owner',
  method: string = 'GET',
): Promise<MockResponse> {
  const response = mockResponse();
  await dispatch(handler, makeRequest(path, method, {}, {}), response, owner);
  return response;
}

function jobIdOf(response: MockResponse): string {
  return requireDefined(locationHeader(response).split('/').pop(), 'job id');
}
const bodyText = (response: MockResponse): string => (Buffer.isBuffer(response.body) ? response.body.toString('utf8') : String(response.body ?? ''));
const sleep = (ms: number): Promise<void> => new Promise<void>((resolve) => { setTimeout(resolve, ms); });

/** transport モックの url（実行時は文字列）を文字列として取り出す。 */
function urlString(url: unknown): string {
  if (typeof url !== 'string') throw new Error('transport url must be a string');
  return url;
}

/** seedRecord で差し替え可能な欄（本ファイルの呼び出し側が使う範囲）。 */
interface SeedOverrides {
  readonly consentedAt?: string | undefined;
  readonly expiresAt?: string | undefined;
  readonly consenterId?: string | undefined;
}

function seedRecord(store: ConsentStore, overrides: SeedOverrides = {}): Promise<ConsentRecord> {
  const now = Date.now();
  return store.add(createConsentRecord({
    id: 'matrix-seed-1',
    targetHosts: [{ host: getOwnHost(), includeSubdomains: false }],
    consentedAt: overrides.consentedAt ?? new Date(now - 3600_000).toISOString(),
    expiresAt: overrides.expiresAt ?? new Date(now + 3600_000).toISOString(),
    consenterKind: 'site-owner',
    consenterId: overrides.consenterId ?? 'owner',
    ownershipVerificationMethod: 'dns-txt',
    allowedDiagnosisKinds: ['passive-check'],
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
  const pdfBefore = requireBuffer((await getPath(handler, `/results/${id}/report.pdf`)).body, 'pdfBefore');
  assert.ok(pdfBefore.subarray(0, 5).toString() === '%PDF-');
  // Progress-script retries / double submits hit /run again on the same job.
  for (let attempt = 0; attempt < 2; attempt += 1) {
    const retry = await postRun(handler, id);
    assert.equal(retry.status, 303);
    assert.equal(locationHeader(retry), '/results/' + id);
  }
  assert.equal(calls.length, 1, 'audit must run exactly once per job');
  assert.equal(statusState(await getPath(handler, `/results/${id}/status`)), 'completed');
  const pdfAfter = requireBuffer((await getPath(handler, `/results/${id}/report.pdf`)).body, 'pdfAfter');
  assert.ok(pdfBefore.equals(pdfAfter), 'same snapshot PDF after duplicate /run');
});

test('T09: duplicate /run while running does not re-enter the audit', async () => {
  let release: () => void = (): void => { /* gate は Promise 実行子で直ちに差し替えられる。 */ };
  let entered: () => void = (): void => { /* enteredPromise の解決子で直ちに差し替えられる。 */ };
  const gate = new Promise<void>((resolve) => { release = resolve; });
  const enteredPromise = new Promise<void>((resolve) => { entered = resolve; });
  const calls: AuditCall[] = [];
  const { handler } = rig({}, async (target: string, options: AuditCallOptions): Promise<unknown> => {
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
  assert.equal(locationHeader(duplicate), '/results/' + id);
  assert.equal(calls.length, 1);
  release();
  assert.equal((await firstRun).status, 303);
  assert.equal(calls.length, 1);
  assert.equal(statusState(await getPath(handler, `/results/${id}/status`)), 'completed');
});

test('T09: a failed job is terminal for /run (retry does not re-execute)', async () => {
  let calls = 0;
  const { handler } = rig({}, (): Promise<unknown> => { calls += 1; return Promise.reject(new Error('boom')); });
  const created = await postDiagnosis(handler, { url: getOwnTarget(), mode: 'simple' });
  const id = jobIdOf(created);
  assert.equal((await postRun(handler, id)).status, 303);
  assert.equal(statusState(await getPath(handler, `/results/${id}/status`)), 'failed');
  const retry = await postRun(handler, id);
  assert.equal(retry.status, 303);
  assert.equal(locationHeader(retry), '/results/' + id);
  assert.equal(calls, 3, 'transient failures get bounded retries (1+2), then failed jobs must not silently re-run; a new diagnosis is required');
  assert.equal(statusState(await getPath(handler, `/results/${id}/status`)), 'failed');
});

// ---- T09/T03: consent revoked mid-run (real audit, stub transport) ----

test('T09/T03: consent revoked mid-run stops all further fetches and fails the job', async () => {
  const counts = { transport: 0, dns: 0, mail: 0 };
  let revokeRecord: () => Promise<unknown> = (): Promise<void> => Promise.resolve();
  const audit = createWebAudit({
    allowedHosts: [getOwnHost()],
    consentIntervalMs: 10,
    async transport(url: unknown, options: RunPassiveAuditOptions = {}) {
      counts.transport += 1;
      await revokeRecord();
      await sleep(250); // let watch ticks observe the revocation mid-flight
      options.onAddress?.('93.184.216.34');
      options.onHtml?.('<script src="/app.js"></script>', { upgradeInsecureRequests: null });
      return { target: urlString(url), observedAt: '2026-12-12T00:00:00Z', httpStatus: 200, checks: [] };
    },
    dns() { counts.dns += 1; return Promise.resolve([]); },
    mail() { counts.mail += 1; return Promise.resolve([]); },
  });
  const { handler, store, denials } = consentRig({}, audit);
  const created = await postDiagnosis(handler, { url: getOwnTarget(), mode: 'simple', consent: '1' });
  assert.equal(created.status, 303);
  const id = jobIdOf(created);
  const record = requireDefined((await store.listAll())[0], 'consent record');
  revokeRecord = (): Promise<ConsentRecord> => store.revoke(record.id, { revokedAt: new Date().toISOString() });
  assert.equal((await postRun(handler, id)).status, 303);
  assert.equal(statusState(await getPath(handler, `/results/${id}/status`)), 'failed');
  assert.match(bodyText(await getPath(handler, `/results/${id}`)), /同意の確認が取れなくなったため中止しました/);
  assert.equal(counts.transport, 1);
  assert.equal(counts.dns, 0, 'no DNS fetch after consent loss');
  assert.equal(counts.mail, 0, 'no mail fetch after consent loss');
  assert.equal(denials.length, 1);
  const denial = requireDefined(denials[0], 'denial log row');
  assert.equal(denial.reason, 'revoked');
  assert.equal(denial.operator, 'owner');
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
  const pdfBefore = requireBuffer((await getPath(handler, `/results/${id}/report.pdf`)).body, 'pdfBefore');

  const missing = await getPath(handler, `/results/${randomUUID()}`, 'other');
  assert.equal(missing.status, 404);
  // A missing session identity must not fall through to the owner view.
  // (getPath defaults undefined -> 'owner', so pass it to the handler directly.)
  const anonymous = mockResponse();
  await invokeHandlerWithUnknownOwner(
    handler,
    makeRequest(`/results/${id}`, 'GET', {}, {}),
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
  const pdfAfter = requireBuffer((await getPath(handler, `/results/${id}/report.pdf`)).body, 'pdfAfter');
  assert.ok(pdfBefore.equals(pdfAfter));
  assert.equal(statusState(await getPath(handler, `/results/${id}/status`)), 'completed');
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
  assert.equal(statusState(await getPath(handler, `/results/${id}/status`)), 'completed');
});

test('roles do not widen consent gates: admin detailed downgrades to passive tier without proof coverage', async () => {
  // 条件付き承認 (2026-12-14): ロールでは範囲を広げない。所有権確認記録が無いため
  // 詳細は受動ティアに降格し (303)、深い確認は実行しない。
  const { handler, store } = consentRig({ roleByOwner: { boss: 'admin' } });
  const detailed = await postDiagnosis(handler, { url: getOwnTarget(), mode: 'detailed', consent: '1' }, 'boss');
  assert.equal(detailed.status, 303);
  // A checkbox record for the admin is still an authorized-agent attestation.
  assert.equal((await postDiagnosis(handler, { url: getOwnTarget(), mode: 'simple', consent: '1' }, 'boss')).status, 303);
  const record = requireDefined((await store.listAll())[0], 'consent record');
  assert.equal(record.consenterKind, 'authorized-agent');
  assert.equal(record.consenterId, 'boss');
  assert.equal(record.ownershipVerificationMethod, 'manual-review');
  assert.deepEqual(record.allowedDiagnosisKinds, ['passive-check']);
});

test('roles never alter proof outcomes: verified /run still needs the owner-bound TXT proof under a role map', async () => {
  const proofSecret = 'spec-v3-role-proof-secret';
  const proofValueFor = (owner: string): string => 'securi='
    + createHmac('sha256', proofSecret).update(JSON.stringify([getOwnHost(), owner])).digest('hex');
  const roleByOwner: Readonly<Record<string, ActorRole>> = { boss: 'admin', diag: 'operator' };

  async function verifiedJob(input: {
    readonly settings: Partial<CreateAuditRoutesOptions>;
    readonly owner: string;
    readonly txtRecords: readonly (readonly string[])[];
  }): Promise<{ handler: AuditRouteHandler; calls: AuditCall[]; id: string; status: Record<string, unknown> }> {
    const { settings, owner, txtRecords } = input;
    const { handler, calls } = rig({
      allowPublicChecks: true,
      proofSecret,
      makeProofResolver: () => ({
        cancel(): void { /* 同期フェイクのため中断処理は無い。 */ },
        resolveTxt(): Promise<readonly (readonly string[])[]> { return Promise.resolve(txtRecords); },
      }),
      ...settings,
    });
    const created = await postDiagnosis(handler, { url: getOwnTarget(), mode: 'verified' }, owner);
    assert.equal(created.status, 303);
    const id = jobIdOf(created);
    assert.equal((await postRun(handler, id, owner)).status, 303);
    const status = parseJsonRecord(bodyString(await getPath(handler, `/results/${id}/status`, owner)));
    return { handler, calls, id, status };
  }

  // Admin/operator owners without TXT proof are still denied at /run.
  for (const owner of ['boss', 'diag']) {
    const denied = await verifiedJob({ settings: { roleByOwner }, owner, txtRecords: [] });
    assert.equal(denied.status['state'], 'failed', owner);
    assert.equal(denied.calls.length, 0, owner);
    assert.match(bodyText(await getPath(denied.handler, `/results/${denied.id}`, owner)), /DNS TXT/);
  }
  // A proof bound to another owner does not satisfy this owner's /run.
  const foreign = await verifiedJob({
    settings: { roleByOwner }, owner: 'boss', txtRecords: [[proofValueFor('diag')]],
  });
  assert.equal(foreign.status['state'], 'failed');
  assert.equal(foreign.calls.length, 0);
  // The owner's own valid proof still completes under a role map...
  const admitted = await verifiedJob({
    settings: { roleByOwner }, owner: 'boss', txtRecords: [[proofValueFor('boss')]],
  });
  assert.equal(admitted.status['state'], 'completed');
  assert.equal(admitted.calls.length, 1);
  // ...exactly as without any role map.
  const plain = await verifiedJob({ settings: {}, owner: 'owner', txtRecords: [[proofValueFor('owner')]] });
  assert.equal(plain.status['state'], 'completed');
  assert.equal(plain.calls.length, 1);
});

// ---- T03 本格診断の権限: store-fixture admission states ----

test('T11/T03: another owner\'s verified coverage admits neither detailed nor checkbox-free simple', async () => {
  const { handler, store } = consentRig();
  await seedRecord(store, { consenterId: 'other' });
  const detailed = await postDiagnosis(handler, { url: getOwnTarget(), mode: 'detailed' }, 'owner');
  assert.equal(detailed.status, 400);
  assert.equal(locationHeaderOrUndefined(detailed), undefined);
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
  assert.ok(locationHeaderOrUndefined(detailed)?.startsWith('/results/') === true);
  const records = await store.listAll();
  assert.equal(records.length, 2);
  const fresh = requireDefined(records.find((record) => record.id !== seeded.id), 'fresh record');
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
  assert.ok(locationHeaderOrUndefined(detailed)?.startsWith('/results/') === true);
  const records = await store.listAll();
  assert.equal(records.length, 2, 'checkbox on detailed creates a fresh passive record for the passive tier');
  const fresh = requireDefined(records.find((record) => record.id !== 'consent-seed-1') ?? records[1], 'fresh record');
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
  assert.equal(locationHeaderOrUndefined(created), undefined);
  assert.ok(!bodyText(created).includes(marker));
  assert.ok(!bodyText(created).includes('user:'));
  assert.deepEqual(await store.listAll(), [], 'no consent record is created for a rejected target');
});

test('T12: a failed job page and status never leak the audit exception text', async () => {
  const marker = 'SPEC3-AUDIT-EXCEPTION-MARKER';
  const { handler } = rig({}, (): Promise<unknown> => Promise.reject(new Error(`internal failure ${marker}`)));
  const created = await postDiagnosis(handler, { url: getOwnTarget(), mode: 'simple' });
  const id = jobIdOf(created);
  assert.equal((await postRun(handler, id)).status, 303);
  assert.equal(statusState(await getPath(handler, `/results/${id}/status`)), 'failed');
  assert.ok(!bodyText(await getPath(handler, `/results/${id}`)).includes(marker));
  assert.ok(!bodyText(await getPath(handler, `/results/${id}/status`)).includes(marker));
});
