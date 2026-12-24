// UX-F2 runtime fixes: server-side auto-start, owner-scoped recent jobs,
// contention/transient retry, 429 input preservation, plain headlines,
// smartphone CSS residuals. Handler-level with fake audits; no network.
import { getOwnHost, getOwnTarget } from '../src/own-host.mjs';
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { createAuditRoutes } from '../src/web-audit-routes.mjs';
import type {
  AuditRequestLike,
  AuditResponseLike,
  AuditRouteHandler,
  CreateAuditRoutesOptions,
} from '../src/web-audit-routes.mjs';
import { CHECK_HEADLINES, CHECK_LABELS, checkDisplayLabel, isRecord } from '../src/web-types.mjs';
import { renderAuditPage } from '../src/web-ui.mjs';

const baseSettings: CreateAuditRoutesOptions = { origin: 'https://portfolio.example', allowedHosts: [getOwnHost()] };
const okReport = (target: string): unknown => ({
  target, observedAt: '2026-12-12T00:00:00Z', httpStatus: 200,
  checks: [{ id: 'hsts', title: 'HSTS', status: 'missing', evidence: 'なし', recommendation: '設定する' }],
});

/** テスト用レスポンス。書込みヘッダと本文を保持する。 */
class MockResponse implements AuditResponseLike {
  status: number | null = null;
  headers: Readonly<Record<string, string>> | null = null;
  body = '';
  writeHead(status: number, headers?: Readonly<Record<string, string>>): void {
    this.status = status;
    this.headers = headers ?? null;
  }
  setHeader(name: string, value: string): void {
    this.headers = { ...(this.headers ?? {}), [name]: value };
  }
  end(body?: string | Uint8Array): void {
    this.body = typeof body === 'string' ? body : '';
  }
}

function mockResponse(): MockResponse {
  return new MockResponse();
}

/** 保持しているヘッダを文字列として取り出す。 */
function requireHeader(response: MockResponse, name: string): string {
  const value: string | undefined = response.headers?.[name];
  if (value === undefined) assert.fail(`header ${name} must be present`);
  return value;
}

/** Location ヘッダの末尾要素をジョブIDとして取り出す。 */
function jobIdFrom(response: MockResponse): string {
  const id: string | undefined = requireHeader(response, 'Location').split('/').pop();
  if (id === undefined) assert.fail('job id must be present');
  return id;
}

/** JSON 本文をレコードとして取り出す。 */
function parseJsonRecord(body: string): Record<string, unknown> {
  const value: unknown = JSON.parse(body);
  if (!isRecord(value)) assert.fail('JSON response must be an object');
  return value;
}

async function postDiagnosis(
  handler: AuditRouteHandler,
  fields: Readonly<Record<string, string>>,
  owner = 'owner',
): Promise<MockResponse> {
  const form = new URLSearchParams(fields);
  const request: AuditRequestLike = {
    url: '/diagnosis',
    method: 'POST',
    headers: { 'content-type': 'application/x-www-form-urlencoded', origin: 'https://portfolio.example' },
    headersDistinct: {
      'content-type': ['application/x-www-form-urlencoded'],
      origin: ['https://portfolio.example'],
    },
    async *[Symbol.asyncIterator](): AsyncGenerator<Uint8Array> {
      await Promise.resolve();
      yield Buffer.from(form.toString());
    },
  };
  const response: MockResponse = mockResponse();
  await handler(request, response, owner);
  return response;
}

async function postRun(handler: AuditRouteHandler, id: string, owner = 'owner'): Promise<MockResponse> {
  const request: AuditRequestLike = {
    url: '/results/' + id + '/run',
    method: 'POST',
    headers: { origin: 'https://portfolio.example' },
    headersDistinct: { origin: ['https://portfolio.example'] },
    async *[Symbol.asyncIterator](): AsyncGenerator<Uint8Array> {},
  };
  const response: MockResponse = mockResponse();
  await handler(request, response, owner);
  return response;
}

async function getPath(handler: AuditRouteHandler, path: string, owner = 'owner'): Promise<MockResponse> {
  const request: AuditRequestLike = {
    url: path,
    method: 'GET',
    headers: {},
    headersDistinct: {},
    async *[Symbol.asyncIterator](): AsyncGenerator<Uint8Array> {},
  };
  const response: MockResponse = mockResponse();
  await handler(request, response, owner);
  return response;
}

async function pollState(
  handler: AuditRouteHandler,
  id: string,
  owner: string,
  deadlineMs = 15_000,
): Promise<string> {
  const deadline: number = Date.now() + deadlineMs;
  let last: unknown;
  while (Date.now() < deadline) {
    const res: MockResponse = await getPath(handler, `/results/${id}/status`, owner);
    last = parseJsonRecord(res.body)['state'];
    if (last === 'completed' || last === 'failed') return last;
    await new Promise<void>((resolve) => { setTimeout(resolve, 100); });
  }
  assert.fail(`job ${id} did not settle; last state=${String(last)}`);
}

test('auto-start: admitted job executes server-side without POST /run', async () => {
  const calls: string[] = [];
  const handler: AuditRouteHandler = createAuditRoutes({
    ...baseSettings,
    audit: (target) => { calls.push(target); return Promise.resolve(okReport(target)); },
  });
  const created: MockResponse = await postDiagnosis(handler, { url: getOwnTarget(), mode: 'simple' });
  assert.equal(created.status, 303);
  const id: string = jobIdFrom(created);
  assert.equal(await pollState(handler, id, 'owner', 5_000), 'completed');
  assert.deepEqual(calls, [getOwnTarget()]);
  // /run after completion stays a no-op success and does not re-execute.
  assert.equal((await postRun(handler, id)).status, 303);
  assert.equal(calls.length, 1);
});

test('recent jobs: landing lists only the caller\'s jobs, with link and re-run', async () => {
  const handler: AuditRouteHandler = createAuditRoutes({
    ...baseSettings,
    audit: (target) => Promise.resolve(okReport(target)),
  });
  const mine: MockResponse = await postDiagnosis(handler, { url: getOwnTarget(), mode: 'simple' }, 'owner-a');
  const mineId: string = jobIdFrom(mine);
  const theirs: MockResponse = await postDiagnosis(handler, { url: getOwnTarget(), mode: 'simple' }, 'owner-b');
  const theirsId: string = jobIdFrom(theirs);
  assert.equal(await pollState(handler, mineId, 'owner-a', 5_000), 'completed');

  const landingA: MockResponse = await getPath(handler, '/', 'owner-a');
  assert.equal(landingA.status, 200);
  assert.match(landingA.body, /最近の診断/);
  assert.match(landingA.body, /他の人には表示されません/, 'recent jobs state they are visible only to the owner');
  assert.ok(landingA.body.includes(`/results/${mineId}`), 'own job link shown');
  assert.ok(!landingA.body.includes(theirsId), 'other owner job id must not leak');
  assert.match(landingA.body, /完了/);
  assert.match(landingA.body, /簡易診断/);
  assert.match(landingA.body, /<time datetime="/);
  assert.match(landingA.body, /この URL を再診断/);

  const landingB: MockResponse = await getPath(handler, '/', 'owner-b');
  assert.ok(landingB.body.includes(`/results/${theirsId}`), 'other owner sees own job');
  assert.ok(!landingB.body.includes(mineId), 'owner-b must not see owner-a job');
});

test('transient audit failure retries inside the same job and can succeed', async () => {
  let calls = 0;
  const handler: AuditRouteHandler = createAuditRoutes({
    ...baseSettings,
    auditIntervalMs: 0,
    audit: (target) => {
      calls += 1;
      if (calls === 1) return Promise.reject(new Error('transient boom'));
      return Promise.resolve(okReport(target));
    },
  });
  const created: MockResponse = await postDiagnosis(handler, { url: getOwnTarget(), mode: 'simple' });
  const id: string = jobIdFrom(created);
  assert.equal(await pollState(handler, id, 'owner', 5_000), 'completed');
  assert.equal(calls, 2);
});

test('contention: /run while another job runs requeues instead of failing', async (t) => {
  // ジョブ処理タイマーは unref のため、参照付きタイマーでイベントループを保つ（Node 22 で cancelled を防ぐ）。
  const keepAlive = setTimeout(() => {}, 30_000);
  t.after(() => { clearTimeout(keepAlive); });
  let release: () => void = (): void => { /* gate は Promise 実行子で直ちに差し替えられる。 */ };
  let entered: () => void = (): void => { /* enteredPromise の解決子で直ちに差し替えられる。 */ };
  const gate: Promise<void> = new Promise<void>((resolve) => { release = resolve; });
  const enteredPromise: Promise<void> = new Promise<void>((resolve) => { entered = resolve; });
  let calls = 0;
  const handler: AuditRouteHandler = createAuditRoutes({
    ...baseSettings,
    audit: async (target) => {
      calls += 1;
      if (calls === 1) { entered(); await gate; }
      return okReport(target);
    },
  });
  const first: MockResponse = await postDiagnosis(handler, { url: getOwnTarget(), mode: 'simple' });
  const firstId: string = jobIdFrom(first);
  const second: MockResponse = await postDiagnosis(handler, { url: getOwnTarget(), mode: 'simple' });
  const secondId: string = jobIdFrom(second);
  await enteredPromise;
  assert.equal((await postRun(handler, secondId)).status, 303);
  const secondStatus: Record<string, unknown> = parseJsonRecord((await getPath(handler, `/results/${secondId}/status`)).body);
  assert.equal(secondStatus['state'], 'queued', 'contended job must stay queued, not failed');
  release();
  assert.equal(await pollState(handler, firstId, 'owner'), 'completed');
  assert.equal(await pollState(handler, secondId, 'owner'), 'completed');
  assert.equal(calls, 2);
});

test('store-full 429 preserves the typed URL and selected mode in the form', async () => {
  const handler: AuditRouteHandler = createAuditRoutes({
    ...baseSettings,
    allowPublicLookup: true,
    audit: (target) => Promise.resolve(okReport(target)),
  });
  for (let i = 0; i < 20; i += 1) {
    // T-019の所有者枠（同時に4件まで）を避けるため、充填は所有者を分ける。
    const res: MockResponse = await postDiagnosis(handler, { url: 'typed.example', mode: 'simple' }, `filler-${String(i)}`);
    assert.equal(res.status, 303, `admission ${String(i)}`);
  }
  const refused: MockResponse = await postDiagnosis(handler, { url: 'typed.example', mode: 'simple' }, 'filler-0');
  assert.equal(refused.status, 429);
  assert.match(refused.body, /保存枠が埋まっています/);
  assert.ok(refused.body.includes('value="typed.example"'), 'typed URL survives the 429');
  assert.match(refused.body, /id="mode-simple"[^>]*checked/, 'selected mode survives');
});

test('plain headlines: sampled acronym labels lead with plain words, catalog labels unchanged', () => {
  const samples: Readonly<Record<string, string>> = {
    'dkim': 'メールなりすまし対策（DKIM）',
    'spf': '送信元メールサーバーの確認（SPF）',
    'dns-caa': '証明書を発行できる業者の制限（CAA）',
    'dns-dnssec': 'DNS応答の改ざん防止（DNSSEC）',
    'hsts': '暗号化通信の強制（HSTS）',
    'sri-coverage': '外部ファイルの改ざん検知（SRI）',
    'tls-revocation-leaf-ocsp-staple': '証明書の失効確認（OCSP）',
    'kev-correlation': '実際に悪用された弱点リストへの掲載（KEV）',
    'cve-correlation': '公表された弱点との照合（CVE）',
    'blacklist': '接続先IPが不正リストに載っていないか（PSBL）',
  };
  for (const [id, headline] of Object.entries(samples)) {
    assert.equal(CHECK_HEADLINES[id], headline, id);
    assert.equal(checkDisplayLabel(id), headline, id);
  }
  assert.equal(checkDisplayLabel('dkim-2'), samples['dkim']);
  // CHECK_LABELS strings are untouched (catalog/tooling contract).
  assert.equal(CHECK_LABELS['dkim'], 'DKIM（公開鍵）');
  assert.equal(CHECK_LABELS['hsts'], 'HTTPS の強制（HSTS）');
  assert.equal(CHECK_LABELS['spf'], 'SPF（送信元の認証）');
  // Rendered result page shows the headline for a fallback-title check.
  const page: string = renderAuditPage({
    job: {
      id: 'demo', target: 'https://example.invalid/', state: 'completed',
      report: {
        target: 'https://example.invalid/', observedAt: '2026-12-12T00:00:00.000Z',
        checks: [{ id: 'dkim', status: 'unverified', evidence: 'セレクタ未登録' }],
      },
    },
  });
  assert.ok(page.includes('メールなりすまし対策（DKIM）'), 'headline shown to users');
});

test('smartphone residuals: 44px nav targets at <=22rem and challenge code wraps', () => {
  const landing: string = renderAuditPage({ allowedHosts: ['site.example'] });
  assert.ok(landing.includes('.lp-nav-links a { display: inline-flex; align-items: center; min-height: 44px; }'));
  assert.ok(landing.includes('.landing a[href="#mode-comparison"] { display: inline-flex; align-items: center; min-height: 44px; }'));
  assert.ok(!landing.includes('min-height: 24px'));
  const challenge: string = renderAuditPage({
    challenge: { name: '_securi-verify.example.test', value: 'securi=' + 'ab'.repeat(32), target: 'https://example.test/' },
  });
  assert.match(challenge, /code \{ overflow-wrap: anywhere; \}/);
});
