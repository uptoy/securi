// UX-F2 runtime fixes: server-side auto-start, owner-scoped recent jobs,
// contention/transient retry, 429 input preservation, plain headlines,
// smartphone CSS residuals. Handler-level with fake audits; no network.
import { getOwnHost, getOwnTarget } from '../src/own-host.mjs';
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { createAuditRoutes } from '../src/web-audit-routes.mjs';
import { CHECK_HEADLINES, CHECK_LABELS, checkDisplayLabel } from '../src/web-types.mjs';
import { renderAuditPage } from '../src/web-ui.mjs';

const baseSettings = { origin: 'https://portfolio.example', allowedHosts: [getOwnHost()] };
const okReport = (target) => ({
  target, observedAt: '2026-12-12T00:00:00Z', httpStatus: 200,
  checks: [{ id: 'hsts', title: 'HSTS', status: 'missing', evidence: 'なし', recommendation: '設定する' }],
});

function mockResponse() {
  return {
    status: null, headers: null, body: null,
    writeHead(status, headers) { this.status = status; this.headers = headers; },
    setHeader(name, value) { this.headers = { ...(this.headers ?? {}), [name]: value }; },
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

async function getPath(handler, path, owner = 'owner') {
  const response = mockResponse();
  await handler({ url: path, method: 'GET', headers: {}, headersDistinct: {} }, response, owner);
  return response;
}

async function pollState(handler, id, owner, deadlineMs = 15_000) {
  const deadline = Date.now() + deadlineMs;
  let last;
  while (Date.now() < deadline) {
    const res = await getPath(handler, `/results/${id}/status`, owner);
    last = JSON.parse(res.body).state;
    if (last === 'completed' || last === 'failed') return last;
    await new Promise((resolve) => setTimeout(resolve, 100));
  }
  assert.fail(`job ${id} did not settle; last state=${last}`);
}

test('auto-start: admitted job executes server-side without POST /run', async () => {
  const calls = [];
  const handler = createAuditRoutes({
    ...baseSettings,
    audit: async (target) => { calls.push(target); return okReport(target); },
  });
  const created = await postDiagnosis(handler, { url: getOwnTarget(), mode: 'simple' });
  assert.equal(created.status, 303);
  const id = created.headers.Location.split('/').pop();
  assert.equal(await pollState(handler, id, 'owner', 5_000), 'completed');
  assert.deepEqual(calls, [getOwnTarget()]);
  // /run after completion stays a no-op success and does not re-execute.
  assert.equal((await postRun(handler, id)).status, 303);
  assert.equal(calls.length, 1);
});

test('recent jobs: landing lists only the caller\'s jobs, with link and re-run', async () => {
  const handler = createAuditRoutes({
    ...baseSettings,
    audit: async (target) => okReport(target),
  });
  const mine = await postDiagnosis(handler, { url: getOwnTarget(), mode: 'simple' }, 'owner-a');
  const mineId = mine.headers.Location.split('/').pop();
  const theirs = await postDiagnosis(handler, { url: getOwnTarget(), mode: 'simple' }, 'owner-b');
  const theirsId = theirs.headers.Location.split('/').pop();
  assert.equal(await pollState(handler, mineId, 'owner-a', 5_000), 'completed');

  const landingA = await getPath(handler, '/', 'owner-a');
  assert.equal(landingA.status, 200);
  assert.match(landingA.body, /最近の診断/);
  assert.match(landingA.body, /他の人には表示されません/, 'recent jobs state they are visible only to the owner');
  assert.ok(landingA.body.includes(`/results/${mineId}`), 'own job link shown');
  assert.ok(!landingA.body.includes(theirsId), 'other owner job id must not leak');
  assert.match(landingA.body, /完了/);
  assert.match(landingA.body, /簡易診断/);
  assert.match(landingA.body, /<time datetime="/);
  assert.match(landingA.body, /この URL を再診断/);

  const landingB = await getPath(handler, '/', 'owner-b');
  assert.ok(landingB.body.includes(`/results/${theirsId}`), 'other owner sees own job');
  assert.ok(!landingB.body.includes(mineId), 'owner-b must not see owner-a job');
});

test('transient audit failure retries inside the same job and can succeed', async () => {
  let calls = 0;
  const handler = createAuditRoutes({
    ...baseSettings,
    audit: async (target) => {
      calls += 1;
      if (calls === 1) throw new Error('transient boom');
      return okReport(target);
    },
  });
  const created = await postDiagnosis(handler, { url: getOwnTarget(), mode: 'simple' });
  const id = created.headers.Location.split('/').pop();
  assert.equal(await pollState(handler, id, 'owner', 5_000), 'completed');
  assert.equal(calls, 2);
});

test('contention: /run while another job runs requeues instead of failing', async (t) => {
  // ジョブ処理タイマーは unref のため、参照付きタイマーでイベントループを保つ（Node 22 で cancelled を防ぐ）。
  const keepAlive = setTimeout(() => {}, 30_000);
  t.after(() => clearTimeout(keepAlive));
  let release;
  let entered;
  const gate = new Promise((resolve) => { release = resolve; });
  const enteredPromise = new Promise((resolve) => { entered = resolve; });
  let calls = 0;
  const handler = createAuditRoutes({
    ...baseSettings,
    audit: async (target) => {
      calls += 1;
      if (calls === 1) { entered(); await gate; }
      return okReport(target);
    },
  });
  const first = await postDiagnosis(handler, { url: getOwnTarget(), mode: 'simple' });
  const firstId = first.headers.Location.split('/').pop();
  const second = await postDiagnosis(handler, { url: getOwnTarget(), mode: 'simple' });
  const secondId = second.headers.Location.split('/').pop();
  await enteredPromise;
  assert.equal((await postRun(handler, secondId)).status, 303);
  const secondStatus = JSON.parse((await getPath(handler, `/results/${secondId}/status`)).body);
  assert.equal(secondStatus.state, 'queued', 'contended job must stay queued, not failed');
  release();
  assert.equal(await pollState(handler, firstId, 'owner'), 'completed');
  assert.equal(await pollState(handler, secondId, 'owner'), 'completed');
  assert.equal(calls, 2);
});

test('store-full 429 preserves the typed URL and selected mode in the form', async () => {
  const handler = createAuditRoutes({
    ...baseSettings,
    allowPublicLookup: true,
    audit: async (target) => okReport(target),
  });
  for (let i = 0; i < 20; i += 1) {
    const res = await postDiagnosis(handler, { url: 'typed.example', mode: 'simple' });
    assert.equal(res.status, 303, `admission ${i}`);
  }
  const refused = await postDiagnosis(handler, { url: 'typed.example', mode: 'simple' });
  assert.equal(refused.status, 429);
  assert.match(refused.body, /保存枠が埋まっています/);
  assert.ok(refused.body.includes('value="typed.example"'), 'typed URL survives the 429');
  assert.match(refused.body, /id="mode-simple"[^>]*checked/, 'selected mode survives');
});

test('plain headlines: sampled acronym labels lead with plain words, catalog labels unchanged', () => {
  const samples = {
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
  const page = renderAuditPage({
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
  const landing = renderAuditPage({ allowedHosts: ['site.example'] });
  assert.ok(landing.includes('.lp-nav-links a { display: inline-flex; align-items: center; min-height: 44px; }'));
  assert.ok(landing.includes('.landing a[href="#mode-comparison"] { display: inline-flex; align-items: center; min-height: 44px; }'));
  assert.ok(!landing.includes('min-height: 24px'));
  const challenge = renderAuditPage({
    challenge: { name: '_securi-verify.example.test', value: 'securi=' + 'ab'.repeat(32), target: 'https://example.test/' },
  });
  assert.match(challenge, /code \{ overflow-wrap: anywhere; \}/);
});
