// Three-tier form display (poc/src/web-ui.mjs) + server allowlist proof.
// The form presents 簡易診断 / 詳細診断 as selectable radios and 本格診断 as a
// disabled, display-only option that carries no submittable mode value.
// Detailed crawl copy must stay conditional (only when crawl is enabled).
// Run: SECURI_OWN_HOST=example.test node --test test/web-ui-three-tier.test.mjs
import { getOwnHost, getOwnTarget } from '../src/own-host.mjs';
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { renderAuditPage } from '../src/web-ui.mjs';
import { createAuditRoutes } from '../src/web-audit-routes.mjs';

const ORIGIN = 'https://portfolio.example';
const HONKAKU_REASON = '許可されたサイトへの能動診断は厳格な所有権確認が必要で、現在は管理者向けLab環境でのみ実施し一般公開フォームからは利用できません';

function formRegion(html) {
  const start = html.indexOf('<form method="post" action="/diagnosis">');
  assert.ok(start >= 0, 'diagnosis form exists');
  const end = html.indexOf('</form>', start);
  assert.ok(end > start, 'diagnosis form closes');
  return html.slice(start, end);
}

function modeValues(form) {
  return [...form.matchAll(/<input[^>]*name="mode"[^>]*>/g)]
    .map(([tag]) => tag.match(/value="([^"]*)"/)?.[1]);
}

test('form presents 3 tiers: selectable simple/detailed, disabled honkaku with no honkaku mode value', () => {
  const html = renderAuditPage({
    allowedHosts: [getOwnHost()], csrfToken: 'test-csrf', audience: 'internal',
  });
  const form = formRegion(html);
  for (const label of ['簡易診断', '詳細診断', '本格診断']) {
    assert.ok(form.includes(label), `form shows ${label}`);
  }
  // Honkaku: disabled attribute present, and no submittable honkaku value.
  assert.match(form, /<input[^>]*id="mode-honkaku"[^>]*\bdisabled\b[^>]*>/);
  assert.doesNotMatch(form, /<input[^>]*id="mode-honkaku"[^>]*name="mode"/);
  assert.doesNotMatch(form, /value="(honkaku|full|active)"/i);
  assert.deepEqual(modeValues(form), ['simple', 'detailed']);
  assert.match(form, /<input[^>]*id="mode-simple"[^>]*value="simple"[^>]*checked/);
  assert.match(form, /<input[^>]*id="mode-detailed"[^>]*value="detailed"/);
  assert.doesNotMatch(form, /<input[^>]*id="mode-detailed"[^>]*\bdisabled\b[^>]*>/);
  // Honest reason + conditional crawl wording (W5-14 intent).
  assert.ok(form.includes(HONKAKU_REASON), 'honkaku reason sentence is shown');
  assert.match(form, /巡回が有効な環境では/);
  assert.match(form, /同一オリジン/);
  assert.match(form, /下層ページ/);
  assert.doesNotMatch(form, /詳細診断では同一サイト内の下層ページの応答ヘッダーも確認します/);
});

test('detailed stays disabled without own-host registration; honkaku stays disabled', () => {
  const html = renderAuditPage({
    allowedHosts: ['other.example'], csrfToken: 'test-csrf', audience: 'internal',
  });
  const form = formRegion(html);
  for (const label of ['簡易診断', '詳細診断', '本格診断']) {
    assert.ok(form.includes(label), `form shows ${label}`);
  }
  assert.match(form, /<input[^>]*id="mode-detailed"[^>]*\bdisabled\b[^>]*>/);
  assert.match(form, /<input[^>]*id="mode-honkaku"[^>]*\bdisabled\b[^>]*>/);
  assert.deepEqual(modeValues(form), ['simple', 'detailed']);
  assert.doesNotMatch(form, /value="honkaku"/i);
});

function mockResponse() {
  return {
    status: null, headers: null, body: null, sentHeaders: {},
    writeHead(status, headers) { this.status = status; this.headers = headers; },
    setHeader(name, value) { this.sentHeaders[name] = value; },
    end(body) { this.body = body ?? ''; },
  };
}

async function postDiagnosis(handler, fields) {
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
  await handler(request, response, 'owner');
  return response;
}

test('server allowlist rejects mode=honkaku and creates no job', async () => {
  let auditCalls = 0;
  const handler = createAuditRoutes({
    origin: ORIGIN,
    allowedHosts: [getOwnHost()],
    audit: async (target) => {
      auditCalls += 1;
      return { target, observedAt: '2026-12-13T00:00:00Z', httpStatus: 200, checks: [] };
    },
  });
  for (const mode of ['honkaku', 'full', 'active']) {
    const response = await postDiagnosis(handler, { url: getOwnTarget(), mode });
    assert.equal(response.status, 400, `mode=${mode}`);
    assert.equal(response.headers?.Location, undefined, `mode=${mode}`);
  }
  assert.equal(auditCalls, 0);
  // Positive control: an allowlisted mode is still admitted.
  const created = await postDiagnosis(handler, { url: getOwnTarget(), mode: 'simple' });
  assert.equal(created.status, 303);
  assert.ok(created.headers?.Location?.startsWith('/results/'));
});

const STRICT_CONSENT_REASON = '診断は公開情報の確認のみです。簡易診断と公開ドメインの詳細診断は、このチェックで開始できます。確認できない項目は未確認と表示します。自社ドメインの詳細診断には、DNS TXTなどによる所有権の確認記録が必要です。DNSで所有権を確認する場合は、実行時にDNS TXTで確認します。';
const DISABLED_CONSENT_REASON = '診断は公開情報の確認のみです。このチェックは、対象サイトを管理しているか点検の許可を得ていることの申告です。';
const STRICT_CONSENT_MODE = '同意記録がある環境では、自社ドメインの詳細診断にDNS TXT等の所有権の確認記録が必要です。公開ドメインの詳細診断は公開情報の確認のみで、確認できない項目は未確認と表示します。';
const DISABLED_CONSENT_MODE = '公開ドメインの詳細診断は公開情報の確認のみで、確認できない項目は未確認と表示します。';

test('consent copy is conditional and collapsed into details when the ledger is disabled', () => {
  const disabled = formRegion(renderAuditPage({
    allowedHosts: [getOwnHost()], csrfToken: 'test-csrf', audience: 'internal',
  }));
  assert.ok(disabled.includes(DISABLED_CONSENT_REASON), 'disabled consent reason is honest');
  assert.ok(disabled.includes(DISABLED_CONSENT_MODE), 'disabled mode sentence states public-only detailed');
  assert.ok(!disabled.includes(STRICT_CONSENT_REASON), 'strict reason absent when disabled');
  assert.ok(!disabled.includes(STRICT_CONSENT_MODE), 'strict mode sentence absent when disabled');
  // Entry burden (UX249 row 6): the label stays visible, the explanation
  // sits in a collapsed details block, and no ledger mechanics are shown.
  assert.ok(disabled.includes('<details class="lp-consent-details"><summary>同意と診断範囲について</summary>'), 'consent explanation is collapsed');
  assert.doesNotMatch(disabled, /<p id="consent-reason"/);
  assert.doesNotMatch(disabled, /同意台帳/);
  assert.doesNotMatch(disabled, /詳細診断にはDNS TXTなどによるドメイン所有権の確認が必要です/);
});

test('consent copy qualifies the DNS-record requirement to the own host when enabled', () => {
  const enabled = formRegion(renderAuditPage({
    allowedHosts: [getOwnHost()], csrfToken: 'test-csrf', audience: 'internal', consentEnabled: true,
  }));
  assert.ok(enabled.includes(STRICT_CONSENT_REASON), 'enabled consent reason is qualified');
  assert.ok(enabled.includes(STRICT_CONSENT_MODE), 'enabled mode sentence is qualified');
  assert.ok(!enabled.includes(DISABLED_CONSENT_REASON), 'disabled reason absent when enabled');
  assert.ok(enabled.includes('<summary>同意と診断範囲について</summary>'), 'consent explanation stays collapsed');
  // Foreign detailed degrades to public checks: no blanket DNS requirement.
  assert.doesNotMatch(enabled, /詳細診断にはDNS TXTなどによるドメイン所有権の確認が必要です/);
});

async function getLanding(handler) {
  const request = { url: '/', method: 'GET', headers: {}, headersDistinct: {} };
  const response = mockResponse();
  await handler(request, response, 'owner');
  assert.equal(response.status, 200);
  return response.body;
}

test('routes pass consentStore presence to the landing copy', async () => {
  const auditStub = async (target) => ({ target, observedAt: '2026-12-13T00:00:00Z', httpStatus: 200, checks: [] });
  const withoutStore = createAuditRoutes({ origin: ORIGIN, allowedHosts: [getOwnHost()], audit: auditStub });
  const disabledBody = await getLanding(withoutStore);
  assert.ok(disabledBody.includes(DISABLED_CONSENT_REASON), 'no store renders disabled copy');
  assert.ok(!disabledBody.includes(STRICT_CONSENT_REASON), 'no store renders no strict claim');

  const consentStore = {
    loadByHost: async () => [],
    getById: async () => undefined,
    add: async (record) => record,
  };
  const withStore = createAuditRoutes({ origin: ORIGIN, allowedHosts: [getOwnHost()], audit: auditStub, consentStore });
  const enabledBody = await getLanding(withStore);
  assert.ok(enabledBody.includes(STRICT_CONSENT_REASON), 'store renders strict copy');
  assert.ok(!enabledBody.includes(DISABLED_CONSENT_REASON), 'store renders no disabled copy');
});

// Z3 price copy: only BASIC (simple) is confirmed free. The shared submit
// button and the H1 must not claim 無料 for DETAIL, the FAQ must scope the
// free claim to 簡易診断, and only the BASIC card carries a price row.
const PRICE_FAQ = '簡易診断の利用料は無料です。詳細診断の利用料は未定です。';

function detailsRegion(html, fromId, toId) {
  const start = html.indexOf(`id="${fromId}"`);
  assert.ok(start >= 0, `${fromId} exists`);
  const end = toId ? html.indexOf(`id="${toId}"`, start) : html.length;
  assert.ok(end > start, `${toId ?? 'end'} after ${fromId}`);
  return html.slice(start, end);
}

test('price copy: neutral button, unqualified-free H1 removed, FAQ scoped to simple', () => {
  const html = renderAuditPage({
    allowedHosts: [getOwnHost()], csrfToken: 'test-csrf', audience: 'internal',
  });
  assert.ok(html.includes('<h1>自社サイトのセキュリティ設定を点検</h1>'), 'H1 has no 無料');
  assert.doesNotMatch(html, /<h1>[^<]*無料[^<]*<\/h1>/);
  assert.ok(html.includes('<button class="lp-submit" type="submit">診断を開始する</button>'), 'submit button is neutral');
  assert.ok(!html.includes('無料で点検する'), 'no free submit label for any mode');
  assert.ok(html.includes(PRICE_FAQ), 'FAQ scopes free to simple and marks detailed undecided');
  assert.ok(!html.includes('<p>利用料は無料です。'), 'no blanket free claim in FAQ');
  // Only two 無料 hits remain: BASIC card row + scoped FAQ sentence.
  assert.equal([...html.matchAll(/無料/g)].length, 2, '無料 only in BASIC-scoped contexts');
});

test('price copy: only the BASIC card has a 費用：無料 row', () => {
  const html = renderAuditPage({
    allowedHosts: [getOwnHost()], csrfToken: 'test-csrf', audience: 'internal',
  });
  const simple = detailsRegion(html, 'mode-simple-details', 'mode-detailed-details');
  assert.ok(simple.includes('<span>費用：無料</span>'), 'BASIC card states 費用：無料');
  const detailed = detailsRegion(html, 'mode-detailed-details', 'mode-honkaku-details');
  assert.ok(!detailed.includes('費用：無料'), 'DETAIL card has no free row');
  assert.ok(!detailed.includes('費用：'), 'DETAIL card has no price row at all');
  const honkaku = detailsRegion(html, 'mode-honkaku-details', null);
  assert.ok(!honkaku.includes('費用：無料'), 'VERIFIED card has no free row');
  assert.ok(!honkaku.includes('費用：'), 'VERIFIED card has no price row at all');
});

test('price copy: scoped FAQ and neutral button also hold in allowPublicChecks branch', () => {
  const html = renderAuditPage({
    allowedHosts: [getOwnHost()], csrfToken: 'test-csrf', audience: 'internal', allowPublicChecks: true,
  });
  assert.ok(html.includes('<h1>自社サイトのセキュリティ設定を点検</h1>'), 'H1 has no 無料');
  assert.ok(html.includes('<button class="lp-submit" type="submit">診断を開始する</button>'), 'submit button is neutral');
  assert.ok(!html.includes('無料で点検する'), 'no free submit label');
  assert.ok(html.includes(PRICE_FAQ), 'FAQ price sentence is scoped in both branches');
  assert.ok(!html.includes('<p>利用料は無料です。'), 'no blanket free claim in FAQ');
  // No mode cards in this branch, so the scoped FAQ sentence is the only 無料.
  assert.equal([...html.matchAll(/無料/g)].length, 1, '無料 only in scoped FAQ here');
});
