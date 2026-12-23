// Three-tier form display (poc/src/web-ui.mjs) + server allowlist proof.
// The form presents 簡易診断 / 詳細診断 / 本格診断 as selectable radios
// (2026-12-14 conditional approval: honkaku runs maximized passive checks).
// Detailed crawl copy must stay conditional (only when crawl is enabled).
// Run: SECURI_OWN_HOST=example.test node --test test/web-ui-three-tier.test.mjs
import { getOwnHost, getOwnTarget } from '../src/own-host.mjs';
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { renderAuditPage } from '../src/web-ui.mjs';
import { createAuditRoutes } from '../src/web-audit-routes.mjs';
import type {
  AuditRequestLike,
  AuditResponseLike,
  AuditRouteHandler,
  ConsentStoreLike,
} from '../src/web-audit-routes.mjs';

const ORIGIN = 'https://portfolio.example';
const HONKAKU_REASON = '本格診断は、詳細診断と同じ項目を公開されている情報の読み取りだけで確認します。他のページは見て回りません。サイトに強く働きかける検査（能動検査）は、この画面では行いません。能動検査は事前に許可を得た対象に限って管理者が行い、この画面の報告書では「未実施」と表示します。「本格」という名前ですが、深さは詳細診断と同じです。';

function formRegion(html: string): string {
  const start = html.indexOf('<form method="post" action="/diagnosis">');
  assert.ok(start >= 0, 'diagnosis form exists');
  const end = html.indexOf('</form>', start);
  assert.ok(end > start, 'diagnosis form closes');
  return html.slice(start, end);
}

function modeValues(form: string): (string | undefined)[] {
  return [...form.matchAll(/<input[^>]*name="mode"[^>]*>/g)]
    .map(([tag]): string | undefined => tag.match(/value="([^"]*)"/)?.[1]);
}

test('form presents 3 tiers: selectable simple/detailed/honkaku radios', () => {
  const html = renderAuditPage({
    allowedHosts: [getOwnHost()], csrfToken: 'test-csrf', audience: 'internal',
  });
  const form = formRegion(html);
  for (const label of ['簡易診断', '詳細診断', '本格診断']) {
    assert.ok(form.includes(label), `form shows ${label}`);
  }
  assert.match(form, /<button class="lp-submit"[^>]*>[^<]+<\/button>[\s\S]*<details class="lp-mode-details">/);
  assert.match(form, /<input[^>]*id="mode-honkaku"[^>]*value="honkaku"/);
  assert.doesNotMatch(form, /value="(full|active)"/i);
  assert.deepEqual(modeValues(form), ['simple', 'detailed', 'honkaku']);
  assert.match(form, /<input[^>]*id="mode-simple"[^>]*value="simple"[^>]*checked/);
  assert.match(form, /<input[^>]*id="mode-detailed"[^>]*value="detailed"/);
  assert.doesNotMatch(form, /<input[^>]*id="mode-detailed"[^>]*\bdisabled\b[^>]*>/);
  // Honest reason + conditional crawl wording (W5-14 intent).
  assert.ok(html.includes(HONKAKU_REASON), 'honkaku reason sentence is shown');
  assert.match(html, /巡回が有効な環境では/);
  assert.match(html, /同一オリジン/);
  assert.match(html, /下層ページ/);
  assert.doesNotMatch(form, /詳細診断では同一サイト内の下層ページの応答ヘッダーも確認します/);
});

test('detailed and honkaku stay selectable without own-host registration (passive tiers)', () => {
  const html = renderAuditPage({
    allowedHosts: ['other.example'], csrfToken: 'test-csrf', audience: 'internal',
  });
  const form = formRegion(html);
  for (const label of ['簡易診断', '詳細診断', '本格診断']) {
    assert.ok(form.includes(label), `form shows ${label}`);
  }
  assert.doesNotMatch(form, /<input[^>]*id="mode-detailed"[^>]*\bdisabled\b[^>]*>/);
  assert.match(form, /<input[^>]*id="mode-honkaku"[^>]*value="honkaku"/);
  assert.deepEqual(modeValues(form), ['simple', 'detailed', 'honkaku']);
});

/** 診断実行モックが受け取るオプションのうち本テストが記録する形。 */
interface AuditCall {
  readonly target: string;
  readonly options: unknown;
}

type AuditFn = (target: string, options: unknown) => Promise<unknown>;

/** テスト用レスポンス。書込みヘッダと本文を保持する。 */
class MockResponse implements AuditResponseLike {
  status: number | null = null;
  headers: Readonly<Record<string, string>> | null = null;
  body = '';
  readonly sentHeaders: Record<string, string> = {};
  writeHead(status: number, headers?: Readonly<Record<string, string>>): void {
    this.status = status;
    this.headers = headers ?? null;
  }
  setHeader(name: string, value: string): void { this.sentHeaders[name] = value; }
  end(body?: string | Uint8Array): void { this.body = typeof body === 'string' ? body : ''; }
}

function mockResponse(): MockResponse {
  return new MockResponse();
}

async function postDiagnosis(
  handler: AuditRouteHandler,
  fields: Readonly<Record<string, string>>,
): Promise<MockResponse> {
  const form = new URLSearchParams(fields);
  const request: AuditRequestLike = {
    url: '/diagnosis',
    method: 'POST',
    headers: { 'content-type': 'application/x-www-form-urlencoded', origin: ORIGIN },
    headersDistinct: {
      'content-type': ['application/x-www-form-urlencoded'],
      origin: [ORIGIN],
    },
    async *[Symbol.asyncIterator](): AsyncGenerator<Uint8Array> { await Promise.resolve(); yield Buffer.from(form.toString()); },
  };
  const response = mockResponse();
  await handler(request, response, 'owner');
  return response;
}

test('server allowlist admits mode=honkaku as passive tier and rejects full/active', async () => {
  const calls: AuditCall[] = [];
  const handler = createAuditRoutes({
    origin: ORIGIN,
    allowedHosts: [getOwnHost()],
    audit: (target, options): Promise<unknown> => {
      calls.push({ target, options });
      return Promise.resolve({ target, observedAt: '2026-12-13T00:00:00Z', httpStatus: 200, checks: [] });
    },
  });
  for (const mode of ['full', 'active']) {
    const response = await postDiagnosis(handler, { url: getOwnTarget(), mode });
    assert.equal(response.status, 400, `mode=${mode}`);
    assert.equal(response.headers?.['Location'], undefined, `mode=${mode}`);
  }
  assert.equal(calls.length, 0);
  // Positive control: honkaku is admitted (passive tier, publicOnly).
  const honkaku = await postDiagnosis(handler, { url: getOwnTarget(), mode: 'honkaku' });
  assert.equal(honkaku.status, 303);
  const honkakuLocation = honkaku.headers?.['Location'];
  assert.ok(honkakuLocation !== undefined && honkakuLocation.startsWith('/results/'));
  const created = await postDiagnosis(handler, { url: getOwnTarget(), mode: 'simple' });
  assert.equal(created.status, 303);
});

const STRICT_CONSENT_REASON = '診断は公開情報の確認のみです。簡易診断・詳細診断・本格診断は、このチェックで開始できます。確認できない項目は未確認と表示します。自社ドメインの深い詳細確認には、DNS TXTなどによる所有権の確認記録が必要です。DNSで所有権を確認する場合は、実行時にDNS TXTで確認します。';
const DISABLED_CONSENT_REASON = '診断は公開情報の確認のみです。このチェックは、対象サイトを管理しているか点検の許可を得ていることの申告です。';
const STRICT_CONSENT_MODE = 'URL入力とチェックのみで開始できます。公開ドメインの詳細診断は公開情報の確認のみで、確認できない項目は未確認と表示します。自社ドメインの深い詳細確認にはDNS TXT等の所有権の確認記録が必要です。';
const DISABLED_CONSENT_MODE = 'URL入力とチェックのみで開始できます（公開検索が有効な場合は公開ドメインも対象）。公開ドメインの詳細診断は公開情報の確認のみで、確認できない項目は未確認と表示します。';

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

async function getLanding(handler: AuditRouteHandler): Promise<string> {
  const request: AuditRequestLike = {
    url: '/', method: 'GET', headers: {}, headersDistinct: {},
    async *[Symbol.asyncIterator](): AsyncGenerator<Uint8Array> { await Promise.resolve(); },
  };
  const response = mockResponse();
  await handler(request, response, 'owner');
  assert.equal(response.status, 200);
  return response.body;
}

test('routes pass consentStore presence to the landing copy', async () => {
  const auditStub: AuditFn = (target): Promise<unknown> => Promise.resolve({ target, observedAt: '2026-12-13T00:00:00Z', httpStatus: 200, checks: [] });
  const withoutStore = createAuditRoutes({ origin: ORIGIN, allowedHosts: [getOwnHost()], audit: auditStub });
  const disabledBody = await getLanding(withoutStore);
  assert.ok(disabledBody.includes(DISABLED_CONSENT_REASON), 'no store renders disabled copy');
  assert.ok(!disabledBody.includes(STRICT_CONSENT_REASON), 'no store renders no strict claim');

  const consentStore: ConsentStoreLike = {
    loadByHost: () => Promise.resolve([]),
    getById: () => Promise.resolve(null),
    add: (record) => Promise.resolve(record),
  };
  const withStore = createAuditRoutes({ origin: ORIGIN, allowedHosts: [getOwnHost()], audit: auditStub, consentStore });
  const enabledBody = await getLanding(withStore);
  assert.ok(enabledBody.includes(STRICT_CONSENT_REASON), 'store renders strict copy');
  assert.ok(!enabledBody.includes(DISABLED_CONSENT_REASON), 'store renders no disabled copy');
});

// Price copy: all three modes are free (owner decision, 2026-12-15).
// The shared submit button and the H1 still carry no 無料 claim.
const PRICE_FAQ = '簡易診断・詳細診断・本格診断の利用料は無料です。';

function detailsRegion(html: string, fromId: string, toId: string | null): string {
  const start = html.indexOf(`id="${fromId}"`);
  assert.ok(start >= 0, `${fromId} exists`);
  const end = toId !== null ? html.indexOf(`id="${toId}"`, start) : html.length;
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
  assert.match(html, /無料/);
});

test('price copy: every mode card shows 無料', () => {
  const html = renderAuditPage({
    allowedHosts: [getOwnHost()], csrfToken: 'test-csrf', audience: 'internal',
  });
  const simple = detailsRegion(html, 'mode-simple-summary', 'mode-detailed');
  assert.match(simple, /数秒〜1分程度<br>無料/);
  const detailed = detailsRegion(html, 'mode-detailed-summary', 'mode-honkaku');
  assert.match(detailed, /数十秒かかる場合があります<br>無料/);
  const honkaku = detailsRegion(html, 'mode-honkaku-summary', null);
  assert.match(honkaku, /詳細診断と同程度かかる場合があります<br>無料/);
  assert.ok(!html.includes('費用は未定'), 'no undecided-fee wording remains');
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
  assert.match(html, /無料/);
});

test('UI/UX batch A: mobile mode cards, hero chips, form heading, consent order, sample for public audience', () => {
  const html = renderAuditPage({
    allowedHosts: [getOwnHost()], csrfToken: 'test-csrf', audience: 'public',
  });
  // Smartphone: the 39rem media rule must carry the landing-scoped selector so
  // it can win over the base two-column rule (specificity fix).
  assert.ok(html.includes('.row, .mode-options, .landing .mode-options, .categories, .lp-grid'), 'media rule includes landing-scoped mode-options');
  // Hero condition chips are visible without price wording.
  assert.ok(html.includes('class="lp-chips"'), 'hero chips present');
  assert.ok(html.includes('目安は数秒〜1分程度'), 'chip states duration');
  // Form section has its own heading; consent explanation precedes the button.
  assert.ok(html.includes('<h2>診断対象</h2>'), 'form section heading present');
  const form = formRegion(html);
  assert.ok(form.indexOf('lp-consent-details') < form.indexOf('lp-submit'), 'consent explanation before submit button');
  assert.ok(form.includes('id="diagnosis-confirm"'), 'pre-submit confirmation line present');
  // Single registered host: no prefilled value, placeholder carries the example.
  const inputTag = form.match(/<input[^>]*id="target-url"[^>]*>/)?.[0] ?? '';
  assert.ok(!inputTag.includes('value="https://'), 'target input is not prefilled');
  assert.ok(inputTag.includes('placeholder="例：example.com"'), 'target input placeholder shows example.com');
  assert.ok(html.includes(`登録済み\u3000${getOwnHost()}`), 'registered hosts line shows the registered host');
  assert.ok(html.includes('aria-label="診断方法の違い'), 'plain-language mode summary table present');
  assert.ok(html.includes('他のページは見て回りません'), 'summary table explains honkaku scope');
  assert.ok(html.includes('数十秒かかる場合があります'), 'summary table states detailed duration');
  assert.ok(form.includes('の形式で入力してください'), 'format example line present next to input');
  // Result sample is shown on the internal landing (integrated gating).
  const internalHtml = renderAuditPage({
    allowedHosts: [getOwnHost()], csrfToken: 'test-csrf', audience: 'internal',
  });
  assert.ok(internalHtml.includes('id="sample"'), 'sample section present for internal audience');
  assert.ok(html.includes('診断フォームに戻る'), 'back links to the diagnosis form present');
});

test('UI/UX batch A: progress completion marks, queue reason, and mode-conditional estimate', () => {
  const running = renderAuditPage({
    job: { id: 'job-detailed', state: 'running', phase: 'dns', mode: 'detailed', target: 'https://example.test/' },
  });
  assert.ok(!running.includes('所要時間の目安は数秒〜1分程度です'), 'detailed progress omits the simple-mode estimate');
  assert.ok(running.includes('✓ '), 'completed steps carry a check mark');
  assert.ok(running.includes('（現在）'), 'current step is labelled in text');
  assert.ok(running.includes('段階が完了'), 'completed step count is shown');
  const queued = renderAuditPage({
    job: { id: 'job-queued', state: 'queued', mode: 'simple', target: 'https://example.test/' },
  });
  assert.ok(queued.includes('順番待ちです。診断は1件ずつ実行されます。'), 'queue reason is explained');
  assert.ok(queued.includes('この画面を閉じても診断は続きます'), 'closing the tab is explained');
});
