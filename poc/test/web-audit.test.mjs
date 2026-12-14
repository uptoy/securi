import { getOwnHost, getOwnTarget } from '../src/own-host.mjs';
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { inspectAdvisories, projectRetireAdvisories, projectRetireRepository } from '../src/web-advisories.mjs';
import { PassiveAuditError } from '../src/web-passive.mjs';
import { summarizeWebAudit } from '../src/web-score.mjs';
import { assetBudgetForMode, createWebAudit, webCheckBudgetForMode } from '../src/web-audit.mjs';
import { mapWebCheckPayload } from '../src/web-check-bridge.mts';

const target = 'https://owner.example/';
const source = 'https://github.com/RetireJS/retire.js/blob/' + 'a'.repeat(40) + '/repository/jsrepository-v6.json';
const snapshot = projectRetireAdvisories({ jquery: { vulnerabilities: [
  { atOrAbove: '1.0.0', below: '3.0.0', identifiers: { CVE: ['CVE-2020-12345'] }, info: ['excluded-raw-url'] },
  { below: '4.0.0', excludes: ['3.0.0'], identifiers: { CVE: ['CVE-2020-12346'] } },
  { below: '3.0.0-beta.1', identifiers: { CVE: ['CVE-2020-12347'] } },
] } }, source, 'b'.repeat(64), new Date().toISOString());

test('advisory projection keeps stable ranges, omits unsupported rules and never clears unmatched versions', () => {
  assert.equal(snapshot.rules.length, 1);
  assert.doesNotMatch(JSON.stringify(snapshot), /excluded-raw-url/);
  assert.equal(inspectAdvisories([{ name: 'jquery', version: '3.0.0' }], snapshot).status, 'unverified');
  const matched = inspectAdvisories([{ name: 'jquery', version: '2.9.0' }], snapshot);
  assert.equal(matched.status, 'review');
  assert.match(matched.observedValue, /CVE-2020-12345/);
  assert.match(matched.source, /SHA-256/);
});

test('Web audit takes HTML signals and CVE candidates from same report and keeps raw input out of results', async () => {
  let calls = 0;
  const audit = createWebAudit({
    allowedHosts: ['owner.example'],
    dkimByHost: { 'owner.example': ['test-selector'] },
    advisories: snapshot,
    async transport(url, options) {
      calls += 1;
      assert.equal(url, target);
      assert.equal(options.includeHtml, true);
      options.onHtml('<script src="/wp-content/jquery-2.9.0.min.js?token=ignore-this"></script>');
      return { target, httpStatus: 200, observedAt: '2026-12-12T00:00:00Z', checks: [] };
    },
    async dns() { return []; },
    async mail(host, { selectors }) {
      assert.equal(host, 'owner.example');
      assert.deepEqual(selectors, ['test-selector']);
      return [{ id: 'spf', status: 'observed' }];
    },
  });
  await assert.rejects(audit('https://unapproved.example/'), { code: 'host-not-allowed' });
  assert.equal(calls, 0);
  const report = await audit(target);
  assert.equal(calls, 1);
  const cve = report.checks.find(check => check.id === 'cve-correlation');
  assert.equal(cve.status, 'review');
  assert.equal(report.checks.filter(check => check.id === 'cve-correlation').length, 1);
  // No product-advisory source is configured here: the row is still emitted
  // as unverified (scoreable:false) instead of being omitted.
  const product = report.checks.find(check => check.id === 'product-cve-correlation');
  assert.equal(product?.status, 'unverified');
  assert.equal(product?.scoreable, false);
  assert.equal(report.checks.filter(check => check.category === 'cve').length, 2);
  assert.match(cve.observedValue, /jquery 2.9.0/);
  assert.doesNotMatch(JSON.stringify(report), /token|<script|ignore-this/);
});

test('conflicting pinned Vue URLs do not supply CVE candidates in either mode', async () => {
  const approved = getOwnTarget();
  const advisories = projectRetireRepository({
    vue: {
      vulnerabilities: [{ below: '4.0.0', identifiers: { CVE: ['CVE-2020-12345'] } }],
      extractors: {
        filename: ['vue-(§§version§§)(?:\\.global)?\\.js'],
        uri: ['/vue[@/](§§version§§)/'],
      },
    },
  }, source, 'e'.repeat(64), new Date().toISOString());
  const audit = createWebAudit({
    allowedHosts: [getOwnHost()], advisories, inspectOwnScripts: true,
    async dns() { return []; },
    async mail() { return []; },
    async transport(url, options) {
      options.onAddress('93.184.216.34');
      options.onHtml(`
        <script src="https://cdnjs.cloudflare.com/ajax/libs/vue/2.6.10/vue-3.5.1.js#fixture"></script>
        <link rel="modulepreload" href="https://cdn.jsdelivr.net/npm/vue@3.5.1/dist/vue-2.6.10.global.js">
        <script src="https://unpkg.com/vue@3.1.0/dist/vue.global.js"></script>
      `);
      return { target: url, httpStatus: 200, checks: [] };
    },
  });
  for (const mode of ['simple', 'detailed']) {
    const report = await audit(approved, { auditMode: mode });
    const { candidates } = report.checks.find(check => check.id === 'cve-correlation');
    assert.deepEqual(candidates.map(({ version }) => version), ['3.1.0'], mode);
  }
});

test('recoverable HTTPS failures retain DNS observations and hold the overall grade', async () => {
  for (const code of ['request-timeout', 'dns-unavailable', 'https-unavailable']) {
    const audit = createWebAudit({
      allowedHosts: ['owner.example'],
      async transport(url, options) {
        options.onHtml('<script src="/jquery-2.9.0.js"></script>');
        options.onAddress('192.0.2.1');
        throw new PassiveAuditError(code, 'raw transport message');
      },
      async mail() { return [{ id: 'spf', category: 'mail', status: 'observed', title: 'SPF' }]; },
      async dns() { return [{ id: 'dns-mx', category: 'dns', status: 'observed', title: 'MX' }]; },
    });
    const report = await audit(target);
    assert.equal(report.httpStatus, null);
    assert.equal(summarizeWebAudit(report).grade, null);
    assert.equal(report.checks.find(row => row.id === 'spf').status, 'observed');
    assert.equal(report.checks.find(row => row.id === 'dns-mx').status, 'observed');
    assert.equal(report.checks.find(row => row.id === 'tls-certificate').status, 'unverified');
    assert.equal(report.checks.find(row => row.id === 'cve-correlation').status, 'unverified');
    assert.doesNotMatch(JSON.stringify(report), /raw transport message|jquery|192\.0\.2\.1/);
  }
});

test('address rejection and unexpected failures do not produce partial report', async () => {
  for (const error of [new PassiveAuditError('address-not-allowed', 'blocked'), new Error('implementation error')]) {
    const audit = createWebAudit({
      allowedHosts: ['owner.example'],
      async transport() { throw error; },
      async mail() { return []; },
      async dns() { return []; },
    });
    await assert.rejects(audit(target), value => value === error);
  }
});

test('independent DNS failures retain transport observations and leave missing feeds explicit', async () => {
  const audit = createWebAudit({
    allowedHosts: ['owner.example'],
    async transport(url) {
      return { target: url, httpStatus: 200, checks: [{ id: 'hsts', status: 'observed', category: 'headers' }] };
    },
    async dns() { throw new Error('raw DNS error'); },
    async mail() { throw new Error('raw mail DNS error'); },
  });
  const report = await audit(target);
  assert.equal(report.httpStatus, 200);
  assert.equal(report.checks.find(check => check.id === 'hsts').status, 'observed');
  for (const id of ['mail-dns-unavailable', 'public-dns-unavailable', 'blacklist', 'blacklist-feodo']) {
    assert.equal(report.checks.find(check => check.id === id).status, 'unverified');
  }
  assert.doesNotMatch(JSON.stringify(report), /raw DNS|raw mail/);
});

test('unavailable DNS stage expands to unverified MX/CAA/A/AAAA/CNAME/NS/DNSSEC rows in simple mode', async () => {
  const audit = createWebAudit({
    allowedHosts: ['owner.example'],
    async transport(url) {
      return { target: url, httpStatus: 200, checks: [{ id: 'hsts', status: 'observed', category: 'headers' }] };
    },
    async dns() { throw new Error('raw DNS error'); },
    async mail() { return []; },
  });
  const report = await audit(target, { auditMode: 'simple' });
  const byId = {};
  for (const check of report.checks) byId[check.id] = check;
  assert.equal(byId['public-dns-unavailable'], undefined, 'the placeholder is replaced, never kept beside the rows');
  for (const [id, title] of [
    ['dns-mx', 'MX（メール配送先）'], ['dns-caa', 'CAA（証明書発行の認可）'],
    ['dns-a', 'A（IPv4 アドレス）'], ['dns-aaaa', 'AAAA（IPv6 アドレス）'],
    ['dns-cname', 'CNAME（別名）'], ['dns-ns', 'NS（権威サーバー）'],
    ['dns-dnssec', 'DNSSEC（DNS 応答の署名）'],
  ]) {
    assert.equal(byId[id]?.title, title, id);
    assert.equal(byId[id].status, 'unverified', id);
    assert.equal(byId[id].category, 'dns', id);
    assert.equal(byId[id].scoreable, false, id);
  }
  assert.doesNotMatch(JSON.stringify(report), /raw DNS/);
});

test('unavailable root response expands to unverified header rows including frame in simple mode', async () => {
  const audit = createWebAudit({
    allowedHosts: ['owner.example'],
    async transport(url) {
      return { target: url, httpStatus: 503, checks: [{ id: 'head-response', category: 'headers', status: 'unverified', title: '公開ルートの HEAD 応答', evidence: 'HTTPS の検証が完了せず、ページ設定は未評価です。' }] };
    },
    async dns() { return []; },
    async mail() { return []; },
  });
  const report = await audit(target, { auditMode: 'simple' });
  const byId = {};
  for (const check of report.checks) byId[check.id] = check;
  assert.equal(byId['head-response'], undefined, 'the placeholder is replaced, never kept beside the rows');
  for (const [id, title] of [
    ['hsts', 'HTTPS の強制（HSTS）'], ['csp', 'コンテンツ読み込みの制限（CSP）'],
    ['nosniff', 'MIME スニッフィングの抑止'], ['referrer', '参照元情報の制限'],
    ['frame', 'フレーム埋め込みの制限'],
  ]) {
    assert.equal(byId[id]?.title, title, id);
    assert.equal(byId[id].status, 'unverified', id);
    assert.equal(byId[id].category, 'headers', id);
    assert.equal(byId[id].scoreable, true, id);
    assert.match(byId[id].evidence, /ページ設定は未評価/, id);
  }
});

test('supported AngularJS evidence uses the canonical advisory key and unvalidated snapshots are rejected', async () => {
  assert.throws(() => createWebAudit({ allowedHosts: ['owner.example'], feodo: {} }), /Unverified reputation/);
  const audit = createWebAudit({
    allowedHosts: ['owner.example'],
    advisories: projectRetireAdvisories({ angularjs: { vulnerabilities: [
      { below: '2.0.0', identifiers: { CVE: ['CVE-2020-12345'] } },
    ] } }, source, 'b'.repeat(64), new Date().toISOString()),
    async transport(url, { onHtml }) {
      onHtml('<script src="/angular-1.7.0.min.js"></script>');
      return { target: url, httpStatus: 200, checks: [] };
    },
    async dns() { return []; }, async mail() { return []; },
  });
  assert.match((await audit(target)).checks.find(check => check.id === 'cve-correlation').observedValue, /angularjs 1.7.0/);
});

test('public-only audit checks DNS and HTTPS headers without HTML or reputation analysis', async () => {
  const audit = createWebAudit({
    allowedHosts: ['owner.example'],
    async transport(target, options) {
      assert.equal(options.includeHtml, false);
      assert.equal(options.observeHttpRedirect, false);
      options.onProgress('requesting');
      return { target, httpStatus: 200, checks: [{ id: 'csp', category: 'headers' },
        { id: 'cookie-flags', category: 'cookies' }, { id: 'https-redirect', category: 'https' }] };
    },
    async dns() { return [{ id: 'dns-mx' }]; },
    async mail() { assert.fail('Unexpected mail authentication check.'); },
  });
  const report = await audit('https://public.example/', { targetHosts: ['public.example'], publicOnly: true });
  assert.deepEqual(report.checks.map(check => check.id), ['csp', 'dns-mx', 'limited-scope']);
  assert.equal(summarizeWebAudit(report).grade, null);
});

test('explicit public modes reuse one bounded root read and never fetch referenced assets or replay scripts', async () => {
  const publicTarget = 'https://public.example/';
  let requests = 0;
  const audit = createWebAudit({
    allowedHosts: ['owner.example'],
    advisories: snapshot,
    inspectOwnScripts: true,
    inspectModernTls: true,
    async replayOwnPage() { assert.fail('No public browser replay'); },
    async transport(url, options) {
      requests++;
      assert.equal(url, publicTarget);
      assert.equal(options.includeHtml, true);
      assert.equal(options.observeHttpRedirect, false);
      options.onProgress('requesting');
      options.onHtml('<meta name="generator" content="WordPress 6.5.2"><script src="/jquery-2.9.0.min.js"></script><img src="http://image.example/site.png">');
      options.onSignalHeaders({ server: 'nginx', 'cross-origin-opener-policy': 'same-origin' });
      return { target: url, httpStatus: 200, checks: [{ id: 'cookie-flags', category: 'cookies', status: 'observed' },
        { id: 'https-redirect', category: 'https', status: 'unverified' }] };
    },
    async dns() { return []; },
    async mail(_host, options) { assert.deepEqual(options.selectors, []); return []; },
  });
  const simple = await audit(publicTarget, { targetHosts: ['public.example'], publicOnly: true, auditMode: 'simple' });
  const detailed = await audit(publicTarget, { targetHosts: ['public.example'], publicOnly: true, auditMode: 'detailed' });
  for (const report of [simple, detailed]) {
    assert.equal(report.publicLookup, true);
    for (const id of ['cms', 'js-inventory', 'cve-correlation', 'cookie-flags']) {
      assert.ok(report.checks.some(check => check.id === id), id);
    }
    assert.ok(!report.checks.some(check => ['offline-isolated-browser', 'https-redirect'].includes(check.id)));
    assert.match(report.checks.find(check => check.id === 'cve-correlation').observedValue, /CVE-2020-12345/);
  }
  assert.ok(detailed.checks.length > simple.checks.length);
  assert.equal(requests, 2);
});

const ASSET_CHECK_IDS = ['js-library-versions', 'asset-external-references', 'js-dangerous-api-candidates', 'asset-secret-masking', 'asset-fetch-coverage'];

function countingAssetReader(handler) {
  const readerCalls = [];
  let factoryCalls = 0;
  const pinnedAssetReader = (host, address) => {
    factoryCalls += 1;
    return async (request) => {
      readerCalls.push({ host, address, request });
      return handler(request);
    };
  };
  return { pinnedAssetReader, readerCalls, factoryCalls: () => factoryCalls };
}

const defaultAssetHandler = async (request) => ({
  status: 200,
  contentType: request.kind === 'script' ? 'application/javascript' : 'text/css',
  bodyText: request.kind === 'script' ? 'console.log(1);' : 'body{color:red}',
});

function makeAssetAudit({ handler = defaultAssetHandler, html = '', onTransport, ...options } = {}) {
  const asset = countingAssetReader(handler);
  const audit = createWebAudit({
    allowedHosts: ['owner.example', getOwnHost()],
    async dns() { return []; },
    async mail() { return []; },
    pinnedAssetReader: asset.pinnedAssetReader,
    ...options,
    async transport(url, transportOptions) {
      if (onTransport) return onTransport(url, transportOptions);
      transportOptions.onAddress?.('93.184.216.34');
      transportOptions.onHtml?.(html);
      return { target: url, httpStatus: 200, checks: [] };
    },
  });
  return { audit, asset };
}

function assertNoAssetChecks(report) {
  for (const id of ASSET_CHECK_IDS) {
    assert.ok(!report.checks.some(check => check.id === id), id);
  }
}

test('assetBudgetForMode gates v1 on detailed only with Tier1 and Tier2 caps', () => {
  const off = { maxScripts: 0, maxStylesheets: 0, maxAssetBytes: 0, maxTotalBytes: 0, timeoutMs: 0 };
  assert.deepEqual(assetBudgetForMode('simple', false), off);
  assert.deepEqual(assetBudgetForMode('simple', true), off);
  assert.deepEqual(assetBudgetForMode(undefined, false), off);
  assert.deepEqual(assetBudgetForMode(undefined, true), off);
  assert.deepEqual(assetBudgetForMode('detailed', true),
    { maxScripts: 4, maxStylesheets: 4, maxAssetBytes: 128 * 1024, maxTotalBytes: 1024 * 1024, timeoutMs: 3000 });
  assert.deepEqual(assetBudgetForMode('detailed', false),
    { maxScripts: 8, maxStylesheets: 8, maxAssetBytes: 128 * 1024, maxTotalBytes: 2 * 1024 * 1024, timeoutMs: 8000 });
});

test('simple and legacy public modes never invoke the asset reader and expose no asset checks', async () => {
  const html = '<script src="/app.js"></script><link rel="stylesheet" href="/app.css">';
  const own = makeAssetAudit({ html });
  assertNoAssetChecks(await own.audit(getOwnTarget(), { auditMode: 'simple' }));
  assertNoAssetChecks(await own.audit(getOwnTarget()));
  assert.equal(own.asset.factoryCalls(), 0);
  assert.equal(own.asset.readerCalls.length, 0);
  const pub = makeAssetAudit({ html });
  assertNoAssetChecks(await pub.audit('https://public.example/',
    { targetHosts: ['public.example'], publicOnly: true, auditMode: 'simple' }));
  assertNoAssetChecks(await pub.audit('https://public.example/',
    { targetHosts: ['public.example'], publicOnly: true }));
  assert.equal(pub.asset.factoryCalls(), 0);
  assert.equal(pub.asset.readerCalls.length, 0);
});

test('detailed public audit fetches same-origin assets within Tier1 caps', async () => {
  const html = [
    ...Array.from({ length: 6 }, (_, index) => `<script src="/s${index}.js"></script>`),
    ...Array.from({ length: 6 }, (_, index) => `<link rel="stylesheet" href="/c${index}.css">`),
  ].join('');
  const { audit, asset } = makeAssetAudit({ html });
  const report = await audit('https://public.example/',
    { targetHosts: ['public.example'], publicOnly: true, auditMode: 'detailed' });
  assert.equal(asset.readerCalls.filter(call => call.request.kind === 'script').length, 4);
  assert.equal(asset.readerCalls.filter(call => call.request.kind === 'stylesheet').length, 4);
  for (const call of asset.readerCalls) {
    assert.equal(call.host, 'public.example');
    assert.equal(call.address, '93.184.216.34');
    assert.equal(call.request.timeoutMs, 3000);
    assert.equal(call.request.maxBytes, 128 * 1024);
    assert.equal(call.request.redirect, 'error');
  }
  for (const id of ASSET_CHECK_IDS.slice(0, 3)) {
    assert.ok(report.checks.some(check => check.id === id), id);
  }
});

test('own detailed audit uses Tier2 caps and leaves offline replay intact', async () => {
  const html = [
    ...Array.from({ length: 10 }, (_, index) => `<script src="/s${index}.js"></script>`),
    ...Array.from({ length: 10 }, (_, index) => `<link rel="stylesheet" href="/c${index}.css">`),
  ].join('');
  const observation = {
    schemaVersion: 1, mode: 'offline-fixture-replay', status: 'observed',
    observedMsAfterCommit: 600, requestLimit: 100,
    requests: { document: 1, asset: 0, scripts: 0, runtimeInitiatedScripts: 0, crossOrigin: 0, missingAsset: 0, method: 0, navigation: 0, webSocket: 0, overBudget: false },
    cookies: { total: 0, attributes: [], truncated: false },
    capabilities: {
      processGuard: 'non-root-capabilities-empty-no-new-privileges-seccomp-filter',
      networkGuard: 'loopback-only-at-start',
      chromiumSandbox: 'disabled',
    },
  };
  let replayCalls = 0;
  const { audit, asset } = makeAssetAudit({
    html,
    replayOwnPage: async (input) => {
      replayCalls += 1;
      assert.equal(typeof input.html, 'string');
      assert.ok(Array.isArray(input.assets));
      return observation;
    },
  });
  const report = await audit(getOwnTarget(), { auditMode: 'detailed' });
  assert.equal(asset.readerCalls.filter(call => call.request.kind === 'script').length, 8);
  assert.equal(asset.readerCalls.filter(call => call.request.kind === 'stylesheet').length, 8);
  for (const call of asset.readerCalls) {
    assert.equal(call.request.timeoutMs, 8000);
    assert.equal(call.request.maxBytes, 128 * 1024);
  }
  assert.equal(replayCalls, 1);
  assert.equal(report.checks.find(check => check.id === 'offline-isolated-browser')?.status, 'observed');
  assert.deepEqual(report.offlineReplay, observation);
});

test('all-truncated asset fetches stay unverified instead of observed zero', async () => {
  const { audit, asset } = makeAssetAudit({
    html: '<script src="/app.js"></script><link rel="stylesheet" href="/app.css">',
    handler: async () => ({ status: 200, contentType: 'application/javascript', bodyText: 'console.log(1);', truncated: true }),
  });
  const report = await audit('https://public.example/',
    { targetHosts: ['public.example'], publicOnly: true, auditMode: 'detailed' });
  assert.equal(asset.readerCalls.length, 2);
  const library = report.checks.find(check => check.id === 'js-library-versions');
  const dangerous = report.checks.find(check => check.id === 'js-dangerous-api-candidates');
  assert.ok(library && dangerous);
  assert.equal(library.status, 'unverified');
  assert.equal(dangerous.status, 'unverified');
  assert.notEqual(dangerous.status, 'observed');
});

test('budget-exceeded detailed audit surfaces an unverified fetch-coverage row (R6)', async () => {
  const html = '<script src="/s1.js"></script><script src="/s2.js"></script>'
    + '<script src="/s3.js"></script><script src="/s4.js"></script>'
    + '<script src="/s5.js"></script><script src="/s6.js"></script>';
  const { audit, asset } = makeAssetAudit({ html });
  const report = await audit('https://public.example/',
    { targetHosts: ['public.example'], publicOnly: true, auditMode: 'detailed' });
  // Tier1 caps scripts at 4: the remaining 2 are budget-skipped, not fetched.
  assert.equal(asset.readerCalls.length, 4);
  const coverage = report.checks.find(check => check.id === 'asset-fetch-coverage');
  assert.ok(coverage);
  assert.equal(coverage.status, 'unverified');
  assert.equal(coverage.scoreable, false);
  assert.match(coverage.observedValue, /2 件の資産を取得・解析できませんでした/);
  assert.match(coverage.observedValue, /over-count-limit/);
  assert.ok(!JSON.stringify(coverage).includes('/s5.js'));
  assert.ok(!JSON.stringify(coverage).includes('/s6.js'));
});

test('within-budget detailed audit emits no fetch-coverage row (R6)', async () => {
  const { audit, asset } = makeAssetAudit({
    html: '<script src="/app.js"></script><link rel="stylesheet" href="/app.css">',
  });
  const report = await audit('https://public.example/',
    { targetHosts: ['public.example'], publicOnly: true, auditMode: 'detailed' });
  assert.equal(asset.readerCalls.length, 2);
  assert.ok(!report.checks.some(check => check.id === 'asset-fetch-coverage'));
});

test('whole asset fetch failure surfaces unverified asset rows instead of silent absence', async () => {
  const { audit } = makeAssetAudit({
    html: '<script src="/app.js"></script><link rel="stylesheet" href="/app.css">',
    pinnedAssetReader: () => { throw new Error('raw asset factory failure detail'); },
  });
  const report = await audit('https://public.example/',
    { targetHosts: ['public.example'], publicOnly: true, auditMode: 'detailed' });
  for (const id of [
    'js-library-versions', 'asset-external-references', 'js-dangerous-api-candidates',
    'asset-source-map-candidates', 'asset-directory-listing-candidates',
  ]) {
    const check = report.checks.find(row => row.id === id);
    assert.ok(check, id);
    assert.equal(check.status, 'unverified', id);
  }
  assert.ok(!report.checks.some(check => check.id === 'asset-secret-masking'));
  assert.doesNotMatch(JSON.stringify(report), /raw asset factory failure detail/);
});

test('detailed asset inspection without transport address or markup keeps explicit unverified rows and fetches nothing', async () => {
  const html = '<script src="/app.js"></script><link rel="stylesheet" href="/app.css">';
  // AK101 silent gate: the detailed asset budget is positive, but the
  // transport never supplied the pinned address (or the page markup), so
  // no asset can be fetched. The asset checks must stay as explicit
  // unverified rows (the fetch-failure shape) instead of vanishing, and
  // nothing fetches. Mirrors the a9-6a crawl gate in web-crawl.test.mjs.
  const unverifiedIds = [
    'js-library-versions', 'asset-external-references', 'js-dangerous-api-candidates',
    'asset-source-map-candidates', 'asset-directory-listing-candidates',
  ];
  const assertUnverifiedRows = (report) => {
    for (const id of unverifiedIds) {
      const check = report.checks.find(row => row.id === id);
      assert.ok(check, id);
      assert.equal(check.status, 'unverified', id);
      assert.equal(check.scoreable, false, id);
    }
    assert.ok(!report.checks.some(check => check.id === 'asset-secret-masking'));
  };
  const noAddress = makeAssetAudit({
    onTransport: async (url, options) => {
      options.onHtml?.(html);
      return { target: url, httpStatus: 200, checks: [] };
    },
  });
  assertUnverifiedRows(await noAddress.audit('https://public.example/',
    { targetHosts: ['public.example'], publicOnly: true, auditMode: 'detailed' }));
  assert.equal(noAddress.asset.factoryCalls(), 0);
  assert.equal(noAddress.asset.readerCalls.length, 0);
  const noMarkup = makeAssetAudit({
    onTransport: async (url, options) => {
      options.onAddress?.('93.184.216.34');
      return { target: url, httpStatus: 200, checks: [] };
    },
  });
  assertUnverifiedRows(await noMarkup.audit('https://public.example/',
    { targetHosts: ['public.example'], publicOnly: true, auditMode: 'detailed' }));
  assert.equal(noMarkup.asset.factoryCalls(), 0);
  assert.equal(noMarkup.asset.readerCalls.length, 0);
  // Simple mode has a zero asset budget: still no asset rows at all.
  const simple = makeAssetAudit({
    onTransport: async (url) => ({ target: url, httpStatus: 200, checks: [] }),
  });
  const simpleReport = await simple.audit('https://public.example/',
    { targetHosts: ['public.example'], publicOnly: true, auditMode: 'simple' });
  for (const id of unverifiedIds) {
    assert.equal(simpleReport.checks.some(check => check.id === id), false, id);
  }
  assert.equal(simple.asset.factoryCalls(), 0);
  assert.equal(simple.asset.readerCalls.length, 0);
});

test('asset findings never embed raw secrets; Path B library versions feed CVE correlation as candidates only', async () => {
  const secret = 'TOPSECRETVALUE999';
  const { audit } = makeAssetAudit({
    html: '<script src="/app.js"></script>',
    advisories: snapshot,
    handler: async () => ({
      status: 200, contentType: 'application/javascript',
      bodyText: `/*! jQuery v2.9.0 */\nconst api_key = "${secret}";\neval(code);`,
    }),
  });
  const report = await audit('https://public.example/',
    { targetHosts: ['public.example'], publicOnly: true, auditMode: 'detailed' });
  assert.doesNotMatch(JSON.stringify(report), new RegExp(secret));
  const masking = report.checks.find(check => check.id === 'asset-secret-masking');
  assert.ok(masking);
  assert.equal(masking.status, 'review');
  const cve = report.checks.find(check => check.id === 'cve-correlation');
  assert.equal(cve?.status, 'review');
  assert.equal(cve.scoreable, false);
  assert.equal(cve.counts.confirmed, 0);
  assert.equal(cve.counts.candidate, 1);
  assert.ok(cve.candidates.every(row => row.basis === 'candidate'));
  assert.match(cve.observedValue, /CVE-2020-12345/);
});

test('transport failure in detailed mode surfaces unverified asset rows and never invokes the asset reader', async () => {
  const { audit, asset } = makeAssetAudit({
    onTransport: async (url, options) => {
      options.onHtml('<script src="/app.js"></script><link rel="stylesheet" href="/app.css">');
      options.onAddress('93.184.216.34');
      throw new PassiveAuditError('https-unavailable', 'raw transport failure detail');
    },
  });
  const report = await audit('https://public.example/',
    { targetHosts: ['public.example'], publicOnly: true, auditMode: 'detailed' });
  assert.equal(asset.factoryCalls(), 0);
  assert.equal(asset.readerCalls.length, 0);
  // The incomplete-transport reset clears address/markup, so the detailed
  // asset gate is unavailable-inputs, not disabled: explicit unverified
  // rows (fetch-failure shape), zero fetches.
  for (const id of [
    'js-library-versions', 'asset-external-references', 'js-dangerous-api-candidates',
    'asset-source-map-candidates', 'asset-directory-listing-candidates',
  ]) {
    const check = report.checks.find(row => row.id === id);
    assert.ok(check, id);
    assert.equal(check.status, 'unverified', id);
    assert.equal(check.scoreable, false, id);
  }
  assert.ok(!report.checks.some(check => check.id === 'asset-secret-masking'));
  assert.ok(!report.checks.some(check => check.id === 'asset-fetch-coverage'));
  assert.doesNotMatch(JSON.stringify(report), /raw transport failure detail/);
});

// ---- Web-Check wiring（詳細ティアのみ・scoreable: false の参考行） ----

function webCheckPayloads(target) {
  return {
    dns: { A: [], AAAA: [], MX: [], TXT: [['v=spf1 -all']], NS: ['a.example.com'], CNAME: [] },
    'caa-records': { records: [] },
    'mail-config': { mxRecords: [], txtRecords: [['v=spf1 -all']], dkim: [], dane: [] },
    hsts: { message: 'Site does not serve any HSTS headers.', compatible: false, hstsHeader: null },
    headers: { server: 'nginx' },
    'http-security': { contentSecurityPolicy: "default-src 'self'", strictTransportPolicy: false },
    redirects: { redirects: [target] },
    'mixed-content': { active: [], passive: [], forms: [], thirdPartyScripts: 0 },
    ssl: { subject: { CN: 'example.com' }, isValid: true, valid_to: 'Jan  1 00:00:00 2027 GMT' },
    'robots-txt': { robots: [{ lbl: 'User-agent', val: '*' }] },
    'security-txt': { isPresent: false },
    sitemap: { urlset: { url: [] } },
    breaches: { domain: 'example.com', breaches: [] },
  };
}

function makeWebCheckAudit({ onFetch, bridge, ...options } = {}) {
  const calls = [];
  const fetchJson = async (url, init) => {
    calls.push(url);
    const parsed = new URL(url);
    const endpoint = parsed.pathname.split('/').pop();
    if (onFetch) return onFetch(endpoint, parsed.searchParams.get('url'), init);
    return webCheckPayloads(parsed.searchParams.get('url'))[endpoint] ?? {};
  };
  const audit = createWebAudit({
    allowedHosts: ['owner.example', getOwnHost()],
    inspectWebCheck: true,
    ...(bridge ? { webCheck: bridge } : { webCheckFetchJson: fetchJson }),
    ...options,
    async dns() { return []; },
    async mail() { return []; },
    async transport(url, transportOptions) {
      transportOptions.onProgress?.('requesting');
      transportOptions.onHtml?.('<html></html>');
      transportOptions.onAddress?.('93.184.216.34');
      return { target: url, httpStatus: 200, checks: [{ id: 'hsts', category: 'headers', status: 'observed', title: 'native HSTS' }] };
    },
  });
  return { audit, calls };
}

const webCheckRows = (report) => report.checks.filter(check => check.id.startsWith('web-check-'));

test('webCheckBudgetForMode gates on detailed only with Tier1 subset and Tier2 full set', () => {
  const off = { handlers: [], timeoutMs: 0, deadlineMs: 0 };
  assert.deepEqual(webCheckBudgetForMode('simple', false), off);
  assert.deepEqual(webCheckBudgetForMode('simple', true), off);
  assert.deepEqual(webCheckBudgetForMode(undefined, false), off);
  assert.deepEqual(webCheckBudgetForMode(undefined, true), off);
  assert.deepEqual(webCheckBudgetForMode('detailed', true), {
    handlers: ['dns', 'caa-records', 'mail-config', 'hsts', 'http-security', 'ssl', 'security-txt'],
    timeoutMs: 3000,
    deadlineMs: 15000,
  });
  const own = webCheckBudgetForMode('detailed', false);
  assert.equal(own.handlers.length, 13);
  assert.equal(own.handlers[0], 'dns');
  assert.ok(own.handlers.includes('breaches-local-filter'));
  assert.equal(own.timeoutMs, 8000);
  assert.equal(own.deadlineMs, 30000);
});

test('detailed own-host audit calls each Web-Check endpoint once and keeps namespaced unscored rows', async () => {
  const { audit, calls } = makeWebCheckAudit();
  const report = await audit(getOwnTarget(), { auditMode: 'detailed' });
  assert.equal(calls.length, 13);
  assert.deepEqual(
    calls.map(url => new URL(url).pathname.split('/').pop()),
    ['dns', 'caa-records', 'mail-config', 'hsts', 'headers', 'http-security', 'redirects',
      'mixed-content', 'ssl', 'robots-txt', 'security-txt', 'sitemap', 'breaches'],
  );
  for (const url of calls) {
    assert.doesNotMatch(url, /\/api\?url=/);
    assert.equal(new URL(url).searchParams.get('url'), getOwnTarget());
  }
  const rows = webCheckRows(report);
  assert.equal(rows.length, 13);
  for (const row of rows) assert.equal(row.scoreable, false, row.id);
  const hsts = rows.find(check => check.id === 'web-check-hsts');
  assert.equal(hsts.status, 'observed');
  assert.equal(hsts.webCheckSeverity, 'medium');
  assert.equal(hsts.mode, 'detailed');
  const native = report.checks.find(check => check.id === 'hsts');
  assert.equal(native.status, 'observed');
  assert.equal(native.title, 'native HSTS');
  assert.equal(report.checks.filter(check => check.id === 'hsts').length, 1);
});

test('public detailed audit calls only the Tier1 subset', async () => {
  const { audit, calls } = makeWebCheckAudit();
  const report = await audit('https://public.example/',
    { targetHosts: ['public.example'], publicOnly: true, auditMode: 'detailed' });
  assert.equal(calls.length, 7);
  assert.deepEqual(webCheckRows(report).map(check => check.id), [
    'web-check-dns', 'web-check-caa-records', 'web-check-mail-config', 'web-check-hsts',
    'web-check-http-security', 'web-check-ssl', 'web-check-security-txt',
  ]);
});

test('simple, legacy public, no-mode and flag-off audits never call Web-Check', async () => {
  const own = getOwnTarget();
  const pub = ['https://public.example/', { targetHosts: ['public.example'], publicOnly: true }];
  const cases = [
    [{}, own, { auditMode: 'simple' }],
    [{}, own, {}],
    [{ inspectWebCheck: false }, own, { auditMode: 'detailed' }],
    [{}, pub[0], { ...pub[1], auditMode: 'simple' }],
    [{}, pub[0], pub[1]],
  ];
  for (const [options, url, runOptions] of cases) {
    const { audit, calls } = makeWebCheckAudit(options);
    const report = await audit(url, runOptions);
    assert.equal(calls.length, 0, JSON.stringify(runOptions));
    assert.equal(webCheckRows(report).length, 0, JSON.stringify(runOptions));
    assert.equal(report.httpStatus, 200);
  }
});

test('skipped envelope end to end becomes an unconfirmed Web-Check row', async () => {
  const { audit } = makeWebCheckAudit({
    onFetch: async (endpoint, target) => (
      endpoint === 'sitemap' ? { skipped: 'No sitemap found for this site' } : webCheckPayloads(target)[endpoint]
    ),
  });
  const report = await audit(getOwnTarget(), { auditMode: 'detailed' });
  const row = report.checks.find(check => check.id === 'web-check-sitemap');
  assert.equal(row.status, 'unconfirmed');
  assert.match(row.evidence, /not confirmed: No sitemap found/);
});

test('fetch failure becomes unconfirmed rows through the bridge and the audit still succeeds', async () => {
  const { audit, calls } = makeWebCheckAudit({
    onFetch: async () => { throw new Error('connect ECONNREFUSED 127.0.0.1:3001'); },
  });
  const report = await audit(getOwnTarget(), { auditMode: 'detailed' });
  assert.equal(calls.length, 13);
  const rows = webCheckRows(report);
  assert.equal(rows.length, 13);
  for (const row of rows) assert.equal(row.status, 'unconfirmed', row.id);
  assert.equal(report.checks.find(check => check.id === 'hsts').title, 'native HSTS');
});

test('stage failure synthesises one unconfirmed row per budgeted handler', async () => {
  const { audit } = makeWebCheckAudit({
    bridge: { fetchChecks: async () => { throw new Error('service down'); } },
  });
  const report = await audit(getOwnTarget(), { auditMode: 'detailed' });
  assert.equal(report.httpStatus, 200);
  const rows = webCheckRows(report);
  assert.equal(rows.length, 13);
  for (const row of rows) {
    assert.equal(row.status, 'unconfirmed', row.id);
    assert.equal(row.scoreable, false, row.id);
    assert.match(row.evidence, /not confirmed: service down/, row.id);
  }
});

test('overall deadline bounds a hanging Web-Check stage', async () => {
  const { audit } = makeWebCheckAudit({
    bridge: { fetchChecks: () => new Promise(() => {}) },
    webCheckDeadlineMs: 50,
  });
  const started = Date.now();
  const report = await audit('https://public.example/',
    { targetHosts: ['public.example'], publicOnly: true, auditMode: 'detailed' });
  assert.ok(Date.now() - started < 5000);
  const rows = webCheckRows(report);
  assert.equal(rows.length, 7);
  for (const row of rows) assert.match(row.evidence, /timed out after 50 ms/, row.id);
});

test('a short bridge result synthesises unconfirmed rows for the missing handlers', async () => {
  const bridge = {
    async fetchChecks(url) {
      return [
        mapWebCheckPayload('dns', url, webCheckPayloads(url).dns),
        mapWebCheckPayload('hsts', url, webCheckPayloads(url).hsts),
      ];
    },
  };
  const { audit } = makeWebCheckAudit({ bridge });
  const report = await audit('https://public.example/',
    { targetHosts: ['public.example'], publicOnly: true, auditMode: 'detailed' });
  const rows = webCheckRows(report);
  assert.equal(rows.length, 7);
  assert.equal(rows.find(check => check.id === 'web-check-dns').status, 'observed');
  assert.equal(rows.find(check => check.id === 'web-check-hsts').status, 'observed');
  for (const row of rows) {
    assert.equal(row.scoreable, false, row.id);
    if (row.status === 'unconfirmed') {
      assert.match(row.evidence, /returned no result for this handler/, row.id);
    }
  }
  assert.equal(rows.filter(check => check.status === 'unconfirmed').length, 5);
});

test('inspectWebCheck without a configured bridge synthesises unconfirmed rows instead of none', async () => {
  const audit = createWebAudit({
    allowedHosts: [getOwnHost()],
    inspectWebCheck: true,
    async dns() { return []; },
    async mail() { return []; },
    async transport(url, options) {
      options.onProgress?.('requesting');
      options.onHtml?.('<html></html>');
      options.onAddress?.('93.184.216.34');
      return { target: url, httpStatus: 200, checks: [] };
    },
  });
  const report = await audit(getOwnTarget(), { auditMode: 'detailed' });
  const rows = webCheckRows(report);
  assert.equal(rows.length, 13);
  for (const row of rows) {
    assert.equal(row.status, 'unconfirmed', row.id);
    assert.equal(row.scoreable, false, row.id);
    assert.match(row.evidence, /bridge is not configured/, row.id);
  }
});

test('configured webCheckTimeoutMs bounds each Web-Check request', async () => {
  const { audit } = makeWebCheckAudit({
    webCheckTimeoutMs: 50,
    onFetch: () => new Promise(() => {}),
  });
  const started = Date.now();
  const report = await audit('https://public.example/',
    { targetHosts: ['public.example'], publicOnly: true, auditMode: 'detailed' });
  assert.ok(Date.now() - started < 5000);
  const rows = webCheckRows(report);
  assert.equal(rows.length, 7);
  for (const row of rows) assert.match(row.evidence, /request timed out after 50 ms/, row.id);
});

test('configured webCheckTimeoutMs above the public budget is capped at the budget', async () => {
  const { audit } = makeWebCheckAudit({
    webCheckTimeoutMs: 60000,
    onFetch: (endpoint, target) => endpoint === 'dns'
      ? new Promise(() => {})
      : webCheckPayloads(target)[endpoint],
  });
  const started = Date.now();
  const report = await audit('https://public.example/',
    { targetHosts: ['public.example'], publicOnly: true, auditMode: 'detailed' });
  assert.ok(Date.now() - started < 6000);
  const rows = webCheckRows(report);
  assert.equal(rows.length, 7);
  const dns = rows.find(check => check.id === 'web-check-dns');
  assert.match(dns.evidence, /request timed out after 3000 ms/);
});

test('malformed bridge findings still fail loudly with TypeError', async () => {
  const bridge = {
    async fetchChecks(url) {
      const finding = mapWebCheckPayload('dns', url, webCheckPayloads(url).dns);
      return [{ ...finding, severity: 'catastrophic' }];
    },
  };
  const { audit } = makeWebCheckAudit({ bridge });
  await assert.rejects(
    audit('https://public.example/',
      { targetHosts: ['public.example'], publicOnly: true, auditMode: 'detailed' }),
    TypeError,
  );
});

test('invalid Web-Check factory configuration throws at startup', () => {
  assert.throws(() => createWebAudit({
    allowedHosts: [getOwnHost()], webCheckFetchJson: async () => ({}), webCheckBaseUrl: 'https://example.com',
  }), TypeError);
  assert.throws(() => createWebAudit({ allowedHosts: [getOwnHost()], webCheck: {} }), TypeError);
  assert.throws(() => createWebAudit({
    allowedHosts: [getOwnHost()], webCheckFetchJson: async () => ({}), webCheckDeadlineMs: 0,
  }), TypeError);
});

test('webCheckDeadlineMs must be a positive finite integer (L4, sibling of N3b)', () => {
  for (const webCheckDeadlineMs of [0.5, 0.9, 1.5, 0, -1, NaN, Infinity, -Infinity]) {
    assert.throws(
      () => createWebAudit({ allowedHosts: [getOwnHost()], webCheckDeadlineMs }),
      TypeError,
      `webCheckDeadlineMs=${webCheckDeadlineMs} should be rejected`,
    );
  }
  assert.doesNotThrow(() => createWebAudit({ allowedHosts: [getOwnHost()] }));
  assert.doesNotThrow(() => createWebAudit({ allowedHosts: [getOwnHost()], webCheckDeadlineMs: 1 }));
  assert.doesNotThrow(() => createWebAudit({ allowedHosts: [getOwnHost()], webCheckDeadlineMs: 50 }));
});

// ---- AbortSignal wiring ----

test('pre-aborted signal returns an aborted report without any fetch', async () => {
  const controller = new AbortController();
  controller.abort();
  assert.throws(() => createWebAudit({ allowedHosts: ['owner.example'], signal: {} }), TypeError);
  let transportCalls = 0;
  let dnsCalls = 0;
  let mailCalls = 0;
  const audit = createWebAudit({
    allowedHosts: ['owner.example'], signal: controller.signal,
    async transport() { transportCalls += 1; return { target, httpStatus: 200, checks: [] }; },
    async dns() { dnsCalls += 1; return []; },
    async mail() { mailCalls += 1; return []; },
  });
  const report = await audit(target);
  assert.equal(report.aborted, true);
  assert.equal(report.httpStatus, null);
  assert.deepEqual(report.checks, []);
  assert.equal(transportCalls, 0);
  assert.equal(dnsCalls, 0);
  assert.equal(mailCalls, 0);
});

test('abort during a hanging asset stage returns promptly with collected checks', { timeout: 10000 }, async () => {
  const controller = new AbortController();
  let entered;
  const enteredPromise = new Promise(resolve => { entered = resolve; });
  const { audit, asset } = makeAssetAudit({
    html: '<script src="/app.js"></script>',
    handler: () => { entered(); return new Promise(() => {}); },
  });
  const started = Date.now();
  const pending = audit('https://public.example/',
    { targetHosts: ['public.example'], publicOnly: true, auditMode: 'detailed', signal: controller.signal });
  await enteredPromise;
  controller.abort();
  const report = await pending;
  assert.ok(Date.now() - started < 5000);
  assert.equal(report.aborted, true);
  assert.equal(report.httpStatus, 200);
  assert.ok(asset.readerCalls.length >= 1);
  assertNoAssetChecks(report);
  assert.ok(report.checks.some(check => check.id === 'js-inventory'));
});

test('signal-only abort during the first asset fetch stops further asset reader calls', async () => {
  const controller = new AbortController();
  const { audit, asset } = makeAssetAudit({
    html: '<script src="/a.js"></script><script src="/b.js"></script><script src="/c.js"></script>',
    handler: async () => {
      controller.abort();
      return { status: 200, contentType: 'application/javascript', bodyText: 'console.log(1);' };
    },
  });
  const report = await audit('https://public.example/',
    { targetHosts: ['public.example'], publicOnly: true, auditMode: 'detailed', signal: controller.signal });
  assert.equal(asset.readerCalls.length, 1);
  assert.equal(report.aborted, true);
});

test('abort during a hanging transport returns promptly with an aborted report', { timeout: 10000 }, async () => {
  const controller = new AbortController();
  let entered;
  const enteredPromise = new Promise(resolve => { entered = resolve; });
  let dnsCalls = 0;
  let mailCalls = 0;
  const audit = createWebAudit({
    allowedHosts: ['owner.example'],
    async transport() { entered(); return new Promise(() => {}); },
    async dns() { dnsCalls += 1; return []; },
    async mail() { mailCalls += 1; return []; },
  });
  const started = Date.now();
  const pending = audit(target, { signal: controller.signal });
  await enteredPromise;
  controller.abort();
  const report = await pending;
  assert.ok(Date.now() - started < 5000);
  assert.equal(report.aborted, true);
  assert.equal(report.httpStatus, null);
  assert.deepEqual(report.checks, []);
  assert.equal(dnsCalls, 0);
  assert.equal(mailCalls, 0);
});

test('abort during a hanging DNS stage returns promptly with collected checks', { timeout: 10000 }, async () => {
  const controller = new AbortController();
  let entered;
  const enteredPromise = new Promise(resolve => { entered = resolve; });
  const audit = createWebAudit({
    allowedHosts: ['owner.example'],
    async transport(url) {
      return { target: url, httpStatus: 200, checks: [{ id: 'hsts', category: 'headers', title: 'HSTS', status: 'observed' }] };
    },
    async dns() { entered(); return new Promise(() => {}); },
    async mail() { return []; },
  });
  const started = Date.now();
  const pending = audit(target, { signal: controller.signal });
  await enteredPromise;
  controller.abort();
  const report = await pending;
  assert.ok(Date.now() - started < 5000);
  assert.equal(report.aborted, true);
  assert.equal(report.httpStatus, 200);
  assert.ok(report.checks.some(check => check.id === 'hsts'));
  assert.ok(report.checks.some(check => check.id === 'public-dns-unavailable'));
});

// L1b: the script-evidence catch must key on the live signal, not on the
// error name. An abort-named rejection while the signal is still alive is
// a stage failure, not a caller abort: it must surface unchanged instead
// of falling through to `inspected.summary` (a masking TypeError). The
// collector is injected because the pinned reader path cannot produce
// this rejection today (per-script fetch failures are counted inside
// collectScriptEvidence). A genuine abort mid-collect still resolves the
// partial report; the script evidence itself is discarded in that case.
function scriptAbortAudit(onCollect) {
  const advisories = projectRetireRepository({
    jquery: { vulnerabilities: [{ below: '4.0.0', identifiers: { CVE: ['CVE-2020-12345'] } }] },
  }, source, 'e'.repeat(64), new Date().toISOString());
  let collectCalls = 0;
  const audit = createWebAudit({
    allowedHosts: [getOwnHost()], advisories, inspectOwnScripts: true,
    async scriptEvidenceCollector() {
      collectCalls += 1;
      return onCollect();
    },
    async dns() { return []; },
    async mail() { return []; },
    async transport(url, options) {
      options.onAddress?.('93.184.216.34');
      options.onHtml?.('<script src="/app.js"></script>');
      return { target: url, httpStatus: 200, checks: [] };
    },
  });
  return { audit, collectCalls: () => collectCalls };
}

test('abort-named script evidence error with a live signal surfaces unchanged (L1b)', async () => {
  const controller = new AbortController();
  const abortError = new DOMException('collector aborted upstream', 'AbortError');
  const { audit, collectCalls } = scriptAbortAudit(() => { throw abortError; });
  await assert.rejects(
    audit(getOwnTarget(), { signal: controller.signal }),
    (error) => error === abortError && error.name === 'AbortError',
  );
  assert.equal(controller.signal.aborted, false);
  assert.equal(collectCalls(), 1);
});

test('abort during script evidence collection resolves the partial report (L1b)', async () => {
  const controller = new AbortController();
  const { audit, collectCalls } = scriptAbortAudit(() => {
    controller.abort();
    throw controller.signal.reason;
  });
  const report = await audit(getOwnTarget(), { signal: controller.signal });
  assert.equal(collectCalls(), 1);
  assert.equal(report.aborted, true);
  assert.equal(report.httpStatus, 200);
  assert.ok(report.checks.some(check => check.id === 'js-inventory'));
});

const ERROR_STACK_BODY = 'Error: SECRET_MESSAGE_BOOM\n'
  + '    at foo (/srv/SECRET_FIXTURE/app.js:12:3)\n'
  + '    at bar (/srv/SECRET_FIXTURE/app.js:20:5)';

function errorResponseAudit(body, status) {
  return createWebAudit({
    allowedHosts: ['owner.example'],
    async transport(url, options) {
      options.onHtml?.(null);
      options.onErrorResponse?.({ status, headers: { server: 'nginx/1.24.0' }, body, truncated: false });
      return {
        target: url, httpStatus: status, observedAt: '2026-12-13T00:00:00Z',
        checks: [{ id: 'head-response', category: 'headers', status: 'unverified', observedValue: `HTTP ${status}` }],
      };
    },
    async dns() { return []; },
    async mail() { return []; },
  });
}

test('audit surfaces exactly one candidate disclosure row for a 500 stack body and keeps the body out', async () => {
  const report = await errorResponseAudit(ERROR_STACK_BODY, 500)(target);
  const rows = report.checks.filter(check => check.id === 'debug-error-disclosure');
  assert.equal(rows.length, 1);
  assert.equal(rows[0].status, 'review');
  assert.equal(rows[0].severity, 'high');
  assert.equal(rows[0].confidence, 'candidate');
  assert.equal(rows[0].candidateOnly, true);
  assert.equal(rows[0].confirmedVulnerability, false);
  assert.equal(rows[0].scoreable, false);
  assert.doesNotMatch(JSON.stringify(report), /SECRET_FIXTURE|SECRET_MESSAGE_BOOM|app\.js/);
});

test('audit adds no disclosure row for a plain 404 body or a 200 status', async () => {
  const plain = await errorResponseAudit('Not Found', 404)(target);
  assert.ok(!plain.checks.some(check => check.id === 'debug-error-disclosure'));
  const ok = await errorResponseAudit(ERROR_STACK_BODY, 200)(target);
  assert.ok(!ok.checks.some(check => check.id === 'debug-error-disclosure'));
});

test('simple mode withholds the disclosure row through mode projection', async () => {
  const withheldTotal = (report) => Object.values(report.modeProjection.withheldCounts).reduce((sum, count) => sum + count, 0);
  const stackReport = await errorResponseAudit(ERROR_STACK_BODY, 500)(target, { auditMode: 'simple' });
  const plainReport = await errorResponseAudit('Internal Server Error', 500)(target, { auditMode: 'simple' });
  assert.ok(!stackReport.checks.some(check => check.id === 'debug-error-disclosure'));
  assert.equal(stackReport.modeProjection.total, stackReport.checks.length + withheldTotal(stackReport));
  assert.ok(stackReport.modeProjection.withheldCounts.server >= 1);
  assert.equal(stackReport.modeProjection.total, plainReport.modeProjection.total + 1);
  assert.equal(stackReport.checks.length, plainReport.checks.length);
  assert.equal(withheldTotal(stackReport), withheldTotal(plainReport) + 1);
});
