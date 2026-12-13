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
] } }, source, 'b'.repeat(64));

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
  const cve = report.checks.find(check => check.category === 'cve');
  assert.equal(cve.status, 'review');
  assert.equal(report.checks.filter(check => check.category === 'cve').length, 1);
  assert.match(cve.observedValue, /jquery 2.9.0/);
  assert.doesNotMatch(JSON.stringify(report), /token|<script|ignore-this/);
});

test('conflicting pinned Vue URLs do not supply CVE candidates in either mode', async () => {
  const approved = 'https://aigent-ace.com/';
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
    allowedHosts: ['aigent-ace.com'], advisories, inspectOwnScripts: true,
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

test('supported AngularJS evidence uses the canonical advisory key and unvalidated snapshots are rejected', async () => {
  assert.throws(() => createWebAudit({ allowedHosts: ['owner.example'], feodo: {} }), /Unverified reputation/);
  const audit = createWebAudit({
    allowedHosts: ['owner.example'],
    advisories: projectRetireAdvisories({ angularjs: { vulnerabilities: [
      { below: '2.0.0', identifiers: { CVE: ['CVE-2020-12345'] } },
    ] } }, source, 'b'.repeat(64)),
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

const ASSET_CHECK_IDS = ['js-library-versions', 'asset-external-references', 'js-dangerous-api-candidates', 'asset-secret-masking'];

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
    allowedHosts: ['owner.example', 'aigent-ace.com'],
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
  assertNoAssetChecks(await own.audit('https://aigent-ace.com/', { auditMode: 'simple' }));
  assertNoAssetChecks(await own.audit('https://aigent-ace.com/'));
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
  const report = await audit('https://aigent-ace.com/', { auditMode: 'detailed' });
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

test('asset findings never embed raw secrets or feed CVE correlation', async () => {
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
  assert.equal(report.checks.find(check => check.id === 'cve-correlation')?.status, 'unverified');
});

test('transport failure reports contain no asset checks and never invoke the asset reader', async () => {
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
  assertNoAssetChecks(report);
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
    allowedHosts: ['owner.example', 'aigent-ace.com'],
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
  const report = await audit('https://aigent-ace.com/', { auditMode: 'detailed' });
  assert.equal(calls.length, 13);
  assert.deepEqual(
    calls.map(url => new URL(url).pathname.split('/').pop()),
    ['dns', 'caa-records', 'mail-config', 'hsts', 'headers', 'http-security', 'redirects',
      'mixed-content', 'ssl', 'robots-txt', 'security-txt', 'sitemap', 'breaches'],
  );
  for (const url of calls) {
    assert.doesNotMatch(url, /\/api\?url=/);
    assert.equal(new URL(url).searchParams.get('url'), 'https://aigent-ace.com/');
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
  const own = 'https://aigent-ace.com/';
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
  const report = await audit('https://aigent-ace.com/', { auditMode: 'detailed' });
  const row = report.checks.find(check => check.id === 'web-check-sitemap');
  assert.equal(row.status, 'unconfirmed');
  assert.match(row.evidence, /not confirmed: No sitemap found/);
});

test('fetch failure becomes unconfirmed rows through the bridge and the audit still succeeds', async () => {
  const { audit, calls } = makeWebCheckAudit({
    onFetch: async () => { throw new Error('connect ECONNREFUSED 127.0.0.1:3001'); },
  });
  const report = await audit('https://aigent-ace.com/', { auditMode: 'detailed' });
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
  const report = await audit('https://aigent-ace.com/', { auditMode: 'detailed' });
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
    allowedHosts: ['aigent-ace.com'],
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
  const report = await audit('https://aigent-ace.com/', { auditMode: 'detailed' });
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
    allowedHosts: ['aigent-ace.com'], webCheckFetchJson: async () => ({}), webCheckBaseUrl: 'https://example.com',
  }), TypeError);
  assert.throws(() => createWebAudit({ allowedHosts: ['aigent-ace.com'], webCheck: {} }), TypeError);
  assert.throws(() => createWebAudit({
    allowedHosts: ['aigent-ace.com'], webCheckFetchJson: async () => ({}), webCheckDeadlineMs: 0,
  }), TypeError);
});

test('webCheckDeadlineMs must be a positive finite integer (L4, sibling of N3b)', () => {
  for (const webCheckDeadlineMs of [0.5, 0.9, 1.5, 0, -1, NaN, Infinity, -Infinity]) {
    assert.throws(
      () => createWebAudit({ allowedHosts: ['aigent-ace.com'], webCheckDeadlineMs }),
      TypeError,
      `webCheckDeadlineMs=${webCheckDeadlineMs} should be rejected`,
    );
  }
  assert.doesNotThrow(() => createWebAudit({ allowedHosts: ['aigent-ace.com'] }));
  assert.doesNotThrow(() => createWebAudit({ allowedHosts: ['aigent-ace.com'], webCheckDeadlineMs: 1 }));
  assert.doesNotThrow(() => createWebAudit({ allowedHosts: ['aigent-ace.com'], webCheckDeadlineMs: 50 }));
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
