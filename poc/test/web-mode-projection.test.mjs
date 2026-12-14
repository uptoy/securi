import { getOwnHost, getOwnTarget } from '../src/own-host.mjs';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { projectForMode } from '../src/web-mode-projection.mjs';
import { selectModeChecks } from '../src/web-mode-policy.mjs';
import { createWebAudit } from '../src/web-audit.mjs';

// Displayed in simple mode: allowlisted, DKIM selector, or scoreable scoring-category.
const hsts = { id: 'hsts', category: 'headers', status: 'observed' };
const csp = { id: 'csp', category: 'headers', status: 'missing' };
const dkim2 = { id: 'dkim-2', category: 'mail', status: 'observed' };
const customTls = { id: 'custom-tls-probe', category: 'tls', scoreable: true, status: 'observed' };
// Withheld in simple mode (gap #2 casualties: crawl/asset and detailed-only checks).
const robots = { id: 'robots-txt', category: 'other', scoreable: false, status: 'observed' };
const sitemap = { id: 'sitemap-xml', category: 'other', scoreable: false, status: 'observed' };
const ciphers = { id: 'tls-cipher-suites', category: 'tls', scoreable: false, status: 'unverified' };
const noCategory = { id: 'mystery-check', scoreable: false, status: 'observed' };

const internal = () => [hsts, csp, dkim2, customTls, robots, sitemap, ciphers, noCategory];
const withheldSum = (counts) => Object.values(counts).reduce((sum, n) => sum + n, 0);

test('simple mode retains the internal total and counts withheld items by category', () => {
  // Frozen input proves the projection does not mutate or delete internal items.
  const findings = Object.freeze(internal().map((check) => Object.freeze({ ...check })));
  const projection = projectForMode(findings, 'simple');
  assert.equal(projection.total, 8);
  assert.equal(findings.length, 8);
  assert.deepEqual(projection.displayed.map(({ id }) => id), ['hsts', 'csp', 'dkim-2', 'custom-tls-probe']);
  assert.deepEqual(projection.withheldCounts, { other: 2, tls: 1, unknown: 1 });
  assert.equal(projection.displayed.length + withheldSum(projection.withheldCounts), projection.total);
});

test('simple displayed subset matches selectModeChecks exactly', () => {
  const findings = internal();
  assert.deepEqual(
    projectForMode(findings, 'simple').displayed,
    selectModeChecks(findings, 'simple'),
  );
});

test('detailed mode shows all items with nothing withheld', () => {
  const findings = internal();
  const projection = projectForMode(findings, 'detailed');
  assert.equal(projection.total, findings.length);
  assert.deepEqual(projection.displayed.map(({ id }) => id), findings.map(({ id }) => id));
  assert.deepEqual(projection.withheldCounts, {});
});

test('verified mode shows all items with nothing withheld', () => {
  const findings = internal();
  const projection = projectForMode(findings, 'verified');
  assert.equal(projection.total, findings.length);
  assert.deepEqual(projection.displayed.map(({ id }) => id), findings.map(({ id }) => id));
  assert.deepEqual(projection.withheldCounts, {});
});

test('non-simple modes return a shallow copy of the full list with nothing withheld', () => {
  const findings = internal();
  for (const mode of [undefined, 'public', 'public-simple', 'public-detailed']) {
    const projection = projectForMode(findings, mode);
    // Identity contract: displayed is a copy, never the input array itself,
    // so display code mutating it cannot corrupt the internal list.
    assert.notEqual(projection.displayed, findings, String(mode));
    assert.deepEqual(projection.displayed, findings, String(mode));
    assert.equal(projection.total, findings.length, String(mode));
    assert.deepEqual(projection.withheldCounts, {}, String(mode));
  }
  const probe = projectForMode(findings, 'detailed');
  probe.displayed.push({ id: 'display-only-mutant' });
  assert.equal(findings.length, internal().length);
});

test('simple mode counts prototype-named categories and keeps the invariant', () => {
  const withheldBy = (id, category) => ({ id, category, scoreable: false, status: 'observed' });
  const findings = [
    hsts,
    withheldBy('probe-proto-1', '__proto__'),
    withheldBy('probe-proto-2', '__proto__'),
    withheldBy('probe-ctor', 'constructor'),
    withheldBy('probe-tostring', 'toString'),
    withheldBy('probe-hop', 'hasOwnProperty'),
  ];
  const projection = projectForMode(findings, 'simple');
  assert.equal(projection.total, findings.length);
  assert.deepEqual(projection.displayed.map(({ id }) => id), ['hsts']);
  assert.ok(Object.hasOwn(projection.withheldCounts, '__proto__'));
  assert.equal(projection.withheldCounts['__proto__'], 2);
  assert.equal(projection.withheldCounts.constructor, 1);
  assert.equal(projection.withheldCounts.toString, 1);
  assert.equal(projection.withheldCounts.hasOwnProperty, 1);
  assert.deepEqual(
    projection.withheldCounts,
    Object.fromEntries([['__proto__', 2], ['constructor', 1], ['toString', 1], ['hasOwnProperty', 1]]),
  );
  assert.equal(projection.displayed.length + withheldSum(projection.withheldCounts), projection.total);
  // Counting must not pollute or replace the result object's prototype.
  assert.equal(Object.getPrototypeOf(projection.withheldCounts), Object.prototype);
  assert.equal({}.polluted, undefined);
});

test('empty input projects to an empty display with zero total', () => {
  const projection = projectForMode([], 'simple');
  assert.deepEqual(projection.displayed, []);
  assert.deepEqual(projection.withheldCounts, {});
  assert.equal(projection.total, 0);
});

test('null entries are withheld under the unknown bucket in simple mode', () => {
  const projection = projectForMode([hsts, null, robots], 'simple');
  assert.equal(projection.total, 3);
  assert.deepEqual(projection.displayed.map(({ id }) => id), ['hsts']);
  assert.deepEqual(projection.withheldCounts, { unknown: 1, other: 1 });
  assert.equal(projection.displayed.length + withheldSum(projection.withheldCounts), projection.total);
});

// Integration: createWebAudit projects at its final return. Simple mode
// displays the selectModeChecks subset and retains the internal total plus
// withheld-by-category counts in modeProjection; detailed is unchanged.

function makeProjectionAudit() {
  return createWebAudit({
    allowedHosts: [getOwnHost()],
    async transport(url) {
      return { target: url, httpStatus: 200, observedAt: '2026-12-13T00:00:00Z', checks: [
        { id: 'hsts', category: 'headers', status: 'observed', title: 'HSTS' },
        { id: 'robots-txt', category: 'other', scoreable: false, status: 'observed', title: 'robots' },
      ] };
    },
    async dns() { return []; },
    async mail() { return []; },
  });
}

test('web-audit simple mode retains total and withheld counts in modeProjection', async () => {
  const report = await makeProjectionAudit()(getOwnTarget(), { auditMode: 'simple' });
  assert.ok(report.checks.some(check => check.id === 'hsts'));
  assert.ok(!report.checks.some(check => check.id === 'robots-txt'));
  assert.deepEqual(Object.keys(report.modeProjection).sort(), ['displayedCount', 'total', 'withheldCounts', 'withheldItems']);
  assert.ok(report.modeProjection.withheldItems.some((item) => item.id === 'robots-txt' && item.category === 'other'), 'withheld item names are retained');
  assert.equal(report.modeProjection.displayedCount, report.checks.length);
  assert.ok(report.modeProjection.total > report.checks.length);
  assert.equal(
    report.modeProjection.displayedCount + withheldSum(report.modeProjection.withheldCounts),
    report.modeProjection.total,
  );
  assert.ok((report.modeProjection.withheldCounts.other ?? 0) >= 1);
});

test('web-audit detailed mode is unchanged and carries no modeProjection', async () => {
  const report = await makeProjectionAudit()(getOwnTarget(), { auditMode: 'detailed' });
  assert.equal(report.modeProjection, undefined);
  assert.ok(!('modeProjection' in report));
  assert.ok(report.checks.some(check => check.id === 'hsts'));
  assert.ok(report.checks.some(check => check.id === 'robots-txt'));
});

// Abort during a hanging DNS stage (pattern from web-audit.test.mjs): the
// rows collected so far include a withheld-tier row (robots-txt) that simple
// mode must not display, even in an aborted report.
function makeHangingDnsAudit() {
  let entered;
  const enteredPromise = new Promise(resolve => { entered = resolve; });
  const audit = createWebAudit({
    allowedHosts: [getOwnHost()],
    async transport(url) {
      return { target: url, httpStatus: 200, observedAt: '2026-12-13T00:00:00.000Z', checks: [
        { id: 'hsts', category: 'headers', status: 'observed', title: 'HSTS' },
        { id: 'robots-txt', category: 'other', scoreable: false, status: 'observed', title: 'robots' },
      ] };
    },
    async dns() { entered(); return new Promise(() => {}); },
    async mail() { return []; },
  });
  return { audit, enteredPromise };
}

test('web-audit aborted simple report shows only displayed checks and retains modeProjection', { timeout: 10000 }, async () => {
  const controller = new AbortController();
  const { audit, enteredPromise } = makeHangingDnsAudit();
  const pending = audit(getOwnTarget(), { auditMode: 'simple', signal: controller.signal });
  await enteredPromise;
  controller.abort();
  const report = await pending;
  assert.equal(report.aborted, true);
  assert.equal(report.httpStatus, 200);
  assert.ok(report.checks.some(check => check.id === 'hsts'));
  assert.ok(!report.checks.some(check => check.id === 'robots-txt'));
  assert.deepEqual(Object.keys(report.modeProjection).sort(), ['displayedCount', 'total', 'withheldCounts', 'withheldItems']);
  assert.ok(report.modeProjection.withheldItems.some((item) => item.id === 'robots-txt'), 'aborted report retains withheld item names');
  assert.equal(report.modeProjection.displayedCount, report.checks.length);
  assert.equal(
    report.modeProjection.displayedCount + withheldSum(report.modeProjection.withheldCounts),
    report.modeProjection.total,
  );
  assert.ok((report.modeProjection.withheldCounts.other ?? 0) >= 1);
});

test('web-audit aborted detailed report is unprojected and carries no modeProjection', { timeout: 10000 }, async () => {
  const controller = new AbortController();
  const { audit, enteredPromise } = makeHangingDnsAudit();
  const pending = audit(getOwnTarget(), { auditMode: 'detailed', signal: controller.signal });
  await enteredPromise;
  controller.abort();
  const report = await pending;
  assert.equal(report.aborted, true);
  assert.ok(!('modeProjection' in report));
  assert.ok(report.checks.some(check => check.id === 'hsts'));
  assert.ok(report.checks.some(check => check.id === 'robots-txt'));
});

test('web-audit pre-aborted simple report carries an empty modeProjection', async () => {
  const controller = new AbortController();
  controller.abort();
  const audit = createWebAudit({
    allowedHosts: [getOwnHost()], signal: controller.signal,
    async transport() { assert.fail('Unexpected transport call.'); },
    async dns() { assert.fail('Unexpected dns call.'); },
    async mail() { assert.fail('Unexpected mail call.'); },
  });
  const report = await audit(getOwnTarget(), { auditMode: 'simple' });
  assert.equal(report.aborted, true);
  assert.deepEqual(report.checks, []);
  assert.deepEqual(report.modeProjection, { total: 0, displayedCount: 0, withheldCounts: {} });
});

// The limited-scope early return only runs without an explicit mode, so it
// is never simple mode: its cookies/https filter is scope exclusion, not
// tier withholding, and it carries no modeProjection (see web-audit.mjs).
test('web-audit limited-scope report carries no modeProjection', async () => {
  const audit = createWebAudit({
    allowedHosts: ['owner.example'],
    async transport(target, options) {
      options.onProgress('requesting');
      return { target, httpStatus: 200, checks: [
        { id: 'csp', category: 'headers' },
        { id: 'cookie-flags', category: 'cookies' },
        { id: 'https-redirect', category: 'https' },
      ] };
    },
    async dns() { return [{ id: 'dns-mx' }]; },
    async mail() { assert.fail('Unexpected mail authentication check.'); },
  });
  const report = await audit('https://public.example/', { targetHosts: ['public.example'], publicOnly: true });
  assert.deepEqual(report.checks.map(check => check.id), ['csp', 'dns-mx', 'limited-scope']);
  assert.ok(!('modeProjection' in report));
  assert.equal(report.publicLookup, true, 'limited-scope public reports keep the public flag so scores stay hidden');
});

test('web-audit pre-aborted public report keeps auditMode and publicLookup flags', async () => {
  const controller = new AbortController();
  controller.abort();
  const audit = createWebAudit({
    allowedHosts: ['public.example'], signal: controller.signal,
    async transport() { assert.fail('Unexpected transport call.'); },
    async dns() { assert.fail('Unexpected dns call.'); },
    async mail() { assert.fail('Unexpected mail call.'); },
  });
  const report = await audit('https://public.example/', {
    targetHosts: ['public.example'], publicOnly: true, auditMode: 'simple',
  });
  assert.equal(report.aborted, true);
  assert.equal(report.auditMode, 'simple');
  assert.equal(report.publicLookup, true);
});

test('simple mode keeps a category-less frame check (AK32)', () => {
  const frameNoCategory = { id: 'frame', scoreable: false, status: 'observed' };
  assert.deepEqual(selectModeChecks([frameNoCategory], 'simple'), [frameNoCategory]);
  const projection = projectForMode([frameNoCategory, noCategory], 'simple');
  assert.deepEqual(projection.displayed.map(({ id }) => id), ['frame']);
  assert.deepEqual(projection.withheldCounts, { unknown: 1 });
});
