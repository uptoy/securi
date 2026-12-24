// N10 risk 3: production images set no PORTFOLIO_AUDIT_PRODUCT_ADVISORIES,
// so no verified product-advisory source is configured. The audit must still
// emit an explicit unverified product-cve-correlation row (scoreable:false)
// instead of omitting it, so totals and coverage never imply
// "checked, 0 candidates". Synthetic fixtures only; no network.
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { test } from 'node:test';
import { getOwnHost, getOwnTarget } from '../src/own-host.mjs';
import { createWebAudit } from '../src/web-audit.mjs';
import { selectModeChecks } from '../src/web-mode-policy.mjs';
import {
  buildUnverifiedProductAdvisoryCheck, inspectProductAdvisories, prepareProductAdvisories,
} from '../src/web-product-advisories.mjs';
import { buildAuditReportModel, summarizeWebAudit } from '../src/web-score.mjs';
import { isRecord } from '../src/web-types.mjs';
import type { WebAuditFn } from '../src/web-audit.mjs';

type ProductModeCheck = {
  readonly id: string;
  readonly category: string;
  readonly title: string;
  readonly status: string;
  readonly scoreable: boolean;
  [key: string]: unknown;
};

const REVIEWED_AT = '2026-12-11T13:17:20.000Z';
const NOW = new Date('2026-12-12T00:00:00Z');
const DIGEST = 'b'.repeat(64);
const target = 'https://owner.example/';

function assertUnverifiedProductRow(row: unknown, label: string): void {
  assert.ok(row !== undefined && row !== null, `${label}: product row exists`);
  if (!isRecord(row)) assert.fail(`${label}: product row must be an object`);
  assert.equal(row['id'], 'product-cve-correlation', label);
  assert.equal(row['category'], 'cve', label);
  assert.equal(row['title'], 'CMS・プラグイン・Web サーバーの CVE 照合', label);
  assert.equal(row['status'], 'unverified', label);
  assert.equal(row['scoreable'], false, label);
  assert.deepEqual(row['candidates'], [], label);
  assert.equal(row['observedValue'], '未照合（データ未構成）', label);
  assert.equal(row['unverifiedReason'], 'data-not-configured', label);
  const evidence: unknown = row['evidence'];
  if (typeof evidence !== 'string') assert.fail(`${label}: product row evidence must be a string`);
  assert.match(evidence, /検証済みの製品アドバイザリーが構成されていません/, label);
  assert.equal(row['source'], undefined, label);
  assert.equal(row['sourceUrl'], undefined, label);
}

test('inspectProductAdvisories without a configured source returns the explicit unverified row', () => {
  const signals = [{ id: 'cms', detections: [{
    kind: 'cms', product: 'wordpress', version: '6.2.2', versionBasis: 'declared',
    confidence: 'high', basis: [{ code: 'generator' }],
  }] }];
  const snapshots: readonly (readonly [string, unknown])[] = [
    ['undefined', undefined],
    ['null', null],
    ['[object Object]', {}],
    ['not-a-snapshot', 'not-a-snapshot'],
    ['42', 42],
  ];
  for (const [snapshotLabel, snapshot] of snapshots) {
    assertUnverifiedProductRow(inspectProductAdvisories(signals, snapshot, { now: NOW }), snapshotLabel);
  }
  assertUnverifiedProductRow(buildUnverifiedProductAdvisoryCheck(), 'builder');
  assert.deepEqual(
    inspectProductAdvisories(signals, undefined, { now: NOW }),
    buildUnverifiedProductAdvisoryCheck(),
  );
});

test('a configured product-advisory source still matches instead of returning the unconfigured row', () => {
  const content = Buffer.from(JSON.stringify({
    format: 'product-advisories-v1', reviewedAt: REVIEWED_AT,
    records: [{
      kind: 'cms', vendor: 'wordpress', product: 'wordpress', cve: 'CVE-2099-9001',
      sourceUrl: 'https://wordpress.org/news/2099/01/synthetic-fixture/',
      sourceSha256: DIGEST, ranges: [{ from: '6.1', fixed: '6.2.3' }],
    }],
  }));
  const snapshot = prepareProductAdvisories(content, createHash('sha256').update(content).digest('hex'));
  const detection = {
    kind: 'cms', product: 'wordpress', version: '6.2.2', versionBasis: 'declared',
    confidence: 'high', basis: [{ code: 'generator' }],
  };
  const result = inspectProductAdvisories([{ id: 'cms', detections: [detection] }], snapshot, { now: NOW });
  assert.equal(result.status, 'review');
  assert.equal(result.candidates.length, 1);
  assert.equal(result.scoreable, false, 'configured rows keep scoreable:false too');
  assert.doesNotMatch(result.evidence, /構成されていません/);
});

function unconfiguredAudit(allowedHosts: readonly string[] = ['owner.example']): WebAuditFn {
  return createWebAudit({
    allowedHosts,
    async transport(url, options) {
      if (typeof url !== 'string') assert.fail('transport url must be a string');
      await options?.onHtml?.(
        '<meta name="generator" content="WordPress 6.5.2"><script src="/app.js"></script>',
        { upgradeInsecureRequests: null },
      );
      return { target: url, httpStatus: 200, observedAt: '2026-12-12T00:00:00Z', checks: [] };
    },
    async dns() { await Promise.resolve(); return []; },
    async mail() { await Promise.resolve(); return []; },
  });
}

test('web audit without productAdvisories emits exactly one unverified product row in default and detailed modes', async () => {
  const report = await unconfiguredAudit()(target);
  const rows = report.checks.filter(check => check.id === 'product-cve-correlation');
  assert.equal(rows.length, 1, 'default mode');
  assertUnverifiedProductRow(rows[0], 'default mode');
  // Detailed mode is own-host only; run it on the registered own target.
  const ownTarget = getOwnTarget();
  const detailed = await unconfiguredAudit([getOwnHost()])(ownTarget, { auditMode: 'detailed' });
  const detailedRows = detailed.checks.filter(check => check.id === 'product-cve-correlation');
  assert.equal(detailedRows.length, 1, 'detailed mode');
  assertUnverifiedProductRow(detailedRows[0], 'detailed mode');
});

test('web audit simple mode displays the unconfigured product row and counts it in the projection total', async () => {
  const report = await unconfiguredAudit()(target, { auditMode: 'simple' });
  const rows = report.checks.filter(check => check.id === 'product-cve-correlation');
  assert.equal(rows.length, 1, 'simple mode must show the row like cve/kev/eol, not withhold it');
  assertUnverifiedProductRow(rows[0], 'simple');
  const projection = report.modeProjection;
  assert.ok(projection, 'simple mode carries modeProjection');
  const withheld = Object.values(projection.withheldCounts).reduce((sum, n) => sum + n, 0);
  assert.equal(projection.displayedCount + withheld, projection.total);
  assert.equal(projection.displayedCount, report.checks.length);
  // The policy itself keeps the row in simple mode.
  const productCheck: ProductModeCheck = { ...buildUnverifiedProductAdvisoryCheck() };
  assert.deepEqual(
    selectModeChecks([productCheck], 'simple').map(c => c.id),
    ['product-cve-correlation'],
  );
});

test('an unconfigured product row stays in the coverage denominator as unconfirmed and out of scoring', () => {
  const product = buildUnverifiedProductAdvisoryCheck();
  const base = { id: 'hsts', category: 'headers', title: 'HSTS', status: 'observed' };
  const withProduct = summarizeWebAudit({ checks: [base, product] });
  assert.equal(withProduct.coverage.total, 2);
  assert.equal(withProduct.coverage.denominator, 2);
  assert.equal(withProduct.coverage.determined, 1, 'unverified is not determined, never a zero-match');
  assert.equal(withProduct.coverage.unconfirmed, 1);
  assert.equal(withProduct.coverage.percent, 50);
  const scored = withProduct.checks.find(check => check.id === 'product-cve-correlation');
  if (scored === undefined) assert.fail('scored product row must exist');
  assert.equal(scored.status, 'unconfirmed', 'unverified normalizes to unconfirmed in scoring');
  assert.equal(scored.scoreable, false);
  assert.equal(scored.scoreKind, 'unscored');
  assert.equal(scored.points, null, 'scoreable:false is excluded from points, not scored 0');
  // Contrast: omitting the row shrinks the denominator back to a clean 1/1.
  const withoutProduct = summarizeWebAudit({ checks: [base] });
  assert.equal(withoutProduct.coverage.total, 1);
  assert.equal(withoutProduct.coverage.percent, 100);
});

test('report model shows the product summary as unconfirmed and never claims a completed zero-match', () => {
  const checks = [
    { id: 'cve-correlation', category: 'cve', title: '既知の CVE 照合', status: 'observed', scoreable: false, observedValue: '' },
    { id: 'eol', category: 'eol', title: 'サポート終了', status: 'observed', scoreable: false, observedValue: '' },
  ];
  // Legacy/limited reports without the row still surface a product summary.
  const missing = buildAuditReportModel({ target, checks: [...checks] });
  const missingSummary = missing.advisories.summaries.find(row => row.title === 'CMS・プラグイン・Web サーバーの CVE 照合');
  assert.ok(missingSummary, 'product summary is present even when the row is absent');
  assert.equal(missingSummary.status, '未確認');
  assert.match(missingSummary.value, /未確認/);
  assert.match(missing.vulnerabilityLine, /照合が未完了の項目があり/);
  assert.doesNotMatch(missing.vulnerabilityLine, /照合が完了し、一致する候補はありませんでした/);

  // And with the explicit unverified row (the production path).
  const present = buildAuditReportModel({ target, checks: [...checks, buildUnverifiedProductAdvisoryCheck()] });
  const presentSummary = present.advisories.summaries.find(row => row.title === 'CMS・プラグイン・Web サーバーの CVE 照合');
  if (presentSummary === undefined) assert.fail('product summary is present when the row is present');
  assert.equal(presentSummary.status, '未確認');
  assert.match(presentSummary.value, /未照合/);
  assert.match(present.vulnerabilityLine, /照合が未完了の項目があり/);
  assert.doesNotMatch(present.vulnerabilityLine, /照合が完了し、一致する候補はありませんでした/);
});
