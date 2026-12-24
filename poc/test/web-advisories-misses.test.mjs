// 所有：S2。R14-02〜R14-07・R14-11 の漏検修正（全 GHSA 報告、大文字/+build 版、
// 統一鮮度モジュールの配線、照合上限の順序非依存化、製品アドバイザリの3状態区別、
// KEV 行の理由の帰属、旧形式投影の脱落の可視化）を合成データで固定する。通信しない。
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { test } from 'node:test';
import { classifyVersion, inspectAdvisories, inspectAdvisoryChecks, isKevCatalogFresh, prepareKevCatalog, prepareRetireCatalog, projectRetireAdvisories, } from '../src/web-advisories.mjs';
import { inspectLifecycle, prepareLifecycle } from '../src/web-eol.mjs';
import { inspectProductAdvisories, prepareProductAdvisories } from '../src/web-product-advisories.mjs';
const SOURCE = 'https://github.com/RetireJS/retire.js/blob/' + 'a'.repeat(40) + '/repository/jsrepository-v6.json';
const DIGEST = 'b'.repeat(64);
const PUBLISHED = '2026-12-11T13:17:20.000Z';
const NOW = new Date('2026-12-12T00:00:00Z');
const DAY = 86_400_000;
const legacy = prepareRetireCatalog({ source: SOURCE, digest: DIGEST, publishedAt: PUBLISHED,
    rules: [{ name: 'jquery', below: '2.0.0', from: null, ids: ['CVE-2020-11022'] }] });
function classifiedOf(raw) {
    const result = classifyVersion(raw);
    if (result.kind === 'invalid')
        assert.fail(`unexpected invalid version: ${raw}`);
    return result;
}
function legacyRulesOf(catalog) {
    if (!('rules' in catalog))
        assert.fail('expected legacy catalog rules');
    return catalog.rules;
}
test('R14-02: a rule with multiple GHSA IDs reports every ID, with or without a CVE', () => {
    const ghsaOnly = prepareRetireCatalog({ format: 'retire-v2', source: SOURCE, digest: DIGEST, publishedAt: PUBLISHED,
        identifiers: ['CVE', 'GHSA'], components: [{ name: 'mylib',
                extractors: { filename: [], uri: [], filecontent: [], filecontentreplace: [], hashes: {} },
                rules: [{ below: '2.0.0', excludes: [], cve: [], ghsa: ['GHSA-2222-3333-4444', 'GHSA-5555-6666-7777', 'GHSA-8888-9999-2222'] }] }] });
    const found = inspectAdvisories([{ name: 'mylib', version: '1.0.0', method: 'filecontent' }], ghsaOnly, { now: NOW });
    assert.deepEqual((found.candidates ?? []).map((row) => row.ghsa).sort(), ['GHSA-2222-3333-4444', 'GHSA-5555-6666-7777', 'GHSA-8888-9999-2222']);
    const withCve = prepareRetireCatalog({ format: 'retire-v2', source: SOURCE, digest: DIGEST, publishedAt: PUBLISHED,
        identifiers: ['CVE', 'GHSA'], components: [{ name: 'mylib',
                extractors: { filename: [], uri: [], filecontent: [], filecontentreplace: [], hashes: {} },
                rules: [{ below: '2.0.0', excludes: [], cve: ['CVE-2099-0001'], ghsa: ['GHSA-2222-3333-4444', 'GHSA-5555-6666-7777'] }] }] });
    const mixed = inspectAdvisories([{ name: 'mylib', version: '1.0.0', method: 'filecontent' }], withCve, { now: NOW });
    assert.deepEqual([...new Set((mixed.candidates ?? []).flatMap((row) => [row.cve, row.ghsa]).filter(Boolean))].sort(), ['CVE-2099-0001', 'GHSA-2222-3333-4444', 'GHSA-5555-6666-7777']);
});
test('R14-03: uppercase suffixes classify by their lowercased form and +build metadata is ignored', () => {
    assert.equal(classifyVersion('1.12.4-RC1').kind, 'prerelease');
    assert.deepEqual({ ...classifyVersion('1.12.4+build.5') }, { kind: 'release', version: '1.12.4', base: '1.12.4' });
    assert.equal(classifyVersion('1.12.4_SECURITY').kind, 'distributor');
    assert.equal(classifiedOf('1.12.4-RC1').version, '1.12.4-rc1');
    const matched = inspectAdvisories([{ name: 'jquery', version: '1.12.4-RC1', method: 'filecontent' }], legacy, { now: NOW });
    assert.equal(matched.status, 'review');
    assert.match(matched.observedValue, /jquery 1\.12\.4-rc1 → CVE-2020-11022/);
    const invalid = inspectAdvisories([
        { name: 'jquery', version: '1.12.4', method: 'filecontent' },
        { name: 'jquery', version: '!!invalid!!', method: 'filecontent' },
    ], legacy, { now: NOW });
    assert.match(invalid.observedValue, /解釈できない版 1件は未照合/);
});
test('R14-04: every diagnostic freshness gate keeps its window through the shared module', () => {
    // T-007 unified rule for the 45-day feeds: one window, one 1-day future tolerance (DATA_FRESHNESS_SKEW_MS).
    // EOL も同じ猶予で統一済み（再監査是正）。境界は包含する。
    assert.equal(isKevCatalogFresh('2026.12.13', NOW), true);
    assert.equal(isKevCatalogFresh('2026.12.14', NOW), false);
    assert.equal(isKevCatalogFresh('2026.10.28', NOW), true); // exactly 45 days: still fresh
    assert.equal(isKevCatalogFresh('2026.10.27', NOW), false);
    const futureRetire = prepareRetireCatalog({ source: SOURCE, digest: DIGEST, publishedAt: '2026-12-12T12:00:00.000Z',
        rules: [{ name: 'jquery', below: '2.0.0', from: null, ids: ['CVE-2020-11022'] }] });
    assert.equal(inspectAdvisories([{ name: 'jquery', version: '1.0.0', method: 'filecontent' }], futureRetire, { now: NOW }).status, 'review');
    const farFutureRetire = prepareRetireCatalog({ source: SOURCE, digest: DIGEST, publishedAt: '2026-12-14T00:00:00.000Z',
        rules: [{ name: 'jquery', below: '2.0.0', from: null, ids: ['CVE-2020-11022'] }] });
    assert.equal(inspectAdvisories([{ name: 'jquery', version: '1.0.0', method: 'filecontent' }], farFutureRetire, { now: NOW }).status, 'unverified');
    // Expiry warning (T-007): present only when expiry is within 7 days.
    const expiringRetire = prepareRetireCatalog({ source: SOURCE, digest: DIGEST,
        publishedAt: PUBLISHED,
        rules: [{ name: 'jquery', below: '2.0.0', from: null, ids: ['CVE-2020-11022'] }] });
    const expiringCheck = inspectAdvisories([{ name: 'jquery', version: '1.0.0', method: 'filecontent' }], expiringRetire, { now: new Date(Date.parse(PUBLISHED) + 40 * DAY) });
    assert.match(expiringCheck.evidence, /まで5日以内です/);
    assert.doesNotMatch(inspectAdvisories([{ name: 'jquery', version: '1.0.0', method: 'filecontent' }], legacy, { now: NOW }).evidence, /失効まで/);
    const edgeRetire = prepareRetireCatalog({ source: SOURCE, digest: DIGEST,
        publishedAt: new Date(Date.parse(PUBLISHED) + 45 * DAY).toISOString(),
        rules: [{ name: 'jquery', below: '2.0.0', from: null, ids: ['CVE-2020-11022'] }] });
    assert.equal(inspectAdvisories([{ name: 'jquery', version: '1.0.0', method: 'filecontent' }], edgeRetire, { now: new Date(Date.parse(PUBLISHED) + 45 * DAY) }).status, 'review');
    const lifecycle = prepareLifecycle([{
            product: 'vue', generatedAt: '2026-12-12T12:00:00.000Z', digest: 'c'.repeat(64),
            releases: [{ cycle: '3', securityEnded: false, activeEnded: false, securityEndedOn: null }],
        }]);
    // generatedAt は NOW より12時間未来で、統一猶予（1日）内にあるため鮮度内として扱う。
    assert.equal(inspectLifecycle([{ name: 'vue', version: '3.5.13', method: 'filecontent' }], lifecycle, NOW).status, 'observed');
});
test('R14-05: the entry cap is input-order independent and names the overflow', () => {
    const tail = { name: 'jquery', version: '1.0.0', method: 'filecontent' };
    const filler = Array.from({ length: 40 }, (_, i) => ({ name: 'jquery', version: `9.0.${String(i)}`, method: 'filecontent' }));
    const tailLast = inspectAdvisories([...filler, tail], legacy, { now: NOW });
    const tailFirst = inspectAdvisories([tail, ...filler], legacy, { now: NOW });
    const ids = (check) => (check.candidates ?? []).map((row) => row.cve);
    assert.deepEqual(ids(tailLast), ['CVE-2020-11022']);
    assert.deepEqual(ids(tailLast), ids(tailFirst));
    assert.match(tailLast.observedValue, /照合の上限（40件）を超えた 1件は未照合：jquery 9\.0\.\d+/);
    const lifecycle = prepareLifecycle([{
            product: 'vue', generatedAt: PUBLISHED, digest: 'd'.repeat(64),
            releases: [{ cycle: '3', securityEnded: false, activeEnded: false, securityEndedOn: null }],
        }]);
    const many = Array.from({ length: 25 }, (_, i) => ({ name: 'vue', version: `3.0.${String(i)}` }));
    const reversed = inspectLifecycle([...many].reverse(), lifecycle, NOW);
    assert.match(reversed.observedValue, /照合上限を超えた 5 件（未確認）：vue /);
});
test('R14-06: detected-without-data, ineligible and checked-clean products are distinguishable', () => {
    const record = { kind: 'server', vendor: 'nginx', product: 'nginx',
        sourceUrl: 'https://nginx.org/en/security_advisories.html', sourceSha256: DIGEST, cve: 'CVE-2099-9001',
        ranges: [{ from: '1.25.0', fixed: '1.25.6' }] };
    const content = Buffer.from(JSON.stringify({ format: 'product-advisories-v1', reviewedAt: PUBLISHED, records: [record] }));
    const snap = prepareProductAdvisories(content, createHash('sha256').update(content).digest('hex'));
    const noData = inspectProductAdvisories([{ id: 'cms', detections: [{ kind: 'cms', product: 'wordpress', version: '6.8.1',
                    versionBasis: 'declared', confidence: 'high', basis: [{ code: 'generator' }] }] }], snap, { now: NOW });
    assert.equal(noData.status, 'unverified');
    assert.equal(noData.unverifiedReason, 'no-data');
    assert.match(noData.observedValue, /データなしの検出製品 1件：WordPress/);
    const staleProduct = inspectProductAdvisories([{ id: 'server-software', detections: [{ kind: 'server', product: 'nginx', version: '1.25.5',
                    versionBasis: 'declared', confidence: 'high', basis: [{ code: 'serverToken' }] }] }], snap, { now: new Date(Date.parse(PUBLISHED) + 46 * DAY) });
    assert.equal(staleProduct.unverifiedReason, 'data-stale');
    assert.equal(staleProduct.observedValue, '未照合（データ失効）');
    const expiringProduct = inspectProductAdvisories([{ id: 'server-software', detections: [{ kind: 'server', product: 'nginx', version: '1.25.6',
                    versionBasis: 'declared', confidence: 'high', basis: [{ code: 'serverToken' }] }] }], snap, { now: new Date(Date.parse(PUBLISHED) + 40 * DAY) });
    assert.match(expiringProduct.evidence, /まで5日以内です/);
    const clean = inspectProductAdvisories([{ id: 'server-software', detections: [{ kind: 'server', product: 'nginx', version: '1.25.6',
                    versionBasis: 'declared', confidence: 'high', basis: [{ code: 'serverToken' }] }] }], snap, { now: NOW });
    assert.equal(clean.status, 'unverified');
    assert.match(clean.observedValue, /^公開宣言の版を照合した製品 1 件、該当する候補 0 件$/);
    assert.notEqual(noData.observedValue, clean.observedValue);
    const ineligible = inspectProductAdvisories([{ id: 'server-software', detections: [{ kind: 'server', product: 'nginx', version: '1.25.5',
                    versionBasis: 'asset', confidence: 'low', basis: [{ code: 'assetPath' }] }] }], snap, { now: NOW });
    assert.match(ineligible.observedValue, /照合対象外の検出製品 1件：nginx（未確認）/);
});
test('R14-07: the KEV row names the blocking side instead of a generic no-candidates message', () => {
    const kev = prepareKevCatalog({ catalogVersion: '2026.12.11', sha256: 'f'.repeat(64), ids: ['CVE-2020-11022'] });
    const stale = prepareRetireCatalog({ source: SOURCE, digest: DIGEST, publishedAt: '2026-10-01T00:00:00.000Z',
        rules: [{ name: 'jquery', below: '2.0.0', from: null, ids: ['CVE-2020-11022'] }] });
    const [, staleKev] = inspectAdvisoryChecks([{ name: 'jquery', version: '1.0.0', method: 'filecontent' }], stale, kev, { now: NOW });
    assert.match(staleKev.evidence, /CVE 照合データ（Retire\.js）が鮮度の条件を満たさないため/);
    assert.match(staleKev.evidence, /CVE データの更新が必要です/);
    const [, noDataKev] = inspectAdvisoryChecks([{ name: 'jquery', version: '1.0.0', method: 'filecontent' }], undefined, kev, { now: NOW });
    assert.match(noDataKev.evidence, /利用範囲を確認済みの CVE 照合データがないため/);
    const distributor = prepareRetireCatalog({ source: SOURCE, digest: DIGEST, publishedAt: PUBLISHED,
        rules: [{ name: 'jquery', below: '2.0.0', from: null, ids: ['CVE-2020-11022'] }] });
    const [, distributorKev] = inspectAdvisoryChecks([{ name: 'jquery', version: '1.0.0-wp', method: 'filecontent' }], distributor, kev, { now: NOW });
    assert.match(distributorKev.evidence, /バックポート判定不能の候補のみで/);
    assert.match(distributorKev.evidence, /バックポート判定不能の 1件は照合していません/);
});
test('R14-11: legacy projection drops are counted by reason and surfaced in the check', () => {
    const projected = projectRetireAdvisories({ jquery: { vulnerabilities: [
                { below: '3.5.0', excludes: ['3.4.0'], identifiers: { CVE: ['CVE-2020-11022'] } },
                { below: '3.5.0', identifiers: { CVE: ['CVE-2019-11358'] } },
                { below: '3.0.0-rc.1', identifiers: { CVE: ['CVE-2099-7001'] } },
                { below: '3.5.0', identifiers: { githubID: 'GHSA-2222-3333-4444' } },
            ] } }, SOURCE, DIGEST, PUBLISHED);
    assert.deepEqual(projected.dropped, { excludes: 1, unstableRange: 1, noCve: 1 });
    assert.deepEqual(legacyRulesOf(projected).map((rule) => rule.ids), [['CVE-2019-11358']]);
    const check = inspectAdvisories([{ name: 'jquery', version: '3.4.1', method: 'filecontent' }], projected, { now: NOW });
    assert.match(check.observedValue, /旧形式データで読み込めなかった規則 3件は未照合/);
    // Raw legacy snapshots passed straight to inspection count their skipped rules too.
    const raw = inspectAdvisories([{ name: 'jquery', version: '3.4.1', method: 'filecontent' }], { source: SOURCE, digest: DIGEST, publishedAt: PUBLISHED, rules: [
            { name: 'jquery', below: '3.5.0', from: null, ids: ['CVE-2019-11358'] },
            { name: 'jquery', below: 'not-a-version', from: null, ids: ['CVE-2020-11022'] },
        ] }, { now: NOW });
    assert.match(raw.observedValue, /旧形式データで読み込めなかった規則 1件は未照合/);
});
