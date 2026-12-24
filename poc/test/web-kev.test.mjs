// 所有：S2。CISA KEV の投影・照合・鮮度と、CLI 用の読み込み（kev.mjs）の単体テスト。通信しない。
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { kevCatalogStatus, loadKev } from '../src/kev.mjs';
import { inspectAdvisories, inspectAdvisoryChecks, isKevCatalogFresh, prepareKevCatalog, projectKevCatalog, projectRetireAdvisories, } from '../src/web-advisories.mjs';
import { createWebAudit } from '../src/web-audit.mjs';
/** checks から id の行を取り出す（無ければ表明で落とす）。 */
function findCheck(checks, id) {
    const found = checks.find(check => check.id === id);
    assert.ok(found, `missing check: ${id}`);
    return found;
}
/** WebCheck の未知欄を文字列として取り出す。 */
function stringField(check, key) {
    const value = check[key];
    if (typeof value !== 'string')
        throw new Error(`check ${check.id} is missing string field ${key}`);
    return value;
}
/** transport モックの url（実行時は文字列）を文字列として取り出す。 */
function urlString(url) {
    if (typeof url !== 'string')
        throw new Error('transport url must be a string');
    return url;
}
const NOW = new Date('2026-12-12T00:00:00Z');
const retireSource = 'https://github.com/RetireJS/retire.js/blob/' + 'a'.repeat(40) + '/repository/jsrepository-v6.json';
const retireDigest = 'b'.repeat(64);
const listedCandidate = 'CVE-2024-11111';
const unlistedCandidate = 'CVE-2024-22222';
const catalogOnly = 'CVE-2024-33333';
const feed = {
    catalogVersion: '2026.12.11',
    count: 2,
    vulnerabilities: [
        { cveID: listedCandidate, shortDescription: 'discard-this', notes: 'discard-this' },
        { cveID: catalogOnly, vendorProject: 'discard-this' },
    ],
};
const encode = (data) => Buffer.from(JSON.stringify(data));
const digest = (content) => createHash('sha256').update(content).digest('hex');
const content = encode(feed);
const sha256 = digest(content);
const catalog = projectKevCatalog(content, sha256);
const compareVersion = [{ name: 'jquery', version: '2.9.0' }];
const snapshot = projectRetireAdvisories({ jquery: { vulnerabilities: [
            { below: '3.0.0', identifiers: { CVE: [listedCandidate, unlistedCandidate] } },
            { atOrAbove: '3.0.0', below: '4.0.0', identifiers: { CVE: [catalogOnly] } },
        ] } }, retireSource, retireDigest, NOW.toISOString());
test('CISA KEV projection retains only IDs, source catalog version and original SHA-256', () => {
    assert.deepEqual(catalog, { catalogVersion: feed.catalogVersion, sha256, ids: [listedCandidate, catalogOnly] });
    const roundTripped = JSON.parse(JSON.stringify(catalog));
    assert.deepEqual(prepareKevCatalog(roundTripped), catalog);
    assert.ok(Object.isFrozen(catalog.ids));
});
test('CISA KEV projection rejects tampered bytes and incomplete or invalid catalogs', () => {
    assert.throws(() => projectKevCatalog(content, undefined), /recorded SHA-256/);
    assert.throws(() => projectKevCatalog(Buffer.concat([content, Buffer.from('\n')]), sha256), /digest mismatch/);
    for (const invalid of [
        { ...feed, count: undefined },
        { ...feed, count: 3 },
        { ...feed, catalogVersion: '<script>' },
        { ...feed, vulnerabilities: [{ cveID: listedCandidate.toLowerCase() }, { cveID: catalogOnly }] },
        { ...feed, vulnerabilities: [{ cveID: listedCandidate }, { cveID: listedCandidate }] },
    ]) {
        const bytes = encode(invalid);
        assert.throws(() => projectKevCatalog(bytes, digest(bytes)), /Invalid CISA KEV/);
    }
    assert.throws(() => prepareKevCatalog({ ...catalog, sha256: 'invalid' }), /Invalid CISA KEV/);
});
test('KEV marks only CVE candidates whose observed version matched the advisory', () => {
    const [cve, kev] = inspectAdvisoryChecks(compareVersion, snapshot, catalog, { now: NOW });
    assert.deepEqual(cve, inspectAdvisories(compareVersion, snapshot, { now: NOW }));
    assert.equal(kev.category, 'kev');
    assert.equal(kev.scoreable, false);
    assert.equal(kev.status, 'review');
    assert.deepEqual(kev.listed, [listedCandidate]);
    assert.equal(kev.observedValue, `CVE 候補 1件：${listedCandidate}`);
    assert.match(kev.evidence, /対象ホスト.*悪用の有無は未確認/);
    const kevSource = kev.source;
    if (kevSource === undefined)
        throw new Error('kev check is missing source');
    assert.match(kevSource, /cisa\.gov\/known-exploited-vulnerabilities-catalog/);
    assert.ok(kevSource.includes(feed.catalogVersion));
    assert.ok(kevSource.includes(sha256));
    assert.doesNotMatch(JSON.stringify(kev), /discard-this/);
});
test('KEV reports absent catalogs, missing CVE candidates and zero listed candidates as unconfirmed', () => {
    const [, absentCatalog] = inspectAdvisoryChecks(compareVersion, snapshot, undefined, { now: NOW });
    assert.equal(absentCatalog.status, 'unconfirmed');
    assert.equal(absentCatalog.observedValue, '未照合');
    const [, noCandidate] = inspectAdvisoryChecks(compareVersion, undefined, catalog, { now: NOW });
    assert.equal(noCandidate.status, 'unconfirmed');
    assert.equal(noCandidate.observedValue, '未照合');
    const [, zeroListed] = inspectAdvisoryChecks(compareVersion, snapshot, { ...catalog, ids: [catalogOnly] }, { now: NOW });
    assert.equal(zeroListed.status, 'unconfirmed');
    assert.deepEqual(zeroListed.listed, []);
    assert.match(zeroListed.observedValue, /0件.*2件/);
});
test('KEV intersects all matched CVE IDs even when the advisory display truncates candidates', () => {
    const ids = Array.from({ length: 12 }, (_, index) => `CVE-2024-${String(10000 + index)}`);
    ids.push(listedCandidate);
    const manyCandidates = projectRetireAdvisories({ jquery: { vulnerabilities: [
                { below: '3.0.0', identifiers: { CVE: ids } },
            ] } }, retireSource, retireDigest, NOW.toISOString());
    const components = [...compareVersion, { name: 'jquery', version: '2.8.0' }];
    const [cve, kev] = inspectAdvisoryChecks(components, manyCandidates, catalog, { now: NOW });
    assert.ok(!cve.observedValue.includes(listedCandidate));
    assert.deepEqual(kev.listed, [listedCandidate]);
});
test('KEV catalog freshness uses the catalog date, allows one day of clock skew and rejects impossible dates', () => {
    assert.equal(isKevCatalogFresh('2026.12.11', NOW), true);
    assert.equal(isKevCatalogFresh('2026.10.28', NOW), true);
    assert.equal(isKevCatalogFresh('2026.10.27', NOW), false);
    assert.equal(isKevCatalogFresh('2026.12.13', NOW), true);
    assert.equal(isKevCatalogFresh('2026.12.14', NOW), false);
    assert.equal(isKevCatalogFresh('2026.02.31', NOW), false);
    assert.equal(isKevCatalogFresh(undefined, NOW), false);
    assert.equal(isKevCatalogFresh('2026.12.01', new Date('invalid')), false);
});
test('the passive audit reports KEV from the same HTML observation and refuses invalid catalog configuration', async () => {
    // createWebAudit judges freshness at the current time, so the catalog is dated today.
    const today = new Date().toISOString().slice(0, 10).replaceAll('-', '.');
    const freshBytes = encode({ ...feed, catalogVersion: today });
    const freshCatalog = projectKevCatalog(freshBytes, digest(freshBytes));
    const freshSnapshot = { ...snapshot, publishedAt: new Date().toISOString() };
    const settings = {
        allowedHosts: ['owner.example'],
        advisories: freshSnapshot,
        transport(target, options = {}) {
            options.onHtml?.('<script src="/assets/jquery-2.9.0.min.js"></script>', { upgradeInsecureRequests: null });
            return Promise.resolve({ target: urlString(target), observedAt: NOW.toISOString(), httpStatus: 200, checks: [] });
        },
        dns() { return Promise.resolve([]); },
        mail() {
            return Promise.resolve([]);
        },
    };
    assert.throws(() => createWebAudit({ ...settings, kevCatalog: { ...freshCatalog, ids: [] } }), /Invalid CISA KEV/);
    const audit = createWebAudit({ ...settings, kevCatalog: freshCatalog });
    const report = await audit('https://owner.example/');
    const cve = findCheck(report.checks, 'cve-correlation');
    const kev = findCheck(report.checks, 'kev-correlation');
    assert.match(stringField(cve, 'observedValue'), /jquery 2\.9\.0/);
    assert.equal(kev.status, 'review');
    assert.deepEqual(kev['listed'], [listedCandidate]);
    assert.equal(kev.scoreable, false);
});
test('the CLI loader verifies the recorded SHA-256 and reports stale catalogs as unusable for matching', async () => {
    const dir = await mkdtemp(join(tmpdir(), 's2-kev-'));
    try {
        const path = join(dir, 'kev.json');
        await writeFile(path, content);
        const meta = await loadKev(path, { expectedSha256: sha256 });
        assert.equal(meta.sha256, sha256);
        assert.equal(meta.catalogVersion, feed.catalogVersion);
        await assert.rejects(loadKev(path, { expectedSha256: 'c'.repeat(64) }), /SHA-256 と一致しません/);
        await assert.rejects(loadKev(path, { expectedSha256: 'not-hex' }), /SHA-256 の形式/);
        assert.deepEqual({ ...kevCatalogStatus(meta, { now: NOW }) }, { fresh: true, catalogVersion: '2026.12.11', reason: null });
        const stale = kevCatalogStatus(meta, { now: new Date('2027-01-26T00:00:00Z') });
        assert.equal(stale.fresh, false);
        const staleReason = stale.reason;
        assert.ok(staleReason !== null);
        assert.match(staleReason, /鮮度の条件（45日以内）/);
        assert.equal(kevCatalogStatus({ catalogVersion: null }, { now: NOW }).fresh, false);
        const expiring = kevCatalogStatus(meta, { now: new Date('2027-01-20T00:00:00Z') });
        assert.equal(expiring.fresh, true);
        const expiryWarning = expiring.expiryWarning;
        assert.ok(expiryWarning !== undefined);
        assert.match(expiryWarning, /まで5日以内です/);
        assert.throws(() => kevCatalogStatus(meta, { now: NOW, maxAgeDays: 0 }), /正の整数/);
    }
    finally {
        await rm(dir, { recursive: true, force: true });
    }
});
test('a valid KEV catalog still matches CVE-2020-11023', () => {
    const snapshot2020 = projectRetireAdvisories({ jquery: { vulnerabilities: [
                { below: '3.5.0', identifiers: { CVE: ['CVE-2020-11023'] } },
            ] } }, retireSource, retireDigest, NOW.toISOString());
    const components2020 = [{ name: 'jquery', version: '3.4.1' }];
    const [, kev] = inspectAdvisoryChecks(components2020, snapshot2020, { catalogVersion: '2026.12.11', sha256, ids: ['CVE-2020-11023'] }, { now: NOW });
    assert.equal(kev.status, 'review');
    assert.deepEqual(kev.listed, ['CVE-2020-11023']);
});
test('structurally invalid KEV catalogs are unconfirmed downstream while prepare stays fail-closed', () => {
    const snapshot2020 = projectRetireAdvisories({ jquery: { vulnerabilities: [
                { below: '3.5.0', identifiers: { CVE: ['CVE-2020-11023'] } },
            ] } }, retireSource, retireDigest, NOW.toISOString());
    const components2020 = [{ name: 'jquery', version: '3.4.1' }];
    const invalidShapes = [
        null,
        'catalog',
        42,
        {},
        [],
        { catalogVersion: '2026.12.11', sha256: 'invalid', ids: ['CVE-2020-11023'] },
        { catalogVersion: 'invalid', sha256, ids: ['CVE-2020-11023'] },
        { catalogVersion: '2026.12.11', sha256, ids: [] },
        { catalogVersion: '2026.12.11', sha256, ids: 'CVE-2020-11023' },
        { catalogVersion: '2026.12.11', sha256, ids: ['CVE-2020-11023', 'CVE-2020-11023'] },
        { catalogVersion: '2026.12.11', sha256, ids: ['cve-2020-11023'] },
        { catalogVersion: '2026.12.11', sha256 },
    ];
    for (const shape of invalidShapes) {
        const [cve, kev] = inspectAdvisoryChecks(components2020, snapshot2020, shape, { now: NOW });
        assert.equal(cve.status, 'review');
        assert.equal(kev.status, 'unconfirmed');
        assert.equal(kev.observedValue, '未照合');
        assert.equal(kev.listed, undefined);
        assert.equal(kev.source, undefined);
        assert.match(kev.evidence, /形式が不正/);
        assert.throws(() => prepareKevCatalog(shape), /Invalid CISA KEV/);
    }
    const repeated = { catalogVersion: '2026.12.11', sha256: 'invalid', ids: ['CVE-2020-11023'] };
    for (let attempt = 0; attempt < 2; attempt += 1) {
        const [, kev] = inspectAdvisoryChecks(components2020, snapshot2020, repeated, { now: NOW });
        assert.equal(kev.status, 'unconfirmed');
        assert.equal(kev.observedValue, '未照合');
    }
});
test('R14-14: CVE IDs with more than 10 sequence digits keep the KEV catalog usable', () => {
    const futureId = 'CVE-2026-12345678901';
    const prepared = prepareKevCatalog({ catalogVersion: '2026.12.11', sha256, ids: [futureId, 'CVE-2020-11023'] });
    assert.deepEqual([...prepared.ids], [futureId, 'CVE-2020-11023']);
    assert.throws(() => prepareKevCatalog({ catalogVersion: '2026.12.11', sha256, ids: ['CVE-2026-123'] }), /Invalid CISA KEV/);
});
