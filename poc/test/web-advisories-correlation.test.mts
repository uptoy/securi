// 所有：S2。照合の区別（確認済み / CVE 候補 / バックポート判定不能 / データで除外）と KEV・鮮度の単体テスト。
// 合成データだけを使う。通信しない。
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { test } from 'node:test';
import {
  GHSA_LICENSE_URL, inspectAdvisories, inspectAdvisoryChecks, prepareRetireCatalog, projectRetireAdvisories,
  projectRetireRepository, RETIRE_FORMAT,
} from '../src/web-advisories.mjs';
import { inspectProductAdvisories, prepareProductAdvisories } from '../src/web-product-advisories.mjs';
import { isRecord } from '../src/web-types.mjs';

/** 未定義のはずのない値を表明付きで取り出す。 */
function requireDefined<T>(value: T | undefined, label: string): T {
  if (value === undefined) assert.fail(`${label} must be defined`);
  return value;
}

type JsonValue = string | number | boolean | null | JsonValue[] | JsonRecord;
type JsonRecord = { [key: string]: JsonValue };

function isJsonRecord(value: JsonValue): value is JsonRecord {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

/** JSON へ往復した値を JsonValue として検証して取り直す。 */
function toJsonValue(value: unknown): JsonValue {
  if (value === null || typeof value === 'string' || typeof value === 'number' || typeof value === 'boolean') return value;
  if (Array.isArray(value)) return value.map((entry: unknown): JsonValue => toJsonValue(entry));
  if (!isRecord(value)) assert.fail('snapshot copy must be a JSON value');
  const record: JsonRecord = {};
  for (const [key, entry] of Object.entries(value)) record[key] = toJsonValue(entry);
  return record;
}

function toJsonRecord(value: unknown): JsonRecord {
  const converted: JsonValue = toJsonValue(value);
  if (!isJsonRecord(converted)) assert.fail('snapshot copy must be an object');
  return converted;
}

function arrayField(record: JsonRecord, key: string): JsonValue[] {
  const value: JsonValue | undefined = record[key];
  if (!Array.isArray(value)) assert.fail(`missing array field: ${key}`);
  return value;
}

function recordField(record: JsonRecord, key: string): JsonRecord {
  const value: JsonValue | undefined = record[key];
  if (value === undefined || !isJsonRecord(value)) assert.fail(`missing record field: ${key}`);
  return value;
}

function recordElement(array: readonly JsonValue[], index: number): JsonRecord {
  const value: JsonValue | undefined = array[index];
  if (value === undefined || !isJsonRecord(value)) assert.fail(`missing record element at ${String(index)}`);
  return value;
}

const SOURCE = 'https://github.com/RetireJS/retire.js/blob/' + 'a'.repeat(40) + '/repository/jsrepository-v6.json';
const DIGEST = 'b'.repeat(64);
const PUBLISHED = '2026-12-11T13:17:20.000Z';
const NOW = new Date('2026-12-12T00:00:00Z');
const DAY = 86_400_000;
const REPOSITORY = {
  jquery: {
    vulnerabilities: [
      { below: '1.6.3', identifiers: { CVE: ['CVE-2011-4969'], githubID: 'GHSA-579v-mp3v-rrw5' } },
      { below: '1.9.0b1', identifiers: { CVE: ['CVE-2012-6708'], githubID: 'GHSA-2pqj-h3vj-pqgw' } },
      { atOrAbove: '1.12.3', below: '3.0.0-beta1', excludes: ['1.12.4-aem'], identifiers: { CVE: ['CVE-2015-9251'], githubID: 'GHSA-rmxg-73gg-4p98' } },
      { atOrAbove: '1.1.4', below: '3.4.0', identifiers: { CVE: ['CVE-2019-11358'], githubID: 'GHSA-6c3j-c64m-qhgq' } },
    ],
    extractors: { filecontent: ['/\\*!? jQuery v(§§version§§)'], filename: ['jquery-(§§version§§)(\\.min)?\\.js'] },
  },
  handlebars: {
    vulnerabilities: [{ below: '4.6.0', identifiers: { githubID: 'GHSA-q42p-pg8m-cqh6' } }],
    extractors: { filecontent: ['Handlebars.VERSION = "(§§version§§)"'] },
  },
};
const snapshot = projectRetireRepository(REPOSITORY, SOURCE, DIGEST, PUBLISHED);
const kevContent = Buffer.from(JSON.stringify({
  catalogVersion: '2026.12.11', count: 3,
  vulnerabilities: [{ cveID: 'CVE-2012-6708' }, { cveID: 'CVE-2015-9251' }, { cveID: 'CVE-2019-11358' }],
}));
const kevCatalog = { catalogVersion: '2026.12.11', sha256: createHash('sha256').update(kevContent).digest('hex'),
  ids: ['CVE-2012-6708', 'CVE-2015-9251', 'CVE-2019-11358'] };
const components = [
  { name: 'jquery', version: '1.6.1', method: 'filecontent' },
  { name: 'jquery', version: '3.3.1', method: 'uri' },
  { name: 'jquery', version: '1.12.4-wp', method: 'filecontent' },
  { name: 'jquery', version: '1.12.4-aem', method: 'filecontent' },
  { name: 'handlebars', version: '4.0.0' },
  { name: 'jquery', version: '3.7.1', method: 'filecontent' },
];

test('confirmed versions, CVE candidates, backport-unknown and data-excluded builds are reported separately', () => {
  const [cve, kev] = inspectAdvisoryChecks(components, snapshot, kevCatalog, { now: NOW });
  assert.equal(cve.status, 'review');
  assert.deepEqual(cve.counts, { confirmed: 3, candidate: 2, indeterminate: 3, excluded: 1 });
  const candidates = requireDefined(cve.candidates, 'candidates');
  // Entry order is deterministic (component, then version) since R14-05, so handlebars precedes jquery.
  assert.deepEqual(candidates.map(row => [row.component, row.version, row.cve ?? row.ghsa, row.basis]), [
    ['jquery', '1.6.1', 'CVE-2011-4969', 'confirmed'], ['jquery', '1.6.1', 'CVE-2012-6708', 'confirmed'],
    ['jquery', '1.6.1', 'CVE-2019-11358', 'confirmed'], ['handlebars', '4.0.0', 'GHSA-q42p-pg8m-cqh6', 'candidate'],
    ['jquery', '3.3.1', 'CVE-2019-11358', 'candidate'],
  ]);
  assert.equal(requireDefined(candidates[0], 'first candidate').ghsa, 'GHSA-579v-mp3v-rrw5');
  assert.deepEqual(requireDefined(cve.indeterminate, 'indeterminate').map(row => [row.version, row.cve]), [
    ['1.12.4-aem', 'CVE-2019-11358'], ['1.12.4-wp', 'CVE-2015-9251'], ['1.12.4-wp', 'CVE-2019-11358'],
  ]);
  assert.deepEqual(requireDefined(cve.excluded, 'excluded').map(row => [row.version, row.cve]), [['1.12.4-aem', 'CVE-2015-9251']]);
  assert.deepEqual(requireDefined(cve.indeterminate, 'indeterminate').map(row => row.basis),
    ['indeterminate', 'indeterminate', 'indeterminate']);
  assert.deepEqual(requireDefined(cve.excluded, 'excluded').map(row => row.basis), ['excluded']);
  assert.match(cve.observedValue, /^版確認済みの照合候補 3件：jquery 1\.6\.1 → CVE-2011-4969、/);
  assert.match(cve.observedValue, /推定版の照合候補 2件：handlebars 4\.0\.0 → GHSA-q42p-pg8m-cqh6、jquery 3\.3\.1 → CVE-2019-11358/);
  assert.match(cve.observedValue, /バックポート判定不能（未確認） 3件：jquery 1\.12\.4-aem → CVE-2019-11358、jquery 1\.12\.4-wp → CVE-2015-9251/);
  assert.match(cve.observedValue, /修正版としてデータで除外 1件：jquery 1\.12\.4-aem → CVE-2015-9251/);
  assert.match(cve.evidence, /版確認済みの照合候補は同一オリジンの実ファイル.*推定版の照合候補はファイル名・URL が根拠/);
  assert.match(cve.evidence, /バックポートの有無を判定できない/);
  assert.match(requireDefined(cve.source, 'source'), /GitHub Advisory Database（CC BY 4\.0/);
  assert.deepEqual(cve.sourceUrl, [SOURCE, GHSA_LICENSE_URL]);

  // KEV takes CVE IDs from confirmed and candidate rows only. Backport-unknown rows are not treated as listed.
  assert.equal(kev.status, 'review');
  const listed = requireDefined(kev.listed, 'listed');
  assert.deepEqual(listed, ['CVE-2012-6708', 'CVE-2019-11358']);
  assert.equal(kev.observedValue, '確認済みの版 2件：CVE-2012-6708、CVE-2019-11358');
  assert.match(kev.evidence, /バックポート判定不能の 3件は照合していません/);
  assert.ok(!listed.includes('CVE-2015-9251'));
});

test('a CVE candidate becomes a confirmed row when the served file declares the same version', () => {
  const inferred = inspectAdvisories([{ name: 'jquery', version: '1.6.1' }], snapshot, { now: NOW });
  assert.deepEqual(inferred.counts, { confirmed: 0, candidate: 3, indeterminate: 0, excluded: 0 });
  assert.match(inferred.evidence, /公開ファイル名やURLから推定した版が既知の影響範囲と一致した候補です/);
  const merged = inspectAdvisories([{ name: 'jquery', version: '1.6.1' }, { name: 'jquery', version: '1.6.1.min', method: 'filecontent' }],
    snapshot, { now: NOW });
  assert.deepEqual(merged.counts, { confirmed: 3, candidate: 0, indeterminate: 0, excluded: 0 });
});

test('pre-release bounds and excludes are applied, unlike the legacy stable-only projection', () => {
  const legacy = projectRetireAdvisories(REPOSITORY, SOURCE, DIGEST, PUBLISHED);
  const old = inspectAdvisories([{ name: 'jquery', version: '1.6.1' }], legacy, { now: NOW });
  assert.doesNotMatch(old.observedValue, /CVE-2012-6708/);
  assert.match(inspectAdvisories([{ name: 'jquery', version: '1.8.3' }], snapshot, { now: NOW }).observedValue, /CVE-2012-6708/);
  assert.doesNotMatch(inspectAdvisories([{ name: 'jquery', version: '1.9.0' }], snapshot, { now: NOW }).observedValue, /CVE-2012-6708/);
  const rc = inspectAdvisories([{ name: 'jquery', version: '3.0.0-rc.1' }], snapshot, { now: NOW });
  assert.match(rc.observedValue, /jquery 3\.0\.0-rc\.1 → CVE-2019-11358/);
  assert.doesNotMatch(rc.observedValue, /CVE-2015-9251/);
});

test('only backport-unknown matches keep the CVE check unverified and KEV unmatched', () => {
  const [cve, kev] = inspectAdvisoryChecks([{ name: 'jquery', version: '1.12.4-wp', method: 'filecontent' }], snapshot, kevCatalog, { now: NOW });
  assert.equal(cve.status, 'unverified');
  assert.match(cve.evidence, /配布元独自の版表記のためバックポートの有無を判定できず/);
  assert.deepEqual(cve.candidates, []);
  assert.equal(kev.status, 'unconfirmed');
  assert.equal(kev.observedValue, '未照合');
  assert.match(kev.evidence, /バックポート判定不能の 2件は照合していません/);
});

test('repository data outside the freshness window or with invalid provenance is not matched', () => {
  const stale = inspectAdvisories(components, snapshot, { now: new Date(Date.parse(PUBLISHED) + 47 * DAY) });
  assert.equal(stale.status, 'unverified');
  assert.match(stale.evidence, /鮮度/);
  assert.ok(requireDefined(stale.source, 'source').includes(PUBLISHED));
  assert.equal(stale.sourceUrl, SOURCE);
  // 未来方向の猶予は統一で1日（T-007）。2日未来の場合は鮮度外。
  assert.equal(inspectAdvisories(components, snapshot, { now: new Date(Date.parse(PUBLISHED) - 2 * DAY) }).status, 'unverified');
  const snapshotCopy: unknown = JSON.parse(JSON.stringify(snapshot));
  if (!isRecord(snapshotCopy)) assert.fail('snapshot copy must be an object');
  const tampered = { ...snapshotCopy, digest: 'not-a-digest' };
  assert.equal(inspectAdvisories(components, tampered, { now: NOW }).observedValue, '未照合');
  const noVersion = inspectAdvisories([], snapshot, { now: NOW });
  assert.equal(noVersion.observedValue, '未照合');
  assert.ok(requireDefined(noVersion.source, 'source').includes(PUBLISHED));
  // Undated legacy projections are stale (no bypass): they never match at any stamp.
  const legacy = projectRetireAdvisories(REPOSITORY, SOURCE, DIGEST, undefined);
  assert.equal(inspectAdvisories([{ name: 'jquery', version: '1.6.1' }], legacy, { now: new Date('2030-01-01') }).status, 'unverified');
});

test('undated legacy snapshot at a 2035 stamp is stale/unverified; dated fresh snapshot is unchanged', () => {
  const undated = projectRetireAdvisories(REPOSITORY, SOURCE, DIGEST, undefined);
  const stale = inspectAdvisories([{ name: 'jquery', version: '1.6.1' }], undated, { now: new Date('2035-01-01T00:00:00Z') });
  assert.equal(stale.status, 'unverified');
  assert.match(stale.evidence, /鮮度/);
  assert.equal(stale.observedValue, '未照合');
  assert.equal(stale.counts, undefined);

  // An invalid date string on a legacy shape is stale too, not fresh.
  const invalidDate = { ...undated, publishedAt: 'not-a-date' };
  assert.equal(inspectAdvisories([{ name: 'jquery', version: '1.6.1' }], invalidDate, { now: NOW }).status, 'unverified');

  // A dated legacy snapshot inside the freshness window behaves exactly as before.
  const dated = projectRetireAdvisories(REPOSITORY, SOURCE, DIGEST, PUBLISHED);
  const fresh = inspectAdvisories([{ name: 'jquery', version: '1.6.1' }], dated, { now: NOW });
  assert.equal(fresh.status, 'review');
  assert.match(fresh.observedValue, /CVE-2011-4969/);
  // The same dated snapshot is stale once its age exceeds the window (and in the future).
  assert.equal(inspectAdvisories([{ name: 'jquery', version: '1.6.1' }], dated, { now: new Date('2035-01-01T00:00:00Z') }).status, 'unverified');
});

test('the product report shows an explicit fix and does not invent one from an inclusive range', () => {
  const record = {
    kind: 'cms', vendor: 'wordpress', product: 'wordpress',
    sourceUrl: 'https://wordpress.org/news/2099/01/synthetic-fixture/',
    sourceSha256: DIGEST,
  };
  const content = Buffer.from(JSON.stringify({
    format: 'product-advisories-v1', reviewedAt: PUBLISHED, records: [
      { ...record, cve: 'CVE-2099-9001', ranges: [{ from: '6.1', fixed: '6.2.3' }] },
      { ...record, cve: 'CVE-2099-9002', ranges: [{ from: '6.1', through: '6.2.2' }] },
    ],
  }));
  const productSnapshot = prepareProductAdvisories(content, createHash('sha256').update(content).digest('hex'));
  // Explicit 'high': eligibleVersions is an allow-list (PG-12), so a fixture
  // without confidence would now (correctly) supply no version.
  const detection = { kind: 'cms', product: 'wordpress', version: '6.2.2', versionBasis: 'declared',
    confidence: 'high', basis: [{ code: 'generator' }] };
  const result = inspectProductAdvisories([{ id: 'cms', detections: [detection] }], productSnapshot, { now: NOW });
  assert.equal(result.status, 'review');
  assert.deepEqual(result.candidates.map(({ fixedVersions }) => fixedVersions), [['6.2.3'], []]);
  assert.match(result.observedValue, /CVE-2099-9001：6\.2\.3/);
  assert.doesNotMatch(result.observedValue, /CVE-2099-9002/);
  assert.deepEqual(result.sourceUrl, [record.sourceUrl]);
  const ambiguous = inspectProductAdvisories([{ id: 'cms', detections: [detection, { ...detection, versionBasis: 'conflict' }] }],
    productSnapshot, { now: NOW });
  assert.equal(ambiguous.status, 'unverified');
  assert.deepEqual(ambiguous.candidates, []);
});

test('a stale or impossible KEV catalog version is reported as not matched instead of not listed', () => {
  for (const catalogVersion of ['2026.10.27', '2026.12.14', '2026.02.31']) {
    const [, kev] = inspectAdvisoryChecks(components, snapshot, { ...kevCatalog, catalogVersion }, { now: NOW });
    assert.equal(kev.status, 'unconfirmed', catalogVersion);
    assert.equal(kev.observedValue, '未照合', catalogVersion);
    assert.equal(kev.listed, undefined);
  }
  const [, edge] = inspectAdvisoryChecks(components, snapshot, { ...kevCatalog, catalogVersion: '2026.10.28' }, { now: NOW });
  assert.equal(edge.status, 'review');
});

test('script coverage and the entry limit are stated with the correlation', () => {
  const scripts = { sameOrigin: 6, selected: 6, inspected: 2, failed: 2, rejectedType: 1, tooLarge: 1, timedOut: 0, notFetched: 0, rejected: 1 };
  const check = inspectAdvisories([{ name: 'jquery', version: '3.7.1', method: 'filecontent' }], snapshot, { now: NOW, scripts });
  assert.equal(check.status, 'unverified');
  assert.match(check.observedValue, /同一オリジンの JS 6件中 実体を確認 2件、取得失敗 2件、対象外の形式 1件、上限超過 1件$/);
  const many = Array.from({ length: 45 }, (_, index: number) => ({ name: 'jquery', version: `3.7.${String(index + 2)}` }));
  assert.match(inspectAdvisories(many, snapshot, { now: NOW }).observedValue, /照合の上限（40件）を超えた 5件は未照合/);
});

test('structurally invalid Retire catalogs are unverified downstream while prepare stays fail-closed', () => {
  const mutateRepo = (mutator: (copy: JsonRecord) => void): JsonRecord => {
    const parsed: unknown = JSON.parse(JSON.stringify(snapshot));
    const copy: JsonRecord = toJsonRecord(parsed);
    mutator(copy);
    return copy;
  };
  const firstRule = (copy: JsonRecord): JsonRecord => recordElement(arrayField(recordElement(arrayField(copy, 'components'), 0), 'rules'), 0);
  const legacyRule = { name: 'jquery', below: '3.0.0', from: null, ids: ['CVE-2020-11023'] };
  const throwingFormat: Record<string, unknown> = new Proxy<Record<string, unknown>>({}, {
    get(target: Record<string, unknown>, key: string | symbol): unknown {
      if (key === 'format') throw new Error('boom');
      const name: string = typeof key === 'string' ? key : '';
      return target[name];
    },
  });
  const throwingBelow: JsonRecord = { name: 'jquery', from: null, ids: ['CVE-2020-11023'] };
  Object.defineProperty(throwingBelow, 'below', { get() { throw new Error('boom'); } });
  const invalidShapes = [
    null, 42, 'catalog', [], {},
    { format: RETIRE_FORMAT },
    mutateRepo(copy => { copy['components'] = 'x'; }),
    mutateRepo(copy => { copy['components'] = [null]; }),
    mutateRepo(copy => { firstRule(copy)['below'] = 123; }),
    mutateRepo(copy => { firstRule(copy)['below'] = '1.0 <script>'; }),
    mutateRepo(copy => { firstRule(copy)['cve'] = 'CVE-2011-4969'; }),
    mutateRepo(copy => { firstRule(copy)['excludes'] = 'x'; }),
    mutateRepo(copy => { copy['identifiers'] = ['CVE', 'XX']; }),
    mutateRepo(copy => { arrayField(copy, 'components').push(recordElement(arrayField(copy, 'components'), 0)); }),
    mutateRepo(copy => { recordElement(arrayField(copy, 'components'), 0)['extractors'] = null; }),
    mutateRepo(copy => { recordField(recordElement(arrayField(copy, 'components'), 0), 'extractors')['filecontent'] = ['(§§version§§)[']; }),
    mutateRepo(copy => { copy['publishedAt'] = 'not-a-date'; }),
    mutateRepo(copy => { copy['source'] = 123; }),
    { rules: 'x' },
    { rules: [null, 42, 'x'] },
    { rules: [{ name: 'jquery', below: 123, from: null, ids: ['CVE-2020-11023'] }] },
    { rules: [{ name: 'jquery', below: '3.0.0', from: 123, ids: ['CVE-2020-11023'] }] },
    { rules: [legacyRule], source: Symbol('s'), digest: DIGEST },
    { rules: [legacyRule], source: SOURCE, digest: Symbol('d') },
    { rules: [legacyRule], source: SOURCE, digest: DIGEST, publishedAt: Symbol('p') },
    { rules: [legacyRule], source: SOURCE, digest: DIGEST, publishedAt: null },
    throwingFormat,
    { rules: [throwingBelow] },
  ];
  for (const shape of invalidShapes) {
    const [cve, kev] = inspectAdvisoryChecks(components, shape, kevCatalog, { now: NOW });
    assert.equal(cve.status, 'unverified');
    assert.equal(cve.observedValue, '未照合');
    assert.equal(kev.status, 'unconfirmed');
    assert.equal(kev.observedValue, '未照合');
    assert.throws(() => prepareRetireCatalog(shape));
  }
  const repeated = mutateRepo(copy => { copy['digest'] = 'not-a-digest'; });
  for (let attempt = 0; attempt < 2; attempt += 1) {
    const [cve, kev] = inspectAdvisoryChecks(components, repeated, kevCatalog, { now: NOW });
    assert.equal(cve.status, 'unverified');
    assert.equal(kev.status, 'unconfirmed');
  }
  assert.throws(() => prepareRetireCatalog(repeated), /repository projection/);
});
