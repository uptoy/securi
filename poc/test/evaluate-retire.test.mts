const RSA2048 = 'MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAwkbYfXnwMtcuH5G2WHzleWuMgukwRyVkuKS4e85KyzxYzyrIY+/zsHpKGQoB2tWhNoBKNK6++bXBTjaGYYL004BaxlvUr5ovg211804cPheAHsf++4/PqLIhpl+8tu0i/3VxbNf4HogqjtTkOW+anh76sZk16RqHI/9BZWS8cz0mu0lcYg9CLlP6cv3/H/c1Gxeh9D5EFEOqV31dnG1XM9CrCPsNiEEmsmyGrXTzrxdldR3KqekCfBiDqz1kApve4G831UZl/3sug3fnomQprPxIUMhaaFaKxUCa+X6RNI+TyPW77IRY4YTk4Lna7R6RaHqwLUiEvgFHXErpwT49LQIDAQAB';

// 所有：A3。Retire.js（JavaScript ライブラリ）の状態の分け方を確かめる。
// 入力は test/fixtures/retire/ の実際の Retire.js の出力（パスは書き換え済み）だけを使う。通信も実行もしない。
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { evaluateJsLibraries, evaluateSite, scrubPaths, UNCONFIRMED, NOT_APPLICABLE } from '../src/evaluate.mjs';
import type { EvaluationItem, RetireLike, SiteInput } from '../src/evaluate.mjs';
import { classifyRetireResults } from '../src/web-advisories.mjs';
import type { RetireCliRow } from '../src/web-advisories.mjs';
import { isRecord } from '../src/web-types.mjs';

// bin/engine-retire.mjs はこのワークツリーの基点では .mts 兄弟が無く型が付かないため、
// 境界として unknown で読み、型ガードで関数形へ絞る（移行済み src の動的読込と同じ作法）。
interface RetireSnapshotLikeForTest {
  readonly publishedAt?: unknown;
  readonly rules?: readonly unknown[];
}

type RetireSnapshotInputForTest = string | RetireSnapshotLikeForTest | null | undefined;

interface RetireSnapshotFreshnessForTest {
  readonly fresh: boolean;
  readonly status: 'fresh' | 'stale';
  readonly publishedAt: string | null;
}

type RetireSnapshotFreshnessFn = (snapshot: RetireSnapshotInputForTest, now?: Date) => RetireSnapshotFreshnessForTest;
type IsRetireSnapshotFreshFn = (snapshot: RetireSnapshotInputForTest, now?: Date) => boolean;
type RunRetireOfflineFn = (files: readonly string[], options?: { readonly publishedAt?: RetireSnapshotInputForTest; readonly now?: Date } | null) => Promise<unknown>;

function isRetireSnapshotFreshnessFn(value: unknown): value is RetireSnapshotFreshnessFn {
  return typeof value === 'function';
}

function isIsRetireSnapshotFreshFn(value: unknown): value is IsRetireSnapshotFreshFn {
  return typeof value === 'function';
}

function isRunRetireOfflineFn(value: unknown): value is RunRetireOfflineFn {
  return typeof value === 'function';
}

const ENGINE_RETIRE_SPECIFIER: string = '../bin/engine-retire.mjs';
const engineRetireModule: unknown = await import(ENGINE_RETIRE_SPECIFIER);
if (!isRecord(engineRetireModule)) {
  throw new TypeError('bin/engine-retire.mjs のモジュールを取得できませんでした');
}
const retireSnapshotFreshnessValue: unknown = engineRetireModule['retireSnapshotFreshness'];
const isRetireSnapshotFreshValue: unknown = engineRetireModule['isRetireSnapshotFresh'];
const runRetireOfflineValue: unknown = engineRetireModule['runRetireOffline'];
if (!isRetireSnapshotFreshnessFn(retireSnapshotFreshnessValue)) {
  throw new TypeError('bin/engine-retire.mjs の retireSnapshotFreshness を取得できませんでした');
}
if (!isIsRetireSnapshotFreshFn(isRetireSnapshotFreshValue)) {
  throw new TypeError('bin/engine-retire.mjs の isRetireSnapshotFresh を取得できませんでした');
}
if (!isRunRetireOfflineFn(runRetireOfflineValue)) {
  throw new TypeError('bin/engine-retire.mjs の runRetireOffline を取得できませんでした');
}
const retireSnapshotFreshness: RetireSnapshotFreshnessFn = retireSnapshotFreshnessValue;
const isRetireSnapshotFresh: IsRetireSnapshotFreshFn = isRetireSnapshotFreshValue;
const runRetireOffline: RunRetireOfflineFn = runRetireOfflineValue;

function isUnknownArray(value: unknown): value is readonly unknown[] {
  return Array.isArray(value);
}

function isRetireLike(value: unknown): value is RetireLike {
  if (!isRecord(value)) return false;
  const data: unknown = value['data'];
  const errors: unknown = value['errors'];
  const dataOk = data === undefined || (isUnknownArray(data) && data.every((entry: unknown) =>
    isRecord(entry)
    && (entry['results'] === undefined
      || (isUnknownArray(entry['results']) && entry['results'].every((result: unknown) =>
        isRecord(result)
        && (result['vulnerabilities'] === undefined || isUnknownArray(result['vulnerabilities'])))))));
  const errorsOk = errors === undefined || isUnknownArray(errors);
  return dataOk && errorsOk;
}

const FIXTURES = join(dirname(fileURLToPath(import.meta.url)), 'fixtures', 'retire');
function load(name: string): RetireLike {
  const parsed: unknown = JSON.parse(readFileSync(join(FIXTURES, name), 'utf8'));
  if (!isRetireLike(parsed)) assert.fail(`retire fixture must be a RetireLike: ${name}`);
  return parsed;
}
const BANNED: readonly string[] = ['脆弱性がある', '危険', '攻撃されやすい', '法令に適合', '安全を保証'];

function mustItem(items: readonly EvaluationItem[], id: string): EvaluationItem {
  const item = items.find((entry) => entry.id === id);
  if (item === undefined) assert.fail(`missing evaluation item: ${id}`);
  return item;
}

function mustString(value: string | undefined, label: string): string {
  if (value === undefined) assert.fail(label);
  return value;
}

function mustRow(rows: readonly RetireCliRow[], index: number): RetireCliRow {
  const row = rows[index];
  if (row === undefined) assert.fail(`missing retire classification row: ${String(index)}`);
  return row;
}

test('Retire.js の結果がない（null）は、理由を書いて未確認にする', () => {
  const r = evaluateJsLibraries(null);
  assert.equal(r.grade, UNCONFIRMED);
  assert.match(r.status, /Retire\.js の結果を取得していない/);
});

test('Retire.js を実行できなかった理由（scan.error）は、絶対パスを除いて状態に書く', () => {
  const r = evaluateJsLibraries(null, { error: "Error: ENOENT: no such file or directory, mkdir '/opt/securi/x/cache/retire'" });
  assert.equal(r.grade, UNCONFIRMED);
  assert.match(r.status, /Retire\.js を実行できなかった/);
  assert.match(r.status, /…\/retire/);
  assert.doesNotMatch(r.status, /\/Users\//);
});

test('同一オリジンの JS が 0 件なら対象外（検査の対象がなく、radar に出さない）', () => {
  const r = evaluateJsLibraries(load('retire-no-detection.json'), { sameOriginCount: 0 });
  assert.equal(r.grade, NOT_APPLICABLE);
  assert.equal(r.radar, false);
  assert.equal(r.basis, '');
  assert.match(r.status, /検査の対象がない/);
});

test('版を取得して既知データと一致すれば C（該当の可能性。修正の有無は未確認と書く）', () => {
  const r = evaluateJsLibraries(load('retire-detected-jquery-1.6.1.json'), { sameOriginCount: 1 });
  assert.equal(r.grade, 'C');
  assert.match(r.status, /jquery 1\.6\.1/);
  assert.match(r.status, /修正の有無は未確認/);
  assert.match(r.status, /該当の可能性/);
  assert.match(mustString(r.basis, 'basis must not be undefined'), /jquery 1\.6\.1（filecontent）/);
});

test('版を取得して既知データと一致しなければ A（照合範囲内と書く）', () => {
  const r = evaluateJsLibraries(load('retire-clean-jquery-3.7.1.json'), { sameOriginCount: 1 });
  assert.equal(r.grade, 'A');
  assert.match(r.status, /jquery 3\.7\.1/);
  assert.match(r.status, /照合範囲内/);
});

test('検出なし（版付きの署名に一致しない）は未確認。「ライブラリがない」とは書かない', () => {
  const r = evaluateJsLibraries(load('retire-no-detection.json'), { sameOriginCount: 16 });
  assert.equal(r.grade, UNCONFIRMED);
  assert.match(r.status, /署名に合わないライブラリの有無は判定できない/);
  assert.doesNotMatch(r.status, /ライブラリがない/);
});

test('Retire.js のエラー（ENOENT、キャッシュ先の欠落）は未確認にし、エラーの要点を書く', () => {
  const r = evaluateJsLibraries(load('retire-error-cache-dir.json'), { sameOriginCount: 16 });
  assert.equal(r.grade, UNCONFIRMED);
  assert.match(r.status, /エラーを返した/);
  assert.match(r.status, /ENOENT/);
  assert.doesNotMatch(r.status, /\/Users\/|<poc>/);
});

test('Retire.js の設定エラー（リポジトリ不正）も未確認にし、理由を書く', () => {
  const r = evaluateJsLibraries(load('retire-error-invalid-repo.json'), { sameOriginCount: 16 });
  assert.equal(r.grade, UNCONFIRMED);
  assert.match(r.status, /Invalid repository/);
  assert.doesNotMatch(r.status, /<scratch>/);
});

test('エラーがあっても、脆弱性の一致は C のまま。照合は一部だと書く', () => {
  const retire = { ...load('retire-detected-jquery-1.6.1.json'), errors: ['Error: x'] };
  const r = evaluateJsLibraries(retire, { sameOriginCount: 1 });
  assert.equal(r.grade, 'C');
  assert.match(r.status, /照合は一部/);
});

test('エラーがあり版の一致が無い場合は、A にせず未確認にする', () => {
  const retire = { ...load('retire-clean-jquery-3.7.1.json'), errors: ['Error: x'] };
  const r = evaluateJsLibraries(retire, { sameOriginCount: 1 });
  assert.equal(r.grade, UNCONFIRMED);
});

test('版の無い検出だけなら評価せず、件数を書く', () => {
  const retire = { data: [{ file: 'a.js', results: [{ component: 'jquery', detection: 'filecontent' }] }], errors: [] };
  const r = evaluateJsLibraries(retire, { sameOriginCount: 1 });
  assert.equal(r.grade, UNCONFIRMED);
  assert.match(r.status, /1 件/);
  assert.match(r.status, /版を取得できず評価していない/);
});

test('A の文面は、版を取得できなかった件数も書く', () => {
  const retire = {
    data: [{
      file: 'a.js',
      results: [
        { component: 'jquery', version: '3.7.1', detection: 'filecontent' },
        { component: 'lodash', detection: 'filecontent' },
      ],
    }],
    errors: [],
  };
  const r = evaluateJsLibraries(retire, { sameOriginCount: 2 });
  assert.equal(r.grade, 'A');
  assert.match(r.status, /版を取得できなかった 1 件は評価していない/);
});

test('絶対パスは末尾のファイル名だけにする（報告書に端末の場所を出さない）', () => {
  assert.equal(scrubPaths("open '/private/tmp/x/does-not-exist.json'"), "open '…/does-not-exist.json'");
  assert.equal(scrubPaths("mkdir '<poc>/cache/retire'"), "mkdir '…/retire'");
});

test('どの状態の文面にも、禁止語を含まない', () => {
  const states = [
    evaluateJsLibraries(null),
    evaluateJsLibraries(null, { error: 'Error: ENOENT' }),
    evaluateJsLibraries(load('retire-detected-jquery-1.6.1.json'), { sameOriginCount: 1 }),
    evaluateJsLibraries(load('retire-clean-jquery-3.7.1.json'), { sameOriginCount: 1 }),
    evaluateJsLibraries(load('retire-no-detection.json'), { sameOriginCount: 16 }),
    evaluateJsLibraries(load('retire-error-cache-dir.json'), { sameOriginCount: 16 }),
    evaluateJsLibraries(load('retire-no-detection.json'), { sameOriginCount: 0 }),
  ];
  for (const s of states) for (const word of BANNED) assert.equal(s.status.includes(word), false, `${word} in: ${s.status}`);
});

test('evaluateSite：同一オリジン JS が 0 件なら JS は対象外で、総合の上限に入らない（すべて S の場合は総合 S）', () => {
  const result = evaluateSite(siteInput({ sameOriginScripts: [], retire: null }));
  const js = mustItem(result.items, 'js');
  assert.equal(js.grade, NOT_APPLICABLE);
  assert.equal(js.radar, false);
  assert.equal(result.overall, 'S');
  assert.equal(result.unconfirmedCount, 0);
});

test('evaluateSite：同一オリジン JS があり検査できなければ、JS は未確認で総合は A が上限', () => {
  const result = evaluateSite(siteInput({ sameOriginScripts: ['https://example.test/a.js'], retire: null, retireError: 'Error: ENOENT' }));
  const js = mustItem(result.items, 'js');
  assert.equal(js.grade, UNCONFIRMED);
  assert.match(js.status, /Retire\.js を実行できなかった/);
  assert.equal(result.overall, 'A');
  assert.equal(result.unconfirmedCount, 1);
});

test('JS を一つも取得できなければ、retire の結果があっても「検査していない」と書いて未確認', () => {
  const r = evaluateJsLibraries(load('retire-no-detection.json'), { sameOriginCount: 16, fetchedCount: 0 });
  assert.equal(r.grade, UNCONFIRMED);
  assert.match(r.status, /16 件を取得できず、検査していない/);
});

test('JS の一部だけ取得できたときは、未取得の件数を書く（検出なしは未確認、検出ありは C で照合は一部）', () => {
  const none = evaluateJsLibraries(load('retire-no-detection.json'), { sameOriginCount: 16, fetchedCount: 15 });
  assert.equal(none.grade, UNCONFIRMED);
  assert.match(none.status, /1 件を取得できず、照合を完了できていない/);
  const found = evaluateJsLibraries(load('retire-detected-jquery-1.6.1.json'), { sameOriginCount: 16, fetchedCount: 15 });
  assert.equal(found.grade, 'C');
  assert.match(found.status, /照合は一部のみ（未取得の JS 1 件）/);
});

test('evaluateSite：JS を一つも取得できなければ、JS は未確認で総合は A が上限', () => {
  const result = evaluateSite(siteInput({ sameOriginScripts: ['https://example.test/a.js'], retire: null, jsFetched: 0 }));
  const js = mustItem(result.items, 'js');
  assert.equal(js.grade, UNCONFIRMED);
  assert.equal(result.overall, 'A');
});

test('Retire.js CLI の結果を、実ファイル由来は確認済み、ファイル名は候補、配布元独自の版はバックポート判定不能に分ける（S2）', () => {
  const fixture = classifyRetireResults(load('retire-detected-jquery-1.6.1.json'));
  assert.equal(fixture.confirmed.length, 1);
  const confirmedRow = mustRow(fixture.confirmed, 0);
  assert.equal(confirmedRow.component, 'jquery');
  assert.equal(confirmedRow.version, '1.6.1');
  assert.deepEqual(confirmedRow.methods, ['filecontent']);
  for (const id of ['CVE-2011-4969', 'CVE-2012-6708', 'CVE-2019-11358']) assert.ok(confirmedRow.ids.includes(id), id);
  assert.ok(fixture.unidentified >= 1);
  assert.deepEqual([fixture.candidates.length, fixture.indeterminate.length], [0, 0]);

  const synthetic = classifyRetireResults({ data: [{ file: 'a.js', results: [
    { component: 'jquery', version: '1.12.4-wp', detection: 'filecontent', vulnerabilities: [{ identifiers: { CVE: ['CVE-2019-11358'] } }] },
    { component: 'jquery', version: '1.6.1', detection: 'filename', vulnerabilities: [{ identifiers: { githubID: 'GHSA-579v-mp3v-rrw5' } }] },
    { component: 'lodash', detection: 'filecontent', vulnerabilities: [{ identifiers: { CVE: ['CVE-2019-10744'] } }] },
    { component: 'vue', version: '2.6.10', detection: 'filecontent' },
  ] }] });
  assert.deepEqual(synthetic.indeterminate.map(({ version, ids }) => [version, [...ids]]), [['1.12.4-wp', ['CVE-2019-11358']]]);
  assert.deepEqual(synthetic.candidates.map(({ version, methods, ids }) => [version, [...methods], [...ids]]),
    [['1.6.1', ['filename'], ['GHSA-579v-mp3v-rrw5']]]);
  assert.equal(synthetic.confirmed.length, 0);
  assert.equal(synthetic.unversioned, 1);
  assert.equal(confirmedRow.basis, 'confirmed');
  assert.deepEqual(synthetic.candidates.map(({ basis }) => basis), ['candidate']);
  assert.deepEqual(synthetic.indeterminate.map(({ basis }) => basis), ['indeterminate']);
});

test('Retire.js CLI の結果に項目が null でも例外にならず分類できる', () => {
  const result = classifyRetireResults({ data: [{ file: 'a.js', results: [
    { component: 'jquery', version: '1.6.1', detection: 'filecontent',
      vulnerabilities: [null, 42, { identifiers: { CVE: ['CVE-2011-4969'] } }] },
  ] }] });
  assert.deepEqual(result.confirmed.map(({ component, version, ids }) => [component, version, [...ids]]),
    [['jquery', '1.6.1', ['CVE-2011-4969']]]);
  assert.equal(result.unidentified, 2);
  assert.deepEqual({ ...classifyRetireResults(null) }, { confirmed: [], candidates: [], indeterminate: [], unversioned: 0, unidentified: 0 });
});

test('日付のない旧形式の Retire スナップショットは、どれだけ後でも鮮度として扱わない（fail-closed）', () => {
  const now = new Date('2035-01-01T00:00:00Z');
  const snapshots: readonly RetireSnapshotInputForTest[] = [{ rules: [] }, {}, { publishedAt: undefined }, null, undefined, 'not-a-date'];
  for (const snapshot of snapshots) {
    const freshness = retireSnapshotFreshness(snapshot, now);
    assert.equal(freshness.fresh, false, JSON.stringify(snapshot));
    assert.equal(freshness.status, 'stale');
    assert.equal(isRetireSnapshotFresh(snapshot, now), false);
  }
  assert.equal(retireSnapshotFreshness({ rules: [] }, now).publishedAt, null);
});

test('publishedAt が鮮度窓（45日以内）にあるスナップショットだけを fresh とする', () => {
  const publishedAt = '2026-12-11T13:17:20.000Z';
  const base = Date.parse(publishedAt);
  assert.equal(isRetireSnapshotFresh({ publishedAt }, new Date(base)), true);
  assert.equal(isRetireSnapshotFresh({ publishedAt }, new Date(base + 45 * 86_400_000)), true);
  assert.equal(isRetireSnapshotFresh({ publishedAt }, new Date(base + 45 * 86_400_000 + 1)), false);
  assert.equal(isRetireSnapshotFresh({ publishedAt }, new Date(base - 1)), false);
  assert.equal(retireSnapshotFreshness(publishedAt, new Date(base + 86_400_000)).status, 'fresh');
});

test('オフライン実行は、日付なし・鮮度切れのスナップショットでは実行せずに失敗する（fail-closed）', async () => {
  const now = new Date('2026-12-13T00:00:00Z');
  await assert.rejects(runRetireOffline(['a.js'], { publishedAt: undefined, now }), /undated or outside the freshness window/);
  await assert.rejects(runRetireOffline(['a.js'], { publishedAt: '2026-01-01T00:00:00.000Z', now }), /undated or outside the freshness window/);
});

// 他の項目はすべて S になる入力（JS の状態だけを変える）。
interface SiteInputOverrides {
  readonly sameOriginScripts: string[];
  readonly retire: RetireLike | null;
  readonly retireError?: unknown;
  readonly jsFetched?: number | undefined;
}

function siteInput({ sameOriginScripts, retire, retireError, jsFetched }: SiteInputOverrides): SiteInput {
  return {
    now: new Date('2026-12-12T00:00:00Z'),
    isHttps: true,
    headers: {
      'strict-transport-security': 'max-age=31536000; includeSubDomains; preload',
      'content-security-policy': "default-src 'self'; script-src 'self'; frame-ancestors 'none'",
      'x-content-type-options': 'nosniff',
      'referrer-policy': 'strict-origin-when-cross-origin',
    },
    setCookies: [],
    httpRedirect: { status: 301, location: 'https://example.test/' },
    cert: { validTo: new Date('2027-06-01T00:00:00Z'), authorized: true },
    html: { externalScripts: [], mixedContent: [], sameOriginScripts },
    dns: { spf: ['v=spf1 -all'], dmarc: ['v=DMARC1; p=reject'], dkim: [`v=DKIM1; k=rsa; p=${RSA2048}`], caa: [] },
    dkimSelector: 'sel1',
    retire,
    retireError,
    ...(jsFetched === undefined ? {} : { jsFetched }),
  };
}
