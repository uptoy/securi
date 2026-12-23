// Offline tests for bin/fetch-kev.mjs. All fetches are injected fixtures; no network.
// The CLI default path (data/kev/...) is never exercised here: syncKevSource
// is driven with temp paths, mirroring test/fetch-eol.test.mjs.
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { mkdtemp, readFile, readdir, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { main, syncKevSource } from '../bin/fetch-kev.mjs';
import { KEV_FEED_URL } from '../src/kev.mjs';
import type {
  KevFetchFn,
  KevFetchInitLike,
  KevFetchResponseLike,
  KevRefreshResult,
} from '../src/kev.mjs';
import { isRecord } from '../src/web-types.mjs';

const NOW = (): Date => new Date('2026-12-13T00:00:00.000Z');

const FIXTURE = {
  title: 'CISA Catalog of Known Exploited Vulnerabilities',
  catalogVersion: '2026.12.01',
  dateReleased: '2026-12-01T00:00:00.000Z',
  count: 2,
  vulnerabilities: [
    { cveID: 'CVE-2021-44228', vendorProject: 'example', product: 'example' },
    { cveID: 'CVE-2024-0001', vendorProject: 'example', product: 'example' },
  ],
};

interface FetchCall {
  readonly url: string;
  readonly options: KevFetchInitLike;
}

/** null でないはずの値を表明付きで取り出す。 */
function requireNonNull<T>(value: T | null, label: string): T {
  if (value === null) assert.fail(`${label} must not be null`);
  return value;
}

/** 未定義のはずのない値を表明付きで取り出す。 */
function requireDefined<T>(value: T | undefined, label: string): T {
  if (value === undefined) assert.fail(`${label} must be defined`);
  return value;
}

/** SOURCE.json の欄を unknown のまま取り出す。 */
function sourceField(source: Readonly<Record<string, unknown>>, key: string): unknown {
  return source[key];
}

function fixtureFetch(calls: FetchCall[], overrides: { readonly respond?: (() => Promise<KevFetchResponseLike>) | undefined } = {}): KevFetchFn {
  return async (url: string, options: KevFetchInitLike): Promise<KevFetchResponseLike> => {
    calls.push({ url, options });
    if (overrides.respond !== undefined) return overrides.respond();
    const text = JSON.stringify(FIXTURE);
    return { ok: true, status: 200, text: (): Promise<string> => Promise.resolve(text) };
  };
}

async function withTempDir<T>(run: (dir: string) => Promise<T>): Promise<T> {
  const dir = await mkdtemp(join(tmpdir(), 'fetch-kev-'));
  try {
    return await run(dir);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
}

test('main with an explicit path fetches only the pinned KEV URL and writes the catalog', async () => {
  await withTempDir(async (dir) => {
    const path = join(dir, 'kev.json');
    const calls: FetchCall[] = [];
    const result: KevRefreshResult = requireNonNull(await main([path], { fetchImpl: fixtureFetch(calls), now: NOW }), 'main result');
    assert.equal(calls.length, 1);
    const firstCall: FetchCall = requireDefined(calls[0], 'fetch call');
    assert.equal(firstCall.url, KEV_FEED_URL);
    assert.equal(firstCall.options.redirect, 'error');
    assert.equal(firstCall.options.headers.accept, 'application/json');
    assert.ok(firstCall.options.signal instanceof AbortSignal);
    assert.equal(result.count, 2);
    assert.equal(result.catalogVersion, '2026.12.01');
    assert.equal(result.fetchedAt, '2026-12-13T00:00:00.000Z');
    assert.equal(await readFile(path, 'utf8'), JSON.stringify(FIXTURE));
    assert.equal(result.sha256, createHash('sha256').update(JSON.stringify(FIXTURE)).digest('hex'));
  });
});

test('main rejects extra arguments without fetching', async () => {
  const calls: FetchCall[] = [];
  const result = await main(['a', 'b'], { fetchImpl: fixtureFetch(calls), now: NOW });
  assert.equal(result, null);
  assert.equal(process.exitCode, 1);
  process.exitCode = 0;
  assert.equal(calls.length, 0);
});

test('a failed fetch leaves the existing catalog untouched and reports failure', async () => {
  await withTempDir(async (dir) => {
    const path = join(dir, 'kev.json');
    const original = JSON.stringify(FIXTURE);
    await writeFile(path, original);
    const failing = fixtureFetch([], { respond: (): Promise<KevFetchResponseLike> => Promise.resolve({ ok: false, status: 503, text: (): Promise<string> => Promise.resolve('') }) });
    const result = await main([path], { fetchImpl: failing, now: NOW });
    assert.equal(result, null);
    assert.equal(process.exitCode, 1);
    process.exitCode = 0;
    assert.equal(await readFile(path, 'utf8'), original);
    assert.deepEqual((await readdir(dir)).sort(), ['kev.json']);
  });
});

test('syncKevSource records the refresh in SOURCE.json without touching verification fields', async () => {
  await withTempDir(async (dir) => {
    const path = join(dir, 'known_exploited_vulnerabilities.json');
    const calls: FetchCall[] = [];
    const result: KevRefreshResult = requireNonNull(await main([path], { fetchImpl: fixtureFetch(calls), now: NOW }), 'main result');
    const sourcePath = join(dir, 'SOURCE.json');
    const before = {
      dataset: 'CISA Known Exploited Vulnerabilities Catalog',
      retrievedOn: '2026-12-01',
      sha256: 'old',
      bytes: 1,
      catalogVersion: '2026.12.01',
      dateReleased: '2026-12-01T00:00:00.000Z',
      count: 2,
      verified: 'human verification record',
      license: 'CC0 1.0',
    };
    await writeFile(sourcePath, `${JSON.stringify(before, null, 2)}\n`);
    const synced = await syncKevSource({ result, sourcePath });
    assert.equal(synced.retrievedOn, '2026-12-13');
    const parsed: unknown = JSON.parse(await readFile(sourcePath, 'utf8'));
    if (!isRecord(parsed)) assert.fail('SOURCE.json must be an object');
    const after: Record<string, unknown> = parsed;
    assert.equal(sourceField(after, 'retrievedOn'), '2026-12-13');
    assert.equal(sourceField(after, 'sha256'), result.sha256);
    assert.equal(sourceField(after, 'bytes'), Buffer.byteLength(JSON.stringify(FIXTURE)));
    assert.equal(sourceField(after, 'catalogVersion'), '2026.12.01');
    assert.equal(sourceField(after, 'dateReleased'), '2026-12-01T00:00:00.000Z');
    assert.equal(sourceField(after, 'count'), 2);
    const retrievedOnBasis: unknown = sourceField(after, 'retrievedOnBasis');
    if (typeof retrievedOnBasis !== 'string') assert.fail('retrievedOnBasis must be a string');
    assert.match(retrievedOnBasis, /bin\/fetch-kev\.mjs refresh 2026-12-13T00:00:00\.000Z/);
    assert.equal(sourceField(after, 'verified'), 'human verification record');
    assert.equal(sourceField(after, 'license'), 'CC0 1.0');
    assert.equal(sourceField(after, 'dataset'), before.dataset);
  });
});

test('syncKevSource refuses a non-object SOURCE.json', async () => {
  await withTempDir(async (dir) => {
    const path = join(dir, 'kev.json');
    const result: KevRefreshResult = requireNonNull(await main([path], { fetchImpl: fixtureFetch([]), now: NOW }), 'main result');
    const sourcePath = join(dir, 'SOURCE.json');
    await writeFile(sourcePath, '["not-an-object"]\n');
    await assert.rejects(syncKevSource({ result, sourcePath }), /not an object/);
    assert.equal(await readFile(sourcePath, 'utf8'), '["not-an-object"]\n');
  });
});
