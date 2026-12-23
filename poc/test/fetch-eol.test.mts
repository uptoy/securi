// Offline tests for bin/fetch-eol.mjs (refreshEol). All fetches are injected fixtures; no network.
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { mkdir, mkdtemp, readFile, readdir, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import {
  EOL_PRODUCTS, eolSourceUrl, refreshEol, syncEolDataCopies,
  type EolFetchFn, type EolFetchInitLike, type EolFetchResponseLike,
} from '../bin/fetch-eol.mjs';
import { prepareLifecycle, type LifecycleProduct } from '../src/web-eol.mjs';

const NOW = (): Date => new Date('2026-12-13T00:00:00.000Z');
const PUBLISHED_AT = '2026-12-13T00:00:00.000Z';
const EXPIRES_AT = '2027-01-27T00:00:00.000Z'; // publishedAt + 45 days (MAX_DATA_AGE_DAYS)

function isRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function recordOf(value: unknown): Record<string, unknown> {
  if (!isRecord(value)) assert.fail('expected a record value');
  return value;
}

function arrayOf(value: unknown): unknown[] {
  if (!Array.isArray(value)) assert.fail('expected an array value');
  return value;
}

function stringFieldOf(record: Record<string, unknown>, key: string): string {
  const value: unknown = record[key];
  if (typeof value !== 'string') assert.fail(`expected a string field: ${key}`);
  return value;
}

function rawFor(product: string): unknown {
  return {
    generated_at: '2026-12-12T11:55:18.000Z',
    result: {
      name: product,
      releases: [
        { name: '3', isEol: false, isEoas: true, links: ['discard-this'] },
        { name: '2', isEol: true, isEoas: true, eolFrom: '2023-12-31' },
      ],
    },
  };
}

type FetchOverride = () => EolFetchResponseLike | Promise<EolFetchResponseLike>;

interface RecordedCall {
  readonly url: string;
  readonly options: EolFetchInitLike;
}

function fixtureFetch(calls: RecordedCall[], overrides: Partial<Record<LifecycleProduct, FetchOverride>> = {}): EolFetchFn {
  return async (url: string, options: EolFetchInitLike): Promise<EolFetchResponseLike> => {
    calls.push({ url, options });
    const product: LifecycleProduct | undefined = EOL_PRODUCTS.find((name) => url === eolSourceUrl(name));
    assert.ok(product, `unexpected fetch URL: ${url}`);
    const override: FetchOverride | undefined = overrides[product];
    if (override !== undefined) return override();
    const text = JSON.stringify(rawFor(product));
    return { ok: true, status: 200, text: (): Promise<string> => Promise.resolve(text) };
  };
}

async function withTempDir<T>(run: (dir: string) => Promise<T>): Promise<T> {
  const dir = await mkdtemp(join(tmpdir(), 'fetch-eol-'));
  try {
    return await run(dir);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
}

test('refreshEol fetches only allowlisted products and writes publishedAt/sourceUrl metadata', async () => {
  await withTempDir(async (dir: string) => {
    const path = join(dir, 'eol-projection.json');
    await writeFile(path, 'OLD-CONTENT');
    const calls: RecordedCall[] = [];
    const result = await refreshEol({ fetchImpl: fixtureFetch(calls), path, now: NOW });

    assert.deepEqual(calls.map((call) => call.url), EOL_PRODUCTS.map((name) => eolSourceUrl(name)));
    for (const call of calls) {
      assert.equal(call.options.redirect, 'error');
      assert.equal(call.options.headers.accept, 'application/json');
      assert.ok(call.options.signal instanceof AbortSignal);
    }
    assert.equal(result.publishedAt, PUBLISHED_AT);
    assert.equal(result.expiresAt, EXPIRES_AT);
    assert.equal(result.maxAgeDays, 45);
    assert.deepEqual([...result.sourceUrls], EOL_PRODUCTS.map((name) => eolSourceUrl(name)));

    const text = await readFile(path, 'utf8');
    assert.doesNotMatch(text, /discard-this/);
    const parsed: unknown = JSON.parse(text);
    const entries: Record<string, unknown>[] = arrayOf(parsed).map((entry) => recordOf(entry));
    assert.deepEqual(entries.map((entry) => entry['product']), [...EOL_PRODUCTS]);
    for (const entry of entries) {
      const product = stringFieldOf(entry, 'product');
      assert.equal(entry['publishedAt'], PUBLISHED_AT);
      assert.equal(entry['sourceUrl'], eolSourceUrl(product));
      assert.equal(entry['generatedAt'], '2026-12-12T11:55:18.000Z');
      assert.equal(
        entry['digest'],
        createHash('sha256').update(JSON.stringify(rawFor(product))).digest('hex'),
      );
      assert.deepEqual(entry['releases'], [
        { cycle: '3', securityEnded: false, activeEnded: true, securityEndedOn: null },
        { cycle: '2', securityEnded: true, activeEnded: true, securityEndedOn: '2023-12-31' },
      ]);
    }
    // The written array must remain consumable by the production projection validator.
    assert.equal(prepareLifecycle(entries).length, EOL_PRODUCTS.length);
  });
});

test('refreshEol fails closed on HTTP error and leaves the old file untouched', async () => {
  await withTempDir(async (dir: string) => {
    const path = join(dir, 'eol-projection.json');
    await writeFile(path, 'OLD-CONTENT');
    const calls: RecordedCall[] = [];
    const fetchImpl = fixtureFetch(calls, {
      vue: () => ({ ok: false, status: 503, text: (): Promise<string> => Promise.resolve('unavailable') }),
    });
    await assert.rejects(
      refreshEol({ fetchImpl, path, now: NOW }),
      /EOL vue fetch failed \(HTTP 503\)/,
    );
    assert.equal(await readFile(path, 'utf8'), 'OLD-CONTENT');
    assert.deepEqual((await readdir(dir)).filter((name) => name.endsWith('.tmp')), []);
  });
});

test('refreshEol fails closed on invalid JSON and on a mismatched product shape', async () => {
  await withTempDir(async (dir: string) => {
    const path = join(dir, 'eol-projection.json');
    await writeFile(path, 'OLD-CONTENT');

    const invalidJson = fixtureFetch([], {
      jquery: () => ({ ok: true, status: 200, text: (): Promise<string> => Promise.resolve('not json') }),
    });
    await assert.rejects(
      refreshEol({ fetchImpl: invalidJson, path, now: NOW }),
      /EOL jquery response is not valid JSON/,
    );
    assert.equal(await readFile(path, 'utf8'), 'OLD-CONTENT');

    const wrongProduct = fixtureFetch([], {
      bootstrap: () => ({
        ok: true,
        status: 200,
        text: (): Promise<string> => Promise.resolve(JSON.stringify(rawFor('vue'))),
      }),
    });
    await assert.rejects(
      refreshEol({ fetchImpl: wrongProduct, path, now: NOW }),
      /EOL bootstrap response is for a different product \(vue\)/,
    );
    assert.equal(await readFile(path, 'utf8'), 'OLD-CONTENT');

    const emptyReleases = fixtureFetch([], {
      vue: () => ({
        ok: true,
        status: 200,
        text: (): Promise<string> => Promise.resolve(JSON.stringify({
          generated_at: '2026-12-12T11:55:18.000Z',
          result: { name: 'vue', releases: [] },
        })),
      }),
    });
    await assert.rejects(
      refreshEol({ fetchImpl: emptyReleases, path, now: NOW }),
      /EOL vue response contains no releases/,
    );
    assert.equal(await readFile(path, 'utf8'), 'OLD-CONTENT');
  });
});

test('refreshEol requires an injected fetchImpl and rejects non-allowlisted products without fetching', async () => {
  await withTempDir(async (dir: string) => {
    const path = join(dir, 'eol-projection.json');
    await writeFile(path, 'OLD-CONTENT');
    await assert.rejects(refreshEol({ path, now: NOW }), /fetchImpl is required/);

    let calls = 0;
    const countingFetch: EolFetchFn = (): Promise<EolFetchResponseLike> => {
      calls += 1;
      return Promise.resolve({ ok: true, status: 200, text: (): Promise<string> => Promise.resolve('{}') });
    };
    await assert.rejects(
      refreshEol({ fetchImpl: countingFetch, path, products: ['evil'], now: NOW }),
      /not allowlisted: evil/,
    );
    assert.equal(calls, 0);
    assert.equal(await readFile(path, 'utf8'), 'OLD-CONTENT');
    assert.throws(() => eolSourceUrl('evil'), /not allowlisted/);
  });
});

test('syncEolDataCopies mirrors the projection bytes and records products in SOURCE.json (R14-08)', async () => {
  await withTempDir(async (dir: string) => {
    const path = join(dir, 'eol-projection.json');
    const calls: RecordedCall[] = [];
    const result = await refreshEol({ fetchImpl: fixtureFetch(calls), path, now: NOW });
    const mirrorPath = join(dir, 'eol', 'projection.json');
    const sourcePath = join(dir, 'eol', 'SOURCE.json');
    await mkdir(join(dir, 'eol'), { recursive: true });
    await writeFile(mirrorPath, 'OLD-MIRROR');
    await writeFile(sourcePath, JSON.stringify({
      retrievedOn: '2000-01-01',
      products: EOL_PRODUCTS.map((product) => ({
        product, sourceUrl: 'https://old.example/', generatedAt: '2000-01-01T00:00:00.000Z', sha256: 'old',
      })),
    }));
    const synced = await syncEolDataCopies({ result, mirrorPath, sourcePath });
    assert.equal(synced.retrievedOn, '2026-12-13');
    assert.equal(await readFile(mirrorPath, 'utf8'), await readFile(path, 'utf8'));
    const parsedSource: unknown = JSON.parse(await readFile(sourcePath, 'utf8'));
    const source = recordOf(parsedSource);
    assert.equal(source['retrievedOn'], '2026-12-13');
    assert.match(stringFieldOf(source, 'retrievedOnBasis'), /bin\/fetch-eol\.mjs refresh 2026-12-13T00:00:00\.000Z/);
    const sourceProducts: Record<string, unknown>[] = arrayOf(source['products']).map((item) => recordOf(item));
    for (const entry of result.products) {
      const recorded = sourceProducts.find((item) => item['product'] === entry.product);
      assert.ok(recorded);
      assert.equal(recorded['generatedAt'], entry.generatedAt);
      assert.equal(recorded['sha256'], entry.digest);
      assert.equal(recorded['sourceUrl'], entry.sourceUrl);
    }
  });
});

test('syncEolDataCopies refuses to write the mirror when SOURCE.json lacks a fetched product', async () => {
  await withTempDir(async (dir: string) => {
    const path = join(dir, 'eol-projection.json');
    const calls: RecordedCall[] = [];
    const result = await refreshEol({ fetchImpl: fixtureFetch(calls), path, now: NOW });
    const mirrorPath = join(dir, 'projection.json');
    const sourcePath = join(dir, 'SOURCE.json');
    await writeFile(mirrorPath, 'OLD-MIRROR');
    await writeFile(sourcePath, JSON.stringify({ products: [{ product: 'jquery' }] }));
    await assert.rejects(
      syncEolDataCopies({ result, mirrorPath, sourcePath }),
      /no record for product: vue/,
    );
    assert.equal(await readFile(mirrorPath, 'utf8'), 'OLD-MIRROR');
  });
});
