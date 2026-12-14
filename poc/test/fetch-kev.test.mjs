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

const NOW = () => new Date('2026-12-13T00:00:00.000Z');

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

function fixtureFetch(calls, overrides = {}) {
  return async (url, options) => {
    calls.push({ url, options });
    if (overrides.respond) return overrides.respond();
    const text = JSON.stringify(FIXTURE);
    return { ok: true, status: 200, text: async () => text };
  };
}

async function withTempDir(run) {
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
    const calls = [];
    const result = await main([path], { fetchImpl: fixtureFetch(calls), now: NOW });
    assert.equal(calls.length, 1);
    assert.equal(calls[0].url, KEV_FEED_URL);
    assert.equal(calls[0].options.redirect, 'error');
    assert.equal(calls[0].options.headers.accept, 'application/json');
    assert.ok(calls[0].options.signal instanceof AbortSignal);
    assert.equal(result.count, 2);
    assert.equal(result.catalogVersion, '2026.12.01');
    assert.equal(result.fetchedAt, '2026-12-13T00:00:00.000Z');
    assert.equal(await readFile(path, 'utf8'), JSON.stringify(FIXTURE));
    assert.equal(result.sha256, createHash('sha256').update(JSON.stringify(FIXTURE)).digest('hex'));
  });
});

test('main rejects extra arguments without fetching', async () => {
  const calls = [];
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
    const failing = fixtureFetch([], { respond: async () => ({ ok: false, status: 503, text: async () => '' }) });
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
    const calls = [];
    const result = await main([path], { fetchImpl: fixtureFetch(calls), now: NOW });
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
    const after = JSON.parse(await readFile(sourcePath, 'utf8'));
    assert.equal(after.retrievedOn, '2026-12-13');
    assert.equal(after.sha256, result.sha256);
    assert.equal(after.bytes, Buffer.byteLength(JSON.stringify(FIXTURE)));
    assert.equal(after.catalogVersion, '2026.12.01');
    assert.equal(after.dateReleased, '2026-12-01T00:00:00.000Z');
    assert.equal(after.count, 2);
    assert.match(after.retrievedOnBasis, /bin\/fetch-kev\.mjs refresh 2026-12-13T00:00:00\.000Z/);
    assert.equal(after.verified, 'human verification record');
    assert.equal(after.license, 'CC0 1.0');
    assert.equal(after.dataset, before.dataset);
  });
});

test('syncKevSource refuses a non-object SOURCE.json', async () => {
  await withTempDir(async (dir) => {
    const path = join(dir, 'kev.json');
    const result = await main([path], { fetchImpl: fixtureFetch([]), now: NOW });
    const sourcePath = join(dir, 'SOURCE.json');
    await writeFile(sourcePath, '["not-an-object"]\n');
    await assert.rejects(syncKevSource({ result, sourcePath }), /not an object/);
    assert.equal(await readFile(sourcePath, 'utf8'), '["not-an-object"]\n');
  });
});
