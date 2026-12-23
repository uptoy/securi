// Offline tests for bin/verify-release-feeds.mjs EOL handling. Fixtures are
// built in temp directories; refreshEol uses an injected fetch, no network.
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { EOL_PRODUCTS, eolSourceUrl, refreshEol } from '../bin/fetch-eol.mjs';
import type { EolFetchFn, EolFetchResponseLike } from '../bin/fetch-eol.mjs';
import { assertEolProjectionMatches, verifyEol } from '../bin/verify-release-feeds.mjs';
import { projectKevCatalog } from '../src/web-advisories.mjs';
import { prepareLifecycle, projectLifecycle } from '../src/web-eol.mjs';
import type { LifecycleProduct, LifecycleSnapshot } from '../src/web-eol.mjs';
import { isRecord } from '../src/web-types.mjs';

type FetchedEntry = LifecycleSnapshot & { readonly publishedAt: string; readonly sourceUrl: string };

function required<T>(value: T | undefined, message: string): T {
  if (value === undefined) throw new Error(message);
  return value;
}

function isUnknownArray(value: unknown): value is readonly unknown[] {
  return Array.isArray(value);
}

const NOW = new Date('2026-12-13T00:00:00.000Z');
const PUBLISHED_AT = '2026-12-13T00:00:00.000Z';
const VERIFY_SCRIPT = fileURLToPath(new URL('../bin/verify-release-feeds.mjs', import.meta.url));
const sha256 = (bytes: string | Uint8Array): string => createHash('sha256').update(bytes).digest('hex');

function rawFor(product: LifecycleProduct, generatedAt: string | undefined = '2026-12-12T11:55:18.000Z') {
  return {
    generated_at: generatedAt,
    result: {
      name: product,
      releases: [
        { name: '3', isEol: false, isEoas: true, links: ['discard-this'] },
        { name: '2', isEol: true, isEoas: true, eolFrom: '2023-12-31' },
      ],
    },
  };
}

const rawTextFor = (product: LifecycleProduct, generatedAt?: string): string => JSON.stringify(rawFor(product, generatedAt));

function expectedEntries(generatedAt?: string): readonly LifecycleSnapshot[] {
  return prepareLifecycle(EOL_PRODUCTS.map((product) => projectLifecycle(
    rawFor(product, generatedAt),
    sha256(rawTextFor(product, generatedAt)),
  )));
}

function fetchedEntries(generatedAt?: string): FetchedEntry[] {
  return expectedEntries(generatedAt).map((entry): FetchedEntry => ({
    ...entry,
    publishedAt: PUBLISHED_AT,
    sourceUrl: eolSourceUrl(entry.product),
  }));
}

async function withTempDir<T>(run: (dir: string) => Promise<T>): Promise<T> {
  const dir = await mkdtemp(join(tmpdir(), 'verify-release-feeds-'));
  try {
    return await run(dir);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
}

async function writeRawFiles(dir: string, generatedAt?: string): Promise<void> {
  for (const product of EOL_PRODUCTS) {
    await writeFile(join(dir, `eol-${product}.raw.json`), rawTextFor(product, generatedAt));
  }
}

async function writeEolProjection(dir: string, entries: unknown): Promise<void> {
  await writeFile(join(dir, 'eol-projection.json'), JSON.stringify(entries));
}

test('verifier accepts the raw lifecycle shape without fetch metadata', async () => {
  assert.doesNotThrow(() => {
    assertEolProjectionMatches(fetchedEntries().map(({ publishedAt: _publishedAt, sourceUrl: _sourceUrl, ...rest }) => rest), expectedEntries());
  });
  await withTempDir(async (dir) => {
    await writeRawFiles(dir);
    await writeEolProjection(dir, expectedEntries());
    const result = await verifyEol(dir, NOW);
    assert.equal(result.products.length, EOL_PRODUCTS.length);
    assert.ok(result.products.every((entry) => entry.series === 2));
  });
});

test('verifier accepts the fetched shape written by refreshEol', async () => {
  assert.doesNotThrow(() => {
    assertEolProjectionMatches(fetchedEntries(), expectedEntries());
  });
  await withTempDir(async (dir) => {
    await writeRawFiles(dir);
    const fetchImpl: EolFetchFn = async (url: string): Promise<EolFetchResponseLike> => {
      await Promise.resolve();
      const product = EOL_PRODUCTS.find((name) => url === eolSourceUrl(name));
      assert.ok(product, `unexpected fetch URL: ${url}`);
      return {
        ok: true,
        status: 200,
        text: async (): Promise<string> => {
          await Promise.resolve();
          return rawTextFor(product);
        },
      };
    };
    await refreshEol({ fetchImpl, path: join(dir, 'eol-projection.json'), now: () => NOW });
    const writtenUnknown: unknown = JSON.parse(await readFile(join(dir, 'eol-projection.json'), 'utf8'));
    if (!isUnknownArray(writtenUnknown)) assert.fail('written EOL projection must be an array');
    for (const entry of writtenUnknown) {
      if (!isRecord(entry)) assert.fail('written EOL entry must be an object');
      assert.equal(entry['publishedAt'], PUBLISHED_AT);
      assert.equal(entry['sourceUrl'], eolSourceUrl(entry['product']));
    }
    const result = await verifyEol(dir, NOW);
    assert.deepEqual(
      result.products.map((entry) => entry.product),
      expectedEntries().map((entry) => entry.product),
    );
  });
});

test('verifier rejects a tampered lifecycle field even with fetch metadata', async () => {
  const expected = expectedEntries();
  const tamperedDigest = fetchedEntries();
  tamperedDigest[0] = { ...required(tamperedDigest[0], 'tampered entry must exist'), digest: '0'.repeat(64) };
  assert.throws(() => {
    assertEolProjectionMatches(tamperedDigest, expected);
  }, /EOL projection differs from the archived originals/);

  const tamperedRelease = fetchedEntries();
  const releaseEntry = required(tamperedRelease[1], 'tampered entry must exist');
  tamperedRelease[1] = {
    ...releaseEntry,
    releases: releaseEntry.releases.map((release, index) => (
      index === 0 ? { ...release, securityEnded: !release.securityEnded } : release
    )),
  };
  assert.throws(() => {
    assertEolProjectionMatches(tamperedRelease, expected);
  }, /EOL projection differs from the archived originals/);

  await withTempDir(async (dir) => {
    await writeRawFiles(dir);
    await writeEolProjection(dir, tamperedDigest);
    await assert.rejects(verifyEol(dir, NOW), /EOL projection differs from the archived originals/);
  });
});

test('verifier rejects unexpected, partial, missing, or invalid entry fields', () => {
  const expected = expectedEntries();
  const base = fetchedEntries();
  const firstEntry = required(base[0], 'base entry must exist');
  const withEntry = (index: number, entry: unknown): unknown[] => base.map((current, position) => (position === index ? entry : current));
  const { digest: _droppedDigest, ...missingDigest } = firstEntry;
  const firstRelease = required(firstEntry.releases[0], 'base release must exist');
  const secondRelease: unknown = firstEntry.releases[1];
  const invalid: readonly unknown[] = [
    withEntry(0, { ...firstEntry, expiresAt: '2027-01-27T00:00:00.000Z' }),
    withEntry(0, { ...firstEntry, unexpected: true }),
    withEntry(0, { ...firstEntry, releases: [{ ...firstRelease, extra: 1 }, secondRelease] }),
    withEntry(0, missingDigest),
    withEntry(0, { ...firstEntry, publishedAt: 'not-a-date' }),
    withEntry(0, { ...firstEntry, publishedAt: '2026-02-31T00:00:00.000Z' }),
    withEntry(0, { ...firstEntry, publishedAt: 1765584000000 }),
    withEntry(0, { ...firstEntry, sourceUrl: 'http://endoflife.date/api/v1/products/jquery/' }),
    withEntry(0, { ...firstEntry, sourceUrl: 'https://evil.example/api/v1/products/jquery/' }),
    withEntry(0, { ...firstEntry, sourceUrl: 'https://endoflife.date.evil.example/jquery' }),
    withEntry(0, { ...firstEntry, sourceUrl: 'https://endoflife.date/' }),
  ];
  for (const staged of invalid) {
    assert.throws(() => {
      assertEolProjectionMatches(staged, expected);
    }, /EOL projection differs from the archived originals/);
  }
  const { sourceUrl: _droppedSourceUrl, ...onlyPublishedAt } = firstEntry;
  assert.throws(() => {
    assertEolProjectionMatches(withEntry(0, onlyPublishedAt), expected);
  }, /EOL projection differs/);
  const { publishedAt: _droppedPublishedAt, ...onlySourceUrl } = firstEntry;
  assert.throws(() => {
    assertEolProjectionMatches(withEntry(0, onlySourceUrl), expected);
  }, /EOL projection differs/);
  assert.throws(() => {
    assertEolProjectionMatches('not-an-array', expected);
  }, /EOL projection differs/);
  assert.throws(() => {
    assertEolProjectionMatches([null, ...base.slice(1)], expected);
  }, /EOL projection differs/);
});

async function writeCliStaging(
  dir: string,
  mutateProjection?: (projection: readonly FetchedEntry[]) => readonly unknown[],
): Promise<string> {
  const now = new Date();
  const catalogVersion = `${String(now.getUTCFullYear())}.${String(now.getUTCMonth() + 1).padStart(2, '0')}.${String(now.getUTCDate()).padStart(2, '0')}`;
  const kevBytes = Buffer.from(JSON.stringify({
    catalogVersion,
    count: 1,
    vulnerabilities: [{ cveID: 'CVE-2024-11111' }],
  }));
  const kevSha = sha256(kevBytes);
  await writeFile(join(dir, 'kev-upstream.raw.json'), kevBytes);
  await writeFile(join(dir, 'kev-projection.json'), JSON.stringify(projectKevCatalog(kevBytes, kevSha)));
  const generatedAt = new Date(now.getTime() - 86_400_000).toISOString();
  await writeRawFiles(dir, generatedAt);
  const fetched: FetchedEntry[] = expectedEntries(generatedAt).map((entry): FetchedEntry => ({
    ...entry,
    publishedAt: now.toISOString(),
    sourceUrl: eolSourceUrl(entry.product),
  }));
  const projection: readonly unknown[] = mutateProjection !== undefined ? mutateProjection(fetched) : fetched;
  await writeEolProjection(dir, projection);
  return kevSha;
}

test('CLI verifies fetched-shape EOL staging and rejects an unexpected extra field', async () => {
  await withTempDir(async (dir) => {
    const kevSha = await writeCliStaging(dir);
    const stdout = execFileSync(process.execPath, [VERIFY_SCRIPT, dir, kevSha], { encoding: 'utf8' });
    const reportUnknown: unknown = JSON.parse(stdout);
    if (!isRecord(reportUnknown)) assert.fail('CLI report must be an object');
    const eolUnknown: unknown = reportUnknown['eol'];
    const kevUnknown: unknown = reportUnknown['kev'];
    if (!isRecord(eolUnknown) || !isRecord(kevUnknown)) assert.fail('CLI report eol/kev must be objects');
    const productsUnknown: unknown = eolUnknown['products'];
    if (!isUnknownArray(productsUnknown)) assert.fail('CLI report eol.products must be an array');
    assert.equal(productsUnknown.length, EOL_PRODUCTS.length);
    assert.equal(kevUnknown['identifiers'], 1);
  });
  await withTempDir(async (dir) => {
    const kevSha = await writeCliStaging(dir, (projection) => projection.map((entry, index) => (
      index === 0 ? { ...entry, unexpected: true } : entry
    )));
    let failure: unknown;
    try {
      execFileSync(process.execPath, [VERIFY_SCRIPT, dir, kevSha], { encoding: 'utf8' });
    } catch (error: unknown) {
      failure = error;
    }
    assert.ok(failure !== undefined, 'CLI must fail on an unexpected extra field');
    if (!isRecord(failure)) assert.fail('CLI failure must be an object');
    assert.equal(failure['status'], 1);
    assert.match(String(failure['stderr']), /EOL projection differs from the archived originals/);
  });
});
