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
import { assertEolProjectionMatches, verifyEol } from '../bin/verify-release-feeds.mjs';
import { projectKevCatalog } from '../src/web-advisories.mjs';
import { prepareLifecycle, projectLifecycle } from '../src/web-eol.mjs';

const NOW = new Date('2026-12-13T00:00:00.000Z');
const PUBLISHED_AT = '2026-12-13T00:00:00.000Z';
const VERIFY_SCRIPT = fileURLToPath(new URL('../bin/verify-release-feeds.mjs', import.meta.url));
const sha256 = (bytes) => createHash('sha256').update(bytes).digest('hex');

function rawFor(product, generatedAt = '2026-12-12T11:55:18.000Z') {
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

const rawTextFor = (product, generatedAt) => JSON.stringify(rawFor(product, generatedAt));

function expectedEntries(generatedAt) {
  return prepareLifecycle(EOL_PRODUCTS.map((product) => projectLifecycle(
    rawFor(product, generatedAt),
    sha256(rawTextFor(product, generatedAt)),
  )));
}

function fetchedEntries(generatedAt) {
  return expectedEntries(generatedAt).map((entry) => ({
    ...entry,
    publishedAt: PUBLISHED_AT,
    sourceUrl: eolSourceUrl(entry.product),
  }));
}

async function withTempDir(run) {
  const dir = await mkdtemp(join(tmpdir(), 'verify-release-feeds-'));
  try {
    return await run(dir);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
}

async function writeRawFiles(dir, generatedAt) {
  for (const product of EOL_PRODUCTS) {
    await writeFile(join(dir, `eol-${product}.raw.json`), rawTextFor(product, generatedAt));
  }
}

async function writeEolProjection(dir, entries) {
  await writeFile(join(dir, 'eol-projection.json'), JSON.stringify(entries));
}

test('verifier accepts the raw lifecycle shape without fetch metadata', async () => {
  assert.doesNotThrow(() => assertEolProjectionMatches(fetchedEntries().map(({ publishedAt, sourceUrl, ...rest }) => rest), expectedEntries()));
  await withTempDir(async (dir) => {
    await writeRawFiles(dir);
    await writeEolProjection(dir, expectedEntries());
    const result = await verifyEol(dir, NOW);
    assert.equal(result.products.length, EOL_PRODUCTS.length);
    assert.ok(result.products.every((entry) => entry.series === 2));
  });
});

test('verifier accepts the fetched shape written by refreshEol', async () => {
  assert.doesNotThrow(() => assertEolProjectionMatches(fetchedEntries(), expectedEntries()));
  await withTempDir(async (dir) => {
    await writeRawFiles(dir);
    const fetchImpl = async (url) => {
      const product = EOL_PRODUCTS.find((name) => url === eolSourceUrl(name));
      assert.ok(product, `unexpected fetch URL: ${url}`);
      return { ok: true, status: 200, text: async () => rawTextFor(product) };
    };
    await refreshEol({ fetchImpl, path: join(dir, 'eol-projection.json'), now: () => NOW });
    const written = JSON.parse(await readFile(join(dir, 'eol-projection.json'), 'utf8'));
    for (const entry of written) {
      assert.equal(entry.publishedAt, PUBLISHED_AT);
      assert.equal(entry.sourceUrl, eolSourceUrl(entry.product));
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
  tamperedDigest[0] = { ...tamperedDigest[0], digest: '0'.repeat(64) };
  assert.throws(() => assertEolProjectionMatches(tamperedDigest, expected), /EOL projection differs from the archived originals/);

  const tamperedRelease = fetchedEntries();
  tamperedRelease[1] = {
    ...tamperedRelease[1],
    releases: tamperedRelease[1].releases.map((release, index) => (
      index === 0 ? { ...release, securityEnded: !release.securityEnded } : release
    )),
  };
  assert.throws(() => assertEolProjectionMatches(tamperedRelease, expected), /EOL projection differs from the archived originals/);

  await withTempDir(async (dir) => {
    await writeRawFiles(dir);
    await writeEolProjection(dir, tamperedDigest);
    await assert.rejects(verifyEol(dir, NOW), /EOL projection differs from the archived originals/);
  });
});

test('verifier rejects unexpected, partial, missing, or invalid entry fields', () => {
  const expected = expectedEntries();
  const base = fetchedEntries();
  const withEntry = (index, entry) => base.map((current, position) => (position === index ? entry : current));
  const missingDigest = { ...base[0] };
  delete missingDigest.digest;
  const invalid = [
    withEntry(0, { ...base[0], expiresAt: '2027-01-27T00:00:00.000Z' }),
    withEntry(0, { ...base[0], unexpected: true }),
    withEntry(0, { ...base[0], releases: [{ ...base[0].releases[0], extra: 1 }, base[0].releases[1]] }),
    withEntry(0, missingDigest),
    withEntry(0, { ...base[0], publishedAt: 'not-a-date' }),
    withEntry(0, { ...base[0], publishedAt: '2026-02-31T00:00:00.000Z' }),
    withEntry(0, { ...base[0], publishedAt: 1765584000000 }),
    withEntry(0, { ...base[0], sourceUrl: 'http://endoflife.date/api/v1/products/jquery/' }),
    withEntry(0, { ...base[0], sourceUrl: 'https://evil.example/api/v1/products/jquery/' }),
    withEntry(0, { ...base[0], sourceUrl: 'https://endoflife.date.evil.example/jquery' }),
    withEntry(0, { ...base[0], sourceUrl: 'https://endoflife.date/' }),
  ];
  for (const staged of invalid) {
    assert.throws(() => assertEolProjectionMatches(staged, expected), /EOL projection differs from the archived originals/);
  }
  const { sourceUrl: droppedSourceUrl, ...onlyPublishedAt } = base[0];
  assert.throws(() => assertEolProjectionMatches(withEntry(0, onlyPublishedAt), expected), /EOL projection differs/);
  const { publishedAt: droppedPublishedAt, ...onlySourceUrl } = base[0];
  assert.throws(() => assertEolProjectionMatches(withEntry(0, onlySourceUrl), expected), /EOL projection differs/);
  assert.throws(() => assertEolProjectionMatches('not-an-array', expected), /EOL projection differs/);
  assert.throws(() => assertEolProjectionMatches([null, ...base.slice(1)], expected), /EOL projection differs/);
});

async function writeCliStaging(dir, mutateProjection) {
  const now = new Date();
  const catalogVersion = `${now.getUTCFullYear()}.${String(now.getUTCMonth() + 1).padStart(2, '0')}.${String(now.getUTCDate()).padStart(2, '0')}`;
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
  let projection = expectedEntries(generatedAt).map((entry) => ({
    ...entry,
    publishedAt: now.toISOString(),
    sourceUrl: eolSourceUrl(entry.product),
  }));
  if (mutateProjection) projection = mutateProjection(projection);
  await writeEolProjection(dir, projection);
  return kevSha;
}

test('CLI verifies fetched-shape EOL staging and rejects an unexpected extra field', async () => {
  await withTempDir(async (dir) => {
    const kevSha = await writeCliStaging(dir);
    const stdout = execFileSync(process.execPath, [VERIFY_SCRIPT, dir, kevSha], { encoding: 'utf8' });
    const report = JSON.parse(stdout);
    assert.equal(report.eol.products.length, EOL_PRODUCTS.length);
    assert.equal(report.kev.identifiers, 1);
  });
  await withTempDir(async (dir) => {
    const kevSha = await writeCliStaging(dir, (projection) => projection.map((entry, index) => (
      index === 0 ? { ...entry, unexpected: true } : entry
    )));
    let failure;
    try {
      execFileSync(process.execPath, [VERIFY_SCRIPT, dir, kevSha], { encoding: 'utf8' });
    } catch (error) {
      failure = error;
    }
    assert.ok(failure, 'CLI must fail on an unexpected extra field');
    assert.equal(failure.status, 1);
    assert.match(String(failure.stderr), /EOL projection differs from the archived originals/);
  });
});
