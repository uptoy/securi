import { createHash } from 'node:crypto';
import { open } from 'node:fs/promises';
import { join } from 'node:path';
import { isDeepStrictEqual } from 'node:util';
import { isKevCatalogFresh, MAX_DATA_AGE_DAYS, projectKevCatalog } from '../src/web-advisories.mjs';
import { prepareLifecycle, projectLifecycle } from '../src/web-eol.mjs';

const PRODUCTS = ['jquery', 'vue', 'bootstrap'];
const KEV_PROJECTION_LIMIT = 512 * 1024;
const EOL_PROJECTION_LIMIT = 64 * 1024;
const EOL_MAX_AGE = MAX_DATA_AGE_DAYS * 86_400_000;
const sha256 = (bytes) => createHash('sha256').update(bytes).digest('hex');

async function readInput(directory, name, maxBytes) {
  const file = await open(join(directory, name), 'r');
  try {
    const info = await file.stat();
    if (!info.isFile() || info.size === 0 || info.size > maxBytes) {
      throw new Error(`${name}: expected a nonempty file of at most ${maxBytes} bytes.`);
    }
    const contents = await file.readFile();
    if (contents.length !== info.size) throw new Error(`${name}: size changed while reading.`);
    return contents;
  } finally {
    await file.close();
  }
}

async function verifyKev(directory, expectedSha256, now) {
  const raw = await readInput(directory, 'kev-upstream.raw.json', 16 * 1024 * 1024);
  const expected = projectKevCatalog(raw, expectedSha256);
  if (!isKevCatalogFresh(expected.catalogVersion, now)) throw new Error('CISA KEV catalog is outside the freshness window.');
  const projection = await readInput(directory, 'kev-projection.json', KEV_PROJECTION_LIMIT);
  if (!isDeepStrictEqual(JSON.parse(projection), expected)) {
    throw new Error('CISA KEV projection differs from the validated original.');
  }
  return {
    version: expected.catalogVersion, identifiers: expected.ids.length,
    originSha256: expected.sha256, sha256: sha256(projection),
  };
}

async function verifyEol(directory, now) {
  const expected = prepareLifecycle(await Promise.all(PRODUCTS.map(async (product) => {
    const raw = await readInput(directory, `eol-${product}.raw.json`, 512 * 1024);
    const snapshot = projectLifecycle(JSON.parse(raw), sha256(raw));
    if (snapshot.product !== product || !snapshot.releases.length) {
      throw new Error(`EOL ${product}: the original must contain release data for this product.`);
    }
    const age = now.getTime() - Date.parse(snapshot.generatedAt);
    if (age < 0 || age > EOL_MAX_AGE) throw new Error(`EOL ${product}: generation time is outside the freshness window.`);
    return snapshot;
  })));
  const projection = await readInput(directory, 'eol-projection.json', EOL_PROJECTION_LIMIT);
  const staged = JSON.parse(projection);
  if (!Array.isArray(staged) || !isDeepStrictEqual(
    [...staged].sort((left, right) => String(left?.product).localeCompare(String(right?.product))),
    [...expected].sort((left, right) => left.product.localeCompare(right.product)),
  )) {
    throw new Error('EOL projection differs from the archived originals.');
  }
  return {
    products: expected.map(({ product, generatedAt, releases, digest }) => ({
      product, generatedAt, series: releases.length, originSha256: digest,
    })),
    sha256: sha256(projection),
  };
}

try {
  const [directory, recordedSha256, ...extra] = process.argv.slice(2);
  if (!directory || !/^[a-f0-9]{64}$/.test(recordedSha256 ?? '') || extra.length) {
    throw new Error('Usage: node bin/verify-release-feeds.mjs <staging-directory> <recorded-KEV-origin-SHA256>');
  }
  const now = new Date();
  const [kev, eol] = await Promise.all([verifyKev(directory, recordedSha256, now), verifyEol(directory, now)]);
  console.log(JSON.stringify({ verifiedAt: now.toISOString(), kev, eol }, null, 2));
} catch (error) {
  console.error(error.message);
  process.exitCode = 1;
}
