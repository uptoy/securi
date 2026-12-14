#!/usr/bin/env node
// Fetch endoflife.date API v1 products already projected in data/eol-projection.json
// and rewrite that projection. Operator-run maintenance script only: it is not imported
// by the diagnosis path and registers no scheduler. Mirrors refreshKev (src/kev.mjs):
// fetchImpl must be supplied explicitly, only official allowlisted URLs are fetched, and
// the output file is replaced atomically only after every response validates, so a
// failure leaves the existing projection untouched (fail closed).
import { createHash, randomUUID } from 'node:crypto';
import { mkdir, rename, rm, writeFile } from 'node:fs/promises';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { MAX_DATA_AGE_DAYS } from '../src/web-advisories.mjs';
import { prepareLifecycle, projectLifecycle } from '../src/web-eol.mjs';

export const EOL_PRODUCTS = Object.freeze(['jquery', 'vue', 'bootstrap']);
export const EOL_API_BASE_URL = 'https://endoflife.date/api/v1/products/';
export const EOL_MAX_AGE_DAYS = MAX_DATA_AGE_DAYS;
const MAX_RESPONSE_BYTES = 512 * 1024; // Same per-product bound as bin/verify-release-feeds.mjs.
const DAY_MS = 86_400_000;

export function eolSourceUrl(product) {
  if (!EOL_PRODUCTS.includes(product)) {
    throw new Error(`EOL product is not allowlisted: ${String(product)}`);
  }
  return `${EOL_API_BASE_URL}${product}/`;
}

function validateProducts(products) {
  if (!Array.isArray(products) || products.length === 0) {
    throw new Error('EOL products must be a non-empty allowlisted array.');
  }
  const seen = new Set();
  for (const product of products) {
    eolSourceUrl(product); // Throws for anything outside the allowlist.
    if (seen.has(product)) throw new Error(`Duplicate EOL product: ${product}`);
    seen.add(product);
  }
  return Object.freeze([...products]);
}

// FetchImpl is required (no default fetch is used here, like refreshKev); the CLI
// entry point below passes the global fetch explicitly. Every allowlisted product is
// fetched and validated with projectLifecycle/prepareLifecycle before anything is
// written. Each written entry keeps the array shape consumed by prepareLifecycle and
// adds publishedAt (this fetch time) and sourceUrl metadata.
export async function refreshEol({
  fetchImpl, path, products = EOL_PRODUCTS, timeoutMs = 30_000, now = () => new Date(),
} = {}) {
  if (typeof fetchImpl !== 'function') {
    throw new Error('fetchImpl is required (the default fetch is not used)');
  }
  if (typeof path !== 'string' || !path) {
    throw new Error('Output path is required.');
  }
  if (!Number.isSafeInteger(timeoutMs) || timeoutMs < 1) {
    throw new Error('Timeout must be a positive integer.');
  }
  const allowlisted = validateProducts(products);
  const fetchedAt = now();
  if (!(fetchedAt instanceof Date) || !Number.isFinite(fetchedAt.getTime())) {
    throw new Error('Fetch time (now) must be a valid Date.');
  }
  const publishedAt = fetchedAt.toISOString();
  const expiresAt = new Date(Date.parse(publishedAt) + EOL_MAX_AGE_DAYS * DAY_MS).toISOString();

  const entries = [];
  for (const product of allowlisted) {
    const url = eolSourceUrl(product);
    const res = await fetchImpl(url, {
      redirect: 'error',
      signal: AbortSignal.timeout(timeoutMs),
      headers: { accept: 'application/json' },
    });
    if (!res || !res.ok) {
      throw new Error(`EOL ${product} fetch failed (HTTP ${res?.status ?? 'unknown'}): ${url}`);
    }
    const text = await res.text();
    if (typeof text !== 'string' || Buffer.byteLength(text) > MAX_RESPONSE_BYTES) {
      throw new Error(`EOL ${product} response is empty or too large: ${url}`);
    }
    let raw;
    try {
      raw = JSON.parse(text);
    } catch {
      throw new Error(`EOL ${product} response is not valid JSON: ${url}`);
    }
    const digest = createHash('sha256').update(text).digest('hex');
    const snapshot = projectLifecycle(raw, digest);
    if (snapshot.product !== product) {
      throw new Error(`EOL ${product} response is for a different product (${snapshot.product}): ${url}`);
    }
    if (!snapshot.releases.length) {
      throw new Error(`EOL ${product} response contains no releases: ${url}`);
    }
    entries.push(Object.freeze({ ...snapshot, publishedAt, sourceUrl: url }));
  }
  prepareLifecycle(entries); // Validate the whole projection before writing anything.

  const tmp = `${path}.${randomUUID()}.tmp`;
  await mkdir(dirname(path), { recursive: true });
  try {
    await writeFile(tmp, JSON.stringify(entries), { flag: 'wx', mode: 0o600 });
    await rename(tmp, path);
  } catch (error) {
    await rm(tmp, { force: true });
    throw error;
  }
  return Object.freeze({
    path,
    publishedAt,
    expiresAt,
    maxAgeDays: EOL_MAX_AGE_DAYS,
    sourceUrls: Object.freeze(entries.map((entry) => entry.sourceUrl)),
    products: Object.freeze(entries.map((entry) => Object.freeze({
      product: entry.product,
      sourceUrl: entry.sourceUrl,
      generatedAt: entry.generatedAt,
      digest: entry.digest,
      releaseCount: entry.releases.length,
    }))),
  });
}

async function main(argv = process.argv.slice(2)) {
  try {
    if (argv.length > 1) throw new Error('Usage: node bin/fetch-eol.mjs [output-path]');
    const path = argv[0]
      ? resolve(argv[0])
      : resolve(dirname(fileURLToPath(import.meta.url)), '../data/eol-projection.json');
    const result = await refreshEol({ fetchImpl: fetch, path });
    console.log(`Fetched EOL projection for ${result.products.map((entry) => entry.product).join(', ')}.`);
    console.log(`Published: ${result.publishedAt}`);
    console.log(`Expires: ${result.expiresAt} (${result.maxAgeDays} days after publishedAt)`);
    for (const entry of result.products) {
      console.log(`  ${entry.product}: ${entry.sourceUrl} generatedAt ${entry.generatedAt} ${entry.releaseCount} releases`);
    }
    console.log(`Wrote: ${result.path}`);
  } catch (error) {
    console.error(error?.message ?? String(error));
    process.exitCode = 1;
  }
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  await main();
}
