#!/usr/bin/env node
// Fetch the CISA KEV catalog through refreshKev (src/kev.mjs) and store it at
// data/kev/known_exploited_vulnerabilities.json. Operator-run maintenance
// script only: it is not imported by the diagnosis path and registers no
// scheduler (data updates stay manual). Mirrors bin/fetch-eol.mjs: the
// fetch implementation is passed explicitly (the library default fetch is
// never used), only the pinned official KEV URL is fetched, and the output
// file is replaced atomically only after the response validates, so a
// failure leaves the existing catalog untouched (fail closed). With the
// default output path, data/kev/SOURCE.json is updated in the same run;
// with an explicit output path no other file is touched.
import { randomUUID } from 'node:crypto';
import { readFile, rename, rm, writeFile } from 'node:fs/promises';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { refreshKev } from '../src/kev.mjs';

async function writeFileAtomic(path, data) {
  const tmp = `${path}.${randomUUID()}.tmp`;
  try {
    await writeFile(tmp, data, { flag: 'wx', mode: 0o600 });
    await rename(tmp, path);
  } catch (error) {
    await rm(tmp, { force: true });
    throw error;
  }
}

// After a default-path refresh, record the fetched catalog in
// data/kev/SOURCE.json (retrieval date, digest, size, and catalog version
// fields). Fields owned by human verification (verified, license, mirror
// checks) are left untouched. The update is validated before anything is
// written; a malformed SOURCE.json fails the run instead of silently
// desynchronising the two files.
export async function syncKevSource({ result, sourcePath }) {
  const source = JSON.parse(await readFile(sourcePath, 'utf8'));
  if (!source || typeof source !== 'object' || Array.isArray(source)) {
    throw new Error(`KEV SOURCE.json is not an object: ${sourcePath}`);
  }
  const catalogText = await readFile(result.path, 'utf8');
  const day = result.fetchedAt.slice(0, 10);
  source.retrievedOn = day;
  source.retrievedOnBasis = `bin/fetch-kev.mjs refresh ${result.fetchedAt}: fetched the pinned official CISA KEV URL via refreshKev; catalogVersion ${result.catalogVersion ?? 'unknown'} / sha256 ${result.sha256}, count ${result.count}.`;
  source.sha256 = result.sha256;
  source.bytes = Buffer.byteLength(catalogText);
  source.catalogVersion = result.catalogVersion;
  source.dateReleased = result.dateReleased;
  source.count = result.count;
  await writeFileAtomic(sourcePath, `${JSON.stringify(source, null, 2)}\n`);
  return Object.freeze({ sourcePath, retrievedOn: day });
}

export async function main(argv = process.argv.slice(2), { fetchImpl = fetch, now } = {}) {
  try {
    if (argv.length > 1) throw new Error('Usage: node bin/fetch-kev.mjs [output-path]');
    const path = argv[0]
      ? resolve(argv[0])
      : resolve(dirname(fileURLToPath(import.meta.url)), '../data/kev/known_exploited_vulnerabilities.json');
    const result = await refreshKev({ fetchImpl, path, ...(now ? { now } : {}) });
    if (!argv[0]) {
      const sourcePath = resolve(dirname(fileURLToPath(import.meta.url)), '../data/kev/SOURCE.json');
      const synced = await syncKevSource({ result, sourcePath });
      console.log(`Synced: ${synced.sourcePath} (retrievedOn ${synced.retrievedOn})`);
    }
    console.log(`Fetched CISA KEV catalog: ${result.count} vulnerabilities.`);
    console.log(`Catalog version: ${result.catalogVersion ?? 'unknown'}`);
    console.log(`Date released: ${result.dateReleased ?? 'unknown'}`);
    console.log(`Fetched: ${result.fetchedAt}`);
    console.log(`SHA-256: ${result.sha256}`);
    console.log(`Wrote: ${result.path}`);
    return result;
  } catch (error) {
    console.error(error?.message ?? String(error));
    process.exitCode = 1;
    return null;
  }
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  await main();
}
