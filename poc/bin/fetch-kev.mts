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
// 実行時動作は従来の fetch-kev.mjs と同一に保つ。
import { randomUUID } from 'node:crypto';
import { readFile, rename, rm, writeFile } from 'node:fs/promises';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { refreshKev } from '../src/kev.mjs';
import type { KevFetchFn, KevFetchInitLike, KevFetchReaderLike, KevFetchResponseLike, KevRefreshResult, RefreshKevOptions } from '../src/kev.mjs';
import { isRecord } from '../src/web-types.mjs';

function isRequestRedirect(value: string): value is RequestRedirect {
  return value === 'follow' || value === 'error' || value === 'manual';
}

/** 既定の fetch。呼び出し時に global fetch を解決し、テストの差し替えに追従する。 */
const defaultFetch: KevFetchFn = async (url: string, init: KevFetchInitLike): Promise<KevFetchResponseLike> => {
  if (!isRequestRedirect(init.redirect)) {
    throw new TypeError('KEV fetch redirect must be follow, error, or manual.');
  }
  const response: Response = await globalThis.fetch(url, { redirect: init.redirect, signal: init.signal, headers: init.headers });
  const body: ReadableStream<Uint8Array> | null = response.body;
  return {
    ok: response.ok,
    status: response.status,
    text: (): Promise<string> => response.text(),
    body: body === null ? null : {
      getReader: (): KevFetchReaderLike => {
        const reader: ReadableStreamDefaultReader<Uint8Array> = body.getReader();
        return {
          read: async () => {
            const result = await reader.read();
            return result.done ? { done: true } : { done: false, value: result.value };
          },
          cancel: (): Promise<unknown> => reader.cancel(),
          releaseLock: (): void => { reader.releaseLock(); },
        };
      },
    },
  };
};

async function writeFileAtomic(path: string, data: string): Promise<void> {
  const tmp = `${path}.${randomUUID()}.tmp`;
  try {
    await writeFile(tmp, data, { flag: 'wx', mode: 0o600 });
    await rename(tmp, path);
  } catch (error) {
    await rm(tmp, { force: true });
    throw error;
  }
}

export interface SyncKevSourceInput {
  readonly result: KevRefreshResult;
  readonly sourcePath: string;
}

export interface SyncKevSourceResult {
  readonly sourcePath: string;
  readonly retrievedOn: string;
}

// After a default-path refresh, record the fetched catalog in
// data/kev/SOURCE.json (retrieval date, digest, size, and catalog version
// fields). Fields owned by human verification (verified, license, mirror
// checks) are left untouched. The update is validated before anything is
// written; a malformed SOURCE.json fails the run instead of silently
// desynchronising the two files.
export async function syncKevSource({ result, sourcePath }: SyncKevSourceInput): Promise<SyncKevSourceResult> {
  const parsed: unknown = JSON.parse(await readFile(sourcePath, 'utf8'));
  if (!isRecord(parsed)) {
    throw new Error(`KEV SOURCE.json is not an object: ${sourcePath}`);
  }
  const source: Record<string, unknown> = parsed;
  const catalogText = await readFile(result.path, 'utf8');
  const day = result.fetchedAt.slice(0, 10);
  source['retrievedOn'] = day;
  source['retrievedOnBasis'] = `bin/fetch-kev.mjs refresh ${result.fetchedAt}: fetched the pinned official CISA KEV URL via refreshKev; catalogVersion ${result.catalogVersion ?? 'unknown'} / sha256 ${result.sha256}, count ${String(result.count)}.`;
  source['sha256'] = result.sha256;
  source['bytes'] = Buffer.byteLength(catalogText);
  source['catalogVersion'] = result.catalogVersion;
  source['dateReleased'] = result.dateReleased;
  source['count'] = result.count;
  await writeFileAtomic(sourcePath, `${JSON.stringify(source, null, 2)}\n`);
  return Object.freeze({ sourcePath, retrievedOn: day });
}

export interface MainOptions {
  readonly fetchImpl?: KevFetchFn;
  readonly now?: () => Date;
}

export async function main(argv: readonly string[] = process.argv.slice(2), { fetchImpl = defaultFetch, now }: MainOptions = {}): Promise<KevRefreshResult | null> {
  try {
    if (argv.length > 1) throw new Error('Usage: node bin/fetch-kev.mjs [output-path]');
    const pathArg: string | undefined = argv[0];
    const path: string = pathArg !== undefined && pathArg !== ''
      ? resolve(pathArg)
      : resolve(dirname(fileURLToPath(import.meta.url)), '../data/kev/known_exploited_vulnerabilities.json');
    const refreshOptions: RefreshKevOptions = now !== undefined ? { fetchImpl, path, now } : { fetchImpl, path };
    const result = await refreshKev(refreshOptions);
    if (pathArg === undefined || pathArg === '') {
      const sourcePath = resolve(dirname(fileURLToPath(import.meta.url)), '../data/kev/SOURCE.json');
      const synced = await syncKevSource({ result, sourcePath });
      console.log(`Synced: ${synced.sourcePath} (retrievedOn ${synced.retrievedOn})`);
    }
    console.log(`Fetched CISA KEV catalog: ${String(result.count)} vulnerabilities.`);
    console.log(`Catalog version: ${result.catalogVersion ?? 'unknown'}`);
    console.log(`Date released: ${result.dateReleased ?? 'unknown'}`);
    console.log(`Fetched: ${result.fetchedAt}`);
    console.log(`SHA-256: ${result.sha256}`);
    console.log(`Wrote: ${result.path}`);
    return result;
  } catch (error) {
    const messageValue: unknown = isRecord(error) ? error['message'] : undefined;
    console.error(messageValue ?? String(error));
    process.exitCode = 1;
    return null;
  }
}

const entryPath: string | undefined = process.argv[1];
if (entryPath !== undefined && resolve(entryPath) === fileURLToPath(import.meta.url)) {
  await main();
}
