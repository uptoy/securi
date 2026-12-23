#!/usr/bin/env node
// Fetch endoflife.date API v1 products already projected in data/eol-projection.json
// and rewrite that projection. Operator-run maintenance script only: it is not imported
// by the diagnosis path and registers no scheduler. Mirrors refreshKev (src/kev.mjs):
// fetchImpl must be supplied explicitly, only official allowlisted URLs are fetched, and
// the output file is replaced atomically only after every response validates, so a
// failure leaves the existing projection untouched (fail closed).
// 実行時動作は従来の fetch-eol.mjs と同一に保つ。
import { createHash, randomUUID } from 'node:crypto';
import { mkdir, readFile, rename, rm, writeFile } from 'node:fs/promises';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { MAX_DATA_AGE_DAYS } from '../src/web-advisories.mjs';
import { prepareLifecycle, projectLifecycle } from '../src/web-eol.mjs';
import { isRecord } from '../src/web-types.mjs';
export const EOL_PRODUCTS = Object.freeze(['jquery', 'vue', 'bootstrap']);
export const EOL_API_BASE_URL = 'https://endoflife.date/api/v1/products/';
const EOL_MAX_AGE_DAYS = MAX_DATA_AGE_DAYS;
const MAX_RESPONSE_BYTES = 512 * 1024; // Same per-product bound as bin/verify-release-feeds.mjs.
const DAY_MS = 86_400_000;
const EOL_PRODUCT_SET = new Set(EOL_PRODUCTS);
function isEolProduct(value) {
    return typeof value === 'string' && EOL_PRODUCT_SET.has(value);
}
function isUnknownArray(value) {
    return Array.isArray(value);
}
function isRequestRedirect(value) {
    return value === 'follow' || value === 'error' || value === 'manual';
}
/** 既定の fetch。呼び出し時に global fetch を解決し、テストの差し替えに追従する。 */
const defaultFetch = async (url, init) => {
    if (!isRequestRedirect(init.redirect)) {
        throw new TypeError('EOL fetch redirect must be follow, error, or manual.');
    }
    return globalThis.fetch(url, { redirect: init.redirect, signal: init.signal, headers: init.headers });
};
export function eolSourceUrl(product) {
    if (!isEolProduct(product)) {
        throw new Error(`EOL product is not allowlisted: ${String(product)}`);
    }
    return `${EOL_API_BASE_URL}${product}/`;
}
function validateProducts(products) {
    const list = isUnknownArray(products) ? products : [];
    if (list.length === 0) {
        throw new Error('EOL products must be a non-empty allowlisted array.');
    }
    const seen = new Set();
    const out = [];
    for (const product of list) {
        if (!isEolProduct(product)) {
            throw new Error(`EOL product is not allowlisted: ${String(product)}`);
        }
        if (seen.has(product))
            throw new Error(`Duplicate EOL product: ${product}`);
        seen.add(product);
        out.push(product);
    }
    return Object.freeze(out);
}
async function writeFileAtomic(path, data) {
    const tmp = `${path}.${randomUUID()}.tmp`;
    await mkdir(dirname(path), { recursive: true });
    try {
        await writeFile(tmp, data, { flag: 'wx', mode: 0o600 });
        await rename(tmp, path);
    }
    catch (error) {
        await rm(tmp, { force: true });
        throw error;
    }
}
// After a default-path refresh, keep the two remaining EOL copies in step with the
// projection just written (R14-08/D13-03): data/eol/projection.json must hold the
// same bytes, and data/eol/SOURCE.json must record the fetched products. SOURCE
// coverage is validated before anything is written; a failure is thrown to the
// operator instead of leaving a silently stale copy (re-running is idempotent).
export async function syncEolDataCopies({ result, mirrorPath, sourcePath }) {
    const parsed = JSON.parse(await readFile(sourcePath, 'utf8'));
    const source = isRecord(parsed) ? parsed : null;
    const productsValue = source !== null ? source['products'] : undefined;
    const recorded = isUnknownArray(productsValue) ? productsValue : null;
    if (source === null || recorded === null)
        throw new Error(`EOL SOURCE.json has no products array: ${sourcePath}`);
    for (const entry of result.products) {
        const found = recorded.some((item) => isRecord(item) && item['product'] === entry.product);
        if (!found) {
            throw new Error(`EOL SOURCE.json has no record for product: ${entry.product}`);
        }
    }
    const projectionBytes = await readFile(result.path);
    await writeFileAtomic(mirrorPath, projectionBytes);
    const day = result.publishedAt.slice(0, 10);
    for (const item of recorded) {
        if (!isRecord(item))
            continue;
        const entry = result.products.find((candidate) => candidate.product === item['product']);
        if (entry === undefined)
            continue;
        item['generatedAt'] = entry.generatedAt;
        item['sha256'] = entry.digest;
        item['sourceUrl'] = entry.sourceUrl;
    }
    source['retrievedOn'] = day;
    source['retrievedOnBasis'] = `bin/fetch-eol.mjs refresh ${result.publishedAt}: fetched the allowlisted endoflife.date API v1 product URLs; publishedAt ${result.publishedAt}.`;
    await writeFileAtomic(sourcePath, `${JSON.stringify(source, null, 2)}\n`);
    return Object.freeze({ mirrorPath, sourcePath, retrievedOn: day });
}
// FetchImpl is required (no default fetch is used here, like refreshKev); the CLI
// entry point below passes the global fetch explicitly. Every allowlisted product is
// fetched and validated with projectLifecycle/prepareLifecycle before anything is
// written. Each written entry keeps the array shape consumed by prepareLifecycle and
// adds publishedAt (this fetch time) and sourceUrl metadata.
export async function refreshEol({ fetchImpl, path, products = EOL_PRODUCTS, timeoutMs = 30_000, now = () => new Date(), } = {}) {
    if (typeof fetchImpl !== 'function') {
        throw new Error('fetchImpl is required (the default fetch is not used)');
    }
    if (typeof path !== 'string' || path === '') {
        throw new Error('Output path is required.');
    }
    if (!Number.isSafeInteger(timeoutMs) || timeoutMs < 1) {
        throw new Error('Timeout must be a positive integer.');
    }
    const allowlisted = validateProducts(products);
    const fetchedAtValue = now();
    if (!(fetchedAtValue instanceof Date) || !Number.isFinite(fetchedAtValue.getTime())) {
        throw new Error('Fetch time (now) must be a valid Date.');
    }
    const fetchedAt = fetchedAtValue;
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
        if (res === null || res === undefined || !res.ok) {
            const statusText = res === null || res === undefined ? 'unknown' : String(res.status);
            throw new Error(`EOL ${product} fetch failed (HTTP ${statusText}): ${url}`);
        }
        const textValue = await res.text();
        if (typeof textValue !== 'string' || Buffer.byteLength(textValue) > MAX_RESPONSE_BYTES) {
            throw new Error(`EOL ${product} response is empty or too large: ${url}`);
        }
        const text = textValue;
        let raw;
        try {
            raw = JSON.parse(text);
        }
        catch {
            throw new Error(`EOL ${product} response is not valid JSON: ${url}`);
        }
        const digest = createHash('sha256').update(text).digest('hex');
        const snapshot = projectLifecycle(raw, digest);
        if (snapshot.product !== product) {
            throw new Error(`EOL ${product} response is for a different product (${snapshot.product}): ${url}`);
        }
        if (snapshot.releases.length === 0) {
            throw new Error(`EOL ${product} response contains no releases: ${url}`);
        }
        entries.push(Object.freeze({ ...snapshot, publishedAt, sourceUrl: url }));
    }
    prepareLifecycle(entries); // Validate the whole projection before writing anything.
    await writeFileAtomic(path, JSON.stringify(entries));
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
        if (argv.length > 1)
            throw new Error('Usage: node bin/fetch-eol.mjs [output-path]');
        const pathArg = argv[0];
        const path = pathArg !== undefined && pathArg !== ''
            ? resolve(pathArg)
            : resolve(dirname(fileURLToPath(import.meta.url)), '../data/eol-projection.json');
        const result = await refreshEol({ fetchImpl: defaultFetch, path });
        if (pathArg === undefined || pathArg === '') {
            const dataDir = resolve(dirname(fileURLToPath(import.meta.url)), '../data/eol');
            const synced = await syncEolDataCopies({
                result,
                mirrorPath: resolve(dataDir, 'projection.json'),
                sourcePath: resolve(dataDir, 'SOURCE.json'),
            });
            console.log(`Synced: ${synced.mirrorPath} (retrievedOn ${synced.retrievedOn})`);
            console.log(`Synced: ${synced.sourcePath}`);
        }
        console.log(`Fetched EOL projection for ${result.products.map((entry) => entry.product).join(', ')}.`);
        console.log(`Published: ${result.publishedAt}`);
        console.log(`Expires: ${result.expiresAt} (${String(result.maxAgeDays)} days after publishedAt)`);
        for (const entry of result.products) {
            console.log(`  ${entry.product}: ${entry.sourceUrl} generatedAt ${entry.generatedAt} ${String(entry.releaseCount)} releases`);
        }
        console.log(`Wrote: ${result.path}`);
    }
    catch (error) {
        const messageValue = isRecord(error) ? error['message'] : undefined;
        console.error(messageValue ?? String(error));
        process.exitCode = 1;
    }
}
const entryPath = process.argv[1];
if (entryPath !== undefined && resolve(entryPath) === fileURLToPath(import.meta.url)) {
    await main();
}
