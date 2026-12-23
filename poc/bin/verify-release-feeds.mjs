import { createHash } from 'node:crypto';
import { realpathSync } from 'node:fs';
import { open } from 'node:fs/promises';
import { join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { isDeepStrictEqual } from 'node:util';
import { isKevCatalogFresh, MAX_DATA_AGE_DAYS, projectKevCatalog } from '../src/web-advisories.mjs';
import { isRecord } from '../src/web-types.mjs';
import { prepareLifecycle, projectLifecycle } from '../src/web-eol.mjs';
const PRODUCTS = ['jquery', 'vue', 'bootstrap'];
const KEV_PROJECTION_LIMIT = 512 * 1024;
const EOL_PROJECTION_LIMIT = 64 * 1024;
const EOL_MAX_AGE = MAX_DATA_AGE_DAYS * 86_400_000;
const sha256 = (bytes) => createHash('sha256').update(bytes).digest('hex');
// fetch-eol.mjs writes each entry with publishedAt/sourceUrl metadata on top of
// the projectLifecycle shape. The verifier accepts exactly those two extra
// fields (both present, with validated values) or none, and nothing else.
const EOL_LIFECYCLE_KEYS = Object.freeze(['product', 'generatedAt', 'digest', 'releases'].sort());
const EOL_FETCHED_KEYS = Object.freeze([...EOL_LIFECYCLE_KEYS, 'publishedAt', 'sourceUrl'].sort());
const ISO_TIMESTAMP = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2})(?::(\d{2})(?:\.(\d+))?)?(Z|[+-]\d{2}:\d{2}|[+-]\d{4}|[+-]\d{2})$/;
function isIsoTimestamp(value) {
    if (typeof value !== 'string')
        return false;
    const match = ISO_TIMESTAMP.exec(value);
    if (!match || !Number.isFinite(Date.parse(value)))
        return false;
    const [, yearText, monthText, dayText, hourText, minuteText, secondText, , zone] = match;
    if (yearText === undefined || monthText === undefined || dayText === undefined || hourText === undefined
        || minuteText === undefined || zone === undefined)
        return false;
    const year = Number(yearText);
    const month = Number(monthText);
    const day = Number(dayText);
    const hour = Number(hourText);
    const minute = Number(minuteText);
    const second = secondText === undefined ? 0 : Number(secondText);
    if (month < 1 || month > 12 || hour > 23 || minute > 59 || second > 59)
        return false;
    const leap = year % 4 === 0 && (year % 100 !== 0 || year % 400 === 0);
    const daysInMonth = [31, leap ? 29 : 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31][month - 1];
    if (daysInMonth === undefined || day < 1 || day > daysInMonth)
        return false;
    if (zone !== 'Z') {
        const digits = zone.slice(1).replace(':', '');
        if (Number(digits.slice(0, 2)) > 23 || (digits.length > 2 && Number(digits.slice(2)) > 59))
            return false;
    }
    return true;
}
function isEolSourceUrl(value) {
    if (typeof value !== 'string' || !/^https:\/\/endoflife\.date\/.+/.test(value) || /[\s\\]/.test(value)) {
        return false;
    }
    try {
        const url = new URL(value);
        return url.protocol === 'https:' && url.hostname === 'endoflife.date' && url.username === '' && url.password === '';
    }
    catch {
        return false;
    }
}
export function assertEolProjectionMatches(staged, expected) {
    function fail() {
        throw new Error('EOL projection differs from the archived originals.');
    }
    if (!Array.isArray(staged) || !Array.isArray(expected) || staged.length !== expected.length)
        fail();
    const stripped = staged.map((entry) => {
        if (!isRecord(entry))
            fail();
        const keys = Object.keys(entry).sort();
        const isRawShape = isDeepStrictEqual(keys, EOL_LIFECYCLE_KEYS);
        const isFetchedShape = isDeepStrictEqual(keys, EOL_FETCHED_KEYS);
        if (!isRawShape && !isFetchedShape)
            fail();
        if (isFetchedShape && (!isIsoTimestamp(entry['publishedAt']) || !isEolSourceUrl(entry['sourceUrl'])))
            fail();
        return Object.fromEntries(Object.entries(entry).filter(([name]) => name !== 'publishedAt' && name !== 'sourceUrl'));
    });
    const byProduct = (left, right) => {
        const leftProduct = isRecord(left) ? left['product'] : undefined;
        const rightProduct = isRecord(right) ? right['product'] : undefined;
        return String(leftProduct).localeCompare(String(rightProduct));
    };
    const expectedEntries = expected;
    if (!isDeepStrictEqual([...stripped].sort(byProduct), [...expectedEntries].sort(byProduct)))
        fail();
}
async function readInput(directory, name, maxBytes) {
    const file = await open(join(directory, name), 'r');
    try {
        const info = await file.stat();
        if (!info.isFile() || info.size === 0 || info.size > maxBytes) {
            throw new Error(`${name}: expected a nonempty file of at most ${String(maxBytes)} bytes.`);
        }
        const contents = await file.readFile();
        if (contents.length !== info.size)
            throw new Error(`${name}: size changed while reading.`);
        return contents;
    }
    finally {
        await file.close();
    }
}
async function verifyKev(directory, expectedSha256, now) {
    const raw = await readInput(directory, 'kev-upstream.raw.json', 16 * 1024 * 1024);
    const expected = projectKevCatalog(raw, expectedSha256);
    if (!isKevCatalogFresh(expected.catalogVersion, now))
        throw new Error('CISA KEV catalog is outside the freshness window.');
    const projection = await readInput(directory, 'kev-projection.json', KEV_PROJECTION_LIMIT);
    if (!isDeepStrictEqual(JSON.parse(projection.toString('utf8')), expected)) {
        throw new Error('CISA KEV projection differs from the validated original.');
    }
    return {
        version: expected.catalogVersion, identifiers: expected.ids.length,
        originSha256: expected.sha256, sha256: sha256(projection),
    };
}
export async function verifyEol(directory, now) {
    const expected = prepareLifecycle(await Promise.all(PRODUCTS.map(async (product) => {
        const raw = await readInput(directory, `eol-${product}.raw.json`, 512 * 1024);
        const snapshot = projectLifecycle(JSON.parse(raw.toString('utf8')), sha256(raw));
        if (snapshot.product !== product || snapshot.releases.length === 0) {
            throw new Error(`EOL ${product}: the original must contain release data for this product.`);
        }
        const age = now.getTime() - Date.parse(snapshot.generatedAt);
        if (age < 0 || age > EOL_MAX_AGE)
            throw new Error(`EOL ${product}: generation time is outside the freshness window.`);
        return snapshot;
    })));
    const projection = await readInput(directory, 'eol-projection.json', EOL_PROJECTION_LIMIT);
    assertEolProjectionMatches(JSON.parse(projection.toString('utf8')), expected);
    return {
        products: expected.map(({ product, generatedAt, releases, digest }) => ({
            product, generatedAt, series: releases.length, originSha256: digest,
        })),
        sha256: sha256(projection),
    };
}
async function main() {
    try {
        const [directory, recordedSha256, ...extra] = process.argv.slice(2);
        if (directory === undefined || directory === '' || recordedSha256 === undefined || !/^[a-f0-9]{64}$/.test(recordedSha256)
            || extra.length > 0) {
            throw new Error('Usage: node bin/verify-release-feeds.mjs <staging-directory> <recorded-KEV-origin-SHA256>');
        }
        const now = new Date();
        const [kev, eol] = await Promise.all([verifyKev(directory, recordedSha256, now), verifyEol(directory, now)]);
        console.log(JSON.stringify({ verifiedAt: now.toISOString(), kev, eol }, null, 2));
    }
    catch (error) {
        console.error(error instanceof Error ? error.message : String(error));
        process.exitCode = 1;
    }
}
function isMainModule() {
    const entry = process.argv[1];
    if (entry === undefined || entry === '')
        return false;
    let entryPath;
    try {
        entryPath = realpathSync(entry);
    }
    catch {
        entryPath = resolve(entry);
    }
    const modulePath = fileURLToPath(import.meta.url);
    let realModulePath = modulePath;
    try {
        realModulePath = realpathSync(modulePath);
    }
    catch {
        // Fall back to the unresolved module path when it cannot be read.
    }
    return entryPath === realModulePath;
}
if (isMainModule()) {
    await main();
}
