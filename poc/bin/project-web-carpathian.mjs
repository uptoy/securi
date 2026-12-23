import { createHash } from 'node:crypto';
import { realpathSync } from 'node:fs';
import { readFile, stat, writeFile } from 'node:fs/promises';
import { resolve } from 'node:path';
import { isDeepStrictEqual } from 'node:util';
import { fileURLToPath } from 'node:url';
import { MAX_LIST_BYTES, MAX_MANIFEST_BYTES, projectCarpathian } from '../src/carpathian-projection.mjs';
export { projectCarpathian } from '../src/carpathian-projection.mjs';
const sha256 = (bytes) => createHash('sha256').update(bytes).digest('hex');
async function readBounded(path, cap) {
    const info = await stat(path);
    if (!info.isFile() || info.size === 0 || info.size > cap)
        throw new Error('Feed input is empty, too large, or not a regular file.');
    const data = await readFile(path);
    if (data.length !== info.size)
        throw new Error('Feed input changed while reading.');
    return data;
}
async function main() {
    const [mode, manifest, feed, recordedHash, projectionPath, ...extra] = process.argv.slice(2);
    if ((mode !== 'project' && mode !== 'verify') || manifest === undefined || manifest === '' || feed === undefined || feed === '' || recordedHash === undefined || !/^[a-f0-9]{64}$/.test(recordedHash)
        || projectionPath === undefined || projectionPath === '' || extra.length > 0) {
        throw new Error('Usage: node bin/project-web-carpathian.mjs <project|verify> <local-manifest-json> <local-blocklist> <recorded-SHA256> <projection-json>');
    }
    const [manifestBytes, feedBytes] = await Promise.all([
        readBounded(manifest, MAX_MANIFEST_BYTES),
        readBounded(feed, MAX_LIST_BYTES),
    ]);
    const projection = projectCarpathian(manifestBytes, feedBytes, recordedHash);
    const expected = JSON.stringify(projection) + '\n';
    let written = Buffer.from(expected);
    if (mode === 'project') {
        await writeFile(projectionPath, written, { flag: 'wx', mode: 0o600 });
    }
    else {
        written = await readBounded(projectionPath, MAX_LIST_BYTES * 2);
        const parsedWritten = JSON.parse(written.toString('utf8'));
        if (!isDeepStrictEqual(parsedWritten, projection))
            throw new Error('Carpathian projection differs from its validated source.');
    }
    console.log(JSON.stringify({
        mode, source: projection.source, generatedAt: projection.generatedAt, expiresAt: projection.expiresAt,
        ipv4: projection.ipv4.length, excludedIpv6: projection.excludedIpv6, sha256: sha256(written),
    }));
}
function isMainModule() {
    const entryArg = process.argv[1];
    if (entryArg === undefined || entryArg === '')
        return false;
    let entryPath;
    try {
        entryPath = realpathSync(entryArg);
    }
    catch {
        entryPath = resolve(entryArg);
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
    try {
        await main();
    }
    catch (error) {
        console.error(error instanceof Error ? error.message : String(error));
        process.exitCode = 1;
    }
}
