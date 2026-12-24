import { createHash } from 'node:crypto';
import { realpathSync } from 'node:fs';
import { lstat, mkdir, readFile, realpath, writeFile } from 'node:fs/promises';
import { dirname, isAbsolute, join, relative, resolve, sep } from 'node:path';
import { fileURLToPath } from 'node:url';
import { isKevCatalogFresh, MAX_DATA_AGE_DAYS, prepareKevCatalog, prepareRetireCatalog, RETIRE_FORMAT } from '../src/web-advisories.mjs';
import { isFreshSnapshot } from '../src/web-data-freshness.mjs';
import { prepareLifecycle } from '../src/web-eol.mjs';
const COMPONENTS = ['bin/portfolio.mjs', 'bin/diagnose-shared.mjs'];
const FEED_MAX_AGE_MS = MAX_DATA_AGE_DAYS * 86_400_000;
// product-advisories.json (AF8 stable curated data, poc/data/) is staged
// beside the retire/kev/eol projections so the bytes ship inside the image,
// but it stays opt-in at runtime: portfolio.mjs loads it only when
// PORTFOLIO_AUDIT_PRODUCT_ADVISORIES (+ _SHA256) is set, and no Dockerfile
// sets either. The 256KiB cap matches prepareProductAdvisories MAX_BYTES.
// Unlike the projections above it is not freshness-gated in
// validateReleaseFeeds (the drift gate is unchanged): a stale snapshot
// degrades to an unverified row at audit time, it never blocks staging.
const REQUIRED = [
    ['report.html', 'demo', 1 << 20], ['report.pdf', 'demo', 4 << 20],
    ['retire-projection.json', 'data', 512 << 10],
    ['LICENSE-Retire.md', 'data', 64 << 10], ['NOTICE-Retire.md', 'data', 64 << 10],
    ['kev-projection.json', 'data', 512 << 10], ['LICENSE-CISA-KEV.txt', 'data', 64 << 10],
    ['eol-projection.json', 'data', 64 << 10], ['LICENSE-endoflife.date.txt', 'data', 64 << 10],
    ['product-advisories.json', 'data', 256 << 10],
];
const MODULE_ROOTS = new Set(['bin', 'src']);
const OPTIONAL_DATA = [['carpathian-ipv4.json', 512 << 10], ['tls-reference.json', 8 << 10]];
const FORBIDDEN = new Set([
    'bin/diagnose.mjs', 'src/modes.mjs', 'src/exec.mjs', 'src/probe.mjs', 'src/target-lock.mjs',
    'node:child_process', 'child_process', 'playwright', 'playwright-core', 'puppeteer', 'puppeteer-core',
]);
const VALIBOT_PACKAGE = 'valibot';
const VALIBOT_FILES = ['package.json', 'LICENSE.md', 'dist/index.mjs', 'dist/index.cjs'];
// Valibot 1.6.0 (exact-pinned runtime dependency, zero transitive deps)
// is the single permitted bare package: bin/portfolio.mjs imports it for
// startup env validation. Only its runtime files stage (the package
// exports resolve dist/index.mjs for ESM and dist/index.cjs for CJS;
// type declarations never ship), under the same 256KiB per-file cap.
// T-051: staging must not ship an unverified host node_modules copy.
// package-lock.json pins the valibot *tarball* by VALIBOT_TARBALL_INTEGRITY
// (sha512); individual files cannot be hashed against a tarball digest, so
// VALIBOT_FILE_SHA256 pins each staged file with the sha256 taken from that
// exact tarball (its sha512 equals the lock integrity). Staging fails unless
// package.json + package-lock.json still carry this version/integrity/
// resolved triple AND every staged valibot file hashes to its pin, so a
// polluted host node_modules fails closed. Upgrading valibot must update
// all of these pins together from the new lock-verified tarball.
const VALIBOT_VERSION = '1.6.0';
const VALIBOT_RESOLVED = 'https://registry.npmjs.org/valibot/-/valibot-1.6.0.tgz';
const VALIBOT_TARBALL_INTEGRITY = 'sha512-r8Cpu38zehdfONp8KbtWDDAFR3S3sklmSm0hAn61yC5WUKJvMr4LTds+c3kQqkjw4bKliHlo29doqZk0mbiTXQ==';
const VALIBOT_FILE_SHA256 = new Map([
    ['package.json', '83c802c0dd47d792b97433efdf5d95dca75b6f8f9be22fc1716b6092c148e727'],
    ['LICENSE.md', '1ca6c9ca372cffe26c313464b9d9f0aef2417b27b2bad20396f4769005122d4d'],
    ['dist/index.mjs', 'abe3a741baaf7761d4dff6c842fc233c88dce30aa4649c2d6181de947517f537'],
    ['dist/index.cjs', 'ce6795204e0378d52369f7daff6ee3755f5e216b1a429c8374292700e589a0f0'],
]);
// Parse the literal module specifiers used in this engine.
const IMPORT = /(?:(?<!['"])\bfrom\s*|\bimport\s*\(\s*|^\s*import\s*)['"]([^'"]+)['"]/gm;
function isRecord(value) {
    return typeof value === 'object' && value !== null && !Array.isArray(value);
}
function errorCode(error) {
    return typeof error === 'object' && error !== null && 'code' in error ? error.code : undefined;
}
function inside(root, path) {
    const name = relative(root, path);
    return name !== '' && !name.startsWith('..' + sep) && name !== '..' && !isAbsolute(name) ? name : null;
}
function escapeRegExp(text) {
    return text.replace(/[.*+?^${}()|[\]\\$]/g, '\\$&');
}
// The .mts sources bind node:* specifiers with a const string literal and
// import the identifier (no @types/node for a literal specifier; see
// TYPESCRIPT.md). Resolve the nearest preceding such binding, rejecting
// redeclaration, reassignment, or a scope boundary in between.
function literalBindingBefore(source, name, before) {
    const escaped = escapeRegExp(name);
    let binding = null;
    let bindingIndex = 0;
    for (const match of source.matchAll(new RegExp(`\\bconst\\s+${escaped}\\s*=\\s*(['"])([^'"]+)\\1;`, 'g'))) {
        if (match.index >= before)
            break;
        binding = match;
        bindingIndex = match.index;
    }
    if (binding === null)
        return null;
    const between = source.slice(bindingIndex + binding[0].length, before);
    if (between.includes('{') || between.includes('}') || between.includes('`'))
        return null;
    if (new RegExp(`\\b(?:const|let|var)\\s+${escaped}\\b`).test(between))
        return null;
    if (new RegExp(`\\b${escaped}\\s*=(?![=>])`).test(between))
        return null;
    const captured = binding[2];
    return captured ?? null;
}
async function verifiedFile(root, file, maxBytes) {
    if (inside(root, file) === null || await realpath(file) !== file)
        throw new Error('Unexpected staging path or link.');
    const stat = await lstat(file);
    if (!stat.isFile() || stat.size === 0 || stat.size > maxBytes)
        throw new Error('Unexpected staging file type or size.');
    return readFile(file);
}
function validateValibotLockfile(pkg, lock) {
    const deps = isRecord(pkg) ? pkg['dependencies'] : undefined;
    if (!isRecord(deps) || Object.keys(deps).length !== 1 || deps['valibot'] !== VALIBOT_VERSION) {
        throw new Error(`Valibot lockfile pin mismatch: package.json runtime dependencies must be exactly valibot ${VALIBOT_VERSION}.`);
    }
    const packages = isRecord(lock) ? lock['packages'] : undefined;
    if (!isRecord(packages))
        throw new Error('Valibot lockfile pin mismatch: package-lock.json has no packages table.');
    const rootEntry = packages[''];
    const rootDeps = isRecord(rootEntry) ? rootEntry['dependencies'] : undefined;
    if (!isRecord(rootDeps) || Object.keys(rootDeps).length !== 1 || rootDeps['valibot'] !== VALIBOT_VERSION) {
        throw new Error(`Valibot lockfile pin mismatch: package-lock root dependencies must be exactly valibot ${VALIBOT_VERSION}.`);
    }
    const entry = packages['node_modules/valibot'];
    if (!isRecord(entry) || entry['version'] !== VALIBOT_VERSION
        || entry['integrity'] !== VALIBOT_TARBALL_INTEGRITY
        || entry['resolved'] !== VALIBOT_RESOLVED) {
        throw new Error('Valibot lockfile pin mismatch: package-lock valibot version/integrity/resolved differs from the pinned tarball.');
    }
    return { version: VALIBOT_VERSION, integrity: VALIBOT_TARBALL_INTEGRITY };
}
async function verifyValibotLockfile(root) {
    const pkgBytes = await verifiedFile(root, join(root, 'package.json'), 64 << 10);
    const lockBytes = await verifiedFile(root, join(root, 'package-lock.json'), 2 << 20);
    let pkg;
    let lock;
    try {
        pkg = JSON.parse(pkgBytes.toString('utf8'));
        lock = JSON.parse(lockBytes.toString('utf8'));
    }
    catch {
        throw new Error('Valibot lockfile pin mismatch: package.json/package-lock.json is not valid JSON.');
    }
    validateValibotLockfile(pkg, lock);
}
function assertValibotFilePinned(file, bytes) {
    const expected = VALIBOT_FILE_SHA256.get(file);
    const actual = createHash('sha256').update(bytes).digest('hex');
    if (expected === undefined || actual !== expected) {
        throw new Error(`Staged valibot file does not match the package-lock integrity pin: ${file}.`);
    }
}
async function collectModules(root) {
    await verifyValibotLockfile(root);
    const pending = [...COMPONENTS];
    const modules = new Map();
    while (pending.length > 0) {
        const name = pending.shift();
        if (name === undefined)
            continue;
        if (modules.has(name))
            continue;
        const segment = name.split(sep)[0];
        if (FORBIDDEN.has(name) || segment === undefined || !MODULE_ROOTS.has(segment) || !name.endsWith('.mjs')) {
            throw new Error('Unexpected executable in the shared Web and CLI closure.');
        }
        const bytes = await verifiedFile(root, join(root, name), 256 << 10);
        modules.set(name, bytes);
        const source = bytes.toString('utf8');
        const specifiers = [...source.matchAll(IMPORT)]
            .map((match) => match[1])
            .filter((specifier) => specifier !== undefined);
        for (const match of source.matchAll(/\bawait\s+import\s*\(\s*([^\s])/g)) {
            const opener = match[1];
            if (opener === '"' || opener === "'")
                continue;
            const identifier = /^[A-Za-z_$][\w$]*/.exec(source.slice(match.index + match[0].length - 1))?.[0];
            const value = identifier === undefined ? null : literalBindingBefore(source, identifier, match.index);
            if (value === null)
                throw new Error('Module paths in the shared engine must be literal.');
            specifiers.push(value);
        }
        for (const specifier of specifiers) {
            if (FORBIDDEN.has(specifier))
                throw new Error('Unexpected runtime executable dependency.');
            if (specifier.startsWith('node:'))
                continue;
            if (!specifier.startsWith('.')) {
                if (specifier !== VALIBOT_PACKAGE)
                    throw new Error('Unexpected package in the dependency-free runtime.');
                for (const file of VALIBOT_FILES) {
                    const staged = join('node_modules', VALIBOT_PACKAGE, file);
                    if (!modules.has(staged)) {
                        const bytes = await verifiedFile(root, join(root, staged), 256 << 10);
                        assertValibotFilePinned(file, bytes);
                        modules.set(staged, bytes);
                    }
                }
                continue;
            }
            const dependency = inside(root, resolve(root, dirname(name), specifier));
            if (dependency === null)
                throw new Error('A module resolves outside the engine.');
            pending.push(dependency);
        }
    }
    return modules;
}
export function validateReleaseFeeds(files, now) {
    function readProjection(name, prepare) {
        try {
            const content = files.get(join('data', name));
            const text = typeof content === 'string' ? content : content?.toString('utf8');
            if (text === undefined)
                throw new Error(`Invalid release projection: ${name}.`);
            const parsed = JSON.parse(text);
            return prepare(parsed);
        }
        catch {
            throw new Error(`Invalid release projection: ${name}.`);
        }
    }
    function isFresh(date) {
        // Shipping keeps the stricter canonical-ISO requirement; the window itself comes from web-data-freshness (R14-04).
        if (typeof date !== 'string')
            return false;
        const timestamp = Date.parse(date);
        if (!Number.isFinite(timestamp) || new Date(timestamp).toISOString() !== date)
            return false;
        return isFreshSnapshot('stage-engine-feed', date, date, now, FEED_MAX_AGE_MS);
    }
    const retire = readProjection('retire-projection.json', (projection) => {
        const record = isRecord(projection) ? projection : null;
        const identifiers = record?.['identifiers'];
        if (record === null || record['format'] !== RETIRE_FORMAT || !Array.isArray(identifiers)
            || identifiers.length !== 2 || identifiers[0] !== 'CVE' || identifiers[1] !== 'GHSA') {
            // R14-01: 配布データは CVE+GHSA を含む。CVE のみへの退行はここで止める。
            throw new Error('Expected a CVE+GHSA Retire v2 projection.');
        }
        const validated = prepareRetireCatalog(projection);
        const validatedRecord = isRecord(validated) ? validated : null;
        const components = validatedRecord?.['components'];
        if (record['publishedAt'] !== validatedRecord?.['publishedAt'] || !Array.isArray(components)
            || !components.some((component) => {
                const rules = isRecord(component) ? component['rules'] : undefined;
                return Array.isArray(rules) && rules.length > 0;
            })) {
            throw new Error('Expected a dated Retire v2 projection with advisory rules.');
        }
        return validated;
    });
    const retireRecord = isRecord(retire) ? retire : null;
    if (!isFresh(retireRecord?.['publishedAt']))
        throw new Error('Retire release projection publication date is outside the freshness window.');
    const kev = readProjection('kev-projection.json', prepareKevCatalog);
    if (!isKevCatalogFresh(kev.catalogVersion, now))
        throw new Error('CISA KEV release catalog date is outside the freshness window.');
    const lifecycle = readProjection('eol-projection.json', prepareLifecycle);
    if (lifecycle.length === 0 || lifecycle.some(({ releases }) => releases.length === 0)) {
        throw new Error('EOL release projection is missing lifecycle release data.');
    }
    if (lifecycle.some(({ generatedAt }) => !isFresh(generatedAt))) {
        throw new Error('EOL release projection generation date is outside the freshness window.');
    }
    // Surface projection coverage loss instead of dropping it silently: the
    // projection excludes unidentified rules (GHSA-only rules are included, R14-01). A count is
    // null when the projection did not record it (unknown, not zero).
    const droppedCount = (value) => typeof value === 'number' && Number.isSafeInteger(value) && value >= 0 ? value : null;
    const droppedValue = retireRecord?.['dropped'];
    const dropped = isRecord(droppedValue) ? droppedValue : {};
    return {
        retireDropped: {
            ghsaOnly: droppedCount(dropped['ghsaOnly']),
            unidentified: droppedCount(dropped['unidentified']),
            invalidRange: droppedCount(dropped['invalidRange']),
        },
    };
}
async function main() {
    const [destination, assets, ...extra] = process.argv.slice(2);
    if (destination === undefined || destination === '' || assets === undefined || assets === '' || extra.length > 0)
        throw new Error('Usage: node bin/stage-engine.mjs <new-directory> <verified-data-and-demo-directory>');
    const root = await realpath(fileURLToPath(new URL('../', import.meta.url)));
    const source = await realpath(assets);
    const files = await collectModules(root);
    for (const [name, group, limit] of REQUIRED) {
        files.set(join(group, name), await verifiedFile(source, join(source, name), limit));
    }
    const { retireDropped } = validateReleaseFeeds(files, new Date());
    for (const [name, limit] of OPTIONAL_DATA) {
        const path = join(source, name);
        const exists = await lstat(path).catch((error) => {
            if (errorCode(error) !== 'ENOENT')
                throw error;
            return null;
        });
        if (exists !== null)
            files.set(join('data', name), await verifiedFile(source, path, limit));
    }
    const target = resolve(destination);
    await mkdir(target, { mode: 0o700 });
    const entries = [];
    for (const [name, bytes] of files) {
        const path = join(target, name);
        await mkdir(dirname(path), { recursive: true, mode: 0o755 });
        await writeFile(path, bytes, { flag: 'wx', mode: 0o444 });
        entries.push({ name, size: bytes.length, sha256: createHash('sha256').update(bytes).digest('hex') });
    }
    entries.sort((a, b) => a.name.localeCompare(b.name));
    await writeFile(join(target, 'engine-manifest.json'), JSON.stringify(entries, null, 2), { flag: 'wx', mode: 0o444 });
    console.log(JSON.stringify({
        directory: target, files: entries.length,
        modules: entries.filter(entry => entry.name.endsWith('.mjs')).length,
        retireDropped,
    }));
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
    main().then(undefined, (error) => {
        console.error(error instanceof Error ? error.message : String(error));
        process.exitCode = 1;
    });
}
