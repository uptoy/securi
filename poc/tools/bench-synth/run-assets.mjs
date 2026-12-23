#!/usr/bin/env node
/**
 * run-assets.mjs — JS/CSS asset-body synthetic benchmark (companion to run.mjs).
 *
 * What this scores:
 *   Per-file asset findings over vuln-assets/ and healthy-assets/, checked
 *   against ground-truth-assets.json (site-relative path x label id x
 *   expect present/absent). Prints raw TP/FP/FN/TN and precision/recall/F1
 *   per site and overall. Exit 0 = every entry matched, 1 = mismatch, 2 = fatal.
 *
 * Diagnosis source (in order):
 *   1. poc/src/web-js-analysis.mjs, when it exists and exports analyzeJsBody /
 *      analyzeCssBody / identifyLibraries. JS-body and inline-HTML analysis
 *      use analyzeJsBody; CSS bodies use analyzeCssBody (plus identifyLibraries
 *      for CSS library banners/filenames); HTML library labels come from
 *      identifyLibraries applied to each script/stylesheet reference filename.
 *   2. Otherwise (or when BENCH_ASSETS_FORCE_FALLBACK=1), a built-in string
 *      fallback re-implements the same label semantics with regular
 *      expressions over the local file text. The fallback prints a notice.
 *   As an unscored extra, when poc/src/web-assets.mjs (fetchSameOriginAssets)
 *   and poc/src/web-asset-checks.mjs (buildWebAssetChecksFromFetch) exist, the
 *   walked JS/CSS files are also fed through that pipeline with a LOCAL reader
 *   that maps URLs onto files under the site directory. Its check ids/statuses
 *   are printed for information only and do not affect the score or exit code.
 *
 * Label semantics (see ground-truth-assets.json labelDefinitions):
 *   VULN_LIB_VERSION is a bench-defined version-range list (jquery <3.0.0,
 *   bootstrap <4.0.0, lodash <4.17.16, moment <2.25.0, angular <1.6.0). It is
 *   identification of an explicit version, not a CVE/advisory match.
 *   DANGEROUS_API_* are presence candidates from findSecurityCandidates
 *   semantics, not confirmed vulnerabilities. Secret values are never printed.
 *
 * No network access: only local files under this directory are read. URLs in
 * fixtures (cdn.example.com etc.) and in the informational fetch pipeline are
 * never fetched. Fixture JS/CSS files are read as text, never executed.
 *
 * Usage:
 *   node poc/tools/bench-synth/run-assets.mjs
 *   BENCH_ASSETS_FORCE_FALLBACK=1 node poc/tools/bench-synth/run-assets.mjs
 */
import { existsSync, readFileSync, readdirSync, statSync } from 'node:fs';
import { dirname, join, relative, sep } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
const HERE = dirname(fileURLToPath(import.meta.url)); // poc/tools/bench-synth
const SRC_DIR = join(HERE, '..', '..', 'src'); // poc/src
const FORCE_FALLBACK = process.env['BENCH_ASSETS_FORCE_FALLBACK'] === '1';
const SCANNED_EXTS = new Set(['.html', '.js', '.mjs', '.css']);
// Bench-defined vulnerable version ranges: version < bound (numeric compare).
const VULN_RANGES = new Map([
    ['jquery', [3, 0, 0]],
    ['bootstrap', [4, 0, 0]],
    ['lodash', [4, 17, 16]],
    ['moment', [2, 25, 0]],
    ['angular', [1, 6, 0]],
]);
const KIND_TO_ID = new Map([
    ['eval', 'DANGEROUS_API_EVAL'],
    ['document-write', 'DANGEROUS_API_DOCUMENT_WRITE'],
    ['new-function', 'DANGEROUS_API_NEW_FUNCTION'],
    ['string-timer', 'DANGEROUS_API_STRING_TIMER'],
    ['inner-html', 'DANGEROUS_API_INNER_HTML'],
    ['outer-html', 'DANGEROUS_API_OUTER_HTML'],
    ['javascript-url', 'DANGEROUS_API_JAVASCRIPT_URL'],
]);
function isRecord(value) {
    return typeof value === 'object' && value !== null && !Array.isArray(value);
}
function isWebJsAnalysisModule(value) {
    if (!isRecord(value))
        return false;
    return typeof value['analyzeJsBody'] === 'function'
        && typeof value['analyzeCssBody'] === 'function'
        && typeof value['identifyLibraries'] === 'function';
}
function isWebAssetsModule(value) {
    if (!isRecord(value))
        return false;
    return typeof value['fetchSameOriginAssets'] === 'function';
}
function isWebAssetChecksModule(value) {
    if (!isRecord(value))
        return false;
    return typeof value['buildWebAssetChecksFromFetch'] === 'function';
}
/**
 * 例外から欄を読む。従来の err.code / err.message と同じく、null／undefined への
 * アクセスは TypeError にし、記録でない値は undefined を返す。
 */
function thrownField(error, key) {
    if (error === null || error === undefined) {
        throw new TypeError(`Cannot read properties of ${error === null ? 'null' : 'undefined'} (reading '${key}')`);
    }
    if (!isRecord(error))
        return undefined;
    return error[key];
}
function parseVersion(version) {
    if (typeof version !== 'string')
        return null;
    const m = version.match(/^v?(\d+)\.(\d+)\.(\d+)/);
    if (m === null)
        return null;
    const major = m[1];
    const minor = m[2];
    const patch = m[3];
    if (major === undefined || minor === undefined || patch === undefined)
        return null;
    return [Number(major), Number(minor), Number(patch)];
}
function isBelow(parts, bound) {
    const [part0, part1, part2] = parts;
    const [bound0, bound1, bound2] = bound;
    if (part0 !== bound0)
        return part0 < bound0;
    if (part1 !== bound1)
        return part1 < bound1;
    if (part2 !== bound2)
        return part2 < bound2;
    return false;
}
function normalizeLibName(name) {
    const lowered = String(name).toLowerCase().trim();
    if (lowered === 'angularjs' || lowered === 'angular.js')
        return 'angular';
    return lowered.replace(/\.js$/, '');
}
function isVulnLibrary(lib) {
    const bound = VULN_RANGES.get(normalizeLibName(lib.name));
    const parts = parseVersion(lib.version);
    return bound !== undefined && parts !== null && isBelow(parts, bound);
}
function extOf(relPath) {
    const m = relPath.toLowerCase().match(/(\.[a-z0-9]+)$/);
    const ext = m?.[1];
    return ext ?? '';
}
function htmlRefs(html) {
    return [...html.matchAll(/\b(?:src|href)\s*=\s*["']([^"']+)["']/gi)].flatMap((m) => {
        const ref = m[1];
        return ref === undefined ? [] : [ref];
    });
}
function stripQueryHash(ref) {
    return ref.split(/[?#]/)[0] ?? ref;
}
// ---------------------------------------------------------------------------
// Fallback string analyzer (same label semantics, regex only).
// Used only when web-js-analysis.mjs is unavailable or forced. It covers the
// fixture patterns: filename/banner library versions, the security-candidate
// regexes (with the same // and * line skip), external references, CSS
// url/@import, sourceMappingURL, and secret-shaped assignments.
// ---------------------------------------------------------------------------
const FALLBACK_LIB_RE = /\b(jquery|lodash|underscore|moment|bootstrap|angularjs|angular|react-dom|react|vue|three|d3|gsap|backbone|handlebars|axios|chartjs|swiper|prototype|mootools|dojo)[^0-9A-Za-z]{0,4}v?(\d+\.\d+\.\d+)/gi;
const FALLBACK_CANDIDATES = [
    { kind: 'eval', regex: /\beval\s*\(/g },
    { kind: 'document-write', regex: /\bdocument\s*\.\s*write(?:ln)?\s*\(/g },
    { kind: 'new-function', regex: /\b(?:new\s+)?Function\s*\(/g },
    { kind: 'string-timer', regex: /\bset(?:Timeout|Interval)\s*\(\s*["'`]/g },
    { kind: 'inner-html', regex: /\.innerHTML\s*=(?!=)/g },
    { kind: 'outer-html', regex: /\.outerHTML\s*=(?!=)/g },
    { kind: 'javascript-url', regex: /["'][^"'\n]*javascript\s*:/gi },
];
const FALLBACK_SECRET_RE = /\b[A-Za-z0-9_$-]*(?:api[_-]?key|secret|token|password|passwd|credential|private[_-]?key|access[_-]?key)[A-Za-z0-9_$-]*\s*[:=]\s*["']([^"'\n]{8,})["']/i;
function fallbackLibraries(relPath, content) {
    const ext = extOf(relPath);
    const nameStrings = [];
    if (ext === '.html') {
        for (const ref of htmlRefs(content))
            nameStrings.push(stripQueryHash(ref));
    }
    else {
        nameStrings.push(relPath);
    }
    const banners = [...content.slice(0, 16384).matchAll(/\/\*[\s\S]*?\*\//g)].map((m) => m[0]);
    nameStrings.push(...banners);
    const byKey = new Map();
    for (const text of nameStrings) {
        FALLBACK_LIB_RE.lastIndex = 0;
        let m;
        while ((m = FALLBACK_LIB_RE.exec(text)) !== null) {
            const rawName = m[1];
            const rawVersion = m[2];
            if (rawName === undefined || rawVersion === undefined)
                continue;
            const name = normalizeLibName(rawName);
            byKey.set(`${name}@${rawVersion}`, { name, version: rawVersion });
        }
    }
    return [...byKey.values()];
}
function isExternalUrlText(raw) {
    return /^(?:[a-z][a-z0-9+.-]*:)?\/\//i.test(raw.trim());
}
function fallbackHasExternal(content) {
    if (/(?<![\w.-])(?:https?|wss?|ftp):\/\/[^\s"'`<>\\)\]}]+/i.test(content))
        return true;
    if (/["'(=]\s*\/\/[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9-]+)+/i.test(content))
        return true;
    // Bare host in a quoted string, e.g. "legacy.example.org/socket".
    const bare = /["']([a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9-]+)+\.[a-z]{2,}(?::\d{1,5})?(?:\/[^\s"'`]*)?)["']/i.exec(content);
    if (bare !== null) {
        const host = (bare[1] ?? '').split(/[:/]/)[0] ?? '';
        const tld = host.split('.').pop() ?? '';
        const nonHost = new Set(['js', 'css', 'json', 'map', 'png', 'jpg', 'svg', 'html', 'txt', 'xml']);
        if (/^[a-z]{2,}$/i.test(tld) && !nonHost.has(tld.toLowerCase()))
            return true;
    }
    return false;
}
function fallbackCssHasExternal(content) {
    const urlRe = /url\(\s*(?:"([^"]*)"|'([^']*)'|([^)"'\s;]+))\s*\)/gi;
    let m;
    while ((m = urlRe.exec(content)) !== null) {
        const raw = (m[1] ?? m[2] ?? m[3] ?? '').trim();
        if (raw.length > 0 && !raw.toLowerCase().startsWith('data:') && !raw.startsWith('#') && isExternalUrlText(raw))
            return true;
    }
    const importRe = /@import\s+(?:"([^"]*)"|'([^']*)')/gi;
    while ((m = importRe.exec(content)) !== null) {
        const raw = (m[1] ?? m[2] ?? '').trim();
        if (raw.length > 0 && isExternalUrlText(raw))
            return true;
    }
    return false;
}
function fallbackSecurityKinds(content) {
    const kinds = new Set();
    for (const line of content.split('\n')) {
        const trimmed = line.trimStart();
        if (trimmed.startsWith('//') || trimmed.startsWith('*'))
            continue;
        for (const pattern of FALLBACK_CANDIDATES) {
            pattern.regex.lastIndex = 0;
            if (pattern.regex.test(line))
                kinds.add(pattern.kind);
        }
    }
    return kinds;
}
async function tryImport(relName, requiredExports) {
    if (FORCE_FALLBACK)
        return { mod: null, note: `${relName}: skipped (BENCH_ASSETS_FORCE_FALLBACK=1)` };
    const candidate = join(SRC_DIR, relName);
    if (!existsSync(candidate))
        return { mod: null, note: `${relName}: not found` };
    try {
        const imported = await import(pathToFileURL(candidate).href);
        if (!isRecord(imported)) {
            return { mod: null, note: `${relName}: missing ${requiredExports.join(', ')}` };
        }
        const missing = requiredExports.filter((name) => typeof imported[name] !== 'function');
        if (missing.length > 0)
            return { mod: null, note: `${relName}: missing ${missing.join(', ')}` };
        return { mod: imported, note: `${relName}: loaded` };
    }
    catch (err) {
        return { mod: null, note: `${relName}: import failed (${String(thrownField(err, 'code') ?? thrownField(err, 'message'))})` };
    }
}
async function loadModules() {
    const js = await tryImport('web-js-analysis.mjs', ['analyzeJsBody', 'analyzeCssBody', 'identifyLibraries']);
    const assets = await tryImport('web-assets.mjs', ['fetchSameOriginAssets']);
    const checks = await tryImport('web-asset-checks.mjs', ['buildWebAssetChecksFromFetch']);
    for (const loaded of [js, assets, checks])
        console.log(`[bench-assets] ${loaded.note}`);
    const jsAnalysis = js.mod !== null && isWebJsAnalysisModule(js.mod) ? js.mod : null;
    const webAssets = assets.mod !== null && isWebAssetsModule(assets.mod) ? assets.mod : null;
    const webAssetChecks = checks.mod !== null && isWebAssetChecksModule(checks.mod) ? checks.mod : null;
    const mode = jsAnalysis !== null ? 'poc/src/web-js-analysis.mjs' : 'built-in string fallback (regex analyzer)';
    console.log(`[bench-assets] scoring analyzer: ${mode}`);
    return { jsAnalysis, webAssets, webAssetChecks };
}
// ---------------------------------------------------------------------------
// Per-file detection: returns the Set of label ids present in one file.
// ---------------------------------------------------------------------------
function detectWithModules(jsMod, relPath, content) {
    const ext = extOf(relPath);
    const found = new Set();
    let libraries = [];
    let securityKinds = new Set();
    let secretPresent = false;
    let externalPresent = false;
    let cssExternalPresent = false;
    if (ext === '.js' || ext === '.mjs') {
        const analysis = jsMod.analyzeJsBody({ content, filename: relPath });
        libraries = [...analysis.libraries];
        securityKinds = new Set(analysis.securityCandidates.map((c) => c.kind));
        secretPresent = analysis.secretCandidates.length > 0;
        externalPresent = analysis.externalReferences.some((r) => r.external);
    }
    else if (ext === '.html') {
        // Inline scripts are covered by running the JS-body analysis on the page
        // text; libraries come from the referenced script/stylesheet filenames.
        const analysis = jsMod.analyzeJsBody({ content, filename: relPath });
        securityKinds = new Set(analysis.securityCandidates.map((c) => c.kind));
        secretPresent = analysis.secretCandidates.length > 0;
        externalPresent = analysis.externalReferences.some((r) => r.external);
        for (const ref of htmlRefs(content)) {
            libraries.push(...jsMod.identifyLibraries({ content: '', filename: stripQueryHash(ref) }));
        }
    }
    else if (ext === '.css') {
        const analysis = jsMod.analyzeCssBody({ content, filename: relPath });
        cssExternalPresent = analysis.externalReferences.some((r) => r.external);
        externalPresent = cssExternalPresent;
        libraries = [...jsMod.identifyLibraries({ content, filename: relPath })];
    }
    if (libraries.some((lib) => lib.version !== null && lib.version.length > 0))
        found.add('LIBRARY_IDENTIFIED');
    if (libraries.some((lib) => isVulnLibrary(lib)))
        found.add('VULN_LIB_VERSION');
    for (const kind of securityKinds) {
        const id = KIND_TO_ID.get(kind);
        if (id !== undefined)
            found.add(id);
    }
    if (secretPresent)
        found.add('SECRET_CANDIDATE');
    if (externalPresent)
        found.add('EXTERNAL_REFERENCE');
    if (cssExternalPresent)
        found.add('CSS_EXTERNAL_REFERENCE');
    if (/sourceMappingURL\s*=/.test(content))
        found.add('SOURCEMAP_REFERENCE');
    return found;
}
function detectWithFallback(relPath, content) {
    const ext = extOf(relPath);
    const found = new Set();
    const libraries = fallbackLibraries(relPath, content);
    if (libraries.length > 0)
        found.add('LIBRARY_IDENTIFIED');
    if (libraries.some((lib) => isVulnLibrary(lib)))
        found.add('VULN_LIB_VERSION');
    if (ext === '.js' || ext === '.mjs' || ext === '.html') {
        for (const kind of fallbackSecurityKinds(content)) {
            const id = KIND_TO_ID.get(kind);
            if (id !== undefined)
                found.add(id);
        }
        const secret = FALLBACK_SECRET_RE.exec(content);
        if (secret !== null && !/^(your|example|placeholder|xxxx|\*+|redact|change|todo|dummy)/i.test(secret[1] ?? '')) {
            found.add('SECRET_CANDIDATE');
        }
        if (fallbackHasExternal(content))
            found.add('EXTERNAL_REFERENCE');
    }
    if (ext === '.css') {
        if (fallbackCssHasExternal(content)) {
            found.add('CSS_EXTERNAL_REFERENCE');
            found.add('EXTERNAL_REFERENCE');
        }
    }
    if (/sourceMappingURL\s*=/.test(content))
        found.add('SOURCEMAP_REFERENCE');
    return found;
}
function detectFile(jsMod, relPath, content) {
    return jsMod !== null ? detectWithModules(jsMod, relPath, content) : detectWithFallback(relPath, content);
}
// ---------------------------------------------------------------------------
// Site walking (deterministic, sorted; only scanned extensions).
// ---------------------------------------------------------------------------
function walkSite(siteDir) {
    const out = [];
    const visit = (dir) => {
        const entries = readdirSync(dir, { withFileTypes: true })
            .sort((a, b) => a.name.localeCompare(b.name));
        for (const entry of entries) {
            const full = join(dir, entry.name);
            if (entry.isDirectory())
                visit(full);
            else if (entry.isFile() && SCANNED_EXTS.has(extOf(entry.name))) {
                out.push(relative(siteDir, full).split(sep).join('/'));
            }
        }
    };
    visit(siteDir);
    return out.sort();
}
function readSiteFile(siteDir, relPath) {
    return readFileSync(join(siteDir, ...relPath.split('/')), 'utf8');
}
// ---------------------------------------------------------------------------
// Informational pipeline via web-assets + web-asset-checks (unscored).
// The reader is local-only: it maps the URL pathname onto the site dir and
// refuses anything outside it. Cross-origin references are never fetched.
// ---------------------------------------------------------------------------
async function runFetchPipeline(mods, siteName, siteDir, walked) {
    const webAssets = mods.webAssets;
    const webAssetChecks = mods.webAssetChecks;
    if (webAssets === null || webAssetChecks === null) {
        console.log(`  ${siteName.padEnd(16)} pipeline skipped (web-assets/web-asset-checks unavailable)`);
        return;
    }
    const pageUrl = 'https://bench.example.test/index.html';
    const assets = [];
    for (const relPath of walked) {
        const ext = extOf(relPath);
        if (ext === '.js' || ext === '.mjs')
            assets.push({ url: relPath, kind: 'script' });
        else if (ext === '.css')
            assets.push({ url: relPath, kind: 'stylesheet' });
    }
    const indexPath = join(siteDir, 'index.html');
    if (existsSync(indexPath)) {
        for (const ref of htmlRefs(readFileSync(indexPath, 'utf8'))) {
            const clean = stripQueryHash(ref);
            if (clean.endsWith('.js'))
                assets.push({ url: ref, kind: 'script' });
            else if (clean.endsWith('.css'))
                assets.push({ url: ref, kind: 'stylesheet' });
        }
    }
    const reader = ({ url }) => {
        let pathname;
        try {
            pathname = decodeURIComponent(new URL(url).pathname);
        }
        catch {
            return Promise.resolve({ status: 400, bodyText: '' });
        }
        const relPath = pathname.replace(/^\/+/, '');
        const target = join(siteDir, ...relPath.split('/'));
        if (target !== siteDir && !target.startsWith(siteDir + sep))
            return Promise.resolve({ status: 403, bodyText: '' });
        try {
            if (!statSync(target).isFile())
                return Promise.resolve({ status: 404, bodyText: '' });
            return Promise.resolve({ status: 200, bodyText: readFileSync(target, 'utf8') });
        }
        catch {
            return Promise.resolve({ status: 404, bodyText: '' });
        }
    };
    try {
        const fetchResult = await webAssets.fetchSameOriginAssets({ pageUrl, assets, reader });
        const checks = webAssetChecks.buildWebAssetChecksFromFetch(fetchResult);
        const okCount = fetchResult.fetched.filter((f) => f.ok).length;
        console.log(`  ${siteName.padEnd(16)} fetched=${String(okCount)}/${String(fetchResult.fetched.length)} ` +
            `external=${String(fetchResult.external.length)} masked=${String(fetchResult.totalMaskedCount)}`);
        for (const check of checks) {
            const detections = check['detections'];
            const detCount = Array.isArray(detections) ? detections.length : 0;
            console.log(`    ${check.id} status=${String(check.status)} detections=${String(detCount)}`);
        }
    }
    catch (err) {
        console.log(`  ${siteName.padEnd(16)} pipeline error (${String(thrownField(err, 'code') ?? thrownField(err, 'message'))}); scoring unaffected`);
    }
}
/** ground-truth-assets.json の形（このベンチが読む欄だけ）を判定する型述語。 */
function isGroundTruthEntry(value) {
    return isRecord(value) && typeof value['id'] === 'string' && typeof value['expect'] === 'string';
}
function isGroundTruth(value) {
    if (!isRecord(value))
        return false;
    const sites = value['sites'];
    if (!isRecord(sites))
        return false;
    return Object.values(sites).every((pages) => isRecord(pages)
        && Object.values(pages).every((entries) => Array.isArray(entries) && entries.every((entry) => isGroundTruthEntry(entry))));
}
function metrics({ tp, fp, fn }) {
    const precision = tp + fp === 0 ? 1 : tp / (tp + fp);
    const recall = tp + fn === 0 ? 1 : tp / (tp + fn);
    const f1 = precision + recall === 0 ? 0 : (2 * precision * recall) / (precision + recall);
    return { precision, recall, f1 };
}
async function main() {
    const mods = await loadModules();
    const gtParsed = JSON.parse(readFileSync(join(HERE, 'ground-truth-assets.json'), 'utf8'));
    if (!isGroundTruth(gtParsed)) {
        throw new TypeError('ground-truth-assets.json: invalid shape');
    }
    const gt = gtParsed;
    const cred = () => ({ tp: 0, fp: 0, fn: 0, tn: 0 });
    const walkedBySite = new Map();
    const detectedBySite = new Map();
    for (const site of Object.keys(gt.sites)) {
        const siteDir = join(HERE, site);
        const walked = walkSite(siteDir);
        walkedBySite.set(site, walked);
        const detected = new Map();
        for (const relPath of walked) {
            detected.set(relPath, detectFile(mods.jsAnalysis, relPath, readSiteFile(siteDir, relPath)));
        }
        detectedBySite.set(site, detected);
    }
    let tp = 0, fp = 0, fn = 0, tn = 0;
    const perSite = {};
    const rows = [];
    for (const [site, pages] of Object.entries(gt.sites)) {
        const siteCounts = cred();
        perSite[site] = siteCounts;
        const detected = detectedBySite.get(site);
        if (detected === undefined) {
            throw new TypeError(`ground-truth-assets.json: site not walked: ${site}`);
        }
        for (const [relPath, entries] of Object.entries(pages)) {
            const found = detected.get(relPath);
            for (const entry of entries) {
                const expectedPresent = entry.expect === 'present';
                const actualPresent = found !== undefined && found.has(entry.id);
                let bucket;
                if (expectedPresent && actualPresent)
                    bucket = 'tp';
                else if (!expectedPresent && actualPresent)
                    bucket = 'fp';
                else if (expectedPresent && !actualPresent)
                    bucket = 'fn';
                else
                    bucket = 'tn';
                siteCounts[bucket] += 1;
                if (bucket === 'tp')
                    tp += 1;
                else if (bucket === 'fp')
                    fp += 1;
                else if (bucket === 'fn')
                    fn += 1;
                else
                    tn += 1;
                const where = found !== undefined ? `${site}/${relPath}` : `${site}/${relPath} (FILE MISSING)`;
                rows.push({ where, id: entry.id, expect: entry.expect, detected: actualPresent ? 'present' : 'absent', verdict: bucket.toUpperCase() });
            }
        }
    }
    console.log('\n[bench-assets] per-entry results (TP=expected+detected, TN=neither, FP=unexpected, FN=missed)');
    for (const r of rows) {
        const mark = r.verdict === 'TP' || r.verdict === 'TN' ? 'PASS' : 'FAIL';
        console.log(`  [${mark}] ${r.where} ${r.id.padEnd(30)} expect=${r.expect.padEnd(6)} detected=${r.detected}`);
    }
    console.log('\n[bench-assets] detection difference (files with the label, by site)');
    const allIds = new Set();
    for (const detected of detectedBySite.values()) {
        for (const set of detected.values())
            for (const id of set)
                allIds.add(id);
    }
    for (const id of [...allIds].sort()) {
        const counts = [...detectedBySite.entries()]
            .map(([site, detected]) => {
            let n = 0;
            for (const set of detected.values())
                if (set.has(id))
                    n += 1;
            return `${site}=${String(n)}`;
        })
            .join(' ');
        console.log(`  ${id.padEnd(30)} ${counts}`);
    }
    console.log('\n[bench-assets] scores');
    for (const [site, s] of Object.entries(perSite)) {
        const m = metrics(s);
        console.log(`  ${site.padEnd(16)} TP=${String(s.tp)} FP=${String(s.fp)} FN=${String(s.fn)} TN=${String(s.tn)}  precision=${m.precision.toFixed(3)} recall=${m.recall.toFixed(3)} F1=${m.f1.toFixed(3)}`);
    }
    const overall = metrics({ tp, fp, fn });
    console.log(`  ${'OVERALL'.padEnd(16)} TP=${String(tp)} FP=${String(fp)} FN=${String(fn)} TN=${String(tn)} (n=${String(tp + fp + fn + tn)})  precision=${overall.precision.toFixed(3)} recall=${overall.recall.toFixed(3)} F1=${overall.f1.toFixed(3)}`);
    console.log('\n[bench-assets] informational fetch pipeline via web-assets/web-asset-checks (unscored, local reader only)');
    for (const [site, walked] of walkedBySite.entries()) {
        await runFetchPipeline(mods, site, join(HERE, site), walked);
    }
    const mismatches = fp + fn;
    if (mismatches > 0) {
        console.log(`\n[bench-assets] ${String(mismatches)} mismatched entr${mismatches === 1 ? 'y' : 'ies'}.`);
        process.exit(1);
    }
    console.log('\n[bench-assets] all ground-truth-asset entries matched.');
}
main().catch((err) => {
    console.error('[bench-assets] fatal:', err);
    process.exit(2);
});
