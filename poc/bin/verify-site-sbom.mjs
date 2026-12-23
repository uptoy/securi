// Offline join of trusted build attribution and separately captured served JS.
import { createHash } from 'node:crypto';
import { constants, realpathSync } from 'node:fs';
import { open } from 'node:fs/promises';
import { resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { getOwnHosts } from '../src/policy.mjs';
import { isRecord } from '../src/web-types.mjs';
const MAX_FILE_BYTES = 8 * 1024 * 1024;
const SHA256 = /^[a-f0-9]{64}$/;
const ISO_TIMESTAMP = /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,3})?Z$/;
const LABEL = /^[A-Za-z0-9_.@/+~:-]{1,256}$/;
const SCHEMA = 'aigent-site-sbom/1';
async function readJson(path) {
    const file = await open(path, constants.O_RDONLY | constants.O_NONBLOCK);
    try {
        const info = await file.stat();
        if (!info.isFile() || info.size > MAX_FILE_BYTES)
            throw new Error('Invalid evidence file.');
        const bytes = Buffer.alloc(info.size + 1);
        const { bytesRead } = await file.read(bytes, 0, bytes.length, 0);
        if (bytesRead !== info.size)
            throw new Error('Evidence file changed while reading.');
        const evidence = bytes.subarray(0, bytesRead);
        const data = JSON.parse(evidence.toString('utf8'));
        return { data, digest: createHash('sha256').update(evidence).digest('hex') };
    }
    finally {
        await file.close();
    }
}
function utcMillis(value) {
    if (typeof value !== 'string' || !ISO_TIMESTAMP.test(value))
        return NaN;
    const millis = Date.parse(value);
    if (!Number.isFinite(millis) || new Date(millis).toISOString().slice(0, 19) !== value.slice(0, 19))
        return NaN;
    return millis;
}
function indexFiles(rows, kind) {
    if (!Array.isArray(rows) || rows.length === 0 || rows.length > 2000)
        throw new Error(`Invalid ${kind} inventory.`);
    const files = new Map();
    for (const row of rows) {
        const rowValue = row;
        const rowRecord = isRecord(rowValue) ? rowValue : null;
        const urlValue = rowRecord?.['url'];
        const shaValue = rowRecord?.['sha256'];
        const url = typeof urlValue === 'string' && urlValue.length <= 2048 && URL.canParse(urlValue) ? new URL(urlValue) : null;
        if (url === null || rowRecord === null || urlValue !== url.href || url.origin !== 'https://' + url.hostname
            || url.username !== '' || url.password !== '' || url.hash !== '' || !getOwnHosts().includes(url.hostname)
            || !/\.m?js$/i.test(url.pathname) || typeof shaValue !== 'string'
            || !SHA256.test(shaValue) || files.has(url.href))
            throw new Error(`Invalid or duplicate ${kind} asset.`);
        files.set(url.href, { url: url.href, sha256: shaValue, componentRefs: rowRecord['componentRefs'] });
    }
    return files;
}
function indexComponents(sbom) {
    const sbomRecord = isRecord(sbom) ? sbom : null;
    const specVersion = sbomRecord?.['specVersion'];
    const componentsValue = sbomRecord?.['components'];
    if (sbomRecord?.['bomFormat'] !== 'CycloneDX' || typeof specVersion !== 'string' || !['1.5', '1.6', '1.7'].includes(specVersion)
        || !Array.isArray(componentsValue))
        throw new Error('Expected a CycloneDX 1.5–1.7 JSON SBOM.');
    const components = new Map();
    const stack = [];
    for (const entry of componentsValue) {
        const child = entry;
        stack.push(child);
    }
    while (stack.length > 0) {
        const component = stack.pop();
        const componentRecord = isRecord(component) ? component : null;
        const ref = componentRecord?.['bom-ref'];
        if (componentRecord === null
            || (ref !== undefined && (typeof ref !== 'string' || ref.length > 2048 || components.has(ref)))) {
            throw new Error('Invalid or duplicate BOM reference.');
        }
        if (typeof ref === 'string')
            components.set(ref, componentRecord);
        const children = componentRecord['components'];
        if (Array.isArray(children)) {
            for (const child of children)
                stack.push(child);
        }
    }
    return components;
}
export async function verifySiteSbom(attestationPath, sbomPath, observationPath) {
    const { data: deployment } = await readJson(attestationPath);
    const { data: sbom, digest: sbomDigest } = await readJson(sbomPath);
    const { data: observation } = await readJson(observationPath);
    const deploymentRecord = isRecord(deployment) ? deployment : null;
    const observationRecord = isRecord(observation) ? observation : null;
    const releaseId = deploymentRecord?.['releaseId'];
    const deployedAt = utcMillis(deploymentRecord?.['deployedAt']);
    const observedAt = utcMillis(observationRecord?.['observedAt']);
    if (deploymentRecord?.['schema'] !== SCHEMA || typeof releaseId !== 'string' || !LABEL.test(releaseId)
        || deploymentRecord['sbomSha256'] !== sbomDigest || observationRecord?.['schema'] !== SCHEMA
        || !Number.isFinite(deployedAt) || !Number.isFinite(observedAt) || observedAt < deployedAt) {
        throw new Error('Invalid deployment provenance, SBOM digest, or capture date.');
    }
    const expected = indexFiles(deploymentRecord['artifacts'], 'deployment');
    const served = indexFiles(observationRecord['artifacts'], 'observation');
    const components = indexComponents(sbom);
    const findings = [];
    for (const [url, artifact] of expected) {
        const refs = artifact.componentRefs;
        if (!Array.isArray(refs) || refs.length === 0 || new Set(refs).size !== refs.length)
            throw new Error('Invalid artifact attribution.');
        const mapped = refs.map((ref) => {
            const component = typeof ref === 'string' ? components.get(ref) : undefined;
            const name = component?.['name'];
            const version = component?.['version'];
            if (component === undefined || typeof name !== 'string' || !LABEL.test(name)
                || typeof version !== 'string' || !LABEL.test(version)) {
                throw new Error('Artifact refers to an unknown or unversioned component.');
            }
            return { name, version };
        });
        const capture = served.get(url);
        const status = capture === undefined ? 'not-observed' : capture.sha256 === artifact.sha256 ? 'matched' : 'digest-mismatch';
        const { origin, pathname } = new URL(url);
        findings.push({ asset: origin + pathname, status, ...(status === 'matched' && { sha256: artifact.sha256, components: mapped }) });
    }
    return {
        releaseId,
        observedAt: observationRecord['observedAt'],
        sbomSha256: sbomDigest,
        findings,
        observationsWithoutAttribution: [...served.keys()].filter(url => !expected.has(url)).length,
    };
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
    const args = process.argv.slice(2);
    const [attestationPath, sbomPath, observationPath] = args;
    if (args.length !== 3 || attestationPath === undefined || sbomPath === undefined || observationPath === undefined) {
        console.error('Usage: node bin/verify-site-sbom.mjs <deployment.json> <bom.cdx.json> <observation.json>');
        process.exitCode = 2;
    }
    else {
        try {
            const result = await verifySiteSbom(attestationPath, sbomPath, observationPath);
            console.log(JSON.stringify(result, null, 2));
            if (result.findings.some(({ status }) => status !== 'matched'))
                process.exitCode = 1;
        }
        catch {
            console.error('Unable to verify site SBOM evidence. Check the input format, digest, timestamps, and references.');
            process.exitCode = 2;
        }
    }
}
