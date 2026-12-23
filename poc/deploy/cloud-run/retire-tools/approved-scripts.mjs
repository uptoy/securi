import { createServer } from 'node:http';
import { readFileSync } from 'node:fs';
import { runRetireOffline } from './engine-retire.mjs';
const scope = 'approved-javascript-archive';
function isRecord(value) {
    return typeof value === 'object' && value !== null && !Array.isArray(value);
}
function isProcessIdFn(value) {
    return typeof value === 'function';
}
const getuid = process.getuid;
function isManifestFile(value) {
    if (!isRecord(value))
        return false;
    const name = value['name'];
    const sha256 = value['sha256'];
    return typeof name === 'string' && /^\d{2}\.js$/.test(name)
        && typeof sha256 === 'string' && /^[a-f0-9]{64}$/.test(sha256);
}
function isManifestFileList(value) {
    if (!Array.isArray(value))
        return false;
    const rows = value;
    return rows.length > 0 && rows.length <= 16 && rows.every(isManifestFile);
}
const manifest = JSON.parse(readFileSync('/approved/manifest.json', 'utf8'));
const manifestRecord = isRecord(manifest) ? manifest : {};
const filesRaw = manifestRecord['files'];
const archiveRaw = manifestRecord['archive'];
if (!isProcessIdFn(getuid) || getuid() === 0 || !process.allowedNodeEnvironmentFlags.has('--allow-net')
    || typeof archiveRaw !== 'string'
    || !new RegExp(`^simple-${(process.env['SECURI_OWN_HOST'] ?? '').replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}_-\\d{8}-\\d{6}$`).test(archiveRaw)
    || !isManifestFileList(filesRaw)) {
    throw new Error('Invalid approved Retire.js archive configuration.');
}
const files = filesRaw;
const archive = archiveRaw;
let pending;
async function analyze() {
    const start = performance.now();
    const result = await runRetireOffline(files.map(({ name }) => `/approved/scripts/${name}`));
    if (!result.tool.nodeNetworkDenied || result.inputs.length !== files.length
        || result.inputs.some(({ sha256 }, index) => sha256 !== files[index]?.sha256)) {
        throw new Error('Unexpected Retire.js execution provenance.');
    }
    return {
        scope, revision: process.env['K_REVISION'], archive, version: result.version, repository: result.repository,
        nodeNetworkDenied: result.tool.nodeNetworkDenied, inputs: result.inputs,
        detectedInputs: result.detectedInputs, cves: [...new Set([...result.confirmed, ...result.candidates, ...result.indeterminate].flatMap(row => row.cves))].sort(), elapsedMs: Math.round(performance.now() - start),
    };
}
async function handleRequest(request, response) {
    if (request.method !== 'POST' || request.url !== '/approved-scripts') {
        response.writeHead(404).end();
        return;
    }
    try {
        const result = await (pending ??= analyze());
        response.writeHead(200, { 'content-type': 'application/json', 'cache-control': 'no-store' });
        response.end(JSON.stringify(result));
    }
    catch {
        response.writeHead(503, { 'content-type': 'application/json', 'cache-control': 'no-store' });
        response.end(JSON.stringify({ scope, status: 'unverified' }));
    }
}
createServer((request, response) => {
    handleRequest(request, response).catch((error) => {
        throw error instanceof Error ? error : new Error('Approved Retire.js request handler failed.');
    });
}).listen(Number(process.env['PORT'] ?? 8080), '0.0.0.0');
