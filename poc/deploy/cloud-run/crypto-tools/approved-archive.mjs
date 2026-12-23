import { createServer } from 'node:http';
import { spawnSync } from 'node:child_process';
import { join } from 'node:path';
import { parseJson, readBounded } from '../../../bin/tls-archive.mjs';
import { verifyArchivedRevocationWithRunner, verifyCapturedRevocationWithRunner } from '../../../bin/verify-archived-revocation.mjs';
import { REVOCATION_RESULT_MAX_BYTES, revocationCommand } from '../../../bin/revocation-process.mjs';
import { getOwnHost } from '../../../src/own-host.mjs';
function isRecord(value) {
    return typeof value === 'object' && value !== null && !Array.isArray(value);
}
function isProcessIdFn(value) {
    return typeof value === 'function';
}
const getuid = process.getuid;
const root = '/approved';
const metadata = parseJson(readBounded(join(root, 'manifest.json'), 4096), 'Approval manifest');
const manifest = isRecord(metadata) ? metadata : {};
const archiveRaw = manifest['archive'];
const captureRaw = manifest['capture'];
const kindRaw = manifest['kind'];
const sourceSha256Raw = manifest['sourceSha256'];
const useCapture = captureRaw === true && archiveRaw === undefined;
const verifierImage = process.env['VERIFIER_IMAGE_DIGEST'];
let ownHost = null;
if (!useCapture) {
    try {
        ownHost = getOwnHost();
    }
    catch {
        ownHost = null;
    }
}
if (!isProcessIdFn(getuid) || getuid() === 0 || (kindRaw !== 'ocsp' && kindRaw !== 'crl')
    || (!useCapture && (captureRaw !== undefined || ownHost === null || typeof archiveRaw !== 'string'
        || !new RegExp(`^tls-${ownHost.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}_-\\d{8}-\\d{6}$`).test(archiveRaw)))
    || typeof sourceSha256Raw !== 'string' || !/^[a-f0-9]{64}$/.test(sourceSha256Raw)
    || typeof verifierImage !== 'string' || !/^sha256:[a-f0-9]{64}$/.test(verifierImage)) {
    throw new Error('Invalid approved archive worker configuration.');
}
const archive = typeof archiveRaw === 'string' ? archiveRaw : undefined;
const kind = kindRaw;
const sourceSha256 = sourceSha256Raw;
let running = false;
async function handleRequest(request, response) {
    if (request.method !== 'POST' || request.url !== '/approved-revocation') {
        response.writeHead(404).end();
        return;
    }
    if (running) {
        response.writeHead(429).end();
        return;
    }
    running = true;
    try {
        const verify = useCapture ? verifyCapturedRevocationWithRunner : verifyArchivedRevocationWithRunner;
        const observation = useCapture
            ? { capturePath: join(root, 'capture.json') }
            : { runDir: join(root, 'archive', archive ?? '') };
        const result = await verify({
            kind, ...observation, sourceSha256,
            leafPath: join(root, 'leaf.pem'), issuerPath: join(root, 'issuer.pem'),
            rootsPath: join(root, 'roots.pem'), responsePath: join(root, 'response.der'),
        }, {
            verifierImage,
            runVerifier({ kind: runKind, directory }) {
                const { file, args } = revocationCommand(runKind, directory);
                return spawnSync(file, args, {
                    env: { LANG: 'C' }, encoding: 'utf8', timeout: 5000, killSignal: 'SIGKILL',
                    maxBuffer: REVOCATION_RESULT_MAX_BYTES, stdio: ['ignore', 'pipe', 'ignore'],
                });
            },
        });
        response.writeHead(200, { 'content-type': 'application/json', 'cache-control': 'no-store' });
        response.end(JSON.stringify({ scope: 'approved-archive', revision: process.env['K_REVISION'], evidence: result }));
    }
    catch {
        response.writeHead(422, { 'content-type': 'application/json', 'cache-control': 'no-store' });
        response.end(JSON.stringify({ scope: 'approved-archive', status: 'unverified' }));
    }
    finally {
        running = false;
    }
}
createServer((request, response) => {
    handleRequest(request, response).catch((error) => {
        throw error instanceof Error ? error : new Error('Approved archive request handler failed.');
    });
}).listen(Number(process.env['PORT'] ?? 8080), '0.0.0.0');
