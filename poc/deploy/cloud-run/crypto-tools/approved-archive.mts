import { createServer, type IncomingMessage, type ServerResponse } from 'node:http';
import { spawnSync } from 'node:child_process';
import { join } from 'node:path';
import { parseJson, readBounded } from '../../../bin/tls-archive.mjs';
import { verifyArchivedRevocationWithRunner, verifyCapturedRevocationWithRunner } from '../../../bin/verify-archived-revocation.mjs';
import { REVOCATION_RESULT_MAX_BYTES, revocationCommand } from '../../../bin/revocation-process.mjs';
import { getOwnHost } from '../../../src/own-host.mjs';

interface RevocationRunArg {
  readonly kind: string;
  readonly directory: string;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function isProcessIdFn(value: unknown): value is () => number {
  return typeof value === 'function';
}

const getuid: unknown = process.getuid;

const root = '/approved';
const metadata: unknown = parseJson(readBounded(join(root, 'manifest.json'), 4096), 'Approval manifest');
const manifest: Record<string, unknown> = isRecord(metadata) ? metadata : {};
const archiveRaw: unknown = manifest['archive'];
const captureRaw: unknown = manifest['capture'];
const kindRaw: unknown = manifest['kind'];
const sourceSha256Raw: unknown = manifest['sourceSha256'];
const useCapture: boolean = captureRaw === true && archiveRaw === undefined;
const verifierImage: string | undefined = process.env['VERIFIER_IMAGE_DIGEST'];
let ownHost: string | null = null;
if (!useCapture) {
  try {
    ownHost = getOwnHost();
  } catch {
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
const archive: string | undefined = typeof archiveRaw === 'string' ? archiveRaw : undefined;
const kind: 'ocsp' | 'crl' = kindRaw;
const sourceSha256: string = sourceSha256Raw;

let running = false;

async function handleRequest(request: IncomingMessage, response: ServerResponse): Promise<void> {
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
    const observation: { readonly capturePath: string } | { readonly runDir: string } = useCapture
      ? { capturePath: join(root, 'capture.json') }
      : { runDir: join(root, 'archive', archive ?? '') };
    const result = await verify({
      kind, ...observation, sourceSha256,
      leafPath: join(root, 'leaf.pem'), issuerPath: join(root, 'issuer.pem'),
      rootsPath: join(root, 'roots.pem'), responsePath: join(root, 'response.der'),
    }, {
      verifierImage,
      runVerifier({ kind: runKind, directory }: RevocationRunArg) {
        const { file, args } = revocationCommand(runKind, directory);
        return spawnSync(file, args, {
          env: { LANG: 'C' }, encoding: 'utf8', timeout: 5000, killSignal: 'SIGKILL',
          maxBuffer: REVOCATION_RESULT_MAX_BYTES, stdio: ['ignore', 'pipe', 'ignore'],
        });
      },
    });
    response.writeHead(200, { 'content-type': 'application/json', 'cache-control': 'no-store' });
    response.end(JSON.stringify({ scope: 'approved-archive', revision: process.env['K_REVISION'], evidence: result }));
  } catch {
    response.writeHead(422, { 'content-type': 'application/json', 'cache-control': 'no-store' });
    response.end(JSON.stringify({ scope: 'approved-archive', status: 'unverified' }));
  } finally {
    running = false;
  }
}

createServer((request: IncomingMessage, response: ServerResponse): void => {
  handleRequest(request, response).catch((error: unknown): never => {
    throw error instanceof Error ? error : new Error('Approved archive request handler failed.');
  });
}).listen(Number(process.env['PORT'] ?? 8080), '0.0.0.0');
