import { createServer } from 'node:http';
import { spawnSync } from 'node:child_process';
import { join } from 'node:path';
import { parseJson, readBounded } from '../../../bin/tls-archive.mjs';
import { verifyArchivedRevocationWithRunner, verifyCapturedRevocationWithRunner } from '../../../bin/verify-archived-revocation.mjs';
import { REVOCATION_RESULT_MAX_BYTES, revocationCommand } from '../../../bin/revocation-process.mjs';
import { getOwnHost } from '../../../src/own-host.mjs';

const root = '/approved';
const metadata = parseJson(readBounded(join(root, 'manifest.json'), 4096), 'Approval manifest');
const { archive, capture, kind, sourceSha256 } = metadata ?? {};
const useCapture = capture === true && archive === undefined;
const verifierImage = process.env.VERIFIER_IMAGE_DIGEST;
let ownHost = null;
if (!useCapture) {
  try {
    ownHost = getOwnHost();
  } catch {
    ownHost = null;
  }
}
if (process.getuid() === 0 || !['ocsp', 'crl'].includes(kind)
    || (!useCapture && (capture !== undefined || ownHost === null || !new RegExp(`^tls-${(ownHost ?? '').replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}_-\\d{8}-\\d{6}$`).test(archive ?? '')))
    || !/^[a-f0-9]{64}$/.test(sourceSha256 ?? '')
    || !/^sha256:[a-f0-9]{64}$/.test(verifierImage ?? '')) {
  throw new Error('Invalid approved archive worker configuration.');
}

let running = false;
createServer(async (request, response) => {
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
    const observation = useCapture ? { capturePath: join(root, 'capture.json') } : { runDir: join(root, 'archive', archive) };
    const result = await verify({
      kind, ...observation, sourceSha256,
      leafPath: join(root, 'leaf.pem'), issuerPath: join(root, 'issuer.pem'),
      rootsPath: join(root, 'roots.pem'), responsePath: join(root, 'response.der'),
    }, {
      verifierImage,
      runVerifier({ kind, directory }) {
        const { file, args } = revocationCommand(kind, directory);
        return spawnSync(file, args, {
          env: { LANG: 'C' }, encoding: 'utf8', timeout: 5000, killSignal: 'SIGKILL',
          maxBuffer: REVOCATION_RESULT_MAX_BYTES, stdio: ['ignore', 'pipe', 'ignore'],
        });
      },
    });
    response.writeHead(200, { 'content-type': 'application/json', 'cache-control': 'no-store' });
    response.end(JSON.stringify({ scope: 'approved-archive', revision: process.env.K_REVISION, evidence: result }));
  } catch {
    response.writeHead(422, { 'content-type': 'application/json', 'cache-control': 'no-store' });
    response.end(JSON.stringify({ scope: 'approved-archive', status: 'unverified' }));
  } finally {
    running = false;
  }
}).listen(Number(process.env.PORT ?? 8080), '0.0.0.0');
