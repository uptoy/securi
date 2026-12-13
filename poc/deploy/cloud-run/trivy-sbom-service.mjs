import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { createReadStream } from 'node:fs';
import { stat } from 'node:fs/promises';
import { createServer } from 'node:http';
import { TRIVY_IMAGE } from './trivy-config-evidence.mjs';

const archive = '/input/image.tar';
const archiveHash = process.env.TRIVY_ARCHIVE_SHA256;
const input = await stat(archive);
if (process.getuid() === 0 || !input.isFile() || input.size === 0 || input.size > 512 * 1024 * 1024
    || !/^[a-f0-9]{64}$/.test(archiveHash ?? '')) throw new Error('Invalid approved image archive.');
const hash = createHash('sha256');
for await (const chunk of createReadStream(archive)) hash.update(chunk);
if (hash.digest('hex') !== archiveHash) throw new Error('Image archive digest mismatch.');

const scope = 'approved-image-sbom';
let evidence;
let sbom;
function runTrivy() {
  const start = performance.now();
  const result = spawnSync('/usr/local/bin/trivy', [
    'image', '--input', archive, '--format', 'cyclonedx', '--offline-scan',
    '--skip-db-update', '--skip-java-db-update', '--skip-check-update', '--skip-version-check', '--disable-telemetry',
  ], { timeout: 45000, maxBuffer: 4 * 1024 * 1024, env: { HOME: '/tmp', TRIVY_CACHE_DIR: '/tmp/trivy' } });
  try {
    if (result.status !== 0) throw new Error();
    const data = JSON.parse(result.stdout);
    if (data.bomFormat !== 'CycloneDX' || data.specVersion !== '1.7'
        || !Array.isArray(data.components) || data.components.length === 0
        || data.components.length > 20000
        || (data.vulnerabilities !== undefined
          && (!Array.isArray(data.vulnerabilities) || data.vulnerabilities.length !== 0))) throw new Error();
    sbom = result.stdout;
    evidence = { scope, revision: process.env.K_REVISION, format: data.bomFormat, specVersion: data.specVersion,
      components: data.components.length, imageArchiveSha256: archiveHash, sbomSha256: createHash('sha256').update(sbom).digest('hex'),
      elapsedMs: Math.round(performance.now() - start), toolImage: TRIVY_IMAGE };
  } catch {
    evidence = { scope, revision: process.env.K_REVISION, status: 'unverified', exit: result.status };
  }
}

createServer((request, response) => {
  if (request.method !== 'POST' || !['/approved-sbom', '/approved-sbom/document'].includes(request.url)) {
    response.writeHead(404).end();
    return;
  }
  if (!evidence) runTrivy();
  response.writeHead(sbom ? 200 : 503, { 'content-type': 'application/json', 'cache-control': 'no-store' });
  response.end(sbom && request.url.endsWith('/document') ? sbom : JSON.stringify(evidence));
}).listen(Number(process.env.PORT ?? 8080), '0.0.0.0');
