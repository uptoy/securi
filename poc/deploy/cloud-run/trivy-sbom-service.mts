import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { createReadStream } from 'node:fs';
import { stat } from 'node:fs/promises';
import { createServer } from 'node:http';
import { TRIVY_IMAGE } from './trivy-config-evidence.mjs';

/** JSON由来の値をレコードとして絞る述語。 */
function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

/** JSON由来の値を配列として絞る述語（要素は未知のまま）。 */
function isUnknownArray(value: unknown): value is readonly unknown[] {
  return Array.isArray(value);
}

/** 承認済みイメージのSBOM証跡（成功形と未確認形）。 */
type SbomEvidence =
  | {
      scope: string;
      revision: string | undefined;
      format: string;
      specVersion: string;
      components: number;
      imageArchiveSha256: string | undefined;
      sbomSha256: string;
      elapsedMs: number;
      toolImage: string;
    }
  | {
      scope: string;
      revision: string | undefined;
      status: string;
      exit: number | null;
    };

const archive = '/input/image.tar';
const archiveHash = process.env['TRIVY_ARCHIVE_SHA256'];
const input = await stat(archive);
if (process.getuid === undefined || process.getuid() === 0 || !input.isFile() || input.size === 0 || input.size > 512 * 1024 * 1024
    || !/^[a-f0-9]{64}$/.test(archiveHash ?? '')) throw new Error('Invalid approved image archive.');
const hash = createHash('sha256');
const archiveStream: AsyncIterable<Uint8Array> = createReadStream(archive);
for await (const chunk of archiveStream) hash.update(chunk);
if (hash.digest('hex') !== archiveHash) throw new Error('Image archive digest mismatch.');

const scope = 'approved-image-sbom';
let evidence: SbomEvidence | undefined;
let sbom: Buffer | undefined;
function runTrivy(): void {
  const start = performance.now();
  const result = spawnSync('/usr/local/bin/trivy', [
    'image', '--input', archive, '--format', 'cyclonedx', '--offline-scan',
    '--skip-db-update', '--skip-java-db-update', '--skip-check-update', '--skip-version-check', '--disable-telemetry',
  ], { timeout: 45000, maxBuffer: 4 * 1024 * 1024, env: { HOME: '/tmp', TRIVY_CACHE_DIR: '/tmp/trivy' } });
  try {
    if (result.status !== 0) throw new Error();
    const dataParsed: unknown = JSON.parse(result.stdout.toString('utf8'));
    const data: Record<string, unknown> = isRecord(dataParsed) ? dataParsed : {};
    const bomFormat: unknown = data['bomFormat'];
    const specVersion: unknown = data['specVersion'];
    const components: unknown = data['components'];
    const vulnerabilities: unknown = data['vulnerabilities'];
    if (bomFormat !== 'CycloneDX' || specVersion !== '1.7'
        || !isUnknownArray(components) || components.length === 0
        || components.length > 20000
        || (vulnerabilities !== undefined
          && (!isUnknownArray(vulnerabilities) || vulnerabilities.length !== 0))) throw new Error();
    sbom = result.stdout;
    evidence = { scope, revision: process.env['K_REVISION'], format: bomFormat, specVersion,
      components: components.length, imageArchiveSha256: archiveHash, sbomSha256: createHash('sha256').update(sbom).digest('hex'),
      elapsedMs: Math.round(performance.now() - start), toolImage: TRIVY_IMAGE };
  } catch {
    evidence = { scope, revision: process.env['K_REVISION'], status: 'unverified', exit: result.status };
  }
}

createServer((request, response) => {
  if (request.method !== 'POST' || !['/approved-sbom', '/approved-sbom/document'].includes(request.url ?? '')) {
    response.writeHead(404).end();
    return;
  }
  if (!evidence) runTrivy();
  response.writeHead(sbom !== undefined ? 200 : 503, { 'content-type': 'application/json', 'cache-control': 'no-store' });
  if (sbom !== undefined && request.url?.endsWith('/document') === true) {
    response.end(sbom);
  } else {
    response.end(JSON.stringify(evidence));
  }
}).listen(Number(process.env['PORT'] ?? 8080), '0.0.0.0');
