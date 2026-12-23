import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { createReadStream, readFileSync, statSync } from 'node:fs';
import { mkdtemp, rm } from 'node:fs/promises';
import { createServer } from 'node:http';
import type { IncomingMessage, ServerResponse } from 'node:http';
import { TRIVY_IMAGE } from './trivy-config-evidence.mjs';

type Severity = 'UNKNOWN' | 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';

/** 承認済みSBOMと公式Trivy DBの相関結果（検証済みの解析結果）。 */
interface AdvisoryAnalysis {
  scope: string;
  revision: string | undefined;
  inputSha256: string | undefined;
  dbImage: string;
  dbSha256: string;
  dbUpdatedAt: string;
  dbNextUpdate: string;
  findings: number;
  uniquePublicCves: number;
  bySeverity: Record<Severity, number>;
  elapsedMs: number;
  toolImage: string;
}

/** JSON由来の値をレコードとして絞る述語。 */
function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

/** JSON由来の値を配列として絞る述語（要素は未知のまま）。 */
function isUnknownArray(value: unknown): value is readonly unknown[] {
  return Array.isArray(value);
}

const severities: ReadonlySet<string> = new Set(['UNKNOWN', 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL']);

/** 深刻度文字列を有効な区分として絞る述語。 */
function isSeverity(value: unknown): value is Severity {
  return typeof value === 'string' && severities.has(value);
}

const scope = 'approved-sbom-advisory-correlation';
const input = '/input/image.cdx.json';
const inputSha256 = process.env['TRIVY_ADVISORIES_SBOM_SHA256'];
const dbRepository = 'ghcr.io/aquasecurity/trivy-db';
const pinnedDbImage = process.env['TRIVY_ADVISORIES_DB_IMAGE'];
const hash = (bytes: Buffer): string => createHash('sha256').update(bytes).digest('hex');
const stat = statSync(input);
if (process.getuid === undefined || process.getuid() === 0 || !stat.isFile() || stat.size < 1 || stat.size > 4 * 1024 * 1024
    || (pinnedDbImage !== `${dbRepository}:2` && !/^ghcr\.io\/aquasecurity\/trivy-db@sha256:[a-f0-9]{64}$/.test(pinnedDbImage ?? ''))
    || hash(readFileSync(input)) !== inputSha256) throw new Error('Invalid approved Trivy inputs.');

async function registryJson(url: string, headers?: Record<string, string>) {
  const init: RequestInit = { redirect: 'error', signal: AbortSignal.timeout(5000) };
  if (headers !== undefined) init.headers = headers;
  const response = await fetch(url, init);
  if (!response.ok || !response.body) throw new Error('Unable to read the official Trivy registry metadata.');
  const body: AsyncIterable<Uint8Array> = response.body;
  const chunks: Uint8Array[] = [];
  let length = 0;
  for await (const chunk of body) {
    length += chunk.length;
    if (length > 16384) throw new Error('The official registry metadata exceeded its size limit.');
    chunks.push(chunk);
  }
  return { content: Buffer.concat(chunks), headers: response.headers };
}

async function resolveDbImage(): Promise<string> {
  if (pinnedDbImage !== `${dbRepository}:2`) {
    if (pinnedDbImage === undefined) throw new Error('Invalid approved Trivy inputs.');
    return pinnedDbImage;
  }
  const { content: tokenJson } = await registryJson(
    'https://ghcr.io/token?service=ghcr.io&scope=repository%3Aaquasecurity%2Ftrivy-db%3Apull',
  );
  const tokenParsed: unknown = JSON.parse(tokenJson.toString('utf8'));
  const token: unknown = isRecord(tokenParsed) ? tokenParsed['token'] : undefined;
  if (typeof token !== 'string' || !/^[\w.+/=-]{1,8192}$/.test(token)) throw new Error('Invalid Trivy registry token.');
  const { content, headers } = await registryJson('https://ghcr.io/v2/aquasecurity/trivy-db/manifests/2', {
    Authorization: `Bearer ${token}`, Accept: 'application/vnd.oci.image.manifest.v1+json',
  });
  const digest = `sha256:${hash(content)}`;
  const manifestParsed: unknown = JSON.parse(content.toString('utf8'));
  const manifest: Record<string, unknown> = isRecord(manifestParsed) ? manifestParsed : {};
  const schemaVersion: unknown = manifest['schemaVersion'];
  const artifactType: unknown = manifest['artifactType'];
  const layersValue: unknown = manifest['layers'];
  const layerValue: unknown = isUnknownArray(layersValue) && layersValue.length === 1 ? layersValue[0] : undefined;
  const layer: Record<string, unknown> | undefined = isRecord(layerValue) ? layerValue : undefined;
  const layerDigest: unknown = layer?.['digest'];
  const layerSize: unknown = layer?.['size'];
  if (headers.get('docker-content-digest') !== digest || schemaVersion !== 2
      || artifactType !== 'application/vnd.aquasec.trivy.config.v1+json'
      || !isUnknownArray(layersValue) || layersValue.length !== 1 || layer === undefined
      || layer['mediaType'] !== 'application/vnd.aquasec.trivy.db.layer.v1.tar+gzip'
      || !/^sha256:[a-f0-9]{64}$/.test(typeof layerDigest === 'string' ? layerDigest : '')
      || typeof layerSize !== 'number' || !Number.isSafeInteger(layerSize) || layerSize < 1 || layerSize > 512 * 1024 * 1024) {
    throw new Error('Invalid official Trivy database manifest.');
  }
  return `${dbRepository}@${digest}`;
}

function trivy(cache: string, phase: string, args: string[], timeout: number): Buffer {
  const result = spawnSync('/usr/local/bin/trivy', args, {
    env: { HOME: '/tmp', TRIVY_CACHE_DIR: cache }, timeout, maxBuffer: 16 * 1024 * 1024,
  });
  if (result.status !== 0) {
    const stderr = result.stderr.toString('utf8');
    const errorValue = result.error;
    const errorCode: unknown = errorValue !== undefined && 'code' in errorValue ? errorValue.code : undefined;
    const reason = /x509:|certificate signed by unknown authority/i.test(stderr) ? 'tls-verification'
      : /no space left on device/i.test(stderr) ? 'temporary-storage'
      : /too many requests|toomanyrequests/i.test(stderr) ? 'registry-rate-limit'
      : /name unknown|manifest unknown|unauthorized|forbidden/i.test(stderr) ? 'registry-access'
      : errorCode === 'ETIMEDOUT' ? 'timeout' : 'unknown';
    throw new Error(`Trivy ${phase} failed (${reason}, exit ${result.status === null ? 'none' : String(result.status)}, signal ${result.signal ?? 'none'}).`);
  }
  return result.stdout;
}

async function analyze(cache: string): Promise<AdvisoryAnalysis> {
  const start = performance.now();
  const dbImage = await resolveDbImage();
  trivy(cache, 'database download', ['image', '--download-db-only', '--db-repository', dbImage, '--no-progress',
    '--skip-version-check', '--disable-telemetry'], 70000);
  const metadataParsed: unknown = JSON.parse(readFileSync(`${cache}/db/metadata.json`, 'utf8'));
  const metadata: Record<string, unknown> = isRecord(metadataParsed) ? metadataParsed : {};
  const versionValue: unknown = metadata['Version'];
  const updatedAtValue: unknown = metadata['UpdatedAt'];
  const nextUpdateValue: unknown = metadata['NextUpdate'];
  const update = typeof updatedAtValue === 'string' ? Date.parse(updatedAtValue) : Number.NaN;
  const next = typeof nextUpdateValue === 'string' ? Date.parse(nextUpdateValue) : Number.NaN;
  const now = Date.now();
  if (versionValue !== 2 || !(update <= now && now < next && next - update <= 48 * 3600_000)) {
    throw new Error('The pinned advisory database is stale or invalid.');
  }
  const dbHash = createHash('sha256');
  const dbStream: AsyncIterable<Uint8Array> = createReadStream(`${cache}/db/trivy.db`);
  for await (const chunk of dbStream) dbHash.update(chunk);
  const dataParsed: unknown = JSON.parse(trivy(cache, 'SBOM correlation', ['sbom', '--skip-db-update', '--skip-java-db-update', '--offline-scan',
    '--skip-version-check', '--disable-telemetry', '--scanners', 'vuln', '--format', 'json', input], 40000).toString('utf8'));
  const data: Record<string, unknown> = isRecord(dataParsed) ? dataParsed : {};
  const resultsValue: unknown = data['Results'];
  if (data['SchemaVersion'] !== 2 || !isUnknownArray(resultsValue) || resultsValue.length === 0) throw new Error('Incomplete analysis.');
  const bySeverity: Record<Severity, number> = { UNKNOWN: 0, LOW: 0, MEDIUM: 0, HIGH: 0, CRITICAL: 0 };
  const cves = new Set<string>();
  let findings = 0;
  for (const rowValue of resultsValue) {
    const row: Record<string, unknown> | undefined = isRecord(rowValue) ? rowValue : undefined;
    const vulnerabilitiesValue: unknown = row?.['Vulnerabilities'];
    if (vulnerabilitiesValue !== undefined && !isUnknownArray(vulnerabilitiesValue)) throw new Error('Invalid findings.');
    const vulnerabilityList: readonly unknown[] = isUnknownArray(vulnerabilitiesValue) ? vulnerabilitiesValue : [];
    for (const findingValue of vulnerabilityList) {
      const finding: Record<string, unknown> | undefined = isRecord(findingValue) ? findingValue : undefined;
      const vulnerabilityId: unknown = finding?.['VulnerabilityID'];
      const severityValue: unknown = finding?.['Severity'];
      if (finding === undefined || typeof vulnerabilityId !== 'string' || !isSeverity(severityValue)) {
        throw new Error('Invalid finding.');
      }
      bySeverity[severityValue] += 1;
      findings += 1;
      if (/^CVE-\d{4}-\d{4,10}$/.test(vulnerabilityId)) cves.add(vulnerabilityId);
    }
  }
  return { scope, revision: process.env['K_REVISION'], inputSha256, dbImage, dbSha256: dbHash.digest('hex'),
    dbUpdatedAt: new Date(update).toISOString(), dbNextUpdate: new Date(next).toISOString(), findings,
    uniquePublicCves: cves.size, bySeverity, elapsedMs: Math.round(performance.now() - start), toolImage: TRIVY_IMAGE };
}

let pending: Promise<void> | undefined;
let cached: AdvisoryAnalysis | undefined;
let retryAt = 0;
async function analyzeFresh(): Promise<AdvisoryAnalysis> {
  const directory = await mkdtemp('/tmp/trivy-advisories-');
  try {
    return await analyze(directory);
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
}

async function handleRequest(request: IncomingMessage, response: ServerResponse): Promise<void> {
  if (request.method !== 'POST' || request.url !== '/approved-advisories') {
    response.writeHead(404).end();
    return;
  }
  try {
    if (!cached || Date.now() >= Date.parse(cached.dbNextUpdate)) {
      if (Date.now() < retryAt) throw new Error('Advisory refresh is cooling down.');
      pending ??= analyzeFresh().then(result => { cached = result; }).catch((error: unknown): never => {
        retryAt = Date.now() + 60_000;
        throw error instanceof Error ? error : new Error('Advisory analysis failed.');
      }).finally(() => { pending = undefined; });
      await pending;
    }
    if (cached === undefined || Date.now() >= Date.parse(cached.dbNextUpdate)) throw new Error('Expired advisory database.');
    response.writeHead(200, { 'content-type': 'application/json', 'cache-control': 'no-store' });
    response.end(JSON.stringify(cached));
  } catch (error) {
    console.error(error instanceof Error ? error.message : String(error));
    response.writeHead(503, { 'content-type': 'application/json', 'cache-control': 'no-store' });
    response.end(JSON.stringify({ scope, status: 'unverified' }));
  }
}

createServer((request, response) => {
  handleRequest(request, response).catch((error: unknown): void => {
    console.error(error instanceof Error ? error.message : String(error));
  });
}).listen(Number(process.env['PORT'] ?? 8080), '0.0.0.0');
