import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { createReadStream, readFileSync, statSync } from 'node:fs';
import { mkdtemp, rm } from 'node:fs/promises';
import { createServer } from 'node:http';
import { TRIVY_IMAGE } from './trivy-config-evidence.mjs';

const scope = 'approved-sbom-advisory-correlation';
const input = '/input/image.cdx.json';
const inputSha256 = process.env.TRIVY_ADVISORIES_SBOM_SHA256;
const dbRepository = 'ghcr.io/aquasecurity/trivy-db';
const pinnedDbImage = process.env.TRIVY_ADVISORIES_DB_IMAGE;
const hash = bytes => createHash('sha256').update(bytes).digest('hex');
const stat = statSync(input);
if (process.getuid() === 0 || !stat.isFile() || stat.size < 1 || stat.size > 4 * 1024 * 1024
    || (pinnedDbImage !== `${dbRepository}:2` && !/^ghcr\.io\/aquasecurity\/trivy-db@sha256:[a-f0-9]{64}$/.test(pinnedDbImage ?? ''))
    || hash(readFileSync(input)) !== inputSha256) throw new Error('Invalid approved Trivy inputs.');

async function registryJson(url, headers) {
  const response = await fetch(url, { headers, redirect: 'error', signal: AbortSignal.timeout(5000) });
  if (!response.ok || !response.body) throw new Error('Unable to read the official Trivy registry metadata.');
  const chunks = [];
  let length = 0;
  for await (const chunk of response.body) {
    length += chunk.length;
    if (length > 16384) throw new Error('The official registry metadata exceeded its size limit.');
    chunks.push(chunk);
  }
  return { content: Buffer.concat(chunks), headers: response.headers };
}

async function resolveDbImage() {
  if (pinnedDbImage !== `${dbRepository}:2`) return pinnedDbImage;
  const { content: tokenJson } = await registryJson(
    'https://ghcr.io/token?service=ghcr.io&scope=repository%3Aaquasecurity%2Ftrivy-db%3Apull',
  );
  const { token } = JSON.parse(tokenJson);
  if (typeof token !== 'string' || !/^[\w.+/=-]{1,8192}$/.test(token)) throw new Error('Invalid Trivy registry token.');
  const { content, headers } = await registryJson('https://ghcr.io/v2/aquasecurity/trivy-db/manifests/2', {
    Authorization: `Bearer ${token}`, Accept: 'application/vnd.oci.image.manifest.v1+json',
  });
  const digest = `sha256:${hash(content)}`;
  const { schemaVersion, artifactType, layers } = JSON.parse(content);
  if (headers.get('docker-content-digest') !== digest || schemaVersion !== 2
      || artifactType !== 'application/vnd.aquasec.trivy.config.v1+json'
      || !Array.isArray(layers) || layers.length !== 1
      || layers[0].mediaType !== 'application/vnd.aquasec.trivy.db.layer.v1.tar+gzip'
      || !/^sha256:[a-f0-9]{64}$/.test(layers[0].digest ?? '')
      || !Number.isSafeInteger(layers[0].size) || layers[0].size < 1 || layers[0].size > 512 * 1024 * 1024) {
    throw new Error('Invalid official Trivy database manifest.');
  }
  return `${dbRepository}@${digest}`;
}

function trivy(cache, phase, args, timeout) {
  const result = spawnSync('/usr/local/bin/trivy', args, {
    env: { HOME: '/tmp', TRIVY_CACHE_DIR: cache }, timeout, maxBuffer: 16 * 1024 * 1024,
  });
  if (result.status !== 0) {
    const stderr = result.stderr?.toString('utf8') ?? '';
    const reason = /x509:|certificate signed by unknown authority/i.test(stderr) ? 'tls-verification'
      : /no space left on device/i.test(stderr) ? 'temporary-storage'
      : /too many requests|toomanyrequests/i.test(stderr) ? 'registry-rate-limit'
      : /name unknown|manifest unknown|unauthorized|forbidden/i.test(stderr) ? 'registry-access'
      : result.error?.code === 'ETIMEDOUT' ? 'timeout' : 'unknown';
    throw new Error(`Trivy ${phase} failed (${reason}, exit ${result.status ?? 'none'}, signal ${result.signal ?? 'none'}).`);
  }
  return result.stdout;
}

async function analyze(cache) {
  const start = performance.now();
  const dbImage = await resolveDbImage();
  trivy(cache, 'database download', ['image', '--download-db-only', '--db-repository', dbImage, '--no-progress',
    '--skip-version-check', '--disable-telemetry'], 70000);
  const { Version, UpdatedAt, NextUpdate } = JSON.parse(readFileSync(`${cache}/db/metadata.json`, 'utf8'));
  const update = Date.parse(UpdatedAt);
  const next = Date.parse(NextUpdate);
  const now = Date.now();
  if (Version !== 2 || !(update <= now && now < next && next - update <= 48 * 3600_000)) {
    throw new Error('The pinned advisory database is stale or invalid.');
  }
  const dbHash = createHash('sha256');
  for await (const chunk of createReadStream(`${cache}/db/trivy.db`)) dbHash.update(chunk);
  const data = JSON.parse(trivy(cache, 'SBOM correlation', ['sbom', '--skip-db-update', '--skip-java-db-update', '--offline-scan',
    '--skip-version-check', '--disable-telemetry', '--scanners', 'vuln', '--format', 'json', input], 40000));
  if (data.SchemaVersion !== 2 || !Array.isArray(data.Results) || !data.Results.length) throw new Error('Incomplete analysis.');
  const bySeverity = { UNKNOWN: 0, LOW: 0, MEDIUM: 0, HIGH: 0, CRITICAL: 0 };
  const cves = new Set();
  let findings = 0;
  for (const row of data.Results) {
    if (row.Vulnerabilities !== undefined && !Array.isArray(row.Vulnerabilities)) throw new Error('Invalid findings.');
    for (const finding of row.Vulnerabilities ?? []) {
      if (!finding || typeof finding.VulnerabilityID !== 'string' || !Object.hasOwn(bySeverity, finding.Severity)) {
        throw new Error('Invalid finding.');
      }
      bySeverity[finding.Severity] += 1;
      findings += 1;
      if (/^CVE-\d{4}-\d{4,10}$/.test(finding.VulnerabilityID)) cves.add(finding.VulnerabilityID);
    }
  }
  return { scope, revision: process.env.K_REVISION, inputSha256, dbImage, dbSha256: dbHash.digest('hex'),
    dbUpdatedAt: new Date(update).toISOString(), dbNextUpdate: new Date(next).toISOString(), findings,
    uniquePublicCves: cves.size, bySeverity, elapsedMs: Math.round(performance.now() - start), toolImage: TRIVY_IMAGE };
}

let pending;
let cached;
let retryAt = 0;
async function analyzeFresh() {
  const directory = await mkdtemp('/tmp/trivy-advisories-');
  try {
    return await analyze(directory);
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
}

createServer(async (request, response) => {
  if (request.method !== 'POST' || request.url !== '/approved-advisories') {
    response.writeHead(404).end();
    return;
  }
  try {
    if (!cached || Date.now() >= Date.parse(cached.dbNextUpdate)) {
      if (Date.now() < retryAt) throw new Error('Advisory refresh is cooling down.');
      pending ??= analyzeFresh().then(result => { cached = result; }).catch(error => {
        retryAt = Date.now() + 60_000;
        throw error;
      }).finally(() => { pending = undefined; });
      await pending;
    }
    if (Date.now() >= Date.parse(cached.dbNextUpdate)) throw new Error('Expired advisory database.');
    response.writeHead(200, { 'content-type': 'application/json', 'cache-control': 'no-store' });
    response.end(JSON.stringify(cached));
  } catch (error) {
    console.error(error.message);
    response.writeHead(503, { 'content-type': 'application/json', 'cache-control': 'no-store' });
    response.end(JSON.stringify({ scope, status: 'unverified' }));
  }
}).listen(Number(process.env.PORT ?? 8080), '0.0.0.0');
