import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { createReadStream, readFileSync, statSync } from 'node:fs';
import { mkdtemp, rm } from 'node:fs/promises';
import { createServer } from 'node:http';
import { TRIVY_IMAGE } from './trivy-config-evidence.mjs';
/** JSON由来の値をレコードとして絞る述語。 */
function isRecord(value) {
    return typeof value === 'object' && value !== null && !Array.isArray(value);
}
/** JSON由来の値を配列として絞る述語（要素は未知のまま）。 */
function isUnknownArray(value) {
    return Array.isArray(value);
}
const severities = new Set(['UNKNOWN', 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL']);
/** 深刻度文字列を有効な区分として絞る述語。 */
function isSeverity(value) {
    return typeof value === 'string' && severities.has(value);
}
const scope = 'approved-sbom-advisory-correlation';
const input = '/input/image.cdx.json';
const inputSha256 = process.env['TRIVY_ADVISORIES_SBOM_SHA256'];
const dbRepository = 'ghcr.io/aquasecurity/trivy-db';
const pinnedDbImage = process.env['TRIVY_ADVISORIES_DB_IMAGE'];
const hash = (bytes) => createHash('sha256').update(bytes).digest('hex');
const stat = statSync(input);
if (process.getuid === undefined || process.getuid() === 0 || !stat.isFile() || stat.size < 1 || stat.size > 4 * 1024 * 1024
    || (pinnedDbImage !== `${dbRepository}:2` && !/^ghcr\.io\/aquasecurity\/trivy-db@sha256:[a-f0-9]{64}$/.test(pinnedDbImage ?? ''))
    || hash(readFileSync(input)) !== inputSha256)
    throw new Error('Invalid approved Trivy inputs.');
async function registryJson(url, headers) {
    const init = { redirect: 'error', signal: AbortSignal.timeout(5000) };
    if (headers !== undefined)
        init.headers = headers;
    const response = await fetch(url, init);
    if (!response.ok || !response.body)
        throw new Error('Unable to read the official Trivy registry metadata.');
    const body = response.body;
    const chunks = [];
    let length = 0;
    for await (const chunk of body) {
        length += chunk.length;
        if (length > 16384)
            throw new Error('The official registry metadata exceeded its size limit.');
        chunks.push(chunk);
    }
    return { content: Buffer.concat(chunks), headers: response.headers };
}
async function resolveDbImage() {
    if (pinnedDbImage !== `${dbRepository}:2`) {
        if (pinnedDbImage === undefined)
            throw new Error('Invalid approved Trivy inputs.');
        return pinnedDbImage;
    }
    const { content: tokenJson } = await registryJson('https://ghcr.io/token?service=ghcr.io&scope=repository%3Aaquasecurity%2Ftrivy-db%3Apull');
    const tokenParsed = JSON.parse(tokenJson.toString('utf8'));
    const token = isRecord(tokenParsed) ? tokenParsed['token'] : undefined;
    if (typeof token !== 'string' || !/^[\w.+/=-]{1,8192}$/.test(token))
        throw new Error('Invalid Trivy registry token.');
    const { content, headers } = await registryJson('https://ghcr.io/v2/aquasecurity/trivy-db/manifests/2', {
        Authorization: `Bearer ${token}`, Accept: 'application/vnd.oci.image.manifest.v1+json',
    });
    const digest = `sha256:${hash(content)}`;
    const manifestParsed = JSON.parse(content.toString('utf8'));
    const manifest = isRecord(manifestParsed) ? manifestParsed : {};
    const schemaVersion = manifest['schemaVersion'];
    const artifactType = manifest['artifactType'];
    const layersValue = manifest['layers'];
    const layerValue = isUnknownArray(layersValue) && layersValue.length === 1 ? layersValue[0] : undefined;
    const layer = isRecord(layerValue) ? layerValue : undefined;
    const layerDigest = layer?.['digest'];
    const layerSize = layer?.['size'];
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
function trivy(cache, phase, args, timeout) {
    const result = spawnSync('/usr/local/bin/trivy', args, {
        env: { HOME: '/tmp', TRIVY_CACHE_DIR: cache }, timeout, maxBuffer: 16 * 1024 * 1024,
    });
    if (result.status !== 0) {
        const stderr = result.stderr.toString('utf8');
        const errorValue = result.error;
        const errorCode = errorValue !== undefined && 'code' in errorValue ? errorValue.code : undefined;
        const reason = /x509:|certificate signed by unknown authority/i.test(stderr) ? 'tls-verification'
            : /no space left on device/i.test(stderr) ? 'temporary-storage'
                : /too many requests|toomanyrequests/i.test(stderr) ? 'registry-rate-limit'
                    : /name unknown|manifest unknown|unauthorized|forbidden/i.test(stderr) ? 'registry-access'
                        : errorCode === 'ETIMEDOUT' ? 'timeout' : 'unknown';
        throw new Error(`Trivy ${phase} failed (${reason}, exit ${result.status === null ? 'none' : String(result.status)}, signal ${result.signal ?? 'none'}).`);
    }
    return result.stdout;
}
async function analyze(cache) {
    const start = performance.now();
    const dbImage = await resolveDbImage();
    trivy(cache, 'database download', ['image', '--download-db-only', '--db-repository', dbImage, '--no-progress',
        '--skip-version-check', '--disable-telemetry'], 70000);
    const metadataParsed = JSON.parse(readFileSync(`${cache}/db/metadata.json`, 'utf8'));
    const metadata = isRecord(metadataParsed) ? metadataParsed : {};
    const versionValue = metadata['Version'];
    const updatedAtValue = metadata['UpdatedAt'];
    const nextUpdateValue = metadata['NextUpdate'];
    const update = typeof updatedAtValue === 'string' ? Date.parse(updatedAtValue) : Number.NaN;
    const next = typeof nextUpdateValue === 'string' ? Date.parse(nextUpdateValue) : Number.NaN;
    const now = Date.now();
    if (versionValue !== 2 || !(update <= now && now < next && next - update <= 48 * 3600_000)) {
        throw new Error('The pinned advisory database is stale or invalid.');
    }
    const dbHash = createHash('sha256');
    const dbStream = createReadStream(`${cache}/db/trivy.db`);
    for await (const chunk of dbStream)
        dbHash.update(chunk);
    const dataParsed = JSON.parse(trivy(cache, 'SBOM correlation', ['sbom', '--skip-db-update', '--skip-java-db-update', '--offline-scan',
        '--skip-version-check', '--disable-telemetry', '--scanners', 'vuln', '--format', 'json', input], 40000).toString('utf8'));
    const data = isRecord(dataParsed) ? dataParsed : {};
    const resultsValue = data['Results'];
    if (data['SchemaVersion'] !== 2 || !isUnknownArray(resultsValue) || resultsValue.length === 0)
        throw new Error('Incomplete analysis.');
    const bySeverity = { UNKNOWN: 0, LOW: 0, MEDIUM: 0, HIGH: 0, CRITICAL: 0 };
    const cves = new Set();
    let findings = 0;
    for (const rowValue of resultsValue) {
        const row = isRecord(rowValue) ? rowValue : undefined;
        const vulnerabilitiesValue = row?.['Vulnerabilities'];
        if (vulnerabilitiesValue !== undefined && !isUnknownArray(vulnerabilitiesValue))
            throw new Error('Invalid findings.');
        const vulnerabilityList = isUnknownArray(vulnerabilitiesValue) ? vulnerabilitiesValue : [];
        for (const findingValue of vulnerabilityList) {
            const finding = isRecord(findingValue) ? findingValue : undefined;
            const vulnerabilityId = finding?.['VulnerabilityID'];
            const severityValue = finding?.['Severity'];
            if (finding === undefined || typeof vulnerabilityId !== 'string' || !isSeverity(severityValue)) {
                throw new Error('Invalid finding.');
            }
            bySeverity[severityValue] += 1;
            findings += 1;
            if (/^CVE-\d{4}-\d{4,10}$/.test(vulnerabilityId))
                cves.add(vulnerabilityId);
        }
    }
    return { scope, revision: process.env['K_REVISION'], inputSha256, dbImage, dbSha256: dbHash.digest('hex'),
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
    }
    finally {
        await rm(directory, { recursive: true, force: true });
    }
}
async function handleRequest(request, response) {
    if (request.method !== 'POST' || request.url !== '/approved-advisories') {
        response.writeHead(404).end();
        return;
    }
    try {
        if (!cached || Date.now() >= Date.parse(cached.dbNextUpdate)) {
            if (Date.now() < retryAt)
                throw new Error('Advisory refresh is cooling down.');
            pending ??= analyzeFresh().then(result => { cached = result; }).catch((error) => {
                retryAt = Date.now() + 60_000;
                throw error instanceof Error ? error : new Error('Advisory analysis failed.');
            }).finally(() => { pending = undefined; });
            await pending;
        }
        if (cached === undefined || Date.now() >= Date.parse(cached.dbNextUpdate))
            throw new Error('Expired advisory database.');
        response.writeHead(200, { 'content-type': 'application/json', 'cache-control': 'no-store' });
        response.end(JSON.stringify(cached));
    }
    catch (error) {
        console.error(error instanceof Error ? error.message : String(error));
        response.writeHead(503, { 'content-type': 'application/json', 'cache-control': 'no-store' });
        response.end(JSON.stringify({ scope, status: 'unverified' }));
    }
}
createServer((request, response) => {
    handleRequest(request, response).catch((error) => {
        console.error(error instanceof Error ? error.message : String(error));
    });
}).listen(Number(process.env['PORT'] ?? 8080), '0.0.0.0');
