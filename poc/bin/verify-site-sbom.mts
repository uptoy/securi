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

/** 検証済みの資産（URL と SHA-256 を確認済み。componentRefs は後段で検証する）。 */
interface SbomArtifact {
  readonly url: string;
  readonly sha256: string;
  readonly componentRefs: unknown;
}

/** SBOM コンポーネントへの対応（名前と版を確認済み）。 */
interface MappedComponent {
  readonly name: string;
  readonly version: string;
}

/** 資産ごとの照合結果。 */
export interface SiteSbomFinding {
  readonly asset: string;
  readonly status: 'not-observed' | 'matched' | 'digest-mismatch';
  readonly sha256?: string;
  readonly components?: readonly MappedComponent[];
}

async function readJson(path: string): Promise<{ data: unknown; digest: string }> {
  const file = await open(path, constants.O_RDONLY | constants.O_NONBLOCK);
  try {
    const info = await file.stat();
    if (!info.isFile() || info.size > MAX_FILE_BYTES) throw new Error('Invalid evidence file.');
    const bytes = Buffer.alloc(info.size + 1);
    const { bytesRead } = await file.read(bytes, 0, bytes.length, 0);
    if (bytesRead !== info.size) throw new Error('Evidence file changed while reading.');
    const evidence = bytes.subarray(0, bytesRead);
    const data: unknown = JSON.parse(evidence.toString('utf8'));
    return { data, digest: createHash('sha256').update(evidence).digest('hex') };
  } finally {
    await file.close();
  }
}

function utcMillis(value: unknown): number {
  if (typeof value !== 'string' || !ISO_TIMESTAMP.test(value)) return NaN;
  const millis = Date.parse(value);
  if (!Number.isFinite(millis) || new Date(millis).toISOString().slice(0, 19) !== value.slice(0, 19)) return NaN;
  return millis;
}

function indexFiles(rows: unknown, kind: string): Map<string, SbomArtifact> {
  if (!Array.isArray(rows) || rows.length === 0 || rows.length > 2000) throw new Error(`Invalid ${kind} inventory.`);
  const files = new Map<string, SbomArtifact>();
  for (const row of rows) {
    const rowValue: unknown = row;
    const rowRecord = isRecord(rowValue) ? rowValue : null;
    const urlValue: unknown = rowRecord?.['url'];
    const shaValue: unknown = rowRecord?.['sha256'];
    const url = typeof urlValue === 'string' && urlValue.length <= 2048 && URL.canParse(urlValue) ? new URL(urlValue) : null;
    if (url === null || rowRecord === null || urlValue !== url.href || url.origin !== 'https://' + url.hostname
        || url.username !== '' || url.password !== '' || url.hash !== '' || !getOwnHosts().includes(url.hostname)
        || !/\.m?js$/i.test(url.pathname) || typeof shaValue !== 'string'
        || !SHA256.test(shaValue) || files.has(url.href)) throw new Error(`Invalid or duplicate ${kind} asset.`);
    files.set(url.href, { url: url.href, sha256: shaValue, componentRefs: rowRecord['componentRefs'] });
  }
  return files;
}

function indexComponents(sbom: unknown): Map<string, Record<string, unknown>> {
  const sbomRecord = isRecord(sbom) ? sbom : null;
  const specVersion: unknown = sbomRecord?.['specVersion'];
  const componentsValue: unknown = sbomRecord?.['components'];
  if (sbomRecord?.['bomFormat'] !== 'CycloneDX' || typeof specVersion !== 'string' || !['1.5', '1.6', '1.7'].includes(specVersion)
      || !Array.isArray(componentsValue)) throw new Error('Expected a CycloneDX 1.5–1.7 JSON SBOM.');
  const components = new Map<string, Record<string, unknown>>();
  const stack: unknown[] = [];
  for (const entry of componentsValue) {
    const child: unknown = entry;
    stack.push(child);
  }
  while (stack.length > 0) {
    const component: unknown = stack.pop();
    const componentRecord = isRecord(component) ? component : null;
    const ref: unknown = componentRecord?.['bom-ref'];
    if (componentRecord === null
        || (ref !== undefined && (typeof ref !== 'string' || ref.length > 2048 || components.has(ref)))) {
      throw new Error('Invalid or duplicate BOM reference.');
    }
    if (typeof ref === 'string') components.set(ref, componentRecord);
    const children: unknown = componentRecord['components'];
    if (Array.isArray(children)) {
      for (const child of children) stack.push(child);
    }
  }
  return components;
}

export async function verifySiteSbom(attestationPath: string, sbomPath: string, observationPath: string) {
  const { data: deployment } = await readJson(attestationPath);
  const { data: sbom, digest: sbomDigest } = await readJson(sbomPath);
  const { data: observation } = await readJson(observationPath);
  const deploymentRecord = isRecord(deployment) ? deployment : null;
  const observationRecord = isRecord(observation) ? observation : null;
  const releaseId: unknown = deploymentRecord?.['releaseId'];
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
  const findings: SiteSbomFinding[] = [];
  for (const [url, artifact] of expected) {
    const refs: unknown = artifact.componentRefs;
    if (!Array.isArray(refs) || refs.length === 0 || new Set(refs).size !== refs.length) throw new Error('Invalid artifact attribution.');
    const mapped = refs.map((ref: unknown) => {
      const component = typeof ref === 'string' ? components.get(ref) : undefined;
      const name: unknown = component?.['name'];
      const version: unknown = component?.['version'];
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

function isMainModule(): boolean {
  const entry = process.argv[1];
  if (entry === undefined || entry === '') return false;
  let entryPath: string;
  try {
    entryPath = realpathSync(entry);
  } catch {
    entryPath = resolve(entry);
  }
  const modulePath = fileURLToPath(import.meta.url);
  let realModulePath = modulePath;
  try {
    realModulePath = realpathSync(modulePath);
  } catch {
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
  } else {
    try {
      const result = await verifySiteSbom(attestationPath, sbomPath, observationPath);
      console.log(JSON.stringify(result, null, 2));
      if (result.findings.some(({ status }) => status !== 'matched')) process.exitCode = 1;
    } catch {
      console.error('Unable to verify site SBOM evidence. Check the input format, digest, timestamps, and references.');
      process.exitCode = 2;
    }
  }
}
