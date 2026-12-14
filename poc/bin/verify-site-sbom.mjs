// Offline join of trusted build attribution and separately captured served JS.
import { createHash } from 'node:crypto';
import { constants, realpathSync } from 'node:fs';
import { open } from 'node:fs/promises';
import { resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { getOwnHosts } from '../src/policy.mjs';

const MAX_FILE_BYTES = 8 * 1024 * 1024;
const SHA256 = /^[a-f0-9]{64}$/;
const ISO_TIMESTAMP = /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,3})?Z$/;
const LABEL = /^[A-Za-z0-9_.@/+~:-]{1,256}$/;
const SCHEMA = 'aigent-site-sbom/1';

async function readJson(path) {
  const file = await open(path, constants.O_RDONLY | constants.O_NONBLOCK);
  try {
    const info = await file.stat();
    if (!info.isFile() || info.size > MAX_FILE_BYTES) throw new Error('Invalid evidence file.');
    const bytes = Buffer.alloc(info.size + 1);
    const { bytesRead } = await file.read(bytes, 0, bytes.length, 0);
    if (bytesRead !== info.size) throw new Error('Evidence file changed while reading.');
    const evidence = bytes.subarray(0, bytesRead);
    return { data: JSON.parse(evidence.toString('utf8')), digest: createHash('sha256').update(evidence).digest('hex') };
  } finally {
    await file.close();
  }
}

function utcMillis(value) {
  if (typeof value !== 'string' || !ISO_TIMESTAMP.test(value)) return NaN;
  const millis = Date.parse(value);
  if (!Number.isFinite(millis) || new Date(millis).toISOString().slice(0, 19) !== value.slice(0, 19)) return NaN;
  return millis;
}

function indexFiles(rows, kind) {
  if (!Array.isArray(rows) || rows.length === 0 || rows.length > 2000) throw new Error(`Invalid ${kind} inventory.`);
  const files = new Map();
  for (const row of rows) {
    const url = typeof row?.url === 'string' && row.url.length <= 2048 && URL.canParse(row.url) ? new URL(row.url) : null;
    if (!url || row.url !== url.href || url.origin !== 'https://' + url.hostname
        || url.username || url.password || url.hash || !getOwnHosts().includes(url.hostname)
        || !/\.m?js$/i.test(url.pathname) || typeof row.sha256 !== 'string'
        || !SHA256.test(row.sha256) || files.has(row.url)) throw new Error(`Invalid or duplicate ${kind} asset.`);
    files.set(row.url, row);
  }
  return files;
}

function indexComponents(sbom) {
  if (sbom?.bomFormat !== 'CycloneDX' || !['1.5', '1.6', '1.7'].includes(sbom.specVersion)
      || !Array.isArray(sbom.components)) throw new Error('Expected a CycloneDX 1.5–1.7 JSON SBOM.');
  const components = new Map();
  const stack = [...sbom.components];
  while (stack.length) {
    const component = stack.pop();
    const ref = component?.['bom-ref'];
    if (!component || typeof component !== 'object' || Array.isArray(component)
        || (ref !== undefined && (typeof ref !== 'string' || ref.length > 2048 || components.has(ref)))) {
      throw new Error('Invalid or duplicate BOM reference.');
    }
    if (ref !== undefined) components.set(ref, component);
    if (Array.isArray(component.components)) {
      for (const child of component.components) stack.push(child);
    }
  }
  return components;
}

export async function verifySiteSbom(attestationPath, sbomPath, observationPath) {
  const { data: deployment } = await readJson(attestationPath);
  const { data: sbom, digest: sbomDigest } = await readJson(sbomPath);
  const { data: observation } = await readJson(observationPath);
  const deployedAt = utcMillis(deployment?.deployedAt);
  const observedAt = utcMillis(observation?.observedAt);
  if (deployment?.schema !== SCHEMA || typeof deployment.releaseId !== 'string' || !LABEL.test(deployment.releaseId)
      || deployment.sbomSha256 !== sbomDigest || observation?.schema !== SCHEMA
      || !Number.isFinite(deployedAt) || !Number.isFinite(observedAt) || observedAt < deployedAt) {
    throw new Error('Invalid deployment provenance, SBOM digest, or capture date.');
  }
  const expected = indexFiles(deployment.artifacts, 'deployment');
  const served = indexFiles(observation.artifacts, 'observation');
  const components = indexComponents(sbom);
  const findings = [];
  for (const [url, artifact] of expected) {
    const refs = artifact.componentRefs;
    if (!Array.isArray(refs) || !refs.length || new Set(refs).size !== refs.length) throw new Error('Invalid artifact attribution.');
    const mapped = refs.map(ref => {
      const component = components.get(ref);
      if (!component || typeof component.name !== 'string' || !LABEL.test(component.name)
          || typeof component.version !== 'string' || !LABEL.test(component.version)) {
        throw new Error('Artifact refers to an unknown or unversioned component.');
      }
      return { name: component.name, version: component.version };
    });
    const capture = served.get(url);
    const status = capture === undefined ? 'not-observed' : capture.sha256 === artifact.sha256 ? 'matched' : 'digest-mismatch';
    const { origin, pathname } = new URL(url);
    findings.push({ asset: origin + pathname, status, ...(status === 'matched' && { sha256: artifact.sha256, components: mapped }) });
  }
  return {
    releaseId: deployment.releaseId,
    observedAt: observation.observedAt,
    sbomSha256: sbomDigest,
    findings,
    observationsWithoutAttribution: [...served.keys()].filter(url => !expected.has(url)).length,
  };
}

function isMainModule() {
  if (!process.argv[1]) return false;
  let entryPath;
  try {
    entryPath = realpathSync(process.argv[1]);
  } catch {
    entryPath = resolve(process.argv[1]);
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
  if (args.length !== 3) {
    console.error('Usage: node bin/verify-site-sbom.mjs <deployment.json> <bom.cdx.json> <observation.json>');
    process.exitCode = 2;
  } else {
    try {
      const result = await verifySiteSbom(...args);
      console.log(JSON.stringify(result, null, 2));
      if (result.findings.some(({ status }) => status !== 'matched')) process.exitCode = 1;
    } catch {
      console.error('Unable to verify site SBOM evidence. Check the input format, digest, timestamps, and references.');
      process.exitCode = 2;
    }
  }
}
