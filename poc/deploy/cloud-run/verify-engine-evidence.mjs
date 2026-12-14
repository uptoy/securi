#!/usr/bin/env node
import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { createHash } from 'node:crypto';
import { lstat, readdir, readFile, realpath } from 'node:fs/promises';
import { join, relative } from 'node:path';
import { promisify } from 'node:util';

const run = promisify(execFile);
const SHA256 = /^[a-f0-9]{64}$/;
const DIGEST = /^sha256:[a-f0-9]{64}$/;
const STAGE_PATH = /^(?:(?:bin|src|demo|data)(?:\/[A-Za-z0-9][A-Za-z0-9_.-]*)+|node_modules\/valibot(?:\/[A-Za-z0-9][A-Za-z0-9_.-]*)+)$/;
const ENGINES = new Set([
  'release-feeds', 'tls-archive', 'retire', 'offline-report', 'ocsp-offline', 'crl-offline', 'trivy-config',
]);
const sha256 = bytes => createHash('sha256').update(bytes).digest('hex');

async function fileBytes(root, file, maximum) {
  const path = join(root, file);
  const stat = await lstat(path);
  if (!stat.isFile() || stat.size === 0 || stat.size > maximum || await realpath(path) !== path) {
    throw new Error(`Expected a bounded regular evidence file at ${file}.`);
  }
  return readFile(path);
}

async function json(root, file) {
  return JSON.parse(await fileBytes(root, file, 4 * 1024 * 1024));
}

async function verifyStage(stage, evidence) {
  const name = 'engine-manifest.json';
  const saved = await fileBytes(evidence, name, 512 * 1024);
  const current = await fileBytes(stage, name, 512 * 1024);
  if (!current.equals(saved)) throw new Error('Staging and saved manifests differ.');
  const entries = JSON.parse(current);
  if (!Array.isArray(entries) || entries.length === 0 || entries.length > 500) {
    throw new Error('Invalid staging manifest size.');
  }
  const expected = new Set([name]);
  for (const entry of entries) {
    if (!STAGE_PATH.test(entry.name) || !SHA256.test(entry.sha256) || !Number.isSafeInteger(entry.size)
        || expected.has(entry.name)) throw new Error('Invalid manifest entry.');
    const bytes = await fileBytes(stage, entry.name, 8 * 1024 * 1024);
    if (bytes.length !== entry.size || createHash('sha256').update(bytes).digest('hex') !== entry.sha256) {
      throw new Error(`Staged file does not match its recorded hash at ${entry.name}.`);
    }
    expected.add(entry.name);
  }
  const actual = new Set();
  for (const entry of await readdir(stage, { recursive: true, withFileTypes: true })) {
    if (entry.isDirectory()) continue;
    if (!entry.isFile()) throw new Error('Unexpected staged file type.');
    actual.add(relative(stage, join(entry.parentPath, entry.name)));
  }
  assert.deepEqual(actual, expected, 'Staging has missing or extra files.');
  return entries.length;
}

async function inspectImage(image) {
  try {
    const { stdout } = await run('docker', [
      'image', 'inspect', '--platform', 'linux/amd64',
      '--format', '{{json .Descriptor}}\n{{json .RootFS.Layers}}', image,
    ], { timeout: 5_000, maxBuffer: 64 * 1024 });
    const [rawDescriptor, layers] = stdout.trim().split('\n');
    const descriptor = JSON.parse(rawDescriptor);
    if (descriptor?.platform?.os !== 'linux' || descriptor.platform.architecture !== 'amd64'
        || !['application/vnd.oci.image.manifest.v1+json', 'application/vnd.docker.distribution.manifest.v2+json'].includes(descriptor.mediaType)
        || !DIGEST.test(descriptor.digest)) throw new Error('Unexpected image manifest descriptor.');
    return { digest: descriptor.digest, layers: JSON.parse(layers) };
  } catch {
    throw new Error('Could not read local Docker image metadata for linux/amd64.');
  }
}

async function verifySbom(evidence, layers) {
  const sbom = await json(evidence, 'engine.cdx.json');
  const metadata = sbom.metadata?.component;
  const diffIds = (metadata?.properties ?? [])
    .filter(({ name }) => name === 'aquasecurity:trivy:DiffID').map(({ value }) => value);
  // CycloneDX properties need not preserve the order of filesystem layers.
  if (sbom.bomFormat !== 'CycloneDX' || metadata?.type !== 'container'
      || !Array.isArray(sbom.components) || !sbom.components.length
      || !Array.isArray(layers) || !layers.length || !layers.every(layer => DIGEST.test(layer))
      || diffIds.length !== layers.length || [...diffIds].sort().join(',') !== [...layers].sort().join(',')) {
    throw new Error('CycloneDX filesystem layers do not match the local image.');
  }
  return sbom.components.length;
}

function verifyProfile(profile) {
  const { results } = profile;
  const rounds = Array.isArray(results) ? results.length / ENGINES.size : 0;
  if (profile.mode !== 'serial-local-offline' || !Number.isInteger(rounds) || rounds < 1 || rounds > 3) {
    throw new Error('Invalid offline profile mode or number of rounds.');
  }
  const remaining = new Set(ENGINES);
  for (let index = 0; index < results.length; index += rounds) {
    const engine = results[index]?.engine;
    if (!remaining.delete(engine)) throw new Error('Missing or repeated offline profile engine.');
    for (let round = 1; round <= rounds; round += 1) {
      const row = results[index + round - 1];
      if (row?.engine !== engine || row.case !== index / rounds + 1 || row.round !== round
          || row.outcome !== 'completed' || row.exitCode !== 0 || row.signal !== null
          || !Number.isFinite(row.wallMs) || row.wallMs <= 0) {
        throw new Error('Incomplete or out-of-sequence offline profile result.');
      }
    }
  }
  return results.length;
}

async function verifyReports(evidence, image, digest) {
  const measurementBytes = await fileBytes(evidence, 'measurement.json', 512 * 1024);
  const measurement = JSON.parse(measurementBytes);
  if (![image, digest].includes(measurement.image) || !Number.isFinite(measurement.durationMs)
      || measurement.durationMs <= 0) throw new Error('Invalid saved Web/CLI measurement.');
  const profileBytes = await fileBytes(evidence, 'serial-container-profile.json', 4 * 1024 * 1024);
  const offlineProfileRows = verifyProfile(JSON.parse(profileBytes));
  const html = await fileBytes(evidence, 'report.html', 4 * 1024 * 1024);
  const pdf = await fileBytes(evidence, 'report.pdf', 8 * 1024 * 1024);
  if (!/^\s*<!doctype html>/i.test(html.subarray(0, 100).toString()) || pdf.subarray(0, 5).toString() !== '%PDF-') {
    throw new Error('Saved HTML or PDF has an unexpected file signature.');
  }
  let measurementBinding = measurement.image === digest ? 'digest-without-receipt' : 'tag-only';
  let offlineProfileBinding = 'without-receipt-hash';
  if (measurement.receipt) {
    const receipt = measurement.receipt;
    const manifest = await fileBytes(evidence, 'engine-manifest.json', 512 * 1024);
    if (!SHA256.test(receipt.containerId ?? '') || receipt.imageManifestDigest !== digest
        || measurement.image !== digest || receipt.stageManifestSha256 !== sha256(manifest)
        || receipt.htmlSha256 !== sha256(html) || receipt.pdfSha256 !== sha256(pdf)) {
      throw new Error('Measurement receipt does not match the image, staging, and report bytes.');
    }
    if (Object.hasOwn(receipt, 'serialProfileSha256')) {
      if (receipt.serialProfileSha256 !== sha256(profileBytes)) {
        throw new Error('Measurement receipt does not match the serial profile bytes.');
      }
      offlineProfileBinding = 'receipt-hash-matches';
    }
    measurementBinding = 'receipt-fields-match';
  }
  return { offlineProfileRows, offlineProfileBinding, measurementBinding, measurementSha256: sha256(measurementBytes) };
}

async function main() {
  const [image, expectedDigest, stageInput, evidenceInput, flag, recordedMeasurement, ...extra] = process.argv.slice(2);
  if (!/^[A-Za-z0-9][A-Za-z0-9.:/@_-]{0,255}$/.test(image ?? '') || !DIGEST.test(expectedDigest)
      || !stageInput || !evidenceInput || extra.length || (flag && flag !== '--require-bound-measurement')
      || (recordedMeasurement && !SHA256.test(recordedMeasurement))) {
    throw new Error('Usage: verify-engine-evidence.mjs <local-image> <amd64-manifest-digest> <stage-directory> <evidence-directory> [--require-bound-measurement <independently-recorded-sha256>]');
  }
  const [stage, evidence, metadata] = await Promise.all([realpath(stageInput), realpath(evidenceInput), inspectImage(image)]);
  if (metadata.digest !== expectedDigest) throw new Error('Local linux/amd64 image digest does not match the release candidate.');
  const [stagedFiles, sbomComponents, reports] = await Promise.all([
    verifyStage(stage, evidence), verifySbom(evidence, metadata.layers), verifyReports(evidence, image, expectedDigest),
  ]);
  console.log(JSON.stringify({
    scope: 'local-evidence-only',
    image, manifestDigest: expectedDigest, stagedFiles,
    filesystemLayers: metadata.layers.length, sbomComponents, ...reports, cloudRuntime: 'unverified',
  }));
  if (flag && (reports.measurementBinding !== 'receipt-fields-match'
      || !recordedMeasurement || recordedMeasurement !== reports.measurementSha256)) {
    console.error('Release evidence hold: contemporaneous immutable measurement receipt is missing.');
    process.exitCode = 1;
  }
}

main().catch(error => {
  console.error(error.message);
  process.exitCode = 1;
});
