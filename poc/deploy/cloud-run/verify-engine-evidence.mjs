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
const sha256 = (bytes) => createHash('sha256').update(bytes).digest('hex');
function isRecord(value) {
    return typeof value === 'object' && value !== null && !Array.isArray(value);
}
function isUnknownArray(value) {
    return Array.isArray(value);
}
function isStageManifestEntry(value) {
    return isRecord(value) && typeof value['name'] === 'string' && typeof value['sha256'] === 'string' && typeof value['size'] === 'number';
}
function isImageDescriptor(value) {
    if (!isRecord(value) || !isRecord(value['platform']))
        return false;
    const platform = value['platform'];
    return typeof platform['os'] === 'string' && typeof platform['architecture'] === 'string'
        && typeof value['mediaType'] === 'string' && typeof value['digest'] === 'string';
}
async function fileBytes(root, file, maximum) {
    const path = join(root, file);
    const stat = await lstat(path);
    if (!stat.isFile() || stat.size === 0 || stat.size > maximum || await realpath(path) !== path) {
        throw new Error(`Expected a bounded regular evidence file at ${file}.`);
    }
    return readFile(path);
}
async function json(root, file) {
    return JSON.parse((await fileBytes(root, file, 4 * 1024 * 1024)).toString());
}
async function verifyStage(stage, evidence) {
    const name = 'engine-manifest.json';
    const saved = await fileBytes(evidence, name, 512 * 1024);
    const current = await fileBytes(stage, name, 512 * 1024);
    if (!current.equals(saved))
        throw new Error('Staging and saved manifests differ.');
    const entries = JSON.parse(current.toString());
    if (!isUnknownArray(entries) || entries.length === 0 || entries.length > 500) {
        throw new Error('Invalid staging manifest size.');
    }
    const expected = new Set([name]);
    for (const entry of entries) {
        if (!isStageManifestEntry(entry) || !STAGE_PATH.test(entry.name) || !SHA256.test(entry.sha256) || !Number.isSafeInteger(entry.size)
            || expected.has(entry.name))
            throw new Error('Invalid manifest entry.');
        const bytes = await fileBytes(stage, entry.name, 8 * 1024 * 1024);
        if (bytes.length !== entry.size || createHash('sha256').update(bytes).digest('hex') !== entry.sha256) {
            throw new Error(`Staged file does not match its recorded hash at ${entry.name}.`);
        }
        expected.add(entry.name);
    }
    const actual = new Set();
    for (const entry of await readdir(stage, { recursive: true, withFileTypes: true })) {
        if (entry.isDirectory())
            continue;
        if (!entry.isFile())
            throw new Error('Unexpected staged file type.');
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
        if (rawDescriptor === undefined || layers === undefined) {
            throw new Error('Unexpected image manifest descriptor.');
        }
        const descriptorParsed = JSON.parse(rawDescriptor);
        if (!isImageDescriptor(descriptorParsed) || descriptorParsed.platform.os !== 'linux' || descriptorParsed.platform.architecture !== 'amd64'
            || !['application/vnd.oci.image.manifest.v1+json', 'application/vnd.docker.distribution.manifest.v2+json'].includes(descriptorParsed.mediaType)
            || !DIGEST.test(descriptorParsed.digest))
            throw new Error('Unexpected image manifest descriptor.');
        const layersParsed = JSON.parse(layers);
        return { digest: descriptorParsed.digest, layers: layersParsed };
    }
    catch {
        throw new Error('Could not read local Docker image metadata for linux/amd64.');
    }
}
async function verifySbom(evidence, layers) {
    const sbom = await json(evidence, 'engine.cdx.json');
    const sbomRecord = isRecord(sbom) ? sbom : undefined;
    const metadataValue = sbomRecord?.['metadata'];
    const metadata = isRecord(metadataValue) ? metadataValue : undefined;
    const componentValue = metadata?.['component'];
    const component = isRecord(componentValue) ? componentValue : undefined;
    const propertiesValue = component?.['properties'];
    const diffIds = [];
    if (isUnknownArray(propertiesValue)) {
        for (const property of propertiesValue) {
            if (isRecord(property) && property['name'] === 'aquasecurity:trivy:DiffID')
                diffIds.push(property['value']);
        }
    }
    // CycloneDX properties need not preserve the order of filesystem layers.
    const componentsValue = sbomRecord?.['components'];
    if (sbomRecord?.['bomFormat'] !== 'CycloneDX' || component?.['type'] !== 'container'
        || !isUnknownArray(componentsValue) || componentsValue.length === 0
        || !isUnknownArray(layers) || layers.length === 0 || !layers.every((layer) => typeof layer === 'string' && DIGEST.test(layer))
        || diffIds.length !== layers.length || [...diffIds].sort().join(',') !== [...layers].sort().join(',')) {
        throw new Error('CycloneDX filesystem layers do not match the local image.');
    }
    return componentsValue.length;
}
function verifyProfile(profile) {
    const profileRecord = isRecord(profile) ? profile : undefined;
    const resultsValue = profileRecord?.['results'];
    if (!isUnknownArray(resultsValue)) {
        throw new Error('Invalid offline profile mode or number of rounds.');
    }
    const results = resultsValue;
    const rounds = results.length / ENGINES.size;
    if (profileRecord?.['mode'] !== 'serial-local-offline' || !Number.isInteger(rounds) || rounds < 1 || rounds > 3) {
        throw new Error('Invalid offline profile mode or number of rounds.');
    }
    const remaining = new Set(ENGINES);
    for (let index = 0; index < results.length; index += rounds) {
        const firstRow = results[index];
        const engineValue = isRecord(firstRow) ? firstRow['engine'] : undefined;
        if (typeof engineValue !== 'string' || !remaining.delete(engineValue))
            throw new Error('Missing or repeated offline profile engine.');
        for (let round = 1; round <= rounds; round += 1) {
            const rowValue = results[index + round - 1];
            const row = isRecord(rowValue) ? rowValue : undefined;
            const wallMs = row?.['wallMs'];
            if (row?.['engine'] !== engineValue || row['case'] !== index / rounds + 1 || row['round'] !== round
                || row['outcome'] !== 'completed' || row['exitCode'] !== 0 || row['signal'] !== null
                || typeof wallMs !== 'number' || !Number.isFinite(wallMs) || wallMs <= 0) {
                throw new Error('Incomplete or out-of-sequence offline profile result.');
            }
        }
    }
    return results.length;
}
async function verifyReports(evidence, image, digest) {
    const measurementBytes = await fileBytes(evidence, 'measurement.json', 512 * 1024);
    const measurementParsed = JSON.parse(measurementBytes.toString());
    const measurement = isRecord(measurementParsed) ? measurementParsed : undefined;
    const measurementImage = measurement?.['image'];
    const durationMs = measurement?.['durationMs'];
    if ((measurementImage !== image && measurementImage !== digest) || typeof durationMs !== 'number'
        || !Number.isFinite(durationMs) || durationMs <= 0)
        throw new Error('Invalid saved Web/CLI measurement.');
    const profileBytes = await fileBytes(evidence, 'serial-container-profile.json', 4 * 1024 * 1024);
    const profileParsed = JSON.parse(profileBytes.toString());
    const offlineProfileRows = verifyProfile(profileParsed);
    const html = await fileBytes(evidence, 'report.html', 4 * 1024 * 1024);
    const pdf = await fileBytes(evidence, 'report.pdf', 8 * 1024 * 1024);
    if (!/^\s*<!doctype html>/i.test(html.subarray(0, 100).toString()) || pdf.subarray(0, 5).toString() !== '%PDF-') {
        throw new Error('Saved HTML or PDF has an unexpected file signature.');
    }
    let measurementBinding = measurementImage === digest ? 'digest-without-receipt' : 'tag-only';
    let offlineProfileBinding = 'without-receipt-hash';
    const receiptValue = measurement?.['receipt'];
    if (receiptValue !== undefined && receiptValue !== null && receiptValue !== false && receiptValue !== 0 && receiptValue !== '') {
        const receipt = isRecord(receiptValue) ? receiptValue : undefined;
        const manifest = await fileBytes(evidence, 'engine-manifest.json', 512 * 1024);
        const containerId = receipt?.['containerId'];
        if (typeof containerId !== 'string' || !SHA256.test(containerId) || receipt?.['imageManifestDigest'] !== digest
            || measurementImage !== digest || receipt['stageManifestSha256'] !== sha256(manifest)
            || receipt['htmlSha256'] !== sha256(html) || receipt['pdfSha256'] !== sha256(pdf)) {
            throw new Error('Measurement receipt does not match the image, staging, and report bytes.');
        }
        if (Object.hasOwn(receipt, 'serialProfileSha256')) {
            if (receipt['serialProfileSha256'] !== sha256(profileBytes)) {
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
    if (image === undefined || !/^[A-Za-z0-9][A-Za-z0-9.:/@_-]{0,255}$/.test(image) || expectedDigest === undefined || !DIGEST.test(expectedDigest)
        || stageInput === undefined || stageInput === '' || evidenceInput === undefined || evidenceInput === ''
        || extra.length !== 0 || (flag !== undefined && flag !== '' && flag !== '--require-bound-measurement')
        || (recordedMeasurement !== undefined && recordedMeasurement !== '' && !SHA256.test(recordedMeasurement))) {
        throw new Error('Usage: verify-engine-evidence.mjs <local-image> <amd64-manifest-digest> <stage-directory> <evidence-directory> [--require-bound-measurement <independently-recorded-sha256>]');
    }
    const [stage, evidence, metadata] = await Promise.all([realpath(stageInput), realpath(evidenceInput), inspectImage(image)]);
    if (metadata.digest !== expectedDigest)
        throw new Error('Local linux/amd64 image digest does not match the release candidate.');
    const [stagedFiles, sbomComponents, reports] = await Promise.all([
        verifyStage(stage, evidence), verifySbom(evidence, metadata.layers), verifyReports(evidence, image, expectedDigest),
    ]);
    console.log(JSON.stringify({
        scope: 'local-evidence-only',
        image, manifestDigest: expectedDigest, stagedFiles,
        filesystemLayers: isUnknownArray(metadata.layers) ? metadata.layers.length : 0, sbomComponents, ...reports, cloudRuntime: 'unverified',
    }));
    if (flag !== undefined && flag !== '' && (reports.measurementBinding !== 'receipt-fields-match'
        || recordedMeasurement === undefined || recordedMeasurement === '' || recordedMeasurement !== reports.measurementSha256)) {
        console.error('Release evidence hold: contemporaneous immutable measurement receipt is missing.');
        process.exitCode = 1;
    }
}
void main().catch((error) => {
    console.error(error instanceof Error ? error.message : String(error));
    process.exitCode = 1;
});
