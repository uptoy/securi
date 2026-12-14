// Carpathian の脅威フィード（マニフェストとプレーン IP 一覧）を検証し、
// IPv4 投影に変換する。実行時動作は従来の carpathian-projection.mjs と同一に保つ。
// node:crypto / node:net / node:buffer は @types/node の静的 import で受ける。
import { Buffer } from 'node:buffer';
import { createHash } from 'node:crypto';
import { isIP } from 'node:net';
import { isRecord } from './web-types.mjs';
const SOURCE = 'https://carpathian.ai/threat-intelligence';
const FEED_PATH = '/public/threat-intel/blocklist.txt';
const FEED_ORIGIN = 'https://api.carpathian.ai';
const LICENSE = 'CC BY 4.0';
const LICENSOR = 'Carpathian, LLC';
const MAX_AGE_MS = 2 * 60 * 60 * 1000;
export const MAX_MANIFEST_BYTES = 128 * 1024;
export const MAX_LIST_BYTES = 1024 * 1024;
const sha256 = (bytes) => createHash('sha256').update(bytes).digest('hex');
function generationTime(value, now) {
    // The provider displays generation times as UTC; the current wire value omits the suffix.
    if (typeof value !== 'string' || !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z?$/.test(value)) {
        throw new Error('Invalid Carpathian generation time.');
    }
    const utc = value.endsWith('Z') ? value : `${value}Z`;
    const time = Date.parse(utc);
    if (!Number.isFinite(time) || new Date(time).toISOString() !== utc.replace('Z', '.000Z')) {
        throw new Error('Invalid Carpathian generation time.');
    }
    if (time > now || now - time > MAX_AGE_MS)
        throw new Error('Carpathian generation time is outside the freshness window.');
    return time;
}
function uint(value) {
    return typeof value === 'number' && Number.isSafeInteger(value) && value > 0;
}
function parseBlocklist(manifest, bytes) {
    if (manifest.published !== true || manifest.license !== LICENSE || manifest.attribution !== LICENSOR) {
        throw new Error('Carpathian manifest publication, license, or attribution changed.');
    }
    const artifacts = Array.isArray(manifest.artifacts) ? manifest.artifacts : [];
    const records = artifacts.filter((artifact) => isRecord(artifact) && artifact['name'] === 'blocklist.txt');
    const record = records[0];
    if (records.length !== 1 || record === undefined || record['dataset'] !== 'ips' || record['url'] !== FEED_PATH || record['bytes'] !== bytes.length) {
        throw new Error('Carpathian manifest does not match the plain IP artifact.');
    }
    const lines = new TextDecoder('utf-8', { fatal: true }).decode(bytes).trimEnd().split(/\r?\n/);
    const firstAddress = lines.findIndex((line) => line !== '' && !line.startsWith('#'));
    const header = lines.slice(0, firstAddress);
    const count = manifest.datasets?.ips?.count;
    const generatedAtRaw = manifest.generated_at;
    if (firstAddress < 1 || !uint(count) || !header.includes(`# Source: ${SOURCE}`)
        || !header.includes(`# License: ${LICENSE}. Attribution: ${LICENSOR}`)
        || typeof generatedAtRaw !== 'string' || !header.includes(`# Generated: ${generatedAtRaw}`) || !header.includes(`# Entries: ${String(count)}`)) {
        throw new Error('Carpathian IP artifact header does not match the manifest.');
    }
    const addresses = lines.slice(firstAddress);
    const families = addresses.map((address) => isIP(address));
    if (addresses.length !== count || families.some((family) => family === 0) || new Set(addresses).size !== count) {
        throw new Error('Carpathian IP artifact count, format, or uniqueness is invalid.');
    }
    const ipv4 = addresses.filter((_, index) => families[index] === 4).sort();
    if (!ipv4.length)
        throw new Error('Carpathian IP artifact does not contain any IPv4 observations.');
    return { ipv4, excludedIpv6: addresses.length - ipv4.length };
}
export function projectCarpathian(manifestBytes, feedBytes, recordedHash, now = Date.now()) {
    if (!(manifestBytes instanceof Uint8Array) || !manifestBytes.length || manifestBytes.length > MAX_MANIFEST_BYTES
        || !(feedBytes instanceof Uint8Array) || !feedBytes.length || feedBytes.length > MAX_LIST_BYTES) {
        throw new Error('Expected bounded manifest and feed bytes.');
    }
    if (!Number.isFinite(now))
        throw new Error('Invalid Carpathian evaluation time.');
    if (sha256(feedBytes) !== recordedHash)
        throw new Error('Carpathian raw feed SHA-256 mismatch.');
    const parsedManifest = JSON.parse(Buffer.from(manifestBytes).toString('utf8'));
    const manifest = isRecord(parsedManifest) ? parsedManifest : {};
    const generatedAt = generationTime(manifest.generated_at, now);
    const { ipv4, excludedIpv6 } = parseBlocklist(manifest, feedBytes);
    return {
        format: 'carpathian-inbound-ipv4-v1',
        source: SOURCE,
        feed: FEED_ORIGIN + FEED_PATH,
        attribution: LICENSOR,
        license: LICENSE,
        licenseUrl: 'https://creativecommons.org/licenses/by/4.0/',
        changes: 'IPv4 addresses extracted and sorted; IPv6 addresses omitted.',
        generatedAt: new Date(generatedAt).toISOString(),
        expiresAt: new Date(generatedAt + MAX_AGE_MS).toISOString(),
        originSha256: recordedHash,
        manifestSha256: sha256(manifestBytes),
        excludedIpv6,
        ipv4,
    };
}
