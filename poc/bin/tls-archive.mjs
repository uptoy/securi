import { getOwnHost } from '../src/own-host.mjs';
// Local evidence parser. This module reads archived files and performs no network or process operations.
import { createHash, X509Certificate } from 'node:crypto';
import { constants, openSync, closeSync, fstatSync, readSync } from 'node:fs';
import { isIPv4 } from 'node:net';
import { basename, join } from 'node:path';
import { assessTestssl, tlsDetailChecks } from '../src/web-tls.mjs';

const INPUT_BYTES = 2 * 1024 * 1024;
const METADATA_BYTES = 64 * 1024;

export function readBounded(path, limit = INPUT_BYTES) {
  const fd = openSync(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
  try {
    const stat = fstatSync(fd);
    if (!stat.isFile() || stat.size > limit) throw new Error('Invalid offline evidence file.');
    const buffer = Buffer.allocUnsafe(stat.size + 1);
    let length = 0;
    while (length < buffer.length) {
      const count = readSync(fd, buffer, length, buffer.length - length);
      if (!count) break;
      length += count;
    }
    if (length !== stat.size) throw new Error('Offline evidence changed while reading.');
    return buffer.subarray(0, length);
  } finally {
    closeSync(fd);
  }
}

export function parseJson(bytes, label) {
  try {
    return JSON.parse(bytes.toString('utf8'));
  } catch {
    throw new Error(`${label}: invalid JSON.`);
  }
}

function archiveTime(runDir) {
  const name = basename(runDir);
  const match = new RegExp(`^tls-${getOwnHost().replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}_-(\\d{4})(\\d{2})(\\d{2})-(\\d{2})(\\d{2})(\\d{2})$`).exec(name);
  if (!match) throw new Error('The original dated TLS run directory is required.');
  const [, year, month, day, hour, minute, second] = match;
  const jst = `${year}-${month}-${day}T${hour}:${minute}:${second}`;
  const date = new Date(`${jst}+09:00`);
  if (!Number.isFinite(date.getTime()) || new Date(date.getTime() + 9 * 3_600_000).toISOString().slice(0, 19) !== jst) {
    throw new Error('TLS run directory has an invalid capture timestamp.');
  }
  return date;
}

function onlyToolEntry(rows, label) {
  const matching = Array.isArray(rows) ? rows.filter((row) => row?.label === label) : [];
  if (matching.length !== 1) throw new Error('TLS run metadata is missing or ambiguous.');
  return matching[0];
}

function captureBounds(runDir, endpoints, runDurationMs) {
  const log = readBounded(join(runDir, 'tool-logs', 'testssl.stdout')).toString('utf8');
  const marks = [...log.matchAll(/^\s*(Start|Done) (\d{4}-\d{2}-\d{2}) (\d{2}:\d{2}:\d{2}) \(UTC offset: ([+-]\d{2})(\d{2})\)[^\r\n]*?-->> (\d{1,3}(?:\.\d{1,3}){3}):443(?:\s|$)/gm)];
  if (marks.length !== 2 || marks[0][1] !== 'Start' || marks[1][1] !== 'Done'
      || marks.some((mark) => !endpoints.has(mark[6]))) throw new Error('TLS archive capture records are missing or inconsistent.');
  const [start, finish] = marks.map((mark) => new Date(`${mark[2]}T${mark[3]}${mark[4]}:${mark[5]}`));
  const scanDuration = finish.getTime() - start.getTime();
  const directoryDelay = start.getTime() - archiveTime(runDir).getTime();
  if (!Number.isFinite(scanDuration) || !Number.isFinite(directoryDelay) || scanDuration < 0
      || Math.abs(scanDuration - runDurationMs) > 15_000 || directoryDelay < 0 || directoryDelay > 60_000) {
    throw new Error('TLS archive timing disagrees with the original run records.');
  }
  return { start, finish };
}

function verifyArchivedLeaf(path, raw, observedAt) {
  let leaf;
  try {
    leaf = new X509Certificate(readBounded(path, METADATA_BYTES));
  } catch {
    throw new Error('The optional leaf is not a readable local X.509 certificate.');
  }
  const sha256 = createHash('sha256').update(leaf.raw).digest('hex');
  const fingerprints = raw.filter((entry) => entry.ip !== '/'
    && /^cert_fingerprintSHA256(?: <hostCert#\d{1,2}>)?$/.test(entry.id)
    && typeof entry.finding === 'string' && entry.finding.toLowerCase() === sha256);
  if (leaf.ca || !fingerprints.length) throw new Error('The certificate does not match a recorded leaf fingerprint.');
  const validFrom = leaf.validFromDate ?? new Date(leaf.validFrom);
  const validTo = leaf.validToDate ?? new Date(leaf.validTo);
  if (!Number.isFinite(validFrom.getTime()) || !Number.isFinite(validTo.getTime()) || validFrom > validTo) {
    throw new Error('The archived leaf certificate has an invalid validity interval.');
  }
  return {
    sha256,
    matchedArchiveEndpoints: [...new Set(fingerprints.map((entry) => entry.ip))].sort(),
    dnsSanMatches: Boolean(leaf.checkHost(getOwnHost(), { subject: 'never', partialWildcards: false })),
    validFrom: validFrom.toISOString(),
    validTo: validTo.toISOString(),
    validAtCapture: validFrom <= observedAt && observedAt <= validTo,
    scope: 'Leaf fingerprint, DNS SAN, and validity dates only; chain and revocation are not independently verified.',
  };
}

export function loadTlsArchive(runDir, expectedDigest, now = new Date(), { leafPath } = {}) {
  const bytes = readBounded(join(runDir, 'tool-outputs', 'testssl.json'));
  if (!/^[0-9a-f]{64}$/.test(expectedDigest)
      || createHash('sha256').update(bytes).digest('hex') !== expectedDigest) throw new Error('TLS archive SHA-256 mismatch.');
  const raw = parseJson(bytes, 'Saved TLS output');
  if (!Array.isArray(raw) || !raw.length || raw.length > 3000) throw new Error('Unexpected TLS archive shape.');
  const endpoints = new Set();
  for (const entry of raw) {
    if (String(entry?.port) !== '443' || typeof entry.ip !== 'string') throw new Error('Unexpected TLS archive scope.');
    if (entry.ip === '/') continue; // testssl emits tool-level metadata with no endpoint.
    const [host, ip, rest] = entry.ip.split('/');
    if (host !== getOwnHost() || !isIPv4(ip) || rest !== undefined) throw new Error('Unexpected TLS archive scope.');
    endpoints.add(ip);
  }
  const complete = raw.filter((entry) => entry.id === 'scanTime');
  if (!endpoints.size || complete.length !== 1 || complete[0].ip === '/') throw new Error('TLS archive lacks a complete target scan.');
  const timing = onlyToolEntry(parseJson(readBounded(join(runDir, 'timings.json'), METADATA_BYTES), 'TLS timing record'), 'testssl');
  if (timing.exitCode !== 0 || timing.timedOut !== false || !Number.isSafeInteger(timing.durationMs) || timing.durationMs < 1
      || !/^testssl\.sh [0-9][a-zA-Z0-9. -]{0,34}$/.test(timing.version ?? '')) {
    throw new Error('TLS archive records an unsuccessful or unidentified scan.');
  }
  const { egress } = onlyToolEntry(parseJson(readBounded(join(runDir, 'egress.json'), METADATA_BYTES), 'TLS egress record'), 'testssl');
  const required = new Set([...endpoints].map((ip) => ip + ':443'));
  const allowed = new Set([...required, ...[...endpoints].map((ip) => ip + ':80')]);
  if (!Array.isArray(egress) || egress.some((entry) => entry?.loopback !== false || !allowed.has(entry.remote))
      || [...required].some((remote) => !egress.some((entry) => entry.remote === remote))) {
    throw new Error('TLS archive egress does not match the recorded target.');
  }
  const { start, finish } = captureBounds(runDir, endpoints, timing.durationMs);
  const assessment = assessTestssl(raw, { host: getOwnHost(), scannedAt: start, now });
  if (finish > now || assessment.blocker || assessment.phoneOut || assessment.reasons?.length || assessment.scan !== 'completed') {
    throw new Error('TLS archive failed completed-scan, freshness or no-external-lookup validation.');
  }
  return {
    observedAt: start.toISOString(),
    completedAt: finish.toISOString(),
    assessedAt: now.toISOString(),
    sourceSha256: expectedDigest,
    checks: tlsDetailChecks(assessment, { version: timing.version }),
    ...(leafPath && { leaf: verifyArchivedLeaf(leafPath, raw, start) }),
  };
}

