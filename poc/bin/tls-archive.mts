import { getOwnHost } from '../src/own-host.mjs';
// Local evidence parser. This module reads archived files and performs no network or process operations.
import { createHash, X509Certificate } from 'node:crypto';
import { constants, openSync, closeSync, fstatSync, readSync } from 'node:fs';
import { isIPv4 } from 'node:net';
import { basename, join } from 'node:path';
import { assessTestssl, tlsDetailChecks } from '../src/web-tls.mjs';
import { isRecord } from '../src/web-types.mjs';
import type { WebCheck } from '../src/web-types.mjs';

const INPUT_BYTES = 2 * 1024 * 1024;
const METADATA_BYTES = 64 * 1024;

export interface ArchivedLeaf {
  readonly sha256: string;
  readonly matchedArchiveEndpoints: string[];
  readonly dnsSanMatches: boolean;
  readonly validFrom: string;
  readonly validTo: string;
  readonly validAtCapture: boolean;
  readonly scope: string;
}

export interface TlsArchive {
  readonly observedAt: string;
  readonly completedAt: string;
  readonly assessedAt: string;
  readonly sourceSha256: string;
  readonly checks: WebCheck[];
  readonly leaf?: ArchivedLeaf;
}

export function readBounded(path: string, limit: number = INPUT_BYTES): Buffer {
  const fd = openSync(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
  try {
    const stat = fstatSync(fd);
    if (!stat.isFile() || stat.size > limit) throw new Error('Invalid offline evidence file.');
    const buffer = Buffer.allocUnsafe(stat.size + 1);
    let length = 0;
    while (length < buffer.length) {
      const count = readSync(fd, buffer, length, buffer.length - length, null);
      if (count === 0) break;
      length += count;
    }
    if (length !== stat.size) throw new Error('Offline evidence changed while reading.');
    return buffer.subarray(0, length);
  } finally {
    closeSync(fd);
  }
}

export function parseJson(bytes: Buffer, label: string): unknown {
  try {
    return JSON.parse(bytes.toString('utf8'));
  } catch {
    throw new Error(`${label}: invalid JSON.`);
  }
}

function archiveTime(runDir: string): Date {
  const name = basename(runDir);
  const match = new RegExp(`^tls-${getOwnHost().replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}_-(\\d{4})(\\d{2})(\\d{2})-(\\d{2})(\\d{2})(\\d{2})$`).exec(name);
  if (match === null) throw new Error('The original dated TLS run directory is required.');
  const [, year, month, day, hour, minute, second] = match;
  if (year === undefined || month === undefined || day === undefined || hour === undefined || minute === undefined || second === undefined) {
    throw new Error('The original dated TLS run directory is required.');
  }
  const jst = `${year}-${month}-${day}T${hour}:${minute}:${second}`;
  const date = new Date(`${jst}+09:00`);
  if (!Number.isFinite(date.getTime()) || new Date(date.getTime() + 9 * 3_600_000).toISOString().slice(0, 19) !== jst) {
    throw new Error('TLS run directory has an invalid capture timestamp.');
  }
  return date;
}

function onlyToolEntry(rows: unknown, label: string): unknown {
  const matching: unknown[] = Array.isArray(rows)
    ? rows.filter((row: unknown): boolean => isRecord(row) && row['label'] === label)
    : [];
  if (matching.length !== 1) throw new Error('TLS run metadata is missing or ambiguous.');
  return matching[0];
}

function captureBounds(runDir: string, endpoints: ReadonlySet<string>, runDurationMs: number): { start: Date; finish: Date } {
  const log = readBounded(join(runDir, 'tool-logs', 'testssl.stdout')).toString('utf8');
  const marks: RegExpMatchArray[] = [...log.matchAll(/^\s*(Start|Done) (\d{4}-\d{2}-\d{2}) (\d{2}:\d{2}:\d{2}) \(UTC offset: ([+-]\d{2})(\d{2})\)[^\r\n]*?-->> (\d{1,3}(?:\.\d{1,3}){3}):443(?:\s|$)/gm)];
  const first: RegExpMatchArray | undefined = marks[0];
  const last: RegExpMatchArray | undefined = marks[1];
  if (marks.length !== 2 || first === undefined || last === undefined || first[1] !== 'Start' || last[1] !== 'Done'
      || marks.some((mark: RegExpMatchArray): boolean => {
        const ip: unknown = mark[6];
        return typeof ip !== 'string' || !endpoints.has(ip);
      })) throw new Error('TLS archive capture records are missing or inconsistent.');
  const toDate = (mark: RegExpMatchArray): Date => {
    const datePart: unknown = mark[2];
    const timePart: unknown = mark[3];
    const sign: unknown = mark[4];
    const offset: unknown = mark[5];
    if (typeof datePart !== 'string' || typeof timePart !== 'string' || typeof sign !== 'string' || typeof offset !== 'string') {
      throw new Error('TLS archive capture records are missing or inconsistent.');
    }
    return new Date(`${datePart}T${timePart}${sign}:${offset}`);
  };
  const start = toDate(first);
  const finish = toDate(last);
  const scanDuration = finish.getTime() - start.getTime();
  const directoryDelay = start.getTime() - archiveTime(runDir).getTime();
  if (!Number.isFinite(scanDuration) || !Number.isFinite(directoryDelay) || scanDuration < 0
      || Math.abs(scanDuration - runDurationMs) > 15_000 || directoryDelay < 0 || directoryDelay > 60_000) {
    throw new Error('TLS archive timing disagrees with the original run records.');
  }
  return { start, finish };
}

function verifyArchivedLeaf(path: string, raw: readonly unknown[], observedAt: Date): ArchivedLeaf {
  let leaf: X509Certificate;
  try {
    leaf = new X509Certificate(readBounded(path, METADATA_BYTES));
  } catch {
    throw new Error('The optional leaf is not a readable local X.509 certificate.');
  }
  const sha256 = createHash('sha256').update(leaf.raw).digest('hex');
  const fingerprints: Record<string, unknown>[] = [];
  for (const entry of raw) {
    if (!isRecord(entry)) continue;
    const ip: unknown = entry['ip'];
    const id: unknown = entry['id'];
    const finding: unknown = entry['finding'];
    if (typeof ip === 'string' && ip !== '/'
      && typeof id === 'string' && /^cert_fingerprintSHA256(?: <hostCert#\d{1,2}>)?$/.test(id)
      && typeof finding === 'string' && finding.toLowerCase() === sha256) {
      fingerprints.push(entry);
    }
  }
  if (leaf.ca || fingerprints.length === 0) throw new Error('The certificate does not match a recorded leaf fingerprint.');
  const validFromDate: unknown = leaf.validFromDate;
  const validToDate: unknown = leaf.validToDate;
  const validFrom = validFromDate instanceof Date ? validFromDate : new Date(leaf.validFrom);
  const validTo = validToDate instanceof Date ? validToDate : new Date(leaf.validTo);
  if (!Number.isFinite(validFrom.getTime()) || !Number.isFinite(validTo.getTime()) || validFrom > validTo) {
    throw new Error('The archived leaf certificate has an invalid validity interval.');
  }
  return {
    sha256,
    matchedArchiveEndpoints: [...new Set(fingerprints.map((entry: Record<string, unknown>): string => {
      const ip: unknown = entry['ip'];
      return typeof ip === 'string' ? ip : '';
    }))].sort(),
    dnsSanMatches: Boolean(leaf.checkHost(getOwnHost(), { subject: 'never', partialWildcards: false })),
    validFrom: validFrom.toISOString(),
    validTo: validTo.toISOString(),
    validAtCapture: validFrom <= observedAt && observedAt <= validTo,
    scope: 'Leaf fingerprint, DNS SAN, and validity dates only; chain and revocation are not independently verified.',
  };
}

export function loadTlsArchive(
  runDir: string,
  expectedDigest: string,
  now: Date = new Date(),
  { leafPath }: { readonly leafPath?: string | undefined } = {},
): TlsArchive {
  const bytes = readBounded(join(runDir, 'tool-outputs', 'testssl.json'));
  if (!/^[0-9a-f]{64}$/.test(expectedDigest)
      || createHash('sha256').update(bytes).digest('hex') !== expectedDigest) throw new Error('TLS archive SHA-256 mismatch.');
  const rawValue: unknown = parseJson(bytes, 'Saved TLS output');
  if (!Array.isArray(rawValue) || rawValue.length === 0 || rawValue.length > 3000) throw new Error('Unexpected TLS archive shape.');
  const raw: readonly unknown[] = rawValue;
  const endpoints = new Set<string>();
  for (const entry of raw) {
    const port: unknown = isRecord(entry) ? entry['port'] : undefined;
    const ipValue: unknown = isRecord(entry) ? entry['ip'] : undefined;
    if (String(port) !== '443' || typeof ipValue !== 'string') throw new Error('Unexpected TLS archive scope.');
    if (ipValue === '/') continue; // testssl emits tool-level metadata with no endpoint.
    const [host, ip, rest] = ipValue.split('/');
    if (host !== getOwnHost() || ip === undefined || !isIPv4(ip) || rest !== undefined) throw new Error('Unexpected TLS archive scope.');
    endpoints.add(ip);
  }
  const complete: Record<string, unknown>[] = [];
  for (const entry of raw) {
    if (isRecord(entry) && entry['id'] === 'scanTime') complete.push(entry);
  }
  const firstComplete: Record<string, unknown> | undefined = complete[0];
  if (endpoints.size === 0 || complete.length !== 1 || firstComplete === undefined || firstComplete['ip'] === '/') throw new Error('TLS archive lacks a complete target scan.');
  const timingValue: unknown = onlyToolEntry(parseJson(readBounded(join(runDir, 'timings.json'), METADATA_BYTES), 'TLS timing record'), 'testssl');
  if (!isRecord(timingValue)) throw new Error('TLS archive records an unsuccessful or unidentified scan.');
  const exitCode: unknown = timingValue['exitCode'];
  const timedOut: unknown = timingValue['timedOut'];
  const durationMs: unknown = timingValue['durationMs'];
  const version: unknown = timingValue['version'];
  if (exitCode !== 0 || timedOut !== false || typeof durationMs !== 'number' || !Number.isSafeInteger(durationMs) || durationMs < 1
      || typeof version !== 'string' || !/^testssl\.sh [0-9][a-zA-Z0-9. -]{0,34}$/.test(version)) {
    throw new Error('TLS archive records an unsuccessful or unidentified scan.');
  }
  const egressRecordValue: unknown = onlyToolEntry(parseJson(readBounded(join(runDir, 'egress.json'), METADATA_BYTES), 'TLS egress record'), 'testssl');
  if (!isRecord(egressRecordValue)) throw new Error('TLS archive egress does not match the recorded target.');
  const egressValue: unknown = egressRecordValue['egress'];
  if (!Array.isArray(egressValue)) throw new Error('TLS archive egress does not match the recorded target.');
  const egress: readonly unknown[] = egressValue;
  const required = new Set([...endpoints].map((ip: string): string => ip + ':443'));
  const allowed = new Set([...required, ...[...endpoints].map((ip: string): string => ip + ':80')]);
  if (egress.some((entry: unknown): boolean => {
        if (!isRecord(entry)) return true;
        const remote: unknown = entry['remote'];
        return entry['loopback'] !== false || typeof remote !== 'string' || !allowed.has(remote);
      })
      || [...required].some((remote: string): boolean => !egress.some((entry: unknown): boolean => isRecord(entry) && entry['remote'] === remote))) {
    throw new Error('TLS archive egress does not match the recorded target.');
  }
  const { start, finish } = captureBounds(runDir, endpoints, durationMs);
  const assessment = assessTestssl(raw, { host: getOwnHost(), scannedAt: start, now });
  if (finish > now || assessment.blocker !== null || assessment.phoneOut || assessment.reasons.length !== 0 || assessment.scan !== 'completed') {
    throw new Error('TLS archive failed completed-scan, freshness or no-external-lookup validation.');
  }
  return {
    observedAt: start.toISOString(),
    completedAt: finish.toISOString(),
    assessedAt: now.toISOString(),
    sourceSha256: expectedDigest,
    checks: tlsDetailChecks(assessment, { version }),
    ...(leafPath !== undefined && leafPath.length !== 0 ? { leaf: verifyArchivedLeaf(leafPath, raw, start) } : {}),
  };
}
