// Bind local certificate evidence to a verified archived observation before checking revocation.
import { spawnSync, type SpawnSyncReturns } from 'node:child_process';
import { createHash, randomUUID, X509Certificate } from 'node:crypto';
import { mkdtemp, realpath, rm, writeFile } from 'node:fs/promises';
import type { WriteFileOptions } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { TLS_DETAIL_MAX_AGE_MS } from '../src/web-tls.mjs';
import { isRevocationKind, parseRevocationResult, revocationCommand, REVOCATION_RESULT_MAX_BYTES } from './revocation-process.mjs';
import { loadTlsArchive, parseJson, readBounded } from './tls-archive.mjs';
import { getOwnHost } from '../src/own-host.mjs';
import { isRecord } from '../src/web-types.mjs';
import type { RevocationRunResult } from '../src/revocation-process.mjs';

// Locally built and exercised by out/r4-crypto-docker-4uQ57B/results.json.
const CRYPTO_IMAGE = 'sha256:6d72df93648ba8044f41d5df8dec3fc016fafaf7a13a5318602e210b0a94ff0d';
const MAX_CERT_BYTES = 64 * 1024;
const MAX_ROOT_BYTES = 512 * 1024;
const MAX_CHAIN_BYTES = 128 * 1024;
const MAX_CHAIN_CERTS = 8;
const MAX_CRL_BYTES = 8 * 1024 * 1024;
const MAX_OCSP_BYTES = 64 * 1024;
const MAX_CAPTURE_BYTES = 4 * 1024;
const CAPTURE_FIELDS = ['schema', 'method', 'host', 'observedAt', 'leafSha256', 'issuerSha256'];
const CAPTURE_METHOD = 'verified-https-peer';
const SHA256_PATTERN = /^[0-9a-f]{64}$/;
const UTC_TIMESTAMP = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/;
const PATH = '/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin';

interface ArchiveBinding {
  readonly archiveObservedAt: string;
  readonly archiveSha256: string;
  readonly leafSha256: string;
}

interface CaptureBinding {
  readonly archiveObservedAt: string;
  readonly archiveSha256: string;
  readonly leafSha256: string;
  readonly issuerSha256: string;
  readonly observationSource: string;
}

interface BindContext {
  readonly stagedLeaf: string;
  readonly leaf: X509Certificate;
  readonly issuer: X509Certificate;
  readonly now: Date;
}

type BindEvidence = (bindingPath: string, expectedSha: string, context: BindContext) => ArchiveBinding | CaptureBinding;

interface RevocationRunArg {
  readonly kind: string;
  readonly directory: string;
  readonly untrustedChain?: boolean | undefined;
}

type RevocationRunVerifier = (arg: RevocationRunArg) => RevocationRunResult | Promise<RevocationRunResult>;

interface RevocationRunnerOptions {
  readonly verifierImage?: unknown;
  readonly runVerifier?: unknown;
}

interface RevocationVerifyInput {
  readonly kind?: string | undefined;
  readonly sourceSha256?: string | undefined;
  readonly leafPath?: string | undefined;
  readonly issuerPath?: string | undefined;
  readonly rootsPath?: string | undefined;
  readonly responsePath?: string | undefined;
  readonly chainPath?: string | undefined;
  readonly runDir?: string | undefined;
  readonly capturePath?: string | undefined;
}

interface BoundRevocationInput {
  readonly kind?: unknown;
  readonly sourceSha256?: unknown;
  readonly leafPath?: unknown;
  readonly issuerPath?: unknown;
  readonly rootsPath?: unknown;
  readonly responsePath?: unknown;
  readonly chainPath?: unknown;
}

export interface BoundRevocationResult {
  readonly kind: string;
  readonly status: string;
  readonly archiveObservedAt: string;
  readonly archiveSha256: string;
  readonly leafSha256: string;
  readonly issuerSha256?: string | undefined;
  readonly observationSource?: string | undefined;
  readonly responseSha256: string;
  readonly rootsSha256: string;
  readonly chainSha256?: string | undefined;
  readonly verifiedAt: string;
  readonly verifierImage: string;
}

function isRunVerifier(value: unknown): value is RevocationRunVerifier {
  return typeof value === 'function';
}

function isProcessIdFn(value: unknown): value is () => number {
  return typeof value === 'function';
}

function sha256(bytes: Buffer | string): string {
  return createHash('sha256').update(bytes).digest('hex');
}

function readCertificate(path: string): X509Certificate {
  return new X509Certificate(readBounded(path, MAX_CERT_BYTES));
}

function pemCertificates(path: string, maxBytes: number, maxCertificates: number, label: string): X509Certificate[] {
  const bundle = readBounded(path, maxBytes).toString('latin1');
  const certificate = /-----BEGIN CERTIFICATE-----\r?\n[A-Za-z0-9+/=\r\n]+-----END CERTIFICATE-----/g;
  const matches: string[] | null = bundle.match(certificate);
  if (matches === null || matches.length === 0 || matches.length > maxCertificates
      || /[^ \t\r\n]/.test(bundle.replace(certificate, ''))) {
    throw new Error(`A local PEM ${label} containing only certificates is required.`);
  }
  return matches.map((pem: string): X509Certificate => new X509Certificate(pem));
}

function pemRoots(path: string): string {
  return pemCertificates(path, MAX_ROOT_BYTES, 256, 'trust bundle').map(String).join('');
}

function pemUntrustedChain(path: unknown, { leaf, issuer }: { readonly leaf: X509Certificate; readonly issuer: X509Certificate }): string {
  if (typeof path !== 'string' || path.length === 0) throw new Error('A local untrusted chain path is required.');
  const certificates = pemCertificates(path, MAX_CHAIN_BYTES, MAX_CHAIN_CERTS, 'untrusted chain');
  const fingerprints = new Set([leaf.fingerprint256, issuer.fingerprint256]);
  for (const cert of certificates) {
    if (!cert.ca || fingerprints.has(cert.fingerprint256) || (cert.checkIssued(cert) && cert.verify(cert.publicKey))) {
      throw new Error('The untrusted chain must contain distinct intermediate CA certificates only.');
    }
    fingerprints.add(cert.fingerprint256);
  }
  const pem = certificates.map(String).join('');
  if (Buffer.byteLength(pem) > MAX_CHAIN_BYTES) throw new Error('The canonical untrusted chain exceeds its size limit.');
  return pem;
}

function evidenceResponse(path: string, kind: string): Buffer {
  const der = readBounded(path, kind === 'crl' ? MAX_CRL_BYTES : MAX_OCSP_BYTES);
  const firstByte: number | undefined = der[0];
  const encodedLength: number | undefined = der[1];
  if (der.length < 2 || firstByte !== 0x30 || encodedLength === undefined) throw new Error('A local DER revocation response is required.');
  const lengthBytes = encodedLength & 0x80 ? encodedLength & 0x7f : 0;
  if (encodedLength === 0x80 || lengthBytes > 4 || der.length < 2 + lengthBytes
      || (lengthBytes !== 0 && der[2] === 0)) throw new Error('Invalid DER response length.');
  const length: number = lengthBytes !== 0 ? der.readUIntBE(2, lengthBytes) : encodedLength;
  if ((lengthBytes !== 0 && length < 128) || der.length !== 2 + lengthBytes + length) {
    throw new Error('Invalid DER response length.');
  }
  return der;
}

function docker(args: string[], timeout: number): SpawnSyncReturns<string> {
  return spawnSync('docker', args, {
    env: { PATH, HOME: process.env['HOME'] },
    encoding: 'utf8', timeout, killSignal: 'SIGKILL', maxBuffer: REVOCATION_RESULT_MAX_BYTES,
    stdio: ['ignore', 'pipe', 'ignore'],
  });
}

function localDockerSocket(): string {
  const result = docker(['context', 'inspect', '--format', '{{.Endpoints.docker.Host}}'], 3000);
  const stdout: unknown = result.stdout;
  const socket: string | undefined = typeof stdout === 'string' ? stdout.trim() : undefined;
  if (result.status !== 0 || socket === undefined || !/^unix:\/\/\/[\w./@ -]+\.sock$/.test(socket)) {
    throw new Error('Revocation verification requires a local Docker Unix socket.');
  }
  return socket;
}

function verifyInContainer(socket: string, directory: string, kind: string, untrustedChain: boolean | undefined): SpawnSyncReturns<string> {
  const name = `securi-revocation-${randomUUID()}`;
  const getuid: unknown = process.getuid;
  const getgid: unknown = process.getgid;
  if (!isProcessIdFn(getuid) || !isProcessIdFn(getgid)) throw new Error('Revocation verification requires process.getuid and process.getgid.');
  const { file, args } = revocationCommand(kind, '/evidence', { untrustedChain });
  const result = docker(['--host', socket, 'run', '--name', name, '--pull=never', '--rm',
    '--network=none', '--platform=linux/amd64', '--read-only', '--cap-drop=ALL', '--security-opt=no-new-privileges',
    '--user', `${String(getuid())}:${String(getgid())}`, '--pids-limit=32', '--cpus=1', '--memory=128m', '--memory-swap=128m',
    '--mount', `type=bind,source=${directory},target=/evidence,readonly`, '--entrypoint', file, CRYPTO_IMAGE,
    ...args,
  ], 15000);
  if (result.error !== undefined || result.signal !== null || result.status === null) {
    docker(['--host', socket, 'rm', '-f', name], 3000);
  }
  return result;
}

function bindArchive(runDir: string, expectedSha: string, { stagedLeaf, now }: { readonly stagedLeaf: string; readonly now: Date }): ArchiveBinding {
  const archive = loadTlsArchive(runDir, expectedSha, now, { leafPath: stagedLeaf });
  const leaf = archive.leaf;
  if (leaf === undefined || !leaf.dnsSanMatches || !leaf.validAtCapture) {
    throw new Error('The matching archived leaf did not cover the hostname and capture time.');
  }
  return {
    archiveObservedAt: archive.observedAt,
    archiveSha256: archive.sourceSha256,
    leafSha256: leaf.sha256,
  };
}

function bindCapture(capturePath: string, expectedSha: string, { leaf, issuer, now }: { readonly leaf: X509Certificate; readonly issuer: X509Certificate; readonly now: Date }): CaptureBinding {
  const bytes = readBounded(capturePath, MAX_CAPTURE_BYTES);
  if (!SHA256_PATTERN.test(expectedSha) || sha256(bytes) !== expectedSha) {
    throw new Error('HTTPS certificate capture SHA-256 mismatch.');
  }
  const capture: unknown = parseJson(bytes, 'HTTPS certificate capture');
  // JSON.parse keeps the last duplicate. A receipt has only scalar fields and must have one token per property.
  const captureRecord: Record<string, unknown> | null = isRecord(capture) ? capture : null;
  const propertyCount = [...bytes.toString('utf8').matchAll(/"(?:[^"\\]|\\[\s\S])*"\s*:/g)].length;
  if (captureRecord === null) {
    throw new Error('Unexpected HTTPS certificate capture receipt.');
  }
  const schema: unknown = captureRecord['schema'];
  const method: unknown = captureRecord['method'];
  const host: unknown = captureRecord['host'];
  const leafSha256Value: unknown = captureRecord['leafSha256'];
  const issuerSha256Value: unknown = captureRecord['issuerSha256'];
  const observedAtValue: unknown = captureRecord['observedAt'];
  if (Object.keys(captureRecord).length !== CAPTURE_FIELDS.length || propertyCount !== CAPTURE_FIELDS.length
      || !CAPTURE_FIELDS.every((field: string): boolean => Object.hasOwn(captureRecord, field))
      || schema !== 1 || method !== CAPTURE_METHOD || host !== getOwnHost()
      || typeof leafSha256Value !== 'string' || !SHA256_PATTERN.test(leafSha256Value)
      || typeof issuerSha256Value !== 'string' || !SHA256_PATTERN.test(issuerSha256Value)
      || typeof observedAtValue !== 'string' || !UTC_TIMESTAMP.test(observedAtValue)) {
    throw new Error('Unexpected HTTPS certificate capture receipt.');
  }
  const observedAt = new Date(observedAtValue);
  const age = now.getTime() - observedAt.getTime();
  if (!Number.isFinite(age) || observedAt.toISOString() !== observedAtValue || age < 0 || age > TLS_DETAIL_MAX_AGE_MS) {
    throw new Error('HTTPS certificate capture time is invalid, in the future or stale.');
  }
  if (leafSha256Value !== sha256(leaf.raw) || issuerSha256Value !== sha256(issuer.raw)) {
    throw new Error('HTTPS certificate capture leaf or issuer fingerprint mismatch.');
  }
  const validFromDate: unknown = leaf.validFromDate;
  const validToDate: unknown = leaf.validToDate;
  const validFrom = validFromDate instanceof Date ? validFromDate : new Date(leaf.validFrom);
  const validTo = validToDate instanceof Date ? validToDate : new Date(leaf.validTo);
  if (leaf.ca || leaf.checkHost(getOwnHost(), { subject: 'never', partialWildcards: false }) === undefined
      || !(validFrom <= observedAt && observedAt <= validTo)) {
    throw new Error('The matching captured leaf did not cover the hostname and capture time.');
  }
  return {
    archiveObservedAt: observedAtValue,
    archiveSha256: expectedSha,
    leafSha256: leafSha256Value,
    issuerSha256: issuerSha256Value,
    observationSource: CAPTURE_METHOD,
  };
}

async function verifyBoundRevocationWithRunner(
  { kind, sourceSha256, leafPath, issuerPath, rootsPath, responsePath, chainPath }: BoundRevocationInput,
  { verifierImage, runVerifier }: RevocationRunnerOptions = {},
  bindingPath: unknown,
  bindEvidence: BindEvidence,
): Promise<BoundRevocationResult> {
  if (typeof verifierImage !== 'string' || !/^sha256:[0-9a-f]{64}$/.test(verifierImage)
      || !isRunVerifier(runVerifier)) throw new Error('A pinned image and configured revocation runner are required.');
  if (typeof kind !== 'string' || !isRevocationKind(kind) || typeof bindingPath !== 'string' || bindingPath.length === 0
    || typeof sourceSha256 !== 'string' || sourceSha256.length === 0 || typeof leafPath !== 'string' || leafPath.length === 0
    || typeof issuerPath !== 'string' || issuerPath.length === 0 || typeof rootsPath !== 'string' || rootsPath.length === 0
    || typeof responsePath !== 'string' || responsePath.length === 0) {
    throw new Error('Revocation verification requires an approved observation and local leaf, issuer, roots and response files.');
  }
  const leaf = readCertificate(leafPath);
  const issuer = readCertificate(issuerPath);
  const roots = pemRoots(rootsPath);
  const chain: string | null = chainPath === undefined ? null : pemUntrustedChain(chainPath, { leaf, issuer });
  const response = evidenceResponse(responsePath, kind);
  const temporary = await mkdtemp(join(tmpdir(), 'securi-revocation-'));
  try {
    const directory = await realpath(temporary);
    if (directory.includes(',') || /[\p{C}]/u.test(directory)) throw new Error('Invalid evidence staging path.');
    const options: WriteFileOptions = { mode: 0o400, flag: 'wx' };
    const stagedLeaf = join(directory, 'leaf.pem');
    await Promise.all([
      writeFile(stagedLeaf, leaf.toString(), options),
      writeFile(join(directory, 'issuer.pem'), issuer.toString(), options),
      writeFile(join(directory, 'roots.pem'), roots, options),
      writeFile(join(directory, 'response.der'), response, options),
      ...(chain !== null ? [writeFile(join(directory, 'chain.pem'), chain, options)] : []),
    ]);
    const observation: ArchiveBinding | CaptureBinding = bindEvidence(bindingPath, sourceSha256, { stagedLeaf, leaf, issuer, now: new Date() });
    const status: string = parseRevocationResult(kind, await runVerifier({ kind, directory, ...(chain !== null ? { untrustedChain: true } : {}) }));
    return {
      kind,
      status,
      ...observation,
      responseSha256: sha256(response),
      rootsSha256: sha256(roots),
      ...(chain !== null ? { chainSha256: sha256(chain) } : {}),
      verifiedAt: new Date().toISOString(),
      verifierImage,
    };
  } finally {
    await rm(temporary, { recursive: true, force: true });
  }
}

export async function verifyArchivedRevocationWithRunner(input: RevocationVerifyInput = {}, options?: RevocationRunnerOptions): Promise<BoundRevocationResult> {
  if (input.chainPath !== undefined) throw new Error('An untrusted chain is supported only with a verified peer capture.');
  return verifyBoundRevocationWithRunner(input, options, input.runDir, bindArchive);
}

export async function verifyCapturedRevocationWithRunner(input: RevocationVerifyInput = {}, options?: RevocationRunnerOptions): Promise<BoundRevocationResult> {
  return verifyBoundRevocationWithRunner(input, options, input.capturePath, bindCapture);
}

export function verifyArchivedRevocation(input: RevocationVerifyInput): Promise<BoundRevocationResult> {
  return verifyArchivedRevocationWithRunner(input, {
    verifierImage: CRYPTO_IMAGE,
    runVerifier: ({ kind, directory, untrustedChain }: RevocationRunArg): SpawnSyncReturns<string> => verifyInContainer(localDockerSocket(), directory, kind, untrustedChain),
  });
}
