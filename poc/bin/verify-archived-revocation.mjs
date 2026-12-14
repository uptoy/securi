// Bind local certificate evidence to a verified archived observation before checking revocation.
import { spawnSync } from 'node:child_process';
import { createHash, randomUUID, X509Certificate } from 'node:crypto';
import { mkdtemp, realpath, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { TLS_DETAIL_MAX_AGE_MS } from '../src/web-tls.mjs';
import { isRevocationKind, parseRevocationResult, revocationCommand, REVOCATION_RESULT_MAX_BYTES } from './revocation-process.mjs';
import { loadTlsArchive, parseJson, readBounded } from './tls-archive.mjs';
import { getOwnHost } from '../src/own-host.mjs';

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

function sha256(bytes) {
  return createHash('sha256').update(bytes).digest('hex');
}

function readCertificate(path) {
  return new X509Certificate(readBounded(path, MAX_CERT_BYTES));
}

function pemCertificates(path, maxBytes, maxCertificates, label) {
  const bundle = readBounded(path, maxBytes).toString('latin1');
  const certificate = /-----BEGIN CERTIFICATE-----\r?\n[A-Za-z0-9+/=\r\n]+-----END CERTIFICATE-----/g;
  const matches = bundle.match(certificate);
  if (!matches?.length || matches.length > maxCertificates
      || /[^ \t\r\n]/.test(bundle.replace(certificate, ''))) {
    throw new Error(`A local PEM ${label} containing only certificates is required.`);
  }
  return matches.map((pem) => new X509Certificate(pem));
}

function pemRoots(path) {
  return pemCertificates(path, MAX_ROOT_BYTES, 256, 'trust bundle').map(String).join('');
}

function pemUntrustedChain(path, { leaf, issuer }) {
  if (typeof path !== 'string' || !path.length) throw new Error('A local untrusted chain path is required.');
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

function evidenceResponse(path, kind) {
  const der = readBounded(path, kind === 'crl' ? MAX_CRL_BYTES : MAX_OCSP_BYTES);
  if (der.length < 2 || der[0] !== 0x30) throw new Error('A local DER revocation response is required.');
  const encodedLength = der[1];
  const lengthBytes = encodedLength & 0x80 ? encodedLength & 0x7f : 0;
  if (encodedLength === 0x80 || lengthBytes > 4 || der.length < 2 + lengthBytes
      || (lengthBytes && der[2] === 0)) throw new Error('Invalid DER response length.');
  const length = lengthBytes ? der.readUIntBE(2, lengthBytes) : encodedLength;
  if ((lengthBytes && length < 128) || der.length !== 2 + lengthBytes + length) {
    throw new Error('Invalid DER response length.');
  }
  return der;
}

function docker(args, timeout) {
  return spawnSync('docker', args, {
    env: { PATH, HOME: process.env.HOME },
    encoding: 'utf8', timeout, killSignal: 'SIGKILL', maxBuffer: REVOCATION_RESULT_MAX_BYTES,
    stdio: ['ignore', 'pipe', 'ignore'],
  });
}

function localDockerSocket() {
  const result = docker(['context', 'inspect', '--format', '{{.Endpoints.docker.Host}}'], 3000);
  const socket = result.stdout?.trim();
  if (result.status !== 0 || !/^unix:\/\/\/[\w./@ -]+\.sock$/.test(socket ?? '')) {
    throw new Error('Revocation verification requires a local Docker Unix socket.');
  }
  return socket;
}

function verifyInContainer(socket, directory, kind, untrustedChain) {
  const name = `securi-revocation-${randomUUID()}`;
  const { file, args } = revocationCommand(kind, '/evidence', { untrustedChain });
  const result = docker(['--host', socket, 'run', '--name', name, '--pull=never', '--rm',
    '--network=none', '--platform=linux/amd64', '--read-only', '--cap-drop=ALL', '--security-opt=no-new-privileges',
    '--user', `${process.getuid()}:${process.getgid()}`, '--pids-limit=32', '--cpus=1', '--memory=128m', '--memory-swap=128m',
    '--mount', `type=bind,source=${directory},target=/evidence,readonly`, '--entrypoint', file, CRYPTO_IMAGE,
    ...args,
  ], 15000);
  if (result.error || result.signal || result.status === null) {
    docker(['--host', socket, 'rm', '-f', name], 3000);
  }
  return result;
}

function bindArchive(runDir, expectedSha, { stagedLeaf, now }) {
  const archive = loadTlsArchive(runDir, expectedSha, now, { leafPath: stagedLeaf });
  if (!archive.leaf?.dnsSanMatches || !archive.leaf.validAtCapture) {
    throw new Error('The matching archived leaf did not cover the hostname and capture time.');
  }
  return {
    archiveObservedAt: archive.observedAt,
    archiveSha256: archive.sourceSha256,
    leafSha256: archive.leaf.sha256,
  };
}

function bindCapture(capturePath, expectedSha, { leaf, issuer, now }) {
  const bytes = readBounded(capturePath, MAX_CAPTURE_BYTES);
  if (!SHA256_PATTERN.test(expectedSha) || sha256(bytes) !== expectedSha) {
    throw new Error('HTTPS certificate capture SHA-256 mismatch.');
  }
  const capture = parseJson(bytes, 'HTTPS certificate capture');
  // JSON.parse keeps the last duplicate. A receipt has only scalar fields and must have one token per property.
  const propertyCount = [...bytes.toString('utf8').matchAll(/"(?:[^"\\]|\\[\s\S])*"\s*:/g)].length;
  if (!capture || typeof capture !== 'object' || Array.isArray(capture)
      || Object.keys(capture).length !== CAPTURE_FIELDS.length || propertyCount !== CAPTURE_FIELDS.length
      || !CAPTURE_FIELDS.every((field) => Object.hasOwn(capture, field))
      || capture.schema !== 1 || capture.method !== CAPTURE_METHOD || capture.host !== getOwnHost()
      || typeof capture.leafSha256 !== 'string' || !SHA256_PATTERN.test(capture.leafSha256)
      || typeof capture.issuerSha256 !== 'string' || !SHA256_PATTERN.test(capture.issuerSha256)
      || typeof capture.observedAt !== 'string' || !UTC_TIMESTAMP.test(capture.observedAt)) {
    throw new Error('Unexpected HTTPS certificate capture receipt.');
  }
  const observedAt = new Date(capture.observedAt);
  const age = now - observedAt;
  if (!Number.isFinite(age) || observedAt.toISOString() !== capture.observedAt || age < 0 || age > TLS_DETAIL_MAX_AGE_MS) {
    throw new Error('HTTPS certificate capture time is invalid, in the future or stale.');
  }
  if (capture.leafSha256 !== sha256(leaf.raw) || capture.issuerSha256 !== sha256(issuer.raw)) {
    throw new Error('HTTPS certificate capture leaf or issuer fingerprint mismatch.');
  }
  const validFrom = leaf.validFromDate ?? new Date(leaf.validFrom);
  const validTo = leaf.validToDate ?? new Date(leaf.validTo);
  if (leaf.ca || !leaf.checkHost(getOwnHost(), { subject: 'never', partialWildcards: false })
      || !(validFrom <= observedAt && observedAt <= validTo)) {
    throw new Error('The matching captured leaf did not cover the hostname and capture time.');
  }
  return {
    archiveObservedAt: capture.observedAt,
    archiveSha256: expectedSha,
    leafSha256: capture.leafSha256,
    issuerSha256: capture.issuerSha256,
    observationSource: CAPTURE_METHOD,
  };
}

async function verifyBoundRevocationWithRunner(
  { kind, sourceSha256, leafPath, issuerPath, rootsPath, responsePath, chainPath },
  { verifierImage, runVerifier } = {},
  bindingPath,
  bindEvidence,
) {
  if (typeof verifierImage !== 'string' || !/^sha256:[0-9a-f]{64}$/.test(verifierImage)
      || typeof runVerifier !== 'function') throw new Error('A pinned image and configured revocation runner are required.');
  if (!isRevocationKind(kind) || ![bindingPath, sourceSha256, leafPath, issuerPath, rootsPath, responsePath]
    .every((value) => typeof value === 'string' && value.length > 0)) {
    throw new Error('Revocation verification requires an approved observation and local leaf, issuer, roots and response files.');
  }
  const leaf = readCertificate(leafPath);
  const issuer = readCertificate(issuerPath);
  const roots = pemRoots(rootsPath);
  const chain = chainPath === undefined ? null : pemUntrustedChain(chainPath, { leaf, issuer });
  const response = evidenceResponse(responsePath, kind);
  const temporary = await mkdtemp(join(tmpdir(), 'securi-revocation-'));
  try {
    const directory = await realpath(temporary);
    if (directory.includes(',') || /[\p{C}]/u.test(directory)) throw new Error('Invalid evidence staging path.');
    const options = { mode: 0o400, flag: 'wx' };
    const stagedLeaf = join(directory, 'leaf.pem');
    await Promise.all([
      writeFile(stagedLeaf, leaf.toString(), options),
      writeFile(join(directory, 'issuer.pem'), issuer.toString(), options),
      writeFile(join(directory, 'roots.pem'), roots, options),
      writeFile(join(directory, 'response.der'), response, options),
      ...(chain ? [writeFile(join(directory, 'chain.pem'), chain, options)] : []),
    ]);
    const observation = bindEvidence(bindingPath, sourceSha256, { stagedLeaf, leaf, issuer, now: new Date() });
    const status = parseRevocationResult(kind, await runVerifier({ kind, directory, ...(chain ? { untrustedChain: true } : {}) }));
    return {
      kind,
      status,
      ...observation,
      responseSha256: sha256(response),
      rootsSha256: sha256(roots),
      ...(chain ? { chainSha256: sha256(chain) } : {}),
      verifiedAt: new Date().toISOString(),
      verifierImage,
    };
  } finally {
    await rm(temporary, { recursive: true, force: true });
  }
}

export async function verifyArchivedRevocationWithRunner(input = {}, options) {
  if (input.chainPath !== undefined) throw new Error('An untrusted chain is supported only with a verified peer capture.');
  return verifyBoundRevocationWithRunner(input, options, input.runDir, bindArchive);
}

export async function verifyCapturedRevocationWithRunner(input = {}, options) {
  return verifyBoundRevocationWithRunner(input, options, input.capturePath, bindCapture);
}

export function verifyArchivedRevocation(input) {
  return verifyArchivedRevocationWithRunner(input, {
    verifierImage: CRYPTO_IMAGE,
    runVerifier: ({ kind, directory, untrustedChain }) => verifyInContainer(localDockerSocket(), directory, kind, untrustedChain),
  });
}
