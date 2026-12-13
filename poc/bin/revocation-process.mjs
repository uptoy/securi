import { isAbsolute, join } from 'node:path';

export const REVOCATION_RESULT_MAX_BYTES = 8192;

const BINARIES = new Map([
  ['ocsp', { file: '/usr/local/bin/verify-ocsp-offline', good: 'verified-good' }],
  ['crl', { file: '/usr/local/bin/verify-crl-offline', good: 'verified-not-listed' }],
]);

const EVIDENCE_FILES = ['leaf.pem', 'issuer.pem', 'roots.pem', 'response.der'];

export function isRevocationKind(kind) {
  return BINARIES.has(kind);
}

export function revocationCommand(kind, evidenceDirectory, { untrustedChain = false } = {}) {
  const verifier = BINARIES.get(kind);
  if (!verifier || typeof evidenceDirectory !== 'string' || !isAbsolute(evidenceDirectory)) {
    throw new Error('A fixed revocation verifier and an absolute evidence directory are required.');
  }
  return {
    file: verifier.file,
    args: [...EVIDENCE_FILES, ...(untrustedChain ? ['chain.pem'] : [])].map((file) => join(evidenceDirectory, file)),
  };
}

export function parseRevocationResult(kind, { status, stdout, error, signal } = {}) {
  const verifier = BINARIES.get(kind);
  const expected = verifier && Number.isInteger(status)
    ? [verifier.good, 'verified-revoked', 'unverified'][status] : undefined;
  if (error || signal || !expected || typeof stdout !== 'string'
      || Buffer.byteLength(stdout) > REVOCATION_RESULT_MAX_BYTES
      || (stdout !== expected && stdout !== expected + '\n')) {
    throw new Error('The pinned revocation verifier did not return a valid result.');
  }
  return expected;
}
