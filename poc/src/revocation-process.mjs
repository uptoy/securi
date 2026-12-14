/**
 * revocation-process.mts — 失効検証器（固定バイナリ）の起動引数と結果の解釈。
 *
 * 本体ロジックは src/ に置く（旧 bin/revocation-process.mjs）。bin/ 側は同名の
 * 再公開モジュールだけを残し、src/ から bin/ への逆方向依存を無くす（EX-A1 の解消）。
 * 挙動は旧 bin/revocation-process.mjs と同一に保つ。
 */
import { isAbsolute, join } from 'node:path';
export const REVOCATION_RESULT_MAX_BYTES = 8192;
const BINARIES = new Map([
    ['ocsp', { file: '/usr/local/bin/verify-ocsp-offline', good: 'verified-good' }],
    ['crl', { file: '/usr/local/bin/verify-crl-offline', good: 'verified-not-listed' }],
]);
const EVIDENCE_FILES = ['leaf.pem', 'issuer.pem', 'roots.pem', 'response.der'];
function outcomeFor(verifier, status) {
    return [verifier.good, 'verified-revoked', 'unverified'][status];
}
export function isRevocationKind(kind) {
    return BINARIES.has(kind);
}
export function revocationCommand(kind, evidenceDirectory, { untrustedChain = false } = {}) {
    const verifier = BINARIES.get(kind);
    if (verifier === undefined || typeof evidenceDirectory !== 'string' || !isAbsolute(evidenceDirectory)) {
        throw new Error('A fixed revocation verifier and an absolute evidence directory are required.');
    }
    return {
        file: verifier.file,
        args: [...EVIDENCE_FILES, ...(untrustedChain ? ['chain.pem'] : [])].map((file) => join(evidenceDirectory, file)),
    };
}
export function parseRevocationResult(kind, { status, stdout, error, signal } = {}) {
    const verifier = BINARIES.get(kind);
    const expected = verifier !== undefined && typeof status === 'number' && Number.isInteger(status)
        ? outcomeFor(verifier, status) : undefined;
    if (Boolean(error) || Boolean(signal) || expected === undefined || typeof stdout !== 'string'
        || Buffer.byteLength(stdout) > REVOCATION_RESULT_MAX_BYTES
        || (stdout !== expected && stdout !== expected + '\n')) {
        throw new Error('The pinned revocation verifier did not return a valid result.');
    }
    return expected;
}
