/**
 * revocation-process.mts — 失効検証器（固定バイナリ）の起動引数と結果の解釈。
 *
 * 本体ロジックは src/ に置く（旧 bin/revocation-process.mjs）。bin/ 側は同名の
 * 再公開モジュールだけを残し、src/ から bin/ への逆方向依存を無くす（EX-A1 の解消）。
 * 挙動は旧 bin/revocation-process.mjs と同一に保つ。
 */
import { isAbsolute, join } from 'node:path';

export const REVOCATION_RESULT_MAX_BYTES = 8192;

interface VerifierSpec {
  readonly file: string;
  readonly good: string;
}

const BINARIES: ReadonlyMap<string, VerifierSpec> = new Map<string, VerifierSpec>([
  ['ocsp', { file: '/usr/local/bin/verify-ocsp-offline', good: 'verified-good' }],
  ['crl', { file: '/usr/local/bin/verify-crl-offline', good: 'verified-not-listed' }],
]);

const EVIDENCE_FILES: readonly string[] = ['leaf.pem', 'issuer.pem', 'roots.pem', 'response.der'];

/** parseRevocationResult が読む検証器の実行結果（spawnSync の戻り値の欄だけ）。 */
export interface RevocationRunResult {
  readonly status?: number | null;
  readonly stdout?: unknown;
  readonly error?: unknown;
  readonly signal?: unknown;
}

function outcomeFor(verifier: VerifierSpec, status: number): string | undefined {
  return [verifier.good, 'verified-revoked', 'unverified'][status];
}

export function isRevocationKind(kind: string): boolean {
  return BINARIES.has(kind);
}

export function revocationCommand(
  kind: string,
  evidenceDirectory: unknown,
  { untrustedChain = false }: { readonly untrustedChain?: boolean | undefined } = {},
): { readonly file: string; readonly args: string[] } {
  const verifier = BINARIES.get(kind);
  if (verifier === undefined || typeof evidenceDirectory !== 'string' || !isAbsolute(evidenceDirectory)) {
    throw new Error('A fixed revocation verifier and an absolute evidence directory are required.');
  }
  return {
    file: verifier.file,
    args: [...EVIDENCE_FILES, ...(untrustedChain ? ['chain.pem'] : [])].map((file) => join(evidenceDirectory, file)),
  };
}

export function parseRevocationResult(kind: string, { status, stdout, error, signal }: RevocationRunResult = {}): string {
  const verifier = BINARIES.get(kind);
  const expected: string | undefined = verifier !== undefined && typeof status === 'number' && Number.isInteger(status)
    ? outcomeFor(verifier, status) : undefined;
  if (Boolean(error) || Boolean(signal) || expected === undefined || typeof stdout !== 'string'
      || Buffer.byteLength(stdout) > REVOCATION_RESULT_MAX_BYTES
      || (stdout !== expected && stdout !== expected + '\n')) {
    throw new Error('The pinned revocation verifier did not return a valid result.');
  }
  return expected;
}
