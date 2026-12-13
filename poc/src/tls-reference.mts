// 保存済み TLS 参照証跡（aigent-ace.com のプロトコルと CRL）の検証と凍結。
// @types/node が無いため、node:crypto は normalize/common.mts と同じく
// 文字列指定子の動的読込で createHash だけを絞る（初期化時に top-level await）。
import { isRecord } from './web-types.mjs';

interface HashLike {
  update(data: string | Uint8Array): HashLike;
  digest(encoding: string): string;
}
type CreateHashFn = (algorithm: string) => HashLike;

const cryptoSpecifier: string = 'node:crypto';
const cryptoModule: unknown = await import(cryptoSpecifier);
const createHashValue: unknown = isRecord(cryptoModule) ? cryptoModule['createHash'] : undefined;
if (typeof createHashValue !== 'function') {
  throw new TypeError('node:crypto の createHash を取得できませんでした');
}
const createHash: CreateHashFn = createHashValue as CreateHashFn;

export type TlsProtocolId = 'SSLv2' | 'SSLv3' | 'TLS1' | 'TLS1_1' | 'TLS1_2' | 'TLS1_3';
export type TlsProtocolState = 'offered' | 'not-offered' | 'unverified';
export type TlsRevocationState = 'verified-not-listed' | 'verified-revoked';

/** CRL 証跡1件（検証後に凍結される形）。 */
export interface TlsCrlEvidence {
  readonly status: TlsRevocationState;
  readonly sha256: string;
  readonly verifiedAt: string;
  readonly expiresAt: string;
}

/** 中間証明書の CRL 証跡。対象証明書の指紋を添える。 */
export interface TlsIntermediateCrlEvidence extends TlsCrlEvidence {
  readonly certificateSha256: string;
}

export type TlsReferenceProtocols = Readonly<Record<TlsProtocolId, TlsProtocolState>>;

/** prepareTlsReference の戻り値（凍結オブジェクト）。intermediateCrl は任意。 */
export interface TlsReference {
  readonly host: string;
  readonly observedAt: string;
  readonly leafSha256: string;
  readonly protocols: TlsReferenceProtocols;
  readonly crl: TlsCrlEvidence;
  readonly intermediateCrl?: TlsIntermediateCrlEvidence;
}

/** JSON から読んだ生の欄。検証前なので型は付けず、値域は実行時に絞る。 */
interface CrlEvidenceView {
  readonly status?: unknown;
  readonly sha256?: unknown;
  readonly verifiedAt?: unknown;
  readonly expiresAt?: unknown;
  readonly certificateSha256?: unknown;
}

interface TlsReferenceView {
  readonly host?: unknown;
  readonly observedAt?: unknown;
  readonly leafSha256?: unknown;
  readonly protocols?: unknown;
  readonly crl?: unknown;
  readonly intermediateCrl?: unknown;
}

const hash = /^[a-f0-9]{64}$/;
const identifiers = ['SSLv2', 'SSLv3', 'TLS1', 'TLS1_1', 'TLS1_2', 'TLS1_3'] as const;
const states = ['offered', 'not-offered', 'unverified'] as const;
const revocationStates: ReadonlySet<unknown> = new Set(['verified-not-listed', 'verified-revoked']);
const utc = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/;

function instant(value: unknown): number {
  if (!utc.test((value ?? '') as string)) return NaN;
  const parsed = Date.parse(value as string);
  return Number.isFinite(parsed) && new Date(parsed).toISOString() === value ? parsed : NaN;
}

export function prepareTlsReference(bytes: string | Uint8Array, expectedDigest: string | null | undefined): TlsReference {
  if (!hash.test((expectedDigest ?? '') as string) || createHash('sha256').update(bytes).digest('hex') !== expectedDigest) {
    throw new Error('TLS reference digest mismatch.');
  }
  const { host, observedAt, leafSha256, protocols, crl, intermediateCrl } =
    JSON.parse(bytes as string) as TlsReferenceView;
  if (host !== 'aigent-ace.com' || !hash.test((leafSha256 ?? '') as string) || !Number.isFinite(instant(observedAt))
      || !protocols || Object.keys(protocols as Record<string, unknown>).length !== identifiers.length
      || identifiers.some((id) => !Object.hasOwn(protocols as Record<string, unknown>, id)
        || !states.includes((protocols as Record<string, unknown>)[id] as TlsProtocolState))
      || !isCrlEvidence(crl)
      || (intermediateCrl !== undefined && (!isCrlEvidence(intermediateCrl)
        || !hash.test(((intermediateCrl as CrlEvidenceView).certificateSha256 ?? '') as string)
        || (intermediateCrl as CrlEvidenceView).certificateSha256 === leafSha256))) {
    throw new Error('Invalid TLS reference.');
  }
  return Object.freeze({ host, observedAt, leafSha256,
    protocols: Object.freeze(Object.fromEntries(identifiers.map((id) => [id, (protocols as Record<string, unknown>)[id]]))),
    crl: freezeCrlEvidence(crl as CrlEvidenceView),
    ...(intermediateCrl ? { intermediateCrl: Object.freeze({
      ...freezeCrlEvidence(intermediateCrl as CrlEvidenceView),
      certificateSha256: (intermediateCrl as CrlEvidenceView).certificateSha256 as string,
    }) } : {}),
  }) as TlsReference;
}

function isCrlEvidence(crl: unknown): boolean {
  const view = crl as CrlEvidenceView | null;
  return revocationStates.has(view?.status) && hash.test((view?.sha256 ?? '') as string)
    && instant(view?.verifiedAt) < instant(view?.expiresAt);
}

function freezeCrlEvidence({ status, sha256, verifiedAt, expiresAt }: CrlEvidenceView): TlsCrlEvidence {
  return Object.freeze({
    status: status as TlsRevocationState,
    sha256: sha256 as string,
    verifiedAt: verifiedAt as string,
    expiresAt: expiresAt as string,
  });
}

export function currentCrlEvidence(crl: unknown, now: number): TlsCrlEvidence | null {
  if (!isCrlEvidence(crl)) return null;
  const view = crl as CrlEvidenceView;
  const verifiedAt = instant(view.verifiedAt);
  const expiresAt = instant(view.expiresAt);
  // Match the seven-day holding period for the existing TLS evidence.
  if (!(verifiedAt <= now && now - verifiedAt <= 7 * 24 * 60 * 60 * 1000 && now < expiresAt)) return null;
  return crl as TlsCrlEvidence;
}
