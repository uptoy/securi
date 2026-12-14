import { Buffer } from 'node:buffer';
import { createHash } from 'node:crypto';

import { getOwnHost } from './own-host.mjs';
// 保存済み TLS 参照証跡（自社ドメインのプロトコルと CRL）の検証と凍結。
// node:crypto は @types/node の静的 import で受ける。
import { isRecord } from './web-types.mjs';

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

const hash = /^[a-f0-9]{64}$/;
const identifiers = ['SSLv2', 'SSLv3', 'TLS1', 'TLS1_1', 'TLS1_2', 'TLS1_3'] as const;
const states = ['offered', 'not-offered', 'unverified'] as const;
const protocolStates: ReadonlySet<string> = new Set(states);
const revocationStates: ReadonlySet<string> = new Set(['verified-not-listed', 'verified-revoked']);
const utc = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/;

function instant(value: unknown): number {
  if (typeof value !== 'string' || !utc.test(value)) return NaN;
  const parsed = Date.parse(value);
  return Number.isFinite(parsed) && new Date(parsed).toISOString() === value ? parsed : NaN;
}

function isProtocolState(value: unknown): value is TlsProtocolState {
  return typeof value === 'string' && protocolStates.has(value);
}

function isRevocationState(value: unknown): value is TlsRevocationState {
  return typeof value === 'string' && revocationStates.has(value);
}

/** プロトコル欄の実行時検証。不正な入力は null。 */
function parseProtocols(value: unknown): TlsReferenceProtocols | null {
  if (!isRecord(value)) return null;
  if (Object.keys(value).length !== identifiers.length) return null;
  const sslv2: unknown = value['SSLv2'];
  const sslv3: unknown = value['SSLv3'];
  const tls1: unknown = value['TLS1'];
  const tls11: unknown = value['TLS1_1'];
  const tls12: unknown = value['TLS1_2'];
  const tls13: unknown = value['TLS1_3'];
  if (!isProtocolState(sslv2) || !isProtocolState(sslv3) || !isProtocolState(tls1)
    || !isProtocolState(tls11) || !isProtocolState(tls12) || !isProtocolState(tls13)) return null;
  return Object.freeze({
    SSLv2: sslv2, SSLv3: sslv3, TLS1: tls1, TLS1_1: tls11, TLS1_2: tls12, TLS1_3: tls13,
  });
}

/** CRL 証跡の実行時検証。不正な入力は null。 */
function parseCrlEvidence(value: unknown): TlsCrlEvidence | null {
  if (!isRecord(value)) return null;
  const status: unknown = value['status'];
  const sha256: unknown = value['sha256'];
  const verifiedAt: unknown = value['verifiedAt'];
  const expiresAt: unknown = value['expiresAt'];
  if (!isRevocationState(status)) return null;
  if (typeof sha256 !== 'string' || !hash.test(sha256)) return null;
  if (typeof verifiedAt !== 'string' || typeof expiresAt !== 'string') return null;
  if (!(instant(verifiedAt) < instant(expiresAt))) return null;
  return Object.freeze({ status, sha256, verifiedAt, expiresAt });
}

/** 中間証明書の CRL 証跡の実行時検証。対象証明書がリーフと同一なら不正として null。 */
function parseIntermediateCrlEvidence(value: unknown, leafSha256: string): TlsIntermediateCrlEvidence | null {
  const base = parseCrlEvidence(value);
  if (base === null || !isRecord(value)) return null;
  const certificateSha256: unknown = value['certificateSha256'];
  if (typeof certificateSha256 !== 'string' || !hash.test(certificateSha256)) return null;
  if (certificateSha256 === leafSha256) return null;
  return Object.freeze({ ...base, certificateSha256 });
}

function isCrlEvidence(value: unknown): value is TlsCrlEvidence {
  return parseCrlEvidence(value) !== null;
}

export function prepareTlsReference(bytes: string | Uint8Array, expectedDigest: string | null | undefined): TlsReference {
  if (typeof expectedDigest !== 'string' || !hash.test(expectedDigest)
    || createHash('sha256').update(bytes).digest('hex') !== expectedDigest) {
    throw new Error('TLS reference digest mismatch.');
  }
  const parsed: unknown = JSON.parse(typeof bytes === 'string' ? bytes : Buffer.from(bytes).toString('utf8'));
  if (!isRecord(parsed)) {
    throw new Error('Invalid TLS reference.');
  }
  const ownHost = getOwnHost();
  const host: unknown = parsed['host'];
  if (typeof host !== 'string' || host !== ownHost) {
    throw new Error('Invalid TLS reference.');
  }
  const leafSha256: unknown = parsed['leafSha256'];
  if (typeof leafSha256 !== 'string' || !hash.test(leafSha256)) {
    throw new Error('Invalid TLS reference.');
  }
  const observedAt: unknown = parsed['observedAt'];
  if (typeof observedAt !== 'string' || !Number.isFinite(instant(observedAt))) {
    throw new Error('Invalid TLS reference.');
  }
  const protocols = parseProtocols(parsed['protocols']);
  if (protocols === null) {
    throw new Error('Invalid TLS reference.');
  }
  const crl = parseCrlEvidence(parsed['crl']);
  if (crl === null) {
    throw new Error('Invalid TLS reference.');
  }
  const intermediateRaw: unknown = parsed['intermediateCrl'];
  let intermediateCrl: TlsIntermediateCrlEvidence | undefined;
  if (intermediateRaw !== undefined) {
    const intermediate = parseIntermediateCrlEvidence(intermediateRaw, leafSha256);
    if (intermediate === null) {
      throw new Error('Invalid TLS reference.');
    }
    intermediateCrl = intermediate;
  }
  return Object.freeze({
    host, observedAt, leafSha256, protocols, crl,
    ...(intermediateCrl !== undefined ? { intermediateCrl } : {}),
  });
}

export function currentCrlEvidence(crl: unknown, now: number): TlsCrlEvidence | null {
  if (!isCrlEvidence(crl)) return null;
  const verifiedAt = instant(crl.verifiedAt);
  const expiresAt = instant(crl.expiresAt);
  // Match the seven-day holding period for the existing TLS evidence.
  if (!(verifiedAt <= now && now - verifiedAt <= 7 * 24 * 60 * 60 * 1000 && now < expiresAt)) return null;
  return crl;
}
