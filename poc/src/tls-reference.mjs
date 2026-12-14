import { Buffer } from 'node:buffer';
import { createHash } from 'node:crypto';
import { getOwnHost } from './own-host.mjs';
// 保存済み TLS 参照証跡（自社ドメインのプロトコルと CRL）の検証と凍結。
// node:crypto は @types/node の静的 import で受ける。
import { isRecord } from './web-types.mjs';
const hash = /^[a-f0-9]{64}$/;
const identifiers = ['SSLv2', 'SSLv3', 'TLS1', 'TLS1_1', 'TLS1_2', 'TLS1_3'];
const states = ['offered', 'not-offered', 'unverified'];
const protocolStates = new Set(states);
const revocationStates = new Set(['verified-not-listed', 'verified-revoked']);
const utc = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/;
function instant(value) {
    if (typeof value !== 'string' || !utc.test(value))
        return NaN;
    const parsed = Date.parse(value);
    return Number.isFinite(parsed) && new Date(parsed).toISOString() === value ? parsed : NaN;
}
function isProtocolState(value) {
    return typeof value === 'string' && protocolStates.has(value);
}
function isRevocationState(value) {
    return typeof value === 'string' && revocationStates.has(value);
}
/** プロトコル欄の実行時検証。不正な入力は null。 */
function parseProtocols(value) {
    if (!isRecord(value))
        return null;
    if (Object.keys(value).length !== identifiers.length)
        return null;
    const sslv2 = value['SSLv2'];
    const sslv3 = value['SSLv3'];
    const tls1 = value['TLS1'];
    const tls11 = value['TLS1_1'];
    const tls12 = value['TLS1_2'];
    const tls13 = value['TLS1_3'];
    if (!isProtocolState(sslv2) || !isProtocolState(sslv3) || !isProtocolState(tls1)
        || !isProtocolState(tls11) || !isProtocolState(tls12) || !isProtocolState(tls13))
        return null;
    return Object.freeze({
        SSLv2: sslv2, SSLv3: sslv3, TLS1: tls1, TLS1_1: tls11, TLS1_2: tls12, TLS1_3: tls13,
    });
}
/** CRL 証跡の実行時検証。不正な入力は null。 */
function parseCrlEvidence(value) {
    if (!isRecord(value))
        return null;
    const status = value['status'];
    const sha256 = value['sha256'];
    const verifiedAt = value['verifiedAt'];
    const expiresAt = value['expiresAt'];
    if (!isRevocationState(status))
        return null;
    if (typeof sha256 !== 'string' || !hash.test(sha256))
        return null;
    if (typeof verifiedAt !== 'string' || typeof expiresAt !== 'string')
        return null;
    if (!(instant(verifiedAt) < instant(expiresAt)))
        return null;
    return Object.freeze({ status, sha256, verifiedAt, expiresAt });
}
/** 中間証明書の CRL 証跡の実行時検証。対象証明書がリーフと同一なら不正として null。 */
function parseIntermediateCrlEvidence(value, leafSha256) {
    const base = parseCrlEvidence(value);
    if (base === null || !isRecord(value))
        return null;
    const certificateSha256 = value['certificateSha256'];
    if (typeof certificateSha256 !== 'string' || !hash.test(certificateSha256))
        return null;
    if (certificateSha256 === leafSha256)
        return null;
    return Object.freeze({ ...base, certificateSha256 });
}
function isCrlEvidence(value) {
    return parseCrlEvidence(value) !== null;
}
export function prepareTlsReference(bytes, expectedDigest) {
    if (typeof expectedDigest !== 'string' || !hash.test(expectedDigest)
        || createHash('sha256').update(bytes).digest('hex') !== expectedDigest) {
        throw new Error('TLS reference digest mismatch.');
    }
    const parsed = JSON.parse(typeof bytes === 'string' ? bytes : Buffer.from(bytes).toString('utf8'));
    if (!isRecord(parsed)) {
        throw new Error('Invalid TLS reference.');
    }
    const ownHost = getOwnHost();
    const host = parsed['host'];
    if (typeof host !== 'string' || host !== ownHost) {
        throw new Error('Invalid TLS reference.');
    }
    const leafSha256 = parsed['leafSha256'];
    if (typeof leafSha256 !== 'string' || !hash.test(leafSha256)) {
        throw new Error('Invalid TLS reference.');
    }
    const observedAt = parsed['observedAt'];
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
    const intermediateRaw = parsed['intermediateCrl'];
    let intermediateCrl;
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
export function currentCrlEvidence(crl, now) {
    if (!isCrlEvidence(crl))
        return null;
    const verifiedAt = instant(crl.verifiedAt);
    const expiresAt = instant(crl.expiresAt);
    // Match the seven-day holding period for the existing TLS evidence.
    if (!(verifiedAt <= now && now - verifiedAt <= 7 * 24 * 60 * 60 * 1000 && now < expiresAt))
        return null;
    return crl;
}
