import { Buffer } from 'node:buffer';
import { createHash } from 'node:crypto';
import { getOwnHost } from './own-host.mjs';
// 保存済み TLS 参照証跡（自社ドメインのプロトコルと CRL）の検証と凍結。
// node:crypto は @types/node の静的 import で受ける。
import { isRecord } from './web-types.mjs';
const hash = /^[a-f0-9]{64}$/;
const identifiers = ['SSLv2', 'SSLv3', 'TLS1', 'TLS1_1', 'TLS1_2', 'TLS1_3'];
const states = ['offered', 'not-offered', 'unverified'];
const revocationStates = new Set(['verified-not-listed', 'verified-revoked']);
const utc = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/;
function instant(value) {
    if (!utc.test((value ?? '')))
        return NaN;
    const parsed = Date.parse(value);
    return Number.isFinite(parsed) && new Date(parsed).toISOString() === value ? parsed : NaN;
}
export function prepareTlsReference(bytes, expectedDigest) {
    if (!hash.test((expectedDigest ?? '')) || createHash('sha256').update(bytes).digest('hex') !== expectedDigest) {
        throw new Error('TLS reference digest mismatch.');
    }
    const parsed = JSON.parse(typeof bytes === 'string' ? bytes : Buffer.from(bytes).toString('utf8'));
    if (!isRecord(parsed)) {
        throw new Error('Invalid TLS reference.');
    }
    const { host, observedAt, leafSha256, protocols, crl, intermediateCrl } = parsed;
    if (host !== getOwnHost() || !hash.test((leafSha256 ?? '')) || !Number.isFinite(instant(observedAt))
        || !protocols || Object.keys(protocols).length !== identifiers.length
        || identifiers.some((id) => !Object.hasOwn(protocols, id)
            || !states.includes(protocols[id]))
        || !isCrlEvidence(crl)
        || (intermediateCrl !== undefined && (!isCrlEvidence(intermediateCrl)
            || !hash.test((intermediateCrl.certificateSha256 ?? ''))
            || intermediateCrl.certificateSha256 === leafSha256))) {
        throw new Error('Invalid TLS reference.');
    }
    return Object.freeze({ host, observedAt, leafSha256,
        protocols: Object.freeze(Object.fromEntries(identifiers.map((id) => [id, protocols[id]]))),
        crl: freezeCrlEvidence(crl),
        ...(intermediateCrl ? { intermediateCrl: Object.freeze({
                ...freezeCrlEvidence(intermediateCrl),
                certificateSha256: intermediateCrl.certificateSha256,
            }) } : {}),
    });
}
function isCrlEvidence(crl) {
    if (!isRecord(crl))
        return false;
    const view = crl;
    return revocationStates.has(view.status) && hash.test((view.sha256 ?? ''))
        && instant(view.verifiedAt) < instant(view.expiresAt);
}
function freezeCrlEvidence({ status, sha256, verifiedAt, expiresAt }) {
    return Object.freeze({
        status: status,
        sha256: sha256,
        verifiedAt: verifiedAt,
        expiresAt: expiresAt,
    });
}
export function currentCrlEvidence(crl, now) {
    if (!isCrlEvidence(crl))
        return null;
    const view = crl;
    const verifiedAt = instant(view.verifiedAt);
    const expiresAt = instant(view.expiresAt);
    // Match the seven-day holding period for the existing TLS evidence.
    if (!(verifiedAt <= now && now - verifiedAt <= 7 * 24 * 60 * 60 * 1000 && now < expiresAt))
        return null;
    return crl;
}
