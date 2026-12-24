// 公開 HTTPS ルートへのパッシブ監査（公開 IPv4 への固定・TLS 観測・ヘッダー／クッキー検査・
// HTTP→HTTPS 転送確認）と、オフライン再生ブローカーへの接続口。
// 実行時動作は従来の web-passive.mjs と同一に保つ。
// node:* は @types/node の静的 import で型を取る。evaluate.mjs（等級判定）と
// web-score.mjs（offlineReplayView）は従来どおり文字列指定子の動的読込で最小型に絞る
// （いずれも初期化時に同期APIから使うため top-level await で読む）。
// 移行済みの own-host.mjs / detect/fingerprints.mjs / web-detailed-response.mjs /
// web-abort.mjs / web-types.mjs は実行時 import のまま使う。
import { Buffer } from 'node:buffer';
import { createHash } from 'node:crypto';
import { Resolver } from 'node:dns/promises';
import { request as httpRequestImpl } from 'node:http';
import { request as httpsRequestImpl } from 'node:https';
import { BlockList, isIPv4 as isIPv4Address } from 'node:net';
import { Readable, Transform, Writable } from 'node:stream';
import { pipeline } from 'node:stream/promises';
import { checkServerIdentity, connect as tlsConnect } from 'node:tls';
import { createGunzip, createInflate } from 'node:zlib';
import { getOwnOrigin } from './own-host.mjs';
import { NONPUBLIC_CIDRS } from './nonpublic.mjs';
import { RESPONSE_HEADER_NAMES } from './detect/fingerprints.mjs';
import { DETAILED_RESPONSE_HEADERS } from './web-detailed-response.mjs';
import { combineSignals } from './web-abort.mjs';
import { isRecord } from './web-types.mjs';
const requestHttp = httpRequestImpl;
const requestHttps = httpsRequestImpl;
const connectTls = tlsConnect;
const isIPv4 = (value) => typeof value === 'string' && isIPv4Address(value);
function isUnknownFn(value) {
    return typeof value === 'function';
}
function requireUnknownFn(value, label) {
    if (!isUnknownFn(value)) {
        throw new TypeError(`${label} を取得できませんでした`);
    }
    return value;
}
function gradeFieldsFrom(value, label) {
    if (!isRecord(value)) {
        throw new TypeError(`${label} の戻り値が不正です`);
    }
    const grade = value['grade'];
    const status = value['status'];
    if (typeof grade !== 'string' || typeof status !== 'string') {
        throw new TypeError(`${label} の戻り値が不正です`);
    }
    return { grade, status };
}
function cspFieldsFrom(value, label) {
    const gradeFields = gradeFieldsFrom(value, label);
    if (!isRecord(value)) {
        throw new TypeError(`${label} の戻り値が不正です`);
    }
    const hasFrameAncestors = value['hasFrameAncestors'];
    const frameAncestorsAllows = value['frameAncestorsAllows'];
    if (typeof hasFrameAncestors !== 'boolean' || typeof frameAncestorsAllows !== 'boolean') {
        throw new TypeError(`${label} の戻り値が不正です`);
    }
    return { ...gradeFields, hasFrameAncestors, frameAncestorsAllows };
}
const evaluateSpecifier = './evaluate.mjs';
const evaluateModule = await import(evaluateSpecifier);
const evaluateCertValue = isRecord(evaluateModule) ? evaluateModule['evaluateCert'] : undefined;
const evaluateCertRaw = requireUnknownFn(evaluateCertValue, './evaluate.mjs の evaluateCert');
const evaluateCert = (cert, now) => gradeFieldsFrom(evaluateCertRaw(cert, now), './evaluate.mjs の evaluateCert');
const evaluateHttpsRedirectValue = isRecord(evaluateModule) ? evaluateModule['evaluateHttpsRedirect'] : undefined;
const evaluateHttpsRedirectRaw = requireUnknownFn(evaluateHttpsRedirectValue, './evaluate.mjs の evaluateHttpsRedirect');
const evaluateHttpsRedirect = (redirect, host) => gradeFieldsFrom(evaluateHttpsRedirectRaw(redirect, host), './evaluate.mjs の evaluateHttpsRedirect');
// R12-02/R12-03 判定統一：ヘッダー・Cookie・frame の等級も CLI 簡易診断（evaluate.mjs）から付ける。
// 等級だけを載せ、evaluate の状態文（ヘッダー値・Cookie 名を含みうる）は報告に出さない。
const evaluateCookiesValue = isRecord(evaluateModule) ? evaluateModule['evaluateCookies'] : undefined;
const evaluateCookiesRaw = requireUnknownFn(evaluateCookiesValue, './evaluate.mjs の evaluateCookies');
const evaluateCookies = (setCookies, options) => gradeFieldsFrom(evaluateCookiesRaw(setCookies, options), './evaluate.mjs の evaluateCookies');
const evaluateCspValue = isRecord(evaluateModule) ? evaluateModule['evaluateCsp'] : undefined;
const evaluateCspRaw = requireUnknownFn(evaluateCspValue, './evaluate.mjs の evaluateCsp');
const evaluateCsp = (value) => cspFieldsFrom(evaluateCspRaw(value), './evaluate.mjs の evaluateCsp');
const evaluateFrameValue = isRecord(evaluateModule) ? evaluateModule['evaluateFrame'] : undefined;
const evaluateFrameRaw = requireUnknownFn(evaluateFrameValue, './evaluate.mjs の evaluateFrame');
const evaluateFrame = (input) => gradeFieldsFrom(evaluateFrameRaw(input), './evaluate.mjs の evaluateFrame');
const evaluateHstsValue = isRecord(evaluateModule) ? evaluateModule['evaluateHsts'] : undefined;
const evaluateHstsRaw = requireUnknownFn(evaluateHstsValue, './evaluate.mjs の evaluateHsts');
const evaluateHsts = (value) => gradeFieldsFrom(evaluateHstsRaw(value), './evaluate.mjs の evaluateHsts');
const evaluateNosniffValue = isRecord(evaluateModule) ? evaluateModule['evaluateNosniff'] : undefined;
const evaluateNosniffRaw = requireUnknownFn(evaluateNosniffValue, './evaluate.mjs の evaluateNosniff');
const evaluateNosniff = (value) => gradeFieldsFrom(evaluateNosniffRaw(value), './evaluate.mjs の evaluateNosniff');
const evaluateReferrerValue = isRecord(evaluateModule) ? evaluateModule['evaluateReferrer'] : undefined;
const evaluateReferrerRaw = requireUnknownFn(evaluateReferrerValue, './evaluate.mjs の evaluateReferrer');
const evaluateReferrer = (value) => gradeFieldsFrom(evaluateReferrerRaw(value), './evaluate.mjs の evaluateReferrer');
const gradeRankValue = isRecord(evaluateModule) ? evaluateModule['GRADE_RANK'] : undefined;
if (!isRecord(gradeRankValue)) {
    throw new TypeError('./evaluate.mjs の GRADE_RANK を取得できませんでした');
}
const gradeRankRecord = {};
for (const [rankName, rankValue] of Object.entries(gradeRankValue)) {
    if (typeof rankValue !== 'number') {
        throw new TypeError('./evaluate.mjs の GRADE_RANK を取得できませんでした');
    }
    gradeRankRecord[rankName] = rankValue;
}
const GRADE_RANK = Object.freeze(gradeRankRecord);
const webScoreSpecifier = './web-score.mjs';
const webScoreModule = await import(webScoreSpecifier);
const offlineReplayViewValue = isRecord(webScoreModule) ? webScoreModule['offlineReplayView'] : undefined;
const offlineReplayRaw = requireUnknownFn(offlineReplayViewValue, './web-score.mjs の offlineReplayView');
const offlineReplayView = (replay) => {
    const result = offlineReplayRaw(replay);
    if (result === null)
        return null;
    if (!isRecord(result)) {
        throw new TypeError('./web-score.mjs の offlineReplayView の戻り値が不正です');
    }
    return result;
};
// Per-request timeout combined with an optional external (consent/abort)
// signal, so revocation cancels the socket instead of only discarding the
// late result at the audit layer. No external signal keeps the timeout alone.
function withExternalSignal(timeoutSignal, externalSignal) {
    return externalSignal ? combineSignals([timeoutSignal, externalSignal]) : timeoutSignal;
}
const TARGET_SYNTAX = /^https:\/\/([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+)(?::443)?\/?$/i;
const DNS_TIMEOUT_MS = 2_500;
const REQUEST_TIMEOUT_MS = 5_000;
const REDIRECT_TIMEOUT_MS = 3_000;
const MAX_HTML_BYTES = 512 * 1024;
const MAX_ERROR_SNIPPET_BYTES = 8 * 1024;
const SCRIPT_BYTES = 128 * 1024;
const SCRIPT_TOTAL_MS = 3_000;
const SCRIPT_REQUEST_MS = 1_200;
const SCRIPT_REQUESTS = 8;
const SCRIPT_PATH = /^(?:\/[a-z0-9_-][a-z0-9._-]*)*\/[a-z0-9_-][a-z0-9._-]*\.(?:m?js)$/i;
const SCRIPT_QUERY = /^\?ver=[0-9][a-z0-9._-]{0,39}$/i;
const SCRIPT_TYPE = /^(?:application|text)\/(?:x-)?(?:javascript|ecmascript)$/i;
const SAME_SITE_VALUES = new Set(['strict', 'lax', 'none']);
const CERTIFICATE_FAILURES = new Map([
    ['CERT_HAS_EXPIRED', '証明書の期限切れ'],
    ['CERT_NOT_YET_VALID', '証明書の有効開始日時前'],
    ['ERR_TLS_CERT_ALTNAME_INVALID', '証明書名と登録ホスト名の不一致'],
    ['DEPTH_ZERO_SELF_SIGNED_CERT', '自己署名証明書を信頼できません'],
    ['SELF_SIGNED_CERT_IN_CHAIN', '自己署名を含むチェーンを信頼できません'],
    ['UNABLE_TO_VERIFY_LEAF_SIGNATURE', '証明書チェーンを検証できません'],
    ['UNABLE_TO_GET_ISSUER_CERT_LOCALLY', '発行元を信頼できません'],
]);
const VALID_PROTOCOLS = new Set(['SSLv3', 'TLSv1', 'TLSv1.1', 'TLSv1.2', 'TLSv1.3']);
const MODERN_TLS_VERSIONS = ['TLSv1.2', 'TLSv1.3'];
const CIPHER_NAME = /^[A-Z0-9][A-Z0-9_-]{0,95}$/;
const NONPUBLIC = new BlockList();
// Exclude whole special-use blocks (canonical ranges: nonpublic.mjs), including globally reachable protocol exceptions.
for (const [address, mask] of NONPUBLIC_CIDRS) {
    NONPUBLIC.addSubnet(address, mask, 'ipv4');
}
export class PassiveAuditError extends Error {
    code;
    constructor(code, message) {
        super(message);
        this.name = 'PassiveAuditError';
        this.code = code;
    }
}
export function parsePublicAuditTarget(raw) {
    const match = typeof raw === 'string' && raw.length <= 270 ? TARGET_SYNTAX.exec(raw) : null;
    if (match === null || match[0] !== raw) {
        throw new PassiveAuditError('invalid-target', '公開 HTTPS のルート URL を入力してください。');
    }
    const hostRaw = match[1];
    if (hostRaw === undefined) {
        throw new PassiveAuditError('invalid-target', '公開 HTTPS のルート URL を入力してください。');
    }
    const host = hostRaw.toLowerCase();
    const lastLabel = host.split('.').at(-1) ?? '';
    // WHATWG rewrites numeric hosts (including octal/hex spellings) into IP literals.
    if (host.length > 253 || !/[a-z]/i.test(lastLabel) || isIPv4(host)) {
        throw new PassiveAuditError('invalid-target', 'ホスト名を指定してください。');
    }
    let canonical;
    try {
        canonical = new URL(`https://${host}/`).hostname;
    }
    catch {
        throw new PassiveAuditError('invalid-target', '有効なホスト名を指定してください。');
    }
    if (canonical !== host)
        throw new PassiveAuditError('invalid-target', '有効なホスト名を指定してください。');
    return `https://${host}/`;
}
export function validatePassiveTarget(raw, allowedHosts = []) {
    const target = parsePublicAuditTarget(raw);
    if (!new Set(allowedHosts).has(new URL(target).hostname)) {
        throw new PassiveAuditError('host-not-allowed', '登録済みの診断対象を選択してください。');
    }
    return target;
}
async function resolvePublicAddress(host, makeResolver, dnsTimeoutMs, externalSignal) {
    const isExternallyAborted = () => externalSignal?.aborted === true;
    // Pre-aborted external signal: emit no DNS query at all. This check must
    // precede resolve4 because cancel() before start is a no-op, so racing an
    // already-rejected abort promise would still send the query.
    if (isExternallyAborted()) {
        throw new PassiveAuditError('dns-aborted', '公開 IPv4 アドレスの確認が中断されました。');
    }
    const resolver = makeResolver();
    if (isExternallyAborted()) {
        throw new PassiveAuditError('dns-aborted', '公開 IPv4 アドレスの確認が中断されました。');
    }
    let timer = undefined;
    const abortHandler = { current: undefined };
    const deadline = new Promise((_resolve, reject) => {
        timer = setTimeout(() => {
            reject(new Error('DNS deadline reached.'));
            try {
                resolver.cancel?.();
            }
            catch { /* The hard deadline still applies. */ }
        }, dnsTimeoutMs);
    });
    const aborted = externalSignal ? new Promise((_resolve, reject) => {
        const onAbort = () => {
            reject(externalSignal.reason instanceof Error ? externalSignal.reason : new Error('aborted'));
            try {
                resolver.cancel?.();
            }
            catch { /* The hard deadline still applies. */ }
        };
        abortHandler.current = onAbort;
        if (externalSignal.aborted)
            onAbort();
        else
            externalSignal.addEventListener('abort', onAbort, { once: true });
    }) : null;
    let addresses;
    try {
        addresses = await Promise.race(aborted
            ? [resolver.resolve4(host), deadline, aborted]
            : [resolver.resolve4(host), deadline]);
    }
    catch {
        if (isExternallyAborted()) {
            throw new PassiveAuditError('dns-aborted', '公開 IPv4 アドレスの確認が中断されました。');
        }
        throw new PassiveAuditError('dns-unavailable', '公開 IPv4 アドレスを確認できませんでした。');
    }
    finally {
        clearTimeout(timer);
        if (externalSignal !== undefined && abortHandler.current !== undefined) {
            externalSignal.removeEventListener('abort', abortHandler.current);
        }
    }
    if (!Array.isArray(addresses) || !addresses.length
        || addresses.some((address) => typeof address !== 'string' || !isIPv4(address) || NONPUBLIC.check(address, 'ipv4'))) {
        throw new PassiveAuditError('address-not-allowed', '対象の接続先は公開 IPv4 の条件を満たしません。');
    }
    const firstAddress = addresses[0];
    if (typeof firstAddress !== 'string') {
        throw new PassiveAuditError('address-not-allowed', '対象の接続先は公開 IPv4 の条件を満たしません。');
    }
    return firstAddress;
}
const CERT_SIGNATURE_NAMES = new Map([
    ['2a864886f70d010104', 'RSA-MD5'],
    ['2a864886f70d010105', 'RSA-SHA1'],
    ['2a864886f70d01010a', 'RSA-PSS'],
    ['2a864886f70d01010b', 'RSA-SHA256'],
    ['2a864886f70d01010c', 'RSA-SHA384'],
    ['2a864886f70d01010d', 'RSA-SHA512'],
    ['2a8648ce3d0401', 'ECDSA-SHA1'],
    ['2a8648ce3d040302', 'ECDSA-SHA256'],
    ['2a8648ce3d040303', 'ECDSA-SHA384'],
    ['2a8648ce3d040304', 'ECDSA-SHA512'],
    ['2b6570', 'Ed25519'],
    ['2b6571', 'Ed448'],
]);
function derPart(bytes, offset, limit, tag) {
    const tagByte = bytes[offset];
    const lengthByte = bytes[offset + 1];
    if (offset + 2 > limit || tagByte !== tag || lengthByte === undefined)
        return null;
    let start = offset + 2;
    let length = lengthByte;
    if (length > 127) {
        const octets = length & 127;
        if (octets < 1 || octets > 3 || start + octets > limit || bytes[start] === 0)
            return null;
        length = 0;
        for (let i = 0; i < octets; i++) {
            const octet = bytes[start];
            if (octet === undefined)
                return null;
            length = length * 256 + octet;
            start += 1;
        }
    }
    return start + length <= limit ? { start, end: start + length } : null;
}
// The signature algorithm is the second field of the outer Certificate SEQUENCE.
// Node 22 exposes the DER certificate, but not the signature algorithm property.
function certificateSignatureName(bytes) {
    if (!Buffer.isBuffer(bytes))
        return null;
    const buf = bytes;
    const certificate = derPart(buf, 0, buf.length, 0x30);
    if (!certificate || certificate.end !== buf.length)
        return null;
    const body = derPart(buf, certificate.start, certificate.end, 0x30);
    const algorithm = body && derPart(buf, body.end, certificate.end, 0x30);
    const oid = algorithm && derPart(buf, algorithm.start, algorithm.end, 0x06);
    if (!oid || oid.end - oid.start > 16)
        return null;
    return CERT_SIGNATURE_NAMES.get(buf.subarray(oid.start, oid.end).toString('hex')) ?? null;
}
// Cap extraction at the display limit (web-tls-checks MAX_DNS_SANS) so a
// certificate with thousands of SANs cannot bloat the observation payload.
const MAX_DNS_SANS = 50;
const IPV4_LITERAL = /^\d{1,3}(?:\.\d{1,3}){3}$/;
// First finite date wins; Symbol/BigInt/object inputs never throw or coerce.
function finiteDateOrNull(value) {
    try {
        if (typeof value !== 'string' && typeof value !== 'number' && !(value instanceof Date))
            return null;
        const date = value instanceof Date ? new Date(value.getTime()) : new Date(value);
        return Number.isFinite(date.getTime()) ? date : null;
    }
    catch {
        return null;
    }
}
function tlsObservation(socket, host) {
    const authorized = socket?.authorized === true;
    const version = socket?.getProtocol?.();
    const cipher = authorized ? socket.getCipher?.() : null;
    const cipherSuite = [cipher?.standardName, cipher?.name].find((name) => typeof name === 'string' && name !== 'UNKNOWN' && CIPHER_NAME.test(name));
    const peer = socket?.getPeerCertificate?.();
    const issuerView = isRecord(peer?.issuer) ? peer.issuer : undefined;
    const rawIssuer = issuerView?.['CN'] ?? issuerView?.['O'];
    let issuer = null;
    if (typeof rawIssuer === 'string') {
        const cleanedIssuer = rawIssuer.replace(/[\p{C}\p{Zl}\p{Zp}]/gu, '').trim().slice(0, 100);
        if (cleanedIssuer !== '')
            issuer = cleanedIssuer;
    }
    const certificate = authorized ? socket.getPeerX509Certificate?.() : undefined;
    const leafSha256 = certificate?.fingerprint256?.replaceAll(':', '').toLowerCase();
    const sanMatch = certificate?.checkHost(host, { subject: 'never' });
    const dnsSanVerified = certificate ? Boolean(sanMatch) : null;
    const matchedDnsSan = typeof sanMatch === 'string' && /^(?:\*\.)?[a-z0-9-]+(?:\.[a-z0-9-]+)+$/i.test(sanMatch)
        && sanMatch.length <= 253 ? sanMatch : null;
    // すでに観測した証明書から DNS SAN の名前だけを一覧にする（IP 等の SAN 種別は含めない）。
    // Typed non-DNS entries (IP Address:, email:, ...) are dropped; bare IPv4
    // literals are dropped even though they match the hostname shape.
    const sanText = certificate?.subjectAltName ?? peer?.subjectaltname;
    const dnsSans = [...new Set((typeof sanText === 'string' ? sanText : '')
            .split(',')
            .map((entry) => entry.trim())
            .filter((entry) => /^DNS:/i.test(entry) || !entry.includes(':'))
            .map((entry) => entry.replace(/^DNS:/i, '').trim())
            .filter((name) => /^(?:\*\.)?[a-z0-9-]+(?:\.[a-z0-9-]+)+$/i.test(name)
            && name.length <= 253 && !IPV4_LITERAL.test(name)))].slice(0, MAX_DNS_SANS);
    const peerInfoAccess = isRecord(peer?.infoAccess) ? peer.infoAccess : undefined;
    const ocspUris = peerInfoAccess?.['OCSP - URI'];
    const ocspResponderAdvertised = authorized && Buffer.isBuffer(peer?.raw)
        ? Array.isArray(ocspUris) && ocspUris.length > 0
        : undefined;
    const issuerExpiries = [];
    const intermediateOcsp = [];
    const seen = new Set(certificate ? [certificate.fingerprint256] : []);
    for (let issuerCert = certificate?.issuerCertificate; issuerCert && seen.size < 8; issuerCert = issuerCert.issuerCertificate) {
        if (seen.has(issuerCert.fingerprint256))
            break;
        seen.add(issuerCert.fingerprint256);
        const issued = issuerCert.checkIssued(issuerCert);
        if (issued === true)
            break;
        const expiry = new Date(issuerCert.validTo ?? '');
        if (Number.isFinite(expiry.getTime()))
            issuerExpiries.push(expiry);
        const fingerprint = issuerCert.fingerprint256?.replaceAll(':', '').toLowerCase();
        if (fingerprint !== undefined && /^[a-f0-9]{64}$/.test(fingerprint)) {
            const legacy = issuerCert.toLegacyObject?.();
            const legacyInfo = isRecord(legacy) && isRecord(legacy['infoAccess']) ? legacy['infoAccess'] : undefined;
            const responderUris = legacyInfo?.['OCSP - URI'];
            intermediateOcsp.push({
                fingerprint,
                responderAdvertised: Array.isArray(responderUris) && responderUris.length > 0,
            });
        }
    }
    const validFrom = finiteDateOrNull(peer?.valid_from)
        ?? finiteDateOrNull(certificate?.validFrom) ?? new Date('');
    const validTo = finiteDateOrNull(peer?.valid_to) ?? new Date('');
    return {
        version: typeof version === 'string' && VALID_PROTOCOLS.has(version) ? version : null,
        cipherSuite: cipherSuite ?? null,
        validFrom,
        validTo,
        authorized,
        issuer,
        dnsSanVerified,
        matchedDnsSan,
        dnsSans,
        signatureAlgorithm: certificate ? certificateSignatureName(certificate.raw) : null,
        issuerExpiries,
        intermediateOcsp,
        ...(leafSha256 !== undefined && /^[a-f0-9]{64}$/.test(leafSha256) && { leafSha256 }),
        ...(ocspResponderAdvertised !== undefined && { ocspResponderAdvertised }),
    };
}
// One ordinary, certificate-verified connection at the other modern TLS version.
// The caller supplies the target's own hostname and the public IPv4 already
// pinned for its root HTTPS pass, so this adds no new destination: the same
// address on port 443 with SNI and certificate verification for that host.
// No HTTP, weak-version offers, cipher enumeration, or fallback to a new address.
export async function observeSecondModernTls(host, address, firstVersion, dial = connectTls, signal) {
    let targetHost = null;
    try {
        if (typeof host === 'string' && parsePublicAuditTarget(`https://${host}/`) === `https://${host}/`) {
            targetHost = host;
        }
    }
    catch {
        // Not a canonical audit hostname; fail soft like every other refusal below.
    }
    if (targetHost === null || typeof address !== 'string' || !isIPv4(address) || NONPUBLIC.check(address, 'ipv4')
        || typeof firstVersion !== 'string' || !MODERN_TLS_VERSIONS.includes(firstVersion) || signal?.aborted === true)
        return null;
    const version = firstVersion === 'TLSv1.3' ? 'TLSv1.2' : 'TLSv1.3';
    return new Promise((resolve) => {
        let socket = undefined;
        let settled = false;
        let timer = undefined;
        const onAbort = () => { finish(null); };
        const finish = (result) => {
            if (settled)
                return;
            settled = true;
            clearTimeout(timer);
            signal?.removeEventListener('abort', onAbort);
            socket?.destroy();
            resolve(result);
        };
        try {
            socket = dial({
                host: address, family: 4, port: 443, servername: targetHost, rejectUnauthorized: true,
                checkServerIdentity: (_name, cert) => checkServerIdentity(targetHost, cert),
                minVersion: version, maxVersion: version,
                ...(signal ? { signal } : {}),
            });
            if (signal)
                signal.addEventListener('abort', onAbort, { once: true });
            socket.once('error', () => { finish(null); });
            socket.once('secureConnect', () => {
                const name = socket?.getCipher()?.standardName;
                finish(socket !== undefined && socket.authorized === true && socket.getProtocol() === version
                    ? { version, cipherSuite: typeof name === 'string' && CIPHER_NAME.test(name) ? name : null, observedAt: new Date() }
                    : null);
            });
            timer = setTimeout(() => { finish(null); }, 1250);
        }
        catch {
            finish(null);
        }
    });
}
function isSuccessfulResponse(status) {
    return typeof status === 'number' && Number.isInteger(status) && status >= 200 && status < 300;
}
function isErrorResponse(status) {
    return typeof status === 'number' && Number.isInteger(status) && status >= 400 && status <= 599;
}
// All checks here read received responses only; no script runs. Dynamic results use other check IDs.
const STATIC = 'static';
// Directive names of every enforced policy. Values (nonces, hosts) never leave this function.
export function cspDirectiveNames(value) {
    // 配列ヘッダーはカンマ結合で読む（headerFieldText。upgradeInsecureRequests 等の
    // 生のヘッダー読みが配列を欠落扱いにしない）。区切りは CSP の ASCII 空白だけとする。
    return new Set(headerFieldText(value).split(/[;,]/).map((part) => /^[a-z][a-z0-9-]{0,40}(?=[ \t\n\f\r]|$)/i.exec(part.replace(/^[ \t\n\f\r]+/, ''))?.[0].toLowerCase())
        .filter((name) => Boolean(name)));
}
// Candidate-grade script-policy weakness booleans for the effective script
// directives under the CSP3 fallback chains, resolved independently:
// script-src-elem -> script-src -> default-src, script-src-attr -> script-src
// -> default-src, and script-src -> default-src. The top-level fields are the
// aggregate over the three resolutions (`directive` names the first weak
// resolution, else the most specific effective one); `elem`/`attr`/`script`
// carry each resolution separately. Duplicate directives: first wins. Only
// standard keyword classes are reported; nonce/hash/host values never leave
// this function. 'unsafe-inline' is suppressed only by a syntactically valid
// nonce/hash token in the same resolved directive (CSP3 ignores it then).
const CSP_VALID_NONCE = /^'nonce-[a-z0-9+\/=_-]+'$/;
const CSP_VALID_HASH = /^'sha(?:256|384|512)-[a-z0-9+\/=_-]+'$/;
const CSP_HOST_WILDCARD = /^https?:\/\/\*(?=$|[:/?#])/;
export function cspScriptWeaknesses(value) {
    const blank = () => ({ directive: null, unsafeInline: false, unsafeEval: false, wildcard: false });
    const directives = new Map();
    // 配列ヘッダーはカンマ結合で読む（headerFieldText）。区切りは CSP の ASCII 空白だけとする。
    for (const policy of headerFieldText(value).split(/[;,]/)) {
        const match = /^[ \t\n\f\r]*([a-z][a-z0-9-]*)(?:[ \t\n\f\r]+([\s\S]*))?$/i.exec(policy);
        if (!match)
            continue;
        const nameRaw = match[1];
        if (nameRaw === undefined)
            continue;
        const name = nameRaw.toLowerCase();
        if (directives.has(name))
            continue;
        directives.set(name, new Set((match[2] ?? '').split(/[ \t\n\f\r]+/).filter(Boolean).map((token) => token.toLowerCase())));
    }
    const resolve = (...chain) => {
        for (const name of chain) {
            const tokens = directives.get(name);
            if (tokens === undefined)
                continue;
            const hasNonceOrHash = [...tokens].some((token) => CSP_VALID_NONCE.test(token) || CSP_VALID_HASH.test(token));
            return {
                directive: name,
                unsafeInline: tokens.has("'unsafe-inline'") && !hasNonceOrHash,
                unsafeEval: tokens.has("'unsafe-eval'"),
                wildcard: [...tokens].some((token) => token === '*' || token === 'http:'
                    || token === 'data:' || token === 'blob:' || CSP_HOST_WILDCARD.test(token)),
            };
        }
        return blank();
    };
    const elem = resolve('script-src-elem', 'script-src', 'default-src');
    const attr = resolve('script-src-attr', 'script-src', 'default-src');
    const script = resolve('script-src', 'default-src');
    const resolutions = [elem, attr, script];
    const weak = resolutions.find((resolution) => resolution.unsafeInline || resolution.unsafeEval || resolution.wildcard);
    return {
        directive: (weak ?? resolutions.find((resolution) => resolution.directive !== null) ?? blank()).directive,
        unsafeInline: resolutions.some((resolution) => resolution.unsafeInline),
        unsafeEval: resolutions.some((resolution) => resolution.unsafeEval),
        wildcard: resolutions.some((resolution) => resolution.wildcard),
        elem,
        attr,
        script,
    };
}
function upgradeInsecureRequests(headers, httpStatus) {
    if (!isSuccessfulResponse(httpStatus))
        return null;
    return cspDirectiveNames(headers['content-security-policy']).has('upgrade-insecure-requests');
}
// Shared by the Set-Cookie check (static) and browser cookie observations (dynamic): same rule, same wording.
export function summarizeCookieAttributes(list, { label = 'Set-Cookie' } = {}) {
    const counts = {
        unreadable: 0, withoutSecure: 0, withoutHttpOnly: 0, withoutSameSite: 0, insecureNone: 0,
        hostPrefixed: 0, securePrefixed: 0, malformedHostPrefix: 0, malformedSecurePrefix: 0,
    };
    for (const flags of list) {
        if (!flags) {
            counts.unreadable += 1;
            continue;
        }
        if (flags.secure !== true)
            counts.withoutSecure += 1;
        if (flags.httpOnly !== true)
            counts.withoutHttpOnly += 1;
        if (flags.sameSite === undefined || flags.sameSite === null || flags.sameSite === '')
            counts.withoutSameSite += 1;
        if (flags.sameSite === 'none' && flags.secure !== true)
            counts.insecureNone += 1;
        // Prefix booleans are optional: dynamic observations do not carry them and stay uncounted.
        if (flags.hostPrefix === true)
            counts.hostPrefixed += 1;
        if (flags.securePrefix === true)
            counts.securePrefixed += 1;
        if (flags.hostPrefix === true && !(flags.secure === true && flags.pathIsSlash === true && flags.domainDeclared !== true))
            counts.malformedHostPrefix += 1;
        if (flags.securePrefix === true && flags.secure !== true)
            counts.malformedSecurePrefix += 1;
    }
    const parsed = list.length - counts.unreadable;
    const observations = [`${label} ${String(list.length)} 件`];
    if (counts.unreadable)
        observations.push(`判読不能 ${String(counts.unreadable)} 件`);
    if (parsed) {
        observations.push(`Secure なし ${String(counts.withoutSecure)}/${String(parsed)} 件`, `HttpOnly なし ${String(counts.withoutHttpOnly)}/${String(parsed)} 件`, `SameSite の有効値なし ${String(counts.withoutSameSite)}/${String(parsed)} 件`, `SameSite=None かつ Secure なし ${String(counts.insecureNone)}/${String(parsed)} 件`);
        if (counts.hostPrefixed)
            observations.push(`__Host- プレフィックス ${String(counts.hostPrefixed)}/${String(parsed)} 件`);
        if (counts.securePrefixed)
            observations.push(`__Secure- プレフィックス ${String(counts.securePrefixed)}/${String(parsed)} 件`);
        if (counts.malformedHostPrefix)
            observations.push(`__Host- の必須条件（Secure・Path=/・Domain なし）を満たさない ${String(counts.malformedHostPrefix)} 件`);
        if (counts.malformedSecurePrefix)
            observations.push(`__Secure- の必須条件（Secure）を満たさない ${String(counts.malformedSecurePrefix)} 件`);
    }
    const needsReview = counts.withoutSecure > 0 || counts.withoutSameSite > 0
        || counts.malformedHostPrefix > 0 || counts.malformedSecurePrefix > 0;
    return { status: needsReview ? 'review' : (counts.unreadable ? 'unverified' : 'observed'), parsed, observations };
}
const SCRIPT_COOKIES_UNVERIFIED = 'JavaScript（document.cookie）や外部スクリプトが設定する Cookie と、他の応答の Cookie は未確認です。';
function parseCookieFlags(header) {
    const nameMatch = typeof header === 'string'
        ? /^[ \t]*([!#$%&'*+.\w`|~-]+)[ \t]*=/.exec(header) : null;
    if (!nameMatch || typeof header !== 'string')
        return null;
    // Only prefix booleans leave this function; the cookie name itself is discarded.
    const cookieName = nameMatch[1];
    if (cookieName === undefined)
        return null;
    const hostPrefix = /^__host-/i.test(cookieName);
    const securePrefix = /^__secure-/i.test(cookieName);
    const [, ...attributes] = header.split(';');
    let secure = false;
    let httpOnly = false;
    let sameSite = null;
    let domainDeclared = false;
    let pathDeclared = false;
    let pathIsSlash = false;
    let expiresDeclared = false;
    let maxAgeDeclared = false;
    let partitioned = false;
    for (const attribute of attributes) {
        const separator = attribute.indexOf('=');
        const name = (separator === -1 ? attribute : attribute.slice(0, separator)).trim().toLowerCase();
        if (name === 'secure')
            secure = true;
        if (name === 'httponly')
            httpOnly = true;
        if (name === 'partitioned')
            partitioned = true;
        if (name === 'samesite') {
            const value = separator === -1 ? '' : attribute.slice(separator + 1).trim().toLowerCase();
            sameSite = SAME_SITE_VALUES.has(value) ? value : null;
        }
        if (separator !== -1 && attribute.slice(separator + 1).trim()) {
            if (name === 'domain')
                domainDeclared = true;
            if (name === 'path') {
                pathDeclared = true;
                if (attribute.slice(separator + 1).trim() === '/')
                    pathIsSlash = true;
            }
            if (name === 'expires')
                expiresDeclared = true;
            if (name === 'max-age')
                maxAgeDeclared = true;
        }
    }
    return {
        secure, httpOnly, sameSite, domainDeclared, pathDeclared, pathIsSlash,
        expiresDeclared, maxAgeDeclared, hostPrefix, securePrefix, partitioned,
    };
}
function cookieCheck(setCookie, httpStatus, method) {
    const details = {
        id: 'cookie-flags', category: 'cookies', title: '公開ルートの Cookie 属性', field: 'set-cookie', scoreable: false,
        analysis: STATIC,
        source: `静的解析（対象ホストの公開 HTTPS ルートの ${method} 応答の Set-Cookie。スクリプトは実行していません）`,
        sourceUrl: 'https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Set-Cookie',
        criterion: '受信した Set-Cookie の Secure と SameSite の明示値（Strict・Lax・None）を確認します。SameSite=None には Secure が必要です。HttpOnly は Cookie の用途に応じて要否を判断します。Domain・Path・Expires・Max-Age は値が記載された件数を数えます。__Host- プレフィックスには Secure・Path=/・Domain なし、__Secure- プレフィックスには Secure が必要で、満たさない Cookie は要確認とします。Partitioned の記載も数えます。',
        recommendation: 'HTTPS 専用の Cookie に Secure と用途に合う SameSite を指定します。認証・セッション用など、JavaScript から読む必要がない Cookie には HttpOnly を付けます。',
        verify: '想定する操作で Cookie を発行し、ブラウザの開発者ツールで用途ごとの属性を確認してください。',
    };
    const headers = setCookie === undefined ? [] : (Array.isArray(setCookie) ? setCookie : [setCookie]);
    if (!headers.length) {
        if (!isSuccessfulResponse(httpStatus)) {
            return {
                ...details, status: 'unverified', observedValue: Number.isInteger(httpStatus) ? `HTTP ${String(httpStatus)}` : 'HTTPS 応答なし',
                evidence: `公開ルートで HTTPS の 2xx 応答も Set-Cookie も確認できず、Cookie 属性は未確認です。${SCRIPT_COOKIES_UNVERIFIED}`,
            };
        }
        return {
            ...details, status: 'not-applicable', observedValue: 'Set-Cookie 0 件',
            evidence: `取得した公開ルートの応答に Set-Cookie はありませんでした。認証後など、別の応答の Cookie は確認範囲外です。${SCRIPT_COOKIES_UNVERIFIED}`,
        };
    }
    const flags = headers.map(parseCookieFlags);
    const { status, parsed, observations } = summarizeCookieAttributes(flags);
    if (parsed) {
        for (const [key, label] of [
            ['domainDeclared', 'Domain'], ['pathDeclared', 'Path'],
            ['expiresDeclared', 'Expires'], ['maxAgeDeclared', 'Max-Age'],
        ])
            observations.push(`${label} の値を記載 ${String(flags.filter((entry) => entry?.[key] === true).length)}/${String(parsed)} 件`);
        const partitioned = flags.filter((entry) => entry?.partitioned === true).length;
        if (partitioned)
            observations.push(`Partitioned を記載 ${String(partitioned)}/${String(parsed)} 件`);
    }
    if (Number.isInteger(httpStatus) && !isSuccessfulResponse(httpStatus))
        observations.unshift(`HTTP ${String(httpStatus)}`);
    // 等級は CLI 簡易診断の Cookie 規則（evaluateCookies）から付ける。状態文（Cookie 名を含む）は出さず、等級だけを載せる。
    const evaluated = evaluateCookies(headers, { isHttps: true });
    const gradeField = evaluated.grade in GRADE_RANK || evaluated.grade === '未確認' ? { grade: evaluated.grade } : {};
    return {
        ...details,
        status,
        ...gradeField,
        observedValue: observations.join(' / '),
        evidence: (parsed ? '判読できたヘッダーの属性を集計しました。Cookie の名前・値や属性値は表示しません（プレフィックスの有無だけをブール値で扱います）。Cookie の用途、プレフィックス以外の属性値の妥当性、ブラウザーでの適用は未確認です。'
            : 'Set-Cookie ヘッダーを受信しましたが、属性を判読できませんでした。') + SCRIPT_COOKIES_UNVERIFIED,
    };
}
function contentDecoders(encoding) {
    if (encoding === undefined)
        return [];
    if (typeof encoding !== 'string')
        return null;
    const tokens = encoding.split(',')
        .map((token) => token.trim().toLowerCase())
        .filter((token) => token.length > 0);
    const decoders = [];
    // 符号化は適用順に並ぶため、復号は逆順に行う。
    for (let index = tokens.length - 1; index >= 0; index -= 1) {
        const token = tokens[index];
        if (token === undefined || token === 'identity')
            continue;
        if (token === 'gzip' || token === 'x-gzip')
            decoders.push(createGunzip());
        else if (token === 'deflate')
            decoders.push(createInflate());
        else
            return null;
    }
    return decoders;
}
async function inflateCollected(raw, decoders, maxOutputBytes, truncate) {
    if (!decoders.length) {
        if (raw.length <= maxOutputBytes)
            return { kind: 'ok', bytes: raw, truncated: false };
        return truncate ? { kind: 'ok', bytes: raw.subarray(0, maxOutputBytes), truncated: true } : { kind: 'overflow' };
    }
    const chunks = [];
    let length = 0;
    const overflowState = { overflow: false };
    const sink = new Writable({
        write(chunk, _encoding, callback) {
            if (length + chunk.length > maxOutputBytes) {
                const room = maxOutputBytes - length;
                if (room > 0)
                    chunks.push(chunk.subarray(0, room));
                length = maxOutputBytes;
                overflowState.overflow = true;
                callback(new Error('decoded body exceeded its limit'));
                return;
            }
            chunks.push(chunk);
            length += chunk.length;
            callback();
        },
    });
    try {
        await pipeline([Readable.from([raw]), ...decoders, sink]);
    }
    catch {
        if (overflowState.overflow && truncate)
            return { kind: 'ok', bytes: Buffer.concat(chunks, length), truncated: true };
        return overflowState.overflow ? { kind: 'overflow' } : { kind: 'error' };
    }
    return { kind: 'ok', bytes: Buffer.concat(chunks, length), truncated: false };
}
// 応答本文を符号化に応じて復号しながら集める。入力（圧縮後）と出力（復号後）の両方に上限を掛け、
// 上限超過は overflow、未対応符号化・復号失敗は error として返す（例外は外へ出さない）。
// truncate のときだけ出力上限で切り捨て、その旨を truncated として返す。
async function collectBody(response, encoding, maxOutputBytes, maxInputBytes, truncate) {
    const decoders = contentDecoders(encoding);
    if (decoders === null)
        return { kind: 'error' };
    const chunks = [];
    let collectedLength = 0;
    let inputTruncated = false;
    try {
        for await (const chunk of response) {
            if (collectedLength + chunk.length > maxInputBytes) {
                if (!truncate)
                    return { kind: 'overflow' };
                inputTruncated = true;
                break;
            }
            chunks.push(chunk);
            collectedLength += chunk.length;
        }
    }
    catch {
        return { kind: 'error' };
    }
    const inflated = await inflateCollected(Buffer.concat(chunks, collectedLength), decoders, maxOutputBytes, truncate);
    // 圧縮途中で入力を打ち切った場合は復号結果も不完全なため、切り捨てには数えない。
    if (inflated.kind === 'ok' && inputTruncated && decoders.length > 0 && !inflated.truncated)
        return { kind: 'error' };
    return inflated;
}
async function captureHtml(response, signal) {
    const type = response.headers['content-type'];
    const encoding = response.headers['content-encoding'];
    const charset = typeof type === 'string' ? /;\s*charset\s*=\s*"?([^"\s;]+)/i.exec(type)?.[1] : null;
    if (!isSuccessfulResponse(response.statusCode)
        || typeof type !== 'string' || !/^text\/html(?:\s*;|$)/i.test(type)
        || Number(response.headers['content-length']) > MAX_HTML_BYTES)
        return null;
    try {
        const collected = await collectBody(response, encoding, MAX_HTML_BYTES, MAX_HTML_BYTES, false);
        if (collected.kind !== 'ok' || signal.aborted || response.complete !== true)
            return null;
        const bytes = collected.bytes;
        // WHATWG encoding determination: a leading BOM is authoritative over the
        // transport charset. Keep it visible downstream as U+FEFF so that
        // inspectPublicHtml credits the declaration; UTF-16 BOMs decode with
        // their own codec (the UTF-16 decoders strip the BOM, hence the prefix).
        if (bytes[0] === 0xef && bytes[1] === 0xbb && bytes[2] === 0xbf) {
            return new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes);
        }
        if (bytes[0] === 0xff && bytes[1] === 0xfe) {
            return '\ufeff' + new TextDecoder('utf-16le', { fatal: true }).decode(bytes);
        }
        if (bytes[0] === 0xfe && bytes[1] === 0xff) {
            return '\ufeff' + new TextDecoder('utf-16be', { fatal: true }).decode(bytes);
        }
        if (charset !== undefined && charset !== null && charset !== '' && !/^utf-?8$/i.test(charset))
            return null;
        return new TextDecoder('utf-8', { fatal: true }).decode(bytes);
    }
    catch {
        return null;
    }
}
// Bounded prefix of an already-received 400-599 root body (error-response
// capture spec sections 3.1/6). Text/html, text/plain and application/json
// only; gzip/deflate bodies are inflated under the same byte caps and no
// failure here ever throws into requestRoot. The snippet is for in-process
// detection only and must never enter a returned report.
const ERROR_SNIPPET_TYPES = /^(?:text\/html|text\/plain|application\/json)(?:\s*;|$)/i;
async function captureErrorSnippet(response, signal) {
    const none = { body: null, truncated: false };
    try {
        const type = response.headers['content-type'];
        const encoding = response.headers['content-encoding'];
        const charset = typeof type === 'string' ? /;\s*charset\s*=\s*"?([^"\s;]+)/i.exec(type)?.[1] : null;
        if (!isErrorResponse(response.statusCode)
            || typeof type !== 'string' || !ERROR_SNIPPET_TYPES.test(type)
            || (charset !== undefined && charset !== null && charset !== '' && !/^utf-?8$/i.test(charset)))
            return none;
        const collected = await collectBody(response, encoding, MAX_ERROR_SNIPPET_BYTES, MAX_HTML_BYTES, true);
        if (collected.kind !== 'ok')
            return none;
        if (signal.aborted || (response.complete !== true && !collected.truncated))
            return none;
        return {
            body: new TextDecoder('utf-8', { fatal: true }).decode(collected.bytes),
            truncated: collected.truncated,
        };
    }
    catch {
        return none;
    }
}
async function readScriptResponse(response, signal) {
    const status = response.statusCode;
    const contentType = (headerFieldText(response.headers['content-type']).split(';', 1)[0] ?? '').trim();
    const encoding = response.headers['content-encoding'];
    if (status !== 200 || contentDecoders(encoding) === null)
        return { status };
    if (!SCRIPT_TYPE.test(contentType))
        return { status, contentType: contentType || 'unknown', body: Buffer.alloc(0) };
    if (Number(response.headers['content-length']) > SCRIPT_BYTES) {
        return { status, contentType, body: Buffer.alloc(0), truncated: true };
    }
    const collected = await collectBody(response, encoding, SCRIPT_BYTES, SCRIPT_BYTES, false);
    if (collected.kind === 'overflow')
        return { status, contentType, body: Buffer.alloc(0), truncated: true };
    if (collected.kind !== 'ok' || signal.aborted || response.complete !== true)
        return { status };
    return { status, contentType, body: collected.bytes };
}
// One reader per audit. The caller supplies the public IPv4 from the root HTTPS pass.
export function createPinnedScriptReader(host, address, { httpsRequest = requestHttps, signal: externalSignal } = {}) {
    const origin = `https://${host}`;
    if (parsePublicAuditTarget(origin) !== `${origin}/` || !isIPv4(address) || NONPUBLIC.check(address, 'ipv4')) {
        throw new PassiveAuditError('script-endpoint-not-allowed', '公開 IPv4 に固定した許可ホストが必要です。');
    }
    const deadline = performance.now() + SCRIPT_TOTAL_MS;
    let attempts = 0;
    return async (raw) => {
        const url = new URL(raw);
        if (raw !== origin + url.pathname + url.search || url.origin !== origin || !SCRIPT_PATH.test(url.pathname)
            || url.pathname.length > 512 || (url.search && !SCRIPT_QUERY.test(url.search))) {
            throw new PassiveAuditError('script-url-not-allowed', '許可した静的 JavaScript の URL ではありません。');
        }
        const remaining = Math.floor(deadline - performance.now());
        if (remaining < 1 || attempts >= SCRIPT_REQUESTS) {
            throw new PassiveAuditError('script-budget-exceeded', 'JavaScript の取得上限に達しました。');
        }
        attempts += 1;
        const signal = withExternalSignal(AbortSignal.timeout(Math.min(remaining, SCRIPT_REQUEST_MS)), externalSignal);
        return new Promise((resolve, reject) => {
            const req = httpsRequest({
                hostname: address,
                servername: host,
                rejectUnauthorized: true,
                checkServerIdentity: (_address, certificate) => checkServerIdentity(host, certificate),
                port: 443,
                family: 4,
                agent: false,
                method: 'GET',
                path: url.pathname + url.search,
                headers: { host, connection: 'close', 'accept-encoding': 'gzip, deflate' },
                maxHeaderSize: 16_384,
                signal,
            }, (response) => {
                readScriptResponse(response, signal).then(resolve, reject).finally(() => { response.destroy(); });
            });
            req.on('error', reject);
            req.end();
        });
    };
}
const PAGE_TOTAL_MS = 90_000;
const PAGE_REQUEST_MS = 3_000;
const PAGE_REQUESTS = 40;
const TEXT_BYTES = 1024 * 1024;
async function captureText(response, signal) {
    const encoding = response.headers['content-encoding'];
    if (!isSuccessfulResponse(response.statusCode)
        || Number(response.headers['content-length']) > TEXT_BYTES)
        return null;
    try {
        const collected = await collectBody(response, encoding, TEXT_BYTES, TEXT_BYTES, false);
        if (collected.kind !== 'ok' || signal.aborted || response.complete !== true)
            return null;
        return new TextDecoder('utf-8', { fatal: true }).decode(collected.bytes);
    }
    catch {
        return null;
    }
}
// Same pinned connection as the script reader, generalized to pages and small text files.
// The caller supplies the public IPv4 from the root HTTPS pass.
export function createPinnedPageReader(host, address, { httpsRequest = requestHttps, signal: externalSignal } = {}) {
    const origin = `https://${host}`;
    if (parsePublicAuditTarget(origin) !== `${origin}/` || !isIPv4(address) || NONPUBLIC.check(address, 'ipv4')) {
        throw new PassiveAuditError('page-endpoint-not-allowed', '公開 IPv4 に固定した許可ホストが必要です。');
    }
    const deadline = performance.now() + PAGE_TOTAL_MS;
    let attempts = 0;
    const request = (raw, capture) => new Promise((resolve, reject) => {
        let url;
        try {
            url = new URL(raw);
        }
        catch {
            reject(new PassiveAuditError('page-url-not-allowed', '許可したページの URL ではありません。'));
            return;
        }
        if (raw !== origin + url.pathname + url.search || url.origin !== origin || url.username || url.password
            || url.pathname.length > 2048 || url.search.length > 512) {
            reject(new PassiveAuditError('page-url-not-allowed', '許可したページの URL ではありません。'));
            return;
        }
        const remaining = Math.floor(deadline - performance.now());
        if (remaining < 1 || attempts >= PAGE_REQUESTS) {
            reject(new PassiveAuditError('page-budget-exceeded', 'ページ取得の上限に達しました。'));
            return;
        }
        attempts += 1;
        const signal = withExternalSignal(AbortSignal.timeout(Math.min(remaining, PAGE_REQUEST_MS)), externalSignal);
        const req = httpsRequest({
            hostname: address,
            servername: host,
            rejectUnauthorized: true,
            checkServerIdentity: (_address, certificate) => checkServerIdentity(host, certificate),
            port: 443,
            family: 4,
            agent: false,
            method: 'GET',
            path: url.pathname + url.search,
            headers: { host, connection: 'close', 'accept-encoding': 'gzip, deflate' },
            maxHeaderSize: 16_384,
            signal,
        }, (response) => {
            const headers = Object.fromEntries(Object.entries(response.headers).filter(([name]) => name !== 'set-cookie'));
            capture(response, signal)
                .then((value) => { resolve({ status: response.statusCode ?? null, headers, ...value }); })
                .catch(reject)
                .finally(() => { response.destroy(); });
        });
        req.on('error', reject);
        req.end();
    });
    return {
        fetchPage: (raw) => request(raw, async (response, signal) => ({ html: await captureHtml(response, signal) })),
        fetchText: (raw) => request(raw, async (response, signal) => ({ text: await captureText(response, signal) })),
    };
}
function requestRoot(host, address, send, { secure, includeHtml = false, onCertificateEvidence, signal: externalSignal }) {
    return new Promise((resolve, reject) => {
        const signal = withExternalSignal(AbortSignal.timeout(secure ? REQUEST_TIMEOUT_MS : REDIRECT_TIMEOUT_MS), externalSignal);
        const method = includeHtml ? 'GET' : 'HEAD';
        let hasResponse = false;
        let ocspStapleReceived = undefined;
        let ocspStapleSha256 = undefined;
        let stapleEvidence = undefined;
        const req = send({
            // DNS pinning applies to both ports. Keep the registered hostname in Host and SNI.
            hostname: address,
            ...(secure ? {
                servername: host,
                rejectUnauthorized: true,
                requestOCSP: true,
                checkServerIdentity: (_address, certificate) => checkServerIdentity(host, certificate),
            } : {}),
            port: secure ? 443 : 80,
            family: 4,
            agent: false,
            method,
            path: '/',
            headers: { host, connection: 'close', ...(includeHtml && { 'accept-encoding': 'gzip, deflate' }) },
            maxHeaderSize: 16_384,
            signal,
        }, (response) => {
            hasResponse = true;
            if (secure && onCertificateEvidence && response.socket?.authorized === true) {
                const peer = response.socket.getPeerCertificate?.(true);
                const leafRaw = peer?.raw;
                const issuerRaw = peer?.issuerCertificate?.raw;
                if (Buffer.isBuffer(leafRaw) && Buffer.isBuffer(issuerRaw)) {
                    onCertificateEvidence({ leaf: leafRaw, issuer: issuerRaw, staple: stapleEvidence });
                }
            }
            const { 'set-cookie': setCookie, ...headers } = response.headers;
            const result = {
                headers,
                httpStatus: response.statusCode,
                tls: secure ? { ...tlsObservation(response.socket, host), ocspStapleReceived, ocspStapleSha256, observedAt: new Date() } : null,
                cookie: secure ? cookieCheck(setCookie, response.statusCode, method) : null,
                html: null,
                errorSnippet: null,
                errorTruncated: false,
            };
            if (includeHtml && secure && isErrorResponse(response.statusCode)) {
                // Main-path GET only: HEAD (includeHtml false) never reads a body.
                captureErrorSnippet(response, signal).then(({ body, truncated }) => {
                    resolve({ ...result, errorSnippet: body, errorTruncated: truncated });
                    response.destroy();
                }, () => {
                    resolve(result);
                    response.destroy();
                });
            }
            else if (includeHtml) {
                captureHtml(response, signal).then((html) => {
                    resolve({ ...result, html });
                    response.destroy();
                }, () => {
                    resolve(result);
                    response.destroy();
                });
            }
            else {
                resolve(result);
                response.destroy();
            }
        });
        if (secure)
            req.on('socket', (socket) => {
                socket.once?.('OCSPResponse', (staple) => {
                    if (staple === null || Buffer.isBuffer(staple))
                        ocspStapleReceived = Boolean(staple?.length);
                    if (Buffer.isBuffer(staple) && staple.length > 0 && staple.length <= 64 * 1024) {
                        ocspStapleSha256 = createHash('sha256').update(staple).digest('hex');
                        if (onCertificateEvidence)
                            stapleEvidence = Buffer.from(staple);
                    }
                });
            });
        req.on('error', (error) => {
            if (hasResponse)
                return;
            const errorCode = error.code;
            const certificateFailure = secure && typeof errorCode === 'string' ? CERTIFICATE_FAILURES.get(errorCode) : undefined;
            if (certificateFailure !== undefined) {
                // The connection never accepts failed TLS verification. Record only the known failure class.
                resolve({ headers: {}, httpStatus: null, tls: { verificationFailure: certificateFailure }, html: null, errorSnippet: null, errorTruncated: false });
                return;
            }
            // External abort (consent loss / caller cancel) is not a local
            // timeout: label it distinctly so reports never blame the target.
            const externallyAborted = externalSignal?.aborted === true;
            reject(new PassiveAuditError(externallyAborted ? 'request-aborted' : (signal.aborted ? 'request-timeout' : 'https-unavailable'), externallyAborted ? '公開応答の確認が中断されました。' : (signal.aborted ? '公開応答の確認がタイムアウトしました。' : '公開応答を確認できませんでした。')));
        });
        req.end();
    });
}
function redirectCheck(response, host, target) {
    const details = {
        id: 'https-redirect', category: 'https', title: '公開ルートの HTTP → HTTPS 転送', analysis: STATIC,
        field: 'location', source: '登録ホストのポート80で受信した HEAD 応答',
        sourceUrl: 'https://www.rfc-editor.org/rfc/rfc9110.html#section-10.2.2',
        criterion: '301・302・307・308 で同じ登録ホストの HTTPS 既定ポートに転送するか確認します。',
        recommendation: 'HTTP の公開ルートから同じホストの HTTPS 版へ転送を設定します。意図した別ホストへの転送は管理者が確認してください。',
        verify: '同じ登録ホストを再診断し、転送の状態を確認してください。',
    };
    if (!response) {
        return { ...details, status: 'unverified', observedValue: '応答なし、取得失敗、または転送確認が無効です。', evidence: 'HTTP の転送設定を判定できません。' };
    }
    const location = response.headers['location'];
    let sameSecureDestination = false;
    if (typeof location === 'string' && location.length <= 2048 && /^https:\/\//i.test(location)
        && !/[\x00-\x20\x7f\\]/.test(location)) {
        try {
            const destination = new URL(location);
            sameSecureDestination = destination.origin === new URL(target).origin && !destination.username && !destination.password;
        }
        catch {
            // Malformed Location is evidence of an unconfirmed transition.
        }
    }
    const grade = evaluateHttpsRedirect({
        status: response.httpStatus, location: sameSecureDestination ? target : undefined,
    }, host).grade;
    const confirmed = grade === 'S' || grade === 'A';
    const plaintext = isSuccessfulResponse(response.httpStatus);
    return {
        ...details,
        status: confirmed ? 'observed' : 'review',
        ...(grade in GRADE_RANK && { grade }),
        ...(plaintext && { priority: 'P1' }),
        observedValue: `HTTP ${String(response.httpStatus)} / ${sameSecureDestination ? '同一ホストの HTTPS を指定' : '同一ホストの HTTPS を確認できず'}`,
        evidence: plaintext ? '公開ルートは平文 HTTP で成功応答を返しました。'
            : (confirmed ? 'Location が同じ登録ホストの HTTPS を指しています。転送先には接続していません。'
                : '確認した応答では推奨する転送条件がそろいませんでした。転送先には接続していません。'),
    };
}
function tlsChecks(tls, now) {
    const validDate = Number.isFinite(tls?.validTo?.getTime());
    const checked = validDate && tls?.authorized === true;
    const certificate = checked ? evaluateCert(tls, now) : null;
    const failed = tls?.verificationFailure;
    const hasFailure = failed !== undefined && failed !== '';
    const negotiatedVersion = tls?.version;
    const negotiatedCipher = tls?.cipherSuite;
    const hasNegotiatedVersion = negotiatedVersion !== undefined && negotiatedVersion !== null && negotiatedVersion !== '';
    const hasNegotiatedCipher = negotiatedCipher !== undefined && negotiatedCipher !== null && negotiatedCipher !== '';
    return [{
            id: 'tls-certificate', category: 'tls', title: 'TLS 証明書の検証・発行元・有効期限', analysis: STATIC,
            source: hasFailure ? '登録ホストへの接続時に実施した TLS 証明書検証' : '許可済み HTTPS 接続のリーフ証明書',
            sourceUrl: hasFailure ? 'https://nodejs.org/docs/latest-v22.x/api/tls.html#tlsconnectoptions-callback'
                : 'https://nodejs.org/docs/latest-v22.x/api/tls.html#tlssocketgetpeercertificatedetailed',
            status: hasFailure ? 'review' : (certificate ? (certificate.grade === 'S' ? 'observed' : 'review') : 'unverified'),
            ...(hasFailure ? { grade: 'D' } : certificate ? { grade: certificate.grade } : {}),
            ...(hasFailure && { priority: 'P1' }),
            observedValue: checked ? `発行元: ${tls?.issuer ?? '表示名なし'} / 有効期限: ${String(tls?.validTo?.toISOString())} / ${String(certificate?.status)}` : (failed ?? '証明書の有効期限を確認できませんでした。'),
            evidence: checked ? '登録ホスト名と信頼チェーンを検証した接続の証明書です。失効状態は確認していません。' : (hasFailure ? '通常の TLS 検証で接続を拒否しました。応答ヘッダーは取得していません。' : '検証済みの証明書メタデータが得られませんでした。'),
            criterion: '証明書検証の拒否、または有効期間が残り60日未満の場合を要確認とします。',
            recommendation: hasFailure ? 'サーバーまたは CDN で証明書の有効期間・対象ホスト名・中間証明書チェーンを確認し、拒否の原因を修正します。'
                : '更新の予定と自動更新ジョブを確認し、期限が近い場合は証明書を更新します。',
            verify: '同じ登録ホストを再診断して、有効期限と発行元を確認してください。',
        }, {
            id: 'tls-negotiated', category: 'tls', title: '接続で選択された TLS バージョンと暗号スイート', analysis: STATIC,
            source: '許可済み HTTPS 接続の TLS ハンドシェイク',
            sourceUrl: 'https://nodejs.org/docs/latest-v22.x/api/tls.html#tlssocketgetcipher',
            status: negotiatedVersion !== undefined && negotiatedVersion !== null && negotiatedVersion !== '' ? (MODERN_TLS_VERSIONS.includes(negotiatedVersion) ? 'observed' : 'review') : 'unverified',
            observedValue: hasNegotiatedVersion || hasNegotiatedCipher
                ? `${negotiatedVersion ?? 'TLS バージョン未確認'} / 暗号スイート ${negotiatedCipher ?? '未確認'}` : '取得できませんでした。',
            evidence: '1 回の接続で選択された値です。サーバーが許可する TLS バージョンや暗号スイートの全体は未確認です。',
            criterion: 'TLS 1.2 または TLS 1.3 が選択されたかを確認し、その接続で観測した暗号スイート名を表示します。',
            recommendation: 'TLS の許可範囲は Web サーバーまたは CDN の管理画面で確認します。',
            verify: '設定変更後に同じ登録ホストを再診断してください。',
        }];
}
const STRICT_REFERRER_POLICIES = new Set(['no-referrer', 'same-origin', 'strict-origin', 'strict-origin-when-cross-origin']);
const REFERRER_POLICIES = new Set([...STRICT_REFERRER_POLICIES, 'unsafe-url', 'origin', 'no-referrer-when-downgrade', 'origin-when-cross-origin']);
const CSP_ENFORCEMENT_DIRECTIVES = new Set([
    'base-uri', 'child-src', 'connect-src', 'default-src', 'font-src', 'form-action', 'frame-ancestors', 'frame-src',
    'img-src', 'manifest-src', 'media-src', 'object-src', 'require-trusted-types-for', 'sandbox', 'script-src',
    'script-src-attr', 'script-src-elem', 'style-src', 'style-src-attr', 'style-src-elem', 'trusted-types',
    'upgrade-insecure-requests', 'worker-src',
]);
// 資源を制限するディレクティブの集合と通過条件は evaluateCsp へ委譲する（R12-03）。
// ローカル観測値の弱い指定候補（cspScriptWeaknesses）は従来どおり観測表示にだけ使う。
function observedReferrerPolicy(value) {
    if (/["\x00-\x08\x0a-\x1f\x7f]/.test(value))
        return undefined;
    // 従来の findLast と同じ後方走査（型ライブラリに findLast が無いため逆順に探す）。
    const tokens = value.split(',').map((token) => token.trim());
    for (let i = tokens.length - 1; i >= 0; i -= 1) {
        const token = tokens[i];
        if (token !== undefined && REFERRER_POLICIES.has(token))
            return token;
    }
    return undefined;
}
function observedHsts(value) {
    const directives = new Map();
    for (const part of value.split(';')) {
        if (!part.trim())
            continue;
        const match = /^([a-zA-Z0-9_-]+)(?:\s*=\s*([a-zA-Z0-9_.-]+|"[^"\x00-\x1f\x7f]*"))?$/.exec(part.trim());
        if (!match)
            return null;
        const nameRaw = match[1];
        if (nameRaw === undefined)
            return null;
        const name = nameRaw.toLowerCase();
        if (directives.has(name))
            return null;
        directives.set(name, match[2]);
    }
    if (directives.get('includesubdomains') !== undefined)
        return null;
    const age = /^(?:"(\d{1,15})"|(\d{1,15}))$/.exec(directives.get('max-age') ?? '');
    return age ? { age: Number(age[1] ?? age[2]), subdomains: directives.has('includesubdomains') } : null;
}
const HEADER_CHECKS = [
    {
        id: 'hsts', title: 'HTTPS の強制（HSTS）', field: 'strict-transport-security',
        sourceUrl: 'https://www.rfc-editor.org/rfc/rfc6797.html#section-6.1',
        assess: (value) => evaluateHsts(value).grade,
        evidence: '受信した HSTS の有効期間が、この診断の目安を満たしています。',
        criterion: 'RFC 6797 §6.1 を参考に受信した設定を確認します。15,768,000 秒（約6か月）は Securi 独自の採点条件です。',
        observe(value) {
            const policy = observedHsts(value);
            return policy ? `max-age=${String(policy.age)} 秒 / includeSubDomains: ${policy.subdomains ? 'あり' : 'なし'}` : '重複や解釈できない値があり、HSTS の設定を確認できませんでした。';
        },
        verify: '反映後に同じURLを再診断し、max-age が想定値になったことを確認してください。',
        review: '有効期間が短いか、設定値を解釈できません。',
        recommendation: 'HTTPS 運用を確認し、例として Strict-Transport-Security: max-age=31536000 を設定します。サブドメインへの適用は、全対象の HTTPS 対応を確認した後に判断します。',
    },
    {
        id: 'csp', title: 'コンテンツ読み込みの制限（CSP）', field: 'content-security-policy',
        sourceUrl: 'https://www.w3.org/TR/CSP3/#csp-header',
        assess: (value) => evaluateCsp(value).grade,
        criterion: '強制モードの Content-Security-Policy を CLI 簡易診断（evaluateCsp）と同じ規則で評価します。資源を制限するディレクティブ（default-src・script-src 系・style-src 系・object-src・frame-ancestors・base-uri・form-action 等）にソース指定がある場合を「設定を確認」とします。名前だけのディレクティブや upgrade-insecure-requests・sandbox のみの指定は資源を制限しないため「設定を確認」に数えません。有効な script 系ディレクティブ（script-src-elem・script-src-attr・script-src を CSP3 のフォールバック順で解決したもの。同じディレクティブが重なる場合は先頭が有効）に \'unsafe-inline\'（有効な nonce・ハッシュのある場合は除く）・\'unsafe-eval\'・ワイルドカード系（*、http:、http(s)://*、data:、blob:）指定があれば弱い指定の候補として観測値に示し、状態を要確認にします。ポリシー全体の妥当性や実際の効果は未評価です。',
        observe(value) {
            const names = [...cspDirectiveNames(value)].filter((name) => CSP_ENFORCEMENT_DIRECTIVES.has(name) || name === 'report-uri' || name === 'report-to');
            const base = names.length ? '確認したディレクティブ: ' + names.join('、') : '強制モードのヘッダーあり。対象ディレクティブ名は取得できませんでした。';
            const weakness = cspScriptWeaknesses(value);
            const notes = [];
            const noted = new Set();
            const addNote = (directiveName, suffix) => {
                const key = `${directiveName} ${suffix}`;
                if (noted.has(key))
                    return;
                noted.add(key);
                notes.push(`${directiveName} の ${suffix}`);
            };
            for (const detail of [weakness.elem, weakness.attr, weakness.script]) {
                if (detail.directive === null)
                    continue;
                if (detail.unsafeInline)
                    addNote(detail.directive, `'unsafe-inline'`);
                if (detail.unsafeEval)
                    addNote(detail.directive, `'unsafe-eval'`);
                if (detail.wildcard)
                    addNote(detail.directive, 'ワイルドカード／http: 指定');
            }
            return notes.length ? `${base}。弱い指定の候補: ${notes.join('、')}` : base;
        },
        verify: 'ブラウザの開発者ツールで通常操作を確認し、再診断で強制モードのヘッダーが取得されるか確認してください。',
        evidence: '強制モードのヘッダーに資源を制限する指定があり、有効な script 系に弱い指定の候補はありませんでした。ポリシー全体の妥当性は確認していません。',
        review: '強制モードのヘッダーはありますが、資源を制限する有効な指定（ソース指定のあるディレクティブ）が無いか、有効な script 系に弱い指定の候補があります（upgrade-insecure-requests・sandbox のみの場合も含みます）。',
        recommendation: '配信元と機能を棚卸しし、必要な範囲に制限する。\'unsafe-inline\' や \'unsafe-eval\'、ワイルドカード指定があれば、nonce・ハッシュと必要な配信元への制限を検討する。',
    },
    {
        id: 'nosniff', title: 'コンテンツ種別の推測を抑止', field: 'x-content-type-options',
        sourceUrl: 'https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/X-Content-Type-Options',
        assess: (value) => evaluateNosniff(value).grade,
        evidence: 'nosniff を確認しました。',
        review: 'ヘッダーはありますが nosniff と一致しません。',
        criterion: 'X-Content-Type-Options の値が nosniff であることを確認します。',
        observe: (value) => value.toLowerCase() === 'nosniff' ? 'nosniff' : 'ヘッダーはありますが nosniff と一致しません。',
        verify: '再診断で nosniff が確認でき、主要な画像・CSS・JavaScript が読み込まれることを確認してください。',
        recommendation: '適切な Content-Type と X-Content-Type-Options: nosniff を設定する。',
    },
    {
        id: 'referrer', title: '参照元情報の送信制限', field: 'referrer-policy',
        sourceUrl: 'https://w3c.github.io/webappsec-referrer-policy/#parse-referrer-policy-from-header',
        // evaluateReferrer の A（strict より緩い既知ポリシー）は詳細側の推奨範囲外のため B に落とす（凍結版の strict-only 判定を維持、PG-03）。
        assess: (value) => { const grade = evaluateReferrer(value).grade; return grade === 'A' ? 'B' : grade; },
        evidence: '参照元を制限する明示的なポリシーを確認しました。',
        review: 'ヘッダーはありますが、推奨するポリシーではありません。',
        criterion: '応答ヘッダーの最後の既知ポリシーを読み、no-referrer、same-origin、strict-origin、strict-origin-when-cross-origin を Securi の推奨範囲とします。',
        observe: (value) => observedReferrerPolicy(value) ?? 'ヘッダーはありますが、既知のポリシーを確認できませんでした。',
        verify: '再診断で意図した値を確認し、外部リンクや計測への影響を確認してください。',
        recommendation: '参照元を使う機能を確認して、例として Referrer-Policy: strict-origin-when-cross-origin を指定します。',
    },
];
// Header values arrive as strings; duplicate headers may arrive as arrays.
// Join arrays with ',' (the HTTP duplicate-header combination) so a present
// value is never read as missing. Non-string scalars read as absent.
function headerFieldText(value) {
    if (typeof value === 'string')
        return value;
    if (Array.isArray(value)) {
        // 文字列以外の要素はスカラー（数値・論理値・bigint）だけを読み、オブジェクト等は空として例外にしない。
        return value.map((item) => {
            if (typeof item === 'string')
                return item;
            if (typeof item === 'number' || typeof item === 'boolean' || typeof item === 'bigint')
                return String(item);
            return '';
        }).join(',');
    }
    return '';
}
// CSP の ASCII 空白（space・tab・LF・FF・CR）だけを取り除く。String.trim() は
// NBSP・BOM 等の Unicode 空白も取り除くため、そのままでは先頭の Unicode 空白が
// 消えて簡易側 parseCsp より緩く読めてしまう（AL76）。残った Unicode 空白は
// cspDirectiveNames の ASCII 前置規則で名前にならず「要確認」に倒れる。
function trimAsciiWhitespace(value) {
    return value.replace(/^[ \t\n\f\r]+|[ \t\n\f\r]+$/g, '');
}
// First frame-ancestors directive (duplicates: first wins, as in
// cspScriptWeaknesses). Only its token class leaves this function; the
// source values never reach the report.
function frameAncestorsTokens(value) {
    for (const policy of headerFieldText(value).split(/[;,]/)) {
        const match = /^[ \t\n\f\r]*([a-z][a-z0-9-]*)(?:[ \t\n\f\r]+([\s\S]*))?$/i.exec(policy);
        if (!match)
            continue;
        const directiveName = match[1];
        if (directiveName === undefined || directiveName.toLowerCase() !== 'frame-ancestors')
            continue;
        return (match[2] ?? '').split(/[ \t\n\f\r]+/).filter(Boolean).map((token) => token.toLowerCase());
    }
    return null;
}
// frame-ancestors で埋め込みを許可するソース（evaluate.mjs frameAncestorsAllowsToken と同じ）。
// *、スキーム指定（http:/https:）、ホストワイルドカード（scheme://*）は任意オリジンを許す。
const FRAME_ANCESTORS_HOST_WILDCARD = /^(?:[a-z][a-z0-9+.-]*|\*):\/\/\*(?=$|[:/?#])/;
function frameAncestorsAllowsToken(token) {
    return token === '*' || token === 'http:' || token === 'https:'
        || FRAME_ANCESTORS_HOST_WILDCARD.test(token);
}
// HDR-04 frame embedding. Either header suffices on its own: X-Frame-Options
// DENY/SAMEORIGIN, or a frame-ancestors directive that restricts embedding
// (sources present, no allowing source: *, http:/https:, scheme://*), matching
// evaluateFrame in evaluate.mjs. An allowing frame-ancestors supersedes XFO
// (CSP3), so it never passes here.
// Absence of both is 'review', not 'missing': a page may be embedded on
// purpose, so the administrator must confirm intent. Like the neighboring
// header rows this row carries no scoreable flag (scored by default).
function frameCheck(headers, method, receivedNote = '') {
    // 等級は CLI 簡易診断（evaluateFrame）から付ける。状態（両方なしは要確認）は従来どおりローカルで決める。
    const cspEvaluation = evaluateCsp(headers['content-security-policy']);
    const frameEvaluation = evaluateFrame({ xfo: headers['x-frame-options'], csp: cspEvaluation });
    const xfoRaw = headers['x-frame-options'];
    const xfo = headerFieldText(xfoRaw).trim();
    const xfoOk = /^(?:DENY|SAMEORIGIN)$/i.test(xfo);
    const ancestors = frameAncestorsTokens(headers['content-security-policy']);
    const ancestorsOk = ancestors !== null && ancestors.length > 0 && !ancestors.some(frameAncestorsAllowsToken);
    const ancestorsAllows = ancestors !== null && ancestors.some(frameAncestorsAllowsToken);
    const details = {
        id: 'frame', category: 'headers', title: 'フレーム埋め込みの制限', field: 'x-frame-options', analysis: STATIC,
        source: `対象ホストの公開 HTTPS ルートの ${method} 応答`,
        sourceUrl: 'https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/X-Frame-Options',
        criterion: 'X-Frame-Options が DENY または SAMEORIGIN、あるいは CSP frame-ancestors が埋め込みを制限する指定（*、http:、https:、scheme://* のような許可指定を含まない）であることを確認します。frame-ancestors に許可指定がある場合は、X-Frame-Options があっても確認済みにしません（CSP3 では frame-ancestors が優先されます）。どちらも確認できない場合は、意図的な埋め込み許可の可能性があるため「設定なし」ではなく要確認とします。',
        recommendation: '埋め込みを許可しない場合は X-Frame-Options: DENY、同一オリジン内のみ許可する場合は SAMEORIGIN を設定します。CSP frame-ancestors \'none\'（または \'self\'）でも制限できます。意図的に埋め込みを許可する場合は、その要件を確認します。',
        verify: '再診断で意図した制限を確認し、主要ページがフレーム表示の要件どおりに表示またはブロックされることを確認してください。',
        grade: frameEvaluation.grade,
    };
    if (!ancestorsAllows && (xfoOk || ancestorsOk)) {
        const parts = [];
        if (xfoOk)
            parts.push(`X-Frame-Options: ${xfo.toUpperCase()}`);
        if (ancestorsOk)
            parts.push('CSP frame-ancestors で制限');
        return {
            ...details, status: 'observed', observedValue: parts.join(' / '),
            evidence: `フレーム埋め込みを制限する設定を確認しました。ブラウザーでの実際の埋め込み可否は未確認です。${receivedNote}`,
        };
    }
    const present = xfo !== '' || Array.isArray(xfoRaw) || ancestors !== null;
    return {
        ...details, status: 'review',
        observedValue: present ? 'ヘッダーはありますが、埋め込み制限を確認できませんでした。' : 'X-Frame-Options・frame-ancestors なし',
        evidence: (present
            ? '埋め込み制限のヘッダーはありますが、制限として確認できませんでした。'
            : 'X-Frame-Options も CSP frame-ancestors も応答に確認できませんでした。') + receivedNote,
    };
}
function evaluateHeaders(headers, httpStatus, method, unreceivedEvidence) {
    if (typeof httpStatus !== 'number' || !Number.isInteger(httpStatus)) {
        // 応答を受信できなかった場合だけ未評価とし、理由は証跡に明示する。
        return [{
                id: 'head-response', category: 'headers', status: 'unverified', title: `公開ルートの ${method} 応答`, analysis: STATIC,
                evidence: unreceivedEvidence,
                recommendation: `対象 URL とルートの ${method} 応答を管理者が確認する。`,
                criterion: `公開ルートの ${method} 応答を受信できた場合は、ステータスにかかわらず受信ヘッダーを項目別に評価します。応答を受信できない場合は未評価です。`,
                observedValue: 'HTTPS 応答なし',
                verify: `サイト側で ${method} 応答を確認し、再診断してください。`,
            }];
    }
    // 応答を受信できた以上、ステータスにかかわらず受信済みヘッダーは項目別に判定する。
    // 非 2xx の場合はステータスと取得方法（GET/HEAD）の差異を証跡に明示する。
    const receivedNote = isSuccessfulResponse(httpStatus)
        ? ''
        : ` HTTP ${String(httpStatus)} の ${method} 応答で受信したヘッダーです（2xx 応答ではありませんが、受信済みのヘッダーとして項目別に判定します）。`;
    return [...HEADER_CHECKS.map(({ id, title, field, sourceUrl, assess, evidence, review, recommendation, criterion, observe, verify }) => {
            const rawValue = headers[field];
            const text = headerFieldText(rawValue);
            // CSP だけ ASCII 空白で整える（AL76）。他のヘッダーは簡易側 evaluate* が
            // Unicode trim で読むため従来の trim() を維持し、読みを変えない。
            const value = id === 'csp' ? trimAsciiWhitespace(text) : text.trim();
            const details = { id, category: 'headers', title, field, analysis: STATIC, source: `対象ホストの公開 HTTPS ルートの ${method} 応答`, sourceUrl, recommendation, criterion, observedValue: value ? observe(value) : '応答ヘッダーにありません。', verify };
            if (!value)
                return { ...details, status: 'missing', grade: 'C', evidence: `${field} を応答に確認できませんでした。${receivedNote}` };
            const grade = assess(value);
            return grade === 'S' || grade === 'A'
                ? { ...details, status: 'observed', grade, evidence: `${evidence}${receivedNote}` }
                : { ...details, status: 'review', grade, evidence: `${review ?? '明示的な値を確認しました。サイト要件に照らした確認が必要です。'}${receivedNote}` };
        }), frameCheck(headers, method, receivedNote)];
}
export async function runPassiveAudit(raw, { allowedHosts, onProgress = () => { }, makeResolver = () => new Resolver(), dnsTimeoutMs = DNS_TIMEOUT_MS, httpsRequest = requestHttps, httpRequest = requestHttp, observeHttpRedirect = true, includeHtml = false, detailedHeaders = false, onHtml = () => { }, onAddress = () => { }, onSignalHeaders = () => { }, onErrorResponse = () => { }, onTls = () => { }, onCertificateEvidence, signal, } = {}) {
    const target = validatePassiveTarget(raw, allowedHosts);
    const host = new URL(target).hostname;
    onProgress('resolving');
    const address = await resolvePublicAddress(host, makeResolver, dnsTimeoutMs, signal);
    onProgress('requesting');
    const [https, http] = await Promise.allSettled([
        requestRoot(host, address, httpsRequest, { secure: true, includeHtml, onCertificateEvidence, signal }),
        observeHttpRedirect ? requestRoot(host, address, httpRequest, { secure: false, signal }) : null,
    ]);
    const redirect = http.status === 'fulfilled' ? http.value : null;
    // ルート取得のタイムアウトは診断全体を失敗させず、項目別未確認の部分結果を返す。
    // 外部 signal による中断（request-aborted）は従来どおり例外とし、部分結果にしない。
    const rootTimedOut = https.status === 'rejected'
        && https.reason instanceof PassiveAuditError && https.reason.code === 'request-timeout';
    if (https.status === 'rejected'
        && !rootTimedOut
        && (!(https.reason instanceof PassiveAuditError) || !isSuccessfulResponse(redirect?.httpStatus))) {
        throw https.reason;
    }
    const root = https.status === 'fulfilled' ? https.value : {};
    const { headers = {}, httpStatus = null, tls = null, html = null, cookie, errorSnippet = null, errorTruncated = false } = root;
    const now = new Date();
    if (tls !== null) {
        if ('verificationFailure' in tls) {
            const failureTls = { ...tls, host, observedAt: now };
            onTls(failureTls);
        }
        else {
            onTls({ ...tls, host, observedAt: tls.observedAt ?? now });
        }
    }
    const method = includeHtml ? 'GET' : 'HEAD';
    const unreceivedEvidence = rootTimedOut
        ? '公開ルートの応答が制限時間内に確認できなかったため、ページ設定は未評価です。'
        : (tls !== null && 'verificationFailure' in tls
            ? 'HTTPS の証明書検証が完了しなかったため、ページ設定は未評価です。'
            : 'HTTPS の応答を確認できないため、ページ設定は未評価です。');
    if (httpStatus != null || redirect?.httpStatus != null)
        onAddress(address);
    onProgress('evaluating');
    if (includeHtml) {
        // Keep raw CSP and Set-Cookie out of the diagnostic input and its report.
        await onHtml(html, { upgradeInsecureRequests: upgradeInsecureRequests(headers, httpStatus) });
        const signalNames = detailedHeaders ? [...RESPONSE_HEADER_NAMES, ...DETAILED_RESPONSE_HEADERS, 'content-type', 'content-security-policy'] : [...RESPONSE_HEADER_NAMES, 'content-type'];
        if (isSuccessfulResponse(httpStatus)) {
            // content-type の charset は web-signals の document-charset 項目が使うため、常に渡す。
            // content-security-policy は詳細診断でのみ渡す。frame-ancestors の有無は
            // signalHeaders から読むフレーム判定（詳細診断の adapter）が使い、コア診断の
            // シグナルには CSP の消費者がないため、RESPONSE_HEADER_NAMES（コア）には入れない。
            await onSignalHeaders(Object.fromEntries(signalNames
                .filter((name) => Object.hasOwn(headers, name))
                .map((name) => [name, headers[name]])));
        }
        else if (isErrorResponse(httpStatus)) {
            // Only allow-listed signal header names leave the reader, exactly as
            // on the 2xx path. The snippet flows only to this callback and never
            // enters the returned report below.
            await onErrorResponse({
                status: httpStatus,
                headers: Object.fromEntries(signalNames
                    .filter((name) => Object.hasOwn(headers, name))
                    .map((name) => [name, headers[name]])),
                body: errorSnippet,
                truncated: errorTruncated,
            });
        }
    }
    return {
        target, observedAt: now.toISOString(), httpStatus,
        checks: [
            ...evaluateHeaders(headers, httpStatus, method, unreceivedEvidence),
            cookie ?? cookieCheck(undefined, httpStatus, method),
            redirectCheck(redirect, host, target),
            ...tlsChecks(tls, now),
        ],
    };
}
const replaySocketPath = '/run/securi-replay/worker.sock';
const replayInputLimit = 2 * 1024 * 1024;
const replayOutputLimit = 64 * 1024;
const leasePattern = /^[a-f0-9]{64}$/;
function brokerRequest(path, { body = Buffer.alloc(0), leaseId, timeout, status = 200, signal: externalSignal }) {
    if (leaseId !== undefined && !leasePattern.test(leaseId))
        throw new Error('Invalid local lease.');
    return new Promise((resolve, reject) => {
        const req = requestHttp({
            socketPath: replaySocketPath, path, method: 'POST', agent: false, signal: withExternalSignal(AbortSignal.timeout(timeout), externalSignal),
            headers: { 'Content-Type': 'application/json', 'Content-Length': body.length,
                ...(leaseId !== undefined && { 'x-securi-lease': leaseId }) },
        }, (response) => {
            const readResponse = async () => {
                try {
                    const contentTypeHeader = response.headers['content-type'];
                    const contentType = typeof contentTypeHeader === 'string' ? contentTypeHeader.split(';')[0] : undefined;
                    if (response.statusCode !== status
                        || (status === 200 && contentType !== 'application/json')) {
                        throw new Error('Local diagnostic broker was unavailable.');
                    }
                    const chunks = [];
                    let bytes = 0;
                    for await (const chunk of response) {
                        bytes += chunk.length;
                        if (bytes > replayOutputLimit)
                            throw new Error('Offline replay result exceeded its local limit.');
                        chunks.push(chunk);
                    }
                    resolve(status === 204 ? undefined : JSON.parse(Buffer.concat(chunks).toString('utf8')));
                }
                catch (error) {
                    response.destroy();
                    reject(error instanceof Error ? error : new Error('Local diagnostic broker was unavailable.'));
                }
            };
            readResponse().catch((error) => {
                reject(error instanceof Error ? error : new Error('Local diagnostic broker was unavailable.'));
            });
        });
        req.once('error', reject);
        req.end(body);
    });
}
export async function beginDiagnosticLease() {
    const leaseResult = await brokerRequest('/lease', { timeout: 2500 });
    const leaseRecord = isRecord(leaseResult) ? leaseResult : {};
    const id = leaseRecord['lease'];
    if (typeof id !== 'string' || !leasePattern.test(id))
        throw new Error('The local broker returned an invalid lease.');
    return { id, release: () => brokerRequest('/release', { leaseId: id, timeout: 18_000, status: 204 }) };
}
export async function requestOfflineReplay({ html, assets }, leaseId, { signal } = {}) {
    const body = Buffer.from(JSON.stringify({ origin: getOwnOrigin(), html, assets }));
    if (body.length > replayInputLimit)
        throw new Error('Offline replay fixture exceeded its local limit.');
    const evidence = await brokerRequest('/replay', { body, leaseId, timeout: 20_000, signal });
    const evidenceView = isRecord(evidence) ? evidence : {};
    const capabilities = isRecord(evidenceView['capabilities']) ? evidenceView['capabilities'] : {};
    if (offlineReplayView(evidence) === null
        || capabilities['networkGuard'] !== 'loopback-only-at-start'
        || capabilities['processGuard'] !== 'non-root-capabilities-empty-no-new-privileges-seccomp-filter') {
        throw new Error('Offline replay result did not contain verified isolation.');
    }
    return evidence;
}
