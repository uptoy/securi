// OCSP staple (RFC 6960) の DER 証跡生成と判定委譲。
//
// 境界: ハンドシェイクで受信したステープルバイト列・リーフ DER・発行者 DER
// だけを入力にする。外部への照会は行わない。署名検証（発行者または委任応答者）
// と CertID の対応付けをここで実証し、鮮度・status の判定は
// web-revocation.mjs の verifyOcspRevocation に委譲する。判読できない入力は
// unverified 側に倒れる（決して good にしない）。
// 実行時動作は従来の web-ocsp-staple.mjs と同一に保つ。
// @types/node が無いため、node:crypto / node:buffer は文字列指定子の動的読込で
// 最小型に絞る（同期 API のため top-level await で初期化時に読む。tls-reference.mts と同じ作法）。
import { verifyOcspRevocation } from './web-revocation.mjs';
import { isRecord } from './web-types.mjs';
/** node:crypto の createHash（関数であるもの）を判定する型述語。 */
function isCreateHashFn(value) {
    return typeof value === 'function';
}
/** node:crypto の verify（関数であるもの）を判定する型述語。 */
function isVerifyFn(value) {
    return typeof value === 'function';
}
/** node:crypto の X509Certificate コンストラクタ（関数であるもの）を判定する型述語。 */
function isX509CertificateCtor(value) {
    return typeof value === 'function';
}
/** node:buffer の Buffer（isBuffer と from を関数として持つもの）を判定する型述語。 */
function isBufferLike(value) {
    return typeof value === 'function'
        && typeof Reflect.get(value, 'isBuffer') === 'function'
        && typeof Reflect.get(value, 'from') === 'function';
}
const cryptoSpecifier = 'node:crypto';
const cryptoModule = await import(cryptoSpecifier);
const createHashValue = isRecord(cryptoModule) ? cryptoModule['createHash'] : undefined;
if (!isCreateHashFn(createHashValue)) {
    throw new TypeError('node:crypto の createHash を取得できませんでした');
}
const createHash = createHashValue;
const verifyValue = isRecord(cryptoModule) ? cryptoModule['verify'] : undefined;
if (!isVerifyFn(verifyValue)) {
    throw new TypeError('node:crypto の verify を取得できませんでした');
}
const cryptoVerify = verifyValue;
const constantsValue = isRecord(cryptoModule) ? cryptoModule['constants'] : undefined;
if (!isRecord(constantsValue)
    || typeof constantsValue['RSA_PKCS1_PADDING'] !== 'number'
    || typeof constantsValue['RSA_PKCS1_PSS_PADDING'] !== 'number') {
    throw new TypeError('node:crypto の constants を取得できませんでした');
}
const constants = {
    RSA_PKCS1_PADDING: constantsValue['RSA_PKCS1_PADDING'],
    RSA_PKCS1_PSS_PADDING: constantsValue['RSA_PKCS1_PSS_PADDING'],
};
const x509Value = isRecord(cryptoModule) ? cryptoModule['X509Certificate'] : undefined;
if (!isX509CertificateCtor(x509Value)) {
    throw new TypeError('node:crypto の X509Certificate を取得できませんでした');
}
const X509Certificate = x509Value;
const bufferSpecifier = 'node:buffer';
const bufferModule = await import(bufferSpecifier);
const bufferValue = isRecord(bufferModule) ? bufferModule['Buffer'] : undefined;
if (typeof bufferValue !== 'function') {
    throw new TypeError('node:buffer の Buffer を取得できませんでした');
}
if (!isBufferLike(bufferValue)) {
    throw new TypeError('node:buffer の Buffer.isBuffer / Buffer.from を取得できませんでした');
}
const Buffer = bufferValue;
const MAX_STAPLE_BYTES = 64 * 1024;
const MAX_CERT_BYTES = 64 * 1024;
const MAX_EMBEDDED_CERTS = 8;
const MUST_STAPLE_OID = '1.3.6.1.5.5.7.1.24'; // secretscan:allow dotted OID constants
const OCSP_SIGNING_EKU = '1.3.6.1.5.5.7.3.9'; // secretscan:allow dotted OID constants
const BASIC_RESPONSE_OID = '1.3.6.1.5.5.7.48.1.1'; // secretscan:allow dotted OID constants
function readTlv(bytes, offset, limit) {
    if (!Buffer.isBuffer(bytes) || offset < 0 || limit > bytes.length || offset + 2 > limit)
        return null;
    const tagByte = bytes[offset];
    if (tagByte === undefined)
        return null;
    const tag = tagByte;
    if ((tag & 0x1f) === 0x1f)
        return null;
    let cursor = offset + 1;
    const lengthByte = bytes[cursor++];
    if (lengthByte === undefined)
        return null;
    let length = lengthByte;
    if (length === 0x80)
        return null;
    if (length > 0x80) {
        const octets = length & 0x7f;
        if (octets < 1 || octets > 4 || cursor + octets > limit || bytes[cursor] === 0)
            return null;
        length = 0;
        for (let i = 0; i < octets; i++) {
            const octet = bytes[cursor++];
            if (octet === undefined)
                return null;
            length = length * 256 + octet;
        }
        if (length < 0x80)
            return null;
    }
    const start = cursor;
    const end = start + length;
    if (end > limit)
        return null;
    return { tag, start, end, rawStart: offset, content: bytes.subarray(start, end) };
}
function childrenOf(bytes, node) {
    const out = [];
    let cursor = node.start;
    while (cursor < node.end) {
        const child = readTlv(bytes, cursor, node.end);
        if (!child)
            return null;
        out.push(child);
        cursor = child.end;
    }
    return cursor === node.end ? out : null;
}
function rawOf(bytes, node) {
    return bytes.subarray(node.rawStart, node.end);
}
function oidText(content) {
    if (!content.length)
        return null;
    const firstByte = content[0];
    if (firstByte === undefined)
        return null;
    const first = firstByte;
    const parts = first < 80 ? [Math.floor(first / 40), first % 40] : [2, first - 80];
    let value = 0;
    let pending = false;
    for (let i = 1; i < content.length; i++) {
        const byte = content[i];
        if (byte === undefined)
            return null;
        pending = true;
        value = value * 128 + (byte & 0x7f);
        if (value > Number.MAX_SAFE_INTEGER)
            return null;
        if (!(byte & 0x80)) {
            parts.push(value);
            value = 0;
            pending = false;
        }
    }
    return pending ? null : parts.join('.');
}
function integerHex(content) {
    return content.length ? content.toString('hex') : null;
}
function normalizeSerialHex(hex) {
    if (typeof hex !== 'string')
        return null;
    const stripped = hex.toLowerCase().replace(/^0+(?=\S)/u, '');
    return stripped.length ? stripped : '0';
}
function parseDerTime(node) {
    const text = node.content.toString('ascii');
    let match;
    let year;
    if (node.tag === 0x18) {
        match = /^(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(?:[.,](\d+))?(Z|[+-]\d{4})$/.exec(text);
        if (!match)
            return null;
        const yearText = match[1];
        if (yearText === undefined)
            return null;
        year = Number(yearText);
    }
    else if (node.tag === 0x17) {
        match = /^(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(?:[.,](\d+))?(Z|[+-]\d{4})$/.exec(text);
        if (!match)
            return null;
        const yyText = match[1];
        if (yyText === undefined)
            return null;
        const yy = Number(yyText);
        year = yy < 50 ? 2000 + yy : 1900 + yy;
    }
    else {
        return null;
    }
    const [, , month, day, hour, minute, second, fraction, zone] = match;
    if (month === undefined || day === undefined || hour === undefined || minute === undefined
        || second === undefined || zone === undefined)
        return null;
    const millis = fraction !== undefined ? Number((fraction + '000').slice(0, 3)) : 0;
    let offsetMinutes = 0;
    if (zone !== 'Z') {
        offsetMinutes = Number(zone.slice(1, 3)) * 60 + Number(zone.slice(3, 5));
        if (zone[0] === '-')
            offsetMinutes = -offsetMinutes;
    }
    const local = Date.UTC(year, Number(month) - 1, Number(day), Number(hour), Number(minute), Number(second), millis);
    const epoch = local - offsetMinutes * 60_000;
    const check = new Date(epoch + offsetMinutes * 60_000);
    const exact = check.getUTCFullYear() === year && check.getUTCMonth() === Number(month) - 1
        && check.getUTCDate() === Number(day) && check.getUTCHours() === Number(hour)
        && check.getUTCMinutes() === Number(minute) && check.getUTCSeconds() === Number(second);
    return exact && Number.isFinite(epoch) ? new Date(epoch) : null;
}
function extensionOids(bytes, tbsFields) {
    const oids = [];
    for (const field of tbsFields) {
        if (field.tag !== 0xa3)
            continue;
        const wrapped = childrenOf(bytes, field);
        const wrappedFirst = wrapped?.[0];
        if (!wrapped || wrapped.length === 0 || wrappedFirst === undefined || wrappedFirst.tag !== 0x30)
            return null;
        const extensions = childrenOf(bytes, wrappedFirst);
        if (!extensions)
            return null;
        for (const extension of extensions) {
            if (extension.tag !== 0x30)
                return null;
            const parts = childrenOf(bytes, extension);
            const firstPart = parts?.[0];
            if (!parts || parts.length === 0 || firstPart === undefined || firstPart.tag !== 0x06)
                return null;
            const oid = oidText(firstPart.content);
            if (oid === null)
                return null;
            oids.push(oid);
        }
        return oids;
    }
    return oids;
}
// 証明書 DER から署名者照合に必要な部位（subject 名の生 DER、公開鍵ビット列、
// 有効期間、拡張 OID 一覧）を厳格に取り出す。取り出せなければ null。
function certificateFields(der) {
    if (!Buffer.isBuffer(der) || !der.length || der.length > MAX_CERT_BYTES)
        return null;
    const cert = readTlv(der, 0, der.length);
    if (!cert || cert.tag !== 0x30 || cert.end !== der.length)
        return null;
    const outer = childrenOf(der, cert);
    const tbsCandidate = outer?.[0];
    if (!outer || outer.length !== 3 || tbsCandidate === undefined || tbsCandidate.tag !== 0x30)
        return null;
    const fields = childrenOf(der, tbsCandidate);
    if (!fields || fields.length < 6)
        return null;
    const firstField = fields[0];
    let index = firstField?.tag === 0xa0 ? 1 : 0;
    const take = (tag) => {
        const current = fields[index];
        if (current === undefined || current.tag !== tag)
            return null;
        index += 1;
        return current;
    };
    if (!take(0x02) || !take(0x30) || !take(0x30))
        return null; // serial, signature, issuer
    const validity = take(0x30);
    const subject = take(0x30);
    const spki = take(0x30);
    if (!validity || !subject || !spki)
        return null;
    const times = childrenOf(der, validity);
    const firstTime = times?.at(0);
    const secondTime = times?.at(1);
    const notBefore = firstTime !== undefined ? parseDerTime(firstTime) : null;
    const notAfter = secondTime !== undefined ? parseDerTime(secondTime) : null;
    const spkiParts = childrenOf(der, spki);
    const bitString = spkiParts?.[1];
    if (!bitString || bitString.tag !== 0x03 || bitString.content.length < 1
        || bitString.content.at(0) !== 0)
        return null;
    return {
        subjectRaw: rawOf(der, subject),
        publicKeyBytes: bitString.content.subarray(1),
        notBefore,
        notAfter,
        extensionOids: extensionOids(der, fields.slice(index)),
    };
}
export function leafMustStaplePresent(leafDer) {
    const fields = certificateFields(leafDer);
    if (!fields || fields.extensionOids === null)
        return null;
    return fields.extensionOids.includes(MUST_STAPLE_OID);
}
function hashHex(algorithm, bytes) {
    try {
        return createHash(algorithm).update(bytes).digest('hex');
    }
    catch {
        return null;
    }
}
const CERT_ID_HASHES = new Map([
    ['1.3.14.3.2.26', 'sha1'], // secretscan:allow dotted OID constants
    ['2.16.840.1.101.3.4.2.1', 'sha256'], // secretscan:allow dotted OID constants
    ['2.16.840.1.101.3.4.2.2', 'sha384'], // secretscan:allow dotted OID constants
    ['2.16.840.1.101.3.4.2.3', 'sha512'], // secretscan:allow dotted OID constants
    ['1.2.840.113549.2.5', 'md5'], // secretscan:allow dotted OID constants
]);
const RSA_PKCS1_HASHES = new Map([
    ['1.2.840.113549.1.1.4', 'RSA-MD5'], // secretscan:allow dotted OID constants
    ['1.2.840.113549.1.1.5', 'RSA-SHA1'], // secretscan:allow dotted OID constants
    ['1.2.840.113549.1.1.14', 'RSA-SHA224'], // secretscan:allow dotted OID constants
    ['1.2.840.113549.1.1.11', 'RSA-SHA256'], // secretscan:allow dotted OID constants
    ['1.2.840.113549.1.1.12', 'RSA-SHA384'], // secretscan:allow dotted OID constants
    ['1.2.840.113549.1.1.13', 'RSA-SHA512'], // secretscan:allow dotted OID constants
]);
const ECDSA_HASHES = new Map([
    ['1.2.840.10045.4.1', 'SHA1'], // secretscan:allow dotted OID constants
    ['1.2.840.10045.4.3.1', 'SHA224'], // secretscan:allow dotted OID constants
    ['1.2.840.10045.4.3.2', 'SHA256'], // secretscan:allow dotted OID constants
    ['1.2.840.10045.4.3.3', 'SHA384'], // secretscan:allow dotted OID constants
    ['1.2.840.10045.4.3.4', 'SHA512'], // secretscan:allow dotted OID constants
]);
const MGF1_OID = '1.2.840.113549.1.1.8'; // secretscan:allow dotted OID constants
// ハッシュ AlgorithmIdentifier（OID＋NULLまたは省略パラメータ）から検証用ハッシュ名を取る。
function pssHashAlgorithmName(bytes, algIdNode) {
    if (!algIdNode || algIdNode.tag !== 0x30)
        return null;
    const parts = childrenOf(bytes, algIdNode);
    const firstPart = parts?.[0];
    const secondPart = parts?.[1];
    if (!parts || parts.length < 1 || parts.length > 2 || firstPart === undefined || firstPart.tag !== 0x06)
        return null;
    if (secondPart !== undefined && secondPart.tag !== 0x05)
        return null;
    const oid = oidText(firstPart.content);
    const mapped = oid !== null ? CERT_ID_HASHES.get(oid) : undefined;
    return mapped !== undefined ? mapped.toUpperCase() : null;
}
// DER INTEGER（最小符号化・非負・実在鍵で足りる範囲）だけを値化する。それ以外は null。
function pssIntegerValue(node) {
    const content = node.content;
    const firstByte = content[0];
    const secondByte = content[1];
    if (!content.length || content.length > 4 || firstByte === undefined || (firstByte & 0x80))
        return null;
    if (content.length > 1 && firstByte === 0x00 && (secondByte === undefined || !(secondByte & 0x80)))
        return null;
    let value = 0;
    for (const byte of content)
        value = value * 256 + byte;
    return value <= 65535 ? value : null;
}
// RSASSA-PSS-params（RFC 8017 A.2.3）を厳格に読む:
//   SEQUENCE { [0] hashAlgorithm DEFAULT SHA-1, [1] MGF1 DEFAULT MGF1-SHA-1,
//              [2] saltLength DEFAULT 20, [3] trailerField DEFAULT 1 }
// フィールドは EXPLICIT タグで順序固定。未知・重複・逆順・型不正・未対応 OID は
// 既定値へ推測せず null（呼び出し側で未検証に倒す）。パラメータ自体の欠落は
// 全て既定値として扱う（RFC の DEFAULT の意味どおり）。
function parsePssParams(bytes, paramsNode) {
    const parsed = { hashName: 'SHA1', mgfHashName: 'SHA1', saltLength: 20 };
    if (!paramsNode)
        return parsed;
    if (paramsNode.tag !== 0x30)
        return null;
    const parts = childrenOf(bytes, paramsNode);
    if (!parts)
        return null;
    let lastField = -1;
    for (const part of parts) {
        const field = part.tag - 0xa0;
        if (field < 0 || field > 3 || field <= lastField)
            return null;
        lastField = field;
        const wrapped = childrenOf(bytes, part);
        const inner = wrapped?.[0];
        if (!wrapped || wrapped.length !== 1 || inner === undefined)
            return null;
        if (field === 0) {
            const hashName = pssHashAlgorithmName(bytes, inner);
            if (hashName === null)
                return null;
            parsed.hashName = hashName;
        }
        else if (field === 1) {
            const mgfParts = inner.tag === 0x30 ? childrenOf(bytes, inner) : null;
            const mgfOidNode = mgfParts?.[0];
            const mgfOid = mgfOidNode !== undefined && mgfOidNode.tag === 0x06
                ? oidText(mgfOidNode.content)
                : null;
            if (!mgfParts || mgfParts.length !== 2 || mgfOid !== MGF1_OID)
                return null;
            const mgfHashNode = mgfParts[1];
            const mgfHashName = pssHashAlgorithmName(bytes, mgfHashNode ?? null);
            if (mgfHashName === null)
                return null;
            parsed.mgfHashName = mgfHashName;
        }
        else {
            if (inner.tag !== 0x02)
                return null;
            const value = pssIntegerValue(inner);
            if (value === null)
                return null;
            if (field === 2)
                parsed.saltLength = value;
            else if (value !== 1)
                return null; // trailerFieldBC のみ対応
        }
    }
    return parsed;
}
function verifySignatureWith(key, algorithmNode, tbsBytes, signatureBytes) {
    try {
        const parts = childrenOf(algorithmNode.bytes, algorithmNode.node);
        const oidNode = parts?.[0];
        if (!parts || !oidNode || oidNode.tag !== 0x06)
            return false;
        const oid = oidText(oidNode.content);
        const paramsNode = parts[1] ?? null;
        if (oid !== null) {
            const rsaAlgorithm = RSA_PKCS1_HASHES.get(oid);
            if (rsaAlgorithm !== undefined) {
                return cryptoVerify(rsaAlgorithm, tbsBytes, { key, padding: constants.RSA_PKCS1_PADDING }, signatureBytes);
            }
            if (oid === '1.2.840.113549.1.1.10') { // secretscan:allow dotted OID constants
                const pss = parsePssParams(algorithmNode.bytes, paramsNode);
                if (!pss)
                    return false;
                // Node の crypto.verify に効く mgf1Hash オプションは無い（Node 26 で確認:
                // 指定しても無視され、MGF1 は常に対象ハッシュで固定される）。MGF1 ハッシュが
                // PSS ハッシュと異なる署名はこの API では正しく検証できないため、
                // 別ハッシュで検証し直すのではなく未検証側に倒す。
                if (pss.mgfHashName !== pss.hashName)
                    return false;
                // saltLength:'auto' は Node 26 の verify では不正値として例外になる。
                // パースした数値を渡すことで、符号化済みパラメータの [2] を書き換えた
                // ステープル（省略時は自動検出で通ってしまう）も検証失敗にできる。
                return cryptoVerify(pss.hashName, tbsBytes, { key, padding: constants.RSA_PKCS1_PSS_PADDING, saltLength: pss.saltLength }, signatureBytes);
            }
            const ecdsaAlgorithm = ECDSA_HASHES.get(oid);
            if (ecdsaAlgorithm !== undefined) {
                return cryptoVerify(ecdsaAlgorithm, tbsBytes, key, signatureBytes);
            }
            if (oid === '1.3.101.112' || oid === '1.3.101.113') { // secretscan:allow dotted OID constants
                return cryptoVerify(null, tbsBytes, key, signatureBytes);
            }
        }
        return false;
    }
    catch {
        return false;
    }
}
function parseSingleResponse(bytes, node) {
    if (node.tag !== 0x30)
        return null;
    const fields = childrenOf(bytes, node);
    if (!fields || fields.length < 3)
        return null;
    const certId = fields[0];
    if (certId === undefined)
        return null;
    const certIdParts = certId.tag === 0x30 ? childrenOf(bytes, certId) : null;
    const hashAlgFirst = certIdParts?.[0];
    const hashAlgOidNode = hashAlgFirst?.tag === 0x30
        ? childrenOf(bytes, hashAlgFirst)?.[0]
        : undefined;
    const certIdPart1 = certIdParts?.[1];
    const certIdPart2 = certIdParts?.[2];
    const certIdPart3 = certIdParts?.[3];
    if (!certIdParts || certIdParts.length !== 4 || certIdPart1 === undefined || certIdPart2 === undefined
        || certIdPart3 === undefined || certIdPart1.tag !== 0x04
        || certIdPart2.tag !== 0x04 || certIdPart3.tag !== 0x02
        || !hashAlgOidNode || hashAlgOidNode.tag !== 0x06)
        return null;
    const statusNode = fields[1];
    if (statusNode === undefined)
        return null;
    let status = null;
    let revocationTime = null;
    if (statusNode.tag === 0x80) {
        status = statusNode.content.length === 0 ? 'good' : null;
    }
    else if (statusNode.tag === 0x82 || statusNode.tag === 0xa2) {
        status = 'unknown';
    }
    else if (statusNode.tag === 0xa1) {
        const revokedFields = childrenOf(bytes, statusNode);
        const revokedFirst = revokedFields?.[0];
        revocationTime = revokedFirst !== undefined ? parseDerTime(revokedFirst) : null;
        status = revocationTime ? 'revoked' : null;
    }
    if (!status)
        return null;
    const thisUpdateNode = fields[2];
    if (thisUpdateNode === undefined)
        return null;
    const thisUpdate = parseDerTime(thisUpdateNode);
    if (!thisUpdate)
        return null;
    let nextUpdate = null;
    const tail = fields[3];
    if (tail?.tag === 0xa0) {
        const wrapped = childrenOf(bytes, tail);
        const wrappedFirst = wrapped?.[0];
        nextUpdate = wrappedFirst ? parseDerTime(wrappedFirst) : null;
        if (wrappedFirst && !nextUpdate)
            return null;
    }
    return {
        hashAlgorithmOid: oidText(hashAlgOidNode.content),
        issuerNameHash: certIdPart1.content.toString('hex'),
        issuerKeyHash: certIdPart2.content.toString('hex'),
        serialHex: integerHex(certIdPart3.content),
        status,
        revocationTime,
        thisUpdate,
        nextUpdate,
    };
}
// OCSPResponse DER を BasicOCSPResponse まで開く。応答ステータスが successful
// でない場合と形状が崩れた場合は null を返し、呼び出し側は未検証にする。
function parseOcspStaple(staple) {
    const outer = readTlv(staple, 0, staple.length);
    if (!outer || outer.tag !== 0x30 || outer.end !== staple.length)
        return null;
    const outerParts = childrenOf(staple, outer);
    const outerStatusNode = outerParts?.[0];
    const outerWrappedNode = outerParts?.[1];
    if (!outerParts || outerParts.length !== 2 || outerStatusNode === undefined || outerWrappedNode === undefined
        || outerStatusNode.tag !== 0x0a
        || outerStatusNode.content.length !== 1 || outerStatusNode.content.at(0) !== 0
        || outerWrappedNode.tag !== 0xa0)
        return null;
    const wrapped = childrenOf(staple, outerWrappedNode);
    const responseBytes = wrapped?.[0];
    const bytesParts = responseBytes !== undefined && responseBytes.tag === 0x30
        ? childrenOf(staple, responseBytes)
        : null;
    const bytesOidNode = bytesParts?.[0];
    const bytesOctetNode = bytesParts?.[1];
    if (!bytesParts || bytesParts.length !== 2 || bytesOidNode === undefined || bytesOctetNode === undefined
        || bytesOidNode.tag !== 0x06
        || oidText(bytesOidNode.content) !== BASIC_RESPONSE_OID
        || bytesOctetNode.tag !== 0x04)
        return null;
    const basic = bytesOctetNode.content;
    const basicOuter = readTlv(basic, 0, basic.length);
    if (!basicOuter || basicOuter.tag !== 0x30 || basicOuter.end !== basic.length)
        return null;
    const basicParts = childrenOf(basic, basicOuter);
    const tbsCandidate = basicParts?.[0];
    const algorithmCandidate = basicParts?.[1];
    const signatureCandidate = basicParts?.[2];
    if (!basicParts || basicParts.length < 3 || tbsCandidate === undefined || algorithmCandidate === undefined
        || signatureCandidate === undefined || tbsCandidate.tag !== 0x30
        || algorithmCandidate.tag !== 0x30 || signatureCandidate.tag !== 0x03
        || signatureCandidate.content.length < 1 || signatureCandidate.content.at(0) !== 0)
        return null;
    const tbsNode = tbsCandidate;
    const tbsFields = childrenOf(basic, tbsNode);
    if (!tbsFields)
        return null;
    let index = tbsFields[0]?.tag === 0xa0 ? 1 : 0;
    const responderNode = tbsFields[index++];
    const producedAtNode = tbsFields[index++];
    const responsesNode = tbsFields[index];
    if (!responderNode || !producedAtNode || !responsesNode || responsesNode.tag !== 0x30)
        return null;
    let responder;
    if (responderNode.tag === 0xa1) {
        const names = childrenOf(basic, responderNode);
        const nameNode = names?.[0];
        if (!names || names.length !== 1 || nameNode === undefined || nameNode.tag !== 0x30)
            return null;
        responder = { kind: 'name', raw: rawOf(basic, nameNode) };
    }
    else if (responderNode.tag === 0xa2) {
        const wrappedKey = childrenOf(basic, responderNode);
        const firstKey = wrappedKey?.[0];
        responder = {
            kind: 'key',
            hash: firstKey !== undefined && firstKey.tag === 0x04 ? firstKey.content : responderNode.content,
        };
    }
    else if (responderNode.tag === 0x82) {
        responder = { kind: 'key', hash: responderNode.content };
    }
    else {
        return null;
    }
    const producedAt = parseDerTime(producedAtNode);
    if (!producedAt)
        return null;
    const responseNodes = childrenOf(basic, responsesNode);
    if (!responseNodes || responseNodes.length === 0)
        return null;
    const responses = [];
    for (const node of responseNodes) {
        const parsed = parseSingleResponse(basic, node);
        if (parsed)
            responses.push(parsed);
    }
    if (!responses.length)
        return null;
    const embeddedCerts = [];
    const certsNode = basicParts[3];
    if (certsNode && (certsNode.tag === 0xa0 || certsNode.tag === 0xa2)) {
        const wrappedCerts = childrenOf(basic, certsNode) ?? [];
        const candidates = [];
        for (const node of wrappedCerts) {
            if (node.tag !== 0x30)
                continue;
            candidates.push(node);
            for (const inner of childrenOf(basic, node) ?? []) {
                if (inner.tag === 0x30)
                    candidates.push(inner);
            }
        }
        for (const node of candidates.slice(0, MAX_EMBEDDED_CERTS))
            embeddedCerts.push(rawOf(basic, node));
    }
    return {
        tbsBytes: rawOf(basic, tbsNode),
        algorithm: { bytes: basic, node: algorithmCandidate },
        signatureBytes: signatureCandidate.content.subarray(1),
        responder,
        producedAt,
        responses,
        embeddedCerts,
    };
}
function x509OrNull(der) {
    if (typeof der !== 'string' && !ArrayBuffer.isView(der))
        return null;
    try {
        return new X509Certificate(der);
    }
    catch {
        return null;
    }
}
function issuedBy(candidate, issuer) {
    try {
        return candidate.checkIssued(issuer) && candidate.verify(issuer.publicKey);
    }
    catch {
        return false;
    }
}
function responderMatches(responder, fields) {
    if (!fields)
        return false;
    if (responder.kind === 'name')
        return responder.raw.equals(fields.subjectRaw);
    const keyHash = hashHex('sha1', fields.publicKeyBytes);
    return keyHash !== null && Buffer.from(keyHash, 'hex').equals(responder.hash);
}
function hasOcspSigningEku(cert) {
    try {
        const usage = cert.toLegacyObject?.().ext_key_usage;
        const usageList = Array.isArray(usage) ? usage : [];
        return usageList.includes(OCSP_SIGNING_EKU);
    }
    catch {
        return false;
    }
}
// 受信したステープルを検証し、must-staple の有無と併せて判定サマリを返す。
// staple が無い場合は verification を作らず、表示側が不在として扱う。
export function assessOcspStaple(input = {}, now = new Date()) {
    const { leaf, issuer, staple } = input;
    const stapleBytes = Buffer.isBuffer(staple) ? staple : null;
    const mustStaple = leafMustStaplePresent(leaf);
    if (stapleBytes === null || stapleBytes.length === 0) {
        return Object.freeze({ stapleReceived: false, mustStaple, parseError: null, verification: null });
    }
    const leafCert = x509OrNull(leaf);
    const issuerCert = x509OrNull(issuer);
    const issuerFields = certificateFields(issuer);
    if (!leafCert || !issuerCert || !issuerFields) {
        return Object.freeze({
            stapleReceived: true, mustStaple, parseError: 'certificate-unparseable',
            verification: verifyOcspRevocation({ serialNumber: '', issuerName: '' }, null, now),
        });
    }
    const certRef = (hashAlgorithmOid) => {
        const algorithm = hashAlgorithmOid !== null ? CERT_ID_HASHES.get(hashAlgorithmOid) ?? null : null;
        return {
            serialNumber: leafCert.serialNumber,
            issuerName: leafCert.issuer,
            issuerNameHash: algorithm !== null ? hashHex(algorithm, issuerFields.subjectRaw) : null,
            issuerKeyHash: algorithm !== null ? hashHex(algorithm, issuerFields.publicKeyBytes) : null,
        };
    };
    if (stapleBytes.length > MAX_STAPLE_BYTES) {
        return Object.freeze({
            stapleReceived: true, mustStaple, parseError: 'staple-too-large',
            verification: verifyOcspRevocation(certRef(null), null, now),
        });
    }
    const parsed = parseOcspStaple(stapleBytes);
    if (!parsed) {
        return Object.freeze({
            stapleReceived: true, mustStaple, parseError: 'staple-unparseable',
            verification: verifyOcspRevocation(certRef(null), null, now),
        });
    }
    const leafSerial = normalizeSerialHex(leafCert.serialNumber);
    const selectedFound = parsed.responses.find((entry) => normalizeSerialHex(entry.serialHex) === leafSerial);
    const selected = selectedFound ?? parsed.responses.at(0);
    if (selected === undefined) {
        return Object.freeze({
            stapleReceived: true, mustStaple, parseError: 'staple-unparseable',
            verification: verifyOcspRevocation(certRef(null), null, now),
        });
    }
    const leafBinding = issuedBy(leafCert, issuerCert);
    const embedded = [];
    for (const der of parsed.embeddedCerts) {
        const embeddedCert = x509OrNull(der);
        const embeddedFields = certificateFields(der);
        if (embeddedCert && embeddedFields)
            embedded.push({ cert: embeddedCert, fields: embeddedFields });
    }
    const signatureOk = (cert) => verifySignatureWith(cert.publicKey, parsed.algorithm, parsed.tbsBytes, parsed.signatureBytes);
    const issuerSigned = signatureOk(issuerCert);
    const embeddedSigned = embedded.map((entry) => signatureOk(entry.cert));
    const signatureVerified = issuerSigned || embeddedSigned.some(Boolean);
    const delegated = embedded.some((entry, index) => {
        const notBefore = entry.fields.notBefore;
        const notAfter = entry.fields.notAfter;
        return embeddedSigned[index] === true
            && responderMatches(parsed.responder, entry.fields)
            && issuedBy(entry.cert, issuerCert)
            && hasOcspSigningEku(entry.cert)
            && notBefore !== null && notAfter !== null
            && parsed.producedAt >= notBefore && parsed.producedAt <= notAfter;
    });
    const signerAuthorized = leafBinding
        && ((issuerSigned && responderMatches(parsed.responder, issuerFields)) || delegated);
    const evidence = {
        serialNumber: selected.serialHex ?? '',
        issuerNameHash: selected.issuerNameHash,
        issuerKeyHash: selected.issuerKeyHash,
        status: selected.status,
        producedAt: parsed.producedAt,
        thisUpdate: selected.thisUpdate,
        nextUpdate: selected.nextUpdate,
        ...(selected.status === 'revoked' ? { revocationTime: selected.revocationTime } : {}),
        signatureVerified,
        signerAuthorized,
    };
    const verification = verifyOcspRevocation(certRef(selected.hashAlgorithmOid), evidence, now);
    return Object.freeze({ stapleReceived: true, mustStaple, parseError: null, verification });
}
