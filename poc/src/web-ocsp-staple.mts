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
import type { CertificateRevocationRef, OcspEvidenceInput, OcspRevocationResult } from './web-revocation.mjs';
import { isRecord } from './web-types.mjs';

/** node:crypto の Hash（使うメソッドだけの最小型）。 */
interface HashLike {
  update(data: Uint8Array): HashLike;
  digest(encoding: string): string;
}
type CreateHashFn = (algorithm: string) => HashLike;

/** X509Certificate（使う欄だけの最小型）。 */
interface X509CertificateLike {
  readonly serialNumber: string;
  readonly issuer: string;
  readonly publicKey: unknown;
  checkIssued(issuer: X509CertificateLike): boolean;
  verify(publicKey: unknown): boolean;
  toLegacyObject?: () => { readonly ext_key_usage?: unknown };
}
type X509CertificateConstructor = new (der: ArrayBufferView | string) => X509CertificateLike;

interface CryptoConstantsLike {
  readonly RSA_PKCS1_PADDING: number;
  readonly RSA_PKCS1_PSS_PADDING: number;
}
type VerifyFn = (algorithm: string | null, data: Uint8Array, key: unknown, signature: Uint8Array) => boolean;

/** バイト列（実行時は node:buffer の Buffer）。 */
interface BufferBytes extends Uint8Array {
  toString(encoding?: string): string;
  subarray(start?: number, end?: number): BufferBytes;
  equals(other: Uint8Array): boolean;
}
/** node:buffer の Buffer（使うメソッドだけの最小型）。 */
interface BufferLike {
  isBuffer(value: unknown): value is BufferBytes;
  from(data: string, encoding: string): BufferBytes;
}

/** node:crypto の createHash（関数であるもの）を判定する型述語。 */
function isCreateHashFn(value: unknown): value is CreateHashFn {
  return typeof value === 'function';
}

/** node:crypto の verify（関数であるもの）を判定する型述語。 */
function isVerifyFn(value: unknown): value is VerifyFn {
  return typeof value === 'function';
}

/** node:crypto の X509Certificate コンストラクタ（関数であるもの）を判定する型述語。 */
function isX509CertificateCtor(value: unknown): value is X509CertificateConstructor {
  return typeof value === 'function';
}

/** node:buffer の Buffer（isBuffer と from を関数として持つもの）を判定する型述語。 */
function isBufferLike(value: unknown): value is BufferLike {
  return typeof value === 'function'
    && typeof Reflect.get(value, 'isBuffer') === 'function'
    && typeof Reflect.get(value, 'from') === 'function';
}

const cryptoSpecifier: string = 'node:crypto';
const cryptoModule: unknown = await import(cryptoSpecifier);
const createHashValue: unknown = isRecord(cryptoModule) ? cryptoModule['createHash'] : undefined;
if (!isCreateHashFn(createHashValue)) {
  throw new TypeError('node:crypto の createHash を取得できませんでした');
}
const createHash: CreateHashFn = createHashValue;

const verifyValue: unknown = isRecord(cryptoModule) ? cryptoModule['verify'] : undefined;
if (!isVerifyFn(verifyValue)) {
  throw new TypeError('node:crypto の verify を取得できませんでした');
}
const cryptoVerify: VerifyFn = verifyValue;

const constantsValue: unknown = isRecord(cryptoModule) ? cryptoModule['constants'] : undefined;
if (!isRecord(constantsValue)
    || typeof constantsValue['RSA_PKCS1_PADDING'] !== 'number'
    || typeof constantsValue['RSA_PKCS1_PSS_PADDING'] !== 'number') {
  throw new TypeError('node:crypto の constants を取得できませんでした');
}
const constants: CryptoConstantsLike = {
  RSA_PKCS1_PADDING: constantsValue['RSA_PKCS1_PADDING'],
  RSA_PKCS1_PSS_PADDING: constantsValue['RSA_PKCS1_PSS_PADDING'],
};

const x509Value: unknown = isRecord(cryptoModule) ? cryptoModule['X509Certificate'] : undefined;
if (!isX509CertificateCtor(x509Value)) {
  throw new TypeError('node:crypto の X509Certificate を取得できませんでした');
}
const X509Certificate: X509CertificateConstructor = x509Value;

const bufferSpecifier: string = 'node:buffer';
const bufferModule: unknown = await import(bufferSpecifier);
const bufferValue: unknown = isRecord(bufferModule) ? bufferModule['Buffer'] : undefined;
if (typeof bufferValue !== 'function') {
  throw new TypeError('node:buffer の Buffer を取得できませんでした');
}
if (!isBufferLike(bufferValue)) {
  throw new TypeError('node:buffer の Buffer.isBuffer / Buffer.from を取得できませんでした');
}
const Buffer: BufferLike = bufferValue;

const MAX_STAPLE_BYTES = 64 * 1024;
const MAX_CERT_BYTES = 64 * 1024;
const MAX_EMBEDDED_CERTS = 8;
const MUST_STAPLE_OID = '1.3.6.1.5.5.7.1.24'; // secretscan:allow dotted OID constants
const OCSP_SIGNING_EKU = '1.3.6.1.5.5.7.3.9'; // secretscan:allow dotted OID constants
const BASIC_RESPONSE_OID = '1.3.6.1.5.5.7.48.1.1'; // secretscan:allow dotted OID constants

/** DER の1要素（タグ・内容範囲・原文範囲）。content は元のバイト列の subarray。 */
interface DerNode {
  readonly tag: number;
  readonly start: number;
  readonly end: number;
  readonly rawStart: number;
  readonly content: BufferBytes;
}

/** 証明書 DER から署名者照合に必要な部位。extensionOids が null の場合は拡張子が読めない。 */
interface CertificateFields {
  readonly subjectRaw: BufferBytes;
  readonly publicKeyBytes: BufferBytes;
  readonly notBefore: Date | null;
  readonly notAfter: Date | null;
  readonly extensionOids: readonly string[] | null;
}

type OcspStatus = 'good' | 'revoked' | 'unknown';

interface SingleResponse {
  readonly hashAlgorithmOid: string | null;
  readonly issuerNameHash: string;
  readonly issuerKeyHash: string;
  readonly serialHex: string | null;
  readonly status: OcspStatus;
  readonly revocationTime: Date | null;
  readonly thisUpdate: Date;
  readonly nextUpdate: Date | null;
}

/** 応答者識別（名前の生 DER、または鍵ハッシュ）。 */
type Responder =
  | { readonly kind: 'name'; readonly raw: BufferBytes }
  | { readonly kind: 'key'; readonly hash: BufferBytes };

interface AlgorithmRef {
  readonly bytes: BufferBytes;
  readonly node: DerNode;
}

interface ParsedStaple {
  readonly tbsBytes: BufferBytes;
  readonly algorithm: AlgorithmRef;
  readonly signatureBytes: BufferBytes;
  readonly responder: Responder;
  readonly producedAt: Date;
  readonly responses: readonly SingleResponse[];
  readonly embeddedCerts: readonly BufferBytes[];
}

interface PssParams {
  hashName: string;
  mgfHashName: string;
  saltLength: number;
}

/** assessOcspStaple の入力。値は実行時に Buffer かを検証する（読めなければ未検証に倒す）。 */
export interface OcspStapleInput {
  readonly leaf?: unknown;
  readonly issuer?: unknown;
  readonly staple?: unknown;
}

/** assessOcspStaple の戻り値（凍結オブジェクト）。staple が無い場合は verification を作らない。 */
export interface OcspStapleAssessment {
  readonly stapleReceived: boolean;
  readonly mustStaple: boolean | null;
  readonly parseError: string | null;
  readonly verification: OcspRevocationResult | null;
}

function readTlv(bytes: unknown, offset: number, limit: number): DerNode | null {
  if (!Buffer.isBuffer(bytes) || offset < 0 || limit > bytes.length || offset + 2 > limit) return null;
  const tagByte: number | undefined = bytes[offset];
  if (tagByte === undefined) return null;
  const tag: number = tagByte;
  if ((tag & 0x1f) === 0x1f) return null;
  let cursor: number = offset + 1;
  const lengthByte: number | undefined = bytes[cursor++];
  if (lengthByte === undefined) return null;
  let length: number = lengthByte;
  if (length === 0x80) return null;
  if (length > 0x80) {
    const octets: number = length & 0x7f;
    if (octets < 1 || octets > 4 || cursor + octets > limit || bytes[cursor] === 0) return null;
    length = 0;
    for (let i = 0; i < octets; i++) {
      const octet: number | undefined = bytes[cursor++];
      if (octet === undefined) return null;
      length = length * 256 + octet;
    }
    if (length < 0x80) return null;
  }
  const start: number = cursor;
  const end: number = start + length;
  if (end > limit) return null;
  return { tag, start, end, rawStart: offset, content: bytes.subarray(start, end) };
}

function childrenOf(bytes: BufferBytes, node: DerNode): DerNode[] | null {
  const out: DerNode[] = [];
  let cursor: number = node.start;
  while (cursor < node.end) {
    const child: DerNode | null = readTlv(bytes, cursor, node.end);
    if (!child) return null;
    out.push(child);
    cursor = child.end;
  }
  return cursor === node.end ? out : null;
}

function rawOf(bytes: BufferBytes, node: DerNode): BufferBytes {
  return bytes.subarray(node.rawStart, node.end);
}

function oidText(content: BufferBytes): string | null {
  if (!content.length) return null;
  const firstByte: number | undefined = content[0];
  if (firstByte === undefined) return null;
  const first: number = firstByte;
  const parts: number[] = first < 80 ? [Math.floor(first / 40), first % 40] : [2, first - 80];
  let value: number = 0;
  let pending: boolean = false;
  for (let i = 1; i < content.length; i++) {
    const byte: number | undefined = content[i];
    if (byte === undefined) return null;
    pending = true;
    value = value * 128 + (byte & 0x7f);
    if (value > Number.MAX_SAFE_INTEGER) return null;
    if (!(byte & 0x80)) {
      parts.push(value);
      value = 0;
      pending = false;
    }
  }
  return pending ? null : parts.join('.');
}

function integerHex(content: BufferBytes): string | null {
  return content.length ? content.toString('hex') : null;
}

function normalizeSerialHex(hex: unknown): string | null {
  if (typeof hex !== 'string') return null;
  const stripped: string = hex.toLowerCase().replace(/^0+(?=\S)/u, '');
  return stripped.length ? stripped : '0';
}

function parseDerTime(node: DerNode): Date | null {
  const text: string = node.content.toString('ascii');
  let match: RegExpExecArray | null;
  let year: number;
  if (node.tag === 0x18) {
    match = /^(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(?:[.,](\d+))?(Z|[+-]\d{4})$/.exec(text);
    if (!match) return null;
    const yearText: string | undefined = match[1];
    if (yearText === undefined) return null;
    year = Number(yearText);
  } else if (node.tag === 0x17) {
    match = /^(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(?:[.,](\d+))?(Z|[+-]\d{4})$/.exec(text);
    if (!match) return null;
    const yyText: string | undefined = match[1];
    if (yyText === undefined) return null;
    const yy: number = Number(yyText);
    year = yy < 50 ? 2000 + yy : 1900 + yy;
  } else {
    return null;
  }
  const [, , month, day, hour, minute, second, fraction, zone] = match;
  if (month === undefined || day === undefined || hour === undefined || minute === undefined
    || second === undefined || zone === undefined) return null;
  const millis: number = fraction !== undefined ? Number((fraction + '000').slice(0, 3)) : 0;
  let offsetMinutes: number = 0;
  if (zone !== 'Z') {
    offsetMinutes = Number(zone.slice(1, 3)) * 60 + Number(zone.slice(3, 5));
    if (zone[0] === '-') offsetMinutes = -offsetMinutes;
  }
  const local: number = Date.UTC(year, Number(month) - 1, Number(day), Number(hour), Number(minute), Number(second), millis);
  const epoch: number = local - offsetMinutes * 60_000;
  const check: Date = new Date(epoch + offsetMinutes * 60_000);
  const exact: boolean = check.getUTCFullYear() === year && check.getUTCMonth() === Number(month) - 1
    && check.getUTCDate() === Number(day) && check.getUTCHours() === Number(hour)
    && check.getUTCMinutes() === Number(minute) && check.getUTCSeconds() === Number(second);
  return exact && Number.isFinite(epoch) ? new Date(epoch) : null;
}

function extensionOids(bytes: BufferBytes, tbsFields: readonly DerNode[]): string[] | null {
  const oids: string[] = [];
  for (const field of tbsFields) {
    if (field.tag !== 0xa3) continue;
    const wrapped: DerNode[] | null = childrenOf(bytes, field);
    const wrappedFirst: DerNode | undefined = wrapped?.[0];
    if (!wrapped || wrapped.length === 0 || wrappedFirst === undefined || wrappedFirst.tag !== 0x30) return null;
    const extensions: DerNode[] | null = childrenOf(bytes, wrappedFirst);
    if (!extensions) return null;
    for (const extension of extensions) {
      if (extension.tag !== 0x30) return null;
      const parts: DerNode[] | null = childrenOf(bytes, extension);
      const firstPart: DerNode | undefined = parts?.[0];
      if (!parts || parts.length === 0 || firstPart === undefined || firstPart.tag !== 0x06) return null;
      const oid: string | null = oidText(firstPart.content);
      if (oid === null) return null;
      oids.push(oid);
    }
    return oids;
  }
  return oids;
}

// 証明書 DER から署名者照合に必要な部位（subject 名の生 DER、公開鍵ビット列、
// 有効期間、拡張 OID 一覧）を厳格に取り出す。取り出せなければ null。
function certificateFields(der: unknown): CertificateFields | null {
  if (!Buffer.isBuffer(der) || !der.length || der.length > MAX_CERT_BYTES) return null;
  const cert: DerNode | null = readTlv(der, 0, der.length);
  if (!cert || cert.tag !== 0x30 || cert.end !== der.length) return null;
  const outer: DerNode[] | null = childrenOf(der, cert);
  const tbsCandidate: DerNode | undefined = outer?.[0];
  if (!outer || outer.length !== 3 || tbsCandidate === undefined || tbsCandidate.tag !== 0x30) return null;
  const fields: DerNode[] | null = childrenOf(der, tbsCandidate);
  if (!fields || fields.length < 6) return null;
  const firstField: DerNode | undefined = fields[0];
  let index: number = firstField?.tag === 0xa0 ? 1 : 0;
  const take = (tag: number): DerNode | null => {
    const current: DerNode | undefined = fields[index];
    if (current === undefined || current.tag !== tag) return null;
    index += 1;
    return current;
  };
  if (!take(0x02) || !take(0x30) || !take(0x30)) return null; // serial, signature, issuer
  const validity: DerNode | null = take(0x30);
  const subject: DerNode | null = take(0x30);
  const spki: DerNode | null = take(0x30);
  if (!validity || !subject || !spki) return null;
  const times: DerNode[] | null = childrenOf(der, validity);
  const firstTime: DerNode | undefined = times?.at(0);
  const secondTime: DerNode | undefined = times?.at(1);
  const notBefore: Date | null = firstTime !== undefined ? parseDerTime(firstTime) : null;
  const notAfter: Date | null = secondTime !== undefined ? parseDerTime(secondTime) : null;
  const spkiParts: DerNode[] | null = childrenOf(der, spki);
  const bitString: DerNode | undefined = spkiParts?.[1];
  if (!bitString || bitString.tag !== 0x03 || bitString.content.length < 1
      || bitString.content.at(0) !== 0) return null;
  return {
    subjectRaw: rawOf(der, subject),
    publicKeyBytes: bitString.content.subarray(1),
    notBefore,
    notAfter,
    extensionOids: extensionOids(der, fields.slice(index)),
  };
}

export function leafMustStaplePresent(leafDer: unknown): boolean | null {
  const fields: CertificateFields | null = certificateFields(leafDer);
  if (!fields || fields.extensionOids === null) return null;
  return fields.extensionOids.includes(MUST_STAPLE_OID);
}

function hashHex(algorithm: string, bytes: BufferBytes): string | null {
  try {
    return createHash(algorithm).update(bytes).digest('hex');
  } catch {
    return null;
  }
}

const CERT_ID_HASHES: ReadonlyMap<string, string> = new Map([
  ['1.3.14.3.2.26', 'sha1'], // secretscan:allow dotted OID constants
  ['2.16.840.1.101.3.4.2.1', 'sha256'], // secretscan:allow dotted OID constants
  ['2.16.840.1.101.3.4.2.2', 'sha384'], // secretscan:allow dotted OID constants
  ['2.16.840.1.101.3.4.2.3', 'sha512'], // secretscan:allow dotted OID constants
  ['1.2.840.113549.2.5', 'md5'], // secretscan:allow dotted OID constants
]);

const RSA_PKCS1_HASHES: ReadonlyMap<string, string> = new Map([
  ['1.2.840.113549.1.1.4', 'RSA-MD5'], // secretscan:allow dotted OID constants
  ['1.2.840.113549.1.1.5', 'RSA-SHA1'], // secretscan:allow dotted OID constants
  ['1.2.840.113549.1.1.14', 'RSA-SHA224'], // secretscan:allow dotted OID constants
  ['1.2.840.113549.1.1.11', 'RSA-SHA256'], // secretscan:allow dotted OID constants
  ['1.2.840.113549.1.1.12', 'RSA-SHA384'], // secretscan:allow dotted OID constants
  ['1.2.840.113549.1.1.13', 'RSA-SHA512'], // secretscan:allow dotted OID constants
]);

const ECDSA_HASHES: ReadonlyMap<string, string> = new Map([
  ['1.2.840.10045.4.1', 'SHA1'], // secretscan:allow dotted OID constants
  ['1.2.840.10045.4.3.1', 'SHA224'], // secretscan:allow dotted OID constants
  ['1.2.840.10045.4.3.2', 'SHA256'], // secretscan:allow dotted OID constants
  ['1.2.840.10045.4.3.3', 'SHA384'], // secretscan:allow dotted OID constants
  ['1.2.840.10045.4.3.4', 'SHA512'], // secretscan:allow dotted OID constants
]);

const MGF1_OID = '1.2.840.113549.1.1.8'; // secretscan:allow dotted OID constants

// ハッシュ AlgorithmIdentifier（OID＋NULLまたは省略パラメータ）から検証用ハッシュ名を取る。
function pssHashAlgorithmName(bytes: BufferBytes, algIdNode: DerNode | null): string | null {
  if (!algIdNode || algIdNode.tag !== 0x30) return null;
  const parts: DerNode[] | null = childrenOf(bytes, algIdNode);
  const firstPart: DerNode | undefined = parts?.[0];
  const secondPart: DerNode | undefined = parts?.[1];
  if (!parts || parts.length < 1 || parts.length > 2 || firstPart === undefined || firstPart.tag !== 0x06) return null;
  if (secondPart !== undefined && secondPart.tag !== 0x05) return null;
  const oid: string | null = oidText(firstPart.content);
  const mapped: string | undefined = oid !== null ? CERT_ID_HASHES.get(oid) : undefined;
  return mapped !== undefined ? mapped.toUpperCase() : null;
}

// DER INTEGER（最小符号化・非負・実在鍵で足りる範囲）だけを値化する。それ以外は null。
function pssIntegerValue(node: DerNode): number | null {
  const content: BufferBytes = node.content;
  const firstByte: number | undefined = content[0];
  const secondByte: number | undefined = content[1];
  if (!content.length || content.length > 4 || firstByte === undefined || (firstByte & 0x80)) return null;
  if (content.length > 1 && firstByte === 0x00 && (secondByte === undefined || !(secondByte & 0x80))) return null;
  let value: number = 0;
  for (const byte of content) value = value * 256 + byte;
  return value <= 65535 ? value : null;
}

// RSASSA-PSS-params（RFC 8017 A.2.3）を厳格に読む:
//   SEQUENCE { [0] hashAlgorithm DEFAULT SHA-1, [1] MGF1 DEFAULT MGF1-SHA-1,
//              [2] saltLength DEFAULT 20, [3] trailerField DEFAULT 1 }
// フィールドは EXPLICIT タグで順序固定。未知・重複・逆順・型不正・未対応 OID は
// 既定値へ推測せず null（呼び出し側で未検証に倒す）。パラメータ自体の欠落は
// 全て既定値として扱う（RFC の DEFAULT の意味どおり）。
function parsePssParams(bytes: BufferBytes, paramsNode: DerNode | null): PssParams | null {
  const parsed: PssParams = { hashName: 'SHA1', mgfHashName: 'SHA1', saltLength: 20 };
  if (!paramsNode) return parsed;
  if (paramsNode.tag !== 0x30) return null;
  const parts: DerNode[] | null = childrenOf(bytes, paramsNode);
  if (!parts) return null;
  let lastField: number = -1;
  for (const part of parts) {
    const field: number = part.tag - 0xa0;
    if (field < 0 || field > 3 || field <= lastField) return null;
    lastField = field;
    const wrapped: DerNode[] | null = childrenOf(bytes, part);
    const inner: DerNode | undefined = wrapped?.[0];
    if (!wrapped || wrapped.length !== 1 || inner === undefined) return null;
    if (field === 0) {
      const hashName: string | null = pssHashAlgorithmName(bytes, inner);
      if (hashName === null) return null;
      parsed.hashName = hashName;
    } else if (field === 1) {
      const mgfParts: DerNode[] | null = inner.tag === 0x30 ? childrenOf(bytes, inner) : null;
      const mgfOidNode: DerNode | undefined = mgfParts?.[0];
      const mgfOid: string | null = mgfOidNode !== undefined && mgfOidNode.tag === 0x06
        ? oidText(mgfOidNode.content)
        : null;
      if (!mgfParts || mgfParts.length !== 2 || mgfOid !== MGF1_OID) return null;
      const mgfHashNode: DerNode | undefined = mgfParts[1];
      const mgfHashName: string | null = pssHashAlgorithmName(bytes, mgfHashNode ?? null);
      if (mgfHashName === null) return null;
      parsed.mgfHashName = mgfHashName;
    } else {
      if (inner.tag !== 0x02) return null;
      const value: number | null = pssIntegerValue(inner);
      if (value === null) return null;
      if (field === 2) parsed.saltLength = value;
      else if (value !== 1) return null; // trailerFieldBC のみ対応
    }
  }
  return parsed;
}

function verifySignatureWith(key: unknown, algorithmNode: AlgorithmRef, tbsBytes: BufferBytes, signatureBytes: BufferBytes): boolean {
  try {
    const parts: DerNode[] | null = childrenOf(algorithmNode.bytes, algorithmNode.node);
    const oidNode: DerNode | undefined = parts?.[0];
    if (!parts || !oidNode || oidNode.tag !== 0x06) return false;
    const oid: string | null = oidText(oidNode.content);
    const paramsNode: DerNode | null = parts[1] ?? null;
    if (oid !== null) {
      const rsaAlgorithm: string | undefined = RSA_PKCS1_HASHES.get(oid);
      if (rsaAlgorithm !== undefined) {
        return cryptoVerify(rsaAlgorithm, tbsBytes,
          { key, padding: constants.RSA_PKCS1_PADDING }, signatureBytes);
      }
      if (oid === '1.2.840.113549.1.1.10') { // secretscan:allow dotted OID constants
        const pss: PssParams | null = parsePssParams(algorithmNode.bytes, paramsNode);
        if (!pss) return false;
        // Node の crypto.verify に効く mgf1Hash オプションは無い（Node 26 で確認:
        // 指定しても無視され、MGF1 は常に対象ハッシュで固定される）。MGF1 ハッシュが
        // PSS ハッシュと異なる署名はこの API では正しく検証できないため、
        // 別ハッシュで検証し直すのではなく未検証側に倒す。
        if (pss.mgfHashName !== pss.hashName) return false;
        // saltLength:'auto' は Node 26 の verify では不正値として例外になる。
        // パースした数値を渡すことで、符号化済みパラメータの [2] を書き換えた
        // ステープル（省略時は自動検出で通ってしまう）も検証失敗にできる。
        return cryptoVerify(pss.hashName, tbsBytes,
          { key, padding: constants.RSA_PKCS1_PSS_PADDING, saltLength: pss.saltLength }, signatureBytes);
      }
      const ecdsaAlgorithm: string | undefined = ECDSA_HASHES.get(oid);
      if (ecdsaAlgorithm !== undefined) {
        return cryptoVerify(ecdsaAlgorithm, tbsBytes, key, signatureBytes);
      }
      if (oid === '1.3.101.112' || oid === '1.3.101.113') { // secretscan:allow dotted OID constants
        return cryptoVerify(null, tbsBytes, key, signatureBytes);
      }
    }
    return false;
  } catch {
    return false;
  }
}

function parseSingleResponse(bytes: BufferBytes, node: DerNode): SingleResponse | null {
  if (node.tag !== 0x30) return null;
  const fields: DerNode[] | null = childrenOf(bytes, node);
  if (!fields || fields.length < 3) return null;
  const certId: DerNode | undefined = fields[0];
  if (certId === undefined) return null;
  const certIdParts: DerNode[] | null = certId.tag === 0x30 ? childrenOf(bytes, certId) : null;
  const hashAlgFirst: DerNode | undefined = certIdParts?.[0];
  const hashAlgOidNode: DerNode | undefined = hashAlgFirst?.tag === 0x30
    ? childrenOf(bytes, hashAlgFirst)?.[0]
    : undefined;
  const certIdPart1: DerNode | undefined = certIdParts?.[1];
  const certIdPart2: DerNode | undefined = certIdParts?.[2];
  const certIdPart3: DerNode | undefined = certIdParts?.[3];
  if (!certIdParts || certIdParts.length !== 4 || certIdPart1 === undefined || certIdPart2 === undefined
      || certIdPart3 === undefined || certIdPart1.tag !== 0x04
      || certIdPart2.tag !== 0x04 || certIdPart3.tag !== 0x02
      || !hashAlgOidNode || hashAlgOidNode.tag !== 0x06) return null;
  const statusNode: DerNode | undefined = fields[1];
  if (statusNode === undefined) return null;
  let status: OcspStatus | null = null;
  let revocationTime: Date | null = null;
  if (statusNode.tag === 0x80) {
    status = statusNode.content.length === 0 ? 'good' : null;
  } else if (statusNode.tag === 0x82 || statusNode.tag === 0xa2) {
    status = 'unknown';
  } else if (statusNode.tag === 0xa1) {
    const revokedFields: DerNode[] | null = childrenOf(bytes, statusNode);
    const revokedFirst: DerNode | undefined = revokedFields?.[0];
    revocationTime = revokedFirst !== undefined ? parseDerTime(revokedFirst) : null;
    status = revocationTime ? 'revoked' : null;
  }
  if (!status) return null;
  const thisUpdateNode: DerNode | undefined = fields[2];
  if (thisUpdateNode === undefined) return null;
  const thisUpdate: Date | null = parseDerTime(thisUpdateNode);
  if (!thisUpdate) return null;
  let nextUpdate: Date | null = null;
  const tail: DerNode | undefined = fields[3];
  if (tail?.tag === 0xa0) {
    const wrapped: DerNode[] | null = childrenOf(bytes, tail);
    const wrappedFirst: DerNode | undefined = wrapped?.[0];
    nextUpdate = wrappedFirst ? parseDerTime(wrappedFirst) : null;
    if (wrappedFirst && !nextUpdate) return null;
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
function parseOcspStaple(staple: BufferBytes): ParsedStaple | null {
  const outer: DerNode | null = readTlv(staple, 0, staple.length);
  if (!outer || outer.tag !== 0x30 || outer.end !== staple.length) return null;
  const outerParts: DerNode[] | null = childrenOf(staple, outer);
  const outerStatusNode: DerNode | undefined = outerParts?.[0];
  const outerWrappedNode: DerNode | undefined = outerParts?.[1];
  if (!outerParts || outerParts.length !== 2 || outerStatusNode === undefined || outerWrappedNode === undefined
      || outerStatusNode.tag !== 0x0a
      || outerStatusNode.content.length !== 1 || outerStatusNode.content.at(0) !== 0
      || outerWrappedNode.tag !== 0xa0) return null;
  const wrapped: DerNode[] | null = childrenOf(staple, outerWrappedNode);
  const responseBytes: DerNode | undefined = wrapped?.[0];
  const bytesParts: DerNode[] | null = responseBytes !== undefined && responseBytes.tag === 0x30
    ? childrenOf(staple, responseBytes)
    : null;
  const bytesOidNode: DerNode | undefined = bytesParts?.[0];
  const bytesOctetNode: DerNode | undefined = bytesParts?.[1];
  if (!bytesParts || bytesParts.length !== 2 || bytesOidNode === undefined || bytesOctetNode === undefined
      || bytesOidNode.tag !== 0x06
      || oidText(bytesOidNode.content) !== BASIC_RESPONSE_OID
      || bytesOctetNode.tag !== 0x04) return null;
  const basic: BufferBytes = bytesOctetNode.content;
  const basicOuter: DerNode | null = readTlv(basic, 0, basic.length);
  if (!basicOuter || basicOuter.tag !== 0x30 || basicOuter.end !== basic.length) return null;
  const basicParts: DerNode[] | null = childrenOf(basic, basicOuter);
  const tbsCandidate: DerNode | undefined = basicParts?.[0];
  const algorithmCandidate: DerNode | undefined = basicParts?.[1];
  const signatureCandidate: DerNode | undefined = basicParts?.[2];
  if (!basicParts || basicParts.length < 3 || tbsCandidate === undefined || algorithmCandidate === undefined
      || signatureCandidate === undefined || tbsCandidate.tag !== 0x30
      || algorithmCandidate.tag !== 0x30 || signatureCandidate.tag !== 0x03
      || signatureCandidate.content.length < 1 || signatureCandidate.content.at(0) !== 0) return null;
  const tbsNode: DerNode = tbsCandidate;
  const tbsFields: DerNode[] | null = childrenOf(basic, tbsNode);
  if (!tbsFields) return null;
  let index: number = tbsFields[0]?.tag === 0xa0 ? 1 : 0;
  const responderNode: DerNode | undefined = tbsFields[index++];
  const producedAtNode: DerNode | undefined = tbsFields[index++];
  const responsesNode: DerNode | undefined = tbsFields[index];
  if (!responderNode || !producedAtNode || !responsesNode || responsesNode.tag !== 0x30) return null;
  let responder: Responder;
  if (responderNode.tag === 0xa1) {
    const names: DerNode[] | null = childrenOf(basic, responderNode);
    const nameNode: DerNode | undefined = names?.[0];
    if (!names || names.length !== 1 || nameNode === undefined || nameNode.tag !== 0x30) return null;
    responder = { kind: 'name', raw: rawOf(basic, nameNode) };
  } else if (responderNode.tag === 0xa2) {
    const wrappedKey: DerNode[] | null = childrenOf(basic, responderNode);
    const firstKey: DerNode | undefined = wrappedKey?.[0];
    responder = {
      kind: 'key',
      hash: firstKey !== undefined && firstKey.tag === 0x04 ? firstKey.content : responderNode.content,
    };
  } else if (responderNode.tag === 0x82) {
    responder = { kind: 'key', hash: responderNode.content };
  } else {
    return null;
  }
  const producedAt: Date | null = parseDerTime(producedAtNode);
  if (!producedAt) return null;
  const responseNodes: DerNode[] | null = childrenOf(basic, responsesNode);
  if (!responseNodes || responseNodes.length === 0) return null;
  const responses: SingleResponse[] = [];
  for (const node of responseNodes) {
    const parsed: SingleResponse | null = parseSingleResponse(basic, node);
    if (parsed) responses.push(parsed);
  }
  if (!responses.length) return null;
  const embeddedCerts: BufferBytes[] = [];
  const certsNode: DerNode | undefined = basicParts[3];
  if (certsNode && (certsNode.tag === 0xa0 || certsNode.tag === 0xa2)) {
    const wrappedCerts: DerNode[] = childrenOf(basic, certsNode) ?? [];
    const candidates: DerNode[] = [];
    for (const node of wrappedCerts) {
      if (node.tag !== 0x30) continue;
      candidates.push(node);
      for (const inner of childrenOf(basic, node) ?? []) {
        if (inner.tag === 0x30) candidates.push(inner);
      }
    }
    for (const node of candidates.slice(0, MAX_EMBEDDED_CERTS)) embeddedCerts.push(rawOf(basic, node));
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

function x509OrNull(der: unknown): X509CertificateLike | null {
  if (typeof der !== 'string' && !ArrayBuffer.isView(der)) return null;
  try {
    return new X509Certificate(der);
  } catch {
    return null;
  }
}

function issuedBy(candidate: X509CertificateLike, issuer: X509CertificateLike): boolean {
  try {
    return candidate.checkIssued(issuer) && candidate.verify(issuer.publicKey);
  } catch {
    return false;
  }
}

function responderMatches(responder: Responder, fields: CertificateFields | null): boolean {
  if (!fields) return false;
  if (responder.kind === 'name') return responder.raw.equals(fields.subjectRaw);
  const keyHash: string | null = hashHex('sha1', fields.publicKeyBytes);
  return keyHash !== null && Buffer.from(keyHash, 'hex').equals(responder.hash);
}

function hasOcspSigningEku(cert: X509CertificateLike): boolean {
  try {
    const usage: unknown = cert.toLegacyObject?.().ext_key_usage;
    const usageList: readonly unknown[] = Array.isArray(usage) ? usage : [];
    return usageList.includes(OCSP_SIGNING_EKU);
  } catch {
    return false;
  }
}

// 受信したステープルを検証し、must-staple の有無と併せて判定サマリを返す。
// staple が無い場合は verification を作らず、表示側が不在として扱う。
export function assessOcspStaple(input: OcspStapleInput = {}, now: Date = new Date()): OcspStapleAssessment {
  const { leaf, issuer, staple } = input;
  const stapleBytes: BufferBytes | null = Buffer.isBuffer(staple) ? staple : null;
  const mustStaple: boolean | null = leafMustStaplePresent(leaf);
  if (stapleBytes === null || stapleBytes.length === 0) {
    return Object.freeze({ stapleReceived: false, mustStaple, parseError: null, verification: null });
  }
  const leafCert: X509CertificateLike | null = x509OrNull(leaf);
  const issuerCert: X509CertificateLike | null = x509OrNull(issuer);
  const issuerFields: CertificateFields | null = certificateFields(issuer);
  if (!leafCert || !issuerCert || !issuerFields) {
    return Object.freeze({
      stapleReceived: true, mustStaple, parseError: 'certificate-unparseable',
      verification: verifyOcspRevocation({ serialNumber: '', issuerName: '' }, null, now),
    });
  }
  const certRef = (hashAlgorithmOid: string | null): CertificateRevocationRef => {
    const algorithm: string | null = hashAlgorithmOid !== null ? CERT_ID_HASHES.get(hashAlgorithmOid) ?? null : null;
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
  const parsed: ParsedStaple | null = parseOcspStaple(stapleBytes);
  if (!parsed) {
    return Object.freeze({
      stapleReceived: true, mustStaple, parseError: 'staple-unparseable',
      verification: verifyOcspRevocation(certRef(null), null, now),
    });
  }
  const leafSerial: string | null = normalizeSerialHex(leafCert.serialNumber);
  const selectedFound: SingleResponse | undefined = parsed.responses.find(
    (entry: SingleResponse): boolean => normalizeSerialHex(entry.serialHex) === leafSerial,
  );
  const selected: SingleResponse | undefined = selectedFound ?? parsed.responses.at(0);
  if (selected === undefined) {
    return Object.freeze({
      stapleReceived: true, mustStaple, parseError: 'staple-unparseable',
      verification: verifyOcspRevocation(certRef(null), null, now),
    });
  }
  const leafBinding: boolean = issuedBy(leafCert, issuerCert);
  const embedded: { cert: X509CertificateLike; fields: CertificateFields }[] = [];
  for (const der of parsed.embeddedCerts) {
    const embeddedCert: X509CertificateLike | null = x509OrNull(der);
    const embeddedFields: CertificateFields | null = certificateFields(der);
    if (embeddedCert && embeddedFields) embedded.push({ cert: embeddedCert, fields: embeddedFields });
  }
  const signatureOk = (cert: X509CertificateLike): boolean => verifySignatureWith(cert.publicKey, parsed.algorithm, parsed.tbsBytes, parsed.signatureBytes);
  const issuerSigned: boolean = signatureOk(issuerCert);
  const embeddedSigned: boolean[] = embedded.map((entry): boolean => signatureOk(entry.cert));
  const signatureVerified: boolean = issuerSigned || embeddedSigned.some(Boolean);
  const delegated: boolean = embedded.some((entry, index: number): boolean => {
    const notBefore: Date | null = entry.fields.notBefore;
    const notAfter: Date | null = entry.fields.notAfter;
    return embeddedSigned[index] === true
      && responderMatches(parsed.responder, entry.fields)
      && issuedBy(entry.cert, issuerCert)
      && hasOcspSigningEku(entry.cert)
      && notBefore !== null && notAfter !== null
      && parsed.producedAt >= notBefore && parsed.producedAt <= notAfter;
  });
  const signerAuthorized: boolean = leafBinding
    && ((issuerSigned && responderMatches(parsed.responder, issuerFields)) || delegated);
  const evidence: OcspEvidenceInput = {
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
  const verification: OcspRevocationResult = verifyOcspRevocation(certRef(selected.hashAlgorithmOid), evidence, now);
  return Object.freeze({ stapleReceived: true, mustStaple, parseError: null, verification });
}
