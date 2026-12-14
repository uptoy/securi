// ローカル Unbound（127.0.0.1:15353）の検証応答を UDP で照合し、DNSSEC の状態を分類する。実行時動作は従来の web-dnssec-unbound.mjs と同一に保つ。
// @types/node が無いため、node:crypto / node:dgram / node:buffer は
// 文字列指定子の動的読込で最小型に絞る。createQuery は同期処理のため
// 読込はモジュール初期化時に top-level await で行う（carpathian-projection.mts と同じ作法）。
import { isRecord } from './web-types.mjs';
/** node:crypto の randomInt（関数であるもの）を判定する型述語。 */
function isRandomIntFn(value) {
    return typeof value === 'function';
}
const cryptoSpecifier = 'node:crypto';
const cryptoModule = await import(cryptoSpecifier);
const randomIntValue = isRecord(cryptoModule) ? cryptoModule['randomInt'] : undefined;
if (!isRandomIntFn(randomIntValue)) {
    throw new TypeError('node:crypto の randomInt を取得できませんでした');
}
const randomInt = randomIntValue;
/** node:dgram の createSocket（関数であるもの）を判定する型述語。 */
function isCreateSocketFn(value) {
    return typeof value === 'function';
}
const dgramSpecifier = 'node:dgram';
const dgramModule = await import(dgramSpecifier);
const createSocketValue = isRecord(dgramModule) ? dgramModule['createSocket'] : undefined;
if (!isCreateSocketFn(createSocketValue)) {
    throw new TypeError('node:dgram の createSocket を取得できませんでした');
}
const createSocket = createSocketValue;
/** Buffer コンストラクタ（alloc / concat / from を関数として持つもの）を判定する型述語。 */
function isBufferConstructorLike(value) {
    return typeof value === 'function'
        && typeof Reflect.get(value, 'alloc') === 'function'
        && typeof Reflect.get(value, 'concat') === 'function'
        && typeof Reflect.get(value, 'from') === 'function';
}
const bufferSpecifier = 'node:buffer';
const bufferModule = await import(bufferSpecifier);
const bufferValue = isRecord(bufferModule) ? bufferModule['Buffer'] : undefined;
if (typeof bufferValue !== 'function') {
    throw new TypeError('node:buffer の Buffer を取得できませんでした');
}
if (!isBufferConstructorLike(bufferValue)) {
    throw new TypeError('node:buffer の Buffer.alloc / Buffer.concat / Buffer.from を取得できませんでした');
}
const bufferCtor = bufferValue;
const HOST = '127.0.0.1';
const PORT = 15353;
const TIMEOUT_MS = 2500;
const UDP_SIZE = 1232;
const HEADER_SIZE = 12;
const DNS_LABEL = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const AUTHENTICATED_DATA = 0x20;
const REQUIRED_FLAGS = 0x8180; // QR, RD, RA
const FORBIDDEN_FLAGS = 0x7e50; // opcode, AA, TC, reserved bit, CD
function createQuery(name) {
    if (typeof name !== 'string' || name.length > 254 || !name.endsWith('.'))
        return null;
    const labels = name.slice(0, -1).split('.');
    if (labels.length < 2 || !labels.every((label) => DNS_LABEL.test(label)))
        return null;
    const header = bufferCtor.alloc(HEADER_SIZE);
    header.writeUInt16BE(randomInt(65536), 0);
    header.writeUInt16BE(0x0100 | AUTHENTICATED_DATA, 2);
    header.writeUInt16BE(1, 4);
    header.writeUInt16BE(1, 10);
    const question = bufferCtor.concat([
        ...labels.map((label) => bufferCtor.from(String.fromCharCode(label.length) + label, 'ascii')),
        bufferCtor.from([0, 0, 1, 0, 1]), // root label, A, IN
    ]);
    const opt = bufferCtor.alloc(11);
    opt.writeUInt16BE(41, 1);
    opt.writeUInt16BE(UDP_SIZE, 3);
    opt.writeUInt16BE(0x8000, 7); // DO
    return { header, question, request: bufferCtor.concat([header, question, opt]) };
}
function skipName(packet, offset) {
    const start = offset;
    while (offset < packet.length && offset - start < 255) {
        const length = packet[offset++];
        if (length === undefined)
            return -1;
        if (length === 0)
            return offset;
        if (length <= 63) {
            offset += length;
            continue;
        }
        if ((length & 0xc0) !== 0xc0 || offset >= packet.length)
            return -1;
        const pointerByte = packet[offset];
        if (pointerByte === undefined)
            return -1;
        const pointer = ((length & 0x3f) << 8) | pointerByte;
        return pointer >= HEADER_SIZE && pointer < offset - 1 ? offset + 1 : -1;
    }
    return -1;
}
function readExtendedError(packet, start, end) {
    let code = null;
    while (start < end) {
        if (start + 4 > end)
            return undefined;
        const kind = packet.readUInt16BE(start);
        const length = packet.readUInt16BE(start + 2);
        start += 4;
        if (start + length > end)
            return undefined;
        if (kind === 15) {
            if (length < 2 || code !== null)
                return undefined;
            code = packet.readUInt16BE(start);
        }
        start += length;
    }
    return code;
}
function classifyResponse(packet, { header, question }) {
    let offset = HEADER_SIZE + question.length;
    if (packet.length < offset || packet.length > UDP_SIZE || packet.readUInt16BE(0) !== header.readUInt16BE(0)
        || packet.readUInt16BE(4) !== 1 || !packet.subarray(HEADER_SIZE, offset).equals(question))
        return 'error';
    const flags = packet.readUInt16BE(2);
    if ((flags & REQUIRED_FLAGS) !== REQUIRED_FLAGS || (flags & FORBIDDEN_FLAGS) !== 0)
        return 'error';
    const rcode = flags & 15;
    if (rcode !== 0 && rcode !== 2 && rcode !== 3)
        return 'error';
    const answers = packet.readUInt16BE(6);
    const authority = packet.readUInt16BE(8);
    const count = answers + authority + packet.readUInt16BE(10);
    let hasAddress = false;
    let hasSoa = false;
    let extendedError;
    for (let i = 0; i < count; i++) {
        const nameOffset = offset;
        offset = skipName(packet, offset);
        if (offset < 0 || offset + 10 > packet.length)
            return 'error';
        const type = packet.readUInt16BE(offset);
        const rrClass = packet.readUInt16BE(offset + 2);
        const dataStart = offset + 10;
        const end = dataStart + packet.readUInt16BE(offset + 8);
        if (end > packet.length)
            return 'error';
        if (type === 41) {
            if (i < answers + authority || offset !== nameOffset + 1 || packet[nameOffset] !== 0
                || packet.readUInt16BE(offset + 4) !== 0 || extendedError !== undefined)
                return 'error';
            extendedError = readExtendedError(packet, dataStart, end);
            if (extendedError === undefined)
                return 'error';
        }
        if (type === 1 && rrClass === 1 && i < answers && end - dataStart === 4)
            hasAddress = true;
        if (type === 6 && rrClass === 1 && i >= answers && i < answers + authority && end - dataStart >= 22)
            hasSoa = true;
        offset = end;
    }
    if (offset !== packet.length)
        return 'error';
    if (rcode === 2) {
        return answers === 0 && authority === 0 && extendedError === 6 && (flags & AUTHENTICATED_DATA) === 0 ? 'bogus' : 'error';
    }
    if ((extendedError !== undefined && extendedError !== null)
        || (rcode === 3 ? hasAddress || !hasSoa : !hasAddress && !hasSoa))
        return 'error';
    const authenticated = (flags & AUTHENTICATED_DATA) !== 0;
    if (!hasAddress)
        return authenticated ? 'secure-denial' : 'unsigned-denial';
    return authenticated ? 'secure' : 'unsigned';
}
// The operator must reserve this loopback endpoint for a non-permissive validating
// Unbound instance. AD and EDE are statements from that trusted local process.
export async function validateUnboundDnssec(name, { signal } = {}) {
    const query = createQuery(name);
    if (!query || signal?.aborted === true)
        return 'error';
    return new Promise((resolve) => {
        const socket = createSocket('udp4');
        let settled = false;
        const finish = (result) => {
            if (settled)
                return;
            settled = true;
            clearTimeout(timer);
            signal?.removeEventListener('abort', cancel);
            socket.close();
            resolve(result);
        };
        const cancel = () => {
            finish('error');
        };
        const timer = setTimeout(cancel, TIMEOUT_MS);
        signal?.addEventListener('abort', cancel, { once: true });
        socket.on('error', cancel);
        socket.on('message', (packet, sender) => {
            if (sender.address === HOST && sender.port === PORT)
                finish(classifyResponse(packet, query));
        });
        socket.send(query.request, PORT, HOST, (error) => {
            if (error)
                cancel();
        });
    });
}
