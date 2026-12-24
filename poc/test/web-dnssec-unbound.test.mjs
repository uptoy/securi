// web-dnssec-unbound.test.mts — T-035: validateUnboundDnssec の直接分類テスト。
//
// 背景 (security-critical-review G節 / T-035): poc/src/web-dnssec-unbound.mts への
// テスト参照は従来 0 件で、呼出は portfolio の動的 import のみだった。本ファイルが
// その直接テストになる。
//
// 分類名の対応 (指示の secure/bogus/unknown/timeout に対する実型):
//   実型 DnssecClassification = 'secure' | 'unsigned' | 'secure-denial' |
//     'unsigned-denial' | 'bogus' | 'error' であり、'unknown' / 'timeout' という
//     値は存在しない。timeout (2500ms 無応答)・不正名・abort・不正応答はすべて
//     'error' に潰れる。本ファイルはその実型で検証し、timeout ケースは名前に明記する。
//
// フェイクの置き方: validateUnboundDnssec には注入シームが無く HOST/PORT が
// 127.0.0.1:15353 に固定されているため、検証器の代わりに同 endpoint に UDP
// フェイク (fake Unbound) を立て、実プロトコルで分類させる。既存ファイルは変更しない。
// 外部ネットワークには接続しない (loopback UDP のみ)。15353 が占有されている環境では
// 理由付き skip とする (無根拠 skip 禁止のため理由を明記する)。
import assert from 'node:assert/strict';
import { createSocket } from 'node:dgram';
import { test } from 'node:test';
import { validateUnboundDnssec } from '../src/web-dnssec-unbound.mjs';
const FAKE_HOST = '127.0.0.1';
const FAKE_PORT = 15353;
const NAME = 'example.com.';
function u16(value) {
    const buf = Buffer.alloc(2);
    buf.writeUInt16BE(value, 0);
    return buf;
}
function u32(value) {
    const buf = Buffer.alloc(4);
    buf.writeUInt32BE(value, 0);
    return buf;
}
/** query の question 節 (header 直後、OPT の前) を取り出す。 */
function questionOf(query) {
    // query = header(12) + question + OPT(11)。末尾から OPT を除く。
    return query.subarray(12, query.length - 11);
}
function headerOf(query, flags, an, ns, ar, idDelta = 0) {
    const header = Buffer.alloc(12);
    header.writeUInt16BE((query.readUInt16BE(0) + idDelta) & 0xffff, 0);
    header.writeUInt16BE(flags, 2);
    header.writeUInt16BE(1, 4);
    header.writeUInt16BE(an, 6);
    header.writeUInt16BE(ns, 8);
    header.writeUInt16BE(ar, 10);
    return header;
}
function aRecord() {
    return Buffer.concat([
        Buffer.from([0xc0, 0x0c]), u16(1), u16(1), u32(0), u16(4), Buffer.from([93, 184, 216, 34]),
    ]);
}
function soaRecord() {
    const rdata = Buffer.concat([Buffer.from([0, 0]), Buffer.alloc(20)]);
    return Buffer.concat([
        Buffer.from([0xc0, 0x0c]), u16(6), u16(1), u32(0), u16(rdata.length), rdata,
    ]);
}
function optRecord(edeCode) {
    const rdata = edeCode === undefined
        ? Buffer.alloc(0)
        : Buffer.concat([u16(15), u16(2), u16(edeCode)]);
    return Buffer.concat([
        Buffer.from([0]), u16(41), u16(1232), u32(0), u16(rdata.length), rdata,
    ]);
}
function respondSecure(query) {
    return Buffer.concat([headerOf(query, 0x8180 | 0x20, 1, 0, 1), questionOf(query), aRecord(), optRecord(undefined)]);
}
function respondUnsigned(query) {
    return Buffer.concat([headerOf(query, 0x8180, 1, 0, 1), questionOf(query), aRecord(), optRecord(undefined)]);
}
function respondBogus(query) {
    // SERVFAIL + EDE 6 (Invalid Domain) + AD なし = bogus。
    return Buffer.concat([headerOf(query, 0x8180 | 2, 0, 0, 1), questionOf(query), optRecord(6)]);
}
function respondSecureDenial(query) {
    return Buffer.concat([headerOf(query, 0x8180 | 0x20 | 3, 0, 1, 1), questionOf(query), soaRecord(), optRecord(undefined)]);
}
function respondUnsignedDenial(query) {
    return Buffer.concat([headerOf(query, 0x8180 | 3, 0, 1, 1), questionOf(query), soaRecord(), optRecord(undefined)]);
}
function respondServfailWithoutEde(query) {
    return Buffer.concat([headerOf(query, 0x8180 | 2, 0, 0, 0), questionOf(query)]);
}
function respondWrongId(query) {
    return Buffer.concat([headerOf(query, 0x8180 | 0x20, 1, 0, 0, 1), questionOf(query), aRecord()]);
}
function errorCodeOf(err) {
    if (typeof err !== 'object' || err === null || !('code' in err))
        return undefined;
    const code = err.code;
    return code;
}
async function startFakeUnbound(respond) {
    const socket = createSocket('udp4');
    socket.on('message', (packet, rinfo) => {
        let reply;
        try {
            reply = respond(packet);
        }
        catch {
            return;
        }
        socket.send(reply, rinfo.port, rinfo.address);
    });
    await new Promise((resolveBind, rejectBind) => {
        socket.once('error', rejectBind);
        socket.bind(FAKE_PORT, FAKE_HOST, () => { resolveBind(); });
    });
    return {
        socket,
        close: () => new Promise((resolveClose) => {
            socket.close(() => { resolveClose(); });
        }),
    };
}
/** fake を立てられない場合 (15353 占有等) は理由付き skip して null を返す。 */
async function startOrSkip(t, respond) {
    try {
        return await startFakeUnbound(respond);
    }
    catch (err) {
        const code = errorCodeOf(err);
        t.skip(`fake Unbound を ${FAKE_HOST}:${String(FAKE_PORT)} に立てられません (code=${String(code)}); `
            + 'loopback 15353 が占有されている環境のため理由付き skip します (T-035)');
        return null;
    }
}
async function classifyWith(t, respond) {
    const fake = await startOrSkip(t, respond);
    if (fake === null)
        return null;
    try {
        return await validateUnboundDnssec(NAME);
    }
    finally {
        await fake.close();
    }
}
test('web-dnssec-unbound: AD+A応答は secure に分類される', async (t) => {
    assert.equal(await classifyWith(t, respondSecure), 'secure');
});
test('web-dnssec-unbound: ADなし+A応答は unsigned に分類される', async (t) => {
    assert.equal(await classifyWith(t, respondUnsigned), 'unsigned');
});
test('web-dnssec-unbound: SERVFAIL+EDE6+ADなしは bogus に分類される', async (t) => {
    assert.equal(await classifyWith(t, respondBogus), 'bogus');
});
test('web-dnssec-unbound: NXDOMAIN+SOA+ADは secure-denial に分類される', async (t) => {
    assert.equal(await classifyWith(t, respondSecureDenial), 'secure-denial');
});
test('web-dnssec-unbound: NXDOMAIN+SOA+ADなしは unsigned-denial に分類される', async (t) => {
    assert.equal(await classifyWith(t, respondUnsignedDenial), 'unsigned-denial');
});
test('web-dnssec-unbound: EDE の無い SERVFAIL は bogus でなく error (unknown相当) に分類される', async (t) => {
    assert.equal(await classifyWith(t, respondServfailWithoutEde), 'error');
});
test('web-dnssec-unbound: ID の一致しない応答は error に分類される', async (t) => {
    assert.equal(await classifyWith(t, respondWrongId), 'error');
});
test('web-dnssec-unbound: 応答なし (timeout) は error に分類される', async () => {
    const startedAt = Date.now();
    const result = await validateUnboundDnssec(NAME);
    assert.equal(result, 'error');
    assert.ok(Date.now() - startedAt >= 2000, '内部タイムアウト (2500ms) の前に分類してはいけない');
});
test('web-dnssec-unbound: 不正な名前と既に abort された signal は error に分類される', async () => {
    const invalidNames = [
        'example.com',
        'localhost.',
        '-bad.example.com.',
        'bad..example.com.',
        'EXAMPLE.COM.',
        '',
    ];
    for (const name of invalidNames) {
        assert.equal(await validateUnboundDnssec(name), 'error', `name=${JSON.stringify(name)}`);
    }
    const controller = new AbortController();
    controller.abort();
    assert.equal(await validateUnboundDnssec(NAME, { signal: controller.signal }), 'error');
});
test('web-dnssec-unbound: 別ポートからの応答は無視され、正ポートの secure 応答で分類される', async (t) => {
    // fake (15353) が query を受けるたび client の送信元を控え、ephemeral port の
    // rogue へ中継する。rogue は先に bogus 形応答を client へ直接返す (送信元は
    // ephemeral port)。その後 fake が正ポート 15353 から secure 応答を返す。
    // 実装は sender.port === 15353 の応答だけを採用するため最終分類は secure になる。
    let clientPort;
    const rogue = createSocket('udp4');
    rogue.on('message', (packet) => {
        if (clientPort !== undefined) {
            rogue.send(respondBogus(packet), clientPort, FAKE_HOST);
        }
    });
    try {
        await new Promise((resolveBind, rejectBind) => {
            rogue.once('error', rejectBind);
            rogue.bind(0, FAKE_HOST, () => { resolveBind(); });
        });
    }
    catch (err) {
        rogue.close();
        t.skip(`rogue socket を立てられません (code=${String(errorCodeOf(err))}); 理由付き skip します (T-035)`);
        return;
    }
    const rogueAddress = rogue.address();
    if (typeof rogueAddress === 'string')
        throw new Error('rogue socket に AddressInfo がありません');
    const roguePort = rogueAddress.port;
    const fake = createSocket('udp4');
    fake.on('message', (packet, rinfo) => {
        // rogue からの bogus 中継応答自身 (送信元 ephemeral だが宛先は fake) を
        // query と誤認しないよう、client からの query (question 節あり) だけを扱う。
        // ここでは単純に、最初に届いた packet の送信元を client とみなす。
        if (clientPort === undefined)
            clientPort = rinfo.port;
        if (rinfo.port !== roguePort) {
            rogue.send(packet, roguePort, FAKE_HOST);
            setTimeout(() => {
                fake.send(respondSecure(packet), rinfo.port, rinfo.address);
            }, 100);
        }
    });
    try {
        await new Promise((resolveBind, rejectBind) => {
            fake.once('error', rejectBind);
            fake.bind(FAKE_PORT, FAKE_HOST, () => { resolveBind(); });
        });
    }
    catch (err) {
        fake.close();
        rogue.close();
        t.skip(`fake Unbound を ${FAKE_HOST}:${String(FAKE_PORT)} に立てられません (code=${String(errorCodeOf(err))}); `
            + 'loopback 15353 が占有されている環境のため理由付き skip します (T-035)');
        return;
    }
    try {
        assert.equal(await validateUnboundDnssec(NAME), 'secure');
    }
    finally {
        fake.close();
        rogue.close();
    }
});
