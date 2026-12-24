// e2e-boundary.test.mts — T-034: 安全境界を通す E2E (loopback のみ、外部接続なし)。
//
// 背景 (security-critical-review G節 / T-034): 唯一の E2E (e2e-flow) の注入
// httpsRequest は固定 IP / 443 を無視して loopback へ素の HTTP GET し、resolver は
// 合成アドレスを返すだけで、DNS→全件非公開検査→固定 IP→TLS/リダイレクト不追従の
// 中核境界が実経路で一度も通らない。本ファイルは bench serve (tools/bench-synth/
// serve.mjs) を 127.0.0.1 で起動し、本番 pipeline (runPassiveAudit) の注入シーム
// (makeResolver / httpsRequest / httpRequest) 経由で境界の各段を検証する:
//   1. 非公開 IP (loopback / RFC1918 / link-local / 0.0.0.0 / 混在 / 非 IP) は
//      address-not-allowed で拒否され、transport は一度も呼ばれない (全件検査)。
//   2. 公開 IP のとき、接続オプションが固定 IP + servername=ホスト + 443/80 +
//      rejectUnauthorized で組み立てられることを観測する (固定の実証)。
//   3. 301 応答 (同一ホスト/別ホスト) は追従されず1回だけ観測され、転送先には
//      接続しないことが evidence に残る (リダイレクト不追従相当)。
//   4. bench の healthy フィクスチャを loopback 実 HTTP で通し、本番の captureHtml
//      が実バイト列を拾うことを fidelity probe で固定する。
//   外部ネットワーク接続は一切しない: 実ソケットは 127.0.0.1 の bench のみ。
//   論理ターゲットは https://bench.example/ (本番 validator は loopback/IP/http を
//   拒否するため。T-034 の注入最小化の範囲で、シーム越しに境界判定そのものは本番コードが実施する)。
import assert from 'node:assert/strict';
import { EventEmitter } from 'node:events';
import { readFile } from 'node:fs/promises';
import { get as httpGet } from 'node:http';
import { after, before, test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { PassiveAuditError, runPassiveAudit, } from '../src/web-passive.mjs';
import { startBenchServer } from '../tools/bench-synth/serve.mjs';
const LOGICAL_HOST = 'bench.example';
const LOGICAL_TARGET = `https://${LOGICAL_HOST}/`;
const PINNED_ADDRESS = '93.184.216.34';
const BENCH_DIR = fileURLToPath(new URL('../tools/bench-synth/', import.meta.url));
const FIXTURE_SITE_PATH = '/healthy/index.html';
let bench;
function currentBench() {
    if (bench === undefined)
        throw new Error('bench server is not started');
    return bench;
}
before(async () => {
    bench = await startBenchServer();
});
after(async () => {
    await currentBench().close();
});
/** bench serve への実 loopback GET (127.0.0.1 のみ)。 */
function loopbackGet(url) {
    return new Promise((resolvePromise, rejectPromise) => {
        const req = httpGet(url, { agent: false }, (res) => {
            const chunks = [];
            res.on('data', (chunk) => { chunks.push(chunk); });
            res.on('end', () => {
                resolvePromise({
                    status: res.statusCode,
                    headers: res.headers,
                    bodyText: Buffer.concat(chunks).toString('utf8'),
                });
            });
            res.on('error', rejectPromise);
        });
        req.on('error', rejectPromise);
    });
}
function fakeResponse(status, headers, bodyText) {
    const body = Buffer.from(bodyText, 'utf8');
    return {
        statusCode: status,
        headers,
        complete: true,
        socket: {
            authorized: false,
            getProtocol: () => undefined,
            getCipher: () => undefined,
            getPeerCertificate: () => undefined,
            getPeerX509Certificate: () => undefined,
        },
        destroy: () => { },
        async *[Symbol.asyncIterator]() {
            await Promise.resolve();
            yield body;
        },
    };
}
/** 接続オプションを記録し、固定応答を返す注入 transport (実ソケットを開かない)。 */
function recordingTransport(respond) {
    const calls = [];
    const fn = (options, callback) => {
        calls.push({ ...options });
        const emitter = new EventEmitter();
        const req = Object.assign(emitter, {
            end: () => { callback(respond(options)); },
            destroy: () => emitter,
        });
        return req;
    };
    return { fn, calls };
}
/**
 * 固定 IP/443 を受けた後に bench serve へ実 loopback GET する translator。
 * e2e-flow / run-loopback と同じ既知の偏差だが、ここでは無視されるはずの
 * pinned options を記録して固定を検証する点が T-034 の追加主張である。
 */
function benchTranslator(mappedPath, calls) {
    return (options, callback) => {
        calls.push({ ...options });
        const emitter = new EventEmitter();
        const req = Object.assign(emitter, {
            end: () => {
                loopbackGet(currentBench().origin + mappedPath).then(({ status, headers, bodyText }) => {
                    callback(fakeResponse(status ?? 0, { ...headers }, bodyText));
                }).catch((err) => { emitter.emit('error', err); });
            },
            destroy: () => emitter,
        });
        return req;
    };
}
function resolverReturning(addresses) {
    return () => ({
        cancel: () => { },
        resolve4: () => Promise.resolve([...addresses]),
    });
}
function isPassiveErrorWithCode(code) {
    return (err) => err instanceof PassiveAuditError && err.code === code;
}
test('e2e-boundary: 非公開 IP / 混在 / 非 IP は transport 前に address-not-allowed で拒否される', async () => {
    const cases = [
        ['127.0.0.1'],
        ['10.0.0.1'],
        ['172.16.0.1'],
        ['192.168.1.1'],
        ['169.254.169.254'],
        ['0.0.0.0'],
        [PINNED_ADDRESS, '192.168.1.1'],
        ['not-an-ip'],
    ];
    for (const addresses of cases) {
        const https = recordingTransport(() => fakeResponse(200, {}, '<html></html>'));
        const http = recordingTransport(() => fakeResponse(200, {}, ''));
        await assert.rejects(runPassiveAudit(LOGICAL_TARGET, {
            allowedHosts: [LOGICAL_HOST],
            makeResolver: resolverReturning(addresses),
            httpsRequest: https.fn,
            httpRequest: http.fn,
            observeHttpRedirect: true,
        }), isPassiveErrorWithCode('address-not-allowed'), `addresses=${JSON.stringify(addresses)}`);
        assert.equal(https.calls.length, 0, `https transport が呼ばれました: ${JSON.stringify(addresses)}`);
        assert.equal(http.calls.length, 0, `http transport が呼ばれました: ${JSON.stringify(addresses)}`);
    }
});
test('e2e-boundary: loopback/IP リテラル target と未許可ホストは transport 前に拒否される', async () => {
    const https = recordingTransport(() => fakeResponse(200, {}, '<html></html>'));
    await assert.rejects(runPassiveAudit(`http://127.0.0.1:${String(currentBench().port)}/`, {
        allowedHosts: [LOGICAL_HOST],
        makeResolver: resolverReturning([PINNED_ADDRESS]),
        httpsRequest: https.fn,
    }), isPassiveErrorWithCode('invalid-target'));
    await assert.rejects(runPassiveAudit('https://other.example/', {
        allowedHosts: [LOGICAL_HOST],
        makeResolver: resolverReturning([PINNED_ADDRESS]),
        httpsRequest: https.fn,
    }), isPassiveErrorWithCode('host-not-allowed'));
    assert.equal(https.calls.length, 0);
});
test('e2e-boundary: 公開 IP では固定 IP + servername + 443/80 + TLS検証 で接続が組み立てられる', async () => {
    const httpsCalls = [];
    const http = recordingTransport(() => fakeResponse(301, { location: `https://${LOGICAL_HOST}/` }, ''));
    let observedAddress;
    const result = await runPassiveAudit(LOGICAL_TARGET, {
        allowedHosts: [LOGICAL_HOST],
        includeHtml: true,
        observeHttpRedirect: true,
        makeResolver: resolverReturning([PINNED_ADDRESS]),
        httpsRequest: benchTranslator(FIXTURE_SITE_PATH, httpsCalls),
        httpRequest: http.fn,
        onAddress: (address) => { observedAddress = address; },
        onProgress: () => { },
    });
    assert.equal(result.httpStatus, 200);
    assert.equal(observedAddress, PINNED_ADDRESS);
    assert.equal(httpsCalls.length, 1);
    const httpsOptions = httpsCalls[0];
    assert.ok(httpsOptions !== undefined);
    assert.equal(httpsOptions.hostname, PINNED_ADDRESS);
    assert.equal(httpsOptions.port, 443);
    assert.equal(httpsOptions.family, 4);
    assert.equal(httpsOptions.servername, LOGICAL_HOST);
    assert.equal(httpsOptions.rejectUnauthorized, true);
    assert.equal(httpsOptions.headers?.['host'], LOGICAL_HOST);
    assert.equal(http.calls.length, 1);
    const httpOptions = http.calls[0];
    assert.ok(httpOptions !== undefined);
    assert.equal(httpOptions.hostname, PINNED_ADDRESS);
    assert.equal(httpOptions.port, 80);
    assert.equal(httpOptions.headers?.['host'], LOGICAL_HOST);
});
test('e2e-boundary: 別ホストへの 301 は追従されず1回だけ観測され「接続していません」と残る', async () => {
    const https = recordingTransport(() => fakeResponse(301, { location: 'https://attacker.example/evil' }, ''));
    const http = recordingTransport(() => fakeResponse(301, { location: 'https://attacker.example/evil' }, ''));
    const result = await runPassiveAudit(LOGICAL_TARGET, {
        allowedHosts: [LOGICAL_HOST],
        observeHttpRedirect: true,
        makeResolver: resolverReturning([PINNED_ADDRESS]),
        httpsRequest: https.fn,
        httpRequest: http.fn,
        onProgress: () => { },
    });
    assert.equal(https.calls.length, 1, 'HTTPS 応答の Location へ再接続してはいけない');
    assert.equal(http.calls.length, 1, 'HTTP 応答の Location へ再接続してはいけない');
    assert.equal(https.calls[0]?.path, '/');
    assert.equal(http.calls[0]?.path, '/');
    const redirectCheck = result.checks.find((check) => check.id === 'https-redirect');
    assert.ok(redirectCheck !== undefined, 'https-redirect 項目が存在しません');
    assert.equal(redirectCheck.status, 'review');
    const evidence = redirectCheck['evidence'];
    assert.ok(typeof evidence === 'string', `evidence が文字列でありません: ${String(evidence)}`);
    assert.match(evidence, /転送先には接続していません/);
});
test('e2e-boundary: bench healthy フィクスチャが loopback 実 HTTP 経由で本番 pipeline を通る', async () => {
    const fixtureText = await readFile(`${BENCH_DIR}healthy/index.html`, 'utf8');
    const probe = await loopbackGet(currentBench().origin + FIXTURE_SITE_PATH);
    assert.equal(probe.status, 200);
    assert.equal(probe.bodyText, fixtureText);
    let capturedHtml = null;
    let signalHeaders;
    const httpsCalls = [];
    const result = await runPassiveAudit(LOGICAL_TARGET, {
        allowedHosts: [LOGICAL_HOST],
        includeHtml: true,
        detailedHeaders: true,
        observeHttpRedirect: false,
        makeResolver: resolverReturning([PINNED_ADDRESS]),
        httpsRequest: benchTranslator(FIXTURE_SITE_PATH, httpsCalls),
        onHtml: (value) => { capturedHtml = value; },
        onSignalHeaders: (value) => { signalHeaders = value; },
        onProgress: () => { },
        onAddress: () => { },
        onTls: () => { },
    });
    assert.equal(result.httpStatus, 200);
    assert.equal(capturedHtml, fixtureText);
    assert.ok(signalHeaders !== undefined && 'content-security-policy' in signalHeaders);
    assert.equal(httpsCalls.length, 1);
    const benchOptions = httpsCalls[0];
    assert.ok(benchOptions !== undefined);
    assert.equal(benchOptions.hostname, PINNED_ADDRESS);
    assert.equal(benchOptions.port, 443);
});
