// AL10: TypeScript migration equivalence harness (independent verification).
//
// For each skiplist module (AL01 probe, AL02 evaluate, AL03 modes, AL04
// target-lock) this suite imports BOTH the built sibling (.mjs) and the
// TypeScript source (.mts, via Node type stripping) and asserts that
// representative inputs produce identical outputs -- including thrown
// errors (name/message/code) and, for probe, the captured transport calls
// and communication logs (with wall-clock fields stripped).
//
// Migration is detected at runtime, never assumed:
// - probe / evaluate / modes / target-lock: .mts present -> pair
//   equivalence below. target-lock landed as a types-only port: tsc
//   emit is not byte-identical to the former hand-written .mjs
//   (formatting normalized by tsc; two runtime-inert deltas), so its
//   equivalence evidence is this harness's filesystem scenarios plus
//   the target-lock suites and the 200-iteration concurrency probe
//   run at landing time.
//
// Hermetic by construction: no external network (injected fake
// resolvers/transports/TLS sockets, plus 127.0.0.1 port-0 servers only),
// no tool execution (modes runners are exercised on denial paths that
// reject before spawn/egress). Run:
//   SECURI_OWN_HOST=example.test node --test test/ts-skiplist-equivalence.test.mjs
// Byte-level drift (.mjs == fresh tsc build of .mts) is the separate
// gate bin/check-ts-drift.mjs; this file proves runtime equivalence.
process.env['SECURI_OWN_HOST'] ??= 'example.test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { EventEmitter } from 'node:events';
import { existsSync } from 'node:fs';
import { mkdir, mkdtemp, readFile, readdir, rm, writeFile } from 'node:fs/promises';
import http from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { Readable } from 'node:stream';
import { after, test } from 'node:test';
import { fileURLToPath } from 'node:url';
// parseCsp は tableEquivalence の文字列ディスパッチ（後段）でも呼ばれるが、
// 名前付き import で直接参照し、存在をここで検証する（静的解析で使用として数えるため）。
import { parseCsp } from '../src/evaluate.mjs';
const SRC_URL = new URL('../src/', import.meta.url);
const OWN_HOST = 'example.test';
const OWN_TARGET = `https://${OWN_HOST}/`;
const LAB = ['lab'];
const PUBLIC_IP = '93.184.216.34';
const NOW_ISO = '2026-12-12T00:00:00Z';
const fixedNow = () => new Date(NOW_ISO);
function isObjectLike(value) {
    return (typeof value === 'object' && value !== null) || typeof value === 'function';
}
function unknownProp(value, key) {
    if (!isObjectLike(value))
        return undefined;
    return Reflect.get(value, key);
}
function toRecord(value) {
    if (!isObjectLike(value))
        throw new TypeError('expected an object value');
    const out = {};
    for (const [key, entry] of Object.entries(value)) {
        out[key] = entry;
    }
    return out;
}
function requireObject(value) {
    if (!isObjectLike(value))
        throw new TypeError('expected an object value');
    return value;
}
function requireArray(value) {
    if (!Array.isArray(value))
        throw new TypeError('expected an array value');
    return value;
}
function modGet(mod, key) {
    return mod[key];
}
function modCall(mod, key, ...args) {
    const fn = mod[key];
    if (typeof fn !== 'function')
        throw new TypeError(`${key} is not a function`);
    return Reflect.apply(fn, undefined, args);
}
function callMethod(target, key, ...args) {
    const fn = unknownProp(target, key);
    if (typeof fn !== 'function')
        throw new TypeError(`${key} is not a function`);
    return Reflect.apply(fn, target, args);
}
function requireFunction(value, label) {
    if (typeof value !== 'function')
        throw new TypeError(`${label} must be a function`);
    return (...args) => {
        const result = Reflect.apply(value, undefined, args);
        return result;
    };
}
function makeClaim(mod) {
    return async (...args) => {
        const release = await modCall(mod, 'claimTargetLock', ...args);
        if (typeof release !== 'function')
            throw new TypeError('claimTargetLock must return a release function');
        return () => { Reflect.apply(release, undefined, []); };
    };
}
let comparisons = 0;
after(() => {
    console.log(`# AL10 equivalence comparisons executed: ${String(comparisons)}`);
});
// ---- pair loading -------------------------------------------------------
const pairCache = new Map();
async function loadPair(name) {
    const cached = pairCache.get(name);
    if (cached !== undefined)
        return cached;
    const mtsUrl = new URL(`${name}.mts`, SRC_URL);
    const mjsUrl = new URL(`${name}.mjs`, SRC_URL);
    const imported = await Promise.all([import(mtsUrl.href), import(mjsUrl.href)]);
    const importedList = requireArray(imported);
    const pair = { mts: toRecord(importedList[0]), mjs: toRecord(importedList[1]) };
    pairCache.set(name, pair);
    return pair;
}
// ---- normalization + equivalence assertion -------------------------------
// Volatile wall-clock fields (log timestamps, durations, verifier
// verifiedAt) are stripped; everything else must match exactly,
// including error name/message/code and object key sets.
const VOLATILE_KEYS = new Set(['at', 'durationMs', 'verifiedAt', 'elapsedMs']);
function normError(error) {
    return { name: unknownProp(error, 'name'), message: unknownProp(error, 'message'), code: unknownProp(error, 'code') };
}
function norm(value, replaces = []) {
    if (typeof value === 'string') {
        let out = value;
        for (const replacePair of replaces) {
            const from = replacePair[0];
            const to = replacePair[1];
            if (typeof from === 'string' && from !== '')
                out = out.split(from).join(typeof to === 'string' ? to : '');
        }
        return out;
    }
    if (value instanceof Date) {
        return `#date:${Number.isNaN(value.getTime()) ? 'invalid' : value.toISOString()}`;
    }
    if (value instanceof Error)
        return normError(value);
    if (typeof value === 'function')
        return '[function]';
    if (value instanceof Uint8Array)
        return { bytes: [...value] };
    if (Array.isArray(value))
        return value.map((item) => norm(item, replaces));
    if (typeof value === 'object' && value !== null) {
        const out = {};
        const record = toRecord(value);
        for (const key of Object.keys(record).sort()) {
            if (VOLATILE_KEYS.has(key))
                continue;
            out[key] = norm(record[key], replaces);
        }
        return out;
    }
    if (value === undefined)
        return { __undefined: true };
    return value;
}
async function capture(fn) {
    try {
        return { ok: true, value: await fn() };
    }
    catch (error) {
        return { ok: false, error: normError(error) };
    }
}
// invoke(mod) must build fresh inputs/fakes on every call and return
// { result, evidence? } capturing everything observable worth comparing.
async function assertEquivalent(label, pair, invoke, replaces = []) {
    comparisons += 1;
    const left = norm(await capture(() => invoke(pair.mjs)), replaces);
    const right = norm(await capture(() => invoke(pair.mts)), replaces);
    assert.deepEqual(right, left, `${label}: .mts output differs from .mjs`);
}
// ---- fakes (fresh per invocation; same patterns as probe.test.mjs) ------
function fakeResolver(addresses) {
    const calls = [];
    return {
        calls,
        cancel() { },
        resolve4: (name) => {
            calls.push(name);
            return Promise.resolve(addresses);
        },
    };
}
function publicRequestOptions(options) {
    const copy = {};
    for (const [key, value] of Object.entries(options)) {
        if (key === 'checkServerIdentity' && typeof value === 'function')
            copy[key] = '[function]';
        else if (key === 'signal' && Boolean(value))
            copy[key] = '[AbortSignal]';
        else
            copy[key] = value;
    }
    return copy;
}
function fakeTransport(responses) {
    const calls = [];
    const request = (options, callback) => {
        calls.push(publicRequestOptions(options));
        const spec = responses[calls.length - 1] ?? responses.at(-1);
        if (spec === undefined)
            throw new TypeError('fakeTransport: no response spec for call');
        const response = Object.assign(Readable.from(typeof spec.body === 'string' && spec.body !== '' ? [spec.body] : []), {
            statusCode: spec.status ?? 200,
            headers: spec.headers ?? { 'content-type': 'text/html; charset=utf-8' },
        });
        const req = Object.assign(new EventEmitter(), {
            end: () => { queueMicrotask(() => { callback(response); }); },
        });
        return req;
    };
    return { calls, request };
}
function fakeErrorThenTransport(error, okSpec) {
    const calls = [];
    let count = 0;
    const request = (options, callback) => {
        calls.push(publicRequestOptions(options));
        count += 1;
        const req = Object.assign(new EventEmitter(), { end: () => { } });
        if (count === 1) {
            req.end = () => { queueMicrotask(() => { req.emit('error', error); }); };
        }
        else {
            const response = Object.assign(Readable.from(typeof okSpec.body === 'string' && okSpec.body !== '' ? [okSpec.body] : []), {
                statusCode: okSpec.status ?? 200,
                headers: okSpec.headers ?? { 'content-type': 'text/javascript' },
            });
            req.end = () => { queueMicrotask(() => { callback(response); }); };
        }
        return req;
    };
    return { calls, request };
}
function fakeTlsConnect(behavior = {}) {
    const captured = [];
    const tlsConnect = (options, callback) => {
        captured.push(publicRequestOptions(options));
        const socket = Object.assign(new EventEmitter(), {
            authorized: behavior.authorized ?? true,
            authorizationError: behavior.authorizationError ?? null,
            getPeerCertificate: () => ({ valid_to: behavior.validTo ?? '2030-01-01T00:00:00Z' }),
            end: () => { },
            destroy: () => { },
        });
        if (Boolean(behavior.emitError))
            queueMicrotask(() => { socket.emit('error', behavior.emitError); });
        else if (behavior.emitClose === true)
            queueMicrotask(() => { socket.emit('close'); });
        else
            queueMicrotask(() => { callback(); });
        return socket;
    };
    return { captured, tlsConnect };
}
async function startServer(handler) {
    const hits = [];
    const server = http.createServer((req, res) => {
        hits.push(req.url);
        handler(req, res);
    });
    await new Promise((resolve) => {
        server.listen(0, '127.0.0.1', () => { resolve(undefined); });
    });
    const address = server.address();
    if (address === null || typeof address === 'string') {
        throw new TypeError('test server did not bind to a TCP port');
    }
    const port = address.port;
    return {
        base: `http://127.0.0.1:${String(port)}`,
        port,
        hits,
        close: () => new Promise((resolve) => {
            server.closeAllConnections();
            server.close(() => { resolve(undefined); });
        }),
    };
}
async function tmpOut(t, prefix) {
    const dir = await mkdtemp(join(tmpdir(), prefix));
    t.after(() => rm(dir, { recursive: true, force: true }));
    return dir;
}
// ---- migration status + export surface -----------------------------------
test('AL10 status: migrated modules have .mts pairs', (t) => {
    for (const name of ['probe', 'evaluate', 'modes', 'target-lock', 'policy', 'web-types', 'web-mode-comparison', 'web-score', 'own-host', 'exec']) {
        assert.equal(existsSync(fileURLToPath(new URL(`${name}.mts`, SRC_URL))), true, `${name}.mts must exist for pair equivalence`);
        t.diagnostic(`${name}: MIGRATED (.mjs + .mts pair)`);
    }
    comparisons += 1;
});
for (const name of ['probe', 'evaluate', 'modes', 'target-lock', 'policy', 'web-types', 'web-mode-comparison', 'web-score', 'own-host', 'exec']) {
    test(`AL10 ${name}: runtime export surface identical (.mjs vs .mts)`, async () => {
        const pair = await loadPair(name);
        assert.deepEqual(Object.keys(pair.mts).sort(), Object.keys(pair.mjs).sort(), `${name} export keys`);
        for (const key of Object.keys(pair.mjs)) {
            assert.equal(typeof pair.mts[key], typeof pair.mjs[key], `${name}.${key} typeof`);
        }
        comparisons += 1;
    });
}
// ---- AL04 target-lock: filesystem behaviour ------------------------------
// Each invocation runs in a fresh mkdtemp directory and records only
// relative observable state (outcomes, lock-dir presence, marker shape),
// so .mjs and .mts results compare exactly despite different paths and
// random marker suffixes.
async function lockState(dir) {
    const lockDir = join(dir, '.target-lock');
    if (!existsSync(lockDir))
        return { present: false, entries: [] };
    const names = await readdir(lockDir);
    return {
        present: true,
        entries: names.map((n) => (/^owner-\d+-[a-f0-9]{32}$/.test(n) ? 'OWNER' : n)).sort(),
    };
}
async function withLockDir(fn) {
    const dir = await mkdtemp(join(tmpdir(), 'al10-target-lock-'));
    try {
        return await fn(dir);
    }
    finally {
        await rm(dir, { recursive: true, force: true });
    }
}
const LOCK_WAIT = { waitMs: 0, pollMs: 1 };
async function plantOwner(dir, markerName) {
    const lockDir = join(dir, '.target-lock');
    await mkdir(lockDir, { recursive: true });
    await writeFile(join(lockDir, markerName), '');
}
test('AL04 target-lock: fresh claim, contention, release, reclaim', async () => {
    const pair = await loadPair('target-lock');
    await assertEquivalent('target-lock fresh+contention+release', pair, async (mod) => withLockDir(async (dir) => {
        const release = await makeClaim(mod)(dir, LOCK_WAIT);
        const held = await lockState(dir);
        const second = await capture(() => modCall(mod, 'claimTargetLock', dir, LOCK_WAIT));
        release();
        const afterRelease = await lockState(dir);
        const release2 = await makeClaim(mod)(dir, LOCK_WAIT);
        const reclaimed = await lockState(dir);
        release2();
        return { result: 'ok', evidence: { held, second, afterRelease, reclaimed, final: await lockState(dir) } };
    }));
});
test('AL04 target-lock: dead owner is reaped and claimed', async () => {
    const pair = await loadPair('target-lock');
    await assertEquivalent('target-lock dead-owner takeover', pair, async (mod) => withLockDir(async (dir) => {
        await plantOwner(dir, `owner-424242-${'a'.repeat(32)}`);
        const release = await makeClaim(mod)(dir, { ...LOCK_WAIT, isAlive: () => false });
        const during = await lockState(dir);
        release();
        return { result: 'ok', evidence: { during, after: await lockState(dir) } };
    }));
});
test('AL04 target-lock: live owner blocks until wait exceeds', async () => {
    const pair = await loadPair('target-lock');
    await assertEquivalent('target-lock live-owner block', pair, async (mod) => withLockDir(async (dir) => {
        await plantOwner(dir, `owner-424242-${'b'.repeat(32)}`);
        const attempt = await capture(() => modCall(mod, 'claimTargetLock', dir, { ...LOCK_WAIT, isAlive: () => true }));
        return { result: 'ok', evidence: { attempt, state: await lockState(dir) } };
    }));
});
test('AL04 target-lock: legacy pid lock of a dead owner is refused', async () => {
    const pair = await loadPair('target-lock');
    await assertEquivalent('target-lock legacy pid refusal', pair, async (mod) => withLockDir(async (dir) => {
        const lockDir = join(dir, '.target-lock');
        await mkdir(lockDir, { recursive: true });
        await writeFile(join(lockDir, 'pid'), '424242');
        const attempt = await capture(() => modCall(mod, 'claimTargetLock', dir, { ...LOCK_WAIT, isAlive: () => false }));
        return { result: 'ok', evidence: { attempt, state: await lockState(dir) } };
    }));
});
test('AL04 target-lock: invalid options and aborted signal are refused', async () => {
    const pair = await loadPair('target-lock');
    await assertEquivalent('target-lock invalid waitMs', pair, async (mod) => withLockDir(async (dir) => {
        const attempt = await capture(() => modCall(mod, 'claimTargetLock', dir, { waitMs: -1, pollMs: 1 }));
        return { result: 'ok', evidence: { attempt, state: await lockState(dir) } };
    }));
    await assertEquivalent('target-lock aborted signal', pair, async (mod) => withLockDir(async (dir) => {
        const controller = new AbortController();
        controller.abort(new Error('test-abort'));
        const attempt = await capture(() => modCall(mod, 'claimTargetLock', dir, { ...LOCK_WAIT, signal: controller.signal }));
        return { result: 'ok', evidence: { attempt, state: await lockState(dir) } };
    }));
});
// ---- AL02 evaluate: pure functions, table-driven -------------------------
async function tableEquivalence(pair, fnName, cases) {
    for (const [label, makeArgs] of cases) {
        await assertEquivalent(`evaluate.${fnName} ${label}`, pair, (mod) => modCall(mod, fnName, ...makeArgs()));
    }
}
test('AL02 evaluate: constants identical and frozen on both sides', async () => {
    const pair = await loadPair('evaluate');
    assert.equal(typeof parseCsp, 'function', 'parseCsp must be a named export of evaluate.mjs');
    await assertEquivalent('evaluate constants', pair, (mod) => ({
        GRADE_RANK: modGet(mod, 'GRADE_RANK'),
        gradeRankFrozen: Object.isFrozen(modGet(mod, 'GRADE_RANK')),
        UNCONFIRMED: modGet(mod, 'UNCONFIRMED'),
        NOT_APPLICABLE: modGet(mod, 'NOT_APPLICABLE'),
        WITHHELD: modGet(mod, 'WITHHELD'),
        EVALUATION_METHOD: modGet(mod, 'EVALUATION_METHOD'),
        methodFrozen: Object.isFrozen(modGet(mod, 'EVALUATION_METHOD')),
    }));
});
test('AL02 evaluate: header graders (HSTS/CSP/frame/nosniff/referrer)', async () => {
    const pair = await loadPair('evaluate');
    await tableEquivalence(pair, 'evaluateHsts', [
        ['undefined', () => [undefined]],
        ['null', () => [null]],
        ['empty', () => ['']],
        ['one-year+subdomains', () => ['max-age=31536000; includeSubDomains; preload']],
        ['six-months', () => ['max-age=15768000']],
        ['short', () => ['max-age=3600']],
        ['unparseable-age', () => ['max-age=abc']],
        ['duplicate-directive', () => ['max-age=31536000; max-age=31536000']],
        ['valued-subdomains', () => ['max-age=31536000; includeSubDomains=1']],
        ['quoted-age', () => ['max-age="31536000"; includeSubDomains']],
        ['number-input', () => [123]],
        ['garbage', () => [';;; ===']],
    ]);
    await tableEquivalence(pair, 'parseCsp', [
        ['undefined', () => [undefined]],
        ['null', () => [null]],
        ['empty', () => ['']],
        ['basic', () => ["default-src 'self'; script-src 'self' 'nonce-x'"]],
        ['duplicate-directive', () => ["script-src 'self'; script-src *"]],
        ['comma-joined', () => ["default-src 'self', script-src 'self'"]],
        ['nbsp-not-separator', () => ["script-src 'self'"]],
        ['array-input', () => [["default-src 'self'", "script-src 'self'"]]],
    ]);
    await tableEquivalence(pair, 'evaluateCsp', [
        ['undefined', () => [undefined]],
        ['empty', () => ['']],
        ['strict', () => ["default-src 'self'; script-src 'self'"]],
        ['style-unsafe-inline', () => ["default-src 'self'; style-src 'self' 'unsafe-inline'"]],
        ['script-unsafe-inline', () => ["script-src 'self' 'unsafe-inline'"]],
        ['nonce-suppresses', () => ["script-src 'unsafe-inline' 'nonce-abc123'"]],
        ['wildcard', () => ['script-src *']],
        ['frame-star', () => ["default-src 'self'; frame-ancestors *"]],
        ['frame-none-then-star', () => ["frame-ancestors 'none'; frame-ancestors *"]],
        ['frame-scheme', () => ['frame-ancestors https:']],
        ['array-input', () => [["default-src 'self'", "script-src 'unsafe-inline'"]]],
        ['number-input', () => [42]],
    ]);
    await tableEquivalence(pair, 'evaluateFrame', [
        ['csp-frame-ancestors', () => [{ xfo: undefined, csp: { hasFrameAncestors: true } }]],
        ['xfo-deny', () => [{ xfo: 'DENY', csp: { hasFrameAncestors: false, frameAncestorsAllows: false } }]],
        ['csp-allows-overrides-xfo', () => [{ xfo: 'DENY', csp: { hasFrameAncestors: false, frameAncestorsAllows: true } }]],
        ['no-headers', () => [{ xfo: undefined, csp: { hasFrameAncestors: false } }]],
        ['null-csp', () => [{ xfo: 'sameorigin', csp: null }]],
        ['empty-object', () => [{}]],
        ['no-arg-throws', () => []],
    ]);
    await tableEquivalence(pair, 'evaluateNosniff', [
        ['undefined', () => [undefined]],
        ['nosniff', () => ['nosniff']],
        ['upper', () => ['NOSNIFF']],
        ['other', () => ['other']],
        ['array', () => [['nosniff']]],
    ]);
    await tableEquivalence(pair, 'evaluateReferrer', [
        ['undefined', () => [undefined]],
        ['strict', () => ['no-referrer']],
        ['unsafe-url', () => ['unsafe-url']],
        ['unknown-only', () => ['banana']],
        ['last-known-wins', () => ['strict-origin, unsafe-url']],
        ['quoted', () => ['"no-referrer"']],
        ['array', () => [['no-referrer']]],
    ]);
});
test('AL02 evaluate: cookie/DNS/cert/redirect graders incl. invalid types', async () => {
    const pair = await loadPair('evaluate');
    await tableEquivalence(pair, 'evaluateCookies', [
        ['null-records', () => [null, { isHttps: true }]],
        ['undefined-records', () => [undefined, { isHttps: false }]],
        ['empty-array', () => [[], { isHttps: true }]],
        ['full-flags', () => [['a=b; Secure; HttpOnly; SameSite=Lax'], { isHttps: true }]],
        ['no-secure-https', () => [['a=b; SameSite=Lax'], { isHttps: true }]],
        ['no-samesite', () => [['a=b; Secure'], { isHttps: false }]],
        ['samesite-none', () => [['a=b; Secure; SameSite=None'], { isHttps: true }]],
        ['invalid-token', () => [['=bad; Secure; SameSite=Lax'], { isHttps: true }]],
        ['mixed-valid-invalid', () => [['a=b; Secure; SameSite=Lax', '!!bad!!'], { isHttps: true }]],
        ['non-array-string', () => ['a=b; Secure', { isHttps: true }]],
        ['non-string-element', () => [[42], { isHttps: true }]],
    ]);
    await tableEquivalence(pair, 'evaluateDmarc', [
        ['null', () => [null]],
        ['undefined', () => [undefined]],
        ['empty', () => [[]]],
        ['reject', () => [['v=DMARC1; p=reject']]],
        ['quarantine', () => [['v=DMARC1; p=quarantine; rua=mailto:x@example.test']]],
        ['none', () => [['v=DMARC1; p=none']]],
        ['missing-p', () => [['v=DMARC1']]],
        ['bad-p', () => [['v=DMARC1; p=bogus']]],
        ['duplicate-p', () => [['v=DMARC1; p=reject; p=none']]],
        ['two-records', () => [['v=DMARC1; p=reject', 'v=DMARC1; p=none']]],
        ['pct-partial', () => [['v=DMARC1; p=reject; pct=50']]],
        ['trial-mode', () => [['v=DMARC1; p=reject; t=y']]],
        ['string-not-array-throws', () => ['v=DMARC1; p=reject']],
    ]);
    await tableEquivalence(pair, 'evaluateSpf', [
        ['null', () => [null, { dmarcPolicy: 'reject' }]],
        ['undefined', () => [undefined, { dmarcPolicy: null }]],
        ['empty', () => [[], { dmarcPolicy: null }]],
        ['hard-fail', () => [['v=spf1 -all'], { dmarcPolicy: 'none' }]],
        ['softfall-dmarc-reject', () => [['v=spf1 ~all'], { dmarcPolicy: 'reject' }]],
        ['softfall-dmarc-none', () => [['v=spf1 ~all'], { dmarcPolicy: 'none' }]],
        ['softfall-unconfirmed', () => [['v=spf1 ~all'], { dmarcPolicy: null, dmarcUnconfirmed: true }]],
        ['plus-all', () => [['v=spf1 +all'], { dmarcPolicy: 'reject' }]],
        ['redirect-only', () => [['v=spf1 redirect=example.net'], { dmarcPolicy: 'reject' }]],
        ['unknown-mechanism', () => [['v=spf1 bogusmech -all'], { dmarcPolicy: 'reject' }]],
        ['two-records', () => [['v=spf1 -all', 'v=spf1 ~all'], { dmarcPolicy: 'reject' }]],
        ['leading-space', () => [[' v=spf1 -all'], { dmarcPolicy: 'reject' }]],
    ]);
    await tableEquivalence(pair, 'evaluateDkim', [
        ['no-selector', () => [{ selector: undefined, records: [] }]],
        ['null-records', () => [{ selector: 's1', records: null }]],
        ['empty-records', () => [{ selector: 's1', records: [] }]],
        ['key-record', () => [{ selector: 's1', records: ['v=DKIM1; k=ed25519; p=MCowBQYDK2VwAyEAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=='] }]],
        ['garbage-record', () => [{ selector: 's1', records: ['not a dkim record'] }]],
        ['duplicate-p', () => [{ selector: 's1', records: ['v=DKIM1; p=AAA; p=BBB'] }]],
        ['undefined-records', () => [{ selector: 's1', records: undefined }]],
    ]);
    await tableEquivalence(pair, 'evaluateHttpsRedirect', [
        ['null-redirect', () => [null, OWN_HOST]],
        ['301-same-host', () => [{ status: 301, location: `https://${OWN_HOST}/` }, OWN_HOST]],
        ['308-same-host', () => [{ status: 308, location: `https://${OWN_HOST}/x` }, OWN_HOST]],
        ['302-same-host', () => [{ status: 302, location: `https://${OWN_HOST}/` }, OWN_HOST]],
        ['301-other-host', () => [{ status: 301, location: 'https://other.example/' }, OWN_HOST]],
        ['301-other-port', () => [{ status: 301, location: `https://${OWN_HOST}:8443/` }, OWN_HOST]],
        ['200-no-location', () => [{ status: 200, location: null }, OWN_HOST]],
        ['both-undefined', () => [undefined, undefined]],
    ]);
    const days = (n) => new Date(fixedNow().getTime() + n * 86_400_000);
    await tableEquivalence(pair, 'evaluateCert', [
        ['null-cert', () => [null, fixedNow()]],
        ['connection-failure', () => [{ error: 'timeout', validTo: null }, fixedNow()]],
        ['unauthorized', () => [{ authorized: false, validTo: days(90) }, fixedNow()]],
        ['90-days', () => [{ authorized: true, validTo: days(90) }, fixedNow()]],
        ['45-days', () => [{ authorized: true, validTo: days(45) }, fixedNow()]],
        ['5-days', () => [{ authorized: true, validTo: days(5) }, fixedNow()]],
        ['expired', () => [{ authorized: true, validTo: days(-1) }, fixedNow()]],
        ['string-validto', () => [{ authorized: true, validTo: '2030-01-01' }, fixedNow()]],
        ['invalid-date', () => [{ authorized: true, validTo: new Date(NaN) }, fixedNow()]],
        ['error-field', () => [{ error: 'self-signed certificate', validTo: days(90) }, fixedNow()]],
    ]);
    await tableEquivalence(pair, 'evaluateMixed', [
        ['undefined', () => [undefined]],
        ['null', () => [null]],
        ['empty', () => [[]]],
        ['one-url', () => [['http://example.test/x.js']]],
        ['string-throws-path', () => ['http://example.test/x.js']],
    ]);
    await tableEquivalence(pair, 'scrubPaths', [
        ['path-in-text', () => ['see /home/user/secret/file.txt end']],
        ['empty', () => ['']],
        ['null', () => [null]],
        ['undefined', () => [undefined]],
        ['number', () => [123]],
        ['quoted-path', () => ["open '/var/tmp/a/b.js' now"]],
        ['whitespace-collapse', () => ['  a   b  ']],
    ]);
});
test('AL02 evaluate: JsLibraries/aggregate/evaluateSite composition', async () => {
    const pair = await loadPair('evaluate');
    const vulnerableRetire = () => ({
        data: [{
                results: [{
                        component: 'jquery',
                        version: '1.0.0',
                        detection: 'filename',
                        vulnerabilities: [{ severity: 'high' }],
                    }],
            }],
        errors: [],
    });
    const cleanRetire = () => ({
        data: [{
                results: [{
                        component: 'jquery',
                        version: '3.7.1',
                        detection: 'filename',
                        vulnerabilities: [],
                    }],
            }],
        errors: [],
    });
    await tableEquivalence(pair, 'evaluateJsLibraries', [
        ['zero-same-origin', () => [null, { sameOriginCount: 0, fetchedCount: 0 }]],
        ['none-fetched', () => [null, { sameOriginCount: 2, fetchedCount: 0 }]],
        ['no-retire-result', () => [null, { sameOriginCount: 1, fetchedCount: 1 }]],
        ['retire-error', () => [null, { sameOriginCount: 1, fetchedCount: 1, error: 'spawn failed at /usr/local/bin/retire' }]],
        ['empty-retire-data', () => [{ data: [], errors: [] }, { sameOriginCount: 1, fetchedCount: 1 }]],
        ['vulnerable', () => [vulnerableRetire(), { sameOriginCount: 1, fetchedCount: 1 }]],
        ['clean-versioned', () => [cleanRetire(), { sameOriginCount: 1, fetchedCount: 1 }]],
        ['partial-fetch', () => [cleanRetire(), { sameOriginCount: 2, fetchedCount: 1 }]],
        ['default-scan', () => [null]],
    ]);
    await tableEquivalence(pair, 'aggregate', [
        ['empty', () => [[]]],
        ['single-S', () => [[{ area: 'A', grade: 'S' }]]],
        ['lowest-wins', () => [[{ area: 'A', grade: 'S' }, { area: 'A', grade: 'B' }]]],
        ['unconfirmed-caps-A', () => [[{ area: 'A', grade: 'S' }, { area: 'A', grade: '未確認' }]]],
        ['all-not-applicable', () => [[{ area: 'A', grade: '対象外' }, { area: 'A', grade: '対象外' }]]],
        ['reference-skipped', () => [[{ area: 'A', grade: '参考' }, { area: 'B', grade: 'S' }]]],
        ['two-areas', () => [[{ area: 'A', grade: 'S' }, { area: 'B', grade: 'D' }]]],
        ['unknown-grade', () => [[{ area: 'A', grade: 'X' }]]],
    ]);
    const fullSite = () => ({
        host: OWN_HOST,
        isHttps: true,
        now: fixedNow(),
        headers: {
            'strict-transport-security': 'max-age=31536000; includeSubDomains',
            'content-security-policy': "default-src 'self'; script-src 'self'",
            'x-frame-options': 'DENY',
            'x-content-type-options': 'nosniff',
            'referrer-policy': 'no-referrer',
            'permissions-policy': 'camera=()',
        },
        setCookies: ['sess=abc; Secure; HttpOnly; SameSite=Lax'],
        dns: {
            spf: ['v=spf1 -all'],
            dmarc: ['v=DMARC1; p=reject'],
            dkim: ['v=DKIM1; k=ed25519; p=MCowBQYDK2VwAyEAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=='],
            caa: ['0 issue "letsencrypt.org"'],
        },
        dkimSelector: 's1',
        httpRedirect: { status: 301, location: `https://${OWN_HOST}/` },
        cert: { authorized: true, validTo: new Date(fixedNow().getTime() + 90 * 86_400_000) },
        html: {
            mixedContent: [],
            sameOriginScripts: ['https://example.test/app.js'],
            externalScripts: [{ external: true, host: 'cdn.example.net', integrity: 'sha256-abc' }],
        },
        jsFetched: 1,
        retire: cleanRetire(),
    });
    const noHeadersSite = () => ({ ...fullSite(), headers: null });
    const emptySite = () => ({
        host: OWN_HOST,
        isHttps: false,
        now: fixedNow(),
        headers: {},
        setCookies: null,
        dns: { spf: null, dmarc: null, dkim: null, caa: null },
        cert: { error: 'timeout', validTo: null },
        html: { mixedContent: undefined, sameOriginScripts: [], externalScripts: [] },
    });
    await tableEquivalence(pair, 'evaluateSite', [
        ['full', () => [fullSite()]],
        ['headers-null', () => [noHeadersSite()]],
        ['sparse-unconfirmed', () => [emptySite()]],
    ]);
});
// ---- AL01 probe: injected transports (no real egress) --------------------
test('AL01 probe: USER_AGENT and logEntry redaction', async () => {
    const pair = await loadPair('probe');
    await assertEquivalent('probe USER_AGENT', pair, (mod) => modGet(mod, 'USER_AGENT'));
    const started = performance.now();
    await tableEquivalence(pair, 'logEntry', [
        ['http-query-fragment-stripped', () => ['http', 'GET', 'https://example.test/check?fixture=value#fragment', 200, 9, started]],
        ['http-auth-stripped', () => ['http', 'GET', 'https://user:secret@example.test/a?x=1', 'error', 0, started]],
        ['dns-target-passthrough', () => ['dns', 'resolveTxt', '_dmarc.example.test', 'ok', 0, started]],
        ['tls-target-passthrough', () => ['tls', 'CONNECT', 'example.test:443', 'timeout', 0, started]],
    ]);
});
test('AL01 probe.fetchPage: happy paths and redirect policy (fake transport)', { timeout: 15000 }, async () => {
    const pair = await loadPair('probe');
    // Each invoke builds fresh fakes so captured calls/logs describe that run only.
    const run200 = async (mod) => {
        const transport = fakeTransport([{
                status: 200,
                headers: { 'content-type': 'text/html; charset=utf-8', 'set-cookie': ['a=b; Secure'] },
                body: '<p>hi</p>',
            }]);
        const resolver = fakeResolver([PUBLIC_IP]);
        const log = [];
        const result = await capture(() => modCall(mod, 'fetchPage', `https://${OWN_HOST}/`, { log, resolver, httpsRequest: transport.request }));
        return { result, calls: transport.calls, resolverCalls: resolver.calls, log };
    };
    await assertEquivalent('fetchPage pinned 200 (calls+log)', pair, run200);
    await assertEquivalent('fetchPage redirect chain', pair, async (mod) => {
        const transport = fakeTransport([
            { status: 302, headers: { location: '/next' } },
            { status: 200, body: '<p>pinned</p>' },
        ]);
        const resolver = fakeResolver([PUBLIC_IP]);
        const log = [];
        const result = await capture(() => modCall(mod, 'fetchPage', `https://${OWN_HOST}/a`, { log, resolver, httpsRequest: transport.request }));
        return { result, calls: transport.calls, resolverCalls: resolver.calls, log };
    });
    await assertEquivalent('fetchPage redirect limit', pair, async (mod) => {
        const transport = fakeTransport([{ status: 302, headers: { location: '/loop' } }]);
        const resolver = fakeResolver([PUBLIC_IP]);
        const log = [];
        const result = await capture(() => modCall(mod, 'fetchPage', `https://${OWN_HOST}/a`, { log, resolver, httpsRequest: transport.request }));
        return { result, calls: transport.calls, log };
    });
    await assertEquivalent('fetchPage cross-host redirect', pair, async (mod) => {
        const transport = fakeTransport([{ status: 302, headers: { location: 'https://example.invalid/x' } }]);
        const resolver = fakeResolver([PUBLIC_IP]);
        const log = [];
        const result = await capture(() => modCall(mod, 'fetchPage', `https://${OWN_HOST}/a`, { log, resolver, httpsRequest: transport.request }));
        return { result, calls: transport.calls, log };
    });
    await assertEquivalent('fetchPage maxBytes truncation', pair, async (mod) => {
        const transport = fakeTransport([{ status: 200, body: '0123456789abcdef' }]);
        const resolver = fakeResolver([PUBLIC_IP]);
        const log = [];
        const result = await capture(() => modCall(mod, 'fetchPage', `https://${OWN_HOST}/big`, {
            log, resolver, httpsRequest: transport.request, maxBytes: 5,
        }));
        return { result, calls: transport.calls, log };
    });
});
test('AL01 probe: abnormal inputs (SSRF guard, DNS/HTTP timeouts, abort)', { timeout: 20000 }, async () => {
    const pair = await loadPair('probe');
    // Invalid URL and disallowed host reject before any DNS or request.
    for (const [label, url] of [
        ['invalid-url', 'not a url'],
        ['disallowed-host', 'https://example.invalid/'],
        ['third-party-host', 'https://example.com/'],
    ]) {
        await assertEquivalent(`fetchPage ${String(label)}`, pair, async (mod) => {
            const transport = fakeTransport([{ status: 200, body: 'x' }]);
            const resolver = fakeResolver([PUBLIC_IP]);
            const log = [];
            const result = await capture(() => modCall(mod, 'fetchPage', url, { log, resolver, httpsRequest: transport.request, httpRequest: transport.request }));
            return { result, calls: transport.calls, resolverCalls: resolver.calls, log };
        });
    }
    // Private / mixed DNS answers reject without connecting (SSRF pinning).
    const dnsCases = [
        ['private-only', ['10.0.0.1']],
        ['loopback-for-own', ['127.0.0.1']],
        ['link-local-metadata', ['169.254.169.254']],
        ['mixed-public-private', [PUBLIC_IP, '192.168.0.1']],
    ];
    for (const [label, addresses] of dnsCases) {
        await assertEquivalent(`fetchPage ${label}`, pair, async (mod) => {
            const transport = fakeTransport([{ status: 200, body: 'x' }]);
            const resolver = fakeResolver(addresses);
            const log = [];
            const result = await capture(() => modCall(mod, 'fetchPage', OWN_TARGET, { log, resolver, httpsRequest: transport.request }));
            return { result, calls: transport.calls, resolverCalls: resolver.calls, log };
        });
    }
    // DNS deadline: hanging resolver + short dnsTimeoutMs rejects, no request.
    await assertEquivalent('fetchPage dns-timeout', pair, async (mod) => {
        const transport = fakeTransport([{ status: 200, body: 'x' }]);
        const resolver = { cancel() { }, resolve4: () => new Promise(() => { }) };
        const log = [];
        const result = await capture(() => modCall(mod, 'fetchPage', OWN_TARGET, {
            log, resolver, dnsTimeoutMs: 20, httpsRequest: transport.request,
        }));
        return { result, calls: transport.calls, log };
    });
    // Pre-aborted signal rejects before DNS/request.
    await assertEquivalent('fetchPage pre-aborted', pair, async (mod) => {
        const transport = fakeTransport([{ status: 200, body: 'x' }]);
        const resolver = fakeResolver([PUBLIC_IP]);
        const controller = new AbortController();
        controller.abort();
        const log = [];
        const result = await capture(() => modCall(mod, 'fetchPage', OWN_TARGET, {
            log, resolver, httpsRequest: transport.request, signal: controller.signal,
        }));
        return { result, calls: transport.calls, resolverCalls: resolver.calls, log };
    });
    // Empty DNS answer rejects without connecting.
    await assertEquivalent('fetchPage empty-dns-answer', pair, async (mod) => {
        const transport = fakeTransport([{ status: 200, body: 'x' }]);
        const resolver = fakeResolver([]);
        const log = [];
        const result = await capture(() => modCall(mod, 'fetchPage', OWN_TARGET, { log, resolver, httpsRequest: transport.request }));
        return { result, calls: transport.calls, resolverCalls: resolver.calls, log };
    });
});
test('AL01 probe: real loopback server happy path + slow-body timeout', { timeout: 20000 }, async (t) => {
    const pair = await loadPair('probe');
    const srv = await startServer((req, res) => {
        if (req.url === '/slow') {
            res.writeHead(200, { 'content-type': 'text/plain' });
            res.write('partial');
            setTimeout(() => res.end('done'), 400);
            return;
        }
        res.writeHead(200, { 'content-type': 'text/plain' });
        res.end('lab-ok');
    });
    t.after(() => srv.close());
    const labFetch = (path, extra = {}) => async (mod) => {
        const log = [];
        const result = await capture(() => modCall(mod, 'fetchPage', `${srv.base}${path}`, {
            log, allowKinds: LAB, resolver: fakeResolver(['127.0.0.1']), ...extra,
        }));
        return { result, log };
    };
    await assertEquivalent('fetchPage real-loopback-200', pair, labFetch('/'));
    await assertEquivalent('fetchPage real-loopback-slow-timeout', pair, labFetch('/slow', { timeoutMs: 60 }));
});
test('AL01 probe.probeHttpRedirect: absolute-ize without following + guards', { timeout: 15000 }, async () => {
    const pair = await loadPair('probe');
    const run = (specs, url, extra = {}) => async (mod) => {
        const transport = fakeTransport(specs);
        const resolver = fakeResolver([PUBLIC_IP]);
        const log = [];
        const result = await capture(() => modCall(mod, 'probeHttpRedirect', url, {
            log, resolver, httpRequest: transport.request, httpsRequest: transport.request, ...extra,
        }));
        return { result, calls: transport.calls, resolverCalls: resolver.calls, log };
    };
    await assertEquivalent('probeHttpRedirect 301-relative', pair, run([{ status: 301, headers: { location: '/next' } }], `http://${OWN_HOST}/`));
    await assertEquivalent('probeHttpRedirect 200-no-location', pair, run([{ status: 200, body: 'ok' }], `http://${OWN_HOST}/`));
    await assertEquivalent('probeHttpRedirect private-ip', pair, async (mod) => {
        const transport = fakeTransport([{ status: 301, headers: { location: '/next' } }]);
        const log = [];
        const result = await capture(() => modCall(mod, 'probeHttpRedirect', `http://${OWN_HOST}/`, {
            log, resolver: fakeResolver(['169.254.169.254']), httpRequest: transport.request,
        }));
        return { result, calls: transport.calls, log };
    });
    await assertEquivalent('probeHttpRedirect disallowed-host', pair, run([{ status: 301, headers: { location: '/next' } }], 'http://example.invalid/'));
});
test('AL01 probe.probeCert: pinned TLS outcomes (fake tlsConnect)', { timeout: 15000 }, async () => {
    const pair = await loadPair('probe');
    const run = (behavior, host = OWN_HOST, extra = {}) => async (mod) => {
        const tls = fakeTlsConnect(behavior);
        const resolver = fakeResolver([PUBLIC_IP]);
        const log = [];
        const result = await capture(() => modCall(mod, 'probeCert', host, {
            log, resolver, tlsConnect: tls.tlsConnect, port: 8443, ...extra,
        }));
        return { result, captured: tls.captured, resolverCalls: resolver.calls, log };
    };
    await assertEquivalent('probeCert authorized', pair, run({}));
    await assertEquivalent('probeCert unauthorized', pair, run({
        authorized: false,
        authorizationError: 'self-signed certificate',
    }));
    await assertEquivalent('probeCert socket-error', pair, run({
        emitError: Object.assign(new Error('connect ECONNREFUSED'), { code: 'ECONNREFUSED' }),
    }));
    await assertEquivalent('probeCert silent-close', pair, run({ emitClose: true }));
    await assertEquivalent('probeCert private-ip-rejected', pair, async (mod) => {
        const tls = fakeTlsConnect({});
        const log = [];
        const result = await capture(() => modCall(mod, 'probeCert', OWN_HOST, {
            log, resolver: fakeResolver(['127.0.0.1']), tlsConnect: tls.tlsConnect,
        }));
        return { result, captured: tls.captured, log };
    });
    await assertEquivalent('probeCert disallowed-host', pair, run({}, 'example.invalid'));
    await assertEquivalent('probeCert pre-aborted', pair, async (mod) => {
        const tls = fakeTlsConnect({});
        const resolver = fakeResolver([PUBLIC_IP]);
        const controller = new AbortController();
        controller.abort();
        const log = [];
        const result = await capture(() => modCall(mod, 'probeCert', OWN_HOST, {
            log, resolver, tlsConnect: tls.tlsConnect, signal: controller.signal,
        }));
        return { result, captured: tls.captured, resolverCalls: resolver.calls, log };
    });
});
function fakeDnsResolver(handlers) {
    const calls = [];
    const wrap = (kind) => async (name) => {
        calls.push(`${kind}:${name}`);
        return await handlers[kind](name);
    };
    return {
        calls,
        cancel() { },
        resolveTxt: wrap('resolveTxt'),
        resolveMx: wrap('resolveMx'),
        resolveCaa: wrap('resolveCaa'),
    };
}
test('AL01 probe.probeDns: fake resolver records, failures, timeout, abort', { timeout: 15000 }, async () => {
    const pair = await loadPair('probe');
    const fullHandlers = () => ({
        resolveTxt: (name) => {
            if (name === OWN_HOST)
                return [['v=spf1 -all']];
            if (name === `_dmarc.${OWN_HOST}`)
                return [['v=DMARC1; p=reject']];
            if (name === `s1._domainkey.${OWN_HOST}`)
                return [['v=DKIM1; k=ed25519; p=AAA']];
            return [];
        },
        resolveMx: () => [{ priority: 10, exchange: `mail.${OWN_HOST}.` }],
        resolveCaa: () => [{ issue: 'letsencrypt.org' }],
    });
    const run = (handlers, extra = {}) => async (mod) => {
        const resolver = fakeDnsResolver(handlers);
        const log = [];
        const result = await capture(() => modCall(mod, 'probeDns', OWN_HOST, { log, resolver, ...extra }));
        return { result, calls: resolver.calls, log };
    };
    await assertEquivalent('probeDns full-records+dkim', pair, run(fullHandlers(), { dkimSelector: 's1' }));
    await assertEquivalent('probeDns no-selector', pair, run(fullHandlers()));
    const codedError = (code) => Object.assign(new Error('dns failed'), { code });
    await assertEquivalent('probeDns ENOTFOUND-empty', pair, run({
        resolveTxt: () => { throw codedError('ENOTFOUND'); },
        resolveMx: () => { throw codedError('ENOTFOUND'); },
        resolveCaa: () => { throw codedError('ENOTFOUND'); },
    }));
    await assertEquivalent('probeDns SERVFAIL-null', pair, run({
        resolveTxt: () => { throw codedError('ESERVFAIL'); },
        resolveMx: () => { throw codedError('ESERVFAIL'); },
        resolveCaa: () => { throw codedError('ESERVFAIL'); },
    }));
    await assertEquivalent('probeDns hanging-timeout', pair, async (mod) => {
        const pending = () => new Promise(() => { });
        const resolver = { resolveTxt: pending, resolveMx: pending, resolveCaa: pending, cancel() { } };
        const log = [];
        const result = await capture(() => modCall(mod, 'probeDns', OWN_HOST, { log, timeoutMs: 10, resolver }));
        return { result, log };
    });
    await assertEquivalent('probeDns invalid-selector', pair, run(fullHandlers(), { dkimSelector: 'bad selector!' }));
    await assertEquivalent('probeDns selector-too-long', pair, run(fullHandlers(), { dkimSelector: 'a'.repeat(64) }));
    await assertEquivalent('probeDns pre-aborted', pair, async (mod) => {
        const resolver = fakeDnsResolver(fullHandlers());
        const controller = new AbortController();
        controller.abort();
        const log = [];
        const result = await capture(() => modCall(mod, 'probeDns', OWN_HOST, { log, resolver, signal: controller.signal }));
        return { result, calls: resolver.calls, log };
    });
    await assertEquivalent('probeDns disallowed-domain', pair, async (mod) => {
        const resolver = fakeDnsResolver(fullHandlers());
        const log = [];
        const result = await capture(() => modCall(mod, 'probeDns', 'example.invalid', { log, resolver }));
        return { result, calls: resolver.calls, log };
    });
});
test('AL01 probe.fetchScripts: saved files, skip/continue, consent boundary', { timeout: 20000 }, async (t) => {
    const pair = await loadPair('probe');
    const root = await tmpOut(t, 'securi-al10-scripts-');
    let seq = 0;
    const readSaved = async (outDir) => {
        const names = (await readdir(outDir)).sort();
        const contents = {};
        for (const name of names)
            contents[name] = await readFile(join(outDir, name), 'utf8');
        return { names, contents };
    };
    // Fresh outDir per impl run; saved file paths are compared by basename
    // (the absolute prefix differs between runs by construction).
    const basenameSaved = (result) => {
        const okValue = unknownProp(result, 'ok');
        const value = unknownProp(result, 'value');
        if (okValue !== true || !Array.isArray(value))
            return result;
        return {
            ok: true,
            value: value.map((entry) => ({
                ...(isObjectLike(entry) ? entry : {}),
                file: String(unknownProp(entry, 'file')).split('/').pop(),
            })),
        };
    };
    const run = (transportFactory, urls, extraFor = () => ({})) => async (mod) => {
        seq += 1;
        const outDir = join(root, `run-${String(seq)}`);
        const transport = transportFactory();
        const resolver = fakeResolver([PUBLIC_IP]);
        const log = [];
        const raw = await capture(() => modCall(mod, 'fetchScripts', urls, {
            outDir, log, resolver,
            httpRequest: transport.request, httpsRequest: transport.request,
            ...extraFor(),
        }));
        const saved = await readSaved(outDir).catch(() => ({ names: ['<outDir-missing>'], contents: {} }));
        return { outcome: { result: basenameSaved(raw), saved }, calls: transport.calls, resolverCalls: resolver.calls, log };
    };
    const url = (path) => `https://${OWN_HOST}${path}`;
    await assertEquivalent('fetchScripts save-200-skip-404', pair, run(() => fakeTransport([
        { status: 200, body: 'console.log(1);' },
        { status: 404, body: 'not found' },
    ]), [url('/a.js'), url('/missing.js')]));
    await assertEquivalent('fetchScripts transport-error-continues', pair, run(() => fakeErrorThenTransport(Object.assign(new Error('socket boom'), { code: 'ECONNRESET' }), { status: 200, body: 'second();' }), [url('/a.js'), url('/b.js')]));
    await assertEquivalent('fetchScripts disallowed-url-rejects', pair, run(() => fakeTransport([{ status: 200, body: 'x();' }]), ['https://example.invalid/evil.js']));
    await assertEquivalent('fetchScripts assertConsent-throws-stops', pair, run(() => fakeTransport([{ status: 200, body: 'one();' }, { status: 200, body: 'two();' }]), [url('/a.js'), url('/b.js')], () => {
        let calls = 0;
        return {
            assertConsent: () => {
                calls += 1;
                if (calls > 1)
                    throw new Error('consent lost');
            },
        };
    }));
    await assertEquivalent('fetchScripts assertConsent-nonfunction', pair, run(() => fakeTransport([{ status: 200, body: 'one();' }]), [url('/a.js')], () => ({ assertConsent: 'yes' })));
    await assertEquivalent('fetchScripts pre-aborted', pair, async (mod) => {
        seq += 1;
        const outDir = join(root, `run-${String(seq)}`);
        const transport = fakeTransport([{ status: 200, body: 'one();' }]);
        const controller = new AbortController();
        controller.abort();
        const log = [];
        const result = await capture(() => modCall(mod, 'fetchScripts', [url('/a.js')], {
            outDir, log, resolver: fakeResolver([PUBLIC_IP]),
            httpsRequest: transport.request, signal: controller.signal,
        }));
        const saved = await readSaved(outDir).catch(() => ({ names: ['<outDir-missing>'], contents: {} }));
        return { outcome: { result, saved }, calls: transport.calls, log };
    });
});
// ---- AL03 modes: pure helpers + denial paths (no spawn, no egress) -------
const LAB_TARGET = 'http://127.0.0.1:3000/';
const LAB_PATHS = Object.freeze({
    file: '/fixture/out',
    sessionDir: '/fixture/session',
    homeDir: '/fixture/home',
    planFile: '/fixture/plan.yaml',
});
const hash64 = (ch) => ch.repeat(64);
function validManifest() {
    return {
        host: OWN_HOST,
        rootsPath: '/fixture/roots.pem',
        rootsSha256: hash64('a'),
        certificates: [{
                leafPath: '/fixture/leaf.pem',
                issuerPath: '/fixture/issuer.pem',
                crlPath: '/fixture/crl.pem',
                leafSha256: hash64('b'),
                issuerSha256: hash64('c'),
                crlSha256: hash64('d'),
            }],
    };
}
function legacyManifest() {
    return {
        host: OWN_HOST,
        rootsPath: '/fixture/roots.pem',
        rootsSha256: hash64('a'),
        leafPath: '/fixture/leaf.pem',
        issuerPath: '/fixture/issuer.pem',
        crlPath: '/fixture/crl.pem',
        leafSha256: hash64('b'),
        issuerSha256: hash64('c'),
        crlSha256: hash64('d'),
    };
}
test('AL03 modes: constants identical (incl. TOOLS paths, frozen)', async () => {
    const pair = await loadPair('modes');
    await assertEquivalent('modes constants', pair, (mod) => ({
        POC_ROOT: modGet(mod, 'POC_ROOT'),
        SECURI_ROOT: modGet(mod, 'SECURI_ROOT'),
        TOOLS: { ...requireObject(modGet(mod, 'TOOLS')) },
        toolsFrozen: Object.isFrozen(modGet(mod, 'TOOLS')),
        LAB_TOOLS: modGet(mod, 'LAB_TOOLS'),
        DEFAULT_LAB_TOOLS: modGet(mod, 'DEFAULT_LAB_TOOLS'),
        NUCLEI_TAGS: modGet(mod, 'NUCLEI_TAGS'),
        NUCLEI_EXCLUDED_TAGS: modGet(mod, 'NUCLEI_EXCLUDED_TAGS'),
        NUCLEI_N1_EID: modGet(mod, 'NUCLEI_N1_EID'),
        WAPITI_MODULES: modGet(mod, 'WAPITI_MODULES'),
        NIKTO_TUNING: modGet(mod, 'NIKTO_TUNING'),
        arraysFrozen: [modGet(mod, 'LAB_TOOLS'), modGet(mod, 'DEFAULT_LAB_TOOLS'), modGet(mod, 'NUCLEI_TAGS'), modGet(mod, 'WAPITI_MODULES')]
            .map((value) => Object.isFrozen(value)),
    }));
});
test('AL03 modes: zapIncludePattern / labToolArgs / resolveTrivyCacheDir', async () => {
    const pair = await loadPair('modes');
    await tableEquivalence(pair, 'zapIncludePattern', [
        ['lab-with-slash', () => [LAB_TARGET]],
        ['lab-no-slash', () => ['http://127.0.0.1:3000']],
        ['lab-with-path', () => ['http://127.0.0.1:3000/rest']],
        ['third-party', () => ['https://example.com/']],
        ['own-host', () => [OWN_TARGET]],
        ['other-port', () => ['http://127.0.0.1:8080/']],
        ['localhost-name', () => ['http://localhost:3000/']],
        ['query-string', () => ['http://127.0.0.1:3000/?q=1']],
        ['userinfo-trick', () => ['http://127.0.0.1:3000@evil.example/']],
        ['undefined', () => [undefined]],
        ['null', () => [null]],
        ['number', () => [3000]],
    ]);
    for (const tool of ['nuclei', 'wapiti', 'zap', 'nikto']) {
        await assertEquivalent(`labToolArgs ${tool}`, pair, (mod) => modCall(mod, 'labToolArgs', tool, { target: LAB_TARGET, ...LAB_PATHS }));
    }
    await assertEquivalent('labToolArgs bogus-tool-throws', pair, (mod) => modCall(mod, 'labToolArgs', 'bogus', { target: LAB_TARGET, ...LAB_PATHS }));
    await assertEquivalent('labToolArgs third-party-target', pair, (mod) => modCall(mod, 'labToolArgs', 'nuclei', { target: 'https://example.com/', ...LAB_PATHS }));
    const fakeHome = '/fake-home';
    const expectedDefault = join(fakeHome, '.cache', 'trivy');
    await tableEquivalence(pair, 'resolveTrivyCacheDir', [
        ['empty-env', () => [{ env: {}, homedir: fakeHome }]],
        ['blank-override', () => [{ env: { TRIVY_CACHE_DIR: '' }, homedir: fakeHome }]],
        ['spaces-override', () => [{ env: { TRIVY_CACHE_DIR: '   ' }, homedir: fakeHome }]],
        ['relative-override', () => [{ env: { TRIVY_CACHE_DIR: 'relative/cache' }, homedir: fakeHome }]],
        ['dot-relative-override', () => [{ env: { TRIVY_CACHE_DIR: './cache' }, homedir: fakeHome }]],
        ['absolute-override', () => [{ env: { TRIVY_CACHE_DIR: '/custom/trivy-cache' }, homedir: fakeHome }]],
        ['absolute-override-spaces', () => [{ env: { TRIVY_CACHE_DIR: '  /custom/trivy-cache  ' }, homedir: fakeHome }]],
        ['nonstring-override', () => [{ env: { TRIVY_CACHE_DIR: 42 }, homedir: fakeHome }]],
    ]);
    assert.equal(typeof expectedDefault, 'string');
});
test('AL03 modes: zapPreflight / offline manifest / verifier runner', async () => {
    const pair = await loadPair('modes');
    const FAKE_SCRIPT = '/fake/zap.sh';
    const FAKE_TEMPLATE = '/fake/plan-lab.template.yaml';
    await assertEquivalent('zapPreflight both-missing', pair, (mod) => modCall(mod, 'zapPreflight', { zapScript: FAKE_SCRIPT, zapPlanTemplate: FAKE_TEMPLATE, existsFn: () => false }));
    await assertEquivalent('zapPreflight template-missing', pair, (mod) => modCall(mod, 'zapPreflight', {
        zapScript: FAKE_SCRIPT, zapPlanTemplate: FAKE_TEMPLATE,
        existsFn: (path) => path === FAKE_SCRIPT,
    }));
    await assertEquivalent('zapPreflight both-present', pair, (mod) => modCall(mod, 'zapPreflight', { zapScript: FAKE_SCRIPT, zapPlanTemplate: FAKE_TEMPLATE, existsFn: () => true }));
    await assertEquivalent('zapPreflight existsFn-throws-on-script', pair, (mod) => modCall(mod, 'zapPreflight', {
        zapScript: FAKE_SCRIPT, zapPlanTemplate: FAKE_TEMPLATE,
        existsFn: () => { throw new Error('exists boom'); },
    }));
    await assertEquivalent('zapPreflight existsFn-throws-on-template', pair, (mod) => modCall(mod, 'zapPreflight', {
        zapScript: FAKE_SCRIPT, zapPlanTemplate: FAKE_TEMPLATE,
        existsFn: (path) => {
            if (path === FAKE_TEMPLATE)
                throw new Error('exists boom');
            return true;
        },
    }));
    await assertEquivalent('normalizeManifest valid', pair, (mod) => {
        const out = modCall(mod, 'normalizeOfflineRevocationManifest', validManifest());
        return {
            out,
            frozen: Object.isFrozen(out),
            certFrozen: Object.isFrozen(requireArray(unknownProp(out, 'certificates'))[0]),
        };
    });
    await assertEquivalent('normalizeManifest legacy-single-cert', pair, (mod) => modCall(mod, 'normalizeOfflineRevocationManifest', legacyManifest()));
    await tableEquivalence(pair, 'normalizeOfflineRevocationManifest', [
        ['null', () => [null]],
        ['array', () => [[]]],
        ['empty-object', () => [{}]],
        ['host-only', () => [{ host: 'example.com' }]],
        ['uppercase-hash', () => [{ ...validManifest(), rootsSha256: hash64('A') }]],
        ['short-hash', () => [{ ...validManifest(), rootsSha256: 'abc' }]],
        ['runVerifier-nonfunction', () => [{ ...validManifest(), runVerifier: 'x' }]],
        ['blank-verifierLabel', () => [{ ...validManifest(), verifierLabel: '  ' }]],
        ['empty-certificates', () => [{ ...validManifest(), certificates: [] }]],
        ['cert-missing-field', () => [{
                    ...validManifest(),
                    certificates: [{ leafPath: '/fixture/leaf.pem' }],
                }]],
        ['string-input', () => ['manifest']],
    ]);
    // loadOfflineCrlRevocation: host-mismatch short-circuits before any
    // file/verifier access and yields a deterministic unknown result
    // (verifiedAt is stripped as volatile; checkedAt uses the fixed now).
    await assertEquivalent('loadOffline host-mismatch', pair, (mod) => modCall(mod, 'loadOfflineCrlRevocation', validManifest(), { now: fixedNow(), host: 'other.example.test' }));
    await assertEquivalent('loadOffline invalid-now-string', pair, (mod) => modCall(mod, 'loadOfflineCrlRevocation', validManifest(), { now: '2026-12-12', host: OWN_HOST }));
    await assertEquivalent('loadOffline invalid-now-date', pair, (mod) => modCall(mod, 'loadOfflineCrlRevocation', validManifest(), { now: new Date(NaN), host: OWN_HOST }));
    await assertEquivalent('loadOffline invalid-host', pair, (mod) => modCall(mod, 'loadOfflineCrlRevocation', validManifest(), { now: fixedNow(), host: 123 }));
    await assertEquivalent('loadOffline invalid-manifest', pair, (mod) => modCall(mod, 'loadOfflineCrlRevocation', null, { now: fixedNow() }));
    for (const [label, bad] of [['empty-string', ''], ['blank', '   '], ['null', null], ['number', 42]]) {
        await assertEquivalent(`offlineVerifierRunner invalid-${String(label)}`, pair, (mod) => modCall(mod, 'offlineVerifierRunner', bad));
    }
    const pickSpawn = (run) => ({
        status: unknownProp(run, 'status'),
        signal: unknownProp(run, 'signal'),
        stdout: unknownProp(run, 'stdout'),
        stderr: unknownProp(run, 'stderr'),
        errorCode: unknownProp(unknownProp(run, 'error'), 'code'),
    });
    await assertEquivalent('offlineVerifierRunner bogus-kind', pair, (mod) => {
        const runner = requireFunction(modCall(mod, 'offlineVerifierRunner', '/bin/true'), 'offlineVerifierRunner result');
        return runner({ kind: 'bogus', directory: '/tmp/securi-al10-evidence', untrustedChain: false });
    });
    await assertEquivalent('offlineVerifierRunner relative-dir', pair, (mod) => {
        const runner = requireFunction(modCall(mod, 'offlineVerifierRunner', '/bin/true'), 'offlineVerifierRunner result');
        return runner({ kind: 'crl', directory: 'relative/dir', untrustedChain: false });
    });
    await assertEquivalent('offlineVerifierRunner /bin/true crl', pair, (mod) => {
        const runner = requireFunction(modCall(mod, 'offlineVerifierRunner', '/bin/true'), 'offlineVerifierRunner result');
        return pickSpawn(runner({ kind: 'crl', directory: '/tmp/securi-al10-evidence', untrustedChain: false }));
    });
    await assertEquivalent('offlineVerifierRunner missing-binary', pair, (mod) => {
        const runner = requireFunction(modCall(mod, 'offlineVerifierRunner', '/nonexistent/securi-verifier'), 'offlineVerifierRunner result');
        return pickSpawn(runner({ kind: 'ocsp', directory: '/tmp/securi-al10-evidence', untrustedChain: true }));
    });
});
test('AL03 modes: consent gate pass-through and runner denial paths', { timeout: 15000 }, async (t) => {
    const pair = await loadPair('modes');
    await assertEquivalent('openModesConsentGate no-record', pair, async (mod) => {
        const gate = await modCall(mod, 'openModesConsentGate', {});
        callMethod(gate, 'assertConsent');
        callMethod(gate, 'stop');
        return { keys: Object.keys(requireObject(gate)).sort(), signalIsUndefined: unknownProp(gate, 'signal') === undefined };
    });
    await assertEquivalent('openModesConsentGate signal-passthrough', pair, async (mod) => {
        const controller = new AbortController();
        const gate = await modCall(mod, 'openModesConsentGate', { signal: controller.signal });
        return { sameSignal: unknownProp(gate, 'signal') === controller.signal };
    });
    const root = await tmpOut(t, 'securi-al10-modes-');
    let seq = 0;
    const freshRunDir = () => {
        seq += 1;
        return join(root, `run-${String(seq)}`);
    };
    const denial = (makeArgs) => async (mod) => {
        const runDir = freshRunDir();
        await mkdir(runDir, { recursive: true });
        const result = await capture(() => modCall(mod, makeArgs.fn, { runDir, ...makeArgs.args }));
        return {
            result,
            toolOutputs: existsSync(join(runDir, 'tool-outputs')),
            toolLogs: existsSync(join(runDir, 'tool-logs')),
        };
    };
    const cases = [
        ['runSimple third-party', denial({ fn: 'runSimple', args: { target: 'https://example.com/' } })],
        ['runSimple invalid-url', denial({ fn: 'runSimple', args: { target: 'not a url' } })],
        ['runSimple missing-target', denial({ fn: 'runSimple', args: {} })],
        ['runTls third-party', denial({ fn: 'runTls', args: { target: 'https://example.com/' } })],
        ['runTls invalid-offline-manifest', denial({ fn: 'runTls', args: { target: OWN_TARGET, offlineRevocation: {} } })],
        ['runDetailLab non-lab-port', denial({ fn: 'runDetailLab', args: { target: 'http://127.0.0.1:8080/', tools: ['nuclei'] } })],
        ['runDetailLab localhost-name', denial({ fn: 'runDetailLab', args: { target: 'http://localhost:3000/', tools: ['nuclei'] } })],
        ['runDetailLab unknown-tool', denial({ fn: 'runDetailLab', args: { target: LAB_TARGET, tools: ['bogus'] } })],
    ];
    for (const [label, invoke] of cases) {
        await assertEquivalent(label, pair, invoke);
    }
    await assertEquivalent('runSimple no-arg-throws', pair, (mod) => modCall(mod, 'runSimple'));
    await assertEquivalent('runTls no-arg-throws', pair, (mod) => modCall(mod, 'runTls'));
    await assertEquivalent('runDetailLab no-arg-throws', pair, (mod) => modCall(mod, 'runDetailLab'));
    await assertEquivalent('runInternal empty-args-throws', pair, (mod) => modCall(mod, 'runInternal', {}));
    await assertEquivalent('runInternal no-arg-throws', pair, (mod) => modCall(mod, 'runInternal'));
});
// ---- AL04 target-lock: 未移行 baseline (NOT equivalence evidence) ----------
test('AL04 target-lock baseline: acquire/release/contention (mjs only, 未移行)', { timeout: 15000 }, async (t) => {
    const targetLockMod = toRecord(await import(new URL('target-lock.mjs', SRC_URL).href));
    assert.equal(typeof modGet(targetLockMod, 'claimTargetLock'), 'function');
    const claimTargetLock = makeClaim(targetLockMod);
    const out = await tmpOut(t, 'securi-al10-lock-');
    const lockDir = join(out, '.target-lock');
    const release1 = await claimTargetLock(out);
    assert.equal((await readdir(lockDir)).length, 1, 'one owner marker after claim');
    await assert.rejects(claimTargetLock(out, { waitMs: 0 }), /待ち時間/, 'contended claim times out');
    release1();
    assert.equal(existsSync(lockDir), false, 'lock dir removed on release');
    release1(); // double release is a no-op (ENOENT swallowed)
    const release2 = await claimTargetLock(out);
    release1(); // stale release callback must not remove the new lock
    assert.equal((await readdir(lockDir)).length, 1, 'new lock survives old release callback');
    await assert.rejects(claimTargetLock(out, { waitMs: 30, pollMs: 5, isAlive: () => true }), /待ち時間/, 'live-owner claim times out after waitMs');
    release2();
    assert.equal(existsSync(lockDir), false);
    comparisons += 1;
});
test('AL04 target-lock baseline: stale/legacy owners (mjs only, 未移行)', { timeout: 15000 }, async (t) => {
    const targetLockMod = toRecord(await import(new URL('target-lock.mjs', SRC_URL).href));
    const claimTargetLock = makeClaim(targetLockMod);
    // Stale unique marker (owner dead) is reclaimed atomically.
    const outA = await tmpOut(t, 'securi-al10-lock-stale-');
    const dirA = join(outA, '.target-lock');
    await mkdir(dirA, { recursive: true });
    const staleName = `owner-123-${'a'.repeat(32)}`;
    await writeFile(join(dirA, staleName), '');
    const releaseA = await claimTargetLock(outA, { isAlive: (pid) => pid !== 123 });
    const namesA = await readdir(dirA);
    assert.equal(namesA.length, 1);
    assert.notEqual(namesA[0], staleName, 'stale marker replaced by fresh owner');
    releaseA();
    // Live unique marker is never reclaimed; claim times out, marker intact.
    const outB = await tmpOut(t, 'securi-al10-lock-live-');
    const dirB = join(outB, '.target-lock');
    await mkdir(dirB, { recursive: true });
    const liveName = `owner-456-${'b'.repeat(32)}`;
    await writeFile(join(dirB, liveName), '');
    await assert.rejects(claimTargetLock(outB, { waitMs: 0, isAlive: () => true }), /待ち時間/);
    assert.deepEqual((await readdir(dirB)).sort(), [liveName], 'live marker untouched');
    // Legacy 'pid' file with a dead pid: refuse with manual-cleanup error.
    const outC = await tmpOut(t, 'securi-al10-lock-legacy-dead-');
    const dirC = join(outC, '.target-lock');
    await mkdir(dirC, { recursive: true });
    await writeFile(join(dirC, 'pid'), '999999\n');
    await assert.rejects(claimTargetLock(outC, { waitMs: 0, isAlive: () => false }), /旧形式/);
    assert.deepEqual((await readdir(dirC)).sort(), ['pid'], 'legacy marker untouched');
    // Legacy 'pid' file with a live pid, and garbage content: treated as
    // held (never removed), so the claim simply times out.
    const outD = await tmpOut(t, 'securi-al10-lock-legacy-live-');
    const dirD = join(outD, '.target-lock');
    await mkdir(dirD, { recursive: true });
    await writeFile(join(dirD, 'pid'), '4242\n');
    await assert.rejects(claimTargetLock(outD, { waitMs: 0, isAlive: () => true }), /待ち時間/);
    const outE = await tmpOut(t, 'securi-al10-lock-legacy-garbage-');
    const dirE = join(outE, '.target-lock');
    await mkdir(dirE, { recursive: true });
    await writeFile(join(dirE, 'pid'), 'not-a-pid\n');
    await assert.rejects(claimTargetLock(outE, { waitMs: 0, isAlive: () => false }), /待ち時間/);
    comparisons += 1;
});
// ---- CODE-3 extension: normalize/common, web-cms-detect, kev --------------
// R20-03: the AL10 harness above covers the former skiplist (probe,
// evaluate, modes, target-lock). The same pair-equivalence idiom is
// extended here to migrated modules with pure, deterministic surfaces:
// normalize/common (severity normalization, finding construction,
// redaction, ordering), web-cms-detect (CMS detection incl. version
// conflict and competing-CMS downgrades), and kev (catalog parsing).
// Each invoke builds fresh inputs because norm() comparison is value-based
// and makeFinding/detect results are frozen objects.
const EXTRA_PAIRS = ['normalize/common', 'web-cms-detect', 'kev', 'normalize/semgrep', 'normalize/zap', 'normalize/wapiti', 'html'];
for (const name of EXTRA_PAIRS) {
    test(`CODE-3 ${name}: runtime export surface identical (.mjs vs .mts)`, async (_t) => {
        assert.equal(existsSync(fileURLToPath(new URL(`${name}.mts`, SRC_URL))), true, `${name}.mts must exist for pair equivalence`);
        const pair = await loadPair(name);
        assert.deepEqual(Object.keys(pair.mts).sort(), Object.keys(pair.mjs).sort(), `${name} export keys`);
        for (const key of Object.keys(pair.mjs)) {
            assert.equal(typeof pair.mts[key], typeof pair.mjs[key], `${name}.${key} typeof`);
        }
        comparisons += 1;
    });
}
test('CODE-3 normalize/common: severity table and known-severity probe', async () => {
    const pair = await loadPair('normalize/common');
    const inputs = ['UNKNOWN', 'High', 'constructor', ' moderate ', 'informational', 'CRITICAL', '', 5, 0, Number.NaN, null, undefined, {}, ['high']];
    await assertEquivalent('normalize/common severity table', pair, (mod) => ({
        result: inputs.map((value) => [modCall(mod, 'isKnownSeverity', value), modCall(mod, 'normalizeSeverity', value), modCall(mod, 'maxSeverity', modCall(mod, 'normalizeSeverity', value), 'low')]),
    }));
});
test('CODE-3 normalize/common: makeFinding is deterministic incl. unknown collapse', async () => {
    const pair = await loadPair('normalize/common');
    await assertEquivalent('normalize/common makeFinding unknown severity/confidence', pair, (mod) => ({
        result: modCall(mod, 'makeFinding', {
            tool: 'nuclei', severity: 'UNKNOWN', category: 'header:csp',
            target: 'http://127.0.0.1:3000/', title: 'Example Finding',
            evidence: 'Authorization: Bearer secret-token-value',
            confidence: 'bogus-confidence', cve: ['CVE-2024-0001'],
        }),
    }));
    await assertEquivalent('normalize/common makeFinding known values', pair, (mod) => ({
        result: modCall(mod, 'makeFinding', {
            tool: 'testssl', severity: 'high', category: 'tls',
            target: 'https://example.test/', title: 'Weak TLS', evidence: 'TLS1.0 offered',
            confidence: '確認済み',
        }),
    }));
});
test('CODE-3 normalize/common: redact/short mask secrets and unterminated PEM', async () => {
    const pair = await loadPair('normalize/common');
    const samples = [
        'Authorization: Bearer abc.def.ghi',
        'Cookie: sid=abc123; theme=dark',
        'password=hunter2 token: xyz',
        '-----BEGIN PRIVATE KEY-----\nMIIsecret\nno-end-marker',
        '-----BEGIN CERTIFICATE-----\nMIIpublic\n-----END CERTIFICATE-----',
        'no secrets here',
        42, null, undefined, { nested: true },
    ];
    await assertEquivalent('normalize/common redact table', pair, (mod) => ({
        result: samples.map((value) => [modCall(mod, 'redact', value), modCall(mod, 'short', value, 40)]),
    }));
});
test('CODE-3 normalize/common: sort/dedupe/summarize/markKev ordering', async () => {
    const pair = await loadPair('normalize/common');
    await assertEquivalent('normalize/common finding pipeline', pair, (mod) => {
        const mk = (severity, title) => modCall(mod, 'makeFinding', {
            tool: 'nuclei', severity, category: 'header:csp',
            target: 'http://127.0.0.1:3000/', title, evidence: 'e',
        });
        const findings = [mk('low', 'Bravo'), mk('critical', 'Alpha'), mk('low', 'Bravo'), mk('info', 'Charlie')];
        const deduped = modCall(mod, 'dedupe', findings);
        return {
            result: {
                sortedTitles: requireArray(modCall(mod, 'sortFindings', findings)).map((f) => unknownProp(f, 'title')),
                dedupedCount: requireArray(deduped).length,
                summary: modCall(mod, 'summarize', deduped),
                kevMarked: requireArray(modCall(mod, 'markKev', deduped, ['CVE-2024-0001'])).map((f) => [unknownProp(f, 'title'), unknownProp(f, 'kev')]),
            },
        };
    });
});
test('CODE-3 normalize/common: classification helpers', async () => {
    const pair = await loadPair('normalize/common');
    const samples = [
        [{ title: 'Missing CSP header', tags: ['header', 'csp'] }],
        [{ title: 'SQL injection in login', extra: 'CWE-89' }],
        [{ title: 'Plain finding' }],
        [{ title: '', tags: [] }],
    ];
    await assertEquivalent('normalize/common classify table', pair, (mod) => ({
        result: samples.map(([input]) => [
            modCall(mod, 'classifyText', input.title),
            modCall(mod, 'classifyParts', input),
            modCall(mod, 'classifyFromCwe', input.extra ?? 'CWE-79'),
        ]),
    }));
});
const cmsGeneratorMeta = (content) => `<meta name="generator" content="${content}">`;
test('CODE-3 web-cms-detect: declared generator plus same-origin assets', async () => {
    const pair = await loadPair('web-cms-detect');
    await assertEquivalent('web-cms-detect wordpress declared+assets', pair, (mod) => ({
        result: modCall(mod, 'detectCmsComponents', {
            html: `<html><head>${cmsGeneratorMeta('WordPress 6.5.2')}</head></html>`,
            pageUrl: 'https://example.com/',
            assetUrls: [
                'https://example.com/wp-content/themes/sample/style.css',
                'https://example.com/wp-includes/js/jquery/jquery.min.js',
            ],
        }),
    }));
});
test('CODE-3 web-cms-detect: asset-only hints stay unversioned', async () => {
    const pair = await loadPair('web-cms-detect');
    await assertEquivalent('web-cms-detect asset-only', pair, (mod) => ({
        result: modCall(mod, 'detectCmsComponents', {
            pageUrl: 'https://example.com/',
            assetUrls: ['https://example.com/wp-content/themes/sample/style.css'],
        }),
    }));
    await assertEquivalent('web-cms-detect empty and non-object inputs', pair, (mod) => ({
        result: [modCall(mod, 'detectCmsComponents', {}), modCall(mod, 'detectCmsComponents', null), modCall(mod, 'detectCmsComponents', 'junk')],
    }));
});
test('CODE-3 web-cms-detect: conflicting declared versions drop confidence and version', async () => {
    const pair = await loadPair('web-cms-detect');
    await assertEquivalent('web-cms-detect version conflict', pair, (mod) => ({
        result: modCall(mod, 'detectCmsComponents', {
            html: `<html><head>${cmsGeneratorMeta('WordPress 6.5.2')}${cmsGeneratorMeta('WordPress 6.6.0')}</head></html>`,
            pageUrl: 'https://example.com/',
            assetUrls: ['https://example.com/wp-content/themes/sample/style.css'],
        }),
    }));
});
test('CODE-3 web-cms-detect: competing CMS products are both downgraded', async () => {
    const pair = await loadPair('web-cms-detect');
    await assertEquivalent('web-cms-detect competing cms', pair, (mod) => ({
        result: modCall(mod, 'detectCmsComponents', {
            html: `<html><head>${cmsGeneratorMeta('WordPress 6.5.2')}${cmsGeneratorMeta('Drupal 10.2.1')}</head></html>`,
            pageUrl: 'https://example.com/',
        }),
    }));
});
test('CODE-3 kev: parseKev normalizes ids and rejects malformed catalogs', async () => {
    const pair = await loadPair('kev');
    const fixture = {
        catalogVersion: '2026.12.01',
        dateReleased: '2026-12-01T00:00:00.000Z',
        count: 2,
        vulnerabilities: [
            { cveID: 'CVE-2021-44228', vendorProject: 'example', product: 'example' },
            { cveID: ' cve-2024-0001 ', vendorProject: 'example', product: 'example' },
            { cveID: 'CVE-2021-44228', vendorProject: 'example', product: 'example' },
        ],
    };
    await assertEquivalent('kev parseKev deduplicates and counts', pair, (mod) => {
        const parsed = modCall(mod, 'parseKev', fixture);
        const parsedRecord = toRecord(parsed);
        return { result: { ...parsedRecord, ids: [...requireArray(parsedRecord['ids'])].sort() } };
    });
    await assertEquivalent('kev parseKev count mismatch', pair, async (mod) => ({
        result: await capture(() => modCall(mod, 'parseKev', { ...fixture, count: 99 })),
    }));
    await assertEquivalent('kev parseKev bad cve id', pair, async (mod) => ({
        result: await capture(() => modCall(mod, 'parseKev', { vulnerabilities: [{ cveID: 'bad' }] })),
    }));
    await assertEquivalent('kev parseKev non-object inputs', pair, async (mod) => ({
        result: await capture(() => modCall(mod, 'parseKev', 'junk')),
    }));
});
// ---- P1SAFE extension (R20-03): policy, normalize/retire, nonpublic ------
// Same pair-equivalence idiom extended to three more migrated modules with
// pure, deterministic surfaces (no IO, no clock, no randomness):
// policy (target classification, URL redaction, mode gate, prospect-text
// lint), normalize/retire (CVE id extraction, dedupe keys, Retire.js
// result conversion incl. the node:path urlByFile lookup), and nonpublic
// (SSRF non-public IPv4 ranges). policy classification depends on
// SECURI_OWN_HOST, which this file pins to example.test above, so both
// sides observe the same own-host set.
const P1SAFE_PAIRS = ['policy', 'normalize/retire', 'nonpublic'];
for (const name of P1SAFE_PAIRS) {
    test(`P1SAFE ${name}: runtime export surface identical (.mjs vs .mts)`, async (_t) => {
        assert.equal(existsSync(fileURLToPath(new URL(`${name}.mts`, SRC_URL))), true, `${name}.mts must exist for pair equivalence`);
        const pair = await loadPair(name);
        assert.deepEqual(Object.keys(pair.mts).sort(), Object.keys(pair.mjs).sort(), `${name} export keys`);
        for (const key of Object.keys(pair.mjs)) {
            assert.equal(typeof pair.mts[key], typeof pair.mjs[key], `${name}.${key} typeof`);
        }
        comparisons += 1;
    });
}
test('P1SAFE policy: classifyTarget covers own/lab/refused incl. credentials and bad ports', async () => {
    const pair = await loadPair('policy');
    const inputs = [
        `https://${OWN_HOST}/`,
        `https://www.${OWN_HOST}/path?q=1`,
        'http://127.0.0.1:3000/',
        'http://localhost:4317/x',
        'https://example.com/',
        `https://${OWN_HOST}.evil.example/`,
        `ftp://${OWN_HOST}/`,
        `https://user:pass@${OWN_HOST}/`,
        `https://${OWN_HOST}:8443/`,
        'http://192.168.1.10:3000/',
        'not a url',
        '',
    ];
    await assertEquivalent('policy classifyTarget table', pair, (mod) => ({
        result: inputs.map((value) => modCall(mod, 'classifyTarget', value)),
    }));
    await assertEquivalent('policy constants and own hosts', pair, (mod) => ({
        result: {
            LOOPBACK_HOSTS: modGet(mod, 'LOOPBACK_HOSTS'),
            LAB_ORIGIN: modGet(mod, 'LAB_ORIGIN'),
            BANNED_PHRASES: [...requireArray(modGet(mod, 'BANNED_PHRASES'))],
            ownHosts: modCall(mod, 'getOwnHosts'),
        },
    }));
});
test('P1SAFE policy: redactUrl strips credentials and query', async () => {
    const pair = await loadPair('policy');
    const inputs = [
        'https://user:secret@example.com/path?token=abc#frag',
        'http://example.com/',
        'not a url',
        '',
        `https://${OWN_HOST}/a/b?x=1`,
    ];
    await assertEquivalent('policy redactUrl table', pair, (mod) => ({
        result: inputs.map((value) => modCall(mod, 'redactUrl', value)),
    }));
});
test('P1SAFE policy: assertModeAllowed gates simple/tls/detail plus unknown modes', async () => {
    const pair = await loadPair('policy');
    await assertEquivalent('policy assertModeAllowed matrix', pair, async (mod) => {
        const targets = {
            own: modCall(mod, 'classifyTarget', `https://${OWN_HOST}/`),
            lab: modCall(mod, 'classifyTarget', 'http://127.0.0.1:3000/'),
            refused: modCall(mod, 'classifyTarget', 'https://example.com/'),
        };
        const result = {};
        for (const [kind, target] of Object.entries(targets)) {
            const inner = {};
            for (const mode of ['simple', 'tls', 'detail', 'detailed', 'bogus']) {
                inner[mode] = await capture(() => modCall(mod, 'assertModeAllowed', mode, target));
            }
            result[kind] = inner;
        }
        return { result };
    });
});
test('P1SAFE policy: lintProspectText flags banned phrases, scores, grades, KEV mentions', async () => {
    const pair = await loadPair('policy');
    const inputs = [
        'この設定は危険です。CVSS 7.5 です。総合 B 等級。',
        '設定を確認しました。要確認の項目があります。',
        'CISA KEV 収載を確認しました',
        '１００点満点で安全を保証します',
        '',
    ];
    await assertEquivalent('policy lintProspectText table', pair, (mod) => ({
        result: inputs.map((value) => modCall(mod, 'lintProspectText', value)),
    }));
});
test('P1SAFE normalize/retire: cveIdsOf accepts string and array CVE fields only', async () => {
    const pair = await loadPair('normalize/retire');
    const inputs = [
        { CVE: 'CVE-2024-0001' },
        { CVE: ['CVE-2024-0001', 'bad-id', 'CVE-2021-44228', 42] },
        { CVE: 'not-a-cve' },
        { summary: 'no cve here' },
        {},
        null,
        'junk',
    ];
    await assertEquivalent('retire cveIdsOf table', pair, (mod) => ({
        result: inputs.map((value) => modCall(mod, 'cveIdsOf', value)),
    }));
});
test('P1SAFE normalize/retire: retireDedupeKey prefers CVE, then githubID, summary, index', async () => {
    const pair = await loadPair('normalize/retire');
    const inputs = [
        { component: 'jquery', version: '1.12.4', cve: ['CVE-2020-11022'], identifiers: { githubID: 'GH-1' }, index: 0 },
        { component: 'jquery', version: '1.12.4', cve: [], identifiers: { githubID: 'GH-1' }, index: 0 },
        { component: 'bootstrap', version: '4.0.0', cve: [], identifiers: { summary: 'XSS summary' }, index: 2 },
        { component: 'lodash', version: '4.17.20', cve: [], identifiers: {}, index: 3 },
        { component: {}, version: null, cve: [], identifiers: null, index: 'x' },
    ];
    await assertEquivalent('retire retireDedupeKey table', pair, (mod) => ({
        result: inputs.map((value) => modCall(mod, 'retireDedupeKey', value)),
    }));
});
test('P1SAFE normalize/retire: normalizeRetire converts detections incl. urlByFile and empty targets', async () => {
    const pair = await loadPair('normalize/retire');
    const report = {
        version: '5.0.0',
        data: [
            {
                file: 'js/lib/jquery.min.js',
                results: [{
                        component: 'jquery', version: '1.12.4', detection: 'filecontent',
                        vulnerabilities: [{
                                identifiers: { CVE: 'CVE-2020-11022', summary: 'XSS in jQuery' },
                                severity: 'medium', below: '3.5.0',
                            }],
                    }],
            },
            {
                file: '/abs/path/bootstrap.js',
                results: [{
                        component: 'bootstrap', version: '4.0.0',
                        vulnerabilities: [
                            { identifiers: { CVE: ['CVE-2019-8331'] }, below: '4.3.1' },
                            { identifiers: { summary: 'end-of-life component' } },
                        ],
                    }],
            },
            { file: '', results: [{ component: 'lodash', vulnerabilities: [{ identifiers: {} }] }] },
        ],
    };
    await assertEquivalent('retire normalizeRetire detected', pair, (mod) => ({
        result: modCall(mod, 'normalizeRetire', report, {
            target: 'https://example.com/',
            urlByFile: { 'js/lib/jquery.min.js': 'https://example.com/js/lib/jquery.min.js' },
        }),
    }));
    await assertEquivalent('retire normalizeRetire empty inputs', pair, (mod) => ({
        result: [modCall(mod, 'normalizeRetire', null), modCall(mod, 'normalizeRetire', {}), modCall(mod, 'normalizeRetire', { data: 'junk' })],
    }));
});
test('P1SAFE nonpublic: ranges and isPublicIPv4 boundary table', async () => {
    const pair = await loadPair('nonpublic');
    await assertEquivalent('nonpublic constants', pair, (mod) => ({
        result: {
            NONPUBLIC_CIDRS: modGet(mod, 'NONPUBLIC_CIDRS'),
            NONPUBLIC_PREFIXES: modGet(mod, 'NONPUBLIC_PREFIXES'),
            NONPUBLIC_SUBNETS: modGet(mod, 'NONPUBLIC_SUBNETS'),
        },
    }));
    const inputs = [
        '8.8.8.8', '1.1.1.1',
        '0.0.0.0', '0.255.255.255', '10.0.0.1', '10.255.255.255', '11.0.0.0',
        '100.63.255.255', '100.64.0.0', '100.127.255.255', '100.128.0.0',
        '127.0.0.1', '169.254.1.1', '172.15.255.255', '172.16.0.1', '172.31.255.255', '172.32.0.0',
        '192.168.0.1', '198.18.0.1', '198.51.100.1', '203.0.113.1',
        '223.255.255.255', '224.0.0.1', '240.0.0.1',
        '999.1.1.1', '1.2.3', '1.2.3.4.5', '01.2.3.4', 'a.b.c.d', '', '::1',
    ];
    await assertEquivalent('nonpublic isPublicIPv4 table', pair, (mod) => ({
        result: inputs.map((value) => modCall(mod, 'isPublicIPv4', value)),
    }));
});
// R20-03: 既存の pair 機構で、I/O を持たない正規化・判定の純粋関数を追加比較する（既存の比較は変えない）。
test('R20-03 normalize/trivy: pickCvssV3, remediationText, trivyDedupeKey tables', async () => {
    const pair = await loadPair('normalize/trivy');
    const cvssInputs = [
        null, 'x', {}, { nvd: { V3Score: 7.5 } }, { redhat: { V3Score: 5 }, nvd: { V3Score: 9.8 } },
        { nvd: { V3Score: 11 } }, { nvd: { V3Score: Number.NaN } }, { nvd: { V3Score: Number.POSITIVE_INFINITY } },
        { ghsa: { V3Score: -1 }, other: { V3Score: 0 } }, { nvd: null }, { other: { V3Score: '5' } },
    ];
    await assertEquivalent('trivy pickCvssV3 table', pair, (mod) => ({
        result: cvssInputs.map((value) => modCall(mod, 'pickCvssV3', value)),
    }));
    const fixedInputs = [undefined, null, '', '>=4.17.19', '1.2.6, 0.2.4', ' >= 2.0 ,3.0', '1.0.0, 2.0.0, 3.0.0', 42];
    await assertEquivalent('trivy remediationText table', pair, (mod) => ({
        result: fixedInputs.map((value) => modCall(mod, 'remediationText', 'lodash', value)),
    }));
    await assertEquivalent('trivy dedupe key table', pair, (mod) => ({
        result: [
            modCall(mod, 'trivyDedupeKey', { pkgName: 'lodash', installedVersion: '4.17.20', vulnerabilityId: 'CVE-2021-23337' }),
            modCall(mod, 'trivyDedupeKey', { pkgName: undefined, installedVersion: null, vulnerabilityId: 7 }),
        ],
    }));
});
test('R20-03 normalize/trivy: normalizeTrivy converts report rows with and without optional fields', async () => {
    const pair = await loadPair('normalize/trivy');
    const report = {
        Results: [
            { Target: 'package-lock.json', Vulnerabilities: [
                    { VulnerabilityID: 'CVE-2021-23337', PkgName: 'lodash', InstalledVersion: '4.17.20', FixedVersion: '>=4.17.21', Severity: 'HIGH', Title: 'Command Injection', CVSS: { nvd: { V3Score: 7.2 } } },
                    { VulnerabilityID: 'GHSA-xxxx-yyyy', PkgName: 'minimist', InstalledVersion: '1.2.5', FixedVersion: '1.2.6, 0.2.4', Description: 'Prototype pollution', CVSS: {} },
                    { VulnerabilityID: 'CVE-2099-1', PkgName: 'x' },
                ] },
            { Target: 'empty' },
            'junk',
        ],
    };
    await assertEquivalent('trivy normalizeTrivy with meta', pair, (mod) => ({
        result: modCall(mod, 'normalizeTrivy', report, { version: '0.50.0', mode: 'simple' }),
    }));
    await assertEquivalent('trivy normalizeTrivy default meta', pair, (mod) => ({
        result: modCall(mod, 'normalizeTrivy', report),
    }));
    await assertEquivalent('trivy normalizeTrivy non-record root', pair, (mod) => ({
        result: modCall(mod, 'normalizeTrivy', null),
    }));
});
test('R20-03 normalize/nikto: niktoErrors and normalizeNikto split FAIL records from findings', async () => {
    const pair = await loadPair('normalize/nikto');
    const reports = [
        { host: '203.0.113.10', port: '443', vulnerabilities: [
                { id: 'FAIL', msg: 'Connection refused' },
                { id: '999103', msg: 'Server leaks inodes via ETags', url: '/' },
                { id: '6', msg: 'X-Frame-Options header is not present.' },
            ] },
        { host: 'example.test', port: 80, vulnerabilities: [{ id: 'FAIL' }] },
        { host: 'no-vulns' },
        'junk',
        null,
    ];
    await assertEquivalent('nikto niktoErrors table', pair, (mod) => ({
        result: modCall(mod, 'niktoErrors', reports),
    }));
    await assertEquivalent('nikto normalizeNikto with target meta', pair, (mod) => ({
        result: modCall(mod, 'normalizeNikto', reports, { mode: 'simple', version: '2.5.0', target: 'https://example.test' }),
    }));
    await assertEquivalent('nikto invalid root', pair, (mod) => ({
        result: [modCall(mod, 'niktoErrors', null), modCall(mod, 'normalizeNikto', 'x', { mode: 'simple', version: '2.5.0' })],
    }));
});
test('R20-03 web-mode-policy: selectModeChecks keeps all checks outside simple mode', async () => {
    const pair = await loadPair('web-mode-policy');
    const checks = [
        { id: 'hsts', category: 'headers', scoreable: true },
        { id: 'dkim-2', category: 'mail', scoreable: false },
        { id: 'tls-protocols', category: 'tls' },
        { id: 'unknown-x', category: 'tls', scoreable: false },
        { id: 'unknown-y', category: 'misc' },
        null,
        undefined,
    ];
    await assertEquivalent('web-mode-policy simple selection', pair, (mod) => ({
        result: modCall(mod, 'selectModeChecks', checks, 'simple'),
    }));
    await assertEquivalent('web-mode-policy detailed passthrough', pair, (mod) => ({
        result: modCall(mod, 'selectModeChecks', checks, 'detailed'),
    }));
});
// ---- R20-03 invoke comparison: normalize/semgrep, normalize/zap,
// ---- normalize/wapiti, html ---------------------------------------------
// EXTRA_PAIRS above already compares the export surface of these four
// modules; the tests below add the invoke comparison in the same
// loadPair + assertEquivalent idiom. Each invoke builds fresh inputs
// (factories are called inside the invoke) because makeFinding results
// are frozen and norm() comparison is value-based. Pure conversions
// only: no tool execution, no I/O, no clock.
test('CODE-3 normalize/semgrep: normalizeSemgrep maps severities, metadata and scan errors', async () => {
    const pair = await loadPair('normalize/semgrep');
    const meta = { mode: 'detail', version: '1.100.0', target: 'https://example.test/' };
    const makeReport = () => ({
        results: [
            {
                check_id: 'lab/no-eval',
                path: 'src/app.ts',
                start: { line: 12, column: 1 },
                end: { line: 12, column: 9 },
                extra: {
                    message: 'avoid eval', severity: 'ERROR',
                    metadata: { cwe: ['CWE-79: Improper Neutralization'], owasp: ['A03:2021 Injection'] },
                },
            },
            {
                check_id: 'lab/sql',
                path: './src/db.ts',
                start: { line: 0, column: 1 },
                end: { line: 7, column: 2 },
                extra: { message: 'raw query', severity: 'WARNING', metadata: { cwe: '89' } },
            },
            {
                check_id: 'lab/info',
                extra: { message: 'note', severity: 'INFO' },
            },
            { check_id: '  ', path: 'src/skip.ts', extra: { message: 'skip', severity: 'ERROR' } },
            {
                check_id: 'lab/unknown-sev',
                path: 'src/x.ts',
                start: { line: 3 },
                extra: { message: 'mystery', severity: 'CRITICAL' },
            },
        ],
        errors: ['boom', { message: 'scan hiccup' }, null],
    });
    await assertEquivalent('semgrep normalizeSemgrep detected+errors', pair, (mod) => ({
        result: modCall(mod, 'normalizeSemgrep', makeReport(), meta),
    }));
    await assertEquivalent('semgrep normalizeSemgrep empty report', pair, (mod) => ({
        result: modCall(mod, 'normalizeSemgrep', { results: [], errors: [] }, meta),
    }));
    await assertEquivalent('semgrep normalizeSemgrep malformed reports', pair, (mod) => ({
        result: [
            modCall(mod, 'normalizeSemgrep', null, meta),
            modCall(mod, 'normalizeSemgrep', { results: 'junk', errors: [{ detail: 'bad shape' }] }, meta),
            modCall(mod, 'normalizeSemgrep', 'junk'),
        ],
    }));
    await assertEquivalent('semgrep normalizeSemgrep prefixed version and no meta', pair, (mod) => ({
        result: [
            modCall(mod, 'normalizeSemgrep', makeReport(), { ...meta, version: 'semgrep 1.100.0' }),
            modCall(mod, 'normalizeSemgrep', makeReport()),
        ],
    }));
});
test('CODE-3 normalize/zap: normalizeZap maps risk/confidence, instances and HTML solution', async () => {
    const pair = await loadPair('normalize/zap');
    const meta = { mode: 'detail', version: '2.17.1', target: 'https://example.test/' };
    const makeReport = () => ({
        '@version': '2.17.1',
        site: [{
                '@name': 'https://example.test',
                alerts: [
                    {
                        name: 'Cross Site Scripting (Reflected)', riskcode: '3', confidence: '2', count: '2', cweid: '79',
                        solution: '<p>Encode &amp; escape <b>output</b>.</p>',
                        instances: [
                            { uri: 'https://example.test/search?q=x', param: 'q', evidence: '<script>' },
                            { uri: 'https://example.test/search?q=y', evidence: 'second' },
                        ],
                    },
                    { name: 'False Positive Alert', riskcode: '3', confidence: '0', instances: [{ uri: 'https://example.test/fp' }] },
                    {
                        name: 'Content Security Policy (CSP) Header Not Set', riskcode: '1', confidence: '4',
                        instances: [],
                    },
                    { alert: 'Cookie No HttpOnly Flag', riskcode: '9', confidence: '9' },
                ],
            }, 'junk'],
    });
    await assertEquivalent('zap normalizeZap detected', pair, (mod) => ({
        result: modCall(mod, 'normalizeZap', makeReport(), meta),
    }));
    await assertEquivalent('zap normalizeZap version falls back to meta', pair, (mod) => {
        const report = makeReport();
        delete report['@version'];
        return { result: modCall(mod, 'normalizeZap', report, meta) };
    });
    await assertEquivalent('zap normalizeZap malformed reports', pair, (mod) => ({
        result: [modCall(mod, 'normalizeZap', null, meta), modCall(mod, 'normalizeZap', {}, meta), modCall(mod, 'normalizeZap', { site: 'junk' }, meta)],
    }));
});
test('CODE-3 normalize/wapiti: normalizeWapiti maps levels, evidence and classifications', async () => {
    const pair = await loadPair('normalize/wapiti');
    const meta = { mode: 'detail', version: '3.2.3', target: 'https://example.test/' };
    const makeReport = () => ({
        infos: { target: 'https://example.test/app/', version: 'Wapiti 3.2.3' },
        classifications: {
            'SQL Injection': { sol: 'Use parameterized queries.' },
        },
        vulnerabilities: {
            'SQL Injection': [
                {
                    module: 'sql', info: 'SQL injection possible', level: 4, path: '/search',
                    parameter: 'q', http_request: 'GET /search?q=x HTTP/1.1\r\nHost: example.test\r\nCookie: sid=secret',
                },
                {
                    module: 'sql', info: 'second hit', level: '3', path: '/item', http_request: '',
                },
            ],
            'Content Security Policy Configuration': [
                { module: 'headers', info: 'CSP is not set', level: 1, path: '', http_request: 'GET / HTTP/1.1' },
            ],
            'Odd Level': [
                { module: 'misc', info: 'odd', level: 9, path: '/odd' },
            ],
            'Not A List': 'junk',
        },
        anomalies: {
            'Internal Server Error': [{ info: 'boom', level: 0, path: '/err' }],
        },
    });
    await assertEquivalent('wapiti normalizeWapiti detected', pair, (mod) => ({
        result: modCall(mod, 'normalizeWapiti', makeReport(), meta),
    }));
    await assertEquivalent('wapiti normalizeWapiti meta fallback target/version', pair, (mod) => ({
        result: modCall(mod, 'normalizeWapiti', { vulnerabilities: { 'Plain Check': [{ module: 'm', info: 'i', level: 2, path: '/p', http_request: 'GET /p HTTP/1.1' }] } }, meta),
    }));
    await assertEquivalent('wapiti normalizeWapiti malformed reports', pair, (mod) => ({
        result: [
            modCall(mod, 'normalizeWapiti', null, meta),
            modCall(mod, 'normalizeWapiti', { vulnerabilities: 'junk' }, meta),
            modCall(mod, 'normalizeWapiti', 'junk', meta),
        ],
    }));
});
test('CODE-3 html: scanHtml classifies scripts, mixed content and inline scripts', async () => {
    const pair = await loadPair('html');
    const makeHtml = () => [
        '<script src="/assets/app.js"></script>',
        '<script src="https://cdn.example.net/lib.js?id=1&amp;x=2" integrity="sha384-abc" crossorigin="anonymous"></script>',
        '<link rel="modulepreload" href="/assets/app.mjs">',
        '<link rel="preload" as="script" href="https://cdn.example.net/pre.js" integrity="sha384-x" crossorigin>',
        '<link rel="icon" href="/favicon.ico">',
        '<script type="application/ld+json">{"@context":"https://example.test/"}</script>',
        '<script>console.log("inline")</script>',
        '<img src="http://legacy.example/a.png" srcset="/a-2x.png 2x, http://legacy.example/a-3x.png 3x">',
        '<object data="http://legacy.example/movie.swf"></object>',
        '<!-- <script src="https://cdn.example.net/commented.js"></script> -->',
    ].join('');
    await assertEquivalent('html scanHtml representative page', pair, (mod) => ({
        result: modCall(mod, 'scanHtml', makeHtml(), OWN_TARGET),
    }));
    await assertEquivalent('html scanHtml base href overrides relative resolution', pair, (mod) => ({
        result: modCall(mod, 'scanHtml', '<base href="https://cdn.example.net/assets/"><script src="app.js"></script><img src="http://legacy.example/b.png">', OWN_TARGET),
    }));
    await assertEquivalent('html scanHtml non-string and empty inputs', pair, (mod) => ({
        result: [
            modCall(mod, 'scanHtml', null, OWN_TARGET),
            modCall(mod, 'scanHtml', undefined, OWN_TARGET),
            modCall(mod, 'scanHtml', 42, OWN_TARGET),
            modCall(mod, 'scanHtml', '', OWN_TARGET),
        ],
    }));
    await assertEquivalent('html scanHtml invalid base URL throws identically', pair, (mod) => ({
        result: modCall(mod, 'scanHtml', '<script src="/x.js"></script>', 'not a url'),
    }));
});
// ---- R20-03 extension 2: normalize/nuclei, normalize/testssl,
// ---- web-finding-dedup, web-finding-normalize, web-wp-detect, own-host --
// Same pair-equivalence idiom for the remaining pure modules under
// src/normalize/ (nuclei, testssl -- completing that directory) and pure
// helpers under src/. Skipped: the src/normalize barrel (re-exports the
// submodules above, adds no new surface), web-eol / web-reputation /
// web-advisories (clock defaults or async evidence collection), and any
// module performing I/O, network, tool execution or env mutation beyond
// the pinned SECURI_OWN_HOST read in own-host. Each invoke builds fresh
// inputs because convertFinding results are frozen.
const R20B_PAIRS = ['normalize/nuclei', 'normalize/testssl', 'web-finding-dedup', 'web-finding-normalize', 'web-wp-detect', 'own-host'];
for (const name of R20B_PAIRS) {
    test(`R20-03 ${name}: runtime export surface identical (.mjs vs .mts)`, async (_t) => {
        assert.equal(existsSync(fileURLToPath(new URL(`${name}.mts`, SRC_URL))), true, `${name}.mts must exist for pair equivalence`);
        const pair = await loadPair(name);
        assert.deepEqual(Object.keys(pair.mts).sort(), Object.keys(pair.mjs).sort(), `${name} export keys`);
        for (const key of Object.keys(pair.mjs)) {
            assert.equal(typeof pair.mts[key], typeof pair.mjs[key], `${name}.${key} typeof`);
        }
        comparisons += 1;
    });
}
test('R20-03 normalize/nuclei: normalizeNuclei maps JSONL rows, CVE/CVSS and detection tags', async () => {
    const pair = await loadPair('normalize/nuclei');
    const meta = { mode: 'detail', version: 'nuclei 3.11.1', target: 'https://example.test/' };
    const makeJsonl = () => [
        JSON.stringify({
            'template-id': 'cve-2021-44228', 'matcher-name': 'word',
            info: {
                name: 'Log4Shell Remote Code Execution', severity: 'high', tags: ['cve', 'xss'],
                classification: { 'cve-id': ['cve-2021-44228', 'bad-id'], 'cvss-score': 10 },
                remediation: 'Upgrade Log4j to 2.17.0 or later.',
            },
            'matched-at': 'https://example.test/search?q=x',
            'extracted-results': ['hit-1', 'hit-2'],
        }),
        JSON.stringify({
            'template-id': 'tech-detect', 'matcher-name': 'techword',
            info: { name: 'Nginx Version', severity: 'info', tags: ['tech', 'xss'] },
            url: 'https://example.test/',
        }),
        JSON.stringify({
            'template-id': 'missing-csp',
            info: { name: 'Missing Content-Security-Policy Header', severity: 'low', tags: ['header', 'csp'] },
            'matched-at': 'https://example.test/',
        }),
    ].join('\n');
    await assertEquivalent('nuclei normalizeNuclei representative rows', pair, (mod) => ({
        result: modCall(mod, 'normalizeNuclei', makeJsonl(), meta),
    }));
    await assertEquivalent('nuclei normalizeNuclei version without prefix', pair, (mod) => ({
        result: modCall(mod, 'normalizeNuclei', makeJsonl(), { ...meta, version: '3.11.1' }),
    }));
    await assertEquivalent('nuclei normalizeNuclei empty inputs', pair, (mod) => ({
        result: [modCall(mod, 'normalizeNuclei', '', meta), modCall(mod, 'normalizeNuclei', '\n\n', meta)],
    }));
});
test('R20-03 normalize/nuclei: broken lines throw in normalizeNuclei but are counted by readNucleiFindings', async () => {
    const pair = await loadPair('normalize/nuclei');
    const meta = { mode: 'detail', version: 'nuclei 3.11.1' };
    const goodLine = JSON.stringify({ 'template-id': 'a', info: { name: 'A', severity: 'info' }, 'matched-at': 'https://example.test/' });
    await assertEquivalent('nuclei normalizeNuclei broken JSON line', pair, (mod) => ({
        result: modCall(mod, 'normalizeNuclei', `${goodLine}\n{"broken`, meta),
    }));
    await assertEquivalent('nuclei normalizeNuclei non-record line', pair, (mod) => ({
        result: modCall(mod, 'normalizeNuclei', '42', meta),
    }));
    await assertEquivalent('nuclei normalizeNuclei non-record info', pair, (mod) => ({
        result: modCall(mod, 'normalizeNuclei', '{"info":"junk"}', meta),
    }));
    await assertEquivalent('nuclei normalizeNuclei null text', pair, (mod) => ({
        result: modCall(mod, 'normalizeNuclei', null, meta),
    }));
    await assertEquivalent('nuclei readNucleiFindings counts rejected lines', pair, (mod) => ({
        result: modCall(mod, 'readNucleiFindings', `${goodLine}\n{"broken\n42\n\n${goodLine}`, meta),
    }));
    await assertEquivalent('nuclei readNucleiFindings empty input', pair, (mod) => ({
        result: modCall(mod, 'readNucleiFindings', '', meta),
    }));
});
test('R20-03 normalize/testssl: isLocalWarning and testsslScanStatus tables', async () => {
    const pair = await loadPair('normalize/testssl');
    const localInputs = [
        { id: 'engine_problem' }, { id: 'cmdline_fast_depreciation' }, { id: 'clientProblem2' },
        { id: 'old_fart' }, { id: 'hostname_problem' }, { id: 'cipher_order' },
        { id: '' }, {}, null, 'junk', { id: 42 },
    ];
    await assertEquivalent('testssl isLocalWarning table', pair, (mod) => ({
        result: localInputs.map((value) => modCall(mod, 'isLocalWarning', value)),
    }));
    const completed = [
        { id: 'BEAST', severity: 'HIGH', finding: 'Vulnerable to BEAST', cve: 'CVE-2011-3389' },
        { id: 'cipher_order', severity: 'WARN', finding: 'no server order configured' },
        { id: 'engine_problem', severity: 'WARN', finding: 'local engine problem' },
        { id: 'scanTime', severity: 'INFO', finding: '23' },
    ];
    const interrupted = [
        { id: 'scanProblem', severity: 'FATAL', finding: "Can't connect to host" },
        { id: 'scanTime', severity: 'INFO', finding: 'Scan interrupted' },
    ];
    const statusInputs = [completed, interrupted, [{ id: 'cipher_order', severity: 'WARN', finding: 'x' }], [], undefined, null, 'x'];
    await assertEquivalent('testssl testsslScanStatus table', pair, (mod) => ({
        result: statusInputs.map((value) => modCall(mod, 'testsslScanStatus', value)),
    }));
});
test('R20-03 normalize/testssl: normalizeTestssl converts findings and aggregates scan status', async () => {
    const pair = await loadPair('normalize/testssl');
    const meta = { mode: 'tls', version: 'testssl.sh 3.3dev', target: 'https://example.test/' };
    const makeEntries = () => [
        { id: 'BEAST', severity: 'HIGH', finding: 'Vulnerable to BEAST', cve: 'CVE-2011-3389 CVE-2016-0703' },
        { id: 'cipher_order', severity: 'WARN', finding: 'no server order configured' },
        { id: 'TLS1', severity: 'WARN', finding: 'TLS downgraded to STARTTLS plaintext' },
        { id: 'engine_problem', severity: 'WARN', finding: 'local engine problem' },
        { id: 'scanTime', severity: 'INFO', finding: '23' },
    ];
    await assertEquivalent('testssl normalizeTestssl completed with meta', pair, (mod) => ({
        result: modCall(mod, 'normalizeTestssl', makeEntries(), meta),
    }));
    await assertEquivalent('testssl normalizeTestssl default meta and prefixed version', pair, (mod) => ({
        result: [
            modCall(mod, 'normalizeTestssl', makeEntries()),
            modCall(mod, 'normalizeTestssl', makeEntries(), { ...meta, version: '3.3dev' }),
        ],
    }));
    await assertEquivalent('testssl normalizeTestssl interrupted and unknown severity', pair, (mod) => ({
        result: [
            modCall(mod, 'normalizeTestssl', [
                { id: 'scanProblem', severity: 'FATAL', finding: "Can't connect to host" },
                { id: 'scanTime', severity: 'INFO', finding: 'Scan interrupted' },
            ], meta),
            modCall(mod, 'normalizeTestssl', [
                { id: 'cipher_order', severity: 'WARN', finding: 'x' },
                { id: 'unknown_severity', severity: 'new', finding: 'x' },
                null,
            ], meta),
        ],
    }));
    await assertEquivalent('testssl normalizeTestssl empty and non-array inputs', pair, (mod) => ({
        result: [modCall(mod, 'normalizeTestssl', [], meta), modCall(mod, 'normalizeTestssl', null, meta), modCall(mod, 'normalizeTestssl', 'junk', meta)],
    }));
});
test('R20-03 web-finding-dedup: url/severity/location/cve helper tables', async () => {
    const pair = await loadPair('web-finding-dedup');
    const urlInputs = [
        'https://Example.com:443/app/?b=2&a=1#frag',
        'http://example.com:80/a/?b=2&a=1',
        'https://example.com/',
        'https://example.com:8443/a/',
        'https://user:secret@example.com/login?password=x&next=%2Fhome',
        'not a url?b=2&a=1&token=x',
        '',
        '  https://example.com/a///  ',
    ];
    await assertEquivalent('dedup normalizeUrl table', pair, (mod) => ({
        result: urlInputs.map((value) => modCall(mod, 'normalizeUrl', value)),
    }));
    const keyInputs = ['password', 'api_key', 'next', 'session_id', '', ' TOKEN ', 'refresh_token'];
    await assertEquivalent('dedup isSensitiveQueryKey table', pair, (mod) => ({
        result: keyInputs.map((value) => modCall(mod, 'isSensitiveQueryKey', value)),
    }));
    const severityInputs = ['critical', 'HIGH', 'moderate', 'informational', 'なし', 'banana', '', undefined, 9.8, 7, 4, 0.5, 0, -1, Number.NaN, Number.POSITIVE_INFINITY];
    await assertEquivalent('dedup normalizeSeverity table', pair, (mod) => ({
        result: severityInputs.map((value) => modCall(mod, 'normalizeSeverity', value)),
    }));
    await assertEquivalent('dedup severityRank and text helpers table', pair, (mod) => ({
        result: {
            ranks: ['critical', 'high', 'medium', 'low', 'info', 'none', 'unknown', 'bogus'].map((value) => modCall(mod, 'severityRank', value)),
            locations: [undefined, '  Form   INPUT ', '', 'x'.repeat(200)].map((value) => modCall(mod, 'summarizeLocation', value)),
            cves: [undefined, ' cve-2021-44228 ', 'bad', ''].map((value) => modCall(mod, 'normalizeCve', value)),
        },
    }));
});
test('R20-03 web-finding-dedup: deduplicateFindings merges by CVE/location and flags conflicts', async () => {
    const pair = await loadPair('web-finding-dedup');
    const makeFindings = () => [
        {
            targetUrl: 'https://Example.com:443/app/?b=2&a=1#frag', tool: 'zap',
            cve: 'cve-2021-44228', severity: 'high', evidence: 'payload confirmed',
            confidence: 0.8, checkId: 'LOG4SHELL',
        },
        {
            targetUrl: 'https://example.com/app?a=1&b=2', tool: 'nuclei',
            cve: 'CVE-2021-44228', severity: 'high', confidence: 0.95, checkId: 'log4shell',
        },
        {
            targetUrl: 'https://example.com/search/', checkId: 'XSS-001', location: '  form   input ',
            tool: 'zap', severity: 'medium', confidence: 0.5,
        },
        {
            targetUrl: 'https://example.com/search#top', itemId: 'xss-001', location: 'form input',
            tool: 'nuclei', severity: 'low', confidence: '80%',
        },
    ];
    await assertEquivalent('dedup deduplicateFindings merge and conflict', pair, (mod) => ({
        result: modCall(mod, 'deduplicateFindings', makeFindings()),
    }));
    await assertEquivalent('dedup deduplicateFindings empty input', pair, (mod) => ({
        result: modCall(mod, 'deduplicateFindings', []),
    }));
    await assertEquivalent('dedup helpers reject non-string/non-iterable inputs identically', pair, async (mod) => ({
        result: [
            await capture(() => modCall(mod, 'normalizeUrl', 42)),
            await capture(() => modCall(mod, 'isSensitiveQueryKey', 42)),
            await capture(() => modCall(mod, 'deduplicateFindings', null)),
        ],
    }));
});
test('R20-03 web-finding-normalize: convertFinding maps legacy findings incl. pending severities', async () => {
    const pair = await loadPair('web-finding-normalize');
    const base = (over = {}) => ({
        id: 'abc123def456', tool: 'zap', source: 'zap 2.14.0', mode: 'passive', category: 'xss',
        title: 'Cross Site Scripting (Reflected)', severity: 'high',
        target: 'https://example.com/search?q=test',
        evidence: '[param: q] reflection confirmed', confidence: '推定',
        cve: [], cvss: null, kev: false, remediation: 'Escape input values',
        dedupe_key: 'xss|/search|q', sources: ['zap'],
        ...over,
    });
    await assertEquivalent('web-finding-normalize constants', pair, (mod) => ({
        result: {
            FINDING_CLASSIFICATIONS: modGet(mod, 'FINDING_CLASSIFICATIONS'),
            WEB_FINDING_SEVERITIES: modGet(mod, 'WEB_FINDING_SEVERITIES'),
        },
    }));
    await assertEquivalent('web-finding-normalize convertFinding full material', pair, (mod) => ({
        result: modCall(mod, 'convertFinding', base({
            cve: ['cve-2026-12345'], cwe: ['CWE-79'], cvss: 6.1,
            references: ['https://owasp.org/www-community/attacks/xss/'],
            fixedVersion: '2.4.1', scannedAt: '2026-12-13T09:00:00+09:00',
            classification: '確認された脆弱性',
        })),
    }));
    await assertEquivalent('web-finding-normalize convertFinding severity aliases and pending', pair, (mod) => ({
        result: [
            modCall(mod, 'convertFinding', base({ severity: 'moderate' })),
            modCall(mod, 'convertFinding', base({ severity: 9.8 })),
            modCall(mod, 'convertFinding', base({ severity: 'WARN' })),
            modCall(mod, 'convertFinding', base({ severity: 'high', evidence: '' })),
            modCall(mod, 'convertFinding', base({ severity: undefined })),
            modCall(mod, 'convertFinding', base({ cwe: '不明な値' })),
        ],
    }));
});
test('R20-03 web-finding-normalize: convertFindings order is input-independent and compare is antisymmetric', async () => {
    const pair = await loadPair('web-finding-normalize');
    const make = (over = {}) => ({
        tool: 'nuclei', source: 'nuclei 3.11.1', mode: 'detail', category: 'tls',
        title: 'Weak TLS', severity: 'low', target: 'https://example.test/',
        evidence: 'TLS1.0 offered', confidence: '確認済み', cve: [], cvss: null, kev: false,
        ...over,
    });
    const makeInputs = () => [
        make({ title: 'Weak TLS', severity: 'low' }),
        make({ title: 'Critical RCE', severity: 'critical', cve: ['CVE-2021-44228'] }),
        make({ title: 'Unknown Sev', severity: 'banana' }),
    ];
    await assertEquivalent('web-finding-normalize convertFindings deterministic order', pair, (mod) => {
        const forward = modCall(mod, 'convertFindings', makeInputs());
        const reversed = modCall(mod, 'convertFindings', makeInputs().reverse());
        return { result: { forward, reversed } };
    });
    await assertEquivalent('web-finding-normalize compareCommonFindings signs', pair, (mod) => {
        const high = modCall(mod, 'convertFinding', make({ title: 'Critical RCE', severity: 'critical' }));
        const low = modCall(mod, 'convertFinding', make({ title: 'Weak TLS', severity: 'low' }));
        const same = modCall(mod, 'convertFinding', make({ title: 'Critical RCE', severity: 'critical' }));
        return {
            result: [
                modCall(mod, 'compareCommonFindings', high, low),
                modCall(mod, 'compareCommonFindings', low, high),
                modCall(mod, 'compareCommonFindings', high, same),
            ],
        };
    });
    await assertEquivalent('web-finding-normalize converters reject null identically', pair, async (mod) => ({
        result: [
            await capture(() => modCall(mod, 'convertFinding', null)),
            await capture(() => modCall(mod, 'convertFindings', null)),
            await capture(() => modCall(mod, 'compareCommonFindings', null, null)),
        ],
    }));
});
test('R20-03 web-wp-detect: detectWordPress covers generator, assets, unrelated and empty inputs', async () => {
    const pair = await loadPair('web-wp-detect');
    const makeDetected = () => ({
        html: [
            '<html><head>',
            '<meta name="generator" content="WordPress 6.5.2" />',
            '<link rel="stylesheet" href="https://example.com/wp-content/themes/my-theme/style.css?ver=1.4.0" />',
            '</head><body>',
            '<script src="https://example.com/wp-includes/js/jquery/jquery.min.js?ver=3.7.1"></script>',
            '</body></html>',
        ].join(''),
    });
    await assertEquivalent('web-wp-detect detected with versions', pair, (mod) => ({
        result: modCall(mod, 'detectWordPress', makeDetected()),
    }));
    await assertEquivalent('web-wp-detect asset-only hints stay unversioned', pair, (mod) => ({
        result: modCall(mod, 'detectWordPress', {
            html: '<script src="/wp-includes/js/dist/hooks.min.js"></script>',
            assetUrls: ['https://example.com/wp-content/plugins/akismet/akismet.js'],
        }),
    }));
    await assertEquivalent('web-wp-detect unrelated and empty inputs', pair, (mod) => ({
        result: [
            modCall(mod, 'detectWordPress', {
                html: '<html><head><title>Plain page</title></head><body><script src="https://example.com/_next/static/chunks/main.js"></script></body></html>',
                headers: { 'content-type': 'text/html; charset=utf-8' },
                assetUrls: ['https://example.com/_next/static/chunks/main.js'],
            }),
            modCall(mod, 'detectWordPress', {}),
            modCall(mod, 'detectWordPress', { html: '', headers: {}, assetUrls: [] }),
        ],
    }));
    await assertEquivalent('web-wp-detect missing input throws identically', pair, async (mod) => ({
        result: [
            await capture(() => modCall(mod, 'detectWordPress')),
            await capture(() => modCall(mod, 'detectWordPress', null)),
        ],
    }));
});
test('R20-03 own-host: getters derive from the pinned SECURI_OWN_HOST', async () => {
    const pair = await loadPair('own-host');
    await assertEquivalent('own-host getters', pair, (mod) => ({
        result: {
            host: modCall(mod, 'getOwnHost'),
            wwwHost: modCall(mod, 'getOwnWwwHost'),
            origin: modCall(mod, 'getOwnOrigin'),
            target: modCall(mod, 'getOwnTarget'),
            expectedHost: OWN_HOST,
        },
    }));
});
// ---- R20-03 extension 3: web-eol, web-reputation, web-advisories,
// ---- web-data-freshness, web-finding-lifecycle, web-history-sink --------
// Previously skipped for clock defaults / async evidence. Every function
// below takes its judgment time explicitly (a `now` Date or epoch-ms
// argument, or collectedAt/attemptedAt data fields), so passing a fixed
// `now` makes each call purely deterministic; no default-`now` call site
// is exercised. Skipped: web-advisories.collectScriptEvidence's fetched
// path (it budgets with performance.now() and calls a caller transport;
// only its throw / no-fetch summary paths, which return before any fetch,
// are paired here). web-history-sink is exercised only through its pure
// helpers and an in-memory injected appendLine -- no filesystem sink is
// constructed. Each invoke builds fresh inputs (results are frozen, and
// web-advisories caches prepared catalogs by object identity).
const R20C_PAIRS = [
    'web-eol',
    'web-reputation',
    'web-advisories',
    'web-data-freshness',
    'web-finding-lifecycle',
    'web-history-sink',
];
for (const name of R20C_PAIRS) {
    test(`R20-03 ${name}: runtime export surface identical (.mjs vs .mts)`, async (_t) => {
        assert.equal(existsSync(fileURLToPath(new URL(`${name}.mts`, SRC_URL))), true, `${name}.mts must exist for pair equivalence`);
        const pair = await loadPair(name);
        assert.deepEqual(Object.keys(pair.mts).sort(), Object.keys(pair.mjs).sort(), `${name} export keys`);
        for (const key of Object.keys(pair.mjs)) {
            assert.equal(typeof pair.mts[key], typeof pair.mjs[key], `${name}.${key} typeof`);
        }
        comparisons += 1;
    });
}
test('R20-03 web-eol: projectLifecycle/prepareLifecycle incl. malformed projections', async () => {
    const pair = await loadPair('web-eol');
    const makeRaw = () => ({
        generated_at: '2026-12-01T00:00:00Z',
        result: {
            name: 'vue',
            releases: [
                { name: '2', isEol: false, isEoas: true },
                { name: '2.7', isEol: true, isEoas: true, eolFrom: '2023-12-31' },
                { name: '3.5', isEol: false, isEoas: true, links: ['discard-this'] },
                { name: 'bad cycle!', isEol: true, isEoas: false },
                'not-a-record',
            ],
        },
    });
    await assertEquivalent('eol projectLifecycle representative', pair, (mod) => ({
        result: modCall(mod, 'projectLifecycle', makeRaw(), 'a'.repeat(64)),
    }));
    await assertEquivalent('eol project+prepare round trip and freeze', pair, async (mod) => {
        const snapshot = modCall(mod, 'projectLifecycle', makeRaw(), 'a'.repeat(64));
        return {
            result: {
                prepared: modCall(mod, 'prepareLifecycle', [snapshot]),
                frozen: Object.isFrozen(unknownProp(requireArray(modCall(mod, 'prepareLifecycle', [snapshot]))[0], 'releases')),
                duplicate: await capture(() => modCall(mod, 'prepareLifecycle', [{
                        ...requireObject(snapshot),
                        releases: [requireArray(unknownProp(snapshot, 'releases'))[0], requireArray(unknownProp(snapshot, 'releases'))[0]],
                    }])),
            },
        };
    });
    await assertEquivalent('eol projectLifecycle rejects bad digest/date/product', pair, async (mod) => ({
        result: [
            await capture(() => modCall(mod, 'projectLifecycle', makeRaw(), 'not-a-digest')),
            await capture(() => modCall(mod, 'projectLifecycle', { result: { name: 'vue', releases: [] } }, 'a'.repeat(64))),
            await capture(() => modCall(mod, 'projectLifecycle', { generated_at: '2026-12-01T00:00:00Z', result: { name: 'angular', releases: [] } }, 'a'.repeat(64))),
            await capture(() => modCall(mod, 'projectLifecycle', null, 'a'.repeat(64))),
            await capture(() => modCall(mod, 'prepareLifecycle', 'not-an-array')),
            await capture(() => modCall(mod, 'prepareLifecycle', [])),
        ],
    }));
});
test('R20-03 web-eol: inspectLifecycle with explicit now (review/stale/unmatched/distributor)', async () => {
    const pair = await loadPair('web-eol');
    const makeSnapshot = (mod) => modCall(mod, 'projectLifecycle', {
        generated_at: '2026-12-01T00:00:00Z',
        result: {
            name: 'vue',
            releases: [
                { name: '2.7', isEol: true, isEoas: true, eolFrom: '2023-12-31' },
                { name: '3.5', isEol: false, isEoas: true },
            ],
        },
    }, 'a'.repeat(64));
    const NOW_E = new Date('2026-12-12T00:00:00Z');
    await assertEquivalent('eol inspectLifecycle explicit-now table', pair, (mod) => {
        const snapshot = makeSnapshot(mod);
        const dated = {
            ...requireObject(snapshot),
            releases: [{ ...requireObject(requireArray(unknownProp(snapshot, 'releases'))[1]), securityEndedOn: '2026-12-11' }],
        };
        return {
            result: [
                modCall(mod, 'inspectLifecycle', [{ name: 'vue', version: '2.7.16' }, { name: 'vue', version: '3.5.47' }], [snapshot], NOW_E),
                modCall(mod, 'inspectLifecycle', [{ name: 'vue', version: '2.7.16', method: 'filecontent' }], [snapshot], NOW_E),
                modCall(mod, 'inspectLifecycle', [{ name: 'vue', version: '2.7.16' }], [snapshot], new Date('2027-02-12T00:00:00Z')),
                modCall(mod, 'inspectLifecycle', [{ name: 'vue', version: '2.7.16-rc.1' }, { name: 'vue', version: '9.0.0' }], [snapshot], NOW_E),
                modCall(mod, 'inspectLifecycle', [{ name: 'vue', version: '2.7.16-patched', method: 'filecontent' }], [snapshot], NOW_E),
                modCall(mod, 'inspectLifecycle', [{ name: 'vue', version: '2.7.16.min' }], [snapshot], NOW_E),
                modCall(mod, 'inspectLifecycle', [], [snapshot], NOW_E),
                modCall(mod, 'inspectLifecycle', null, null, NOW_E),
                modCall(mod, 'inspectLifecycle', [{ name: 'vue', version: '3.5.47' }], [dated], new Date('2026-12-10T00:00:00Z')),
                modCall(mod, 'inspectLifecycle', [{ name: 'vue', version: '3.5.47' }], [dated], NOW_E),
            ],
        };
    });
});
test('R20-03 web-reputation: PSBL/Carpathian/Feodo prepare+inspect with explicit now', async () => {
    const pair = await loadPair('web-reputation');
    const sha256 = (buf) => createHash('sha256').update(buf).digest('hex');
    const feodoData = (lines, declared = lines.length) => Buffer.from([
        '# abuse.ch Feodo Tracker Botnet C2 IP Blocklist (recommended)  #',
        '# Last updated: 2026-12-12 00:00:00 UTC #',
        ...lines,
        `# END ${String(declared)} entries`,
    ].join('\n'));
    const NOW_R = Date.parse('2026-12-12T01:00:00Z');
    await assertEquivalent('reputation constants', pair, (mod) => ({
        result: {
            FEODO_PAGE: modGet(mod, 'FEODO_PAGE'),
            FEODO_TERMS: modGet(mod, 'FEODO_TERMS'),
            FEODO_MAX_AGE: modGet(mod, 'FEODO_MAX_AGE'),
            FEODO_FAILURE_REASONS: modGet(mod, 'FEODO_FAILURE_REASONS'),
            reasonsFrozen: Object.isFrozen(modGet(mod, 'FEODO_FAILURE_REASONS')),
        },
    }));
    await assertEquivalent('reputation PSBL prepare+inspect explicit now', pair, async (mod) => {
        const data = Buffer.from('192.0.2.1\n');
        const digest = sha256(data);
        const local = modCall(mod, 'prepareLocalPsbl', data, '2026-12-12T00:00:00Z', digest);
        return {
            result: {
                snapshot: local,
                badDigest: await capture(() => modCall(mod, 'prepareLocalPsbl', data, '2026-12-12T00:00:00Z', 'a'.repeat(64))),
                badTime: await capture(() => modCall(mod, 'prepareLocalPsbl', data, 'not-a-time', digest)),
                checks: [
                    modCall(mod, 'inspectLocalPsbl', '192.0.2.1', local, NOW_R),
                    modCall(mod, 'inspectLocalPsbl', '192.0.2.2', local, NOW_R),
                    modCall(mod, 'inspectLocalPsbl', undefined, local, NOW_R),
                    modCall(mod, 'inspectLocalPsbl', '192.0.2.1', undefined, NOW_R),
                    modCall(mod, 'inspectLocalPsbl', '192.0.2.1', local, NOW_R + 48 * 3600000),
                ],
            },
        };
    });
    await assertEquivalent('reputation Carpathian prepare+inspect explicit now', pair, async (mod) => {
        const doc = {
            format: 'carpathian-inbound-ipv4-v1',
            source: 'https://carpathian.ai/threat-intelligence',
            feed: 'https://api.carpathian.ai/public/threat-intel/blocklist.txt',
            attribution: 'Carpathian, LLC',
            licenseUrl: 'https://creativecommons.org/licenses/by/4.0/',
            generatedAt: '2026-12-12T00:00:00.000Z',
            expiresAt: '2026-12-12T02:00:00.000Z',
            originSha256: 'c'.repeat(64),
            manifestSha256: 'd'.repeat(64),
            ipv4: ['192.0.2.1', '198.51.100.7'],
        };
        const data = Buffer.from(JSON.stringify(doc));
        const snapshot = modCall(mod, 'prepareCarpathianSnapshot', data, sha256(data));
        return {
            result: {
                snapshot,
                badDigest: await capture(() => modCall(mod, 'prepareCarpathianSnapshot', data, 'a'.repeat(64))),
                badWindow: await capture(() => {
                    const bad = Buffer.from(JSON.stringify({ ...doc, expiresAt: '2026-12-12T03:00:00.000Z' }));
                    return modCall(mod, 'prepareCarpathianSnapshot', bad, sha256(bad));
                }),
                checks: [
                    modCall(mod, 'inspectCarpathianSnapshot', '192.0.2.1', snapshot, NOW_R),
                    modCall(mod, 'inspectCarpathianSnapshot', '203.0.113.9', snapshot, NOW_R),
                    modCall(mod, 'inspectCarpathianSnapshot', null, snapshot, NOW_R),
                    modCall(mod, 'inspectCarpathianSnapshot', '192.0.2.1', undefined, NOW_R),
                    modCall(mod, 'inspectCarpathianSnapshot', '192.0.2.1', snapshot, NOW_R + 2 * 3600000),
                ],
            },
        };
    });
    await assertEquivalent('reputation Feodo prepare+inspect+describe explicit now', pair, async (mod) => {
        const data = feodoData(['192.0.2.1']);
        const fresh = modCall(mod, 'prepareFeodoSnapshot', data, '2026-12-12T00:14:00Z', sha256(data));
        const cut = feodoData(['192.0.2.1'], 2);
        const failed = modCall(mod, 'recordFeodoFailure', {
            attemptedAt: '2026-12-12T00:04:00Z', reason: 'timeout',
            previous: { collectedAt: '2026-12-12T00:01:00Z', publishedAt: '2026-12-12T00:00:00Z' },
        });
        const NOW_F = Date.parse('2026-12-12T00:14:00Z');
        return {
            result: {
                snapshot: fresh,
                truncated: await capture(() => modCall(mod, 'prepareFeodoSnapshot', cut, '2026-12-12T00:05:00Z', sha256(cut))),
                badDigest: await capture(() => modCall(mod, 'prepareFeodoSnapshot', data, '2026-12-12T00:14:00Z', 'a'.repeat(64))),
                badReason: await capture(() => modCall(mod, 'recordFeodoFailure', { reason: 'raw error text' })),
                failureBare: modCall(mod, 'recordFeodoFailure', { reason: 'cache-invalid' }),
                validate: [
                    await capture(() => modCall(mod, 'validateReputationSnapshot', undefined, 'feodo')),
                    await capture(() => modCall(mod, 'validateReputationSnapshot', fresh, 'feodo')),
                    await capture(() => modCall(mod, 'validateReputationSnapshot', fresh, 'psbl')),
                    await capture(() => modCall(mod, 'validateReputationSnapshot', {}, 'feodo')),
                ],
                checks: [
                    modCall(mod, 'inspectFeodoSnapshot', '192.0.2.1', fresh, NOW_F),
                    modCall(mod, 'inspectFeodoSnapshot', '192.0.2.2', fresh, NOW_F),
                    modCall(mod, 'inspectFeodoSnapshot', 'not-an-ip', fresh, NOW_F),
                    modCall(mod, 'inspectFeodoSnapshot', undefined, fresh, NOW_F),
                    modCall(mod, 'inspectFeodoSnapshot', '192.0.2.1', fresh, NOW_F + 120000),
                    modCall(mod, 'inspectFeodoSnapshot', '192.0.2.1', failed, NOW_F),
                    modCall(mod, 'inspectFeodoSnapshot', '192.0.2.1', undefined, NOW_F),
                ],
                described: [undefined, failed, modCall(mod, 'recordFeodoFailure', { reason: 'cache-invalid' }), fresh]
                    .map((item) => modCall(mod, 'describeFeodoSnapshot', item, NOW_F)),
                describedStale: modCall(mod, 'describeFeodoSnapshot', fresh, Date.parse('2026-12-12T00:15:01Z')),
            },
        };
    });
});
// Minimal Retire.js repository fixture (same shape as the module's own
// correlation tests); snapshots are projected fresh per side inside invokes.
const ADV_SOURCE = 'https://github.com/RetireJS/retire.js/blob/' + 'a'.repeat(40) + '/repository/jsrepository-v6.json';
const ADV_DIGEST = 'b'.repeat(64);
const ADV_PUBLISHED = '2026-12-11T13:17:20.000Z';
const ADV_REPOSITORY = {
    jquery: {
        vulnerabilities: [
            { below: '1.6.3', identifiers: { CVE: ['CVE-2011-4969'], githubID: 'GHSA-579v-mp3v-rrw5' } },
            { below: '1.9.0b1', identifiers: { CVE: ['CVE-2012-6708'], githubID: 'GHSA-2pqj-h3vj-pqgw' } },
            { atOrAbove: '1.12.3', below: '3.0.0-beta1', excludes: ['1.12.4-aem'], identifiers: { CVE: ['CVE-2015-9251'], githubID: 'GHSA-rmxg-73gg-4p98' } },
            { atOrAbove: '1.1.4', below: '3.4.0', identifiers: { CVE: ['CVE-2019-11358'], githubID: 'GHSA-6c3j-c64m-qhgq' } },
        ],
        extractors: { filecontent: ['/\\*!? jQuery v(§§version§§)'], filename: ['jquery-(§§version§§)(\\.min)?\\.js'] },
    },
    handlebars: {
        vulnerabilities: [{ below: '4.6.0', identifiers: { githubID: 'GHSA-q42p-pg8m-cqh6' } }],
        extractors: { filecontent: ['Handlebars.VERSION = "(§§version§§)"'] },
    },
};
function advKevCatalog() {
    const content = Buffer.from(JSON.stringify({
        catalogVersion: '2026.12.11', count: 3,
        vulnerabilities: [{ cveID: 'CVE-2012-6708' }, { cveID: 'CVE-2015-9251' }, { cveID: 'CVE-2019-11358' }],
    }));
    return {
        catalogVersion: '2026.12.11',
        sha256: createHash('sha256').update(content).digest('hex'),
        ids: ['CVE-2012-6708', 'CVE-2015-9251', 'CVE-2019-11358'],
    };
}
test('R20-03 web-advisories: version helpers and constants', async () => {
    const pair = await loadPair('web-advisories');
    await assertEquivalent('advisories constants', pair, (mod) => ({
        result: {
            GHSA_LICENSE_URL: modGet(mod, 'GHSA_LICENSE_URL'),
            MAX_DATA_AGE_DAYS: modGet(mod, 'MAX_DATA_AGE_DAYS'),
            RETIRE_FORMAT: modGet(mod, 'RETIRE_FORMAT'),
            SCRIPT_LIMITS: modGet(mod, 'SCRIPT_LIMITS'),
            limitsFrozen: Object.isFrozen(modGet(mod, 'SCRIPT_LIMITS')),
        },
    }));
    await assertEquivalent('advisories isRetireAtOrAbove/classifyVersion/isContentMethod tables', pair, (mod) => ({
        result: {
            atOrAbove: [
                ['1.9.0', '1.9.0b1'], ['1.8.3', '1.9.0b1'], ['3.0.0-rc.1', '3.0.0'], ['3.0.0', '3.0.0-rc.1'],
                ['1.12.4-wp', '1.12.4'], ['1.12.4-wp', '1.12.3'], ['2.10.0', '2.9.9'], ['1.0', '1.0.0'],
                ['garbage', '1.0.0'], [null, '1.0.0'], ['1.0.0', undefined], [42, '1.0.0'],
            ].map(([l, r]) => modCall(mod, 'isRetireAtOrAbove', l, r)),
            classified: ['3.4.1', '3.4.1.slim.min', '1.9.0b1', '3.0.0-rc.1', '1.0.0.beta.3', '1.12.4-wp',
                '2.2.4-patched', undefined, '', 'v1.2.3', '1.2.3 ', 'a.b.c', null, 123]
                .map((v) => ({ ...requireObject(modCall(mod, 'classifyVersion', v)) })),
            contentMethod: ['GET', 'get', 'POST', 'PUT', 'DELETE', 'HEAD', undefined, null, 42]
                .map((m) => modCall(mod, 'isContentMethod', m)),
        },
    }));
});
test('R20-03 web-advisories: Retire projections, detection helpers, script selection', async () => {
    const pair = await loadPair('web-advisories');
    await assertEquivalent('advisories projections and rejection paths', pair, async (mod) => {
        const snapshot = modCall(mod, 'projectRetireRepository', ADV_REPOSITORY, ADV_SOURCE, ADV_DIGEST, ADV_PUBLISHED);
        const tampered = JSON.parse(JSON.stringify(snapshot));
        const tamperedComponents = requireArray(unknownProp(tampered, 'components'));
        const firstComponent = requireObject(tamperedComponents[0]);
        const firstRules = requireArray(unknownProp(firstComponent, 'rules'));
        const firstRule = requireObject(firstRules[0]);
        Reflect.set(firstRule, 'below', '1.0 <script>');
        return {
            result: {
                snapshot,
                roundTrip: modCall(mod, 'prepareRetireCatalog', JSON.parse(JSON.stringify(snapshot))),
                legacy: modCall(mod, 'projectRetireAdvisories', ADV_REPOSITORY, ADV_SOURCE, ADV_DIGEST),
                legacyDated: modCall(mod, 'projectRetireAdvisories', ADV_REPOSITORY, ADV_SOURCE, ADV_DIGEST, ADV_PUBLISHED),
                badSource: await capture(() => modCall(mod, 'projectRetireRepository', ADV_REPOSITORY, ADV_SOURCE.replace('a'.repeat(40), 'main'), ADV_DIGEST, ADV_PUBLISHED)),
                missingPublished: await capture(() => modCall(mod, 'projectRetireRepository', ADV_REPOSITORY, ADV_SOURCE, ADV_DIGEST)),
                tamperedCatalog: await capture(() => modCall(mod, 'prepareRetireCatalog', tampered)),
                prepareNull: await capture(() => modCall(mod, 'prepareRetireCatalog', null)),
            },
        };
    });
    await assertEquivalent('advisories reference/content detection and selection', pair, (mod) => {
        const snapshot = modCall(mod, 'projectRetireRepository', ADV_REPOSITORY, ADV_SOURCE, ADV_DIGEST, ADV_PUBLISHED);
        return {
            result: {
                reference: modCall(mod, 'detectReferenceComponents', [
                    'https://example.test/jquery-1.6.1.min.js',
                    'https://example.test/assets/handlebars-4.0.0.js',
                    'https://example.test/unrelated.js',
                    'not a url',
                ], snapshot),
                referenceEmptyRules: modCall(mod, 'detectReferenceComponents', ['https://owner.example/a.js'], { rules: [] }),
                content: modCall(mod, 'detectContentComponents', '/*! jQuery v1.6.1 | (c) example */\nvar a=1;', snapshot),
                contentNone: modCall(mod, 'detectContentComponents', '/* no library */', snapshot),
                contentTooLarge: modCall(mod, 'detectContentComponents', 'x'.repeat(20), snapshot, { maxBytes: 10 }),
                selection: modCall(mod, 'selectSameOriginScripts', 'https://example.test/page', [
                    'https://example.test/jquery-1.6.1.min.js',
                    'https://example.test/jquery-1.6.1.min.js#frag',
                    'https://example.test/other.js',
                    'https://other.example/jquery-1.6.1.min.js',
                    'http://example.test/jquery-1.6.1.min.js',
                    '/relative/jquery-1.6.1.js',
                ]),
                selectionBadTarget: 'see capture below',
            },
        };
    });
    await assertEquivalent('advisories selectSameOriginScripts rejects bad target', pair, async (mod) => ({
        result: [
            await capture(() => modCall(mod, 'selectSameOriginScripts', 42, [])),
            await capture(() => modCall(mod, 'selectSameOriginScripts', 'not a url', [])),
            await capture(() => modCall(mod, 'selectSameOriginScripts', null, null)),
        ],
    }));
});
test('R20-03 web-advisories: KEV catalogs, freshness, inspect checks, CLI classification', async () => {
    const pair = await loadPair('web-advisories');
    const NOW_A = new Date('2026-12-12T00:00:00Z');
    const DAY = 86_400_000;
    await assertEquivalent('advisories KEV prepare/project/fresh explicit now', pair, async (mod) => {
        const content = Buffer.from(JSON.stringify({
            catalogVersion: '2026.12.11', count: 2,
            vulnerabilities: [{ cveID: 'CVE-2024-11111' }, { cveID: 'CVE-2024-33333' }],
        }));
        const sha = createHash('sha256').update(content).digest('hex');
        return {
            result: {
                projected: modCall(mod, 'projectKevCatalog', content, sha),
                prepared: modCall(mod, 'prepareKevCatalog', { catalogVersion: '2026.12.11', sha256: sha, ids: ['CVE-2024-11111'] }),
                missingSha: await capture(() => modCall(mod, 'projectKevCatalog', content)),
                digestMismatch: await capture(() => modCall(mod, 'projectKevCatalog', Buffer.concat([content, Buffer.from('\n')]), sha)),
                badCatalog: await capture(() => modCall(mod, 'prepareKevCatalog', { catalogVersion: '2026.12.11', sha256: 'invalid', ids: ['CVE-2024-11111'] })),
                dupIds: await capture(() => modCall(mod, 'prepareKevCatalog', { catalogVersion: '2026.12.11', sha256: sha, ids: ['CVE-2024-11111', 'CVE-2024-11111'] })),
                freshTable: [
                    ['2026.12.11', NOW_A], ['2026.12.13', NOW_A], ['2026.12.14', NOW_A],
                    ['2026.10.28', NOW_A], ['2026.10.27', NOW_A], ['2026.02.31', NOW_A],
                    [undefined, NOW_A], ['2026.12.01', new Date('invalid')], [null, NOW_A], [42, NOW_A],
                ].map(([v, n]) => modCall(mod, 'isKevCatalogFresh', v, n)),
                freshCustomAge: modCall(mod, 'isKevCatalogFresh', '2026.12.11', NOW_A, 0),
            },
        };
    });
    await assertEquivalent('advisories inspectAdvisories/inspectAdvisoryChecks explicit now', pair, (mod) => {
        const snapshot = modCall(mod, 'projectRetireRepository', ADV_REPOSITORY, ADV_SOURCE, ADV_DIGEST, ADV_PUBLISHED);
        const components = [
            { name: 'jquery', version: '1.6.1', method: 'filecontent' },
            { name: 'jquery', version: '3.3.1', method: 'uri' },
            { name: 'jquery', version: '1.12.4-wp', method: 'filecontent' },
            { name: 'handlebars', version: '4.0.0' },
            { name: 'jquery', version: '3.7.1', method: 'filecontent' },
        ];
        return {
            result: {
                checks: modCall(mod, 'inspectAdvisoryChecks', components, snapshot, advKevCatalog(), { now: NOW_A }),
                single: modCall(mod, 'inspectAdvisories', [{ name: 'jquery', version: '1.6.1' }], snapshot, { now: NOW_A }),
                emptyComponents: modCall(mod, 'inspectAdvisories', [], snapshot, { now: NOW_A }),
                staleSnapshot: modCall(mod, 'inspectAdvisories', components, snapshot, { now: new Date(Date.parse(ADV_PUBLISHED) + 46 * DAY) }),
                beforePublish: modCall(mod, 'inspectAdvisories', components, snapshot, { now: new Date(Date.parse(ADV_PUBLISHED) - DAY) }),
                noKevCatalog: modCall(mod, 'inspectAdvisoryChecks', components, snapshot, undefined, { now: NOW_A }),
                badKevCatalog: modCall(mod, 'inspectAdvisoryChecks', components, snapshot, { nope: true }, { now: NOW_A }),
            },
        };
    });
    await assertEquivalent('advisories classifyRetireResults synthetic and null', pair, (mod) => ({
        result: [
            modCall(mod, 'classifyRetireResults', {
                data: [{
                        file: 'a.js',
                        results: [
                            { component: 'jquery', version: '1.6.1', detection: 'filecontent', vulnerabilities: [{ identifiers: { CVE: ['CVE-2011-4969'] } }] },
                            { component: 'jquery', version: '1.12.4-wp', detection: 'filecontent', vulnerabilities: [{ identifiers: { CVE: ['CVE-2019-11358'] } }] },
                            { component: 'jquery', version: '1.6.1', detection: 'filename', vulnerabilities: [{ identifiers: { githubID: 'GHSA-579v-mp3v-rrw5' } }] },
                            { component: 'lodash', detection: 'filecontent', vulnerabilities: [{ identifiers: { CVE: ['CVE-2019-10744'] } }] },
                            { component: 'vue', version: '2.6.10', detection: 'filecontent' },
                        ],
                    }],
            }),
            modCall(mod, 'classifyRetireResults', null),
            modCall(mod, 'classifyRetireResults', {}),
            modCall(mod, 'classifyRetireResults', 'garbage'),
        ],
    }));
});
test('R20-03 web-advisories: collectScriptEvidence throw/no-fetch paths only (fetched path skipped)', async () => {
    const pair = await loadPair('web-advisories');
    await assertEquivalent('advisories collectScriptEvidence deterministic paths', pair, async (mod) => {
        const snapshot = modCall(mod, 'projectRetireRepository', ADV_REPOSITORY, ADV_SOURCE, ADV_DIGEST, ADV_PUBLISHED);
        return {
            result: [
                await capture(() => modCall(mod, 'collectScriptEvidence', { target: 42 })),
                await capture(() => modCall(mod, 'collectScriptEvidence', { target: 'https://example.test/', allowedHosts: ['other.example'] })),
                await capture(() => modCall(mod, 'collectScriptEvidence', { target: 'http://example.test/', allowedHosts: ['example.test'] })),
                await capture(() => modCall(mod, 'collectScriptEvidence', {
                    target: 'https://example.test/', allowedHosts: ['example.test'],
                    sameOriginScripts: ['https://example.test/jquery-1.6.1.min.js'],
                })),
                await capture(() => modCall(mod, 'collectScriptEvidence', {
                    target: 'https://example.test/', allowedHosts: ['example.test'], snapshot,
                    sameOriginScripts: ['https://example.test/jquery-1.6.1.min.js'],
                })),
            ],
        };
    });
});
test('R20-03 web-data-freshness: parseSnapshotTime/evaluateFreshness explicit now', async () => {
    const pair = await loadPair('web-data-freshness');
    const NOW_FISO = '2026-01-15T12:00:00.000Z';
    const NOW_F = Date.parse(NOW_FISO);
    const HOUR = 3_600_000;
    const DAY_MS = 86_400_000;
    const meta = (overrides = {}) => ({
        source: 'cisa-kev',
        version: '2026-01-15',
        fetchedAt: '2026-01-15T00:00:00.000Z',
        expiresAt: '2026-01-22T00:00:00.000Z',
        ...overrides,
    });
    await assertEquivalent('freshness rank and parseSnapshotTime table', pair, (mod) => ({
        result: {
            rank: modGet(mod, 'FRESHNESS_RANK'),
            parsed: [
                new Date(NOW_F), new Date('invalid'), NOW_F, 0, Number.NaN, Number.POSITIVE_INFINITY,
                NOW_FISO, ' 2026-01-15T12:00:00.000Z ', 'not-a-date', '', '   ', null, undefined, {}, [], true,
            ].map((v) => modCall(mod, 'parseSnapshotTime', v)),
        },
    }));
    await assertEquivalent('freshness evaluateFreshness status table', pair, (mod) => ({
        result: [
            modCall(mod, 'evaluateFreshness', meta(), NOW_FISO),
            modCall(mod, 'evaluateFreshness', meta({ expiresAt: NOW_FISO }), NOW_FISO),
            modCall(mod, 'evaluateFreshness', meta({ expiresAt: NOW_FISO }), NOW_F - 1),
            modCall(mod, 'evaluateFreshness', meta({ fetchedAt: NOW_F - HOUR, expiresAt: NOW_F + DAY_MS }), NOW_F),
            modCall(mod, 'evaluateFreshness', meta(), NOW_FISO, { staleAfterMs: HOUR }),
            modCall(mod, 'evaluateFreshness', meta({ expiresAt: undefined }), NOW_FISO, { staleAfterMs: 2 * HOUR, expiredAfterMs: DAY_MS }),
            modCall(mod, 'evaluateFreshness', meta({ expiresAt: undefined }), NOW_FISO, { expiredAfterMs: HOUR }),
            modCall(mod, 'evaluateFreshness', meta(), NOW_FISO, { staleAfterMs: 2 * HOUR, expiredAfterMs: HOUR }),
            modCall(mod, 'evaluateFreshness', meta(), NOW_FISO, { staleAfterMs: -1 }),
            modCall(mod, 'evaluateFreshness', meta({ version: '' }), NOW_FISO),
            modCall(mod, 'evaluateFreshness', meta({ source: '  ' }), NOW_FISO),
            modCall(mod, 'evaluateFreshness', meta({ fetchedAt: undefined }), NOW_FISO),
            modCall(mod, 'evaluateFreshness', meta({ fetchFailed: true }), NOW_FISO),
            modCall(mod, 'evaluateFreshness', meta({ fetchError: 'boom' }), NOW_FISO),
            modCall(mod, 'evaluateFreshness', meta({ fetchedAt: '2026-01-15T13:00:00.000Z' }), NOW_FISO),
            modCall(mod, 'evaluateFreshness', meta({ fetchedAt: '2026-01-15T13:00:00.000Z' }), NOW_FISO, { clockSkewToleranceMs: 2 * HOUR }),
            modCall(mod, 'evaluateFreshness', meta({ expiresAt: 'garbage' }), NOW_FISO),
            modCall(mod, 'evaluateFreshness', meta({ expiresAt: '2026-01-14T00:00:00.000Z' }), NOW_FISO),
            modCall(mod, 'evaluateFreshness', meta({ expiresAt: undefined }), NOW_FISO),
            modCall(mod, 'evaluateFreshness', null, NOW_FISO),
            modCall(mod, 'evaluateFreshness', undefined, NOW_FISO),
            modCall(mod, 'evaluateFreshness', meta(), 'not-a-date'),
            modCall(mod, 'evaluateFreshness', meta(), new Date('invalid')),
        ],
    }));
    await assertEquivalent('freshness weakest/merge/merged/isFreshSnapshot', pair, (mod) => {
        const fresh = modCall(mod, 'evaluateFreshness', meta(), NOW_FISO);
        const stale = modCall(mod, 'evaluateFreshness', meta(), NOW_FISO, { staleAfterMs: HOUR });
        const expired = modCall(mod, 'evaluateFreshness', meta({ expiresAt: NOW_FISO }), NOW_FISO);
        const unknown = modCall(mod, 'evaluateFreshness', null, NOW_FISO);
        return {
            result: {
                weakest: [
                    modCall(mod, 'weakestStatus', []), modCall(mod, 'weakestStatus', ['fresh']), modCall(mod, 'weakestStatus', ['fresh', 'stale']),
                    modCall(mod, 'weakestStatus', ['stale', 'unknown', 'fresh']), modCall(mod, 'weakestStatus', ['unknown', 'expired']),
                    modCall(mod, 'weakestStatus', ['bogus']),
                ],
                merged: [
                    modCall(mod, 'mergeFreshnessAssessments', []),
                    modCall(mod, 'mergeFreshnessAssessments', [fresh]),
                    modCall(mod, 'mergeFreshnessAssessments', [fresh, stale]),
                    modCall(mod, 'mergeFreshnessAssessments', [fresh, expired, unknown]),
                ],
                mergedEval: modCall(mod, 'evaluateMergedFreshness', [meta(), meta({ fetchFailed: true }), meta({ expiresAt: NOW_FISO })], NOW_FISO),
                isFresh: [
                    modCall(mod, 'isFreshSnapshot', 'cisa-kev', '2026-01-15', '2026-01-15T00:00:00.000Z', NOW_FISO, DAY_MS),
                    modCall(mod, 'isFreshSnapshot', 'cisa-kev', '2026-01-15', NOW_F - DAY_MS, NOW_F, DAY_MS),
                    modCall(mod, 'isFreshSnapshot', 'cisa-kev', '2026-01-15', NOW_F - DAY_MS - 1, NOW_F, DAY_MS),
                    modCall(mod, 'isFreshSnapshot', 'cisa-kev', '2026-01-15', NOW_F + 2 * HOUR, NOW_F, DAY_MS, HOUR),
                    modCall(mod, 'isFreshSnapshot', 'cisa-kev', '2026-01-15', 'garbage', NOW_F, DAY_MS),
                    modCall(mod, 'isFreshSnapshot', '', '2026-01-15', NOW_F - HOUR, NOW_F, DAY_MS),
                ],
            },
        };
    });
});
test('R20-03 web-finding-lifecycle: coverage gate, applyScan timeline, FP overlay, summary', async () => {
    const pair = await loadPair('web-finding-lifecycle');
    const obs = (fingerprint, extra = {}) => ({
        fingerprint, itemId: `check:${fingerprint}`, classification: 'misconfiguration', severity: 'High', ...extra,
    });
    const snap = (scanId, findings, extra = {}) => ({ assetId: 'asset-1', scanId, findings, ...extra });
    const completeCoverage = { eligible: 4, attempted: 4, evaluated: 4, unknown: 0, excluded: 0, reasons: [] };
    const unknownCoverage = { eligible: 4, attempted: 4, evaluated: 3, unknown: 1, excluded: 0, reasons: [] };
    await assertEquivalent('lifecycle states and coverage helpers', pair, (mod) => ({
        result: {
            states: modGet(mod, 'FINDING_LIFECYCLE_STATES'),
            statesFrozen: Object.isFrozen(modGet(mod, 'FINDING_LIFECYCLE_STATES')),
            comparable: [
                modCall(mod, 'isCoverageComparable', null), modCall(mod, 'isCoverageComparable', undefined),
                modCall(mod, 'isCoverageComparable', completeCoverage), modCall(mod, 'isCoverageComparable', unknownCoverage),
                modCall(mod, 'isCoverageComparable', { ...completeCoverage, eligible: 0, evaluated: 0 }),
                modCall(mod, 'isCoverageComparable', { ...completeCoverage, evaluated: 2 }),
                modCall(mod, 'isCoverageComparable', 'garbage'), modCall(mod, 'isCoverageComparable', {}),
            ],
            evaluatedIn: [
                modCall(mod, 'isEvaluatedInSnapshot', 'fp-a', snap('S1', [obs('fp-a')])),
                modCall(mod, 'isEvaluatedInSnapshot', 'fp-a', snap('S1', [obs('fp-a', { evaluated: false })])),
                modCall(mod, 'isEvaluatedInSnapshot', 'fp-a', snap('S1', [], { unevaluatedFingerprints: ['fp-a'] })),
                modCall(mod, 'isEvaluatedInSnapshot', 'fp-a', snap('S1', [], { evaluatedFingerprints: ['fp-a'] })),
                modCall(mod, 'isEvaluatedInSnapshot', 'fp-a', snap('S1', [], { evaluatedFingerprints: ['fp-b'] })),
                modCall(mod, 'isEvaluatedInSnapshot', 'fp-a', snap('S1', [], { coverage: completeCoverage })),
                modCall(mod, 'isEvaluatedInSnapshot', 'fp-a', snap('S1', [], { coverage: unknownCoverage })),
                modCall(mod, 'isEvaluatedInSnapshot', 'fp-a', snap('S1', [], { jobState: 'partial', coverage: completeCoverage })),
            ],
        },
    }));
    await assertEquivalent('lifecycle applyScan timeline and summary', pair, (mod) => {
        let records = modCall(mod, 'applyScan', [], snap('S1', [obs('fp-a'), obs('fp-b')]));
        const afterS1 = records;
        records = modCall(mod, 'applyScan', records, snap('S2', [obs('fp-a')])); // fp-b absent, no evidence -> unverified
        const afterS2 = records;
        records = modCall(mod, 'applyScan', records, snap('S3', [], { evaluatedFingerprints: ['fp-a', 'fp-b'] }));
        const afterS3 = records;
        records = modCall(mod, 'applyScan', records, snap('S4', [obs('fp-a')])); // fp-a recurs after fixed
        const noop = modCall(mod, 'applyScan', afterS1, snap('S9', [], { jobState: 'running' }));
        return {
            result: {
                afterS1, afterS2, afterS3, afterS4: records, noop,
                summary: modCall(mod, 'summarizeLifecycle', records),
                summaryEmpty: modCall(mod, 'summarizeLifecycle', []),
                frozen: Object.isFrozen(records) && requireArray(records).every((r) => Object.isFrozen(r)),
            },
        };
    });
    await assertEquivalent('lifecycle FP overlay round trip and errors', pair, async (mod) => {
        const records = modCall(mod, 'applyScan', [], snap('S1', [obs('fp-a')]));
        const mark = { reasonCode: 'EXPECTED', noteRef: 'note-1', markedBy: 'operator', markedAt: '2026-01-02T03:04:05.000Z' };
        const marked = modCall(mod, 'markFalsePositive', records, 'asset-1', 'fp-a', mark);
        return {
            result: {
                marked,
                cleared: modCall(mod, 'clearFalsePositiveMark', marked, 'asset-1', 'fp-a'),
                clearUnmarked: modCall(mod, 'clearFalsePositiveMark', records, 'asset-1', 'fp-a'),
                unknownFp: await capture(() => modCall(mod, 'markFalsePositive', records, 'asset-1', 'fp-x', mark)),
                badMark: await capture(() => modCall(mod, 'markFalsePositive', records, 'asset-1', 'fp-a', { reasonCode: 'X' })),
                badAsset: await capture(() => modCall(mod, 'markFalsePositive', records, ' other ', 'fp-a', mark)),
                dupObservation: await capture(() => modCall(mod, 'applyScan', [], snap('S1', [obs('fp-a'), obs('fp-a')]))),
                badJobState: await capture(() => modCall(mod, 'applyScan', [], snap('S1', [], { jobState: 'bogus' }))),
                badRecords: await capture(() => modCall(mod, 'summarizeLifecycle', 'not-an-array')),
                evalConflict: await capture(() => modCall(mod, 'applyScan', [], snap('S1', [], {
                    evaluatedFingerprints: ['fp-a'], unevaluatedFingerprints: ['fp-a'],
                }))),
            },
        };
    });
});
test('R20-03 web-history-sink: pure helpers validate/serialize/parse/verify/redact', async () => {
    const pair = await loadPair('web-history-sink');
    const TS = '2026-01-02T03:04:05.000Z';
    const startEntry = (overrides = {}) => ({ ts: TS, kind: 'start', host: 'example.com', mode: 'full', ...overrides });
    const endEntry = (overrides = {}) => ({
        ts: TS, kind: 'end', host: 'example.com', mode: 'full',
        targetUrl: 'https://example.com/diag', outcome: 'success', durationMs: 1234, ...overrides,
    });
    await assertEquivalent('history constants and redactTargetUrl table', pair, async (mod) => {
        const redacted = [];
        for (const u of [
            'https://example.com/a/b', 'https://example.com/a?x=1', 'https://user@example.com/a#section',
            'https://user:s3cret-pass@example.com:8443/diag/run?token=abc123#frag-ment',
            'not-a-url', 'ftp://example.com/a', '', null, undefined, 42,
        ]) {
            redacted.push(await capture(() => modCall(mod, 'redactTargetUrl', u)));
        }
        return {
            result: { kinds: modGet(mod, 'HISTORY_KINDS'), outcomes: modGet(mod, 'HISTORY_OUTCOMES'), redacted },
        };
    });
    await assertEquivalent('history validate/serialize entry tables', pair, (mod) => ({
        result: [
            modCall(mod, 'validateHistoryEntry', startEntry()),
            modCall(mod, 'validateHistoryEntry', startEntry({ host: 'Example.COM', targetUrl: 'https://user:pw@example.com/x?q=1' })),
            modCall(mod, 'validateHistoryEntry', endEntry()),
            modCall(mod, 'validateHistoryEntry', { ts: TS, kind: 'rejected', host: 'example.com', mode: 'full', reason: 'blocked by policy' }),
            modCall(mod, 'validateHistoryEntry', startEntry({ ts: 'not-a-date' })),
            modCall(mod, 'validateHistoryEntry', startEntry({ ts: '2026-02-30T00:00:00.000Z' })),
            modCall(mod, 'validateHistoryEntry', startEntry({ ts: '2026-01-02' })),
            modCall(mod, 'validateHistoryEntry', startEntry({ kind: 'done' })),
            modCall(mod, 'validateHistoryEntry', startEntry({ host: '' })),
            modCall(mod, 'validateHistoryEntry', startEntry({ host: 'https://example.com/path' })),
            modCall(mod, 'validateHistoryEntry', startEntry({ mode: 'bad mode!' })),
            modCall(mod, 'validateHistoryEntry', endEntry({ outcome: 'ok' })),
            modCall(mod, 'validateHistoryEntry', endEntry({ durationMs: -1 })),
            modCall(mod, 'validateHistoryEntry', endEntry({ durationMs: 1.5 })),
            modCall(mod, 'validateHistoryEntry', startEntry({ durationMs: 10 })),
            modCall(mod, 'validateHistoryEntry', startEntry({ password: 'secret-value' })),
            modCall(mod, 'validateHistoryEntry', null),
            modCall(mod, 'validateHistoryEntry', 'not-an-object'),
            modCall(mod, 'validateHistoryEntry', ['array-entry']),
            modCall(mod, 'serializeHistoryEntry', startEntry({ targetUrl: 'https://user:pw@example.com/x?q=1' })),
            modCall(mod, 'serializeHistoryEntry', endEntry()),
            modCall(mod, 'serializeHistoryEntry', startEntry({ ts: 'not-a-date' })),
            modCall(mod, 'serializeHistoryEntry', null),
        ],
    }));
    await assertEquivalent('history parse/verify lines and text', pair, (mod) => {
        const good = unknownProp(modCall(mod, 'serializeHistoryEntry', startEntry()), 'line');
        const goodEnd = unknownProp(modCall(mod, 'serializeHistoryEntry', endEntry()), 'line');
        const unredacted = JSON.stringify({ ...startEntry(), targetUrl: 'https://user:pw@example.com/x?q=1' });
        return {
            result: {
                parsed: [
                    modCall(mod, 'parseHistoryLine', good),
                    modCall(mod, 'parseHistoryLine', `${String(good)}\n`),
                    modCall(mod, 'parseHistoryLine', ''),
                    modCall(mod, 'parseHistoryLine', '   '),
                    modCall(mod, 'parseHistoryLine', 'not json'),
                    modCall(mod, 'parseHistoryLine', 42),
                    modCall(mod, 'parseHistoryLine', null),
                    modCall(mod, 'parseHistoryLine', unredacted),
                ],
                verifiedLines: modCall(mod, 'verifyHistoryLines', [good, 'not json', goodEnd, '']),
                verifiedText: modCall(mod, 'verifyHistoryText', `${String(good)}\r\n${String(goodEnd)}\n`),
                verifiedTextBlankInner: modCall(mod, 'verifyHistoryText', `${String(good)}\n\n${String(goodEnd)}`),
                verifiedTextEmpty: modCall(mod, 'verifyHistoryText', ''),
                verifiedTextNonString: modCall(mod, 'verifyHistoryText', 42),
            },
        };
    });
});
test('R20-03 web-history-sink: in-memory sink writes, rejects without writing, masks append failures', async () => {
    const pair = await loadPair('web-history-sink');
    const TS = '2026-01-02T03:04:05.000Z';
    await assertEquivalent('history sink memory appendLine flows', pair, async (mod) => {
        const lines = [];
        const sink = modCall(mod, 'createHistorySink', { appendLine: (line) => { lines.push(line); } });
        const started = await callMethod(sink, 'recordStart', {
            ts: TS, host: 'Example.COM', mode: 'full',
            targetUrl: 'https://user:s3cret-pass@example.com:8443/diag/run?token=abc123#frag-ment',
        });
        const ended = await callMethod(sink, 'recordEnd', {
            ts: TS, host: 'example.com', mode: 'full', targetUrl: 'https://example.com/diag',
            outcome: 'success', durationMs: 1234,
        });
        const rejected = await callMethod(sink, 'recordRejected', {
            ts: TS, host: 'example.com', mode: 'full', reason: 'refused https://admin:hunter2@example.com/x?session=zz9',
        });
        const invalid = await callMethod(sink, 'append', { ts: TS, kind: 'start', host: 'example.com' });
        return { result: { started, ended, rejected, invalid, lines } };
    });
    await assertEquivalent('history sink construction and append failure evidence', pair, async (mod) => {
        const failing = modCall(mod, 'createHistorySink', {
            appendLine: () => Promise.reject(new Error('disk full at /secret/path')),
        });
        return {
            result: {
                noDeps: await capture(() => modCall(mod, 'createHistorySink', {})),
                nullDeps: await capture(() => modCall(mod, 'createHistorySink', null)),
                nonFn: await capture(() => modCall(mod, 'createHistorySink', { appendLine: 'x' })),
                appendFails: await callMethod(failing, 'recordStart', { ts: TS, host: 'example.com', mode: 'full' }),
                appendInvalidWritesNothing: await callMethod(failing, 'append', { ts: 'bad', kind: 'start', host: 'example.com', mode: 'full' }),
            },
        };
    });
});
