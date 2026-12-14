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

process.env.SECURI_OWN_HOST ??= 'example.test';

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

let comparisons = 0;
after(() => {
  console.log(`# AL10 equivalence comparisons executed: ${comparisons}`);
});

// ---- pair loading -------------------------------------------------------

const pairCache = new Map();
async function loadPair(name) {
  if (!pairCache.has(name)) {
    const mtsUrl = new URL(`${name}.mts`, SRC_URL);
    const mjsUrl = new URL(`${name}.mjs`, SRC_URL);
    const [mts, mjs] = await Promise.all([import(mtsUrl.href), import(mjsUrl.href)]);
    pairCache.set(name, { mts, mjs });
  }
  return pairCache.get(name);
}

// ---- normalization + equivalence assertion -------------------------------
// Volatile wall-clock fields (log timestamps, durations, verifier
// verifiedAt) are stripped; everything else must match exactly,
// including error name/message/code and object key sets.

const VOLATILE_KEYS = new Set(['at', 'durationMs', 'verifiedAt', 'elapsedMs']);

function normError(error) {
  return { name: error?.name, message: error?.message, code: error?.code };
}

function norm(value, replaces = []) {
  if (typeof value === 'string') {
    let out = value;
    for (const [from, to] of replaces) {
      if (from) out = out.split(from).join(to);
    }
    return out;
  }
  if (value instanceof Date) {
    return `#date:${Number.isNaN(value.getTime()) ? 'invalid' : value.toISOString()}`;
  }
  if (value instanceof Error) return normError(value);
  if (typeof value === 'function') return '[function]';
  if (value instanceof Uint8Array) return { bytes: [...value] };
  if (Array.isArray(value)) return value.map((item) => norm(item, replaces));
  if (value && typeof value === 'object') {
    const out = {};
    for (const key of Object.keys(value).sort()) {
      if (VOLATILE_KEYS.has(key)) continue;
      out[key] = norm(value[key], replaces);
    }
    return out;
  }
  if (value === undefined) return { __undefined: true };
  return value;
}

async function capture(fn) {
  try {
    return { ok: true, value: await fn() };
  } catch (error) {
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
    cancel() {},
    resolve4: async (name) => {
      calls.push(name);
      return addresses;
    },
  };
}

function publicRequestOptions(options) {
  const copy = {};
  for (const [key, value] of Object.entries(options)) {
    if (key === 'checkServerIdentity' && typeof value === 'function') copy[key] = '[function]';
    else if (key === 'signal' && value) copy[key] = '[AbortSignal]';
    else copy[key] = value;
  }
  return copy;
}

function fakeTransport(responses) {
  const calls = [];
  const request = (options, callback) => {
    calls.push(publicRequestOptions(options));
    const spec = responses[calls.length - 1] ?? responses.at(-1);
    const response = Readable.from(spec.body ? [spec.body] : []);
    response.statusCode = spec.status ?? 200;
    response.headers = spec.headers ?? { 'content-type': 'text/html; charset=utf-8' };
    const req = new EventEmitter();
    req.end = () => queueMicrotask(() => callback(response));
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
    const req = new EventEmitter();
    if (count === 1) {
      req.end = () => queueMicrotask(() => req.emit('error', error));
    } else {
      const response = Readable.from(okSpec.body ? [okSpec.body] : []);
      response.statusCode = okSpec.status ?? 200;
      response.headers = okSpec.headers ?? { 'content-type': 'text/javascript' };
      req.end = () => queueMicrotask(() => callback(response));
    }
    return req;
  };
  return { calls, request };
}

function fakeTlsConnect(behavior = {}) {
  const captured = [];
  const tlsConnect = (options, callback) => {
    captured.push(publicRequestOptions(options));
    const socket = new EventEmitter();
    socket.authorized = behavior.authorized ?? true;
    socket.authorizationError = behavior.authorizationError ?? null;
    socket.getPeerCertificate = () => ({ valid_to: behavior.validTo ?? '2030-01-01T00:00:00Z' });
    socket.end = () => {};
    socket.destroy = () => {};
    if (behavior.emitError) queueMicrotask(() => socket.emit('error', behavior.emitError));
    else if (behavior.emitClose) queueMicrotask(() => socket.emit('close'));
    else queueMicrotask(() => callback());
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
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();
  return {
    base: `http://127.0.0.1:${port}`,
    port,
    hits,
    close: () =>
      new Promise((resolve) => {
        server.closeAllConnections();
        server.close(() => resolve());
      }),
  };
}

async function tmpOut(t, prefix) {
  const dir = await mkdtemp(join(tmpdir(), prefix));
  t.after(() => rm(dir, { recursive: true, force: true }));
  return dir;
}

// ---- migration status + export surface -----------------------------------

test('AL10 status: migrated modules have .mts pairs', async (t) => {
  for (const name of ['probe', 'evaluate', 'modes', 'target-lock', 'policy', 'web-types', 'web-mode-comparison', 'web-score', 'own-host', 'exec']) {
    assert.equal(
      existsSync(fileURLToPath(new URL(`${name}.mts`, SRC_URL))),
      true,
      `${name}.mts must exist for pair equivalence`,
    );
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
  if (!existsSync(lockDir)) return { present: false, entries: [] };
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
  } finally {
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
    const release = await mod.claimTargetLock(dir, LOCK_WAIT);
    const held = await lockState(dir);
    const second = await capture(() => mod.claimTargetLock(dir, LOCK_WAIT));
    release();
    const afterRelease = await lockState(dir);
    const release2 = await mod.claimTargetLock(dir, LOCK_WAIT);
    const reclaimed = await lockState(dir);
    release2();
    return { result: 'ok', evidence: { held, second, afterRelease, reclaimed, final: await lockState(dir) } };
  }));
});

test('AL04 target-lock: dead owner is reaped and claimed', async () => {
  const pair = await loadPair('target-lock');
  await assertEquivalent('target-lock dead-owner takeover', pair, async (mod) => withLockDir(async (dir) => {
    await plantOwner(dir, `owner-424242-${'a'.repeat(32)}`);
    const release = await mod.claimTargetLock(dir, { ...LOCK_WAIT, isAlive: () => false });
    const during = await lockState(dir);
    release();
    return { result: 'ok', evidence: { during, after: await lockState(dir) } };
  }));
});

test('AL04 target-lock: live owner blocks until wait exceeds', async () => {
  const pair = await loadPair('target-lock');
  await assertEquivalent('target-lock live-owner block', pair, async (mod) => withLockDir(async (dir) => {
    await plantOwner(dir, `owner-424242-${'b'.repeat(32)}`);
    const attempt = await capture(() => mod.claimTargetLock(dir, { ...LOCK_WAIT, isAlive: () => true }));
    return { result: 'ok', evidence: { attempt, state: await lockState(dir) } };
  }));
});

test('AL04 target-lock: legacy pid lock of a dead owner is refused', async () => {
  const pair = await loadPair('target-lock');
  await assertEquivalent('target-lock legacy pid refusal', pair, async (mod) => withLockDir(async (dir) => {
    const lockDir = join(dir, '.target-lock');
    await mkdir(lockDir, { recursive: true });
    await writeFile(join(lockDir, 'pid'), '424242');
    const attempt = await capture(() => mod.claimTargetLock(dir, { ...LOCK_WAIT, isAlive: () => false }));
    return { result: 'ok', evidence: { attempt, state: await lockState(dir) } };
  }));
});

test('AL04 target-lock: invalid options and aborted signal are refused', async () => {
  const pair = await loadPair('target-lock');
  await assertEquivalent('target-lock invalid waitMs', pair, async (mod) => withLockDir(async (dir) => {
    const attempt = await capture(() => mod.claimTargetLock(dir, { waitMs: -1, pollMs: 1 }));
    return { result: 'ok', evidence: { attempt, state: await lockState(dir) } };
  }));
  await assertEquivalent('target-lock aborted signal', pair, async (mod) => withLockDir(async (dir) => {
    const controller = new AbortController();
    controller.abort(new Error('test-abort'));
    const attempt = await capture(() => mod.claimTargetLock(dir, { ...LOCK_WAIT, signal: controller.signal }));
    return { result: 'ok', evidence: { attempt, state: await lockState(dir) } };
  }));
});

// ---- AL02 evaluate: pure functions, table-driven -------------------------

async function tableEquivalence(pair, fnName, cases) {
  for (const [label, makeArgs] of cases) {
    await assertEquivalent(`evaluate.${fnName} ${label}`, pair, (mod) => mod[fnName](...makeArgs()));
  }
}

test('AL02 evaluate: constants identical and frozen on both sides', async () => {
  const pair = await loadPair('evaluate');
  assert.equal(typeof parseCsp, 'function', 'parseCsp must be a named export of evaluate.mjs');
  await assertEquivalent('evaluate constants', pair, (mod) => ({
    GRADE_RANK: mod.GRADE_RANK,
    gradeRankFrozen: Object.isFrozen(mod.GRADE_RANK),
    UNCONFIRMED: mod.UNCONFIRMED,
    NOT_APPLICABLE: mod.NOT_APPLICABLE,
    WITHHELD: mod.WITHHELD,
    EVALUATION_METHOD: mod.EVALUATION_METHOD,
    methodFrozen: Object.isFrozen(mod.EVALUATION_METHOD),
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
  await assertEquivalent('probe USER_AGENT', pair, (mod) => mod.USER_AGENT);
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
    const result = await capture(() => mod.fetchPage(`https://${OWN_HOST}/`, { log, resolver, httpsRequest: transport.request }));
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
    const result = await capture(() => mod.fetchPage(`https://${OWN_HOST}/a`, { log, resolver, httpsRequest: transport.request }));
    return { result, calls: transport.calls, resolverCalls: resolver.calls, log };
  });
  await assertEquivalent('fetchPage redirect limit', pair, async (mod) => {
    const transport = fakeTransport([{ status: 302, headers: { location: '/loop' } }]);
    const resolver = fakeResolver([PUBLIC_IP]);
    const log = [];
    const result = await capture(() => mod.fetchPage(`https://${OWN_HOST}/a`, { log, resolver, httpsRequest: transport.request }));
    return { result, calls: transport.calls, log };
  });
  await assertEquivalent('fetchPage cross-host redirect', pair, async (mod) => {
    const transport = fakeTransport([{ status: 302, headers: { location: 'https://example.invalid/x' } }]);
    const resolver = fakeResolver([PUBLIC_IP]);
    const log = [];
    const result = await capture(() => mod.fetchPage(`https://${OWN_HOST}/a`, { log, resolver, httpsRequest: transport.request }));
    return { result, calls: transport.calls, log };
  });
  await assertEquivalent('fetchPage maxBytes truncation', pair, async (mod) => {
    const transport = fakeTransport([{ status: 200, body: '0123456789abcdef' }]);
    const resolver = fakeResolver([PUBLIC_IP]);
    const log = [];
    const result = await capture(() => mod.fetchPage(`https://${OWN_HOST}/big`, {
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
    await assertEquivalent(`fetchPage ${label}`, pair, async (mod) => {
      const transport = fakeTransport([{ status: 200, body: 'x' }]);
      const resolver = fakeResolver([PUBLIC_IP]);
      const log = [];
      const result = await capture(() => mod.fetchPage(url, { log, resolver, httpsRequest: transport.request, httpRequest: transport.request }));
      return { result, calls: transport.calls, resolverCalls: resolver.calls, log };
    });
  }

  // Private / mixed DNS answers reject without connecting (SSRF pinning).
  for (const [label, addresses] of [
    ['private-only', ['10.0.0.1']],
    ['loopback-for-own', ['127.0.0.1']],
    ['link-local-metadata', ['169.254.169.254']],
    ['mixed-public-private', [PUBLIC_IP, '192.168.0.1']],
  ]) {
    await assertEquivalent(`fetchPage ${label}`, pair, async (mod) => {
      const transport = fakeTransport([{ status: 200, body: 'x' }]);
      const resolver = fakeResolver(addresses);
      const log = [];
      const result = await capture(() => mod.fetchPage(OWN_TARGET, { log, resolver, httpsRequest: transport.request }));
      return { result, calls: transport.calls, resolverCalls: resolver.calls, log };
    });
  }

  // DNS deadline: hanging resolver + short dnsTimeoutMs rejects, no request.
  await assertEquivalent('fetchPage dns-timeout', pair, async (mod) => {
    const transport = fakeTransport([{ status: 200, body: 'x' }]);
    const resolver = { cancel() {}, resolve4: () => new Promise(() => {}) };
    const log = [];
    const result = await capture(() => mod.fetchPage(OWN_TARGET, {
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
    const result = await capture(() => mod.fetchPage(OWN_TARGET, {
      log, resolver, httpsRequest: transport.request, signal: controller.signal,
    }));
    return { result, calls: transport.calls, resolverCalls: resolver.calls, log };
  });

  // Empty DNS answer rejects without connecting.
  await assertEquivalent('fetchPage empty-dns-answer', pair, async (mod) => {
    const transport = fakeTransport([{ status: 200, body: 'x' }]);
    const resolver = fakeResolver([]);
    const log = [];
    const result = await capture(() => mod.fetchPage(OWN_TARGET, { log, resolver, httpsRequest: transport.request }));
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
    const result = await capture(() => mod.fetchPage(`${srv.base}${path}`, {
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
    const result = await capture(() => mod.probeHttpRedirect(url, {
      log, resolver, httpRequest: transport.request, httpsRequest: transport.request, ...extra,
    }));
    return { result, calls: transport.calls, resolverCalls: resolver.calls, log };
  };
  await assertEquivalent('probeHttpRedirect 301-relative', pair, run(
    [{ status: 301, headers: { location: '/next' } }],
    `http://${OWN_HOST}/`,
  ));
  await assertEquivalent('probeHttpRedirect 200-no-location', pair, run(
    [{ status: 200, body: 'ok' }],
    `http://${OWN_HOST}/`,
  ));
  await assertEquivalent('probeHttpRedirect private-ip', pair, async (mod) => {
    const transport = fakeTransport([{ status: 301, headers: { location: '/next' } }]);
    const log = [];
    const result = await capture(() => mod.probeHttpRedirect(`http://${OWN_HOST}/`, {
      log, resolver: fakeResolver(['169.254.169.254']), httpRequest: transport.request,
    }));
    return { result, calls: transport.calls, log };
  });
  await assertEquivalent('probeHttpRedirect disallowed-host', pair, run(
    [{ status: 301, headers: { location: '/next' } }],
    'http://example.invalid/',
  ));
});

test('AL01 probe.probeCert: pinned TLS outcomes (fake tlsConnect)', { timeout: 15000 }, async () => {
  const pair = await loadPair('probe');
  const run = (behavior, host = OWN_HOST, extra = {}) => async (mod) => {
    const tls = fakeTlsConnect(behavior);
    const resolver = fakeResolver([PUBLIC_IP]);
    const log = [];
    const result = await capture(() => mod.probeCert(host, {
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
    const result = await capture(() => mod.probeCert(OWN_HOST, {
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
    const result = await capture(() => mod.probeCert(OWN_HOST, {
      log, resolver, tlsConnect: tls.tlsConnect, signal: controller.signal,
    }));
    return { result, captured: tls.captured, resolverCalls: resolver.calls, log };
  });
});

function fakeDnsResolver(handlers) {
  const calls = [];
  const wrap = (kind) => async (name) => {
    calls.push(`${kind}:${name}`);
    return handlers[kind](name);
  };
  return {
    calls,
    cancel() {},
    resolveTxt: wrap('resolveTxt'),
    resolveMx: wrap('resolveMx'),
    resolveCaa: wrap('resolveCaa'),
  };
}

test('AL01 probe.probeDns: fake resolver records, failures, timeout, abort', { timeout: 15000 }, async () => {
  const pair = await loadPair('probe');
  const fullHandlers = () => ({
    resolveTxt: (name) => {
      if (name === OWN_HOST) return [['v=spf1 -all']];
      if (name === `_dmarc.${OWN_HOST}`) return [['v=DMARC1; p=reject']];
      if (name === `s1._domainkey.${OWN_HOST}`) return [['v=DKIM1; k=ed25519; p=AAA']];
      return [];
    },
    resolveMx: () => [{ priority: 10, exchange: `mail.${OWN_HOST}.` }],
    resolveCaa: () => [{ issue: 'letsencrypt.org' }],
  });
  const run = (handlers, extra = {}) => async (mod) => {
    const resolver = fakeDnsResolver(handlers);
    const log = [];
    const result = await capture(() => mod.probeDns(OWN_HOST, { log, resolver, ...extra }));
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
    const pending = () => new Promise(() => {});
    const resolver = { resolveTxt: pending, resolveMx: pending, resolveCaa: pending, cancel() {} };
    const log = [];
    const result = await capture(() => mod.probeDns(OWN_HOST, { log, timeoutMs: 10, resolver }));
    return { result, log };
  });
  await assertEquivalent('probeDns invalid-selector', pair, run(fullHandlers(), { dkimSelector: 'bad selector!' }));
  await assertEquivalent('probeDns selector-too-long', pair, run(fullHandlers(), { dkimSelector: 'a'.repeat(64) }));
  await assertEquivalent('probeDns pre-aborted', pair, async (mod) => {
    const resolver = fakeDnsResolver(fullHandlers());
    const controller = new AbortController();
    controller.abort();
    const log = [];
    const result = await capture(() => mod.probeDns(OWN_HOST, { log, resolver, signal: controller.signal }));
    return { result, calls: resolver.calls, log };
  });
  await assertEquivalent('probeDns disallowed-domain', pair, async (mod) => {
    const resolver = fakeDnsResolver(fullHandlers());
    const log = [];
    const result = await capture(() => mod.probeDns('example.invalid', { log, resolver }));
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
    for (const name of names) contents[name] = await readFile(join(outDir, name), 'utf8');
    return { names, contents };
  };
  // Fresh outDir per impl run; saved file paths are compared by basename
  // (the absolute prefix differs between runs by construction).
  const basenameSaved = (result) => {
    if (!result.ok || !Array.isArray(result.value)) return result;
    return {
      ok: true,
      value: result.value.map((entry) => ({
        ...entry,
        file: String(entry.file).split('/').pop(),
      })),
    };
  };
  const run = (transportFactory, urls, extraFor = () => ({})) => async (mod) => {
    seq += 1;
    const outDir = join(root, `run-${seq}`);
    const transport = transportFactory();
    const resolver = fakeResolver([PUBLIC_IP]);
    const log = [];
    const raw = await capture(() => mod.fetchScripts(urls, {
      outDir, log, resolver,
      httpRequest: transport.request, httpsRequest: transport.request,
      ...extraFor(),
    }));
    const saved = await readSaved(outDir).catch(() => ({ names: ['<outDir-missing>'], contents: {} }));
    return { outcome: { result: basenameSaved(raw), saved }, calls: transport.calls, resolverCalls: resolver.calls, log };
  };
  const url = (path) => `https://${OWN_HOST}${path}`;
  await assertEquivalent('fetchScripts save-200-skip-404', pair, run(
    () => fakeTransport([
      { status: 200, body: 'console.log(1);' },
      { status: 404, body: 'not found' },
    ]),
    [url('/a.js'), url('/missing.js')],
  ));
  await assertEquivalent('fetchScripts transport-error-continues', pair, run(
    () => fakeErrorThenTransport(
      Object.assign(new Error('socket boom'), { code: 'ECONNRESET' }),
      { status: 200, body: 'second();' },
    ),
    [url('/a.js'), url('/b.js')],
  ));
  await assertEquivalent('fetchScripts disallowed-url-rejects', pair, run(
    () => fakeTransport([{ status: 200, body: 'x();' }]),
    ['https://example.invalid/evil.js'],
  ));
  await assertEquivalent('fetchScripts assertConsent-throws-stops', pair, run(
    () => fakeTransport([{ status: 200, body: 'one();' }, { status: 200, body: 'two();' }]),
    [url('/a.js'), url('/b.js')],
    () => {
      let calls = 0;
      return {
        assertConsent: () => {
          calls += 1;
          if (calls > 1) throw new Error('consent lost');
        },
      };
    },
  ));
  await assertEquivalent('fetchScripts assertConsent-nonfunction', pair, run(
    () => fakeTransport([{ status: 200, body: 'one();' }]),
    [url('/a.js')],
    () => ({ assertConsent: 'yes' }),
  ));
  await assertEquivalent('fetchScripts pre-aborted', pair, async (mod) => {
    seq += 1;
    const outDir = join(root, `run-${seq}`);
    const transport = fakeTransport([{ status: 200, body: 'one();' }]);
    const controller = new AbortController();
    controller.abort();
    const log = [];
    const result = await capture(() => mod.fetchScripts([url('/a.js')], {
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
    POC_ROOT: mod.POC_ROOT,
    SECURI_ROOT: mod.SECURI_ROOT,
    TOOLS: { ...mod.TOOLS },
    toolsFrozen: Object.isFrozen(mod.TOOLS),
    LAB_TOOLS: mod.LAB_TOOLS,
    DEFAULT_LAB_TOOLS: mod.DEFAULT_LAB_TOOLS,
    NUCLEI_TAGS: mod.NUCLEI_TAGS,
    NUCLEI_EXCLUDED_TAGS: mod.NUCLEI_EXCLUDED_TAGS,
    NUCLEI_N1_EID: mod.NUCLEI_N1_EID,
    WAPITI_MODULES: mod.WAPITI_MODULES,
    NIKTO_TUNING: mod.NIKTO_TUNING,
    arraysFrozen: [mod.LAB_TOOLS, mod.DEFAULT_LAB_TOOLS, mod.NUCLEI_TAGS, mod.WAPITI_MODULES]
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
    await assertEquivalent(`labToolArgs ${tool}`, pair, (mod) =>
      mod.labToolArgs(tool, { target: LAB_TARGET, ...LAB_PATHS }));
  }
  await assertEquivalent('labToolArgs bogus-tool-throws', pair, (mod) =>
    mod.labToolArgs('bogus', { target: LAB_TARGET, ...LAB_PATHS }));
  await assertEquivalent('labToolArgs third-party-target', pair, (mod) =>
    mod.labToolArgs('nuclei', { target: 'https://example.com/', ...LAB_PATHS }));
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
  await assertEquivalent('zapPreflight both-missing', pair, (mod) =>
    mod.zapPreflight({ zapScript: FAKE_SCRIPT, zapPlanTemplate: FAKE_TEMPLATE, existsFn: () => false }));
  await assertEquivalent('zapPreflight template-missing', pair, (mod) =>
    mod.zapPreflight({
      zapScript: FAKE_SCRIPT, zapPlanTemplate: FAKE_TEMPLATE,
      existsFn: (path) => path === FAKE_SCRIPT,
    }));
  await assertEquivalent('zapPreflight both-present', pair, (mod) =>
    mod.zapPreflight({ zapScript: FAKE_SCRIPT, zapPlanTemplate: FAKE_TEMPLATE, existsFn: () => true }));
  await assertEquivalent('zapPreflight existsFn-throws-on-script', pair, (mod) =>
    mod.zapPreflight({
      zapScript: FAKE_SCRIPT, zapPlanTemplate: FAKE_TEMPLATE,
      existsFn: () => { throw new Error('exists boom'); },
    }));
  await assertEquivalent('zapPreflight existsFn-throws-on-template', pair, (mod) =>
    mod.zapPreflight({
      zapScript: FAKE_SCRIPT, zapPlanTemplate: FAKE_TEMPLATE,
      existsFn: (path) => {
        if (path === FAKE_TEMPLATE) throw new Error('exists boom');
        return true;
      },
    }));

  await assertEquivalent('normalizeManifest valid', pair, (mod) => {
    const out = mod.normalizeOfflineRevocationManifest(validManifest());
    return { out, frozen: Object.isFrozen(out), certFrozen: Object.isFrozen(out.certificates[0]) };
  });
  await assertEquivalent('normalizeManifest legacy-single-cert', pair, (mod) =>
    mod.normalizeOfflineRevocationManifest(legacyManifest()));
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
  await assertEquivalent('loadOffline host-mismatch', pair, (mod) =>
    mod.loadOfflineCrlRevocation(validManifest(), { now: fixedNow(), host: 'other.example.test' }));
  await assertEquivalent('loadOffline invalid-now-string', pair, (mod) =>
    mod.loadOfflineCrlRevocation(validManifest(), { now: '2026-12-12', host: OWN_HOST }));
  await assertEquivalent('loadOffline invalid-now-date', pair, (mod) =>
    mod.loadOfflineCrlRevocation(validManifest(), { now: new Date(NaN), host: OWN_HOST }));
  await assertEquivalent('loadOffline invalid-host', pair, (mod) =>
    mod.loadOfflineCrlRevocation(validManifest(), { now: fixedNow(), host: 123 }));
  await assertEquivalent('loadOffline invalid-manifest', pair, (mod) =>
    mod.loadOfflineCrlRevocation(null, { now: fixedNow() }));

  for (const [label, bad] of [['empty-string', ''], ['blank', '   '], ['null', null], ['number', 42]]) {
    await assertEquivalent(`offlineVerifierRunner invalid-${label}`, pair, (mod) =>
      mod.offlineVerifierRunner(bad));
  }
  const pickSpawn = (run) => ({
    status: run.status,
    signal: run.signal,
    stdout: run.stdout,
    stderr: run.stderr,
    errorCode: run.error?.code,
  });
  await assertEquivalent('offlineVerifierRunner bogus-kind', pair, (mod) => {
    const runner = mod.offlineVerifierRunner('/bin/true');
    return runner({ kind: 'bogus', directory: '/tmp/securi-al10-evidence', untrustedChain: false });
  });
  await assertEquivalent('offlineVerifierRunner relative-dir', pair, (mod) => {
    const runner = mod.offlineVerifierRunner('/bin/true');
    return runner({ kind: 'crl', directory: 'relative/dir', untrustedChain: false });
  });
  await assertEquivalent('offlineVerifierRunner /bin/true crl', pair, (mod) => {
    const runner = mod.offlineVerifierRunner('/bin/true');
    return pickSpawn(runner({ kind: 'crl', directory: '/tmp/securi-al10-evidence', untrustedChain: false }));
  });
  await assertEquivalent('offlineVerifierRunner missing-binary', pair, (mod) => {
    const runner = mod.offlineVerifierRunner('/nonexistent/securi-verifier');
    return pickSpawn(runner({ kind: 'ocsp', directory: '/tmp/securi-al10-evidence', untrustedChain: true }));
  });
});

test('AL03 modes: consent gate pass-through and runner denial paths', { timeout: 15000 }, async (t) => {
  const pair = await loadPair('modes');
  await assertEquivalent('openModesConsentGate no-record', pair, async (mod) => {
    const gate = await mod.openModesConsentGate({});
    gate.assertConsent();
    gate.stop();
    return { keys: Object.keys(gate).sort(), signalIsUndefined: gate.signal === undefined };
  });
  await assertEquivalent('openModesConsentGate signal-passthrough', pair, async (mod) => {
    const controller = new AbortController();
    const gate = await mod.openModesConsentGate({ signal: controller.signal });
    return { sameSignal: gate.signal === controller.signal };
  });

  const root = await tmpOut(t, 'securi-al10-modes-');
  let seq = 0;
  const freshRunDir = () => {
    seq += 1;
    return join(root, `run-${seq}`);
  };
  const denial = (makeArgs) => async (mod) => {
    const runDir = freshRunDir();
    await mkdir(runDir, { recursive: true });
    const result = await capture(() => mod[makeArgs.fn]({ runDir, ...makeArgs.args }));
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
  await assertEquivalent('runSimple no-arg-throws', pair, (mod) => mod.runSimple());
  await assertEquivalent('runTls no-arg-throws', pair, (mod) => mod.runTls());
  await assertEquivalent('runDetailLab no-arg-throws', pair, (mod) => mod.runDetailLab());
  await assertEquivalent('runInternal empty-args-throws', pair, (mod) => mod.runInternal({}));
  await assertEquivalent('runInternal no-arg-throws', pair, (mod) => mod.runInternal());
});

// ---- AL04 target-lock: 未移行 baseline (NOT equivalence evidence) ----------

test('AL04 target-lock baseline: acquire/release/contention (mjs only, 未移行)', { timeout: 15000 }, async (t) => {
  const { claimTargetLock } = await import(new URL('target-lock.mjs', SRC_URL).href);
  assert.equal(typeof claimTargetLock, 'function');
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
  await assert.rejects(
    claimTargetLock(out, { waitMs: 30, pollMs: 5, isAlive: () => true }),
    /待ち時間/,
    'live-owner claim times out after waitMs',
  );
  release2();
  assert.equal(existsSync(lockDir), false);
  comparisons += 1;
});

test('AL04 target-lock baseline: stale/legacy owners (mjs only, 未移行)', { timeout: 15000 }, async (t) => {
  const { claimTargetLock } = await import(new URL('target-lock.mjs', SRC_URL).href);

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
  await assert.rejects(
    claimTargetLock(outB, { waitMs: 0, isAlive: () => true }),
    /待ち時間/,
  );
  assert.deepEqual((await readdir(dirB)).sort(), [liveName], 'live marker untouched');

  // Legacy 'pid' file with a dead pid: refuse with manual-cleanup error.
  const outC = await tmpOut(t, 'securi-al10-lock-legacy-dead-');
  const dirC = join(outC, '.target-lock');
  await mkdir(dirC, { recursive: true });
  await writeFile(join(dirC, 'pid'), '999999\n');
  await assert.rejects(
    claimTargetLock(outC, { waitMs: 0, isAlive: () => false }),
    /旧形式/,
  );
  assert.deepEqual((await readdir(dirC)).sort(), ['pid'], 'legacy marker untouched');

  // Legacy 'pid' file with a live pid, and garbage content: treated as
  // held (never removed), so the claim simply times out.
  const outD = await tmpOut(t, 'securi-al10-lock-legacy-live-');
  const dirD = join(outD, '.target-lock');
  await mkdir(dirD, { recursive: true });
  await writeFile(join(dirD, 'pid'), '4242\n');
  await assert.rejects(
    claimTargetLock(outD, { waitMs: 0, isAlive: () => true }),
    /待ち時間/,
  );
  const outE = await tmpOut(t, 'securi-al10-lock-legacy-garbage-');
  const dirE = join(outE, '.target-lock');
  await mkdir(dirE, { recursive: true });
  await writeFile(join(dirE, 'pid'), 'not-a-pid\n');
  await assert.rejects(
    claimTargetLock(outE, { waitMs: 0, isAlive: () => false }),
    /待ち時間/,
  );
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
  test(`CODE-3 ${name}: runtime export surface identical (.mjs vs .mts)`, async (t) => {
    assert.equal(
      existsSync(fileURLToPath(new URL(`${name}.mts`, SRC_URL))),
      true,
      `${name}.mts must exist for pair equivalence`,
    );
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
    result: inputs.map((value) => [mod.isKnownSeverity(value), mod.normalizeSeverity(value), mod.maxSeverity(mod.normalizeSeverity(value), 'low')]),
  }));
});

test('CODE-3 normalize/common: makeFinding is deterministic incl. unknown collapse', async () => {
  const pair = await loadPair('normalize/common');
  await assertEquivalent('normalize/common makeFinding unknown severity/confidence', pair, (mod) => ({
    result: mod.makeFinding({
      tool: 'nuclei', severity: 'UNKNOWN', category: 'header:csp',
      target: 'http://127.0.0.1:3000/', title: 'Example Finding',
      evidence: 'Authorization: Bearer secret-token-value',
      confidence: 'bogus-confidence', cve: ['CVE-2024-0001'],
    }),
  }));
  await assertEquivalent('normalize/common makeFinding known values', pair, (mod) => ({
    result: mod.makeFinding({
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
    result: samples.map((value) => [mod.redact(value), mod.short(value, 40)]),
  }));
});

test('CODE-3 normalize/common: sort/dedupe/summarize/markKev ordering', async () => {
  const pair = await loadPair('normalize/common');
  await assertEquivalent('normalize/common finding pipeline', pair, (mod) => {
    const mk = (severity, title) => mod.makeFinding({
      tool: 'nuclei', severity, category: 'header:csp',
      target: 'http://127.0.0.1:3000/', title, evidence: 'e',
    });
    const findings = [mk('low', 'Bravo'), mk('critical', 'Alpha'), mk('low', 'Bravo'), mk('info', 'Charlie')];
    const deduped = mod.dedupe(findings);
    return {
      result: {
        sortedTitles: mod.sortFindings(findings).map((f) => f.title),
        dedupedCount: deduped.length,
        summary: mod.summarize(deduped),
        kevMarked: mod.markKev(deduped, ['CVE-2024-0001']).map((f) => [f.title, f.kev]),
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
      mod.classifyText(input.title),
      mod.classifyParts(input),
      mod.classifyFromCwe(input.extra ?? 'CWE-79'),
    ]),
  }));
});

const cmsGeneratorMeta = (content) => `<meta name="generator" content="${content}">`;

test('CODE-3 web-cms-detect: declared generator plus same-origin assets', async () => {
  const pair = await loadPair('web-cms-detect');
  await assertEquivalent('web-cms-detect wordpress declared+assets', pair, (mod) => ({
    result: mod.detectCmsComponents({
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
    result: mod.detectCmsComponents({
      pageUrl: 'https://example.com/',
      assetUrls: ['https://example.com/wp-content/themes/sample/style.css'],
    }),
  }));
  await assertEquivalent('web-cms-detect empty and non-object inputs', pair, (mod) => ({
    result: [mod.detectCmsComponents({}), mod.detectCmsComponents(null), mod.detectCmsComponents('junk')],
  }));
});

test('CODE-3 web-cms-detect: conflicting declared versions drop confidence and version', async () => {
  const pair = await loadPair('web-cms-detect');
  await assertEquivalent('web-cms-detect version conflict', pair, (mod) => ({
    result: mod.detectCmsComponents({
      html: `<html><head>${cmsGeneratorMeta('WordPress 6.5.2')}${cmsGeneratorMeta('WordPress 6.6.0')}</head></html>`,
      pageUrl: 'https://example.com/',
      assetUrls: ['https://example.com/wp-content/themes/sample/style.css'],
    }),
  }));
});

test('CODE-3 web-cms-detect: competing CMS products are both downgraded', async () => {
  const pair = await loadPair('web-cms-detect');
  await assertEquivalent('web-cms-detect competing cms', pair, (mod) => ({
    result: mod.detectCmsComponents({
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
    const parsed = mod.parseKev(fixture);
    return { result: { ...parsed, ids: [...parsed.ids].sort() } };
  });
  await assertEquivalent('kev parseKev count mismatch', pair, async (mod) => ({
    result: await capture(() => mod.parseKev({ ...fixture, count: 99 })),
  }));
  await assertEquivalent('kev parseKev bad cve id', pair, async (mod) => ({
    result: await capture(() => mod.parseKev({ vulnerabilities: [{ cveID: 'bad' }] })),
  }));
  await assertEquivalent('kev parseKev non-object inputs', pair, async (mod) => ({
    result: await capture(() => mod.parseKev('junk')),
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
  test(`P1SAFE ${name}: runtime export surface identical (.mjs vs .mts)`, async (t) => {
    assert.equal(
      existsSync(fileURLToPath(new URL(`${name}.mts`, SRC_URL))),
      true,
      `${name}.mts must exist for pair equivalence`,
    );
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
    result: inputs.map((value) => mod.classifyTarget(value)),
  }));
  await assertEquivalent('policy constants and own hosts', pair, (mod) => ({
    result: {
      LOOPBACK_HOSTS: mod.LOOPBACK_HOSTS,
      LAB_ORIGIN: mod.LAB_ORIGIN,
      BANNED_PHRASES: [...mod.BANNED_PHRASES],
      ownHosts: mod.getOwnHosts(),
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
    result: inputs.map((value) => mod.redactUrl(value)),
  }));
});

test('P1SAFE policy: assertModeAllowed gates simple/tls/detail plus unknown modes', async () => {
  const pair = await loadPair('policy');
  await assertEquivalent('policy assertModeAllowed matrix', pair, async (mod) => {
    const targets = {
      own: mod.classifyTarget(`https://${OWN_HOST}/`),
      lab: mod.classifyTarget('http://127.0.0.1:3000/'),
      refused: mod.classifyTarget('https://example.com/'),
    };
    const result = {};
    for (const [kind, target] of Object.entries(targets)) {
      result[kind] = {};
      for (const mode of ['simple', 'tls', 'detail', 'detailed', 'bogus']) {
        result[kind][mode] = await capture(() => mod.assertModeAllowed(mode, target));
      }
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
    result: inputs.map((value) => mod.lintProspectText(value)),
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
    result: inputs.map((value) => mod.cveIdsOf(value)),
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
    result: inputs.map((value) => mod.retireDedupeKey(value)),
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
    result: mod.normalizeRetire(report, {
      target: 'https://example.com/',
      urlByFile: { 'js/lib/jquery.min.js': 'https://example.com/js/lib/jquery.min.js' },
    }),
  }));
  await assertEquivalent('retire normalizeRetire empty inputs', pair, (mod) => ({
    result: [mod.normalizeRetire(null), mod.normalizeRetire({}), mod.normalizeRetire({ data: 'junk' })],
  }));
});

test('P1SAFE nonpublic: ranges and isPublicIPv4 boundary table', async () => {
  const pair = await loadPair('nonpublic');
  await assertEquivalent('nonpublic constants', pair, (mod) => ({
    result: {
      NONPUBLIC_CIDRS: mod.NONPUBLIC_CIDRS,
      NONPUBLIC_PREFIXES: mod.NONPUBLIC_PREFIXES,
      NONPUBLIC_SUBNETS: mod.NONPUBLIC_SUBNETS,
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
    result: inputs.map((value) => mod.isPublicIPv4(value)),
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
    result: cvssInputs.map((value) => mod.pickCvssV3(value)),
  }));
  const fixedInputs = [undefined, null, '', '>=4.17.19', '1.2.6, 0.2.4', ' >= 2.0 ,3.0', '1.0.0, 2.0.0, 3.0.0', 42];
  await assertEquivalent('trivy remediationText table', pair, (mod) => ({
    result: fixedInputs.map((value) => mod.remediationText('lodash', value)),
  }));
  await assertEquivalent('trivy dedupe key table', pair, (mod) => ({
    result: [
      mod.trivyDedupeKey({ pkgName: 'lodash', installedVersion: '4.17.20', vulnerabilityId: 'CVE-2021-23337' }),
      mod.trivyDedupeKey({ pkgName: undefined, installedVersion: null, vulnerabilityId: 7 }),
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
    result: mod.normalizeTrivy(report, { version: '0.50.0', mode: 'simple' }),
  }));
  await assertEquivalent('trivy normalizeTrivy default meta', pair, (mod) => ({
    result: mod.normalizeTrivy(report),
  }));
  await assertEquivalent('trivy normalizeTrivy non-record root', pair, (mod) => ({
    result: mod.normalizeTrivy(null),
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
    result: mod.niktoErrors(reports),
  }));
  await assertEquivalent('nikto normalizeNikto with target meta', pair, (mod) => ({
    result: mod.normalizeNikto(reports, { mode: 'simple', version: '2.5.0', target: 'https://example.test' }),
  }));
  await assertEquivalent('nikto invalid root', pair, (mod) => ({
    result: [mod.niktoErrors(null), mod.normalizeNikto('x', { mode: 'simple', version: '2.5.0' })],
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
    result: mod.selectModeChecks(checks, 'simple'),
  }));
  await assertEquivalent('web-mode-policy detailed passthrough', pair, (mod) => ({
    result: mod.selectModeChecks(checks, 'detailed'),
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
    result: mod.normalizeSemgrep(makeReport(), meta),
  }));
  await assertEquivalent('semgrep normalizeSemgrep empty report', pair, (mod) => ({
    result: mod.normalizeSemgrep({ results: [], errors: [] }, meta),
  }));
  await assertEquivalent('semgrep normalizeSemgrep malformed reports', pair, (mod) => ({
    result: [
      mod.normalizeSemgrep(null, meta),
      mod.normalizeSemgrep({ results: 'junk', errors: [{ detail: 'bad shape' }] }, meta),
      mod.normalizeSemgrep('junk'),
    ],
  }));
  await assertEquivalent('semgrep normalizeSemgrep prefixed version and no meta', pair, (mod) => ({
    result: [
      mod.normalizeSemgrep(makeReport(), { ...meta, version: 'semgrep 1.100.0' }),
      mod.normalizeSemgrep(makeReport()),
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
    result: mod.normalizeZap(makeReport(), meta),
  }));
  await assertEquivalent('zap normalizeZap version falls back to meta', pair, (mod) => {
    const report = makeReport();
    delete report['@version'];
    return { result: mod.normalizeZap(report, meta) };
  });
  await assertEquivalent('zap normalizeZap malformed reports', pair, (mod) => ({
    result: [mod.normalizeZap(null, meta), mod.normalizeZap({}, meta), mod.normalizeZap({ site: 'junk' }, meta)],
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
    result: mod.normalizeWapiti(makeReport(), meta),
  }));
  await assertEquivalent('wapiti normalizeWapiti meta fallback target/version', pair, (mod) => ({
    result: mod.normalizeWapiti(
      { vulnerabilities: { 'Plain Check': [{ module: 'm', info: 'i', level: 2, path: '/p', http_request: 'GET /p HTTP/1.1' }] } },
      meta,
    ),
  }));
  await assertEquivalent('wapiti normalizeWapiti malformed reports', pair, (mod) => ({
    result: [
      mod.normalizeWapiti(null, meta),
      mod.normalizeWapiti({ vulnerabilities: 'junk' }, meta),
      mod.normalizeWapiti('junk', meta),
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
    result: mod.scanHtml(makeHtml(), OWN_TARGET),
  }));
  await assertEquivalent('html scanHtml base href overrides relative resolution', pair, (mod) => ({
    result: mod.scanHtml(
      '<base href="https://cdn.example.net/assets/"><script src="app.js"></script><img src="http://legacy.example/b.png">',
      OWN_TARGET,
    ),
  }));
  await assertEquivalent('html scanHtml non-string and empty inputs', pair, (mod) => ({
    result: [
      mod.scanHtml(null, OWN_TARGET),
      mod.scanHtml(undefined, OWN_TARGET),
      mod.scanHtml(42, OWN_TARGET),
      mod.scanHtml('', OWN_TARGET),
    ],
  }));
  await assertEquivalent('html scanHtml invalid base URL throws identically', pair, (mod) => ({
    result: mod.scanHtml('<script src="/x.js"></script>', 'not a url'),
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
  test(`R20-03 ${name}: runtime export surface identical (.mjs vs .mts)`, async (t) => {
    assert.equal(
      existsSync(fileURLToPath(new URL(`${name}.mts`, SRC_URL))),
      true,
      `${name}.mts must exist for pair equivalence`,
    );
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
    result: mod.normalizeNuclei(makeJsonl(), meta),
  }));
  await assertEquivalent('nuclei normalizeNuclei version without prefix', pair, (mod) => ({
    result: mod.normalizeNuclei(makeJsonl(), { ...meta, version: '3.11.1' }),
  }));
  await assertEquivalent('nuclei normalizeNuclei empty inputs', pair, (mod) => ({
    result: [mod.normalizeNuclei('', meta), mod.normalizeNuclei('\n\n', meta)],
  }));
});

test('R20-03 normalize/nuclei: broken lines throw in normalizeNuclei but are counted by readNucleiFindings', async () => {
  const pair = await loadPair('normalize/nuclei');
  const meta = { mode: 'detail', version: 'nuclei 3.11.1' };
  const goodLine = JSON.stringify({ 'template-id': 'a', info: { name: 'A', severity: 'info' }, 'matched-at': 'https://example.test/' });
  await assertEquivalent('nuclei normalizeNuclei broken JSON line', pair, (mod) => ({
    result: mod.normalizeNuclei(`${goodLine}\n{"broken`, meta),
  }));
  await assertEquivalent('nuclei normalizeNuclei non-record line', pair, (mod) => ({
    result: mod.normalizeNuclei('42', meta),
  }));
  await assertEquivalent('nuclei normalizeNuclei non-record info', pair, (mod) => ({
    result: mod.normalizeNuclei('{"info":"junk"}', meta),
  }));
  await assertEquivalent('nuclei normalizeNuclei null text', pair, (mod) => ({
    result: mod.normalizeNuclei(null, meta),
  }));
  await assertEquivalent('nuclei readNucleiFindings counts rejected lines', pair, (mod) => ({
    result: mod.readNucleiFindings(`${goodLine}\n{"broken\n42\n\n${goodLine}`, meta),
  }));
  await assertEquivalent('nuclei readNucleiFindings empty input', pair, (mod) => ({
    result: mod.readNucleiFindings('', meta),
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
    result: localInputs.map((value) => mod.isLocalWarning(value)),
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
    result: statusInputs.map((value) => mod.testsslScanStatus(value)),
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
    result: mod.normalizeTestssl(makeEntries(), meta),
  }));
  await assertEquivalent('testssl normalizeTestssl default meta and prefixed version', pair, (mod) => ({
    result: [
      mod.normalizeTestssl(makeEntries()),
      mod.normalizeTestssl(makeEntries(), { ...meta, version: '3.3dev' }),
    ],
  }));
  await assertEquivalent('testssl normalizeTestssl interrupted and unknown severity', pair, (mod) => ({
    result: [
      mod.normalizeTestssl([
        { id: 'scanProblem', severity: 'FATAL', finding: "Can't connect to host" },
        { id: 'scanTime', severity: 'INFO', finding: 'Scan interrupted' },
      ], meta),
      mod.normalizeTestssl([
        { id: 'cipher_order', severity: 'WARN', finding: 'x' },
        { id: 'unknown_severity', severity: 'new', finding: 'x' },
        null,
      ], meta),
    ],
  }));
  await assertEquivalent('testssl normalizeTestssl empty and non-array inputs', pair, (mod) => ({
    result: [mod.normalizeTestssl([], meta), mod.normalizeTestssl(null, meta), mod.normalizeTestssl('junk', meta)],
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
    result: urlInputs.map((value) => mod.normalizeUrl(value)),
  }));
  const keyInputs = ['password', 'api_key', 'next', 'session_id', '', ' TOKEN ', 'refresh_token'];
  await assertEquivalent('dedup isSensitiveQueryKey table', pair, (mod) => ({
    result: keyInputs.map((value) => mod.isSensitiveQueryKey(value)),
  }));
  const severityInputs = ['critical', 'HIGH', 'moderate', 'informational', 'なし', 'banana', '', undefined, 9.8, 7, 4, 0.5, 0, -1, Number.NaN, Number.POSITIVE_INFINITY];
  await assertEquivalent('dedup normalizeSeverity table', pair, (mod) => ({
    result: severityInputs.map((value) => mod.normalizeSeverity(value)),
  }));
  await assertEquivalent('dedup severityRank and text helpers table', pair, (mod) => ({
    result: {
      ranks: ['critical', 'high', 'medium', 'low', 'info', 'none', 'unknown', 'bogus'].map((value) => mod.severityRank(value)),
      locations: [undefined, '  Form   INPUT ', '', 'x'.repeat(200)].map((value) => mod.summarizeLocation(value)),
      cves: [undefined, ' cve-2021-44228 ', 'bad', ''].map((value) => mod.normalizeCve(value)),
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
    result: mod.deduplicateFindings(makeFindings()),
  }));
  await assertEquivalent('dedup deduplicateFindings empty input', pair, (mod) => ({
    result: mod.deduplicateFindings([]),
  }));
  await assertEquivalent('dedup helpers reject non-string/non-iterable inputs identically', pair, async (mod) => ({
    result: [
      await capture(() => mod.normalizeUrl(42)),
      await capture(() => mod.isSensitiveQueryKey(42)),
      await capture(() => mod.deduplicateFindings(null)),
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
      FINDING_CLASSIFICATIONS: mod.FINDING_CLASSIFICATIONS,
      WEB_FINDING_SEVERITIES: mod.WEB_FINDING_SEVERITIES,
    },
  }));
  await assertEquivalent('web-finding-normalize convertFinding full material', pair, (mod) => ({
    result: mod.convertFinding(base({
      cve: ['cve-2026-12345'], cwe: ['CWE-79'], cvss: 6.1,
      references: ['https://owasp.org/www-community/attacks/xss/'],
      fixedVersion: '2.4.1', scannedAt: '2026-12-13T09:00:00+09:00',
      classification: '確認された脆弱性',
    })),
  }));
  await assertEquivalent('web-finding-normalize convertFinding severity aliases and pending', pair, (mod) => ({
    result: [
      mod.convertFinding(base({ severity: 'moderate' })),
      mod.convertFinding(base({ severity: 9.8 })),
      mod.convertFinding(base({ severity: 'WARN' })),
      mod.convertFinding(base({ severity: 'high', evidence: '' })),
      mod.convertFinding(base({ severity: undefined })),
      mod.convertFinding(base({ cwe: '不明な値' })),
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
    const forward = mod.convertFindings(makeInputs());
    const reversed = mod.convertFindings(makeInputs().reverse());
    return { result: { forward, reversed } };
  });
  await assertEquivalent('web-finding-normalize compareCommonFindings signs', pair, (mod) => {
    const high = mod.convertFinding(make({ title: 'Critical RCE', severity: 'critical' }));
    const low = mod.convertFinding(make({ title: 'Weak TLS', severity: 'low' }));
    const same = mod.convertFinding(make({ title: 'Critical RCE', severity: 'critical' }));
    return {
      result: [
        mod.compareCommonFindings(high, low),
        mod.compareCommonFindings(low, high),
        mod.compareCommonFindings(high, same),
      ],
    };
  });
  await assertEquivalent('web-finding-normalize converters reject null identically', pair, async (mod) => ({
    result: [
      await capture(() => mod.convertFinding(null)),
      await capture(() => mod.convertFindings(null)),
      await capture(() => mod.compareCommonFindings(null, null)),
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
    result: mod.detectWordPress(makeDetected()),
  }));
  await assertEquivalent('web-wp-detect asset-only hints stay unversioned', pair, (mod) => ({
    result: mod.detectWordPress({
      html: '<script src="/wp-includes/js/dist/hooks.min.js"></script>',
      assetUrls: ['https://example.com/wp-content/plugins/akismet/akismet.js'],
    }),
  }));
  await assertEquivalent('web-wp-detect unrelated and empty inputs', pair, (mod) => ({
    result: [
      mod.detectWordPress({
        html: '<html><head><title>Plain page</title></head><body><script src="https://example.com/_next/static/chunks/main.js"></script></body></html>',
        headers: { 'content-type': 'text/html; charset=utf-8' },
        assetUrls: ['https://example.com/_next/static/chunks/main.js'],
      }),
      mod.detectWordPress({}),
      mod.detectWordPress({ html: '', headers: {}, assetUrls: [] }),
    ],
  }));
  await assertEquivalent('web-wp-detect missing input throws identically', pair, async (mod) => ({
    result: [
      await capture(() => mod.detectWordPress()),
      await capture(() => mod.detectWordPress(null)),
    ],
  }));
});

test('R20-03 own-host: getters derive from the pinned SECURI_OWN_HOST', async () => {
  const pair = await loadPair('own-host');
  await assertEquivalent('own-host getters', pair, (mod) => ({
    result: {
      host: mod.getOwnHost(),
      wwwHost: mod.getOwnWwwHost(),
      origin: mod.getOwnOrigin(),
      target: mod.getOwnTarget(),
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
  test(`R20-03 ${name}: runtime export surface identical (.mjs vs .mts)`, async (t) => {
    assert.equal(
      existsSync(fileURLToPath(new URL(`${name}.mts`, SRC_URL))),
      true,
      `${name}.mts must exist for pair equivalence`,
    );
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
    result: mod.projectLifecycle(makeRaw(), 'a'.repeat(64)),
  }));
  await assertEquivalent('eol project+prepare round trip and freeze', pair, async (mod) => {
    const snapshot = mod.projectLifecycle(makeRaw(), 'a'.repeat(64));
    return {
      result: {
        prepared: mod.prepareLifecycle([snapshot]),
        frozen: Object.isFrozen(mod.prepareLifecycle([snapshot])[0].releases),
        duplicate: await capture(() => mod.prepareLifecycle([{ ...snapshot, releases: [snapshot.releases[0], snapshot.releases[0]] }])),
      },
    };
  });
  await assertEquivalent('eol projectLifecycle rejects bad digest/date/product', pair, async (mod) => ({
    result: [
      await capture(() => mod.projectLifecycle(makeRaw(), 'not-a-digest')),
      await capture(() => mod.projectLifecycle({ result: { name: 'vue', releases: [] } }, 'a'.repeat(64))),
      await capture(() => mod.projectLifecycle({ generated_at: '2026-12-01T00:00:00Z', result: { name: 'angular', releases: [] } }, 'a'.repeat(64))),
      await capture(() => mod.projectLifecycle(null, 'a'.repeat(64))),
      await capture(() => mod.prepareLifecycle('not-an-array')),
      await capture(() => mod.prepareLifecycle([])),
    ],
  }));
});

test('R20-03 web-eol: inspectLifecycle with explicit now (review/stale/unmatched/distributor)', async () => {
  const pair = await loadPair('web-eol');
  const makeSnapshot = (mod) => mod.projectLifecycle({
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
    const dated = { ...snapshot, releases: [{ ...snapshot.releases[1], securityEndedOn: '2026-12-11' }] };
    return {
      result: [
        mod.inspectLifecycle([{ name: 'vue', version: '2.7.16' }, { name: 'vue', version: '3.5.47' }], [snapshot], NOW_E),
        mod.inspectLifecycle([{ name: 'vue', version: '2.7.16', method: 'filecontent' }], [snapshot], NOW_E),
        mod.inspectLifecycle([{ name: 'vue', version: '2.7.16' }], [snapshot], new Date('2027-02-12T00:00:00Z')),
        mod.inspectLifecycle([{ name: 'vue', version: '2.7.16-rc.1' }, { name: 'vue', version: '9.0.0' }], [snapshot], NOW_E),
        mod.inspectLifecycle([{ name: 'vue', version: '2.7.16-patched', method: 'filecontent' }], [snapshot], NOW_E),
        mod.inspectLifecycle([{ name: 'vue', version: '2.7.16.min' }], [snapshot], NOW_E),
        mod.inspectLifecycle([], [snapshot], NOW_E),
        mod.inspectLifecycle(null, null, NOW_E),
        mod.inspectLifecycle([{ name: 'vue', version: '3.5.47' }], [dated], new Date('2026-12-10T00:00:00Z')),
        mod.inspectLifecycle([{ name: 'vue', version: '3.5.47' }], [dated], NOW_E),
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
    `# END ${declared} entries`,
  ].join('\n'));
  const NOW_R = Date.parse('2026-12-12T01:00:00Z');
  await assertEquivalent('reputation constants', pair, (mod) => ({
    result: {
      FEODO_PAGE: mod.FEODO_PAGE,
      FEODO_TERMS: mod.FEODO_TERMS,
      FEODO_MAX_AGE: mod.FEODO_MAX_AGE,
      FEODO_FAILURE_REASONS: mod.FEODO_FAILURE_REASONS,
      reasonsFrozen: Object.isFrozen(mod.FEODO_FAILURE_REASONS),
    },
  }));
  await assertEquivalent('reputation PSBL prepare+inspect explicit now', pair, async (mod) => {
    const data = Buffer.from('192.0.2.1\n');
    const digest = sha256(data);
    const local = mod.prepareLocalPsbl(data, '2026-12-12T00:00:00Z', digest);
    return {
      result: {
        snapshot: local,
        badDigest: await capture(() => mod.prepareLocalPsbl(data, '2026-12-12T00:00:00Z', 'a'.repeat(64))),
        badTime: await capture(() => mod.prepareLocalPsbl(data, 'not-a-time', digest)),
        checks: [
          mod.inspectLocalPsbl('192.0.2.1', local, NOW_R),
          mod.inspectLocalPsbl('192.0.2.2', local, NOW_R),
          mod.inspectLocalPsbl(undefined, local, NOW_R),
          mod.inspectLocalPsbl('192.0.2.1', undefined, NOW_R),
          mod.inspectLocalPsbl('192.0.2.1', local, NOW_R + 48 * 3600000),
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
    const snapshot = mod.prepareCarpathianSnapshot(data, sha256(data));
    return {
      result: {
        snapshot,
        badDigest: await capture(() => mod.prepareCarpathianSnapshot(data, 'a'.repeat(64))),
        badWindow: await capture(() => {
          const bad = Buffer.from(JSON.stringify({ ...doc, expiresAt: '2026-12-12T03:00:00.000Z' }));
          return mod.prepareCarpathianSnapshot(bad, sha256(bad));
        }),
        checks: [
          mod.inspectCarpathianSnapshot('192.0.2.1', snapshot, NOW_R),
          mod.inspectCarpathianSnapshot('203.0.113.9', snapshot, NOW_R),
          mod.inspectCarpathianSnapshot(null, snapshot, NOW_R),
          mod.inspectCarpathianSnapshot('192.0.2.1', undefined, NOW_R),
          mod.inspectCarpathianSnapshot('192.0.2.1', snapshot, NOW_R + 2 * 3600000),
        ],
      },
    };
  });
  await assertEquivalent('reputation Feodo prepare+inspect+describe explicit now', pair, async (mod) => {
    const data = feodoData(['192.0.2.1']);
    const fresh = mod.prepareFeodoSnapshot(data, '2026-12-12T00:14:00Z', sha256(data));
    const cut = feodoData(['192.0.2.1'], 2);
    const failed = mod.recordFeodoFailure({
      attemptedAt: '2026-12-12T00:04:00Z', reason: 'timeout',
      previous: { collectedAt: '2026-12-12T00:01:00Z', publishedAt: '2026-12-12T00:00:00Z' },
    });
    const NOW_F = Date.parse('2026-12-12T00:14:00Z');
    return {
      result: {
        snapshot: fresh,
        truncated: await capture(() => mod.prepareFeodoSnapshot(cut, '2026-12-12T00:05:00Z', sha256(cut))),
        badDigest: await capture(() => mod.prepareFeodoSnapshot(data, '2026-12-12T00:14:00Z', 'a'.repeat(64))),
        badReason: await capture(() => mod.recordFeodoFailure({ reason: 'raw error text' })),
        failureBare: mod.recordFeodoFailure({ reason: 'cache-invalid' }),
        validate: [
          await capture(() => mod.validateReputationSnapshot(undefined, 'feodo')),
          await capture(() => mod.validateReputationSnapshot(fresh, 'feodo')),
          await capture(() => mod.validateReputationSnapshot(fresh, 'psbl')),
          await capture(() => mod.validateReputationSnapshot({}, 'feodo')),
        ],
        checks: [
          mod.inspectFeodoSnapshot('192.0.2.1', fresh, NOW_F),
          mod.inspectFeodoSnapshot('192.0.2.2', fresh, NOW_F),
          mod.inspectFeodoSnapshot('not-an-ip', fresh, NOW_F),
          mod.inspectFeodoSnapshot(undefined, fresh, NOW_F),
          mod.inspectFeodoSnapshot('192.0.2.1', fresh, NOW_F + 120000),
          mod.inspectFeodoSnapshot('192.0.2.1', failed, NOW_F),
          mod.inspectFeodoSnapshot('192.0.2.1', undefined, NOW_F),
        ],
        described: [undefined, failed, mod.recordFeodoFailure({ reason: 'cache-invalid' }), fresh]
          .map((item) => mod.describeFeodoSnapshot(item, NOW_F)),
        describedStale: mod.describeFeodoSnapshot(fresh, Date.parse('2026-12-12T00:15:01Z')),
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
      GHSA_LICENSE_URL: mod.GHSA_LICENSE_URL,
      MAX_DATA_AGE_DAYS: mod.MAX_DATA_AGE_DAYS,
      RETIRE_FORMAT: mod.RETIRE_FORMAT,
      SCRIPT_LIMITS: mod.SCRIPT_LIMITS,
      limitsFrozen: Object.isFrozen(mod.SCRIPT_LIMITS),
    },
  }));
  await assertEquivalent('advisories isRetireAtOrAbove/classifyVersion/isContentMethod tables', pair, (mod) => ({
    result: {
      atOrAbove: [
        ['1.9.0', '1.9.0b1'], ['1.8.3', '1.9.0b1'], ['3.0.0-rc.1', '3.0.0'], ['3.0.0', '3.0.0-rc.1'],
        ['1.12.4-wp', '1.12.4'], ['1.12.4-wp', '1.12.3'], ['2.10.0', '2.9.9'], ['1.0', '1.0.0'],
        ['garbage', '1.0.0'], [null, '1.0.0'], ['1.0.0', undefined], [42, '1.0.0'],
      ].map(([l, r]) => mod.isRetireAtOrAbove(l, r)),
      classified: ['3.4.1', '3.4.1.slim.min', '1.9.0b1', '3.0.0-rc.1', '1.0.0.beta.3', '1.12.4-wp',
        '2.2.4-patched', undefined, '', 'v1.2.3', '1.2.3 ', 'a.b.c', null, 123]
        .map((v) => ({ ...mod.classifyVersion(v) })),
      contentMethod: ['GET', 'get', 'POST', 'PUT', 'DELETE', 'HEAD', undefined, null, 42]
        .map((m) => mod.isContentMethod(m)),
    },
  }));
});

test('R20-03 web-advisories: Retire projections, detection helpers, script selection', async () => {
  const pair = await loadPair('web-advisories');
  await assertEquivalent('advisories projections and rejection paths', pair, async (mod) => {
    const snapshot = mod.projectRetireRepository(ADV_REPOSITORY, ADV_SOURCE, ADV_DIGEST, ADV_PUBLISHED);
    const tampered = JSON.parse(JSON.stringify(snapshot));
    tampered.components[0].rules[0].below = '1.0 <script>';
    return {
      result: {
        snapshot,
        roundTrip: mod.prepareRetireCatalog(JSON.parse(JSON.stringify(snapshot))),
        legacy: mod.projectRetireAdvisories(ADV_REPOSITORY, ADV_SOURCE, ADV_DIGEST),
        legacyDated: mod.projectRetireAdvisories(ADV_REPOSITORY, ADV_SOURCE, ADV_DIGEST, ADV_PUBLISHED),
        badSource: await capture(() => mod.projectRetireRepository(ADV_REPOSITORY, ADV_SOURCE.replace('a'.repeat(40), 'main'), ADV_DIGEST, ADV_PUBLISHED)),
        missingPublished: await capture(() => mod.projectRetireRepository(ADV_REPOSITORY, ADV_SOURCE, ADV_DIGEST)),
        tamperedCatalog: await capture(() => mod.prepareRetireCatalog(tampered)),
        prepareNull: await capture(() => mod.prepareRetireCatalog(null)),
      },
    };
  });
  await assertEquivalent('advisories reference/content detection and selection', pair, (mod) => {
    const snapshot = mod.projectRetireRepository(ADV_REPOSITORY, ADV_SOURCE, ADV_DIGEST, ADV_PUBLISHED);
    return {
      result: {
        reference: mod.detectReferenceComponents([
          'https://example.test/jquery-1.6.1.min.js',
          'https://example.test/assets/handlebars-4.0.0.js',
          'https://example.test/unrelated.js',
          'not a url',
        ], snapshot),
        referenceEmptyRules: mod.detectReferenceComponents(['https://owner.example/a.js'], { rules: [] }),
        content: mod.detectContentComponents('/*! jQuery v1.6.1 | (c) example */\nvar a=1;', snapshot),
        contentNone: mod.detectContentComponents('/* no library */', snapshot),
        contentTooLarge: mod.detectContentComponents('x'.repeat(20), snapshot, { maxBytes: 10 }),
        selection: mod.selectSameOriginScripts('https://example.test/page', [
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
      await capture(() => mod.selectSameOriginScripts(42, [])),
      await capture(() => mod.selectSameOriginScripts('not a url', [])),
      await capture(() => mod.selectSameOriginScripts(null, null)),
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
        projected: mod.projectKevCatalog(content, sha),
        prepared: mod.prepareKevCatalog({ catalogVersion: '2026.12.11', sha256: sha, ids: ['CVE-2024-11111'] }),
        missingSha: await capture(() => mod.projectKevCatalog(content)),
        digestMismatch: await capture(() => mod.projectKevCatalog(Buffer.concat([content, Buffer.from('\n')]), sha)),
        badCatalog: await capture(() => mod.prepareKevCatalog({ catalogVersion: '2026.12.11', sha256: 'invalid', ids: ['CVE-2024-11111'] })),
        dupIds: await capture(() => mod.prepareKevCatalog({ catalogVersion: '2026.12.11', sha256: sha, ids: ['CVE-2024-11111', 'CVE-2024-11111'] })),
        freshTable: [
          ['2026.12.11', NOW_A], ['2026.12.13', NOW_A], ['2026.12.14', NOW_A],
          ['2026.10.28', NOW_A], ['2026.10.27', NOW_A], ['2026.02.31', NOW_A],
          [undefined, NOW_A], ['2026.12.01', new Date('invalid')], [null, NOW_A], [42, NOW_A],
        ].map(([v, n]) => mod.isKevCatalogFresh(v, n)),
        freshCustomAge: mod.isKevCatalogFresh('2026.12.11', NOW_A, 0),
      },
    };
  });
  await assertEquivalent('advisories inspectAdvisories/inspectAdvisoryChecks explicit now', pair, (mod) => {
    const snapshot = mod.projectRetireRepository(ADV_REPOSITORY, ADV_SOURCE, ADV_DIGEST, ADV_PUBLISHED);
    const components = [
      { name: 'jquery', version: '1.6.1', method: 'filecontent' },
      { name: 'jquery', version: '3.3.1', method: 'uri' },
      { name: 'jquery', version: '1.12.4-wp', method: 'filecontent' },
      { name: 'handlebars', version: '4.0.0' },
      { name: 'jquery', version: '3.7.1', method: 'filecontent' },
    ];
    return {
      result: {
        checks: mod.inspectAdvisoryChecks(components, snapshot, advKevCatalog(), { now: NOW_A }),
        single: mod.inspectAdvisories([{ name: 'jquery', version: '1.6.1' }], snapshot, { now: NOW_A }),
        emptyComponents: mod.inspectAdvisories([], snapshot, { now: NOW_A }),
        staleSnapshot: mod.inspectAdvisories(components, snapshot, { now: new Date(Date.parse(ADV_PUBLISHED) + 46 * DAY) }),
        beforePublish: mod.inspectAdvisories(components, snapshot, { now: new Date(Date.parse(ADV_PUBLISHED) - DAY) }),
        noKevCatalog: mod.inspectAdvisoryChecks(components, snapshot, undefined, { now: NOW_A }),
        badKevCatalog: mod.inspectAdvisoryChecks(components, snapshot, { nope: true }, { now: NOW_A }),
      },
    };
  });
  await assertEquivalent('advisories classifyRetireResults synthetic and null', pair, (mod) => ({
    result: [
      mod.classifyRetireResults({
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
      mod.classifyRetireResults(null),
      mod.classifyRetireResults({}),
      mod.classifyRetireResults('garbage'),
    ],
  }));
});

test('R20-03 web-advisories: collectScriptEvidence throw/no-fetch paths only (fetched path skipped)', async () => {
  const pair = await loadPair('web-advisories');
  await assertEquivalent('advisories collectScriptEvidence deterministic paths', pair, async (mod) => {
    const snapshot = mod.projectRetireRepository(ADV_REPOSITORY, ADV_SOURCE, ADV_DIGEST, ADV_PUBLISHED);
    return {
      result: [
        await capture(() => mod.collectScriptEvidence({ target: 42 })),
        await capture(() => mod.collectScriptEvidence({ target: 'https://example.test/', allowedHosts: ['other.example'] })),
        await capture(() => mod.collectScriptEvidence({ target: 'http://example.test/', allowedHosts: ['example.test'] })),
        await capture(() => mod.collectScriptEvidence({
          target: 'https://example.test/', allowedHosts: ['example.test'],
          sameOriginScripts: ['https://example.test/jquery-1.6.1.min.js'],
        })),
        await capture(() => mod.collectScriptEvidence({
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
      rank: mod.FRESHNESS_RANK,
      parsed: [
        new Date(NOW_F), new Date('invalid'), NOW_F, 0, Number.NaN, Number.POSITIVE_INFINITY,
        NOW_FISO, ' 2026-01-15T12:00:00.000Z ', 'not-a-date', '', '   ', null, undefined, {}, [], true,
      ].map((v) => mod.parseSnapshotTime(v)),
    },
  }));
  await assertEquivalent('freshness evaluateFreshness status table', pair, (mod) => ({
    result: [
      mod.evaluateFreshness(meta(), NOW_FISO),
      mod.evaluateFreshness(meta({ expiresAt: NOW_FISO }), NOW_FISO),
      mod.evaluateFreshness(meta({ expiresAt: NOW_FISO }), NOW_F - 1),
      mod.evaluateFreshness(meta({ fetchedAt: NOW_F - HOUR, expiresAt: NOW_F + DAY_MS }), NOW_F),
      mod.evaluateFreshness(meta(), NOW_FISO, { staleAfterMs: HOUR }),
      mod.evaluateFreshness(meta({ expiresAt: undefined }), NOW_FISO, { staleAfterMs: 2 * HOUR, expiredAfterMs: DAY_MS }),
      mod.evaluateFreshness(meta({ expiresAt: undefined }), NOW_FISO, { expiredAfterMs: HOUR }),
      mod.evaluateFreshness(meta(), NOW_FISO, { staleAfterMs: 2 * HOUR, expiredAfterMs: HOUR }),
      mod.evaluateFreshness(meta(), NOW_FISO, { staleAfterMs: -1 }),
      mod.evaluateFreshness(meta({ version: '' }), NOW_FISO),
      mod.evaluateFreshness(meta({ source: '  ' }), NOW_FISO),
      mod.evaluateFreshness(meta({ fetchedAt: undefined }), NOW_FISO),
      mod.evaluateFreshness(meta({ fetchFailed: true }), NOW_FISO),
      mod.evaluateFreshness(meta({ fetchError: 'boom' }), NOW_FISO),
      mod.evaluateFreshness(meta({ fetchedAt: '2026-01-15T13:00:00.000Z' }), NOW_FISO),
      mod.evaluateFreshness(meta({ fetchedAt: '2026-01-15T13:00:00.000Z' }), NOW_FISO, { clockSkewToleranceMs: 2 * HOUR }),
      mod.evaluateFreshness(meta({ expiresAt: 'garbage' }), NOW_FISO),
      mod.evaluateFreshness(meta({ expiresAt: '2026-01-14T00:00:00.000Z' }), NOW_FISO),
      mod.evaluateFreshness(meta({ expiresAt: undefined }), NOW_FISO),
      mod.evaluateFreshness(null, NOW_FISO),
      mod.evaluateFreshness(undefined, NOW_FISO),
      mod.evaluateFreshness(meta(), 'not-a-date'),
      mod.evaluateFreshness(meta(), new Date('invalid')),
    ],
  }));
  await assertEquivalent('freshness weakest/merge/merged/isFreshSnapshot', pair, (mod) => {
    const fresh = mod.evaluateFreshness(meta(), NOW_FISO);
    const stale = mod.evaluateFreshness(meta(), NOW_FISO, { staleAfterMs: HOUR });
    const expired = mod.evaluateFreshness(meta({ expiresAt: NOW_FISO }), NOW_FISO);
    const unknown = mod.evaluateFreshness(null, NOW_FISO);
    return {
      result: {
        weakest: [
          mod.weakestStatus([]), mod.weakestStatus(['fresh']), mod.weakestStatus(['fresh', 'stale']),
          mod.weakestStatus(['stale', 'unknown', 'fresh']), mod.weakestStatus(['unknown', 'expired']),
          mod.weakestStatus(['bogus']),
        ],
        merged: [
          mod.mergeFreshnessAssessments([]),
          mod.mergeFreshnessAssessments([fresh]),
          mod.mergeFreshnessAssessments([fresh, stale]),
          mod.mergeFreshnessAssessments([fresh, expired, unknown]),
        ],
        mergedEval: mod.evaluateMergedFreshness(
          [meta(), meta({ fetchFailed: true }), meta({ expiresAt: NOW_FISO })], NOW_FISO),
        isFresh: [
          mod.isFreshSnapshot('cisa-kev', '2026-01-15', '2026-01-15T00:00:00.000Z', NOW_FISO, DAY_MS),
          mod.isFreshSnapshot('cisa-kev', '2026-01-15', NOW_F - DAY_MS, NOW_F, DAY_MS),
          mod.isFreshSnapshot('cisa-kev', '2026-01-15', NOW_F - DAY_MS - 1, NOW_F, DAY_MS),
          mod.isFreshSnapshot('cisa-kev', '2026-01-15', NOW_F + 2 * HOUR, NOW_F, DAY_MS, HOUR),
          mod.isFreshSnapshot('cisa-kev', '2026-01-15', 'garbage', NOW_F, DAY_MS),
          mod.isFreshSnapshot('', '2026-01-15', NOW_F - HOUR, NOW_F, DAY_MS),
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
      states: mod.FINDING_LIFECYCLE_STATES,
      statesFrozen: Object.isFrozen(mod.FINDING_LIFECYCLE_STATES),
      comparable: [
        mod.isCoverageComparable(null), mod.isCoverageComparable(undefined),
        mod.isCoverageComparable(completeCoverage), mod.isCoverageComparable(unknownCoverage),
        mod.isCoverageComparable({ ...completeCoverage, eligible: 0, evaluated: 0 }),
        mod.isCoverageComparable({ ...completeCoverage, evaluated: 2 }),
        mod.isCoverageComparable('garbage'), mod.isCoverageComparable({}),
      ],
      evaluatedIn: [
        mod.isEvaluatedInSnapshot('fp-a', snap('S1', [obs('fp-a')])),
        mod.isEvaluatedInSnapshot('fp-a', snap('S1', [obs('fp-a', { evaluated: false })])),
        mod.isEvaluatedInSnapshot('fp-a', snap('S1', [], { unevaluatedFingerprints: ['fp-a'] })),
        mod.isEvaluatedInSnapshot('fp-a', snap('S1', [], { evaluatedFingerprints: ['fp-a'] })),
        mod.isEvaluatedInSnapshot('fp-a', snap('S1', [], { evaluatedFingerprints: ['fp-b'] })),
        mod.isEvaluatedInSnapshot('fp-a', snap('S1', [], { coverage: completeCoverage })),
        mod.isEvaluatedInSnapshot('fp-a', snap('S1', [], { coverage: unknownCoverage })),
        mod.isEvaluatedInSnapshot('fp-a', snap('S1', [], { jobState: 'partial', coverage: completeCoverage })),
      ],
    },
  }));
  await assertEquivalent('lifecycle applyScan timeline and summary', pair, (mod) => {
    let records = mod.applyScan([], snap('S1', [obs('fp-a'), obs('fp-b')]));
    const afterS1 = records;
    records = mod.applyScan(records, snap('S2', [obs('fp-a')])); // fp-b absent, no evidence -> unverified
    const afterS2 = records;
    records = mod.applyScan(records, snap('S3', [], { evaluatedFingerprints: ['fp-a', 'fp-b'] }));
    const afterS3 = records;
    records = mod.applyScan(records, snap('S4', [obs('fp-a')])); // fp-a recurs after fixed
    const noop = mod.applyScan(afterS1, snap('S9', [], { jobState: 'running' }));
    return {
      result: {
        afterS1, afterS2, afterS3, afterS4: records, noop,
        summary: mod.summarizeLifecycle(records),
        summaryEmpty: mod.summarizeLifecycle([]),
        frozen: Object.isFrozen(records) && records.every((r) => Object.isFrozen(r)),
      },
    };
  });
  await assertEquivalent('lifecycle FP overlay round trip and errors', pair, async (mod) => {
    const records = mod.applyScan([], snap('S1', [obs('fp-a')]));
    const mark = { reasonCode: 'EXPECTED', noteRef: 'note-1', markedBy: 'operator', markedAt: '2026-01-02T03:04:05.000Z' };
    const marked = mod.markFalsePositive(records, 'asset-1', 'fp-a', mark);
    return {
      result: {
        marked,
        cleared: mod.clearFalsePositiveMark(marked, 'asset-1', 'fp-a'),
        clearUnmarked: mod.clearFalsePositiveMark(records, 'asset-1', 'fp-a'),
        unknownFp: await capture(() => mod.markFalsePositive(records, 'asset-1', 'fp-x', mark)),
        badMark: await capture(() => mod.markFalsePositive(records, 'asset-1', 'fp-a', { reasonCode: 'X' })),
        badAsset: await capture(() => mod.markFalsePositive(records, ' other ', 'fp-a', mark)),
        dupObservation: await capture(() => mod.applyScan([], snap('S1', [obs('fp-a'), obs('fp-a')]))),
        badJobState: await capture(() => mod.applyScan([], snap('S1', [], { jobState: 'bogus' }))),
        badRecords: await capture(() => mod.summarizeLifecycle('not-an-array')),
        evalConflict: await capture(() => mod.applyScan([], snap('S1', [], {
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
      redacted.push(await capture(() => mod.redactTargetUrl(u)));
    }
    return {
      result: { kinds: mod.HISTORY_KINDS, outcomes: mod.HISTORY_OUTCOMES, redacted },
    };
  });
  await assertEquivalent('history validate/serialize entry tables', pair, (mod) => ({
    result: [
      mod.validateHistoryEntry(startEntry()),
      mod.validateHistoryEntry(startEntry({ host: 'Example.COM', targetUrl: 'https://user:pw@example.com/x?q=1' })),
      mod.validateHistoryEntry(endEntry()),
      mod.validateHistoryEntry({ ts: TS, kind: 'rejected', host: 'example.com', mode: 'full', reason: 'blocked by policy' }),
      mod.validateHistoryEntry(startEntry({ ts: 'not-a-date' })),
      mod.validateHistoryEntry(startEntry({ ts: '2026-02-30T00:00:00.000Z' })),
      mod.validateHistoryEntry(startEntry({ ts: '2026-01-02' })),
      mod.validateHistoryEntry(startEntry({ kind: 'done' })),
      mod.validateHistoryEntry(startEntry({ host: '' })),
      mod.validateHistoryEntry(startEntry({ host: 'https://example.com/path' })),
      mod.validateHistoryEntry(startEntry({ mode: 'bad mode!' })),
      mod.validateHistoryEntry(endEntry({ outcome: 'ok' })),
      mod.validateHistoryEntry(endEntry({ durationMs: -1 })),
      mod.validateHistoryEntry(endEntry({ durationMs: 1.5 })),
      mod.validateHistoryEntry(startEntry({ durationMs: 10 })),
      mod.validateHistoryEntry(startEntry({ password: 'secret-value' })),
      mod.validateHistoryEntry(null),
      mod.validateHistoryEntry('not-an-object'),
      mod.validateHistoryEntry(['array-entry']),
      mod.serializeHistoryEntry(startEntry({ targetUrl: 'https://user:pw@example.com/x?q=1' })),
      mod.serializeHistoryEntry(endEntry()),
      mod.serializeHistoryEntry(startEntry({ ts: 'not-a-date' })),
      mod.serializeHistoryEntry(null),
    ],
  }));
  await assertEquivalent('history parse/verify lines and text', pair, (mod) => {
    const good = mod.serializeHistoryEntry(startEntry()).line;
    const goodEnd = mod.serializeHistoryEntry(endEntry()).line;
    const unredacted = JSON.stringify({ ...startEntry(), targetUrl: 'https://user:pw@example.com/x?q=1' });
    return {
      result: {
        parsed: [
          mod.parseHistoryLine(good),
          mod.parseHistoryLine(`${good}\n`),
          mod.parseHistoryLine(''),
          mod.parseHistoryLine('   '),
          mod.parseHistoryLine('not json'),
          mod.parseHistoryLine(42),
          mod.parseHistoryLine(null),
          mod.parseHistoryLine(unredacted),
        ],
        verifiedLines: mod.verifyHistoryLines([good, 'not json', goodEnd, '']),
        verifiedText: mod.verifyHistoryText(`${good}\r\n${goodEnd}\n`),
        verifiedTextBlankInner: mod.verifyHistoryText(`${good}\n\n${goodEnd}`),
        verifiedTextEmpty: mod.verifyHistoryText(''),
        verifiedTextNonString: mod.verifyHistoryText(42),
      },
    };
  });
});

test('R20-03 web-history-sink: in-memory sink writes, rejects without writing, masks append failures', async () => {
  const pair = await loadPair('web-history-sink');
  const TS = '2026-01-02T03:04:05.000Z';
  await assertEquivalent('history sink memory appendLine flows', pair, async (mod) => {
    const lines = [];
    const sink = mod.createHistorySink({ appendLine: (line) => { lines.push(line); } });
    const started = await sink.recordStart({
      ts: TS, host: 'Example.COM', mode: 'full',
      targetUrl: 'https://user:s3cret-pass@example.com:8443/diag/run?token=abc123#frag-ment',
    });
    const ended = await sink.recordEnd({
      ts: TS, host: 'example.com', mode: 'full', targetUrl: 'https://example.com/diag',
      outcome: 'success', durationMs: 1234,
    });
    const rejected = await sink.recordRejected({
      ts: TS, host: 'example.com', mode: 'full', reason: 'refused https://admin:hunter2@example.com/x?session=zz9',
    });
    const invalid = await sink.append({ ts: TS, kind: 'start', host: 'example.com' });
    return { result: { started, ended, rejected, invalid, lines } };
  });
  await assertEquivalent('history sink construction and append failure evidence', pair, async (mod) => {
    const failing = mod.createHistorySink({
      appendLine: async () => { throw new Error('disk full at /secret/path'); },
    });
    return {
      result: {
        noDeps: await capture(() => mod.createHistorySink({})),
        nullDeps: await capture(() => mod.createHistorySink(null)),
        nonFn: await capture(() => mod.createHistorySink({ appendLine: 'x' })),
        appendFails: await failing.recordStart({ ts: TS, host: 'example.com', mode: 'full' }),
        appendInvalidWritesNothing: await failing.append({ ts: 'bad', kind: 'start', host: 'example.com', mode: 'full' }),
      },
    };
  });
});


