import { getOwnHost } from '../src/own-host.mjs';
import assert from 'node:assert/strict';
import { EventEmitter } from 'node:events';
import { test } from 'node:test';
import { deflateSync, gzipSync } from 'node:zlib';
import { createPinnedScriptReader, cspDirectiveNames, cspScriptWeaknesses, observeSecondModernTls, runPassiveAudit, summarizeCookieAttributes, validatePassiveTarget } from '../src/web-passive.mjs';
import { createWebAudit } from '../src/web-audit.mjs';
import { evaluateCsp } from '../src/evaluate.mjs';
import type { ErrorResponseInput, HttpRequestFn, PinnedRequestOptions, SecondModernTlsResult, TlsCallbackValue } from '../src/web-passive.mjs';
import type { WebCheck } from '../src/web-types.mjs';

const allowedHosts = ['owner.example'];
const target = 'https://owner.example/';
const dnsWith = (...addresses: string[]): (() => { resolve4: () => Promise<string[]>; cancel: () => void }) => () => ({ resolve4: (): Promise<string[]> => Promise.resolve(addresses), cancel(): void {} });

/** 検証用フェイクが返す送信リクエスト（end だけ足した EventEmitter）。 */
class FakeRequest extends EventEmitter {
  end: (data?: Uint8Array) => void = (): void => {};
}

/** 第二 TLS ダイヤルフェイクのソケット（EventEmitter に TLS 観測口だけ足した形）。 */
class FakeDialSocket extends EventEmitter {
  authorized: boolean = true;
  getProtocol: () => unknown = (): unknown => undefined;
  getCipher: () => FakeCipher = (): FakeCipher => ({});
  destroy: () => void = (): void => {};
}

/** ダイヤル先フェイクが受け取るオプション（観測する欄だけ unknown で受ける）。 */
interface CapturedDialOptions {
  readonly host: unknown;
  readonly port: unknown;
  readonly family: unknown;
  readonly servername: unknown;
  readonly rejectUnauthorized: unknown;
  readonly minVersion: unknown;
  readonly maxVersion: unknown;
  readonly checkServerIdentity?: unknown;
}

/** fakeSecondTlsDial の差し替え指定。 */
interface FakeDialInput {
  readonly protocol: unknown;
  readonly cipher?: string;
  readonly authorized?: boolean;
  readonly emit?: string;
}

/** 証明書フェイクの暗号スイート欄（生値なので unknown で受ける）。 */
interface FakeCipher {
  readonly standardName?: unknown;
  readonly name?: unknown;
}

/** 証明書フェイク（X509 の最小形・checkIssued のスタブを含む）。 */
interface FakeX509 {
  checkHost(host: string, options: { readonly subject: string }): unknown;
  checkIssued(other: FakeX509): unknown;
  readonly raw?: unknown;
  readonly subjectAltName?: unknown;
  readonly validFrom?: unknown;
  readonly fingerprint256?: string;
}

/** getPeerCertificate フェイクの戻り値（欄は生値）。 */
interface FakePeerCert {
  readonly issuer?: unknown;
  readonly valid_from?: unknown;
  readonly valid_to?: unknown;
  readonly subjectaltname?: unknown;
  readonly raw?: unknown;
}

/** TLS ソケットフェイクの最小形。 */
interface FakeSocket {
  readonly authorized?: unknown;
  getProtocol?: () => unknown;
  getCipher?: () => FakeCipher | undefined;
  getPeerCertificate?: () => FakePeerCert | undefined;
  getPeerX509Certificate?: () => FakeX509 | undefined;
  once?: (event: string, listener: (value: unknown) => void) => void;
}

/** mockRequest の応答指定。 */
interface MockOutcome {
  readonly httpStatus: number;
  readonly headers: Record<string, unknown>;
  readonly socket?: FakeSocket;
}

function mockRequest({ httpStatus, headers, socket }: MockOutcome, inspect?: (options: PinnedRequestOptions) => void): HttpRequestFn {
  return (options, callback) => {
    inspect?.(options);
    const req = new FakeRequest();
    req.end = () => {
      callback({
        statusCode: httpStatus,
        headers,
        ...(socket !== undefined && { socket }),
        destroy() {},
        async *[Symbol.asyncIterator]() { await Promise.resolve(); const empty: Buffer[] = []; yield* empty; },
      });
    };
    return req;
  };
}

/** WebCheck の欄を unknown のまま読む表示（判定不能を合格に書き換えない）。 */
interface CheckView {
  readonly id: string;
  readonly category?: string | undefined;
  readonly status?: string | undefined;
  readonly scoreable?: boolean | undefined;
  readonly grade?: unknown;
  readonly observedValue?: unknown;
  readonly evidence?: unknown;
  readonly source?: unknown;
  readonly criterion?: unknown;
  readonly verify?: unknown;
  readonly priority?: unknown;
  readonly analysis?: unknown;
}

function checkView(check: WebCheck): CheckView {
  return check;
}

function checkById(checks: readonly WebCheck[], id: string): CheckView {
  const found: WebCheck | undefined = checks.find((check) => check.id === id);
  if (found === undefined) assert.fail(`check ${id} must exist`);
  return checkView(found);
}

function checkAt(checks: readonly WebCheck[], index: number): CheckView {
  const found: WebCheck | undefined = checks[index];
  if (found === undefined) assert.fail(`check at ${String(index)} must exist`);
  return checkView(found);
}

function stringField(value: unknown, label: string): string {
  if (typeof value !== 'string') assert.fail(`${label} must be a string`);
  return value;
}

function observedText(check: CheckView): string {
  return stringField(check.observedValue, 'observedValue');
}

function sourceText(check: CheckView): string {
  return stringField(check.source, 'source');
}

function evidenceText(check: CheckView): string {
  return stringField(check.evidence, 'evidence');
}

function criterionText(check: CheckView): string {
  return stringField(check.criterion, 'criterion');
}

/** 存在しないはずの無い観測値を取り出す（確定でテストを落とす）。 */
function requireValue<T>(value: T | undefined, label: string): T {
  if (value === undefined) assert.fail(label);
  return value;
}

function requireErrorResponse(value: ErrorResponseInput | undefined): ErrorResponseInput {
  return requireValue(value, 'error response must be captured');
}

function requireSignalHeaders(value: Record<string, unknown> | undefined): Record<string, unknown> {
  return requireValue(value, 'signal headers must be captured');
}

function requireSignal(signal: unknown): AbortSignal {
  if (!(signal instanceof AbortSignal)) assert.fail('request signal must be provided');
  return signal;
}

/** onTls の成功形だけを取り出す（検証失敗の記録は失敗として落とす）。 */
type SuccessfulTls = Extract<TlsCallbackValue, { readonly matchedDnsSan: string | null }>;

function successfulTls(value: TlsCallbackValue | undefined): SuccessfulTls {
  if (value === undefined || 'verificationFailure' in value) assert.fail('TLS observation must be a success value');
  return value;
}

/** checkServerIdentity を unknown 経由で呼ぶ（部分的な証明書フェイクで検証するため）。 */
function callCheckIdentity(fn: unknown, hostname: string, subjectaltname: string): unknown {
  if (typeof fn !== 'function') assert.fail('checkServerIdentity must be provided');
  const result: unknown = Reflect.apply(fn, undefined, [hostname, { subjectaltname }]);
  return result;
}

function requireSecondTls(value: SecondModernTlsResult | null): SecondModernTlsResult {
  if (value === null) assert.fail('second TLS result must be observed');
  return value;
}

function identityErrorCode(fn: unknown, hostname: string, subjectaltname: string): unknown {
  const result: unknown = callCheckIdentity(fn, hostname, subjectaltname);
  if (result instanceof Error && 'code' in result) return result.code;
  return undefined;
}

test('canonicalizes only explicitly registered HTTPS root hostnames', () => {
  assert.equal(validatePassiveTarget('HTTPS://OWNER.EXAMPLE:443', allowedHosts), target);
  for (const raw of [
    'https://owner.example/./', 'https://owner.example/?', 'https://owner.example/#',
    'https://owner.example\\', 'https://owner.example/\n', 'https://owner.example:8443',
    'https://name:pass@owner.example', 'https://owner.example./', 'https://127.0.0.1/',
    'https://127.0.0.0x1/', 'https://[::1]/', 'http://owner.example/',
  ]) {
    assert.throws(() => validatePassiveTarget(raw, allowedHosts), { code: 'invalid-target' });
  }
  for (const raw of ['https://sub.owner.example/', 'https://owner.example.other/']) {
    assert.throws(() => validatePassiveTarget(raw, allowedHosts), { code: 'host-not-allowed' });
  }
  assert.throws(() => validatePassiveTarget(target), { code: 'host-not-allowed' });
});

test('blocks nonpublic or missing records before making any HTTPS request', async () => {
  for (const addresses of [
    [], ['127.0.0.1'], ['0.0.0.0'], ['169.254.169.254'], ['172.16.0.1'],
    ['100.100.100.200'], ['::ffff:8.8.8.8'], ['192.0.2.1'], ['255.255.255.255'],
    ['8.8.8.8', '10.0.0.1'], ['8.8.8.8', '192.168.1.1'], ['198.18.0.1'],
  ]) {
    await assert.rejects(runPassiveAudit(target, {
      allowedHosts,
      makeResolver: dnsWith(...addresses),
      httpsRequest() { assert.fail('HTTPS request must not be made'); },
    }), { code: 'address-not-allowed' });
  }
});

test('one HEAD connects to the pinned public IPv4 with the approved TLS and HTTP hostname', async () => {
  const phases: string[] = [];
  let requests = 0;
  let destroyed = false;
  let observedTls: TlsCallbackValue | undefined = undefined;
  const result = await runPassiveAudit(target, {
    allowedHosts, observeHttpRedirect: false,
    onProgress: (phase) => phases.push(phase),
    onTls: (value) => { observedTls = value; },
    makeResolver: () => ({ cancel() {}, resolve4(host) {
      assert.equal(host, 'owner.example');
      return Promise.resolve(['8.8.8.8']);
    } }),
    httpsRequest(options, callback) {
      requests += 1;
      assert.equal(options.hostname, '8.8.8.8');
      assert.equal(options.servername, 'owner.example');
      assert.deepEqual(options.headers, { host: 'owner.example', connection: 'close' });
      assert.equal(options.agent, false);
      assert.equal(options.rejectUnauthorized, true);
      assert.equal(callCheckIdentity(options.checkServerIdentity, '8.8.8.8', 'DNS:owner.example'), undefined);
      assert.equal(identityErrorCode(options.checkServerIdentity, '8.8.8.8', 'IP Address:8.8.8.8'), 'ERR_TLS_CERT_ALTNAME_INVALID');
      assert.equal(options.path, '/');
      assert.equal(options.port, 443);
      assert.equal(options.method, 'HEAD');
      const req = new FakeRequest();
      req.end = () => {
        callback({
          statusCode: 200,
          socket: {
            authorized: true,
            getProtocol: () => 'TLSv1.3',
            getCipher: () => ({ standardName: 'TLS_AES_128_GCM_SHA256', name: 'TLS_AES_128_GCM_SHA256' }),
            getPeerX509Certificate: () => ({
              checkHost: (_host, options) => options.subject === 'never' ? '*.owner.example' : undefined,
              checkIssued: () => undefined,
              raw: Buffer.from('30123000300b06092a864886f70d01010b030100', 'hex'),
            }),
            getPeerCertificate: () => ({
              issuer: { CN: '\u202eTest CA' },
              valid_from: 'Wed, 02 Dec 2026 00:09:00 GMT',
              valid_to: new Date(Date.now() + 92.5 * 86400_000).toUTCString(),
              subjectaltname: 'DNS:owner.example, DNS:*.owner.example, IP Address:8.8.8.8',
            }),
          },
          headers: {
            'content-security-policy': "default-src self; script-src 'nonce-hide-this-value'; frame-ancestors 'none'",
            'strict-transport-security': 'max-age=31536000',
            'referrer-policy': 'unrecognized-value',
            'set-cookie': ['private-cookie-key=never-render-this'],
          },
          destroy() { destroyed = true; },
          async *[Symbol.asyncIterator]() { await Promise.resolve(); const empty: Buffer[] = []; yield* empty; },
        });
      };
      return req;
    },
  });
  assert.equal(requests, 1);
  const tlsObserved = successfulTls(observedTls);
  assert.equal(tlsObserved.matchedDnsSan, '*.owner.example');
  assert.deepEqual(tlsObserved.dnsSans, ['owner.example', '*.owner.example']);
  assert.equal(tlsObserved.validFrom.toISOString(), '2026-12-02T00:09:00.000Z');
  assert.equal(tlsObserved.signatureAlgorithm, 'RSA-SHA256');
  assert.equal(destroyed, true);
  assert.deepEqual(phases, ['resolving', 'requesting', 'evaluating']);
  assert.equal(result.target, target);
  assert.ok(Number.isFinite(Date.parse(result.observedAt)));
  assert.equal(result.httpStatus, 200);
  assert.deepEqual(result.checks.map(({ id, status }) => [id, status]), [
    ['hsts', 'observed'], ['csp', 'observed'], ['nosniff', 'missing'], ['referrer', 'review'], ['frame', 'observed'],
    ['cookie-flags', 'review'], ['https-redirect', 'unverified'],
    ['tls-certificate', 'observed'], ['tls-negotiated', 'observed'],
  ]);
  // 等級は CLI 簡易診断（evaluate.mjs）と同じ規則で付く（max-age=31536000 は includeSubDomains なしのため A）。
  assert.equal(checkById(result.checks, 'hsts').grade, 'A');
  assert.equal(checkById(result.checks, 'csp').grade, 'S');
  assert.equal(checkById(result.checks, 'frame').grade, 'S');
  assert.equal(checkById(result.checks, 'nosniff').grade, 'C');
  assert.equal(checkById(result.checks, 'referrer').grade, 'C');
  assert.equal(checkById(result.checks, 'cookie-flags').grade, 'C');
  assert.match(observedText(checkById(result.checks, 'frame')), /frame-ancestors/);
  assert.match(observedText(checkAt(result.checks, 0)), /max-age=31536000/);
  assert.match(observedText(checkAt(result.checks, 1)), /script-src/);
  assert.match(observedText(checkById(result.checks, 'tls-certificate')), /発行元: Test CA.*残り 92 日/);
  assert.equal(checkById(result.checks, 'tls-negotiated').observedValue, 'TLSv1.3 / 暗号スイート TLS_AES_128_GCM_SHA256');
  assert.ok(result.checks.every((check) => { const view: CheckView = checkView(check); return Boolean(view.criterion) && Boolean(view.verify); }));
  assert.doesNotMatch(JSON.stringify(result), /private-cookie-key|never-render-this|unrecognized-value|hide-this-value/);
});

test('detailed signal headers forward CSP so frame-ancestors clears frame protection; core does not forward CSP', async () => {
  const headers = {
    'content-type': 'text/html; charset=utf-8',
    'content-security-policy': "default-src 'self'; frame-ancestors 'none'",
    server: 'nginx/1.24.0',
  };
  const run = async (detailedHeaders: boolean) => {
    let signalHeaders: Record<string, unknown> | undefined = undefined;
    const result = await runPassiveAudit(target, {
      allowedHosts, makeResolver: dnsWith('8.8.8.8'), observeHttpRedirect: false,
      includeHtml: true, detailedHeaders,
      onSignalHeaders(value) { signalHeaders = value; },
      httpsRequest(_options, callback) {
        const req = new FakeRequest();
        req.end = () => {
          callback({
            statusCode: 200, complete: true, destroy() {}, headers,
            async *[Symbol.asyncIterator]() { await Promise.resolve(); yield Buffer.from('<html><head><title>x</title></head></html>'); },
          });
        };
        return req;
      },
    });
    return { signalHeaders: requireSignalHeaders(signalHeaders), result };
  };
  // Adapter predicate (run-loopback predictIds): no X-Frame-Options header
  // and no CSP frame-ancestors in signalHeaders predicts FRAME_PROTECTION_MISSING.
  const predictsMissing = (value: Record<string, unknown> | undefined) => !Object.hasOwn(value ?? {}, 'x-frame-options')
    && !cspDirectiveNames(value?.['content-security-policy']).has('frame-ancestors');
  assert.equal(predictsMissing({}), true, 'control: predicate is live without CSP/XFO');
  const detailed = await run(true);
  assert.equal(detailed.signalHeaders['content-security-policy'], headers['content-security-policy']);
  assert.equal(predictsMissing(detailed.signalHeaders), false, 'frame-ancestors none without XFO must not predict missing');
  assert.equal(checkById(detailed.result.checks, 'frame').status, 'observed');
  const core = await run(false);
  assert.equal(core.signalHeaders['content-security-policy'], undefined, 'core tier has no CSP consumer and must not forward raw CSP');
  assert.equal(core.signalHeaders['server'], 'nginx/1.24.0', 'core still forwards detector headers');
});

test('frame: frame-ancestors * overrides X-Frame-Options (CSP supersedes XFO)', async () => {
  const frameStatus = async (headers: Record<string, unknown>) => checkById((await runPassiveAudit(target, {
    allowedHosts, makeResolver: dnsWith('8.8.8.8'), observeHttpRedirect: false,
    httpsRequest: mockRequest({ httpStatus: 200, headers }),
  })).checks, 'frame').status;
  assert.equal(await frameStatus({ 'x-frame-options': 'DENY', 'content-security-policy': 'frame-ancestors *' }), 'review');
  assert.equal(await frameStatus({ 'x-frame-options': 'SAMEORIGIN', 'content-security-policy': "frame-ancestors * 'self'" }), 'review');
  assert.equal(await frameStatus({ 'x-frame-options': 'DENY', 'content-security-policy': "frame-ancestors 'none'" }), 'observed');
  assert.equal(await frameStatus({ 'x-frame-options': 'DENY', 'content-security-policy': "frame-ancestors 'self'" }), 'observed');
  assert.equal(await frameStatus({ 'x-frame-options': 'DENY' }), 'observed');
  assert.equal(await frameStatus({ 'content-security-policy': "frame-ancestors 'none'" }), 'observed');
  assert.equal(await frameStatus({ 'content-security-policy': 'frame-ancestors *' }), 'review');
  // AK317 (AK316 R1): スキーム指定・ホストワイルドカードも XFO を上書きする。
  for (const fa of ['https:', 'http:', 'https://*', 'http://*', 'HTTPS:', "https: 'self'"]) {
    assert.equal(await frameStatus({ 'x-frame-options': 'DENY', 'content-security-policy': `frame-ancestors ${fa}` }), 'review', fa);
    assert.equal(await frameStatus({ 'content-security-policy': `frame-ancestors ${fa}` }), 'review', fa);
  }
  // 制限的な指定は observed のまま。空の frame-ancestors は XFO で救済（従来どおり）。
  assert.equal(await frameStatus({ 'content-security-policy': 'frame-ancestors https://example.com' }), 'observed');
  assert.equal(await frameStatus({ 'x-frame-options': 'DENY', 'content-security-policy': 'frame-ancestors' }), 'observed');
});

test('headers AK317: array CSP reads through cspDirectiveNames/cspScriptWeaknesses; exotic members never throw', async () => {
  // AK316 R2b: upgrade-insecure-requests の読み（cspDirectiveNames）が配列でも読む。
  assert.equal(cspDirectiveNames(['upgrade-insecure-requests']).has('upgrade-insecure-requests'), true);
  assert.equal(cspDirectiveNames('upgrade-insecure-requests').has('upgrade-insecure-requests'), true);
  assert.equal(cspScriptWeaknesses(["script-src 'unsafe-inline'"]).unsafeInline, true);
  // AK316 R2a: String() が投げる要素でも監査全体を失敗させない。
  assert.equal(cspDirectiveNames([Object.create(null)]).size, 0);
  assert.equal(cspScriptWeaknesses([Object.create(null)]).unsafeInline, false);
  const frameStatus = async (headers: Record<string, unknown>) => checkById((await runPassiveAudit(target, {
    allowedHosts, makeResolver: dnsWith('8.8.8.8'), observeHttpRedirect: false,
    httpsRequest: mockRequest({ httpStatus: 200, headers }),
  })).checks, 'frame').status;
  assert.equal(await frameStatus({ 'content-security-policy': [Object.create(null)] }), 'review');
  // AK316 R3: Unicode 空白区切りの CSP は有効として数えない。FF は ASCII 空白として有効。
  assert.equal(cspDirectiveNames("default-src\u00A0'self'").has('default-src'), false);
  assert.equal(cspDirectiveNames("default-src\x0C'self'").has('default-src'), true);
});

// AL76: CSP の前後に Unicode 空白・BOM があると、簡易側は C、詳細側は要確認に
// 揃える（詳細側の String.trim() が先頭の Unicode 空白を消して observed に
// していた残存不一致）。ASCII 空白だけの前置は従来どおり observed。
test('headers AL76: CSP prefixed by BOM/Unicode whitespace is review on both sides; ASCII prefix still observed', async () => {
  const cspCheck = async (value: string | string[]) => checkById((await runPassiveAudit(target, {
    allowedHosts, makeResolver: dnsWith('8.8.8.8'), observeHttpRedirect: false,
    httpsRequest: mockRequest({ httpStatus: 200, headers: { 'content-security-policy': value } }),
  })).checks, 'csp');
  for (const prefix of ['\uFEFF', '\u00A0', '\u3000', '\u2028', ' \u00A0', '\x0B']) {
    const value = `${prefix}default-src 'self'`;
    assert.equal(evaluateCsp(value).grade, 'C', JSON.stringify(prefix));
    const check = await cspCheck(value);
    assert.equal(check.status, 'review', JSON.stringify(prefix));
    assert.doesNotMatch(observedText(check), /default-src/, JSON.stringify(prefix));
  }
  // 末尾の Unicode 空白・Unicode 空白だけの値も observed/missing にせず要確認へ倒す。
  assert.equal(evaluateCsp("default-src\u00A0").grade, 'C');
  assert.equal((await cspCheck("default-src\u00A0")).status, 'review');
  assert.equal(evaluateCsp('\uFEFF').grade, 'C');
  assert.equal((await cspCheck('\uFEFF')).status, 'review');
  assert.equal((await cspCheck(["\uFEFFdefault-src 'self'"])).status, 'review');
  // 対照: ASCII 空白（space・tab・FF）の前置と通常形は従来どおり observed / S。
  for (const prefix of [' ', '\t', '\x0C']) {
    assert.equal(evaluateCsp(`${prefix}default-src 'self'`).grade, 'S', JSON.stringify(prefix));
    assert.equal((await cspCheck(`${prefix}default-src 'self'`)).status, 'observed', JSON.stringify(prefix));
  }
  assert.equal((await cspCheck("default-src 'self'")).status, 'observed');
});

test('headers: array values are comma-joined and read as present, not missing', async () => {
  const byId = async (headers: Record<string, unknown>) => Object.fromEntries((await runPassiveAudit(target, {
    allowedHosts, makeResolver: dnsWith('8.8.8.8'), observeHttpRedirect: false,
    httpsRequest: mockRequest({ httpStatus: 200, headers }),
  })).checks.map(check => [check.id, check.status]));
  const csp = await byId({ 'content-security-policy': ["default-src 'self'", "script-src 'self'"] });
  assert.equal(csp['csp'], 'observed');
  assert.equal((await byId({ 'x-content-type-options': ['nosniff'] }))['nosniff'], 'observed');
  assert.equal((await byId({ 'x-frame-options': ['DENY'] }))['frame'], 'observed');
  assert.equal((await byId({ 'referrer-policy': ['strict-origin-when-cross-origin'] }))['referrer'], 'observed');
  const conflict = await byId({ 'x-frame-options': 'DENY', 'content-security-policy': ['frame-ancestors *'] });
  assert.equal(conflict['frame'], 'review');
});

test('core forwarding always carries content-type so a header-only charset reads observed in a no-mode audit (AH4)', async () => {
  const headers = {
    'content-type': 'text/html; charset=utf-8',
    'content-security-policy': "default-src 'self'",
    server: 'nginx/1.24.0',
  };
  const html = '<html><head><title>x</title></head><body>ok</body></html>';
  const httpsRequest: HttpRequestFn = (_options, callback) => {
    const req = new FakeRequest();
    req.end = () => {
      callback({
        statusCode: 200, complete: true, destroy() {}, headers,
        async *[Symbol.asyncIterator]() { await Promise.resolve(); yield Buffer.from(html); },
      });
    };
    return req;
  };
  const httpRequest: HttpRequestFn = (_options, callback) => {
    const req = new FakeRequest();
    req.end = () => {
      callback({
        statusCode: 301, complete: true, destroy() {}, headers: { location: 'https://owner.example/' },
        async *[Symbol.asyncIterator]() { await Promise.resolve(); yield Buffer.from(''); },
      });
    };
    return req;
  };
  let signalHeaders: Record<string, unknown> | undefined = undefined;
  await runPassiveAudit(target, {
    allowedHosts, makeResolver: dnsWith('8.8.8.8'), observeHttpRedirect: false,
    includeHtml: true, detailedHeaders: false,
    onSignalHeaders(value) { signalHeaders = value; },
    httpsRequest,
  });
  assert.equal(requireSignalHeaders(signalHeaders)['content-type'], 'text/html; charset=utf-8', 'core must forward content-type for document-charset');
  assert.equal(requireSignalHeaders(signalHeaders)['content-security-policy'], undefined, 'CSP stays detailed-only');
  assert.equal(requireSignalHeaders(signalHeaders)['server'], 'nginx/1.24.0', 'core still forwards detector headers');
  const audit = createWebAudit({
    allowedHosts,
    transport: (url, options) => runPassiveAudit(url, {
      ...options, makeResolver: dnsWith('8.8.8.8'), httpsRequest, httpRequest,
    }),
    dns() { return Promise.resolve([]); },
    mail() { return Promise.resolve([]); },
  });
  const report = await audit(target);
  const charset = checkById(report.checks, 'document-charset');
  assert.equal(charset.status, 'observed', 'header-only charset (no meta) must read observed via the no-mode createWebAudit path');
  assert.match(observedText(charset), /応答ヘッダー Content-Type の charset/);
});

test('reports aggregate cookie flags from the original response without inferring HttpOnly requirements', async () => {
  const headerValues = [
    'hidden-cookie-a=opaque-fixture-a; Secure; HttpOnly; SameSite = LaX; Expires=Wed, 09 Jun 2027 10:18:14 GMT; Path=/private-fixture-path; Domain=private-fixture-domain.example',
    'hidden-cookie-b=opaque-fixture-b; Secure; SameSite=Strict; Max-Age=987654321',
    'hidden-cookie-c=opaque-fixture-c; Secure-extra; HttpOnly-extra; SameSite=None',
    'hidden-cookie-d=opaque-fixture-d; Secure; HttpOnly; SameSite=Lax; SameSite=unrecognized-value',
  ];
  for (const [headers, expected] of [
    [headerValues, 'review'],
    [headerValues[1], 'observed'],
  ]) {
    let httpsCalls = 0;
    const result = await runPassiveAudit(target, {
      allowedHosts, observeHttpRedirect: false, makeResolver: dnsWith('8.8.8.8'),
      httpsRequest: mockRequest({ httpStatus: 200, headers: { 'set-cookie': headers } }, () => { httpsCalls += 1; }),
    });
    const cookie = checkById(result.checks, 'cookie-flags');
    assert.equal(httpsCalls, 1);
    assert.equal(cookie.category, 'cookies');
    assert.equal(cookie.scoreable, false);
    assert.equal(cookie.status, expected);
    assert.match(criterionText(cookie), /HttpOnly.*用途/);
    if (expected === 'review') {
      assert.match(observedText(cookie), /Set-Cookie 4 件/);
      assert.match(observedText(cookie), /Secure なし 1\/4 件/);
      assert.match(observedText(cookie), /HttpOnly なし 2\/4 件/);
      assert.match(observedText(cookie), /SameSite の有効値なし 1\/4 件/);
      assert.match(observedText(cookie), /SameSite=None かつ Secure なし 1\/4 件/);
      for (const label of ['Domain', 'Path', 'Expires', 'Max-Age']) {
        assert.ok(observedText(cookie).includes(label + ' の値を記載 1/4 件'));
      }
    } else {
      assert.match(observedText(cookie), /HttpOnly なし 1\/1 件/);
    }
    assert.doesNotMatch(JSON.stringify(result), /hidden-cookie-|opaque-fixture-|unrecognized-value|private-fixture-|10:18:14|987654321/);
  }
});

test('distinguishes no Set-Cookie from an unverified response and observes headers actually received on a redirect', async () => {
  const cookieCases: ReadonlyArray<readonly [number, Record<string, unknown>, string, RegExp]> = [
    [200, {}, 'not-applicable', /^Set-Cookie 0 件$/],
    [302, {}, 'unverified', /^HTTP 302$/],
    [302, { 'set-cookie': ['private-cookie-key=never-render-this'] }, 'review', /^HTTP 302 \/ Set-Cookie 1 件/],
    [200, { 'set-cookie': ['private-malformed-header; Secure; SameSite=Lax'] }, 'unverified', /^Set-Cookie 1 件 \/ 判読不能 1 件$/],
  ];
  for (const [httpStatus, headers, expected, observedValue] of cookieCases) {
    const result = await runPassiveAudit(target, {
      allowedHosts, observeHttpRedirect: false, makeResolver: dnsWith('8.8.8.8'),
      httpsRequest: mockRequest({ httpStatus, headers }),
    });
    const cookie = checkById(result.checks, 'cookie-flags');
    assert.equal(cookie.status, expected);
    assert.match(observedText(cookie), observedValue);
    assert.doesNotMatch(JSON.stringify(result), /private-cookie-key|never-render-this|private-malformed-header/);
  }
});

test('redirect response headers are judged item by item without requesting or displaying its destination', async () => {
  let requests = 0;
  const result = await runPassiveAudit(target, {
    allowedHosts, observeHttpRedirect: false,
    makeResolver: dnsWith('8.8.8.8'),
    httpsRequest: mockRequest(
      { httpStatus: 302, headers: { location: 'https://unregistered.example/secret' } },
      () => { requests += 1; },
    ),
  });
  assert.equal(requests, 1);
  const hsts = checkById(result.checks, 'hsts');
  assert.equal(hsts.status, 'missing');
  assert.match(evidenceText(hsts), /HTTP 302 の HEAD 応答/);
  assert.match(sourceText(hsts), /HEAD/);
  assert.equal(result.checks.some((check) => check.id === 'head-response'), false);
  assert.doesNotMatch(JSON.stringify(result), /unregistered\.example|secret/);
});

test('received headers are judged item by item on non-2xx responses and the evidence names the method', async () => {
  const headers: Record<string, unknown> = {
    'strict-transport-security': 'max-age=31536000',
    'content-security-policy': "default-src 'self'; frame-ancestors 'none'",
    'x-content-type-options': 'nosniff',
    'referrer-policy': 'strict-origin-when-cross-origin',
    'x-frame-options': 'DENY',
  };
  const head = await runPassiveAudit(target, {
    allowedHosts, observeHttpRedirect: false, makeResolver: dnsWith('8.8.8.8'),
    httpsRequest: mockRequest({ httpStatus: 401, headers }),
  });
  for (const id of ['hsts', 'csp', 'nosniff', 'referrer', 'frame']) {
    const check = checkById(head.checks, id);
    assert.equal(check.status, 'observed', id);
    assert.match(evidenceText(check), /HTTP 401 の HEAD 応答/, id);
    assert.match(sourceText(check), /HEAD/, id);
  }
  assert.equal(head.checks.some((check) => check.id === 'head-response'), false);
  const get = await runPassiveAudit(target, {
    allowedHosts, observeHttpRedirect: false, includeHtml: true, makeResolver: dnsWith('8.8.8.8'),
    httpsRequest: mockRequest({ httpStatus: 403, headers: { ...headers, 'content-type': 'text/html' } }),
  });
  assert.match(evidenceText(checkById(get.checks, 'hsts')), /HTTP 403 の GET 応答/);
  assert.match(sourceText(checkById(get.checks, 'hsts')), /GET/);
});

test('DNS and transport failures surface bounded messages instead of propagating raw errors', async () => {
  await assert.rejects(runPassiveAudit(target, {
    allowedHosts,
    makeResolver: () => ({ cancel() {}, resolve4() { return Promise.reject(new Error('local DNS details')); } }),
  }), { code: 'dns-unavailable' });
  await assert.rejects(runPassiveAudit(target, {
    allowedHosts, observeHttpRedirect: false,
    makeResolver: dnsWith('8.8.8.8'),
    httpsRequest() {
      const req = new FakeRequest();
      req.end = () => req.emit('error', new Error('sensitive transport details'));
      return req;
    },
  }), { code: 'https-unavailable' });
});


test('HTTP redirect observation uses only the original host and public IPv4 and never follows Location', async () => {
  for (const [location, expected] of [
    ['https://owner.example/somewhere?private-marker=1', 'observed'],
    ['https://owner.example:8443/somewhere?private-marker=1', 'review'],
    ['https://unregistered.example/somewhere?private-marker=1', 'review'],
    ['https://user:password@owner.example/', 'review'],
  ]) {
    let httpCalls = 0;
    let httpsCalls = 0;
    const report = await runPassiveAudit(target, {
      allowedHosts,
      makeResolver: dnsWith('8.8.8.8'),
      httpsRequest: mockRequest({ httpStatus: 200, headers: {} }, () => { httpsCalls += 1; }),
      httpRequest: mockRequest({ httpStatus: 308, headers: { location } }, (options) => {
        httpCalls += 1;
        assert.equal(options.hostname, '8.8.8.8');
        assert.equal(options.port, 80);
        assert.equal(options.path, '/');
        assert.equal(options.method, 'HEAD');
        assert.deepEqual(options.headers, { host: 'owner.example', connection: 'close' });
      }),
    });
    assert.equal(httpCalls, 1);
    assert.equal(httpsCalls, 1);
    const redirect = checkById(report.checks, 'https-redirect');
    assert.equal(redirect.status, expected);
    assert.equal(redirect.priority, undefined);
    assert.doesNotMatch(JSON.stringify(report), /private-marker|unregistered\.example|password/);
  }
});

test('identifies a plain HTTP success as P1 even if the HTTPS transport failed generically', async () => {
  const result = await runPassiveAudit(target, {
    allowedHosts, makeResolver: dnsWith('8.8.8.8'),
    httpsRequest() {
      const req = new FakeRequest();
      req.end = () => req.emit('error', Object.assign(new Error('private transport detail'), { code: 'ECONNREFUSED' }));
      return req;
    },
    httpRequest: mockRequest({
      httpStatus: 200, headers: { 'set-cookie': ['private-cookie-key=never-render-this'] },
    }),
  });
  const redirect = checkById(result.checks, 'https-redirect');
  assert.equal(redirect.status, 'review');
  assert.equal(redirect.priority, 'P1');
  assert.match(evidenceText(redirect), /平文 HTTP/);
  for (const id of ['tls-certificate', 'tls-negotiated', 'cookie-flags']) {
    const check = checkById(result.checks, id);
    assert.equal(check.status, 'unverified');
    assert.equal(check.priority, undefined);
  }
  assert.doesNotMatch(JSON.stringify(result), /private transport detail|private-cookie-key|never-render-this/);
});

test('optional HTML observation uses one pinned GET and only returns a complete bounded HTML document (UTF-8, or BOM-declared UTF-16)', async () => {
  const document = '<html><title>Demo</title></html>';
  // W4-50 residual: leading BOM bytes are authoritative (WHATWG encoding
  // determination) and stay visible downstream as U+FEFF.
  const utf8Bom = Buffer.concat([Buffer.from([0xef, 0xbb, 0xbf]), Buffer.from(document)]);
  const utf16leBom = Buffer.concat([Buffer.from([0xff, 0xfe]), Buffer.from(document, 'utf16le')]);
  const beBytes = Buffer.from(document, 'utf16le');
  for (let i = 0; i < beBytes.length; i += 2) {
    const first: number | undefined = beBytes[i];
    const second: number | undefined = beBytes[i + 1];
    if (first === undefined || second === undefined) assert.fail('utf16le byte pair must exist');
    beBytes[i] = second;
    beBytes[i + 1] = first;
  }
  const utf16beBom = Buffer.concat([Buffer.from([0xfe, 0xff]), beBytes]);
  const gzipBomb = gzipSync(Buffer.alloc(600_000, 0x78));
  const htmlCases: ReadonlyArray<readonly [number, Record<string, unknown>, string | Buffer, string | null]> = [
    [200, { 'content-type': 'text/html; charset=utf-8' }, document, document],
    [200, { 'content-type': 'text/html; charset=shift_jis' }, document, null],
    [200, { 'content-type': 'text/html' }, utf8Bom, '\ufeff' + document],
    [200, { 'content-type': 'text/html; charset=shift_jis' }, utf8Bom, '\ufeff' + document],
    [200, { 'content-type': 'text/html; charset=utf-16' }, utf16leBom, '\ufeff' + document],
    [200, { 'content-type': 'text/html' }, utf16beBom, '\ufeff' + document],
    [200, { 'content-type': 'text/html', 'content-encoding': 'gzip' }, document, null],
    [200, { 'content-type': 'text/html; charset=utf-8', 'content-encoding': 'gzip' }, gzipSync(document), document],
    [200, { 'content-type': 'text/html', 'content-encoding': 'deflate' }, deflateSync(document), document],
    [200, { 'content-type': 'text/html', 'content-encoding': 'br' }, document, null],
    [200, { 'content-type': 'text/html', 'content-encoding': 'gzip' }, gzipBomb, null],
    [200, { 'content-type': 'text/html', 'content-length': '524289' }, document, null],
    [200, { 'content-type': 'text/html' }, 'x'.repeat(524289), null],
    [302, { 'content-type': 'text/html', location: 'https://unregistered.example/' }, document, null],
  ];
  for (const [httpStatus, headers, body, expected] of htmlCases) {
    let captured: string | null | undefined = undefined;
    let requests = 0;
    const result = await runPassiveAudit(target, {
      allowedHosts,
      makeResolver: dnsWith('8.8.8.8'),
      observeHttpRedirect: false,
      includeHtml: true,
      onHtml(value) { captured = value; },
      httpsRequest(options, callback) {
        requests += 1;
        assert.equal(options.method, 'GET');
        assert.equal(options.hostname, '8.8.8.8');
        assert.equal(options.headers?.['accept-encoding'], 'gzip, deflate');
        const req = new FakeRequest();
        req.end = () => {
          callback({
            statusCode: httpStatus, complete: true, destroy() {},
            headers: { ...headers, 'set-cookie': ['private-get-cookie=opaque-GET; Secure; SameSite=Lax'] },
            async *[Symbol.asyncIterator]() { await Promise.resolve(); yield Buffer.from(body); },
          });
        };
        return req;
      },
    });
    assert.equal(requests, 1);
    assert.equal(captured, expected);
    assert.equal(result.httpStatus, httpStatus);
    const htmlValue: unknown = Reflect.get(result, 'html');
    assert.equal(htmlValue, undefined);
    const cookie = checkById(result.checks, 'cookie-flags');
    assert.equal(cookie.status, 'observed');
    assert.match(sourceText(cookie), /GET/);
    assert.doesNotMatch(JSON.stringify(result), /<html>|unregistered\.example|private-get-cookie|opaque-GET/);
  }
});

test('error snippet forwards a 500 HTML body via onErrorResponse and keeps it out of the report', async () => {
  const stackBody = 'Error: boom\n    at foo (/srv/secret-app.js:12:3)\n    at bar (/srv/secret-app.js:20:5)';
  let capturedHtml: string | null = 'unset';
  let errorArg: ErrorResponseInput | undefined = undefined;
  let errorCalls = 0;
  let requests = 0;
  const result = await runPassiveAudit(target, {
    allowedHosts,
    makeResolver: dnsWith('8.8.8.8'),
    observeHttpRedirect: false,
    includeHtml: true,
    onHtml(value) { capturedHtml = value; },
    onErrorResponse(value) { errorCalls += 1; errorArg = value; },
    httpsRequest(options, callback) {
      requests += 1;
      assert.equal(options.method, 'GET');
      const req = new FakeRequest();
      req.end = () => {
        callback({
          statusCode: 500, complete: true, destroy() {},
          headers: { 'content-type': 'text/html; charset=utf-8', server: 'nginx/1.24.0', 'set-cookie': ['private-get-cookie=opaque-GET; Secure'] },
          async *[Symbol.asyncIterator]() { await Promise.resolve(); yield Buffer.from(stackBody); },
        });
      };
      return req;
    },
  });
  assert.equal(requests, 1);
  assert.equal(capturedHtml, null);
  assert.equal(errorCalls, 1);
  assert.equal(requireErrorResponse(errorArg).status, 500);
  assert.equal(requireErrorResponse(errorArg).body, stackBody);
  assert.equal(requireErrorResponse(errorArg).truncated, false);
  assert.equal(requireErrorResponse(errorArg).headers['server'], 'nginx/1.24.0');
  assert.equal(requireErrorResponse(errorArg).headers['set-cookie'], undefined);
  assert.doesNotMatch(JSON.stringify(result), /secret-app\.js|boom|opaque-GET/);
});

test('error snippet callback fires for a plain 404 while onHtml stays null', async () => {
  let capturedHtml: string | null = 'unset';
  let errorArg: ErrorResponseInput | undefined = undefined;
  await runPassiveAudit(target, {
    allowedHosts,
    makeResolver: dnsWith('8.8.8.8'),
    observeHttpRedirect: false,
    includeHtml: true,
    onHtml(value) { capturedHtml = value; },
    onErrorResponse(value) { errorArg = value; },
    httpsRequest(_options, callback) {
      const req = new FakeRequest();
      req.end = () => {
        callback({
          statusCode: 404, complete: true, destroy() {},
          headers: { 'content-type': 'text/html' },
          async *[Symbol.asyncIterator]() { await Promise.resolve(); yield Buffer.from('<html>Not Found</html>'); },
        });
      };
      return req;
    },
  });
  assert.equal(capturedHtml, null);
  assert.equal(requireErrorResponse(errorArg).status, 404);
  assert.equal(requireErrorResponse(errorArg).body, '<html>Not Found</html>');
});

test('error snippet callback stays silent for 302 and 200 responses', async () => {
  for (const httpStatus of [302, 200]) {
    let errorCalls = 0;
    await runPassiveAudit(target, {
      allowedHosts,
      makeResolver: dnsWith('8.8.8.8'),
      observeHttpRedirect: false,
      includeHtml: true,
      onErrorResponse() { errorCalls += 1; },
      httpsRequest(_options, callback) {
        const req = new FakeRequest();
        req.end = () => {
          callback({
            statusCode: httpStatus, complete: true, destroy() {},
            headers: { 'content-type': 'text/html; charset=utf-8' },
            async *[Symbol.asyncIterator]() { await Promise.resolve(); yield Buffer.from('<html>ok</html>'); },
          });
        };
        return req;
      },
    });
    assert.equal(errorCalls, 0, `HTTP ${String(httpStatus)}`);
  }
});

test('error snippet forwards application/json error bodies, inflates gzip error bodies, and stays null for corrupt gzip', async () => {
  const jsonBody = '{"error":"boom","stack":"at foo (/srv/secret-app.js:12:3)"}';
  const errorBodyCases: ReadonlyArray<readonly [Record<string, unknown>, string | Buffer, string | null]> = [
    [{ 'content-type': 'application/json; charset=utf-8' }, jsonBody, jsonBody],
    [{ 'content-type': 'text/html', 'content-encoding': 'gzip' }, gzipSync(jsonBody), jsonBody],
    [{ 'content-type': 'text/html', 'content-encoding': 'gzip' }, jsonBody, null],
  ];
  for (const [headers, body, expected] of errorBodyCases) {
    let errorArg: ErrorResponseInput | undefined = undefined;
    await runPassiveAudit(target, {
      allowedHosts,
      makeResolver: dnsWith('8.8.8.8'),
      observeHttpRedirect: false,
      includeHtml: true,
      onErrorResponse(value) { errorArg = value; },
      httpsRequest(_options, callback) {
        const req = new FakeRequest();
        req.end = () => {
          callback({
            statusCode: 500, complete: true, destroy() {},
            headers,
            async *[Symbol.asyncIterator]() { await Promise.resolve(); yield Buffer.from(body); },
          });
        };
        return req;
      },
    });
    assert.equal(requireErrorResponse(errorArg).status, 500);
    assert.equal(requireErrorResponse(errorArg).body, expected);
  }
});

test('error snippet truncates bodies over 8 KiB without throwing', async () => {
  let errorArg: ErrorResponseInput | undefined = undefined;
  await runPassiveAudit(target, {
    allowedHosts,
    makeResolver: dnsWith('8.8.8.8'),
    observeHttpRedirect: false,
    includeHtml: true,
    onErrorResponse(value) { errorArg = value; },
    httpsRequest(_options, callback) {
      const req = new FakeRequest();
      req.end = () => {
        callback({
          statusCode: 500, complete: true, destroy() {},
          headers: { 'content-type': 'text/plain' },
          async *[Symbol.asyncIterator]() { await Promise.resolve(); yield Buffer.from('x'.repeat(9000)); },
        });
      };
      return req;
    },
  });
  assert.equal(stringField(requireErrorResponse(errorArg).body, 'body').length, 8192);
  assert.equal(requireErrorResponse(errorArg).truncated, true);
});

test('HEAD scope never reads an error body and never fires onErrorResponse', async () => {
  let errorCalls = 0;
  let bodyRead = false;
  await runPassiveAudit(target, {
    allowedHosts,
    makeResolver: dnsWith('8.8.8.8'),
    observeHttpRedirect: false,
    includeHtml: false,
    onErrorResponse() { errorCalls += 1; },
    httpsRequest(options, callback) {
      assert.equal(options.method, 'HEAD');
      const req = new FakeRequest();
      req.end = () => {
        callback({
          statusCode: 500, complete: true, destroy() {},
          headers: { 'content-type': 'text/html' },
          async *[Symbol.asyncIterator]() { await Promise.resolve(); bodyRead = true; yield Buffer.from('unread'); },
        });
      };
      return req;
    },
  });
  assert.equal(errorCalls, 0);
  assert.equal(bodyRead, false);
});

test('uses only a safe cipher suite name from the already verified TLS connection', async () => {
  const standardName = 'TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256';
  const name = 'ECDHE-RSA-AES128-GCM-SHA256';
  const cipherCases: ReadonlyArray<readonly [boolean, { readonly standardName: string; readonly name: string }, string, number]> = [
    [true, { standardName, name }, standardName, 1],
    [true, { standardName: 'TLS_<PRIVATE>', name }, name, 1],
    [true, { standardName: 'TLS_PRIVATE\nNAME', name: 'P'.repeat(97) }, '未確認', 1],
    [false, { standardName, name }, '未確認', 0],
  ];
  for (const [authorized, cipher, expected, calls] of cipherCases) {
    let reads = 0;
    const result = await runPassiveAudit(target, {
      allowedHosts, observeHttpRedirect: false, makeResolver: dnsWith('8.8.8.8'),
      httpsRequest: mockRequest({
        httpStatus: 200, headers: {}, socket: {
          authorized, getProtocol: () => 'TLSv1.2', getCipher() { reads += 1; return cipher; },
        },
      }),
    });
    assert.equal(reads, calls);
    const negotiation = checkById(result.checks, 'tls-negotiated');
    assert.equal(negotiation.observedValue, `TLSv1.2 / 暗号スイート ${expected}`);
    assert.match(evidenceText(negotiation), /1 回の接続/);
    assert.doesNotMatch(JSON.stringify(result), /PRIVATE|P{97}/);
  }
});


test('certificate validation failures are reported without accepting invalid HTTPS or retaining raw errors', async () => {
  const result = await runPassiveAudit(target, {
    allowedHosts, observeHttpRedirect: false, makeResolver: dnsWith('8.8.8.8'),
    httpsRequest(options) {
      assert.equal(options.rejectUnauthorized, true);
      const req = new FakeRequest();
      req.end = () => req.emit('error', Object.assign(new Error('raw error'), { code: 'CERT_HAS_EXPIRED' }));
      return req;
    },
  });
  assert.equal(result.httpStatus, null);
  assert.equal(checkAt(result.checks, 0).status, 'unverified');
  assert.match(observedText(checkAt(result.checks, 0)), /HTTPS 応答なし/);
  const certificate = checkById(result.checks, 'tls-certificate');
  assert.equal(certificate.status, 'review');
  assert.equal(certificate.priority, 'P1');
  assert.match(observedText(certificate), /期限切れ/);
  assert.match(evidenceText(certificate), /検証で接続を拒否/);
  assert.equal(checkById(result.checks, 'cookie-flags').status, 'unverified');
  assert.doesNotMatch(JSON.stringify(result), /raw error/);
});

test('every passive check is tagged as static analysis and the HTML callback receives only a derived upgrade flag', async () => {
  const staticCases: ReadonlyArray<readonly [number, string | undefined, boolean | null]> = [
    [200, "default-src 'self'; upgrade-insecure-requests; script-src 'nonce-private-nonce'", true],
    [200, "default-src 'self', UPGRADE-INSECURE-REQUESTS", true],
    [200, "default-src 'self'; script-src 'nonce-private-upgrade-insecure-requests'", false],
    [200, undefined, false],
    [302, 'upgrade-insecure-requests', null],
  ];
  for (const [httpStatus, csp, expected] of staticCases) {
    const received: unknown[][] = [];
    const result = await runPassiveAudit(target, {
      allowedHosts, makeResolver: dnsWith('8.8.8.8'), includeHtml: true,
      onHtml: (...args) => { received.push(args); },
      httpsRequest: mockRequest({ httpStatus, headers: { 'content-type': 'text/html', ...(csp !== undefined && csp !== '' && { 'content-security-policy': csp }) } }),
      httpRequest: mockRequest({ httpStatus: 301, headers: { location: target } }),
    });
    assert.deepEqual(received, [[null, { upgradeInsecureRequests: expected }]]);
    assert.ok(result.checks.length > 0);
    assert.ok(result.checks.every((check) => checkView(check).analysis === 'static'), JSON.stringify(result.checks.map(({ id, analysis }) => [id, analysis])));
    assert.doesNotMatch(JSON.stringify(result), /private-nonce|private-upgrade/);
  }
});

test('CSP directive names are read without their values', () => {
  assert.deepEqual([...cspDirectiveNames("Default-Src 'self' https://hidden.example; upgrade-insecure-requests, script-src 'nonce-x'")],
    ['default-src', 'upgrade-insecure-requests', 'script-src']);
  assert.deepEqual([...cspDirectiveNames(undefined)], []);
  assert.deepEqual([...cspDirectiveNames("script-src 'upgrade-insecure-requests'")], ['script-src']);
});

test('CSP script weakness candidates use the effective script directive and hide values', () => {
  const legacy = (value: unknown) => {
    const { directive, unsafeInline, unsafeEval, wildcard } = cspScriptWeaknesses(value);
    return { directive, unsafeInline, unsafeEval, wildcard };
  };
  assert.deepEqual(legacy("default-src 'self'; script-src 'self' https://cdn.example.com"),
    { directive: 'script-src', unsafeInline: false, unsafeEval: false, wildcard: false });
  assert.deepEqual(legacy("script-src 'unsafe-inline' 'unsafe-eval' *"),
    { directive: 'script-src', unsafeInline: true, unsafeEval: true, wildcard: true });
  assert.equal(cspScriptWeaknesses("script-src 'unsafe-inline' 'nonce-private-nonce'").unsafeInline, false);
  assert.equal(cspScriptWeaknesses("script-src 'unsafe-inline' 'sha256-private-hash'").unsafeInline, false);
  assert.deepEqual(legacy("default-src 'unsafe-eval' http:"),
    { directive: 'default-src', unsafeInline: false, unsafeEval: true, wildcard: true });
  assert.deepEqual(legacy("script-src 'self'; default-src 'unsafe-inline' *"),
    { directive: 'script-src', unsafeInline: false, unsafeEval: false, wildcard: false });
  assert.deepEqual(legacy("img-src 'unsafe-inline'"),
    { directive: null, unsafeInline: false, unsafeEval: false, wildcard: false });
  assert.deepEqual(legacy(undefined),
    { directive: null, unsafeInline: false, unsafeEval: false, wildcard: false });
  // CSP3 fallback chains resolve script-src-elem / script-src-attr independently.
  assert.deepEqual(legacy("script-src 'self'; script-src-elem 'unsafe-inline'"),
    { directive: 'script-src-elem', unsafeInline: true, unsafeEval: false, wildcard: false });
  assert.deepEqual(legacy("script-src 'self'; script-src-attr 'unsafe-inline'"),
    { directive: 'script-src-attr', unsafeInline: true, unsafeEval: false, wildcard: false });
  assert.equal(cspScriptWeaknesses("script-src 'unsafe-inline'; script-src-elem 'self'").unsafeInline, true);
  assert.equal(cspScriptWeaknesses("script-src-elem 'unsafe-eval'").unsafeEval, true);
  assert.equal(cspScriptWeaknesses('script-src-attr *').wildcard, true);
  assert.equal(cspScriptWeaknesses("script-src-elem 'unsafe-inline' 'nonce-abc123'; script-src 'self'").unsafeInline, false);
  // Directive names and source keywords are case-insensitive.
  assert.deepEqual(legacy("SCRIPT-SRC 'UNSAFE-INLINE' 'UNSAFE-EVAL' HTTP:"),
    { directive: 'script-src', unsafeInline: true, unsafeEval: true, wildcard: true });
  assert.equal(cspScriptWeaknesses("Script-Src-Elem 'Unsafe-Inline'").unsafeInline, true);
  // Duplicate directives: first occurrence wins, never a union.
  assert.deepEqual(legacy("script-src 'self'; script-src 'unsafe-inline' *"),
    { directive: 'script-src', unsafeInline: false, unsafeEval: false, wildcard: false });
  assert.equal(cspScriptWeaknesses("script-src 'unsafe-inline'; script-src 'self'").unsafeInline, true);
  assert.equal(cspScriptWeaknesses("SCRIPT-SRC 'self'; script-src 'unsafe-inline'").unsafeInline, false);
  // Only syntactically valid nonce/hash tokens suppress 'unsafe-inline'.
  assert.equal(cspScriptWeaknesses("script-src 'unsafe-inline' 'nonce-'").unsafeInline, true);
  assert.equal(cspScriptWeaknesses("script-src 'unsafe-inline' 'sha256-!!!'").unsafeInline, true);
  assert.equal(cspScriptWeaknesses("script-src 'unsafe-inline' 'nonce-!!!'").unsafeInline, true);
  assert.equal(cspScriptWeaknesses("script-src 'unsafe-inline' 'sha384-AbC123+/=='").unsafeInline, false);
  assert.equal(cspScriptWeaknesses("script-src 'unsafe-inline'; script-src-elem 'unsafe-inline' 'nonce-abc123'").unsafeInline, true);
  assert.doesNotMatch(JSON.stringify(cspScriptWeaknesses("script-src 'unsafe-inline' 'nonce-AbC123+/=='")), /AbC123/);
  // Wildcard-ish sources flag; scoped host wildcards stay clean.
  assert.equal(cspScriptWeaknesses('script-src http://*').wildcard, true);
  assert.equal(cspScriptWeaknesses('script-src https://*').wildcard, true);
  assert.equal(cspScriptWeaknesses('script-src data:').wildcard, true);
  assert.equal(cspScriptWeaknesses('script-src blob:').wildcard, true);
  assert.equal(cspScriptWeaknesses('script-src *.example.com https://*.example.com').wildcard, false);
});

test('CSP weakness candidates surface and downgrade the csp status to review', async () => {
  const weak = await runPassiveAudit(target, {
    allowedHosts, observeHttpRedirect: false, makeResolver: dnsWith('8.8.8.8'),
    httpsRequest: mockRequest({
      httpStatus: 200,
      headers: { 'content-security-policy': "default-src 'self'; script-src 'unsafe-inline' 'nonce-private-nonce-x'; style-src *" },
    }),
  });
  const weakCsp = checkById(weak.checks, 'csp');
  assert.equal(weakCsp.status, 'observed');
  assert.doesNotMatch(observedText(weakCsp), /弱い指定の候補/);
  const weaker = await runPassiveAudit(target, {
    allowedHosts, observeHttpRedirect: false, makeResolver: dnsWith('8.8.8.8'),
    httpsRequest: mockRequest({
      httpStatus: 200,
      headers: { 'content-security-policy': "script-src 'unsafe-inline' 'unsafe-eval' https://hidden.example" },
    }),
  });
  const weakerCsp = checkById(weaker.checks, 'csp');
  assert.equal(weakerCsp.status, 'review');
  assert.match(observedText(weakerCsp), /弱い指定の候補: script-src の 'unsafe-inline'、script-src の 'unsafe-eval'/);
  assert.doesNotMatch(JSON.stringify(weaker), /hidden\.example/);
  assert.doesNotMatch(JSON.stringify(weak), /private-nonce-x/);
  const weakElem = await runPassiveAudit(target, {
    allowedHosts, observeHttpRedirect: false, makeResolver: dnsWith('8.8.8.8'),
    httpsRequest: mockRequest({
      httpStatus: 200,
      headers: { 'content-security-policy': "script-src 'self'; script-src-elem 'unsafe-inline'" },
    }),
  });
  const weakElemCsp = checkById(weakElem.checks, 'csp');
  assert.equal(weakElemCsp.status, 'review');
  assert.match(observedText(weakElemCsp), /弱い指定の候補: script-src-elem の 'unsafe-inline'/);
});

// AL41 (AL13 F3): upgrade-insecure-requests・sandbox は単独では資源を制限しないため、
// それのみでは observed にせず review（要確認）にする。簡易側 evaluateCsp と整合させる。
test('CSP: upgrade-insecure-requests / sandbox のみでは observed にしない（AL41）', async () => {
  const cspCheck = async (csp: string) => checkById((await runPassiveAudit(target, {
    allowedHosts, observeHttpRedirect: false, makeResolver: dnsWith('8.8.8.8'),
    httpsRequest: mockRequest({ httpStatus: 200, headers: { 'content-security-policy': csp } }),
  })).checks, 'csp');
  for (const csp of ['upgrade-insecure-requests', 'sandbox', 'sandbox allow-scripts allow-same-origin', 'upgrade-insecure-requests; sandbox']) {
    const check = await cspCheck(csp);
    assert.equal(check.status, 'review', csp);
  }
  // 観測値には確認したディレクティブ名を従来どおり示す（列挙は強制側の既知集合のまま）。
  assert.match(observedText(await cspCheck('upgrade-insecure-requests')), /確認したディレクティブ: upgrade-insecure-requests/);
  assert.match(observedText(await cspCheck('sandbox')), /確認したディレクティブ: sandbox/);
  // 対照: 資源制限ディレクティブがあれば、upgrade / sandbox の併記でも従来どおり observed。
  assert.equal((await cspCheck("default-src 'self'")).status, 'observed');
  assert.equal((await cspCheck("upgrade-insecure-requests; default-src 'self'")).status, 'observed');
  assert.equal((await cspCheck("sandbox; default-src 'self'")).status, 'observed');
  assert.equal((await cspCheck("upgrade-insecure-requests; sandbox; script-src 'self'")).status, 'observed');
  assert.equal((await cspCheck("frame-ancestors 'none'")).status, 'observed');
  assert.equal((await cspCheck("object-src 'none'")).status, 'observed');
});

test('CSP・HSTS・埋め込み制限の判定と等級は CLI 簡易診断と同じ（R12-03）', async () => {
  const run = (headers: Record<string, unknown>) => runPassiveAudit(target, {
    allowedHosts, observeHttpRedirect: false, makeResolver: dnsWith('8.8.8.8'),
    httpsRequest: mockRequest({ httpStatus: 200, headers }),
  });
  for (const [csp, status, grade] of [
    ["default-src 'self'; script-src 'unsafe-inline'", 'review', 'B'],
    ["default-src 'self'; script-src 'unsafe-eval'", 'review', 'B'],
    ["default-src 'self'; script-src *", 'review', 'B'],
    ['default-src', 'review', 'C'],
    ["sandbox; default-src 'self'", 'observed', 'S'],
    ['sandbox', 'review', 'C'],
    ['upgrade-insecure-requests', 'review', 'C'],
    ["default-src 'self'; script-src 'unsafe-inline' 'nonce-secretvalue'", 'observed', 'S'],
  ]) {
    const result = await run({ 'content-security-policy': csp });
    const check = checkById(result.checks, 'csp');
    assert.deepEqual([check.status, check.grade], [status, grade], csp);
    assert.doesNotMatch(JSON.stringify(result), /secretvalue/);
  }
  for (const [hsts, status, grade] of [
    ['max-age=31536000; includeSubDomains', 'observed', 'S'],
    ['max-age=15768000', 'observed', 'A'],
    ['max-age=604800', 'review', 'B'],
    ['max-age=abc', 'review', 'D'],
  ]) {
    const result = await run({ 'strict-transport-security': hsts });
    const check = checkById(result.checks, 'hsts');
    assert.deepEqual([check.status, check.grade], [status, grade], hsts);
  }
  const frameCases: ReadonlyArray<readonly [Record<string, unknown>, string, string]> = [
    // 移植元の両方なしは missing/C だが、コピー側は HDR-04 のまま要確認（等級 C は CLI と同じ）。
    [{}, 'review', 'C'],
    [{ 'x-frame-options': 'DENY' }, 'observed', 'A'],
    [{ 'x-frame-options': 'ALLOWALL' }, 'review', 'B'],
    [{ 'content-security-policy': "default-src 'self'; frame-ancestors 'none'" }, 'observed', 'S'],
    [{ 'content-security-policy': "default-src 'self'; frame-ancestors *", 'x-frame-options': 'DENY' }, 'review', 'C'],
  ];
  for (const [headers, status, grade] of frameCases) {
    const result = await run(headers);
    const check = checkById(result.checks, 'frame');
    assert.deepEqual([check.status, check.grade], [status, grade], JSON.stringify(headers));
  }
});

test('Cookie の等級は CLI と同じ（Secure なしは C、__Host- 条件不足は B）（R12-03）', async () => {
  for (const [cookie, status, grade] of [
    ['sess=abc; HttpOnly; SameSite=Lax', 'review', 'C'],
    ['sess=abc; Secure; HttpOnly', 'review', 'B'],
    // 状態はコピー側の属性集計どおり要確認（移植元は observed だったが等級 B は同じ）。
    ['__Host-sess=abc; Secure; SameSite=Lax', 'review', 'B'],
    ['sess=abc; Secure; HttpOnly; SameSite=Lax', 'observed', 'S'],
  ]) {
    const result = await runPassiveAudit(target, {
      allowedHosts, observeHttpRedirect: false, makeResolver: dnsWith('8.8.8.8'),
      httpsRequest: mockRequest({ httpStatus: 200, headers: { 'set-cookie': [cookie] } }),
    });
    const check = checkById(result.checks, 'cookie-flags');
    assert.deepEqual([check.status, check.grade], [status, grade], cookie);
    assert.doesNotMatch(JSON.stringify(result), /sess=abc|__Host-sess/);
  }
});

test('the cookie attribute summary is shared with dynamic results and the Set-Cookie check states its static scope', async () => {
  const summary = summarizeCookieAttributes([
    { secure: true, httpOnly: false, sameSite: 'none' }, null, { secure: false, httpOnly: true, sameSite: null },
  ], { label: 'Cookie' });
  assert.deepEqual(summary, {
    status: 'review', parsed: 2,
    observations: ['Cookie 3 件', '判読不能 1 件', 'Secure なし 1/2 件', 'HttpOnly なし 1/2 件', 'SameSite の有効値なし 1/2 件', 'SameSite=None かつ Secure なし 0/2 件'],
  });
  assert.equal(summarizeCookieAttributes([null]).status, 'unverified');
  assert.equal(summarizeCookieAttributes([{ secure: true, httpOnly: true, sameSite: 'lax' }]).status, 'observed');
  for (const headers of [{}, { 'set-cookie': ['opaque-name=opaque-value; Secure; HttpOnly; SameSite=Lax'] }]) {
    const result = await runPassiveAudit(target, {
      allowedHosts, observeHttpRedirect: false, makeResolver: dnsWith('8.8.8.8'), httpsRequest: mockRequest({ httpStatus: 200, headers }),
    });
    const cookie = checkById(result.checks, 'cookie-flags');
    assert.equal(cookie.analysis, 'static');
    assert.match(sourceText(cookie), /^静的解析（.+Set-Cookie。スクリプトは実行していません）$/);
    assert.match(evidenceText(cookie), /document\.cookie.+未確認/);
    assert.doesNotMatch(JSON.stringify(result), /opaque-/);
  }
});

test('cookie prefix conditions are validated from booleans without leaking names or values', async () => {
  const audit = (setCookie: string[]) => runPassiveAudit(target, {
    allowedHosts, observeHttpRedirect: false, makeResolver: dnsWith('8.8.8.8'),
    httpsRequest: mockRequest({ httpStatus: 200, headers: { 'set-cookie': setCookie } }),
  });
  const valid = await audit(['__Host-fixturehost=hostfixturevalue; Secure; HttpOnly; SameSite=Lax; Path=/']);
  const validCookie = checkById(valid.checks, 'cookie-flags');
  assert.equal(validCookie.status, 'observed');
  assert.match(observedText(validCookie), /__Host- プレフィックス 1\/1 件/);
  assert.doesNotMatch(observedText(validCookie), /必須条件を満たさない/);
  assert.doesNotMatch(JSON.stringify(valid), /fixturehost|hostfixturevalue/);

  const malformed = await audit([
    '__Host-fixturehost=hostfixturevalue; Secure; HttpOnly; SameSite=Lax; Path=/app',
    '__Secure-fixturesecure=securefixturevalue; HttpOnly; SameSite=Lax',
    'plain-fixture=plainfixturevalue; Secure; HttpOnly; SameSite=None; Partitioned',
  ]);
  const malformedCookie = checkById(malformed.checks, 'cookie-flags');
  assert.equal(malformedCookie.status, 'review');
  assert.match(observedText(malformedCookie), /__Host- プレフィックス 1\/3 件/);
  assert.match(observedText(malformedCookie), /__Secure- プレフィックス 1\/3 件/);
  assert.match(observedText(malformedCookie), /__Host- の必須条件（Secure・Path=\/・Domain なし）を満たさない 1 件/);
  assert.match(observedText(malformedCookie), /__Secure- の必須条件（Secure）を満たさない 1 件/);
  assert.match(observedText(malformedCookie), /Partitioned を記載 1\/3 件/);
  assert.match(criterionText(malformedCookie), /__Host- プレフィックスには Secure・Path=\//);
  assert.doesNotMatch(JSON.stringify(malformed), /fixturehost|hostfixturevalue|fixturesecure|securefixturevalue|plain-fixture|plainfixturevalue/);
});

test('an unresponsive resolver cannot stall the passive diagnosis even when cancel fails', async () => {
  await assert.rejects(runPassiveAudit('https://owner.example/', {
    allowedHosts: ['owner.example'],
    dnsTimeoutMs: 10,
    makeResolver: () => ({ resolve4: () => new Promise(() => {}), cancel() { throw new Error('fixture'); } }),
    httpsRequest: () => assert.fail('HTTPS must not run without a validated address'),
  }), { code: 'dns-unavailable' });
});

function fakeSecondTlsDial(captured: CapturedDialOptions[], {
  protocol, cipher = 'TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256', authorized = true, emit = 'secureConnect',
}: FakeDialInput = { protocol: undefined }): (options: CapturedDialOptions) => FakeDialSocket {
  return (options) => {
    captured.push(options);
    const socket = new FakeDialSocket();
    socket.authorized = authorized;
    socket.getProtocol = () => protocol;
    socket.getCipher = () => ({ standardName: cipher, name: cipher });
    socket.destroy = () => {};
    queueMicrotask(() => {
      if (emit === 'error') socket.emit('error', new Error('fixture dial failure'));
      else if (emit !== 'never') socket.emit('secureConnect');
    });
    return socket;
  };
}

test('second modern TLS handshake generalizes to arbitrary target hosts on the pinned address', async () => {
  for (const host of [getOwnHost(), 'owner.example', 'public.example', 'sub.example.co.jp']) {
    const captured: CapturedDialOptions[] = [];
    const before = Date.now();
    const result = await observeSecondModernTls(host, '93.184.216.34', 'TLSv1.3',
      fakeSecondTlsDial(captured, { protocol: 'TLSv1.2' }));
    const observedResult = requireSecondTls(result);
    assert.equal(observedResult.version, 'TLSv1.2', host);
    assert.equal(observedResult.cipherSuite, 'TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256', host);
    assert.ok(observedResult.observedAt instanceof Date && observedResult.observedAt.getTime() >= before, host);
    assert.equal(captured.length, 1, host);
    const dialOptions = requireValue(captured[0], 'dial options must be captured');
    assert.equal(dialOptions.host, '93.184.216.34', host);
    assert.equal(dialOptions.port, 443, host);
    assert.equal(dialOptions.family, 4, host);
    assert.equal(dialOptions.servername, host, host);
    assert.equal(dialOptions.rejectUnauthorized, true, host);
    assert.equal(dialOptions.minVersion, 'TLSv1.2', host);
    assert.equal(dialOptions.maxVersion, 'TLSv1.2', host);
    assert.equal(callCheckIdentity(dialOptions.checkServerIdentity, '93.184.216.34', `DNS:${host}`), undefined, host);
    assert.equal(identityErrorCode(dialOptions.checkServerIdentity, '93.184.216.34', 'DNS:other.example'),
      'ERR_TLS_CERT_ALTNAME_INVALID', host);
  }
  const captured: CapturedDialOptions[] = [];
  const reverse = await observeSecondModernTls('owner.example', '8.8.8.8', 'TLSv1.2',
    fakeSecondTlsDial(captured, { protocol: 'TLSv1.3', cipher: 'TLS_AES_256_GCM_SHA384' }));
  const observedReverse = requireSecondTls(reverse);
  assert.equal(observedReverse.version, 'TLSv1.3');
  assert.equal(observedReverse.cipherSuite, 'TLS_AES_256_GCM_SHA384');
  const reverseDial = requireValue(captured[0], 'dial options must be captured');
  assert.equal(reverseDial.minVersion, 'TLSv1.3');
  assert.equal(reverseDial.maxVersion, 'TLSv1.3');
  assert.equal(reverseDial.servername, 'owner.example');
});

test('second modern TLS handshake refuses nonpublic, malformed, and weak-version inputs without dialing', async () => {
  const cases = [
    ...['127.0.0.1', '10.0.0.1', '192.168.1.1', '169.254.169.254', '100.64.0.1', '0.0.0.0', '198.18.0.1',
      '::1', 'not-an-ip', undefined, null]
      .map((address) => ['owner.example', address, 'TLSv1.3']),
    ...['127.0.0.1', '93.184.216.34', 'localhost', '', 'owner.example.', 'bad_host.example',
      'OWNER.EXAMPLE', 'owner.example:443', 'owner.example/path', 'a..example', null, undefined, 42]
      .map((host) => [host, '93.184.216.34', 'TLSv1.3']),
    ...['TLSv1.1', 'TLSv1', 'SSLv3', 'TLSv1.4', '', null, undefined]
      .map((firstVersion) => ['owner.example', '93.184.216.34', firstVersion]),
  ];
  for (const [host, address, firstVersion] of cases) {
    const captured: CapturedDialOptions[] = [];
    const result = await observeSecondModernTls(host, address, firstVersion,
      fakeSecondTlsDial(captured, { protocol: 'TLSv1.2' }));
    assert.equal(result, null, JSON.stringify([host, address, firstVersion]));
    assert.equal(captured.length, 0, JSON.stringify([host, address, firstVersion]));
  }
});

test('second modern TLS handshake fails soft on dial errors, unauthorized, wrong version, and timeout', { timeout: 10_000 }, async () => {
  const errorCaptured: CapturedDialOptions[] = [];
  assert.equal(await observeSecondModernTls('owner.example', '93.184.216.34', 'TLSv1.3',
    fakeSecondTlsDial(errorCaptured, { protocol: 'TLSv1.2', emit: 'error' })), null);
  assert.equal(errorCaptured.length, 1);
  assert.equal(await observeSecondModernTls('owner.example', '93.184.216.34', 'TLSv1.3',
    fakeSecondTlsDial([], { protocol: 'TLSv1.2', authorized: false })), null);
  assert.equal(await observeSecondModernTls('owner.example', '93.184.216.34', 'TLSv1.3',
    fakeSecondTlsDial([], { protocol: 'TLSv1.3' })), null);
  assert.equal(await observeSecondModernTls('owner.example', '93.184.216.34', 'TLSv1.3',
    () => { throw new Error('fixture dial throw'); }), null);
  const noCipher = await observeSecondModernTls('owner.example', '93.184.216.34', 'TLSv1.3',
    fakeSecondTlsDial([], { protocol: 'TLSv1.2', cipher: 'TLS_<PRIVATE>' }));
  const observedNoCipher = requireSecondTls(noCipher);
  assert.equal(observedNoCipher.version, 'TLSv1.2');
  assert.equal(observedNoCipher.cipherSuite, null);
  const started = Date.now();
  assert.equal(await observeSecondModernTls('owner.example', '93.184.216.34', 'TLSv1.3',
    fakeSecondTlsDial([], { protocol: 'TLSv1.2', emit: 'never' })), null);
  assert.ok(Date.now() - started >= 1_000, 'timeout cap must bound a hung handshake');
});

/** tlsAuditSocket の peer 差し替え（読む欄だけ unknown で受ける）。 */
interface PeerOverrides {
  readonly valid_from?: unknown;
}

/** tlsAuditSocket の certificate 差し替え。 */
interface CertificateOverrides {
  readonly subjectAltName?: string;
  readonly validFrom?: string;
}

function tlsAuditSocket({ peer = {}, certificate = {} }: { readonly peer?: PeerOverrides; readonly certificate?: CertificateOverrides } = {}): FakeSocket {
  return {
    authorized: true,
    getProtocol: () => 'TLSv1.3',
    getCipher: () => ({ standardName: 'TLS_AES_128_GCM_SHA256', name: 'TLS_AES_128_GCM_SHA256' }),
    getPeerCertificate: () => ({
      issuer: { CN: 'Test CA' },
      valid_from: 'Wed, 02 Dec 2026 00:09:00 GMT',
      valid_to: new Date(Date.now() + 92.5 * 86400_000).toUTCString(),
      subjectaltname: 'DNS:owner.example',
      ...peer,
    }),
    getPeerX509Certificate: () => ({
      checkHost: () => 'owner.example',
      checkIssued: () => undefined,
      raw: Buffer.from('30123000300b06092a864886f70d01010b030100', 'hex'),
      subjectAltName: 'DNS:owner.example',
      validFrom: 'Wed, 02 Dec 2026 00:09:00 GMT',
      ...certificate,
    }),
  };
}

async function observedTlsFor(socket: FakeSocket): Promise<SuccessfulTls> {
  let observed: TlsCallbackValue | undefined = undefined;
  await runPassiveAudit(target, {
    allowedHosts, observeHttpRedirect: false, makeResolver: dnsWith('8.8.8.8'),
    onTls: (value) => { observed = value; },
    httpsRequest: mockRequest({ httpStatus: 200, headers: {}, socket }),
  });
  return successfulTls(observed);
}

test('TLS extraction caps DNS SANs at 50 entries', async () => {
  const subjectAltName = Array.from({ length: 5000 }, (_value, index) => `DNS:h${String(index)}.owner.example`).join(', ');
  const observed = await observedTlsFor(tlsAuditSocket({ certificate: { subjectAltName } }));
  assert.equal(observed.dnsSans.length, 50);
  assert.equal(observed.dnsSans[0], 'h0.owner.example');
  assert.equal(observed.dnsSans.at(-1), 'h49.owner.example');
  assert.ok(!observed.dnsSans.includes('h50.owner.example'));
});

test('TLS extraction excludes bare and DNS-typed IPv4 SANs, keeping only DNS names', async () => {
  const subjectAltName = 'DNS:owner.example, 8.8.8.8, DNS:8.8.4.4, IP Address:1.1.1.1, DNS:www.owner.example';
  const observed = await observedTlsFor(tlsAuditSocket({ certificate: { subjectAltName } }));
  assert.deepEqual(observed.dnsSans, ['owner.example', 'www.owner.example']);
});

test('TLS extraction falls back to certificate validFrom when peer valid_from is garbage', async () => {
  const certValidFrom = '2027-01-15T12:00:00.000Z';
  const observed = await observedTlsFor(tlsAuditSocket({
    peer: { valid_from: 'not-a-date' },
    certificate: { validFrom: certValidFrom },
  }));
  assert.equal(observed.validFrom.toISOString(), new Date(certValidFrom).toISOString());
  const peerFirst = await observedTlsFor(tlsAuditSocket({
    peer: { valid_from: 'Wed, 02 Dec 2026 00:09:00 GMT' },
    certificate: { validFrom: certValidFrom },
  }));
  assert.equal(peerFirst.validFrom.toISOString(), '2026-12-02T00:09:00.000Z');
});

test('external signal aborts the pinned root request mid-fetch', async () => {
  const controller = new AbortController();
  let capturedSignal: unknown = undefined;
  const pending = runPassiveAudit(target, {
    allowedHosts, observeHttpRedirect: false, makeResolver: dnsWith('8.8.8.8'),
    signal: controller.signal,
    httpsRequest(options) {
      capturedSignal = options.signal;
      const req = new FakeRequest();
      req.end = () => {
        requireSignal(options.signal).addEventListener('abort', () => {
          req.emit('error', Object.assign(new Error('aborted'), { name: 'AbortError' }));
        }, { once: true });
      };
      return req;
    },
  });
  for (let i = 0; i < 50 && capturedSignal === undefined; i += 1) {
    await new Promise((resolve) => setImmediate(resolve));
  }
  assert.ok(capturedSignal !== undefined, 'root request must be issued');
  assert.equal(requireSignal(capturedSignal).aborted, false);
  controller.abort();
  assert.equal(requireSignal(capturedSignal).aborted, true,
    'the fetch options signal must abort so the socket is cancelled');
  await assert.rejects(pending, { code: 'request-aborted' });
});

test('pre-aborted external signal emits no DNS query and labels dns-aborted', async () => {
  const controller = new AbortController();
  controller.abort();
  let resolve4Calls = 0;
  await assert.rejects(runPassiveAudit(target, {
    allowedHosts, observeHttpRedirect: false,
    signal: controller.signal,
    makeResolver: () => ({
      cancel() {},
      resolve4() { resolve4Calls += 1; return Promise.resolve(['8.8.8.8']); },
    }),
    httpsRequest() { assert.fail('HTTPS must not run when pre-aborted'); },
  }), { code: 'dns-aborted' });
  assert.equal(resolve4Calls, 0);
});

test('external abort during DNS resolution labels dns-aborted, not dns-unavailable', async () => {
  const controller = new AbortController();
  let entered: (() => void) | undefined = undefined;
  const enteredPromise = new Promise<void>((resolve) => { entered = (): void => { resolve(undefined); }; });
  const pending = runPassiveAudit(target, {
    allowedHosts, observeHttpRedirect: false,
    signal: controller.signal,
    dnsTimeoutMs: 5000,
    makeResolver: () => ({
      cancel() {},
      resolve4() { requireValue(entered, 'resolver must be entered')(); return new Promise(() => {}); },
    }),
    httpsRequest() { assert.fail('HTTPS must not run without a validated address'); },
  });
  await enteredPromise;
  controller.abort();
  await assert.rejects(pending, { code: 'dns-aborted' });
});

test('local request timeout returns itemized unverified partial results instead of failing the audit', { timeout: 15_000 }, async (t) => {
  // 内部の AbortSignal.timeout は unref のため、参照付きタイマーでイベントループを保つ（Node 22 で cancelled を防ぐ）。
  const keepAlive = setTimeout(() => {}, 14_000);
  t.after(() => { clearTimeout(keepAlive); });
  const result = await runPassiveAudit(target, {
    allowedHosts, observeHttpRedirect: false, makeResolver: dnsWith('8.8.8.8'),
    httpsRequest(options) {
      const req = new FakeRequest();
      req.end = () => {
        requireSignal(options.signal).addEventListener('abort', () => {
          req.emit('error', Object.assign(new Error('timed out'), { name: 'TimeoutError' }));
        }, { once: true });
      };
      return req;
    },
  });
  assert.equal(result.httpStatus, null);
  const head = checkById(result.checks, 'head-response');
  assert.equal(head.status, 'unverified');
  assert.match(evidenceText(head), /制限時間/);
  for (const id of ['cookie-flags', 'tls-certificate', 'tls-negotiated', 'https-redirect']) {
    assert.equal(checkById(result.checks, id).status, 'unverified', id);
  }
  assert.doesNotMatch(JSON.stringify(result), /timed out/);
});

test('pinned script reader combines the external signal into each fetch', async () => {
  const controller = new AbortController();
  let capturedSignal: unknown = undefined;
  const read = createPinnedScriptReader('owner.example', '8.8.8.8', {
    signal: controller.signal,
    httpsRequest(options) {
      capturedSignal = options.signal;
      const req = new FakeRequest();
      req.end = () => {
        requireSignal(options.signal).addEventListener('abort', () => req.emit('error', new Error('aborted')), { once: true });
      };
      return req;
    },
  });
  const pending = read('https://owner.example/app.js');
  assert.ok(capturedSignal !== undefined, 'script request must be issued');
  assert.equal(requireSignal(capturedSignal).aborted, false);
  controller.abort();
  assert.equal(requireSignal(capturedSignal).aborted, true);
  await assert.rejects(pending, /aborted/);
});

test('TLS extraction does not throw on Symbol, BigInt, or object valid_from values', async () => {
  const certValidFrom = '2027-01-15T12:00:00.000Z';
  for (const garbage of [Symbol('fixture'), 10n, {}, { toString() { throw new Error('fixture coercion'); } }]) {
    const observed = await observedTlsFor(tlsAuditSocket({
      peer: { valid_from: garbage },
      certificate: { validFrom: certValidFrom },
    }));
    assert.equal(observed.validFrom.toISOString(), new Date(certValidFrom).toISOString());
  }
  const both = await observedTlsFor(tlsAuditSocket({
    peer: { valid_from: Symbol('fixture') },
    certificate: { validFrom: 'also-not-a-date' },
  }));
  assert.ok(both.validFrom instanceof Date && !Number.isFinite(both.validFrom.getTime()));
});
