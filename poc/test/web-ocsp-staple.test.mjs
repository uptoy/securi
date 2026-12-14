// OCSP staple verification: producer (web-ocsp-staple.mjs) + row mapping
// (web-tls-checks.mjs detailedOcspStapleCheck) + web-audit/web-passive wiring.
// Fixtures are OpenSSL-generated (see fixtures/ocsp-staple/generate.sh);
// meta.json pins each response's validity window so tests inject a fixed
// "now" inside the window instead of depending on the run date.
// Certificates are tracked as DER, not PEM: *.pem is gitignored at the repo
// root, so a clean checkout has no .pem fixtures. X509Certificate accepts
// DER directly and .raw is byte-identical to the PEM-decoded form.
import assert from 'node:assert/strict';
import { createHash, X509Certificate } from 'node:crypto';
import { EventEmitter } from 'node:events';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { assessOcspStaple, leafMustStaplePresent } from '../src/web-ocsp-staple.mjs';
import { detailedOcspStapleCheck } from '../src/web-tls-checks.mjs';
import { createWebAudit } from '../src/web-audit.mjs';
import { runPassiveAudit } from '../src/web-passive.mjs';

const dir = fileURLToPath(new URL('./fixtures/ocsp-staple/', import.meta.url));
const der = (name) => new X509Certificate(readFileSync(dir + name)).raw;
const staple = (name) => readFileSync(dir + name);
const meta = JSON.parse(readFileSync(dir + 'meta.json', 'utf8')).responses;
const ca = der('ca.der');
const sha256 = (bytes) => createHash('sha256').update(bytes).digest('hex');

function assess(leafName, respName, nowKey = 'testNow', issuerDer = ca) {
  return assessOcspStaple(
    { leaf: der(leafName), issuer: issuerDer, staple: staple(respName) },
    new Date(meta[respName][nowKey]),
  );
}

function tamperedStaple() {
  const bytes = Buffer.from(staple('resp-good.der'));
  const produced = meta['resp-good.der'].producedAt.replace(/[-:T]/g, '').slice(0, 14) + 'Z';
  const at = bytes.indexOf(Buffer.from(produced));
  assert.ok(at > 0, 'producedAt should appear as GeneralizedTime ASCII');
  bytes[at + 3] = 0x39; // 2026 -> 2029 inside tbsResponseData: signature must fail.
  return bytes;
}

function saltTamperedStaple() {
  // resp-pss.der encodes PSS saltLength as [2] INTEGER 32 (`a2 03 02 01 20`)
  // in the signature AlgorithmIdentifier, outside tbsResponseData. Rewriting
  // it to 20 must fail verification against the numeric salt length.
  const bytes = Buffer.from(staple('resp-pss.der'));
  const at = bytes.indexOf(Buffer.from('a203020120', 'hex'));
  assert.ok(at > 0, 'PSS [2] saltLength INTEGER 32 should appear in the staple');
  bytes[at + 4] = 0x14; // 32 -> 20
  return bytes;
}

// --- producer: signature / scope / validity per verifyOcspRevocation ---

test('staple signed by delegated responder (OCSPSigning EKU) verifies good', () => {
  const result = assess('leaf-good.der', 'resp-good.der');
  assert.equal(result.verification.status, 'good');
  assert.equal(result.verification.checkStatus, 'observed');
  assert.deepEqual([...result.verification.reasons], ['status-good']);
  assert.equal(result.mustStaple, false);
});

test('staple signed directly by issuer (byKey responderID) verifies good', () => {
  const result = assess('leaf-good.der', 'resp-direct.der');
  assert.equal(result.verification.status, 'good');
});

test('staple signed by EC issuer (ECDSA-SHA256) verifies good', () => {
  const result = assess('leaf-ec.der', 'resp-ec-direct.der', 'testNow', der('ec-ca.der'));
  assert.equal(result.verification.status, 'good');
});

test('staple signed with RSA-PSS SHA-256/MGF1-SHA-256/salt32 verifies good', () => {
  const result = assess('leaf-good.der', 'resp-pss.der');
  assert.equal(result.verification.status, 'good');
  assert.equal(result.verification.checkStatus, 'observed');
  assert.deepEqual([...result.verification.reasons], ['status-good']);
});

test('PSS saltLength rewritten in AlgorithmIdentifier never verifies', () => {
  const result = assessOcspStaple(
    { leaf: der('leaf-good.der'), issuer: ca, staple: saltTamperedStaple() },
    new Date(meta['resp-pss.der'].testNow),
  );
  assert.equal(result.verification.status, 'unverified');
  assert.ok(result.verification.reasons.includes('signature-not-verified'));
});

test('PSS with MGF1 hash differing from PSS hash fails closed', () => {
  // Node crypto.verify ignores mgf1Hash, so PSS-SHA256/MGF1-SHA384 cannot be
  // verified through it and must stay unverified instead of being checked
  // with the wrong mask generation function.
  const result = assess('leaf-good.der', 'resp-pss-mgf384.der');
  assert.equal(result.verification.status, 'unverified');
  assert.ok(result.verification.reasons.includes('signature-not-verified'));
});

test('staple reporting revoked verifies revoked', () => {
  const result = assess('leaf-revoked.der', 'resp-revoked.der');
  assert.equal(result.verification.status, 'revoked');
  assert.equal(result.verification.checkStatus, 'review');
});

test('tampered staple bytes never verify (signature-not-verified)', () => {
  const result = assessOcspStaple(
    { leaf: der('leaf-good.der'), issuer: ca, staple: tamperedStaple() },
    new Date(meta['resp-good.der'].testNow),
  );
  assert.equal(result.verification.status, 'unverified');
  assert.ok(result.verification.reasons.includes('signature-not-verified'));
});

test('unrelated signer is not authorized even though its signature is valid', () => {
  const result = assess('leaf-good.der', 'resp-unrelated.der');
  assert.equal(result.verification.status, 'unverified');
  assert.ok(result.verification.reasons.includes('signer-not-authorized'));
  assert.ok(!result.verification.reasons.includes('signature-not-verified'));
});

test('staple for another serial of the same issuer does not transfer', () => {
  const result = assess('leaf-other.der', 'resp-good.der');
  assert.equal(result.verification.status, 'unverified');
  assert.ok(result.verification.reasons.includes('serial-mismatch'));
  assert.ok(!result.verification.reasons.includes('signature-not-verified'));
});

test('expired and stale staples are unverified, never good', () => {
  const expired = assess('leaf-good.der', 'resp-good.der', 'expiredNow');
  assert.equal(expired.verification.status, 'unverified');
  assert.ok(expired.verification.reasons.includes('expired'));
  const stale = assess('leaf-good.der', 'resp-good.der', 'staleNow');
  assert.equal(stale.verification.status, 'unverified');
  assert.ok(stale.verification.reasons.includes('stale'));
});

test('garbage staple bytes are unparseable and unverified', () => {
  const result = assessOcspStaple(
    { leaf: der('leaf-good.der'), issuer: ca, staple: Buffer.from('not a der staple') },
    new Date(meta['resp-good.der'].testNow),
  );
  assert.equal(result.parseError, 'staple-unparseable');
  assert.equal(result.verification.status, 'unverified');
});

test('absent staple reports receipt flags without a verdict', () => {
  const plain = assessOcspStaple({ leaf: der('leaf-good.der'), issuer: ca, staple: undefined }, new Date());
  assert.equal(plain.stapleReceived, false);
  assert.equal(plain.verification, null);
  assert.equal(plain.mustStaple, false);
  const must = assessOcspStaple({ leaf: der('leaf-must.der'), issuer: ca, staple: undefined }, new Date());
  assert.equal(must.stapleReceived, false);
  assert.equal(must.mustStaple, true);
});

test('must-staple presence is read from leaf extensions only', () => {
  assert.equal(leafMustStaplePresent(der('leaf-must.der')), true);
  assert.equal(leafMustStaplePresent(der('leaf-good.der')), false);
  assert.equal(leafMustStaplePresent(Buffer.from('junk')), null);
  assert.equal(leafMustStaplePresent(undefined), null);
});

// --- row mapping: good -> observed, revoked -> review, else unverified ---

function row(leafName, respName, { nowKey = 'testNow', observation = {}, evidence } = {}) {
  const bytes = respName ? staple(respName) : undefined;
  const obs = {
    authorized: true, host: 'example.com',
    ...(bytes ? { ocspStapleReceived: true, ocspStapleSha256: sha256(bytes) } : {}),
    ...observation,
  };
  return detailedOcspStapleCheck(obs,
    evidence ?? { leaf: der(leafName), issuer: ca, staple: bytes },
    new Date(meta[respName ?? 'resp-good.der'][nowKey]).getTime());
}

test('row mapping: verified good is observed and scoreable false', () => {
  const check = row('leaf-good.der', 'resp-good.der');
  assert.equal(check.id, 'tls-revocation-leaf-ocsp-staple');
  assert.equal(check.category, 'tls');
  assert.equal(check.scoreable, false);
  assert.equal(check.status, 'observed');
  assert.match(check.observedValue, /失効なし（確認済み）/);
  assert.match(check.evidence, /SHA-256/);
  assert.equal(check.observedAt, meta['resp-good.der'].producedAt);
});

test('row mapping: verified revoked is review P1 and scoreable false', () => {
  const check = row('leaf-revoked.der', 'resp-revoked.der');
  assert.equal(check.status, 'review');
  assert.equal(check.priority, 'P1');
  assert.equal(check.scoreable, false);
  assert.match(check.observedValue, /失効あり（確認済み）/);
});

test('row mapping: unverifiable staple stays unverified, never observed', () => {
  const bytes = tamperedStaple();
  const check = detailedOcspStapleCheck(
    { authorized: true, host: 'example.com', ocspStapleSha256: sha256(bytes) },
    { leaf: der('leaf-good.der'), issuer: ca, staple: bytes },
    new Date(meta['resp-good.der'].testNow).getTime(),
  );
  assert.equal(check.status, 'unverified');
  assert.equal(check.scoreable, false);
  assert.doesNotMatch(check.observedValue, /確認済み/);
});

test('row mapping: absent staple is unverified unless must-staple is present', () => {
  const absent = row('leaf-good.der', null);
  assert.equal(absent.status, 'unverified');
  assert.equal(absent.scoreable, false);
  const mustAbsent = row('leaf-must.der', null);
  assert.equal(mustAbsent.status, 'review');
  assert.equal(mustAbsent.priority, 'P2');
  assert.equal(mustAbsent.scoreable, false);
  assert.match(mustAbsent.observedValue, /must-staple/);
});

test('row mapping: must-staple leaf with a good staple is observed', () => {
  const check = row('leaf-must.der', 'resp-must-good.der');
  assert.equal(check.status, 'observed');
  assert.match(check.evidence, /must-staple/);
});

test('row mapping: no evidence or unauthorized observation stays unverified', () => {
  const none = detailedOcspStapleCheck({ authorized: true, host: 'example.com' }, null, Date.now());
  assert.equal(none.status, 'unverified');
  const bytes = staple('resp-good.der');
  const unauth = detailedOcspStapleCheck(
    { authorized: false, host: 'example.com' },
    { leaf: der('leaf-good.der'), issuer: ca, staple: bytes },
    new Date(meta['resp-good.der'].testNow).getTime(),
  );
  assert.equal(unauth.status, 'unverified');
});

// --- wiring: web-audit detailed tier passes the callback; simple does not ---

function fakeStapleAudit(captured) {
  return createWebAudit({
    allowedHosts: ['owner.example'],
    async transport(url, options) {
      captured.options = options;
      options.onProgress?.('requesting');
      options.onTls({
        authorized: true, host: 'owner.example', version: 'TLSv1.3',
        cipherSuite: 'TLS_AES_128_GCM_SHA256', validTo: new Date(Date.now() + 90 * 86400000),
        observedAt: new Date(), dnsSanVerified: true, matchedDnsSan: 'owner.example',
        leafSha256: '0'.repeat(64),
      });
      options.onCertificateEvidence?.({
        leaf: der('leaf-good.der'), issuer: ca, staple: staple('resp-good.der'),
      });
      return { target: url, httpStatus: 200, checks: [] };
    },
    async dns() { return []; },
    async mail() { return []; },
  });
}

test('detailed tier passes onCertificateEvidence and emits the staple row', async () => {
  const captured = {};
  const audit = fakeStapleAudit(captured);
  const report = await audit('https://owner.example/', { publicOnly: true, auditMode: 'detailed' });
  assert.equal(typeof captured.options.onCertificateEvidence, 'function');
  const check = report.checks.find((entry) => entry.id === 'tls-revocation-leaf-ocsp-staple');
  assert.ok(check, 'staple row present in detailed report');
  assert.equal(check.scoreable, false);
  // The audit judges freshness at the real now; derive the expectation from
  // the fixture window instead of assuming the run date.
  const window_ = meta['resp-good.der'];
  const now = Date.now();
  const fresh = now >= Date.parse(window_.thisUpdate) && now < Date.parse(window_.nextUpdate)
    && now - Date.parse(window_.thisUpdate) <= 7 * 86400000;
  assert.equal(check.status, fresh ? 'observed' : 'unverified');
  if (fresh) assert.match(check.evidence, /失効なしと判定/);
});

test('simple tier never passes the callback and emits no staple row', async () => {
  const captured = {};
  const audit = fakeStapleAudit(captured);
  const report = await audit('https://owner.example/', { publicOnly: true, auditMode: 'simple' });
  assert.equal(captured.options.onCertificateEvidence, undefined);
  assert.equal(report.checks.some((entry) => entry.id === 'tls-revocation-leaf-ocsp-staple'), false);
});

// --- plumbing: web-passive delivers captured staple bytes to the callback ---

test('runPassiveAudit forwards leaf, issuer and staple bytes from one handshake', async () => {
  const leaf = der('leaf-good.der');
  const bytes = staple('resp-good.der');
  const socket = new EventEmitter();
  const peer = {
    raw: leaf,
    issuerCertificate: { raw: ca },
    issuer: { CN: 'Test CA' },
    valid_to: new Date(Date.now() + 90 * 86400000).toUTCString(),
    infoAccess: { 'OCSP - URI': ['http://ocsp.example/'] },
  };
  Object.assign(socket, {
    authorized: true,
    getProtocol: () => 'TLSv1.3',
    getCipher: () => ({ standardName: 'TLS_AES_128_GCM_SHA256', name: 'TLS_AES_128_GCM_SHA256' }),
    getPeerCertificate: () => peer,
    getPeerX509Certificate: () => ({
      raw: leaf, fingerprint256: '0'.repeat(64),
      checkHost: () => 'example.com', issuerCertificate: undefined,
    }),
  });
  let requestOptions;
  let evidence;
  const result = await runPassiveAudit('https://owner.example/', {
    allowedHosts: ['owner.example'],
    observeHttpRedirect: false,
    makeResolver: () => ({ async resolve4() { return ['8.8.8.8']; }, cancel() {} }),
    onCertificateEvidence: (value) => { evidence = value; },
    httpsRequest(options, callback) {
      requestOptions = options;
      const req = new EventEmitter();
      req.end = () => {
        req.emit('socket', socket);
        socket.emit('OCSPResponse', bytes);
        callback({ statusCode: 200, headers: {}, socket, destroy() {} });
      };
      return req;
    },
  });
  assert.equal(requestOptions.requestOCSP, true);
  assert.ok(evidence.leaf.equals(leaf));
  assert.ok(evidence.issuer.equals(ca));
  assert.ok(evidence.staple.equals(bytes));
  assert.equal(result.httpStatus, 200);
});
