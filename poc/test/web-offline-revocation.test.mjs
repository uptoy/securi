import { getOwnHost } from '../src/own-host.mjs';
// Web-path offline CRL wiring: PORTFOLIO_OFFLINE_REVOCATION (default off)
// in portfolio.mjs -> web-audit-routes.mjs -> createWebAudit, reusing the
// modes.mjs loadOfflineCrlRevocation loader from the diagnose path.
// Default off must be byte-identical; enabled rows stay scoreable:false.
// No network. CRL fixtures are generated with OpenSSL in a temp dir (same
// approach as modes-offline-revocation.test.mjs); the stub-loader tests
// need no OpenSSL. A real pinned verifier is exercised only when present
// (SECuRI_VERIFIER_PATH / SECURi_VERIFIER_PATH / SECURI_VERIFIER_PATH or
// /usr/local/bin/verify-crl-offline), mirroring that suite's skip pattern.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { createHash, X509Certificate } from 'node:crypto';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync, chmodSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { loadPortfolioAuditSettings } from '../bin/portfolio.mjs';
import { TOOLS } from '../src/modes.mjs';
import { createWebAudit } from '../src/web-audit.mjs';
import { createAuditRoutes } from '../src/web-audit-routes.mjs';

const PINNED_VERIFIER = process.env.SECURI_VERIFIER_PATH || process.env.SECURi_VERIFIER_PATH
  || process.env.SECURi_VERIFIER_PATH || '/usr/local/bin/verify-crl-offline';
const opensslCommand = existsSync(TOOLS.openssl3) ? TOOLS.openssl3 : 'openssl';
const OPENSSL_OK = spawnSync(opensslCommand, ['version'], { encoding: 'utf8' }).status === 0;
const SKIP_FIXTURES = OPENSSL_OK ? false : 'OpenSSL が無い環境ではオフライン CRL の fixture を生成できません';

const HOST = getOwnHost();
const TARGET = `https://${HOST}/`;
const LEAF_SHA256 = 'a'.repeat(64);
const INTERMEDIATE_SHA256 = 'b'.repeat(64);
const CRL_SHA256 = 'c'.repeat(64);
const HOSTS_ENV = {
  PORTFOLIO_AUDIT_HOSTS: HOST,
  PORTFOLIO_AUDIT_ORIGIN: 'https://portfolio.example',
};
const OBSERVED_AT = new Date('2026-12-12T12:00:00Z');

function tlsObservation(leafSha256 = LEAF_SHA256) {
  return {
    host: HOST, authorized: true, observedAt: OBSERVED_AT, leafSha256,
    intermediateOcsp: [{ fingerprint: INTERMEDIATE_SHA256 }],
  };
}

function stubTransport(observation = tlsObservation()) {
  return async (url, options) => {
    options.onProgress?.('requesting');
    options.onHtml?.('<html></html>');
    options.onAddress?.('93.184.216.34');
    if (observation) options.onTls?.(observation);
    return { target: url, httpStatus: 200, checks: [] };
  };
}

function makeAudit(extra = {}, observation) {
  return createWebAudit({
    allowedHosts: [HOST],
    transport: stubTransport(observation),
    async dns() { return []; },
    async mail() { return []; },
    ...extra,
  });
}

function loaderResult(overrides = {}) {
  return (calls) => async ({ host, now }) => {
    calls.push({ host, now });
    const at = (ms) => new Date(now.getTime() + ms).toISOString();
    return {
      status: 'good', reasons: ['serial-not-listed'], evidence: ['stub'],
      leafSha256: LEAF_SHA256, issuerSha256: 'e'.repeat(64), crlSha256: CRL_SHA256,
      rootsSha256: 'd'.repeat(64), serialNumber: '1001',
      thisUpdate: at(-3600_000), nextUpdate: at(86_400_000), verifiedAt: now.toISOString(),
      verifier: 'stub verifier', ...overrides,
    };
  };
}

const revocationRows = (report) => report.checks.filter((check) => check.id.startsWith('tls-revocation-'));

test('default off: settings carry no offlineRevocation key and manifest env alone enables nothing', async () => {
  for (const value of [undefined, '0', 'true', '']) {
    const settings = await loadPortfolioAuditSettings({
      ...HOSTS_ENV, ...(value === undefined ? {} : { PORTFOLIO_OFFLINE_REVOCATION: value }),
    });
    assert.equal('offlineRevocation' in settings, false, String(value));
  }
  const manifestOnly = await loadPortfolioAuditSettings({
    ...HOSTS_ENV, PORTFOLIO_OFFLINE_REVOCATION_MANIFEST: '/nonexistent/manifest.json',
  });
  assert.equal('offlineRevocation' in manifestOnly, false);
  await assert.rejects(
    loadPortfolioAuditSettings({ ...HOSTS_ENV, PORTFOLIO_OFFLINE_REVOCATION: '1' }),
    /PORTFOLIO_OFFLINE_REVOCATION_MANIFEST is required/,
  );
});

test('default off: detailed report checks are deep-equal with no loader configured', async () => {
  const plain = await makeAudit()(TARGET, { auditMode: 'detailed' });
  const fromSettings = await makeAudit(await loadPortfolioAuditSettings(HOSTS_ENV))(TARGET, { auditMode: 'detailed' });
  assert.deepEqual(fromSettings.checks, plain.checks);
  assert.equal('offlineRevocation' in (await loadPortfolioAuditSettings(HOSTS_ENV)), false);
  for (const row of revocationRows(plain)) {
    assert.equal(row.status, 'unverified');
    assert.equal(row.scoreable, false);
  }
});

test('enabled stub loader: good becomes observed and revoked becomes review P1, both scoreable:false', async () => {
  const goodCalls = [];
  const good = await makeAudit({ offlineRevocation: loaderResult()(goodCalls) })(TARGET, { auditMode: 'detailed' });
  assert.equal(goodCalls.length, 1);
  assert.equal(goodCalls[0].host, HOST);
  const [goodLeaf, goodIntermediate] = revocationRows(good);
  assert.equal(goodLeaf.id, 'tls-revocation-leaf-crl');
  assert.equal(goodLeaf.status, 'observed');
  assert.equal(goodLeaf.scoreable, false);
  assert.ok(goodLeaf.evidence.includes(`CRL SHA-256 ${CRL_SHA256}`), goodLeaf.evidence);
  assert.equal(goodIntermediate.status, 'unverified');

  const revoked = await makeAudit({
    offlineRevocation: loaderResult({ status: 'revoked', reasons: ['serial-listed'] })([]),
  })(TARGET, { auditMode: 'detailed' });
  const [revokedLeaf] = revocationRows(revoked);
  assert.equal(revokedLeaf.status, 'review');
  assert.equal(revokedLeaf.priority, 'P1');
  assert.equal(revokedLeaf.scoreable, false);
});

test('enabled stub loader: unknown and malformed results never turn a row observed', async () => {
  for (const result of [
    { status: 'unknown', reasons: ['signature-not-verified'] },
    { status: 'good', leafSha256: 'not-a-hash', crlSha256: CRL_SHA256, verifiedAt: OBSERVED_AT.toISOString(), nextUpdate: OBSERVED_AT.toISOString() },
    '判読できない証跡',
    null,
  ]) {
    const report = await makeAudit({ offlineRevocation: async () => result })(TARGET, { auditMode: 'detailed' });
    const [leaf] = revocationRows(report);
    assert.equal(leaf.status, 'unverified', JSON.stringify(result));
    assert.equal(leaf.scoreable, false);
  }
  // A fingerprint that does not match the observed leaf stays unverified.
  const mismatch = await makeAudit({
    offlineRevocation: loaderResult({ leafSha256: 'f'.repeat(64) })([]),
  })(TARGET, { auditMode: 'detailed' });
  assert.equal(revocationRows(mismatch)[0].status, 'unverified');
  // A throwing loader degrades to the same unverified rows as default off.
  const plain = await makeAudit()(TARGET, { auditMode: 'detailed' });
  const thrown = await makeAudit({
    offlineRevocation: async () => { throw new Error('verifier down (test double)'); },
  })(TARGET, { auditMode: 'detailed' });
  assert.deepEqual(revocationRows(thrown), revocationRows(plain));
});

test('loader runs only in the detailed tier and bad loader config fails at startup', async () => {
  const calls = [];
  const audit = makeAudit({ offlineRevocation: loaderResult()(calls) });
  await audit(TARGET, { auditMode: 'simple' });
  assert.equal(calls.length, 0);
  assert.throws(() => makeAudit({ offlineRevocation: {} }), TypeError);
  assert.throws(() => makeAudit({ offlineRevocation: 'manifest.json' }), TypeError);
  assert.doesNotThrow(() => createAuditRoutes({
    origin: 'https://portfolio.example', allowedHosts: [HOST], offlineRevocation: async () => null,
  }));
  assert.throws(() => createAuditRoutes({
    origin: 'https://portfolio.example', allowedHosts: [HOST], offlineRevocation: { host: HOST },
  }), TypeError);
});

test('unknown offline evidence falls back to the TLS reference leaf row', async () => {
  const reference = {
    host: HOST, leafSha256: LEAF_SHA256,
    crl: {
      status: 'verified-not-listed', sha256: 'c'.repeat(64),
      verifiedAt: new Date(Date.now() - 3600_000).toISOString(),
      expiresAt: new Date(Date.now() + 86_400_000).toISOString(),
    },
  };
  const fromReference = await makeAudit({ tlsReference: reference })(TARGET, { auditMode: 'detailed' });
  assert.equal(revocationRows(fromReference)[0].status, 'observed');
  const withUnknown = await makeAudit({
    tlsReference: reference,
    offlineRevocation: loaderResult({ status: 'unknown', reasons: ['stale'] })([]),
  })(TARGET, { auditMode: 'detailed' });
  assert.deepEqual(revocationRows(withUnknown), revocationRows(fromReference));
});

// ---- Fixture integration: real CRL files + injected verifier executable ----

const DAY_MS = 86_400_000;
const CRL_LAST_DT = new Date(Math.floor((Date.now() - 2 * DAY_MS) / 1000) * 1000);
const CRL_NEXT_DT = new Date(CRL_LAST_DT.getTime() + 21 * DAY_MS);
let dir;
let fixtureHashes;
let fakeVerifier;

function sha256(bytes) {
  return createHash('sha256').update(bytes).digest('hex');
}
function opensslTime(date) {
  return date.toISOString().replace(/[-:T]/g, '').replace(/\.\d{3}Z$/, 'Z');
}
function opensslIndexTime(date) {
  const pad = (n) => String(n).padStart(2, '0');
  return `${pad(date.getUTCFullYear() % 100)}${pad(date.getUTCMonth() + 1)}${pad(date.getUTCDate())}${pad(date.getUTCHours())}${pad(date.getUTCMinutes())}${pad(date.getUTCSeconds())}Z`;
}
function certSha256(path) {
  return sha256(new X509Certificate(readFileSync(join(dir, path))).raw);
}
function pemBundleSha256(path) {
  const pems = readFileSync(join(dir, path), 'utf8')
    .match(/-----BEGIN CERTIFICATE-----\r?\n[A-Za-z0-9+/=\r\n]+-----END CERTIFICATE-----/g) ?? [];
  return sha256(Buffer.from(pems.map((pem) => String(new X509Certificate(pem))).join(''), 'utf8'));
}
function runOssl(args, label) {
  const run = spawnSync(opensslCommand, args, { cwd: dir, encoding: 'utf8' });
  assert.equal(run.status, 0, `${label} failed: ${run.stderr ?? run.error?.message}`);
}

before(() => {
  if (!OPENSSL_OK) return;
  dir = mkdtempSync(join(tmpdir(), 'securi-web-offline-crl-'));
  mkdirSync(join(dir, 'certs'));
  writeFileSync(join(dir, 'root-index.txt'), '');
  writeFileSync(join(dir, 'root-serial'), '1001\n');
  writeFileSync(join(dir, 'root-crlnumber'), '1000\n');
  writeFileSync(join(dir, 'root.cnf'), [
    '[ ca ]', 'default_ca = myca', '[ myca ]',
    'database = ./root-index.txt', 'serial = ./root-serial', 'crlnumber = ./root-crlnumber',
    'new_certs_dir = ./certs', 'certificate = ./ca.pem', 'private_key = ./ca-key.pem',
    'default_md = sha256', 'policy = policy_any', 'default_days = 730', 'default_crl_days = 30',
    'unique_subject = no', 'preserve = no', 'crl_extensions = crl_ext',
    '[ policy_any ]', 'commonName = supplied',
    '[ crl_ext ]', 'authorityKeyIdentifier = keyid:always',
    '[ req ]', 'distinguished_name = dn', 'prompt = no',
    '[ dn ]', 'CN = ignored',
    '[ v3_leaf ]', `subjectAltName = DNS:${HOST}`,
    'basicConstraints = CA:false', 'keyUsage = digitalSignature, keyEncipherment',
    'extendedKeyUsage = serverAuth',
    '',
  ].join('\n'));
  runOssl(['req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes',
    '-keyout', 'ca-key.pem', '-out', 'ca.pem', '-days', '3650', '-subj', '/CN=Test Root CA/O=Example',
    '-addext', 'basicConstraints=critical,CA:true', '-addext', 'keyUsage=critical,keyCertSign,cRLSign',
    '-addext', 'subjectKeyIdentifier=hash'], 'root ca');
  for (const name of ['leaf-good', 'leaf-revoked']) {
    runOssl(['req', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes',
      '-keyout', `${name}-key.pem`, '-out', `${name}.csr`, '-subj', `/CN=${HOST}/O=Example`], `csr ${name}`);
  }
  const issue = (name, serial) => {
    writeFileSync(join(dir, 'root-serial'), `${serial}\n`);
    runOssl(['ca', '-batch', '-config', 'root.cnf', '-in', `${name}.csr`, '-out', `${name}.pem`,
      '-extensions', 'v3_leaf', '-days', '730', '-notext'], `issue ${name}`);
  };
  issue('leaf-good', '1001');
  issue('leaf-revoked', '1002');
  const gencrl = (name) => {
    runOssl(['ca', '-batch', '-config', 'root.cnf', '-gencrl', '-out', `${name}.pem`,
      '-crl_lastupdate', opensslTime(CRL_LAST_DT), '-crl_nextupdate', opensslTime(CRL_NEXT_DT)], `gencrl ${name}`);
    runOssl(['crl', '-in', `${name}.pem`, '-outform', 'DER', '-out', `${name}.der`], `der ${name}`);
  };
  gencrl('crl-good');
  runOssl(['ca', '-batch', '-config', 'root.cnf', '-revoke', 'leaf-revoked.pem'], 'revoke leaf');
  const indexPath = join(dir, 'root-index.txt');
  const patched = readFileSync(indexPath, 'utf8').trim().split('\n').map((line) => {
    const fields = line.split('\t');
    if (fields[0] === 'R' && fields[3]?.toUpperCase() === '1002') {
      fields[2] = opensslIndexTime(new Date(CRL_LAST_DT.getTime() - DAY_MS));
    }
    return fields.join('\t');
  });
  writeFileSync(indexPath, `${patched.join('\n')}\n`);
  gencrl('crl-revoked');
  fixtureHashes = {
    leafGood: certSha256('leaf-good.pem'), leafRevoked: certSha256('leaf-revoked.pem'),
    issuer: certSha256('ca.pem'), roots: pemBundleSha256('ca.pem'),
    crlGood: sha256(readFileSync(join(dir, 'crl-good.der'))),
    crlRevoked: sha256(readFileSync(join(dir, 'crl-revoked.der'))),
  };
  // Fake pinned verifier (node script): verdict by CRL hash, same argv
  // order and exit words as revocation-process.mjs expects.
  fakeVerifier = join(dir, 'fake-verifier.mjs');
  writeFileSync(fakeVerifier, [
    '#!/usr/bin/env node',
    "import { readFileSync } from 'node:fs';",
    "import { createHash } from 'node:crypto';",
    `const revoked = '${fixtureHashes.crlRevoked}';`,
    'const hash = createHash(\'sha256\').update(readFileSync(process.argv[5])).digest(\'hex\');',
    'if (hash === revoked) { console.log(\'verified-revoked\'); process.exit(1); }',
    'console.log(\'verified-not-listed\');',
    '',
  ].join('\n'));
  chmodSync(fakeVerifier, 0o755);
});

after(() => {
  if (dir) rmSync(dir, { recursive: true, force: true });
});

function fixtureManifest(name, { leaf, leafSha256, crl, crlSha256 }) {
  const manifest = {
    host: HOST, rootsPath: 'ca.pem', rootsSha256: fixtureHashes.roots,
    leafPath: leaf, issuerPath: 'ca.pem', crlPath: crl,
    leafSha256, issuerSha256: fixtureHashes.issuer, crlSha256,
  };
  const path = join(dir, name);
  writeFileSync(path, `${JSON.stringify(manifest, null, 2)}\n`);
  return path;
}

async function auditWithFixtureEnv(manifestPath, leafSha256, verifierEnv) {
  const manifestBytes = readFileSync(manifestPath);
  const settings = await loadPortfolioAuditSettings({
    ...HOSTS_ENV,
    PORTFOLIO_OFFLINE_REVOCATION: '1',
    PORTFOLIO_OFFLINE_REVOCATION_MANIFEST: manifestPath,
    PORTFOLIO_OFFLINE_REVOCATION_MANIFEST_SHA256: sha256(manifestBytes),
    ...verifierEnv,
  });
  assert.equal(typeof settings.offlineRevocation, 'function');
  const audit = makeAudit(settings, tlsObservation(leafSha256));
  return audit(TARGET, { auditMode: 'detailed' });
}

test('fixture CRLs through portfolio env: good is observed, revoked is review P1, both scoreable:false', { skip: SKIP_FIXTURES }, async () => {
  const goodManifest = fixtureManifest('manifest-good.json', {
    leaf: 'leaf-good.pem', leafSha256: fixtureHashes.leafGood,
    crl: 'crl-good.der', crlSha256: fixtureHashes.crlGood,
  });
  const good = await auditWithFixtureEnv(goodManifest, fixtureHashes.leafGood, {
    SECURi_VERIFIER_PATH: fakeVerifier,
  });
  const [goodLeaf, goodIntermediate] = revocationRows(good);
  assert.equal(goodLeaf.status, 'observed', goodLeaf.evidence);
  assert.equal(goodLeaf.scoreable, false);
  assert.ok(goodLeaf.evidence.includes(`CRL SHA-256 ${fixtureHashes.crlGood}`));
  assert.equal(goodIntermediate.status, 'unverified');

  const revokedManifest = fixtureManifest('manifest-revoked.json', {
    leaf: 'leaf-revoked.pem', leafSha256: fixtureHashes.leafRevoked,
    crl: 'crl-revoked.der', crlSha256: fixtureHashes.crlRevoked,
  });
  const revoked = await auditWithFixtureEnv(revokedManifest, fixtureHashes.leafRevoked, {
    SECURi_VERIFIER_PATH: fakeVerifier,
  });
  const [revokedLeaf] = revocationRows(revoked);
  assert.equal(revokedLeaf.status, 'review', revokedLeaf.evidence);
  assert.equal(revokedLeaf.priority, 'P1');
  assert.equal(revokedLeaf.scoreable, false);
});

test('manifest pin mismatch fails settings load before any audit', { skip: SKIP_FIXTURES }, async () => {
  const manifestPath = fixtureManifest('manifest-pin.json', {
    leaf: 'leaf-good.pem', leafSha256: fixtureHashes.leafGood,
    crl: 'crl-good.der', crlSha256: fixtureHashes.crlGood,
  });
  await assert.rejects(loadPortfolioAuditSettings({
    ...HOSTS_ENV, PORTFOLIO_OFFLINE_REVOCATION: '1',
    PORTFOLIO_OFFLINE_REVOCATION_MANIFEST: manifestPath,
    PORTFOLIO_OFFLINE_REVOCATION_MANIFEST_SHA256: '0'.repeat(64),
  }), /manifest digest mismatch/);
});

test('統合: 固定検証器バイナリで実際のファイルを検証する', {
  skip: SKIP_FIXTURES || (existsSync(PINNED_VERIFIER) ? false : `固定検証器 ${PINNED_VERIFIER} が無い環境です（差し替え検証器の試験で代替します）`),
}, async () => {
  const manifestPath = fixtureManifest('manifest-real.json', {
    leaf: 'leaf-good.pem', leafSha256: fixtureHashes.leafGood,
    crl: 'crl-good.der', crlSha256: fixtureHashes.crlGood,
  });
  const report = await auditWithFixtureEnv(manifestPath, fixtureHashes.leafGood, {
    SECURI_VERIFIER_PATH: PINNED_VERIFIER,
  });
  const [leaf] = revocationRows(report);
  assert.equal(leaf.status, 'observed', leaf.evidence);
  assert.equal(leaf.scoreable, false);
});
