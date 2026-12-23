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
import type { OfflineRevocationLoader, WebAuditFn, WebAuditReport } from '../src/web-audit.mjs';
import { createAuditRoutes } from '../src/web-audit-routes.mjs';
import type { PassiveAuditResult, RunPassiveAuditOptions, TlsCallbackValue } from '../src/web-passive.mjs';
import type { WebCheck } from '../src/web-types.mjs';

const PINNED_VERIFIER: string = [
  process.env['SECURI_VERIFIER_PATH'],
  process.env['SECURi_VERIFIER_PATH'],
  process.env['SECURi_VERIFIER_PATH'],
].find((value: string | undefined): boolean => value !== undefined && value !== '') ?? '/usr/local/bin/verify-crl-offline';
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

function tlsObservation(leafSha256: string = LEAF_SHA256): TlsCallbackValue {
  return {
    version: null, cipherSuite: null,
    validFrom: OBSERVED_AT, validTo: OBSERVED_AT,
    authorized: true, issuer: null,
    dnsSanVerified: null, matchedDnsSan: null, dnsSans: [],
    signatureAlgorithm: null, issuerExpiries: [],
    host: HOST, observedAt: OBSERVED_AT, leafSha256,
    intermediateOcsp: [{ fingerprint: INTERMEDIATE_SHA256, responderAdvertised: false }],
  };
}

function urlString(url: unknown): string {
  if (typeof url !== 'string') throw new Error('transport url must be a string');
  return url;
}

function stubTransport(observation: TlsCallbackValue = tlsObservation()): (url: unknown, options?: RunPassiveAuditOptions) => Promise<PassiveAuditResult> {
  return (url: unknown, options: RunPassiveAuditOptions = {}): Promise<PassiveAuditResult> => {
    options.onProgress?.('requesting');
    options.onHtml?.('<html></html>', { upgradeInsecureRequests: null });
    options.onAddress?.('93.184.216.34');
    options.onTls?.(observation);
    return Promise.resolve({ target: urlString(url), httpStatus: 200, observedAt: OBSERVED_AT.toISOString(), checks: [] });
  };
}

function isWebAuditFn(value: unknown): value is WebAuditFn {
  return typeof value === 'function';
}

function makeAudit(extra: object = {}, observation?: TlsCallbackValue): WebAuditFn {
  const options: unknown = {
    allowedHosts: [HOST],
    transport: stubTransport(observation),
    dns: (): Promise<never[]> => Promise.resolve([]),
    mail: (): Promise<never[]> => Promise.resolve([]),
    ...extra,
  };
  const auditUnknown: unknown = Reflect.apply(createWebAudit, undefined, [options]);
  if (!isWebAuditFn(auditUnknown)) throw new Error('createWebAudit must return a function');
  return auditUnknown;
}

interface LoaderCall {
  readonly host: string;
  readonly now: Date;
}

interface StubLoaderResult {
  status: string;
  reasons: string[];
  evidence: string[];
  leafSha256: string;
  issuerSha256: string;
  crlSha256: string;
  rootsSha256: string;
  serialNumber: string;
  thisUpdate: string;
  nextUpdate: string;
  verifiedAt: string;
  verifier: string;
}

function loaderResult(overrides: Partial<StubLoaderResult> = {}): (calls: LoaderCall[]) => OfflineRevocationLoader {
  return (calls: LoaderCall[]): OfflineRevocationLoader => ({ host, now }: { readonly host: string; readonly now: Date }): Promise<StubLoaderResult> => {
    calls.push({ host, now });
    const at = (ms: number): string => new Date(now.getTime() + ms).toISOString();
    const result: StubLoaderResult = {
      status: overrides.status ?? 'good',
      reasons: overrides.reasons ?? ['serial-not-listed'],
      evidence: overrides.evidence ?? ['stub'],
      leafSha256: overrides.leafSha256 ?? LEAF_SHA256,
      issuerSha256: overrides.issuerSha256 ?? 'e'.repeat(64),
      crlSha256: overrides.crlSha256 ?? CRL_SHA256,
      rootsSha256: overrides.rootsSha256 ?? 'd'.repeat(64),
      serialNumber: overrides.serialNumber ?? '1001',
      thisUpdate: overrides.thisUpdate ?? at(-3600_000),
      nextUpdate: overrides.nextUpdate ?? at(86_400_000),
      verifiedAt: overrides.verifiedAt ?? now.toISOString(),
      verifier: overrides.verifier ?? 'stub verifier',
    };
    return Promise.resolve(result);
  };
}

const revocationRows = (report: WebAuditReport): WebCheck[] => report.checks.filter((check: WebCheck): boolean => check.id.startsWith('tls-revocation-'));

function requireRow(rows: readonly WebCheck[], index: number): WebCheck {
  const row: WebCheck | undefined = rows[index];
  assert.ok(row !== undefined, `missing revocation row ${String(index)}`);
  return row;
}

function evidenceText(row: WebCheck): string {
  const value: unknown = row['evidence'];
  if (typeof value !== 'string') throw new Error(`check ${row.id} is missing string evidence`);
  return value;
}

test('default off: settings carry no offlineRevocation key and manifest env alone enables nothing', async () => {
  const values: (string | undefined)[] = [undefined, '0', 'true', ''];
  for (const value of values) {
    const settings = await loadPortfolioAuditSettings({
      ...HOSTS_ENV, ...(value === undefined ? {} : { PORTFOLIO_OFFLINE_REVOCATION: value }),
    });
    assert.ok(settings !== undefined, 'settings must be defined');
    assert.equal('offlineRevocation' in settings, false, String(value));
  }
  const manifestOnly = await loadPortfolioAuditSettings({
    ...HOSTS_ENV, PORTFOLIO_OFFLINE_REVOCATION_MANIFEST: '/nonexistent/manifest.json',
  });
  assert.ok(manifestOnly !== undefined, 'settings must be defined');
  assert.equal('offlineRevocation' in manifestOnly, false);
  await assert.rejects(
    loadPortfolioAuditSettings({ ...HOSTS_ENV, PORTFOLIO_OFFLINE_REVOCATION: '1' }),
    /PORTFOLIO_OFFLINE_REVOCATION_MANIFEST is required/,
  );
});

test('default off: detailed report checks are deep-equal with no loader configured', async () => {
  const plain = await makeAudit()(TARGET, { auditMode: 'detailed' });
  const settingsForAudit = await loadPortfolioAuditSettings(HOSTS_ENV);
  assert.ok(settingsForAudit !== undefined, 'settings must be defined');
  const fromSettings = await makeAudit(settingsForAudit)(TARGET, { auditMode: 'detailed' });
  assert.deepEqual(fromSettings.checks, plain.checks);
  const settingsAgain = await loadPortfolioAuditSettings(HOSTS_ENV);
  assert.ok(settingsAgain !== undefined, 'settings must be defined');
  assert.equal('offlineRevocation' in settingsAgain, false);
  for (const row of revocationRows(plain)) {
    assert.equal(row.status, 'unverified');
    assert.equal(row.scoreable, false);
  }
});

test('enabled stub loader: good becomes observed and revoked becomes review P1, both scoreable:false', async () => {
  const goodCalls: LoaderCall[] = [];
  const good = await makeAudit({ offlineRevocation: loaderResult()(goodCalls) })(TARGET, { auditMode: 'detailed' });
  assert.equal(goodCalls.length, 1);
  const firstGoodCall = goodCalls[0];
  assert.ok(firstGoodCall !== undefined, 'loader must be called once');
  assert.equal(firstGoodCall.host, HOST);
  const goodLeaf = requireRow(revocationRows(good), 0);
  const goodIntermediate = requireRow(revocationRows(good), 1);
  assert.equal(goodLeaf.id, 'tls-revocation-leaf-crl');
  assert.equal(goodLeaf.status, 'observed');
  assert.equal(goodLeaf.scoreable, false);
  assert.ok(evidenceText(goodLeaf).includes(`CRL SHA-256 ${CRL_SHA256}`), evidenceText(goodLeaf));
  assert.equal(goodIntermediate.status, 'unverified');

  const revoked = await makeAudit({
    offlineRevocation: loaderResult({ status: 'revoked', reasons: ['serial-listed'] })([]),
  })(TARGET, { auditMode: 'detailed' });
  const revokedLeaf = requireRow(revocationRows(revoked), 0);
  assert.equal(revokedLeaf.status, 'review');
  assert.equal(revokedLeaf['priority'], 'P1');
  assert.equal(revokedLeaf.scoreable, false);
});

test('enabled stub loader: unknown and malformed results never turn a row observed', async () => {
  for (const result of [
    { status: 'unknown', reasons: ['signature-not-verified'] },
    { status: 'good', leafSha256: 'not-a-hash', crlSha256: CRL_SHA256, verifiedAt: OBSERVED_AT.toISOString(), nextUpdate: OBSERVED_AT.toISOString() },
    '判読できない証跡',
    null,
  ]) {
    const report = await makeAudit({ offlineRevocation: () => Promise.resolve(result) })(TARGET, { auditMode: 'detailed' });
    const leaf = requireRow(revocationRows(report), 0);
    assert.equal(leaf.status, 'unverified', JSON.stringify(result));
    assert.equal(leaf.scoreable, false);
  }
  // A fingerprint that does not match the observed leaf stays unverified.
  const mismatch = await makeAudit({
    offlineRevocation: loaderResult({ leafSha256: 'f'.repeat(64) })([]),
  })(TARGET, { auditMode: 'detailed' });
  assert.equal(requireRow(revocationRows(mismatch), 0).status, 'unverified');
  // A throwing loader degrades to the same unverified rows as default off.
  const plain = await makeAudit()(TARGET, { auditMode: 'detailed' });
  const thrown = await makeAudit({
    offlineRevocation: () => Promise.reject(new Error('verifier down (test double)')),
  })(TARGET, { auditMode: 'detailed' });
  assert.deepEqual(revocationRows(thrown), revocationRows(plain));
});

test('loader runs only in the detailed tier and bad loader config fails at startup', async () => {
  const calls: LoaderCall[] = [];
  const audit = makeAudit({ offlineRevocation: loaderResult()(calls) });
  await audit(TARGET, { auditMode: 'simple' });
  assert.equal(calls.length, 0);
  assert.throws(() => makeAudit({ offlineRevocation: {} }), TypeError);
  assert.throws(() => makeAudit({ offlineRevocation: 'manifest.json' }), TypeError);
  assert.doesNotThrow(() => createAuditRoutes({
    origin: 'https://portfolio.example', allowedHosts: [HOST], offlineRevocation: () => Promise.resolve(null),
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
  assert.equal(requireRow(revocationRows(fromReference), 0).status, 'observed');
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
interface FixtureHashes {
  leafGood: string;
  leafRevoked: string;
  issuer: string;
  roots: string;
  crlGood: string;
  crlRevoked: string;
}

let dir: string | undefined;
let fixtureHashes: FixtureHashes | undefined;
let fakeVerifier: string | undefined;

function requireDir(): string {
  assert.ok(dir !== undefined, 'fixture dir must be initialized');
  return dir;
}

function requireFixtureHashes(): FixtureHashes {
  assert.ok(fixtureHashes !== undefined, 'fixture hashes must be initialized');
  return fixtureHashes;
}

function sha256(bytes: Buffer): string {
  return createHash('sha256').update(bytes).digest('hex');
}
function opensslTime(date: Date): string {
  return date.toISOString().replace(/[-:T]/g, '').replace(/\.\d{3}Z$/, 'Z');
}
function opensslIndexTime(date: Date): string {
  const pad = (n: number): string => String(n).padStart(2, '0');
  return `${pad(date.getUTCFullYear() % 100)}${pad(date.getUTCMonth() + 1)}${pad(date.getUTCDate())}${pad(date.getUTCHours())}${pad(date.getUTCMinutes())}${pad(date.getUTCSeconds())}Z`;
}
function certSha256(path: string): string {
  return sha256(new X509Certificate(readFileSync(join(requireDir(), path))).raw);
}
function pemBundleSha256(path: string): string {
  const pems = readFileSync(join(requireDir(), path), 'utf8')
    .match(/-----BEGIN CERTIFICATE-----\r?\n[A-Za-z0-9+/=\r\n]+-----END CERTIFICATE-----/g) ?? [];
  return sha256(Buffer.from(pems.map((pem) => String(new X509Certificate(pem))).join(''), 'utf8'));
}
function runOssl(args: string[], label: string): void {
  const run = spawnSync(opensslCommand, args, { cwd: requireDir(), encoding: 'utf8' });
  const detail: string = run.stderr !== '' ? run.stderr : (run.error?.message ?? '');
  assert.equal(run.status, 0, `${label} failed: ${detail}`);
}

before(() => {
  if (!OPENSSL_OK) return;
  dir = mkdtempSync(join(tmpdir(), 'securi-web-offline-crl-'));
  mkdirSync(join(requireDir(), 'certs'));
  writeFileSync(join(requireDir(), 'root-index.txt'), '');
  writeFileSync(join(requireDir(), 'root-serial'), '1001\n');
  writeFileSync(join(requireDir(), 'root-crlnumber'), '1000\n');
  writeFileSync(join(requireDir(), 'root.cnf'), [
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
  const issue = (name: string, serial: string): void => {
    writeFileSync(join(requireDir(), 'root-serial'), `${serial}\n`);
    runOssl(['ca', '-batch', '-config', 'root.cnf', '-in', `${name}.csr`, '-out', `${name}.pem`,
      '-extensions', 'v3_leaf', '-days', '730', '-notext'], `issue ${name}`);
  };
  issue('leaf-good', '1001');
  issue('leaf-revoked', '1002');
  const gencrl = (name: string): void => {
    runOssl(['ca', '-batch', '-config', 'root.cnf', '-gencrl', '-out', `${name}.pem`,
      '-crl_lastupdate', opensslTime(CRL_LAST_DT), '-crl_nextupdate', opensslTime(CRL_NEXT_DT)], `gencrl ${name}`);
    runOssl(['crl', '-in', `${name}.pem`, '-outform', 'DER', '-out', `${name}.der`], `der ${name}`);
  };
  gencrl('crl-good');
  runOssl(['ca', '-batch', '-config', 'root.cnf', '-revoke', 'leaf-revoked.pem'], 'revoke leaf');
  const indexPath = join(requireDir(), 'root-index.txt');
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
    crlGood: sha256(readFileSync(join(requireDir(), 'crl-good.der'))),
    crlRevoked: sha256(readFileSync(join(requireDir(), 'crl-revoked.der'))),
  };
  // Fake pinned verifier (node script): verdict by CRL hash, same argv
  // order and exit words as revocation-process.mjs expects.
  fakeVerifier = join(requireDir(), 'fake-verifier.mjs');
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
  if (dir !== undefined) rmSync(dir, { recursive: true, force: true });
});

function fixtureManifest(name: string, { leaf, leafSha256, crl, crlSha256 }: { leaf: string; leafSha256: string; crl: string; crlSha256: string }): string {
  const hashes = requireFixtureHashes();
  const manifest = {
    host: HOST, rootsPath: 'ca.pem', rootsSha256: hashes.roots,
    leafPath: leaf, issuerPath: 'ca.pem', crlPath: crl,
    leafSha256, issuerSha256: hashes.issuer, crlSha256,
  };
  const path = join(requireDir(), name);
  writeFileSync(path, `${JSON.stringify(manifest, null, 2)}\n`);
  return path;
}

async function auditWithFixtureEnv(manifestPath: string, leafSha256: string, verifierEnv: Readonly<Record<string, string | undefined>>): Promise<WebAuditReport> {
  const manifestBytes = readFileSync(manifestPath);
  const settings = await loadPortfolioAuditSettings({
    ...HOSTS_ENV,
    PORTFOLIO_OFFLINE_REVOCATION: '1',
    PORTFOLIO_OFFLINE_REVOCATION_MANIFEST: manifestPath,
    PORTFOLIO_OFFLINE_REVOCATION_MANIFEST_SHA256: sha256(manifestBytes),
    ...verifierEnv,
  });
  assert.ok(settings !== undefined, 'settings must be defined');
  assert.equal(typeof settings.offlineRevocation, 'function');
  const audit = makeAudit(settings, tlsObservation(leafSha256));
  return audit(TARGET, { auditMode: 'detailed' });
}

test('fixture CRLs through portfolio env: good is observed, revoked is review P1, both scoreable:false', { skip: SKIP_FIXTURES }, async () => {
  const hashes = requireFixtureHashes();
  const goodManifest = fixtureManifest('manifest-good.json', {
    leaf: 'leaf-good.pem', leafSha256: hashes.leafGood,
    crl: 'crl-good.der', crlSha256: hashes.crlGood,
  });
  const good = await auditWithFixtureEnv(goodManifest, hashes.leafGood, {
    SECURi_VERIFIER_PATH: fakeVerifier,
  });
  const goodLeaf = requireRow(revocationRows(good), 0);
  const goodIntermediate = requireRow(revocationRows(good), 1);
  assert.equal(goodLeaf.status, 'observed', evidenceText(goodLeaf));
  assert.equal(goodLeaf.scoreable, false);
  assert.ok(evidenceText(goodLeaf).includes(`CRL SHA-256 ${hashes.crlGood}`));
  assert.equal(goodIntermediate.status, 'unverified');

  const revokedManifest = fixtureManifest('manifest-revoked.json', {
    leaf: 'leaf-revoked.pem', leafSha256: hashes.leafRevoked,
    crl: 'crl-revoked.der', crlSha256: hashes.crlRevoked,
  });
  const revoked = await auditWithFixtureEnv(revokedManifest, hashes.leafRevoked, {
    SECURi_VERIFIER_PATH: fakeVerifier,
  });
  const revokedLeaf = requireRow(revocationRows(revoked), 0);
  assert.equal(revokedLeaf.status, 'review', evidenceText(revokedLeaf));
  assert.equal(revokedLeaf['priority'], 'P1');
  assert.equal(revokedLeaf.scoreable, false);
});

test('manifest pin mismatch fails settings load before any audit', { skip: SKIP_FIXTURES }, async () => {
  const hashes = requireFixtureHashes();
  const manifestPath = fixtureManifest('manifest-pin.json', {
    leaf: 'leaf-good.pem', leafSha256: hashes.leafGood,
    crl: 'crl-good.der', crlSha256: hashes.crlGood,
  });
  await assert.rejects(loadPortfolioAuditSettings({
    ...HOSTS_ENV, PORTFOLIO_OFFLINE_REVOCATION: '1',
    PORTFOLIO_OFFLINE_REVOCATION_MANIFEST: manifestPath,
    PORTFOLIO_OFFLINE_REVOCATION_MANIFEST_SHA256: '0'.repeat(64),
  }), /manifest digest mismatch/);
});

test('統合: 固定検証器バイナリで実際のファイルを検証する', {
  skip: SKIP_FIXTURES !== false
    ? SKIP_FIXTURES
    : (existsSync(PINNED_VERIFIER) ? false : `固定検証器 ${PINNED_VERIFIER} が無い環境です（差し替え検証器の試験で代替します）`),
}, async () => {
  const hashes = requireFixtureHashes();
  const manifestPath = fixtureManifest('manifest-real.json', {
    leaf: 'leaf-good.pem', leafSha256: hashes.leafGood,
    crl: 'crl-good.der', crlSha256: hashes.crlGood,
  });
  const report = await auditWithFixtureEnv(manifestPath, hashes.leafGood, {
    SECURI_VERIFIER_PATH: PINNED_VERIFIER,
  });
  const leaf = requireRow(revocationRows(report), 0);
  assert.equal(leaf.status, 'observed', evidenceText(leaf));
  assert.equal(leaf.scoreable, false);
});
