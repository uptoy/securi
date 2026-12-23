import { getOwnHost, getOwnTarget } from '../src/own-host.mjs';
// 保存 CRL（オフライン）のロード（modes.mjs）を確かめる。通信はしない。
// 証明書と CRL は OpenSSL で一時ディレクトリに生成する（鍵はコミットしない）。
// CRL の期間と JS 側の判定時刻は実時刻からの相対で置く。固定検証器は実時計で CRL の年齢7日以内と
// nextUpdate 未来を要求するため、JS 側だけを過去日付に固定すると両層を同時に満たせない。
// CRL には authorityKeyIdentifier を付ける（固定検証器の complete_scope が要求する）。
// 実バイナリのパスは SECURI_VERIFIER_PATH または SECURi_VERIFIER_PATH で差し替えられる
// （両方設定された場合は全大文字の SECURI_VERIFIER_PATH を優先。既定は /usr/local/bin/verify-crl-offline）。
// modes.mjs の既定検証器は固定パスしか読めないため、統合試験では runVerifier 差し替えで実バイナリを呼ぶ。
// 実バイナリを使う統合試験は、バイナリがある環境でだけ走る（無い場合は理由つきで skip する）。
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { createHash, X509Certificate } from 'node:crypto';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { TOOLS, loadOfflineCrlRevocation, normalizeOfflineRevocationManifest, runTls } from '../src/modes.mjs';
import type { LoadOfflineCrlRevocationOptions, OfflineRevocationResult } from '../src/modes.mjs';

const verifierEnvPrimary: string | undefined = process.env['SECURI_VERIFIER_PATH'];
const verifierEnvSecondary: string | undefined = process.env['SECURi_VERIFIER_PATH'];
const PINNED_VERIFIER: string = verifierEnvPrimary !== undefined && verifierEnvPrimary !== ''
  ? verifierEnvPrimary
  : (verifierEnvSecondary !== undefined && verifierEnvSecondary !== '' ? verifierEnvSecondary : '/usr/local/bin/verify-crl-offline');
// modes.mjs の既定検証器が表示するラベルは固定パスのまま（環境変数は差し替え関数経由でのみ効く）。
const DEFAULT_VERIFIER_LABEL = '/usr/local/bin/verify-crl-offline';
const opensslCommand = existsSync(TOOLS.openssl3) ? TOOLS.openssl3 : 'openssl';
const OPENSSL_OK = spawnSync(opensslCommand, ['version'], { encoding: 'utf8' }).status === 0;
const SKIP_FIXTURES = OPENSSL_OK ? false : 'OpenSSL が無い環境ではオフライン CRL の fixture を生成できません';

const DAY_MS = 86_400_000;
// OpenSSL の日時書式（YYYYMMDDHHMMSSZ）と台帳の失効日書式（YYMMDDHHMMSSZ）。
function opensslTime(date: Date): string {
  return date.toISOString().replace(/[-:T]/g, '').replace(/\.\d{3}Z$/, 'Z');
}
function opensslIndexTime(date: Date): string {
  const pad = (n: number): string => String(n).padStart(2, '0');
  return `${pad(date.getUTCFullYear() % 100)}${pad(date.getUTCMonth() + 1)}${pad(date.getUTCDate())}${pad(date.getUTCHours())}${pad(date.getUTCMinutes())}${pad(date.getUTCSeconds())}Z`;
}
// 実時計基準の窓: CRL は2日前に発行され21日有効とし、JS 側の判定時刻も生成時点に置く。
// 固定検証器は実時計で thisUpdate が7日以内・nextUpdate 未来を要求し、JS 側も同じ年齢上限（7日）を見るため、
// 単一の fixture で両層を通すには窓を実時刻に寄せるほかない（過去に固定した thisUpdate は検証器で弾かれる）。
const CRL_LAST_DT = new Date(Math.floor((Date.now() - 2 * DAY_MS) / 1000) * 1000);
const CRL_NEXT_DT = new Date(CRL_LAST_DT.getTime() + 21 * DAY_MS);
const FIXED_NOW = new Date();
const CRL_LAST = opensslTime(CRL_LAST_DT);
const CRL_NEXT = opensslTime(CRL_NEXT_DT);

interface FixturePaths {
  readonly leafGood: string;
  readonly leafRevoked: string;
  readonly leafInt: string;
  readonly issuer: string;
  readonly midIssuer: string;
  readonly roots: string;
  readonly chain: string;
  readonly crlGood: string;
  readonly crlRevoked: string;
  readonly crlInt: string;
}

interface FixtureHashes {
  readonly leafGood: string;
  readonly leafRevoked: string;
  readonly leafInt: string;
  readonly issuer: string;
  readonly midIssuer: string;
  readonly roots: string;
  readonly chain: string;
  readonly crlGood: string;
  readonly crlRevoked: string;
  readonly crlInt: string;
}

let dir: string = '';
let paths: FixturePaths;
let hashes: FixtureHashes;

function runOssl(args: string[], label: string) {
  const run = spawnSync(opensslCommand, args, { cwd: dir, encoding: 'utf8' });
  const detail: string = run.stderr !== '' ? run.stderr : (run.error?.message ?? '');
  assert.equal(run.status, 0, `${label} failed: ${detail}`);
  return run;
}

function sha256(bytes: Buffer): string {
  return createHash('sha256').update(bytes).digest('hex');
}

function certSha256(path: string): string {
  return sha256(new X509Certificate(readFileSync(join(dir, path))).raw);
}

// roots/chain のハッシュは正規化した PEM 連結に対するもの（ロード側と同じ定義）。
function pemBundleSha256(path: string): string {
  const bundle = readFileSync(join(dir, path), 'utf8');
  const pems = bundle.match(/-----BEGIN CERTIFICATE-----\r?\n[A-Za-z0-9+/=\r\n]+-----END CERTIFICATE-----/g) ?? [];
  const canonical = pems.map((pem) => String(new X509Certificate(pem))).join('');
  return sha256(Buffer.from(canonical, 'utf8'));
}

function caConfig(name: string, { cert, key }: { readonly cert: string; readonly key: string }): string {
  return [
    '[ ca ]', 'default_ca = myca', '[ myca ]',
    `database = ./${name}-index.txt`,
    `serial = ./${name}-serial`,
    `crlnumber = ./${name}-crlnumber`,
    'new_certs_dir = ./certs',
    `certificate = ./${cert}`,
    `private_key = ./${key}`,
    'default_md = sha256',
    'policy = policy_any',
    'default_days = 730',
    'default_crl_days = 30',
    'unique_subject = no',
    'preserve = no',
    'crl_extensions = crl_ext',
    '[ policy_any ]', 'commonName = supplied',
    '[ crl_ext ]',
    'authorityKeyIdentifier = keyid:always',
    '[ req ]', 'distinguished_name = dn', 'prompt = no',
    '[ dn ]', 'CN = ignored',
    '[ v3_leaf ]',
    'subjectAltName = DNS:example.com',
    'basicConstraints = CA:false',
    'keyUsage = digitalSignature, keyEncipherment',
    'extendedKeyUsage = serverAuth',
    '[ v3_ca ]',
    'basicConstraints = critical, CA:true, pathlen:1',
    'keyUsage = critical, keyCertSign, cRLSign',
    'subjectKeyIdentifier = hash',
    'authorityKeyIdentifier = keyid:always',
    '',
  ].join('\n');
}

function issue(config: string, csr: string, out: string, serial: string, extensions: string): void {
  writeFileSync(join(dir, `${config}-serial`), `${serial}\n`);
  runOssl(['ca', '-batch', '-config', `${config}.cnf`, '-in', csr, '-out', out, '-extensions', extensions, '-days', '730', '-notext'], `issue ${out}`);
}

function gencrlDer(config: string, name: string): void {
  runOssl(['ca', '-batch', '-config', `${config}.cnf`, '-gencrl', '-out', `${name}.pem`,
    '-crl_lastupdate', CRL_LAST, '-crl_nextupdate', CRL_NEXT], `gencrl ${name}`);
  runOssl(['crl', '-in', `${name}.pem`, '-outform', 'DER', '-out', `${name}.der`], `der ${name}`);
}

before(() => {
  if (!OPENSSL_OK) return;
  dir = mkdtempSync(join(tmpdir(), 'securi-offline-crl-fixtures-'));
  mkdirSync(join(dir, 'certs'));
  for (const name of ['root', 'upper', 'mid']) {
    writeFileSync(join(dir, `${name}-index.txt`), '');
    writeFileSync(join(dir, `${name}-crlnumber`), '1000\n');
    writeFileSync(join(dir, `${name}.cnf`), caConfig(name, {
      cert: name === 'root' ? 'ca.pem' : `${name}.pem`,
      key: name === 'root' ? 'ca-key.pem' : `${name}-key.pem`,
    }));
  }
  const newKey = (name: string, subject: string) => runOssl(['req', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes',
    '-keyout', `${name}-key.pem`, '-out', `${name}.csr`, '-subj', subject], `csr ${name}`);
  runOssl(['req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes', '-keyout', 'ca-key.pem', '-out', 'ca.pem',
    '-days', '3650', '-subj', '/CN=Test Root CA/O=Example',
    '-addext', 'basicConstraints=critical,CA:true', '-addext', 'keyUsage=critical,keyCertSign,cRLSign',
    '-addext', 'subjectKeyIdentifier=hash'], 'root ca');
  newKey('leaf-good', '/CN=example.com/O=Example');
  newKey('leaf-revoked', '/CN=example.com/O=Example');
  newKey('upper', '/CN=Test Upper CA/O=Example');
  issue('root', 'leaf-good.csr', 'leaf-good.pem', '1001', 'v3_leaf');
  issue('root', 'leaf-revoked.csr', 'leaf-revoked.pem', '1002', 'v3_leaf');
  issue('root', 'upper.csr', 'upper.pem', '2001', 'v3_ca');
  newKey('mid', '/CN=Test Mid CA/O=Example');
  issue('upper', 'mid.csr', 'mid.pem', '2002', 'v3_ca');
  newKey('leaf-int', '/CN=example.com/O=Example');
  issue('mid', 'leaf-int.csr', 'leaf-int.pem', '1003', 'v3_leaf');
  gencrlDer('root', 'crl-good');
  runOssl(['ca', '-batch', '-config', 'root.cnf', '-revoke', 'leaf-revoked.pem'], 'revoke leaf');
  // CRL の thisUpdate より後の失効日は整合しないため、台帳上の失効日を thisUpdate の前日に寄せる。
  const indexPath = join(dir, 'root-index.txt');
  const patched = readFileSync(indexPath, 'utf8').trim().split('\n').map((line) => {
    const fields = line.split('\t');
    if (fields[0] === 'R' && fields[3]?.toUpperCase() === '1002') fields[2] = opensslIndexTime(new Date(CRL_LAST_DT.getTime() - DAY_MS));
    return fields.join('\t');
  });
  writeFileSync(indexPath, `${patched.join('\n')}\n`);
  gencrlDer('root', 'crl-revoked');
  gencrlDer('mid', 'crl-int-good');
  paths = {
    leafGood: join(dir, 'leaf-good.pem'),
    leafRevoked: join(dir, 'leaf-revoked.pem'),
    leafInt: join(dir, 'leaf-int.pem'),
    issuer: join(dir, 'ca.pem'),
    midIssuer: join(dir, 'mid.pem'),
    roots: join(dir, 'ca.pem'),
    chain: join(dir, 'upper.pem'),
    crlGood: join(dir, 'crl-good.der'),
    crlRevoked: join(dir, 'crl-revoked.der'),
    crlInt: join(dir, 'crl-int-good.der'),
  };
  hashes = {
    leafGood: certSha256('leaf-good.pem'),
    leafRevoked: certSha256('leaf-revoked.pem'),
    leafInt: certSha256('leaf-int.pem'),
    issuer: certSha256('ca.pem'),
    midIssuer: certSha256('mid.pem'),
    roots: pemBundleSha256('ca.pem'),
    chain: pemBundleSha256('upper.pem'),
    crlGood: sha256(readFileSync(paths.crlGood)),
    crlRevoked: sha256(readFileSync(paths.crlRevoked)),
    crlInt: sha256(readFileSync(paths.crlInt)),
  };
});

after(() => {
  if (dir !== '') rmSync(dir, { recursive: true, force: true });
});

interface ManifestOverrides {
  readonly host?: string;
  readonly leafPath?: string;
  readonly issuerPath?: string;
  readonly crlPath?: string;
  readonly chainPath?: string;
  readonly leafSha256?: string;
  readonly issuerSha256?: string;
  readonly crlSha256?: string;
  readonly chainSha256?: string;
}

/** 検証器実行関数の要求形（modes.mts の OfflineRunVerifier と同形）。 */
interface VerifierRequest {
  readonly kind: string;
  readonly directory: string;
  readonly untrustedChain?: boolean;
}

/** 検証器実行関数の戻り値（使う欄だけの最小型）。 */
interface VerifierResultLike {
  readonly error?: Error | null;
  readonly signal?: string | null;
  readonly status: number | null;
  readonly stdout?: string | null;
}

type RunVerifier = (request: VerifierRequest) => VerifierResultLike | Promise<VerifierResultLike>;

function manifestFor(certificate: ManifestOverrides = {}, shared: ManifestOverrides = {}): Record<string, unknown> {
  return {
    host: 'example.com',
    rootsPath: paths.roots,
    rootsSha256: hashes.roots,
    leafPath: paths.leafGood,
    issuerPath: paths.issuer,
    crlPath: paths.crlGood,
    leafSha256: hashes.leafGood,
    issuerSha256: hashes.issuer,
    crlSha256: hashes.crlGood,
    ...certificate,
    ...shared,
  };
}

const stubWord = (status: number, word: string): { runVerifier: RunVerifier; calls: VerifierRequest[] } => {
  const calls: VerifierRequest[] = [];
  const runVerifier: RunVerifier = (request) => { calls.push(request); return Promise.resolve({ status, stdout: `${word}\n` }); };
  return { runVerifier, calls };
};

function isSingleResult(result: OfflineRevocationResult | readonly OfflineRevocationResult[]): result is OfflineRevocationResult {
  return !Array.isArray(result);
}

function isResultArray(result: OfflineRevocationResult | readonly OfflineRevocationResult[]): result is readonly OfflineRevocationResult[] {
  return Array.isArray(result);
}

function singleResult(result: OfflineRevocationResult | readonly OfflineRevocationResult[]): OfflineRevocationResult {
  if (!isSingleResult(result)) assert.fail('expected a single offline revocation result');
  return result;
}
// 実バイナリを runVerifier 差し替えで呼ぶ。modes.mjs の既定検証器は固定パスしか読めないため、
// SECURI_VERIFIER_PATH / SECURi_VERIFIER_PATH を効かせるにはこの差し替えで spawn する（引数の並びは revocation-process.mjs と同じ）。
function realVerifierRunner({ kind, directory, untrustedChain }: VerifierRequest): VerifierResultLike {
  if (kind !== 'crl') throw new Error(`unsupported verifier kind: ${kind}`);
  const files: string[] = ['leaf.pem', 'issuer.pem', 'roots.pem', 'response.der', ...(untrustedChain === true ? ['chain.pem'] : [])];
  return spawnSync(PINNED_VERIFIER, files.map((file) => join(directory, file)), {
    encoding: 'utf8', timeout: 15000, killSignal: 'SIGKILL', stdio: ['ignore', 'pipe', 'ignore'],
  });
}
const load = (manifest: unknown, extra: LoadOfflineCrlRevocationOptions = {}): Promise<OfflineRevocationResult | readonly OfflineRevocationResult[]> => loadOfflineCrlRevocation(manifest, { now: FIXED_NOW, opensslCommand, ...extra });

test('正常系: 保存 CRL に無いシリアルは good、掲載されたシリアルは revoked', { skip: SKIP_FIXTURES }, async () => {
  const good = stubWord(0, 'verified-not-listed');
  const goodResult = singleResult(await load(manifestFor(), { runVerifier: good.runVerifier }));
  assert.equal(goodResult.status, 'good');
  assert.deepEqual(goodResult.reasons, ['serial-not-listed']);
  assert.equal(goodResult.crlSha256, hashes.crlGood);
  assert.equal(goodResult.rootsSha256, hashes.roots);
  assert.equal(goodResult.thisUpdate, CRL_LAST_DT.toISOString());
  assert.equal(goodResult.nextUpdate, CRL_NEXT_DT.toISOString());
  assert.equal(goodResult.verifier, 'injected revocation verifier');
  assert.equal(good.calls[0]?.kind, 'crl');
  assert.equal(good.calls[0].untrustedChain, undefined);

  const revokedResult = singleResult(await load(manifestFor({
    leafPath: paths.leafRevoked, leafSha256: hashes.leafRevoked,
    crlPath: paths.crlRevoked, crlSha256: hashes.crlRevoked,
  }), { runVerifier: stubWord(1, 'verified-revoked').runVerifier }));
  assert.equal(revokedResult.status, 'revoked');
  assert.deepEqual(revokedResult.reasons, ['serial-listed']);
  assert.equal(revokedResult.serialNumber, '1002');
});

test('署名検証: exit 2 と検証器の例外はどちらも unknown（good にしない）', { skip: SKIP_FIXTURES }, async () => {
  const exit2 = singleResult(await load(manifestFor(), { runVerifier: stubWord(2, 'unverified').runVerifier }));
  assert.equal(exit2.status, 'unknown');
  assert.ok(exit2.reasons.includes('signature-not-verified'));
  assert.ok(exit2.reasons.includes('scope-incomplete'));

  const thrown = singleResult(await load(manifestFor(), {
    runVerifier: () => Promise.reject(new Error('runner down (test double)')),
  }));
  assert.equal(thrown.status, 'unknown');
  assert.ok(thrown.reasons.includes('signature-not-verified'));
});

test('既定の検証器が無い環境では unknown に倒れる（バイナリがある環境は統合試験で確かめる）', {
  skip: OPENSSL_OK ? (existsSync(DEFAULT_VERIFIER_LABEL) ? '固定検証器がインストール済みです' : false) : 'OpenSSL が無い環境ではオフライン CRL の fixture を生成できません',
}, async () => {
  const result = singleResult(await load(manifestFor()));
  assert.equal(result.status, 'unknown');
  assert.ok(result.reasons.includes('signature-not-verified'));
  assert.equal(result.verifier, DEFAULT_VERIFIER_LABEL);
});

test('統合: 固定検証器バイナリで実際のファイルを検証する', {
  skip: OPENSSL_OK ? (existsSync(PINNED_VERIFIER) ? false : `固定検証器 ${PINNED_VERIFIER} が無い環境です（差し替え検証器の試験で代替します）`) : 'OpenSSL が無い環境ではオフライン CRL の fixture を生成できません',
}, async () => {
  const result = singleResult(await load({ ...manifestFor(), verifierLabel: PINNED_VERIFIER }, { runVerifier: realVerifierRunner }));
  assert.equal(result.status, 'good');
  assert.equal(result.verifier, PINNED_VERIFIER);
});

test('manifest の不整合: hash 違い・欠落ファイル・別発行者・別ホストでは検証器を呼ばず unknown', { skip: SKIP_FIXTURES }, async () => {
  const hashMismatch = stubWord(0, 'verified-not-listed');
  const hashed = singleResult(await load(manifestFor({ crlSha256: '0'.repeat(64) }), { runVerifier: hashMismatch.runVerifier }));
  assert.equal(hashed.status, 'unknown');
  assert.deepEqual(hashed.reasons, ['crl-hash-mismatch']);
  assert.equal(hashMismatch.calls.length, 0);

  const missing = singleResult(await load(manifestFor({ crlPath: join(dir, 'no-such-crl.der') }), { runVerifier: stubWord(0, 'verified-not-listed').runVerifier }));
  assert.deepEqual(missing.reasons, ['evidence-missing']);

  const wrongIssuer = singleResult(await load(manifestFor({
    issuerPath: paths.leafGood, issuerSha256: hashes.leafGood,
  }), { runVerifier: stubWord(0, 'verified-not-listed').runVerifier }));
  assert.equal(wrongIssuer.status, 'unknown');
  assert.ok(wrongIssuer.reasons.includes('issuer-mismatch'));

  const wrongCertHost = singleResult(await load(manifestFor({ host: 'other.example' }), { runVerifier: stubWord(0, 'verified-not-listed').runVerifier }));
  assert.deepEqual(wrongCertHost.reasons, ['host-mismatch']);

  const wrongRunHost = singleResult(await load(manifestFor(), { host: 'other.example', runVerifier: stubWord(0, 'verified-not-listed').runVerifier }));
  assert.deepEqual(wrongRunHost.reasons, ['host-mismatch']);
});

test('CRL の期間: 期限切れと古さは unknown になり、丁度 nextUpdate の時点も失効なしにしない', { skip: SKIP_FIXTURES }, async () => {
  const runner = stubWord(0, 'verified-not-listed').runVerifier;
  const expired = singleResult(await load(manifestFor(), { runVerifier: runner, now: new Date(CRL_NEXT_DT.getTime()) }));
  assert.equal(expired.status, 'unknown');
  assert.ok(expired.reasons.includes('expired'));
  // thisUpdate は2日前のため、6日進めると年齢8日で許容7日を超える（nextUpdate 前でも stale になる）。
  const stale = singleResult(await load(manifestFor(), { runVerifier: runner, now: new Date(FIXED_NOW.getTime() + 6 * DAY_MS) }));
  assert.equal(stale.status, 'unknown');
  assert.ok(stale.reasons.includes('stale'), JSON.stringify(stale.reasons));
});

test('中間証明書の束: 妥当な chain は検証器へ渡し、ルート自体を含む chain は拒否する', { skip: SKIP_FIXTURES }, async () => {
  const chained = stubWord(0, 'verified-not-listed');
  const result = singleResult(await load(manifestFor({
    leafPath: paths.leafInt, leafSha256: hashes.leafInt,
    issuerPath: paths.midIssuer, issuerSha256: hashes.midIssuer,
    crlPath: paths.crlInt, crlSha256: hashes.crlInt,
    chainPath: paths.chain, chainSha256: hashes.chain,
  }), { runVerifier: chained.runVerifier }));
  assert.equal(result.status, 'good');
  assert.equal(result.chainSha256, hashes.chain);
  assert.equal(chained.calls[0]?.untrustedChain, true);

  const badChain = singleResult(await load(manifestFor({ chainPath: paths.roots, chainSha256: hashes.roots }),
    { runVerifier: stubWord(0, 'verified-not-listed').runVerifier }));
  assert.equal(badChain.status, 'unknown');
  assert.deepEqual(badChain.reasons, ['invalid-chain']);
});

test('複数証明書の manifest は証明書ごとの結果の配列になり、構造の不備は TypeError', { skip: SKIP_FIXTURES }, async () => {
  const runner = stubWord(0, 'verified-not-listed').runVerifier;
  const multi = await load({
    host: 'example.com', rootsPath: paths.roots, rootsSha256: hashes.roots,
    certificates: [
      { leafPath: paths.leafGood, issuerPath: paths.issuer, crlPath: paths.crlGood,
        leafSha256: hashes.leafGood, issuerSha256: hashes.issuer, crlSha256: hashes.crlGood },
      { leafPath: paths.leafRevoked, issuerPath: paths.issuer, crlPath: paths.crlRevoked,
        leafSha256: hashes.leafRevoked, issuerSha256: hashes.issuer, crlSha256: hashes.crlRevoked },
    ],
  }, { runVerifier: runner });
  if (!isResultArray(multi)) assert.fail('expected per-certificate results');
  assert.deepEqual(multi.map((r) => r.status), ['good', 'revoked']);

  assert.throws(() => normalizeOfflineRevocationManifest({ host: 'example.com' }), TypeError);
  assert.throws(() => normalizeOfflineRevocationManifest(manifestFor({ leafSha256: 'ABC' })), TypeError);
  assert.throws(() => normalizeOfflineRevocationManifest(manifestFor({ chainPath: paths.chain })), TypeError);
  await assert.rejects(loadOfflineCrlRevocation(manifestFor(), { now: new Date('invalid') }), TypeError);
  // 構造が壊れた offlineRevocation は testssl を実行する前に拒否する。
  await assert.rejects(
    runTls({ target: getOwnTarget(), runDir: tmpdir(), offlineRevocation: { host: getOwnHost() } }),
    TypeError,
  );
});
