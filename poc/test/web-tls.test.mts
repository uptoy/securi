import { getOwnHost } from '../src/own-host.mjs';
// 所有：S4。src/web-tls.mjs（testssl の JSON から TLS の詳細判定）を確かめる。通信しない。testssl も実行しない。
// 実データ形の見本（REAL_ROWS）は、承認済みの自社サイトに対する testssl.sh 3.3dev の実行（2026-12-12 18:48）の出力から、
// TLS の判定に使う項目の ID・重大度・判定文だけを写した。ホスト名・IP・CRL の URL は合成の値に置き換えた。PEM と応答ヘッダーは含めない。
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import {
  assessTestssl, evaluateTestsslTls, tlsDetailChecks, parseCipherLine, parseTestsslDate, testsslArgs,
  TLS_DETAIL_IDS, TLS_DETAIL_MAX_AGE_MS,
} from '../src/web-tls.mjs';
import { summarizeWebAudit } from '../src/web-score.mjs';
import { detailedNegotiatedCipherCheck, detailedTlsRevocationChecks, passiveCertificateSignatureCheck, passiveTlsChecks } from '../src/web-tls-checks.mjs';
import { verifyCrlRevocation } from '../src/web-revocation.mjs';
import { prepareTlsReference } from '../src/tls-reference.mjs';
import { renderAuditHtml, renderAuditPdf } from '../src/web-report.mjs';
import type { AssessTestsslOptions } from '../src/web-tls.mjs';
import type { DetailedRevocationObservationLike, TlsCheck, TlsDetailId } from '../src/web-tls-checks.mjs';
import type { TlsReference } from '../src/tls-reference.mjs';
import type { WebCheck } from '../src/web-types.mjs';

const HOST = 'owner.example';
const IP = `${HOST}/203.0.113.10`;
const NOW = new Date('2026-12-12T12:00:00Z');
const DAY_MS = 86_400_000;

type TestsslRow = readonly [string, string, string];
type TestsslRowReplacement = readonly [string, string] | null;
type TestsslRowChanges = Readonly<Record<string, TestsslRowReplacement>>;

interface TestsslEntryObject {
  readonly id: string;
  readonly ip: string;
  readonly port: string;
  readonly severity: string;
  readonly finding: string;
}

type DetailCheck = WebCheck & {
  readonly title: string;
  readonly source: string;
  readonly observedValue: string;
  readonly evidence: string;
  readonly recommendation: string;
  readonly priority?: string;
  readonly result?: string;
  readonly resultLabel?: string;
};

function required<T>(value: T | undefined | null, message: string): T {
  if (value === undefined || value === null) throw new Error(message);
  return value;
}

function isDetailCheck(value: WebCheck): value is DetailCheck {
  return typeof value['title'] === 'string'
    && typeof value['source'] === 'string'
    && typeof value['observedValue'] === 'string'
    && typeof value['evidence'] === 'string'
    && typeof value['recommendation'] === 'string'
    && (value['priority'] === undefined || typeof value['priority'] === 'string')
    && (value['result'] === undefined || typeof value['result'] === 'string')
    && (value['resultLabel'] === undefined || typeof value['resultLabel'] === 'string');
}

function requireDetailCheck(value: WebCheck): DetailCheck {
  if (!isDetailCheck(value)) throw new Error('TLS 詳細チェックの必須文字列項目を取得できませんでした');
  return value;
}

function requiredStringField(check: WebCheck, key: string): string {
  const value: unknown = check[key];
  if (typeof value !== 'string') throw new Error(`TLS 詳細チェックの項目 ${key} は文字列ではありません`);
  return value;
}

function tlsCheckById(checks: readonly TlsCheck[], id: string): TlsCheck {
  return required(checks.find((check): boolean => check.id === id), `TLS チェック ${id} がありません`);
}

test('詳細CRLはサーバー証明書と中間証明書を独立に指紋と期限で照合する', () => {
  const leafSha256 = 'a'.repeat(64);
  const issuerSha256 = 'b'.repeat(64);
  const evidence = {
    status: 'verified-not-listed', verifiedAt: NOW.toISOString(),
    expiresAt: new Date(NOW.getTime() + DAY_MS).toISOString(), sha256: 'c'.repeat(64),
  };
  const raw = {
    host: getOwnHost(), observedAt: NOW.toISOString(), leafSha256, crl: evidence,
    protocols: { SSLv2: 'unverified', SSLv3: 'unverified', TLS1: 'not-offered', TLS1_1: 'not-offered', TLS1_2: 'offered', TLS1_3: 'offered' },
    intermediateCrl: { ...evidence, status: 'verified-revoked', certificateSha256: issuerSha256 },
  };
  const prepare = (value: unknown): TlsReference => {
    const bytes: Buffer = Buffer.from(JSON.stringify(value));
    return prepareTlsReference(bytes, createHash('sha256').update(bytes).digest('hex'));
  };
  const reference = prepare(raw);
  assert.throws(() => prepare({ ...raw, intermediateCrl: { ...raw.intermediateCrl, certificateSha256: leafSha256 } }));
  const observation = {
    authorized: true, host: raw.host, leafSha256,
    intermediateOcsp: [{ fingerprint: issuerSha256 }, { fingerprint: 'd'.repeat(64) }],
  };
  const [leaf, intermediate] = detailedTlsRevocationChecks(observation, reference, NOW.getTime());
  assert.ok(leaf);
  assert.ok(intermediate);
  assert.equal(leaf.status, 'observed');
  assert.equal(intermediate.status, 'review');
  assert.equal(intermediate.priority, 'P1');
  assert.match(intermediate.evidence, /別の中間証明書 1 件の失効状態は未確認/);
  assert.equal(leaf.scoreable, false);
  assert.equal(intermediate.scoreable, false);
  const statuses = (peer: DetailedRevocationObservationLike | null | undefined, time: number): string[] => detailedTlsRevocationChecks(peer, reference, time).map((check): string => check.status);
  assert.deepEqual(statuses({ ...observation, leafSha256: 'f'.repeat(64) }, NOW.getTime()), ['unverified', 'review']);
  assert.deepEqual(statuses({ ...observation, host: HOST }, NOW.getTime()), ['unverified', 'unverified']);
  assert.deepEqual(statuses(observation, NOW.getTime() + DAY_MS), ['unverified', 'unverified']);
  assert.deepEqual(statuses(undefined, NOW.getTime()), ['unverified', 'unverified']);
});

test('詳細の暗号方式は接続で観測した組み合わせだけを評価し、共通採点から除く', () => {
  const first = { authorized: true, version: 'TLSv1.2', cipherSuite: 'TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256' };
  const second = { version: 'TLSv1.3', cipherSuite: 'TLS_AES_256_GCM_SHA384' };
  const observed = detailedNegotiatedCipherCheck(first, second);
  assert.equal(observed.status, 'observed');
  assert.equal(observed.scoreable, false);
  assert.match(observed.evidence, /提供する全方式.*未確認/);
  assert.equal(detailedNegotiatedCipherCheck(first, null).status, 'unverified');
  assert.equal(detailedNegotiatedCipherCheck({ ...first, cipherSuite: 'TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256' }, second).status, 'observed');
  assert.equal(detailedNegotiatedCipherCheck({ ...first, cipherSuite: 'TLS_DHE_RSA_WITH_AES_128_GCM_SHA256' }, second).status, 'review');
  assert.equal(detailedNegotiatedCipherCheck(first, { ...second, cipherSuite: 'TLS_AES_128_CCM_8_SHA256' }).status, 'review');
});

test('接続時の OCSP 観測は証明書ごとに識別でき、失効判定や採点には使わない', () => {
  const leafSha256 = 'a'.repeat(64);
  const issuerSha256 = 'b'.repeat(64);
  const ocspStapleSha256 = 'c'.repeat(64);
  const checks = passiveTlsChecks({
    host: HOST, authorized: true, observedAt: NOW, leafSha256, ocspResponderAdvertised: false,
    ocspStapleReceived: true, ocspStapleSha256,
    intermediateOcsp: [{ fingerprint: issuerSha256, responderAdvertised: true }],
  });
  const revocation: TlsCheck = tlsCheckById(checks, 'tls-revocation');
  assert.equal(revocation.status, 'unverified');
  assert.equal(revocation.scoreable, false);
  assert.equal(revocation.observedAt, NOW.toISOString());
  assert.match(revocation.observedValue, /リーフ証明書：OCSPによる失効状態は未確認/);
  assert.match(revocation.observedValue, /中間証明書 1 件：OCSPによる失効状態は未確認/);
  assert.match(revocation.evidence, /署名・対象証明書との対応・有効期限は未検証/);
  for (const digest of [leafSha256, issuerSha256, ocspStapleSha256]) assert.ok(revocation.evidence.includes(digest));
});

test('通常接続のリーフ証明書は有効期間の開始と DNS SAN の一覧を証跡に含め、名前でない値は落とす', () => {
  const validFrom = new Date('2026-12-02T00:09:00Z');
  const validTo = new Date('2027-03-02T00:09:00Z');
  const checks = passiveTlsChecks({
    host: HOST, authorized: true, validFrom, validTo, observedAt: NOW,
    dnsSanVerified: true, matchedDnsSan: HOST,
    dnsSans: [HOST, 'www.owner.example', '*.owner.example', HOST, '8.8.8.8', 'bad name', 'a'.repeat(254), 42, null],
  });
  const expiry: TlsCheck = tlsCheckById(checks, 'tls-cert-expiry');
  assert.equal(expiry.status, 'observed');
  assert.ok(expiry.observedValue.startsWith(`有効期間 ${validFrom.toISOString()} 〜 ${validTo.toISOString()}（`), expiry.observedValue);
  const hostname: TlsCheck = tlsCheckById(checks, 'tls-cert-hostname');
  assert.equal(hostname.status, 'observed');
  assert.match(hostname.observedValue, /DNS SAN: owner\.example、www\.owner\.example、\*\.owner\.example$/);
  assert.match(hostname.evidence, /DNS SAN 3 件を一覧にしました/);
  assert.doesNotMatch(hostname.observedValue, /8\.8\.8\.8|bad name/);

  // 有効期間の開始・SAN 一覧がない場合は従来の表示のまま（開始の一覧も付けない）。
  const plain = passiveTlsChecks({
    host: HOST, authorized: true, validTo, observedAt: NOW, dnsSanVerified: true, matchedDnsSan: HOST,
  });
  assert.ok(tlsCheckById(plain, 'tls-cert-expiry').observedValue.startsWith(`${validTo.toISOString()}（`));
  assert.doesNotMatch(tlsCheckById(plain, 'tls-cert-hostname').observedValue, /DNS SAN: /);
  // 期限を判定できない場合でも、観測できた開始だけは示す。
  const noExpiry = passiveTlsChecks({ host: HOST, authorized: true, validFrom, observedAt: NOW });
  assert.match(tlsCheckById(noExpiry, 'tls-cert-expiry').observedValue, new RegExp(`開始 ${validFrom.toISOString().replaceAll('.', '\\.')}`));
  // SAN が多い場合は先頭 50 件だけを一覧にし、残り件数を付ける。
  const many = passiveTlsChecks({
    host: HOST, authorized: true, validTo, observedAt: NOW, dnsSanVerified: true, matchedDnsSan: HOST,
    dnsSans: Array.from({ length: 52 }, (_value, index) => `h${String(index)}.owner.example`),
  });
  const manyHostname: TlsCheck = tlsCheckById(many, 'tls-cert-hostname');
  assert.match(manyHostname.observedValue, /ほか 2 件$/);
  assert.match(manyHostname.evidence, /DNS SAN 52 件を一覧にしました/);
});

test('通常接続の証明書の署名方式は検証済みの接続で識別したときだけ表示する', () => {
  const check = passiveCertificateSignatureCheck({ authorized: true, signatureAlgorithm: 'ECDSA-SHA256' });
  assert.equal(check.status, 'observed');
  assert.equal(check.scoreable, false);
  assert.equal(check.observedValue, 'ECDSA-SHA256');
  assert.equal(passiveCertificateSignatureCheck({ authorized: true, signatureAlgorithm: 'RSA-SHA1' }).status, 'review');
  assert.equal(passiveCertificateSignatureCheck({ authorized: false, signatureAlgorithm: 'ECDSA-SHA256' }).status, 'unverified');
  assert.equal(passiveCertificateSignatureCheck({ authorized: true, signatureAlgorithm: 'unknown' }).status, 'unverified');
});

const REAL_ROWS: readonly TestsslRow[] = Object.freeze([
  ['engine_problem', 'WARN', 'No engine or GOST support via engine with your /opt/homebrew/opt/openssl@3/bin/openssl'],
  ['service', 'INFO', 'HTTP'],
  ['SSLv2', 'OK', 'not offered'],
  ['SSLv3', 'OK', 'not offered'],
  ['TLS1', 'INFO', 'not offered'],
  ['TLS1_1', 'INFO', 'not offered'],
  ['TLS1_2', 'OK', 'offered'],
  ['TLS1_3', 'OK', 'offered with final'],
  ['cipherlist_NULL', 'OK', 'not offered'],
  ['cipherlist_aNULL', 'OK', 'not offered'],
  ['cipherlist_EXPORT', 'OK', 'not offered'],
  ['cipherlist_LOW', 'OK', 'not offered'],
  ['cipherlist_3DES_IDEA', 'INFO', 'not offered'],
  ['cipherlist_OBSOLETED', 'LOW', 'offered'],
  ['cipherlist_STRONG_NOFS', 'OK', 'offered'],
  ['cipherlist_STRONG_FS', 'OK', 'offered'],
  ['cipher_order-tls1_2', 'OK', 'server'],
  ['cipher-tls1_2_xc02f', 'OK', 'TLSv1.2   xc02f   ECDHE-RSA-AES128-GCM-SHA256       ECDH 253   AESGCM      128      TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256'],
  ['cipher-tls1_2_x9e', 'OK', 'TLSv1.2   x9e     DHE-RSA-AES128-GCM-SHA256         DH 2048    AESGCM      128      TLS_DHE_RSA_WITH_AES_128_GCM_SHA256'],
  ['cipher-tls1_2_x9c', 'OK', 'TLSv1.2   x9c     AES128-GCM-SHA256                 RSA        AESGCM      128      TLS_RSA_WITH_AES_128_GCM_SHA256'],
  ['cipher-tls1_2_xcca8', 'OK', 'TLSv1.2   xcca8   ECDHE-RSA-CHACHA20-POLY1305       ECDH 253   ChaCha20    256      TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256'],
  ['cipher-tls1_2_xccaa', 'OK', 'TLSv1.2   xccaa   DHE-RSA-CHACHA20-POLY1305         DH 2048    ChaCha20    256      TLS_DHE_RSA_WITH_CHACHA20_POLY1305_SHA256'],
  ['cipher-tls1_2_xc061', 'OK', 'TLSv1.2   xc061   ECDHE-ARIA256-GCM-SHA384          ECDH 253   ARIAGCM     256      TLS_ECDHE_RSA_WITH_ARIA_256_GCM_SHA384'],
  ['cipher-tls1_2_xc053', 'OK', 'TLSv1.2   xc053   DHE-RSA-ARIA256-GCM-SHA384        DH 2048    ARIAGCM     256      TLS_DHE_RSA_WITH_ARIA_256_GCM_SHA384'],
  ['cipher-tls1_2_xc0a2', 'OK', 'TLSv1.2   xc0a2   DHE-RSA-AES128-CCM8               DH 2048    AESCCM8     128      TLS_DHE_RSA_WITH_AES_128_CCM_8'],
  ['cipher-tls1_2_xc09e', 'OK', 'TLSv1.2   xc09e   DHE-RSA-AES128-CCM                DH 2048    AESCCM      128      TLS_DHE_RSA_WITH_AES_128_CCM'],
  ['cipher-tls1_2_xc060', 'OK', 'TLSv1.2   xc060   ECDHE-ARIA128-GCM-SHA256          ECDH 253   ARIAGCM     128      TLS_ECDHE_RSA_WITH_ARIA_128_GCM_SHA256'],
  ['cipher-tls1_2_xc052', 'OK', 'TLSv1.2   xc052   DHE-RSA-ARIA128-GCM-SHA256        DH 2048    ARIAGCM     128      TLS_DHE_RSA_WITH_ARIA_128_GCM_SHA256'],
  ['cipher-tls1_2_xc027', 'LOW', 'TLSv1.2   xc027   ECDHE-RSA-AES128-SHA256           ECDH 253   AES         128      TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256'],
  ['cipher-tls1_2_x67', 'LOW', 'TLSv1.2   x67     DHE-RSA-AES128-SHA256             DH 2048    AES         128      TLS_DHE_RSA_WITH_AES_128_CBC_SHA256'],
  ['cipher-tls1_2_xc013', 'LOW', 'TLSv1.2   xc013   ECDHE-RSA-AES128-SHA              ECDH 253   AES         128      TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA'],
  ['cipher-tls1_2_xc051', 'OK', 'TLSv1.2   xc051   ARIA256-GCM-SHA384                RSA        ARIAGCM     256      TLS_RSA_WITH_ARIA_256_GCM_SHA384'],
  ['cipher-tls1_2_xc0a0', 'OK', 'TLSv1.2   xc0a0   AES128-CCM8                       RSA        AESCCM8     128      TLS_RSA_WITH_AES_128_CCM_8'],
  ['cipher-tls1_2_xc09c', 'OK', 'TLSv1.2   xc09c   AES128-CCM                        RSA        AESCCM      128      TLS_RSA_WITH_AES_128_CCM'],
  ['cipher-tls1_2_xc050', 'OK', 'TLSv1.2   xc050   ARIA128-GCM-SHA256                RSA        ARIAGCM     128      TLS_RSA_WITH_ARIA_128_GCM_SHA256'],
  ['cipher-tls1_2_x3c', 'LOW', 'TLSv1.2   x3c     AES128-SHA256                     RSA        AES         128      TLS_RSA_WITH_AES_128_CBC_SHA256'],
  ['cipher-tls1_2_xc030', 'OK', 'TLSv1.2   xc030   ECDHE-RSA-AES256-GCM-SHA384       ECDH 253   AESGCM      256      TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384'],
  ['cipher-tls1_2_x9f', 'OK', 'TLSv1.2   x9f     DHE-RSA-AES256-GCM-SHA384         DH 2048    AESGCM      256      TLS_DHE_RSA_WITH_AES_256_GCM_SHA384'],
  ['cipher-tls1_2_x9d', 'OK', 'TLSv1.2   x9d     AES256-GCM-SHA384                 RSA        AESGCM      256      TLS_RSA_WITH_AES_256_GCM_SHA384'],
  ['cipher-tls1_2_xc0a3', 'OK', 'TLSv1.2   xc0a3   DHE-RSA-AES256-CCM8               DH 2048    AESCCM8     256      TLS_DHE_RSA_WITH_AES_256_CCM_8'],
  ['cipher-tls1_2_xc09f', 'OK', 'TLSv1.2   xc09f   DHE-RSA-AES256-CCM                DH 2048    AESCCM      256      TLS_DHE_RSA_WITH_AES_256_CCM'],
  ['cipher-tls1_2_xc028', 'LOW', 'TLSv1.2   xc028   ECDHE-RSA-AES256-SHA384           ECDH 253   AES         256      TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384'],
  ['cipher-tls1_2_x6b', 'LOW', 'TLSv1.2   x6b     DHE-RSA-AES256-SHA256             DH 2048    AES         256      TLS_DHE_RSA_WITH_AES_256_CBC_SHA256'],
  ['cipher-tls1_2_xc014', 'LOW', 'TLSv1.2   xc014   ECDHE-RSA-AES256-SHA              ECDH 253   AES         256      TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA'],
  ['cipher-tls1_2_xc0a1', 'OK', 'TLSv1.2   xc0a1   AES256-CCM8                       RSA        AESCCM8     256      TLS_RSA_WITH_AES_256_CCM_8'],
  ['cipher-tls1_2_xc09d', 'OK', 'TLSv1.2   xc09d   AES256-CCM                        RSA        AESCCM      256      TLS_RSA_WITH_AES_256_CCM'],
  ['cipher-tls1_2_x3d', 'LOW', 'TLSv1.2   x3d     AES256-SHA256                     RSA        AES         256      TLS_RSA_WITH_AES_256_CBC_SHA256'],
  ['cipher-tls1_2_x33', 'LOW', 'TLSv1.2   x33     DHE-RSA-AES128-SHA                DH 2048    AES         128      TLS_DHE_RSA_WITH_AES_128_CBC_SHA'],
  ['cipher-tls1_2_x2f', 'LOW', 'TLSv1.2   x2f     AES128-SHA                        RSA        AES         128      TLS_RSA_WITH_AES_128_CBC_SHA'],
  ['cipher-tls1_2_x39', 'LOW', 'TLSv1.2   x39     DHE-RSA-AES256-SHA                DH 2048    AES         256      TLS_DHE_RSA_WITH_AES_256_CBC_SHA'],
  ['cipher-tls1_2_x35', 'LOW', 'TLSv1.2   x35     AES256-SHA                        RSA        AES         256      TLS_RSA_WITH_AES_256_CBC_SHA'],
  ['cipherorder_TLSv1_2', 'INFO', 'ECDHE-RSA-AES128-GCM-SHA256 DHE-RSA-AES128-GCM-SHA256 AES128-GCM-SHA256 ECDHE-RSA-CHACHA20-POLY1305'],
  ['cipher_order-tls1_3', 'OK', 'server'],
  ['cipher-tls1_3_x1302', 'OK', 'TLSv1.3   x1302   TLS_AES_256_GCM_SHA384            ECDH 253   AESGCM      256      TLS_AES_256_GCM_SHA384'],
  ['cipher-tls1_3_x1303', 'OK', 'TLSv1.3   x1303   TLS_CHACHA20_POLY1305_SHA256      ECDH 253   ChaCha20    256      TLS_CHACHA20_POLY1305_SHA256'],
  ['cipher-tls1_3_x1301', 'OK', 'TLSv1.3   x1301   TLS_AES_128_GCM_SHA256            ECDH 253   AESGCM      128      TLS_AES_128_GCM_SHA256'],
  ['cipherorder_TLSv1_3', 'INFO', 'TLS_AES_256_GCM_SHA384 TLS_CHACHA20_POLY1305_SHA256 TLS_AES_128_GCM_SHA256'],
  ['cipher_order', 'OK', 'server'],
  ['FS', 'OK', 'offered'],
  ['cert_signatureAlgorithm', 'OK', 'SHA256 with RSA'],
  ['cert_commonName', 'OK', 'www.owner.example'],
  ['cert_subjectAltName', 'INFO', 'owner.example www.owner.example'],
  ['cert_trust', 'OK', 'Ok via SAN (SNI mandatory)'],
  ['cert_trust_wildcard', 'LOW', 'trust is via wildcard'],
  ['cert_chain_of_trust', 'OK', 'passed.'],
  ['cert_expirationStatus', 'OK', '79 >= 30 days'],
  ['cert_notBefore', 'INFO', '2026-12-02 00:09'],
  ['cert_notAfter', 'OK', '2027-03-02 00:09'],
  ['cert_crlDistributionPoints', 'INFO', 'http://crl.ca.example/86.crl'],
  ['cert_ocspURL', 'INFO', '--'],
  ['OCSP_stapling', 'INFO', 'not offered'],
  ['cert_mustStapleExtension', 'INFO', '--'],
  ['certs_list_ordering_problem', 'INFO', 'no'],
  ['cert_caIssuers', 'INFO', "YR1 (Let's Encrypt from US)"],
  ['intermediate_cert_notAfter <#1>', 'OK', '2028-09-02 23:59'],
  ['intermediate_cert_expiration <#1>', 'OK', 'ok > 40 days'],
  ['intermediate_cert_chain <#1>', 'INFO', 'YR1 <-- Root YR'],
  ['intermediate_cert_notAfter <#2>', 'OK', '2032-09-02 23:59'],
  ['intermediate_cert_expiration <#2>', 'OK', 'ok > 40 days'],
  ['intermediate_cert_chain <#2>', 'INFO', 'Root YR <-- ISRG Root X1'],
  ['intermediate_cert_badOCSP', 'OK', 'intermediate certificate(s) is/are ok'],
  ['scanTime', 'INFO', '132'],
]);

const LOCAL_IDS: ReadonlySet<string> = new Set(['engine_problem', 'cmdline_ip-target']);

function entries(rows: readonly TestsslRow[], ip: string = IP): TestsslEntryObject[] {
  return rows.map(([id, severity, finding]): TestsslEntryObject => ({ id, ip: LOCAL_IDS.has(id) ? '/' : ip, port: '443', severity, finding }));
}

// 実データ形の見本の項目を置き換える。値が null の項目は削除し、extra は末尾に足す。
function variantRows(
  changes: TestsslRowChanges = {},
  extra: readonly TestsslRow[] | undefined = [],
  base: readonly TestsslRow[] = REAL_ROWS,
): TestsslRow[] {
  const replaced: TestsslRow[] = base.flatMap((row): TestsslRow[] => {
    const id: string = row[0];
    if (!Object.hasOwn(changes, id)) return [row];
    const value: TestsslRowReplacement | undefined = changes[id];
    if (value === undefined) return [row];
    return value === null ? [] : [[id, value[0], value[1]]];
  });
  return [...replaced, ...extra];
}

function variant(changes: TestsslRowChanges, extra?: readonly TestsslRow[], base?: readonly TestsslRow[]): TestsslEntryObject[] {
  return entries(variantRows(changes, extra, base));
}
const evaluate = (list: unknown, options: AssessTestsslOptions = {}): DetailCheck[] =>
  evaluateTestsslTls(list, { host: HOST, now: NOW, version: 'testssl.sh 3.3dev', ...options }).map((check): DetailCheck => requireDetailCheck(check));
const TLS_DETAIL_ID_SET: ReadonlySet<string> = new Set(TLS_DETAIL_IDS);
function isTlsDetailId(value: string): value is TlsDetailId {
  return TLS_DETAIL_ID_SET.has(value);
}
function byId(checks: readonly WebCheck[]): Record<TlsDetailId, DetailCheck> {
  const map: Partial<Record<TlsDetailId, DetailCheck>> = {};
  for (const check of checks) {
    const detail: DetailCheck = requireDetailCheck(check);
    if (isTlsDetailId(detail.id)) map[detail.id] = detail;
  }
  return {
    'tls-protocols': required(map['tls-protocols'], 'tls-protocols がありません'),
    'tls-cipher-suites': required(map['tls-cipher-suites'], 'tls-cipher-suites がありません'),
    'tls-cert-chain': required(map['tls-cert-chain'], 'tls-cert-chain がありません'),
    'tls-cert-expiry': required(map['tls-cert-expiry'], 'tls-cert-expiry がありません'),
    'tls-cert-hostname': required(map['tls-cert-hostname'], 'tls-cert-hostname がありません'),
    'tls-revocation': required(map['tls-revocation'], 'tls-revocation がありません'),
  };
}
const PHONE_OUT: TestsslRow = ['pwnedkeys', 'OK', 'not in database'];
const CERT_ROW = /^(?:cert_|intermediate_cert|OCSP_stapling|certs_list_ordering_problem)/;

// 弱い暗号を含まない暗号の構成（TLS 1.3 と ECDHE・DHE の AEAD だけ）。
const CLEAN_CIPHER_ROWS = variantRows({
  cipherlist_OBSOLETED: ['INFO', 'not offered'],
  cipherlist_STRONG_NOFS: ['INFO', 'not offered'],
}).filter(([id, severity, finding]) => !id.startsWith('cipher-') || (severity === 'OK' && !/\bTLS_RSA_WITH_/.test(finding)));

test('実データ形の完了出力：バージョン・暗号・チェーン・期限・ホスト名・失効確認をそれぞれ判定する', () => {
  const checks = evaluate(entries(REAL_ROWS));
  assert.deepEqual(checks.map((c) => c.id), TLS_DETAIL_IDS);
  assert.ok(checks.every((c) => c.category === 'tls' && c.scoreable === false), '詳細の判定は採点に入れない');
  assert.ok(checks.every((c) => c.source === 'testssl.sh 3.3dev の JSON 出力（--jsonfile）'));
  const c = byId(checks);

  assert.equal(c['tls-protocols'].status, 'observed');
  assert.match(c['tls-protocols'].observedValue, /提供あり: TLS 1\.2、TLS 1\.3 ／ 提供なし: SSL 2\.0、SSL 3\.0、TLS 1\.0、TLS 1\.1/);

  assert.equal(c['tls-cipher-suites'].status, 'review');
  assert.equal(c['tls-cipher-suites'].priority, 'P3');
  for (const text of ['提供 37 件（TLSv1.3 3、TLSv1.2 34）', '弱い暗号 0 件', '3DES・IDEA 0 件', 'CBC（AEAD でない）12 件', '静的 RSA 鍵交換 12 件', '前方秘匿性: 提供あり']) {
    assert.ok(c['tls-cipher-suites'].observedValue.includes(text), text);
  }
  assert.equal(required(c['tls-cipher-suites'].evidence.match(/CBC 暗号/g), 'CBC 暗号の一致がありません').length, 1, '区分と個別の一覧で同じ問題を二重に書かない');

  assert.equal(c['tls-cert-chain'].status, 'observed');
  assert.match(c['tls-cert-chain'].observedValue, /検証: 成功 ／ 発行元: YR1 .*YR1 <-- Root YR ／ Root YR <-- ISRG Root X1/);

  assert.equal(c['tls-cert-expiry'].status, 'observed');
  assert.match(c['tls-cert-expiry'].observedValue, /2027-03-02 00:09 UTC まで（残り 79 日） ／ 中間証明書 2 件: 最短 2028-09-02 23:59 UTC まで/);

  assert.equal(c['tls-cert-hostname'].status, 'observed');
  assert.match(c['tls-cert-hostname'].observedValue, /SAN: owner\.example、www\.owner\.example/);
  assert.match(c['tls-cert-hostname'].evidence, /SNI なしの接続では別の証明書/, 'SNI なしの証明書（ワイルドカード）を対象の証明書と取り違えない');

  const revocation = c['tls-revocation'];
  assert.equal(revocation.status, 'unverified', '照会していない失効状態を「失効なし」にしない');
  assert.equal(revocation.result, 'not-checked');
  assert.equal(revocation.resultLabel, '未照会（未確認）');
  assert.equal(revocation.priority, undefined);
  assert.match(revocation.observedValue, /CRL 配布点: http:\/\/crl\.ca\.example\/86\.crl/);
  assert.match(revocation.observedValue, /OCSP: 証明書に URL なし（OCSP による確認は対象外）/);
  assert.match(revocation.evidence, /--phone-out は無効/);
  assert.match(revocation.evidence, /中間証明書の失効は確認していません/);
  assert.match(revocation.evidence, /OCSP の URL がないため、OCSP（stapling を含む）による確認は対象外です/);
  assert.doesNotMatch(revocation.evidence, /stapling の応答を返していません/, 'OCSP のない証明書で、直せない不備のように書かない');
  assert.doesNotMatch(revocation.evidence, /信頼チェーン/);
  assert.match(revocation.recommendation, /承認を得てから/);
});

test('バージョン：非推奨の版を提供していれば要確認。SSL は P1、TLS 1.0・1.1 は P2', () => {
  const tls10 = byId(evaluate(variant({ TLS1: ['LOW', 'offered (deprecated)'] })))['tls-protocols'];
  assert.equal(tls10.status, 'review');
  assert.equal(tls10.priority, 'P2');
  assert.match(tls10.evidence, /非推奨の TLS 1\.0 を提供しています/);
  assert.match(tls10.observedValue, /提供あり: TLS 1\.0、TLS 1\.2、TLS 1\.3/);

  const ssl3 = byId(evaluate(variant({ SSLv3: ['HIGH', 'offered'], TLS1_1: ['LOW', 'offered (deprecated)'] })))['tls-protocols'];
  assert.equal(ssl3.priority, 'P1', '最も高い優先度を代表にする');
  assert.match(ssl3.evidence, /SSL 3\.0/);
  assert.match(ssl3.evidence, /TLS 1\.1/);
});

test('バージョン：判定不能（WARN）や結果の欠落は未確認。非推奨の版が「ない」とは言わない', () => {
  const warn = byId(evaluate(variant({ TLS1_1: ['WARN', 'not tested due to lack of local support'] })))['tls-protocols'];
  assert.equal(warn.status, 'unverified');
  assert.match(warn.observedValue, /未確認: TLS 1\.1/);
  assert.match(warn.evidence, /TLS1_1: not tested due to lack of local support/);

  const missing = byId(evaluate(variant({ SSLv2: null })))['tls-protocols'];
  assert.equal(missing.status, 'unverified');
  assert.match(missing.evidence, /SSLv2: 結果なし/);
});

test('バージョン：「提供なしの可能性が高い」・TLS 1.3 なし・応答の異常は要確認。TLS 1.2 以上がなければ P1', () => {
  const likely = byId(evaluate(variant({ SSLv2: ['OK', 'likely not offered'] })))['tls-protocols'];
  assert.equal(likely.status, 'review');
  assert.equal(likely.priority, 'P3');
  assert.match(likely.observedValue, /提供なしの可能性が高い（確定せず）: SSL 2\.0/);

  const noTls13 = byId(evaluate(variant({ TLS1_3: ['LOW', 'not offered'] })))['tls-protocols'];
  assert.equal(noTls13.priority, 'P3');
  assert.match(noTls13.evidence, /TLS 1\.3 を提供していません/);

  const intolerant = byId(evaluate(variant({ TLS1_3: ['CRITICAL', 'connection failed rather than downgrading to TLSv1.2'] })))['tls-protocols'];
  assert.equal(intolerant.status, 'review');
  assert.match(intolerant.evidence, /TLS 1\.3 の応答に異常があります/);

  const none = byId(evaluate(variant({ TLS1_2: ['MEDIUM', 'not offered'], TLS1_3: ['LOW', 'not offered'] })))['tls-protocols'];
  assert.equal(none.priority, 'P1');
  assert.match(none.evidence, /TLS 1\.2・TLS 1\.3 のどちらも提供していません/);
});

test('暗号：弱い暗号の区分・3DES・前方秘匿性なしを優先度つきで要確認にし、区分の判定不能は未確認にする', () => {
  const low = byId(evaluate(entries(variantRows({ cipherlist_LOW: ['HIGH', 'offered'] }, [], CLEAN_CIPHER_ROWS))))['tls-cipher-suites'];
  assert.equal(low.status, 'review');
  assert.equal(low.priority, 'P1');
  assert.match(low.evidence, /64 ビット・DES・RC2・RC4 などの弱い暗号を提供しています/, '個別の一覧に現れなくても、区分の結果を残す');

  const tdes = byId(evaluate(entries(variantRows({ cipherlist_3DES_IDEA: ['MEDIUM', 'offered'] }, [
    ['cipher-tls1_2_xc012', 'MEDIUM', 'TLSv1.2   xc012   ECDHE-RSA-DES-CBC3-SHA            ECDH 253   3DES        168      TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA'],
  ], CLEAN_CIPHER_ROWS))))['tls-cipher-suites'];
  assert.equal(tdes.priority, 'P2');
  assert.match(tdes.observedValue, /3DES・IDEA 1 件/);
  assert.doesNotMatch(tdes.evidence, /3DES・IDEAを提供しています/, '個別の一覧で数えた区分は重ねない');

  const noFs = byId(evaluate(entries(variantRows({ FS: ['MEDIUM', 'No ciphers supporting Forward Secrecy offered'] }, [], CLEAN_CIPHER_ROWS))))['tls-cipher-suites'];
  assert.equal(noFs.priority, 'P2');
  assert.match(noFs.observedValue, /前方秘匿性: 提供なし/);

  const unknown = byId(evaluate(entries(variantRows({
    cipherlist_LOW: ['WARN', 'Cipher LOW (…) not supported by local OpenSSL (/opt/homebrew/opt/openssl@3/bin/openssl)'],
  }, [], CLEAN_CIPHER_ROWS))))['tls-cipher-suites'];
  assert.equal(unknown.status, 'unverified');
  assert.match(unknown.evidence, /次の区分の提供の有無を確認できませんでした: 64 ビット/);

  const clean = byId(evaluate(entries(CLEAN_CIPHER_ROWS)))['tls-cipher-suites'];
  assert.equal(clean.status, 'observed');
  assert.match(clean.observedValue, /提供 17 件（TLSv1\.3 3、TLSv1\.2 14） ／ 弱い暗号 0 件 ／ 3DES・IDEA 0 件 ／ CBC（AEAD でない）0 件 ／ 静的 RSA 鍵交換 0 件/);
});

test('暗号の行：鍵交換が 1 語・2 語・EXPORT の強度・RFC 名なしを読み分け、形式外は読まない', () => {
  assert.deepEqual(parseCipherLine(required(REAL_ROWS.find(([id]): boolean => id === 'cipher-tls1_2_xc02f'), 'cipher-tls1_2_xc02f がありません')[2]), {
    protocol: 'TLSv1.2', hex: 'xc02f', openssl: 'ECDHE-RSA-AES128-GCM-SHA256', kx: 'ECDH 253', enc: 'AESGCM', bits: '128',
    rfc: 'TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256',
  });
  assert.deepEqual(parseCipherLine(required(REAL_ROWS.find(([id]): boolean => id === 'cipher-tls1_2_x9c'), 'cipher-tls1_2_x9c がありません')[2]), {
    protocol: 'TLSv1.2', hex: 'x9c', openssl: 'AES128-GCM-SHA256', kx: 'RSA', enc: 'AESGCM', bits: '128', rfc: 'TLS_RSA_WITH_AES_128_GCM_SHA256',
  });
  const exported = required(parseCipherLine(' TLSv1     x03     EXP-RC4-MD5                       RSA(512)   RC4         40,exp   TLS_RSA_EXPORT_WITH_RC4_40_MD5'), 'EXPORT の暗号行を読み取れませんでした');
  assert.equal(exported.bits, '40,exp');
  assert.equal(exported.kx, 'RSA(512)');
  const noRfc = required(parseCipherLine('TLSv1.2   xc02f   ECDHE-RSA-AES128-GCM-SHA256       ECDH 253   AESGCM      128'), 'RFC 名なしの暗号行を読み取れませんでした');
  assert.equal(noRfc.rfc, null);
  assert.equal(noRfc.kx, 'ECDH 253');
  for (const bad of ['', 'offered', 'TLSv1.2 notahex NAME', 'QUIC x1301 TLS_AES_128_GCM_SHA256']) assert.equal(parseCipherLine(bad), null, bad);

  const rsa = byId(evaluate(entries(variantRows({}, [
    ['cipher-tls1_2_x9c', 'OK', 'TLSv1.2   x9c     AES128-GCM-SHA256                 RSA        AESGCM      128'],
  ], CLEAN_CIPHER_ROWS))))['tls-cipher-suites'];
  assert.match(rsa.evidence, /静的 RSA 鍵交換（前方秘匿性なし）の暗号 1 件/, 'RFC 名がなくても鍵交換の欄から静的 RSA を数える');
});

test('走査の中断・完了の印の欠落：問題なしとは判定せず、見つかった問題は残す', () => {
  const interrupted = evaluate(entries([
    ['engine_problem', 'WARN', 'No engine or GOST support via engine with your /opt/homebrew/opt/openssl@3/bin/openssl'],
    ['scanProblem', 'FATAL', "Can't connect to '203.0.113.10:443' Make sure a firewall is not between you and your scanning target!"],
    ['scanTime', 'WARN', 'Scan interrupted'],
  ]));
  assert.ok(interrupted.every((c) => c.status === 'unverified'), JSON.stringify(interrupted.map((c) => [c.id, c.status])));
  assert.match(byId(interrupted)['tls-protocols'].evidence, /走査が完了していません（interrupted: Can't connect/);
  assert.equal(byId(interrupted)['tls-revocation'].result, 'not-checked');

  const unfinished = byId(evaluate(variant({ scanTime: null })));
  assert.equal(unfinished['tls-protocols'].status, 'unverified');
  assert.match(unfinished['tls-protocols'].evidence, /走査が完了していません（unknown/);
  assert.equal(unfinished['tls-cert-expiry'].status, 'unverified');
  assert.equal(unfinished['tls-cipher-suites'].status, 'review', '見つかった問題は未完了でも残す');
});

test('失効確認：CRL で「失効なし」は確認済み、「失効」は要確認（P1）、取得の失敗は未確認', () => {
  const ok = byId(evaluate(variant({}, [PHONE_OUT, ['cert_crlRevoked', 'OK', 'not revoked']])))['tls-revocation'];
  assert.equal(ok.status, 'observed');
  assert.equal(ok.result, 'not-revoked');
  assert.match(ok.observedValue, /^結果: 失効なし（確認済み・リーフのみ）（CRL）/);
  assert.match(ok.evidence, /testssl\.sh が CRL で照会し、リーフ証明書は失効していないと判定しました（走査時点）/);

  const revoked = byId(evaluate(variant({}, [PHONE_OUT, ['cert_crlRevoked', 'CRITICAL', 'revoked']])))['tls-revocation'];
  assert.equal(revoked.status, 'review');
  assert.equal(revoked.priority, 'P1');
  assert.equal(revoked.result, 'revoked');
  assert.equal(revoked.resultLabel, '失効あり');
  assert.match(revoked.recommendation, /再発行/);

  const failed = byId(evaluate(variant({}, [PHONE_OUT, ['cert_crlRevoked', 'WARN', 'CRL retrieval from http://crl.ca.example/86.crl failed']])))['tls-revocation'];
  assert.equal(failed.status, 'unverified');
  assert.equal(failed.result, 'check-failed');
  assert.equal(failed.resultLabel, '照会に失敗（未確認）');
  assert.match(failed.evidence, /CRL の照会に失敗しました（CRL retrieval from http:\/\/crl\.ca\.example\/86\.crl failed）/);
  assert.doesNotMatch(failed.evidence, /--phone-out は無効/, '照会を有効にした実行では、無効とは書かない');

  const mixed = byId(evaluate(variant({}, [PHONE_OUT, ['cert_crlRevoked', 'WARN', 'conversion of CRL to PEM format failed'], ['cert_crlRevoked', 'OK', 'not revoked']])))['tls-revocation'];
  assert.equal(mixed.status, 'observed');
  assert.match(mixed.observedValue, /^結果: 失効なし（確認済み・リーフのみ）（CRL）（一部照会失敗あり）/);
  assert.match(mixed.evidence, /testssl\.sh が CRL で照会し、リーフ証明書は失効していないと判定しました（走査時点）。 CRL の照会に失敗しました（conversion of CRL to PEM format failed）/);

  const proxy = byId(evaluate(variant({ cert_ocspURL: ['INFO', 'http://ocsp.ca.example'] }, [
    PHONE_OUT, ['cert_ocspRevoked', 'WARN', "Revocation not tested as openssl ocsp doesn't support a proxy"],
  ])))['tls-revocation'];
  assert.equal(proxy.result, 'check-failed');
  assert.equal(proxy.status, 'unverified');

  // 鮮度の条件未達で格下げされた失効なしは、見出し・根拠・resultLabel を未確認の形にする（F1）。
  const staleScan = byId(evaluate(variant({}, [PHONE_OUT, ['cert_crlRevoked', 'OK', 'not revoked']]),
    { scannedAt: new Date(NOW.getTime() - 8 * DAY_MS) }))['tls-revocation'];
  assert.equal(staleScan.status, 'unverified');
  assert.match(staleScan.observedValue, /結果: 未確認（鮮度・完全性の条件未達のため失効状態は判定しません）（CRL）/);
  assert.doesNotMatch(staleScan.observedValue, /失効なし（確認済み/);
  assert.doesNotMatch(staleScan.evidence, /失効していないと判定しました（走査時点）/);
  assert.match(staleScan.evidence, /失効していないという走査時点の結果でしたが、鮮度・完全性の条件未達のため現在の状態としては確認済みとしません/);
  assert.equal(staleScan.resultLabel, '失効なし（未確認）');
});

test('失効確認：外部へ照会しなくても、OCSP stapling の応答で「失効なし」を確認できる', () => {
  const stapled = byId(evaluate(variant({
    cert_ocspURL: ['INFO', 'http://ocsp.ca.example'],
    OCSP_stapling: ['OK', 'offered'],
  }, [['cert_ocspRevoked', 'OK', 'not revoked']])))['tls-revocation'];
  assert.equal(stapled.status, 'observed');
  assert.equal(stapled.result, 'not-revoked');
  assert.match(stapled.observedValue, /結果: 失効なし（確認済み・リーフのみ）（OCSP stapling） ／ CRL 配布点: http:\/\/crl\.ca\.example\/86\.crl ／ OCSP: http:\/\/ocsp\.ca\.example ／ OCSP stapling: あり/);
});

test('失効確認：配布先のない証明書・must-staple の不備は要確認（P2）。チェーン失敗と期限切れは照会されない理由を書く', () => {
  const noInfo = byId(evaluate(variant({ cert_crlDistributionPoints: ['INFO', '--'] }, [['cert_revocation', 'HIGH', 'Neither CRL nor OCSP URI provided']])))['tls-revocation'];
  assert.equal(noInfo.status, 'review');
  assert.equal(noInfo.priority, 'P2');
  assert.equal(noInfo.result, 'no-revocation-info');
  assert.match(noInfo.observedValue, /CRL 配布点: 証明書になし/);

  const mustStaple = byId(evaluate(variant({ cert_mustStapleExtension: ['HIGH', 'extension detected but no OCSP stapling provided'] })))['tls-revocation'];
  assert.equal(mustStaple.status, 'review');
  assert.equal(mustStaple.priority, 'P2');
  assert.match(mustStaple.evidence, /OCSP stapling を必須としていますが/);

  const brokenChain = byId(evaluate(variant({ cert_chain_of_trust: ['CRITICAL', 'failed (chain incomplete).'] }, [PHONE_OUT])));
  assert.equal(brokenChain['tls-cert-chain'].status, 'review');
  assert.equal(brokenChain['tls-cert-chain'].priority, 'P1');
  assert.equal(brokenChain['tls-revocation'].status, 'unverified');
  assert.match(brokenChain['tls-revocation'].evidence, /すべての信頼ストアで信頼チェーンの検証に失敗したため/);

  // 一部のストアだけの失敗・順序の問題では testssl は照会する（GOOD_CA_BUNDLE が決まる）。照会を省いたとは書かない。
  const partialChain = byId(evaluate(variant({
    cert_chain_of_trust: ['CRITICAL', 'Some certificate trust checks failed -> Java (unable to get local issuer certificate)  , OK -> Mozilla Microsoft Linux Apple'],
  }, [PHONE_OUT, ['cert_crlRevoked', 'WARN', 'CRL retrieval from http://crl.ca.example/86.crl failed']])))['tls-revocation'];
  assert.match(partialChain.evidence, /CRL の照会に失敗しました/);
  assert.doesNotMatch(partialChain.evidence, /信頼チェーンの検証に失敗したため/);
  const ordering = byId(evaluate(variant({ certs_list_ordering_problem: ['LOW', 'yes'] })));
  assert.equal(ordering['tls-cert-chain'].status, 'review');
  assert.doesNotMatch(ordering['tls-revocation'].evidence, /信頼チェーン/);

  const noStapling = byId(evaluate(variant({ cert_ocspURL: ['INFO', 'http://ocsp.ca.example'], OCSP_stapling: ['LOW', 'not offered'] })))['tls-revocation'];
  assert.match(noStapling.evidence, /サーバーは OCSP stapling の応答を返していません/, 'OCSP のある証明書では stapling の不在を書く');

  const expired = byId(evaluate(entries(REAL_ROWS), { now: new Date('2027-03-03T00:00:00Z'), scannedAt: new Date('2027-03-03T00:00:00Z') }))['tls-revocation'];
  assert.match(expired.evidence, /期限切れの証明書は testssl の失効照会の対象外です/);
});

// 保存 CRL（オフライン）の統合。本物の verifyCrlRevocation の結果に provenance を付けた証跡を渡す（擬似の検証器は使わない）。
const OFFLINE_CERT = { serialNumber: '1001', issuerName: 'CN=Test CA,O=Example' };
function offlineResult(kind: string, nowMs: number = NOW.getTime()) {
  const iso = (ms: number): string => new Date(ms).toISOString();
  const base = {
    issuerName: OFFLINE_CERT.issuerName,
    thisUpdate: iso(nowMs - 3_600_000),
    nextUpdate: iso(nowMs + DAY_MS),
    revokedEntries: [{ serialNumber: '9999' }],
    signatureVerified: true,
    completeScope: true,
  };
  const crl = kind === 'revoked' ? { ...base, revokedEntries: [{ serialNumber: '1001', revocationDate: iso(nowMs - 7_200_000) }] }
    : kind === 'expired' ? { ...base, nextUpdate: iso(nowMs) }
      : base;
  const result = verifyCrlRevocation(OFFLINE_CERT, crl, new Date(nowMs));
  assert.equal(result.status, kind === 'revoked' ? 'revoked' : kind === 'good' ? 'good' : 'unknown');
  return Object.freeze({
    ...result,
    crlSha256: 'c'.repeat(64),
    rootsSha256: 'd'.repeat(64),
    verifier: 'verify-crl-offline (test double)',
  });
}
const offlineRevocationOf = (rowsOptions: AssessTestsslOptions): DetailCheck => byId(evaluate(entries(REAL_ROWS), rowsOptions))['tls-revocation'];

test('保存CRL（オフライン）：検証済みの good は照会なしでも確認済みにし、hash と検証器を残す', () => {
  const check = offlineRevocationOf({ offlineCrl: offlineResult('good') });
  assert.equal(check.status, 'observed');
  assert.equal(check.result, 'not-revoked');
  assert.equal(check.resultLabel, '失効なし（確認済み）');
  assert.equal(check.scoreable, false);
  assert.match(check.observedValue, /保存CRL（オフライン）: 掲載なし（検証済みCRL）/);
  assert.ok(check.observedValue.includes(`CRL SHA-256 ${'c'.repeat(64)}`));
  assert.match(check.observedValue, /thisUpdate 2026-12-12T11:00:00\.000Z ／ nextUpdate 2026-12-13T12:00:00\.000Z/);
  assert.match(check.evidence, /署名検証済みで有効期間内の保存CRLに対象サーバー証明書の掲載がなく、失効していないと判定しました/);
  assert.ok(check.evidence.includes('verify-crl-offline (test double)'));
  assert.ok(check.evidence.includes(`ルート SHA-256 ${'d'.repeat(64)}`));
  // 証跡なしでは従来どおり未照会（未確認）。
  assert.equal(offlineRevocationOf({}).status, 'unverified');
});

test('保存CRL（オフライン）：失効は testssl の not-revoked（good）より優先して要確認（P1）にし、testssl の失効も消さない', () => {
  const offlineWins = byId(evaluate(variant({}, [PHONE_OUT, ['cert_crlRevoked', 'OK', 'not revoked']]),
    { offlineCrl: offlineResult('revoked') }))['tls-revocation'];
  assert.equal(offlineWins.status, 'review');
  assert.equal(offlineWins.priority, 'P1');
  assert.equal(offlineWins.result, 'revoked');
  assert.match(offlineWins.evidence, /保存CRL（オフライン）で失効が確認されました/);

  const testsslWins = byId(evaluate(variant({}, [PHONE_OUT, ['cert_crlRevoked', 'CRITICAL', 'revoked']]),
    { offlineCrl: offlineResult('good') }))['tls-revocation'];
  assert.equal(testsslWins.status, 'review');
  assert.equal(testsslWins.priority, 'P1');
  assert.equal(testsslWins.result, 'revoked');
  // 失効で使われなかった good は「失効なし」と表示しない（F2）。
  assert.match(testsslWins.observedValue, /保存CRL（オフライン）: 証跡あり（この判定では未使用）/);
});

test('保存CRL（オフライン）：unknown は stapling の確認済みを変えず理由だけを足し、古い走査では確認済みにしない', () => {
  const stapled = byId(evaluate(variant({
    cert_ocspURL: ['INFO', 'http://ocsp.ca.example'],
    OCSP_stapling: ['OK', 'offered'],
  }, [['cert_ocspRevoked', 'OK', 'not revoked']]), { offlineCrl: offlineResult('expired') }))['tls-revocation'];
  assert.equal(stapled.status, 'observed');
  assert.equal(stapled.result, 'not-revoked');
  assert.match(stapled.evidence, /testssl\.sh が OCSP stapling 応答の署名・対象・有効期間を確認し、リーフ証明書は失効していないと判定しました（走査時点）/);
  assert.match(stapled.evidence, /保存CRL（オフライン）: expired/);

  const stale = offlineRevocationOf({ offlineCrl: offlineResult('good'), scannedAt: new Date(NOW.getTime() - 8 * DAY_MS) });
  assert.equal(stale.status, 'unverified', '走査の鮮度の条件は保存CRLの証跡より優先する');
  assert.match(stale.evidence, /鮮度の条件を満たしません/);
  // 格下げに合わせて見出しと根拠の断定・resultLabel を未確認の形にする（F1）。
  assert.match(stale.observedValue, /結果: 未確認（鮮度・完全性の条件未達のため失効状態は判定しません）/);
  assert.doesNotMatch(stale.observedValue, /失効なし（確認済み/);
  assert.doesNotMatch(stale.evidence, /失効していないと判定しました。中間証明書は対象外です/);
  assert.match(stale.evidence, /現在の状態としては確認済みとしません/);
  assert.equal(stale.resultLabel, '失効なし（未確認）');

  const broken = offlineRevocationOf({ offlineCrl: '判読できない証跡' });
  assert.equal(broken.status, 'unverified');
  assert.equal(broken.result, 'not-checked');
  assert.match(broken.evidence, /保存CRL（オフライン）: evidence-missing/);
});

test('保存CRL（オフライン）：must-staple の不備と配布先のない証明書では good を確認済みにしない', () => {
  const mustStaple = byId(evaluate(variant({
    cert_mustStapleExtension: ['HIGH', 'extension detected but no OCSP stapling provided'],
  }), { offlineCrl: offlineResult('good') }))['tls-revocation'];
  assert.equal(mustStaple.status, 'review');
  assert.equal(mustStaple.priority, 'P2');
  assert.equal(mustStaple.result, 'not-revoked');
  // 要確認の理由を観測値の見出しにも付ける（F5）。
  assert.match(mustStaple.observedValue, /要確認: OCSP stapling 必須だが応答なし/);

  const noInfo = byId(evaluate(variant({ cert_crlDistributionPoints: ['INFO', '--'] }, [['cert_revocation', 'HIGH', 'Neither CRL nor OCSP URI provided']]),
    { offlineCrl: offlineResult('good') }))['tls-revocation'];
  assert.equal(noInfo.status, 'review');
  assert.equal(noInfo.priority, 'P2');
  assert.equal(noInfo.result, 'no-revocation-info');
  assert.match(noInfo.evidence, /配布先のない証明書には使いません/);
  // 使われなかった good は「失効なし」と表示しない（F2）。
  assert.match(noInfo.observedValue, /保存CRL（オフライン）: 証跡あり（この判定では未使用）/);
});

test('保存CRL（オフライン）：期限切れのリーフでは good でも未確認にする', () => {
  const later = new Date('2027-03-03T00:00:00Z');
  const check = byId(evaluate(entries(REAL_ROWS), {
    now: later, scannedAt: later, offlineCrl: offlineResult('good', later.getTime()),
  }))['tls-revocation'];
  assert.equal(check.status, 'unverified');
  assert.equal(check.result, 'not-checked');
  assert.match(check.evidence, /期限切れの証明書は保存CRL（オフライン）でも失効なしとは判定しません/);
  // 使われなかった good は「失効なし」と表示しない（F2）。
  assert.match(check.observedValue, /保存CRL（オフライン）: 証跡あり（この判定では未使用）/);
  assert.doesNotMatch(check.observedValue, /保存CRL（オフライン）: 失効なし/);
});

test('保存CRL（オフライン）：証跡を渡さない出力は従来と同一で、複数証明書では証明書ごとの証跡を統合する', () => {
  const rows = entries(REAL_ROWS);
  const options = { host: HOST, now: NOW, version: 'testssl.sh 3.3dev' };
  assert.deepEqual(evaluateTestsslTls(rows, { ...options, offlineCrl: null }), evaluateTestsslTls(rows, options));

  const baseRows = variantRows({}, [PHONE_OUT, ['cert_crlRevoked', 'OK', 'not revoked']]);
  const suffixed: TestsslRow[] = baseRows.filter(([id]): boolean => CERT_ROW.test(id)).map(([id, severity, finding]): TestsslRow => [`${id} <hostCert#2>`, severity, finding]);
  const multi = byId(evaluate(entries([...baseRows, ...suffixed]), {
    offlineCrl: [offlineResult('good'), offlineResult('revoked')],
  }))['tls-revocation'];
  assert.equal(multi.status, 'review');
  assert.equal(multi.priority, 'P1');
  assert.equal(multi.result, 'revoked');
  assert.match(multi.evidence, /証明書 #2: 保存CRL（オフライン）で失効が確認されました/);
  assert.match(multi.evidence, /証明書 #1: 署名検証済みで有効期間内の保存CRLに対象サーバー証明書の掲載がなく、失効していないと判定しました/);
});

test('証明書チェーン：一部の信頼ストアでの失敗は P2、自己署名は P1、結果がなければ未確認', () => {
  const partial = byId(evaluate(variant({
    cert_chain_of_trust: ['CRITICAL', 'Some certificate trust checks failed -> Java (unable to get local issuer certificate)  , OK -> Mozilla Microsoft Linux Apple'],
  })))['tls-cert-chain'];
  assert.equal(partial.status, 'review');
  assert.equal(partial.priority, 'P2');
  assert.match(partial.observedValue, /検証: 一部の信頼ストアで失敗/);

  const selfSigned = byId(evaluate(variant({ cert_chain_of_trust: ['CRITICAL', 'failed (self signed).'], cert_caIssuers: ['CRITICAL', 'selfsigned'] })))['tls-cert-chain'];
  assert.equal(selfSigned.priority, 'P1');
  assert.match(selfSigned.evidence, /自己署名の証明書です/);

  const missing = byId(evaluate(variant({ cert_chain_of_trust: null })))['tls-cert-chain'];
  assert.equal(missing.status, 'unverified');
  assert.match(missing.observedValue, /検証: 未確認/);
});

test('有効期間：期限切れ・開始前は P1、30 日未満は P2、60 日未満は P3。中間証明書も同じ基準で見る', () => {
  const at = (iso: string): DetailCheck => {
    const now = new Date(iso);
    return byId(evaluate(entries(REAL_ROWS), { now, scannedAt: now }))['tls-cert-expiry'];
  };
  const expired = at('2027-03-03T00:00:00Z');
  assert.equal(expired.status, 'review');
  assert.equal(expired.priority, 'P1');
  assert.match(expired.evidence, /サーバー証明書は期限切れです/);
  assert.equal(at('2027-02-15T00:00:00Z').priority, 'P2');
  assert.match(at('2027-02-15T00:00:00Z').evidence, /残り 15 日です（30 日未満）/);
  assert.equal(at('2027-01-20T00:00:00Z').priority, 'P3');
  assert.match(at('2027-01-20T00:00:00Z').evidence, /残り 41 日です（60 日未満）/);
  assert.equal(at('2026-12-31T00:09:00Z').status, 'observed', '残りちょうど 61 日は問題なし');
  const early = at('2026-12-01T00:00:00Z');
  assert.equal(early.priority, 'P1');
  assert.match(early.evidence, /有効期間の開始前です（開始 2026-12-02 00:09 UTC）/);

  const intermediate = byId(evaluate(variant({ 'intermediate_cert_notAfter <#1>': ['CRITICAL', '2026-12-01 00:00'] })))['tls-cert-expiry'];
  assert.equal(intermediate.priority, 'P1');
  assert.match(intermediate.evidence, /中間証明書 #1は期限切れです/);

  const unreadable = byId(evaluate(variant({ cert_notAfter: ['OK', 'Mar  2 00:09:20 2027 GMT'] })))['tls-cert-expiry'];
  assert.equal(unreadable.status, 'unverified');
  assert.match(unreadable.evidence, /サーバー証明書の有効期限を読み取れませんでした/);
});

test('日付：testssl の UTC 表記を実行環境の時差に関係なく読み、存在しない日付は読まない', () => {
  const previous: string | undefined = process.env['TZ'];
  try {
    for (const zone of ['Asia/Tokyo', 'America/Los_Angeles', 'UTC']) {
      process.env['TZ'] = zone;
      assert.equal(required(parseTestsslDate('2027-03-02 00:09'), 'testssl の日付を読み取れませんでした').getTime(), Date.UTC(2027, 2, 2, 0, 9), zone);
    }
  } finally {
    if (previous === undefined) delete process.env['TZ'];
    else process.env['TZ'] = previous;
  }
  for (const bad of ['2027-02-30 00:00', '2027-03-02T00:09', '2027-03-02 24:00', '', null, '--']) assert.equal(parseTestsslDate(bad), null, String(bad));
});

test('ホスト名：不一致は P1、CN だけの一致は P2、IP 指定の実行は未確認、別のホストの出力は全項目を未確認にする', () => {
  const mismatch = byId(evaluate(variant({ cert_trust: ['HIGH', 'certificate does not match supplied URI (same w/o SNI)'] })))['tls-cert-hostname'];
  assert.equal(mismatch.status, 'review');
  assert.equal(mismatch.priority, 'P1');

  const cnOnly = byId(evaluate(variant({ cert_trust: ['HIGH', 'via CN only'] })))['tls-cert-hostname'];
  assert.equal(cnOnly.priority, 'P2');

  const ipRun = byId(evaluateTestsslTls(entries(variantRows({}, [['cmdline_ip-target', 'WARN', 'Target is not a server name: results may be completely wrong, at minimum trust may show false results.']]), '203.0.113.10/203.0.113.10'), { now: NOW }));
  assert.equal(ipRun['tls-cert-hostname'].status, 'unverified');
  assert.match(ipRun['tls-cert-hostname'].evidence, /IP アドレスのため/);

  const other = evaluate(entries(REAL_ROWS, 'other.example/203.0.113.10'));
  assert.ok(other.every((c) => c.status === 'unverified' && c.observedValue === '判定できません'));
  assert.match(required(other[0], 'other の先頭チェックがありません').evidence, /testssl の結果の対象（other\.example）が診断対象（owner\.example）と一致しません/);
  assert.equal(required(evaluate(entries(REAL_ROWS), { host: 'OWNER.EXAMPLE.' })[0], 'OWNER.EXAMPLE. の先頭チェックがありません').status, 'observed', '大文字・末尾の点は同じホストとして扱う');
});

test('複数のサーバー証明書：どれか一つが失効していれば全体を失効（P1）とし、証明書ごとの値を残す', () => {
  const certRows = REAL_ROWS.filter(([id]) => CERT_ROW.test(id));
  const otherRows = REAL_ROWS.filter(([id]) => !CERT_ROW.test(id));
  const suffixed = (n: number): TestsslRow[] => certRows.map(([id, severity, finding]): TestsslRow => [`${id} <hostCert#${String(n)}>`, severity, finding]);
  const checks = byId(evaluate(entries([
    ...otherRows, ...suffixed(1), ...suffixed(2),
    ['pwnedkeys <hostCert#1>', 'OK', 'not in database'],
    ['cert_crlRevoked <hostCert#1>', 'OK', 'not revoked'],
    ['cert_crlRevoked <hostCert#2>', 'CRITICAL', 'revoked'],
  ])));
  const revocation = checks['tls-revocation'];
  assert.equal(revocation.status, 'review');
  assert.equal(revocation.priority, 'P1');
  assert.equal(revocation.result, 'revoked');
  assert.match(revocation.observedValue, /証明書 #1: 結果: 失効なし（確認済み・リーフのみ）（CRL）.* ／ 証明書 #2: 結果: 失効あり（CRL）/);
  assert.equal(checks['tls-cert-hostname'].status, 'observed');
  assert.match(checks['tls-cert-hostname'].observedValue, /証明書 #1: .*証明書 #2: /);
});

test('失効なし（要確認）の鮮度・完全性の格下げ：見出し・断定・resultLabelを未確認にする（W3-348残件）', () => {
  const mustStaple: TestsslRowChanges = { cert_mustStapleExtension: ['HIGH', 'extension detected but no OCSP stapling provided'] };
  const notRevokedRows: readonly TestsslRow[] = [PHONE_OUT, ['cert_crlRevoked', 'OK', 'not revoked']];
  const staleAt = new Date(NOW.getTime() - 8 * DAY_MS);

  // 古い走査：must-staple の要確認（P2）は残すが、「確認済み」の見出し・断定・resultLabelは未確認にする。
  const stale = byId(evaluate(variant(mustStaple, notRevokedRows), { scannedAt: staleAt }))['tls-revocation'];
  assert.equal(stale.status, 'review');
  assert.equal(stale.priority, 'P2');
  assert.equal(stale.result, 'not-revoked');
  assert.equal(stale.resultLabel, '失効なし（未確認）');
  assert.match(stale.observedValue, /結果: 未確認（鮮度・完全性の条件未達のため失効状態は判定しません）（CRL）/);
  assert.match(stale.observedValue, /要確認: OCSP stapling 必須だが応答なし/);
  assert.doesNotMatch(stale.observedValue, /失効なし（確認済み/);
  assert.doesNotMatch(stale.evidence, /失効していないと判定しました（走査時点）/);
  assert.match(stale.evidence, /失効していないという走査時点の結果でしたが、鮮度・完全性の条件未達のため現在の状態としては確認済みとしません/);
  assert.match(stale.evidence, /鮮度の条件を満たしません/);

  // 走査の未完了も同じ扱いにする。
  const incomplete = byId(evaluate(variant({ ...mustStaple, scanTime: null }, notRevokedRows)))['tls-revocation'];
  assert.equal(incomplete.status, 'review');
  assert.equal(incomplete.result, 'not-revoked');
  assert.equal(incomplete.resultLabel, '失効なし（未確認）');
  assert.doesNotMatch(incomplete.observedValue, /失効なし（確認済み/);
  assert.doesNotMatch(incomplete.evidence, /失効していないと判定しました（走査時点）/);
  assert.match(incomplete.evidence, /走査が完了していません/);

  // 複数証明書の混在（1件目は must-staple の要確認、2件目は確認済み）でも、古い走査では両方の見出しを書き換える。
  const cleanSecond: TestsslRow[] = variantRows({}, notRevokedRows)
    .filter(([id]): boolean => CERT_ROW.test(id))
    .map(([id, severity, finding]): TestsslRow => [`${id} <hostCert#2>`, severity, finding]);
  const mixed = byId(evaluate(entries([...variantRows(mustStaple, notRevokedRows), ...cleanSecond]),
    { scannedAt: staleAt }))['tls-revocation'];
  assert.equal(mixed.status, 'review');
  assert.equal(mixed.priority, 'P2');
  assert.equal(mixed.result, 'not-revoked');
  assert.equal(mixed.resultLabel, '失効なし（未確認）');
  assert.doesNotMatch(mixed.observedValue, /失効なし（確認済み/);
  assert.equal(required(mixed.observedValue.match(/未確認（鮮度・完全性の条件未達のため失効状態は判定しません）/g), '未確認の見出しの一致がありません').length, 2);
  assert.doesNotMatch(mixed.evidence, /失効していないと判定しました（走査時点）/);

  // 対照：新しい走査の must-staple の要確認は、失効なし（確認済み）のまま据え置く（F5）。
  const fresh = byId(evaluate(variant(mustStaple, notRevokedRows)))['tls-revocation'];
  assert.equal(fresh.status, 'review');
  assert.equal(fresh.priority, 'P2');
  assert.equal(fresh.resultLabel, '失効なし（確認済み）');
  assert.match(fresh.observedValue, /結果: 失効なし（確認済み・リーフのみ）（CRL）/);
  assert.match(fresh.observedValue, /要確認: OCSP stapling 必須だが応答なし/);
  assert.match(fresh.evidence, /失効していないと判定しました（走査時点）/);
});

test('保存CRL証跡の断定文：格下げ時は条件付きにし、未使用時は断定しない（W3-348残件）', () => {
  // 適用された good でも、走査の鮮度で格下げされた行では検証器の断定文を残さない。
  const stale = offlineRevocationOf({ offlineCrl: offlineResult('good'), scannedAt: new Date(NOW.getTime() - 8 * DAY_MS) });
  assert.equal(stale.status, 'unverified');
  assert.doesNotMatch(stale.evidence, /掲載されていないため失効なしと判定しました/);
  assert.match(stale.evidence, /は掲載されていないという結果でしたが、鮮度・完全性の条件未達のため現在の状態としては確認済みとしません/);

  // testssl の失効で使われなかった good の断定文は、根拠に残さない。
  const conflict = byId(evaluate(variant({}, [PHONE_OUT, ['cert_crlRevoked', 'CRITICAL', 'revoked']]),
    { offlineCrl: offlineResult('good') }))['tls-revocation'];
  assert.equal(conflict.result, 'revoked');
  assert.doesNotMatch(conflict.evidence, /掲載されていないため失効なしと判定しました/);

  // 期限切れと配布先なしでは、使わなかった good を「未使用」と示して断定節を落とす。
  const later = new Date('2027-03-03T00:00:00Z');
  const expired = byId(evaluate(entries(REAL_ROWS), {
    now: later, scannedAt: later, offlineCrl: offlineResult('good', later.getTime()),
  }))['tls-revocation'];
  assert.match(expired.evidence, /保存CRL証跡（この判定では未使用）: .*には掲載されていませんでした/);
  assert.doesNotMatch(expired.evidence, /掲載されていないため失効なしと判定しました/);

  const noInfo = byId(evaluate(variant({ cert_crlDistributionPoints: ['INFO', '--'] }, [['cert_revocation', 'HIGH', 'Neither CRL nor OCSP URI provided']]),
    { offlineCrl: offlineResult('good') }))['tls-revocation'];
  assert.equal(noInfo.result, 'no-revocation-info');
  assert.match(noInfo.evidence, /保存CRL証跡（この判定では未使用）: .*には掲載されていませんでした/);
  assert.doesNotMatch(noInfo.evidence, /掲載されていないため失効なしと判定しました/);
});

test('複数の接続先（IP）：二つ目の接続先の非推奨の版を見落とさない。完了の印は最後の IP にだけ付く', () => {
  // testssl は IP ごとに同じ項目を出し、完了の印（scanTime）は実行の最後に 1 件だけ（最後の IP の項目として）出す。
  const checks = byId(evaluate([
    ...entries(variantRows({ scanTime: null })),
    ...entries(variantRows({ TLS1: ['LOW', 'offered (deprecated)'] }), `${HOST}/203.0.113.11`).filter((e) => e.ip !== '/'),
  ]));
  const protocols = checks['tls-protocols'];
  assert.equal(protocols.status, 'review');
  assert.equal(protocols.priority, 'P2');
  assert.match(protocols.observedValue, /^203\.0\.113\.10:443: 提供あり: TLS 1\.2、TLS 1\.3 .* ／ 203\.0\.113\.11:443: 提供あり: TLS 1\.0、TLS 1\.2、TLS 1\.3/);
  assert.match(protocols.evidence, /203\.0\.113\.11:443: 非推奨の TLS 1\.0 を提供しています/);
  assert.equal(checks['tls-cert-chain'].status, 'observed', '完了の印のない最初の IP も、走査の未完了として扱わない');
  assert.match(checks['tls-cert-chain'].observedValue, /^203\.0\.113\.10:443: 検証: 成功.* ／ 203\.0\.113\.11:443: 検証: 成功/);
});

test('入力の不備：配列でない・pretty 形式・空・不正な項目・古い結果は、問題なしと判定しない', () => {
  const invalidCases: readonly (readonly [unknown, RegExp])[] = [
    [null, /フラット配列ではありません/],
    [{ id: 'TLS1_2' }, /フラット配列ではありません/],
    [{ scanResult: [] }, /--jsonfile-pretty 形式には対応していません/],
  ];
  for (const [raw, pattern] of invalidCases) {
    const checks = evaluate(raw);
    assert.ok(checks.every((c) => c.status === 'unverified'), String(pattern));
    assert.match(required(checks[0], '不正な入力の先頭チェックがありません').evidence, pattern);
    assert.equal(byId(checks)['tls-revocation'].result, 'not-checked');
  }
  const empty = evaluate([]);
  assert.ok(empty.every((c) => c.status === 'unverified'));
  assert.match(required(empty[0], '空入力の先頭チェックがありません').evidence, /走査が完了していません（empty/);

  const malformed = byId(evaluate([...entries(REAL_ROWS), null, { id: 5 }, { id: 'TLS1', finding: 7 }]));
  assert.equal(malformed['tls-protocols'].status, 'unverified');
  assert.match(malformed['tls-protocols'].evidence, /不正な結果項目 3 件を除外しました/);
  assert.equal(malformed['tls-cipher-suites'].status, 'review');

  const stale = byId(evaluate(entries(REAL_ROWS), { scannedAt: new Date(NOW.getTime() - TLS_DETAIL_MAX_AGE_MS - DAY_MS) }));
  assert.equal(stale['tls-cert-chain'].status, 'unverified');
  assert.match(stale['tls-cert-chain'].evidence, /8 日前のもので、鮮度の条件を満たしません/);
  const future = byId(evaluate(entries(REAL_ROWS), { scannedAt: new Date(NOW.getTime() + DAY_MS) }));
  assert.equal(future['tls-cert-chain'].status, 'unverified');

  assert.throws(() => assessTestssl([], { now: new Date('invalid') }), TypeError);
  assert.ok(tlsDetailChecks(undefined).every((c) => c.status === 'unverified'));

  const unreadable = evaluate(null, { inputError: '出力ファイルなし' });
  assert.ok(unreadable.every((c) => c.status === 'unverified'));
  assert.match(required(unreadable[0], '読めない出力の先頭チェックがありません').evidence, /testssl の出力を読めませんでした（出力ファイルなし）/);

  const notRun = tlsDetailChecks({ blocker: 'TLS の詳細診断（testssl.sh）は、この診断では実行していません。' });
  assert.deepEqual(notRun.map((c) => [c.id, c.status]), TLS_DETAIL_IDS.map((id) => [id, 'unverified']));
  assert.match(requiredStringField(required(notRun[0], '未実行時の先頭チェックがありません'), 'evidence'), /この診断では実行していません/);
});

test('Web 簡易診断のチェックに足しても、総合等級・採点の分母を変えず、id も重複しない', () => {
  const base = [
    { id: 'tls-certificate', category: 'tls', title: 'TLS 証明書', status: 'observed' },
    { id: 'tls-negotiated', category: 'tls', title: '選択された TLS', status: 'observed' },
    { id: 'https-redirect', category: 'https', title: 'HTTPS 転送', status: 'observed' },
    ...['hsts', 'csp', 'nosniff', 'referrer', 'frame'].map((id) => ({ id, category: 'headers', title: id, status: 'observed' })),
    // v3（R12-03）：混在コンテンツは必須分野のため、等級が出る形にそろえる。
    { id: 'mixed-content', category: 'mixed', title: '混在コンテンツ', status: 'observed' },
  ];
  const detail = evaluate(entries(REAL_ROWS));
  const report = { target: `https://${HOST}/`, observedAt: NOW.toISOString(), checks: [...base, ...detail] };
  const before = summarizeWebAudit({ checks: base });
  const after = summarizeWebAudit(report);
  assert.equal(new Set(report.checks.map((c) => c.id)).size, report.checks.length);
  assert.equal(after.grade, before.grade);
  assert.equal(after.score, before.score);
  assert.notEqual(after.grade, null, '未確認の失効確認で総合等級を保留にしない');
  const tls = required(after.categories.find((c): boolean => c.id === 'tls'), 'tls カテゴリがありません');
  assert.equal(tls.planned, 2);
  assert.equal(tls.complete, true);
  assert.equal(after.counts.unconfirmed, 1, '失効確認の未確認は件数に表れる');
  assert.equal(after.counts.review, 1, '暗号の要確認は件数に表れる');
  assert.equal(after.priorityCounts.P3, 1, '詳細項目は採点に入れないが、要確認（暗号）の明示優先度P3は改善推奨に数える');

  const html = renderAuditHtml(report);
  for (const check of detail) assert.ok(html.includes(check.title), check.title);
  assert.match(html, /未照会（未確認）|未確認/);
  const pdf = renderAuditPdf(report);
  assert.equal(Buffer.from(pdf).subarray(0, 8).toString('ascii'), '%PDF-1.7');
});

test('文言：見込み先向けの禁止語を含めない', () => {
  const PROHIBITED = ['脆弱性がある', '危険', '攻撃されやすい', '法令に適合', '安全を保証', '放置すると'];
  const scenarios = [
    entries(REAL_ROWS),
    variant({ SSLv3: ['HIGH', 'offered'], cipherlist_NULL: ['CRITICAL', 'offered'], cert_trust: ['HIGH', 'certificate does not match supplied URI'] }, [PHONE_OUT, ['cert_crlRevoked', 'CRITICAL', 'revoked']]),
    variant({ cert_crlDistributionPoints: ['INFO', '--'] }, [['cert_revocation', 'HIGH', 'Neither CRL nor OCSP URI provided']]),
    null,
  ];
  for (const scenario of scenarios) {
    for (const check of evaluate(scenario)) {
      const text = Object.values(check).filter((v) => typeof v === 'string').join('\n');
      for (const word of PROHIBITED) assert.ok(!text.includes(word), `${check.id}: ${word}`);
    }
  }
});

test('testssl の引数：runTls と同じ並び。--phone-out は明示した場合だけ付け、ホスト名以外は受け付けない', () => {
  const base = { script: '/tools/testssl.sh', openssl: '/opt/openssl', outputFile: '/run/testssl.json', host: 'Owner.Example' };
  assert.deepEqual(testsslArgs(base), [
    '/tools/testssl.sh', '--quiet', '--color', '0', '--warnings', 'batch', '--openssl', '/opt/openssl', '--jsonfile', '/run/testssl.json', 'owner.example:443',
  ]);
  const opted = testsslArgs({ ...base, phoneOut: true });
  assert.equal(opted.filter((a) => a === '--phone-out').length, 1);
  for (const host of ['https://owner.example/', 'owner.example:8443', '203.0.113.10', 'localhost', '-owner.example', '']) {
    assert.throws(() => testsslArgs({ ...base, host }), /ホスト名だけ/, host);
  }
  assert.throws(() => testsslArgs({ ...base, phoneOut: 'yes' }), /phoneOut/);
  assert.throws(() => testsslArgs({ ...base, outputFile: '' }), /outputFile/);
});
