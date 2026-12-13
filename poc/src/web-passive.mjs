import { createHash } from 'node:crypto';
import { Resolver } from 'node:dns/promises';
import { request as requestHttp } from 'node:http';
import { request as requestHttps } from 'node:https';
import { BlockList, isIPv4 } from 'node:net';
import { checkServerIdentity, connect as connectTls } from 'node:tls';
import { RESPONSE_HEADER_NAMES } from './detect/fingerprints.mjs';
import { evaluateCert, evaluateHttpsRedirect } from './evaluate.mjs';
import { DETAILED_RESPONSE_HEADERS } from './web-detailed-response.mjs';
import { offlineReplayView } from './web-score.mjs';

const TARGET_SYNTAX = /^https:\/\/([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+)(?::443)?\/?$/i;
const DNS_TIMEOUT_MS = 2_500;
const REQUEST_TIMEOUT_MS = 5_000;
const REDIRECT_TIMEOUT_MS = 3_000;
const MAX_HTML_BYTES = 512 * 1024;
const SCRIPT_BYTES = 128 * 1024;
const SCRIPT_TOTAL_MS = 3_000;
const SCRIPT_REQUEST_MS = 1_200;
const SCRIPT_REQUESTS = 8;
const SCRIPT_PATH = /^(?:\/[a-z0-9_-][a-z0-9._-]*)*\/[a-z0-9_-][a-z0-9._-]*\.(?:m?js)$/i;
const SCRIPT_QUERY = /^\?ver=[0-9][a-z0-9._-]{0,39}$/i;
const SCRIPT_TYPE = /^(?:application|text)\/(?:x-)?(?:javascript|ecmascript)$/i;
const SAME_SITE_VALUES = new Set(['strict', 'lax', 'none']);
const CERTIFICATE_FAILURES = new Map([
  ['CERT_HAS_EXPIRED', '証明書の期限切れ'],
  ['CERT_NOT_YET_VALID', '証明書の有効開始日時前'],
  ['ERR_TLS_CERT_ALTNAME_INVALID', '証明書名と登録ホスト名の不一致'],
  ['DEPTH_ZERO_SELF_SIGNED_CERT', '自己署名証明書を信頼できません'],
  ['SELF_SIGNED_CERT_IN_CHAIN', '自己署名を含むチェーンを信頼できません'],
  ['UNABLE_TO_VERIFY_LEAF_SIGNATURE', '証明書チェーンを検証できません'],
  ['UNABLE_TO_GET_ISSUER_CERT_LOCALLY', '発行元を信頼できません'],
]);
const VALID_PROTOCOLS = new Set(['SSLv3', 'TLSv1', 'TLSv1.1', 'TLSv1.2', 'TLSv1.3']);
const CIPHER_NAME = /^[A-Z0-9][A-Z0-9_-]{0,95}$/;
const NONPUBLIC = new BlockList();
// Exclude whole special-use blocks, including globally reachable protocol exceptions.
for (const [address, mask] of [
  ['0.0.0.0', 8], ['10.0.0.0', 8], ['100.64.0.0', 10], ['127.0.0.0', 8],
  ['169.254.0.0', 16], ['172.16.0.0', 12], ['192.0.0.0', 24], ['192.0.2.0', 24],
  ['192.88.99.0', 24], ['192.168.0.0', 16], ['198.18.0.0', 15],
  ['198.51.100.0', 24], ['203.0.113.0', 24], ['224.0.0.0', 3],
]) {
  NONPUBLIC.addSubnet(address, mask, 'ipv4');
}

export class PassiveAuditError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'PassiveAuditError';
    this.code = code;
  }
}

export function parsePublicAuditTarget(raw) {
  const match = typeof raw === 'string' && raw.length <= 270 && TARGET_SYNTAX.exec(raw);
  if (!match || match[0] !== raw) {
    throw new PassiveAuditError('invalid-target', '公開 HTTPS のルート URL を入力してください。');
  }
  const host = match[1].toLowerCase();
  // WHATWG rewrites numeric hosts (including octal/hex spellings) into IP literals.
  if (host.length > 253 || !/[a-z]/i.test(host.split('.').at(-1)) || isIPv4(host)) {
    throw new PassiveAuditError('invalid-target', 'ホスト名を指定してください。');
  }
  let canonical;
  try {
    canonical = new URL(`https://${host}/`).hostname;
  } catch {
    throw new PassiveAuditError('invalid-target', '有効なホスト名を指定してください。');
  }
  if (canonical !== host) throw new PassiveAuditError('invalid-target', '有効なホスト名を指定してください。');
  return `https://${host}/`;
}

export function validatePassiveTarget(raw, allowedHosts = []) {
  const target = parsePublicAuditTarget(raw);
  if (!new Set(allowedHosts).has(new URL(target).hostname)) {
    throw new PassiveAuditError('host-not-allowed', '登録済みの診断対象を選択してください。');
  }
  return target;
}

async function resolvePublicAddress(host, makeResolver, dnsTimeoutMs) {
  const resolver = makeResolver();
  let timer;
  const deadline = new Promise((_resolve, reject) => {
    timer = setTimeout(() => {
      reject(new Error('DNS deadline reached.'));
      try { resolver.cancel(); } catch { /* The hard deadline still applies. */ }
    }, dnsTimeoutMs);
  });
  let addresses;
  try {
    addresses = await Promise.race([resolver.resolve4(host), deadline]);
  } catch {
    throw new PassiveAuditError('dns-unavailable', '公開 IPv4 アドレスを確認できませんでした。');
  } finally {
    clearTimeout(timer);
  }
  if (!Array.isArray(addresses) || !addresses.length
      || addresses.some((address) => !isIPv4(address) || NONPUBLIC.check(address, 'ipv4'))) {
    throw new PassiveAuditError('address-not-allowed', '対象の接続先は公開 IPv4 の条件を満たしません。');
  }
  return addresses[0];
}

const CERT_SIGNATURE_NAMES = new Map([
  ['2a864886f70d010104', 'RSA-MD5'],
  ['2a864886f70d010105', 'RSA-SHA1'],
  ['2a864886f70d01010a', 'RSA-PSS'],
  ['2a864886f70d01010b', 'RSA-SHA256'],
  ['2a864886f70d01010c', 'RSA-SHA384'],
  ['2a864886f70d01010d', 'RSA-SHA512'],
  ['2a8648ce3d0401', 'ECDSA-SHA1'],
  ['2a8648ce3d040302', 'ECDSA-SHA256'],
  ['2a8648ce3d040303', 'ECDSA-SHA384'],
  ['2a8648ce3d040304', 'ECDSA-SHA512'],
  ['2b6570', 'Ed25519'],
  ['2b6571', 'Ed448'],
]);

function derPart(bytes, offset, limit, tag) {
  if (offset + 2 > limit || bytes[offset] !== tag) return null;
  let start = offset + 2;
  let length = bytes[offset + 1];
  if (length > 127) {
    const octets = length & 127;
    if (octets < 1 || octets > 3 || start + octets > limit || bytes[start] === 0) return null;
    length = 0;
    for (let i = 0; i < octets; i++) length = length * 256 + bytes[start++];
    if (length < 128) return null;
  }
  return start + length <= limit ? { start, end: start + length } : null;
}

// The signature algorithm is the second field of the outer Certificate SEQUENCE.
// Node 22 exposes the DER certificate, but not the signature algorithm property.
function certificateSignatureName(bytes) {
  if (!Buffer.isBuffer(bytes)) return null;
  const certificate = derPart(bytes, 0, bytes.length, 0x30);
  if (!certificate || certificate.end !== bytes.length) return null;
  const body = derPart(bytes, certificate.start, certificate.end, 0x30);
  const algorithm = body && derPart(bytes, body.end, certificate.end, 0x30);
  const oid = algorithm && derPart(bytes, algorithm.start, algorithm.end, 0x06);
  if (!oid || oid.end - oid.start > 16) return null;
  return CERT_SIGNATURE_NAMES.get(bytes.subarray(oid.start, oid.end).toString('hex')) ?? null;
}

function tlsObservation(socket, host) {
  const authorized = socket?.authorized === true;
  const version = socket?.getProtocol?.();
  const cipher = authorized ? socket.getCipher?.() : null;
  const cipherSuite = [cipher?.standardName, cipher?.name].find((name) =>
    typeof name === 'string' && name !== 'UNKNOWN' && CIPHER_NAME.test(name));
  const peer = socket?.getPeerCertificate?.();
  const rawIssuer = peer?.issuer?.CN ?? peer?.issuer?.O;
  const issuer = typeof rawIssuer === 'string' && rawIssuer.replace(/[\p{C}\p{Zl}\p{Zp}]/gu, '').trim().slice(0, 100);
  const certificate = authorized ? socket.getPeerX509Certificate?.() : undefined;
  const leafSha256 = certificate?.fingerprint256?.replaceAll(':', '').toLowerCase();
  const sanMatch = certificate?.checkHost(host, { subject: 'never' });
  const dnsSanVerified = certificate ? Boolean(sanMatch) : null;
  const matchedDnsSan = typeof sanMatch === 'string' && /^(?:\*\.)?[a-z0-9-]+(?:\.[a-z0-9-]+)+$/i.test(sanMatch)
    && sanMatch.length <= 253 ? sanMatch : null;
  const ocspResponderAdvertised = authorized && Buffer.isBuffer(peer?.raw)
    ? Array.isArray(peer.infoAccess?.['OCSP - URI']) && peer.infoAccess['OCSP - URI'].length > 0
    : undefined;
  const issuerExpiries = [];
  const intermediateOcsp = [];
  const seen = new Set(certificate ? [certificate.fingerprint256] : []);
  for (let issuer = certificate?.issuerCertificate; issuer && seen.size < 8; issuer = issuer.issuerCertificate) {
    if (seen.has(issuer.fingerprint256)) break;
    seen.add(issuer.fingerprint256);
    if (issuer.checkIssued(issuer)) break;
    const expiry = new Date(issuer.validTo);
    if (Number.isFinite(expiry.getTime())) issuerExpiries.push(expiry);
    const fingerprint = issuer.fingerprint256?.replaceAll(':', '').toLowerCase();
    if (/^[a-f0-9]{64}$/.test(fingerprint ?? '')) {
      const responderUris = issuer.toLegacyObject?.()?.infoAccess?.['OCSP - URI'];
      intermediateOcsp.push({
        fingerprint,
        responderAdvertised: Array.isArray(responderUris) && responderUris.length > 0,
      });
    }
  }
  return {
    version: VALID_PROTOCOLS.has(version) ? version : null,
    cipherSuite: cipherSuite ?? null,
    validTo: new Date(peer?.valid_to ?? ''),
    authorized,
    issuer: issuer || null,
    dnsSanVerified,
    matchedDnsSan,
    signatureAlgorithm: certificate ? certificateSignatureName(certificate.raw) : null,
    issuerExpiries,
    intermediateOcsp,
    ...(/^[a-f0-9]{64}$/.test(leafSha256 ?? '') && { leafSha256 }),
    ...(ocspResponderAdvertised !== undefined && { ocspResponderAdvertised }),
  };
}

// One ordinary, certificate-verified connection at the other modern TLS version.
// No HTTP, weak-version offers, cipher enumeration, or fallback to a new address.
export async function observeSecondModernTls(host, address, firstVersion, dial = connectTls) {
  if (host !== 'aigent-ace.com' || !isIPv4(address) || NONPUBLIC.check(address, 'ipv4')
      || !['TLSv1.2', 'TLSv1.3'].includes(firstVersion)) return null;
  const version = firstVersion === 'TLSv1.3' ? 'TLSv1.2' : 'TLSv1.3';
  return new Promise((resolve) => {
    let socket;
    let settled = false;
    let timer;
    const finish = (result) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      socket?.destroy();
      resolve(result);
    };
    try {
      socket = dial({
        host: address, family: 4, port: 443, servername: host, rejectUnauthorized: true,
        checkServerIdentity: (_name, cert) => checkServerIdentity(host, cert),
        minVersion: version, maxVersion: version,
      });
      socket.once('error', () => finish(null));
      socket.once('secureConnect', () => {
        const name = socket.getCipher()?.standardName;
        finish(socket.authorized === true && socket.getProtocol() === version
          ? { version, cipherSuite: typeof name === 'string' && CIPHER_NAME.test(name) ? name : null, observedAt: new Date() }
          : null);
      });
      timer = setTimeout(() => finish(null), 1250);
    } catch {
      finish(null);
    }
  });
}

function isSuccessfulResponse(status) {
  return Number.isInteger(status) && status >= 200 && status < 300;
}

// All checks here read received responses only; no script runs. Dynamic results use other check IDs.
const STATIC = 'static';

// Directive names of every enforced policy. Values (nonces, hosts) never leave this function.
export function cspDirectiveNames(value) {
  if (typeof value !== 'string') return new Set();
  return new Set(value.split(/[;,]/).map((part) => /^[a-z][a-z0-9-]{0,40}(?=\s|$)/i.exec(part.trim())?.[0].toLowerCase())
    .filter(Boolean));
}

function upgradeInsecureRequests(headers, httpStatus) {
  if (!isSuccessfulResponse(httpStatus)) return null;
  return cspDirectiveNames(headers?.['content-security-policy']).has('upgrade-insecure-requests');
}

// Shared by the Set-Cookie check (static) and browser cookie observations (dynamic): same rule, same wording.
export function summarizeCookieAttributes(list, { label = 'Set-Cookie' } = {}) {
  const counts = { unreadable: 0, withoutSecure: 0, withoutHttpOnly: 0, withoutSameSite: 0, insecureNone: 0 };
  for (const flags of list) {
    if (!flags) {
      counts.unreadable += 1;
      continue;
    }
    if (!flags.secure) counts.withoutSecure += 1;
    if (!flags.httpOnly) counts.withoutHttpOnly += 1;
    if (!flags.sameSite) counts.withoutSameSite += 1;
    if (flags.sameSite === 'none' && !flags.secure) counts.insecureNone += 1;
  }
  const parsed = list.length - counts.unreadable;
  const observations = [`${label} ${list.length} 件`];
  if (counts.unreadable) observations.push(`判読不能 ${counts.unreadable} 件`);
  if (parsed) {
    observations.push(
      `Secure なし ${counts.withoutSecure}/${parsed} 件`,
      `HttpOnly なし ${counts.withoutHttpOnly}/${parsed} 件`,
      `SameSite の有効値なし ${counts.withoutSameSite}/${parsed} 件`,
      `SameSite=None かつ Secure なし ${counts.insecureNone}/${parsed} 件`,
    );
  }
  const needsReview = counts.withoutSecure > 0 || counts.withoutSameSite > 0;
  return { status: needsReview ? 'review' : (counts.unreadable ? 'unverified' : 'observed'), parsed, observations };
}

const SCRIPT_COOKIES_UNVERIFIED = 'JavaScript（document.cookie）や外部スクリプトが設定する Cookie と、他の応答の Cookie は未確認です。';

function parseCookieFlags(header) {
  if (typeof header !== 'string' || !/^[ \t]*[!#$%&'*+.\w`|~-]+[ \t]*=/.test(header)) return null;
  const [, ...attributes] = header.split(';');
  let secure = false;
  let httpOnly = false;
  let sameSite = null;
  let domainDeclared = false;
  let pathDeclared = false;
  let expiresDeclared = false;
  let maxAgeDeclared = false;
  for (const attribute of attributes) {
    const separator = attribute.indexOf('=');
    const name = (separator === -1 ? attribute : attribute.slice(0, separator)).trim().toLowerCase();
    if (name === 'secure') secure = true;
    if (name === 'httponly') httpOnly = true;
    if (name === 'samesite') {
      const value = separator === -1 ? '' : attribute.slice(separator + 1).trim().toLowerCase();
      sameSite = SAME_SITE_VALUES.has(value) ? value : null;
    }
    if (separator !== -1 && attribute.slice(separator + 1).trim()) {
      if (name === 'domain') domainDeclared = true;
      if (name === 'path') pathDeclared = true;
      if (name === 'expires') expiresDeclared = true;
      if (name === 'max-age') maxAgeDeclared = true;
    }
  }
  return { secure, httpOnly, sameSite, domainDeclared, pathDeclared, expiresDeclared, maxAgeDeclared };
}

function cookieCheck(setCookie, httpStatus, method) {
  const details = {
    id: 'cookie-flags', category: 'cookies', title: '公開ルートの Cookie 属性', field: 'set-cookie', scoreable: false,
    analysis: STATIC,
    source: `静的解析（対象ホストの公開 HTTPS ルートの ${method} 応答の Set-Cookie。スクリプトは実行していません）`,
    sourceUrl: 'https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Set-Cookie',
    criterion: '受信した Set-Cookie の Secure と SameSite の明示値（Strict・Lax・None）を確認します。SameSite=None には Secure が必要です。HttpOnly は Cookie の用途に応じて要否を判断します。Domain・Path・Expires・Max-Age は値が記載された件数を数えます。',
    recommendation: 'HTTPS 専用の Cookie に Secure と用途に合う SameSite を指定します。認証・セッション用など、JavaScript から読む必要がない Cookie には HttpOnly を付けます。',
    verify: '想定する操作で Cookie を発行し、ブラウザの開発者ツールで用途ごとの属性を確認してください。',
  };
  const headers = setCookie === undefined ? [] : (Array.isArray(setCookie) ? setCookie : [setCookie]);
  if (!headers.length) {
    if (!isSuccessfulResponse(httpStatus)) {
      return {
        ...details, status: 'unverified', observedValue: Number.isInteger(httpStatus) ? `HTTP ${httpStatus}` : 'HTTPS 応答なし',
        evidence: `公開ルートで HTTPS の 2xx 応答も Set-Cookie も確認できず、Cookie 属性は未確認です。${SCRIPT_COOKIES_UNVERIFIED}`,
      };
    }
    return {
      ...details, status: 'not-applicable', observedValue: 'Set-Cookie 0 件',
      evidence: `取得した公開ルートの応答に Set-Cookie はありませんでした。認証後など、別の応答の Cookie は確認範囲外です。${SCRIPT_COOKIES_UNVERIFIED}`,
    };
  }

  const flags = headers.map(parseCookieFlags);
  const { status, parsed, observations } = summarizeCookieAttributes(flags);
  if (parsed) {
    for (const [key, label] of [
      ['domainDeclared', 'Domain'], ['pathDeclared', 'Path'],
      ['expiresDeclared', 'Expires'], ['maxAgeDeclared', 'Max-Age'],
    ]) observations.push(`${label} の値を記載 ${flags.filter(entry => entry?.[key]).length}/${parsed} 件`);
  }
  if (Number.isInteger(httpStatus) && !isSuccessfulResponse(httpStatus)) observations.unshift(`HTTP ${httpStatus}`);
  return {
    ...details,
    status,
    observedValue: observations.join(' / '),
    evidence: (parsed ? '判読できたヘッダーの属性を集計しました。Cookie の名前・値や属性値は表示しません。Cookie の用途、属性値の妥当性、ブラウザーでの適用は未確認です。'
      : 'Set-Cookie ヘッダーを受信しましたが、属性を判読できませんでした。') + SCRIPT_COOKIES_UNVERIFIED,
  };
}

async function captureHtml(response, signal) {
  const type = response.headers['content-type'];
  const encoding = response.headers['content-encoding'];
  const charset = typeof type === 'string' ? /;\s*charset\s*=\s*"?([^"\s;]+)/i.exec(type)?.[1] : null;
  if (!isSuccessfulResponse(response.statusCode)
      || typeof type !== 'string' || !/^text\/html(?:\s*;|$)/i.test(type)
      || (encoding !== undefined && (typeof encoding !== 'string' || encoding.toLowerCase() !== 'identity'))
      || (charset && !/^utf-?8$/i.test(charset))
      || Number(response.headers['content-length']) > MAX_HTML_BYTES) return null;
  try {
    const chunks = [];
    let length = 0;
    for await (const chunk of response) {
      length += chunk.length;
      if (length > MAX_HTML_BYTES) return null;
      chunks.push(chunk);
    }
    if (signal.aborted || !response.complete) return null;
    return new TextDecoder('utf-8', { fatal: true }).decode(Buffer.concat(chunks, length));
  } catch {
    return null;
  }
}

async function readScriptResponse(response, signal) {
  const status = response.statusCode;
  const contentType = String(response.headers['content-type'] ?? '').split(';', 1)[0].trim();
  const encoding = response.headers['content-encoding'];
  if (status !== 200 || (encoding !== undefined && encoding.toLowerCase() !== 'identity')) return { status };
  if (!SCRIPT_TYPE.test(contentType)) return { status, contentType: contentType || 'unknown', body: Buffer.alloc(0) };
  if (Number(response.headers['content-length']) > SCRIPT_BYTES) {
    return { status, contentType, body: Buffer.alloc(0), truncated: true };
  }
  const chunks = [];
  let length = 0;
  for await (const chunk of response) {
    length += chunk.length;
    if (length > SCRIPT_BYTES) return { status, contentType, body: Buffer.alloc(0), truncated: true };
    chunks.push(chunk);
  }
  if (signal.aborted || !response.complete) return { status };
  return { status, contentType, body: Buffer.concat(chunks, length) };
}

// One reader per audit. The caller supplies the public IPv4 from the root HTTPS pass.
export function createPinnedScriptReader(host, address, { httpsRequest = requestHttps } = {}) {
  const origin = `https://${host}`;
  if (parsePublicAuditTarget(origin) !== `${origin}/` || !isIPv4(address) || NONPUBLIC.check(address, 'ipv4')) {
    throw new PassiveAuditError('script-endpoint-not-allowed', '公開 IPv4 に固定した許可ホストが必要です。');
  }
  const deadline = performance.now() + SCRIPT_TOTAL_MS;
  let attempts = 0;
  return async (raw) => {
    const url = new URL(raw);
    if (raw !== origin + url.pathname + url.search || url.origin !== origin || !SCRIPT_PATH.test(url.pathname)
        || url.pathname.length > 512 || (url.search && !SCRIPT_QUERY.test(url.search))) {
      throw new PassiveAuditError('script-url-not-allowed', '許可した静的 JavaScript の URL ではありません。');
    }
    const remaining = Math.floor(deadline - performance.now());
    if (remaining < 1 || attempts >= SCRIPT_REQUESTS) {
      throw new PassiveAuditError('script-budget-exceeded', 'JavaScript の取得上限に達しました。');
    }
    attempts += 1;
    const signal = AbortSignal.timeout(Math.min(remaining, SCRIPT_REQUEST_MS));
    return new Promise((resolve, reject) => {
      const req = httpsRequest({
        hostname: address,
        servername: host,
        rejectUnauthorized: true,
        checkServerIdentity: (_address, certificate) => checkServerIdentity(host, certificate),
        port: 443,
        family: 4,
        agent: false,
        method: 'GET',
        path: url.pathname + url.search,
        headers: { host, connection: 'close', 'accept-encoding': 'identity' },
        maxHeaderSize: 16_384,
        signal,
      }, (response) => {
        readScriptResponse(response, signal).then(resolve, reject).finally(() => response.destroy());
      });
      req.on('error', reject);
      req.end();
    });
  };
}

const PAGE_TOTAL_MS = 90_000;
const PAGE_REQUEST_MS = 3_000;
const PAGE_REQUESTS = 40;
const TEXT_BYTES = 1024 * 1024;

async function captureText(response, signal) {
  const encoding = response.headers['content-encoding'];
  if (!isSuccessfulResponse(response.statusCode)
    || (encoding !== undefined && (typeof encoding !== 'string' || encoding.toLowerCase() !== 'identity'))
    || Number(response.headers['content-length']) > TEXT_BYTES) return null;
  try {
    const chunks = [];
    let length = 0;
    for await (const chunk of response) {
      length += chunk.length;
      if (length > TEXT_BYTES) return null;
      chunks.push(chunk);
    }
    if (signal.aborted || !response.complete) return null;
    return new TextDecoder('utf-8', { fatal: true }).decode(Buffer.concat(chunks, length));
  } catch {
    return null;
  }
}

// Same pinned connection as the script reader, generalized to pages and small text files.
// The caller supplies the public IPv4 from the root HTTPS pass.
export function createPinnedPageReader(host, address, { httpsRequest = requestHttps } = {}) {
  const origin = `https://${host}`;
  if (parsePublicAuditTarget(origin) !== `${origin}/` || !isIPv4(address) || NONPUBLIC.check(address, 'ipv4')) {
    throw new PassiveAuditError('page-endpoint-not-allowed', '公開 IPv4 に固定した許可ホストが必要です。');
  }
  const deadline = performance.now() + PAGE_TOTAL_MS;
  let attempts = 0;
  const request = (raw, capture) => new Promise((resolve, reject) => {
    let url;
    try {
      url = new URL(raw);
    } catch {
      reject(new PassiveAuditError('page-url-not-allowed', '許可したページの URL ではありません。'));
      return;
    }
    if (raw !== origin + url.pathname + url.search || url.origin !== origin || url.username || url.password
      || url.pathname.length > 2048 || url.search.length > 512) {
      reject(new PassiveAuditError('page-url-not-allowed', '許可したページの URL ではありません。'));
      return;
    }
    const remaining = Math.floor(deadline - performance.now());
    if (remaining < 1 || attempts >= PAGE_REQUESTS) {
      reject(new PassiveAuditError('page-budget-exceeded', 'ページ取得の上限に達しました。'));
      return;
    }
    attempts += 1;
    const signal = AbortSignal.timeout(Math.min(remaining, PAGE_REQUEST_MS));
    const req = httpsRequest({
      hostname: address,
      servername: host,
      rejectUnauthorized: true,
      checkServerIdentity: (_address, certificate) => checkServerIdentity(host, certificate),
      port: 443,
      family: 4,
      agent: false,
      method: 'GET',
      path: url.pathname + url.search,
      headers: { host, connection: 'close', 'accept-encoding': 'identity' },
      maxHeaderSize: 16_384,
      signal,
    }, (response) => {
      const { 'set-cookie': _setCookie, ...headers } = response.headers ?? {};
      capture(response, signal)
        .then((value) => resolve({ status: response.statusCode ?? null, headers, ...value }))
        .catch(reject)
        .finally(() => response.destroy());
    });
    req.on('error', reject);
    req.end();
  });
  return {
    fetchPage: (raw) => request(raw, async (response, signal) => ({ html: await captureHtml(response, signal) })),
    fetchText: (raw) => request(raw, async (response, signal) => ({ text: await captureText(response, signal) })),
  };
}

function requestRoot(host, address, send, { secure, includeHtml = false, onCertificateEvidence }) {
  return new Promise((resolve, reject) => {
    const signal = AbortSignal.timeout(secure ? REQUEST_TIMEOUT_MS : REDIRECT_TIMEOUT_MS);
    const method = includeHtml ? 'GET' : 'HEAD';
    let hasResponse = false;
    let ocspStapleReceived;
    let ocspStapleSha256;
    let stapleEvidence;
    const req = send({
      // DNS pinning applies to both ports. Keep the registered hostname in Host and SNI.
      hostname: address,
      ...(secure ? {
        servername: host,
        rejectUnauthorized: true,
        requestOCSP: true,
        checkServerIdentity: (_address, certificate) => checkServerIdentity(host, certificate),
      } : {}),
      port: secure ? 443 : 80,
      family: 4,
      agent: false,
      method,
      path: '/',
      headers: { host, connection: 'close', ...(includeHtml && { 'accept-encoding': 'identity' }) },
      maxHeaderSize: 16_384,
      signal,
    }, (response) => {
      hasResponse = true;
      if (secure && onCertificateEvidence && response.socket?.authorized === true) {
        const peer = response.socket.getPeerCertificate(true);
        if (Buffer.isBuffer(peer?.raw) && Buffer.isBuffer(peer.issuerCertificate?.raw)) {
          onCertificateEvidence({ leaf: peer.raw, issuer: peer.issuerCertificate.raw, staple: stapleEvidence });
        }
      }
      const { 'set-cookie': setCookie, ...headers } = response.headers;
      const result = {
        headers,
        httpStatus: response.statusCode,
        tls: secure ? { ...tlsObservation(response.socket, host), ocspStapleReceived, ocspStapleSha256, observedAt: new Date() } : null,
        cookie: secure ? cookieCheck(setCookie, response.statusCode, method) : null,
        html: null,
      };
      if (includeHtml) {
        captureHtml(response, signal).then((html) => {
          resolve({ ...result, html });
          response.destroy();
        });
      } else {
        resolve(result);
        response.destroy();
      }
    });
    if (secure) req.on('socket', (socket) => {
      socket.once?.('OCSPResponse', (staple) => {
        if (staple === null || Buffer.isBuffer(staple)) ocspStapleReceived = Boolean(staple?.length);
        if (Buffer.isBuffer(staple) && staple.length > 0 && staple.length <= 64 * 1024) {
          ocspStapleSha256 = createHash('sha256').update(staple).digest('hex');
          if (onCertificateEvidence) stapleEvidence = Buffer.from(staple);
        }
      });
    });
    req.on('error', (error) => {
      if (hasResponse) return;
      const certificateFailure = secure && CERTIFICATE_FAILURES.get(error?.code);
      if (certificateFailure) {
        // The connection never accepts failed TLS verification. Record only the known failure class.
        resolve({ headers: {}, httpStatus: null, tls: { verificationFailure: certificateFailure }, html: null });
        return;
      }
      reject(new PassiveAuditError(
        signal.aborted ? 'request-timeout' : 'https-unavailable',
        signal.aborted ? '公開応答の確認がタイムアウトしました。' : '公開応答を確認できませんでした。',
      ));
    });
    req.end();
  });
}

function redirectCheck(response, host, target) {
  const details = {
    id: 'https-redirect', category: 'https', title: '公開ルートの HTTP → HTTPS 転送', analysis: STATIC,
    field: 'location', source: '登録ホストのポート80で受信した HEAD 応答',
    sourceUrl: 'https://www.rfc-editor.org/rfc/rfc9110.html#section-10.2.2',
    criterion: '301・302・307・308 で同じ登録ホストの HTTPS 既定ポートに転送するか確認します。',
    recommendation: 'HTTP の公開ルートから同じホストの HTTPS 版へ転送を設定します。意図した別ホストへの転送は管理者が確認してください。',
    verify: '同じ登録ホストを再診断し、転送の状態を確認してください。',
  };
  if (!response) {
    return { ...details, status: 'unverified', observedValue: '応答なし、取得失敗、または転送確認が無効です。', evidence: 'HTTP の転送設定を判定できません。' };
  }
  const location = response.headers.location;
  let sameSecureDestination = false;
  if (typeof location === 'string' && location.length <= 2048 && /^https:\/\//i.test(location)
      && !/[\x00-\x20\x7f\\]/.test(location)) {
    try {
      const destination = new URL(location);
      sameSecureDestination = destination.origin === new URL(target).origin && !destination.username && !destination.password;
    } catch {
      // Malformed Location is evidence of an unconfirmed transition.
    }
  }
  const grade = evaluateHttpsRedirect({
    status: response.httpStatus, location: sameSecureDestination ? target : undefined,
  }, host).grade;
  const confirmed = grade === 'S' || grade === 'A';
  const plaintext = isSuccessfulResponse(response.httpStatus);
  return {
    ...details,
    status: confirmed ? 'observed' : 'review',
    ...(plaintext && { priority: 'P1' }),
    observedValue: `HTTP ${response.httpStatus} / ${sameSecureDestination ? '同一ホストの HTTPS を指定' : '同一ホストの HTTPS を確認できず'}`,
    evidence: plaintext ? '公開ルートは平文 HTTP で成功応答を返しました。'
      : (confirmed ? 'Location が同じ登録ホストの HTTPS を指しています。転送先には接続していません。'
        : '確認した応答では推奨する転送条件がそろいませんでした。転送先には接続していません。'),
  };
}

function tlsChecks(tls, now) {
  const validDate = Number.isFinite(tls?.validTo?.getTime());
  const checked = validDate && tls.authorized;
  const certificate = checked ? evaluateCert(tls, now) : null;
  const failed = tls?.verificationFailure;
  return [{
    id: 'tls-certificate', category: 'tls', title: 'TLS 証明書の検証・発行元・有効期限', analysis: STATIC,
    source: failed ? '登録ホストへの接続時に実施した TLS 証明書検証' : '許可済み HTTPS 接続のリーフ証明書',
    sourceUrl: failed ? 'https://nodejs.org/docs/latest-v22.x/api/tls.html#tlsconnectoptions-callback'
      : 'https://nodejs.org/docs/latest-v22.x/api/tls.html#tlssocketgetpeercertificatedetailed',
    status: failed ? 'review' : (certificate ? (certificate.grade === 'S' ? 'observed' : 'review') : 'unverified'),
    ...(failed && { priority: 'P1' }),
    observedValue: checked ? `発行元: ${tls.issuer ?? '表示名なし'} / 有効期限: ${tls.validTo.toISOString()} / ${certificate.status}` : (failed ?? '証明書の有効期限を確認できませんでした。'),
    evidence: checked ? '登録ホスト名と信頼チェーンを検証した接続の証明書です。失効状態は確認していません。' : (failed ? '通常の TLS 検証で接続を拒否しました。応答ヘッダーは取得していません。' : '検証済みの証明書メタデータが得られませんでした。'),
    criterion: '証明書検証の拒否、または有効期間が残り60日未満の場合を要確認とします。',
    recommendation: failed ? 'サーバーまたは CDN で証明書の有効期間・対象ホスト名・中間証明書チェーンを確認し、拒否の原因を修正します。'
      : '更新の予定と自動更新ジョブを確認し、期限が近い場合は証明書を更新します。',
    verify: '同じ登録ホストを再診断して、有効期限と発行元を確認してください。',
  }, {
    id: 'tls-negotiated', category: 'tls', title: '接続で選択された TLS バージョンと暗号スイート', analysis: STATIC,
    source: '許可済み HTTPS 接続の TLS ハンドシェイク',
    sourceUrl: 'https://nodejs.org/docs/latest-v22.x/api/tls.html#tlssocketgetcipher',
    status: tls?.version ? (['TLSv1.2', 'TLSv1.3'].includes(tls.version) ? 'observed' : 'review') : 'unverified',
    observedValue: tls?.version || tls?.cipherSuite
      ? `${tls.version ?? 'TLS バージョン未確認'} / 暗号スイート ${tls.cipherSuite ?? '未確認'}` : '取得できませんでした。',
    evidence: '1 回の接続で選択された値です。サーバーが許可する TLS バージョンや暗号スイートの全体は未確認です。',
    criterion: 'TLS 1.2 または TLS 1.3 が選択されたかを確認し、その接続で観測した暗号スイート名を表示します。',
    recommendation: 'TLS の許可範囲は Web サーバーまたは CDN の管理画面で確認します。',
    verify: '設定変更後に同じ登録ホストを再診断してください。',
  }];
}

const STRICT_REFERRER_POLICIES = new Set(['no-referrer', 'same-origin', 'strict-origin', 'strict-origin-when-cross-origin']);
const REFERRER_POLICIES = new Set([...STRICT_REFERRER_POLICIES, 'unsafe-url', 'origin', 'no-referrer-when-downgrade', 'origin-when-cross-origin']);
const CSP_ENFORCEMENT_DIRECTIVES = new Set([
  'base-uri', 'child-src', 'connect-src', 'default-src', 'font-src', 'form-action', 'frame-ancestors', 'frame-src',
  'img-src', 'manifest-src', 'media-src', 'object-src', 'require-trusted-types-for', 'sandbox', 'script-src',
  'script-src-attr', 'script-src-elem', 'style-src', 'style-src-attr', 'style-src-elem', 'trusted-types',
  'upgrade-insecure-requests', 'worker-src',
]);

function observedReferrerPolicy(value) {
  if (/["\x00-\x08\x0a-\x1f\x7f]/.test(value)) return undefined;
  return value.split(',').map(token => token.trim()).findLast(token => REFERRER_POLICIES.has(token));
}

function observedHsts(value) {
  const directives = new Map();
  for (const part of value.split(';')) {
    if (!part.trim()) continue;
    const match = /^([a-zA-Z0-9_-]+)(?:\s*=\s*([a-zA-Z0-9_.-]+|"[^"\x00-\x1f\x7f]*"))?$/.exec(part.trim());
    if (!match) return null;
    const name = match[1].toLowerCase();
    if (directives.has(name)) return null;
    directives.set(name, match[2]);
  }
  if (directives.get('includesubdomains') !== undefined) return null;
  const age = /^(?:"(\d{1,15})"|(\d{1,15}))$/.exec(directives.get('max-age') ?? '');
  return age ? { age: Number(age[1] ?? age[2]), subdomains: directives.has('includesubdomains') } : null;
}

const HEADER_CHECKS = [
  {
    id: 'hsts', title: 'HTTPS の強制（HSTS）', field: 'strict-transport-security',
    sourceUrl: 'https://www.rfc-editor.org/rfc/rfc6797.html#section-6.1',
    assess: (value) => (observedHsts(value)?.age ?? 0) >= 15_768_000,
    evidence: '受信した HSTS の有効期間が、この診断の目安を満たしています。',
    criterion: 'RFC 6797 §6.1 を参考に受信した設定を確認します。15,768,000 秒（約6か月）は Securi 独自の採点条件です。',
    observe(value) {
      const policy = observedHsts(value);
      return policy ? `max-age=${policy.age} 秒 / includeSubDomains: ${policy.subdomains ? 'あり' : 'なし'}` : '重複や解釈できない値があり、HSTS の設定を確認できませんでした。';
    },
    verify: '反映後に同じURLを再診断し、max-age が想定値になったことを確認してください。',
    review: '有効期間が短いか、設定値を解釈できません。',
    recommendation: 'HTTPS 運用を確認し、例として Strict-Transport-Security: max-age=31536000 を設定します。サブドメインへの適用は、全対象の HTTPS 対応を確認した後に判断します。',
  },
  {
    id: 'csp', title: 'コンテンツ読み込みの制限（CSP）', field: 'content-security-policy',
    sourceUrl: 'https://www.w3.org/TR/CSP3/#csp-header',
    assess: (value) => [...cspDirectiveNames(value)].some(name => CSP_ENFORCEMENT_DIRECTIVES.has(name)),
    criterion: '強制モードの Content-Security-Policy に、制限や保護を担う既知のディレクティブ名があるか確認します。値の妥当性や実際の効果は未評価です。',
    observe(value) {
      const names = [...cspDirectiveNames(value)].filter(name =>
        CSP_ENFORCEMENT_DIRECTIVES.has(name) || name === 'report-uri' || name === 'report-to');
      return names.length ? '確認したディレクティブ: ' + names.join('、') : '強制モードのヘッダーあり。対象ディレクティブ名は取得できませんでした。';
    },
    verify: 'ブラウザの開発者ツールで通常操作を確認し、再診断で強制モードのヘッダーが取得されるか確認してください。',
    evidence: '強制モードのヘッダーに既知の制限・保護ディレクティブ名がありました。ポリシー全体の妥当性は確認していません。',
    review: '強制モードのヘッダーはありますが、既知の制限・保護ディレクティブ名を確認できませんでした。',
    recommendation: '配信元と機能を棚卸しし、必要な範囲に制限する。',
  },
  {
    id: 'nosniff', title: 'コンテンツ種別の推測を抑止', field: 'x-content-type-options',
    sourceUrl: 'https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/X-Content-Type-Options',
    assess: (value) => value.toLowerCase() === 'nosniff',
    evidence: 'nosniff を確認しました。',
    criterion: 'X-Content-Type-Options の値が nosniff であることを確認します。',
    observe: (value) => value.toLowerCase() === 'nosniff' ? 'nosniff' : 'ヘッダーはありますが nosniff と一致しません。',
    verify: '再診断で nosniff が確認でき、主要な画像・CSS・JavaScript が読み込まれることを確認してください。',
    recommendation: '適切な Content-Type と X-Content-Type-Options: nosniff を設定する。',
  },
  {
    id: 'referrer', title: '参照元情報の送信制限', field: 'referrer-policy',
    sourceUrl: 'https://w3c.github.io/webappsec-referrer-policy/#parse-referrer-policy-from-header',
    assess: (value) => STRICT_REFERRER_POLICIES.has(observedReferrerPolicy(value)),
    evidence: '参照元を制限する明示的なポリシーを確認しました。',
    criterion: '応答ヘッダーの最後の既知ポリシーを読み、no-referrer、same-origin、strict-origin、strict-origin-when-cross-origin を Securi の推奨範囲とします。',
    observe: (value) => observedReferrerPolicy(value) ?? 'ヘッダーはありますが、既知のポリシーを確認できませんでした。',
    verify: '再診断で意図した値を確認し、外部リンクや計測への影響を確認してください。',
    recommendation: '参照元を使う機能を確認して、例として Referrer-Policy: strict-origin-when-cross-origin を指定します。',
  },
];

function evaluateHeaders(headers, httpStatus, method) {
  if (!isSuccessfulResponse(httpStatus)) {
    const received = Number.isInteger(httpStatus);
    return [{
      id: 'head-response', category: 'headers', status: 'unverified', title: `公開ルートの ${method} 応答`, analysis: STATIC,
      evidence: received ? `HTTP ${httpStatus} のためページ設定は未評価です。リダイレクト先には接続していません。` : 'HTTPS の検証が完了せず、ページ設定は未評価です。',
      recommendation: `対象 URL とルートの ${method} 応答を管理者が確認する。`,
      criterion: `公開ルートの ${method} が 2xx を返した場合にヘッダーを評価します。`,
      observedValue: received ? `HTTP ${httpStatus}` : 'HTTPS 応答なし',
      verify: `サイト側で ${method} 応答を確認し、2xx を返す公開ルートを再診断してください。`,
    }];
  }
  return HEADER_CHECKS.map(({ id, title, field, sourceUrl, assess, evidence, review, recommendation, criterion, observe, verify }) => {
    const value = typeof headers[field] === 'string' ? headers[field].trim() : '';
    const details = { id, category: 'headers', title, field, analysis: STATIC, source: `対象ホストの公開 HTTPS ルートの ${method} 応答`, sourceUrl, recommendation, criterion, observedValue: value ? observe(value) : '応答ヘッダーにありません。', verify };
    if (!value) return { ...details, status: 'missing', evidence: `${field} を応答に確認できませんでした。` };
    return assess(value)
      ? { ...details, status: 'observed', evidence }
      : { ...details, status: 'review', evidence: review ?? '明示的な値を確認しました。サイト要件に照らした確認が必要です。' };
  });
}

export async function runPassiveAudit(raw, {
  allowedHosts, onProgress = () => {}, makeResolver = () => new Resolver(), dnsTimeoutMs = DNS_TIMEOUT_MS,
  httpsRequest = requestHttps, httpRequest = requestHttp, observeHttpRedirect = true,
  includeHtml = false, detailedHeaders = false, onHtml = () => {}, onAddress = () => {}, onSignalHeaders = () => {}, onTls = () => {},
  onCertificateEvidence,
} = {}) {
  const target = validatePassiveTarget(raw, allowedHosts);
  const host = new URL(target).hostname;
  onProgress('resolving');
  const address = await resolvePublicAddress(host, makeResolver, dnsTimeoutMs);
  onProgress('requesting');
  const [https, http] = await Promise.allSettled([
    requestRoot(host, address, httpsRequest, { secure: true, includeHtml, onCertificateEvidence }),
    observeHttpRedirect ? requestRoot(host, address, httpRequest, { secure: false }) : null,
  ]);
  const redirect = http.status === 'fulfilled' ? http.value : null;
  if (https.status === 'rejected'
      && (!(https.reason instanceof PassiveAuditError) || !isSuccessfulResponse(redirect?.httpStatus))) {
    throw https.reason;
  }
  const { headers = {}, httpStatus = null, tls = null, html = null, cookie } = https.value ?? {};
  const now = new Date();
  if (tls) onTls({ ...tls, host, observedAt: tls.observedAt ?? now });
  const method = includeHtml ? 'GET' : 'HEAD';
  if (httpStatus != null || redirect?.httpStatus != null) onAddress(address);
  onProgress('evaluating');
  if (includeHtml) {
    // Keep raw CSP and Set-Cookie out of the diagnostic input and its report.
    await onHtml(html, { upgradeInsecureRequests: upgradeInsecureRequests(headers, httpStatus) });
    if (isSuccessfulResponse(httpStatus)) {
      // content-type の charset は web-signals の document-charset 項目が使うため、詳細診断で渡す。
      const signalNames = detailedHeaders ? [...RESPONSE_HEADER_NAMES, ...DETAILED_RESPONSE_HEADERS, 'content-type'] : RESPONSE_HEADER_NAMES;
      await onSignalHeaders(Object.fromEntries(signalNames
        .filter((name) => Object.hasOwn(headers, name))
        .map((name) => [name, headers[name]])));
    }
  }
  return {
    target, observedAt: now.toISOString(), httpStatus,
    checks: [
      ...evaluateHeaders(headers, httpStatus, method),
      cookie ?? cookieCheck(undefined, httpStatus, method),
      redirectCheck(redirect, host, target),
      ...tlsChecks(tls, now),
    ],
  };
}

const replaySocketPath = '/run/securi-replay/worker.sock';
const replayInputLimit = 2 * 1024 * 1024;
const replayOutputLimit = 64 * 1024;
const leasePattern = /^[a-f0-9]{64}$/;

function brokerRequest(path, { body = Buffer.alloc(0), leaseId, timeout, status = 200 }) {
  if (leaseId !== undefined && !leasePattern.test(leaseId)) throw new Error('Invalid local lease.');
  return new Promise((resolve, reject) => {
    const req = requestHttp({
      socketPath: replaySocketPath, path, method: 'POST', agent: false, signal: AbortSignal.timeout(timeout),
      headers: { 'Content-Type': 'application/json', 'Content-Length': body.length,
        ...(leaseId !== undefined && { 'x-securi-lease': leaseId }) },
    }, async response => {
      try {
        if (response.statusCode !== status
            || (status === 200 && response.headers['content-type']?.split(';')[0] !== 'application/json')) {
          throw new Error('Local diagnostic broker was unavailable.');
        }
        const chunks = [];
        let bytes = 0;
        for await (const chunk of response) {
          bytes += chunk.length;
          if (bytes > replayOutputLimit) throw new Error('Offline replay result exceeded its local limit.');
          chunks.push(chunk);
        }
        resolve(status === 204 ? undefined : JSON.parse(Buffer.concat(chunks).toString('utf8')));
      } catch (error) {
        response.destroy();
        reject(error);
      }
    });
    req.once('error', reject);
    req.end(body);
  });
}

export async function beginDiagnosticLease() {
  const { lease: id } = await brokerRequest('/lease', { timeout: 2500 });
  if (typeof id !== 'string' || !leasePattern.test(id)) throw new Error('The local broker returned an invalid lease.');
  return { id, release: () => brokerRequest('/release', { leaseId: id, timeout: 18_000, status: 204 }) };
}

export async function requestOfflineReplay({ html, assets }, leaseId) {
  const body = Buffer.from(JSON.stringify({ origin: 'https://aigent-ace.com', html, assets }));
  if (body.length > replayInputLimit) throw new Error('Offline replay fixture exceeded its local limit.');
  const evidence = await brokerRequest('/replay', { body, leaseId, timeout: 20_000 });
  if (!offlineReplayView(evidence)
      || evidence.capabilities?.networkGuard !== 'loopback-only-at-start'
      || evidence.capabilities?.processGuard !== 'non-root-capabilities-empty-no-new-privileges-seccomp-filter') {
    throw new Error('Offline replay result did not contain verified isolation.');
  }
  return evidence;
}
