// Thin fetch wrapper matching the axios shape used across the api: opts.params,
// opts.headers, opts.auth, opts.timeout, opts.validateStatus; returns
// { data, status, statusText, headers, url }; throws errors with response/code

import dns from 'node:dns';
import http from 'node:http';
import https from 'node:https';
import zlib from 'node:zlib';

const DEFAULT_TIMEOUT = 60000;

const buildAuth = (auth) => {
  if (!auth?.username) return null;
  return 'Basic ' + Buffer.from(`${auth.username}:${auth.password}`).toString('base64');
};

const appendParams = (url, params) => {
  if (!params) return url;
  const u = new URL(url);
  for (const [k, v] of Object.entries(params)) u.searchParams.set(k, v);
  return u.href;
};

const headersToObject = (headers) => {
  const out = {};
  for (const [k, v] of headers.entries()) {
    const key = k.toLowerCase();
    if (key === 'set-cookie') {
      out[key] = headers.getSetCookie ? headers.getSetCookie() : v.split(/, (?=[^;]+=)/);
    } else {
      out[key] = v;
    }
  }
  return out;
};

// UTF-16 byte order marks, which browsers follow over the declared charset
const BOMS = { fffe: 'utf-16le', feff: 'utf-16be' };

// Auto-parse JSON when the response advertises it, fall back to raw text
const parseBody = async (response) => {
  const ct = (response.headers.get('content-type') || '').toLowerCase();
  const bytes = Buffer.from(await response.arrayBuffer());
  const text = new TextDecoder(BOMS[bytes.toString('hex', 0, 2)] || 'utf-8').decode(bytes);
  if (!text) return ct.includes('json') ? null : '';
  if (ct.includes('json')) {
    try {
      return JSON.parse(text);
    } catch {
      return text;
    }
  }
  return text;
};

const isOk = (status, validate) => (validate ? validate(status) : status >= 200 && status < 300);

const wrapNetworkError = (error) => {
  if (error.name === 'TimeoutError' || error.name === 'AbortError') {
    const e = new Error(error.message || 'Request timed out');
    e.code = 'ECONNABORTED';
    return e;
  }
  const code = error.cause?.code;
  if (code) {
    const e = new Error(error.message);
    e.code = code;
    return e;
  }
  return error;
};

// A current desktop Chrome user agent, so basic bot checks treat requests like a browser's
export const UA =
  'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) ' +
  'Chrome/154.0.0.0 Safari/537.36';

// Our own user agent, for APIs and files meant for tools, which ask clients to say who they are
export const APP_UA = 'web-check (+https://web-check.xyz)';

// Headers Cloudflare, Vercel, AWS WAF and DataDome add when they challenge or block a request
const BOT_CHECK_HEADERS = [
  'cf-mitigated',
  'x-vercel-mitigated',
  'x-amzn-waf-action',
  'x-datadome-cid',
];

// True for bot check pages (like Cloudflare's, AWS WAF's or Akamai's), served instead of the site
export const isBotCheck = ({ status, headers, data }) =>
  status === 202 ||
  BOT_CHECK_HEADERS.some((name) => headers[name]) ||
  String(data ?? '').includes('_sec/verify?provider=interstitial');

// The result for a check that only got a bot check back
export const BOT_CHECK_ERROR = { error: "Site returned a bot check, so couldn't be checked" };

// 内部ネットワークへのSSRFを防ぐ対象検証（F-11是正＋TOCTOU解消）。
// リテラルIP・localhost・解決結果がprivateなホストを遮断し、解決した公開IPへ
// 接続をピン留めする（Host/SNIは元のホスト名）。リダイレクトはホップごとに
// 再解決・再検証・再ピン留めするため、DNSリバインディングで内部へ向け直せない。
// ローカル開発でのみ WEB_CHECK_ALLOW_PRIVATE=1 で緩和可。
const allowPrivate = () => process.env.WEB_CHECK_ALLOW_PRIVATE === '1';

const parseIPv4 = (host) => {
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(host);
  if (!m) return null;
  const parts = m.slice(1).map(Number);
  return parts.every((n) => n <= 255) ? parts : null;
};

const isPrivateIPv4 = (v4) => {
  const [a, b] = v4;
  return (
    a === 0 || a === 10 || a === 127 ||
    (a === 172 && b >= 16 && b <= 31) ||
    (a === 192 && b === 168) ||
    (a === 169 && b === 254) ||
    (a === 100 && b >= 64 && b <= 127) ||
    (a === 198 && (b === 18 || b === 19)) ||
    a >= 224
  );
};

// IPv6埋め込みIPv4（v4-mapped ::ffff:0:0/96、v4-translated ::ffff:0:0:0/96相当、
// NAT64 64:ff9b::/96、6to4 2002::/16）から内包IPv4を取り出す。
// これらを素通しすると 127.0.0.1 / 169.254.169.254 等への到達が可能になるため、
// 内包IPv4にv4判定を適用する。
const embeddedIPv4 = (host) => {
  const dotted = parseIPv4(host.slice(host.lastIndexOf(':') + 1));
  const hexPair = (s) => {
    const m = /^([0-9a-f]{1,4}):([0-9a-f]{1,4})$/.exec(s);
    if (!m) return null;
    const hi = parseInt(m[1], 16); const lo = parseInt(m[2], 16);
    return [hi >> 8, hi & 255, lo >> 8, lo & 255];
  };
  let m;
  if ((m = /^::ffff:(?:0:)?(.+)$/.exec(host))) return dotted || hexPair(m[1]);
  if ((m = /^64:ff9b(?::1)?::(.+)$/.exec(host))) return dotted || hexPair(m[1]);
  if ((m = /^2002:([0-9a-f]{1,4}):([0-9a-f]{1,4}):/.exec(host))) {
    const hi = parseInt(m[1], 16); const lo = parseInt(m[2], 16);
    return [hi >> 8, hi & 255, lo >> 8, lo & 255];
  }
  return null;
};

export const isPrivateHost = (hostname) => {
  const host = String(hostname || '').toLowerCase().replace(/^\[|\]$/g, '');
  if (host === 'localhost' || host.endsWith('.localhost') || host.endsWith('.local')) return true;
  const v4 = parseIPv4(host);
  if (v4) return isPrivateIPv4(v4);
  if (host.includes(':')) {
    const embedded = embeddedIPv4(host);
    if (embedded && isPrivateIPv4(embedded)) return true;
    const first = host.split(':')[0];
    return host === '::1' || host === '::' || /^fe[89ab]/.test(first) || /^f[cd]/.test(first);
  }
  return false;
};

export const resolvePublicTarget = async (url) => {
  let u;
  try {
    u = new URL(url);
  } catch {
    throw new Error(`Invalid URL: ${url}`);
  }
  if (u.protocol !== 'http:' && u.protocol !== 'https:') {
    throw new Error(`Unsupported scheme: ${u.protocol}`);
  }
  if (allowPrivate()) return { parsed: u, addresses: null };
  const host = u.hostname;
  if (isPrivateHost(host)) throw new Error(`Blocked non-public target: ${host}`);
  if (parseIPv4(host)) return { parsed: u, addresses: [{ address: host, family: 4 }] };
  if (host.includes(':')) {
    return { parsed: u, addresses: [{ address: host.replace(/^\[|\]$/g, ''), family: 6 }] };
  }
  let addrs;
  try {
    addrs = await dns.promises.lookup(host, { all: true });
  } catch {
    // DNS解決失敗: 検証済みアドレスなしでは接続しない（解決し直しての接続を許さない）
    return { parsed: u, addresses: [] };
  }
  if (addrs.some((a) => isPrivateHost(a.address))) {
    throw new Error(`Blocked non-public resolved target: ${host}`);
  }
  return { parsed: u, addresses: addrs };
};

export const assertPublicTarget = async (url) => {
  await resolvePublicTarget(url);
};

const collectStream = (stream) => new Promise((resolve, reject) => {
  const chunks = [];
  stream.on('data', (c) => chunks.push(c));
  stream.on('end', () => resolve(Buffer.concat(chunks)));
  stream.on('error', reject);
});

// 検証済みIPへ接続し、Host/SNIは元のホスト名のままにする（poc側probeと同型）。
// これにより「検証したIP」と「実際に接続するIP」が常に一致する。
const pinnedRequest = async (method, urlObj, init, addresses) => {
  if (addresses && addresses.length === 0) {
    const e = new Error(`getaddrinfo ENOTFOUND ${urlObj.hostname}`);
    e.code = 'ENOTFOUND';
    throw e;
  }
  const isHttps = urlObj.protocol === 'https:';
  const pinned = addresses?.[0];
  const options = {
    protocol: urlObj.protocol,
    method,
    hostname: pinned ? pinned.address : urlObj.hostname.replace(/^\[|\]$/g, ''),
    port: urlObj.port ? Number(urlObj.port) : (isHttps ? 443 : 80),
    path: urlObj.pathname + urlObj.search,
    headers: { host: urlObj.host, ...init.headers },
    agent: false,
    maxHeaderSize: 16384,
    signal: init.signal,
    ...(isHttps ? { servername: urlObj.hostname.replace(/^\[|\]$/g, ''), rejectUnauthorized: true } : {}),
    ...(pinned ? { family: pinned.family } : {}),
  };
  const transport = isHttps ? https : http;
  const res = await new Promise((resolve, reject) => {
    const req = transport.request(options, resolve);
    req.on('error', reject);
    if (init.body !== undefined && init.body !== null) req.write(init.body);
    req.end();
  });
  const headers = new Headers();
  for (let i = 0; i + 1 < res.rawHeaders.length; i += 2) {
    try { headers.append(res.rawHeaders[i], res.rawHeaders[i + 1]); } catch { /* ignore invalid header */ }
  }
  return {
    status: res.statusCode,
    statusText: res.statusMessage || '',
    headers,
    url: urlObj.href,
    cancel: () => res.destroy(),
    arrayBuffer: async () => {
      const enc = String(res.headers['content-encoding'] || '').toLowerCase();
      let stream = res;
      if (enc === 'gzip') stream = res.pipe(zlib.createGunzip());
      else if (enc === 'deflate') stream = res.pipe(zlib.createInflate());
      else if (enc === 'br') stream = res.pipe(zlib.createBrotliDecompress());
      const buf = await collectStream(stream);
      return buf.buffer.slice(buf.byteOffset, buf.byteOffset + buf.byteLength);
    },
  };
};

const fetchWithGuards = async (method, url, init, opts) => {
  let { parsed: current, addresses } = await resolvePublicTarget(url);
  if (opts.redirect && opts.redirect !== 'follow') {
    const res = await pinnedRequest(method, current, init, addresses);
    if (opts.redirect === 'error' && [301, 302, 303, 307, 308].includes(res.status) && res.headers.get('location')) {
      res.cancel();
      throw new Error('Redirect mode is set to error');
    }
    return res;
  }
  let m = method;
  let body = init.body;
  let headers = init.headers;
  for (let hop = 0; hop <= 5; hop++) {
    const res = await pinnedRequest(m, current, { ...init, headers, body }, addresses);
    if (![301, 302, 303, 307, 308].includes(res.status)) return res;
    const loc = res.headers.get('location');
    if (!loc || hop === 5) return res;
    res.cancel();
    if (res.status === 303 || ((res.status === 301 || res.status === 302) && m === 'POST')) {
      m = 'GET';
      body = undefined;
    }
    const next = new URL(loc, current.href);
    // 認証情報は同一オリジン内でのみ維持する（fetch仕様）。
    // クロスオリジン／https→httpダウングレードでは Authorization/Cookie を除去する。
    const downgrade = current.protocol === 'https:' && next.protocol !== 'https:';
    if (next.origin !== current.origin || downgrade) {
      headers = Object.fromEntries(
        Object.entries(headers || {}).filter(([k]) => !['authorization', 'cookie'].includes(k.toLowerCase())),
      );
    }
    ({ parsed: current, addresses } = await resolvePublicTarget(next.href));
  }
};

const send = async (method, url, body, opts = {}) => {
  const finalUrl = appendParams(url, opts.params);
  const headers = { 'user-agent': UA };
  // Lowercase names, so a caller's header replaces the default instead of joining it
  for (const [name, value] of Object.entries(opts.headers ?? {})) {
    headers[name.toLowerCase()] = value;
  }
  const authHeader = buildAuth(opts.auth);
  if (authHeader) headers.authorization = authHeader;

  const init = {
    method,
    headers,
    signal: AbortSignal.timeout(opts.timeout || DEFAULT_TIMEOUT),
  };

  if (body !== undefined && body !== null) {
    if (typeof body === 'object') {
      init.body = JSON.stringify(body);
      headers['content-type'] ??= 'application/json';
    } else {
      init.body = body;
    }
  }

  let response;
  try {
    response = await fetchWithGuards(method, finalUrl, init, opts);
  } catch (error) {
    throw wrapNetworkError(error);
  }

  const data = await parseBody(response);
  const result = {
    data,
    status: response.status,
    statusText: response.statusText,
    headers: headersToObject(response.headers),
    url: response.url,
  };

  if (!isOk(response.status, opts.validateStatus)) {
    const err = new Error(`Request failed with status code ${response.status}`);
    err.response = result;
    throw err;
  }

  return result;
};

export const httpGet = (url, opts) => send('GET', url, null, opts);
export const httpPost = (url, body, opts) => send('POST', url, body, opts);
