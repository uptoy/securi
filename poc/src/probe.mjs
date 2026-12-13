// 読み取り系の通信（HTTP・TLS・DNS・同一オリジンの JS）。対象は policy で制限し、通信ログを残す。
// 1 回の実行で、トップページ 1 回（転送は同じホストの中だけ、上限つき）、同一オリジンの JS は上限つき。
import tls, { checkServerIdentity } from 'node:tls';
import { Resolver } from 'node:dns/promises';
import { request as httpRequestDefault } from 'node:http';
import { request as httpsRequestDefault } from 'node:https';
import { BlockList, isIP, isIPv4 } from 'node:net';
import { mkdir, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { classifyTarget, redactUrl } from './policy.mjs';

// 会社名や案件名は送らない（ドメインは対象の URL に既に含まれる）。
export const USER_AGENT = 'site-check-poc/0.1 (self-check)';
// DKIM のセレクタは DNS のラベル（英数字・ハイフン・アンダースコア、63 文字まで）。
const DKIM_SELECTOR = /^[A-Za-z0-9_-]{1,63}$/;

// 方針に合わない URL は、要求の前に止める。例外の文言には認証情報を出さない。
function guard(url, allowKinds) {
  const target = classifyTarget(url);
  if (!allowKinds.includes(target.kind)) {
    throw new Error(`拒否: ${redactUrl(url)}（${target.reason}）`);
  }
  return target;
}

// web-passive.mjs の NONPUBLIC と同一の特殊用途・非公開 IPv4 帯域。
// 自社ホストの A 記録に 1 つでも含まれれば、接続先として使わない（DNS リバインディング対策）。
const NONPUBLIC = new BlockList();
for (const [address, mask] of [
  ['0.0.0.0', 8], ['10.0.0.0', 8], ['100.64.0.0', 10], ['127.0.0.0', 8],
  ['169.254.0.0', 16], ['172.16.0.0', 12], ['192.0.0.0', 24], ['192.0.2.0', 24],
  ['192.88.99.0', 24], ['192.168.0.0', 16], ['198.18.0.0', 15],
  ['198.51.100.0', 24], ['203.0.113.0', 24], ['224.0.0.0', 3],
]) {
  NONPUBLIC.addSubnet(address, mask, 'ipv4');
}
const LOOPBACK = new BlockList();
LOOPBACK.addSubnet('127.0.0.0', 8, 'ipv4');
const DNS_PIN_TIMEOUT_MS = 2500;

// 名前を 1 回だけ解決し、接続先アドレスを固定する（解決と接続の間の TOCTOU をなくす）。
// 自社ホストは全アドレスが公開 IPv4 の場合だけ、検証環境は全アドレスが loopback の場合だけ許可する。
// IP リテラルは解決せずそのまま固定する（検証環境の 127.0.0.1。方針の分類は guard で済んでいる）。
async function resolvePinnedAddress(hostname, kind, { log, resolver, dnsTimeoutMs = DNS_PIN_TIMEOUT_MS }) {
  if (isIP(hostname)) return hostname;
  const active = resolver ?? new Resolver();
  const started = performance.now();
  let timer;
  const deadline = new Promise((_resolve, reject) => {
    timer = setTimeout(() => {
      const error = Object.assign(new Error('DNS deadline reached.'), { code: 'ETIMEOUT' });
      reject(error);
      try { active.cancel(); } catch { /* The deadline still applies. */ }
    }, dnsTimeoutMs);
  });
  let addresses;
  try {
    addresses = await Promise.race([active.resolve4(hostname), deadline]);
  } catch (error) {
    log.push(logEntry('dns', 'resolve4', hostname, error.code ?? 'error', 0, started));
    throw new Error(`名前解決に失敗しました（${hostname}）`);
  } finally {
    clearTimeout(timer);
  }
  const own = kind === 'own';
  const rejected = !Array.isArray(addresses) || addresses.length === 0
    || addresses.some((address) => !isIPv4(address)
      || (own ? NONPUBLIC.check(address, 'ipv4') : !LOOPBACK.check(address, 'ipv4')));
  if (rejected) {
    log.push(logEntry('dns', 'resolve4', hostname, 'rejected', Array.isArray(addresses) ? addresses.length : 0, started));
    throw new Error(own
      ? `拒否: ${hostname} の接続先アドレスが公開 IPv4 の条件を満たしません`
      : `拒否: ${hostname} の接続先アドレスが loopback の条件を満たしません`);
  }
  log.push(logEntry('dns', 'resolve4', hostname, 'ok', addresses.length, started));
  return addresses[0];
}

// 通信ログの 1 件。秘密は含めない（対象の URL と結果の概要だけ）。
export function logEntry(kind, method, target, status, bytes, started) {
  return Object.freeze({
    at: new Date().toISOString(),
    kind,
    method,
    target: kind === 'http' ? redactUrl(target) : target,
    status,
    bytes,
    durationMs: Math.round(performance.now() - started),
  });
}

// 本文を maxBytes までだけ読む。上限を超えたかを truncated で返し、残りは読まずに閉じる。
async function readLimited(response, maxBytes) {
  const chunks = [];
  let total = 0;
  let truncated = false;
  for await (const chunk of response) {
    const value = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    if (total >= maxBytes) {
      truncated = true;
      break;
    }
    const kept = Math.min(value.length, maxBytes - total);
    chunks.push(value.subarray(0, kept));
    total += kept;
    if (kept < value.length) {
      truncated = true;
      break;
    }
  }
  if (truncated) response.destroy?.();
  return { body: Buffer.concat(chunks, total), truncated };
}

// 固定したアドレスへだけ接続する読み取り要求（web-passive.mjs の作法）。
// hostname には固定 IPv4 を入れ、名前は Host ヘッダーと TLS の servername・証明書検証にだけ残す。
// 名前解決はここでは行わない（呼び出し側が resolvePinnedAddress で固定済み）。
function pinnedRequestOnce(url, pinnedAddress, { timeoutMs, headers = {}, httpRequest, httpsRequest }) {
  const target = url instanceof URL ? url : new URL(url);
  const hostname = target.hostname;
  const secure = target.protocol === 'https:';
  const ipLiteral = isIP(hostname) !== 0;
  return new Promise((resolve, reject) => {
    let req;
    try {
      req = (secure ? httpsRequest : httpRequest)({
        hostname: pinnedAddress,
        port: target.port ? Number(target.port) : secure ? 443 : 80,
        path: target.pathname + target.search,
        method: 'GET',
        headers: { host: target.host, connection: 'close', ...headers },
        ...(isIPv4(pinnedAddress) ? { family: 4 } : {}),
        ...(secure ? {
          rejectUnauthorized: true,
          // IP リテラルには SNI を付けない。名前の対象は元のホスト名で証明書を確かめる。
          ...(ipLiteral ? {} : {
            servername: hostname,
            checkServerIdentity: (_address, certificate) => checkServerIdentity(hostname, certificate),
          }),
        } : {}),
        agent: false,
        maxHeaderSize: 16_384,
        signal: AbortSignal.timeout(timeoutMs),
      }, resolve);
    } catch (error) {
      reject(error);
      return;
    }
    req.on('error', reject);
    req.end();
  });
}

// トップページを取得する。転送は、最初と同じホスト（ポートを含む）の中だけ、上限まで追う。
// 別のホストへの転送は、要求せずに拒否する。
export async function fetchPage(url, { log, allowKinds = ['own'], timeoutMs = 15000, maxRedirects = 2, maxBytes = 2_000_000, resolver, dnsTimeoutMs, httpRequest = httpRequestDefault, httpsRequest = httpsRequestDefault }) {
  const startHost = new URL(url).host;
  const startTarget = guard(url, allowKinds);
  // 同じホストへの転送だけを追うため、解決と検証は対象ごとに 1 回で済む。
  const pinnedAddress = await resolvePinnedAddress(startTarget.host, startTarget.kind, { log, resolver, dnsTimeoutMs });
  let current = url;
  for (let hop = 0; hop <= maxRedirects; hop += 1) {
    guard(current, allowKinds);
    const currentHost = new URL(current).host;
    if (currentHost !== startHost) {
      throw new Error(`別のホストへの転送は拒否します（${startHost} → ${currentHost}）`);
    }
    const started = performance.now();
    const response = await pinnedRequestOnce(current, pinnedAddress, {
      timeoutMs,
      headers: { 'user-agent': USER_AGENT, accept: 'text/html;q=0.9,*/*;q=0.5' },
      httpRequest,
      httpsRequest,
    });
    const location = response.headers.location;
    if (response.statusCode >= 300 && response.statusCode < 400 && typeof location === 'string') {
      log.push(logEntry('http', 'GET', current, response.statusCode, 0, started));
      response.destroy?.();
      current = new URL(location, current).href;
      continue;
    }
    const { body, truncated } = await readLimited(response, maxBytes);
    log.push(logEntry('http', 'GET', current, response.statusCode, body.length, started));
    return {
      finalUrl: current,
      status: response.statusCode,
      headers: { ...response.headers },
      setCookies: response.headers['set-cookie'] ?? [],
      body: body.toString('utf8'),
      truncated,
    };
  }
  throw new Error('リダイレクトの回数が上限を超えました');
}

// http:// の応答だけを見る（転送先へは追わない）。
export async function probeHttpRedirect(url, { log, allowKinds = ['own'], timeoutMs = 10000, resolver, dnsTimeoutMs, httpRequest = httpRequestDefault, httpsRequest = httpsRequestDefault }) {
  const target = guard(url, allowKinds);
  const pinnedAddress = await resolvePinnedAddress(target.host, target.kind, { log, resolver, dnsTimeoutMs });
  const started = performance.now();
  const response = await pinnedRequestOnce(url, pinnedAddress, {
    timeoutMs,
    headers: { 'user-agent': USER_AGENT },
    httpRequest,
    httpsRequest,
  });
  const location = response.headers.location;
  response.destroy?.();
  log.push(logEntry('http', 'GET', url, response.statusCode, 0, started));
  return { status: response.statusCode, location: typeof location === 'string' ? new URL(location, url).href : null };
}

// 証明書を確かめる。証明書の検証は外さない。検証に失敗した証明書（期限切れ・信頼されない）は、
// 期限日ではなく失敗の理由（error、例：CERT_HAS_EXPIRED）を返す。アプリのデータは送らず、証明書を読んだら閉じる。
// IP アドレスの対象には SNI（servername）を付けない（Node が拒否するため）。
export async function probeCert(host, { log, timeoutMs = 10000, port = 443, allowKinds = ['own'], resolver, dnsTimeoutMs, tlsConnect = tls.connect }) {
  const target = guard(`https://${host}/`, allowKinds);
  const pinnedAddress = await resolvePinnedAddress(target.host, target.kind, { log, resolver, dnsTimeoutMs });
  return new Promise((resolve) => {
    const started = performance.now();
    const label = `${host}:${port}`;
    let done = false;
    const finish = (value, status) => {
      if (done) return;
      done = true;
      log.push(logEntry('tls', 'CONNECT', label, status, 0, started));
      resolve(value);
    };
    const socket = tlsConnect(
      {
        // 解決したアドレスへだけ接続し、元のホスト名で SNI と証明書名の一致を確かめる。
        host: pinnedAddress,
        port,
        servername: isIP(target.host) ? undefined : target.host,
        // 証明書の検証を、呼び出しごとに明示して有効にする（プロセス全体の設定に依らない。R3-17）。
        rejectUnauthorized: true,
        ...(isIP(target.host) ? {} : {
          checkServerIdentity: (_address, certificate) => checkServerIdentity(target.host, certificate),
        }),
        timeout: timeoutMs,
      },
      () => {
        const cert = socket.getPeerCertificate();
        const authorized = socket.authorized === true;
        socket.end();
        finish(
          {
            validTo: cert.valid_to ? new Date(cert.valid_to) : null,
            authorized,
            error: authorized ? null : String(socket.authorizationError ?? 'unauthorized'),
          },
          'ok',
        );
      },
    );
    socket.on('error', (error) => {
      finish({ validTo: null, authorized: false, error: error.code ?? error.message }, error.code ?? 'error');
    });
    socket.on('timeout', () => {
      socket.destroy();
      finish({ validTo: null, authorized: false, error: 'timeout' }, 'timeout');
    });
  });
}

// 記録がないこと（ENODATA・ENOTFOUND）は []。確認できなかったこと（タイムアウトや SERVFAIL など）は null。
// null は「未確認」として扱い、「記録なし」と混同しない（A7：D-08）。
async function lookup(kind, name, log, resolver, timeoutMs) {
  const started = performance.now();
  let timer;
  const timeout = new Promise((_resolve, reject) => {
    timer = setTimeout(() => {
      const error = Object.assign(new Error('DNS deadline reached.'), { code: 'ETIMEOUT' });
      reject(error);
      try { resolver.cancel(); } catch { /* The deadline still applies. */ }
    }, timeoutMs);
  });
  try {
    const rows = await Promise.race([resolver[kind](name), timeout]);
    log.push(logEntry('dns', kind, name, 'ok', rows.length, started));
    return rows;
  } catch (error) {
    log.push(logEntry('dns', kind, name, error.code ?? 'error', 0, started));
    return ['ENODATA', 'ENOTFOUND'].includes(error.code) ? [] : null;
  } finally {
    clearTimeout(timer);
  }
}

// 公開 DNS の記録を取る。対象はドメイン（検証範囲の自社だけ）。DKIM は、人が指定したセレクタだけを調べる（推測しない）。
export async function probeDns(domain, { log, dkimSelector, allowKinds = ['own'], timeoutMs = 2500, resolver = new Resolver() }) {
  guard(`https://${domain}/`, allowKinds);
  if (dkimSelector && !DKIM_SELECTOR.test(dkimSelector)) {
    throw new Error('DKIM のセレクタは英数字・ハイフン・アンダースコアの 63 文字以内で指定します');
  }
  // 各項目は、記録の配列、または null（確認できず）を返す。
  const txt = async (name) => {
    const rows = await lookup('resolveTxt', name, log, resolver, timeoutMs);
    return rows === null ? null : rows.map((chunks) => chunks.join(''));
  };
  const apex = await txt(domain);
  const dmarc = await txt(`_dmarc.${domain}`);
  const mxRows = await lookup('resolveMx', domain, log, resolver, timeoutMs);
  const mx = mxRows === null ? null : mxRows.map((r) => `${r.priority} ${r.exchange}`);
  const caaRows = await lookup('resolveCaa', domain, log, resolver, timeoutMs);
  const caa = caaRows === null
    ? null
    : caaRows.map((r) => Object.entries(r).filter(([k]) => k !== 'critical').map(([k, v]) => `${k}=${v}`).join(' '));
  const dkim = dkimSelector ? await txt(`${dkimSelector}._domainkey.${domain}`) : [];
  return { spf: apex, dmarc, mx, caa, dkim };
}

async function fetchScriptOnce(url, pinnedAddress, { maxBytes, timeoutMs, httpRequest, httpsRequest }) {
  const response = await pinnedRequestOnce(url, pinnedAddress, {
    timeoutMs,
    headers: { 'user-agent': USER_AGENT },
    httpRequest,
    httpsRequest,
  });
  if (response.statusCode >= 300 && response.statusCode < 400) {
    response.destroy?.();
    return { status: response.statusCode, body: Buffer.alloc(0) };
  }
  const { body } = await readLimited(response, maxBytes);
  return { status: response.statusCode, body };
}

// 同一オリジンの JS だけを取得する。転送は追わない（外へ出ない）。
// 個々の失敗（転送、404、通信の失敗）は通信ログに残して次の URL へ進む。
// 方針違反（検証範囲の外の URL）は、要求の前に例外で止める。
export async function fetchScripts(urls, { outDir, log, allowKinds = ['own'], maxFiles = 20, maxBytes = 1_000_000, timeoutMs = 15000, resolver, dnsTimeoutMs, httpRequest = httpRequestDefault, httpsRequest = httpsRequestDefault }) {
  await mkdir(outDir, { recursive: true });
  const saved = [];
  // ホストごとに 1 回だけ解決・検証し、固定アドレスを使い回す。検証に落ちた対象は要求せずに止める。
  const pinnedByHost = new Map();
  for (const [index, url] of urls.slice(0, maxFiles).entries()) {
    const target = guard(url, allowKinds);
    if (!pinnedByHost.has(target.host)) {
      pinnedByHost.set(target.host, await resolvePinnedAddress(target.host, target.kind, { log, resolver, dnsTimeoutMs }));
    }
    const started = performance.now();
    let fetched;
    try {
      fetched = await fetchScriptOnce(url, pinnedByHost.get(target.host), { maxBytes, timeoutMs, httpRequest, httpsRequest });
    } catch (error) {
      log.push(logEntry('http', 'GET', url, error.name ?? 'error', 0, started));
      continue;
    }
    log.push(logEntry('http', 'GET', url, fetched.status, fetched.body.length, started));
    if (fetched.status !== 200) continue;
    const file = join(outDir, `${String(index + 1).padStart(2, '0')}.js`);
    await writeFile(file, fetched.body);
    saved.push({ url: redactUrl(url), file, bytes: fetched.body.length });
  }
  return saved;
}
