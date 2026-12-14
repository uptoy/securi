// 読み取り系の通信（HTTP・TLS・DNS・同一オリジンの JS）。対象は policy で制限し、通信ログを残す。
// 1 回の実行で、トップページ 1 回（転送は同じホストの中だけ、上限つき）、同一オリジンの JS は上限つき。
// 実行時動作は従来の probe.mjs と同一に保つ（型付けのみの移行。SSRF・DNS 固定・タイムアウトの意味論は変えない）。
// @types/node が無いため、node:* は文字列指定子の動的読込で unknown から最小構造型へ絞る
// （公開関数の既定値や接続処理が同期的に使うため top-level await で初期化時に読む。web-dns.mts と同じ作法）。
import { classifyTarget, redactUrl } from './policy.mjs';
import { NONPUBLIC_CIDRS } from './nonpublic.mjs';
import { combineSignals, throwIfAborted } from './web-abort.mjs';
import { isRecord } from './web-types.mjs';
// --- node:* の読込（文字列指定子で動的読込し、unknown から最小型へ絞る） ---
const tlsSpecifier = 'node:tls';
const tlsModule = await import(tlsSpecifier);
const tlsConnectValue = isRecord(tlsModule) ? tlsModule['connect'] : undefined;
if (typeof tlsConnectValue !== 'function') {
    throw new TypeError('node:tls の connect を取得できませんでした');
}
const tlsConnectDefault = tlsConnectValue;
const checkServerIdentityValue = isRecord(tlsModule) ? tlsModule['checkServerIdentity'] : undefined;
if (typeof checkServerIdentityValue !== 'function') {
    throw new TypeError('node:tls の checkServerIdentity を取得できませんでした');
}
const checkServerIdentity = checkServerIdentityValue;
const dnsSpecifier = 'node:dns/promises';
const dnsModule = await import(dnsSpecifier);
const resolverValue = isRecord(dnsModule) ? dnsModule['Resolver'] : undefined;
if (typeof resolverValue !== 'function') {
    throw new TypeError('node:dns/promises の Resolver を取得できませんでした');
}
const Resolver = resolverValue;
const httpSpecifier = 'node:http';
const httpModule = await import(httpSpecifier);
const httpRequestValue = isRecord(httpModule) ? httpModule['request'] : undefined;
if (typeof httpRequestValue !== 'function') {
    throw new TypeError('node:http の request を取得できませんでした');
}
const httpRequestDefault = httpRequestValue;
const httpsSpecifier = 'node:https';
const httpsModule = await import(httpsSpecifier);
const httpsRequestValue = isRecord(httpsModule) ? httpsModule['request'] : undefined;
if (typeof httpsRequestValue !== 'function') {
    throw new TypeError('node:https の request を取得できませんでした');
}
const httpsRequestDefault = httpsRequestValue;
const netSpecifier = 'node:net';
const netModule = await import(netSpecifier);
const blockListValue = isRecord(netModule) ? netModule['BlockList'] : undefined;
if (typeof blockListValue !== 'function') {
    throw new TypeError('node:net の BlockList を取得できませんでした');
}
const BlockList = blockListValue;
const isIpValue = isRecord(netModule) ? netModule['isIP'] : undefined;
if (typeof isIpValue !== 'function') {
    throw new TypeError('node:net の isIP を取得できませんでした');
}
const isIP = isIpValue;
const isIPv4Value = isRecord(netModule) ? netModule['isIPv4'] : undefined;
if (typeof isIPv4Value !== 'function') {
    throw new TypeError('node:net の isIPv4 を取得できませんでした');
}
const isIPv4 = isIPv4Value;
const fsPromisesSpecifier = 'node:fs/promises';
const fsPromisesModule = await import(fsPromisesSpecifier);
const mkdirValue = isRecord(fsPromisesModule) ? fsPromisesModule['mkdir'] : undefined;
if (typeof mkdirValue !== 'function') {
    throw new TypeError('node:fs/promises の mkdir を取得できませんでした');
}
const mkdir = mkdirValue;
const writeFileValue = isRecord(fsPromisesModule) ? fsPromisesModule['writeFile'] : undefined;
if (typeof writeFileValue !== 'function') {
    throw new TypeError('node:fs/promises の writeFile を取得できませんでした');
}
const writeFile = writeFileValue;
const pathSpecifier = 'node:path';
const pathModule = await import(pathSpecifier);
const joinValue = isRecord(pathModule) ? pathModule['join'] : undefined;
if (typeof joinValue !== 'function') {
    throw new TypeError('node:path の join を取得できませんでした');
}
const join = joinValue;
const bufferSpecifier = 'node:buffer';
const bufferModule = await import(bufferSpecifier);
const bufferValue = isRecord(bufferModule) ? bufferModule['Buffer'] : undefined;
if (typeof bufferValue !== 'function') {
    throw new TypeError('node:buffer の Buffer を取得できませんでした');
}
const Buffer = bufferValue;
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
// 非公開・特殊用途帯域の正本は nonpublic.mjs（NONPUBLIC_CIDRS）。
// 自社ホストの A 記録に 1 つでも含まれれば、接続先として使わない（DNS リバインディング対策）。
const NONPUBLIC = new BlockList();
for (const [address, mask] of NONPUBLIC_CIDRS) {
    NONPUBLIC.addSubnet(address, mask, 'ipv4');
}
const LOOPBACK = new BlockList();
LOOPBACK.addSubnet('127.0.0.0', 8, 'ipv4');
const DNS_PIN_TIMEOUT_MS = 2500;
// 受けた例外から文字列の code だけを取る（Node の通信エラーは文字列の code を持つ）。
function errorCode(error) {
    if (error === null || (typeof error !== 'object' && typeof error !== 'function'))
        return undefined;
    const code = error['code'];
    return typeof code === 'string' ? code : undefined;
}
// 通信ログの status 用に code をそのまま返す（DOMException の数値 code 20 等も従来どおり素通しする）。
function errorStatusCode(error) {
    if (error === null || (typeof error !== 'object' && typeof error !== 'function'))
        return undefined;
    const code = error['code'];
    return typeof code === 'string' || typeof code === 'number' ? code : undefined;
}
function errorName(error) {
    if (error === null || (typeof error !== 'object' && typeof error !== 'function'))
        return undefined;
    const name = error['name'];
    return typeof name === 'string' ? name : undefined;
}
function errorMessage(error) {
    return error instanceof Error ? error.message : String(error);
}
// Promise の reject 理由は Error にする。Error はそのまま、非 Error は文言と code を写して包む。
function rejectionError(error) {
    if (error instanceof Error)
        return error;
    const wrapped = new Error(errorMessage(error));
    const code = errorStatusCode(error);
    if (code !== undefined)
        Object.assign(wrapped, { code });
    return wrapped;
}
// 中断理由を reject 用の Error にする（理由自体が Error ならそのまま。理由なしの中断は
// 従来の AbortError（code 20）と同じ形にする）。呼び出し側への再throwは throwIfAborted が理由そのものを使う。
function abortRejection(signal) {
    const reason = signal.reason;
    if (reason instanceof Error)
        return reason;
    if (reason === null || reason === undefined) {
        const fallback = Object.assign(new Error('This operation was aborted'), { code: 20 });
        fallback.name = 'AbortError';
        return fallback;
    }
    return rejectionError(reason);
}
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
async function resolvePinnedAddress(hostname, kind, { log, resolver, dnsTimeoutMs = DNS_PIN_TIMEOUT_MS, signal }) {
    throwIfAborted(signal);
    if (isIP(hostname))
        return hostname;
    const active = resolver ?? new Resolver();
    const started = performance.now();
    let timer;
    // 期限と外部中断のどちらが先に来ても cancel は 1 回だけにする（期限側の cancel と二重にしない）。
    let cancelled = false;
    const cancelOnce = () => {
        if (cancelled)
            return;
        cancelled = true;
        try {
            active.cancel();
        }
        catch { /* The deadline still applies. */ }
    };
    const deadline = new Promise((_resolve, reject) => {
        timer = setTimeout(() => {
            const error = Object.assign(new Error('DNS deadline reached.'), { code: 'ETIMEOUT' });
            reject(error);
            cancelOnce();
        }, dnsTimeoutMs);
    });
    // 外部信号（同意喪失など）が来たら、期限を待たずにその理由で止める（解決も止める）。
    let onAbort;
    const aborted = signal
        ? new Promise((_resolve, reject) => {
            onAbort = () => {
                reject(abortRejection(signal));
                cancelOnce();
            };
            signal.addEventListener('abort', onAbort, { once: true });
        })
        : null;
    let addresses;
    try {
        addresses = await Promise.race(aborted ? [active.resolve4(hostname), deadline, aborted] : [active.resolve4(hostname), deadline]);
    }
    catch (error) {
        log.push(logEntry('dns', 'resolve4', hostname, errorStatusCode(error) ?? 'error', 0, started));
        throwIfAborted(signal);
        throw new Error(`名前解決に失敗しました（${hostname}）`);
    }
    finally {
        clearTimeout(timer);
        if (signal && onAbort)
            signal.removeEventListener('abort', onAbort);
    }
    const addressList = Array.isArray(addresses) ? addresses : [];
    // 解決に同期して中断された場合、アドレスが返っても成功とは記録しない（中断として投げる）。
    if (signal?.aborted) {
        log.push(logEntry('dns', 'resolve4', hostname, 'aborted', addressList.length, started));
        throw signal.reason ?? new DOMException('This operation was aborted', 'AbortError');
    }
    const own = kind === 'own';
    const rejected = addressList.length === 0
        || addressList.some((address) => !isIPv4(address)
            || (own ? NONPUBLIC.check(address, 'ipv4') : !LOOPBACK.check(address, 'ipv4')));
    if (rejected) {
        log.push(logEntry('dns', 'resolve4', hostname, 'rejected', addressList.length, started));
        throw new Error(own
            ? `拒否: ${hostname} の接続先アドレスが公開 IPv4 の条件を満たしません`
            : `拒否: ${hostname} の接続先アドレスが loopback の条件を満たしません`);
    }
    log.push(logEntry('dns', 'resolve4', hostname, 'ok', addressList.length, started));
    return addressList[0];
}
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
    if (truncated)
        response.destroy?.();
    return { body: Buffer.concat(chunks, total), truncated };
}
// 外部信号（同意喪失など）と局所タイムアウトを合成した信号を返す。signal が無ければ従来どおり。
function requestSignal(signal, timeoutMs) {
    const timeout = AbortSignal.timeout(timeoutMs);
    return signal ? combineSignals([signal, timeout]) : timeout;
}
function pinnedRequestOnce(url, pinnedAddress, { timeoutMs, headers = {}, httpRequest, httpsRequest, signal }) {
    throwIfAborted(signal);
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
                signal: requestSignal(signal, timeoutMs),
            }, resolve);
        }
        catch (error) {
            reject(rejectionError(error));
            return;
        }
        req.on('error', reject);
        req.end();
    });
}
export async function fetchPage(url, { log, allowKinds = ['own'], timeoutMs = 15000, maxRedirects = 2, maxBytes = 2_000_000, resolver, dnsTimeoutMs, httpRequest = httpRequestDefault, httpsRequest = httpsRequestDefault, signal }) {
    throwIfAborted(signal);
    const startHost = new URL(url).host;
    const startTarget = guard(url, allowKinds);
    // 同じホストへの転送だけを追うため、解決と検証は対象ごとに 1 回で済む。
    const pinnedAddress = await resolvePinnedAddress(startTarget.host, startTarget.kind, { log, resolver, dnsTimeoutMs, signal });
    let current = url;
    for (let hop = 0; hop <= maxRedirects; hop += 1) {
        throwIfAborted(signal);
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
            signal,
        });
        const location = response.headers['location'];
        if (response.statusCode >= 300 && response.statusCode < 400 && typeof location === 'string') {
            log.push(logEntry('http', 'GET', current, response.statusCode, 0, started));
            response.destroy?.();
            current = new URL(location, current).href;
            continue;
        }
        const { body, truncated } = await readLimited(response, maxBytes);
        log.push(logEntry('http', 'GET', current, response.statusCode, body.length, started));
        const setCookies = response.headers['set-cookie'] ?? [];
        return {
            finalUrl: current,
            status: response.statusCode,
            headers: { ...response.headers },
            setCookies,
            body: body.toString('utf8'),
            truncated,
        };
    }
    throw new Error('リダイレクトの回数が上限を超えました');
}
export async function probeHttpRedirect(url, { log, allowKinds = ['own'], timeoutMs = 10000, resolver, dnsTimeoutMs, httpRequest = httpRequestDefault, httpsRequest = httpsRequestDefault, signal }) {
    throwIfAborted(signal);
    const target = guard(url, allowKinds);
    const pinnedAddress = await resolvePinnedAddress(target.host, target.kind, { log, resolver, dnsTimeoutMs, signal });
    const started = performance.now();
    const response = await pinnedRequestOnce(url, pinnedAddress, {
        timeoutMs,
        headers: { 'user-agent': USER_AGENT },
        httpRequest,
        httpsRequest,
        signal,
    });
    const location = response.headers['location'];
    response.destroy?.();
    log.push(logEntry('http', 'GET', url, response.statusCode, 0, started));
    return { status: response.statusCode, location: typeof location === 'string' ? new URL(location, url).href : null };
}
export async function probeCert(host, { log, timeoutMs = 10000, port = 443, allowKinds = ['own'], resolver, dnsTimeoutMs, tlsConnect = tlsConnectDefault, signal }) {
    throwIfAborted(signal);
    const target = guard(`https://${host}/`, allowKinds);
    const pinnedAddress = await resolvePinnedAddress(target.host, target.kind, { log, resolver, dnsTimeoutMs, signal });
    // 解決の直後・接続の前に再確認する（解決中に中断され、解決側がアドレスを返しても接続しない）。
    throwIfAborted(signal);
    return new Promise((resolve) => {
        const started = performance.now();
        const label = `${host}:${port}`;
        let done = false;
        let onAbort;
        const finish = (value, status) => {
            if (done)
                return;
            done = true;
            if (signal && onAbort)
                signal.removeEventListener('abort', onAbort);
            log.push(logEntry('tls', 'CONNECT', label, status, 0, started));
            resolve(value);
        };
        const socket = tlsConnect({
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
        }, () => {
            const cert = socket.getPeerCertificate();
            const authorized = socket.authorized === true;
            socket.end();
            finish({
                validTo: cert.valid_to ? new Date(cert.valid_to) : null,
                authorized,
                error: authorized ? null : socket.authorizationError ?? 'unauthorized',
            }, 'ok');
        });
        // 中断理由の表示ラベル。理由が無い中断（abort(null) など）は AbortError とする。
        const abortLabel = () => {
            const reason = signal?.reason;
            if (!reason)
                return 'AbortError';
            if (typeof reason === 'string')
                return reason;
            const record = (typeof reason === 'object' || typeof reason === 'function') ? reason : {};
            if (record['name'] === 'AbortError')
                return 'AbortError';
            const code = record['code'];
            if (typeof code === 'string')
                return code;
            const name = record['name'];
            if (typeof name === 'string')
                return name;
            const message = record['message'];
            return typeof message === 'string' ? message : 'AbortError';
        };
        // 外部信号ではソケットの error だけに頼らず直接 finish する（理由が無い中断や無言の破棄では
        // close しか来ず、error の待ちだけでは滞留するため。失敗として finish し、工程境界の確認へ委ねる）。
        const finishAborted = () => {
            finish({ validTo: null, authorized: false, error: abortLabel() }, abortLabel());
            socket.destroy?.(signal?.reason ?? undefined);
        };
        socket.on('error', (error) => {
            const code = errorStatusCode(error);
            finish({ validTo: null, authorized: false, error: code ?? errorMessage(error) }, code ?? 'error');
        });
        socket.on('timeout', () => {
            socket.destroy();
            finish({ validTo: null, authorized: false, error: 'timeout' }, 'timeout');
        });
        // error も timeout も無く close だけ来た場合も finish する（無言の破棄で滞留させない）。
        socket.on('close', () => {
            const closeLabel = signal?.aborted ? abortLabel() : 'closed';
            finish({ validTo: null, authorized: false, error: closeLabel }, closeLabel);
        });
        if (signal?.aborted) {
            // tlsConnect のあいだに中断済みになった場合、登録したリスナーは二度と発火しないため直接 finish する。
            finishAborted();
        }
        else if (signal) {
            onAbort = () => { finishAborted(); };
            signal.addEventListener('abort', onAbort, { once: true });
        }
    });
}
// 記録がないこと（ENODATA・ENOTFOUND）は []。確認できなかったこと（タイムアウトや SERVFAIL など）は null。
// null は「未確認」として扱い、「記録なし」と混同しない（A7：D-08）。
const NO_RECORD_CODES = new Set(['ENODATA', 'ENOTFOUND']);
async function lookup(kind, name, log, resolver, timeoutMs, signal) {
    throwIfAborted(signal);
    const started = performance.now();
    let timer;
    // 期限と外部中断のどちらが先に来ても cancel は 1 回だけにする（期限側の cancel と二重にしない）。
    let cancelled = false;
    const cancelOnce = () => {
        if (cancelled)
            return;
        cancelled = true;
        try {
            resolver.cancel();
        }
        catch { /* The deadline still applies. */ }
    };
    const timeout = new Promise((_resolve, reject) => {
        timer = setTimeout(() => {
            const error = Object.assign(new Error('DNS deadline reached.'), { code: 'ETIMEOUT' });
            reject(error);
            cancelOnce();
        }, timeoutMs);
    });
    // 外部信号が来たら、期限を待たずにその理由で止める（「未確認」として続けない。解決も止める）。
    let onAbort;
    const aborted = signal
        ? new Promise((_resolve, reject) => {
            onAbort = () => {
                reject(abortRejection(signal));
                cancelOnce();
            };
            signal.addEventListener('abort', onAbort, { once: true });
        })
        : null;
    try {
        const rows = await Promise.race(aborted ? [resolver[kind](name), timeout, aborted] : [resolver[kind](name), timeout]);
        // 応答が無い（undefined・null）場合は記録なしではなく未確認として扱う（従来どおり）。
        if (rows === null || rows === undefined) {
            log.push(logEntry('dns', kind, name, 'error', 0, started));
            throwIfAborted(signal);
            return null;
        }
        log.push(logEntry('dns', kind, name, 'ok', Array.isArray(rows) ? rows.length : 0, started));
        return rows;
    }
    catch (error) {
        const code = errorCode(error);
        log.push(logEntry('dns', kind, name, errorStatusCode(error) ?? 'error', 0, started));
        throwIfAborted(signal);
        return code !== undefined && NO_RECORD_CODES.has(code) ? [] : null;
    }
    finally {
        clearTimeout(timer);
        if (signal && onAbort)
            signal.removeEventListener('abort', onAbort);
    }
}
export async function probeDns(domain, { log, dkimSelector, allowKinds = ['own'], timeoutMs = 2500, resolver = new Resolver(), signal }) {
    throwIfAborted(signal);
    guard(`https://${domain}/`, allowKinds);
    if (dkimSelector && !DKIM_SELECTOR.test(dkimSelector)) {
        throw new Error('DKIM のセレクタは英数字・ハイフン・アンダースコアの 63 文字以内で指定します');
    }
    // 各項目は、記録の配列、または null（確認できず）を返す。
    const txt = async (name) => {
        const rows = await lookup('resolveTxt', name, log, resolver, timeoutMs, signal);
        return rows === null ? null : rows.map((chunks) => chunks.join(''));
    };
    const apex = await txt(domain);
    const dmarc = await txt(`_dmarc.${domain}`);
    const mxRows = await lookup('resolveMx', domain, log, resolver, timeoutMs, signal);
    const mx = mxRows === null ? null : mxRows.map((row) => {
        const record = row;
        return `${String(record.priority)} ${String(record.exchange)}`;
    });
    const caaRows = await lookup('resolveCaa', domain, log, resolver, timeoutMs, signal);
    const caa = caaRows === null
        ? null
        : caaRows.map((row) => Object.entries(row).filter(([key]) => key !== 'critical').map(([key, value]) => `${key}=${String(value)}`).join(' '));
    const dkim = dkimSelector ? await txt(`${dkimSelector}._domainkey.${domain}`) : [];
    return { spf: apex, dmarc, mx, caa, dkim };
}
async function fetchScriptOnce(url, pinnedAddress, { maxBytes, timeoutMs, httpRequest, httpsRequest, signal }) {
    const response = await pinnedRequestOnce(url, pinnedAddress, {
        timeoutMs,
        headers: { 'user-agent': USER_AGENT },
        httpRequest,
        httpsRequest,
        signal,
    });
    if (response.statusCode >= 300 && response.statusCode < 400) {
        response.destroy?.();
        return { status: response.statusCode, body: Buffer.alloc(0) };
    }
    const { body } = await readLimited(response, maxBytes);
    return { status: response.statusCode, body };
}
export async function fetchScripts(urls, { outDir, log, allowKinds = ['own'], maxFiles = 20, maxBytes = 1_000_000, timeoutMs = 15000, resolver, dnsTimeoutMs, httpRequest = httpRequestDefault, httpsRequest = httpsRequestDefault, signal, assertConsent }) {
    if (assertConsent !== undefined && typeof assertConsent !== 'function') {
        throw new TypeError('assertConsent は関数を指定してください');
    }
    await mkdir(outDir, { recursive: true });
    const saved = [];
    // ホストごとに 1 回だけ解決・検証し、固定アドレスを使い回す。検証に落ちた対象は要求せずに止める。
    const pinnedByHost = new Map();
    for (const [index, url] of urls.slice(0, maxFiles).entries()) {
        // 取得と取得の間でも再検証する。ここで投げれば残りは取得しない（工程境界だけでは遅い）。
        assertConsent?.();
        throwIfAborted(signal);
        const target = guard(url, allowKinds);
        if (!pinnedByHost.has(target.host)) {
            pinnedByHost.set(target.host, await resolvePinnedAddress(target.host, target.kind, { log, resolver, dnsTimeoutMs, signal }));
        }
        const started = performance.now();
        let fetched;
        try {
            fetched = await fetchScriptOnce(url, pinnedByHost.get(target.host), { maxBytes, timeoutMs, httpRequest, httpsRequest, signal });
        }
        catch (error) {
            // 外部信号による中断は個別の通信失敗として扱わず、残りを止める。局所タイムアウトは従来どおり次へ進む。
            if (signal?.aborted)
                throwIfAborted(signal);
            log.push(logEntry('http', 'GET', url, errorName(error) ?? 'error', 0, started));
            continue;
        }
        log.push(logEntry('http', 'GET', url, fetched.status, fetched.body.length, started));
        if (fetched.status !== 200)
            continue;
        const file = join(outDir, `${String(index + 1).padStart(2, '0')}.js`);
        await writeFile(file, fetched.body);
        saved.push({ url: redactUrl(url), file, bytes: fetched.body.length });
    }
    return saved;
}
