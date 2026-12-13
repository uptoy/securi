/**
 * web-asset-reader.mts — 同一オリジン JS/CSS 本体の実 reader。
 *
 * web-assets.mts の AssetReader インタフェースを実装する。作法は
 * web-passive.mjs の createPinnedScriptReader / createPinnedPageReader に倣う:
 * - 接続先は呼び出し側が解決した公開 IPv4 に固定する (IP ピンニング)。
 *   ホスト名解決は行わず、固定 IPv4 以外へ接続しない。
 * - TLS は rejectUnauthorized: true とし、checkServerIdentity で
 *   登録ホスト名との一致を検証する (ホスト名一致を強制)。
 * - 取得 URL は factory の origin と完全一致する同一オリジン URL のみ許可する。
 *   プロトコル・資格情報・フラグメント・非正規表記は拒否する。
 * - リダイレクトは追従しない (1 回の GET のみ)。3xx は失敗として返す。
 * - サイズ上限 (maxBytes) を Content-Length と実受信バイト数の両方で強制する。
 *
 * 戻り値は web-assets.mts が期待する { status, bodyText } 形。成功は 2xx の
 * 本体がある場合のみ。それ以外 (上限超過・非 2xx・型不一致・接続失敗) は
 * WebAssetReaderError で明示的に失敗とし、成功扱いにしない。
 *
 * 実ネットワーク送信は https.request に委譲する。テストでは注入した
 * フェイク送信で検証し、実サイトへは接続しない。
 *
 * 型について: 本プロジェクトには @types/node が無いため、node:* モジュールは
 * 実行時に動的 import し、unknown から実行時検証して構造型へ絞る。
 * 送信関数と証明書検証関数は注入できる (既定は node:https / node:tls)。
 */
const MAX_URL_LENGTH = 8192;
const MAX_TIMEOUT_MS = 120_000;
const MAX_HEADER_SIZE = 16_384;
const MAX_ERROR_LENGTH = 200;
// web-passive.mjs の NONPUBLIC と同一の特殊用途 / 非公開 IPv4 帯域。
// factory はこれらへ固定した接続を許可しない。
const NONPUBLIC_SUBNETS = [
    [0x00000000, 8], // 0.0.0.0/8
    [0x0a000000, 8], // 10.0.0.0/8
    [0x64400000, 10], // 100.64.0.0/10
    [0x7f000000, 8], // 127.0.0.0/8
    [0xa9fe0000, 16], // 169.254.0.0/16
    [0xac100000, 12], // 172.16.0.0/12
    [0xc0000000, 24], // 192.0.0.0/24
    [0xc0000200, 24], // 192.0.2.0/24
    [0xc0586300, 24], // 192.88.99.0/24
    [0xc0a80000, 16], // 192.168.0.0/16
    [0xc6120000, 15], // 198.18.0.0/15
    [0xc6336400, 24], // 198.51.100.0/24
    [0xcb007100, 24], // 203.0.113.0/24
    [0xe0000000, 3], // 224.0.0.0/3 (予約・ブロードキャスト側)
];
const HOST_LABEL = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const SCRIPT_MEDIA_TYPE = /^(?:application|text)\/(?:x-)?(?:javascript|ecmascript)$/;
const CHARSET_PARAMETER = /;\s*charset\s*=\s*"?([^"\s;]+)/i;
export class WebAssetReaderError extends Error {
    code;
    status;
    constructor(code, message, options) {
        super(message, options !== undefined ? { cause: options.cause } : undefined);
        this.name = "WebAssetReaderError";
        this.code = code;
        this.status = options?.status ?? null;
    }
}
// --- 実行時検証ユーティリティ (unknown 受け取り) ---
function isRecord(value) {
    return typeof value === "object" && value !== null && !Array.isArray(value);
}
function parseIPv4(value) {
    const parts = value.split(".");
    if (parts.length !== 4) {
        return null;
    }
    let result = 0;
    for (const part of parts) {
        if (!/^(0|[1-9][0-9]{0,2})$/.test(part)) {
            return null;
        }
        const octet = Number(part);
        if (octet > 255) {
            return null;
        }
        result = result * 256 + octet;
    }
    return result;
}
function isPublicIPv4(value) {
    const ip = parseIPv4(value);
    if (ip === null) {
        return false;
    }
    for (const [base, prefix] of NONPUBLIC_SUBNETS) {
        const shift = 32 - prefix;
        if ((ip >>> shift) === (base >>> shift)) {
            return false;
        }
    }
    return true;
}
function normalizePinnedHost(raw) {
    const fail = () => new WebAssetReaderError("asset-endpoint-not-allowed", "公開 IPv4 に固定した許可ホストが必要です。");
    if (typeof raw !== "string" || raw.length === 0 || raw.length > 253) {
        throw fail();
    }
    const host = raw.toLowerCase();
    const labels = host.split(".");
    const lastLabel = labels.at(-1);
    if (labels.length < 2 ||
        labels.some((label) => !HOST_LABEL.test(label)) ||
        lastLabel === undefined ||
        !/[a-z]/.test(lastLabel)) {
        throw fail();
    }
    let canonical;
    try {
        canonical = new URL(`https://${host}/`).hostname;
    }
    catch {
        throw fail();
    }
    if (canonical !== host) {
        throw fail();
    }
    return host;
}
function normalizePinnedAddress(raw) {
    if (typeof raw !== "string" || !isPublicIPv4(raw)) {
        throw new WebAssetReaderError("asset-endpoint-not-allowed", "公開 IPv4 に固定した許可ホストが必要です。");
    }
    return raw;
}
// --- 既定の送信関数・証明書検証関数の遅延読込 (node:* 型なし対策) ---
let cachedHttpsRequest = null;
let cachedCheckServerIdentity = null;
function loadHttpsRequest() {
    cachedHttpsRequest ??= (async () => {
        const specifier = "node:https";
        const mod = await import(specifier);
        if (!isRecord(mod)) {
            throw new WebAssetReaderError("asset-request-failed", "HTTPS 送信関数を取得できませんでした。");
        }
        const requestFn = mod["request"];
        if (typeof requestFn !== "function") {
            throw new WebAssetReaderError("asset-request-failed", "HTTPS 送信関数を取得できませんでした。");
        }
        return requestFn;
    })();
    return cachedHttpsRequest;
}
function loadCheckServerIdentity() {
    cachedCheckServerIdentity ??= (async () => {
        const specifier = "node:tls";
        const mod = await import(specifier);
        if (!isRecord(mod)) {
            throw new WebAssetReaderError("asset-request-failed", "証明書検証関数を取得できませんでした。");
        }
        const checkFn = mod["checkServerIdentity"];
        if (typeof checkFn !== "function") {
            throw new WebAssetReaderError("asset-request-failed", "証明書検証関数を取得できませんでした。");
        }
        return checkFn;
    })();
    return cachedCheckServerIdentity;
}
function invalidRequest(message) {
    return new WebAssetReaderError("asset-request-invalid", message);
}
function parseAssetRequest(raw, factoryOrigin) {
    if (!isRecord(raw)) {
        throw invalidRequest("asset request must be an object");
    }
    const urlRaw = raw["url"];
    if (typeof urlRaw !== "string" || urlRaw.length === 0 || urlRaw.length > MAX_URL_LENGTH) {
        throw invalidRequest("asset request url must be a string within length limit");
    }
    const originRaw = raw["origin"];
    if (typeof originRaw !== "string" || originRaw.length === 0) {
        throw invalidRequest("asset request origin must be a string");
    }
    let parsedOrigin;
    try {
        parsedOrigin = new URL(originRaw);
    }
    catch {
        throw invalidRequest("asset request origin is not a valid URL");
    }
    let url;
    try {
        url = new URL(urlRaw);
    }
    catch {
        throw invalidRequest("asset request url is not a valid URL");
    }
    const kindRaw = raw["kind"];
    if (kindRaw !== "script" && kindRaw !== "stylesheet") {
        throw invalidRequest("asset request kind must be script or stylesheet");
    }
    const timeoutRaw = raw["timeoutMs"];
    if (typeof timeoutRaw !== "number" ||
        !Number.isSafeInteger(timeoutRaw) ||
        timeoutRaw < 1 ||
        timeoutRaw > MAX_TIMEOUT_MS) {
        throw invalidRequest("asset request timeoutMs must be an integer in range");
    }
    const maxBytesRaw = raw["maxBytes"];
    if (typeof maxBytesRaw !== "number" ||
        !Number.isSafeInteger(maxBytesRaw) ||
        maxBytesRaw < 1) {
        throw invalidRequest("asset request maxBytes must be a positive integer");
    }
    if (raw["redirect"] !== "error") {
        throw invalidRequest("asset request redirect must be error");
    }
    // 同一オリジン検証: factory の origin と完全一致する URL のみ許可する。
    // 資格情報・フラグメント・非正規表記は pinned reader と同じく拒否する。
    if (parsedOrigin.origin !== factoryOrigin ||
        url.protocol !== "https:" ||
        url.origin !== factoryOrigin ||
        url.username.length > 0 ||
        url.password.length > 0 ||
        url.hash.length > 0 ||
        urlRaw !== factoryOrigin + url.pathname + url.search) {
        throw new WebAssetReaderError("asset-url-not-allowed", "許可した同一オリジンの資産 URL ではありません。");
    }
    return { url, kind: kindRaw, timeoutMs: timeoutRaw, maxBytes: maxBytesRaw };
}
// --- レスポンス検証と本文読み取り (pinned reader の作法に倣う) ---
function typeMismatch(message) {
    return new WebAssetReaderError("asset-type-mismatch", message);
}
function safeDestroy(response) {
    try {
        response.destroy();
    }
    catch {
        // 破棄失敗で本来の失敗理由を覆さない。
    }
}
function headerText(headers, name) {
    const value = headers[name];
    if (value === undefined) {
        return undefined;
    }
    if (typeof value !== "string") {
        throw typeMismatch(`response header ${name} has an invalid type`);
    }
    return value;
}
function validateContentType(contentType, kind) {
    if (contentType === undefined || contentType.trim().length === 0) {
        return;
    }
    const charset = CHARSET_PARAMETER.exec(contentType)?.[1];
    if (charset !== undefined && !/^utf-?8$/i.test(charset)) {
        throw typeMismatch("response charset is not utf-8");
    }
    const mediaType = contentType.split(";", 1)[0]?.trim().toLowerCase() ?? "";
    const matches = kind === "script"
        ? SCRIPT_MEDIA_TYPE.test(mediaType)
        : mediaType === "text/css";
    if (!matches) {
        throw typeMismatch("response content-type does not match asset kind");
    }
}
async function readAssetResponse(response, kind, maxBytes, signal) {
    const statusRaw = response.statusCode;
    if (typeof statusRaw !== "number" ||
        !Number.isInteger(statusRaw) ||
        statusRaw < 100 ||
        statusRaw > 599) {
        safeDestroy(response);
        throw typeMismatch("response statusCode has an invalid type");
    }
    const status = statusRaw;
    if (status < 200 || status >= 300) {
        // リダイレクトは追従しない。非 2xx は成功扱いにしない。
        safeDestroy(response);
        const hint = status >= 300 && status < 400 ? " (redirect not followed)" : "";
        throw new WebAssetReaderError("asset-http-error", `asset request failed with HTTP ${status}${hint}`, { status });
    }
    const headersRaw = response.headers;
    if (!isRecord(headersRaw)) {
        safeDestroy(response);
        throw typeMismatch("response headers have an invalid type");
    }
    const encoding = headerText(headersRaw, "content-encoding");
    if (encoding !== undefined && encoding.toLowerCase() !== "identity") {
        safeDestroy(response);
        throw typeMismatch("response content-encoding is not identity");
    }
    const contentLength = headerText(headersRaw, "content-length");
    if (contentLength !== undefined) {
        if (!/^[0-9]+$/.test(contentLength)) {
            safeDestroy(response);
            throw typeMismatch("response content-length has an invalid type");
        }
        const declared = Number(contentLength);
        if (!Number.isSafeInteger(declared)) {
            safeDestroy(response);
            throw typeMismatch("response content-length has an invalid type");
        }
        if (declared > maxBytes) {
            safeDestroy(response);
            throw new WebAssetReaderError("asset-too-large", "asset response exceeds size limit", { status });
        }
    }
    validateContentType(headerText(headersRaw, "content-type"), kind);
    const chunks = [];
    let total = 0;
    for await (const chunk of response) {
        if (!(chunk instanceof Uint8Array)) {
            safeDestroy(response);
            throw typeMismatch("response chunk has an invalid type");
        }
        total += chunk.byteLength;
        if (total > maxBytes) {
            safeDestroy(response);
            throw new WebAssetReaderError("asset-too-large", "asset response exceeds size limit", { status });
        }
        chunks.push(chunk);
    }
    if (signal.aborted) {
        throw new WebAssetReaderError("asset-request-failed", "asset request timed out", { status });
    }
    if (response.complete !== true) {
        throw new WebAssetReaderError("asset-request-failed", "asset response is incomplete", { status });
    }
    const bytes = new Uint8Array(total);
    let offset = 0;
    for (const chunk of chunks) {
        bytes.set(chunk, offset);
        offset += chunk.byteLength;
    }
    let bodyText;
    try {
        bodyText = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
    }
    catch {
        throw typeMismatch("response body is not valid utf-8");
    }
    return { status, bodyText };
}
function requestFailure(cause) {
    if (cause instanceof WebAssetReaderError) {
        return cause;
    }
    const message = cause instanceof Error ? cause.message : "asset request failed";
    const trimmed = message.trim().slice(0, MAX_ERROR_LENGTH);
    return new WebAssetReaderError("asset-request-failed", trimmed.length > 0 ? `asset request failed: ${trimmed}` : "asset request failed", { cause });
}
// --- factory: pinned reader (web-passive.mjs の createPinnedScriptReader と同作法) ---
function normalizeFactoryOptions(raw) {
    if (raw === undefined) {
        return {};
    }
    if (!isRecord(raw)) {
        throw invalidRequest("asset reader options must be an object");
    }
    const httpsRequestRaw = raw["httpsRequest"];
    if (httpsRequestRaw !== undefined && typeof httpsRequestRaw !== "function") {
        throw invalidRequest("asset reader httpsRequest must be a function");
    }
    const checkRaw = raw["checkServerIdentity"];
    if (checkRaw !== undefined && typeof checkRaw !== "function") {
        throw invalidRequest("asset reader checkServerIdentity must be a function");
    }
    return {
        ...(typeof httpsRequestRaw === "function"
            ? { httpsRequest: httpsRequestRaw }
            : {}),
        ...(typeof checkRaw === "function"
            ? { checkServerIdentity: checkRaw }
            : {}),
    };
}
/**
 * IP 固定・証明書検証つき同一オリジン資産 reader を作る。
 * host は登録ホスト名、address は呼び出し側が解決した公開 IPv4。
 * 戻り値は web-assets.mts の AssetReader としてそのまま注入できる。
 */
export function createPinnedAssetReader(host, address, options) {
    const pinnedHost = normalizePinnedHost(host);
    const pinnedAddress = normalizePinnedAddress(address);
    const deps = normalizeFactoryOptions(options);
    const factoryOrigin = `https://${pinnedHost}`;
    return async (request) => {
        const parsed = parseAssetRequest(request, factoryOrigin);
        let httpsRequest;
        let checkServerIdentity;
        try {
            httpsRequest = deps.httpsRequest ?? (await loadHttpsRequest());
            checkServerIdentity = deps.checkServerIdentity ?? (await loadCheckServerIdentity());
        }
        catch (err) {
            throw requestFailure(err);
        }
        const signal = AbortSignal.timeout(parsed.timeoutMs);
        const requestOptions = {
            hostname: pinnedAddress,
            servername: pinnedHost,
            rejectUnauthorized: true,
            checkServerIdentity: (_hostname, certificate) => checkServerIdentity(pinnedHost, certificate),
            port: 443,
            family: 4,
            agent: false,
            method: "GET",
            path: parsed.url.pathname + parsed.url.search,
            headers: {
                host: pinnedHost,
                connection: "close",
                "accept-encoding": "identity",
            },
            maxHeaderSize: MAX_HEADER_SIZE,
            signal,
        };
        return new Promise((resolve, reject) => {
            let req;
            try {
                req = httpsRequest(requestOptions, (response) => {
                    readAssetResponse(response, parsed.kind, parsed.maxBytes, signal)
                        .then(resolve, (err) => {
                        reject(requestFailure(err));
                    })
                        .finally(() => {
                        safeDestroy(response);
                    });
                });
            }
            catch (err) {
                reject(requestFailure(err));
                return;
            }
            req.on("error", (error) => {
                reject(requestFailure(error));
            });
            req.end();
        });
    };
}
