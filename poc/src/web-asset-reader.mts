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

import type {
  AssetKind,
  AssetReader,
  AssetReaderRequest,
  AssetReaderResult,
} from "./web-assets.mjs";
import { combineSignals } from "./web-abort.mjs";
// 非公開帯域の判定は nonpublic.mjs の isPublicIPv4（正本）。
import { isPublicIPv4 } from "./nonpublic.mjs";

const MAX_URL_LENGTH = 8192;
const MAX_TIMEOUT_MS = 120_000;
const MAX_HEADER_SIZE = 16_384;
const MAX_ERROR_LENGTH = 200;

const HOST_LABEL = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const SCRIPT_MEDIA_TYPE = /^(?:application|text)\/(?:x-)?(?:javascript|ecmascript)$/;
const CHARSET_PARAMETER = /;\s*charset\s*=\s*"?([^"\s;]+)/i;

export interface HttpsRequestOptions {
  readonly hostname: string;
  readonly servername: string;
  readonly rejectUnauthorized: boolean;
  readonly checkServerIdentity: (
    hostname: string,
    certificate: unknown,
  ) => Error | undefined;
  readonly port: number;
  readonly family: number;
  readonly agent: boolean;
  readonly method: string;
  readonly path: string;
  readonly headers: Readonly<Record<string, string>>;
  readonly maxHeaderSize: number;
  readonly signal: AbortSignal;
}

export interface HttpsResponseLike {
  readonly statusCode: unknown;
  readonly headers: unknown;
  readonly complete: unknown;
  destroy(): void;
  [Symbol.asyncIterator](): AsyncIterator<unknown>;
}

export interface HttpsRequestLike {
  on(event: "error", listener: (error: Error) => void): void;
  end(): void;
}

export type HttpsRequestFn = (
  options: HttpsRequestOptions,
  callback: (response: HttpsResponseLike) => void,
) => HttpsRequestLike;

export type CheckServerIdentityFn = (
  hostname: string,
  certificate: unknown,
) => Error | undefined;

export interface CreatePinnedAssetReaderOptions {
  readonly httpsRequest?: HttpsRequestFn;
  readonly checkServerIdentity?: CheckServerIdentityFn;
  readonly signal?: AbortSignal;
}

export class WebAssetReaderError extends Error {
  readonly code: string;
  readonly status: number | null;

  constructor(
    code: string,
    message: string,
    options?: { readonly status?: number; readonly cause?: unknown },
  ) {
    super(message, options !== undefined ? { cause: options.cause } : undefined);
    this.name = "WebAssetReaderError";
    this.code = code;
    this.status = options?.status ?? null;
  }
}

// --- 実行時検証ユーティリティ (unknown 受け取り) ---

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function normalizePinnedHost(raw: unknown): string {
  const fail = (): WebAssetReaderError =>
    new WebAssetReaderError(
      "asset-endpoint-not-allowed",
      "公開 IPv4 に固定した許可ホストが必要です。",
    );
  if (typeof raw !== "string" || raw.length === 0 || raw.length > 253) {
    throw fail();
  }
  const host = raw.toLowerCase();
  const labels = host.split(".");
  const lastLabel = labels.at(-1);
  if (
    labels.length < 2 ||
    labels.some((label: string): boolean => !HOST_LABEL.test(label)) ||
    lastLabel === undefined ||
    !/[a-z]/.test(lastLabel)
  ) {
    throw fail();
  }
  let canonical: string;
  try {
    canonical = new URL(`https://${host}/`).hostname;
  } catch {
    throw fail();
  }
  if (canonical !== host) {
    throw fail();
  }
  return host;
}

function normalizePinnedAddress(raw: unknown): string {
  if (typeof raw !== "string" || !isPublicIPv4(raw)) {
    throw new WebAssetReaderError(
      "asset-endpoint-not-allowed",
      "公開 IPv4 に固定した許可ホストが必要です。",
    );
  }
  return raw;
}

// --- 既定の送信関数・証明書検証関数の遅延読込 (node:* 型なし対策) ---

let cachedHttpsRequest: Promise<HttpsRequestFn> | null = null;
let cachedCheckServerIdentity: Promise<CheckServerIdentityFn> | null = null;

function loadHttpsRequest(): Promise<HttpsRequestFn> {
  cachedHttpsRequest ??= (async (): Promise<HttpsRequestFn> => {
    const specifier: string = "node:https";
    const mod: unknown = await import(specifier);
    if (!isRecord(mod)) {
      throw new WebAssetReaderError(
        "asset-request-failed",
        "HTTPS 送信関数を取得できませんでした。",
      );
    }
    const requestFn: unknown = mod["request"];
    if (typeof requestFn !== "function") {
      throw new WebAssetReaderError(
        "asset-request-failed",
        "HTTPS 送信関数を取得できませんでした。",
      );
    }
    return requestFn as HttpsRequestFn;
  })();
  return cachedHttpsRequest;
}

function loadCheckServerIdentity(): Promise<CheckServerIdentityFn> {
  cachedCheckServerIdentity ??= (async (): Promise<CheckServerIdentityFn> => {
    const specifier: string = "node:tls";
    const mod: unknown = await import(specifier);
    if (!isRecord(mod)) {
      throw new WebAssetReaderError(
        "asset-request-failed",
        "証明書検証関数を取得できませんでした。",
      );
    }
    const checkFn: unknown = mod["checkServerIdentity"];
    if (typeof checkFn !== "function") {
      throw new WebAssetReaderError(
        "asset-request-failed",
        "証明書検証関数を取得できませんでした。",
      );
    }
    return checkFn as CheckServerIdentityFn;
  })();
  return cachedCheckServerIdentity;
}

// --- reader リクエストの実行時検証 ---

interface ParsedAssetRequest {
  readonly url: URL;
  readonly kind: AssetKind;
  readonly timeoutMs: number;
  readonly maxBytes: number;
}

function invalidRequest(message: string): WebAssetReaderError {
  return new WebAssetReaderError("asset-request-invalid", message);
}

function parseAssetRequest(raw: unknown, factoryOrigin: string): ParsedAssetRequest {
  if (!isRecord(raw)) {
    throw invalidRequest("asset request must be an object");
  }
  const urlRaw: unknown = raw["url"];
  if (typeof urlRaw !== "string" || urlRaw.length === 0 || urlRaw.length > MAX_URL_LENGTH) {
    throw invalidRequest("asset request url must be a string within length limit");
  }
  const originRaw: unknown = raw["origin"];
  if (typeof originRaw !== "string" || originRaw.length === 0) {
    throw invalidRequest("asset request origin must be a string");
  }
  let parsedOrigin: URL;
  try {
    parsedOrigin = new URL(originRaw);
  } catch {
    throw invalidRequest("asset request origin is not a valid URL");
  }
  let url: URL;
  try {
    url = new URL(urlRaw);
  } catch {
    throw invalidRequest("asset request url is not a valid URL");
  }
  const kindRaw: unknown = raw["kind"];
  if (kindRaw !== "script" && kindRaw !== "stylesheet") {
    throw invalidRequest("asset request kind must be script or stylesheet");
  }
  const timeoutRaw: unknown = raw["timeoutMs"];
  if (
    typeof timeoutRaw !== "number" ||
    !Number.isSafeInteger(timeoutRaw) ||
    timeoutRaw < 1 ||
    timeoutRaw > MAX_TIMEOUT_MS
  ) {
    throw invalidRequest("asset request timeoutMs must be an integer in range");
  }
  const maxBytesRaw: unknown = raw["maxBytes"];
  if (
    typeof maxBytesRaw !== "number" ||
    !Number.isSafeInteger(maxBytesRaw) ||
    maxBytesRaw < 1
  ) {
    throw invalidRequest("asset request maxBytes must be a positive integer");
  }
  if (raw["redirect"] !== "error") {
    throw invalidRequest("asset request redirect must be error");
  }
  // 同一オリジン検証: factory の origin と完全一致する URL のみ許可する。
  // 資格情報・フラグメント・非正規表記は pinned reader と同じく拒否する。
  if (
    parsedOrigin.origin !== factoryOrigin ||
    url.protocol !== "https:" ||
    url.origin !== factoryOrigin ||
    url.username.length > 0 ||
    url.password.length > 0 ||
    url.hash.length > 0 ||
    urlRaw !== factoryOrigin + url.pathname + url.search
  ) {
    throw new WebAssetReaderError(
      "asset-url-not-allowed",
      "許可した同一オリジンの資産 URL ではありません。",
    );
  }
  return { url, kind: kindRaw, timeoutMs: timeoutRaw, maxBytes: maxBytesRaw };
}

// --- レスポンス検証と本文読み取り (pinned reader の作法に倣う) ---

function typeMismatch(message: string, status?: number): WebAssetReaderError {
  return new WebAssetReaderError(
    "asset-type-mismatch",
    message,
    status !== undefined ? { status } : undefined,
  );
}

function safeDestroy(response: HttpsResponseLike): void {
  try {
    response.destroy();
  } catch {
    // 破棄失敗で本来の失敗理由を覆さない。
  }
}

function headerText(headers: Record<string, unknown>, name: string): string | undefined {
  const value: unknown = headers[name];
  if (value === undefined) {
    return undefined;
  }
  if (typeof value !== "string") {
    throw typeMismatch(`response header ${name} has an invalid type`);
  }
  return value;
}

function validateContentType(
  contentType: string | undefined,
  kind: AssetKind,
  status: number,
): void {
  if (contentType === undefined || contentType.trim().length === 0) {
    // Content-Type なしの 2xx 本文は種別一致を確認できないため成功にしない。
    throw typeMismatch("response content-type is missing", status);
  }
  const charset = CHARSET_PARAMETER.exec(contentType)?.[1];
  if (charset !== undefined && !/^utf-?8$/i.test(charset)) {
    throw typeMismatch("response charset is not utf-8", status);
  }
  const mediaType =
    contentType.split(";", 1)[0]?.trim().toLowerCase() ?? "";
  const matches =
    kind === "script"
      ? SCRIPT_MEDIA_TYPE.test(mediaType)
      : mediaType === "text/css";
  if (!matches) {
    throw typeMismatch("response content-type does not match asset kind", status);
  }
}

interface AssetResponseBody {
  readonly status: number;
  readonly bodyText: string;
}

async function readAssetResponse(
  response: HttpsResponseLike,
  kind: AssetKind,
  maxBytes: number,
  signal: AbortSignal,
): Promise<AssetResponseBody> {
  const statusRaw: unknown = response.statusCode;
  if (
    typeof statusRaw !== "number" ||
    !Number.isInteger(statusRaw) ||
    statusRaw < 100 ||
    statusRaw > 599
  ) {
    safeDestroy(response);
    throw typeMismatch("response statusCode has an invalid type");
  }
  const status = statusRaw;
  if (status < 200 || status >= 300) {
    // リダイレクトは追従しない。非 2xx は成功扱いにしない。
    safeDestroy(response);
    const hint =
      status >= 300 && status < 400 ? " (redirect not followed)" : "";
    throw new WebAssetReaderError(
      "asset-http-error",
      `asset request failed with HTTP ${status}${hint}`,
      { status },
    );
  }
  const headersRaw: unknown = response.headers;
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
      throw new WebAssetReaderError(
        "asset-too-large",
        "asset response exceeds size limit",
        { status },
      );
    }
  }
  validateContentType(headerText(headersRaw, "content-type"), kind, status);
  const chunks: Uint8Array[] = [];
  let total = 0;
  for await (const chunk of response) {
    if (!(chunk instanceof Uint8Array)) {
      safeDestroy(response);
      throw typeMismatch("response chunk has an invalid type");
    }
    total += chunk.byteLength;
    if (total > maxBytes) {
      safeDestroy(response);
      throw new WebAssetReaderError(
        "asset-too-large",
        "asset response exceeds size limit",
        { status },
      );
    }
    chunks.push(chunk);
  }
  if (signal.aborted) {
    throw new WebAssetReaderError(
      "asset-request-failed",
      "asset request timed out",
      { status },
    );
  }
  if (response.complete !== true) {
    throw new WebAssetReaderError(
      "asset-request-failed",
      "asset response is incomplete",
      { status },
    );
  }
  if (total === 0) {
    // 空本体の 2xx を成功扱いにしない (A16 R2)。失敗行として下流の
    // 未確認判定に渡す。
    throw new WebAssetReaderError(
      "asset-empty-body",
      "asset response body is empty",
      { status },
    );
  }
  const bytes = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    bytes.set(chunk, offset);
    offset += chunk.byteLength;
  }
  let bodyText: string;
  try {
    bodyText = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
  } catch {
    throw typeMismatch("response body is not valid utf-8");
  }
  return { status, bodyText };
}

function requestFailure(cause: unknown): WebAssetReaderError {
  if (cause instanceof WebAssetReaderError) {
    return cause;
  }
  const message =
    cause instanceof Error ? cause.message : "asset request failed";
  const trimmed = message.trim().slice(0, MAX_ERROR_LENGTH);
  return new WebAssetReaderError(
    "asset-request-failed",
    trimmed.length > 0 ? `asset request failed: ${trimmed}` : "asset request failed",
    { cause },
  );
}

// --- factory: pinned reader (web-passive.mjs の createPinnedScriptReader と同作法) ---

function normalizeFactoryOptions(
  raw: unknown,
): { httpsRequest?: HttpsRequestFn; checkServerIdentity?: CheckServerIdentityFn; signal?: AbortSignal } {
  if (raw === undefined) {
    return {};
  }
  if (!isRecord(raw)) {
    throw invalidRequest("asset reader options must be an object");
  }
  const httpsRequestRaw: unknown = raw["httpsRequest"];
  if (httpsRequestRaw !== undefined && typeof httpsRequestRaw !== "function") {
    throw invalidRequest("asset reader httpsRequest must be a function");
  }
  const checkRaw: unknown = raw["checkServerIdentity"];
  if (checkRaw !== undefined && typeof checkRaw !== "function") {
    throw invalidRequest("asset reader checkServerIdentity must be a function");
  }
  const signalRaw: unknown = raw["signal"];
  if (
    signalRaw !== undefined &&
    signalRaw !== null &&
    (typeof signalRaw !== "object" ||
      typeof (signalRaw as { aborted?: unknown }).aborted !== "boolean" ||
      typeof (signalRaw as { addEventListener?: unknown }).addEventListener !== "function" ||
      typeof (signalRaw as { removeEventListener?: unknown }).removeEventListener !== "function")
  ) {
    throw invalidRequest("asset reader signal must be an AbortSignal");
  }
  return {
    ...(typeof httpsRequestRaw === "function"
      ? { httpsRequest: httpsRequestRaw as HttpsRequestFn }
      : {}),
    ...(typeof checkRaw === "function"
      ? { checkServerIdentity: checkRaw as CheckServerIdentityFn }
      : {}),
    ...(signalRaw != null ? { signal: signalRaw as AbortSignal } : {}),
  };
}

/**
 * IP 固定・証明書検証つき同一オリジン資産 reader を作る。
 * host は登録ホスト名、address は呼び出し側が解決した公開 IPv4。
 * 戻り値は web-assets.mts の AssetReader としてそのまま注入できる。
 */
export function createPinnedAssetReader(
  host: string,
  address: string,
  options?: CreatePinnedAssetReaderOptions,
): AssetReader {
  const pinnedHost = normalizePinnedHost(host);
  const pinnedAddress = normalizePinnedAddress(address);
  const deps = normalizeFactoryOptions(options);
  const factoryOrigin = `https://${pinnedHost}`;

  return async (request: AssetReaderRequest): Promise<AssetReaderResult> => {
    const parsed = parseAssetRequest(request, factoryOrigin);
    let httpsRequest: HttpsRequestFn;
    let checkServerIdentity: CheckServerIdentityFn;
    try {
      httpsRequest = deps.httpsRequest ?? (await loadHttpsRequest());
      checkServerIdentity = deps.checkServerIdentity ?? (await loadCheckServerIdentity());
    } catch (err) {
      throw requestFailure(err);
    }
    const timeoutSignal = AbortSignal.timeout(parsed.timeoutMs);
    const externalSignal = deps.signal;
    const signal = externalSignal
      ? combineSignals([timeoutSignal, externalSignal])
      : timeoutSignal;
    if (signal.aborted) {
      // 外部中断済みでは送信しない (接続を発生させない)。
      throw requestFailure(signal.reason ?? new Error("aborted"));
    }
    const requestOptions: HttpsRequestOptions = {
      hostname: pinnedAddress,
      servername: pinnedHost,
      rejectUnauthorized: true,
      checkServerIdentity: (_hostname: string, certificate: unknown) =>
        checkServerIdentity(pinnedHost, certificate),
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
    return new Promise<AssetReaderResult>((resolve, reject) => {
      let req: HttpsRequestLike;
      try {
        req = httpsRequest(requestOptions, (response: HttpsResponseLike): void => {
          readAssetResponse(response, parsed.kind, parsed.maxBytes, signal)
            .then(resolve, (err: unknown): void => {
              reject(requestFailure(err));
            })
            .finally((): void => {
              safeDestroy(response);
            });
        });
      } catch (err) {
        reject(requestFailure(err));
        return;
      }
      req.on("error", (error: Error): void => {
        reject(requestFailure(error));
      });
      req.end();
    });
  };
}
