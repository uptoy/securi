/**
 * web-assets.mts — 同一オリジンの JS/CSS 本体取得オーケストレーション。
 *
 * 前提（web-passive.mjs の固定接続パターン createPinnedScriptReader /
 * createPinnedPageReader の作法に倣う）:
 * - ネットワーク送信は本モジュールでは行わない。注入された reader が
 *   IP 固定・証明書検証 (SNI/Host 一致)・同一オリジン再検証・時間/サイズ
 *   上限の強制を実装する前提。
 * - リダイレクトは追従しない。reader はリダイレクト応答をそのまま
 *   status として返し、本モジュールは成功として扱わない
 *   (redirect: "error" を reader へ要求する)。
 * - 判定はしない。取得と機密らしき文字列のマスクのみを行う。
 *   取得した本文はメモリ内でのみ扱い、マスク済み本文だけを返す。
 */

import { findPrivateKeyBlockSpans, hasWholeSegmentKeyword, scanSecretAssignments } from "./normalize/common.mjs";

export const MAX_SCRIPT_COUNT = 10;
export const MAX_STYLESHEET_COUNT = 10;
export const MAX_ASSET_BYTES = 512 * 1024;
export const MAX_TOTAL_BYTES = 2 * 1024 * 1024;
export const DEFAULT_TIMEOUT_MS = 10_000;
export const MASK_PLACEHOLDER = "[MASKED]";

const MAX_URL_LENGTH = 8192;
const MAX_TIMEOUT_MS = 120_000;
const MAX_ERROR_LENGTH = 200;
const SCRIPT_MEDIA_TYPE =
  /^(?:application|text)\/(?:x-)?(?:javascript|ecmascript)$/;
const CHARSET_PARAMETER = /;\s*charset\s*=\s*"?([^"\s;]+)/i;

export type AssetKind = "script" | "stylesheet";

export interface AssetRefInput {
  readonly url: string;
  readonly kind: AssetKind;
}

export interface AssetReaderRequest {
  readonly url: string;
  readonly origin: string;
  readonly kind: AssetKind;
  readonly timeoutMs: number;
  readonly maxBytes: number;
  /** リダイレクト追従禁止を reader に要求する固定値。 */
  readonly redirect: "error";
}

export interface AssetReaderResult {
  readonly status: number;
  readonly bodyText: string;
  /**
   * reader が本文上限で打ち切った場合は true。本モジュールは
   * truncated な本文を成功として扱わない。
   */
  readonly truncated?: boolean;
  /**
   * reader が受信した Content-Type。資産種別と一致しない場合は
   * 成功として扱わない。未通知 (undefined) は不一致として扱わない。
   */
  readonly contentType?: string;
}

/**
 * 注入可能 reader。戻り値は実行時に検証するため unknown として受ける。
 * reader 実装側はピン留め接続作法で同一オリジン資産だけを取得すること。
 */
export type AssetReader = (
  request: AssetReaderRequest,
) => Promise<AssetReaderResult>;

/**
 * 取得上限の上書き。正の安全整数でない値は既定定数へフォールバックする。
 */
export interface FetchSameOriginAssetsLimits {
  readonly maxScripts?: number;
  readonly maxStylesheets?: number;
  readonly maxAssetBytes?: number;
  readonly maxTotalBytes?: number;
}

export interface FetchSameOriginAssetsOptions {
  readonly pageUrl: string;
  readonly assets: readonly AssetRefInput[];
  readonly reader: AssetReader;
  readonly signal?: AbortSignal | undefined;
  readonly timeoutMs?: number;
  readonly limits?: FetchSameOriginAssetsLimits;
}

export interface AssetFetchResult {
  readonly url: string;
  readonly kind: AssetKind;
  readonly ok: boolean;
  /** reader へ実際に問い合わせたか (上限スキップ・不正URLでは false)。 */
  readonly attempted: boolean;
  readonly status: number | null;
  /** 受信した本文のバイト長。未取得・不正reader結果では 0。 */
  readonly sizeBytes: number;
  /** 機密らしき文字列をマスクした本文。成功時のみ非 null、平文秘密を含まない。 */
  readonly maskedText: string | null;
  readonly maskedCount: number;
  readonly error: string | null;
  readonly skipReason: string | null;
  /** reader 結果の truncated をそのまま返す。未通知・未取得では false。 */
  readonly truncated: boolean;
  /** reader 結果の contentType をそのまま返す。未通知・未取得では null。 */
  readonly contentType: string | null;
}

export interface CrossOriginAssetRef {
  readonly url: string;
  readonly kind: AssetKind;
  readonly reason: "cross-origin";
}

export interface FetchSameOriginAssetsResult {
  readonly pageOrigin: string;
  /** 同一オリジン資産 (重複は除去済み、入力順)。 */
  readonly fetched: readonly AssetFetchResult[];
  /** 外部オリジン参照。取得せず参照情報のみ返す。 */
  readonly external: readonly CrossOriginAssetRef[];
  /** 保持した成功資産のサイズ合計。 */
  readonly totalBytes: number;
  readonly totalMaskedCount: number;
}

export interface MaskSecretsResult {
  readonly maskedText: string;
  readonly maskedCount: number;
}

// --- 機密らしき文字列のマスク ---
// PEM の線形走査は normalize/common.mts の findPrivateKeyBlockSpans を共用する。

/**
 * BEGIN..END ブロックをマスクする。END がなければ BEGIN から終端までを
 * マスクする (fail-closed)。
 */
function maskPrivateKeyBlocks(text: string): MaskSecretsResult {
  const spans = findPrivateKeyBlockSpans(text);
  if (spans.length === 0) {
    return { maskedText: text, maskedCount: 0 };
  }
  let maskedText = "";
  let copiedUpTo = 0;
  for (const span of spans) {
    maskedText += text.slice(copiedUpTo, span.index) + MASK_PLACEHOLDER;
    copiedUpTo = span.end;
  }
  maskedText += text.slice(copiedUpTo);
  return { maskedText, maskedCount: spans.length };
}

const AUTHORIZATION_VALUE =
  /\b(Authorization\s*[:=]\s*)(?:Bearer|Basic|Token)?\s*[^\s"']+/gi;
const SECRET_KEYWORD =
  /api[_-]?key|access[_-]?token|access[_-]?key|refresh[_-]?token|auth[_-]?token|client[_-]?secret|private[_-]?key|password|passwd|secret|token|user[_-]?name/i;
function isSecretAssignmentKey(key: string): boolean {
  // Bare cookie names such as sid=... / sessionid=... carry no keyword
  // substring, so also accept exact sid/session segments (words merely
  // containing them stay untouched; session_id and SessionId segment
  // to session, xsid stays a single non-matching segment).
  return SECRET_KEYWORD.test(key) || hasWholeSegmentKeyword(key);
}
/**
 * identifier token を走査し、キーワードを含むキーへの代入だけを
 * マスクする。走査本体は normalize/common.mts の
 * scanSecretAssignments を共用する (キーワード判定は本ファイルの
 * isSecretAssignmentKey のまま)。
 */
function maskSecretAssignments(text: string): MaskSecretsResult {
  const matches = scanSecretAssignments(text, {
    isSecretKey: isSecretAssignmentKey,
    skipMaskedPlaceholderValue: false,
  });
  if (matches.length === 0) {
    return { maskedText: text, maskedCount: 0 };
  }
  let maskedText = "";
  let copiedUpTo = 0;
  for (const match of matches) {
    maskedText += text.slice(copiedUpTo, match.valueStart) + MASK_PLACEHOLDER + match.quote;
    copiedUpTo = match.end;
  }
  maskedText += text.slice(copiedUpTo);
  return { maskedText, maskedCount: matches.length };
}

const BEARER_TOKEN = /\b(Bearer|Basic)\s+[A-Za-z0-9\-._~+/]+={0,2}/g;
const JWT_TOKEN =
  /\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g;
const KNOWN_TOKEN_PREFIX =
  /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b|\bgithub_pat_[A-Za-z0-9_]{20,}\b|\bsk-[A-Za-z0-9_-]{16,}\b|\b(?:AKIA[0-9A-Z]{15,17}|ASIA[0-9A-Z]{16})\b|\bAIza[0-9A-Za-z_-]{35}\b|\bxox[baprs]-[A-Za-z0-9-]{10,}\b/g;
const URL_PARAM_NAME =
  /api[_-]?key|access[_-]?token|refresh[_-]?token|auth[_-]?token|client[_-]?secret|private[_-]?key|password|passwd|secret|token|credential|access[_-]?key|auth|pass/i;
// Eq/separator/userinfo encodings cover up to triple encoding (AK263);
// quadruple encoding stays out of scope (3-round decode cap above).
const URL_PARAM =
  /([?&#;]|%26)((?:[A-Za-z0-9_.\-]|%[0-9A-Fa-f]{2})+)(=|%25253[dD]|%253[dD]|%3[dD])([^\s"'`)\]&;]*)/gi;
const BARE_URL_PARAM =
  /(^|[\s"'`()<>\[\]{},;:=/])((?:[A-Za-z0-9_.\-]|%[0-9A-Fa-f]{2})+)(=|%25253[dD]|%253[dD]|%3[dD])([^\s"'`)\]&;]*)/gi;
const URL_USERINFO = /(:\/\/[^/\s@:?#]+:)[^\s/]*@/g;
const URL_USERINFO_ENCODED = /(:\/\/[^/\s@:?#]+:)[^\s/]*?(?:%252540|%2540|%40)/gi;

function decodeParamComponent(value: string): string {
  return value.replace(
    /%([0-9A-Fa-f]{2})/g,
    (_match: string, hex: string): string => String.fromCharCode(Number.parseInt(hex, 16)),
  );
}

// 二重符号化 (%2574oken) も判定できるよう最大3回まで繰り返しデコードする。
function decodeParamComponentRepeated(value: string): string {
  let decoded = value;
  for (let round = 0; round < 3; round += 1) {
    const next = decodeParamComponent(decoded);
    if (next === decoded) break;
    decoded = next;
  }
  return decoded;
}

function isSecretParamName(decodedName: string): boolean {
  if (URL_PARAM_NAME.test(decodedName)) return true;
  // session / session_id / sessionid と大文字連結の jsessionid / phpsessid は
  // 部分一致でなく小文字セグメント一致で判定する (AK263)。
  const segments = decodedName.toLowerCase().split(/[^a-z0-9]+/);
  return (
    segments.includes("sid") ||
    segments.includes("session") ||
    segments.includes("sessionid") ||
    segments.includes("jsessionid") ||
    segments.includes("phpsessid")
  );
}

/**
 * 1つの URL パラメータを [MASKED] 化する。パラメータ名はパーセント
 * デコードして判定し (?%74oken=)、値中の符号化区切り (?a=1%26token%3D)
 * も各符号化名をデコード判定する。各文字は最大1回だけ走査する (線形時間)。
 * 名前は繰り返しデコード (最大3回) し、二重符号化区切り
 * (%2526token%253D) も値中走査で扱う (AK228)。
 */
function maskUrlParamMatch(prefix: string, name: string, eq: string, value: string): string {
  // Already masked by the assignment pass above; leave the placeholder as is.
  if (value.startsWith("[MASKED")) return `${prefix}${name}${eq}${value}`;
  if (isSecretParamName(decodeParamComponentRepeated(name))) {
    return `${prefix}${name}${eq}${MASK_PLACEHOLDER}`;
  }
  const lowered = value.toLowerCase();
  // Separator/eq needles cover single, double, and triple encoding (AK263).
  const ampNeedles: readonly (readonly [string, number])[] = [
    ["%26", 3],
    ["%2526", 5],
    ["%252526", 7],
  ];
  const eqNeedles: readonly (readonly [string, number])[] = [
    ["%3d", 3],
    ["%253d", 5],
    ["%25253d", 7],
  ];
  let from = 0;
  for (;;) {
    let ampIndex = -1;
    let ampLength = 0;
    for (const [needle, length] of ampNeedles) {
      const index = lowered.indexOf(needle, from);
      if (index !== -1 && (ampIndex === -1 || index < ampIndex)) {
        ampIndex = index;
        ampLength = length;
      }
    }
    if (ampIndex === -1) break;
    const restStart = ampIndex + ampLength;
    let eqIndex = -1;
    let eqLength = 0;
    for (const [needle, length] of eqNeedles) {
      const index = lowered.indexOf(needle, restStart);
      if (index !== -1 && (eqIndex === -1 || index < eqIndex)) {
        eqIndex = index;
        eqLength = length;
      }
    }
    if (eqIndex === -1) break;
    const encodedName = value.slice(restStart, eqIndex);
    const encodedLower = encodedName.toLowerCase();
    if (
      !encodedLower.includes("%26") &&
      !encodedLower.includes("%2526") &&
      !encodedLower.includes("%252526") &&
      isSecretParamName(decodeParamComponentRepeated(encodedName))
    ) {
      return `${prefix}${name}${eq}${value.slice(0, eqIndex)}${MASK_PLACEHOLDER}`;
    }
    from = eqIndex + eqLength;
  }
  return `${prefix}${name}${eq}${value}`;
}

/**
 * 機密らしき文字列を [MASKED] に置き換え、マスク箇所数を数える。
 * 判定はしない。保守的に広くマスクする。
 */
export function maskSecrets(text: string): MaskSecretsResult {
  const raw: unknown = text;
  if (typeof raw !== "string") {
    throw new TypeError("maskSecrets: text must be a string");
  }
  let maskedCount = 0;
  const mask =
    (render: (match: string, ...groups: string[]) => string) =>
    (match: string, ...groups: string[]): string => {
      maskedCount += 1;
      return render(match, ...groups);
    };

  const privateKeyBlocks = maskPrivateKeyBlocks(raw);
  maskedCount += privateKeyBlocks.maskedCount;
  let result = privateKeyBlocks.maskedText;
  result = result.replace(
    AUTHORIZATION_VALUE,
    mask((_match: string, prefix: string) => `${prefix}${MASK_PLACEHOLDER}`),
  );
  const assignments = maskSecretAssignments(result);
  maskedCount += assignments.maskedCount;
  result = assignments.maskedText;
  result = result.replace(
    BEARER_TOKEN,
    mask((_match: string, scheme: string) => `${scheme} ${MASK_PLACEHOLDER}`),
  );
  result = result.replace(JWT_TOKEN, mask(() => MASK_PLACEHOLDER));
  result = result.replace(KNOWN_TOKEN_PREFIX, mask(() => MASK_PLACEHOLDER));
  result = result.replace(
    URL_USERINFO,
    mask((_match: string, prefix: string) => `${prefix}${MASK_PLACEHOLDER}@`),
  );
  result = result.replace(
    URL_USERINFO_ENCODED,
    mask((_match: string, prefix: string) => `${prefix}${MASK_PLACEHOLDER}@`),
  );
  result = result.replace(
    URL_PARAM,
    (_match: string, prefix: string, name: string, eq: string, value: string): string => {
      const replaced = maskUrlParamMatch(prefix, name, eq, value);
      if (replaced !== _match) maskedCount += 1;
      return replaced;
    },
  );
  // Bare encoded form: segment-shaped name=value with %XX in the name or
  // eq and no ?&#; prefix (AK228/AK263). Plain forms and empty values stay untouched.
  result = result.replace(
    BARE_URL_PARAM,
    (_match: string, prefix: string, name: string, eq: string, value: string): string => {
      if ((!name.includes("%") && !eq.includes("%")) || value.length === 0) return _match;
      const replaced = maskUrlParamMatch(prefix, name, eq, value);
      if (replaced !== _match) maskedCount += 1;
      return replaced;
    },
  );
  return { maskedText: result, maskedCount };
}

// --- 入力と reader 戻り値の実行時検証 (unknown 受け取り) ---

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

/** reader が関数であるものとして受ける型述語（戻り値は parseReaderResult で実行時検証する）。 */
function isAssetReader(value: unknown): value is AssetReader {
  return typeof value === "function";
}

/** AbortSignal と同じ受け口（aborted・addEventListener・removeEventListener）を持つかを構造で検査する。 */
function isSignalLike(value: unknown): value is AbortSignal {
  if (value === null || typeof value !== "object") {
    return false;
  }
  if (!("aborted" in value) || typeof value.aborted !== "boolean") {
    return false;
  }
  if (!("addEventListener" in value) || typeof value.addEventListener !== "function") {
    return false;
  }
  if (!("removeEventListener" in value) || typeof value.removeEventListener !== "function") {
    return false;
  }
  return true;
}

function normalizeKind(value: unknown): AssetKind | null {
  if (value === "script" || value === "js" || value === "javascript") {
    return "script";
  }
  if (value === "stylesheet" || value === "style" || value === "css") {
    return "stylesheet";
  }
  return null;
}

interface ParsedOptions {
  readonly pageUrl: string;
  readonly assets: readonly AssetRefInput[];
  readonly reader: AssetReader;
  readonly signal?: AbortSignal | undefined;
  readonly timeoutMs: number;
  readonly limits: Required<FetchSameOriginAssetsLimits>;
}

function positiveSafeIntegerOr(value: unknown, fallback: number): number {
  return typeof value === "number" &&
    Number.isSafeInteger(value) &&
    value > 0
    ? value
    : fallback;
}

function parseLimits(input: Record<string, unknown>): Required<FetchSameOriginAssetsLimits> {
  const limitsRaw: unknown = input["limits"];
  const limits: Record<string, unknown> = isRecord(limitsRaw) ? limitsRaw : {};
  return {
    maxScripts: positiveSafeIntegerOr(limits["maxScripts"], MAX_SCRIPT_COUNT),
    maxStylesheets: positiveSafeIntegerOr(
      limits["maxStylesheets"],
      MAX_STYLESHEET_COUNT,
    ),
    maxAssetBytes: positiveSafeIntegerOr(
      limits["maxAssetBytes"],
      MAX_ASSET_BYTES,
    ),
    maxTotalBytes: positiveSafeIntegerOr(
      limits["maxTotalBytes"],
      MAX_TOTAL_BYTES,
    ),
  };
}

function parseOptions(input: unknown): ParsedOptions {
  if (!isRecord(input)) {
    throw new TypeError("fetchSameOriginAssets: options must be an object");
  }
  const pageUrlRaw: unknown =
    input["pageUrl"] ?? input["baseUrl"] ?? input["url"];
  if (typeof pageUrlRaw !== "string" || pageUrlRaw.length === 0) {
    throw new TypeError("fetchSameOriginAssets: pageUrl must be a string");
  }
  let parsedPage: URL;
  try {
    parsedPage = new URL(pageUrlRaw);
  } catch {
    throw new TypeError("fetchSameOriginAssets: pageUrl is not a valid URL");
  }
  if (parsedPage.protocol !== "http:" && parsedPage.protocol !== "https:") {
    throw new TypeError(
      "fetchSameOriginAssets: pageUrl must be http or https",
    );
  }
  const readerRaw: unknown = input["reader"];
  if (!isAssetReader(readerRaw)) {
    throw new TypeError("fetchSameOriginAssets: reader must be a function");
  }
  const signalRaw: unknown = input["signal"];
  let signal: AbortSignal | undefined;
  if (signalRaw === undefined || signalRaw === null) {
    signal = undefined;
  } else if (isSignalLike(signalRaw)) {
    signal = signalRaw;
  } else {
    throw new TypeError("fetchSameOriginAssets: signal must be an AbortSignal");
  }
  const timeoutRaw: unknown = input["timeoutMs"];
  let timeoutMs = DEFAULT_TIMEOUT_MS;
  if (timeoutRaw !== undefined) {
    if (
      typeof timeoutRaw !== "number" ||
      !Number.isInteger(timeoutRaw) ||
      timeoutRaw < 1 ||
      timeoutRaw > MAX_TIMEOUT_MS
    ) {
      throw new TypeError(
        "fetchSameOriginAssets: timeoutMs must be an integer in range",
      );
    }
    timeoutMs = timeoutRaw;
  }
  const assetsRaw: unknown = input["assets"] ?? input["refs"];
  if (!Array.isArray(assetsRaw)) {
    throw new TypeError("fetchSameOriginAssets: assets must be an array");
  }
  const assets: AssetRefInput[] = assetsRaw.map(
    (entry: unknown, index: number): AssetRefInput => {
      if (!isRecord(entry)) {
        throw new TypeError(`fetchSameOriginAssets: assets[${String(index)}] must be an object`);
      }
      const urlRaw: unknown =
        entry["url"] ?? entry["href"] ?? entry["src"];
      if (typeof urlRaw !== "string" || urlRaw.length === 0) {
        throw new TypeError(
          `fetchSameOriginAssets: assets[${String(index)}].url must be a string`,
        );
      }
      const kind = normalizeKind(entry["kind"] ?? entry["type"]);
      if (kind === null) {
        throw new TypeError(
          `fetchSameOriginAssets: assets[${String(index)}].kind is invalid`,
        );
      }
      return { url: urlRaw, kind };
    },
  );
  return {
    pageUrl: parsedPage.href,
    assets,
    reader: readerRaw,
    signal,
    timeoutMs,
    limits: parseLimits(input),
  };
}

type ParsedReaderResult =
  | {
      readonly ok: true;
      readonly status: number;
      readonly bodyText: string;
      readonly truncated: boolean;
      readonly contentType: string | null;
    }
  | {
      readonly ok: false;
      readonly error: string;
      readonly status: number | null;
      readonly bodyText: string | null;
      readonly truncated: boolean;
      readonly contentType: string | null;
    };

function contentTypeMatches(contentType: string, kind: AssetKind): boolean {
  const charset = CHARSET_PARAMETER.exec(contentType)?.[1];
  if (charset !== undefined && !/^utf-?8$/i.test(charset)) {
    return false;
  }
  const mediaType =
    contentType.split(";", 1)[0]?.trim().toLowerCase() ?? "";
  return kind === "script"
    ? SCRIPT_MEDIA_TYPE.test(mediaType)
    : mediaType === "text/css";
}

function invalidReaderResult(
  truncated: boolean,
  contentType: string | null,
): ParsedReaderResult {
  return {
    ok: false,
    error: "invalid-reader-result",
    status: null,
    bodyText: null,
    truncated,
    contentType,
  };
}

function parseReaderResult(raw: unknown, kind: AssetKind): ParsedReaderResult {
  if (!isRecord(raw)) {
    return invalidReaderResult(false, null);
  }
  const truncated = raw["truncated"] === true;
  const contentTypeRaw: unknown = raw["contentType"];
  const contentTypeEcho =
    typeof contentTypeRaw === "string" && contentTypeRaw.trim().length > 0
      ? contentTypeRaw
      : null;
  const statusRaw: unknown = raw["status"];
  if (
    typeof statusRaw !== "number" ||
    !Number.isInteger(statusRaw) ||
    statusRaw < 100 ||
    statusRaw > 599
  ) {
    return invalidReaderResult(truncated, contentTypeEcho);
  }
  const bodyRaw: unknown =
    raw["bodyText"] ?? raw["text"] ?? raw["body"];
  let bodyText: string;
  if (typeof bodyRaw === "string") {
    bodyText = bodyRaw;
  } else if (bodyRaw instanceof Uint8Array) {
    bodyText = new TextDecoder().decode(bodyRaw);
  } else {
    return invalidReaderResult(truncated, contentTypeEcho);
  }
  if (
    contentTypeRaw !== undefined &&
    contentTypeRaw !== null &&
    typeof contentTypeRaw !== "string"
  ) {
    return {
      ok: false,
      error: "type-mismatch",
      status: statusRaw,
      bodyText,
      truncated,
      contentType: null,
    };
  }
  if (truncated) {
    return {
      ok: false,
      error: "truncated",
      status: statusRaw,
      bodyText,
      truncated,
      contentType: contentTypeEcho,
    };
  }
  if (
    contentTypeEcho !== null &&
    !contentTypeMatches(contentTypeEcho, kind)
  ) {
    return {
      ok: false,
      error: "type-mismatch",
      status: statusRaw,
      bodyText,
      truncated,
      contentType: contentTypeEcho,
    };
  }
  return {
    ok: true,
    status: statusRaw,
    bodyText,
    truncated,
    contentType: contentTypeEcho,
  };
}

function errorMessage(err: unknown): string {
  const message = err instanceof Error ? err.message : "reader-failed";
  const trimmed = message.trim().slice(0, MAX_ERROR_LENGTH);
  return trimmed.length > 0 ? trimmed : "reader-failed";
}

interface ReaderCatchInfo {
  readonly error: string;
  readonly status: number | null;
  readonly truncated: boolean;
  readonly contentType: string | null;
}

function readerCatchInfo(err: unknown): ReaderCatchInfo {
  const base = errorMessage(err);
  let status: number | null = null;
  let code: string | null = null;
  let truncated = false;
  let contentType: string | null = null;
  if (isRecord(err)) {
    const codeRaw: unknown = err["code"];
    if (typeof codeRaw === "string" && codeRaw.trim().length > 0) {
      code = codeRaw.trim().slice(0, 50);
    } else if (
      typeof codeRaw === "number" &&
      Number.isFinite(codeRaw)
    ) {
      code = String(codeRaw);
    }
    const statusRaw: unknown = err["status"] ?? err["statusCode"];
    if (
      typeof statusRaw === "number" &&
      Number.isInteger(statusRaw) &&
      statusRaw >= 100 &&
      statusRaw <= 599
    ) {
      status = statusRaw;
    }
    truncated = err["truncated"] === true;
    const contentTypeRaw: unknown = err["contentType"];
    if (
      typeof contentTypeRaw === "string" &&
      contentTypeRaw.trim().length > 0
    ) {
      contentType = contentTypeRaw;
    }
  }
  const error =
    code !== null && code !== base
      ? `${code}: ${base}`.slice(0, MAX_ERROR_LENGTH)
      : base;
  return { error, status, truncated, contentType };
}

function isRedirectStatus(status: number): boolean {
  return (
    status === 301 ||
    status === 302 ||
    status === 303 ||
    status === 307 ||
    status === 308
  );
}

/**
 * 同一オリジンの JS/CSS 本体を reader 経由で取得する。
 * 外部オリジンは取得せず external へ参照情報のみ返す。
 * 上限超過分は取得せず skipped として返す。1資産の失敗で全体を止めない。
 */
export async function fetchSameOriginAssets(
  input: FetchSameOriginAssetsOptions,
): Promise<FetchSameOriginAssetsResult> {
  const rawInput: unknown = input;
  const options = parseOptions(rawInput);
  const page = new URL(options.pageUrl);
  const origin = page.origin;
  const fetched: AssetFetchResult[] = [];
  const external: CrossOriginAssetRef[] = [];
  const seen = new Set<string>();
  const encoder = new TextEncoder();
  const limits = options.limits;
  let scriptSeen = 0;
  let stylesheetSeen = 0;
  let totalBytes = 0;
  let totalMaskedCount = 0;

  for (const asset of options.assets) {
    if (options.signal?.aborted === true) {
      // 外部中断後は次資産を取得しない (race 側で捨てられても
      // 背景ループが reader を呼び続けないこと)。
      break;
    }
    const base = { kind: asset.kind, truncated: false, contentType: null };
    if (asset.url.length > MAX_URL_LENGTH) {
      fetched.push({
        ...base,
        url: asset.url.slice(0, MAX_URL_LENGTH),
        ok: false,
        attempted: false,
        status: null,
        sizeBytes: 0,
        maskedText: null,
        maskedCount: 0,
        error: "invalid-url",
        skipReason: null,
      });
      continue;
    }
    let resolved: URL;
    try {
      resolved = new URL(asset.url, page);
    } catch {
      fetched.push({
        ...base,
        url: asset.url,
        ok: false,
        attempted: false,
        status: null,
        sizeBytes: 0,
        maskedText: null,
        maskedCount: 0,
        error: "invalid-url",
        skipReason: null,
      });
      continue;
    }
    const dedupeKey = `${asset.kind}\n${resolved.href}`;
    if (seen.has(dedupeKey)) {
      continue;
    }
    seen.add(dedupeKey);
    if (
      (resolved.protocol !== "http:" && resolved.protocol !== "https:") ||
      resolved.origin !== origin
    ) {
      external.push({
        url: resolved.href,
        kind: asset.kind,
        reason: "cross-origin",
      });
      continue;
    }
    // 件数上限 (JS/CSS 別)。超過分は取得しない。
    if (asset.kind === "script") {
      if (scriptSeen >= limits.maxScripts) {
        fetched.push({
          ...base,
          url: resolved.href,
          ok: false,
          attempted: false,
          status: null,
          sizeBytes: 0,
          maskedText: null,
          maskedCount: 0,
          error: null,
          skipReason: "over-count-limit",
        });
        continue;
      }
      scriptSeen += 1;
    } else {
      if (stylesheetSeen >= limits.maxStylesheets) {
        fetched.push({
          ...base,
          url: resolved.href,
          ok: false,
          attempted: false,
          status: null,
          sizeBytes: 0,
          maskedText: null,
          maskedCount: 0,
          error: null,
          skipReason: "over-count-limit",
        });
        continue;
      }
      stylesheetSeen += 1;
    }
    if (totalBytes >= limits.maxTotalBytes) {
      fetched.push({
        ...base,
        url: resolved.href,
        ok: false,
        attempted: false,
        status: null,
        sizeBytes: 0,
        maskedText: null,
        maskedCount: 0,
        error: null,
        skipReason: "over-total-limit",
      });
      continue;
    }
    let rawResult: unknown;
    try {
      rawResult = await options.reader({
        url: resolved.href,
        origin,
        kind: asset.kind,
        timeoutMs: options.timeoutMs,
        maxBytes: limits.maxAssetBytes,
        redirect: "error",
      });
    } catch (err) {
      const catchInfo = readerCatchInfo(err);
      fetched.push({
        ...base,
        url: resolved.href,
        ok: false,
        attempted: true,
        status: catchInfo.status,
        sizeBytes: 0,
        maskedText: null,
        maskedCount: 0,
        error: catchInfo.error,
        skipReason: null,
        truncated: catchInfo.truncated,
        contentType: catchInfo.contentType,
      });
      continue;
    }
    const parsed = parseReaderResult(rawResult, asset.kind);
    if (!parsed.ok) {
      fetched.push({
        ...base,
        url: resolved.href,
        ok: false,
        attempted: true,
        status: parsed.status,
        sizeBytes:
          parsed.bodyText !== null
            ? encoder.encode(parsed.bodyText).length
            : 0,
        maskedText: null,
        maskedCount: 0,
        error: parsed.error,
        skipReason: null,
        truncated: parsed.truncated,
        contentType: parsed.contentType,
      });
      continue;
    }
    const sizeBytes = encoder.encode(parsed.bodyText).length;
    if (isRedirectStatus(parsed.status)) {
      // リダイレクトは追従しない前提。本体は保持しない。
      fetched.push({
        ...base,
        url: resolved.href,
        ok: false,
        attempted: true,
        status: parsed.status,
        sizeBytes,
        maskedText: null,
        maskedCount: 0,
        error: "redirect-not-followed",
        skipReason: null,
        truncated: parsed.truncated,
        contentType: parsed.contentType,
      });
      continue;
    }
    if (parsed.status < 200 || parsed.status >= 300) {
      fetched.push({
        ...base,
        url: resolved.href,
        ok: false,
        attempted: true,
        status: parsed.status,
        sizeBytes,
        maskedText: null,
        maskedCount: 0,
        error: `http-${String(parsed.status)}`,
        skipReason: null,
        truncated: parsed.truncated,
        contentType: parsed.contentType,
      });
      continue;
    }
    if (parsed.bodyText.trim().length === 0) {
      // 空本体 (0 バイト/空白のみ) の 2xx を成功扱いにしない。解析対象が
      // 無いまま「候補なし」で observed になることを防ぎ、失敗行として
      // 下流の未確認判定に渡す (A16 R2)。
      fetched.push({
        ...base,
        url: resolved.href,
        ok: false,
        attempted: true,
        status: parsed.status,
        sizeBytes,
        maskedText: null,
        maskedCount: 0,
        error: "empty-body",
        skipReason: null,
        truncated: parsed.truncated,
        contentType: parsed.contentType,
      });
      continue;
    }
    if (sizeBytes > limits.maxAssetBytes) {
      fetched.push({
        ...base,
        url: resolved.href,
        ok: false,
        attempted: true,
        status: parsed.status,
        sizeBytes,
        maskedText: null,
        maskedCount: 0,
        error: "asset-too-large",
        skipReason: null,
        truncated: parsed.truncated,
        contentType: parsed.contentType,
      });
      continue;
    }
    if (totalBytes + sizeBytes > limits.maxTotalBytes) {
      fetched.push({
        ...base,
        url: resolved.href,
        ok: false,
        attempted: true,
        status: parsed.status,
        sizeBytes,
        maskedText: null,
        maskedCount: 0,
        error: "over-total-limit",
        skipReason: null,
        truncated: parsed.truncated,
        contentType: parsed.contentType,
      });
      continue;
    }
    const masked = maskSecrets(parsed.bodyText);
    totalBytes += sizeBytes;
    totalMaskedCount += masked.maskedCount;
    fetched.push({
      ...base,
      url: resolved.href,
      ok: true,
      attempted: true,
      status: parsed.status,
      sizeBytes,
      maskedText: masked.maskedText,
      maskedCount: masked.maskedCount,
      error: null,
      skipReason: null,
      truncated: parsed.truncated,
      contentType: parsed.contentType,
    });
  }

  return {
    pageOrigin: origin,
    fetched,
    external,
    totalBytes,
    totalMaskedCount,
  };
}
