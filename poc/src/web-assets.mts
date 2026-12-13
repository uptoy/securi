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

const PRIVATE_KEY_BEGIN = /-----BEGIN [A-Z ]*PRIVATE KEY-----/g;
const PRIVATE_KEY_END = /-----END [A-Z ]*PRIVATE KEY-----/g;

/**
 * BEGIN..END ブロックをマスクする。END がなければ BEGIN から終端までを
 * マスクする (fail-closed)。先頭の BEGIN で一度だけ終端まで進むため、
 * END のない BEGIN の反復でも二次時間にならない (線形時間)。
 */
function maskPrivateKeyBlocks(text: string): MaskSecretsResult {
  // 前回呼び出しで END なしの BEGIN から break すると lastIndex が
  // 残り、次回呼び出しの走査開始位置をずらしてしまうため入口で戻す。
  PRIVATE_KEY_BEGIN.lastIndex = 0;
  PRIVATE_KEY_END.lastIndex = 0;
  let maskedText = "";
  let copiedUpTo = 0;
  let maskedCount = 0;
  let begin: RegExpExecArray | null;
  while ((begin = PRIVATE_KEY_BEGIN.exec(text)) !== null) {
    const beginEnd = begin.index + begin[0].length;
    PRIVATE_KEY_END.lastIndex = beginEnd;
    const end = PRIVATE_KEY_END.exec(text);
    if (end === null) {
      // END のない BEGIN: 本文が平文のまま残らないよう終端までマスクする。
      maskedText += text.slice(copiedUpTo, begin.index) + MASK_PLACEHOLDER;
      maskedCount += 1;
      copiedUpTo = text.length;
      break;
    }
    const blockEnd = end.index + end[0].length;
    maskedText += text.slice(copiedUpTo, begin.index) + MASK_PLACEHOLDER;
    maskedCount += 1;
    copiedUpTo = blockEnd;
    PRIVATE_KEY_BEGIN.lastIndex = blockEnd;
  }
  maskedText += text.slice(copiedUpTo);
  return { maskedText, maskedCount };
}
const AUTHORIZATION_VALUE =
  /\b(Authorization\s*[:=]\s*)(?:Bearer|Basic|Token)?\s*[^\s"']+/gi;
const SECRET_KEYWORD =
  /api[_-]?key|access[_-]?token|refresh[_-]?token|auth[_-]?token|client[_-]?secret|password|passwd|secret|token|user[_-]?name/i;
const SECRET_VALUE_EXCLUDED = /[\s"'`,;\}\]\)\(]/;
const WHITESPACE_CHAR = /\s/;
// '/" の終端クォート探索の上限文字数。未発見時は行末までマスクする。
// バッククォートは複数行にまたがるため上限なしで探索する。
const QUOTED_VALUE_SEARCH_LIMIT = 1024;

/**
 * identifier token を走査し、キーワードを含むキーへの代入だけを
 * マスクする。旧来の `*keyword*` 分割 regex はキーワード密集入力で
 * 二次時間になるため、トークン走査 + キーワード判定に置き換えた (線形時間)。
 * tokenRe は上限なしだが各文字は最大1回だけマッチ対象になるため線形のまま。
 */
function maskSecretAssignments(text: string): MaskSecretsResult {
  const tokenRe = /[A-Za-z_$][A-Za-z0-9_$-]*/g;
  let maskedText = "";
  let copiedUpTo = 0;
  let maskedCount = 0;
  let token: RegExpExecArray | null;
  while ((token = tokenRe.exec(text)) !== null) {
    const key = token[0];
    if (!SECRET_KEYWORD.test(key)) continue;
    const keyStart = token.index;
    let i = keyStart + key.length;
    while (i < text.length && WHITESPACE_CHAR.test(text.charAt(i))) i += 1;
    const sepChar = text.charAt(i);
    if (sepChar !== ":" && sepChar !== "=") continue;
    // `==` (比較) と `=>` (アロー関数) は代入ではないためマスクしない。
    if (sepChar === "=" && (text.charAt(i + 1) === "=" || text.charAt(i + 1) === ">")) continue;
    i += 1;
    while (i < text.length && WHITESPACE_CHAR.test(text.charAt(i))) i += 1;
    const separator = text.slice(keyStart + key.length, i);
    const quoteChar = text.charAt(i);
    const quote =
      quoteChar === '"' || quoteChar === "'" || quoteChar === "`"
        ? quoteChar
        : "";
    if (quote !== "") i += 1;
    const valueStart = i;
    let maskedEnd: number;
    if (quote === "") {
      while (i < text.length && !SECRET_VALUE_EXCLUDED.test(text.charAt(i))) {
        i += 1;
      }
      if (i === valueStart) continue;
      maskedEnd = i;
    } else {
      // 終端クォートをエスケープ考慮で探索する。バッククォートは
      // テンプレートリテラルとして複数行にまたがりうるため残り入力
      // 全体を一度だけ走査する。上限で打ち切ると2行目以降が漏れる。
      // '/" は行をまたげないため上限内で探索し、見つからなければ
      // 行末 (改行なしなら EOF) までマスクする (fail-closed)。
      const capEnd =
        quote === "`"
          ? text.length
          : Math.min(text.length, valueStart + QUOTED_VALUE_SEARCH_LIMIT);
      let closing = -1;
      for (let j = valueStart; j < text.length && j <= capEnd; j += 1) {
        const ch = text.charAt(j);
        if (ch === "\\") {
          j += 1;
          continue;
        }
        if (quote !== "`" && ch === "\n") break;
        if (ch === quote) {
          closing = j;
          break;
        }
      }
      if (closing !== -1) {
        if (closing === valueStart) continue;
        maskedEnd = closing + 1;
      } else if (quote === "`") {
        // 閉じバッククォートがない複数行テンプレート: EOF まで
        // マスクする (行末で切ると2行目以降が漏れるため)。
        if (text.length === valueStart) continue;
        maskedEnd = text.length;
      } else {
        const newlineIndex = text.indexOf("\n", valueStart);
        const lineEnd = newlineIndex === -1 ? text.length : newlineIndex;
        if (lineEnd === valueStart) continue;
        maskedEnd = lineEnd;
      }
    }
    maskedText +=
      text.slice(copiedUpTo, keyStart) +
      key +
      separator +
      quote +
      MASK_PLACEHOLDER +
      quote;
    maskedCount += 1;
    copiedUpTo = maskedEnd;
    tokenRe.lastIndex = copiedUpTo;
  }
  maskedText += text.slice(copiedUpTo);
  return { maskedText, maskedCount };
}

const BEARER_TOKEN = /\b(Bearer|Basic)\s+[A-Za-z0-9\-._~+/]+={0,2}/g;
const JWT_TOKEN =
  /\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g;
const KNOWN_TOKEN_PREFIX =
  /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b|\bgithub_pat_[A-Za-z0-9_]{20,}\b|\bsk-[A-Za-z0-9_-]{16,}\b|\bAKIA[0-9A-Z]{16}\b|\bxox[baprs]-[A-Za-z0-9-]{10,}\b/g;
const URL_CREDENTIAL =
  /([?&](?:api[_-]?key|access[_-]?token|auth[_-]?token|token|password|secret|client[_-]?secret)=)[^&\s"'`]+/gi;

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
    URL_CREDENTIAL,
    mask((_match: string, prefix: string) => `${prefix}${MASK_PLACEHOLDER}`),
  );
  return { maskedText: result, maskedCount };
}

// --- 入力と reader 戻り値の実行時検証 (unknown 受け取り) ---

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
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
  if (typeof readerRaw !== "function") {
    throw new TypeError("fetchSameOriginAssets: reader must be a function");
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
        throw new TypeError(`fetchSameOriginAssets: assets[${index}] must be an object`);
      }
      const urlRaw: unknown =
        entry["url"] ?? entry["href"] ?? entry["src"];
      if (typeof urlRaw !== "string" || urlRaw.length === 0) {
        throw new TypeError(
          `fetchSameOriginAssets: assets[${index}].url must be a string`,
        );
      }
      const kind = normalizeKind(entry["kind"] ?? entry["type"]);
      if (kind === null) {
        throw new TypeError(
          `fetchSameOriginAssets: assets[${index}].kind is invalid`,
        );
      }
      return { url: urlRaw, kind };
    },
  );
  return {
    pageUrl: parsedPage.href,
    assets,
    reader: readerRaw as AssetReader,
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
        error: `http-${parsed.status}`,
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
