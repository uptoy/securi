/**
 * web-history-sink — 診断実行履歴を追記専用シンクへ書き込むモジュール。
 *
 * 設計メモ:
 * - このワークツリーには poc/src/web-audit-routes.mjs も DiagnosisAuditEntry 型も
 *   存在しないため、既存形式には合わせられず一般形として設計した。
 *   監査エントリの考え方に合わせ、1行 = JSON 1件で次の項目を持つ:
 *   ts (日時), kind (種別), host (対象ホスト), mode (モード),
 *   targetUrl (伏字化済み対象URL), outcome, reason, durationMs。
 * - 実I/Oは行わない。書き込みは注入関数 appendLine に委ねる。
 *   テストや呼び出し側はメモリシンクやファイル追記シンクを差し込める。
 * - 書き込み時: 必須項目の欠落・壊れた値はエラーとして返し、1行も書き込まない。
 *   対象URLに認証情報やクエリ文字列が含まれる場合は伏字化してから記録する。
 *   理由中のURLとPEM私鍵ブロックも同様に伏字化する (PEMは終端なしも終端まで)。
 * - 読み戻し時: 保存済み行は厳格に検証する (伏字化前のURLやPEMを含む行は不正として数える)。
 *   不正な行があっても全体は失敗させず、件数と行番号を報告する。
 */

import { maskSecrets } from "./web-assets.mjs";
import { maskSecretValues } from "./web-js-analysis.mjs";

export const HISTORY_KINDS = ["start", "end", "rejected"] as const;
export type HistoryKind = (typeof HISTORY_KINDS)[number];

export const HISTORY_OUTCOMES = ["success", "failure"] as const;
export type HistoryOutcome = (typeof HISTORY_OUTCOMES)[number];

/** 書き込み・保存の双方で使う正規化済み診断履歴エントリ。 */
export interface DiagnosisHistoryEntry {
  /** ISO 8601 日時 (例: 2026-01-01T00:00:00.000Z) */
  ts: string;
  /** start: 開始行 / end: 終了行 / rejected: 拒否行 */
  kind: HistoryKind;
  /** 対象ホスト (bare host。URL・パス・認証情報は含めない) */
  host: string;
  /** 診断モードを表すトークン文字列 */
  mode: string;
  /** 対象URL。記録時は認証情報・クエリ・フラグメントを伏字化済み */
  targetUrl?: string;
  outcome?: HistoryOutcome;
  /** 拒否行では必須。それ以外は任意の補足理由 */
  reason?: string;
  /** 開始行には付けない。0以上の整数ミリ秒 */
  durationMs?: number;
}

export type AppendLineFn = (line: string) => void | Promise<void>;

export interface HistorySinkDeps {
  appendLine: AppendLineFn;
}

export type HistoryValidationResult =
  | { ok: true; entry: DiagnosisHistoryEntry }
  | { ok: false; errors: string[] };

export type HistorySerializeResult =
  | { ok: true; line: string; entry: DiagnosisHistoryEntry }
  | { ok: false; errors: string[] };

export type HistoryWriteResult =
  | { ok: true; line: string; entry: DiagnosisHistoryEntry }
  | { ok: false; errors: string[] };

export interface HistoryLineError {
  /** 1始まりの行番号 */
  lineNumber: number;
  errors: string[];
}

export interface HistoryVerifyResult {
  /** 検証を通過した行 (正規化済みエントリ) */
  entries: DiagnosisHistoryEntry[];
  totalCount: number;
  invalidCount: number;
  errors: HistoryLineError[];
}

export type HistoryStartInput = Omit<
  DiagnosisHistoryEntry,
  "kind" | "outcome" | "durationMs"
>;
export type HistoryEndInput = Omit<DiagnosisHistoryEntry, "kind">;
export type HistoryRejectedInput = Omit<DiagnosisHistoryEntry, "kind"> & {
  reason: string;
};

export interface HistorySink {
  append(entry: unknown): Promise<HistoryWriteResult>;
  recordStart(input: HistoryStartInput): Promise<HistoryWriteResult>;
  recordEnd(input: HistoryEndInput): Promise<HistoryWriteResult>;
  recordRejected(input: HistoryRejectedInput): Promise<HistoryWriteResult>;
}

const KNOWN_FIELDS = new Set<string>([
  "ts",
  "kind",
  "host",
  "mode",
  "targetUrl",
  "outcome",
  "reason",
  "durationMs",
]);

const TS_PATTERN =
  /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(\.\d+)?(Z|[+-]\d{2}:\d{2})$/;
const MODE_PATTERN = /^[A-Za-z0-9][A-Za-z0-9_-]{0,31}$/;
const HOST_FORBIDDEN_PATTERN = /[\s/?#@\\]/;
const LABEL_PATTERN = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i;
const IPV6_PATTERN = /^[0-9a-fA-F:]+$/;

const REDACTED_MARKER = "[redacted]";
const REDACTED_URL_MARKER = "[redacted-url]";
const MAX_HOST_LENGTH = 253;
const MAX_TARGET_URL_LENGTH = 2048;
const MAX_REASON_LENGTH = 200;
const MAX_DURATION_MS = 86_400_000;
const MAX_ERROR_MESSAGE_LENGTH = 120;

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function isHistoryKind(value: string): value is HistoryKind {
  return HISTORY_KINDS.some((kind) => kind === value);
}

function isHistoryOutcome(value: string): value is HistoryOutcome {
  return HISTORY_OUTCOMES.some((outcome) => outcome === value);
}

function isAppendLineFn(value: unknown): value is AppendLineFn {
  return typeof value === "function";
}

function hasControlChar(text: string): boolean {
  for (let i = 0; i < text.length; i += 1) {
    const code = text.charCodeAt(i);
    if (code < 32 || code === 127) {
      return true;
    }
  }
  return false;
}

function groupInt(match: RegExpMatchArray, index: number): number | undefined {
  const raw: string | undefined = match[index];
  if (raw === undefined) {
    return undefined;
  }
  const parsed = Number(raw);
  return Number.isInteger(parsed) ? parsed : undefined;
}

function daysInMonth(year: number, month: number): number {
  const leap = (year % 4 === 0 && year % 100 !== 0) || year % 400 === 0;
  const lengths = [31, leap ? 29 : 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
  const days: number | undefined = lengths[month - 1];
  return days ?? 0;
}

function validateTimestamp(value: unknown, errors: string[]): string | undefined {
  if (typeof value !== "string") {
    errors.push("ts: required ISO 8601 datetime string");
    return undefined;
  }
  const trimmed = value.trim();
  const match = TS_PATTERN.exec(trimmed);
  if (match === null) {
    errors.push("ts: must be ISO 8601 datetime (YYYY-MM-DDThh:mm:ss with zone)");
    return undefined;
  }
  const year = groupInt(match, 1);
  const month = groupInt(match, 2);
  const day = groupInt(match, 3);
  const hour = groupInt(match, 4);
  const minute = groupInt(match, 5);
  const second = groupInt(match, 6);
  if (
    year === undefined ||
    month === undefined ||
    day === undefined ||
    hour === undefined ||
    minute === undefined ||
    second === undefined ||
    month < 1 ||
    month > 12 ||
    day < 1 ||
    day > daysInMonth(year, month) ||
    hour > 23 ||
    minute > 59 ||
    second > 59
  ) {
    errors.push("ts: datetime components out of range");
    return undefined;
  }
  if (Number.isNaN(Date.parse(trimmed))) {
    errors.push("ts: datetime is not parseable");
    return undefined;
  }
  return trimmed;
}

function validateHost(value: unknown, errors: string[]): string | undefined {
  if (typeof value !== "string") {
    errors.push("host: required target host string");
    return undefined;
  }
  const trimmed = value.trim();
  if (
    trimmed.length === 0 ||
    trimmed.length > MAX_HOST_LENGTH ||
    HOST_FORBIDDEN_PATTERN.test(trimmed) ||
    hasControlChar(trimmed)
  ) {
    errors.push("host: must be a bare host without scheme, path, or credentials");
    return undefined;
  }
  let url: URL;
  try {
    url = new URL("http://" + trimmed);
  } catch {
    errors.push("host: must be a bare host without scheme, path, or credentials");
    return undefined;
  }
  const hostname = url.hostname;
  const bareHostname =
    hostname.startsWith("[") && hostname.endsWith("]")
      ? hostname.slice(1, -1)
      : hostname;
  if (bareHostname.includes(":")) {
    if (!IPV6_PATTERN.test(bareHostname)) {
      errors.push("host: invalid IPv6 host");
      return undefined;
    }
  } else {
    const labels = bareHostname.split(".");
    const labelsOk = labels.every(
      (label) => label.length >= 1 && label.length <= 63 && LABEL_PATTERN.test(label),
    );
    if (!labelsOk) {
      errors.push("host: invalid hostname labels");
      return undefined;
    }
  }
  if (url.port !== "") {
    const port = Number(url.port);
    if (!Number.isInteger(port) || port < 1 || port > 65535) {
      errors.push("host: port out of range");
      return undefined;
    }
  }
  return url.host.toLowerCase();
}

function validateMode(value: unknown, errors: string[]): string | undefined {
  if (typeof value !== "string") {
    errors.push("mode: required mode string");
    return undefined;
  }
  const trimmed = value.trim();
  if (!MODE_PATTERN.test(trimmed)) {
    errors.push("mode: must be a 1-32 char token of letters, digits, _ or -");
    return undefined;
  }
  return trimmed;
}

function sanitizeTargetUrl(
  value: unknown,
  strict: boolean,
  errors: string[],
): string | undefined {
  if (typeof value !== "string") {
    errors.push("targetUrl: must be a string http(s) URL");
    return undefined;
  }
  const trimmed = value.trim();
  if (
    trimmed.length === 0 ||
    trimmed.length > MAX_TARGET_URL_LENGTH ||
    /\s/.test(trimmed) ||
    hasControlChar(trimmed)
  ) {
    errors.push("targetUrl: must be a string http(s) URL");
    return undefined;
  }
  let url: URL;
  try {
    url = new URL(trimmed);
  } catch {
    errors.push("targetUrl: must be a string http(s) URL");
    return undefined;
  }
  if (url.protocol !== "http:" && url.protocol !== "https:") {
    errors.push("targetUrl: only http and https URLs are allowed");
    return undefined;
  }
  const hasPlainQuery = url.search !== "" && url.search !== "?" + REDACTED_MARKER;
  if (strict) {
    if (url.username !== "" || url.password !== "") {
      errors.push("targetUrl: credentials must be redacted before storage");
      return undefined;
    }
    if (hasPlainQuery) {
      errors.push("targetUrl: query string must be redacted before storage");
      return undefined;
    }
    if (url.hash !== "") {
      errors.push("targetUrl: fragment must be removed before storage");
      return undefined;
    }
  }
  const queryPart = url.search === "" ? "" : "?" + REDACTED_MARKER;
  return url.origin + url.pathname + queryPart;
}

/**
 * 対象URLを記録用に伏字化する。認証情報は取り除き、クエリ文字列は
 * ?[redacted] に置換し、フラグメントは取り除く。
 * 壊れたURL・http(s)以外・空文字列の場合は null を返す。
 */
export function redactTargetUrl(raw: string): string | null {
  const errors: string[] = [];
  const sanitized = sanitizeTargetUrl(raw, false, errors);
  return sanitized ?? null;
}

function redactUrlsInReason(
  text: string,
  strict: boolean,
  errors: string[],
): string {
  return text.replace(/https?:\/\/[^\s"'<>]+/gi, (matched: string): string => {
    let url: URL;
    try {
      url = new URL(matched);
    } catch {
      if (strict) {
        errors.push("reason: contains an unredacted or invalid URL");
        return matched;
      }
      return REDACTED_URL_MARKER;
    }
    const hasPlainQuery =
      url.search !== "" && url.search !== "?" + REDACTED_MARKER;
    const hasSecret =
      url.username !== "" ||
      url.password !== "" ||
      hasPlainQuery ||
      url.hash !== "";
    if (strict) {
      if (hasSecret) {
        errors.push("reason: contains an unredacted URL");
      }
      return matched;
    }
    if (!hasSecret && url.search === "") {
      return matched;
    }
    const queryPart = url.search === "" ? "" : "?" + REDACTED_MARKER;
    return url.origin + url.pathname + queryPart;
  });
}

const REDACTED_PEM_MARKER = "[REDACTED]";

// --- PEM PRIVATE KEY ブロックの線形走査 (web-assets.mts の AK291 と同型) ---
//
// 旧正規表現 (/-----BEGIN [A-Z ]*PRIVATE KEY-----/gi) は固定形しか扱えず、
// 連続空白・タブ・見出し内改行・ダッシュ無し/4本・PRIVATEKEY・
// PRIVATE-KEY・PRIVATE_KEY・PKCS8 等の変種本文を理由欄に平文で
// 記録し、厳格読み戻しでも素通りした (AL13 F1)。
// 下記の走査は web-assets.mts / web-lab-result.mts の
// maskPrivateKeyBlocks (AK291) と同じ意味論で、ラベル
// (PRIVATE<sep>*KEY) を一度だけ先行発見し、BEGIN/END からは
// ブレイカーを挟まず到達できるラベルだけを見出しとして扱う。
// これによりダッシュ枠は任意 (無し・4本含む)、接頭辞単語 (RSA / PKCS8
// 等の英数字と空白の列) は可変、PRIVATE と KEY の間は空白・タブ・改行・
// '-'・'_' の連なり (区切り無しの PRIVATEKEY も可) となる。
// web-assets との相違は fail-closed 側の拡張のみで、本モジュールは
// NBSP 等の Unicode 空白も見出し空白に含める。KEY 直後が英数字のラベル
// (PRIVATE KEYS のような複数形) は対象外で、CERTIFICATE ブロックや
// PRIVATE KEY の言及だけの文章は残る。ダッシュの連なり (----- 等) は
// ブレイカーとして CERTIFICATE ブロックを保護する一方、英数字に
// 挟まれた単一の '-'・'_' は接頭辞単語の一部 (FOO-BAR 等) として
// ラベル到達を許す (web-assets はここでもブレイカーで止まる)。
// 各文字は O(1) 回だけ調べられるため、密な BEGIN の反復でも
// 二次時間にならない (AK291 と同型の線形時間)。

interface PemPrivateKeyLabel {
  readonly start: number;
  /** End of KEY plus any trailing dashes. */
  readonly end: number;
}

interface PemHeaderMatch {
  readonly start: number;
  readonly end: number;
}

/** 見出し空白: ASCII 空白に加え NBSP 等の Unicode 空白も含める。 */
function isPemHeaderWhitespaceCode(code: number): boolean {
  return (
    code === 32 ||
    code === 9 ||
    code === 10 ||
    code === 11 ||
    code === 12 ||
    code === 13 ||
    code === 160 ||
    code === 5760 ||
    (code >= 8192 && code <= 8202) ||
    code === 8239 ||
    code === 8287 ||
    code === 12288 ||
    code === 65279
  );
}

function isPemAlnumCode(code: number): boolean {
  return (
    (code >= 48 && code <= 57) ||
    (code >= 65 && code <= 90) ||
    (code >= 97 && code <= 122)
  );
}

function isPemBreakerAt(text: string, index: number): boolean {
  const code = text.charCodeAt(index);
  if (isPemAlnumCode(code) || isPemHeaderWhitespaceCode(code)) return false;
  // A single '-' or '_' flanked by alphanumerics is part of a prefix
  // word (e.g. FOO-BAR), not a breaker. Dash runs (framing) stay
  // breakers, which keeps CERTIFICATE blocks intact.
  if (
    (code === 45 || code === 95) &&
    index > 0 &&
    index + 1 < text.length &&
    isPemAlnumCode(text.charCodeAt(index - 1)) &&
    isPemAlnumCode(text.charCodeAt(index + 1))
  ) {
    return false;
  }
  return true;
}

/** PRIVATE<sep>*KEY labels (guard + trailing dashes), in text order. */
function findPemPrivateKeyLabels(text: string): PemPrivateKeyLabel[] {
  const labels: PemPrivateKeyLabel[] = [];
  const privateRe = /PRIVATE/gi;
  const keyRe = /KEY(?![A-Za-z0-9])/iy;
  let match: RegExpExecArray | null;
  while ((match = privateRe.exec(text)) !== null) {
    const start = match.index;
    // The label must follow header whitespace (after BEGIN/END or a
    // prefix word); a longer alphanumeric word containing PRIVATE can
    // never be the label.
    if (start === 0 || !isPemHeaderWhitespaceCode(text.charCodeAt(start - 1))) continue;
    let i = start + match[0].length;
    while (i < text.length) {
      const code = text.charCodeAt(i);
      if (code === 45 || code === 95 || isPemHeaderWhitespaceCode(code)) i += 1;
      else break;
    }
    keyRe.lastIndex = i;
    if (keyRe.exec(text) === null) continue;
    let end = i + 3;
    while (end < text.length && text.charCodeAt(end) === 45) end += 1;
    labels.push({ start, end });
  }
  return labels;
}

/** nextBreaker[i] = first breaker index at or after i (text.length if none). */
function pemNextBreaker(text: string): Int32Array {
  const next = new Int32Array(text.length + 1);
  let found = text.length;
  next[text.length] = found;
  for (let i = text.length - 1; i >= 0; i -= 1) {
    if (isPemBreakerAt(text, i)) found = i;
    next[i] = found;
  }
  return next;
}

/** Last label with start in (afterPos, beforePos), or null. */
function lastPemLabelBefore(
  labels: readonly PemPrivateKeyLabel[],
  afterPos: number,
  beforePos: number,
): PemPrivateKeyLabel | null {
  let lo = 0;
  let hi = labels.length;
  while (lo < hi) {
    const mid = (lo + hi) >> 1;
    const midLabel = labels[mid];
    if (midLabel !== undefined && midLabel.start < beforePos) lo = mid + 1;
    else hi = mid;
  }
  if (lo === 0) return null;
  const label = labels[lo - 1];
  return label !== undefined && label.start > afterPos ? label : null;
}

/**
 * First BEGIN/END header at or after fromIndex: optional leading dashes
 * (clamped to fromIndex), required whitespace after the keyword, then
 * any prefix words, then the last reachable PRIVATE KEY label plus
 * trailing dashes.
 */
function findPemHeader(
  text: string,
  keywordRe: RegExp,
  fromIndex: number,
  labels: readonly PemPrivateKeyLabel[],
  nextBreaker: Int32Array,
): PemHeaderMatch | null {
  keywordRe.lastIndex = fromIndex;
  let match: RegExpExecArray | null;
  while ((match = keywordRe.exec(text)) !== null) {
    const keywordEnd = match.index + match[0].length;
    if (
      keywordEnd >= text.length ||
      !isPemHeaderWhitespaceCode(text.charCodeAt(keywordEnd))
    ) {
      continue;
    }
    const breaker = nextBreaker[keywordEnd];
    if (breaker === undefined) continue;
    const label = lastPemLabelBefore(labels, match.index, breaker);
    if (label === null) continue;
    let start = match.index;
    while (start > fromIndex && text.charCodeAt(start - 1) === 45) start -= 1;
    return { start, end: label.end };
  }
  return null;
}

/**
 * BEGIN..END ブロックを見出しだけでなく本文まで伏字化する。
 * END がなければ BEGIN から終端までを伏字化する (fail-closed)。
 * 見出しは大文字・小文字・混在ケースのいずれも対象。
 * 線形時間 (AK291 と同型)。
 */
function maskPrivateKeyBlocks(text: string): {
  maskedText: string;
  maskedCount: number;
} {
  const labels = findPemPrivateKeyLabels(text);
  if (labels.length === 0) {
    return { maskedText: text, maskedCount: 0 };
  }
  const nextBreaker = pemNextBreaker(text);
  const beginRe = /BEGIN/gi;
  const endRe = /END/gi;
  let maskedText = "";
  let copiedUpTo = 0;
  let maskedCount = 0;
  let searchFrom = 0;
  for (;;) {
    const begin = findPemHeader(text, beginRe, searchFrom, labels, nextBreaker);
    if (begin === null) break;
    const end = findPemHeader(text, endRe, begin.end, labels, nextBreaker);
    if (end === null) {
      // END のない BEGIN: 本文が平文のまま残らないよう終端まで伏字化する。
      maskedText += text.slice(copiedUpTo, begin.start) + REDACTED_PEM_MARKER;
      maskedCount += 1;
      copiedUpTo = text.length;
      break;
    }
    maskedText += text.slice(copiedUpTo, begin.start) + REDACTED_PEM_MARKER;
    maskedCount += 1;
    copiedUpTo = end.end;
    searchFrom = end.end;
  }
  maskedText += text.slice(copiedUpTo);
  return { maskedText, maskedCount };
}

/**
 * 自由文字列用の合成マスク（maskSecretValues(maskSecrets(...)))。
 * Basic / Bearer 資格情報、PEM 本文、URL クエリのトークン、代入形式の
 * 秘密等を最も広く伏字化する（R11-06 / R11-09）。
 */
function maskFreeText(text: string): string {
  return maskSecretValues(maskSecrets(text).maskedText);
}

/** 伏字プレースホルダの表記ゆれを寄せて比較するための正規化。 */
function normalizeMaskPlaceholders(text: string): string {
  return text.replace(/\[(?:MASKED|REDACTED)\]+|\*+(?:\[len=\d+\])?/g, "[MASKED]");
}

/** 合成マスクで変化する（＝未伏字化の秘密様式を含む）かを判定する。 */
function containsUnmaskedSecret(text: string): boolean {
  return normalizeMaskPlaceholders(maskFreeText(text)) !== normalizeMaskPlaceholders(text);
}

function validateReason(
  value: unknown,
  required: boolean,
  strict: boolean,
  errors: string[],
): string | undefined {
  if (value === undefined) {
    if (required) {
      errors.push("reason: required for rejected entries");
    }
    return undefined;
  }
  if (typeof value !== "string") {
    errors.push("reason: must be a string");
    return undefined;
  }
  const trimmed = value.trim();
  // PEM 私鍵は長さ・制御文字チェックより先に伏字化する。実PEMは複数行で
  // 200字を超えるため、チェックが先だと伏字化に到達できない。
  // 厳格読み戻しでは伏字化せず不正とする (理由中URLと同じ扱い)。
  const pemMasked = maskPrivateKeyBlocks(trimmed);
  if (pemMasked.maskedCount > 0 && strict) {
    errors.push("reason: contains an unmasked PEM private key block");
    return undefined;
  }
  const masked = pemMasked.maskedText;
  if (masked.length === 0 || masked.length > MAX_REASON_LENGTH) {
    errors.push("reason: must be 1-" + String(MAX_REASON_LENGTH) + " chars");
    return undefined;
  }
  if (hasControlChar(masked)) {
    errors.push("reason: must not contain control characters");
    return undefined;
  }
  const errorCountBeforeUrls = errors.length;
  const urlHandled = redactUrlsInReason(masked, strict, errors);
  if (strict) {
    // 読み戻し時は伏字化せず、未伏字化の秘密様式が残る行を不正として弾く。
    if (
      errors.length === errorCountBeforeUrls &&
      containsUnmaskedSecret(urlHandled)
    ) {
      errors.push("reason: contains an unredacted secret");
    }
    if (errors.length > 0) {
      return undefined;
    }
    return urlHandled;
  }
  // 書き込み時は URL 伏字化に加えて合成マスクを適用し、平文を記録しない。
  const compositeMasked = maskFreeText(urlHandled);
  if (
    compositeMasked.length === 0 ||
    compositeMasked.length > MAX_REASON_LENGTH
  ) {
    errors.push("reason: must be 1-" + String(MAX_REASON_LENGTH) + " chars");
    return undefined;
  }
  return compositeMasked;
}

function validateEntryInternal(
  input: unknown,
  strict: boolean,
): HistoryValidationResult {
  const errors: string[] = [];
  if (!isRecord(input)) {
    return { ok: false, errors: ["entry: must be an object"] };
  }
  for (const key of Object.keys(input)) {
    if (!KNOWN_FIELDS.has(key)) {
      errors.push("unknown field: " + key);
    }
  }

  const ts = validateTimestamp(input["ts"], errors);

  let kind: HistoryKind | undefined;
  const rawKind: unknown = input["kind"];
  if (typeof rawKind === "string" && isHistoryKind(rawKind)) {
    kind = rawKind;
  } else {
    errors.push("kind: must be one of start, end, rejected");
  }

  const host = validateHost(input["host"], errors);
  const mode = validateMode(input["mode"], errors);

  let targetUrl: string | undefined;
  if (input["targetUrl"] !== undefined) {
    targetUrl = sanitizeTargetUrl(input["targetUrl"], strict, errors);
  }

  let outcome: HistoryOutcome | undefined;
  const rawOutcome: unknown = input["outcome"];
  if (rawOutcome !== undefined) {
    if (typeof rawOutcome === "string" && isHistoryOutcome(rawOutcome)) {
      outcome = rawOutcome;
    } else {
      errors.push("outcome: must be one of success, failure");
    }
  }

  let durationMs: number | undefined;
  const rawDuration: unknown = input["durationMs"];
  if (rawDuration !== undefined) {
    if (
      typeof rawDuration === "number" &&
      Number.isInteger(rawDuration) &&
      rawDuration >= 0 &&
      rawDuration <= MAX_DURATION_MS
    ) {
      durationMs = rawDuration;
    } else {
      errors.push(
        "durationMs: must be an integer between 0 and " + String(MAX_DURATION_MS),
      );
    }
  }

  if (kind === "start" && (rawOutcome !== undefined || rawDuration !== undefined)) {
    errors.push("start entries must not carry outcome or durationMs");
  }

  const reason = validateReason(
    input["reason"],
    kind === "rejected",
    strict,
    errors,
  );

  if (
    errors.length > 0 ||
    ts === undefined ||
    kind === undefined ||
    host === undefined ||
    mode === undefined
  ) {
    if (errors.length === 0) {
      errors.push("entry: required fields are missing");
    }
    return { ok: false, errors };
  }

  const entry: DiagnosisHistoryEntry = { ts, kind, host, mode };
  if (targetUrl !== undefined) {
    entry.targetUrl = targetUrl;
  }
  if (outcome !== undefined) {
    entry.outcome = outcome;
  }
  if (reason !== undefined) {
    entry.reason = reason;
  }
  if (durationMs !== undefined) {
    entry.durationMs = durationMs;
  }
  return { ok: true, entry };
}

/**
 * 書き込み用検証。壊れた値は errors を返し、呼び出し側が書き込まない判断に使う。
 * 対象URLと理由中のURLは伏字化し、理由中の秘密様式文字列は合成マスクで
 * 伏字化した正規エントリを返す（R11-06）。
 */
export function validateHistoryEntry(input: unknown): HistoryValidationResult {
  return validateEntryInternal(input, false);
}

/** 検証後に正規JSON 1行へ直列化する。検証に失敗したら1行も作らない。 */
export function serializeHistoryEntry(
  entry: unknown,
): HistorySerializeResult {
  const validated = validateEntryInternal(entry, false);
  if (!validated.ok) {
    return { ok: false, errors: validated.errors };
  }
  return { ok: true, line: JSON.stringify(validated.entry), entry: validated.entry };
}

/**
 * 保存済み1行を厳格に検証する。伏字化前のURLを含む行や未知フィールドのある行は
 * 不正として errors を返す。成功時は正規エントリを返す。
 */
export function parseHistoryLine(line: unknown): HistoryValidationResult {
  if (typeof line !== "string") {
    return { ok: false, errors: ["line: must be a string"] };
  }
  if (line.includes("\n") || line.includes("\r")) {
    return { ok: false, errors: ["line: must be single-line JSON"] };
  }
  const trimmed = line.trim();
  if (trimmed === "") {
    return { ok: false, errors: ["line: blank"] };
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(trimmed);
  } catch {
    return { ok: false, errors: ["line: invalid JSON"] };
  }
  return validateEntryInternal(parsed, true);
}

/**
 * 読み戻し検証。行ごとに検証し、不正な行は件数と行番号で報告する。
 * 1行でも不正があっても例外にせず、正常行のエントリを返す。
 */
export function verifyHistoryLines(
  lines: readonly unknown[],
): HistoryVerifyResult {
  const entries: DiagnosisHistoryEntry[] = [];
  const errors: HistoryLineError[] = [];
  lines.forEach((line: unknown, index: number) => {
    const result = parseHistoryLine(line);
    if (result.ok) {
      entries.push(result.entry);
    } else {
      errors.push({ lineNumber: index + 1, errors: result.errors });
    }
  });
  return {
    entries,
    totalCount: lines.length,
    invalidCount: errors.length,
    errors,
  };
}

/**
 * 改行区切りの履歴テキストを読み戻し検証する。
 * 末尾改行は行として数えない。CRLF も受け付ける。内部の空行は不正として数える。
 */
export function verifyHistoryText(text: unknown): HistoryVerifyResult {
  if (typeof text !== "string") {
    return {
      entries: [],
      totalCount: 0,
      invalidCount: 1,
      errors: [{ lineNumber: 1, errors: ["text: must be a string"] }],
    };
  }
  if (text === "") {
    return { entries: [], totalCount: 0, invalidCount: 0, errors: [] };
  }
  const rawLines = text.split("\n");
  if (rawLines[rawLines.length - 1] === "") {
    rawLines.pop();
  }
  const lines = rawLines.map((line) =>
    line.endsWith("\r") ? line.slice(0, -1) : line,
  );
  return verifyHistoryLines(lines);
}

function describeAppendFailure(error: unknown): string {
  const raw = error instanceof Error ? error.message : String(error);
  // エラーメッセージに秘密が含まれ得るため、記録前に合成マスクで伏字化する。
  const masked = maskFreeText(raw);
  let cleaned = "";
  for (const ch of masked) {
    cleaned += hasControlChar(ch) ? " " : ch;
  }
  const collapsed = cleaned.trim().slice(0, MAX_ERROR_MESSAGE_LENGTH);
  return collapsed === "" ? "unknown error" : collapsed;
}

/**
 * 追記専用シンクを作る。appendLine が実I/Oを担う。
 * 検証に失敗したエントリは appendLine を呼ばず、書き込み失敗も例外にせず
 * ok:false で返すので、履歴記録の失敗で診断本体を落とさない。
 */
export function createHistorySink(deps: HistorySinkDeps): HistorySink {
  const candidate: unknown = deps;
  const appendLineValue: unknown = isRecord(candidate) ? candidate["appendLine"] : undefined;
  if (!isAppendLineFn(appendLineValue)) {
    throw new TypeError("createHistorySink: appendLine function is required");
  }
  const appendLine: AppendLineFn = appendLineValue;

  const append = async (entry: unknown): Promise<HistoryWriteResult> => {
    const serialized = serializeHistoryEntry(entry);
    if (!serialized.ok) {
      return { ok: false, errors: serialized.errors };
    }
    try {
      await appendLine(serialized.line);
    } catch (error: unknown) {
      return { ok: false, errors: ["append-failed: " + describeAppendFailure(error)] };
    }
    return { ok: true, line: serialized.line, entry: serialized.entry };
  };

  return {
    append,
    recordStart: (input: HistoryStartInput) =>
      append({ ...input, kind: "start" }),
    recordEnd: (input: HistoryEndInput) => append({ ...input, kind: "end" }),
    recordRejected: (input: HistoryRejectedInput) =>
      append({ ...input, kind: "rejected" }),
  };
}

