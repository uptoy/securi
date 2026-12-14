/**
 * web-js-analysis: 取得済み JavaScript / CSS 本体に対する静的解析モジュール。
 *
 * 呼び出し側が注入した文字列だけを純粋関数で解析する。ネットワーク I/O は行わない。
 *
 * - ライブラリ識別: ファイル名、冒頭コメント (/*! や @preserve 等の慣行表記)、
 *   既知のグローバル変数名から { name, version, confidence, evidence } を返す。
 *   version は明示表記がある場合のみ設定し、推測では確定しない (null)。
 * - 外部参照: 本体中の URL とホスト参照を列挙し、外部オリジン一覧を返す。
 * - 安全性上の問題候補: eval 等の危険な旧式 API の出現を「候補」として列挙する。
 *   確定脆弱性とは区別し、status は常に "candidate" とする。
 * - 機密らしき文字列: 平文を出力に含めず、マスクした値だけを返す。
 * - CSS 本体: url(...) と @import の外部参照を抽出する。
 */

import { maskSecrets } from "./web-assets.mjs";

export type Confidence = "high" | "medium" | "low";

export type LibraryEvidenceKind = "filename" | "banner-comment" | "global-variable";

export interface LibraryEvidence {
  readonly kind: LibraryEvidenceKind;
  readonly detail: string;
  readonly line: number | null;
}

export interface IdentifiedLibrary {
  readonly name: string;
  readonly version: string | null;
  readonly confidence: Confidence;
  readonly evidence: readonly LibraryEvidence[];
}

export type ExternalReferenceKind =
  | "absolute-url"
  | "protocol-relative"
  | "bare-host"
  | "css-url"
  | "css-import";

export interface ExternalReference {
  readonly url: string;
  readonly origin: string | null;
  readonly host: string | null;
  readonly kind: ExternalReferenceKind;
  readonly external: boolean;
  readonly line: number;
}

export type SecurityCandidateKind =
  | "eval"
  | "document-write"
  | "new-function"
  | "string-timer"
  | "inner-html"
  | "outer-html"
  | "javascript-url";

export interface SecurityCandidate {
  readonly kind: SecurityCandidateKind;
  readonly status: "candidate";
  readonly confirmedVulnerability: false;
  readonly line: number;
  readonly column: number;
  readonly snippet: string;
}

export interface SecretCandidate {
  readonly kind: string;
  readonly key: string | null;
  readonly line: number;
  readonly maskedValue: string;
}

export interface JsAnalysisInput {
  readonly content: string;
  readonly filename?: string;
}

export interface CssAnalysisInput {
  readonly content: string;
  readonly filename?: string;
}

export interface JsAnalysisResult {
  readonly libraries: readonly IdentifiedLibrary[];
  readonly externalReferences: readonly ExternalReference[];
  readonly externalOrigins: readonly string[];
  readonly securityCandidates: readonly SecurityCandidate[];
  readonly secretCandidates: readonly SecretCandidate[];
}

export interface CssAnalysisResult {
  readonly externalReferences: readonly ExternalReference[];
  readonly externalOrigins: readonly string[];
}

const VERSION_SOURCE = "\\d+\\.\\d+\\.\\d+(?:[-+][0-9A-Za-z.-]+)?";

const LIBRARY_ALIASES: ReadonlyMap<string, string> = new Map<string, string>([
  ["angular.js", "angular"],
  ["vue.js", "vue"],
  ["three.js", "three"],
  ["d3.js", "d3"],
  ["underscore.js", "underscore"],
  ["lodash.js", "lodash"],
  ["moment.js", "moment"],
  ["chart.js", "chartjs"],
  ["backbone.js", "backbone"],
  ["handlebars.js", "handlebars"],
  ["gsap.js", "gsap"],
  ["axios.js", "axios"],
  ["swiper.js", "swiper"],
  ["bootstrap.js", "bootstrap"],
  ["jquery.js", "jquery"],
]);

const KNOWN_LIBRARY_NAMES: readonly string[] = [
  "jquery",
  "lodash",
  "underscore",
  "moment",
  "vue",
  "react",
  "react-dom",
  "angular",
  "bootstrap",
  "three",
  "d3",
  "gsap",
  "backbone",
  "handlebars",
  "axios",
  "chartjs",
  "swiper",
  "prototype",
  "mootools",
  "dojo",
];

const KNOWN_LIBRARY_SET: ReadonlySet<string> = new Set<string>(KNOWN_LIBRARY_NAMES);

const GLOBAL_TO_LIBRARIES: ReadonlyMap<string, readonly string[]> = new Map<
  string,
  readonly string[]
>([
  ["jQuery", ["jquery"]],
  ["$", ["jquery"]],
  ["Vue", ["vue"]],
  ["React", ["react"]],
  ["ReactDOM", ["react-dom"]],
  ["angular", ["angular"]],
  ["moment", ["moment"]],
  ["_", ["lodash", "underscore"]],
  ["lodash", ["lodash"]],
  ["underscore", ["underscore"]],
  ["d3", ["d3"]],
  ["THREE", ["three"]],
  ["gsap", ["gsap"]],
  ["Backbone", ["backbone"]],
  ["Handlebars", ["handlebars"]],
  ["axios", ["axios"]],
  ["bootstrap", ["bootstrap"]],
  ["Chart", ["chartjs"]],
  ["Swiper", ["swiper"]],
]);

const AMBIGUOUS_GLOBALS: ReadonlySet<string> = new Set<string>(["$", "_"]);

const CONFIDENCE_RANK: Readonly<Record<Confidence, number>> = {
  low: 0,
  medium: 1,
  high: 2,
};

function canonicalLibraryName(raw: string): string {
  const lowered = raw.trim().toLowerCase();
  const stripped = lowered.replace(/^[^a-z0-9]+/, "").replace(/[^a-z0-9]+$/, "");
  return LIBRARY_ALIASES.get(stripped) ?? stripped;
}

function lineNumberAt(content: string, index: number): number {
  let line = 1;
  const limit = Math.min(index, content.length);
  for (let i = 0; i < limit; i += 1) {
    if (content.charCodeAt(i) === 10) line += 1;
  }
  return line;
}

const SECRET_KEY_KEYWORD =
  /api[_-]?key|secret|token|password|passwd|credential|private[_-]?key|access[_-]?key|user[_-]?name/i;
const SECRET_METADATA_SEGMENTS: ReadonlySet<string> = new Set<string>(["hint", "count", "question"]);

/**
 * `([A-Z]+)([A-Z][a-z])` の境界を線形時間で挿入する (AK291)。
 * 旧 regex は長い大文字連続 (例: 100K 文字の glued token) で
 * backtrack により二次時間になる。意味は同等: 大文字連続が
 * 2 文字以上で小文字に続く場合、その直前 (最後の大文字の前) で切る。
 */
function insertAcronymBoundaries(text: string): string {
  let out = "";
  let i = 0;
  while (i < text.length) {
    const code = text.charCodeAt(i);
    if (code >= 65 && code <= 90) {
      let runEnd = i + 1;
      while (runEnd < text.length) {
        const next = text.charCodeAt(runEnd);
        if (next >= 65 && next <= 90) runEnd += 1;
        else break;
      }
      const nextCode = runEnd < text.length ? text.charCodeAt(runEnd) : -1;
      if (runEnd - i >= 2 && nextCode >= 97 && nextCode <= 122) {
        out += text.slice(i, runEnd - 1) + "_" + text.charAt(runEnd - 1) + text.charAt(runEnd);
        i = runEnd + 1;
      } else {
        out += text.slice(i, runEnd);
        i = runEnd;
      }
    } else {
      out += text.charAt(i);
      i += 1;
    }
  }
  return out;
}

/** camelCase / snake / kebab の識別子を小文字セグメントに分割する (線形時間)。 */
function secretKeySegments(key: string): string[] {
  const segments: string[] = [];
  for (const chunk of key.split(/[_$-]+/)) {
    if (chunk.length === 0) continue;
    const marked = insertAcronymBoundaries(
      chunk.replace(/([a-z0-9])([A-Z])/g, "$1_$2"),
    );
    for (const piece of marked.split("_")) {
      if (piece.length > 0) segments.push(piece.toLowerCase());
    }
  }
  return segments;
}

/**
 * sid / session / sessionid をセグメントとして含むキーか (部分一致は含まない)。
 * 比較は小文字セグメント同士で行い (AK263)、大文字連結の標準セッション
 * クッキー名 jsessionid / phpsessid も対象にする。交互ケースのような
 * camel 分割で崩れる表記は英数字だけの正規化形でも判定する。
 */
function hasWholeSegmentKeyword(key: string): boolean {
  const segments = secretKeySegments(key);
  if (
    segments.includes("sid") ||
    segments.includes("session") ||
    segments.includes("sessionid") ||
    segments.includes("jsessionid") ||
    segments.includes("phpsessid")
  ) {
    return true;
  }
  const normalized = key.toLowerCase().replace(/[^a-z0-9]+/g, "");
  return normalized === "jsessionid" || normalized === "phpsessid";
}

/**
 * 報告候補としてセグメントで判定する。末尾がメタデータ語 (hint/count/question)
 * の識別子と素の username は報告しない。マスク側は従来どおり広くマスクする
 * (安全方向) ため、報告だけを絞る (PG-14)。
 */
function isReportableSecretKey(key: string): boolean {
  const segments = secretKeySegments(key);
  if (segments.length === 0) return false;
  if (segments.join("") === "username" && segments.length <= 2) return false;
  const last = segments[segments.length - 1] ?? "";
  return !SECRET_METADATA_SEGMENTS.has(last);
}
const WHITESPACE_CHAR = /\s/;
const UNQUOTED_SECRET_VALUE_EXCLUDED = /[\s"'`,;\}\]\)\(]/;
// '/" の終端クォート探索の上限文字数。未発見時は行末までを未終端一致とする。
// バッククォートは複数行にまたがるため上限なしで探索する。
const QUOTED_VALUE_SEARCH_LIMIT = 1024;

interface SecretAssignmentMatch {
  readonly keyStart: number;
  readonly key: string;
  readonly quote: string;
  readonly valueStart: number;
  readonly value: string;
  readonly end: number;
  readonly unterminated: boolean;
}

/**
 * identifier token を走査し、キーワードを含むキーへの
 * 代入を列挙する (クォートなし・被引用キー・裸テンプレートも含む。
 * 未終端一致も含む。候補化の長さ判定は呼び出し側)。旧来の
 * `*keyword*` 分割 regex はキーワード密集入力や終端のない
 * バッククォート文字列で二次時間になるため、トークン走査 +
 * キーワード判定に置き換えた (線形時間)。
 * tokenRe は上限なしだが各文字は最大1回だけマッチ対象になるため線形のまま。
 */
function scanSecretAssignments(text: string): SecretAssignmentMatch[] {
  const matches: SecretAssignmentMatch[] = [];
  const tokenRe = /[A-Za-z_$][A-Za-z0-9_$-]*/g;
  let token: RegExpExecArray | null;
  while ((token = tokenRe.exec(text)) !== null) {
    const key = token[0];
    if (!SECRET_KEY_KEYWORD.test(key) && !hasWholeSegmentKeyword(key)) continue;
    const keyStart = token.index;
    let i = keyStart + key.length;
    while (i < text.length && WHITESPACE_CHAR.test(text.charAt(i))) i += 1;
    let sepChar = text.charAt(i);
    let bareBacktick = false;
    if (sepChar === '"' || sepChar === "'" || sepChar === "`") {
      // Quoted key (JSON form): {"token":"..."} — skip the closing quote
      // when a separator follows, otherwise the value leaks.
      let k = i + 1;
      while (k < text.length && WHITESPACE_CHAR.test(text.charAt(k))) k += 1;
      const afterKey = text.charAt(k);
      if (afterKey === ":" || afterKey === "=" || afterKey === "：") {
        if (afterKey === "=" && (text.charAt(k + 1) === "=" || text.charAt(k + 1) === ">")) continue;
        i = k;
        sepChar = afterKey;
      } else if (sepChar === "`") {
        // Bare template (tagged-template form): token `...` with no separator.
        bareBacktick = true;
      } else {
        continue;
      }
    }
    if (!bareBacktick) {
      // Full-width colon (U+FF1A) is an assignment separator too (AK263).
      if (sepChar !== ":" && sepChar !== "=" && sepChar !== "：") continue;
      // `==` (比較) と `=>` (アロー関数) は代入ではないためマスクしない。
      if (sepChar === "=" && (text.charAt(i + 1) === "=" || text.charAt(i + 1) === ">")) continue;
      i += 1;
      while (i < text.length && WHITESPACE_CHAR.test(text.charAt(i))) i += 1;
    }
    const valueQuote = text.charAt(i);
    if (valueQuote !== '"' && valueQuote !== "'" && valueQuote !== "`") {
      // Unquoted assignment (token=abc123): scan to a delimiter. A value
      // already replaced by the layer-1 placeholder stays untouched.
      if (text.startsWith("[MASKED]", i)) continue;
      const valueStart = i;
      while (i < text.length && !UNQUOTED_SECRET_VALUE_EXCLUDED.test(text.charAt(i))) i += 1;
      if (i === valueStart) continue;
      matches.push({
        keyStart,
        key,
        quote: "",
        valueStart,
        value: text.slice(valueStart, i),
        end: i,
        unterminated: false,
      });
      tokenRe.lastIndex = i;
      continue;
    }
    const quote = valueQuote;
    i += 1;
    const valueStart = i;
    // 終端クォートをエスケープ考慮で探索する。バッククォートは
    // テンプレートリテラルとして複数行にまたがりうるため残り入力
    // 全体を一度だけ走査する。上限で打ち切ると2行目以降が漏れる。
    // '/" は上限内で探索するが、改行を跨いだ場合は閉じクォートが
    // 後続行にある可能性があるため EOF まで一度だけ延長する
    // (各領域は最大1回だけ走査され線形時間のまま)。見つからなければ
    // 行末 (改行なしなら EOF) までを未終端一致として返す (fail-closed)。
    let searchLimit =
      quote === "`"
        ? text.length
        : Math.min(text.length, valueStart + QUOTED_VALUE_SEARCH_LIMIT);
    let closing = -1;
    let crossedNewline = false;
    for (let j = valueStart; j < text.length && j <= searchLimit; j += 1) {
      const ch = text.charAt(j);
      if (ch === "\\") {
        j += 1;
        continue;
      }
      if (quote !== "`" && ch === "\n") crossedNewline = true;
      if (ch === quote) {
        closing = j;
        break;
      }
      if (j === searchLimit && crossedNewline && searchLimit < text.length) {
        searchLimit = text.length;
      }
    }
    if (closing !== -1) {
      if (closing === valueStart) continue;
      matches.push({
        keyStart,
        key,
        quote,
        valueStart,
        value: text.slice(valueStart, closing),
        end: closing + 1,
        unterminated: false,
      });
      tokenRe.lastIndex = closing + 1;
    } else if (quote === "`") {
      // 閉じバッククォートがない複数行テンプレート: EOF までを
      // 未終端一致とする (行末で切ると2行目以降が漏れるため)。
      // value はマスク範囲全体を指すため候補の len も範囲全体になる。
      if (text.length === valueStart) continue;
      matches.push({
        keyStart,
        key,
        quote,
        valueStart,
        value: text.slice(valueStart),
        end: text.length,
        unterminated: true,
      });
      tokenRe.lastIndex = text.length;
    } else {
      const newlineIndex = text.indexOf("\n", valueStart);
      const lineEnd = newlineIndex === -1 ? text.length : newlineIndex;
      if (lineEnd === valueStart) continue;
      matches.push({
        keyStart,
        key,
        quote,
        valueStart,
        value: text.slice(valueStart, lineEnd),
        end: lineEnd,
        unterminated: true,
      });
      tokenRe.lastIndex = lineEnd;
    }
  }
  return matches;
}

// regex は報告用 (精度優先で exact-20 のまま)。maskRegex はマスク専用に
// 19c の AWS 公式サンプル・21c・ASIA (STS) まで広げる (AK159)。
const KNOWN_SECRET_PATTERNS: readonly {
  readonly kind: string;
  readonly regex: RegExp;
  readonly maskRegex?: RegExp;
}[] = [
  {
    kind: "aws-access-key-id",
    regex: /\bAKIA[0-9A-Z]{16}\b/g,
    maskRegex: /\b(?:AKIA[0-9A-Z]{15,17}|ASIA[0-9A-Z]{16})\b/g,
  },
  { kind: "github-token", regex: /\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b/g },
  { kind: "api-key-sk", regex: /\bsk-[A-Za-z0-9]{20,}\b/g },
  { kind: "google-api-key", regex: /\bAIza[0-9A-Za-z_-]{35}\b/g },
  { kind: "slack-token", regex: /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/g },
  {
    kind: "jwt",
    regex: /\beyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b/g,
  },
];

interface PrivateKeyBlockSpan {
  readonly index: number;
  readonly end: number;
}

// Header whitespace may repeat, be a tab, or contain a newline (AK263).
// Dash framing optional with any count; separator optional (AK269). See
// web-assets for the shared rationale. AL66 (AL13 F12, aligning to
// AL39 in web-lab-result/web-history-sink): header whitespace also
// includes NBSP and other Unicode whitespace, and a single '-' or '_'
// flanked by alphanumerics is part of a prefix word (FOO-BAR /
// FOO_BAR), not a breaker. Dash runs stay breakers, which keeps
// CERTIFICATE blocks intact; dangling BEGINs still mask to EOF.
//
// AK291: the old header regexes backtracked over the prefix-word group
// on every bare BEGIN, which is quadratic on dense BEGIN tokens. The
// scan below is equivalent but linear: labels are prefound once, and a
// BEGIN/END reaches a label exactly when the text between the keyword
// and the label is a breaker-free run of alphanumerics and header
// whitespace (the old prefix-word grammar, extended by AL66 as above),
// with the greedy match taking the last reachable label. Each
// character is examined O(1) times (forward-only literal scans,
// disjoint label runs, breaker check looks only at immediate
// neighbours, one breaker pass only when a label exists).

interface PemPrivateKeyLabel {
  readonly start: number;
  /** End of KEY plus any trailing dashes. */
  readonly end: number;
}

interface PemHeaderMatch {
  readonly start: number;
  readonly end: number;
}

/** 見出し空白: ASCII 空白に加え NBSP 等の Unicode 空白も含める (AL39/AL66)。 */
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
    while (end < text.length && text.charAt(end) === "-") end += 1;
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
 * First BEGIN/END header at or after fromIndex, with the old regex
 * semantics: optional leading dashes (clamped to fromIndex), required
 * whitespace after the keyword, then any prefix words, then the last
 * reachable PRIVATE KEY label plus trailing dashes.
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
 * BEGIN..END の span を列挙する (線形時間、AK291)。PEM は見出しだけでなく
 * 本文までマスク対象のため、通常パターンとは別に span で扱う。
 * END がなければ終端までを span とし (fail-closed)。
 */
function findPrivateKeyBlocks(text: string): PrivateKeyBlockSpan[] {
  const labels = findPemPrivateKeyLabels(text);
  if (labels.length === 0) return [];
  const nextBreaker = pemNextBreaker(text);
  const beginRe = /BEGIN/gi;
  const endRe = /END/gi;
  const spans: PrivateKeyBlockSpan[] = [];
  let searchFrom = 0;
  for (;;) {
    const begin = findPemHeader(text, beginRe, searchFrom, labels, nextBreaker);
    if (begin === null) break;
    const end = findPemHeader(text, endRe, begin.end, labels, nextBreaker);
    const blockEnd = end === null ? text.length : end.end;
    spans.push({ index: begin.start, end: blockEnd });
    if (end === null) break;
    searchFrom = blockEnd;
  }
  return spans;
}

function maskPrivateKeyBlocks(text: string): string {
  const spans = findPrivateKeyBlocks(text);
  if (spans.length === 0) return text;
  let maskedText = "";
  let copiedUpTo = 0;
  for (const span of spans) {
    maskedText +=
      text.slice(copiedUpTo, span.index) +
      `********[len=${String(span.end - span.index)}]`;
    copiedUpTo = span.end;
  }
  maskedText += text.slice(copiedUpTo);
  return maskedText;
}

function isPlaceholderSecret(value: string): boolean {
  const lowered = value.toLowerCase();
  if (/^(?:your|example|placeholder|xxxx|\*+|redact|change|todo|dummy)/.test(lowered)) {
    return true;
  }
  if (/^(.)\1+$/.test(value)) return true;
  return value.includes("<") || value.includes(">");
}

function maskKnownSecretValue(kind: string, value: string): string {
  // Google API keys carry no safe head prefix: mask in full so neither the
  // first characters nor the length leak.
  if (kind === "google-api-key") return "********";
  const prefix = value.slice(0, 4).replace(/[^A-Za-z0-9]/g, "");
  const head = prefix.length > 0 ? prefix : "****";
  return `${head}********[len=${String(value.length)}]`;
}

/** 機密らしき値をマスクして返す。平文が残らないようにする。 */
export function maskSecretValues(text: string): string {
  // PEM は見出しでなく本文までマスクする (END がなければ終端まで)。
  let masked = maskPrivateKeyBlocks(text);
  for (const pattern of KNOWN_SECRET_PATTERNS) {
    masked = masked.replace(
      pattern.maskRegex ?? pattern.regex,
      (matched: string): string => maskKnownSecretValue(pattern.kind, matched),
    );
  }
  const assignments = scanSecretAssignments(masked);
  if (assignments.length > 0) {
    let rebuilt = "";
    let copiedUpTo = 0;
    for (const assignment of assignments) {
      rebuilt +=
        masked.slice(copiedUpTo, assignment.valueStart) +
        "********" +
        assignment.quote;
      copiedUpTo = assignment.end;
    }
    rebuilt += masked.slice(copiedUpTo);
    masked = rebuilt;
  }
  return masked;
}

const URL_PARAM_NAME_JS =
  /api[_-]?key|secret|token|auth|pass|password|passwd|credential|access[_-]?key|private[_-]?key/i;
// Eq/separator/userinfo encodings cover up to triple encoding (AK263);
// quadruple encoding stays out of scope (3-round decode cap below).
const URL_PARAM_JS =
  /([?&#;]|%26)((?:[A-Za-z0-9_.\-]|%[0-9A-Fa-f]{2})+)(=|%25253[dD]|%253[dD]|%3[dD])([^\s"'`)\]&;]*)/gi;
const BARE_URL_PARAM_JS =
  /(^|[\s"'`()<>\[\]{},;:=/])((?:[A-Za-z0-9_.\-]|%[0-9A-Fa-f]{2})+)(=|%25253[dD]|%253[dD]|%3[dD])([^\s"'`)\]&;]*)/gi;
const URL_USERINFO_JS = /(:\/\/[^/\s@:?#]+:)[^\s/]*@/g;
const URL_USERINFO_ENCODED_JS = /(:\/\/[^/\s@:?#]+:)[^\s/]*?(?:%252540|%2540|%40)/gi;

function decodeUrlParamComponent(value: string): string {
  return value.replace(
    /%([0-9A-Fa-f]{2})/g,
    (_match: string, hex: string): string => String.fromCharCode(Number.parseInt(hex, 16)),
  );
}

// 二重符号化 (%2574oken) も判定できるよう最大3回まで繰り返しデコードする。
function decodeUrlParamComponentRepeated(value: string): string {
  let decoded = value;
  for (let round = 0; round < 3; round += 1) {
    const next = decodeUrlParamComponent(decoded);
    if (next === decoded) break;
    decoded = next;
  }
  return decoded;
}

function isSecretUrlParamName(decodedName: string): boolean {
  if (URL_PARAM_NAME_JS.test(decodedName)) return true;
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

function maskUrlParamMatchJs(prefix: string, name: string, eq: string, value: string): string {
  if (value.startsWith("[MASKED") || value.startsWith("********")) {
    return `${prefix}${name}${eq}${value}`;
  }
  if (isSecretUrlParamName(decodeUrlParamComponentRepeated(name))) {
    return `${prefix}${name}${eq}********`;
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
      isSecretUrlParamName(decodeUrlParamComponentRepeated(encodedName))
    ) {
      return `${prefix}${name}${eq}${value.slice(0, eqIndex)}********`;
    }
    from = eqIndex + eqLength;
  }
  return `${prefix}${name}${eq}${value}`;
}

function maskUrlSecretParams(url: string): string {
  const withoutUserinfo = url
    .replace(URL_USERINFO_JS, "$1********@")
    .replace(URL_USERINFO_ENCODED_JS, "$1********@");
  const maskedParams = withoutUserinfo.replace(
    URL_PARAM_JS,
    (_match: string, prefix: string, name: string, eq: string, value: string): string =>
      maskUrlParamMatchJs(prefix, name, eq, value),
  );
  // Bare encoded form: segment-shaped name=value with %XX in the name or
  // eq and no ?&#; prefix (AK228/AK263). Plain forms and empty values stay untouched.
  return maskedParams.replace(
    BARE_URL_PARAM_JS,
    (_match: string, prefix: string, name: string, eq: string, value: string): string => {
      if ((!name.includes("%") && !eq.includes("%")) || value.length === 0) return _match;
      return maskUrlParamMatchJs(prefix, name, eq, value);
    },
  );
}

interface LibraryAccumulator {
  readonly name: string;
  version: string | null;
  confidence: Confidence;
  conflict: boolean;
  readonly evidence: LibraryEvidence[];
}

function addLibraryEvidence(
  accs: Map<string, LibraryAccumulator>,
  rawName: string,
  version: string | null,
  confidence: Confidence,
  evidence: LibraryEvidence,
): void {
  const name = canonicalLibraryName(rawName);
  if (name.length === 0) return;
  const existing = accs.get(name);
  if (existing === undefined) {
    accs.set(name, { name, version, confidence, conflict: false, evidence: [evidence] });
    return;
  }
  // Differing explicit versions (e.g. filename vs banner) are ambiguous:
  // withhold the version instead of silently keeping the first one (PG-11c).
  if (version !== null && !existing.conflict) {
    if (existing.version === null) existing.version = version;
    else if (existing.version !== version) {
      existing.conflict = true;
      existing.version = null;
    }
  }
  if (CONFIDENCE_RANK[confidence] > CONFIDENCE_RANK[existing.confidence]) {
    existing.confidence = confidence;
  }
  existing.evidence.push(evidence);
}

function identifyFromFilename(filename: string, accs: Map<string, LibraryAccumulator>): void {
  const segments = filename.split(/[\\/]/).filter((part: string): boolean => part.length > 0);
  const base = segments[segments.length - 1] ?? "";
  const stem = base
    .replace(/\.(?:min\.)?(?:js|mjs|cjs|css)$/i, "")
    .replace(/\.min$/i, "");

  const versioned = stem.match(
    new RegExp(`^(.+?)[@\\-_.]?v?(${VERSION_SOURCE})(?:[-.+][0-9A-Za-z.-]+)?$`, "i"),
  );
  if (versioned !== null) {
    const rawName = versioned[1] ?? "";
    const version = versioned[2] ?? null;
    // Generic versioned stems stay inventory-grade; only known names are high (PG-11b).
    const confidence: Confidence = KNOWN_LIBRARY_SET.has(canonicalLibraryName(rawName)) ? "high" : "low";
    addLibraryEvidence(accs, rawName, version, confidence, {
      kind: "filename",
      detail: `filename "${base}" indicates ${canonicalLibraryName(rawName)} ${version ?? ""}`.trim(),
      line: null,
    });
    return;
  }

  const nameOnly = stem.match(/^[A-Za-z][A-Za-z0-9._-]*$/);
  if (nameOnly !== null) {
    const name = canonicalLibraryName(stem);
    if (KNOWN_LIBRARY_SET.has(name)) {
      addLibraryEvidence(accs, name, null, "medium", {
        kind: "filename",
        detail: `filename "${base}" indicates ${name} (no explicit version)`,
        line: null,
      });
      return;
    }
  }

  const versionRe = new RegExp(`^${VERSION_SOURCE}$`);
  for (let i = 1; i < segments.length; i += 1) {
    const segment = segments[i] ?? "";
    const previous = segments[i - 1] ?? "";
    if (versionRe.test(segment) && /^[A-Za-z]/.test(previous)) {
      const name = canonicalLibraryName(previous);
      if (KNOWN_LIBRARY_SET.has(name)) {
        addLibraryEvidence(accs, name, segment, "medium", {
          kind: "filename",
          detail: `path "${filename}" indicates ${name} ${segment}`,
          line: null,
        });
      }
      return;
    }
  }
}

const BANNER_REJECT_WORDS: ReadonlySet<string> = new Set<string>([
  "license",
  "licence",
  "copyright",
  "version",
  "the",
  "a",
  "an",
  "all",
  "rights",
  "reserved",
  "http",
  "https",
  "www",
]);

function identifyFromBanners(content: string, accs: Map<string, LibraryAccumulator>): void {
  const head = content.slice(0, 16384);
  const commentRe = /\/\*[\s\S]*?\*\//g;
  const knownAlt = KNOWN_LIBRARY_NAMES.map((n: string): string => n.replace(/-/g, "\\-")).join("|");
  const knownVersionRe = new RegExp(`\\b(${knownAlt})\\s+v?(${VERSION_SOURCE})`, "i");
  const knownNameRe = new RegExp(`\\b(${knownAlt})\\b`, "i");
  const genericLineRe = new RegExp(
    `^([A-Za-z][A-Za-z0-9 ._-]{0,40}?)\\s+v(${VERSION_SOURCE})\\b`,
  );

  let commentMatch: RegExpExecArray | null;
  while ((commentMatch = commentRe.exec(head)) !== null) {
    const rawComment = commentMatch[0];
    const isPreserve = rawComment.startsWith("/*!");
    const cleaned = rawComment
      .replace(/^\/\*+/, "")
      .replace(/\*\/$/, "")
      .split("\n")
      .map((line: string): string => line.replace(/^\s*\* ?/, "").trim())
      .join("\n");
    const line = lineNumberAt(content, commentMatch.index);

    const known = cleaned.match(knownVersionRe);
    if (known !== null && known[1] !== undefined && known[2] !== undefined) {
      addLibraryEvidence(accs, known[1], known[2], "high", {
        kind: "banner-comment",
        detail: `banner comment indicates ${canonicalLibraryName(known[1])} ${known[2]}`,
        line,
      });
      continue;
    }

    let matchedGeneric = false;
    for (const rawLine of cleaned.split("\n")) {
      const generic = rawLine.match(genericLineRe);
      if (generic === null || generic[1] === undefined || generic[2] === undefined) continue;
      const candidateName = generic[1].trim();
      const lowered = candidateName.toLowerCase();
      if (BANNER_REJECT_WORDS.has(lowered)) continue;
      if (lowered.includes("license") || lowered.includes("copyright")) continue;
      if (candidateName.length < 2) continue;
      // Generic banner names stay inventory-grade; only known names are high (PG-11b).
      const confidence: Confidence = KNOWN_LIBRARY_SET.has(canonicalLibraryName(candidateName)) ? "high" : "low";
      addLibraryEvidence(accs, candidateName, generic[2], confidence, {
        kind: "banner-comment",
        detail: `banner comment indicates ${canonicalLibraryName(candidateName)} ${generic[2]}`,
        line,
      });
      matchedGeneric = true;
      break;
    }
    if (matchedGeneric) continue;

    if (isPreserve) {
      const named = cleaned.match(knownNameRe);
      if (named !== null && named[1] !== undefined) {
        addLibraryEvidence(accs, named[1], null, "medium", {
          kind: "banner-comment",
          detail: `preserve banner mentions ${canonicalLibraryName(named[1])} (no explicit version)`,
          line,
        });
      }
    }
  }
}

function identifyFromGlobals(content: string, accs: Map<string, LibraryAccumulator>): void {
  const globalRe = /\b(?:window|globalThis|self)\s*\.\s*([A-Za-z_$][\w$]*)/g;
  let match: RegExpExecArray | null;
  while ((match = globalRe.exec(content)) !== null) {
    const globalName = match[1] ?? "";
    const libraries = GLOBAL_TO_LIBRARIES.get(globalName);
    if (libraries === undefined) continue;
    const confidence: Confidence = AMBIGUOUS_GLOBALS.has(globalName) ? "low" : "medium";
    for (const libName of libraries) {
      addLibraryEvidence(accs, libName, null, confidence, {
        kind: "global-variable",
        detail: `global variable "${globalName}" referenced`,
        line: lineNumberAt(content, match.index),
      });
    }
  }
}

/**
 * ファイル名・冒頭コメント・グローバル変数名からライブラリ候補を抽出する。
 * version は明示表記がある場合のみ設定する。
 */
export function identifyLibraries(input: JsAnalysisInput): readonly IdentifiedLibrary[] {
  const accs = new Map<string, LibraryAccumulator>();
  if (input.filename !== undefined && input.filename.length > 0) {
    identifyFromFilename(input.filename, accs);
  }
  identifyFromBanners(input.content, accs);
  identifyFromGlobals(input.content, accs);
  const libraries: IdentifiedLibrary[] = [];
  for (const acc of accs.values()) {
    libraries.push({
      name: acc.name,
      version: acc.version,
      confidence: acc.confidence,
      evidence: acc.evidence,
    });
  }
  libraries.sort((a: IdentifiedLibrary, b: IdentifiedLibrary): number =>
    a.name.localeCompare(b.name),
  );
  return libraries;
}

interface ParsedUrlLike {
  readonly host: string | null;
  readonly origin: string | null;
  readonly external: boolean;
}

function parseAbsoluteUrl(rawUrl: string): ParsedUrlLike | null {
  const masked = maskUrlSecretParams(rawUrl);
  try {
    const parsed = new URL(masked);
    return { host: parsed.hostname, origin: parsed.origin, external: true };
  } catch {
    return { host: null, origin: null, external: true };
  }
}

function parseProtocolRelative(rawUrl: string): ParsedUrlLike | null {
  const m = rawUrl.match(/^\/\/([^/:?#]+)(?::\d+)?/);
  if (m === null || m[1] === undefined) return null;
  const host = m[1];
  return { host, origin: `//${host}`, external: true };
}

function classifyReferenceUrl(rawUrl: string): ParsedUrlLike | null {
  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(rawUrl)) return parseAbsoluteUrl(rawUrl);
  if (rawUrl.startsWith("//")) return parseProtocolRelative(rawUrl);
  return { host: null, origin: null, external: false };
}

const NON_HOST_EXTENSIONS: ReadonlySet<string> = new Set<string>([
  "js",
  "css",
  "json",
  "map",
  "png",
  "jpg",
  "jpeg",
  "gif",
  "svg",
  "webp",
  "ico",
  "woff",
  "woff2",
  "ttf",
  "otf",
  "eot",
  "html",
  "htm",
  "txt",
  "xml",
  "pdf",
  "mp4",
  "mp3",
]);

function isPlausibleHost(hostPart: string): boolean {
  const host = hostPart.split(":")[0] ?? "";
  const labels = host.split(".");
  if (labels.length < 2) return false;
  const tld = labels[labels.length - 1] ?? "";
  if (!/^[a-z]{2,}$/i.test(tld)) return false;
  if (NON_HOST_EXTENSIONS.has(tld.toLowerCase())) return false;
  return labels.every((label: string): boolean => /^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/i.test(label));
}

interface IndexedReference {
  readonly ref: ExternalReference;
  readonly index: number;
}

function dedupeReferences(items: readonly IndexedReference[]): ExternalReference[] {
  const seen = new Set<string>();
  const sorted = [...items].sort((a: IndexedReference, b: IndexedReference): number => a.index - b.index);
  const out: ExternalReference[] = [];
  for (const item of sorted) {
    const key = `${item.ref.kind}:${item.ref.url}`;
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(item.ref);
  }
  return out;
}

function collectExternalOrigins(refs: readonly ExternalReference[]): string[] {
  const origins = new Set<string>();
  for (const ref of refs) {
    if (ref.external && ref.origin !== null) origins.add(ref.origin);
  }
  return [...origins].sort();
}

/** JS 本体中の URL とホスト参照を列挙する。 */
export function extractExternalReferences(content: string): readonly ExternalReference[] {
  const items: IndexedReference[] = [];
  const coveredRanges: { readonly start: number; readonly end: number }[] = [];

  const absoluteRe = /(?<![\w.-])(?:https?|wss?|ftp):\/\/[^\s"'`<>\\)\]}]+/gi;
  let absMatch: RegExpExecArray | null;
  while ((absMatch = absoluteRe.exec(content)) !== null) {
    const raw = absMatch[0].replace(/[.,;:]+$/, "");
    if (raw.length === 0) continue;
    const parsed = parseAbsoluteUrl(raw);
    const url = maskUrlSecretParams(raw);
    items.push({
      index: absMatch.index,
      ref: {
        url,
        origin: parsed?.origin ?? null,
        host: parsed?.host ?? null,
        kind: "absolute-url",
        external: true,
        line: lineNumberAt(content, absMatch.index),
      },
    });
    coveredRanges.push({ start: absMatch.index, end: absMatch.index + raw.length });
  }

  const protoRe = /(["'(=])\s*(\/\/[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9-]+)+(?::\d+)?(?:[/?#][^\s"'`<>\\)\]}]*)?)/gi;
  let protoMatch: RegExpExecArray | null;
  while ((protoMatch = protoRe.exec(content)) !== null) {
    const raw = (protoMatch[2] ?? "").replace(/[.,;:]+$/, "");
    const hostPart = raw.slice(2).split(/[:/?#]/)[0] ?? "";
    if (!isPlausibleHost(hostPart)) continue;
    const parsed = parseProtocolRelative(raw);
    const urlIndex = absIndexOf(content, raw, protoMatch.index);
    items.push({
      index: urlIndex,
      ref: {
        url: maskUrlSecretParams(raw),
        origin: parsed?.origin ?? null,
        host: parsed?.host ?? null,
        kind: "protocol-relative",
        external: true,
        line: lineNumberAt(content, urlIndex),
      },
    });
    coveredRanges.push({ start: urlIndex, end: urlIndex + raw.length });
  }

  const bareRe = /["']([a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9-]+)+\.[a-z]{2,}(?::\d{1,5})?(?:\/[^\s"'`]*)?)["']/gi;
  let bareMatch: RegExpExecArray | null;
  while ((bareMatch = bareRe.exec(content)) !== null) {
    const raw = bareMatch[1] ?? "";
    const hostPart = raw.split(/[:/]/)[0] ?? "";
    if (!isPlausibleHost(hostPart)) continue;
    const start = bareMatch.index + 1;
    const insideCovered = coveredRanges.some(
      (range): boolean => start >= range.start && start < range.end,
    );
    if (insideCovered) continue;
    items.push({
      index: start,
      ref: {
        url: maskUrlSecretParams(raw),
        origin: `//${hostPart}`,
        host: hostPart,
        kind: "bare-host",
        external: true,
        line: lineNumberAt(content, start),
      },
    });
  }

  return dedupeReferences(items);
}

function absIndexOf(content: string, needle: string, from: number): number {
  const found = content.indexOf(needle, from);
  return found >= 0 ? found : from;
}

/** CSS 本体中の url(...) と @import を抽出する。data: URI は除外する。 */
export function extractCssExternalReferences(content: string): readonly ExternalReference[] {
  const items: IndexedReference[] = [];
  const importSpans: { readonly start: number; readonly end: number }[] = [];

  const importRe =
    /@import\s+(?:url\(\s*(?:"([^"]*)"|'([^']*)'|([^)"'\s;]+))\s*\)|"([^"]*)"|'([^']*)')/gi;
  let importMatch: RegExpExecArray | null;
  while ((importMatch = importRe.exec(content)) !== null) {
    const raw = firstDefinedGroup(importMatch);
    importSpans.push({ start: importMatch.index, end: importMatch.index + importMatch[0].length });
    if (raw.length === 0 || isSkippedCssUrl(raw)) continue;
    const parsed = classifyReferenceUrl(raw);
    if (parsed === null) continue;
    items.push({
      index: importMatch.index,
      ref: {
        url: maskUrlSecretParams(raw),
        origin: parsed.origin,
        host: parsed.host,
        kind: "css-import",
        external: parsed.external,
        line: lineNumberAt(content, importMatch.index),
      },
    });
  }

  const urlRe = /url\(\s*(?:"([^"]*)"|'([^']*)'|([^)]*?))\s*\)/gi;
  let urlMatch: RegExpExecArray | null;
  while ((urlMatch = urlRe.exec(content)) !== null) {
    const insideImport = importSpans.some(
      (span): boolean => urlMatch !== null && urlMatch.index >= span.start && urlMatch.index < span.end,
    );
    if (insideImport) continue;
    const raw = firstDefinedGroup(urlMatch).trim();
    if (raw.length === 0 || isSkippedCssUrl(raw)) continue;
    const parsed = classifyReferenceUrl(raw);
    if (parsed === null) continue;
    items.push({
      index: urlMatch.index,
      ref: {
        url: maskUrlSecretParams(raw),
        origin: parsed.origin,
        host: parsed.host,
        kind: "css-url",
        external: parsed.external,
        line: lineNumberAt(content, urlMatch.index),
      },
    });
  }

  return dedupeReferences(items);
}

function firstDefinedGroup(match: RegExpExecArray): string {
  for (let i = 1; i < match.length; i += 1) {
    const group = match[i];
    if (group !== undefined && group.length > 0) return group;
  }
  return "";
}

function isSkippedCssUrl(rawUrl: string): boolean {
  const lowered = rawUrl.trim().toLowerCase();
  return lowered.startsWith("data:") || lowered.startsWith("#");
}

const CANDIDATE_PATTERNS: readonly { readonly kind: SecurityCandidateKind; readonly regex: RegExp }[] = [
  { kind: "eval", regex: /\beval\s*\(/g },
  { kind: "document-write", regex: /\bdocument\s*\.\s*write(?:ln)?\s*\(/g },
  { kind: "new-function", regex: /\b(?:new\s+)?Function\s*\(/g },
  { kind: "string-timer", regex: /\bset(?:Timeout|Interval)\s*\(\s*["'`]/g },
  { kind: "inner-html", regex: /\.innerHTML\s*=(?!=)/g },
  { kind: "outer-html", regex: /\.outerHTML\s*=(?!=)/g },
  { kind: "javascript-url", regex: /["'][^"'\n]*javascript\s*:/gi },
];

type BlankMode = "code" | "line-comment" | "block-comment" | "single-quote" | "double-quote" | "template";

/**
 * コメントを空白化し、指定時は文字列・テンプレート本文も空白化する
 * (長さと改行は保持し、行・列の位置は元の本文と一致させる)。
 * 区切り文字自体は残すため引用符依存パターン (文字列タイマー等) は
 * 候補化できる。テンプレートの ${...} 内はコードとして残す。
 * 正規表現リテラル中のクォートは追跡しないため文字列追跡のパリティがずれる (取りこぼしにも文字列内容の誤検出にも倒れうる)。
 */
function blankNonCode(content: string, blankStrings: boolean): string {
  const out: string[] = content.split("");
  const blankAt = (index: number): void => {
    if (out[index] !== "\n") out[index] = " ";
  };
  const templateBraceDepths: number[] = [];
  let mode: BlankMode = "code";
  let braceDepth = 0;
  let i = 0;
  while (i < content.length) {
    const ch = content.charAt(i);
    const next = content.charAt(i + 1);
    if (mode === "line-comment") {
      if (ch === "\n") mode = "code";
      else blankAt(i);
      i += 1;
      continue;
    }
    if (mode === "block-comment") {
      blankAt(i);
      if (ch === "*" && next === "/") {
        blankAt(i + 1);
        i += 2;
        mode = "code";
        continue;
      }
      i += 1;
      continue;
    }
    if (mode === "single-quote" || mode === "double-quote") {
      const quote = mode === "single-quote" ? "'" : '"';
      if (ch === "\\") {
        if (blankStrings) {
          blankAt(i);
          if (next !== "\n" && i + 1 < content.length) blankAt(i + 1);
        }
        i += 2;
        continue;
      }
      if (ch === quote || ch === "\n") mode = "code";
      else if (blankStrings) blankAt(i);
      i += 1;
      continue;
    }
    if (mode === "template") {
      if (ch === "\\") {
        if (blankStrings) {
          blankAt(i);
          if (i + 1 < content.length) blankAt(i + 1);
        }
        i += 2;
        continue;
      }
      if (ch === "`") {
        mode = "code";
        i += 1;
        continue;
      }
      if (ch === "$" && next === "{") {
        templateBraceDepths.push(braceDepth);
        braceDepth += 1;
        if (blankStrings) {
          blankAt(i);
          blankAt(i + 1);
        }
        mode = "code";
        i += 2;
        continue;
      }
      if (blankStrings) blankAt(i);
      i += 1;
      continue;
    }
    if (ch === "/" && next === "/") {
      blankAt(i);
      blankAt(i + 1);
      mode = "line-comment";
      i += 2;
      continue;
    }
    if (ch === "/" && next === "*") {
      blankAt(i);
      blankAt(i + 1);
      mode = "block-comment";
      i += 2;
      continue;
    }
    if (ch === "'") mode = "single-quote";
    else if (ch === '"') mode = "double-quote";
    else if (ch === "`") mode = "template";
    else if (ch === "{") braceDepth += 1;
    else if (ch === "}") {
      const returnDepth = templateBraceDepths[templateBraceDepths.length - 1];
      if (returnDepth !== undefined && braceDepth === returnDepth + 1) {
        templateBraceDepths.pop();
        braceDepth = returnDepth;
        if (blankStrings) blankAt(i);
        mode = "template";
        i += 1;
        continue;
      }
      braceDepth -= 1;
    }
    i += 1;
  }
  return out.join("");
}

/**
 * 危険な旧式 API の出現箇所を候補として列挙する。
 * 文字列・コメント・テンプレート本文中の言及は候補にせず、コード位置の
 * 出現だけを列挙する。確定脆弱性とは常に区別する。
 */
export function findSecurityCandidates(content: string): readonly SecurityCandidate[] {
  const candidates: SecurityCandidate[] = [];
  // コード位置だけを見る。javascript-url だけは文字列内容自体が対象のため、
  // コメントのみ空白化した本文で見る (文字列タイマーは区切りを残す空白化で拾える)。
  const codeLines = blankNonCode(content, true).split("\n");
  const commentLines = blankNonCode(content, false).split("\n");
  const lines = content.split("\n");
  for (let lineIndex = 0; lineIndex < lines.length; lineIndex += 1) {
    const lineText = lines[lineIndex] ?? "";
    const trimmed = lineText.trimStart();
    if (trimmed.startsWith("//") || trimmed.startsWith("*")) continue;
    // 行全体を先にマスクしてから窓を切り取る (PG-14)。切り取り後にマスクすると
    // 窓の左端でキーワードが途切れた代入が検出されず平文が残る。URL の
    // userinfo・符号化パラメータ名も行全体で隠す (代入マスクは URL を扱わない)。
    // 断片は合成マスクで伏字化する（単独の maskSecretValues では
    // Basic 資格情報や URL クエリのトークンが残る。R11-07）。
    // 既定形式 (AKIA********[len=N] 等) を保つため maskSecretValues を先に
    // 通し、そのうえで合成マスクを重ねる。
    const maskedLine = maskUrlSecretParams(
      maskSecretValues(maskSecrets(maskSecretValues(lineText)).maskedText),
    );
    for (const pattern of CANDIDATE_PATTERNS) {
      const targetLine = (pattern.kind === "javascript-url" ? commentLines[lineIndex] : codeLines[lineIndex]) ?? "";
      pattern.regex.lastIndex = 0;
      let match: RegExpExecArray | null;
      while ((match = pattern.regex.exec(targetLine)) !== null) {
        const start = Math.max(0, match.index - 24);
        const end = Math.min(maskedLine.length, match.index + 56);
        const rawSnippet = maskedLine.slice(start, end).trim();
        const snippet = `${start > 0 ? "..." : ""}${rawSnippet}${end < maskedLine.length ? "..." : ""}`;
        candidates.push({
          kind: pattern.kind,
          status: "candidate",
          confirmedVulnerability: false,
          line: lineIndex + 1,
          column: match.index + 1,
          snippet,
        });
        if (match[0].length === 0) pattern.regex.lastIndex += 1;
      }
    }
  }
  candidates.sort(
    (a: SecurityCandidate, b: SecurityCandidate): number =>
      a.line - b.line || a.column - b.column || a.kind.localeCompare(b.kind),
  );
  return candidates;
}

/** 機密らしき文字列の候補を、マスクした値だけを添えて列挙する。 */
export function findPossibleSecrets(content: string): readonly SecretCandidate[] {
  const found: SecretCandidate[] = [];
  const seen = new Set<string>();

  // 行頭位置を一度だけ数え、二分探索で行番号を求める (マッチごとに
  // 先頭から数える O(index) 走査ではマッチ密集入力で二次時間になる)。
  const lineStarts = [0];
  for (let i = 0; i < content.length; i += 1) {
    if (content.charCodeAt(i) === 10) lineStarts.push(i + 1);
  }
  const lineAt = (index: number): number => {
    let lo = 0;
    let hi = lineStarts.length - 1;
    while (lo < hi) {
      const mid = Math.floor((lo + hi + 1) / 2);
      const midStart = lineStarts[mid];
      if (midStart !== undefined && midStart <= index) lo = mid;
      else hi = mid - 1;
    }
    return lo + 1;
  };

  for (const pattern of KNOWN_SECRET_PATTERNS) {
    pattern.regex.lastIndex = 0;
    let match: RegExpExecArray | null;
    while ((match = pattern.regex.exec(content)) !== null) {
      const value = match[0];
      const line = lineAt(match.index);
      const key = `${pattern.kind}:${String(line)}:${String(value.length)}`;
      if (seen.has(key)) continue;
      seen.add(key);
      found.push({
        kind: pattern.kind,
        key: null,
        line,
        maskedValue: maskKnownSecretValue(pattern.kind, value),
      });
    }
  }

  // PEM 候補の len は見出しでなくマスク span 全体を表す。
  for (const span of findPrivateKeyBlocks(content)) {
    const line = lineAt(span.index);
    const spanLength = span.end - span.index;
    const key = `private-key-block:${String(line)}:${String(spanLength)}`;
    if (seen.has(key)) continue;
    seen.add(key);
    found.push({
      kind: "private-key-block",
      key: null,
      line,
      maskedValue: `********[len=${String(spanLength)}]`,
    });
  }

  for (const assignment of scanSecretAssignments(content)) {
    const keyName = assignment.key;
    const value = assignment.value;
    // 候補化は値 8 文字以上のだけに限る (短い未終端値もマスク側では隠す)。
    if (value.length < 8 || isPlaceholderSecret(value)) continue;
    if (!isReportableSecretKey(keyName)) continue;
    const line = lineAt(assignment.keyStart);
    const dedupeKey = `secret-assignment:${String(line)}:${keyName.toLowerCase()}`;
    if (seen.has(dedupeKey)) continue;
    seen.add(dedupeKey);
    found.push({
      kind: "secret-assignment",
      key: keyName,
      line,
      maskedValue: `********[len=${String(value.length)}]`,
    });
  }

  found.sort(
    (a: SecretCandidate, b: SecretCandidate): number =>
      a.line - b.line || a.kind.localeCompare(b.kind),
  );
  return found;
}

/** 取得済み JS 本体を静的解析する。ネットワーク I/O は行わない。 */
export function analyzeJsBody(input: JsAnalysisInput): JsAnalysisResult {
  const libraries = identifyLibraries(input);
  const externalReferences = extractExternalReferences(input.content);
  const securityCandidates = findSecurityCandidates(input.content);
  const secretCandidates = findPossibleSecrets(input.content);
  return {
    libraries,
    externalReferences,
    externalOrigins: collectExternalOrigins(externalReferences),
    securityCandidates,
    secretCandidates,
  };
}

/** 取得済み CSS 本体から外部参照を抽出する。 */
export function analyzeCssBody(input: CssAnalysisInput): CssAnalysisResult {
  const externalReferences = extractCssExternalReferences(input.content);
  return {
    externalReferences,
    externalOrigins: collectExternalOrigins(externalReferences),
  };
}
