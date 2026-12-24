// 共通の正規化部品：指摘の作成、分類、重複の統合、並び順、要約。
// 確度：決定的に読めた値（ヘッダの値、TLS の設定値、版の文字列）は「確認済み」。
// スキャナの警告や DB の照合は「推定」。未知の確度ラベルが渡されたときと、確度が
// 省略されたときは「未確認」に寄せる（欠落を推定で埋めない）。
// 深刻度：未知・欠落・原文との矛盾は severityRaw 欄で保持し「未確認」として扱う
// （severity の info への寄せは閉じた型との互換のための表示上の値であり、安全の証拠ではない）。
// 所有：A5（診断精度）。ツール別の変換は src/normalize/<tool>.mjs。
// 型（Finding / FindingInput など）は ../web-types.mts の共通型を使う（不変）。
// 実行時動作は従来と同一を保つが、深刻度保留時の severityRaw 追加と確度の既定のみ安全側へ変更した。
import { createHash } from 'node:crypto';
import type { Confidence, Finding, FindingInput, FindingSeverity, FindingSummary } from '../web-types.mts';

export type { Confidence, ConfidenceKey, Finding, FindingInput, FindingSeverity, FindingSummary } from '../web-types.mts';

/**
 * makeFinding の出力へ追加する任意欄を持つ形（web-types の Finding は不変）。
 * severityRaw は未知・欠落・矛盾のときだけ付き、既知の深刻度では欄自体が無い
 * （既知の所見の形は従来と同一）。欄があること自体が「保留（未確認）」の印であり、
 * 値は原文どおり（欠落時は空文字）。型への恒常的な追加は web-types 側の統合課題。
 */
export type FindingWithSeverityRaw = Finding & { readonly severityRaw?: string };

/** makeFinding の入力へ追加できる任意欄。既存の FindingInput は不変で、欄は後方互換の追加。 */
export interface FindingInputWithSeverityRaw extends FindingInput {
  /** 既に保持されている深刻度原文。severity より優先して保留判定に使う。 */
  readonly severityRaw?: string;
}

export const SEVERITIES = Object.freeze(['info', 'low', 'medium', 'high', 'critical'] as const);
export const CONFIDENCE = Object.freeze({
  confirmed: '確認済み',
  estimated: '推定',
  unverified: '未確認',
} as const);

/** 入力の確度が CONFIDENCE のラベルか。未知値は makeFinding が未確認へ寄せる（fail-closed）。 */
function isConfidenceLabel(value: string): value is Confidence {
  return value === CONFIDENCE.confirmed || value === CONFIDENCE.estimated || value === CONFIDENCE.unverified;
}

// 'warn' は別名にしない。testssl の WARN は走査の問題（CRL の取得失敗など）を表すので、深刻度として扱わない。
const SEVERITY_ALIASES: Readonly<Record<string, FindingSeverity>> = Object.freeze({
  informational: 'info',
  information: 'info',
  info: 'info',
  low: 'low',
  medium: 'medium',
  moderate: 'medium',
  high: 'high',
  important: 'high',
  critical: 'critical',
});

// 未知値の文字列化。文字列とスカラー（数値・論理値・bigint）だけを読み、
// それ以外（オブジェクト等）と nullish は空として例外にしない（fail-closed）。
function textValue(value: unknown): string {
  if (typeof value === 'string') return value;
  if (typeof value === 'number' || typeof value === 'boolean' || typeof value === 'bigint') return String(value);
  return '';
}

// 既知の深刻度か。未知の値は normalizeSeverity が info に寄せるので、寄せたことを呼び出し側が検出できるように分けておく。
export function isKnownSeverity(value: unknown): boolean {
  return Object.hasOwn(SEVERITY_ALIASES, textValue(value).trim().toLowerCase());
}

/**
 * Contract (D09-05): an unknown severity collapses to 'info' because
 * FindingSeverity is a closed union with no 'unknown' value. This is a
 * lossy collapse, not a judgement that the finding is harmless: callers
 * that must react to unknown severities check isKnownSeverity first
 * (web-active-findings downgrades confidence and marks the check
 * unconfirmed), and makeFinding preserves the original token in
 * severityRaw with confidence unverified so the collapse is recoverable
 * downstream (web-finding-normalize holds severity null).
 * Do not read 'info' here as evidence of safety.
 * Contrast normalizeWebStatus (web-score.mts), where the closed status
 * union does contain 'unconfirmed', so unknown statuses collapse there.
 */
export function normalizeSeverity(value: unknown): FindingSeverity {
  const key = textValue(value).trim().toLowerCase();
  return Object.hasOwn(SEVERITY_ALIASES, key) ? SEVERITY_ALIASES[key] ?? 'info' : 'info';
}

export function maxSeverity(a: FindingSeverity, b: FindingSeverity): FindingSeverity {
  return SEVERITIES.indexOf(a) >= SEVERITIES.indexOf(b) ? a : b;
}

/** Finding が保持する深刻度原文。欄が無ければ undefined、欠落で保持された場合は空文字。 */
export function severityRawOf(finding: Finding): string | undefined {
  if (!('severityRaw' in finding)) return undefined;
  const raw: unknown = finding.severityRaw;
  return typeof raw === 'string' ? raw : undefined;
}

/**
 * 深刻度が保留（未確認）か。makeFinding は未知・欠落・矛盾のときだけ severityRaw を
 * 付けるため、欄があり原文が空か既知の別名でない場合を保留とする。
 * 手作業で欄を付けた所見にも同じ判定が効く（既知の原文だけの場合は保留にしない）。
 */
export function isSeverityPending(finding: Finding): boolean {
  const raw = severityRawOf(finding);
  return raw !== undefined && (raw === '' || !isKnownSeverity(raw) || normalizeSeverity(raw) !== finding.severity);
}

/** 深刻度が保留の所見の件数。summarize の bySeverity は info に数えるため、消費側は併せて数えること。 */
export function countUnknownSeverity(findings: readonly Finding[]): number {
  return findings.filter((finding) => isSeverityPending(finding)).length;
}

/** 確度の強さ（確認済み 2 > 推定 1 > 未確認 0）。統合時は弱い方へ寄せる（強い方への書き換えをしない）。 */
function weakestConfidence(a: Confidence, b: Confidence): Confidence {
  const rank = (value: Confidence): number => (value === CONFIDENCE.confirmed ? 2 : value === CONFIDENCE.estimated ? 1 : 0);
  return rank(a) <= rank(b) ? a : b;
}

export function pathOf(url: string): string {
  try {
    return new URL(url).pathname || '/';
  } catch {
    return url || '/';
  }
}

export function joinTarget(base: string | undefined, path: string | undefined): string {
  try {
    return new URL(path != null && path !== '' ? path : '/', base).href;
  } catch {
    return path != null && path !== '' ? path : base != null && base !== '' ? base : '';
  }
}

// PEM の PRIVATE KEY ブロックの本文まで伏せる（web-assets の AK291 と同じ線形スキャン）。
// 旧来の見出しだけの正規表現は、ラベルに届かない BEGIN の反復で二次時間になるため使わない。
// ラベルを一度だけ集め、BEGIN/END からラベルへの到達は breaker-free な連続で判定するので、各文字は定数回だけ見る。
// 見出し空白は NBSP 等の Unicode 空白も含め（AL39/AL66、web-assets と同等）、英数字に挟まれた
// 単一の '-'・'_' は接頭辞単語の一部としてブレイカーにしない。ダッシュの連なりはブレイカーのままで、
// CERTIFICATE などの公開ブロックは変えない。END の無い BEGIN は終端まで伏せる（fail-closed）。
interface PemPrivateKeyLabel {
  readonly start: number;
  /** End of KEY plus any trailing dashes. */
  readonly end: number;
}

interface PemHeaderMatch {
  readonly start: number;
  readonly end: number;
}

/** 見出し空白: ASCII 空白に加え NBSP 等の Unicode 空白も含める (AL39/AL66、web-assets と同等)。 */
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
    while (end < text.length && text.charAt(end) === '-') end += 1;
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

/** First BEGIN/END header at or after fromIndex (leading dashes clamped to fromIndex). */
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
    if (keywordEnd >= text.length || !isPemHeaderWhitespaceCode(text.charCodeAt(keywordEnd))) {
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

export interface PrivateKeyBlockSpan {
  readonly index: number;
  readonly end: number;
}

/**
 * BEGIN..END の span を列挙する (線形時間、AK291)。
 * END がなければ終端までを span とする (fail-closed)。
 */
export function findPrivateKeyBlockSpans(text: string): PrivateKeyBlockSpan[] {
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

function maskPemPrivateKeyBlocks(text: string): string {
  const spans = findPrivateKeyBlockSpans(text);
  if (spans.length === 0) return text;
  let maskedText = '';
  let copiedUpTo = 0;
  for (const span of spans) {
    maskedText += text.slice(copiedUpTo, span.index) + '[redacted]';
    copiedUpTo = span.end;
  }
  maskedText += text.slice(copiedUpTo);
  return maskedText;
}

// 証拠に秘密らしい値が入っても、報告書に残さない。
// Authorization はスキーム語（Bearer など）の後の値を伏せる。
// Cookie は「名前=値」の組の値だけを伏せ、名前と後ろの注記（「（件数 …）」など）は残す。名前だけの証拠（Set-Cookie: token）は変えない。
// PEM の PRIVATE KEY ブロックは最初に本文まで伏せる（END がなければ終端まで）。
export function redact(text: unknown): string {
  return maskPemPrivateKeyBlocks(textValue(text))
    .replace(/(authorization\s*[:=]\s*(?:(?:bearer|basic|token|digest)\s+)?)\S+/gi, '$1[redacted]')
    .replace(/(cookie\s*[:=]\s*)((?:[^\s;=（]+=[^\s;（]+(?:;\s*)?)+)/gi, (_match: string, head: string, pairs: string) => `${head}${pairs.replace(/=[^\s;（]+/g, '=[redacted]')}`)
    .replace(/(password|passwd|token|secret|api[_-]?key)(\s*[:=]\s*)\S+/gi, '$1$2[redacted]'); // secretscan:allow detector pattern, not a credential
}

export function short(text: unknown, limit: number = 200): string {
  const s = redact(text).replace(/\s+/g, ' ').trim();
  return s.length > limit ? `${s.slice(0, limit)}…` : s;
}

// --- 秘密代入の走査 (web-assets / web-js-analysis 共用) ---
// キーワード集合は呼び出し側ごとに意図的に異なる (例: credential は
// web-js-analysis だけが対象) ため、判定は options.isSecretKey に委ねる。
// 未引用値が "[MASKED]" のときにスキップするかどうかも呼び出し側の指定どおり。
const SECRET_ASSIGN_WHITESPACE = /\s/;
const SECRET_ASSIGN_UNQUOTED_EXCLUDED = /[\s"'`,;\]\}\)\(]/;
// '/" の終端クォート探索の上限文字数。未発見時は行末までを未終端一致とする。
// バッククォートは複数行にまたがるため上限なしで探索する。
const SECRET_ASSIGN_QUOTED_SEARCH_LIMIT = 1024;

export interface SecretAssignmentMatch {
  readonly keyStart: number;
  readonly key: string;
  readonly quote: string;
  readonly valueStart: number;
  readonly value: string;
  readonly end: number;
  readonly unterminated: boolean;
}

export interface SecretAssignmentScanOptions {
  readonly isSecretKey: (key: string) => boolean;
  readonly skipMaskedPlaceholderValue: boolean;
}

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

export function secretKeySegments(key: string): string[] {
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

export function hasWholeSegmentKeyword(key: string): boolean {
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

export function scanSecretAssignments(
  text: string,
  options: SecretAssignmentScanOptions,
): SecretAssignmentMatch[] {
  const matches: SecretAssignmentMatch[] = [];
  const tokenRe = /[A-Za-z_$][A-Za-z0-9_$-]*/g;
  let token: RegExpExecArray | null; // secretscan:allow type annotation, not a credential
  while ((token = tokenRe.exec(text)) !== null) {
    const key = token[0];
    if (!options.isSecretKey(key)) continue;
    const keyStart = token.index;
    let i = keyStart + key.length;
    while (i < text.length && SECRET_ASSIGN_WHITESPACE.test(text.charAt(i))) i += 1;
    let sepChar = text.charAt(i);
    let bareBacktick = false;
    if (sepChar === '"' || sepChar === "'" || sepChar === "`") {
      // Quoted key (JSON form): {"token":"..."} — skip the closing quote
      // when a separator follows, otherwise the value leaks.
      let k = i + 1;
      while (k < text.length && SECRET_ASSIGN_WHITESPACE.test(text.charAt(k))) k += 1;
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
      while (i < text.length && SECRET_ASSIGN_WHITESPACE.test(text.charAt(i))) i += 1;
    }
    const valueQuote = text.charAt(i);
    if (valueQuote !== '"' && valueQuote !== "'" && valueQuote !== "`") {
      // Unquoted assignment (token=abc123): scan to a delimiter. A value
      // already replaced by the layer-1 placeholder stays untouched.
      if (options.skipMaskedPlaceholderValue && text.startsWith("[MASKED]", i)) continue;
      const valueStart = i;
      while (i < text.length && !SECRET_ASSIGN_UNQUOTED_EXCLUDED.test(text.charAt(i))) i += 1;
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
        : Math.min(text.length, valueStart + SECRET_ASSIGN_QUOTED_SEARCH_LIMIT);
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

// ---- 分類 ----
// 文面から分類を決める。上から順に最初に当たったものを採る。
// ヘッダ名は個別に分ける（統合の誤りを防ぐ）。ヘッダ名は、文中の別語（例：X-XSS-Protection の XSS）より先に見る。

// 版の範囲による既知の脆弱性の主張（例：Versions 2.7 and earlier contain XSS）は、注入の指摘ではなく、古い部品の指摘として扱う。
const VERSION_RANGE = /\bversions?\s+[\d.]+\s+(?:and|or)\s+(?:earlier|below|prior|older)\b|\b(?:earlier|older|prior) versions?\b/i;
// version という語だけでは情報漏えいにしない。開示・ヘッダ・バナーなどの語と並んだときだけ情報漏えいにする。
const VERSION_DISCLOSURE = /disclos|leak|reveal|banner|\bheaders?\b|fingerprint|detect/i;
const INFO_LEAK = /fingerprint|technolog|wappalyzer|banner|disclos|leak|uncommon header|x-powered-by|\bdetect(?:ion|ed|s)?\b|\bsql error|database error/i;
const GENERIC_HEADER = /security headers?\b|cross[ -]origin[ -]\w+[ -]policy|\bheaders?\b[^.]*?\b(?:missing|not set|not present|absent)\b|\b(?:missing|absent)\b[^.]*?\bheaders?\b/i;

const HEADER_RULES = Object.freeze([
  ['header:xss-protection', /x-xss-protection|xss protection/i],
  ['header:csp', /content[ -]security[ -]policy|\bcsp\b/i],
  ['header:hsts', /strict[ -]transport|\bhsts\b/i],
  ['header:frame', /x[ -]frame|clickjack|frame[ -]ancestors/i],
  ['header:nosniff', /x[ -]content[ -]type|nosniff/i],
  ['header:referrer', /referr?er[ -]policy/i],
  ['header:permissions', /permissions?[ -]policy|feature[ -]policy/i],
  // 略語（COEP、COOP、CORP）は単語として使われる（Microsoft Corp など）ため、クロスオリジンの語句を必須にする。
  ['header:coep', /cross[ -]origin[ -]embedder/i],
  ['header:coop', /cross[ -]origin[ -]opener/i],
  ['header:corp', /cross[ -]origin[ -]resource[ -]policy/i],
  ['header:xpcdp', /x[ -]permitted[ -]cross[ -]domain/i],
  ['header:cors', /access[ -]control[ -]allow[ -]origin|\bcors\b|cross[ -]domain misconfiguration|cross[ -]origin[ -]resource[ -]sharing/i],
] as const);

// Cookie の属性（HttpOnly・Secure・SameSite）。分類名は cookie のまま、統合の鍵の分け方に使う（別の問題を統合しないため）。
function cookieFlagOf(text: unknown): string {
  const t = textValue(text);
  if (/httponly/i.test(t)) return 'httponly';
  if (/samesite/i.test(t)) return 'samesite';
  if (/\bsecure\b/i.test(t)) return 'secure';
  return 'other';
}

// 当たったものの分類を返す。当たらなければ null。
function classifyKnown(text: unknown): string | null {
  const t = textValue(text);
  if (VERSION_RANGE.test(t)) return 'outdated-component';
  if (/vulnerable (?:js|javascript) (?:library|libraries)/i.test(t)) return 'js-lib';
  for (const [category, pattern] of HEADER_RULES) {
    if (pattern.test(t)) return category;
  }
  // NoSQL は SQL の注入とは別の問題。先に分けて、sqli として統合しない。
  if (/\bnosql/i.test(t)) return 'nosqli';
  if (/cross[ -]?site[ -]?scripting|\bxss\b/i.test(t)) return 'xss';
  if (/sql[ -]?injection|\bsqli\b/i.test(t)) return 'sqli';
  if (/crlf|response splitting/i.test(t)) return 'crlf';
  if (/csrf|xsrf|anti-?forgery|request forgery/i.test(t)) return 'csrf';
  if (/cookie/i.test(t)) return 'cookie';
  if (GENERIC_HEADER.test(t)) return 'header:other';
  if (INFO_LEAK.test(t) || (/\bversions?\b/i.test(t) && VERSION_DISCLOSURE.test(t))) return 'info-leak';
  return null;
}

// 指摘の文面（1 つの文字列）から分類を決める。当たらなければ web-other。
export function classifyText(text: unknown): string {
  return classifyKnown(text) ?? 'web-other';
}

/** classifyParts の入力（ツール出力の「名前」「一致箇所」「タグ」）。 */
export interface ClassifyPartsInput {
  readonly title?: string;
  readonly extra?: string;
  readonly tags?: readonly string[];
}

// ツールの出力が「名前」「一致箇所（matcher）」「タグ」に分かれている場合の分類。
// 名前と一致箇所を先に見て、タグは最後に使う。タグだけに xss が付く検出テンプレートがあるため（例：addeventlistener-detect）。
export function classifyParts({ title = '', extra = '', tags = [] }: ClassifyPartsInput = {}): string {
  const primary = classifyKnown(`${title} ${extra}`);
  if (primary !== null) return primary;
  const tagList: readonly string[] = Array.isArray(tags) ? tags : [];
  const fromTags = classifyKnown(tagList.join(' '));
  if (fromTags !== null) return fromTags;
  return tagList.some((tag) => tag === 'tech' || tag === 'discovery') ? 'info-leak' : 'web-other';
}

// ZAP などが持つ CWE 番号からの分類（名前の文字より確か）。
// 番号と意味の対応は、この環境では CWE の公式定義と照合していない（未確認）。人が照合してから使う。
const CWE_CATEGORY: Readonly<Record<string, string>> = Object.freeze({
  79: 'xss',
  89: 'sqli',
  352: 'csrf',
  93: 'crlf',
  113: 'crlf',
  1004: 'cookie',
  614: 'cookie',
  1275: 'cookie',
  1021: 'header:frame',
});

export function classifyFromCwe(cweid: unknown): string | null {
  const key = textValue(cweid).trim();
  return Object.hasOwn(CWE_CATEGORY, key) ? CWE_CATEGORY[key] ?? null : null;
}

// ---- 指摘の作成と統合 ----

// 依存関係の分類は、CVE があれば「CVE と部品名」で統合する。CVE が無ければ「対象とタイトル」で分ける。
const DEPENDENCY_CATEGORIES: readonly string[] = Object.freeze(['dependency', 'js-lib', 'outdated-component'] as const);
// 名前だけで比べると別の問題を統合してしまう分類。パスに加えて、タイトルも鍵に入れる。
const CATCH_ALL_CATEGORIES: readonly string[] = Object.freeze(['web-other', 'info-leak', 'header:other'] as const);
// 注入の分類。欄（パラメータ名）が違えば別の指摘にする。
const INJECTION_CATEGORIES: readonly string[] = Object.freeze(['xss', 'sqli', 'nosqli', 'crlf'] as const);

const cmp = (a: string, b: string): number => (a < b ? -1 : a > b ? 1 : 0);

function normalizeTitle(title: unknown): string {
  return textValue(title).normalize('NFKC').toLowerCase().replace(/[^\p{L}\p{N}]+/gu, '');
}

// 比較の範囲：パスと、ハッシュの経路（#/ で始まる SPA の経路）。問い合わせ（?）は入れない。
// pathOf は #/ 以降を落とすため、Juice Shop の経路（/#/login と /#/search）が同じ鍵になってしまう。それを避ける。
// 問い合わせを鍵に入れない理由：ツールごとに入れ方が違う（ZAP は URL に含め、Wapiti はパスとパラメータ名に分ける）。
function parsedTarget(target: unknown): URL | null {
  try {
    const text = Boolean(target) ? textValue(target) : '';
    return new URL(text || '/', 'http://localhost/');
  } catch {
    return null;
  }
}

function scopeOf(target: unknown): string {
  const url = parsedTarget(target);
  if (!url) return String(target);
  const route = url.hash.startsWith('#/') ? url.hash.slice(1).split('?')[0] : '';
  return `${url.pathname}${route !== undefined && route !== '' ? `#${route}` : ''}`;
}

// 注入の欄（パラメータ名）。ツールが出す [param: X] の印を優先する。無ければ対象 URL の問い合わせのキー（値は使わない）。
function paramOf(evidence: unknown, target: unknown): string {
  const marker = /\[param: ([^\]]+)\]/.exec(textValue(evidence));
  const markerValue = marker?.[1];
  if (markerValue !== undefined) return markerValue.trim();
  const url = parsedTarget(target);
  if (!url) return '';
  const route = url.hash.startsWith('#/') ? url.hash.slice(1) : '';
  const routeQuery = route.includes('?') ? route.slice(route.indexOf('?') + 1) : '';
  return [...new Set([...url.searchParams.keys(), ...new URLSearchParams(routeQuery).keys()])].sort().join('&');
}

// 注入の指摘は欄も鍵に入れる（同じパスでも別の欄なら別の問題）。ほかの分類（ヘッダ、Cookie、その他）は問い合わせに依らない。
function scopeWithParam(category: string, target: unknown, evidence: unknown): string {
  const scope = scopeOf(target);
  if (!INJECTION_CATEGORIES.includes(category)) return scope;
  const param = paramOf(evidence, target);
  return param ? `${scope}|${param}` : scope;
}

// 部品名（タイトルの先頭の語。例：「jquery 1.6.1」→ jquery）。依存関係の CVE を部品ごとに分けるために使う。
function componentOf(title: unknown, explicit: unknown): string {
  if (Boolean(explicit)) return textValue(explicit).toLowerCase();
  const match = /^(\S+)\s+\S+/.exec(textValue(title).trim());
  return (match ? match[1] ?? normalizeTitle(title) : normalizeTitle(title)).toLowerCase();
}

interface DedupeKeyParts {
  readonly category: string;
  readonly target: string;
  readonly cves: readonly string[];
  readonly title: string;
  readonly component: string;
  readonly evidence: string;
}

function dedupeKeyFor({ category, target, cves, title, component, evidence }: DedupeKeyParts): string {
  const firstCve = cves[0];
  if (firstCve !== undefined) {
    return DEPENDENCY_CATEGORIES.includes(category)
      ? `cve|${firstCve}|${component}`
      : `cve|${firstCve}|${scopeWithParam(category, target, evidence)}`;
  }
  if (DEPENDENCY_CATEGORIES.includes(category)) {
    // CVE が無い依存関係（GHSA だけ）は、対象ファイルとタイトル（部品・版・ID）で分ける。
    return `${category}|${target}|${normalizeTitle(title)}`;
  }
  if (category === 'cookie') {
    // 属性が違う Cookie 指摘は別の問題。タイトルに属性が無ければ証拠の文面から決める。
    const flag = cookieFlagOf(title) !== 'other' ? cookieFlagOf(title) : cookieFlagOf(evidence);
    return flag === 'other'
      ? `cookie|other|${scopeOf(target)}|${normalizeTitle(title)}`
      : `cookie|${flag}|${scopeOf(target)}`;
  }
  if (CATCH_ALL_CATEGORIES.includes(category)) {
    return `${category}|${scopeOf(target)}|${normalizeTitle(title)}`;
  }
  return `${category}|${scopeWithParam(category, target, evidence)}`;
}

// 1 件の指摘を作る。evidence と remediation は短くし、秘密らしい値を伏せる。
// 深刻度が未知・欠落・原文との矛盾の場合は severityRaw（原文）付けて確度を未確認に寄せる
// （severity の値は閉じた型の互換のため info 等へ寄るが、原文が残るので下流で保留にできる）。
// 確度が省略された場合は推定で埋めず未確認にする。
export function makeFinding(input: FindingInputWithSeverityRaw): FindingWithSeverityRaw {
  const cve = [...new Set((input.cve ?? []).filter(Boolean))].sort();
  const category = input.category ?? 'web-other';
  const target = input.target ?? '';
  const title = input.title ?? '';
  const dedupe_key = input.dedupe_key ?? dedupeKeyFor({
    category,
    target,
    cves: cve,
    title,
    component: componentOf(title, input.component),
    evidence: input.evidence ?? '',
  });
  const hasExplicitRaw = typeof input.severityRaw === 'string';
  const explicitRaw = hasExplicitRaw ? input.severityRaw.trim() : '';
  const severityText = textValue(input.severity).trim();
  const effectiveRaw = hasExplicitRaw ? explicitRaw : severityText;
  const severity: FindingSeverity = input.severity === undefined && hasExplicitRaw && explicitRaw !== ''
    ? normalizeSeverity(effectiveRaw)
    : normalizeSeverity(input.severity);
  const rawKnown = isKnownSeverity(effectiveRaw);
  const rawConflicts = hasExplicitRaw && explicitRaw !== '' && rawKnown
    && isKnownSeverity(severityText) && normalizeSeverity(effectiveRaw) !== severity;
  const severityPending = effectiveRaw === '' || !rawKnown || rawConflicts;
  const requestedConfidence = input.confidence ?? CONFIDENCE.unverified;
  // 深刻度の欠落・未知・矛盾（severityPending）は、入力側の確度指定があっても未確認へ寄せる。
  // アダプタが深刻度を省略する経路でも保留が確度で覆らないようにする（T-006残余是正）。
  const confidence: Confidence = severityPending || !isConfidenceLabel(requestedConfidence)
    ? CONFIDENCE.unverified
    : requestedConfidence;
  const base = {
    tool: input.tool ?? '',
    source: input.source ?? '',
    mode: input.mode ?? '',
    category,
    title: short(title, 160),
    severity,
    ...(severityPending ? { severityRaw: effectiveRaw } : {}),
    target,
    evidence: short(input.evidence ?? '', 240),
    confidence,
    cve,
    cvss: input.cvss ?? null,
    kev: false,
    remediation: short(input.remediation ?? '', 300),
    dedupe_key,
  };
  const id = createHash('sha256')
    .update(`${base.tool}|${dedupe_key}|${base.title}|${base.target}`)
    .digest('hex')
    .slice(0, 12);
  return Object.freeze({ id, ...base, sources: Object.freeze([base.tool]) });
}

// 並び順は入力の順に依らない。深刻度が高い順、次に鍵・ツール・対象・タイトルなど。全項目を比べるので、同順位は生じない。
export function compareFindings(a: Finding, b: Finding): number {
  return (SEVERITIES.indexOf(b.severity) - SEVERITIES.indexOf(a.severity))
    || cmp(severityRawOf(a) ?? '', severityRawOf(b) ?? '')
    || cmp(a.dedupe_key, b.dedupe_key)
    || cmp(a.tool, b.tool)
    || cmp(a.target, b.target)
    || cmp(a.title, b.title)
    || cmp(a.evidence, b.evidence)
    || cmp(a.remediation, b.remediation)
    || cmp(a.confidence, b.confidence)
    || cmp(a.category, b.category)
    || cmp(String(a.cvss ?? ''), String(b.cvss ?? ''))
    || cmp(a.cve.join(','), b.cve.join(','))
    || cmp(a.source, b.source)
    || cmp(a.mode, b.mode);
}

export function sortFindings(findings: readonly Finding[]): Finding[] {
  return [...findings].sort(compareFindings);
}

// 同じ dedupe_key の指摘を一つにまとめる。深刻度は最大、統合元と CVE は和集合。
// 代表は並べ替え後の先頭（深刻度が最も高いもの）。入力の順に依らず、同じ内容なら同じ結果になる。
function absoluteOrigin(target: string): string {
  try {
    const { protocol, origin } = new URL(target);
    return protocol === 'http:' || protocol === 'https:' ? origin : '';
  } catch {
    return '';
  }
}

export function dedupe(findings: readonly Finding[]): Finding[] {
  const sorted = sortFindings(findings);
  const originsByKey = new Map<string, Set<string>>();
  for (const finding of sorted) {
    const origin = absoluteOrigin(finding.target);
    if (!origin) continue;
    const origins = originsByKey.get(finding.dedupe_key) ?? new Set<string>();
    origins.add(origin);
    originsByKey.set(finding.dedupe_key, origins);
  }
  const groups = new Map<string, Finding>();
  for (const finding of sorted) {
    const candidates = originsByKey.get(finding.dedupe_key);
    const origin = absoluteOrigin(finding.target) || (candidates?.size === 1 ? candidates.values().next().value : '');
    const key = JSON.stringify([finding.dedupe_key, origin]);
    const previous = groups.get(key);
    groups.set(key, previous ? mergeFindings(previous, finding) : finding);
  }
  return [...groups.values()];
}

function mergeFindings(a: Finding, b: Finding): Finding {
  const cvss = Math.max(a.cvss ?? -1, b.cvss ?? -1);
  // 未知・欠落の原文は統合で消さない。どちらか一方でも保留なら統合後も保留（確度は未確認）にする。
  // 既知同士の場合は欄を付けず、従来の形を保つ。確度は弱い方へ寄せる（推定への書き上げをしない）。
  const unknownRaws = [...new Set(
    [severityRawOf(a), severityRawOf(b)].filter((raw): raw is string => raw !== undefined && (raw === '' || !isKnownSeverity(raw))),
  )].sort();
  const nonEmptyUnknownRaws = unknownRaws.filter((raw) => raw !== '');
  const winner = maxSeverity(a.severity, b.severity) === a.severity ? a : b;
  const mergedRaw = nonEmptyUnknownRaws.length > 0
    ? nonEmptyUnknownRaws.join(',')
    : unknownRaws.length > 0
      ? ''
      : severityRawOf(winner);
  const merged = makeFinding({
    tool: a.tool,
    source: a.source,
    mode: a.mode,
    category: a.category,
    title: a.title,
    severity: maxSeverity(a.severity, b.severity),
    ...(mergedRaw !== undefined ? { severityRaw: mergedRaw } : {}),
    target: a.target,
    evidence: a.evidence || b.evidence,
    confidence: weakestConfidence(a.confidence, b.confidence),
    cve: [...a.cve, ...b.cve],
    cvss: cvss >= 0 ? cvss : null,
    remediation: a.remediation || b.remediation,
    dedupe_key: a.dedupe_key,
  });
  // KEV は統合の前に付いていても失わない。
  return Object.freeze({
    ...merged,
    kev: a.kev || b.kev,
    sources: Object.freeze([...new Set([...a.sources, ...b.sources])].sort()),
  });
}

// CISA KEV の CVE 一覧と照合する（内部用。外部へは出さない）。
export function markKev(findings: readonly Finding[], kevCveIds: Iterable<string>): Finding[] {
  const known = new Set(kevCveIds);
  return findings.map((f) => Object.freeze({ ...f, kev: f.cve.some((c) => known.has(c)) }));
}

export function summarize(findings: readonly Finding[]): FindingSummary {
  const bySeverity: Record<FindingSeverity, number> = {
    info: 0,
    low: 0,
    medium: 0,
    high: 0,
    critical: 0,
  };
  // 確度ごとの件数は、入力の順に依らず CONFIDENCE の定義順で並べる。
  const byConfidence: Record<string, number> = Object.fromEntries(Object.values(CONFIDENCE).map((c): readonly [string, number] => [c, 0]));
  for (const f of findings) {
    bySeverity[f.severity] += 1;
    byConfidence[f.confidence] = (byConfidence[f.confidence] ?? 0) + 1;
  }
  return { total: findings.length, bySeverity, byConfidence };
}
