/**
 * web-lab-result — Lab 条件付きランナー共通結果型モジュール。
 *
 * 対象ランナー: testssl / trivy / nuclei / wapiti / zap / semgrep / playwright
 * （poc/tools/lab/ 配下。実ランナーはこのワークツリーには存在しないため、
 * 本モジュールは一般的な共通形として設計している。ランナー側の実形への
 * 寄せ込み・統合は親が実施する想定であり、ランナーが返す生オブジェクトの
 * 候補フィールド名は代表的な別名（code / outputPath 等）を吸収する。）
 *
 * 設計方針:
 * - 結果は判別可能な単一の共通形 {@link LabResult} に正規化する。
 * - 分類は installed / not-installed / rejected / succeeded / failed の5値。
 * - 実行時引数（args 等）・生出力（stdout 等）は結果に一切含めない。
 *   保持するのは出力への参照（outputRef: パス文字列）のみ。
 * - message 中の秘密様式文字列は伏字化し、outputRef 中に含まれる場合は
 *   例外で拒否する（fail closed）。
 * - 入力に所見（findings: Finding[]）と assetId の材料（target / host）が
 *   ある場合のみ、診断スキーマ形の diagnosticFindings を任意欄として足す。
 *   変換は web-diagnostic-convert.mts の findingToDiagnostic を使い、
 *   変換できない所見（null）は取り除く。材料が無い場合は欄ごと省略する
 *   （ID を捏造しない）。既存の6欄は従来どおり必須で不変。
 *
 * 終了コード対応表（既定）:
 * - 0 → succeeded
 * - 2 → rejected
 * - 上記以外（1, 127, ...）→ failed
 *
 * ランナー間で食い違う点:
 * - 前提条件のみを確認するランナーでは「未導入でも終了コード0で正常終了」
 *   となる場合があるため、終了コード0だけでは成功と区別できない。
 *   そのため未導入の場合は status="not-installed"（または installed=false）
 *   を明示することを必須とし、明示分類を終了コードより優先する。
 * - trivy / semgrep は「指摘あり（所見検出）」でも終了コード1を返す。
 *   スキャン自体は完了しているため、明示分類が無い場合のみ
 *   「1 → succeeded」と読み替える（後述 SCAN_COMPLETED_EXIT_CODES）。
 *   一方で nuclei / wapiti / zap / testssl / playwright の1は失敗として扱う。
 * - 2 = rejected（前提条件拒否: 対象外ホスト・危険な対象・引数不正等）は
 *   共通の既定として扱う。ランナー側READMEの定義が異なる場合は、
 *   ランナーには明示 status を返させることで本モジュールの既定に依存しない。
 */

import { maskSecrets } from "./web-assets.mjs";
import { findingToDiagnostic } from "./web-diagnostic-convert.mjs";
import { maskSecretValues } from "./web-js-analysis.mjs";
import { isRecord, parseDiagnosticFinding } from "./web-types.mjs";
import type { Confidence, DiagnosticFinding, Finding } from "./web-types.mts";

export const LAB_TOOL_IDS = [
  "testssl",
  "trivy",
  "nuclei",
  "wapiti",
  "zap",
  "semgrep",
  "playwright",
] as const;

export type LabToolId = (typeof LAB_TOOL_IDS)[number];

export type LabResultStatus =
  | "installed"
  | "not-installed"
  | "rejected"
  | "succeeded"
  | "failed";

export const LAB_RESULT_STATUSES: readonly LabResultStatus[] = [
  "installed",
  "not-installed",
  "rejected",
  "succeeded",
  "failed",
];

export interface LabResult {
  readonly tool: LabToolId;
  readonly status: LabResultStatus;
  /** 終了コード。不明・未実行（未導入確認等）の場合は null。 */
  readonly exitCode: number | null;
  /** 所要時間（ミリ秒）。不明の場合は null。 */
  readonly durationMs: number | null;
  /** 出力への参照（パス文字列）。生出力そのものは保持しない。 */
  readonly outputRef: string | null;
  /** 伏字化・切り詰め済みの短いメッセージ。 */
  readonly message: string;
  /**
   * 診断スキーマ形の所見（任意欄）。入力の findings を findingToDiagnostic で
   * 変換したもので、変換できない所見は含まれない。findings が無い、
   * assetId の材料（target / host 等）が無い、または変換結果が空の場合は
   * 欄ごと省略する（既存の消費者は従来の6欄だけを読めばよい）。
   */
  readonly diagnosticFindings?: readonly DiagnosticFinding[];
}

export function isLabToolId(value: unknown): value is LabToolId {
  return (
    typeof value === "string" &&
    LAB_TOOL_IDS.some((toolId) => toolId === value)
  );
}

export function isLabResultStatus(value: unknown): value is LabResultStatus {
  return (
    typeof value === "string" &&
    LAB_RESULT_STATUSES.some((status) => status === value)
  );
}

const SECRET_PATTERNS: readonly RegExp[] = [
  /\b(password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key|client[_-]?secret|authorization)\b\s*[:=]\s*(?!\[\REDACTED\])\S+/i,
  /\bBearer\s+[A-Za-z0-9._~+\/-]+=*/i,
  /\b(?:AKIA[0-9A-Z]{15,17}|ASIA[0-9A-Z]{16})\b/,
  /\bsk-[A-Za-z0-9_-]{8,}\b/,
  /\bgh[pousr]_[A-Za-z0-9]{20,}\b/,
];

/**
 * 既存マスカーの合成（maskSecrets → maskSecretValues）で伏字化した結果を返す。
 * Basic 資格情報・PEM 本文・URL クエリのトークン等、単独マスカーでは
 * 取りこぼす様式も含めて最も広く伏字化する（R11-06 / R11-07）。
 */
function maskWithComposite(text: string): string {
  return maskSecretValues(maskSecrets(text).maskedText);
}

/** 伏字プレースホルダの表記ゆれを寄せて比較するための正規化。 */
function normalizeMaskPlaceholders(text: string): string {
  return text.replace(/\[(?:MASKED|REDACTED)\]+|\*+(?:\[len=\d+\])?/g, "[MASKED]");
}

/** 秘密様式の文字列を含むかを判定する（引数・出力の混入検出用）。 */
export function containsSecretLike(text: string): boolean {
  // 伏字化済み値（[REDACTED]）は秘密として数えない（パターン側の先読みで除外）。
  // PEM は正規表現ではなく下記の線形走査で判定する (見出しの変種も対象)。
  if (
    SECRET_PATTERNS.some((pattern) => pattern.test(text)) ||
    maskPrivateKeyBlocks(text).maskedCount > 0
  ) {
    return true;
  }
  // 合成マスクで変化する（＝未伏字化の秘密様式を含む）場合も秘密として数える。
  // プレースホルダ表記を寄せて比較するため、伏字化済み文字列では一致する。
  return normalizeMaskPlaceholders(maskWithComposite(text)) !== normalizeMaskPlaceholders(text);
}

// --- PEM PRIVATE KEY ブロックの線形走査 (web-assets.mts の AK291 と同型) ---
//
// 旧正規表現 (/-----BEGIN [A-Z ]*PRIVATE KEY-----/i) は固定形しか扱えず、
// 連続空白・タブ・見出し内改行・ダッシュ無し/4本・PRIVATEKEY・
// PRIVATE-KEY・PRIVATE_KEY・PKCS8 等の変種本文が平文で残った (AL13 F1)。
// 下記の走査は web-assets.mts の maskPrivateKeyBlocks (AK291) と同じ
// 意味論で、ラベル (PRIVATE<sep>*KEY) を一度だけ先行発見し、BEGIN/END
// からはブレイカーを挟まず到達できるラベルだけを見出しとして扱う。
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
 * BEGIN..END ブロックを見出しだけでなく本文まで [REDACTED] に伏字化する。
 * END がなければ BEGIN から終端までを伏字化する (fail-closed)。
 * 線形時間 (AK291 と同型)。
 */
function maskPrivateKeyBlocks(text: string): { maskedText: string; maskedCount: number } {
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
      maskedText += text.slice(copiedUpTo, begin.start) + "[REDACTED]";
      maskedCount += 1;
      copiedUpTo = text.length;
      break;
    }
    maskedText += text.slice(copiedUpTo, begin.start) + "[REDACTED]";
    maskedCount += 1;
    copiedUpTo = end.end;
    searchFrom = end.end;
  }
  maskedText += text.slice(copiedUpTo);
  return { maskedText, maskedCount };
}

/**
 * 秘密様式の部分を伏字化する。PEM を本文まで伏字化し、従来の [REDACTED]
 * 表記への置換を適用したうえで、既存マスカーの合成
 * （maskSecretValues(maskSecrets(...))) で最も広く伏字化し、最後に
 * [REDACTED] 表記へ寄せる置換を再適用する（R11-06）。
 * 合成マスクを先に通すと ASIA 様式等が [MASKED] 形式になり従来表記が
 * 失われるため、従来置換 → 合成マスク → 従来置換 の順で適用する。
 */
export function redactSecrets(text: string): string {
  const legacyRedactions = (value: string): string => {
    let result = value.replace(/\bBearer\s+[A-Za-z0-9._~+\/-]+=*/gi, "Bearer [REDACTED]");
    result = result.replace(
      /\b([A-Za-z0-9_-]*(?:password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key|client[_-]?secret|authorization)[A-Za-z0-9_-]*)\b\s*[:=]\s*(?!\[REDACTED\])\S+/gi,
      (_match: string, key: string) => `${key}=[REDACTED]`,
    );
    result = result.replace(/\b(?:AKIA[0-9A-Z]{15,17}|ASIA[0-9A-Z]{16})\b/g, "[REDACTED]");
    result = result.replace(/\bsk-[A-Za-z0-9_-]{8,}\b/g, "[REDACTED]");
    result = result.replace(/\bgh[pousr]_[A-Za-z0-9]{20,}\b/g, "[REDACTED]");
    return result;
  };
  // PEM は最初に本文まで伏字化する (END がなければ終端まで)。
  let result = maskPrivateKeyBlocks(text).maskedText;
  result = legacyRedactions(result);
  result = maskWithComposite(result);
  result = legacyRedactions(result);
  return result;
}

/** 所見検出でもスキャン完了として扱う終了コード（明示分類が無い場合のみ）。 */
const SCAN_COMPLETED_EXIT_CODES: Readonly<
  Partial<Record<LabToolId, readonly number[]>>
> = {
  trivy: [1],
  semgrep: [1],
};

function statusFromExitCode(
  tool: LabToolId,
  exitCode: number,
): LabResultStatus {
  if (exitCode === 0) {
    return "succeeded";
  }
  if (exitCode === 2) {
    return "rejected";
  }
  const completed = SCAN_COMPLETED_EXIT_CODES[tool];
  if (completed !== undefined && completed.includes(exitCode)) {
    return "succeeded";
  }
  return "failed";
}

const MAX_MESSAGE_LENGTH = 200;
const MAX_OUTPUT_REF_LENGTH = 512;

const DEFAULT_MESSAGES: Readonly<Record<LabResultStatus, (tool: LabToolId) => string>> = {
  installed: (tool) => `${tool} is installed`,
  "not-installed": (tool) => `${tool} is not installed`,
  rejected: (tool) => `${tool} run was rejected`,
  succeeded: (tool) => `${tool} run succeeded`,
  failed: (tool) => `${tool} run failed`,
};

function isValidOutputRef(value: string): boolean {
  return (
    value.trim() === value &&
    value.length > 0 &&
    value.length <= MAX_OUTPUT_REF_LENGTH &&
    !/\s/.test(value) &&
    !/[\u0000-\u001f\u007f]/.test(value) &&
    !value.includes("://") &&
    !containsSecretLike(value)
  );
}

function asRecord(input: unknown): Record<string, unknown> {
  if (!isRecord(input)) {
    throw new TypeError("lab result must be an object");
  }
  return input;
}

function readStringField(
  record: Record<string, unknown>,
  keys: readonly string[],
): string | undefined {
  for (const key of keys) {
    const value = record[key];
    if (value !== undefined) {
      if (typeof value !== "string") {
        throw new TypeError(`lab result field "${key}" must be a string`);
      }
      return value;
    }
  }
  return undefined;
}

function readNumberField(
  record: Record<string, unknown>,
  keys: readonly string[],
): number | undefined {
  for (const key of keys) {
    const value = record[key];
    if (value !== undefined) {
      if (typeof value !== "number" || !Number.isFinite(value)) {
        throw new TypeError(`lab result field "${key}" must be a finite number`);
      }
      return value;
    }
  }
  return undefined;
}

function readBooleanField(
  record: Record<string, unknown>,
  key: string,
): boolean | undefined {
  const value = record[key];
  if (value === undefined) {
    return undefined;
  }
  if (typeof value !== "boolean") {
    throw new TypeError(`lab result field "${key}" must be a boolean`);
  }
  return value;
}

function sanitizeMessage(raw: string | undefined, tool: LabToolId, status: LabResultStatus): string {
  if (raw === undefined) {
    return DEFAULT_MESSAGES[status](tool);
  }
  const cleaned = redactSecrets(raw)
    .replace(/[\u0000-\u001f\u007f]/g, " ")
    .trim()
    .slice(0, MAX_MESSAGE_LENGTH);
  return cleaned.length > 0 ? cleaned : DEFAULT_MESSAGES[status](tool);
}

/**
 * assetId の材料を順に探す。優先順位は options.assetId、入力の
 * assetId、target、host。最初に見つかった空欄でない文字列を両端除去して
 * 返す。材料が全て欠落・空欄なら null（変換しない。ID を捏造しない）。
 * 材料に文字列でない値がある場合は fail closed で例外にする。
 */
function readAssetId(
  record: Record<string, unknown>,
  optionAssetId: string | undefined,
): string | null {
  const candidates: readonly (readonly [string, unknown])[] = [
    ["assetId", optionAssetId],
    ["assetId", record["assetId"]],
    ["target", record["target"]],
    ["host", record["host"]],
  ];
  for (const [key, value] of candidates) {
    if (value === undefined) continue;
    if (typeof value !== "string") {
      throw new TypeError(`lab result field "${key}" must be a string`);
    }
    const trimmed = value.trim();
    if (trimmed !== "") return trimmed;
  }
  return null;
}

function isUnknownArray(value: unknown): value is readonly unknown[] {
  return Array.isArray(value);
}

/** 入力の findings（Finding[] 想定）。欠落時は undefined、配列でない場合は例外。 */
function readFindings(record: Record<string, unknown>): readonly unknown[] | undefined {
  const value = record["findings"];
  if (value === undefined) return undefined;
  if (!isUnknownArray(value)) {
    throw new TypeError('lab result field "findings" must be an array');
  }
  return value;
}

/**
 * findingToDiagnostic が実際に読む欄（confidence / id / category /
 * remediation）だけを未知要素から取り出し、Finding 形に寄せる。
 * 読まれない欄は findingToDiagnostic の出力に影響しない既定値で埋める。
 * 変換に必要な欄が欠けた要素は null（変換時に取り除かれる側に寄せる）。
 * 欄の検証そのものは findingToDiagnostic 側に残し、受理範囲を変えない。
 */
function confidenceForFinding(value: string): Confidence | null {
  const trimmed = value.trim();
  if (trimmed === "confirmed" || trimmed === "確認済み") return "確認済み";
  if (trimmed === "estimated" || trimmed === "推定") return "推定";
  if (trimmed === "unverified" || trimmed === "未確認") return "未確認";
  return null;
}

function toFindingCandidate(item: unknown): Finding | null {
  if (!isRecord(item)) return null;
  const confidenceRaw = item["confidence"];
  const id = item["id"];
  const category = item["category"];
  const remediation = item["remediation"];
  if (
    typeof confidenceRaw !== "string" ||
    typeof id !== "string" ||
    typeof category !== "string" ||
    typeof remediation !== "string"
  ) {
    return null;
  }
  const confidence = confidenceForFinding(confidenceRaw);
  if (confidence === null) return null;
  return {
    id,
    tool: "",
    source: "",
    mode: "",
    category,
    title: "",
    severity: "info",
    target: "",
    evidence: "",
    confidence,
    cve: [],
    cvss: null,
    kev: false,
    remediation,
    dedupe_key: "",
    sources: [],
  };
}

/**
 * findings を診断スキーマ形へ寄せる。assetId が無い場合は変換せず undefined。
 * 変換できない所見（findingToDiagnostic が null を返したもの）は取り除き、
 * 結果が空なら undefined（欄ごと省略する）。
 */
function toDiagnosticFindings(
  findings: readonly unknown[],
  assetId: string | null,
): readonly DiagnosticFinding[] | undefined {
  if (assetId === null) return undefined;
  const converted: DiagnosticFinding[] = [];
  for (const item of findings) {
    const candidate = toFindingCandidate(item);
    if (candidate === null) continue;
    const diagnostic = findingToDiagnostic(candidate, { assetId });
    if (diagnostic !== null) converted.push(diagnostic);
  }
  return converted.length > 0 ? Object.freeze(converted) : undefined;
}

const DIAGNOSTIC_FINDING_KEYS: readonly string[] = [
  "id",
  "assetId",
  "classification",
  "confidence",
  "evidenceIds",
  "references",
  "remediation",
];

/**
 * 診断所見として厳密に妥当か。余分・欠落キーと、検証で寄せられる値
 * （両端空白や日本語ラベルの確度など）の不一致を不正として弾く。
 */
function isStrictDiagnosticFinding(value: unknown): boolean {
  const parsed = parseDiagnosticFinding(value);
  if (parsed === null || !isRecord(value)) return false;
  const record = value;
  const keys = Object.keys(record);
  if (
    keys.length !== DIAGNOSTIC_FINDING_KEYS.length ||
    !keys.every((k) => DIAGNOSTIC_FINDING_KEYS.includes(k))
  ) {
    return false;
  }
  if (
    record["id"] !== parsed.id ||
    record["assetId"] !== parsed.assetId ||
    record["classification"] !== parsed.classification ||
    record["confidence"] !== parsed.confidence ||
    record["remediation"] !== parsed.remediation
  ) {
    return false;
  }
  const evidenceIds = record["evidenceIds"];
  const references = record["references"];
  if (!Array.isArray(evidenceIds) || !Array.isArray(references)) return false;
  return (
    evidenceIds.length === parsed.evidenceIds.length &&
    evidenceIds.every((entry, index) => entry === parsed.evidenceIds[index]) &&
    references.length === parsed.references.length &&
    references.every((entry, index) => entry === parsed.references[index])
  );
}

/**
 * 未知の入力（ランナーが返した生オブジェクト）を検証し、共通形へ寄せる。
 *
 * 受理する代表フィールド（別名を含む）:
 * - tool: LabToolId。省略時は options.defaultTool を使う。
 * - status: LabResultStatus。最優先で分類に使う。
 * - installed: boolean。status が無い場合は installed / not-installed へ変換。
 * - exitCode（別名 code）: 0〜255の整数。分類も無く installed も無い場合は
 *   対応表（statusFromExitCode）で分類する。
 * - durationMs（別名 elapsedMs）: 0以上の有限数。小数点以下は丸める。
 * - outputRef（別名 outputPath / logPath）: 出力参照のみ。秘密様式・空白・
 *   URL を含む場合は例外。
 * - message（別名 error）: 伏字化・制御文字除去・200字切り詰めを行う。
 * - findings: Finding[] 想定の所見。配列でない場合は例外。要素そのものは
 *   findingToDiagnostic で診断スキーマ形へ変換し、変換できない要素は
 *   取り除く（結果が空なら diagnosticFindings 欄ごと省略する）。
 * - assetId / target / host: 診断所見の assetId の材料。options.assetId、
 *   assetId、target、host の順で最初にある空欄でない文字列を使う。
 *   材料が無い・空欄だけの場合は変換せず diagnosticFindings を省略する
 *   （ID は捏造しない）。文字列でない場合は例外。
 *
 * args / argv / command / stdout / output 等の生フィールドは結果に含めない
 * （読み捨てる）ため、引数・出力中の秘密が結果へ漏れることはない。
 * 不正な型・値の場合は TypeError を投げる（fail closed）。
 */
export function normalizeLabResult(
  input: unknown,
  options?: { readonly defaultTool?: LabToolId; readonly assetId?: string },
): LabResult {
  const record = asRecord(input);

  const rawTool = readStringField(record, ["tool"]);
  let tool: LabToolId;
  if (rawTool !== undefined) {
    if (!isLabToolId(rawTool)) {
      throw new TypeError(`unknown lab tool: ${rawTool}`);
    }
    tool = rawTool;
  } else if (options?.defaultTool !== undefined) {
    if (!isLabToolId(options.defaultTool)) {
      throw new TypeError(`unknown lab tool: ${String(options.defaultTool)}`);
    }
    tool = options.defaultTool;
  } else {
    throw new TypeError("lab result requires a tool (or defaultTool option)");
  }

  const rawExitCode = readNumberField(record, ["exitCode", "code"]);
  let exitCode: number | null = null;
  if (rawExitCode !== undefined) {
    if (!Number.isInteger(rawExitCode) || rawExitCode < 0 || rawExitCode > 255) {
      throw new TypeError("lab result exitCode must be an integer between 0 and 255");
    }
    exitCode = rawExitCode;
  }

  const rawDuration = readNumberField(record, ["durationMs", "elapsedMs"]);
  let durationMs: number | null = null;
  if (rawDuration !== undefined) {
    if (rawDuration < 0) {
      throw new TypeError("lab result durationMs must not be negative");
    }
    durationMs = Math.round(rawDuration);
  }

  const rawStatus = readStringField(record, ["status"]);
  const installed = readBooleanField(record, "installed");
  let status: LabResultStatus;
  if (rawStatus !== undefined) {
    if (!isLabResultStatus(rawStatus)) {
      throw new TypeError(`unknown lab result status: ${rawStatus}`);
    }
    status = rawStatus;
  } else if (installed !== undefined) {
    status = installed ? "installed" : "not-installed";
  } else if (exitCode !== null) {
    status = statusFromExitCode(tool, exitCode);
  } else {
    throw new TypeError(
      "lab result requires status, installed, or exitCode to classify the result",
    );
  }

  const rawOutputRef = readStringField(record, ["outputRef", "outputPath", "logPath"]);
  let outputRef: string | null = null;
  if (rawOutputRef !== undefined && rawOutputRef.length > 0) {
    if (!isValidOutputRef(rawOutputRef)) {
      throw new TypeError(
        "lab result outputRef must be a secret-free path-like reference without whitespace or URL",
      );
    }
    outputRef = rawOutputRef;
  }

  const rawMessage = readStringField(record, ["message", "error"]);
  const message = sanitizeMessage(rawMessage, tool, status);

  const findings = readFindings(record);
  const diagnosticFindings =
    findings === undefined
      ? undefined
      : toDiagnosticFindings(findings, readAssetId(record, options?.assetId));

  if (diagnosticFindings === undefined) {
    return Object.freeze({ tool, status, exitCode, durationMs, outputRef, message });
  }
  return Object.freeze({ tool, status, exitCode, durationMs, outputRef, message, diagnosticFindings });
}

const LAB_RESULT_KEYS: readonly string[] = [
  "tool",
  "status",
  "exitCode",
  "durationMs",
  "outputRef",
  "message",
];

/**
 * 値が既に共通形 LabResult として妥当かを厳密に判定する。
 * 別名フィールド・余分なキー・秘密様式文字列を含む場合は false。
 * 任意欄の diagnosticFindings は、ある場合は空でない配列で全要素が
 * 厳密な DiagnosticFinding のときに限り認める（省略形も従来どおり妥当）。
 */
export function isLabResult(value: unknown): value is LabResult {
  if (!isRecord(value)) {
    return false;
  }
  const record = value;
  const keys = Object.keys(record);
  if (!LAB_RESULT_KEYS.every((k) => keys.includes(k))) {
    return false;
  }
  if (!keys.every((k) => LAB_RESULT_KEYS.includes(k) || k === "diagnosticFindings")) {
    return false;
  }
  if (!isLabToolId(record["tool"]) || !isLabResultStatus(record["status"])) {
    return false;
  }
  const exitCode = record["exitCode"];
  if (
    exitCode !== null &&
    (typeof exitCode !== "number" ||
      !Number.isInteger(exitCode) ||
      exitCode < 0 ||
      exitCode > 255)
  ) {
    return false;
  }
  const durationMs = record["durationMs"];
  if (
    durationMs !== null &&
    (typeof durationMs !== "number" || !Number.isFinite(durationMs) || durationMs < 0)
  ) {
    return false;
  }
  const outputRef = record["outputRef"];
  if (outputRef !== null && (typeof outputRef !== "string" || !isValidOutputRef(outputRef))) {
    return false;
  }
  const message = record["message"];
  if (
    typeof message !== "string" ||
    message.length === 0 ||
    message.length > MAX_MESSAGE_LENGTH ||
    /[\u0000-\u001f\u007f]/.test(message) ||
    containsSecretLike(message)
  ) {
    return false;
  }
  if (Object.hasOwn(record, "diagnosticFindings")) {
    const diagnosticFindings = record["diagnosticFindings"];
    if (!Array.isArray(diagnosticFindings) || diagnosticFindings.length === 0) {
      return false;
    }
    if (!diagnosticFindings.every(isStrictDiagnosticFinding)) {
      return false;
    }
  }
  return true;
}
