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
export const HISTORY_KINDS = ["start", "end", "rejected"];
export const HISTORY_OUTCOMES = ["success", "failure"];
const KNOWN_FIELDS = new Set([
    "ts",
    "kind",
    "host",
    "mode",
    "targetUrl",
    "outcome",
    "reason",
    "durationMs",
]);
const TS_PATTERN = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(\.\d+)?(Z|[+-]\d{2}:\d{2})$/;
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
function isRecord(value) {
    return typeof value === "object" && value !== null && !Array.isArray(value);
}
function isHistoryKind(value) {
    return HISTORY_KINDS.some((kind) => kind === value);
}
function isHistoryOutcome(value) {
    return HISTORY_OUTCOMES.some((outcome) => outcome === value);
}
function isAppendLineFn(value) {
    return typeof value === "function";
}
function hasControlChar(text) {
    for (let i = 0; i < text.length; i += 1) {
        const code = text.charCodeAt(i);
        if (code < 32 || code === 127) {
            return true;
        }
    }
    return false;
}
function groupInt(match, index) {
    const raw = match[index];
    if (raw === undefined) {
        return undefined;
    }
    const parsed = Number(raw);
    return Number.isInteger(parsed) ? parsed : undefined;
}
function daysInMonth(year, month) {
    const leap = (year % 4 === 0 && year % 100 !== 0) || year % 400 === 0;
    const lengths = [31, leap ? 29 : 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
    const days = lengths[month - 1];
    return days ?? 0;
}
function validateTimestamp(value, errors) {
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
    if (year === undefined ||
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
        second > 59) {
        errors.push("ts: datetime components out of range");
        return undefined;
    }
    if (Number.isNaN(Date.parse(trimmed))) {
        errors.push("ts: datetime is not parseable");
        return undefined;
    }
    return trimmed;
}
function validateHost(value, errors) {
    if (typeof value !== "string") {
        errors.push("host: required target host string");
        return undefined;
    }
    const trimmed = value.trim();
    if (trimmed.length === 0 ||
        trimmed.length > MAX_HOST_LENGTH ||
        HOST_FORBIDDEN_PATTERN.test(trimmed) ||
        hasControlChar(trimmed)) {
        errors.push("host: must be a bare host without scheme, path, or credentials");
        return undefined;
    }
    let url;
    try {
        url = new URL("http://" + trimmed);
    }
    catch {
        errors.push("host: must be a bare host without scheme, path, or credentials");
        return undefined;
    }
    const hostname = url.hostname;
    const bareHostname = hostname.startsWith("[") && hostname.endsWith("]")
        ? hostname.slice(1, -1)
        : hostname;
    if (bareHostname.includes(":")) {
        if (!IPV6_PATTERN.test(bareHostname)) {
            errors.push("host: invalid IPv6 host");
            return undefined;
        }
    }
    else {
        const labels = bareHostname.split(".");
        const labelsOk = labels.every((label) => label.length >= 1 && label.length <= 63 && LABEL_PATTERN.test(label));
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
function validateMode(value, errors) {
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
function sanitizeTargetUrl(value, strict, errors) {
    if (typeof value !== "string") {
        errors.push("targetUrl: must be a string http(s) URL");
        return undefined;
    }
    const trimmed = value.trim();
    if (trimmed.length === 0 ||
        trimmed.length > MAX_TARGET_URL_LENGTH ||
        /\s/.test(trimmed) ||
        hasControlChar(trimmed)) {
        errors.push("targetUrl: must be a string http(s) URL");
        return undefined;
    }
    let url;
    try {
        url = new URL(trimmed);
    }
    catch {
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
export function redactTargetUrl(raw) {
    const errors = [];
    const sanitized = sanitizeTargetUrl(raw, false, errors);
    return sanitized ?? null;
}
function redactUrlsInReason(text, strict, errors) {
    return text.replace(/https?:\/\/[^\s"'<>]+/gi, (matched) => {
        let url;
        try {
            url = new URL(matched);
        }
        catch {
            if (strict) {
                errors.push("reason: contains an unredacted or invalid URL");
                return matched;
            }
            return REDACTED_URL_MARKER;
        }
        const hasPlainQuery = url.search !== "" && url.search !== "?" + REDACTED_MARKER;
        const hasSecret = url.username !== "" ||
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
/** 見出し空白: ASCII 空白に加え NBSP 等の Unicode 空白も含める。 */
function isPemHeaderWhitespaceCode(code) {
    return (code === 32 ||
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
        code === 65279);
}
function isPemAlnumCode(code) {
    return ((code >= 48 && code <= 57) ||
        (code >= 65 && code <= 90) ||
        (code >= 97 && code <= 122));
}
function isPemBreakerAt(text, index) {
    const code = text.charCodeAt(index);
    if (isPemAlnumCode(code) || isPemHeaderWhitespaceCode(code))
        return false;
    // A single '-' or '_' flanked by alphanumerics is part of a prefix
    // word (e.g. FOO-BAR), not a breaker. Dash runs (framing) stay
    // breakers, which keeps CERTIFICATE blocks intact.
    if ((code === 45 || code === 95) &&
        index > 0 &&
        index + 1 < text.length &&
        isPemAlnumCode(text.charCodeAt(index - 1)) &&
        isPemAlnumCode(text.charCodeAt(index + 1))) {
        return false;
    }
    return true;
}
/** PRIVATE<sep>*KEY labels (guard + trailing dashes), in text order. */
function findPemPrivateKeyLabels(text) {
    const labels = [];
    const privateRe = /PRIVATE/gi;
    const keyRe = /KEY(?![A-Za-z0-9])/iy;
    let match;
    while ((match = privateRe.exec(text)) !== null) {
        const start = match.index;
        // The label must follow header whitespace (after BEGIN/END or a
        // prefix word); a longer alphanumeric word containing PRIVATE can
        // never be the label.
        if (start === 0 || !isPemHeaderWhitespaceCode(text.charCodeAt(start - 1)))
            continue;
        let i = start + match[0].length;
        while (i < text.length) {
            const code = text.charCodeAt(i);
            if (code === 45 || code === 95 || isPemHeaderWhitespaceCode(code))
                i += 1;
            else
                break;
        }
        keyRe.lastIndex = i;
        if (keyRe.exec(text) === null)
            continue;
        let end = i + 3;
        while (end < text.length && text.charCodeAt(end) === 45)
            end += 1;
        labels.push({ start, end });
    }
    return labels;
}
/** nextBreaker[i] = first breaker index at or after i (text.length if none). */
function pemNextBreaker(text) {
    const next = new Int32Array(text.length + 1);
    let found = text.length;
    next[text.length] = found;
    for (let i = text.length - 1; i >= 0; i -= 1) {
        if (isPemBreakerAt(text, i))
            found = i;
        next[i] = found;
    }
    return next;
}
/** Last label with start in (afterPos, beforePos), or null. */
function lastPemLabelBefore(labels, afterPos, beforePos) {
    let lo = 0;
    let hi = labels.length;
    while (lo < hi) {
        const mid = (lo + hi) >> 1;
        const midLabel = labels[mid];
        if (midLabel !== undefined && midLabel.start < beforePos)
            lo = mid + 1;
        else
            hi = mid;
    }
    if (lo === 0)
        return null;
    const label = labels[lo - 1];
    return label !== undefined && label.start > afterPos ? label : null;
}
/**
 * First BEGIN/END header at or after fromIndex: optional leading dashes
 * (clamped to fromIndex), required whitespace after the keyword, then
 * any prefix words, then the last reachable PRIVATE KEY label plus
 * trailing dashes.
 */
function findPemHeader(text, keywordRe, fromIndex, labels, nextBreaker) {
    keywordRe.lastIndex = fromIndex;
    let match;
    while ((match = keywordRe.exec(text)) !== null) {
        const keywordEnd = match.index + match[0].length;
        if (keywordEnd >= text.length ||
            !isPemHeaderWhitespaceCode(text.charCodeAt(keywordEnd))) {
            continue;
        }
        const breaker = nextBreaker[keywordEnd];
        if (breaker === undefined)
            continue;
        const label = lastPemLabelBefore(labels, match.index, breaker);
        if (label === null)
            continue;
        let start = match.index;
        while (start > fromIndex && text.charCodeAt(start - 1) === 45)
            start -= 1;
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
function maskPrivateKeyBlocks(text) {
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
        if (begin === null)
            break;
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
function maskFreeText(text) {
    return maskSecretValues(maskSecrets(text).maskedText);
}
/** 伏字プレースホルダの表記ゆれを寄せて比較するための正規化。 */
function normalizeMaskPlaceholders(text) {
    return text.replace(/\[(?:MASKED|REDACTED)\]+|\*+(?:\[len=\d+\])?/g, "[MASKED]");
}
/** 合成マスクで変化する（＝未伏字化の秘密様式を含む）かを判定する。 */
function containsUnmaskedSecret(text) {
    return normalizeMaskPlaceholders(maskFreeText(text)) !== normalizeMaskPlaceholders(text);
}
function validateReason(value, required, strict, errors) {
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
        if (errors.length === errorCountBeforeUrls &&
            containsUnmaskedSecret(urlHandled)) {
            errors.push("reason: contains an unredacted secret");
        }
        if (errors.length > 0) {
            return undefined;
        }
        return urlHandled;
    }
    // 書き込み時は URL 伏字化に加えて合成マスクを適用し、平文を記録しない。
    const compositeMasked = maskFreeText(urlHandled);
    if (compositeMasked.length === 0 ||
        compositeMasked.length > MAX_REASON_LENGTH) {
        errors.push("reason: must be 1-" + String(MAX_REASON_LENGTH) + " chars");
        return undefined;
    }
    return compositeMasked;
}
function validateEntryInternal(input, strict) {
    const errors = [];
    if (!isRecord(input)) {
        return { ok: false, errors: ["entry: must be an object"] };
    }
    for (const key of Object.keys(input)) {
        if (!KNOWN_FIELDS.has(key)) {
            errors.push("unknown field: " + key);
        }
    }
    const ts = validateTimestamp(input["ts"], errors);
    let kind;
    const rawKind = input["kind"];
    if (typeof rawKind === "string" && isHistoryKind(rawKind)) {
        kind = rawKind;
    }
    else {
        errors.push("kind: must be one of start, end, rejected");
    }
    const host = validateHost(input["host"], errors);
    const mode = validateMode(input["mode"], errors);
    let targetUrl;
    if (input["targetUrl"] !== undefined) {
        targetUrl = sanitizeTargetUrl(input["targetUrl"], strict, errors);
    }
    let outcome;
    const rawOutcome = input["outcome"];
    if (rawOutcome !== undefined) {
        if (typeof rawOutcome === "string" && isHistoryOutcome(rawOutcome)) {
            outcome = rawOutcome;
        }
        else {
            errors.push("outcome: must be one of success, failure");
        }
    }
    let durationMs;
    const rawDuration = input["durationMs"];
    if (rawDuration !== undefined) {
        if (typeof rawDuration === "number" &&
            Number.isInteger(rawDuration) &&
            rawDuration >= 0 &&
            rawDuration <= MAX_DURATION_MS) {
            durationMs = rawDuration;
        }
        else {
            errors.push("durationMs: must be an integer between 0 and " + String(MAX_DURATION_MS));
        }
    }
    if (kind === "start" && (rawOutcome !== undefined || rawDuration !== undefined)) {
        errors.push("start entries must not carry outcome or durationMs");
    }
    const reason = validateReason(input["reason"], kind === "rejected", strict, errors);
    if (errors.length > 0 ||
        ts === undefined ||
        kind === undefined ||
        host === undefined ||
        mode === undefined) {
        if (errors.length === 0) {
            errors.push("entry: required fields are missing");
        }
        return { ok: false, errors };
    }
    const entry = { ts, kind, host, mode };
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
export function validateHistoryEntry(input) {
    return validateEntryInternal(input, false);
}
/** 検証後に正規JSON 1行へ直列化する。検証に失敗したら1行も作らない。 */
export function serializeHistoryEntry(entry) {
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
export function parseHistoryLine(line) {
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
    let parsed;
    try {
        parsed = JSON.parse(trimmed);
    }
    catch {
        return { ok: false, errors: ["line: invalid JSON"] };
    }
    return validateEntryInternal(parsed, true);
}
/**
 * 読み戻し検証。行ごとに検証し、不正な行は件数と行番号で報告する。
 * 1行でも不正があっても例外にせず、正常行のエントリを返す。
 */
export function verifyHistoryLines(lines) {
    const entries = [];
    const errors = [];
    lines.forEach((line, index) => {
        const result = parseHistoryLine(line);
        if (result.ok) {
            entries.push(result.entry);
        }
        else {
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
export function verifyHistoryText(text) {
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
    const lines = rawLines.map((line) => line.endsWith("\r") ? line.slice(0, -1) : line);
    return verifyHistoryLines(lines);
}
function describeAppendFailure(error) {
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
export function createHistorySink(deps) {
    const candidate = deps;
    const appendLineValue = isRecord(candidate) ? candidate["appendLine"] : undefined;
    if (!isAppendLineFn(appendLineValue)) {
        throw new TypeError("createHistorySink: appendLine function is required");
    }
    const appendLine = appendLineValue;
    const append = async (entry) => {
        const serialized = serializeHistoryEntry(entry);
        if (!serialized.ok) {
            return { ok: false, errors: serialized.errors };
        }
        try {
            await appendLine(serialized.line);
        }
        catch (error) {
            return { ok: false, errors: ["append-failed: " + describeAppendFailure(error)] };
        }
        return { ok: true, line: serialized.line, entry: serialized.entry };
    };
    return {
        append,
        recordStart: (input) => append({ ...input, kind: "start" }),
        recordEnd: (input) => append({ ...input, kind: "end" }),
        recordRejected: (input) => append({ ...input, kind: "rejected" }),
    };
}
