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
    return HISTORY_KINDS.includes(value);
}
function isHistoryOutcome(value) {
    return HISTORY_OUTCOMES.includes(value);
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
const PRIVATE_KEY_BEGIN = /-----BEGIN [A-Z ]*PRIVATE KEY-----/gi;
const PRIVATE_KEY_END = /-----END [A-Z ]*PRIVATE KEY-----/gi;
const REDACTED_PEM_MARKER = "[REDACTED]";
/**
 * BEGIN..END ブロックを見出しだけでなく本文まで伏字化する
 * (web-lab-result.mts / web-assets.mts の maskPrivateKeyBlocks と同じ意味論)。
 * END がなければ BEGIN から終端までを伏字化する (fail-closed)。
 * 先頭の BEGIN で一度だけ終端まで進むため線形時間。
 * 見出しは大文字・小文字・混在ケースのいずれも対象 (i フラグ)。
 */
function maskPrivateKeyBlocks(text) {
    // 前回呼び出しで END なしの BEGIN から break すると lastIndex が
    // 残り、次回呼び出しの走査開始位置をずらしてしまうため入口で戻す。
    PRIVATE_KEY_BEGIN.lastIndex = 0;
    PRIVATE_KEY_END.lastIndex = 0;
    let maskedText = "";
    let copiedUpTo = 0;
    let maskedCount = 0;
    let begin;
    while ((begin = PRIVATE_KEY_BEGIN.exec(text)) !== null) {
        const beginEnd = begin.index + begin[0].length;
        PRIVATE_KEY_END.lastIndex = beginEnd;
        const end = PRIVATE_KEY_END.exec(text);
        if (end === null) {
            // END のない BEGIN: 本文が平文のまま残らないよう終端まで伏字化する。
            maskedText += text.slice(copiedUpTo, begin.index) + REDACTED_PEM_MARKER;
            maskedCount += 1;
            copiedUpTo = text.length;
            break;
        }
        const blockEnd = end.index + end[0].length;
        maskedText += text.slice(copiedUpTo, begin.index) + REDACTED_PEM_MARKER;
        maskedCount += 1;
        copiedUpTo = blockEnd;
        PRIVATE_KEY_BEGIN.lastIndex = blockEnd;
    }
    maskedText += text.slice(copiedUpTo);
    return { maskedText, maskedCount };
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
    const redacted = redactUrlsInReason(masked, strict, errors);
    if (errors.length > 0 && strict) {
        return undefined;
    }
    return redacted;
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
 * 対象URLと理由中のURLは伏字化した正規エントリを返す。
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
    let cleaned = "";
    for (const ch of raw) {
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
    if (!isRecord(candidate) || typeof candidate["appendLine"] !== "function") {
        throw new TypeError("createHistorySink: appendLine function is required");
    }
    const appendLine = candidate["appendLine"];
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
