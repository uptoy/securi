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
const SCRIPT_MEDIA_TYPE = /^(?:application|text)\/(?:x-)?(?:javascript|ecmascript)$/;
const CHARSET_PARAMETER = /;\s*charset\s*=\s*"?([^"\s;]+)/i;
/** 見出し空白: ASCII 空白に加え NBSP 等の Unicode 空白も含める (AL39/AL66)。 */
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
        while (end < text.length && text.charAt(end) === "-")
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
 * First BEGIN/END header at or after fromIndex, with the old regex
 * semantics: optional leading dashes (clamped to fromIndex), required
 * whitespace after the keyword, then any prefix words, then the last
 * reachable PRIVATE KEY label plus trailing dashes.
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
 * BEGIN..END ブロックをマスクする。END がなければ BEGIN から終端までを
 * マスクする (fail-closed)。線形時間 (AK291、上記コメント参照)。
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
            // END のない BEGIN: 本文が平文のまま残らないよう終端までマスクする。
            maskedText += text.slice(copiedUpTo, begin.start) + MASK_PLACEHOLDER;
            maskedCount += 1;
            copiedUpTo = text.length;
            break;
        }
        maskedText += text.slice(copiedUpTo, begin.start) + MASK_PLACEHOLDER;
        maskedCount += 1;
        copiedUpTo = end.end;
        searchFrom = end.end;
    }
    maskedText += text.slice(copiedUpTo);
    return { maskedText, maskedCount };
}
const AUTHORIZATION_VALUE = /\b(Authorization\s*[:=]\s*)(?:Bearer|Basic|Token)?\s*[^\s"']+/gi;
const SECRET_KEYWORD = /api[_-]?key|access[_-]?token|access[_-]?key|refresh[_-]?token|auth[_-]?token|client[_-]?secret|private[_-]?key|password|passwd|secret|token|user[_-]?name/i;
const SECRET_VALUE_EXCLUDED = /[\s"'`,;\}\]\)\(]/;
const WHITESPACE_CHAR = /\s/;
/**
 * `([A-Z]+)([A-Z][a-z])` の境界を線形時間で挿入する (AK291)。
 * 旧 regex は長い大文字連続 (例: 100K 文字の glued token) で
 * backtrack により二次時間になる。意味は同等: 大文字連続が
 * 2 文字以上で小文字に続く場合、その直前 (最後の大文字の前) で切る。
 */
function insertAcronymBoundaries(text) {
    let out = "";
    let i = 0;
    while (i < text.length) {
        const code = text.charCodeAt(i);
        if (code >= 65 && code <= 90) {
            let runEnd = i + 1;
            while (runEnd < text.length) {
                const next = text.charCodeAt(runEnd);
                if (next >= 65 && next <= 90)
                    runEnd += 1;
                else
                    break;
            }
            const nextCode = runEnd < text.length ? text.charCodeAt(runEnd) : -1;
            if (runEnd - i >= 2 && nextCode >= 97 && nextCode <= 122) {
                out += text.slice(i, runEnd - 1) + "_" + text.charAt(runEnd - 1) + text.charAt(runEnd);
                i = runEnd + 1;
            }
            else {
                out += text.slice(i, runEnd);
                i = runEnd;
            }
        }
        else {
            out += text.charAt(i);
            i += 1;
        }
    }
    return out;
}
/** camelCase / snake / kebab の識別子を小文字セグメントに分割する (線形時間)。 */
function secretKeySegments(key) {
    const segments = [];
    for (const chunk of key.split(/[_$-]+/)) {
        if (chunk.length === 0)
            continue;
        const marked = insertAcronymBoundaries(chunk.replace(/([a-z0-9])([A-Z])/g, "$1_$2"));
        for (const piece of marked.split("_")) {
            if (piece.length > 0)
                segments.push(piece.toLowerCase());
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
function hasWholeSegmentKeyword(key) {
    const segments = secretKeySegments(key);
    if (segments.includes("sid") ||
        segments.includes("session") ||
        segments.includes("sessionid") ||
        segments.includes("jsessionid") ||
        segments.includes("phpsessid")) {
        return true;
    }
    const normalized = key.toLowerCase().replace(/[^a-z0-9]+/g, "");
    return normalized === "jsessionid" || normalized === "phpsessid";
}
function isSecretAssignmentKey(key) {
    // Bare cookie names such as sid=... / sessionid=... carry no keyword
    // substring, so also accept exact sid/session segments (words merely
    // containing them stay untouched; session_id and SessionId segment
    // to session, xsid stays a single non-matching segment).
    return SECRET_KEYWORD.test(key) || hasWholeSegmentKeyword(key);
}
// '/" の終端クォート探索の上限文字数。未発見時は行末までマスクする。
// バッククォートは複数行にまたがるため上限なしで探索する。
const QUOTED_VALUE_SEARCH_LIMIT = 1024;
/**
 * identifier token を走査し、キーワードを含むキーへの代入だけを
 * マスクする。旧来の `*keyword*` 分割 regex はキーワード密集入力で
 * 二次時間になるため、トークン走査 + キーワード判定に置き換えた (線形時間)。
 * tokenRe は上限なしだが各文字は最大1回だけマッチ対象になるため線形のまま。
 */
function maskSecretAssignments(text) {
    const tokenRe = /[A-Za-z_$][A-Za-z0-9_$-]*/g;
    let maskedText = "";
    let copiedUpTo = 0;
    let maskedCount = 0;
    let token;
    while ((token = tokenRe.exec(text)) !== null) {
        const key = token[0];
        if (!isSecretAssignmentKey(key))
            continue;
        const keyStart = token.index;
        let i = keyStart + key.length;
        while (i < text.length && WHITESPACE_CHAR.test(text.charAt(i)))
            i += 1;
        let sepChar = text.charAt(i);
        let bareBacktick = false;
        if (sepChar === '"' || sepChar === "'" || sepChar === "`") {
            // Quoted key (JSON form): {"token":"..."} — skip the closing
            // quote when a separator follows, otherwise the value leaks.
            let k = i + 1;
            while (k < text.length && WHITESPACE_CHAR.test(text.charAt(k)))
                k += 1;
            const afterKey = text.charAt(k);
            if (afterKey === ":" || afterKey === "=" || afterKey === "：") {
                if (afterKey === "=" && (text.charAt(k + 1) === "=" || text.charAt(k + 1) === ">"))
                    continue;
                i = k;
                sepChar = afterKey;
            }
            else if (sepChar === "`") {
                // Bare template (tagged-template form): token `...` with no separator.
                bareBacktick = true;
            }
            else {
                continue;
            }
        }
        if (!bareBacktick) {
            // Full-width colon (U+FF1A) is an assignment separator too (AK263).
            if (sepChar !== ":" && sepChar !== "=" && sepChar !== "：")
                continue;
            // `==` (比較) と `=>` (アロー関数) は代入ではないためマスクしない。
            if (sepChar === "=" && (text.charAt(i + 1) === "=" || text.charAt(i + 1) === ">"))
                continue;
            i += 1;
            while (i < text.length && WHITESPACE_CHAR.test(text.charAt(i)))
                i += 1;
        }
        const separator = text.slice(keyStart + key.length, i);
        const quoteChar = text.charAt(i);
        const quote = quoteChar === '"' || quoteChar === "'" || quoteChar === "`"
            ? quoteChar
            : "";
        if (quote !== "")
            i += 1;
        const valueStart = i;
        let maskedEnd;
        if (quote === "") {
            while (i < text.length && !SECRET_VALUE_EXCLUDED.test(text.charAt(i))) {
                i += 1;
            }
            if (i === valueStart)
                continue;
            maskedEnd = i;
        }
        else {
            // 終端クォートをエスケープ考慮で探索する。バッククォートは
            // テンプレートリテラルとして複数行にまたがりうるため残り入力
            // 全体を一度だけ走査する。上限で打ち切ると2行目以降が漏れる。
            // '/" は上限内で探索するが、改行を跨いだ場合は閉じクォートが
            // 後続行にある可能性があるため EOF まで一度だけ延長する
            // (各領域は最大1回だけ走査され線形時間のまま)。見つからなければ
            // 行末 (改行なしなら EOF) までマスクする (fail-closed)。
            let searchLimit = quote === "`"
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
                if (quote !== "`" && ch === "\n")
                    crossedNewline = true;
                if (ch === quote) {
                    closing = j;
                    break;
                }
                if (j === searchLimit && crossedNewline && searchLimit < text.length) {
                    searchLimit = text.length;
                }
            }
            if (closing !== -1) {
                if (closing === valueStart)
                    continue;
                maskedEnd = closing + 1;
            }
            else if (quote === "`") {
                // 閉じバッククォートがない複数行テンプレート: EOF まで
                // マスクする (行末で切ると2行目以降が漏れるため)。
                if (text.length === valueStart)
                    continue;
                maskedEnd = text.length;
            }
            else {
                const newlineIndex = text.indexOf("\n", valueStart);
                const lineEnd = newlineIndex === -1 ? text.length : newlineIndex;
                if (lineEnd === valueStart)
                    continue;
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
const JWT_TOKEN = /\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g;
const KNOWN_TOKEN_PREFIX = /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b|\bgithub_pat_[A-Za-z0-9_]{20,}\b|\bsk-[A-Za-z0-9_-]{16,}\b|\b(?:AKIA[0-9A-Z]{15,17}|ASIA[0-9A-Z]{16})\b|\bAIza[0-9A-Za-z_-]{35}\b|\bxox[baprs]-[A-Za-z0-9-]{10,}\b/g;
const URL_PARAM_NAME = /api[_-]?key|access[_-]?token|refresh[_-]?token|auth[_-]?token|client[_-]?secret|private[_-]?key|password|passwd|secret|token|credential|access[_-]?key|auth|pass/i;
// Eq/separator/userinfo encodings cover up to triple encoding (AK263);
// quadruple encoding stays out of scope (3-round decode cap above).
const URL_PARAM = /([?&#;]|%26)((?:[A-Za-z0-9_.\-]|%[0-9A-Fa-f]{2})+)(=|%25253[dD]|%253[dD]|%3[dD])([^\s"'`)\]&;]*)/gi;
const BARE_URL_PARAM = /(^|[\s"'`()<>\[\]{},;:=/])((?:[A-Za-z0-9_.\-]|%[0-9A-Fa-f]{2})+)(=|%25253[dD]|%253[dD]|%3[dD])([^\s"'`)\]&;]*)/gi;
const URL_USERINFO = /(:\/\/[^/\s@:?#]+:)[^\s/]*@/g;
const URL_USERINFO_ENCODED = /(:\/\/[^/\s@:?#]+:)[^\s/]*?(?:%252540|%2540|%40)/gi;
function decodeParamComponent(value) {
    return value.replace(/%([0-9A-Fa-f]{2})/g, (_match, hex) => String.fromCharCode(Number.parseInt(hex, 16)));
}
// 二重符号化 (%2574oken) も判定できるよう最大3回まで繰り返しデコードする。
function decodeParamComponentRepeated(value) {
    let decoded = value;
    for (let round = 0; round < 3; round += 1) {
        const next = decodeParamComponent(decoded);
        if (next === decoded)
            break;
        decoded = next;
    }
    return decoded;
}
function isSecretParamName(decodedName) {
    if (URL_PARAM_NAME.test(decodedName))
        return true;
    // session / session_id / sessionid と大文字連結の jsessionid / phpsessid は
    // 部分一致でなく小文字セグメント一致で判定する (AK263)。
    const segments = decodedName.toLowerCase().split(/[^a-z0-9]+/);
    return (segments.includes("sid") ||
        segments.includes("session") ||
        segments.includes("sessionid") ||
        segments.includes("jsessionid") ||
        segments.includes("phpsessid"));
}
/**
 * 1つの URL パラメータを [MASKED] 化する。パラメータ名はパーセント
 * デコードして判定し (?%74oken=)、値中の符号化区切り (?a=1%26token%3D)
 * も各符号化名をデコード判定する。各文字は最大1回だけ走査する (線形時間)。
 * 名前は繰り返しデコード (最大3回) し、二重符号化区切り
 * (%2526token%253D) も値中走査で扱う (AK228)。
 */
function maskUrlParamMatch(prefix, name, eq, value) {
    // Already masked by the assignment pass above; leave the placeholder as is.
    if (value.startsWith("[MASKED"))
        return `${prefix}${name}${eq}${value}`;
    if (isSecretParamName(decodeParamComponentRepeated(name))) {
        return `${prefix}${name}${eq}${MASK_PLACEHOLDER}`;
    }
    const lowered = value.toLowerCase();
    // Separator/eq needles cover single, double, and triple encoding (AK263).
    const ampNeedles = [
        ["%26", 3],
        ["%2526", 5],
        ["%252526", 7],
    ];
    const eqNeedles = [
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
        if (ampIndex === -1)
            break;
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
        if (eqIndex === -1)
            break;
        const encodedName = value.slice(restStart, eqIndex);
        const encodedLower = encodedName.toLowerCase();
        if (!encodedLower.includes("%26") &&
            !encodedLower.includes("%2526") &&
            !encodedLower.includes("%252526") &&
            isSecretParamName(decodeParamComponentRepeated(encodedName))) {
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
export function maskSecrets(text) {
    const raw = text;
    if (typeof raw !== "string") {
        throw new TypeError("maskSecrets: text must be a string");
    }
    let maskedCount = 0;
    const mask = (render) => (match, ...groups) => {
        maskedCount += 1;
        return render(match, ...groups);
    };
    const privateKeyBlocks = maskPrivateKeyBlocks(raw);
    maskedCount += privateKeyBlocks.maskedCount;
    let result = privateKeyBlocks.maskedText;
    result = result.replace(AUTHORIZATION_VALUE, mask((_match, prefix) => `${prefix}${MASK_PLACEHOLDER}`));
    const assignments = maskSecretAssignments(result);
    maskedCount += assignments.maskedCount;
    result = assignments.maskedText;
    result = result.replace(BEARER_TOKEN, mask((_match, scheme) => `${scheme} ${MASK_PLACEHOLDER}`));
    result = result.replace(JWT_TOKEN, mask(() => MASK_PLACEHOLDER));
    result = result.replace(KNOWN_TOKEN_PREFIX, mask(() => MASK_PLACEHOLDER));
    result = result.replace(URL_USERINFO, mask((_match, prefix) => `${prefix}${MASK_PLACEHOLDER}@`));
    result = result.replace(URL_USERINFO_ENCODED, mask((_match, prefix) => `${prefix}${MASK_PLACEHOLDER}@`));
    result = result.replace(URL_PARAM, (_match, prefix, name, eq, value) => {
        const replaced = maskUrlParamMatch(prefix, name, eq, value);
        if (replaced !== _match)
            maskedCount += 1;
        return replaced;
    });
    // Bare encoded form: segment-shaped name=value with %XX in the name or
    // eq and no ?&#; prefix (AK228/AK263). Plain forms and empty values stay untouched.
    result = result.replace(BARE_URL_PARAM, (_match, prefix, name, eq, value) => {
        if ((!name.includes("%") && !eq.includes("%")) || value.length === 0)
            return _match;
        const replaced = maskUrlParamMatch(prefix, name, eq, value);
        if (replaced !== _match)
            maskedCount += 1;
        return replaced;
    });
    return { maskedText: result, maskedCount };
}
// --- 入力と reader 戻り値の実行時検証 (unknown 受け取り) ---
function isRecord(value) {
    return typeof value === "object" && value !== null && !Array.isArray(value);
}
/** reader が関数であるものとして受ける型述語（戻り値は parseReaderResult で実行時検証する）。 */
function isAssetReader(value) {
    return typeof value === "function";
}
/** AbortSignal と同じ受け口（aborted・addEventListener・removeEventListener）を持つかを構造で検査する。 */
function isSignalLike(value) {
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
function normalizeKind(value) {
    if (value === "script" || value === "js" || value === "javascript") {
        return "script";
    }
    if (value === "stylesheet" || value === "style" || value === "css") {
        return "stylesheet";
    }
    return null;
}
function positiveSafeIntegerOr(value, fallback) {
    return typeof value === "number" &&
        Number.isSafeInteger(value) &&
        value > 0
        ? value
        : fallback;
}
function parseLimits(input) {
    const limitsRaw = input["limits"];
    const limits = isRecord(limitsRaw) ? limitsRaw : {};
    return {
        maxScripts: positiveSafeIntegerOr(limits["maxScripts"], MAX_SCRIPT_COUNT),
        maxStylesheets: positiveSafeIntegerOr(limits["maxStylesheets"], MAX_STYLESHEET_COUNT),
        maxAssetBytes: positiveSafeIntegerOr(limits["maxAssetBytes"], MAX_ASSET_BYTES),
        maxTotalBytes: positiveSafeIntegerOr(limits["maxTotalBytes"], MAX_TOTAL_BYTES),
    };
}
function parseOptions(input) {
    if (!isRecord(input)) {
        throw new TypeError("fetchSameOriginAssets: options must be an object");
    }
    const pageUrlRaw = input["pageUrl"] ?? input["baseUrl"] ?? input["url"];
    if (typeof pageUrlRaw !== "string" || pageUrlRaw.length === 0) {
        throw new TypeError("fetchSameOriginAssets: pageUrl must be a string");
    }
    let parsedPage;
    try {
        parsedPage = new URL(pageUrlRaw);
    }
    catch {
        throw new TypeError("fetchSameOriginAssets: pageUrl is not a valid URL");
    }
    if (parsedPage.protocol !== "http:" && parsedPage.protocol !== "https:") {
        throw new TypeError("fetchSameOriginAssets: pageUrl must be http or https");
    }
    const readerRaw = input["reader"];
    if (!isAssetReader(readerRaw)) {
        throw new TypeError("fetchSameOriginAssets: reader must be a function");
    }
    const signalRaw = input["signal"];
    let signal;
    if (signalRaw === undefined || signalRaw === null) {
        signal = undefined;
    }
    else if (isSignalLike(signalRaw)) {
        signal = signalRaw;
    }
    else {
        throw new TypeError("fetchSameOriginAssets: signal must be an AbortSignal");
    }
    const timeoutRaw = input["timeoutMs"];
    let timeoutMs = DEFAULT_TIMEOUT_MS;
    if (timeoutRaw !== undefined) {
        if (typeof timeoutRaw !== "number" ||
            !Number.isInteger(timeoutRaw) ||
            timeoutRaw < 1 ||
            timeoutRaw > MAX_TIMEOUT_MS) {
            throw new TypeError("fetchSameOriginAssets: timeoutMs must be an integer in range");
        }
        timeoutMs = timeoutRaw;
    }
    const assetsRaw = input["assets"] ?? input["refs"];
    if (!Array.isArray(assetsRaw)) {
        throw new TypeError("fetchSameOriginAssets: assets must be an array");
    }
    const assets = assetsRaw.map((entry, index) => {
        if (!isRecord(entry)) {
            throw new TypeError(`fetchSameOriginAssets: assets[${String(index)}] must be an object`);
        }
        const urlRaw = entry["url"] ?? entry["href"] ?? entry["src"];
        if (typeof urlRaw !== "string" || urlRaw.length === 0) {
            throw new TypeError(`fetchSameOriginAssets: assets[${String(index)}].url must be a string`);
        }
        const kind = normalizeKind(entry["kind"] ?? entry["type"]);
        if (kind === null) {
            throw new TypeError(`fetchSameOriginAssets: assets[${String(index)}].kind is invalid`);
        }
        return { url: urlRaw, kind };
    });
    return {
        pageUrl: parsedPage.href,
        assets,
        reader: readerRaw,
        signal,
        timeoutMs,
        limits: parseLimits(input),
    };
}
function contentTypeMatches(contentType, kind) {
    const charset = CHARSET_PARAMETER.exec(contentType)?.[1];
    if (charset !== undefined && !/^utf-?8$/i.test(charset)) {
        return false;
    }
    const mediaType = contentType.split(";", 1)[0]?.trim().toLowerCase() ?? "";
    return kind === "script"
        ? SCRIPT_MEDIA_TYPE.test(mediaType)
        : mediaType === "text/css";
}
function invalidReaderResult(truncated, contentType) {
    return {
        ok: false,
        error: "invalid-reader-result",
        status: null,
        bodyText: null,
        truncated,
        contentType,
    };
}
function parseReaderResult(raw, kind) {
    if (!isRecord(raw)) {
        return invalidReaderResult(false, null);
    }
    const truncated = raw["truncated"] === true;
    const contentTypeRaw = raw["contentType"];
    const contentTypeEcho = typeof contentTypeRaw === "string" && contentTypeRaw.trim().length > 0
        ? contentTypeRaw
        : null;
    const statusRaw = raw["status"];
    if (typeof statusRaw !== "number" ||
        !Number.isInteger(statusRaw) ||
        statusRaw < 100 ||
        statusRaw > 599) {
        return invalidReaderResult(truncated, contentTypeEcho);
    }
    const bodyRaw = raw["bodyText"] ?? raw["text"] ?? raw["body"];
    let bodyText;
    if (typeof bodyRaw === "string") {
        bodyText = bodyRaw;
    }
    else if (bodyRaw instanceof Uint8Array) {
        bodyText = new TextDecoder().decode(bodyRaw);
    }
    else {
        return invalidReaderResult(truncated, contentTypeEcho);
    }
    if (contentTypeRaw !== undefined &&
        contentTypeRaw !== null &&
        typeof contentTypeRaw !== "string") {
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
    if (contentTypeEcho !== null &&
        !contentTypeMatches(contentTypeEcho, kind)) {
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
function errorMessage(err) {
    const message = err instanceof Error ? err.message : "reader-failed";
    const trimmed = message.trim().slice(0, MAX_ERROR_LENGTH);
    return trimmed.length > 0 ? trimmed : "reader-failed";
}
function readerCatchInfo(err) {
    const base = errorMessage(err);
    let status = null;
    let code = null;
    let truncated = false;
    let contentType = null;
    if (isRecord(err)) {
        const codeRaw = err["code"];
        if (typeof codeRaw === "string" && codeRaw.trim().length > 0) {
            code = codeRaw.trim().slice(0, 50);
        }
        else if (typeof codeRaw === "number" &&
            Number.isFinite(codeRaw)) {
            code = String(codeRaw);
        }
        const statusRaw = err["status"] ?? err["statusCode"];
        if (typeof statusRaw === "number" &&
            Number.isInteger(statusRaw) &&
            statusRaw >= 100 &&
            statusRaw <= 599) {
            status = statusRaw;
        }
        truncated = err["truncated"] === true;
        const contentTypeRaw = err["contentType"];
        if (typeof contentTypeRaw === "string" &&
            contentTypeRaw.trim().length > 0) {
            contentType = contentTypeRaw;
        }
    }
    const error = code !== null && code !== base
        ? `${code}: ${base}`.slice(0, MAX_ERROR_LENGTH)
        : base;
    return { error, status, truncated, contentType };
}
function isRedirectStatus(status) {
    return (status === 301 ||
        status === 302 ||
        status === 303 ||
        status === 307 ||
        status === 308);
}
/**
 * 同一オリジンの JS/CSS 本体を reader 経由で取得する。
 * 外部オリジンは取得せず external へ参照情報のみ返す。
 * 上限超過分は取得せず skipped として返す。1資産の失敗で全体を止めない。
 */
export async function fetchSameOriginAssets(input) {
    const rawInput = input;
    const options = parseOptions(rawInput);
    const page = new URL(options.pageUrl);
    const origin = page.origin;
    const fetched = [];
    const external = [];
    const seen = new Set();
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
        let resolved;
        try {
            resolved = new URL(asset.url, page);
        }
        catch {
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
        if ((resolved.protocol !== "http:" && resolved.protocol !== "https:") ||
            resolved.origin !== origin) {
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
        }
        else {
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
        let rawResult;
        try {
            rawResult = await options.reader({
                url: resolved.href,
                origin,
                kind: asset.kind,
                timeoutMs: options.timeoutMs,
                maxBytes: limits.maxAssetBytes,
                redirect: "error",
            });
        }
        catch (err) {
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
                sizeBytes: parsed.bodyText !== null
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
