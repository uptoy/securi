/**
 * 複数OSSの所見を共通形式で受け取り、重複排除と矛盾処理を行う純粋関数モジュール。
 * - 重複キー: CVEありは (対象URL正規化, CVE, 項目ID, 検出位置の要約)、なしは (対象URL正規化, 項目ID, 検出位置の要約)。同じCVEでも項目や位置が違う所見は統合しない（R14-09）
 * - 本モジュールは診断経路（src/bin）からは未配線である。配線する場合は上記キーのまま統合範囲を確認すること
 * - 同一キーは1件に統合し、検出ツールを集約、信頼度は最大、深刻度は根拠付きの最大を採用
 * - 深刻度や有無が食い違う場合は確定せず conflict: true を付けて判断保留とする
 * - 入力順に依存しない決定的な結果 (ソートキーはコードユニット順で明示)
 */
function compareString(a, b) {
    return a < b ? -1 : a > b ? 1 : 0;
}
function sortedUnique(values) {
    return [...new Set(values)].sort(compareString);
}
function nonEmptyStrings(values) {
    const out = [];
    for (const value of values) {
        if (value === undefined)
            continue;
        const trimmed = value.trim();
        if (trimmed !== "")
            out.push(trimmed);
    }
    return out;
}
function firstNonEmptyUrl(f) {
    if (f.targetUrl !== undefined && f.targetUrl.trim() !== "")
        return f.targetUrl;
    if (f.url !== undefined)
        return f.url;
    return f.targetUrl ?? "";
}
// --- 機密クエリの除去 ---
const SENSITIVE_EXACT_KEYS = new Set([
    "password",
    "passwd",
    "pwd",
    "pass",
    "secret",
    "client_secret",
    "token",
    "access_token",
    "refresh_token",
    "id_token",
    "auth_token",
    "session_token",
    "api_key",
    "apikey",
    "api-key",
    "x-api-key",
    "private_key",
    "privatekey",
    "authorization",
    "auth",
    "credential",
    "credentials",
    "session",
    "sessionid",
    "session_id",
    "sid",
    "jsessionid",
    "cookie",
    "signature",
    "awsaccesskeyid",
]);
const SENSITIVE_SUBSTRINGS = [
    "token",
    "secret",
    "password",
    "passwd",
    "apikey",
    "api_key",
    "api-key",
    "private_key",
    "privatekey",
    "credential",
    "signature",
    "sessionid",
    "session_id",
    "session",
    "refresh",
];
export function isSensitiveQueryKey(key) {
    const k = key.trim().toLowerCase();
    if (k === "")
        return false;
    if (SENSITIVE_EXACT_KEYS.has(k))
        return true;
    return SENSITIVE_SUBSTRINGS.some((s) => k.includes(s));
}
// --- URL正規化 ---
function normalizeFallbackUrl(trimmed) {
    const hashIndex = trimmed.indexOf("#");
    let s = hashIndex >= 0 ? trimmed.slice(0, hashIndex) : trimmed;
    const schemeIndex = s.indexOf("://");
    if (schemeIndex >= 0) {
        const afterScheme = s.slice(schemeIndex + 3);
        const atIndex = afterScheme.indexOf("@");
        const slashIndex = afterScheme.indexOf("/");
        if (atIndex >= 0 && (slashIndex < 0 || atIndex < slashIndex)) {
            s = s.slice(0, schemeIndex + 3) + afterScheme.slice(atIndex + 1);
        }
    }
    const queryIndex = s.indexOf("?");
    let base = s;
    const pairs = [];
    if (queryIndex >= 0) {
        base = s.slice(0, queryIndex);
        const queryPart = s.slice(queryIndex + 1);
        if (queryPart !== "") {
            for (const pair of queryPart.split("&")) {
                if (pair === "")
                    continue;
                const eqIndex = pair.indexOf("=");
                const rawKey = eqIndex >= 0 ? pair.slice(0, eqIndex) : pair;
                const rawValue = eqIndex >= 0 ? pair.slice(eqIndex + 1) : "";
                let decodedKey = rawKey;
                try {
                    decodedKey = decodeURIComponent(rawKey);
                }
                catch {
                    decodedKey = rawKey;
                }
                if (!isSensitiveQueryKey(decodedKey))
                    pairs.push([rawKey, rawValue]);
            }
            pairs.sort((a, b) => compareString(a[0], b[0]) || compareString(a[1], b[1]));
        }
    }
    let out = pairs.length > 0
        ? `${base}?${pairs.map(([k, v]) => (v === "" ? k : `${k}=${v}`)).join("&")}`
        : base;
    if (out.length > 1 && out.endsWith("/")) {
        out = out.replace(/\/+$/, "");
        if (out === "")
            out = "/";
    }
    return out;
}
/**
 * URLを重複判定用に正規化する。
 * 末尾スラッシュ・フラグメント・既定ポート・クエリ順序を吸収し、
 * 機密クエリと userinfo を除去する (機密を結果に含めない)。
 */
export function normalizeUrl(raw) {
    const trimmed = raw.trim();
    if (trimmed === "")
        return "";
    let parsed;
    try {
        parsed = new URL(trimmed);
    }
    catch {
        return normalizeFallbackUrl(trimmed);
    }
    parsed.username = "";
    parsed.password = "";
    parsed.hash = "";
    if ((parsed.protocol === "http:" && parsed.port === "80") ||
        (parsed.protocol === "https:" && parsed.port === "443") ||
        (parsed.protocol === "ws:" && parsed.port === "80") ||
        (parsed.protocol === "wss:" && parsed.port === "443")) {
        parsed.port = "";
    }
    if (parsed.pathname.length > 1 && parsed.pathname.endsWith("/")) {
        const stripped = parsed.pathname.replace(/\/+$/, "");
        parsed.pathname = stripped === "" ? "/" : stripped;
    }
    const entries = [];
    parsed.searchParams.forEach((value, key) => {
        if (!isSensitiveQueryKey(key))
            entries.push([key, value]);
    });
    entries.sort((a, b) => compareString(a[0], b[0]) || compareString(a[1], b[1]));
    const queryString = new URLSearchParams(entries).toString();
    parsed.search = queryString === "" ? "" : `?${queryString}`;
    return parsed.toString();
}
// --- 深刻度 ---
const SEVERITY_ALIASES = {
    critical: "critical",
    crit: "critical",
    severe: "critical",
    "重大": "critical",
    "深刻": "critical",
    high: "high",
    "高": "high",
    medium: "medium",
    med: "medium",
    moderate: "medium",
    "中": "medium",
    low: "low",
    "低": "low",
    info: "info",
    informational: "info",
    information: "info",
    "情報": "info",
    none: "none",
    clean: "none",
    "なし": "none",
    unknown: "unknown",
};
export function normalizeSeverity(raw) {
    if (raw === undefined)
        return undefined;
    if (typeof raw === "number") {
        if (!Number.isFinite(raw))
            return undefined;
        if (raw >= 9)
            return "critical";
        if (raw >= 7)
            return "high";
        if (raw >= 4)
            return "medium";
        if (raw > 0)
            return "low";
        return "none";
    }
    const t = raw.trim().toLowerCase();
    if (t === "")
        return undefined;
    return SEVERITY_ALIASES[t] ?? "unknown";
}
/**
 * 深刻度の順位（重複排除・採用判定用の尺度。critical 5 〜 none 0、unknown -1）。
 *
 * 契約: 入力は正規化済みの Severity のみ。none は「評価して深刻度なし」
 * （CVSS 0 や "なし" 等の別名から来る）で、情報なしの unknown より上位に置く。
 * adoptSeverity は unknown を採用候補から除くため、none が候補として残る。
 * web-types.mts の表示用尺度（critical 4 〜 info 0、未知一律 -1 で none を持たない）
 * とは別物であり、絶対値を混用しないこと。絶対値は web-finding-dedup テストで固定する。
 */
export function severityRank(severity) {
    switch (severity) {
        case "critical":
            return 5;
        case "high":
            return 4;
        case "medium":
            return 3;
        case "low":
            return 2;
        case "info":
            return 1;
        case "none":
            return 0;
        case "unknown":
            return -1;
    }
}
// --- 信頼度 ---
function clampConfidence(value) {
    return Math.min(1, Math.max(0, value));
}
function normalizeConfidence(raw) {
    if (raw === undefined)
        return undefined;
    if (typeof raw === "number") {
        if (!Number.isFinite(raw))
            return undefined;
        if (raw > 1 && raw <= 100)
            return raw / 100;
        return clampConfidence(raw);
    }
    const t = raw.trim().toLowerCase();
    if (t === "")
        return undefined;
    if (t.endsWith("%")) {
        const n = Number(t.slice(0, -1));
        return Number.isFinite(n) ? clampConfidence(n / 100) : undefined;
    }
    const n = Number(t);
    if (t !== "" && Number.isFinite(n))
        return normalizeConfidence(n);
    switch (t) {
        case "high":
            return 0.9;
        case "medium":
        case "med":
            return 0.5;
        case "low":
            return 0.3;
        default:
            return undefined;
    }
}
// --- 位置要約・CVE/CWE・有無 ---
export function summarizeLocation(raw) {
    if (raw === undefined)
        return "";
    return raw.trim().replace(/\s+/g, " ").toLowerCase().slice(0, 120);
}
export function normalizeCve(raw) {
    if (raw === undefined)
        return "";
    return raw.trim().toUpperCase();
}
function normalizeCwes(raw) {
    if (raw === undefined)
        return [];
    const parts = raw
        .split(",")
        .map((p) => p.trim().toUpperCase())
        .filter((p) => p !== "");
    return sortedUnique(parts);
}
const PRESENT_TRUE_STATUSES = new Set([
    "present",
    "found",
    "confirmed",
    "positive",
    "vulnerable",
    "detected",
    "exists",
]);
const PRESENT_FALSE_STATUSES = new Set([
    "absent",
    "not_found",
    "notfound",
    "no_issue",
    "clean",
    "none",
    "negative",
    "not_detected",
    "undetected",
]);
function presentOf(f, severity) {
    if (typeof f.present === "boolean")
        return f.present;
    const status = (f.status ?? "").trim().toLowerCase();
    if (PRESENT_FALSE_STATUSES.has(status))
        return false;
    if (PRESENT_TRUE_STATUSES.has(status))
        return true;
    if (status.includes("not") &&
        (status.includes("found") || status.includes("detect"))) {
        return false;
    }
    if (severity !== undefined && severity !== "unknown") {
        return severity !== "none";
    }
    return undefined;
}
// --- 正規化と統合 ---
function normalizeFinding(f) {
    const checkId = (f.checkId ?? f.itemId ?? "").trim();
    const severity = normalizeSeverity(f.severity);
    const evidences = nonEmptyStrings([
        f.evidence,
        ...(f.evidences ?? []),
    ]);
    const tools = nonEmptyStrings([
        f.tool,
        f.detector,
        f.source,
        ...(f.tools ?? []),
        ...(f.sources ?? []),
    ]);
    const locations = nonEmptyStrings([f.location ?? f.position]);
    return {
        normalizedUrl: normalizeUrl(firstNonEmptyUrl(f)),
        checkId,
        cve: normalizeCve(f.cve),
        cwes: normalizeCwes(f.cwe),
        severity,
        grounded: evidences.length > 0,
        evidences,
        tools,
        locations,
        locationSummary: summarizeLocation(f.location ?? f.position),
        confidence: normalizeConfidence(f.confidence),
        present: presentOf(f, severity),
    };
}
function dedupKey(n) {
    if (n.cve !== "") {
        return `cve:${n.normalizedUrl}|${n.cve}|${n.checkId.toLowerCase()}|${n.locationSummary}`;
    }
    return `loc:${n.normalizedUrl}|${n.checkId.toLowerCase()}|${n.locationSummary}`;
}
function adoptSeverity(group) {
    const groundedKnown = [];
    const allKnown = [];
    let hasUnknown = false;
    for (const item of group) {
        if (item.severity === undefined)
            continue;
        if (item.severity === "unknown") {
            hasUnknown = true;
            continue;
        }
        allKnown.push(item.severity);
        if (item.grounded)
            groundedKnown.push(item.severity);
    }
    const pool = groundedKnown.length > 0 ? groundedKnown : allKnown;
    if (pool.length === 0) {
        return hasUnknown ? "unknown" : undefined;
    }
    let best;
    for (const candidate of pool) {
        if (best === undefined || severityRank(candidate) > severityRank(best)) {
            best = candidate;
        }
    }
    return best;
}
function mergeGroup(key, group) {
    const normalizedUrl = group[0]?.normalizedUrl ?? "";
    const tools = sortedUnique(group.flatMap((item) => item.tools));
    const evidences = sortedUnique(group.flatMap((item) => item.evidences));
    const locations = sortedUnique(group.flatMap((item) => item.locations));
    let confidence = 0;
    for (const item of group) {
        if (item.confidence !== undefined && item.confidence > confidence) {
            confidence = item.confidence;
        }
    }
    const severities = [
        ...new Set(group.flatMap((item) => item.severity !== undefined ? [item.severity] : [])),
    ].sort((a, b) => severityRank(b) - severityRank(a) || compareString(a, b));
    const knownSeverities = severities.filter((s) => s !== "unknown");
    const presentValues = [
        ...new Set(group.flatMap((item) => item.present !== undefined ? [item.present] : [])),
    ];
    const conflictReasons = [];
    if (knownSeverities.length > 1)
        conflictReasons.push("severity_mismatch");
    if (presentValues.length > 1)
        conflictReasons.push("presence_mismatch");
    conflictReasons.sort(compareString);
    const adopted = adoptSeverity(group);
    const checkIds = sortedUnique(group.flatMap((item) => (item.checkId !== "" ? [item.checkId] : [])));
    const checkId = checkIds[0] ?? "";
    const cves = sortedUnique(group.flatMap((item) => (item.cve !== "" ? [item.cve] : [])));
    const cve = cves[0] ?? "";
    const allCwes = sortedUnique(group.flatMap((item) => item.cwes));
    const cweJoined = allCwes.join(",");
    const summaries = sortedUnique(group.flatMap((item) => item.locationSummary !== "" ? [item.locationSummary] : []));
    const locationSummary = summaries[0] ?? "";
    const presentOut = presentValues.length === 1 ? presentValues[0] : undefined;
    return {
        key,
        targetUrl: normalizedUrl,
        normalizedUrl,
        ...(checkId !== "" ? { checkId } : {}),
        ...(cve !== "" ? { cve } : {}),
        ...(cweJoined !== "" ? { cwe: cweJoined } : {}),
        ...(adopted !== undefined ? { severity: adopted } : {}),
        severities,
        confidence,
        tools,
        evidences,
        locations,
        locationSummary,
        ...(presentOut !== undefined ? { present: presentOut } : {}),
        conflict: conflictReasons.length > 0,
        conflictReasons,
        count: group.length,
    };
}
// ソートキー: (正規化URL, CVE, 項目ID小文字, 位置要約, キー)。
// localeCompare は使わずコードユニット順で決定的にする。
function compareDedup(a, b) {
    return (compareString(a.normalizedUrl, b.normalizedUrl) ||
        compareString(a.cve ?? "", b.cve ?? "") ||
        compareString((a.checkId ?? "").toLowerCase(), (b.checkId ?? "").toLowerCase()) ||
        compareString(a.locationSummary, b.locationSummary) ||
        compareString(a.key, b.key));
}
/**
 * 複数OSSの所見を重複排除・統合する純粋関数。
 * 入力には依存せず (入力を書き換えない)、入力順に依存しない決定的な結果を返す。
 * 深刻度や有無が食い違う同一キーは確定せず conflict: true として残す。
 */
export function deduplicateFindings(findings) {
    const groups = new Map();
    for (const raw of findings) {
        const normalized = normalizeFinding(raw);
        const key = dedupKey(normalized);
        const existing = groups.get(key);
        if (existing !== undefined) {
            existing.push(normalized);
        }
        else {
            groups.set(key, [normalized]);
        }
    }
    const results = [];
    for (const [key, group] of groups) {
        results.push(mergeGroup(key, group));
    }
    results.sort(compareDedup);
    return results;
}
