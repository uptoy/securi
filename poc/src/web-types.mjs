// Securi共通の診断データ型。表示・判定モジュール間で共有し、重複定義しない。
// 外部データ（OSS出力・API応答）は unknown で受け取り、このモジュールの検証で絞る。
export function isRecord(value) {
    return typeof value === 'object' && value !== null && !Array.isArray(value);
}
/* ------------------------------------------------------------------ */
/* 診断スキーマ P0（18-TYPESCRIPT-SCHEMA.md。追加のみで既存型は不変）    */
/* ------------------------------------------------------------------ */
/** 診断スキーマ版。交換形式を変えるときに上げる（現行: 初版）。 */
export const DIAGNOSTIC_SCHEMA_VERSION = 1;
/** ScanJob の状態一覧。 */
export const SCAN_JOB_STATES = [
    'queued',
    'running',
    'completed',
    'partial',
    'failed',
    'cancelled',
];
/* ------------------------------------------------------------------ */
/* 実行時検証（unknown → 型 | null）                                    */
/*                                                                    */
/* 不正な入力は例外を投げず null を返す。生成物は既知の欄だけを含む    */
/* 新しい凍結オブジェクトとし、余分なキーは捨てる。文字列の必須欄は    */
/* 空白を除いた空欄でないことを要求し、両端の空白は取り除く。         */
/* ------------------------------------------------------------------ */
/** 空欄でない文字列なら両端を除いて返し、それ以外は null。 */
function nonEmptyString(value) {
    return typeof value === 'string' && value.trim() !== '' ? value.trim() : null;
}
/** 文字列そのまま（空文字可）。それ以外は null。自由文欄用。 */
function plainString(value) {
    return typeof value === 'string' ? value : null;
}
/**
 * null 可文字列欄の検証。欠落 / null は null（値なしとして有効）、
 * 空欄でない文字列は値を返す。不正な型・空欄は undefined で表す（＝検証失敗）。
 */
function nullableStringField(value) {
    if (value === undefined || value === null)
        return null;
    return typeof value === 'string' && value.trim() !== '' ? value.trim() : undefined;
}
/** null 必須欄の検証。欠落 / null のときだけ有効（true）。 */
function isNullField(value) {
    return value === undefined || value === null;
}
/** 空欄でない文字列の配列を複製して凍結する。不正要素があれば null。 */
function stringArray(value) {
    if (!Array.isArray(value))
        return null;
    const out = [];
    for (const item of value) {
        const text = nonEmptyString(item);
        if (text === null)
            return null;
        out.push(text);
    }
    return Object.freeze(out);
}
/** 非負の整数だけを受け付ける。 */
function countField(value) {
    return typeof value === 'number' && Number.isInteger(value) && value >= 0 ? value : null;
}
const AUDIT_MODE_VALUES = [
    'simple',
    'detailed',
    'public',
    'public-simple',
    'public-detailed',
    'verified',
];
function isAuditMode(value) {
    return typeof value === 'string' && AUDIT_MODE_VALUES.includes(value);
}
function isScanJobState(value) {
    return typeof value === 'string' && SCAN_JOB_STATES.includes(value);
}
/** Asset の実行時検証。不正な入力は null。 */
export function parseAsset(value) {
    if (!isRecord(value))
        return null;
    const id = nonEmptyString(value['id']);
    const scopeId = nonEmptyString(value['scopeId']);
    const origin = nonEmptyString(value['origin']);
    const observedAt = nonEmptyString(value['observedAt']);
    if (id === null || scopeId === null || origin === null || observedAt === null)
        return null;
    return Object.freeze({ id, scopeId, origin, observedAt });
}
/** Component の実行時検証。version の欠落は null として扱う。不正な入力は null。 */
export function parseComponent(value) {
    if (!isRecord(value))
        return null;
    const assetId = nonEmptyString(value['assetId']);
    const product = nonEmptyString(value['product']);
    const version = nullableStringField(value['version']);
    const evidenceIds = stringArray(value['evidenceIds']);
    if (assetId === null || product === null || version === undefined || evidenceIds === null) {
        return null;
    }
    return Object.freeze({ assetId, product, version, evidenceIds });
}
/** Scope の実行時検証。不正な入力は null。 */
export function parseScope(value) {
    if (!isRecord(value))
        return null;
    const id = nonEmptyString(value['id']);
    const allowedOrigins = stringArray(value['allowedOrigins']);
    const modeValue = value['mode'];
    const hostsValue = value['allowedHosts'];
    if (id === null || allowedOrigins === null || !isAuditMode(modeValue))
        return null;
    if (!Array.isArray(hostsValue))
        return null;
    const allowedHosts = [];
    for (const entry of hostsValue) {
        if (!isRecord(entry))
            return null;
        const host = nonEmptyString(entry['host']);
        const includeSubdomains = entry['includeSubdomains'];
        if (host === null || typeof includeSubdomains !== 'boolean')
            return null;
        allowedHosts.push(Object.freeze({ host, includeSubdomains }));
    }
    return Object.freeze({
        id,
        allowedHosts: Object.freeze(allowedHosts),
        allowedOrigins,
        mode: modeValue,
    });
}
/** Evidence の実行時検証。不正な入力は null。 */
export function parseEvidence(value) {
    if (!isRecord(value))
        return null;
    const id = nonEmptyString(value['id']);
    const source = nonEmptyString(value['source']);
    const toolVersion = nonEmptyString(value['toolVersion']);
    const observedAt = nonEmptyString(value['observedAt']);
    const digest = nonEmptyString(value['digest']);
    const redactedSummary = plainString(value['redactedSummary']);
    if (id === null ||
        source === null ||
        toolVersion === null ||
        observedAt === null ||
        digest === null ||
        redactedSummary === null) {
        return null;
    }
    return Object.freeze({ id, source, toolVersion, observedAt, digest, redactedSummary });
}
const CONFIDENCE_KEY_BY_LABEL = Object.freeze({
    confirmed: 'confirmed',
    estimated: 'estimated',
    unverified: 'unverified',
    '確認済み': 'confirmed',
    '推定': 'estimated',
    '未確認': 'unverified',
});
/** DiagnosticFinding の実行時検証。不正な入力は null。 */
export function parseDiagnosticFinding(value) {
    if (!isRecord(value))
        return null;
    const id = nonEmptyString(value['id']);
    const assetId = nonEmptyString(value['assetId']);
    const classification = nonEmptyString(value['classification']);
    const confidenceRaw = value['confidence'];
    const confidenceTrimmed = typeof confidenceRaw === 'string' ? confidenceRaw.trim() : null;
    const confidence = confidenceTrimmed !== null && Object.hasOwn(CONFIDENCE_KEY_BY_LABEL, confidenceTrimmed)
        ? CONFIDENCE_KEY_BY_LABEL[confidenceTrimmed]
        : undefined;
    const evidenceIds = stringArray(value['evidenceIds']);
    const references = stringArray(value['references']);
    const remediation = plainString(value['remediation']);
    if (id === null ||
        assetId === null ||
        classification === null ||
        confidence === undefined ||
        evidenceIds === null ||
        references === null ||
        remediation === null) {
        return null;
    }
    return Object.freeze({
        id,
        assetId,
        classification,
        confidence,
        evidenceIds,
        references,
        remediation,
    });
}
/** Coverage の実行時検証。不正な入力は null。 */
export function parseCoverage(value) {
    if (!isRecord(value))
        return null;
    const eligible = countField(value['eligible']);
    const attempted = countField(value['attempted']);
    const evaluated = countField(value['evaluated']);
    const unknownCount = countField(value['unknown']);
    const excluded = countField(value['excluded']);
    const reasons = stringArray(value['reasons']);
    if (eligible === null ||
        attempted === null ||
        evaluated === null ||
        unknownCount === null ||
        excluded === null ||
        reasons === null) {
        return null;
    }
    return Object.freeze({
        eligible,
        attempted,
        evaluated,
        unknown: unknownCount,
        excluded,
        reasons,
    });
}
/**
 * ScanJob の実行時検証。不正な入力は null。
 * 状態ごとに必須 / null 必須の欄が決まる（Queued は時刻なし、Failed は errorCode 必須など）。
 * null 必須欄の欠落は null として扱う。
 */
export function parseScanJob(value) {
    if (!isRecord(value))
        return null;
    const id = nonEmptyString(value['id']);
    const scopeId = nonEmptyString(value['scopeId']);
    const stateValue = value['state'];
    if (id === null || scopeId === null || !isScanJobState(stateValue))
        return null;
    const startedAtValue = value['startedAt'];
    const endedAtValue = value['endedAt'];
    const errorCodeValue = value['errorCode'];
    switch (stateValue) {
        case 'queued': {
            if (!isNullField(startedAtValue) || !isNullField(endedAtValue) || !isNullField(errorCodeValue)) {
                return null;
            }
            return Object.freeze({ id, scopeId, state: 'queued', startedAt: null, endedAt: null, errorCode: null });
        }
        case 'running': {
            const startedAt = nonEmptyString(startedAtValue);
            if (startedAt === null || !isNullField(endedAtValue) || !isNullField(errorCodeValue))
                return null;
            return Object.freeze({ id, scopeId, state: 'running', startedAt, endedAt: null, errorCode: null });
        }
        case 'completed': {
            const startedAt = nonEmptyString(startedAtValue);
            const endedAt = nonEmptyString(endedAtValue);
            if (startedAt === null || endedAt === null || !isNullField(errorCodeValue))
                return null;
            return Object.freeze({ id, scopeId, state: 'completed', startedAt, endedAt, errorCode: null });
        }
        case 'partial': {
            const startedAt = nonEmptyString(startedAtValue);
            const endedAt = nonEmptyString(endedAtValue);
            const errorCode = nullableStringField(errorCodeValue);
            if (startedAt === null || endedAt === null || errorCode === undefined)
                return null;
            return Object.freeze({ id, scopeId, state: 'partial', startedAt, endedAt, errorCode });
        }
        case 'failed': {
            const startedAt = nullableStringField(startedAtValue);
            const endedAt = nullableStringField(endedAtValue);
            const errorCode = nonEmptyString(errorCodeValue);
            if (startedAt === undefined || endedAt === undefined || errorCode === null)
                return null;
            return Object.freeze({ id, scopeId, state: 'failed', startedAt, endedAt, errorCode });
        }
        case 'cancelled': {
            const startedAt = nullableStringField(startedAtValue);
            const endedAt = nullableStringField(endedAtValue);
            if (startedAt === undefined || endedAt === undefined || !isNullField(errorCodeValue))
                return null;
            return Object.freeze({ id, scopeId, state: 'cancelled', startedAt, endedAt, errorCode: null });
        }
        default:
            return null;
    }
}
/** Asset かどうかの型ガード（検証に通れば true）。 */
export function isAsset(value) {
    return parseAsset(value) !== null;
}
/** Component かどうかの型ガード（検証に通れば true）。 */
export function isComponent(value) {
    return parseComponent(value) !== null;
}
/** Scope かどうかの型ガード（検証に通れば true）。 */
export function isScope(value) {
    return parseScope(value) !== null;
}
/** Evidence かどうかの型ガード（検証に通れば true）。 */
export function isEvidence(value) {
    return parseEvidence(value) !== null;
}
/** DiagnosticFinding かどうかの型ガード（検証に通れば true）。 */
export function isDiagnosticFinding(value) {
    return parseDiagnosticFinding(value) !== null;
}
/** Coverage かどうかの型ガード（検証に通れば true）。 */
export function isCoverage(value) {
    return parseCoverage(value) !== null;
}
/** ScanJob かどうかの型ガード（検証に通れば true）。 */
export function isScanJob(value) {
    return parseScanJob(value) !== null;
}
