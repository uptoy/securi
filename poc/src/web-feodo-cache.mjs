// Feodo のローカルキャッシュを読み込み、整合性を検証する。通信は行わない。
// 実行時動作は従来の web-feodo-cache.mjs と同一に保つ。
// @types/node が無いため、node:fs/promises / node:path / node:url は
// 文字列指定子の動的読込で最小型に絞る（loadFeodoCache と readMeta は非同期 API のため
// top-level await で初期化時に読む）。未移行の web-reputation.mjs（FEODO_FAILURE_REASONS /
// prepareFeodoSnapshot / recordFeodoFailure）は実行時 import のままにし、最小の局所型へ絞る。
import { isRecord } from './web-types.mjs';
function isReadFileFn(value) {
    return typeof value === 'function';
}
function isStatFn(value) {
    return typeof value === 'function';
}
function isJoinFn(value) {
    return typeof value === 'function';
}
function isFileUrlToPathFn(value) {
    return typeof value === 'function';
}
function isStringRecord(value) {
    return isRecord(value) && Object.values(value).every((entry) => typeof entry === 'string');
}
function isPrepareFeodoSnapshotFn(value) {
    return typeof value === 'function';
}
function isRecordFeodoFailureFn(value) {
    return typeof value === 'function';
}
const fsPromisesSpecifier = 'node:fs/promises';
const fsPromisesModule = await import(fsPromisesSpecifier);
const readFileUtf8Value = isRecord(fsPromisesModule) ? fsPromisesModule['readFile'] : undefined;
if (!isReadFileFn(readFileUtf8Value)) {
    throw new TypeError('node:fs/promises の readFile を取得できませんでした');
}
const readFile = readFileUtf8Value;
const statValue = isRecord(fsPromisesModule) ? fsPromisesModule['stat'] : undefined;
if (!isStatFn(statValue)) {
    throw new TypeError('node:fs/promises の stat を取得できませんでした');
}
const stat = statValue;
const pathSpecifier = 'node:path';
const pathModule = await import(pathSpecifier);
const joinValue = isRecord(pathModule) ? pathModule['join'] : undefined;
if (!isJoinFn(joinValue)) {
    throw new TypeError('node:path の join を取得できませんでした');
}
const join = joinValue;
const urlSpecifier = 'node:url';
const urlModule = await import(urlSpecifier);
const fileUrlToPathValue = isRecord(urlModule) ? urlModule['fileURLToPath'] : undefined;
if (!isFileUrlToPathFn(fileUrlToPathValue)) {
    throw new TypeError('node:url の fileURLToPath を取得できませんでした');
}
const fileURLToPath = fileUrlToPathValue;
const reputationSpecifier = './web-reputation.mjs';
const reputationModule = await import(reputationSpecifier);
const feodoFailureReasonsValue = isRecord(reputationModule) ? reputationModule['FEODO_FAILURE_REASONS'] : undefined;
if (!isStringRecord(feodoFailureReasonsValue)) {
    throw new TypeError('./web-reputation.mjs の FEODO_FAILURE_REASONS を取得できませんでした');
}
const FEODO_FAILURE_REASONS = feodoFailureReasonsValue;
const prepareFeodoSnapshotValue = isRecord(reputationModule) ? reputationModule['prepareFeodoSnapshot'] : undefined;
if (!isPrepareFeodoSnapshotFn(prepareFeodoSnapshotValue)) {
    throw new TypeError('./web-reputation.mjs の prepareFeodoSnapshot を取得できませんでした');
}
const prepareFeodoSnapshot = prepareFeodoSnapshotValue;
const recordFeodoFailureValue = isRecord(reputationModule) ? reputationModule['recordFeodoFailure'] : undefined;
if (!isRecordFeodoFailureFn(recordFeodoFailureValue)) {
    throw new TypeError('./web-reputation.mjs の recordFeodoFailure を取得できませんでした');
}
const recordFeodoFailure = recordFeodoFailureValue;
export const DEFAULT_FEODO_DIR = fileURLToPath(new URL('../data/feodo/', import.meta.url));
export const FEODO_DATA_FILE = 'ipblocklist_recommended.txt';
export const FEODO_META_FILE = 'metadata.json';
export const META_FORMAT = 'feodo-cache/1';
export const MAX_BYTES = 512 * 1024;
function errorCode(error) {
    return isRecord(error) ? error['code'] : undefined;
}
export async function readMeta(dir) {
    let text;
    try {
        text = await readFile(join(dir, FEODO_META_FILE), 'utf8');
    }
    catch (error) {
        return errorCode(error) === 'ENOENT' ? { missing: true } : {};
    }
    try {
        const meta = JSON.parse(text);
        return isRecord(meta) && meta['format'] === META_FORMAT ? { meta } : {};
    }
    catch {
        return {};
    }
}
// キャッシュを読み、照合用のスナップショット（または未照合の理由）を返す。キャッシュが無ければ undefined。
export async function loadFeodoCache(dir = DEFAULT_FEODO_DIR) {
    const { meta, missing } = await readMeta(dir);
    if (missing)
        return undefined;
    if (!meta)
        return recordFeodoFailure({ reason: 'cache-invalid' });
    const lastAttemptValue = meta.lastAttempt;
    const lastAttempt = isRecord(lastAttemptValue) ? lastAttemptValue : null;
    const lastSuccessValue = meta.lastSuccess;
    const lastSuccess = isRecord(lastSuccessValue) ? lastSuccessValue : null;
    if (lastAttempt?.outcome === 'failed') {
        const reasonValue = lastAttempt.reason;
        const reason = typeof reasonValue === 'string' && reasonValue !== 'cache-invalid' && Object.hasOwn(FEODO_FAILURE_REASONS, reasonValue)
            ? reasonValue
            : 'cache-invalid';
        return recordFeodoFailure({ attemptedAt: lastAttempt.at, reason, previous: lastSuccess });
    }
    if (lastAttempt?.outcome !== 'ok' || typeof lastSuccess?.sha256 !== 'string')
        return recordFeodoFailure({ reason: 'cache-invalid' });
    const success = lastSuccess;
    const attempt = lastAttempt;
    const collectedAtValue = success.collectedAt;
    const sha256Value = success.sha256;
    const attemptAtValue = attempt.at;
    if (typeof collectedAtValue !== 'string' || typeof sha256Value !== 'string')
        return recordFeodoFailure({ reason: 'cache-invalid' });
    try {
        const path = join(dir, FEODO_DATA_FILE);
        if ((await stat(path)).size > MAX_BYTES)
            return recordFeodoFailure({ reason: 'cache-invalid' });
        const body = await readFile(path);
        const snapshot = prepareFeodoSnapshot(body, collectedAtValue, sha256Value);
        if (success.publishedAt !== snapshot.publishedAt || success.expiresAt !== snapshot.expiresAt
            || success.entries !== snapshot.entries || success.bytes !== body.length
            || success.file !== FEODO_DATA_FILE || !(Date.parse(typeof attemptAtValue === 'string' ? attemptAtValue : '') <= Date.parse(snapshot.collectedAt))) {
            return recordFeodoFailure({ reason: 'cache-invalid' });
        }
        return snapshot;
    }
    catch {
        return recordFeodoFailure({ reason: 'cache-invalid' });
    }
}
