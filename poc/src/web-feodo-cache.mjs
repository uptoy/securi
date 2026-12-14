// Feodo のローカルキャッシュを読み込み、整合性を検証する。通信は行わない。
// 実行時動作は従来の web-feodo-cache.mjs と同一に保つ。
// node:fs/promises / node:path / node:url は静的 import し、利用箇所では最小形だけを使う。
import { readFile as nodeReadFile, stat as nodeStat } from 'node:fs/promises';
import { join as nodeJoin } from 'node:path';
import { fileURLToPath as nodeFileURLToPath } from 'node:url';
import { FEODO_FAILURE_REASONS, prepareFeodoSnapshot, recordFeodoFailure } from './web-reputation.mjs';
import { isRecord } from './web-types.mjs';
async function readFile(path, encoding) {
    return encoding === undefined ? nodeReadFile(path) : nodeReadFile(path, 'utf8');
}
const stat = async (path) => nodeStat(path);
const join = (...parts) => nodeJoin(...parts);
const fileURLToPath = (url) => nodeFileURLToPath(url);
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
