// Carpathian の脅威フィード（マニフェストと IP 一覧）を定期取得し、検証済みスナップショットを供給する。
// 実行時動作は従来の web-carpathian-feed.mjs と同一に保つ。
// @types/node が無いため、node:crypto / node:buffer は文字列指定子の動的読込で最小型に絞り、
// 未移行の web-reputation.mjs（prepareCarpathianSnapshot / validateReputationSnapshot）は
// 実行時 import のまま最小の局所型へ絞る（carpathian-projection.mts / web-feodo-cache.mts と同じ作法）。
import { MAX_LIST_BYTES, MAX_MANIFEST_BYTES, projectCarpathian } from './carpathian-projection.mjs';
import { isRecord } from './web-types.mjs';
function isCreateHashFn(value) {
    return typeof value === 'function';
}
function isFunctionRecord(value) {
    return typeof value === 'function';
}
function isBufferConcatFn(value) {
    return typeof value === 'function';
}
function isBufferFromFn(value) {
    return typeof value === 'function';
}
function isPrepareCarpathianSnapshotFn(value) {
    return typeof value === 'function';
}
function isValidateReputationSnapshotFn(value) {
    return typeof value === 'function';
}
function isRequestRedirect(value) {
    return value === 'follow' || value === 'error' || value === 'manual';
}
/** 既定の fetch。呼び出し時に global fetch を解決し、テストの差し替えに追従する。 */
const defaultFetchImpl = async (url, init) => {
    if (!isRequestRedirect(init.redirect)) {
        throw new TypeError('Carpathian feed redirect must be follow, error, or manual.');
    }
    const response = await globalThis.fetch(url, { method: init.method, redirect: init.redirect, signal: init.signal });
    if (response.body === null) {
        return { ok: response.ok, body: null };
    }
    const body = response.body;
    return {
        ok: response.ok,
        body: {
            getReader: () => {
                const reader = body.getReader();
                return {
                    read: async () => {
                        const result = await reader.read();
                        return result.done ? { done: true } : { done: false, value: result.value };
                    },
                    cancel: () => reader.cancel(),
                    releaseLock: () => { reader.releaseLock(); },
                };
            },
        },
    };
};
const cryptoSpecifier = 'node:crypto';
const cryptoModule = await import(cryptoSpecifier);
const createHashValue = isRecord(cryptoModule) ? cryptoModule['createHash'] : undefined;
if (!isCreateHashFn(createHashValue)) {
    throw new TypeError('node:crypto の createHash を取得できませんでした');
}
const createHash = createHashValue;
const bufferSpecifier = 'node:buffer';
const bufferModule = await import(bufferSpecifier);
const bufferValue = isRecord(bufferModule) ? bufferModule['Buffer'] : undefined;
if (!isFunctionRecord(bufferValue)) {
    throw new TypeError('node:buffer の Buffer を取得できませんでした');
}
const bufferConcatValue = bufferValue['concat'];
if (!isBufferConcatFn(bufferConcatValue)) {
    throw new TypeError('node:buffer の Buffer.concat を取得できませんでした');
}
const bufferConcat = bufferConcatValue;
const bufferFromValue = bufferValue['from'];
if (!isBufferFromFn(bufferFromValue)) {
    throw new TypeError('node:buffer の Buffer.from を取得できませんでした');
}
const bufferFrom = bufferFromValue;
const reputationSpecifier = './web-reputation.mjs';
const reputationModule = await import(reputationSpecifier);
const prepareCarpathianSnapshotValue = isRecord(reputationModule) ? reputationModule['prepareCarpathianSnapshot'] : undefined;
if (!isPrepareCarpathianSnapshotFn(prepareCarpathianSnapshotValue)) {
    throw new TypeError('./web-reputation.mjs の prepareCarpathianSnapshot を取得できませんでした');
}
const prepareCarpathianSnapshot = prepareCarpathianSnapshotValue;
const validateReputationSnapshotValue = isRecord(reputationModule) ? reputationModule['validateReputationSnapshot'] : undefined;
if (!isValidateReputationSnapshotFn(validateReputationSnapshotValue)) {
    throw new TypeError('./web-reputation.mjs の validateReputationSnapshot を取得できませんでした');
}
const validateReputationSnapshot = validateReputationSnapshotValue;
const origin = 'https://api.carpathian.ai/public/threat-intel/';
const refreshInterval = 50 * 60_000;
const failureInterval = 10 * 60_000;
const sha256 = (bytes) => createHash('sha256').update(bytes).digest('hex');
async function fetchBounded(fetchImpl, name, maxBytes, signal) {
    const response = await fetchImpl(origin + name, { method: 'GET', redirect: 'error', signal });
    if (!response.ok || !response.body)
        throw new Error('Carpathian feed unavailable.');
    const reader = response.body.getReader();
    const chunks = [];
    let length = 0;
    try {
        for (;;) {
            const { value, done } = await reader.read();
            if (done)
                break;
            const chunk = value;
            length += chunk.length;
            if (length > maxBytes)
                throw new Error('Carpathian feed exceeds size limit.');
            chunks.push(chunk);
        }
    }
    finally {
        await reader.cancel().catch(() => { });
        reader.releaseLock();
    }
    return bufferConcat(chunks);
}
// No target, caller identity, or request headers enter the provider request.
export function createCarpathianFeed({ initial, fetchImpl = defaultFetchImpl, now = Date.now } = {}) {
    validateReputationSnapshot(initial, 'carpathian');
    let current = initial;
    let pending;
    let refreshAt = 0;
    async function refresh() {
        try {
            const signal = AbortSignal.timeout(3500);
            const manifest = await fetchBounded(fetchImpl, 'manifest', MAX_MANIFEST_BYTES, signal);
            const raw = await fetchBounded(fetchImpl, 'blocklist.txt', MAX_LIST_BYTES, signal);
            const projected = projectCarpathian(manifest, raw, sha256(raw), now());
            const bytes = bufferFrom(JSON.stringify(projected) + '\n');
            const latest = prepareCarpathianSnapshot(bytes, sha256(bytes));
            if (!current || latest.generatedAt >= current.generatedAt)
                current = latest;
            const checkedAt = now();
            refreshAt = Math.min(checkedAt + refreshInterval, Math.max(checkedAt + failureInterval, Date.parse(current.expiresAt)));
        }
        catch {
            refreshAt = now() + failureInterval;
        }
        return current;
    }
    return async () => {
        if (now() < refreshAt)
            return current;
        pending ??= refresh().finally(() => { pending = undefined; });
        return pending;
    };
}
