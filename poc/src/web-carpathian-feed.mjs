// Carpathian の脅威フィード（マニフェストと IP 一覧）を定期取得し、検証済みスナップショットを供給する。
// 実行時動作は従来の web-carpathian-feed.mjs と同一に保つ。
// node:crypto / node:buffer は静的 import で型を受ける（web-dynamic.mts と同じ作法）。
import { Buffer } from 'node:buffer';
import { createHash } from 'node:crypto';
import { MAX_LIST_BYTES, MAX_MANIFEST_BYTES, projectCarpathian } from './carpathian-projection.mjs';
import { prepareCarpathianSnapshot, validateReputationSnapshot } from './web-reputation.mjs';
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
    return Buffer.concat(chunks);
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
            const bytes = Buffer.from(JSON.stringify(projected) + '\n');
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
