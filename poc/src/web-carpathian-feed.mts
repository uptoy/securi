// Carpathian の脅威フィード（マニフェストと IP 一覧）を定期取得し、検証済みスナップショットを供給する。
// 実行時動作は従来の web-carpathian-feed.mjs と同一に保つ。
// node:crypto / node:buffer は静的 import で型を受ける（web-dynamic.mts と同じ作法）。
import { Buffer } from 'node:buffer';
import { createHash } from 'node:crypto';
import { MAX_LIST_BYTES, MAX_MANIFEST_BYTES, projectCarpathian } from './carpathian-projection.mjs';
import { prepareCarpathianSnapshot, validateReputationSnapshot } from './web-reputation.mjs';

/** prepareCarpathianSnapshot の戻り値（web-reputation.mjs の verifiedSnapshot メタデータ）。 */
export interface CarpathianSnapshotView {
  readonly generatedAt: string;
  readonly expiresAt: string;
  readonly digest: string;
  readonly originSha256: string;
  readonly entries: number;
}

interface FetchReaderLike {
  read(): Promise<
    | { readonly done: true; readonly value?: undefined }
    | { readonly done: false; readonly value: Uint8Array }
  >;
  cancel(): Promise<unknown>;
  releaseLock(): void;
}
interface FetchResponseLike {
  readonly ok: boolean;
  readonly body: { getReader(): FetchReaderLike } | null;
}
interface FetchInitLike {
  readonly method: string;
  readonly redirect: string;
  readonly signal: AbortSignal;
}
type FetchLike = (url: string, init: FetchInitLike) => Promise<FetchResponseLike>;

export interface CarpathianFeedOptions {
  readonly initial?: CarpathianSnapshotView | undefined;
  readonly fetchImpl?: FetchLike;
  readonly now?: () => number;
}
export type CarpathianFeed = () => Promise<CarpathianSnapshotView | undefined>;

function isRequestRedirect(value: string): value is RequestRedirect {
  return value === 'follow' || value === 'error' || value === 'manual';
}

/** 既定の fetch。呼び出し時に global fetch を解決し、テストの差し替えに追従する。 */
const defaultFetchImpl: FetchLike = async (url, init) => {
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
const sha256 = (bytes: Uint8Array): string => createHash('sha256').update(bytes).digest('hex');

async function fetchBounded(fetchImpl: FetchLike, name: string, maxBytes: number, signal: AbortSignal): Promise<Buffer> {
  const response = await fetchImpl(origin + name, { method: 'GET', redirect: 'error', signal });
  if (!response.ok || !response.body) throw new Error('Carpathian feed unavailable.');
  const reader = response.body.getReader();
  const chunks: Uint8Array[] = [];
  let length = 0;
  try {
    for (;;) {
      const { value, done } = await reader.read();
      if (done) break;
      const chunk: Uint8Array = value;
      length += chunk.length;
      if (length > maxBytes) throw new Error('Carpathian feed exceeds size limit.');
      chunks.push(chunk);
    }
  } finally {
    await reader.cancel().catch(() => {});
    reader.releaseLock();
  }
  return Buffer.concat(chunks);
}

// No target, caller identity, or request headers enter the provider request.
export function createCarpathianFeed({ initial, fetchImpl = defaultFetchImpl, now = Date.now }: CarpathianFeedOptions = {}): CarpathianFeed {
  validateReputationSnapshot(initial, 'carpathian');
  let current: CarpathianSnapshotView | undefined = initial;
  let pending: Promise<CarpathianSnapshotView | undefined> | undefined;
  let refreshAt = 0;
  async function refresh(): Promise<CarpathianSnapshotView | undefined> {
    try {
      const signal = AbortSignal.timeout(3500);
      const manifest = await fetchBounded(fetchImpl, 'manifest', MAX_MANIFEST_BYTES, signal);
      const raw = await fetchBounded(fetchImpl, 'blocklist.txt', MAX_LIST_BYTES, signal);
      const projected = projectCarpathian(manifest, raw, sha256(raw), now());
      const bytes = Buffer.from(JSON.stringify(projected) + '\n');
      const latest = prepareCarpathianSnapshot(bytes, sha256(bytes));
      if (!current || latest.generatedAt >= current.generatedAt) current = latest;
      const checkedAt = now();
      refreshAt = Math.min(checkedAt + refreshInterval, Math.max(checkedAt + failureInterval, Date.parse(current.expiresAt)));
    } catch {
      refreshAt = now() + failureInterval;
    }
    return current;
  }
  return async (): Promise<CarpathianSnapshotView | undefined> => {
    if (now() < refreshAt) return current;
    pending ??= refresh().finally(() => { pending = undefined; });
    return pending;
  };
}
