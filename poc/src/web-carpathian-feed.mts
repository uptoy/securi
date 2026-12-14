// Carpathian の脅威フィード（マニフェストと IP 一覧）を定期取得し、検証済みスナップショットを供給する。
// 実行時動作は従来の web-carpathian-feed.mjs と同一に保つ。
// @types/node が無いため、node:crypto / node:buffer は文字列指定子の動的読込で最小型に絞り、
// 未移行の web-reputation.mjs（prepareCarpathianSnapshot / validateReputationSnapshot）は
// 実行時 import のまま最小の局所型へ絞る（carpathian-projection.mts / web-feodo-cache.mts と同じ作法）。
import { MAX_LIST_BYTES, MAX_MANIFEST_BYTES, projectCarpathian } from './carpathian-projection.mjs';
import { isRecord } from './web-types.mjs';

interface HashLike {
  update(data: Uint8Array): HashLike;
  digest(encoding: string): string;
}
type CreateHashFn = (algorithm: string) => HashLike;

/** バイト列（実行時は node:buffer の Buffer。toString('utf8') が utf8 として働く）。 */
type BufferBytes = Uint8Array & { toString(encoding: string): string };
type BufferConcatFn = (list: readonly Uint8Array[]) => BufferBytes;
type BufferFromFn = (data: string) => BufferBytes;

/** prepareCarpathianSnapshot の戻り値（web-reputation.mjs の verifiedSnapshot メタデータ）。 */
export interface CarpathianSnapshotView {
  readonly generatedAt: string;
  readonly expiresAt: string;
  readonly digest: string;
  readonly originSha256: string;
  readonly entries: number;
}
type PrepareCarpathianSnapshotFn = (data: Uint8Array, expectedDigest: string) => CarpathianSnapshotView;
type ValidateReputationSnapshotFn = (snapshot: unknown, provider: string) => void;

interface FetchReaderLike {
  read(): Promise<{ readonly value?: Uint8Array; readonly done: boolean }>;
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

const cryptoSpecifier: string = 'node:crypto';
const cryptoModule: unknown = await import(cryptoSpecifier);
const createHashValue: unknown = isRecord(cryptoModule) ? cryptoModule['createHash'] : undefined;
if (typeof createHashValue !== 'function') {
  throw new TypeError('node:crypto の createHash を取得できませんでした');
}
const createHash: CreateHashFn = createHashValue as CreateHashFn;

const bufferSpecifier: string = 'node:buffer';
const bufferModule: unknown = await import(bufferSpecifier);
const bufferValue: unknown = isRecord(bufferModule) ? bufferModule['Buffer'] : undefined;
if (typeof bufferValue !== 'function') {
  throw new TypeError('node:buffer の Buffer を取得できませんでした');
}
const bufferConcatValue: unknown = (bufferValue as unknown as { concat: unknown })['concat'];
if (typeof bufferConcatValue !== 'function') {
  throw new TypeError('node:buffer の Buffer.concat を取得できませんでした');
}
const bufferConcat: BufferConcatFn = bufferConcatValue as BufferConcatFn;
const bufferFromValue: unknown = (bufferValue as unknown as { from: unknown })['from'];
if (typeof bufferFromValue !== 'function') {
  throw new TypeError('node:buffer の Buffer.from を取得できませんでした');
}
const bufferFrom: BufferFromFn = bufferFromValue as BufferFromFn;

const reputationSpecifier: string = './web-reputation.mjs';
const reputationModule: unknown = await import(reputationSpecifier);
const prepareCarpathianSnapshotValue: unknown = isRecord(reputationModule) ? reputationModule['prepareCarpathianSnapshot'] : undefined;
if (typeof prepareCarpathianSnapshotValue !== 'function') {
  throw new TypeError('./web-reputation.mjs の prepareCarpathianSnapshot を取得できませんでした');
}
const prepareCarpathianSnapshot: PrepareCarpathianSnapshotFn = prepareCarpathianSnapshotValue as PrepareCarpathianSnapshotFn;
const validateReputationSnapshotValue: unknown = isRecord(reputationModule) ? reputationModule['validateReputationSnapshot'] : undefined;
if (typeof validateReputationSnapshotValue !== 'function') {
  throw new TypeError('./web-reputation.mjs の validateReputationSnapshot を取得できませんでした');
}
const validateReputationSnapshot: ValidateReputationSnapshotFn = validateReputationSnapshotValue as ValidateReputationSnapshotFn;

const origin = 'https://api.carpathian.ai/public/threat-intel/';
const refreshInterval = 50 * 60_000;
const failureInterval = 10 * 60_000;
const sha256 = (bytes: Uint8Array): string => createHash('sha256').update(bytes).digest('hex');

async function fetchBounded(fetchImpl: FetchLike, name: string, maxBytes: number, signal: AbortSignal): Promise<BufferBytes> {
  const response = await fetchImpl(origin + name, { method: 'GET', redirect: 'error', signal });
  if (!response.ok || !response.body) throw new Error('Carpathian feed unavailable.');
  const reader = response.body.getReader();
  const chunks: Uint8Array[] = [];
  let length = 0;
  try {
    for (;;) {
      const { value, done } = await reader.read();
      if (done) break;
      const chunk: Uint8Array = value as Uint8Array;
      length += chunk.length;
      if (length > maxBytes) throw new Error('Carpathian feed exceeds size limit.');
      chunks.push(chunk);
    }
  } finally {
    await reader.cancel().catch(() => {});
    reader.releaseLock();
  }
  return bufferConcat(chunks);
}

// No target, caller identity, or request headers enter the provider request.
export function createCarpathianFeed({ initial, fetchImpl = fetch as unknown as FetchLike, now = Date.now }: CarpathianFeedOptions = {}): CarpathianFeed {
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
      const bytes = bufferFrom(JSON.stringify(projected) + '\n');
      const latest = prepareCarpathianSnapshot(bytes, sha256(bytes));
      if (!current || latest.generatedAt >= current.generatedAt) current = latest;
      const checkedAt = now();
      refreshAt = Math.min(checkedAt + refreshInterval, Math.max(checkedAt + failureInterval, Date.parse((current as CarpathianSnapshotView).expiresAt)));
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
