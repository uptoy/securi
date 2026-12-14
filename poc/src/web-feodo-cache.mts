// Feodo のローカルキャッシュを読み込み、整合性を検証する。通信は行わない。
// 実行時動作は従来の web-feodo-cache.mjs と同一に保つ。
// node:fs/promises / node:path / node:url は静的 import し、利用箇所では最小形だけを使う。
import { readFile as nodeReadFile, stat as nodeStat } from 'node:fs/promises';
import { join as nodeJoin } from 'node:path';
import { fileURLToPath as nodeFileURLToPath } from 'node:url';
import { FEODO_FAILURE_REASONS, prepareFeodoSnapshot, recordFeodoFailure } from './web-reputation.mjs';
import { isRecord } from './web-types.mjs';

type StatFn = (path: string) => Promise<{ readonly size: number }>;
type JoinFn = (...parts: string[]) => string;
type FileUrlToPathFn = (url: URL) => string;

/** prepareFeodoSnapshot の戻り値（web-reputation.mjs の verifiedSnapshot メタデータ）。 */
export interface FeodoSnapshotView {
  readonly collectedAt: string;
  readonly publishedAt: string;
  readonly expiresAt: string;
  readonly digest: string;
  readonly entries: number;
}

/** recordFeodoFailure の戻り値（web-reputation.mjs の verifiedSnapshot メタデータ）。 */
export interface FeodoFailureView {
  readonly failure: string;
  readonly attemptedAt: string | null;
  readonly previous: { readonly collectedAt: string; readonly publishedAt: string } | null;
}


async function readFile(path: string): Promise<Uint8Array>;
async function readFile(path: string, encoding: string): Promise<string>;
async function readFile(path: string, encoding?: string): Promise<string | Uint8Array> {
  return encoding === undefined ? nodeReadFile(path) : nodeReadFile(path, 'utf8');
}
const stat: StatFn = async (path: string): Promise<{ readonly size: number }> => nodeStat(path);
const join: JoinFn = (...parts: string[]): string => nodeJoin(...parts);
const fileURLToPath: FileUrlToPathFn = (url: URL): string => nodeFileURLToPath(url);

export const DEFAULT_FEODO_DIR: string = fileURLToPath(new URL('../data/feodo/', import.meta.url));
export const FEODO_DATA_FILE = 'ipblocklist_recommended.txt';
export const FEODO_META_FILE = 'metadata.json';
export const META_FORMAT = 'feodo-cache/1';
export const MAX_BYTES = 512 * 1024;

/** metadata.json の生の形。検証前に型は付けず、値域は実行時に絞る。 */
interface FeodoMetaView {
  readonly format?: unknown;
  readonly lastAttempt?: unknown;
  readonly lastSuccess?: unknown;
}

interface FeodoLastAttemptView {
  readonly outcome?: unknown;
  readonly reason?: unknown;
  readonly at?: unknown;
}

interface FeodoLastSuccessView {
  readonly sha256?: unknown;
  readonly collectedAt?: unknown;
  readonly publishedAt?: unknown;
  readonly expiresAt?: unknown;
  readonly entries?: unknown;
  readonly bytes?: unknown;
  readonly file?: unknown;
}

/** readMeta の戻り値。欠落 / 不正 / 正常の3形（従来どおり）。 */
export interface FeodoMetaRead {
  readonly missing?: true;
  readonly meta?: FeodoMetaView;
}

function errorCode(error: unknown): unknown {
  return isRecord(error) ? error['code'] : undefined;
}

export async function readMeta(dir: string): Promise<FeodoMetaRead> {
  let text: string;
  try {
    text = await readFile(join(dir, FEODO_META_FILE), 'utf8');
  } catch (error) {
    return errorCode(error) === 'ENOENT' ? { missing: true } : {};
  }
  try {
    const meta: unknown = JSON.parse(text);
    return isRecord(meta) && meta['format'] === META_FORMAT ? { meta } : {};
  } catch {
    return {};
  }
}

// キャッシュを読み、照合用のスナップショット（または未照合の理由）を返す。キャッシュが無ければ undefined。
export async function loadFeodoCache(dir: string = DEFAULT_FEODO_DIR): Promise<FeodoSnapshotView | FeodoFailureView | undefined> {
  const { meta, missing } = await readMeta(dir);
  if (missing) return undefined;
  if (!meta) return recordFeodoFailure({ reason: 'cache-invalid' });
  const lastAttemptValue: unknown = meta.lastAttempt;
  const lastAttempt: FeodoLastAttemptView | null = isRecord(lastAttemptValue) ? lastAttemptValue : null;
  const lastSuccessValue: unknown = meta.lastSuccess;
  const lastSuccess: FeodoLastSuccessView | null = isRecord(lastSuccessValue) ? lastSuccessValue : null;
  if (lastAttempt?.outcome === 'failed') {
    const reasonValue: unknown = lastAttempt.reason;
    const reason: string = typeof reasonValue === 'string' && reasonValue !== 'cache-invalid' && Object.hasOwn(FEODO_FAILURE_REASONS, reasonValue)
      ? reasonValue
      : 'cache-invalid';
    return recordFeodoFailure({ attemptedAt: lastAttempt.at, reason, previous: lastSuccess });
  }
  if (lastAttempt?.outcome !== 'ok' || typeof lastSuccess?.sha256 !== 'string') return recordFeodoFailure({ reason: 'cache-invalid' });
  const success: FeodoLastSuccessView = lastSuccess;
  const attempt: FeodoLastAttemptView = lastAttempt;
  const collectedAtValue: unknown = success.collectedAt;
  const sha256Value: unknown = success.sha256;
  const attemptAtValue: unknown = attempt.at;
  if (typeof collectedAtValue !== 'string' || typeof sha256Value !== 'string') return recordFeodoFailure({ reason: 'cache-invalid' });
  try {
    const path = join(dir, FEODO_DATA_FILE);
    if ((await stat(path)).size > MAX_BYTES) return recordFeodoFailure({ reason: 'cache-invalid' });
    const body = await readFile(path);
    const snapshot = prepareFeodoSnapshot(body, collectedAtValue, sha256Value);
    if (success.publishedAt !== snapshot.publishedAt || success.expiresAt !== snapshot.expiresAt
      || success.entries !== snapshot.entries || success.bytes !== body.length
      || success.file !== FEODO_DATA_FILE || !(Date.parse(typeof attemptAtValue === 'string' ? attemptAtValue : '') <= Date.parse(snapshot.collectedAt))) {
      return recordFeodoFailure({ reason: 'cache-invalid' });
    }
    return snapshot;
  } catch {
    return recordFeodoFailure({ reason: 'cache-invalid' });
  }
}
