// Feodo のローカルキャッシュを読み込み、整合性を検証する。通信は行わない。
// 実行時動作は従来の web-feodo-cache.mjs と同一に保つ。
// @types/node が無いため、node:fs/promises / node:path / node:url は
// 文字列指定子の動的読込で最小型に絞る（loadFeodoCache と readMeta は非同期 API のため
// top-level await で初期化時に読む）。未移行の web-reputation.mjs（FEODO_FAILURE_REASONS /
// prepareFeodoSnapshot / recordFeodoFailure）は実行時 import のままにし、最小の局所型へ絞る。
import { isRecord } from './web-types.mjs';

type ReadFileUtf8Fn = (path: string, encoding: string) => Promise<string>;
type ReadFileBytesFn = (path: string) => Promise<Uint8Array>;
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

type PrepareFeodoSnapshotFn = (data: Uint8Array, collectedAt: string, expectedDigest: string) => FeodoSnapshotView;
type RecordFeodoFailureFn = (input: { attemptedAt?: unknown; reason: string; previous?: unknown }) => FeodoFailureView;

const fsPromisesSpecifier: string = 'node:fs/promises';
const fsPromisesModule: unknown = await import(fsPromisesSpecifier);
const readFileUtf8Value: unknown = isRecord(fsPromisesModule) ? fsPromisesModule['readFile'] : undefined;
if (typeof readFileUtf8Value !== 'function') {
  throw new TypeError('node:fs/promises の readFile を取得できませんでした');
}
const readFile: ReadFileUtf8Fn & ReadFileBytesFn = readFileUtf8Value as ReadFileUtf8Fn & ReadFileBytesFn;
const statValue: unknown = isRecord(fsPromisesModule) ? fsPromisesModule['stat'] : undefined;
if (typeof statValue !== 'function') {
  throw new TypeError('node:fs/promises の stat を取得できませんでした');
}
const stat: StatFn = statValue as StatFn;

const pathSpecifier: string = 'node:path';
const pathModule: unknown = await import(pathSpecifier);
const joinValue: unknown = isRecord(pathModule) ? pathModule['join'] : undefined;
if (typeof joinValue !== 'function') {
  throw new TypeError('node:path の join を取得できませんでした');
}
const join: JoinFn = joinValue as JoinFn;

const urlSpecifier: string = 'node:url';
const urlModule: unknown = await import(urlSpecifier);
const fileUrlToPathValue: unknown = isRecord(urlModule) ? urlModule['fileURLToPath'] : undefined;
if (typeof fileUrlToPathValue !== 'function') {
  throw new TypeError('node:url の fileURLToPath を取得できませんでした');
}
const fileURLToPath: FileUrlToPathFn = fileUrlToPathValue as FileUrlToPathFn;

const reputationSpecifier: string = './web-reputation.mjs';
const reputationModule: unknown = await import(reputationSpecifier);
const feodoFailureReasonsValue: unknown = isRecord(reputationModule) ? reputationModule['FEODO_FAILURE_REASONS'] : undefined;
if (typeof feodoFailureReasonsValue !== 'object' || feodoFailureReasonsValue === null) {
  throw new TypeError('./web-reputation.mjs の FEODO_FAILURE_REASONS を取得できませんでした');
}
const FEODO_FAILURE_REASONS: Readonly<Record<string, string>> = feodoFailureReasonsValue as Readonly<Record<string, string>>;
const prepareFeodoSnapshotValue: unknown = isRecord(reputationModule) ? reputationModule['prepareFeodoSnapshot'] : undefined;
if (typeof prepareFeodoSnapshotValue !== 'function') {
  throw new TypeError('./web-reputation.mjs の prepareFeodoSnapshot を取得できませんでした');
}
const prepareFeodoSnapshot: PrepareFeodoSnapshotFn = prepareFeodoSnapshotValue as PrepareFeodoSnapshotFn;
const recordFeodoFailureValue: unknown = isRecord(reputationModule) ? reputationModule['recordFeodoFailure'] : undefined;
if (typeof recordFeodoFailureValue !== 'function') {
  throw new TypeError('./web-reputation.mjs の recordFeodoFailure を取得できませんでした');
}
const recordFeodoFailure: RecordFeodoFailureFn = recordFeodoFailureValue as RecordFeodoFailureFn;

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
  return typeof error === 'object' && error !== null ? (error as Record<string, unknown>)['code'] : undefined;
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
    return isRecord(meta) && meta['format'] === META_FORMAT ? { meta: meta as FeodoMetaView } : {};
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
  const lastAttempt: FeodoLastAttemptView | null = isRecord(lastAttemptValue) ? (lastAttemptValue as FeodoLastAttemptView) : null;
  const lastSuccessValue: unknown = meta.lastSuccess;
  const lastSuccess: FeodoLastSuccessView | null = isRecord(lastSuccessValue) ? (lastSuccessValue as FeodoLastSuccessView) : null;
  if (lastAttempt?.outcome === 'failed') {
    const known = Object.hasOwn(FEODO_FAILURE_REASONS, lastAttempt.reason as string) && lastAttempt.reason !== 'cache-invalid';
    return recordFeodoFailure({ attemptedAt: lastAttempt.at, reason: known ? (lastAttempt.reason as string) : 'cache-invalid', previous: lastSuccess });
  }
  if (lastAttempt?.outcome !== 'ok' || typeof lastSuccess?.sha256 !== 'string') return recordFeodoFailure({ reason: 'cache-invalid' });
  const success: FeodoLastSuccessView = lastSuccess as FeodoLastSuccessView;
  const attempt: FeodoLastAttemptView = lastAttempt as FeodoLastAttemptView;
  try {
    const path = join(dir, FEODO_DATA_FILE);
    if ((await stat(path)).size > MAX_BYTES) return recordFeodoFailure({ reason: 'cache-invalid' });
    const body = await readFile(path);
    const snapshot = prepareFeodoSnapshot(body, success.collectedAt as string, success.sha256 as string);
    if (success.publishedAt !== snapshot.publishedAt || success.expiresAt !== snapshot.expiresAt
      || success.entries !== snapshot.entries || success.bytes !== body.length
      || success.file !== FEODO_DATA_FILE || !(Date.parse(attempt.at as string) <= Date.parse(snapshot.collectedAt))) {
      return recordFeodoFailure({ reason: 'cache-invalid' });
    }
    return snapshot;
  } catch {
    return recordFeodoFailure({ reason: 'cache-invalid' });
  }
}
