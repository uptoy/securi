// Feodo Tracker 推奨リストの取得・キャッシュ・読み込み（更新コマンド）。
// 実行: node src/web-reputation-feodo.mjs update [--dir <ディレクトリ>]   提供元から1回取得してキャッシュを更新する
//       node src/web-reputation-feodo.mjs status [--dir <ディレクトリ>]   通信せずにキャッシュの状態を表示する
// 定期実行（launchd・cron）への登録は人の判断で行う。import しただけでは何も実行しない。
// 実行時動作は従来の web-reputation-feodo.mjs と同一に保つ。
// @types/node が無いため、node:crypto / node:fs / node:fs/promises / node:path /
// node:url / node:util / node:buffer は文字列指定子の動的読込で最小型に絞り、
// process は globalThis から同じ形で受ける（いずれも初期化時に使うため
// top-level await で読む。web-feodo-cache.mts 等と同じ作法）。
// 移行済みの web-reputation.mjs / web-feodo-cache.mjs は実行時 import のまま、
// 型は .mts 側から取る（NodeNext の解決で .mjs 指定子が .mts に対応する）。
import {
  describeFeodoSnapshot, FEODO_FAILURE_REASONS, FEODO_MAX_AGE, FEODO_PAGE, FEODO_TERMS, prepareFeodoSnapshot,
} from './web-reputation.mjs';
import {
  DEFAULT_FEODO_DIR, FEODO_DATA_FILE, FEODO_META_FILE, loadFeodoCache, MAX_BYTES, META_FORMAT, readMeta,
} from './web-feodo-cache.mjs';
import { isRecord } from './web-types.mjs';
import type { FeodoDatasetDescription, FeodoFailureReason } from './web-reputation.mjs';
import type { FeodoFailureView, FeodoSnapshotView } from './web-feodo-cache.mjs';

export { DEFAULT_FEODO_DIR, FEODO_DATA_FILE, FEODO_META_FILE, loadFeodoCache } from './web-feodo-cache.mjs';

interface HashLike {
  update(data: Uint8Array): HashLike;
  digest(encoding: string): string;
}
type CreateHashFn = (algorithm: string) => HashLike;

/** バイト列（実行時は node:buffer の Buffer。toString('hex' / 'utf8') が働く）。 */
type BufferBytes = Uint8Array & { toString(encoding: string): string };
type RandomBytesFn = (size: number) => BufferBytes;
type BufferConcatFn = (list: readonly Uint8Array[]) => BufferBytes;
type BufferFromFn = (data: Uint8Array) => BufferBytes;
type RealpathSyncFn = (path: string) => string;
type FileUrlToPathFn = (path: string | URL) => string;
type JoinFn = (...parts: string[]) => string;
type ResolveFn = (...parts: string[]) => string;
type MkdirFn = (path: string, options: { readonly recursive: boolean }) => Promise<unknown>;
type RenameFn = (from: string, to: string) => Promise<void>;
type WriteFileFn = (path: string, data: Uint8Array | string,
  options: { readonly flag: string; readonly mode: number }) => Promise<void>;

interface ParseArgsResultLike {
  readonly positionals: readonly string[];
  readonly values: { readonly dir?: string };
}
type ParseArgsFn = (options: {
  readonly args: readonly string[];
  readonly options: { readonly dir: { readonly type: string } };
  readonly allowPositionals: boolean;
  readonly strict: boolean;
}) => ParseArgsResultLike;

interface ProcessLike {
  readonly pid: number;
  readonly argv: readonly string[];
  exitCode?: number;
}

/** 取得に使う fetch の最小形（注入される検証用フェイクもこの形で受ける）。 */
export interface FeodoFetchBodyLike {
  [Symbol.asyncIterator](): AsyncIterator<Uint8Array>;
  cancel(): Promise<unknown>;
}
export interface FeodoFetchResponseLike {
  readonly type: string;
  readonly status: number;
  readonly headers: { readonly get: (name: string) => string | null };
  readonly body: FeodoFetchBodyLike | null;
}
export interface FeodoFetchInitLike {
  readonly redirect: string;
  readonly signal: AbortSignal;
  readonly headers: Readonly<Record<string, string>>;
}
export type FeodoFetchLike = (url: string, init: FeodoFetchInitLike) => Promise<FeodoFetchResponseLike>;

export interface FeodoFeed {
  readonly url: string;
  readonly page: string;
  readonly terms: string;
  readonly license: string;
  readonly termsNote: string;
}

/** キャッシュ状態（describeFeodoSnapshot の state）。 */
export type FeodoCacheState = FeodoDatasetDescription['state'];

export interface UpdateFeodoCacheOptions {
  readonly dir?: string;
  readonly fetch?: FeodoFetchLike;
  readonly now?: () => number;
  readonly minIntervalMs?: number;
  readonly timeoutMs?: number;
  readonly maxBytes?: number;
}

export interface FeodoSuccessRecord {
  readonly collectedAt: string;
  readonly publishedAt: string;
  readonly expiresAt: string;
  readonly entries: number;
  readonly sha256: string;
  readonly bytes: number;
  readonly file: string;
}

export interface FeodoUpdateSkipped {
  readonly outcome: 'skipped';
  readonly lastAttemptAt: string;
  readonly nextAllowedAt: string;
}
export interface FeodoUpdateFailed {
  readonly outcome: 'failed';
  readonly reason: FeodoFailureReason;
  readonly reasonLabel: string;
  readonly attemptedAt: string;
  readonly recorded: boolean;
}
export interface FeodoUpdateUpdated extends FeodoSuccessRecord {
  readonly outcome: 'updated';
  readonly attemptedAt: string;
  readonly state: FeodoCacheState;
}
/** updateFeodoCache の戻り値（更新・間隔不足での見送り・失敗の3形）。 */
export type FeodoUpdateResult = FeodoUpdateSkipped | FeodoUpdateFailed | FeodoUpdateUpdated;

export interface FeodoCacheStatus {
  readonly state: FeodoCacheState;
  readonly evidence: string;
  readonly dataset: FeodoSnapshotView | FeodoFailureView | null;
}

export interface RunFeodoCommandOptions {
  readonly log?: (text: string) => void;
  readonly warn?: (text: string) => void;
  readonly now?: () => number;
}

const cryptoSpecifier: string = 'node:crypto';
const cryptoModule: unknown = await import(cryptoSpecifier);
const createHashValue: unknown = isRecord(cryptoModule) ? cryptoModule['createHash'] : undefined;
if (typeof createHashValue !== 'function') {
  throw new TypeError('node:crypto の createHash を取得できませんでした');
}
const createHash: CreateHashFn = createHashValue as CreateHashFn;
const randomBytesValue: unknown = isRecord(cryptoModule) ? cryptoModule['randomBytes'] : undefined;
if (typeof randomBytesValue !== 'function') {
  throw new TypeError('node:crypto の randomBytes を取得できませんでした');
}
const randomBytes: RandomBytesFn = randomBytesValue as RandomBytesFn;

const fsSpecifier: string = 'node:fs';
const fsModule: unknown = await import(fsSpecifier);
const realpathSyncValue: unknown = isRecord(fsModule) ? fsModule['realpathSync'] : undefined;
if (typeof realpathSyncValue !== 'function') {
  throw new TypeError('node:fs の realpathSync を取得できませんでした');
}
const realpathSync: RealpathSyncFn = realpathSyncValue as RealpathSyncFn;

const fsPromisesSpecifier: string = 'node:fs/promises';
const fsPromisesModule: unknown = await import(fsPromisesSpecifier);
const mkdirValue: unknown = isRecord(fsPromisesModule) ? fsPromisesModule['mkdir'] : undefined;
if (typeof mkdirValue !== 'function') {
  throw new TypeError('node:fs/promises の mkdir を取得できませんでした');
}
const mkdir: MkdirFn = mkdirValue as MkdirFn;
const renameValue: unknown = isRecord(fsPromisesModule) ? fsPromisesModule['rename'] : undefined;
if (typeof renameValue !== 'function') {
  throw new TypeError('node:fs/promises の rename を取得できませんでした');
}
const rename: RenameFn = renameValue as RenameFn;
const writeFileValue: unknown = isRecord(fsPromisesModule) ? fsPromisesModule['writeFile'] : undefined;
if (typeof writeFileValue !== 'function') {
  throw new TypeError('node:fs/promises の writeFile を取得できませんでした');
}
const writeFile: WriteFileFn = writeFileValue as WriteFileFn;

const pathSpecifier: string = 'node:path';
const pathModule: unknown = await import(pathSpecifier);
const joinValue: unknown = isRecord(pathModule) ? pathModule['join'] : undefined;
if (typeof joinValue !== 'function') {
  throw new TypeError('node:path の join を取得できませんでした');
}
const join: JoinFn = joinValue as JoinFn;
const resolveValue: unknown = isRecord(pathModule) ? pathModule['resolve'] : undefined;
if (typeof resolveValue !== 'function') {
  throw new TypeError('node:path の resolve を取得できませんでした');
}
const resolve: ResolveFn = resolveValue as ResolveFn;

const urlSpecifier: string = 'node:url';
const urlModule: unknown = await import(urlSpecifier);
const fileUrlToPathValue: unknown = isRecord(urlModule) ? urlModule['fileURLToPath'] : undefined;
if (typeof fileUrlToPathValue !== 'function') {
  throw new TypeError('node:url の fileURLToPath を取得できませんでした');
}
const fileURLToPath: FileUrlToPathFn = fileUrlToPathValue as FileUrlToPathFn;

const utilSpecifier: string = 'node:util';
const utilModule: unknown = await import(utilSpecifier);
const parseArgsValue: unknown = isRecord(utilModule) ? utilModule['parseArgs'] : undefined;
if (typeof parseArgsValue !== 'function') {
  throw new TypeError('node:util の parseArgs を取得できませんでした');
}
const parseArgs: ParseArgsFn = parseArgsValue as ParseArgsFn;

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

const processValue: unknown = (globalThis as unknown as { readonly process?: unknown })['process'];
if (!isRecord(processValue) || typeof processValue['pid'] !== 'number' || !Array.isArray(processValue['argv'])) {
  throw new TypeError('process を取得できませんでした');
}
const processLike: ProcessLike = processValue as unknown as ProcessLike;

export const FEODO_FEED: FeodoFeed = Object.freeze({
  url: 'https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.txt',
  page: FEODO_PAGE,
  terms: FEODO_TERMS,
  license: 'CC0（abuse.ch 利用規約 §3.4、商用・非商用。2026-12-12 確認。規約ページの最終更新表示は 2026-10-21）',
  termsNote: '利用規約 §2.1 は abuse.ch の各サービスの利用を認証済み利用者に限ると定めている。認証なしの公開ダウンロードとの関係は未確認（人の判断事項）。',
});
// 提供元の生成間隔（5分）より短い間隔では取得しない（利用規約 §7.3 の高頻度収集の禁止）。
export const FEODO_MIN_INTERVAL_MS = 5 * 60 * 1000;
const TIMEOUT_MS = 15_000;
const USER_AGENT = 'site-check-poc';

interface FeodoFailureError extends Error {
  readonly reason: FeodoFailureReason;
}
const failure = (reason: FeodoFailureReason): FeodoFailureError => Object.assign(new Error(reason), { reason });

function errorField(error: unknown, field: string): unknown {
  return (typeof error === 'object' && error !== null) || typeof error === 'function'
    ? (error as Record<string, unknown>)[field]
    : undefined;
}
const timedOut = (error: unknown): boolean => errorField(error, 'name') === 'TimeoutError' || errorField(error, 'name') === 'AbortError';
function errorReason(error: unknown): FeodoFailureReason | undefined {
  const reason: unknown = errorField(error, 'reason');
  return typeof reason === 'string' ? reason as FeodoFailureReason : undefined;
}

interface FeodoMetadataInput {
  readonly lastAttempt: unknown;
  readonly lastSuccess: unknown;
}
function metadataJson({ lastAttempt, lastSuccess }: FeodoMetadataInput): string {
  return JSON.stringify({
    format: META_FORMAT,
    source: FEODO_FEED,
    freshnessWindowMinutes: FEODO_MAX_AGE / 60000,
    lastAttempt,
    lastSuccess,
  }, null, 2) + '\n';
}

// 一時ファイルに書いてから置き換える。データを先、メタ情報を最後に書くため、途中で止まってもローダーがハッシュの不一致で検出する。
async function writeAtomic(path: string, content: Uint8Array | string): Promise<void> {
  const temporary = `${path}.${processLike.pid}.${randomBytes(4).toString('hex')}.tmp`;
  await writeFile(temporary, content, { flag: 'wx', mode: 0o644 });
  await rename(temporary, path);
}

async function readBody(response: FeodoFetchResponseLike, maxBytes: number): Promise<BufferBytes> {
  const declared = Number(response.headers.get('content-length'));
  if (Number.isFinite(declared) && declared > maxBytes) throw failure('too-large');
  const chunks: Uint8Array[] = [];
  let size = 0;
  if (response.body) {
    for await (const chunk of response.body) {
      size += chunk.byteLength;
      if (size > maxBytes) throw failure('too-large');
      chunks.push(bufferFrom(chunk));
    }
  }
  return bufferConcat(chunks);
}

async function download(fetchImpl: FeodoFetchLike, { timeoutMs, maxBytes }: { readonly timeoutMs: number; readonly maxBytes: number }): Promise<BufferBytes> {
  let response: FeodoFetchResponseLike;
  try {
    response = await fetchImpl(FEODO_FEED.url, {
      redirect: 'manual',
      signal: AbortSignal.timeout(timeoutMs),
      headers: { 'user-agent': USER_AGENT, accept: 'text/plain' },
    });
  } catch (error) {
    throw failure(timedOut(error) ? 'timeout' : 'network');
  }
  const redirected = response.type === 'opaqueredirect' || (response.status >= 300 && response.status < 400);
  if (redirected || response.status !== 200) {
    await response.body?.cancel().catch(() => {});
    throw failure(redirected ? 'redirect' : 'http-status');
  }
  try {
    return await readBody(response, maxBytes);
  } catch (error) {
    throw failure(errorReason(error) ?? (timedOut(error) ? 'timeout' : 'network'));
  }
}

async function recordFailure(
  dir: string, meta: { readonly lastSuccess?: unknown } | undefined, attemptedAt: string, reason: FeodoFailureReason,
): Promise<FeodoUpdateFailed> {
  const result: FeodoUpdateFailed = { outcome: 'failed', reason, reasonLabel: FEODO_FAILURE_REASONS[reason], attemptedAt, recorded: false };
  try {
    await mkdir(dir, { recursive: true });
    await writeAtomic(join(dir, FEODO_META_FILE), metadataJson({
      lastAttempt: { at: attemptedAt, outcome: 'failed', reason },
      lastSuccess: meta?.lastSuccess ?? null,
    }));
    return { ...result, recorded: true };
  } catch {
    return result;
  }
}

interface FeodoAttemptView {
  readonly at?: unknown;
}

export async function updateFeodoCache({
  dir = DEFAULT_FEODO_DIR, fetch: fetchImpl = globalThis.fetch as unknown as FeodoFetchLike, now = Date.now,
  minIntervalMs = FEODO_MIN_INTERVAL_MS, timeoutMs = TIMEOUT_MS, maxBytes = MAX_BYTES,
}: UpdateFeodoCacheOptions = {}): Promise<FeodoUpdateResult> {
  const { meta } = await readMeta(dir);
  const started = now();
  const attempt = meta?.lastAttempt as FeodoAttemptView | undefined;
  const last = Date.parse((attempt?.at ?? '') as string);
  if (started - last >= 0 && started - last < minIntervalMs) {
    return { outcome: 'skipped', lastAttemptAt: attempt?.at as string, nextAllowedAt: new Date(last + minIntervalMs).toISOString() };
  }
  const attemptedAt = new Date(started).toISOString();
  let body: BufferBytes;
  try {
    body = await download(fetchImpl, { timeoutMs, maxBytes });
  } catch (error) {
    return recordFailure(dir, meta, attemptedAt, errorReason(error) ?? 'network');
  }
  const collectedAt = new Date(now()).toISOString();
  const sha256 = createHash('sha256').update(body).digest('hex');
  let snapshot;
  try {
    snapshot = prepareFeodoSnapshot(body, collectedAt, sha256);
  } catch {
    return recordFailure(dir, meta, attemptedAt, 'format');
  }
  const lastSuccess: FeodoSuccessRecord = {
    collectedAt, publishedAt: snapshot.publishedAt, expiresAt: snapshot.expiresAt, entries: snapshot.entries,
    sha256, bytes: body.length, file: FEODO_DATA_FILE,
  };
  try {
    await mkdir(dir, { recursive: true });
    await writeAtomic(join(dir, FEODO_DATA_FILE), body);
    await writeAtomic(join(dir, FEODO_META_FILE), metadataJson({ lastAttempt: { at: attemptedAt, outcome: 'ok' }, lastSuccess }));
  } catch {
    return { outcome: 'failed', reason: 'write', reasonLabel: FEODO_FAILURE_REASONS.write, attemptedAt, recorded: false };
  }
  return { outcome: 'updated', attemptedAt, ...lastSuccess, state: describeFeodoSnapshot(snapshot, now()).state };
}

export async function feodoCacheStatus(dir: string = DEFAULT_FEODO_DIR, now: number = Date.now()): Promise<FeodoCacheStatus> {
  const snapshot = await loadFeodoCache(dir);
  const { state, evidence } = describeFeodoSnapshot(snapshot, now);
  return { state, evidence: evidence ?? '提供元の更新から15分以内で、照合に使えます。', dataset: snapshot ? { ...snapshot } : null };
}

const USAGE = '使い方: node src/web-reputation-feodo.mjs <update|status> [--dir <ディレクトリ>]';

// 終了コード: 0 成功（status は照合に使える状態）／ 1 取得失敗・照合に使えない状態 ／ 2 引数の誤り・想定外の失敗。
export async function runFeodoCommand(argv: readonly string[], {
  log = (text: string) => { console.log(text); },
  warn = (text: string) => { console.error(text); },
  now,
}: RunFeodoCommandOptions = {}): Promise<number> {
  let parsed: ParseArgsResultLike;
  try {
    parsed = parseArgs({ args: argv, options: { dir: { type: 'string' } }, allowPositionals: true, strict: true });
  } catch {
    warn(USAGE);
    return 2;
  }
  const { positionals, values } = parsed;
  if (positionals.length !== 1 || !['update', 'status'].includes(positionals[0] as string)) {
    warn(USAGE);
    return 2;
  }
  const dir = resolve(values.dir ?? DEFAULT_FEODO_DIR);
  if (positionals[0] === 'update') {
    const result = await updateFeodoCache({ dir, ...(now ? { now } : {}) });
    log(JSON.stringify(result, null, 2));
    return result.outcome === 'failed' ? 1 : 0;
  }
  const status = await feodoCacheStatus(dir, now?.());
  log(JSON.stringify(status, null, 2));
  return status.state === 'fresh' ? 0 : 1;
}

function isMainModule(): boolean {
  const entry = processLike.argv[1];
  if (!entry) return false;
  let entryPath: string;
  try {
    entryPath = realpathSync(entry);
  } catch {
    entryPath = resolve(entry);
  }
  const modulePath = fileURLToPath(import.meta.url);
  let realModulePath = modulePath;
  try {
    realModulePath = realpathSync(modulePath);
  } catch {
    // Fall back to the unresolved module path when it cannot be read.
  }
  return entryPath === realModulePath;
}

if (isMainModule()) {
  runFeodoCommand(processLike.argv.slice(2)).then((code) => {
    processLike.exitCode = code;
  }, (error: unknown) => {
    console.error(`Feodo の処理に失敗しました（${errorField(error, 'code') ?? 'unknown'}）。`);
    processLike.exitCode = 2;
  });
}
