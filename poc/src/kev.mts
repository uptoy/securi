// CISA KEV（Known Exploited Vulnerabilities）の一覧を読む（CLI の内部報告用）。所有：S2。
// 取得（refreshKev）は人が明示的に指示したときだけ実行する。通常の診断からは呼ばない。
// 保存済みの一覧は data/kev/known_exploited_vulnerabilities.json。出典・取得日・SHA-256 は data/kev/SOURCE.json に記録する。
// 利用条件：research/A4-licenses.md は CC0 1.0 と記録。本 PoC の方針として内部用の報告にだけ載せ、営業向けの資料には載せない。
// 照合に使えるのは、記録した SHA-256 と一致し、カタログ版の日付から 45 日以内の一覧だけ（満たさなければ未照合）。
// 項目名（cveID、catalogVersion、dateReleased、count、vulnerabilities）は公開スキーマに基づく。
// 実行時動作は従来の kev.mjs と同一に保つ。
// @types/node が無いため、node:crypto / node:fs/promises / node:path は
// 文字列指定子の動的読込で最小型に絞る（parseKev / kevCatalogStatus は同期 API のため
// top-level await で初期化時に読む。web-feodo-cache.mts と同じ作法）。
// 未移行の web-advisories.mjs（isKevCatalogFresh / MAX_DATA_AGE_DAYS）も
// 文字列指定子の動的読込で最小型に絞る（web-eol.mts と同じ作法）。
import { isRecord } from './web-types.mjs';

/** バイト列（実行時は node:buffer の Buffer。toString('utf8') が utf8 として働く）。 */
type BufferBytes = Uint8Array & { toString(encoding: string): string };

interface HashLike {
  update(data: string | Uint8Array): HashLike;
  digest(encoding: string): string;
}
type CreateHashFn = (algorithm: string) => HashLike;
type RandomUuidFn = () => string;
type ReadFileFn = (path: string) => Promise<BufferBytes>;
type MkdirFn = (path: string, options: { readonly recursive: boolean }) => Promise<unknown>;
type RenameFn = (from: string, to: string) => Promise<void>;
type RmFn = (path: string, options: { readonly force: boolean }) => Promise<void>;
type WriteFileTextFn = (path: string, data: string,
  options: { readonly flag: string; readonly mode: number }) => Promise<void>;
type DirnameFn = (path: string) => string;
type IsKevCatalogFreshFn = (catalogVersion: unknown, now: Date, maxAgeDays: number) => boolean;

/** node:crypto の createHash（関数であるもの）を判定する型述語。 */
function isCreateHashFn(value: unknown): value is CreateHashFn {
  return typeof value === 'function';
}

/** node:crypto の randomUUID（関数であるもの）を判定する型述語。 */
function isRandomUuidFn(value: unknown): value is RandomUuidFn {
  return typeof value === 'function';
}

/** node:fs/promises の readFile（関数であるもの）を判定する型述語。 */
function isReadFileFn(value: unknown): value is ReadFileFn {
  return typeof value === 'function';
}

/** node:fs/promises の mkdir（関数であるもの）を判定する型述語。 */
function isMkdirFn(value: unknown): value is MkdirFn {
  return typeof value === 'function';
}

/** node:fs/promises の rename（関数であるもの）を判定する型述語。 */
function isRenameFn(value: unknown): value is RenameFn {
  return typeof value === 'function';
}

/** node:fs/promises の rm（関数であるもの）を判定する型述語。 */
function isRmFn(value: unknown): value is RmFn {
  return typeof value === 'function';
}

/** node:fs/promises の writeFile（関数であるもの）を判定する型述語。 */
function isWriteFileFn(value: unknown): value is WriteFileTextFn {
  return typeof value === 'function';
}

/** node:path の dirname（関数であるもの）を判定する型述語。 */
function isDirnameFn(value: unknown): value is DirnameFn {
  return typeof value === 'function';
}

/** web-advisories の isKevCatalogFresh（関数であるもの）を判定する型述語。 */
function isKevCatalogFreshFn(value: unknown): value is IsKevCatalogFreshFn {
  return typeof value === 'function';
}

const cryptoSpecifier: string = 'node:crypto';
const cryptoModule: unknown = await import(cryptoSpecifier);
const createHashValue: unknown = isRecord(cryptoModule) ? cryptoModule['createHash'] : undefined;
if (!isCreateHashFn(createHashValue)) {
  throw new TypeError('node:crypto の createHash を取得できませんでした');
}
const createHash: CreateHashFn = createHashValue;
const randomUuidValue: unknown = isRecord(cryptoModule) ? cryptoModule['randomUUID'] : undefined;
if (!isRandomUuidFn(randomUuidValue)) {
  throw new TypeError('node:crypto の randomUUID を取得できませんでした');
}
const randomUUID: RandomUuidFn = randomUuidValue;

const fsPromisesSpecifier: string = 'node:fs/promises';
const fsPromisesModule: unknown = await import(fsPromisesSpecifier);
const readFileValue: unknown = isRecord(fsPromisesModule) ? fsPromisesModule['readFile'] : undefined;
if (!isReadFileFn(readFileValue)) {
  throw new TypeError('node:fs/promises の readFile を取得できませんでした');
}
const readFile: ReadFileFn = readFileValue;
const mkdirValue: unknown = isRecord(fsPromisesModule) ? fsPromisesModule['mkdir'] : undefined;
if (!isMkdirFn(mkdirValue)) {
  throw new TypeError('node:fs/promises の mkdir を取得できませんでした');
}
const mkdir: MkdirFn = mkdirValue;
const renameValue: unknown = isRecord(fsPromisesModule) ? fsPromisesModule['rename'] : undefined;
if (!isRenameFn(renameValue)) {
  throw new TypeError('node:fs/promises の rename を取得できませんでした');
}
const rename: RenameFn = renameValue;
const rmValue: unknown = isRecord(fsPromisesModule) ? fsPromisesModule['rm'] : undefined;
if (!isRmFn(rmValue)) {
  throw new TypeError('node:fs/promises の rm を取得できませんでした');
}
const rm: RmFn = rmValue;
const writeFileValue: unknown = isRecord(fsPromisesModule) ? fsPromisesModule['writeFile'] : undefined;
if (!isWriteFileFn(writeFileValue)) {
  throw new TypeError('node:fs/promises の writeFile を取得できませんでした');
}
const writeFile: WriteFileTextFn = writeFileValue;

const pathSpecifier: string = 'node:path';
const pathModule: unknown = await import(pathSpecifier);
const dirnameValue: unknown = isRecord(pathModule) ? pathModule['dirname'] : undefined;
if (!isDirnameFn(dirnameValue)) {
  throw new TypeError('node:path の dirname を取得できませんでした');
}
const dirname: DirnameFn = dirnameValue;

const advisoriesSpecifier: string = './web-advisories.mjs';
const advisoriesModule: unknown = await import(advisoriesSpecifier);
const isKevCatalogFreshValue: unknown = isRecord(advisoriesModule) ? advisoriesModule['isKevCatalogFresh'] : undefined;
if (!isKevCatalogFreshFn(isKevCatalogFreshValue)) {
  throw new TypeError('./web-advisories.mjs の isKevCatalogFresh を取得できませんでした');
}
const isKevCatalogFresh: IsKevCatalogFreshFn = isKevCatalogFreshValue;
const maxDataAgeDaysValue: unknown = isRecord(advisoriesModule) ? advisoriesModule['MAX_DATA_AGE_DAYS'] : undefined;
if (typeof maxDataAgeDaysValue !== 'number') {
  throw new TypeError('./web-advisories.mjs の MAX_DATA_AGE_DAYS を取得できませんでした');
}
const MAX_DATA_AGE_DAYS: number = maxDataAgeDaysValue;

export const KEV_FEED_URL = 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json';
export const KEV_MAX_AGE_DAYS = MAX_DATA_AGE_DAYS;

const CVE_PATTERN = /^CVE-\d{4}-\d{4,}$/;
const SHA256 = /^[a-f0-9]{64}$/;

/** parseKev の戻り値（凍結オブジェクト）。ids は CVE の集合。 */
export interface KevCatalog {
  readonly catalogVersion: string | null;
  readonly dateReleased: string | null;
  readonly count: number;
  readonly ids: Set<string>;
}

// 一覧の JSON を検査して、CVE の集合と版の情報を返す。形式が不正なら例外（途中で切れた取得を通さないため）。
export function parseKev(json: unknown): KevCatalog {
  if (!isRecord(json)) {
    throw new Error('KEV の形式が不正です（vulnerabilities の配列がありません）');
  }
  const vulnerabilitiesValue: unknown = json['vulnerabilities'];
  if (!Array.isArray(vulnerabilitiesValue)) {
    throw new Error('KEV の形式が不正です（vulnerabilities の配列がありません）');
  }
  const vulnerabilities: readonly unknown[] = vulnerabilitiesValue;
  const ids: string[] = vulnerabilities.map((entry: unknown, index: number): string => {
    const rawCveId: unknown = isRecord(entry) ? entry['cveID'] : undefined;
    const id = (typeof rawCveId === 'string' ? rawCveId : '').trim().toUpperCase();
    if (!CVE_PATTERN.test(id)) {
      throw new Error(`KEV の ${String(index)} 件目の cveID が不正です`);
    }
    return id;
  });
  if (new Set(ids).size !== ids.length) throw new Error('KEV に重複した CVE ID があります。');
  const countValue: unknown = json['count'];
  if (typeof countValue === 'number' && countValue !== ids.length) {
    throw new Error(`KEV の件数が一致しません（count=${String(countValue)}、実際=${String(ids.length)}）。取得が途中で切れた可能性があります`);
  }
  const catalogVersionValue: unknown = json['catalogVersion'];
  const dateReleasedValue: unknown = json['dateReleased'];
  return Object.freeze({
    catalogVersion: typeof catalogVersionValue === 'string' ? catalogVersionValue : null,
    dateReleased: typeof dateReleasedValue === 'string' ? dateReleasedValue : null,
    count: ids.length,
    ids: new Set(ids),
  });
}

/** loadKev の戻り値（凍結オブジェクト）。 */
export interface KevLoadedCatalog extends KevCatalog {
  readonly path: string;
  readonly sha256: string;
}

export interface LoadKevOptions {
  readonly expectedSha256?: string;
}

// ファイルから読む。sha256 はファイルのバイト列から計算し、どの版を使ったかを後から示すために残す。
// expectedSha256（data/kev/SOURCE.json の記録値）を渡すと、一致しない一覧は読まない。
export async function loadKev(path: string, { expectedSha256 }: LoadKevOptions = {}): Promise<KevLoadedCatalog> {
  if (expectedSha256 !== undefined && (typeof expectedSha256 !== 'string' || !SHA256.test(expectedSha256))) {
    throw new Error('記録した SHA-256 の形式が不正です。');
  }
  const bytes: BufferBytes = await readFile(path);
  const sha256 = createHash('sha256').update(bytes).digest('hex');
  if (expectedSha256 !== undefined && sha256 !== expectedSha256) {
    throw new Error('KEV のファイルが記録した SHA-256 と一致しません。');
  }
  let json: unknown;
  try {
    json = JSON.parse(bytes.toString('utf8'));
  } catch {
    throw new Error(`KEV のファイルを JSON として読めません: ${path}`);
  }
  return Object.freeze({
    path,
    sha256,
    ...parseKev(json),
  });
}

// CVE の集合だけが必要なときに使う。markKev にそのまま渡せる。鮮度の確認は kevCatalogStatus で行う。
export async function loadKevIds(path: string, options?: LoadKevOptions): Promise<Set<string>> {
  return (await loadKev(path, options)).ids;
}

export interface KevCatalogStatusOptions {
  readonly now?: Date;
  readonly maxAgeDays?: number;
}

/** kevCatalogStatus の戻り値（凍結オブジェクト）。 */
export interface KevCatalogStatus {
  readonly fresh: boolean;
  readonly catalogVersion: string | null | undefined;
  readonly reason: string | null;
}

// 照合に使えるかを返す。fresh が false の一覧で照合した結果は「未照合」と表示する（「収載なし」と扱わない）。
export function kevCatalogStatus(meta: { readonly catalogVersion?: string | null } | null | undefined,
  { now = new Date(), maxAgeDays = KEV_MAX_AGE_DAYS }: KevCatalogStatusOptions = {}): KevCatalogStatus {
  if (!Number.isSafeInteger(maxAgeDays) || maxAgeDays < 1) throw new Error('鮮度の日数は正の整数で指定してください。');
  const catalogVersion: string | null | undefined = meta?.catalogVersion;
  if (!isKevCatalogFresh(catalogVersion, now, maxAgeDays)) {
    return Object.freeze({
      fresh: false, catalogVersion: catalogVersion ?? null,
      reason: `KEV のカタログ版（${catalogVersion ?? '不明'}）が鮮度の条件（${String(maxAgeDays)}日以内）を満たしません。`,
    });
  }
  return Object.freeze({ fresh: true, catalogVersion, reason: null });
}

/** refreshKev が fetchImpl から受ける応答の最小形。 */
export interface KevFetchResponseLike {
  readonly ok: boolean;
  readonly status: number;
  text(): Promise<string>;
}

export interface KevFetchInitLike {
  readonly redirect: string;
  readonly signal: AbortSignal;
  readonly headers: { readonly accept: string };
}

export type KevFetchFn = (url: string, init: KevFetchInitLike) => Promise<KevFetchResponseLike | null | undefined>;

export interface RefreshKevOptions {
  readonly fetchImpl?: KevFetchFn;
  readonly path?: string;
  readonly url?: string;
  readonly timeoutMs?: number;
  readonly now?: () => Date;
}

/** refreshKev の戻り値（凍結オブジェクト）。 */
export interface KevRefreshResult {
  readonly path: string;
  readonly url: string;
  readonly fetchedAt: string;
  readonly catalogVersion: string | null;
  readonly dateReleased: string | null;
  readonly count: number;
  readonly sha256: string;
}

// 取得して path に保存する。fetchImpl は必須（既定の fetch は使わない）。
// 検査に通った内容だけを、一時ファイル経由で置き換える。失敗したときは既存の一覧を壊さない。
export async function refreshKev({ fetchImpl, path, url = KEV_FEED_URL, timeoutMs = 30000, now = () => new Date() }: RefreshKevOptions = {}): Promise<KevRefreshResult> {
  if (typeof fetchImpl !== 'function') {
    throw new Error('fetchImpl が必要です（既定の fetch は使わない）');
  }
  if (path === undefined || path === '') {
    throw new Error('保存先 path が必要です');
  }
  if (url !== KEV_FEED_URL || !Number.isSafeInteger(timeoutMs) || timeoutMs < 1) {
    throw new Error('公式 KEV URL と正の整数のタイムアウトを指定してください。');
  }
  const res: KevFetchResponseLike | null | undefined = await fetchImpl(url, { redirect: 'error', signal: AbortSignal.timeout(timeoutMs), headers: { accept: 'application/json' } });
  if (res === null || res === undefined || !res.ok) {
    const statusText: string = res === null || res === undefined ? '不明' : String(res.status);
    throw new Error(`KEV の取得に失敗しました（HTTP ${statusText}）`);
  }
  const text = await res.text();
  const parsed = parseKev(JSON.parse(text));
  const sha256 = createHash('sha256').update(text).digest('hex');
  const tmp = `${path}.${randomUUID()}.tmp`;
  await mkdir(dirname(path), { recursive: true });
  try {
    await writeFile(tmp, text, { flag: 'wx', mode: 0o600 });
    await rename(tmp, path);
  } catch (error) {
    await rm(tmp, { force: true });
    throw error;
  }
  return Object.freeze({
    path,
    url,
    fetchedAt: now().toISOString(),
    catalogVersion: parsed.catalogVersion,
    dateReleased: parsed.dateReleased,
    count: parsed.count,
    sha256,
  });
}
