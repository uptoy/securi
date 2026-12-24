// CISA KEV（Known Exploited Vulnerabilities）の一覧を読む（CLI の内部報告用）。所有：S2。
// 取得（refreshKev）は人が明示的に指示したときだけ実行する。通常の診断からは呼ばない。
// 保存済みの一覧は data/kev/known_exploited_vulnerabilities.json。出典・取得日・SHA-256 は data/kev/SOURCE.json に記録する。
// 利用条件：research/A4-licenses.md は CC0 1.0 と記録。本 PoC の方針として内部用の報告にだけ載せ、営業向けの資料には載せない。
// 照合に使えるのは、記録した SHA-256 と一致し、カタログ版の日付から 45 日以内の一覧だけ（満たさなければ未照合）。
// 項目名（cveID、catalogVersion、dateReleased、count、vulnerabilities）は公開スキーマに基づく。
// 実行時動作は従来の kev.mjs と同一に保つ。
// node:crypto / node:fs/promises / node:path は静的 import し、利用箇所では最小形だけを使う。
import { createHash as nodeCreateHash, randomUUID as nodeRandomUUID } from 'node:crypto';
import { mkdir as nodeMkdir, readFile as nodeReadFile, rename as nodeRename, rm as nodeRm, writeFile as nodeWriteFile } from 'node:fs/promises';
import { dirname as nodeDirname } from 'node:path';
import { EXPIRY_WARNING_MS, MAX_DATA_AGE_DAYS, isKevCatalogFresh } from './web-advisories.mjs';
import { isRecord } from './web-types.mjs';

/** バイト列（実行時は node:buffer の Buffer。toString('utf8') が utf8 として働く）。 */
type BufferBytes = Uint8Array & { toString(encoding?: BufferEncoding): string };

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

const createHash: CreateHashFn = (algorithm: string): HashLike => nodeCreateHash(algorithm);
const randomUUID: RandomUuidFn = (): string => nodeRandomUUID();
const readFile: ReadFileFn = async (path: string): Promise<BufferBytes> => nodeReadFile(path);
const mkdir: MkdirFn = async (path: string, options: { readonly recursive: boolean }): Promise<unknown> =>
  nodeMkdir(path, options);
const rename: RenameFn = async (from: string, to: string): Promise<void> => { await nodeRename(from, to); };
const rm: RmFn = async (path: string, options: { readonly force: boolean }): Promise<void> => { await nodeRm(path, options); };
const writeFile: WriteFileTextFn = async (path: string, data: string,
  options: { readonly flag: string; readonly mode: number }): Promise<void> => { await nodeWriteFile(path, data, options); };
const dirname: DirnameFn = (path: string): string => nodeDirname(path);

export const KEV_FEED_URL = 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json';
const KEV_MAX_AGE_DAYS = MAX_DATA_AGE_DAYS;
// 現在のフィードは約1.9MiB（約1800件）。件数の増加に余裕を持たせる上限として16MiBを置く。
const KEV_MAX_BYTES = 16 * 1024 * 1024;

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

/** kevCatalogStatus の戻り値（凍結オブジェクト）。失効前警告は該当時のみ expiryWarning を持つ。 */
export interface KevCatalogStatus {
  readonly fresh: boolean;
  readonly catalogVersion: string | null | undefined;
  readonly reason: string | null;
  readonly expiryWarning?: string;
}

const KEV_VERSION_DATE = /^(\d{4})\.(\d{2})\.(\d{2})$/;

/** fresh かつ失効まで EXPIRY_WARNING_MS 以内のときの失効前警告文（T-007）。基準日はカタログ版の日付。 */
function kevExpiryWarning(catalogVersion: string | null | undefined, now: Date, maxAgeDays: number): string | undefined {
  const match = typeof catalogVersion === 'string' ? KEV_VERSION_DATE.exec(catalogVersion) : null;
  if (!match || !Number.isFinite(now.getTime())) return undefined;
  const released = Date.UTC(Number(match[1]), Number(match[2]) - 1, Number(match[3]));
  if (new Date(released).getUTCDate() !== Number(match[3])) return undefined;
  const expires = released + maxAgeDays * 86_400_000;
  const remaining = expires - now.getTime();
  if (remaining < 0 || remaining > EXPIRY_WARNING_MS) return undefined;
  return `KEV カタログの失効（カタログ版の日付から${String(maxAgeDays)}日）まで${String(Math.ceil(remaining / 86_400_000))}日以内です（失効日 ${new Date(expires).toISOString().slice(0, 10)}）。データの更新が必要です。`;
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
  const expiryWarning: string | undefined = kevExpiryWarning(catalogVersion, now, maxAgeDays);
  return Object.freeze({ fresh: true, catalogVersion, reason: null, ...(expiryWarning !== undefined && { expiryWarning }) });
}

/** refreshKev のストリーミング読み取りに使う reader の最小形。 */
export interface KevFetchReaderLike {
  // 実ストリームの BYOB reader では引数が必須のオーバーロードがあるため、引数は任意として受ける（呼び出しは無引数）。
  read(view?: Uint8Array): Promise<
    | { readonly done: true; readonly value?: undefined }
    | { readonly done: false; readonly value: Uint8Array }
  >;
  cancel(): Promise<unknown>;
  releaseLock(): void;
}

/** refreshKev のストリーミング取得に使う body の最小形。 */
export interface KevFetchBodyLike {
  // 実 fetch の ReadableStream.getReader（オーバーロード群）を受け付けるため引数は任意の形で受ける。
  getReader(options?: unknown): KevFetchReaderLike;
}

/** refreshKev が fetchImpl から受ける応答の最小形。body が無ければ text() へ倒れる（既存の差し替え互換）。 */
export interface KevFetchResponseLike {
  readonly ok: boolean;
  readonly status: number;
  text(): Promise<string>;
  readonly body?: KevFetchBodyLike | null;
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

/** 応答本文を上限つきで文字列にする。body があればストリーミングで数えて超えたら打ち切り、無ければ text() の結果を同じ上限で検査する。 */
async function readKevResponseText(res: KevFetchResponseLike): Promise<string> {
  const tooLarge = (): Error => new Error(`KEV の応答が大きすぎます（上限 ${String(KEV_MAX_BYTES)} バイト）`);
  const body: KevFetchBodyLike | null | undefined = res.body;
  if (body !== null && body !== undefined) {
    const reader: KevFetchReaderLike = body.getReader();
    const decoder = new TextDecoder('utf-8');
    const parts: string[] = [];
    let total = 0;
    try {
      for (;;) {
        const { done, value } = await reader.read();
        if (done) break;
        total += value.byteLength;
        if (total > KEV_MAX_BYTES) throw tooLarge();
        parts.push(decoder.decode(value, { stream: true }));
      }
      parts.push(decoder.decode());
    } finally {
      try { await reader.cancel(); } catch { /* 打ち切りや解放の失敗で元の成否を上書きしない */ }
      try { reader.releaseLock(); } catch { /* 打ち切りや解放の失敗で元の成否を上書きしない */ }
    }
    return parts.join('');
  }
  const text = await res.text();
  if (new TextEncoder().encode(text).byteLength > KEV_MAX_BYTES) throw tooLarge();
  return text;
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
  const text = await readKevResponseText(res);
  let json: unknown;
  try {
    json = JSON.parse(text);
  } catch {
    throw new Error('KEV の取得内容を JSON として読めません');
  }
  const parsed = parseKev(json);
  const sha256 = createHash('sha256').update(text).digest('hex');
  const tmp = `${path}.${randomUUID()}.tmp`;
  await mkdir(dirname(path), { recursive: true });
  try {
    await writeFile(tmp, text, { flag: 'wx', mode: 0o600 });
    await rename(tmp, path);
  } catch (error) {
    try { await rm(tmp, { force: true }); } catch { /* 削除の失敗で元の失敗を上書きしない */ }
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
