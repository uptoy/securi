// モードごとの組み立て。通信と実行はここ、判定と変換は pure な関数（evaluate・normalize）に任せる。
// 実行時動作は従来の modes.mjs と同一に保つ。モードは簡易 (runSimple)／TLS 詳細 (runTls)／
// 詳細 Lab (runDetailLab)／内部 (runInternal)。本格診断（能動診断）にはこのモジュールにも
// 入口が無い: policy の assertModeAllowed が未知モードを理由付きで拒否し、詳細は
// loopback 検証環境だけに限る従来のゲートをそのまま守る（型付けで緩めない）。
// @types/node が無いため node: モジュールは文字列指定子の動的読込で
// 最小型に絞る（同期APIのため top-level await で初期化時に読む）。
// 型は移行済み兄弟モジュール (.mts) から import type で取り、
// 実行時 import は文字列指定子の動的読込 (.mjs) のまま使う（AL34）。
// 未移行の bin/revocation-process.mjs だけは局所の最小型を残す。
import { getOwnHost } from './own-host.mjs';
import { readNucleiFindings } from './normalize/nuclei.mjs';
import { classifyTarget, assertModeAllowed, redactUrl } from './policy.mjs';
import { scanHtml } from './html.mjs';
import { classifyRetireResults } from './web-advisories.mjs';
import type { RetireClassification } from './web-advisories.mjs';
import { evaluateTestsslTls, tlsDetailChecks } from './web-tls.mjs';
import { ConsentWatchError, createConsentWatch } from './web-consent-watch.mjs';
import type { ConsentRecordSource } from './web-consent-watch.mjs';
import { findConsentRecordForDiagnosis } from './web-consent-store.mjs';
import type { ConsentRecord, ConsentTimeInput, DiagnosisKind } from './web-consent.mjs';
import { verifyCrlRevocation } from './web-revocation.mjs';
import type { CrlRevocationResult } from './web-revocation.mjs';
import type { Finding, FindingSeverity, WebCheck } from './web-types.mjs';
import { isRecord } from './web-types.mjs';
import { USER_AGENT } from './probe.mjs';
import type {
  FetchPageOptions,
  FetchPageResult,
  FetchScriptsOptions,
  LogEntry,
  ProbeCertOptions,
  ProbeCertResult,
  ProbeDnsOptions,
  ProbeDnsResult,
  ProbeHttpRedirectOptions,
  ProbeHttpRedirectResult,
  SavedScript,
} from './probe.mjs';
import type { EvaluationItem as SiblingEvaluationItem, SiteInput, SiteResult } from './evaluate.mjs';
import type { RunToolOptions as ExecRunToolOptions, ToolRun as ExecToolRun } from './exec.mjs';
import {
  normalizeWapiti,
  normalizeNikto,
  niktoErrors,
  normalizeZap,
  normalizeTrivy,
  normalizeRetire,
  normalizeTestssl,
  testsslScanStatus,
  dedupe,
} from './normalize.mjs';

// 送信する User-Agent に、会社名や案件名を入れない（ドメインは対象の URL に既に含まれる）。
const USER_AGENT_LAB = 'site-check-poc/0.1 (lab)';
/* ---- 動的読込の補助と最小型（@types/node が無いための局所定義） ---- */

function moduleRecord(moduleValue: unknown, label: string): Record<string, unknown> {
  if (!isRecord(moduleValue)) {
    throw new TypeError(`${label} を取得できませんでした`);
  }
  return moduleValue;
}

// 動的読込の境界はここ1件に集約する（AL34）。呼び出し側は取得先の型を
// 型引数で与えることだけができ、実行時の検査（無い・関数でない場合は TypeError）は同一。
// 動的読込の境界はここ1件に集約する（AL34）。取得先の型はキーごとの
// オーバーロードで固定し、実行時の検査（無い・関数でない場合は TypeError）は同一。
function requireFunction(record: Record<string, unknown>, key: 'readFile', label: string): FsPromisesLike['readFile'];
function requireFunction(record: Record<string, unknown>, key: 'writeFile', label: string): FsPromisesLike['writeFile'];
function requireFunction(record: Record<string, unknown>, key: 'mkdir', label: string): FsPromisesLike['mkdir'];
function requireFunction(record: Record<string, unknown>, key: 'mkdtemp', label: string): FsPromisesLike['mkdtemp'];
function requireFunction(record: Record<string, unknown>, key: 'realpath', label: string): FsPromisesLike['realpath'];
function requireFunction(record: Record<string, unknown>, key: 'rm', label: string): FsPromisesLike['rm'];
function requireFunction(record: Record<string, unknown>, key: 'spawnSync', label: string): SpawnSyncFn;
function requireFunction(record: Record<string, unknown>, key: 'createHash', label: string): (algorithm: string) => HashLike;
function requireFunction(record: Record<string, unknown>, key: 'closeSync', label: string): FsSyncLike['closeSync'];
function requireFunction(record: Record<string, unknown>, key: 'existsSync', label: string): FsSyncLike['existsSync'];
function requireFunction(record: Record<string, unknown>, key: 'fstatSync', label: string): FsSyncLike['fstatSync'];
function requireFunction(record: Record<string, unknown>, key: 'openSync', label: string): FsSyncLike['openSync'];
function requireFunction(record: Record<string, unknown>, key: 'readSync', label: string): FsSyncLike['readSync'];
function requireFunction(record: Record<string, unknown>, key: 'homedir', label: string): OsLike['homedir'];
function requireFunction(record: Record<string, unknown>, key: 'tmpdir', label: string): OsLike['tmpdir'];
function requireFunction(record: Record<string, unknown>, key: 'join', label: string): PathLike['join'];
function requireFunction(record: Record<string, unknown>, key: 'dirname', label: string): PathLike['dirname'];
function requireFunction(record: Record<string, unknown>, key: 'resolve', label: string): PathLike['resolve'];
function requireFunction(record: Record<string, unknown>, key: 'isAbsolute', label: string): PathLike['isAbsolute'];
function requireFunction(record: Record<string, unknown>, key: 'fileURLToPath', label: string): UrlLike['fileURLToPath'];
function requireFunction(record: Record<string, unknown>, key: 'fetchPage', label: string): FetchPageFn;
function requireFunction(record: Record<string, unknown>, key: 'probeHttpRedirect', label: string): ProbeHttpRedirectFn;
function requireFunction(record: Record<string, unknown>, key: 'probeCert', label: string): ProbeCertFn;
function requireFunction(record: Record<string, unknown>, key: 'probeDns', label: string): ProbeDnsFn;
function requireFunction(record: Record<string, unknown>, key: 'fetchScripts', label: string): FetchScriptsFn;
function requireFunction(record: Record<string, unknown>, key: 'evaluateSite', label: string): EvaluateSiteFn;
function requireFunction(record: Record<string, unknown>, key: 'runTool', label: string): RunToolFn;
function requireFunction(record: Record<string, unknown>, key: 'revocationCommand', label: string): RevocationCommandFn;
function requireFunction(record: Record<string, unknown>, key: 'parseRevocationResult', label: string): ParseRevocationResultFn;
function requireFunction(record: Record<string, unknown>, key: string, label: string): unknown {
  const value: unknown = record[key];
  if (typeof value !== 'function') {
    throw new TypeError(`${label} を取得できませんでした`);
  }
  return value;
}

/**
 * 例外から文字列の欄を読む。従来の error.message 等と同じく、null／undefined への
 * アクセスは TypeError にする（V8 と同じ文言）。記録でない値と非文字列の欄は
 * undefined を返す（従来は非文字列もそのまま返したが、呼び出し側が扱うのは
 * Error・fs エラーの文字列の欄だけである）。
 */
function thrownStringField(error: unknown, key: string): string | undefined {
  if (error === null || error === undefined) {
    throw new TypeError(`Cannot read properties of ${error === null ? 'null' : 'undefined'} (reading '${key}')`);
  }
  if (!isRecord(error)) return undefined;
  const value: unknown = error[key];
  return typeof value === 'string' ? value : undefined;
}

/** 例外から message を読む。 */
function errorMessage(error: unknown): string | undefined {
  return thrownStringField(error, 'message');
}

/** 例外から code を読む（errorMessage と同じ規律。従来の error.code）。 */
function errorCode(error: unknown): string | undefined {
  return thrownStringField(error, 'code');
}

/** 例外から name を読む（errorMessage と同じ規律。従来の error.name）。 */
function errorName(error: unknown): string | undefined {
  return thrownStringField(error, 'name');
}

/**
 * 欄を読むための記録を返す。null／undefined は従来のプロパティアクセスと
 * 同じく TypeError にし、それ以外の非記録値は空の記録として読む
 * （文字列・数値・配列の欄が undefined になる従来の読み方を保つ）。
 */
function recordForFieldAccess(value: unknown, key: string): Record<string, unknown> {
  if (value === null || value === undefined) {
    throw new TypeError(`Cannot read properties of ${value === null ? 'null' : 'undefined'} (reading '${key}')`);
  }
  return isRecord(value) ? value : {};
}

/** env の記録（値が文字列か undefined のものだけ）を判定する型述語。 */
function isEnvRecord(value: unknown): value is Record<string, string | undefined> {
  return isRecord(value) && Object.values(value).every((entry: unknown) => entry === undefined || typeof entry === 'string');
}

/** process.env（own-host.mts と同じ作法で globalThis 経由で読む）。 */
function processEnv(): Record<string, string | undefined> {
  const proc: unknown = globalThis.process;
  if (!isRecord(proc)) return {};
  const env: unknown = proc['env'];
  return isEnvRecord(env) ? env : {};
}

/** Buffer の実体（使う操作だけの最小型）。 */
interface ByteBuffer {
  readonly length: number;
  [index: number]: number;
  readUIntBE(offset: number, length: number): number;
  subarray(begin: number, end: number): ByteBuffer;
  toString(encoding?: string): string;
}

interface BufferCtorLike {
  allocUnsafe(size: number): ByteBuffer;
  from(data: string, encoding?: string): ByteBuffer;
}

/** Buffer コンストラクタ（allocUnsafe と from を関数として持つもの）を判定する型述語。 */
function isBufferCtorLike(value: unknown): value is BufferCtorLike {
  if (typeof value !== 'function') return false;
  return typeof Reflect.get(value, 'allocUnsafe') === 'function' && typeof Reflect.get(value, 'from') === 'function';
}

const bufferSpecifier: string = 'node:buffer';
const bufferModule: unknown = await import(bufferSpecifier);
const bufferRecord: Record<string, unknown> = moduleRecord(bufferModule, 'node:buffer');
const bufferValue: unknown = bufferRecord['Buffer'];
if (typeof bufferValue !== 'function') {
  throw new TypeError('node:buffer の Buffer を取得できませんでした');
}
if (!isBufferCtorLike(bufferValue)) {
  throw new TypeError('node:buffer の Buffer.allocUnsafe / Buffer.from を取得できませんでした');
}
const Buffer: BufferCtorLike = bufferValue;

/** node:fs/promises の使う関数だけの最小型。 */
interface FsPromisesLike {
  readFile(path: string, encoding: string): Promise<string>;
  writeFile(path: string, data: string | ByteBuffer, options?: { readonly mode?: number; readonly flag?: string }): Promise<void>;
  mkdir(path: string, options?: { readonly recursive?: boolean }): Promise<unknown>;
  mkdtemp(prefix: string): Promise<string>;
  realpath(path: string): Promise<string>;
  rm(path: string, options?: { readonly recursive?: boolean; readonly force?: boolean }): Promise<void>;
}

const fsPromisesSpecifier: string = 'node:fs/promises';
const fsPromisesRecord: Record<string, unknown> = moduleRecord(await import(fsPromisesSpecifier), 'node:fs/promises');
const readFile: FsPromisesLike['readFile'] = requireFunction(fsPromisesRecord, 'readFile', 'node:fs/promises.readFile');
const writeFile: FsPromisesLike['writeFile'] = requireFunction(fsPromisesRecord, 'writeFile', 'node:fs/promises.writeFile');
const mkdir: FsPromisesLike['mkdir'] = requireFunction(fsPromisesRecord, 'mkdir', 'node:fs/promises.mkdir');
const mkdtemp: FsPromisesLike['mkdtemp'] = requireFunction(fsPromisesRecord, 'mkdtemp', 'node:fs/promises.mkdtemp');
const realpath: FsPromisesLike['realpath'] = requireFunction(fsPromisesRecord, 'realpath', 'node:fs/promises.realpath');
const rm: FsPromisesLike['rm'] = requireFunction(fsPromisesRecord, 'rm', 'node:fs/promises.rm');
/** node:child_process の spawnSync（使う欄だけの最小型）。 */
interface SpawnSyncOptions {
  readonly encoding?: string;
  readonly timeout?: number;
  readonly killSignal?: string;
  readonly maxBuffer?: number;
  readonly input?: ByteBuffer | string;
  readonly stdio?: readonly string[];
}

interface SpawnSyncResultLike {
  readonly error?: Error | null;
  readonly signal?: string | null;
  readonly status: number | null;
  readonly stdout?: string | null;
}

type SpawnSyncFn = (command: string, args: readonly string[], options?: SpawnSyncOptions) => SpawnSyncResultLike;

const childProcessSpecifier: string = 'node:child_process';
const childProcessRecord: Record<string, unknown> = moduleRecord(await import(childProcessSpecifier), 'node:child_process');
const spawnSync: SpawnSyncFn = requireFunction(childProcessRecord, 'spawnSync', 'node:child_process.spawnSync');

/** node:crypto の createHash の戻り値（使う操作だけの最小型）。 */
interface HashLike {
  update(data: ByteBuffer | Uint8Array): HashLike;
  digest(encoding: string): string;
}

/** node:crypto の X509Certificate（使う欄と操作だけの最小型）。 */
interface X509CertificateLike {
  readonly raw: ByteBuffer;
  readonly ca: boolean;
  readonly serialNumber: string;
  readonly issuer: string;
  readonly publicKey: unknown;
  checkHost(name: string, options: { readonly subject: string; readonly partialWildcards: boolean }): string;
  checkIssued(other: X509CertificateLike): boolean;
  verify(key: unknown): boolean;
  toString(): string;
}

type X509CertificateCtor = new (data: string | ByteBuffer) => X509CertificateLike;

const cryptoSpecifier: string = 'node:crypto';
const cryptoRecord: Record<string, unknown> = moduleRecord(await import(cryptoSpecifier), 'node:crypto');
const createHash: (algorithm: string) => HashLike =
  requireFunction(cryptoRecord, 'createHash', 'node:crypto.createHash');
/** X509Certificate コンストラクタ（関数であるもの）を判定する型述語。 */
function isX509CertificateCtor(value: unknown): value is X509CertificateCtor {
  return typeof value === 'function';
}

const x509Value: unknown = cryptoRecord['X509Certificate'];
if (!isX509CertificateCtor(x509Value)) {
  throw new TypeError('node:crypto の X509Certificate を取得できませんでした');
}
const X509Certificate: X509CertificateCtor = x509Value;

/** node:fs の同期API（使う関数だけの最小型）。 */
interface FsSyncLike {
  readonly constants: { readonly O_RDONLY: number; readonly O_NOFOLLOW: number; readonly O_NONBLOCK: number };
  closeSync(fd: number): void;
  existsSync(path: string): boolean;
  fstatSync(fd: number): { isFile(): boolean; readonly size: number };
  openSync(path: string, flags: number): number;
  readSync(fd: number, buffer: ByteBuffer, offset: number, length: number): number;
}

const fsSpecifier: string = 'node:fs';
const fsRecord: Record<string, unknown> = moduleRecord(await import(fsSpecifier), 'node:fs');
const fsConstantsValue: unknown = fsRecord['constants'];
/** fs.constants（使う3定数を数値として持つもの）を判定する型述語。 */
function isFsConstants(value: unknown): value is FsSyncLike['constants'] {
  if (!isRecord(value)) return false;
  return typeof value['O_RDONLY'] === 'number' && typeof value['O_NOFOLLOW'] === 'number' && typeof value['O_NONBLOCK'] === 'number';
}
if (!isFsConstants(fsConstantsValue)) {
  throw new TypeError('node:fs の constants を取得できませんでした');
}
const fsConstants: FsSyncLike['constants'] = fsConstantsValue;
const closeSync: FsSyncLike['closeSync'] = requireFunction(fsRecord, 'closeSync', 'node:fs.closeSync');
const existsSync: FsSyncLike['existsSync'] = requireFunction(fsRecord, 'existsSync', 'node:fs.existsSync');
const fstatSync: FsSyncLike['fstatSync'] = requireFunction(fsRecord, 'fstatSync', 'node:fs.fstatSync');
const openSync: FsSyncLike['openSync'] = requireFunction(fsRecord, 'openSync', 'node:fs.openSync');
const readSync: FsSyncLike['readSync'] = requireFunction(fsRecord, 'readSync', 'node:fs.readSync');

/** node:os（使う関数だけの最小型）。 */
interface OsLike {
  homedir(): string;
  tmpdir(): string;
}

const osSpecifier: string = 'node:os';
const osRecord: Record<string, unknown> = moduleRecord(await import(osSpecifier), 'node:os');
const os: OsLike = {
  homedir: requireFunction(osRecord, 'homedir', 'node:os.homedir'),
  tmpdir: requireFunction(osRecord, 'tmpdir', 'node:os.tmpdir'),
};

/** node:path（使う関数だけの最小型）。 */
interface PathLike {
  join(...parts: string[]): string;
  dirname(path: string): string;
  resolve(...parts: string[]): string;
  isAbsolute(path: string): boolean;
}

const pathSpecifier: string = 'node:path';
const pathRecord: Record<string, unknown> = moduleRecord(await import(pathSpecifier), 'node:path');
const join: PathLike['join'] = requireFunction(pathRecord, 'join', 'node:path.join');
const dirname: PathLike['dirname'] = requireFunction(pathRecord, 'dirname', 'node:path.dirname');
const resolve: PathLike['resolve'] = requireFunction(pathRecord, 'resolve', 'node:path.resolve');
const isAbsolute: PathLike['isAbsolute'] = requireFunction(pathRecord, 'isAbsolute', 'node:path.isAbsolute');

/** node:url（使う関数だけの最小型）。 */
interface UrlLike {
  fileURLToPath(url: string): string;
}

const urlSpecifier: string = 'node:url';
const urlRecord: Record<string, unknown> = moduleRecord(await import(urlSpecifier), 'node:url');
const fileURLToPath: UrlLike['fileURLToPath'] =
  requireFunction(urlRecord, 'fileURLToPath', 'node:url.fileURLToPath');
/* ---- probe／evaluate／exec は移行済み兄弟の型を import type で取り、
   実行時だけ文字列指定子の動的読込で .mjs を読む（AL34）。
   未移行の revocation-process（後掲）だけ局所の最小型を残す。 ---- */

// probe の各関数の型。戻り値と signal 以外の入力は probe.mts の公開型そのもの。
// signal だけは modes の gate が AbortSignal | null | undefined を返すため
// AbortSignal | null も受ける形に広げる（probe 側も throwIfAborted 等で
// null・undefined の両方を実行時に扱える。広げたのは signal の欄だけ）。
type FetchPageFn = (
  url: string,
  options: Omit<FetchPageOptions, 'signal'> & { readonly signal?: AbortSignal | null | undefined },
) => Promise<FetchPageResult>;
type ProbeHttpRedirectFn = (
  url: string,
  options: Omit<ProbeHttpRedirectOptions, 'signal'> & { readonly signal?: AbortSignal | null | undefined },
) => Promise<ProbeHttpRedirectResult>;
type ProbeCertFn = (
  host: string,
  options: Omit<ProbeCertOptions, 'signal'> & { readonly signal?: AbortSignal | null | undefined },
) => Promise<ProbeCertResult>;
type ProbeDnsFn = (
  domain: string,
  options: Omit<ProbeDnsOptions, 'signal'> & { readonly signal?: AbortSignal | null | undefined },
) => Promise<ProbeDnsResult>;
type FetchScriptsFn = (
  urls: readonly string[],
  options: Omit<FetchScriptsOptions, 'signal'> & { readonly signal?: AbortSignal | null | undefined },
) => Promise<SavedScript[]>;

const probeSpecifier: string = './probe.mjs';
const probeRecord: Record<string, unknown> = moduleRecord(await import(probeSpecifier), './probe.mjs');
const fetchPage: FetchPageFn = requireFunction(probeRecord, 'fetchPage', './probe.mjs.fetchPage');
const probeHttpRedirect: ProbeHttpRedirectFn =
  requireFunction(probeRecord, 'probeHttpRedirect', './probe.mjs.probeHttpRedirect');
const probeCert: ProbeCertFn = requireFunction(probeRecord, 'probeCert', './probe.mjs.probeCert');
const probeDns: ProbeDnsFn = requireFunction(probeRecord, 'probeDns', './probe.mjs.probeDns');
const fetchScripts: FetchScriptsFn =
  requireFunction(probeRecord, 'fetchScripts', './probe.mjs.fetchScripts');
// USER_AGENT だけは静的 import で受ける（ブラケットアクセスでは未使用と誤判定されるため）。
const userAgentValue: unknown = USER_AGENT;
if (typeof userAgentValue !== 'string') {
  throw new TypeError('./probe.mjs.USER_AGENT を取得できませんでした');
}
// 従来の modes.mjs と同じく取り込むが、送信には USER_AGENT_LAB を使うため値は使わない（取得できることの確認だけ行う）。

/** evaluateSite の項目1件（evaluate.mts の公開型そのもの。旧名で再公開する）。 */
export type EvaluationItem = SiblingEvaluationItem;

/** evaluateSite の戻り値（evaluate.mts の SiteResult そのもの。旧名で再公開する）。 */
export type EvaluationResult = SiteResult;

// evaluateSite の入力。型は evaluate.mts の SiteInput を基本にするが、
// 次の3欄だけは modes 側の値の型が SiteInput と合わないため unknown のまま受ける（AL34 残置）:
// - cert: probe の ProbeCertResult.error は string | number | null で、
//   evaluate の CertLike.error（string | null | undefined）と型がずれる。
//   実行時は evaluate 側がそのまま読むため、ここでは素通しする。
// - retire: modes の report は JSON のまま unknown で保持しており、
//   evaluate の RetireLike への絞り込みは evaluate 側に任せる。
// - html: scanHtml の戻り値は readonly 配列を持ち、
//   SiteInput.html の（mutable な）配列型とはそのまま合わない。
// それ以外の欄（headers・dns・httpRedirect・setCookies・各スカラー）は
// SiteInput の型で検査される。
type EvaluateSiteFn = (
  input: Omit<SiteInput, 'cert' | 'retire' | 'html'> & {
    readonly cert?: unknown;
    readonly retire?: unknown;
    readonly html?: unknown;
  },
) => SiteResult;

const evaluateSpecifier: string = './evaluate.mjs';
const evaluateRecord: Record<string, unknown> = moduleRecord(await import(evaluateSpecifier), './evaluate.mjs');
const evaluateSite: EvaluateSiteFn =
  requireFunction(evaluateRecord, 'evaluateSite', './evaluate.mjs.evaluateSite');

/** exec.mjs runTool の入力（exec.mts の公開型そのもの。旧名で再公開する）。 */
export type RunToolOptions = ExecRunToolOptions;

/**
 * exec.mjs runTool の戻り値に、modes が付ける欄を足した型。
 * 基本の欄と型は exec.mts の ToolRun そのもの。modes 側で足すのは
 * error（retire の失敗理由）・failed／failure（工程の成否）・code と、
 * 旧来の記録に付随する欄を受けるための index signature だけ（AL34）。
 * exec の ToolRun に無い欄を modes の利用側が読む場合はこの拡張で受ける。
 */
export interface ToolRun extends ExecToolRun {
  readonly error?: string;
  readonly failed?: boolean;
  readonly failure?: string | null;
  readonly code?: string;
  readonly [key: string]: unknown;
}

type RunToolFn = (options: ExecRunToolOptions) => Promise<ToolRun>;

const execSpecifier: string = './exec.mjs';
const execRecord: Record<string, unknown> = moduleRecord(await import(execSpecifier), './exec.mjs');
const runTool: RunToolFn = requireFunction(execRecord, 'runTool', './exec.mjs.runTool');

/** bin/revocation-process.mjs の検証器の実行結果（parseRevocationResult が読む欄だけ）。 */
interface RevocationRunResult {
  readonly status?: number | null;
  readonly stdout?: unknown;
  readonly error?: unknown;
  readonly signal?: unknown;
}

type RevocationCommandFn = (
  kind: string,
  evidenceDirectory: string,
  options?: { readonly untrustedChain?: boolean | undefined },
) => { readonly file: string; readonly args: string[] };
type ParseRevocationResultFn = (kind: string, result: RevocationRunResult) => string;
type OfflineRunVerifier = (request: {
  readonly kind: string;
  readonly directory: string;
  readonly untrustedChain?: boolean;
}) => SpawnSyncResultLike | Promise<SpawnSyncResultLike>;

/** 検証器の実行関数（関数であるもの）を判定する型述語。manifest の検証に使う。 */
function isOfflineRunVerifier(value: unknown): value is OfflineRunVerifier {
  return typeof value === 'function';
}

const revocationSpecifier: string = '../bin/revocation-process.mjs';
const revocationRecord: Record<string, unknown> = moduleRecord(await import(revocationSpecifier), '../bin/revocation-process.mjs');
const revocationCommand: RevocationCommandFn =
  requireFunction(revocationRecord, 'revocationCommand', '../bin/revocation-process.mjs.revocationCommand');
const parseRevocationResult: ParseRevocationResultFn =
  requireFunction(revocationRecord, 'parseRevocationResult', '../bin/revocation-process.mjs.parseRevocationResult');
const revocationMaxBytesValue: unknown = revocationRecord['REVOCATION_RESULT_MAX_BYTES'];
if (typeof revocationMaxBytesValue !== 'number') {
  throw new TypeError('../bin/revocation-process.mjs.REVOCATION_RESULT_MAX_BYTES を取得できませんでした');
}
const REVOCATION_RESULT_MAX_BYTES: number = revocationMaxBytesValue;

const HERE = dirname(fileURLToPath(import.meta.url));
export const POC_ROOT = join(HERE, '..');
export const SECURI_ROOT = join(POC_ROOT, '..');
export const TOOLS = Object.freeze({
  retire: join(SECURI_ROOT, 'tools/retire/node_modules/.bin/retire'),
  retireRepository: join(SECURI_ROOT, 'retire.js/repository/jsrepository-v5.json'),
  nuclei: 'nuclei',
  nucleiTemplates: join(SECURI_ROOT, 'tools/nuclei-templates/http'),
  wapiti: join(SECURI_ROOT, 'tools/wapiti-venv/bin/wapiti'),
  nikto: join(SECURI_ROOT, 'tools/nikto/program/nikto.pl'),
  testssl: join(SECURI_ROOT, 'tools/testssl.sh/testssl.sh'),
  bash5: '/opt/homebrew/bin/bash',
  openssl3: '/opt/homebrew/opt/openssl@3/bin/openssl',
  trivy: 'trivy',
  zap: '/Applications/ZAP.app/Contents/Java/zap.sh',
  javaHome: '/opt/homebrew/opt/openjdk@17/libexec/openjdk.jdk/Contents/Home',
  zapPlanTemplate: join(POC_ROOT, 'zap/plan-lab.template.yaml'),
  // Lazy getter: resolve (and fail closed) only when a run actually reads it.
  get hoResult() { return join(SECURI_ROOT, `results/2026-12-12/http-observatory-${getOwnHost()}.json`); },
});

// ---- 同意の再検証（診断経路） ----
//
// web-audit.mjs の配線と同型: consentRecord が渡されたときだけ同意監視を
// 開始し、通信（egress）の前に初回検証を通す。途中の工程境界で
// assertConsent() を呼び、同意の喪失・期限切れ・陳腐化を ConsentWatchError
// として fail-closed に止める。callers は finally で stop() する。
// consentRecord === undefined のときは監視なしで従来どおり（no-op）。
// 明示的な null（ストアのミス等）は同意ソースとして扱い、失敗側に倒す。
// runTool を受ける工程（testssl・Lab・retire）には gate.signal を渡し、実行中の
// 同意喪失で子プロセスも止める。probe.mjs の取得にも gate.signal を渡し、
// JS の一括取得では各取得の直前に assertConsent() で再検証する（工程境界だけでは遅い）。
// どちらも gate.signal が undefined のとき（同意記録なし）は従来どおり。
// 種別が未指定の入口は最厳格な詳細種別 (active-check) として扱う。未指定を
// 種別なしの判定に倒すと、簡易種別だけの記録が詳細工程の入口を通ってしまう。
/** openModesConsentGate の入力。consentRecord が undefined のときだけ監視なし（従来どおり）。 */
export interface OpenModesConsentGateOptions {
  readonly consentRecord?: ConsentRecordSource | null | undefined;
  readonly host?: string;
  readonly diagnosisKind?: DiagnosisKind;
  readonly signal?: AbortSignal | null;
  readonly consentIntervalMs?: number | undefined;
  readonly consentNowFn?: (() => number | Date) | undefined;
  readonly consentSetTimeoutFn?: ((handler: () => unknown, ms: number) => unknown) | undefined;
  readonly consentClearTimeoutFn?: ((handle: unknown) => void) | undefined;
}

/** openModesConsentGate の戻り値。signal は渡された信号をそのまま素通しする。 */
export interface ModesConsentGate {
  assertConsent(): void;
  readonly signal: AbortSignal | null | undefined;
  stop(): void;
}

export async function openModesConsentGate({ consentRecord, host, diagnosisKind = 'active-check', signal, consentIntervalMs, consentNowFn, consentSetTimeoutFn, consentClearTimeoutFn }: OpenModesConsentGateOptions = {}): Promise<ModesConsentGate> {
  if (consentRecord === undefined) {
    return { assertConsent() {}, signal, stop() {} };
  }
  const watch = createConsentWatch({
    // 明示的な null は getter が null を返す形に寄せて渡し、失敗側に倒す
    // （冒頭コメントの従来どおり。監視側は null を invalid-record として拒否する）。
    // host 未指定は空文字で渡し、監視側の検証（非空の文字列を要求）に落とす。
    record: consentRecord === null ? () => null : consentRecord, host: host ?? '', diagnosisKind, intervalMs: consentIntervalMs,
    nowFn: consentNowFn, setTimeoutFn: consentSetTimeoutFn, clearTimeoutFn: consentClearTimeoutFn,
  });
  await watch.start();
  try {
    watch.assertValid();
  } catch (error) {
    watch.stop();
    throw error;
  }
  return {
    assertConsent: () => watch.assertValid(),
    signal: watch.combinedSignal(signal),
    stop: () => { watch.stop(); },
  };
}

// ---- 同意ゲート（CLI 経路、R09-02） ----
// consentStore が渡されたときだけ、対象ホストとモード種別に有効な同意記録を
// 台帳で確認し、無ければ通信・ツール実行の前に拒否する。ストア未指定時は
// 従来どおり（自社・検証環境の範囲強制は policy 側が担う）。diagnose.mjs は
// PORTFOLIO_CONSENT_FILE が設定されたとき同じストアを構築して渡す。
// consentRecord の監視ゲート（openModesConsentGate）とは別に、ストアによる
// 事前確認をここで行う（直接呼び出しの迂回防止）。

/** CLI の同意確認に必要なストアの最小形（Web 経路と同一ストア）。 */
export interface CliConsentStoreLike {
  loadByHost(host: string, now: ConsentTimeInput): Promise<readonly ConsentRecord[]>;
}

export const CLI_CONSENT_KIND_BY_MODE = Object.freeze({
  simple: 'passive-check',
  tls: 'passive-check',
  detail: 'content-check',
} as const satisfies Record<string, DiagnosisKind>);

/** モード名から同意種別を引く（未対応のモードは undefined）。 */
function consentKindForMode(map: Readonly<Record<string, DiagnosisKind>>, mode: string): DiagnosisKind | undefined {
  return map[mode];
}

export async function resolveCliConsentRecord({ consentStore, mode, host, now = new Date() }: {
  readonly consentStore?: CliConsentStoreLike | undefined;
  readonly mode: string;
  readonly host: string;
  readonly now?: ConsentTimeInput;
}): Promise<ConsentRecord | null> {
  if (consentStore === undefined) return null;
  const kind: DiagnosisKind | undefined = consentKindForMode(CLI_CONSENT_KIND_BY_MODE, mode);
  if (kind === undefined) throw new Error(`同意ゲートが未対応のモードです: ${mode}`);
  const record = await findConsentRecordForDiagnosis(consentStore, host, kind, now);
  if (!record) {
    throw new Error(`診断対象 ${host} の同意記録が確認できませんでした（モード ${mode}）。同意台帳に有効な記録がないため実行を拒否します。`);
  }
  return record;
}

/** 同意監視がモードごとに要求する種別（runSimple/runTls は passive-check、Lab は active-check）。 */
export const CLI_CONSENT_WATCH_KIND_BY_MODE = Object.freeze({
  simple: 'passive-check',
  tls: 'passive-check',
  detail: 'active-check',
} as const satisfies Record<string, DiagnosisKind>);

/**
 * ストアを再読込する同意記録 getter（bin/diagnose-shared.mjs の配線と同型）。
 * 毎回の監視チェックで loadByHost を読み直すため、実行中の失効・期限切れが
 * 検出できる。有効な記録が無ければ null を返し（監視側で fail-closed）、
 * ストアの例外はそのまま伝播して監視側で check-error として中断する。
 * consentStore が無ければ undefined を返し、監視なしの従来どおりにする。
 */
export function createCliConsentRecordGetter({ consentStore, mode, host, nowFn = Date.now }: {
  readonly consentStore?: CliConsentStoreLike | undefined;
  readonly mode: string;
  readonly host: string;
  readonly nowFn?: (() => ConsentTimeInput) | undefined;
}): ConsentRecordSource | undefined {
  if (consentStore === undefined) return undefined;
  const kind: DiagnosisKind | undefined = consentKindForMode(CLI_CONSENT_WATCH_KIND_BY_MODE, mode);
  if (kind === undefined) throw new Error(`同意ゲートが未対応のモードです: ${mode}`);
  return async () => findConsentRecordForDiagnosis(consentStore, host, kind, nowFn());
}

// ---- 自社サイトの簡易診断 ----

/** 簡易診断の入力（同意関連は openModesConsentGate と同形）。 */
export interface RunSimpleOptions {
  readonly target: string;
  readonly runDir: string;
  readonly dkimSelector?: string;
  readonly now?: Date;
  readonly consentStore?: CliConsentStoreLike;
  readonly consentRecord?: ConsentRecordSource | null;
  readonly consentIntervalMs?: number;
  readonly consentNowFn?: () => number | Date;
  readonly consentSetTimeoutFn?: (handler: () => unknown, ms: number) => unknown;
  readonly consentClearTimeoutFn?: (handle: unknown) => void;
}

/** 評価項目から作る指摘1件（Finding の一部だけを持つ従来の形のまま）。 */
export interface EvaluateItemFinding {
  readonly tool: string;
  readonly id: string;
  readonly mode: string;
  readonly category: string;
  readonly title: string;
  readonly severity: FindingSeverity;
  readonly target: string;
  readonly evidence: string;
  readonly confidence: string;
  readonly remediation: string;
}

/** 保存済み HTTP Observatory 参照の成功形。値は JSON のまま保持する。 */
export interface HoReferenceSuccess {
  readonly file: string;
  readonly responseDate: unknown;
  readonly testsPassed: unknown;
  readonly testsFailed: unknown;
  readonly tests: readonly { readonly name: string; readonly pass: boolean; readonly result: unknown }[];
}

/** 保存済み HTTP Observatory 参照の失敗形。 */
export interface HoReferenceFailure {
  readonly file: string;
  readonly error: string | undefined;
}

export type HoReference = HoReferenceSuccess | HoReferenceFailure;

/** 簡易診断の戻り値。 */
export interface RunSimpleResult {
  readonly evaluation: EvaluationResult;
  readonly findings: readonly (Finding | EvaluateItemFinding)[];
  readonly log: LogEntry[];
  readonly scripts: readonly SavedScript[];
  readonly hoReference: HoReference;
  readonly retireSummary: ToolRun;
  readonly retireEvidence: RetireClassification | null;
  readonly durationMs: number;
  readonly page: { readonly finalUrl: string; readonly status: number };
}

export async function runSimple({ target, runDir, dkimSelector, now = new Date(), consentStore, consentRecord, consentIntervalMs, consentNowFn, consentSetTimeoutFn, consentClearTimeoutFn }: RunSimpleOptions): Promise<RunSimpleResult> {
  const start = performance.now();
  const log: LogEntry[] = [];
  const targetInfo = classifyTarget(target);
  assertModeAllowed('simple', targetInfo);
  await resolveCliConsentRecord({ consentStore, mode: 'simple', host: targetInfo.host, now });
  // 同意監視は通信の前に開始し、初回検証を通す（失敗時はここで止まる）。
  // 以下の工程境界の assertConsent() が実行中の再検証になる。
  const gate = await openModesConsentGate({
    consentRecord, host: targetInfo.host, diagnosisKind: 'passive-check',
    consentIntervalMs, consentNowFn, consentSetTimeoutFn, consentClearTimeoutFn,
  });
  try {
  gate.assertConsent();
  const page = await fetchPage(target, { log, signal: gate.signal });
  gate.assertConsent();
  // 応答が正常な HTML でなければ評価しない（404 や JSON を自社の評価として扱わない。R3-8）。
  if (page.status >= 400) throw new Error(`トップページの応答が ${String(page.status)} です。評価を中止します`);
  // probe の headers 値は string | string[] | undefined。配列は従来どおり
  // 文字列化（カンマ区切り）して regex に渡し、欠落は空文字で渡す。
  const contentType: string | string[] | undefined = page.headers['content-type'];
  const contentTypeText: string = typeof contentType === 'string' ? contentType : Array.isArray(contentType) ? contentType.join(',') : '';
  if (!/text\/html|application\/xhtml/i.test(contentTypeText)) {
    throw new Error('トップページが HTML ではありません。評価を中止します');
  }
  // 本文が上限を超えたときは、一部だけで評価しない（R3-9）。
  if (page.truncated) throw new Error('トップページの本文が上限（2 MB）を超えました。一部だけの評価はしません');
  const httpUrl = `http://${targetInfo.host}/`;
  const redirect = await probeHttpRedirect(httpUrl, { log, signal: gate.signal });
  gate.assertConsent();
  const cert = await probeCert(targetInfo.host, { log, signal: gate.signal });
  gate.assertConsent();
  const dns = await probeDns(targetInfo.host, { log, dkimSelector, signal: gate.signal });
  gate.assertConsent();
  const html = scanHtml(page.body, page.finalUrl);
  const jsDir = join(runDir, 'js');
  // 一括取得の途中でも止める: 各取得の直前に再検証し、取得中は信号で中断する。
  const scripts = await fetchScripts(html.sameOriginScripts, { outDir: jsDir, log, signal: gate.signal, assertConsent: () => { gate.assertConsent(); } });
  gate.assertConsent();
  const retire = await runRetireOn(jsDir, runDir, { signal: gate.signal });
  gate.assertConsent();
  const evaluation = evaluateSite({
    now,
    host: targetInfo.host,
    isHttps: page.finalUrl.startsWith('https:'),
    headers: page.headers,
    setCookies: page.setCookies,
    httpRedirect: redirect,
    cert,
    html,
    dns,
    dkimSelector,
    retire: retire.report,
    retireError: retire.summary.error,
    jsFetched: scripts.length,
  });
  const hoReference = await readHoReference();
  // 保存名（01.js …）から元の URL を引けるようにし、版の抽出に URL を使えるようにする（A3 の指摘）。
  const urlByFile = Object.fromEntries(scripts.map((s) => [s.file, s.url]));
  const retireReportPresent: boolean = retire.report !== null && retire.report !== undefined;
  const findings: Finding[] = retireReportPresent ? normalizeRetire(retire.report, { mode: 'simple', version: '6.1.2', urlByFile }) : [];
  const itemFindings: EvaluateItemFinding[] = evaluation.items
    .filter((it) => it.grade === 'C' || it.grade === 'D')
    .map((it) => ({
      tool: 'evaluate',
      id: it.id,
      mode: 'simple',
      category: it.id,
      title: `${it.label}：${it.status}`,
      severity: it.grade === 'D' ? 'medium' : 'low',
      target: redactUrl(page.finalUrl),
      evidence: it.basis,
      confidence: '確認済み',
      remediation: '',
    }));
  return {
    evaluation,
    findings: [...findings, ...itemFindings],
    log,
    scripts,
    hoReference,
    retireSummary: retire.summary,
    retireEvidence: retireReportPresent && (retire.summary.error === undefined || retire.summary.error === '') ? classifyRetireResults(retire.report) : null,
    durationMs: Math.round(performance.now() - start),
    page: { finalUrl: redactUrl(page.finalUrl), status: page.status },
  };
  } finally {
    gate.stop();
  }
}

/** runRetireOn の戻り値。report は JSON のまま（形は呼び出し側で絞る）。 */
interface RetireOnResult {
  readonly report: unknown;
  readonly summary: ToolRun;
}

/**
 * 実行に至らなかった工程の ToolRun 記録を、必須欄をそろえて作る。
 * 従来の部分的な記録（欄が欠けたまま ToolRun として扱われていたもの）に、
 * 実行結果の既定値（終了コードなし・時間超過なし・サンプリングなし）を補う。
 * 任意の追加欄（error・failed・failure・code）は渡されたときだけ付く。
 */
function incompleteToolRun(fields: {
  readonly label: string;
  readonly command: string;
  readonly args?: readonly string[] | undefined;
  readonly error?: string | undefined;
  readonly failed?: boolean | undefined;
  readonly failure?: string | null | undefined;
  readonly code?: string | undefined;
}): ToolRun {
  return {
    label: fields.label,
    command: fields.command,
    args: fields.args ?? [],
    startedAt: new Date().toISOString(),
    exitCode: null,
    signal: null,
    timedOut: false,
    forced: false,
    aborted: false,
    durationMs: 0,
    egress: [],
    sampling: { attempts: 0, failed: 0, lastError: null },
    killError: null,
    streamError: null,
    outputTruncated: false,
    ...(fields.error !== undefined ? { error: fields.error } : {}),
    ...(fields.failed !== undefined ? { failed: fields.failed } : {}),
    ...(fields.failure !== undefined ? { failure: fields.failure } : {}),
    ...(fields.code !== undefined ? { code: fields.code } : {}),
  };
}

async function runRetireOn(jsDir: string, runDir: string, { signal }: { readonly signal?: AbortSignal | null | undefined } = {}): Promise<RetireOnResult> {
  const outputFile = join(runDir, 'tool-outputs/retire.json');
  const cacheDir = join(SECURI_ROOT, 'poc/cache/retire');
  await mkdir(dirname(outputFile), { recursive: true });
  await mkdir(cacheDir, { recursive: true });
  const retireArgs: readonly string[] = ['--path', jsDir, '--jsrepo', TOOLS.retireRepository, '-v', '--outputformat', 'json', '--outputpath', outputFile, '--cachedir', cacheDir, '--exitwith', '0'];
  const run = await runTool({
    label: 'retire',
    command: TOOLS.retire,
    args: retireArgs,
    cwd: POC_ROOT,
    timeoutMs: 300000,
    signal,
    stdoutFile: join(runDir, 'tool-logs/retire.stdout'),
    stderrFile: join(runDir, 'tool-logs/retire.stderr'),
  }).catch((error: unknown): ToolRun => incompleteToolRun({ label: 'retire', command: TOOLS.retire, args: retireArgs, error: errorMessage(error) }));
  let report: unknown = null;
  try {
    report = JSON.parse(await readFile(outputFile, 'utf8'));
  } catch {
    report = null;
  }
  const reportRecord: Record<string, unknown> | null = isRecord(report) ? report : null;
  const reportData: unknown = reportRecord?.['data'];
  // Retire.js は失敗を errors に書いて終了することがある。その場合は判定を未確認にし、理由を残す。
  // 報告は捨てない（A3 の指摘）。失敗の理由は summary.error に残し、評価が「未確認」の理由に使う。
  const errorsRaw: unknown = reportRecord?.['errors'] ?? [];
  // 従来の errors.length と同じ。長さ付きの非配列オブジェクトも真なら失敗扱いにする。
  const errorsLength: unknown = Array.isArray(errorsRaw) || typeof errorsRaw === 'string'
    ? errorsRaw.length
    : isRecord(errorsRaw) ? errorsRaw['length'] : undefined;
  const errorsPresent: boolean = errorsLength !== undefined && errorsLength !== null && errorsLength !== false
    && errorsLength !== 0 && errorsLength !== '' && !(typeof errorsLength === 'number' && Number.isNaN(errorsLength));
  const decoded = filterReportRecords(reportData, ['results', 'vulnerabilities']);
  const failure = processFailure(run) ?? run.error
    ?? (!Array.isArray(reportData) ? 'Retire.js の出力が欠落しているか解析できません。' : null)
    ?? incompleteRecords(decoded.rejected)
    ?? (errorsPresent ? 'Retire.js が診断エラーを報告しました。' : null);
  const failureText: string | null = typeof failure === 'string' && failure !== '' ? failure : null;
  const partial: Record<string, unknown> | null = Array.isArray(reportData) && (decoded.rows.length > 0 || failureText === null) ? { ...(reportRecord ?? {}), data: decoded.rows } : null;
  return { report: partial, summary: failureText !== null ? { ...run, error: failureText } : run };
}

// Keep complete records from an otherwise readable report; never label discarded rows as a clean scan.
function filterReportRecords(value: unknown, nestedKeys: readonly string[] = []): { rows: Record<string, unknown>[]; rejected: number } {
  if (!Array.isArray(value)) return { rows: [], rejected: 1 };
  const items: readonly unknown[] = value;
  const rows: Record<string, unknown>[] = [];
  let rejected = 0;
  for (const item of items) {
    if (!isRecord(item)) {
      rejected += 1;
      continue;
    }
    const firstKey: string | undefined = nestedKeys[0];
    if (!nestedKeys.length || firstKey === undefined || item[firstKey] == null) {
      rows.push(item);
      continue;
    }
    const key: string = firstKey;
    const remaining: string[] = nestedKeys.slice(1);
    const nested = filterReportRecords(item[key], remaining);
    rows.push({ ...item, [key]: nested.rows });
    rejected += nested.rejected;
  }
  return { rows, rejected };
}

function incompleteRecords(count: number): string | null {
  return count > 0 ? `出力の ${String(count)} 件を破損レコードとして除外しました。` : null;
}

function processFailure(run: ToolRun): string | null {
  if (run.outputTruncated || (run.streamError !== null && run.streamError !== '')) return 'ツールログの保存が不完全です。';
  if (run.timedOut) return 'ツールが時間内に終了しませんでした。';
  if (run.exitCode !== 0) return `ツール終了コード ${run.exitCode === null ? '不明' : String(run.exitCode)}`;
  return null;
}

async function readHoReference(): Promise<HoReference> {
  try {
    const raw: unknown = JSON.parse(await readFile(TOOLS.hoResult, 'utf8'));
    // 従来の raw.tests と同じ読み方。JSON が null のときはここで例外になり、catch の失敗形になる。
    const rawRecord: Record<string, unknown> = recordForFieldAccess(raw, 'tests');
    const testsRaw: unknown = rawRecord['tests'] ?? {};
    const testsEntries: readonly (readonly [string, unknown])[] =
      (isRecord(testsRaw) || Array.isArray(testsRaw)) ? Object.entries(testsRaw) : [];
    const tests = testsEntries.map(([name, t]) => {
      const tRecord: Record<string, unknown> | null = isRecord(t) ? t : null;
      return { name, pass: Boolean(tRecord?.['pass']), result: tRecord?.['result'] ?? '' };
    });
    const scanRaw: unknown = rawRecord['scan'];
    const scanRecord: Record<string, unknown> | null = isRecord(scanRaw) ? scanRaw : null;
    const headersRaw: unknown = scanRecord?.['response_headers'];
    const headersRecord: Record<string, unknown> | null = isRecord(headersRaw) ? headersRaw : null;
    return {
      file: `securi/results/2026-12-12/http-observatory-${getOwnHost()}.json`,
      responseDate: headersRecord?.['Date'] ?? null,
      testsPassed: scanRecord?.['tests_passed'] ?? null,
      testsFailed: scanRecord?.['tests_failed'] ?? null,
      tests,
    };
  } catch (error) {
    return { file: TOOLS.hoResult, error: errorCode(error) ?? errorMessage(error) };
  }
}

// ---- 保存 CRL（オフライン）の読み込みと検証。通信はしない。----
// manifest（offlineRevocation）は operator が用意したローカルファイルの対応表。
// 形: { host, rootsPath, rootsSha256, certificates: [{ leafPath, issuerPath, crlPath, leafSha256, issuerSha256, crlSha256, chainPath?, chainSha256? }], runVerifier?, verifierLabel? }
// 単一証明書なら certificates の代わりに leafPath 等を直に書いてもよい（1 件として扱う）。
// ハッシュの意味: leaf/issuer は DER の SHA-256、roots/chain は正規化した PEM 連結の SHA-256、CRL は DER ファイルの SHA-256。
// 構造が壊れた manifest（必須項目の欠落・ハッシュ形式違い）は TypeError。ファイルの欠落・不一致・検証失敗は
// unknown の判定結果として返し、TLS 診断全体は失敗させない。CA への照会は一切しない。
const OFFLINE_MAX_CERT_BYTES = 64 * 1024;
const OFFLINE_MAX_ROOTS_BYTES = 512 * 1024;
const OFFLINE_MAX_CHAIN_BYTES = 128 * 1024;
const OFFLINE_MAX_CHAIN_CERTS = 8;
const OFFLINE_MAX_ROOTS = 256;
const OFFLINE_MAX_CRL_BYTES = 8 * 1024 * 1024;
const OFFLINE_SHA256 = /^[0-9a-f]{64}$/;
const OFFLINE_CRL_TEXT_MAX_BYTES = 64 * 1024 * 1024;

function offlineSha256(bytes: ByteBuffer): string {
  return createHash('sha256').update(bytes).digest('hex');
}

// tls-archive.mjs の readBounded と同じ規律（nofollow・サイズ上限・読み途中変更の検出）。
function readBoundedSync(path: string, limit: number): ByteBuffer {
  const fd = openSync(path, fsConstants.O_RDONLY | fsConstants.O_NOFOLLOW | fsConstants.O_NONBLOCK);
  try {
    const stat = fstatSync(fd);
    if (!stat.isFile() || stat.size > limit) throw new Error('Invalid offline evidence file.');
    const buffer = Buffer.allocUnsafe(stat.size + 1);
    let length = 0;
    while (length < buffer.length) {
      const count = readSync(fd, buffer, length, buffer.length - length);
      if (!count) break;
      length += count;
    }
    if (length !== stat.size) throw new Error('Offline evidence changed while reading.');
    return buffer.subarray(0, length);
  } finally {
    closeSync(fd);
  }
}

function parsePemCertificates(bytes: ByteBuffer, maxCertificates: number, label: string): X509CertificateLike[] {
  const bundle = bytes.toString('latin1');
  const pattern = /-----BEGIN CERTIFICATE-----\r?\n[A-Za-z0-9+/=\r\n]+-----END CERTIFICATE-----/g;
  const matches = bundle.match(pattern);
  if (matches === null || matches.length === 0 || matches.length > maxCertificates || /[^ \t\r\n]/.test(bundle.replace(pattern, ''))) {
    throw new Error(`A local PEM ${label} containing only certificates is required.`);
  }
  return matches.map((pem) => new X509Certificate(pem));
}

function offlineDerLengthOk(der: ByteBuffer): boolean {
  if (der.length < 2 || der[0] !== 0x30) return false;
  const encodedLength = der[1];
  if (encodedLength === undefined) return false;
  const lengthBytes = encodedLength & 0x80 ? encodedLength & 0x7f : 0;
  if (encodedLength === 0x80 || lengthBytes > 4 || der.length < 2 + lengthBytes) return false;
  if (lengthBytes && der[2] === 0) return false;
  const length = lengthBytes ? der.readUIntBE(2, lengthBytes) : encodedLength;
  if (lengthBytes && length < 128) return false;
  return der.length === 2 + lengthBytes + length;
}

// Node の issuer（改行区切り）と openssl crl -text の Issuer（カンマ区切り）を1つの形に寄せる。
// 値のカンマはエスケープ前提で、比較を緩めない（部分一致にはしない）。
function canonicalIssuerName(rendered: string): string | null {
  if (typeof rendered !== 'string' || !rendered.trim()) return null;
  const parts = [];
  let current = '';
  for (let i = 0; i < rendered.length; i += 1) {
    const ch = rendered.charAt(i);
    if (ch === '\\' && i + 1 < rendered.length) { current += rendered.charAt(i + 1); i += 1; continue; }
    if (ch === '\n' || ch === ',' || ch === '+') { parts.push(current); current = ''; continue; }
    current += ch;
  }
  parts.push(current);
  const pairs = parts.map((p) => p.trim()).filter(Boolean).map((part) => {
    const eq = part.indexOf('=');
    if (eq <= 0) return null;
    const type = part.slice(0, eq).trim().toUpperCase();
    const value = part.slice(eq + 1).trim();
    return type && value ? `${type}=${value}` : null;
  });
  return pairs.length && pairs.every(Boolean) ? pairs.join(',') : null;
}

const OPENSSL_MONTHS: Readonly<Record<string, number>> = Object.freeze({ Jan: 0, Feb: 1, Mar: 2, Apr: 3, May: 4, Jun: 5, Jul: 6, Aug: 7, Sep: 8, Oct: 9, Nov: 10, Dec: 11 });

function parseOpensslDate(value: string | null | undefined): string | null {
  const match = /^([A-Z][a-z]{2})\s+(\d{1,2})\s+(\d{2}):(\d{2}):(\d{2})\s+(\d{4})\s+GMT$/.exec((value ?? '').trim());
  if (!match) return null;
  const monthName = match[1];
  if (monthName === undefined || !(monthName in OPENSSL_MONTHS)) return null;
  const monthValue: number | undefined = OPENSSL_MONTHS[monthName];
  if (monthValue === undefined) return null;
  const [, , day, hour, minute, second, year] = match;
  const date = new Date(Date.UTC(Number(year), monthValue, Number(day), Number(hour), Number(minute), Number(second)));
  const exact = date.getUTCFullYear() === Number(year) && date.getUTCMonth() === monthValue
    && date.getUTCDate() === Number(day) && date.getUTCHours() === Number(hour)
    && date.getUTCMinutes() === Number(minute) && date.getUTCSeconds() === Number(second);
  return exact ? date.toISOString() : null;
}

// openssl crl -text の厳格な読み取り。Issuer・Last Update・掲載一覧の形がそろわないものは malformed とする。
// Next Update がないものは malformed にせず、verifyCrlRevocation の next-update-missing に任せる。
/** parseCrlText の戻り値。失効一覧の1件は revocationDate を持ちうる。 */
interface ParsedCrlText {
  readonly issuerName: string | null;
  readonly thisUpdate: string | null;
  readonly nextUpdate: string | null;
  readonly revokedEntries: { serialNumber: string; revocationDate?: string }[];
  readonly malformed: boolean;
}

function parseCrlText(text: string): ParsedCrlText {
  const lines = text.split('\n');
  const find = (pattern: RegExp): string | null => lines.map((line) => pattern.exec(line)).find(Boolean)?.[1] ?? null;
  const issuerRaw = find(/^\s*Issuer:\s*(.+?)\s*$/);
  const thisUpdate = parseOpensslDate(find(/^\s*Last Update:\s*(.+?)\s*$/));
  const nextRaw = find(/^\s*Next Update:\s*(.+?)\s*$/);
  const issuerName = issuerRaw === null ? null : canonicalIssuerName(issuerRaw);
  const revokedEntries: { serialNumber: string; revocationDate?: string }[] = [];
  let malformed = issuerName === null || thisUpdate === null;
  if (/No Revoked Certificates\./.test(text)) {
    // 掲載なし。Serial Number の行があれば形が壊れている。
    if (/^\s*Serial Number:/m.test(text)) malformed = true;
  } else {
    const start = lines.findIndex((line) => /Revoked Certificates:/.test(line));
    if (start === -1) {
      malformed = true;
    } else {
      let entry: { serialNumber: string; revocationDate?: string } | null = null;
      const flush = (): void => { if (entry) revokedEntries.push(entry); entry = null; };
      for (const line of lines.slice(start + 1)) {
        if (/^\s*Signature Algorithm:/.test(line)) break;
        const serial = /^\s*Serial Number:\s*(\S+)\s*$/.exec(line);
        if (serial) {
          flush();
          const serialValue = serial[1];
          if (serialValue === undefined || !/^[0-9A-Fa-f:]+$/.test(serialValue)) malformed = true;
          entry = { serialNumber: serialValue ?? '' };
          continue;
        }
        const revoked = /^\s*Revocation Date:\s*(.+?)\s*$/.exec(line);
        if (revoked && entry) {
          const at = parseOpensslDate(revoked[1]);
          if (at === null) malformed = true;
          else entry.revocationDate = at;
        }
      }
      flush();
    }
  }
  return {
    issuerName, thisUpdate, nextUpdate: parseOpensslDate(nextRaw), revokedEntries, malformed,
  };
}

function opensslCrlText(der: ByteBuffer, command: string): string | null {
  const run = spawnSync(command, ['crl', '-inform', 'DER', '-noout', '-text'], {
    input: der, encoding: 'utf8', timeout: 15000, killSignal: 'SIGKILL', maxBuffer: OFFLINE_CRL_TEXT_MAX_BYTES,
    stdio: ['pipe', 'pipe', 'ignore'],
  });
  return (run.error === null || run.error === undefined) && (run.signal === null || run.signal === undefined || run.signal === '')
    && run.status === 0 && typeof run.stdout === 'string' ? run.stdout : null;
}

// env 上書き用の検証器実行器（web 経路の配線が使う）。引数の並びは
// revocation-process.mjs の固定検証器と同じで、実行ファイルだけを差し替える。
// バイナリが無い・失敗する場合は spawnSync の結果そのまま（error/status）になり、
// parseRevocationResult が例外にして呼び出し側は unknown へ倒す。
export function offlineVerifierRunner(binaryPath: string): OfflineRunVerifier {
  if (typeof binaryPath !== 'string' || !binaryPath.trim()) {
    throw new TypeError('offlineVerifierRunner: 検証器バイナリのパスを指定してください。');
  }
  return ({ kind, directory, untrustedChain }) => {
    const { args } = revocationCommand(kind, directory, { untrustedChain });
    return spawnSync(binaryPath, args, {
      encoding: 'utf8', timeout: 15000, killSignal: 'SIGKILL', maxBuffer: REVOCATION_RESULT_MAX_BYTES,
      stdio: ['ignore', 'pipe', 'ignore'],
    });
  };
}

// 既定の検証器は固定バイナリ（revocation-process.mjs）。実行できない場合は parseRevocationResult が例外にし、
// 呼び出し側は signatureVerified: false として unknown へ倒す。
function defaultOfflineRunVerifier({ kind, directory, untrustedChain }: { readonly kind: string; readonly directory: string; readonly untrustedChain?: boolean }): SpawnSyncResultLike {
  const { file, args } = revocationCommand(kind, directory, { untrustedChain });
  return spawnSync(file, args, {
    encoding: 'utf8', timeout: 15000, killSignal: 'SIGKILL', maxBuffer: REVOCATION_RESULT_MAX_BYTES,
    stdio: ['ignore', 'pipe', 'ignore'],
  });
}

function offlineManifestError(message: string): TypeError {
  return new TypeError(`offlineRevocation: ${message}`);
}

function offlinePathField(value: unknown, label: string): string {
  if (typeof value !== 'string' || !value.trim()) throw offlineManifestError(`${label} を指定してください。`);
  return value;
}

function offlineHashField(value: unknown, label: string): string {
  if (typeof value !== 'string' || !OFFLINE_SHA256.test(value)) throw offlineManifestError(`${label} は小文字16進の SHA-256 で指定してください。`);
  return value;
}

/** manifest 1件分の証明書と CRL の対応（構造検証後の形）。 */
export interface OfflineRevocationCertificate {
  readonly leafPath: string;
  readonly issuerPath: string;
  readonly crlPath: string;
  readonly leafSha256: string;
  readonly issuerSha256: string;
  readonly crlSha256: string;
  readonly chainPath?: string;
  readonly chainSha256?: string;
}

function normalizeOfflineCertificate(raw: unknown, index: number): OfflineRevocationCertificate {
  const label = `certificates[${String(index)}]`;
  if (!isRecord(raw)) throw offlineManifestError(`${label} はオブジェクトで指定してください。`);
  const fields: {
    leafPath: string; issuerPath: string; crlPath: string;
    leafSha256: string; issuerSha256: string; crlSha256: string;
    chainPath?: string; chainSha256?: string;
  } = {
    leafPath: offlinePathField(raw['leafPath'], `${label}.leafPath`),
    issuerPath: offlinePathField(raw['issuerPath'], `${label}.issuerPath`),
    crlPath: offlinePathField(raw['crlPath'], `${label}.crlPath`),
    leafSha256: offlineHashField(raw['leafSha256'], `${label}.leafSha256`),
    issuerSha256: offlineHashField(raw['issuerSha256'], `${label}.issuerSha256`),
    crlSha256: offlineHashField(raw['crlSha256'], `${label}.crlSha256`),
  };
  if (raw['chainPath'] !== undefined || raw['chainSha256'] !== undefined) {
    fields.chainPath = offlinePathField(raw['chainPath'], `${label}.chainPath`);
    fields.chainSha256 = offlineHashField(raw['chainSha256'], `${label}.chainSha256`);
  }
  return Object.freeze(fields);
}

/** normalizeOfflineRevocationManifest の戻り値（凍結される）。 */
export interface NormalizedOfflineRevocationManifest {
  readonly host: string;
  readonly rootsPath: string;
  readonly rootsSha256: string;
  readonly certificates: readonly OfflineRevocationCertificate[];
  readonly runVerifier?: OfflineRunVerifier;
  readonly verifierLabel?: string;
}

// 構造だけをここで検証する（必須項目・ハッシュ形式）。ファイルの中身の検証はロード時に unknown として返す。
export function normalizeOfflineRevocationManifest(manifest: unknown): NormalizedOfflineRevocationManifest {
  if (!isRecord(manifest)) {
    throw offlineManifestError('manifest オブジェクトを指定してください。');
  }
  const host = offlinePathField(manifest['host'], 'host');
  const rootsPath = offlinePathField(manifest['rootsPath'], 'rootsPath');
  const rootsSha256 = offlineHashField(manifest['rootsSha256'], 'rootsSha256');
  if (manifest['runVerifier'] !== undefined && typeof manifest['runVerifier'] !== 'function') {
    throw offlineManifestError('runVerifier は関数で指定してください。');
  }
  if (manifest['verifierLabel'] !== undefined && (typeof manifest['verifierLabel'] !== 'string' || !manifest['verifierLabel'].trim())) {
    throw offlineManifestError('verifierLabel は文字列で指定してください。');
  }
  let certificates: OfflineRevocationCertificate[];
  if (manifest['certificates'] !== undefined) {
    const certificatesRaw: unknown = manifest['certificates'];
    if (!Array.isArray(certificatesRaw) || !certificatesRaw.length) {
      throw offlineManifestError('certificates は1件以上の配列で指定してください。');
    }
    const certificateList: readonly unknown[] = certificatesRaw;
    certificates = certificateList.map((raw: unknown, i: number) => normalizeOfflineCertificate(raw, i));
  } else {
    certificates = [normalizeOfflineCertificate(manifest, 0)];
  }
  const runVerifierValue: unknown = manifest['runVerifier'];
  const verifierLabelValue: unknown = manifest['verifierLabel'];
  return Object.freeze({
    host: host.trim(),
    rootsPath,
    rootsSha256,
    certificates: Object.freeze(certificates),
    ...(isOfflineRunVerifier(runVerifierValue) ? { runVerifier: runVerifierValue } : {}),
    ...(typeof verifierLabelValue === 'string' && verifierLabelValue !== '' ? { verifierLabel: verifierLabelValue } : {}),
  });
}

/** 保存 CRL の判定結果（検証できた形と、証跡不足で unknown の形）。 */
export interface OfflineRevocationUnknown {
  readonly kind: 'crl';
  readonly status: 'unknown';
  readonly checkStatus: 'unverified';
  readonly reasons: readonly string[];
  readonly evidence: readonly string[];
  readonly serialNumber: string | null;
  readonly thisUpdate: string | null;
  readonly nextUpdate: string | null;
  readonly checkedAt: string;
  readonly leafSha256?: string;
  readonly issuerSha256?: string;
  readonly crlSha256?: string;
  readonly rootsSha256?: string;
  readonly chainSha256?: string;
  readonly verifier?: string;
  readonly verifiedAt?: string;
}

export type OfflineRevocationResult =
  | (CrlRevocationResult & {
    readonly leafSha256?: string;
    readonly issuerSha256?: string;
    readonly crlSha256?: string;
    readonly rootsSha256?: string;
    readonly chainSha256?: string;
    readonly verifier?: string;
    readonly verifiedAt?: string;
  })
  | OfflineRevocationUnknown;

/** loadOfflineCrlForCertificate の fail へ渡す追加の来歴欄。 */
interface OfflineResultExtra {
  readonly leafSha256?: string;
  readonly issuerSha256?: string;
  readonly crlSha256?: string;
  readonly rootsSha256?: string;
  readonly chainSha256?: string;
  readonly serialNumber?: string;
}

function offlineUnknownResult({ now, reasons, evidence, serialNumber = null, thisUpdate = null, nextUpdate = null, ...provenance }: {
  readonly now: Date;
  readonly reasons: readonly string[];
  readonly evidence: readonly string[];
  readonly serialNumber?: string | null;
  readonly thisUpdate?: string | null;
  readonly nextUpdate?: string | null;
  readonly leafSha256?: string;
  readonly issuerSha256?: string;
  readonly crlSha256?: string;
  readonly rootsSha256?: string;
  readonly chainSha256?: string;
  readonly verifier?: string;
  readonly verifiedAt?: string;
}): OfflineRevocationUnknown {
  return Object.freeze({
    kind: 'crl',
    status: 'unknown',
    checkStatus: 'unverified',
    reasons: Object.freeze([...reasons]),
    evidence: Object.freeze([...evidence, '証跡が不十分なため「失効なし」とは判定しません。']),
    serialNumber,
    thisUpdate,
    nextUpdate,
    checkedAt: now.toISOString(),
    ...provenance,
  });
}

/** readOfflineCertificate の戻り値。certificate か error の一方を持つ。 */
type OfflineCertificateRead =
  | { readonly certificate: X509CertificateLike; readonly error?: undefined }
  | { readonly certificate?: undefined; readonly error: readonly [string, string] };

function readOfflineCertificate(path: string, label: string): OfflineCertificateRead {
  let bytes: ByteBuffer;
  try {
    bytes = readBoundedSync(path, OFFLINE_MAX_CERT_BYTES);
  } catch {
    return { error: ['evidence-missing', `${label}ファイルを読むことができませんでした。`] };
  }
  try {
    return { certificate: new X509Certificate(bytes) };
  } catch {
    return { error: ['invalid-certificate', `${label}を判読できませんでした。`] };
  }
}

async function loadOfflineCrlForCertificate(
  certificate: OfflineRevocationCertificate,
  shared: NormalizedOfflineRevocationManifest,
  { now, host, opensslCommand, runVerifier, verifierLabel }: {
    readonly now: Date;
    readonly host: string;
    readonly opensslCommand: string;
    readonly runVerifier: OfflineRunVerifier;
    readonly verifierLabel: string;
  },
): Promise<OfflineRevocationResult> {
  const provenance = { rootsSha256: shared.rootsSha256, verifier: verifierLabel, verifiedAt: new Date().toISOString() };
  const fail = (reasons: readonly string[], evidence: readonly string[], extra: OfflineResultExtra = {}): OfflineRevocationUnknown =>
    offlineUnknownResult({ now, reasons, evidence, ...provenance, ...extra });

  const leafRead = readOfflineCertificate(certificate.leafPath, 'リーフ証明書');
  if (!leafRead.certificate) return fail([leafRead.error[0]], [leafRead.error[1]]);
  const leaf = leafRead.certificate;
  const leafSha256 = offlineSha256(leaf.raw);
  if (leafSha256 !== certificate.leafSha256) {
    return fail(['leaf-hash-mismatch'], [`リーフ証明書の SHA-256 が manifest と一致しません（${leafSha256}）。`], { leafSha256 });
  }
  if (leaf.ca) {
    return fail(['invalid-certificate'], ['CA 証明書はリーフとして扱いません。'], { leafSha256, serialNumber: leaf.serialNumber });
  }
  let matchedHost: string | null = null;
  try {
    // 実行時は不一致で undefined が返ることもあるため、unknown 経由で受ける。
    const checkResult: unknown = leaf.checkHost(host, { subject: 'never', partialWildcards: false });
    matchedHost = typeof checkResult === 'string' ? checkResult : null;
  } catch { matchedHost = null; }
  if (matchedHost === null || matchedHost === '') {
    return fail(['host-mismatch'], [`リーフ証明書の名前が対象ホスト（${host}）と一致しません。`], { leafSha256, serialNumber: leaf.serialNumber });
  }

  const issuerRead = readOfflineCertificate(certificate.issuerPath, '発行者証明書');
  if (!issuerRead.certificate) return fail([issuerRead.error[0]], [issuerRead.error[1]], { leafSha256, serialNumber: leaf.serialNumber });
  const issuer = issuerRead.certificate;
  const issuerSha256 = offlineSha256(issuer.raw);
  if (issuerSha256 !== certificate.issuerSha256) {
    return fail(['issuer-hash-mismatch'], [`発行者証明書の SHA-256 が manifest と一致しません（${issuerSha256}）。`],
      { leafSha256, issuerSha256, serialNumber: leaf.serialNumber });
  }
  let issued = false;
  try { issued = issuer.ca && leaf.checkIssued(issuer) && leaf.verify(issuer.publicKey); } catch { issued = false; }
  if (!issued) {
    return fail(['issuer-mismatch'], ['発行者証明書がリーフ証明書の発行者として確認できませんでした。'],
      { leafSha256, issuerSha256, serialNumber: leaf.serialNumber });
  }

  let roots: X509CertificateLike[];
  try {
    roots = parsePemCertificates(readBoundedSync(shared.rootsPath, OFFLINE_MAX_ROOTS_BYTES), OFFLINE_MAX_ROOTS, 'trust bundle');
  } catch {
    return fail(['invalid-roots'], ['ルート証明書の束を読み取るか判読できませんでした。'], { leafSha256, issuerSha256, serialNumber: leaf.serialNumber });
  }
  const rootsPem = roots.map(String).join('');
  const rootsHash = offlineSha256(Buffer.from(rootsPem, 'utf8'));
  if (rootsHash !== shared.rootsSha256) {
    return fail(['roots-hash-mismatch'], [`ルート証明書の束の SHA-256 が manifest と一致しません（${rootsHash}）。`],
      { leafSha256, issuerSha256, rootsSha256: rootsHash, serialNumber: leaf.serialNumber });
  }

  let chainPem: string | null = null;
  let chainHash: string | null = null;
  if (certificate.chainPath !== undefined && certificate.chainPath !== '') {
    try {
      const chainCerts = parsePemCertificates(readBoundedSync(certificate.chainPath, OFFLINE_MAX_CHAIN_BYTES), OFFLINE_MAX_CHAIN_CERTS, 'untrusted chain');
      const seen = new Set([leafSha256, issuerSha256]);
      for (const cert of chainCerts) {
        const fingerprint = offlineSha256(cert.raw);
        let selfSigned = false;
        try { selfSigned = cert.checkIssued(cert) && cert.verify(cert.publicKey); } catch { selfSigned = false; }
        if (!cert.ca || seen.has(fingerprint) || selfSigned) throw new Error('invalid chain');
        seen.add(fingerprint);
      }
      chainPem = chainCerts.map(String).join('');
    } catch {
      return fail(['invalid-chain'], ['中間証明書の束を読み取るか判読できませんでした。'],
        { leafSha256, issuerSha256, serialNumber: leaf.serialNumber });
    }
    chainHash = offlineSha256(Buffer.from(chainPem, 'utf8'));
    if (chainHash !== certificate.chainSha256) {
      return fail(['chain-hash-mismatch'], [`中間証明書の束の SHA-256 が manifest と一致しません（${chainHash}）。`],
        { leafSha256, issuerSha256, chainSha256: chainHash, serialNumber: leaf.serialNumber });
    }
  }

  let crlBytes: ByteBuffer;
  try {
    crlBytes = readBoundedSync(certificate.crlPath, OFFLINE_MAX_CRL_BYTES);
  } catch {
    return fail(['evidence-missing'], ['CRL ファイルを読むことができませんでした。'], { leafSha256, issuerSha256, serialNumber: leaf.serialNumber });
  }
  const crlSha256 = offlineSha256(crlBytes);
  if (!offlineDerLengthOk(crlBytes)) {
    return fail(['invalid-crl'], ['CRL が DER として判読できませんでした。'], { leafSha256, issuerSha256, crlSha256, serialNumber: leaf.serialNumber });
  }
  if (crlSha256 !== certificate.crlSha256) {
    return fail(['crl-hash-mismatch'], [`CRL の SHA-256 が manifest と一致しません（${crlSha256}）。`],
      { leafSha256, issuerSha256, crlSha256, serialNumber: leaf.serialNumber });
  }

  const certIssuerName = canonicalIssuerName(leaf.issuer);
  if (certIssuerName === null) {
    return fail(['invalid-certificate'], ['リーフ証明書の発行者名を判読できませんでした。'], { leafSha256, issuerSha256, crlSha256, serialNumber: leaf.serialNumber });
  }

  // 署名・適用範囲・チェーンは固定検証器の終了結果からだけ得る（exit 0/1 のときだけ verified）。
  let signatureVerified = false;
  let temporary = null;
  try {
    temporary = await mkdtemp(join(os.tmpdir(), 'securi-offline-crl-'));
    const directory = await realpath(temporary);
    const options = { mode: 0o400, flag: 'wx' };
    await Promise.all([
      writeFile(join(directory, 'leaf.pem'), leaf.toString(), options),
      writeFile(join(directory, 'issuer.pem'), issuer.toString(), options),
      writeFile(join(directory, 'roots.pem'), rootsPem, options),
      writeFile(join(directory, 'response.der'), crlBytes, options),
      ...(chainPem !== null ? [writeFile(join(directory, 'chain.pem'), chainPem, options)] : []),
    ]);
    try {
      const word = parseRevocationResult('crl', await runVerifier({ kind: 'crl', directory, ...(chainPem !== null ? { untrustedChain: true } : {}) }));
      signatureVerified = word === 'verified-not-listed' || word === 'verified-revoked';
    } catch {
      signatureVerified = false;
    }
  } catch {
    signatureVerified = false;
  } finally {
    if (temporary !== null) await rm(temporary, { recursive: true, force: true });
  }

  const extra = {
    leafSha256, issuerSha256, crlSha256, rootsSha256: rootsHash, serialNumber: leaf.serialNumber,
    ...(chainHash !== null ? { chainSha256: chainHash } : {}),
  };
  const text = opensslCrlText(crlBytes, opensslCommand);
  const parsed = text === null ? null : parseCrlText(text);
  const parsedIssuerName: string | null = parsed?.issuerName ?? null;
  const parsedThisUpdate: string | null = parsed?.thisUpdate ?? null;
  if (parsed === null || parsed.malformed || parsedIssuerName === null || parsedThisUpdate === null) {
    return fail(
      ['crl-parse-failed', ...(signatureVerified ? [] : ['signature-not-verified'])],
      ['CRL を判読できませんでした。'],
      extra,
    );
  }
  const result = verifyCrlRevocation(
    { serialNumber: leaf.serialNumber, issuerName: certIssuerName },
    {
      // malformed でないことが上で保証される（issuerName と thisUpdate は非 null）。
      issuerName: parsedIssuerName,
      thisUpdate: parsedThisUpdate,
      nextUpdate: parsed.nextUpdate,
      revokedEntries: parsed.revokedEntries,
      signatureVerified,
      completeScope: signatureVerified,
    },
    now,
  );
  return Object.freeze({ ...result, ...extra, verifier: verifierLabel, verifiedAt: provenance.verifiedAt });
}

// manifest のローカルファイルだけから保存 CRL の判定結果を作る。通信はしない。
// 証明書が1件なら単一結果、複数なら証明書番号順の配列を返す（web-tls.mjs の offlineCrl の形）。
/** loadOfflineCrlRevocation の第2引数。 */
export interface LoadOfflineCrlRevocationOptions {
  readonly now?: Date;
  readonly host?: string;
  readonly opensslCommand?: string;
  readonly runVerifier?: OfflineRunVerifier;
}

export async function loadOfflineCrlRevocation(
  manifest: unknown,
  { now = new Date(), host, opensslCommand = TOOLS.openssl3, runVerifier }: LoadOfflineCrlRevocationOptions = {},
): Promise<OfflineRevocationResult | readonly OfflineRevocationResult[]> {
  if (!(now instanceof Date) || Number.isNaN(now.getTime())) throw new TypeError('now は有効な Date を指定してください。');
  if (host !== undefined && (typeof host !== 'string' || !host.trim())) throw new TypeError('host は文字列で指定してください。');
  const normalized = normalizeOfflineRevocationManifest(manifest);
  const effectiveHost = host ?? normalized.host;
  const effectiveRunner = runVerifier ?? normalized.runVerifier ?? defaultOfflineRunVerifier;
  const verifierLabel = normalized.verifierLabel
    ?? (runVerifier || normalized.runVerifier ? 'injected revocation verifier' : '/usr/local/bin/verify-crl-offline');
  const mismatch = host !== undefined && normalized.host.toLowerCase() !== effectiveHost.toLowerCase();
  const results: OfflineRevocationResult[] = [];
  for (const certificate of normalized.certificates) {
    results.push(mismatch
      ? offlineUnknownResult({
        now,
        reasons: ['host-mismatch'],
        evidence: [`manifest の対象ホスト（${normalized.host}）が診断対象（${effectiveHost}）と一致しません。`],
        rootsSha256: normalized.rootsSha256,
        verifier: verifierLabel,
        verifiedAt: new Date().toISOString(),
      })
      : await loadOfflineCrlForCertificate(certificate, normalized, {
        now, host: effectiveHost, opensslCommand, runVerifier: effectiveRunner, verifierLabel,
      }));
  }
  const singleResult = results.length === 1 ? results[0] : undefined;
  return singleResult !== undefined ? singleResult : results;
}

// ---- 自社の TLS 詳細（testssl.sh、1 回）----

/** TLS 詳細診断の入力。offlineRevocation は manifest の生値（構造検証はここで行う）。 */
export interface RunTlsOptions {
  readonly target: string;
  readonly runDir: string;
  readonly offlineRevocation?: unknown;
  readonly consentStore?: CliConsentStoreLike;
  readonly consentRecord?: ConsentRecordSource | null;
  readonly consentIntervalMs?: number;
  readonly consentNowFn?: () => number | Date;
  readonly consentSetTimeoutFn?: (handler: () => unknown, ms: number) => unknown;
  readonly consentClearTimeoutFn?: (handle: unknown) => void;
}

/** TLS 詳細診断の戻り値。offlineCrl は指定され結果が出たときだけ付く。 */
export interface RunTlsResult {
  readonly findings: Finding[];
  readonly checks: WebCheck[];
  readonly scannedAt: Date;
  readonly version: string;
  readonly run: ToolRun & { readonly failed: boolean; readonly failure: string | null };
  readonly entries: number;
  readonly offlineCrl?: OfflineRevocationResult | readonly OfflineRevocationResult[];
}

export async function runTls({ target, runDir, offlineRevocation, consentStore, consentRecord, consentIntervalMs, consentNowFn, consentSetTimeoutFn, consentClearTimeoutFn }: RunTlsOptions): Promise<RunTlsResult> {
  const targetInfo = classifyTarget(target);
  assertModeAllowed('tls', targetInfo);
  await resolveCliConsentRecord({ consentStore, mode: 'tls', host: targetInfo.host });
  // 保存 CRL（オフライン）は既定で無効。指定されたときだけ manifest の構造を先に確かめ、
  // testssl の実行後にローカルファイルだけから証跡を作る。ファイルの不備で診断自体は失敗させない。
  const offlineManifest = offlineRevocation === undefined ? null : normalizeOfflineRevocationManifest(offlineRevocation);
  // 同意監視は testssl の起動（通信）の前に開始する。実行中の喪失は
  // gate.signal で子を止め、完了後の assertConsent() で結果を捨てる。
  const gate = await openModesConsentGate({
    consentRecord, host: targetInfo.host, diagnosisKind: 'passive-check',
    consentIntervalMs, consentNowFn, consentSetTimeoutFn, consentClearTimeoutFn,
  });
  try {
  gate.assertConsent();
  const outputFile = join(runDir, 'tool-outputs/testssl.json');
  await mkdir(dirname(outputFile), { recursive: true });
  const version = 'testssl.sh 3.3dev';
  const scannedAt = new Date();
  const run = await runTool({
    label: 'testssl',
    command: TOOLS.bash5,
    args: [TOOLS.testssl, '--quiet', '--color', '0', '--warnings', 'batch', '--openssl', TOOLS.openssl3, '--jsonfile', outputFile, `${targetInfo.host}:443`],
    cwd: join(SECURI_ROOT, 'tools/testssl.sh'),
    timeoutMs: 1800000,
    stdoutFile: join(runDir, 'tool-logs/testssl.stdout'),
    stderrFile: join(runDir, 'tool-logs/testssl.stderr'),
    sampleEveryMs: 1000,
    signal: gate.signal,
  });
  gate.assertConsent();
  const { value: entries, error: outputError } = await readJsonDetailed(outputFile);
  const status: { readonly state: string; readonly reasons?: readonly (string | null)[] } =
    Array.isArray(entries) ? testsslScanStatus(entries) : { state: 'empty', reasons: [outputError] };
  const findings = normalizeTestssl(Array.isArray(entries) ? entries : [], { mode: 'tls', version, target: redactUrl(target) });
  // 終了コード、時間超過、完了の記録（scanTime）の欠落のどれかで、工程を失敗として残す（R1-13、R4-3）。
  const executionFailure = processFailure(run);
  const failed = Boolean(executionFailure) || status.state !== 'completed';
  const failure = executionFailure ?? (failed
    ? `testssl ${run.timedOut ? '時間超過' : `終了コード ${String(run.exitCode)}`}、状態 ${status.state}${status.reasons !== undefined && status.reasons.length > 0 ? `（${status.reasons.join('; ')}）` : ''}`
    : null);
  let offlineCrl: OfflineRevocationResult | readonly OfflineRevocationResult[] | undefined;
  let checks: WebCheck[];
  if (executionFailure !== null && executionFailure !== '') {
    checks = tlsDetailChecks({ blocker: executionFailure }, { version });
  } else if (offlineManifest !== null && (outputError === null || outputError === '')) {
    const now = new Date();
    offlineCrl = await loadOfflineCrlRevocation(offlineManifest, { now, host: targetInfo.host });
    checks = evaluateTestsslTls(entries, { host: targetInfo.host, scannedAt, now, inputError: outputError, version, offlineCrl });
  } else {
    checks = evaluateTestsslTls(entries, { host: targetInfo.host, scannedAt, inputError: outputError, version });
  }
  return {
    findings, checks, scannedAt, version, run: { ...run, failed, failure }, entries: Array.isArray(entries) ? entries.length : 0,
    ...(offlineCrl !== undefined ? { offlineCrl } : {}),
  };
  } finally {
    gate.stop();
  }
}

async function readJsonOrNull(file: string): Promise<unknown> {
  try {
    return JSON.parse(await readFile(file, 'utf8'));
  } catch {
    return null;
  }
}

// 出力の読み込みの結果を、欠落と解析失敗の違いとともに返す（R7-1：解析失敗を「0 件」にしない）。
async function readJsonDetailed(file: string): Promise<{ value: unknown; error: string | null }> {
  try {
    return { value: JSON.parse(await readFile(file, 'utf8')), error: null };
  } catch (error) {
    return { value: null, error: errorCode(error) === 'ENOENT' ? '出力ファイルなし' : `出力の解析に失敗（${String(errorName(error))}）` };
  }
}

// ---- 検証環境（Juice Shop）の詳細診断。順番に実行して、処理時間を比べやすくする。----

// 既定は Nuclei、Wapiti、ZAP。Nikto は --tools nikto で明示したときだけ（README.md §8）。
export const LAB_TOOLS: readonly string[] = Object.freeze(['nuclei', 'wapiti', 'zap', 'nikto']);
// Nikto は DB の商用利用条件を確認するまで既定に入れない（オプトインのみ。営業用途には使わない）。
export const DEFAULT_LAB_TOOLS: readonly string[] = Object.freeze(['nuclei', 'wapiti', 'zap']);
// Nuclei：能動的なテンプレートは XSS・SQLi に限る。探索・総当たり・帯域外・侵入系は除く（README.md §8）。
export const NUCLEI_TAGS: readonly string[] = Object.freeze(['misconfig', 'tech', 'cve', 'xss', 'sqli']);
export const NUCLEI_EXCLUDED_TAGS: readonly string[] = Object.freeze([
  'dos', 'fuzz', 'intrusive', 'brute-force', 'default-login', 'token-spray', 'oast',
  'exposure', 'panel', 'ssrf', 'lfi', 'rce', 'file-upload',
]);
// N1 M1（2026-12-13、securi-oss-audit-v2/NUCLEI-N1-SPIKE.md §7.2）: 今日の -tags 実行に残る
// tech/misconfig のうち GET-only フィルタ（payloads・POST・複数ステップ・javascript: ブロック）
// に落ちる 480 id の除外マニフェスト。javascript: 実行ブロックを持つ
// cookies-without-httponly / cookies-without-secure を含むため、Lab 実行でテンプレート
// JavaScript は実行されなくなる。パスはテンプレートツリーと同じ解決済み絶対パスで参照する。
export const NUCLEI_N1_EID = join(POC_ROOT, 'tools/lab/manifests/nuclei-n1-tagged-fails-eid.txt');
// Wapiti：nikto（Nikto の DB を使う）と backup・buster・file（非公開ファイルの探索）は含めない。
export const WAPITI_MODULES: readonly string[] = Object.freeze([
  'xss', 'sql', 'crlf', 'csrf', 'cookieflags', 'csp', 'http_headers', 'permanentxss', 'redirect',
]);
// Nikto（オプトイン）：2349b は管理画面らしい URI を探すため使わない。
export const NIKTO_TUNING = '49b';

// ZAP の待ち受けを loopback に限る設定（oast のコールバックと core のコールバック）。
const ZAP_LOOPBACK_CONFIG = Object.freeze([
  '-config', 'oast.callback.localaddr=127.0.0.1',
  '-config', 'callback.localaddr=127.0.0.1',
]);

// 能動的なツールに渡す対象を、検証環境（http://127.0.0.1:3000）に限る。引数を作る直前にも確かめる。
function assertLabTarget(target: string): void {
  assertModeAllowed('detail', classifyTarget(target));
  // 検証環境の URL に、正規表現や YAML の計画に影響する文字を入れない（R4-1）。
  if (!/^https?:\/\/[A-Za-z0-9.:/-]+\/?$/.test(target)) throw new Error('検証環境の URL に使えない文字が含まれています');
}

// ZAP のコンテキストに含める URL の正規表現。ポートの直後を「/」か終端に限る。
// 「3000.*」では http://127.0.0.1:30001/ や http://127.0.0.1:3000@別ホスト/ も一致してしまうため。
export function zapIncludePattern(target: string): string {
  assertLabTarget(target);
  return target.replace(/\/$/, '').replace(/\./g, '\\.') + '(?:/.*)?';
}

// 各ツールの引数（シェルを通さない配列）。範囲の設定（タグ・モジュール・上限）はここだけで決める。
/**
 * labToolArgs の入力。使う欄はツールごとに決まる（不足は labToolArgs が
 * TypeError で拒否する。従来は欠けた欄が undefined のまま引数に並んだ）。
 */
export interface LabToolArgsOptions {
  readonly target: string;
  readonly file?: string;
  readonly sessionDir?: string;
  readonly homeDir?: string;
  readonly planFile?: string;
}

/** ツールごとに必須のパス欄を必須として取り出す（欠落は TypeError）。 */
function labRequiredPath(value: string | undefined, label: string): string {
  if (value === undefined) throw new TypeError(`labToolArgs: ${label} を指定してください。`);
  return value;
}

export function labToolArgs(tool: string, { target, file, sessionDir, homeDir, planFile }: LabToolArgsOptions): string[] {
  assertLabTarget(target);
  const base = target.replace(/\/$/, '');
  switch (tool) {
    case 'nuclei':
      return [
        '-u', target, '-t', TOOLS.nucleiTemplates,
        '-tags', NUCLEI_TAGS.join(','),
        '-etags', NUCLEI_EXCLUDED_TAGS.join(','),
        '-eid', NUCLEI_N1_EID,
        '-ni', '-duc', '-rl', '20', '-timeout', '10', '-jsonl', '-o', labRequiredPath(file, 'nuclei.file'), '-silent', '-no-color',
        '-H', `User-Agent: ${USER_AGENT_LAB}`,
      ];
    case 'wapiti':
      return [
        '-u', target, '--scope', 'folder',
        '-s', `${base}/rest/products/search?q=apple`,
        '-s', `${base}/api/Products`,
        '-m', WAPITI_MODULES.join(','),
        '--max-scan-time', '300', '--max-attack-time', '240', '--max-links-per-page', '40',
        '--max-files-per-dir', '10', '--max-parameters', '10', '--tasks', '3', '--timeout', '10',
        '--no-bugreport', '--flush-session', '--store-session', labRequiredPath(sessionDir, 'wapiti.sessionDir'), '--store-config', labRequiredPath(sessionDir, 'wapiti.sessionDir'),
        '-A', USER_AGENT_LAB, '-f', 'json', '-o', labRequiredPath(file, 'wapiti.file'),
      ];
    case 'zap':
      // OAST（帯域外）のコールバック受付は既定で 0.0.0.0 で待ち受ける。検証環境の実行では loopback に限る。
      // 確認：2026-12-12 に最小計画で、既定では *:port の待ち受けが出ること、この設定で 127.0.0.1 だけになることを観察した。
      return ['-silent', '-dir', labRequiredPath(homeDir, 'zap.homeDir'), ...ZAP_LOOPBACK_CONFIG, '-cmd', '-autorun', labRequiredPath(planFile, 'zap.planFile')];
    case 'nikto':
      // -nocheck は、更新確認で外部へ通信しないため。
      return [TOOLS.nikto, '-host', target, '-Tuning', NIKTO_TUNING, '-Format', 'json', '-output', labRequiredPath(file, 'nikto.file'),
        '-nointeractive', '-nocheck', '-maxtime', '300s', '-timeout', '10'];
    default:
      throw new Error(`未知のツールです: ${tool}`);
  }
}

/** ZAP の起動前確認の失敗レコード（ToolRun の形で保持する）。 */
export interface ZapFailureRecord {
  readonly label: string;
  readonly command: string;
  readonly exitCode: null;
  readonly timedOut: boolean;
  readonly egress: readonly unknown[];
  readonly durationMs: number;
  readonly failed: boolean;
  readonly code: string;
  readonly failure: string;
  readonly [key: string]: unknown;
}

// ZAP 起動前の存在確認。欠落を汎用 ENOENT でなく明示コード付き失敗として記録する（0 件成功にしない）。
function zapFailureRecord(code: string, failure: string, zapScript: string): ZapFailureRecord {
  return {
    label: 'zap',
    command: zapScript,
    exitCode: null,
    timedOut: false,
    egress: [],
    durationMs: 0,
    failed: true,
    code,
    failure,
  };
}

/**
 * ZAP 起動前の失敗レコードを ToolRun として記録する形に広げる。
 * 必須欄のうち記録に無いものは、実行に至らなかった工程の既定値で補う。
 */
function zapFailureToolRun(record: ZapFailureRecord): ToolRun {
  return {
    ...record,
    egress: [],
    args: [],
    startedAt: new Date().toISOString(),
    signal: null,
    forced: false,
    aborted: false,
    sampling: { attempts: 0, failed: 0, lastError: null },
    killError: null,
    streamError: null,
    outputTruncated: false,
  };
}

// existsFn が例外を投げたら存在しないものとして扱う（fail-closed）。
function zapPathExists(existsFn: (path: string) => boolean, path: string): boolean {
  try {
    return existsFn(path);
  } catch {
    return false;
  }
}

/** zapPreflight の入力。 */
export interface ZapPreflightOptions {
  readonly zapScript?: string;
  readonly zapPlanTemplate?: string;
  readonly existsFn?: ((path: string) => boolean) | undefined;
}

export function zapPreflight({ zapScript = TOOLS.zap, zapPlanTemplate = TOOLS.zapPlanTemplate, existsFn = existsSync }: ZapPreflightOptions = {}): ZapFailureRecord | null {
  if (!zapPathExists(existsFn, zapScript)) {
    return zapFailureRecord('zap_script_not_found', `zap_script_not_found: ZAP script not found: ${zapScript}`, zapScript);
  }
  if (!zapPathExists(existsFn, zapPlanTemplate)) {
    return zapFailureRecord('zap_plan_template_not_found', `zap_plan_template_not_found: ZAP plan template not found: ${zapPlanTemplate}`, zapScript);
  }
  return null;
}

/** 詳細 Lab 診断の入力。tools は LAB_TOOLS の名だけを受け付ける（未知は実行前に拒否する）。 */
export interface RunDetailLabOptions {
  readonly target: string;
  readonly runDir: string;
  readonly tools?: readonly string[];
  readonly consentStore?: CliConsentStoreLike;
  readonly consentRecord?: ConsentRecordSource | null;
  readonly consentIntervalMs?: number;
  readonly consentNowFn?: () => number | Date;
  readonly consentSetTimeoutFn?: (handler: () => unknown, ms: number) => unknown;
  readonly consentClearTimeoutFn?: (handle: unknown) => void;
  readonly zapScript?: string;
  readonly zapPlanTemplate?: string;
  readonly zapExistsFn?: (path: string) => boolean;
}

/** 詳細 Lab 診断の戻り値。 */
export interface RunDetailLabResult {
  readonly findings: Finding[];
  readonly rawCount: number;
  readonly runs: ToolRun[];
}

export async function runDetailLab({ target, runDir, tools = DEFAULT_LAB_TOOLS, consentStore, consentRecord, consentIntervalMs, consentNowFn, consentSetTimeoutFn, consentClearTimeoutFn, zapScript, zapPlanTemplate, zapExistsFn }: RunDetailLabOptions): Promise<RunDetailLabResult> {
  assertLabTarget(target);
  // 未知のツール名は、先のツールを実行する前に拒否する（A7：L-02）。
  const unknown = tools.filter((t) => !LAB_TOOLS.includes(t));
  if (unknown.length > 0) throw new Error(`未知のツールです: ${unknown.join(', ')}`);
  await resolveCliConsentRecord({ consentStore, mode: 'detail', host: classifyTarget(target).host });
  // 同意監視は最初のツールの起動前に開始する。診断経路（web-audit）とは
  // 別に、Lab の能動検査は active-check の許可を要求する。consentRecord が
  // 無ければ従来どおりで、本番対象への能動検査の有効化にはならない
  // （loopback の検証環境に限る assertLabTarget は従来どおり）。
  const gate = await openModesConsentGate({
    consentRecord, host: new URL(target).hostname, diagnosisKind: 'active-check',
    consentIntervalMs, consentNowFn, consentSetTimeoutFn, consentClearTimeoutFn,
  });
  try {
  const results: ToolRun[] = [];
  const findings: Finding[] = [];
  for (const tool of tools) {
    gate.assertConsent();
    try {
      const step = await runLabTool(tool, { target, runDir, signal: gate.signal, zapScript, zapPlanTemplate, zapExistsFn });
      gate.assertConsent();
      // 終了コード、時間超過、出力の欠落のどれかで失敗（ZAP は runLabTool が判定済み）。R1-12、R4-2。
      const failed = step.run.failed ?? (Boolean(processFailure(step.run)) || step.outputOk === false);
      const failure = step.run.failure ?? processFailure(step.run) ?? (failed
        ? `終了コード ${String(step.run.exitCode)}${step.run.timedOut ? '（時間超過）' : ''}、出力 ${step.outputOk === false ? 'なし' : 'あり'}`
        : null);
      results.push({ ...step.run, failed, failure });
      findings.push(...step.findings);
    } catch (error) {
      // 同意の喪失は工程の失敗として記録せず、fail-closed で全体を止める。
      if (error instanceof ConsentWatchError) throw error;
      // 1 つの工程の起動失敗で、先行工程の結果を捨てない（R4-4）。
      results.push(incompleteToolRun({ label: tool, command: '', failed: true, failure: `起動に失敗（${String(errorMessage(error))}）` }));
    }
  }
  const deduped = dedupe(findings);
  return { findings: deduped, rawCount: findings.length, runs: results };
  } finally {
    gate.stop();
  }
}

/** runLabTool の1工程の戻り値。outputOk は判定した工程だけが持つ。 */
interface LabToolStep {
  readonly run: ToolRun;
  readonly findings: Finding[];
  readonly outputOk?: boolean;
}

async function runLabTool(
  tool: string,
  { target, runDir, signal, zapScript, zapPlanTemplate, zapExistsFn }: {
    readonly target: string;
    readonly runDir: string;
    readonly signal?: AbortSignal | null | undefined;
    readonly zapScript?: string | undefined;
    readonly zapPlanTemplate?: string | undefined;
    readonly zapExistsFn?: ((path: string) => boolean) | undefined;
  },
): Promise<LabToolStep> {
  const outDir = join(runDir, 'tool-outputs');
  await mkdir(outDir, { recursive: true });
  const logs = (name: string) => ({
    stdoutFile: join(runDir, `tool-logs/${name}.stdout`),
    stderrFile: join(runDir, `tool-logs/${name}.stderr`),
  });
  await mkdir(join(runDir, 'tool-logs'), { recursive: true });
  if (tool === 'nuclei') {
    const file = join(outDir, 'nuclei.jsonl');
    const run = await runTool({
      label: 'nuclei',
      command: TOOLS.nuclei,
      args: labToolArgs('nuclei', { target, file }),
      cwd: POC_ROOT,
      timeoutMs: 1800000,
      signal,
      ...logs('nuclei'),
    });
    const text = await readText(file);
    if (text === null) return { run, findings: [], outputOk: false };
    const { findings, rejected } = readNucleiFindings(text, { mode: 'detail', version: 'nuclei 3.11.1', target });
    return { run: rejected ? { ...run, failed: true, failure: `出力の ${String(rejected)} 行は解析できませんでした。` } : run,
      findings, outputOk: rejected === 0 };
  }
  if (tool === 'wapiti') {
    const file = join(outDir, 'wapiti.json');
    const sessionDir = join(runDir, 'tool-outputs/wapiti-session');
    const run = await runTool({
      label: 'wapiti',
      command: TOOLS.wapiti,
      args: labToolArgs('wapiti', { target, file, sessionDir }),
      cwd: POC_ROOT,
      timeoutMs: 1200000,
      signal,
      ...logs('wapiti'),
    });
    const report: unknown = await readJsonOrNull(file);
    const reportRecord: Record<string, unknown> | null = isRecord(report) ? report : null;
    const groups: unknown = reportRecord?.['vulnerabilities'];
    if (!isRecord(groups)) return { run, findings: [], outputOk: false };
    let rejected = 0;
    const vulnerabilities: Record<string, unknown> = Object.fromEntries(Object.entries(groups).map(([name, items]: readonly [string, unknown]): readonly [string, unknown[]] => {
      if (!Array.isArray(items)) {
        rejected += 1;
        const emptyEntry: readonly [string, unknown[]] = [name, []];
        return emptyEntry;
      }
      const itemList: readonly unknown[] = items;
      const valid: Record<string, unknown>[] = itemList.filter((item): item is Record<string, unknown> => isRecord(item));
      rejected += itemList.length - valid.length;
      const validEntry: readonly [string, unknown[]] = [name, valid];
      return validEntry;
    }));
    return {
      run: rejected ? { ...run, failed: true, failure: `出力の ${String(rejected)} 件は解析できませんでした。` } : run,
      findings: normalizeWapiti({ ...(reportRecord ?? {}), vulnerabilities }, { mode: 'detail', version: 'wapiti 3.2.3', target }),
      outputOk: rejected === 0,
    };
  }
  if (tool === 'zap') {
    const zapScriptPath = zapScript ?? TOOLS.zap;
    const zapTemplatePath = zapPlanTemplate ?? TOOLS.zapPlanTemplate;
    const preflight = zapPreflight({ zapScript: zapScriptPath, zapPlanTemplate: zapTemplatePath, existsFn: zapExistsFn });
    if (preflight) return { run: zapFailureToolRun(preflight), findings: [], outputOk: false };
    const reportDir = join(outDir, 'zap-report');
    if (/["\\\x00-\x1f\x7f]/.test(reportDir)) throw new Error('報告書の出力先に未対応の文字があります。');
    const homeDir = join(runDir, 'tool-outputs/zap-home');
    // テンプレートが読めなければ（ディレクトリや権限なし等）起動も出力先作成もしない。
    let template;
    try {
      template = await readFile(zapTemplatePath, 'utf8');
    } catch {
      return {
        run: zapFailureToolRun(zapFailureRecord('zap_plan_template_not_found', `zap_plan_template_not_found: ZAP plan template not found: ${zapTemplatePath}`, zapScriptPath)),
        findings: [],
        outputOk: false,
      };
    }
    await mkdir(reportDir, { recursive: true });
    await mkdir(homeDir, { recursive: true });
    const planFile = join(outDir, 'zap-plan.yaml');
    const targetRe = zapIncludePattern(target);
    const base = target.replace(/\/$/, '');
    await writeFile(
      planFile,
      template
        .replaceAll('__TARGET_RE__', targetRe)
        .replaceAll('__TARGET__', `${base}/`)
        .replaceAll('__SEED_1__', `${base}/rest/products/search?q=apple`)
        .replaceAll('__SEED_2__', `${base}/api/Products`)
        .replaceAll('__REPORT_DIR__', reportDir),
    );
    const run = await runTool({
      label: 'zap',
      command: zapScriptPath,
      args: labToolArgs('zap', { target, homeDir, planFile }),
      cwd: POC_ROOT,
      env: { JAVA_HOME: TOOLS.javaHome },
      timeoutMs: 1800000,
      signal,
      ...logs('zap'),
    });
    const report: unknown = await readJsonOrNull(join(reportDir, 'zap-report.json'));
    const reportRecord: Record<string, unknown> | null = isRecord(report) ? report : null;
    // 終了コードと報告書の両方がそろったときだけ成功とする（A7：D-01。失敗を 0 件の成功にしない）。
    const decoded = filterReportRecords(reportRecord?.['site'], ['alerts', 'instances']);
    const failure = processFailure(run) ?? incompleteRecords(decoded.rejected);
    return {
      run: { ...run, failed: Boolean(failure), failure },
      findings: normalizeZap({ ...(reportRecord ?? {}), site: decoded.rows }, { mode: 'detail', version: 'zap 2.17.1', target }),
    };
  }
  if (tool === 'nikto') {
    const file = join(outDir, 'nikto.json');
    const run = await runTool({
      label: 'nikto',
      command: 'perl',
      // 既定の構成には含めない（README.md §8）。オプトインの時だけ NIKTO_TUNING で実行する。
      args: labToolArgs('nikto', { target, file }),
      cwd: join(SECURI_ROOT, 'tools/nikto/program'),
      timeoutMs: 1200000,
      signal,
      ...logs('nikto'),
    });
    const reports = await readJsonOrNull(file);
    const decoded = filterReportRecords(reports, ['vulnerabilities']);
    const errors = niktoErrors(decoded.rows);
    const failure = processFailure(run) ?? incompleteRecords(decoded.rejected)
      ?? (errors.length ? 'Nikto の出力に検査失敗が含まれます。' : null);
    return {
      run: { ...run, errors, failed: Boolean(failure), failure },
      // normalizeNikto の Finding は cve が readonly な局所型のため、共有型へ写す。
      findings: normalizeNikto(decoded.rows, { mode: 'detail', version: 'nikto 2.6.1', target }).map((finding) => {
        const mapped: Finding = { ...finding, cve: [...finding.cve] };
        Object.freeze(mapped);
        return mapped;
      }),
      outputOk: failure === null || failure === '',
    };
  }
  throw new Error(`未知のツールです: ${tool}`);
}

async function readText(file: string): Promise<string | null> {
  try {
    return await readFile(file, 'utf8');
  } catch {
    return null;
  }
}

// ---- 内部診断（このリポジトリの依存関係。脆弱性のみ）----

// Trivy キャッシュの単一解決。TRIVY_CACHE_DIR が絶対パスなら最優先、
// 無ければ全 OS で ~/.cache/trivy（populated DB の置き場所）。
// 相対オーバーライドは cwd 依存になるため無視して既定に落とす（lab ランナーと同一の厳格さ）。
/** resolveTrivyCacheDir の入力。env は process.env の形（null は既定に寄せる）。 */
export interface ResolveTrivyCacheDirOptions {
  readonly env?: Readonly<Record<string, string | undefined>> | null;
  readonly homedir?: string;
}

export function resolveTrivyCacheDir({ env = processEnv(), homedir = os.homedir() }: ResolveTrivyCacheDirOptions = {}): string {
  const override: unknown = env?.['TRIVY_CACHE_DIR'];
  if (typeof override === 'string' && override.trim() !== '') {
    const trimmed = override.trim();
    if (isAbsolute(trimmed)) return resolve(trimmed);
  }
  return join(homedir, '.cache', 'trivy');
}

/** 内部診断の入力。 */
export interface RunInternalOptions {
  readonly repoPath: string;
  readonly runDir: string;
}

/** 内部診断の戻り値。 */
export interface RunInternalResult {
  readonly findings: Finding[];
  readonly run: ToolRun & { readonly failed: boolean; readonly failure: string | null };
}

export async function runInternal({ repoPath, runDir }: RunInternalOptions): Promise<RunInternalResult> {
  const outputFile = join(runDir, 'tool-outputs/trivy.json');
  await mkdir(dirname(outputFile), { recursive: true });
  // runTool は起動前に tool-logs/ の stdout/stderr ファイルを開くため、呼び出し側が作成済みでなくてもよいよう先に作る。
  await mkdir(join(runDir, 'tool-logs'), { recursive: true });
  // 内部診断では DB を取得しない（オフライン固定）。
  const trivyCacheDir = resolveTrivyCacheDir();
  const run = await runTool({
    label: 'trivy',
    command: TOOLS.trivy,
    args: [
      'fs', '--scanners', 'vuln', '--format', 'json', '--output', outputFile,
      '--disable-telemetry', '--skip-version-check',
      '--cache-dir', trivyCacheDir, '--skip-db-update', '--skip-policy-update',
      '--skip-dirs', 'securi,node_modules,.git,out',
      repoPath,
    ],
    cwd: repoPath,
    timeoutMs: 1800000,
    stdoutFile: join(runDir, 'tool-logs/trivy.stdout'),
    stderrFile: join(runDir, 'tool-logs/trivy.stderr'),
  });
  const report: unknown = await readJsonOrNull(outputFile);
  const reportRecord: Record<string, unknown> | null = isRecord(report) ? report : null;
  const decoded = filterReportRecords(reportRecord?.['Results'], ['Vulnerabilities']);
  const failure = processFailure(run) ?? (!decoded.rows.length
    ? 'Trivy の出力に評価できる対象がありません。指摘なしとして扱いません。'
    : incompleteRecords(decoded.rejected));
  const findings: Finding[] = normalizeTrivy({ ...(reportRecord ?? {}), Results: decoded.rows }, { mode: 'internal', version: 'trivy 0.77.0' });
  return { findings: dedupe(findings), run: { ...run, failed: Boolean(failure), failure } };
}

