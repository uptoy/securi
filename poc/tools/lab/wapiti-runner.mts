// Wapiti 条件付きランナー（GPL-2.0 ツールは別プロセスとしてのみ実行する）。
//
// 方針:
// - Wapiti 本体は同梱・import・リンクしない。利用者が別途導入した
//   `wapiti` バイナリを argv 配列で子プロセス起動するだけに留める。
// - 対象ホストが引数で明示された許可リストにある場合のみ実行する（fail-closed）。
// - 攻撃的モジュールは既定で無効。読み取り中心モジュールだけを明示し、
//   破壊的・攻撃的モジュールの有効化引数は拒否する。
// - 実行は直列（プロセス内キュー）・タイムアウト付き・shell 禁止。
// - 未導入環境では例外にせず status: 'not-installed' で正常終了とし、
//   代替スキャンは一切行わない。
//
// 純粋部（検証・argv 構築・CLI 解析）は副作用なしでテスト可能にし、
// 実行部は依存注入（execFileFn / readReport）でフェイクに差し替えられる。

import { execFile } from 'node:child_process';
import { readFile } from 'node:fs/promises';
import { promisify } from 'node:util';
import { pathToFileURL } from 'node:url';

import { isAbortError } from '../../src/web-abort.mjs';
import { isLoopbackHost } from './lib/loopback-host.mjs';

const execFileAsync = promisify(execFile);

/**
 * 読み取り中心として runner が許可する Wapiti モジュール。
 * W-P0（LAB-PASSIVE-EXPANSION.md §4.3）: 既定 4 件に http_headers /
 * https_redirect / htp を追加した 7 件。いずれも取得済み応答の判定のみ。
 */
const READ_ONLY_MODULES: readonly string[] = Object.freeze([
  'cookieflags',
  'csp',
  'ssl',
  'wapp',
  'http_headers',
  'https_redirect',
  'htp',
]);

/** 既定で有効化する読み取り中心モジュール。 */
export const DEFAULT_MODULES = READ_ONLY_MODULES;

/**
 * 明示的に禁止する攻撃的・破壊的モジュール。
 * 'all' は全モジュール一括有効化のため禁止する。
 */
export const FORBIDDEN_MODULES: readonly string[] = Object.freeze([
  'all',
  'backup',
  'brute_login',
  'brute_login_form',
  'crlf',
  'csrf',
  'exec',
  'file',
  'http_basic_auth',
  'ldap',
  'log4shell',
  'perl',
  'php',
  'redirect',
  'shellshock',
  'sql',
  'ssrf',
  'upload',
  'wp_login',
  'xss',
]);

const FORBIDDEN_SET = new Set(FORBIDDEN_MODULES);
const READ_ONLY_SET = new Set(READ_ONLY_MODULES);

export const DEFAULT_BIN = 'wapiti';
export const DEFAULT_TIMEOUT_MS = 120_000;
export const MIN_TIMEOUT_MS = 1_000;
export const MAX_TIMEOUT_MS = 3_600_000;
export const DEFAULT_OUTPUT_FILE = 'wapiti-report.json';

export class WapitiRunnerError extends Error {
  readonly code: string;

  constructor(code: string, message: string) {
    super(message);
    this.name = 'WapitiRunnerError';
    this.code = code;
  }
}

function fail(code: string, message: string): never {
  throw new WapitiRunnerError(code, message);
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null;
}

function isUnknownArray(value: unknown): value is readonly unknown[] {
  return Array.isArray(value);
}

function assertSignalLike(signal: unknown): asserts signal is AbortSignal | null | undefined {
  if (signal == null) return;
  if (typeof signal !== 'object' || !('aborted' in signal) || typeof signal.aborted !== 'boolean') {
    fail('INVALID_OPTION', 'signal は AbortSignal を指定してください');
  }
  if (!('addEventListener' in signal) || typeof signal.addEventListener !== 'function'
    || !('removeEventListener' in signal) || typeof signal.removeEventListener !== 'function') {
    fail('INVALID_OPTION', 'signal は AbortSignal を指定してください');
  }
}

function isAbortedRun(signal: AbortSignal | null, err: unknown): boolean {
  return signal?.aborted === true || isAbortError(err);
}

function assertNoControlChars(value: string, label: string): void {
  // 制御文字・空白混入は argv の意図せぬ分割や経路汚染のもとになるため拒否する。
  // 文字コード単位で判定する（0x00〜0x1f と 0x7f）。正規表現の制御文字を使わない。
  for (let index = 0; index < value.length; index += 1) {
    const code = value.charCodeAt(index);
    if (code <= 0x1f || code === 0x7f) {
      fail('INVALID_OPTION', `${label} に制御文字を含めることはできません`);
    }
  }
}

/**
 * ホスト名を比較用に正規化する（小文字化、末尾ドット除去、ポート除去）。
 * URL 形式（scheme 付き）で渡された場合は hostname だけを取り出す。
 *
 */
export function normalizeHost(hostOrUrl: unknown): string {
  if (typeof hostOrUrl !== 'string' || hostOrUrl.trim() === '') {
    fail('INVALID_OPTION', 'ホスト名が空です');
  }
  const raw = hostOrUrl.trim();
  assertNoControlChars(raw, 'ホスト名');
  let host = raw;
  if (raw.includes('://')) {
    let parsed: URL;
    try {
      parsed = new URL(raw);
    } catch {
      fail('INVALID_OPTION', `URL として解釈できません: ${raw}`);
    }
    host = parsed.hostname;
  } else if (host.startsWith('[') && host.includes(']')) {
    // IPv6 リテラル [::1]:port 形式は括弧とポートを取り除く。
    host = host.slice(1, host.indexOf(']'));
  } else if (/^[^/\s]+:\d+$/.test(host)) {
    host = host.slice(0, host.lastIndexOf(':'));
  }
  host = host.toLowerCase().replace(/\.$/, '');
  if (host === '' || /[\s/\\]/.test(host)) {
    fail('INVALID_OPTION', `不正なホスト名です: ${hostOrUrl}`);
  }
  return host;
}

/**
 * 正規化済みホストが許可リストにあるか判定する（完全一致のみ）。
 * エントリが `*.example.local` の場合はサブドメインのみ許可し、
 * 頂点ドメイン（example.local）自体は許可しない。
 *
 */
export function isHostAllowed(host: unknown, allowlist: unknown): boolean {
  if (!isUnknownArray(allowlist) || allowlist.length === 0) {
    return false;
  }
  const target = normalizeHost(host);
  for (const entry of allowlist) {
    if (typeof entry !== 'string' || entry.trim() === '') continue;
    const raw = entry.trim().toLowerCase();
    if (raw.startsWith('*.')) {
      const apex = normalizeHost(raw.slice(2));
      if (target !== apex && target.endsWith(`.${apex}`)) {
        return true;
      }
      continue;
    }
    if (normalizeHost(entry) === target) {
      return true;
    }
  }
  return false;
}

/**
 * 対象 URL を検証して正規化する。http/https のみ、資格情報埋め込み禁止、
 * フラグメントは除去する。
 *
 */
export function parseTargetUrl(targetUrl: unknown): { url: string; host: string } {
  if (typeof targetUrl !== 'string' || targetUrl.trim() === '') {
    fail('INVALID_URL', '対象 URL が空です');
  }
  const raw = targetUrl.trim();
  assertNoControlChars(raw, '対象 URL');
  let parsed: URL;
  try {
    parsed = new URL(raw);
  } catch {
    fail('INVALID_URL', `URL として解釈できません: ${targetUrl}`);
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    fail('INVALID_URL', `許可する scheme は http/https のみです: ${parsed.protocol}`);
  }
  if (parsed.username !== '' || parsed.password !== '') {
    fail('INVALID_URL', 'URL への資格情報埋め込みは許可されません');
  }
  if (parsed.hostname === '') {
    fail('INVALID_URL', 'URL にホスト名がありません');
  }
  parsed.hash = '';
  return { url: parsed.toString(), host: normalizeHost(parsed.hostname) };
}

/**
 * モジュール指定を検証する。許可リスト（読み取り中心）のみ受け付け、
 * 禁止モジュール・未知モジュール・空指定は拒否する（fail-closed）。
 *
 */
export function validateModules(modules?: unknown): string[] {
  const listUnknown: unknown = modules === undefined ? [...DEFAULT_MODULES] : modules;
  if (!isUnknownArray(listUnknown) || listUnknown.length === 0) {
    fail('INVALID_OPTION', 'モジュール指定が空です');
  }
  const normalized: string[] = listUnknown.map((m: unknown): string => {
    if (typeof m !== 'string' || m.trim() === '') {
      fail('INVALID_OPTION', 'モジュール名が空です');
    }
    return m.trim().toLowerCase();
  });
  for (const name of normalized) {
    if (FORBIDDEN_SET.has(name)) {
      fail(
        'FORBIDDEN_MODULE',
        `攻撃的モジュールの有効化は許可されません: ${name}`,
      );
    }
    if (!READ_ONLY_SET.has(name)) {
      fail('UNKNOWN_MODULE', `読み取り中心モジュールとして未許可です: ${name}`);
    }
  }
  return [...new Set(normalized)];
}

const SHELL_META_RE = /[;&|`$<>\n\r]/;
// runner が所有する引数。extraArgs での再指定・上書きを禁止する。
const OWNED_FLAGS = new Set([
  '-u', '--url', '-o', '--output', '-f', '--format', '-m', '--module',
]);
const MODULE_FLAGS = new Set(['-m', '--module']);

/**
 * 追加引数を検証する。禁止モジュールの有効化、再指定、攻撃レベル引き上げ、
 * 区切り子 `--`、シェルメタ文字を含むトークンは拒否する。
 *
 */
export function validateExtraArgs(extraArgs?: unknown): string[] {
  if (extraArgs === undefined) return [];
  if (!isUnknownArray(extraArgs)) {
    fail('INVALID_OPTION', 'extraArgs は配列で指定してください');
  }
  const out: string[] = [];
  for (let i = 0; i < extraArgs.length; i += 1) {
    const tokenUnknown: unknown = extraArgs[i];
    if (typeof tokenUnknown !== 'string' || tokenUnknown === '') {
      fail('FORBIDDEN_ARG', 'extraArgs の各要素は空でない文字列で指定してください');
    }
    const argValue: string = tokenUnknown;
    assertNoControlChars(argValue, 'extraArgs');
    if (SHELL_META_RE.test(argValue)) {
      fail('FORBIDDEN_ARG', `シェルメタ文字を含む引数は許可されません: ${argValue}`);
    }
    if (argValue === '--') {
      fail('FORBIDDEN_ARG', '区切り子 -- の使用は許可されません');
    }
    if (argValue === '--level') {
      const next = extraArgs[i + 1];
      if (next !== '1') {
        fail('FORBIDDEN_ARG', '攻撃レベル引き上げ（--level 2 等）は許可されません');
      }
    }
    if (/^--level=/.test(argValue) && argValue !== '--level=1') {
      fail('FORBIDDEN_ARG', '攻撃レベル引き上げ（--level 2 等）は許可されません');
    }
    if (MODULE_FLAGS.has(argValue)) {
      // -m の直後にあるモジュール一覧も同じ規則で検査する。
      const next = extraArgs[i + 1];
      if (typeof next !== 'string') {
        fail('FORBIDDEN_ARG', '-m/--module の直後にモジュール一覧が必要です');
      }
      // read-only 部分集合として検証し、元のトークンはそのまま通す。
      validateModules(next.split(',').map((s) => s.trim()).filter((s) => s !== ''));
      out.push(argValue);
      continue;
    }
    if (/^--module=/.test(argValue)) {
      const value = argValue.slice('--module='.length);
      validateModules(value.split(',').map((s) => s.trim()).filter((s) => s !== ''));
      out.push(argValue);
      continue;
    }
    if (OWNED_FLAGS.has(argValue) || /^--(url|output|format)=/.test(argValue)) {
      fail('FORBIDDEN_ARG', `runner が所有する引数の再指定は許可されません: ${argValue}`);
    }
    out.push(argValue);
  }
  return out;
}

function validateTimeoutMs(timeoutMs: unknown): number {
  const valueUnknown: unknown = timeoutMs === undefined ? DEFAULT_TIMEOUT_MS : timeoutMs;
  if (typeof valueUnknown !== 'number' || !Number.isInteger(valueUnknown) || valueUnknown < MIN_TIMEOUT_MS || valueUnknown > MAX_TIMEOUT_MS) {
    fail(
      'INVALID_OPTION',
      `タイムアウトは ${String(MIN_TIMEOUT_MS)}〜${String(MAX_TIMEOUT_MS)} ミリ秒の整数で指定してください`,
    );
  }
  return valueUnknown;
}

function validateBin(bin: unknown): string {
  const valueUnknown: unknown = bin === undefined ? DEFAULT_BIN : bin;
  if (typeof valueUnknown !== 'string' || valueUnknown.trim() === '') {
    fail('INVALID_OPTION', 'バイナリ名が空です');
  }
  const value: string = valueUnknown;
  assertNoControlChars(value, 'バイナリ名');
  if (SHELL_META_RE.test(value) || /\s/.test(value.trim())) {
    fail('INVALID_OPTION', `不正なバイナリ名です: ${value}`);
  }
  return value.trim();
}

function validateOutputFile(outputFile: unknown): string {
  const valueUnknown: unknown = outputFile === undefined ? DEFAULT_OUTPUT_FILE : outputFile;
  if (typeof valueUnknown !== 'string' || valueUnknown.trim() === '') {
    fail('INVALID_OPTION', '出力ファイルが空です');
  }
  const value: string = valueUnknown;
  assertNoControlChars(value, '出力ファイル');
  return value.trim();
}

export interface RunWapitiOptions {
  targetUrl: string;
  allowlist: readonly string[];
  outputFile?: string | undefined;
  modules?: readonly string[] | undefined;
  extraArgs?: readonly string[] | undefined;
  timeoutMs?: number | undefined;
  bin?: string | undefined;
  dryRun?: boolean | undefined;
  signal?: AbortSignal | null | undefined;
}

export interface NormalizedRunOptions {
  targetUrl: string;
  host: string;
  allowlist: string[];
  outputFile: string;
  modules: string[];
  extraArgs: string[];
  timeoutMs: number;
  bin: string;
  dryRun: boolean;
  signal?: AbortSignal | undefined;
}

/**
 * 実行オプション一式を検証し、正規化済みオプションを返す。
 * ホスト許可リストのゲートはここで必ず通す（空リストはすべて拒否）。
 */
export function validateRunOptions(options: unknown): NormalizedRunOptions {
  if (!isRecord(options)) {
    fail('INVALID_OPTION', 'オプションオブジェクトが必要です');
  }
  const { url, host } = parseTargetUrl(options['targetUrl']);
  // Loopback-only launch (§3.3): 許可リストに名前があっても非 loopback は拒否する。
  if (!isLoopbackHost(host)) {
    fail(
      'NON_LOOPBACK_HOST',
      `対象ホスト ${host} は loopback ではありません（lab runner は 127.0.0.1/localhost/::1 のみ）`,
    );
  }
  const allowlistUnknown: unknown = options['allowlist'];
  if (!isUnknownArray(allowlistUnknown) || allowlistUnknown.length === 0) {
    fail('EMPTY_ALLOWLIST', '許可リストが空のため実行できません（fail-closed）');
  }
  if (!isHostAllowed(host, allowlistUnknown)) {
    fail(
      'HOST_NOT_ALLOWED',
      `対象ホスト ${host} は許可リストにありません。--allow-host で明示してください`,
    );
  }
  const signalUnknown: unknown = options['signal'];
  assertSignalLike(signalUnknown);
  const rawAllowlist: readonly unknown[] = allowlistUnknown;
  return {
    targetUrl: url,
    host,
    allowlist: rawAllowlist.map((h: unknown): string => String(h)),
    outputFile: validateOutputFile(options['outputFile']),
    modules: validateModules(options['modules']),
    extraArgs: validateExtraArgs(options['extraArgs']),
    timeoutMs: validateTimeoutMs(options['timeoutMs']),
    bin: validateBin(options['bin']),
    dryRun: options['dryRun'] === true,
    ...(signalUnknown != null ? { signal: signalUnknown } : {}),
  };
}

/**
 * Wapiti への argv 配列を構築する（shell を介さないため文字列連結はしない）。
 * 読み取り中心設定を明示する: 許可モジュール一覧、JSON 形式、level 1、scope url。
 *
 */
export interface BuildWapitiArgsInput {
  targetUrl: string;
  outputFile: string;
  modules?: readonly string[] | undefined;
  extraArgs?: readonly string[] | undefined;
}

export function buildWapitiArgs({ targetUrl, outputFile, modules, extraArgs }: BuildWapitiArgsInput): string[] {
  const mods = validateModules(modules);
  const extra = validateExtraArgs(extraArgs);
  return [
    '-u', targetUrl,
    '-m', mods.join(','),
    '--format', 'json',
    '-o', outputFile,
    '--level', '1',
    '--scope', 'url',
    ...extra,
  ];
}

/** 子プロセス実行オプションの純粋な既定値（shell 禁止を不変条件とする）。
 * `signal` を渡したときだけ AbortSignal を含める（未指定時は従来形と同一）。 */
export interface WapitiExecOptions {
  shell: false;
  timeout: number;
  windowsHide: boolean;
  maxBuffer: number;
  signal?: AbortSignal | undefined;
}

export function buildExecOptions(timeoutMs: unknown, { signal }: { signal?: unknown } = {}): WapitiExecOptions {
  const value = validateTimeoutMs(timeoutMs);
  assertSignalLike(signal);
  return {
    shell: false,
    timeout: value,
    windowsHide: true,
    maxBuffer: 10 * 1024 * 1024,
    ...(signal != null ? { signal } : {}),
  };
}

/**
 * 直列実行キューを作る。同時に実行されるのは常に 1 件だけである。
 * 1 件が失敗しても後続は実行される。
 */
export type SerialQueue = <T>(fn: () => Promise<T>) => Promise<T>;

export function createSerialQueue(): SerialQueue {
  let tail: Promise<void> = Promise.resolve();
  return function enqueue<T>(fn: () => Promise<T>): Promise<T> {
    const run: Promise<T> = tail.then(() => fn());
    // 後続ジョブが前ジョブの失敗で止まらないよう、tail は常に成功で繋ぐ。
    tail = run.then(
      (): void => undefined,
      (): void => undefined,
    );
    return run;
  };
}

const defaultQueue = createSerialQueue();

async function defaultReadReport(outputFile: string): Promise<unknown> {
  const text: string = await readFile(outputFile, 'utf8');
  const parsed: unknown = JSON.parse(text);
  return parsed;
}

function isNotInstalledError(err: unknown): boolean {
  return isRecord(err) && err['code'] === 'ENOENT';
}

function isTimeoutError(err: unknown): boolean {
  return isRecord(err) && (err['code'] === 'ETIMEDOUT' || err['killed'] === true);
}

function errorStringField(err: unknown, key: string): string {
  if (!isRecord(err)) return '';
  const value: unknown = err[key];
  return typeof value === 'string' ? value : '';
}

function errorNullableStringField(err: unknown, key: string): string | null {
  if (!isRecord(err)) return null;
  const value: unknown = err[key];
  return typeof value === 'string' ? value : null;
}

function errorNumberField(err: unknown, key: string): number | null {
  if (!isRecord(err)) return null;
  const value: unknown = err[key];
  return typeof value === 'number' ? value : null;
}

function errorMessage(err: unknown): string {
  if (err instanceof Error) return err.message;
  return String(err);
}

export interface ExecFileResultLike {
  stdout?: string | undefined;
  stderr?: string | undefined;
}

export type ExecFileFn = (
  file: string,
  args: string[],
  options: WapitiExecOptions,
) => Promise<ExecFileResultLike | null | undefined>;

export interface RunWapitiDeps {
  execFileFn?: ExecFileFn | undefined;
  readReport?: ((outputFile: string) => Promise<unknown>) | undefined;
  queue?: SerialQueue | undefined;
  nowFn?: (() => number) | undefined;
  signal?: AbortSignal | null | undefined;
}

export type WapitiRunStatus = 'ok' | 'dry-run' | 'aborted' | 'not-installed' | 'timeout' | 'failed';

export interface WapitiRunResult {
  tool: 'wapiti';
  target: { url: string; host: string };
  allowlistChecked: true;
  modules: string[];
  bin: string;
  argv: string[];
  outputFile: string;
  timeoutMs: number;
  status: WapitiRunStatus;
  data: unknown;
  reportError?: string | null | undefined;
  exitCode: number | null;
  signal: string | null;
  timedOut: boolean;
  aborted?: boolean | undefined;
  stdout: string;
  stderr: string;
  durationMs: number;
  startedAt: number | null;
  finishedAt: number | null;
  reason?: string | undefined;
}

interface WapitiRunBase {
  tool: 'wapiti';
  target: { url: string; host: string };
  allowlistChecked: true;
  modules: string[];
  bin: string;
  argv: string[];
  outputFile: string;
  timeoutMs: number;
}

/**
 * Wapiti を条件付きで実行する。
 *
 * ゲート違反・禁止モジュール指定などの検証エラーは WapitiRunnerError を投げる
 * （この場合は子プロセスを開始しない）。バイナリ未導入・タイムアウト・
 * 一般失敗は例外にせず、status 付き結果を返す。
 *
 * 結果の data は出力ファイルの JSON（存在し解析できた場合）で、
 * `poc/src/normalize/wapiti.mjs` の正規化関数へそのまま渡せる形とする。
 */
export async function runWapiti(options: RunWapitiOptions, deps: RunWapitiDeps = {}): Promise<WapitiRunResult> {
  assertSignalLike(deps.signal);
  const normalized: NormalizedRunOptions = validateRunOptions(options);
  const signal: AbortSignal | null = normalized.signal ?? deps.signal ?? null;
  const argv: string[] = buildWapitiArgs(normalized);
  const base: WapitiRunBase = {
    tool: 'wapiti',
    target: { url: normalized.targetUrl, host: normalized.host },
    allowlistChecked: true,
    modules: normalized.modules,
    bin: normalized.bin,
    argv: [normalized.bin, ...argv],
    outputFile: normalized.outputFile,
    timeoutMs: normalized.timeoutMs,
  };

  if (normalized.dryRun) {
    return {
      ...base,
      status: 'dry-run',
      data: null,
      exitCode: null,
      signal: null,
      timedOut: false,
      stdout: '',
      stderr: '',
      durationMs: 0,
      startedAt: null,
      finishedAt: null,
    };
  }

  if (signal?.aborted === true) {
    return {
      ...base,
      status: 'aborted',
      data: null,
      exitCode: null,
      signal: null,
      timedOut: false,
      aborted: true,
      stdout: '',
      stderr: '',
      durationMs: 0,
      startedAt: null,
      finishedAt: null,
      reason: 'aborted',
    };
  }

  const execFileFn: ExecFileFn = deps.execFileFn ?? execFileAsync;
  const readReport: (outputFile: string) => Promise<unknown> = deps.readReport ?? defaultReadReport;
  const queue: SerialQueue = deps.queue ?? defaultQueue;
  const nowFn: () => number = deps.nowFn ?? Date.now;
  const execOptions: WapitiExecOptions = buildExecOptions(normalized.timeoutMs, { signal });

  return queue(async (): Promise<WapitiRunResult> => {
    const startedAt = nowFn();
    if (signal?.aborted === true) {
      const finishedAt = nowFn();
      return {
        ...base,
        status: 'aborted',
        data: null,
        exitCode: null,
        signal: null,
        timedOut: false,
        aborted: true,
        stdout: '',
        stderr: '',
        durationMs: finishedAt - startedAt,
        startedAt,
        finishedAt,
        reason: 'aborted',
      };
    }
    let stdout: string;
    let stderr: string;
    let exitCode: number | null;
    let exitSignal: string | null = null;
    try {
      const result: ExecFileResultLike | null | undefined = await execFileFn(normalized.bin, argv, execOptions);
      stdout = result?.stdout ?? '';
      stderr = result?.stderr ?? '';
      exitCode = 0;
    } catch (err: unknown) {
      stdout = errorStringField(err, 'stdout');
      stderr = errorStringField(err, 'stderr');
      exitCode = errorNumberField(err, 'code');
      exitSignal = errorNullableStringField(err, 'signal');
      const finishedAt = nowFn();
      if (isAbortedRun(signal, err)) {
        return {
          ...base,
          status: 'aborted',
          data: null,
          exitCode,
          signal: exitSignal,
          timedOut: false,
          aborted: true,
          stdout,
          stderr,
          durationMs: finishedAt - startedAt,
          startedAt,
          finishedAt,
          reason: 'aborted',
        };
      }
      if (isNotInstalledError(err)) {
        return {
          ...base,
          status: 'not-installed',
          data: null,
          exitCode: null,
          signal: null,
          timedOut: false,
          stdout,
          stderr,
          durationMs: finishedAt - startedAt,
          startedAt,
          finishedAt,
          reason: `wapiti バイナリが見つかりません: ${normalized.bin}`,
        };
      }
      if (isTimeoutError(err)) {
        return {
          ...base,
          status: 'timeout',
          data: null,
          exitCode,
          signal: exitSignal,
          timedOut: true,
          stdout,
          stderr,
          durationMs: finishedAt - startedAt,
          startedAt,
          finishedAt,
          reason: `タイムアウト（${String(normalized.timeoutMs)}ミリ秒）`,
        };
      }
      return {
        ...base,
        status: 'failed',
        data: null,
        exitCode,
        signal: exitSignal,
        timedOut: false,
        stdout,
        stderr,
        durationMs: finishedAt - startedAt,
        startedAt,
        finishedAt,
        reason: errorMessage(err),
      };
    }

    let data: unknown = null;
    let reportError: string | null = null;
    try {
      data = await readReport(normalized.outputFile);
    } catch (err) {
      reportError = errorMessage(err);
    }
    const finishedAt = nowFn();
    return {
      ...base,
      status: 'ok',
      data,
      reportError,
      exitCode,
      signal: exitSignal,
      timedOut: false,
      stdout,
      stderr,
      durationMs: finishedAt - startedAt,
      startedAt,
      finishedAt,
    };
  });
}

/**
 * 正規化モジュールへ渡す入力を取り出す純粋関数。
 * 成功時のみ解析済み JSON を返し、それ以外は null を返す。
 *
 */
export function toNormalizeInput(result: unknown): unknown {
  if (!isRecord(result)) return null;
  return result['status'] === 'ok' ? (result['data'] ?? null) : null;
}

export const USAGE = [
  'Usage: node poc/tools/lab/wapiti-runner.mjs --url <URL> --allow-host <host> [options]',
  '',
  'Wapiti (GPL-2.0) を別プロセスとして条件付き実行します。',
  '対象ホストが --allow-host の許可リストにある場合のみスキャンします。',
  '',
  'Options:',
  '  --url <URL>          対象 URL（http/https のみ、資格情報埋め込み禁止）',
  '  --allow-host <host>  許可ホスト（繰り返し可、カンマ区切り可。対象は loopback のみ）',
  `  --output <file>      JSON 出力先（既定: ${DEFAULT_OUTPUT_FILE}）`,
  `  --modules <list>     カンマ区切り（読み取り中心のみ、既定: ${READ_ONLY_MODULES.join(',')}）`,
  `  --timeout-ms <n>     タイムアウト ミリ秒（既定: ${String(DEFAULT_TIMEOUT_MS)}）`,
  `  --bin <path>         wapiti バイナリ（既定: ${DEFAULT_BIN}）`,
  '  --dry-run            実行せず argv だけを表示する',
  '  --help               この表示',
  '',
  'Exit codes: 0=ok/not-installed/dry-run, 2=ゲート違反・不正引数, 1=failed/timeout',
].join('\n');

const VALUE_FLAGS = new Set([
  '--url', '--allow-host', '--output', '--modules', '--timeout-ms', '--bin',
]);

export interface ParsedCliArgs {
  help: boolean;
  dryRun: boolean;
  targetUrl: string | undefined;
  allowlist: string[];
  outputFile: string | undefined;
  modules: string[] | undefined;
  timeoutMs: number | undefined;
  bin: string | undefined;
}

/** CLI 引数を純粋に解析する。未知フラグ・位置引数は拒否する。 */
export function parseCliArgs(argv: unknown): ParsedCliArgs {
  if (!isUnknownArray(argv)) {
    fail('INVALID_OPTION', 'CLI 引数は配列で指定してください');
  }
  const out: ParsedCliArgs = {
    help: false,
    dryRun: false,
    targetUrl: undefined,
    allowlist: [],
    outputFile: undefined,
    modules: undefined,
    timeoutMs: undefined,
    bin: undefined,
  };
  const readValue = (flag: string, inline: string | undefined, index: number): { value: string; index: number } => {
    if (inline !== undefined && inline !== '') return { value: inline, index };
    const next: unknown = argv[index + 1];
    if (typeof next !== 'string' || next.startsWith('--')) {
      fail('INVALID_OPTION', `${flag} の直後に値が必要です`);
    }
    return { value: next, index: index + 1 };
  };
  for (let i = 0; i < argv.length; i += 1) {
    const tokenUnknown: unknown = argv[i];
    if (typeof tokenUnknown !== 'string') {
      fail('INVALID_OPTION', 'CLI 引数に文字列以外が含まれます');
    }
    const argValue: string = tokenUnknown;
    if (argValue === '--help' || argValue === '-h') {
      out.help = true;
      continue;
    }
    if (argValue === '--dry-run') {
      out.dryRun = true;
      continue;
    }
    const eq = argValue.indexOf('=');
    const flag = eq === -1 ? argValue : argValue.slice(0, eq);
    const inline = eq === -1 ? undefined : argValue.slice(eq + 1);
    if (!VALUE_FLAGS.has(flag)) {
      fail('INVALID_OPTION', `未知または不正な引数です: ${argValue}`);
    }
    const { value, index } = readValue(flag, inline, i);
    i = index;
    if (flag === '--url') out.targetUrl = value;
    if (flag === '--output') out.outputFile = value;
    if (flag === '--bin') out.bin = value;
    if (flag === '--timeout-ms') {
      const n = Number(value);
      if (!Number.isInteger(n)) {
        fail('INVALID_OPTION', `--timeout-ms は整数で指定してください: ${value}`);
      }
      out.timeoutMs = n;
    }
    if (flag === '--modules') {
      out.modules = value.split(',').map((s) => s.trim()).filter((s) => s !== '');
    }
    if (flag === '--allow-host') {
      for (const part of value.split(',').map((s) => s.trim()).filter((s) => s !== '')) {
        out.allowlist.push(part);
      }
    }
  }
  return out;
}

/**
 * CLI 本体。process.exit はせず終了コード（数値）を返すためテスト可能。
 * deps は runWapiti へそのまま渡す。writeStdout/writeStderr で出力先を差し替えられる。
 *
 */
export interface MainDeps extends RunWapitiDeps {
  writeStdout?: ((s: string) => void) | undefined;
  writeStderr?: ((s: string) => void) | undefined;
}

export async function main(argv: unknown, deps: MainDeps = {}): Promise<number> {
  const writeStdout: (s: string) => void = deps.writeStdout ?? ((s: string): void => { process.stdout.write(s); });
  const writeStderr: (s: string) => void = deps.writeStderr ?? ((s: string): void => { process.stderr.write(s); });
  let parsed: ParsedCliArgs;
  try {
    parsed = parseCliArgs(argv);
  } catch (err) {
    if (err instanceof WapitiRunnerError) {
      writeStderr(`${err.message}\n\n${USAGE}\n`);
      return 2;
    }
    throw err;
  }
  if (parsed.help) {
    writeStdout(`${USAGE}\n`);
    return 0;
  }
  if (parsed.targetUrl === undefined) {
    writeStderr(`--url が必須です\n\n${USAGE}\n`);
    return 2;
  }
  let result: WapitiRunResult;
  try {
    result = await runWapiti(
      {
        targetUrl: parsed.targetUrl,
        allowlist: parsed.allowlist,
        outputFile: parsed.outputFile,
        modules: parsed.modules,
        timeoutMs: parsed.timeoutMs,
        bin: parsed.bin,
        dryRun: parsed.dryRun,
      },
      deps,
    );
  } catch (err) {
    if (err instanceof WapitiRunnerError) {
      writeStderr(`${err.message}\n`);
      return 2;
    }
    throw err;
  }
  writeStdout(`${JSON.stringify(result)}\n`);
  if (result.status === 'failed' || result.status === 'timeout' || result.status === 'aborted') {
    return 1;
  }
  // ok / not-installed / dry-run は正常終了（未導入でも代替スキャンはしない）。
  return 0;
}

const entryPoint: string | undefined = process.argv[1];
const isDirectRun: boolean =
  typeof entryPoint === 'string' &&
  import.meta.url === pathToFileURL(entryPoint).href;

if (isDirectRun) {
  const code: number = await main(process.argv.slice(2));
  process.exitCode = code;
}
