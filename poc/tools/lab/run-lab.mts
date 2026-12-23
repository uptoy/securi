#!/usr/bin/env node
// Lab 統括CLI: 既存の条件付きランナーを import して直列に実行し、結果を集約する。
//
// 責務:
// - 対象ホストの許可リスト共通検証（fail-closed）。共通検証は追加の防御であり、
//   allowedHosts は各ランナーへそのまま渡し、各ランナー自身のゲートを必ず再適用させる
//   （統括側がゲートを迂回・弱体化することはない。ランナーが拒否すれば拒否として集約する）。
// - 直列実行: ツールは同時1件だけ実行する（runLab 同士が同時実行されてもキューで直列化）。
// - 全体タイムアウト: options.timeoutMs（既定 DEFAULT_OVERALL_TIMEOUT_MS）を過ぎたら
//   実行中ツールは timeout、未開始ツールは skipped として集約する。
// - 外部中断: options.signal（AbortSignal・任意。deps.signal でも可）を各ツールへ
//   そのまま渡し（ctx.signal）、実行中は競合させて aborted として集約する。
//   投入時から中断されていればツールは起動せず、全ツール aborted になる。
// - 集約: ツール別に 成功(ok) / 未導入(not-installed) / 拒否(rejected) / 失敗(failed) /
//   タイムアウト(timeout) / 未実行(skipped) を区別する。未導入は全体を失敗扱いにしない。
// - 要約JSON: 全体ステータス・ツール別結果・件数を含むサマリを返す／標準出力する。
//
// 各ランナーの実関数は import して呼ぶだけで、スキャンやゲートの再実装はしない。
// 実行関数は deps.runners / 各ツールの exec 系オプションで注入可能にし、
// テストではフェイクで検証する（実スキャンは行わない）。

import { writeFile } from 'node:fs/promises';
import { isIP } from 'node:net';
import path from 'node:path';
import { pathToFileURL } from 'node:url';

import {
  isValidHost as isValidBareHost,
  normalizeHost,
  runTestssl,
} from './testssl-runner.mjs';
import {
  MAX_TIMEOUT_MS as TRIVY_MAX_TIMEOUT_MS,
  TrivyGateError,
  runTrivyScan,
} from './trivy-runner.mjs';
import { runNuclei } from './nuclei-runner.mjs';
import {
  MAX_TIMEOUT_MS as WAPITI_MAX_TIMEOUT_MS,
  WapitiRunnerError,
  runWapiti,
  validateModules,
} from './wapiti-runner.mjs';
import {
  ZapRunnerError,
  checkZapAvailability,
  ingestZapReportFile,
  launchZapBaseline,
} from './zap-runner.mjs';
import {
  GateError,
  runReplay,
} from './playwright-replay-runner.mjs';
import { runSemgrep } from './semgrep-runner.mjs';
import { attachFindings } from './lab-normalize-bridge.mjs';
import { combineSignals, isAbortError } from '../../src/web-abort.mjs';
import { ConsentWatchError, createConsentWatch, createRecordConsentCheck } from './consent-watch.mjs';
import type { ConsentRecordSource, ConsentWatchCheckFn } from './consent-watch.mjs';
import type { SpawnTestsslFn } from './testssl-runner.mjs';
import type { ExecFileFn } from './zap-runner.mjs';
import type { DiagnosisKind } from '../../src/web-consent.mjs';

export type ToolName = 'testssl' | 'trivy' | 'nuclei' | 'wapiti' | 'zap' | 'playwright' | 'semgrep';

export type AggregatedStatus = 'ok' | 'not-installed' | 'rejected' | 'failed' | 'timeout' | 'skipped' | 'aborted';

export interface ConsentCheckArg {
  readonly nowMs?: number | undefined;
  readonly attempt?: number | undefined;
  readonly host?: unknown;
}

export type ConsentCheckFn = (arg?: ConsentCheckArg) => unknown;

export interface TestsslExecRequest {
  readonly command: string;
  readonly args: readonly string[];
  readonly timeoutMs: number;
  readonly maxBufferBytes: number;
  readonly signal?: AbortSignal | null | undefined;
}

export interface TestsslExecResult {
  readonly exitCode: number | null;
  readonly stdout: string;
  readonly stderr: string;
  readonly timedOut: boolean;
  readonly overflow: boolean;
  readonly aborted?: boolean | undefined;
}

export type TestsslExecImpl = (request: TestsslExecRequest) => Promise<TestsslExecResult>;

export type TestsslLocateImpl = (explicitPath: string | null | undefined) => string | null;

export type ExecFileImplFn = (
  file: string,
  args: readonly string[],
  options: Readonly<Record<string, unknown>>,
) => Promise<{
  readonly stdout?: string | undefined;
  readonly stderr?: string | undefined;
  readonly exitCode?: number | undefined;
  readonly code?: number | undefined;
}>;

export type SharedExecFileFn = (
  file: string,
  args: readonly string[],
  options: Readonly<Record<string, unknown>>,
) => Promise<{
  readonly stdout?: string | undefined;
  readonly stderr?: string | undefined;
}>;

export type LabNormalizeFn = (input: unknown) => unknown;

export type NucleiNormalizeFn = (records: readonly unknown[]) => unknown;

export type NucleiResolveBinary = (options: {
  readonly explicitPath?: string | undefined;
  readonly env?: Readonly<Record<string, string | undefined>> | undefined;
}) => string | null;

export type WapitiQueueFn = <T>(fn: () => Promise<T>) => Promise<T>;

export type PlaywrightLauncher = (target: {
  readonly target: string;
  readonly absolutePath: string;
  readonly policy: Readonly<Record<string, unknown>>;
}) => Promise<unknown>;

export type PlaywrightLoader = () => Promise<unknown>;

/** Per-tool options bag. Known fields are typed for the default adapters;
 * the index signature passes arbitrary fields through to custom runners. */
export type LabToolOptions = {
  port?: number | undefined;
  binaryPath?: string | undefined;
  jsonOut?: string | null | undefined;
  timeoutMs?: number | undefined;
  maxBufferBytes?: number | undefined;
  execImpl?: SpawnTestsslFn | undefined;
  locateImpl?: TestsslLocateImpl | undefined;
  targetPath?: string | undefined;
  allowedRoot?: string | undefined;
  cacheDir?: string | undefined;
  outputPath?: string | undefined;
  severity?: readonly string[] | string | null | undefined;
  ignoreUnfixed?: boolean | undefined;
  maxDbAgeMs?: number | undefined;
  requireFreshDb?: boolean | undefined;
  binary?: string | undefined;
  execFileImpl?: ExecFileImplFn | undefined;
  nowMs?: number | undefined;
  targets?: string[] | undefined;
  tags?: readonly string[] | string | undefined;
  ids?: readonly string[] | string | undefined;
  rateLimit?: number | undefined;
  templatesDir?: string | undefined;
  passiveTrees?: readonly string[] | string | undefined;
  env?: Readonly<Record<string, string | undefined>> | undefined;
  useExistingNormalize?: boolean | undefined;
  normalizeFn?: LabNormalizeFn | undefined;
  execFileFn?: SharedExecFileFn | undefined;
  resolveBinary?: NucleiResolveBinary | undefined;
  readOutputFile?: ((path: string) => Promise<string>) | undefined;
  outputFile?: string | undefined;
  modules?: readonly string[] | string | undefined;
  extraArgs?: readonly string[] | undefined;
  bin?: string | undefined;
  dryRun?: boolean | undefined;
  readReport?: ((outputFile: string) => Promise<unknown>) | undefined;
  queue?: WapitiQueueFn | undefined;
  nowFn?: (() => number) | undefined;
  inputPath?: string | undefined;
  allowLaunch?: boolean | undefined;
  launch?: boolean | undefined;
  targetUrl?: string | undefined;
  zapScript?: string | undefined;
  zapShPath?: string | undefined;
  wrapperPath?: string | undefined;
  existsFn?: ((path: string) => boolean) | undefined;
  readFileFn?: ((path: string) => Promise<string>) | undefined;
  writeFileFn?: ((path: string, data: string) => Promise<void>) | undefined;
  file?: string | undefined;
  target?: string | undefined;
  replayData?: unknown;
  replayFile?: string | undefined;
  launcher?: PlaywrightLauncher | undefined;
  playwrightLoader?: PlaywrightLoader | undefined;
  mustExist?: boolean | undefined;
  configs?: string[] | undefined;
  allowedRoots?: string[] | undefined;
  semgrepPath?: string | null | undefined;
  findExecutable?: (() => string | null) | undefined;
  mode?: unknown;
  version?: unknown;
  readonly [key: string]: unknown;
};

export type LabOptions = {
  host?: unknown;
  targetUrl?: unknown;
  target?: unknown;
  url?: unknown;
  allowedHosts?: unknown;
  tools?: unknown;
  timeoutMs?: number | null | undefined;
  signal?: AbortSignal | null | undefined;
  consentCheck?: ConsentWatchCheckFn | undefined;
  consentRecord?: ConsentRecordSource | undefined;
  consentHost?: unknown;
  consentDiagnosisKind?: DiagnosisKind | undefined;
  consentIntervalMs?: number | undefined;
  testssl?: LabToolOptions | undefined;
  trivy?: LabToolOptions | undefined;
  nuclei?: LabToolOptions | undefined;
  wapiti?: LabToolOptions | undefined;
  zap?: LabToolOptions | undefined;
  playwright?: LabToolOptions | undefined;
  semgrep?: LabToolOptions | undefined;
  readonly [key: string]: unknown;
};

export interface LabRunnerContext {
  readonly tool: ToolName;
  readonly host: string | null;
  readonly targetUrl: string | null;
  readonly allowedHosts: string[];
  readonly toolOptions: LabToolOptions;
  readonly timeoutMs: number | undefined;
  readonly options: LabOptions;
  readonly signal: AbortSignal | undefined;
}

export type LabRunnerFn = (ctx: LabRunnerContext) => Promise<unknown>;

export interface LabDeps {
  readonly runners?: Partial<Record<ToolName, LabRunnerFn>> | undefined;
  readonly nowFn?: (() => number) | undefined;
  readonly timeoutMs?: number | null | undefined;
  readonly signal?: AbortSignal | null | undefined;
  readonly consentRecord?: ConsentRecordSource | undefined;
  readonly consentCheck?: ConsentWatchCheckFn | undefined;
  readonly consentDiagnosisKind?: DiagnosisKind | undefined;
  readonly consentIntervalMs?: number | undefined;
  readonly consentHost?: unknown;
  readonly consentSetTimeoutFn?: ((fn: () => void, ms?: number) => unknown) | undefined;
  readonly consentClearTimeoutFn?: ((handle: unknown) => void) | undefined;
}

export type LabToolEntry = {
  readonly tool: ToolName;
  readonly status: AggregatedStatus;
  readonly rawStatus: string | null;
  readonly reason: string | null;
  readonly target: unknown;
  readonly durationMs: number;
  readonly rejectedBy: string | null;
  readonly result: unknown;
};

export type LabCounts = {
  ok: number;
  'not-installed': number;
  rejected: number;
  failed: number;
  timeout: number;
  skipped: number;
  total: number;
  [key: string]: number;
};

export type LabSummary = {
  readonly status: AggregatedStatus;
  readonly ok: boolean;
  readonly host: string | null;
  readonly targetUrl: string | null;
  readonly allowedHosts: string[];
  readonly timeoutMs: number | null;
  readonly startedAt: string;
  readonly finishedAt: string;
  readonly durationMs: number;
  readonly tools: LabToolEntry[];
  readonly counts: LabCounts;
};

function isRecordValue(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function isUnknownArray(value: unknown): value is readonly unknown[] {
  return Array.isArray(value);
}

interface ErrorProps {
  readonly message?: unknown;
  readonly code?: unknown;
  readonly name?: unknown;
  readonly reason?: unknown;
  readonly exitCode?: unknown;
}

function isErrorProps(value: unknown): value is ErrorProps {
  return (typeof value === 'object' && value !== null) || typeof value === 'function';
}

function unknownProp(value: unknown, key: 'message' | 'code' | 'name' | 'reason' | 'exitCode'): unknown {
  return isErrorProps(value) ? value[key] : undefined;
}

function thrownMessage(err: unknown): string {
  const message: unknown = unknownProp(err, 'message');
  return typeof message === 'string' ? message : String(message ?? err);
}

function isLabToolOptions(value: unknown): value is LabToolOptions {
  return isRecordValue(value);
}

function isToolName(value: unknown): value is ToolName {
  return SUPPORTED_TOOLS.some((tool) => tool === value);
}

interface CodedRangeError extends RangeError {
  code: string;
}

function codedRangeError(message: string, code: string): CodedRangeError {
  return Object.assign(new RangeError(message), { code });
}

export const DEFAULT_OVERALL_TIMEOUT_MS = 1_800_000;

/** 実行順（正準順）。tools 指定の順序によらずこの順で直列実行する。 */
export const SUPPORTED_TOOLS: readonly ToolName[] = Object.freeze([
  'testssl', 'trivy', 'nuclei', 'wapiti', 'zap', 'playwright', 'semgrep',
]);

const HOST_REQUIRED_TOOLS: ReadonlySet<ToolName> = new Set(['testssl', 'nuclei', 'wapiti']);
const MAX_REASON_LENGTH = 500;

function assertSignalLike(signal: unknown): void {
  if (signal == null) return;
  if (typeof signal !== 'object' || !('aborted' in signal) || typeof signal.aborted !== 'boolean'
    || !('addEventListener' in signal) || typeof signal.addEventListener !== 'function'
    || !('removeEventListener' in signal) || typeof signal.removeEventListener !== 'function') {
    throw new TypeError('signal は AbortSignal を指定してください');
  }
}

function abortReasonText(signal: AbortSignal | null | undefined): string {
  const reason: unknown = isErrorProps(signal) ? signal.reason : undefined;
  return truncateReason(reason instanceof Error ? reason.message : 'aborted') ?? 'aborted';
}

function stringifyReasonValue(value: unknown): string | null {
  if (typeof value === 'string') return value;
  if (typeof value === 'number' || typeof value === 'boolean' || typeof value === 'bigint' || typeof value === 'symbol') {
    return String(value);
  }
  if (value instanceof Error) return `${value.name}: ${value.message}`;
  return null;
}

function truncateReason(value: unknown): string | null {
  const text = value === null || value === undefined ? null : stringifyReasonValue(value);
  if (text === null || text === '') return null;
  return text.length > MAX_REASON_LENGTH ? `${text.slice(0, MAX_REASON_LENGTH)}…` : text;
}

/** URL・host:port・[IPv6]:port から裸ホストを取り出す（共通検証用）。 */
export function extractHost(value: unknown): string | null {
  if (typeof value !== 'string') return null;
  const s = value.trim();
  if (!s) return null;
  if (isIP(s) !== 0) return s.toLowerCase();
  if (s.startsWith('[')) {
    const end = s.indexOf(']');
    if (end > 1) return normalizeHost(s.slice(1, end)) || null;
  }
  try {
    const url = /^[a-z][a-z0-9+.-]*:\/\//i.test(s) ? new URL(s) : new URL(`http://${s}`);
    const host = normalizeHost(url.hostname);
    return host === '' ? null : host;
  } catch {
    return null;
  }
}

/** 許可リスト文字列を、共通検証用の小文字ホスト一覧（*.suffix 保持）に正規化する。 */
export function normalizeCommonAllowlist(allowedHosts: unknown): string[] {
  const rawList: readonly unknown[] = isUnknownArray(allowedHosts)
    ? allowedHosts
    : (typeof allowedHosts === 'string' ? allowedHosts.split(',') : []);
  const out: string[] = [];
  for (const raw of rawList) {
    if (typeof raw !== 'string') continue;
    const entry = raw.trim().toLowerCase();
    if (!entry) continue;
    if (entry.startsWith('*.')) {
      const suffix = extractHost(entry.slice(2));
      if (suffix !== null) out.push(`*.${suffix}`);
      continue;
    }
    const host = extractHost(entry);
    if (host !== null) out.push(host);
  }
  return [...new Set(out)];
}

/**
 * 共通ホスト検証（純粋）。完全一致に加え、共通検証だけは `*.suffix` の
 * サブドメイン一致を許可する。ただし allowedHosts は各ランナーへそのまま渡すため、
 * ワイルドカードを共通検証で通しても、exact一致のみのランナー（testssl 等）は
 * 自分のゲートで拒否でき、その拒否がそのまま集約される（ゲート透過）。
 */
export function evaluateCommonGate(host: unknown, allowedHosts: unknown): { allowed: boolean; reason: string } {
  if (host === null || host === undefined || host === '') return { allowed: false, reason: 'missing target host' };
  if (!isValidBareHost(host)) return { allowed: false, reason: `invalid host: ${JSON.stringify(host)}` };
  const hostText: string = typeof host === 'string' ? host : '';
  const entries = normalizeCommonAllowlist(allowedHosts);
  if (entries.length === 0) return { allowed: false, reason: 'allow-list is empty; refusing to run' };
  if (entries.includes(hostText)) return { allowed: true, reason: 'host is allow-listed' };
  const wildcardHit = entries.some(
    (e) => e.startsWith('*.') && hostText !== e.slice(2) && hostText.endsWith(`.${e.slice(2)}`),
  );
  if (wildcardHit) return { allowed: true, reason: 'host matches allow-list wildcard (runners still re-check)' };
  return { allowed: false, reason: `host not in allow-list: ${hostText}` };
}

// ---------------------------------------------------------------------------
// ランナー結果の集約分類（成功 / 未導入 / 拒否 / 失敗 / タイムアウト / 未実行）
// ---------------------------------------------------------------------------

const OK_RAW: Record<string, ReadonlySet<string>> = {
  testssl: new Set(['ok']),
  trivy: new Set(['scanned']),
  nuclei: new Set(['ok']),
  wapiti: new Set(['ok', 'dry-run']),
  zap: new Set(['ok']),
  playwright: new Set(['ok']),
  semgrep: new Set(['ok']),
};
const REJECTED_RAW: Record<string, ReadonlySet<string>> = {
  testssl: new Set(['rejected']),
  trivy: new Set(),
  nuclei: new Set(['denied', 'invalid']),
  wapiti: new Set(),
  zap: new Set(),
  playwright: new Set(),
  semgrep: new Set(['rejected']),
};
const SKIPPED_RAW: Record<string, ReadonlySet<string>> = {
  zap: new Set(['available']),
  playwright: new Set(['not-configured']),
};

function rawReason(raw: Record<string, unknown>): string | null {
  return truncateReason(raw['reason'] ?? raw['message'] ?? raw['error'] ?? null);
}

export interface ClassifiedRunnerResult {
  readonly status: AggregatedStatus;
  readonly rawStatus: string | null;
  readonly reason: string | null;
}

/** ランナーの生結果を集約ステータスへ分類する（純粋）。 */
export function classifyRunnerResult(tool: string, raw: unknown): ClassifiedRunnerResult {
  if (!isRecordValue(raw)) {
    return { status: 'failed', rawStatus: null, reason: 'runner returned no result object' };
  }
  const rawStatus = typeof raw['status'] === 'string' ? raw['status'] : null;
  const reason = rawReason(raw);
  if (rawStatus === null) return { status: 'failed', rawStatus, reason: reason ?? 'runner result has no status' };
  if (rawStatus === 'aborted' || raw['aborted'] === true) return { status: 'aborted', rawStatus, reason: reason ?? 'aborted' };
  if (tool === 'testssl' && rawStatus === 'failed' && /timed out/i.test(truncateReason(raw['reason']) ?? '')) {
    return { status: 'timeout', rawStatus, reason };
  }
  if (tool === 'trivy' && rawStatus === 'db-not-fresh') {
    return { status: 'failed', rawStatus, reason };
  }
  const okSet: ReadonlySet<string> | undefined = OK_RAW[tool];
  if ((okSet !== undefined && okSet.has(rawStatus)) || rawStatus === 'ok' || rawStatus === 'scanned') {
    return { status: 'ok', rawStatus, reason };
  }
  if (rawStatus === 'not-installed') return { status: 'not-installed', rawStatus, reason };
  const rejectedSet: ReadonlySet<string> | undefined = REJECTED_RAW[tool];
  if ((rejectedSet !== undefined && rejectedSet.has(rawStatus)) || rawStatus === 'rejected' || rawStatus === 'denied') {
    return { status: 'rejected', rawStatus, reason };
  }
  const skippedSet: ReadonlySet<string> | undefined = SKIPPED_RAW[tool];
  if (skippedSet !== undefined && skippedSet.has(rawStatus)) return { status: 'skipped', rawStatus, reason };
  if (rawStatus === 'timeout') return { status: 'timeout', rawStatus, reason };
  return { status: 'failed', rawStatus, reason };
}

/** ランナーが投げたゲートエラー等を集約ステータスへ分類する（純粋）。 */
export function classifyRunnerError(tool: string, err: unknown): ClassifiedRunnerResult {
  const codeValue: unknown = unknownProp(err, 'code');
  const code = typeof codeValue === 'string' ? codeValue : null;
  const messageValue: unknown = unknownProp(err, 'message');
  const reason = truncateReason(messageValue ?? err);
  if (code === 'aborted' || isAbortError(err)) {
    return { status: 'aborted', rawStatus: null, reason };
  }
  if (tool === 'zap' && code === 'zap_not_found') {
    return { status: 'not-installed', rawStatus: null, reason };
  }
  if (
    err instanceof TrivyGateError
    || err instanceof WapitiRunnerError
    || err instanceof GateError
    || unknownProp(err, 'name') === 'TrivyGateError'
    || unknownProp(err, 'name') === 'WapitiRunnerError'
    || unknownProp(err, 'name') === 'GateError'
  ) {
    return { status: 'rejected', rawStatus: null, reason };
  }
  if (err instanceof ConsentWatchError || unknownProp(err, 'name') === 'ConsentWatchError') {
    return { status: 'rejected', rawStatus: null, reason };
  }
  if (err instanceof ZapRunnerError || unknownProp(err, 'name') === 'ZapRunnerError') {
    const isGate = unknownProp(err, 'exitCode') === 2 || (code !== null && ['launch_disabled', 'allowlist_empty', 'host_not_allowed'].includes(code));
    return { status: isGate ? 'rejected' : 'failed', rawStatus: null, reason };
  }
  if (code !== null && code.startsWith('INVALID_')) {
    return { status: 'rejected', rawStatus: null, reason };
  }
  return { status: 'failed', rawStatus: null, reason };
}

// ---------------------------------------------------------------------------
// 既定アダプタ: 実ランナー関数を呼ぶだけの薄いマッピング（再実装しない）
// ctx: { tool, host, targetUrl, allowedHosts, toolOptions, timeoutMs, options, signal }
// ---------------------------------------------------------------------------

function toolOptionsFromCtx(ctx: LabRunnerContext): LabToolOptions {
  const value: unknown = ctx.toolOptions;
  return isLabToolOptions(value) ? value : {};
}

export function createDefaultRunners(): Record<ToolName, LabRunnerFn> {
  return {
    testssl: async (ctx: LabRunnerContext) => {
      const o = toolOptionsFromCtx(ctx);
      const timeoutMs = ctx.timeoutMs ?? o.timeoutMs;
      const result = await runTestssl({
        host: ctx.host,
        ...(o.port !== undefined ? { port: o.port } : {}),
        allowedHosts: ctx.allowedHosts,
        ...(o.binaryPath !== undefined ? { binaryPath: o.binaryPath } : {}),
        ...(o.jsonOut !== undefined ? { jsonOut: o.jsonOut } : {}),
        ...(timeoutMs !== undefined ? { timeoutMs } : {}),
        ...(o.maxBufferBytes !== undefined ? { maxBufferBytes: o.maxBufferBytes } : {}),
        ...(o.execImpl !== undefined ? { execImpl: o.execImpl } : {}),
        ...(o.locateImpl !== undefined ? { locateImpl: o.locateImpl } : {}),
        signal: ctx.signal ?? null,
      });
      return attachFindings('testssl', result, { mode: o.mode, version: o.version, target: ctx.host ?? '' });
    },
    trivy: async (ctx: LabRunnerContext) => {
      const o = toolOptionsFromCtx(ctx);
      const execImpl = o.execFileImpl;
      const timeoutMs = ctx.timeoutMs ?? o.timeoutMs;
      const result = await runTrivyScan({
        targetPath: o.targetPath,
        ...(o.allowedRoot !== undefined ? { allowedRoot: o.allowedRoot } : {}),
        ...(o.cacheDir !== undefined ? { cacheDir: o.cacheDir } : {}),
        ...(o.outputPath !== undefined ? { outputPath: o.outputPath } : {}),
        ...(timeoutMs !== undefined ? { timeoutMs } : {}),
        severity: o.severity,
        ...(o.ignoreUnfixed !== undefined ? { ignoreUnfixed: o.ignoreUnfixed } : {}),
        ...(o.maxDbAgeMs !== undefined ? { maxDbAgeMs: o.maxDbAgeMs } : {}),
        ...(o.requireFreshDb !== undefined ? { requireFreshDb: o.requireFreshDb } : {}),
        ...(o.binary !== undefined ? { binary: o.binary } : {}),
        execFileImpl: execImpl === undefined ? undefined : async (file, args, options) => {
          const raw: unknown = await execImpl(file, args, {
            ...(options.timeoutMs !== undefined ? { timeoutMs: options.timeoutMs } : {}),
            ...(options.signal !== undefined ? { signal: options.signal } : {}),
          });
          if (raw === undefined || raw === null) return undefined;
          if (!isRecordValue(raw)) return { stdout: '', stderr: '' };
          return {
            stdout: typeof raw['stdout'] === 'string' ? raw['stdout'] : '',
            stderr: typeof raw['stderr'] === 'string' ? raw['stderr'] : '',
            ...(typeof raw['exitCode'] === 'number' ? { exitCode: raw['exitCode'] } : {}),
          };
        },
        ...(o.nowMs !== undefined ? { nowMs: o.nowMs } : {}),
        signal: ctx.signal ?? null,
      });
      return attachFindings('trivy', result, { mode: o.mode, version: o.version, target: o.targetPath ?? '' });
    },
    nuclei: async (ctx: LabRunnerContext) => {
      const o = toolOptionsFromCtx(ctx);
      const sharedExec = o.execFileFn;
      const resolveBinary = o.resolveBinary;
      const result = await runNuclei({
        targets: o.targets ?? (ctx.targetUrl !== null ? [ctx.targetUrl] : []),
        allowedHosts: ctx.allowedHosts,
        tags: o.tags,
        ids: o.ids,
        outputPath: o.outputPath,
        timeoutMs: ctx.timeoutMs ?? o.timeoutMs,
        rateLimit: o.rateLimit,
        templatesDir: o.templatesDir,
        passiveTrees: o.passiveTrees,
        binaryPath: o.binaryPath,
        env: o.env,
        useExistingNormalize: o.useExistingNormalize,
        normalizeFn: o.normalizeFn,
        signal: ctx.signal ?? null,
      }, {
        execFileFn: sharedExec === undefined ? undefined : async (file, args, options) => {
          const raw: unknown = await sharedExec(file, args, { ...options });
          if (!isRecordValue(raw)) return { stdout: '' };
          return {
            stdout: typeof raw['stdout'] === 'string' ? raw['stdout'] : '',
            ...(typeof raw['stderr'] === 'string' ? { stderr: raw['stderr'] } : {}),
          };
        },
        resolveBinary: resolveBinary === undefined ? undefined : (opts) => resolveBinary({
          ...(opts.explicitPath !== undefined ? { explicitPath: opts.explicitPath } : {}),
          ...(opts.env !== undefined && opts.env !== null ? { env: opts.env } : {}),
        }),
        readOutputFile: o.readOutputFile,
        normalizeFn: o.normalizeFn,
      });
      // Caller-supplied normalizeFn keeps its legacy per-result
      // `normalized` channel; the bridge is the default when absent.
      if (typeof o.normalizeFn === 'function') return result;
      return attachFindings('nuclei', result, { mode: o.mode, version: o.version, target: ctx.targetUrl ?? '' });
    },
    wapiti: async (ctx: LabRunnerContext) => {
      const o = toolOptionsFromCtx(ctx);
      const sharedExec = o.execFileFn;
      const result = await runWapiti({
        targetUrl: ctx.targetUrl ?? '',
        allowlist: ctx.allowedHosts,
        outputFile: o.outputFile,
        modules: validateModules(o.modules),
        extraArgs: o.extraArgs,
        timeoutMs: ctx.timeoutMs ?? o.timeoutMs,
        bin: o.bin,
        dryRun: o.dryRun,
        signal: ctx.signal ?? null,
      }, {
        execFileFn: sharedExec === undefined ? undefined : async (file, args, options) => {
          const raw: unknown = await sharedExec(file, args, { ...options });
          if (!isRecordValue(raw)) return null;
          return {
            ...(typeof raw['stdout'] === 'string' ? { stdout: raw['stdout'] } : {}),
            ...(typeof raw['stderr'] === 'string' ? { stderr: raw['stderr'] } : {}),
          };
        },
        readReport: o.readReport,
        queue: o.queue,
        nowFn: o.nowFn,
      });
      return attachFindings('wapiti', result, { mode: o.mode, version: o.version, target: ctx.targetUrl ?? '' });
    },
    zap: async (ctx: LabRunnerContext) => {
      const o = toolOptionsFromCtx(ctx);
      const sharedExec = o.execFileFn;
      const zapExecFileFn: ExecFileFn | undefined = sharedExec === undefined ? undefined : async (command, args, options) => await sharedExec(command, args, {
        ...(options.shell !== undefined ? { shell: options.shell } : {}),
        ...(options.signal !== undefined ? { signal: options.signal } : {}),
      });
      if (typeof o.inputPath === 'string' && o.inputPath !== '') {
        const ingested = await ingestZapReportFile({
          inputPath: o.inputPath,
          outputPath: o.outputPath,
          allowlist: ctx.allowedHosts,
          normalizeFn: o.normalizeFn,
          readFileFn: o.readFileFn,
          writeFileFn: o.writeFileFn,
          signal: ctx.signal ?? null,
        });
        const result = { status: 'ok', summary: ingested.summary, report: ingested.report, writtenPath: ingested.writtenPath, normalized: ingested.normalized };
        if (typeof o.normalizeFn === 'function') return result;
        return attachFindings('zap', result, { mode: o.mode, version: o.version, target: o.targetUrl ?? ctx.targetUrl ?? '' });
      }
      if (o.allowLaunch === true || o.launch === true) {
        const launched = await launchZapBaseline({
          targetUrl: o.targetUrl ?? ctx.targetUrl,
          outputPath: o.outputPath,
          allowlist: ctx.allowedHosts,
          allowLaunch: true,
          zapScript: o.zapScript,
          zapShPath: o.zapShPath,
          wrapperPath: o.wrapperPath,
          existsFn: o.existsFn,
          execFileFn: zapExecFileFn,
          signal: ctx.signal ?? null,
        });
        const ingested = await ingestZapReportFile({
          inputPath: o.outputPath,
          allowlist: ctx.allowedHosts,
          normalizeFn: o.normalizeFn,
          readFileFn: o.readFileFn,
          writeFileFn: o.writeFileFn,
          signal: ctx.signal ?? null,
        });
        const result = {
          status: 'ok',
          launched,
          summary: ingested.summary,
          report: ingested.report,
          writtenPath: ingested.writtenPath,
        };
        if (typeof o.normalizeFn === 'function') return result;
        return attachFindings('zap', result, { mode: o.mode, version: o.version, target: o.targetUrl ?? ctx.targetUrl ?? '' });
      }
      const availability = await checkZapAvailability({
        zapScript: o.zapScript,
        zapShPath: o.zapShPath,
        wrapperPath: o.wrapperPath,
        existsFn: o.existsFn,
        execFileFn: zapExecFileFn,
        signal: ctx.signal ?? null,
      });
      const availabilityResult = availability.available
        ? { status: 'available', ...availability }
        : { status: 'not-installed', ...availability };
      return attachFindings('zap', availabilityResult, { mode: o.mode, version: o.version, target: o.targetUrl ?? ctx.targetUrl ?? '' });
    },
    playwright: (ctx: LabRunnerContext) => {
      const o = toolOptionsFromCtx(ctx);
      const launcher = o.launcher;
      return runReplay({
        target: o.file ?? o.target ?? null,
        replayData: o.replayData,
        ...(o.replayFile !== undefined ? { replayFile: o.replayFile } : {}),
        launcher: launcher === undefined ? undefined : async (launchContext) => launcher({
          target: launchContext.target,
          absolutePath: launchContext.absolutePath,
          policy: { ...launchContext.policy },
        }),
        playwrightLoader: o.playwrightLoader,
        ...(o.mustExist !== undefined ? { mustExist: o.mustExist } : {}),
      });
    },
    semgrep: async (ctx: LabRunnerContext) => {
      const o = toolOptionsFromCtx(ctx);
      const execImpl = o.execFileImpl;
      const result = await runSemgrep({
        targets: o.targets ?? [],
        configs: o.configs ?? [],
        allowedRoots: o.allowedRoots,
        outputPath: o.outputPath,
        timeoutMs: ctx.timeoutMs ?? o.timeoutMs,
        semgrepPath: o.semgrepPath,
        findExecutable: o.findExecutable,
        execFileImpl: execImpl === undefined ? undefined : async (file, args, opts) => {
          const raw: unknown = await execImpl(file, args, {
            timeout: opts.timeout,
            maxBuffer: opts.maxBuffer,
            env: opts.env,
            windowsHide: opts.windowsHide,
            ...(opts.signal !== undefined ? { signal: opts.signal } : {}),
          });
          if (!isRecordValue(raw)) return { code: -1, stdout: undefined, stderr: undefined };
          const codeValue: unknown = raw['code'] ?? raw['exitCode'];
          return {
            code: typeof codeValue === 'number' ? codeValue : -1,
            stdout: typeof raw['stdout'] === 'string' ? raw['stdout'] : undefined,
            stderr: typeof raw['stderr'] === 'string' ? raw['stderr'] : undefined,
          };
        },
        env: o.env,
        signal: ctx.signal ?? null,
      });
      // Meta target is the first target only, mirroring trivy's single
      // targetPath: normalizeSemgrep uses it only as a fallback (scan
      // errors / missing result path), so joining all targets would
      // produce a synthetic path that was never scanned.
      const firstTarget = Array.isArray(o.targets) ? o.targets[0] : o.targets;
      return attachFindings('semgrep', result, { mode: o.mode, version: o.version, target: firstTarget ?? '' });
    },
  };
}

// ---------------------------------------------------------------------------
// 実行計画と直列キュー
// ---------------------------------------------------------------------------

export type SerialEnqueue = <T>(fn: () => Promise<T> | T) => Promise<T>;

/** 直列キューを作る。同時に実行されるのは常に 1 件だけである。 */
export function createSerialQueue(): SerialEnqueue {
  let tail: Promise<void> = Promise.resolve();
  return function enqueue<T>(fn: () => Promise<T> | T): Promise<T> {
    const run = tail.then(() => fn());
    tail = run.then(
      () => undefined,
      () => undefined,
    );
    return run;
  };
}

const labQueue = createSerialQueue();

function resolveHost(options: LabOptions): string | null {
  return extractHost(options.host ?? options.targetUrl ?? options.target ?? options.url);
}

function resolveTargetUrl(options: LabOptions, host: string | null): string | null {
  if (typeof options.targetUrl === 'string' && options.targetUrl.trim() !== '') return options.targetUrl.trim();
  if (typeof options.target === 'string' && options.target.includes('://')) return options.target.trim();
  if (typeof options.url === 'string' && options.url.trim() !== '') return options.url.trim();
  if (host === null) return null;
  return `https://${host.includes(':') ? `[${host}]` : host}/`;
}

/**
 * 同意ウォッチ用の checkConsent を解決する（I37）。
 * consentCheck（カスタム関数）があれば優先し、なければ consentRecord
 * （レコード自体または getter）を web-consent.mjs の判定へ接続する。
 * どちらも供給されなければ null（既存の同意なし実行）でウォッチなし。
 * レコード供給時にホストを解決できない場合は fail-closed の
 * check-error を返すため、ツールは実行されない。
 */
function resolveConsentCheck(options: LabOptions, deps: LabDeps, host: string | null): ConsentWatchCheckFn | null {
  const customCheck = options.consentCheck ?? deps.consentCheck;
  if (customCheck !== undefined) return customCheck;
  const record = options.consentRecord ?? deps.consentRecord;
  if (record === undefined) return null;
  const consentHost = options.consentHost ?? deps.consentHost ?? host;
  if (typeof consentHost !== 'string' || consentHost === '') {
    return () => ({ ok: false, reason: 'check-error' });
  }
  return createRecordConsentCheck({
    record,
    host: consentHost,
    diagnosisKind: options.consentDiagnosisKind ?? deps.consentDiagnosisKind,
  });
}

function toolOptionsOf(options: LabOptions, tool: ToolName): LabToolOptions {
  const value: unknown = options[tool];
  return isLabToolOptions(value) ? value : {};
}

function hasToolInput(tool: ToolName, options: LabOptions, host: string | null, targetUrl: string | null): boolean {
  const o = toolOptionsOf(options, tool);
  switch (tool) {
    case 'testssl': return Boolean(host);
    case 'trivy': return typeof o.targetPath === 'string' && o.targetPath !== '';
    case 'nuclei': {
      const hasSelection = (Array.isArray(o.tags) && o.tags.length > 0) || (Array.isArray(o.ids) && o.ids.length > 0);
      return Boolean(targetUrl) && hasSelection;
    }
    case 'wapiti': return Boolean(targetUrl);
    case 'zap': return (o.inputPath !== undefined && o.inputPath !== '') || o.allowLaunch === true || o.launch === true;
    case 'playwright': {
      const input = o.file ?? o.target ?? o.replayFile;
      return (input !== undefined && input !== '') || o.replayData !== undefined;
    }
    case 'semgrep': return Array.isArray(o.targets) && o.targets.length > 0;
    default: return false;
  }
}

function isStringArray(value: unknown): value is string[] {
  return Array.isArray(value);
}

type RunnerOutcome =
  | { readonly kind: 'value'; readonly value: unknown }
  | { readonly kind: 'error'; readonly error: unknown }
  | { readonly kind: 'aborted' }
  | { readonly kind: 'overall-timeout' };

async function runLabSerial(options: LabOptions, deps: LabDeps): Promise<LabSummary> {
  const nowFn: () => number = typeof deps.nowFn === 'function' ? deps.nowFn : Date.now;
  const runners = createDefaultRunners();
  for (const [tool, fn] of Object.entries(deps.runners ?? {})) {
    if (!isToolName(tool)) {
      throw codedRangeError(`unknown tool runner: ${tool}`, 'UNKNOWN_TOOL');
    }
    if (typeof fn !== 'function') throw new TypeError(`deps.runners.${tool} must be a function`);
    runners[tool] = fn;
  }

  const timeoutMs = options.timeoutMs === undefined
    ? (deps.timeoutMs === undefined ? DEFAULT_OVERALL_TIMEOUT_MS : deps.timeoutMs)
    : options.timeoutMs;
  if (timeoutMs !== null && (!Number.isFinite(timeoutMs) || timeoutMs <= 0)) {
    throw new RangeError(`timeoutMs must be a positive number or null: ${String(timeoutMs)}`);
  }

  const host = resolveHost(options);
  const targetUrl = resolveTargetUrl(options, host);
  const allowedHosts: string[] = isStringArray(options.allowedHosts)
    ? [...options.allowedHosts]
    : (typeof options.allowedHosts === 'string' ? options.allowedHosts.split(',').map((s) => s.trim()).filter(Boolean) : []);
  const plan = planTools(options, host, targetUrl);

  // I37: 同意レコード/チェックが供給された場合のみウォッチする（供給なしは
  // 従来どおり）。ウォッチはツール開始前に初回検証し、実行中は定期再検証で
  // 失効を検知して自身の signal を中断する。呼び出し側 signal があれば
  // それもウォッチの外部 signal として渡し、両者を合成して ctx.signal に渡す。
  const runnerSignal = options.signal ?? deps.signal ?? null;
  assertSignalLike(runnerSignal);
  const consentCheck = resolveConsentCheck(options, deps, host);
  let consentWatch: ReturnType<typeof createConsentWatch> | null = null;
  if (consentCheck !== null) {
    consentWatch = createConsentWatch({
      checkConsent: consentCheck,
      intervalMs: options.consentIntervalMs ?? deps.consentIntervalMs,
      nowFn: typeof deps.nowFn === 'function' ? deps.nowFn : undefined,
      setTimeoutFn: deps.consentSetTimeoutFn,
      clearTimeoutFn: deps.consentClearTimeoutFn,
      signal: runnerSignal ?? undefined,
      host: typeof host === 'string' && host !== '' ? host : undefined,
    });
    await consentWatch.start();
  }
  const toolSignal = (consentWatch !== null || runnerSignal !== null)
    ? combineSignals([runnerSignal, consentWatch?.signal])
    : undefined;

  const startedAtMs = nowFn();
  const deadlineMs = timeoutMs === null ? null : startedAtMs + timeoutMs;
  let overallTimedOut = false;
  const entries: LabToolEntry[] = [];

  try {
    for (const tool of plan) {
      const toolOptions = toolOptionsOf(options, tool);
      const baseCtx: LabRunnerContext = { tool, host, targetUrl, allowedHosts, toolOptions, timeoutMs: undefined, options, signal: toolSignal };
      const target = targetLabel(tool, baseCtx);

      // 外部 signal の中断は同意ウォッチの rejected より優先して aborted とする
      // （同意喪失のみの場合は runnerSignal が未中断のため下の assertValid が拾う）。
      if (runnerSignal !== null && runnerSignal.aborted) {
        entries.push({
          tool, status: 'aborted', rawStatus: null,
          reason: abortReasonText(runnerSignal),
          target, durationMs: 0, rejectedBy: null, result: null,
        });
        continue;
      }

      if (deadlineMs !== null && nowFn() >= deadlineMs) {
        overallTimedOut = true;
        entries.push({
          tool, status: 'skipped', rawStatus: null,
          reason: 'overall timeout reached before this tool started',
          target, durationMs: 0, rejectedBy: null, result: null,
        });
        continue;
      }

      if (commonGateApplies(tool, toolOptions)) {
        const gate = evaluateCommonGate(host, allowedHosts);
        if (!gate.allowed) {
          entries.push({
            tool, status: 'rejected', rawStatus: null,
            reason: `common gate: ${gate.reason}`,
            target, durationMs: 0, rejectedBy: 'common-gate', result: null,
          });
          continue;
        }
      }

      if (consentWatch !== null) {
        try {
          consentWatch.assertValid();
        } catch (err) {
          const codeValue: unknown = unknownProp(err, 'code');
          const reasonValue: unknown = unknownProp(err, 'reason');
          const detail = typeof codeValue === 'string' && codeValue !== ''
            ? `${codeValue}${typeof reasonValue === 'string' && reasonValue !== '' ? `: ${reasonValue}` : ''}`
            : 'error';
          entries.push({
            tool, status: 'rejected', rawStatus: null,
            reason: `consent watch (${detail}): ${String(truncateReason(unknownProp(err, 'message') ?? err))}`,
            target, durationMs: 0, rejectedBy: 'consent-watch', result: null,
          });
          continue;
        }
      }

      const remainingMs = deadlineMs === null ? undefined : Math.max(0, deadlineMs - nowFn());
      const perToolTimeoutMs = toolOptions.timeoutMs;
      // 全体残り時間だけをツールへ渡すと、ランナー固有の上限（trivy 等）を超えて
      // ゲートエラーになるため、残り時間由来の値はツール上限で頭打ちにする。
      // 明示された per-tool timeout はそのまま渡し（上限超過はランナーに判定させる）。
      const toolMaxTimeoutMs = tool === 'trivy' ? TRIVY_MAX_TIMEOUT_MS
        : tool === 'wapiti' ? WAPITI_MAX_TIMEOUT_MS
          : Infinity;
      let effectiveTimeoutMs: number | undefined;
      if (typeof perToolTimeoutMs === 'number' && Number.isFinite(perToolTimeoutMs)) {
        effectiveTimeoutMs = Math.min(perToolTimeoutMs, remainingMs ?? Infinity);
      } else if (typeof remainingMs === 'number') {
        effectiveTimeoutMs = Math.min(remainingMs, toolMaxTimeoutMs);
      } else {
        effectiveTimeoutMs = undefined;
      }
      if (!Number.isFinite(effectiveTimeoutMs)) effectiveTimeoutMs = undefined;
      const ctx = { ...baseCtx, timeoutMs: effectiveTimeoutMs };

      const toolStartedAtMs = nowFn();
      const settled: Promise<RunnerOutcome> = Promise.resolve()
        .then(() => runners[tool](ctx))
        .then(
          (value): RunnerOutcome => ({ kind: 'value', value }),
          (error: unknown): RunnerOutcome => ({ kind: 'error', error }),
        );
      // 競合させるのは外部 signal だけにする。同意ウォッチの signal は ctx.signal
      // 経由で各ランナーへ渡すが、実行中ツールへの適用はランナー側に委ね、統括側の
      // 競合では切り捨てない（ツール境界の assertValid が rejected として集約する）。
      const racers: Promise<RunnerOutcome>[] = [settled];
      const abortListeners: (() => void)[] = [];
      if (runnerSignal !== null) {
        racers.push(new Promise<RunnerOutcome>((resolve) => {
          if (runnerSignal.aborted) { resolve({ kind: 'aborted' }); return; }
          const listener = (): void => { resolve({ kind: 'aborted' }); };
          abortListeners.push(listener);
          runnerSignal.addEventListener('abort', listener, { once: true });
        }));
      }
      const timers: ReturnType<typeof setTimeout>[] = [];
      if (deadlineMs !== null) {
        const remaining = Math.max(0, deadlineMs - nowFn());
        racers.push(new Promise<RunnerOutcome>((resolve) => {
          const timer = setTimeout(() => { resolve({ kind: 'overall-timeout' }); }, remaining);
          timers.push(timer);
          timer.unref();
        }));
      }
      const outcome = await Promise.race(racers);
      const timer = timers[0];
      if (timer !== undefined) clearTimeout(timer);
      const abortListener = abortListeners[0];
      if (runnerSignal !== null && abortListener !== undefined) runnerSignal.removeEventListener('abort', abortListener);
      const durationMs = Math.max(0, nowFn() - toolStartedAtMs);

      if (outcome.kind === 'aborted') {
        entries.push({
          tool, status: 'aborted', rawStatus: null,
          reason: abortReasonText(runnerSignal),
          target, durationMs, rejectedBy: null, result: null,
        });
      } else if (outcome.kind === 'overall-timeout') {
        overallTimedOut = true;
        entries.push({
          tool, status: 'timeout', rawStatus: null,
          reason: `overall timeout after ${String(timeoutMs)} ms`,
          target, durationMs, rejectedBy: null, result: null,
        });
      } else if (outcome.kind === 'error') {
        const classified = classifyRunnerError(tool, outcome.error);
        entries.push({
          tool, status: classified.status, rawStatus: classified.rawStatus,
          reason: classified.reason, target, durationMs,
          rejectedBy: classified.status === 'rejected' ? 'runner' : null, result: null,
        });
      } else {
        const classified = classifyRunnerResult(tool, outcome.value);
        entries.push({
          tool, status: classified.status, rawStatus: classified.rawStatus,
          reason: classified.reason, target, durationMs,
          rejectedBy: classified.status === 'rejected' ? 'runner' : null,
          result: outcome.value ?? null,
        });
      }
    }
  } finally {
    consentWatch?.stop();
  }

  const finishedAtMs = nowFn();
  const status = aggregateStatus(entries, overallTimedOut);
  return {
    status,
    ok: status === 'ok',
    host,
    targetUrl,
    allowedHosts,
    timeoutMs: timeoutMs ?? null,
    startedAt: new Date(startedAtMs).toISOString(),
    finishedAt: new Date(finishedAtMs).toISOString(),
    durationMs: Math.max(0, finishedAtMs - startedAtMs),
    tools: entries,
    counts: countStatuses(entries),
  };
}

/**
 * Lab 統括実行。ツール失敗・ゲート拒否・未導入は例外にせず、集約サマリとして返す。
 * deps.runners でツール別実行関数を差し替えられる（既定は実ランナー関数）。
 * 列挙された不正な timeoutMs / 未知ツールだけ RangeError を投げる。
 */
export async function runLab(options: LabOptions = {}, deps: LabDeps = {}): Promise<LabSummary> {
  const rawOptions: unknown = options;
  if (rawOptions === null || typeof rawOptions !== 'object' || Array.isArray(rawOptions)) {
    throw new TypeError('options must be an object');
  }
  return labQueue(() => runLabSerial(options, deps));
}

// ---------------------------------------------------------------------------
// CLI
// ---------------------------------------------------------------------------

export const USAGE = [
  'Usage: node run-lab.mjs --host <host> --allow-host <host> [options]',
  '',
  '条件付きランナー（testssl / trivy / nuclei / wapiti / zap取込 / playwright再生 / semgrep）を',
  '直列に実行し、要約JSONを出力します。未導入ツールは not-installed として集約し、',
  '全体を失敗扱いにしません。対象ホストは --allow-host の許可リスト必須です。',
  '',
  'Common:',
  '  --host <host>              対象ホスト（--url と排他利用可、--url から抽出も可）',
  '  --url <url>                対象URL（http/https）',
  '  --allow-host <host>        許可ホスト（繰り返し可、カンマ区切り可。未指定ならホスト系は全拒否）',
  '  --tool <name>              実行ツール（繰り返し可、カンマ区切り可。既定は入力のあるツール全て）',
  `  --timeout-ms <n>           全体タイムアウト ミリ秒（既定: ${String(DEFAULT_OVERALL_TIMEOUT_MS)}）`,
  '  --out <summary.json>       要約JSONの保存先（省略時は標準出力のみ）',
  '  --help, -h                 この表示',
  '',
  'Per-tool:',
  '  --testssl-port <n> --testssl-timeout-ms <n> --testssl-binary <path> --testssl-json-out <path>',
  '  --trivy-target <path> --trivy-root <path> --trivy-cache-dir <path> --trivy-output <path>',
  '  --trivy-timeout-ms <n> --trivy-severity <list> --ignore-unfixed --require-fresh-db --trivy-binary <name>',
  '  --nuclei-tag <tag> --nuclei-id <id> --nuclei-out <path> --nuclei-templates-dir <dir> --nuclei-passive-tree <dns|ssl|javascript>',
  '  --nuclei-rate-limit <n> --nuclei-timeout-ms <n> --nuclei-binary <path>',
  '  --wapiti-output <file> --wapiti-modules <list> --wapiti-timeout-ms <n> --wapiti-bin <path> --wapiti-dry-run',
  '  --zap-input <path> --zap-output <path> --zap-script <path> --zap-target <url> --zap-launch',
  '  --playwright-file <local.html> --playwright-replay-json <result.json>',
  '  --semgrep-target <path> --semgrep-config <path> --semgrep-allowed-root <path>',
  '  --semgrep-output <path> --semgrep-timeout-ms <n> --semgrep-path <exe>',
  '',
  'Exit codes: 0=ok（未導入・未実行を含む成功扱い）, 2=rejected/使い方違反, 1=failed/timeout',
].join('\n');

const VALUE_FLAGS: ReadonlyMap<string, string> = new Map([
  ['--host', 'host'], ['--url', 'targetUrl'], ['--target-url', 'targetUrl'],
  ['--timeout-ms', 'timeoutMs'], ['--out', 'summaryPath'], ['--summary-out', 'summaryPath'],
  ['--testssl-port', 'testssl.port'], ['--testssl-timeout-ms', 'testssl.timeoutMs'],
  ['--testssl-binary', 'testssl.binaryPath'], ['--testssl-json-out', 'testssl.jsonOut'],
  ['--testssl-max-buffer-bytes', 'testssl.maxBufferBytes'],
  ['--trivy-target', 'trivy.targetPath'], ['--trivy-root', 'trivy.allowedRoot'],
  ['--trivy-cache-dir', 'trivy.cacheDir'], ['--trivy-output', 'trivy.outputPath'],
  ['--trivy-timeout-ms', 'trivy.timeoutMs'], ['--trivy-severity', 'trivy.severity'],
  ['--trivy-binary', 'trivy.binary'],
  ['--nuclei-out', 'nuclei.outputPath'], ['--nuclei-templates-dir', 'nuclei.templatesDir'],
  ['--nuclei-rate-limit', 'nuclei.rateLimit'], ['--nuclei-timeout-ms', 'nuclei.timeoutMs'],
  ['--nuclei-binary', 'nuclei.binaryPath'],
  ['--wapiti-output', 'wapiti.outputFile'], ['--wapiti-modules', 'wapiti.modules'],
  ['--wapiti-timeout-ms', 'wapiti.timeoutMs'], ['--wapiti-bin', 'wapiti.bin'],
  ['--zap-input', 'zap.inputPath'], ['--zap-output', 'zap.outputPath'],
  ['--zap-script', 'zap.zapScript'], ['--zap-target', 'zap.targetUrl'],
  ['--playwright-file', 'playwright.file'], ['--playwright-replay-json', 'playwright.replayFile'],
  ['--semgrep-output', 'semgrep.outputPath'], ['--semgrep-timeout-ms', 'semgrep.timeoutMs'],
  ['--semgrep-path', 'semgrep.semgrepPath'],
]);
const REPEAT_FLAGS: ReadonlyMap<string, string> = new Map([
  ['--allow-host', 'allowedHosts'], ['--tool', 'tools'],
  ['--nuclei-tag', 'nuclei.tags'], ['--nuclei-id', 'nuclei.ids'],
  ['--nuclei-passive-tree', 'nuclei.passiveTrees'],
  ['--wapiti-extra-arg', 'wapiti.extraArgs'],
  ['--semgrep-target', 'semgrep.targets'], ['--semgrep-config', 'semgrep.configs'],
  ['--semgrep-allowed-root', 'semgrep.allowedRoots'],
]);
const BOOLEAN_FLAGS: ReadonlyMap<string, string> = new Map([
  ['--ignore-unfixed', 'trivy.ignoreUnfixed'],
  ['--require-fresh-db', 'trivy.requireFreshDb'],
  ['--wapiti-dry-run', 'wapiti.dryRun'],
  ['--zap-launch', 'zap.launch'],
]);
const NUMERIC_PATHS: ReadonlySet<string> = new Set([
  'timeoutMs', 'testssl.port', 'testssl.timeoutMs', 'testssl.maxBufferBytes',
  'trivy.timeoutMs', 'nuclei.rateLimit', 'nuclei.timeoutMs',
  'wapiti.timeoutMs', 'semgrep.timeoutMs',
]);

function isMutableUnknownArray(value: unknown): value is unknown[] {
  return Array.isArray(value);
}

function traverseNested(opts: Record<string, unknown>, dottedPath: string): Record<string, unknown> {
  const parts = dottedPath.split('.');
  let cursor: Record<string, unknown> = opts;
  for (let i = 0; i < parts.length - 1; i += 1) {
    const key = parts[i];
    if (key === undefined) continue;
    if (cursor[key] === null || typeof cursor[key] !== 'object') cursor[key] = {};
    const next: unknown = cursor[key];
    if (!isRecordValue(next)) continue;
    cursor = next;
  }
  return cursor;
}

function setNested(opts: Record<string, unknown>, dottedPath: string, value: unknown): void {
  const parts = dottedPath.split('.');
  const cursor = traverseNested(opts, dottedPath);
  const key = parts[parts.length - 1];
  if (key === undefined) return;
  cursor[key] = value;
}

function pushNested(opts: Record<string, unknown>, dottedPath: string, values: readonly string[]): void {
  const parts = dottedPath.split('.');
  const cursor = traverseNested(opts, dottedPath);
  const key = parts[parts.length - 1];
  if (key === undefined) return;
  if (!isMutableUnknownArray(cursor[key])) cursor[key] = [];
  const arr: unknown = cursor[key];
  if (!isMutableUnknownArray(arr)) return;
  arr.push(...values);
}

export type ParsedTestsslOptions = {
  port?: number | undefined;
  timeoutMs?: number | undefined;
  binaryPath?: string | undefined;
  jsonOut?: string | undefined;
  maxBufferBytes?: number | undefined;
  readonly [key: string]: unknown;
};

export type ParsedTrivyOptions = {
  targetPath?: string | undefined;
  allowedRoot?: string | undefined;
  cacheDir?: string | undefined;
  outputPath?: string | undefined;
  timeoutMs?: number | undefined;
  severity?: string[] | undefined;
  ignoreUnfixed?: boolean | undefined;
  requireFreshDb?: boolean | undefined;
  binary?: string | undefined;
  readonly [key: string]: unknown;
};

export type ParsedNucleiOptions = {
  tags: string[];
  ids: string[];
  outputPath?: string | undefined;
  templatesDir?: string | undefined;
  passiveTrees?: string[] | undefined;
  rateLimit?: number | undefined;
  timeoutMs?: number | undefined;
  binaryPath?: string | undefined;
  readonly [key: string]: unknown;
};

export type ParsedWapitiOptions = {
  outputFile?: string | undefined;
  modules?: string[] | undefined;
  timeoutMs?: number | undefined;
  bin?: string | undefined;
  dryRun?: boolean | undefined;
  extraArgs?: string[] | undefined;
  readonly [key: string]: unknown;
};

export type ParsedZapOptions = {
  inputPath?: string | undefined;
  outputPath?: string | undefined;
  zapScript?: string | undefined;
  targetUrl?: string | undefined;
  launch?: boolean | undefined;
  readonly [key: string]: unknown;
};

export type ParsedPlaywrightOptions = {
  file?: string | undefined;
  replayFile?: string | undefined;
  readonly [key: string]: unknown;
};

export type ParsedSemgrepOptions = {
  targets: string[];
  configs: string[];
  allowedRoots: string[];
  outputPath?: string | undefined;
  timeoutMs?: number | undefined;
  semgrepPath?: string | undefined;
  readonly [key: string]: unknown;
};

export type ParsedCliOptions = {
  host: string | null;
  targetUrl: string | null;
  allowedHosts: string[];
  tools: string[];
  timeoutMs: number;
  summaryPath: string | null;
  help: boolean;
  testssl: ParsedTestsslOptions;
  trivy: ParsedTrivyOptions;
  nuclei: ParsedNucleiOptions;
  wapiti: ParsedWapitiOptions;
  zap: ParsedZapOptions;
  playwright: ParsedPlaywrightOptions;
  semgrep: ParsedSemgrepOptions;
  readonly [key: string]: unknown;
};

/** CLI 引数を解析する（純粋）。戻り値は runLab の options 形（+ summaryPath / help）。 */
export function parseArgs(argv: readonly string[] = []): ParsedCliOptions {
  const opts: ParsedCliOptions = {
    host: null, targetUrl: null, allowedHosts: [], tools: [],
    timeoutMs: DEFAULT_OVERALL_TIMEOUT_MS, summaryPath: null, help: false,
    testssl: {}, trivy: {}, nuclei: { tags: [], ids: [] }, wapiti: {},
    zap: {}, playwright: {}, semgrep: { targets: [], configs: [], allowedRoots: [] },
  };
  const tokens = [...argv];
  for (let i = 0; i < tokens.length; i += 1) {
    const raw = tokens[i];
    if (typeof raw !== 'string') throw new Error('CLI arguments must be strings');
    if (raw === '--help' || raw === '-h') { opts.help = true; continue; }
    const eq = raw.indexOf('=');
    const flag = eq === -1 ? raw : raw.slice(0, eq);
    const inlineValue = eq === -1 ? undefined : raw.slice(eq + 1);
    if (BOOLEAN_FLAGS.has(flag)) {
      if (inlineValue !== undefined) throw new Error(`flag ${flag} does not take a value`);
      const boolPath = BOOLEAN_FLAGS.get(flag);
      if (boolPath !== undefined) setNested(opts, boolPath, true);
      continue;
    }
    const isValue = VALUE_FLAGS.has(flag);
    const isRepeat = REPEAT_FLAGS.has(flag);
    if (!isValue && !isRepeat) throw new Error(`unknown argument: ${raw}`);
    let value = inlineValue;
    if (value === undefined) {
      value = tokens[i + 1];
      if (value === undefined || value === '') throw new Error(`missing value for ${flag}`);
      i += 1;
    }
    if (value === '' && inlineValue !== undefined) throw new Error(`missing value for ${flag}`);
    if (isRepeat) {
      const dotted = REPEAT_FLAGS.get(flag);
      const items = value.split(',').map((s) => s.trim()).filter(Boolean);
      if (dotted === 'tools') {
        for (const tool of items) {
          if (!isToolName(tool)) throw new Error(`unknown tool: ${tool} (supported: ${SUPPORTED_TOOLS.join(', ')})`);
        }
      }
      if (dotted !== undefined) pushNested(opts, dotted, items);
      continue;
    }
    const dotted = VALUE_FLAGS.get(flag);
    if (dotted === undefined) continue;
    let stored: unknown = value;
    if (NUMERIC_PATHS.has(dotted)) {
      const n = Number(value);
      if (!Number.isFinite(n)) throw new Error(`${flag} must be a number: ${value}`);
      stored = n;
    } else if (dotted === 'wapiti.modules') {
      stored = value.split(',').map((s) => s.trim()).filter(Boolean);
    } else if (dotted === 'trivy.severity') {
      stored = value.split(',').map((s) => s.trim()).filter(Boolean);
    }
    setNested(opts, dotted, stored);
  }
  if (!opts.help) {
    const hasInput = opts.host !== null
      || opts.targetUrl !== null
      || opts.tools.length > 0
      || (opts.trivy.targetPath !== undefined && opts.trivy.targetPath !== '')
      || (opts.zap.inputPath !== undefined && opts.zap.inputPath !== '')
      || opts.zap.launch === true
      || (opts.playwright.file !== undefined && opts.playwright.file !== '')
      || opts.semgrep.targets.length > 0;
    if (!hasInput) {
      throw new Error('--host, --url, --tool, or a tool-specific target (--trivy-target / --zap-input / --playwright-file / --semgrep-target) is required');
    }
  }
  return opts;
}

export const parseCliArgs = parseArgs;

function truncateLongStrings(value: unknown): unknown {
  if (typeof value !== 'string' || value.length <= 2000) return value;
  return `${value.slice(0, 2000)}…`;
}

export type SummarizeEntry = {
  result?: unknown;
  readonly [key: string]: unknown;
};

export type SummarizeInput = {
  tools?: readonly SummarizeEntry[] | undefined;
  readonly [key: string]: unknown;
};

export type SummarizedEntry = {
  readonly result: unknown;
  readonly [key: string]: unknown;
};

export type SummarizeOutput = {
  readonly tools: SummarizedEntry[];
  readonly [key: string]: unknown;
};

/** 標準出力・ファイル保存用の要約（重い生ペイロードは件数・有無に置換する）。 */
export function summarizeForOutput(summary: SummarizeInput): SummarizeOutput {
  const tools = (summary.tools ?? []).map((entry) => {
    const { result, ...rest } = entry;
    if (!isRecordValue(result)) return { ...rest, result: null };
    const {
      records, trivyJson, data, report, scan, raw, results, stderr, ...kept
    } = result;
    const summarized: Record<string, unknown> = { ...kept };
    delete summarized['stdout'];
    if (typeof stderr === 'string' && stderr !== '') summarized['stderr'] = truncateLongStrings(stderr);
    if (isUnknownArray(records)) summarized['recordCount'] = records.length;
    if (trivyJson !== null && trivyJson !== undefined) {
      summarized['trivyJsonPresent'] = true;
      const trivyResults: unknown = isRecordValue(trivyJson) ? trivyJson['Results'] : undefined;
      summarized['trivyResultCount'] = isUnknownArray(trivyResults) ? trivyResults.length : null;
    }
    if (data !== undefined) summarized['dataPresent'] = data !== null;
    if (report !== null && report !== undefined) summarized['reportPresent'] = true;
    if (scan !== null && scan !== undefined) summarized['scanPresent'] = true;
    if (typeof raw === 'string' && raw !== '') summarized['rawPresent'] = true;
    if (isUnknownArray(results)) {
      summarized['results'] = results.map((item) => {
        if (!isRecordValue(item)) return item;
        const { records: itemRecords, ...itemKept } = item;
        return { ...itemKept, ...(isUnknownArray(itemRecords) ? { recordCount: itemRecords.length } : {}) };
      });
    }
    for (const key of Object.keys(summarized)) {
      if (typeof summarized[key] === 'string') summarized[key] = truncateLongStrings(summarized[key]);
    }
    return { ...rest, result: summarized };
  });
  return { ...summary, tools };
}

async function defaultWriteSummaryFile(summaryPath: string, text: string): Promise<void> {
  await writeFile(summaryPath, text, 'utf8');
}

/**
 * CLI 本体。終了コードを返す（process.exit はしない）。
 * 0=ok（not-installed / skipped を含む）, 2=rejected・使い方違反, 1=failed/timeout・要約保存失敗。
 * deps.runners / deps.writeStdout / deps.writeStderr / deps.writeSummaryFile を注入できる。
 */
export interface LabMainDeps {
  readonly runners?: Partial<Record<ToolName, LabRunnerFn>> | undefined;
  readonly writeStdout?: ((text: string) => void) | undefined;
  readonly writeStderr?: ((text: string) => void) | undefined;
  readonly writeSummaryFile?: ((summaryPath: string, text: string) => Promise<void>) | undefined;
  readonly nowFn?: (() => number) | undefined;
  readonly timeoutMs?: number | null | undefined;
  readonly signal?: AbortSignal | null | undefined;
  readonly consentRecord?: ConsentRecordSource | undefined;
  readonly consentCheck?: ConsentWatchCheckFn | undefined;
  readonly consentDiagnosisKind?: DiagnosisKind | undefined;
  readonly consentIntervalMs?: number | undefined;
  readonly consentHost?: unknown;
}

export async function main(argv: readonly string[] = process.argv.slice(2), deps: LabMainDeps = {}): Promise<number> {
  const writeStdout: (text: string) => void = deps.writeStdout ?? ((s: string) => { process.stdout.write(s); });
  const writeStderr: (text: string) => void = deps.writeStderr ?? ((s: string) => { process.stderr.write(s); });
  const writeSummaryFile: (summaryPath: string, text: string) => Promise<void> = deps.writeSummaryFile ?? defaultWriteSummaryFile;
  let opts: ParsedCliOptions;
  try {
    opts = parseArgs(argv);
  } catch (err) {
    writeStderr(`${thrownMessage(err)}\n\n${USAGE}\n`);
    return 2;
  }
  if (opts.help) {
    writeStdout(`${USAGE}\n`);
    return 0;
  }
  const summaryPath = opts.summaryPath;
  const labOptionsView: Record<string, unknown> = { ...opts };
  delete labOptionsView['summaryPath'];
  delete labOptionsView['help'];
  const labOptions: LabOptions = labOptionsView;
  let summary: LabSummary;
  try {
    summary = await runLab(labOptions, {
      runners: deps.runners, nowFn: deps.nowFn, timeoutMs: deps.timeoutMs,
      signal: deps.signal, consentRecord: deps.consentRecord, consentCheck: deps.consentCheck,
      consentDiagnosisKind: deps.consentDiagnosisKind, consentIntervalMs: deps.consentIntervalMs,
      consentHost: deps.consentHost,
    });
  } catch (err) {
    writeStderr(`error: ${thrownMessage(err)}\n`);
    return 1;
  }
  const output = summarizeForOutput(summary);
  const text = `${JSON.stringify(output, null, 2)}\n`;
  writeStdout(text);
  let exitCode = 0;
  if (summary.status === 'rejected') exitCode = 2;
  else if (summary.status === 'failed' || summary.status === 'timeout' || summary.status === 'aborted') exitCode = 1;
  if (summaryPath !== null) {
    try {
      await writeSummaryFile(summaryPath, text);
    } catch (err) {
      writeStderr(`error: failed to write summary file ${summaryPath}: ${thrownMessage(err)}\n`);
      if (exitCode === 0) exitCode = 1;
    }
  }
  return exitCode;
}

const isMain = ((): boolean => {
  try {
    const entryPoint: string | undefined = process.argv[1];
    return entryPoint !== undefined && entryPoint !== ''
      && import.meta.url === pathToFileURL(path.resolve(entryPoint)).href;
  } catch {
    return false;
  }
})();

if (isMain) {
  process.exitCode = await main(process.argv.slice(2));
}



function planTools(options: LabOptions, host: string | null, targetUrl: string | null): ToolName[] {
  const rawTools: unknown = options.tools;
  const requested: readonly unknown[] | null = isUnknownArray(rawTools) && rawTools.length > 0 ? rawTools : null;
  if (requested !== null) {
    for (const tool of requested) {
      if (!isToolName(tool)) {
        throw codedRangeError(`unknown tool: ${String(tool)} (supported: ${SUPPORTED_TOOLS.join(', ')})`, 'UNKNOWN_TOOL');
      }
    }
    return SUPPORTED_TOOLS.filter((tool) => requested.includes(tool));
  }
  return SUPPORTED_TOOLS.filter((tool) => hasToolInput(tool, options, host, targetUrl));
}

function targetLabel(tool: ToolName, ctx: LabRunnerContext): unknown {
  const o = ctx.toolOptions;
  switch (tool) {
    case 'testssl': return ctx.host;
    case 'trivy': return o.targetPath ?? null;
    case 'nuclei': return ctx.targetUrl;
    case 'wapiti': return ctx.targetUrl;
    case 'zap': return o.inputPath ?? o.targetUrl ?? ctx.targetUrl;
    case 'playwright': return o.file ?? o.target ?? null;
    case 'semgrep': return isUnknownArray(o.targets) ? o.targets.join(',') : null;
    default: return ctx.host;
  }
}

function commonGateApplies(tool: ToolName, toolOptions: LabToolOptions): boolean {
  if (HOST_REQUIRED_TOOLS.has(tool)) return true;
  // ZAP 起動モードはホスト検証の対象。取込モードはレポート内全ホストを
  // ランナー自身が検証するため、統括側の共通検証では止めない。
  if (tool === 'zap') return toolOptions.allowLaunch === true || toolOptions.launch === true;
  return false;
}

function aggregateStatus(entries: readonly LabToolEntry[], anyOverallTimeout: boolean): AggregatedStatus {
  if (entries.length === 0) return 'skipped';
  if (entries.some((e) => e.status === 'rejected')) return 'rejected';
  if (entries.some((e) => e.status === 'aborted')) return 'aborted';
  if (anyOverallTimeout || entries.some((e) => e.status === 'timeout')) return 'timeout';
  if (entries.some((e) => e.status === 'failed')) return 'failed';
  if (entries.every((e) => e.status === 'skipped')) return 'skipped';
  return 'ok';
}

function countStatuses(entries: readonly LabToolEntry[]): LabCounts {
  const counts: LabCounts = { ok: 0, 'not-installed': 0, rejected: 0, failed: 0, timeout: 0, skipped: 0, total: entries.length };
  for (const entry of entries) counts[entry.status] = (counts[entry.status] ?? 0) + 1;
  return counts;
}



