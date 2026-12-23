#!/usr/bin/env node
// Conditional Semgrep runner for the local lab only.
// Semgrep licensing / ruleset terms are not yet approved, so this runner
// intentionally supports only user-supplied local rules and targets inside
// an allowed root. It never fetches external rulesets and never scans
// production code. See README-semgrep.md.
import { execFile } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

import { validateBoundedInt } from './lib/validate-bounded-int.mjs';
import { isAbortError } from '../../src/web-abort.mjs';

export { validateBoundedInt } from './lib/validate-bounded-int.mjs';

export const RUNNER_DIR: string = path.dirname(fileURLToPath(import.meta.url));
// Runner lives in poc/tools/lab/, so the default allowed root is poc/tools/.
export const DEFAULT_ALLOWED_ROOTS: string[] = [path.resolve(RUNNER_DIR, '..')];
export const DEFAULT_TIMEOUT_MS: number = 120_000;
export const MIN_TIMEOUT_MS: number = 0;
export const MAX_TIMEOUT_MS: number = 1_800_000;
const EXIT_CODES_OK: ReadonlySet<number> = new Set([0, 1]); // 0: no findings, 1: findings (scan completed)

/** Resolve symlinks for the existing prefix of a path (lexical for the rest). */
export function canonicalize(input: unknown): string {
  const abs: string = path.resolve(String(input));
  const rest: string[] = [];
  let current: string = abs;
  for (;;) {
    try {
      const real: string = fs.realpathSync(current);
      return rest.length > 0 ? path.join(real, ...rest.reverse()) : real;
    } catch {
      const parent: string = path.dirname(current);
      if (parent === current) return abs;
      rest.push(path.basename(current));
      current = parent;
    }
  }
}

export function isInsideDir(candidate: string, parent: string): boolean {
  const rel: string = path.relative(parent, candidate);
  return rel === '' || (rel !== '..' && !rel.startsWith(`..${path.sep}`) && !path.isAbsolute(rel));
}

export function isPathAllowed(candidate: unknown, allowedRoots: readonly unknown[]): boolean {
  const target: string = canonicalize(candidate);
  return allowedRoots.some((root: unknown) => isInsideDir(target, canonicalize(root)));
}

/** True for registry shorthands (p/..., r/..., a/...), URLs, and `auto`. */
export function isExternalConfigRef(ref: unknown): boolean {
  if (typeof ref !== 'string' || ref.trim() === '') return true;
  const value: string = ref.trim();
  return /^[a-z][a-z0-9+.-]*:\/\//i.test(value)
    || value.startsWith('//')
    || /^[pra]\//.test(value)
    || value === 'auto';
}

function fieldValue(value: unknown, key: string): unknown {
  if (value === null || value === undefined) return undefined;
  if (typeof value !== 'object' && typeof value !== 'function') return undefined;
  if (key in value) {
    const found: unknown = Reflect.get(value, key);
    return found;
  }
  return undefined;
}

function asArray(value: unknown): unknown[] {
  if (value === null || value === undefined) return [];
  if (Array.isArray(value)) {
    const list: unknown[] = value;
    return list;
  }
  return [value];
}

function errorMessage(error: unknown): string {
  if (error instanceof Error) return error.message;
  const message: unknown = fieldValue(error, 'message');
  if (typeof message === 'string') return message;
  return String(error);
}

function errorDetail(error: unknown): string {
  const message: unknown = fieldValue(error, 'message');
  if (typeof message === 'string') return message;
  if (typeof message === 'number' || typeof message === 'boolean') return String(message);
  return String(error);
}

export interface CollectGateViolationsOptions {
  targets?: unknown;
  configs?: unknown;
  outputPath?: string | null | undefined;
  allowedRoots?: readonly unknown[] | undefined;
}

/**
 * Gate check (pure apart from path canonicalization).
 * Returns human-readable violation strings; empty array means allowed.
 */
export function collectGateViolations({ targets = [], configs = [], outputPath = null, allowedRoots = DEFAULT_ALLOWED_ROOTS }: CollectGateViolationsOptions = {}): string[] {
  const violations: string[] = [];
  const targetList: unknown[] = asArray(targets);
  const configList: unknown[] = asArray(configs);
  if (targetList.length === 0) violations.push('at least one target path is required');
  if (configList.length === 0) violations.push('at least one local config path is required');
  for (const target of targetList) {
    if (!isPathAllowed(target, allowedRoots)) {
      violations.push(`target is outside the allowed roots: ${String(target)}`);
    }
  }
  for (const config of configList) {
    if (isExternalConfigRef(config)) {
      violations.push(`external config references are not allowed (local rules only): ${String(config)}`);
    } else if (!isPathAllowed(config, allowedRoots)) {
      violations.push(`config is outside the allowed roots: ${String(config)}`);
    }
  }
  if (outputPath != null && !isPathAllowed(outputPath, allowedRoots)) {
    violations.push(`output path is outside the allowed roots: ${outputPath}`);
  }
  return violations;
}

export interface BuildSemgrepArgsOptions {
  configs?: unknown;
  targets?: unknown;
  outputPath?: string | null | undefined;
}

/**
 * Build the semgrep argument vector. No shell is involved anywhere, and
 * external ruleset references are rejected before an argument is produced.
 */
export function buildSemgrepArgs({ configs = [], targets = [], outputPath = null }: BuildSemgrepArgsOptions = {}): string[] {
  const configList: unknown[] = asArray(configs);
  const targetList: unknown[] = asArray(targets);
  for (const config of configList) {
    if (isExternalConfigRef(config)) {
      throw new Error(`external config reference is not allowed: ${String(config)}`);
    }
  }
  const args: string[] = ['scan', '--json', '--quiet', '--metrics=off', '--disable-version-check'];
  for (const config of configList) args.push('--config', String(config));
  if (outputPath != null) args.push('--output', outputPath);
  args.push('--', ...targetList.map(String));
  return args;
}

export interface SemgrepSummary {
  findings: number;
  scanErrors: number;
  scanned: number | null;
}

export interface SemgrepValidation {
  valid: boolean;
  errors: string[];
  summary: SemgrepSummary;
}

/** Validate the shape of semgrep's JSON output. Pure function. */
export function validateSemgrepOutput(data: unknown): SemgrepValidation {
  const errors: string[] = [];
  if (data === null || typeof data !== 'object' || Array.isArray(data)) {
    return { valid: false, errors: ['output must be a JSON object'], summary: { findings: 0, scanErrors: 0, scanned: null } };
  }
  const resultsValue: unknown = fieldValue(data, 'results');
  if (!Array.isArray(resultsValue)) errors.push('results must be an array');
  const errorsValue: unknown = fieldValue(data, 'errors');
  if (errorsValue !== undefined && !Array.isArray(errorsValue)) errors.push('errors must be an array when present');
  const results: unknown[] = Array.isArray(resultsValue) ? resultsValue : [];
  results.forEach((result: unknown, index: number) => {
    const at: string = `results[${String(index)}]`;
    if (result === null || typeof result !== 'object') { errors.push(`${at} must be an object`); return; }
    const checkId: unknown = fieldValue(result, 'check_id');
    if (typeof checkId !== 'string' || checkId === '') errors.push(`${at}.check_id must be a non-empty string`);
    const resultPath: unknown = fieldValue(result, 'path');
    if (typeof resultPath !== 'string' || resultPath === '') errors.push(`${at}.path must be a non-empty string`);
    const startLine: unknown = fieldValue(fieldValue(result, 'start'), 'line');
    if (typeof startLine !== 'number' || !Number.isFinite(startLine) || startLine < 1) errors.push(`${at}.start.line must be a number >= 1`);
    const endLine: unknown = fieldValue(fieldValue(result, 'end'), 'line');
    if (typeof endLine !== 'number' || !Number.isFinite(endLine) || endLine < 1) errors.push(`${at}.end.line must be a number >= 1`);
    const message: unknown = fieldValue(fieldValue(result, 'extra'), 'message');
    if (typeof message !== 'string') errors.push(`${at}.extra.message must be a string`);
  });
  const pathsValue: unknown = fieldValue(data, 'paths');
  const scannedValue: unknown = fieldValue(pathsValue, 'scanned');
  return {
    valid: errors.length === 0,
    errors,
    summary: {
      findings: results.length,
      scanErrors: Array.isArray(errorsValue) ? errorsValue.length : 0,
      scanned: Array.isArray(scannedValue) ? scannedValue.length : null,
    },
  };
}

export function parseSemgrepVersion(text: string | null | undefined): string | null {
  const match: RegExpExecArray | null = /(\d+\.\d+\.\d+)/.exec(text ?? '');
  if (match === null) return null;
  const version: string | undefined = match[1];
  return version ?? null;
}

export interface FindSemgrepExecutableOptions {
  pathEnv?: unknown;
  name?: string | undefined;
}

/** Locate an executable named `semgrep` on PATH. Returns null when absent. */
export function findSemgrepExecutable({ pathEnv = process.env['PATH'] ?? '', name = 'semgrep' }: FindSemgrepExecutableOptions = {}): string | null {
  for (const dir of String(pathEnv).split(path.delimiter)) {
    if (dir === '') continue;
    const candidate: string = path.join(dir, name);
    try {
      fs.accessSync(candidate, fs.constants.X_OK);
      if (fs.statSync(candidate).isFile()) return candidate;
    } catch { /* keep searching */ }
  }
  return null;
}

export interface SemgrepExecResult {
  code: number;
  stdout: string | undefined;
  stderr: string | undefined;
}

export interface SemgrepExecOptions {
  timeout: number;
  maxBuffer: number;
  env: Record<string, string | undefined>;
  windowsHide: boolean;
  signal?: AbortSignal | undefined;
}

export type SemgrepExecFileImpl = (file: string, args: string[], opts: SemgrepExecOptions) => Promise<SemgrepExecResult>;

export type SemgrepFindExecutable = (options?: { pathEnv?: string | undefined; name?: string | undefined }) => string | null;

export interface ExecFileAsyncOptions {
  timeout?: number | undefined;
  maxBuffer?: number | undefined;
  env?: Record<string, string | undefined> | undefined;
  windowsHide?: boolean | undefined;
  signal?: AbortSignal | undefined;
}

/** execFile without a shell. Numeric exit codes resolve; spawn failures reject. */
export function execFileAsync(file: string, args: string[], opts: ExecFileAsyncOptions = {}): Promise<SemgrepExecResult> {
  return new Promise<SemgrepExecResult>((resolve, reject) => {
    execFile(file, args, opts, (err, stdout, stderr) => {
      const out: string = stdout;
      const errText: string = stderr;
      if (err === null) { resolve({ code: 0, stdout: out, stderr: errText }); return; }
      if (typeof err.code === 'number') { resolve({ code: err.code, stdout: out, stderr: errText }); return; }
      const failure: unknown = err;
      reject(failure instanceof Error ? failure : new Error(String(failure)));
    });
  });
}

function assertSignalLike(signal: unknown): void {
  if (signal === null || signal === undefined) return;
  if (typeof signal !== 'object') {
    throw new TypeError('signal は AbortSignal を指定してください');
  }
  const aborted: unknown = fieldValue(signal, 'aborted');
  const addEventListener: unknown = fieldValue(signal, 'addEventListener');
  const removeEventListener: unknown = fieldValue(signal, 'removeEventListener');
  if (typeof aborted !== 'boolean'
    || typeof addEventListener !== 'function' || typeof removeEventListener !== 'function') {
    throw new TypeError('signal は AbortSignal を指定してください');
  }
}

function isAbortedRun(signal: AbortSignal | null | undefined, err: unknown): boolean {
  return signal?.aborted === true || isAbortError(err);
}

export type SemgrepRunStatus = 'ok' | 'not-installed' | 'rejected' | 'invalid-output' | 'error' | 'aborted';

export interface SemgrepRunResult {
  status: SemgrepRunStatus;
  findings: unknown[];
  errors: unknown[];
  summary: SemgrepSummary | null;
  outputPath: string | null;
  semgrepPath: string | null;
  message: string | null;
  violations?: string[] | undefined;
  exitCode?: number | undefined;
  scan?: unknown;
}

interface SemgrepRunExtras {
  findings?: unknown[];
  errors?: unknown[];
  summary?: SemgrepSummary | null;
  outputPath?: string | null;
  semgrepPath?: string | null;
  message?: string | null;
  violations?: string[];
  exitCode?: number;
  scan?: unknown;
}

function baseResult(status: SemgrepRunStatus, extras: SemgrepRunExtras = {}): SemgrepRunResult {
  return { status, findings: [], errors: [], summary: null, outputPath: null, semgrepPath: null, message: null, ...extras };
}

export interface RunSemgrepOptions {
  targets?: unknown;
  configs?: unknown;
  allowedRoots?: readonly unknown[] | undefined;
  outputPath?: string | null | undefined;
  timeoutMs?: number | undefined;
  semgrepPath?: string | null | undefined;
  findExecutable?: SemgrepFindExecutable | undefined;
  execFileImpl?: SemgrepExecFileImpl | undefined;
  env?: Record<string, string | undefined> | undefined;
  signal?: AbortSignal | null | undefined;
}

/**
 * Run semgrep under the lab gate. Never throws for gate / not-installed /
 * bad-output outcomes; those are reported via `status`:
 *   ok | not-installed | rejected | invalid-output | error
 * Dependencies (finder / executor) are injectable for tests with fakes.
 */
export async function runSemgrep({
  targets = [],
  configs = [],
  allowedRoots = DEFAULT_ALLOWED_ROOTS,
  outputPath = null,
  timeoutMs = DEFAULT_TIMEOUT_MS,
  semgrepPath = null,
  findExecutable = findSemgrepExecutable,
  execFileImpl = execFileAsync,
  env = process.env,
  signal = null,
}: RunSemgrepOptions = {}): Promise<SemgrepRunResult> {
  try {
    assertSignalLike(signal);
    validateBoundedInt(timeoutMs, {
      label: 'timeoutMs', min: MIN_TIMEOUT_MS, max: MAX_TIMEOUT_MS,
      code: 'INVALID_TIMEOUT', reason: 'invalid-timeout',
    });
  } catch (err) {
    const message: string = errorMessage(err);
    return baseResult('rejected', { message, violations: [message], outputPath });
  }
  const targetList: unknown[] = asArray(targets);
  const configList: unknown[] = asArray(configs);
  const violations: string[] = collectGateViolations({ targets: targetList, configs: configList, outputPath, allowedRoots });
  if (violations.length > 0) {
    return baseResult('rejected', { message: violations.join('; '), violations, outputPath });
  }
  if (signal?.aborted === true) {
    return baseResult('aborted', { message: 'aborted', outputPath });
  }

  let executable: string | null = semgrepPath;
  if (executable === null || executable === '') {
    try { executable = findExecutable() ?? null; } catch { executable = null; }
  }
  if (executable === null || executable === '') {
    // Not installed is a normal outcome for this lab runner. No fallback scan.
    return baseResult('not-installed', { message: 'semgrep executable was not found on PATH', outputPath });
  }

  let args: string[];
  try {
    args = buildSemgrepArgs({
      configs: configList.map((c: unknown) => canonicalize(c)),
      targets: targetList.map((t: unknown) => canonicalize(t)),
      outputPath: outputPath == null ? null : canonicalize(outputPath),
    });
  } catch (err) {
    const message: string = errorMessage(err);
    return baseResult('rejected', { message, violations: [message], semgrepPath: executable, outputPath });
  }

  const childEnv: Record<string, string | undefined> = { ...env, SEMGREP_SEND_METRICS: 'off', NO_COLOR: env['NO_COLOR'] ?? '1' };
  delete childEnv['SEMGREP_APP_TOKEN']; // no registry access from the lab runner

  let execResult: SemgrepExecResult;
  try {
    execResult = await execFileImpl(executable, args, { timeout: timeoutMs, maxBuffer: 16 * 1024 * 1024, env: childEnv, windowsHide: true, ...(signal != null ? { signal } : {}) });
  } catch (err) {
    if (isAbortedRun(signal, err)) {
      return baseResult('aborted', { message: 'aborted', semgrepPath: executable, outputPath });
    }
    const code: unknown = fieldValue(err, 'code');
    if (code === 'ENOENT') {
      return baseResult('not-installed', { message: `semgrep executable is not runnable: ${executable}`, semgrepPath: executable, outputPath });
    }
    return baseResult('error', { message: `failed to execute semgrep: ${errorDetail(err)}`, semgrepPath: executable, outputPath });
  }

  const stderrSnippet: string = (execResult.stderr ?? '').trim().slice(0, 500);
  let raw: string;
  if (outputPath != null) {
    try {
      raw = fs.readFileSync(canonicalize(outputPath), 'utf8');
    } catch {
      return baseResult('error', { message: `semgrep did not create the output file (exit ${String(execResult.code)})${stderrSnippet !== '' ? `: ${stderrSnippet}` : ''}`, semgrepPath: executable, outputPath, exitCode: execResult.code });
    }
  } else {
    raw = execResult.stdout ?? '';
  }
  if (!EXIT_CODES_OK.has(execResult.code) && raw.trim() === '') {
    return baseResult('error', { message: `semgrep failed with exit ${String(execResult.code)}${stderrSnippet !== '' ? `: ${stderrSnippet}` : ''}`, semgrepPath: executable, outputPath, exitCode: execResult.code });
  }

  let data: unknown;
  try {
    data = JSON.parse(raw);
  } catch {
    return baseResult('invalid-output', { message: 'semgrep output is not valid JSON', errors: ['output is not valid JSON'], semgrepPath: executable, outputPath, exitCode: execResult.code });
  }
  const validation: SemgrepValidation = validateSemgrepOutput(data);
  if (!validation.valid) {
    return baseResult('invalid-output', { message: 'semgrep output failed validation', errors: validation.errors, summary: validation.summary, semgrepPath: executable, outputPath, exitCode: execResult.code });
  }
  const resultsValue: unknown = fieldValue(data, 'results');
  const scanErrorsValue: unknown = fieldValue(data, 'errors');
  return baseResult('ok', {
    findings: Array.isArray(resultsValue) ? resultsValue : [],
    errors: Array.isArray(scanErrorsValue) ? scanErrorsValue : [],
    summary: validation.summary,
    semgrepPath: executable,
    outputPath,
    exitCode: execResult.code,
    scan: data,
  });
}

const USAGE: string = `Usage: node semgrep-runner.mjs --target <path> [--target <path> ...] [--config <local.yaml> ...] [--output <json>] [--allowed-root <path> ...] [--semgrep-path <exe>] [--timeout-ms <n>]
Local lab rules only. Targets and configs must be inside an allowed root (default: poc/tools/).
Exit codes: 0 = scan completed or semgrep not installed, 2 = rejected/usage, 3 = scan or output error.`;

export interface CliArgs {
  targets: string[];
  configs: string[];
  allowedRoots: string[];
  outputPath: string | null;
  semgrepPath: string | null;
  timeoutMs: number;
  help: boolean;
}

export function parseCliArgs(argv: readonly string[]): CliArgs {
  const opts: CliArgs = { targets: [], configs: [], allowedRoots: [], outputPath: null, semgrepPath: null, timeoutMs: DEFAULT_TIMEOUT_MS, help: false };
  const list: string[] = [...argv];
  while (list.length > 0) {
    const flag: string | undefined = list.shift();
    if (flag === undefined) break;
    const takeValue = (): string => {
      const value: string | undefined = list.shift();
      if (value === undefined) throw new Error(`missing value for ${flag}`);
      return value;
    };
    switch (flag) {
      case '--target': opts.targets.push(takeValue()); break;
      case '--config': opts.configs.push(takeValue()); break;
      case '--allowed-root': opts.allowedRoots.push(takeValue()); break;
      case '--output': opts.outputPath = takeValue(); break;
      case '--semgrep-path': opts.semgrepPath = takeValue(); break;
      case '--timeout-ms': {
        opts.timeoutMs = validateBoundedInt(Number(takeValue()), {
          label: '--timeout-ms', min: MIN_TIMEOUT_MS, max: MAX_TIMEOUT_MS,
          code: 'INVALID_TIMEOUT', reason: 'invalid-timeout',
        });
        break;
      }
      case '--help': case '-h': opts.help = true; break;
      default: throw new Error(`unknown argument: ${flag}`);
    }
  }
  return opts;
}

function toEnvelope(result: SemgrepRunResult): Omit<SemgrepRunResult, 'scan'> {
  return {
    status: result.status,
    findings: result.findings,
    errors: result.errors,
    summary: result.summary,
    outputPath: result.outputPath,
    semgrepPath: result.semgrepPath,
    message: result.message,
    violations: result.violations,
    exitCode: result.exitCode,
  };
}

export interface MainDeps {
  signal?: AbortSignal | null | undefined;
}

export async function main(argv: readonly string[] = process.argv.slice(2), deps: MainDeps = {}): Promise<number> {
  let cli: CliArgs;
  try {
    cli = parseCliArgs(argv);
  } catch (err) {
    const message: string = errorMessage(err);
    process.stdout.write(`${JSON.stringify({ status: 'error', message, findings: [], errors: [message] }, null, 2)}\n`);
    return 2;
  }
  if (cli.help) {
    process.stdout.write(`${USAGE}\n`);
    return 0;
  }
  const allowedRoots: string[] = cli.allowedRoots.length > 0 ? cli.allowedRoots : DEFAULT_ALLOWED_ROOTS;
  let configs: string[] = cli.configs;
  if (configs.length === 0) {
    const defaultRules: string = path.join(RUNNER_DIR, 'rules');
    if (fs.existsSync(defaultRules)) configs = [defaultRules];
  }
  const result: SemgrepRunResult = await runSemgrep({
    targets: cli.targets,
    configs,
    allowedRoots,
    outputPath: cli.outputPath,
    timeoutMs: cli.timeoutMs,
    semgrepPath: cli.semgrepPath,
    signal: deps.signal ?? null,
  });
  // On ok the scan JSON is already saved by semgrep via --output. For other
  // statuses, save the envelope when an output path was requested and allowed.
  const outputPath: string | null = cli.outputPath;
  if (result.status === 'not-installed' && outputPath !== null && outputPath !== '') {
    try {
      fs.mkdirSync(path.dirname(path.resolve(outputPath)), { recursive: true });
      fs.writeFileSync(outputPath, `${JSON.stringify(toEnvelope(result), null, 2)}\n`, 'utf8');
    } catch (err) {
      process.stderr.write(`warning: could not save output JSON: ${errorMessage(err)}\n`);
    }
  }
  process.stdout.write(`${JSON.stringify(toEnvelope(result), null, 2)}\n`);
  if (result.status === 'ok' || result.status === 'not-installed') return 0;
  if (result.status === 'rejected') return 2;
  return 3;
}

const entryArgv1: string | undefined = process.argv[1];
const entry: string | null = entryArgv1 !== undefined ? pathToFileURL(path.resolve(entryArgv1)).href : null;
if (entry !== null && import.meta.url === entry) {
  main()
    .then((code: number) => { process.exitCode = code; })
    .catch((err: unknown) => {
      const detail: string = err instanceof Error && err.stack !== undefined ? err.stack : String(err);
      process.stderr.write(`fatal: ${detail}\n`);
      process.exitCode = 3;
    });
}
