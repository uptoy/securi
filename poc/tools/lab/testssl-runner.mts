// Conditional testssl.sh runner: executes ONLY against explicitly allow-listed hosts.
//
// Gate: a target host runs testssl.sh only when it appears verbatim in the
// allow-list supplied by the caller (CLI --allow / options.allowedHosts).
// Everything else is rejected before any process is spawned.
//
// Execution model (assumptions, stated explicitly):
// - Serial: targets are processed one at a time (see runSerial); never parallel.
// - Timeout: each run is killed after options.timeoutMs (default 300_000 ms).
// - Memory/output cap: stdout/stderr are capped at options.maxBufferBytes
//   (default 10 MiB); exceeding it kills the child. testssl.sh itself has no
//   portable hard RAM cap via spawn options, so operators should run it under
//   their own ulimit/cgroup if a strict RSS bound is required.
// - No shell: the command is spawned with an argv array and shell:false.
//   Host values are validated before they ever reach argv, so shell or
//   argument injection through a crafted host is rejected at the gate.
//
// Output contract: testssl.sh --jsonfile writes a JSON array of finding
// records ({id, ip, port, severity, finding, ...}). This runner returns that
// array verbatim as `records` (and `raw` text), so it can be saved as-is and
// fed to poc/src/normalize/testssl.mjs unchanged.
//
// Missing binary: when testssl.sh is not installed, runTestssl returns
// { status: 'not-installed' } and exits normally. No fallback scanner is run.
// Install steps are documented in poc/tools/lab/README.md.
//
// Reuse: when poc/src/policy.mjs exists and exports a host-allowance helper
// (isAllowedHost / assertAllowedHost / checkHostAllowed), runTestssl consults
// it in addition to the local gate. The local pure gate always applies, so
// this module also works standalone (e.g. in an isolated worktree).

import { spawn } from 'node:child_process';
import { accessSync, constants as fsConstants, readFileSync } from 'node:fs';
import { isIP } from 'node:net';
import { pathToFileURL } from 'node:url';

import { validateBoundedInt } from './lib/validate-bounded-int.mjs';
import { isAbortError, throwIfAborted } from '../../src/web-abort.mjs';

export { validateBoundedInt } from './lib/validate-bounded-int.mjs';

export const DEFAULT_TIMEOUT_MS = 300_000;
export const MIN_TIMEOUT_MS = 1;
export const MAX_TIMEOUT_MS = 1_800_000;
export const DEFAULT_MAX_BUFFER_BYTES = 10 * 1024 * 1024;
export const MIN_MAX_BUFFER_BYTES = 1;
export const MAX_MAX_BUFFER_BYTES = 64 * 1024 * 1024;
export const DEFAULT_PORT = 443;
export const MIN_PORT = 1;
export const MAX_PORT = 65535;

// ---------------------------------------------------------------------------
// Pure helpers (no side effects; unit-tested directly)
// ---------------------------------------------------------------------------

const HOSTNAME_RE =
  /^(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)(\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$/i;

export function normalizeHost(host: unknown): string {
  if (typeof host !== 'string') return '';
  let h = host.trim().toLowerCase();
  if (h.startsWith('[') && h.endsWith(']')) h = h.slice(1, -1);
  if (h.endsWith('.')) h = h.slice(0, -1);
  return h;
}

/** True only for a plain hostname or IP literal. Rejects URLs, wildcards,
 *  whitespace, shell/argument metacharacters, and option-like values. */
export function isValidHost(host: unknown): boolean {
  const h = normalizeHost(host);
  if (h === '' || h.startsWith('-') || h.includes('*')) return false;
  const ipVersion = isIP(h);
  if (ipVersion !== 0) return ipVersion === 6 || ipVersion === 4;
  return HOSTNAME_RE.test(h);
}

export interface GateResult {
  readonly allowed: boolean;
  readonly reason: string;
}

function isUnknownArray(value: unknown): value is readonly unknown[] {
  return Array.isArray(value);
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function errorMessage(err: unknown): string {
  return err instanceof Error ? err.message : String(err);
}

/**
 * Pure allow-list gate. Allowed only when the (normalized) target host is
 * present verbatim in the allow-list AND the host itself is valid.
 * Wildcard entries never match. Returns { allowed, reason }.
 */
export function evaluateGate(
  host: unknown,
  allowedHosts: readonly unknown[] | null | undefined,
): GateResult {
  const target = normalizeHost(host);
  if (!isValidHost(target)) {
    return { allowed: false, reason: `invalid host: ${JSON.stringify(host)}` };
  }
  const list: string[] = isUnknownArray(allowedHosts) ? allowedHosts.map(normalizeHost) : [];
  if (list.length === 0) {
    return { allowed: false, reason: 'allow-list is empty; refusing to run' };
  }
  if (list.includes(target)) return { allowed: true, reason: 'host is allow-listed' };
  return { allowed: false, reason: `host not in allow-list: ${target}` };
}

export interface BuildTestsslArgsOptions {
  readonly host: unknown;
  readonly port?: number;
  readonly jsonOut?: string | null;
}

/** Build the testssl.sh argv array (no shell string is ever constructed). */
export function buildTestsslArgs(options: BuildTestsslArgsOptions): string[] {
  const { host, port = DEFAULT_PORT, jsonOut } = options;
  validateBoundedInt(port, {
    label: 'port', min: MIN_PORT, max: MAX_PORT,
    code: 'INVALID_PORT', reason: 'invalid-port',
  });
  const target = normalizeHost(host);
  const authority = isIP(target) === 6 ? `[${target}]:${String(port)}` : `${target}:${String(port)}`;
  const args: string[] = [];
  if (jsonOut !== undefined && jsonOut !== null && jsonOut !== '') args.push('--jsonfile', jsonOut);
  args.push('--quiet', authority);
  return args;
}

export interface TestsslRecord {
  readonly id: string;
  readonly finding: string;
  readonly [key: string]: unknown;
}

export type ValidateTestsslOutputResult =
  | { readonly ok: true; readonly errors: string[]; readonly records: TestsslRecord[] }
  | { readonly ok: false; readonly errors: string[]; readonly records: null };

function isTestsslRecord(value: unknown): value is TestsslRecord {
  if (value === null || typeof value !== 'object' || Array.isArray(value)) return false;
  if (!('id' in value) || !('finding' in value)) return false;
  return typeof value.id === 'string' && value.id !== '' && typeof value.finding === 'string';
}

/**
 * Validate parsed testssl JSON against the shape normalize/testssl.mjs
 * consumes: an array of finding records with string id/finding fields.
 * Pure; returns { ok, errors, records } (records is the input when ok).
 */
export function validateTestsslOutput(value: unknown): ValidateTestsslOutputResult {
  const errors: string[] = [];
  if (!isUnknownArray(value)) {
    return { ok: false, errors: ['output is not a JSON array'], records: null };
  }
  const records: TestsslRecord[] = [];
  value.forEach((rec: unknown, i: number) => {
    if (rec === null || typeof rec !== 'object' || Array.isArray(rec)) {
      errors.push(`record ${String(i)}: not an object`);
      return;
    }
    const idValue: unknown = 'id' in rec ? rec.id : undefined;
    const findingValue: unknown = 'finding' in rec ? rec.finding : undefined;
    if (typeof idValue !== 'string' || idValue === '') errors.push(`record ${String(i)}: missing string id`);
    if (typeof findingValue !== 'string') errors.push(`record ${String(i)}: missing string finding`);
    if (isTestsslRecord(rec)) records.push(rec);
  });
  return errors.length === 0
    ? { ok: true, errors, records }
    : { ok: false, errors, records: null };
}

export interface ParsedArgs {
  host: string | null;
  port: number;
  allowedHosts: string[];
  timeoutMs: number;
  maxBufferBytes: number;
  binaryPath: string | null;
  jsonOut: string | null;
  help?: boolean;
}

/** Parse CLI argv (after `node`). --allow may repeat or be comma-separated. */
export function parseArgs(argv: readonly string[]): ParsedArgs {
  const opts: ParsedArgs = {
    host: null,
    port: DEFAULT_PORT,
    allowedHosts: [],
    timeoutMs: DEFAULT_TIMEOUT_MS,
    maxBufferBytes: DEFAULT_MAX_BUFFER_BYTES,
    binaryPath: null,
    jsonOut: null,
  };
  for (let i = 0; i < argv.length; i += 1) {
    const arg: string | undefined = argv[i];
    if (arg === undefined) continue;
    const next = (): string => {
      if (i + 1 >= argv.length) throw new Error(`missing value for ${arg}`);
      i += 1;
      const value: string | undefined = argv[i];
      if (value === undefined) throw new Error(`missing value for ${arg}`);
      return value;
    };
    if (arg === '--host') opts.host = next();
    else if (arg === '--allow') opts.allowedHosts.push(...next().split(',').map((s: string) => s.trim()).filter(Boolean));
    else if (arg === '--port') opts.port = Number(next());
    else if (arg === '--timeout-ms') opts.timeoutMs = Number(next());
    else if (arg === '--max-buffer-bytes') opts.maxBufferBytes = Number(next());
    else if (arg === '--binary') opts.binaryPath = next();
    else if (arg === '--json-out') opts.jsonOut = next();
    else if (arg === '--help' || arg === '-h') opts.help = true;
    else throw new Error(`unknown argument: ${arg}`);
  }
  if (opts.help !== true && (opts.host === null || opts.host === '')) throw new Error('--host is required');
  validateBoundedInt(opts.port, {
    label: '--port', min: MIN_PORT, max: MAX_PORT,
    code: 'INVALID_PORT', reason: 'invalid-port',
  });
  validateBoundedInt(opts.timeoutMs, {
    label: '--timeout-ms', min: MIN_TIMEOUT_MS, max: MAX_TIMEOUT_MS,
    code: 'INVALID_TIMEOUT', reason: 'invalid-timeout',
  });
  validateBoundedInt(opts.maxBufferBytes, {
    label: '--max-buffer-bytes', min: MIN_MAX_BUFFER_BYTES, max: MAX_MAX_BUFFER_BYTES,
    code: 'INVALID_MAX_BUFFER_BYTES', reason: 'invalid-max-buffer-bytes',
  });
  return opts;
}

// ---------------------------------------------------------------------------
// Thin process layer (the only side-effecting parts)
// ---------------------------------------------------------------------------

function isExecutableFile(path: string): boolean {
  try {
    accessSync(path, fsConstants.X_OK);
    return true;
  } catch {
    return false;
  }
}

/** Locate testssl.sh: explicit path, $TESTSSL_BIN, then PATH entries. */
export function locateBinary(explicitPath: string | null | undefined): string | null {
  const candidates: string[] = [];
  if (explicitPath !== undefined && explicitPath !== null && explicitPath !== '') candidates.push(explicitPath);
  const envBin: string | undefined = process.env['TESTSSL_BIN'];
  if (envBin !== undefined && envBin !== '') candidates.push(envBin);
  for (const dir of (process.env['PATH'] ?? '').split(':')) {
    if (dir !== '') candidates.push(`${dir}/testssl.sh`);
  }
  for (const c of candidates) {
    if (c.includes('/') && isExecutableFile(c)) return c;
  }
  return null;
}

function assertSignalLike(signal: unknown): void {
  if (signal === null || signal === undefined) return;
  if (typeof signal !== 'object') {
    throw new TypeError('signal は AbortSignal を指定してください');
  }
  if (!('aborted' in signal) || typeof signal.aborted !== 'boolean') {
    throw new TypeError('signal は AbortSignal を指定してください');
  }
  if (!('addEventListener' in signal) || typeof signal.addEventListener !== 'function') {
    throw new TypeError('signal は AbortSignal を指定してください');
  }
  if (!('removeEventListener' in signal) || typeof signal.removeEventListener !== 'function') {
    throw new TypeError('signal は AbortSignal を指定してください');
  }
}

export interface SpawnTestsslOptions {
  readonly command: string;
  readonly args: readonly string[];
  readonly timeoutMs: number;
  readonly maxBufferBytes: number;
  readonly signal?: AbortSignal | null | undefined;
}

export interface SpawnTestsslResult {
  readonly exitCode: number | null;
  readonly stdout: string;
  readonly stderr: string;
  readonly timedOut: boolean;
  readonly overflow: boolean;
  readonly aborted: boolean;
}

export type SpawnTestsslFn = (options: SpawnTestsslOptions) => Promise<SpawnTestsslResult>;

export type LocateBinaryFn = (
  explicitPath: string | null | undefined,
) => string | null | Promise<string | null>;

/** Spawn without a shell; enforce timeout and output cap.
 * When `signal` is already aborted the child is never spawned and the
 * result resolves with aborted:true. Aborting mid-run kills the child. */
export function spawnTestssl(options: SpawnTestsslOptions): Promise<SpawnTestsslResult> {
  const { command, args, timeoutMs, maxBufferBytes, signal } = options;
  const sig: AbortSignal | null = signal ?? null;
  assertSignalLike(sig);
  if (sig?.aborted === true) {
    return Promise.resolve({ exitCode: null, stdout: '', stderr: '', timedOut: false, overflow: false, aborted: true });
  }
  return new Promise<SpawnTestsslResult>((resolve) => {
    const child = spawn(command, args, { shell: false, stdio: ['ignore', 'pipe', 'pipe'] });
    let stdout = '';
    let stderr = '';
    let overflow = false;
    let aborted = false;
    const kill = (): void => { try { child.kill('SIGKILL'); } catch { /* already gone */ } };
    const onAbort = (): void => { aborted = true; kill(); };
    sig?.addEventListener('abort', onAbort, { once: true });
    const timer = setTimeout(() => { kill(); }, timeoutMs);
    const onData = (sink: 'stdout' | 'stderr') => (chunk: Buffer): void => {
      const text = chunk.toString();
      if (sink === 'stdout') stdout += text; else stderr += text;
      if (stdout.length + stderr.length > maxBufferBytes) { overflow = true; kill(); }
    };
    child.stdout.on('data', onData('stdout'));
    child.stderr.on('data', onData('stderr'));
    child.on('error', (err) => {
      clearTimeout(timer);
      sig?.removeEventListener('abort', onAbort);
      resolve({ exitCode: null, stdout, stderr: `${stderr}${err.message}`, timedOut: false, overflow, aborted });
    });
    child.on('close', (code, exitSignal) => {
      clearTimeout(timer);
      sig?.removeEventListener('abort', onAbort);
      resolve({ exitCode: code, stdout, stderr, timedOut: exitSignal === 'SIGKILL' && !aborted, overflow, aborted });
    });
  });
}

type SharedPolicyFn = (host: string, allowedHosts: readonly string[]) => unknown;

function isSharedPolicyFn(value: unknown): value is SharedPolicyFn {
  return typeof value === 'function';
}

async function consultSharedPolicy(host: string, allowedHosts: readonly string[]): Promise<boolean | null> {
  try {
    const specifier: string = new URL('../../src/policy.mjs', import.meta.url).href;
    const mod: unknown = await import(specifier);
    if (!isRecord(mod)) return null;
    const fn: unknown = mod['isAllowedHost'] ?? mod['checkHostAllowed'] ?? mod['assertAllowedHost'];
    if (!isSharedPolicyFn(fn)) return null;
    const r: unknown = fn(host, allowedHosts);
    if (r === false) return false;
    if (typeof r === 'object' && r !== null && 'allowed' in r) return Boolean(r.allowed);
    return true;
  } catch {
    return null; // shared policy absent in this context; local gate still applies
  }
}

export interface RunTestsslOptions {
  readonly host: unknown;
  readonly port?: number;
  readonly allowedHosts?: readonly string[];
  readonly binaryPath?: string | null;
  readonly jsonOut?: string | null;
  readonly timeoutMs?: number;
  readonly maxBufferBytes?: number;
  readonly execImpl?: SpawnTestsslFn;
  readonly locateImpl?: LocateBinaryFn;
  readonly signal?: AbortSignal | null;
}

export type RunTestsslResult =
  | { readonly status: 'rejected'; readonly host: string; readonly reason: string }
  | { readonly status: 'not-installed'; readonly host: string }
  | { readonly status: 'ok'; readonly host: string; readonly records: TestsslRecord[]; readonly raw: string }
  | { readonly status: 'failed'; readonly host: string; readonly reason: string }
  | { readonly status: 'aborted'; readonly host: string; readonly reason: 'aborted' };

/**
 * Run testssl.sh for one host behind the allow-list gate.
 * Returns one of:
 *   { status: 'rejected', host, reason }                  gate denied; nothing spawned
 *   { status: 'not-installed', host }                     binary absent; normal result
 *   { status: 'ok', host, records, raw }                  records = parsed JSON array verbatim
 *   { status: 'failed', host, reason, stderr? }           exec/parse/validation failure
 *   { status: 'aborted', host, reason: 'aborted' }        options.signal aborted; nothing spawned when pre-aborted
 * execImpl/locateImpl are injectable for tests.
 */
export async function runTestssl(options: RunTestsslOptions): Promise<RunTestsslResult> {
  const {
    host,
    port = DEFAULT_PORT,
    allowedHosts = [],
    binaryPath = null,
    jsonOut = null,
    timeoutMs = DEFAULT_TIMEOUT_MS,
    maxBufferBytes = DEFAULT_MAX_BUFFER_BYTES,
    execImpl = spawnTestssl,
    locateImpl = locateBinary,
    signal = null,
  } = options;

  try {
    assertSignalLike(signal);
    validateBoundedInt(timeoutMs, {
      label: 'timeoutMs', min: MIN_TIMEOUT_MS, max: MAX_TIMEOUT_MS,
      code: 'INVALID_TIMEOUT', reason: 'invalid-timeout',
    });
    validateBoundedInt(maxBufferBytes, {
      label: 'maxBufferBytes', min: MIN_MAX_BUFFER_BYTES, max: MAX_MAX_BUFFER_BYTES,
      code: 'INVALID_MAX_BUFFER_BYTES', reason: 'invalid-max-buffer-bytes',
    });
    validateBoundedInt(port, {
      label: 'port', min: MIN_PORT, max: MAX_PORT,
      code: 'INVALID_PORT', reason: 'invalid-port',
    });
  } catch (err) {
    return { status: 'rejected', host: normalizeHost(host), reason: errorMessage(err) };
  }

  const gate = evaluateGate(host, allowedHosts);
  if (!gate.allowed) return { status: 'rejected', host: normalizeHost(host), reason: gate.reason };

  const shared = await consultSharedPolicy(normalizeHost(host), allowedHosts);
  if (shared === false) {
    return { status: 'rejected', host: normalizeHost(host), reason: 'shared policy denied host' };
  }

  try {
    throwIfAborted(signal);
  } catch {
    return { status: 'aborted', host: normalizeHost(host), reason: 'aborted' };
  }

  const command = await locateImpl(binaryPath);
  if (command === null) return { status: 'not-installed', host: normalizeHost(host) };

  const args = buildTestsslArgs({ host, port, jsonOut });
  let run: SpawnTestsslResult;
  try {
    const request: SpawnTestsslOptions = {
      command, args, timeoutMs, maxBufferBytes,
      ...(signal !== null ? { signal } : {}),
    };
    run = await execImpl(request);
  } catch (err) {
    if (isAbortError(err) || signal?.aborted === true) {
      return { status: 'aborted', host: normalizeHost(host), reason: 'aborted' };
    }
    throw err;
  }
  if (run.aborted) return { status: 'aborted', host: normalizeHost(host), reason: 'aborted' };
  if (run.timedOut) return { status: 'failed', host: normalizeHost(host), reason: `timed out after ${String(timeoutMs)} ms` };
  if (run.overflow) return { status: 'failed', host: normalizeHost(host), reason: 'output exceeded maxBufferBytes' };
  if (run.exitCode === null) {
    return { status: 'failed', host: normalizeHost(host), reason: `spawn failed: ${run.stderr}` };
  }

  let raw: string;
  if (typeof jsonOut === 'string' && jsonOut !== '') {
    try { raw = readFileSync(jsonOut, 'utf8'); }
    catch (err) { return { status: 'failed', host: normalizeHost(host), reason: `cannot read JSON output: ${errorMessage(err)}` }; }
  } else {
    raw = run.stdout;
  }

  let parsed: unknown;
  try { parsed = JSON.parse(raw); }
  catch { return { status: 'failed', host: normalizeHost(host), reason: 'testssl output is not valid JSON' }; }

  const check = validateTestsslOutput(parsed);
  if (!check.ok) {
    return { status: 'failed', host: normalizeHost(host), reason: `invalid testssl output: ${check.errors.join('; ')}` };
  }
  return { status: 'ok', host: normalizeHost(host), records: check.records, raw };
}

/** Process targets strictly one at a time (serial), preserving input order. */
export async function runSerial(
  targets: readonly (string | RunTestsslOptions)[],
  sharedOptions: Omit<RunTestsslOptions, 'host'> = {},
): Promise<RunTestsslResult[]> {
  const results: RunTestsslResult[] = [];
  for (const t of targets) {
    const per: RunTestsslOptions = typeof t === 'string' ? { host: t } : t;
    const request: RunTestsslOptions = {
      ...sharedOptions, ...per,
      allowedHosts: per.allowedHosts ?? sharedOptions.allowedHosts ?? [],
    };
    results.push(await runTestssl(request));
  }
  return results;
}

// ---------------------------------------------------------------------------
// CLI
// ---------------------------------------------------------------------------

const USAGE = `Usage: node testssl-runner.mjs --host <host> --allow <host>[,<host>...] [options]
  --port <n>                default ${String(DEFAULT_PORT)}
  --timeout-ms <n>          default ${String(DEFAULT_TIMEOUT_MS)}
  --max-buffer-bytes <n>    default ${String(DEFAULT_MAX_BUFFER_BYTES)}
  --binary <path>           explicit testssl.sh path (else $TESTSSL_BIN / PATH)
  --json-out <path>         where testssl.sh writes its JSON file
Exit codes: 0 ok or not-installed, 2 gate rejected, 1 failed/error.`;

async function main(): Promise<void> {
  let opts: ParsedArgs;
  try {
    opts = parseArgs(process.argv.slice(2));
  } catch (err) {
    console.error(`${errorMessage(err)}\n${USAGE}`);
    process.exitCode = 1;
    return;
  }
  if (opts.help === true) { console.log(USAGE); return; }
  const result: RunTestsslResult = await runTestssl(opts);
  console.log(JSON.stringify(result, null, 2));
  process.exitCode = result.status === 'ok' || result.status === 'not-installed'
    ? 0
    : result.status === 'rejected' ? 2 : 1;
}

const entryPoint: string | undefined = process.argv[1];
if (entryPoint !== undefined && entryPoint !== '' && import.meta.url === pathToFileURL(entryPoint).href) {
  await main();
}
