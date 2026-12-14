// Conditional testssl.sh runner: executes ONLY against loopback hosts that
// are also explicitly allow-listed.
//
// Gate: a target host runs testssl.sh only when it is a loopback host
// (127.0.0.1 / localhost / ::1, see lib/loopback-host.mjs) AND appears
// verbatim in the allow-list supplied by the caller (CLI --allow /
// options.allowedHosts). A non-loopback host is refused even when the
// allow-list names it, matching the nuclei/wapiti launch boundary (N14 H1).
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
// Shared policy: in addition to the local gate, runTestssl consults
// poc/src/policy.mjs classifyTarget (loaded dynamically so this module
// still imports standalone). Only own/lab classifications may run; a
// refused classification, a missing/unexpected policy result, or a thrown
// policy error (e.g. SECURI_OWN_HOST unset) rejects fail-closed before
// anything is spawned. The local pure gate always applies first.

import { spawn } from 'node:child_process';
import { accessSync, constants as fsConstants, readFileSync } from 'node:fs';
import { isIP } from 'node:net';
import { pathToFileURL } from 'node:url';

import { validateBoundedInt } from './lib/validate-bounded-int.mjs';
import { isLoopbackHost } from './lib/loopback-host.mjs';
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

export function normalizeHost(host) {
  if (typeof host !== 'string') return '';
  let h = host.trim().toLowerCase();
  if (h.startsWith('[') && h.endsWith(']')) h = h.slice(1, -1);
  if (h.endsWith('.')) h = h.slice(0, -1);
  return h;
}

/** True only for a plain hostname or IP literal. Rejects URLs, wildcards,
 *  whitespace, shell/argument metacharacters, and option-like values. */
export function isValidHost(host) {
  const h = normalizeHost(host);
  if (!h || h.startsWith('-') || h.includes('*')) return false;
  if (isIP(h)) return 6 === isIP(h) || 4 === isIP(h);
  return HOSTNAME_RE.test(h);
}

/**
 * Pure allow-list gate. Allowed only when the (normalized) target host is
 * a loopback host (127.0.0.1 / localhost / ::1), is present verbatim in
 * the allow-list, AND the host itself is valid. A non-loopback host is
 * denied even when allow-listed (loopback pin, §3.3 — same boundary as
 * nuclei/wapiti). Wildcard entries never match. Returns { allowed, reason }.
 */
export function evaluateGate(host, allowedHosts) {
  const target = normalizeHost(host);
  if (!isValidHost(target)) {
    return { allowed: false, reason: `invalid host: ${JSON.stringify(host)}` };
  }
  if (!isLoopbackHost(target)) {
    return { allowed: false, reason: `non-loopback host: ${target} (lab testssl runs 127.0.0.1/localhost/::1 only)` };
  }
  const list = Array.isArray(allowedHosts) ? allowedHosts.map(normalizeHost) : [];
  if (list.length === 0) {
    return { allowed: false, reason: 'allow-list is empty; refusing to run' };
  }
  if (list.includes(target)) return { allowed: true, reason: 'host is allow-listed' };
  return { allowed: false, reason: `host not in allow-list: ${target}` };
}

/** Build the testssl.sh argv array (no shell string is ever constructed). */
export function buildTestsslArgs({ host, port = DEFAULT_PORT, jsonOut }) {
  validateBoundedInt(port, {
    label: 'port', min: MIN_PORT, max: MAX_PORT,
    code: 'INVALID_PORT', reason: 'invalid-port',
  });
  const target = normalizeHost(host);
  const authority = isIP(target) === 6 ? `[${target}]:${port}` : `${target}:${port}`;
  const args = [];
  if (jsonOut) args.push('--jsonfile', jsonOut);
  args.push('--quiet', authority);
  return args;
}

/**
 * Validate parsed testssl JSON against the shape normalize/testssl.mjs
 * consumes: an array of finding records with string id/finding fields.
 * Pure; returns { ok, errors, records } (records is the input when ok).
 */
export function validateTestsslOutput(value) {
  const errors = [];
  if (!Array.isArray(value)) {
    return { ok: false, errors: ['output is not a JSON array'], records: null };
  }
  value.forEach((rec, i) => {
    if (rec === null || typeof rec !== 'object' || Array.isArray(rec)) {
      errors.push(`record ${i}: not an object`);
      return;
    }
    if (typeof rec.id !== 'string' || rec.id === '') errors.push(`record ${i}: missing string id`);
    if (typeof rec.finding !== 'string') errors.push(`record ${i}: missing string finding`);
  });
  return errors.length === 0
    ? { ok: true, errors, records: value }
    : { ok: false, errors, records: null };
}

/** Parse CLI argv (after `node`). --allow may repeat or be comma-separated. */
export function parseArgs(argv) {
  const opts = {
    host: null,
    port: DEFAULT_PORT,
    allowedHosts: [],
    timeoutMs: DEFAULT_TIMEOUT_MS,
    maxBufferBytes: DEFAULT_MAX_BUFFER_BYTES,
    binaryPath: null,
    jsonOut: null,
  };
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    const next = () => {
      if (i + 1 >= argv.length) throw new Error(`missing value for ${arg}`);
      i += 1;
      return argv[i];
    };
    if (arg === '--host') opts.host = next();
    else if (arg === '--allow') opts.allowedHosts.push(...next().split(',').map((s) => s.trim()).filter(Boolean));
    else if (arg === '--port') opts.port = Number(next());
    else if (arg === '--timeout-ms') opts.timeoutMs = Number(next());
    else if (arg === '--max-buffer-bytes') opts.maxBufferBytes = Number(next());
    else if (arg === '--binary') opts.binaryPath = next();
    else if (arg === '--json-out') opts.jsonOut = next();
    else if (arg === '--help' || arg === '-h') opts.help = true;
    else throw new Error(`unknown argument: ${arg}`);
  }
  if (!opts.help && !opts.host) throw new Error('--host is required');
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

function isExecutableFile(path) {
  try {
    accessSync(path, fsConstants.X_OK);
    return true;
  } catch {
    return false;
  }
}

/** Locate testssl.sh: explicit path, $TESTSSL_BIN, then PATH entries. */
export function locateBinary(explicitPath) {
  const candidates = [];
  if (explicitPath) candidates.push(explicitPath);
  if (process.env.TESTSSL_BIN) candidates.push(process.env.TESTSSL_BIN);
  for (const dir of (process.env.PATH ?? '').split(':')) {
    if (dir) candidates.push(`${dir}/testssl.sh`);
  }
  for (const c of candidates) {
    if (c.includes('/') && isExecutableFile(c)) return c;
  }
  return null;
}

function assertSignalLike(signal) {
  if (signal == null) return;
  if (typeof signal !== 'object' || typeof signal.aborted !== 'boolean'
    || typeof signal.addEventListener !== 'function' || typeof signal.removeEventListener !== 'function') {
    throw new TypeError('signal は AbortSignal を指定してください');
  }
}

/** Spawn without a shell; enforce timeout and output cap.
 * When `signal` is already aborted the child is never spawned and the
 * result resolves with aborted:true. Aborting mid-run kills the child. */
export function spawnTestssl({ command, args, timeoutMs, maxBufferBytes, signal }) {
  assertSignalLike(signal);
  if (signal?.aborted) {
    return Promise.resolve({ exitCode: null, stdout: '', stderr: '', timedOut: false, overflow: false, aborted: true });
  }
  return new Promise((resolve) => {
    const child = spawn(command, args, { shell: false, stdio: ['ignore', 'pipe', 'pipe'] });
    let stdout = '';
    let stderr = '';
    let overflow = false;
    let aborted = false;
    const kill = () => { try { child.kill('SIGKILL'); } catch { /* already gone */ } };
    const onAbort = () => { aborted = true; kill(); };
    signal?.addEventListener('abort', onAbort, { once: true });
    const timer = setTimeout(() => { kill(); }, timeoutMs);
    const onData = (sink) => (chunk) => {
      const text = chunk.toString();
      if (sink === 'stdout') stdout += text; else stderr += text;
      if (stdout.length + stderr.length > maxBufferBytes) { overflow = true; kill(); }
    };
    child.stdout.on('data', onData('stdout'));
    child.stderr.on('data', onData('stderr'));
    child.on('error', (err) => {
      clearTimeout(timer);
      signal?.removeEventListener('abort', onAbort);
      resolve({ exitCode: null, stdout, stderr: `${stderr}${err.message}`, timedOut: false, overflow, aborted });
    });
    child.on('close', (code, exitSignal) => {
      clearTimeout(timer);
      signal?.removeEventListener('abort', onAbort);
      resolve({ exitCode: code, stdout, stderr, timedOut: exitSignal === 'SIGKILL' && !aborted, overflow, aborted });
    });
  });
}

async function consultSharedPolicy(host, { classifyImpl = null, port = DEFAULT_PORT } = {}) {
  try {
    let classify = classifyImpl;
    if (typeof classify !== 'function') {
      const mod = await import(new URL('../../src/policy.mjs', import.meta.url).href);
      classify = mod.classifyTarget;
    }
    if (typeof classify !== 'function') {
      return { allowed: false, reason: 'shared policy unavailable (classifyTarget missing)' };
    }
    const authority = isIP(host) === 6 ? `[${host}]` : host;
    const target = classify(`https://${authority}:${port}/`);
    if (target === null || typeof target !== 'object' || typeof target.kind !== 'string') {
      return { allowed: false, reason: 'shared policy returned an unexpected result' };
    }
    if (target.kind === 'own' || target.kind === 'lab') {
      return { allowed: true, reason: 'shared policy allowed host' };
    }
    return { allowed: false, reason: `shared policy denied host: ${target.kind}` };
  } catch {
    return { allowed: false, reason: 'shared policy check failed; refusing to run' };
  }
}

/**
 * Run testssl.sh for one host behind the allow-list gate.
 * Returns one of:
 *   { status: 'rejected', host, reason }                  gate denied; nothing spawned
 *   { status: 'not-installed', host }                     binary absent; normal result
 *   { status: 'ok', host, records, raw }                  records = parsed JSON array verbatim
 *   { status: 'failed', host, reason, stderr? }           exec/parse/validation failure
 *   { status: 'aborted', host, reason: 'aborted' }        options.signal aborted; nothing spawned when pre-aborted
 * execImpl/locateImpl/classifyImpl are injectable for tests.
 */
export async function runTestssl(options) {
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
    classifyImpl = null,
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
    return { status: 'rejected', host: normalizeHost(host), reason: err.message };
  }

  const gate = evaluateGate(host, allowedHosts);
  if (!gate.allowed) return { status: 'rejected', host: normalizeHost(host), reason: gate.reason };

  const shared = await consultSharedPolicy(normalizeHost(host), { classifyImpl, port });
  if (!shared.allowed) {
    return { status: 'rejected', host: normalizeHost(host), reason: shared.reason };
  }

  try {
    throwIfAborted(signal);
  } catch {
    return { status: 'aborted', host: normalizeHost(host), reason: 'aborted' };
  }

  const command = await locateImpl(binaryPath);
  if (!command) return { status: 'not-installed', host: normalizeHost(host) };

  const args = buildTestsslArgs({ host, port, jsonOut });
  let run;
  try {
    run = await execImpl({ command, args, timeoutMs, maxBufferBytes, ...(signal != null ? { signal } : {}) });
  } catch (err) {
    if (isAbortError(err) || signal?.aborted) {
      return { status: 'aborted', host: normalizeHost(host), reason: 'aborted' };
    }
    throw err;
  }
  if (run?.aborted === true) return { status: 'aborted', host: normalizeHost(host), reason: 'aborted' };
  if (run.timedOut) return { status: 'failed', host: normalizeHost(host), reason: `timed out after ${timeoutMs} ms` };
  if (run.overflow) return { status: 'failed', host: normalizeHost(host), reason: 'output exceeded maxBufferBytes' };
  if (run.exitCode === null) {
    return { status: 'failed', host: normalizeHost(host), reason: `spawn failed: ${run.stderr}` };
  }

  let raw;
  if (jsonOut) {
    try { raw = readFileSync(jsonOut, 'utf8'); }
    catch (err) { return { status: 'failed', host: normalizeHost(host), reason: `cannot read JSON output: ${err.message}` }; }
  } else {
    raw = run.stdout ?? '';
  }

  let parsed;
  try { parsed = JSON.parse(raw); }
  catch { return { status: 'failed', host: normalizeHost(host), reason: 'testssl output is not valid JSON' }; }

  const check = validateTestsslOutput(parsed);
  if (!check.ok) {
    return { status: 'failed', host: normalizeHost(host), reason: `invalid testssl output: ${check.errors.join('; ')}` };
  }
  return { status: 'ok', host: normalizeHost(host), records: check.records, raw };
}

/** Process targets strictly one at a time (serial), preserving input order. */
export async function runSerial(targets, sharedOptions = {}) {
  const results = [];
  for (const t of targets) {
    const per = typeof t === 'string' ? { host: t } : t;
    results.push(await runTestssl({ ...sharedOptions, ...per, allowedHosts: per.allowedHosts ?? sharedOptions.allowedHosts ?? [] }));
  }
  return results;
}

// ---------------------------------------------------------------------------
// CLI
// ---------------------------------------------------------------------------

const USAGE = `Usage: node testssl-runner.mjs --host <host> --allow <host>[,<host>...] [options]
  --port <n>                default ${DEFAULT_PORT}
  --timeout-ms <n>          default ${DEFAULT_TIMEOUT_MS}
  --max-buffer-bytes <n>    default ${DEFAULT_MAX_BUFFER_BYTES}
  --binary <path>           explicit testssl.sh path (else $TESTSSL_BIN / PATH)
  --json-out <path>         where testssl.sh writes its JSON file
Exit codes: 0 ok or not-installed, 2 gate rejected, 1 failed/error.`;

async function main() {
  let opts;
  try {
    opts = parseArgs(process.argv.slice(2));
  } catch (err) {
    console.error(`${err.message}\n${USAGE}`);
    process.exitCode = 1;
    return;
  }
  if (opts.help) { console.log(USAGE); return; }
  const result = await runTestssl(opts);
  console.log(JSON.stringify(result, null, 2));
  process.exitCode = result.status === 'ok' || result.status === 'not-installed'
    ? 0
    : result.status === 'rejected' ? 2 : 1;
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  await main();
}
