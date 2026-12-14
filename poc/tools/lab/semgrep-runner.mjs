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

export const RUNNER_DIR = path.dirname(fileURLToPath(import.meta.url));
// Runner lives in poc/tools/lab/, so the default allowed root is poc/tools/.
export const DEFAULT_ALLOWED_ROOTS = [path.resolve(RUNNER_DIR, '..')];
export const DEFAULT_TIMEOUT_MS = 120_000;
export const MIN_TIMEOUT_MS = 0;
export const MAX_TIMEOUT_MS = 1_800_000;
const EXIT_CODES_OK = new Set([0, 1]); // 0: no findings, 1: findings (scan completed)

/** Resolve symlinks for the existing prefix of a path (lexical for the rest). */
export function canonicalize(input) {
  const abs = path.resolve(String(input));
  const rest = [];
  let current = abs;
  for (;;) {
    try {
      const real = fs.realpathSync(current);
      return rest.length ? path.join(real, ...rest.reverse()) : real;
    } catch {
      const parent = path.dirname(current);
      if (parent === current) return abs;
      rest.push(path.basename(current));
      current = parent;
    }
  }
}

export function isInsideDir(candidate, parent) {
  const rel = path.relative(parent, candidate);
  return rel === '' || (rel !== '..' && !rel.startsWith(`..${path.sep}`) && !path.isAbsolute(rel));
}

export function isPathAllowed(candidate, allowedRoots) {
  const target = canonicalize(candidate);
  return allowedRoots.some((root) => isInsideDir(target, canonicalize(root)));
}

/** True for registry shorthands (p/..., r/..., a/...), URLs, and `auto`. */
export function isExternalConfigRef(ref) {
  if (typeof ref !== 'string' || ref.trim() === '') return true;
  const value = ref.trim();
  return /^[a-z][a-z0-9+.-]*:\/\//i.test(value)
    || value.startsWith('//')
    || /^[pra]\//.test(value)
    || value === 'auto';
}

function asArray(value) {
  if (value == null) return [];
  return Array.isArray(value) ? value : [value];
}

/**
 * Gate check (pure apart from path canonicalization).
 * Returns human-readable violation strings; empty array means allowed.
 */
export function collectGateViolations({ targets = [], configs = [], outputPath = null, allowedRoots = DEFAULT_ALLOWED_ROOTS } = {}) {
  const violations = [];
  const targetList = asArray(targets);
  const configList = asArray(configs);
  if (targetList.length === 0) violations.push('at least one target path is required');
  if (configList.length === 0) violations.push('at least one local config path is required');
  for (const target of targetList) {
    if (!isPathAllowed(target, allowedRoots)) {
      violations.push(`target is outside the allowed roots: ${target}`);
    }
  }
  for (const config of configList) {
    if (isExternalConfigRef(config)) {
      violations.push(`external config references are not allowed (local rules only): ${config}`);
    } else if (!isPathAllowed(config, allowedRoots)) {
      violations.push(`config is outside the allowed roots: ${config}`);
    }
  }
  if (outputPath != null && !isPathAllowed(outputPath, allowedRoots)) {
    violations.push(`output path is outside the allowed roots: ${outputPath}`);
  }
  return violations;
}

/**
 * Build the semgrep argument vector. No shell is involved anywhere, and
 * external ruleset references are rejected before an argument is produced.
 */
export function buildSemgrepArgs({ configs = [], targets = [], outputPath = null } = {}) {
  const configList = asArray(configs);
  const targetList = asArray(targets);
  for (const config of configList) {
    if (isExternalConfigRef(config)) {
      throw new Error(`external config reference is not allowed: ${config}`);
    }
  }
  const args = ['scan', '--json', '--quiet', '--metrics=off', '--disable-version-check'];
  for (const config of configList) args.push('--config', String(config));
  if (outputPath != null) args.push('--output', String(outputPath));
  args.push('--', ...targetList.map(String));
  return args;
}

/** Validate the shape of semgrep's JSON output. Pure function. */
export function validateSemgrepOutput(data) {
  const errors = [];
  if (data == null || typeof data !== 'object' || Array.isArray(data)) {
    return { valid: false, errors: ['output must be a JSON object'], summary: { findings: 0, scanErrors: 0, scanned: null } };
  }
  if (!Array.isArray(data.results)) errors.push('results must be an array');
  if (data.errors !== undefined && !Array.isArray(data.errors)) errors.push('errors must be an array when present');
  const results = Array.isArray(data.results) ? data.results : [];
  results.forEach((result, index) => {
    const at = `results[${index}]`;
    if (result == null || typeof result !== 'object') { errors.push(`${at} must be an object`); return; }
    if (typeof result.check_id !== 'string' || result.check_id === '') errors.push(`${at}.check_id must be a non-empty string`);
    if (typeof result.path !== 'string' || result.path === '') errors.push(`${at}.path must be a non-empty string`);
    if (!Number.isFinite(result.start?.line) || result.start.line < 1) errors.push(`${at}.start.line must be a number >= 1`);
    if (!Number.isFinite(result.end?.line) || result.end.line < 1) errors.push(`${at}.end.line must be a number >= 1`);
    if (typeof result.extra?.message !== 'string') errors.push(`${at}.extra.message must be a string`);
  });
  return {
    valid: errors.length === 0,
    errors,
    summary: {
      findings: results.length,
      scanErrors: Array.isArray(data.errors) ? data.errors.length : 0,
      scanned: Array.isArray(data.paths?.scanned) ? data.paths.scanned.length : null,
    },
  };
}

export function parseSemgrepVersion(text) {
  const match = /(\d+\.\d+\.\d+)/.exec(String(text ?? ''));
  return match ? match[1] : null;
}

/** Locate an executable named `semgrep` on PATH. Returns null when absent. */
export function findSemgrepExecutable({ pathEnv = process.env.PATH ?? '', name = 'semgrep' } = {}) {
  for (const dir of String(pathEnv).split(path.delimiter)) {
    if (!dir) continue;
    const candidate = path.join(dir, name);
    try {
      fs.accessSync(candidate, fs.constants.X_OK);
      if (fs.statSync(candidate).isFile()) return candidate;
    } catch { /* keep searching */ }
  }
  return null;
}

/** execFile without a shell. Numeric exit codes resolve; spawn failures reject. */
export function execFileAsync(file, args, opts = {}) {
  return new Promise((resolve, reject) => {
    execFile(file, args, { ...opts, shell: false }, (err, stdout, stderr) => {
      const out = String(stdout ?? '');
      const errText = String(stderr ?? '');
      if (!err) { resolve({ code: 0, stdout: out, stderr: errText }); return; }
      if (typeof err.code === 'number') resolve({ code: err.code, stdout: out, stderr: errText });
      else reject(err);
    });
  });
}

function assertSignalLike(signal) {
  if (signal == null) return;
  if (typeof signal !== 'object' || typeof signal.aborted !== 'boolean'
    || typeof signal.addEventListener !== 'function' || typeof signal.removeEventListener !== 'function') {
    throw new TypeError('signal は AbortSignal を指定してください');
  }
}

function isAbortedRun(signal, err) {
  return signal?.aborted === true || isAbortError(err);
}

function baseResult(status, extras = {}) {
  return { status, findings: [], errors: [], summary: null, outputPath: null, semgrepPath: null, message: null, ...extras };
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
} = {}) {
  try {
    assertSignalLike(signal);
    validateBoundedInt(timeoutMs, {
      label: 'timeoutMs', min: MIN_TIMEOUT_MS, max: MAX_TIMEOUT_MS,
      code: 'INVALID_TIMEOUT', reason: 'invalid-timeout',
    });
  } catch (err) {
    return baseResult('rejected', { message: err.message, violations: [err.message], outputPath });
  }
  const targetList = asArray(targets);
  const configList = asArray(configs);
  const violations = collectGateViolations({ targets: targetList, configs: configList, outputPath, allowedRoots });
  if (violations.length > 0) {
    return baseResult('rejected', { message: violations.join('; '), violations, outputPath });
  }
  if (signal?.aborted) {
    return baseResult('aborted', { message: 'aborted', outputPath });
  }

  let executable = semgrepPath;
  if (!executable) {
    try { executable = findExecutable(); } catch { executable = null; }
  }
  if (!executable) {
    // Not installed is a normal outcome for this lab runner. No fallback scan.
    return baseResult('not-installed', { message: 'semgrep executable was not found on PATH', outputPath });
  }

  let args;
  try {
    args = buildSemgrepArgs({
      configs: configList.map((c) => canonicalize(c)),
      targets: targetList.map((t) => canonicalize(t)),
      outputPath: outputPath == null ? null : canonicalize(outputPath),
    });
  } catch (err) {
    return baseResult('rejected', { message: err.message, violations: [err.message], semgrepPath: executable, outputPath });
  }

  const childEnv = { ...env, SEMGREP_SEND_METRICS: 'off', NO_COLOR: env.NO_COLOR ?? '1' };
  delete childEnv.SEMGREP_APP_TOKEN; // no registry access from the lab runner

  let execResult;
  try {
    execResult = await execFileImpl(executable, args, { shell: false, timeout: timeoutMs, maxBuffer: 16 * 1024 * 1024, env: childEnv, windowsHide: true, ...(signal != null ? { signal } : {}) });
  } catch (err) {
    if (isAbortedRun(signal, err)) {
      return baseResult('aborted', { message: 'aborted', semgrepPath: executable, outputPath });
    }
    if (err && err.code === 'ENOENT') {
      return baseResult('not-installed', { message: `semgrep executable is not runnable: ${executable}`, semgrepPath: executable, outputPath });
    }
    return baseResult('error', { message: `failed to execute semgrep: ${err?.message ?? String(err)}`, semgrepPath: executable, outputPath });
  }

  const stderrSnippet = String(execResult.stderr ?? '').trim().slice(0, 500);
  let raw;
  if (outputPath != null) {
    try {
      raw = fs.readFileSync(canonicalize(outputPath), 'utf8');
    } catch {
      return baseResult('error', { message: `semgrep did not create the output file (exit ${execResult.code})${stderrSnippet ? `: ${stderrSnippet}` : ''}`, semgrepPath: executable, outputPath, exitCode: execResult.code });
    }
  } else {
    raw = String(execResult.stdout ?? '');
  }
  if (!EXIT_CODES_OK.has(execResult.code) && raw.trim() === '') {
    return baseResult('error', { message: `semgrep failed with exit ${execResult.code}${stderrSnippet ? `: ${stderrSnippet}` : ''}`, semgrepPath: executable, outputPath, exitCode: execResult.code });
  }

  let data;
  try {
    data = JSON.parse(raw);
  } catch {
    return baseResult('invalid-output', { message: 'semgrep output is not valid JSON', errors: ['output is not valid JSON'], semgrepPath: executable, outputPath, exitCode: execResult.code });
  }
  const validation = validateSemgrepOutput(data);
  if (!validation.valid) {
    return baseResult('invalid-output', { message: 'semgrep output failed validation', errors: validation.errors, summary: validation.summary, semgrepPath: executable, outputPath, exitCode: execResult.code });
  }
  return baseResult('ok', {
    findings: data.results,
    errors: Array.isArray(data.errors) ? data.errors : [],
    summary: validation.summary,
    semgrepPath: executable,
    outputPath,
    exitCode: execResult.code,
    scan: data,
  });
}

const USAGE = `Usage: node semgrep-runner.mjs --target <path> [--target <path> ...] [--config <local.yaml> ...] [--output <json>] [--allowed-root <path> ...] [--semgrep-path <exe>] [--timeout-ms <n>]
Local lab rules only. Targets and configs must be inside an allowed root (default: poc/tools/).
Exit codes: 0 = scan completed or semgrep not installed, 2 = rejected/usage, 3 = scan or output error.`;

export function parseCliArgs(argv) {
  const opts = { targets: [], configs: [], allowedRoots: [], outputPath: null, semgrepPath: null, timeoutMs: DEFAULT_TIMEOUT_MS, help: false };
  const list = [...argv];
  while (list.length > 0) {
    const flag = list.shift();
    const takeValue = () => {
      if (list.length === 0) throw new Error(`missing value for ${flag}`);
      return list.shift();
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

function toEnvelope(result) {
  const envelope = { ...result };
  delete envelope.scan;
  return envelope;
}

export async function main(argv = process.argv.slice(2), deps = {}) {
  let cli;
  try {
    cli = parseCliArgs(argv);
  } catch (err) {
    process.stdout.write(`${JSON.stringify({ status: 'error', message: err.message, findings: [], errors: [err.message] }, null, 2)}\n`);
    return 2;
  }
  if (cli.help) {
    process.stdout.write(`${USAGE}\n`);
    return 0;
  }
  const allowedRoots = cli.allowedRoots.length ? cli.allowedRoots : DEFAULT_ALLOWED_ROOTS;
  let configs = cli.configs;
  if (configs.length === 0) {
    const defaultRules = path.join(RUNNER_DIR, 'rules');
    if (fs.existsSync(defaultRules)) configs = [defaultRules];
  }
  const result = await runSemgrep({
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
  if (result.status === 'not-installed' && cli.outputPath) {
    try {
      fs.mkdirSync(path.dirname(path.resolve(cli.outputPath)), { recursive: true });
      fs.writeFileSync(cli.outputPath, `${JSON.stringify(toEnvelope(result), null, 2)}\n`, 'utf8');
    } catch (err) {
      process.stderr.write(`warning: could not save output JSON: ${err.message}\n`);
    }
  }
  process.stdout.write(`${JSON.stringify(toEnvelope(result), null, 2)}\n`);
  if (result.status === 'ok' || result.status === 'not-installed') return 0;
  if (result.status === 'rejected') return 2;
  return 3;
}

const entry = process.argv[1] ? pathToFileURL(path.resolve(process.argv[1])).href : null;
if (entry && import.meta.url === entry) {
  main()
    .then((code) => { process.exitCode = code; })
    .catch((err) => {
      process.stderr.write(`fatal: ${err?.stack ?? String(err)}\n`);
      process.exitCode = 3;
    });
}
