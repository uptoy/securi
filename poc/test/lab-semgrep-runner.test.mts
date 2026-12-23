import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import type { TestContext } from 'node:test';
import { fileURLToPath } from 'node:url';
import {
  MAX_TIMEOUT_MS,
  buildSemgrepArgs,
  collectGateViolations,
  isExternalConfigRef,
  isPathAllowed,
  parseCliArgs,
  parseSemgrepVersion,
  runSemgrep,
  validateSemgrepOutput,
  type RunSemgrepOptions,
  type SemgrepExecFileImpl,
  type SemgrepExecOptions,
} from '../tools/lab/semgrep-runner.mjs';

const RUNNER_PATH: string = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../tools/lab/semgrep-runner.mjs');

interface ScanLocation {
  line: number;
  column: number;
}

interface ScanExtra {
  message: string;
  severity: string;
}

interface ScanFinding {
  check_id: string;
  path: string;
  start: ScanLocation;
  end: ScanLocation;
  extra: ScanExtra;
}

interface SampleScan {
  results: ScanFinding[];
  errors: unknown[];
  paths: { scanned: string[] };
}

function sampleScan(): SampleScan {
  return {
    results: [{
      check_id: 'lab/no-eval',
      path: 'sample.php',
      start: { line: 1, column: 1 },
      end: { line: 1, column: 9 },
      extra: { message: 'avoid eval', severity: 'ERROR' },
    }],
    errors: [],
    paths: { scanned: ['sample.php'] },
  };
}

interface Sandbox {
  root: string;
  allowed: string;
  outside: string;
  targetFile: string;
  configFile: string;
  outsideFile: string;
}

function makeSandbox(t: TestContext): Sandbox {
  const root: string = fs.mkdtempSync(path.join(os.tmpdir(), 'semgrep-runner-'));
  t.after(() => { fs.rmSync(root, { recursive: true, force: true }); });
  const allowed: string = path.join(root, 'allowed');
  const outside: string = path.join(root, 'outside');
  fs.mkdirSync(allowed, { recursive: true });
  fs.mkdirSync(outside, { recursive: true });
  const targetFile: string = path.join(allowed, 'sample.php');
  fs.writeFileSync(targetFile, "<?php eval($_GET['x']);\n");
  const configFile: string = path.join(allowed, 'rules.yaml');
  fs.writeFileSync(configFile, 'rules: []\n');
  const outsideFile: string = path.join(outside, 'secret.php');
  fs.writeFileSync(outsideFile, "<?php echo 'x';\n");
  return { root, allowed, outside, targetFile, configFile, outsideFile };
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function requiredAt<T>(items: readonly T[], index: number): T {
  const value: T | undefined = items[index];
  if (value === undefined) assert.fail(`test helper: index ${String(index)} out of range`);
  return value;
}

interface ExecCall {
  file: string;
  args: string[];
  opts: SemgrepExecOptions;
}

type FakeExec = SemgrepExecFileImpl & { calls: ExecCall[] };

interface FakeExecOptions {
  exitCode?: number | undefined;
  json?: unknown;
  garbage?: boolean | undefined;
}

/** Fake executor: records calls and writes --output JSON like real semgrep. */
function fakeExec({ exitCode = 0, json = null, garbage = false }: FakeExecOptions = {}): FakeExec {
  const calls: ExecCall[] = [];
  const impl: SemgrepExecFileImpl = (file, args, opts) => {
    calls.push({ file, args, opts });
    const outputAt: number = args.indexOf('--output');
    if (outputAt >= 0) {
      const out: string | undefined = args[outputAt + 1];
      if (out === undefined) assert.fail('--output must be followed by a path');
      fs.mkdirSync(path.dirname(out), { recursive: true });
      fs.writeFileSync(out, garbage ? 'not json' : JSON.stringify(json ?? sampleScan()));
    }
    return Promise.resolve({ code: exitCode, stdout: garbage ? '' : JSON.stringify(json ?? sampleScan()), stderr: '' });
  };
  return Object.assign(impl, { calls });
}

function runOpts(sandbox: Sandbox, overrides: RunSemgrepOptions = {}): RunSemgrepOptions {
  return {
    targets: [sandbox.targetFile],
    configs: [sandbox.configFile],
    allowedRoots: [sandbox.allowed],
    findExecutable: () => '/fake/semgrep',
    execFileImpl: fakeExec(),
    ...overrides,
  };
}

// ---------- gate ----------

test('gate: path inside the allowed root is allowed, outside is not', (t) => {
  const sb = makeSandbox(t);
  assert.equal(isPathAllowed(sb.targetFile, [sb.allowed]), true);
  assert.equal(isPathAllowed(sb.allowed, [sb.allowed]), true);
  assert.equal(isPathAllowed(sb.outsideFile, [sb.allowed]), false);
});

test('gate: sibling prefix and parent traversal do not escape the root', (t) => {
  const sb = makeSandbox(t);
  const sibling: string = path.join(sb.root, 'allowed-evil');
  fs.mkdirSync(sibling);
  const evilFile: string = path.join(sibling, 'x.php');
  fs.writeFileSync(evilFile, 'x');
  assert.equal(isPathAllowed(evilFile, [sb.allowed]), false);
  assert.equal(isPathAllowed(path.join(sb.allowed, '..', 'outside', 'secret.php'), [sb.allowed]), false);
});

test('gate: symlink inside the root pointing outside is rejected', (t) => {
  const sb = makeSandbox(t);
  const link: string = path.join(sb.allowed, 'link.php');
  fs.symlinkSync(sb.outsideFile, link);
  assert.equal(isPathAllowed(link, [sb.allowed]), false);
});

test('gate violations: targets, configs, and output are all checked', (t) => {
  const sb = makeSandbox(t);
  assert.deepEqual(collectGateViolations(runOpts(sb)), []);
  const badTarget = collectGateViolations({ ...runOpts(sb), targets: [sb.outsideFile] });
  assert.match(badTarget.join(' '), /outside the allowed roots/);
  const badConfig = collectGateViolations({ ...runOpts(sb), configs: [sb.outsideFile] });
  assert.match(badConfig.join(' '), /config is outside/);
  const badOutput = collectGateViolations({ ...runOpts(sb), outputPath: path.join(sb.outside, 'out.json') });
  assert.match(badOutput.join(' '), /output path is outside/);
  const empty = collectGateViolations({ targets: [], configs: [], allowedRoots: [sb.allowed] });
  assert.equal(empty.length, 2);
});

// ---------- external config rejection ----------

test('external config references are detected', () => {
  for (const ref of ['p/owasp-top-ten', 'r/python', 'a/rules', 'https://example.com/rules.yaml', 'auto', '']) {
    assert.equal(isExternalConfigRef(ref), true, ref);
  }
  assert.equal(isExternalConfigRef('/local/rules.yaml'), false);
  assert.equal(isExternalConfigRef('rules/local.yaml'), false);
});

test('buildSemgrepArgs throws on external configs and builds offline args', () => {
  assert.throws(() => buildSemgrepArgs({ configs: ['p/security-audit'], targets: ['x'] }), /external config/);
  const args = buildSemgrepArgs({ configs: ['/lab/rules.yaml'], targets: ['/lab/sample.php'], outputPath: '/lab/out.json' });
  assert.deepEqual(args.slice(0, 6), ['scan', '--json', '--quiet', '--metrics=off', '--disable-version-check', '--config']);
  assert.ok(args.includes('/lab/rules.yaml'));
  assert.ok(args.includes('--output'));
  assert.ok(args.includes('--'));
  assert.ok(args.indexOf('/lab/sample.php') > args.indexOf('--'));
  const noOutput = buildSemgrepArgs({ configs: ['/lab/rules.yaml'], targets: ['/lab/sample.php'] });
  assert.equal(noOutput.includes('--output'), false);
});

// ---------- output validation ----------

test('validateSemgrepOutput accepts a well-formed scan and summarizes it', () => {
  const { valid, errors, summary } = validateSemgrepOutput(sampleScan());
  assert.equal(valid, true);
  assert.deepEqual(errors, []);
  assert.deepEqual(summary, { findings: 1, scanErrors: 0, scanned: 1 });
});

test('validateSemgrepOutput rejects malformed output with indexed errors', () => {
  assert.equal(validateSemgrepOutput(null).valid, false);
  assert.equal(validateSemgrepOutput([1, 2]).valid, false);
  assert.match(validateSemgrepOutput({}).errors.join(' '), /results must be an array/);
  assert.match(validateSemgrepOutput({ results: [], errors: 'x' }).errors.join(' '), /errors must be an array/);
  const bad = sampleScan();
  const badFirst = requiredAt(bad.results, 0);
  Reflect.deleteProperty(badFirst, 'check_id');
  badFirst.start.line = 0;
  const outcome = validateSemgrepOutput(bad);
  assert.equal(outcome.valid, false);
  assert.match(outcome.errors.join(' '), /results\[0\]\.check_id/);
  assert.match(outcome.errors.join(' '), /results\[0\]\.start\.line/);
});

test('parseSemgrepVersion extracts the version or returns null', () => {
  assert.equal(parseSemgrepVersion('1.92.0'), '1.92.0');
  assert.equal(parseSemgrepVersion('semgrep 1.100.0\n'), '1.100.0');
  assert.equal(parseSemgrepVersion('no version here'), null);
});

// ---------- runSemgrep with fakes ----------

test('runSemgrep: not installed is a normal result and never executes', async (t) => {
  const sb = makeSandbox(t);
  const exec = fakeExec();
  const result = await runSemgrep(runOpts(sb, { findExecutable: () => null, execFileImpl: exec }));
  assert.equal(result.status, 'not-installed');
  assert.deepEqual(result.findings, []);
  assert.equal(exec.calls.length, 0);
});

test('runSemgrep: gate rejection happens before any execution', async (t) => {
  const sb = makeSandbox(t);
  const exec = fakeExec();
  const result = await runSemgrep(runOpts(sb, { targets: [sb.outsideFile], execFileImpl: exec }));
  assert.equal(result.status, 'rejected');
  assert.equal(exec.calls.length, 0);
});

test('runSemgrep: external config is rejected before execution', async (t) => {
  const sb = makeSandbox(t);
  const exec = fakeExec();
  const result = await runSemgrep(runOpts(sb, { configs: ['p/owasp-top-ten'], execFileImpl: exec }));
  assert.equal(result.status, 'rejected');
  const message: string | null = result.message;
  if (message === null) assert.fail('expected a rejection message');
  assert.match(message, /external config/);
  assert.equal(exec.calls.length, 0);
});

test('runSemgrep: ok scan saves JSON and returns findings (exit 1 = findings)', async (t) => {
  const sb = makeSandbox(t);
  const outputPath: string = path.join(sb.allowed, 'result.json');
  const exec = fakeExec({ exitCode: 1 });
  const result = await runSemgrep(runOpts(sb, { outputPath, execFileImpl: exec }));
  assert.equal(result.status, 'ok');
  assert.equal(result.findings.length, 1);
  const firstFinding: unknown = result.findings[0];
  if (!isRecord(firstFinding)) assert.fail('expected findings[0] to be a record');
  assert.equal(firstFinding['check_id'], 'lab/no-eval');
  assert.deepEqual(result.summary, { findings: 1, scanErrors: 0, scanned: 1 });
  const saved: unknown = JSON.parse(fs.readFileSync(outputPath, 'utf8'));
  assert.deepEqual(saved, sampleScan());
  assert.equal(exec.calls.length, 1);
  const call = requiredAt(exec.calls, 0);
  assert.equal(call.opts.env['SEMGREP_SEND_METRICS'], 'off');
  assert.equal('SEMGREP_APP_TOKEN' in call.opts.env, false);
});

test('runSemgrep: stdout JSON is used when no output path is given', async (t) => {
  const sb = makeSandbox(t);
  const exec = fakeExec({ exitCode: 0 });
  const result = await runSemgrep(runOpts(sb, { execFileImpl: exec }));
  assert.equal(result.status, 'ok');
  assert.equal(result.outputPath, null);
});

test('runSemgrep: garbage output is reported as invalid-output', async (t) => {
  const sb = makeSandbox(t);
  const outputPath: string = path.join(sb.allowed, 'result.json');
  const result = await runSemgrep(runOpts(sb, { outputPath, execFileImpl: fakeExec({ garbage: true }) }));
  assert.equal(result.status, 'invalid-output');
});

test('runSemgrep: schema-invalid JSON is reported as invalid-output', async (t) => {
  const sb = makeSandbox(t);
  const bad = sampleScan();
  const badFirst = requiredAt(bad.results, 0);
  Reflect.deleteProperty(badFirst.extra, 'message');
  const result = await runSemgrep(runOpts(sb, { execFileImpl: fakeExec({ json: bad }) }));
  assert.equal(result.status, 'invalid-output');
  assert.match(result.errors.join(' '), /extra\.message/);
});

test('runSemgrep: ENOENT from the executor maps to not-installed', async (t) => {
  const sb = makeSandbox(t);
  const enoent = Object.assign(new Error('spawn ENOENT'), { code: 'ENOENT' });
  const result = await runSemgrep(runOpts(sb, {
    findExecutable: () => '/missing/semgrep',
    execFileImpl: () => Promise.reject(enoent),
  }));
  assert.equal(result.status, 'not-installed');
});

test('runSemgrep: NaN/Infinity/huge timeouts are rejected before execution', async (t) => {
  const sb = makeSandbox(t);
  for (const timeoutMs of [NaN, Infinity, -Infinity, -1, 1.5, MAX_TIMEOUT_MS + 1, Number.MAX_SAFE_INTEGER]) {
    const exec = fakeExec();
    const result = await runSemgrep(runOpts(sb, { timeoutMs, execFileImpl: exec }));
    assert.equal(result.status, 'rejected', String(timeoutMs));
    const message: string | null = result.message;
    if (message === null) assert.fail('expected a rejection message');
    assert.match(message, /timeoutMs must be an integer in 0\.\.1800000/, String(timeoutMs));
    assert.equal(exec.calls.length, 0, String(timeoutMs));
  }
});

test('runSemgrep: boundary timeouts 0 and MAX are accepted', async (t) => {
  const sb = makeSandbox(t);
  for (const timeoutMs of [0, MAX_TIMEOUT_MS]) {
    const exec = fakeExec({ exitCode: 0 });
    const result = await runSemgrep(runOpts(sb, { timeoutMs, execFileImpl: exec }));
    assert.equal(result.status, 'ok', String(timeoutMs));
    const call = requiredAt(exec.calls, 0);
    assert.equal(call.opts.timeout, timeoutMs);
  }
});

test('runSemgrep: output path outside the allowed roots is rejected', async (t) => {
  const sb = makeSandbox(t);
  const exec = fakeExec();
  const result = await runSemgrep(runOpts(sb, { outputPath: path.join(sb.outside, 'out.json'), execFileImpl: exec }));
  assert.equal(result.status, 'rejected');
  assert.equal(exec.calls.length, 0);
});

// ---------- CLI ----------

test('parseCliArgs collects repeated flags and rejects unknown ones', () => {
  const cli = parseCliArgs(['--target', 'a', '--target', 'b', '--config', 'c.yaml', '--output', 'o.json']);
  assert.deepEqual(cli.targets, ['a', 'b']);
  assert.deepEqual(cli.configs, ['c.yaml']);
  assert.equal(cli.outputPath, 'o.json');
  assert.throws(() => parseCliArgs(['--bogus']), /unknown argument/);
});

test('CLI: a target outside the default allowed root exits 2 without scanning', () => {
  const proc = spawnSync(process.execPath, [RUNNER_PATH, '--target', '/etc/hosts', '--config', '/etc/hosts'], { encoding: 'utf8' });
  assert.equal(proc.status, 2);
  const envelope: unknown = JSON.parse(proc.stdout);
  if (!isRecord(envelope)) assert.fail('CLI envelope must be an object');
  assert.equal(envelope['status'], 'rejected');
});

test('parseCliArgs: NaN/Infinity/huge timeouts are rejected', () => {
  for (const v of ['abc', 'NaN', 'Infinity', '-Infinity', '-1', '1.5', String(MAX_TIMEOUT_MS + 1), '999999999999']) {
    assert.throws(() => parseCliArgs(['--timeout-ms', v]), /--timeout-ms must be an integer in 0\.\.1800000/, v);
  }
  assert.equal(parseCliArgs(['--timeout-ms', '0']).timeoutMs, 0);
  assert.equal(parseCliArgs(['--timeout-ms', String(MAX_TIMEOUT_MS)]).timeoutMs, MAX_TIMEOUT_MS);
});

test('CLI: invalid --timeout-ms exits 2 without scanning', () => {
  for (const v of ['abc', 'Infinity', '999999999999']) {
    const proc = spawnSync(process.execPath, [RUNNER_PATH, '--target', '/etc/hosts', '--config', '/etc/hosts', '--timeout-ms', v], { encoding: 'utf8' });
    assert.equal(proc.status, 2, v);
    const envelope: unknown = JSON.parse(proc.stdout);
    if (!isRecord(envelope)) assert.fail('CLI envelope must be an object');
    assert.equal(envelope['status'], 'error', v);
    const message: unknown = envelope['message'];
    if (typeof message !== 'string') assert.fail('CLI envelope message must be a string');
    assert.match(message, /--timeout-ms must be an integer/, v);
  }
});

test('CLI: --help exits 0', () => {
  const proc = spawnSync(process.execPath, [RUNNER_PATH, '--help'], { encoding: 'utf8' });
  assert.equal(proc.status, 0);
  assert.match(proc.stdout, /semgrep-runner/);
});
