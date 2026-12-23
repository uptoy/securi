#!/usr/bin/env node
// Quality metrics collection (Q01 §3.3/§4 ratchet): measures the numbers
// that tools/check-quality-ratchet.mjs gates on, and prints them as JSON.
// One fast pass (target <60s): a single ESLint JSON run partitioned by
// scope, tsc --noEmit error count, ts-drift summary counts, depcruise
// JSON violations, an unsafe-operation grep-style proxy over
// src+bin+tools, and per-area LOC. `--with-tests` additionally runs
// `npm test` and parses TAP totals (slow; nightly only — PR CI runs this
// script without the flag and check-quality-ratchet.mjs skips test.*
// metrics when they are absent).
//
// Usage: node tools/quality-metrics.mjs [--with-tests]
// Exit codes: 0 measured OK, 2 measurement failure (nothing partial is
// printed on stdout; the failure is never swallowed as zero).
//
// Direction per metric: "lower-better" must never increase past the
// baseline, "higher-better" must never decrease, "info" (LOC) is
// reported for drift visibility and never gates.
import { spawnSync, type SpawnSyncReturns } from 'node:child_process';
import { existsSync, readFileSync, readdirSync } from 'node:fs';
import { dirname, join, relative, resolve, sep } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
type Direction = 'lower-better' | 'higher-better' | 'info';
const LOWER: Direction = 'lower-better';
const HIGHER: Direction = 'higher-better';
const INFO: Direction = 'info';

export interface Metric {
  name: string;
  value: number;
  direction: Direction;
  measuredAt: string;
}

export interface QualityReport {
  measuredAt: string;
  metrics: Metric[];
}

type AddMetric = (name: string, value: number, direction: Direction) => void;

interface CliOptions {
  withTests: boolean;
  help: boolean;
}

class MeasurementError extends Error {}

function fail(message: string): never {
  throw new MeasurementError(message);
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function isUnknownArray(value: unknown): value is readonly unknown[] {
  return Array.isArray(value);
}

function errorMessage(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

function parseArgs(argv: readonly string[]): CliOptions {
  const opts: CliOptions = { withTests: false, help: false };
  for (const arg of argv) {
    if (arg === '--with-tests') opts.withTests = true;
    else if (arg === '-h' || arg === '--help') opts.help = true;
    else fail(`unknown argument: ${arg}`);
  }
  return opts;
}

const USAGE = `Usage: node tools/quality-metrics.mjs [--with-tests]

Prints {"measuredAt": ..., "metrics": [{"name","value","direction","measuredAt"}...]} as JSON.
Fast subset (default): ESLint per-scope counts from one run, typecheck
error count, ts-drift pairs/diffs/orphans, depcruise violations,
unsafe-operation proxy counts (src+bin+tools), per-area LOC.
--with-tests also runs npm test and adds test.tests/pass/fail/skipped.
Exit: 0 measured, 2 measurement failure.`;

// --- shared helpers -------------------------------------------------------

function runProcess(command: string, args: readonly string[], what: string): SpawnSyncReturns<string> {
  const result = spawnSync(command, args, {
    cwd: root,
    encoding: 'utf8',
    maxBuffer: 64 * 1024 * 1024,
  });
  if (result.error !== undefined) fail(`${what}: failed to spawn (${result.error.message})`);
  return result;
}

function runNodeScript(scriptAbsPath: string, args: readonly string[], what: string): SpawnSyncReturns<string> {
  if (!existsSync(scriptAbsPath)) fail(`${what}: tool not found at ${scriptAbsPath}`);
  return runProcess(process.execPath, [scriptAbsPath, ...args], what);
}

function countMatches(regex: RegExp, text: string): number {
  return [...text.matchAll(regex)].length;
}

function listFiles(dirAbs: string, extensions: readonly string[]): string[] {
  const found: string[] = [];
  const walk = (dir: string): void => {
    let entries;
    try {
      entries = readdirSync(dir, { withFileTypes: true });
    } catch {
      return;
    }
    entries.sort((a, b) => a.name.localeCompare(b.name));
    for (const entry of entries) {
      if (entry.name === 'node_modules' || entry.name === '.git') continue;
      const full = join(dir, entry.name);
      if (entry.isDirectory()) walk(full);
      else if (entry.isFile() && extensions.some((ext) => entry.name.endsWith(ext))) found.push(full);
    }
  };
  walk(dirAbs);
  return found.sort();
}

function countLines(text: string): number {
  if (text.length === 0) return 0;
  const parts = text.split('\n');
  const last: string | undefined = parts[parts.length - 1];
  return last === '' ? parts.length - 1 : parts.length;
}

function toPosix(rel: string): string {
  return rel.split(sep).join('/');
}

// --- ESLint (one run, partitioned by scope) --------------------------------
// Same globs as the `lint` npm script. ESLint exits 1 when problems are
// found; parseable JSON is a successful measurement either way. Only an
// unparseable report (fatal run, exit 2 class) is a measurement failure.

const ESLINT_GLOBS: readonly string[] = [
  'src/**/*.mts',
  'bin/**/*.mts',
  'tools/**/*.mts',
  'test/**/*.mts',
  'deploy/**/*.mts',
  'eslint.config.mts',
  'eslint.config.mjs',
  '.dependency-cruiser.mts',
  '.dependency-cruiser.mjs',
];

type EslintBucket = 'src' | 'binTools' | 'test' | 'deploy';
const ESLINT_BUCKETS: readonly EslintBucket[] = ['src', 'binTools', 'test', 'deploy'];

interface ScopeCounts {
  errors: number;
  warnings: number;
}

type EslintBuckets = Record<EslintBucket, ScopeCounts>;

function eslintBucket(relPosix: string): EslintBucket | null {
  if (relPosix.startsWith('src/')) return 'src';
  if (relPosix.startsWith('bin/') || relPosix.startsWith('tools/')) return 'binTools';
  if (relPosix.startsWith('test/')) return 'test';
  if (relPosix.startsWith('deploy/')) return 'deploy';
  // Root config files are linted with the bin/tools JS block.
  if (relPosix === 'eslint.config.mjs' || relPosix === 'eslint.config.mts'
    || relPosix === '.dependency-cruiser.mjs' || relPosix === '.dependency-cruiser.mts') return 'binTools';
  return null;
}

function bucketState(buckets: EslintBuckets, bucket: EslintBucket): ScopeCounts {
  switch (bucket) {
    case 'src': return buckets.src;
    case 'binTools': return buckets.binTools;
    case 'test': return buckets.test;
    case 'deploy': return buckets.deploy;
  }
}

function eslintCount(value: unknown, field: string): number {
  if (value === undefined) return 0;
  if (typeof value !== 'number' || !Number.isFinite(value)) fail(`eslint: ${field} is not numeric`);
  return value;
}

function measureEslint(add: AddMetric): void {
  const eslintBin = join(root, 'node_modules/eslint/bin/eslint.js');
  if (!existsSync(eslintBin)) fail(`eslint: tool not found at ${eslintBin}`);
  // Node 22 では src/web-consent.mts の構文解析が既定スタックであふれることがあるため広げる。
  const result = runProcess(process.execPath, ['--stack-size=4000', eslintBin, ...ESLINT_GLOBS, '--format', 'json'], 'eslint');
  let report: unknown;
  try {
    report = JSON.parse(result.stdout);
  } catch {
    fail(`eslint: could not parse JSON report (exit ${String(result.status)}): ${result.stderr.slice(0, 500)}`);
  }
  if (!isUnknownArray(report)) fail('eslint: JSON report is not an array');
  const buckets: EslintBuckets = {
    src: { errors: 0, warnings: 0 },
    binTools: { errors: 0, warnings: 0 },
    test: { errors: 0, warnings: 0 },
    deploy: { errors: 0, warnings: 0 },
  };
  for (const file of report) {
    if (!isRecord(file)) fail('eslint: JSON report entry is not an object');
    const filePath: unknown = file['filePath'];
    if (typeof filePath !== 'string') fail('eslint: JSON report entry has no filePath string');
    const rel = toPosix(relative(root, filePath));
    const bucket = eslintBucket(rel);
    if (bucket === null) fail(`eslint: unexpected file outside known scopes: ${rel}`);
    const counts = bucketState(buckets, bucket);
    counts.errors += eslintCount(file['errorCount'], 'errorCount');
    counts.warnings += eslintCount(file['warningCount'], 'warningCount');
  }
  for (const bucket of ESLINT_BUCKETS) {
    const counts = bucketState(buckets, bucket);
    add(`eslint.${bucket}.errors`, counts.errors, LOWER);
    add(`eslint.${bucket}.warnings`, counts.warnings, LOWER);
  }
}

// --- typecheck ---------------------------------------------------------------

function measureTypecheck(add: AddMetric): void {
  const tscBin = join(root, 'node_modules/typescript/bin/tsc');
  const result = runNodeScript(
    tscBin,
    ['--noEmit', '-p', 'tsconfig.json', '--pretty', 'false'],
    'typecheck',
  );
  const output = `${result.stdout}\n${result.stderr}`;
  const errors = countMatches(/error TS\d+/g, output);
  if (result.status !== 0 && errors === 0) {
    fail(`typecheck: tsc exited ${String(result.status)} with no "error TS" lines: ${output.slice(0, 500)}`);
  }
  add('typecheck.errors', errors, LOWER);
}

// --- ts-drift -----------------------------------------------------------------
// Invokes bin/check-ts-drift.mjs and parses its summary line:
//   ts-drift: checked N pair(s), D diff(s), O orphan(s)
// Exit 1 (drift found) is still a measurement — the counts carry it.
// Exit 2 (build failed) means nothing was compared: measurement failure.

function measureDrift(add: AddMetric): void {
  const driftScript = join(root, 'bin/check-ts-drift.mjs');
  const result = runNodeScript(driftScript, [], 'ts-drift');
  const output = `${result.stdout}\n${result.stderr}`;
  if (result.status === 2) {
    fail(`ts-drift: build failed, comparison skipped (exit 2): ${output.slice(0, 500)}`);
  }
  const match = /ts-drift: checked (\d+) pair\(s\), (\d+) diff\(s\), (\d+) orphan\(s\)/.exec(output);
  if (match === null) {
    fail(`ts-drift: could not parse summary line (exit ${String(result.status)}): ${output.slice(0, 500)}`);
  }
  const pairs: string | undefined = match[1];
  const diffs: string | undefined = match[2];
  const orphans: string | undefined = match[3];
  if (pairs === undefined || diffs === undefined || orphans === undefined) {
    fail(`ts-drift: could not parse summary line (exit ${String(result.status)}): ${output.slice(0, 500)}`);
  }
  add('drift.pairs', Number.parseInt(pairs, 10), HIGHER);
  add('drift.diffs', Number.parseInt(diffs, 10), LOWER);
  add('drift.orphans', Number.parseInt(orphans, 10), LOWER);
}

// --- depcruise ------------------------------------------------------------------
// Invokes depcruise with the JSON reporter and reads summary counts.
// Exit code is nonzero when error-severity violations exist, but the
// JSON report is still complete — parseable JSON with a numeric summary
// is a successful measurement; anything else fails closed (exit 2).

function measureDepcruise(add: AddMetric): void {
  const depcruiseBin = join(root, 'node_modules/dependency-cruiser/bin/dependency-cruiser.mjs');
  const result = runNodeScript(
    depcruiseBin,
    ['--config', '.dependency-cruiser.mjs', '--output-type', 'json', 'src', 'bin'],
    'depcruise',
  );
  let report: unknown;
  try {
    report = JSON.parse(result.stdout);
  } catch {
    fail(`depcruise: could not parse JSON report (exit ${String(result.status)}): ${result.stderr.slice(0, 500)}`);
  }
  const summaryValue: unknown = isRecord(report) ? report['summary'] : undefined;
  if (!isRecord(summaryValue)) fail('depcruise: JSON report has no summary object');
  const violationsValue: unknown = summaryValue['violations'];
  const listed: number | null = isUnknownArray(violationsValue) ? violationsValue.length : null;
  const errors: unknown = summaryValue['error'];
  const warnings: unknown = summaryValue['warn'];
  if (typeof errors !== 'number' || !Number.isFinite(errors) || typeof warnings !== 'number' || !Number.isFinite(warnings)) {
    fail('depcruise: summary error/warn counts are not numeric');
  }
  const total = listed ?? errors + warnings;
  add('depcruise.violations', total, LOWER);
  add('depcruise.errors', errors, LOWER);
  add('depcruise.warnings', warnings, LOWER);
}

type ScannerState = 'code' | 'lineComment' | 'blockComment' | 'single' | 'double' | 'template';

// --- unsafe-operation proxy ------------------------------------------------------
// Grep-style scan of src+bin+tools (.mts/.mjs) for escape-hatch patterns:
// `as any`, `: any`, `@ts-ignore`, `@ts-nocheck`, `eslint-disable`.
// Code patterns are matched on comment-stripped, string-stripped text so
// prose like "): any missing" in a comment cannot false-positive.
// Directive patterns only count when they lead a comment (the
// conventional `// @ts-ignore` / `/* eslint-disable */` form), so prose
// that merely mentions a directive cannot false-positive.
// `@ts-expect-error` is
// deliberately NOT counted: it is the sanctioned mechanism with a
// required description (and the whole of type-tests/ uses it — that tree
// is outside the scanned areas by design). Template-literal ${}
// interiors and regex literals are treated as opaque text, so this is a
// proxy ratchet that complements (never replaces) typed lint.

function splitCodeAndComments(text: string): { code: string; comments: string } {
  let code = '';
  let comments = '';
  let state: ScannerState = 'code';
  let i = 0;
  while (i < text.length) {
    const ch: string = text[i] ?? '';
    const next: string = text[i + 1] ?? '';
    if (state === 'code') {
      if (ch === '/' && next === '/') { state = 'lineComment'; comments += '//'; code += ' '; i += 2; continue; }
      if (ch === '/' && next === '*') { state = 'blockComment'; comments += '/*'; code += ' '; i += 2; continue; }
      if (ch === "'") { state = 'single'; code += ' '; i += 1; continue; }
      if (ch === '"') { state = 'double'; code += ' '; i += 1; continue; }
      if (ch === '`') { state = 'template'; code += ' '; i += 1; continue; }
      code += ch;
      i += 1;
      continue;
    }
    if (state === 'lineComment') {
      if (ch === '\n') { state = 'code'; comments += '\n'; code += '\n'; i += 1; continue; }
      comments += ch;
      i += 1;
      continue;
    }
    if (state === 'blockComment') {
      if (ch === '*' && next === '/') { state = 'code'; comments += '*/'; code += ' '; i += 2; continue; }
      comments += ch;
      if (ch === '\n') code += '\n';
      i += 1;
      continue;
    }
    // String states: single / double / template. Backslash escapes the
    // next char; a raw newline ends single/double (unterminated literal).
    const quote = state === 'single' ? "'" : state === 'double' ? '"' : '`';
    if (ch === '\\') { i += 2; continue; }
    if (ch === quote) { state = 'code'; code += ' '; i += 1; continue; }
    if (ch === '\n' && state !== 'template') { state = 'code'; code += '\n'; i += 1; continue; }
    if (ch === '\n') code += '\n';
    i += 1;
  }
  return { code, comments };
}

function measureUnsafe(add: AddMetric): void {
  const patterns: Record<string, RegExp> = {
    'unsafe.asAny': /\bas\s+any\b/g,
    'unsafe.colonAny': /:\s*any\b/g,
  };
  const directivePatterns: Record<string, RegExp> = {
    'unsafe.tsIgnore': /^\s*(?:\/\/|\/\*+|\*)\s*@ts-ignore\b/gm,
    'unsafe.tsNocheck': /^\s*(?:\/\/|\/\*+|\*)\s*@ts-nocheck\b/gm,
    'unsafe.eslintDisable': /^\s*(?:\/\/|\/\*+|\*)\s*eslint-disable\b/gm,
  };
  const counts = new Map<string, number>();
  for (const name of [...Object.keys(patterns), ...Object.keys(directivePatterns)]) counts.set(name, 0);
  for (const area of ['src', 'bin', 'tools']) {
    for (const file of listFiles(join(root, area), ['.mts', '.mjs'])) {
      const text = readFileSync(file, 'utf8');
      const { code, comments } = splitCodeAndComments(text);
      for (const [name, regex] of Object.entries(patterns)) counts.set(name, (counts.get(name) ?? 0) + countMatches(regex, code));
      for (const [name, regex] of Object.entries(directivePatterns)) counts.set(name, (counts.get(name) ?? 0) + countMatches(regex, comments));
    }
  }
  let total = 0;
  for (const [name, value] of counts) {
    add(name, value, LOWER);
    total += value;
  }
  add('unsafe.total', total, LOWER);
}

// --- codebase size (info only) -----------------------------------------------------

function measureLoc(add: AddMetric): void {
  for (const area of ['src', 'bin', 'tools', 'test', 'deploy']) {
    let lines = 0;
    for (const file of listFiles(join(root, area), ['.mts', '.mjs'])) {
      lines += countLines(readFileSync(file, 'utf8'));
    }
    add(`loc.${area}`, lines, INFO);
  }
}

// --- test totals (opt-in, slow) -------------------------------------------------------

function lastTapInt(label: string, text: string): number | null {
  // node --test footers: TAP uses "# tests N", the default spec reporter
  // uses "ℹ tests N". Accept both; take the last occurrence.
  const matches = [...text.matchAll(new RegExp(`^(?:#|ℹ)\\s+${label} (\\d+)\\s*$`, 'gm'))];
  if (matches.length === 0) return null;
  const last: RegExpMatchArray | undefined = matches[matches.length - 1];
  if (last === undefined) return null;
  const captured: string | undefined = last[1];
  if (captured === undefined) return null;
  return Number.parseInt(captured, 10);
}

function measureTests(add: AddMetric): void {
  const result = runProcess('npm', ['test'], 'npm test');
  const output = `${result.stdout}\n${result.stderr}`;
  const tests = lastTapInt('tests', output);
  const pass = lastTapInt('pass', output);
  const failed = lastTapInt('fail', output);
  const skipped = lastTapInt('skipped', output);
  if (tests === null || pass === null || failed === null || skipped === null) {
    fail(`npm test: could not parse TAP totals (exit ${String(result.status)}): ${output.slice(-500)}`);
  }
  // A nonzero npm exit with parseable TAP is a measurement: test.fail
  // carries the regression for the ratchet to flag.
  add('test.tests', tests, HIGHER);
  add('test.pass', pass, HIGHER);
  add('test.fail', failed, LOWER);
  add('test.skipped', skipped, LOWER);
}

// --- main -------------------------------------------------------------------------

export function collectMetrics(withTests: boolean): QualityReport {
  const measuredAt = new Date().toISOString();
  const metrics: Metric[] = [];
  const add: AddMetric = (name, value, direction) => {
    if (!Number.isFinite(value)) fail(`metric ${name} measured a non-finite value: ${String(value)}`);
    metrics.push({ name, value, direction, measuredAt });
  };
  measureEslint(add);
  measureTypecheck(add);
  measureDrift(add);
  measureDepcruise(add);
  measureUnsafe(add);
  measureLoc(add);
  if (withTests) measureTests(add);
  return { measuredAt, metrics };
}

function main(argv: readonly string[]): number {
  let opts: CliOptions;
  try {
    opts = parseArgs(argv);
  } catch (error: unknown) {
    console.error(`quality-metrics: ${errorMessage(error)}\n\n${USAGE}`);
    return 2;
  }
  if (opts.help) {
    console.log(USAGE);
    return 0;
  }
  try {
    const report = collectMetrics(opts.withTests);
    console.log(JSON.stringify(report, null, 2));
    return 0;
  } catch (error: unknown) {
    console.error(`quality-metrics: measurement failed: ${errorMessage(error)}`);
    return 2;
  }
}

const entryPoint: string | undefined = process.argv[1];
const invokedAsScript: boolean = entryPoint !== undefined
  && resolve(entryPoint) === fileURLToPath(import.meta.url);
if (invokedAsScript) {
  process.exitCode = main(process.argv.slice(2));
}
