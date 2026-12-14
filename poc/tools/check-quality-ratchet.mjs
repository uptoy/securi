#!/usr/bin/env node
// Quality ratchet gate (Q01 §3.3/§4): runs tools/quality-metrics.mjs
// (fast subset by default) and fails if any measured metric regresses
// past tools/quality-baseline.json — lower-better metrics may only move
// down, higher-better metrics may only move up. Mirrors the semantics of
// tools/check-no-new-violations.mjs: improvements are printed with an
// "update baseline in this commit" note, and the baseline only ever
// moves via a reviewed commit that updates it with evidence.
//
// Usage: node tools/check-quality-ratchet.mjs [--with-tests] [--baseline <path>]
// Exit codes: 0 = no regression, 1 = regression past baseline,
// 2 = measurement failure (metrics run failed or baseline is malformed).
// A measurement failure is never reported as a pass.
//
// test.* metrics are opt-in (--with-tests, nightly): they are compared
// only when present in both the run and the baseline. Fast PR runs skip
// baseline test.* entries silently. Metrics measured but absent from
// the baseline are reported as unbaselined notes, not failures.
import { spawnSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
const LOWER = 'lower-better';
const HIGHER = 'higher-better';
const INFO = 'info';
const DIRECTIONS = new Set([LOWER, HIGHER, INFO]);

const USAGE = `Usage: node tools/check-quality-ratchet.mjs [--with-tests] [--baseline <path>]

Runs tools/quality-metrics.mjs and compares each metric against
tools/quality-baseline.json (or --baseline). Fails (exit 1) if a
lower-better metric increased or a higher-better metric decreased past
baseline. Prints improvements with "update baseline in this commit".
Exit: 0 ok, 1 regression, 2 measurement failure.`;

function parseArgs(argv) {
  const opts = { withTests: false, baseline: join(root, 'tools/quality-baseline.json'), help: false };
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '--with-tests') opts.withTests = true;
    else if (arg === '-h' || arg === '--help') opts.help = true;
    else if (arg === '--baseline') {
      const value = argv[(i += 1)];
      if (!value) throw new Error('missing value for --baseline');
      opts.baseline = resolve(process.cwd(), value);
    } else {
      const match = /^--baseline=(.*)$/.exec(arg);
      if (!match) throw new Error(`unknown argument: ${arg}`);
      opts.baseline = resolve(process.cwd(), match[1]);
    }
  }
  return opts;
}

function loadBaseline(baselinePath) {
  let parsed;
  try {
    parsed = JSON.parse(readFileSync(baselinePath, 'utf8'));
  } catch (error) {
    console.error(`quality-ratchet: could not read baseline ${baselinePath}: ${error.message}`);
    process.exit(2);
  }
  if (!parsed || !Array.isArray(parsed.metrics)) {
    console.error(`quality-ratchet: baseline ${baselinePath} has no metrics array`);
    process.exit(2);
  }
  const map = new Map();
  for (const entry of parsed.metrics) {
    if (!entry || typeof entry.name !== 'string' || !Number.isFinite(entry.value) || !DIRECTIONS.has(entry.direction)) {
      console.error(`quality-ratchet: malformed baseline entry: ${JSON.stringify(entry)}`);
      process.exit(2);
    }
    map.set(entry.name, entry);
  }
  return map;
}

function runMetrics(withTests) {
  const metricsScript = join(root, 'tools/quality-metrics.mjs');
  const args = withTests ? [metricsScript, '--with-tests'] : [metricsScript];
  const result = spawnSync(process.execPath, args, {
    cwd: root,
    encoding: 'utf8',
    maxBuffer: 64 * 1024 * 1024,
  });
  if (result.error) {
    console.error(`quality-ratchet: measurement failure: failed to run quality-metrics (${result.error.message})`);
    process.exit(2);
  }
  if (result.status !== 0) {
    console.error(`quality-ratchet: measurement failure: quality-metrics exited ${result.status}`);
    if (result.stderr) console.error(String(result.stderr));
    process.exit(2);
  }
  let report;
  try {
    report = JSON.parse(result.stdout);
  } catch {
    console.error('quality-ratchet: measurement failure: quality-metrics output is not JSON');
    if (result.stderr) console.error(String(result.stderr));
    process.exit(2);
  }
  if (!report || !Array.isArray(report.metrics)) {
    console.error('quality-ratchet: measurement failure: quality-metrics report has no metrics array');
    process.exit(2);
  }
  const map = new Map();
  for (const entry of report.metrics) {
    if (!entry || typeof entry.name !== 'string' || !Number.isFinite(entry.value) || !DIRECTIONS.has(entry.direction)) {
      console.error(`quality-ratchet: measurement failure: malformed metric: ${JSON.stringify(entry)}`);
      process.exit(2);
    }
    map.set(entry.name, entry);
  }
  return map;
}

function main(argv) {
  let opts;
  try {
    opts = parseArgs(argv);
  } catch (error) {
    console.error(`quality-ratchet: ${error.message}\n\n${USAGE}`);
    return 2;
  }
  if (opts.help) {
    console.log(USAGE);
    return 0;
  }

  const baseline = loadBaseline(opts.baseline);
  const current = runMetrics(opts.withTests);

  const failures = [];
  for (const [name, entry] of current) {
    const base = baseline.get(name);
    if (!base) {
      console.log(`unbaselined: ${name}: ${entry.value} (add to baseline after review)`);
      continue;
    }
    if (base.direction !== entry.direction) {
      console.log(`note: ${name} direction changed ${base.direction} -> ${entry.direction} (using current run)`);
    }
    if (entry.direction === LOWER) {
      if (entry.value > base.value) failures.push(`${name}: ${entry.value} > baseline ${base.value}`);
      else if (entry.value < base.value) {
        console.log(`improved: ${name}: ${entry.value} < baseline ${base.value} (update baseline in this commit)`);
      }
    } else if (entry.direction === HIGHER) {
      if (entry.value < base.value) failures.push(`${name}: ${entry.value} < baseline ${base.value}`);
      else if (entry.value > base.value) {
        console.log(`improved: ${name}: ${entry.value} > baseline ${base.value} (update baseline in this commit)`);
      }
    } else if (entry.value !== base.value) {
      console.log(`info: ${name}: ${entry.value} (baseline ${base.value}, no gate)`);
    }
  }
  // A baselined fast metric missing from the run means measurement is
  // incomplete — fail closed. test.* metrics are opt-in and skipped.
  const missing = [];
  for (const name of baseline.keys()) {
    if (!current.has(name) && !name.startsWith('test.')) missing.push(name);
  }
  if (missing.length > 0) {
    console.error('quality-ratchet: measurement failure: baselined metrics missing from run:');
    for (const name of missing) console.error(`  ${name}`);
    return 2;
  }
  if (failures.length > 0) {
    console.error('quality-ratchet gate FAILED:');
    for (const failure of failures) console.error(`  ${failure}`);
    return 1;
  }
  console.log('quality-ratchet gate OK');
  return 0;
}

const invokedAsScript = process.argv[1]
  && resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (invokedAsScript) {
  process.exitCode = main(process.argv.slice(2));
}
